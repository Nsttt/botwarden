import { BunServices } from "@effect/platform-bun"
import { afterEach, describe, expect, test } from "bun:test"
import { realpathSync } from "node:fs"
import { Effect, Redacted } from "effect"
import { Bw } from "../src/bw.js"
import { Discover } from "../src/discover.js"
import { Create } from "../src/create.js"
import { Prompt } from "../src/prompt.js"
import { Session } from "../src/session.js"
import { fakeVault, ids, MASTER_PASSWORD } from "./harness.js"

// An in-memory stand-in for macOS Keychain, so these tests never touch the real one.
const memoryStore = (initial?: string) => {
  let saved = initial === undefined ? undefined : Redacted.make(initial)
  const reads = { count: 0, checks: 0 }
  const grants = new Set<string>()
  const service = Session.SessionStore.of({
    storage: "memory",
    available: true,
    fingerprint: Effect.sync(() => {
      reads.checks += 1
      return saved && Session.fingerprint(saved)
    }),
    grants: Effect.sync(() => [...grants]),
    grant: (marker) =>
      Effect.sync(() => {
        grants.add(marker)
      }),
    get: Effect.sync(() => {
      reads.count += 1
      return saved
    }),
    save: (session) =>
      Effect.sync(() => {
        grants.clear()
        saved = session
      }),
    remove: Effect.sync(() => {
      grants.clear()
      saved = undefined
    }),
  })
  return { service, reads, grants, saved: () => (saved === undefined ? undefined : Redacted.value(saved)) }
}

// A stand-in for the unlock dialog that answers from a script: a password, "cancel", or "unavailable".
const scriptedPrompt = (answers: ReadonlyArray<string>, decision: Prompt.Approval = "once") => {
  const approvals: Array<Prompt.AccessRequest> = []
  const remaining = [...answers]
  const asked: Array<Prompt.Request> = []
  const service = Prompt.UnlockPrompt.of({
    kind: "macos-dialog",
    approve: (request) =>
      Effect.sync(() => {
        approvals.push(request)
        return decision
      }),
    ask: (request) =>
      Effect.sync((): Prompt.Answer => {
        asked.push(request)
        const next = remaining.shift() ?? "cancel"
        if (next === "cancel") return { _tag: "Declined" }
        if (next === "unavailable") return { _tag: "Unavailable" }
        return { _tag: "Password", password: Redacted.make(next) }
      }),
  })
  return { service, asked, approvals }
}

// Runs an effect the way the CLI does: credentials come from the session store, and a locked
// vault asks the given prompt, which by default can never be shown.
const withStore = <A, E, R>(
  store: ReturnType<typeof memoryStore>,
  effect: Effect.Effect<A, E, R>,
  prompt: Prompt.UnlockPrompt["Service"] = Prompt.none,
): Promise<A> =>
  Effect.runPromise(
    Effect.gen(function* () {
      const credentials = yield* Session.credentials("find")
      return yield* effect.pipe(Effect.provideService(Bw.Credentials, credentials))
    }).pipe(
      Effect.provideService(Session.SessionStore, store.service),
      Effect.provideService(Prompt.UnlockPrompt, prompt),
      Effect.provide(BunServices.layer),
    ) as Effect.Effect<A, E, never>,
  )

const message = <A, R>(
  store: ReturnType<typeof memoryStore>,
  effect: Effect.Effect<A, Bw.Failure, R>,
  prompt: Prompt.UnlockPrompt["Service"] = Prompt.none,
) => withStore(store, Effect.flip(effect).pipe(Effect.map((error) => error.message)), prompt)

afterEach(() => {
  delete process.env.BW_SESSION
})

describe("unlock", () => {
  test("saves the new session key, verifies it, and syncs", async () => {
    const vault = fakeVault((state) => {
      state.session = null
    })
    const store = memoryStore()
    const result = await withStore(store, Session.unlock({ stdin: false, interactive: true }))
    expect(result).toEqual({ unlocked: true, storage: "memory", synced: true, verified: true })
    expect(store.saved()).toBe("session-2")
    expect(vault.state().lastSync).toBe("2026-11-17T12:00:00.000Z")
    expect(vault.calls().map(({ argv }) => argv.join(" "))).toEqual([
      "status --nointeraction",
      "unlock --raw",
      "unlock --check --nointeraction",
      "sync --nointeraction",
    ])
    expect(JSON.stringify(result)).not.toContain("session-2")
    expect(vault.log().match(/session-2/g)).toHaveLength(2)
  })

  test("the saved session needs approval for later commands", async () => {
    fakeVault((state) => {
      state.session = null
    })
    const store = memoryStore()
    await withStore(store, Session.unlock({ stdin: false, interactive: true }))
    const found = await withStore(store, Discover.find(["deploy"]), scriptedPrompt([]).service)
    expect(found.matches).toEqual([{ ref: `bw://${ids.notes}/notes`, title: "Deploy Notes", kind: "secure-note" }])
  })

  test("without a terminal it refuses and never starts a master-password prompt", async () => {
    const vault = fakeVault((state) => {
      state.session = null
    })
    const store = memoryStore()
    const refusal = await message(store, Session.unlock({ stdin: false, interactive: false }))
    expect(refusal).toContain("the user must run it in their own terminal")
    expect(refusal).toContain("never ask for the password")
    expect(store.saved()).toBeUndefined()
    expect(vault.calls().some(({ argv }) => argv.includes("--raw"))).toBe(false)
  })

  test("a logged-out CLI is reported before any prompt", async () => {
    const vault = fakeVault((state) => {
      state.loggedIn = false
    })
    const store = memoryStore()
    expect(await message(store, Session.unlock({ stdin: false, interactive: true }))).toBe(Bw.LOGGED_OUT)
    expect(vault.calls().some(({ argv }) => argv.includes("--raw"))).toBe(false)
  })

  test("a failed sync is reported but does not undo the unlock", async () => {
    fakeVault((state) => {
      state.session = null
      state.faults.sync = "fail"
    })
    const store = memoryStore()
    const result = await withStore(store, Session.unlock({ stdin: false, interactive: true }))
    expect(result).toMatchObject({ unlocked: true, synced: false })
    expect(store.saved()).toBe("session-2")
  })
})

describe("remembering an existing session key", () => {
  test("a key that does not unlock the vault is never saved", async () => {
    fakeVault()
    const store = memoryStore()
    const refusal = await message(store, Session.remember(Redacted.make("not-the-session")))
    expect(refusal).toBe("The session key did not unlock the vault (details suppressed); nothing was saved")
    expect(store.saved()).toBeUndefined()
  })

  test("a working key is saved", async () => {
    fakeVault()
    const store = memoryStore()
    await withStore(store, Session.remember(Redacted.make("session-1")))
    expect(store.saved()).toBe("session-1")
  })
})

describe("credentials", () => {
  test("BW_SESSION in the environment wins and the store is never read", async () => {
    fakeVault()
    process.env.BW_SESSION = "session-1"
    const store = memoryStore("a-stale-saved-session")
    const found = await withStore(store, Discover.find(["deploy"]))
    expect(found.matches).toHaveLength(1)
    expect(store.reads).toEqual({ count: 0, checks: 0 })
  })

  test("the store is read at most once per command, and not at all when bw is never called", async () => {
    fakeVault()
    const store = memoryStore("session-1")
    await withStore(store, Effect.void)
    expect(store.reads).toEqual({ count: 0, checks: 0 })
    await withStore(
      store,
      Effect.all([Discover.find(["deploy"]), Discover.find(["github"])]),
      scriptedPrompt([]).service,
    )
    expect(store.reads.count).toBe(1)
  })

  test("a saved session that stopped working is reported as stale", async () => {
    fakeVault()
    const store = memoryStore("an-old-session")
    expect(
      await message(store, Discover.find(["deploy"]), { ...Prompt.none, approve: () => Effect.succeed("once") }),
    ).toBe(Bw.STALE)
  })
})

describe("saved session approval", () => {
  test("denial, timeout or no dialog stops before releasing the key or calling bw", async () => {
    const vault = fakeVault()
    const store = memoryStore("session-1")
    for (const decision of ["denied", "unavailable"] as const) {
      const prompt = scriptedPrompt([MASTER_PASSWORD], decision)
      const error = await message(store, Discover.find(["SECRET"]), prompt.service)
      expect(error).toBe(decision === "denied" ? Session.DENIED : Session.UNAVAILABLE)
      expect(error).not.toContain("SECRET")
      expect(prompt.approvals).toEqual([{ command: "find", folder: realpathSync.native(process.cwd()) }])
      expect(prompt.asked).toHaveLength(0)
    }
    expect(await message(store, Session.sync)).toBe(Session.UNAVAILABLE)
    expect(store.reads.count).toBe(0)
    expect(store.grants.size).toBe(0)
    expect(vault.calls()).toEqual([])
  })

  test("allow once covers creation and verification, then expires", async () => {
    const vault = fakeVault()
    const store = memoryStore("session-1")
    const prompt = scriptedPrompt([])
    const receipt = await withStore(
      store,
      Create.storeApiCredential({ title: "Test" }, Redacted.make("new-SECRET")),
      prompt.service,
    )
    expect(receipt.verified).toBe(true)
    expect(JSON.stringify(receipt)).not.toContain("SECRET")
    expect(prompt.approvals).toHaveLength(1)
    expect(await message(store, Session.sync, scriptedPrompt([], "denied").service)).toBe(Session.DENIED)
    expect(vault.calls().map(({ argv }) => argv)).toEqual([
      ["list", "items", "--nointeraction"],
      ["create", "item", "--nointeraction"],
      ["get", "item", receipt.id, "--nointeraction"],
    ])
  })

  test("allow for session persists across commands in this folder only and ends on lock", async () => {
    const vault = fakeVault()
    const store = memoryStore("session-1")
    const prompt = scriptedPrompt([], "session")
    await withStore(store, Discover.find(["deploy"]), prompt.service)
    await withStore(store, Session.sync)
    expect(prompt.approvals).toHaveLength(1)
    const cwd = process.cwd()
    try {
      process.chdir(vault.directory)
      expect(await message(store, Session.sync)).toBe(Session.UNAVAILABLE)
    } finally {
      process.chdir(cwd)
    }
    await withStore(store, Session.lock)
    expect(store.grants.size).toBe(0)
    expect(vault.calls().map(({ argv }) => argv[0])).toEqual(["list", "sync", "lock"])
  })

  test("a grant cannot carry over to another key, even if the old approval survives", async () => {
    const vault = fakeVault()
    const store = memoryStore("session-1")
    await withStore(store, Session.sync, scriptedPrompt([], "session").service)
    const replacement = memoryStore("session-2")
    for (const marker of store.grants) replacement.grants.add(marker)
    expect(await message(replacement, Session.sync)).toBe(Session.UNAVAILABLE)
    expect(vault.calls()).toHaveLength(1)
  })

  test("a key replaced during the dialog cannot use that approval", async () => {
    const vault = fakeVault()
    const store = memoryStore("session-1")
    const error = await message(store, Session.sync, {
      ...Prompt.none,
      approve: () => store.service.save(Redacted.make("replacement-SECRET")).pipe(Effect.as("session" as const)),
    })
    expect(error).toContain("changed during approval")
    expect(error).not.toContain("SECRET")
    expect(store.grants.size).toBe(0)
    expect(vault.calls()).toEqual([])
  })

  test("status never asks for approval or passes a pending key to bw", async () => {
    const vault = fakeVault()
    const store = memoryStore("session-1")
    const prompt = scriptedPrompt([])
    expect(await withStore(store, Session.status, prompt.service)).toMatchObject({ vault: "unknown", session: "saved" })
    expect(prompt.approvals).toEqual([])
    expect(store.reads.count).toBe(0)
    expect(vault.calls()).toEqual([{ argv: ["status", "--nointeraction"], session: null }])
  })
})

describe("status, lock, and sync", () => {
  test("status reports the vault state and session source, and nothing about the account", async () => {
    fakeVault()
    const store = memoryStore("session-1")
    await withStore(store, Discover.find(["deploy"]), scriptedPrompt([], "session").service)
    const unlocked = await withStore(store, Session.status)
    expect(unlocked).toEqual({
      vault: "unlocked",
      session: "saved",
      storage: "memory",
      lastSync: "2026-11-16T09:00:00.000Z",
    })
    const locked = await withStore(memoryStore(), Session.status)
    expect(locked).toMatchObject({
      vault: "locked",
      session: "none",
      next: "Run `botwarden unlock` in your own terminal",
    })
    expect(JSON.stringify([unlocked, locked])).not.toMatch(/private-person|vault\.example\.com|99999999/)
  })

  test("lock forgets the saved session and locks the vault for every session key", async () => {
    const vault = fakeVault()
    const store = memoryStore("session-1")
    expect(await withStore(store, Session.lock)).toEqual({ sessionRemoved: true, vaultLocked: true })
    expect(store.saved()).toBeUndefined()
    expect(vault.state().session).toBeNull()
    expect(await message(store, Discover.find(["deploy"]))).toBe(Bw.LOCKED)
  })

  test("sync pulls the latest vault", async () => {
    const vault = fakeVault()
    expect(await withStore(memoryStore("session-1"), Session.sync, scriptedPrompt([]).service)).toEqual({
      synced: true,
    })
    expect(vault.state().lastSync).toBe("2026-11-17T12:00:00.000Z")
  })
})

describe("the unlock dialog", () => {
  const locked = () =>
    fakeVault((state) => {
      state.session = null
    })
  const unlockCalls = (vault: ReturnType<typeof fakeVault>) =>
    vault.calls().filter(({ argv }) => argv[0] === "unlock" && argv.includes("--passwordenv"))

  test("a locked vault asks once, unlocks, saves the session, and finishes the command", async () => {
    const vault = locked()
    const store = memoryStore()
    const prompt = scriptedPrompt([MASTER_PASSWORD])
    const found = await withStore(store, Discover.find(["deploy"]), prompt.service)
    expect(found.matches).toEqual([{ ref: `bw://${ids.notes}/notes`, title: "Deploy Notes", kind: "secure-note" }])
    expect(prompt.asked).toEqual([{ command: "find", folder: expect.any(String), retry: false }])
    expect(store.saved()).toBe("session-2")
    // The password travels in the environment of one bw call, never in argv or the call log.
    expect(unlockCalls(vault)).toHaveLength(1)
    expect(vault.log()).not.toContain(MASTER_PASSWORD)
    expect(JSON.stringify(found)).not.toContain("SECRET")
  })

  test("a mistyped password asks again, saying so", async () => {
    locked()
    const store = memoryStore()
    const prompt = scriptedPrompt(["wrong-SECRET-guess", MASTER_PASSWORD])
    await withStore(store, Discover.find(["deploy"]), prompt.service)
    expect(prompt.asked.map(({ retry }) => retry)).toEqual([false, true])
    expect(store.saved()).toBe("session-2")
  })

  test("three wrong passwords stop, and nothing is saved", async () => {
    const vault = locked()
    const store = memoryStore()
    const prompt = scriptedPrompt(["a", "b", "c", MASTER_PASSWORD])
    const refusal = await message(store, Discover.find(["deploy"]), prompt.service)
    expect(refusal).toBe(Session.REJECTED)
    expect(prompt.asked).toHaveLength(3)
    expect(unlockCalls(vault)).toHaveLength(3)
    expect(store.saved()).toBeUndefined()
  })

  test("a cancelled dialog fails the command, tells the agent not to retry, and unlocks nothing", async () => {
    const vault = locked()
    const store = memoryStore()
    const refusal = await message(store, Discover.find(["deploy"]), scriptedPrompt(["cancel"]).service)
    expect(refusal).toBe(Session.DECLINED)
    expect(refusal).toContain("Do not retry")
    expect(unlockCalls(vault)).toHaveLength(0)
    expect(store.saved()).toBeUndefined()
  })

  test("without a screen it falls back to asking for botwarden unlock", async () => {
    locked()
    const refusal = await message(memoryStore(), Discover.find(["deploy"]), scriptedPrompt(["unavailable"]).service)
    expect(refusal).toBe(Bw.LOCKED)
  })

  test("a session exported in BW_SESSION is never replaced by the dialog", async () => {
    locked()
    process.env.BW_SESSION = "an-exported-session"
    const prompt = scriptedPrompt([MASTER_PASSWORD])
    const refusal = await message(memoryStore(), Discover.find(["deploy"]), prompt.service)
    expect(refusal).toBe(Bw.STALE)
    expect(prompt.asked).toHaveLength(0)
  })

  test("a saved session that stopped working asks too", async () => {
    locked()
    const store = memoryStore("an-old-session")
    const prompt = scriptedPrompt([MASTER_PASSWORD])
    await withStore(store, Discover.find(["deploy"]), prompt.service)
    expect(prompt.asked).toHaveLength(1)
    expect(store.saved()).toBe("session-2")
  })

  test("a command that calls bw several times asks at most once", async () => {
    locked()
    const prompt = scriptedPrompt([MASTER_PASSWORD, MASTER_PASSWORD])
    await withStore(memoryStore(), Effect.all([Discover.find(["deploy"]), Discover.inventory()]), prompt.service)
    expect(prompt.asked).toHaveLength(1)
    const declined = scriptedPrompt(["cancel", MASTER_PASSWORD])
    await message(memoryStore(), Effect.all([Discover.find(["deploy"]), Discover.inventory()]), declined.service)
    expect(declined.asked).toHaveLength(1)
  })

  test("a write against a locked vault unlocks first and creates exactly once", async () => {
    const vault = locked()
    const before = vault.state().items.length
    const receipt = await withStore(
      memoryStore(),
      Create.storeApiCredential({ title: "Fresh API Key" }, Redacted.make("sk-fresh-SECRET")),
      scriptedPrompt([MASTER_PASSWORD]).service,
    )
    expect(receipt.verified).toBe(true)
    expect(vault.state().items).toHaveLength(before + 1)
    expect(vault.calls().filter(({ argv }) => argv[0] === "create")).toHaveLength(1)
  })

  test("botwarden unlock without a terminal uses the dialog", async () => {
    locked()
    const store = memoryStore()
    const prompt = scriptedPrompt([MASTER_PASSWORD])
    const result = await withStore(store, Session.unlock({ stdin: false, interactive: false }), prompt.service)
    expect(result).toMatchObject({ unlocked: true, verified: true })
    expect(prompt.asked[0]?.command).toBe("unlock")
    expect(store.saved()).toBe("session-2")
  })
})
