import { BunServices } from "@effect/platform-bun"
import { afterEach, describe, expect, test } from "bun:test"
import { Effect, Redacted } from "effect"
import { Bw } from "../src/bw.js"
import { Discover } from "../src/discover.js"
import { Session } from "../src/session.js"
import { fakeVault, ids } from "./harness.js"

// An in-memory stand-in for macOS Keychain, so these tests never touch the real one.
const memoryStore = (initial?: string) => {
  let saved = initial === undefined ? undefined : Redacted.make(initial)
  const reads = { count: 0 }
  const service = Session.SessionStore.of({
    storage: "memory",
    available: true,
    get: Effect.sync(() => {
      reads.count += 1
      return saved
    }),
    save: (session) =>
      Effect.sync(() => {
        saved = session
      }),
    remove: Effect.sync(() => {
      saved = undefined
    }),
  })
  return { service, reads, saved: () => (saved === undefined ? undefined : Redacted.value(saved)) }
}

// Runs an effect the way the CLI does: credentials come from the session store.
const withStore = <A, E, R>(store: ReturnType<typeof memoryStore>, effect: Effect.Effect<A, E, R>): Promise<A> =>
  Effect.runPromise(
    Effect.gen(function* () {
      const credentials = yield* Session.credentials
      return yield* effect.pipe(Effect.provideService(Bw.Credentials, credentials))
    }).pipe(
      Effect.provideService(Session.SessionStore, store.service),
      Effect.provide(BunServices.layer),
    ) as Effect.Effect<A, E, never>,
  )

const message = <A, R>(store: ReturnType<typeof memoryStore>, effect: Effect.Effect<A, Bw.Failure, R>) =>
  withStore(store, Effect.flip(effect).pipe(Effect.map((error) => error.message)))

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

  test("the saved session then authorizes later commands", async () => {
    fakeVault((state) => {
      state.session = null
    })
    const store = memoryStore()
    await withStore(store, Session.unlock({ stdin: false, interactive: true }))
    const found = await withStore(store, Discover.find(["deploy"]))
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
    expect(store.reads.count).toBe(0)
  })

  test("the store is read at most once per command, and not at all when bw is never called", async () => {
    fakeVault()
    const store = memoryStore("session-1")
    await withStore(store, Effect.void)
    expect(store.reads.count).toBe(0)
    await withStore(store, Effect.all([Discover.find(["deploy"]), Discover.find(["github"])]))
    expect(store.reads.count).toBe(1)
  })

  test("a saved session that stopped working is reported as stale", async () => {
    fakeVault()
    const store = memoryStore("an-old-session")
    expect(await message(store, Discover.find(["deploy"]))).toBe(Bw.STALE)
  })
})

describe("status, lock, and sync", () => {
  test("status reports the vault state and session source, and nothing about the account", async () => {
    fakeVault()
    const unlocked = await withStore(memoryStore("session-1"), Session.status)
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
    expect(await withStore(memoryStore("session-1"), Session.sync)).toEqual({ synced: true })
    expect(vault.state().lastSync).toBe("2026-11-17T12:00:00.000Z")
  })
})
