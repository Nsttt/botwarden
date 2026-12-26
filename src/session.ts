import { Context, Effect, Layer, Redacted, Schema, Stream } from "effect"
import { createHash } from "node:crypto"
import { realpathSync } from "node:fs"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { Bw } from "./bw.js"
import credentialScript from "./credential.win.ps1" with { type: "text" }
import keychainScript from "./keychain.jxa" with { type: "text" }
import { Prompt } from "./prompt.js"

// Bitwarden has no desktop approval and no scoped service accounts. A vault is unlocked
// with the master password, which yields a session key. The user unlocks once in their own
// terminal; botwarden keeps that key in macOS Keychain (on Windows, a DPAPI-encrypted file)
// so an agent never needs the password. The key reaches the whole vault, so the trust
// boundary is the operating-system user account.

const { fail } = Bw

export class SessionStore extends Context.Service<
  SessionStore,
  {
    readonly storage: string
    readonly available: boolean
    readonly fingerprint: Effect.Effect<string | undefined, Bw.Failure>
    readonly grants: Effect.Effect<ReadonlyArray<string>, Bw.Failure>
    readonly grant: (marker: string) => Effect.Effect<void, Bw.Failure>
    readonly get: Effect.Effect<Redacted.Redacted<string> | undefined, Bw.Failure>
    readonly save: (session: Redacted.Redacted<string>) => Effect.Effect<void, Bw.Failure>
    readonly remove: Effect.Effect<void, Bw.Failure>
    // The other computer that shows dialogs, chosen by the user, or undefined for this one. It sits beside
    // the session, so an environment variable cannot change one without losing the other.
    readonly computer: Effect.Effect<string | undefined, Bw.Failure>
    // Whether one is chosen, without reading which.
    readonly elsewhere: Effect.Effect<boolean, Bw.Failure>
    // Absent where dialogs can only appear on this computer.
    readonly setComputer: ((computer: string | undefined) => Effect.Effect<void, Bw.Failure>) | undefined
  }
>()("botwarden/SessionStore") {}

type Operation = "fingerprint" | "exists" | "get" | "set" | "remove"

const ACCOUNT = "bitwarden-session"
const GRANTS = "approved-folders"
const COMPUTER = "dialog-computer"
const DEFAULT_SERVICE = "dev.botwarden.cli"

const CANNOT_READ_COMPUTER = "Could not read where dialogs appear; unlock the macOS Keychain"

// A separate entry keeps folder approvals out of the session data. Granting access
// never rewrites the session key, even if a concurrent command locks the vault.
// The key crosses only stdin and stdout; it never reaches argv, a plain file, or diagnostics.
const helperStore = (
  storage: string,
  name: string,
  // What to try when the saved key cannot be read.
  unreadable: string,
  helper: (operation: Operation, account: string) => { readonly command: string; readonly args: ReadonlyArray<string> },
  // Whether another computer can show the dialogs.
  remote: boolean,
) =>
  Effect.gen(function* () {
    const context = yield* Effect.context<ChildProcessSpawner.ChildProcessSpawner>()
    const run = (operation: Operation, message: string, session?: Redacted.Redacted<string>, account = ACCOUNT) => {
      const { command, args } = helper(operation, account)
      return Bw.capture(
        ChildProcess.make(command, args, {
          stdin: session === undefined ? "ignore" : Stream.make(new TextEncoder().encode(Redacted.value(session))),
          stderr: "ignore",
        }),
        message,
      ).pipe(Effect.provideContext(context))
    }
    const get = run("get", `Could not read the saved Bitwarden session; ${unreadable}`).pipe(
      Effect.map((stored) => {
        const session = Bw.withoutLineEnding(stored)
        return session === "" ? undefined : Redacted.make(session)
      }),
    )
    const grants = run("get", "Could not read saved approvals", undefined, GRANTS).pipe(
      Effect.map((stored) => stored.split(/\s+/).filter(Boolean)),
    )
    const computer = run("get", CANNOT_READ_COMPUTER, undefined, COMPUTER).pipe(
      Effect.map((stored) => Bw.withoutLineEnding(stored) || undefined),
    )
    const clear = run("remove", "Could not clear saved approvals", undefined, GRANTS)
    return SessionStore.of({
      fingerprint: run("fingerprint", `Could not check the saved Bitwarden session; ${unreadable}`).pipe(
        Effect.map((value) => Bw.withoutLineEnding(value) || undefined),
      ),
      grants,
      grant: Effect.fn("SessionStore.grant")(function* (marker) {
        const updated = [...new Set([...(yield* grants), marker])]
        yield* run("set", "Could not save the approval", Redacted.make(updated.join("\n")), GRANTS)
        if (!(yield* grants).includes(marker)) return yield* fail("Could not verify the saved approval")
      }),
      storage,
      available: true,
      get,
      save: Effect.fn("SessionStore.save")(function* (session: Redacted.Redacted<string>) {
        yield* clear
        yield* run("set", `Could not save the session to ${name}; the vault is unlocked but nothing was saved`, session)
        const stored = yield* get
        if (stored === undefined || Redacted.value(stored) !== Redacted.value(session)) {
          return yield* fail(`${name} read-back did not match; run botwarden lock, then botwarden unlock again`)
        }
      }),
      remove: Effect.gen(function* () {
        yield* run("remove", `Could not remove the saved session from ${name}`)
        yield* clear
        if ((yield* get) !== undefined) return yield* fail("Could not verify removal of the saved session")
      }),
      computer: remote ? computer : Effect.succeed(undefined),
      elsewhere: remote
        ? run("exists", CANNOT_READ_COMPUTER, undefined, COMPUTER).pipe(
            Effect.map((found) => Bw.withoutLineEnding(found) !== ""),
          )
        : Effect.succeed(false),
      setComputer: remote
        ? Effect.fn("SessionStore.setComputer")(function* (chosen: string | undefined) {
            const message = "Could not save where dialogs appear"
            yield* chosen === undefined
              ? run("remove", message, undefined, COMPUTER)
              : run("set", message, Redacted.make(chosen), COMPUTER)
            if ((yield* computer) !== chosen) return yield* fail("Could not verify where dialogs appear")
          })
        : undefined,
    })
  })

// The helper scripts are imported as text and passed inline rather than as file paths, so a
// compiled binary, which has no source tree beside it, carries them too. They hold no secrets.

// One fixed Keychain identity holds the session key, via the native Security API (keychain.jxa).
export const keychainStore = (service = DEFAULT_SERVICE) =>
  helperStore(
    "macos-keychain",
    "Keychain",
    "unlock the macOS Keychain, or set BW_SESSION",
    (operation, account) => ({
      command: "/usr/bin/osascript",
      args: ["-l", "JavaScript", "-e", keychainScript, operation, service, account],
    }),
    true,
  )

// The Windows counterpart: a file under %LOCALAPPDATA% encrypted with DPAPI for the current user
// (credential.win.ps1). Any process running as that user can decrypt it, as with Keychain.
export const dpapiStore = (service = DEFAULT_SERVICE) =>
  helperStore(
    "windows-dpapi",
    "Windows DPAPI store",
    "run botwarden unlock again, or set BW_SESSION",
    (operation, account) => ({
      command: Bw.program("powershell"),
      args: [
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        Bw.powershellCommand(credentialScript, [operation, service, account]),
      ],
    }),
    false,
  )

const UNSUPPORTED = "Saving a session requires macOS or Windows; export BW_SESSION on other platforms"

// Other platforms have no saved session: BW_SESSION in the environment is the only source.
const environmentOnly = SessionStore.of({
  storage: "environment",
  available: false,
  fingerprint: Effect.succeed(undefined),
  grants: Effect.succeed([]),
  grant: () => Effect.fail(fail(UNSUPPORTED)),
  get: Effect.succeed(undefined),
  save: () => Effect.fail(fail(UNSUPPORTED)),
  remove: Effect.void,
  computer: Effect.succeed(undefined),
  elsewhere: Effect.succeed(false),
  setComputer: undefined,
})

export const layer = Layer.effect(SessionStore)(
  process.platform === "darwin" ? keychainStore() : Bw.windows ? dpapiStore() : Effect.succeed(environmentOnly),
)

export const DECLINED =
  "The user declined to unlock Bitwarden; nothing was done. Do not retry on your own: ask the user whether to continue"
export const REJECTED =
  "The master password was not accepted after 3 attempts; nothing was unlocked. Do not retry on your own: ask the user how to continue"

// Nobody answered, which is not a refusal. The user may never have seen the dialog.
export const TIMED_OUT = `Nobody answered the Bitwarden dialog within ${Prompt.TIMEOUT_SECONDS / 60} minutes; nothing was done. Do not retry on your own: tell the user, and ask whether to continue`
export const UNREACHABLE =
  "The other computer that shows Botwarden's dialogs could not be reached, the connection was lost, or nobody is logged in to its desktop; nothing was approved or unlocked. The user did not decline. Do not retry on your own: ask them to check that computer, or to run `botwarden approve-on --this-computer` in their own terminal"

const ATTEMPTS = 3

// Shows the unlock dialog, up to three times for a mistyped password, and returns a new session key.
// Undefined means no dialog could be shown, so the caller falls back to asking for `botwarden unlock`.
export const promptForSession = Effect.fn("Session.promptForSession")(function* (command: string) {
  const { ask } = yield* Prompt.UnlockPrompt
  if (ask === undefined) return undefined
  const on = yield* (yield* SessionStore).computer
  for (let attempt = 0; attempt < ATTEMPTS; attempt++) {
    const answer = yield* ask({ command, folder: process.cwd(), retry: attempt > 0, on })
    if (answer._tag === "Unavailable") return undefined
    if (answer._tag === "Declined") return yield* fail(DECLINED)
    if (answer._tag === "TimedOut") return yield* fail(TIMED_OUT)
    if (answer._tag === "Unreachable") return yield* fail(UNREACHABLE)
    const session = yield* Bw.unlockWithPassword(answer.password)
    if (session !== undefined) return session
  }
  return yield* fail(REJECTED)
})

export const DENIED =
  "The user denied Bitwarden access; nothing was done. Do not retry on your own: ask the user whether to continue"
export const UNAVAILABLE =
  "Cannot show the Bitwarden approval dialog. Ask the user to run the command on their desktop or configure BW_SESSION for unattended use. Do not retry on your own"

export const fingerprint = (session: Redacted.Redacted<string>) =>
  createHash("sha256").update(Redacted.value(session)).digest("base64")

// Never send the saved key to bw before consent. Only the native helper needs the
// key to identify the session. A changed key invalidates even an in-flight approval.
const savedAccess = (store: SessionStore["Service"]) =>
  Effect.gen(function* () {
    const id = yield* store.fingerprint
    if (!id) return undefined
    const folder = yield* Effect.try({
      try: () => realpathSync.native(process.cwd()),
      catch: () => fail("Could not identify the working folder for approval"),
    })
    const marker = createHash("sha256").update(id).update("\0").update(folder).digest("base64")
    const approved = (yield* store.grants).includes(marker)
    const load = Effect.gen(function* () {
      const session = yield* store.get
      if (!session || fingerprint(session) !== id) {
        return yield* fail("The Bitwarden session changed during approval. Ask the user before trying again")
      }
      return { BW_SESSION: Redacted.value(session) }
    })
    return { approved, folder, marker, load }
  })

// The decision covers one invocation, including all reads needed to verify a write.
// Supplying BW_SESSION explicitly keeps unattended jobs independent of the desktop.
export const credentials = (command: string) =>
  Effect.gen(function* () {
    const store = yield* SessionStore
    const context = yield* Effect.context<
      SessionStore | Prompt.UnlockPrompt | ChildProcessSpawner.ChildProcessSpawner
    >()
    const { approve } = yield* Prompt.UnlockPrompt
    const initial = yield* Effect.cached(
      Effect.gen(function* () {
        const supplied = process.env.BW_SESSION
        if (supplied) return { BW_SESSION: supplied }
        const access = yield* savedAccess(store)
        if (!access) return {}
        if (access.approved) return yield* access.load
        if (!approve) return yield* fail(UNAVAILABLE)
        const decision = yield* approve({ command, folder: access.folder, on: yield* store.computer })
        if (decision === "denied") return yield* fail(DENIED)
        if (decision === "timeout") return yield* fail(TIMED_OUT)
        if (decision === "unreachable") return yield* fail(UNREACHABLE)
        if (decision !== "once" && decision !== "session") return yield* fail(UNAVAILABLE)
        const environment = yield* access.load
        if (decision === "session") yield* store.grant(access.marker)
        return environment
      }),
    )
    let unlocked: Bw.Environment | undefined
    const unlock = yield* Effect.cached(
      Effect.gen(function* () {
        // A session the user exported is theirs to replace; a saved one would be shadowed by it anyway.
        if (process.env.BW_SESSION) return undefined
        const session = yield* promptForSession(command)
        if (session === undefined) return undefined
        yield* remember(session)
        unlocked = { BW_SESSION: Redacted.value(session) }
        return unlocked
      }).pipe(Effect.provideContext(context)),
    )
    return Bw.Credentials.of({
      environment: Effect.suspend(() => (unlocked === undefined ? initial : Effect.succeed(unlocked))),
      unlock,
    })
  })

const Status = Schema.Struct({
  status: Schema.String,
  lastSync: Schema.optionalKey(Schema.NullOr(Schema.String)),
})

// `bw status` never prompts. Its email, user ID, and server URL are dropped by the schema.
const reported = Bw.json(Status, ["status"])

const parseSession = (raw: string) => {
  const session = raw.trim()
  return session !== "" && !/\s/.test(session)
    ? Effect.succeed(Redacted.make(session))
    : Effect.fail(fail("No valid Bitwarden session key was received (details suppressed); nothing was saved"))
}

// Verifies a session key against bw, saves it, then refreshes the local vault copy.
export const remember = Effect.fn("Session.remember")(function* (session: Redacted.Redacted<string>) {
  const store = yield* SessionStore
  const asSession = Bw.withCredentials({ BW_SESSION: Redacted.value(session) })
  yield* Bw.bw(["unlock", "--check"], {}).pipe(
    asSession,
    Effect.mapError(() => fail("The session key did not unlock the vault (details suppressed); nothing was saved")),
  )
  yield* store.save(session)
  const synced = yield* Bw.bw(["sync"], { failure: "sync failed" }).pipe(
    asSession,
    Effect.match({ onFailure: () => false, onSuccess: () => true }),
  )
  return { unlocked: true, storage: store.storage, synced, verified: true }
})

export interface UnlockOptions {
  // Read an existing session key from a pipe instead of asking for the master password.
  readonly stdin: boolean
  // Whether a person is at this terminal to type the master password.
  readonly interactive: boolean
}

export const unlock = Effect.fn("Session.unlock")(function* (options: UnlockOptions) {
  const store = yield* SessionStore
  if (!store.available) return yield* fail(UNSUPPORTED)
  if (options.stdin) {
    const piped = yield* Bw.privateInput("stdin", "session key", "nothing was saved")
    return yield* remember(yield* parseSession(piped))
  }
  const before = yield* reported.pipe(Bw.withCredentials({ BW_SESSION: undefined }))
  if (before.status === "unauthenticated") return yield* fail(Bw.LOGGED_OUT)
  if (options.interactive) return yield* remember(yield* parseSession(yield* Bw.unlockInteractively()))
  // No terminal, so ask in the unlock dialog instead.
  const session = yield* promptForSession("unlock")
  if (session === undefined) {
    return yield* fail(
      "botwarden unlock asks for the master password, and no unlock dialog can be shown here, so the user must run it in their own terminal. Ask them to; never ask for the password or supply it yourself",
    )
  }
  return yield* remember(session)
})

// Removes this Mac's saved session first, then locks the vault, which invalidates every session key.
export const lock = Effect.gen(function* () {
  const store = yield* SessionStore
  yield* store.remove
  const vaultLocked = yield* Bw.bw(["lock"], {}).pipe(
    Bw.withCredentials({ BW_SESSION: undefined }),
    Effect.match({ onFailure: (error) => error.message === Bw.LOGGED_OUT, onSuccess: () => true }),
  )
  return { sessionRemoved: true, vaultLocked }
})

export const status = Effect.gen(function* () {
  const store = yield* SessionStore
  const supplied = process.env.BW_SESSION
  const access = supplied ? undefined : yield* savedAccess(store)
  const session = supplied ? "environment" : access ? "saved" : "none"
  const dialog = (yield* Prompt.UnlockPrompt).ask !== undefined
  const dialogsOn = dialog
    ? yield* store.computer.pipe(
        Effect.map((computer) => computer ?? Prompt.HERE),
        Effect.catch(() => Effect.succeed("unknown")),
      )
    : null
  // Status cannot silently release a key to a program on PATH to check whether it works.
  const environment = access?.approved ? yield* access.load : { BW_SESSION: supplied }
  const { status, lastSync } = yield* reported.pipe(Bw.withCredentials(environment))
  if (access && !access.approved && status !== "unauthenticated") {
    return {
      vault: "unknown",
      session,
      storage: store.storage,
      lastSync: lastSync ?? null,
      dialogsOn,
      next: "A saved session needs approval in this folder. Run the command you need to check it.",
    }
  }
  const vault = status
  return {
    vault,
    session,
    storage: store.storage,
    lastSync: lastSync ?? null,
    dialogsOn,
    ...(vault === "unlocked"
      ? {}
      : {
          next:
            vault === "unauthenticated"
              ? "Run `bw login`, then `botwarden unlock`, in your own terminal"
              : dialog
                ? "The next command that needs the vault shows an unlock dialog, or run `botwarden unlock`"
                : "Run `botwarden unlock` in your own terminal",
        }),
  }
})

// Pulls the latest vault from the server. bw otherwise answers from its local copy.
export const sync = Bw.bw(["sync"], {}).pipe(Effect.as({ synced: true }))

export * as Session from "./session.js"
