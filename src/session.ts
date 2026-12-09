import { Context, Effect, Layer, Redacted, Schema, Stream } from "effect"
import { basename } from "node:path"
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
    readonly get: Effect.Effect<Redacted.Redacted<string> | undefined, Bw.Failure>
    readonly save: (session: Redacted.Redacted<string>) => Effect.Effect<void, Bw.Failure>
    readonly remove: Effect.Effect<void, Bw.Failure>
  }
>()("botwarden/SessionStore") {}

type Operation = "get" | "set" | "remove"

const ACCOUNT = "bitwarden-session"
const DEFAULT_SERVICE = "dev.botwarden.cli"

// A store backed by a small platform helper with three operations: `get` prints the saved key
// (nothing when none is saved), `set` replaces it with stdin, and `remove` deletes it.
// The key crosses only stdin and stdout; it never reaches argv, a plain file, or diagnostics.
const helperStore = (
  storage: string,
  name: string,
  // What to try when the saved key cannot be read.
  unreadable: string,
  helper: (operation: Operation) => { readonly command: string; readonly args: ReadonlyArray<string> },
) =>
  Effect.gen(function* () {
    const context = yield* Effect.context<ChildProcessSpawner.ChildProcessSpawner>()
    const run = (operation: Operation, message: string, session?: Redacted.Redacted<string>) => {
      const { command, args } = helper(operation)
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
    return SessionStore.of({
      storage,
      available: true,
      get,
      save: Effect.fn("SessionStore.save")(function* (session: Redacted.Redacted<string>) {
        yield* run("set", `Could not save the session to ${name}; the vault is unlocked but nothing was saved`, session)
        const stored = yield* get
        if (stored === undefined || Redacted.value(stored) !== Redacted.value(session)) {
          return yield* fail(`${name} read-back did not match; run botwarden lock, then botwarden unlock again`)
        }
      }),
      remove: Effect.gen(function* () {
        yield* run("remove", `Could not remove the saved session from ${name}`)
        if ((yield* get) !== undefined) return yield* fail("Could not verify removal of the saved session")
      }),
    })
  })

// The helper scripts are imported as text and passed inline rather than as file paths, so a
// compiled binary, which has no source tree beside it, carries them too. They hold no secrets.

// One fixed Keychain identity holds the session key, via the native Security API (keychain.jxa).
export const keychainStore = (service = DEFAULT_SERVICE) =>
  helperStore("macos-keychain", "Keychain", "unlock the macOS Keychain, or set BW_SESSION", (operation) => ({
    command: "osascript",
    args: ["-l", "JavaScript", "-e", keychainScript, operation, service, ACCOUNT],
  }))

// The Windows counterpart: a file under %LOCALAPPDATA% encrypted with DPAPI for the current user
// (credential.win.ps1). Any process running as that user can decrypt it, as with Keychain.
export const dpapiStore = (service = DEFAULT_SERVICE) =>
  helperStore("windows-dpapi", "Windows DPAPI store", "run botwarden unlock again, or set BW_SESSION", (operation) => ({
    command: Bw.program("powershell"),
    args: [
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-EncodedCommand",
      Bw.powershellCommand(credentialScript, [operation, service, ACCOUNT]),
    ],
  }))

const UNSUPPORTED = "Saving a session requires macOS or Windows; export BW_SESSION on other platforms"

// Other platforms have no saved session: BW_SESSION in the environment is the only source.
const environmentOnly = SessionStore.of({
  storage: "environment",
  available: false,
  get: Effect.succeed(undefined),
  save: () => Effect.fail(fail(UNSUPPORTED)),
  remove: Effect.void,
})

export const layer = Layer.effect(SessionStore)(
  process.platform === "darwin" ? keychainStore() : Bw.windows ? dpapiStore() : Effect.succeed(environmentOnly),
)

export const DECLINED =
  "The user declined to unlock Bitwarden, or the unlock dialog timed out; nothing was done. Do not retry on your own: ask the user whether to continue"
export const REJECTED =
  "The master password was not accepted after 3 attempts; nothing was unlocked. Do not retry on your own: ask the user how to continue"

const ATTEMPTS = 3

// Shows the unlock dialog, up to three times for a mistyped password, and returns a new session key.
// Undefined means no dialog could be shown, so the caller falls back to asking for `botwarden unlock`.
export const promptForSession = Effect.fn("Session.promptForSession")(function* (command: string) {
  const { ask } = yield* Prompt.UnlockPrompt
  if (ask === undefined) return undefined
  for (let attempt = 0; attempt < ATTEMPTS; attempt++) {
    const answer = yield* ask({ command, folder: basename(process.cwd()), retry: attempt > 0 })
    if (answer._tag === "Unavailable") return undefined
    if (answer._tag === "Declined") return yield* fail(DECLINED)
    const session = yield* Bw.unlockWithPassword(answer.password)
    if (session !== undefined) return session
  }
  return yield* fail(REJECTED)
})

// Priority: BW_SESSION in the environment, then the saved session, then none. Resolved lazily and
// once, so commands that never call bw never touch Keychain. When bw finds the vault locked, `unlock`
// shows the dialog at most once per command, saves the new session, and every later call uses it.
export const credentials = (command: string) =>
  Effect.gen(function* () {
    const store = yield* SessionStore
    const context = yield* Effect.context<
      SessionStore | Prompt.UnlockPrompt | ChildProcessSpawner.ChildProcessSpawner
    >()
    const initial = yield* Effect.cached(
      Effect.gen(function* () {
        const supplied = process.env.BW_SESSION
        if (supplied) return { BW_SESSION: supplied }
        const saved = yield* store.get
        const none: Bw.Environment = {}
        return saved === undefined ? none : { BW_SESSION: Redacted.value(saved) }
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
  const environment = yield* (yield* Bw.Credentials).environment
  const session = process.env.BW_SESSION ? "environment" : environment.BW_SESSION ? "saved" : "none"
  const dialog = (yield* Prompt.UnlockPrompt).ask !== undefined
  const { status: vault, lastSync } = yield* reported
  return {
    vault,
    session,
    storage: store.storage,
    lastSync: lastSync ?? null,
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
