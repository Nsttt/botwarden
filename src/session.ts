import { Context, Effect, Layer, Redacted, Schema, Stream } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { fileURLToPath } from "node:url"
import { Bw } from "./bw.js"

// Bitwarden has no desktop approval and no scoped service accounts. A vault is unlocked
// with the master password, which yields a session key. The user unlocks once in their own
// terminal; botwarden keeps that key in macOS Keychain so an agent never needs the password.
// The key reaches the whole vault, so the trust boundary is this macOS user account.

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

// One fixed Keychain identity holds the session key, via the native Security API (keychain.jxa.js).
// The key crosses only stdin; it never reaches argv, a file, or diagnostics.
export const keychainStore = (service = "dev.botwarden.cli") =>
  Effect.gen(function* () {
    const context = yield* Effect.context<ChildProcessSpawner.ChildProcessSpawner>()
    const keychain = (operation: "get" | "set" | "remove", message: string, session?: Redacted.Redacted<string>) =>
      Bw.capture(
        ChildProcess.make(
          "osascript",
          [
            "-l",
            "JavaScript",
            fileURLToPath(new URL("./keychain.jxa.js", import.meta.url)),
            operation,
            service,
            "bitwarden-session",
          ],
          {
            stdin: session === undefined ? "ignore" : Stream.make(new TextEncoder().encode(Redacted.value(session))),
            stderr: "ignore",
          },
        ),
        message,
      ).pipe(Effect.provideContext(context))
    const get = keychain(
      "get",
      "Could not read the saved Bitwarden session; unlock the macOS Keychain, or set BW_SESSION",
    ).pipe(
      Effect.map((stored) => {
        const session = Bw.withoutLineEnding(stored)
        return session === "" ? undefined : Redacted.make(session)
      }),
    )
    return SessionStore.of({
      storage: "macos-keychain",
      available: true,
      get,
      save: Effect.fn("SessionStore.save")(function* (session: Redacted.Redacted<string>) {
        yield* keychain(
          "set",
          "Could not save the session to Keychain; the vault is unlocked but nothing was saved",
          session,
        )
        const stored = yield* get
        if (stored === undefined || Redacted.value(stored) !== Redacted.value(session)) {
          return yield* fail("Keychain read-back did not match; run botwarden lock, then botwarden unlock again")
        }
      }),
      remove: Effect.gen(function* () {
        yield* keychain("remove", "Could not remove the saved session from Keychain")
        if ((yield* get) !== undefined) return yield* fail("Could not verify removal of the saved session")
      }),
    })
  })

// Other platforms have no saved session: BW_SESSION in the environment is the only source.
const environmentOnly = SessionStore.of({
  storage: "environment",
  available: false,
  get: Effect.succeed(undefined),
  save: () => Effect.fail(fail("Saving a session requires macOS Keychain; export BW_SESSION on other platforms")),
  remove: Effect.void,
})

export const layer = Layer.effect(SessionStore)(
  process.platform === "darwin" ? keychainStore() : Effect.succeed(environmentOnly),
)

// Priority: BW_SESSION in the environment, then the saved Keychain session, then none.
// Resolved lazily and once, so commands that never call bw never touch Keychain.
export const credentials = Effect.gen(function* () {
  const store = yield* SessionStore
  const environment = yield* Effect.cached(
    Effect.gen(function* () {
      const supplied = process.env.BW_SESSION
      if (supplied) return { BW_SESSION: supplied }
      const saved = yield* store.get
      const none: Bw.Environment = {}
      return saved === undefined ? none : { BW_SESSION: Redacted.value(saved) }
    }),
  )
  return Bw.Credentials.of({ environment })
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
  if (!store.available) {
    return yield* fail("Saving a session requires macOS Keychain; export BW_SESSION on other platforms")
  }
  if (options.stdin) {
    const piped = yield* Bw.privateInput("stdin", "session key", "nothing was saved")
    return yield* remember(yield* parseSession(piped))
  }
  const before = yield* reported.pipe(Bw.withCredentials({ BW_SESSION: undefined }))
  if (before.status === "unauthenticated") return yield* fail(Bw.LOGGED_OUT)
  if (!options.interactive) {
    return yield* fail(
      "botwarden unlock asks for the master password, so the user must run it in their own terminal. Ask them to; never ask for the password or supply it yourself",
    )
  }
  return yield* remember(yield* parseSession(yield* Bw.unlockInteractively()))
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
              : "Run `botwarden unlock` in your own terminal",
        }),
  }
})

// Pulls the latest vault from the server. bw otherwise answers from its local copy.
export const sync = Bw.bw(["sync"], {}).pipe(Effect.as({ synced: true }))

export * as Session from "./session.js"
