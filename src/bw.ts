import { Context, Effect, Schema, Stream } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"

export class Failure extends Schema.TaggedError<Failure>()("Failure", { message: Schema.String }) {}

export const fail = (message: string) => new Failure({ message })

export const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
export const Id = Schema.String.check(Schema.isPattern(idPattern))

export type Environment = Record<string, string | undefined>

// The authentication environment every bw invocation runs with. Session.credentials selects it.
export class Credentials extends Context.Service<
  Credentials,
  {
    readonly environment: Effect.Effect<Environment, Failure>
  }
>()("botwarden/Credentials") {}

export const withCredentials = (environment: Environment) =>
  Effect.provideService(Credentials, { environment: Effect.succeed(environment) })

// Bitwarden's own credentials. A command that botwarden runs for the user must never inherit them.
// BW_PASSWORD is not one bw reads by itself, but it is the conventional name for `bw unlock --passwordenv`.
const withoutBitwarden: Environment = {
  BW_SESSION: undefined,
  BW_PASSWORD: undefined,
  BW_CLIENTID: undefined,
  BW_CLIENTSECRET: undefined,
}

const MISSING = "The Bitwarden CLI (bw) is not installed or not on PATH. Install it: https://bitwarden.com/help/cli/"
export const LOGGED_OUT =
  "Bitwarden is not logged in on this machine. Ask the user to run `bw login` and then `botwarden unlock` in their own terminal. Do not log in for them"
export const LOCKED =
  "The Bitwarden vault is locked. Ask the user to run `botwarden unlock` in their own terminal, then retry. Never ask for their master password or try to unlock the vault yourself"
export const STALE =
  "The saved Bitwarden session is no longer valid: the vault was locked, or unlocked again somewhere else. Ask the user to run `botwarden unlock` in their own terminal, then retry"

// bw reports both conditions as fixed strings on stderr. They carry no vault data,
// so they are safe to recognize even when the rest of stderr is suppressed.
const blocked = (stderr: string, session: boolean) =>
  /not logged in/i.test(stderr) ? LOGGED_OUT : /vault is locked/i.test(stderr) ? (session ? STALE : LOCKED) : undefined

const ansi = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g")

const requireBw = Effect.suspend(() => (Bun.which("bw") === null ? Effect.fail(fail(MISSING)) : Effect.void))

const output = Effect.fn("output")(function* (command: ChildProcess.Command) {
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
  const handle = yield* spawner.spawn(command)
  const [stdout, stderr, exitCode] = yield* Effect.all(
    [
      Stream.mkString(Stream.decodeText(handle.stdout)),
      Stream.mkString(Stream.decodeText(handle.stderr)),
      handle.exitCode,
    ],
    { concurrency: "unbounded" },
  )
  return { stdout, stderr, exitCode: Number(exitCode) }
}, Effect.scoped)

// Runs a local helper. Every failure becomes `message`; its diagnostics never escape.
export const capture = (command: ChildProcess.Command, message: string) =>
  output(command).pipe(
    Effect.filterOrFail(({ exitCode }) => exitCode === 0),
    Effect.mapBoth({ onFailure: () => fail(message), onSuccess: ({ stdout }) => stdout }),
  )

export type Source = "clipboard" | "stdin"

// Reads a secret from the clipboard or a pipe without displaying, echoing, or clearing it.
export const privateInput = Effect.fn("privateInput")(function* (source: Source, noun: string, outcome: string) {
  if (source === "clipboard" && process.platform !== "darwin") {
    return yield* fail(`--clipboard requires macOS; use --stdin on other platforms; ${outcome}`)
  }
  if (source === "stdin" && process.stdin.isTTY) {
    return yield* fail(`Pipe the ${noun} to --stdin; interactive input is not supported; ${outcome}`)
  }
  const message = `Could not read the ${noun} (details suppressed); ${outcome}`
  const input =
    source === "clipboard"
      ? yield* capture(ChildProcess.make("pbpaste", [], { stdin: "ignore", stderr: "ignore" }), message)
      : yield* Effect.tryPromise({ try: () => Bun.stdin.text(), catch: () => fail(message) })
  if (!input.trim()) return yield* fail(`The ${noun} input is empty; ${outcome}`)
  return input
})

// Bitwarden fields are single-line, so one terminal line ending from a pipe is never part of the secret.
export const withoutLineEnding = (input: string) => input.replace(/\r?\n$/, "")

export interface Options {
  // Fixed message for any failure. Set it whenever plaintext crosses bw, so none
  // of bw's output can reach an error. Without it, bw's stderr is reported.
  readonly failure?: string
  // Piped to bw's stdin, keeping it out of argv, the environment, and temp files.
  readonly input?: string
}

// Every call is non-interactive. Left alone, bw answers a locked vault by prompting
// for the master password, which hangs or crashes when an agent is the caller.
export const bw = Effect.fn("bw")(
  function* (args: ReadonlyArray<string>, options: Options = {}) {
    yield* requireBw
    const authentication = yield* (yield* Credentials).environment
    const result = yield* output(
      ChildProcess.make("bw", [...args, "--nointeraction"], {
        env: { ...authentication, BW_NOINTERACTION: "true" },
        extendEnv: true,
        stdin: options.input === undefined ? "ignore" : Stream.make(new TextEncoder().encode(options.input)),
        stderr: "pipe",
      }),
    )
    if (result.exitCode === 0) return result.stdout
    const session = ("BW_SESSION" in authentication ? authentication.BW_SESSION : process.env.BW_SESSION) !== undefined
    return yield* fail(
      blocked(result.stderr, session) ??
        options.failure ??
        (result.stderr.replace(ansi, "").trim() || `bw exited with ${result.exitCode}`),
    )
  },
  (effect, _args, options) =>
    effect.pipe(
      Effect.mapError((error) =>
        error instanceof Failure ? error : fail(options?.failure ?? "Failed to run the Bitwarden CLI"),
      ),
    ),
)

export const json = <S extends Schema.Constraint>(schema: S, args: ReadonlyArray<string>, options: Options = {}) =>
  bw(args, options).pipe(
    Effect.flatMap(Schema.decodeUnknownEffect(Schema.fromJsonString(schema))),
    Effect.mapError((error) =>
      error instanceof Failure ? error : fail(options.failure ?? "Bitwarden returned invalid JSON"),
    ),
  )

// Asks the user for their master password on this terminal and returns the new session key.
// bw draws its prompt on stderr, so with --raw the session key is the only thing on stdout.
export const unlockInteractively = Effect.fn("unlockInteractively")(
  function* () {
    yield* requireBw
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    const handle = yield* spawner.spawn(
      ChildProcess.make("bw", ["unlock", "--raw"], {
        env: { BW_SESSION: undefined, BW_NOINTERACTION: undefined },
        extendEnv: true,
        stdin: "inherit",
        stderr: "inherit",
      }),
    )
    const [stdout, exitCode] = yield* Effect.all([Stream.mkString(Stream.decodeText(handle.stdout)), handle.exitCode], {
      concurrency: "unbounded",
    })
    if (Number(exitCode) !== 0) return yield* fail("Bitwarden did not unlock the vault; nothing was saved")
    return stdout
  },
  Effect.scoped,
  Effect.mapError((error) => (error instanceof Failure ? error : fail("Failed to run the Bitwarden CLI"))),
)

// Runs the user's command attached to this terminal and returns its exit code.
// The command receives the resolved secrets and none of Bitwarden's own credentials.
export const exec = Effect.fn("exec")(
  function* (command: ReadonlyArray<string>, env: Environment) {
    const [program, ...args] = command
    if (program === undefined) return yield* fail("A command is required after --")
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    return Number(
      yield* spawner.exitCode(
        ChildProcess.make(program, args, {
          env: { ...withoutBitwarden, ...env },
          extendEnv: true,
          stdin: "inherit",
          stdout: "inherit",
          stderr: "inherit",
        }),
      ),
    )
  },
  (effect, command) =>
    effect.pipe(
      Effect.mapError((error) =>
        error instanceof Failure ? error : fail(`Could not start the command: ${command[0] ?? ""}`),
      ),
    ),
)

export * as Bw from "./bw.js"
