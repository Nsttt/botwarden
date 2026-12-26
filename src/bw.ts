import { Context, Effect, Redacted, Schema, Stream } from "effect"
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
    // Asks the user to unlock a locked vault and returns the environment to retry with, or
    // undefined when nobody can be asked. Absent where a prompt must never appear.
    readonly unlock?: Effect.Effect<Environment | undefined, Failure>
  }
>()("botwarden/Credentials") {}

export const withCredentials = (environment: Environment) =>
  Effect.provideService(Credentials, { environment: Effect.succeed(environment) })

// Bitwarden's own credentials. A command that botwarden runs for the user must never inherit them.
// BW_PASSWORD is not one bw reads by itself, but it is the conventional name for `bw unlock --passwordenv`.
export const withoutBitwarden: Environment = {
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

export const windows = process.platform === "win32"

// Looks a program up on PATH as it is now. Bun.which on its own reads the PATH the process started
// with, so it could approve one bw while the spawn, which reads the current PATH, runs another.
export const which = (name: string) => Bun.which(name, { PATH: process.env.PATH ?? "" })

// Windows looks in the current directory before PATH, so a planted bw.exe or powershell.exe in an
// untrusted repository would run instead. Resolve through PATH only, and fail closed (the spawn
// fails) when the program is missing. Elsewhere the OS already searches PATH alone.
export const program = (name: string) => (windows ? (which(name) ?? `${name}-not-found-on-PATH`) : name)

// Node refuses to start a .cmd or .bat file directly (spawn EINVAL), and npm installs bw, and npm
// itself, as one. cmd.exe re-reads a batch file's command line by its own rules (BatBadBut), and some
// characters cannot be escaped for it, so an argument holding one is refused, as Bun's own spawn does.
const batchFile = /\.(?:cmd|bat)[. ]*$/i
const batchUnsafe = /["%&|<>^\r\n]/

// The command line cmd.exe runs for a batch file: the path and every argument quoted, or undefined
// when some part holds a character cmd.exe would reinterpret.
export const batchCommandLine = (path: string, args: ReadonlyArray<string>) =>
  [path, ...args].some((part) => batchUnsafe.test(part))
    ? undefined
    : [path, ...args].map((part) => `"${part}"`).join(" ")

// How to start a program. On Windows a bare name resolves through PATH only, and a batch file runs
// through cmd.exe with the command line above, passed whole. Elsewhere the OS searches PATH itself.
export const command = (
  name: string,
  args: ReadonlyArray<string>,
  options: ChildProcess.CommandOptions = {},
): ChildProcess.Command | "missing" | "unsafe" => {
  if (!windows) return ChildProcess.make(name, args, options)
  const resolved = /[\\/]/.test(name) ? name : which(name)
  if (resolved === null) return "missing"
  if (!batchFile.test(resolved)) return ChildProcess.make(resolved, args, options)
  const line = batchCommandLine(resolved, args)
  return line === undefined ? "unsafe" : ChildProcess.make(line, [], { ...options, shell: true })
}

// Starts bw, which requireBw has already found.
const bwCommand = (args: ReadonlyArray<string>, options: ChildProcess.CommandOptions) => {
  const started = command("bw", args, options)
  return typeof started === "string"
    ? Effect.fail(fail(started === "missing" ? MISSING : "The Bitwarden CLI cannot be started safely"))
    : Effect.succeed(started)
}

const requireBw = Effect.suspend(() => (which("bw") === null ? Effect.fail(fail(MISSING)) : Effect.void))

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

// Runs a helper and returns its output and exit code, for helpers whose exit codes carry meaning.
export const collect = output

// Only fixed identifiers are spliced into a PowerShell command, never anything from a user or a vault.
const identifier = /^[A-Za-z0-9._-]+$/

// PowerShell takes an inline script with arguments only as a command string, so the script runs as
// a script block invoked with its arguments, encoded as UTF-16LE base64 to avoid any quoting.
export const powershellCommand = (script: string, args: ReadonlyArray<string>) => {
  if (!args.every((arg) => identifier.test(arg))) throw new Error("Invalid helper argument")
  const invocation = `& {\n${script}\n}${args.map((arg) => ` '${arg}'`).join("")}`
  return Buffer.from(invocation, "utf16le").toString("base64")
}

// Runs a local helper. Every failure becomes `message`; its diagnostics never escape.
export const capture = (command: ChildProcess.Command, message: string) =>
  output(command).pipe(
    Effect.filterOrFail(({ exitCode }) => exitCode === 0),
    Effect.mapBoth({ onFailure: () => fail(message), onSuccess: ({ stdout }) => stdout }),
  )

export type Source = "clipboard" | "stdin"

// Windows has no pbpaste. PowerShell writes the clipboard as UTF-8 without adding a newline.
const clipboardCommand = () =>
  windows
    ? ChildProcess.make(
        program("powershell"),
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false; $v = Get-Clipboard -Raw; if ($null -ne $v) { [Console]::Out.Write($v) }",
        ],
        { stdin: "ignore", stderr: "ignore" },
      )
    : ChildProcess.make("pbpaste", [], { stdin: "ignore", stderr: "ignore" })

// Reads a secret from the clipboard or a pipe without displaying, echoing, or clearing it.
export const privateInput = Effect.fn("privateInput")(function* (source: Source, noun: string, outcome: string) {
  if (source === "clipboard" && process.platform !== "darwin" && !windows) {
    return yield* fail(`--clipboard requires macOS or Windows; use --stdin on other platforms; ${outcome}`)
  }
  if (source === "stdin" && process.stdin.isTTY) {
    return yield* fail(`Pipe the ${noun} to --stdin; interactive input is not supported; ${outcome}`)
  }
  const message = `Could not read the ${noun} (details suppressed); ${outcome}`
  const input =
    source === "clipboard"
      ? yield* capture(clipboardCommand(), message)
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
    const credentials = yield* Credentials
    const call = (authentication: Environment) =>
      bwCommand([...args, "--nointeraction"], {
        env: { ...authentication, BW_NOINTERACTION: "true" },
        extendEnv: true,
        stdin: options.input === undefined ? "ignore" : Stream.make(new TextEncoder().encode(options.input)),
        stderr: "pipe",
      }).pipe(Effect.flatMap(output))
    let authentication = yield* credentials.environment
    let result = yield* call(authentication)
    // A locked vault refuses every command before it does anything, writes included, so after the
    // user unlocks, the call runs for the first time rather than again. This is the only retry.
    if (result.exitCode !== 0 && /vault is locked/i.test(result.stderr) && credentials.unlock !== undefined) {
      const unlocked = yield* credentials.unlock
      if (unlocked !== undefined) {
        authentication = unlocked
        result = yield* call(authentication)
      }
    }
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
      yield* bwCommand(["unlock", "--raw"], {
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

// The variable `bw unlock --passwordenv` reads. Only that one child receives it; every bw call
// already passes the session key the same way, so this adds no new exposure.
const PASSWORD_VARIABLE = "BOTWARDEN_UNLOCK_PASSWORD"

// Unlocks with a master password from the unlock dialog and returns the new session key, or
// undefined when bw rejected the password. Nothing from bw's output reaches an error.
export const unlockWithPassword = Effect.fn("unlockWithPassword")(
  function* (password: Redacted.Redacted<string>) {
    yield* requireBw
    const result = yield* output(
      yield* bwCommand(["unlock", "--passwordenv", PASSWORD_VARIABLE, "--raw", "--nointeraction"], {
        env: { BW_SESSION: undefined, BW_NOINTERACTION: "true", [PASSWORD_VARIABLE]: Redacted.value(password) },
        extendEnv: true,
        stdin: "ignore",
        stderr: "pipe",
      }),
    )
    const session = result.stdout.trim()
    if (result.exitCode === 0 && session !== "" && !/\s/.test(session)) return Redacted.make(session)
    if (/not logged in/i.test(result.stderr)) return yield* fail(LOGGED_OUT)
    if (/invalid master password/i.test(result.stderr)) return undefined
    return yield* fail("Bitwarden did not unlock the vault (details suppressed)")
  },
  Effect.mapError((error) => (error instanceof Failure ? error : fail("Failed to run the Bitwarden CLI"))),
)

// Runs the user's command attached to this terminal and returns its exit code.
// The command receives the resolved secrets and none of Bitwarden's own credentials.
export const exec = Effect.fn("exec")(
  function* (argv: ReadonlyArray<string>, env: Environment) {
    const [name, ...args] = argv
    if (name === undefined) return yield* fail("A command is required after --")
    const started = command(name, args, {
      env: { ...withoutBitwarden, ...env },
      extendEnv: true,
      stdin: "inherit",
      stdout: "inherit",
      stderr: "inherit",
    })
    if (started === "missing") return yield* fail(`Could not start the command: ${name}`)
    if (started === "unsafe") {
      return yield* fail(
        `Could not start the command: ${name}. It is a .cmd or .bat file, and Windows cannot pass it an argument containing " % & | < > or ^ safely`,
      )
    }
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    return Number(yield* spawner.exitCode(started))
  },
  (effect, argv) =>
    effect.pipe(
      Effect.mapError((error) =>
        error instanceof Failure ? error : fail(`Could not start the command: ${argv[0] ?? ""}`),
      ),
    ),
)

export * as Bw from "./bw.js"
