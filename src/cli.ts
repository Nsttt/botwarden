import { BunServices } from "@effect/platform-bun"
import { Console, Effect, Layer, Option } from "effect"
import { Argument, Command, Flag } from "effect/cli"
import packageJson from "../package.json" with { type: "json" }
import { decodeTrailingArguments, normalizeTrailingArguments } from "./arguments.js"
import { Bw } from "./bw.js"
import { Computer } from "./computer.js"
import { Create } from "./create.js"
import { Discover } from "./discover.js"
import { Doctor } from "./doctor.js"
import { Env, parseAssignment } from "./env.js"
import { Password } from "./password.js"
import { Prompt } from "./prompt.js"
import { Session } from "./session.js"

const print = (value: unknown) => Console.log(JSON.stringify(value, null, 2))
const fail = (message: string) => Effect.fail(Bw.fail(message))

const toggle = (name: string) => Flag.Boolean(name).pipe(Flag.withDefault(false))
const optional = <A>(flag: Flag.Flag<A>) => flag.pipe(Flag.optional, Flag.map(Option.getOrUndefined))

// Bitwarden files items by folder, organization, and collection. Each takes a name or an ID.
const scopeFlags = {
  folder: optional(Flag.String("folder")).pipe(Flag.withDescription("Limit to a folder (name or ID)")),
  organization: optional(Flag.String("organization")).pipe(
    Flag.withDescription("Limit to an organization (name or ID)"),
  ),
  collection: optional(Flag.String("collection")).pipe(Flag.withDescription("Limit to a collection (name or ID)")),
}

const sourceFlags = {
  clipboard: toggle("clipboard").pipe(
    Flag.withDescription("Read the macOS or Windows clipboard without printing or clearing it"),
  ),
  stdin: toggle("stdin").pipe(Flag.withDescription("Read piped stdin, never an argument")),
}
const source = ({ clipboard, stdin }: { readonly clipboard: boolean; readonly stdin: boolean }) =>
  clipboard === stdin
    ? fail("Choose exactly one of --clipboard or --stdin")
    : Effect.succeed<Bw.Source>(clipboard ? "clipboard" : "stdin")

// Assignments are validated here rather than by the flag parser, which would print a
// rejected value back. A secret pasted where a reference belongs must not be echoed.
const assignments = (values: ReadonlyArray<string>) =>
  Effect.try({
    try: () => values.map(parseAssignment),
    catch: (error) => Bw.fail(error instanceof Error ? error.message : "Invalid assignment"),
  })
const trailingCommand = Argument.String("command").pipe(Argument.atLeast(1))
const exitWith = (code: number) =>
  Effect.sync(() => {
    process.exitCode = code
  })

// Only label the operation selected by the parser. Never copy arbitrary arguments
// (including credentials, references or the child command) into a dialog.
const access =
  (command: string) =>
  <Name extends string, Input, ContextInput, E, R>(cmd: Command.Command<Name, Input, ContextInput, E, R>) =>
    Command.provideEffect(cmd, Bw.Credentials, Session.credentials(command))

// Discovery: metadata and bw:// references, never values.

const find = Command.make(
  "find",
  {
    queries: Argument.String("query").pipe(
      Argument.atLeast(1),
      Argument.withDescription("One or more title queries; quote queries containing spaces"),
    ),
    ...scopeFlags,
  },
  ({ queries, ...scope }) => Discover.find(queries, scope).pipe(Effect.flatMap(print)),
).pipe(access("find"), Command.withDescription("Find secret references without revealing values"))

const inventory = Command.make("inventory", scopeFlags, (scope) =>
  Discover.inventory(scope).pipe(Effect.flatMap((items) => print({ items }))),
).pipe(access("inventory"), Command.withDescription("List audit-safe item metadata without revealing values"))

const audit = Command.make("audit", scopeFlags, (scope) => Discover.audit(scope).pipe(Effect.flatMap(print))).pipe(
  access("audit"),
  Command.withDescription("Report organization issues without revealing values"),
)

// Writes: private input in, verified receipt out.

const createApiCredential = Command.make(
  "api-credential",
  {
    title: Flag.String("title").pipe(Flag.withDescription("Non-secret item title, e.g. Example API Key")),
    folder: optional(Flag.String("folder")).pipe(Flag.withDescription("Optional destination folder (name or ID)")),
    organization: optional(Flag.String("organization")).pipe(
      Flag.withDescription("Create in an organization (name or ID); requires --collection"),
    ),
    collection: optional(Flag.String("collection")).pipe(
      Flag.withDescription("Organization collection for the item (name or ID)"),
    ),
    ...sourceFlags,
    url: optional(Flag.String("url")).pipe(Flag.withDescription("Optional non-secret website URL")),
    notes: optional(Flag.String("notes")).pipe(Flag.withDescription("Optional non-secret operational notes")),
  },
  ({ clipboard, stdin, ...destination }) =>
    Effect.gen(function* () {
      yield* print(yield* Create.apiCredential(destination, yield* source({ clipboard, stdin })))
    }),
).pipe(
  access("create api-credential"),
  Command.withDescription("Create and verify an API credential without revealing its value"),
)

const create = Command.make("create").pipe(
  Command.withDescription("Create a new credential from private input"),
  Command.withSubcommands([createApiCredential]),
)

const password = Command.make(
  "password",
  {
    item: Argument.String("item").pipe(Argument.withDescription("Item ID, or a title that matches exactly one item")),
    ...sourceFlags,
    apply: toggle("apply").pipe(Flag.withDescription("Update and verify; otherwise only compare")),
  },
  ({ clipboard, stdin, ...options }) =>
    Effect.gen(function* () {
      yield* print(yield* Password.password({ ...options, source: yield* source({ clipboard, stdin }) }))
    }),
).pipe(
  Command.provideEffect(Bw.Credentials, ({ apply }) => Session.credentials(apply ? "password --apply" : "password")),
  Command.withDescription("Compare or update a Login password from private input without revealing it"),
)

// Consumption: values go to a process or file, not to the conversation.

const read = Command.make("read", { reference: Argument.String("reference") }, ({ reference }) =>
  Env.read(reference).pipe(Effect.flatMap((value) => Effect.sync(() => process.stdout.write(value)))),
).pipe(access("read"), Command.withDescription("Explicitly write one secret value to stdout"))

const run = Command.make(
  "run",
  {
    env: Flag.String("env").pipe(Flag.atLeast(1), Flag.withDescription("NAME=bw://reference; repeat for each secret")),
    command: trailingCommand,
  },
  ({ env, command }) =>
    assignments(env).pipe(
      Effect.flatMap((parsed) => Env.run(parsed, decodeTrailingArguments(command))),
      Effect.flatMap(exitWith),
    ),
).pipe(access("run"), Command.withDescription("Run a command with secret references injected"))

const envWrite = Command.make(
  "write",
  {
    file: Argument.String("file"),
    assignment: Argument.String("assignment").pipe(
      Argument.atLeast(1),
      Argument.withDescription("NAME=bw://reference; one per variable"),
    ),
  },
  ({ file, assignment }) => assignments(assignment).pipe(Effect.flatMap((parsed) => Env.write(file, parsed))),
).pipe(Command.withDescription("Replace an env file with secret references"))

const envResolve = Command.make(
  "resolve",
  {
    file: Argument.String("file"),
    output: optional(Flag.String("output")),
    inPlace: toggle("in-place"),
  },
  ({ file, output, inPlace }) =>
    inPlace === (output !== undefined)
      ? fail("Choose exactly one of --output or --in-place")
      : Env.resolveFile(file, output ?? file),
).pipe(access("env resolve"), Command.withDescription("Materialize secret references into a plaintext env file"))

const envRun = Command.make("run", { file: Argument.String("file"), command: trailingCommand }, ({ file, command }) =>
  Env.runFile(file, decodeTrailingArguments(command)).pipe(Effect.flatMap(exitWith)),
).pipe(access("env run"), Command.withDescription("Run a command from a reference-based env file"))

const env = Command.make("env").pipe(
  Command.withDescription("Create, resolve, and use env files"),
  Command.withSubcommands([envWrite, envResolve, envRun]),
)

// Access: the user unlocks once in their own terminal; the session key is remembered
// in macOS Keychain or, on Windows, a DPAPI-encrypted file.

const unlock = Command.make(
  "unlock",
  {
    stdin: toggle("stdin").pipe(
      Flag.withDescription("Save an existing session key from a pipe instead of asking for the master password"),
    ),
  },
  ({ stdin }) => Session.unlock({ stdin, interactive: process.stdin.isTTY === true }).pipe(Effect.flatMap(print)),
).pipe(
  Command.withDescription(
    "Unlock the vault with your master password and remember the session in macOS Keychain (DPAPI on Windows); run it yourself in a terminal",
  ),
)

const lock = Command.make("lock", {}, () => Session.lock.pipe(Effect.flatMap(print))).pipe(
  Command.withDescription("Forget the saved session and lock the vault, ending unattended access"),
)

const approveOn = Command.make(
  "approve-on",
  {
    computer: Argument.String("computer").pipe(
      Argument.withDescription("SSH name of another Mac of yours, where you are logged in to the desktop"),
      Argument.optional,
      Argument.map(Option.getOrUndefined),
    ),
    thisComputer: toggle("this-computer").pipe(Flag.withDescription("Show dialogs on this computer again")),
  },
  ({ computer, thisComputer }) =>
    thisComputer === (computer !== undefined)
      ? fail("Name one computer, or use --this-computer")
      : Computer.approveOn(computer).pipe(Effect.flatMap(print)),
).pipe(
  Command.withDescription(
    "Choose the computer that shows the approval and unlock dialogs; asks you to confirm, so run it yourself in a terminal",
  ),
)

const status = Command.make("status", {}, () => Session.status.pipe(Effect.flatMap(print))).pipe(
  Command.withDescription("Report whether the vault is unlocked and where the session comes from"),
)

const sync = Command.make("sync", {}, () => Session.sync.pipe(Effect.flatMap(print))).pipe(
  access("sync"),
  Command.withDescription("Pull the latest vault from the server; other commands read the local copy"),
)

const doctor = Command.make("doctor", {}, () => Doctor.doctor(packageJson.version).pipe(Effect.flatMap(print))).pipe(
  Command.withDescription("Check the setup without unlocking or prompting; safe to paste into an issue"),
)

const root = Command.make("botwarden").pipe(
  Command.withDescription("Find, create, and use Bitwarden secrets without exposing them by default"),
  Command.withSubcommands([
    find,
    inventory,
    audit,
    create,
    password,
    read,
    run,
    env,
    unlock,
    lock,
    approveOn,
    status,
    sync,
    doctor,
  ]),
)

export const program = Command.runWith(root, { version: packageJson.version })(
  normalizeTrailingArguments(process.argv.slice(2)),
).pipe(
  Effect.provide(Layer.mergeAll(Session.layer, Prompt.layer).pipe(Layer.provideMerge(BunServices.layer))),
  Effect.catchTag("Failure", (error) => Console.error(`botwarden: ${error.message}`).pipe(Effect.andThen(exitWith(1)))),
)
