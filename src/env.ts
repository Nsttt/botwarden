import { Console, Effect, FileSystem, Path } from "effect"
import { Bw } from "./bw.js"
import { Reference } from "./reference.js"
import { Vault } from "./vault.js"

export interface Assignment {
  readonly name: string
  readonly reference: string
}

type EnvLine =
  // Blank lines, comments, and anything that is not an assignment.
  | { readonly _tag: "Literal"; readonly value: string }
  // An ordinary NAME=value line. Kept verbatim in files and passed through to commands.
  | { readonly _tag: "Plain"; readonly name: string; readonly value: string; readonly original: string }
  | { readonly _tag: "Reference"; readonly name: string; readonly reference: string }

const namePattern = /^[A-Za-z_][A-Za-z0-9_]*$/

// Messages name the variable, never its value: a secret pasted where a reference belongs must not be echoed.
export const parseAssignment = (assignment: string): Assignment => {
  const equals = assignment.indexOf("=")
  if (equals < 1) throw new Error("Expected NAME=bw://reference")
  const name = assignment.slice(0, equals)
  const reference = assignment.slice(equals + 1)
  if (!namePattern.test(name)) throw new Error("Invalid environment variable name before =")
  if (!reference.startsWith(Reference.scheme)) throw new Error(`Secret reference must start with bw://: ${name}`)
  try {
    Reference.parse(reference)
  } catch (error) {
    throw new Error(`${name}: ${error instanceof Error ? error.message : "invalid secret reference"}`, { cause: error })
  }
  return { name, reference }
}

const unquote = (value: string): string =>
  value.length >= 2 &&
  ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))
    ? value.slice(1, -1)
    : value

const parseEnv = (content: string): ReadonlyArray<EnvLine> =>
  content.split(/\r?\n/).map((original): EnvLine => {
    const trimmed = original.trim()
    if (trimmed === "" || trimmed.startsWith("#")) return { _tag: "Literal", value: original }
    const assignment = trimmed.startsWith("export ") ? trimmed.slice(7).trim() : trimmed
    const equals = assignment.indexOf("=")
    if (equals < 1) return { _tag: "Literal", value: original }
    const name = assignment.slice(0, equals).trim()
    const value = unquote(assignment.slice(equals + 1).trim())
    if (!namePattern.test(name)) return { _tag: "Literal", value: original }
    return value.startsWith(Reference.scheme)
      ? { _tag: "Reference", name, reference: value }
      : { _tag: "Plain", name, value, original }
  })

export const renderEnv = (assignments: ReadonlyArray<Assignment>): string =>
  assignments.map(({ name, reference }) => `${name}=${reference}`).join("\n") + "\n"

const quoteEnvValue = (value: string): string =>
  `"${value.replaceAll("\\", "\\\\").replaceAll('"', '\\"').replaceAll("\n", "\\n").replaceAll("\r", "\\r")}"`

// Each distinct reference is resolved once, in a single batch.
const resolveLines = <E, R>(
  lines: ReadonlyArray<EnvLine>,
  resolve: (references: ReadonlyArray<string>) => Effect.Effect<ReadonlyArray<string>, E, R>,
) =>
  Effect.gen(function* () {
    const references = [...new Set(lines.flatMap((line) => (line._tag === "Reference" ? [line.reference] : [])))]
    const resolved = yield* resolve(references)
    if (resolved.length !== references.length)
      throw new Error("Secret resolver returned an unexpected number of values")
    return new Map(references.map((reference, index) => [reference, resolved[index]!]))
  })

// `resolve` must return one value per reference, in order.
export const resolveEnv = <E, R>(
  content: string,
  resolve: (references: ReadonlyArray<string>) => Effect.Effect<ReadonlyArray<string>, E, R>,
): Effect.Effect<{ readonly content: string; readonly count: number }, E, R> =>
  Effect.gen(function* () {
    const parsed = parseEnv(content)
    const values = yield* resolveLines(parsed, resolve)
    return {
      content: parsed
        .map((line) =>
          line._tag === "Literal"
            ? line.value
            : line._tag === "Plain"
              ? line.original
              : `${line.name}=${quoteEnvValue(values.get(line.reference)!)}`,
        )
        .join("\n"),
      count: parsed.filter((line) => line._tag === "Reference").length,
    }
  })

// The environment a file describes: plain values as written, references resolved.
export const environmentOf = <E, R>(
  content: string,
  resolve: (references: ReadonlyArray<string>) => Effect.Effect<ReadonlyArray<string>, E, R>,
): Effect.Effect<Record<string, string>, E, R> =>
  Effect.gen(function* () {
    const parsed = parseEnv(content)
    const values = yield* resolveLines(parsed, resolve)
    return Object.fromEntries(
      parsed.flatMap((line): ReadonlyArray<[string, string]> =>
        line._tag === "Literal" ? [] : [[line.name, line._tag === "Plain" ? line.value : values.get(line.reference)!]],
      ),
    )
  })

export const readMany = (references: ReadonlyArray<string>) => Vault.resolve(references)

export const read = (reference: string) => readMany([reference]).pipe(Effect.map((values) => values[0] ?? ""))

const readFile = Effect.fn("Env.readFile")(function* (file: string) {
  return yield* (yield* FileSystem.FileSystem)
    .readFileString(file)
    .pipe(Effect.mapError(() => Bw.fail(`Could not read ${file}`)))
})

// Bitwarden has no `run` of its own, so botwarden resolves the references and starts the command itself.
export const run = Effect.fn("Env.run")(function* (
  assignments: ReadonlyArray<Assignment>,
  command: ReadonlyArray<string>,
) {
  const references = [...new Set(assignments.map(({ reference }) => reference))]
  const resolved = yield* readMany(references)
  const values = new Map(references.map((reference, index) => [reference, resolved[index]!]))
  return yield* Bw.exec(
    command,
    Object.fromEntries(assignments.map(({ name, reference }) => [name, values.get(reference)!])),
  )
})

export const runFile = Effect.fn("Env.runFile")(function* (file: string, command: ReadonlyArray<string>) {
  return yield* Bw.exec(command, yield* environmentOf(yield* readFile(file), readMany))
})

export const write = Effect.fn("Env.write")(function* (file: string, assignments: ReadonlyArray<Assignment>) {
  yield* (yield* FileSystem.FileSystem)
    .writeFileString(file, renderEnv(assignments))
    .pipe(Effect.mapError(() => Bw.fail(`Could not write ${file}`)))
  yield* Console.error(`Wrote ${assignments.length} secret references to ${file}`)
})

// Writes plaintext atomically with mode 0600 and warns that the result holds secrets.
export const resolveFile = Effect.fn("Env.resolveFile")(function* (file: string, target: string) {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const result = yield* resolveEnv(yield* readFile(file), readMany)
  yield* Effect.gen(function* () {
    const temporary = yield* fs.makeTempFile({ directory: path.dirname(target), prefix: `.${path.basename(target)}.` })
    yield* Effect.gen(function* () {
      yield* fs.chmod(temporary, 0o600)
      yield* fs.writeFileString(temporary, result.content, { mode: 0o600 })
      yield* fs.rename(temporary, target)
    }).pipe(Effect.ensuring(fs.remove(temporary, { force: true }).pipe(Effect.ignore)))
  }).pipe(Effect.mapError(() => Bw.fail(`Could not write ${target}; no plaintext was left behind`)))
  yield* Console.error(
    `Resolved ${result.count} secret references into ${target}; this file now contains plaintext secrets`,
  )
})

export * as Env from "./env.js"
