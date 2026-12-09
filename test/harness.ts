import { BunServices } from "@effect/platform-bun"
import { Effect, type FileSystem, type Path } from "effect"
import type { ChildProcessSpawner } from "effect/process"
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs"
import { tmpdir } from "node:os"
import { delimiter, join } from "node:path"
import { fileURLToPath } from "node:url"
import { Bw } from "../src/bw.js"

// Every test talks to the fake bw in test/fixtures/bin, never to a real vault or Keychain.
// On Windows, PATH lookup finds its bw.cmd launcher instead of the extensionless script.
const fixtureBin = fileURLToPath(new URL("./fixtures/bin", import.meta.url))
export const cli = fileURLToPath(new URL("../bin/botwarden", import.meta.url))
export const echo = fileURLToPath(new URL("./fixtures/echo.js", import.meta.url))

process.env.BOTWARDEN_ORIGINAL_PATH ??= process.env.PATH ?? ""
export const fakePath = `${fixtureBin}${delimiter}${process.env.BOTWARDEN_ORIGINAL_PATH}`
process.env.PATH = fakePath
delete process.env.BW_SESSION

export const SESSION = "session-1"
export const MASTER_PASSWORD = "master-SECRET-password"

export const ids = {
  github: "11111111-1111-4111-8111-111111111111",
  openai: "22222222-2222-4222-8222-222222222222",
  notes: "33333333-3333-4333-8333-333333333333",
  database: "44444444-4444-4444-8444-444444444444",
  passkey: "55555555-5555-4555-8555-555555555555",
  duplicateA: "66666666-6666-4666-8666-666666666666",
  duplicateB: "77777777-7777-4777-8777-777777777777",
  twins: "88888888-8888-4888-8888-888888888888",
  workFolder: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  acme: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  infra: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
}

const login = (id: string, name: string, login: Record<string, unknown>, rest: Record<string, unknown> = {}) => ({
  object: "item",
  id,
  name,
  type: 1,
  folderId: null,
  organizationId: null,
  collectionIds: [],
  notes: null,
  favorite: false,
  reprompt: 0,
  fields: [],
  creationDate: "2024-03-01T10:00:00.000Z",
  revisionDate: "2025-01-15T10:00:00.000Z",
  login: { username: null, password: null, totp: null, uris: [], passwordRevisionDate: null, ...login },
  ...rest,
})

const note = (id: string, name: string, rest: Record<string, unknown> = {}) => ({
  object: "item",
  id,
  name,
  type: 2,
  folderId: null,
  organizationId: null,
  collectionIds: [],
  notes: null,
  favorite: false,
  reprompt: 0,
  fields: [],
  secureNote: { type: 0 },
  creationDate: "2024-03-01T10:00:00.000Z",
  revisionDate: "2025-01-15T10:00:00.000Z",
  ...rest,
})

// Every secret value contains "SECRET", so a test can assert that none of them leaked.
const defaultItems = () => [
  login(
    ids.github,
    "GitHub",
    {
      username: "octo-SECRET-user",
      password: "gh-pass-SECRET-1",
      totp: "JBSWY3DPEHPK3PXP-SECRET",
      uris: [{ match: null, uri: "https://github.com/login?return_to=SECRET-query" }],
    },
    {
      folderId: ids.workFolder,
      fields: [
        { name: "recovery", value: "gh-recovery-SECRET-2", type: 1 },
        { name: "plan", value: "pro-SECRET-plan", type: 0 },
      ],
    },
  ),
  note(ids.openai, "OpenAI API Key", {
    notes: "rotation-SECRET-note",
    fields: [{ name: "credential", value: "sk-openai-SECRET-3", type: 1 }],
  }),
  note(ids.notes, "Deploy Notes", { notes: "note-body-SECRET-4" }),
  login(
    ids.database,
    "Database Admin",
    {
      username: "admin-SECRET-user",
      password: "db-pass-SECRET-5",
      passwordRevisionDate: "2015-06-01T10:00:00.000Z",
      uris: [{ match: null, uri: "https://db.example.com/reset?token=SECRET-token" }],
    },
    { organizationId: ids.acme, collectionIds: [ids.infra] },
  ),
  login(ids.passkey, "Passkey Site", { password: "pk-pass-SECRET-6", fido2Credentials: [{ credentialId: "x" }] }),
  login(ids.duplicateA, "Duplicate", { password: "dup-SECRET-7" }),
  login(ids.duplicateB, "duplicate ", { password: "dup-SECRET-8" }),
  login(
    ids.twins,
    "Twin Fields",
    {},
    {
      fields: [
        { name: "token", value: "twin-SECRET-9", type: 1 },
        { name: "token", value: "twin-SECRET-10", type: 1 },
      ],
    },
  ),
]

export interface Call {
  readonly argv: ReadonlyArray<string>
  readonly session: string | null
}

export interface FakeVault {
  readonly directory: string
  readonly env: Record<string, string>
  readonly state: () => any
  readonly update: (change: (state: any) => void) => void
  readonly calls: () => ReadonlyArray<Call>
  readonly log: () => string
}

// A fresh vault per test, selected through the environment the fake bw inherits.
export const fakeVault = (change: (state: any) => void = () => {}): FakeVault => {
  const directory = mkdtempSync(join(tmpdir(), "botwarden-test-"))
  const statePath = join(directory, "state.json")
  const logPath = join(directory, "calls.log")
  const state = {
    loggedIn: true,
    session: SESSION,
    masterPassword: MASTER_PASSWORD,
    counter: 1,
    lastSync: "2026-11-16T09:00:00.000Z",
    faults: {},
    items: defaultItems(),
    folders: [
      { object: "folder", id: null, name: "No Folder" },
      { object: "folder", id: ids.workFolder, name: "Work" },
    ],
    organizations: [{ object: "organization", id: ids.acme, name: "Acme" }],
    collections: [{ object: "collection", id: ids.infra, organizationId: ids.acme, name: "Infra" }],
  }
  change(state)
  writeFileSync(statePath, JSON.stringify(state))
  process.env.FAKE_BW_STATE = statePath
  process.env.FAKE_BW_LOG = logPath
  const read = () => JSON.parse(readFileSync(statePath, "utf8"))
  const log = () => (existsSync(logPath) ? readFileSync(logPath, "utf8") : "")
  return {
    directory,
    env: { FAKE_BW_STATE: statePath, FAKE_BW_LOG: logPath },
    state: read,
    update: (apply) => {
      const current = read()
      apply(current)
      writeFileSync(statePath, JSON.stringify(current))
    },
    calls: () =>
      log()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as Call),
    log,
  }
}

type Services = Bw.Credentials | FileSystem.FileSystem | Path.Path | ChildProcessSpawner.ChildProcessSpawner

// Runs an effect against the fake vault with the given session key.
// `null` means no session at all. (An explicit `undefined` would select the default.)
export const run = <A, E>(effect: Effect.Effect<A, E, Services>, session: string | null = SESSION) =>
  Effect.runPromise(
    effect.pipe(Bw.withCredentials(session === null ? {} : { BW_SESSION: session }), Effect.provide(BunServices.layer)),
  )

// The failure message of an effect that is expected to fail.
export const failure = <A, E extends { readonly message: string }>(
  effect: Effect.Effect<A, E, Services>,
  session: string | null = SESSION,
) => run(Effect.flip(effect).pipe(Effect.map((error) => error.message)), session)

export interface CliResult {
  readonly stdout: string
  readonly stderr: string
  readonly exitCode: number
}

// Runs the real CLI entry point as a subprocess. A session key in the environment
// keeps it away from the real macOS Keychain.
export const runCli = async (
  vault: FakeVault,
  args: ReadonlyArray<string>,
  options: {
    readonly stdin?: string
    readonly session?: string
    readonly cwd?: string
    readonly env?: Record<string, string>
  } = {},
): Promise<CliResult> => {
  // Windows names the variable `Path`; drop every spelling so the child sees exactly one.
  const inherited = Object.fromEntries(Object.entries(process.env).filter(([name]) => name.toUpperCase() !== "PATH"))
  const child = Bun.spawn(["bun", cli, ...args], {
    cwd: options.cwd ?? vault.directory,
    env: {
      ...inherited,
      ...vault.env,
      // Never show a real unlock dialog from a test.
      BOTWARDEN_PROMPT: "never",
      ...options.env,
      PATH: fakePath,
      BW_SESSION: options.session ?? SESSION,
    },
    stdin: options.stdin === undefined ? "ignore" : new TextEncoder().encode(options.stdin),
    stdout: "pipe",
    stderr: "pipe",
  })
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ])
  return { stdout, stderr, exitCode }
}
