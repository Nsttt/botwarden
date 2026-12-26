import { Effect, Option, Stream } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { Bw } from "./bw.js"
import macDialog from "./unlock.jxa" with { type: "text" }

// Shows a dialog on another Mac of the user's, over the SSH they already have. Nothing is installed
// there: the dialog's script is sent along, as a fixed command. What the dialog says comes from an
// untrusted folder name, so it travels on stdin as data and is never part of that command.

export interface Shown {
  readonly title: string
  readonly detail: string
  readonly mode: "unlock" | "approve"
}

export type Outcome =
  // The dialog's last word, for the caller to parse.
  | { readonly _tag: "Answered"; readonly text: string }
  // The dialog was up and nobody answered it.
  | { readonly _tag: "TimedOut" }
  // No connection, a lost one, or no desktop to show a dialog on.
  | { readonly _tag: "Unreachable" }

const unreachable: Outcome = { _tag: "Unreachable" }

// A host name or an alias from the user's SSH configuration, with an optional user name. Never something
// ssh could take for an option. Ports, keys, and jump hosts belong in the SSH configuration.
const computer = /^(?:[A-Za-z0-9_][A-Za-z0-9._-]*@)?[A-Za-z0-9][A-Za-z0-9._-]*$/
export const isComputer = (name: string) => name.length <= 255 && computer.test(name)

// By its full path: a program planted on PATH must not decide who answers.
export const SSH = "/usr/bin/ssh"

// These win over the user's SSH configuration.
const options = [
  // Never ask anything, such as a passphrase or whether to trust a new host key.
  "BatchMode=yes",
  "StrictHostKeyChecking=yes",
  "UpdateHostKeys=no",
  // A shared connection would skip the host key check and could outlive this one.
  "ControlMaster=no",
  "ControlPath=none",
  "ForwardAgent=no",
  "ForwardX11=no",
  "ClearAllForwardings=yes",
  "PermitLocalCommand=no",
  "RemoteCommand=none",
  "ConnectTimeout=10",
  // Notice a lost connection within 15 seconds.
  "ServerAliveInterval=5",
  "ServerAliveCountMax=3",
]

// One line, in single quotes, of characters no login shell reinterprets there. Base64 has none either.
const command = (() => {
  const script = Buffer.from(macDialog, "utf8").toString("base64")
  const decoded = `$.NSString.alloc.initWithDataEncoding($.NSData.alloc.initWithBase64EncodedStringOptions("${script}",0),4)`
  return `exec /usr/bin/osascript -l JavaScript -e 'ObjC.import("Foundation");eval(ObjC.unwrap(${decoded}))' remote`
})()

export const sshArguments = (on: string) => ["-T", ...options.flatMap((option) => ["-o", option]), "--", on, command]

// The other computer closes the dialog when stdin ends or stays quiet, so keep it open and send an
// empty line now and then. The connection may drop without either side being told.
const HEARTBEAT = "5 seconds"

const converse = (ssh: string, on: string, request: Shown | { readonly mode: "check" }, seconds: number) =>
  Effect.gen(function* () {
    if (!isComputer(on)) return unreachable
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    const line = `${Buffer.from(JSON.stringify(request), "utf8").toString("base64")}\n`
    const handle = yield* spawner.spawn(
      ChildProcess.make(ssh, sshArguments(on), {
        // An SSH configuration can send environment variables along. Never the vault's.
        env: Bw.withoutBitwarden,
        extendEnv: true,
        stdin: Stream.make(line).pipe(
          Stream.concat(Stream.tick(HEARTBEAT).pipe(Stream.map(() => "\n"))),
          Stream.encodeText,
        ),
        stderr: "ignore",
      }),
    )
    let stdout = ""
    const finished = yield* Effect.all(
      [
        Stream.runForEach(Stream.decodeText(handle.stdout), (text) =>
          Effect.sync(() => {
            stdout += text
          }),
        ),
        handle.exitCode,
      ],
      { concurrency: "unbounded" },
    ).pipe(Effect.timeoutOption(`${seconds} seconds`))
    // A login shell may print something of its own first, so look at the end.
    const lines = stdout.split("\n")
    const ready = lines.indexOf("ready")
    if (ready === -1) return unreachable
    if (Option.isNone(finished)) return { _tag: "TimedOut" } as const
    const [, exitCode] = finished.value
    if (Number(exitCode) !== 0) return unreachable
    return { _tag: "Answered", text: lines.slice(ready + 1, -1).join("\n") } as const
  }).pipe(
    // Ends ssh, which closes the dialog there.
    Effect.scoped,
    Effect.catch(() => Effect.succeed(unreachable)),
  )

export const show = (
  on: string,
  request: Shown,
  seconds: number,
  ssh = SSH,
): Effect.Effect<Outcome, never, ChildProcessSpawner.ChildProcessSpawner> => converse(ssh, on, request, seconds)

// Whether a dialog could be shown there. Shows nothing.
export const reachable = (on: string, ssh = SSH) =>
  converse(ssh, on, { mode: "check" }, 30).pipe(Effect.map((outcome) => outcome._tag === "Answered"))

export * as Remote from "./remote.js"
