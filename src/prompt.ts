import { Context, Effect, Layer, Option, Redacted } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { Bw } from "./bw.js"
import macDialog from "./unlock.jxa" with { type: "text" }
import windowsDialog from "./unlock.win.ps1" with { type: "text" }

// When a command finds the vault locked, botwarden asks the user for the master password in a
// native dialog instead of failing, the way 1Password's app approves 2password. The password goes
// from the dialog to botwarden to `bw unlock`, and never to the agent: nothing here prints it.

export interface Request {
  // The botwarden subcommand that needs the vault, so the user knows what is asking.
  readonly command: string
  // The folder it runs in, usually the agent's project.
  readonly folder: string
  // The previous password was not accepted.
  readonly retry: boolean
}

export type Answer =
  | { readonly _tag: "Password"; readonly password: Redacted.Redacted<string> }
  // Cancelled, dismissed, or timed out. Final for this command.
  | { readonly _tag: "Declined" }
  // No dialog could be shown, for example over SSH. The command falls back to asking for `botwarden unlock`.
  | { readonly _tag: "Unavailable" }

export type Kind = "macos-dialog" | "windows-dialog" | "zenity" | "kdialog" | "disabled" | "unavailable"

export class UnlockPrompt extends Context.Service<
  UnlockPrompt,
  {
    readonly kind: Kind
    // Absent when no dialog can be shown on this machine.
    readonly ask: ((request: Request) => Effect.Effect<Answer, Bw.Failure>) | undefined
  }
>()("botwarden/Prompt") {}

// A command never waits on a forgotten dialog for longer than this.
export const TIMEOUT_SECONDS = 120

// Which dialog this machine can show. Never shows one, so doctor can report it.
export const detect = (env: Record<string, string | undefined> = process.env): Kind => {
  if (env.BOTWARDEN_PROMPT === "never" || env.CI) return "disabled"
  if (process.platform === "darwin") return "macos-dialog"
  if (Bw.windows) return "windows-dialog"
  if (!env.DISPLAY && !env.WAYLAND_DISPLAY) return "unavailable"
  if (Bw.which("zenity") !== null) return "zenity"
  if (Bw.which("kdialog") !== null) return "kdialog"
  return "unavailable"
}

// What the dialog says: a short title, and a detail naming the command and folder that asked.
export const message = (request: Request) => {
  const asking = `\u201Cbotwarden ${request.command}\u201D in ${request.folder}`
  return request.retry
    ? {
        title: "Incorrect master password",
        detail: `Try again to let ${asking} use your vault, or cancel to stop it.`,
      }
    : {
        title: "Unlock Bitwarden for an agent",
        detail: [
          `${asking} needs your vault. The agent never sees your master password.`,
          "",
          "The vault stays unlocked until you run \u201Cbotwarden lock\u201D.",
        ].join("\n"),
      }
}

const declined: Answer = { _tag: "Declined" }
const unavailable: Answer = { _tag: "Unavailable" }
const password = (value: string): Answer =>
  value === "" ? declined : { _tag: "Password", password: Redacted.make(value) }

// The macOS and Windows helpers print "ok:<password>" or "cancel". Anything else, or a failed helper,
// means no dialog could be shown. One trailing line ending is the helper's, never the password's.
export const parseHelper = (stdout: string, exitCode: number): Answer => {
  if (exitCode !== 0) return unavailable
  // The helpers write UTF-8 without a byte-order mark; drop one anyway rather than misread the answer.
  const text = stdout.replace(/^\uFEFF/, "").replace(/\r?\n$/, "")
  if (text === "cancel") return declined
  return text.startsWith("ok:") ? password(text.slice(3)) : unavailable
}

// zenity and kdialog print the password and exit 0, or exit 1 on cancel (zenity: 5 on timeout).
export const parseDesktop = (stdout: string, exitCode: number): Answer =>
  exitCode === 0 ? password(stdout.replace(/\r?\n$/, "")) : exitCode === 1 || exitCode === 5 ? declined : unavailable

// zenity renders --text as Pango markup.
const markup = (text: string) => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")

const dialog = (kind: Kind, request: Request) => {
  const { title, detail } = message(request)
  const quiet = { stdin: "ignore", stderr: "ignore" } as const
  switch (kind) {
    case "macos-dialog":
      return {
        command: ChildProcess.make("osascript", ["-l", "JavaScript", "-e", macDialog, title, detail], quiet),
        parse: parseHelper,
      }
    case "windows-dialog":
      return {
        command: ChildProcess.make(
          Bw.program("powershell"),
          [
            "-NoProfile",
            "-NonInteractive",
            "-Sta",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            Bw.powershellCommand(windowsDialog, []),
          ],
          {
            ...quiet,
            env: { BOTWARDEN_PROMPT_TITLE: title, BOTWARDEN_PROMPT_DETAIL: detail },
            extendEnv: true,
          },
        ),
        parse: parseHelper,
      }
    case "zenity":
      return {
        command: ChildProcess.make(
          "zenity",
          ["--entry", "--hide-text", "--title=Unlock Bitwarden", `--text=<b>${markup(title)}</b>\n\n${markup(detail)}`],
          quiet,
        ),
        parse: parseDesktop,
      }
    case "kdialog":
      return {
        command: ChildProcess.make(
          "kdialog",
          ["--title", "Unlock Bitwarden", "--password", `${title}\n\n${detail}`],
          quiet,
        ),
        parse: parseDesktop,
      }
    default:
      return undefined
  }
}

export const native = (kind: Kind = detect()) =>
  Effect.gen(function* () {
    const context = yield* Effect.context<ChildProcessSpawner.ChildProcessSpawner>()
    const ask = (request: Request) =>
      Effect.gen(function* () {
        const shown = dialog(kind, request)
        if (shown === undefined) return unavailable
        // Every dialog gives up after the same time; stopping its helper closes it.
        const finished = yield* Bw.collect(shown.command).pipe(Effect.timeoutOption(`${TIMEOUT_SECONDS} seconds`))
        if (Option.isNone(finished)) return declined
        return shown.parse(finished.value.stdout, finished.value.exitCode)
      }).pipe(
        // A dialog that cannot start is the same as no dialog: fall back to `botwarden unlock`.
        Effect.catch(() => Effect.succeed(unavailable)),
        Effect.provideContext(context),
      )
    const showable = kind !== "disabled" && kind !== "unavailable"
    return UnlockPrompt.of({ kind, ask: showable ? ask : undefined })
  })

export const layer = Layer.effect(UnlockPrompt)(native())

// For tests and for places that must never show a dialog.
export const none = UnlockPrompt.of({ kind: "disabled", ask: undefined })

export * as Prompt from "./prompt.js"
