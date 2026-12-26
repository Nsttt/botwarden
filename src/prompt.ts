import { Context, Effect, Layer, Option, Redacted } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { hostname } from "node:os"
import { Bw } from "./bw.js"
import { Remote } from "./remote.js"
import macDialog from "./unlock.jxa" with { type: "text" }
import windowsDialog from "./unlock.win.ps1" with { type: "text" }

// Approval returns a choice. Only the separate unlock dialog accepts a master
// password, which goes through Botwarden to `bw unlock` and never to the agent.

export interface AccessRequest {
  // The botwarden subcommand that needs the vault, so the user knows what is asking.
  readonly command: string
  // The folder it runs in, usually the agent's project.
  readonly folder: string
  // Another computer of the user's that shows the dialog. Absent means this one.
  readonly on?: string | undefined
}

export interface Request extends AccessRequest {
  // The previous password was not accepted.
  readonly retry: boolean
}

export type Answer =
  | { readonly _tag: "Password"; readonly password: Redacted.Redacted<string> }
  // Cancelled or dismissed. Final for this command, like the next two.
  | { readonly _tag: "Declined" }
  | { readonly _tag: "TimedOut" }
  // The other computer could not be reached or could not show the dialog, or the connection was lost.
  | { readonly _tag: "Unreachable" }
  // No dialog could be shown, for example over SSH. The command falls back to asking for `botwarden unlock`.
  | { readonly _tag: "Unavailable" }

export type Approval = "once" | "session" | "denied" | "timeout" | "unreachable" | "unavailable"

// The answer to a yes-or-no question on this computer.
export type Consent = "yes" | "denied" | "timeout" | "unavailable"

export type Kind = "macos-dialog" | "windows-dialog" | "zenity" | "kdialog" | "disabled" | "unavailable"

export class UnlockPrompt extends Context.Service<
  UnlockPrompt,
  {
    readonly kind: Kind
    // Absent when no dialog can be shown on this machine.
    readonly approve: ((request: AccessRequest) => Effect.Effect<Approval, Bw.Failure>) | undefined
    readonly ask: ((request: Request) => Effect.Effect<Answer, Bw.Failure>) | undefined
    // Asks here whether dialogs may move, whichever computer shows them now. macOS only.
    readonly choose: ((question: Message) => Effect.Effect<Consent, Bw.Failure>) | undefined
  }
>()("botwarden/Prompt") {}

// How output names this computer as the place dialogs appear. The space keeps it from being a host name.
export const HERE = "this computer"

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

export interface Message {
  readonly title: string
  readonly detail: string
}

// Folder names can contain line breaks and direction overrides. Keep the dialog's instructions distinct.
const displayFolder = (folder: string) => folder.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "�")

// `from` names this computer when another one shows the dialog.
export const approvalMessage = ({ command, folder }: AccessRequest, from?: string): Message => ({
  title: "Allow Botwarden to access your vault?",
  detail: `${from === undefined ? "" : `Computer: ${displayFolder(from)}\n`}Command: botwarden ${command}\nFolder: ${displayFolder(folder)}\n\nAllow once covers this command. Allow for session covers all Botwarden commands in this folder until you lock or replace the session.`,
})

export const parseApproval = (stdout: string, exitCode: number): Approval => {
  if (exitCode !== 0) return "unavailable"
  const text = Bw.withoutLineEnding(stdout)
  if (text === "once" || text === "session") return text
  return text === "cancel" ? "denied" : "unavailable"
}

// What the dialog says: a short title, and a detail naming the command and folder that asked.
export const message = (request: Request, from?: string): Message => {
  const where = from === undefined ? "" : ` on ${displayFolder(from)}`
  const asking = `\u201Cbotwarden ${request.command}\u201D in ${displayFolder(request.folder)}${where}`
  return request.retry
    ? {
        title: "Incorrect master password",
        detail: `Try again to let ${asking} use your vault, or cancel to stop it.`,
      }
    : { title: "Unlock Bitwarden for an agent", detail: `${asking} needs your vault.` }
}

export const parseConsent = (stdout: string, exitCode: number): Consent => {
  if (exitCode !== 0) return "unavailable"
  const text = Bw.withoutLineEnding(stdout)
  return text === "yes" ? "yes" : text === "cancel" ? "denied" : "unavailable"
}

const declined: Answer = { _tag: "Declined" }
const timedOut: Answer = { _tag: "TimedOut" }
const unreachable: Answer = { _tag: "Unreachable" }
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
  exitCode === 0
    ? password(stdout.replace(/\r?\n$/, ""))
    : exitCode === 1
      ? declined
      : exitCode === 5
        ? timedOut
        : unavailable

// zenity renders --text as Pango markup.
const markup = (text: string) => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")

const desktop = (kind: Kind, { title, detail }: Message, mode: "unlock" | "approve" | "choose") => {
  const quiet = { stdin: "ignore", stderr: "ignore" } as const
  switch (kind) {
    case "macos-dialog":
      return {
        command: ChildProcess.make(
          "/usr/bin/osascript",
          ["-l", "JavaScript", "-e", macDialog, title, detail, mode],
          quiet,
        ),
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
            env: { BOTWARDEN_PROMPT_MODE: mode, BOTWARDEN_PROMPT_TITLE: title, BOTWARDEN_PROMPT_DETAIL: detail },
            extendEnv: true,
          },
        ),
      }
    default:
      return undefined
  }
}

const dialog = (kind: Kind, request: Request) => {
  const { title, detail } = message(request)
  const quiet = { stdin: "ignore", stderr: "ignore" } as const
  switch (kind) {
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
    default: {
      const shown = desktop(kind, { title, detail }, "unlock")
      return shown && { ...shown, parse: parseHelper }
    }
  }
}

// What another computer answered, read by the same rules as a local dialog. An answer that is not one
// of the expected ones is a failure there, never an approval.
const approvalThere = (outcome: Remote.Outcome): Approval => {
  if (outcome._tag === "TimedOut") return "timeout"
  const approval = outcome._tag === "Answered" ? parseApproval(outcome.text, 0) : "unavailable"
  return approval === "unavailable" ? "unreachable" : approval
}

const answerThere = (outcome: Remote.Outcome): Answer => {
  if (outcome._tag === "TimedOut") return timedOut
  const answer = outcome._tag === "Answered" ? parseHelper(outcome.text, 0) : unavailable
  return answer._tag === "Unavailable" ? unreachable : answer
}

// `ssh` is a parameter for tests only. No environment variable or flag may choose it.
export const native = (kind: Kind = detect(), ssh = Remote.SSH, seconds = TIMEOUT_SECONDS) =>
  Effect.gen(function* () {
    const context = yield* Effect.context<ChildProcessSpawner.ChildProcessSpawner>()
    const show = <A>(
      shown: { command: ChildProcess.Command; parse: (stdout: string, exitCode: number) => A } | undefined,
      timeout: A,
      missing: A,
    ) =>
      Effect.gen(function* () {
        if (shown === undefined) return missing
        const finished = yield* Bw.collect(shown.command).pipe(Effect.timeoutOption(`${seconds} seconds`))
        if (Option.isNone(finished)) return timeout
        return shown.parse(finished.value.stdout, finished.value.exitCode)
      }).pipe(
        Effect.catch(() => Effect.succeed(missing)),
        Effect.provideContext(context),
      )
    const there = (on: string, shown: Remote.Shown) =>
      Remote.show(on, shown, seconds, ssh).pipe(Effect.provideContext(context))
    const approve = (request: AccessRequest) => {
      if (request.on !== undefined) {
        return there(request.on, { ...approvalMessage(request, hostname()), mode: "approve" }).pipe(
          Effect.map(approvalThere),
        )
      }
      const shown = desktop(kind, approvalMessage(request), "approve")
      return show<Approval>(shown && { ...shown, parse: parseApproval }, "timeout", "unavailable")
    }
    const ask = (request: Request) =>
      request.on !== undefined
        ? there(request.on, { ...message(request, hostname()), mode: "unlock" }).pipe(Effect.map(answerThere))
        : show(dialog(kind, request), timedOut, unavailable)
    const choose = (question: Message) => {
      const shown = desktop(kind, question, "choose")
      return show<Consent>(shown && { ...shown, parse: parseConsent }, "timeout", "unavailable")
    }
    const showable = kind !== "disabled" && kind !== "unavailable"
    return UnlockPrompt.of({
      kind,
      ask: showable ? ask : undefined,
      approve: kind === "macos-dialog" || kind === "windows-dialog" ? approve : undefined,
      choose: kind === "macos-dialog" ? choose : undefined,
    })
  })

export const layer = Layer.effect(UnlockPrompt)(native())

// For tests and for places that must never show a dialog.
export const none = UnlockPrompt.of({ kind: "disabled", ask: undefined, approve: undefined, choose: undefined })

export * as Prompt from "./prompt.js"
