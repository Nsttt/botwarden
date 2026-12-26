import { Effect } from "effect"
import { createInterface } from "node:readline"
import { Bw } from "./bw.js"
import { Prompt } from "./prompt.js"
import { Remote } from "./remote.js"
import { Session } from "./session.js"

// Which computer shows the dialogs. Whoever sits there can approve access and is asked for the master
// password, so the person decides, here: in this terminal or in a dialog on this computer. There is
// deliberately no environment variable or flag that skips the question.

const { fail } = Bw

export const question = (computer: string | undefined): Prompt.Message =>
  computer === undefined
    ? {
        title: "Show Botwarden's dialogs on this computer again?",
        detail: "Approving access to your vault and unlocking it will happen here.",
      }
    : {
        title: "Show Botwarden's dialogs on another computer?",
        detail: `Computer: ${computer}\n\nWhoever uses that computer can approve access to your vault, and you will type your master password there. Allow this only if you asked for it.`,
      }

// The person's answer on this terminal. Reads one line from it, for as long as a dialog would wait.
const askInTerminal = ({ title, detail }: Prompt.Message) =>
  Effect.callback<Prompt.Consent>((resume) => {
    const terminal = createInterface({ input: process.stdin, output: process.stderr })
    let answered = false
    const answer = (consent: Prompt.Consent) => {
      if (answered) return
      answered = true
      resume(Effect.succeed(consent))
    }
    terminal.on("close", () => answer("denied"))
    terminal.question(`${title}\n${detail}\n\nType yes to allow it: `, (line) => {
      answer(line.trim().toLowerCase() === "yes" ? "yes" : "denied")
      terminal.close()
    })
    return Effect.sync(() => {
      answered = true
      terminal.close()
    })
  }).pipe(
    Effect.timeoutOrElse({
      duration: `${Prompt.TIMEOUT_SECONDS} seconds`,
      orElse: () => Effect.succeed<Prompt.Consent>("timeout"),
    }),
  )

export const UNSUPPORTED = "Showing dialogs on another computer requires macOS on both"

export interface Options {
  // Asks the person at this terminal. Absent when nobody is at one.
  readonly terminal?: ((question: Prompt.Message) => Effect.Effect<Prompt.Consent>) | undefined
  readonly reachable?: typeof Remote.reachable
}

const atTerminal = () => (process.stdin.isTTY === true && process.stderr.isTTY === true ? askInTerminal : undefined)

export const approveOn = Effect.fn("Computer.approveOn")(function* (
  computer: string | undefined,
  { terminal = atTerminal(), reachable = Remote.reachable }: Options = {},
) {
  if (computer !== undefined && !Remote.isComputer(computer)) {
    return yield* fail(
      "Name the other computer as you would for ssh: a host name or an alias from your SSH configuration, with an optional user@. Put ports and keys in the SSH configuration",
    )
  }
  const store = yield* Session.SessionStore
  const { choose } = yield* Prompt.UnlockPrompt
  if (store.setComputer === undefined) return yield* fail(UNSUPPORTED)
  const dialogsOn = computer ?? Prompt.HERE
  if ((yield* store.computer) === computer) return { dialogsOn, changed: false }
  const consent = terminal ?? choose
  const answer = consent === undefined ? "unavailable" : yield* consent(question(computer))
  if (answer === "timeout") {
    return yield* fail("Nobody confirmed within 2 minutes; nothing was changed. Do not retry on your own: ask the user")
  }
  if (answer === "denied") {
    return yield* fail("The user did not allow this; nothing was changed. Do not retry on your own")
  }
  if (answer !== "yes") {
    return yield* fail(
      "Only the user can choose where dialogs appear, and they cannot be asked here; nothing was changed. Ask them to run this in their own terminal",
    )
  }
  // Only after consent, so an agent cannot use this to connect anywhere.
  if (computer !== undefined && !(yield* reachable(computer))) {
    return yield* fail(
      "Could not show dialogs on that computer; nothing was changed. It must be a Mac you are logged in to, and `ssh` to it from here must work without asking anything: a known host key, and a key instead of a password",
    )
  }
  yield* store.setComputer(computer)
  return { dialogsOn, changed: true }
})

export * as Computer from "./computer.js"
