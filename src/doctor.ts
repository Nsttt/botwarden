import { Effect, Option, Schema } from "effect"
import { Bw } from "./bw.js"
import { Prompt } from "./prompt.js"
import { Session } from "./session.js"

const INSTALL_BW = "Install the Bitwarden CLI: https://bitwarden.com/help/cli/"
const LOG_IN = "Bitwarden is not logged in. Run `bw login`, then `botwarden unlock`, in your own terminal."
const UNLOCK =
  "No session is in the environment. Run the command you need to approve access or unlock the vault. `botwarden status` reports the session source without prompting."
const STALE_SYNC = "The local vault copy is more than a week old. Run `botwarden sync` to pick up recent changes."

const WEEK = 7 * 24 * 60 * 60 * 1000

const Status = Schema.Struct({
  status: Schema.String,
  lastSync: Schema.optionalKey(Schema.NullOr(Schema.String)),
})

// Only what is safe to paste into a public issue: versions and state, never
// the account email, server URL, or anything from the vault.
const local = (args: ReadonlyArray<string>) => {
  const started = Bw.command("bw", [...args, "--nointeraction"], {
    env: { BW_NOINTERACTION: "true" },
    extendEnv: true,
    stdin: "ignore",
    stderr: "ignore",
  })
  if (typeof started === "string") return Effect.succeed(undefined)
  return Bw.capture(started, "bw unavailable").pipe(
    Effect.timeout("20 seconds"),
    Effect.option,
    Effect.map(Option.getOrUndefined),
  )
}

// Where dialogs appear, but never the other computer's name.
const dialogsOn = Effect.gen(function* () {
  if ((yield* Prompt.UnlockPrompt).ask === undefined) return null
  return (yield* (yield* Session.SessionStore).elsewhere) ? "another computer" : Prompt.HERE
}).pipe(Effect.catch(() => Effect.succeed("unknown")))

// Reads nothing from Keychain, only whether an entry for another computer exists, and never unlocks
// anything, so it cannot prompt.
export const doctor = (version: string) =>
  Effect.gen(function* () {
    const bwVersion = (yield* local(["--version"]))?.trim()
    const status =
      bwVersion === undefined
        ? undefined
        : yield* local(["status"]).pipe(
            Effect.flatMap((output) => Schema.decodeUnknownEffect(Schema.fromJsonString(Status))(output ?? "")),
            Effect.option,
            Effect.map(Option.getOrUndefined),
          )
    const session = process.env.BW_SESSION ? "environment" : "not in environment"
    const lastSync = status?.lastSync ?? null
    const stale = lastSync !== null && Date.now() - Date.parse(lastSync) > WEEK
    const notes = [
      ...(bwVersion === undefined ? [INSTALL_BW] : []),
      ...(status?.status === "unauthenticated" ? [LOG_IN] : []),
      ...(status?.status === "locked" && session !== "environment" ? [UNLOCK] : []),
      ...(stale ? [STALE_SYNC] : []),
    ]
    return {
      botwarden: version,
      platform: `${process.platform}-${process.arch}`,
      bun: Bun.version,
      bw: bwVersion ?? null,
      vault: status?.status ?? null,
      lastSync,
      session,
      // Which dialog a locked vault would show; detected without showing one.
      unlockDialog: Prompt.detect(),
      dialogsOn: yield* dialogsOn,
      ...(notes.length === 0 ? {} : { notes }),
    }
  })

export * as Doctor from "./doctor.js"
