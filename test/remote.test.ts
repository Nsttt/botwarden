import { BunServices } from "@effect/platform-bun"
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { Effect, Redacted } from "effect"
import { mkdtempSync, readFileSync } from "node:fs"
import { hostname, tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { Prompt } from "../src/prompt.js"
import { Remote } from "../src/remote.js"
import macDialog from "../src/unlock.jxa" with { type: "text" }

const fakeSsh = fileURLToPath(new URL("./fixtures/ssh", import.meta.url))
const request = { command: "find", folder: "/work/it's $(touch pwned) `x`\n\u202e", on: "me@laptop" }

let log = ""
beforeEach(() => {
  log = join(mkdtempSync(join(tmpdir(), "botwarden-ssh-")), "log")
  process.env.FAKE_SSH_LOG = log
})
afterEach(() => {
  delete process.env.FAKE_SSH
  delete process.env.FAKE_SSH_LOG
  delete process.env.BW_SESSION
})

const behave = (behavior: { stdout?: string; exit?: number; run?: boolean }) => {
  process.env.FAKE_SSH = JSON.stringify(behavior)
}
const logged = (): ReadonlyArray<any> =>
  readFileSync(log, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line))
const prompt = <A, E>(use: (prompt: Prompt.UnlockPrompt["Service"]) => Effect.Effect<A, E>, seconds = 20) =>
  Effect.runPromise(
    Prompt.native("macos-dialog", fakeSsh, seconds).pipe(Effect.flatMap(use), Effect.provide(BunServices.layer)),
  )
const approve = (seconds?: number) => prompt(({ approve }) => approve!(request), seconds)
const ask = (seconds?: number) => prompt(({ ask }) => ask!({ ...request, retry: false }), seconds)

// Windows starts no extensionless script, and only macOS can choose another computer.
describe.skipIf(process.platform === "win32")("a dialog on another computer", () => {
  test("checks the host key, asks nothing itself, and sends the request as data", async () => {
    process.env.BW_SESSION = "session-SECRET"
    behave({ stdout: "ready\nonce\n", exit: 0 })
    expect(await approve()).toBe("once")
    const [call] = logged()
    const options = call.argv.filter((_: string, index: number) => call.argv[index - 1] === "-o")
    expect(options).toContain("BatchMode=yes")
    expect(options).toContain("StrictHostKeyChecking=yes")
    expect(options).toContain("ControlPath=none")
    expect(call.argv.slice(-3, -1)).toEqual(["--", "me@laptop"])
    // The command is the same whatever is asked, so nothing from the request can be in it.
    expect(call.argv).toEqual(Remote.sshArguments("me@laptop"))
    expect(call.argv.at(-1)).toMatch(/^[^'\n]*'[^'\n!\\]*' remote$/)
    expect(call.request.mode).toBe("approve")
    expect(call.request.detail).toContain(`Computer: ${hostname()}\nCommand: botwarden find\n`)
    expect(call.request.detail).toContain("Folder: /work/it's $(touch pwned) `x`\ufffd\ufffd\n")
    expect(call.session).toBeNull()
  })

  test("the master password comes back exactly as typed", async () => {
    behave({ stdout: "Welcome!\nready\nok: pä ss'\"$x \n", exit: 0 })
    const answer = await ask()
    expect(answer._tag === "Password" && Redacted.value(answer.password)).toBe(" pä ss'\"$x ")
    const [call] = logged()
    expect(call.request.mode).toBe("unlock")
    expect(call.request.detail).toContain(` on ${hostname()} needs your vault.`)
  })

  test("a refusal there is a refusal", async () => {
    behave({ stdout: "ready\ncancel\n", exit: 0 })
    expect(await approve()).toBe("denied")
    expect((await ask())._tag).toBe("Declined")
  })

  test("no connection, a lost one, or an answer that is not one never approves", async () => {
    for (const behavior of [
      { exit: 255 },
      { stdout: "ready\n", exit: 255 },
      { stdout: "ready\nsession\n", exit: 255 },
      { stdout: "session\n", exit: 0 },
      { stdout: "ready\n", exit: 0 },
      { stdout: "ready\nsession\nextra\n", exit: 0 },
      { stdout: "ready\nsess", exit: 0 },
      { stdout: "", exit: 0 },
    ]) {
      behave(behavior)
      expect(await approve()).toBe("unreachable")
      expect((await ask())._tag).toBe("Unreachable")
    }
  })

  test("a dialog nobody answers times out and is closed there", async () => {
    behave({ stdout: "ready\n" })
    expect(await approve(1)).toBe("timeout")
    expect(logged().at(-1)).toEqual({ closed: true })
    expect((await ask(1))._tag).toBe("TimedOut")
  })

  test("a computer that never says it can show the dialog is out of reach, not unanswered", async () => {
    behave({})
    expect(await approve(1)).toBe("unreachable")
    expect(logged().at(-1)).toEqual({ closed: true })
  })

  test("a missing ssh is out of reach", async () => {
    const outcome = await Effect.runPromise(
      Prompt.native("macos-dialog", "/nonexistent/ssh").pipe(
        Effect.flatMap(({ approve }) => approve!(request)),
        Effect.provide(BunServices.layer),
      ),
    )
    expect(outcome).toBe("unreachable")
  })
})

// The script that runs on the other computer, under the real osascript, with no window ever shown.
describe.skipIf(process.platform !== "darwin")("the macOS script on the other computer", () => {
  const patched = (changes: ReadonlyArray<readonly [string, string]>) => {
    let script = macDialog.replace("!onDesktop()", "false").replace("app.activateIgnoringOtherApps(true)", "")
    for (const [from, to] of changes) {
      expect(script).toContain(from)
      script = script.replace(from, () => to)
    }
    expect(script).not.toContain("runModal")
    return script
  }
  const start = (script: string) =>
    Bun.spawn(["/usr/bin/osascript", "-l", "JavaScript", "-e", script, "remote"], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
      // An SSH session may have no locale.
      env: {},
    })
  const line = (mode: string) =>
    `${Buffer.from(JSON.stringify({ title: "Títle", detail: "a \"quoted\" 'földer'", mode })).toString("base64")}\n`

  test("reads the request as data and answers in UTF-8", async () => {
    const child = start(
      patched([["Number(shown.alert.runModal)", '(shown.field.stringValue = title + detail + "ß🔑", 1000)']]),
    )
    child.stdin.write(line("unlock"))
    child.stdin.flush()
    expect(await new Response(child.stdout).text()).toBe("\nready\nok:Títlea \"quoted\" 'földer'ß🔑\n")
    expect(await child.exited).toBe(0)
  })

  const waiting = "Number(($.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(20)), 1001))"

  test("closes the dialog when the connection ends", async () => {
    const child = start(patched([["Number(shown.alert.runModal)", waiting]]))
    child.stdin.write(line("approve"))
    child.stdin.flush()
    await Bun.sleep(1500)
    expect(child.exitCode).toBeNull()
    child.stdin.end()
    expect(await child.exited).toBe(1)
    expect(await new Response(child.stdout).text()).toBe("\nready\n")
  }, 15_000)

  test("closes the dialog when the connection goes quiet, and not while it is alive", async () => {
    const child = start(
      patched([
        ["Number(shown.alert.runModal)", waiting],
        ["SILENCE_SECONDS = 15", "SILENCE_SECONDS = 2"],
      ]),
    )
    child.stdin.write(line("approve"))
    child.stdin.flush()
    for (let beat = 0; beat < 5; beat++) {
      await Bun.sleep(1000)
      child.stdin.write("\n")
      child.stdin.flush()
    }
    expect(child.exitCode).toBeNull()
    expect(await child.exited).toBe(1)
    expect(await new Response(child.stdout).text()).toBe("\nready\n")
  }, 20_000)

  test("the whole command survives a shell, and refuses without a desktop or a request", async () => {
    const decoded = Remote.sshArguments("laptop").at(-1)!
    const child = Bun.spawn(["/bin/sh", "-c", decoded], { stdin: "ignore", stdout: "pipe", stderr: "pipe" })
    expect(await new Response(child.stdout).text()).toBe("")
    expect(await new Response(child.stderr).text()).toBe("")
    expect(await child.exited).toBe(1)
  })
})
