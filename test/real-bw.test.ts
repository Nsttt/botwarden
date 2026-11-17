import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { Bw } from "../src/bw.js"
import { fakePath, run } from "./harness.js"

// The other suites use a fake bw. This one checks the assumptions that only the real
// Bitwarden CLI can confirm, using commands that need no login and read nothing from a vault.

const originalPath = process.env.BOTWARDEN_ORIGINAL_PATH ?? ""
const realBw = Bun.which("bw", { PATH: originalPath })

describe.skipIf(realBw === null)("the real Bitwarden CLI", () => {
  beforeAll(() => {
    process.env.PATH = originalPath
  })
  afterAll(() => {
    process.env.PATH = fakePath
  })

  test("reads the piped input botwarden gives it on stdin", async () => {
    const encoded = await run(Bw.bw(["encode"], { input: '{"name":"piped"}' }), null)
    expect(Buffer.from(encoded.trim(), "base64").toString()).toBe('{"name":"piped"}')
  })

  test("accepts --nointeraction on status and reports a known state without prompting", async () => {
    const status = JSON.parse(await run(Bw.bw(["status"], {}), null))
    expect(["unauthenticated", "locked", "unlocked"]).toContain(status.status)
  })
})
