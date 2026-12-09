import { describe, expect, test } from "bun:test"
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { echo, fakeVault, ids, runCli } from "./harness.js"

// These run the real entry point as a subprocess, against the fake bw.

const github = `bw://${ids.github}/password`
const openai = `bw://${ids.openai}/field/credential`
const printEnv = (...names: ReadonlyArray<string>) => [
  "bun",
  "-e",
  `process.stdout.write(JSON.stringify(Object.fromEntries(${JSON.stringify(names)}.map((name) => [name, process.env[name] ?? null]))))`,
]

describe("discovery commands", () => {
  test("find prints JSON references and no values", async () => {
    const result = await runCli(fakeVault(), ["find", "github", "open ai", "--folder", "Work"])
    expect(result.exitCode).toBe(0)
    expect(JSON.parse(result.stdout).matches.map((match: any) => match.ref)).toEqual([
      `bw://${ids.github}/field/recovery`,
      github,
      `bw://${ids.github}/totp`,
    ])
    expect(result.stdout + result.stderr).not.toContain("SECRET")
  })

  test("inventory and audit print no values", async () => {
    const vault = fakeVault()
    const inventory = await runCli(vault, ["inventory"])
    const audit = await runCli(vault, ["audit", "--organization", "Acme"])
    expect(JSON.parse(inventory.stdout).items).toHaveLength(8)
    expect(JSON.parse(audit.stdout).summary).toEqual({ items: 1, filed: 1, unfiled: 0 })
    expect(inventory.stdout + inventory.stderr + audit.stdout + audit.stderr).not.toContain("SECRET")
  })

  test("doctor reports versions and state, and nothing that identifies the account", async () => {
    const result = await runCli(fakeVault(), ["doctor"])
    const report = JSON.parse(result.stdout)
    expect(report).toMatchObject({ bw: "2026.1.0", vault: "unlocked", session: "environment" })
    expect(result.stdout).not.toMatch(/private-person|vault\.example\.com|99999999|session-1/)
  })
})

describe("run", () => {
  test("injects the secrets and withholds Bitwarden's own credentials from the command", async () => {
    const vault = fakeVault()
    const result = await runCli(
      vault,
      [
        "run",
        "--env",
        `GH=${github}`,
        "--env",
        `KEY=${openai}`,
        "--",
        ...printEnv("GH", "KEY", "BW_SESSION", "BW_PASSWORD", "BW_CLIENTSECRET", "KEPT"),
      ],
      { env: { BW_PASSWORD: "master-SECRET-password", BW_CLIENTSECRET: "client-secret", KEPT: "kept" } },
    )
    expect(result.exitCode).toBe(0)
    expect(JSON.parse(result.stdout)).toEqual({
      GH: "gh-pass-SECRET-1",
      KEY: "sk-openai-SECRET-3",
      BW_SESSION: null,
      BW_PASSWORD: null,
      BW_CLIENTSECRET: null,
      KEPT: "kept",
    })
    // Two items, so one list call covers both references.
    expect(vault.calls().map(({ argv }) => argv.slice(0, 2).join(" "))).toEqual(["list items"])
  })

  test("returns the command's exit code and passes its flags through untouched", async () => {
    const vault = fakeVault()
    const failed = await runCli(vault, ["run", "--env", `GH=${github}`, "--", "bun", "-e", "process.exit(7)"])
    expect(failed.exitCode).toBe(7)
    const echoed = await runCli(vault, ["run", "--env", `GH=${github}`, "--", "bun", echo, "--help", "--version", "-x"])
    expect(echoed.stdout).toBe("--help --version -x\n")
  })

  test("a plaintext value given in place of a reference is refused and not echoed", async () => {
    const vault = fakeVault()
    const result = await runCli(vault, ["run", "--env", "KEY=sk-live-SECRET-pasted", "--", "true"])
    expect(result).toEqual({
      stdout: "",
      stderr: "botwarden: Secret reference must start with bw://: KEY\n",
      exitCode: 1,
    })
    expect(vault.calls()).toEqual([])
  })

  test("env write refuses a plaintext value the same way and writes nothing", async () => {
    const vault = fakeVault()
    const template = join(vault.directory, ".env.tpl")
    const result = await runCli(vault, ["env", "write", template, "KEY=sk-live-SECRET-pasted"])
    expect(result).toEqual({
      stdout: "",
      stderr: "botwarden: Secret reference must start with bw://: KEY\n",
      exitCode: 1,
    })
    expect(existsSync(template)).toBe(false)
  })

  test("a command that cannot start is reported by name", async () => {
    const result = await runCli(fakeVault(), ["run", "--env", `GH=${github}`, "--", "no-such-program-here"])
    expect(result.exitCode).toBe(1)
    expect(result.stderr).toContain("botwarden: Could not start the command: no-such-program-here")
    expect(result.stderr).not.toContain("SECRET")
  })
})

describe("env files", () => {
  test("write, run, and resolve a reference template", async () => {
    const vault = fakeVault()
    const template = join(vault.directory, ".env.tpl")
    const written = await runCli(vault, ["env", "write", template, `GH=${github}`, `KEY=${openai}`])
    expect(written.exitCode).toBe(0)
    expect(readFileSync(template, "utf8")).toBe(`GH=${github}\nKEY=${openai}\n`)

    writeFileSync(template, `# service settings\nREGION=eu-west-1\nGH=${github}\nKEY="${openai}"\n`)
    const ran = await runCli(vault, ["env", "run", template, "--", ...printEnv("REGION", "GH", "KEY", "BW_SESSION")])
    expect(JSON.parse(ran.stdout)).toEqual({
      REGION: "eu-west-1",
      GH: "gh-pass-SECRET-1",
      KEY: "sk-openai-SECRET-3",
      BW_SESSION: null,
    })

    const output = join(vault.directory, ".env")
    const resolved = await runCli(vault, ["env", "resolve", template, "--output", output])
    expect(resolved.exitCode).toBe(0)
    expect(resolved.stderr).toContain("this file now contains plaintext secrets")
    expect(resolved.stdout + resolved.stderr).not.toContain("SECRET")
    expect(readFileSync(output, "utf8")).toBe(
      '# service settings\nREGION=eu-west-1\nGH="gh-pass-SECRET-1"\nKEY="sk-openai-SECRET-3"\n',
    )
    // Windows has no POSIX permission bits; the file inherits its folder's access control instead.
    if (process.platform !== "win32") expect(statSync(output).mode & 0o777).toBe(0o600)
    // The template is untouched and still holds only references.
    expect(readFileSync(template, "utf8")).not.toContain("SECRET")
  })

  test("resolve needs exactly one destination, and a missing file is a plain error", async () => {
    const vault = fakeVault()
    const template = join(vault.directory, ".env.tpl")
    writeFileSync(template, `GH=${github}\n`)
    const neither = await runCli(vault, ["env", "resolve", template])
    expect(neither.stderr).toContain("Choose exactly one of --output or --in-place")
    const missing = await runCli(vault, ["env", "run", join(vault.directory, "absent.tpl"), "--", "true"])
    expect(missing.exitCode).toBe(1)
    expect(missing.stderr).toContain("botwarden: Could not read")
  })
})

describe("read", () => {
  test("writes exactly the value, with no added newline", async () => {
    const result = await runCli(fakeVault(), ["read", openai])
    expect(result).toEqual({ stdout: "sk-openai-SECRET-3", stderr: "", exitCode: 0 })
  })
})

describe("writes from private input", () => {
  test("create reads the credential from a pipe and strips one line ending", async () => {
    const vault = fakeVault()
    const result = await runCli(vault, ["create", "api-credential", "--title", "Stripe API Key", "--stdin"], {
      stdin: "sk-stripe-SECRET-piped\n",
    })
    expect(result.exitCode).toBe(0)
    const receipt = JSON.parse(result.stdout)
    expect(receipt).toMatchObject({ title: "Stripe API Key", verified: true })
    expect(result.stdout + result.stderr + vault.log()).not.toContain("SECRET")
    const item = vault.state().items.find((candidate: any) => candidate.id === receipt.id)
    expect(item.fields[0].value).toBe("sk-stripe-SECRET-piped")
  })

  test("password compares and applies from a pipe", async () => {
    const vault = fakeVault()
    const compared = await runCli(vault, ["password", "GitHub", "--stdin"], { stdin: "gh-pass-SECRET-1\n" })
    expect(JSON.parse(compared.stdout)).toMatchObject({ matches: true })
    const applied = await runCli(vault, ["password", ids.github, "--stdin", "--apply"], {
      stdin: "gh-rotated-SECRET-piped",
    })
    expect(JSON.parse(applied.stdout)).toMatchObject({ changed: true, verified: true })
    expect(compared.stdout + applied.stdout + applied.stderr + vault.log()).not.toContain("SECRET")
    expect(vault.state().items[0].login.password).toBe("gh-rotated-SECRET-piped")
  })

  test("the secret source must be chosen explicitly, and empty input is refused", async () => {
    const vault = fakeVault()
    const neither = await runCli(vault, ["create", "api-credential", "--title", "X"])
    expect(neither.stderr).toContain("Choose exactly one of --clipboard or --stdin")
    const empty = await runCli(vault, ["create", "api-credential", "--title", "X", "--stdin"], { stdin: "\n" })
    expect(empty.stderr).toContain("The credential input is empty; nothing was created")
    expect(vault.state().items).toHaveLength(8)
  })
})

describe("a vault the agent cannot open", () => {
  test("a stale session fails with exit 1 and a hand-off message", async () => {
    const result = await runCli(fakeVault(), ["find", "github"], { session: "an-old-session" })
    expect(result.exitCode).toBe(1)
    expect(result.stdout).toBe("")
    expect(result.stderr).toBe(
      "botwarden: The saved Bitwarden session is no longer valid: the vault was locked, or unlocked again somewhere else. Ask the user to run `botwarden unlock` in their own terminal, then retry\n",
    )
  })

  test("unlock refuses to run without a terminal and never starts a master-password prompt", async () => {
    const vault = fakeVault((state) => {
      state.session = null
    })
    const result = await runCli(vault, ["unlock"])
    expect(result.exitCode).toBe(1)
    if (process.platform === "darwin" || process.platform === "win32") {
      expect(result.stderr).toContain("the user must run it in their own terminal")
      expect(vault.calls().map(({ argv }) => argv.join(" "))).toEqual(["status --nointeraction"])
    } else {
      // Elsewhere there is no saved session to unlock into, which is said before bw is ever called.
      expect(result.stderr).toContain("Saving a session requires macOS or Windows; export BW_SESSION")
      expect(vault.calls()).toEqual([])
    }
  })
})
