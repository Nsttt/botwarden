import { describe, expect, test } from "bun:test"
import { Effect, Redacted } from "effect"
import { fileURLToPath } from "node:url"
import { decodeTrailingArguments, normalizeTrailingArguments } from "../src/arguments.js"
import { environmentOf, parseAssignment, renderEnv, resolveEnv } from "../src/env.js"
import { Reference } from "../src/reference.js"
import { Bw } from "../src/bw.js"
import { Prompt } from "../src/prompt.js"

const id = "11111111-1111-4111-8111-111111111111"

describe("references", () => {
  test("built-in fields round-trip", () => {
    for (const name of ["username", "password", "totp", "notes"] as const) {
      const text = Reference.format(id, Reference.builtIn(name))
      expect(text).toBe(`bw://${id}/${name}`)
      expect(Reference.parse(text)).toEqual({ id, field: { _tag: "BuiltIn", name } })
    }
  })

  test("custom field names are percent-encoded, so spaces and slashes survive", () => {
    const text = Reference.format(id, Reference.custom("API key / prod"))
    expect(text).toBe(`bw://${id}/field/API%20key%20%2F%20prod`)
    expect(Reference.parse(text)).toEqual({ id, field: { _tag: "Custom", name: "API key / prod" } })
  })

  test("a custom field may share a name with a built-in without colliding", () => {
    expect(Reference.parse(`bw://${id}/field/password`).field).toEqual({ _tag: "Custom", name: "password" })
    expect(Reference.parse(`bw://${id}/password`).field).toEqual({ _tag: "BuiltIn", name: "password" })
  })

  test.each([
    "op://Personal/Item/credential",
    "bw://not-an-id/password",
    `bw://${id}`,
    `bw://${id}/`,
    `bw://${id}/card-number`,
    `bw://${id}/field/`,
    `bw://${id}/field/a/b`,
    `bw://${id}/field/%E0%A4%A`,
    `bw://${id}/password/extra`,
  ])("rejects %s", (text) => {
    expect(() => Reference.parse(text)).toThrow("Invalid secret reference")
  })

  test("a rejected reference is never echoed back", () => {
    const secret = "sk-live-SECRET-pasted-by-mistake"
    try {
      Reference.parse(secret)
      throw new Error("expected a rejection")
    } catch (error) {
      expect(String(error)).not.toContain("SECRET")
    }
  })
})

describe("env assignments", () => {
  test("parses NAME=bw://reference", () => {
    expect(parseAssignment(`TOKEN=bw://${id}/password`)).toEqual({ name: "TOKEN", reference: `bw://${id}/password` })
  })

  test("rejects a plaintext value without repeating it", () => {
    const attempt = () => parseAssignment("TOKEN=sk-live-SECRET-value")
    expect(attempt).toThrow("must start with bw://")
    expect(attempt).not.toThrow("SECRET")
  })

  test("rejects bad names and malformed references", () => {
    expect(() => parseAssignment("no-equals")).toThrow("Expected NAME=bw://reference")
    expect(() => parseAssignment("1BAD=bw://x")).toThrow("Invalid environment variable name")
    expect(() => parseAssignment("TOKEN=bw://nope/password")).toThrow("TOKEN: Invalid secret reference")
  })

  test("renders a template that holds only references", () => {
    expect(renderEnv([{ name: "A", reference: `bw://${id}/password` }])).toBe(`A=bw://${id}/password\n`)
  })
})

const values: Record<string, string> = {
  [`bw://${id}/password`]: 'p"a\\ss\nword',
  [`bw://${id}/field/token`]: "tok",
}
const resolver = (seen: Array<ReadonlyArray<string>>) => (references: ReadonlyArray<string>) => {
  seen.push(references)
  return Effect.succeed(references.map((reference) => values[reference]!))
}

const template = [
  "# database settings",
  "",
  "HOST=db.example.com",
  'PORT="5432"',
  `export PASSWORD=bw://${id}/password`,
  `TOKEN="bw://${id}/field/token"`,
  `TOKEN_AGAIN=bw://${id}/field/token`,
  "not an assignment",
].join("\n")

describe("env files", () => {
  test("resolve keeps comments and plain lines verbatim and quotes resolved values", async () => {
    const seen: Array<ReadonlyArray<string>> = []
    const result = await Effect.runPromise(resolveEnv(template, resolver(seen)))
    expect(result.count).toBe(3)
    expect(result.content.split("\n")).toEqual([
      "# database settings",
      "",
      "HOST=db.example.com",
      'PORT="5432"',
      'PASSWORD="p\\"a\\\\ss\\nword"',
      'TOKEN="tok"',
      'TOKEN_AGAIN="tok"',
      "not an assignment",
    ])
  })

  test("each distinct reference is resolved once, in one batch", async () => {
    const seen: Array<ReadonlyArray<string>> = []
    await Effect.runPromise(resolveEnv(template, resolver(seen)))
    expect(seen).toEqual([[`bw://${id}/password`, `bw://${id}/field/token`]])
  })

  test("the environment for a command carries plain values and resolved references", async () => {
    const environment = await Effect.runPromise(environmentOf(template, resolver([])))
    expect(environment).toEqual({
      HOST: "db.example.com",
      PORT: "5432",
      PASSWORD: 'p"a\\ss\nword',
      TOKEN: "tok",
      TOKEN_AGAIN: "tok",
    })
  })
})

describe("trailing arguments", () => {
  test("everything after -- survives the CLI parser unchanged", () => {
    const args = ["run", "--env", "A=b", "--", "bun", "--watch", "-e", "x --help", ""]
    const normalized = normalizeTrailingArguments(args)
    expect(normalized.slice(0, 3)).toEqual(["run", "--env", "A=b"])
    expect(normalized.slice(3).every((value) => !value.startsWith("-"))).toBe(true)
    expect(decodeTrailingArguments(normalized.slice(3))).toEqual(["bun", "--watch", "-e", "x --help", ""])
  })

  test("arguments without -- are left alone", () => {
    expect(normalizeTrailingArguments(["find", "github"])).toEqual(["find", "github"])
  })
})

describe("the Windows credential helper command", () => {
  test("runs the whole script as a block with its arguments, encoded as UTF-16LE base64", () => {
    const encoded = Bw.powershellCommand("param($a, $b)\n'x'", ["get", "dev.botwarden.cli"])
    expect(Buffer.from(encoded, "base64").toString("utf16le")).toBe(
      "& {\nparam($a, $b)\n'x'\n} 'get' 'dev.botwarden.cli'",
    )
  })

  test("refuses an argument that could break out of its quotes", () => {
    expect(() => Bw.powershellCommand("", ["get", "x'; Remove-Item C:\\"])).toThrow()
  })
})

describe("access approval", () => {
  test("only explicit successful choices grant access", () => {
    expect(Prompt.parseApproval("once\n", 0)).toBe("once")
    expect(Prompt.parseApproval("session\r\n", 0)).toBe("session")
    expect(Prompt.parseApproval("cancel", 0)).toBe("denied")
    for (const text of ["", "session\nextra", "ok:SECRET", "once ", "unexpected"]) {
      expect(Prompt.parseApproval(text, 0)).toBe("unavailable")
    }
    expect(Prompt.parseApproval("session", 1)).toBe("unavailable")
  })

  test("the folder cannot add lines or override direction in the dialog", () => {
    const { detail } = Prompt.approvalMessage({ command: "password --apply", folder: "/work/app\n\u202eSpoof" })
    expect(detail).toContain("botwarden password --apply")
    expect(detail).toContain("Folder: /work/app��Spoof")
    expect(detail).toContain("all Botwarden commands in this folder")
  })
})

describe("unlock dialog answers", () => {
  const revealed = (answer: Prompt.Answer) =>
    answer._tag === "Password" ? Redacted.value(answer.password) : answer._tag
  test("the macOS and Windows helpers print ok:<password> or cancel", () => {
    expect(revealed(Prompt.parseHelper("ok:pa ss:word\n", 0))).toBe("pa ss:word")
    expect(revealed(Prompt.parseHelper("ok:trailing space \r\n", 0))).toBe("trailing space ")
    expect(revealed(Prompt.parseHelper("cancel\n", 0))).toBe("Declined")
    expect(revealed(Prompt.parseHelper("\uFEFFok:after-a-bom", 0))).toBe("after-a-bom")
    expect(revealed(Prompt.parseHelper("ok:", 0))).toBe("Declined")
    expect(revealed(Prompt.parseHelper("", 1))).toBe("Unavailable")
    expect(revealed(Prompt.parseHelper("something else", 0))).toBe("Unavailable")
  })

  test("zenity and kdialog print the password, and exit 1 on cancel or 5 on timeout", () => {
    expect(revealed(Prompt.parseDesktop("secret\n", 0))).toBe("secret")
    expect(revealed(Prompt.parseDesktop("", 1))).toBe("Declined")
    expect(revealed(Prompt.parseDesktop("", 5))).toBe("TimedOut")
    expect(revealed(Prompt.parseDesktop("", 255))).toBe("Unavailable")
  })

  test("CI and BOTWARDEN_PROMPT=never disable the dialog", () => {
    expect(Prompt.detect({ CI: "true" })).toBe("disabled")
    expect(Prompt.detect({ BOTWARDEN_PROMPT: "never" })).toBe("disabled")
  })

  test("the message names the command and folder that asked", () => {
    const first = Prompt.message({ command: "env run", folder: "my-app", retry: false })
    expect(first.title).toBe("Unlock Bitwarden for an agent")
    expect(first.detail).toBe("\u201Cbotwarden env run\u201D in my-app needs your vault.")
    const retry = Prompt.message({ command: "find", folder: "my-app", retry: true })
    expect(retry.title).toBe("Incorrect master password")
    expect(retry.detail).toContain("\u201Cbotwarden find\u201D in my-app")
  })
})

describe("finding programs", () => {
  test("follows PATH as it is now, not as the process started", () => {
    const original = process.env.PATH
    const fixtures = fileURLToPath(new URL("./fixtures/bin", import.meta.url))
    try {
      process.env.PATH = fixtures
      expect(Bw.which("bw")).toStartWith(fixtures)
      process.env.PATH = ""
      expect(Bw.which("bw")).toBeNull()
    } finally {
      process.env.PATH = original
    }
  })
})

describe("batch files on Windows", () => {
  test("run through cmd.exe with the path and every argument quoted", () => {
    expect(Bw.batchCommandLine("C:\\Program Files\\nodejs\\bw.cmd", ["get", "item", "a b", "--nointeraction"])).toBe(
      '"C:\\Program Files\\nodejs\\bw.cmd" "get" "item" "a b" "--nointeraction"',
    )
  })

  test("refuse any argument cmd.exe would reinterpret, rather than escape it", () => {
    for (const unsafe of ['say "hi"', "%PATH%", "a&calc", "a|b", "<in", ">out", "a^b", "line\nbreak"]) {
      expect(Bw.batchCommandLine("C:\\bin\\npm.cmd", ["run", unsafe])).toBeUndefined()
    }
  })
})
