import { describe, expect, test } from "bun:test"
import { Bw } from "../src/bw.js"
import { Discover } from "../src/discover.js"
import { Vault } from "../src/vault.js"
import { failure, fakeVault, ids, run } from "./harness.js"

describe("find", () => {
  test("returns references to the secret-bearing fields and no values", async () => {
    const vault = fakeVault()
    const result = await run(Discover.find(["github"]))
    expect(result).toEqual({
      matches: [
        { ref: `bw://${ids.github}/field/recovery`, title: "GitHub", kind: "login" },
        { ref: `bw://${ids.github}/password`, title: "GitHub", kind: "login" },
        { ref: `bw://${ids.github}/totp`, title: "GitHub", kind: "login" },
      ],
    })
    expect(JSON.stringify(result)).not.toContain("SECRET")
    expect(vault.calls().map(({ argv }) => argv)).toEqual([["list", "items", "--nointeraction"]])
  })

  test("many queries cost one bw call and report which query each match answers", async () => {
    const vault = fakeVault()
    const result = await run(Discover.find(["openai", "deploy", "api key"]))
    expect(result.matches).toEqual([
      { ref: `bw://${ids.notes}/notes`, title: "Deploy Notes", kind: "secure-note", queries: ["deploy"] },
      {
        ref: `bw://${ids.openai}/field/credential`,
        title: "OpenAI API Key",
        kind: "secure-note",
        queries: ["openai", "api key"],
      },
    ])
    expect(vault.calls()).toHaveLength(1)
  })

  test("a note with a hidden field exposes that field, not its note body", async () => {
    fakeVault()
    const { matches } = await run(Discover.find(["openai"]))
    expect(matches.map(({ ref }) => ref)).toEqual([`bw://${ids.openai}/field/credential`])
  })

  test("a typo returns close titles as suggestions from the same call", async () => {
    const vault = fakeVault()
    const result = await run(Discover.find(["opnai", "databse"]))
    expect(result.matches).toEqual([])
    expect(result.suggestions).toEqual([
      { query: "opnai", ref: `bw://${ids.openai}/field/credential`, title: "OpenAI API Key", kind: "secure-note" },
      { query: "databse", ref: `bw://${ids.database}/password`, title: "Database Admin", kind: "login" },
    ])
    expect(vault.calls()).toHaveLength(1)
  })

  test("fields that share a name cannot be referenced, so they are not offered", async () => {
    fakeVault()
    expect((await run(Discover.find(["twin"]))).matches).toEqual([])
  })

  test("a blank query matches nothing instead of everything", async () => {
    fakeVault()
    expect(await run(Discover.find(["   "]))).toEqual({ matches: [] })
  })

  test("scope filters accept names and must all hold", async () => {
    const vault = fakeVault()
    const inAcme = await run(Discover.find(["database"], { organization: "acme", collection: "Infra" }))
    expect(inAcme.matches.map(({ title }) => title)).toEqual(["Database Admin"])
    // GitHub is in the Work folder but not in Acme. bw's own filters would OR these and match.
    const both = await run(Discover.find(["github"], { folder: "Work", organization: ids.acme }))
    expect(both.matches).toEqual([])
    expect(vault.calls().map(({ argv }) => argv.slice(0, 2).join(" "))).toEqual([
      "list organizations",
      "list collections",
      "list items",
      "list folders",
      "list items",
    ])
  })

  test("an unknown folder name is reported before any item is read", async () => {
    const vault = fakeVault()
    expect(await failure(Discover.find(["github"], { folder: "Nope" }))).toBe('No folder named "Nope" was found')
    expect(vault.calls().map(({ argv }) => argv[1])).toEqual(["folders"])
  })
})

describe("inventory and audit", () => {
  test("a stored URL is reported as its site only, never its path, query, or credentials", async () => {
    fakeVault((state) => {
      state.items.find((item: any) => item.id === ids.github).login.uris = [
        { match: null, uri: "https://hooks.example.com/services/SECRET-webhook-path" },
        { match: null, uri: "https://hooks.example.com/other/SECRET-second-path#SECRET-fragment" },
        { match: null, uri: "https://user:SECRET-userinfo@accounts.example.com:8443/reset/SECRET-reset-token" },
        { match: null, uri: "Example.org/invite/SECRET-invite-code" },
        { match: null, uri: "androidapp://com.example.app" },
        { match: null, uri: "SECRET pasted into the wrong box" },
        { match: null, uri: "mailto:SECRET-address@example.com" },
      ]
    })
    const urls = ["https://hooks.example.com", "https://accounts.example.com:8443", "example.org"]
    const items = await run(Discover.inventory())
    expect(JSON.stringify(items)).not.toContain("SECRET")
    expect(items.find((item) => item.id === ids.github)?.urls).toEqual([
      ...urls,
      "androidapp://com.example.app",
      "(unrecognized)",
    ])
    const report = await run(Discover.audit())
    expect(JSON.stringify(report)).not.toContain("SECRET")
    expect(report.urlsToReview.find((item) => item.id === ids.github)?.urls).toEqual([
      { url: "https://accounts.example.com:8443", looksLike: "reset" },
      { url: "example.org", looksLike: "invite" },
    ])
  })

  test("inventory lists fields, names containers, and reports sites instead of full URLs", async () => {
    fakeVault()
    const items = await run(Discover.inventory())
    expect(JSON.stringify(items)).not.toContain("SECRET")
    const github = items.find((item) => item.id === ids.github)
    expect(github).toEqual({
      id: ids.github,
      title: "GitHub",
      kind: "login",
      folder: "Work",
      organization: null,
      urls: ["https://github.com"],
      createdAt: "2024-03-01T10:00:00.000Z",
      updatedAt: "2025-01-15T10:00:00.000Z",
      passwordChangedAt: "2024-03-01T10:00:00.000Z",
      fields: [
        { label: "username", type: "text", ref: `bw://${ids.github}/username` },
        { label: "password", type: "hidden", ref: `bw://${ids.github}/password` },
        { label: "totp", type: "totp", ref: `bw://${ids.github}/totp` },
        { label: "recovery", type: "hidden", ref: `bw://${ids.github}/field/recovery` },
        { label: "plan", type: "text", ref: `bw://${ids.github}/field/plan` },
      ],
    })
    expect(items.find((item) => item.id === ids.database)?.organization).toBe("Acme")
    expect(items.find((item) => item.id === ids.passkey)?.passkey).toBe(true)
  })

  test("audit reports duplicates, unfiled machine credentials, old passwords, and transient URLs", async () => {
    fakeVault()
    const report = await run(Discover.audit())
    expect(JSON.stringify(report)).not.toContain("SECRET")
    expect(report.summary).toEqual({ items: 8, filed: 2, unfiled: 6 })
    expect(report.duplicateTitles).toEqual([
      {
        title: "Duplicate",
        items: [
          { id: ids.duplicateA, title: "Duplicate" },
          { id: ids.duplicateB, title: "duplicate " },
        ],
      },
    ])
    expect(report.unfiledMachineCredentials.map(({ title }) => title)).toEqual(["OpenAI API Key", "Deploy Notes"])
    expect(report.oldPasswords).toEqual([
      { id: ids.database, title: "Database Admin", passwordChangedAt: "2015-06-01T10:00:00.000Z" },
    ])
    expect(report.urlsToReview).toEqual([
      { id: ids.database, title: "Database Admin", urls: [{ url: "https://db.example.com", looksLike: "reset" }] },
    ])
  })
})

describe("resolving references", () => {
  test("one item is fetched on its own", async () => {
    const vault = fakeVault()
    const values = await run(Vault.resolve([`bw://${ids.github}/password`, `bw://${ids.github}/field/recovery`]))
    expect(values).toEqual(["gh-pass-SECRET-1", "gh-recovery-SECRET-2"])
    expect(vault.calls().map(({ argv }) => argv)).toEqual([["get", "item", ids.github, "--nointeraction"]])
  })

  test("several items are read from a single item list", async () => {
    const vault = fakeVault()
    const values = await run(
      Vault.resolve([
        `bw://${ids.openai}/field/credential`,
        `bw://${ids.github}/username`,
        `bw://${ids.notes}/notes`,
        `bw://${ids.database}/password`,
      ]),
    )
    expect(values).toEqual(["sk-openai-SECRET-3", "octo-SECRET-user", "note-body-SECRET-4", "db-pass-SECRET-5"])
    expect(vault.calls().map(({ argv }) => argv)).toEqual([["list", "items", "--nointeraction"]])
  })

  test("a one-time code is computed by bw, never read from the stored seed", async () => {
    const vault = fakeVault()
    expect(await run(Vault.resolve([`bw://${ids.github}/totp`]))).toEqual(["123456"])
    expect(vault.calls().map(({ argv }) => argv)).toEqual([["get", "totp", ids.github, "--nointeraction"]])
  })

  test("problems name the reference and never a value", async () => {
    fakeVault()
    const messages = [
      await failure(Vault.resolve([`bw://${ids.twins}/field/token`])),
      await failure(Vault.resolve([`bw://${ids.github}/field/missing`])),
      await failure(Vault.resolve([`bw://${ids.notes}/password`])),
      await failure(Vault.resolve(["bw://99999999-9999-4999-8999-999999999999/password"])),
      await failure(Vault.resolve([`bw://${ids.github}/password`, "bw://99999999-9999-4999-8999-999999999999/notes"])),
      await failure(Vault.resolve(["sk-live-SECRET-not-a-reference"])),
    ]
    expect(messages).toEqual([
      `More than one field matches bw://${ids.twins}/field/token; rename the duplicates in Bitwarden`,
      `No value found at bw://${ids.github}/field/missing; check the reference with botwarden find`,
      `No value found at bw://${ids.notes}/password; check the reference with botwarden find`,
      "Could not read the item behind bw://99999999-9999-4999-8999-999999999999; check the reference with botwarden find (details suppressed)",
      "No item found for bw://99999999-9999-4999-8999-999999999999/notes; check the reference with botwarden find",
      "Invalid secret reference: expected bw://<item-id>/<username|password|totp|notes> or bw://<item-id>/field/<name>",
    ])
    expect(messages.join()).not.toContain("SECRET")
  })
})

describe("a vault that cannot be read", () => {
  test("locked with no session tells the agent to hand off to the user", async () => {
    fakeVault()
    expect(await failure(Discover.find(["github"]), null)).toBe(Bw.LOCKED)
  })

  test("a session key that no longer works is reported as stale", async () => {
    fakeVault()
    expect(await failure(Discover.find(["github"]), "an-old-session")).toBe(Bw.STALE)
  })

  test("a logged-out CLI is reported as such", async () => {
    fakeVault((state) => {
      state.loggedIn = false
    })
    expect(await failure(Vault.resolve([`bw://${ids.github}/password`]))).toBe(Bw.LOGGED_OUT)
  })

  test("every call is non-interactive, so bw can never prompt for the master password", async () => {
    const vault = fakeVault()
    await run(Discover.inventory())
    await run(Vault.resolve([`bw://${ids.github}/totp`, `bw://${ids.openai}/field/credential`]))
    expect(vault.calls().length).toBeGreaterThan(3)
    expect(vault.calls().every(({ argv }) => argv.includes("--nointeraction"))).toBe(true)
  })
})
