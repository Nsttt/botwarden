import { describe, expect, test } from "bun:test"
import { Redacted } from "effect"
import { Bw } from "../src/bw.js"
import { Create } from "../src/create.js"
import { Password } from "../src/password.js"
import { failure, fakeVault, ids, run } from "./harness.js"

const NEW_KEY = "sk-stripe-SECRET-new"
const created = "00000000-0000-4000-8000-000000000002"
const store = (destination: Create.Destination, value = NEW_KEY) =>
  Create.storeApiCredential(destination, Redacted.make(value))

describe("create api-credential", () => {
  test("stores a secure note with a hidden credential field and returns a verified receipt", async () => {
    const vault = fakeVault()
    const receipt = await run(
      store({ title: "  Stripe API Key ", url: "https://dashboard.stripe.com", notes: "billing" }),
    )
    expect(receipt).toEqual({
      id: created,
      title: "Stripe API Key",
      kind: "secure-note",
      field: "credential",
      ref: `bw://${created}/field/credential`,
      verified: true,
    })
    const item = vault.state().items.find((candidate: any) => candidate.id === created)
    expect(item).toMatchObject({
      type: 2,
      name: "Stripe API Key",
      notes: "billing",
      folderId: null,
      organizationId: null,
      fields: [
        { name: "credential", value: NEW_KEY, type: 1 },
        { name: "url", value: "https://dashboard.stripe.com", type: 0 },
      ],
    })
  })

  test("the credential reaches bw over stdin only, never argv or output", async () => {
    const vault = fakeVault()
    const receipt = await run(store({ title: "Stripe API Key" }))
    expect(JSON.stringify(receipt)).not.toContain("SECRET")
    expect(vault.log()).not.toContain("SECRET")
    expect(vault.log()).not.toContain(Buffer.from(NEW_KEY).toString("base64").slice(0, 12))
    expect(vault.calls().map(({ argv }) => argv)).toEqual([
      ["list", "items", "--nointeraction"],
      ["create", "item", "--nointeraction"],
      ["get", "item", created, "--nointeraction"],
    ])
  })

  test("a folder or an organization collection can be named as the destination", async () => {
    const vault = fakeVault()
    await run(store({ title: "In Work", folder: "work" }))
    await run(store({ title: "In Acme", organization: "Acme", collection: "Infra" }))
    const stored = (title: string) => vault.state().items.find((item: any) => item.name === title)
    expect(stored("In Work").folderId).toBe(ids.workFolder)
    expect(stored("In Acme")).toMatchObject({ organizationId: ids.acme, collectionIds: [ids.infra] })
  })

  test("an existing title is refused and nothing is overwritten", async () => {
    const vault = fakeVault()
    expect(await failure(store({ title: " openai api KEY" }))).toBe(
      "An item with this title already exists; nothing was created or overwritten. Use botwarden find to inspect it",
    )
    expect(vault.state().items).toHaveLength(8)
    expect(vault.calls().some(({ argv }) => argv[0] === "create")).toBe(false)
  })

  test("the same title in a different organization is a different item", async () => {
    fakeVault()
    const receipt = await run(store({ title: "OpenAI API Key", organization: "Acme", collection: "Infra" }))
    expect(receipt.verified).toBe(true)
  })

  test("invalid destinations fail before anything is created", async () => {
    const vault = fakeVault()
    expect(await failure(store({ title: "X", organization: "Acme" }))).toContain("needs both --organization and")
    expect(await failure(store({ title: "X", folder: "Nope" }))).toBe(
      'No folder named "Nope" was found; nothing was created',
    )
    expect(await failure(store({ title: "  " }))).toContain("nothing was created")
    expect(await failure(store({ title: "X" }, "   "))).toContain("nothing was created")
    expect(vault.state().items).toHaveLength(8)
  })

  test("a locked vault is reported as locked, with nothing created", async () => {
    fakeVault()
    expect(await failure(store({ title: "X" }), null)).toBe(`${Bw.LOCKED}; nothing was created`)
  })

  test.each([
    ["fail", "Creation may have succeeded"],
    ["garbage", "Creation may have succeeded"],
    ["wrong-value", "Creation is unverified"],
    ["wrong-title", "Creation is unverified"],
  ])("a create that goes wrong (%s) is never reported as success, and never leaks", async (fault, expected) => {
    const vault = fakeVault((state) => {
      state.faults.create = fault
    })
    const message = await failure(store({ title: "Stripe API Key" }))
    expect(message).toContain(expected)
    expect(message).toContain("Do not retry creation")
    expect(message).not.toContain("SECRET")
    // Exactly one attempt: an uncertain write is never retried.
    expect(vault.calls().filter(({ argv }) => argv[0] === "create")).toHaveLength(1)
  })
})

const check = (item: string, value: string, apply = false) => Password.check({ item, apply }, Redacted.make(value))

describe("password", () => {
  test("compares without changing or revealing anything", async () => {
    const vault = fakeVault()
    const before = JSON.stringify(vault.state().items)
    expect(await run(check("github", "gh-pass-SECRET-1"))).toEqual({
      id: ids.github,
      title: "GitHub",
      ref: `bw://${ids.github}/password`,
      matches: true,
    })
    expect(await run(check(ids.github, "a-wrong-guess"))).toMatchObject({ matches: false })
    expect(JSON.stringify(vault.state().items)).toBe(before)
    expect(vault.calls().every(({ argv }) => argv[0] === "list")).toBe(true)
  })

  test("--apply changes only the password and verifies the read-back", async () => {
    const vault = fakeVault()
    const before = vault.state().items.find((item: any) => item.id === ids.github)
    const result = await run(check("GitHub", "gh-rotated-SECRET-new", true))
    expect(result).toEqual({
      id: ids.github,
      title: "GitHub",
      ref: `bw://${ids.github}/password`,
      changed: true,
      verified: true,
    })
    const after = vault.state().items.find((item: any) => item.id === ids.github)
    expect(after.login.password).toBe("gh-rotated-SECRET-new")
    expect({ ...after.login, password: null, passwordRevisionDate: null }).toEqual({
      ...before.login,
      password: null,
      passwordRevisionDate: null,
    })
    expect(after.fields).toEqual(before.fields)
    expect(after.folderId).toBe(before.folderId)
    expect(vault.log()).not.toContain("SECRET")
  })

  test("--apply with the current password is a verified no-op", async () => {
    const vault = fakeVault()
    expect(await run(check("GitHub", "gh-pass-SECRET-1", true))).toMatchObject({ changed: false, verified: true })
    expect(vault.calls().some(({ argv }) => argv[0] === "edit")).toBe(false)
  })

  test("a login with a passkey is refused rather than risked", async () => {
    const vault = fakeVault()
    expect(await failure(check("Passkey Site", "new-SECRET-value", true))).toContain("has a passkey")
    expect(vault.calls().some(({ argv }) => argv[0] === "edit")).toBe(false)
    // Comparing is still safe.
    expect(await run(check("Passkey Site", "pk-pass-SECRET-6"))).toMatchObject({ matches: true })
  })

  test("an ambiguous title needs an ID; other mismatches are refused", async () => {
    fakeVault()
    expect(await failure(check("Duplicate", "x", true))).toContain("More than one item has this title")
    expect(await run(check(ids.duplicateB, "dup-SECRET-8"))).toMatchObject({ matches: true })
    expect(await failure(check("No Such Item", "x"))).toContain("No item with this title or ID")
    expect(await failure(check("OpenAI API Key", "x"))).toBe("Expected a Login item; nothing was changed")
    expect(await failure(check("GitHub", ""))).toContain("nothing was changed")
  })

  test.each([
    ["fail", "edit request failed"],
    ["ignore", "read-back did not match"],
    ["drop-field", "read-back did not match"],
  ])("an edit that goes wrong (%s) is reported as unverified, never as success", async (fault, expected) => {
    fakeVault((state) => {
      state.faults.edit = fault
    })
    const message = await failure(check("GitHub", "gh-rotated-SECRET-new", true))
    expect(message).toBe(
      `Password update is unverified; check this item before retrying (Bitwarden details suppressed); ${expected}`,
    )
  })

  test("a locked vault is reported as locked, with nothing changed", async () => {
    fakeVault()
    expect(await failure(check("GitHub", "x", true), null)).toBe(`${Bw.LOCKED}; nothing was changed`)
  })
})
