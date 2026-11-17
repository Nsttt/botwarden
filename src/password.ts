import { Effect, Redacted } from "effect"
import { Bw } from "./bw.js"
import { encode } from "./create.js"
import { Reference } from "./reference.js"
import { Vault } from "./vault.js"

export interface Options {
  // An item ID, or a title that matches exactly one item.
  readonly item: string
  readonly source: Bw.Source
  readonly apply: boolean
}

const { fail } = Bw

// Rewrites the item exactly as bw returned it, changing only the password.
const editedTemplate = (raw: unknown, password: string) =>
  Effect.try({
    try: () => {
      const value = structuredClone(raw) as { login?: { password?: unknown } | null }
      if (typeof value !== "object" || value === null || typeof value.login !== "object" || value.login === null)
        throw new Error()
      value.login.password = password
      return encode(value)
    },
    catch: () => fail("Cannot safely edit this login; nothing was changed"),
  })

// Everything about a login that a password change must leave alone.
const untouched = (item: Vault.Item) =>
  JSON.stringify({
    name: item.name,
    type: item.type,
    folderId: item.folderId ?? null,
    organizationId: item.organizationId ?? null,
    notes: item.notes ?? null,
    username: item.login?.username ?? null,
    totp: item.login?.totp ?? null,
    uris: (item.login?.uris ?? []).map(({ uri }) => uri ?? null),
    passkeys: item.login?.fido2Credentials?.length ?? 0,
    fields: (item.fields ?? []).map(({ name, value, type }) => [name ?? null, value ?? null, type]),
  })

export const password = Effect.fn("Password.password")(function* (options: Options) {
  if (!options.item.trim()) return yield* fail("An item title or ID is required; nothing was changed")
  const input = yield* Bw.privateInput(options.source, "password", "nothing was changed")
  return yield* check(options, Redacted.make(Bw.withoutLineEnding(input)))
})

// Compares the login's password with `value`, or with `apply` replaces it and reads it back.
export const check = Effect.fn("Password.check")(function* (
  options: Pick<Options, "item" | "apply">,
  value: Redacted.Redacted<string>,
) {
  const wanted = options.item.trim()
  const input = Redacted.value(value)
  if (!wanted || !input) return yield* fail("An item and a non-empty password are required; nothing was changed")

  const listed = yield* Vault.items().pipe(Effect.mapError((error) => fail(`${error.message}; nothing was changed`)))
  const matches = Bw.idPattern.test(wanted)
    ? listed.filter(({ item }) => item.id === wanted)
    : listed.filter(({ item }) => item.name.trim().toLowerCase() === wanted.toLowerCase())
  if (matches.length > 1) {
    return yield* fail(
      "More than one item has this title; pass the item ID from botwarden find instead. Nothing was changed",
    )
  }
  const match = matches[0]
  if (match === undefined) return yield* fail("No item with this title or ID was found; nothing was changed")
  const { item, raw } = match
  if (item.type !== Vault.LOGIN || !item.login) return yield* fail("Expected a Login item; nothing was changed")

  const receipt = {
    id: item.id,
    title: item.name,
    ref: Reference.format(item.id, Reference.builtIn("password")),
  }
  const current = item.login.password ?? ""
  if (!options.apply) return { ...receipt, matches: current === input }
  if (current === input) return { ...receipt, changed: false, verified: true }
  if ((item.login.fido2Credentials?.length ?? 0) > 0) {
    return yield* fail(
      "This login has a passkey, which a command-line edit may not preserve; change its password in the Bitwarden app. Nothing was changed",
    )
  }

  const template = yield* editedTemplate(raw, input)
  const uncertain = "Password update is unverified; check this item before retrying (Bitwarden details suppressed)"
  yield* Bw.bw(["edit", "item", item.id], { input: template, failure: `${uncertain}; edit request failed` })
  const stored = yield* Bw.json(Vault.Item, ["get", "item", item.id], { failure: `${uncertain}; read-back failed` })
  if (stored.id !== item.id || stored.login?.password !== input || untouched(stored) !== untouched(item)) {
    return yield* fail(`${uncertain}; read-back did not match`)
  }
  return { ...receipt, changed: true, verified: true }
})

export * as Password from "./password.js"
