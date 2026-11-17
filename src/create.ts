import { Effect, Redacted, Schema } from "effect"
import { Bw } from "./bw.js"
import { Reference } from "./reference.js"
import { Vault } from "./vault.js"

export interface Destination {
  readonly title: string
  readonly folder?: string | undefined
  readonly organization?: string | undefined
  readonly collection?: string | undefined
  readonly url?: string | undefined
  readonly notes?: string | undefined
}

// Only a validated ID, never bw's echo of the item, may reach output.
const Receipt = Schema.Struct({ id: Bw.Id, name: Schema.String, type: Schema.Number })

const { fail } = Bw

const CREDENTIAL = "credential"
const URL_FIELD = "url"

// bw takes an item as base64-encoded JSON, read from stdin so it never appears in argv.
export const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64")

export const apiCredential = Effect.fn("Create.apiCredential")(function* (destination: Destination, source: Bw.Source) {
  if (!destination.title.trim()) return yield* fail("A non-empty --title is required; nothing was created")
  const input = yield* Bw.privateInput(source, "credential", "nothing was created")
  return yield* storeApiCredential(destination, Redacted.make(Bw.withoutLineEnding(input)))
})

// Bitwarden has no API-credential item type. botwarden stores one as a secure note with a
// hidden `credential` field: unlike a login, it is never offered as a website password.
// Creates exactly once, then reads the item back and compares it before claiming success.
export const storeApiCredential = Effect.fn("Create.storeApiCredential")(function* (
  destination: Destination,
  value: Redacted.Redacted<string>,
) {
  const title = destination.title.trim()
  const { url, notes } = destination
  const credential = Redacted.value(value)
  if (!title || !credential.trim())
    return yield* fail("A title and a non-empty credential are required; nothing was created")
  if ((destination.organization === undefined) !== (destination.collection === undefined)) {
    return yield* fail("An organization item needs both --organization and --collection; nothing was created")
  }
  const nothingCreated = <A, R>(effect: Effect.Effect<A, Bw.Failure, R>) =>
    effect.pipe(Effect.mapError((error) => fail(`${error.message}; nothing was created`)))
  const { folderId, organizationId, collectionId } = yield* nothingCreated(Vault.resolveScope(destination))

  // Case-insensitive and whitespace-tolerant. Not an atomic lock against concurrent writers.
  const existing = yield* nothingCreated(Vault.items())
  const taken = existing.some(
    ({ item }) =>
      (item.organizationId ?? undefined) === organizationId && item.name.trim().toLowerCase() === title.toLowerCase(),
  )
  if (taken) {
    return yield* fail(
      "An item with this title already exists; nothing was created or overwritten. Use botwarden find to inspect it",
    )
  }

  const template = {
    type: Vault.SECURE_NOTE,
    name: title,
    notes: notes ?? null,
    favorite: false,
    reprompt: 0,
    folderId: folderId ?? null,
    organizationId: organizationId ?? null,
    collectionIds: collectionId === undefined ? null : [collectionId],
    secureNote: { type: 0 },
    fields: [
      { name: CREDENTIAL, value: credential, type: Vault.HIDDEN_FIELD },
      ...(url === undefined ? [] : [{ name: URL_FIELD, value: url, type: Vault.TEXT_FIELD }]),
    ],
  }
  const receipt = yield* Bw.json(Receipt, ["create", "item"], {
    input: encode(template),
    failure:
      "Creation may have succeeded, but its receipt could not be verified. Do not retry creation; inspect the vault with botwarden find first (Bitwarden details suppressed)",
  })

  const ref = Reference.format(receipt.id, Reference.custom(CREDENTIAL))
  const unverified = `Creation is unverified. Do not retry creation; inspect the vault by title with botwarden find first. Item reference: ${ref} (Bitwarden details suppressed)`
  if (receipt.name !== title || receipt.type !== Vault.SECURE_NOTE) return yield* fail(unverified)

  const stored = yield* Bw.json(Vault.Item, ["get", "item", receipt.id], { failure: unverified })
  const fields = stored.fields ?? []
  const credentials = fields.filter((field) => field.name === CREDENTIAL)
  const urls = fields.filter((field) => field.name === URL_FIELD)
  const matches =
    stored.id === receipt.id &&
    stored.name === title &&
    stored.type === Vault.SECURE_NOTE &&
    (stored.folderId ?? undefined) === folderId &&
    (stored.organizationId ?? undefined) === organizationId &&
    (collectionId === undefined || (stored.collectionIds ?? []).includes(collectionId)) &&
    credentials.length === 1 &&
    credentials[0]?.type === Vault.HIDDEN_FIELD &&
    credentials[0]?.value === credential &&
    (stored.notes ?? "") === (notes ?? "") &&
    (url === undefined || (urls.length === 1 && urls[0]?.value === url))
  if (!matches) return yield* fail(unverified)

  // Deliberately excludes field values, notes, URLs, and bw's extra metadata.
  return { id: receipt.id, title, kind: Vault.kind(Vault.SECURE_NOTE), field: CREDENTIAL, ref, verified: true }
})

export * as Create from "./create.js"
