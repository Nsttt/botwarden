import { Effect, Schema } from "effect"
import { Bw } from "./bw.js"
import { Reference } from "./reference.js"

// `bw list items` returns every decrypted value in the vault. This module is the only
// one that holds them: `metadata` projects them away, and `resolve` hands back exactly
// the values that were asked for by reference.

const text = Schema.optionalKey(Schema.NullOr(Schema.String))

const Login = Schema.Struct({
  username: text,
  password: text,
  totp: text,
  passwordRevisionDate: text,
  uris: Schema.optionalKey(Schema.NullOr(Schema.Array(Schema.Struct({ uri: text })))),
  fido2Credentials: Schema.optionalKey(Schema.NullOr(Schema.Array(Schema.Unknown))),
})

export const Item = Schema.Struct({
  id: Schema.String,
  name: Schema.String,
  type: Schema.Number,
  folderId: text,
  organizationId: text,
  collectionIds: Schema.optionalKey(Schema.NullOr(Schema.Array(Schema.String))),
  notes: text,
  creationDate: text,
  revisionDate: text,
  login: Schema.optionalKey(Schema.NullOr(Login)),
  fields: Schema.optionalKey(
    Schema.NullOr(Schema.Array(Schema.Struct({ name: text, value: text, type: Schema.Number }))),
  ),
})
export interface Item extends Schema.Schema.Type<typeof Item> {}

export const LOGIN = 1
export const SECURE_NOTE = 2
export const TEXT_FIELD = 0
export const HIDDEN_FIELD = 1

const kinds: Record<number, string> = { 1: "login", 2: "secure-note", 3: "card", 4: "identity", 5: "ssh-key" }
const fieldTypes: Record<number, string> = { 0: "text", 1: "hidden", 2: "boolean", 3: "linked" }

export const kind = (type: number) => kinds[type] ?? "unknown"

const present = (value: string | null | undefined): value is string => typeof value === "string" && value !== ""

const UNRECOGNIZED_URL = "(unrecognized)"
const bareHost = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?$/i
const transientWord = /callback|oauth|invite|signup|register|activate|accept|forgot|reset|checkout/i

export interface TransientUrl {
  readonly url: string
  // The word in the stored URL that marks it as a one-time link.
  readonly looksLike: string
}

// Reports where a stored URL points and nothing else. Reset links, invites, and webhooks carry a credential in
// the path, so the path goes the same way as the query string, the fragment, and any user:password prefix.
// Anything that is not recognizably a site is not echoed at all.
const site = (input: string): { readonly url: string; readonly looksLike?: string } => {
  const beforeQuery = input.split(/[?#]/, 1)[0] ?? ""
  const looksLike = transientWord.exec(beforeQuery)?.[0].toLowerCase()
  const report = (url: string) => (looksLike === undefined ? { url } : { url, looksLike })
  try {
    const parsed = new URL(input)
    return report(parsed.host === "" ? UNRECOGNIZED_URL : `${parsed.protocol}//${parsed.host}`)
  } catch {
    // Bitwarden also accepts a bare domain, with or without a path.
    const host = beforeQuery.split("/", 1)[0] ?? ""
    return report(bareHost.test(host) ? host.toLowerCase() : UNRECOGNIZED_URL)
  }
}

export interface FieldInfo {
  readonly label: string
  readonly type: string
  // Present when the field can be read through a reference.
  readonly ref?: string
  // Whether the field is where this item keeps a secret.
  readonly secret: boolean
}

// Everything botwarden reports about an item. It has no values by construction.
export interface Metadata {
  readonly id: string
  readonly title: string
  readonly kind: string
  readonly folderId: string | null
  readonly organizationId: string | null
  readonly collectionIds: ReadonlyArray<string>
  // Sites only: scheme and host, never a path.
  readonly urls: ReadonlyArray<string>
  readonly transientUrls: ReadonlyArray<TransientUrl>
  readonly createdAt?: string
  readonly updatedAt?: string
  readonly passwordChangedAt?: string
  readonly passkey: boolean
  readonly fields: ReadonlyArray<FieldInfo>
}

export const describe = (item: Item): Metadata => {
  const custom = item.fields ?? []
  const named = (name: string) => custom.filter((field) => field.name === name).length
  const hidden = custom.some((field) => field.type === HIDDEN_FIELD && present(field.value))
  const builtIn = (name: Reference.BuiltIn, type: string, secret: boolean): FieldInfo => ({
    label: name,
    type,
    ref: Reference.format(item.id, Reference.builtIn(name)),
    secret,
  })
  const passwordChangedAt = item.login?.passwordRevisionDate ?? item.creationDate
  const sites = (item.login?.uris ?? []).flatMap(({ uri }) => (present(uri) ? [site(uri)] : []))
  return {
    id: item.id,
    title: item.name,
    kind: kind(item.type),
    folderId: item.folderId ?? null,
    organizationId: item.organizationId ?? null,
    collectionIds: item.collectionIds ?? [],
    urls: [...new Set(sites.map(({ url }) => url))],
    transientUrls: [
      ...new Map(
        sites.flatMap(({ url, looksLike }): ReadonlyArray<[string, TransientUrl]> =>
          looksLike === undefined ? [] : [[`${url} ${looksLike}`, { url, looksLike }]],
        ),
      ).values(),
    ],
    ...(present(item.creationDate) ? { createdAt: item.creationDate } : {}),
    ...(present(item.revisionDate) ? { updatedAt: item.revisionDate } : {}),
    ...(item.type === LOGIN && present(passwordChangedAt) ? { passwordChangedAt } : {}),
    passkey: (item.login?.fido2Credentials?.length ?? 0) > 0,
    fields: [
      ...(present(item.login?.username) ? [builtIn("username", "text", false)] : []),
      ...(present(item.login?.password) ? [builtIn("password", "hidden", true)] : []),
      ...(present(item.login?.totp) ? [builtIn("totp", "totp", true)] : []),
      // A secure note with no hidden field keeps its secret in the note body.
      ...(present(item.notes) ? [builtIn("notes", "note", item.type === SECURE_NOTE && !hidden)] : []),
      ...custom.map((field): FieldInfo => {
        const name = field.name ?? ""
        const readable =
          name !== "" &&
          named(name) === 1 &&
          (field.type === TEXT_FIELD || field.type === HIDDEN_FIELD) &&
          present(field.value)
        return {
          label: name || "(unnamed)",
          type: fieldTypes[field.type] ?? "unknown",
          ...(readable ? { ref: Reference.format(item.id, Reference.custom(name)) } : {}),
          secret: field.type === HIDDEN_FIELD,
        }
      }),
    ],
  }
}

const READ_FAILED = "Could not read items from Bitwarden (details suppressed)"

// One bw call for the whole vault. Raw entries stay verbatim because `bw edit item` takes them back.
export const items = Effect.fn("Vault.items")(function* () {
  const raw = yield* Bw.json(Schema.Array(Schema.Unknown), ["list", "items"], { failure: READ_FAILED })
  const decoded = yield* Schema.decodeUnknownEffect(Schema.Array(Item))(raw).pipe(
    Effect.mapError(() => Bw.fail(READ_FAILED)),
  )
  return decoded.map((item, index) => ({ item, raw: raw[index] }))
})

// Bitwarden organizes items by folder, organization, and collection rather than by vault.
export interface Scope {
  readonly folder?: string | undefined
  readonly organization?: string | undefined
  readonly collection?: string | undefined
}

export interface ScopeIds {
  readonly folderId?: string
  readonly organizationId?: string
  readonly collectionId?: string
}

const containers = { folder: "folders", organization: "organizations", collection: "collections" } as const
type Container = keyof typeof containers

const Named = Schema.Struct({ id: Schema.NullOr(Schema.String), name: Schema.String })

export const names = (container: Container) => Bw.json(Schema.Array(Named), ["list", containers[container]])

// Accepts an ID as is; a name costs one extra bw call and must match exactly one container.
const containerId = Effect.fn("Vault.containerId")(function* (container: Container, value: string) {
  const wanted = value.trim()
  if (Bw.idPattern.test(wanted)) return wanted
  const matches = (yield* names(container)).filter(
    (entry) => entry.id !== null && entry.name.trim().toLowerCase() === wanted.toLowerCase(),
  )
  if (matches.length > 1) return yield* Bw.fail(`More than one ${container} is named "${wanted}"; pass its ID instead`)
  const id = matches[0]?.id
  if (!id) return yield* Bw.fail(`No ${container} named "${wanted}" was found`)
  return id
})

export const resolveScope = Effect.fn("Vault.resolveScope")(function* (scope: Scope) {
  const ids: ScopeIds = {
    ...(scope.folder === undefined ? {} : { folderId: yield* containerId("folder", scope.folder) }),
    ...(scope.organization === undefined
      ? {}
      : { organizationId: yield* containerId("organization", scope.organization) }),
    ...(scope.collection === undefined ? {} : { collectionId: yield* containerId("collection", scope.collection) }),
  }
  return ids
})

// Filters here rather than with bw's own flags, which combine as OR. Every filter must hold.
const within = (ids: ScopeIds) => (entry: Metadata) =>
  (ids.folderId === undefined || entry.folderId === ids.folderId) &&
  (ids.organizationId === undefined || entry.organizationId === ids.organizationId) &&
  (ids.collectionId === undefined || entry.collectionIds.includes(ids.collectionId))

export const metadata = Effect.fn("Vault.metadata")(function* (scope: Scope = {}) {
  const ids = yield* resolveScope(scope)
  return (yield* items()).map(({ item }) => describe(item)).filter(within(ids))
})

const valueOf = (item: Item, field: Reference.Field): string | "ambiguous" | undefined => {
  if (field._tag === "BuiltIn") {
    const value = field.name === "notes" ? item.notes : field.name === "totp" ? undefined : item.login?.[field.name]
    return present(value) ? value : undefined
  }
  const matches = (item.fields ?? []).filter((candidate) => candidate.name === field.name)
  if (matches.length > 1) return "ambiguous"
  const match = matches[0]
  return match !== undefined && (match.type === TEXT_FIELD || match.type === HIDDEN_FIELD) && present(match.value)
    ? match.value
    : undefined
}

// Returns one value per reference, in order. A single item is fetched on its own;
// several are read from one item list, so a whole env file costs one bw call.
export const resolve = Effect.fn("Vault.resolve")(function* (references: ReadonlyArray<string>) {
  if (references.length === 0) return []
  const parsed = yield* Effect.try({
    try: () => references.map(Reference.parse),
    catch: (error) => Bw.fail(error instanceof Error ? error.message : "Invalid secret reference"),
  })
  const computed = (reference: Reference.Reference) =>
    reference.field._tag === "BuiltIn" && reference.field.name === "totp"
  const stored = [...new Set(parsed.filter((reference) => !computed(reference)).map(({ id }) => id))]
  const found = new Map<string, Item>()
  const only = stored[0]
  if (stored.length === 1 && only !== undefined) {
    const item = yield* Bw.json(Item, ["get", "item", only], {
      failure: `Could not read the item behind ${Reference.scheme}${only}; check the reference with botwarden find (details suppressed)`,
    })
    if (item.id === only) found.set(only, item)
  } else if (stored.length > 1) {
    for (const { item } of yield* items()) found.set(item.id, item)
  }
  const values: Array<string> = []
  for (const reference of parsed) {
    const name = Reference.format(reference.id, reference.field)
    if (computed(reference)) {
      const code = yield* Bw.bw(["get", "totp", reference.id], {
        failure: `Could not compute a one-time code for ${name} (details suppressed)`,
      })
      values.push(code.trim())
      continue
    }
    const item = found.get(reference.id)
    if (item === undefined) return yield* Bw.fail(`No item found for ${name}; check the reference with botwarden find`)
    const value = valueOf(item, reference.field)
    if (value === "ambiguous") {
      return yield* Bw.fail(`More than one field matches ${name}; rename the duplicates in Bitwarden`)
    }
    if (value === undefined) return yield* Bw.fail(`No value found at ${name}; check the reference with botwarden find`)
    values.push(value)
  }
  return values
})

export * as Vault from "./vault.js"
