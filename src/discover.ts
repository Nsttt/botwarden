import { Effect } from "effect"
import { Vault } from "./vault.js"

// The item and field are already part of `ref`.
export interface SecretMatch {
  readonly ref: string
  readonly title: string
  readonly kind: string
}

const words = (input: string) =>
  input
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)

const distance = (a: string, b: string) => {
  let previous = Array.from({ length: b.length + 1 }, (_, index) => index)
  for (let i = 1; i <= a.length; i++) {
    const current = [i]
    for (let j = 1; j <= b.length; j++) {
      current[j] = Math.min(previous[j]! + 1, current[j - 1]! + 1, previous[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1))
    }
    previous = current
  }
  return previous[b.length]!
}

// How close a title comes to a query that matched nothing (0..1): each term
// scores its best title word, so typos like "databse" still find "Database".
const closeness = (terms: ReadonlyArray<string>, title: string) => {
  const candidates = words(title)
  const score = (term: string) =>
    Math.max(
      0,
      ...candidates.map((word) =>
        word.includes(term) || (word.length >= 3 && term.includes(word))
          ? 1
          : 1 - distance(term, word) / Math.max(term.length, word.length),
      ),
    )
  return terms.reduce((sum, term) => sum + score(term), 0) / terms.length
}

const SUGGESTION_THRESHOLD = 0.6
const SUGGESTIONS_PER_MISS = 3

const secretsOf = (items: ReadonlyArray<Vault.Metadata>): ReadonlyArray<SecretMatch> =>
  items.flatMap((item) =>
    item.fields.flatMap((field) =>
      field.secret && field.ref !== undefined ? [{ ref: field.ref, title: item.title, kind: item.kind }] : [],
    ),
  )

// Matches are listed once, with the queries they answer when several were asked.
// A query that matches nothing returns close titles as suggestions instead, from
// the same item list, so a typo never costs another slow bw call.
export const find = Effect.fn("Discover.find")(function* (queries: ReadonlyArray<string>, scope: Vault.Scope = {}) {
  const listed = yield* Vault.metadata(scope)
  const searches = [...new Set(queries)].map((query) => {
    const terms = query.toLowerCase().split(/\s+/).filter(Boolean)
    const items =
      terms.length === 0 ? [] : listed.filter((item) => terms.every((term) => item.title.toLowerCase().includes(term)))
    const suggested =
      items.length > 0 || terms.length === 0
        ? []
        : listed
            .map((item) => ({ item, score: closeness(terms, item.title) }))
            .filter(({ score }) => score >= SUGGESTION_THRESHOLD)
            .toSorted((a, b) => b.score - a.score || a.item.title.localeCompare(b.item.title))
            .slice(0, SUGGESTIONS_PER_MISS)
            .map(({ item }) => item)
    return { query, items, suggested }
  })
  const matches = new Map<string, SecretMatch & { queries: Array<string> }>()
  for (const { query, items } of searches) {
    for (const match of secretsOf(items)) {
      const existing = matches.get(match.ref)
      if (existing) existing.queries.push(query)
      else matches.set(match.ref, { ...match, queries: [query] })
    }
  }
  const suggestions = searches.flatMap(({ query, suggested }) =>
    secretsOf(suggested).map((match) => ({ query, ...match })),
  )
  return {
    matches: [...matches.values()]
      .map(({ queries: answered, ...match }) => (searches.length === 1 ? match : { ...match, queries: answered }))
      .toSorted((a, b) => a.title.localeCompare(b.title) || a.ref.localeCompare(b.ref)),
    ...(suggestions.length === 0 ? {} : { suggestions }),
  }
})

// Folder and organization names cost one bw call each, made only when some item needs them.
const containerNames = Effect.fn("Discover.containerNames")(function* (
  container: "folder" | "organization",
  needed: boolean,
) {
  if (!needed) return new Map<string, string>()
  return new Map(
    (yield* Vault.names(container)).flatMap(({ id, name }): ReadonlyArray<[string, string]> =>
      id === null ? [] : [[id, name]],
    ),
  )
})

export const inventory = Effect.fn("Discover.inventory")(function* (scope: Vault.Scope = {}) {
  const items = yield* Vault.metadata(scope)
  const folders = yield* containerNames(
    "folder",
    items.some((item) => item.folderId !== null),
  )
  const organizations = yield* containerNames(
    "organization",
    items.some((item) => item.organizationId !== null),
  )
  return items
    .map((item) => ({
      id: item.id,
      title: item.title,
      kind: item.kind,
      folder: item.folderId === null ? null : (folders.get(item.folderId) ?? item.folderId),
      organization:
        item.organizationId === null ? null : (organizations.get(item.organizationId) ?? item.organizationId),
      urls: item.urls,
      ...(item.createdAt === undefined ? {} : { createdAt: item.createdAt }),
      ...(item.updatedAt === undefined ? {} : { updatedAt: item.updatedAt }),
      ...(item.passwordChangedAt === undefined ? {} : { passwordChangedAt: item.passwordChangedAt }),
      ...(item.passkey ? { passkey: true } : {}),
      fields: item.fields.map(({ label, type, ref }) => ({ label, type, ...(ref === undefined ? {} : { ref }) })),
    }))
    .toSorted(
      (a, b) =>
        (a.organization ?? "").localeCompare(b.organization ?? "") ||
        (a.folder ?? "").localeCompare(b.folder ?? "") ||
        a.title.localeCompare(b.title),
    )
})

const machineKinds = new Set(["secure-note", "ssh-key"])

export const audit = Effect.fn("Discover.audit")(function* (scope: Vault.Scope = {}) {
  const items = yield* Vault.metadata(scope)
  const cutoff = new Date()
  cutoff.setFullYear(cutoff.getFullYear() - 5)
  const oldPasswordCutoff = cutoff.toISOString()
  const filed = (item: Vault.Metadata) => item.folderId !== null || item.organizationId !== null
  return {
    summary: {
      items: items.length,
      filed: items.filter(filed).length,
      unfiled: items.filter((item) => !filed(item)).length,
    },
    duplicateTitles: [...Map.groupBy(items, (item) => item.title.trim().toLowerCase()).values()]
      .filter((group) => group.length > 1)
      .map((group) => ({ title: group[0]?.title ?? "", items: group.map(({ id, title }) => ({ id, title })) })),
    unfiledMachineCredentials: items
      .filter((item) => !filed(item) && machineKinds.has(item.kind))
      .map((item) => ({ id: item.id, title: item.title, kind: item.kind })),
    oldPasswords: items
      .filter((item) => item.passwordChangedAt !== undefined && item.passwordChangedAt < oldPasswordCutoff)
      .map(({ id, title, passwordChangedAt }) => ({ id, title, passwordChangedAt })),
    urlsToReview: items.flatMap((item) =>
      item.transientUrls.length === 0 ? [] : [{ id: item.id, title: item.title, urls: item.transientUrls }],
    ),
  }
})

export * as Discover from "./discover.js"
