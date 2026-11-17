import { idPattern } from "./bw.js"

// Bitwarden has no native secret references, so botwarden defines its own:
//
//   bw://<item-id>/password          a built-in field: username, password, totp, or notes
//   bw://<item-id>/field/<name>      a custom field, with its name percent-encoded
//
// Items are addressed by ID because Bitwarden allows any number of items to share a name.

export const scheme = "bw://"

const builtIns = ["username", "password", "totp", "notes"] as const
export type BuiltIn = (typeof builtIns)[number]

export type Field =
  | { readonly _tag: "BuiltIn"; readonly name: BuiltIn }
  | { readonly _tag: "Custom"; readonly name: string }

export interface Reference {
  readonly id: string
  readonly field: Field
}

export const builtIn = (name: BuiltIn): Field => ({ _tag: "BuiltIn", name })
export const custom = (name: string): Field => ({ _tag: "Custom", name })

export const format = (id: string, field: Field): string =>
  `${scheme}${id}/${field._tag === "BuiltIn" ? field.name : `field/${encodeURIComponent(field.name)}`}`

// The message never echoes the input: a value pasted where a reference belongs may be a secret.
const invalid = () =>
  new Error(
    "Invalid secret reference: expected bw://<item-id>/<username|password|totp|notes> or bw://<item-id>/field/<name>",
  )

export const parse = (text: string): Reference => {
  if (!text.startsWith(scheme)) throw invalid()
  const [id, ...path] = text.slice(scheme.length).split("/")
  if (id === undefined || !idPattern.test(id)) throw invalid()
  const [head, encoded] = path
  if (path.length === 1 && (builtIns as ReadonlyArray<string>).includes(head ?? "")) {
    return { id, field: builtIn(head as BuiltIn) }
  }
  if (path.length === 2 && head === "field" && encoded) {
    try {
      const name = decodeURIComponent(encoded)
      if (name) return { id, field: custom(name) }
    } catch {
      throw invalid()
    }
  }
  throw invalid()
}

export * as Reference from "./reference.js"
