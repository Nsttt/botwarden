import { BunServices } from "@effect/platform-bun"
import { describe, expect, test } from "bun:test"
import { Effect, Redacted } from "effect"
import { Session } from "../src/session.js"

// Opt-in, because it writes to the real macOS Keychain: `bun run test:keychain`.
// It uses its own service name and removes what it adds; the saved botwarden session is never touched.
const enabled = process.env.BOTWARDEN_KEYCHAIN_TEST === "1" && process.platform === "darwin"

describe.skipIf(!enabled)("macOS Keychain", () => {
  test("saves, replaces, reads back, and removes a session key", async () => {
    const first = `first-${"x".repeat(200)}`
    const second = "second key with spaces/+=="
    const result = await Effect.runPromise(
      Effect.gen(function* () {
        const store = yield* Session.keychainStore("dev.botwarden.test")
        yield* store.remove
        const empty = yield* store.get
        yield* store.save(Redacted.make(first))
        const saved = yield* store.get
        yield* store.save(Redacted.make(second))
        const replaced = yield* store.get
        yield* store.remove
        const removed = yield* store.get
        const reveal = (value: Redacted.Redacted<string> | undefined) =>
          value === undefined ? undefined : Redacted.value(value)
        return [reveal(empty), reveal(saved), reveal(replaced), reveal(removed)]
      }).pipe(Effect.provide(BunServices.layer)),
    )
    expect(result).toEqual([undefined, first, second, undefined])
  })
})
