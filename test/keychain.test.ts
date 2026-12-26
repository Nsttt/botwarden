import { BunServices } from "@effect/platform-bun"
import { describe, expect, test } from "bun:test"
import { Effect, Redacted } from "effect"
import { Session } from "../src/session.js"

// Opt-in, because it writes to the real macOS Keychain or Windows DPAPI store: `bun run test:keychain`.
// It uses its own service name and removes what it adds; the saved botwarden session is never touched.
const enabled = process.env.BOTWARDEN_KEYCHAIN_TEST === "1"
const store =
  process.platform === "darwin"
    ? { name: "macOS Keychain", make: Session.keychainStore }
    : process.platform === "win32"
      ? { name: "Windows DPAPI", make: Session.dpapiStore }
      : undefined

describe.skipIf(!enabled || store === undefined)(store?.name ?? "saved session store", () => {
  test("saves, replaces, reads back, and removes a session key", async () => {
    const first = `first-${"x".repeat(200)}`
    const second = "second key with spaces/+=="
    const result = await Effect.runPromise(
      Effect.gen(function* () {
        const saved = yield* store!.make("dev.botwarden.test")
        yield* saved.remove
        const empty = yield* saved.get
        expect(yield* saved.fingerprint).toBeUndefined()
        yield* saved.save(Redacted.make(first))
        const stored = yield* saved.get
        expect(yield* saved.fingerprint).toBe(Session.fingerprint(Redacted.make(first)))
        yield* saved.grant("folder-one")
        yield* saved.grant("folder-two")
        expect(yield* saved.grants).toEqual(["folder-one", "folder-two"])
        yield* saved.save(Redacted.make(second))
        const replaced = yield* saved.get
        expect(yield* saved.grants).toEqual([])
        expect(yield* saved.fingerprint).toBe(Session.fingerprint(Redacted.make(second)))
        yield* saved.grant("folder-three")
        yield* saved.remove
        const removed = yield* saved.get
        expect(yield* saved.grants).toEqual([])
        const reveal = (value: Redacted.Redacted<string> | undefined) =>
          value === undefined ? undefined : Redacted.value(value)
        return [reveal(empty), reveal(stored), reveal(replaced), reveal(removed)]
      }).pipe(Effect.provide(BunServices.layer)),
    )
    expect(result).toEqual([undefined, first, second, undefined])
    // Each helper starts powershell.exe on Windows, which takes about a second on CI.
  }, 90_000)

  test.skipIf(process.platform !== "darwin")(
    "the other computer is kept apart from the session",
    async () => {
      await Effect.runPromise(
        Effect.gen(function* () {
          const saved = yield* store!.make("dev.botwarden.test")
          const set = saved.setComputer!
          yield* set(undefined)
          expect(yield* saved.computer).toBeUndefined()
          expect(yield* saved.elsewhere).toBe(false)
          yield* set("me@laptop")
          yield* saved.save(Redacted.make("a key"))
          yield* saved.remove
          expect(yield* saved.computer).toBe("me@laptop")
          expect(yield* saved.elsewhere).toBe(true)
          yield* set(undefined)
          expect(yield* saved.computer).toBeUndefined()
        }).pipe(Effect.provide(BunServices.layer)),
      )
    },
    90_000,
  )
})
