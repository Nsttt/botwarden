// The entry point. bin/botwarden runs it from source; release binaries are compiled from it.
import { BunRuntime } from "@effect/platform-bun"
import { program } from "./cli.js"

BunRuntime.runMain(program)
