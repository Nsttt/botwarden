// Builds standalone botwarden binaries for every supported platform into dist/, one archive each,
// plus SHA256SUMS. Each archive holds the binary, the agent skill, README, and LICENSE.
//
//   bun run build                  every target
//   bun run build darwin-arm64     only the named targets
//
// Bun cross-compiles every target from any host. Apple Silicon refuses to run an unsigned binary,
// so macOS binaries are ad-hoc signed, which needs a macOS host: release builds run on macOS.
import { $ } from "bun"
import { createHash } from "node:crypto"
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import packageJson from "../package.json" with { type: "json" }

const targets = {
  "darwin-arm64": "bun-darwin-arm64",
  "darwin-x64": "bun-darwin-x64",
  "linux-x64": "bun-linux-x64",
  "linux-arm64": "bun-linux-arm64",
  "windows-x64": "bun-windows-x64",
} as const
type Target = keyof typeof targets

const root = join(import.meta.dir, "..")
const dist = join(root, "dist")

const requested = process.argv.slice(2)
const unknown = requested.filter((name) => !(name in targets))
if (unknown.length > 0) {
  console.error(`Unknown target: ${unknown.join(", ")}. Choose from: ${Object.keys(targets).join(", ")}`)
  process.exit(1)
}
const selected = (requested.length > 0 ? requested : Object.keys(targets)) as Array<Target>

const darwin = selected.filter((name) => name.startsWith("darwin-"))
if (darwin.length > 0 && process.platform !== "darwin") {
  console.error(`${darwin.join(", ")} must be built on macOS, where they can be signed`)
  process.exit(1)
}

rmSync(dist, { recursive: true, force: true })
mkdirSync(dist, { recursive: true })

const archives: Array<string> = []
for (const name of selected) {
  const windows = name.startsWith("windows-")
  const folder = `botwarden-v${packageJson.version}-${name}`
  const staging = join(dist, folder)
  const binary = join(staging, windows ? "botwarden.exe" : "botwarden")
  mkdirSync(staging, { recursive: true })

  await $`bun build ${join(root, "src/main.ts")} --compile --minify --sourcemap --target=${targets[name]} --outfile=${binary}`
    .cwd(root)
    .quiet()
  if (name.startsWith("darwin-")) await $`codesign --sign - --force ${binary}`.quiet()

  cpSync(join(root, "skills"), join(staging, "skills"), { recursive: true })
  cpSync(join(root, "README.md"), join(staging, "README.md"))
  cpSync(join(root, "LICENSE"), join(staging, "LICENSE"))

  const archive = windows ? `${folder}.zip` : `${folder}.tar.gz`
  if (windows) await $`zip -qr ${archive} ${folder}`.cwd(dist)
  else await $`tar -czf ${archive} ${folder}`.cwd(dist)
  rmSync(staging, { recursive: true, force: true })
  archives.push(archive)
  console.error(`built ${archive}`)
}

const sums = archives
  .map(
    (archive) =>
      `${createHash("sha256")
        .update(readFileSync(join(dist, archive)))
        .digest("hex")}  ${archive}`,
  )
  .join("\n")
writeFileSync(join(dist, "SHA256SUMS"), `${sums}\n`)
console.error(`wrote ${archives.length} archives and SHA256SUMS to dist/`)
