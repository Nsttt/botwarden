# botwarden

A Bun + Effect v4 CLI over the Bitwarden CLI (`bw`). A port of [2password](https://github.com/kitlangton/2password).

## Purpose

Let a coding agent use credentials as freely as a trusted teammate would, without the human babysitting it and without the secret ever entering the model's context. `bw` was built for a person at a terminal: it prompts for the master password, prints decrypted items, and takes seconds per call. botwarden adapts it to an agent.

Optimize, in order:

1. **Human interruptions per task.** At most one unlock dialog per session, and zero after it. A command never prompts in the terminal or hangs; a dialog gives up after two minutes.
2. **Plaintext in the model's context.** Zero by default. Agents pass `bw://` references; revealing a value is always an explicit, named command.
3. **Agent success on the first try.** One obvious command per goal, compact JSON, and errors that say what to do next.
4. **Trustworthy writes.** Never lose, duplicate, or silently overwrite a credential.

Not goals: being a vault, being a sandbox (a child given a secret by `run` can do anything with it), or replacing `bw` for administration. Keep the interface small: it is the product.

```sh
bun install
bun run check                 # format check, lint, typecheck, tests: what CI runs
bun run format                # oxfmt
bun run test                  # never touches a real vault, clipboard, Keychain, or DPAPI store
bun run bin/botwarden --help
```

## Map

```
bin/botwarden               runs src/main.ts from source
src/main.ts                 entry point; release binaries are compiled from it
src/cli.ts                  command table: flags -> module call -> JSON on stdout; no logic
src/bw.ts                   the subprocess seam: bw / json / exec, privateInput, program, Failure, Credentials
src/session.ts              where the session key comes from (BW_SESSION, saved store) and unlock/lock/status/sync
src/prompt.ts               the native unlock dialog: detection, the dialogs, and their answers
src/remote.ts               shows a dialog on another Mac over SSH: the ssh call, its options, and what counts as an answer
src/computer.ts             approve-on: which computer shows the dialogs, with the user's consent
src/unlock.jxa              macOS dialog, run inline through osascript; unlock.win.ps1 is the Windows one
src/keychain.jxa            macOS Keychain bridge, run inline through osascript; the key crosses stdin/stdout only
src/credential.win.ps1      Windows counterpart: DPAPI-encrypted file, run inline through powershell
scripts/build.ts            compiles the release archives and SHA256SUMS into dist/
src/vault.ts                the only module that holds decrypted items: projects metadata, resolves references
src/reference.ts            the bw:// reference format
src/discover.ts             find (with near-miss suggestions), inventory, audit
src/doctor.ts               doctor: versions and state, never unlocks; asks Keychain only whether another computer is set
src/env.ts                  read, run, env write/resolve/run
src/create.ts               create api-credential
src/password.ts             password compare/update
src/arguments.ts            keeps arguments after `--` away from the flag parser
skills/botwarden/SKILL.md   the agent skill we ship; keep it in sync with the CLI
test/fixtures/bin/bw        fake bw (bw.cmd launches it on Windows); tests assert its recorded calls
test/fixtures/ssh           fake ssh, given to Prompt.native; no environment variable can select it
```

## Invariants

These are security properties. Do not weaken them.

1. Secrets never appear in argv, stdout (except `read` and `env resolve`), stderr, or error messages. Plaintext reaches bw only through `Bw.bw(args, { input })`, base64-encoded on stdin.
2. bw's stdout never reaches an error. Any call that sends or reveals plaintext passes `failure: "..."`, which replaces bw's stderr with that fixed message. Only bw's fixed "locked" and "not logged in" strings are recognized.
3. Writes run once, then the result is read back and compared. A failure after a write must say it is unverified and must not be retried. Never add automatic retries.
4. Every bw call runs with `--nointeraction`. Never let bw prompt; only `unlock`, run by the user in a terminal, may. (botwarden itself asks in a terminal only for `approve-on`.) A locked vault is unlocked through botwarden's own dialog (`src/prompt.ts`), at most once per command, and the master password reaches only the one `bw unlock --passwordenv` child. A declined dialog is final for that command.
5. bw calls are slow, so batch: `find`, `inventory`, and a multi-reference env file each cost one `list items`.
6. `run` and `env run` strip `BW_SESSION`, `BW_PASSWORD`, and Bitwarden API keys from the child's environment.
7. On Windows, every program botwarden starts resolves through `PATH` only (`Bw.program`), never the current directory.
8. Only the user chooses the computer that shows dialogs (`src/computer.ts`), by answering on this one. Never add an environment variable or flag that sets it or skips the question. A dialog there (`src/remote.ts`) runs through `/usr/bin/ssh` with strict host keys and `BatchMode`. The remote command is fixed, and the request crosses stdin as data. Anything but a complete, expected answer from a clean exit is a failure, never an approval, and never falls back to a dialog here.
9. A refusal, a timeout, and an unreachable computer have different messages.
10. Results are JSON on stdout and notices go to stderr. Every expected error is a `Bw.Failure`, printed as `botwarden: <message>` with exit code 1.

## Changing things

- Put logic in a module function that returns a plain object and fails with `Bw.fail(message)`. In `cli.ts`, only parse flags and `print` the result.
- Test against the fake `bw` (see `test/harness.ts`). Assert the exact bw calls, and assert that the fixture's `SECRET` sentinels never appear in stdout, stderr, or errors.
- For a user-facing change, update `skills/botwarden/SKILL.md`, and `README.md` when setup or the differences from 2password change.
- `bun run test:keychain` is an opt-in test against the real Keychain (macOS) or DPAPI store (Windows), using a disposable entry. CI runs it on Windows.
- Release binaries have no source tree beside them. Never read a file relative to `import.meta.url` at run time; import it as text (`with { type: "text" }`) so `bun build --compile` embeds it. CI compiles and runs a binary on every platform to catch this.

## Release

Releases are automated with release-please (`.github/workflows/release.yml`), so commit messages must follow Conventional Commits: `feat` bumps the minor version (pre-1.0), `fix` the patch.

1. Every push to `main` updates an open release PR with the next version and `CHANGELOG.md`.
2. Merging that PR tags `vX.Y.Z` and creates the GitHub release.
3. The workflow then builds every binary on macOS, runs each main one on its own platform, and attaches the archives and `SHA256SUMS` to the release.
4. Once the binaries pass, the `npm` job publishes the package to npm with trusted publishing (OIDC, no token), so `bun add -g botwarden` gets the new version.

The release PR is opened by GitHub Actions, so CI does not run on it automatically; it only changes the version and changelog. To build archives locally, run `bun run build` on a Mac.
