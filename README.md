# botwarden

Bitwarden for coding agents. Your agent finds, uses, and saves secrets without seeing them, and never needs your master password.

botwarden is a port of [2password](https://github.com/kitlangton/2password), which does the same job for 1Password. It wraps the Bitwarden CLI (`bw`). All output is JSON.

## Install

Requires [Bun](https://bun.sh/) and the [Bitwarden CLI](https://bitwarden.com/help/cli/), logged in with `bw login`.

```sh
bun add -g botwarden                # the CLI
bunx skills add Nsttt/botwarden     # teaches your agent to use it
```

The skill installs with [skills](https://github.com/vercel-labs/skills). You can also copy or symlink `skills/botwarden` into the agent's skills directory; every release archive includes it.

### Without Bun

Each [release](https://github.com/Nsttt/botwarden/releases) has a standalone binary for macOS (Apple Silicon and Intel), Linux (x64 and arm64), and Windows (x64). Download the archive for your platform, check it against `SHA256SUMS`, and put the binary on your `PATH`:

```sh
gh release download --repo Nsttt/botwarden --pattern '*darwin-arm64*' --pattern SHA256SUMS
shasum -a 256 -c --ignore-missing SHA256SUMS
tar -xzf botwarden-v*-darwin-arm64.tar.gz
mv botwarden-v*-darwin-arm64/botwarden ~/.local/bin/
```

### From a checkout

```sh
bun install
bun link          # puts `botwarden` on your PATH
```

## Unlock once

Bitwarden opens a vault with your master password and hands back a session key. When your agent runs a command and the vault is locked, botwarden shows a native dialog asking for your master password. It names the command and the folder it runs in, so you can tell what is asking. The password goes from the dialog to `bw unlock` and nowhere else; your agent never sees it.

The session key is then saved in macOS Keychain (on Windows, in a file under `%LOCALAPPDATA%` encrypted for your user with DPAPI), the command finishes, and every later command uses the saved session without asking again, until you end it:

```sh
botwarden lock      # forget the saved session and lock the vault
botwarden status    # is the vault unlocked, and where does the session come from?
botwarden unlock    # unlock ahead of time, in your terminal or through the dialog
```

You see at most one dialog per command, with two more tries for a mistyped password. Cancel it, or leave it for two minutes, and the command fails with a message telling the agent not to retry and to ask you instead.

On macOS and Windows the dialog is a native window showing the Bitwarden icon (when the app is installed) with an "AI" badge, so you can tell an agent is asking rather than the Bitwarden app itself. On a Linux desktop it uses `zenity` or `kdialog`. Where none can be shown (over SSH, in CI, or with `BOTWARDEN_PROMPT=never`), a locked vault fails with a message asking you to run `botwarden unlock` in your terminal. A session you export in `BW_SESSION` is never replaced by the dialog.

On Linux, or in CI, set `BW_SESSION` instead. It takes priority over a saved session.

## Use

```sh
botwarden find openai stripe        # returns bw:// references, never values
botwarden run --env "OPENAI_API_KEY=bw://<item-id>/field/credential" -- bun dev
botwarden env write .env.tpl "OPENAI_API_KEY=bw://<item-id>/field/credential"
botwarden env run .env.tpl -- bun dev
botwarden create api-credential --title "OpenAI API Key" --clipboard
botwarden password "GitHub" --clipboard --apply
```

Run `botwarden --help` to see all commands.

### References

Bitwarden has no secret references of its own, so botwarden defines one:

```
bw://<item-id>/password         a built-in field: username, password, totp, or notes
bw://<item-id>/field/<name>     a custom field, with its name percent-encoded
```

Items are addressed by ID because Bitwarden lets any number of items share a name. `find` returns ready-made references, so you rarely write one by hand. A `totp` reference resolves to the current one-time code.

### API keys

Bitwarden has no API-credential item type. `create api-credential` stores a secure note with a hidden `credential` field. A login would work too, but the browser extension would then offer your API key as a website password.

## Safety

- Only `read` and `env resolve` intentionally return or materialize a secret.
- `run` and `env run` inject plaintext into the command you choose. botwarden does not print the value, but the command can; only use them with commands you trust with that credential. The command does not inherit `BW_SESSION`, `BW_PASSWORD`, or Bitwarden API keys.
- New secrets come in through the clipboard or a pipe, never as arguments. Every write is read back and compared before it is reported as done.
- Writes are never retried automatically.
- A value passed where a reference belongs is refused without being echoed.

### What the saved session can reach

This is the main difference from 2password, and it matters. A 1Password service account can be limited to one vault. A Bitwarden session key cannot be limited: it opens everything your account can see, and it stays valid until you run `botwarden lock` (or `bw lock`, or unlock again elsewhere). Any process running as your user can ask Keychain for it, or on Windows decrypt the DPAPI file.

So the boundary is your user account, not a vault. botwarden has no scoped access and does not try to imitate one: an agent with a session can reach your whole vault, and `botwarden lock` is how you take that away.

## Other differences from 2password

- **Scopes.** 1Password has vaults. Bitwarden has folders, organizations, and collections, so `--vault` becomes `--folder`, `--organization`, and `--collection`. Each takes a name or an ID, and when you give several, all must match.
- **Speed.** Each `bw` call takes a couple of seconds, so botwarden makes as few as it can: one for `find` however many queries you give it, and one for a whole env file.
- **Freshness.** `bw` answers from a local copy of the vault. `unlock` syncs it; run `botwarden sync` if an item you just added elsewhere is missing.
- **Platforms.** A saved session and `--clipboard` need macOS or Windows. On Windows, `bw`, PowerShell, and the command you `run` are found through `PATH` only, never the current directory, so a program planted in a repository cannot stand in for them.
- **Passkeys.** `password --apply` refuses logins that have a passkey, because a command-line edit may not preserve it.

For cards, identities, SSH keys, attachments, sharing, and deleting, use `bw` directly.

## Development

```sh
bun run check          # format, lint, typecheck, test
bun run build          # release archives for every platform in dist/ (macOS host: it signs the macOS ones)
bun run test:keychain  # opt-in: round-trips a test entry through the real Keychain (macOS) or DPAPI store (Windows)
```

The tests run against a fake `bw` in `test/fixtures/bin`, so they never touch a real vault. Two tests call the real `bw`, using commands that need no login.

MIT. Portions derived from 2password by Kit Langton.
