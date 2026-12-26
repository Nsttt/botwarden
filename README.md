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

## Unlock and approve access

On macOS and Windows, when an agent needs a saved Bitwarden session, Botwarden shows the command name and the full working folder. The approval dialog has no password field. It leaves out arguments such as item names, search terms and child commands.

- **Deny** stops the command. Closing the dialog or waiting two minutes also stops it.
- **Allow once** covers this command, including any calls needed to verify a write.
- **Allow for session** lets any Botwarden command in this exact folder use the saved session, including reads and writes by other agents. Other folders need their own approval. Locking or replacing the session clears approvals.

If the vault is locked, Botwarden asks for your master password in a separate unlock dialog. Both dialogs show an AI badge on the Bitwarden or lock icon. You get two more tries for a mistyped password. Unlocking authorizes the command that asked. The password goes to `bw unlock` and the agent never sees it. Botwarden saves the returned session key in macOS Keychain or in a DPAPI-encrypted file under `%LOCALAPPDATA%` on Windows. If a saved key has expired, you may see the unlock dialog after approving access.

```sh
botwarden lock      # clear approvals, forget the saved session and lock the vault
botwarden status    # check the session source without prompting
botwarden unlock    # unlock ahead of time, in your terminal or through the dialog
```

Until you approve a folder for the session, `status` reports a saved session's vault state as `unknown`. Checking it would require passing the key to `bw`. Run the command you need to bring up the approval dialog.

### Answer on another computer

If your agent runs on one Mac and you sit at another, have the dialogs open where you are. On the Mac the agent uses, in your own terminal:

```sh
ssh your-laptop true                      # must work without asking anything
botwarden approve-on your-laptop          # asks you to confirm, then checks the connection
botwarden approve-on --this-computer      # moves the dialogs back
```

Use any name `ssh` accepts, including an alias from your SSH configuration. Both computers must be Macs, and you must be logged in to the other one's desktop with Remote Login turned on. Nothing is installed there: Botwarden sends its dialog over SSH, and your answer or master password comes back over the same encrypted connection. The dialog names the computer that asks. An approval still covers one command, or one folder on the computer that asked.

Botwarden refuses a host key it doesn't know, and SSH never asks anything itself. If the other computer can't be reached or the connection drops, the command fails and says so, nothing is approved, and the dialog closes. It doesn't fall back to this computer. `botwarden status` says where dialogs appear.

If a dialog can't be shown, including when `CI` or `BOTWARDEN_PROMPT=never` disables it, a saved session needs an existing approval for that folder. For unattended jobs and Linux, explicitly supply `BW_SESSION`. It takes priority over the saved session and runs without a dialog.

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

The approval dialog controls access through Botwarden. It cannot stop a program running as you from reading the underlying store directly or switching to an approved folder. Only grant session access where you trust the programs running under your OS account. Run `botwarden lock` to revoke access.

The same goes for `approve-on`. Whoever sits at the computer you name can approve access, so Botwarden asks you before it changes, and no environment variable or flag skips that. This stops an agent from redirecting the dialogs by accident or with a plain command. It cannot stop a program running as you that sets out to do it: such a program can type "yes" in a terminal it controls, change the Keychain entry, or edit your SSH configuration and known hosts so the name leads elsewhere. The computer you name also has to be one you trust with your master password.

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
