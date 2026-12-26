---
name: botwarden
description: Use for any password, API key, token, credential, secret, or Bitwarden task, including finding credentials, injecting them into commands or env files, saving new API keys, checking or updating login passwords, and auditing a vault. Prefer the botwarden CLI over raw bw whenever it covers the task.
---

# botwarden

`botwarden` wraps the Bitwarden CLI (`bw`) so you can work with secrets without seeing them. All output is JSON.

## Rules

- Never print, log, summarize, or repeat secret values. Pass `bw://` references around instead.
- Never ask the user for their master password in the conversation, and never run `bw unlock` or `bw login` yourself.
- Just run the command you need. Botwarden may ask the user to approve access or unlock a locked vault. Don't run `status` or `unlock` first.
- If approval is denied, unavailable or times out, the other computer that shows the dialogs can't be reached, the user cancels unlock, or the password is rejected, stop and ask the user how to continue. Never retry on your own or try to bypass approval by changing folders, reading the session store or using raw `bw`.
- If a command says the vault is locked and no dialog could be shown, or Bitwarden is not logged in, stop and ask the user to run `botwarden unlock` (or `bw login`) in their own terminal. Then retry once.
- Each call takes a few seconds. Batch a task's work into as few commands as possible: many queries in one `find`, many references in one env file run with `env run`.
- Never retry a write that failed or reported "unverified". Run `find` first to check whether it already happened.
- Don't run `bw list items` or `bw get item` yourself. They print every value in plaintext.

## Find credentials

```bash
botwarden find openai anthropic "github actions"   # many queries, one call
botwarden find stripe --folder Work
botwarden find database --organization Acme --collection Infra
```

Each match appears once as `{ ref, title, kind }`, with `queries` when you asked several. A query that matches nothing returns `suggestions` with close titles (typos included) from the same lookup. Use those rather than searching again. It never returns values.

A reference looks like `bw://<item-id>/password` or `bw://<item-id>/field/<name>`. Copy references from `find`; don't construct them from memory. One item can offer several: a login may have `password`, `totp`, and hidden custom fields.

If the user says an item exists and `find` doesn't show it, run `botwarden sync` once and search again. Bitwarden answers from a local copy of the vault.

## Use credentials

```bash
botwarden run --env "OPENAI_API_KEY=bw://<item-id>/field/credential" -- bun run dev
botwarden env write .env.tpl "OPENAI_API_KEY=bw://<id>/field/credential" "DB_PASSWORD=bw://<id>/password"
botwarden env run .env.tpl -- bun run dev       # preferred: no plaintext on disk
botwarden env resolve .env.tpl --output .env    # only when a real file is required (mode 0600)
botwarden read "bw://<item-id>/password"        # last resort: prints the value
```

All references in a template resolve with one call. Never loop over `read`. A `.env.tpl` that holds only `bw://` references is safe to inspect; a resolved `.env` is plaintext. Ordinary `NAME=value` lines in a template are passed to the command as written.

`run` and `env run` keep the secret out of argv, the template, and botwarden's own output, but the selected child process receives plaintext in its environment. Treat that child as a trusted secret consumer: do not inject credentials into environment-dump or debug commands, or helpers whose purpose is to reveal the value.

A `totp` reference resolves to the current one-time code, which expires within seconds. Resolve it immediately before use.

## Save a new API key

```bash
botwarden create api-credential --title "OpenAI API Key" --clipboard
some-command-that-prints-a-key | botwarden create api-credential --title "OpenAI API Key" --stdin
botwarden create api-credential --title "Deploy Token" --folder Work --stdin
botwarden create api-credential --title "Deploy Token" --organization Acme --collection Infra --stdin
```

- Never put the value in an argument, a command substitution, or a temporary file, and never read the clipboard into the conversation first.
- With no destination, the item goes in the user's individual vault. Use `--folder`, or `--organization` with `--collection`, when the user names one.
- Optional `--url` and `--notes` take non-secret metadata only.
- Success means exit 0 and `"verified": true`. Reuse the returned `ref`; don't `read` it to double-check.
- A title that already exists is refused, and nothing is ever overwritten.

The item is a secure note with a hidden `credential` field.

## Check or update a login password

```bash
botwarden password "Example Airline" --clipboard           # compare only
botwarden password "Example Airline" --clipboard --apply   # update, then verify
```

The item is a title that matches exactly one item, or an item ID. If the title is ambiguous, use the ID from `find` or `inventory`. The command refuses logins that have passkeys; tell the user to change those in the Bitwarden app.

## Audit a vault

```bash
botwarden inventory --folder Work   # item and field metadata, never values; URLs appear as sites only
botwarden audit                     # duplicate titles, unfiled machine credentials, old passwords, one-time links
```

Treat findings as candidates for review. Propose renames or changes, and only make them after the user approves.

## Access

On macOS and Windows the user can deny a saved session request, allow one command, or allow all Botwarden commands in this exact folder until the session is locked or replaced. A locked vault asks the user for their master password through the unlock dialog. Unlocking covers that command only. Batch related queries to minimize interruptions.

The user can have these dialogs open on another Mac of theirs. Never run `botwarden approve-on` to change that, and never confirm it for them. When nobody answers a dialog, or the other computer can't be reached, the error says so. That is not a refusal, but still stop: tell the user, who may not have seen the dialog. If they are at another Mac, tell them they can run `botwarden approve-on <ssh-name>` themselves in a terminal on this computer.

- `botwarden status` never asks for approval, and `dialogsOn` says which computer shows the dialogs. A saved session with vault state `unknown` needs approval in this folder.
- `botwarden lock` ends access. Run it only when the user asks.
- `BW_SESSION` in the environment overrides the saved session for unattended use (Linux, CI). Never request a session key in chat.
- The session reaches the user's whole vault, not a subset. Read only what the task needs.

## Item conventions

- API keys are secure notes with a hidden `credential` field and a title like `<Provider> API Key` or `<Provider> <Purpose> API Key`.
- Logins use the built-in `password` field and a title like `<Provider>` or `<Provider> <Account>`.
- Keep one current secret per item. Give custom fields unique names: two fields with the same name cannot be referenced.

## Report anything that goes poorly

botwarden is built for agents, so your experience is how it improves. Tell the user if a command fails unexpectedly, you had to work around it, the output is awkward, or anything in this skill is unclear or wrong.

Include the output of `botwarden doctor` (versions and setup; it never unlocks or prompts and is safe to share), the command you ran, and what you expected versus what happened. Never include secret values, item titles, folder or organization names, or `bw://` references. Replace them with placeholders.

## Everything else

Use raw `bw` for cards, identities, SSH keys, attachments, sharing, moving, and deleting. Pass plaintext through encoded JSON on stdin, never in arguments. After discovery, refer to items by ID.
