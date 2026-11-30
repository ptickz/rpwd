# Security

rpwd keeps passwords for a single user on their own machine. This page says what it protects
against and what it does not, so you can judge whether that fits your case.

## What rpwd protects against

- **A stolen vault file or backup.** Entries are encrypted with XChaCha20-Poly1305 under a
  random 256-bit key. That key is wrapped with a key derived from the master password by
  Argon2id (3 passes, 64 MiB, 4 threads). Guessing the password offline costs one Argon2id run
  per guess. The master password must be at least 12 characters.
- **A modified or truncated file.** The header and the payload are authenticated, so any
  change makes decryption fail instead of returning altered entries.
  See [docs/vault-format.md](docs/vault-format.md).
- **Other users on the same machine.** The vault, backups and dumps are created with mode
  `0600` in directories with mode `0700`. rpwd warns when the vault file is readable by others.
  The agent socket lives in a `0700` directory.
- **A crash during a save.** The new file is written to a temporary file, synced and renamed
  over the old one. Before that, the whole previous file is copied to `backups/`; the 20 most
  recent backup files are kept.

## The agent

After you enter the master password, rpwd starts a background agent that keeps the vault key
in memory for 3 hours, so other commands and other terminals don't ask for the password again.

- The deadline is absolute and checked against the wall clock, so time spent with the laptop
  asleep counts. The session is not extended by activity.
- `rpwd lock` stops the agent and wipes the key at once. `rpwd passwd` does the same.
- The agent holds only the vault key, never the master password. Clients read and write the
  vault themselves under a file lock.
- Any process running as your user can connect to the socket and get the key while the agent
  is running. The socket directory permissions keep other users out, but not your own processes.

## What rpwd does not protect against

- **Malware running as your user.** It can ask the agent for the key, read the vault while it is
  open, log your keystrokes or read the clipboard.
- **root or anyone with access to your memory.** Keys are wiped after use, but Go does not
  guarantee that no copy is left, and memory is not locked against swapping.
- **The clipboard.** `rpwd show` copies the password to the clipboard (macOS), and it stays
  there until something else replaces it. Use `rpwd show <id> --print` to avoid the clipboard.
- **Plain-text dumps.** `rpwd dump <dir> --decrypt` writes every password in CSV. Delete the
  file once you are done with it.
- **A weak master password.** Argon2id slows guessing down, it does not make a short or common
  password safe.

## Reporting a vulnerability

Please report it privately through
[GitHub security advisories](https://github.com/ptickz/rpwd/security/advisories/new)
rather than in a public issue.
