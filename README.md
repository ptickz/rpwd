# rpwd

[![ci](https://github.com/ptickz/rpwd/actions/workflows/ci.yml/badge.svg)](https://github.com/ptickz/rpwd/actions/workflows/ci.yml)

A small password manager for the terminal, written in Go.

I made it for one job: getting the password of an ssh server quickly. Open a split,
run `rpwd show 12`, paste the password, close the split. After the first unlock the master
password is not asked again for 3 hours, in any terminal.

- One encrypted file, its own format: Argon2id + XChaCha20-Poly1305, specified in
  [docs/vault-format.md](docs/vault-format.md).
- A background agent keeps the key in memory for the session; `rpwd lock` ends it.
- Pure Go, no cgo, no runtime configuration. Runs on macOS and Linux.

## Install

Requires Go 1.26 or newer.

```sh
go install github.com/ptickz/rpwd/cmd/rpwd@latest
```

Or from a clone: `make build` puts the binary in `bin/rpwd`.

## Usage

```sh
rpwd init                 # create a vault, asks for a master password (12+ characters)
rpwd add                  # add an entry: title, description, login, password
rpwd ls                   # list entries
rpwd show 1               # show entry 1 and copy its password to the clipboard
rpwd show 1 --print       # print the password to stdout instead
rpwd edit 1               # edit an entry, Enter keeps the current value
rpwd rm 1                 # delete an entry
rpwd status               # is the vault unlocked, and until when
rpwd lock                 # forget the key now
rpwd passwd               # change the master password
rpwd dump ~/backup        # copy the encrypted vault to a directory
rpwd dump ~/tmp --decrypt # write all entries to a plain CSV file
```

Entry IDs are never reused, so `rpwd show 12` always means the same entry.

Exit codes: `0` success, `1` error, `2` wrong master password, `3` entry not found,
`4` vault not initialized.

Copying to the clipboard works on macOS only for now; on Linux use `--print`.

## Files

| | macOS | Linux |
|---|---|---|
| vault | `~/Library/Application Support/rpwd/vault.rpwd` | `~/.local/share/rpwd/vault.rpwd` |
| backups | `…/rpwd/backups/` | `~/.local/share/rpwd/backups/` |
| agent socket | `$TMPDIR/rpwd/agent.sock` | `$XDG_RUNTIME_DIR/rpwd/agent.sock` |

The paths are fixed on purpose, there are no config files or environment variables to set.
Before every change (`add`, `edit`, `rm`, `passwd`) rpwd copies the whole vault file to
`backups/`. It keeps the 20 most recent backup files and deletes older ones.

To roll back, run `rpwd lock` and copy a backup over `vault.rpwd`. A backup made before
`rpwd passwd` still needs the old master password.

## How it works

```mermaid
flowchart LR
    P[master password] -- Argon2id --> KEK
    KEK -- unwraps --> DEK
    DEK -- decrypts --> V[entries]
    DEK -. kept for 3 h .-> A[agent]
```

`rpwd init` generates a random data key (DEK) that encrypts the entries. The DEK is stored in the
file header, encrypted with a key derived from the master password (KEK). On unlock rpwd starts
a detached copy of itself as the agent and passes it the DEK over a pipe. Later commands get the
key from the agent over a unix socket. The agent stops at the deadline or on `rpwd lock` and
wipes the key.

Every write goes to a temporary file that is synced and renamed over the vault, under a file
lock, so concurrent commands and crashes don't corrupt it.

What this protects against and what it does not: [SECURITY.md](SECURITY.md).

## Development

```sh
make install-deps   # golangci-lint and govulncheck into bin/
make test           # tests with the race detector
make lint           # linters for darwin and linux
make check          # format, fix, lint, vet
```

Package layout:

| Package | Role |
|---|---|
| `internal/vault` | entries in memory and the binary payload format |
| `internal/crypto` | header, key derivation, sealing |
| `internal/store` | atomic writes, backups, file lock |
| `internal/paths` | per-OS file locations |
| `internal/agent` | the session agent and its client |
| `internal/cli` | commands |

## License

[MIT](LICENSE)
