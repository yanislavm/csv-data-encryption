# csvcrypt

Command line tool that encrypts and decrypts the **individual values** of a CSV file.
The row/column structure stays intact, only each value between the separators is replaced
by an encrypted, base64 encoded token.

```
$ csvcrypt encrypt -i people.csv -o people.enc.csv
Password:
Confirm password:
$ csvcrypt decrypt -i people.enc.csv -o people.csv
Password:
```

## Usage

```
csvcrypt encrypt [flags]
csvcrypt decrypt [flags]
csvcrypt version

  -i, -in         input file, "-" for stdin (default "-")
  -o, -out        output file, "-" for stdout (default "-")
  -p, -password   password (default: $CSVCRYPT_PASSWORD, otherwise prompted)
  -d, -delimiter  single character, "tab" or "\t" (default ",")
  -skip-header    leave the first row untouched
```

The password is taken from `-password`, then `$CSVCRYPT_PASSWORD`, then an interactive
prompt (with confirmation when encrypting). A command line password is visible in the
process list, so prefer the prompt or the environment variable.

Input and output may be the same file (in-place); output is written to a temporary file and
renamed, so a failed run (e.g. wrong password) never damages the original.

## Security

- Each value is sealed with XChaCha20-Poly1305 (authenticated encryption) using a fresh random 192-bit nonce, so equal values encrypt differently and nonce reuse is not a concern.
- The key is derived from the password with Argon2id (RFC 9106: 64 MiB, t=3, p=4) and a random per-file salt.
- Every value carries a format version and the salt (authenticated), so values are self-contained.
- Empty values are encrypted too. Number of rows and columns, and approximate value lengths, are **not** hidden.
- A wrong password or tampered value fails with an error that names the row and column.

## Development

```
go test -race ./...
go build -o csvcrypt .
```

## Releases

Every push to `main`/`master` whose tests pass on Linux, macOS and Windows is released
automatically: CI tags the next version (patch bump by default; put `[minor]` or `[major]` in the
commit message for those; the first release is `v0.1.0`) and uses GoReleaser to publish
Linux, macOS and Windows (amd64/arm64) binaries and checksums to a GitHub release.

Pushing a tag like `v1.0.0` by hand also runs the release workflow.
```
git tag v1.0.0 && git push origin v1.0.0
```
