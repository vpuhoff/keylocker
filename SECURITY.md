# Security Policy

## Supported versions

Only the latest release published on [PyPI](https://pypi.org/project/keylocker/) receives security fixes. Please upgrade before reporting an issue.

## Reporting a vulnerability

Do **not** open a public issue for a suspected vulnerability.

- Preferred: use GitHub's [private vulnerability reporting](https://github.com/vpuhoff/keylocker/security/advisories/new) for this repository.
- Alternative: email the maintainer, vpuhoff, at vpuhoff@live.ru.

Please include the keylocker and Python versions, a minimal reproduction, and the impact you expect. This is a single-maintainer project: there is no guaranteed response time, but reports are handled on a best-effort basis and reporters are credited if they wish.

## What keylocker does

keylocker encrypts individual scalar values in YAML files. A value tagged `!SEC` holds a [Fernet](https://cryptography.io/en/latest/fernet/) token (from the `cryptography` package). The `!ENV` tag reads a value from an environment variable. YAML is parsed with a subclass of `yaml.SafeLoader`, so arbitrary Python objects are not constructed.

Keys are resolved in this order:

1. `KEYLOCKER_SECRET_KEY` environment variable (one or more keys; if set, key files are ignored);
2. the key file given explicitly or via `KEYLOCKER_KEY_FILE`;
3. `./storage.key` in the current directory.

The first key is used to encrypt; all listed keys are tried for decryption (`MultiFernet`), which is what `rotate` relies on.

## Threat model

### Assets

- Plaintext of `!SEC` values.
- The Fernet key(s).

### Attacker capabilities considered

- Can read the encrypted YAML file (for example a public or leaked repository, a backup, CI logs of the file) but does **not** have the key.
- Can modify the encrypted YAML file but does not have the key.

### What keylocker protects against

- **Disclosure of secret values from the YAML file alone.** Fernet uses AES-128-CBC with a random IV; without the key the values are not recoverable. Each encryption uses a fresh IV, so encrypting the same value twice gives different tokens and equal plaintexts are not revealed by equal ciphertexts. (`edit` and `rotate` reuse an existing token for a value that did not change, to keep diffs small, so unchanged values do keep identical tokens across edits.)
- **Undetected tampering with an individual token.** Fernet tokens carry an HMAC-SHA256; a modified, truncated or wrong-key token fails to decrypt and an error is reported instead of returning garbage.
- **Accidental exposure via lax key file permissions.** Key files are created with mode `0600` (directories `0700`) on POSIX, without following symlinks, and are never overwritten unless requested (`init --force` / `--rotate`).
- **Partially written files.** Rewrites of YAML and key files are done by writing a temporary file in the same directory and atomically replacing the target.
- **Secrets in terminal history / on screen** when using the interactive prompt (`getpass`, hidden and confirmed) or stdin for `encrypt`.

### Non-goals and limitations

keylocker does **not** provide the following, and should not be relied on for them:

- **Key stored next to the data.** The default key location is `./storage.key`, usually in the same directory (and often the same host and backup) as the YAML. Anyone who can read both can decrypt everything. Keeping the key out of the repository and out of the same backups is the user's responsibility.
- **Compromised host or process.** Decrypted values live in ordinary process memory as Python strings, are never zeroed, and may reach swap, core dumps or logs. Any code running in your process or as your user can read the key and the secrets.
- **Environment variables are visible.** `KEYLOCKER_SECRET_KEY` and any variable read by `!ENV` can be seen by the same user, by privileged users, by child processes (which inherit them), and sometimes through `/proc`, crash reports or CI debug output.
- **Plaintext during `edit`.** `keylocker edit` decrypts the file into a temporary file with mode `0600`, placed in `/dev/shm` (RAM-backed) when available on Linux, otherwise in the system temp directory, which may be on disk. It is opened in `$VISUAL`/`$EDITOR` and deleted afterwards with an ordinary unlink; the content is not securely wiped. Editors may additionally create swap, backup, undo or recovery files, or sync content elsewhere. The editor command is run as given (through the shell on Windows), so `VISUAL`/`EDITOR` must be trusted. The edited YAML itself is also kept in memory in plaintext.
- **Command-line arguments.** Passing a secret as an argument to `encrypt` exposes it in shell history and the process list; keylocker warns about this. Use the prompt or stdin.
- **`view` and `Manager`/loader output.** `view` prints decrypted values to the terminal; loading configs in Python yields plaintext values in your application, which may then log or leak them.
- **Fernet properties.**
  - Authenticated encryption protects each token individually, but nothing binds a token to its position or key name in the YAML. An attacker who can write the file can swap tokens between keys, replace a value with another valid token encrypted under the same key (for example copied from another file), or roll a value back to an older valid token. Fernet's timestamp is not checked against a TTL by keylocker, so old tokens remain valid.
  - Only the values tagged `!SEC` are encrypted. Key names, structure, comments, the number of secrets and the approximate length of each value (token size reveals plaintext length rounded to the 16-byte AES block) are visible.
  - The token contains a creation timestamp in cleartext.
  - There is a single symmetric key: anyone able to decrypt can also forge new valid tokens.
  - Fernet provides no forward secrecy; a leaked key decrypts all past ciphertexts that were encrypted with it, including those in git history.
- **Key rotation does not revoke old data.** `rotate` re-encrypts the files you give it. Old ciphertexts in git history, backups and other branches remain decryptable with the old key, so a leaked key must be treated as a leaked secret: rotate the underlying secrets themselves too.
- **No access control, auditing or multi-user key management.** Everyone with the key can read all values.
- **`!ENV` values are not encrypted** and are loaded as-is.
- **Supply chain.** keylocker relies on `cryptography` and `PyYAML`; their vulnerabilities and those of your Python environment are outside its control.
- **Windows.** POSIX file modes (`0600`/`0700`) are not meaningfully enforced on Windows; rely on directory ACLs instead.

## Safe usage recommendations

- Add `storage.key` (and any other key files) to `.gitignore`, and verify with `git ls-files` that no key was ever committed. If one was, consider it compromised.
- Do not store the key in the same repository, image or backup as the encrypted YAML. Prefer a secret manager or CI secret injected through `KEYLOCKER_SECRET_KEY`, and avoid printing the environment in CI logs.
- Keep the key file at `0600` in a `0700` directory, owned by the account that runs the application.
- Use separate keys per environment (development, staging, production) so a development leak does not expose production secrets.
- Rotate regularly and after any suspected exposure: add a new primary key (`init --rotate`), run `rotate` on every config file, deploy, then remove the old key. Also change the underlying secrets if the old key may have leaked, since history still holds the old ciphertexts.
- Feed secrets to `encrypt` via the interactive prompt or stdin, not as an argument.
- On shared machines, run `edit` only where `$EDITOR` is trusted and the temp directory is private, and disable editor backup/swap/undo files for those sessions.
- Treat decrypted values as sensitive in your application: do not log them or include them in error reports.
- Review changes to encrypted files in code review; tampering with token placement is not detected (see above).
- Keep keylocker, `cryptography` and `PyYAML` up to date.
