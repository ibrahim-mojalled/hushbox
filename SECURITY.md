# Vault security

Vault is a single-user desktop app. There is no server, account, or network client. The threat model is someone who can read or replace the vault file, and someone who can run code on the machine while the vault is unlocked.

## What the file protects

A random 256-bit data key encrypts every entry and every attachment with XChaCha20-Poly1305. A unique 24-byte nonce is stored with each ciphertext. Associated data binds the ciphertext to its row id and the format version, so a copied row does not decrypt under a different id.

The data key is wrapped twice:

- A key-encryption key from the master password, via Argon2id. The header stores the salt and the memory, iteration, and lane counts. A release build refuses parameters below 128 MiB and 3 iterations. A wrong password fails the same way a tampered wrap fails: the authenticator does not match.
- A random 256-bit recovery key, used directly as a wrapping key. It is shown once, as grouped Base32 plus an 8-character checksum. It is not written to the vault.

## Key file

A vault can require a key file. The file is 32 random bytes written to a path the user chooses. That path is not stored. Before Argon2 runs, the file is reduced to 32 bytes:

`SHA-256("vault.keyfile.v1\0" || length || file bytes)`

That digest is the Argon2 secret. The header only records that a key file is required.

The recovery key does not use the key file. Anyone who has the recovery key can open the vault without the key file and without the master password.

## Password changes and old backups

Changing the master password, or replacing the recovery key, can re-wrap the same data key. The rows stay as they are. Every backup made before that change still opens with the old password or the old recovery key, and it still contains the same secrets.

The alternative is to rotate the data key. Rotation generates a new data key, re-encrypts every entry and attachment, and replaces both wraps. The current file then needs the new password or the new recovery key. Backups taken before the rotation are unchanged: they still open with the old password and the old recovery key, because they still hold the old data key.

## Daily snapshots and rollback

Edits keep a rolling set of copies beside the vault (`name.bak.1` through `name.bak.N`). The first open of a UTC day also writes `name.daily.YYYY-MM-DD`. Seven of those dated copies are kept. Later edits do not replace the day's snapshot.

None of this is an undo log inside the app. Restoring a backup means replacing the vault file. The format also cannot tell that the whole file was replaced with an older copy. Per-row authentication stops swapped rows. It does not stop whole-file rollback.

## What this does not stop

- Malware, or a person, on the machine while the vault is unlocked can read the decrypted entries.
- Losing both the master password and the recovery key loses the data. There is no third way in.
- Losing the key file is recoverable only with the recovery key. The password alone is not enough when the vault requires a key file.
- The database shows row counts, ciphertext sizes, and `updated_at`. Names, usernames, and file names are inside the ciphertext.
- The lock file is an advisory OS lock. It stops a second Vault process. It does not stop another program from reading the file.
- Keys are zeroized when dropped. They are not locked into RAM. Swap and hibernation can still capture them.
- A clipboard manager, once the UI exists, may keep its own history even if Vault clears the system clipboard.
