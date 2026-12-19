# age-plugin-lugh

`age-plugin-lugh` lets [age](https://github.com/FiloSottile/age) encrypt and decrypt files using a post-quantum `mlkem768x25519` or `mlkem768p256` key held by [lugh](https://github.com/igloo22225/lugh).

Standard `age1pq1...` (`mlkem768x25519`) and `age1tagpq1...` (`mlkem768p256`) recipients work directly in `age` v1.3.0+. Decryption asks your running `lugh` socket to unwrap the file key.

## Requirements

- `age` v1.3.0 or newer; v1.4.0+ is recommended for `mlkem768p256tagv2` support. `age-plugin-lugh` also decrypts legacy `mlkem768p256tag` files from `age` v1.3.x.
- `lugh` configured with an `mlkem768x25519` or `mlkem768p256` key (`mlkem768p384` is not supported by `age`)
- Go 1.25+ to build

## Install

```sh
go build -o age-plugin-lugh .
```

Put `age-plugin-lugh` somewhere in your `PATH`.

## Usage

Point `AGE_LUGH_SOCK` at your `lugh` KEM socket, or pass `-socket`:

```sh
export AGE_LUGH_SOCK=/path/to/lugh-kem
```

Print the native `age` recipient (no plugin needed to encrypt with this):

```sh
age-plugin-lugh -recipient
```

Create a plugin identity file:

```sh
# Uses $AGE_LUGH_SOCK at runtime
age-plugin-lugh -identity > identity.txt

# Or pin a specific socket path inside the identity
age-plugin-lugh -identity -socket /path/to/lugh-kem > identity.txt
```

Identity files have no secrets — just a key hash and an optional socket path.

Encrypt and decrypt:

```sh
# Encrypt to the native recipient (age1pq1... or age1tagpq1...), decrypt with the identity file
age -r age1pq1... -o secret.age secret.txt
age -d -i identity.txt -o secret.txt secret.age

# Encrypt and decrypt with the identity file
age -e -i identity.txt -o secret.age secret.txt
age -d -i identity.txt -o secret.txt secret.age

# Or skip the identity file and use $AGE_LUGH_SOCK directly
age -e -j lugh -o secret.age secret.txt
age -d -j lugh -o secret.txt secret.age
```

## Socket paths must be absolute

Always use an absolute path (starting with `/`) for `-socket` and `AGE_LUGH_SOCK`.

When `age` runs a plugin, it starts it in a temp folder, not your current folder. A relative path like `./lugh.sock` would work when generating an identity, then fail to connect when `age` actually runs the plugin. To prevent that surprise, `age-plugin-lugh` rejects relative socket paths right away.

## Notes

- Post-quantum `age` recipients (`age1pq1...`, `age1tagpq1...`, and `age-plugin-lugh` identities) cannot be mixed with classical `age1...` recipients.
- PIN and touch prompts come from `lugh`. With `mlkem768x25519`, multiple stanzas must be tried in turn because they do not identify their key. With `mlkem768p256` (`age1tagpq1...`), stanzas carry a 4-byte tag, so non-matching stanzas are skipped without prompting `lugh`.

## Disclaimer

This repository is a personal test/experiment and is not an official Cloudflare project. It is not supported, maintained, or endorsed by Cloudflare. Use at your own risk.