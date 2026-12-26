# Hashed

Hashed is a command-line tool that encrypts files for a group of people before storing them in Google Drive. Google only receives encrypted content. Each member has their own private key, and when someone is removed, the group key changes so they cannot open files uploaded afterwards.

I built it in April 2025 for a university computer networks project, then fixed its security bugs, added tests and tidied it up in December 2026. **It is a demo that runs on a single computer and has not been security audited. Please don't rely on it to protect important files.** See [Limits](#limits).

## Install

You need Python 3.10 or newer.

```bash
git clone https://github.com/PowerUserE/hashed.git
cd hashed
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

On Windows, activate with `.venv\Scripts\activate` instead. Hashed has not been tested on Windows.

## Quick start

This sets up a group with two members, Alice and Bob. You can run it from any folder. The first line keeps the demo's keys in their own folder, so you can delete it afterwards.

```bash
export HASHED_HOME="$HOME/hashed-demo"

hashed cert init-ca --ca-name "Demo CA" --no-password
hashed cert create-user --username alice --email alice@example.com --no-password
hashed cert create-user --username bob --email bob@example.com --no-password

hashed group init
hashed group add-user --username alice
hashed group add-user --username bob
```

`--no-password` keeps the demo short. Without it, Hashed asks for a password to protect each private key, which is what you should use for anything other than a demo.

The remaining steps need a Google account and the [Google Drive setup](#google-drive-setup) below. Alice uploads a file:

```bash
echo "hello from alice" > hello.txt
hashed file upload --file-path hello.txt --username alice
```

The first time, a browser window opens so you can sign in to Google. The command prints the file's Google Drive ID, and `hashed file list` shows it again later. Bob downloads the file using that ID:

```bash
hashed file download --file-id FILE_ID --output-path hello-copy.txt --username bob
```

Now remove Bob. The group key changes, and he cannot open anything Alice uploads from here on:

```bash
hashed group remove-user --username bob
```

## Google Drive setup

1. In the [Google Cloud console](https://console.cloud.google.com/), create a project and enable the **Google Drive API**.
2. Set up the OAuth consent screen. While the app is in testing mode, add your own Google account as a test user.
3. Create an OAuth client ID of type **Desktop app** and download its JSON file.
4. Save that file as `credentials.json` in the state folder: `~/.hashed`, or `~/hashed-demo` if you followed the quick start.

Hashed asks only for access to files it created itself (the `drive.file` scope). Your sign-in is saved next to the credentials as `token.json`. Keep both files private.

## Commands

| Command | What it does |
| --- | --- |
| `hashed cert init-ca` | Create the certificate authority (CA) that signs user certificates |
| `hashed cert create-user` | Create a private key and certificate for a user |
| `hashed cert revoke` | Permanently stop trusting a username, and optionally remove them from the group |
| `hashed group init` | Create an empty group |
| `hashed group add-user` | Add a user and change the group key |
| `hashed group remove-user` | Remove a user and change the group key |
| `hashed group rotate-key` | Change the group key |
| `hashed file upload` | Encrypt a file and upload it |
| `hashed file download` | Download a file and decrypt it |
| `hashed file list` | List the files Hashed has stored in Drive |

Add `--help` to any command for its options, or use `hashed --debug ...` for detailed logs.

### Where things are stored

Keys, certificates, group state, logs and the Google sign-in all live in one folder, `~/.hashed`. To use another, set `HASHED_HOME` or pass `--home` before the command:

```bash
hashed --home /path/to/folder group rotate-key
```

Back this folder up. If you lose the private keys in it, the encrypted files cannot be recovered.

To change settings such as the RSA key size, put just those settings in a YAML file and pass it with `hashed --config my-settings.yaml ...`. The defaults are in [`hashed/config/config.yaml`](hashed/config/config.yaml).

## How it works

1. **Certificates.** The CA signs a certificate for each user, linking their username to their RSA public key.
2. **Group key.** The group shares one random AES-256 key. Hashed encrypts a copy of it with each member's public key (RSA-OAEP), so only their private key can open it. First it checks that the member's certificate was signed by this group's CA, carries the right username, is in date and has not been revoked.
3. **Files.** Each file is encrypted with the group key using AES-256-GCM, which also detects any change to the content. The encrypted file records which version of the group key it needs.
4. **Membership changes.** Adding or removing a member creates a new group key for the current members. Members keep their copies of earlier keys, so they can still open older files.

## Limits

- **One computer only.** Every member's keys sit in the same folder, and there is no way to send keys or group state to another machine. Anyone who can read that folder can use any private key that has no password.
- **Not audited.** Nobody has independently reviewed the cryptography or the code.
- **New members cannot open older files.** They only receive group keys created from the moment they join.
- **Removal is not retroactive.** A removed member keeps the older group keys and anything they already copied. Files uploaded before their removal are not re-encrypted.
- **Revoking is not removing.** A revoked user gets no new group keys, but can still open new files until the key changes. `cert revoke` offers to remove them at the same time.
- **File names are visible.** Google can see each file's name, its approximate size and when it was uploaded.
- **Large files need memory.** Files are read into memory whole, not streamed.
- **Certificates last one year.** After that, a member gets no new group keys until you create a new certificate for them, which also replaces their private key and locks them out of older files.

## Development

```bash
pip install -e ".[test]"
pytest
```

The tests use throwaway keys and a fake Google Drive, so they need no account or network access.

## License

[MIT](LICENSE)
