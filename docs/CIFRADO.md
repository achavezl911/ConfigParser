# Encrypted output: keys, rehearsal and decryption

Since 1.6.0 (D45), if `config/age_recipients.txt` (the recipients file) exists, ConfigParser encrypts `export.zip`
in [age](https://age-encryption.org/v1) format (X25519 recipients) without an external program and leaves
`export.zip.age` with its SHA-256 files. This document is the full procedure: who generates the keys, how the file is
prepared, the rehearsal before the visit and how to decrypt back at the office.

## 1. One or two keys

Each output is encrypted for **one or two public keys**:

- the project's **lead consultant's**, **always**, and
- the **client's**, if they provide one. They are told about the scheme and offered the option of generating their
  own key pair; what they decide (they delivered their public key or declined) is written down in
  `ENCRYPTION_RECORD.txt` (the encryption record, in the delivery), signed by the client and the consultant.

With two keys, either of them can open the output with their own private key; if one loses theirs, the other still
can. With only one, the console of `process` (and of `check`), after "Encryption: export.zip.age (1 recipient)",
its SHA-256 and "Take only…", warns "Warning [PRE-11]: only one recipient: if its private key is lost, nobody can open
the output.": that is expected if the client declined; the consultant's private key needs a backup.

## 2. Generating the keys (each owner, on their own computer)

Each owner generates **their own key pair** on **their** computer. The private key: create it outside the ConfigParser
folder and outside any synced folder; when the project ends, store it in the secrets manager. From the repository
folder, creating the key folder first:

```
Windows (Command Prompt):
mkdir "%USERPROFILE%\llaves_configparser"
python tools\llaves.py generar "%USERPROFILE%\llaves_configparser\<name>_configparser.txt"

Linux or macOS:
mkdir -p ~/llaves_configparser
python3 tools/llaves.py generar ~/llaves_configparser/<name>_configparser.txt
```

With age, to the same path: `age-keygen -pq=false -o <path>`.

- `<name>_configparser.txt` is the **private key** (`AGE-SECRET-KEY-1…`). `tools/llaves.py` creates it with mode 600
  where the system allows it and never overwrites an existing file.
- If the path is inside the ConfigParser folder (also a relative one, such as `my_identity.txt` or
  `config\my_identity.txt`), `tools/llaves.py generar` refuses with code 1 and creates nothing.
- Only the **public key** is shown on screen (`age1…`, 62 characters). To see it again:
  `python tools/llaves.py publica <path>` (or `age-keygen -y <path>`).
- With `age-keygen`, `-pq=false` is needed: this version encrypts only for X25519 keys; a post-quantum key
  (`age1pq1…`) gives code 1 in the pre-check.

Custody rules:

1. Each owner delivers **only their public key**.
2. Each private key is kept by **its owner** (with its backup). It **never travels** with the kit, is not sent by email
   or chat and **is never copied to the computer where processing happens**. If an `AGE-SECRET-KEY-1…` shows up in
   `config/age_recipients.txt`, ConfigParser stops with code 1: delete it from that file and from that computer.
3. Do not use the test keys of the documentation: ConfigParser rejects them.

`tools/` is not in the delivery or in the field kit: the key and decryption tools are used on each owner's computer,
never on the computer where processing happens. These office tools (`tools/llaves.py`, `tools/descifrar.py`) keep
their commands (`generar`, `publica`) and their messages in Spanish; the table in section 6 gives their meaning.

## 3. Preparing `config/age_recipients.txt`

A UTF-8 text file with **one or two public keys**, one per line; empty lines and lines that start with `#` are ignored.
Each comment goes on its own line: a comment at the end of a key line (`age1… # consultant`) makes the line invalid.

```
# lead consultant (always)
age1…
# client (only if they delivered their public key; if they declined, delete these two lines)
age1…
```

The name must be exact. If `age_recipients.txt` is missing and `config/` has another file whose name contains
`recipients` or `destinatarios` (case does not matter; e.g. `age-recipients.txt`, `recipients.txt` or `.txt.txt`),
other than the examples, the run stops with code 1 before processing. The 1.6.0 name, `age_destinatarios.txt`, also
stops it, with `CFG-11`, which says to rename it. The real file is not committed to the repository and is
not in the delivery; the example `config/age_recipients.example.txt` only has comments.

## 4. Key rehearsal (before the visit)

With the kit prepared and the recipients file in `config/`:

1. Run `check` (`check.cmd` on Windows, `check.sh` or `python check.py` elsewhere). It must end with
   "READY" and leave the encrypted synthetic package in `output/check_<date_time>/result/export.zip.age`,
   next to `export.zip.age.sha256` and `export.zip.sha256`.
2. Take those three files to the computer of **each** owner (not the other way round: the private key does not move).
3. **Each owner** decrypts it with their private key (section 6) and checks that the SHA-256 matches.

If a key does not open it, fix that public key in `config/age_recipients.txt` and repeat the rehearsal. Nobody goes
on site until each key in the file has opened the test file. The result (opens / does not open, per key) is written
down in `ENCRYPTION_RECORD.txt`.

## 5. On site

Processing is as usual. With the recipients file, the console says "Encryption: export.zip.age (2 recipients)" (or
"(1 recipient)") and "SHA-256 (export.zip.age): …"; with a single key, the single-recipient warning comes after "Take
only…". That SHA-256 is written down in `ENCRYPTION_RECORD.txt` with the `output/<date_time>` folder of the last run.
**Only** `export.zip.age`, `export.zip.age.sha256` and `export.zip.sha256` are taken; `export/` and `export.zip` stay
unencrypted on the client's computer for the client to review. If encryption fails (code 4), `export.zip` stays
unencrypted: it is not taken without the client's written agreement.

## 6. Back at the office: check and decrypt

On the key owner's computer, with the three files in the same folder:

1. Check the SHA-256 of the encrypted file against `export.zip.age.sha256` (`sha256sum -c export.zip.age.sha256` or
   `Get-FileHash export.zip.age` in PowerShell).
2. Decrypt:

   ```
   python tools/descifrar.py <path of the private key> export.zip.age
   ```

   It leaves `export.zip` next to the encrypted file (or with the name given as third argument; it never overwrites).
   Since `export.zip.sha256` is next to it, it checks by itself that the SHA-256 of the decrypted file matches and says
   so. It first writes `export.zip.tmp` and renames it only if everything opened and the SHA-256 matches.

   Exit codes of `tools/descifrar.py` (its messages are in Spanish):

   | Code | Meaning | What to do |
   |---|---|---|
   | 0 | decrypted: it shows the output file, its SHA-256 and whether it matches `export.zip.sha256` | — |
   | 1 | usage, reading or writing (for example, the output already exists) | what the message says |
   | 2 | the identity does not open this file | use the private key of one of the recipients |
   | 3 | damaged or altered file | copy the encrypted file again from the original |
   | 4 | the SHA-256 does not match `export.zip.sha256` | copy the encrypted file and its `.sha256` again |

   With age installed this also works: `age -d -i <path of the private key> -o export.zip export.zip.age`, and then
   compare by hand the SHA-256 of `export.zip` with `export.zip.sha256`.

## 7. What it does not cover

No passphrase, no SSH keys, no age plugins and no post-quantum keys. The format is standard age v1: what ConfigParser
encrypts opens with `age -d`, and `tools/descifrar.py` opens what `age` encrypts for X25519 keys.
