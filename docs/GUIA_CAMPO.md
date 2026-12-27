# ConfigParser: field guide (1.6.1)

For whoever runs ConfigParser on the client's computer. Golden rule: **the captures do not leave the site and there is
no second visit**; everything is checked before you leave. This guide goes in the delivery as `FIELD_GUIDE.txt`.

Some file and folder names inside `config\` and `output\` are still in Spanish; each one is explained the first time
it appears. `README.txt` is the kit README.

## 1. Questions for the client (one week before)

1. Which computer will they lend us? We ask for 64-bit Windows 10/11. Linux with `python3` 3.8 or later also works
   (ask them what `python3 --version` says). Windows 7, 8.1 or Server earlier than 2016: warn them, it is "best
   effort" (it uses `python38\`).
2. Can we copy a folder of about 40 MB to their local disk and run `python.exe` there (signed by the Python Software
   Foundation)? We send them the kit SHA-256 list (`SHA256SUMS.txt`) in case they use an allow list.
3. Are there 2 GB free and a folder where a normal user can write?
4. How does the information leave: our USB drive, theirs, their transfer channel?
5. Which network devices are in scope? (list of names, for `config\expected_devices.txt`, the expected devices file).

## 2. At the office (before leaving)

1. Keys: the **lead consultant's**, always, and the **client's**, if they provide one. The client is told about this and
   offered the option of generating their own key pair; if they do, they deliver only the public key (confirmed
   through a second channel, for example
   its last characters by phone). Each owner generates their own on a computer of theirs; each private key is kept by
   its owner and never goes to the computer where processing happens. The private key: create it outside the
   ConfigParser folder and outside any synced folder; when the project ends, store it in the secrets manager.
   For example, from the repository folder:
   - Windows (Command Prompt): `mkdir "%USERPROFILE%\llaves_configparser"` and then
     `python tools\llaves.py generar "%USERPROFILE%\llaves_configparser\<name>_configparser.txt"`.
   - Linux or macOS: `mkdir -p ~/llaves_configparser` and then
     `python3 tools/llaves.py generar ~/llaves_configparser/<name>_configparser.txt`.
   - With age, to the same path: `age-keygen -pq=false -o <path>`.

   What the client decides is recorded in the encryption record (step 5). Details: `docs/CIFRADO.md`.
2. Build the kit: `python tools/armar_kit.py --python <zip> --python38 <zip>`, with the embeddable Python zips from
   the official URLs in `tools/terceros.json` (it rejects any other). It leaves `dist/ConfigParser_kit_v<version>.zip`
   and its `.sha256`.
3. Extract the kit and put in its `config\`: `age_recipients.txt` (the lead consultant's public key and,
   if there is one, the client's), `expected_devices.txt` and, if there are any,
   `zones_map.csv`, `networks_map.csv`, `lifecycle.csv`, `logo.png` and the settings of `options.ini` (run
   options, §13). Copy the folder to the USB drive.
4. **Key rehearsal:** in the prepared kit, `check.cmd`; it must end with "READY: this computer can
   process." and leave `output\check_<date_time>\result\export.zip.age`.
   Each owner decrypts it with their private key (`python tools/descifrar.py <identity> export.zip.age` or `age -d`).
   If the consultant's does not open it, you do not leave; if the client's does not open it, their public key is
   corrected and the rehearsal is repeated. Delete that folder from `output\`.
5. Take printed copies (the files are in the kit folder) of: `FIELD_GUIDE.txt`, `CAPTURE_COMMANDS.txt`,
   `SHA256SUMS.txt` and the **encryption record** (`ENCRYPTION_RECORD.txt`): which public keys go (their
   last 8 characters), whether the client delivered theirs or declined, the rehearsal result and, at the end of the
   visit, the SHA-256 of `export.zip.age`; the client and the consultant sign it.

## 3. On site

1. Copy the kit folder to a **local disk that is not synced with the cloud** (do not work from the USB drive), for
   example `C:\cp\`; if it cannot be created, `%LOCALAPPDATA%\cp\`. Not on the Desktop, in Documents or in another
   OneDrive, Google Drive, Dropbox or similar folder: while processing, syncing would upload the captures and the
   unencrypted `export.zip` to the cloud. Not in a network folder either: there is no protection there against two
   runs at the same time. If the console says `Warning [PRE-09]`, move the whole folder (cut and paste) to a
   local disk; never copy anything over it. Keep the path short (a kit path longer than about 190 characters does not
   work on Windows) and do not use `%` in folder names.
2. `check.cmd` (Linux: `sh check.sh`). It must end with "READY: this computer can process.". If not, see §4
   **before capturing anything**. Just above "READY" the console must show the encryption line: "Encryption:
   export.zip.age (1 recipient)" or "Encryption: export.zip.age (2 recipients)". If it says "Encryption: no (there is
   no config/age_recipients.txt)" instead, `config\age_recipients.txt` is missing or has another name.
   **Stop:** do not process and do not take anything; tell the lead consultant.
3. Capture following `CAPTURE_COMMANDS.txt`: one text file per device, with the prompt before each command
   (`device# command`; §12), `show clock` at the start and the configuration with the secret filter exactly as it is
   on the list. The ones marked "if the device runs …" only if the device has that feature. Save in `input\` (the
   input folder; a `.zip` is skipped: extract it first).
4. `process.cmd` (Linux: `sh process.sh`). Read the "SITE WRAP-UP" block at the end: "Missing read-only commands"
   (`export\missing_commands.txt`, the missing commands), "Expected devices without a capture", "Files skipped or
   with errors". Before the block there must be "Encryption: export.zip.age (1 recipient)" or "(2 recipients)". If it
   says "Encryption: no (there is no config/age_recipients.txt)" instead, `config\age_recipients.txt` is missing
   or has another name. **Stop:** do not process any more and do not take anything; tell the lead consultant.
5. Capture again what is missing, copy it to `input\` next to the earlier files and run again. Repeat until only
   what the device does not support is missing. Each run creates its folder in `output\`.
6. Write down with the client in the record the `output\<date_time>` folder of the **last** run and its line
   "SHA-256 (export.zip.age): …" (64 characters), and both sign it.

With a single key, after "Take only…", the console says "Warning [PRE-11]: only one recipient: if its private key is
lost, nobody can open the output.": that is expected if the client declined.

## 4. What to do with each exit code

The console does not print the exit code number (except "(code 3)" in the secret check message): each one is
recognized by its lines. Each error and each warning also
carries a reason code in brackets (`ERROR [PRE-02]: …`, `Warning [PRE-09]: …`); what to do with each one is in §14.

- **Code 0: everything processed.** It ends with the "SITE WRAP-UP" block, with "Files skipped or with errors: 0", and
  before that it says "Encryption: export.zip.age (…)". What to do: review the site wrap-up.

- **Code 2: finished with warnings** (skipped files, commands not processed). It also ends with "SITE WRAP-UP" and
  "Encryption: export.zip.age (…)", but "Files skipped or with errors: N" is not 0, or the "Commands: …" line of the
  summary counts `unparsed`, `truncated` or `parser_error` (other warnings stay in `local_only\run.log`, in
  "WARNING: …" lines). There is a package and it is encrypted. What to do: read the reason for each file; capture
  again; run again.

- **"Partly evaluated" is not "no problem".** The line "Partly evaluated: N (see reports/coverage.md)" can appear with
  code 0 or 2. `reports\coverage.md` lists it first for each device, with the reason and the checks it affects. If the
  reason is a command that was cut, empty or answered with an error, or "the file ends without a prompt after it",
  capture that command again, copy up to and including the next prompt, and run again:
  `missing_commands.txt` already asks for it. If the reason is "captured with a filter", capture it without the
  `| include …` part.
  On NX-OS and Dell OS10 (and on ISE, if the capture does not reach its last line, `icmp echo`) the configuration has no
  end mark, so ConfigParser never says that a line is missing: check NTP and syslog with their own commands.

- **Do not leave a listing with `q`.** If you quit the pager and copy the text from the screen, the listing looks
  complete and ConfigParser cannot tell that lines are missing. Turn paging off first (`terminal length 0`; on ASA,
  `terminal pager 0`), or save the session log of your terminal instead of copying the screen: the log normally keeps
  the pager mark and ConfigParser reports the cut.

- **Code 1: it did not process** (damaged copy, no write permission, no space, invalid configuration, empty
  `input\`, another run in progress, a half-applied patch or an interruption). There is an "ERROR [PRE-…]: …" or
  "ERROR [CFG-…]: …" line, or "Internal ERROR: … [ref …]", or one that starts with "Interrupted", and it does not end
  with "SITE WRAP-UP". With code 1 nothing is taken, even if there are files in `output\`. What to do: look up the code
  in §14. "The ConfigParser copy is incomplete or damaged" (`PRE-01`): do not copy anything over the folder or delete
  it; `diagnose.cmd` and §10. Permission or space (`PRE-02`, `PRE-03`): move the whole folder to another local disk
  that is not synced (§3, step 1). If it says "Internal ERROR": write down the reference `[ref …]`, set aside the last
  file added and run again; if it happens again, §9.

- **Code 3: a secret value that had already been hidden showed up again in the output; there is no package.** A
  doubtful value no longer stops the run: it is replaced by `<REDACTED:candidate>`. The console says "Secret check: FAILED; export/
  was deleted and there is no package (code 3).". What to do: follow the console's "What to do": move **all** the
  files it lists out of `input\`; run again; capture those commands again with the secret filter and run once more.
  If it says "Do not deliver anything. Tell the project team; they will ask you to read out the lines of
  local_only\run.log they need. Do not send the file.": do that.

- **Code 4: the package was created but could not be encrypted.** The console says "ERROR [COR-01]: The output could
  not be encrypted (…); export.zip was left unencrypted in …. Run process again; if it fails again, do not take
  export.zip without the client's written agreement." and then the "SITE WRAP-UP" block follows. What to do: run
  again. If it persists: `export.zip` stays on the client's
  computer; it is not taken unencrypted without their written agreement. Alternatives, in this order: the client
  protects it with their approved tool, or sends it through their secure channel.

If `process.cmd` does not start or says "Python 3.8 or later was not found.": try `python\python.exe process.py`
from a console; if the computer's protection blocks `python.exe`, ask the client to allow it by its SHA-256
(`SHA256SUMS.txt`) or to name a Python of theirs (`set CONFIGPARSER_PYTHON=C:\path\python.exe`).

## 5. What you take and what you do not

- **You take:** `export.zip.age`, `export.zip.age.sha256` and `export.zip.sha256` of the last run, and the signed
  record.
- **Stays on the client's computer:** `export\` and `export.zip` (unencrypted, for their review), `local_only\`,
  `output\pseudonym_key.txt`, `input\`. The client decides what to do with them.
- Never take captures, `local_only\` or an unencrypted `export.zip`.

**Read `configs_sanitized\` and `raw_sanitized\` before handing over the package.** Descriptions, banners and pasted
notes are only checked next to a word such as password or key: a password written on its own, or typed by mistake as a
command, is not recognized. Neither are other words for a password (`access: X`, `phrase: X`), nor a plain word, or a
word with a year, after a name such as `WIFI_KEY` (`WIFI_KEY Beehive2031`) or typed after a filter
(`show running-config | include orangeriver`): search for the user name, never for the password.
A plain word used as a password (`beehive`, `Plant4`) is hidden where it is announced; if a description or a note repeats
it without that word, it stays there. With two or more digits at the end (`Beehive2031`) it is hidden everywhere, unless a
list, an interface, a device or a user has that name.
The opposite also happens: in a description, a comment or the output of a command, the word after a keyword or after
`user /` may appear as `<REDACTED:candidate>` although it is not a password (`Admin / Finance`, `Token SRV-WEB`). Rules
and objects are not affected, unless the object is called exactly `secret` or `pre-shared-key`. If the run ends with
code 2 and a warning about words that look like a password, those words were hidden in the whole package: check the lines
that the warning lists in the original capture.

## 6. Back at the office

1. Check the SHA-256 of `export.zip.age` against the one written in the record.
2. `python tools/descifrar.py <identity> export.zip.age` (it checks `export.zip.sha256` by itself).
3. Store the private key again; delete any unencrypted copy.

## 7. Applying a patch

ConfigParser changes may arrive as a patch: `ConfigParser_patch_<base>_to_<target>.zip`, with its `PATCH.txt`. It
changes only the program: never `config\`, `input\`, `output\` or the kit Python. It never touches the options
file either (§13).

1. **Check the SHA-256:** in the zip folder, `certutil -hashfile <zip> SHA256`. Windows 8, Server 2012 and later
   show it as 64 characters in a row; Windows 7 and Server 2008 R2, as 32 pairs separated by spaces. It is the same
   value: without spaces, it must match the one the project team reads out by phone. If it does not match, do not
   extract it and report it.
2. **Close** all ConfigParser windows (`process`, `check`, `diagnose`).
3. **Extract** the zip **inside** the kit folder (the one with `process.cmd`), with "Extract here" or "Extract all".
   The `ConfigParser_patch_…\` folder appears.
4. **Double-click** `ConfigParser_patch_…\APPLY_PATCH.cmd`, with the same Windows user that runs ConfigParser
   (Linux: `sh apply_patch.sh`). It checks the copy, changes the program and at the end runs `check`: it must
   end with "READY". If the copy does not fully match, it lists the files and offers `REPAIR`; only if you type it does
   it bring the copy to the patch version, keeping the different files so you can go back.
5. **If something fails, do not delete or copy anything:** follow the screen or §8. If `PAR-19` appears on the first
   application, nothing was changed: close what uses the file and run `APPLY_PATCH.cmd` again (not `CONTINUE.cmd`).
   If the files are read-only, first clear the attribute (Properties > clear "Read-only", or `attrib -R /S` in the
   ConfigParser folder). If it is not solved, send `patch_history\apply_<date_time>.txt` (the most recent
   one) or read out the `PAR-…` code (§14).
6. **With "READY"**, delete the extracted `ConfigParser_patch_…\` folder (and the zip, if you want).
   `patch_history\` **is not deleted**: it keeps how to go back.

**Going back (`REVERT`).** `patch_history\<version>\REVERT.cmd` leaves the program as it was before the patch;
`config\`, `input\` and `output\` are not touched. Only if after the patch `process` or `check` fail where they
used to work, or if the project team asks for it. With several patches, the latest one first.

**Cloud or network folder.** The kit folder must not be in OneDrive, Google Drive, Dropbox, iCloud or in a
network folder (on a network path, the patch is not applied: `PAR-23`). If it is, move it whole (cut and paste) to a
local disk before applying; never copy anything over it. In a network folder there is no protection against two runs
at the same time.

## 8. Half-applied patch: do not copy anything over it

If a patch is cut off (the window was closed, the computer was shut down, a file was in use), the copy is
protected: `process` and `check` end with `ERROR [PRE-07]` and say what to run, and `PATCH_INCOMPLETE_README.txt`
appears in the kit folder.

1. **Do not copy anything over the folder or delete it:** the configuration and what the patch kept to go back would
   be lost.
2. Run `patch_history\<version>\CONTINUE.cmd`: it finishes what the journal says
   (`patch_history\IN_PROGRESS.json`). To go back to how it was, `patch_history\<version>\REVERT.cmd`.
3. A file in use during `CONTINUE.cmd` or `REVERT.cmd` (`PAR-20`): close the programs that use it (editor, antivirus) and
   run `CONTINUE.cmd` again. `PAR-19` on the first application leaves nothing half-applied: §7, step 5.
4. If it is not solved: §9.

## 9. If something fails

1. **Write down the code** in brackets (`PRE-…`, `CFG-…`, `COR-…`, `PAR-…`) and, if there is one, the reference
   `[ref …]` of "Internal ERROR" (for example `[ref pipeline:244@1.6.1]`): they are read out by phone. §14 says what to
   do with each code.
2. **`output\last_error.txt`** (last error) keeps the code, the program (`process` or `check`), the version, the
   date and the reference of the last error (never the error message): it helps if the window was already closed.
3. **`diagnose.cmd`** (the diagnostic; Linux: `sh diagnose.sh`). It works even if the copy is damaged or a patch
   is half-applied, does not connect to the network and only writes to `output\`. It leaves
   `output\diagnose_<date_time>\` with:
   - `diagnostic.txt`, the unencrypted summary (it can be read before sending it);
   - `diagnostic.zip.age` if there is a valid `config\age_recipients.txt`; if not, an unencrypted
     `diagnostic.zip`, with a warning;
   - `local_only\file_map.txt` (the correspondence list), with the names of the files in `input\`: **it is
     not sent**. Each line has the number, the first 8 characters of the SHA-256 and the file. Files are matched by
     their SHA-256, not by their number: the file numbers in `diagnostic.txt` are not the ones used in each run's
     trace (`output\<date_time>\local_only\trace.txt`).

   It never carries captures, passwords, device names or IP addresses. If it cannot write to `output\`, it shows the
   summary with its codes on the console (code 1).
4. **What to send** to the project team: `diagnostic.txt` and `diagnostic.zip.age` (or `diagnostic.zip`, with the
   client's agreement) and, if it was a patch, `patch_history\apply_<date_time>.txt`. Never captures,
   `local_only\` or an unencrypted `export.zip`. If nothing can be sent: read out the code, the reference and the
   lines of `diagnostic.txt` that are asked for.

## 10. Reinstall without losing data

When the copy is damaged (`PRE-01`, `PRE-04`), the kit Python is altered (`PAR-03`) or a patch cannot move forward or
go back (`PAR-15`). **Never copy the kit over the folder:** `config\` (public keys, expected devices, maps) and
`output\` would be lost.

First, repair with the latest patch: extract its zip inside the kit and run `APPLY_PATCH.cmd`; if the copy does not
fully match, it offers `REPAIR`. If that is not possible, the last resort:

1. Extract the kit zip (the client keeps it) into a **new folder** with a short path, for example
   `C:\ConfigParser\`, and without `%` in folder names (§3, step 1).
2. **Move** (cut and paste) from the old folder to the new folder:
   - if the old folder is 1.6.1: `config\`, `input\` and `output\`;
   - if the old folder is 1.6.0: only `config\`. Do not move `entrada\` (copy its captures to `input\`) or
     `salida\` (keep it out of `output\`; copy only its pseudonym key, as the 1.6.0 block below says).

   When Windows asks whether to replace the files of `config\`, accept replacing them. If you skip them, the new
   folder keeps the factory configuration and the old one is not lost: it is still in the old folder.
3. Apply the latest patch in the new folder, or repair with it (`REPAIR`).
4. Do not delete the old folder until `check` says "READY" in the new one.

If the old folder is a 1.6.0 copy, its files and folders have the 1.6.0 names. After step 2, in the new folder:

| 1.6.0 name | 1.6.1 name |
|---|---|
| `config\opciones.ini` | `config\options.ini` |
| `config\age_destinatarios.txt` | `config\age_recipients.txt` |
| `config\equipos_esperados.txt` | `config\expected_devices.txt` |
| `config\ciclo.csv` | `config\lifecycle.csv` |
| `entrada\` | `input\` |
| `salida\llave_seudonimos.txt` | `output\pseudonym_key.txt` |
| `salida\` | `output\` |

1. In `config\`, rename each file as in the table. In `options.ini`, write the options in English (`organization`,
   `project`, `pseudonymize`); if an old option is left, `CFG-03` names the new one (§13).
2. If earlier runs used pseudonyms, copy `salida\llave_seudonimos.txt` to `output\pseudonym_key.txt`, so that the
   pseudonyms do not change. Keep the rest of the old output folder outside the new folder.
3. Copy the captures of the old `entrada\` to `input\` of the new folder.
4. If something keeps its 1.6.0 name, `check` and `process` stop with `CFG-11` and name each one with its new name;
   nothing is processed until it is renamed.

To replace a folder that was not the kit, or to start a 1.6.1 folder from scratch next to a 1.6.0 one, follow §11.

## 11. Installing this version in place of an earlier folder

To install 1.6.1 in place of an earlier folder: a 1.6.0 copy (in Spanish) or a folder that was not the kit (files
copied by hand, a partial copy).

1. Extract the **whole** kit zip into a new folder on a local disk with a short path (for example
   `C:\ConfigParser\`; a path longer than about 190 characters does not work on Windows), without `%` in folder
   names, outside OneDrive and outside network folders. Do not copy loose files.
2. Check the SHA-256 of the zip against the one read out by phone (§7, step 1, same command).
3. Copy the captures to `input\` of the new folder.
4. From `config\` of the old folder (names: table in §10), bring only
   `equipos_esperados.txt` (rename it to `expected_devices.txt`), the maps (`zones_map.csv`, `networks_map.csv`) and
   `ciclo.csv` (rename it to `lifecycle.csv`; its 1.6.0 content is still read), and `logo.png` if there is one. If
   earlier runs used pseudonyms, also copy
   `salida\llave_seudonimos.txt` to the new folder as `output\pseudonym_key.txt`, so that the pseudonyms do not
   change. If a file keeps its 1.6.0 name, `CFG-11` names the new one.
5. **Do not bring `opciones.ini`:** it is now `options.ini`, with the options in English (`organization`, `project`,
   `pseudonymize`). Set them again in the new one (§13); if an old option is still there, `CFG-03` names the new one.
6. Put in `config\` of the new folder the `age_recipients.txt` that came with the kit (§2, step 3), with the project
   public keys, and do not remove it: without it, the package does not come out encrypted.
7. Run `check.cmd` and then `process.cmd` by double-clicking them, not `python process.py`: that way the kit
   Python is used.
8. Do not delete the old folder until you confirm that the new one works ("READY" and a run with its "SITE WRAP-UP").

## 12. Capturing with scripts

For the program to recognize each output, each command must be preceded by the line with the device prompt and the
command, as it appears on the console:

    device# show version
    (output)
    device# show running-config
    (output)

On the FTD the line is `> show version`. On switches, run `terminal length 0` before capturing.

If the client captures with a script, it is enough that the script writes the line `device# command` before each
output (in Python, for example: `f.write(f"{device}# {command}\n")` and then the output). The files do not need to be
sent to the project team: run the program again with the new captures.

What the program does today with a `.txt` without prompts:

- It measures the structure of the file and writes it in `export\tables\files.csv`, columns `profile` (the verdict:
  `empty`, `script_without_prompts`, `prefixed_prompts`, `json_or_xml` or `other`) and `profile_counts` (counts only,
  never text from the file).
- With the verdict `script_without_prompts` it reads the file in script mode: each line that is a known command opens
  a command as if it had the prompt. The device name comes from the configuration (hostname), from `show version` or
  from the file name. files.csv says "Read as a script capture without device prompts: N commands; device name from
  …" and the console "File …: read as a script capture without device prompts (device name from …)".
- With another verdict, or with no device name (or two different ones), the file stays `skipped_unsupported` with "No
  device prompts or recognizable configuration". Script mode is a fallback: captures with prompts are still the rule.

## 13. Run options (`options.ini`)

`config\options.ini` has the section `[general]` with three options, all optional: `organization` and `project` (for
the cover of the report) and `pseudonymize = yes | no` (default `no`: the package carries the real IP addresses). Remove
the `;` at the start of a line to turn it on. An unknown option or an invalid value stops the run (code 1, `CFG-02` to
`CFG-04`). Details in `config\README.txt`.

A patch never touches the options file: if this folder came from 1.6.0, it keeps its 1.6.0 name, and the run stops
with `CFG-11` until `config\opciones.ini` is renamed to `options.ini`. If the operator had turned on a 1.6.0
option (`seudonimizar`, `organizacion`, `proyecto`), the run then stops with `CFG-03`, which names the new option;
write the new option in its place.

## 14. Reason codes

The console shows them as `ERROR [PRE-02]: …` or `Warning [PRE-09]: …`; a warning stops nothing. `diagnostic.txt`,
`last_error.txt` and the patch log give only the code. "Nothing changed": the patch touched nothing. The second
column is the description of each code in the program.

| Code | What happened | What to do |
|---|---|---|
| PRE-01 | Incomplete or damaged copy: a program file is missing or does not match SHA256SUMS.txt, or the list cannot be read. | Do not copy anything over it; `diagnose.cmd` and §10 |
| PRE-02 | Cannot write to output/ (write test, free-space check, run-in-progress marker or the synthetic capture of check). | Move the whole folder (cut and paste) to a local disk with write permission (§3, step 1) |
| PRE-03 | Not enough free space on the output/ drive. | Free up space or move the whole folder to another local drive |
| PRE-04 | The encryption self-test failed (damaged copy). | Like `PRE-01` |
| PRE-05 | config/age_recipients.txt could not be read or is not valid. | Fix the line the console names (one `age1…` public key per line) and check again |
| PRE-06 | A file in config/ is not used because its name is not the exact one (recipients, a map, options.ini or the expected devices). | Rename it to the name the console gives (Windows may hide the extension: `zones_map.csv` can be `zones_map.csv.csv`); save an Excel workbook as CSV or text |
| PRE-07 | A patch is half-applied or half-reverted (patch_history/IN_PROGRESS.json). | §8: the `CONTINUE.cmd` the console names |
| PRE-08 | Another run is in progress in this folder (output/IN_USE.txt is taken). | Wait for it to finish or close its window; run again |
| PRE-09 | Warning: the ConfigParser folder seems to be a synced folder (OneDrive, Google Drive, Dropbox, iCloud) or a network folder. | Move the whole folder (cut and paste) to a local disk; never copy over it |
| PRE-10 | Warning: there is no SHA256SUMS.txt; copy integrity was not checked. | Use the folder of the delivered kit; if it is missing, report it |
| PRE-11 | Warning: config/age_recipients.txt has only one recipient. | Expected if the client declined; if not, add their public key |
| PRE-12 | Warning: the previous run did not finish; its unverified export/ folder and its package were deleted (or could not be deleted). | Nothing to do: the run goes on. If it says that something could not be deleted, do not take anything from it |
| CFG-01 | config/options.ini cannot be read or is not a valid INI file. | Fix it or go back to the delivered one |
| CFG-02 | config/options.ini has an unknown section. | Fix the section name the console gives |
| CFG-03 | config/options.ini has an unknown option. | Fix or remove the option the console gives; a 1.6.0 option: write the new one it names (§13) |
| CFG-04 | config/options.ini: pseudonymize is not "yes" or "no". | Write `yes` or `no` |
| CFG-05 | config/expected_devices.txt could not be read (unreadable, NUL bytes or not UTF-8). | Save it as UTF-8 text, one name per line |
| CFG-06 | A map in config/ (zones_map.csv, networks_map.csv, lifecycle.csv or manuf.txt) could not be read. | Save it as UTF-8 CSV and check the line the console gives |
| CFG-07 | Netcap rejected a file in config/ or an option (FatalError; generic code). | Fix what the console says; if it is not clear, §9 |
| CFG-08 | output/pseudonym_key.txt is not a valid pseudonym key. | Restore it from a backup; if it is deleted, the pseudonyms change |
| CFG-09 | There are no files in input/. | Copy the captures to `input\` |
| CFG-10 | The input/ folder could not be created. | Move the whole folder to a local disk with write permission |
| CFG-11 | A file or folder still has its ConfigParser 1.6.0 name (in config/, the pseudonym key, or entrada/ and salida/, now input/ and output/). | Rename or move each one as the console says (it names the new name; table in §10) and run again |
| COR-01 | The output could not be encrypted: export.zip was left unencrypted (code 4). | §4, code 4 |
| COR-02 | Netcap ended with a FatalError during the run (code 1). | Write down the text; `diagnose.cmd` and §9 |
| COR-03 | Unexpected exception (code 1); the console shows the readable reference. | Write down the reference, set aside the last file added and run again; if it happens again, §9 |
| PAR-01 | Patch: the ConfigParser kit folder was not found (the patch goes inside the kit, or --kit). | Extract the zip **inside** the kit folder (§7, step 3) |
| PAR-02 | Patch: the copy does not match any version the patch accepts; nothing changed. | Confirm that it is the patch for that version; `diagnose.cmd` and §9 |
| PAR-03 | Patch: the kit Python (python/ or python38/) is altered or incomplete; nothing changed. | §10 (the full kit is needed) |
| PAR-04 | Patch (warning): the target version was already applied and intact; nothing changed. | Nothing |
| PAR-05 | Patch: cannot write to the kit folder; nothing changed. | The same Windows user that runs ConfigParser; folder on a local disk |
| PAR-06 | Patch: not enough free space on the kit drive; nothing changed. | Free up space and apply again |
| PAR-07 | Patch: the patch folder is incomplete or damaged (patch tool, lists or payload); nothing changed. | Delete the extracted folder, check the SHA-256 of the zip and extract again |
| PAR-08 | Patch: the target version is installed with files that do not match; nothing changed. | Apply again and type `REPAIR` if it is offered |
| PAR-09 | Patch: a patch for another version is half-applied; finish it with that patch's CONTINUE.cmd. | The `CONTINUE.cmd` the console names |
| PAR-10 | Patch: the journal patch_history/IN_PROGRESS.json cannot be read or does not belong to the patch. | Do not copy anything over it; `diagnose.cmd` and §9 |
| PAR-11 | Patch: REVERT.cmd with no half-applied patch, and the installed version is not that patch's target. | If the copy is already at the earlier version, nothing. If it does not match: `APPLY_PATCH.cmd` from the zip, type `REPAIR` and then revert |
| PAR-12 | Patch: backup/ or previous_state.json is missing or does not match its SHA-256; cannot revert. | Do not copy anything over it; §9 |
| PAR-13 | Patch: new/ is missing or does not match its SHA-256; cannot move forward (REVERT.cmd can). | `REVERT.cmd`, or `APPLY_PATCH.cmd` from the patch zip |
| PAR-14 | Patch: the check of the new program files failed while applying; the copy went back to its previous state. | Send `apply_<date_time>.txt` (§9) |
| PAR-15 | Patch: terminal state; a file blocks moving forward and going back, and ConfigParser stays locked. | Do not copy anything over it; §9 (§10 may be needed) |
| PAR-16 | Patch: interruption or internal error of the patch tool; the journal says how to go on. | Follow the console or `PATCH_INCOMPLETE_README.txt` (§8) |
| PAR-17 | Patch (warning): CONTINUE.cmd with no half-applied patch; nothing was done. | Nothing |
| PAR-18 | Patch: the installed version is newer than this patch's target; nothing changed. | Not needed; to go back, the `REVERT.cmd` of the latest patch |
| PAR-19 | Patch: a file to change is read-only or open in another process; nothing changed. | Close ConfigParser and what uses the file (editor, antivirus); run `APPLY_PATCH.cmd` again, not `CONTINUE.cmd` |
| PAR-20 | Patch: a file was still in use after the retries; the patch is half-applied. | Close what uses it; `CONTINUE.cmd` or `REVERT.cmd` (§8) |
| PAR-21 | Patch: a ConfigParser run is in progress in this copy; nothing changed. | Wait for it to finish or close its window; apply again |
| PAR-22 | Patch: a run may be in progress and nobody typed CONTINUE to confirm that there is none; nothing changed. | With no ConfigParser window open, apply again and type `CONTINUE` |
| PAR-23 | Patch: the kit folder is on a network path; nothing changed. | Move the whole folder (cut and paste) to a local disk and apply there (§7) |
| PAR-24 | Patch (warning): a repaired copy was reverted: it is back as it was before the patch, including the files that were different before the repair. | Nothing: this is expected. To repair again, apply the patch and type `REPAIR` |

## Limits

- Two captures of the same device that contradict each other: ConfigParser uses one of them and prints a WARNING that
  names both. The complete one always wins. Between two complete ones, the most recent is used, by the change time of the
  configuration or by a `show clock` in the same file. Without a time, the one with **more findings** is used, **even if it
  is the older one**: a problem that was already solved can still be reported. Include `show clock` in every capture, or
  remove the old one from `input\` and run again.
- Incomplete captures of the same command (cut, or with a filter) are added together, and their checks say
  `partly evaluated`.
- `show startup-config` is evaluated only when the capture has no `show running-config`, or for what a cut
  `show running-config` does not show. The findings say so.
- `show access-list` and the configuration of the same ASA should be captured together: if they differ, the list is used.
- 46 capture files: 26 to 47 s depending on the Python version (measured on 2026-12-05 and 2026-12-06). Encryption:
  about 18 MB per second.
- Memory: with those 46 files (31 MB), the peak was 157 MB with `python\` and 173 MB with `python38\` (measured on the
  same days); count on 200 MB free.
- Very deep input paths and long names: supported.
