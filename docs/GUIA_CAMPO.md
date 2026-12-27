# ConfigParser: field guide (1.8.0)

For whoever runs ConfigParser on the client's computer. Golden rule: **the captures do not leave the site and there is
no second visit**; everything is checked before you leave. This guide goes in the delivery as `FIELD_GUIDE.txt`.

`README.txt` is the kit README; its section "WHAT CHANGES IN 1.8.0" says what is different from 1.6.0. What ConfigParser
cannot see, and what to check by hand, is in "Limits", at the end of this guide.

ConfigParser 1.8.0 is a full kit for Windows and is installed from scratch: extract it into a new folder. It is not a patch
over 1.6.0. If the computer has a 1.6.0 folder, follow §11. Running ConfigParser on Linux is no longer supported.

## 1. Questions for the client (one week before)

1. Which computer will they lend us? We ask for 64-bit Windows 10/11. Windows 7, 8.1 or Server earlier than 2016: warn
   them, it is "best effort" (it uses `python38\`). Linux and macOS are not supported.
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
   - In a Command Prompt: `mkdir "%USERPROFILE%\llaves_configparser"` and then
     `python tools\llaves.py generar "%USERPROFILE%\llaves_configparser\<name>_configparser.txt"`.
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

1. Start from scratch: copy the kit folder to a new place on a **local disk that is not synced with the cloud** (do not work from the USB drive), for
   example `C:\cp\`; if it cannot be created, `%LOCALAPPDATA%\cp\`. Not on the Desktop, in Documents or in another
   OneDrive, Google Drive, Dropbox or similar folder: while processing, syncing would upload the captures and the
   unencrypted `export.zip` to the cloud. Not in a network folder either: there is no protection there against two
   runs at the same time. If the console says `Warning [PRE-09]`, move the whole folder (cut and paste) to a
   local disk; never copy anything over it. Keep the path short (a kit path longer than about 190 characters does not
   work on Windows) and do not use `%` in folder names.
2. `check.cmd`. It must end with "READY: this computer can process.". If not, see §4
   **before capturing anything**. Just above "READY" the console must show the encryption line: "Encryption:
   export.zip.age (1 recipient)" or "Encryption: export.zip.age (2 recipients)". If it says "Encryption: no (there is
   no config/age_recipients.txt)" instead, `config\age_recipients.txt` is missing or has another name.
   **Stop:** do not process and do not take anything; tell the lead consultant.
3. Capture following `CAPTURE_COMMANDS.txt`: one text file per device, with the prompt before each command
   (`device# command`; §12), `show version` and `show clock` at the start **of every session** and the configuration with the secret filter exactly as it is
   on the list. The ones marked "if the device runs …" only if the device has that feature. Save in `input\` (the
   input folder; a `.zip` is skipped: extract it first).
4. `process.cmd`. Read the "SITE WRAP-UP" block at the end: "Missing read-only commands"
   (`export\missing_commands.txt`, the missing commands), "Missing configuration exports: N" (only if some are missing:
   the configuration of those devices was not captured; see "Exports" in `export\missing_commands.txt`),
   "Devices without a command list for their brand: N" (only if there are any; what they are missing is not known), "Expected
   devices without a capture", "Files skipped or with errors". Before the block there must be "Encryption: export.zip.age (1 recipient)" or "(2 recipients)". If it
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
**After every run, look for `WARNING` and `did not match` in `local_only\run.log`.** The second one is a row of a map in
`config\` that was not used: it does not change the exit code.

- **Code 0: everything processed.** It ends with the "SITE WRAP-UP" block, with "Files skipped or with errors: 0", and
  before that it says "Encryption: export.zip.age (…)". What to do: review the site wrap-up.

- **Code 2: finished with warnings** (skipped files, commands not processed, a device whose brand is not known, two devices
  with the same name). It also ends with "SITE WRAP-UP" and
  "Encryption: export.zip.age (…)", but at least one of these is true:
  - "Files skipped or with errors: N" is not 0: read the reason for each file.
  - The "Commands: …" line counts `unparsed`, `truncated` or `parser_error`.
  - Before "Package: …" there is the line `Warnings: N. Look for WARNING in local_only/run.log`: the text of each warning
    is only in that file, in "WARNING: …" lines.
  - Before it there is also the line `Internal errors: N (names of the devices). See "Internal errors" in
    export/reports/summary.md`: ConfigParser failed with those devices, and their part is not complete (§9).

  There is a package and it is encrypted. What to do: solve what the lines say, capture again if needed and run again.
  If `run.log` says "the platform could not be identified", the captures of that device do not say which brand it is: the
  checks that need it are not evaluated. The warning names the files, and "SITE WRAP-UP" counts `show version` as missing
  for that device. Capture `show version` in the same session and run again.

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

- **Code 1: it did not process** (damaged copy, no write permission, no space, invalid configuration, a map
  in `config\` with almost the right name, empty `input\`, another run in progress, a half-applied patch or an interruption). There is an "ERROR [PRE-…]: …" or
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

**Read the names, the descriptions, `configs_sanitized\` and `raw_sanitized\` before handing over the package.** A
password that is part of a name is not hidden: `Clave_V`, `Clave-V`, `Password_V` or `PSK_V`, where V is the password,
in the name of a VLAN, an object, an access list or an interface (`nameif`), or in a description. Some of these names also
reach `report.html`. In the name of a rule, a password without digits is not hidden either (`Clave beehive`).

**Read the device names in `reports\summary.md` too.** If a password with capital letters is part of the name of a device,
it stays in the package, in small letters and also as typed (`SW-Clave_Xk7Mq9`, `sw-clave_xk7mq9`), and the secret check says OK. If
a name has a password, do not send the package: change the password on the devices that use it and tell the project team.

Descriptions, banners and pasted notes are only checked next to a word such as password or key: a password written on its own
(except alone on the line after `Password:` in a banner), or typed by mistake as a command, is not recognized. Neither are
other words for a password (`access: X`, `phrase: X`), nor a plain word, or a word with a year, after a name such as
`WIFI_KEY` (`WIFI_KEY Beehive2031`) or typed after a filter (`show running-config | include orangeriver`): search for the
user name, never for the password. After a word such as password or key, if the next word is not clearly a password, every
word of the same text that mixes capital letters, small letters and digits, or ends in two or more digits, is hidden in that
line only: a model or a site name can appear there as `<REDACTED:candidate>`. It stays in the other files, with no warning
when it looks like a name: a word with digits at the end (`Beehive2031`) used as a password after other words can stay
visible there, so search the package for it. If the word does not look like a name (`Tower2North`) and is still visible, the
run ends with code 2 and "Secret check by value: REVIEW": open the files and lines of the warning in `local_only\run.log`. If
it is a password, do not send the package.
Of a password of two or more plain words in a description or in the policy PDF (`Secret: word word`), only the first is hidden.
In `show interfaces description`, `Password for vpn: V` is hidden only if the configuration of the device is captured too.
A plain word used as a password (`beehive`, `Plant4`) is hidden where it is announced; if a description or a note
repeats it without that word, it stays there. With two or more digits at the end (`Beehive2031`) it is hidden
everywhere, unless a list, an interface, a device or a user has that name.

The opposite also happens: in a description, a comment or the output of a command, the word after a keyword or after
`user /` may appear as `<REDACTED:candidate>` although it is not a password (`Admin / Finance`, `Token SRV-WEB`). The
mark may have a number (`<REDACTED:candidate2>`): the same number is the same word. Rules and objects are not
affected, unless the object is called exactly `secret` or `pre-shared-key`. If the run ends with code 2 and a warning
about words that look like a password, those words were hidden in the whole package: check the lines that the warning
lists in the original capture.

## 6. Back at the office

1. Check the SHA-256 of `export.zip.age` against the one written in the record.
2. `python tools/descifrar.py <identity> export.zip.age` (it checks `export.zip.sha256` by itself).
3. Store the private key again; delete any unencrypted copy.
4. To compare with an earlier run, use the engine with `--diff` (`process` does not have it):
   `python motor/netcap_parser.py --input <captures> --output <new folder> --diff <export folder of the earlier run>`.
   Against a 1.6.0 package, a new finding is not always a change in the network: 1.8.0 reads more. It does not compare
   rules, objects, the management plane or VLANs, and says so. A command captured in only one of the two runs gives
   changes that are not real (routes or interfaces that "disappear"): compare runs with the same commands.

## 7. Applying a patch

1.8.0 does not come as a patch. Later ConfigParser changes may arrive as a patch:
`ConfigParser_patch_<base>_to_<target>.zip`, with its `PATCH.txt`. It changes only the program: never `config\`,
`input\`, `output\` or the kit Python. It never touches the options file either (§13).

1. **Check the SHA-256:** in the zip folder, `certutil -hashfile <zip> SHA256`. Windows 8, Server 2012 and later
   show it as 64 characters in a row; Windows 7 and Server 2008 R2, as 32 pairs separated by spaces. It is the same
   value: without spaces, it must match the one the project team reads out by phone. If it does not match, do not
   extract it and report it.
2. **Close** all ConfigParser windows (`process`, `check`, `diagnose`).
3. **Extract** the zip **inside** the kit folder (the one with `process.cmd`), with "Extract here" or "Extract all".
   The `ConfigParser_patch_…\` folder appears.
4. **Double-click** `ConfigParser_patch_…\APPLY_PATCH.cmd`, with the same Windows user that runs ConfigParser.
   It checks the copy, changes the program and at the end runs `check`: it must end with "READY". If the copy does not fully match, it lists the files and offers `REPAIR`; only if you type it does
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
   `[ref …]` of "Internal ERROR" (for example `[ref pipeline:244@1.8.0]`): they are read out by phone. §14 says what to
   do with each code.
2. **`output\last_error.txt`** (last error) keeps the code, the program (`process` or `check`), the version, the
   date and the reference of the last error (never the error message): it helps if the window was already closed.
3. **`diagnose.cmd`** (the diagnostic). It works even if the copy is damaged or a patch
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
   `local_only\` or an unencrypted `export.zip`. It is the same for "Internal errors" in `summary.md` or `report.html`:
   run `diagnose.cmd` and send what it generates. If nothing can be sent: read out the code, the reference and the
   lines of `diagnostic.txt` that are asked for.

If `run.log` or `files.csv` says "The file could not be opened", close it in Word, Excel or the terminal program, and run again.

## 10. Reinstall without losing data

When the copy is damaged (`PRE-01`, `PRE-04`), the kit Python is altered (`PAR-03`) or a patch cannot move forward or
go back (`PAR-15`). **Never copy the kit over the folder:** `config\` (public keys, expected devices, maps) and
`output\` would be lost.

First, repair with the latest patch: extract its zip inside the kit and run `APPLY_PATCH.cmd`; if the copy does not
fully match, it offers `REPAIR`. If that is not possible, the last resort:

1. Extract the kit zip (the client keeps it) into a **new folder** with a short path, for example
   `C:\ConfigParser\`, and without `%` in folder names (§3, step 1).
2. **Move** (cut and paste) from the old folder to the new folder:
   - if the old folder is 1.8.0: `config\`, `input\` and `output\`;
   - if the old folder is 1.6.0: only `config\`. Do not move `entrada\` (copy its captures to `input\`) or
     `salida\` (keep it out of `output\`; copy only its pseudonym key, as the 1.6.0 block below says).

   When Windows asks whether to replace the files of `config\`, accept replacing them. If you skip them, the new
   folder keeps the factory configuration and the old one is not lost: it is still in the old folder.
3. If the old folder had a patch, apply the latest one in the new folder, or repair with it (`REPAIR`).
4. Do not delete the old folder until `check` says "READY" in the new one.

If the old folder is a 1.6.0 copy, its files and folders have the 1.6.0 names. After step 2, in the new folder:

| 1.6.0 name | 1.8.0 name |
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

To replace a folder that was not the kit, or to start a 1.8.0 folder from scratch next to a 1.6.0 one, follow §11.

## 11. Installing this version in place of an earlier folder

To install 1.8.0 in place of an earlier folder: a 1.6.0 copy (in Spanish) or a folder that was not the kit (files
copied by hand, a partial copy). 1.8.0 replaces 1.6.0 completely: install it from scratch, never over the old folder. The
easiest way is steps 1, 2, 6 and 7, with new captures in `input\`; steps 3 to 5 only if you want to keep something from
the old folder.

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
   Then delete it, so that nobody runs 1.6.0 again by mistake. The client decides what to do with its old packages: check
   them first (`README.txt`, "WHAT CHANGES IN 1.8.0", point 1).

## 12. Capturing with scripts

For the program to recognize each output, each command must be preceded by the line with the device prompt and the
command, as it appears on the console:

    device# show version
    (output)
    device# show running-config
    (output)

On the FTD the line is `> show version`. On switches, run `terminal length 0` before capturing and, on IOS and
NX-OS, `terminal width 511`: a command that does not fit in the line is saved cut, with a `$`. Do not send it on ASA:
there it is a configuration command.

If the client captures with a script, it is enough that the script writes the line `device# command` before each
output (in Python, for example: `f.write(f"{device}# {command}\n")` and then the output). The files do not need to be
sent to the project team: run the program again with the new captures.

**One device per file.** With prompts, ConfigParser can separate two devices in one file. Without prompts it often cannot:
the lines of the second device are not read (code 2; `local_only\run.log` says "nothing says which command or device they
are from") or, if
the first configuration has no `end`, they can be taken as part of the first device.

Do not mix `>` of PowerShell with `>>` of `cmd` in the same file: what was added later is lost (code 2, "Truncated block").
Lines that start with the time alone (`[10:43:03]`) are not read: turn that option off in the terminal program.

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
the cover of the report) and `pseudonymize = yes | no` (default `no`: the package carries the real IP addresses). With
"yes", only addresses written as four numbers are replaced (`README.txt`). Remove
the `;` at the start of a line to turn it on, and leave no space before the option. An unknown option or an invalid value stops the run (code 1, `CFG-02` to
`CFG-04`). Details in `config\README.txt`.

A map (`zones_map.csv`, `networks_map.csv`, `lifecycle.csv`) with almost the right name, such as `zones_map.csv.csv`, also
stops the run (`PRE-06`): before, it was ignored without a word.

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

## 15. MikroTik (RouterOS)

- **What to capture:** `/system identity print`, `/system resource print`, `/system clock print`, `/interface print`,
  `/ip address print`, `/ip route print`, `/ip arp print`, `/snmp print`, `/snmp community print detail`,
  `/system ntp client print`, `/routing ospf neighbor print` (if it runs OSPF) and `/export hide-sensitive` (in RouterOS 7,
  `/export`: it hides the passwords, but not the text of the scripts: ConfigParser hides that text).
- **What is read:** name, model, version, interfaces, addresses, routes, VLANs, ARP and OSPF neighbors. The checks are:
  SNMP community (MG-04), NTP (MG-05), OSPF neighbor down (ST-01), interface without link (ST-03), next hop without ARP
  (RT-01) and repeated networks (RT-02). Most of them need their own `print` command: `/export` alone is not enough.
- **What is not read:** the firewall rules and NAT (`/ip firewall filter`, `/ip firewall nat`) and the services
  (`/ip service print`): a rule that permits everything, or Telnet turned on, gives **no finding**. Coverage says
  "this version does not evaluate the firewall rules of MikroTik" and "captured but not read: /ip service print".
  Read the rules and the services by hand in `/export`. The VLANs of `/interface bridge vlan` are not in the tables either.
- GRE tunnels are listed (`tunnels.csv`), but never reported as unencrypted: the export hides the IPsec secret.

## 16. Limits

ConfigParser only knows what is in the capture. These are the cases where the report can mislead you, the worst first. The
text in quotes is what `reports\coverage.md` or `local_only\run.log` says. The console only counts the warnings:
**after every run, look for `WARNING` and `did not match` in `local_only\run.log`**.

**A password can stay in the package.** See §5: passwords inside a name (also the name of a device, in small letters), typed as a
command, or written on their own. Nothing warns about them. Read the names and the descriptions before sending. These
commands are not covered either; if the client uses them, search for them in `configs_sanitized\`:

- NX-OS: `ip msdp password`, `ip pim hello-authentication`, `snmp-server mib community-map` and `crypto ca import … pkcs12`.
- ASA: `logging ftp-server`, only if the configuration was captured with `more system:running-config`.
- MikroTik: `cak=` of MACsec and `value=` of `/container envs`. EdgeOS and VyOS: `mka cak`, `environment … value` and a
  `user:password` in the arguments of a scheduled task. pfSense: `<pkcs11pin>`.
- A password without a word that announces it, in a description that the terminal cut: a piece of it can stay.

**A finding can be missing and nothing says so.** Coverage says "evaluated":

- **A listing that was left with `q`** and copied from the screen (§4). Check that the last lines are the ones on the device.
- **Two devices in one file, without prompts** (§12). The configuration of the second one is reported as part of the first:
  its findings carry the wrong name. Use one file per device.
- **An old configuration with new outputs.** If `show running-config` is from June and the other commands are from December,
  the tables keep the address of the configuration and nothing warns. Capture everything on the same day.
- **ASA 8.2 or earlier.** Its access lists use the translated address: FW-13 can miss a server that is published. FW-07 names it.
- **pfSense, `config.xml`.** Outbound NAT, IPsec, OpenVPN, GRE tunnels and static routes are not read from it, and their
  tables come out empty. For IPsec, capture `swanctl --list-conns` and `swanctl --list-sas`; check disabled tunnels by hand.
- **IPsec peers with IPv6 (IOS).** A `set peer` with an IPv6 address is not read: ST-06 does not name it. Check that tunnel with
  `show crypto session`.
- **Trunks (L2-01).** A native VLAN that does not exist is not reported, and a trunk with more than 100 VLANs is not compared.
- **FTD.** Paste `show access-control-config` as it comes out, with its indentation. Without it, a zone or an object called
  `Users`, `URLs` or `Applications` can cut a rule short. Start every session with `show version`. Without it, the second
  session of a pair can be added to the active unit or, if it has no configuration, comes out as `unknown-…`.
- **pfSense, zone map.** If an interface was renamed, write its physical name in `zones_map.csv` (`igb1`, `em0`). The names
  `lan` and `LAN` can point to the wrong interface, and then FW-10 is lost.
- **Remote access and outbound access (FW-13, FW-14, FL-06, FL-07)** are recognized by the port. A remote access program on
  another port gives no finding.
- **Filters and quotes.** `| exclude` or `| match` can hide the line that matters: with `| exclude WAN`, an access list looks
  as if it were not applied (FW-11). A stray quote in the CSV of the FMC can join several events into one: compare the number
  of rows that `files.csv` gives with the ones you exported.
- **Never looked at:** vPC state, HSRP or VRRP in `Init`, a missing stack member and half duplex. The data is in
  `neighbors.csv`, `units.csv` and `interfaces.csv`, but no check reads it.

**A check was not done, and coverage says why.** This is not "no problem":

| Case | What coverage says | What to do |
|---|---|---|
| The capture does not say its brand | `run.log`: "the platform could not be identified" (code 2; the package does come out). Coverage: "no configuration captured", or the same text if there is a configuration | Capture `show version` in the same session |
| Rules of MikroTik, EdgeOS and VyOS | "not applicable: the platform is not a firewall (ASA, FTD or pfSense)" | Read the rules by hand (MikroTik: §15) |
| VyOS 1.4 or later | "not evaluated: VyOS 1.4 or later syntax is not read" | Review its configuration by hand |
| Unused access lists of a Catalyst 9800 (FW-11) | "no ASA/FTD/IOS configuration" | Review them by hand: `show version` does not change it |
| NX-OS, Dell OS10 and ISE: a missing line | "the configuration has no end mark on this platform: …" | Check NTP and syslog with their own commands |
| Unencrypted tunnels (RT-04) | "partial or filtered configuration: …" or "1 tunnel whose protection could not be determined: …" | Capture the configuration without a filter and, if there is another IPsec tunnel, the whole `show ip route` |
| Rules that permit every port | "… rules permit every port (ip, tcp or udp) between domains without a FW-04 finding: …" (the check does say "evaluated"). FW-04 and FW-10 only look for ports that the rule names | Review those rules in the `Segmentation` and `Policies` sheets |
| IPv6 firewall of EdgeOS and VyOS (`ipv6-name`) | "partly evaluated: IPv6 of WAN eth0 not read" (MG-09) | Check those rules by hand |
| Text with no command | `run.log`: "not read" (code 2). A banner or a description that has `device# show …` in it gives a similar warning | Capture it again with the prompt at the start of each line. If it is a banner or a description, check that output in the original capture |
| VPN output of only one peer (`peer X`, `map X` or `filter`) | "… lists only the tunnels that were asked for" (ST-06) | Capture the whole list (`show crypto ipsec sa`) |
| FTD without `show access-list` (FW-03) | "only evaluated on ASA/FTD ACLs" | Capture the command: `missing_commands.txt` asks for it |
| Dell OS9: a route with two next hops | "cut", also if you capture `show ip route` again | Read the route in `raw_sanitized\` |
| BGP of a VRF (`show ip bgp vpnv4 vrf X summary`) | "partly evaluated: not every BGP summary was read; captured but not read: …" | Read its neighbors in `raw_sanitized\` |
| Another command without a reader | "captured but not read: …" or "format not recognized" | Read its output in `raw_sanitized\` |
| A failure of ConfigParser with one device | "internal error in the program (see run.log)" (code 2; the other devices are reported; `summary.md` has a section "Internal errors") | It is not your capture: §9. Review that device by hand |

**A finding can be false or old:**

- **EdgeOS or VyOS, `show configuration` cut** right after the brace that closes `system`, `service` or `vpn`: it looks
  complete, and MG-02, MG-08 and MG-09 say that the firewall is missing. Check that `zone-policy` is in the capture.
- **Two captures of the same device that contradict each other** (code 2): one of them is used, and `run.log` and
  `tables\files.csv` say which one. The complete one always wins. Between two complete ones, the most recent is used, by the
  change time of the configuration or by a `show clock` in the same file. Without a time, the one with **more findings** is
  used, **even if it is the older one**: a problem that was already solved can still be reported. Remove the old one from
  `input\` and run again.
- **EdgeOS and VyOS, order of the rules (MG-09).** A port that an earlier `drop` rule already closes can still be reported.
- **EdgeOS, a tunnel turned off** (`tunnel 1 disable`) can come out as down (ST-06).
- **pfSense, internal firewall (MG-09).** An interface with its own gateway or a dynamic address counts as WAN, also a private
  link; the finding says so.
- **FMC PDF.** A rule with "(disable)" anywhere in its name is taken as turned off.
- **Names with dots.** `sw1` and `sw1.example.com` are the same device; `GDL.SW.CORE` and `GDL.SW.ACCESS` are two, and so
  are `SW1` and `SW1.2`. Two or more parts after the dot count as a domain if the last one has letters: `GDL` and
  `GDL.SW.CORE`, or `MTY` and `MTY.FLOOR2.SW03`, come out as one device, without a warning, if one of them has no serial number,
  and `expected_devices.txt` does not ask for the second. In one file, `MTY` followed by `MTY.SW03.example.com` is also read as one device if `MTY.SW03` did not
  come out before: use one file per device. If `core`
  can be `core.north.example` or `core.south.example`, it comes out on its own, with a warning: capture `show version` in every
  session. FMC events and policy PDFs are joined to their FTD with or without the domain; if two captured devices can have that
  name, they come out on their own, with a warning.
- **One device can come out as two**, `name` and `name (2)` (code 2): two devices with the same name, a device that was
  replaced, or a capture whose `show version` could not be read. On **ISE**, a second user (`ise/oper#`) in a file without
  `show version` also comes out as another device.
- Incomplete captures of the same command (cut, or with a filter) are added together, and their checks say
  `partly evaluated`. `show startup-config` is evaluated only when there is no `show running-config`, or for what a cut
  `show running-config` does not show; the findings say so. Capture `show access-list` and the configuration of an ASA
  together: if they differ, the list is used.

**Less tested: MikroTik, Nexus and ISE.** They were tested without real captures of many of their commands. Compare two or
three values of the report (version, interfaces, neighbors) with the device before you trust the rest.

**Not validated with real devices: Dell OS9 and OS10.** The formats were written without a real capture. Compare ports, VRRP,
port-channels and BGP with `raw_sanitized\`. The 50 Gb port of OS9 (`Fi`) comes out in two rows, one of them as five-gigabit.

**Brands without a command list: Dell, ISE, Hirschmann and WLC.** The wrap-up says "Devices without a command list for their brand:
N". Capture at least `show version` and the configuration, without its secrets.

**Size.** With 40 capture files or more, or very long tables, a run may take several minutes: wait for "SITE WRAP-UP". Count
on 500 MB of free memory.
