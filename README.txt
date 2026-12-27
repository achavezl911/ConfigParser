ConfigParser 1.8.0 - how to use it
==================================

ConfigParser processes, on YOUR computer, the outputs of the commands the
project team asks for and the FMC Access Control Policy PDF report, and
leaves a single package (export.zip) for your security team to review before
it is sent.

- It does not connect to any device or to the Internet.
- It does not change, move or delete your files: it only writes to the
  output\ folder.
- It removes passwords, keys and SNMP communities before writing the package,
  and then checks that none is left. If it finds one, it does not create the
  package.
- The package carries the real IP addresses and includes an IP inventory.
  If your organization cannot send them, turn on pseudonyms (see below).

input\ is the input folder, output\ the output folder and config\ the
settings folder; README.txt is this file and FIELD_GUIDE.txt the field
guide.


WHAT CHANGES IN 1.8.0
---------------------
1.8.0 is a full kit. Install it from scratch in a new folder; do not copy it
over 1.6.0. When it works, delete the 1.6.0 folder.

1. Check the packages you already sent with 1.6.0. Version 1.6.0 could leave
   passwords in the package and still say that its secret check was OK. Look
   in those packages for passwords in descriptions, names, banners and notes.
   Change every password that appears.
2. "Partly evaluated" is new. It means that a check could not see everything:
   a command was cut, empty or filtered, or a rule could not be read. What it
   found is reported, but there may be more. It is not "no problem". The
   reason is in export\reports\coverage.md. You will see more checks like
   this than in 1.6.0: 1.6.0 did not say it.
3. Read the free text before you send a package: names, descriptions, banners
   and notes. ConfigParser cannot recognize every password (field guide,
   section 5).
4. Some results change although the network did not change:
   - There are new findings: 1.8.0 reads more and has more checks. If the
     project team compares a new run with an earlier one, a new finding is
     not always a change in the network.
   - Two devices with the same name and different serial numbers are no
     longer mixed: the second one is called "name (2)".
   - A map in config\ with almost the right name (zones_map.csv.csv) stops
     the run with PRE-06. Before, it was ignored.
   - A wide network in networks_map.csv (10.0.0.0/8,IT) no longer hides the
     zone that zones_map.csv gives to an interface.
   - A failure inside ConfigParser with one device no longer stops the report
     of the others. The checks of that device say "internal error in the
     program".
5. ConfigParser runs only on Windows. Running it on Linux is no longer
   supported (the .sh files in the folder are not maintained). The devices it
   reads are the same as before.

What ConfigParser cannot see is in the field guide, section "Limits".


REQUIREMENTS
------------
- 64-bit Windows 10 or 11. Earlier versions of Windows: best effort.
- Nothing to install. process.cmd looks for Python 3.8 or later, in this
  order: the one set in the CONFIGPARSER_PYTHON variable; the one in the full
  kit (python folder, or python38 on Windows earlier than 10); the system one
  (py or python).
- If they find none, they say so and end with code 1: use the full kit
  (python\ folder) or set CONFIGPARSER_PYTHON to the path of the Python
  executable.


BEFORE PROCESSING: CHECK
------------------------
First, if an age_recipients.txt file came with the kit, copy it to config\
with that same name. It holds the public key that encrypts the package.

On the computer where you will process, before copying the captures, run
check.cmd (the check; double-click). With Python 3.8 or later this also
works: python check.py

What it does: it checks that the ConfigParser copy is complete (against
SHA256SUMS.txt), that output\ can be written and that there is free space,
and it processes a sample capture (a made-up lab device) with your config\.
It does not read or need input\. What it creates stays
in output\check_<date_time>\ and can be deleted.

"READY: this computer can process." means that the copy is intact, that the
folder can be written, that there is space and that the sample run created
its package with your config\: copy your files to input\ and run process.
process repeats the three checks every time, before processing; if one
fails, it processes nothing (code 1).

Just above "READY" the console must show the encryption line:
"Encryption: export.zip.age (1 recipient)" or
"Encryption: export.zip.age (2 recipients)".
If it says "Encryption: no (there is no config/age_recipients.txt)"
instead, config\age_recipients.txt is missing or has
another name. Stop: do not process and do not take anything; tell the lead
consultant.

Each error carries a code to read out by phone, for example
"ERROR [PRE-02]: ..."; warnings, "Warning [PRE-09]: ...". The field guide
(FIELD_GUIDE.txt, section "Reason codes") says what to do with each one.
The three most common messages and what to do:
- "ERROR [PRE-01]: The ConfigParser copy is incomplete or damaged (<file>)."
  A program file is missing or changed (cut-off copy, antivirus). Do not
  copy anything over the folder or delete it: you would lose your
  configuration. Run diagnose.cmd and follow the field guide, section
  "Reinstall without losing data". The files in config\ are not checked: you
  can change them.
- "ERROR [PRE-02]: Cannot write to <folder> (<type>)."
  The folder is read-only (CD, network share, protected folder). Move the
  whole ConfigParser folder (cut and paste) to a local disk where you can
  write; from a CD or other read-only media, copy the whole folder to a new,
  empty folder.
- "ERROR [PRE-03]: Not enough free space on <drive>: there are X MB and
  Y MB are needed."
  200 MB are needed, or 4 times the size of input\ if that is more. Free
  up space or move the whole ConfigParser folder (cut and paste) to another
  local drive.
Without SHA256SUMS.txt (a copy put together by hand) the console says
"Warning [PRE-10]: copy integrity not checked" and goes on. Any other error
of check is the same one process would give (for example, an invalid
config\options.ini): fix it and check again.
With config\age_recipients.txt, check also encrypts its sample
package (see "ENCRYPTED OUTPUT").


HOW TO USE IT
-------------
1. Extract ConfigParser_v1.8.0.zip (or the field kit) into a new folder on a
   local disk that is not synced with the cloud, for example C:\cp\ (if you
   cannot create it, %LOCALAPPDATA%\cp\). Not on the Desktop, in Documents or
   in another OneDrive, Google Drive, Dropbox or similar folder: while
   processing, syncing would upload the captures and the unencrypted
   export.zip to the cloud. Not in a network folder either: there is no
   protection there against two runs at the same time. If it is already in
   one of those folders, move it whole (cut and paste) to a local disk; never
   copy anything over it. Keep the path short (a kit path longer than about
   190 characters does not work on Windows) and do not use % in folder names.
   Then run check (see above).
   To install 1.8.0 in place of an earlier folder (1.6.0, or a folder that
   was not the kit), follow the field guide, section "Installing this
   version in place of an earlier folder".
2. Copy your files to the input\ folder (subfolders are allowed):
   - command outputs (.txt, .log), Word documents (.docx) or RTF; each
     command preceded by the device prompt line ("device# command"; see
     "IF A FILE IS SKIPPED");
   - the full "show tech-support" output of a Cisco switch or router, one
     file per device, as it comes out (even if it starts with "sh tech"
     without the device name);
   - FMC connection event exports as CSV (any other .csv is skipped without
     processing it; a command capture goes as .txt);
   - the "Access Control Policy Report" PDF exported from the FMC (without
     opening it or saving it again with another program).
3. Double-click process.cmd.
   If you already have Python 3.8 or later, this also works:
       python process.py
   The first lines show the ConfigParser version and which Python it runs
   with. If reading takes a while, every 5 seconds it says
   "Processing file i of N".
4. When it finishes, the window shows a summary and the "SITE WRAP-UP" block
   (see "BEFORE YOU LEAVE"), and waits for you to close the window (Enter or
   any key).
   If the window is closed with the X (or the computer turns off) while it
   is processing, the next run says "Warning [PRE-12]: The previous run did
   not finish" and deletes the unverified export folder of that run. If it
   says that folder could not be deleted, do not take anything from it.


CONFIGURATION WITH A SECRET FILTER
----------------------------------
You can capture the configuration with a filter that only removes lines,
for example the secret filter the project team recommends
(missing_commands.txt, the missing commands file, has the full command):
    show running-config | exclude password|passwd|secret|key|...
It is reviewed as the full configuration minus what the filter removes. The
checks that look for lines the filter removes (for example, SNMP communities
or passwords) come out "not evaluated" with the reason "line excluded by the
capture filter"; if there is a read-only command that resolves them (for
example "show ntp associations"), missing_commands.txt asks for it.
The check of unencrypted tunnels (RT-04) needs the configuration without a
filter: one of the lines removed could be the encryption of the tunnel. If
the device has another IPsec tunnel, it also needs the whole "show ip route".
A filter that selects lines (include, section, begin) leaves the
configuration as partial.


CAPTURE TIME (CLOCK OFFSET)
---------------------------
The clock offset of each device is measured against a UTC time that comes in
the capture itself, never against the time you run process (you may process
days later). Any of these works, with an explicit time zone:
  - the UTC time your capture tool writes after "show clock";
  - a stamp at the start of the line, for example [2026-12-04T10:43:03Z] or
    [2026-12-04T04:43:03-06:00];
  - such a stamp in the file header, before the first command;
  - the file name with the UTC time: <device>_<YYYYMMDDTHHMM>Z.txt,
    for example lab-sw-01_20261204T1043Z.txt (or with seconds: T104303Z).
The stamp in the header or in the name marks the start of the capture: the
time until "show clock" counts as offset. Run "show clock" at the start of
the capture.
A stamp without a time zone (without Z or +hh:mm/-hh:mm) does not work.
Without a reference, the offset stays empty and the clock check comes out
"not evaluated", unless "show clock" flags the time as not authoritative
(* or .): that is still reported.


RESULT
------
Each run creates a new folder; an earlier one is never overwritten:

  output\<date_time>\export\            what is sent (review it first)
  output\<date_time>\export.zip         the package
  output\<date_time>\export.zip.sha256  its SHA-256
  output\<date_time>\local_only\        run log, run trace
                                        (trace.txt), pseudonym map
                                        and console.txt (what was shown on
                                        screen): NOT sent
  output\pseudonym_key.txt           only with pseudonyms (pseudonym
                                        key): NOT sent

With config\age_recipients.txt, also (see "ENCRYPTED OUTPUT"):

  output\<date_time>\export.zip.age         the encrypted package: what you
                                            take
  output\<date_time>\export.zip.age.sha256  its SHA-256

The Excel workbook of each Access Control Policy stays in export\acp\.

The IP inventory (export\tables\ip_inventory.csv and the "IP inventory"
sheet of the Excel workbook) gathers every IPv4 address that appears in the
outputs: interfaces, management, ARP, neighbors, routes, VPN, NTP, management
plane, NAT, objects (also those of the ACP PDF) and FMC flows, with the
device, the role, the interface and the connected network it belongs to.


BEFORE YOU LEAVE
----------------
The captures do not leave the site: before you leave, read the "SITE WRAP-UP"
block that ends each run that leaves a package. It says:

  - "Devices processed: N";
  - "Missing read-only commands: N on M devices", with one "<device>: n"
    line per device (up to 30; the rest, "… and N more"). The commands, with
    their reason, are in export\missing_commands.txt;
  - "Missing configuration exports: N" (only if some are missing): the
    configuration of those devices was not captured; see "Exports" in
    export\missing_commands.txt;
  - "Devices without a command list for their brand: N" (only if there are
    any): the list above does not cover them, so what they are missing is not
    known. Capture at least show version and the configuration, without its
    secrets;
  - "Checks not evaluated: N of T";
  - "Partly evaluated: N" (only if there are any): checks whose source was
    cut, filtered or not fully read. The reason for each one is in
    export\reports\coverage.md;
  - "Files skipped or with errors: N" (the reason is further up);
  - with config\expected_devices.txt (expected devices; see
    config\README.txt): "Expected devices without a capture" and "Captured
    devices that were not on the list".

Second pass: capture again what is missing (each command with the device
prompt), copy the new files to input\ next to the ones already there and
run again. Each run creates a new folder in output\ and does not touch the
earlier ones; the last one gathers everything.

Before sending:
1. Read export\00_README_REVIEW.md (the review README) and follow its
   review list.
2. With encrypted output (the normal case), take and send only
   export.zip.age with export.zip.age.sha256 and export.zip.sha256 (the
   SHA-256 the project team uses to check what it decrypts); export.zip stays
   on this computer. export.zip and export.zip.sha256 are taken only if there
   is no encryption and with the client's written agreement (see "ENCRYPTED
   OUTPUT").

What was shown on screen stays in output\<date_time>\local_only\console.txt
(not sent). With code 3 there is no wrap-up block: see "IF THE SECRET CHECK
FINDS A SECRET".


ENCRYPTED OUTPUT
----------------
If config\age_recipients.txt exists (one or two public keys, one per line:
the lead consultant's always and the client's, if they provide one; see
config\README.txt and ENCRYPTION_RECORD.txt), each run that ends with code
0 or 2 encrypts export.zip in age format (an open format; nothing to install)
and leaves export.zip.age and export.zip.age.sha256. Before it finishes, it
reads the encrypted file back and checks that it decrypts to exactly
export.zip.
The client's computer only has public keys: export.zip.age is opened at the
office, with one of the private keys.

What you take and what stays:
- You take: export.zip.age, export.zip.age.sha256 and export.zip.sha256.
- Stays on this computer, unencrypted, for the client to review: export\ and
  export.zip. Also local_only\ and output\pseudonym_key.txt, which are
  never taken.

Before processing, the pre-check (and check) runs a self-test of the
encryption and reads config\age_recipients.txt; if something is wrong, it
processes nothing (code 1) and says which line to fix.

With a single key, after "Encryption: export.zip.age (1 recipient)", its
SHA-256 and "Take only...", the console warns: "Warning [PRE-11]: only one
recipient: if its private key is lost, nobody can open the output.". That is
expected if the client declined to give their key (it is recorded in
ENCRYPTION_RECORD.txt).

If it could not encrypt, the console says "ERROR [COR-01]: The output could
not be encrypted (<type>); export.zip was left unencrypted in <folder>. Run
process again; if it fails again, do not take export.zip without the
client's written agreement." and the code is 4: no
half-written export.zip.age is left. Run process again (it creates a new
folder) or, if it happens again, tell the project team.

With config\age_recipients.txt, before the "SITE WRAP-UP" block the
console must say "Encryption: export.zip.age (1 recipient)" or
"Encryption: export.zip.age (2 recipients)", and
"SHA-256 (export.zip.age): ...".
If it says "Encryption: no (there is no config/age_recipients.txt)"
instead, the output was not encrypted: config\age_recipients.txt is
missing or has another name. Stop: do not process and do not take anything;
tell the lead consultant.


THE ACCESS CONTROL POLICY PDF
-----------------------------
Besides being converted to Excel, the rules of the PDF are reviewed with the
same firewall checks applied to FTD outputs (any-any rules, insecure
protocols between zones, rules without logging or without an intrusion
policy, rules shadowed by earlier ones, default action, industrial ports).
Each policy appears as a device "acp-<policy>" in the findings; the evidence
cites the file and the page of the PDF (file.pdf:p.N).

- If you deliver several PDFs of the same policy (different dates), only the
  most recent one is reviewed; the others create their Excel workbook and the
  summary says "replaced".
- If you also deliver "show access-control-config" from the FTD with that
  policy, the FTD output is reviewed and not the PDF.
- If you also deliver the FMC connection events CSV, rules with logging on
  that do not appear in any event are flagged (FL-05).

Rules with "(disable)" in the name: the PDF does not say whether a rule is
enabled. Many administrators disable a rule and add "(disable)" to its name.
Those rules are reviewed anyway, but their findings come out as
"informational" with the note "rule marked as disabled in its name", and
they are not used to decide whether another rule is shadowed. If a rule says
"(disable)" but is actually active, review it like any other.


IP ADDRESSES: REAL BY DEFAULT, PSEUDONYMS IF YOU ASK FOR THEM
-------------------------------------------------------------
By default the package carries the real IP addresses: the project team needs
them for the IP inventory. The console says so ("pseudonymization: no (the
package has the real IP addresses)") and so do 00_README_REVIEW.md and
report.html, so that whoever reviews the package knows it before approving it
for sending.

If your organization cannot send the real IP addresses, turn on pseudonyms:
in config\options.ini (run options) remove the ';' from the pseudonymize
line and write

  pseudonymize = yes

With pseudonyms, each IPv4 address written as four numbers (10.1.2.3) is
replaced by a pseudonym (for example N3fa21c.15) across the whole package,
also in the IP inventory and inside the Excel workbooks. An address written
in another way stays as it is: in hexadecimal (DHCP option 43, the SNMP
engine ID), inside an IPv6 address, or with only three numbers (10.1.2.x in
a description, a VLAN named LAN_10.1.2). Look for these before you send the
package. The first run saves output\pseudonym_key.txt (the
pseudonym key) and later runs reuse it, so the same IP address gets the same
pseudonym in every run.

  NEVER send pseudonym_key.txt or the local_only\ folder! With the
  pseudonym key the pseudonyms can be reverted and the real IP addresses
  recovered.

If you delete pseudonym_key.txt, the next run with pseudonyms creates a
new one and the pseudonyms change. Without pseudonyms, the pseudonym key is
neither created nor used (if it exists from an earlier run, it stays as it
is).

The 1.6.0 option names (seudonimizar, organizacion, proyecto) no longer work:
a run with one of them active stops with CFG-03, which names the new option.


IF A FILE IS SKIPPED
--------------------
When it finishes, the summary lists each file that was not processed and,
below, the reason. The details of all files are in export\tables\files.csv
(column "message"). Reasons and what to do:

  skipped_unsupported  "No device prompts or recognizable configuration":
                       the file does not have the device prompt (device#)
                       before each command. Capture each command again with
                       its prompt (device# show ...), or deliver the full
                       show tech-support output or the full configuration
                       backup. If you copied only part of the output, copy it
                       again starting from the line with the command
                       (device# show ...). A .txt captured with a script
                       without prompts is read in script mode when the
                       program recognizes the commands (see the field guide,
                       "Capturing with scripts").
                       "Unsupported format": Excel, images or .zip; export
                       the output as text (.txt) or extract the archive.
                       "CSV that is not FMC connection events": only that
                       export is processed; if it is a command capture, save
                       it as .txt.
                       "The PDF is not an FMC ...": only that FMC report is
                       processed; export it again.
  skipped_protected    "Protected document (Azure RMS / Purview) or old
                       Office format": open it in Word and save it as text
                       (.txt), UTF-8.
  skipped_corrupted    the file is not text (binary or badly exported):
                       export the original output again as text.
                       "The document is damaged or is not a valid Word/RTF
                       file": a .docx or .rtf that cannot be read; open it in
                       Word and save it as text (.txt), or export the output
                       again.
  skipped_duplicate    "Same content as another input file": it was
                       processed once; nothing to do.
  error                the file is too large or reading it failed: tell the
                       project team the file name and the reason.

A skipped file is never copied into the package. Fix the file and run
process again (each run creates a new folder).


IF THE SECRET CHECK FINDS A SECRET (CODE 3)
-------------------------------------------
Before building the package, ConfigParser searches everything it wrote for
each secret it saw in the input. If it finds one, it deletes export\, does
not create the package and ends with code 3. The console (and
local_only\run.log) lists where it found it (output file, line, type and
length; never the value) and, below, "Input files involved (N):" with their
names.

If it then says "What to do":
  1) move ALL the files on the list out of input\, not just the first one:
     any one left stops the run again;
  2) run again: the package will be created without them;
  3) capture those commands again with the secret filter (see
     "CONFIGURATION WITH A SECRET FILTER") and run again with the new
     captures.

If instead it says "Matches with no attributable input file" (or "more than
... possible secrets in the source"): Do not deliver anything. Tell the
project team; they will ask you to read out the lines of local_only\run.log
they need. Do not send the file.


EXIT CODE (for automation)
--------------------------
  0  everything processed
  2  finished with warnings (skipped files, commands without a parser, a
     device whose brand is not known, two devices with the same name, ACP
     report with validation errors, etc.): the package is created; review the
     summary
  1  error: old Python, empty input\, invalid configuration, failed
     pre-check (a map in config\ with the wrong name, damaged copy, no write
     access, no space, encryption recipients, another run in progress, a
     half-applied patch), internal error or interruption (Ctrl+C). With code
     1 nothing is taken, even if there are files in output\.
     "Could not write to the output folder": free up space or check the
     permissions of output\
  3  the secret check found a secret: the package was not created
     (see "IF THE SECRET CHECK FINDS A SECRET")
  4  the output could not be encrypted: export.zip was left unencrypted and
     there is no export.zip.age (see "ENCRYPTED OUTPUT")


IF SOMETHING FAILS: DIAGNOSE.CMD
-----------------------------------
Write down the code in brackets (for example PRE-02 or PAR-07) and, if it
says "Internal ERROR", the reference [ref ...]: they are read out by phone.
The last error stays in output\last_error.txt (code, program -process or
check-, version, date and reference; never the error message).

Then run diagnose.cmd (the diagnostic; double-click). It works even if the
copy is damaged or a patch is half-applied, does not connect to the network
and only writes to output\. It
leaves output\diagnose_<date_time>\ with diagnostic.txt (the summary;
read it before sending it) and diagnostic.zip.age (or an unencrypted
diagnostic.zip, if there is no config\age_recipients.txt). It carries no
captures, passwords, device names or IP addresses. The names of your files in
input\ stay only in local_only\file_map.txt, which is not sent.
Send diagnostic.txt and the zip to the project team.


PATCHES
-------
1.8.0 is a full kit, not a patch. Later changes may arrive as a patch:
ConfigParser_patch_<version>_to_<version>.zip, with its PATCH.txt, which
explains step by step how to check its SHA-256 and apply it. A patch
changes only the program: never config\, input\, output\ or the python\
folder.

Each patch leaves in the patch_history\ folder its log and what is needed to
go back (REVERT.cmd) or to finish it if it is cut off (CONTINUE.cmd). Do not
delete patch_history\.

If a patch was left half-applied, process and check do not run
(ERROR [PRE-07]) and say what to run; PATCH_INCOMPLETE_README.txt appears
in the folder. Do not copy anything over the folder or delete it: follow
that file.


OPTIONAL SETTINGS
-----------------
The config\ folder accepts optional files (zone and network maps, life cycle,
logo, organization, project, turning on pseudonyms, expected devices). See
config\README.txt. Normally you do not need to touch anything.


CHECKING THE DELIVERY (optional)
--------------------------------
SHA256SUMS.txt has the SHA-256 of each file of the delivery. check and
process already check it on their own (pre-check), except for the files in
config\. To do it by hand in PowerShell, from the ConfigParser folder:
  Get-FileHash .\process.py -Algorithm SHA256
and compare it with the process.py line in SHA256SUMS.txt (the same for
each file in motor\, in its subfolders, and in config\).
