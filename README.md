# ConfigParser

A product the client runs on **their own** computer, with a single command and no flags, to turn the command outputs
of their network and security devices and the FMC Access Control Policy PDF into a single reviewable package
(`export.zip`), with no secrets, with an IP inventory and, by default, with the real IP addresses (with
`pseudonymize = yes` in `config/options.ini`, every IPv4 address written as four numbers is pseudonymized in the package).

```
process.cmd          (double-click)
python process.py    (with Python 3.8 or later)
```

**Version 1.8.0. Windows only:** installing and running it on Linux is no longer supported since 1.8.0 (the `.sh` files stay in
the tree, unchanged and not maintained). The devices it reads do not change: pfSense, EdgeOS, VyOS and the rest are still read.

Everything the operator, the client and the package reader see is in English (since 1.6.1); the names in the kit
root, in `config/`, in `output/`, in the package and in the patches are English too (`process`, `check`, `diagnose`,
`README.txt`, `FIELD_GUIDE.txt`, `input/`, `output/`, `config/options.ini`). A folder that keeps a 1.6.0 name stops
with `CFG-11`, which names the new one (table in the field guide, §10); `--diff` still reads a 1.6.0 package.

First, on the new computer: `check.cmd` (`python check.py`) checks the copy, write access,
free space and, if present, the encryption recipients, and processes a synthetic capture; "READY" = it can process
(1.6.0, D44). On site, before "READY" there must be "Encryption: export.zip.age (N recipient…)"; if it says
"Encryption: no", `config/age_recipients.txt` is missing: nothing is processed or taken. The folder goes on a local
disk that is not synced with the cloud (not the Desktop or Documents of OneDrive or similar). On-site procedure:
[`docs/GUIA_CAMPO.md`](docs/GUIA_CAMPO.md); keys and decryption (the private key, outside the ConfigParser folder and
outside synced folders): [`docs/CIFRADO.md`](docs/CIFRADO.md).

If something fails, `diagnose.cmd` (`diagnose.py`) leaves in `output/diagnose_<date_time>/`
a summary with reason codes (`PRE-…`, `CFG-…`, `COR-…`, `PAR-…`) and no captures, passwords, device names or IP
addresses. Product changes after 1.6.1 arrive as patches built from `parche/` (`APPLY_PATCH.cmd`, with
`REVERT.cmd` and `CONTINUE.cmd` in `patch_history/`, the patch history).

The client guide is [`README.txt`](README.txt). The design (contract) is in [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).
A summary for AI agents (what the tool does and how it is built) is in [`docs/CONTEXTO_IA.md`](docs/CONTEXTO_IA.md);
both are kept in Spanish.

## Engines

| Engine | File | Version | What it does |
|---|---|---|---|
| Netcap | `motor/netcap_parser.py` (facade) and `motor/netcap/` | 1.10.0 | Text captures, Word, RTF, FMC event CSV and RANCID → secret redaction, tables, findings, Excel, HTML, `export.zip`, secret check; since 1.4.0 it also evaluates the ACP PDF policies; since 1.5.0, IP inventory; since 1.6.0, `show tech-support` by sections; since 1.8.0, filtered configuration, capture time reference and OSPF LSDB without duplicates; since 1.9.0, bounded names, write failures and damaged documents without bringing down the package; since 1.9.1, structure profile and script mode for captures without prompts; since 1.10.0, the state of each captured command ("partly evaluated"), secrets by context and 53 checks |
| ACP | `motor/fmc_acp.py` | 1.2.1 | FMC "Access Control Policy Report" PDF → Excel workbook of rules, objects, Variable Sets and configuration, with validation |

`motor/orquestador.py` builds the run without flags and `motor/manejador_acp.py` connects the PDFs to Netcap's
extension point: the Excel workbook of each ACP goes in `export/acp/`, covered by pseudonymization, the secret
check, the manifest and `export.zip`.

Since ConfigParser 1.1.0 (design: `docs/ARQUITECTURA.md` §13) the PDF rules are also evaluated: `motor/acp_politica.py`
turns the parsed report into a normalized policy (zones, networks and ports resolved; what is not resolved is never
"any") and Netcap evaluates each policy once, on a virtual device `acp-<policy>` (platform `cisco_fmc_acp`), with
FW-01, FW-03, FW-04, FW-05, FW-06, FW-09 and FW-10, FL-03 on the target devices and the check FL-05 (rule without
connections in the exported FMC events). Only the most recent version of each policy is evaluated and, if the FTD CLI
has the same policy, the CLI wins. Rules marked "(disable)" in their name are reported as informational findings.

Since ConfigParser 1.2.0 (design: `docs/ARQUITECTURA.md` §14) the package carries the real IP addresses by default
(D20, replaces D5; the console, `00_README_REVIEW.md` and `report.html` say so) and Netcap adds the `ip_inventory`
table ("IP inventory" sheet of the Excel workbook): each IPv4 address of the other tables (interfaces, management, ARP,
neighbors, routes, VPN, NTP, management plane, NAT, objects —also those of the ACP— and flows), one row per address,
device, role and context, with its connected network and its domain. It adds no parsers: it only reads the tables
already built.

Since ConfigParser 1.3.0 (design: `docs/ARQUITECTURA.md` §15) Netcap 1.6.0 accepts the full Cisco
`show tech-support` output (one file per device, as it comes out): each section header
(`------------------ show interfaces status ------------------`) is processed as a command of the same device with the
existing parsers (D22). Sections without a parser stay in `commands.csv` with the status `tech_section` (not a
warning) and their output is copied to `raw_sanitized/` only if the command is on a short allow list (D23). A capture
that starts with `sh tech` without a prompt is also accepted (D24): the device name comes from `show version`, from the
configuration or from the final prompt. The console shows, below each skipped file, the reason as fixed text (D25).

Since ConfigParser 1.4.0 (design: `docs/ARQUITECTURA.md` §16) the Netcap code lives in the `motor/netcap/` package and
`motor/netcap_parser.py` is the facade that loads and re-exports it; the behavior does not change.

Since ConfigParser 1.5.0 (design: `docs/ARQUITECTURA.md` §17), with Netcap 1.8.0:

- **Filtered configuration (D26).** A `show running-config` with a filter that only removes lines (`| exclude`,
  `| except`, `| grep -v`; for example, the recommended secret filter) is evaluated as the full configuration minus
  what the filter removes: the checks whose lines it does not remove are evaluated and the others stay "not
  evaluated" with the reason "line excluded by the capture filter". `devices.config_filter` lists the patterns.
- **Time reference (D27, behavior change).** The clock offset (MG-11, `clock_offset_s`) is measured against a UTC time
  that comes in the capture, never against the run time: the note after `show clock`, an ISO 8601 stamp with `Z` or an
  offset in the line prefix or in the file header, or the file name `<device>_<YYYYMMDDTHHMM[SS]Z>.txt` (UTC time).
  Without a reference, the offset stays empty. `devices.clock_ref` says where it came from.
- **CSV (D28, behavior change).** A `.csv` that is not an FMC connection events export is skipped without reading it
  as text; a capture with prompts must go as `.txt`.
- **OSPF LSDB (D29).** If several devices report the same LSDB, each LSA counts once; `via = lsdb` edges in
  `topology_edges` and one `diagrams/ospf_area_<area>.dot` per area.
- **Abbreviated commands (D30).** `sh ip int b`, `sh span`, `sh ip os data ro` and other valid abbreviations get the
  same parser as the full command; the verb needs at least two letters (`sh`, not `s`).

Since ConfigParser 1.6.0, "ready for site" (design: `docs/ARQUITECTURA.md` §18), with Netcap 1.9.0. No new checks or
tables:

- **Start without installing anything (D43).** The `process.cmd` launcher uses the kit Python or
  the system one; the console says which Python it runs with.
- **Pre-check and `check` (D44).** Before processing: intact copy against `SHA256SUMS.txt`, write access to
  `output/` and free space; if something fails, code 1 and nothing processed.
- **Encrypted output (D45, reworks D31).** With `config/age_recipients.txt`, `export.zip` is encrypted in age format
  in pure Python, verified round trip and `export.zip.age` is left; code 4 if it fails. On each owner's computer, never
  on the one that processes: `tools/llaves.py` and `tools/descifrar.py`.
- **No half failures (D39 to D41).** Names over 120 characters bounded; a write failure of a derived output does not
  bring down the package; a damaged `.docx` or RTF stays `skipped_corrupted` with an instruction.
- **Code 3 on site (D46)** with the input files involved and what to do; **site wrap-up (D47)**: progress, "SITE
  WRAP-UP" block, `config/expected_devices.txt` and `local_only/console.txt`.
- **Field kit (D48)** and **CI (D42)**: see below.

ConfigParser 1.6.1 is a full kit (see [`CHANGELOG.md`](CHANGELOG.md)): everything visible in English, reason codes,
`diagnose`, patches (`parche/`), the fixes of the 1.6.0 audit and script captures without prompts (161-H, 161-I).

ConfigParser 1.8.0 (design: `docs/ARQUITECTURA.md` §21), with Netcap 1.10.0 and ACP 1.2.1, is also a full kit: it is installed
from scratch and replaces 1.6.0. What the client has to know is in `README.txt`, "WHAT CHANGES IN 1.8.0"; the limits, in the
field guide, "Limits"; the whole list, in [`CHANGELOG.md`](CHANGELOG.md):

- **"Evaluated" is only said with the whole source in sight.** A command that was cut, filtered, empty or not read leaves its
  checks `partly evaluated`, with the reason.
- **Secrets by context:** what follows a word such as password or key is hidden, whatever it looks like.
- **New checks:** remote access to OT and outbound access from OT (FW-13, FW-14, FL-06, FL-07), unencrypted tunnels (RT-04),
  unsaved configuration (MG-12), syslog server without a path (MG-13) and mirror sessions (L2-02, L2-03): 53 in all.
- **New data:** `tunnels` table, vendor by MAC, domain by VRF and the `THIRD-PARTY` domain.

## Layout

```
process.py            entry point (checks Python >= 3.8 and calls the orchestrator)
process.cmd           Windows launcher (it looks for Python 3.8 or later); the .sh files are not supported
check.py/.cmd          pre-check and synthetic run
diagnose.py/.cmd, diagnose_templates.py
                       diagnostic package (reason codes, no captures or names) and its templates
motor/                 orchestrator, pre-check (previa.py), encryption (cifrado.py, cifrado_primitivas.py), reason
                       codes (motivos.py), trace (traza.py), ACP handler, ACP -> policy (acp_politica.py), engines
motor/netcap/          Netcap package (modules by layers); motor/netcap_parser.py is its facade
parche/                patch tool (aplicador/), lock (compuerta.py), launchers, bases and the PATCH.txt template
input/                 the client leaves their files here (empty in the repository)
config/                optional settings (see config/README.txt); only options.ini and the examples are versioned
output/                one <YYYYMMDD_HHMMSS> folder per run and the pseudonym key (ignored by git)
docs/                  architecture, encryption, field guide and record; inherited from each engine (netcap, acp)
tests/                 tests (netcap/, acp/, tests/test_orquestador.py, tests/test_inventario_ip.py, tests/test_entrega.py,
                       one battery per 1.6.0 and 1.6.1 decision)
tools/armar_entrega.py builds dist/ConfigParser_v<version>.zip and SHA256SUMS.txt
tools/armar_kit.py     builds the field kit (delivery + embeddable Pythons from tools/terceros.json); not published
tools/armar_parche.py  builds ConfigParser_patch_<base>_to_<target>.zip
tools/ci_local.py      local and CI check (suite, selftest, reproducible delivery, run from the delivery)
tools/llaves.py        office: generates the age key pair (not in the delivery)
tools/descifrar.py     office: opens export.zip.age and checks export.zip.sha256 (not in the delivery)
tools/buscar_espanol.py
                       visible Spanish detector (1.6.1)
.github/workflows/     CI flow (ci.yml): tools/ci_local.py on Linux and Windows with Python 3.8 and the current one; kit
```

## Requirements

- Product: Python 3.8 or later, **standard library only**. No network, no external processes, no dynamic imports
  (see the guarantees in `docs/ARQUITECTURA.md` §3).
- Tests: standard library only. `tests/acp/verificacion/` (independent checkers of the ACP engine) uses pdfplumber and
  openpyxl; it is not part of the suite.
- Regenerating the synthetic ACP fixtures: `htmldoc` (`python tests/acp/fixture/generar_fixture.py` and
  `python tests/acp/fixture/generar_fixture_v2.py`).

## Tests

From the repository root:

```
python -m unittest discover -s tests -t .
python motor/netcap_parser.py --selftest --samples tests/netcap/samples
```

- `tests/netcap/`: Netcap tests and self-test (synthetic lab samples and fixtures).
- `tests/acp/`: ACP engine 1.2.0 and handler, on synthetic PDFs generated with htmldoc (`tests/acp/fixture/`);
  `test_acp_politica.py` (conversion) and `test_fase2.py` (v2 fixture: expected results per check, most recent
  version, the CLI wins, "(disable)", FL-05, pseudonymization and secret check).
- `tests/test_orquestador.py`: full flow (input, config, output, real IP addresses by default and warnings, persistent
  key with `pseudonymize = yes`, exit codes, Ctrl+C, single package and secret check over `export/acp/`).
- `tests/test_inventario_ip.py`: `ip_inventory` table (extraction and exclusions, expected results on the samples, a
  synthetic IOS capture and the v2 ACP fixture).
- `tests/netcap/test_show_tech.py`: `show tech-support` by sections on the synthetic fixtures of
  `tests/netcap/fixtures_v130/`, with expected results per sample, and a show tech of ~70,000 lines.
- `tests/netcap/test_estructura.py`: structure of the `motor/netcap/` package (both branches of the facade,
  `_m_<module>` aliases, layer rule, no patch over the facade and both loading forms with the same names).
- `tests/netcap/test_v150.py`: filtered configuration (D26), time reference (D27) and unrecognized CSV (D28);
  `tests/netcap/test_lsdb_ospf.py`: OSPF LSDB (D29); `tests/netcap/test_abreviaturas.py`: abbreviated commands and
  registry consistency (D30).
- 1.6.0: `tests/netcap/test_nombres.py` (D39), `tests/test_escritura.py` (D40), `tests/test_robustez.py` (D41),
  `tests/test_ci.py` (D42), `tests/test_lanzadores.py` (D43), `tests/test_previa.py` (D44),
  `tests/test_cifrado_primitivas.py`, `tests/test_cifrado.py`, `tests/test_cifrado_salida.py` and
  `tests/test_oficina.py` (D45; with `CONFIGPARSER_AGE` pointing to a real `age`, also the cross tests),
  `tests/test_codigo3.py` (D46), `tests/test_cierre.py` (D47) and `tests/test_kit.py` (D48).
- 1.6.1: reason codes, trace and diagnostic (`tests/test_motivos.py`, `tests/test_diagnostico.py`), patches
  (`tests/test_parche*.py`, `tests/test_armar_parche.py`), script mode (`tests/test_modo_script.py`), documents
  (`tests/test_documentos_161.py`) and visible Spanish (`tests/test_sin_espanol.py`, report mode). Self-test 608/608.

## Local check and CI

```
python tools/ci_local.py
```

It is the only check script and uses the same interpreter for everything: (1) the suite, (2) the self-test, (3) it
builds the delivery twice in temporary folders and requires identical zips, (4) it extracts it into a path with spaces
and accents, copies the samples to `input/` and runs `process.py` (code 0 or 2 and `export.zip` with its
`.sha256`); it also runs `check.py` (D44) and a run with an age recipient generated on the spot (D45:
`export.zip.age` that starts with `age-encryption.org/v1`, with its `.sha256`). It prints "step: OK/FAIL" per step and
returns 0 only if all pass. The `.github/workflows/ci.yml` flow runs it on each `push` and `pull_request` (Ubuntu and
Windows, Python 3.8 and the current one), with no secrets or artifacts.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything processed |
| 2 | Finished with warnings (skipped files, commands without a parser, ACP with ERROR validation, etc.; the `tech_section` sections of a show tech do not count) |
| 1 | Error: old Python, empty `input/`, invalid configuration, failed pre-check (damaged copy, no write access, no space, recipients, another run in progress, a half-applied patch), common write failure or full disk, internal error or interruption |
| 3 | The secret check found a secret: there is no package; the console lists the input files involved and what to do (since 1.6.0, D46) |
| 4 | With `config/age_recipients.txt`: `export.zip.age` could not be encrypted or verified; `export.zip` stays unencrypted and there is no `.age` (since 1.6.0, D45) |

Each error also carries a reason code (`motor/motivos.py`); the field guide has the table with what to do.

## Delivery

```
python tools/armar_entrega.py
```

It creates `dist/ConfigParser_v<version>.zip` (only `process.*`, `check.*`, `diagnose.*`,
`diagnose_templates.py`, `motor/*.py`, `motor/netcap/**/*.py`, `input/`, `config/` with README.txt, `options.ini`
and examples, `README.txt`, `CAPTURE_COMMANDS.txt`, `FIELD_GUIDE.txt`, `ENCRYPTION_RECORD.txt` and `SHA256SUMS.txt`)
and `dist/SHA256SUMS.txt`. The zip is reproducible: two runs on the same tree with the same interpreter give the same
file (compression may change between Python versions).

## Field kit

```
python tools/armar_kit.py --python python-3.15.2-embed-amd64.zip --python38 python-3.8.10-embed-amd64.zip
```

The kit (D48) is what the consultant takes to the client's computer to run without installing anything: the delivery
plus the Windows embeddable Pythons in `python/` (3.15.2) and `python38/` (3.8.10, for Windows earlier than 10), their
licenses in `LICENSES/` and a single `SHA256SUMS.txt` of the whole kit, which the pre-check verifies. It leaves
`dist/ConfigParser_kit_v<version>.zip` and its `.sha256`; it is reproducible with the same interpreter.

- `tools/armar_kit.py` downloads nothing: the zips are downloaded by hand from the official URLs given in
  `tools/terceros.json` (name, version, URL, SHA-256, license and folder) and any zip whose SHA-256 is not there, or
  with members with an absolute path or with `..`, is rejected.
- The delivery (and so the kit) has `CAPTURE_COMMANDS.txt` (the read-only commands per platform, generated from the
  product catalog), `FIELD_GUIDE.txt` (`docs/GUIA_CAMPO.md`) and `ENCRYPTION_RECORD.txt`
  (`docs/CONSTANCIA_CIFRADO.txt`, to print and sign with the client).
- The kit does not carry `tests/`, `tools/`, `docs/` or `config/age_recipients.txt`: the public keys are added to
  the `config/` of the extracted kit (see `docs/CIFRADO.md` and `docs/GUIA_CAMPO.md`).
- **The kit is not published** (neither in the repository nor as a release): whoever prepares the visit builds it. The
  CI flow builds it and tests it on Windows (`kit` job) without keeping it.

## Known limitations

What can mislead the reader of a report is in the field guide, [`docs/GUIA_CAMPO.md`](docs/GUIA_CAMPO.md), "Limits". The others:

- **Truncation in the ACP Excel workbook:** the warning for cells over the Excel limit (32,767 characters) is measured
  before pseudonymizing and redacting; if that makes a cell that was right at the limit longer, it is truncated without
  appearing in the Validation sheet (the cell does show the `[... TEXT TRUNCATED: exceeds the Excel limit ...]` mark).
- **PDF without a decompression cap:** the PDF reader does not limit what it decompresses (`zlib`); a malicious PDF
  (zip bomb) could exhaust memory. `--max-file-mb` (500 MB) only limits the file size.
- **Encryption:** only age X25519 keys (no post-quantum keys, passphrase or SSH keys); with a single key, if its
  private key is lost nobody can open the output. `export/` and `export.zip` stay unencrypted on the client's computer
  for their review.
- **Kit:** only for 64-bit Windows. Running on Linux is not supported.
- **Ctrl+C after the package is written:** if the interruption comes after verifying and writing `export.zip` (while
  copying the key or printing the summary), the run exits with code 1 even though the package is complete and
  verified.
- **PDF policies:** the report does not say whether a rule is enabled (see "(disable)" in `README.txt`); FL-05 depends
  on the events CSV covering all destinations and a representative period; an FMC system object that is not in
  "Referenced Objects" (e.g. `any-ipv4`) stays unresolved, so a rule with it (without `any` in the same field) is not
  flagged as any-any (FW-01).
- **IP inventory:** it only has what is already in the tables. IP addresses that Netcap does not keep in a table (e.g.
  an IOS `standby 1 ip` without `show standby brief`, or an IP address in a description) do not appear; a group object
  named exactly like an IP address is taken as that address.
- **`show tech-support`:** Cisco only. Sections without a parser add no data and, outside the allow list, their
  output is not published (each one leaves in `raw_sanitized/` a file with the header and the reason). If the final
  prompt of a capture without an initial prompt does not match the `show version` name, that prompt stays as output
  of the last section.
- **Clock offset:** `clock_offset_s` and MG-11 are measured against a reference with an explicit time zone from the
  capture (note after `show clock`, ISO 8601 stamp in its line prefix, in the header or in the file name), never
  against the run time; without a reference, the offset stays empty. The stamp in the header or in the file name marks
  the start of the capture: the time until `show clock` counts as offset, so it is best to capture `show clock` at the
  start or to use the note or the per-line stamp.
- **Script captures without prompts:** script mode recognizes only known commands and one device name per file; the
  prompt line (`device# command`) is still the rule (see the field guide, "Capturing with scripts").

## Public repository

This repository is public: it has no client data, client names, real PDFs or real captures. The Netcap samples and the
ACP fixture are synthetic (`lab-*` names, `example.com`, documentation or private IP addresses). `.gitignore` prevents
committing `input/`, `output/`, `dist/` and the real configuration of `config/`.

History: [`CHANGELOG.md`](CHANGELOG.md).
