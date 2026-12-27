# ConfigParser CHANGELOG

History of the unified product. Each engine's history is in `docs/netcap/CHANGELOG.md` and `docs/acp/CAMBIOS.md`.
Entries before 1.6.1 are kept in Spanish, as they were delivered.

## 1.8.0 (2026-12-28)

A full kit for Windows: `ConfigParser_kit_v1.8.0.zip`. It replaces 1.6.0 and is installed from scratch; it is not a patch
(1.6.1 and 1.7.0 were not delivered to the client: what they had is here). Netcap 1.10.0; ACP 1.2.1. Patches will come later,
on top of this kit.

**Read this first:**

1. **Check the packages you already sent with 1.6.0.** Version 1.6.0 could leave passwords in the package and still say that
   its secret check was OK. Look for passwords in descriptions, names, banners and notes, and change every password that
   appears.
2. **"Partly evaluated" is new.** The check could not see everything: a command was cut, empty or filtered, or a rule could
   not be read. What it found is reported, but there may be more. The reason is in `reports\coverage.md`.
3. **Read the free text before you send a package.** Names, descriptions, banners and notes: ConfigParser cannot recognize
   every password. The field guide, section 5, says which ones stay.
4. **`--diff` against an earlier run may show new findings that are not changes in the network.** 1.8.0 reads more and has
   more checks. The findings of checks that the earlier version did not have are counted apart.

**What gives another result although the network did not change:**

- More checks say "partly evaluated". Before, a cut or empty command counted as reviewed.
- Two devices with the same name and different serial numbers are no longer mixed: the second one is `name (2)`, with code
  2 and a warning in `local_only\run.log`.
- A map in `config\` with almost the right name (`zones_map.csv.csv`) stops the run with `PRE-06`. Before, it was ignored.
- The most specific network gives the domain: a row such as `10.0.0.0/8,IT` in `networks_map.csv` no longer hides the zone
  that `zones_map.csv` gives to an interface.
- A capture that does not say its brand ends with code 2 and a warning in `local_only\run.log`.
- An internal error with one device no longer stops the report of the others: the run ends with code 2, and
  `summary.md` and `report.html` have a section "Internal errors".

**Windows only.** Installing and running ConfigParser on Linux is no longer supported. The `.sh` files stay in the folder,
unchanged and not maintained. The devices it reads are the same: pfSense, EdgeOS, VyOS and the others are still read.

**New checks (53 in all; 44 before):**

| Check | What it reports |
|---|---|
| FW-13, FL-06 | Remote access (RDP, SSH, VNC and others, by port) permitted directly to OT: in the rules and in the events |
| FW-14, FL-07 | Direct outbound access from OT: in the rules and in the events |
| RT-04 | Unencrypted tunnels (IOS, IOS-XE, EdgeOS, VyOS) that carry OT traffic over another domain. It needs the whole configuration, without a filter |
| MG-12 | The configuration in use changed after it was saved |
| MG-13 | The syslog server has no path |
| L2-02, L2-03 | Mirror sessions: the source does not exist or is down; the destination receives much less than its source |

MG-11 also reports that NTP is configured and not synchronized.

**New data:**

- `tunnels` table (49 tables in all).
- New columns, always at the end: `last_config_saved` and `unsaved_changes` in `devices`; `in_rate_bps`, `out_rate_bps` and
  `rate_interval` in `interfaces`; `span_kind`, `source_kind` and `vlan_filter` in `span_sessions`; `vendor` in `arp`,
  `mac_table` and `ip_inventory` (only if you put `manuf.txt` in `config\`; it does not come in the kit).
- Maps: domain `THIRD-PARTY` and rows `vrf:<name>` in `zones_map.csv`.

**Corrections:**

- **Secrets.** What follows a word such as password, key or secret is hidden by its context, also when it does not look like
  a password. A doubtful value is `<REDACTED:candidate>`.
- **Passwords that stayed in the package are now hidden:** a MikroTik script that starts on the line after `on-event=\` or
  `source=\`; a password after other words in a description or a banner (`Password of the modem X`); the rest of a password
  that the terminal cut at exactly 80 columns, in a configuration, a table or an SNMPv3 user (a rest of only small letters is
  not recognized); a password written alone on the line after `Password:` in a banner; the password of `test aaa server`
  (NX-OS); a Telegram, Slack, Discord or Teams token inside a URL. The output of `/radius/print`, `/user-manager`, `/ip smb
  users`, `/container envs` and `show event manager environment` is no longer copied to `raw_sanitized/`.
- **Secret check.** A value hidden in one line that is clearly a password is now hidden in the whole package. If it is not
  certain (`Tower2North`) and it is still visible in other places, the run ends with code 2, a warning with the file and the
  line, and `Secret check by value: REVIEW` instead of `OK`. The names of rules, objects, groups and zones of a policy PDF stay,
  unless a capture announces that word as a password.
- **Access Control Policy PDF.** Passwords in comments, descriptions, objects and names are hidden in the `acp\` workbook and
  in `objects.csv`, as in the captures. A rule condition that ConfigParser does not know no longer makes the rule "any".
- **Long commands.** When a command does not fit in the terminal, the device shows only its end after a `$`. The two filters
  of `CAPTURE_COMMANDS.txt` are recognized in that form. Any other cut command gives a warning and code 2, and a
  configuration under it is never taken as whole. A filter of `CAPTURE_COMMANDS.txt` that the terminal wraps to the next lines
  is read as one command.
- **Text without a command.** Output before the first prompt, or from a second device whose lines start with a time stamp or
  spaces, is no longer dropped in silence: code 2 and a warning with the file and the lines. The same for 8-bit text pasted
  after UTF-16 text.
- **Names with dots.** Two names are the same device only if they are equal or one is the other plus a domain (`sw1` and
  `sw1.example.com`). `GDL.SW.CORE` and `GDL.SW.ACCESS` are two devices, and so are `SW1` and `SW1.2`, also as CDP or LLDP
  neighbors. FMC events and policy PDFs are joined to their FTD also when they name it with a domain. If a name can be more
  than one captured device, what uses it is reported on its own, with a warning.
- **Two devices with the same name in one file** are separated by serial number after `exit`; without it, a warning and code 2.
- **Prompts.** `do show running-config` counts as the whole configuration. The MikroTik safe mode prompt (`<SAFE>`) is
  recognized.
- **`options.ini`.** A line that starts with a space stops the run with `CFG-01`. Before, that option could be ignored.
  `CFG-01` says which line is wrong and why.
- **A file open in another program** says so in its message.
- **Firewall rules.** Rules with objects, ports or conditions that cannot be resolved are no longer skipped in silence: they
  are named in the coverage. ASA, FTD and pfSense rules, NAT and events are read in many more forms.
- **Open rules.** A rule that permits UDP without a port to OT gives FW-13. FW-04 and FW-10 still look for named ports, but
  the coverage of FW-01, FW-04, FW-10 and FW-13 names the rules that permit every port between domains and gave no finding.
- **FTD `Fast-path` is read as Trust**, in the rules and in the default action. A rule action or a default action that is not
  recognized (for example, inherited from the base policy) is "partly evaluated" or "not evaluated", never "evaluated". FW-03
  no longer says "conflicting" for a rule whose action is not recognized.
- **FTD rules.** A prefilter rule with the action Analyze is no longer reported as an open rule: it only passes the traffic to
  the access rules, and the Segmentation sheet shows it as `Analyze`. FW-09 also reads the default action from
  `show access-list` or `show running-config`. Logging, SNMP, description and similar fields no longer stop FW-01.
- **ASA.** FW-12 also reviews the interfaces of a transparent firewall, of a bridge group, and with IPv6 only. Object groups
  captured with `show running-config object-group` are read.
- **EdgeOS and VyOS.** A PPPoE connection is read as the WAN, with its own local firewall. Before, the physical port could be
  reported as exposed (MG-02, MG-09), and `interfaces pppoe` of VyOS 1.3 was not read. When a port described as WAN has its
  address on its only VLAN, that VLAN is read as the WAN (MG-09).
- **pfSense.** MG-09 covers rules on interface groups and on a second WAN (an interface with its own gateway, DHCP or PPPoE).
  With IPsec tunnels in `config.xml`, ST-06 and ST-09 no longer say there are no peers: they say these are not read.
- **MG-09** says "partly evaluated" and why when no WAN is identified, a rule uses an unknown interface or the WAN has IPv6.
- **MG-05 and MG-06** no longer report a missing server on a device whose platform is unknown.
- **VPN (ST-06).** A tunnel with IKE up and no IPsec SA is reported, also when more commands are captured. If the capture only
  shows IKE, the check says "partly evaluated" and asks for `show crypto ipsec sa`. In EdgeOS 1.x, one tunnel down is reported
  although another tunnel of the same peer is up; in 2.x the check says "partly evaluated". An output asked for only one
  peer, map or interface does not make the other peers look down: the check says "partly evaluated" (the same in RT-01 with
  `show ip arp <address>`). Peers configured by name (`vpn.example.com`, `@id`, `0.0.0.0`, IPv6) are matched to their
  tunnel by connection name, address or networks; if that is not possible, the check says so. `set peer <name> dynamic` of IOS is
  read.
- **SEC-01** has a new title, "Secrets not removed from the delivered source": it also counts hashes.
- **Dell OS9 and OS10** (written without a real capture). The Service Tag is read from the table of `show inventory`, so two
  switches with the same name and different tags are two devices. VRRP and OSPF neighbors keep the whole port name (`Vl 100`),
  the VRRP group and the virtual address are the right ones, and the neighbors of `show ip bgp summary` are read. A trunk of
  OS10 is shown as a trunk with its VLANs, not as a port of VLAN 1. The port-channels of OS9 with LACP and their members are
  read.
- **Switch ports.** Ports of 40, 50 and 400 Gb (`Fo 1/49`, `Fif1/0/1`, `Fou1/0/3`) are one row with their address and state:
  a link that is down is reported in ST-03. In `show interfaces trunk`, a VLAN list that continues on the next line is read
  whole. NX-OS: a BGP neighbor that is down with `0.000000` in Up/Down is reported in ST-01, and `show module` gives the
  right model.
- **Missing commands.** The list no longer asks an FTD for `show version` when it was already captured, and asks for `show
  access-control-config`, `show arp`, `show interface ip brief`, `show ospf neighbor`, `show vpn-sessiondb l2l` and `show
  crypto ikev2 sa`. Nexus: `show ip arp vrf all`. pfSense with IPsec in `config.xml`: the two `swanctl` commands. The members
  of ASA and FTD object groups are requested with `show running-config object-group`. On IOS, it asks for the IPsec commands
  (`show crypto isakmp sa` or `show crypto ikev2 sa`, and `show crypto ipsec sa`) when the configuration has IPsec. A
  configuration captured with `| section` or `| include`, or a tunnel output of only one peer, no longer counts as the whole
  one. On Nexus with VRFs, the table of one VRF does not stand for the others. Each command comes out once.
- **Brands without a command list** (Dell, ISE, Hirschmann, WLC): the wrap-up, `missing_commands.txt`, `report.html` and the
  workbook say so instead of "0".
- **Missing exports.** A configuration export that is missing (EdgeOS, pfSense, MikroTik) is also shown on the screen, in
  `report.html` and in the Excel workbook. A complete MikroTik `/export` is not requested again.
- **`reports\coverage.md`** includes the devices that are only in the FMC connection events.
- **Copies of the same command.** One rule decides which copy is used; a cut copy never replaces a whole one.
- **Fewer false findings** in ST-03, ST-06, RT-01, RT-02, L2-01, MG-04 and FW-11, and findings that were lost in FW-07,
  FW-09, ST-04 and ST-07.
- **Files.** Word tables and text boxes are read. Images, embedded files and skipped folders give a warning. On Windows,
  captures in folders with a very long path are read and counted too.
- **Pseudonyms.** Real IP addresses written with dashes or underscores are replaced too. `README.txt` says which addresses
  are not replaced: in hexadecimal, inside an IPv6 address, or with only three numbers.
- **Package.** `export.zip` only appears when it is complete and checked.

What ConfigParser cannot see is in the field guide, section "Limits".

## 1.6.1 (2026-12-14)

A full kit (not a patch over 1.6.0): `ConfigParser_v1.6.1.zip` and the field kit. Netcap 1.9.1; ACP 1.2.0. Everything
the operator, the client and the package reader see is in English, file and folder names included. What the client
sees:

- **English everywhere (EN-C to EN-H).** Console, reason codes, pre-check, site wrap-up, encryption lines, launchers,
  patch tool (the typed words are `REPAIR` and `CONTINUE`), Netcap and ACP (`files.csv`, `run.log`,
  `missing_commands.txt`), findings, coverage, table values, `raw_sanitized/`, `report.html`, the Excel workbook
  (sheets Cover, Summary, Findings, Coverage, Devices… Data dictionary), `00_README_REVIEW.md`, the manifest, the
  diagnostic, the trace, the patch log, `config\` and the documents (`README.txt`, the field guide, the encryption
  record, `PATCH.txt`, `README.md`). `--diff` against a 1.6.0 export translates the old values when reading.
- **English file and folder names (EN-P1 to EN-P5).** Old (1.6.0) → new (1.6.1):

  | 1.6.0 | 1.6.1 |
  |---|---|
  | `procesar`, `comprobar`, `diagnostico` (`.cmd`, `.py`, `.sh`) | `process`, `check`, `diagnose` |
  | `LEEME.txt`, `GUIA_CAMPO.txt`, `COMANDOS_CAPTURA.txt`, `CONSTANCIA_CIFRADO.txt`, `LICENCIAS\` | `README.txt`, `FIELD_GUIDE.txt`, `CAPTURE_COMMANDS.txt`, `ENCRYPTION_RECORD.txt`, `LICENSES\` |
  | `entrada\`, `salida\` | `input\`, `output\` |
  | `config\LEEME.txt`, `opciones.ini`, `age_destinatarios.txt`, `equipos_esperados.txt`, `ciclo.csv`, `*.ejemplo.*` | `config\README.txt`, `options.ini`, `age_recipients.txt`, `expected_devices.txt`, `lifecycle.csv`, `*.example.*` |
  | `salida\comprobacion_<date_time>\entrada_sintetica\`, `resultado\` | `output\check_<date_time>\synthetic_input\`, `result\` |
  | `salida\diagnostico_<date_time>\diagnostico.txt`, `diagnostico.zip(.age)` | `output\diagnose_<date_time>\diagnostic.txt`, `diagnostic.zip(.age)` |
  | `local_only\diagnostico.txt`, `consola.txt`, `correspondencia.txt` | `local_only\trace.txt`, `console.txt`, `file_map.txt` |
  | `ultimo_error.txt`, `EN_USO.txt`, `llave_seudonimos.txt` | `last_error.txt`, `IN_USE.txt`, `pseudonym_key.txt` |
  | `00_LEEME_REVISION.md`, `reporte.html`, `comandos_faltantes.txt` | `00_README_REVIEW.md`, `report.html`, `missing_commands.txt` |
  | `reports\resumen.md`, `hallazgos.md`, `cobertura.md`, `flujos.md`, `segmentacion.md` | `reports\summary.md`, `findings.md`, `coverage.md`, `flows.md`, `segmentation.md` |
  | `tables\cambios.csv`, `inventario_ip.csv` | `tables\changes.csv`, `ip_inventory.csv` |

  Patches (none was delivered with the old names): `ConfigParser_patch_<base>_to_<target>.zip` with `APPLY_PATCH.cmd`,
  `apply_patch.sh`, `PATCH.txt`, `applier\`, `lists\` and `payload\`; `patch_history\` with `IN_PROGRESS.json`,
  `log.txt`, `apply_<date_time>.txt`, `CONTINUE.cmd`, `REVERT.cmd`, `backup\`, `new\`, `set_aside\` and
  `previous_state.json`; `PATCH_INCOMPLETE_README.txt`. The journal and the logs name the patch `<base>_to_<target>`
  and the action `set aside`; the diagnostic zip keeps the run traces in `runs\`. `motor\` and the program modules
  keep their names.
  - **`CFG-11`:** `process` and `check` stop (code 1, nothing processed) while `config\opciones.ini`,
    `age_destinatarios.txt`, `equipos_esperados.txt`, `ciclo.csv`, `entrada\`, `salida\` or the pseudonym key keep
    their 1.6.0 name, and name the new one; `diagnose` reports it and goes on. The field guide, section "Reinstall
    without losing data", has the table and the steps. A patch from 1.6.0 never touches `config\` (D69): it ends with
    `CFG-11` until the operator renames, and after "Patch applied" the console says so.
  - **`--diff`** still reads a 1.6.0 package (`tables\cambios.csv`, `inventario_ip.csv`) as if it had the new names.
  - Office tools that read `export.zip` by name have to look for the new names.
- **English column names in the CSV files (EN-Q1).** 28 headers in 13 of the 48 tables; same tables, same position,
  same content. The labels in the Excel workbook and `report.html` do not change. Whoever reads the CSV files from another
  program has to use the new names:

  | Table | 1.6.0 | 1.6.1 |
  |---|---|---|
  | `devices` | `fuente_hostname`, `fuente_plataforma`, `plataforma_validada` | `hostname_source`, `platform_source`, `platform_validated` |
  | `units` | `fuente_ha` | `ha_source` |
  | `routes` | `fuente`, `artefacto` | `data_source`, `artifact` |
  | `nat_rules` | `fuente` | `data_source` |
  | `vlans` | `fuente` | `data_source` |
  | `port_channels` | `fuente` | `data_source` |
  | `route_summary` | `coincide` | `matches` |
  | `changes` (`cambios` in 1.6.0) | `categoria`, `objeto`, `cambio`, `antes`, `despues` | `category`, `object`, `change`, `before`, `after` |
  | `findings` | `condicion`, `confianza`, `ocurrencias` | `condition`, `confidence`, `occurrences` |
  | `finding_items` | `confianza` | `confidence` |
  | `redactions` | `clasificacion` | `classification` |
  | `rancid_inventory` | `cruce` | `cross_check` |
  | `ip_inventory` (`inventario_ip` in 1.6.0) | `tipo`, `rol`, `interfaz`, `red`, `dominio`, `detalle`, `tabla_origen` | `type`, `role`, `interface`, `network`, `domain`, `detail`, `source_table` |

- **Remaining Spanish texts (EN-Q2, EN-Q3).** Old (1.6.0) → new (1.6.1):

  | Where | 1.6.0 | 1.6.1 |
  |---|---|---|
  | `manifest.json` and `configs_sanitized\*.meta.json`, key | `evaluada` | `evaluated` |
  | `commands.csv`, status | `error_parser` | `parser_error` |
  | `commands.csv`, command of a RANCID backup of unknown type | `(respaldo RANCID: x)` | `(RANCID backup: x)` |
  | `missing_commands.txt` | `<ip-del-vecino>` | `<neighbor-ip>` |
  | `policy_rules.csv` and findings, pfSense rule without a label | `pf regla 12` | `pf rule 12` |
  | `mgmt_plane.csv` and findings | `usuario X`, `comunidad SNMP` | `user X`, `SNMP community` |
  | `topology_edges.csv` and OSPF diagrams | `red …`, `red DR …` | `network …`, `network DR …` |
  | `interfaces.csv`, `vlan` | `trunk (permitidas …)` | `trunk (allowed …)` |
  | `arp.csv`, `mac` and `type` | `(incompleta)`, `incompleta`, `permanente` | `(incomplete)`, `incomplete`, `permanent` |
  | `vlans.csv`, status in RouterOS | `activa`, `deshabilitada` | `active`, `disabled` |
  | `neighbors.csv`, vPC/VLT domain | `dominio N` | `domain N` |
  | `devices.csv`, `ha_mode` | `redundancia …` | `redundancy …` |
  | Reports, hit counter note | `hitcnt padre=…, suma ACE=…` | `parent hitcnt=…, ACE sum=…` |
  | `device_id` of an ACP policy without a name | `acp-sin-nombre` | `acp-unnamed` |
  | ACP workbook, group type | `Grupo de Network (inferido)`, `Grupo (tipo no determinado)` | `Group of Network (inferred)`, `Group (type not determined)` |
  | ACP workbook, Validation sheet | `regla 12, …`, `objeto X: …`, `X (reglas 3, 5)` | `rule 12, …`, `object X: …`, `X (rules 3, 5)` |
  | ACP workbook, rare cases | `Objeto`, `(sección no identificada)`, `Sí` | `Object`, `(unidentified section)`, `Yes` |
  | ACP workbook, Validation sheet with a damaged PDF | `no hay "startxref"`, `xref no clásica en N`, `xref corrupta`, `entrada xref inválida`, `xref sin avance`, `trailer inválido` | `no "startxref" found`, `non-classic xref at N`, `corrupt xref`, `invalid xref entry`, `xref does not advance`, `invalid trailer` |
  | ACP workbook, file properties | `Extracción de Access Control Policy (FMC)`, `fmc_acp_pdf_a_excel` | `Access Control Policy extraction (FMC)`, `fmc_acp` |

  `--diff` against a 1.6.0 package translates the ones it compares (`routes.fuente`, `pf regla N`, `dominio N`,
  `redundancia …`, `trunk (permitidas …)`).
- **`options.ini` options in English:** `organization`, `project`, `pseudonymize = yes | no`. A 1.6.0 option
  (`organizacion`, `proyecto`, `seudonimizar`) stops the run with `CFG-03`, which names the new option. A patch never
  touches `config\` (D69). `lifecycle.csv` takes the new columns (`type,value,end_of_sale,end_of_support,note`)
  and still reads the 1.6.0 ones.
- **`diagnose.cmd`:** gathers what is needed to understand a failure, without captures, passwords, device names or
  IP addresses, even with a damaged copy or a half-applied patch; `diagnostic.txt` and `diagnostic.zip.age` (or an
  unencrypted zip with a warning); input file names only in `local_only\file_map.txt`, which is not sent.
- **Reason codes** to read out by phone (`ERROR [PRE-02]: …`, `Warning [PRE-09]: …`; groups `PRE`, `CFG`, `COR` and
  `PAR`, 50 codes in `motor/motivos.py`), the reference `[ref …]` of an internal error, `output\last_error.txt` and a
  technical trace per run in `local_only\`.
- **Damaged copy:** the message no longer says to copy anything over the folder; it points to `diagnose.cmd` and to
  the field guide, section "Reinstall without losing data".
- **Run in progress and synced folder:** two `process` runs in the same folder no longer run at the same time
  (`output\IN_USE.txt`, `PRE-08`); a warning if the folder is in OneDrive, Google Drive, Dropbox, iCloud or on the
  network (`PRE-09`).
- **Patches for later versions** (`parche/`): `APPLY_PATCH.cmd` changes only the program (never `config\`,
  `input\`, `output\` or the kit Python), checks the copy by fingerprint, offers `REPAIR` for a copy that does not
  fully match and leaves in `patch_history\` how to continue (`CONTINUE.cmd`) or go back (`REVERT.cmd`).
  Codes `PAR-01` to `PAR-24`. `tools/armar_parche.py` builds `ConfigParser_patch_<base>_to_<target>.zip`.
- **Captures without prompts (161-H, 161-I).** A `.txt` with no device prompts gets a structure profile in
  `files.csv` (`profile`, `profile_counts`; counts only, never text). With the verdict `script_without_prompts` it is
  read in script mode: each known command opens a command as if it had the `device# command` prompt, and the device
  name comes from the configuration, `show version` or the file name. FTD content uses the CLISH family.

**Audit fixes (1.6.1 audit, EN-A)**
- C1 to C6 (AUD-01, 02, 03, 04, 08 and 09): `\\?\` paths in the patch tool, journal and closing step with retries (an
  undeletable `new/` no longer fails the patch), journal written before `PATCH_INCOMPLETE_README.txt` and cleared by
  `PAR-17`, two `PAR-11` texts and its guide row, the client's files in `config\` never counted as the product's,
  and `PRE-01` without a trace in `process` and `check`.
- EN-H (AUD-05, AUD-10): the field guide explains that `file_map.txt` matches files by SHA-256, not by number;
  `PAR-19` on the first application goes back to `APPLY_PATCH.cmd`; when moving `config\` to a new folder, accept
  replacing the files.
- EN-I: a journal temporary file (`patch_history\IN_PROGRESS.json.patch_tmp`) left by a cut between writing and
  replacing is removed when the patch tool starts, before it reads the journal, and none is left after a good run.
  The code cites `docs/ARQUITECTURA.md` §19 (decisions D66–D85) instead of working design notes (AUD-07).

**Windows fixes (Windows 11 test, EN-L)**
- The trace and the diagnostic accept the standard library inside `pythonNN.zip` (the kit's Python):
  `<python>/module` frames from `.pyc` files are written and validated without opening the zip as a folder.
- The launchers check that their script exists (`ERROR [PRE-01]` with the damaged-copy text, code 1) and warn when
  `CONFIGPARSER_PYTHON` does not point to Python 3.8 or later.
- `\\?\` paths for the synthetic capture of `check`, the write test and the diagnostic package; with a kit path
  longer than 190 characters, `PRE-01`, `PRE-02` and the diagnostic say so and ask to move the folder to a short path.
- `Warning [PRE-12]`: after a run that did not finish (window closed with the X), the next run deletes the unverified
  `export\` of the most recent run folder only (EN-M; older runs are never touched) and says so.
- Short retries (5 × 1 s) when another program holds `export.zip` (SHA-256 and encryption); what the emergency
  cleanup could not delete is named on the console. Patch tool: a file in use on step 1 is `PAR-19`, not "missing";
  after `REVERT`, a line says the check that follows is run by the restored version; an unanswered `REPAIR`
  question ends its line.
- EN-M: the `PRE-01` of the diagnostic launchers ends with "Follow the field guide, section "Reinstall without losing
  data"." (it no longer tells to run `diagnose.cmd` from `diagnose.cmd`).

**Text review (EN-K)**
- Second review of every visible text: `written agreement` wording and `COR-01`; singular and plural in the
  "Redactions" counts; `coverage.md` says "Commands: none (taken from the Access Control Policy PDF)" only for a
  device that comes from an ACP PDF; `PAR-19` says how to clear "Read-only"; `CFG-01` and `CFG-06` end with the UTF-8
  hint; `README.txt` and the field guide ask for a short folder path without `%`.

**CI (EN-N, EN-N2)**
- The kit job of `.github/workflows/ci.yml` and `tests/test_ci.py` look for "Encryption: export.zip.age" (no longer
  the Spanish text).

**Documents (EN-H)**
- **Field guide:** new sections "Installing this version in place of an earlier folder" (full zip on a local disk,
  SHA-256 of the zip, bring only `expected_devices.txt`, the maps, `lifecycle.csv` and `logo.png`, plus
  `output\pseudonym_key.txt` if pseudonyms were used; never the options file, double-click the launchers, keep
  `age_recipients.txt`), "Capturing with scripts" and "Run options (`options.ini`)"; EN-P5: the 1.6.0 → 1.6.1 name
  table in "Reinstall without losing data"; the reason
  code table carries the descriptions of `motor/motivos.py` as they are.
- **Quoted program texts:** every console text quoted in `README.txt` and the field guide exists in the code
  (`tests/test_documentos_161.py`, closed list).

**Tests**
- `tests/test_sin_espanol.py` and `tools/buscar_espanol.py`: visible Spanish detector, mandatory since EN-I (every
  area at 0; input values are left out by column or path, product identifiers in the diagnostic by hole type).
  EN-P5: the 1.6.0 names are marks too; the only exceptions are the compatibility pairs (an old name next to its new
  one: `CFG-11`, `PRE-06`, `--diff`, the patch tool on a 1.6.0 base) and repository paths.
  EN-Q3: every table, column, JSON key and status in the package uses only words of a closed list, and no text in the
  code has a word that only appeared in the Spanish texts of 1.6.0 (`tools/palabras_160.txt`; development-only texts are
  left out by function).
- `tests/test_columnas_ingles.py` and `tests/test_textos_ingles.py`: one case per renamed column and per text above.
- `tests/test_nombres_160.py` (`CFG-11`), `tests/test_nombres_ingles.py` (names in the kit, the patch, the history and
  the diagnostic).
- `tests/test_documentos_161.py`: guide sections, one row per code with the catalog description, no old texts, quoted
  texts present in the code, same guarantees in `docs/ARQUITECTURA.md` and `docs/CONTEXTO_IA.md`.
- Reason codes, trace and diagnostic (`tests/test_motivos.py`, `tests/test_traza.py`, `tests/test_diagnostico*.py`),
  patches (`tests/test_parche*.py`, `tests/test_armar_parche.py`), structure profile and script mode
  (`tests/test_modo_script.py` and the 161-H tests), and `tests/test_modulos.py` over the whole product with `parche/`.
  Self-test 608/608.

## 1.6.0 (2026-12-05)

Listo para sitio: el producto corre en el equipo del cliente sin instalar nada, comprueba antes de procesar lo que
puede fallar, no se cae a medias, deja la salida cifrada con llave pública y dice qué falta antes de irse (diseño:
`docs/ARQUITECTURA.md` §18). Diez decisiones, D39 a D48 (D45 reformula D31). Sin verificaciones ni tablas nuevas:
con una entrada que no ejercita un cambio, las tablas y los reportes son los de la 1.5.0 (salvo la versión).

**Cambios de comportamiento**
- Nombres de `export/` de más de 120 caracteres: quedan acotados y con huella (D39).
- `.docx` dañado (y RTF cortado o con más de 1000 grupos anidados): `skipped_corrupted` con instrucción; antes
  `error` o `skipped_unsupported` (D41).
- Texto del código 3: la consola y `local_only/run.log` agregan los archivos de entrada implicados y qué hacer
  (D46); la garantía no cambia.
- Código 4, nuevo: con `config/age_destinatarios.txt`, no se pudo cifrar o verificar `export.zip.age` (D45).
- `LEEME.txt` ya no pide instalar Python: lanzadores `procesar.cmd` y `procesar.sh` con el Python del kit (D43).

Además, una falla de escritura que antes terminaba en «ERROR interno» ahora sigue con aviso (salida derivada) o se
detiene con texto fijo (D40), y la verificación previa detiene la corrida antes de procesar si la copia, la
escritura, el espacio o los destinatarios del cifrado fallan (D44).

**Para el cliente**
- **D39: nombres derivados acotados — cambio de comportamiento.** Un nombre de archivo o carpeta de `export/` que
  sale de la entrada (equipo, ruta relativa de la captura, área OSPF, PDF del ACP) y pasa de 120 caracteres queda
  `<primeros 30>~<8 hex>~<últimos 80>` (8 hex = inicio del SHA-256 del original): el mismo en cada corrida y distinto
  para orígenes distintos. Los nombres de hasta 120 caracteres no cambian. Motivo: una captura bajo 8 niveles de
  carpetas daba un nombre de 275 en `raw_sanitized/` y la corrida terminaba en «ERROR interno», sin paquete.
- **D40: una falla de escritura por archivo no tumba el paquete — cambio de comportamiento.** Si no se puede escribir
  una salida derivada (`raw_sanitized/`, `configs_sanitized/`, `devices/`, `acp/`), se borra el parcial y la corrida
  sigue con advertencia (código 2): la consola, `00_LEEME_REVISION.md`, `manifest.json` (`outputs_not_written`, solo
  si hay alguna) y el `message` del archivo de origen en `files.csv` y en el Excel lo dicen. Una común (tablas,
  reportes, Excel, manifiesto, zip, `local_only/`), el disco lleno o más de 20 derivadas fallidas son fatales: texto
  fijo con tipo y `errno` («No se pudo escribir en la carpeta de salida…»), código 1 y sin paquete. Motivo: antes
  cualquier `OSError` terminaba en «ERROR interno», código 1, sin paquete y sin decir qué hacer. Las tablas se
  escriben ahora después de las derivadas (el zip no cambia: va ordenado por nombre).
- **D41: docx y rtf dañados — cambio de comportamiento.** Un `.docx` que no se puede leer (zip roto, sin
  `word/document.xml`, con un `document.xml` que no es XML, con los datos comprimidos dañados, con un método de
  compresión no soportado o cifrado) pasa de `error` («tipo de excepción: BadZipFile», «error»,
  «NotImplementedError» o «RuntimeError», sin instrucción) a `skipped_corrupted` con «El documento está dañado o
  no es un Word/RTF válido: ábralo en Word y guárdelo como texto (.txt), o vuelva a exportar la salida.». Lo mismo
  un RTF cortado (grupos sin cerrar al final), que antes se procesaba en parte sin aviso o salía
  `skipped_unsupported`, y un RTF con más de 1000 grupos anidados, que antes salía `skipped_unsupported` («RTF sin
  texto» o «sin prompts»). Motivo: un problema de la entrada debe decir qué hacer. Nueva batería permanente
  `tests/test_robustez.py`: 33 casos de entradas dañadas o raras y un control, en una sola corrida (código 2, sin
  trazas).
- **D43: lanzadores y Python — cambio de comportamiento.** Nuevos `procesar.cmd` (Windows; ASCII y CRLF) y
  `procesar.sh` (Linux; `#!/bin/sh`, POSIX, LF, modo 755 en el zip), en la raíz y en la entrega: corren el
  `procesar.py` de su carpeta (rutas con espacios, acentos, `&` y paréntesis) con el primer Python 3.8 o posterior
  que encuentran —`CONFIGPARSER_PYTHON`; en Windows, el del kit (`python\` en Windows 10 o posterior, `python38\` en
  uno anterior o si `python\` falta o no corre); `py -3` y `python` (Windows) o `python3` y `python` (Linux)— y devuelven su
  código. Sin ninguno: «No se encontro Python 3.8 o posterior. Use el kit completo (carpeta python) o defina
  CONFIGPARSER_PYTHON.», pausa si es interactivo y código 1. La consola agrega la línea «Python <versión> (<ruta>)»
  bajo la de versiones; con un Python anterior a 3.8, `procesar.py` remite al kit en vez de mandar a descargar
  Python. `LEEME.txt` ya no pide instalar Python. Motivo: en el equipo del cliente no se puede instalar nada y la
  consola no decía con qué Python corría.
- **D44: verificación previa y `comprobar` — cambio de comportamiento.** `procesar.py`, después de leer `config/` y
  antes de crear `salida/<fecha_hora>/`, comprueba (`motor/previa.py`): cada archivo de `SHA256SUMS.txt` fuera de
  `config/` existe y coincide («La copia de ConfigParser está incompleta o dañada (<ruta>)…»; sin la lista, «Integridad
  de la copia: no verificada» y sigue); `salida/` admite escribir, releer y borrar un archivo de prueba («No se puede
  escribir en <ruta> (<Tipo>)…»); y hay al menos máx(200 MB, 4 × `entrada/`) libres («Espacio libre insuficiente
  en <unidad>: hay X MB y se necesitan Y MB.»). Si algo falla: código 1 y nada procesado; si no, «Verificación
  previa: correcta (copia íntegra: N archivos; espacio libre: X MB)». Nuevos `comprobar.py`, `comprobar.cmd` y
  `comprobar.sh` (en la entrega y en `SHA256SUMS.txt`; los lanzadores son los de procesar con el argumento
  `comprobar`): la misma verificación y una corrida con la `config/` real sobre una captura sintética
  (`lab-sw-01`) en `salida/comprobacion_<fecha_hora>/entrada_sintetica/`, con el paquete en `resultado/`; sin
  leer `entrada/`. Termina con «LISTO: este equipo puede procesar.» y código 0, o con el error y su código.
  `LEEME.txt`: sección «Antes de procesar: comprobar». Motivo: en sitio no hay segunda oportunidad; una copia
  dañada, una carpeta sin escritura o un disco lleno se detectan antes de procesar y no a medias.
- **D45: salida cifrada en formato age, sin programa externo — cambio de comportamiento (reformula D31).** Si existe
  `config/age_destinatarios.txt` (llaves públicas X25519 `age1…`, una por línea; UTF-8 con o sin BOM; `#` y líneas
  vacías se ignoran; duplicadas cuentan una vez; de 1 a 20), la verificación previa corre una autoprueba del cifrado
  (un vector de cada primitiva y un caso de respuesta conocida) y valida las llaves: una línea mal formada, una llave
  post-cuántica (`age1pq1…`), una de las llaves de prueba públicas, un punto de orden bajo, un archivo sin llaves o
  más de 20 dan código 1 antes de procesar, con el número de línea y a lo sumo sus primeros 8 caracteres. La línea
  «Configuración:» lista el archivo. Tras una corrida con código 0 o 2, `export.zip` se cifra en formato age v1
  (`motor/cifrado.py`, Python puro, por trozos de 64 KiB) a `export.zip.age.tmp`, se vuelve a leer (MAC del
  encabezado, carga descifrada con la llave de archivo en memoria y SHA-256 igual al de `export.zip`) y solo entonces
  pasa a `export.zip.age`, con `export.zip.age.sha256`. Consola: «Cifrado: export.zip.age (N destinatarios)», su
  SHA-256 y «Lleve solo export.zip.age, export.zip.age.sha256 y export.zip.sha256. export/ y export.zip quedan en
  claro en este equipo para que el cliente los revise.»; con una sola llave, el aviso de que si se pierde su llave
  privada nadie podrá abrir la salida. Si el cifrado o su verificación fallan: se borran el `.tmp` y lo cifrado, «No
  se pudo cifrar la salida (<Tipo>); export.zip quedó en claro en <carpeta>. No lo lleve sin el acuerdo del cliente.»
  y **código 4** (nuevo). Una interrupción durante el cifrado borra lo mismo y da código 1. Con código 1 o 3 no hay
  paquete y no se cifra. `comprobar` también cifra su paquete sintético. Sin el archivo, la salida es la de antes y
  la consola agrega «Cifrado: no (no hay config/age_destinatarios.txt)». `local_only/` y la llave de seudónimos nunca
  se cifran; el determinismo se sigue midiendo sobre `export.zip`. La llave de archivo no se escribe ni se imprime.
  Nuevo `config/age_destinatarios.ejemplo.txt` (solo comentarios, sin llaves); el archivo real no se sube al
  repositorio ni va en la entrega. `LEEME.txt`: sección «Salida cifrada» y código 4. Motivo: la salida tiene que
  salir cifrada con llave pública; el diseño anterior (D31) llamaba a `age.exe`, que un equipo protegido bloquea;
  ahora el mismo formato sale del propio producto y lo abre `age` en la oficina.
  Sin el nombre exacto, otro `config/age_destinatarios*` (sin distinguir mayúsculas, salvo el ejemplo) da código 1.
  Corrección N2: también cualquier otro archivo de `config/` cuyo nombre contenga `destinatarios`
  (`age-destinatarios.txt`, `destinatarios.txt`, …).
  Una llave privada pegada (`AGE-SECRET-KEY-1…`) da código 1 con su propio motivo: borrarla del archivo y del equipo.
  Oficina (no va en la entrega): `tools/llaves.py` genera el par y `tools/descifrar.py` abre el `.age` y comprueba
  `export.zip.sha256`, sin age; procedimiento con dos destinatarios (cliente y consultor) en `docs/CIFRADO.md`.
  Corrección M2: el ejemplo de destinatarios y el error de archivo sin llaves piden una o dos (la del consultor
  responsable siempre; la del cliente si entregó la suya), y cada dueño genera su par en un equipo suyo, nunca en
  el equipo donde se procesa.
  Corrección N3: `tools/llaves.py generar <archivo>` se niega (código 1, sin crear nada) si `<archivo>` queda dentro
  de la carpeta de ConfigParser, y `.gitignore` excluye `*identidad*`, `*.age` y `*.age.tmp`.
- **D46: el código 3 dice qué archivos apartar y qué hacer — cambio de texto en consola.** La garantía no cambia: con
  una fuga se borra `export/`, no hay paquete y el código es 3. Después de las coincidencias (hasta 200), la consola y
  `local_only/run.log` agregan «Archivos de entrada implicados (N):» con sus nombres, calculados sobre **todas** las
  coincidencias. Una coincidencia se atribuye a un archivo de entrada solo por la línea de la fuente
  (`configs_sanitized/`, `raw_sanitized/`) o por el archivo de origen de una salida de manejador externo (`acp/`).
  Si todas se atribuyen: «Qué hacer: 1) mueva esos archivos fuera de entrada\ (todos); 2) vuelva a ejecutar: el
  paquete saldrá sin ellos; 3) recapture esos comandos con el filtro de secretos (LEEME.txt) y ejecute de nuevo.».
  Si alguna no (tablas, reportes, Excel, HTML, manifiesto, `local_only/`, o un archivo cuyo nombre contiene el
  valor): «Coincidencias sin archivo de entrada atribuible: N. No entregue nada y avise al equipo del proyecto con
  local_only\run.log.» y no hay «Qué hacer»; con el desbordamiento de candidatos, el mensaje de siempre y «No
  entregue nada y avise…». Nunca un valor. `LEEME.txt`: sección «Si la verificación encuentra un secreto (código
  3)». Motivo: en sitio, el código 3 dejaba al operador sin saber qué apartar.
- **D47: cierre de sitio — cambio de consola; `export/` no cambia.** (1) Mientras Netcap lee las entradas, si pasaron
  5 s desde la última línea (la primera cuenta desde el comienzo de la lectura): «Procesando archivo i de N»; una
  corrida corta no imprime nada. (2) Con paquete (códigos 0, 2 y 4), la consola termina con el bloque «CIERRE DE
  SITIO»: equipos procesados; «Comandos de solo lectura que faltan: M en K equipos (export/comandos_faltantes.txt)»
  y una línea «<equipo>: n» por equipo en orden (hasta 30; luego «… y N más»); «Verificaciones no evaluadas: N de
  T»; archivos omitidos o con error (hasta 30); y «Antes de irse: recapture lo que falte, cópielo en entrada\ y
  vuelva a ejecutar; cada corrida crea una carpeta nueva.». Con código 3 o 1 no hay bloque; `comprobar` tampoco lo
  muestra (captura sintética). (3) `config/equipos_esperados.txt` (opcional, por presencia; UTF-8 con o sin BOM; un
  nombre por línea; `#` y líneas vacías se ignoran; sin mayúsculas y sin dominio, como el `device_id` de Netcap): el
  bloque agrega «Equipos esperados sin captura (N): …» y «Equipos capturados que no estaban en la lista (N): …» (las
  políticas del PDF ACP no cuentan como equipos capturados). Se valida al leer `config/` (también en `comprobar`):
  ilegible, con bytes NUL o mal codificado → código 1 antes de procesar. No se pasa a Netcap ni entra a `export/`;
  la línea «Configuración:» lo lista. Ejemplo: `config/equipos_esperados.ejemplo.txt`. (4) `local_only/consola.txt`:
  todo lo que se imprimió (salida y error) desde la cabecera hasta el final, si la carpeta de la corrida existe
  (con cualquier código; con código 1 antes de crearla, no se escribe); la pantalla y la pausa no cambian. Solo conteos, id de equipo,
  nombres de archivo y textos fijos. `LEEME.txt`: sección «Antes de irse». Motivo: el operador no sabía qué faltaba
  antes de irse del sitio ni le quedaba guardado lo que vio.
- **D48: kit de campo — la entrega gana tres archivos; el producto no cambia.** La entrega agrega
  `COMANDOS_CAPTURA.txt` (de `COMMAND_CATALOG`: por plataforma y en el orden del catálogo, cada comando precedido de
  su para qué y, si depende de un protocolo, «si el equipo corre …»), `GUIA_CAMPO.txt` (`docs/GUIA_CAMPO.md`) y
  `CONSTANCIA_CIFRADO.txt` (copia exacta de `docs/CONSTANCIA_CIFRADO.txt`: plantilla de una hoja, sin nombres, para
  que el cliente y el consultor firmen qué llaves públicas van, si el cliente entregó la suya o declinó, el ensayo de
  llaves y el SHA-256 de `export.zip.age` de la última corrida); los tres entran a `SHA256SUMS.txt`.
  `tools/armar_kit.py --python <zip> [--python38 <zip>] [--destino] [--terceros]` arma
  `ConfigParser_kit_v<versión>.zip` = entrega + `python/` + `python38/` + `LICENCIAS/` + un único `SHA256SUMS.txt`
  de todo el kit; no descarga y rechaza un zip cuya huella no esté en `tools/terceros.json` (Python 3.15.2 y 3.8.10
  embebibles de python.org, PSF-2.0), de la otra carpeta, sin `python.exe` o `LICENSE.txt`, o con miembros de ruta
  absoluta, con unidad o con `..`; ante un error, código 1 y sin kit. `docs/CIFRADO.md`: de «dos destinatarios» a
  una o dos llaves (la del consultor responsable siempre; la del cliente si la acepta; con una sola, el aviso «un
  solo destinatario…» es lo esperado). Motivo: el kit del lunes se armaba a mano, sin lista de comandos ni guía, y
  la decisión del cliente sobre su llave no quedaba por escrito.
- **N1: textos de campo tras la auditoría final — solo texto; el comportamiento no cambia.**
  (1) `docs/GUIA_CAMPO.md` §3 y `LEEME.txt`: la carpeta va en un disco local que no se sincronice con la nube
  (`C:\cp\` o `%LOCALAPPDATA%\cp\`; no Escritorio, Documentos ni OneDrive, Google Drive, Dropbox o similar).
  (2) Guía §3 y `LEEME.txt`: la consola debe decir «Cifrado: export.zip.age (N destinatario…)»; con «Cifrado: no»
  falta `config\age_destinatarios.txt` o tiene otro nombre: detenerse, no llevarse nada y avisar al consultor.
  (3) Guía §2, `docs/CIFRADO.md` §2, el ejemplo de destinatarios y los motivos `MOTIVO_PQ` y `MOTIVO_ORDEN_BAJO`:
  `llaves.py generar <archivo>`, con la llave privada fuera de la carpeta de ConfigParser y de carpetas sincronizadas.
  (4) Ejemplo de destinatarios y `docs/CIFRADO.md` §3: cada comentario en su propia línea; al final de la línea de
  una llave, hace que se rechace.
  (5) Guía: sin «sin medir todavía» en «Límites»; códigos de §4 en lista, con cómo se reconoce cada uno en la
  consola. `LEEME.txt`: el código 1 no deja nada que llevarse; «Antes de enviar» pasa a «Antes de irse».

**Motores**
- Netcap 1.8.0 → 1.9.0 (detalle: `docs/netcap/CHANGELOG.md`): D39, D40, D41, D46, el avance de D47 y la fachada con
  el Python portátil (D42). Motor ACP sin cambios (1.2.0).

**Muestras y pruebas**
- Muestras: `export/` de `tests/netcap/samples` igual al de la 1.5.0 salvo la versión, las fechas y las huellas
  del programa; `expected_results.json` solo cambia la versión. Suite: 600 pruebas (en Linux se omiten 5: cuatro solo de
  Windows y la de LibreOffice); selftest 608/608.
- **D39, D40, D41 y D46: pruebas.** `tests/netcap/test_nombres.py` (carpetas profundas, 120 sin cambio y 121
  acotado, mismo nombre en dos corridas, orígenes distintos, nombres reservados de Windows, equipo de 200
  caracteres, mismas muestras), `tests/test_escritura.py` (falla derivada, también de la ACP; común, disco lleno y 21
  derivadas: fatales), `tests/test_robustez.py` (33 entradas dañadas o raras y un control, en una corrida) y
  `tests/test_codigo3.py` (archivos implicados, más de 200 coincidencias, desbordamiento, atribución por salida).
- **D42: guion de comprobación y flujo de CI.** `tools/ci_local.py` es el único guion de comprobación: suite,
  selftest, entrega armada dos veces con zips idénticos y `procesar.py` corrido desde la entrega extraída en una
  ruta con espacios y acentos (código 0 o 2, `export.zip` con su `.sha256`); resumen «paso: OK/FALLA» y código 0
  solo si todo pasa. `.github/workflows/ci.yml` lo corre en `push` y `pull_request` (Ubuntu y Windows × Python 3.8
  y 3.x; solo lectura, sin secretos ni artefactos). Pruebas en `tests/test_ci.py`; `tests/test_entrega.py`
  comprueba que la entrega no lleva `.github/` ni `tools/`. Motivo: hasta la 1.5.0 la suite, el selftest y el
  armado se corrían a mano y nada probaba la entrega extraída. El producto y la entrega no cambian.
- **D43: pruebas de los lanzadores.** `tests/test_lanzadores.py`: criterios (a) a (g); las que ejecutan
  `procesar.cmd` corren solo en Windows y las de `procesar.sh` solo en POSIX (el CI corre ambas). `.gitattributes`
  fija CRLF en `*.cmd` y LF en `*.sh` aunque `core.autocrlf` esté activo. `tools/armar_entrega.py` marca cada
  entrada del zip como de sistema Unix para que `unzip` respete el 755 aunque se arme en Windows (en Linux el zip
  solo cambia por los dos lanzadores).
- **D44: pruebas de la verificación previa.** `tests/test_previa.py`: criterios (a) a (i) sobre la entrega armada y
  extraída en una ruta con espacios, ñ, `&` y paréntesis; disco y escritura simulados parcheando `motor.previa`.
  `tools/ci_local.py` gana el paso `comprobar` (comprobar.py en la entrega extraída: código 0, «LISTO», paquete y
  `entrada/` vacía).
- **D45: pruebas del cifrado.** `tests/test_cifrado_primitivas.py`: vectores de los RFC 7748, 5869 y 8439 y de
  BIP-173; ChaCha20 por carriles contra una implementación simple. `tests/test_cifrado.py` y
  `tests/test_cifrado_salida.py` (las corridas): criterios (a) a (k) — los cuatro casos de respuesta conocida byte a
  byte, ida y vuelta con un descifrador que vive en la prueba (que también abre un archivo cifrado por age 1.4.0
  real), cada regla de `age_destinatarios.txt`, códigos 2, 3 y 4 (fallas simuladas), y con `CONFIGPARSER_AGE`
  apuntando a un `age` real, descifrado con él (si no, se omite). `tools/ci_local.py` gana el paso `cifrado` (corrida
  de la entrega con un destinatario generado en el momento: `export.zip.age` existe, empieza con
  `age-encryption.org/v1` y coincide con su `.sha256`).
- **D47: pruebas del cierre de sitio.** `tests/test_cierre.py`: criterios (a) a (g) — conteos del bloque contra
  `comandos_faltantes.txt`, `devices.csv` y `checks_coverage.csv`; tope de 30; lista de esperados con y sin dominio,
  BOM y comentarios; `export/` idéntico con y sin la lista; `consola.txt` igual a lo impreso y sin el secreto
  redactado (códigos 0, 1, 2, 3 y 4, y `comprobar`); avance con el reloj simulado (`motor.netcap.corrida._now`);
  lista latin-1, UTF-16, con NUL o carpeta → código 1. En `tests/test_cifrado_salida.py`, dos pruebas que pedían
  «Cifrado: no» como última línea lo buscan antes del bloque de cierre.
- **D48: pruebas del kit y flujo de CI.** `tests/test_kit.py`: criterios (a) a (e) con zips falsos pequeños y un
  `terceros.json` temporal — estructura y `SHA256SUMS.txt` completos, `comprobar.py` da «LISTO» en el kit extraído
  en una ruta con espacios y acentos; dos armados idénticos; huella desconocida, zip de la otra carpeta y miembros
  con ruta absoluta, con unidad o con `..` → código 1 sin kit; cada comando del catálogo en su plataforma y en
  orden; sin `tests/`, `tools/`, `docs/` ni destinatarios — y la constancia de la entrega real (idéntica a `docs/`,
  en `SHA256SUMS.txt`, 60 líneas o menos de 80 columnas o menos). `.github/workflows/ci.yml`: trabajo `kit` en
  `windows-latest` (descarga los dos zip, arma el kit, lo extrae en `C:\kit prueba ñá\` y corre `comprobar.cmd`,
  código 0, y `procesar.cmd` con las muestras, 0 o 2) y, en las celdas de Linux, age 1.4.0 verificado por SHA-256
  en `CONFIGPARSER_AGE` (las pruebas cruzadas con age real ya no se omiten en CI). `tests/test_ci.py` cuenta cinco
  pasos `run:`. Tras la auditoría (AUD-13), el trabajo `kit` pone en `config\age_destinatarios.txt` la llave pública
  de una identidad de prueba creada con `tools/llaves.py generar` en `RUNNER_TEMP`, exige «Cifrado: export.zip.age»
  en `comprobar.cmd` y un único `salida\*\export.zip.age` que `tools/descifrar.py` abre idéntico al `export.zip`, y
  lo repite con `python38\` (`CONFIGPARSER_PYTHON`); `tests/test_ci.py` lo pide, con acciones fijadas por SHA y
  `persist-credentials: false`.
- **M2: pruebas.** `tests/test_cifrado.py::test_ejemplo_sin_llaves` pide «una o dos» y «consultor responsable»
  (ya no «ponga dos»), también en `ERROR_VACIO`. `tests/test_entrega.py`: un argumento que empieza con «-» (`--help`)
  da el uso en stderr y código 2 sin escribir nada; antes `tools/armar_entrega.py` lo tomaba como carpeta.
- **N1: pruebas.** `tests/test_cifrado.py::test_textos_de_campo_n1`: la guía y `LEEME.txt` mencionan `OneDrive` y
  `Cifrado: no`; `MOTIVO_PQ` y `MOTIVO_ORDEN_BAJO` contienen `generar <`.

**Pospuesto** (no entra en la 1.6.0)
- Llave post-cuántica de age (`age1pq1…`): se rechaza con código 1.
- Python portátil para Linux: en Linux se usa el `python3` del sistema (3.8 o posterior).
- Windows de 32 bits: el kit trae solo los Python embebibles de 64 bits.
- R-06 a R-12 (decisiones D32 a D38) y los parsers nuevos: pasan a la 1.7.0. Lo pospuesto en la 1.5.0 sigue
  pendiente.

## 1.5.0 (2026-12-04)

Configuración filtrada, referencia de hora de la captura, CSV ajenos, LSDB de OSPF y comandos abreviados (diseño:
`docs/ARQUITECTURA.md` §17). Dos cambios de comportamiento, marcados abajo (D27 y D28). Con una entrada que no
ejercita ningún cambio, las tablas solo ganan las columnas nuevas (vacías).

**Para el cliente**
- **D26: configuración filtrada.** Una configuración capturada con un filtro que solo excluye líneas (por
  ejemplo, el filtro de secretos recomendado `show running-config | exclude password|…`) ya no se trata como
  parcial: las verificaciones cuyas líneas no quita el filtro se evalúan; las demás quedan «no evaluadas» con el
  motivo «línea excluida por el filtro de la captura», y `comandos_faltantes.txt` pide el comando operativo que las
  resuelve si existe (`show ntp associations`). Un filtro `include`, `section` o `begin` deja la configuración
  parcial, como antes.
- **D27: referencia de hora — cambio de comportamiento.** El desfase del reloj (MG-11, `clock_offset_s`)
  nunca se mide contra la hora de la corrida, sino contra una referencia con zona explícita de la captura, en este
  orden: la anotación tras `show clock`, un sello ISO 8601 en el prefijo de su línea, en el encabezado del archivo o
  en su nombre con la hora UTC (`<equipo>_<AAAAMMDDTHHMM[SS]Z>.<ext>`). Sin referencia, el desfase queda vacío y
  MG-11 no evaluada con el motivo «sin referencia de hora con zona explícita en la captura»; la marca `*`/`.` de
  `show clock` se sigue reportando (MG-11 «si»). La hora del equipo usa su `clock timezone`/`clock summer-time`. El
  hallazgo de desfase pasa a `inferido`. Consecuencias: el desfase ya no exige procesar poco después de capturar, y
  dos corridas sobre la misma entrada dan las mismas tablas, también en `clock_offset_s`.
- **D28: CSV no reconocido — cambio de comportamiento.** Un `.csv` que no es de eventos de conexión del FMC
  se omite sin procesarlo como texto, con un mensaje fijo que no cita ni cuenta su contenido; nada del archivo
  llega al paquete y la corrida termina con código 2. Una captura con prompts guardada como `.csv` ya no se procesa:
  guárdela como `.txt`.
- **D29: LSDB de OSPF.** Si varios equipos reportan la misma LSDB, lo derivado cuenta cada LSA una vez
  (`ospf_routers`, aristas y DOT); un LSA refrescado entre dos capturas cuenta una vez. Aristas `via = lsdb` al
  final de `topology_edges` (el diagrama de topología no las usa) y un `diagrams/ospf_area_<área>.dot` por área;
  `ospf_graph.dot` no cambia. Se corrigieron métricas, banderas ABR/ASBR y el área de la LSA de red de NX-OS.
- **D30: comandos abreviados.** Una sola regla en todo el registro: `sh ip int b`, `sh vlan b`, `sh span`,
  `sh int des`, `sh int trans` y la LSDB abreviada (`sh ip os data ro`) ya tienen parser, y `sh vl b` va a
  `show vlan brief` (antes al de VLT). Un comando abreviado da las mismas tablas que el completo; en las salidas se
  conserva el texto tecleado. El verbo pide al menos dos letras, como en los equipos: `sh ver` tiene parser y
  `s ver` no.

**Columnas nuevas** (al final de cada tabla, con su entrada en el diccionario del libro)
- `devices`: `config_filter` (patrones del filtro de exclusión, separados por `;`) y `clock_ref` (`archivo:línea`
  de la referencia de hora, o el nombre del archivo).
- `ospf_lsdb_router`: `process`, `age`, `seq`. `ospf_lsdb_external`: `tag_decoded` («BGP AS n»), `seq`.

**Motores**
- Netcap 1.7.0 → 1.8.0 (detalle: `docs/netcap/CHANGELOG.md`). Motor ACP sin cambios (1.2.0).

**Muestras y pruebas**
- Muestras: `devices.csv` gana las dos columnas; lab-asa-01, lab-core-01, lab-pf-01 y lab-wan-r1 (sin referencia de
  hora) pierden el desfase contra la hora de la corrida (MG-11 no evaluada, salvo lab-core-01, que con la marca `*`
  queda «si»); lab-sw-30 y lab-fw-31 ganan `clock_ref` y su desfase pasa a
  `inferido`; `topology_edges` gana las aristas `lsdb` y aparece un `ospf_area_*.dot`. `expected_results.json` solo
  cambia la versión; el fixture `p6_funcionalidad` espera el desfase vacío.
- Pruebas nuevas: `tests/netcap/test_v150.py` (D26, D27, D28), `tests/netcap/test_lsdb_ospf.py` (D29),
  `tests/netcap/test_abreviaturas.py` (D30); la prueba de que las demás tablas no cambian
  (`test_inventario_ip.py`) ya no exceptúa `clock_offset_s`. Suite: 403 pruebas (1 omitida); selftest 608/608.

**Pospuesto** (1.6.0 o cuando haya salida real)
- Manejador del export «Network Devices» de ISE.
- Parsers nuevos de NX-OS, Dell OS9/OS10, HiOS, WLC e ISE, hasta tener salida real.
- Dominio por VRF y dominio de terceros.
- Túnel sin cifrar entre dominios.
- Acceso remoto directo a OT.
- NTP y syslog operativos.
- Último cambio de configuración.
- Verificaciones de SPAN (el parser y la tabla ya existen).
- Fabricante por OUI.

## 1.4.0 (2026-12-03)

Netcap por módulos, sin cambios de comportamiento (arquitectura: `docs/ARQUITECTURA.md` §16): con las mismas
entradas, las tablas, los reportes, los hallazgos y el código de salida son los de la 1.3.0. Cambian solo la
versión, la huella del programa, la lista de archivos del manifiesto y, como en toda corrida, las fechas.

**Para el cliente**
- Se usa igual (`python procesar.py`). El zip trae la carpeta `motor/netcap/` con el código de Netcap; se
  descomprime completo, como siempre.

**Motores**
- Netcap 1.6.0 → 1.7.0 (ver `docs/netcap/CHANGELOG.md`). Motor ACP sin cambios (1.2.0). El código de Netcap vive en
  el paquete `motor/netcap/` (51 módulos ordenados por capas) y `motor/netcap_parser.py` es la fachada que lo carga y
  reexporta: `from motor import netcap_parser`, `import netcap_parser` y la línea de comandos siguen igual.
- `script_sha256` del manifiesto (y la fila «SHA-256 del script» del libro) pasa a ser la huella de la fachada y de
  todos los módulos del paquete, y `product_files_sha256` los lista (64 archivos: `procesar.py`, los 6 de `motor/`
  y los 57 de `motor/netcap/`).

**Pruebas**
- `tests/netcap/test_estructura.py` (nuevo): la fachada carga los mismos módulos, en el mismo orden y con el alias
  `_m_<módulo>`, en sus dos ramas; cada módulo importa solo módulos anteriores en el orden de capas; ninguna prueba
  parchea la fachada; las dos formas de carga exportan los mismos nombres.
- En las pruebas se parchea el módulo de `motor/netcap/` que usa el nombre
  (`mock.patch('motor.netcap.tablas.inventario_ip_rows', ...)`), no la fachada: un parche sobre la fachada no surte
  efecto.
- La prueba estática revisa la fachada y cada archivo de `motor/netcap/`. Suite: 356 pruebas (1 omitida); selftest
  608/608 (solo cambia la versión esperada).

## 1.3.0 (2026-12-03)

`show tech-support` de Cisco y diagnóstico de archivos omitidos (diseño: `docs/ARQUITECTURA.md` §15, D22–D25).

**Para el cliente**
- Se puede entregar la salida completa de `show tech-support` de un switch o router Cisco, un archivo por equipo, tal
  como sale (también en Word o RTF, en subcarpetas y sin extensión). Cada sección (`show version`,
  `show running-config`, `show interfaces`, `show vlan`, `show cdp neighbors detail`, `show mac address-table`…) se
  procesa como un comando del mismo equipo con los parsers que ya existían.
- Se acepta la captura que empieza con `sh tech` sin el prompt del equipo (lo más común al copiar la salida): el
  nombre del equipo sale de `show version`, del `hostname` de la configuración o del prompt final.
- Las secciones sin parser (`show buffers`, `show stacks`, `show platform …`, `show logging`…) quedan en
  `commands.csv` con el estado nuevo `tech_section`: no son advertencias ni cambian el código de salida. Su salida no
  se copia a `raw_sanitized/` (puede traer volcados de memoria o comandos registrados con secretos), salvo una lista
  corta de comandos inofensivos.
- La consola dice por qué se omitió cada archivo (texto fijo, nunca su contenido) y dónde está el detalle
  (`export/tables/files.csv`). `LEEME.txt` documenta `show tech-support` y qué hacer si un archivo sale omitido.

**Motores**
- Netcap 1.5.0 → 1.6.0 (ver `docs/netcap/CHANGELOG.md`). Motor ACP sin cambios (1.2.0). Las 48 tablas y
  `raw_sanitized/` de las muestras son idénticos a los de la 1.2.0.

**Pruebas**
- `tests/netcap/test_show_tech.py` con fixtures sintéticos en `tests/netcap/fixtures_v130/` (IOS 12.2 en stack sin
  prompt, IOS-XE 16.12 con prompt, `SH TECH` sin prompt final y dos negativos) y un show tech de ~70,000 líneas;
  pruebas del orquestador con las capturas en subcarpetas y sin extensión.

## 1.2.0 (2026-12-03)

IP reales por defecto e inventario de IP (diseño: `docs/ARQUITECTURA.md` §14; D20 reemplaza a D5).

**Para el cliente**
- `seudonimizar` pasa a `no` por defecto: el paquete lleva las direcciones IP reales. La consola lo dice
  (`seudonimización: no (el paquete lleva las direcciones IP reales)`) y `00_LEEME_REVISION.md` y la portada de
  `reporte.html` llevan un aviso para el revisor. Con `seudonimizar = si` en `config/opciones.ini` todo funciona como
  en la 1.1.0 (llave persistente `salida/llave_seudonimos.txt`). Sin seudonimización la llave no se crea ni se toca.
- Inventario de IP: `tables/inventario_ip.csv` y la hoja "Inventario IP" del Excel reúnen cada IPv4 de las demás
  tablas con su equipo, rol (interfaz, secundaria, standby, vip, red conectada, gestión, ARP, vecino, next-hop, red
  enrutada, VPN, NTP, servicio de gestión, NAT, objeto, objeto de la ACP, flujo), interfaz, VRF, MAC, red conectada y
  dominio. `resumen.md`, `reporte.html`, la guía de revisión y la consola dicen
  `Inventario de IP: N hosts y M redes únicos (K filas)`.

**Motores**
- Netcap 1.4.0 → 1.5.0: tabla `inventario_ip` (solo lee las tablas ya construidas; las otras 47 no cambian) y aviso
  de IP reales o seudonimizadas. Motor ACP sin cambios (1.2.0).

**Pruebas**
- `tests/test_inventario_ip.py` (muestras, captura IOS sintética, fixture v2) y pruebas nuevas del orquestador
  (aviso, llave previa intacta, ninguna IP real con `seudonimizar = si`, incluido el interior de los `.xlsx`). Las
  pruebas que verifican la seudonimización la activan en `config/opciones.ini`.

## 1.1.0 (2026-12-03)

Fase 2: la Access Control Policy del FMC dentro de las verificaciones (diseño: `docs/ARQUITECTURA.md` §13; reemplaza
la decisión D4).

**Para el cliente**
- Las reglas del PDF "Access Control Policy Report" se revisan con las mismas verificaciones de firewall que
  `show access-control-config` del FTD: FW-01, FW-03, FW-04, FW-05, FW-06, FW-09 y FW-10. Cada política aparece como
  un equipo virtual `acp-<política>` (plataforma `cisco_fmc_acp`) y la evidencia cita `archivo.pdf:p.N` (página).
- Con el CSV de eventos de conexión del FMC: FL-03 reconoce las reglas any-any del PDF en los equipos destino y la
  verificación nueva **FL-05** señala las reglas con registro activo sin conexiones en los eventos exportados
  (catálogo de 44 verificaciones).
- Varias versiones de la misma política: solo se evalúa la más reciente (las demás: "reemplazada por <archivo>").
  Si la CLI del FTD destino trae la misma política, gana la CLI. Un PDF con validación ERROR no se evalúa.
- Reglas con "(disable)" en el nombre: el PDF no indica si la regla está habilitada; se evalúan con severidad
  informativa y la nota "regla marcada como deshabilitada en su nombre", y no participan en el sombreado.
- `files.csv`, el resumen, el informe HTML, la guía de revisión y la consola dicen qué pasó con cada política.

**Motores**
- Nuevo `motor/acp_politica.py`: conversión pura del reporte analizado a la política normalizada (expansión de
  grupos con tope 8 y detección de ciclos, rangos a CIDR exactos; FQDN, geolocalización, negados, IPv6 y objetos
  desconocidos quedan sin resolver y nunca son "any" por sí solos; un campo con el literal `any` es any aunque
  además traiga algo sin resolver). Los valores de un objeto simple son siempre literales, así que un host o un
  rango nombrado como su propio valor se resuelve y no se toma por ciclo.
- Netcap 1.3.0 → 1.4.0: equipos virtuales, vistas de reglas desde el PDF, compuertas de FW-03/05/06/09 para
  `cisco_fmc_acp`, FL-05, D14/D16 en un solo lugar (`CheckEngine.add`), glosario. Sin PDF, las tablas de las muestras
  son las de la 1.3.0 (salvo `clock_offset_s`) y el selftest sigue en 608/608.
- Netcap 1.4.0 corrige además un defecto heredado de la redacción: un secreto reusado en un texto libre y seguido
  de `.`, `-` o `_` (`clave Zq9vLx7Kp3. reusada`) quedaba visible en las salidas y el autochequeo daba OK. Ahora un
  valor con forma de secreto cuenta si no lo rodean alfanuméricos ASCII, y con 8 caracteres o más, en cualquier
  aparición (detalle en `docs/netcap/CHANGELOG.md`).
- Manejador ACP: `politicas(carga)`. Motor ACP sin cambios (1.2.0).

**Pruebas**
- Fixture sintético v2 (htmldoc): dos versiones de una política, una segunda política con acción por defecto
  permisiva, la política del FTD de muestra (la CLI gana) y un CSV de eventos; `tests/acp/test_fase2.py` con los
  resultados esperados por verificación y `tests/acp/test_acp_politica.py` con la conversión.

## 1.0.0 (2026-12-03)

Primera versión del producto unificado (diseño: `docs/ARQUITECTURA.md`).

**Para el cliente**
- Un solo punto de entrada sin banderas: `python procesar.py` (o doble clic). Entradas en `entrada/`, resultado en
  `salida/<AAAAMMDD_HHMMSS>/` (una carpeta nueva por corrida).
- Paquete único: los PDF "Access Control Policy Report" del FMC se convierten en la misma corrida y su Excel va en
  `export/acp/`, cubierto por la seudonimización, el autochequeo de secretos, el manifiesto y `export.zip`. Un
  "NAT Policy Report" queda como `skipped_unsupported`; un ACP con validación ERROR termina con código 2.
- Seudonimización de IPv4 activa por defecto, con el mismo seudónimo para la misma IP en todo el paquete (capturas y
  ACP, incluidos rangos y CIDR) y entre corridas gracias a `salida/llave_seudonimos.txt`, que nunca va en el paquete.
- Ajustes opcionales en `config/` (`opciones.ini`, mapas de zonas y redes, ciclo de vida, logo), detectados por
  nombre exacto; un `opciones.ini` inválido detiene la corrida con un mensaje claro.
- Pausa "Presione Enter para cerrar..." solo con consola interactiva.

**Motores**
- Netcap 1.2.5 → 1.3.0: punto de extensión por extensión de archivo (`Options.external_handlers`), salidas
  externas en `export/<kind>/` antes del autochequeo, manifiesto con datos del producto (`manifest_extra`),
  `options_from_args()` y `run_guarded()`: una interrupción (Ctrl+C) también ejecuta la limpieza de emergencia. Sin
  manejadores, el comportamiento y las tablas de las muestras son los de la 1.2.5.
- ACP (`fmc_acp_pdf_a_excel.py` 1.1.0 → `motor/fmc_acp.py` 1.2.0): `transformar` en `XlsxBook`, `to_bytes()` y
  `build_workbook_bytes()`. Sin `transformar`, el libro es idéntico al de la 1.1.0.

**Repositorio y entrega**
- Estructura `motor/`, `tests/`, `docs/`, `config/`, `tools/`; documentación heredada sin datos de clientes ni de
  reportes reales. Las huellas SHA-256 publicadas de las versiones anteriores dejan de ser vigentes: cada entrega
  trae su `SHA256SUMS.txt`.
- Fixture ACP sintético generado con htmldoc (`tests/acp/fixture/`), con validación CORRECTO.
- `tools/armar_entrega.py`: `dist/ConfigParser_v1.0.0.zip` reproducible y `SHA256SUMS.txt`.

**Correcciones de la auditoría (antes de la entrega)**
- Seguridad: con la seudonimización (activa por defecto), un secreto que contenía una IPv4 quedaba visible en parte
  en los Excel (el de Netcap y el de la ACP), porque se seudonimizaba antes de redactar. Ahora se redacta primero en
  todas las salidas y el autochequeo busca además la forma seudonimizada de cada secreto (si aparece: código 3, sin
  paquete). Defecto heredado de Netcap 1.2.x con `--pseudonymize`; ver `docs/netcap/CHANGELOG.md`.
- Un PDF que no es un "Access Control Policy Report" (otro reporte del FMC o cualquier otro PDF) queda
  `skipped_unsupported` (código 2) con un mensaje fijo que no cita nada del PDF, y nada de su contenido entra al
  paquete. Antes, un PDF ajeno se procesaba como ACP con código 0.
- La hoja Resumen y `docProps/app.xml` del Excel de la ACP dicen `ConfigParser 1.0.0 (motor ACP 1.2.0)` en lugar
  del nombre del script anterior.

**Limitaciones conocidas** (detalle en `README.md`): truncado ACP medido antes de seudonimizar y redactar (la celda
muestra la marca de truncado); PDF sin tope de descompresión (zip bomb); Ctrl+C después de escrito el paquete sale
con 1; `clock_offset_s` de `devices.csv` depende de la hora de corrida.
