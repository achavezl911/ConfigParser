# -*- coding: utf-8 -*-
"""Códigos de motivo estables (1.6.1, 161-B; docs/ARQUITECTURA.md §19).

Cada ErrorConfig lleva un código de este catálogo y la consola lo muestra como «ERROR [PRE-02]: <texto>». El
código se puede dictar por teléfono y el diagnóstico (161-D) lo informa sin el texto. Un código nunca cambia de
motivo: los nuevos se agregan al final de su grupo y uno retirado no se reutiliza.

PRE-nn: verificación previa (previa.py, marca.py). CFG-nn: configuración, input/ y llave de seudónimos
(orquestador.py). CFG-07 es el genérico de los FatalError de Netcap que muestra el orquestador.

1.6.1 (161-C): los avisos de la previa (AVISOS, «Warning [PRE-09]: <texto>»; no cambian el código de salida) y el grupo
COR-nn, fallas después de la previa (CORRIDA): COR-01 con «ERROR [COR-01]: <texto>»; COR-02 y COR-03 van a la traza
y a output/last_error.txt (traza.py), y la consola de COR-03 lleva la referencia legible.

161-E1: el grupo PAR-nn, del aplicador de parches (parche/aplicador/), que no importa motor/: su catálogo propio es
el mismo que el de aquí (PARCHE); está aquí porque el validador del diagnóstico usa un catálogo cerrado.
"""

CATALOGO = (
    ('PRE-01', 'Incomplete or damaged copy: a program file is missing or does not match SHA256SUMS.txt, or the list '
               'cannot be read.'),
    ('PRE-02', 'Cannot write to output/ (write test, free-space check, run-in-progress marker or the synthetic '
               'capture of check).'),
    ('PRE-03', 'Not enough free space on the output/ drive.'),
    ('PRE-04', 'The encryption self-test failed (damaged copy).'),
    ('PRE-05', 'config/age_recipients.txt could not be read or is not valid.'),
    ('PRE-06', 'A file in config/ is not used because its name is not the exact one (recipients, a map, options.ini or the '
               'expected devices).'),
    ('PRE-07', 'A patch is half-applied or half-reverted (patch_history/IN_PROGRESS.json).'),
    ('PRE-08', 'Another run is in progress in this folder (output/IN_USE.txt is taken).'),
    ('CFG-01', 'config/options.ini cannot be read or is not a valid INI file.'),
    ('CFG-02', 'config/options.ini has an unknown section.'),
    ('CFG-03', 'config/options.ini has an unknown option.'),
    ('CFG-04', 'config/options.ini: pseudonymize is not "yes" or "no".'),
    ('CFG-05', 'config/expected_devices.txt could not be read (unreadable, NUL bytes or not UTF-8).'),
    ('CFG-06', 'A map in config/ (zones_map.csv, networks_map.csv, lifecycle.csv or manuf.txt) could not be read.'),
    ('CFG-07', 'Netcap rejected a file in config/ or an option (FatalError; generic code).'),
    ('CFG-08', 'output/pseudonym_key.txt is not a valid pseudonym key.'),
    ('CFG-09', 'There are no files in input/.'),
    ('CFG-10', 'The input/ folder could not be created.'),
    # EN-P2 (R4): al final del grupo CFG (los PAR-nn van al final del catálogo); antes de leer config/, en process y check
    ('CFG-11', 'A file or folder still has its ConfigParser 1.6.0 name (in config/, the pseudonym key, or entrada/ '
               'and salida/, now input/ and output/).'),
    ('PRE-09', 'Warning: the ConfigParser folder seems to be a synced folder (OneDrive, Google Drive, Dropbox, '
               'iCloud) or a network folder.'),
    ('PRE-10', 'Warning: there is no SHA256SUMS.txt; copy integrity was not checked.'),
    ('PRE-11', 'Warning: config/age_recipients.txt has only one recipient.'),
    # W-06 (1.6.1): al tomar una marca huérfana (orquestador.corrida_cortada)
    ('PRE-12', 'Warning: the previous run did not finish; its unverified export/ folder and its package were deleted '
               '(or could not be deleted).'),
    ('COR-01', 'The output could not be encrypted: export.zip was left unencrypted (code 4).'),
    ('COR-02', 'Netcap ended with a FatalError during the run (code 1).'),
    ('COR-03', 'Unexpected exception (code 1); the console shows the readable reference.'),
    # 161-E1: aplicador de parches (parche/aplicador/ap_codigos.py, el mismo catálogo; una prueba fija que son iguales)
    ('PAR-01', 'Patch: the ConfigParser kit folder was not found (the patch goes inside the kit, or --kit).'),
    ('PAR-02', 'Patch: the copy does not match any version the patch accepts; nothing changed.'),
    ('PAR-03', 'Patch: the kit Python (python/ or python38/) is altered or incomplete; nothing changed.'),
    ('PAR-04', 'Patch (warning): the target version was already applied and intact; nothing changed.'),
    ('PAR-05', 'Patch: cannot write to the kit folder; nothing changed.'),
    ('PAR-06', 'Patch: not enough free space on the kit drive; nothing changed.'),
    ('PAR-07', 'Patch: the patch folder is incomplete or damaged (patch tool, lists or payload); nothing changed.'),
    ('PAR-08', 'Patch: the target version is installed with files that do not match; nothing changed.'),
    ('PAR-09', 'Patch: a patch for another version is half-applied; finish it with that patch\'s CONTINUE.cmd.'),
    ('PAR-10', 'Patch: the journal patch_history/IN_PROGRESS.json cannot be read or does not belong to the patch.'),
    ('PAR-11', 'Patch: REVERT.cmd with no half-applied patch, and the installed version is not that patch\'s target.'),
    ('PAR-12', 'Patch: backup/ or previous_state.json is missing or does not match its SHA-256; cannot revert.'),
    ('PAR-13', 'Patch: new/ is missing or does not match its SHA-256; cannot move forward (REVERT.cmd can).'),
    ('PAR-14', 'Patch: the check of the new program files failed while applying; the copy went back to its '
               'previous state.'),
    ('PAR-15', 'Patch: terminal state; a file blocks moving forward and going back, and ConfigParser stays locked.'),
    ('PAR-16', 'Patch: interruption or internal error of the patch tool; the journal says how to go on.'),
    ('PAR-17', 'Patch (warning): CONTINUE.cmd with no half-applied patch; nothing was done.'),
    # 161-E2
    ('PAR-18', 'Patch: the installed version is newer than this patch\'s target; nothing changed.'),
    ('PAR-19', 'Patch: a file to change is read-only or open in another process; nothing changed.'),
    ('PAR-20', 'Patch: a file was still in use after the retries; the patch is half-applied.'),
    ('PAR-21', 'Patch: a ConfigParser run is in progress in this copy; nothing changed.'),
    ('PAR-22', 'Patch: a run may be in progress and nobody typed CONTINUE to confirm that there is none; nothing changed.'),
    ('PAR-23', 'Patch: the kit folder is on a network path; nothing changed.'),
    ('PAR-24', 'Patch (warning): a repaired copy was reverted: it is back as it was before the patch, including the files '
               'that were different before the repair.'),
)

DESCRIPCION = dict(CATALOGO)
AVISOS = ('PRE-09', 'PRE-10', 'PRE-11', 'PRE-12')   # avisos de la previa: no son ErrorConfig
CORRIDA = ('COR-01', 'COR-02', 'COR-03')
PARCHE = tuple(c for c, _ in CATALOGO if c.startswith('PAR-'))   # 161-E1: los escribe el aplicador, no el motor
