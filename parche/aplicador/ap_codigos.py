# -*- coding: utf-8 -*-
"""Códigos PAR-nn del aplicador de parches (1.6.1, 161-E1; docs/ARQUITECTURA.md §19, D70).

Catálogo propio: el aplicador no importa motor/, que reemplaza mientras corre. El mismo catálogo va al final de
motor/motivos.py (CATALOGO), porque el validador del diagnóstico usa un catálogo cerrado; una prueba fija que los dos
son iguales. Un código nunca cambia de motivo: los nuevos se agregan al final y uno retirado no se reutiliza.

Consola: «ERROR [PAR-nn]: <texto>» o, para los AVISOS, «Warning [PAR-nn]: <texto>» (EN-D; antes «Aviso»).
Salida 0 si queda aplicado, revertido o «ya aplicado»; 1 si no hubo cambios o si quedó la compuerta.
"""

CATALOGO = (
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
AVISOS = ('PAR-04', 'PAR-17', 'PAR-24')

CONTINUAR = 'patch_history\\%s\\CONTINUE.cmd'
REVERTIR = 'patch_history\\%s\\REVERT.cmd'
ENVIAR = ' If this does not solve it, send patch_history\\%s to the project team or read out this code.'
TEXTOS = {
    'PAR-01': 'The ConfigParser folder was not found: extract the patch zip inside the kit folder (or give the kit '
              'folder with --kit). Nothing was changed.',
    'PAR-02': 'The copy does not match any version this patch accepts (the closest is version %s; not matching: %s). '
              'Nothing was changed.',
    'PAR-03': 'The kit Python (%s) is altered or incomplete: the full kit is needed (field guide, "Reinstall without '
              'losing data"). Nothing was changed.',
    'PAR-04': 'ConfigParser %s was already applied and the copy is intact. Nothing was changed.',
    'PAR-05': 'Cannot write to the ConfigParser folder (%s). Nothing was changed.',
    'PAR-06': 'Not enough free space: there are %d MB and the patch needs %d MB. Nothing was changed.',
    'PAR-07': 'The patch folder is incomplete or damaged (%s). Extract the patch zip again. Nothing was changed.',
    'PAR-08': 'ConfigParser %s is installed, but these do not match: %s. Nothing was changed.',
    'PAR-09': 'A patch for another version is half-applied (%s). Run ' + CONTINUAR + '. Nothing was changed.',
    'PAR-10': 'The patch journal (patch_history\\IN_PROGRESS.json) cannot be read or does not belong to this patch. '
              'Do not copy anything over the folder or delete it.',
    'PAR-11': 'The copy is already at version %s: there is nothing to revert. Nothing was changed.',
    'PAR-12': 'Cannot revert: the patch backup is missing or damaged (%s). Nothing was changed this time.',
    'PAR-13': 'Cannot finish applying: the new patch files are missing or damaged (%s). Run ' + REVERTIR + ' or the '
              'APPLY_PATCH.cmd from the patch zip.',
    'PAR-14': 'The check of the new files failed (%s): the copy went back to ConfigParser %s, as it was before the '
              'patch.',
    'PAR-15': 'The patch could not move forward or go back (%s). ConfigParser stays locked (process and check '
              'will not run): do not copy anything over the folder or delete it.',
    'PAR-16': 'The patch tool stopped (%s).',
    'PAR-17': 'There is no half-applied patch: nothing was done.',
    'PAR-18': 'The installed version (ConfigParser %s) is newer than this patch (%s): %s Nothing was changed.',
    'PAR-19': 'Cannot change %s: it is read-only or open in another program (%s). Close ConfigParser and the programs '
              'that use it (editor, antivirus). If the files are read-only, clear the attribute (Properties > clear '
              '"Read-only", or attrib -R /S in the ConfigParser folder). Then run the patch again.',
    'PAR-20': 'A file was still in use after %d attempts (%s): the patch is half-applied. Close the programs that use it '
              '(or wait for the antivirus) and run ' + CONTINUAR + ' or ' + REVERTIR + '. Do not copy anything over '
              'the folder or delete it.',
    'PAR-21': 'A ConfigParser run is in progress in this folder (output\\IN_USE.txt). Wait for it to finish or close '
              'its window, and run the patch again. Nothing was changed.',
    'PAR-22': 'Nobody confirmed that no run is in progress. When no ConfigParser window is open, run the patch again '
              'and type CONTINUE. Nothing was changed.',
    'PAR-23': 'The ConfigParser folder is on a network path (\\\\...): move the whole folder (cut and paste) to a '
              'local disk and apply the patch there. Nothing was changed.',
    'PAR-24': 'The copy is back as it was before the patch, including the files that were different before the '
              'repair: %d (version %s).',
}
NO_COINCIDE_11 = ('The copy does not match version %s: run APPLY_PATCH.cmd from the zip and type REPAIR; then you '
                  'can revert. Nothing was changed.')   # AUD-09: PAR-11 sin ninguna versión que coincida
SEGUIR = ' Run ' + CONTINUAR + '. Do not copy anything over the folder or delete it.'
SIN_CAMBIOS = ' Nothing was changed.'
OTRA_VEZ = ' To repair it, run the patch again and type REPAIR.'
YA_NO_APLICA = 'this patch no longer applies.'
ULTIMO = 'to go back, first use ' + REVERTIR + ', the one from the latest patch.'
ULTIMO_SIN_CARPETA = 'to go back, use the REVERT.cmd of the latest patch (patch_history).'

# Textos de consola de las confirmaciones escritas (§3.1 y §3.2); la respuesta la pide ap_guardas.confirmar.
# EN-D: las palabras son REPAIR y CONTINUE (antes REPARAR y SEGUIR); en el registro la pregunta sigue como
# «REPARAR|corrida en curso» (plantillas, EN-G).
OFRECE_BASE = ('The copy does not fully match ConfigParser %s: some program files do not match or are missing (%d, '
               'listed above). It can be repaired: the patch brings the copy to ConfigParser %s and keeps the '
               'different files in patch_history\\%s\\backup (REVERT.cmd puts them back).')
OFRECE_DESTINO = ('ConfigParser %s is installed, but some files do not match or are missing (%d, listed above). It '
                  'can be repaired without reinstalling: the patch restores them from its zip and keeps the '
                  'different ones in patch_history\\%s.')
CORRIDA_160 = ('The latest run in salida\\ (1.6.0 name of output\\) did not finish (it has no local_only\\consola.txt, '
               '1.6.0 name of console.txt): a ConfigParser run may be in progress. If no ConfigParser window is open, '
               'confirm it.')
CORRIDA_SIN_CANDADO = ('There is a run-in-progress marker (output\\IN_USE.txt) and this file system cannot tell '
                       'whether that run is still going. If no ConfigParser window is open, confirm it.')
ESCRIBA = 'Type %s and press Enter (any other answer cancels with no changes): '
PALABRA_REPARAR = 'REPAIR'     # EN-D: la palabra escrita que confirma REPARAR
PALABRA_SEGUIR = 'CONTINUE'   # EN-D: la que confirma que no hay corrida en curso
ACCIONES = {'aplicar': 'apply', 'continuar': 'continue', 'revertir': 'revert'}   # EN-D: para la consola
FINES = {'aplicado': 'Patch applied: ConfigParser %s.', 'revertido': 'Patch reverted: ConfigParser %s.',
         'reparado': 'Copy repaired: ConfigParser %s.'}
# W-11: tras REVERT, el lanzador corre el comprobar de la versión restaurada (sus textos, otro idioma)
COMPRUEBA_RESTAURADA = 'The check below is run by the restored version (%s).'
# EN-P4: aplicado sobre una copia con nombres de la 1.6.0; el check del paso 11 termina con CFG-11 (código 1)
FALTA_RENOMBRAR = ('The patch is applied and complete. Some of your files or folders still have their 1.6.0 '
                   'names (the patch never renames them): the check below stops with CFG-11 and lists each one '
                   'with its new name. That is not a patch failure: rename them and run check.cmd again.')


def linea(codigo, texto):
    """La línea de consola: «ERROR [PAR-nn]: …» o «Warning [PAR-nn]: …»."""
    return '%s [%s]: %s' % ('Warning' if codigo in AVISOS else 'ERROR', codigo, texto)
