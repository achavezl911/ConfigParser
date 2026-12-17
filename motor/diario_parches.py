# -*- coding: utf-8 -*-
"""La previa mira el diario de parches (1.6.1, 161-B; docs/ARQUITECTURA.md §19, D73).

Si existe patch_history/IN_PROGRESS.json (lo escribe el aplicador de parches mientras aplica o revierte), procesar y
comprobar terminan con código 1 y el texto de la compuerta, antes de leer config/ y de comprobar la copia: con un
parche a medias el cliente no debe ver «copia dañada». Solo se lee la clave "destino" (64 KB como máximo, versión
d.d.d); si el diario no se puede leer o no es válido, el texto nombra la carpeta del parche sin versión.
"""

import json
import os
import re

from .previa import ErrorConfig

DIARIO = ('patch_history', 'IN_PROGRESS.json')
MAXIMO = 64 * 1024
PARCHE_A_MEDIAS = ('A patch is half-applied or half-reverted. Run %s. Do not copy anything over the folder or '
                   'delete it.')
CONTINUAR = 'patch_history\\%s\\CONTINUE.cmd'
SIN_DESTINO = 'CONTINUE.cmd in the patch folder inside patch_history'
VERSION = re.compile(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z')


def revisar(raiz):
    """Sin diario no hace nada. Con diario: ErrorConfig PRE-07 con el texto de la compuerta."""
    ruta = os.path.join(raiz, *DIARIO)
    if not os.path.lexists(ruta):
        return
    raise ErrorConfig('PRE-07', PARCHE_A_MEDIAS % _continuar(ruta))


def _continuar(ruta):
    """patch_history\\<destino>\\CONTINUE.cmd, o el texto sin versión."""
    destino = None
    try:
        with open(ruta, 'rb') as fh:
            datos = fh.read(MAXIMO + 1)
        if len(datos) <= MAXIMO:
            destino = json.loads(datos.decode('utf-8-sig')).get('destino')
    except Exception:   # ilegible, carpeta, JSON inválido o anidado de más, no es un objeto: texto sin versión
        pass
    if isinstance(destino, str) and VERSION.match(destino):
        return CONTINUAR % destino
    return SIN_DESTINO
