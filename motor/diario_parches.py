# -*- coding: utf-8 -*-
"""La previa mira el diario de parches (1.6.1, 161-B; DISENO_PARCHES_161.md D73).

Si existe historial_parches/EN_CURSO.json (lo escribe el aplicador de parches mientras aplica o revierte), procesar y
comprobar terminan con código 1 y el texto de la compuerta, antes de leer config/ y de comprobar la copia: con un
parche a medias el cliente no debe ver «copia dañada». Solo se lee la clave "destino" (64 KB como máximo, versión
d.d.d); si el diario no se puede leer o no es válido, el texto nombra la carpeta del parche sin versión.
"""

import json
import os
import re

from .previa import ErrorConfig

DIARIO = ('historial_parches', 'EN_CURSO.json')
MAXIMO = 64 * 1024
PARCHE_A_MEDIAS = ('Hay un parche a medio aplicar o a medio revertir. Ejecute %s. No copie nada encima ni borre la '
                   'carpeta')
CONTINUAR = 'historial_parches\\%s\\CONTINUAR.cmd'
SIN_DESTINO = 'CONTINUAR.cmd en la carpeta del parche dentro de historial_parches'
VERSION = re.compile(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z')


def revisar(raiz):
    """Sin diario no hace nada. Con diario: ErrorConfig PRE-07 con el texto de la compuerta."""
    ruta = os.path.join(raiz, *DIARIO)
    if not os.path.lexists(ruta):
        return
    raise ErrorConfig('PRE-07', PARCHE_A_MEDIAS % _continuar(ruta))


def _continuar(ruta):
    """historial_parches\\<destino>\\CONTINUAR.cmd, o el texto sin versión."""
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
