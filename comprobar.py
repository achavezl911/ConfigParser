#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ConfigParser: comprueba que este equipo puede procesar (1.6.0, D44), sin leer entrada/.

Hace la verificación previa (copia íntegra, escritura y espacio) y una corrida completa con una captura sintética en
salida/comprobacion_<fecha_hora>/ (paquete en resultado/). Termina con «LISTO: este equipo puede procesar.» y código
0, o con el error y su código. Uso: comprobar.cmd (Windows) o sh comprobar.sh (Linux); con Python 3.8 o posterior
también python comprobar.py.
"""

import os
import sys

# Escribe solo en salida/: sin cachés de Python (__pycache__) junto al producto.
sys.dont_write_bytecode = True

# El texto de PRE-01 (motor/previa.py, COPIA_DANADA % 'motor'): aquí motor/ puede no importarse.
COPIA_DANADA = ('The ConfigParser copy is incomplete or damaged (motor). Do not copy anything over the folder or '
                'delete it: you would lose your configuration. Run diagnostico.cmd and follow the field guide, '
                'section "Reinstall without losing data".')
# W-05: la frase de ruta larga de motor/previa.py (RUTA_LARGA y RUTA_LARGA_TEXTO): desde unos 212 caracteres de carpeta,
# motor/ no se puede importar en Windows y esta es la única PRE-01 que se ve
RUTA_LARGA = 190
RUTA_LARGA_TEXTO = (' The ConfigParser folder path has %d characters and Windows cannot handle it: move the whole '
                    'folder to a short path, for example C:\\ConfigParser\\, and run again.')


def _pausa():
    try:
        if sys.stdin is not None and sys.stdout is not None and sys.stdin.isatty() and sys.stdout.isatty():
            input('Press Enter to close...')
    except (EOFError, KeyboardInterrupt, OSError, ValueError):
        pass


if __name__ == '__main__':
    if sys.version_info < (3, 8):
        print('ConfigParser needs Python 3.8 or later (current version: %s). Run comprobar.cmd from the full kit (it '
              'has Python in the python folder) or set CONFIGPARSER_PYTHON to the path of a Python 3.8 or later.'
              % sys.version.split()[0])
        _pausa()
        sys.exit(1)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    try:
        from motor import orquestador
    except Exception:   # AUD-08: un módulo de motor/ falta o está dañado; nunca una traza ni una ruta
        n = len(os.path.dirname(os.path.abspath(__file__)))
        print('ERROR [PRE-01]: ' + COPIA_DANADA + (RUTA_LARGA_TEXTO % n if os.name == 'nt' and n > RUTA_LARGA else ''),
              file=sys.stderr)
        _pausa()
        sys.exit(1)
    sys.exit(orquestador.comprobar(os.path.dirname(os.path.abspath(__file__))))
