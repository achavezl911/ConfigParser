#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ConfigParser: procesa lo que hay en entrada/ y deja el paquete en salida/<fecha_hora>/export.zip.

Uso: procesar.cmd (Windows) o sh procesar.sh (Linux), que buscan Python (D43); con Python 3.8 o posterior también
python procesar.py. Sin banderas; los ajustes opcionales van en config/ (ver config/LEEME.txt).
"""

import os
import sys

# Escribe solo en salida/: sin cachés de Python (__pycache__) junto al producto.
sys.dont_write_bytecode = True


def _pausa():
    try:
        if sys.stdin is not None and sys.stdout is not None and sys.stdin.isatty() and sys.stdout.isatty():
            input('Presione Enter para cerrar...')
    except (EOFError, KeyboardInterrupt, OSError, ValueError):
        pass


if __name__ == '__main__':
    if sys.version_info < (3, 8):
        print('ConfigParser requiere Python 3.8 o posterior (versión actual: %s). Ejecute procesar.cmd del kit '
              'completo (trae Python en la carpeta python) o defina CONFIGPARSER_PYTHON con la ruta de un Python 3.8 '
              'o posterior.' % sys.version.split()[0])
        _pausa()
        sys.exit(1)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from motor import orquestador
    sys.exit(orquestador.main(os.path.dirname(os.path.abspath(__file__))))
