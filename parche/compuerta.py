#!/usr/bin/env python3
# -*- coding: ascii -*-
"""ConfigParser: compuerta de parche (1.6.1, 161-E1; DISENO_PARCHES_161.md, seccion 3).

Plantilla. El aplicador de parches la copia en lugar de cada punto de entrada (procesar.py, comprobar.py) mientras
aplica o revierte, con la marca de version cambiada por la version destino. ASCII puro, sin importar nada del kit
(ni motor), sin cache de Python, sin traza, la misma pausa de procesar.py y codigo 1.
"""

import sys

sys.dont_write_bytecode = True

TEXTO = ('ERROR [PRE-07]: Hay un parche a medio aplicar o a medio revertir. Ejecute '
         'historial_parches\\<destino>\\CONTINUAR.cmd. No copie nada encima ni borre la carpeta.')


def _pausa():
    try:
        if sys.stdin is not None and sys.stdout is not None and sys.stdin.isatty() and sys.stdout.isatty():
            input('Presione Enter para cerrar...')
    except (EOFError, KeyboardInterrupt, OSError, ValueError):
        pass


if __name__ == '__main__':
    try:
        print(TEXTO)
    except Exception:
        pass
    _pausa()
    sys.exit(1)
