#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aplicador de parches de ConfigParser: punto de entrada (1.6.1, 161-E1 y 161-E2; docs/ARQUITECTURA.md §19, D68).

Lo corren APLICAR_PARCHE.cmd, CONTINUAR.cmd y REVERTIR.cmd (o sus .sh) con el Python del kit:
    python aplicador/aplicar.py aplicar|continuar|revertir [--kit <carpeta del kit>]
Sin --kit, busca el kit (process.py, o procesar.py en la 1.6.0, y motor/) subiendo hasta 3 niveles desde la carpeta
del parche: «Extraer aquí» (kit/<parche>/), «Extraer todo» (kit/<parche>/<parche>/) y historial_parches/<destino>/.
Sin kit arriba (el zip abierto en una carpeta temporal): PAR-01, extraer el zip dentro de la carpeta del kit, sin
escribir nada.
Salida 0: aplicado, revertido o ya aplicado; 1: sin cambios o compuerta activa. Nunca una traza (garantía 5).
Importa solo sus módulos hermanos, por nombre: nunca motor/ ni nada de la raíz del kit, que reemplaza mientras corre.
"""

import os
import sys

sys.dont_write_bytecode = True
AQUI = os.path.dirname(os.path.abspath(__file__))
if AQUI not in sys.path:
    sys.path.insert(0, AQUI)   # con el Python incrustado del kit (._pth) la carpeta del guion no está
ACCIONES = ('aplicar', 'continuar', 'revertir')
USO = 'Usage: aplicar.py aplicar|continuar|revertir [--kit <kit folder>]'


def _pausa():
    try:
        if sys.stdin is not None and sys.stdout is not None and sys.stdin.isatty() and sys.stdout.isatty():
            input('Press Enter to close...')
    except (EOFError, KeyboardInterrupt, OSError, ValueError):
        pass


if sys.version_info < (3, 8) and __name__ == '__main__':
    print('The ConfigParser patch needs Python 3.8 or later (current version: %s). Run APLICAR_PARCHE.cmd, '
          'which uses the kit Python.' % sys.version.split()[0])
    _pausa()
    sys.exit(1)

try:
    import ap_secuencia
except Exception:   # aplicador incompleto o dañado: nunca una traza
    if __name__ != '__main__':
        raise
    print('ERROR [PAR-07]: The patch tool is incomplete or damaged. Extract the patch zip again. Nothing was '
          'changed.')
    _pausa()
    sys.exit(1)


NIVELES = 3
KIT = ('process.py', 'procesar.py')   # EN-P1: 1.6.1 en adelante y 1.6.0 (como ap_comun.KIT)


def es_kit(carpeta):
    return (any(os.path.isfile(os.path.join(carpeta, g)) for g in KIT)
            and os.path.isdir(os.path.join(carpeta, 'motor')))


def kit_por_omision(casa):
    """La primera carpeta con el kit subiendo hasta NIVELES desde casa; si no hay, la de arriba (da PAR-01)."""
    carpeta = casa
    for _ in range(NIVELES):
        carpeta = os.path.dirname(carpeta)
        if es_kit(carpeta):
            return carpeta
    return os.path.dirname(casa)


def main(argv=None, casa=None, decir=None, preguntar=None):
    """casa: la carpeta del parche (o historial_parches/<destino>/), la que tiene aplicador/ y listas/.
    preguntar: la confirmación escrita (la consola si es None; las pruebas la inyectan)."""
    args = sys.argv[1:] if argv is None else list(argv)
    casa = os.path.abspath(casa or os.path.dirname(AQUI))
    kit = None
    if len(args) == 3 and args[1] == '--kit' and args[2]:
        kit = args[2]
    elif len(args) == 1:
        kit = kit_por_omision(casa)
    if not args or args[0] not in ACCIONES or kit is None:
        (decir or print)(USO)
        return 1
    try:
        return ap_secuencia.correr(args[0], kit, casa, decir, preguntar)
    except Exception:   # la última red: correr() ya no deja pasar ninguna
        print('ERROR [PAR-16]: The patch tool stopped (internal error).')
        return 1


if __name__ == '__main__':
    codigo = main()
    if codigo != 0:
        _pausa()
    sys.exit(codigo)
