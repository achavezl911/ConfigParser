#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aplicador de parches de ConfigParser: punto de entrada (1.6.1, 161-E1; DISENO_PARCHES_161.md §3).

Lo corren APLICAR_PARCHE.cmd, CONTINUAR.cmd y REVERTIR.cmd (o sus .sh) con el Python del kit:
    python aplicador/aplicar.py aplicar|continuar|revertir [--kit <carpeta del kit>]
Sin --kit, el kit es la carpeta que contiene la del parche (desde historial_parches/<destino>/, dos niveles arriba).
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
USO = 'Uso: aplicar.py aplicar|continuar|revertir [--kit <carpeta del kit>]'


def _pausa():
    try:
        if sys.stdin is not None and sys.stdout is not None and sys.stdin.isatty() and sys.stdout.isatty():
            input('Presione Enter para cerrar...')
    except (EOFError, KeyboardInterrupt, OSError, ValueError):
        pass


if sys.version_info < (3, 8) and __name__ == '__main__':
    print('El parche de ConfigParser requiere Python 3.8 o posterior (versión actual: %s). Ejecute '
          'APLICAR_PARCHE.cmd, que usa el Python del kit.' % sys.version.split()[0])
    _pausa()
    sys.exit(1)

try:
    import ap_secuencia
except Exception:   # aplicador incompleto o dañado: nunca una traza
    if __name__ != '__main__':
        raise
    print('ERROR [PAR-07]: el aplicador del parche está incompleto o dañado. No se hizo nada en esta ejecución; '
          'vuelva a extraer el zip del parche.')
    _pausa()
    sys.exit(1)


def kit_por_omision(casa):
    """La carpeta que contiene la del parche; desde historial_parches/<destino>/, la de dos niveles arriba."""
    arriba = os.path.dirname(casa)
    return os.path.dirname(arriba) if os.path.basename(arriba) == 'historial_parches' else arriba


def main(argv=None, casa=None, decir=None):
    """casa: la carpeta del parche (o historial_parches/<destino>/), la que tiene aplicador/ y listas/."""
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
        return ap_secuencia.correr(args[0], kit, casa, decir)
    except Exception:   # la última red: correr() ya no deja pasar ninguna
        print('ERROR [PAR-16]: el aplicador se detuvo (error interno).')
        return 1


if __name__ == '__main__':
    codigo = main()
    if codigo != 0:
        _pausa()
    sys.exit(codigo)
