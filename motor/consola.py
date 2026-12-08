# -*- coding: utf-8 -*-
"""Copia de la consola en local_only/consola.txt (1.6.0, D47).

1.6.1 (161-C): sale de orquestador.py sin cambiar su comportamiento, para que el orquestador quepa en 25.600 bytes
con los ganchos de la traza técnica (traza.py).
"""

import os
import sys

from . import netcap_parser as netcap

CONSOLA = 'consola.txt'
CONSOLA_ERROR = 'Aviso: no se pudo guardar local_only/%s (%%s).' % CONSOLA


class _Duplicado(object):
    """D47: flujo de consola que además guarda lo escrito. Lo demás (encoding, isatty, flush...) es del original."""

    def __init__(self, flujo, texto):
        self._flujo = flujo
        self._texto = texto

    def write(self, s):
        self._texto.append(s)
        return self._flujo.write(s)

    def __getattr__(self, nombre):
        return getattr(self._flujo, nombre)


class Consola(object):
    """D47: duplica sys.stdout y sys.stderr desde que se crea; terminar() los restaura y, si la carpeta de la corrida
    existe (la fija orquestador._ejecutar), escribe todo lo impreso en local_only/consola.txt. La consola no cambia."""

    def __init__(self):
        self.texto = []
        self.carpeta = None
        self._originales = (sys.stdout, sys.stderr)
        if sys.stdout is not None:
            sys.stdout = _Duplicado(sys.stdout, self.texto)
        if sys.stderr is not None:
            sys.stderr = _Duplicado(sys.stderr, self.texto)

    def terminar(self):
        sys.stdout, sys.stderr = self._originales
        if not self.carpeta or not os.path.isdir(netcap.fs_path(self.carpeta)):
            return   # código 1 antes de crear la carpeta de la corrida: no hay dónde
        try:
            local = os.path.join(self.carpeta, 'local_only')
            if not os.path.isdir(netcap.fs_path(local)):
                os.makedirs(netcap.fs_path(local))
            with open(netcap.fs_path(os.path.join(local, CONSOLA)), 'w', encoding='utf-8', errors='replace',
                      newline='') as fh:
                fh.write(''.join(self.texto))
        except Exception as exc:   # lo que falla a medias no tumba el resto: aviso de texto fijo
            print(CONSOLA_ERROR % type(exc).__name__, file=sys.stderr)
