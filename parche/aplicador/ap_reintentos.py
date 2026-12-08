# -*- coding: utf-8 -*-
"""Reintentos de escritura después del paso 1 (1.6.1, 161-E2; DISENO_PARCHES_161.md D70 y §3, EP8).

Un archivo del producto que no se deja escribir, reemplazar o quitar en los pasos 4 a 9 (antivirus, indexador, un
editor) se reintenta INTENTOS veces con PAUSA segundos entre una y otra; cada reintento queda en el registro («paso N
· reintento»). Si sigue fallando, Bloqueado: la secuencia se detiene en el estado terminal de §3 (la compuerta en los
pasos 5 a 7; en el 8 y el 9, los puntos de entrada reales del objetivo ya verificado, sin lista) y el diario dice cómo
seguir. Es el único módulo del aplicador que importa time (excepción declarada en tests/test_modulos.py: «pausa
entre reintentos»). DORMIR y PAUSA se cambian en las pruebas.

Gancho de pruebas: punto 'intento:<ruta>' antes de cada intento (una prueba simula el bloqueo con PermissionError).
"""

import time

from ap_comun import gancho

INTENTOS = 5
PAUSA = 2.0
DORMIR = time.sleep


class Bloqueado(Exception):
    """Un archivo siguió bloqueado después de INTENTOS intentos. causa: la última OSError."""

    def __init__(self, rel, causa):
        Exception.__init__(self, rel)
        self.rel = rel
        self.causa = causa


def reintentar(ctx, sentido, rel, accion):
    """accion() con reintentos ante OSError. Una FuenteDanada (no es OSError) pasa sin reintentar."""
    for intento in range(1, INTENTOS + 1):
        try:
            gancho(sentido, 'intento:' + rel)
            return accion()
        except OSError as exc:
            if intento == INTENTOS:
                raise Bloqueado(rel, exc)
            ctx.registro.en_paso(ctx.paso, 'reintento')
            DORMIR(PAUSA)
