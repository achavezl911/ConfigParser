# -*- coding: utf-8 -*-
"""El motor del aplicador: llevar_a(objetivo, fuente), pasos 4 a 9 de la secuencia (1.6.1, 161-E1; D71, D72, §3).

Aplicar: objetivo = la lista del destino (sobre las rutas de previous_state.json) y fuente = new/. Revertir:
objetivo = previous_state.json y fuente = backup/. Al empezar cada paso se reescribe el diario (sentido, paso y
huella del objetivo); un corte se reanuda desde el paso anotado, porque cada paso se puede repetir.

  4  retira la lista del disco (al aplicar ya está en backup/)
  5  compuerta en cada punto de entrada, de uno en uno
  6  reemplaza, agrega y quita archivos del producto; uno «otro» (ni del origen ni del objetivo) se guarda aparte
  7  verifica el producto contra el objetivo, con la compuerta puesta (FallaVerificacion si no coincide)
  8  puntos de entrada reales del objetivo, verificados uno por uno; quita los que el objetivo no tiene
  9  instala la lista del objetivo, si la tenía: es la última escritura sobre el producto
Cada archivo de la fuente se verifica por huella al leerlo (FuenteDanada si no coincide, EP4). 161-E2: cada
escritura sobre el producto se reintenta (ap_reintentos; Bloqueado si sigue fallando) y los .sh del objetivo quedan
ejecutables (EP14).
"""

from ap_comun import (APARTE, PUNTOS, SUMAS, J, copiar_verificado, ejecutable, escribir, gancho, huella, leer, quitar,
                      quitar_vacias, sha256)
from ap_reintentos import diario, reintentar


class FallaVerificacion(Exception):
    """El paso 7 (o el 8) encontró archivos que no coinciden con el objetivo."""

    def __init__(self, rutas):
        Exception.__init__(self, corta(rutas))
        self.rutas = rutas


def corta(rutas):
    """Hasta tres rutas y cuántas más, para la consola."""
    return ', '.join(rutas[:3]) + (' and %d more' % (len(rutas) - 3) if len(rutas) > 3 else '')


def _aparte(ctx, rel, actual, origen, objetivo):
    """Un archivo «otro» se guarda en patch_history/<destino>/set_aside/ antes de reemplazarlo (§3.3)."""
    if actual is None or actual in (origen.get(rel), objetivo.get(rel), ctx.h_compuerta):
        return
    escribir(J(ctx.carpeta, APARTE + '/' + rel), leer(J(ctx.kit, rel)))
    ctx.registro.archivo(rel, 'guardado aparte')


def llevar_a(ctx, sentido, objetivo, origen, fuente, desde=4):
    """Lleva el producto al objetivo desde el paso desde (4 a 9). objetivo y origen: {ruta: huella o None}."""
    kit, reg = ctx.kit, ctx.registro
    h_obj = huella(objetivo)
    puntos = [p for p in PUNTOS if p in objetivo]
    resto = sorted(r for r in objetivo if r not in PUNTOS and r != SUMAS)

    def empezar(n):
        diario(ctx, sentido, n, h_obj)   # AUD-02: con reintentos; Bloqueado deja el diario en el paso anterior
        reg.en_paso(n, 'inicio')
        gancho(sentido, 'paso%d' % n)

    def con_reintentos(rel, accion, *args):
        return reintentar(ctx, sentido, rel, lambda: accion(*args))

    if desde <= 4:
        empezar(4)
        con_reintentos(SUMAS, quitar, J(kit, SUMAS))
        reg.en_paso(4, 'hecho')
    if desde <= 5:
        empezar(5)
        for p in puntos:
            actual = sha256(J(kit, p))
            if actual != ctx.h_compuerta:
                con_reintentos(p, _aparte, ctx, p, actual, origen, objetivo)
                con_reintentos(p, escribir, J(kit, p), ctx.compuerta)
                gancho(sentido, 'paso5:' + p)
        reg.en_paso(5, 'hecho')
    if desde <= 6:
        empezar(6)
        for r in resto:
            x, actual = objetivo[r], sha256(J(kit, r))
            if actual == x:
                continue
            con_reintentos(r, _aparte, ctx, r, actual, origen, objetivo)
            if x is None:
                con_reintentos(r, quitar, J(kit, r))
                quitar_vacias(kit, r)
                reg.archivo(r, 'quitado')
            else:
                con_reintentos(r, copiar_verificado, J(fuente, r), J(kit, r), x, r.endswith('.sh'))
                reg.archivo(r, 'agregado' if actual is None else 'reemplazado')
            gancho(sentido, 'paso6:' + r)
        for r in resto:   # EP14: también los .sh que no cambian (una copia extraída sin el bit)
            if r.endswith('.sh') and objetivo[r]:
                ejecutable(J(kit, r))
        reg.en_paso(6, 'hecho')
    if desde <= 7:
        empezar(7)
        malas = [r for r in resto if sha256(J(kit, r)) != objetivo[r]]
        for r in malas:
            reg.archivo(r, 'no coincide')
        if malas:
            reg.en_paso(7, 'falla')
            raise FallaVerificacion(malas)
        reg.en_paso(7, 'hecho')
    if desde <= 8:
        empezar(8)
        for p in puntos:
            x = objetivo[p]
            if x is None:
                con_reintentos(p, quitar, J(kit, p))
                reg.archivo(p, 'quitado')
            else:
                if sha256(J(kit, p)) != x:
                    con_reintentos(p, copiar_verificado, J(fuente, p), J(kit, p), x)
                if sha256(J(kit, p)) != x:
                    reg.en_paso(8, 'falla')
                    raise FallaVerificacion([p])
                reg.archivo(p, 'verificado')
            gancho(sentido, 'paso8:' + p)
        reg.en_paso(8, 'hecho')
        gancho(sentido, 'entre8y9')
    if desde <= 9:
        empezar(9)
        x = objetivo[SUMAS]
        if x is None:
            con_reintentos(SUMAS, quitar, J(kit, SUMAS))
        elif sha256(J(kit, SUMAS)) != x:
            con_reintentos(SUMAS, copiar_verificado, J(fuente, SUMAS), J(kit, SUMAS), x)
        reg.en_paso(9, 'hecho')
