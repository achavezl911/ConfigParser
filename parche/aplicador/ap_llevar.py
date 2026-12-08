# -*- coding: utf-8 -*-
"""El motor del aplicador: llevar_a(objetivo, fuente), pasos 4 a 9 de la secuencia (1.6.1, 161-E1; D71, D72, §3).

Aplicar: objetivo = la lista del destino (sobre las rutas de estado_previo.json) y fuente = nuevo/. Revertir:
objetivo = estado_previo.json y fuente = respaldo/. Al empezar cada paso se reescribe el diario (sentido, paso y
huella del objetivo); un corte se reanuda desde el paso anotado, porque cada paso se puede repetir.

  4  retira la lista del disco (al aplicar ya está en respaldo/)
  5  compuerta en cada punto de entrada, de uno en uno
  6  reemplaza, agrega y quita archivos del producto; uno «otro» (ni del origen ni del objetivo) se guarda aparte
  7  verifica el producto contra el objetivo, con la compuerta puesta (FallaVerificacion si no coincide)
  8  puntos de entrada reales del objetivo, verificados uno por uno; quita los que el objetivo no tiene
  9  instala la lista del objetivo, si la tenía: es la última escritura sobre el producto
Cada archivo de la fuente se verifica por huella al leerlo (FuenteDanada si no coincide, EP4).
"""

from ap_comun import (PUNTOS, SUMAS, J, copiar_verificado, escribir, escribir_diario, gancho, huella, leer, quitar,
                      quitar_vacias, sha256)


class FallaVerificacion(Exception):
    """El paso 7 (o el 8) encontró archivos que no coinciden con el objetivo."""

    def __init__(self, rutas):
        Exception.__init__(self, corta(rutas))
        self.rutas = rutas


def corta(rutas):
    """Hasta tres rutas y cuántas más, para la consola."""
    return ', '.join(rutas[:3]) + (' y %d más' % (len(rutas) - 3) if len(rutas) > 3 else '')


def _aparte(ctx, rel, actual, origen, objetivo):
    """Un archivo «otro» se guarda en historial_parches/<destino>/aparte/ antes de reemplazarlo (§3.3)."""
    if actual is None or actual in (origen.get(rel), objetivo.get(rel), ctx.h_compuerta):
        return
    escribir(J(ctx.carpeta, 'aparte/' + rel), leer(J(ctx.kit, rel)))
    ctx.registro.archivo(rel, 'guardado aparte')


def llevar_a(ctx, sentido, objetivo, origen, fuente, desde=4):
    """Lleva el producto al objetivo desde el paso desde (4 a 9). objetivo y origen: {ruta: huella o None}."""
    kit, reg = ctx.kit, ctx.registro
    h_obj = huella(objetivo)
    puntos = [p for p in PUNTOS if p in objetivo]
    resto = sorted(r for r in objetivo if r not in PUNTOS and r != SUMAS)

    def empezar(n):
        escribir_diario(kit, ctx.base, ctx.destino, sentido, n, h_obj)
        ctx.paso = n
        reg.en_paso(n, 'inicio')
        gancho(sentido, 'paso%d' % n)

    if desde <= 4:
        empezar(4)
        quitar(J(kit, SUMAS))
        reg.en_paso(4, 'hecho')
    if desde <= 5:
        empezar(5)
        for p in puntos:
            actual = sha256(J(kit, p))
            if actual != ctx.h_compuerta:
                _aparte(ctx, p, actual, origen, objetivo)
                escribir(J(kit, p), ctx.compuerta)
                gancho(sentido, 'paso5:' + p)
        reg.en_paso(5, 'hecho')
    if desde <= 6:
        empezar(6)
        for r in resto:
            x, actual = objetivo[r], sha256(J(kit, r))
            if actual == x:
                continue
            _aparte(ctx, r, actual, origen, objetivo)
            if x is None:
                quitar(J(kit, r))
                quitar_vacias(kit, r)
                reg.archivo(r, 'quitado')
            else:
                copiar_verificado(J(fuente, r), J(kit, r), x, r.endswith('.sh'))
                reg.archivo(r, 'agregado' if actual is None else 'reemplazado')
            gancho(sentido, 'paso6:' + r)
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
                quitar(J(kit, p))
                reg.archivo(p, 'quitado')
            else:
                if sha256(J(kit, p)) != x:
                    copiar_verificado(J(fuente, p), J(kit, p), x)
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
            quitar(J(kit, SUMAS))
        elif sha256(J(kit, SUMAS)) != x:
            copiar_verificado(J(fuente, SUMAS), J(kit, SUMAS), x)
        reg.en_paso(9, 'hecho')
