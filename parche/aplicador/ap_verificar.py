# -*- coding: utf-8 -*-
"""Paso 1 del aplicador de parches: verifica sin cambiar nada (1.6.1, 161-E1; docs/ARQUITECTURA.md §19).

Versión por huella: el producto (sin config/ ni Python) y python/ y python38/ contra las listas propias del aplicador,
nunca contra la lista del disco (que falte o esté en LF no importa). Escritura en el kit y espacio. Lo que el parche
toca (estado_actual) y el objetivo de aplicar (objetivo_aplicar). 161-E2: la escritura también en historial_parches/
(y su carpeta del destino) si ya existen; REPARAR, guardas, bloqueos y corrida en curso están en ap_reparar y ap_guardas.
"""

import os
import shutil

import ap_codigos as C
from ap_comun import CONFIG_NUESTRO, HISTORIAL, PYTHONS, SUMAS, TMP, ErrorParche, J, producto, sha256, sha256_datos

MB = 1024 * 1024
MARGEN = 20 * MB


def huella_kit(ctx, r):
    """W-08: la huella de un archivo del kit en el paso 1 (None si falta). Uno que otro programa tiene abierto sin
    compartir es PAR-19 (en uso), no «missing» ni PAR-02 con la oferta de REPAIR."""
    try:
        return sha256(J(ctx.kit, r), tomado=True)
    except PermissionError as exc:
        raise ErrorParche('PAR-19', C.TEXTOS['PAR-19'] % (r, type(exc).__name__) + C.SIN_CAMBIOS)


def comparar(ctx):
    """({versión: rutas del producto que no coinciden con ella}, huellas del disco). Una ruta de otra lista que esa
    versión no tiene debe faltar. La lista del disco no cuenta (§3.1)."""
    prods = {v: producto(l) for v, (_, l) in ctx.listas.items()}
    todas = set().union(*prods.values())
    disco = {r: huella_kit(ctx, r) for r in sorted(todas)}
    return {v: sorted(r for r in todas if disco[r] != p.get(r)) for v, p in prods.items()}, disco


def revisar_python(ctx, version):
    """python/ y python38/ contra la lista propia de esa versión (nunca contra la del disco)."""
    lista, malas = ctx.listas[version][1], []
    for c in PYTHONS:
        suyas = [r for r in lista if r.split('/')[0] == c]
        hay = os.path.isdir(J(ctx.kit, c))
        if not suyas:
            estado = 'sin lista' if hay else 'no hay'
        elif not hay:
            estado = 'ausente'
        else:
            estado = 'coincide' if all(sha256(J(ctx.kit, r)) == lista[r] for r in suyas) else 'no coincide'
        ctx.registro.python(c, estado)
        if estado in ('ausente', 'no coincide'):
            malas.append(c + '\\')
    if malas:
        raise ErrorParche('PAR-03', C.TEXTOS['PAR-03'] % ' and '.join(malas))


def verificar_escritura(ctx):
    """La carpeta del kit y, si ya existen, historial_parches/ y su carpeta del destino (EP13: sin permiso, PAR-05)."""
    for carpeta in (ctx.kit, os.path.join(ctx.kit, HISTORIAL), ctx.carpeta):
        if carpeta != ctx.kit and not os.path.isdir(carpeta):
            continue
        prueba = os.path.join(carpeta, '.prueba_escritura' + TMP)
        try:
            with open(prueba, 'wb') as fh:
                fh.write(b'ConfigParser: patch write test\r\n')
            os.remove(prueba)
        except OSError as exc:
            try:
                os.remove(prueba)
            except OSError:
                pass
            raise ErrorParche('PAR-05', C.TEXTOS['PAR-05'] % type(exc).__name__)


def _tamano(ruta):
    try:
        return os.path.getsize(ruta)
    except OSError:
        return 0


def verificar_espacio(ctx, previo, nuevo_obj):
    necesario = MARGEN + sum(_tamano(J(ctx.kit, r)) for r, x in previo.items() if x) + sum(
        _tamano(J(ctx.carga, r)) for r, x in nuevo_obj.items() if x and ctx.carga and r != SUMAS)
    try:
        libre = shutil.disk_usage(ctx.kit).free
    except OSError as exc:
        raise ErrorParche('PAR-05', C.TEXTOS['PAR-05'] % type(exc).__name__)
    if libre < necesario:
        raise ErrorParche('PAR-06', C.TEXTOS['PAR-06'] % (libre // MB, -(-necesario // MB)))


def estado_actual(ctx, base):
    """Lo que el parche toca y cómo está: producto de base y destino, ejemplos y config/README.txt solo si están
    intactos (D69) y la lista del disco. Nunca config/options.ini ni otros archivos del cliente."""
    lb, ld = ctx.listas[base][1], ctx.listas[ctx.destino][1]
    previo = {r: huella_kit(ctx, r) for r in sorted(set(producto(lb)) | set(producto(ld)))}
    for r in sorted(set(lb) | set(ld)):
        if CONFIG_NUESTRO.match(r) and lb.get(r) != ld.get(r):
            actual = huella_kit(ctx, r)
            if actual == lb.get(r):   # intacto (o falta y es nuevo en el destino)
                previo[r] = actual
    previo[SUMAS] = sha256(J(ctx.kit, SUMAS))
    return previo


def objetivo_aplicar(ctx, previo):
    """La lista del destino sobre las rutas que el parche toca (las de estado_previo.json)."""
    datos, ld = ctx.listas[ctx.destino]
    obj = {r: ld.get(r) for r in previo if r != SUMAS}
    obj[SUMAS] = sha256_datos(datos)
    return obj
