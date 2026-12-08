# -*- coding: utf-8 -*-
"""Paso 1 del aplicador de parches: verifica sin cambiar nada (1.6.1, 161-E1; DISENO_PARCHES_161.md §3 y §3.1).

Versión por huella: el producto (sin config/ ni Python) y python/ y python38/ contra las listas propias del aplicador,
nunca contra la lista del disco (que falte o esté en LF no importa). Escritura en el kit y espacio. Lo que el parche
toca (estado_actual) y el objetivo de aplicar (objetivo_aplicar). 161-E2 agrega REPARAR, la corrida en curso, los
archivos bloqueados y las guardas de versión más nueva.
"""

import os
import shutil

import ap_codigos as C
from ap_comun import (CONFIG_NUESTRO, PYTHONS, SUMAS, TMP, ErrorParche, J, clave, producto, sha256, sha256_datos)
from ap_llevar import corta

MB = 1024 * 1024
MARGEN = 20 * MB


def comparar(ctx):
    """({versión: rutas del producto que no coinciden con ella}, huellas del disco). Una ruta de otra lista que esa
    versión no tiene debe faltar. La lista del disco no cuenta (§3.1)."""
    prods = {v: producto(l) for v, (_, l) in ctx.listas.items()}
    todas = set().union(*prods.values())
    disco = {r: sha256(J(ctx.kit, r)) for r in todas}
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
        raise ErrorParche('PAR-03', C.TEXTOS['PAR-03'] % ' y '.join(malas))


def rechazar(ctx, vers, disco):
    """Ninguna versión coincide: cuenta, lista las rutas y código 1 sin cambios (REPARAR llega en 161-E2)."""
    cercana = min(vers, key=lambda v: (len(vers[v]), [-x for x in clave(v)]))
    pd = producto(ctx.listas[ctx.destino][1])
    base = min(ctx.bases, key=lambda v: len(vers[v])) if ctx.bases else None
    pb = producto(ctx.listas[base][1]) if base else {}
    pc = producto(ctx.listas[cercana][1])
    cuenta = [0, 0, 0, 0]
    for r, h in disco.items():
        if h is None:
            cuenta[2] += r in pc
        else:
            cuenta[0 if h != pd.get(r) and h == pb.get(r) else 1 if h == pd.get(r) else 3] += 1
    ctx.registro.conteo(*cuenta)
    distintas = vers[cercana]
    for r in distintas:
        ctx.registro.archivo(r, 'ausente' if disco[r] is None else 'no coincide')
        if distintas.index(r) < 10:
            ctx.decir('  %s: %s' % (r, 'falta' if disco[r] is None else 'no coincide'))
    if cercana == ctx.destino:
        raise ErrorParche('PAR-08', C.TEXTOS['PAR-08'] % (ctx.destino, corta(distintas)))
    raise ErrorParche('PAR-02', C.TEXTOS['PAR-02'] % (cercana, corta(distintas)))


def verificar_escritura(ctx):
    prueba = os.path.join(ctx.kit, '.prueba_escritura' + TMP)
    try:
        with open(prueba, 'wb') as fh:
            fh.write(b'ConfigParser: prueba de escritura del parche\r\n')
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
    """Lo que el parche toca y cómo está: producto de base y destino, ejemplos y config/LEEME.txt solo si están
    intactos (D69) y la lista del disco. Nunca config/opciones.ini ni otros archivos del cliente."""
    lb, ld = ctx.listas[base][1], ctx.listas[ctx.destino][1]
    previo = {r: sha256(J(ctx.kit, r)) for r in set(producto(lb)) | set(producto(ld))}
    for r in sorted(set(lb) | set(ld)):
        if CONFIG_NUESTRO.match(r) and lb.get(r) != ld.get(r):
            actual = sha256(J(ctx.kit, r))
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
