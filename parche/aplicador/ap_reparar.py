# -*- coding: utf-8 -*-
"""REPARAR (1.6.1, 161-E2; DISENO_PARCHES_161.md §3.1, EP5 y EP6).

Cuando ninguna versión coincide del todo (APLICAR_PARCHE sin diario), ofrecer():
- guardas: versión declarada más nueva que la destino (PAR-18) y Python del kit alterado (PAR-03, EP18): nunca
  REPARAR;
- lista los archivos del producto que no coinciden con la versión más cercana (rutas nuestras; hasta LISTA en
  consola, todos en el registro) y ofrece REPARAR. Sin la palabra escrita: código 1 sin cambios (PAR-02, o PAR-08 si
  la más cercana es la destino).
  - Producto alterado en la base: sigue igual que EP1; los archivos raros quedan en respaldo/ y en
    estado_previo.json. REVERTIR los repone y avisa (PAR-24, raros()).
  - Destino con diferencias (también si solo difiere la lista del disco): si historial_parches/<destino>/ tiene un
    estado_previo.json válido con su respaldo/ íntegro, se conservan (REVERTIR sigue llevando a la base) y los
    archivos distintos van a aparte/; si no, el estado actual es el previo, sobre la base más nueva que acepta.
No se ofrece sin carga (desde historial_parches/) ni con una versión declarada anterior a todas las bases.
"""

import ap_codigos as C
from ap_comun import SUMAS, ErrorParche, J, clave, leer_previo, producto, sha256, verificar_fuente
from ap_guardas import confirmar, mas_nueva, version_declarada
from ap_llevar import corta
from ap_verificar import revisar_python

LISTA = 10


def listar(ctx, vers, disco, cercana):
    """Las rutas del producto que no coinciden con cercana: el conteo y cada una en el registro, hasta LISTA en
    consola. Si solo difiere la lista del disco, [SHA256SUMS.txt]."""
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
    for i, r in enumerate(distintas):
        ctx.registro.archivo(r, 'ausente' if disco[r] is None else 'no coincide')
        if i < LISTA:
            ctx.decir('  %s: %s' % (r, 'missing' if disco[r] is None else 'does not match'))
    if len(distintas) > LISTA:
        ctx.decir('  (and %d more)' % (len(distintas) - LISTA))
    if not distintas:
        ctx.decir('  %s: %s' % (SUMAS, 'missing' if sha256(J(ctx.kit, SUMAS)) is None else 'does not match'))
        distintas = [SUMAS]
    return distintas


def ofrecer(ctx, vers, disco):
    """(base, previo o None, conservar) para seguir igual que EP1 si el cliente escribe REPARAR; si no, ErrorParche
    sin cambios. previo None: se toma del disco (estado_actual). conservar: estado_previo.json y respaldo/ de una
    aplicación anterior de este parche se quedan como están."""
    ctx.registro.inicio('ninguna')
    mas_nueva(ctx)
    cercana = min(vers, key=lambda v: (len(vers[v]), [-x for x in clave(v)]))
    revisar_python(ctx, cercana)
    distintas = listar(ctx, vers, disco, cercana)
    if cercana == ctx.destino:
        codigo, texto = 'PAR-08', C.TEXTOS['PAR-08'] % (ctx.destino, corta(distintas))
        oferta = C.OFRECE_DESTINO % (ctx.destino, len(distintas), ctx.destino)
    else:
        codigo, texto = 'PAR-02', C.TEXTOS['PAR-02'] % (cercana, corta(distintas))
        oferta = C.OFRECE_BASE % (cercana, len(distintas), ctx.destino, ctx.destino)
    declarada = version_declarada(ctx.kit)
    if ctx.carga is None or not ctx.bases or (declarada and clave(declarada) < clave(ctx.bases[0])):
        raise ErrorParche(codigo, texto)
    if not confirmar(ctx, 'REPARAR', oferta, C.PALABRA_REPARAR):
        raise ErrorParche(codigo, texto + C.OTRA_VEZ)
    ctx.fin_aplicar, ctx.instalada = 'reparado', cercana
    if cercana != ctx.destino:
        return cercana, None, False
    leido = leer_previo(ctx.carpeta, ctx.destino, ctx.bases, ctx.permitidas)
    if leido and not verificar_fuente(leido[1], J(ctx.carpeta, 'respaldo')):
        return leido[0], leido[1], True
    return ctx.bases[-1], None, False


def raros(ctx, previo):
    """§3.1: cuántos archivos del producto de estado_previo.json no coincidían con su base (copia reparada)."""
    pb = producto(ctx.listas[ctx.base][1])
    return sum(1 for r, x in previo.items() if r != SUMAS and r.split('/')[0] != 'config' and x != pb.get(r))
