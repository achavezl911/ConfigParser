# -*- coding: utf-8 -*-
"""La secuencia del aplicador de parches (1.6.1, 161-E1; docs/ARQUITECTURA.md §19).

Pasos 1 (verifica sin cambiar nada), 2 (new/, backup/ y previous_state.json, verificados), 3 (herramientas y
diario) y 10 (cierre); los pasos 4 a 9 son ap_llevar.llevar_a(objetivo, fuente). Acciones:
  aplicar    APPLY_PATCH: con un diario de este parche, reanuda según su sentido.
  continuar  CONTINUE: termina lo que dice el diario.
  revertir   REVERT: guarda de inicio de §3.3 (sin diario, solo si el producto es el destino); con el diario en
             sentido «aplicar», cambia el sentido y sigue.
161-E2: REPARAR (ap_reparar), guardas de versión más nueva, archivos bloqueados y corrida en curso en el paso 1
(ap_guardas), reintentos y estado terminal después del paso 1 (ap_reintentos), ruta de red y ruta larga; el kit lo
busca aplicar.py (hasta 3 niveles arriba).

Carpeta del parche (la arma 161-F; las pruebas, en un temporal):
  APPLY_PATCH.cmd, apply_patch.sh   lanzadores (eligen la acción y el kit por su nombre)
  applier/                                estos módulos, aplicar.py y compuerta.py (plantilla con <destino>)
  lists/<versión>.txt                     el SHA256SUMS.txt completo (producto, Python y config/) de cada versión que
                                          acepta como base y del destino, que es la más nueva
  payload/                                el producto destino completo, sin Python ni SHA256SUMS.txt
patch_history/<destino>/ (paso 3) tiene la misma forma, con CONTINUE.cmd, REVERT.cmd, continue.sh y
revert.sh (copias de los lanzadores), new/ en lugar de payload/, backup/, previous_state.json y set_aside/.
Nunca escribe en output/, input/ ni en los archivos del cliente en config/ (D69).
"""

import os

import ap_codigos as C
import ap_guardas as G
import ap_reparar as REP
from ap_comun import (APLICADOR, CARGA, CONFIG_NUESTRO, HISTORIAL, KIT, LEEME, LISTAS, NUEVO, PARCHE, PREVIO, PUNTOS,
                      RESPALDO, SUMAS, V3, ErrorParche, FuenteDanada, J, barrer_temporales, borrar_carpeta, clave,
                      copiar_verificado, escribir, escribir_previo, gancho, huella, leer, leer_diario, leer_previo,
                      nombres_160, parsear_lista, producto, quitar, quitar_diario, quitar_tmp_diario, sha256,
                      sha256_datos, verificar_fuente)
from ap_llevar import FallaVerificacion, corta, llevar_a
from ap_plantillas import Registro, nombre_excepcion
from ap_reintentos import INTENTOS, RUTA_DIARIO, Bloqueado, diario, reintentar
from ap_verificar import (comparar, estado_actual, objetivo_aplicar, revisar_python, verificar_escritura,
                          verificar_espacio)

LANZADORES = (('APPLY_PATCH.cmd', ('CONTINUE.cmd', 'REVERT.cmd')),
              ('apply_patch.sh', ('continue.sh', 'revert.sh')))
LEEME_TEXTO = (
    'ConfigParser: a patch is half-applied or half-reverted (version %(d)s).\r\n\r\n'
    'Do not copy anything over the folder or delete it: you would lose your configuration.\r\n\r\n'
    'To finish:  patch_history\\%(d)s\\CONTINUE.cmd\r\n'
    '            (Linux: sh patch_history/%(d)s/continue.sh)\r\n'
    'To go back to the previous version:  patch_history\\%(d)s\\REVERT.cmd\r\n'
    '            (Linux: sh patch_history/%(d)s/revert.sh)\r\n\r\n'
    'If this does not solve it, send the latest patch_history\\apply_<date_time>.txt or read out\r\n'
    'the PAR code shown on the screen.\r\n')


def _decir(texto):
    try:
        print(texto, flush=True)
    except UnicodeEncodeError:
        print(texto.encode('ascii', 'replace').decode('ascii'), flush=True)
    except (OSError, ValueError):
        pass


class Ctx(object):
    """preguntar(texto) -> la respuesta escrita o None (la consola; las pruebas la inyectan)."""

    def __init__(self, kit, casa, accion, decir=None, preguntar=None):
        self.kit_dado, self.accion = kit, accion
        self.kit, self.casa = G.extendida(os.path.abspath(kit)), G.extendida(os.path.abspath(casa))
        self.decir = decir or _decir
        self.preguntar = preguntar or G.preguntar_consola
        self.hist = os.path.join(self.kit, HISTORIAL)
        self.registro = Registro(self.hist)
        self.listas = {}
        self.destino = self.base = self.carga = self.carpeta = self.instalada = self.aviso = None
        self.bases = []
        self.paso = 1
        self.fin_aplicar = 'aplicado'   # 'reparado' con REPARAR


def _sin_prefijo(ruta):
    """Sin el prefijo de ruta extendida: \\\\?\\UNC\\servidor -> \\\\servidor y \\\\?\\C:\\... -> C:\\...."""
    if ruta.startswith('\\\\?\\UNC\\'):
        return '\\\\' + ruta[8:]
    return ruta[4:] if ruta.startswith('\\\\?\\') else ruta


def _misma(a, b, rutas=os.path):
    """AUD-01: sin el prefijo \\\\?\\ (G.extendida lo pone según el largo de cada ruta, y realpath de Windows lo
    conserva si la ruta ya lo traía). rutas: ntpath en las pruebas de Windows."""
    a, b = _sin_prefijo(a), _sin_prefijo(b)
    return rutas.normcase(rutas.realpath(a)) == rutas.normcase(rutas.realpath(b))


def _que(exc):
    """Para la consola: de una FuenteDanada, solo el nombre del archivo (nunca una ruta absoluta)."""
    return os.path.basename(str(exc)) if isinstance(exc, FuenteDanada) else str(exc)


def _danado(que):
    return ErrorParche('PAR-07', C.TEXTOS['PAR-07'] % que)


def cargar(ctx):
    """Ruta de red, kit, listas propias, plantilla de la compuerta y lanzadores; el registro empieza aquí."""
    if G.es_red(ctx.kit_dado) or G.es_red(ctx.kit):
        raise ErrorParche('PAR-23', C.TEXTOS['PAR-23'])
    if not (any(os.path.isfile(os.path.join(ctx.kit, g)) for g in KIT)
            and os.path.isdir(os.path.join(ctx.kit, 'motor'))):
        raise ErrorParche('PAR-01', C.TEXTOS['PAR-01'])
    carpeta = os.path.join(ctx.casa, LISTAS)
    try:
        for n in sorted(os.listdir(carpeta)):
            if n.endswith('.txt') and V3.match(n[:-4]):
                datos = leer(os.path.join(carpeta, n))
                ctx.listas[n[:-4]] = (datos, parsear_lista(datos))
    except (OSError, ValueError):
        raise _danado(LISTAS)
    if not ctx.listas:
        raise _danado(LISTAS)
    versiones = sorted(ctx.listas, key=clave)
    ctx.destino, ctx.bases = versiones[-1], versiones[:-1]
    ctx.carpeta = os.path.join(ctx.hist, ctx.destino)
    ctx.desde_historial = _misma(ctx.casa, ctx.carpeta)
    try:
        plantilla = leer(os.path.join(ctx.casa, APLICADOR, 'compuerta.py'))
        plantilla.decode('ascii')
        if plantilla.count(b'<destino>') != 1:
            raise ValueError('plantilla')
    except (OSError, ValueError):
        raise _danado('compuerta.py')
    ctx.compuerta = plantilla.replace(b'<destino>', ctx.destino.encode('ascii'))
    ctx.h_compuerta = sha256_datos(ctx.compuerta)
    if not ctx.desde_historial:
        for nombre, _ in LANZADORES:
            if not os.path.isfile(os.path.join(ctx.casa, nombre)):
                raise _danado(nombre)
        carga = os.path.join(ctx.casa, CARGA)
        ctx.carga = carga if os.path.isdir(carga) else None
    rutas, ctx.permitidas = set(), {SUMAS}
    for _, lista in ctx.listas.values():
        rutas.update(r for r in lista if r.split('/')[0] != 'config')
        ctx.permitidas.update(r for r in lista if r in producto(lista) or CONFIG_NUESTRO.match(r))
    sentido = 'revertir' if ctx.accion == 'revertir' else 'aplicar'
    ctx.registro.iniciar(_parche(ctx.bases[0] if ctx.bases else ctx.destino, ctx.destino), sentido, rutas)


def _parche(base, destino):
    return PARCHE % (base, destino)


def _base(ctx, base):
    ctx.base = base
    ctx.registro.parche = _parche(base, ctx.destino)


def _previo(ctx, resultado):
    leido = leer_previo(ctx.carpeta, ctx.destino, ctx.bases, ctx.permitidas)
    if leido is None:
        raise ErrorParche('PAR-12', C.TEXTOS['PAR-12'] % PREVIO, resultado)
    return leido


# --- pasos 2, 3 y 10

def preparar_nuevo(ctx, nuevo_obj):
    nuevo = J(ctx.carpeta, NUEVO)
    for r, x in sorted(nuevo_obj.items()):
        if not x or sha256(J(nuevo, r)) == x:
            continue
        if r == SUMAS:
            escribir(J(nuevo, r), ctx.listas[ctx.destino][0])
        else:
            copiar_verificado(J(ctx.carga, r), J(nuevo, r), x)


def preparar(ctx, previo, nuevo_obj, conservar=False):
    """Paso 2 al aplicar: backup/ (lo que el parche toca, tal como estaba), new/ y previous_state.json.
    conservar (REPARAR en el destino): previous_state.json y backup/ de la aplicación anterior se quedan."""
    ctx.paso = 2
    ctx.registro.en_paso(2, 'inicio')
    ctx.decir('Step 2 of 11: backup and new files.')
    gancho('aplicar', 'paso2')
    respaldo, nuevo = J(ctx.carpeta, RESPALDO), J(ctx.carpeta, NUEVO)
    if not conservar:
        quitar(os.path.join(ctx.carpeta, PREVIO))
        borrar_carpeta(respaldo)
    borrar_carpeta(nuevo)
    try:
        for r, x in sorted(previo.items()):
            if x and not conservar:
                copiar_verificado(J(ctx.kit, r), J(respaldo, r), x)
                ctx.registro.archivo(r, 'respaldado')
    except FuenteDanada:
        raise ErrorParche('PAR-12', C.TEXTOS['PAR-12'] % RESPALDO)
    try:
        preparar_nuevo(ctx, nuevo_obj)
    except FuenteDanada:
        raise _danado(CARGA)
    malas = verificar_fuente(previo, respaldo)
    if malas:
        raise ErrorParche('PAR-12', C.TEXTOS['PAR-12'] % malas[0])
    malas = verificar_fuente(nuevo_obj, nuevo)
    if malas:
        raise ErrorParche('PAR-13', C.TEXTOS['PAR-13'] % (malas[0], ctx.destino))
    if not conservar:
        escribir_previo(ctx.carpeta, ctx.base, ctx.destino, previo)
    ctx.registro.en_paso(2, 'hecho')


def _copiar_carpeta(origen, destino, extension):
    borrar_carpeta(destino)
    for n in sorted(os.listdir(origen)):
        if n.endswith(extension) and os.path.isfile(os.path.join(origen, n)):
            datos = leer(os.path.join(origen, n))
            escribir(os.path.join(destino, n), datos)
            if sha256(os.path.join(destino, n)) != sha256_datos(datos):
                raise OSError('copia distinta')


def _bloqueado(ctx, exc):
    """PAR-20 (estado terminal de §3): el diario sigue en su paso y dice cómo seguir."""
    ctx.registro.falla(exc.causa, 'PAR-20')
    return ErrorParche('PAR-20', C.TEXTOS['PAR-20'] % (INTENTOS, exc.rel, ctx.destino, ctx.destino), 'estado terminal')


def herramientas(ctx, sentido, h_obj):
    """Paso 3: aplicador, compuerta, lanzadores, listas, el diario y, al final, PATCH_INCOMPLETE_README.txt (AUD-03:
    sin diario no hay LEEME). Si el diario no se deja escribir, PAR-19 sin cambios en el producto."""
    ctx.paso = 3
    ctx.registro.en_paso(3, 'inicio')
    ctx.decir('Step 3 of 11: tools to continue or revert (patch_history\\%s).' % ctx.destino)
    gancho(sentido, 'paso3')
    if not ctx.desde_historial:
        _copiar_carpeta(os.path.join(ctx.casa, APLICADOR), os.path.join(ctx.carpeta, APLICADOR), '.py')
        _copiar_carpeta(os.path.join(ctx.casa, LISTAS), os.path.join(ctx.carpeta, LISTAS), '.txt')
        for origen, copias in LANZADORES:
            datos = leer(os.path.join(ctx.casa, origen))
            for c in copias:
                escribir(os.path.join(ctx.carpeta, c), datos, c.endswith('.sh'))
    try:
        diario(ctx, sentido, 3, h_obj)
    except Bloqueado as exc:   # no hay diario: el producto no se tocó
        ctx.registro.falla(exc.causa, 'PAR-19')
        raise ErrorParche('PAR-19', C.TEXTOS['PAR-19'] % (exc.rel, type(exc.causa).__name__) + C.SIN_CAMBIOS)
    escribir(os.path.join(ctx.kit, LEEME), (LEEME_TEXTO % {'d': ctx.destino}).encode('ascii'))
    ctx.registro.en_paso(3, 'hecho')


def cierre(ctx, sentido, h_obj, resultado, salida, codigo=None):
    """Paso 10: borra PATCH_INCOMPLETE_README.txt y new/, borra el diario y anota el fin en log.txt. AUD-02: con
    reintentos; un new/ que no se deja borrar se queda (lo limpia el paso 2 de la próxima aplicación y el cierre
    de la próxima reversión) y el cierre sigue."""
    try:
        diario(ctx, sentido, 10, h_obj)
        ctx.registro.en_paso(10, 'inicio')
        ctx.decir('Step 10 of 11: closing.')
        gancho(sentido, 'paso10')
        reintentar(ctx, sentido, LEEME, lambda: quitar(os.path.join(ctx.kit, LEEME)))
        nuevo = J(ctx.carpeta, NUEVO)
        try:
            reintentar(ctx, sentido, '%s/%s/%s' % (HISTORIAL, ctx.destino, NUEVO), lambda: borrar_carpeta(nuevo))
        except Bloqueado as exc:
            ctx.registro.sin_borrar(exc.causa)
        barrer_temporales(ctx.kit, ctx.permitidas | set(PUNTOS) | {LEEME})
        ctx.registro.en_paso(10, 'hecho')
        reintentar(ctx, sentido, RUTA_DIARIO, lambda: quitar_diario(ctx.kit))
    except Bloqueado as exc:
        raise _bloqueado(ctx, exc)
    ctx.registro.fin(resultado, salida, codigo)


# --- pasos 4 a 9 y su fuente

def fuente(ctx, sentido, objetivo, resultado='compuerta activa'):
    """new/ o backup/, verificados por huella antes de usarlos (EP4). Desde la carpeta del parche, new/ se
    rehace con la carga; desde patch_history/ no se puede avanzar con new/ dañado."""
    if sentido == 'aplicar':
        nuevo = J(ctx.carpeta, NUEVO)
        malas = verificar_fuente(objetivo, nuevo)
        if malas and ctx.carga:
            try:
                preparar_nuevo(ctx, objetivo)
            except FuenteDanada:
                pass
            malas = verificar_fuente(objetivo, nuevo)
        if malas:
            raise ErrorParche('PAR-13', C.TEXTOS['PAR-13'] % (corta(malas), ctx.destino), resultado)
        return nuevo
    respaldo = J(ctx.carpeta, RESPALDO)
    malas = verificar_fuente(objetivo, respaldo)
    if malas:
        raise ErrorParche('PAR-12', C.TEXTOS['PAR-12'] % corta(malas), resultado)
    return respaldo


def seguir(ctx, sentido, desde, previo, nuevo_obj):
    """Pasos desde..9 con llevar_a y el cierre. Si la verificación falla al aplicar, el diario cambia de sentido y
    se revierte (PAR-14); si falla al revertir, estado terminal (PAR-15)."""
    objetivo, origen = (nuevo_obj, previo) if sentido == 'aplicar' else (previo, nuevo_obj)
    ctx.registro.sentido = sentido
    if desde <= 9:
        origen_fuente = fuente(ctx, sentido, objetivo)
        ctx.decir('Steps %d to 9 of 11: changing the program files. Do not close this window.' % desde)
        try:
            llevar_a(ctx, sentido, objetivo, origen, origen_fuente, desde)
        except FuenteDanada as exc:
            if sentido == 'aplicar':
                raise ErrorParche('PAR-13', C.TEXTOS['PAR-13'] % (_que(exc), ctx.destino), 'compuerta activa')
            raise ErrorParche('PAR-12', C.TEXTOS['PAR-12'] % _que(exc), 'compuerta activa')
        except Bloqueado as exc:   # EP8: estado terminal de §3; el diario sigue en su paso
            raise _bloqueado(ctx, exc)
        except FallaVerificacion as exc:
            ctx.registro.falla(exc, 'PAR-14' if sentido == 'aplicar' else 'PAR-15')
            if sentido == 'revertir':
                raise ErrorParche('PAR-15', C.TEXTOS['PAR-15'] % exc + C.SEGUIR % ctx.destino, 'estado terminal')
            ctx.registro.sentido = 'revertir'
            try:
                llevar_a(ctx, 'revertir', previo, nuevo_obj, fuente(ctx, 'revertir', previo), 4)
            except (ErrorParche, FallaVerificacion, FuenteDanada, Bloqueado) as otra:
                raise ErrorParche('PAR-15', C.TEXTOS['PAR-15'] % _que(otra) + C.SEGUIR % ctx.destino, 'estado terminal')
            cierre(ctx, 'revertir', huella(previo), 'revertido', 1, 'PAR-14')
            raise ErrorParche('PAR-14', C.TEXTOS['PAR-14'] % (exc, ctx.base), 'revertido')
    fin, codigo = (ctx.fin_aplicar if sentido == 'aplicar' else 'revertido'), None
    if sentido == 'revertir' and REP.raros(ctx, previo):   # §3.1: se revirtió una copia reparada
        ctx.aviso, codigo = C.TEXTOS['PAR-24'] % (REP.raros(ctx, previo), ctx.base), 'PAR-24'
    cierre(ctx, sentido, huella(objetivo), fin, 0, codigo)
    return fin


# --- acciones

def _lista_destino(ctx):
    try:
        return parsear_lista(leer(J(ctx.kit, SUMAS))) == ctx.listas[ctx.destino][1]
    except (OSError, ValueError):
        return False


def ya_aplicado(ctx):
    """«Ya aplicado» solo con todo íntegro: producto, Python y la lista del disco iguales al destino."""
    ctx.registro.inicio(ctx.destino)
    revisar_python(ctx, ctx.destino)
    if not _lista_destino(ctx):
        raise ErrorParche('PAR-08', C.TEXTOS['PAR-08'] % (ctx.destino, SUMAS))
    return 'ya aplicado', 'PAR-04', C.TEXTOS['PAR-04'] % ctx.destino


def aplicar(ctx):
    """Sobre una base íntegra, EP1. Si ninguna versión coincide del todo (o el destino tiene otra lista), REPARAR
    (§3.1) con sus guardas."""
    vers, disco = comparar(ctx)
    if not vers[ctx.destino] and _lista_destino(ctx):
        return ya_aplicado(ctx)
    base = next((v for v in reversed(ctx.bases) if not vers[v]), None) if vers[ctx.destino] else None
    previo, conservar = None, False
    if base is None:
        base, previo, conservar = REP.ofrecer(ctx, vers, disco)
        _base(ctx, base)
        ctx.decir('Step 1 of 11: REPAIR confirmed; the copy will be ConfigParser %s.' % ctx.destino)
    else:
        _base(ctx, base)
        ctx.instalada = base
        ctx.registro.inicio(base)
        revisar_python(ctx, base)
        ctx.decir('Step 1 of 11: installed version by fingerprint: ConfigParser %s; kit Python intact.' % base)
    if ctx.carga is None:
        raise _danado(CARGA)
    previo = previo or estado_actual(ctx, base)
    nuevo_obj = objetivo_aplicar(ctx, previo)
    malas = sorted(r for r, x in nuevo_obj.items() if x and r != SUMAS and sha256(J(ctx.carga, r)) != x)
    if malas:
        raise _danado('carga: ' + corta(malas))
    verificar_escritura(ctx)
    G.bloqueos(ctx, 'aplicar', nuevo_obj)
    verificar_espacio(ctx, {} if conservar else previo, nuevo_obj)
    G.corrida(ctx, ctx.instalada)
    ctx.registro.en_paso(1, 'hecho')
    preparar(ctx, previo, nuevo_obj, conservar)
    herramientas(ctx, 'aplicar', huella(nuevo_obj))
    return seguir(ctx, 'aplicar', 4, previo, nuevo_obj)


def revertir(ctx):
    """Sin diario: solo si todo el producto coincide con la lista destino de este parche (§3.3)."""
    vers, _ = comparar(ctx)
    leido = leer_previo(ctx.carpeta, ctx.destino, ctx.bases, ctx.permitidas)
    if leido:
        _base(ctx, leido[0])
    ctx.registro.inicio('ninguna' if vers[ctx.destino] else ctx.destino)
    if vers[ctx.destino]:
        G.mas_nueva(ctx)   # EP17: señala el REVERT.cmd del último parche
        base = next((v for v in reversed(ctx.bases) if not vers[v]), None)   # AUD-09: los dos casos de PAR-11
        raise ErrorParche('PAR-11', C.TEXTOS['PAR-11'] % base if base else C.NO_COINCIDE_11 % ctx.destino)
    revisar_python(ctx, ctx.destino)
    if leido is None:
        raise ErrorParche('PAR-12', C.TEXTOS['PAR-12'] % PREVIO)
    previo = leido[1]
    nuevo_obj = objetivo_aplicar(ctx, previo)
    fuente(ctx, 'revertir', previo, 'sin cambios')
    ctx.decir('Step 1 of 11: installed version by fingerprint: ConfigParser %s; going back to %s.'
              % (ctx.destino, ctx.base))
    verificar_escritura(ctx)
    G.bloqueos(ctx, 'revertir', previo)
    verificar_espacio(ctx, {}, {})
    G.corrida(ctx, ctx.destino)
    ctx.registro.en_paso(1, 'hecho')
    herramientas(ctx, 'revertir', huella(previo))
    return seguir(ctx, 'revertir', 4, previo, nuevo_obj)


def continuar(ctx):
    """CONTINUE sin diario: «ya aplicado» si el destino está íntegro; si no, aviso y nada más. AUD-03: sin diario,
    un PATCH_INCOMPLETE_README.txt es huérfano y se borra."""
    vers, _ = comparar(ctx)
    if not vers[ctx.destino]:
        return ya_aplicado(ctx)
    ctx.registro.inicio('ninguna')
    try:
        quitar(os.path.join(ctx.kit, LEEME))
    except OSError:
        pass
    return 'sin cambios', 'PAR-17', C.TEXTOS['PAR-17']


def reanudar(ctx, d):
    """Con el diario de este parche: termina lo que dice (CONTINUE, o APPLY_PATCH); REVERT con el diario en
    sentido «aplicar» verifica backup/, cambia el sentido (diario reescrito con fsync) y sigue."""
    _base(ctx, d['base'])
    ctx.registro.sentido = d['sentido']
    ctx.registro.inicio('ninguna')
    ctx.decir('There is a half-applied patch (%s, step %d): continuing.' % (C.ACCIONES[d['sentido']], d['paso']))
    base, previo = _previo(ctx, 'compuerta activa')
    if base != d['base']:
        raise ErrorParche('PAR-10', C.TEXTOS['PAR-10'], 'compuerta activa')
    nuevo_obj = objetivo_aplicar(ctx, previo)
    cambia = ctx.accion == 'revertir' and d['sentido'] == 'aplicar'
    sentido = 'revertir' if cambia else d['sentido']
    objetivo = nuevo_obj if sentido == 'aplicar' else previo
    if not cambia and huella(objetivo) != d['huella_objetivo'].lower():
        raise ErrorParche('PAR-10', C.TEXTOS['PAR-10'], 'compuerta activa')
    G.bloqueos(ctx, sentido, objetivo, 'compuerta activa', puntos=cambia or d['paso'] <= 5)
    G.corrida(ctx, None, 'compuerta activa')
    if cambia:
        fuente(ctx, 'revertir', previo)
        try:
            diario(ctx, 'revertir', 4, huella(previo))
        except Bloqueado as exc:   # el diario sigue en sentido «aplicar», en su paso
            raise _bloqueado(ctx, exc)
        return seguir(ctx, 'revertir', 4, previo, nuevo_obj)
    return seguir(ctx, sentido, max(4, d['paso']), previo, nuevo_obj)


def ejecutar(ctx):
    cargar(ctx)
    ctx.decir('ConfigParser patch for version %s: %s.' % (ctx.destino, C.ACCIONES[ctx.accion]))
    quitar_tmp_diario(ctx.kit)   # EN-I: el sobrante de un corte, antes de leer el diario
    d = leer_diario(ctx.kit)
    if d is False:
        ctx.registro.inicio('ninguna')
        raise ErrorParche('PAR-10', C.TEXTOS['PAR-10'], 'compuerta activa')
    if d:
        if d['destino'] != ctx.destino or d['base'] not in ctx.bases:
            ctx.registro.inicio('ninguna')
            raise ErrorParche('PAR-09', C.TEXTOS['PAR-09'] % (d['parche'], d['destino']), 'compuerta activa')
        return reanudar(ctx, d)
    return {'aplicar': aplicar, 'continuar': continuar, 'revertir': revertir}[ctx.accion](ctx)


def correr(accion, kit, casa, decir=None, preguntar=None):
    """Corre una acción y devuelve el código de salida. Nunca una traza (garantía 5): todo termina en una línea
    «ERROR [PAR-nn]» o «Aviso [PAR-nn]» y su línea de fin en el registro."""
    ctx = Ctx(kit, casa, accion, decir, preguntar)
    enviar = lambda: C.ENVIAR % ctx.registro.nombre if ctx.registro.activo else ''   # noqa: E731
    try:
        fin = ejecutar(ctx)
    except ErrorParche as exc:
        ctx.decir(C.linea(exc.codigo, str(exc) + enviar()))
        ctx.registro.fin(exc.resultado, 1, exc.codigo)
        return 1
    except (Exception, KeyboardInterrupt) as exc:
        ctx.registro.falla(exc, 'PAR-16')
        try:
            d = leer_diario(ctx.kit) if ctx.destino else None
        except Exception:
            d = False
        texto = C.TEXTOS['PAR-16'] % nombre_excepcion(exc)
        if d:
            texto += C.SEGUIR % d['destino']
        elif d is None:
            texto += C.SIN_CAMBIOS
        ctx.decir(C.linea('PAR-16', texto + enviar()))
        ctx.registro.fin('compuerta activa' if d is not None else 'sin cambios', 1, 'PAR-16')
        return 1
    if fin in ('aplicado', 'revertido', 'reparado'):
        ctx.decir(C.FINES[fin] % (ctx.base if fin == 'revertido' else ctx.destino))
        if ctx.aviso:
            ctx.decir(C.linea('PAR-24', ctx.aviso))
        if fin != 'revertido' and nombres_160(ctx.kit):   # EN-P4: el check que sigue da CFG-11
            ctx.decir(C.FALTA_RENOMBRAR)
        if fin == 'revertido':   # W-11: lo que sigue (el comprobar del lanzador) es de la versión restaurada
            ctx.decir(C.COMPRUEBA_RESTAURADA % ctx.base)
        return 0
    resultado, codigo, texto = fin
    ctx.decir(C.linea(codigo, texto))
    salida = 0 if resultado == 'ya aplicado' else 1
    ctx.registro.fin(resultado, salida, codigo)
    return salida

