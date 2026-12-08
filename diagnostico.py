#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ConfigParser: diagnóstico autónomo (1.6.1, 161-D1; DISENO_DIAGNOSTICO_161.md D79 a D81). No importa motor/, no
toma salida/EN_USO.txt y nunca muestra una traza. Código 0 con el paquete en salida/diagnostico_<fecha>/; 1 sin él, con
el resumen en la consola. Toda línea que sale casa con PLANTILLAS (validador D81); el aplicador (161-E) escribe su
registro solo con PLANTILLAS_REGISTRO. Los nombres de entrada/ van solo a local_only/correspondencia.txt.
"""

import codecs
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import zipfile
from collections import Counter
from datetime import datetime

sys.dont_write_bytecode = True

J = os.path.join
RAIZ = os.path.dirname(os.path.abspath(__file__))
SUMAS = 'SHA256SUMS.txt'
HISTORIAL = 'historial_parches'
CLIENTE = ('config', 'entrada', 'salida', HISTORIAL)   # fuera de la integridad
PYTHONS = ('python', 'python38')
PRESUPUESTO_S, PRESUPUESTO_B = 120, 2 << 30   # EG12: hash de entrada/ hasta 120 s o 2 GB
MAX_DETALLE, BLOQUE = 2000, 1 << 20
CLAVES = set('parche base destino sentido paso huella_objetivo'.split())   # parches §3.4
V3 = re.compile(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z')
BITACORA = re.compile(r'aplicacion_[0-9]{8}_[0-9]{6}\.txt\Z')

# Listas cerradas (EXTENSIONES y CODIFICACIONES = motor/traza.py)
EXTENSIONES = tuple('txt log cfg conf text out csv docx docm doc rtf pdf xml json htm html md xls xlsx zip png jpg'
                    .split())
CODIFICACIONES = tuple('utf-8 utf-16 ascii cp437 cp850 cp852 cp858 cp1250 cp1252 iso8859-1 iso8859-15 mbcs'.split())
EXT_KIT = tuple('py pyc pyd cmd bat sh txt md ini csv json zip exe dll _pth cat'.split())
TIPOS = tuple('ole zip pdf rtf texto vacio otro'.split())
SERVICIOS = ('no', 'OneDrive', 'Google Drive', 'Dropbox', 'iCloud', 'red', 'otro')
EXCEPCIONES = frozenset([n for n, v in vars(sys.modules['builtins']).items()
                         if isinstance(v, type) and issubclass(v, BaseException)] + [
    'zipfile.BadZipFile', 'json.decoder.JSONDecodeError', 'shutil.Error', 'zlib.error',
    'ErrorConfig', 'FatalError', 'OtraExcepcion'])


def _alt(valores):
    return '|'.join(re.escape(v) for v in valores)


_V, _V3 = r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', r'[0-9]+\.[0-9]+\.[0-9]+'   # versión: dos o tres grupos, nunca cuatro
_E, _K = _alt(EXTENSIONES + ('otra', 'sin')), _alt(EXT_KIT + ('otra', 'sin'))
_C = r'%s|(?:%s) [0-9]+(?:, (?:%s) [0-9]+)*'
HUECOS = {
    'fecha': '[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}', 'n': '[0-9]+', 'version': _V + '|desconocida',
    'lista': _V3 + '|SHA256SUMS.txt|ninguna',
    'parche': _V3 + '_a_' + _V3, 'sentido': 'aplicar|revertir', 'paso': '1[01]|[1-9]', 'salida': '[0-9]',
    'sha8': '[0-9a-f]{8}|sin huella', 'codigo': '(?:PRE|CFG|COR|PAR)-[0-9]{2}', 'extension': _E,
    'tamano': r'[0-9]+(?:\.[0-9])? (?:B|KB|MB|GB)', 'ruta': r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*',
    'excepcion': r'[A-Za-z_][A-Za-z0-9_.]*',
    'extensiones': _C % ('ninguna', _E, _E), 'sobrantes': _C % ('ninguno', _K, _K), 'tipo': _alt(TIPOS),
    'python': r'python\\|python38\\|externo', 'carpeta_python': 'python/|python38/',
    'estado_python': 'coincide|no coincide|ausente|sin lista|no hay',
    'sistema': r'Windows [0-9]+\.[0-9]+\.[0-9]+|Linux|otro',
    'codificacion': _alt(CODIFICACIONES + ('otra', 'ninguna')), 'servicio': _alt(SERVICIOS), 'si_no': 'sí|no',
    'modo': 'diario de parche|copia no íntegra|copia íntegra', 'fuente': 'SHA256SUMS.txt|lista del aplicador',
    'estado_ruta': 'en base|falta|no coincide', 'seccion': 'Integridad|Registro|Ambiente|Marca|Entrada',
    'archivo_registro': r'registro\.txt|aplicacion_[0-9]{8}_[0-9]{6}\.txt',
    'carpeta': 'diagnostico_[0-9]{8}_[0-9]{6}(?:_[2-9])?', 'estado_paso': 'inicio|hecho|reintento|falla',
    'pregunta': 'REPARAR|corrida en curso', 'respuesta': 'aceptada|rechazada',
    'accion': 'verificado|respaldado|reemplazado|agregado|quitado|guardado aparte|no coincide|ausente',
    'resultado': 'aplicado|revertido|ya aplicado|reparado|sin cambios|compuerta activa|estado terminal',
}
_RUTA = re.compile('(?:%s)\\Z' % HUECOS['ruta'])
PLANTILLAS = (
    ('titulo', 'Diagnóstico de ConfigParser · {fecha}'),
    ('modo', 'Modo: autónomo, sin importar el motor · {modo}'),
    ('modo_d2', 'Parte completa (configuración, corridas, autoprueba y cifrado): llega en 161-D2'),
    ('producto', 'Producto: ConfigParser {version} · Netcap {version} · ACP {version}'),
    ('huella', 'Integridad: versión por huella {version} ({fuente}) · {n} archivos'),
    ('sin_huella', 'Integridad: versión por huella ninguna · base {lista} · destino {lista} · en base {n} · '
                   'en destino {n} · en ambas {n} · ausentes {n} · otros {n} [PRE-01]'),
    ('sin_lista', 'Integridad: no verificada; no hay SHA256SUMS.txt ni listas [PRE-10]'),
    ('ruta', 'Integridad: {estado_ruta} {ruta}'),
    ('ilegibles', 'Integridad: {n} listas ilegibles'),
    ('sobrantes', 'Integridad: sobrantes {sobrantes}'),
    ('python', 'Python del kit: {carpeta_python} {estado_python}'),
    ('diario_no', 'Diario: no hay'),
    ('diario', 'Diario: parche {parche} · sentido {sentido} · paso {paso} [PRE-07]'),
    ('diario_ilegible', 'Diario: ilegible [PRE-07]'),
    ('registro', 'Registro: {archivo_registro} · {n} líneas · {n} omitidas'),
    ('ambiente', 'Ambiente: Python {python} {version} · {sistema} · CPU {n}'),
    ('ambiente2', 'Ambiente: codificación consola {codificacion}, archivos {codificacion} · libre en salida: {n} MB · '
                  'ruta del kit: {n} caracteres · sincronizada: {servicio}'),
    ('sincronizada', 'Ambiente: la carpeta parece sincronizada o de red [PRE-09]'),
    ('marca_no', 'Marca: no hay salida/EN_USO.txt'),
    ('marca', 'Marca: salida/EN_USO.txt de hace {n} min · solo lectura: {si_no} [PRE-08]'),
    ('entrada_no', 'Entrada: no hay carpeta entrada/'),
    ('entrada_vacia', 'Entrada: vacía [CFG-09]'),
    ('entrada', 'Entrada: {n} archivos · {extensiones} · {tamano}'),
    ('archivo', 'Entrada: archivo {n} · {extension} · {tamano} · {sha8} · {tipo}'),
    ('presupuesto', 'Entrada: {n} archivos sin huella (presupuesto de {n} s o {tamano})'),
    ('sin_detalle', 'Entrada: {n} archivos sin detalle'),
    ('falla', '{seccion}: no se pudo leer ({excepcion})'),
    ('claro', 'Paquete: en claro (sin cifrar); revíselo antes de enviarlo'),
    ('omitidas', 'Líneas omitidas: {n}'),
    ('omitida', 'línea omitida'),
    ('paquete', 'Paquete: salida/{carpeta}/ (diagnostico.txt y diagnostico.zip)'),
    ('sin_paquete', 'Sin paquete [PRE-02]: no se pudo escribir en salida/; copie este resumen'),
    ('error', 'Error interno del diagnóstico [COR-03]: {excepcion}'),
)
_P = '{fecha} · {sentido} {parche} · '
PLANTILLAS_REGISTRO = (   # 161-E: registro.txt (inicio y fin) y aplicacion_<fecha>.txt (todo)
    ('inicio', _P + 'inicio · versión por huella {lista}'),
    ('paso', _P + 'paso {paso} · {estado_paso}'),
    ('archivo', _P + 'paso {paso} · {ruta} · {accion}'),
    ('conteo', _P + 'en base {n} · en destino {n} · ausentes {n} · otros {n}'),
    ('python', _P + 'Python del kit {carpeta_python} {estado_python}'),
    ('confirmacion', _P + 'confirmación escrita {pregunta} · {respuesta}'),
    ('falla', _P + 'paso {paso} · falla {excepcion} [{codigo}]'),
    ('fin', _P + 'fin · {resultado} · código {salida}'),
    ('fin_motivo', _P + 'fin · {resultado} · código {salida} [{codigo}]'),
    ('omitida', 'línea omitida'),
)
RUTAS = set()   # rutas del producto (SHA256SUMS.txt y listas del aplicador)
_EXPRESIONES = {}


def expresion(plantilla):
    if plantilla not in _EXPRESIONES:
        partes = re.split(r'\{([a-z_0-9]+)\}', plantilla)
        _EXPRESIONES[plantilla] = (re.compile(''.join(
            re.escape(p) if i % 2 == 0 else '(%s)' % HUECOS[p] for i, p in enumerate(partes)) + r'\Z'), partes[1::2])
    return _EXPRESIONES[plantilla]


def casa(linea, plantilla):
    """Casa con la plantilla; la ruta, del producto; la excepción, del conjunto cerrado."""
    rx, huecos = expresion(plantilla)
    m = rx.match(linea)
    return bool(m) and all((h != 'ruta' or v in RUTAS) and (h != 'excepcion' or v in EXCEPCIONES)
                           for h, v in zip(huecos, m.groups()))


def plantilla_de(linea, plantillas=PLANTILLAS):
    return next((nombre for nombre, p in plantillas if casa(linea, p)), None)


def validar(lineas, plantillas=PLANTILLAS):
    """(líneas, omitidas): la que no casa se cambia por «línea omitida»."""
    out = [ln if plantilla_de(ln, plantillas) else 'línea omitida' for ln in lineas]
    return out, sum(1 for a, b in zip(lineas, out) if a != b)


_TEXTO = dict(PLANTILLAS)


def L(nombre, *valores):
    return re.sub(r'\{[a-z_0-9]+\}', lambda m, it=iter(valores): str(next(it)), _TEXTO[nombre])


def nombre_excepcion(exc):
    t = type(exc)
    n = t.__name__ if t.__module__ == 'builtins' else '%s.%s' % (t.__module__, t.__name__)
    return n if n in EXCEPCIONES else 'OtraExcepcion'


# --- integridad (D79): solo hashlib y os

def sha256(ruta):
    h = hashlib.sha256()
    try:
        with open(ruta, 'rb') as fh:
            for bloque in iter(lambda: fh.read(BLOQUE), b''):
                h.update(bloque)
    except OSError:
        return None
    return h.hexdigest()


def leer_lista(ruta):
    """{ruta: sha256} (formato SHA256SUMS.txt, LF o CRLF); None si falta; False si ilegible."""
    try:
        with open(ruta, 'rb') as fh:
            lineas = fh.read(1 << 22).decode('ascii').splitlines()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        return False
    out = {}
    for ln in filter(str.strip, lineas):
        h, _, rel = ln.partition(' ')
        rel = rel.lstrip(' *')
        if not re.match(r'[0-9a-fA-F]{64}\Z', h) or not _RUTA.match(rel) or rel in out or \
                set(rel.split('/')) & {'.', '..'}:
            return False
        out[rel] = h.lower()
    return out or False


def _clave(v):
    return tuple(int(x) for x in v.split('.'))


def _dir(ruta):
    try:
        return os.listdir(ruta)
    except OSError:
        return []


def listas_aplicador(raiz):
    # historial_parches/<destino>/listas/<versión>.txt: [(versión, lista)], la más nueva primero, e ilegibles
    base, out, malas = J(raiz, HISTORIAL), {}, 0
    for d in sorted((d for d in _dir(base) if V3.match(d)), key=_clave, reverse=True):
        for n in sorted(_dir(J(base, d, 'listas'))):
            if n.endswith('.txt') and V3.match(n[:-4]):
                lista = leer_lista(J(base, d, 'listas', n))
                malas += lista is False
                if lista:
                    out.setdefault(n[:-4], lista)
    return sorted(out.items(), key=lambda x: _clave(x[0]), reverse=True), malas


def version_declarada(raiz, rel):
    # __version__ leído como texto, nunca importado
    try:
        with open(J(raiz, *rel.split('/')), 'rb') as fh:
            m = re.search(rb"^__version__ = '(" + _V.encode() + rb")'\s*$", fh.read(1 << 18), re.M)
    except OSError:
        m = None
    return m.group(1).decode() if m else 'desconocida'


def _propias(lista):
    return {r: x for r, x in lista.items() if r.split('/')[0] != 'config'}


def _conteo(cuenta):
    return ', '.join('%s %d' % kv for kv in sorted(cuenta.items()))


def _ext(nombre, lista):
    e = os.path.splitext(nombre)[1][1:].lower()
    return e if e in lista else ('sin' if not e else 'otra')


def integridad(raiz, ctx):
    listas, malas = listas_aplicador(raiz)
    sumas = leer_lista(J(raiz, SUMAS))
    malas += sumas is False
    candidatas = [(v, _propias(l), 'lista del aplicador') for v, l in listas]
    if sumas:
        candidatas.append((version_declarada(raiz, 'motor/__init__.py'), _propias(sumas), SUMAS))
    for _, l, _ in candidatas:
        RUTAS.update(l)
    cache = {}

    def h(rel):
        if rel not in cache:
            cache[rel] = sha256(J(raiz, *rel.split('/')))
        return cache[rel]
    if not candidatas:
        return [L('sin_lista')] + [L('ilegibles', malas)] * (malas > 0)
    lineas, ref = [], {}
    for v, l, fuente in candidatas:
        if all(h(r) == x for r, x in l.items()):
            ctx['integra'], ref = True, l
            lineas.append(L('huella', v, fuente, len(l)))
            break
    if not ctx['integra']:   # contra destino y base: los del diario o las dos más nuevas
        vers, d = dict(listas), ctx['diario'] or {}
        nd = d.get('destino') if d.get('destino') in vers else (listas[0][0] if listas else SUMAS)
        ld = ref = _propias(vers[nd]) if nd in vers else _propias(sumas)
        nb = d.get('base') if d.get('base') in vers else next(
            (v for v, _ in listas if nd in vers and _clave(v) < _clave(nd)), 'ninguna')
        lb = _propias(vers[nb]) if nb in vers else {}
        cuenta, fallas = dict.fromkeys(('en base', 'en destino', 'en ambas', 'falta', 'no coincide'), 0), []
        for r in sorted(set(ld) | set(lb)):
            md, mb = h(r) == ld.get(r), bool(lb) and h(r) == lb.get(r)
            e = 'en ambas' if md and mb else 'en destino' if md else 'en base' if mb else \
                'falta' if h(r) is None else 'no coincide'
            cuenta[e] += 1
            if e in ('en base', 'falta', 'no coincide'):
                fallas.append(L('ruta', e, r))
        lineas += [L('sin_huella', nb, nd, *cuenta.values())] + fallas
    if malas:
        lineas.append(L('ilegibles', malas))
    conocidas, sobran = (set(ref) if ctx['integra'] else set().union(*[l for _, l, _ in candidatas])) | {SUMAS}, \
        Counter()
    for base, dirs, nombres in os.walk(raiz):   # sobrantes: solo se cuentan, por extensión
        rel = os.path.relpath(base, raiz).replace(os.sep, '/')
        if rel == '.':
            dirs[:] = [x for x in dirs if x not in CLIENTE and (x not in PYTHONS or any(
                r.startswith(x + '/') for r in conocidas))]
        sobran.update(_ext(n, EXT_KIT) for n in nombres if (n if rel == '.' else rel + '/' + n) not in conocidas)
    lineas.append(L('sobrantes', _conteo(sobran) or 'ninguno'))
    for c in PYTHONS:
        suyas = [r for r in ref if r.startswith(c + '/')]
        e = ('coincide' if all(h(r) == ref[r] for r in suyas) else 'no coincide') if suyas else \
            'sin lista' if os.path.isdir(J(raiz, c)) else 'no hay'
        lineas.append(L('python', c + '/', e))
    return lineas


# --- diario y registro del aplicador (DISENO_PARCHES_161.md §3.4)

def leer_diario(raiz):
    """Validado campo por campo; None si no hay; False si es ilegible."""
    ruta = J(raiz, HISTORIAL, 'EN_CURSO.json')
    if not os.path.lexists(ruta):
        return None
    try:
        with open(ruta, 'rb') as fh:
            datos = fh.read(65537)
        d = json.loads(datos.decode('utf-8')) if len(datos) <= 65536 else None
    except (OSError, ValueError, RecursionError):
        return False
    ok = isinstance(d, dict) and set(d) == CLAVES and all(type(d[k]) is (int if k == 'paso' else str) for k in d) \
        and V3.match(d['base']) and V3.match(d['destino']) and d['parche'] == '%(base)s_a_%(destino)s' % d \
        and d['sentido'] in ('aplicar', 'revertir') and 1 <= d['paso'] <= 11 \
        and re.match(r'[0-9a-fA-F]{64}\Z', d['huella_objetivo'])
    return d if ok else False


def registro(raiz, ctx):
    """registro.txt y las 3 últimas aplicacion_<fecha>.txt van validadas al zip."""
    base, lineas = J(raiz, HISTORIAL), []
    nombres = _dir(base)
    for n in ['registro.txt'] * ('registro.txt' in nombres) + sorted(x for x in nombres if BITACORA.match(x))[-3:]:
        with open(J(base, n), 'rb') as fh:   # hasta 1 MB; un byte inválido no casa con nada
            crudas = fh.read(1 << 20).split(b'\n')
        buenas, omitidas = validar([c.rstrip(b'\r').decode('utf-8', 'replace') for c in crudas if c.strip()],
                                   PLANTILLAS_REGISTRO)
        ctx['omitidas'] += omitidas
        ctx['zip'].append((HISTORIAL + '/' + n, buenas))
        lineas.append(L('registro', n, len(buenas), omitidas))
    return lineas


# --- ambiente; aviso D85 copiado de motor/ubicacion.py (la prueba fija que dan lo mismo)

VARIABLES = ('OneDrive', 'OneDriveCommercial', 'OneDriveConsumer')
COMPONENTES = (('onedrive', 'OneDrive'), ('google drive', 'Google Drive'), ('googledrive', 'Google Drive'),
               ('my drive', 'Google Drive'), ('mi unidad', 'Google Drive'), ('dropbox', 'Dropbox'),
               ('iclouddrive', 'iCloud'), ('icloud drive', 'iCloud'))
RED = 'una carpeta de red'


def servicio(raiz, entorno=None):
    entorno = os.environ if entorno is None else entorno
    rutas = [os.path.abspath(raiz)]
    try:
        rutas.append(os.path.realpath(raiz))
    except (OSError, ValueError):
        pass
    for variable in VARIABLES:
        valor = (entorno.get(variable) or '').strip()
        if valor and any(_dentro(ruta, valor) for ruta in rutas):
            return 'OneDrive'
    for ruta in rutas:
        for componente in ruta.replace('\\', '/').split('/'):
            componente = componente.lower()
            for clave, nombre in COMPONENTES:
                if clave in componente:
                    return nombre
    if any(_red(ruta) for ruta in rutas):
        return RED
    return None


def _dentro(ruta, base):
    try:
        base = J(os.path.normcase(os.path.abspath(base)), '')
    except (OSError, ValueError):
        return False
    return J(os.path.normcase(ruta), '').startswith(base)


def _red(ruta):
    if ruta[:4] in ('\\\\?\\', '\\\\.\\'):
        return ruta[4:8].upper() == 'UNC\\'
    return ruta.startswith('\\\\')


def _codificacion(nombre):
    try:
        n = codecs.lookup(nombre).name if nombre else 'ninguna'
    except LookupError:
        return 'otra'
    return n if n in CODIFICACIONES + ('ninguna',) else 'otra'


def ambiente(raiz, ctx):
    exe = os.path.normcase(os.path.dirname(os.path.abspath(sys.executable or '-')))
    py = next((c + '\\' for c in PYTHONS if exe == os.path.normcase(J(raiz, c))), 'externo')
    if hasattr(sys, 'getwindowsversion'):
        w = sys.getwindowsversion()
        sistema = 'Windows %d.%d.%d' % (w.major, w.minor, w.build)
    else:
        sistema = 'Linux' if sys.platform.startswith('linux') else 'otro'
    with open(os.devnull) as fh:
        archivos = _codificacion(fh.encoding)
    salida = J(raiz, 'salida')
    libre = shutil.disk_usage(salida if os.path.isdir(salida) else raiz).free // (1 << 20)
    s = servicio(raiz)
    lineas = [L('ambiente', py, '%d.%d.%d' % tuple(sys.version_info[:3]), sistema, os.cpu_count() or 0),
              L('ambiente2', _codificacion(getattr(sys.stdout, 'encoding', None)), archivos, libre, len(raiz),
                {None: 'no', RED: 'red'}.get(s, s))]
    return lineas + ([L('sincronizada')] if s else [])


def marca(raiz, ctx):
    # solo stat: la marca nunca se abre ni se toma
    try:
        st = os.stat(J(raiz, 'salida', 'EN_USO.txt'))
    except FileNotFoundError:
        return [L('marca_no')]
    minutos = max(0, int((datetime.now().timestamp() - st.st_mtime) // 60))
    return [L('marca', minutos, 'no' if st.st_mode & stat.S_IWUSR else 'sí')]


# --- entrada/: tipo por los primeros bytes y hash con presupuesto (EG12)

def tamano(n):
    for unidad, base in (('GB', 1 << 30), ('MB', 1 << 20), ('KB', 1 << 10)):
        if n >= base:
            return '%.1f %s' % (n / base, unidad)
    return '%d B' % n


def tipo(cabeza):
    if not cabeza:
        return 'vacio'
    for firma, t in ((b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'ole'), (b'PK\x03\x04', 'zip'), (b'%PDF-', 'pdf'),
                     (b'{\\rtf', 'rtf'), (b'\xff\xfe', 'texto'), (b'\xfe\xff', 'texto')):
        if cabeza.startswith(firma):
            return t
    return 'otro' if b'\x00' in cabeza else 'texto'


def entrada(raiz, ctx):
    base = J(raiz, 'entrada')
    if not os.path.isdir(base):
        return [L('entrada_no')]
    rels = []
    for d, dirs, nombres in os.walk(base):
        rels += [os.path.relpath(J(d, n), base).replace(os.sep, '/') for n in nombres]
    rels.sort()
    if not rels:
        return [L('entrada_vacia')]
    inicio, leidos, total, exts, detalle, sin = datetime.now(), 0, 0, Counter(), [], 0
    for i, rel in enumerate(rels, 1):
        ruta, ext = J(base, *rel.split('/')), _ext(rel, EXTENSIONES)
        exts[ext] += 1
        try:
            tam = os.path.getsize(ruta)
        except OSError:
            tam = 0
        total += tam
        if i > MAX_DETALLE:
            continue
        h, t = hashlib.sha256(), 'otro'
        try:
            with open(ruta, 'rb') as fh:
                bloque = fh.read(8192)
                t = tipo(bloque)
                while bloque and h is not None:
                    if leidos >= PRESUPUESTO_B or (datetime.now() - inicio).total_seconds() >= PRESUPUESTO_S:
                        h = None
                        break
                    h.update(bloque)
                    leidos += len(bloque)
                    bloque = fh.read(BLOQUE)
        except OSError:
            h = None
        corta = h.hexdigest()[:8] if h else None
        sin += corta is None
        detalle.append(L('archivo', i, ext, tamano(tam), corta or 'sin huella', t))
        ctx['correspondencia'].append('%d  %s  %s' % (i, corta or '--------', rel))
    lineas = [L('entrada', len(rels), _conteo(exts), tamano(total))] + detalle
    if sin:
        lineas.append(L('presupuesto', sin, PRESUPUESTO_S, tamano(PRESUPUESTO_B)))
    if len(rels) > MAX_DETALLE:
        lineas.append(L('sin_detalle', len(rels) - MAX_DETALLE))
    return lineas


# --- paquete (D80)

def _seccion(nombre, funcion, raiz, ctx):
    try:
        return funcion(raiz, ctx)
    except Exception as exc:   # garantía 5: nunca una traza
        return [L('falla', nombre, nombre_excepcion(exc))]


def _decir(texto):
    try:
        print(texto)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, 'encoding', None) or 'ascii'
        print(texto.encode(enc, 'replace').decode(enc))


def _crlf(lineas):
    return ('\r\n'.join(lineas) + '\r\n').encode('utf-8')


def escribir_paquete(raiz, sello, lineas, ctx):
    # si algo falla, borra solo la carpeta que creó
    salida = J(raiz, 'salida')
    os.makedirs(salida, exist_ok=True)
    for nombre in ['diagnostico_' + sello] + ['diagnostico_%s_%d' % (sello, i) for i in range(2, 10)]:
        carpeta = J(salida, nombre)
        try:
            os.mkdir(carpeta)
            break
        except FileExistsError:
            if nombre.endswith('_9'):
                raise
    try:
        txt = _crlf(lineas)
        with open(J(carpeta, 'diagnostico.txt'), 'wb') as fh:
            fh.write(txt)
        with zipfile.ZipFile(J(carpeta, 'diagnostico.zip'), 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('diagnostico.txt', txt)
            for arc, contenido in ctx['zip']:
                zf.writestr(arc, _crlf(contenido))
        os.mkdir(J(carpeta, 'local_only'))
        with open(J(carpeta, 'local_only', 'correspondencia.txt'), 'w', encoding='utf-8') as fh:
            fh.write('# Solo para este equipo; no la envíe. Número, huella y archivo de entrada/\n')
            fh.writelines(ln + '\n' for ln in ctx['correspondencia'])
    except BaseException:
        shutil.rmtree(carpeta, ignore_errors=True)
        raise
    return nombre


def main(raiz=RAIZ):
    ahora = datetime.now()
    RUTAS.clear()
    ctx = {'integra': False, 'omitidas': 0, 'zip': [], 'correspondencia': []}
    ctx['diario'] = diario = leer_diario(raiz)
    cuerpo = _seccion('Integridad', integridad, raiz, ctx)
    modo = 'diario de parche' if diario is not None else 'copia íntegra' if ctx['integra'] else 'copia no íntegra'
    lineas = [L('titulo', ahora.strftime('%Y-%m-%d %H:%M:%S')), L('modo', modo)]
    if modo == 'copia íntegra':
        lineas.append(L('modo_d2'))
    lineas.append(L('producto', *[version_declarada(raiz, r) for r in (
        'motor/__init__.py', 'motor/netcap/constantes.py', 'motor/fmc_acp.py')]))
    lineas += cuerpo
    lineas.append(L('diario_no') if diario is None else L('diario_ilegible') if diario is False else
                  L('diario', diario['parche'], diario['sentido'], diario['paso']))
    for nombre, funcion in (('Registro', registro), ('Ambiente', ambiente), ('Marca', marca), ('Entrada', entrada)):
        lineas += _seccion(nombre, funcion, raiz, ctx)
    lineas, propias = validar(lineas)
    lineas += [L('claro'), L('omitidas', ctx['omitidas'] + propias)]
    for ln in lineas:
        if not ln.startswith('Entrada: archivo '):
            _decir(ln)
    try:
        nombre = escribir_paquete(raiz, ahora.strftime('%Y%m%d_%H%M%S'), lineas, ctx)
    except Exception:
        _decir(L('sin_paquete'))
        return 1
    _decir(L('paquete', nombre))
    return 0


def _pausa():
    try:
        if sys.stdin is not None and sys.stdout is not None and sys.stdin.isatty() and sys.stdout.isatty():
            input('Presione Enter para cerrar...')
    except (EOFError, KeyboardInterrupt, OSError, ValueError):
        pass


if __name__ == '__main__':
    if RAIZ not in sys.path:
        sys.path.insert(0, RAIZ)   # como procesar.py; 161-D1 no importa motor/
    try:
        codigo = main(RAIZ)
    except KeyboardInterrupt:
        codigo = 1
    except Exception as exc:   # garantía 5: nunca una traza
        _decir(L('error', nombre_excepcion(exc)))
        codigo = 1
    _pausa()
    sys.exit(codigo)
