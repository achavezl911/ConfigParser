#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ConfigParser: diagnóstico (1.6.1; 161-D1 y 161-D2; docs/ARQUITECTURA.md §19, D79 a D81). Con diario o con la
copia no íntegra no importa motor/ (D1). Con la copia íntegra y sin diario suma la parte completa de
motor/diagnostico_completo.py: configuración, corridas, autoprueba y el cifrado del zip. No toma output/IN_USE.txt y
nunca muestra una traza. Código 0 con el paquete en output/diagnose_<fecha>/; 1 sin él, con el resumen en la
consola. Toda línea que sale casa con PLANTILLAS (validador D81, diagnose_templates.py); el aplicador (161-E)
escribe su registro solo con PLANTILLAS_REGISTRO. Los nombres de input/ van solo a local_only/file_map.txt.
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
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)   # con -I no está: diagnose_templates.py y, con la copia íntegra, motor/
SUMAS = 'SHA256SUMS.txt'
HISTORIAL = 'patch_history'
CLIENTE = ('config', 'input', 'output', HISTORIAL,   # fuera de la integridad
           'entrada', 'salida')   # EN-P1: las de la 1.6.0, que un parche deja en la carpeta del cliente
PYTHONS = ('python', 'python38')
PARCHE_EXTRAIDO = 'ConfigParser_patch_'   # 161-G: prefijo de la carpeta raíz del zip de un parche
PRESUPUESTO_S, PRESUPUESTO_B = 120, 2 << 30   # EG12: hash de input/ hasta 120 s o 2 GB
RUTA_LARGA = 190   # W-05: = motor/previa.py:RUTA_LARGA; más larga, Windows no maneja las rutas del kit (MAX_PATH)
EN_WINDOWS = os.name == 'nt'
MAX_DETALLE, BLOQUE = 2000, 1 << 20
CLAVES = set('parche base destino sentido paso huella_objetivo'.split())   # parches §3.4
V3 = re.compile(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z')
BITACORA = re.compile(r'apply_[0-9]{8}_[0-9]{6}\.txt\Z')

try:
    from diagnose_templates import (CODIFICACIONES, EXT_KIT, EXTENSIONES, PLANTILLAS_REGISTRO, RUTAS, SENTIDOS,
                                        _RUTA, _V, L, casa, nombre_excepcion, validar)
except Exception:   # copia dañada: sin plantillas no hay paquete; nunca una traza
    if __name__ != '__main__':
        raise
    diario = J(RAIZ, HISTORIAL, 'IN_PROGRESS.json')
    if os.path.lexists(diario):   # AUD-06: con un parche a medias, primero se termina (= motor/diario_parches.py)
        try:
            with open(diario, 'rb') as fh:
                destino = json.loads(fh.read(65536).decode('utf-8-sig'))['destino']
            carpeta = '%s\\%s\\CONTINUE.cmd' % (HISTORIAL, V3.match(destino).group())
        except Exception:
            carpeta = 'CONTINUE.cmd in the patch folder inside ' + HISTORIAL
        print('Diagnostic [PRE-07]: A patch is half-applied or half-reverted. First run %s. Until it finishes, do not copy '
              'anything over the folder or delete it.' % carpeta)
    print('Diagnostic [PRE-01]: diagnose_templates.py is missing or damaged; follow the field guide, section '
          '"Reinstall without losing data".')
    try:
        if sys.stdin.isatty() and sys.stdout.isatty():
            input('Press Enter to close...')
    except Exception:
        pass
    sys.exit(1)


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
    # patch_history/<destino>/lists/<versión>.txt: [(versión, lista)], la más nueva primero, e ilegibles
    base, out, malas = J(raiz, HISTORIAL), {}, 0
    for d in sorted((d for d in _dir(base) if V3.match(d)), key=_clave, reverse=True):
        for n in sorted(_dir(J(base, d, 'lists'))):
            if n.endswith('.txt') and V3.match(n[:-4]):
                lista = leer_lista(J(base, d, 'lists', n))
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
    return m.group(1).decode() if m else 'unknown'


def _propias(lista):
    """Sin config/, input/, output/ ni patch_history/ (AUD-04: una lista editada a mano no saca rutas del
    cliente al paquete)."""
    return {r: x for r, x in lista.items() if r.split('/')[0] not in CLIENTE}


def _conteo(cuenta):
    return ', '.join('%s %d' % kv for kv in sorted(cuenta.items()))


def _ext(nombre, lista):
    e = os.path.splitext(nombre)[1][1:].lower()
    return e if e in lista else ('none' if not e else 'other')


def integridad(raiz, ctx):
    listas, malas = listas_aplicador(raiz)
    sumas = leer_lista(J(raiz, SUMAS))
    malas += sumas is False
    candidatas = [(v, _propias(l), 'patch tool list') for v, l in listas]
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
        ctx['sin_lista'] = True   # W-15: sin lista no se sabe si la copia está dañada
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
            (v for v, _ in listas if nd in vers and _clave(v) < _clave(nd)), 'none')
        lb = _propias(vers[nb]) if nb in vers else {}
        cuenta, fallas = dict.fromkeys(('in base', 'in target', 'in both', 'missing', 'mismatch'), 0), []
        for r in sorted(set(ld) | set(lb)):
            md, mb = h(r) == ld.get(r), bool(lb) and h(r) == lb.get(r)
            e = 'in both' if md and mb else 'in target' if md else 'in base' if mb else \
                'missing' if h(r) is None else 'mismatch'
            cuenta[e] += 1
            if e in ('in base', 'missing', 'mismatch'):
                fallas.append(L('ruta', e, r))
        lineas += [L('sin_huella', nb, nd, *cuenta.values())] + fallas
    if malas:
        lineas.append(L('ilegibles', malas))
    conocidas, sobran = (set(ref) if ctx['integra'] else set().union(*[l for _, l, _ in candidatas])) | {SUMAS}, \
        Counter()
    extraidas = 0   # 161-G: carpetas del zip de un parche extraídas dentro del kit; no son sobrantes
    for base, dirs, nombres in os.walk(raiz):   # sobrantes: solo se cuentan, por extensión
        rel = os.path.relpath(base, raiz).replace(os.sep, '/')
        if rel == '.':
            extraidas = sum(x.startswith(PARCHE_EXTRAIDO) for x in dirs)
            dirs[:] = [x for x in dirs if x not in CLIENTE and not x.startswith(PARCHE_EXTRAIDO) and (
                x not in PYTHONS or any(r.startswith(x + '/') for r in conocidas))]
        sobran.update(_ext(n, EXT_KIT) for n in nombres if (n if rel == '.' else rel + '/' + n) not in conocidas)
    lineas.append(L('sobrantes', _conteo(sobran) or 'none'))
    if extraidas:
        lineas.append(L('parche_extraido', extraidas))
    for c in PYTHONS:
        suyas = [r for r in ref if r.startswith(c + '/')]
        e = ('matches' if all(h(r) == ref[r] for r in suyas) else 'mismatch') if suyas else \
            'no list' if os.path.isdir(J(raiz, c)) else 'not present'
        lineas.append(L('python', c + '/', e))
    return lineas


# --- diario y registro del aplicador (docs/ARQUITECTURA.md §19)

def leer_diario(raiz):
    """Validado campo por campo; None si no hay; False si es ilegible."""
    ruta = J(raiz, HISTORIAL, 'IN_PROGRESS.json')
    if not os.path.lexists(ruta):
        return None
    try:
        with open(ruta, 'rb') as fh:
            datos = fh.read(65537)
        d = json.loads(datos.decode('utf-8')) if len(datos) <= 65536 else None
    except (OSError, ValueError, RecursionError):
        return False
    ok = isinstance(d, dict) and set(d) == CLAVES and all(type(d[k]) is (int if k == 'paso' else str) for k in d) \
        and V3.match(d['base']) and V3.match(d['destino']) and d['parche'] == '%(base)s_to_%(destino)s' % d \
        and d['sentido'] in ('aplicar', 'revertir') and 1 <= d['paso'] <= 11 \
        and re.match(r'[0-9a-fA-F]{64}\Z', d['huella_objetivo'])
    return d if ok else False


def registro(raiz, ctx):
    """log.txt y las 3 últimas apply_<fecha>.txt van validadas al zip."""
    base, lineas = J(raiz, HISTORIAL), []
    nombres = _dir(base)
    for n in ['log.txt'] * ('log.txt' in nombres) + sorted(x for x in nombres if BITACORA.match(x))[-3:]:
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
RED = 'a network folder'


def servicio(raiz, entorno=None):
    entorno = os.environ if entorno is None else entorno
    rutas = [os.path.abspath(raiz)]
    try:
        rutas.append(os.path.realpath(raiz))
    except (OSError, ValueError):
        pass
    for variable in VARIABLES:
        valor = (entorno.get(variable) or '').strip()
        if valor and any(_dentro(ruta, base) for ruta in rutas for base in (valor, _real(valor))):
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


def _real(ruta):   # 161-D2: la forma larga de una ruta 8.3 de Windows
    try:
        return os.path.realpath(ruta)
    except (OSError, ValueError):
        return ruta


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
        n = codecs.lookup(nombre).name if nombre else 'none'
    except LookupError:
        return 'other'
    return n if n in CODIFICACIONES + ('none',) else 'other'


def ambiente(raiz, ctx):
    exe = os.path.normcase(os.path.dirname(os.path.abspath(sys.executable or '-')))
    py = next((c + '\\' for c in PYTHONS if exe == os.path.normcase(J(raiz, c))), 'external')
    if hasattr(sys, 'getwindowsversion'):
        w = sys.getwindowsversion()
        sistema = 'Windows %d.%d.%d' % (w.major, w.minor, w.build)
    else:
        sistema = 'Linux' if sys.platform.startswith('linux') else 'other'
    with open(os.devnull) as fh:
        archivos = _codificacion(fh.encoding)
    salida = J(raiz, 'output')
    libre = shutil.disk_usage(salida if os.path.isdir(salida) else raiz).free // (1 << 20)
    s = servicio(raiz)
    lineas = [L('ambiente', '%d.%d.%d' % tuple(sys.version_info[:3]), py, sistema, os.cpu_count() or 0),
              L('ambiente2', _codificacion(getattr(sys.stdout, 'encoding', None)), archivos, libre, len(raiz),
                {None: 'no', RED: 'network'}.get(s, s))]
    lineas += [L('ruta_larga', len(raiz))] if EN_WINDOWS and len(raiz) > RUTA_LARGA else []   # W-05
    return lineas + ([L('sincronizada')] if s else [])


def marca(raiz, ctx):
    # solo stat: la marca nunca se abre ni se toma
    try:
        st = os.stat(J(raiz, 'output', 'IN_USE.txt'))
    except FileNotFoundError:
        return [L('marca_no')]
    minutos = max(0, int((datetime.now().timestamp() - st.st_mtime) // 60))
    return [L('marca', minutos, 'no' if st.st_mode & stat.S_IWUSR else 'yes')]


# --- input/: tipo por los primeros bytes y hash con presupuesto (EG12)

def tamano(n):
    for unidad, base in (('GB', 1 << 30), ('MB', 1 << 20), ('KB', 1 << 10)):
        if n >= base:
            return '%.1f %s' % (n / base, unidad)
    return '%d B' % n


def tipo(cabeza):
    if not cabeza:
        return 'empty'
    for firma, t in ((b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'ole'), (b'PK\x03\x04', 'zip'), (b'%PDF-', 'pdf'),
                     (b'{\\rtf', 'rtf'), (b'\xff\xfe', 'text'), (b'\xfe\xff', 'text')):
        if cabeza.startswith(firma):
            return t
    return 'other' if b'\x00' in cabeza else 'text'


def ruta_extendida(ruta):
    """AUD-11: copia de netcap.fs_path (la prueba fija que dan lo mismo): en Windows, también más de 260 letras."""
    if os.name != 'nt' or ruta.startswith('\\\\?\\'):
        return ruta
    ruta = os.path.abspath(ruta)
    return '\\\\?\\UNC\\' + ruta[2:] if ruta.startswith('\\\\') else '\\\\?\\' + ruta


def entrada(raiz, ctx):
    base = ruta_extendida(J(raiz, 'input'))
    if not os.path.isdir(base):
        return [L('entrada_no')]
    rels = []
    for d, dirs, nombres in os.walk(base):
        rels += [os.path.relpath(J(d, n), base).replace(os.sep, '/') for n in nombres]
    rels.sort()
    if not rels:
        return [L('entrada_vacia')]
    inicio, leidos, total, exts, detalle, sin = ctx['inicio'], 0, 0, Counter(), [], 0   # EG12: un presupuesto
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
        h, t = hashlib.sha256(), 'other'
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
        detalle.append(L('archivo', i, ext, tamano(tam), corta or 'no hash', t))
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


def _zip(carpeta, txt, ctx):
    with zipfile.ZipFile(J(carpeta, 'diagnostic.zip'), 'w', zipfile.ZIP_DEFLATED) as zf:
        zf.writestr('diagnostic.txt', txt)
        for arc, contenido in ctx['zip']:
            zf.writestr(arc, _crlf(contenido))


# W-04: copia de motor/netcap/util.py:fs_path (aquí motor/ puede no importarse; una prueba fija que son iguales)
def fs_path(path):
    """Devuelve una ruta utilizable en Windows aunque supere 260 caracteres.

    En Windows siempre usa la forma extendida (\\\\?\\): una carpeta corta puede contener archivos
    cuya ruta completa sí pasa del límite (por ejemplo, carpetas sincronizadas con OneDrive).
    """
    if os.name == 'nt':
        if path.startswith('\\\\?\\'):
            return path
        ap = os.path.abspath(path)
        if ap.startswith('\\\\'):
            return '\\\\?\\UNC\\' + ap[2:]
        return '\\\\?\\' + ap
    return path


def escribir_paquete(raiz, sello, lineas, ctx):
    """(carpeta, líneas finales). D80: con ctx['llaves'] (161-D2), diagnostic.zip.age y sin zip en claro; si el
    cifrado falla, en claro con aviso. Si algo falla, borra solo la carpeta que creó. W-04: todo bajo fs_path."""
    salida = fs_path(J(raiz, 'output'))
    os.makedirs(salida, exist_ok=True)
    for nombre in ['diagnose_' + sello] + ['diagnose_%s_%d' % (sello, i) for i in range(2, 10)]:
        carpeta = J(salida, nombre)
        try:
            os.mkdir(carpeta)
            break
        except FileExistsError:
            if nombre.endswith('_9'):
                raise
    try:
        fin, llaves, aviso = [L('omitidas', ctx['omitidas'])], ctx.get('llaves'), []
        if llaves:
            try:
                final = lineas + [L('cifrado', len(llaves))] + fin
                _zip(carpeta, _crlf(final), ctx)
                ctx['C'].cifrar_zip(J(carpeta, 'diagnostic.zip'), llaves)
            except Exception as exc:
                llaves, aviso = None, [L('cifrado_falla', nombre_excepcion(exc))]
        if not llaves:
            final = lineas + aviso + [L('claro')] + fin
            _zip(carpeta, _crlf(final), ctx)
        with open(J(carpeta, 'diagnostic.txt'), 'wb') as fh:
            fh.write(_crlf(final))
        os.mkdir(J(carpeta, 'local_only'))
        with open(J(carpeta, 'local_only', 'file_map.txt'), 'w', encoding='utf-8') as fh:
            fh.write('# Only for this computer; do not send it. Number, SHA-256 (first 8) and file of input/\n')
            fh.writelines(ln + '\n' for ln in ctx['correspondencia'])
    except BaseException:
        shutil.rmtree(carpeta, ignore_errors=True)
        raise
    return nombre, final[len(lineas):]


def _motor(raiz, ctx):
    """161-D2, solo con la copia íntegra y sin diario: la parte completa importa motor/."""
    from motor import diagnostico_completo
    ctx['C'] = diagnostico_completo
    return []


def main(raiz=RAIZ):
    ahora = datetime.now()
    RUTAS.clear()
    ctx = {'integra': False, 'omitidas': 0, 'zip': [], 'correspondencia': [], 'inicio': ahora,
           'presupuesto': PRESUPUESTO_S, 'L': L, 'rutas': RUTAS, 'excepcion': nombre_excepcion}
    ctx['diario'] = diario = leer_diario(raiz)
    cuerpo = _seccion('Integrity', integridad, raiz, ctx)
    modo = ('patch journal' if diario is not None else 'intact copy' if ctx['integra']
            else 'copy not checked' if ctx.get('sin_lista') else 'damaged copy')
    if modo == 'intact copy':
        cuerpo += _seccion('Full', _motor, raiz, ctx)
    C = ctx.get('C')
    lineas = [L('titulo', ahora.strftime('%Y-%m-%d %H:%M:%S')), L('modo_completo') if C else L('modo', modo)]
    lineas.append(L('producto', *[version_declarada(raiz, r) for r in (
        'motor/__init__.py', 'motor/netcap/constantes.py', 'motor/fmc_acp.py')]))
    lineas += cuerpo
    lineas.append(L('diario_no') if diario is None else L('diario_ilegible') if diario is False else
                  L('diario', diario['parche'], SENTIDOS[diario['sentido']], diario['paso']))
    secciones = [('Patch log', registro), ('Environment', ambiente), ('In-use marker', marca)]
    if C:   # 161-D2: antes de la entrada, que usa lo que quede del presupuesto (EG12)
        secciones += [('Configuration', C.configuracion), ('Runs', C.corridas), ('Check run', C.autoprueba)]
    for nombre, funcion in secciones + [('Input', entrada)]:
        lineas += _seccion(nombre, funcion, raiz, ctx)
    lineas, propias = validar(lineas)
    ctx['omitidas'] += propias
    for ln in lineas:
        if not ln.startswith('Input: file '):
            _decir(ln)
    try:
        nombre, finales = escribir_paquete(raiz, ahora.strftime('%Y%m%d_%H%M%S'), lineas, ctx)
    except Exception:
        _decir(L('omitidas', ctx['omitidas']))
        _decir(L('sin_paquete'))
        return 1
    for ln in finales:
        _decir(ln)
    _decir(L('paquete' if L('claro') in finales else 'paquete_age', nombre))
    return 0


def _pausa():
    try:
        if sys.stdin is not None and sys.stdout is not None and sys.stdin.isatty() and sys.stdout.isatty():
            input('Press Enter to close...')
    except (EOFError, KeyboardInterrupt, OSError, ValueError):
        pass


if __name__ == '__main__':
    if RAIZ not in sys.path:
        sys.path.insert(0, RAIZ)   # como process.py; 161-D1 no importa motor/
    try:
        codigo = main(RAIZ)
    except KeyboardInterrupt:
        codigo = 1
    except Exception as exc:   # garantía 5: nunca una traza
        _decir(L('error', nombre_excepcion(exc)))
        codigo = 1
    _pausa()
    sys.exit(codigo)
