# -*- coding: utf-8 -*-
"""Funciones de apoyo sin estado (rutas, hashes, texto, nombres seguros, celdas)"""

import datetime
import hashlib
import os
import re


# =============================================================================
# UTILIDADES GENERALES
# =============================================================================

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


# ConfigParser 1.6.1 (W-07): reintentos ante PermissionError, cuando otro programa (antivirus, respaldo) abre un archivo
# recién creado sin compartirlo; como el aplicador de parches, RETRY_ATTEMPTS intentos con RETRY_SECONDS entre uno y
# otro. Netcap no importa time: la pausa la da quien corre (Options.retry_wait); sin ella, un solo intento, como antes.
RETRY_ATTEMPTS = 5
RETRY_SECONDS = 1.0


def with_retries(opts, function, *args):
    """function(*args); ante PermissionError, otra vez tras opts.retry_wait(RETRY_SECONDS), hasta RETRY_ATTEMPTS."""
    wait = getattr(opts, 'retry_wait', None)
    attempts = RETRY_ATTEMPTS if wait is not None else 1
    for attempt in range(1, attempts + 1):
        try:
            return function(*args)
        except PermissionError:
            if attempt == attempts:
                raise
            wait(RETRY_SECONDS)


def sha256_file(path):
    """SHA-256 de un archivo, leído en bloques."""
    h = hashlib.sha256()
    with open(fs_path(path), 'rb') as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


# ConfigParser 1.6.1 (161-C): observador opcional de la corrida (Options.observer). Netcap no sabe quién lo usa: lo
# llama con el nombre del evento y un dict con estos campos, siempre los mismos. Sin observador, nada cambia.
# Devuelven algo solo 'carpeta' (el nombre del archivo del observador en local_only/, que el autochequeo de secretos
# no lee y que no va al paquete), 'error_archivo' y 'excepcion' (una referencia corta para la consola, o None).
OBSERVER_EVENTS = {
    'carpeta': ('carpeta',),                                       # --output ya preparado
    'inicio_archivo': ('numero', 'extension', 'tamano', 'sha256'),   # antes de leer el archivo número n
    'error_archivo': ('numero', 'excepcion'),                        # excepción atrapada en process_file
    'error_comando': ('numero', 'excepcion'),                        # 1.6.1 (161-D2): falla de un parser
    'perfil_archivo': ('numero', 'veredicto', 'conteos'),            # 1.6.1 (161-H): perfil de un texto sin prompts
    'fin_archivo': ('numero', 'estado', 'equipos'),
    'script_archivo': ('numero', 'estado', 'equipos'),             # 1.6.1 (EN-B3): estado final del modo script
    'depuracion': ('depurar',),                                      # texto -> texto, la depuración de run.log
    'fatal': ('excepcion',),                                         # FatalError dentro de run_guarded
    'excepcion': ('excepcion',),                                     # excepción inesperada dentro de run_guarded
}


def observe(opts, event, **fields):
    """Llama al observador de opts (si hay) con el evento y sus campos fijos. Lo que falle en el observador no
    cambia la corrida (devuelve None)."""
    observer = getattr(opts, 'observer', None)
    if observer is None:
        return None
    if sorted(fields) != sorted(OBSERVER_EVENTS[event]):
        raise ValueError('evento %s con campos distintos de OBSERVER_EVENTS' % event)
    try:
        return observer(event, fields)
    except Exception:
        return None


def norm_space(text):
    """Colapsa espacios en blanco."""
    return ' '.join(text.split())


def si_no(value):
    """Convierte un booleano en 'yes'/'no' ('' si es None)."""
    if value is None:
        return ''
    return 'yes' if value else 'no'


def to_int(value, default=None):
    """Convierte a entero quitando separadores de miles; default si no se puede."""
    if value is None:
        return default
    s = str(value).strip().replace(',', '').replace('_', '')
    if not s:
        return default
    try:
        return int(s)
    except ValueError:
        try:
            return int(float(s))
        except (ValueError, OverflowError):
            return default


FAILOVER_PROMPT_SEGMENTS = ('pri', 'sec', 'act', 'stby', 'primary', 'secondary', 'active', 'standby')
# Nunca una palabra que también se use en el nombre de un equipo (sw, core, backup, site): same_host los juntaría
DOMAIN_SUFFIXES = ('local', 'lan', 'lab', 'com', 'net', 'org', 'corp', 'int', 'internal', 'intra', 'intranet', 'home', 'mx', 'edu',
                   'gov', 'gob', 'io', 'co', 'us', 'es', 'ar', 'cl', 'br', 'pe', 'example', 'test', 'localdomain')


MAC_NAME_RE = re.compile(r'^(?:[0-9a-f]{4}([.-])[0-9a-f]{4}\1[0-9a-f]{4}|[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\2){4}[0-9a-f]{2}|'
                         r'[0-9a-f]{12})$', re.I)


def is_mac_name(name):
    """True si lo que un vecino da por nombre es una MAC, con puntos, guiones, dos puntos o sin separar."""
    return bool(MAC_NAME_RE.match((name or '').strip()))


def _without_domain(parts):
    """Las partes de un nombre con puntos sin las de su dominio. El nombre llega hasta su última parte con cifras
    ('MX.GDL.SW01.empresa.com'); lo que sigue es un dominio si son dos partes o más, o si termina como uno. Sin cifras, solo es
    seguro si termina como un dominio y delante hay una o dos partes ('core.empresa.com'); 'GDL.SW.CORE' es un nombre entero."""
    end = len(parts)
    while end > 1 and parts[end - 1].lower() in DOMAIN_SUFFIXES:
        end -= 1
    digits = [i for i, p in enumerate(parts) if re.search(r'\d', p)]
    if digits:
        return parts[:digits[-1] + 1] if end < len(parts) or len(parts) - digits[-1] > 2 else parts
    return parts[:1] if end < len(parts) and end <= 2 else parts


def host_name(name):
    """El nombre de un equipo como host_key, pero con su dominio: lo que compara same_host."""
    n = (name or '').strip().strip('"\'').rstrip('.')
    return host_key(n) if '/' in n else n.lower()


def _with_domain(whole, name):
    """True si whole es name con un dominio: lo que sigue trae otro punto y su última parte, letras ('ftd1.planta.site01'), o es
    un sufijo conocido. Con una sola palabra desconocida es otro equipo: 'sw1' y 'sw1.2', 'mty' y 'mty.sw03'."""
    tail = whole[len(name) + 1:] if whole.startswith(name + '.') else ''
    return tail in DOMAIN_SUFFIXES or '.' in tail and re.search('[a-z]', tail.rpartition('.')[2]) is not None


def same_host(a, b):
    """True si dos nombres enteros (host_name) son del mismo equipo: iguales, o uno es el otro con un dominio ('sw1' y
    'sw1.empresa.com'). 'gdl.sw.core' y 'gdl.sw.acceso' son dos. host_key puede traer el dominio a medias: no sirve aquí."""
    return a == b or _with_domain(a, b) or _with_domain(b, a)


def names_of(name, names):
    """Los de la lista que pueden ser ese nombre (same_host). Uno con dominio es del más largo de los cortos: con 'mty' y 'mty.sw03',
    'mty.sw03.empresa.com' es el segundo."""
    out = [n for n in names if same_host(n, name)]
    return [n for n in out if not any(x.startswith(n + '.') and _with_domain(name, x) and not _with_domain(x, n) for x in out)]


def longest_names(names):
    """{nombre: los más largos de la lista que pueden ser él (same_host)}. Con varios no se sabe cuál es."""
    out = {}
    for n in names:
        longer = [m for m in names if m == n or _with_domain(m, n) and n in names_of(m, names)]
        out[n] = sorted(m for m in longer if not any(_with_domain(x, m) for x in longer))
    return out


def host_key(name):
    """device_id: hostname en minúsculas, sin dominio ni sufijo de failover. El contexto de un ASA multicontexto
    ('fw/CLIENTE-A') es parte del equipo: cada contexto es un firewall distinto ('fw_cliente-a')."""
    if not name:
        return ''
    n = name.strip().strip('"\'')
    parts = n.split('/')
    n = parts[0].rstrip('.')
    ctx = [p for p in parts[1:] if p and p.lower() not in FAILOVER_PROMPT_SEGMENTS]
    if is_mac_name(n):   # 1.8.0 (D-145): 0011.aabb.cc01 no es un nombre con dominio
        return n.lower()
    if not re.match(r'^\d+\.\d+\.\d+\.\d+$', n) and '.' in n:
        n = '.'.join(_without_domain(n.split('.')))
    key = n.lower()
    if ctx:
        key += '_' + ctx[0].lower()
    return key


def ref(file_name, line_start, line_end=None):
    """Referencia de evidencia archivo:línea o archivo:inicio-fin."""
    if line_end is None or line_end == line_start:
        return '%s:%s' % (file_name, line_start)
    return '%s:%s-%s' % (file_name, line_start, line_end)


# 1.5.0 (D27): sello ISO 8601 con zona explícita ('2026-12-04T10:00:00Z', '2026-12-04T04:00:00-06:00')
ISO_ZONED_RE = re.compile(r'(?<![\d-])(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d)(?:[.,]\d+)?)?(Z|[+-]\d\d:\d\d)'
                          r'(?![\w:])')
# Sello en el nombre del archivo: '<equipo>_<AAAAMMDDTHHMM[SS]Z>.<ext>'
FILENAME_STAMP_RE = re.compile(r'^.+_(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)?Z\.[A-Za-z0-9]+$')


def _utc_or_none(y, mo, d, h, mi, s, zone):
    try:
        dt = datetime.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s or 0))
    except ValueError:
        return None
    if zone and zone != 'Z':
        hh, mm = int(zone[1:3]), int(zone[4:6])
        if hh > 23 or mm > 59:
            return None
        delta = datetime.timedelta(hours=hh, minutes=mm)
        dt = dt - delta if zone[0] == '+' else dt + delta
    return dt


def iso_utc(text):
    """1.5.0 (D27): primer sello ISO 8601 con zona explícita (Z u offset ±hh:mm) del texto -> datetime UTC sin
    tzinfo, o None. Un sello sin zona nunca es una referencia de hora."""
    for m in ISO_ZONED_RE.finditer(text or ''):
        dt = _utc_or_none(*m.groups())
        if dt is not None:
            return dt
    return None


def filename_utc(name):
    """1.5.0 (D27): hora UTC del sello del nombre del archivo ('lab-r1_20261204T1043Z.txt') o None."""
    m = FILENAME_STAMP_RE.match((name or '').replace('\\', '/').rsplit('/', 1)[-1])
    return _utc_or_none(*(m.groups() + ('Z',))) if m else None


def strip_version_zeros(version):
    """17.15.03 -> 17.15.3 (sin ceros a la izquierda por componente)."""
    parts = version.split('.')
    out = []
    for p in parts:
        out.append(re.sub(r'^0+(\d)', r'\1', p))
    return '.'.join(out)


MONTHS = {'jan': 1, 'feb': 2, 'mar': 3, 'apr': 4, 'may': 5, 'jun': 6, 'jul': 7, 'aug': 8, 'sep': 9,
          'oct': 10, 'nov': 11, 'dec': 12}


def normalize_cisco_timestamp(text):
    """'09:12:44.120 UTC Nov 20 2026' o '17:42:42 EST Wed Nov 25 2026' -> '2026-11-20 09:12:44 UTC'."""
    m = re.search(r'(\d{1,2}):(\d{2}):(\d{2})(?:\.\d+)?\s+(\S+)\s+(?:[A-Za-z]{3}\s+)?([A-Za-z]{3})\s+(\d{1,2})\s+(\d{4})',
                  text)
    if not m:
        return text.strip()
    hh, mi, ss, tz, mon, day, year = m.groups()
    mon_n = MONTHS.get(mon.lower()[:3])
    if not mon_n:
        return text.strip()
    return '%s-%02d-%02d %02d:%s:%s %s' % (year, mon_n, int(day), int(hh), mi, ss, tz)


# =============================================================================
# CONSTRUCCIÓN DE TABLAS
# =============================================================================

def _cell(v):
    """Valor de celda: None -> '', bool -> si/no, listas -> ';'."""
    if v is None:
        return ''
    if isinstance(v, bool):
        return 'yes' if v else 'no'
    if isinstance(v, (list, tuple, set)):
        return ';'.join(str(x) for x in v)
    return str(v)


def _unique(seq):
    out = []
    for x in seq:
        if x not in out:
            out.append(x)
    return out


def dot_id(s):
    return '"%s"' % _cell(s).replace('"', "'")


def human_seconds(sec):
    """-6061 -> '1 h 41 min'; -376763188 -> '4360 days'."""
    a = abs(int(sec))
    if a >= 86400:
        return '%d days' % (a // 86400)
    if a >= 3600:
        return '%d h %d min' % (a // 3600, a % 3600 // 60)
    if a >= 60:
        return '%d min' % (a // 60)
    return '%d s' % a


def _is_link_or_junction(p):
    """Enlace simbólico o unión (junction) de Windows."""
    try:
        if os.path.islink(p):
            return True
        isj = getattr(os.path, 'isjunction', None)
        if isj is not None and isj(p):
            return True
        if os.path.isdir(p):
            return os.path.normcase(os.path.realpath(p)) != os.path.normcase(os.path.abspath(p)) and \
                os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(p)))) == \
                os.path.normcase(os.path.dirname(os.path.abspath(p)))
    except OSError:
        return True
    return False


WINDOWS_RESERVED_NAMES = frozenset(['con', 'prn', 'aux', 'nul'] + ['com%d' % i for i in range(1, 10)] +
                                   ['lpt%d' % i for i in range(1, 10)])


def safe_name(s, max_len=120):
    """Nombre de archivo seguro; los nombres reservados de Windows (CON, NUL, COM1...) llevan '_' delante.

    1.6.0 (D39): si pasa de max_len queda <primeros 30>~<8 hex>~<últimos max_len - 40> (8 hex = inicio del SHA-256
    de s en UTF-8): el mismo en cada corrida y distinto para orígenes distintos. El '_' de un nombre reservado se
    pone antes de acotar, así cuenta en el límite; el resultado acotado no es reservado (su primer segmento antes
    del '.' es el de out o lleva '~'). 'surrogatepass': un nombre de archivo con bytes no UTF-8 no lanza error."""
    out = re.sub(r'[^A-Za-z0-9._-]+', '_', s)
    if out.split('.')[0].lower() in WINDOWS_RESERVED_NAMES:
        out = '_' + out
    if len(out) > max_len:
        out = '%s~%s~%s' % (out[:30], hashlib.sha256(s.encode('utf-8', 'surrogatepass')).hexdigest()[:8],
                            out[len(out) - (max_len - 40):])
    return out


def program_sha256(base=None):
    """Huella del programa: SHA-256 de la lista «<sha256>  <ruta>» (formato de sha256sum, una línea por archivo,
    ordenada por ruta) de netcap_parser.py y de todos los .py del paquete netcap/. Lanza OSError si falta alguno."""
    if base is None:
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rutas = ['netcap_parser.py']
    for raiz, dirs, nombres in os.walk(os.path.join(base, 'netcap')):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        rel = os.path.relpath(raiz, base).replace(os.sep, '/')
        rutas.extend(rel + '/' + n for n in nombres if n.endswith('.py'))
    h = hashlib.sha256()
    for rel in sorted(rutas):
        h.update(('%s  %s\n' % (sha256_file(os.path.join(base, *rel.split('/'))), rel)).encode('utf-8'))
    return h.hexdigest()
