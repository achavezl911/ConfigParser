# -*- coding: utf-8 -*-
"""Perfil de estructura de un archivo de texto sin prompts (ConfigParser 1.6.1, 161-H, EN-B1)

Solo para un archivo de texto que termina en skipped_unsupported con «sin prompts en el archivo»
(TEXT_WITHOUT_PROMPTS_MESSAGE); lo aplica run_pipeline tras process_file (profile_file), porque corrida va antes que
comandos_faltantes en el orden de capas de la fachada. Relee el archivo con la misma decodificación y limpieza que
FileProcessor (iter_file_lines y clean_line, con contadores aparte: los de info no cambian) y devuelve solo enteros,
el rango de la línea más larga (lista cerrada) y un veredicto de lista cerrada. Nunca guarda ni devuelve texto del
archivo (S-07): el motivo de la consola, files.csv, run.log y la traza salen de textos fijos con enteros.

- Comandos conocidos: los del catálogo de comandos_faltantes (KNOWN_COMMANDS: COMMAND_CATALOG y FILTER_RESOLVERS, sin
  el filtro «| …», en minúsculas y con un espacio entre palabras) y, desde EN-B2, los que despacha el registro de
  parsers para la familia de prompt genérica (find_parser de 'clish', que prueba también 'cisco'). La línea completa
  debe ser el comando: «run show version first» no lo es.
- cmd_bare: la línea empieza en columna 0 (EN-B3) y es un comando conocido, con un filtro «| …» opcional.
- cmd_decorated: lo es tras quitar rachas de «= - * # > _ :» y espacios a los lados, o una etiqueta de DECORATION_LABELS
  al inicio (sin distinguir mayúsculas), o las dos.
- prefixed_prompt: la línea no es un prompt, pero sí lo es al quitar un prefijo de PREFIX_TYPES (marca de tiempo,
  […], etiqueta: o espacios): casa PROMPT_PATTERNS y se aceptaría al comienzo de un archivo (la misma forma de
  comando que FileProcessor._accept). Se cuenta por tipo (prefix_*).
- config_sig: casa CONFIG_SNIFF_RE o empieza con «feature », «interface » o «vlan ».
- json_xml: su primer carácter visible (tras la sangría) es «{ } [ ] < "» (EN-B2: un JSON con sangría cuenta).

Modo script (ConfigParser 1.6.1, 161-I, EN-B2): con el veredicto script_without_prompts, profile_file llama a
read_script, que relee el archivo con ScriptProcessor (un FileProcessor en el que cada línea de comando, sola o
decorada, abre un comando como si tuviera el prompt «<equipo># <comando>»; las referencias usan los números de línea
reales). El nombre del equipo sale de script_device_name; con dos nombres distintos o sin nombre, el archivo sigue
omitido con el veredicto. Textos fijos en inglés: SCRIPT_MESSAGE (files.csv) y SCRIPT_WARNING (consola y run.log).
EN-B3: con el nombre del archivo hace falta un comando parsed con registros; un comando sin decoración solo cuenta en
columna 0; con contenido de FTD, la familia de CLISH; la traza lleva el estado final (evento «script_archivo»).
"""

import re

from .constantes import TEXT_WITHOUT_PROMPTS_MESSAGE
from .util import host_key, host_name, longest_names, observe
from .entradas import clean_line, iter_file_lines
from .parsers.registro import PARSER_REGISTRY, find_parser
from .comandos import casa_palabra
from .segmentacion import (CONFIG_SNIFF_RE, GENERIC_PROMPT_HOSTS, INFERRED_FILENAME_SOURCE, PROMPT_PATTERNS,
                           FileProcessor, Session, command_shape, hostname_from_filename)
from .comandos_faltantes import COMMAND_CATALOG, FILTER_RESOLVERS

VERDICTS = ('empty', 'script_without_prompts', 'prefixed_prompts', 'json_or_xml', 'other')
MAX_LEN_RANGES = ('<=80', '<=200', '<=1000', '>1000')
# files.csv (profile_counts), en este orden; run.log y la traza llevan además PREFIX_KEYS
COUNT_KEYS = ('lines', 'nonblank', 'max_len', 'cmd_bare', 'cmd_decorated', 'prefixed_prompt', 'config_sig',
              'json_xml')
PREFIX_KEYS = ('prefix_timestamp', 'prefix_bracket', 'prefix_label', 'prefix_spaces')

# Textos fijos por veredicto: solo llevan enteros
MESSAGES = {
    'script_without_prompts': ('Looks like a script capture without device prompts (%d commands on their own line). '
                               'Write the line "<device># <command>" before each command output and run again.'),
    'prefixed_prompts': ('Device prompts are preceded by other text (timestamps, brackets or a label) on %d lines. '
                         'Turn off timestamps or prefixes in the capture tool and capture again.'),
    'json_or_xml': ('Looks like JSON or XML output, not a CLI capture. Capture the text output of each command with '
                    'the device prompt ("<device># <command>").'),
    'empty': 'The file is empty.',
    'other': ('No device prompts or known configuration found. Each command must follow the device prompt '
              '("<device># <command>"); a full show tech-support or a full configuration backup is also accepted.'),
}

DECORATION = ' \t=-*#>_:'
DECORATION_LABELS = ('command:', 'cmd:', 'comando:', 'output of', 'salida de', 'executing', 'running')
_LABEL_RE = re.compile(r'(?:(?:command|cmd|comando)[ \t]*:|(?:output\s+of|salida\s+de|executing|running)(?![\w-]))',
                       re.I)
_TS = (r'(?:\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?'
       r'|[A-Z][a-z]{2} +\d{1,2},? +(?:\d{4} +)?\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?'
       r'|\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?)')
_SEP = r'[ \t]*(?:[-|:][ \t]*)?'
PREFIX_TYPES = (
    ('prefix_timestamp', re.compile(r'(?:\[%s\]|\(%s\)|%s)%s' % (_TS, _TS, _TS, _SEP))),
    ('prefix_bracket', re.compile(r'\[[^\]\r\n]{1,64}\]' + _SEP)),
    ('prefix_label', re.compile(r'[A-Za-z0-9][\w.\-]{0,63}:[ \t]*')),
    ('prefix_spaces', re.compile(r'[ \t]+')),
)
_CONFIG_STARTS = ('feature ', 'interface ', 'vlan ')
JSON_XML_FIRST = '{}[]<"'   # primer carácter visible de una línea de JSON o XML (EN-B2: también con sangría)


def _norm(text):
    return ' '.join(text.lower().split())


def _known_commands():
    cmds = set()
    for entries in COMMAND_CATALOG.values():
        for entry in entries:
            cmds.add(_norm(entry[0].partition('|')[0]))
    for by_platform in FILTER_RESOLVERS.values():
        for cmd in by_platform.values():
            cmds.add(_norm(cmd.partition('|')[0]))
    cmds.discard('')
    return frozenset(cmds)


KNOWN_COMMANDS = _known_commands()

# EN-B2: familia del despacho para un comando sin prompt. find_parser('clish', …) prueba los parsers de CLISH (FTD) y
# luego los de 'cisco', la familia del prompt genérico «<equipo># <comando>».
PARSER_LOOKUP_FAMILY = 'clish'
_FIRST_WORDS = {}   # tamaño del registro -> primeras palabras de sus especificaciones (o None: sin filtro previo)
# Palabras funcionales de una oración (inglés y español) que ningún comando de lectura lleva tras su primera palabra
PROSE_WORDS = frozenset(('the', 'and', 'then', 'also', 'each', 'every', 'of', 'on', 'to', 'for', 'with', 'from', 'is',
                         'are', 'this', 'that', 'please', 'de', 'del', 'la', 'el', 'los', 'las', 'para', 'por',
                         'con', 'que', 'cada', 'luego'))


def _first_words():
    """Primeras palabras de las especificaciones del registro para 'clish' y 'cisco' ('show:2', 'date', …): filtro
    previo barato antes de find_parser, que recorre todo el registro. Las comparaciones por función empiezan todas con
    show. Se recalcula si cambia el tamaño del registro (los parsers se registran al cargar la fachada)."""
    n = len(PARSER_REGISTRY)
    if n not in _FIRST_WORDS:
        words = set(['show:2'])
        for fams, spec, _func, _val in PARSER_REGISTRY:
            if 'cisco' not in fams and 'clish' not in fams or callable(spec):
                continue
            first = spec.split()[0]
            if first.endswith('?') or first.startswith('<'):
                words = None   # primera palabra opcional o un argumento: sin filtro previo
                break
            words.add(first)
        _FIRST_WORDS.clear()
        _FIRST_WORDS[n] = None if words is None else tuple(sorted(words))
    return _FIRST_WORDS[n]


def parser_command(text):
    """El texto completo (con un filtro «| …» opcional) es un comando que despacha el registro de parsers para la
    familia genérica, como lo despacharía FileProcessor._start_block. Algunas especificaciones aceptan palabras de más
    (<REST>, show interfaces <…>): para que la línea completa sea un comando, no cuenta si trae una palabra de
    PROSE_WORDS después de la primera o si termina en «. , ;» («show clock on each switch also helps.»)."""
    base = text.partition('|')[0]
    tokens = base.split()
    if not tokens or base.rstrip()[-1] in '.,;' or any(t.lower() in PROSE_WORDS for t in tokens[1:]):
        return False
    firsts = _first_words()
    if firsts is not None and not any(casa_palabra(tokens[0], w) for w in firsts):
        return False
    return find_parser(PARSER_LOOKUP_FAMILY, text.strip())[0] is not None


def is_known_command(text):
    """El texto es un comando conocido, con un filtro «| …» opcional al final (sin distinguir mayúsculas ni
    espacios repetidos): del catálogo (KNOWN_COMMANDS) o del despacho de parsers (parser_command)."""
    return _norm(text.partition('|')[0]) in KNOWN_COMMANDS or parser_command(text)


def undecorated(text):
    """El texto sin decoración (rachas de DECORATION a los lados y una etiqueta de DECORATION_LABELS al inicio), o
    None si no tenía decoración."""
    core = text.strip(DECORATION)
    m = _LABEL_RE.match(core)
    if m:
        core = core[m.end():].strip(DECORATION)
    return core if core != text.strip() else None


def command_line(text):
    """('cmd_bare', comando) si la línea empieza en columna 0 y (sin espacios a los lados) es un comando conocido;
    ('cmd_decorated', comando) si lo es sin su decoración (con o sin sangría); None si no. EN-B3: un comando sin
    decoración con sangría (show history, un banner) es salida. La usan el perfil (conteos) y el modo script (inicio
    de cada comando), con la misma línea limpia."""
    stripped = text.strip()
    if not stripped:
        return None
    if text[0] not in ' \t' and is_known_command(stripped):
        return 'cmd_bare', stripped
    core = undecorated(stripped)
    if core and is_known_command(core):
        return 'cmd_decorated', core
    return None


def _prompt_at_start(text):
    """Como FileProcessor._match_prompt al comienzo de un archivo (sin sesión ni show tech-support abierto): la
    primera familia de PROMPT_PATTERNS que casa decide, y el comando debe tener forma de comando."""
    if not text or text[0] in ' \t':
        return False
    for kind, rx in PROMPT_PATTERNS:
        m = rx.match(text)
        if not m:
            continue
        gd = m.groupdict()
        cmd, host = (gd.get('cmd') or '').strip(), gd.get('host')
        if kind == 'routeros' and gd.get('path') and cmd and not cmd.startswith(('/', ':')):
            cmd = gd['path'].strip() + ' ' + cmd
        if kind == 'clish':
            return bool(cmd)
        if host and host.strip().lower() in GENERIC_PROMPT_HOSTS:
            return True
        return not cmd or command_shape(kind, cmd)
    return False


def prefix_type(text):
    """El tipo de prefijo (clave de PREFIX_TYPES) que, quitado, deja un prompt; None si la línea ya es un prompt o
    si ningún prefijo lo deja."""
    if _prompt_at_start(text):
        return None
    for key, rx in PREFIX_TYPES:
        m = rx.match(text)
        if m and m.end() < len(text) and _prompt_at_start(text[m.end():]):
            return key
    return None


def max_len_range(n):
    for limit, label in ((80, '<=80'), (200, '<=200'), (1000, '<=1000')):
        if n <= limit:
            return label
    return '>1000'


class _Conteos(object):
    """Contadores de clean_line para la relectura: los de info (files.csv) no cambian."""
    ansi_removed = pager_removed = timestamps_removed = 0


def perfilar(info):
    """Perfil de estructura del archivo de info (ya pasado por sniff_text_file): {clave: entero} con COUNT_KEYS y
    PREFIX_KEYS (max_len es un rango de MAX_LEN_RANGES) y 'verdict' de VERDICTS. Ningún valor es texto del archivo."""
    p = dict.fromkeys(COUNT_KEYS + PREFIX_KEYS, 0)
    longest = 0
    stats = _Conteos()
    for _lineno, raw, _ended in iter_file_lines(info):
        text, _ts = clean_line(raw, stats)
        p['lines'] += 1
        longest = max(longest, len(text))
        stripped = text.strip()
        if not stripped:
            continue
        p['nonblank'] += 1
        found = command_line(text)
        if found is not None:
            p[found[0]] += 1
        kind = prefix_type(text)
        if kind is not None:
            p['prefixed_prompt'] += 1
            p[kind] += 1
        if CONFIG_SNIFF_RE.match(text) or text.startswith(_CONFIG_STARTS):
            p['config_sig'] += 1
        if stripped[0] in JSON_XML_FIRST:
            p['json_xml'] += 1
    p['max_len'] = max_len_range(longest)
    p['verdict'] = verdict(p)
    return p


def verdict(p):
    """Veredicto de la lista cerrada, en este orden."""
    if p['nonblank'] == 0:
        return 'empty'
    if p['cmd_bare'] + p['cmd_decorated'] >= 2:
        return 'script_without_prompts'
    if p['prefixed_prompt'] >= 2:
        return 'prefixed_prompts'
    if p['json_xml'] * 2 >= p['nonblank']:
        return 'json_or_xml'
    return 'other'


def counts_text(p, keys=COUNT_KEYS):
    """'clave=valor;…' en el orden de keys (enteros y el rango de max_len)."""
    return ';'.join('%s=%s' % (k, p[k]) for k in keys)


def message(p):
    """Motivo fijo del veredicto, solo con enteros."""
    v = p['verdict']
    if v == 'script_without_prompts':
        return MESSAGES[v] % (p['cmd_bare'] + p['cmd_decorated'])
    if v == 'prefixed_prompts':
        return MESSAGES[v] % p['prefixed_prompt']
    return MESSAGES[v]


def profile_file(run, info, numero):
    """Lo llama run_pipeline tras process_file con cada archivo; solo hace algo con un texto que quedó
    skipped_unsupported con TEXT_WITHOUT_PROMPTS_MESSAGE. El motivo pasa a ser el texto fijo del veredicto;
    files.csv lleva el veredicto y los conteos (COUNT_KEYS), y run.log y la traza (evento «perfil_archivo», después
    de «fin_archivo») una línea con todos los conteos. Si el perfil falla, queda el motivo de siempre y run.log lleva
    el tipo de excepción. Con script_without_prompts sigue read_script (modo script, EN-B2)."""
    if info.kind != 'text' or info.status != 'skipped_unsupported' or info.message != TEXT_WITHOUT_PROMPTS_MESSAGE:
        return
    try:
        p = perfilar(info)
    except Exception as exc:
        run.log('File %s: structure profile not computed (exception type: %s)' % (info.name, type(exc).__name__))
        return
    info.profile, info.profile_counts = p['verdict'], counts_text(p)
    info.message = message(p)
    detalle = counts_text(p, COUNT_KEYS + PREFIX_KEYS)
    run.log('File %s: structure profile %s (%s)' % (info.name, p['verdict'], detalle))
    observe(run.opts, 'perfil_archivo', numero=numero, veredicto=p['verdict'], conteos=detalle)
    if p['verdict'] == 'script_without_prompts':
        read_script(run, info, numero)


# =============================================================================
# MODO SCRIPT: CAPTURAS SIN PROMPTS (161-I, EN-B2)
# =============================================================================

SCRIPT_FAMILY = 'cisco'   # el prompt genérico «<equipo># <comando>»; la plataforma la deciden las firmas del contenido
# Fuente del nombre del equipo, en orden: (clave, texto fijo de files.csv y de la consola)
SCRIPT_SOURCES = (('config', 'the configuration (hostname)'), ('version', 'show version (Device name)'),
                  ('filename', 'the file name'))
SCRIPT_SOURCE_TEXT = dict(SCRIPT_SOURCES)
SCRIPT_MESSAGE = 'Read as a script capture without device prompts: %d commands; device name from %s.'
SCRIPT_WARNING = 'File %s: read as a script capture without device prompts (device name from %s).'
SCRIPT_NOT_READ = 'File %s: not read as a script capture (%s)'
SCRIPT_NOT_READ_REASONS = {'conflict': 'two different device names', 'none': 'no device name',
                           'no_records': 'device name only from the file name and no command with records'}
# Vías 1 y 2 del nombre: «hostname <n>» o «switchname <n>» en columna 0; «Device name: <n>» (NX-OS show version)
SCRIPT_NAME_RES = (('config', re.compile(r'^(?:hostname|switchname)[ \t]+(\S+)[ \t]*$')),
                   ('version', re.compile(r'^[ \t]*Device name:[ \t]*(\S+)[ \t]*$')))
_BIND_SOURCE = {'config': 'config', 'version': 'show version'}   # las fuentes que usan los parsers al fijarlo
# EN-B3: contenido de FTD (show running-config, encabezado de show version de CLISH, show inventory…). Con él, la
# sesión usa la familia de CLISH (como un prompt '>'): los comandos solo de CLISH (show network, show managers) tienen
# parser, y los de lina pasan a 'cisco' (find_parser). NX-OS e IOS siguen con SCRIPT_FAMILY.
FTD_CONTENT_RE = re.compile(r'^NGFW Version\b|\bThreat Defense\b')
SCRIPT_FTD_FAMILY = 'clish'


def _script_scan(info):
    """Una pasada por el archivo: (nombre, clave de SCRIPT_SOURCES o motivo, contenido de FTD)."""
    found = dict((key, []) for key, _rx in SCRIPT_NAME_RES)
    ftd = False
    stats = _Conteos()
    for _lineno, raw, _ended in iter_file_lines(info):
        text, _ts = clean_line(raw, stats)
        for key, rx in SCRIPT_NAME_RES:
            m = rx.match(text)
            if m and host_key(m.group(1)):
                found[key].append(m.group(1))
        if not ftd and FTD_CONTENT_RE.search(text):
            ftd = True
    names = sorted(set(host_name(n) for n in found['config'] + found['version']))
    if len(set(n for largos in longest_names(names).values() for n in largos)) > 1:
        return None, 'conflict', ftd
    for key, _rx in SCRIPT_NAME_RES:
        if found[key]:
            return found[key][0], key, ftd
    name = hostname_from_filename(info.name)
    return (name, 'filename', ftd) if name else (None, 'none', ftd)


def script_device_name(info):
    """Nombre del equipo de una captura de script: (nombre, clave de SCRIPT_SOURCES) por la primera vía que lo trae
    (configuración, show version, nombre del archivo), o (None, 'conflict') si las vías 1 y 2 traen dos nombres
    distintos (comparados con same_host), o (None, 'none') si no hay ninguno."""
    return _script_scan(info)[:2]


class ScriptProcessor(FileProcessor):
    """FileProcessor de una captura de script: cada línea de comando (command_line: sola en columna 0 o decorada) es
    un prompt «<equipo># <comando>» de la familia genérica (o «<equipo>> <comando>» de CLISH si el contenido es de
    FTD), con el equipo ya fijado al abrir la sesión. Lo demás (salida, lo anterior al primer comando, redacción,
    parsers y referencias con la línea real) es el FileProcessor de siempre. Con el nombre del archivo (vía 3), la
    sesión se descarta si ningún comando quedó parsed con registros (script_rejected)."""

    def __init__(self, info, run, name, source, family=SCRIPT_FAMILY):
        FileProcessor.__init__(self, info, run)
        self.script_name = name
        self.script_source = source
        self.script_family = family
        self.script_commands = 0
        self.script_rejected = False

    def process(self):
        s = self.session = Session(self.script_family)
        if self.script_source == 'filename':
            # Como FileProcessor._close_session sin nombre del equipo: fuente INFERIDO y sin nombre para mostrar
            s.host = host_key(self.script_name)
            s.dev.facts['device_id_source'] = INFERRED_FILENAME_SOURCE
        else:
            self.bind_host(self.script_name, _BIND_SOURCE[self.script_source])
        FileProcessor.process(self)

    def _match_prompt(self, text):
        found = command_line(text)
        if found is None:
            return None
        self.config_mode, self.prompt_mode = False, None
        self.script_commands += 1
        return self.script_family, None, found[1]

    # 1.8.0: la captura es de un solo equipo, con el nombre ya fijado (el del archivo es inferido): ni otro nombre en una
    # salida ni un 'exit' abren otro
    def _other_device(self, *_a):
        return False

    def _told_name(self, text):
        pass

    def _close_session(self):
        # EN-B3 (a): con el nombre del archivo, un documento con comandos sueltos no es un equipo
        s = self.session
        if s is not None and self.script_source == 'filename' and not any(
                c['status'] in ('parsed', 'no_end') and c['records'] for c in s.dev.commands):
            self.session = None
            self.script_rejected = True
            return
        FileProcessor._close_session(self)


_INFO_FIELDS = ('devices', 'message', 'message_cites_input', 'ansi_removed', 'pager_removed', 'timestamps_removed',
                'annotations_removed', 'commands_rejoined', 'commands_rebuilt', 'modifying_commands')


def read_script(run, info, numero):
    """Modo script de un texto con el veredicto script_without_prompts: lo procesa otra vez con ScriptProcessor. Con
    el nombre del equipo, queda parsed con SCRIPT_MESSAGE, una advertencia (SCRIPT_WARNING: código 2) y el evento
    «script_archivo» de la traza con el estado final. Sin nombre, con dos nombres, con el nombre del archivo y ningún
    comando con registros, o si falla, sigue omitido con el veredicto del perfil y run.log dice por qué (texto fijo o
    el tipo de excepción; EN-G: una excepción deja además el evento «error_archivo» en la traza). Los contadores de
    info vuelven a cero antes de la relectura; si no se lee, vuelven los de antes, y las líneas y advertencias de la
    relectura salen de run.log."""
    try:
        name, source, ftd = _script_scan(info)
    except Exception as exc:
        run.log('File %s: script capture not read (exception type: %s)' % (info.name, type(exc).__name__))
        observe(run.opts, 'error_archivo', numero=numero, excepcion=exc)   # EN-G: la traza lleva su evento
        return
    if name is None:
        run.log(SCRIPT_NOT_READ % (info.name, SCRIPT_NOT_READ_REASONS[source]))
        return
    before = dict((k, getattr(info, k)) for k in _INFO_FIELDS)
    logs, warnings = len(run.logs), run.warnings

    def rollback(line):
        for k, v in before.items():
            setattr(info, k, v)
        del run.logs[logs:]
        run.warnings = warnings
        run.log(line)

    info.devices, info.message, info.message_cites_input = set(), '', False
    info.ansi_removed = info.pager_removed = info.timestamps_removed = 0
    info.annotations_removed = info.commands_rejoined = 0
    info.commands_rebuilt, info.modifying_commands = [], []
    try:
        sp = ScriptProcessor(info, run, name, source, SCRIPT_FTD_FAMILY if ftd else SCRIPT_FAMILY)
        sp.process()
    except Exception as exc:
        rollback('File %s: script capture not read (exception type: %s)' % (info.name, type(exc).__name__))
        observe(run.opts, 'error_archivo', numero=numero, excepcion=exc)   # EN-G: como cualquier otro archivo
        return
    if sp.script_rejected:
        rollback(SCRIPT_NOT_READ % (info.name, SCRIPT_NOT_READ_REASONS['no_records']))
        return
    if not info.devices:   # no debería pasar con 2 comandos o más: sigue omitido
        rollback(SCRIPT_NOT_READ % (info.name, 'no commands'))
        return
    notes = info.message
    info.status = 'parsed'
    info.script_source = source
    info.message = SCRIPT_MESSAGE % (sp.script_commands, SCRIPT_SOURCE_TEXT[source]) + ('; ' + notes if notes else '')
    run.warn(SCRIPT_WARNING % (info.name, SCRIPT_SOURCE_TEXT[source]))
    observe(run.opts, 'script_archivo', numero=numero, estado=info.status, equipos=len(info.devices))
