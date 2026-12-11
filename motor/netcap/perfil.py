# -*- coding: utf-8 -*-
"""Perfil de estructura de un archivo de texto sin prompts (ConfigParser 1.6.1, 161-H, EN-B1)

Solo para un archivo de texto que termina en skipped_unsupported con «sin prompts en el archivo»
(TEXT_WITHOUT_PROMPTS_MESSAGE); lo aplica run_pipeline tras process_file (profile_file), porque corrida va antes que
comandos_faltantes en el orden de capas de la fachada. Relee el archivo con la misma decodificación y limpieza que
FileProcessor (iter_file_lines y clean_line, con contadores aparte: los de info no cambian) y devuelve solo enteros,
el rango de la línea más larga (lista cerrada) y un veredicto de lista cerrada. Nunca guarda ni devuelve texto del
archivo (S-07): el motivo de la consola, files.csv, run.log y la traza salen de textos fijos con enteros.

- Comandos conocidos (KNOWN_COMMANDS): los del catálogo de comandos_faltantes (COMMAND_CATALOG y FILTER_RESOLVERS),
  sin el filtro «| …», en minúsculas y con un espacio entre palabras. No es una lista nueva.
- cmd_bare: la línea (sin espacios a los lados) es un comando conocido, con un filtro «| …» opcional.
- cmd_decorated: lo es tras quitar rachas de «= - * # > _ :» y espacios a los lados, o una etiqueta de DECORATION_LABELS
  al inicio (sin distinguir mayúsculas), o las dos.
- prefixed_prompt: la línea no es un prompt, pero sí lo es al quitar un prefijo de PREFIX_TYPES (marca de tiempo,
  […], etiqueta: o espacios): casa PROMPT_PATTERNS y se aceptaría al comienzo de un archivo (la misma forma de
  comando que FileProcessor._accept). Se cuenta por tipo (prefix_*).
- config_sig: casa CONFIG_SNIFF_RE o empieza con «feature », «interface » o «vlan ».
- json_xml: empieza con «{», «[» o «<» (sin contar la sangría).
"""

import re

from .constantes import TEXT_WITHOUT_PROMPTS_MESSAGE
from .util import observe
from .entradas import clean_line, iter_file_lines
from .segmentacion import CONFIG_SNIFF_RE, GENERIC_PROMPT_HOSTS, PROMPT_PATTERNS, command_shape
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


def is_known_command(text):
    """El texto es un comando conocido, con un filtro «| …» opcional al final (sin distinguir mayúsculas ni
    espacios repetidos)."""
    return _norm(text.partition('|')[0]) in KNOWN_COMMANDS


def undecorated(text):
    """El texto sin decoración (rachas de DECORATION a los lados y una etiqueta de DECORATION_LABELS al inicio), o
    None si no tenía decoración."""
    core = text.strip(DECORATION)
    m = _LABEL_RE.match(core)
    if m:
        core = core[m.end():].strip(DECORATION)
    return core if core != text.strip() else None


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
        if is_known_command(stripped):
            p['cmd_bare'] += 1
        else:
            core = undecorated(stripped)
            if core and is_known_command(core):
                p['cmd_decorated'] += 1
        kind = prefix_type(text)
        if kind is not None:
            p['prefixed_prompt'] += 1
            p[kind] += 1
        if CONFIG_SNIFF_RE.match(text) or text.startswith(_CONFIG_STARTS):
            p['config_sig'] += 1
        if stripped.startswith(('{', '[', '<')):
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
    el tipo de excepción."""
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
