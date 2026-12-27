# -*- coding: utf-8 -*-
"""Reconocer equipos, prompts y comandos dentro de un archivo (FileProcessor)"""

import datetime
import os
import re

from .constantes import (CAPTURE_ANNOTATION_RE, CAPTURE_ANNOTATION_UTC_RE, COMMAND_ERROR_RE, CONTROL_COMMAND_RE,
                         ECHO_LOSS_PREFIXES, KNOWN_COMMAND_RE, MODIFYING_COMMAND_RE, SESSION_END_RE, SESSION_HOP_RE,
                         TECH_NO_PARSER_RE, TECH_PRELUDE_RE, TECH_SECTION_RE, is_show_tech)
from .comandos import RUNNING_CONFIG_FILTER, RUNNING_CONFIG_FILTER_NXOS, command_matches, exclusiones
from .util import FAILOVER_PROMPT_SEGMENTS, filename_utc, host_key, host_name, iso_utc, observe, ref, same_host
from .entradas import PAGER_QUIT_RE, SYSLOG_LINE_RE, ancho_paginador, clean_line, iter_file_lines, pager_mark
from .redaccion.contexto import INTERFAZ_RE, en_zona, partes_depurables, valores, zonas_de_texto
from .redaccion.reglas import CLASS_CANDIDATE, CLASS_PUBLIC_BLOCK, CLASS_SECRET, ROS_EXPORT_HEADER_RE
from .redaccion.candidatos import FREE_TEXT_PARSERS, vistos
from .redaccion.redactor import BANNER_START_RE, Redactor
from .redaccion.crudo import (TECH_RAW_REASON, raw_block_secret_reason, raw_candidate_redact, tapar_columnas,
                              tapar_con_lector, tech_raw_safe, ver)
from .fuentes import CONFIG, FINALES, estado_de_error, mal_tecleado, no_admitido, no_reconocida, trae_cierre
from .modelo import Block, DeviceData
from .parsers.registro import find_parser, identidad
from .parsers.comunes import RANCID_HEADER_RE
from .copias import abrir_copia


# =============================================================================
# SEGMENTACIÓN EN EQUIPOS Y COMANDOS (sección 5.4)
# =============================================================================

PROMPT_PATTERNS = [
    ('pfsense', re.compile(r'^\[(?P<ver>[^\]\s]+)\]\[(?P<user>[^@\]\s]+)@(?P<host>[^\]\s]+)\](?P<path>[^:\s]*): ?(?P<cmd>.*)$')),
    # 1.8.0: en modo seguro '<SAFE>' va en lugar del '>' ('/ip route<SAFE> print'), o delante del menú
    ('routeros', re.compile(r'^\[(?P<user>[^@\]\s]+)@(?P<host>[^\]]+?)\] ?(?:<SAFE> ?(?=(?:/(?:(?! where )[\w\-/ ])*)?>))?'
                            r'(?P<path>/[^<>]*?)?\s?(?:<SAFE>|>) ?(?P<cmd>.*)$')),
    ('hios', re.compile(r'^[!*]?\((?P<host>[A-Za-z0-9][\w .\-]*?)\) ?(?:\([^)]*\))? ?[#>] ?(?P<cmd>.*)$')),
    ('edgeos', re.compile(r'^(?P<user>[\w.\-]+)@(?P<host>[A-Za-z0-9][\w.\-]*):(?P<path>[^\s$#]*)[$#] ?(?P<cmd>.*)$')),
    ('clish', re.compile(r'^>(?: ?(?P<cmd>[a-z$].*))?\s*$')),
    ('cisco', re.compile(r'^(?P<host>[A-Za-z0-9][\w.\-]*(?:/[\w.\-]+)*)(?P<mode>\((?:config|cfg)[^)]*\))?(?P<mark>[#>]) ?(?P<cmd>.*)$')),
]

# 1.8.0: en ADE-OS (Cisco ISE) el prompt es 'equipo/usuario#'. Estas líneas solo las escribe él: en show
# version, show udi, show application status ise y su configuración. En ASA, tras la barra va un contexto, que es otro
# firewall
ADE_OS_RE = re.compile(r'^(?:Cisco Application Deployment Engine OS Release|'
                       r'ADE-OS (?:Build Version|System Architecture)|ISE PROCESS NAME +STATE|'
                       r'SPID: *(?:ISE|SNS)-|service sshd |logging loglevel )')
CONFIG_SNIFF_RE = re.compile(r'^(?:: Saved|ASA Version|NGFW Version|Building configuration|Current configuration|'
                             r'hostname\s+\S+|version\s+\d+\.\d+)')

GENERIC_PROMPT_HOSTS = ('cisco controller',)
# 1.8.0: comandos que solo existen, o con los que se empieza, en el CLISH del FTD. Su prompt ('>') no trae nombre: con uno de
# estos abre sesión nueva aunque haya otro equipo abierto (docs/netcap/SUPUESTOS.md, «CLISH de FTD»)
CLISH_START = ('show:2 version:2', 'show:2 network:2', 'show:2 managers:3', 'show:2 access-control-config:2')
# Desde el CLISH se pasa a otro prompt del mismo equipo, que sí trae nombre: el de lina o el del shell
CLISH_HOP_RE = re.compile(r'^(?:system\s+support\s+diagnostic-cli|expert)\b', re.I)
# Dónde dice su nombre un equipo cuyo prompt no lo trae: (familia, comando, línea, fuente)
NAME_LINES = (('clish', 'show:2 version:2', re.compile(r'^-+\[\s*(\S+)\s*\]-+\s*$'), 'show version'),
              ('clish', 'show:2 network:2', re.compile(r'^Hostname\s*:\s*(\S+)\s*$'), 'show network'),
              ('clish', 'show:2 running-config:3', re.compile(r'^hostname\s+(?!firepower\s*$)(\S+)\s*$'), 'config'),
              ('hios', 'show:2 sysinfo:4', re.compile(r'^System Name\.+\s*(\S+)\s*$'), 'show sysinfo'))
# Inicio de sesión entre dos comandos: lo que sigue puede ser de otro equipo
LOGIN_RE = re.compile(r"^(?:login as:|\S+@\S+'s password:|Last login:|Copyright \d{4}-\d{4}, Cisco and/or its affiliates)")
FTD_DEFAULT_HOST = 'firepower'   # nombre de fábrica de lina: no contradice al que da el CLISH
RANCID_FAMILIES = {
    'cisco': ('cisco', 'show running-config'), 'cisco-nx': ('cisco', 'show running-config'),
    'cisco-xr': ('cisco', 'show running-config'), 'ios': ('cisco', 'show running-config'),
    'asa': ('cisco', 'show running-config'), 'pix': ('cisco', 'show running-config'),
    'vyos': ('edgeos', 'show configuration commands'), 'edgemax': ('edgeos', 'show configuration commands'),
    'ubnt': ('edgeos', 'show configuration commands'), 'edgerouter': ('edgeos', 'show configuration commands'),
}

# Comandos de shell (pfSense/FreeBSD) pegados sin prompt: solo se aceptan si el archivo aún no tiene prompts.
BARE_COMMAND_RE = re.compile(
    r'^(?:date|uptime|hostname|cat /etc/version|ifconfig(?: -a| [a-z]+\d+)?|netstat -[a-z]+(?: -f inet6?)?|'
    r'arp -an|sockstat(?: -[0-9a-z]+)*|pfctl -s ?[A-Za-z]+(?: -v+)?|pfctl -t \S+ -T show|'
    r'swanctl --list-(?:sas|conns)|(?:cat|grep .*) \S*config\.xml)\s*$', re.I)

# 1.8.0: marca de less, el paginador de EdgeOS y VyOS. Ninguna salida suya empieza con ':'; '::' es una dirección IPv6
LESS_RE = re.compile(r'^:(?!:) ?')
# Línea de su configuración en un archivo sin prompt. En RouterOS ':set' es un comando, y ninguno de estos sigue a 'set'
EDGE_SET_RE = re.compile(r'^set (?:firewall|interfaces|load-balance|nat|policy|port-forward|protocols|qos|service|system|'
                         r'traffic-control|traffic-policy|vpn|zone-policy) [a-z]')

# router.db de RANCID: "equipo;tipo;estado"
ROUTER_DB_RE = re.compile(r'^(?:[\w.:-]+;[\w-]+;[A-Za-z][\w-]*\s*(?:;|$)|[\w.-]+:[\w-]+:[A-Za-z][\w-]*\s*(?::|$))')

# 1.8.0: en modo configuración IOS recorta a 20 letras el nombre del prompt [supuesto: docs/ARQUITECTURA.md §21.9]
CONFIGURE_RE = re.compile(r'^conf(?:i\w*)?(?:\s+t\w*)?\s*$', re.I)
DO_RE = re.compile(r'^do\s+(?=sh)', re.I)
CONFIG_PROMPT_NAME = 20

# 1.8.0: eco de un comando que no cabe en la línea (FileProcessor._cut_echo). Con 80 columnas quedan a la vista al menos 60
CUT_COMMAND = '$ (command cut on the screen)'
CUT_KINDS = ('cisco', 'hios', 'clish')
CATALOG_FILTERS = (RUNNING_CONFIG_FILTER, RUNNING_CONFIG_FILTER_NXOS)
CUT_LINE, CUT_TAIL, CUT_HEAD = 60, 20, 44
SHOW_RE = re.compile(r'^sh(?:ow?)?\s+\S', re.I)

# 1.8.0: prompts de equipos que este programa no lee, con uno de sus comandos: FortiGate, Junos (y los que usan
# 'usuario@equipo>') y Huawei o Comware
UNREAD_PROMPTS = tuple(re.compile(x) for x in (
    r'^(?P<host>[A-Za-z0-9][\w.\-]*)(?: \([\w.\- ]+\))? [#$] ?(?:get|show|config|diag\w*|exec\w*|end|exit)\b',
    r'^(?P<host>[\w.\-]+@[A-Za-z0-9][\w.\-]*(?:\([\w\-]+\))?)[>#%] ?'
    r'(?:show|set|configure|edit|request|run|monitor|file|cli|exit|quit|commit|less|debug|ping|test)\b',
    r'^(?:<(?P<host>[A-Za-z0-9][\w.\-]*)>|\[[~*]?(?P<view>[A-Za-z0-9][\w.\-/]*)\]) ?'
    r'(?:dis(?:play)?|sys(?:tem-view)?|quit|return|undo|screen-length|save)\b'))
# Tras un salto (SESSION_HOP_RE): cualquier línea con forma de prompt y comando, aunque no se sepa de qué equipo
HOP_PROMPT_RE = re.compile(r'^(?:[<\[({]?[A-Za-z][\w.\-@:~/]*[\])}>]?(?: ?\([\w.\-]+\))?|\[\S+@\S+ [^\]]+\])'
                           r' ?[#>$%\]] ?'
                           r'[a-z][\w\-]*(?: [\w\-./|:"]+)*\s*$')
HOP_LINES = 20   # más líneas que estas tras un salto, sin un prompt conocido, no son solo el aviso de entrada
HOP_CLOSED_RE = re.compile(r'^\s*\[?Connection (?:to \S+ )?closed\b', re.I)

# 1.8.0: archivo sin prompts con varias salidas o varios equipos (FileProcessor._plan)
ROS_COMMAND_RE = re.compile(r'^/[a-z][\w\- /]*\s(?:print|export)\b|^/export\b')
DECORATED_RE = re.compile(r'^[ \t=\-*#>_:]*(?:(?:command|cmd|comando)[ \t]*:[ \t]*)?'
                          r'(sh(?:ow?)?\s+[^=*#>]*?)[ \t=\-*#>_:]*$', re.I)
CONFIG_HEADER_RE = re.compile(r'^(: Saved|Building configuration|Current configuration|Using (?=\d+ out of \d+)|'
                              r'!Command: show |(?:ASA|NGFW) Version|version (?=\d+\.\d+)|#(?=.*\bby RouterOS\b))')
STARTUP_HEADER_RE = re.compile(r'^(?:Using \d+ out of \d+|!Command: show startup)')
CONFIG_END_RE = re.compile(r'^(?:end|: end|</pfsense>)\s*$')
CONFIG_NAME_RES = {
    'cisco': re.compile(r'^(?:hostname|switchname)\s+(\S+)\s*$'),
    'edgeos': re.compile(r"^set system host-name '?([^\s']+)'?\s*$"),
    'routeros': re.compile(r'^(?:/system identity )?set name="?([^\s"]+)"?\s*$'),
}
# Primera línea de una salida que nunca está en una configuración, aunque nadie escriba su comando
OUTPUT_HEADER_RE = re.compile(r'^(?:access-list (?:cached ACL log flows|\S+; \d+ elements)|'
                              r'Interface\s+IP-Address\s+OK\?|Protocol\s+Address\s+Age|'
                              r'Port\s+Name\s+Status\s|VLAN\s+Name\s+Status\s|Codes: [A-Z]|'
                              r'Capability Codes:|\S+ is (?:up|down|administratively down), line protocol is )')
# Comandos que muestran la configuración: solo en su salida un 'hostname' es el de un equipo
CONFIG_COMMAND_RE = re.compile(r'^(?:sh(?:ow?)?\s+(?:run|star|conf)|/export|more\s+system:running)', re.I)
# Lo que puede quedar tras el final de una configuración sin ser una salida
AFTER_END_RE = re.compile(r'^\s*(?:[!:#]|\[OK\]|Cryptochecksum|\[?Connection (?:to|closed) )', re.I)
# Línea que solo se ve en una configuración
CONFIG_LINE_RE = re.compile(r'^(?:no )?(?:interface \S|router \S|line (?:con|vty|aux) |ip \S|ipv6 \S|vlan \d|'
                            r'snmp-server |logging |ntp |aaa |username |hostname |switchname |service |crypto |'
                            r'banner |feature |'
                            r'spanning-tree |access-group |nat \(|object(?:-group)? |policy-map |class-map |'
                            r'access-list \S+ (?:permit|deny|remark|extended|standard) )')
# Lo que IOS escribe justo antes de su 'hostname'
BEFORE_NAME_RE = re.compile(r'^(?:!|(?:no )?(?:service|platform) )')
# Dónde más dice su nombre un equipo: en la salida de show version (IOS, ASA y NX-OS)
SAYS_NAME_RE = re.compile(r'^(?!(?:Kernel|System|Switch) )(\S+) (?:uptime is |up \d+ (?:year|week|day|hour|min))|'
                          r'^\s*Device name: *(\S+)\s*$')
FTD_CONTENT_RE = re.compile(r'^NGFW Version\b|\bThreat Defense\b')
SCRIPT_NOTE = ('read as a script capture without device prompts: %d command(s) found alone on a line; the device is '
               'the one named in its configuration or show version')
SPLIT_NOTE = 'another device or configuration without a device prompt starts at line(s) %s: read apart'
PASTE = ('Paste each command with the device prompt (device# command) at the start of the line, without time stamps, and each '
         'device in its own file')
UNREAD_AFTER = ('lines %d-%d not read: they are not part of the configuration above and nothing says which command or '
                'device they are from. ' + PASTE)
UNREAD_SECOND = ('lines %d-%d not read: a second hostname (%s) without the start of its configuration. Put each device '
                 'in its own file')
UNREAD_BETWEEN = ('lines %d-%d not read: they are between the outputs of two devices and nothing says which one they '
                  'are from (the next one is %s). Put each device in its own file')
UNREAD_BEFORE = 'lines %d-%d not read: text before the first command, without the command it answers. ' + PASTE
UNREAD_LOOSE = 'lines %d-%d not read: nothing says which command or device they are from. ' + PASTE
UNREAD_DOUBT = ('line %d: it looks like a device prompt with other text before it, and lines %d-%d were read as part of the command '
                'above. ' + PASTE)
UNREAD_MIXED = ('line %d and what follows it not read: from there the file has text in another encoding (8-bit text pasted after '
                'UTF-16 text). Save each capture in its own file')
UNREAD_CUT = ('line %d: the command does not fit in the terminal and part of it is not in the capture; its output (lines '
              '%d-%d) was %s. Run "terminal width 511" first (IOS, NX-OS) and capture that command again')
UNREAD_DEVICE = 'lines %d-%d skipped_unsupported: they follow a prompt of %s that this program does not read'
UNREAD_HOP = ('lines %d-%d skipped_unsupported: after a jump to another device ("%s"), no prompt that this program '
              'reads')

# 1.8.0: lo que un programa de captura deja delante de la línea del equipo: sangría, sello ('10:43:01', '10:43:01 AM', y con la
# fecha '2026-12-04', '04/12/2026', 'Dec  4' o 'Fri Dec  4 2026' delante, o 'T' y 'Z'), '[...]', '(...)', '<...>', '|' o 'nombre: '.
# '(Cisco Controller) >' es un prompt entero
PREFIX_RE = re.compile(r'(?:[ \t]+|\[[^\]@]{1,64}\](?!\[)[ \t]*|\([^()@]{1,64}\)[ \t]*(?![ \t>#])|<[^<>@]{1,64}>[ \t]*|'
                       r'\|[ \t]+|(?:(?:[\d/.-]{8,10}|(?:[A-Z][a-z]{2} )?[A-Z][a-z]{2} [ \d]\d(?: \d{4})?)[ T])?'
                       r'\d{1,2}:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d| ?[AaPp][Mm])?[ \t]+|[\w.\-]{1,64}:[ \t]+){1,4}')
# Dos líneas así son la salida de un equipo, y no su aviso de entrada ni el saludo de un programa: un puerto o una IP
# cuentan en una fila de tabla (dos huecos) o con su estado, y no en un renglón con marco
LOST_RE = re.compile(r'(?!([*#=|]).*\1$)(?=(?:.*?\S\s{2,}\S){2}|.* is (?:up|down|admin|directly))(?:\d+(?:\.\d+){3}\s|.*(?:\b(?:Gi|Te|Twe|Fo|Hu|Fa|Eth|Po|Vl|Lo|Tu)\d+(?:/\d+)*\b|Ethernet ?\d|\b(?:Gig|Fas|Ten|Eth) \d+/\d|\bVlan ?\d))|'
                     r'.*(?:\b(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}\b|\[\d+/\d+\] via |, SN: \S)|'
                     r'(?:Processor board ID|Configuration register is) ')
# Texto de 8 bits leído como UTF-16: cada carácter son dos de los suyos (_eight_bit)
PAIRS_RE = re.compile('[\u0900-\u7eff]+')
PAIRS_MIN = 12
# El eco de un comando con filtro que la terminal parte en varios renglones, sin '$' (_whole_echoes): el primero y los demás
WRAPPED_RE = re.compile(r'(\S+[#>] ?)((?:do )?sh(?:ow?)? \S.*\|.*)$')
WRAPPED_NEXT_RE = re.compile(r'[^\s|!]*(?: ?\| ?[^\s|]+(?: [^\s|]+)?)+ ?$')
WRAPPED_WIDTH, WRAPPED_MAX = 80, 6
# Lo que dice que en un archivo hay más de una serie (_several_serials)
SERIAL_RE = re.compile(r'\s*(?:processor board id|(?:system )?serial[ -]number\s*:|service tag\s*:|HW S/N\s*:|PID:.*\bSN:)\s*(\S+)', re.I)
DEVICE_LINES = (OUTPUT_HEADER_RE, CONFIG_HEADER_RE, CONFIG_END_RE, SAYS_NAME_RE, CONFIG_LINE_RE, EDGE_SET_RE, LOST_RE)


def _lost_from(b, own):
    """1.8.0: (la línea desde la que un bloque trae lo que no es la salida de su comando, la línea en duda), o 0: un prompt con
    otro texto delante o, si no hay un comando con salida (own), líneas de la salida o de la configuración de un equipo. Dentro de una
    salida solo se corta si lo de delante se repite en las líneas que siguen, como lo pone un programa de captura; si no, o si está en
    el texto de un banner, queda en duda: se avisa y no se quita nada."""
    some = doubt = banner = 0
    for i, (lineno, text) in enumerate(b.lines):
        m = BANNER_START_RE.match(text) if i >= banner else None
        if m and not m.group(1).isalnum() and m.group(1) not in text[m.end():]:   # como _in_banner: solo si se cierra más abajo
            banner = next((j for j in range(i + 1, len(b.lines)) if m.group(1) in b.lines[j][1]), banner)
        # Los prompts sin '#' ni '>' (EdgeOS, VyOS y pfSense) llevan 'usuario@equipo'
        m = PREFIX_RE.match(text) if '#' in text or '>' in text or '@' in text else None
        found = [(k, p.group('cmd') or '') for k, p in ((k, rx.match(text[m.end():])) for k, rx in PROMPT_PATTERNS) if p] if m else ()
        # Tras 'nombre>' una descripción puede seguir con CAT, DIR o SYSTEM; tras 'usuario@equipo', no
        if found and (CONTROL_COMMAND_RE.match(found[0][1]) or
                      (SHOW_RE if found[0][0] in CUT_KINDS else KNOWN_COMMAND_RE).match(found[0][1])):
            after = [re.sub(r'\d+', '0', t) + ' ' for _ln, t in b.lines[i + 1:i + 12] if t.strip()][:4]
            if not own:
                return b.lines[0][0], 0
            if after and i >= banner and 4 * sum(t.startswith(re.sub(r'\d+', '0', m.group())) for t in after) >= 3 * len(after):
                return lineno, doubt
            doubt = doubt or lineno
        some += not own and not SYSLOG_LINE_RE.match(text.strip()) and not re.search(r'\w\.\s*$', text) and \
            any(rx.match(text.strip()) for rx in DEVICE_LINES)
    return b.lines[0][0] if some > 1 else 0, doubt


def _eight_bit(raw, least):
    """Dónde empieza en una línea el texto de 8 bits leído como UTF-16, o -1: least caracteres seguidos que son, cada uno, dos letras
    o signos de ASCII. En un texto en chino no pasa."""
    for m in PAIRS_RE.finditer(raw):
        if len(m.group()) >= least and all(x in (9, 10, 13) or 32 <= x < 127 for x in m.group()[:PAIRS_MIN].encode('utf-16-be')):
            return m.start()
    return -1


def _joined_echo(parts):
    """El eco de un comando partido en estos renglones, entero; '' si todavía le falta y None si no es uno. Es seguro si con sus
    renglones forma un filtro de CAPTURE_COMMANDS.txt; otro filtro, solo si cada renglón llena las 80 columnas menos el último."""
    m = WRAPPED_RE.match(parts[0])
    if m is None:
        return None
    seen = re.sub(r'\s|^do ', '', m.group(2) + ''.join(parts[1:]))
    whole = [(c, re.sub(r'\s', '', c)) for c in CATALOG_FILTERS]
    for c, text in whole:
        if seen == text and len(parts) > 1:
            return m.group(1) + ('do ' if m.group(2).startswith('do ') else '') + c
    if any(text.startswith(seen) and text != seen for _c, text in whole):
        return ''
    if not exclusiones(m.group(2)) or len(parts[0]) != WRAPPED_WIDTH or not all(WRAPPED_NEXT_RE.match(p) for p in parts[1:]):
        return None
    return '' if len(parts[-1]) == WRAPPED_WIDTH else ''.join(parts)


def _config_kind(top, first, interfaces):
    """(familia, comando) de una configuración sin prompt, o None. top: las seis primeras líneas; first: las 40
    primeras con texto que no son comentario; interfaces: alguna línea empieza con 'interface '."""
    if not first:
        return None
    if any(ROS_EXPORT_HEADER_RE.match(t) for t in top):
        # 1.2.5: antes que EdgeOS; un /export de RouterOS también tiene líneas 'set ...'
        return 'routeros', '/export'
    if any(t.startswith('set ') for t in first[:5]) and sum(1 for t in first if t.startswith('set ')) >= 3:
        return 'edgeos', 'show configuration commands'
    if interfaces and any(CONFIG_SNIFF_RE.match(t) for t in first):
        return 'cisco', 'show running-config'
    if any('<pfsense>' in t for t in first):
        return 'pfsense', 'cat config.xml'
    if any(re.match(r'^#.*\bby RouterOS\b', t) for t in top):
        return 'routeros', '/export'
    return None


def command_shape(kind, cmd):
    """El «comando» (no vacío) de un texto con forma de prompt tiene forma de comando. Si no, no es un prompt: rutas
    de FRR ('K>* 0.0.0.0/0 via ...'), encabezados de tabla con el hostname de fábrica ('Switch#   Role  Mac Address').
    La usan FileProcessor._accept y el perfil de estructura (perfil.py, 161-H)."""
    return ((cmd[0].isalpha() or cmd[0] in '/?!') and
            not (cmd[0].isupper() and not KNOWN_COMMAND_RE.match(cmd) and find_parser(kind, cmd.lower())[0] is None
                 and not CONTROL_COMMAND_RE.match(cmd.lower())))


INFERRED_FILENAME_SOURCE = 'INFERRED (file name)'   # facts['device_id_source'] del nombre tomado del archivo


def hostname_from_filename(name):
    """Hostname probable a partir del nombre del archivo ('Captura fw-pf01.txt' -> 'fw-pf01').

    Solo se usa cuando la captura no trae hostname (fuente=INFERIDO). Exige una palabra con guion y dígitos.
    """
    stem = os.path.splitext(os.path.basename(name))[0]
    cands = [t for t in re.findall(r'[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+', stem) if re.search(r'\d', t)]
    return cands[-1].lower() if cands else None


class _SinContar(object):
    """Contadores de clean_line para mirar líneas más adelante sin contarlas dos veces."""
    ansi_removed = pager_removed = timestamps_removed = 0


class Session(object):
    """Una sesión de un equipo dentro de un archivo (prompts del mismo hostname)."""

    def __init__(self, family):
        self.family = family
        self.host = None
        self.name = ''         # 1.8.0: el nombre más largo con el que se presentó (host_name); host es el corto (host_key)
        self.host_display = ''
        self.dev = DeviceData()
        self.is_ftd = family == 'clish'
        self.generic = False   # 1.8.0: su prompt es el de fábrica del AireOS, que no trae el nombre
        self.told_name = None  # 1.8.0: el nombre que el equipo dio en una salida (NAME_LINES)
        self.config_name = None   # 1.8.0: el 'hostname' de la configuración leída en el CLISH, que puede no ser el suyo
        self.host_source = ''  # 1.8.0: de dónde salió host (la fuente de bind_host)
        self.login = False     # 1.8.0: hubo un inicio de sesión desde el último nombre
        self.told_at = 0       # 1.8.0: cuántos comandos llevaba al darlo
        self.clish_seen = False   # 1.8.0: hubo un comando conocido en el prompt '>'
        self.clish_hop = False    # 1.8.0: el último comando pasa a otro prompt del mismo FTD (CLISH_HOP_RE)
        self.ftd_content = False  # 1.8.0: lo que respondió es de un FTD, aunque su prompt sea el de lina

    def is_host(self, name):
        """True si ese nombre es el del equipo de la sesión (same_host)."""
        return self.host is not None and same_host(host_name(name), self.name or self.host)


class ParseContext(object):
    """Contexto que reciben los parsers: archivo, sesión y opciones."""

    def __init__(self, processor, block):
        self.processor = processor
        self.block = block
        self.file = block.file

    def set_hostname(self, name, source):
        """Asocia el hostname a la sesión si aún no se conoce."""
        self.processor.bind_host(name, source)

    def set_hostname_if_unknown(self, name, source):
        """1.6.0 (D24): nombre del equipo solo si la sesión todavía no lo tiene (show tech-support sin prompt). Con
        prompt, el nombre ya se conoce y no se registra nada."""
        s = self.processor.session
        if s is not None and s.host is None:
            self.processor.bind_host(name, source)

    def platform(self, name):
        self.processor.session.dev.platform_hits.add(name)


def publish_config_command(cmd):
    """Texto publicable de un comando tecleado en modo configuración (S-06): solo el verbo. IOS acepta
    abreviaturas y argumentos posicionales, así que el resto del comando puede llevar un secreto que ninguna regla
    reconoce. 'do <comando>' conserva el comando, sin el patrón de sus filtros."""
    c = cmd.strip()
    if not c or re.match(r'^(?:end|exit|quit|\^Z|\x1a)$', c, re.I):
        return c
    m = re.match(r'^do\s+(.*)$', c, re.I)
    if m:
        parts = m.group(1).split('|')
        out = 'do ' + parts[0].strip()
        for p in parts[1:]:
            w = p.split()
            out += ' | ' + (w[0] + ' <filter omitted>' if w else '')
        return out
    toks = c.split()
    n = 2 if toks[0].lower() == 'no' and len(toks) > 1 else 1
    if len(toks) <= n:
        return c
    return ' '.join(toks[:n]) + ' <configuration command omitted>'


class _Plan(object):
    """1.8.0: qué empieza en cada línea de un archivo sin prompts, a partir de sus marcas (FileProcessor._plan).

    steps, {línea: (qué, familia, comando, nombre)}: 'command', un comando solo en su línea; 'device', lo mismo, pero
    de otro equipo; 'config', una configuración sin su comando. O ('cut', texto, '', nombre): lo que sigue no se lee.
    partial: líneas donde empieza una configuración que pudo seguir en lo que no se leyó; 0 es la del principio.

    Un equipo dura hasta que otro nombre lo desmiente. Lo que hay entre la última prueba de uno y la primera del otro no
    se sabe de quién es, y no se lee: un hallazgo nunca puede quedar en el equipo equivocado."""

    def __init__(self, family, config, ftd):
        self.family, self.config = family, config
        self.kind = 'clish' if ftd and family == 'cisco' else family
        self.strict = family in ('cisco', 'pfsense')   # las demás marcas no tienen un encabezado que baste
        self.steps, self.partial = {}, set()
        self.device = None    # el último equipo probado (host_name)
        self.says_first = ''  # el nombre del primero, si lo dio un show version
        self.following = ''   # el equipo que sigue, si el comienzo de su configuración no se pudo saber
        self.loose = []       # líneas donde empieza algo, desde la última prueba
        self.conf = None      # línea de la última configuración del equipo
        self.first = None     # (línea, comando) del encabezado de la primera, si va antes de todo comando
        self.bare = False     # la salida en curso no trae su comando
        self.nameless = False   # ya terminó una configuración sin comando ni nombre: el equipo que siga es otro
        self._open(0, True)
        self.bare = True

    def _open(self, line, reading):
        """Empieza una salida. reading: False si no es una configuración."""
        self.nameless = self.nameless or self.device is None and self.conf is not None and self.bare
        self.bare = False
        self.line, self.reading, self.name, self.ended, self.labels = line, reading, None, False, set()
        self.start = self.cut = self.rest = None   # start: [línea, comando, sin encabezado, varios]
        if reading and line:
            self.conf = line

    def close(self, before=None):
        """Termina la salida; before: la línea donde empieza la configuración de otro equipo."""
        if self.rest is not None and self.conf is not None and (before is None or self.rest < before):
            self.partial.add(self.conf)

    def _unread(self, line, text, name=''):
        self.cut = line
        self.steps[line] = ('cut', text, '', name)
        self.loose.append(line)

    def _proved(self, begin, name):
        """El nombre es de lo que empieza en la línea begin. Si es otro equipo, lo de antes sin dueño no se lee."""
        key = host_name(name)
        other = self.device is not None and not same_host(self.device, key)
        apart = self.device is None and self.nameless
        if other:
            before = [x for x in self.loose if x < begin]
            for x in before:
                self.steps.pop(x, None)
            if before:
                self.steps[before[0]] = ('cut', UNREAD_BETWEEN, '', name)
        if other or apart:
            what = self.steps.get(begin, ('',))[0]
            if what in ('command', 'config'):
                self.steps[begin] = ('device' if what == 'command' else what,) + self.steps[begin][1:3] + (name,)
        self.device = key if other or self.device is None else max(self.device, key, key=len)
        self.loose, self.following = [], ''
        return other

    def command(self, line, cmd):
        if cmd.startswith('/') != (self.family == 'routeros'):
            return
        self.close()
        self._open(line, bool(CONFIG_COMMAND_RE.match(cmd)))
        if self.following:
            self.steps[line] = ('device', self.kind, cmd, self.following)
            self.following = ''
            return
        self.steps[line] = ('command', self.kind, cmd, '')
        self.loose.append(line)

    def says(self, line, name):
        """El equipo dice su nombre en la salida de show version."""
        if self.device is None:
            self.says_first = name
        if self._proved(self.line, name):
            self.conf = None

    def hostname(self, line, name):
        """'hostname' de la configuración; line: donde empieza lo que siempre va pegado a él."""
        key = host_name(name)
        if not self.reading or self.name is not None and same_host(key, self.name) and (self.start is None or not self.strict):
            return
        self.conf = self.line if self.conf is None else self.conf
        if self.start is not None and not self.start[3]:
            begin, cmd = self.start[:2]
            self.close(begin)
            self._proved(begin, name)
            self.steps[begin] = ('config', self.family, cmd or self.config, name)
            self._open(begin, True)
        elif self.name is None and self.cut is None:
            self._proved(self.line, name)
        elif self.cut is None:
            self._unread(line if self.start is None else self.start[0], UNREAD_SECOND, name)
            self.device, self.loose, self.following, self.conf = key, [], name, None
            return
        else:
            return
        self.name = key
        self.partial.discard(self.line)

    def header(self, line, cmd, label):
        """Una línea del encabezado de una configuración. Si no es del que ya se está leyendo, puede empezar otra: lo
        decide el 'hostname' que siga. Si no hay, es una parte más de la misma, y se lee con ella."""
        if not self.strict:
            if self.name is not None and self.cut is None:
                self.start = [line, cmd, False, False] if self.start is None else self.start[:3] + [True]
        elif not self.reading:   # tras la salida de un comando
            if self.conf is not None:   # sin su 'hostname' es un trozo, y no reemplaza a la que ya se leyó
                self.partial.add(line)
            self._open(line, True)
            self.bare = True
            self.labels.add(label)
            self.steps[line] = ('config', self.family, cmd or self.config, '')
            self.loose.append(line)
        elif self.ended or label in self.labels or self.start is None and (self.name or self.cut) or \
                self.start is not None and self.start[2]:
            self.start, self.labels, self.ended = [line, cmd, False, False], {label}, False
            self.loose.append(line)
            self.like(line)
        else:
            self.labels.add(label)
            if self.line == 0 and self.first is None:
                self.first = line, cmd
            if self.cut is None:
                self.conf = self.line

    def like(self, line):
        """Una línea de configuración: si ya no se está leyendo, a la última configuración le puede faltar."""
        if self.cut is not None and self.rest is None:
            self.rest = line

    def end(self):
        self.ended = True

    def output(self, line):
        """El encabezado de una salida que no es una configuración, sin su comando."""
        if self.reading and self.cut is None:
            self._unread(line, UNREAD_AFTER)

    def after(self, line, like):
        """Texto tras el final de la configuración. Si parece configuración y no trae otro nombre, es de ella."""
        if not self.reading:
            return
        if self.start is None or not self.start[2]:
            self.start = [line, None, True, False]
        if like:
            self.loose.append(line)
            self.like(line)
        elif self.cut is None:
            self._unread(line, UNREAD_AFTER)


class FileProcessor(object):
    """Procesa un archivo de texto/docx: limpieza, segmentación, redacción y parseo en flujo."""

    def __init__(self, info, run):
        self.info = info
        self.run = run
        self.session = None
        self.block = None
        self.redactor = Redactor()
        self.last_cmd_ended = False
        self.unknown_counter = 0
        self.rancid = None          # tipo de contenido RANCID si el archivo es un respaldo
        self.bare_ok = True         # se aceptan comandos sin prompt mientras no aparezca un prompt real
        self.nonblank_lines = 0
        self.name_re = None         # 1.8.0: línea que dirá el nombre del equipo en la salida abierta (NAME_LINES)
        self.edge_sets = 0          # 1.8.0: líneas de configuración de EdgeOS en un archivo sin prompt
        self.banner_end = (0, 0, False)   # 1.8.0: de qué línea a qué línea se buscó el cierre del banner, y si lo hay
        self.name_notes = []        # 1.8.0: cambios de nombre sin 'exit', con comandos que pudieron ser del otro
        self.banner_messages = set()   # 1.8.0: líneas de un banner con forma de mensaje de consola: son configuración
        self.console_messages = 0   # 1.8.0: mensajes de consola intercalados (también suman en annotations_removed)
        self.routerdb_lines = 0
        self.preamble_dropped = 0
        self.last_prompt = None     # (familia, host) del último prompt aceptado
        self.bare_block = None      # bloque abierto por un prompt sin comando ('equipo#' solo)
        self.rejected_bare = None   # (familia, host) de un prompt sin comando de otro equipo, aún no aceptado
        self._just_rejected = False
        self.last_clock_block = None  # último 'show clock' que fijó la hora del equipo (espera su anotación UTC)
        self.config_mode = False      # el último prompt estaba en modo configuración ('equipo(config)#')
        self.session_redactor_dev = None
        self.prompt_mode = None       # texto del modo del último prompt ('(config-line)')
        self.entered = ''             # 1.8.0: equipo en modo configuración, si se vio su 'configure terminal'
        self.cut_prompt = False       # 1.8.0: el nombre del último prompt puede estar recortado
        self.user_mode = False        # 1.8.0: el último prompt estaba en modo usuario ('equipo>')
        self.banner_delim = None      # delimitador de un banner multilínea abierto (texto libre)
        self.tech = None              # 1.6.0 (D22): familia del show tech-support abierto (sus secciones son bloques)
        self.pre_tech = True          # 1.6.0 (D24): aún se acepta un 'show tech' sin prompt al inicio del archivo
        self.header_open = True       # 1.5.0 (D27): aún no hubo prompt (encabezado del archivo)
        self.header_ref = None        # 1.5.0 (D27): (utc, archivo:línea) del primer sello con zona del encabezado
        self.names = {}               # 1.8.0: nombres enteros ya vistos en el archivo: clave -> como se escribe
        self.ade_os = None            # 1.8.0: equipos con ADE-OS del archivo (_without_user)
        self.all_names = None         # 1.8.0: los de todo el archivo (_names_in_file)
        self.plan = {}                # 1.8.0: línea -> qué empieza en ella, en un archivo sin prompts (_plan)
        self.partial = frozenset()    # 1.8.0: configuraciones a las que les puede faltar algo (_Plan.partial)
        self.file_host = ''           # 1.8.0: nombre tomado del archivo, si el plan tiene comandos y nadie lo da
        self.says_first = ''          # 1.8.0: nombre del primer equipo, si solo lo da su show version
        self.unread = None            # 1.8.0: tramo que no se lee: [texto fijo, primera línea, última, nombre] o None
        self.unread_notes = []        # 1.8.0: avisos de los tramos que no se leyeron
        # 1.8.0: salto sin prompt conocido detrás: [comando, equipo, primera línea, última, cuántas, ¿un prompt?]
        self.hop = None
        self.echo = ''                # 1.8.0: lo que se vio del eco cortado del último prompt (_cut_echo)
        self.left = False             # 1.8.0: lo último cerró la sesión del equipo, y no un modo de su configuración
        self.several = None           # 1.8.0: el archivo trae más de una serie (_several_serials)
        self.mixed = False            # 1.8.0: ya apareció texto de 8 bits en un archivo UTF-16 (_eight_bit)
        self.line_stamps = {}         # 1.5.0 (D27): línea -> utc del sello con zona de su prefijo (bloque en curso)

    # --- ciclo principal ---
    def process(self):
        info = self.info
        last_ended = True
        info.pager_widths = ancho_paginador(iter_file_lines(info))
        self.plan = self._plan()
        if info.header_images:
            self.run.log('File %s: %d image(s) used only in the header or footer, not read'
                         % (info.name, info.header_images))
        for lineno, raw, ended in self._whole_echoes():
            last_ended, self.echo = ended, ''
            if info.encoding.startswith('utf-16'):
                at = _eight_bit(raw, 1 if self.mixed else PAIRS_MIN)
                if at >= 0:
                    if not self.mixed:
                        self.unread_notes.append(UNREAD_MIXED % lineno)
                    self.mixed, raw = True, raw[:at]
            text, ts = clean_line(raw, info)
            mark = pager_mark(raw) if self.block is not None else ''
            if text.startswith(':') and self._less_mark(text):
                text = LESS_RE.sub('', text)
                if PAGER_QUIT_RE.match(text):
                    text = ''
                info.pager_removed += 1
                mark = 'same' if text.strip() else 'next'
            if mark:
                self.block.paged = lineno + (mark == 'next')
                if mark == 'next' and not text.strip():
                    continue   # la marca que se quedó sola en su línea no es una línea vacía del equipo
            elif not text.strip():
                self._not_output(lineno)
            ts_utc = iso_utc(ts) if ts else None
            if ts_utc is not None:
                self.line_stamps[lineno] = ts_utc
            if text.lstrip().startswith('#') and CAPTURE_ANNOTATION_RE.match(text.lstrip()):
                info.annotations_removed += 1   # basura de la herramienta de captura: no es salida del equipo
                self._not_output(lineno)
                self._header_stamp(text, ts_utc, lineno)
                self._annotation_time(text, lineno)
                continue
            if self._console_message(text, lineno):
                info.annotations_removed += 1
                self.console_messages += 1
                self._not_output(lineno)
                continue
            if text.strip() and not text.lstrip().startswith('#'):
                self.nonblank_lines += 1
                if ROUTER_DB_RE.match(text):
                    self.routerdb_lines += 1
            if lineno == 1:
                m = RANCID_HEADER_RE.match(text)
                if m:
                    self._start_rancid(m.group(1).lower(), lineno)
            if self.rancid is None:
                if lineno in self.plan and self._planned(self.plan[lineno], lineno):
                    continue
                if self.tech is not None:
                    mt = TECH_SECTION_RE.match(text)
                    if mt:
                        self._on_prompt(self.tech, None, mt.group('cmd').strip(), lineno, tech_section=True)
                        continue
                elif self.pre_tech and text.strip() and self._tech_without_prompt(text, lineno):
                    continue
                pm = self._match_prompt(text)
                if pm is not None:
                    kind, host, cmd = pm
                    self.tech = None   # el show tech-support termina con el siguiente prompt real del equipo
                    self._end_unread(host)
                    self._on_prompt(kind, host, cmd, lineno)
                    if SESSION_HOP_RE.match(cmd):
                        self.hop = [cmd.split()[0], self.session.host, 0, 0, 0, False]
                    continue
                if self._just_rejected:
                    self._just_rejected = False   # el prompt rechazado queda como salida del bloque actual
                elif self.tech is not None:
                    pass   # dentro de un show tech-support no se reúnen comandos sueltos con un prompt
                else:
                    det = self._detached_command(text)
                    if det is not None:
                        info.commands_rejoined += 1
                        self._end_unread(det[1])
                        self._on_prompt(det[0], det[1], text.strip(), lineno)
                        if SESSION_HOP_RE.match(text.strip()):
                            self.hop = [text.split()[0], self.session.host, 0, 0, 0, False]
                        continue
                if self.tech is None and self._not_read(text, lineno):
                    continue
            self._header_stamp(text, ts_utc, lineno)
            if self.session is not None and self.session.is_ftd and LOGIN_RE.match(text):
                self.session.login = True
            if self.name_re is not None:
                self._told_name(text)
            if self.bare_ok and EDGE_SET_RE.match(text):
                self.edge_sets += 1
            self._on_output(text, lineno)
        self._end_unread(None)
        self._close_block(at_eof=True, eof_ended=last_ended)
        self._close_session()
        notes = []
        commands = sum(1 for step in self.plan.values() if step[0] in ('command', 'device'))
        configs = [str(ln) for ln, step in sorted(self.plan.items()) if step[0] in ('device', 'config') and step[3]]
        if configs:
            notes.append(SPLIT_NOTE % ', '.join(configs))
        annotations = info.annotations_removed - self.console_messages
        if annotations or info.commands_rejoined:
            notes.append('%d capture tool annotation line(s) ignored; %d command(s) split from their prompt joined '
                         'back to it' % (annotations, info.commands_rejoined))
        if self.console_messages:
            notes.append('%d console message line(s) inside a command output ignored' % self.console_messages)
        if info.commands_rebuilt:
            info.message_cites_input = True   # cita comandos de la captura: la consola no muestra este mensaje
            notes.append('%d command(s) with incomplete echo rebuilt (%s)' % (
                len(info.commands_rebuilt), ', '.join('line %d: "%s" -> "%s"' % (ln, a, b_)
                                                      for a, b_, ln in info.commands_rebuilt[:5])))
        for note in notes:
            info.message = (info.message + '; ' if info.message else '') + note
            self.run.log('File %s: %s' % (info.name, note))
        if commands and info.devices:
            self.unread_notes.insert(0, SCRIPT_NOTE % commands)
        # sin un equipo, el archivo entero sale omitido con su motivo
        for note in self.name_notes + (self.unread_notes if info.devices else []):
            info.message_cites_input = True
            info.message = (info.message + '; ' if info.message else '') + note
            self.run.warn('File %s: %s' % (info.name, note))
        if info.modifying_commands:
            # Solo conteo y números de línea: el texto de un comando tecleado puede llevar un secreto (S-07)
            lines = [ln for _c, ln in info.modifying_commands]
            note = ('the capture includes %d command(s) that change the device (not read-only), on line(s) '
                    '%s%s' % (len(lines), ', '.join(str(x) for x in lines[:10]),
                              ' and others' if len(lines) > 10 else ''))
            info.message = (info.message + '; ' if info.message else '') + note
            self.run.warn('File %s: %s' % (info.name, note))

    def _whole_echoes(self):
        """Las líneas del archivo; las de un eco partido en varios renglones, en una sola con el número de la primera."""
        held = []
        for line in iter_file_lines(self.info):
            if not held and '|' not in line[1]:
                yield line
                continue
            held.append(line)
            while held:
                joined = _joined_echo([raw for _n, raw, _e in held]) if len(held) <= WRAPPED_MAX else None
                if joined == '':
                    break
                if joined and len(held) > 1:
                    yield held[0][0], joined, held[-1][2]
                    held = []
                else:
                    yield held.pop(0)
        for line in held:
            yield line

    def _several_serials(self):
        """True si el archivo trae más de una serie. Se busca una vez, y solo si tras un 'exit' vuelve el mismo nombre."""
        if self.several is None:
            seen = set(m.group(1).upper() for m in (SERIAL_RE.match(clean_line(raw, _SinContar)[0])
                                                    for _n, raw, _e in iter_file_lines(self.info)) if m)
            self.several = len(seen) > 1
        return self.several

    # --- archivo sin prompts con varias salidas ---
    def _is_prompt(self, text):
        """True si la línea se aceptaría como el primer prompt del archivo (_match_prompt, sin cambiar nada)."""
        if not text or text[0] in ' \t':
            return False
        for kind, rx in PROMPT_PATTERNS:
            m = rx.match(text)
            if m:
                cmd = (m.groupdict().get('cmd') or '').strip()
                if cmd[:1] == '$' and kind in CUT_KINDS and len(text) >= CUT_LINE:
                    return True
                return bool(self._accept(kind, m.groupdict().get('host'), '' if SOLO_CONTROL_RE.match(cmd) else cmd))
        return bool(BARE_COMMAND_RE.match(text))

    def _plan(self):
        """1.8.0: dónde empieza cada salida y cada equipo de lo que no trae prompt, si hay una configuración
        (_Plan.steps). Sin configuración no hay plan: lo lee el modo guion (perfil.py) o queda omitido. Vacío si no hay
        nada que separar."""
        marks, first, top, stats = [], [], [], _SinContar
        interfaces = ftd = asa = ended = watch = version = False
        alone = None    # línea de un comando sin nada antes: si es el único, no hay nada que separar
        lead = None     # primera de las líneas que IOS escribe pegadas a su 'hostname'
        banner = None   # (delimitador, cuántas marcas había, ended) de un banner abierto: su texto no es del archivo
        node = ''
        for lineno, raw, _ended in iter_file_lines(self.info):
            # el delimitador de un banner puede ser el carácter de control, que clean_line quita
            text = clean_line(raw.replace('\x03', '^C'), stats)[0]
            t = text.strip()
            if not t or CAPTURE_ANNOTATION_RE.match(t):
                continue
            if lineno == 1 and RANCID_HEADER_RE.match(text) or not marks and not first and is_show_tech(t) or \
                    self._is_prompt(text):
                break
            if len(top) < 6:
                top.append(text)
            before = bool(first)
            if len(first) < 40 and t[0] not in '!#':
                first.append(text)
                if len(first) == 40 and _config_kind(top, first, True) is None:
                    return {}
            interfaces = interfaces or text.startswith('interface ')
            ftd = ftd or bool(FTD_CONTENT_RE.search(text))
            asa = asa or text.startswith(('ASA Version', 'NGFW Version'))   # ahí un banner no lleva delimitador
            if banner is not None:
                if banner[0] in text:
                    marks, ended, banner = marks[:banner[1]], banner[2], None
                    continue
            else:
                m = None if asa else BANNER_START_RE.match(text)
                if m and not m.group(1).isalnum() and m.group(1) not in text[m.end():]:
                    banner = (m.group(1), len(marks), ended)
                    continue
            if '%' in text and SYSLOG_LINE_RE.match(text):
                continue
            cmd = self._lone_command(text)
            m = None if cmd else CONFIG_HEADER_RE.match(text)
            like = bool(CONFIG_LINE_RE.match(text))
            if cmd:
                marks.append(('command', lineno, cmd))
                ended = watch = False
                version = command_matches(cmd.split('|')[0].split(), 'show:2 version:2')
                node = ''
                alone = alone if before else lineno
                if is_show_tech(cmd):
                    break
            elif m:
                startup = 'show startup-config' if STARTUP_HEADER_RE.match(text) else None
                marks.append(('header', lineno, startup, m.group(1)))
                ended = watch = version = False
            elif CONFIG_END_RE.match(text):
                marks.append(('end',))
                ended = True
            elif OUTPUT_HEADER_RE.match(text):
                marks.append(('output', lineno))
                ended, watch = False, True
            elif ended and not AFTER_END_RE.match(text) and not CONTROL_COMMAND_RE.match(t):
                marks.append(('after', lineno, like))
                ended, watch = False, True
            elif watch and like:
                marks.append(('like', lineno))
                watch = False
            if text.startswith('set ') and len(t.split()) > 2:
                if t.split()[1] < node:   # EdgeOS y VyOS escriben los nodos en orden: vuelve a empezar
                    marks.append(('header', lineno, None, ''))
                node = t.split()[1]
            if version and not ftd:
                m = SAYS_NAME_RE.match(text)
                if m:
                    marks.append(('says', lineno, m.group(1) or m.group(2)))
            for family, rx in CONFIG_NAME_RES.items():
                m = rx.match(text)
                if m and host_key(m.group(1)):
                    marks.append(('hostname', lead or lineno, m.group(1), family))
            lead = (lead or lineno) if BEFORE_NAME_RE.match(text) else None
        kind = _config_kind(top, first, interfaces)
        if kind is None:
            return {}
        plan = _Plan(kind[0], kind[1], ftd)
        for mark in marks:
            if mark[0] != 'hostname' or mark[3] == kind[0]:
                getattr(plan, mark[0])(*mark[1:3 if mark[0] == 'hostname' else None])
        plan.close()
        if not plan.steps or list(plan.steps) == [alone]:
            return {}
        if plan.nameless and plan.first and plan.first[0] < min(plan.steps):
            plan.steps[plan.first[0]] = ('config', plan.family, plan.first[1] or plan.config, '')
            if 0 in plan.partial:
                plan.partial.add(plan.first[0])
        self.partial, self.says_first = plan.partial, plan.says_first
        if plan.device is None:
            self.file_host = host_key(hostname_from_filename(self.info.name))   # como en el modo guion
        return plan.steps

    @staticmethod
    def _lone_command(text):
        """El comando de una línea que solo trae un comando de lectura, o None. Con adornos ('=== show version ==='),
        solo si se sabe leer."""
        t = text.strip()
        if text[0] not in ' \t' and (SHOW_RE.match(t) or ROS_COMMAND_RE.match(t)):
            return t
        m = DECORATED_RE.match(t) if t[0] in '=-*#>_:cC' else None
        return m.group(1) if m and find_parser('clish', m.group(1))[0] is not None else None

    def _planned(self, step, lineno):
        """Hace lo que dice el plan en su línea. True si la línea ya se usó (era el comando)."""
        what, family, value, name = step
        self._end_unread(None)
        self._close_block()
        if what == 'cut':
            self.unread = [family, lineno, lineno, name]
            return False
        s = self.session
        if s is not None and name and (
                s.host is not None or any(c['parser'] in CONFIG for c in s.dev.commands)):
            self._close_session()   # antes de una configuración, lo que no trae nombre ni otra configuración es de ella
            self.redactor.asa = False
        if what != 'config':
            if family == 'clish' and self.session is not None:
                self.session.is_ftd = True   # el contenido dice que es un FTD: sigue siendo el mismo equipo
            self._on_prompt(family, None, value, lineno)
            self.name_re = None   # como en el modo guion: el nombre que dé una salida no abre otro equipo
            s = self.session
            if s.host is None and (name or self.says_first):
                self.bind_host(name or self.says_first, 'config' if name else 'show version')
            elif s.host is None and self.file_host:
                s.host = self.file_host
                s.dev.facts['device_id_source'] = INFERRED_FILENAME_SOURCE
            return True
        if self.session is None:
            self.session = Session(family)
        self.redactor.start_block(family, value)
        self._start_block(family, value, lineno)
        self.session_redactor_dev = self.session.dev
        self.block.backup = self.block.buffer = True
        return False

    # --- lo que no se lee ---
    def _not_read(self, text, lineno):
        """1.8.0: True si la línea es de un tramo que no se lee: lo que cortó el plan o la salida de un equipo cuyo
        prompt no se conoce. Con el primero de esos prompts se cierra la salida anterior."""
        t = text.strip()
        if self.unread is not None:
            if t:
                self.unread[2] = lineno
            return True
        if not t:
            return False
        m = next((m for m in (rx.match(text) for rx in UNREAD_PROMPTS) if m), None)
        if m and not (self.banner_delim is not None and self._in_banner(lineno)):
            self._close_block()
            self.hop = None
            self.unread = [UNREAD_DEVICE, lineno, lineno, next(x for x in m.groups() if x)]
            return True
        if self.hop is not None:
            hop = self.hop
            hop[2], hop[3], hop[4] = hop[2] or lineno, lineno, hop[4] + 1
            hop[5] = hop[5] or bool(HOP_PROMPT_RE.match(text))
        elif self.block is not None and not self.block.control and HOP_CLOSED_RE.match(text) and \
                not (self.banner_delim is not None and self._in_banner(lineno)):   # un banner puede decir esa frase
            # la conexión se cayó: el prompt que sigue puede ser de otro equipo. La línea se queda en la salida: es lo que
            # dice que está cortada, y sin ella pasaría por entera
            self.last_cmd_ended = self.left = True
        return False

    def _end_unread(self, host):
        """Termina el tramo que no se leía y lo anota. host: el equipo del prompt que sigue, o None."""
        if self.unread is not None:
            text, first, last, name = self.unread
            self.unread_notes.append(text % ((first, last, name) if name else (first, last)))
            self.unread = None
        if self.hop is not None:
            cmd, origin, first, last, n, prompt = self.hop
            self.hop = None
            # el prompt de otro equipo conocido: lo que hay antes es su aviso de entrada
            if prompt or n > HOP_LINES and (host is None or host_key(host) == origin):
                self.unread_notes.append(UNREAD_HOP % (first, last, cmd))

    def _less_mark(self, text):
        """1.8.0: True si el ':' del principio es la marca de less: en una salida de EdgeOS o VyOS, o en su configuración sin
        prompt, entre otras líneas suyas. En RouterOS los comandos y los scripts empiezan con ':'."""
        if self.block is None or not LESS_RE.match(text):
            return False
        return self.block.family == 'edgeos' or \
            self.edge_sets > 0 and self.bare_ok and bool(EDGE_SET_RE.match(LESS_RE.sub('', text)))

    def _not_output(self, lineno):
        """1.8.0: una línea vacía, un mensaje de consola o una anotación tras la marca del paginador no prueban que la salida
        siguió: block.paged pasa a la línea siguiente."""
        if self.block is not None and self.block.paged == lineno:
            self.block.paged = lineno + 1

    def _console_message(self, text, lineno):
        """1.8.0: True si la línea es un mensaje de consola en medio de una salida: no es de ella, y partiría la sección. En una
        bitácora sí es la salida; en la de un comando sin parser no estorba, y se conserva en raw_sanitized/. El texto de un
        banner es de la configuración, aunque cite un mensaje."""
        b = self.block
        if b is None or '%' not in text or not SYSLOG_LINE_RE.match(text):
            return False
        if self.banner_delim is not None and self._in_banner(lineno):
            self.banner_messages.add(lineno)
            return False
        return b is self.bare_block or b.parser is not None and not re.match(r'\S+\s+\S*log', b.base_cmd(), re.I)

    def _in_banner(self, lineno):
        """1.8.0: True si la línea está dentro de un banner con delimitador que se cierra más abajo. En ASA y FTD no hay
        delimitador (cada línea repite 'banner'), y uno que no se cierra antes del siguiente prompt no retiene mensajes."""
        delim = self.banner_delim
        if self.redactor.asa or delim.isalnum():
            return False
        first, last, closed = self.banner_end
        if first <= lineno <= last:
            return closed
        last, closed, host = lineno, False, self.session.host
        for n, raw, _ended in iter_file_lines(self.info):
            if n <= lineno:
                continue
            last = n
            text = clean_line(raw, _SinContar)[0].rstrip()
            prompt = PROMPT_PATTERNS[-1][1].match(text)
            if text.startswith('banner ') or prompt and host and \
                    host_key(self._without_user(prompt.group('host'))) == host:
                break
            if text.lower().endswith(delim.lower()):
                closed = True
                break
        self.banner_end = (lineno, last, closed)
        return closed

    def _header_stamp(self, text, ts_utc, lineno):
        """1.5.0 (D27): el primer sello ISO 8601 con zona explícita antes del primer prompt (en el prefijo de la línea
        o en su texto) es la referencia de hora de los equipos del archivo sin anotación ni sello en show clock."""
        if not self.header_open or self.header_ref is not None:
            return
        utc = ts_utc if ts_utc is not None else iso_utc(text)
        if utc is not None:
            self.header_ref = (utc, ref(self.info.name, lineno))

    def _clock_alt_ref(self, b):
        """1.5.0 (D27): referencias 2 a 4 del show clock que fijó la hora del equipo, en orden: sello con zona en el
        prefijo de la línea del comando o de su salida, sello del encabezado del archivo, sello del nombre del
        archivo. La 1 (anotación tras show clock) se guarda aparte y gana sobre estas."""
        end = b.line_end or b.line_start
        for ln in sorted(self.line_stamps):
            if b.line_start <= ln <= end:
                return {'utc': self.line_stamps[ln], 'ref': ref(self.info.name, ln), 'source': 'prefijo'}
        if self.header_ref is not None:
            return {'utc': self.header_ref[0], 'ref': self.header_ref[1], 'source': 'encabezado'}
        utc = filename_utc(self.info.name)
        if utc is not None:
            return {'utc': utc, 'ref': self.info.name, 'source': 'nombre'}
        return None

    def _annotation_time(self, text, lineno):
        """Si la anotación sigue a 'show clock' (antes del siguiente comando), su hora UTC es la referencia con la
        que se mide el desfase del reloj de ese equipo (1.5.0, D27: la primera en prioridad; nunca la hora de la
        corrida)."""
        m = CAPTURE_ANNOTATION_UTC_RE.search(text)
        if not m or self.session is None:
            return
        try:
            utc = datetime.datetime.strptime(m.group(1) + ' ' + m.group(2), '%Y-%m-%d %H:%M:%S')
        except ValueError:
            return
        b = self.block
        if b is not None and b.parser_name == 'parse_show_clock' and not b.control:
            b.clock_ref_utc = (utc, ref(self.info.name, lineno))   # se asigna al cerrar el bloque
            return
        cb = self.last_clock_block
        if cb is not None and b is not None and b is self.bare_block and cb[0] is self.session.dev:
            cb[0].facts.setdefault('clock_ref_utc', {'utc': utc, 'ref': ref(self.info.name, lineno)})
            self.last_clock_block = None

    def _tech_without_prompt(self, text, lineno):
        """1.6.0 (D24): captura que empieza con un 'show tech' suelto, sin prompt ('sh tech', 'SH TECH'). Antes solo
        se permiten líneas sueltas de control ('term len 0'). Abre una sesión cisco sin nombre de equipo y el bloque
        show tech-support (D22); el nombre se fija después con show version, la configuración o el prompt final.

        Devuelve True si la línea abrió el show tech-support. Cualquier otra línea con contenido cierra la
        posibilidad: un texto sin prompt que no empieza con show tech sigue como antes."""
        t = text.strip()
        if text[0] not in ' \t' and is_show_tech(t):
            self.pre_tech = False
            self.bare_ok = False   # dentro del show tech no hay comandos de shell sin prompt
            self._on_prompt('cisco', None, t, lineno)
            return True
        if not (TECH_PRELUDE_RE.match(t) or CONTROL_COMMAND_RE.match(t)):
            self.pre_tech = False
        return False

    def _detached_command(self, text):
        """Comando que quedó en su propia línea, separado de un prompt sin comando por basura (anotaciones de la
        herramienta de captura, líneas vacías). Devuelve (familia, host) del prompt o None.

        Solo se reúne si el bloque abierto es el de un prompt sin comando y todavía no tiene salida, y si la línea
        tiene forma de comando (verbo conocido, comando de control o comando con parser)."""
        t = text.strip()
        if not t or t[0] == '>':   # 1.8.0: '> comando' es el prompt de un FTD, no un comando del equipo de arriba
            return None
        # Primer prompt de otro equipo (tras telnet/ssh) sin comando: solo se acepta si la siguiente línea con
        # contenido es un comando. Cualquier otra línea con contenido cierra esa posibilidad.
        rb, self.rejected_bare = self.rejected_bare, None
        if text[0] in ' \t':
            return None
        if rb is not None and self._looks_like_command(rb[0], t):
            return rb
        b = self.block
        if b is None or b is not self.bare_block or b.nonblank or self.last_prompt is None:
            return None
        kind, host = self.last_prompt
        return (kind, host) if self._looks_like_command(kind, t) else None

    @staticmethod
    def _looks_like_command(kind, t):
        return bool(CONTROL_COMMAND_RE.match(t) or SESSION_HOP_RE.match(t) or KNOWN_COMMAND_RE.match(t) or
                    find_parser(kind, t)[0] is not None)

    def _start_rancid(self, ctype, lineno):
        """Respaldo de RANCID: todo el archivo es una configuración (con encabezado de comentarios)."""
        self.rancid = ctype
        family, cmd = RANCID_FAMILIES.get(ctype, (None, '(RANCID backup: %s)' % ctype))
        self.session = Session(family)
        self.redactor.start_block(family, cmd)
        self._start_block(family, cmd, lineno)
        self.block.backup = True
        self.block.buffer = True
        self.info.message = 'RANCID backup (type %s)' % ctype

    def is_routerdb(self):
        """True si el archivo es un router.db de RANCID (lista de equipos, no una captura)."""
        return self.nonblank_lines > 0 and self.routerdb_lines >= 0.8 * self.nonblank_lines

    def _match_prompt(self, text):
        if not text or text[0] in ' \t':
            return None
        for kind, rx in PROMPT_PATTERNS:
            m = rx.match(text)
            if not m:
                continue
            gd = m.groupdict()
            host = gd.get('host')
            cmd = (gd.get('cmd') or '').strip()
            if SOLO_CONTROL_RE.match(cmd):
                cmd = ''   # 1.8.0: Ctrl-C en el prompt: la salida anterior ya había terminado
            if kind == 'routeros' and gd.get('path') and cmd and not cmd.startswith(('/', ':')):
                cmd = gd['path'].strip() + ' ' + cmd   # prompt dentro de un menú: '/ip address> print'
            if kind == 'cisco':
                host = self._without_user(host)
            if gd.get('mode') and kind == 'cisco':
                host = self._whole_name(host)
            if kind in CUT_KINDS and '$' in cmd[:1] + cmd[-1:]:
                cmd = self._cut_echo(host, cmd, len(text))
            if DO_RE.match(cmd) and cmd.partition('|')[2] in [x.partition('|')[2] for x in CATALOG_FILTERS]:
                cmd = DO_RE.sub('', cmd)   # 1.8.0: el filtro recomendado no trae ninguna clave: se lee como fuera de ese modo
            if self._accept(kind, host, cmd):
                self.bare_ok = False
                self.rejected_bare = None
                # 1.8.0: NX-OS y ASA aceptan 'show' en modo configuración: es una captura, no un cambio
                show = bool(gd.get('mode') and SHOW_RE.match(cmd))
                self.config_mode = bool(gd.get('mode')) and not show
                self.prompt_mode = gd.get('mode')
                self.cut_prompt = bool(gd.get('mode')) and len(host_key(host)) == CONFIG_PROMPT_NAME
                self.user_mode = gd.get('mark') == '>' or show   # otros lo rechazan ahí aunque lo tengan
                return kind, host, cmd
            if not cmd and host:
                self.rejected_bare = (kind, host)   # se decide con la siguiente línea (ver _detached_command)
                self._just_rejected = True
            return None
        if self.bare_ok and BARE_COMMAND_RE.match(text):
            return 'pfsense', None, text.strip()
        return None

    def _cut_echo(self, host, cmd, width):
        """1.8.0: el comando entero de un eco que no cabe en la línea. IOS y ASA corren el texto y ponen '$' donde falta: al
        principio o, si se volvió a él con Ctrl-A, al final. Lo que falta solo se sabe si el resto es de un filtro de
        CAPTURE_COMMANDS.txt; si no, CUT_COMMAND. En self.echo queda lo que se vio: _read_cut lo comprueba con su salida."""
        if cmd[0] == '$':
            whole = [c for c in CATALOG_FILTERS if len(cmd) > CUT_TAIL and c.endswith(cmd[1:])]
            cut = width >= CUT_LINE or self.session is not None and host_key(host) == (self.session.host or '')
        else:
            whole = [c for c in CATALOG_FILTERS if len(cmd) > CUT_HEAD and c.startswith(cmd[:-1])]
            cut = width >= CUT_LINE + 15 and bool(exclusiones(cmd))
        self.echo = cmd if whole or cut else ''
        return whole[0] if whole else CUT_COMMAND if cut else cmd

    def _without_user(self, host):
        """1.8.0: 'ise-1/admin' es el equipo 'ise-1' con el usuario 'admin', si bajo un prompt suyo hay una
        línea que solo escribe ADE-OS. Sin esa prueba el nombre queda como está: puede ser el contexto de un ASA. Se
        busca una vez en el archivo, y solo si aparece un prompt con barra."""
        name, bar, _user = host.partition('/')
        if not bar:
            return host
        if self.ade_os is None:
            self.ade_os, last = set(), ''
            for _lineno, raw, _ended in iter_file_lines(self.info):
                text = clean_line(raw, _SinContar)[0]
                m = PROMPT_PATTERNS[-1][1].match(text)
                if m:
                    last = m.group('host').partition('/')
                elif last and last[1] and ADE_OS_RE.match(text):
                    self.ade_os.add(last[0].lower())
        return name if name.lower() in self.ade_os else host

    def _names_in_file(self):
        """1.8.0: los nombres enteros de todo el archivo, los de los prompts fuera del modo configuración y los
        de las configuraciones. Se busca una vez, y solo si aparece un prompt que puede estar recortado."""
        if self.all_names is None:
            self.all_names = set()
            for _lineno, raw, _ended in iter_file_lines(self.info):
                text = clean_line(raw, _SinContar)[0]
                m = PROMPT_PATTERNS[-1][1].match(text)
                if m and not (m.group('mode') and len(host_key(m.group('host'))) == CONFIG_PROMPT_NAME):
                    self.all_names.add(host_key(m.group('host')))
                m = CONFIG_NAME_RES['cisco'].match(text)
                if m:
                    self.all_names.add(host_key(m.group(1)))
        return self.all_names

    def _is_cut(self, short, whole):
        """1.8.0: True si short, el nombre de un prompt de configuración, es whole recortado: tiene las 20 letras
        justas y en el archivo ningún otro nombre empieza así, ni es ese. Ante la duda son dos equipos."""
        return len(short) == CONFIG_PROMPT_NAME and whole.startswith(short) and \
            [x for x in self._names_in_file() if x.startswith(short)] == [whole]

    def _whole_name(self, host):
        """1.8.0: el nombre entero de un prompt de configuración que lo trae recortado, si ya se vio. Seguro es
        el del equipo que acaba de recibir 'configure terminal'. Tras un 'exit' no se sabe: el que sigue puede ser
        otro."""
        hk, s = host_key(host), self.session
        if self.entered.startswith(hk) and s is not None and s.host == self.entered:
            return self.names.get(self.entered, host)
        for key, name in self.names.items():
            if key != hk and self._is_cut(hk, key) and not (s is not None and s.host == key and self._ended()):
                return name
        return host

    def _accept(self, kind, host, cmd):
        s = self.session
        if self.tech is not None:
            # 1.6.0 (D22/D24): dentro de un show tech-support solo el prompt real del mismo equipo termina el modo.
            # Con el nombre aún desconocido (captura sin prompt inicial), solo un prompt sin comando o con un comando
            # conocido ('lab-sw-01#', 'lab-sw-01#exit'); el resto es salida de la sección.
            if kind != self.tech:
                return False
            if s is not None and s.host is not None:
                if not s.is_host(host):
                    return False
            elif cmd and not (KNOWN_COMMAND_RE.match(cmd) or CONTROL_COMMAND_RE.match(cmd) or cmd == CUT_COMMAND):
                return False
        if kind == 'clish':
            if s is None or s.family is None or s.host is None:
                return bool(cmd) or (s is not None and s.is_ftd)
            return s.is_ftd or self._shows_ftd() or self._opens_clish(cmd)
        if host and host.strip().lower() in GENERIC_PROMPT_HOSTS:
            return True
        if cmd and cmd != CUT_COMMAND and not command_shape(kind, cmd):
            return False
        if s is None or s.host is None:
            return True
        if s.is_host(host):
            return True
        return self._ended() or cmd == CUT_COMMAND or bool(KNOWN_COMMAND_RE.match(DO_RE.sub('', cmd)) or CONFIGURE_RE.match(cmd))

    def _ended(self):
        """True si lo último que se tecleó en el equipo abierto cierra su sesión: el prompt que sigue puede ser
        de otro."""
        return self.last_cmd_ended or self.block is not None and bool(SESSION_END_RE.match(self.block.cmd.strip()))

    def _opens_clish(self, cmd):
        """1.8.0: un '>' con otro equipo abierto es el prompt de un FTD si trae un comando de arranque del CLISH o cualquier
        otro que se sepa leer de un FTD, o si la sesión anterior ya se cerró ('exit') y trae un comando conocido."""
        tokens = cmd.split('|')[0].split()
        return any(command_matches(tokens, spec) for spec in CLISH_START) or \
            find_parser('clish', cmd)[0] is not None or self._ended() and bool(KNOWN_COMMAND_RE.match(cmd))

    def _shows_ftd(self):
        """1.8.0: True si el equipo abierto ya se mostró como FTD desde lina (en su configuración o en show version): el '>'
        que sigue es suyo."""
        s, b = self.session, self.block
        if not s.ftd_content and b is not None and b.family == 'cisco' and b.parser is not None:
            version = command_matches(b.base_cmd().split(), 'show:2 version:2')
            s.ftd_content = any(t.startswith('NGFW Version') or version and 'Threat Defense' in t for _ln, t in b.lines[:15])
        return s.ftd_content

    def _other_device(self, s, kind, hk, generic):
        """1.8.0: True si el prompt no es del equipo abierto, cuando uno de los dos no trae nombre. Un equipo sin nombre solo
        toma el del prompt siguiente si se llegó a él desde el CLISH (CLISH_HOP_RE)."""
        if kind == 'clish':
            if not s.is_ftd:
                return s.host is not None and not s.ftd_content
            return self.last_cmd_ended and self.last_prompt is not None and self.last_prompt[0] == 'clish'
        if generic:
            return not s.generic and (s.host is not None or s.family not in (None, kind))
        return bool(hk) and s.host is None and (s.generic or s.is_ftd and s.clish_seen and not s.clish_hop)

    def _told_name(self, text):
        """1.8.0: la salida dice el nombre del equipo y no es el que ya se conocía: es otro, pegado al anterior con el mismo
        prompt sin nombre. Se separa aquí, antes de leer la línea; el comando abierto es del nuevo."""
        m = self.name_re[0].match(text)
        hk = host_name(m.group(1)) if m else ''   # entero: host_key puede dejar el dominio a medias
        if not hk:
            return
        source, self.name_re = self.name_re[1], None
        s = self.session
        if self._same_ftd(s, hk, m.group(1), source):
            return
        known = s.told_name or s.config_name or (s.name or s.host if s.host != FTD_DEFAULT_HOST else None)
        if known and not same_host(known, hk):
            between = [c for c in s.dev.commands[s.told_at:] if c['family'] == self.block.family and c['status'] != 'control']
            if between:
                self.name_notes.append('device name changed from %s to %s without "exit"; %d command(s) before the new name '
                                       'were assigned to %s' % (known, hk, len(between), s.host or known))
            new = Session(s.family if s.generic else 'clish')
            new.generic, new.clish_seen = s.generic, s.clish_seen
            new.dev.prompt_families.add(new.family)
            self._close_session()
            s = self.session = new
            self.session_redactor_dev = new.dev
        if source == 'config':
            s.config_name = hk
        else:
            s.told_name = hk
        s.told_at, s.login = len(s.dev.commands) + 1, False   # el comando abierto todavía no está en la lista

    def _same_ftd(self, s, hk, name, source):
        """1.8.0: el 'hostname' de la configuración no es el nombre que da el CLISH, sin 'exit' ni inicio de sesión en medio:
        no basta para decir que es otro equipo (en un par HA, el de reserva puede traer el del activo). Sigue siendo uno, con
        el nombre del CLISH, y se avisa con los dos."""
        if source == 'config':
            config, told = hk, s.told_name
        else:
            config, told = s.config_name, s.told_name or hk
            if s.told_name and not same_host(s.told_name, hk) or \
                    s.host_source == 'prompt' and s.host != FTD_DEFAULT_HOST:
                return False
        if s.login or not config or not told or same_host(config, told):
            return False
        if source != 'config' and not s.told_name:
            if s.host_source != 'prompt':   # la configuración llegó antes: el nombre pasa a ser el del CLISH
                s.host = None
                self.bind_host(name, source)
                s.dev.hostnames.insert(0, s.dev.hostnames.pop())
            s.told_name, s.told_at = hk, len(s.dev.commands) + 1
        note = 'the configuration has the hostname %s and the device calls itself %s: read as one device, %s' % (
            config, told, s.host or told)
        if note not in self.name_notes:
            self.name_notes.append(note)
        return True

    # --- eventos ---
    def _on_prompt(self, kind, host, cmd, lineno, tech_section=False):
        """Prompt con su comando: cierra el bloque anterior y abre uno nuevo. 1.6.0 (D22): una sección de un show
        tech-support entra por aquí con tech_section=True (mismo equipo, host=None) y el mismo flujo."""
        if self.session is not None:
            self._shows_ftd()
        left, self.left = self.left, bool(SESSION_END_RE.match(cmd)) and not self.config_mode
        self._close_block()
        if host and self.cut_prompt:
            host = self._whole_name(host)   # 1.8.0: la configuración que se acaba de cerrar pudo traer el entero
        elif host and not self.prompt_mode:
            self.entered = host_key(host) if CONFIGURE_RE.match(cmd) else ''
        self.pre_tech = False
        self.header_open = False
        if self.line_stamps:
            self.line_stamps = dict((k, v) for k, v in self.line_stamps.items() if k >= lineno)
        generic = bool(host) and host.strip().lower() in GENERIC_PROMPT_HOSTS
        if generic:
            host = None  # prompt genérico (AireOS '(Cisco Controller) >'): el hostname sale de show sysinfo
        hk = host_key(host) if host else None
        s = self.session
        if s is not None and self._other_device(s, kind, hk, generic):
            self._close_session()
            s = None
        if s is None:
            s = self.session = Session(kind)
        elif hk and s.host and (not s.is_host(host) or left and not s.is_ftd and self._several_serials()):
            # tras un 'exit', el mismo nombre puede ser otro equipo: con dos series en el archivo, Run.formar_equipos lo decide
            self._close_session()
            s = self.session = Session(kind)
        elif kind != 'clish' and s.host is None and s.family not in (None, 'clish', kind) and hk:
            self._close_session()
            s = self.session = Session(kind)
        if s.family is None:
            s.family = kind
        s.generic = s.generic or generic
        if kind == 'clish':
            s.clish_seen = s.clish_seen or bool(KNOWN_COMMAND_RE.match(cmd))
        s.clish_hop = bool(CLISH_HOP_RE.match(cmd))
        if kind == 'clish' or re.match(r'^system\s+support\s+diagnostic-cli', cmd, re.I):
            s.is_ftd = True
        s.dev.prompt_families.add(kind)
        if host and '/' in host and 'ha_prompt_ref' not in s.dev.facts and                 any(p.lower() in FAILOVER_PROMPT_SEGMENTS for p in host.split('/')[1:]):
            s.dev.facts['ha_prompt_ref'] = ref(self.info.name, lineno)
        if hk:
            self.bind_host(host, 'prompt')
        if s.dev is not None and self.session_redactor_dev is not s.dev:
            self.session_redactor_dev = s.dev
            self.redactor.asa = False   # el contexto ASA es por equipo
        self.banner_delim = None
        mode = self.prompt_mode if self.config_mode else None
        cut, typed = self.echo, self.echo if cmd == CUT_COMMAND else cmd
        self._scan_candidates(typed, lineno, bool(mode), True)
        self.redactor.start_block(kind, cmd)
        cmd_red = self.redactor.redact_command(typed, lineno, mode)
        self._drain_redactions()
        self.last_cmd_ended = False
        if cmd == CUT_COMMAND:
            cmd_red = cmd   # un trozo puede ser el de una clave: no se publica
        elif self.config_mode:
            cmd_red = publish_config_command(cmd_red)
        self._start_block(kind, cmd_red, lineno, tech=tech_section)
        self.block.cut = bool(cut)
        self.block.buffer = self.block.buffer or bool(cut or not cmd or CONTROL_COMMAND_RE.match(cmd) or SESSION_HOP_RE.match(cmd))
        if tech_section:
            return
        self.last_prompt = (kind, host)
        tokens = self.block.base_cmd().split()
        self.name_re = next(((rx, source) for fam, spec, rx, source in NAME_LINES if fam == kind and (kind == 'clish' or s.generic) and
                             command_matches(tokens, spec)), None)
        self.bare_block = self.block if not cmd else None
        if kind == 'cisco' and not self.config_mode and is_show_tech(cmd_red):
            # 1.6.0 (D22): el show tech-support es el contenedor (estado control); cada encabezado de sección de su
            # salida abre un bloque nuevo del mismo equipo hasta el siguiente prompt real.
            self.block.control = True
            self.block.buffer = False
            self.block.parser, self.block.parser_name, self.block.validated = None, '', ''
            self.tech = kind

    def _on_output(self, text, lineno):
        if self.block is None:
            if self.session is None:
                self.session = Session(None)
            self.redactor.start_block(self.session.family, '')
            self._start_block(self.session.family, '', lineno, preamble=True)
            self.block.line_start = lineno
        if lineno <= 6 and self.block.cmd == '' and self.redactor.family != 'routeros' and \
                ROS_EXPORT_HEADER_RE.match(text):
            # /export de RouterOS sin prompt (respaldo): sus reglas (clave=valor, scripts) deben actuar desde aquí
            self.redactor.start_block('routeros', '/export')
        self._scan_candidates(text, lineno, self.redactor.in_config)
        red = self.redactor.process(text, lineno)
        if self.redactor.events or self.redactor.cert_events or self.redactor.values:
            self._drain_redactions()
        if red is None:
            self.block.omitted.append(lineno)
        if red is None:
            return
        if self.block.parser_name in FREE_TEXT_PARSERS:
            red = self._texto_de_tabla(red, lineno)
        elif self.block.parser is not None and not self.redactor.in_config:
            red, n = tapar_con_lector(red, self.block.visto.get(red))
            self.session.dev.redactions += [(self.info.name, lineno, 'candidate', CLASS_CANDIDATE)] * n
        self.block.add(lineno, red)

    def _texto_de_tabla(self, text, lineno):
        """1.6.1: una descripción en una salida de estado puede traer una clave: se cambia por asteriscos del mismo largo,
        porque estos lectores cortan por columna."""
        dev = self.session.dev
        for a, b, t in valores(text, False, libre='table', lejos=True):
            if t == 'nearby':   # lejos de la palabra clave puede ser un vecino o un modelo: decide pipeline.hide_candidates
                self.run.nota_lejano(text[a:b], self.info.name, lineno)
                t = 'candidate'
            else:
                self._nota_nombre(text[a:b], t, lineno)
            dev.redactions.append((self.info.name, lineno, t, CLASS_CANDIDATE))
            text = text[:a] + '*' * (b - a) + text[b:]
        return text

    def _drain_redactions(self):
        dev = self.session.dev if self.session else None
        if dev is None:
            self.session = Session(None)
            dev = self.session.dev
        for lineno, rtype, storage, cred, label, klass in self.redactor.events:
            dev.redactions.append((self.info.name, lineno, rtype, klass))
            if klass != CLASS_SECRET:
                continue
            if cred in ('login', 'key', 'xml'):
                dev.creds.append({'kind': cred, 'storage': storage, 'label': label, 'type': rtype,
                                  'ref': ref(self.info.name, lineno)})
            elif cred == 'snmp':
                dev.cfg['snmp_redacted'].append(ref(self.info.name, lineno))
        for lineno in self.redactor.cert_events:
            dev.redactions.append((self.info.name, lineno, 'certificate_block', CLASS_PUBLIC_BLOCK))
        for value, rtype, lineno in self.redactor.values:
            if rtype == 'nearby':
                self.run.nota_lejano(value, self.info.name, lineno)
            else:
                self.run.note_secret(value, rtype, self.info.name, lineno, strict=True)
        self.redactor.events = []
        self.redactor.cert_events = []
        self.redactor.values = []

    def _candidatos(self, text, lineno, config, tecleado):
        """[(tipo, valor)] que ven los dos reconocedores y no están en un texto libre."""
        libre = self.banner_delim is not None
        if not (config or tecleado or libre):
            uno, otro = ver(text)
            if self.block is not None:
                self.block.visto[text] = uno, otro
            for a, b, t in uno:
                if t == 'nearby':
                    self.run.nota_lejano(text[a:b], self.info.name, lineno)
            uno = [x for x in uno if x[2] != 'nearby']
        else:
            uno, otro = valores(text, config, self.redactor.top_line, tecleado, libre), vistos(text, config, tecleado)
        zonas = zonas_de_texto(text) if uno or otro else ()
        if not zonas:
            return [(t, text[a:b]) for a, b, t in uno] + otro
        fuera = text
        for a, b in zonas:
            fuera = fuera[:a] + ' ' * (b - a) + fuera[b:]
        return [(t, text[a:b]) for a, b, t in uno if not en_zona(zonas, a) or partes_depurables(text[a:b])] + \
            vistos(fuera, config, tecleado) + [x for x in otro if partes_depurables(x[1])]

    def _scan_candidates(self, text, lineno, config=False, tecleado=False):
        """Autochequeo: registra en memoria los candidatos amplios a secreto de la línea cruda; la comprobación final verifica
        que ninguno haya salido. En un texto libre (comentario, banner, descripción) solo cuentan las formas XML y URL y lo
        que no puede ser un nombre: lo demás ya se tapó en su línea, y registrarlo dejaría la corrida sin paquete."""
        banner = self.banner_delim is not None
        libre = banner or self.block is not None and self.block.parser_name in FREE_TEXT_PARSERS
        if banner and self.banner_delim in text:
            self.banner_delim = None
        mb = None if libre else BANNER_START_RE.match(text)
        if mb and mb.group(1) not in text[mb.end():]:
            self.banner_delim = mb.group(1)
        for kind, value in self._candidatos(text, lineno, config, tecleado):
            forma = kind.startswith('xml:') or kind == 'url_password'
            if libre and not forma:
                continue
            if config or tecleado or forma:
                self.run.note_secret(value, kind, self.info.name, lineno, strict=False)
            else:
                self._nota_nombre(value, kind, lineno)

    def _nota_nombre(self, value, kind, lineno):
        """Un candidato en la salida de un comando. Si no puede ser un nombre se depura en todo el paquete; si puede ser parte
        de uno ('KEY NORTE'), pipeline.hide_candidates decide."""
        fuertes = partes_depurables(value)
        for v in fuertes:
            self.run.note_secret(v, 'candidate', self.info.name, lineno, strict=True)
        value = value.strip('\'"')
        if fuertes or INTERFAZ_RE.match(value):
            return
        self.run.note_secret(value, kind, self.info.name, lineno, strict=False)
        refs = self.run.name_candidates.setdefault(value, [])
        if len(refs) < 20:   # las que caben en el aviso
            refs.append((self.info.name, lineno))

    def bind_host(self, name, source):
        """Fija el hostname de la sesión (primero que se conoce)."""
        s = self.session
        if s is None or not name:
            return
        hk = host_key(name)
        if not hk:
            return
        if source == 'config' and s.host_source == 'prompt' and s.host != hk and self._is_cut(s.host, hk):
            # 1.8.0: su propia configuración da el nombre entero; el recortado no es otro nombre del equipo
            s.dev.hostnames = [(a, name.strip() if host_key(b) == s.host else b) for a, b in s.dev.hostnames]
            s.host = None
        s.dev.hostnames.append((source, name.strip()))
        whole = host_name(name)
        if s.host is None or same_host(whole, s.name) and len(whole) > len(s.name):
            s.name = whole
        if s.host is None:
            s.host, s.host_source = hk, source
            if source != 'prompt' or not self.cut_prompt:
                self.names[hk] = name.strip()
            parts = name.strip().split('/')
            s.host_display = '/'.join([parts[0]] + [p for p in parts[1:] if p.lower() not in FAILOVER_PROMPT_SEGMENTS])

    # --- bloques ---
    def _start_block(self, family, cmd, lineno, preamble=False, tech=False):
        b = Block(family, cmd, lineno, self.info.name)
        b.tech = tech
        b.user_mode = self.user_mode
        if preamble:
            b.cmd = ''
            b.buffer = True
        else:
            c = cmd.strip()
            in_cfg = self.config_mode and c and not CONTROL_COMMAND_RE.match(c) and not re.match(r'^do\s', c, re.I)
            if in_cfg or (MODIFYING_COMMAND_RE.match(c) and not re.match(r'^conf(?:igure)?\s+t', c, re.I)):
                self.info.modifying_commands.append((c, lineno))   # cmd ya viene redactado
            if self.config_mode and re.match(r'^do\s', c, re.I):
                cmd = c[3:].strip()
                c = cmd
            if in_cfg or MODIFYING_COMMAND_RE.match(c) or CONTROL_COMMAND_RE.match(c) or SESSION_HOP_RE.match(c) or \
                    c.endswith('^C'):   # 1.8.0: se detuvo antes de Enter; no llegó a ejecutarse
                b.control = True
            else:
                # 1.6.0 (D22): algunas secciones de show tech-support nunca usan parser (TECH_NO_PARSER_RE)
                func, validated = (None, None) if tech and TECH_NO_PARSER_RE.match(c) else find_parser(family, cmd)
                if func is None and not tech:
                    toks = c.split(None, 1)
                    full = ECHO_LOSS_PREFIXES.get(toks[0].lower()) if toks else None
                    if full and len(toks) > 1:
                        rebuilt = full + ' ' + toks[1]
                        func, validated = find_parser(family, rebuilt)
                        if func is not None:
                            # Si el equipo respondió con la salida del comando completo, el eco perdió las primeras
                            # letras. Se confirma al cerrar el bloque: si respondió con error, era un error de tipeo.
                            b.rebuilt = (c, rebuilt, lineno)
                if func is not None:
                    b.parser = func
                    b.parser_name = func.__name__
                    b.validated = 'yes' if validated else 'no'
                    b.buffer = True
                elif tech:
                    # 1.6.0 (D23): sección sin parser. Se redacta y se registra igual línea por línea, pero su salida
                    # solo se guarda (para raw_sanitized/) si el comando está en la lista de permitidos.
                    if tech_raw_safe(c):
                        b.buffer = bool(self.run.include_raw)
                    else:
                        b.tech_raw_reason = TECH_RAW_REASON
                elif self.run.include_raw:
                    b.buffer = True
        self.block = b

    def _sniff_preamble(self, b):
        """Bloque sin prompt: si parece una configuración (respaldo), se trata como tal."""
        first = [t for _, t in b.lines if t.strip() and not t.lstrip().startswith(('!', '#'))][:40]
        kind = _config_kind([t for _, t in b.lines[:6]], first, any(t.startswith('interface ') for _, t in b.lines))
        if kind is None:
            return
        b.family, b.cmd = kind
        b.backup = True
        # hasta aquí no se sabía qué era: los mensajes de consola siguen dentro
        lines = [(ln, t) for ln, t in b.lines if '%' not in t or ln in self.banner_messages or not SYSLOG_LINE_RE.match(t)]
        self.console_messages += len(b.lines) - len(lines)
        self.info.annotations_removed += len(b.lines) - len(lines)
        b.lines = lines
        self._redactar_otra_vez(b)
        func, validated = find_parser(b.family, b.cmd)
        if func:
            b.parser, b.parser_name, b.validated = func, func.__name__, ('yes' if validated else 'no')

    def _redactar_otra_vez(self, b):
        """1.6.1: una configuración reconocida al cierre se leyó sin su contexto: se vuelve a tapar con él."""
        r = self.redactor
        r.start_block(b.family, b.cmd)
        lines = []
        for lineno, text in b.lines:
            antes = [(x, len(x)) for x in (r.events, r.cert_events, r.values)]
            red = r.process(text, lineno)
            if red == text:   # ya estaba tapada: lo que contó la primera lectura no se cuenta dos veces
                for x, n in antes:
                    del x[n:]
            if red is None:
                b.omitted.append(lineno)
            else:
                lines.append((lineno, red))
        b.lines = lines
        self._drain_redactions()

    def _read_cut(self, b):
        """1.8.0: la salida de un eco cortado (_cut_echo). Si el comando se dedujo, la confirma: una configuración entera trae su
        encabezado y su nombre. Si no, una configuración se lee como una parte y lo demás no se lee, siempre con aviso."""
        text = [t for _ln, t in b.lines if t.strip()]
        if not text or b.control and not _lost_from(b, False)[0] or any(COMMAND_ERROR_RE.search(t) for t in b.head) or \
                b.cmd != CUT_COMMAND and any(CONFIG_SNIFF_RE.match(t) for t in text[:8]) and \
                any(CONFIG_NAME_RES['cisco'].match(t) for t in text):
            return
        b.control, b.parser, b.parser_name, b.validated = False, None, '', ''
        self._sniff_preamble(b)
        if b.parser is not None:
            b.cmd, b.backup = b.cmd + ' | (filter cut on the screen)', False
        else:
            b.cmd, b.lines, b.tech_raw_reason = CUT_COMMAND, [], 'command cut on the screen'
        self.unread_notes.append(UNREAD_CUT % (b.line_start, b.line_start + 1, b.line_end,
                                               'not read' if b.parser is None else 'read as a part of the configuration'))

    def _close_block(self, at_eof=False, eof_ended=True):
        b = self.block
        if b is None:
            return
        self.block = None
        s = self.session
        dev = s.dev
        dev.source_files.add(self.info.name)
        preamble = (b.cmd == '' and b.parser is None)
        lost, doubt = _lost_from(b, not CONTROL_COMMAND_RE.match(b.cmd)) if not preamble and not b.backup else (0, 0)
        if lost:   # 1.8.0: lo que sigue puede ser de otro equipo
            self.unread_notes.append(UNREAD_LOOSE % (lost, b.line_end))
            b.lines = [x for x in b.lines if x[0] < lost]
            b.head = [t for _ln, t in b.lines if t.strip()]
            b.nonblank, b.line_end, at_eof = len(b.head), lost - 1, False
        if doubt:
            self.unread_notes.append(UNREAD_DOUBT % (doubt, doubt, b.line_end))
        if preamble:
            if b.nonblank == 0:
                return
            b.cmd = '(no prompt)'
            if self.last_prompt is None or not any(_lost_from(b, True)):   # no es la configuración de quien dejó el prompt
                self._sniff_preamble(b)
            if b.parser is None:
                # Texto antes del primer prompt (banner, login) o archivo sin nada reconocible:
                # no es un comando; se registra solo el conteo de líneas.
                self.preamble_dropped += b.nonblank
                loose = self.last_prompt is not None
                if self.plan and not at_eof and any(t.strip() and t.lstrip()[0] not in '!#' for _ln, t in b.lines) or \
                        _lost_from(b, False)[0]:
                    self.unread_notes.append((UNREAD_LOOSE if loose else UNREAD_BEFORE) % (b.line_start + loose, b.line_end))
                self.run.log('File %s: %d line(s) without a prompt or recognizable configuration (%s)'
                             % (self.info.name, b.nonblank, 'before the first prompt' if not at_eof
                                else 'no prompts in the file'))
                # No se copia a raw_sanitized/: sin un comando no hay contexto para redactar, y un archivo sin
                # prompts puede ser una lista de credenciales sin palabra clave ('admin,<clave>').
                return
        if b.cut:
            self._read_cut(b)
        if b.parser_name in CONFIG and (b.line_start if b.line_start in self.plan else 0) in self.partial:
            b.truncated = True   # 1.8.0: pudo seguir en lo que no se leyó
        # Truncado: último bloque, sin salto de línea final, última línea incompleta. En un respaldo
        # (RANCID o configuración sin prompt) o con el terminador de la configuración, la línea está completa.
        if at_eof and not eof_ended and b.nonblank and b.last_text.strip() and not b.control and \
                not b.backup and b.last_text.strip() not in FINALES.values():
            b.truncated = True
            if b.lines and b.lines[-1][1] == b.last_text:
                b.lines.pop()
            b.nonblank -= 1
        # 1.8.0: cortada en el paginador o con Ctrl-C, o el archivo acaba sin prompt. Primero manda su cierre propio
        if not b.control and b.nonblank and not b.truncated and not trae_cierre(b.parser_name, b.lines):
            parte = b.parser_name in CONFIG and (b.has_filter() or b.cmd.split()[:1] in (['grep'], ['egrep']))
            if b.paged > (b.line_end or 0) or CTRL_C_RE.search(b.last_text) and not parte:
                b.truncated = True
            else:   # un respaldo es el archivo entero; una configuración pedida con filtro no prueba que algo falte
                b.no_end = at_eof and not b.backup and not parte
        # 1.8.0: qué comando es; con una palabra tapada solo es igual a sí mismo
        b.ident = identidad(b.family, b.cmd_entero()) if '<REDACTED' not in b.cmd else ((b.cmd,), (b.ref(),), '')
        copia = None
        status = ''
        records = 0
        if b.control:
            status = 'control'
        elif b.tech and b.parser is None:
            status = 'tech_section'   # 1.6.0 (D22): sección de show tech-support sin parser (no es advertencia)
        elif any(COMMAND_ERROR_RE.search(t) for t in b.head) or estado_de_error(b.head, b.nonblank):
            status = 'source_error'  # el equipo respondió con error (comando mal escrito o no soportado)
        elif b.parser is not None:
            ctx = ParseContext(self, b)
            copia = abrir_copia(b)   # de este comando vale una sola captura: se lee aparte y se elige al final
            donde = copia.dev if copia else dev
            ncfg = len(donde.config_blocks) + len(donde.export_config_blocks)
            try:
                res = b.parser(b, donde, ctx)
                b.is_config = len(donde.config_blocks) + len(donde.export_config_blocks) > ncfg
                records = int(res or 0)
                if b.truncated:
                    status = 'truncated'
                elif b.nonblank == 0:
                    status = 'empty'
                elif b.no_end:
                    status = 'no_end'
                elif not b.has_filter() and (res is None or not records and no_reconocida(b.parser_name, b.cmd, b.lines)):
                    status = 'no_records'
                else:
                    status = 'parsed'
            except Exception as exc:  # el bloque queda sin datos; nunca se registra su contenido
                status = 'parser_error'
                self.run.log('Parser %s failed on %s (exception type: %s)'
                             % (b.parser_name, b.ref(), type(exc).__name__))
                dev.notes.append(('parser_error', b.ref(), b.parser_name, type(exc).__name__))
                records = 0
                # 1.6.1 (161-D2, D78): tipo, referencia, huella y pila a la traza; sin observador, nada cambia
                observe(getattr(self.run, 'opts', None), 'error_comando', numero=len(getattr(self.run, 'files', ())),
                        excepcion=exc)
        else:
            status = 'truncated' if b.truncated else ('empty' if b.nonblank == 0 else 'unparsed')
        if status == 'empty' and EXPECTED_EMPTY_RE.search(b.cmd):
            status = 'expected_empty'
        # 1.2.5: todo bloque con salida va a raw_sanitized/ (ya redactado), también los que tienen parser: las tablas
        # no guardan todas las columnas. Una configuración va a configs_sanitized/ y no se repite aquí.
        if status not in ('control', 'empty', 'expected_empty') and not getattr(b, 'is_config', False):
            if self.run.include_raw and b.tech_raw_reason:
                # 1.6.0 (D23): solo el motivo, nunca la salida (las líneas ni siquiera se guardaron)
                dev.raw_blocks.append((b.file, b.line_start, b.line_end, b.cmd, [], b.tech_raw_reason))
            elif self.run.include_raw and b.lines:
                lines = list(b.lines)
                if b.parser_name not in FREE_TEXT_PARSERS and not raw_block_secret_reason(b.cmd):
                    self.run.seen = b.visto
                    lines = [(ln, raw_candidate_redact(self.run, t)) for ln, t in tapar_columnas(lines)]
                    self.run.seen = {}
                dev.raw_blocks.append((b.file, b.line_start, b.line_end, b.cmd, lines, ''))
        if status == 'truncated':
            self.run.warn('Truncated block: %s (%s)' % (b.ref(), b.base_cmd()[:60]))
        b.status = status
        b.records = records
        b.visto = {}
        rb = getattr(b, 'rebuilt', None)
        if rb is not None:
            if status in ('parsed', 'truncated', 'no_end', 'no_records'):
                self.info.commands_rebuilt.append(rb)   # hubo salida válida: el eco perdió letras
            else:
                b.parser, b.parser_name, b.validated = None, '', ''   # error de tipeo o sin salida: no se reconstruye
        self.last_clock_block = None
        if b.parser_name == 'parse_show_clock' and status in ('parsed', 'no_end'):
            ci = dev.facts.get('clock_info') or {}
            mine = ci.get('ref', '').rsplit(':', 1)
            if len(mine) == 2 and mine[0] == b.file and mine[1].isdigit() and \
                    b.line_start <= int(mine[1]) <= (b.line_end or b.line_start):
                ci['ref_alt'] = self._clock_alt_ref(b)   # 1.5.0 (D27): viaja con la hora que la usa
                if getattr(b, 'clock_ref_utc', None):
                    dev.facts.setdefault('clock_ref_utc', {'utc': b.clock_ref_utc[0], 'ref': b.clock_ref_utc[1]})
                else:
                    self.last_clock_block = (dev, b)
        dev.commands.append({'file': b.file, 'line_start': b.line_start, 'line_end': b.line_end,
                             'command': b.cmd, 'status': status, 'parser': b.parser_name if status != 'control' else '',
                             'records': records if (b.parser is not None and status != 'error') else '',
                             'validated': b.validated if b.parser is not None else '',
                             'family': b.family, 'filtered': b.has_filter(),
                             'rejected': status == 'source_error' and no_admitido(b.head),
                             'mistyped': status == 'source_error' and mal_tecleado(b.head), 'user_mode': b.user_mode,
                             'ident': b.ident})   # 1.8.0
        if copia:
            dev.copias.append(copia.cerrar(dev.commands[-1], dev))
        if SESSION_END_RE.match(b.cmd.strip()):
            self.last_cmd_ended = True

    def _close_session(self):
        s = self.session
        if s is None:
            return
        self.session = None
        dev = s.dev
        if not dev.commands:
            return
        if s.host:
            device_id = s.host
        else:
            device_id = hostname_from_filename(self.info.name)
            if device_id and device_id not in self.info.devices:
                dev.facts['device_id_source'] = INFERRED_FILENAME_SOURCE
            else:
                self.unknown_counter += 1
                stem = re.sub(r'[^A-Za-z0-9_-]+', '_', os.path.splitext(os.path.basename(self.info.name))[0])
                device_id = 'unknown-%s-%d' % (stem.lower(), self.unknown_counter)
        dev.device_id = device_id
        if s.is_ftd:
            dev.platform_hits.add('cisco_ftd')
        self.info.devices.add(device_id)
        if dev.facts.get('uptime'):   # 1.8.0: el de cada archivo; al unir equipos queda solo uno
            dev.cfg['uptimes'].append({'file': self.info.name, 'value': dev.facts['uptime']})
        self.run.registry_merge(device_id, dev, s.host_display)


# =============================================================================
# CONSOLIDACIÓN POR EQUIPO
# =============================================================================

# =============================================================================
# v1.2.0: INTEGRIDAD DE DATOS (sección 2)
# =============================================================================

CTRL_C_RE = re.compile(r'\^[CZ]\s*$|^\s*%\s*Interrupted')   # quien capturaba detuvo la salida
SOLO_CONTROL_RE = re.compile(r'^(?:\^[CZ]\s*)+$')
EXPECTED_EMPTY_RE = re.compile(r'\breceived-routes\b', re.I)
