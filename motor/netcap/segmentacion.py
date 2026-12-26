# -*- coding: utf-8 -*-
"""Reconocer equipos, prompts y comandos dentro de un archivo (FileProcessor)"""

import datetime
import os
import re

from .constantes import (CAPTURE_ANNOTATION_RE, CAPTURE_ANNOTATION_UTC_RE, COMMAND_ERROR_RE, CONTROL_COMMAND_RE,
                         ECHO_LOSS_PREFIXES, KNOWN_COMMAND_RE, MODIFYING_COMMAND_RE, SESSION_END_RE, SESSION_HOP_RE,
                         TECH_NO_PARSER_RE, TECH_PRELUDE_RE, TECH_SECTION_RE, is_show_tech)
from .comandos import command_matches
from .util import FAILOVER_PROMPT_SEGMENTS, filename_utc, host_key, iso_utc, observe, ref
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
    ('routeros', re.compile(r'^\[(?P<user>[^@\]\s]+)@(?P<host>[^\]]+?)\] ?(?:<SAFE> ?)?(?P<path>/[^>]*?)?\s?> ?'
                            r'(?P<cmd>.*)$')),
    ('hios', re.compile(r'^[!*]?\((?P<host>[A-Za-z0-9][\w .\-]*?)\) ?(?:\([^)]*\))? ?[#>] ?(?P<cmd>.*)$')),
    ('edgeos', re.compile(r'^(?P<user>[\w.\-]+)@(?P<host>[A-Za-z0-9][\w.\-]*):(?P<path>[^\s$#]*)[$#] ?(?P<cmd>.*)$')),
    ('clish', re.compile(r'^>(?: ?(?P<cmd>[a-z].*))?\s*$')),
    ('cisco', re.compile(r'^(?P<host>[A-Za-z0-9][\w.\-]*(?:/[\w.\-]+)*)(?P<mode>\((?:config|cfg)[^)]*\))?(?P<mark>[#>]) ?(?P<cmd>.*)$')),
]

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


def _first_label(hk):
    """'ftd-a' y 'ftd-a.lab.example' son el mismo equipo; de una dirección IP cuenta entera."""
    return hk if re.match(r'^\d+\.\d+\.\d+\.\d+$', hk) else hk.split('.')[0]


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
        self.user_mode = False        # 1.8.0: el último prompt estaba en modo usuario ('equipo>')
        self.banner_delim = None      # delimitador de un banner multilínea abierto (texto libre)
        self.tech = None              # 1.6.0 (D22): familia del show tech-support abierto (sus secciones son bloques)
        self.pre_tech = True          # 1.6.0 (D24): aún se acepta un 'show tech' sin prompt al inicio del archivo
        self.header_open = True       # 1.5.0 (D27): aún no hubo prompt (encabezado del archivo)
        self.header_ref = None        # 1.5.0 (D27): (utc, archivo:línea) del primer sello con zona del encabezado
        self.line_stamps = {}         # 1.5.0 (D27): línea -> utc del sello con zona de su prefijo (bloque en curso)

    # --- ciclo principal ---
    def process(self):
        info = self.info
        last_ended = True
        info.pager_widths = ancho_paginador(iter_file_lines(info))
        for lineno, raw, ended in iter_file_lines(info):
            last_ended = ended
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
                    self._on_prompt(kind, host, cmd, lineno)
                    continue
                if self._just_rejected:
                    self._just_rejected = False   # el prompt rechazado queda como salida del bloque actual
                elif self.tech is not None:
                    pass   # dentro de un show tech-support no se reúnen comandos sueltos con un prompt
                else:
                    det = self._detached_command(text)
                    if det is not None:
                        info.commands_rejoined += 1
                        self._on_prompt(det[0], det[1], text.strip(), lineno)
                        continue
            self._header_stamp(text, ts_utc, lineno)
            if self.session is not None and self.session.is_ftd and LOGIN_RE.match(text):
                self.session.login = True
            if self.name_re is not None:
                self._told_name(text)
            if self.bare_ok and EDGE_SET_RE.match(text):
                self.edge_sets += 1
            self._on_output(text, lineno)
        self._close_block(at_eof=True, eof_ended=last_ended)
        self._close_session()
        notes = []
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
        for note in self.name_notes:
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
            if text.startswith('banner ') or prompt and host and host_key(prompt.group('host')) == host:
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
            if self._accept(kind, host, cmd):
                self.bare_ok = False
                self.rejected_bare = None
                self.config_mode = bool(gd.get('mode'))
                self.prompt_mode = gd.get('mode')
                self.user_mode = gd.get('mark') == '>'
                return kind, host, cmd
            if not cmd and host:
                self.rejected_bare = (kind, host)   # se decide con la siguiente línea (ver _detached_command)
                self._just_rejected = True
            return None
        if self.bare_ok and BARE_COMMAND_RE.match(text):
            return 'pfsense', None, text.strip()
        return None

    def _accept(self, kind, host, cmd):
        s = self.session
        if self.tech is not None:
            # 1.6.0 (D22/D24): dentro de un show tech-support solo el prompt real del mismo equipo termina el modo.
            # Con el nombre aún desconocido (captura sin prompt inicial), solo un prompt sin comando o con un comando
            # conocido ('lab-sw-01#', 'lab-sw-01#exit'); el resto es salida de la sección.
            if kind != self.tech:
                return False
            if s is not None and s.host is not None:
                if host_key(host) != s.host:
                    return False
            elif cmd and not (KNOWN_COMMAND_RE.match(cmd) or CONTROL_COMMAND_RE.match(cmd)):
                return False
        if kind == 'clish':
            if s is None or s.family is None or s.host is None:
                return bool(cmd) or (s is not None and s.is_ftd)
            return s.is_ftd or self._shows_ftd() or self._opens_clish(cmd)
        if host and host.strip().lower() in GENERIC_PROMPT_HOSTS:
            return True
        hk = host_key(host)
        if cmd and not command_shape(kind, cmd):
            return False
        if s is None or s.host is None:
            return True
        if hk == s.host:
            return True
        return self.last_cmd_ended or bool(KNOWN_COMMAND_RE.match(cmd))

    def _opens_clish(self, cmd):
        """1.8.0: un '>' con otro equipo abierto es el prompt de un FTD si trae un comando de arranque del CLISH o cualquier
        otro que se sepa leer de un FTD, o si la sesión anterior ya se cerró ('exit') y trae un comando conocido."""
        tokens = cmd.split('|')[0].split()
        ended = self.last_cmd_ended or self.block is not None and bool(SESSION_END_RE.match(self.block.cmd.strip()))
        return any(command_matches(tokens, spec) for spec in CLISH_START) or find_parser('clish', cmd)[0] is not None or ended and bool(KNOWN_COMMAND_RE.match(cmd))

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
        hk = host_key(m.group(1)) if m else ''
        if not hk:
            return
        source, self.name_re = self.name_re[1], None
        s = self.session
        if self._same_ftd(s, hk, m.group(1), source):
            return
        known = s.told_name or s.config_name or (s.host if s.host != FTD_DEFAULT_HOST else None)
        if known and _first_label(known) != _first_label(hk):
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
            if s.told_name and _first_label(s.told_name) != _first_label(hk) or \
                    s.host_source == 'prompt' and s.host != FTD_DEFAULT_HOST:
                return False
        if s.login or not config or not told or _first_label(config) == _first_label(told):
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
        self._close_block()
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
        elif hk and s.host and hk != s.host:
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
        self._scan_candidates(cmd, lineno, bool(mode), True)
        self.redactor.start_block(kind, cmd)
        cmd_red = self.redactor.redact_command(cmd, lineno, mode)
        self._drain_redactions()
        self.last_cmd_ended = False
        if self.config_mode:
            cmd_red = publish_config_command(cmd_red)
        self._start_block(kind, cmd_red, lineno, tech=tech_section)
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
        for a, b, t in valores(text, False, libre='table'):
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
            self.run.note_secret(value, rtype, self.info.name, lineno, strict=True)
        self.redactor.events = []
        self.redactor.cert_events = []
        self.redactor.values = []

    def _candidatos(self, text, config, tecleado):
        """[(tipo, valor)] que ven los dos reconocedores y no están en un texto libre."""
        libre = self.banner_delim is not None
        if not (config or tecleado or libre):
            uno, otro = ver(text)
            if self.block is not None:
                self.block.visto[text] = uno, otro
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
        for kind, value in self._candidatos(text, config, tecleado):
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
        s.dev.hostnames.append((source, name.strip()))
        if s.host is None:
            s.host, s.host_source = hk, source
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
        if not first:
            return
        if any(ROS_EXPORT_HEADER_RE.match(t) for _, t in b.lines[:6]):
            # 1.2.5: antes que EdgeOS; un /export de RouterOS también tiene líneas 'set ...'
            b.family = 'routeros'
            b.cmd = '/export'
        elif any(t.startswith('set ') for t in first[:5]) and sum(1 for t in first if t.startswith('set ')) >= 3:
            b.family = 'edgeos'
            b.cmd = 'show configuration commands'
        elif any(CONFIG_SNIFF_RE.match(t) for t in first) and any(t.startswith('interface ') for _, t in b.lines):
            b.family = 'cisco'
            b.cmd = 'show running-config'
        elif any('<pfsense>' in t for t in first):
            b.family = 'pfsense'
            b.cmd = 'cat config.xml'
        elif any(re.match(r'^#.*\bby RouterOS\b', t) for _, t in b.lines[:6]):
            b.family = 'routeros'
            b.cmd = '/export'
        else:
            return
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

    def _close_block(self, at_eof=False, eof_ended=True):
        b = self.block
        if b is None:
            return
        self.block = None
        s = self.session
        dev = s.dev
        dev.source_files.add(self.info.name)
        preamble = (b.cmd == '' and b.parser is None)
        if preamble:
            if b.nonblank == 0:
                return
            b.cmd = '(no prompt)'
            self._sniff_preamble(b)
            if b.parser is None:
                # Texto antes del primer prompt (banner, login) o archivo sin nada reconocible:
                # no es un comando; se registra solo el conteo de líneas.
                self.preamble_dropped += b.nonblank
                self.run.log('File %s: %d line(s) without a prompt or recognizable configuration (%s)'
                             % (self.info.name, b.nonblank, 'before the first prompt' if not at_eof
                                else 'no prompts in the file'))
                # No se copia a raw_sanitized/: sin un comando no hay contexto para redactar, y un archivo sin
                # prompts puede ser una lista de credenciales sin palabra clave ('admin,<clave>').
                return
        # Truncado: último bloque, sin salto de línea final, última línea incompleta. En un respaldo
        # (RANCID o configuración sin prompt) o con el terminador de la configuración, la línea está completa.
        if at_eof and not eof_ended and b.nonblank and b.last_text.strip() and not b.control and \
                not b.backup and b.last_text.strip() not in FINALES.values():
            b.truncated = True
            if b.lines and b.lines[-1][1] == b.last_text:
                b.lines.pop()
            b.nonblank -= 1
        # 1.8.0 (M1): cortada en el paginador o con Ctrl-C, o el archivo acaba sin prompt. Primero manda su cierre propio
        if not b.control and b.nonblank and not b.truncated and not trae_cierre(b.parser_name, b.lines):
            parte = b.parser_name in CONFIG and (b.has_filter() or b.cmd.split()[:1] in (['grep'], ['egrep']))
            if b.paged > (b.line_end or 0) or CTRL_C_RE.search(b.last_text) and not parte:
                b.truncated = True
            else:   # un respaldo es el archivo entero; una configuración pedida con filtro no prueba que algo falte
                b.no_end = at_eof and not b.backup and not parte
        # 1.8.0 (M2): qué comando es; con una palabra tapada solo es igual a sí mismo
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
                             'ident': b.ident})   # 1.8.0 (M2)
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
        if dev.facts.get('uptime'):   # 1.8.0 (R-09): el de cada archivo; al unir equipos queda solo uno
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
