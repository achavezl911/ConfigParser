# -*- coding: utf-8 -*-
"""Clase Redactor: aplica las reglas línea por línea"""

import html
import html.parser
import os
import re

from . import contexto
from .candidatos import _candidate_shape, vistos
from .reglas import (CLASS_CANDIDATE, CLASS_SECRET, CLASS_UNLISTED, PEM_PUBLIC_KINDS, REDACTION_RULES, _CERT_HEX_RE,
                     _PEM_BODY_RE, _ROS_SCRIPT_RE, _ctx_aaa_server, _ctx_routeros_snmp, _ros_quote_end, _shape_fixed,
                     expand_typed_keywords, storage_type)

BANNER_START_RE = re.compile(r'^\s*banner\s+(?:motd|login|exec|incoming|prompt-timeout|slip-ppp|config-save)\s+'
                             r'(\^C|\^c|\S)')
CONFIG_CMD_RE = re.compile(r'running-config|startup-config|running-configuration|show\s+conf|configuration\s+commands|'
                           r'/export|config\.xml|show\s+run|more\s+system:running')
# Formas abreviadas de los comandos que muestran la configuración: 'sh ru', 'do sho run', 'sh star', 'wr t'
CONFIG_ABREVIADA_RE = re.compile(r'^\s*(?:do\s+)?(?:sh(?:ow?)?\s+(?:ru|star?t?\b|startup)|wr(?:i(?:te?)?)?\s+t(?:e|\b))')

# 1.8.0: una orden que el operador dejó comentada. MARCA_RE dice qué línea es un comentario: en la configuración, la que
# empieza con un signo que ninguna orden lleva ahí; en otra salida, solo '!', '#' y '//'
MARCA_RE = re.compile(r'^\s*(?:[!#]+|//)')
MARCA_CONFIG_RE = re.compile(r'^\s*(?:[!#]+|//|/\*+|<!--+|(?:rem|inactive:|deactivate|delete)(?=\s)|'
                             r'(?!-----(?:BEGIN|END) )[^\w\s/<$}{\[\]()])', re.I)
# Lo que adorna la marca ('!--- ', '! ! ', '!* '), hasta una letra, una cifra o lo que puede empezar un valor
ADORNO_RE = re.compile(r'(?:(?!-----(?:BEGIN|END) )[^\w$/<]|_|//|/(?![a-z]))*', re.I)
NO_RE = re.compile(r'(?:no|do|default)\s+(?=\S)', re.I)
# Dónde puede empezar la orden dentro del comentario ('OLD: key X', 'quitar snmp-server host ...')
INICIO_RE = re.compile(
    r'(?i)(?:(?<=[:>#])\s*|(?<=[|*;)\]])\s+|(?<=\s-)\s+)(?=[a-z/]\S*\s)|(?<![\w/.-])'
    r'(?=(?:snmp-server|snmp|username|enable\s+(?:algorithm-type|secret|password)|'
    r'(?:tacacs|radius)(?:-server|-common-pw|\s)|aaa-server|server-private|key-string|key\s+[0-9]\s|key\s+config-key|neighbor|'
    r'standby|vrrp|glbp|ip\s+(?:nhrp|ospf|msdp|ftp|http|scp)|nhrp|ntp\s+auth|crypto|set\s|config\s|users\s|mgmtuser|netuser|'
    r'ldap-login|passwd\s|failover\s+key|storage-key|authentication\s+(?:text|md5|key)|event\s+manager|/[a-z]+\s)\S*\s*\S)')
NOTA_RE = re.compile(r'\s+(?:<-|!|#|//|\*[*/]|--|;).*$')   # lo que el operador anotó detrás de la orden
KEY_RE = re.compile(r'^\s+key(?:\s+\d)?\s*$', re.I)   # 'tacacs server T' y ' key', con el valor en la línea siguiente
# Lo que sigue al valor de una orden partida ('snmp-server community' y 'norte RO')
SIGUE_RE = re.compile(r'^\s*\S+\s+(?:r[ow]|view|encrypted|pbkdf2|role|privilege|address|priv)\b', re.I)
# El resto de un valor que partió el ancho de la terminal: una palabra, sola o antes de lo que cierra la orden; el de uno entre
# comillas llega hasta la que lo cierra
RESTO_RE = {k: re.compile(r'^\s*["\']?(?P<v>%s)(?=["\']?\s*$|\s+(?:r[ow]|view|encrypted|pbkdf2|role|privilege|address|priv)\b)' % v)
            for k, v in (('hash', r'(?=\S*[0-9A-Z./$])[A-Za-z0-9./$=+]{6,}'),
                         ('cut', r'(?=\S*[0-9A-Z])[A-Za-z0-9./$=+_!@#%&*:-]{2,}'))}
ORDEN_RE = re.compile(r'(\S+)(?:\s+\d)?(?:\s+["\'])?\s*$')   # la orden que espera la clave, con la comilla que la abre
# En un renglón que llenó las 80 columnas, el resto empieza en la primera y puede tener texto detrás ('rtaTres piso 5')
LLENO = 80
RESTO_RE['full'] = re.compile(r'^(?P<v>(?=\S*[0-9A-Z#@$%&*!])[^\s<"\'][^\s<]+)(?=\s\S|\s*$)')
PARTIDA_RE = re.compile(r'(?<![^\s"\'])([^\s:=]+)(?:\s*[:=]\s*\S{1,3}|\s+(?=\S*[0-9A-Z#@$%&*!])\S{1,3})$')   # 'password: Qm'
PREGUNTA_RE = re.compile(r'(?<!\S)([^\s:=]+)\s*(?:(?:es|is)\s*)?[:=]\s*$', re.I)   # 'La clave es:'
RESTO_RE.update((q, re.compile(r'^(?P<v>[^%s]+(?=%s)|\S{78,}$)' % (q, q))) for q in '"\'')
SNMP3_FIN_RE = re.compile(r'(?:(?:auth|priv)\s+\S*(?:\s+\d*)?\s*|\S+\s*)$')   # 'snmp-server user ... auth m' y 'd5 X'
_INICIO_RE = re.compile(r'\s*([^\W\d_]*)')
SECCION_RE = re.compile(r'(?:aaa-server|tacacs|radius|line|interface|hsrp|key\s+chain)\s', re.I)   # encabeza a las que siguen
SANGRIA = '    '   # la más honda que pide una regla ('authentication X' en el HSRP de NX-OS)


def es_config(cmd):
    """True si el comando, completo o abreviado, muestra una configuración: su salida se lee con ese contexto."""
    base = (cmd or '').lower().split('|')[0]
    return bool(CONFIG_CMD_RE.search(base) or CONFIG_ABREVIADA_RE.match(base))


class Redactor(object):
    """Redacta secretos línea por línea, con contexto de comando y de configuración."""

    def __init__(self):
        self.family = None
        self.cmd_lower = ''
        self.in_config = False
        self.top_line = ''
        self.sombra = None       # otro Redactor, con el contexto de las líneas comentadas que van seguidas
        self.current_line = ''
        self.ros_section = ''
        self.in_chain = False
        self.in_cert = False
        self.in_pem = False
        self.asa = False         # la sesión es de un ASA (': Saved', 'ASA Version', 'nameif')
        self.xml_open = None     # etiqueta XML secreta abierta cuyo valor sigue en las líneas siguientes
        self.xml_ruta = []       # etiquetas abiertas de config.xml, desde <pfsense>
        self.xml_avisadas = set()   # secciones no publicadas que ya dejaron su evento
        self.cont_secret = False  # RouterOS: el valor secreto continúa en la línea siguiente ('\' al final)
        self.hash_line = self.cola = None    # línea donde terminó un valor tapado, o una palabra, que puede seguir en la siguiente
        self.events = []      # (line, type, storage, cred_kind, label, clasificacion)
        self.cert_events = []  # line
        self.values = []      # (valor, tipo, línea): solo en memoria, para el autochequeo por valor
        self.ros_script = False  # RouterOS: el cuerpo de un script entre comillas sigue en la línea siguiente
        self.espera = False      # la línea anterior terminó en la palabra que pide un valor
        self.banner = None       # delimitador del banner abierto: todo es texto libre hasta que vuelva a salir

    def _ros_script(self, line, lineno):
        """RouterOS (1.2.5): el cuerpo de un script (source=, on-event=, up-script=...) se redacta entero, también
        sus líneas continuadas ('\\' al final): un script puede llevar contraseñas en cualquier forma."""
        marker = '<REDACTED:script>'
        out = line
        pos = 0
        if self.ros_script and not out.strip():
            return out
        if self.ros_script == 'next':   # tras 'on-event=\', el valor empieza en esta línea, con comillas o sin ellas
            self.ros_script, ind = False, len(out) - len(out.lstrip())
            return out[:ind] + self._ros_script('source=' + out[ind:], lineno)[len('source='):]
        if self.ros_script:
            ind = len(out) - len(out.lstrip())
            end = _ros_quote_end(out, ind)
            self.events.append((lineno, 'script', '', None, '', CLASS_SECRET))
            if end < 0:
                cont = '\\' if out.rstrip().endswith('\\') else ''
                self.ros_script = bool(cont)
                return out[:ind] + marker + cont
            self.ros_script = False
            out = out[:ind] + marker + out[end:]
            pos = ind + len(marker) + 1
        while True:
            m = _ROS_SCRIPT_RE.search(out, pos)
            if not m:
                return out
            st = m.end()
            if out.startswith('"', st):
                end = _ros_quote_end(out, st + 1)
                if end == st + 1:
                    pos = end + 1   # script vacío
                    continue
                self.events.append((lineno, 'script', '', None, '', CLASS_SECRET))
                if end < 0:
                    cont = '\\' if out.rstrip().endswith('\\') else ''
                    self.ros_script = bool(cont)
                    return out[:st + 1] + marker + cont
                out = out[:st + 1] + marker + out[end:]
                pos = st + 1 + len(marker) + 1
            else:
                mm = re.match(r'\S+', out[st:])
                if not mm:
                    return out
                if '<REDACTED' in mm.group(0):
                    pos = st + mm.end()
                    continue
                cont = '\\' if out[st:].rstrip() == mm.group(0) and mm.group(0).endswith('\\') else ''
                self.ros_script = 'next' if cont else False
                if mm.group(0) == cont:
                    return out
                self.events.append((lineno, 'script', '', None, '', CLASS_SECRET))
                out = out[:st] + marker + cont + out[st + mm.end():]
                pos = st + len(marker)

    def start_block(self, family, cmd):
        """Reinicia el contexto al comenzar un bloque de comando."""
        self.family = family
        self.cmd_lower = (cmd or '').lower()
        self.in_config = es_config(cmd)
        self.top_line = ''
        self.sombra = None
        self.ros_section = ''
        self.ros_script = False
        self.in_chain = self.in_cert = self.in_pem = False
        self.xml_open = None
        self.xml_ruta = []
        self.xml_avisadas = set()
        self.cont_secret = False
        self.hash_line = self.cola = None
        self.previa = (0, '')   # la línea anterior, como vino
        self.snmp3 = 0          # la línea de un 'snmp-server user' que sigue en la próxima
        self.espera = False
        self.banner = None

    def redact_command(self, cmd, lineno, mode=None):
        """Redacta el texto de un comando (línea de prompt). mode es el modo del prompt ('(config-line)'):
        en un submodo el comando se evalúa como una línea indentada de la configuración, con su contexto."""
        saved = (self.in_config, self.top_line)
        m_mode = (mode or '').strip('()').lower()
        sub = bool(m_mode) and m_mode not in ('config', 'cfg')
        self.in_config = bool(m_mode)
        if m_mode.startswith('config-line'):
            self.top_line = 'line vty 0 4'
        elif m_mode.startswith('config-if-hsrp'):
            self.top_line = 'hsrp'
        elif re.match(r'config-aaa-server-host', m_mode):
            self.top_line = 'aaa-server x host y'
        elif re.match(r'config-(?:radius|tacacs)-server|config-server-(?:radius|tacacs)|config-sg-', m_mode):
            self.top_line = 'radius server x'
        else:
            self.top_line = ''
        # 'no snmp-server host ... <comunidad>' tecleado en modo configuración: las reglas se aplican a lo que sigue
        # y a una orden comentada
        m = MARCA_CONFIG_RE.match(cmd) if m_mode else MARCA_RE.match(cmd)
        head = cmd[:ADORNO_RE.match(cmd, m.end()).end() if m else len(cmd) - len(cmd.lstrip())]
        m = NO_RE.match(cmd, len(head))
        head = cmd[:m.end()] if m else head if head.strip() else ''
        escrito = cmd[len(head):]
        body = expand_typed_keywords(escrito) if m_mode else escrito   # IOS acepta abreviaturas ('snmp-s comm X RO')
        if sub:
            self.current_line = ' ' + body
            red = self._apply_rules(' ' + body, lineno)[1:]
        else:
            self.current_line = body
            red = self._apply_rules(body, lineno)
        if red == body:
            # ninguna regla actuó: el contexto mira lo tecleado, porque la expansión puede inventar una palabra clave
            # ('logging message' -> 'logging message-digest-key')
            red = self._contexto(escrito, lineno, bool(m_mode), True)
            red = body if red == escrito else red
        else:
            red = self._contexto(red, lineno, bool(m_mode), True)
        red = self._segundo(red, escrito, lineno, bool(m_mode), True)
        if head.strip():
            otro = self._aparte()
            red = otro._ordenes(red, [self.top_line], lineno)
            for v in sorted({x[0] for x in otro.values}):
                self._dudoso(v, lineno)
        self.in_config, self.top_line = saved
        return head + red

    def process(self, line, lineno):
        """Devuelve el texto redactado, o None si la línea forma parte de una llave privada PEM omitida.
        1.8.0: una línea comentada ('!snmp-server host 10.0.0.5 version 2c X') se tapa como la misma sin comentar. No está
        en uso: lo que solo se ve así no cuenta en SEC-01 ni como credencial, ni cambia el contexto de lo que sí está."""
        # si sigue otra cosa, un signo al principio es suyo
        if self.banner is not None or self.in_cert or self.ros_script or self.xml_open is not None or \
                self.cont_secret and self.sombra is None or self.in_pem and _PEM_BODY_RE.match(line.strip()):
            return self._linea(line, lineno)
        m = (MARCA_CONFIG_RE if self.in_config else MARCA_RE).match(line)
        if m is None and self.sombra is None or m and not self.sombra and not line.strip('!# \t'):
            return self._linea(line, lineno)
        tapada, hallados = self._comentada(line, m, lineno) if m else self._sigue(line, lineno)
        igual = tapada == line
        if tapada is not None and not igual:   # y lo que se tapa en un texto libre, como siempre
            tapada = self._aparte()._linea(tapada, lineno)
        despues = dict(contexto.NUMEROS)
        visto = self._linea(line, lineno)   # lo que se cuenta y el contexto que queda, también como siempre
        if igual:
            return visto
        contexto.numerar(despues)   # sin los números de lo que no sale
        for v in sorted({v for v in hallados if v in (visto or '')}):
            self._dudoso(v, lineno)
        return tapada

    def _estado(self):
        """Copia del contexto, con las listas de hallazgos vacías."""
        copia = {k: type(v)(v) if isinstance(v, (list, set)) else v for k, v in self.__dict__.items()}
        copia.update(events=[], cert_events=[], values=[], sombra=None)
        return copia

    def _aparte(self):
        otro = Redactor()
        otro.__dict__.update(self._estado())
        return otro

    def _comentada(self, line, m, lineno):
        """(línea, [valores]) de una línea comentada, leída sin su marca en el contexto de las comentadas que la preceden: una llave
        privada, un valor partido o una sección ('!tacacs server T' y '! key X') siguen de una a otra."""
        otra = self.sombra
        if otra is None:
            otra = self.sombra = self._aparte()
            otra.in_pem = otra.in_chain = otra.espera = otra.cont_secret = False
            otra.hash_line = otra.xml_open = None
            otra.adorno, otra.niveles, otra.seccion, otra.fuera = '', [], '', self.top_line
        otra.values, otra.banner = [], None
        a = m.end()
        sigue = otra.in_pem or otra.espera or otra.cont_secret or otra.hash_line
        if sigue:   # solo se quita la misma marca
            a += len(otra.adorno) if line.startswith(otra.adorno, a) else 0
        else:
            b = ADORNO_RE.match(line, a).end()
            otra.adorno = line[a:b].rstrip()
            a += len(otra.adorno)
        cuerpo = line[a:]
        if not cuerpo.strip():
            return (None if otra.in_pem == 'private' else line), []
        sangria = len(cuerpo) - len(cuerpo.lstrip())
        a += sangria
        no = None if sigue else NO_RE.match(line, a)
        a = no.end() if no else a
        cabeza, cuerpo = line[:a], line[a:]
        if not sigue:   # bajo qué líneas está: las de menos sangría y, sin contarla, la última que abre una sección
            otra.niveles = [x for x in otra.niveles if x[0] < sangria]
            otra.top_line = otra.niveles[-1][1] if otra.niveles else ''
        tops = {otra.fuera, otra.seccion} | {x[1] for x in otra.niveles}
        if not sigue:
            otra.niveles.append((sangria, cuerpo))
            otra.seccion = cuerpo if SECCION_RE.match(cuerpo) else otra.seccion
        sangrado = ' ' * bool(otra.top_line or otra.cont_secret)
        red = otra._linea(sangrado + cuerpo, lineno)
        if red is None:
            return None, []
        red = red[len(sangrado):]
        if not sigue and not otra.in_pem:
            orden = otra._ordenes(cuerpo, sorted(tops), lineno)
            red = red if orden == cuerpo else orden
        return cabeza + red, [x[0] for x in otra.values]

    def _sigue(self, line, lineno):
        """(línea, [valores]) de la línea sin marca que sigue a una comentada: el terminal pudo partir ahí su valor."""
        otra = self.sombra
        if not line.strip():
            return line, []
        self.sombra = None
        otra.values = []
        palabras = line.split()
        if otra.cont_secret or otra.hash_line and len(palabras) == 1 or otra.espera and contexto.parece_clave(palabras[0]):
            return otra._linea(line, lineno), [x[0] for x in otra.values]
        return line, []

    def _ordenes(self, cuerpo, tops, lineno):
        """El texto de un comentario, tapado como una orden bajo cada una de esas secciones, empiece donde empiece la orden."""
        seccion = self.top_line
        for a in sorted({0} | {m.end() for m in INICIO_RE.finditer(cuerpo)}, reverse=True):   # la de adentro es la orden
            for top in tops:
                cuerpo = cuerpo[:a] + self._como_orden(cuerpo[a:], top, lineno)
        self.top_line = seccion
        return cuerpo

    def _como_orden(self, cuerpo, top, lineno):
        tapado, nota = self._en_seccion(cuerpo, top, lineno), NOTA_RE.search(cuerpo)
        if nota and tapado.startswith(cuerpo[:nota.start()]):   # no se tapó nada de la orden: la regla pide el fin de línea
            tapado = self._en_seccion(cuerpo[:nota.start()], top, lineno) + nota.group(0)
        return tapado

    def _en_seccion(self, cuerpo, top, lineno):
        original = SANGRIA + cuerpo
        self.top_line, self.current_line = top, original
        if self.in_config:
            self.espera = self.espera or self._pide(self.current_line)
        if self.family == 'routeros' and cuerpo.startswith('/'):
            self.ros_section = cuerpo.lower()
        if _redact_trigger(cuerpo) or self.family == 'routeros' and _ctx_routeros_snmp(self):
            cuerpo = self._apply_rules(self.current_line, lineno)[len(SANGRIA):]
        if self.in_config:
            red, hallados = contexto.tapar(SANGRIA + cuerpo, True, top)
            self.values += [(v, t, lineno) for v, t, _c in hallados]
            cuerpo = self._segundo(red, original, lineno, True)[len(SANGRIA):]
        return cuerpo

    def _linea(self, line, lineno, pegado=0):
        s = line.strip()
        # Bloques PEM: los públicos (certificados, llaves públicas, solicitudes, CRL) se conservan desde la 1.2.5;
        # cualquier otro tipo (llaves privadas, llaves de OpenVPN, tipos desconocidos) se omite.
        if self.in_pem:
            if re.search(r'-----END [^-]+-----', line):
                kind, self.in_pem = self.in_pem, False
                return line if kind == 'public' else None
            if not s or _PEM_BODY_RE.match(s):
                return line if self.in_pem == 'public' else None
            # Bloque cortado (sin END): esta línea ya no es parte de él y pasa por las reglas
            self.in_pem = False
        if '-----BEGIN ' in line:
            m = re.search(r'-----BEGIN ([^-]+)-----', line)
            if m:
                closed = bool(re.search(r'-----END [^-]+-----', line[m.end():]))
                if ' '.join(m.group(1).split()).upper() in PEM_PUBLIC_KINDS:
                    self.cert_events.append(lineno)   # bloque público: se cuenta y se conserva
                    if not closed:
                        self.in_pem = 'public'
                    return line
                self.events.append((lineno, 'private_key', '', None, '', CLASS_SECRET))
                if not closed:
                    self.in_pem = 'private'
                indent = line[:len(line) - len(line.lstrip())]
                return indent + '<REDACTED:private_key>'
        # Cadena de certificados Cisco: certificados públicos, se conservan (1.2.5)
        if self.in_cert:
            if re.match(r'^\s*quit\s*$', line):
                self.in_cert = False
                return line
            if not s or _CERT_HEX_RE.match(s):
                return line
            # Certificado cortado (sin quit): esta línea ya no es parte de él y pasa por las reglas
            self.in_cert = False
        if self.in_chain:
            if line and not line[0].isspace():
                self.in_chain = False
            elif re.match(r'^\s+certificate\b', line):
                # La línea ' certificate ca 01' y (desde la 1.2.5) el cuerpo hexadecimal son públicos
                self.in_cert = True
                self.cert_events.append(lineno)
                return line
        if re.match(r'^\s*crypto\s+(?:ca|pki)\s+certificate\s+chain\b', line):
            self.in_chain = True
        # Contexto de configuración
        if line and not line[0].isspace() and s and not s.startswith('!'):
            self.top_line = s
        if self.family == 'routeros' and s.startswith('/'):
            self.ros_section = s.lower()
        if not self.asa and (s.startswith((': Saved', 'ASA Version', 'PIX Version', 'FWSM Version', 'NGFW Version',
                                           ': Hardware:')) or s.startswith('nameif ')):
            self.asa = True
        self.current_line = line
        # Valor XML secreto que sigue en líneas propias ('<password>' en una línea, el valor en la siguiente)
        if self.xml_open is not None:
            return self._xml_continuation(line, lineno)
        # RouterOS parte las líneas largas con '\' y continúa con 4 espacios, también a mitad de un valor
        if self.cont_secret:
            cita, self.cont_secret = self.cont_secret == 'quoted', False   # entre comillas puede llevar espacios
            mc = re.match(r'^(\s+)(%s(?:[^"\\]|\\.)*(?:"|\\?$)|\S+)' % ('' if cita else '"'), line)
            if mc and '<REDACTED' not in mc.group(2):
                value = mc.group(2)
                self.cont_secret = value.endswith('\\') and ('quoted' if cita or value[0] == '"' else True)
                self._register(value, 'secret', lineno, 'key', 'cleartext', 'secret')
                line = mc.group(1) + '<REDACTED:secret>' + line[mc.end(2):]
                self.current_line = line
        # Cuerpo de un script de RouterOS: se redacta entero (también sus líneas continuadas)
        if self.family == 'routeros' and (self.ros_script or _ROS_SCRIPT_RE.search(line)):
            line = self._ros_script(line, lineno)
            self.current_line = line
        # Partido por el ancho de la terminal: una palabra clave ('p' y 'assword X') o el valor, cuyo resto empieza esta línea
        cola, self.cola, primera = self.cola, None, line.split(' ')[0]
        previa = self.previa[1] if self.previa[0] == lineno - 1 and not pegado else ''
        self.previa = self.previa if pegado else (lineno, line)
        larga = self.in_config and len(line.rstrip()) - pegado >= 78   # como vino: tapar el resto de una clave la acorta
        lleno = len(previa) == LLENO and not previa[-1].isspace() and s and not line[0].isspace()
        q = PREGUNTA_RE.search(previa[-LLENO:]) if self.banner is not None and s and ' ' not in s and self.banner not in s else None
        if q and contexto.es_clave(q.group(1)):   # en un banner, 'La clave es:' y la clave sola en el renglón siguiente
            return self._pegada('clave: ', line, lineno)   # siempre dudosa: pudo ser la firma del banner
        if cola and cola[0] == lineno - 1 and s:
            antes = cola[1] if primera and not contexto.es_clave(primera) and \
                contexto.es_clave(re.split('[-_]', cola[1] + primera)[-1]) else ''
            if cola[2][-1:] in ('"', "'") or cola[2] and s[0] in '"\'':   # cortada antes o después de la comilla que abre
                antes = cola[2] if cola[2][-1] in '"\'' else cola[2].rstrip() + ' '
            if antes:
                return self._pegada(antes, line, lineno)
        sigue = len(previa) == LLENO and self.snmp3 == lineno - 1
        if self.in_config and not pegado:
            self.snmp3 = lineno if sigue or line.startswith('snmp-server user ') else 0
        if sigue and s and (self.hash_line is None or re.search(r'\saes\s+\d{1,3}$', previa)):   # 'priv aes 1' y '28 X'
            return self._pegada(SNMP3_FIN_RE.search(previa).group(0), line, lineno)
        if lleno and self.hash_line is None and self._partida(previa):
            self.hash_line = (lineno - 1, 'cut', 'nearby')
        if self.hash_line is not None:
            (prev, cut_kind, cut_type), self.hash_line = self.hash_line, None
            # ' pbkdf2' y, en RouterOS, el menú que sigue ('/ipv6 address') no son el resto de la clave
            m = RESTO_RE[cut_kind].match(line) if lineno == prev + 1 and (self.family, line[:1]) != ('routeros', '/') else None
            if cut_kind == 'cut' and lleno and (m is None or not self.in_config):
                m, cut_type = RESTO_RE['full'].match(line), 'nearby'
                if m and (contexto.INTERFAZ_RE.match(m.group('v')) or _INICIO_RE.match(line).group(0) ==
                          _INICIO_RE.match(previa).group(0) != ''):   # otra fila de la tabla
                    m = None
            if m and (cut_kind in ('"', "'") or m.group('v') not in contexto.ORDENES):
                v, rt = m.group('v'), 'password_hash' if cut_kind == 'hash' else cut_type
                corte = re.split(r'[\s:="\']', previa)[-1] if lleno else ''
                self._dudoso(v if contexto.es_clave(corte) else corte + v, lineno, 'nearby') if rt in (
                    'candidate', 'nearby') else self._register(
                    v, rt, lineno, *(('login', 'hash') if cut_kind == 'hash' else ('key', 'cleartext')), rt)
                self.hash_line = (lineno, cut_kind, cut_type) if len(v) >= 78 else None
                line = self.current_line = line[:m.start('v')] + contexto.marca(rt, v) + line[m.end('v'):]
        if not s:
            return line
        if self.espera:
            line = self._valor_partido(line, lineno)
        self.espera = self.in_config and self._pide(line)
        abierta = re.search(r'\s(["\'])(?:(?!\1).)*$', line) if self.family == 'edgeos' and self.in_config else None
        line += abierta.group(1) if abierta else ''   # su comilla de cierre quedó en la línea siguiente
        original = line
        if _redact_trigger(line) or self.family == 'routeros' and _ctx_routeros_snmp(self):
            line = self._apply_rules(line, lineno)
        if self.xml_ruta or '<pfsense>' in line:
            line = self._xml_secciones(line, lineno)
        if self.in_config:
            line = self._contexto(line, lineno, True)
        if self.in_config or line != original:
            line = self._segundo(line, original, lineno, self.in_config)
        line = line[:-1] if abierta else line
        m, ultima = re.search(r'<REDACTED:(\w+?)\d*>\s*$', line), line.split()[-1]
        if m and (larga or abierta) or larga and contexto.es_clave(ultima):
            self.hash_line = self.hash_line or (lineno, abierta.group(1) if abierta else 'cut', m.group(1) if m else 'nearby')
        m = ORDEN_RE.search(line[-60:]) if self.in_config else None
        orden = m.group(0) if m and contexto.es_clave(m.group(1)) else ''
        self.cola = (lineno, ultima if larga else '', orden) if larga or orden else None
        return line

    def _pegada(self, antes, line, lineno):
        """La línea leída detrás de 'antes', el final de la anterior, y sin él."""
        self.hash_line = None
        junta = self._linea(antes + line, lineno, len(antes))
        return junta[len(os.path.commonprefix([junta, antes])):]

    def _partida(self, previa):
        """True si a la línea que llenó el ancho le puede faltar el resto de una clave. En la configuración, lo que ya se tapó al
        final lo anota _linea."""
        m = PARTIDA_RE.search(previa)
        return bool(m and contexto.es_clave(m.group(1))) or not self.in_config and (
            contexto.es_clave(previa.split()[-1]) or
            any(b == LLENO for _a, b, _t in contexto.valores(previa, False, libre='table', lejos=True)))

    def _pide(self, line):
        """True si la línea termina en la palabra que pide un valor."""
        return bool(contexto.ESPERA_RE.match(line) or KEY_RE.match(line) and _ctx_aaa_server(self))

    def _valor_partido(self, line, lineno):
        """El terminal pasó el valor a la línea siguiente a su palabra clave: la primera palabra es el valor, salvo que la
        línea sea sintaxis conocida."""
        m = re.match(r'^(\s*)(\S+)\s*(\S?)', line)
        sola = (not m.group(3) or bool(SIGUE_RE.match(line))) and m.group(2).lower() not in contexto.ORDENES and \
            m.group(2) not in ('!', 'exit', 'end', 'quit')
        if '<REDACTED' in line or not (sola or contexto.parece_clave(m.group(2))):
            return line
        self._register(m.group(2), 'password', lineno, 'key', 'cleartext', 'password')
        line = m.group(1) + '<REDACTED:password>' + line[m.end(2):]
        self.current_line = line
        return line

    def _contexto(self, line, lineno, config, tecleado=False):
        """Primer reconocedor: el valor es secreto por su lugar. Un 'candidate' no lo pide una orden conocida: se tapa ahí y
        no cuenta en SEC-01."""
        out, hallados = contexto.tapar(line, config, self.top_line, tecleado, self.banner is not None and not tecleado)
        if self.banner is not None and not tecleado:
            if self.banner in line:
                self.banner = None
        elif not tecleado:
            m = BANNER_START_RE.match(line)
            if m and m.group(1) not in line[m.end():]:
                self.banner = m.group(1)
        marcas = line if len(line) <= 4096 else ''   # 'encrypted' o 'pbkdf2' van junto al valor
        # 'secret key: X': junto a 'key:' es una clave, aunque la primera palabra la vea lejos; la registra el segundo reconocedor
        mira = ('description ' if self.banner is not None and not tecleado else '') + line
        otro = [x for _k, x in vistos(mira, config, tecleado)] if any(t == 'nearby' for _v, t, _c in hallados) else []
        for v, t, tipo in hallados:
            if t in ('candidate', 'nearby'):
                self._dudoso(v, lineno, 'candidate' if t == 'candidate' or any(v in x for x in otro) else 'nearby')
                continue
            for x in ([y for y in re.split(r'[\s"\',;()]+', v) if contexto.nombre_no(y)] if ' ' in v else []) or [v]:
                self.values.append((x, t, lineno))
            cred = {'community': 'snmp', 'script': None}.get(t, 'key')
            t = 'snmp_community' if t == 'community' else t
            self.events.append((lineno, t, '' if t == 'script' else storage_type(tipo, v, marcas), cred, t,
                                CLASS_SECRET))
        return out

    def _dudoso(self, v, lineno, tipo='candidate'):
        """Un valor reconocido por parecido. Lo que no puede ser un nombre también se busca en el resto del paquete, salvo
        que la fuente lo use de nombre; de un 'nearby', visto lejos de la palabra clave, decide pipeline.hide_candidates."""
        self.events.append((lineno, 'candidate', '', None, '', CLASS_CANDIDATE))
        self.values += [(x, tipo, lineno) for x in contexto.partes_depurables(v)]

    def _segundo(self, line, original, lineno, config, tecleado=False):
        """El segundo reconocedor, independiente del primero: lo que él ve en la línea original y sigue a la vista también
        se tapa. Aquí no cuenta una palabra común ('priv context'): en la configuración es sintaxis."""
        if self.banner is not None and not tecleado:   # se mira como una descripción
            original = 'description ' + original
        nuevos = [('candidate', v) for _k, v in vistos(original, config, tecleado) if not contexto.palabra_comun(v)]
        if line != original:   # lo que el contexto ve en la original y una regla con nombre le escondió al cambiarla
            nuevos += [(t, original[a:b]) for a, b, t in contexto.valores(original, config, self.top_line, tecleado)
                       if t != 'candidate']
        tipos = {}
        for t, v in nuevos:
            v = v.strip('\'"')
            if _candidate_shape(v) and tipos.get(v, 'candidate') == 'candidate':
                tipos[v] = t
        out, pos, hechos = [], 0, set()
        for a, b, v in sorted(contexto.apariciones(line, tipos, True), key=lambda x: (x[0], -x[1])):
            if a < pos:
                continue
            out.append(line[pos:a] + contexto.marca(tipos[v], v))
            pos = b
            if v not in hechos:
                hechos.add(v)
                if tipos[v] == 'candidate':
                    self._dudoso(v, lineno)
                else:
                    self._register(v, tipos[v], lineno, 'key', 'cleartext', tipos[v])
        return ''.join(out) + line[pos:]

    def _register(self, value, rtype, lineno, cred, storage, label):
        self.values.append((value, rtype, lineno))
        self.events.append((lineno, rtype, storage, cred, label, CLASS_SECRET))

    def _xml_continuation(self, line, lineno):
        """Línea dentro de un valor XML secreto que abrió en una línea anterior."""
        tag = self.xml_open
        end = line.find('</')
        inner = line if end < 0 else line[:end]
        if end >= 0:
            self.xml_open = None
        st = inner.strip()
        if st.startswith('<![CDATA['):
            st = st[9:]
        if st.endswith(']]>'):
            st = st[:-3]
        st = st.strip()
        if not st or '<REDACTED' in st:
            return line
        rtype, cred, label = _xml_tag_type(tag)
        for v in set([st, html.unescape(st)]):
            self.values.append((v, rtype, lineno))
        self.events.append((lineno, rtype, label or storage_type(None, st, line), cred, '<%s>' % tag, CLASS_SECRET))
        indent = line[:len(line) - len(line.lstrip())]
        return indent + '<REDACTED:%s>' % rtype + (line[end:] if end >= 0 else '')

    def _xml_secciones(self, line, lineno):
        """Tapa los valores de las secciones de config.xml que no están en XML_PUBLICAS."""
        ruta, tramos, pos = self.xml_ruta, [], 0
        for m in list(XML_ETIQUETA_RE.finditer(line)) + [None]:
            fin = m.start() if m else len(line)
            v = line[pos:fin].strip()
            ajena = len(ruta) > 1 and ruta[0] == 'pfsense' and ruta[1] not in XML_PUBLICAS
            if v and ajena and '<REDACTED' not in v and not XML_INOCUO_RE.match(v):
                tramos.append((line.index(v, pos), v, ruta[1]))
            if m is None:
                break
            pos = m.end()
            if m.group('fin'):
                while m.group('tag') in ruta and ruta.pop() != m.group('tag'):
                    pass
            elif not m.group('sola'):
                ruta.append(m.group('tag'))
        for a, v, seccion in reversed(tramos):
            line = line[:a] + '<REDACTED:unlisted>' + line[a + len(v):]
            if seccion not in self.xml_avisadas:
                self.xml_avisadas.add(seccion)
                self.events.append((lineno, 'unlisted', '', None, '<%s>' % seccion, CLASS_UNLISTED))
        return line

    def _xml_line(self, out, lineno):
        """Valores de etiquetas XML secretas: con atributos, en CDATA, truncados o que siguen en otra línea."""
        pos = 0
        while True:
            m = _XML_OPEN_RE.search(out, pos)
            if not m:
                return out
            tag = m.group('tag')
            if tag.startswith('REDACTED') or not _xml_secret_tag(tag) or contexto.TABLA_PF_RE.search(
                    out[max(0, m.start() - 40):m.start() + 1]):
                pos = m.end()
                continue
            vs = m.end()
            cdata = out.startswith('<![CDATA[', vs)
            if cdata:
                vs += 9
                e = out.find(']]>', vs)
            else:
                e = out.find('<', vs)
            ve = e if e >= 0 else len(out.rstrip())
            raw = out[vs:ve]
            value = raw.strip()
            if not value:
                if e < 0:
                    self.xml_open = tag   # el valor sigue en las líneas siguientes
                pos = vs
                continue
            if '<REDACTED' in value or set(value) <= set('*'):
                pos = ve
                continue
            vs2 = vs + (len(raw) - len(raw.lstrip()))
            ve2 = vs2 + len(value)
            rtype, cred, label = _xml_tag_type(tag)
            klass = _shape_fixed(value) if tag.lower() not in ('password', 'passwd') else CLASS_SECRET
            if klass != CLASS_SECRET:
                self.events.append((lineno, rtype, '', None, '', klass))
                pos = ve
                continue
            for v in set([value, html.unescape(value)]):
                self.values.append((v, rtype, lineno))
            storage = label or storage_type(None, value, out if len(out) <= 4096 else '')
            marker = '<REDACTED:%s>' % rtype
            out = out[:vs2] + marker + out[ve2:]
            self.events.append((lineno, rtype, storage, cred, '<%s>' % tag, CLASS_SECRET))
            if e < 0 and not cdata:
                self.xml_open = tag   # sin cierre en la línea: el valor puede seguir en la siguiente
            pos = vs2 + len(marker)

    def _apply_rules(self, line, lineno):
        """Aplica todas las reglas compatibles con la familia y el contexto."""
        out = line
        line_ctx = zonas = None
        if '<' in out and '>' in out:
            out = self._xml_line(out, lineno)
        for rule in REDACTION_RULES:
            if rule.families is not None and self.family not in rule.families:
                continue
            if rule.context is not None and not rule.context(self):
                continue
            if rule.rtype in ('password', 'secret', 'authentication_key') and rule.families != ('routeros',) and \
                    '<REDACTED' in out:
                continue  # las reglas genéricas no actúan sobre una línea ya redactada por una regla específica
            pos = 0
            hits = 0
            while True:
                hits += 1
                if hits > 20000:
                    break   # línea patológica: el resto lo vigila el autochequeo por valor (falla cerrado)
                m = contexto.buscar(rule.regex, out, pos)
                if not m:
                    break
                value = out[m.start('v'):m.end('v')]
                if not value or set(value.strip('\'"')) <= set('*') or value in ('=', ':') or \
                        contexto.es_marcador(out, m.start('v')) or '<REDACTED' in value:
                    pos = m.end()
                    continue
                if rule.rtype != 'url_password':   # en un texto libre no hay órdenes: lo tapa el contexto
                    if zonas is None:
                        zonas = contexto.zonas_de_texto(out)
                    if zonas and contexto.en_zona(zonas, m.start('v')) or \
                            contexto.POLITICA_RE.match(out, m.start('v') - 1):
                        pos = m.end()
                        continue
                t = m.groupdict().get('t')
                rtype = rule.rtype
                cred = rule.cred
                label = ''
                if label:
                    storage = label
                elif rule.storage_fixed:
                    storage = rule.storage_fixed
                else:
                    if line_ctx is None:
                        line_ctx = out[:4096]   # las marcas pbkdf2/encrypted van junto al valor
                    storage = storage_type(t, value, line_ctx if len(out) > 4096 else out)
                inner_start, inner_end = m.start('v'), m.end('v')
                if value[:1] in ('"', "'") and value[-1:] == value[:1] and len(value) >= 2:
                    inner_start += 1
                    inner_end -= 1
                klass = rule.shape(value) if rule.shape is not None else CLASS_SECRET
                if klass != CLASS_SECRET:
                    # No es secreto (ruta de archivo, palabra fija): la línea queda igual; solo se clasifica.
                    self.events.append((lineno, rtype, '', None, '', klass))
                    pos = m.end()
                    continue
                self.values.append((out[inner_start:inner_end], rtype, lineno))
                marker = '<REDACTED:%s>' % rtype
                rest = out[inner_end:]
                out = out[:inner_start] + marker + rest
                if zonas:   # las que siguen se corren
                    n = len(marker) - (inner_end - inner_start)
                    zonas = [(a + n if a >= inner_end else a, b + n if b >= inner_end else b) for a, b in zonas]
                cred_label = self._cred_label(rule, out)
                self.events.append((lineno, rtype, storage, cred, cred_label, CLASS_SECRET))
                pos = inner_start + len(marker)
                if not rest.strip():
                    if value.endswith('\\') and self.family == 'routeros':
                        self.cont_secret = 'quoted' if value[0] == '"' else True
                    if value.startswith('$') or storage in ('type_5', 'type_8', 'type_9', 'sha256', 'sha512',
                                                            'pbkdf2', 'bcrypt'):
                        self.hash_line = (lineno, 'hash', rtype)
                    elif value[-1:] in '-_.' or len(out.rstrip()) >= 78:
                        # el valor parece cortado (termina en separador o la línea llenó la terminal)
                        self.hash_line = (lineno, 'cut', rtype)
        return out

    def _cred_label(self, rule, line):
        """Etiqueta legible de la credencial (sin valor): enable, user X, línea vty..."""
        s = line[:512].strip()
        m = re.match(r'^username\s+(\S+)', s)
        if m:
            return 'user %s' % m.group(1)
        if s.startswith('enable'):
            return 'enable'
        if rule.rtype == 'line_password':
            return self.top_line
        m = re.search(r'login user (\S+)', s)
        if m:
            return 'user %s' % m.group(1)
        return rule.rtype


_REDACT_TRIGGER_KEYS = ('password', 'secret', 'key', 'community', 'psk', 'pre-shared', 'private', 'passphrase',
                        '<prv>', 'wpa', 'bcrypt', 'md5-hash', 'sha512-hash', 'name=', 'snmp-server', 'common-pw',
                        '://', 'md5 digest', 'bindpw', '_pw>', 'pass>', 'security model', 'passwd', 'authentication',
                        '<tls', 'test aaa', 'ipsec spi', '_pass', 'radmac', 'snmp ', 'string>', 'token>', 'data>', '_options>')


def _redact_trigger(line):
    """Prefiltro barato: la línea menciona alguna palabra de secreto (las reglas deciden)."""
    low = line.lower()
    for k in _REDACT_TRIGGER_KEYS:
        if k in low:
            return True
    return False


# Etiquetas XML cuyo valor es secreto (pfSense config.xml y cualquier XML)
_XML_OPEN_RE = re.compile(r'<(?P<tag>[A-Za-z][\w.:-]*)(?:\s[^<>]*)?>')
_XML_TAG_EXACT = frozenset("""
password passwd passwordenc bcrypt-hash md5-hash sha512-hash pre-shared-key presharedkey rocommunity rwcommunity
community secret privatekey private_key prv ldap_bindpw bind_pw psk ipsecpsk authkey auth_pass shared_key static_key
tls tlsauth encryption_password radius_secret radius_secret2 radiussecret radiuskey radiuskey2 radiuskey3 radiuskey4
radmac_secret apikey api_key custom_options stats_password proxy_passwd proxypass
""".split())
_XML_TAG_SUFFIX_RE = re.compile(r'(?:pass|passphrase|trapstring|trapcommunity|key|keydata|token|password|passwd|secret|'
                                r'bindpw|_pw|psk|privatekey|private_key|presharedkey|_pass)$', re.I)
_XML_TAG_NOT_RE = re.compile(r'pub|bypass|^key$|sshkey|hotkey|authorized|keyid|keylen|keytype|_type$|algorithm|^type$|'
                             r'_enable$|expires', re.I)
# Secciones de config.xml que se publican (el lector las usa o su vocabulario se conoce). En las demás (paquetes, avisos,
# portal, vales...) los nombres los pone un tercero: se tapa todo valor que no sea un interruptor, un número corto o una
# dirección.
XML_PUBLICAS = frozenset("""
version lastchange revision system interfaces filter nat aliases snmpd syslog ntpd openvpn ipsec virtualip gateways
staticroutes vlans laggs gifs gres bridges qinqs dhcpd dhcpdv6 dnsmasq unbound theme sysctl diag rrd load_balancer shaper
schedules ifgroups
""".split())
XML_INOCUO_RE = re.compile(r'^(?:on|off|yes|no|true|false|enabled?|disabled?|none|any|\d{1,3}|\d+\.\d+\.\d+\.\d+(?:/\d+)?)$',
                           re.I)
XML_ETIQUETA_RE = re.compile(r'<(?P<fin>/?)(?P<tag>(?!REDACTED)[A-Za-z][\w.:-]*)(?:\s[^<>]*?)?(?P<sola>/?)>')


def _xml_secret_tag(tag):
    t = tag.lower()
    if _XML_TAG_NOT_RE.search(t):
        return False
    return t in _XML_TAG_EXACT or bool(_XML_TAG_SUFFIX_RE.search(t))


def _xml_tag_type(tag):
    """(tipo de redacción, tipo de credencial, almacenamiento fijo o '') de una etiqueta XML secreta."""
    t = tag.lower()
    if t in ('bcrypt-hash', 'md5-hash', 'sha512-hash'):
        return 'password_hash', 'login', {'bcrypt-hash': 'bcrypt', 'md5-hash': 'md5', 'sha512-hash': 'sha512'}[t]
    if t in ('rocommunity', 'rwcommunity', 'community'):
        return 'snmp_community', 'snmp', ''
    if t in ('pre-shared-key', 'presharedkey', 'psk', 'ipsecpsk'):
        return 'pre_shared_key', 'key', ''
    if t in ('prv', 'privatekey', 'private_key', 'tls', 'tlsauth', 'static_key'):
        return 'private_key', 'key', ''
    return 'password', 'key', ''
