# -*- coding: utf-8 -*-
"""Clase Redactor: aplica las reglas línea por línea"""

import html
import html.parser
import re

from .reglas import (CLASS_SECRET, PEM_PUBLIC_KINDS, REDACTION_RULES, _CERT_HEX_RE, _PEM_BODY_RE, _ROS_SCRIPT_RE,
                     _ctx_routeros_snmp, _ros_quote_end, _shape_fixed, expand_typed_keywords, storage_type)


class Redactor(object):
    """Redacta secretos línea por línea, con contexto de comando y de configuración."""

    def __init__(self):
        self.family = None
        self.cmd_lower = ''
        self.in_config = False
        self.top_line = ''
        self.current_line = ''
        self.ros_section = ''
        self.in_chain = False
        self.in_cert = False
        self.in_pem = False
        self.asa = False         # la sesión es de un ASA (': Saved', 'ASA Version', 'nameif')
        self.xml_open = None     # etiqueta XML secreta abierta cuyo valor sigue en las líneas siguientes
        self.cont_secret = False  # RouterOS: el valor secreto continúa en la línea siguiente ('\' al final)
        self.hash_line = None    # línea donde terminó un hash redactado (puede continuar en la siguiente)
        self.events = []      # (line, type, storage, cred_kind, label, clasificacion)
        self.cert_events = []  # line
        self.values = []      # (valor, tipo, línea): solo en memoria, para el autochequeo por valor
        self.ros_script = False  # RouterOS: el cuerpo de un script entre comillas sigue en la línea siguiente

    def _ros_script(self, line, lineno):
        """RouterOS (1.2.5): el cuerpo de un script (source=, on-event=, up-script=...) se redacta entero, también
        sus líneas continuadas ('\\' al final): un script puede llevar contraseñas en cualquier forma."""
        marker = '<REDACTED:script>'
        out = line
        pos = 0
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
                self.events.append((lineno, 'script', '', None, '', CLASS_SECRET))
                out = out[:st] + marker + out[st + mm.end():]
                pos = st + len(marker)

    def start_block(self, family, cmd):
        """Reinicia el contexto al comenzar un bloque de comando."""
        self.family = family
        self.cmd_lower = (cmd or '').lower()
        base = self.cmd_lower.split('|')[0]
        self.in_config = bool(re.search(r'running-config|startup-config|running-configuration|show\s+conf|'
                                        r'configuration\s+commands|/export|config\.xml|show\s+run|more\s+system:running',
                                        base))
        self.top_line = ''
        self.ros_section = ''
        self.ros_script = False
        self.in_chain = self.in_cert = self.in_pem = False
        self.xml_open = None
        self.cont_secret = False
        self.hash_line = None

    def redact_command(self, cmd, lineno, mode=None):
        """Redacta el texto de un comando (línea de prompt). mode es el modo del prompt ('(config-line)'):
        en un submodo el comando se evalúa como una línea indentada de la configuración, con su contexto."""
        saved = (self.in_config, self.top_line)
        m_mode = (mode or '').strip('()').lower()
        sub = bool(m_mode) and m_mode not in ('config', 'cfg')
        self.in_config = bool(m_mode)
        if m_mode.startswith('config-line'):
            self.top_line = 'line vty 0 4'
        elif re.match(r'config-aaa-server-host', m_mode):
            self.top_line = 'aaa-server x host y'
        elif re.match(r'config-(?:radius|tacacs)-server|config-server-(?:radius|tacacs)|config-sg-', m_mode):
            self.top_line = 'radius server x'
        else:
            self.top_line = ''
        # 'no snmp-server host ... <comunidad>' tecleado en modo configuración: las reglas se aplican a lo que sigue
        m = re.match(r'^(\s*no\s+)(\S.*)$', cmd, re.I)
        head, body = (m.group(1), m.group(2)) if m else ('', cmd)
        if m_mode:
            body = expand_typed_keywords(body)   # IOS acepta abreviaturas al teclear ('snmp-s comm X RO')
        if sub:
            self.current_line = ' ' + body
            body = self._apply_rules(' ' + body, lineno)[1:]
        else:
            self.current_line = body
            body = self._apply_rules(body, lineno)
        self.in_config, self.top_line = saved
        return head + body

    def process(self, line, lineno):
        """Devuelve el texto redactado, o None si la línea forma parte de una llave privada PEM omitida."""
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
                # C-17: la línea ' certificate ca 01' y (desde la 1.2.5) el cuerpo hexadecimal son públicos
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
            self.cont_secret = False
            mc = re.match(r'^(\s+)(\S+)', line)
            if mc and '<REDACTED' not in mc.group(2):
                value = mc.group(2)
                self.cont_secret = value.endswith('\\')
                self._register(value, 'secret', lineno, 'key', 'texto_claro', 'secret')
                line = mc.group(1) + '<REDACTED:secret>' + line[mc.end(2):]
                self.current_line = line
        # Cuerpo de un script de RouterOS: se redacta entero (también sus líneas continuadas)
        if self.family == 'routeros' and (self.ros_script or _ROS_SCRIPT_RE.search(line)):
            line = self._ros_script(line, lineno)
            self.current_line = line
        # Hash partido por el ancho de la terminal: la línea siguiente es solo la continuación del hash
        if self.hash_line is not None:
            (prev, cut_kind, cut_type), self.hash_line = self.hash_line, None
            if lineno == prev + 1 and (
                    (cut_kind == 'hash' and re.match(r'^[A-Za-z0-9./$=+]{6,}$', s) and re.search(r'[0-9A-Z./$]', s)) or
                    (cut_kind == 'cut' and re.match(r'^[A-Za-z0-9./$=+_!@#%&*-]{2,}$', s) and
                     re.search(r'[0-9A-Z]', s))):
                rt = 'password_hash' if cut_kind == 'hash' else cut_type
                self._register(s, rt, lineno, 'login' if cut_kind == 'hash' else 'key', 'hash' if cut_kind == 'hash'
                               else 'texto_claro', rt)
                return line[:len(line) - len(line.lstrip())] + '<REDACTED:%s>' % rt
        if not s:
            return line
        if not _redact_trigger(line) and not (self.family == 'routeros' and _ctx_routeros_snmp(self)):
            return line
        return self._apply_rules(line, lineno)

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

    def _xml_line(self, out, lineno):
        """Valores de etiquetas XML secretas: con atributos, en CDATA, truncados o que siguen en otra línea."""
        pos = 0
        while True:
            m = _XML_OPEN_RE.search(out, pos)
            if not m:
                return out
            tag = m.group('tag')
            if tag.startswith('REDACTED') or not _xml_secret_tag(tag):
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
            storage = label or storage_type(None, value, out)
            marker = '<REDACTED:%s>' % rtype
            out = out[:vs2] + marker + out[ve2:]
            self.events.append((lineno, rtype, storage, cred, '<%s>' % tag, CLASS_SECRET))
            if e < 0 and not cdata:
                self.xml_open = tag   # sin cierre en la línea: el valor puede seguir en la siguiente
            pos = vs2 + len(marker)

    def _apply_rules(self, line, lineno):
        """Aplica todas las reglas compatibles con la familia y el contexto."""
        out = line
        line_ctx = None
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
                m = rule.regex.search(out, pos)
                if not m:
                    break
                value = m.group('v')
                if not value or set(value.strip('\'"')) <= set('*') or value.strip('\'"') == '<removed>' or \
                        '<REDACTED' in value:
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
                cred_label = self._cred_label(rule, out)
                self.events.append((lineno, rtype, storage, cred, cred_label, CLASS_SECRET))
                pos = inner_start + len(marker)
                if not rest.strip():
                    if value.endswith('\\') and self.family == 'routeros':
                        self.cont_secret = True
                    if value.startswith('$') or storage in ('tipo_5', 'tipo_8', 'tipo_9', 'sha256', 'sha512',
                                                            'pbkdf2', 'bcrypt'):
                        self.hash_line = (lineno, 'hash', rtype)
                    elif value[-1:] in '-_.' or len(out.rstrip()) >= 78:
                        # el valor parece cortado (termina en separador o la línea llenó la terminal)
                        self.hash_line = (lineno, 'cut', rtype)
        return out

    def _cred_label(self, rule, line):
        """Etiqueta legible de la credencial (sin valor): enable, usuario X, línea vty..."""
        s = line[:512].strip()
        m = re.match(r'^username\s+(\S+)', s)
        if m:
            return 'usuario %s' % m.group(1)
        if s.startswith('enable'):
            return 'enable'
        if rule.rtype == 'line_password':
            return self.top_line
        m = re.search(r'login user (\S+)', s)
        if m:
            return 'usuario %s' % m.group(1)
        return rule.rtype


_REDACT_TRIGGER_KEYS = ('password', 'secret', 'key', 'community', 'psk', 'pre-shared', 'private', 'passphrase',
                        '<prv>', 'wpa', 'bcrypt', 'md5-hash', 'sha512-hash', 'name=', 'snmp-server', 'common-pw',
                        '://', 'md5 digest', 'bindpw', '_pw>', 'pass>', 'security model', 'passwd', 'authentication',
                        '<tls', 'test aaa', '_pass', 'radmac', 'snmp ')


def _redact_trigger(line):
    """Prefiltro barato: la línea menciona alguna palabra de secreto (las reglas deciden)."""
    low = line.lower()
    for k in _REDACT_TRIGGER_KEYS:
        if k in low:
            return True
    return False


_REDACT_TRIGGER_RE = re.compile(
    r'password|secret|key|community|psk|pre-shared|private|passphrase|<prv>|wpa|bcrypt|md5-hash|sha512-hash|'
    r'name=|snmp-server\s+user|common-pw|://|MD5 digest|bindpw|_pw>|pass>|security model|passwd|authentication|'
    r'<tls|test aaa|_pass|radmac', re.I)

# Etiquetas XML cuyo valor es secreto (pfSense config.xml y cualquier XML)
_XML_OPEN_RE = re.compile(r'<(?P<tag>[A-Za-z][\w.:-]*)(?:\s[^<>]*)?>')
_XML_TAG_EXACT = frozenset("""
password passwd passwordenc bcrypt-hash md5-hash sha512-hash pre-shared-key presharedkey rocommunity rwcommunity
community secret privatekey private_key prv ldap_bindpw bind_pw psk ipsecpsk authkey auth_pass shared_key static_key
tls tlsauth encryption_password radius_secret radius_secret2 radiussecret radiuskey radiuskey2 radiuskey3 radiuskey4
radmac_secret apikey api_key stats_password proxy_passwd proxypass
""".split())
_XML_TAG_SUFFIX_RE = re.compile(r'(?:password|passwd|secret|bindpw|_pw|psk|privatekey|private_key|presharedkey|_pass)$',
                                re.I)
_XML_TAG_NOT_RE = re.compile(r'pub|authorized|keyid|keylen|keytype|_type$|algorithm|^type$|_enable$|expires', re.I)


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
