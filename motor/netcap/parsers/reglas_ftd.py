# -*- coding: utf-8 -*-
"""Lector de show access-control-config (FTD)."""

import collections
import re

from ..util import to_int


# 1.8.0: el equipo centra el título con guiones; si el nombre es largo no queda sitio para ellos. Es un título esté en la
# columna que esté: ningún miembro de una lista se escribe así
RULE_TITLE_RE = re.compile(r'^[^:]*?\[\s*Rule:\s*(.+?)\s*(?:\]-*)?$', re.I)
SECTION_TITLE_RE = re.compile(r'^([-=]*)\[\s*(.+?)\s*\][-=]*$')
RULE_SET_RE = re.compile(r'^Rule Set:\s*(.+?)(?:\s*\((.*?)\))?$', re.I)
# Campos que toda regla trae una sola vez: con sus ':' son campos en cualquier columna, con espacio detrás o sin él
RULE_FIELD_RE = re.compile(r'^\W*(action|intrusion policy|ise metadata|(?:source|destination)(?: [a-z]+)+|safe search|rule hits|'
                           r'variable set)\s*:\s*(.*)$', re.I)
# Otro 'Campo : valor'. Tras los ':' hay un espacio o nada: así una IPv6 o una dirección web no pasan por campo
FIELD_RE = re.compile(r'^([A-Za-z][A-Za-z0-9 /&()._-]*?)\s*:(?:\s+(.*))?$')
# En la columna de los campos basta con que no sea una IPv6
BASE_FIELD_RE = re.compile(r'^(?![0-9A-Fa-f:]+(?:/\d+)?$)([A-Za-z][A-Za-z /&_-]*?)\s*:(?!//)(.*)$')
CONTENT_END_RE = re.compile(r':\S.*\)$')   # sin espacio tras los ':' y con '(contenido)' al final
HEADER_RE = re.compile(r'^[A-Za-z][A-Za-z0-9 /&()_-]*$')
LOGGING = 'logging configuration'
LOGGING_RE = re.compile(r'^\W*' + LOGGING + '$', re.I)
MIDDLE_HEADERS = ('users', 'urls', 'applications', LOGGING)
BODY_FIELDS = ('action', 'ise metadata', 'source ', 'destination ')   # los que solo traen las reglas
LAST_FIELDS = ('rule hits', 'variable set')   # los últimos campos de una regla: con uno de ellos, está entera
TAIL_FIELDS = LAST_FIELDS + ('intrusion policy', 'safe search')   # los que pueden ir después de ellos
TITLE, RULE_TITLE = '[', '[rule'
# Lo que sigue vale para las dos fuentes de reglas del FMC: este comando y el PDF (motor/acp_politica.py).
# Acciones que permiten, en minúsculas ('Fast-path' es como escribe FTD una regla Trust)
PERMITS = ('allow', 'permit', 'trust', 'fastpath', 'fast-path', 'fast path', 'pass')
NOT_SET = ('', 'any', 'none', 'no', 'disabled', 'n/a', '-')   # un campo con esto no trae nada
# Campos que no dicen a qué tráfico toca la regla: qué se inspecciona, qué se registra y a dónde se manda. Otro que no se
# conozca y traiga algo podría limitarla: cuenta como condición, nunca como any
PLAIN_FIELD_RE = re.compile(r'^(?:action|comments?|description|(?:file|intrusion) policy|files|safe search|variable set|youtube edu|'
                            r'rule (?:hits|id|index)|dc|beginning|end|(?:log|logging|send|syslog|snmp)(?: .*)?)$', re.I)


def _acc_log_key(k):
    k = k.lower()
    if k in ('dc', 'log to fmc', 'fmc'):
        return 'dc'
    if 'begin' in k:
        return 'begin'
    if k.endswith('end') or k == 'end':
        return 'end'
    return k


def _line_keys(lines):
    """De cada línea, el campo propio de las reglas o el encabezado que abre; TITLE o RULE_TITLE si es un título; o ''."""
    out, colon = [], None   # columna de los ':' del último campo: más a la derecha, 'Users' es un miembro de su lista
    for _ln, t in lines:
        t = t.expandtabs()
        s = t.strip()
        section, field = SECTION_TITLE_RE.match(s), RULE_FIELD_RE.match(s)
        if RULE_TITLE_RE.match(s) or section and section.group(1):
            out.append(RULE_TITLE if RULE_TITLE_RE.match(s) else TITLE)
            colon = None
        elif field:
            out.append(field.group(1).lower())
            colon = t.index(':')
        else:
            header = s.lower() in MIDDLE_HEADERS and (colon is None or t.index(s) <= colon)
            out.append(s.lower() if header else '')
    return out


class _Regla(object):
    """Lee las líneas de una regla. Manda la columna (1.8.0): lo que está más a la derecha que los ':' de su campo
    sigue la lista, también una IPv6; a la altura de los campos y sin ':' empieza un encabezado (Users, URLs…)."""

    def __init__(self, rec, base):
        self.rec = rec
        self.base = base      # columna de los campos
        self.colon = None     # columna de los ':' del campo abierto
        self.column = 0       # columna en la que empieza
        self.key = None       # campo o encabezado abierto: sus valores siguen en las líneas de abajo
        self.logging = None   # columna de 'Logging Configuration', si está abierto
        self.seen = set()     # campos y encabezados que ya trae
        self.whole = False
        self.lost = False
        self.doubt = False    # al margen, se abrio algo que no es un campo propio de las reglas

    def _read(self, indent, s):
        """(campo o encabezado, valor), con valor None si no lleva ':'; o None si la línea sigue a lo anterior."""
        m = RULE_FIELD_RE.match(s)
        if m:
            return m.group(1).lower(), m.group(2)
        if LOGGING_RE.match(s):
            return LOGGING, ''
        if self.key is not None and self.colon is not None and indent > self.colon:
            return None
        at_base = indent == self.base
        in_logging = self.logging is not None and indent > self.logging
        m = FIELD_RE.match(s) or (at_base or in_logging) and BASE_FIELD_RE.match(s)
        if m and not self.base and CONTENT_END_RE.search(s) and m.group(1).strip().lower() not in MIDDLE_HEADERS:
            m = None   # al margen, 'X:y (protocol 17, port 53)' es un miembro
        if m:
            return m.group(1).strip().lower(), (m.group(2) or '').strip()
        # Pegada sin la sangría, entera o en parte, un miembro de la lista también está al margen: ahí solo valen los conocidos
        known = s.lower() in MIDDLE_HEADERS and (self.key is None or self.colon is not None or indent <= self.column)
        if known or at_base and self.base and HEADER_RE.match(s):
            return s.lower(), None
        return None

    def add(self, indent, s, other):
        """Agrega una línea. False si ya es de otra regla (falta un título): uno de los campos propios que se repite, o uno que
        llega después de los últimos si other(campo) dice que lo es."""
        found = self._read(indent, s)
        fields = self.rec['fields']
        nested = self.logging is not None and indent > self.logging
        if found is None or nested and not RULE_FIELD_RE.match(s):
            if nested:
                if found and found[1] is not None:
                    self.rec['logging'][_acc_log_key(found[0])] = found[1]
            elif self.key is not None:
                fields[self.key].append(s)
            return True
        key, value = found
        known = bool(RULE_FIELD_RE.match(s))
        if known and key in self.seen or self.whole and key not in LAST_FIELDS and other(key):
            return False
        if key == LOGGING and key in self.seen:
            self.rec['cut'] = True   # dos registros en una regla: se perdió algo entre los dos
        if self.doubt and key.startswith(BODY_FIELDS) or not indent and key in MIDDLE_HEADERS and key in self.seen:
            self.lost = True   # el encabezado de antes era un miembro de la lista: no se sabe cual falta
        self.doubt = self.doubt or not indent and not known and key != LOGGING
        self.seen.add(key)
        self.logging = None
        if key == LOGGING:
            self.logging, self.key = min(indent, self.base), None
            return True
        fields.setdefault(key, [])
        fields.move_to_end(key)   # en una regla cortada, el último campo es el que quedó a medias
        self.key, self.column = key, indent
        self.colon = None if value is None else indent + s.index(':')
        if value:
            fields[key].append(value)
        self.whole = self.whole or key in LAST_FIELDS
        return True


class _Lector(object):
    """Las reglas de una salida. Lo que no se sabe de una regla queda marcado (1.8.0): sin título (untitled), sale aparte con
    su línea por nombre; sin su acción o sin sus últimos campos (cut), lo que no trae no es any."""

    def __init__(self, block, rules):
        self.block = block
        self.rules = rules
        self.keys = _line_keys(block.lines)
        self.columns = [len(t.expandtabs()) - len(t.expandtabs().lstrip()) if key.startswith(BODY_FIELDS) else None
                        for (_ln, t), key in zip(block.lines, self.keys)]
        self.base = self.column(self.columns, 4)
        self.at = 0           # línea que se está leyendo
        self.usual = set()    # campos que alguna regla con título trae antes de los últimos: ese es el orden del equipo
        self.late = collections.Counter()   # y en cuántas llega después
        part = None
        for key in self.keys:
            if key == RULE_TITLE:
                part = 'body'
            elif key == TITLE or key == 'action' and part == 'tail':
                part = None
            elif key in LAST_FIELDS and part:
                part = 'tail'
            elif part == 'body':
                self.usual.add(key)
            elif part:
                self.late[key] += 1
        self.rule = None      # la regla abierta
        self.section = ''

    @staticmethod
    def column(columns, default):
        """La columna de los campos es la más repetida: un campo corrido o con basura delante no la cambia."""
        count = collections.Counter(c for c in columns if c is not None)
        return max(count, key=lambda c: (count[c], c == default)) if count else default

    def open(self, ln, name=''):
        self.close()
        rec = {'name': name or '(untitled rule, line %d)' % ln, 'section': self.section, 'order': len(self.rules) + 1,
               'ref': self.block.ref(ln), 'fields': collections.OrderedDict(), 'logging': {}}
        if not name:
            rec['untitled'] = True
            self.block.truncated = True
        self.rules.append(rec)
        end = self.at + 1   # cada regla tiene su columna: al pegar la salida, a unas se les pudo quitar la sangría y a otras no
        while end < len(self.keys) and self.keys[end] not in (TITLE, RULE_TITLE):
            end += 1
        self.rule = _Regla(rec, self.column(self.columns[self.at:end], self.base))

    def close(self):
        """Cierra la regla abierta."""
        if self.rule is not None and self.rule.lost:
            self.block.truncated = True
        if self.rule is not None and (self.rule.rec.get('cut') or not (self.rule.whole and 'action' in self.rule.seen)):
            self.block.truncated = True
            self.rule.rec['cut'] = True
        self.rule = None

    def other(self, key):
        """True si un campo que llega después de los últimos es de otra regla: antes del siguiente título o de otra acción se
        repite uno que la regla ya trae, o el equipo lo escribe antes de los últimos. Si no, es el orden de esta salida; y si
        es del cuerpo de la regla y ninguna otra lo confirma, queda en duda."""
        for i in range(self.at + 1, len(self.keys)):
            k = self.keys[i]
            if k in (TITLE, RULE_TITLE, 'action'):
                break
            if k in self.rule.seen:
                return True
        if key in self.usual:
            return True
        if self.late[key] == 1 and key not in TAIL_FIELDS:
            self.block.truncated = True
        return False

    def add(self, ln, indent, s):
        """Una línea que no es título. Fuera de una regla, solo cuenta si trae un campo que únicamente tienen las reglas."""
        if self.rule is None:
            m = RULE_FIELD_RE.match(s)
            if not m or not m.group(1).lower().startswith(BODY_FIELDS):
                return False
            self.open(ln)
        if not self.rule.add(indent, s, self.other):
            self.open(ln)
            self.rule.add(indent, s, self.other)
        return True


def leer_acc(block, dev, ctx):
    """show access-control-config: política, acción por defecto y reglas (tolerante a variantes).

    1.8.0: en la salida entera siempre hay otro título ('Rule Set', 'Advanced Settings') después de la última regla. Si
    falta, la salida está cortada; y si la regla no llegó a sus últimos campos, sale de rules y va a acc['cut_rule']. Una
    salida sin reglas ni acción por defecto (vacía, con error), o sin ningún título (el trozo que deja '| include'), no
    llega a dev.acc: ni reemplaza a la que ya se leyó ni ocupa el lugar de la buena de otro archivo.
    """
    acc = {'policy': '', 'default_action': '', 'default_ips': '', 'default_logging': {}, 'default_hits': None,
           'rules': [], 'ref': block.ref()}
    truncated = block.truncated
    lector = _Lector(block, acc['rules'])
    titled = False       # ya salió algún título
    in_policy = False    # abierto el encabezado de la política
    logging = None       # ahí, la columna de 'Logging Configuration'
    for lector.at, (ln, t) in enumerate(block.lines):
        tt = t.expandtabs()
        s = tt.strip()
        if not s:
            continue
        indent = len(tt) - len(tt.lstrip())
        m = RULE_TITLE_RE.match(s)
        if m:
            lector.open(ln, m.group(1))
            titled, in_policy = True, False
            continue
        rule = lector.rule
        m = SECTION_TITLE_RE.match(s)
        if m and (rule is None or m.group(1) or rule.key is None or rule.colon is None or indent <= rule.colon):
            title = m.group(2)
            lector.close()
            titled, in_policy, logging = True, False, None
            rs = RULE_SET_RE.match(title)
            if rs:
                lector.section = rs.group(1).strip()
            elif not acc['policy'] and not m.group(1).startswith('-') and \
                    not title.lower().startswith(('security intelligence', 'advanced')):
                acc['policy'] = title
                in_policy = True
            continue
        if lector.add(ln, indent, s):
            in_policy = False
        elif in_policy:
            if s.lower().startswith(LOGGING):
                logging = indent
                continue
            m = BASE_FIELD_RE.match(s)
            if not m:
                continue
            k, v = m.group(1).strip().lower(), m.group(2).strip()
            if logging is not None and indent > logging:
                acc['default_logging'][_acc_log_key(k)] = v
                continue
            if k == 'default action':
                acc['default_action'] = v
                acc['default_action_ref'] = block.ref(ln)
            elif k in ('default policy', 'intrusion policy'):
                acc['default_ips'] = v
            elif k == 'rule hits':
                acc['default_hits'] = to_int(v)
    if lector.rule is not None or in_policy:
        block.truncated = True
    cut = lector.rule is not None and not lector.rule.whole
    lector.close()
    if cut:
        acc['cut_rule'] = acc['rules'].pop()
    if block.has_filter():   # lo que falta en un trozo pedido con un filtro lo quitó el filtro: no está cortado
        block.truncated = truncated
    if titled and (acc['rules'] or acc['default_action'] or cut):
        dev.acc = acc
    ctx.platform('cisco_ftd')
    return len(acc['rules']) + (1 if acc['default_action'] else 0) + (1 if cut else 0)
