# -*- coding: utf-8 -*-
"""Campos de una regla de show access-control-config: redes, servicios y condiciones."""

import ipaddress
import re

from ..constantes import PROTOCOL_NUMBERS
from ..ipv4 import is_ipv4, make_net
from ..parsers.cisco import port_number
from ..parsers.reglas_ftd import NOT_SET


# Lo que no se pudo leer nunca es any ni desaparece: queda 'unknown', un valor por cada miembro (1.8.0).
UNREAD = 'unknown'
UNREAD_PROTOCOL = 'object ?'   # norm_proto lo toma por un objeto sin resolver
ACE_EXPANSION_CAP = 512

GROUP_RE = re.compile(r'\((?:group|host|network|object|range|fqdn)\)$', re.I)   # encabezado: sus miembros van en las líneas de abajo
CONTENT_RE = re.compile(r'\(([^()]*)\)$')                                  # 'NOMBRE (contenido)'
# Comas que separan miembros: fuera de los paréntesis, y no las de 'protocol 6, port 443'
MEMBER_SEP_RE = re.compile(r'[,;](?![^()]*\))(?!\s*(?:port|type|code)\b)', re.I)
LABEL_RE = re.compile(r'^([^:=|>]+)[:=|>]+(?=\d+\.\d+\.\d+\.\d)')
RANGE_RE = re.compile(r'^(\d+(?:\.\d+){3})-(\d+(?:\.\d+){3})$')
SERVICE_RE = re.compile(r'^(?:protocol\s+(?=\w)|(?=[a-z]))([a-z0-9-]+)(?:(?:\s*[,;/]\s*|\s+(?=(?:port|type)\s))(.*))?$', re.I)
# El servicio escrito entre otras palabras: 'TELNET protocol 6, port 23'
INNER_SERVICE_RE = re.compile(r'(?<![\w-])(?:protocol\s+[\w-]+(?:\s*[,;]?\s*(?:port|type)\s[^()]*)?|(?:tcp|udp|sctp|icmp6?)\s*/\s*[\w-]+)',
                              re.I)
PORT_RANGE_RE = re.compile(r'^(\d+)\s*-\s*(\d+)$')
PORTED = ('tcp', 'udp', 'sctp')
ICMP = ('icmp', 'icmp6')
PROTOCOLS = dict([(name, name) for name in PROTOCOL_NUMBERS.values()] + [('0', 'ip'), ('ip', 'ip')], **PROTOCOL_NUMBERS)
APPLICATION_RE = re.compile(r'\b(?:applications?|urls?|category|categories|reputations?)\b')
TIME_RE = re.compile(r'\btime ranges?\b')


def _members(values, read):
    """Lo leído de los miembros de un campo; lista vacía si el campo es any o no trae nada."""
    items = [x.strip() for v in values or [] for x in MEMBER_SEP_RE.split(v) if x.strip()]
    if any(x.lower() == 'any' for x in items):
        return []
    out, headers = [], 0
    for x in items:
        if GROUP_RE.search(x):
            headers += 1
        else:
            out += read(x)
            headers = 0
    return out + [UNREAD] * headers   # un grupo sin miembros debajo: no se sabe qué trae


def _literal(text):
    """Redes de una dirección, red o rango (un rango son varias); lista vacía si no lo es."""
    m = RANGE_RE.match(text)
    if m:
        try:
            return [str(n) for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(m.group(1)),
                                                                       ipaddress.IPv4Address(m.group(2)))]
        except ValueError:
            return []
    if text.lower() in ('any', 'any4', 'any-ipv4'):
        return ['0.0.0.0/0']
    if text.lower() in ('any6', 'any-ipv6'):
        return ['any6']
    words = text.split()
    net = make_net(*words) if 0 < len(words) < 3 else None
    if net is not None:
        return [str(net)]
    try:
        net = ipaddress.IPv6Network(text, strict=False)
    except ValueError:
        return []
    return [str(net) if net.prefixlen else 'any6']


def _network(text):
    """Redes de un miembro. Entre otras palabras, cada dirección se conserva y el resto queda 'unknown'."""
    text = re.sub(r'(?<=\d)\s*-\s*(?=\d+\.)', '-', text.strip())
    found = _literal(text)
    if found:
        return found
    words = [re.sub(r'(?<!:)[:.]$', '', w.strip('()[],;')) for w in text.split() if w.lower() != 'host']
    words = [x for w in words for x in ([w] if _literal(w) else LABEL_RE.sub(r'\1 ', w).split())]   # 'PLC7:10.1.1.1'
    out, rest, k = [], False, 0
    while k < len(words):
        pair = is_ipv4(words[k]) and k + 1 < len(words) and re.match(r'^(?:255|0)\.', words[k + 1])
        nets = _literal(' '.join(words[k:k + 2 if pair else k + 1])) if re.search(r'^(?!255\.).*\d[.:]|::', words[k]) else []
        out += nets
        rest = rest or not nets
        k += 2 if pair else 1
    return out + [UNREAD] * (rest or not out)


def redes(valores):
    """Redes de un campo ('SRV (172.31.9.4)', '10.0.0.0/8'…): CIDR, 'any6' o 'unknown'. Una IPv6 se conserva como tal: no
    es any ni vale por una IPv4."""
    def read(text):
        m = CONTENT_RE.search(text)   # cerrado al final, está entero aunque el nombre traiga un paréntesis sin pareja
        if not m:
            # si se abre y no se cierra, o se cierra sin abrirse, el valor llegó partido: la dirección de ese extremo puede
            # estar a medias
            marks = re.sub(r'[^()]', '', text)
            words = text.split()[marks.startswith(')'):len(text) if not marks.endswith('(') else -1]
            if len(words) == len(text.split()):
                return _network(text)
            return [n for n in _network(' '.join(words)) if n != UNREAD] + [UNREAD]
        out = [n for part in re.split(r'[,;]', m.group(1)) for n in _network(part)]
        if set(out) == {UNREAD} and text[:m.start()].strip():   # la dirección puede estar delante: '10.1.1.1 (PLC7)'
            out = [n for n in read(text[:m.start()].strip()) if n != UNREAD] + [UNREAD]
        return out
    return _members(valores, read)


def _service(text):
    """Servicios de un miembro. Si se sabe el protocolo y no el puerto, (protocolo, 'unknown', 'unknown')."""
    m = SERVICE_RE.match(text.strip())
    proto = PROTOCOLS.get(m.group(1).lower(), m.group(1) if m.group(1).isdigit() and int(m.group(1)) < 256 else '') if m else ''
    if not proto:
        return [UNREAD]
    detail = (m.group(2) or '').strip().lower()
    if not detail:
        return [(proto, 0, 65535)]
    if proto in ICMP:   # el tipo, y el código si lo hay; se comparan como texto
        kind = re.sub(r'\s*[,;]?\s*\bcode\s+', '/', re.sub(r'^type\s+', '', detail))
        return [(proto, int(kind), int(kind)) if kind.isdigit() else (proto, kind, kind)]
    if proto == 'ip' or any(w in PROTOCOLS and not w.isdigit() for w in re.split(r'\W+', detail)):
        return [UNREAD]
    out = []
    for p in re.split(r'\s*[,;]\s*', detail) if proto in PORTED else [detail]:
        p = re.sub(r'^port\s+', '', p)
        r = PORT_RANGE_RE.match(p)
        lo, hi = (int(r.group(1)), int(r.group(2))) if r else (port_number(p),) * 2
        known = proto in PORTED and lo is not None and lo <= hi <= 65535
        out.append((proto, lo, hi) if known else (proto, UNREAD, UNREAD))
    return out


def servicios(valores):
    """Servicios de un campo de puertos: 'HTTPS (protocol 6, port 443)', 'tcp/443' -> ('tcp', 443, 443); o 'unknown'. En
    ICMP, en lugar del puerto va el tipo, y con código, 'tipo/código'."""
    def read(text):
        m = CONTENT_RE.search(text)
        out = _service(m.group(1) if m else text)
        m = INNER_SERVICE_RE.search(text) if out == [UNREAD] else None
        if not m:
            return out
        if text.count('(') > text.count(')') and m.end() == len(text):   # partido: su último número puede estar a medias
            out = [(x[0], UNREAD, UNREAD) if x != UNREAD and re.search(r'[,;/]|\bport\b|\btype\b', m.group()) else UNREAD
                   for x in _service(m.group())]
            return list(dict.fromkeys(out))
        return [x for x in _service(m.group()) if x != UNREAD] + [UNREAD]
    return _members(valores, read)


def _field(regla, nombre, read):
    """Lo leído de un campo de la regla. En una regla cortada (cut), un campo ausente no se sabe, y al último pueden
    faltarle miembros."""
    fields = regla['fields']
    key = next((k for k in (nombre, nombre[:-1]) if k in fields), None)
    values = fields.get(key) or []
    out = read(values)
    return out + [UNREAD] if regla.get('cut') and (not values or out and key == list(fields)[-1]) else out


def condicion(regla):
    """Lo que limita a la regla además de redes y puertos: '', 'time range' o 'application or URL'."""
    keys = [k for k, vals in regla['fields'].items() if any(x.strip().lower() not in NOT_SET for x in vals)]
    if any(APPLICATION_RE.search(k) for k in keys):
        return 'application or URL'
    return 'time range' if any(TIME_RE.search(k) for k in keys) else ''


def _port_text(service):
    _proto, lo, hi = service
    return '' if (lo, hi) == (0, 65535) else str(lo) if lo == hi else '%d-%d' % (lo, hi)


def _services(regla):
    """[(protocolo, puerto de origen, puerto de destino)] de la regla, en texto."""
    src, dst = _field(regla, 'source ports', servicios), _field(regla, 'destination ports', servicios)
    if not src and not dst:
        return [('ip', '', '')]
    if not src:
        return [(UNREAD_PROTOCOL, '', '') if d == UNREAD else (d[0], '', _port_text(d)) for d in dst]
    if not dst:   # solo puerto de origen: es su protocolo, no cualquier servicio
        return [(UNREAD_PROTOCOL, '', '') if s == UNREAD else (s[0], _port_text(s), '') for s in src]
    out = []
    for d in dst:
        if d == UNREAD:
            out += [(UNREAD_PROTOCOL, '', '') if s == UNREAD else (s[0], _port_text(s), UNREAD) for s in src]
            continue
        same = [s for s in src if s != UNREAD and s[0] == d[0]]
        out += [(d[0], _port_text(s), _port_text(d)) for s in same]
        if UNREAD in src or not same:
            out.append((d[0], UNREAD, _port_text(d)))
    return out


def _any_first(values):
    """Con los any delante, y luego lo que no se pudo leer, la primera fila dice si la regla es any-any."""
    def rank(x):
        x = x[0] if isinstance(x, tuple) else x
        return 0 if x in ('any', '0.0.0.0/0', 'ip', '0') else 1 if x in (UNREAD, UNREAD_PROTOCOL) else 2
    return sorted(dict.fromkeys(values), key=rank)


def filas(regla, accion):
    """Filas de ACE (protocol, src, dst, src_port, dst_port, action, condition) de una regla, con todas las combinaciones de
    sus redes y servicios. Si pasan de ACE_EXPANSION_CAP, cada valor una vez, con los any primero, y la fila lleva capped:
    bastan para dominios, servicios y FW-01, no para comparar reglas completas (FW-03)."""
    srcs, dsts, svcs = [_any_first(x) for x in (_field(regla, 'source networks', redes) or ['any'],
                                                _field(regla, 'destination networks', redes) or ['any'], _services(regla))]
    row = {'action': accion, 'condition': condicion(regla)}
    if len(srcs) * len(dsts) * len(svcs) <= ACE_EXPANSION_CAP:
        combos = [(s, d, v) for s in srcs for d in dsts for v in svcs]
    else:
        row['capped'] = True
        combos = [(srcs[k % len(srcs)], dsts[k % len(dsts)], svcs[k % len(svcs)])
                  for k in range(max(len(srcs), len(dsts), len(svcs)))]
    return [dict(row, protocol=v[0], src=s, dst=d, src_port=v[1], dst_port=v[2]) for s, d, v in combos]
