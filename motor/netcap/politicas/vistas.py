# -*- coding: utf-8 -*-
"""Vistas de reglas (FTD, ASA, pfSense) y cobertura de ACE"""

import collections
import re

from ..constantes import PROTOCOL_NUMBERS, UNKNOWN_DOMAIN
from ..util import to_int
from ..ipv4 import RANGE_RE, make_net, make_net6, range_nets
from ..comandos import filtro_normal, patron_exclusion
from ..dominios import all_domains, iface_domain
from ..parsers.cisco import PORT_OPS, _take_port, port_number
from .acc import condicion, filas
from .pf_redes import PROPIO, TOPE_COMBINACIONES, Extremos, combinaciones, protocolos


# =============================================================================
# VISTAS DE REGLAS (FTD, ASA, pfSense) Y COBERTURA DE ACE
# =============================================================================

# 1.8.0 (docs/ARQUITECTURA.md §21.7): lo que no se puede leer de una regla vale UNREAD, nunca ANY. La regla se evalúa con lo
# leído y, si algo quedó sin leer, otra vez con eso como cualquier cosa (widest, v['wide']).
ANY = 'any'
ANY6 = 'any6'            # cualquier IPv6: no cubre a una IPv4
SOMEWHERE = 'somewhere'  # solo en la lectura máxima: una red que no es any y cuyo dominio no se sabe (IPv6)
UNREAD = 'unknown'
UNREAD_TEXT = '?'        # un miembro ilegible, mientras los objetos se manejan como texto
FULL_PORTS = (0, 65535)
ANY_NAMES = {'any': ANY, 'any4': ANY, 'any-ipv4': ANY, 'all': ANY, 'any6': ANY6, 'any-ipv6': ANY6}
ICMP = ('icmp', 'icmp6')
PORTED = ('tcp', 'udp', 'sctp', UNREAD)   # los protocolos con puertos, y el que no se sabe
ANY_SERVICE = (None, FULL_PORTS, FULL_PORTS, '')   # (protocolo, puertos de origen, puertos de destino, tipo de ICMP)
UNREAD_SERVICE = (UNREAD, UNREAD, UNREAD, '')
KNOWN_PROTOCOLS = frozenset(PROTOCOL_NUMBERS.values()) | {
    'carp', 'egp', 'etherip', 'igmp', 'igrp', 'ipcomp', 'ipencap', 'ipsec', 'ipv6-icmp', 'l2tp', 'nos', 'pcp', 'pfsync',
    'pptp', 'rsvp', 'snp', 'udplite'}
PORT_OP_RE = re.compile(r'^(neq|!=|<=|>=|<|>|lt|gt)\s*(\S+)$')
PORT_PAIR_RE = re.compile(r'^(?:(\d+)\s*-\s*(\d+)|([^\s:<>]+)\s*(:|><|<>)\s*([^\s:<>]+))$')


def norm_proto(p):
    """Protocolo normalizado: None = cualquiera (ip/any), 'unknown' si es un objeto o no se conoce."""
    p = (p or '').strip().lower()
    if p in ('', 'ip', 'any', '0', 'ipv4', 'all'):
        return None
    p = PROTOCOL_NUMBERS.get(p, p)
    return p if p in KNOWN_PROTOCOLS or p.isdigit() else UNREAD


def read_literal(text):
    """Direcciones normalizadas de un literal: red, dirección, rango o any; ['unknown'] si no lo es (o está vacío)."""
    text = (text or '').strip()
    if text.lower() in ANY_NAMES:
        return [ANY_NAMES[text.lower()]]
    m = RANGE_RE.match(text)
    nets = range_nets(m.group(1), m.group(2)) if m else [make_net(*text.split())] if 0 < len(text.split()) < 3 else None
    if nets and nets[0] is not None:
        return [n if n.prefixlen else ANY for n in nets]
    net6 = make_net6(text)
    return [UNREAD if net6 is None else net6 if net6.prefixlen else ANY6]


def read_addr(dev, a):
    """Direcciones normalizadas de un extremo de una regla. Un objeto o grupo vale por sus miembros: el que no se resuelve
    queda 'unknown' y los demás se conservan."""
    a = (a or '').strip()
    if a.startswith(('object ', 'object-group ')):
        return network_members(dev, a.split(None, 1)[1]) or [UNREAD]
    return read_literal(a) if a else [ANY]


def _only(values):
    return values[0] if len(values) == 1 else UNREAD


def norm_addr(dev, a):
    """Dirección normalizada: ANY, una red, PROPIO (el propio cortafuegos) o 'unknown' (también si son varias)."""
    if a == PROPIO:
        return PROPIO
    if (a or '').startswith('?') and make_net6(a[1:]) is not None:
        a = a[1:]   # de pf, una IPv6 llega marcada: se sabe cuál es, y no es any ni una red sin leer
    return _only(read_addr(dev, a))


def port_ranges(p):
    """Rangos [(lo, hi)] de un puerto: 'neq 443' son dos; ['unknown'] si no se entiende."""
    p = (p or '').strip()
    if not p:
        return [FULL_PORTS]
    m, pair = PORT_OP_RE.match(p), PORT_PAIR_RE.match(p)
    if m:
        op, lo = m.group(1), port_number(m.group(2))
        hi = lo
    elif pair:
        op = pair.group(4) or ':'
        lo, hi = port_number(pair.group(1) or pair.group(3)), port_number(pair.group(2) or pair.group(5))
    else:
        op, lo = ':', port_number(p.lstrip('= '))
        hi = lo
    if lo is None or hi is None or not lo <= hi <= 65535:
        return [UNREAD]
    out = {':': [(lo, hi)], '><': [(lo + 1, hi - 1)], '<=': [(0, hi)], '>=': [(lo, 65535)],
           '<': [(0, hi - 1)], 'lt': [(0, hi - 1)], '>': [(lo + 1, 65535)], 'gt': [(lo + 1, 65535)]}
    out = out.get(op) or [(0, lo - 1), (hi + 1, 65535)]   # neq, != y <> de pf
    return [x for x in out if x[0] <= x[1]] or [UNREAD]


def norm_port(p):
    """Rango de puertos (lo, hi) o 'unknown' (también si son varios)."""
    return _only(port_ranges(p))


class NAce(object):
    """ACE normalizada para comparar coberturas."""
    __slots__ = ('proto', 'src_if', 'src', 'sport', 'dst_if', 'dst', 'dport', 'rule', 'action', 'index', 'permit',
                 'icmp_type', 'conditional', 'condition', 'wide', 'strict')

    def __init__(self, dev, row, rule, index):
        # 1.8.0: una condición (horario, aplicación, usuario) impide decir que es any-any y que tapa a otra
        self.condition = row.get('condition') or ('time range' if row.get('time_range') else '')
        self.conditional = bool(self.condition)
        self.wide = False     # lectura máxima: todos los puertos porque no se sabe cuáles
        self.strict = False   # PDF: con algo sin resolver no cubre ni es cubierta (D15)
        self.proto = norm_proto(row.get('protocol'))
        self.icmp_type = (row.get('dst_port') or '').lower() if self.proto in ('icmp', 'icmp6') else ''
        self.src_if = (row.get('src_if') or '').lower()
        self.dst_if = (row.get('dst_if') or '').lower()
        self.src = norm_addr(dev, row.get('src'))
        self.dst = norm_addr(dev, row.get('dst'))
        self.sport = norm_port(row.get('src_port'))
        self.dport = norm_port(row.get('dst_port'))
        self.rule = rule
        self.action = (row.get('action') or '').lower()
        self.permit = self.action in ('permit', 'trust', 'pass', 'allow')
        self.index = index

    def but(self, **fields):
        """Otra ACE igual, salvo esos campos."""
        a = NAce.__new__(NAce)
        for k in self.__slots__:
            setattr(a, k, fields.get(k, getattr(self, k)))
        return a

    def unread(self):
        """True si algo de la ACE no se pudo leer."""
        return UNREAD in [x for x in (self.src, self.dst, self.src_if, self.dst_if, self.proto, self.sport, self.dport)
                          if isinstance(x, str)]


def _is_net6(addr):
    return getattr(addr, 'version', 4) == 6


def widest(a):
    """1.8.0: la lectura más amplia de una ACE: lo que no se pudo leer es cualquier cosa, y su condición, ninguna. De una
    IPv6 no se sabe el dominio (los mapas son IPv4), pero no es any."""
    def addr(x):
        return ANY if x == UNREAD else SOMEWHERE if _is_net6(x) else x

    def ports(x):
        return FULL_PORTS if x == UNREAD else x

    return a.but(src=addr(a.src), dst=addr(a.dst), src_if='' if a.src_if == UNREAD else a.src_if,
                 dst_if='' if a.dst_if == UNREAD else a.dst_if, proto=None if a.proto == UNREAD else a.proto,
                 sport=ports(a.sport), dport=ports(a.dport), condition='', wide=UNREAD in (a.proto, a.dport))


def _addr_covers(b, a, doubt=False):
    if isinstance(a, str) or isinstance(b, str):   # comparar una red con un texto es lento
        if b == ANY:
            return a != ANY6
        if UNREAD in (a, b):
            return doubt
        if PROPIO in (a, b):
            return a == b
        return b == ANY6 and (a == ANY6 or _is_net6(a))
    return a.version == b.version and a.prefixlen >= b.prefixlen and a.subnet_of(b)


def _port_covers(b, a, doubt=False):
    if UNREAD in (a, b):
        return doubt or b == FULL_PORTS
    return b[0] <= a[0] and a[1] <= b[1]


def ace_covers(b, a, doubt=False):
    """True si la ACE b cubre por completo a la ACE a (interfaz, protocolo, redes, puertos). Con doubt (1.8.0), si podría
    cubrirla: lo que no se pudo leer de cualquiera de las dos no lo impide."""
    if b.conditional or not doubt and (UNREAD in (a.proto, b.proto) or b.strict and b.unread() or a.strict and a.unread()):
        return False
    if b.proto is not None and b.proto != a.proto and not (doubt and UNREAD in (a.proto, b.proto)):
        return False
    if b.icmp_type and b.icmp_type not in (a.icmp_type, a.icmp_type.split(' ')[0]) and not (
            doubt and UNREAD in (a.proto, a.icmp_type, b.icmp_type)):
        return False  # ICMP de otro tipo (echo no cubre unreachable)
    if b.src_if and b.src_if != a.src_if and not (doubt and UNREAD in (a.src_if, b.src_if)):
        return False
    if b.dst_if and b.dst_if != a.dst_if and not (doubt and UNREAD in (a.dst_if, b.dst_if)):
        return False
    if not _addr_covers(b.src, a.src, doubt) or not _addr_covers(b.dst, a.dst, doubt):
        return False
    if b.proto in PORTED:
        if not _port_covers(b.sport, a.sport, doubt) or not _port_covers(b.dport, a.dport, doubt):
            return False
    return True


def entry_ifs(applied):
    """Interfaces donde una ACL filtra lo que entra (access-group ... in interface X)."""
    return [a.split(':', 1)[1] for a in applied if a.startswith('in:')]


def addr_domains(run, dev, addr, ifname, applied=()):
    """Dominios de una dirección de regla. Devuelve (dominios, fuentes). any, y lo que los mapas no dicen de una red, valen
    por la interfaz de la regla o por las de entrada de su ACL (applied); sin ellas, o si la ACL también es global o de
    salida, any vale por las de todo el equipo."""
    if addr == PROPIO:
        return {UNKNOWN_DOMAIN}, {''}   # el equipo no es ninguna de las redes que protege, tampoco la de su interfaz
    whole, found = addr in (ANY, ANY6, SOMEWHERE), {}
    if getattr(addr, 'version', None) == 4:
        found = run.resolver.domains_of(addr, dev.ifaces.values())
        if UNKNOWN_DOMAIN not in found:
            return set(found), set(found.values())
        del found[UNKNOWN_DOMAIN]
    names = [ifname] if ifname else entry_ifs(applied)
    if names and (ifname or not whole or len(names) == len(applied)):
        rest = [iface_domain(run, dev, name) for name in names]
        doms, srcs = set(d for d, _s in rest), set(s for _d, s in rest)
    elif whole:
        doms, srcs = all_domains(run, dev)
    else:
        doms, srcs = {UNKNOWN_DOMAIN}, {''}
    return doms | set(found), srcs | set(found.values())


def _first(values):
    if isinstance(values, list):
        return values[0] if values else ''
    return values or ''


def _acc_field(ar, *names):
    for n in names:
        if n in ar['fields']:
            return ar['fields'][n]
    return []


def _split_zone_list(values):
    out = []
    for v in values or []:
        for part in re.split(r'\s*,\s*', v):
            part = part.strip()
            if part and part.lower() != 'any':
                out.append(part)
    return out


def join_services(dports, sports):
    """1.8.0: servicios (como ANY_SERVICE) de una regla del FMC a partir de sus puertos de destino y de origen,
    [(protocolo, rango)]; None es cualquiera, y 'unknown', lo que no se resolvió."""
    if dports is None and sports is None:
        return [ANY_SERVICE]
    out = [UNREAD_SERVICE] if UNREAD in (dports or []) + (sports or []) else []
    dst, src = [[x for x in ports or [] if x != UNREAD] for ports in (dports, sports)]

    def service(proto, sport, dport):
        if proto in PORTED:
            return proto, sport, dport, ''
        icmp_type = str(dport[0]) if proto in ICMP and dport not in (FULL_PORTS, UNREAD) else ''
        return proto, FULL_PORTS, FULL_PORTS, icmp_type

    if dports is None:
        out += [service(p, x, FULL_PORTS) for p, x in src]
    elif sports is None:
        out += [service(p, FULL_PORTS, x) for p, x in dst]
    else:
        out += [service(p, y, x) for q, y in src for p, x in dst if p == q]
    return out or [UNREAD_SERVICE]


ACE_EXPANSION_CAP = 512


def combine(*lists):
    """Combinaciones de los valores de una regla y si pasan de ACE_EXPANSION_CAP. Si pasan, se toman en diagonal: cada valor
    una vez y con los any de cada lista primero, así que dominios, servicios y FW-01 salen como sobre las listas."""
    total = 1
    for values in lists:
        total *= len(values)
    if total <= ACE_EXPANSION_CAP:
        out = [()]
        for values in lists:
            out = [c + (x,) for c in out for x in values]
        return out, False

    def rank(x):
        x = x[0] if isinstance(x, tuple) else x
        return 0 if x in (None, ANY, ANY6, '') else 1 if x == UNREAD else 2

    lists = [sorted(values, key=rank) for values in lists]
    return [tuple(values[k % len(values)] for values in lists) for k in range(max(len(x) for x in lists))], True


def _new_view(dev, obj, name, category, action, ref_):
    return {'device_id': dev.device_id, 'platform': dev.platform, 'object': obj, 'name': name,
            'category': category, 'action': action, 'is_permit': False, 'aces': [], 'acl_rows': [], 'parents': [],
            'applied': [], 'policy': '', 'section': '', 'order': 0, 'rule_id': '', 'src_zones': [], 'dst_zones': [],
            'src_networks': [], 'dst_networks': [], 'dst_ports': [], 'logging': None, 'ips_policy': '',
            'hits_acl': None, 'hits_policy': None, 'has_counters': False, 'src_domains': set(),
            'dst_domains': set(), 'domain_sources': set(), 'services': [], 'ref': ref_, 'shadowed_by': [],
            'shadow_kind': '', 'any_any_ip': False, 'acl_action': '',
            # 1.8.0: la misma vista con la lectura máxima (None si se leyó todo); pasó de ACE_EXPANSION_CAP; no se sabe si otra
            # regla la tapa o si tapa a otra; no se vio su política de intrusión
            'wide': None, 'capped': False, 'shadow_doubt': False, 'ips_unread': False,
            'own': ()}   # lados que son el propio cortafuegos


def _add_aces(v, base, services, srcs, dsts):
    """ACE literales de una regla: cada servicio con cada origen y cada destino, con el tope de combine."""
    combos, capped = combine(services, srcs, dsts)
    v['aces'] += [base.but(proto=s[0], sport=s[1], dport=s[2], icmp_type=s[3], src=src, dst=dst) for s, src, dst in combos]
    v['capped'] = v['capped'] or capped


def add_row(dev, v, row, index):
    """Agrega a la vista las ACE de una fila de reglas, con sus objetos expandidos (como en show access-list)."""
    _add_aces(v, NAce(dev, row, v['object'], index), row_services(dev, row), read_addr(dev, row.get('src')),
              read_addr(dev, row.get('dst')))


def _side_domains(run, dev, zones, addrs, applied=()):
    """(dominios, fuentes) de un lado de la regla: los de sus zonas y, si alguna no tiene dominio, los de sus redes. Lo que no
    se pudo leer solo cuenta si no hay nada más."""
    doms, srcs, by_net = set(), set(), not zones
    for z in zones:
        d, s = iface_domain(run, dev, z)
        if d == UNKNOWN_DOMAIN:
            by_net = True
        else:
            doms.add(d)
            srcs.add(s)
    if by_net:
        addrs = set(addrs)
        for addr, ifname in [x for x in addrs if x[0] != UNREAD and not _is_net6(x[0])] or addrs:
            if zones and getattr(addr, 'version', None) != 4:
                d, s = {UNKNOWN_DOMAIN}, {''}   # any detrás de una zona sin dominio no son todos los dominios
            else:
                d, s = addr_domains(run, dev, addr, ifname, applied)
            doms |= d
            srcs |= s
    return doms, srcs


def _own_sides(run, dev, v):
    """Lados sin dominio solo porque son el propio cortafuegos: no es un dominio que falte en los mapas."""
    out = set()
    for side, zones, addrs in (('src_domains', v['src_zones'], [(a.src, a.src_if) for a in v['aces']]),
                               ('dst_domains', v['dst_zones'], [(a.dst, a.dst_if) for a in v['aces']])):
        rest = [x for x in addrs if x[0] != PROPIO]
        if len(rest) < len(addrs) and UNKNOWN_DOMAIN not in _side_domains(run, dev, zones, rest)[0]:
            out.add(side)
    return out


def _read_view(run, dev, v):
    """Dominios y servicios de una vista a partir de sus zonas y sus ACE."""
    aces = v['aces']
    v['src_domains'], ss = _side_domains(run, dev, v['src_zones'], [(a.src, a.src_if) for a in aces], v['applied'])
    v['dst_domains'], ds = _side_domains(run, dev, v['dst_zones'], [(a.dst, a.dst_if) for a in aces])
    v['own'] = _own_sides(run, dev, v)
    for side in ('src_domains', 'dst_domains'):
        if not aces and not v[side]:
            v[side] = all_domains(run, dev)[0]
    services = set()
    for a in aces:
        if a.proto in ('tcp', 'udp', None) and a.dport != UNREAD and (a.dport != FULL_PORTS or a.wide):
            services |= set((p, a.dport[0], a.dport[1]) for p in ((a.proto,) if a.proto else ('tcp', 'udp')))
        if a.proto is None and a.src in (ANY, ANY6) and a.dst in (ANY, ANY6) and not a.condition and \
                a.sport == a.dport == FULL_PORTS:
            v['any_any_ip'] = True
    v['domain_sources'] = ss | ds
    v['services'] = sorted(services)


def _finish_view_domains(run, dev, v):
    """Dominios y servicios de una vista con lo que se leyó y, si algo no se pudo leer, con la lectura máxima (v['wide'])."""
    if v['ips_unread'] or any(a.unread() or a.condition or _is_net6(a.src) or _is_net6(a.dst) for a in v['aces']):
        v['wide'] = dict(v, aces=[widest(a) for a in v['aces']], ips_unread=False)
        _read_view(run, dev, v['wide'])
    _read_view(run, dev, v)


def build_ftd_views(run, dev):
    """Une la ACL CSM_FW_ACL_ (rule-id) con show access-control-config (por nombre de regla)."""
    acl_name = None
    for name in dev.acl_meta:
        if name.startswith('CSM_FW_ACL_'):
            acl_name = name
    meta = dev.acl_meta.get(acl_name, {}) if acl_name else {}
    rows = [r for r in dev.acl_rows if r['acl'] == acl_name] if acl_name else []
    sections = meta.get('rule_sections', {})
    names = meta.get('rule_names', {})
    acc = dev.acc or {'rules': []}
    acc_by_name = collections.OrderedDict((r['name'], r) for r in acc.get('rules', []))
    matched = set()
    views = collections.OrderedDict()
    for idx, r in enumerate(rows):
        rid = r['rule_id']
        if not rid:
            continue
        v = views.get(rid)
        if v is None:
            sec = sections.get(rid, ('', ''))
            v = _new_view(dev, rid, names.get(rid, ''), 'user', '', r['ref'])
            v['rule_id'] = rid
            v['policy'], v['section'] = sec
            v['order'] = len(views) + 1
            views[rid] = v
        if r['row_type'] in ('ace', 'object_group_parent') and not v.get('_ref_ace'):
            v['ref'] = r['ref']   # evidencia: la primera ACE de la regla, no su remark
            v['_ref_ace'] = True
        if r['row_type'] == 'ace':
            if not r.get('inactive'):
                add_row(dev, v, r, idx)
            v['acl_rows'].append(r)
        elif r['row_type'] == 'object_group_parent':
            v['parents'].append(r)
        if r['row_type'] != 'remark' and not v['acl_action']:
            v['acl_action'] = r['action']
    for rid, v in views.items():
        up = v['name'].upper()
        if v['section'] == 'prefilter' and (rid == '9998' or 'DEFAULT TUNNEL ACTION RULE' in up):
            v['category'] = 'prefilter_system'
        elif up == 'DEFAULT ACTION RULE':
            v['category'] = 'default'
        hits = [r['hitcnt'] for r in v['acl_rows'] if r.get('hitcnt') is not None]
        if hits:
            v['hits_acl'] = sum(hits)
            v['has_counters'] = True
        ar = acc_by_name.get(v['name'])
        if v['category'] == 'default':
            v['action'] = acc.get('default_action') or ('Block' if v['acl_action'] == 'deny' else v['acl_action'])
            v['logging'] = acc.get('default_logging') or None
            v['hits_policy'] = acc.get('default_hits')
            v['policy'] = v['policy'] or acc.get('policy', '')
        elif ar is not None:
            matched.add(v['name'])
            _apply_acc_rule(v, ar)
            for a in v['aces']:   # la ACL puede no decir que depende de una aplicación o una URL; su horario se conserva
                a.condition = condicion(ar) or a.condition
                a.conditional = bool(a.condition)
            if not v['acl_rows'] and not v['parents'] or any(sin_resolver(dev, r) for r in v['acl_rows']):
                _add_acc_aces(dev, v, ar)   # de la ACL solo se vio el remark, o la configuración no resuelve sus objetos
        else:
            v['action'] = v['acl_action']
    for name, ar in acc_by_name.items():
        if name in matched:
            continue
        v = _new_view(dev, name, name, 'user', '', ar['ref'])
        v['order'] = len(views) + 1
        _apply_acc_rule(v, ar)
        _add_acc_aces(dev, v, ar)
        views['acc:' + name] = v
    ar = acc.get('cut_rule')
    if ar and ar['name'] not in [v['name'] for v in views.values()]:   # a medias: lo que no trae queda 'unknown'
        v = _new_view(dev, ar['name'], ar['name'], 'user', '', ar['ref'])
        v['order'] = len(views) + 1
        _apply_acc_rule(v, ar)
        _add_acc_aces(dev, v, ar)
        views['acc:cut:' + ar['name']] = v
    for v in views.values():
        v['policy'] = v['policy'] or acc.get('policy', '')
        v['is_permit'] = v['action'].lower() in ('allow', 'trust', 'permit', 'fastpath')
        _finish_view_domains(run, dev, v)
        if v['hits_policy'] is not None and v['hits_acl'] is not None and v['hits_policy'] != v['hits_acl']:
            run.counter_notes.append((dev.device_id, v['object'], 'Rule Hits=%s, ACL=%s' % (v['hits_policy'], v['hits_acl'])))
        parent_hits = [p['hitcnt'] for p in v['parents'] if p.get('hitcnt') is not None]
        if parent_hits and v['hits_acl'] is not None:
            children = sum(r['hitcnt'] or 0 for r in v['acl_rows'] if r.get('parent') is not None)
            if sum(parent_hits) != children:
                run.counter_notes.append((dev.device_id, v['object'], 'parent hitcnt=%s, ACE sum=%s'
                                          % (sum(parent_hits), children)))
    return list(views.values())


def _add_acc_aces(dev, v, ar):
    """ACE de una regla de show access-control-config; lo que no se pudo leer nunca es any."""
    for row in filas(ar, 'permit' if v['action'].lower() in ('allow', 'trust') else 'deny'):
        add_row(dev, v, row, 10 ** 6 + v['order'])
        v['capped'] = v['capped'] or row.get('capped', False)


def _apply_acc_rule(v, ar):
    v['action'] = _first(_acc_field(ar, 'action'))
    v['section'] = v['section'] or ar.get('section', '')
    v['src_zones'] = _split_zone_list(_acc_field(ar, 'source zones', 'source zone'))
    v['dst_zones'] = _split_zone_list(_acc_field(ar, 'destination zones', 'destination zone'))
    v['src_networks'] = _acc_field(ar, 'source networks')
    v['dst_networks'] = _acc_field(ar, 'destination networks')
    v['dst_ports'] = _acc_field(ar, 'destination ports')
    v['logging'] = ar['logging'] or None
    v['ips_policy'] = _first(_acc_field(ar, 'intrusion policy'))
    v['ips_unread'] = bool(ar.get('cut')) and not v['ips_policy']
    v['hits_policy'] = to_int(_first(_acc_field(ar, 'rule hits')))
    v['acc_ref'] = ar['ref']


def _objects_index(dev):
    idx = dev.__dict__.get('_obj_idx')
    if idx is None:
        idx = {}
        for o in dev.objects:
            idx.setdefault(o['name'], []).append(o)
        dev.__dict__['_obj_idx'] = idx
    return idx


def network_members(dev, name, depth=0):
    """Direcciones normalizadas de un 'object network' u 'object-group network', miembro por miembro; lista vacía si no está
    capturado."""
    out = []
    for o in _objects_index(dev).get(name, []):
        if o['kind'] not in ('object network', 'object-group network'):
            continue
        for m in o['members']:
            t = m.split()
            if t[:1] == ['network-object']:
                t = t[1:]
            if not t or t[0] in ('description', 'nat'):
                continue
            if t[0] in ('object', 'group-object') and len(t) > 1:
                out += (network_members(dev, t[1], depth + 1) if depth < 8 else []) or [UNREAD]
            elif t[0] == 'range' and len(t) > 2:
                out += read_literal('%s-%s' % (t[1], t[2]))
            else:
                out += read_literal(' '.join(t[1:] if t[0] in ('host', 'subnet') else t))
    return list(dict.fromkeys(out))


def resolve_network_object(dev, name):
    """Redes IPv4 (CIDR) de un objeto o grupo; None si no se puede resolver entero."""
    nets = network_members(dev, name)
    if not nets or UNREAD in nets:
        return None
    return ['0.0.0.0/0' if n == ANY else str(n) for n in nets if n != ANY6 and not _is_net6(n)]


def _service_text(t, default_proto):
    """(protocolo, puerto de origen, puerto de destino) en texto de 'service-object tcp destination eq 23', 'port-object
    eq 23', 'service tcp source eq 53', 'protocol-object udp'…; UNREAD_TEXT si algo no se entiende."""
    unread = (UNREAD_TEXT, '', '')
    if t[0] == 'port-object':
        port, i = _take_port(t, 1)
        return (default_proto, '', port) if port and i == len(t) else unread
    if t[0] not in ('protocol-object', 'service-object', 'service') or len(t) < 2:
        return unread
    proto = t[1].lower()
    if norm_proto(proto) in ICMP:
        return proto, '', ' '.join(t[2:])
    ports, i = {'source': '', 'destination': ''}, 2
    while i < len(t):
        side = t[i] if t[i] in ports else 'destination' if t[i] in PORT_OPS else None
        port, j = _take_port(t, i + (t[i] in ports)) if side else ('', i)
        if not port:
            return unread
        ports[side], i = port, j
    return proto, ports['source'], ports['destination']


def service_members(dev, name, depth=0):
    """Servicios en texto (como _service_text) de un 'object service' u 'object-group service|protocol', miembro por miembro;
    lista vacía si no está capturado."""
    out = []
    for o in _objects_index(dev).get(name, []):
        if o['kind'] not in ('object service', 'object-group service', 'object-group protocol'):
            continue
        for m in o['members']:
            t = m.split()
            if not t or t[0] == 'description':
                continue
            if t[0] == 'group-object' or t[:2] == ['service-object', 'object']:
                out += (service_members(dev, t[-1], depth + 1) if depth < 8 else []) or [(UNREAD_TEXT, '', '')]
            else:
                out.append(_service_text(t, (o.get('proto') or '').lower()))
    return [(p, s, d) for proto, s, d in out for p in (('tcp', 'udp') if proto == 'tcp-udp' else (proto,))]


def row_services(dev, row):
    """Servicios normalizados (como ANY_SERVICE) de una fila de ACL, con sus objetos expandidos."""
    proto, sport, dport = [(row.get(k) or '').strip() for k in ('protocol', 'src_port', 'dst_port')]

    def ports(text, p):
        if not text.startswith(('object ', 'object-group ')):
            return port_ranges(text)
        members = [d for q, _s, d in service_members(dev, text.split(None, 1)[1]) if q in ('', UNREAD_TEXT) or
                   norm_proto(q) == p or p == UNREAD]
        return [x for d in members or [UNREAD_TEXT] for x in port_ranges(d or UNREAD_TEXT)]

    members = [(proto, '', '')]
    if proto.startswith(('object ', 'object-group ')):
        members = service_members(dev, proto.split(None, 1)[1]) or [(UNREAD_TEXT, '', '')]
    out = []
    for p, s, d in members:
        p, s, d = norm_proto(p), s or sport, d or dport
        if p in ICMP:
            out.append((p, FULL_PORTS, FULL_PORTS, d.lower()))
            continue
        if p is None and (s or d):
            p = UNREAD   # 'ip' no tiene puertos: algo no se entendió
        out += [(p, x, y, '') for x in ports(s, p) for y in ports(d, p)]
    return list(dict.fromkeys(out))


def _texto_puertos(p):
    return '' if p == FULL_PORTS else '%d' % p[0] if p[0] == p[1] else '%d-%d' % p


def literales(dev, row):
    """1.8.0: las filas de una regla de la configuración con sus objetos escritos, como en el desglose de show access-list. None
    si alguno no se resuelve o son demasiadas combinaciones: show access-list sí lo diría."""
    combos, capped = combine(row_services(dev, row), read_addr(dev, row.get('src')), read_addr(dev, row.get('dst')))
    if capped or any(UNREAD in s[:3] + (src, dst) for s, src, dst in combos):
        return None
    if not any(str(row.get(k) or '').startswith(('object ', 'object-group ')) for k in ('protocol', 'src', 'src_port', 'dst', 'dst_port')):
        return [row]
    return [dict(row, protocol=s[0] or 'ip', src=str(src), src_port=_texto_puertos(s[1]), dst=str(dst),
                 dst_port=s[3] or _texto_puertos(s[2])) for s, src, dst in combos]


def sin_resolver(dev, row):
    """1.8.0: True si la configuración no dice a qué tráfico toca la regla (literales)."""
    return row.get('source') == 'config' and literales(dev, row) is None


def _sin_aplicar(dev, acl):
    """1.8.0: True si alguna configuración enseñaría el access-group de la lista y no está. No lo dice una sin ninguno a la vista, ni
    una con un filtro que lo quita, ni una cortada entre los access-group."""
    lineas = dev.puertas(acl)
    if any(t.startswith('access-group %s ' % acl) for cb in dev.config_blocks for _ln, t in cb['lines']):
        return False   # en un fragmento del que no se supo que es de un ASA
    for cb in dev.config_blocks:
        if cb.get('complete') and cb.get('closed'):
            return True
        filtro = filtro_normal(cb['cmd'])
        verbo, _sep, pat = filtro.partition(' ')
        if cb.get('exclude') is not None:
            if not any(p.search(x) for p in map(patron_exclusion, cb['exclude']) for x in lineas):
                return True
            continue
        escritas = [t for _ln, t in cb['lines'] if t.strip()]
        vistos = [i for i, t in enumerate(escritas) if t.startswith('access-group ')]
        p = patron_exclusion(pat) if verbo in ('include', 'grep', 'egrep') and ' | ' not in filtro else None
        if vistos and (all(p.search(x) for x in lineas) if p is not None else filtro or
                       any(not t[0].isspace() for t in escritas[vistos[-1] + 1:-1])):
            return True
    return False


def build_asa_views(run, dev):
    """Una vista por línea de ACL aplicada (access-group) en ASA."""
    views = []
    for acl, meta in dev.acl_meta.items():
        if acl.startswith('CSM_FW_ACL_'):
            continue
        applied = meta.get('applied', [])
        if not applied and 'config' in dev.flags and _sin_aplicar(dev, acl):
            continue
        if meta.get('control_plane'):
            continue  # ACL de control-plane: filtra tráfico hacia el equipo, no tráfico de tránsito
        rows = [r for r in dev.acl_rows if r['acl'] == acl]
        if any(r.get('acl_kind') for r in rows):
            continue   # estándar (split tunnel, route-map), ethertype o webtype: no filtran el tráfico IP de tránsito
        by_line = collections.OrderedDict()
        for idx, r in enumerate(rows):
            if r['row_type'] == 'remark':
                continue
            by_line.setdefault((r['line'], r['action']), []).append((idx, r))   # 1.8.0: de dos capturas, dos reglas en una línea
        for (line, _accion), items in by_line.items():
            first = items[0][1]
            v = _new_view(dev, '%s line %s' % (acl, line), '%s line %s' % (acl, line), 'user', first['action'],
                          first['ref'])
            v['acl'] = acl
            v['applied'] = applied
            v['order'] = line
            for idx, r in items:
                v['acl_rows'].append(r)
                if r['row_type'] == 'ace' and not r.get('inactive'):
                    add_row(dev, v, r, idx)
            parent = [r for _, r in items if r['row_type'] == 'object_group_parent']
            hits = [r['hitcnt'] for _, r in items if r['row_type'] == 'ace' and r.get('hitcnt') is not None]
            if parent and parent[0].get('hitcnt') is not None:
                v['hits_acl'] = parent[0]['hitcnt']
                v['has_counters'] = True
            elif hits:
                v['hits_acl'] = sum(hits)
                v['has_counters'] = True
            v['is_permit'] = first['action'] in ('permit', 'trust')
            _finish_view_domains(run, dev, v)
            views.append(v)
    return views


def build_pf_views(run, dev):
    """Una vista por regla de filtrado de pfctl -s rules o de config.xml."""
    views = []
    ext = Extremos(dev)
    for r in dev.pf_rules:
        obj = r['label'] or 'pf rule %d' % r['line']
        v = _new_view(dev, obj, r['label'], r['category'], r['action'], r['ref'])
        v['order'] = r['line']
        v['is_permit'] = r['action'] == 'pass'
        zonas = [z for z in re.split(r'[\s,]+', r['interface']) if z]   # una regla flotante puede traer varias
        filas_pf, v['capped'] = combinaciones(protocolos(r['protocol']), ext.redes(r['src']), ext.redes(r['dst']),
                                              ext.puertos(r['src_port']), ext.puertos(r['dst_port']),
                                              TOPE_COMBINACIONES // max(1, len(zonas)))
        for z in zonas or ['']:
            for proto, src, dst, sport, dport in filas_pf:
                row = {'protocol': proto, 'src': src, 'dst': dst, 'src_port': sport, 'dst_port': dport,
                       'action': r['action'], 'src_if': z if r['direction'] in ('in', '') else '',
                       'dst_if': z if r['direction'] == 'out' else ''}
                v['aces'].append(NAce(dev, row, obj, r['line']))
        v['src_zones'] = zonas if r['direction'] in ('in', '') and all(a.src == ANY for a in v['aces']) else []
        v['pf'] = r
        _finish_view_domains(run, dev, v)
        views.append(v)
    return views
