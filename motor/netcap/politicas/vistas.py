# -*- coding: utf-8 -*-
"""Vistas de reglas (FTD, ASA, pfSense) y cobertura de ACE"""

import collections
import ipaddress
import re

from ..constantes import PROTOCOL_NUMBERS, UNKNOWN_DOMAIN
from ..util import to_int
from ..ipv4 import iface_net, is_ipv4, make_net
from ..dominios import all_domains, iface_domain
from ..parsers.cisco import PORT_OPS, _take_port, port_number


# =============================================================================
# VISTAS DE REGLAS (FTD, ASA, pfSense) Y COBERTURA DE ACE
# =============================================================================

ANY = 'any'
FULL_PORTS = (0, 65535)


def norm_proto(p):
    """Protocolo normalizado: None = cualquiera (ip/any), 'unknown' si es un objeto."""
    p = (p or '').strip().lower()
    if p in ('', 'ip', 'any', '0', 'ipv4', 'all'):
        return None
    if p.startswith('object'):
        return 'unknown'
    return PROTOCOL_NUMBERS.get(p, p)


def norm_addr(dev, a):
    """Dirección normalizada: ANY, IPv4Network o 'unknown'."""
    a = (a or '').strip()
    if a in ('', 'any', 'any4', 'all', '0.0.0.0/0'):
        return ANY
    if a.startswith('object '):
        name = a.split(None, 1)[1]
        for obj in dev.objects:
            if obj['name'] == name and obj['kind'] == 'object network' and len(obj['members']) == 1:
                toks = obj['members'][0].split()
                if toks[0] == 'host' and len(toks) > 1:
                    return make_net(toks[1]) or 'unknown'
                if toks[0] == 'subnet' and len(toks) > 2:
                    return make_net(toks[1], toks[2]) or 'unknown'
        return 'unknown'
    if re.match(r'^\d+\.\d+\.\d+\.\d+(?:/\d+)?$', a):
        return make_net(a) or 'unknown'
    return 'unknown'


def norm_port(p):
    """Rango de puertos (lo, hi) o 'unknown'."""
    p = (p or '').strip()
    if not p:
        return FULL_PORTS
    m = re.match(r'^=?\s*(\d+)$', p)
    if m:
        return (int(m.group(1)), int(m.group(1)))
    m = re.match(r'^(\d+)\s*[-:]\s*(\d+)$', p)
    if m:
        return (int(m.group(1)), int(m.group(2)))
    pn = port_number(p)
    if pn is not None:
        return (pn, pn)
    return 'unknown'


class NAce(object):
    """ACE normalizada para comparar coberturas."""
    __slots__ = ('proto', 'src_if', 'src', 'sport', 'dst_if', 'dst', 'dport', 'rule', 'action', 'index', 'permit',
                 'icmp_type', 'conditional')

    def __init__(self, dev, row, rule, index):
        self.conditional = bool(row.get('time_range'))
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


def _addr_covers(b, a):
    if b == ANY:
        return True
    if a == ANY or a == 'unknown' or b == 'unknown':
        return False
    return a.subnet_of(b)


def _port_covers(b, a):
    if b == 'unknown' or a == 'unknown':
        return b == FULL_PORTS
    return b[0] <= a[0] and a[1] <= b[1]


def ace_covers(b, a):
    """True si la ACE b cubre por completo a la ACE a (interfaz, protocolo, redes, puertos)."""
    if a.proto == 'unknown' or b.proto == 'unknown' or getattr(b, 'conditional', False):
        return False
    if b.proto is not None and b.proto != a.proto:
        return False
    if b.icmp_type and b.icmp_type != a.icmp_type:
        return False  # ICMP de otro tipo (echo no cubre unreachable)
    if b.src_if and b.src_if != a.src_if:
        return False
    if b.dst_if and b.dst_if != a.dst_if:
        return False
    if not _addr_covers(b.src, a.src) or not _addr_covers(b.dst, a.dst):
        return False
    if b.proto is not None and b.proto in ('tcp', 'udp'):
        if not _port_covers(b.sport, a.sport) or not _port_covers(b.dport, a.dport):
            return False
    return True


def addr_domains(run, dev, addr, ifname, applied_if=None):
    """Dominios de una dirección de regla. Devuelve (dominios, fuentes)."""
    if addr == ANY:
        if ifname:
            d, s = iface_domain(run, dev, ifname)
            return {d}, {s}
        if applied_if:
            d, s = iface_domain(run, dev, applied_if)
            return {d}, {s}
        return all_domains(run, dev)
    if addr != 'unknown':
        dom = run.resolver.by_ip(addr)
        if dom:
            return {dom}, {'networks_map'}
        # Sin --networks: la red conectada de una interfaz con dominio conocido (--zones) que contiene la dirección
        for rec in dev.ifaces.values():
            n = iface_net(rec)
            if n is None or n.prefixlen >= 32 or rec['domain'] in (UNKNOWN_DOMAIN, ''):
                continue
            try:
                inside = addr.subnet_of(n) if hasattr(addr, 'subnet_of') else False
            except (TypeError, AttributeError):
                inside = False
            if inside:
                return {rec['domain']}, {rec['domain_source'] or 'connected network'}
    if ifname:
        d, s = iface_domain(run, dev, ifname)
        return {d}, {s}
    return {UNKNOWN_DOMAIN}, {''}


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


def _acc_services(values):
    """'HTTPS (protocol 6, port 443)' -> [('tcp', 443, 443)]."""
    svcs = []
    for v in values or []:
        m = re.search(r'protocol\s+(\d+)(?:,\s*port\s+(\d+)(?:\s*-\s*(\d+))?)?', v)
        if m:
            proto = PROTOCOL_NUMBERS.get(m.group(1), m.group(1))
            if m.group(2):
                svcs.append((proto, int(m.group(2)), int(m.group(3) or m.group(2))))
            else:
                svcs.append((proto, 0, 65535))
            continue
        m = re.match(r'^(tcp|udp)\s*/\s*(\d+)(?:\s*-\s*(\d+))?', v.strip(), re.I)
        if m:
            svcs.append((m.group(1).lower(), int(m.group(2)), int(m.group(3) or m.group(2))))
    return svcs


def _acc_networks(values):
    """Valores de redes de access-control-config -> lista de redes literales."""
    nets = []
    for v in values or []:
        for tok in re.findall(r'\d+\.\d+\.\d+\.\d+(?:/\d+)?', v):
            nets.append(tok if '/' in tok else tok + '/32')
    return nets


def _acc_unread(values, parse):
    """True si el campo de access-control-config trae algo que no es 'any' y no se pudo leer nada de él."""
    return any(x.strip().lower() not in ('', 'any') for x in values or []) and not parse(values)


# Campos de una regla de access-control-config con los que el puerto no dice qué deja pasar la regla (1.8.0, R-08)
ACC_CONDITIONS_RE = re.compile(r'^(?:application|url|category|reputation|time range)')


def _new_view(dev, obj, name, category, action, ref_):
    return {'device_id': dev.device_id, 'platform': dev.platform, 'object': obj, 'name': name,
            'category': category, 'action': action, 'is_permit': False, 'aces': [], 'acl_rows': [], 'parents': [],
            'policy': '', 'section': '', 'order': 0, 'rule_id': '', 'src_zones': [], 'dst_zones': [],
            'src_networks': [], 'dst_networks': [], 'dst_ports': [], 'logging': None, 'ips_policy': '',
            'hits_acl': None, 'hits_policy': None, 'has_counters': False, 'src_domains': set(),
            'dst_domains': set(), 'domain_sources': set(), 'services': [], 'ref': ref_, 'shadowed_by': [],
            'shadow_kind': '', 'any_any_ip': False, 'acl_action': '',
            # 1.8.0 (R-08): permite cualquier servicio; una condición impide saberlo; el servicio no se sabe; las redes no
            # se saben
            'any_service': False, 'service_condition': False, 'service_doubt': False, 'network_doubt': False,
            # 1.8.0 (R-08): dominios de las interfaces de salida, si la ACL del ASA solo filtra lo que sale por ellas
            'out_domains': None,
            # 1.8.0 (R-08): lados de una regla de la ACP que son any (todos los dominios) y lados sin resolver
            'any_sides': set(), 'unread_sides': set()}


def _finish_view_domains(run, dev, v, applied_if=None):
    """Calcula dominios y servicios de una vista a partir de zonas o de sus ACE."""
    srcs = set()
    if v['src_zones']:
        for z in v['src_zones']:
            d, s = iface_domain(run, dev, z)
            v['src_domains'].add(d)
            srcs.add(s)
    if v['dst_zones']:
        for z in v['dst_zones']:
            d, s = iface_domain(run, dev, z)
            v['dst_domains'].add(d)
            srcs.add(s)
    for a in v['aces']:
        if not v['src_zones']:
            d, s = addr_domains(run, dev, a.src, a.src_if, applied_if)
            v['src_domains'] |= d
            srcs |= s
        if not v['dst_zones']:
            d, s = addr_domains(run, dev, a.dst, a.dst_if)
            v['dst_domains'] |= d
            srcs |= s
        if a.proto in ('tcp', 'udp') and a.dport not in (FULL_PORTS, 'unknown'):
            v['services'].append((a.proto, a.dport[0], a.dport[1]))
        if a.proto is None and a.src == ANY and a.dst == ANY:
            v['any_any_ip'] = True
        # 1.8.0 (R-08): ip o TCP con todos los puertos de destino. Lo no resuelto o con horario no cuenta
        if a.proto == 'unknown' or a.proto == 'tcp' and 'unknown' in (a.sport, a.dport):
            v['service_doubt'] = True
        elif a.proto is None or a.proto == 'tcp' and a.dport == FULL_PORTS:
            v['service_doubt' if a.conditional or v['service_condition'] else 'any_service'] = True
    if not v['aces'] and not v['src_domains']:
        v['src_domains'] |= all_domains(run, dev)[0]
    if not v['aces'] and not v['dst_domains']:
        v['dst_domains'] |= all_domains(run, dev)[0]
    v['domain_sources'] = srcs
    v['services'] = sorted(set(v['services']))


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
                v['aces'].append(NAce(dev, r, rid, idx))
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
        else:
            v['action'] = v['acl_action']
    for name, ar in acc_by_name.items():
        if name in matched:
            continue
        v = _new_view(dev, name, name, 'user', '', ar['ref'])
        v['order'] = len(views) + 1
        _apply_acc_rule(v, ar)
        # 1.8.0 (R-08): un valor que no se pudo leer se toma abajo como 'any'; las verificaciones de OT no lo afirman
        v['service_condition'] = v['service_condition'] or _acc_unread(_acc_field(ar, 'destination ports'), _acc_services)
        v['network_doubt'] = any(not zones and _acc_unread(_acc_field(ar, field), _acc_networks) for zones, field in (
            (v['src_zones'], 'source networks'), (v['dst_zones'], 'destination networks')))
        for sn in _acc_networks(_acc_field(ar, 'source networks')) or ['any']:
            for dn in _acc_networks(_acc_field(ar, 'destination networks')) or ['any']:
                for svc in _acc_services(_acc_field(ar, 'destination ports')) or [(None, 0, 65535)]:
                    row = {'protocol': svc[0] or 'ip', 'src': sn, 'dst': dn, 'action': 'permit' if
                           v['action'].lower() in ('allow', 'trust') else 'deny',
                           'dst_port': '' if svc[0] is None else '%d-%d' % (svc[1], svc[2])}
                    v['aces'].append(NAce(dev, row, name, 10 ** 6 + v['order']))
        views['acc:' + name] = v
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
    v['hits_policy'] = to_int(_first(_acc_field(ar, 'rule hits')))
    v['acc_ref'] = ar['ref']
    v['service_condition'] = any(ACC_CONDITIONS_RE.match(k) and x.strip().lower() not in ('', 'any', 'none')
                                 for k, vals in ar['fields'].items() for x in vals)


ACE_EXPANSION_CAP = 512


def _objects_index(dev):
    idx = dev.__dict__.get('_obj_idx')
    if idx is None:
        idx = {}
        for o in dev.objects:
            idx.setdefault(o['name'], []).append(o)
        dev.__dict__['_obj_idx'] = idx
    return idx


def resolve_network_object(dev, name, depth=0):
    """Redes (CIDR) de un 'object network' u 'object-group network'; None si no se puede resolver."""
    if depth > 8:
        return None
    out = []
    found = False
    for o in _objects_index(dev).get(name, []):
        if o['kind'] not in ('object network', 'object-group network'):
            continue
        found = True
        for m in o['members']:
            t = m.split()
            if not t or t[0] in ('description', 'nat'):
                continue
            if t[0] == 'network-object':
                t = t[1:]
            if not t:
                continue
            if t[0] == 'host' and len(t) > 1 and is_ipv4(t[1]):
                out.append(t[1] + '/32')
            elif t[0] == 'subnet' and len(t) > 2:
                net = make_net(t[1], t[2])
                if net is None:
                    return None
                out.append(str(net))
            elif is_ipv4(t[0]) and len(t) > 1 and is_ipv4(t[1]):
                net = make_net(t[0], t[1])
                if net is None:
                    return None
                out.append(str(net))
            elif t[0] == 'range' and len(t) > 2 and is_ipv4(t[1]) and is_ipv4(t[2]):
                try:
                    out.extend(str(n) for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(t[1]),
                                                                                  ipaddress.IPv4Address(t[2])))
                except ValueError:
                    return None
            elif t[0] in ('object', 'group-object') and len(t) > 1:
                sub = resolve_network_object(dev, t[1], depth + 1)
                if sub is None:
                    return None
                out.extend(sub)
            elif ':' in t[0]:
                continue  # IPv6: fuera de alcance de las verificaciones IPv4
            else:
                return None  # fqdn u otro tipo: no se puede resolver
    return out if found else None


def _service_member(toks, default_proto):
    """'service-object tcp destination eq 23' / 'port-object eq 23' / 'service tcp destination eq 80'."""
    if toks[0] == 'port-object':
        port, _ = _take_port(toks, 1)
        return [(default_proto, port)] if port else None
    proto = toks[1].lower() if len(toks) > 1 else ''
    rest = toks[2:]
    port = ''
    if 'destination' in rest:
        i = rest.index('destination')
        port, _ = _take_port(rest, i + 1)
    elif rest and rest[0] in PORT_OPS:
        port, _ = _take_port(rest, 0)
    return [(proto, port)]


def resolve_service_object(dev, name, depth=0):
    """Servicios [(protocolo, puerto)] de un 'object service' u 'object-group service'; None si no se puede."""
    if depth > 8:
        return None
    out = []
    found = False
    for o in _objects_index(dev).get(name, []):
        if o['kind'] not in ('object service', 'object-group service'):
            continue
        found = True
        default_proto = (o.get('proto') or '').lower()
        for m in o['members']:
            t = m.split()
            if not t or t[0] == 'description':
                continue
            if t[0] in ('group-object',) or (t[0] == 'service-object' and len(t) > 2 and t[1] == 'object'):
                sub = resolve_service_object(dev, t[-1], depth + 1)
                if sub is None:
                    return None
                out.extend(sub)
            elif t[0] in ('port-object', 'service-object', 'service'):
                svc = _service_member(t, default_proto)
                if svc is None:
                    return None
                out.extend(svc)
    if not found:
        return None
    expanded = []
    for proto, port in out:
        for p in (('tcp', 'udp') if proto == 'tcp-udp' else (proto,)):
            expanded.append((p, port))
    return expanded


def expand_ace_row(dev, row, cap=ACE_EXPANSION_CAP):
    """Expande los object/object-group de una ACE de configuración en ACE literales (como show access-list).

    Si algún objeto no se puede resolver o la expansión supera el límite, se devuelve la ACE sin expandir.
    """
    if row.get('source') != 'config' and not any(str(row.get(k) or '').startswith(('object-group ', 'object '))
                                                 for k in ('src', 'dst', 'protocol', 'dst_port')):
        return [row]   # ACE literal (show access-list ya expandido)
    protos = [(row.get('protocol', ''), row.get('dst_port', ''))]
    proto = row.get('protocol', '')
    if proto.startswith(('object-group ', 'object ')):
        svc = resolve_service_object(dev, proto.split(None, 1)[1])
        if svc is None:
            return [row]
        protos = [(p, port or row.get('dst_port', '')) for p, port in svc]
    dport = row.get('dst_port', '')
    if dport.startswith('object-group '):
        ports = resolve_service_object(dev, dport.split(None, 1)[1])
        if ports is None:
            return [row]
        protos = [(p, port) for p, _x in protos for pp, port in ports if pp in ('', p, 'tcp-udp')]

    def addrs(a):
        if a.startswith(('object-group ', 'object ')):
            nets = resolve_network_object(dev, a.split(None, 1)[1])
            return nets if nets else None
        return [a]

    srcs, dsts = addrs(row.get('src', '')), addrs(row.get('dst', ''))
    if srcs is None or dsts is None or not protos:
        return [row]
    if len(protos) * len(srcs) * len(dsts) > cap:
        return [row]
    out = []
    for p, port in protos:
        for s in srcs:
            for d in dsts:
                new = dict(row)
                new.update({'protocol': p, 'dst_port': port, 'src': s, 'dst': d})
                out.append(new)
    return out


def policy_hidden(dev):
    """1.8.0 (R-08): True si un show access-list cortado en los remark oculta las reglas de una ACL que filtra tránsito."""
    if dev.platform == 'cisco_ftd':   # una lista entera termina en la ACE de la acción por defecto, no en un remark
        rows = [r for r in dev.acl_rows if r['acl'].startswith('CSM_FW_ACL_')]
        return any(name.startswith('CSM_FW_ACL_') for name in dev.acl_hidden) or \
            bool(dev.acc and dev.acc['rules'] and rows) and rows[-1]['row_type'] == 'remark'
    metas = [dev.acl_meta.get(name, {}) for name in dev.acl_hidden if not name.startswith('CSM_FW_ACL_')]
    return any(meta.get('applied') and not meta.get('control_plane') for meta in metas)


def build_asa_views(run, dev):
    """Una vista por línea de ACL aplicada (access-group) en ASA."""
    views = []
    for acl, meta in dev.acl_meta.items():
        if acl.startswith('CSM_FW_ACL_'):
            continue
        applied = meta.get('applied', [])
        if not applied and 'config' in dev.flags:
            continue
        if meta.get('control_plane'):
            continue  # ACL de control-plane: filtra tráfico hacia el equipo, no tráfico de tránsito
        rows = [r for r in dev.acl_rows if r['acl'] == acl]
        if any(r.get('acl_kind') == 'standard' for r in rows):
            continue   # ACL estándar (split tunnel, route-map): no filtra tráfico de tránsito
        by_line = collections.OrderedDict()
        for idx, r in enumerate(rows):
            if r['row_type'] == 'remark':
                continue
            by_line.setdefault(r['line'], []).append((idx, r))
        applied_ifs = [a.split(':', 1)[1] for a in applied if a.startswith('in:')]
        for line, items in by_line.items():
            first = items[0][1]
            v = _new_view(dev, '%s line %s' % (acl, line), '%s line %s' % (acl, line), 'user', first['action'],
                          first['ref'])
            v['acl'] = acl
            v['applied'] = applied
            v['order'] = line
            for idx, r in items:
                v['acl_rows'].append(r)
                if r['row_type'] == 'ace' and not r.get('inactive'):
                    for er in expand_ace_row(dev, r):
                        na = NAce(dev, er, v['object'], idx)
                        if applied_ifs and not na.src_if:
                            na.src_if = applied_ifs[0].lower()
                        v['aces'].append(na)
            parent = [r for _, r in items if r['row_type'] == 'object_group_parent']
            hits = [r['hitcnt'] for _, r in items if r['row_type'] == 'ace' and r.get('hitcnt') is not None]
            if parent and parent[0].get('hitcnt') is not None:
                v['hits_acl'] = parent[0]['hitcnt']
                v['has_counters'] = True
            elif hits:
                v['hits_acl'] = sum(hits)
                v['has_counters'] = True
            v['is_permit'] = first['action'] in ('permit', 'trust')
            _finish_view_domains(run, dev, v, applied_ifs[0] if applied_ifs else None)
            if applied and all(a.startswith('out:') for a in applied):
                # la interfaz de salida acota un destino any; el que nombra su red va a esa red
                doms = [addr_domains(run, dev, a.dst, out[4:])[0] for a in v['aces'] for out in applied]
                v['out_domains'] = set().union(*doms)
            views.append(v)
    return views


def build_pf_views(run, dev):
    """Una vista por regla de filtrado de pfctl -s rules."""
    views = []
    for r in dev.pf_rules:
        obj = r['label'] or 'pf rule %d' % r['line']
        v = _new_view(dev, obj, r['label'], r['category'], r['action'], r['ref'])
        v['order'] = r['line']
        v['is_permit'] = r['action'] == 'pass'
        row = {'protocol': r['protocol'], 'src': r['src'], 'dst': r['dst'], 'src_port': r['src_port'],
               'dst_port': r['dst_port'], 'action': r['action'],
               'src_if': r['interface'] if r['direction'] in ('in', '') else '',
               'dst_if': r['interface'] if r['direction'] == 'out' else ''}
        na = NAce(dev, row, obj, r['line'])
        if r['src'].startswith('<') or r['src'] in ('self',):
            na.src = 'unknown'
        if r['dst'].startswith('<') or r['dst'] in ('self',):
            na.dst = 'unknown'
        v['aces'].append(na)
        v['src_zones'] = [r['interface']] if r['interface'] and r['direction'] in ('in', '') and na.src == ANY else []
        v['pf'] = r
        _finish_view_domains(run, dev, v)
        views.append(v)
    return views
