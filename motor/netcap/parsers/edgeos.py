# -*- coding: utf-8 -*-
"""Ubiquiti EdgeOS / VyOS"""

import collections
import re

from ..util import norm_space, to_int
from ..ipv4 import is_ipv4, make_net
from ..fuentes import config_cerrada, visto_edgeos
from ..modelo import RouteRec
from .registro import command_tokens, register
from .comunes import KV_COLON_RE
from .cisco import _parse_route_tail, route_protocol


# =============================================================================
# PARSERS EdgeOS (prioridad 1)
# =============================================================================

def _split_quoted(s):
    """Divide respetando comillas simples o dobles (sin quitar el contenido)."""
    return [a or b or c for a, b, c in re.findall(r"'([^']*)'|\"([^\"]*)\"|(\S+)", s)]


@register(('edgeos',), 'show:2 version:2')
def parse_edgeos_version(block, dev, ctx):
    """show version (EdgeOS): versión, modelo, serie y uptime."""
    n = 0
    for ln, t in block.lines:
        m = KV_COLON_RE.match(t)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), m.group(2).strip()
        if k == 'version':
            dev.set_fact('sw_version', v)
            n += 1
        elif k == 'hw model':
            dev.set_fact('model', v)
            if 'EdgeRouter' in v or 'EdgeSwitch' in v:
                ctx.platform('edgeos')
            n += 1
        elif k == 'hw s/n':
            dev.set_fact('serial', v)
            n += 1
        elif k == 'uptime':
            mu = re.search(r'\bup\s+(.+?),\s+\d+\s+users?', v)
            dev.set_fact('uptime', norm_space(mu.group(1)) if mu else v)
    ctx.platform('edgeos')
    return n


@register(('edgeos',), 'show:2 interfaces:2')
def parse_edgeos_interfaces(block, dev, ctx):
    """show interfaces (EdgeOS): una línea sin nombre agrega otra dirección a la interfaz anterior."""
    started = False
    last = None
    n = 0
    for ln, t in block.lines:
        if re.match(r'^-{5,}', t.strip()):
            started = True
            continue
        if not started or not t.strip():
            continue
        if t[0].isspace():
            extra = t.strip().split()[0]
            if last is not None and extra != '-':
                if extra not in last['secondary']:
                    last['secondary'].append(extra)
            continue
        parts = t.split()
        name = parts[0]
        ip = parts[1] if len(parts) > 1 else ''
        k = next((i for i, x in enumerate(parts[2:], 2) if re.match(r'^[uDA]/[uD]$', x)), None)
        sl = parts[k] if k is not None else (parts[2] if len(parts) > 2 else '')
        desc = ' '.join(parts[k + 1:]) if k is not None else ''
        if not re.match(r'^[A-Za-z][\w.@:-]*$', name) or not re.match(r'^[uDA]/[uD]$', sl):
            last = None   # basura o línea que no es de la tabla (banner, aviso): no es una interfaz
            continue
        rec = dev.iface(name)
        rec['refs'].append(block.ref(ln))
        if desc and not rec['description']:
            rec['description'] = desc
        if ip and ip != '-':
            addr = ip.split('/')[0]
            if is_ipv4(addr) and '/' in ip and not rec['ipv4']:
                rec['ipv4'] = addr
                rec['prefix_len'] = int(ip.split('/')[1])
            elif ip not in rec['secondary']:
                rec['secondary'].append(ip)
        if '/' in sl:
            st, lk = sl.split('/', 1)
            rec['admin'] = 'down' if st.upper() == 'A' else 'up'
            rec['oper'] = 'up' if lk.lower() == 'u' else 'down'
        last = rec
        n += 1
    return n


EDGE_ROUTE_RE = re.compile(r'^(?P<code>[A-Za-z][A-Za-z0-9]*(?:\s[A-Z][A-Z0-9])?)\s*(?P<flags>[*>pqrbto=]{0,4})\s*'
                           r'(?P<prefix>\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s*(?P<rest>.*)$')


@register(('edgeos',), ['show:2 ip:2 route:1', 'show:2 ip:2 route:1 static|connected|ospf|bgp'])
def parse_edgeos_routes(block, dev, ctx):
    """show ip route (EdgeOS): '>' marca la ruta seleccionada."""
    n = 0
    last = None
    for ln, t in block.lines:
        if not t.strip() or t.startswith(('Codes:', 'IP Route Table')) or re.match(r'^\s+\S+ - ', t):
            continue
        m = EDGE_ROUTE_RE.match(t)
        if m:
            ad, metric, nh, age, iface = _parse_route_tail(m.group('rest'))
            code = m.group('code')
            rec = RouteRec(**{'table': 'global', 'code': code, 'protocol': route_protocol(code), 'prefix': '', 'prefix_len': '',
                   'next_hop': nh, 'interface': iface, 'ad': ad, 'metric': metric, 'age': age,
                   'selected': '>' in m.group('flags'), 'ecmp_index': 0, 'ref': block.ref(ln)})
            net = make_net(m.group('prefix'))
            if net is None:
                continue
            rec['prefix'], rec['prefix_len'] = str(net.network_address), net.prefixlen
            dev.routes.append(rec)
            last = rec
            n += 1
            continue
        if t[:1].isalpha():
            last = None   # línea de ruta no reconocida: sus continuaciones no se cuelgan de la ruta anterior
            continue
        mc = re.match(r'^\s+(?P<flags>[*>]{0,3})\s+(?P<admet>\[\d+/\d+\]\s+)?via\s+(?P<rest>.*)$', t)
        if mc and last is not None:
            ad, metric, nh, age, iface = _parse_route_tail((mc.group('admet') or '') + 'via ' + mc.group('rest'))
            new = last.copy()
            new.update({'next_hop': nh, 'interface': iface, 'age': age or last['age'],
                        'selected': '>' in mc.group('flags'), 'ecmp_index': last['ecmp_index'] + 1,
                        'ref': block.ref(ln)})
            dev.routes.append(new)
            last = new
            n += 1
    return n


def _edgeos_braces_to_set(lines):
    """'show configuration' de EdgeOS/VyOS en formato de llaves -> líneas 'set ...' con su número de línea."""
    out = []
    stack = []   # [tokens del nodo, tuvo_hijos]
    for ln, t in lines:
        s = t.strip()
        if not s or s.startswith(('/*', '//', '#')):
            continue
        if s == '}':
            if stack:
                toks, had = stack.pop()
                if not had:
                    out.append((ln, 'set ' + ' '.join([x for nd in stack for x in nd[0]] + toks)))
            continue
        if stack:
            stack[-1][1] = True
        if s.endswith('{'):
            stack.append([_split_quoted(s[:-1].strip()), False])
            continue
        out.append((ln, 'set ' + ' '.join([x for nd in stack for x in nd[0]] + [s])))
    return out


@register(('edgeos',), ['show:2 configuration:2 commands:1 <REST>', 'show:2 configuration:2'])
def parse_edgeos_config(block, dev, ctx):
    """show configuration [commands] (EdgeOS/VyOS): router-id, servicios, ntp, syslog, firewall, interfaces."""
    complete = not block.has_filter() and not block.truncated and not block.no_end and \
        len(command_tokens('edgeos', block.cmd)) <= 3
    lines = list(block.lines)
    head = [t for _, t in lines[:300] if t.strip()]
    if not any(t.lstrip().startswith('set ') for t in head) and any(t.rstrip().endswith('{') for t in head):
        lines = _edgeos_braces_to_set(lines)   # formato de llaves (OTR-7)
    if not any(t.lstrip().startswith('set ') for _, t in lines):
        complete = False   # sin ninguna línea de configuración reconocible no se afirma nada por ausencia
    dev.flags.add('config')
    closed = complete and config_cerrada('edgeos', lines)
    if closed:
        dev.flags.add('config_complete')
    dev.config_blocks.append({'file': block.file, 'start': block.line_start, 'end': block.line_end,
                              'cmd': block.cmd, 'omitted': list(block.omitted), 'family': block.family, 'lines': list(block.lines),
                              'complete': complete, 'closed': closed, 'filtered': block.has_filter(),
                              'visto': visto_edgeos(lines) if complete else ''})
    ctx.platform('edgeos')
    n = 0
    edge_nat = collections.OrderedDict()
    for ln, t in lines:
        s = t.strip()
        if not s.startswith('set '):
            continue
        r = block.ref(ln)
        p = _split_quoted(s)[1:]
        n += 1
        if p[:2] == ['system', 'host-name'] and len(p) > 2:
            dev.set_fact('config_hostname', p[2])
            ctx.set_hostname(p[2], 'config')
        elif p[:4] == ['protocols', 'ospf', 'parameters', 'router-id'] and len(p) > 4:
            dev.cfg['ospf_router_id'].append({'value': p[4], 'ref': r})
        elif p[:1] == ['service'] and len(p) > 1 and p[1] != 'nat':
            dev.cfg['edgeos_services'].append({'svc': p[1], 'path': p[2:], 'value': s, 'ref': r})
            if p[1] == 'snmp' and len(p) > 2 and p[2] == 'community':
                dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
        elif p[:3] == ['protocols', 'static', 'route'] and len(p) >= 6 and p[4] == 'next-hop':
            net = make_net(p[3])
            if net is not None:
                dist = p[p.index('distance') + 1] if 'distance' in p[5:] and p.index('distance') + 1 < len(p) else '1'
                dev.cfg['static_routes'].append({'value': s, 'ref': r})
                dev.routes.append(RouteRec(table='static_config', code='S', protocol='static',
                                           prefix=str(net.network_address), prefix_len=net.prefixlen, next_hop=p[5],
                                           interface='', ad=dist, metric='', age='', selected='', ecmp_index='',
                                           ref=r, data_source='config', artifact=''))
        elif p[:3] == ['protocols', 'static', 'interface-route'] and len(p) >= 6 and p[4] == 'next-hop-interface':
            net = make_net(p[3])
            if net is not None:
                dev.routes.append(RouteRec(table='static_config', code='S', protocol='static',
                                           prefix=str(net.network_address), prefix_len=net.prefixlen, next_hop='',
                                           interface=p[5], ad='1', metric='', age='', selected='', ecmp_index='',
                                           ref=r, data_source='config', artifact=''))
        elif p[:3] in (['service', 'nat', 'rule'], ['nat', 'source', 'rule'], ['nat', 'destination', 'rule']) and \
                len(p) > 4:
            key = (p[1] if p[0] == 'nat' else '', p[3])
            nr = edge_nat.setdefault(key, {'ref': r, 'kind': p[1] if p[0] == 'nat' else ''})
            nr[' '.join(p[4:-1]) if len(p) > 5 else p[4]] = p[-1]
        elif p[:3] == ['system', 'ntp', 'server'] and len(p) > 3:
            dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
        elif p[:3] == ['system', 'syslog', 'host'] and len(p) > 3:
            dev.cfg['logging_hosts'].append({'value': s, 'ref': r})
        elif p[:2] == ['system', 'time-zone'] and len(p) > 2:
            dev.cfg['timezone'].append({'value': p[2], 'ref': r})
        elif p[:1] == ['interfaces'] and len(p) > 2:
            name = p[2]
            rest = p[3:]
            if rest[:1] == ['vif'] and len(rest) > 1:
                name = '%s.%s' % (name, rest[1])
                rest = rest[2:]
            if rest[:1] == ['peer']:
                continue
            rec = dev.iface(name)
            rec['refs'].append(r)
            if rest[:1] == ['address'] and len(rest) > 1:
                ip = rest[1]
                addr = ip.split('/')[0]
                if is_ipv4(addr) and '/' in ip:
                    if not rec['ipv4']:
                        rec['ipv4'], rec['prefix_len'] = addr, int(ip.split('/')[1])
                    elif addr != rec['ipv4'] and ip not in rec['secondary']:
                        rec['secondary'].append(ip)
            elif rest[:1] == ['description'] and len(rest) > 1:
                rec['description'] = rest[1]
            elif rest[:1] == ['disable']:
                rec['admin'] = 'down'
            elif rest[:2] == ['firewall', 'local']:
                dev.cfg['edgeos_fw_local'].append({'value': s, 'ref': r})
        elif p[:1] == ['firewall']:
            dev.cfg['edgeos_firewall'].append({'value': s, 'ref': r})
        elif p[:4] == ['vpn', 'ipsec', 'site-to-site', 'peer'] and len(p) > 4:
            if not any(v['value'] == p[4] for v in dev.cfg['vpn_peers']):
                dev.cfg['vpn_peers'].append({'value': p[4], 'type': 'ipsec', 'ref': r})
        elif p[:3] == ['protocols', 'static', 'route']:
            dev.cfg['static_routes'].append({'value': s, 'ref': r})
    for (kind, num), nr in edge_nat.items():
        # NAT de EdgeOS ('service nat rule N ...') o VyOS ('nat source|destination rule N ...')
        typ = nr.get('type') or ('masquerade' if nr.get('translation address') == 'masquerade' else kind or '')
        dest = typ == 'destination' or kind == 'destination'
        dev.nat.append({'section': 'edgeos', 'line': to_int(num, num), 'type': 'rdr' if dest else
                        ('dynamic' if typ in ('masquerade', 'source') else typ), 'real_if': '',
                        'mapped_if': nr.get('inbound-interface') or nr.get('outbound-interface') or
                        nr.get('outbound-interface name') or nr.get('inbound-interface name') or '',
                        'original': nr.get('destination address') if dest else (nr.get('source address') or 'any'),
                        'translated': nr.get('inside-address address') if dest else
                        (nr.get('outside-address address') or nr.get('translation address') or
                         ('interface' if typ == 'masquerade' else '')),
                        'translate_hits': '', 'untranslate_hits': '', 'internal_host': nr.get('inside-address address', ''),
                        'ref': nr['ref'], 'data_source': 'config'})
    return n
