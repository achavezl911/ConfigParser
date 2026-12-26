# -*- coding: utf-8 -*-
"""EdgeOS: qué interfaz es WAN, qué puertos abre una regla y si su origen es público"""

import collections
import ipaddress
import re

from ..parsers.cisco import port_number
from ..parsers.edgeos import _split_quoted
from ..util import ref


NON_PUBLIC_NETS = [ipaddress.IPv4Network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
                                                       '100.64.0.0/10', '169.254.0.0/16', '127.0.0.0/8',
                                                       '0.0.0.0/8')]


def is_public_ipv4(ip):
    """IPv4 pública: fuera de RFC 1918, RFC 6598, enlace local y loopback (las de documentación cuentan como públicas)."""
    try:
        a = ipaddress.IPv4Address(str(ip).split('/')[0])
    except ValueError:
        return False
    if a.is_multicast or a.is_unspecified:
        return False
    return not any(a in n for n in NON_PUBLIC_NETS)


EDGE_IF_TYPES = ('ethernet', 'bonding', 'switch', 'wireguard', 'vti', 'openvpn', 'tunnel', 'pseudo-ethernet',
                 'l2tpv3', 'bridge', 'loopback')


def edgeos_model(dev):
    """Interfaces (dirección y firewall in/out/local), firewalls con sus reglas y puertos de servicio."""
    m = {'ifaces': collections.OrderedDict(), 'firewalls': collections.OrderedDict(), 'ssh_port': 22,
         'gui_ports': set([443]), 'snmp': False, 'puertos_leidos': set(), 'refs': {},
         'groups': {'address-group': collections.OrderedDict(), 'network-group': collections.OrderedDict(),
                    'port-group': collections.OrderedDict()}}
    for cb in dev.config_blocks:
        if cb.get('family') != 'edgeos':
            continue
        for ln, text in cb['lines']:
            toks = _split_quoted(text.strip()) if text.startswith('set ') else []
            if len(toks) < 3:
                continue
            r = ref(cb['file'], ln)
            if toks[1] == 'interfaces' and len(toks) >= 4 and toks[2] in EDGE_IF_TYPES:
                name = toks[3]
                rest = toks[4:]
                if rest[:1] == ['vif'] and len(rest) >= 2:
                    name, rest = '%s.%s' % (name, rest[1]), rest[2:]
                if rest[:1] == ['pppoe'] and len(rest) >= 2:
                    name, rest = 'pppoe%s' % rest[1], rest[2:]
                e = m['ifaces'].setdefault(name, {'type': toks[2], 'addresses': [], 'fw': {}, 'ref': r,
                                                  'description': ''})
                if rest[:1] == ['address'] and len(rest) > 1:
                    e['addresses'].append(rest[1])
                elif rest[:1] == ['description'] and len(rest) > 1:
                    e['description'] = rest[1]
                elif rest[:1] == ['firewall'] and len(rest) >= 4 and rest[1] in ('in', 'out', 'local') and \
                        rest[2] == 'name':
                    e['fw'][rest[1]] = rest[3]
            elif toks[1] == 'firewall' and len(toks) >= 6 and toks[2] == 'group' and toks[3] in m['groups'] and \
                    toks[5] in ('address', 'network', 'port') and len(toks) > 6:
                m['groups'][toks[3]].setdefault(toks[4], []).append(toks[6])
            elif toks[1] == 'firewall' and len(toks) >= 4 and toks[2] == 'name':
                fw = m['firewalls'].setdefault(toks[3], {'rules': collections.OrderedDict(), 'default': '',
                                                         'ref': r})
                rest = toks[4:]
                if rest[:1] == ['default-action'] and len(rest) > 1:
                    fw['default'] = rest[1]
                elif rest[:1] == ['rule'] and len(rest) >= 3:
                    rule = fw['rules'].setdefault(rest[1], {'action': '', 'dport': '', 'src': '', 'proto': '',
                                                            'disabled': False, 'states': set(), 'ref': r,
                                                            'src_groups': [], 'dport_groups': []})
                    k = rest[2:]
                    if k[:1] == ['action'] and len(k) > 1:
                        rule['action'] = k[1]
                    elif k[:2] == ['destination', 'port'] and len(k) > 2:
                        rule['dport'] = k[2]
                    elif k[:2] == ['source', 'address'] and len(k) > 2:
                        rule['src'] = k[2]
                    elif k[:2] == ['source', 'group'] and len(k) > 3:
                        rule['src_groups'].append((k[2], k[3]))
                    elif k[:2] == ['destination', 'group'] and len(k) > 3 and k[2] == 'port-group':
                        rule['dport_groups'].append(k[3])
                    elif k[:1] == ['protocol'] and len(k) > 1:
                        rule['proto'] = k[1]
                    elif k[:1] == ['disable']:
                        rule['disabled'] = True
                    elif k[:1] == ['state'] and len(k) > 2 and k[2] == 'enable':
                        rule['states'].add(k[1])
            elif toks[1] == 'service' and len(toks) >= 4:
                if toks[2] == 'ssh' and toks[3] == 'port' and len(toks) > 4 and toks[4].isdigit():
                    m['ssh_port'] = int(toks[4])
                    m['puertos_leidos'].add(int(toks[4]))
                elif toks[2] == 'gui' and toks[3] in ('https-port', 'http-port') and len(toks) > 4 and \
                        toks[4].isdigit():
                    m['gui_ports'].add(int(toks[4]))
                    m['puertos_leidos'].add(int(toks[4]))
                elif toks[2] == 'snmp':
                    m['snmp'] = True
            elif toks[1] == 'zone-policy':
                for t in toks:
                    m['refs'][t] = r
                zp = m.setdefault('_zones', {'ifs': collections.defaultdict(list), 'local': set(), 'from': {}})
                if len(toks) >= 6 and toks[2] == 'zone' and toks[4] == 'interface':
                    zp['ifs'][toks[3]].append(toks[5])
                elif len(toks) >= 5 and toks[2] == 'zone' and toks[4] == 'local-zone':
                    zp['local'].add(toks[3])
                elif len(toks) >= 9 and toks[2] == 'zone' and toks[4] == 'from' and toks[6:8] == ['firewall', 'name']:
                    zp['from'][(toks[3], toks[5])] = toks[8]
    zp = m.get('_zones')
    if zp:
        # zone-policy: una zona con política hacia la zona local equivale al firewall local de sus interfaces
        for (to_zone, from_zone), fw in zp['from'].items():
            if to_zone in zp['local']:
                for ifn in zp['ifs'].get(from_zone, []):
                    if ifn in m['ifaces']:
                        m['ifaces'][ifn]['fw'].setdefault('local', fw)
    return m


def _port_list(text):
    out = set()
    for part in str(text or '').split(','):
        part = part.strip()
        mm = re.match(r'^(\d+)-(\d+)$', part)
        if mm:
            a, b = int(mm.group(1)), int(mm.group(2))
            if b - a <= 70000:
                out.update(range(a, b + 1))
        else:
            p = port_number(part) if part else None
            if p is not None:
                out.add(p)
    return out


def _edge_is_lan_or_tunnel(name, e):
    if e['type'] in ('wireguard', 'vti', 'openvpn', 'tunnel', 'l2tpv3'):
        return True
    if e['type'] == 'loopback':
        return False
    addrs = [a for a in e['addresses'] if re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', a)]
    return bool(addrs) and not any(is_public_ipv4(a) for a in addrs)


def _edge_is_wan(name, e, dev):
    """WAN de un EdgeOS: IP pública, PPPoE, DHCP o descripción WAN/Internet/ISP.

    No se usa la ruta por defecto: en un router interno apunta hacia el núcleo, no hacia Internet.
    """
    if name.startswith('pppoe') or any(is_public_ipv4(a) for a in e['addresses'] if '.' in a) or \
            any(a == 'dhcp' for a in e['addresses']):
        return True
    return bool(re.search(r'\b(?:wan|internet|isp|inet)\b', e.get('description') or '', re.I))


def _sources_public(src):
    """Origen de una regla: vacío = cualquiera (público); lista: público si alguno lo es; grupo: no se evalúa."""
    if not src:
        return True
    if src.startswith('grupo') or src.startswith('!'):
        return False
    parts = [x.strip() for x in src.split(',') if x.strip()]
    return any(is_public_ipv4(x.split('/')[0]) for x in parts if re.match(r'^[\d./-]+$', x))


def _role_key(device_id):
    """Rol por nombre: el hostname sin el sufijo numérico final (r232 y r233 -> mismo rol)."""
    return re.sub(r'\d+$', '', device_id)
