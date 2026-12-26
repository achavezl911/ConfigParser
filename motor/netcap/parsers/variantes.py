# -*- coding: utf-8 -*-
"""Prioridad 2: FTD rutas estáticas, uptime, HiOS y RouterOS adicionales"""

import re

from ..util import norm_space, to_int
from ..ipv4 import is_contiguous_mask, make_net, mask_to_len
from ..modelo import RouteRec
from .registro import _p2, command_tokens
from .comunes import KV_COLON_RE, _new_neighbor
from .cisco import _generic_route_rows, config_exclusions, parse_cisco_running_config
from .routeros import _ros_records, _ros_rows, _ros_table


@_p2(('clish',), ['show:2 network-static-routes:8'])
def parse_ftd_static_routes(block, dev, ctx):
    """show network-static-routes (FTD CLISH): rutas estáticas de la interfaz de gestión."""
    cur = {}
    n = 0

    def flush(ln):
        if cur.get('network') and cur.get('netmask'):
            net = make_net(cur['network'], cur['netmask'])
            if net is not None:
                dev.routes.append(RouteRec(**{'table': 'management', 'code': 'S', 'protocol': 'static',
                                              'prefix': str(net.network_address), 'prefix_len': net.prefixlen,
                                              'next_hop': cur.get('gateway', ''), 'interface': cur.get('interface', ''),
                                              'ad': '', 'metric': '', 'age': '', 'selected': True, 'ecmp_index': 0,
                                              'ref': block.ref(cur.get('ln', ln))}))
                return 1
        return 0

    for ln, t in block.lines:
        m = KV_COLON_RE.match(t)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), m.group(2).strip()
        if k == 'interface' and cur:
            n += flush(ln)
            cur.clear()
        cur.setdefault('ln', ln)
        cur[k] = v
    n += flush(0)
    return n


# --- Tiempos de actividad y rutas genéricas ------------------------------------

@_p2(('edgeos', 'pfsense'), ['show:2 system:1 uptime:1', 'uptime'])
def parse_unix_uptime(block, dev, ctx):
    """uptime / show system uptime (formato Unix)."""
    for ln, t in block.lines:
        m = re.search(r'\bup\s+(.+?),\s+\d+\s+users?', t)
        if m:
            dev.set_fact('uptime', norm_space(m.group(1)))
            return 1
    return 0


@_p2(('hios',), ['show:2 ip:2 route:1 <REST>'])
def parse_hios_routes(block, dev, ctx):
    """show ip route (HiOS): tabla de red, máscara, siguiente salto e interfaz."""
    return _generic_route_rows(block, dev)


# --- RouterOS ------------------------------------------------------------------

@_p2(('routeros',), ['interface print <REST>'])
def parse_ros_interfaces(block, dev, ctx):
    """/interface print (RouterOS): nombre, tipo y banderas R (running) / X (deshabilitada)."""
    n = 0
    table = _ros_table(block)
    if table is None:
        table = [dict(r, NAME=r.get('name', ''), _extra={}) for r in _ros_records(block)]
    for r in table:
        name = (r.get('NAME') or '').split()
        if not name:
            continue
        rec = dev.iface(name[0])
        flags = r['_flags']
        rec['admin'] = 'disabled' if 'X' in flags else 'up'
        rec['oper'] = 'up' if 'R' in flags else ('down' if 'X' not in flags else '')
        rec['refs'].append(block.ref(r['_ln']))
        n += 1
    return n


@_p2(('routeros',), ['interface vlan print <REST>'])
def parse_ros_vlans(block, dev, ctx):
    """/interface vlan print (RouterOS): VLAN e interfaz padre."""
    n = 0
    table = _ros_table(block)
    if table is None:
        table = [dict(r, NAME=r.get('name', ''), **{'VLAN-ID': r.get('vlan-id', ''), 'INTERFACE': r.get('interface', '')})
                 for r in _ros_records(block)]
    for r in table:
        name = (r.get('NAME') or '').split()
        vid = (r.get('VLAN-ID') or '').split()
        if not name or not vid or not vid[0].isdigit():
            continue
        parent = (r.get('INTERFACE') or '').split()
        dev.vlans.append({'vlan': vid[0], 'name': name[0], 'status': 'disabled' if 'X' in r['_flags']
                          else 'active', 'ports': parent[:1], 'ref': block.ref(r['_ln'])})
        dev.iface(name[0])['vlan'] = vid[0]
        n += 1
    return n


@_p2(('routeros',), ['ip neighbor print <REST>'])
def parse_ros_neighbors(block, dev, ctx):
    """/ip neighbor print (RouterOS): vecinos de descubrimiento (MNDP/CDP/LLDP)."""
    n = 0
    recs = _ros_records(block)
    if any('identity' in r for r in recs):
        for r in recs:
            dev.neighbors.append(_new_neighbor('mndp', block, r['_ln'], neighbor_id=r.get('identity', ''),
                                               neighbor_ip=r.get('address', ''), local_interface=r.get('interface', ''),
                                               remote_interface=r.get('interface-name', ''),
                                               remote_name=r.get('identity', ''),
                                               remote_platform=(r.get('platform', '') + ' ' + r.get('board', '')).strip(),
                                               established=True))
            n += 1
        return n
    table = _ros_table(block)
    if table is not None and any('IDENTITY' in r for r in table):
        for r in table:
            ident = (r.get('IDENTITY') or '').split()
            if not ident:
                continue
            dev.neighbors.append(_new_neighbor('mndp', block, r['_ln'], neighbor_id=ident[0],
                                               neighbor_ip=(r.get('ADDRESS') or '').split()[0] if r.get('ADDRESS')
                                               else '', local_interface=(r.get('INTERFACE') or '').strip(),
                                               remote_name=ident[0], remote_platform=(r.get('BOARD') or
                                                                                     r.get('PLATFORM') or '').strip(),
                                               established=True))
            n += 1
        return n
    for ln, t in block.lines:
        m = re.match(r'^\s*\d+\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f:]{17})\s+(\S+)(?:\s+(\S+))?(?:\s+(\S+))?', t)
        if m:
            dev.neighbors.append(_new_neighbor('mndp', block, ln, neighbor_id=m.group(4), neighbor_ip=m.group(2),
                                               local_interface=m.group(1), remote_name=m.group(4),
                                               remote_platform=m.group(6) or '', established=True))
            n += 1
    return n


@_p2(('routeros',), ['routing bgp instance print <REST>'])
def parse_ros_bgp_instance(block, dev, ctx):
    n = 0
    for rec in _ros_records(block):
        if rec.get('as'):
            dev.set_fact('bgp_local_as', rec['as'])
        if rec.get('router-id') and rec['router-id'] != '0.0.0.0':
            dev.set_fact('bgp_router_id', rec['router-id'])
        n += 1
    return n


@_p2(('routeros',), ['routing bgp peer print <REST>', 'routing bgp session print <REST>'])
def parse_ros_bgp_peers(block, dev, ctx):
    """/routing bgp peer print [status] (6.x) / /routing/bgp/session/print (7.x), en tabla o clave=valor."""
    n = 0
    for rec in _ros_rows(block):
        ip = rec.get('remote-address') or rec.get('remote.address', '')
        if not ip:
            continue
        state = rec.get('state', '')
        established = state == 'established' or 'E' in rec['_flags']
        if not state:
            state = 'established' if established else ''
        dev.neighbors.append(_new_neighbor('bgp', block, rec['_ln'], neighbor_ip=ip.split('/')[0],
                                           neighbor_id=rec.get('remote-id') or rec.get('remote.id', ''),
                                           remote_as=rec.get('remote-as') or rec.get('remote.as', ''),
                                           state=state.capitalize() if state else '', uptime=rec.get('uptime', ''),
                                           prefixes_received=to_int(rec.get('prefix-count'), '') if
                                           rec.get('prefix-count') else '', established=established))
        n += 1
    return n


@_p2(('cisco',), ['show:2 running-configuration:15 <REST>'])
def parse_running_configuration(block, dev, ctx):
    """show running-configuration (Dell OS10, ISE): sintaxis tipo IOS sin terminador 'end' obligatorio."""
    visto = block.truncated   # 1.8.0: el corte que ya se vio no lo borra nadie; la falta de 'end', sí
    n = parse_cisco_running_config(block, dev, ctx)
    nonblank = [t for _, t in block.lines if t.strip()]
    if block.truncated and not block.has_filter():
        if not visto and nonblank and nonblank[-1].strip() not in ('end',):
            block.truncated = False  # estas plataformas no siempre imprimen 'end': entera, pero sin cierre a la vista
            if dev.config_blocks:
                dev.config_blocks[-1].update(complete=not block.no_end, truncated=False)
    elif block.has_filter() and dev.config_blocks and dev.config_blocks[-1].get('exclude') is None and \
            nonblank and nonblank[-1].strip() not in ('end',) and \
            not [x for x in command_tokens('cisco', block.cmd)[2:] if x.lower() != 'all']:
        # D26: lo mismo con un filtro de solo exclusión (Dell OS10 '| except ...'): sin 'end', es la configuración
        # filtrada si el patrón no puede haber quitado el terminador
        dev.config_blocks[-1]['exclude'] = config_exclusions(block, 'end')
    return n


@_p2(('hios',), ['show:2 port:1 all:1', 'show:2 port:1 <ARG>'])
def parse_hios_ports(block, dev, ctx):
    """show port all (HiOS): puerto, estado administrativo y enlace."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\d+/\d+)\s+(.*?)\b(enabled|disabled)\b.*?\b(up|down)\b', t, re.I)
        if not m:
            continue
        rec = dev.iface(m.group(1))
        rec['admin'] = 'up' if m.group(3).lower() == 'enabled' else 'down'
        rec['oper'] = m.group(4).lower()
        if m.group(2).strip() and not rec['description']:
            rec['description'] = m.group(2).strip()
        rec['refs'].append(block.ref(ln))
        n += 1
    return n


@_p2(('hios',), ['show:2 ip:2 interface:1 <REST>'])
def parse_hios_ip_interface(block, dev, ctx):
    """show ip interface (HiOS): interfaz de ruteo, IP y máscara."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', t)
        if not m or not is_contiguous_mask(m.group(3)):
            continue
        rec = dev.iface(m.group(1))
        rec['ipv4'], rec['prefix_len'] = m.group(2), mask_to_len(m.group(3))
        rec['refs'].append(block.ref(ln))
        n += 1
    return n
