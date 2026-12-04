# -*- coding: utf-8 -*-
"""Hirschmann HiOS (prioridad 1)"""

import re

from .registro import register
from .comunes import _new_neighbor
from .cisco import ospf_established


# =============================================================================
# PARSERS Hirschmann HiOS (prioridad 1)
# =============================================================================

def _hios_kv(block):
    d = {}
    for ln, t in block.lines:
        m = re.match(r'^\s*(.+?)\.{2,}(.*)$', t)
        if m:
            d.setdefault(m.group(1).strip().lower(), (m.group(2).strip(), ln))
    return d


@register(('hios',), 'show:1 system:1 info:1')
def parse_hios_system_info(block, dev, ctx):
    """show system info: llaves con puntos de relleno."""
    d = _hios_kv(block)
    desc = d.get('system description', ('', 0))[0]
    if 'Hirschmann' in desc or 'HiOS' in desc:
        ctx.platform('hios')
    if 'system name' in d:
        ctx.set_hostname(d['system name'][0], 'show system info')
        dev.set_fact('config_hostname', d['system name'][0])
    if 'device type' in d:
        dev.set_fact('model', d['device type'][0])
    if 'serial number' in d:
        dev.set_fact('serial', d['serial number'][0])
    if 'software release (ram)' in d:
        dev.set_fact('sw_version', d['software release (ram)'][0])
    if 'system uptime' in d:
        dev.set_fact('uptime', d['system uptime'][0])
    return len(d)


@register(('hios',), 'show:1 lldp:1 remote-data:1 <REST>')
def parse_hios_lldp(block, dev, ctx):
    """show lldp remote-data: un registro por 'Remote data,<puerto local> - #N'."""
    recs = []
    cur = None
    for ln, t in block.lines:
        m = re.match(r'^\s*Remote data,\s*(\S+)\s*-\s*#\d+', t)
        if m:
            cur = {'local': m.group(1), 'ln': ln}
            recs.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r'^\s*(.+?)\.{2,}(.*)$', t)
        if m:
            cur.setdefault(m.group(1).strip().lower(), m.group(2).strip())
    n = 0
    for c in recs:
        name = c.get('system name', '') or c.get('chassis id', '')
        if not name:
            continue
        dev.neighbors.append(_new_neighbor('lldp', block, c['ln'], neighbor_id=name,
                                           neighbor_ip=c.get('ipv4 management address', ''),
                                           local_interface=c['local'], remote_interface=c.get('port id', ''),
                                           remote_name=c.get('system name', ''),
                                           remote_platform=c.get('system description', ''), established=True))
        n += 1
    return n


@register(('hios',), 'show:1 ip:2 ospf:1 neighbor:1 brief:1')
def parse_hios_ospf_neighbors(block, dev, ctx):
    """show ip ospf neighbor brief (HiOS)."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(\S+)', t)
        if not m:
            continue
        dev.neighbors.append(_new_neighbor('ospf', block, ln, neighbor_id=m.group(1), neighbor_ip=m.group(3),
                                           local_interface=m.group(4), state=m.group(5),
                                           established=ospf_established(m.group(5))))
        n += 1
    return n
