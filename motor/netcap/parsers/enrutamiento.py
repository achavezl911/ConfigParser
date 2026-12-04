# -*- coding: utf-8 -*-
"""Prioridad 2: OSPF, protocolos IP y BGP"""

import re

from ..ipv4 import IPV4_FULL_RE, mask_to_len
from .registro import _p2, command_tokens, register
from .comunes import _new_neighbor
from .cisco import parse_bgp_summary
from .redundancia_vecinos import _is_ospf_process_cmd


@_p2(('cisco', 'edgeos', 'hios'), _is_ospf_process_cmd)
def parse_ospf_process(block, dev, ctx):
    """show ip ospf / show ospf: router-id del proceso."""
    n = 0
    for ln, t in block.lines:
        m = re.search(r'Routing Process "?(?:ospf )?([^"\s]+)"? with ID (\d+\.\d+\.\d+\.\d+)', t) or \
            re.search(r'OSPF Routing Process, Router ID:\s*(\d+\.\d+\.\d+\.\d+)', t) or \
            re.search(r'^\s*Router ID[ .:]+(\d+\.\d+\.\d+\.\d+)', t)
        if m:
            rid = m.groups()[-1]
            if not any(e['value'] == rid for e in dev.cfg['ospf_router_id']):
                dev.cfg['ospf_router_id'].append({'value': rid, 'ref': block.ref(ln)})
            n += 1
    return n


def _is_lsdb_cmd(tokens, cmd):
    toks = [t.lower() for t in tokens]
    if toks[:2] == ['show', 'ip']:
        toks = toks[2:]
    elif toks[:1] == ['show']:
        toks = toks[1:]
    else:
        return False
    if not toks or toks[0] != 'ospf':
        return False
    toks = toks[1:]
    if toks and toks[0].isdigit():
        toks = toks[1:]
    if toks[:1] == ['vrf'] and len(toks) > 1:
        toks = toks[2:]
    return len(toks) >= 2 and toks[0] == 'database' and toks[1] in ('router', 'external')


_LSDB_HEADER_RE = re.compile(r'OSPF Router with ID \((\d+\.\d+\.\d+\.\d+)\)(?:\s*\(Process ID ([^\s)]+))?')


def lsdb_header(block, dev):
    """Proceso OSPF de una salida de la LSDB (1.5.0, D29): el del encabezado 'OSPF Router with ID (rid) (Process ID
    n ...)' o el del comando ('show ip ospf 1 database ...'). Guarda el RID del encabezado en
    facts['ospf_lsdb_rids']: es del equipo que reporta y sirve para resolver los extremos de las aristas de la LSDB."""
    toks = [x.lower() for x in command_tokens(block.family, block.cmd)]
    i = toks.index('ospf') if 'ospf' in toks else -1
    process = toks[i + 1] if 0 <= i < len(toks) - 1 and toks[i + 1].isdigit() else ''
    for _ln, t in block.lines:
        m = _LSDB_HEADER_RE.search(t)
        if m:
            dev.facts.setdefault('ospf_lsdb_rids', set()).add(m.group(1))
            process = process or m.group(2) or ''
    return process


def lsdb_seq(value):
    """Secuencia del LSA normalizada ('80000005', '0x80000005' -> '0x80000005') para comparar entre plataformas."""
    v = value.lower()
    v = v[2:] if v.startswith('0x') else v
    return '0x%s' % v.zfill(8) if re.match(r'^[0-9a-f]{1,8}$', v) else value


@_p2(('cisco', 'edgeos', 'hios'), _is_lsdb_cmd)
def parse_ospf_lsdb(block, dev, ctx):
    """show [ip] ospf database router|external [detail]: LSA de router (enlaces) y LSA externas (IOS, ASA/FTD,
    NX-OS, EdgeOS)."""
    area = ''
    kind = None
    lsa = None
    link = None
    ext = None
    n = 0
    process = lsdb_header(block, dev)

    def flush_ext():
        if ext and ext.get('prefix'):
            dev.lsdb_external.append(ext)
            return 1
        return 0

    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.search(r'Router Link States \(Area ([^)]+)\)', s)
        if m:
            n += flush_ext()
            ext = None
            area, kind = m.group(1).strip(), 'router'
            continue
        if re.search(r'(?:Type-5 )?AS External Link States', s):
            n += flush_ext()
            ext = None
            kind = 'external'
            continue
        if s.startswith('LS age:'):
            n += flush_ext()
            age = s[len('LS age:'):].strip()
            lsa = {'area': area, 'lsa_id': '', 'adv_router': '', 'ref': block.ref(ln),
                   'age': int(age) if age.isdigit() else age, 'seq': ''}
            ext = {'prefix': '', 'prefix_len': '', 'adv_router': '', 'metric_type': '', 'metric': '',
                   'forward_address': '', 'tag': '', 'seq': '', 'ref': block.ref(ln)} if kind == 'external' else None
            link = None
            continue
        if lsa is None:
            continue
        m = re.match(r'^LS Seq Number:\s*(\S+)', s)
        if m:
            lsa['seq'] = lsdb_seq(m.group(1))
            if ext is not None:
                ext['seq'] = lsa['seq']
            continue
        # Banderas del LSA de router (v1.2.0): ABR/ASBR para la tabla ospf_routers. IOS, ASA y NX-OS las escriben
        # después del Link State ID ('Area Border Router'; NX-OS: 'Area border router', 'AS border router').
        low = s.lower()
        if kind == 'router' and (re.match(r'^Flags:.*\b(ABR|ASBR)\b', s) or
                                 low in ('area border router', 'as boundary router', 'as border router')):
            fl = lsa.setdefault('flags', set())
            if 'ABR' in s or low == 'area border router':
                fl.add('ABR')
            if 'ASBR' in s or low.startswith('as b'):
                fl.add('ASBR')
            if lsa['lsa_id']:
                dev.facts.setdefault('ospf_flags', {}).setdefault(lsa['lsa_id'], set()).update(fl)
            continue
        m = re.match(r'^Link State ID:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            lsa['lsa_id'] = m.group(1)
            if lsa.get('flags'):
                dev.facts.setdefault('ospf_flags', {}).setdefault(m.group(1), set()).update(lsa['flags'])
            if ext is not None:
                ext['prefix'] = m.group(1)
            continue
        m = re.match(r'^Advertising Router:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            lsa['adv_router'] = m.group(1)
            if ext is not None:
                ext['adv_router'] = m.group(1)
            continue
        if kind == 'router':
            m = re.match(r'^Link connected to:\s*(.+)$', s)
            if m:
                lt = m.group(1).lower()
                ltype = 'transit' if 'transit' in lt else 'stub' if 'stub' in lt else \
                    'point-to-point' if 'point-to-point' in lt or 'another router' in lt else \
                    'virtual' if 'virtual' in lt else lt
                link = {'area': lsa['area'], 'lsa_id': lsa['lsa_id'], 'adv_router': lsa['adv_router'],
                        'link_type': ltype, 'link_id': '', 'link_data': '', 'metric': '', 'process': process,
                        'age': lsa['age'], 'seq': lsa['seq'], 'ref': block.ref(ln)}
                continue
            if link is None:
                continue
            m = re.match(r'^\(Link ID\)[^:]*:\s*(\S+)', s)
            if m:
                link['link_id'] = m.group(1)
                continue
            m = re.match(r'^\(Link Data\)[^:]*:\s*(\S+)', s)
            if m:
                link['link_data'] = m.group(1)
                continue
            m = re.match(r'^TOS\s+0\s+Metrics?:\s*(\d+)', s)   # NX-OS: 'TOS   0 Metric: 40'
            if m:
                link['metric'] = int(m.group(1))
                dev.lsdb_router.append(link)
                link = None
                n += 1
        elif kind == 'external' and ext is not None:
            m = re.match(r'^Network Mask:\s*/?(\S+)', s)
            if m:
                v = m.group(1)
                ext['prefix_len'] = int(v) if v.isdigit() else mask_to_len(v)
                continue
            m = re.match(r'^Metric Type:\s*(\d+)', s)
            if m:
                ext['metric_type'] = 'E%s' % m.group(1)
                continue
            m = re.match(r'^Metric:\s*(\d+)', s)
            if m:
                ext['metric'] = int(m.group(1))
                continue
            m = re.match(r'^Forward Address:\s*(\S+)', s)
            if m:
                ext['forward_address'] = m.group(1)
                continue
            m = re.match(r'^External Route Tag:\s*(\S+)', s)
            if m:
                ext['tag'] = m.group(1)
    n += flush_ext()
    return n


@_p2(('cisco',), ['show:2 ip:2 protocols:4 <REST>'])
def parse_ip_protocols(block, dev, ctx):
    """show ip protocols (IOS): router-id de OSPF."""
    proto = ''
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*Routing Protocol is "(\S+)', t)
        if m:
            proto = m.group(1).lower()
            continue
        m = re.search(r'Router ID (\d+\.\d+\.\d+\.\d+)', t)
        if m and proto == 'ospf':
            if not any(e['value'] == m.group(1) for e in dev.cfg['ospf_router_id']):
                dev.cfg['ospf_router_id'].append({'value': m.group(1), 'ref': block.ref(ln)})
            n += 1
    return n


# --- BGP: resumen de EdgeOS/NX-OS y detalle de vecinos ---------------------------

register(('edgeos',), ['show:2 ip:2 bgp:2 summary:2'], validated=False)(parse_bgp_summary)
register(('cisco',), ['show:2 ip:2 bgp:2 summary:2 vrf <ARG>', 'show:2 ip:2 bgp:2 vpnv4:5 all summary:2',
                      'show:2 bgp:2 ipv4 unicast:3 summary:2 vrf <ARG>'], validated=False)(parse_bgp_summary)


@_p2(('cisco', 'edgeos'), ['show:2 ip:2 bgp:2 neighbors:3', 'show:2 bgp:2 neighbors:3',
                           'show:2 bgp:2 ipv4 unicast:3 neighbors:3', 'show:2 ip:2 bgp:2 neighbors:3 <ARG>',
                           'show:2 bgp:2 neighbors:3 <ARG>'])
def parse_bgp_neighbors_detail(block, dev, ctx):
    """show [ip] bgp neighbors [<ip>] (IOS, ASA/FTD, EdgeOS): estado, AS y router-id de cada vecino."""
    ctoks = [x.lower() for x in command_tokens(block.family, block.cmd)]
    idx = next((i for i, x in enumerate(ctoks) if 'neighbors'.startswith(x) and len(x) >= 3), len(ctoks) - 1)
    rest = ctoks[idx + 1:]
    if rest and not (len(rest) == 1 and IPV4_FULL_RE.match(rest[0])):
        return 0  # 'neighbors X advertised-routes' y similares no son el detalle del vecino
    cur = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^BGP neighbor is (\S+?),(?:.*?)\s+remote AS (\d+)(?:,\s*local AS (\d+))?', s)
        if m and not t[:1].isspace():
            cur = _new_neighbor('bgp', block, ln, neighbor_ip=m.group(1), remote_as=m.group(2), established=False)
            dev.neighbors.append(cur)
            n += 1
            continue
        if cur is None:
            continue
        m = re.search(r'remote router ID (\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['neighbor_id'] = m.group(1)
            continue
        m = re.match(r'^BGP state = (\w+)(?:,\s*up for (\S+))?', s)
        if m:
            cur['state'] = m.group(1)
            cur['uptime'] = m.group(2) or ''
            cur['established'] = m.group(1).lower() == 'established'
            continue
        m = re.match(r'^Connections established (\d+); dropped (\d+)', s)
        if m:
            cur['drops'] = int(m.group(2))
            cur['connections'] = int(m.group(1))
            continue
        m = re.match(r'^Last [Rr]eset:?\s*(.+)$', s)
        if m and not cur.get('last_reset'):
            cur['last_reset'] = m.group(1).strip()
            continue
        m = re.match(r'^Notification Error Message:\s*\(?(.+?)\)?\s*$', s)
        if m and not cur.get('notification'):
            cur['notification'] = m.group(1).strip().rstrip('.')
            continue
        m = re.match(r'^(\d+) accepted prefixes', s) or re.match(r'^Prefixes Current:\s+\d+\s+(\d+)', s)
        if m and cur['prefixes_received'] == '':
            cur['prefixes_received'] = int(m.group(1))
    return n


# --- VPN: pares y estado (nunca llaves) ------------------------------------------

def _vpn(dev, block, ln, peer, kind, state, local='', iface='', remote='', uptime=''):
    dev.vpn.append({'peer': peer, 'local_address': local, 'kind': kind, 'state': state, 'interface': iface,
                    'remote_networks': remote, 'uptime': uptime, 'ref': block.ref(ln)})
