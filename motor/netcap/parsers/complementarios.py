# -*- coding: utf-8 -*-
"""Parsers añadidos en la 1.2.0: failover, rutas, transceptores, errores, STP, OSPF y BGP ampliados, pf"""

import collections
import re

from ..util import MONTHS, si_no, to_int
from ..ipv4 import is_ipv4, make_net, mask_to_len
from ..comandos import casa_palabra, resto_tras
from .registro import _p2, command_tokens
from .comunes import route_table_shown
from .enrutamiento import lsdb_header, lsdb_partes


# === FIN DE PARSERS DE PRIORIDAD 2 ===


# =============================================================================
# EVENTOS DE CONEXIÓN DEL FMC (CSV, sección 5.6)
# =============================================================================

# =============================================================================
# v1.2.0: PARSERS QUE FALTABAN (sección 3). validado=no: fixtures sintéticos y formato de documentación.
# =============================================================================

_FO_TIME_RE = re.compile(r'^(\d{1,2}:\d{2}:\d{2})\s+(?:(\S+)\s+)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4})\s*$')
_FO_STATES = ('Not Detected', 'Negotiation', 'Cold Standby', 'Sync Config', 'Sync File System', 'Bulk Sync',
              'Standby Ready', 'Just Active', 'Active Drain', 'Active Applying Config', 'Active Config Applied',
              'Active', 'Failed', 'Disabled', 'Standby Failed', 'App Sync', 'Sync Done')


def _split_fo_states(text):
    """'Standby Ready              Just Active                Motivo' -> (de, a, motivo)."""
    parts = [p for p in re.split(r'\s{2,}', text.strip()) if p]
    if len(parts) >= 3:
        return parts[0], parts[1], ' '.join(parts[2:])
    if len(parts) == 2:
        return parts[0], parts[1], ''
    return '', '', text.strip()


@_p2(('cisco',), 'show:2 failover:1 history:1')
def parse_failover_history(block, dev, ctx):
    """show failover history (ASA/FTD): hora, estado anterior, estado nuevo, motivo."""
    n = 0
    when = ''
    cur = None
    for ln, t in block.lines:
        s = t.strip()
        if not s or s.startswith('=') or s.startswith('From State'):
            continue
        m = _FO_TIME_RE.match(s)
        if m:
            mon = MONTHS.get(m.group(3).lower()[:3], 0)
            when = '%s-%02d-%02d %s%s' % (m.group(5), mon, int(m.group(4)), m.group(1),
                                          (' ' + m.group(2)) if m.group(2) else '')
            cur = None
            continue
        if t[:1].isspace() and cur is not None and len(t) - len(t.lstrip()) > 20:
            cur['reason'] = (cur['reason'] + ' ' + s).strip()  # continuación del motivo
            continue
        frm, to, why = _split_fo_states(s)
        if not frm or not to:
            continue
        cur = {'time': when, 'from_state': frm, 'to_state': to, 'reason': why, 'unit': '', 'ref': block.ref(ln)}
        dev.failover_events.append(cur)
        n += 1
    dev.flags.add('asa_signature')
    if dev.failover_events:
        last = dev.failover_events[-1]
        dev.facts['failover_history_state'] = {'state': 'Active' if last['to_state'].startswith(('Active', 'Just Active'))
                                               else last['to_state'], 'ref': last['ref']}
    return n


@_p2(('cisco',), 'show:2 route:2 summary:1')
def parse_route_summary(block, dev, ctx):
    """show route summary (ASA): redes y subredes por origen de ruta."""
    n = 0
    cols = None
    names = (('Networks', 'networks'), ('Subnets', 'subnets'), ('Replicates', 'replicates'),
             ('Overhead', 'overhead'), ('Memory', 'memory_bytes'))
    for ln, t in block.lines:
        if cols is None:
            if t.strip().startswith('Route Source'):
                cols = [(t.index(h), k) for h, k in names if h in t]
            continue
        toks = [(mm.start(), mm.group(0)) for mm in re.finditer(r'\S+', t)]
        if len(toks) < 2 or not re.match(r'^[a-z][\w-]*$', toks[0][1], re.I) or not toks[1][1].isdigit():
            continue
        rec = {'source': toks[0][1].lower(), 'networks': '', 'subnets': '', 'replicates': '', 'overhead': '',
               'memory_bytes': '', 'routes_csv': '', 'matches': '', 'ref': block.ref(ln)}
        for c, v in toks[1:]:
            k = min(cols, key=lambda x: abs(x[0] - c))[1]
            rec[k] = to_int(v, v)
        dev.route_summary.append(rec)
        n += 1
    return n


@_p2(('cisco',), 'show:2 xlate:1 count:1')
def parse_xlate_count(block, dev, ctx):
    """show xlate count (ASA): traducciones actuales y máximo."""
    for ln, t in block.lines:
        m = re.search(r'(\d+)\s+in use,\s*(\d+)\s+most used', t)
        if m:
            dev.nat_stats.append({'in_use': int(m.group(1)), 'most_used': int(m.group(2)), 'ref': block.ref(ln)})
            dev.flags.add('asa_signature')
            return 1
    return 0


def _is_route_lookup_cmd(tokens, cmd):
    """show ip route [vrf <nombre>] <ip>[/len] (no longer-prefixes; D30: palabras abreviables)."""
    rest = resto_tras(tokens, 'show:2 ip:2 route:1')
    if rest is None:
        return False
    if len(rest) >= 2 and casa_palabra(rest[0], 'vrf'):
        rest = rest[2:]
    return len(rest) >= 1 and bool(re.match(r'^\d+\.\d+\.\d+\.\d+(?:/\d+)?$', rest[0])) and \
        not any(casa_palabra(x, 'longer-prefixes:1') for x in rest[1:])


@_p2(('cisco', 'edgeos'), _is_route_lookup_cmd)
def parse_route_lookup(block, dev, ctx):
    """show ip route <ip>[/len] (IOS, EdgeOS): prefijo resultante, protocolo, AD, métrica, next-hop, interfaz."""
    toks = command_tokens(block.family, block.cmd)
    rest = toks[3:]
    vrf = ''
    if rest[:1] == ['vrf'] and len(rest) >= 2:
        vrf, rest = rest[1], rest[2:]
    query = rest[0] if rest else ''
    cur = None
    rows = []
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^Routing entry for (\d+\.\d+\.\d+\.\d+)/(\d+)', s)
        if m:
            cur = {'query': query, 'vrf': vrf, 'prefix': m.group(1), 'prefix_len': int(m.group(2)), 'protocol': '',
                   'ad': '', 'metric': '', 'next_hop': '', 'interface': '', 'result': 'found',
                   'ref': block.ref(ln)}
            rows.append(cur)
            if block.family == 'cisco':   # 1.8.0 (R-09): dice que la ruta está, nunca que falta
                route_table_shown(dev, block, vrf or 'global', [make_net(m.group(1), int(m.group(2)))], False)
            if block.family == 'cisco':
                dev.flags.add('ios_signature')
            continue
        if re.search(r'% (?:Network|Subnet) not in table|not in table', s):
            rows.append({'query': query, 'vrf': vrf, 'prefix': '', 'prefix_len': '', 'protocol': '', 'ad': '',
                         'metric': '', 'next_hop': '', 'interface': '', 'result': 'not in table', 'ref': block.ref(ln)})
            cur = None
            continue
        if cur is None:
            continue
        m = re.match(r'^Known via "([^"]+)", distance (\d+), metric (\d+)', s)
        if m:
            cur['protocol'], cur['ad'], cur['metric'] = m.group(1), int(m.group(2)), int(m.group(3))
            if block.family == 'cisco':
                dev.flags.add('ios_signature')
            continue
        m = re.match(r'^\*?\s*directly connected, via (\S+)', s)
        if m and not cur['interface']:
            cur['next_hop'], cur['interface'] = 'connected', m.group(1)
            continue
        m = re.match(r'^\*?\s*(\d+\.\d+\.\d+\.\d+)\b', s)
        if m and not cur['next_hop']:
            cur['next_hop'] = m.group(1)
            mv = re.search(r'\bvia (\S+)\s*$', s)
            if mv:
                cur['interface'] = mv.group(1)
            continue
        m = re.search(r'\bvia (\S+)$', s)
        if m and cur['next_hop'] and not cur['interface']:
            cur['interface'] = m.group(1)
    dev.route_lookups.extend(rows)
    return len(rows)


def _num(tok):
    try:
        return float(tok) if '.' in tok else int(tok)
    except ValueError:
        return ''


_XCVR_COLS = ('temperature_c', 'voltage_v', 'current_ma', 'tx_dbm', 'rx_dbm')
_XCVR_UNITS = {('celsius', 'volts', 'dbm', 'dbm'): ('temperature_c', 'voltage_v', 'tx_dbm', 'rx_dbm')}   # Catalyst 4500


@_p2(('cisco',), ['show:2 interfaces:3 transceiver:3', 'show:2 interfaces:3 transceiver:3 detail',
                  'show:2 interfaces:3 <ARG> transceiver:3'])
def parse_transceivers(block, dev, ctx):
    """show interfaces transceiver (IOS/IOS-XE): temperatura, voltaje, corriente, Tx/Rx dBm y alarmas."""
    n = 0
    started = False
    names = _XCVR_COLS
    for ln, t in block.lines:
        s = t.strip()
        if re.match(r'^Port\s+\(', s):   # las unidades dicen qué columnas hay
            names = _XCVR_UNITS.get(tuple(u.lower() for u in re.findall(r'\((\w+)\)', s)), _XCVR_COLS)
            continue
        if re.match(r'^-{5,}', s):
            started = True
            continue
        if not started or not s:
            continue
        toks = s.split()
        if not re.match(r'^[A-Za-z]{2,}[\d/.:]+$', toks[0]):
            continue
        vals = []
        alarms = []
        for tok in toks[1:]:
            if tok in ('++', '+', '-', '--') and vals:
                alarms.append('%s %s' % (names[len(vals) - 1] if len(vals) <= len(names) else '?', tok))
            else:
                vals.append(tok)
        rec = {'port': toks[0], 'alarms': '; '.join(alarms), 'ref': block.ref(ln)}
        for k in _XCVR_COLS:
            i = names.index(k) if k in names else len(vals)
            rec[k] = _num(vals[i]) if i < len(vals) and vals[i] not in ('N/A', 'NA') else ''
        dev.transceivers.append(rec)
        n += 1
    return n


_ERR_COLS = {'align-err': 'align_err', 'fcs-err': 'fcs_err', 'xmit-err': 'xmit_err', 'rcv-err': 'rcv_err',
             'undersize': 'undersize', 'outdiscards': 'out_discards', 'single-col': 'single_col',
             'multi-col': 'multi_col', 'late-col': 'late_col', 'excess-col': 'excess_col',
             'carri-sen': 'carri_sen', 'runts': 'runts', 'giants': 'giants'}


@_p2(('cisco',), ['show:2 interfaces:3 counters:2 errors:1', 'show:2 interfaces:3 <ARG> counters:2 errors:1'])
def parse_interface_errors(block, dev, ctx):
    """show interfaces counters errors (IOS/IOS-XE): contadores de error por puerto (las dos tablas)."""
    cols = None
    by_port = collections.OrderedDict()
    for ln, t in block.lines:
        toks = t.split()
        if not toks:
            continue
        if toks[0] == 'Port' and len(toks) > 1:
            cols = [_ERR_COLS.get(x.lower(), re.sub(r'[^a-z0-9]+', '_', x.lower())) for x in toks[1:]]
            continue
        if cols is None or not re.match(r'^[A-Za-z]{2,}[\d/.:]+$', toks[0]):
            continue
        rec = by_port.get(toks[0])
        if rec is None:
            rec = by_port[toks[0]] = {'port': toks[0], 'ref': block.ref(ln)}
        for c, v in zip(cols, toks[1:]):
            rec[c] = to_int(v, '') if v.isdigit() else v
    dev.interface_errors.extend(by_port.values())
    return len(by_port)


@_p2(('cisco',), ['show:2 spanning-tree:2', 'show:2 spanning-tree:2 vlan <REST>',
                  'show:2 spanning-tree:2 detail'])
def parse_stp(block, dev, ctx):
    """show spanning-tree [vlan <lista>] (IOS/IOS-XE): raíz, bridge local y rol/estado/costo por puerto."""
    cur = None
    section = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^(VLAN\d+|MST\d+)$', s)
        if m:
            cur = {'vlan': str(int(re.sub(r'\D', '', m.group(1)))), 'instance': m.group(1), 'protocol': '',
                   'root_priority': '', 'root_address': '', 'root_cost': '', 'root_port': '', 'bridge_priority': '',
                   'bridge_address': '', 'is_root': 'no', 'ref': block.ref(ln)}
            section = None
            continue
        if cur is None:
            continue
        m = re.match(r'^Spanning tree enabled protocol (\S+)', s)
        if m:
            cur['protocol'] = m.group(1)
            continue
        m = re.match(r'^(Root|Bridge) ID\s+Priority\s+(\d+)', s)
        if m:
            section = m.group(1).lower()
            cur['%s_priority' % section] = int(m.group(2))
            continue
        m = re.match(r'^Address\s+([0-9a-f.:]+)', s, re.I)
        if m and section:
            cur['%s_address' % section] = m.group(1)
            continue
        if s.startswith('This bridge is the root'):
            cur['is_root'] = 'yes'
            continue
        m = re.match(r'^Cost\s+(\d+)', s)
        if m and section == 'root':
            cur['root_cost'] = int(m.group(1))
            continue
        m = re.match(r'^Port\s+\d+\s+\((\S+)\)', s)
        if m and section == 'root':
            cur['root_port'] = m.group(1)
            continue
        # 'BKN*19': el estado de un puerto bloqueado por inconsistencia va pegado al costo
        m = re.match(r'^(\S+)\s+(Root|Desg|Altn|Back|Mstr|Disb|Bkup)\s+([A-Za-z]+\*|\S+(?=\s))\s*(\d+)\s+(\S+)\s*(.*)$',
                     s)
        if m:
            row = dict(cur)
            row.update({'interface': m.group(1), 'role': m.group(2), 'state': m.group(3), 'cost': int(m.group(4)),
                        'prio_nbr': m.group(5), 'type': m.group(6).strip(), 'ref': block.ref(ln)})
            dev.stp.append(row)
            n += 1
    return n


@_p2(('cisco',), 'show:2 ip:2 http:1 server:1 status:1')
def parse_http_server_status(block, dev, ctx):
    """show ip http server status (IOS/IOS-XE): HTTP/HTTPS, puertos, access-class y autenticación."""
    kv = {}
    for ln, t in block.lines:
        m = re.match(r'^\s*(HTTP[^:]*?|Maximum[^:]*?)\s*:\s*(.*?)\s*$', t)
        if m:
            kv.setdefault(m.group(1).lower(), (m.group(2), block.ref(ln)))
    if not kv:
        return 0

    def g(k):
        return kv.get(k, ('', ''))[0]
    ref_ = block.ref()
    dev.cfg['http_status'].append({
        'http': g('http server status'), 'http_port': g('http server port'),
        'https': g('http secure server status'), 'https_port': g('http secure server port'),
        'access_class': g('http server ipv4 access class') or g('http server access class'),
        'auth': g('http server authentication method'), 'ref': ref_})
    dev.flags.add('http_status')
    return 1


# --- OSPF (EdgeOS / IOS) ---------------------------------------------------------

_NXOS_OSPF_HDR_RE = re.compile(r'^Interface\s+ID\s+Area\s+Cost\s+State\s+Neighbors\s+Status')


def _nxos_ospf_brief(block, dev):
    """show ip ospf interface brief de NX-OS: una tabla por proceso y VRF. No dice si la interfaz es pasiva (vacío), así que
    cada fila lleva 'process' para buscarlo en la configuración. Una fila que no se entiende: salida cortada."""
    process = ''
    table = False
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^OSPF Process ID (\S+) VRF \S+', s)
        if m:
            process, table = m.group(1), False
            continue
        if _NXOS_OSPF_HDR_RE.match(s):
            table = True
            continue
        if not table or not s:
            continue
        m = re.match(r'^(\S+)\s+\d+\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\S+)$', s)
        if not m:
            block.truncated = True
            continue
        dev.ospf_interfaces.append({'interface': m.group(1), 'process': process, 'address': '', 'status': m.group(6).lower(),
                                    'area': m.group(2), 'area_type': '', 'network_type': '', 'cost': int(m.group(3)),
                                    'ospf_state': m.group(4), 'passive': '', 'neighbors': int(m.group(5)), 'adjacent': '',
                                    'router_id': '', 'auth': '', 'enabled': 'yes', 'ref': block.ref(ln)})
        n += 1
    return n


@_p2(('edgeos', 'cisco'), ['show:2 ip:2 ospf:1 interface:1', 'show:2 ip:2 ospf:1 interface:1 <ARG>',
                           'show:2 ip:2 ospf:1 interface:1 brief:1 <REST>'])
def parse_ospf_interfaces(block, dev, ctx):
    """show ip ospf interface [brief] (EdgeOS/Quagga, IOS y NX-OS): área, costo, tipo, estado, vecinos, pasiva."""
    if any(_NXOS_OSPF_HDR_RE.match(t.strip()) for _, t in block.lines):
        return _nxos_ospf_brief(block, dev)
    cur = None
    n = 0
    if any(re.match(r'^\s*Interface\s+PID\s+Area\s+IP Address/Mask', t) for _, t in block.lines[:10]):
        for ln, t in block.lines:
            m = re.match(r'^\s*(\S+)\s+(\d+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(\d+)\s+(\S+)\s+(\d+)/(\d+)', t)
            if not m:
                continue
            # La forma breve no dice si es pasiva: vacío. DOWN es una interfaz caída, no una sin vecinos
            dev.ospf_interfaces.append({'interface': m.group(1), 'process': m.group(2), 'address': m.group(4),
                                        'status': 'down' if m.group(6).upper() == 'DOWN' else 'up',
                                        'area': m.group(3), 'area_type': '', 'network_type': '',
                                        'cost': int(m.group(5)), 'ospf_state': m.group(6), 'passive': '',
                                        'neighbors': int(m.group(8)), 'adjacent': int(m.group(7)), 'router_id': '',
                                        'auth': '', 'enabled': 'yes', 'ref': block.ref(ln)})
            n += 1
        return n
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^(\S+(?: \d\S*)?) is (up|down|administratively down), line protocol is (up|down)', t)
        if m:
            cur = {'interface': m.group(1), 'status': '%s/%s' % (m.group(2), m.group(3)), 'address': '',
                   'area': '', 'area_type': '', 'network_type': '', 'cost': '', 'ospf_state': '', 'passive': 'no',
                   'neighbors': '', 'adjacent': '', 'router_id': '', 'auth': '', 'enabled': 'yes', 'ref': block.ref(ln)}
            dev.ospf_interfaces.append(cur)
            n += 1
            continue
        if cur is None:
            continue
        if s.startswith('OSPF not enabled'):
            cur['enabled'] = 'no'
            continue
        m = re.match(r'^Internet Address (\S+),(?:\s*Interface ID \d+,)?\s*Area (\S+?)(?:\s+\[(\w+)\])?(?:,|$)', s)
        if m:
            cur['address'], cur['area'], cur['area_type'] = m.group(1), m.group(2), (m.group(3) or '')
            continue
        m = re.search(r'Router ID (\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['router_id'] = m.group(1)
        m = re.search(r'Network Type (\S+?),\s*Cost:?\s*(\d+)', s)
        if m:
            cur['network_type'], cur['cost'] = m.group(1), int(m.group(2))
            continue
        m = re.search(r'\bState (\S+?)(?:,|$)', s)
        if m and s.startswith('Transmit Delay'):
            cur['ospf_state'] = m.group(1)
            continue
        if 'Passive interface' in s or s.startswith('No Hellos'):
            cur['passive'] = 'yes'
            continue
        m = re.match(r'^Neighbor Count is (\d+), Adjacent neighbor count is (\d+)', s)
        if m:
            cur['neighbors'], cur['adjacent'] = int(m.group(1)), int(m.group(2))
            continue
        if re.match(r'^(Message-digest|Simple password|Cryptographic) authentication', s, re.I):
            cur['auth'] = s.split(',')[0]
    return n


@_p2(('edgeos', 'cisco'), 'show:2 ip:2 ospf:1 border-routers:1')
def parse_ospf_border_routers(block, dev, ctx):
    """show ip ospf border-routers: ABR/ASBR con costo, next-hop, interfaz y área."""
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^([iI])\s+(\d+\.\d+\.\d+\.\d+)\s+\[(\d+)\]\s+via\s+(\S+?),\s*(\S+?),\s*(.+?),\s*Area\s+(\S+)', s)
        if m:
            dev.ospf_border_routers.append({'router_id': m.group(2), 'route_type': 'intra' if m.group(1) == 'i'
                                            else 'inter', 'cost': int(m.group(3)), 'via': m.group(4),
                                            'interface': m.group(5), 'kind': m.group(6).strip(),
                                            'area': m.group(7), 'ref': block.ref(ln)})
            n += 1
            continue
        m = re.match(r'^([iI])\s+(\d+\.\d+\.\d+\.\d+)\s+\[(\d+)\]\s+via\s+(\S+),\s*(\S+),\s*(ABR|ASBR)', s)
        if m:
            dev.ospf_border_routers.append({'router_id': m.group(2), 'route_type': 'intra' if m.group(1) == 'i'
                                            else 'inter', 'cost': int(m.group(3)), 'via': m.group(4).rstrip(','),
                                            'interface': m.group(5), 'kind': m.group(6), 'area': '',
                                            'ref': block.ref(ln)})
            n += 1
    return n


def _is_lsdb_ns_cmd(tokens, cmd):
    p = lsdb_partes(tokens)
    return p is not None and not p[1] and bool(p[2]) and \
        any(casa_palabra(p[2][0], w) for w in ('network:1', 'summary:1', 'asbr-summary:1'))


@_p2(('edgeos', 'cisco'), _is_lsdb_ns_cmd)
def parse_ospf_lsdb_ns(block, dev, ctx):
    """show ip ospf database network|summary|asbr-summary: LSA tipo 2, 3 y 4."""
    area = ''
    cur = None
    n = 0
    lsdb_header(block, dev)   # 1.5.0: RID del equipo que reporta
    for ln, t in block.lines:
        s = t.strip()
        # NX-OS: 'Network Link States', 'Summary Network Link States', 'Summary ASBR Link States'
        m = re.search(r'(Net(?:work)?|Summary ASBR?|Summary|ASBR-Summary) Link States \(Area (\S+?)(?:\s+\[\w+\])?\)',
                      s)
        if m:
            area = m.group(2)
            cur = None
            continue
        m = re.match(r'^LS Type:\s*(Network|Summary|ASBR-Summary)', s, re.I)
        if m:
            kind = m.group(1).lower()
            if kind == 'summary' and re.search(r'AS Boundary Router', s, re.I):
                kind = 'asbr-summary'   # 'Summary Links(AS Boundary Router)': LSA tipo 4
            cur = {'area': area, 'kind': kind, 'lsa_id': '', 'adv_router': '', 'mask_len': '', 'metric': '',
                   'attached': [], 'ref': block.ref(ln)}
            (dev.lsdb_network if kind == 'network' else dev.lsdb_summary).append(cur)
            n += 1
            continue
        if cur is None:
            continue
        m = re.match(r'^Link State ID:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['lsa_id'] = m.group(1)
            continue
        m = re.match(r'^Advertising Router:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['adv_router'] = m.group(1)
            continue
        m = re.match(r'^Network Mask:\s*/?(\S+)', s)
        if m:
            v = m.group(1)
            cur['mask_len'] = int(v) if v.isdigit() else (mask_to_len(v) if is_ipv4(v) else '')
            continue
        m = re.match(r'^Attached Router:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['attached'].append(m.group(1))
            continue
        m = re.search(r'Metric:\s*(\d+)', s)
        if m and cur['kind'] != 'network':
            cur['metric'] = int(m.group(1))
    for r in dev.lsdb_network:
        if isinstance(r.get('attached'), list):
            r['attached_routers'] = ';'.join(r['attached'])
    return n


# --- BGP (tablas) ----------------------------------------------------------------

def _bgp_table_rows(block, query=''):
    """Tabla BGP clásica: posiciones de columnas desde el encabezado; las rutas sin red heredan la anterior."""
    hdr = None
    rows = []
    last_net = ''
    pending_status = ''
    total = None
    for ln, t in block.lines:
        if hdr is None:
            if re.match(r'^\s*Network\s+Next Hop\s+Metric', t):
                hdr = {k: t.index(k) for k in ('Network', 'Next Hop', 'Metric', 'LocPrf', 'Weight', 'Path')
                       if k in t}
            continue
        m = re.match(r'^Total number of prefixes (\d+)', t.strip())
        if m:
            total = int(m.group(1))
            continue
        net_col = hdr.get('Network', 4)
        # Códigos de estado en las columnas anteriores a Network (pueden ir pegados a la red: '*>i10.40.0.0/16'). Con RPKI
        # llevan delante V, I o N; NX-OS agrega el tipo de camino (e, l) y '|' o '&'
        if not t.strip() or not re.match(r'^[*sdhrSi>=mbfxactLVINel|& ]*$', t[:net_col]):
            continue
        status = t[:net_col].strip()
        body = t[net_col:]
        toks = [(mm.start() + net_col, mm.group(0)) for mm in re.finditer(r'\S+', body)]
        if not toks:
            continue
        net = ''
        if re.match(r'^\d+\.\d+\.\d+\.\d+(?:/\d+)?$', toks[0][1]) and toks[0][0] < hdr.get('Next Hop', 20):
            net = toks[0][1]
            toks = toks[1:]
        if net:
            pending_status = status
        else:
            net = last_net
            if not status:
                status = pending_status   # prefijo largo: el estado quedó en la línea de la red
        last_net = net
        if not toks or not is_ipv4(toks[0][1]):
            continue
        pending_status = ''
        nh = toks[0][1]
        # IOS actual escribe la fila corrida respecto al encabezado (la marca de RPKI): lo que se corrió el Next Hop
        shift = toks[0][0] - hdr.get('Next Hop', toks[0][0])
        shift = shift if abs(shift) <= 3 else 0
        rest = [(c - shift, v) for c, v in toks[1:]]
        path_col = hdr.get('Path', 999)
        nums = [(c, v) for c, v in rest if c < path_col - 1]
        path = [v for c, v in rest if c >= path_col - 1]
        vals = {'metric': '', 'locprf': '', 'weight': ''}
        ends = {'metric': hdr.get('Metric', 0) + len('Metric'), 'locprf': hdr.get('LocPrf', 0) + len('LocPrf'),
                'weight': hdr.get('Weight', 0) + len('Weight')}
        for c, v in nums:
            end = c + len(v)
            k = min(ends, key=lambda x: abs(ends[x] - end))
            vals[k] = to_int(v, v)
        origin = path[-1] if path and path[-1] in ('i', 'e', '?') else ''
        aspath = ' '.join(path[:-1] if origin else path)
        rows.append({'query': query, 'prefix': net, 'next_hop': nh, 'metric': vals['metric'],
                     'locprf': vals['locprf'], 'weight': vals['weight'], 'as_path': aspath, 'origin': origin,
                     'status': status, 'best': si_no('>' in status), 'ref': block.ref(ln)})
    return rows, total


def _is_bgp_rib_cmd(tokens, cmd):
    rest = resto_tras(tokens, 'show:2 ip:2 bgp:1')
    return rest is not None and \
        (not rest or (len(rest) == 1 and bool(re.match(r'^\d+\.\d+\.\d+\.\d+(?:/\d+)?$', rest[0]))))


@_p2(('edgeos', 'cisco'), _is_bgp_rib_cmd)
def parse_bgp_rib(block, dev, ctx):
    """show ip bgp y show ip bgp <prefijo> (EdgeOS/IOS): RIB de BGP o el detalle de un prefijo."""
    toks = command_tokens(block.family, block.cmd)
    query = toks[3] if len(toks) > 3 else ''
    rows, _total = _bgp_table_rows(block, query)
    if not rows:
        cur = None
        prefix = ''
        pending_path = ''
        for ln, t in block.lines:
            s = t.strip()
            m = re.match(r'^BGP routing table entry for (\S+)', s)
            if m:
                prefix = m.group(1)
                continue
            if re.search(r'Network not in table', s):
                rows.append({'query': query, 'prefix': '', 'next_hop': '', 'metric': '', 'locprf': '', 'weight': '',
                             'as_path': '', 'origin': '', 'status': 'not in table', 'best': '', 'ref': block.ref(ln)})
                continue
            if not prefix:
                continue
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)(?:\s+\(metric \d+\))?\s+from\s+(\S+)', s)
            if m:
                cur = {'query': query, 'prefix': prefix, 'next_hop': m.group(1), 'metric': '', 'locprf': '',
                       'weight': '', 'as_path': pending_path, 'origin': '', 'status': 'from ' + m.group(2),
                       'best': 'no', 'ref': block.ref(ln)}
                rows.append(cur)
                continue
            m = re.match(r'^Origin (\w+)', s)
            if m and cur is not None:
                cur['origin'] = {'igp': 'i', 'egp': 'e', 'incomplete': '?'}.get(m.group(1).rstrip(',').lower(),
                                                                              m.group(1).rstrip(','))
                mm = re.search(r'metric (\d+)', s)
                if mm:
                    cur['metric'] = int(mm.group(1))
                mm = re.search(r'localpref (\d+)', s)
                if mm:
                    cur['locprf'] = int(mm.group(1))
                cur['best'] = si_no(bool(re.search(r'\bbest\b', s)))
                continue
            if re.match(r'^(?:\d+(?:\s+\d+)*|Local)$', s):
                pending_path = '' if s == 'Local' else s
    dev.bgp_rib.extend(rows)
    return len(rows)


@_p2(('edgeos', 'cisco'), ['show:2 ip:2 bgp:1 neighbors:1 <ARG> advertised-routes',
                           'show:2 bgp:1 neighbors:1 <ARG> advertised-routes'])
def parse_bgp_advertised(block, dev, ctx):
    """show ip bgp neighbors <ip> advertised-routes: prefijos anunciados al vecino."""
    toks = command_tokens(block.family, block.cmd)
    nbr = next((x for x in toks if is_ipv4(x)), '')
    rows, total = _bgp_table_rows(block, '')
    for r in rows:
        r['neighbor'] = nbr
        r.pop('query', None)
    dev.bgp_advertised.extend(rows)
    if total is not None:
        dev.facts.setdefault('bgp_advertised_totals', {})[nbr] = total
    return len(rows)


# --- pfSense ---------------------------------------------------------------------

@_p2(('pfsense',), ['pfctl -s info', 'pfctl -si', 'pfctl -s info -v', 'pfctl -sinfo'])
def parse_pf_info(block, dev, ctx):
    """pfctl -s info: estado, estadísticas por interfaz, tabla de estados (entradas, búsquedas) y contadores."""
    section = ''
    sub = ''
    dual = False
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^Status:\s*(\S+)(?:\s+for\s+(.+?))?\s{2,}', s + '  ')
        if m:
            # C-14: el tiempo activo es un valor propio, no una tasa
            dev.pf_state_stats.append({'section': 'status', 'name': 'status', 'total': m.group(1), 'rate': '',
                                       'ipv6': '', 'ref': block.ref(ln)})
            if m.group(2):
                dev.pf_state_stats.append({'section': 'status', 'name': 'uptime', 'total': m.group(2).strip(),
                                           'rate': '', 'ipv6': '', 'ref': block.ref(ln)})
            n += 1
            continue
        if not t[:1].isspace():
            section = re.sub(r'\s{2,}.*$', '', s).strip().lower().replace(' ', '_')
            dual = bool(re.search(r'\bIPv4\s+IPv6\s*$', s))  # Interface Stats: columnas IPv4 / IPv6
            sub = ''
            continue
        toks = re.split(r'\s{2,}', s)
        if len(toks) == 1:
            sub = toks[0].lower().replace(' ', '_')
            continue
        name = (sub + '.' if sub and t.startswith('    ') else '') + toks[0].lower().replace(' ', '_')
        rate = ''
        ipv6 = ''
        if len(toks) > 2:
            if dual:
                ipv6 = to_int(toks[2], toks[2])
            else:
                mr = re.match(r'^(-?\d+(?:\.\d+)?)(?:/s)?$', toks[2])
                rate = (float(mr.group(1)) if '.' in mr.group(1) else int(mr.group(1))) if mr else ''
        dev.pf_state_stats.append({'section': section, 'name': name, 'total': to_int(toks[1], toks[1]),
                                   'rate': rate, 'ipv6': ipv6, 'ref': block.ref(ln)})
        n += 1
    return n
