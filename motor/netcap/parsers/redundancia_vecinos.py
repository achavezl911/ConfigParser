# -*- coding: utf-8 -*-
"""Prioridad 2: HSRP, VRRP, EIGRP, vPC, VLT y descubrimiento de vecinos"""

import re

from .registro import _p2
from .comunes import _kv_dict, _new_neighbor
from .conmutacion import IP_IN_TEXT_RE, MAC_RE


# --- Vecinos: HSRP, VRRP, EIGRP, vPC, VLT, descubrimiento -------------------------

@_p2(('cisco',), ['show:2 standby:3 brief:2', 'show:2 hsrp:2 brief:2'])
def parse_hsrp_brief(block, dev, ctx):
    """show standby brief (IOS) / show hsrp brief (NX-OS)."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\S+)\s+(\d+)\s+(\d+)\s+(?:P\s+)?(Active|Standby|Listen|Speak|Init|Learn|Initial)\s+(\S+)\s+'
                     r'(\S+)\s+(\d+\.\d+\.\d+\.\d+)', t, re.I)
        if not m:
            continue
        state = m.group(4).capitalize()
        dev.neighbors.append(_new_neighbor('hsrp', block, ln, neighbor_id='grupo %s' % m.group(2),
                                           neighbor_ip=m.group(7), local_interface=m.group(1), state=state,
                                           remote_name='activo=%s; standby=%s' % (m.group(5), m.group(6)),
                                           established=state in ('Active', 'Standby')))
        n += 1
    return n


@_p2(('cisco', 'edgeos'), ['show:2 vrrp:2 brief:2', 'show:2 vrrp:2', 'show:2 vrrp:2 <REST>'])
def parse_vrrp(block, dev, ctx):
    """show vrrp brief (IOS) / show vrrp (NX-OS, EdgeOS)."""
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(?:(Y)\s+)?(?:(Y)\s+)?(Master|Backup|Init)\s+(\S+)\s+'
                     r'(\d+\.\d+\.\d+\.\d+)', s, re.I)  # IOS
        if m:
            iface, grp, state, vip = m.group(1), m.group(2), m.group(7), m.group(9)
        else:
            m = re.match(r'^(\S+)\s+(\d+)\s+IPV4\s+\d+\s+.*?\b(Master|Backup|Init)\s+(\d+\.\d+\.\d+\.\d+)', s, re.I)
            if m:  # NX-OS
                iface, grp, state, vip = m.group(1), m.group(2), m.group(3), m.group(4)
            else:
                m = re.match(r'^(\S+)\s+(\d+)\s+(MASTER|BACKUP|FAULT|INIT)\b', s)  # EdgeOS
                if not m:
                    continue
                iface, grp, state, vip = m.group(1), m.group(2), m.group(3), ''
        state = state.capitalize()
        dev.neighbors.append(_new_neighbor('vrrp', block, ln, neighbor_id='grupo %s' % grp, neighbor_ip=vip,
                                           local_interface=iface, state=state,
                                           established=state in ('Master', 'Backup')))
        n += 1
    return n


@_p2(('cisco',), ['show:2 ip:2 eigrp:2 neighbors:2 <REST>', 'show:2 eigrp:2 neighbors:2 <REST>'])
def parse_eigrp_neighbors(block, dev, ctx):
    """show ip eigrp neighbors (IOS, NX-OS) / show eigrp neighbors (ASA)."""
    asn = ''
    n = 0
    for ln, t in block.lines:
        m = re.search(r'for AS\((\d+)\)', t)
        if m:
            asn = m.group(1)
            continue
        m = re.match(r'^\s*(\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)', t)
        if not m:
            continue
        dev.neighbors.append(_new_neighbor('eigrp', block, ln, neighbor_ip=m.group(2), local_interface=m.group(3),
                                           uptime=m.group(5), remote_as=asn, state='up', established=True))
        n += 1
    return n


@_p2(('cisco',), ['show:2 vpc:3', 'show:2 vpc:3 brief:2', 'show:2 vpc:3 role:2'])
def parse_vpc(block, dev, ctx):
    """show vpc / show vpc role (NX-OS): dominio, estado del par y rol."""
    d = _kv_dict(block)
    n = 0
    if 'vpc role' in d:
        dev.set_fact('ha_mode', 'vPC %s' % d['vpc role'][0])
    if 'vpc domain id' in d:
        st = d.get('peer status', ('', 0))[0]
        ka = d.get('vpc keep-alive status', ('', 0))[0]
        dev.neighbors.append(_new_neighbor('vpc', block, d['vpc domain id'][1],
                                           neighbor_id='dominio %s' % d['vpc domain id'][0], state=st,
                                           remote_name='keep-alive: %s' % ka if ka else '',
                                           established='formed ok' in st.lower()))
        n += 1
    return n


@_p2(('cisco',), ['show:2 vlt:2 brief:2', 'show:2 vlt:2 <ARG>'])
def parse_vlt(block, dev, ctx):
    """show vlt brief (Dell OS9) / show vlt <id> (Dell OS10): dominio, rol y estado del par."""
    d = _kv_dict(block)
    dom = d.get('domain id', ('', 0))
    if not dom[0]:
        return 0
    st = d.get('vlt peer status', d.get('peer status', ('', 0)))[0]
    if not st:
        for ln, t in block.lines:
            m = re.match(r'^\s*\d+\s+[0-9a-f:.]{11,}\s+(up|down)\b', t, re.I)
            if m:
                st = m.group(1)
    role = d.get('role', ('', 0))[0]
    if role:
        dev.set_fact('ha_mode', 'VLT %s' % role)
    dev.neighbors.append(_new_neighbor('vlt', block, dom[1], neighbor_id='dominio %s' % dom[0], state=st,
                                       remote_name='ICL: %s' % d.get('icl link status', ('', 0))[0]
                                       if 'icl link status' in d else '', established=st.lower() == 'up'))
    return 1


@_p2(('edgeos',), ['show:2 ubnt:2 discover:2 <REST>'])
def parse_ubnt_discover(block, dev, ctx):
    """show ubnt discover (EdgeOS): vecinos de descubrimiento de Ubiquiti."""
    n = 0
    for ln, t in block.lines:
        mm = MAC_RE.search(t)
        mi = IP_IN_TEXT_RE.search(t)
        if not mm or not mi:
            continue
        local = t[:mm.start()].split()
        rest = t[mi.end():].strip()
        mh = re.search(r"'([^']+)'", rest)
        model = rest.split()[0] if rest and not rest.startswith("'") else ''
        dev.neighbors.append(_new_neighbor('ubnt', block, ln, neighbor_id=mh.group(1) if mh else mm.group(1).lower(),
                                           neighbor_ip=mi.group(1), local_interface=local[0] if local else '',
                                           remote_name=mh.group(1) if mh else '', remote_platform=model,
                                           established=True))
        n += 1
    return n


@_p2(('edgeos',), ['show:2 lldp:2 neighbors:3 <REST>'])
def parse_lldpd_neighbors(block, dev, ctx):
    """show lldp neighbors (EdgeOS: formato lldpd o tabla 'Device ID  Local  Proto')."""
    hdr = None
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        if hdr is None and re.match(r'^Device ID\s+Local\s+Proto\b', tt):
            hdr = {k: tt.index(k) for k in ('Local', 'Proto', 'Cap', 'Platform', 'Port ID') if k in tt}
            continue
    if hdr is not None:
        n = 0
        started = False
        for ln, t in block.lines:
            tt = t.expandtabs().rstrip()
            if re.match(r'^Device ID\s+Local', tt):
                started = True
                continue
            if not started or not tt.strip() or re.match(r'^[-\s]+$', tt):
                continue
            name = tt[:hdr['Local']].strip()
            local = tt[hdr['Local']:hdr.get('Proto', len(tt))].strip()
            port = tt[hdr['Port ID']:].strip() if 'Port ID' in hdr and len(tt) > hdr['Port ID'] else ''
            plat = tt[hdr['Platform']:hdr.get('Port ID', len(tt))].strip() if 'Platform' in hdr else ''
            if not name or not local:
                continue
            dev.neighbors.append(_new_neighbor('lldp', block, ln, neighbor_id=name, local_interface=local,
                                               remote_interface=port, remote_name=name, remote_platform=plat,
                                               established=True))
            n += 1
        return n
    recs = []
    cur = None
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^Interface:\s*([^,]+),', s)
        if m:
            cur = {'local': m.group(1).strip(), 'ln': ln}
            recs.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r'^(SysName|MgmtIP|PortID|SysDescr|ChassisID):\s*(.*)$', s)
        if m:
            v = m.group(2).strip()
            if m.group(1) == 'PortID':
                v = v.split(None, 1)[-1]
            if m.group(1) == 'ChassisID':
                v = v.split(None, 1)[-1]
            cur.setdefault(m.group(1), v)
    for c in recs:
        name = c.get('SysName') or c.get('ChassisID', '')
        dev.neighbors.append(_new_neighbor('lldp', block, c['ln'], neighbor_id=name, neighbor_ip=c.get('MgmtIP', ''),
                                           local_interface=c['local'], remote_interface=c.get('PortID', ''),
                                           remote_name=c.get('SysName', ''), remote_platform=c.get('SysDescr', ''),
                                           established=True))
    return len(recs)


def _ios_neighbor_table(block, dev, proto):
    """show cdp neighbors / show lldp neighbors de IOS (tabla por columnas; el Device ID largo va en su línea)."""
    hdr = None
    n = 0
    pending = None
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        if hdr is None:
            if re.match(r'^Device ID\s+Local Intr?f', tt):
                cols = {}
                for name in ('Local Intrfce', 'Local Intf', 'Holdtme', 'Hold-time', 'Capability', 'Platform',
                             'Port ID'):
                    if name in tt:
                        cols[name] = tt.index(name)
                hdr = cols
            continue
        if not tt.strip() or re.match(r'^(?:Total|Capability Codes)', tt.strip()):
            continue
        loc = hdr.get('Local Intrfce', hdr.get('Local Intf'))
        hold = hdr.get('Holdtme', hdr.get('Hold-time'))
        if loc is None or hold is None:
            break
        if len(tt.split()) == 1 and tt[:1].strip():
            pending = (ln, tt.strip())   # Device ID largo: los datos van en la línea siguiente
            continue
        dev_id = tt[:loc].strip() or (pending[1] if pending else '')
        first_ln = pending[0] if (pending and not tt[:loc].strip()) else ln
        pending = None
        local = ' '.join(tt[loc:hold].split())
        port_col = hdr.get('Port ID')
        rport = ' '.join(tt[port_col:].split()) if port_col is not None and len(tt) > port_col else ''
        plat_col = hdr.get('Platform')
        plat = ' '.join(tt[plat_col:port_col].split()) if plat_col is not None and port_col else ''
        if not dev_id or not local:
            continue
        cap_col = hdr.get('Capability')
        cap_end = plat_col if plat_col is not None else port_col
        caps = ' '.join(tt[cap_col:cap_end].split()) if cap_col is not None and cap_end and len(tt) > cap_col else ''
        dev.neighbors.append(_new_neighbor(proto, block, first_ln, neighbor_id=dev_id, local_interface=local.replace(
            ' ', ''), remote_interface=rport, remote_name=dev_id, remote_platform=plat, capabilities=caps,
            established=True))
        n += 1
    return n


@_p2(('cisco',), ['show:2 lldp:2 neighbors:2'])
def parse_lldp_brief_dell(block, dev, ctx):
    """show lldp neighbors (Dell OS9/OS10, tabla con 'Rem Host Name'; IOS 'Device ID  Local Intf')."""
    if any(re.match(r'^Device ID\s+Local Intf', t) for _, t in block.lines[:15]):
        return _ios_neighbor_table(block, dev, 'lldp')
    pos = None
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs()
        if pos is None:
            if 'Loc PortID' in tt and 'Rem Host Name' in tt:
                pos = (tt.index('Rem Host Name'), tt.index('Rem Port Id') if 'Rem Port Id' in tt else None)
            continue
        if not tt.strip() or tt.strip().startswith('-'):
            continue
        local = tt.split()[0]
        host = tt[pos[0]:pos[1]].strip() if pos[1] else tt[pos[0]:].split()[0]
        rport = tt[pos[1]:].split()[0] if pos[1] and len(tt) > pos[1] and tt[pos[1]:].split() else ''
        if not host:
            continue
        dev.neighbors.append(_new_neighbor('lldp', block, ln, neighbor_id=host, local_interface=local,
                                           remote_interface=rport, remote_name=host, established=True))
        n += 1
    return n


@_p2(('cisco',), ['show:2 cdp:2 neighbors:2'])
def parse_cdp_kv_ise(block, dev, ctx):
    """show cdp neighbors (ISE: registros 'CDP Neighbor : X'; IOS: tabla 'Device ID  Local Intrfce')."""
    if any(re.match(r'^Device ID\s+Local Intrfce', t) for _, t in block.lines[:15]):
        return _ios_neighbor_table(block, dev, 'cdp')
    recs = []
    cur = None
    for ln, t in block.lines:
        m = re.match(r'^\s*CDP Neighbor\s*:\s*(\S+)', t)
        if m:
            cur = {'name': m.group(1), 'ln': ln}
            recs.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r'^\s*(Local Interface|Device Type|Port|Address)\s*:\s*(.*)$', t)
        if m:
            cur[m.group(1)] = m.group(2).strip()
    for c in recs:
        dev.neighbors.append(_new_neighbor('cdp', block, c['ln'], neighbor_id=c['name'], neighbor_ip=c.get('Address', ''),
                                           local_interface=c.get('Local Interface', ''),
                                           remote_interface=c.get('Port', ''), remote_name=c['name'],
                                           remote_platform=c.get('Device Type', ''), established=True))
    return len(recs)


# --- OSPF: proceso y LSDB ------------------------------------------------------

def _is_ospf_process_cmd(tokens, cmd):
    toks = [t.lower() for t in tokens]
    if toks[:3] == ['show', 'ip', 'ospf'] and (len(toks) == 3 or (len(toks) == 4 and toks[3].isdigit())):
        return True
    return toks[:2] == ['show', 'ospf'] and (len(toks) == 2 or (len(toks) == 3 and toks[2].isdigit()))
