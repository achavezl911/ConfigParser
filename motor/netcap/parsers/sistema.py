# -*- coding: utf-8 -*-
"""Prioridad 2: NTP, hostname, módulos, pila, redundancia, AireOS, ISE, VRF"""

import collections
import re

from ..comandos import casa_palabra
from ..ipv4 import is_ipv4
from .registro import _p2, command_tokens, register
from .asa_estado import leer_modulos
from .comunes import _kv_dict
from .cisco import (parse_cdp_detail, parse_cisco_routes, parse_inventory, parse_nxos_ip_brief, parse_ospf_neighbors,
                    parse_vrf_other)
from .routeros import _ros_kv
from .hios import _hios_kv
from .vpn import _ntp


def _es_peer_status(block):
    """show ntp peer-status (NX-OS), completo o abreviado (D30)."""
    toks = command_tokens(block.family, block.cmd)
    return len(toks) > 2 and casa_palabra(toks[2], 'peer-status:5')


# Un '*' delante de un servidor que la tabla no lee: un IPv6 (a veces solo en su línea) o cualquier nombre seguido de
# refid y estrato. Las leyendas de las marcas y los mensajes de consola no tienen esa forma.
_NTP_SELECTED_RE = re.compile(r'^\s*\*~?\s*(?:(?=\S*::|(?:[0-9A-Fa-f]+:){7})[0-9A-Fa-f:.]+(?:\s|$)|\S+\s+\S+\s+\d{1,2}\s)')
# Tabla de fuentes de ISE 3 (chrony): '^* 10.0.0.5   3  10   377   512   +123us[ +130us] +/-   25ms'. '^' es un servidor y '=' un
# par; '*' es el elegido. Las filas '#' (reloj local) no son un servidor
_NTP_CHRONY_RE = re.compile(r'^\s*[\^=]([*+\-x?~])\s*(\S+)\s+(\d{1,2})\s+(\d+)\s+([0-7]+)\s+(?:-|\d+[smhdy]?)\s')
_NTP_STATUS_RE = re.compile(r'^\s*Clock is (un)?synchroni[sz]ed(?:,\s*stratum (\d+))?', re.I)


def _ntp_synced(status):
    """True si el estado escrito dice que sincroniza ('synchronized', 'In Sync'); no con 'unsynchronized' ni 'Not Synched'."""
    return bool(re.search(r'\b(?:synchroni[sz]ed|sync(?:h?ed)?)\b', status, re.I)) and \
        not re.search(r'\bnot?\b|\bout of\b', status, re.I)


def _ntp_chrony(dev, block, ln, m, first):
    """Una fila de la tabla de fuentes de ISE 3: manda sobre la de la lista de servidores, que solo trae la dirección."""
    mark, server, stratum, _poll, reach = m.groups()
    old = [r for r in dev.ntp_assoc[first:] if r['server'].lower() == server.lower() and r['synced'] is None]
    if old:
        old[0].update({'stratum': stratum, 'reach': reach, 'status': mark.strip(), 'synced': mark == '*', 'ref': block.ref(ln)})
        return old[0]
    _ntp(dev, block, ln, server, '', stratum, reach, mark.strip(), mark == '*')
    return dev.ntp_assoc[-1]


def _ntp_state(dev, block, synced, rows=(), text=''):
    """1.8.0 (R-09): lo que dice un comando de NTP, con su archivo, para MG-11. No sale de dev.ntp_assoc porque al unir
    archivos pierde las filas repetidas. En una salida truncada o con filtro, sin servidor elegido, no se sabe (None)."""
    partial = bool(rows) and (block.sin_final() or block.has_filter())
    dev.cfg['ntp_state'].append({
        'synced': None if partial and not synced else synced, 'text': text, 'file': block.file,
        'servers': tuple((r['server'], r['stratum'], r['reach'], r['status']) for r in rows), 'ref': block.ref()})


@_p2(('cisco',), ['show:2 ntp:2 status:1'])
def parse_ntp_status(block, dev, ctx):
    """show ntp status (IOS/ASA): si el reloj está sincronizado y su estrato."""
    for ln, t in block.lines:
        m = _NTP_STATUS_RE.match(t)
        if m:
            text = ['unsynchronized'] if m.group(1) else []
            text += ['stratum %s' % m.group(2)] if m.group(2) else []
            _ntp_state(dev, block, not m.group(1) and m.group(2) != '16', text=', '.join(text))
            return 1
    return 0


@_p2(('cisco', 'edgeos'), ['show:2 ntp:2 associations:1 <REST>', 'show:2 ntp:2 peer-status:5', 'show:2 ntp:2',
                           'show:2 ntp:2 peers:1'])
def parse_ntp(block, dev, ctx):
    """show ntp associations (IOS/ASA), show ntp peer-status (NX-OS), show ntp (EdgeOS ntpq -p; ISE)."""
    dev.flags.add('ntp_assoc')
    n = 0
    first = len(dev.ntp_assoc)
    selected = unsynced = False
    ise_sync = ''
    in_ise = False
    peer_status = _es_peer_status(block)
    chrony = []
    ftd = []
    local = False
    for ln, t in block.lines:
        s = t.rstrip()
        m = _NTP_CHRONY_RE.match(s + ' ')
        if m:
            chrony.append(_ntp_chrony(dev, block, ln, m, first))
            continue
        m = re.match(r'^\s*NTP Server\s*:\s*(\S+)$', s)   # FTD: una ficha por servidor
        if m:
            _ntp(dev, block, ln, m.group(1), '', '', '', '', None)
            ftd.append(dev.ntp_assoc[-1])
            continue
        m = re.match(r'^\s*Status\s*:\s*(\S.*)$', s)
        if m and ftd:
            ftd[-1]['status'] = ftd[-1]['status'] or m.group(1)
            continue
        local = local or bool(re.match(r'\s*#\*\s*\S+\s+\d', s))
        selected = selected or bool(_NTP_SELECTED_RE.match(s))
        unsynced = unsynced or bool(re.match(r'\s*unsynchroni[sz]ed\b', s))   # ISE
        m = re.search(r'\bsynchroni[sz]ed to (?:NTP server|local)\s*\(?(\d+\.\d+\.\d+\.\d+)?', s)
        if m:
            ise_sync = m.group(1) or ''
            selected = True
            continue
        if s.strip().startswith('Configured NTP Servers'):
            in_ise = True
            continue
        if in_ise:
            mi = re.match(r'^\s+(\d+\.\d+\.\d+\.\d+|[\w.-]+\.\w+)\s*$', s)
            if mi:
                _ntp(dev, block, ln, mi.group(1), '', '', '', '', None)
                n += 1
                continue
            if s.strip():
                in_ise = False
        m = re.match(r'^\s*([*#+\-x~o.=! ]{0,3})\s*(\d+\.\d+\.\d+\.\d+|[A-Za-z][\w.-]*\.[A-Za-z][\w.-]*)\s+(\S+)\s+(\d+)\s+'
                     r'(?:[a-z]\s+)?(\S+)\s+(\d+)\s+(\d+)', s)
        if m and m.group(3) not in ('refid', 'ref'):
            mark = m.group(1).strip()
            # ntpq/IOS: when poll reach | NX-OS: local st poll reach. Un refid 0.0.0.0 también sale en IOS y ASA
            nx = peer_status
            reach = m.group(7) if not nx else m.group(6)
            _ntp(dev, block, ln, m.group(2), '' if nx else m.group(3), m.group(4), reach, mark,
                 '*' in mark)
            n += 1
    rows = dev.ntp_assoc[first:]
    if chrony:
        # '+' y '-' solo salen junto a un elegido '*'; sin él, o con el reloj local elegido ('#*'), no se sabe
        synced = any(r['synced'] for r in chrony)
        _ntp_state(dev, block, synced or (None if local or any(r['status'] in ('+', '-') for r in chrony) else False), chrony)
        return len(rows)
    if ftd:
        # 'Being Used' es el elegido. Sin ninguno no se sabe: no hay muestra de cómo escribe FTD un servidor caído
        used = any(r['status'].lower() == 'being used' for r in ftd)
        for r in ftd:
            r['synced'] = r['status'].lower() == 'being used' if used else None
        _ntp_state(dev, block, used or None, ftd)
        return len(rows)
    # La lista de servidores de ISE, sola, no dice si sincronizan: synced queda vacío
    known = selected or unsynced or any(r['stratum'] for r in rows)
    for r in rows:
        if r['synced'] is None and known:
            r['synced'] = bool(ise_sync) and r['server'] == ise_sync
    if selected or rows and known:
        _ntp_state(dev, block, selected or any(r['synced'] for r in rows), rows)
    return n


@_p2(('routeros',), ['system ntp client print <REST>'])
def parse_ros_ntp(block, dev, ctx):
    """/system ntp client print (RouterOS): servidores configurados y estado."""
    d = _ros_kv(block)
    dev.flags.add('ntp_assoc')
    servers = []
    for k in ('primary-ntp', 'secondary-ntp', 'servers', 'server-dns-names'):
        if k in d and d[k][0] and d[k][0] != '0.0.0.0':
            servers.extend((x, d[k][1]) for x in d[k][0].split(','))
    status = d.get('status', ('', 0))[0]
    enabled = d.get('enabled', ('yes', 0))[0]
    for srv, ln in servers:
        _ntp(dev, block, ln, srv.strip(), '', '', '', status or ('enabled' if enabled == 'yes' else 'disabled'),
             _ntp_synced(status))
    if servers and (status or enabled != 'yes'):   # RouterOS 6 no muestra el estado
        _ntp_state(dev, block, _ntp_synced(status), dev.ntp_assoc[-len(servers):])
    for srv, ln in servers:
        if enabled == 'yes':
            dev.cfg['ntp_servers'].append({'value': 'ntp client %s' % srv.strip(), 'ref': block.ref(ln)})
    return len(servers)


@_p2(('hios',), ['show:2 time:1'])
def parse_aireos_time(block, dev, ctx):
    """show time (AireOS): tabla de servidores NTP y su estado."""
    dev.flags.add('ntp_assoc')
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\d+)\s+(\d+)\s+(\d+\.\d+\.\d+\.\d+|\S+\.\S+)\s+(.+?)\s{2,}', t)
        if m:
            st = m.group(4).strip()
            _ntp(dev, block, ln, m.group(3), '', '', '', st, _ntp_synced(st))
            n += 1
    rows = dev.ntp_assoc[-n:] if n else []
    if rows and not all(r['status'].upper().startswith('AUTH') for r in rows):   # tabla sin la columna Status
        _ntp_state(dev, block, any(r['synced'] for r in rows), rows)
    return n


# --- Identidad, inventario y alta disponibilidad --------------------------------

@_p2(('cisco',), ['show:2 hostname:2'])
def parse_show_hostname(block, dev, ctx):
    """show hostname (NX-OS)."""
    for ln, t in block.lines:
        if t.strip():
            ctx.set_hostname(t.strip(), 'show hostname')
            dev.set_fact('config_hostname', t.strip())
            return 1
    return 0


_CAT_STACK_RE = re.compile(r'^\s*\*?\s*(\d+)\s+\d+\s+(\S+)\s+(?:(\S+)\s+)?[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\s', re.I)


def _cat_stack(block, dev):
    """show module de una pila Catalyst ('Switch Ports Model Serial No.'): modelo y serie de cada miembro, en la misma unidad
    que show switch y show version. Con otra serie es otro equipo."""
    n = 0
    table = False
    for ln, t in block.lines:
        if re.match(r'^\s*Switch\s+Ports\s+Model\s+Serial No', t):
            table = True
            continue
        m = _CAT_STACK_RE.match(t) if table else None
        if not m:
            continue
        unit, model, serial = 'switch %s' % m.group(1), m.group(2), m.group(3) or ''
        found = [u for u in dev.units if u['unit'] == unit and (not u['serial'] or not serial or u['serial'] == serial)]
        if found:
            found[0]['model'], found[0]['serial'] = found[0]['model'] or model, found[0]['serial'] or serial
        else:   # la misma fuente que show switch: así show version completa esta fila en vez de agregar otra
            dev.units.append({'unit': unit, 'model': model, 'serial': serial, 'ha_role': '', 'ha_state': '',
                              'source': 'show switch', 'ref': block.ref(ln)})
        n += 1
    return n


def _cat_modules(block, dev):
    """show module de un chasis Catalyst ('Mod Ports Card Type Model Serial No.'), por columnas. En un VSS cada chasis trae su
    tabla, y los números de módulo se repiten: el nombre lleva también el del chasis."""
    cols = None
    chassis = ''
    n = 0
    for ln, t in block.lines:
        t = t.expandtabs().rstrip()
        m = re.match(r'^\s*Switch Number:\s*(\d+)', t)
        if m:
            chassis = 'switch %s ' % m.group(1)
        if re.match(r'^\s*Mod\s+Ports\s+Card Type\s+Model\s+Serial No', t):
            cols = (t.index('Card Type'), t.index('Model'), t.index('Serial No'), None)
            continue
        if re.match(r'^\s*Mod\s', t):
            cols = None   # las tablas de abajo repiten 'Mod' con otras columnas
        m = re.match(r'^\s*(\d+)\s+\d+\s', t)
        if cols is None or not m:
            continue
        if all(len(t) <= c or t[c - 1] == ' ' for c in cols[:3]):
            descr, pid, sn = [t[a:b].strip() for a, b in zip(cols, cols[1:])]
        else:   # un valor más ancho que su columna corre a los demás
            descr, pid, sn = (t[m.end():].strip().rsplit(None, 2) + ['', ''])[:3]
        dev.inventory.append({'name': '%smodule %s' % (chassis, m.group(1)), 'descr': descr, 'pid': pid, 'vid': '', 'sn': sn,
                              'card': True, 'ref': block.ref(ln)})   # una tarjeta: su serie no es la del chasis
        n += 1
    return n


@_p2(('cisco',), ['show:2 module:3'])
def parse_show_module(block, dev, ctx):
    """show module (NX-OS, ASA, Catalyst): módulos y series como componentes de inventario; en una pila, sus miembros."""
    cat = _cat_stack(block, dev) or _cat_modules(block, dev)
    if cat:
        return cat
    asa = leer_modulos(block.lines)
    if asa:
        dev.inventory.extend({'name': 'module %s' % x['mod'], 'descr': x['descr'], 'pid': x['pid'], 'vid': '',
                              'sn': x['sn'], 'ref': block.ref(x['linea'])} for x in asa)
        return len(asa)
    mods = collections.OrderedDict()
    cols, tipos = None, False
    for ln, t in block.lines:
        if re.match(r'^\s*Mod\s', t):
            cols, tipos = None, 'Module-Type' in t
        elif tipos and re.match(r'^\s*-+(?:\s+-+){4}\s*$', t):
            cols = [x.span() for x in re.finditer('-+', t)]   # NX-OS: los guiones dan el ancho de cada columna
        num = re.match(r'^\s*(\d+)\s+\d+\s', t)
        if cols and num and all(t[a - 1:a] in ('', ' ') for a, _b in cols[2:]):   # un valor más ancho corre a los demás
            descr, pid = [t[a:b].strip() for a, b in cols[2:4]]
            if re.match(r'^\S+$', pid):
                mods[num.group(1)] = {'name': 'module %s' % num.group(1), 'descr': descr, 'pid': pid, 'vid': '', 'sn': '',
                                      'ref': block.ref(ln)}
                continue
        m = re.match(r'^\s*(\d+)\s+(\d+)\s+(.+?)\s{2,}(\S+)\s+(active|ok|standby|ha-standby|powered-dn|testing|'
                     r'\S+)\s*\*?\s*$', t)
        if m and not re.match(r'^\s*\d+\s+\d+\.\d+', t):
            mods[m.group(1)] = {'name': 'module %s' % m.group(1), 'descr': m.group(3).strip(), 'pid': m.group(4),
                                'vid': '', 'sn': '', 'ref': block.ref(ln)}
            continue
        m = re.match(r'^\s*(\d+)\s+\S+\s+to\s+\S+\s+(\S+)\s*$', t)
        if m and m.group(1) in mods:
            mods[m.group(1)]['sn'] = m.group(2)
    dev.inventory.extend(mods.values())
    return len(mods)


@_p2(('cisco',), ['show:2 switch:2', 'show:2 switch:2 detail:1', 'show:2 chassis:2', 'show:2 chassis:2 detail:1'])
def parse_show_switch(block, dev, ctx):
    """show switch [detail] (stack IOS-XE) / show chassis (WLC 9800): rol y estado por miembro."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\*)?\s*(\d+)\s+(Active|Standby|Member|Master|Slave|Provisioned|Removed)\s+([0-9a-f]{4}\.[0-9a-f]{4}\.'
                     r'[0-9a-f]{4})\s+(\d+)\s+(?:(\S+)\s+)?(\S+)', t, re.I)   # sin versión de hardware si no está
        if not m:
            continue
        unit = 'switch %s' % m.group(2)
        found = [u for u in dev.units if u['unit'] == unit]
        if found:
            found[0]['ha_role'], found[0]['ha_state'] = m.group(3), m.group(7)
        else:
            dev.units.append({'unit': unit, 'model': '', 'serial': '', 'ha_role': m.group(3), 'ha_state': m.group(7),
                              'source': 'show switch', 'ref': block.ref(ln)})
        n += 1
    if n > 1:
        dev.set_fact('ha_mode', 'stack (%d)' % n)
    return n


@_p2(('cisco',), ['show:2 redundancy:2 <REST>'])
def parse_show_redundancy(block, dev, ctx):
    """show redundancy (IOS-XE / WLC 9800): estado del procesador activo y del par."""
    side = None
    n = 0
    states = {}
    for ln, t in block.lines:
        s = t.strip()
        if s.startswith('Current Processor Information'):
            side = 'current'
        elif s.startswith('Peer Processor Information'):
            side = 'peer'
        m = re.match(r'^Redundancy Mode \(Operational\)\s*=\s*(.+)$', s)
        if m:
            dev.set_fact('ha_mode', 'redundancy %s' % m.group(1).strip())
        m = re.match(r'^Current Software state\s*=\s*(.+)$', s)
        if m and side:
            states[side] = (m.group(1).strip(), ln)
    for side, (st, ln) in states.items():
        dev.units.append({'unit': '%s processor' % side, 'model': '', 'serial': '', 'ha_role': side,
                          'ha_state': st, 'source': 'show redundancy', 'ref': block.ref(ln)})
        n += 1
    return n


@_p2(('hios',), ['show:2 redundancy:1 summary:1'])
def parse_aireos_redundancy(block, dev, ctx):
    """show redundancy summary (AireOS)."""
    d = _kv_dict(block, sep=r'\s*=\s*')
    n = 0
    if 'redundancy mode' in d:
        dev.set_fact('ha_mode', d['redundancy mode'][0])
    for key, unit in (('local state', 'local unit'), ('peer state', 'peer unit')):
        if key in d:
            dev.units.append({'unit': unit, 'model': '', 'serial': '', 'ha_role': d.get('unit', ('', 0))[0]
                              if key == 'local state' else '', 'ha_state': d[key][0], 'source': 'show redundancy',
                              'ref': block.ref(d[key][1])})
            n += 1
    return n


@_p2(('hios',), ['show:2 sysinfo:4'])
def parse_aireos_sysinfo(block, dev, ctx):
    """show sysinfo (AireOS): producto, versión, nombre e IP."""
    d = _hios_kv(block)
    if 'product name' in d and 'Controller' in d['product name'][0]:
        ctx.platform('cisco_aireos')
    if 'product version' in d:
        dev.set_fact('sw_version', d['product version'][0])
    if 'system name' in d:
        ctx.set_hostname(d['system name'][0], 'show sysinfo')
        dev.set_fact('config_hostname', d['system name'][0])
    if 'ip address' in d and is_ipv4(d['ip address'][0]):
        dev.set_fact('management_ip', d['ip address'][0])
    if 'system up time' in d:
        dev.set_fact('uptime', d['system up time'][0])
    return len(d)


register(('hios',), ['show:2 inventory:3 <REST>'], validated=False)(parse_inventory)
register(('hios',), ['show:2 cdp:1 neighbors:1 detail:1'], validated=False)(parse_cdp_detail)


@_p2(('hios',), ['show:2 interface:3 summary:1'])
def parse_aireos_interfaces(block, dev, ctx):
    """show interface summary (AireOS): nombre, puerto, VLAN e IP."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^(\S+)\s+(\S+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)', t)
        if m and not t.startswith('Interface'):
            rec = dev.iface(m.group(1))
            rec['ipv4'] = m.group(4)
            rec['vlan'] = m.group(3)
            rec['nameif'] = m.group(1)
            rec['refs'].append(block.ref(ln))
            n += 1
    return n


@_p2(('cisco',), ['show:2 udi:1'])
def parse_ise_udi(block, dev, ctx):
    """show udi (ISE): modelo y serie del appliance."""
    d = _kv_dict(block)
    if 'spid' in d:
        dev.set_fact('model', d['spid'][0])
    if 'serial' in d:
        dev.set_fact('serial', d['serial'][0])
        dev.set_fact('serial_ref', block.ref(d['serial'][1]))
    return len(d)


_p2(('cisco',), ['show:2 vrf:2 <REST>'])(parse_vrf_other)


_p2(('cisco',), ['show:2 ip:2 interface:1 brief:1 vrf all'])(parse_nxos_ip_brief)


register(('cisco',), ['show:2 ip:2 route:1 vrf all'], validated=False)(parse_cisco_routes)
register(('cisco',), ['show:2 ip:2 ospf:1 neighbors:1 <REST>', 'show:2 ospf:1 vrf <ARG> neighbor:1'],
         validated=False)(parse_ospf_neighbors)
