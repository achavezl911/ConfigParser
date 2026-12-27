# -*- coding: utf-8 -*-
"""Prioridad 2, capa 2: VLAN, troncales, interfaces, port-channel, MAC, ARP, SPAN"""

import re

from ..ipv4 import IPV4_FULL_RE, mask_to_len
from ..comandos import casa_palabra, exclusiones, resto_tras
from ..modelo import ArpRec, MacRec, iface_key, oper_class
from .registro import _p2
from .comunes import _cmd_vrf, anotar_oper, iface_shown, interrupted, nombre_iface, norm_oper, port_state, ports_shown
from .routeros import filas_arp, ros_cuadra


# =============================================================================
# PARSERS DE PRIORIDAD 2 (sección 9.2): validado=no
#
# Escritos a partir de la documentación pública de cada fabricante y probados con
# fixtures propios (test_netcap_parser.py). NO están validados con salida real de
# samples/: son tolerantes (si una línea no se reconoce, se ignora) y se marcan
# validado=no en commands.csv y coverage.md.
# =============================================================================

MAC_RE = re.compile(r'(?<![0-9A-Fa-f:.\-])([0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}|'
                    r'[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:.\-])')
IP_IN_TEXT_RE = re.compile(r'(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])')


def _ports_list(text):
    return [p for p in re.split(r'[\s,]+', text or '') if p]


# --- VLAN, troncales, descripciones e interfaces -----------------------------

_VLAN_STATUS = r'(?:active|suspended|inactive|(?:act|sus)/\w+)'
# El nombre puede llevar espacios y hasta la palabra 'active': el estado es el último de la línea, detrás solo hay puertos
_VLAN_ROW_RE = re.compile(r'^\s*\*?\s*(\d{1,4})\s+(\S(?:.*\S)?)\s+(' + _VLAN_STATUS + r')(?:\s+(.*))?$', re.I)
_VLAN_HIOS_RE = re.compile(r'^\s*(\d{1,4})\s+(\S(?:.*\S)?)\s+(default|static|dynamic)(?:\s.*)?$')
# Dell: el estado va antes de la descripción, y delante del número van las marcas de su leyenda [supuesto: solo vi '*']
_VLAN_DELL_RE = re.compile(r'^\s*(?:(?:[*@MRPCIGO]|Vx)\s*){0,3}(\d{1,4})\s+(Active|Inactive)\b\s*(.*)$')
_CONSOLE_RE = re.compile(r'%[A-Z][\w-]*-[0-7]-\w+:')   # un mensaje de la consola en medio de la salida
_VLAN_HEADS = (('ios', re.compile(r'^\s*VLAN\s+Name\s+Status\b', re.I)), ('hios', re.compile(r'^\s*VLAN ID\s+VLAN Name\b', re.I)),
               ('dell', re.compile(r'^\s*NUM\s+Status\s+Description\s+(?=Q\s+Ports\b)', re.I)))


def _dell_vlan_ports(rest):
    """Los puertos de una línea de Dell, con su espacio: 'T Te 1/2,Po 10' -> ['Te 1/2', 'Po 10']; 'Po1(Te 0/46-47)' es uno."""
    return re.findall(r'[^\s,(]+\([^)]*\)|(?:[A-Za-z][A-Za-z-]+ )?[^\s,]*\d[^\s,]*', rest)


@_p2(('cisco', 'hios'), ['show:2 vlan:2 brief:1', 'show:2 vlan:2', 'show:2 vlan:2 id <ARG>'])
def parse_vlan_brief(block, dev, ctx):
    """show vlan [brief] (IOS, NX-OS, Dell OS9/OS10, HiOS): VLAN, nombre, estado y puertos."""
    n = 0
    last = None
    kind, col = '', 0   # el formato, según el encabezado, y la columna Q de Dell
    asked = (resto_tras(block.base_cmd().split(), 'show:2 vlan:2') or [''])[0].lower() == 'id'
    if asked:
        dev.flags.add('vlans_pedidas')   # no es la lista completa; 'vlans_parcial' es de la de RANCID
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        if re.match(r'^\s*(?:VLAN\s+Type|Remote SPAN|Primary\s+Secondary)\b', tt):
            break  # secciones posteriores de 'show vlan' (IOS)
        if _CONSOLE_RE.search(tt):
            continue   # '2026 Dec 14 10:11:12 sw %VLAN-5-...: ... suspended' no es la VLAN 2026
        head = next(((k, h.match(tt)) for k, h in _VLAN_HEADS if h.match(tt)), None)
        if head:
            kind, col, last = head[0], head[1].end(), None
            continue
        m = _VLAN_ROW_RE.match(tt) if kind in ('', 'ios') else None
        m2 = _VLAN_DELL_RE.match(tt) if kind in ('', 'dell') else None
        m3 = _VLAN_HIOS_RE.match(tt) if kind in ('', 'hios') else None
        if m and m2 and m.group(3) != m.group(3).lower():
            m = None   # sin encabezado: IOS y NX-OS escriben el estado en minúsculas
        if m:
            rec = {'vlan': m.group(1), 'name': m.group(2), 'status': m.group(3).lower(),
                   'ports': _ports_list(m.group(4)), 'ref': block.ref(ln)}
        elif m2:
            # Desde la columna Q del encabezado, para no tomar 'SALA 2' de la descripción como un puerto
            cut = col if col and not tt[col - 1:col].strip() else m2.start(3)
            rec = {'vlan': m2.group(1), 'name': '', 'status': m2.group(2).lower(), 'ports': _dell_vlan_ports(tt[cut:]),
                   'description': tt[m2.start(3):cut].strip(), 'ref': block.ref(ln)}
        elif m3:
            rec = {'vlan': m3.group(1), 'name': m3.group(2), 'status': m3.group(3), 'ports': [], 'ref': block.ref(ln)}
        elif re.match(r'^\s{20,}\S', tt):
            if last is not None:
                last['ports'].extend(_dell_vlan_ports(tt) if kind == 'dell' else _ports_list(tt))
            continue
        else:
            if kind and re.match(r'^\s*(?:\W\s*|[A-Z]\w?\s+){0,3}\d{1,4}\s+\S', tt):
                block.truncated, last = True, None   # una VLAN que no se entendió: la lista no está completa
            continue
        if not 1 <= int(rec['vlan']) <= 4094:
            continue
        dev.vlans.append(rec)
        last = rec
        n += 1
    if kind and not n and not asked and not block.has_filter():
        block.truncated = True   # solo el encabezado: un equipo siempre lista al menos la VLAN 1
    return n


_PORT_NAME_RE = re.compile(r'^[A-Za-z][A-Za-z-]*\d[\w/.:-]*$')
_LISTA_SIGUE_RE = re.compile(r'\d[,-]$')


@_p2(('cisco',), ['show:2 interfaces:3 trunk:1 <REST>'])
def parse_interfaces_trunk(block, dev, ctx):
    """show interfaces trunk (IOS) / show interface trunk (NX-OS): puertos troncales y VLAN permitidas."""
    section = None
    n = 0
    cur, lista = None, ''   # el puerto cuya lista puede seguir en la línea de abajo
    for ln, t in block.lines:
        tt = t.expandtabs()
        low = tt.lower()
        if not tt.strip():
            continue
        if low.lstrip().startswith('port') or low.lstrip().startswith('----'):
            if 'allowed on trunk' in low:
                section = 'allowed'
            elif 'allowed and active' in low or 'spanning tree' in low or 'stp forwarding' in low or \
                    'err-disabled' in low:
                section = 'other'
            elif 'mode' in low or 'native' in low or 'status' in low:
                section = 'status'
            block.truncated = block.truncated or bool(_LISTA_SIGUE_RE.search(lista))   # la lista quedó a medias
            cur, lista = None, ''
            continue
        parts = tt.split()
        if section == 'allowed' and re.match(r'^\s+[\d,-]+\s*$', tt):
            if cur is not None and (_LISTA_SIGUE_RE.search(lista) or parts[0][0] in ',-'):
                lista += parts[0]
                cur['vlan'] = 'trunk (allowed %s)' % lista
            else:
                block.truncated = True
            continue
        if len(parts) < 2 or section is None or section == 'other' or not _PORT_NAME_RE.match(parts[0]):
            continue   # sin número no es un puerto: NX-OS escribe el encabezado en dos líneas ('Vlan', 'Channel')
        rec = dev.iface(parts[0])
        if section == 'status':
            rec['vlan'] = rec['vlan'] if str(rec['vlan']).startswith('trunk') else 'trunk'
            rec['refs'].append(block.ref(ln))
            n += 1
        elif section == 'allowed':
            block.truncated = block.truncated or bool(_LISTA_SIGUE_RE.search(lista))
            cur, lista = rec, parts[1]
            rec['vlan'] = 'trunk (allowed %s)' % lista
    block.truncated = block.truncated or bool(_LISTA_SIGUE_RE.search(lista))
    return n


@_p2(('cisco',), ['show:2 interfaces:3 description:3 <REST>'])
def parse_interfaces_description(block, dev, ctx):
    """show interfaces description (IOS) / show interface description (NX-OS)."""
    n = 0
    nxos = None   # NX-OS: las columnas entre el nombre y la descripción; 2 en los puertos y ninguna en mgmt0, Po, Lo y Vlan
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        head = re.match(r'^\s*(?:Port|Interface)\s+(Type\s+Speed\s+)?Description\s*$', tt)
        if head:
            nxos = 2 if head.group(1) else 0
            continue
        m = re.match(r'^(\S+)\s+(admin down|administratively down|up|down|deleted)\s+(up|down)\s*(.*)$', tt)
        if m and nxos is None:
            rec = dev.iface(m.group(1))
            if m.group(4).strip() and not rec['description']:
                rec['description'] = m.group(4).strip()
            rec['admin'] = 'down' if m.group(2).startswith('admin') else (rec['admin'] or 'up')
            anotar_oper(rec, m.group(3), block.ref(ln), apagado=m.group(2).startswith('admin'))
            rec['refs'].append(block.ref(ln))
            n += 1
            continue
        if nxos is not None:
            m = re.match(r'^(\S+)(?:\s+\S+){%d}\s+(\S.*)$' % nxos, tt)
            if m and m.group(2) != '--' and _PORT_NAME_RE.match(m.group(1)):
                rec = dev.iface(m.group(1))
                rec['description'] = rec['description'] or m.group(2)
                rec['refs'].append(block.ref(ln))
                n += 1
    return n


# Subcomandos de 'show interface[s]': una palabra que puede abreviar alguno (desde una letra) no es un nombre de
# interfaz, aunque la abreviatura sea ambigua entre ellos
_IFACE_SUBCOMMANDS = ('status', 'description', 'trunk', 'summary', 'counters', 'transceiver', 'switchport',
                      'capabilities', 'stats', 'ip', 'brief', 'mtu', 'flowcontrol', 'etherchannel', 'accounting',
                      'private-vlan', 'port-channel', 'ipv6')


def _is_iface_detail_cmd(tokens, cmd):
    """show interface[s] [nombre|detail] (no status/description/trunk/counters/...; D30: palabras abreviables)."""
    rest = resto_tras(tokens, 'show:2 interfaces:3')
    if rest is None:
        return False
    # 'show interfaces Te1/1/1 transceiver': el subcomando va después de la interfaz
    return not any(casa_palabra(sub, w + ':1') for sub in rest for w in _IFACE_SUBCOMMANDS)


_RATE_RE = re.compile(r'^(\d+) (second|minute)s? (input|output) rate (\d+) bits/sec\b')


_IFACE_HEAD = r'^([A-Za-z][A-Za-z-]* \d[\d/.:]*|\S+) is '   # Dell y Cisco ISE: 'TenGigabitEthernet 1/5 is up'
_RATE_HEAD_RE = re.compile(_IFACE_HEAD + r'(?:administratively down|up|down|deleted)\b')
_OTHER_HEAD_RE = re.compile(r'^(?:[A-Za-z][A-Za-z-]* )?\S*\d\S* is |\bline protocol is ')


def _rates_shown(block, dev):
    """1.8.0 (R-11): anota las tasas de cada interfaz para analisis.interface_rates. NX-OS da varios intervalos: vale el
    primero. Una tasa es de la interfaz del encabezado anterior solo si no hay señal de que falta otro en medio: uno que no
    se reconoce, o una segunda línea Hardware o de la misma tasa. Con un filtro (| include ...) no se anota ninguna: pudo
    quitar encabezados o tasas sin dejar señal."""
    if block.has_filter():
        return
    name = rate = None
    hardware = False
    for ln, t in block.lines:
        s = t.strip()
        if s.startswith('Description:'):
            continue
        head = _RATE_HEAD_RE.match(t)
        if head or _OTHER_HEAD_RE.search(t):
            name, rate, hardware = head.group(1) if head else None, None, False
            continue
        if re.match(r'^Hardware(?: is(?! not present)|:)', s):   # IOS-XE da las dos si falta el módulo
            name = None if hardware else name
            hardware = True
            continue
        m = _RATE_RE.match(s)
        if not m or name is None:
            continue
        seconds = str(int(m.group(1)) * (60 if m.group(2) == 'minute' else 1))
        way = 'in' if m.group(3) == 'input' else 'out'
        if rate is None:
            rate = {'iface': iface_key(name), 'in': '', 'out': '', 'interval': seconds, 'file': block.file,
                    'start': block.line_start, 'line': ln, 'ref': block.ref(ln)}
            dev.cfg['rates_shown'].append(rate)
        if rate['interval'] == seconds:
            if rate[way]:
                name = None
            else:
                rate[way] = m.group(4)


_STATE_HEAD_RE = re.compile(_IFACE_HEAD + r'(administratively down|up|down)\b[^,]*(?:,\s*line protocol is (up|down))?')


def _states_shown(block, dev):
    """1.8.0 (R-11): anota el estado de cada interfaz para L2-02. 'monitoring' (destino de una sesión) no es una caída."""
    rows, clean, last = [], True, 0
    for ln, t in block.lines:
        m = _STATE_HEAD_RE.match(t)
        if m and re.search(r'\d', m.group(1)):
            word = m.group(3) if m.group(2) == 'up' and m.group(3) else m.group(2)
            rows.append((ln, m.group(1), '' if 'monitoring' in t else port_state(word)))
            last = ln
        elif _OTHER_HEAD_RE.search(t) and not t.strip().startswith('Description:'):
            clean = False
        elif re.match(r'^\s{2,}\d', t):   # los contadores del último puerto
            last = ln
        elif t[:1].strip() and not t.startswith('admin state is '):   # NX-OS; lo demás de un puerto lleva sangría
            clean = False
    ports_shown(dev, block, rows, 'show:2 interfaces:3', clean, last)


# El motivo puede quedar sin su ')': la salida se cortó ahí o la línea se partió en dos
_DETAIL_HEAD_RE = re.compile(_IFACE_HEAD + r'([A-Za-z][^,(]*?)\s*(?:\(([^)]*)(?:\)[^,]*)?)?(?:,\s*line protocol is (up|down)\b.*|,.*)?$')
_DETAIL_STATE_RE = re.compile(r'(?:admin(?:istratively)? down|up|down|deleted|reset|standby mode)\b', re.I)


@_p2(('cisco',), _is_iface_detail_cmd)
def parse_interface_detail(block, dev, ctx):
    """show interface[s] <if> / show interface detail (IOS, NX-OS, ASA/FTD, ISE): estado, IP, descripción y tasas."""
    _rates_shown(block, dev)
    _states_shown(block, dev)
    cur = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        top = not t[:1].isspace()
        m = re.match(r'^Interface (\S+) "([^"]*)", is (admin(?:istratively)? down|up|down)\s*,?\s*'
                     r'line protocol is (up|down)', s)
        if m and top:
            cur = dev.iface(m.group(1))
            if m.group(2):
                cur['nameif'] = cur['nameif'] or m.group(2)
            cur['admin'] = 'down' if m.group(3).startswith('admin') else 'up'
            cur['oper'] = m.group(4)
            iface_shown(dev, block, ln, m.group(1), m.group(2), 'administratively down' if cur['admin'] == 'down' else
                        m.group(3) if m.group(3) != 'up' else m.group(4))
            cur['refs'].append(block.ref(ln))
            n += 1
            continue
        m = _DETAIL_HEAD_RE.match(s) if top else None
        known = _DETAIL_STATE_RE.match(m.group(2)) if m else None
        if m and (known or re.search(r'\d', m.group(1))) and \
                m.group(1) not in ('Hardware', 'Encapsulation', 'Description', 'Internet'):
            cur = dev.iface(m.group(1))
            word, why, proto = (known or m).group(0 if known else 2).lower(), m.group(3) or '', m.group(4)
            # NX-OS: 'Ethernet1/7 is down (Administratively down)'; '(Channel admin down)' no es de este puerto
            cur['admin'] = 'down' if 'admin' in (word[:5], why[:5].lower()) else 'up'
            if 'err-disabled' in (norm_oper(s), oper_class(why)):
                oper = 'err-disabled'
            elif word == 'up':
                oper = proto or 'up'
            else:   # IOS: 'is reset' y 'is standby mode' son caídas; con otra palabra no se sabe, y ST-03 la nombra
                oper = 'down' if proto == 'down' or known else word
            anotar_oper(cur, oper, block.ref(ln), apagado=cur['admin'] == 'down')
            cur['refs'].append(block.ref(ln))
            n += 1
            continue
        if top and cur is not None and re.match(r'^admin state is down\b', s):   # NX-OS, en la segunda línea del puerto
            cur['admin'] = 'down'
            anotar_oper(cur, 'down', block.ref(ln), apagado=True)
            continue
        if top and re.match(r'^[A-Za-z][\w-]*(?: \d+(?:/\d+)*)?$', s) and ' ' in s:
            cur = dev.iface(s)  # ISE: 'GigabitEthernet 0'
            cur['refs'].append(block.ref(ln))
            n += 1
            continue
        m = re.match(r'^([A-Za-z][\w.-]*): (flags=.*)$', s)
        if m and top:   # ISE: 'lo: flags=73<...>' abre otra interfaz; su 127.0.0.1 no es de la anterior
            cur, s = dev.iface(m.group(1)), m.group(2)
            cur['refs'].append(block.ref(ln))
            n += 1
        if cur is None:
            continue
        m = re.match(r'^VLAN identifier (\d+)', s)   # subinterfaz del ASA
        if m:
            cur['vlan'] = cur['vlan'] or m.group(1)
            continue
        m = re.match(r'^(?:Auto-Duplex\()?(Full|Half)[- ]duplex\b', s, re.I)
        if m:
            cur['duplex'] = cur.get('duplex') or m.group(1).lower()
            continue
        m = re.match(r'^Description:\s*(.*)$', s)
        if m:
            cur['description'] = cur['description'] or m.group(1).strip()
            continue
        m = re.match(r'^Internet [Aa]ddress is (\d+\.\d+\.\d+\.\d+)/(\d+)', s)
        if m:
            cur['ipv4'], cur['prefix_len'] = m.group(1), int(m.group(2))
            continue
        m = re.match(r'^Secondary [Aa]ddress (\d+\.\d+\.\d+\.\d+)/(\d+)', s)
        if m:
            cur['secondary'].append('%s/%s' % (m.group(1), m.group(2)))
            continue
        m = re.match(r'^IP address (\d+\.\d+\.\d+\.\d+), subnet mask (\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['ipv4'], cur['prefix_len'] = m.group(1), mask_to_len(m.group(2))
            continue
        m = re.match(r'^inet (?:addr:)?(\d+\.\d+\.\d+\.\d+)\s+(?:netmask|Mask:)\s*(\S+)', s)
        if m:
            cur['ipv4'], cur['prefix_len'] = m.group(1), mask_to_len(m.group(2))
            continue
        m = re.match(r'^flags=\d+<([^>]*)>', s)
        if m:
            fl = m.group(1).split(',')
            cur['admin'] = 'up' if 'UP' in fl else 'down'
            cur['oper'] = 'up' if 'RUNNING' in fl else 'down'
    return n


def _pc_members(text):
    out = []
    for name, flag in re.findall(r'([A-Za-z]*\s?\d+(?:[/:]\d+)*)\s*\((\w+)\)', text or ''):
        out.append('%s(%s)' % (name.replace(' ', ''), flag))
    return out


@_p2(('cisco',), ['show:2 etherchannel:2 summary:1', 'show:2 port-channel:1 summary:1',
                  'show:2 interfaces:3 port-channel:2 brief:1'])
def parse_port_channel(block, dev, ctx):
    """show etherchannel summary (IOS) / show port-channel summary (NX-OS, Dell OS10) /
    show interfaces port-channel brief (Dell OS9)."""
    last = None
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs()
        m = re.match(r'^\s*(\d+)\s+((?:Po|Port-channel|port-channel)\s?\d+)\s*\(([A-Za-z]+)\)\s+(.*)$', tt)
        m9 = re.match(r'^\s*(L\s)?\s*\*?\s*(\d+)\s+(L2L3|L2|L3)\s+(up|down)\s+\S+(?:\s+(.*))?$', tt)
        if m:
            rest = m.group(4).split()
            if rest and rest[0] in ('Eth', 'Ethernet'):
                rest = rest[1:]
            proto = ''
            if rest and '(' not in rest[0]:
                proto = rest[0]
                rest = rest[1:]
            rec = {'port_channel': m.group(2).replace(' ', ''), 'protocol': proto, 'status': m.group(3),
                   'members': _pc_members(' '.join(rest)), 'ref': block.ref(ln)}
        elif m9:
            rec = {'port_channel': 'Port-channel%s' % m9.group(2), 'protocol': 'LACP' if m9.group(1) else m9.group(3),
                   'status': m9.group(4), 'members': _pc_members(m9.group(5)), 'ref': block.ref(ln)}
        else:
            if last is not None and tt[:1].isspace() and re.search(r'\S\s*\(\w+\)', tt):
                last['members'].extend(_pc_members(tt))
            continue
        dev.port_channels.append(rec)
        last = rec
        n += 1
    return n


# --- MAC, ARP y SPAN ------------------------------------------------------------

_MAC_TYPES = ('dynamic', 'static', 'secure', 'learned', 'self', 'permanent', 'igmp', 'system', 'mgmt', 'local',
              'routed', 'sticky', 'management')
_NOT_PORT = ('yes', 'no', '-', 'f', 't', 'n/a', 'na', 'active', 'inactive', 'arpa', 'ether', 'c', 'd', '*', 'r',
             'permanent', 'incomplete', '(incomplete)')


@_p2(('cisco', 'hios', 'edgeos'), ['show:2 mac:3 address-table:1 <REST>', 'show:2 mac-address-table:4 <REST>',
                                   'show:2 mac-addr-table:4 <REST>'])
def parse_mac_table(block, dev, ctx):
    """Tabla MAC (IOS, NX-OS, Dell, HiOS): VLAN, MAC, tipo y puerto."""
    n = 0
    port_col = None
    for ln, t in block.lines:
        mh = re.match(r'(?i)^\s*vlan\s+mac\s+address\s+type\b.*\bprotocols\b.*?\b(ports?)\b', t)
        if mh:
            port_col = mh.start(1)   # Catalyst 4500: columna 'protocols' antes del puerto
            continue
        m = MAC_RE.search(t)
        if not m:
            continue
        if port_col is not None:
            cand = [(mm.start(), mm.group(0)) for mm in re.finditer(r'\S+', t) if mm.end() > port_col - 1]
            if cand and cand[0][0] >= m.end():
                before = t[:m.start()].split()
                vlan = before[-1].lstrip('*+') if before else ''
                typ = next((x for x in t[m.end():cand[0][0]].split() if x.lower() in _MAC_TYPES), '')
                dev.macs.append(MacRec(vlan=vlan if vlan.isdigit() else '', mac=m.group(1).lower(), type=typ.lower(),
                                       port=nombre_iface(['', *(c[1] for c in cand)]), ref=block.ref(ln)))
                n += 1
                continue
        before = t[:m.start()].split()
        after = t[m.end():].split()
        vlan = before[-1].lstrip('*+') if before else ''
        if vlan and not (vlan.isdigit() or vlan.lower() == 'all'):
            vlan = ''
        typ = next((x for x in after if x.lower() in _MAC_TYPES), '')
        port = ''
        for i, x in enumerate(after):
            xl = x.lower()
            if xl in _MAC_TYPES or xl in _NOT_PORT or x.isdigit() or len(x) == 1:
                continue
            port = nombre_iface([''] + after[i:])   # Dell OS9: 'Te 1/7'
            break
        if not port and not vlan:
            continue
        dev.macs.append(MacRec(vlan=vlan, mac=m.group(1).lower(), type=typ.lower(), port=port, ref=block.ref(ln)))
        n += 1
    return n


@_p2(('cisco', 'edgeos', 'pfsense', 'routeros', 'hios'),
     ['show:2 ip:2 arp:1 <REST>', 'show:2 arp:2 <REST>', 'arp -an', 'arp -a', 'ip arp print <REST>'])
def parse_arp(block, dev, ctx):
    """Tabla ARP (IOS, NX-OS, ASA, EdgeOS, pfSense, RouterOS): IP, MAC e interfaz."""
    if block.family == 'routeros':   # el nombre de la interfaz es toda la columna
        rows, n = filas_arp(block)
        for ln, ip, mac, iface in rows:
            if mac:
                dev.arp.append(ArpRec(vrf='', ip=ip, mac=mac, interface=iface, age='', type='', ref=block.ref(ln)))
        ros_cuadra(block)
        if n:
            return n
    vrf = _cmd_vrf(block)
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        mip = IP_IN_TEXT_RE.search(s)
        if not mip:
            continue
        mm = MAC_RE.search(s)
        incomplete = 'incomplete' in s.lower()
        if not mm and not incomplete:
            continue
        toks = s.replace('(', ' ').replace(')', ' ').split()
        ip = mip.group(1)
        mac = mm.group(1).lower() if mm else '(incomplete)'
        iface = ''
        if ' on ' in s:
            iface = s.split(' on ', 1)[1].split()[0]
        elif toks and not IPV4_FULL_RE.match(toks[0]) and toks[0] not in ('Internet', '?') and \
                not toks[0].isdigit() and re.match(r'^[A-Za-z][\w./-]*$', toks[0]) and len(toks) <= 5:
            iface = toks[0]  # ASA: nameif primero
        else:
            after = s[mm.end():].split() if mm else toks[toks.index(ip) + 1:] if ip in toks else []
            for i, x in enumerate(after):
                xl = x.lower()
                if xl in _NOT_PORT or xl in _MAC_TYPES or x.isdigit() or len(x) <= 1 or IPV4_FULL_RE.match(x) or \
                        re.match(r'^0x', x) or re.match(r'^\d+:\d+', x) or xl.startswith('['):
                    continue
                iface = nombre_iface([''] + after[i:])   # Dell OS9: 'Te 1/5'
                break
        age = ''
        if toks and toks[0] == 'Internet' and len(toks) > 2:
            age = toks[2]
        elif incomplete and not mm:
            between = s[mip.end():].split()
            if between and re.match(r'^\d+:\d+:\d+$', between[0]):
                age = between[0]   # NX-OS: entrada INCOMPLETE con edad
        elif mm:
            between = s[mip.end():mm.start()].split()
            after_mac = s[mm.end():].split()
            if between and re.match(r'^(?:\d+:\d+:\d+|\d+|-)$', between[0]):
                age = between[0]   # NX-OS: IP, edad (hh:mm:ss), MAC, interfaz
            elif after_mac and after_mac[-1].isdigit() and iface and toks[0] == iface:
                age = after_mac[-1]   # ASA: nameif, IP, MAC, edad en segundos
        typ = 'permanent' if 'permanent' in s else ('incomplete' if incomplete else '')
        if toks and toks[-1] == 'ARPA' or ' ARPA ' in s:
            typ = 'ARPA'
        dev.arp.append(ArpRec(vrf=vrf, ip=ip, mac=mac, interface=iface, age=age, type=typ, ref=block.ref(ln)))
        n += 1
    return n


SPAN_RANGE_MAX = 64
_PORT_RANGE_RE = re.compile(r'^((?:[A-Za-z][A-Za-z-]*)?(?:\d+/)*)(\d+)-(\d+)$')


def expand_port_range(port):
    """1.8.0 (R-11): 'Gi2/0/19-22' -> los cuatro puertos. Con más de SPAN_RANGE_MAX, o si no es un rango, queda igual."""
    m = _PORT_RANGE_RE.match(port)
    if not m or not m.group(1):
        return [port]
    first, last = int(m.group(2)), int(m.group(3))
    if not 0 <= last - first < SPAN_RANGE_MAX:
        return [port]
    return ['%s%d' % (m.group(1), i) for i in range(first, last + 1)]


def _span_sources(text, direction, kind):
    """[(origen, sentido, clase)] de una lista de orígenes. Solo se expanden los rangos de puertos, no los de VLAN."""
    out = []
    for p in _ports_list(re.sub(r'(?<=\d)\s+-\s+(?=\d)', '-', text)):
        if p.lower() in ('rx', 'tx', 'both', 'none'):
            continue
        for port in expand_port_range(p) if kind == 'interface' else [p]:
            out.append((port, direction, kind if re.search(r'\d', port) else ''))   # 'CPU' no es un puerto
    return out


def config_span(lines):
    """1.8.0 (R-11): {sesión: contenido} de las líneas 'monitor session' de una configuración de IOS o NX-OS, para saber si
    otra captura dice lo mismo: orígenes, si alguno es una VLAN, destinos y filtro."""
    out, cur = {}, None
    for t in lines:
        m = re.match(r'^monitor session (\d+)\b(.*)$', t)
        if m:
            cur = out.setdefault(m.group(1), {'sources': [], 'vlan': False, 'dest': [], 'filter': ''})
        elif not t[:1].isspace():
            cur = None
        if cur is None:
            continue
        text = (m.group(2) if m else t).strip()
        m = re.match(r'^(source|destination) interface (.+)$', text)
        ports = re.sub(r'(?<=\d)\s+-\s+(?=\d)', '-', m.group(2)) if m else ''
        ports = re.match(r'(?:[A-Za-z-]*\d[\d/.:-]*[\s,]*)*', ports).group(0)   # hasta 'rx', 'encapsulation'...
        if m and m.group(1) == 'source':
            way = re.search(r'\b(rx|tx)\s*$', text)
            cur['sources'] += _span_sources(ports, way.group(1) if way else 'both', 'interface')
        elif m:
            cur['dest'] += [p for d in _ports_list(ports) for p in expand_port_range(d)]
        elif re.match(r'^source (?:remote )?vlan ', text):
            cur['vlan'] = True
        elif re.match(r'^filter vlan ', text):
            cur['filter'] += ',' + re.sub(r'\s+', '', text[len('filter vlan '):])
    return out


def _span_source_kind(label):
    """'vlan', 'interface' o '' (dirección IP, id de ERSPAN...) según el rótulo del origen."""
    if re.search(r'\bvlans?\b', label):
        return 'vlan'
    return 'interface' if re.search(r'port|intf|interface|^(?:source|src)s?$', label) else ''


def _span_kind(typ, remote_vlan):
    """'local', 'rspan', 'erspan' o '' según el tipo de la sesión y si nombra una VLAN remota."""
    typ = typ.lower()
    if 'erspan' in typ:
        return 'erspan'
    if remote_vlan or 'rspan' in typ or 'remote' in typ:
        return 'rspan'
    return 'local' if 'local' in typ else ''


def _sessions_shown(block, dev, sessions, last, other):
    """1.8.0 (R-11): anota las sesiones de una salida, con su archivo, para L2-02 y L2-03. whole: están todas (sin
    sesiones, solo si la salida no dice otra cosa). Si la salida se cortó, la última queda sin terminar ('cut')."""
    if exclusiones(block.cmd) not in (None, []):
        return
    cut = block.sin_final() or last < block.paged or interrupted(block)
    said = {}
    for i, c in enumerate(sessions):
        s = said.setdefault(c['session'], {'kinds': [], 'sources': [], 'dest': [], 'filter': '', 'cut': False, 'ref': c['ref']})
        s['kinds'].append('erspan' if c.get('erspan') else _span_kind(c['type'], c['remote_vlan']))
        s['sources'] += c['sources'] + c.get('more', [])   # Dell OS10 da una línea por origen
        s['dest'] += [p for d in c['dest'] for p in expand_port_range(d)]
        s['filter'] = s['filter'] or c['filter']
        s['cut'] = s['cut'] or bool(c.get('unread')) or cut and i == len(sessions) - 1
    rest = resto_tras(block.base_cmd().split(), 'show:2 monitor:3')
    rest = rest[1:] if rest and casa_palabra(rest[0], 'session:1') else rest
    whole = not cut and not any(c.get('unread') for c in sessions) and (not rest or casa_palabra(rest[0], 'all:1')) and bool(sessions or not other)
    if said or whole:
        dev.cfg['span_shown'].append({'sessions': said, 'whole': whole, 'file': block.file, 'start': block.line_start,
                                      'ref': block.ref()})


@_p2(('cisco', 'hios'), ['show:2 monitor:3 session:1 <REST>', 'show:2 monitor:3'])
def parse_span(block, dev, ctx):
    """show monitor session (IOS, NX-OS, Dell, HiOS): sesión, fuente (una por puerto), dirección, destino, clase y filtro."""
    sessions = []
    cur = None
    key = None
    kind = ''
    last, other = 0, False   # 1.8.0 (R-11): última línea entendida y si hay otro texto que «no hay sesiones»
    for ln, t in block.lines:
        s = t.strip()
        if not s or re.match(r'^-{3,}$', s):
            continue
        other = other or not re.match(r'(?i)^(?:%|note:)?\s*no\b.*\b(?:span|monitor|sessions?)\b', s)
        m = re.match(r'^[Ss]ession(?:\s+Number)?[\s.:]*(\d+)\s*$', s)
        if m:
            cur = {'session': m.group(1), 'type': '', 'state': '', 'sources': [], 'dest': [], 'ref': block.ref(ln),
                   'remote_vlan': False, 'filter': ''}
            sessions.append(cur)
            key = None
            last = ln
            continue
        md = re.match(r'^(\d+)\s+(\S+)\s+(\S+)\s+(rx|tx|both)\b.*?\b(true|false)\b', s, re.I)  # Dell OS10
        if md:
            src, dst = md.group(2), md.group(3)
            remote = dst.lower().startswith('vlan')
            sessions.append({'session': md.group(1), 'type': 'local', 'state': 'up' if md.group(5).lower() == 'true'
                             else 'down', 'dest': [] if remote else [dst], 'ref': block.ref(ln), 'filter': '',
                             'sources': _span_sources(src, md.group(4).lower(), 'vlan' if src.lower().startswith('vlan')
                                                      else 'interface'),
                             'remote_vlan': remote, 'erspan': dst.lower() == 'remote-ip'})
            last = ln
            continue
        if cur is None:
            continue
        m = re.match(r'^(.+?)(?:\s*:\s*|\.{2,}\s*)(.*)$', s)
        if not m:
            if not all(re.match(r'^[A-Za-z-]*\d[\d/.:-]*$', p) for p in _ports_list(s)):
                cur['unread'] = True   # otro texto: la sesión pudo quedar sin terminar
                continue
            last = ln
            if key == 'src':   # NX-OS parte las listas largas: solo para L2-02 y L2-03, la tabla queda como estaba
                cur.setdefault('more', []).extend(_span_sources(s, way, kind))
            continue
        k = re.sub(r'\s+', ' ', m.group(1).strip().lower())
        if re.match(r'^[a-z][a-z0-9 /().-]*$', k) and not re.search(r' \d', k):
            last = ln
        else:   # un mensaje de la consola o del cierre de la conexión, no un campo
            cur['unread'] = True
        v = m.group(2).strip()
        k = {'rx only': 'rx', 'tx only': 'tx', 'ingress': 'rx', 'egress': 'tx'}.get(k, k)
        if k == 'type':
            cur['type'] = v
        elif k in ('state', 'status', 'admin state', 'admin mode', 'operational status'):
            cur['state'] = v
        elif k.startswith('source') or k.startswith('src'):
            key = 'src'
            kind = _span_source_kind(k)
            dm = re.search(r'\b(rx|tx|both)\b', k)
            way = dm.group(1) if dm else 'both'
            cur['sources'] += _span_sources(v.replace('Direction', ' '), way, kind)
        elif k.startswith('filter'):
            key = None   # 'Filter Addr Type' de IOS también trae RX Only y Both
            if 'vlan' in k and re.match(r'^\d[\d,\s-]*$', v):
                cur['filter'] = ';'.join(_ports_list(re.sub(r'\s+-\s+', '-', v)))
        elif k.startswith('dest') and 'vlan' in k:
            key = 'dst'   # la VLAN remota de RSPAN no es un puerto de destino
            cur['remote_vlan'] = cur['remote_vlan'] or bool(re.search(r'\d', v))
        elif k.startswith('destination') or k.startswith('dest') or k.startswith('probe port'):
            key = 'dst'
            if v and v.lower() not in ('none', ''):
                cur['dest'].extend(_ports_list(v))
        elif k in ('rx', 'tx', 'both') and key == 'src' and v:
            way = k
            cur['sources'] += _span_sources(v, k, kind)
    _sessions_shown(block, dev, sessions, last, other)
    n = 0
    for c in sessions:
        span_kind = 'erspan' if c.get('erspan') else _span_kind(c['type'], c['remote_vlan'])
        for src, direction, source_kind in c['sources'] or [('', '', '')]:
            dev.span.append({'session': c['session'], 'type': c['type'], 'state': c['state'], 'source': src,
                             'direction': direction, 'destination': ';'.join(c['dest']), 'ref': c['ref'],
                             'span_kind': span_kind, 'source_kind': source_kind, 'vlan_filter': c['filter']})
            n += 1
    return n
