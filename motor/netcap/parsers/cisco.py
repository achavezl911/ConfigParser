# -*- coding: utf-8 -*-
"""Cisco IOS / IOS-XE / ASA / FTD diagnostic CLI y variantes NX-OS y Dell"""

import collections
import ipaddress
import re

from ..comandos import casa_palabra, exclusiones, patron_exclusion, resto_tras
from ..firmas import es_config_asa
from ..fuentes import FINALES, ISE_RE, config_cerrada
from ..ipv4 import classful_len, is_contiguous_mask, is_ipv4, make_net, mask_to_len
from ..modelo import RouteRec, expand_iface, iface_key
from ..util import _unique, norm_space, normalize_cisco_timestamp, strip_version_zeros
from .acl_cisco import PORT_OPS, _take_port, leer_ace, port_number, sin_alias, tabla_names
from .asa_estado import leer_failover
from .comunes import (IFACE_NAME_RE, RANCID_HEADER_RE, _cmd_vrf, _kv_dict, _new_neighbor, anotar_oper, iface_shown,
                      nombre_iface, norm_oper, port_state, ports_shown, route_table_shown)
from .config_asa import _parse_asa_config
from .config_ios import _parse_ios_config, _parse_rancid_cisco_header, config_iface_vrf, config_syslog_server
from .nat_cisco import leer_nat_detail
from .registro import command_tokens, register


# =============================================================================
# PARSERS CISCO IOS / IOS-XE / ASA / FTD diagnostic CLI (prioridad 1)
# =============================================================================


@register(('cisco',), 'show:2 version:2')
def parse_cisco_show_version(block, dev, ctx):
    """show version: distingue ASA/FTD (lina), IOS/IOS-XE y NX-OS por el contenido."""
    joined = '\n'.join(t for _, t in block.lines)
    if 'Adaptive Security Appliance' in joined:
        return _parse_asa_version(block, dev, ctx, mate=False)
    if 'NX-OS' in joined or 'Nexus Operating System' in joined:
        return _parse_nxos_version(block, dev, ctx)
    if re.search(r'Cisco IOS|IOS-XE|IOSXE|IOS \(tm\)|Cisco Internetwork Operating System', joined):
        return _parse_ios_version(block, dev, ctx)
    return _parse_other_version(block, dev, ctx, joined)


@register(('cisco',), 'failover:2 exec:1 mate show:1 version:1')
def parse_mate_show_version(block, dev, ctx):
    """failover exec mate show version: serie y versión de la otra unidad."""
    return _parse_asa_version(block, dev, ctx, mate=True)


def _parse_asa_version(block, dev, ctx, mate):
    n = 0
    prefix = 'mate_' if mate else ''
    for ln, t in block.lines:
        s = t.strip()
        m = re.search(r'Cisco Adaptive Security Appliance Software Version (\S+)', s)
        if m:
            dev.set_fact(prefix + 'lina_version', m.group(1))
            if not mate:
                ctx.platform('cisco_asa')
            n += 1
            continue
        m = re.match(r'^Hardware:\s+([^,]+)', s)   # en Firepower, el modelo va solo: la memoria está en la línea siguiente
        if m:
            dev.set_fact(prefix + 'hw_model', m.group(1).strip())
            n += 1
            continue
        m = re.match(r'^Serial Number:\s*(\S+)', s)
        if m:
            dev.set_fact(prefix + 'serial', m.group(1))
            n += 1
            continue
        m = re.match(r'^(\S+) up (\d.+?)\s*$', s)
        if m and not mate:
            dev.set_fact('uptime', m.group(2))
            n += 1
            continue
        m = re.match(r'^Configuration last modified by (\S+) at (.+?)\s*$', s)
        if m and not mate:
            dev.set_fact('last_config_change', '%s by %s' % (normalize_cisco_timestamp(m.group(2)), m.group(1)))
            # 1.8.0 (R-10): con su archivo, para saber qué configuración es la más reciente
            dev.cfg['config_modified'].append({'value': m.group(2), 'user': m.group(1), 'file': block.file,
                                               'start': block.line_start, 'ref': block.ref(ln)})
            n += 1
        elif not mate and s.startswith('Configuration has not been modified since last system restart'):
            dev.cfg['config_modified'].append({'value': '', 'user': '', 'file': block.file,
                                               'start': block.line_start, 'ref': block.ref(ln)})
    return n


def _parse_ios_version(block, dev, ctx):
    n = 0
    texts = [t for _, t in block.lines]
    joined = '\n'.join(texts)
    xe = bool(re.search(r'IOS XE|IOSXE|IOS-XE', joined))
    ctx.platform('cisco_iosxe' if xe else 'cisco_ios')
    if re.search(r'\bC9800\b|C9800-', joined):
        ctx.platform('cisco_wlc9800')
    version = None
    current_switch = None
    first_serial = board = None   # board: la de esta salida; en facts queda la primera
    serial_by_switch = {}
    stack_rows = []
    in_table = False
    lic = []
    lic_state = 0   # 1: dentro de 'Technology Package License Information'; 2: ya hubo filas
    for ln, t in block.lines:
        s = t.rstrip()
        m = re.match(r'^Cisco IOS XE Software, Version (\S+)', s)
        if m:
            version = strip_version_zeros(m.group(1).rstrip(','))
            n += 1
            continue
        m = re.match(r'^(?:Cisco IOS Software|IOS \(tm\)).*?Version ([^,\s]+)', s)
        if m:
            if version is None:
                version = strip_version_zeros(m.group(1)) if xe else m.group(1)
            n += 1
            continue
        m = re.match(r'^cisco (\S+) \(.+?\) (?:processor|with \d+K)', s, re.I)
        if m:
            dev.set_fact('model', m.group(1))
            n += 1
            continue
        m = re.match(r'^\s*Model [Nn]umber\s*:\s*(\S+)', s)
        if m:
            dev.set_fact('model_number', m.group(1))
            continue
        m = re.match(r'^(\S+) uptime is (.+)$', s)
        if m:
            dev.set_fact('uptime', m.group(2).strip())
            hint = getattr(ctx, 'set_hostname_if_unknown', None)   # 1.6.0 (D24): show tech sin prompt
            if hint is not None:
                hint(m.group(1), 'show version')
            continue
        m = re.match(r'^Last reload reason:\s*(.+)$', s)
        if m:
            dev.set_fact('last_reload_reason', m.group(1).strip(), override=True)
            continue
        m = re.match(r'^Last reset from (.+)$', s)
        if m:
            dev.set_fact('last_reload_reason', m.group(1).strip())
            continue
        m = re.match(r'^System returned to ROM by (.+?)(?:\s+at\s+.*)?$', s)
        if m:
            dev.set_fact('rom_return', m.group(1).strip())
            continue
        m = re.match(r'^Processor board ID (\S+)', s)
        if m:
            board = m.group(1)
            dev.set_fact('board_id', board)
            continue
        m = re.match(r'^(BOOTLDR|ROM):\s*(.+)$', s)
        if m:
            mv = re.search(r'Version\s+([^,\s]+)', m.group(2))
            val = mv.group(1) if mv else m.group(2).strip()
            if m.group(1) == 'BOOTLDR' or mv or 'rom_version' not in dev.facts:
                dev.set_fact('rom_version', val, override=True)
            continue
        m = re.match(r'^System image file is "?([^"]+)"?', s)
        if m:
            dev.set_fact('image_file', m.group(1).strip())
            continue
        m = re.match(r'^Configuration register is (.+)$', s)
        if m:
            dev.set_fact('config_register', m.group(1).strip())
            continue
        m = re.match(r'^(?:License (?:Level|Type)|Smart Licensing Status):\s*(.+)$', s)
        if m:
            lic.append(' '.join(s.split()))
            continue
        if re.match(r'^Technology Package License Information', s):
            lic_state = 1
            continue
        if lic_state:
            st = s.strip()
            if not st or re.match(r'^-{5,}$', st):
                if lic_state == 2:
                    lic_state = 0
                continue
            if re.match(r'^(?:Technology|Current|Module)\b', st, re.I):
                continue
            lic.append(' '.join(st.split()))
            lic_state = 2
            continue
        m = re.match(r'^Switch\s+0*(\d+)\s*$', s)
        if m:
            current_switch = int(m.group(1))
            in_table = False
            continue
        m = re.match(r'^\s*System [Ss]erial [Nn]umber\s*:\s*(\S+)', s)
        if m:
            if current_switch is None:
                first_serial = m.group(1)
            else:
                serial_by_switch[current_switch] = m.group(1)
            n += 1
            continue
        if re.match(r'^Switch\s+Ports\s+Model', s):
            in_table = True
            continue
        if in_table:
            m = re.match(r'^\s*(\*)?\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)', s)
            if m:
                stack_rows.append((int(m.group(2)), m.group(4), m.group(5), bool(m.group(1))))
            elif s.strip() and not s.strip().startswith('-'):
                in_table = False
    if version:
        dev.set_fact('sw_version', version)
    if 'last_reload_reason' not in dev.facts and dev.facts.get('rom_return'):
        dev.set_fact('last_reload_reason', dev.facts['rom_return'])
    star = None
    for num, model, _ver, is_star in stack_rows:
        if is_star:
            star = num
    if first_serial:
        serial_by_switch.setdefault(star if star is not None else 1, first_serial)
    if stack_rows:
        for num, model, _ver, is_star in sorted(stack_rows):
            _stack_unit(dev, 'switch %d' % num, model, serial_by_switch.get(num, ''), block.ref())
        if len(stack_rows) > 1:
            dev.set_fact('ha_mode', 'stack (%d)' % len(stack_rows))
    elif first_serial or dev.facts.get('board_id'):
        dev.units.append({'unit': 'chassis', 'model': dev.facts.get('model', ''),
                          'serial': first_serial or board or dev.facts.get('board_id', ''), 'ha_role': '', 'ha_state': '',
                          'source': 'show version', 'ref': block.ref()})
    if lic:
        dev.set_fact('license', '; '.join(_unique(lic)))
    return n


def _stack_unit(dev, unit, model, serial, ref_):
    """Miembro de una pila según show version. Si 'show switch' ya lo puso, se completa esa fila, que queda igual que si las
    salidas vinieran al revés. Con otra serie es otro equipo, y si solo lo dice el respaldo RANCID, lo une finalize_device."""
    for u in dev.units:
        if u['unit'] == unit and u.get('source') in ('show switch', 'show version') and \
                all(not old or not new or old == new for old, new in ((u['serial'], serial), (u['model'], model))):
            u.update(model=u['model'] or model, serial=u['serial'] or serial)
            if u['source'] == 'show switch':
                u.update(source='show version', ref=ref_)
            return
    dev.units.append({'unit': unit, 'model': model, 'serial': serial, 'ha_role': '', 'ha_state': '',
                      'source': 'show version', 'ref': ref_})


def _parse_nxos_version(block, dev, ctx):
    """NX-OS show version (prioridad 2, validado=no)."""
    ctx.platform('cisco_nxos')
    n, board = 0, None
    after_reset = False
    for ln, t in block.lines:
        s = t.strip()
        if after_reset:
            after_reset = False
            mr = re.match(r'^Reason:\s*(.+)$', s)
            if mr:
                dev.set_fact('last_reload_reason', mr.group(1).strip())
                continue
        if re.match(r'^Last reset\b', s) and 'Reason:' not in s:
            after_reset = True
        m = re.match(r'^(?:NXOS|system):\s+version\s+(\S+)', s)
        if m:
            dev.set_fact('sw_version', m.group(1))
            n += 1
        m = re.match(r'^cisco (Nexus\s?\S+.*?) [Cc]hassis', s)
        if m:
            dev.set_fact('model', m.group(1))
        m = re.match(r'^Processor Board ID (\S+)', s)
        if m:
            board = m.group(1)
            dev.set_fact('board_id', board)
        m = re.match(r'^Device name:\s*(\S+)', s)
        if m:
            ctx.set_hostname(m.group(1), 'show version')
        m = re.match(r'^Kernel uptime is (.+)$', s)
        if m:
            dev.set_fact('uptime', m.group(1))
        m = re.match(r'^Last reset.*Reason:\s*(.+)$', s)
        if m:
            dev.set_fact('last_reload_reason', m.group(1))
    chassis = [u.get('serial') for u in dev.units if u.get('unit') == 'chassis']
    if board and board not in chassis or dev.facts.get('board_id') and not chassis:
        dev.units.append({'unit': 'chassis', 'model': dev.facts.get('model', ''), 'serial': board or dev.facts['board_id'],
                          'ha_role': '', 'ha_state': '', 'source': 'show version', 'ref': block.ref()})
    return n


def _parse_other_version(block, dev, ctx, joined):
    """Firmas de otras plataformas en show version (prioridad 2, solo identificación)."""
    if re.search(r'Dell (?:EMC )?Networking OS10|OS10 Enterprise', joined):
        ctx.platform('dell_os10')
        return _dell_kv_identity(block, dev, ctx)
    if re.search(r'Dell (?:EMC )?Networking OS|Dell Force10|FTOS|Dell Application Software', joined):
        ctx.platform('dell_os9')
        return _dell_kv_identity(block, dev, ctx)
    if 'Cisco Identity Services Engine' in joined:
        ctx.platform('cisco_ise')
        m = re.search(r'Cisco Identity Services Engine\s*\n-*\s*\n?\s*Version\s*:\s*(\S+)', joined)
        if m:
            dev.set_fact('sw_version', m.group(1))
            return 1
    m = re.search(r'(?:Version|version)\s*:?\s*(\d+\.\d+\S*)', joined)
    if m:
        dev.set_fact('sw_version', m.group(1))
    return 0


_INVENTORY_NAME_RE = re.compile(r'^\s*NAME:\s*(?:"([^"]*)"|(.*?))\s*,\s*DESCR:\s*(?:"([^"]*)"|(.*?)\s*$)', re.I)


@register(('cisco',), ['show:2 inventory:3 <REST>', 'failover:2 exec:1 mate show:1 inventory:1 <REST>'])
def parse_inventory(block, dev, ctx):
    """show inventory: NAME/DESCR/PID/VID/SN (sin distinguir mayúsculas). NX-OS escribe los transceptores sin comillas."""
    toks = command_tokens('cisco', block.cmd)
    if toks and casa_palabra(toks[0], 'failover:2'):
        return 0   # inventario de la otra unidad: no es el del equipo
    cur = None
    n = 0
    for ln, t in block.lines:
        m = _INVENTORY_NAME_RE.match(t)
        if m:
            cur = {'name': m.group(1) or m.group(2) or '', 'descr': m.group(3) or m.group(4) or '', 'pid': '', 'vid': '',
                   'sn': '', 'ref': block.ref(ln)}
            dev.inventory.append(cur)
            n += 1
            continue
        m = re.match(r'^\s*PID:\s*(.*?)\s*,\s*VID:\s*(.*?)\s*,\s*SN:\s*(.*?)\s*$', t, re.I)
        if m and cur is not None:
            cur['pid'], cur['vid'], cur['sn'] = m.group(1), m.group(2), m.group(3)
        if m or re.match(r'^\s*NAME:', t, re.I):
            cur = None   # cada PID es de la pieza que tiene encima, no de una anterior
    if n == 0:
        return _dell_kv_identity(block, dev, ctx)  # Dell OS9/OS10 'Clave : valor' (validado=no)
    return n


@register(('cisco',), 'show:2 failover:1')
def parse_asa_failover(block, dev, ctx):
    """show failover: estado, rol y estado de cada unidad, series Ours/Mate, IPs por unidad."""
    return leer_failover(block, dev, ctx)


@register(('cisco',), 'show:2 nameif:3')
def parse_asa_nameif(block, dev, ctx):
    """show nameif: interfaz, nameif y nivel de seguridad."""
    n = 0
    for ln, t in block.lines:
        parts = t.expandtabs().split()
        if len(parts) < 3 or parts[0].lower() == 'interface':
            continue
        if parts[-1].isdigit():
            rec = dev.iface(parts[0])
            rec['nameif'] = parts[1]
            rec['security_level'] = parts[-1]
            iface_shown(dev, block, ln, parts[0], nameif=parts[1])
            rec['refs'].append(block.ref(ln))
            n += 1
    return n


IP_BRIEF_RE = re.compile(r'^(?P<if>[A-Za-z][A-Za-z-]* \d[\d/.:]*|\S+)\s+(?P<ip>\S+)\s+(?P<ok>YES|NO|\?)\s+(?P<method>\S+)\s+'
                         r'(?P<status>administratively down|up|down|deleted|reset)\s+(?P<proto>up|down)\b', re.I)


@register(('cisco',), ['show:2 interface:3 ip:1 brief:1', 'show:2 ip:2 interface:1 brief:1 <REST>'])
def parse_ip_int_brief(block, dev, ctx):
    """show interface ip brief / show ip interface brief (NX-OS 'vrf all' se delega, validado=no)."""
    if any('IP Interface Status for VRF' in t or re.search(r'protocol-\w+/link-\w+/admin-\w+', t)
           for _, t in block.lines[:50]):
        return parse_nxos_ip_brief(block, dev, ctx)
    n = 0
    for ln, t in block.lines:
        m = IP_BRIEF_RE.match(t.expandtabs())
        if not m:
            continue
        rec = dev.iface(m.group('if'))
        ip = m.group('ip')
        if is_ipv4(ip) and not rec['ipv4']:
            rec['ipv4'] = ip
        st = m.group('status').lower()
        if st.startswith('admin'):
            rec['admin'] = 'down'
            anotar_oper(rec, 'down', block.ref(ln), apagado=True, cita=True)
        else:
            rec['admin'] = 'up'
            anotar_oper(rec, 'up' if m.group('proto').lower() == 'up' else 'down', block.ref(ln), cita=True)
        iface_shown(dev, block, ln, m.group('if'), state='administratively down' if st.startswith('admin') else
                    m.group('proto').lower())
        rec['ip_method'] = m.group('method')
        rec['refs'].append(block.ref(ln))
        n += 1
    return n


# Un estado de puerto y lo que lo sigue: la VLAN o, en Dell, la velocidad
_PORT_STATUS_RE = re.compile(r'(?:connected|notconnect(?:ed)?|notconnec|err(?:or)?[- ]?disabl(?:ed?)?|disabled|inactive|monitoring|suspended|suspnd|'
                             r'faulty|sfpAbsent?|xcvrAbsent?|xcvrInval|noOperMem|linkFlapE?)'
                             r'(?=\s+(?:\d{1,4}|trunk|routed|unassigned|f-path|--)(?:\s|$))', re.I)
_DELL_STATUS_RE = re.compile(r'(?:up|down|err(?:or)?[- ]?disabled)(?=\s+(?:Auto|0|\d+ ?[A-Za-z]+)(?:\s|$))', re.I)


def _status_column(tt, header):
    """Dónde empieza el estado en una fila de 'show interfaces status', o None. El equipo alinea contando bytes: cada acento de
    la descripción corre la fila una letra, y en la columna del encabezado queda medio estado ('rr-disabled'). Si la
    columna no cae al principio de una palabra, o ya pasó a la VLAN, se busca el último estado conocido antes de ella. Una
    descripción que llena su columna queda pegada al estado: vale si el estado conocido empieza justo en la columna, contada en
    letras o en bytes. Un estado que no se conoce, pero está en su columna, se queda como viene."""
    at = header['status']
    found = [m.start() for m in (_DELL_STATUS_RE if header.get('dell') else _PORT_STATUS_RE).finditer(tt)]
    exact = [i for i in found if at in (i, len(tt[:i].encode('utf-8', 'replace')))]
    if exact:
        return exact[-1]
    if tt[at - 1:at] == ' ' and re.match(r'\s*(?!(?:trunk|routed|unassigned|f-path|auto)\b)[A-Za-z]', tt[at:], re.I):
        return at
    return ([None] + [i for i in found if tt[i - 1:i].isspace()])[-1]


def _dell_trunk(toks):
    """Lo que va en 'vlan' de una troncal de Dell OS10, por sus columnas Mode, Vlan y Tagged-Vlans; '' si no lo
    es. Vlan es la que va sin etiqueta: con ella sola, la troncal pasaría por un puerto de acceso."""
    if toks[:1] != ['T']:
        return ''
    tagged = toks[-1] if len(toks) == 3 or len(toks) == 2 and not toks[1].isdigit() else ''   # Vlan puede venir vacía
    return 'trunk (allowed %s)' % tagged if re.match(r'^\d[\d,-]*$', tagged) else 'trunk'


@register(('cisco',), 'show:2 interfaces:3 status:2')
def parse_ios_int_status(block, dev, ctx):
    """show interfaces status: nombre truncado, connected/notconnect/err-disabled, VLAN/trunk. Una fila sin un estado que se
    entienda deja la interfaz sin estado y la salida como cortada (truncated)."""
    header = None
    n = 0
    shown, clean = [], True
    for ln, t in block.lines:
        tt = t.expandtabs()
        if header is None:
            if re.match(r'^Port\s+Name\s+Status\s+Vlan', tt):
                header = {'name': tt.index('Name'), 'status': tt.index('Status'), 'vlan': tt.index('Vlan')}
            elif re.match(r'^Port\s+Description\s+Status\b', tt) and 'Vlan' in tt:
                # Dell OS9/OS10 (validado=no): Port Description Status Speed Duplex [Mode] Vlan
                header = {'name': tt.index('Description'), 'status': tt.index('Status'), 'vlan': tt.index('Vlan'),
                          'dell': True, 'mode': tt.index(' Mode') + 1 if ' Mode' in tt else None}
                dev.flags.add('estado_dell')
            if header:   # los campos de una fila entera: hasta Vlan en Dell; en las demás, sin Type, que puede faltar
                header['fields'] = len(tt[header['status']:header['vlan']].split()) + 1 if header.get('dell') else 4
            continue
        if not tt.strip() or re.match(r'^\s*-{5,}\s*$', tt):
            continue
        if header.get('dell') and re.match(r'^\s+\d[\d,-]*\s*$', tt):
            block.truncated = True   # la lista de VLAN de una troncal, en dos líneas: no sé cómo la parte Dell
            continue
        m = IFACE_NAME_RE.match(tt.strip())   # puede quedar un espacio delante, del paginador
        port = m.group(0) if m else tt.split()[0]
        name_start = max(header['name'], len(port) + 1)
        if not tt[header['status']:].strip():
            clean = False   # una fila cortada
            continue
        at = _status_column(tt, header)
        if at is None:
            clean = False
            if m:
                dev.iface(port)['refs'].append(block.ref(ln))
                block.truncated = True
                n += 1
            continue
        name = tt[name_start:at].strip() if len(tt) > name_start else ''
        if name == '--':
            name = ''   # NX-OS: sin descripción
        rest = tt[at:].split()
        if norm_oper(rest[0]) != 'err-disabled' and norm_oper(' '.join(rest[:2])) == 'err-disabled':
            rest[:2] = [' '.join(rest[:2])]   # 'Error disabled'
        status = norm_oper(rest[0])
        vlan = rest[1] if len(rest) > 1 else ''
        if header.get('dell'):
            extra = {'port_status': rest[0]}
        else:
            extra = {'port_status': rest[0], 'duplex': rest[2] if len(rest) > 2 else '',
                     'speed': rest[3] if len(rest) > 3 else '', 'media_type': ' '.join(rest[4:])}
        if header.get('dell'):
            vlan = (tt[header['vlan'] + at - header['status']:].split() or [''])[0]
            if header['mode'] is not None:
                vlan = _dell_trunk(tt[header['mode'] + at - header['status']:].split()) or vlan
            status = {'up': 'connected', 'down': 'notconnect'}.get(status, status)
        if m:
            shown.append((ln, port, port_state(status)))
            clean = clean and len(rest) >= header['fields']   # con menos, es una fila cortada
        elif not re.match(r'^Port\s+Name\s+Status\b', tt):   # el encabezado puede repetirse
            clean = False
        rec = dev.iface(port)
        rec.update((k, v) for k, v in extra.items() if v)
        if name and not rec['description']:
            rec['description_short'] = name
        if status == 'connected':
            anotar_oper(rec, 'up', block.ref(ln), cita=True)
            rec['admin'] = rec['admin'] or 'up'
        elif status == 'disabled':
            rec['admin'] = 'down'
            anotar_oper(rec, 'down', block.ref(ln), apagado=True, cita=True)
        else:
            anotar_oper(rec, status, block.ref(ln), cita=True)
            if status in ('notconnect', 'err-disabled'):
                rec['admin'] = rec['admin'] or 'up'
        if vlan:
            rec['vlan'] = vlan
            block.truncated = block.truncated or vlan[-2:] in (',)', '-)')
        rec['refs'].append(block.ref(ln))
        n += 1
    ports_shown(dev, block, shown, 'show:2 interfaces:3 status:2', clean, shown[-1][0] if shown else 0)
    return n


@register(('cisco',), 'show:2 vrf:2')
def parse_ios_vrf(block, dev, ctx):
    """show vrf (IOS-XE): nombre, RD e interfaces (con líneas de continuación)."""
    if any(re.match(r'^\s*VRF-Name\s+VRF-ID\b|^\s*Name\s+VRF ID\b', t) for _, t in block.lines[:10]):
        return parse_vrf_other(block, dev, ctx)   # NX-OS / FTD
    header = None
    cur = None
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs()
        if header is None:
            if re.search(r'Name\s+Default RD\s+Protocols\s+Interfaces', tt):
                header = {'rd': tt.index('Default RD'), 'proto': tt.index('Protocols'), 'ifs': tt.index('Interfaces')}
            continue
        if not tt.strip():
            continue
        name = tt[:header['rd']].strip()
        ifs = tt[header['ifs']:].split() if len(tt) > header['ifs'] else []
        if name:
            rd = tt[header['rd']:header['proto']].strip()
            cur = dev.vrfs.setdefault(name, {'rd': '', 'interfaces': [], 'ref': block.ref(ln)})
            if rd and rd != '<not set>':
                cur['rd'] = rd
            cur_name = name
            n += 1
        if cur is not None:
            for i in ifs:
                full = expand_iface(i)
                if full not in cur['interfaces']:
                    cur['interfaces'].append(full)
                dev.iface(full)['vrf'] = name if name else dev.iface(full)['vrf']
                dev.vrf_shown.append({'iface': iface_key(full), 'vrf': cur_name, 'file': block.file,
                                      'start': block.line_start})
    for vname, v in dev.vrfs.items():
        for i in v['interfaces']:
            dev.iface(i)['vrf'] = vname
    return n


ROUTE_CODE_RE = re.compile(r'^[A-Za-z*+%&][A-Za-z0-9*+%& ]{0,7}$')
ROUTE_AGE_RE = re.compile(r'^(?:\d+[ywdhms](?:\d+[ywdhms]){0,3}|\d{1,2}:\d{2}:\d{2}|never)$')
ROUTE_PROTOCOLS = {'L': 'local', 'C': 'connected', 'S': 'static', 'R': 'rip', 'M': 'mobile', 'B': 'bgp',
                   'D': 'eigrp', 'EX': 'eigrp', 'O': 'ospf', 'i': 'isis', 'U': 'static', 'o': 'odr',
                   'P': 'periodic', 'H': 'nhrp', 'l': 'lisp', 'a': 'application', 'm': 'omp', 'V': 'vpn',
                   'K': 'kernel', 'SI': 'static', 'BI': 'bgp', 'E': 'egp', 'n': 'nat', 'Ni': 'nat', 'No': 'nat',
                   'Nd': 'nat', 'I': 'igrp'}


def route_code_norm(code):
    """'S*' -> 'S', 'O*E2' -> 'O E2', 'O IA' -> 'O IA'."""
    return norm_space((code or '').replace('*', ' ').replace('+', ' '))


def route_protocol(code):
    c = route_code_norm(code)
    first = c.split()[0] if c else ''
    return ROUTE_PROTOCOLS.get(first) or ROUTE_PROTOCOLS.get(first[:1], first.lower())


# Un puerto escrito con espacio (Dell): solo los tipos que existen. Lo demás con espacio es un atributo de la ruta: 'src 10.0.0.5',
# 'weight 1', 'label 16', 'proto static', 'rmac ...', 'Area 0.0.0.1'
_SPACED_PORT_RE = re.compile(r'^(?:[a-z]*ethernet|[a-z]*gige|vlan|port-channel|loopback|tunnel|null|management|mgmt|'
                             r'te|gi|fo|fa|hu|tf|twe?|eth?|vl|po|lo|tu|nu|ma) \d[\d/.:]*$', re.I)
_NOT_AN_IFACE = frozenset(('onlink', 'inactive', 'blackhole', 'unreachable', 'prohibit', 'reject', 'rejected'))


def _parse_route_tail(tail):
    """'[110/20] via 10.1.1.1, 5d02h, Vlan10' -> (ad, metric, next_hop, age, interface). La interfaz es el primer dato que puede
    serlo: IOS la pone tras el tiempo y FRR (VyOS, EdgeOS), tras el salto y antes de los atributos."""
    ad = metric = nh = age = iface = ''
    tail = tail.strip()
    m = re.match(r'^\[(\d+)/(\d+)\]\s*(.*)$', tail)
    if m:
        ad, metric, tail = m.group(1), m.group(2), m.group(3)
    others = []
    if tail.startswith('via '):
        parts = [p.strip() for p in tail[4:].split(',')]
        nh = parts[0].split()[0] if parts and parts[0] else ''
        others = parts[1:]
    elif tail.startswith(('is directly connected', 'is a summary', 'is subnetted', 'connected by VPN')):
        others = [p.strip() for p in tail.split(',')][1:]
    for o in others:
        # ASA: 'tunneled', la ruta por defecto de lo que sale de los túneles; FRR: 'eth0 onlink', 'eth0 (vrf X)'
        o = re.sub(r'\s+(?:tunneled|onlink|inactive|\(vrf [^)]*\))$', '', o)
        if ROUTE_AGE_RE.match(o):
            age = o
        elif o and not iface and o not in _NOT_AN_IFACE and not re.match(r'\[|\d+(?:\.\d+){3}', o) and \
                (' ' not in o or _SPACED_PORT_RE.match(o)):
            iface = o
    return ad, metric, nh, age, iface


def _route_table_of(table, tail):
    """La tabla de una ruta. La 'tunneled' de ASA es otra ruta por defecto, solo para lo que sale de los túneles: va en su
    propia tabla, igual que la de la configuración."""
    return 'tunneled' if tail.endswith(' tunneled') else table


# Líneas que solo están en una tabla de ruteo de IOS o NX-OS (un encabezado de red va siempre seguido de una de estas)
_ROUTE_LINE_RE = re.compile(
    r'^(?:Routing Table: |IP Route Table for VRF |\s*\*?via \S+, |\s+\[\d+/\d+\] via |\s+is directly connected, |'
    r'\s*(?:[A-Za-z*+%&][A-Za-z0-9*+%& ]{0,7}\s)?\s*\d+(?:\.\d+){3}(?:/\d+|\s+\d+(?:\.\d+){3})?(?:\s+\[\d+/\d+\] via |'
    r' is (?:directly connected|a summary),))')


def _is_whole_route_table(block):
    """show ip route [vrf X|all|*], sin protocolo, prefijo ni filtro, y con la salida sin cortar: tras la última marca del
    paginador sigue la tabla, no otro texto (cierre de la sesión, mensaje de consola)."""
    if block.sin_final() or block.paged and not any(ln >= block.paged and _ROUTE_LINE_RE.match(t.expandtabs())
                                                    for ln, t in block.lines):
        return False
    rest = resto_tras(command_tokens('cisco', block.cmd), 'show:2 ip:2 route:1')
    return rest is not None and not block.has_filter() and (not rest or len(rest) == 2 and casa_palabra(rest[0], 'vrf'))


@register(('cisco',), ['show:2 route:2', 'show:2 route:2 management-only:1', 'show:2 route:2 vrf <ARG>',
                       'show:2 ip:2 route:1', 'show:2 ip:2 route:1 vrf <ARG>',
                       'show:2 ip:2 route:1 static|connected|ospf|bgp|eigrp',
                       'show:2 ip:2 route:1 vrf <ARG> static|connected|ospf|bgp|eigrp'])
def parse_cisco_routes(block, dev, ctx):
    """show route / show ip route [vrf X]: máscaras punteadas o CIDR, multipath, 'N subnets'.

    Si la salida es de NX-OS ('ubest/mbest'), de Dell ('Destination Gateway Dist/Metric') o de ISE ('Destination Gateway'), se
    delega (validado=no).
    """
    if any('ubest/mbest' in t for _, t in block.lines[:400]):
        return parse_nxos_routes(block, dev, ctx)
    if any(re.match(r'^\s*Destination\s+Gateway\s+Dist/Metric\b', t) for _, t in block.lines[:40]):
        return _dell_routes(block, dev)
    if any(re.match(r'^\s*Destination\s+Gateway\b', t) for _, t in block.lines[:20]):
        return _generic_route_rows(block, dev)
    toks = command_tokens('cisco', block.cmd)
    table = 'global'
    mv = re.search(r'\bvrf\s+(\S+)', block.base_cmd(), re.I)
    if len(toks) > 2 and casa_palabra(toks[2], 'management-only:1'):   # show route management-only (D30)
        table = 'management-only'
    elif mv:
        table = mv.group(1)
    vrf_wild = table in ('*', 'all')
    if vrf_wild:
        table = 'global'   # IOS imprime primero la tabla global, sin encabezado 'Routing Table:'
    headers = []
    last = None
    pending = None
    nets = collections.defaultdict(list)   # tabla -> redes, para MG-13
    unread = lost = False   # lost: una ruta partida en dos líneas de la que no llegó la segunda
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        if not tt.strip():
            continue
        s = tt.strip()
        if re.match(r'^Gateway of last resort is \d', s):
            nets[table].append(make_net('0.0.0.0/0'))   # con 'ip default-network' no hay ruta 0.0.0.0/0 en la tabla
        mt = re.match(r'^Routing Table:\s*(\S+)', s)
        if mt:
            if vrf_wild:
                table = mt.group(1)
            continue
        if s.startswith(('Codes:', 'Gateway of last resort')) or re.match(r'^[A-Za-z0-9*+%&]{1,3} - ', s):
            continue
        mh = re.match(r'^(\d+\.\d+\.\d+\.\d+)(?:/(\d+))?\s+is\s+(variably\s+)?subnetted,\s+(\d+)\s+subnets', s)
        if mh and tt[0] == ' ':
            hl = int(mh.group(2)) if mh.group(2) else None
            cl = classful_len(mh.group(1))
            if mh.group(3):
                # 'X/len is variably subnetted': X/len es la red mayor
                net = make_net(mh.group(1), hl if hl is not None else cl)
            else:
                # 'X/len is subnetted, N subnets': X es la red mayor con clase y /len es el largo de cada subred
                # (192.168.215.0/29 is subnetted -> subredes /29 dentro de 192.168.215.0/24)
                net = make_net(mh.group(1), cl if hl is None or hl >= cl else hl)
            headers.append({'net': net, 'declared': int(mh.group(4)), 'seen': set(),
                            'len': None if mh.group(3) else hl})
            continue
        if tt[0] == ' ':
            mc = re.match(r'^\[(\d+)/(\d+)\]\s+via\s+(.*)$', s)
            if mc and pending is not None:
                ad, metric, nh, age, iface = _parse_route_tail(s)
                pending.update({'table': _route_table_of(table, s), 'ad': ad, 'metric': metric, 'next_hop': nh, 'age': age,
                                'interface': iface})
                dev.routes.append(pending)
                last = pending
                pending = None
                n += 1
            elif mc and last is not None:
                ad, metric, nh, age, iface = _parse_route_tail(s)
                new = last.copy()
                new.update({'table': _route_table_of(table, s), 'ad': ad, 'metric': metric, 'next_hop': nh, 'age': age,
                            'interface': iface, 'ecmp_index': last['ecmp_index'] + 1, 'ref': block.ref(ln)})
                dev.routes.append(new)
                last = new
                n += 1
            elif pending is not None and s.startswith(('is directly connected', 'connected by VPN')):
                ad, metric, nh, age, iface = _parse_route_tail(s)
                pending.update({'interface': iface, 'age': age})
                dev.routes.append(pending)
                last = pending
                pending = None
                n += 1
            elif last is not None and s.startswith('is directly connected'):
                ad, metric, nh, age, iface = _parse_route_tail(s)   # ECMP de estática por interfaz
                new = last.copy()
                new.update({'next_hop': '', 'interface': iface, 'age': age or last['age'],
                            'ecmp_index': last['ecmp_index'] + 1, 'ref': block.ref(ln)})
                dev.routes.append(new)
                last = new
                n += 1
            continue
        mip = re.search(r'\d+\.\d+\.\d+\.\d+', tt)
        if not mip:
            continue
        code = tt[:mip.start()].strip()
        if not code or not ROUTE_CODE_RE.match(code):
            unread = True
            continue
        rest = tt[mip.start():]
        mp = re.match(r'^(\d+\.\d+\.\d+\.\d+)(?:/(\d+)|\s+(\d+\.\d+\.\d+\.\d+)(?=\s|$))?\s*(.*)$', rest)
        if not mp:
            continue
        ip, plen, mask, tail = mp.group(1), mp.group(2), mp.group(3), mp.group(4)
        if plen is None and mask:
            plen = mask_to_len(mask)
        if plen is None:
            for h in reversed(headers):
                if h['len'] is not None and h['net'] is not None and ipaddress.IPv4Address(ip) in h['net']:
                    plen = h['len']
                    break
        if plen is None:
            plen = 32
            unread = True   # la máscara es supuesta
        net = make_net(ip, int(plen))
        if net is None:
            unread = True
            continue
        nets[table].append(net)
        route = RouteRec(**{'table': table, 'code': code, 'protocol': route_protocol(code), 'prefix': str(net.network_address),
                 'prefix_len': net.prefixlen, 'next_hop': '', 'interface': '', 'ad': '', 'metric': '', 'age': '',
                 'selected': True, 'ecmp_index': 0, 'ref': block.ref(ln)})
        for h in reversed(headers):
            if h['net'] is not None and net.subnet_of(h['net']):
                h['seen'].add((route['prefix'], route['prefix_len']))
                break
        lost = lost or pending is not None
        if not tail:
            pending = route
            continue
        ad, metric, nh, age, iface = _parse_route_tail(tail)
        route.update({'table': _route_table_of(table, tail), 'ad': ad, 'metric': metric, 'next_hop': nh, 'age': age,
                      'interface': iface})
        dev.routes.append(route)
        last = route
        pending = None
        n += 1
    # El encabezado 'N subnets' cuenta TODAS las subredes de la red mayor: con filtro de protocolo o '|' la salida
    # lista solo una parte y no es un truncamiento.
    filtered = block.has_filter() or bool(re.search(r'\b(?:static|connected|ospf|bgp|eigrp|rip|isis|odr|local|'
                                                     r'summary|longer-prefixes)\b', block.base_cmd().lower()))
    for h in headers:
        if h['declared'] > len(h['seen']) and not filtered:
            block.truncated = True
    if (lost or pending is not None) and not block.has_filter():
        block.truncated = True
    for name in nets:
        route_table_shown(dev, block, name, nets[name], _is_whole_route_table(block) and not unread)
    return n


def ospf_established(state):
    """Adyacencia OSPF completa (FULL)."""
    return (state or '').upper().replace('-', '').split('/')[0] == 'FULL'


OSPF_NBR_RE = re.compile(r'^\s*(?P<id>\d+\.\d+\.\d+\.\d+|N/A)\s+(?P<pri>\d+)\s+(?P<state>[A-Za-z0-9-]+(?:/\s*[A-Za-z-]+)?)\s+'
                         r'(?P<t>\S+)\s+(?P<addr>\d+\.\d+\.\d+\.\d+)\s+(?P<if>[A-Za-z][A-Za-z-]* \d[\d/.:]*|\S+)')   # Dell: 'Te 1/5'


@register(('cisco', 'edgeos'), ['show:2 ospf:1 neighbor:1', 'show:2 ip:2 ospf:1 neighbor:1'])
def parse_ospf_neighbors(block, dev, ctx):
    """show [ip] ospf neighbor (IOS, ASA/FTD, NX-OS, EdgeOS). 'N/A' es un vecino configurado que nunca respondió: sin
    router-id. El 'TWOWAY' de NX-OS se guarda como '2WAY', igual que en las demás plataformas."""
    n = 0
    uptime_col = False
    for ln, t in block.lines:
        if 'Neighbor ID' in t and 'State' in t:
            uptime_col = 'Up Time' in t
            continue
        m = OSPF_NBR_RE.match(t.expandtabs())
        if not m:
            continue
        state = re.sub(r'^TWO-?WAY(?=/|$)', '2WAY', re.sub(r'\s+', '', m.group('state')), flags=re.I)
        rec = _new_neighbor('ospf', block, ln, neighbor_id='' if m.group('id') == 'N/A' else m.group('id'),
                            neighbor_ip=m.group('addr'), local_interface=m.group('if'), state=state,
                            uptime=m.group('t') if uptime_col else '', established=ospf_established(state))
        dev.neighbors.append(rec)
        n += 1
    return n


_BGP_PEER_RE = re.compile(r'^\*?(?:\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]*::[0-9a-fA-F:.]*|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4})(?:%\S+)?$')
_BGP_NAME_RE = re.compile(r'^\*?(?:[A-Za-z][^\s:()]*|[^\s()]+\([^\s()]+\))$')
_BGP_STATE_RE = re.compile(r'^(\d+|[A-Za-z][^\s(]*(?:\s*\([^)]*\))?|\([^)]*\))(?=\s|$)')

_BGP_LARGO_RE = re.compile(r'(?<=\s)(?:\d+\s+(?:year|week|day|hour|minute|second)s?\b,?\s*)+', re.I)   # Dell: '2 weeks 3 days'


def _bgp_row(cols, text):
    """Una fila del resumen de BGP, por las columnas del encabezado: {columna: valor}. None si le faltan columnas (la fila sigue
    en otra línea) y {} si lo que trae no es de esas columnas. Lo que va detrás de State/PfxRcd (PfxSnt, Desc) no se usa."""
    last = cols.index('State/PfxRcd')
    # un tiempo en palabras es una sola columna: '1 day 05:24:39' -> '1d05:24:39'
    text = _BGP_LARGO_RE.sub(lambda m: ''.join(a + b.lower() for a, b in re.findall(r'(\d+)\s+([A-Za-z])', m.group(0))) + (
        '' if re.match(r'\d+:\d\d:\d\d', text[m.end():]) else ' '), text, count=1)
    vals = text.split(None, last)
    if len(vals) <= last:
        return None
    state = _BGP_STATE_RE.match(vals[last])
    if not state or any(not re.match(r'^(?:never|\d[\dywdhms:.]*)$' if c == 'Up/Down' else r'^\d[\d.]*$', v)
                        for c, v in list(zip(cols, vals))[1:last]):
        return {}
    return dict(zip(cols, vals[:last] + [state.group(1)]))


def _bgp_starts(text, indented):
    """True si aquí empieza la fila de un vecino: una dirección, o un nombre (FRR: 'eth1', 'nucleo(10.0.0.2)') solo en su línea o
    seguido de la versión, que siempre es 4."""
    toks = text.split()
    if not toks or _BGP_PEER_RE.match(toks[0]):
        return bool(toks)
    return not indented and bool(_BGP_NAME_RE.match(toks[0])) and (len(toks) == 1 or toks[1] == '4')


def _bgp_peer(peer):
    """El vecino como lo escribe el resumen -> campos de la fila. FRR pone delante el nombre del equipo, 'nucleo(10.0.0.2)', y
    un vecino por interfaz no tiene dirección: neighbor_ip lleva el nombre de la interfaz. En NX-OS, 'fe80::1%Vlan10'."""
    peer = peer.lstrip('*')
    m = re.match(r'^([^()]+)\((.+)\)$', peer)
    host, peer = m.groups() if m else ('', peer)
    zone = peer.partition('%')[2] if _BGP_PEER_RE.match(peer) else peer
    return {'neighbor_ip': peer, 'remote_name': host, 'local_interface': zone}


@register(('cisco',), ['show:2 bgp:1 summary:1', 'show:2 ip:2 bgp:1 summary:1', 'show:2 bgp:1 ipv4 unicast:1 summary:1',
                       'show:2 ip:2 bgp:1 ipv4 unicast:1 summary:1', 'show:2 bgp:1 all summary:1',
                       'show:2 bgp:1 vrf <ARG> summary:1'])
def parse_bgp_summary(block, dev, ctx):
    """show [ip] bgp summary: router-id, AS local y estado o prefijos por vecino, por las columnas del encabezado. Una fila
    puede seguir en la línea de abajo: IOS la parte tras una dirección IPv6 y NX-OS, tras un AS de 4 bytes. Un vecino que no
    se pudo leer deja la salida como cortada (truncated): no desaparece sin aviso."""
    n = 0
    cols = None
    carry = ''
    for ln, t in block.lines:
        s = t.strip()
        m = re.search(r'BGP router identifier (\S+?), local AS number (\S+)', s)
        if m:
            dev.set_fact('bgp_router_id', m.group(1))
            dev.set_fact('bgp_local_as', m.group(2))
            continue
        if s.startswith('Neighbor') and re.search(r'\sState/Pfx(?:Rcd)?(?=\s|$)', s):   # 'State/Pfx': Dell
            cols = ['State/PfxRcd' if c == 'State/Pfx' else c for c in s.split()]
            continue
        if cols is None:
            continue
        starts = _bgp_starts(s, t[:1].isspace())
        if carry and (starts or not s):
            block.truncated = True   # la fila anterior quedó a medias
            carry = ''
        if not starts and not carry:
            continue
        s = (carry + ' ' + s).strip()
        row = _bgp_row(cols, s)
        carry = s if row is None else ''
        if not row:
            block.truncated = block.truncated or row is not None
            continue
        st = row['State/PfxRcd']
        established = st.isdigit()
        rec = _new_neighbor('bgp', block, ln, remote_as=row.get('AS', ''), uptime=row.get('Up/Down', ''),
                            state='Established' if established else st, prefixes_received=int(st) if established else '',
                            established=established, **_bgp_peer(row['Neighbor']))
        dev.neighbors.append(rec)
        n += 1
    if carry:
        block.truncated = True
    return n


@register(('cisco',), 'show:2 nat:3 detail:1')
def parse_asa_nat_detail(block, dev, ctx):
    """show nat detail: sección manual/auto, línea, tipo, interfaces, original/traducido, contadores."""
    return leer_nat_detail(block, dev, ctx)


@register(('cisco',), ['show:2 access-list:2', 'show:2 access-list:2 <ARG>'])
def parse_asa_access_list(block, dev, ctx):
    """show access-list (ASA/FTD): ACE efectivas, padres de object-group, rule-id, hitcnt, remarks."""
    rows = []
    last_top = None
    net_groups = None
    names = {}
    sections = {}
    declared = {}
    n = 0
    tabla = tabla_names(dev, ())   # con 'names', el equipo también escribe aquí los alias
    for ln, t in block.lines:
        s = sin_alias(tabla, t.strip())
        m = re.match(r'^access-list (\S+); (\d+) elements', s)
        if m:
            declared[m.group(1)] = int(m.group(2))
            continue
        m = re.match(r'^access-list (\S+) line (\d+) (remark|extended|advanced|standard|webtype|ethertype)\s+(.*)$', s)
        if not m:
            continue
        acl, line_no, kind, body = m.group(1), int(m.group(2)), m.group(3), m.group(4)
        indented = t[:1].isspace()
        base = {'acl': acl, 'line': line_no, 'row_type': 'ace', 'rule_id': '', 'rule_name': '', 'action': '',
                'protocol': '', 'src_if': '', 'src': '', 'src_port': '', 'dst_if': '', 'dst': '', 'dst_port': '',
                'hitcnt': None, 'inactive': False, 'children': 0, 'parent': None, 'ref': block.ref(ln), 'remark': ''}
        if kind == 'remark':
            base['row_type'] = 'remark'
            base['remark'] = body
            mr = re.match(r'^rule-id (\d+):\s*(.*)$', body)
            if mr:
                rid, text = mr.group(1), mr.group(2)
                base['rule_id'] = rid
                mm = re.match(r'^(?:L7 RULE|L4 RULE|RULE):\s*(.+?)\s*$', text)
                if mm:
                    names.setdefault(rid, mm.group(1))
                mm = re.match(r'^ACCESS POLICY:\s*(.+?)\s*-\s*(Mandatory|Default)\s*$', text)
                if mm:
                    sections[rid] = (mm.group(1), mm.group(2))
                mm = re.match(r'^PREFILTER POLICY:\s*(.+?)\s*$', text)
                if mm:
                    sections[rid] = (mm.group(1), 'prefilter')
            rows.append(base)
            n += 1
            continue
        if net_groups is None:
            net_groups = set(o['name'] for o in dev.objects if o['kind'] == 'object-group network')
        ace = leer_ace(kind, body, net_group=net_groups.__contains__ if net_groups else None)
        base.update(ace)
        if indented and last_top is not None and last_top['line'] == line_no and last_top['acl'] == acl:
            base['parent'] = last_top
            last_top['children'] += 1
        else:
            last_top = base
        rows.append(base)
        n += 1
    effective = collections.Counter()
    for r in rows:
        if r['row_type'] == 'ace' and r['children']:
            r['row_type'] = 'object_group_parent'
    for r in rows:
        if r['row_type'] == 'ace':
            effective[r['acl']] += 1
        if r['rule_id'] and r['rule_id'] in names:
            r['rule_name'] = names[r['rule_id']]
    for acl, cnt in declared.items():
        meta = dev.acl_meta.setdefault(acl, {'applied': []})
        meta['declared'] = cnt
        meta['effective'] = effective.get(acl, 0)
        if cnt > effective.get(acl, 0) and not block.has_filter():
            block.truncated = True
    for acl in set(r['acl'] for r in rows):
        meta = dev.acl_meta.setdefault(acl, {'applied': []})
        meta.setdefault('rule_sections', {}).update(sections)
        meta.setdefault('rule_names', {}).update(names)
        meta['ref'] = block.ref()
    dev.acl_rows.extend(rows)
    if es_config_asa(block.lines):
        dev.flags.add('asa_signature')   # 'access-list X line N extended' solo lo escribe un ASA o FTD
    return n


@register(('cisco',), 'show:2 conn:2 count:1')
def parse_conn_count(block, dev, ctx):
    """show conn count: conexiones en uso y máximo."""
    for ln, t in block.lines:
        m = re.match(r'^\s*(\d+) in use, (\d+) most used', t)
        if m:
            dev.set_fact('conn_count', {'in_use': int(m.group(1)), 'most_used': int(m.group(2)), 'ref': block.ref(ln)})
            return 1
    return 0


@register(('cisco',), ['show:2 running-config:2 <REST>', 'show:2 startup-config:4 <REST>',
                       'more:2 system:running-config', 'write:2 terminal:1'])
def parse_cisco_running_config(block, dev, ctx):
    """show running-config (ASA/FTD o IOS/IOS-XE, se distingue por el contenido)."""
    lines = block.lines
    is_asa = es_config_asa(lines)
    if lines and RANCID_HEADER_RE.match(lines[0][1]):
        _parse_rancid_cisco_header(block, dev, ctx, is_asa)
    # 'do' no es parte del comando; con él, el patrón de otro filtro no se conserva y no se sabe qué quitó
    tokens = command_tokens('cisco', re.sub(r'^do\s+', '', block.cmd, flags=re.I))
    extra = [x for x in tokens[2:] if x.lower() not in ('all',)] + re.findall('<filter omitted>', block.cmd)
    partial = block.has_filter() or bool(extra)
    nonblank = [t for _, t in lines if t.strip()]
    # El terminador puede ir seguido de basura de la captura (aviso de desconexión, anotaciones): se busca en las
    # últimas líneas con contenido, no solo en la última.
    marker = FINALES['asa' if is_asa else 'ios']
    nxos = any(t.startswith('!Command: show running-config') for t in nonblank[:10])
    closed = not nxos and config_cerrada('asa' if is_asa else 'ios', lines)
    corte = not closed and (block.truncated or block.no_end)   # visto por el segmentador
    # 1.8.0: NX-OS e ISE no imprimen 'end'. Sin él, la configuración no está cortada, pero tampoco prueba que algo falte
    ise = not closed and not nxos and not is_asa and any(ISE_RE.match(t) for t in nonblank)
    terminated = closed or nxos or ise
    closed = closed or ise and config_cerrada('ise', lines)
    if not terminated and not partial:
        block.truncated = True
    complete = terminated and not partial and not corte
    dev.flags.add('config')
    if complete and closed:
        dev.flags.add('config_complete')
    # D26: con un filtro de solo exclusión y el terminador a la vista, es la configuración completa menos las líneas
    # que quita el patrón. Si el patrón quita el propio terminador, queda parcial.
    term = next((t for t in nonblank[:10] if t.startswith('!Command: show running-config')), marker) if nxos \
        else marker
    exclude = config_exclusions(block, term) if terminated and not extra else None
    dev.config_blocks.append({'file': block.file, 'start': block.line_start, 'end': block.line_end,
                              'cmd': block.cmd, 'omitted': list(block.omitted), 'family': block.family, 'lines': list(lines), 'complete': complete,
                              'closed': closed, 'exclude': exclude, 'truncated': block.truncated,
                              # 1.8.0 (R-10): show startup-config trae marcas viejas; no es la configuración en uso
                              'startup': len(tokens) > 1 and tokens[1].lower().startswith('st') or
                              any(re.match(r'^Using \d+ out of \d+ bytes', t) for t in nonblank[:3])})
    if is_asa:
        dev.flags.add('asa_signature')   # sin show version, la sintaxis dice la plataforma
        return _parse_asa_config(block, dev, ctx)
    for _ln, t in lines[:40]:
        mv = re.match(r'^version (\d+)\.(\d+)\s*$', t)
        if mv:
            dev.flags.add('ios_signature')
            dev.facts.setdefault('config_version_major', int(mv.group(1)))
            break
    return _parse_ios_config(block, dev, ctx)


def config_exclusions(block, terminator):
    """Patrones del filtro de una configuración si solo excluye líneas y ninguno quita el terminador; si no, None."""
    pats = exclusiones(block.cmd)
    if not isinstance(pats, list) or any(patron_exclusion(p).search(terminator) for p in pats):
        return None
    return pats


def _split_detail_blocks(block):
    """Divide una salida 'detail' en registros separados por líneas de guiones."""
    recs = []
    cur = []
    for ln, t in block.lines:
        if re.match(r'^\s*-{5,}\s*$', t):
            if cur:
                recs.append(cur)
            cur = []
            continue
        cur.append((ln, t))
    if cur:
        recs.append(cur)
    return recs


@register(('cisco',), 'show:2 cdp:2 neighbors:1 detail:1')
def parse_cdp_detail(block, dev, ctx):
    """show cdp neighbors detail (1.2.5: también versión, capacidades, VLAN nativa y dúplex que anuncia el vecino)."""
    n = 0
    ver_end = re.compile(r'^(?:advertisement version|VTP Management Domain|Native VLAN|Duplex|Management address|'
                         r'Power |Unidirectional|Peer Source_IP|Device ID)', re.I)
    for rec in _split_detail_blocks(block):
        d = {}
        first_ln = rec[0][0]
        ver = None
        for ln, t in rec:
            s = t.strip()
            if ver is not None:
                if s and not ver_end.match(s) and len(ver) < 8:
                    ver.append(s)
                    continue
                if not s and not ver:
                    continue
                d['version'] = ver
                ver = None
                if not s:
                    continue
            m = re.match(r'^Device ID:\s*(\S+)', s)
            if m:
                d['name'] = re.sub(r'\(.*\)$', '', m.group(1))
                first_ln = ln
                continue
            m = re.match(r'^(?:IP address|IPv4 Address):\s*(\d+\.\d+\.\d+\.\d+)', s)
            if m and 'ip' not in d:
                d['ip'] = m.group(1)
                continue
            m = re.match(r'^Platform:\s*(.+?)\s*,\s*Capabilities:?\s*(.*)$', s)
            if m:
                d['platform'] = m.group(1)
                d['caps'] = ' '.join(m.group(2).split())
                continue
            m = re.match(r'^Interface:\s*(.+?)\s*,\s*Port ID \(outgoing port\):\s*(.+?)\s*$', s)   # Dell: con espacio
            if m:
                d['local'], d['remote'] = m.group(1), m.group(2)
                continue
            if re.match(r'^Version\s*:\s*$', s):
                ver = []
                continue
            m = re.match(r'^Native VLAN:\s*(\S+)', s)
            if m:
                d['native_vlan'] = m.group(1)
                continue
            m = re.match(r'^Duplex:\s*(\S+)', s)
            if m:
                d['duplex'] = m.group(1)
        if ver:
            d['version'] = ver
        if d.get('name'):
            dev.neighbors.append(_new_neighbor('cdp', block, first_ln, neighbor_id=d['name'],
                                               neighbor_ip=d.get('ip', ''), local_interface=d.get('local', ''),
                                               remote_interface=d.get('remote', ''), remote_name=d['name'],
                                               remote_platform=d.get('platform', ''),
                                               remote_version=' | '.join(d.get('version', [])),
                                               capabilities=d.get('caps', ''), native_vlan=d.get('native_vlan', ''),
                                               duplex=d.get('duplex', ''), established=True))
            n += 1
    return n


def _split_lldp_records(block):
    """Registros de 'show lldp neighbors detail': separados por guiones (IOS) o por cada 'Chassis id:' (NX-OS)."""
    out = []
    for rec in _split_detail_blocks(block):
        cur = []
        for ln, t in rec:
            if re.match(r'^\s*Chassis id:', t, re.I) and any(re.match(r'^\s*Chassis id:', x, re.I) for _, x in cur):
                out.append(cur)
                cur = []
            cur.append((ln, t))
        if cur:
            out.append(cur)
    return out


@register(('cisco',), 'show:2 lldp:1 neighbors:1 detail:1')
def parse_lldp_detail(block, dev, ctx):
    """show lldp neighbors detail (IOS/IOS-XE y NX-OS; 1.2.5: descripción completa, capacidades y VLAN)."""
    n = 0
    desc_end = re.compile(r'^(?:Time remaining|System Capabilities|Enabled Capabilities|Management Addresses|'
                          r'Auto Negotiation|Physical media|Media Attachment|Vlan ID|Port Description|System Name|'
                          r'Chassis id|Port id|Local (?:Intf|Port id))\b', re.I)
    for rec in _split_lldp_records(block):
        d = {}
        first_ln = rec[0][0]
        want_desc = False
        desc = None
        for ln, t in rec:
            s = t.strip()
            if want_desc:
                if s:
                    d['sysdesc'] = s
                    desc = [s]
                    want_desc = False
                continue
            if desc is not None:
                if s and not desc_end.match(s) and len(desc) < 8:
                    desc.append(s)
                    continue
                d['desc_full'] = desc
                desc = None
                if not s:
                    continue
            m = re.match(r'^(?:Local Intf|Local Port id):\s*(\S.*)$', s, re.I)
            if m:
                d['local'] = nombre_iface(['Intf'] + m.group(1).split())
                first_ln = ln
                continue
            m = re.match(r'^Management Address:\s*(\d+\.\d+\.\d+\.\d+)', s, re.I)
            if m and 'ip' not in d:
                d['ip'] = m.group(1)
                continue
            m = re.match(r'^Port id:\s*(\S.*)$', s, re.I)
            if m:
                d['remote'] = nombre_iface(['id'] + m.group(1).split())
                continue
            m = re.match(r'^System Name:\s*(.*)$', s, re.I)
            if m:
                d['name'] = m.group(1).strip().strip('"')
                continue
            m = re.match(r'^Chassis id:\s*(\S+)', s, re.I)
            if m:
                d['chassis'] = m.group(1)
                first_ln = first_ln if d.get('local') else ln
                continue
            if re.match(r'^System Description:\s*$', s, re.I):
                want_desc = True
                continue
            m = re.match(r'^System Description:\s*(\S.*)$', s, re.I)
            if m:
                d['sysdesc'] = m.group(1).strip()   # NX-OS: en la misma línea
                desc = [d['sysdesc']]
                continue
            m = re.match(r'^System Capabilities:\s*(.*)$', s, re.I)
            if m:
                d['sys_caps'] = m.group(1).strip()
                continue
            m = re.match(r'^Enabled Capabilities:\s*(.*)$', s, re.I)
            if m:
                d['en_caps'] = m.group(1).strip()
                continue
            m = re.match(r'^Vlan ID:\s*(\d+)', s, re.I)
            if m:
                d['vlan'] = m.group(1)
                continue
            m = re.match(r'^IP(?:v4)?:\s*(\d+\.\d+\.\d+\.\d+)', s)
            if m and 'ip' not in d:
                d['ip'] = m.group(1)
        if desc:
            d['desc_full'] = desc
        if d.get('chassis') or d.get('local') and d.get('name'):   # un IOS viejo no escribe 'Local Intf'
            name = d.get('name') or d.get('chassis')
            caps = d.get('sys_caps', '')
            if d.get('en_caps') and d['en_caps'] != caps:
                caps = ('%s (enabled: %s)' % (caps, d['en_caps'])) if caps else d['en_caps']
            dev.neighbors.append(_new_neighbor('lldp', block, first_ln, neighbor_id=name, neighbor_ip=d.get('ip', ''),
                                               local_interface=d.get('local', ''),
                                               remote_interface=d.get('remote', ''), remote_name=d.get('name', ''),
                                               remote_platform=d.get('sysdesc', ''),
                                               remote_version=' | '.join(d.get('desc_full', [])),
                                               capabilities=caps, native_vlan=d.get('vlan', ''), established=True))
            n += 1
    return n


def _nxos_iface_vrf(dev, block, ln, name, vrf):
    """La VRF que NX-OS da a una interfaz, en su fila y en vrf_shown. 'default' es la tabla global."""
    vrf = '' if vrf == 'default' else vrf
    rec = dev.iface(name)
    rec['vrf'] = rec['vrf'] or vrf
    rec['refs'].append(block.ref(ln))
    dev.vrf_shown.append({'iface': iface_key(name), 'vrf': vrf, 'file': block.file, 'start': block.line_start})


def parse_vrf_other(block, dev, ctx):
    """show vrf (NX-OS 'VRF-Name VRF-ID State' / FTD 'Name VRF ID ... Interfaces') y show vrf interface (NX-OS), que lista
    interfaces: da la VRF de cada una y no crea ninguna."""
    n = 0
    header = None
    for ln, t in block.lines:
        tt = t.expandtabs()
        if header is None:
            if re.match(r'^\s*Interface\s+VRF-Name\s+VRF-ID\b', tt):
                header = 'ifaces'
            elif re.search(r'VRF-Name\s+VRF-ID', tt) or re.search(r'Name\s+VRF ID', tt):
                header = 'nx' if 'VRF-Name' in tt else 'ftd'
            continue
        toks = tt.split()
        if len(toks) < 2:
            continue
        if header == 'ifaces':
            if len(toks) > 2 and toks[2].isdigit():
                _nxos_iface_vrf(dev, block, ln, toks[0], toks[1])
                n += 1
            continue
        v = dev.vrfs.setdefault(toks[0], {'rd': '', 'interfaces': [], 'ref': block.ref(ln)})
        if header == 'ftd' and len(toks) > 2:
            for i in toks[2:]:
                if re.search(r'\d', i) and i not in v['interfaces']:
                    v['interfaces'].append(i)
        n += 1
    return n


# --- NX-OS: ip interface brief vrf all y show ip route ----------------------------


def parse_nxos_ip_brief(block, dev, ctx):
    """show ip interface brief vrf all (NX-OS)."""
    vrf = ''
    n = 0
    for ln, t in block.lines:
        m = re.search(r'IP Interface Status for VRF "([^"]+)"', t)
        if m:
            vrf = m.group(1)
            continue
        m = re.match(r'^(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+protocol-(\w+)/link-(\w+)/admin-(\w+)', t.strip())
        if not m:
            continue
        rec = dev.iface(m.group(1))
        rec['ipv4'] = rec['ipv4'] or m.group(2)
        anotar_oper(rec, m.group(3), block.ref(ln), apagado=m.group(5) == 'down')
        rec['admin'] = m.group(5)
        if vrf and vrf != 'default':
            rec['vrf'] = rec['vrf'] or vrf
        if vrf:
            dev.vrf_shown.append({'iface': iface_key(m.group(1)), 'vrf': '' if vrf == 'default' else vrf,
                                  'file': block.file, 'start': block.line_start})
        rec['refs'].append(block.ref(ln))
        n += 1
    return n


def parse_nxos_routes(block, dev, ctx):
    """show ip route [vrf X|all] (NX-OS, formato 'ubest/mbest' con '*via')."""
    table = _cmd_vrf(block) or 'global'
    cur = None
    idx = 0
    nets = collections.defaultdict(list)   # tabla -> redes, para MG-13
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^IP Route Table for VRF "([^"]+)"', s)
        if m:
            table = 'global' if m.group(1) == 'default' else m.group(1)
            continue
        m = re.match(r'^(\d+\.\d+\.\d+\.\d+/\d+), ubest/mbest:', s)
        if m:
            cur = make_net(m.group(1))
            if cur is not None:
                nets[table].append(cur)
            idx = 0
            continue
        m = re.match(r'^\*?via\s+([^,]+),\s*(?:([A-Za-z][^,\[]*),\s*)?\[(\d+)/(\d+)\],\s*([^,]+),\s*([\w-]+)', s)
        if m and cur is not None:
            nh, _, nh_vrf = m.group(1).strip().partition('%')   # '%<string>' in via output denotes VRF <string>
            nh_vrf = 'global' if nh_vrf == 'default' else nh_vrf
            if nh_vrf and nh_vrf != table:   # routes.csv no tiene columna para la VRF del salto
                dev.cfg['next_hop_vrf'].append({'table': table, 'prefix': str(cur.network_address), 'prefix_len': cur.prefixlen,
                                                'next_hop': nh, 'vrf': nh_vrf, 'ref': block.ref(ln)})
            proto = m.group(6).split('-')[0].lower()
            proto = {'direct': 'connected', 'am': 'local', 'hsrp': 'hsrp'}.get(proto, proto)
            dev.routes.append(RouteRec(**{'table': table, 'code': m.group(6), 'protocol': proto,
                                          'prefix': str(cur.network_address), 'prefix_len': cur.prefixlen,
                                          'next_hop': nh if is_ipv4(nh) else '',
                                          'interface': (m.group(2) or '').strip() or ('' if is_ipv4(nh) else nh),
                                          'ad': m.group(3), 'metric': m.group(4), 'age': m.group(5).strip(),
                                          'selected': s.startswith('*'), 'ecmp_index': idx, 'ref': block.ref(ln)}))
            idx += 1
            n += 1
    for name in nets:
        route_table_shown(dev, block, name, nets[name], _is_whole_route_table(block))
    return n


_DELL_ROUTE_RE = re.compile(r'^\s*(?P<code>[A-Za-z*>+][A-Za-z0-9*>+ ]*?)\s+(?P<net>\d+\.\d+\.\d+\.\d+/\d+)\s+(?P<via>\S.*?)\s+'
                            r'(?P<ad>\d+)/(?P<metric>\d+)\s+(?P<age>\S+)\s*$')
_DELL_VIA_RE = re.compile(r'^(?:Direct|via\s+(\d+\.\d+\.\d+\.\d+))(?:,\s*|\s+|$)(.*)$', re.I)


def _dell_routes(block, dev):
    """show ip route de Dell OS9: 'código red/len via salto, Te 1/5  AD/métrica  tiempo' o 'Direct, Vl 45'. '>' marca una ruta
    que no está en uso. Una fila con red que no se entiende deja la salida como cortada: no desaparece sin aviso."""
    table = _cmd_vrf(block) or 'global'
    nets = []
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs()
        if not re.search(r'\bvia\s|\bDirect\b|\d+\.\d+\.\d+\.\d+/\d', tt):
            continue
        m = _DELL_ROUTE_RE.match(tt)
        via = _DELL_VIA_RE.match(m.group('via')) if m else None
        net = make_net(m.group('net')) if via else None
        if net is None:
            block.truncated = True
            continue
        code = norm_space(m.group('code').replace('>', ' '))
        nets.append(net)
        dev.routes.append(RouteRec(**{'table': table, 'code': code, 'protocol': route_protocol(code),
                                      'prefix': str(net.network_address), 'prefix_len': net.prefixlen,
                                      'next_hop': via.group(1) or '', 'interface': via.group(2).strip(), 'ad': m.group('ad'),
                                      'metric': m.group('metric'), 'age': m.group('age'), 'selected': '>' not in m.group('code'),
                                      'ecmp_index': 0, 'ref': block.ref(ln)}))
        n += 1
    route_table_shown(dev, block, table, nets, _is_whole_route_table(block))
    return n


def _generic_route_rows(block, dev, table='global'):
    """Rutas en tablas simples: 'red máscara|/len siguiente_salto interfaz' (ISE, HiOS)."""
    n = 0
    for ln, t in block.lines:
        toks = t.split()
        if not toks:
            continue
        net = None
        rest = []
        if toks[0] == 'default':
            net, rest = make_net('0.0.0.0/0'), toks[1:]
        elif re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', toks[0]):
            net, rest = make_net(toks[0]), toks[1:]
        elif len(toks) > 1 and is_ipv4(toks[0]) and is_contiguous_mask(toks[1]) and is_ipv4(toks[1]):
            net, rest = make_net(toks[0], toks[1]), toks[2:]
        if net is None:
            continue
        nh = next((x for x in rest if is_ipv4(x) and not is_contiguous_mask(x)), '')
        if nh == '0.0.0.0':
            nh = ''
        iface = next((x for x in rest if not is_ipv4(x) and re.search(r'\d', x) and not x.isdigit()), '')
        proto = next((x.lower() for x in rest if x.lower() in ('local', 'static', 'ospf', 'connected', 'rip', 'bgp',
                                                               'direct', 'netmgmt')), '')
        dev.routes.append(RouteRec(**{'table': table, 'code': proto, 'protocol': proto or ('connected' if not nh else ''),
                                      'prefix': str(net.network_address), 'prefix_len': net.prefixlen, 'next_hop': nh,
                                      'interface': iface, 'ad': '', 'metric': '', 'age': '', 'selected': True,
                                      'ecmp_index': 0, 'ref': block.ref(ln)}))
        n += 1
    return n


# --- Dell OS9 / OS10 ------------------------------------------------------------


# Dell no usa vocales en sus etiquetas: siete letras sin cifras son una, salvo que formen una palabra ('UNKNOWN')
_SVC_TAG_RE = re.compile(r'^(?=.*\d|[^AEIOU]+$)[A-Z0-9]{7}$')


def _dell_units(block, dev):
    """La tabla 'Unit Type ... Svc Tag' de show inventory (Dell OS9/OS10): la etiqueta de servicio de cada unidad
    o, si no trae, su número de serie (OS9). La del equipo es la de la marcada con '*'; una pila guarda además cada miembro. Una
    etiqueta que está y no se entiende deja la salida como cortada."""
    head, col, units, main = '', 0, collections.OrderedDict(), None
    for ln, t in block.lines:
        t = t.expandtabs()
        if re.match(r'^\s*Unit\s+Type\s.*\bSvc Tag\b', t):
            head, col = t, t.index('Svc Tag')
            continue
        m = re.match(r'^\s*(\*?)\s*(\d+)\s+([A-Za-z][\w/-]*)\s+(\S.*)$', t) if head else None
        if not m or m.group(2) in units or re.search(r'-(?:PWR|PSU|FAN)', m.group(3), re.I):
            continue   # las fuentes y los ventiladores repiten el número de su unidad
        toks = m.group(4).split()
        serial = sorted(set(x for x in toks if _SVC_TAG_RE.match(x)))
        if not serial and 'Serial Number' in head and re.match(r'^(?=.*\d)[A-Z0-9]{10,}$', toks[0]):
            serial = toks[:1]
        shown = [x.group(0) for x in re.finditer(r'\S+', t) if x.start() < col + 7 and x.end() > col]
        if len(serial) != 1:
            block.truncated = block.truncated or bool(serial) or any(re.search(r'\w', x) and x.upper() not in ('N/A', 'NA') for x in shown)
            serial = ['']
        unit = {'unit': 'switch ' + m.group(2), 'model': m.group(3), 'serial': serial[0], 'ha_role': '', 'ha_state': '',
                'source': 'show inventory', 'ref': block.ref(ln)}
        units[m.group(2)] = unit
        main = unit if main is None or m.group(1) else main
    if main and main['serial'] and 'serial' not in dev.facts:
        dev.set_fact('serial', main['serial'])
        dev.set_fact('serial_ref', main['ref'])
    if len(units) > 1:
        dev.units.extend(units.values())
    return len(units)


def _dell_kv_identity(block, dev, ctx):
    """Datos de identidad en formato 'Clave : valor' (Dell OS9/OS10 show inventory, show version)."""
    d = _kv_dict(block)
    n = 0
    for k, field in (('system type', 'model'), ('product', 'model'), ('product name', 'model')):
        if k in d and d[k][0]:
            dev.set_fact('model', d[k][0].split()[0])
            n += 1
            break
    for k in ('product serial number', 'serial number', 'svc tag', 'service tag', 'chassis service tag'):
        if k in d and d[k][0]:
            dev.set_fact('serial', d[k][0].split()[0])
            dev.set_fact('serial_ref', block.ref(d[k][1]))
            n += 1
            break
    for k in ('os version', 'dell application software version', 'application software version',
              'software version'):
        if k in d and d[k][0]:
            dev.set_fact('sw_version', d[k][0].split()[0])
            n += 1
            break
    if 'up time' in d:
        dev.set_fact('uptime', d['up time'][0])
    for _ln, t in block.lines:   # OS9: 'Dell Networking OS uptime is 3 day(s), 4 hour(s), 5 minute(s)'
        m = re.match(r'^Dell .*\bOS uptime is (\d.*)$', t.strip())
        if m:
            dev.set_fact('uptime', m.group(1))
    return n + _dell_units(block, dev)
