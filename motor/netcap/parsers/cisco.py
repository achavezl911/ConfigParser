# -*- coding: utf-8 -*-
"""Cisco IOS / IOS-XE / ASA / FTD diagnostic CLI y variantes NX-OS y Dell"""

import collections
import ipaddress
import re

from ..constantes import PORT_NAMES
from ..util import _unique, norm_space, normalize_cisco_timestamp, strip_version_zeros
from ..ipv4 import classful_len, is_contiguous_mask, is_ipv4, make_net, mask_to_len
from ..comandos import casa_palabra, exclusiones, patron_exclusion, resto_tras
from ..fuentes import FINALES, ISE_RE, config_cerrada
from ..modelo import RouteRec, expand_iface, iface_key
from .registro import command_tokens, register
from .comunes import (RANCID_HEADER_RE, _cmd_vrf, _config_nat, _config_route, _ios_config_route, _kv_dict,
                      _new_neighbor, _rancid_vlan_line, expand_vlan_list, iface_shown, port_state, ports_shown,
                      route_table_shown)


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
        m = re.match(r'^Hardware:\s+([^,]+),', s)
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
    first_serial = None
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
            dev.set_fact('board_id', m.group(1))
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
            dev.units.append({'unit': 'switch %d' % num, 'model': model, 'serial': serial_by_switch.get(num, ''),
                              'ha_role': '', 'ha_state': '',
                              'source': 'show version', 'ref': block.ref()})
        if len(stack_rows) > 1:
            dev.set_fact('ha_mode', 'stack (%d)' % len(stack_rows))
    elif first_serial or dev.facts.get('board_id'):
        dev.units.append({'unit': 'chassis', 'model': dev.facts.get('model', ''),
                          'serial': first_serial or dev.facts.get('board_id', ''), 'ha_role': '', 'ha_state': '',
                          'source': 'show version', 'ref': block.ref()})
    if lic:
        dev.set_fact('license', '; '.join(_unique(lic)))
    return n


def _parse_nxos_version(block, dev, ctx):
    """NX-OS show version (prioridad 2, validado=no)."""
    ctx.platform('cisco_nxos')
    n = 0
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
            dev.set_fact('board_id', m.group(1))
        m = re.match(r'^Device name:\s*(\S+)', s)
        if m:
            ctx.set_hostname(m.group(1), 'show version')
        m = re.match(r'^Kernel uptime is (.+)$', s)
        if m:
            dev.set_fact('uptime', m.group(1))
        m = re.match(r'^Last reset.*Reason:\s*(.+)$', s)
        if m:
            dev.set_fact('last_reload_reason', m.group(1))
    if dev.facts.get('board_id') and not any(u.get('unit') == 'chassis' for u in dev.units):
        dev.units.append({'unit': 'chassis', 'model': dev.facts.get('model', ''), 'serial': dev.facts['board_id'],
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


@register(('cisco',), ['show:2 inventory:3 <REST>', 'failover:2 exec:1 mate show:1 inventory:1 <REST>'])
def parse_inventory(block, dev, ctx):
    """show inventory: NAME/DESCR/PID/VID/SN (sin distinguir mayúsculas)."""
    toks = command_tokens('cisco', block.cmd)
    if toks and casa_palabra(toks[0], 'failover:2'):
        return 0   # inventario de la otra unidad: no es el del equipo
    cur = None
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*NAME:\s*"([^"]*)"\s*,\s*DESCR:\s*"([^"]*)"', t, re.I)
        if m:
            cur = {'name': m.group(1), 'descr': m.group(2), 'pid': '', 'vid': '', 'sn': '', 'ref': block.ref(ln)}
            dev.inventory.append(cur)
            n += 1
            continue
        m = re.match(r'^\s*PID:\s*(.*?)\s*,\s*VID:\s*(.*?)\s*,\s*SN:\s*(.*?)\s*$', t, re.I)
        if m and cur is not None:
            cur['pid'], cur['vid'], cur['sn'] = m.group(1), m.group(2), m.group(3)
    if n == 0:
        return _dell_kv_identity(block, dev, ctx)  # Dell OS9/OS10 'Clave : valor' (validado=no)
    return n


def anotar_failover(dev, fo):
    """Lo que se sabe del failover pasa al equipo: modo, rol, estado y serie de cada unidad."""
    dev.facts['failover'] = fo
    if fo['state']:
        dev.set_fact('ha_mode', 'failover %s' % fo['state'], override=True)
    # Con filtro ('show failover | include This host|Other host') no sale 'Failover On', pero las dos unidades sí
    if fo['state'] == 'On' or (not fo['state'] and fo['this'] and fo['other']):
        for which, serial, unit in (('this', fo['serial_ours'], 'this_host'), ('other', fo['serial_mate'], 'other_host')):
            h = fo[which]
            if h:
                dev.units.append({'unit': unit, 'model': h['model'], 'serial': serial, 'ha_role': h['role'],
                                  'ha_state': h['state'], 'source': 'show failover', 'ref': h['ref']})


def unidades_degradadas(fo):
    """Las unidades del failover que no están como deben: la otra solo está bien en espera o activa."""
    bad = [h for h in (fo.get('this'), fo.get('other')) if h and re.search(r'Failed|Cold Standby|Disabled', h['state'], re.I)]
    other = fo.get('other')
    if other and other['state'] not in ('Standby Ready', 'Active') and other not in bad:
        bad.append(other)
    return bad


@register(('cisco',), 'show:2 failover:1')
def parse_asa_failover(block, dev, ctx):
    """show failover: estado, rol y estado de cada unidad, series Ours/Mate, IPs por unidad."""
    fo = {'state': '', 'unit': '', 'this': None, 'other': None, 'serial_ours': '', 'serial_mate': '',
          'ref': block.ref()}
    host = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^Failover (On|Off)\b', s)
        if m:
            fo['state'] = m.group(1)
            n += 1
            continue
        m = re.match(r'^Failover unit (\S+)', s)
        if m:
            fo['unit'] = m.group(1)
            continue
        m = re.match(r'^Serial Number:\s*Ours\s+(\S+?),\s*Mate\s+(\S+)', s)
        if m:
            fo['serial_ours'], fo['serial_mate'] = m.group(1), m.group(2)
            continue
        m = re.match(r'^(This|Other) host:\s*(\S+)\s*-\s*(.+?)\s*$', s)
        if m:
            host = 'this' if m.group(1) == 'This' else 'other'
            fo[host] = {'role': m.group(2), 'state': m.group(3), 'model': '', 'ifaces': collections.OrderedDict(),
                        'ref': block.ref(ln)}
            n += 1
            continue
        if s.startswith('Stateful Failover'):
            host = None
            continue
        if host:
            m = re.match(r'^slot 0:\s*(\S+)\s+hw/sw', s)
            if m:
                fo[host]['model'] = m.group(1)
                continue
            m = re.match(r'^Interface (\S+) \((\d+\.\d+\.\d+\.\d+)\)', s)
            if m:
                fo[host]['ifaces'][m.group(1)] = m.group(2)
    if fo['state'] == 'On' and not block.has_filter() and not any(t.strip().startswith('Other host:') for _, t in block.lines):
        block.truncated = True   # 1.8.0: siempre muestra las dos unidades, también en activo/activo
    if n:
        dev.flags.add('asa_signature')  # 'show failover' solo existe en ASA/FTD (también con '| include')
    anotar_failover(dev, fo)
    return n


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


IP_BRIEF_RE = re.compile(r'^(?P<if>\S+)\s+(?P<ip>\S+)\s+(?P<ok>YES|NO|\?)\s+(?P<method>\S+)\s+'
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
            rec['oper'] = 'down'
        else:
            rec['admin'] = 'up'
            if rec['oper'] != 'err-disabled':
                rec['oper'] = 'up' if m.group('proto').lower() == 'up' else 'down'
        iface_shown(dev, block, ln, m.group('if'), state='administratively down' if st.startswith('admin') else
                    m.group('proto').lower())
        rec['ip_method'] = m.group('method')
        rec['refs'].append(block.ref(ln))
        rec['status_ref'] = block.ref(ln)   # evidencia de ST-03: la línea del estado, no la configuración
        n += 1
    return n


@register(('cisco',), 'show:2 interfaces:3 status:2')
def parse_ios_int_status(block, dev, ctx):
    """show interfaces status: nombre truncado, connected/notconnect/err-disabled, VLAN/trunk."""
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
                          'dell': True}
            if header:   # los campos de una fila entera: hasta Vlan en Dell; en las demás, sin Type, que puede faltar
                header['fields'] = len(tt[header['status']:header['vlan']].split()) + 1 if header.get('dell') else 4
            continue
        if not tt.strip() or re.match(r'^\s*-{5,}\s*$', tt):
            continue
        port = tt.split()[0]
        name_start = max(header['name'], len(port) + 1)
        name = tt[name_start:header['status']].strip() if len(tt) > name_start else ''
        if name == '--':
            name = ''   # NX-OS: sin descripción
        rest = tt[header['status']:].split()
        if not rest:
            clean = False   # una fila cortada
            continue
        status = rest[0].lower()
        vlan = rest[1] if len(rest) > 1 else ''
        if header.get('dell'):
            extra = {'port_status': rest[0]}
        else:
            extra = {'port_status': rest[0], 'duplex': rest[2] if len(rest) > 2 else '',
                     'speed': rest[3] if len(rest) > 3 else '', 'media_type': ' '.join(rest[4:])}
        if header.get('dell'):
            vlan = tt[header['vlan']:].split()[0] if len(tt) > header['vlan'] and tt[header['vlan']:].split() else ''
            status = {'up': 'connected', 'down': 'notconnect'}.get(status, status)
        if re.match(r'^[A-Za-z][A-Za-z-]*\d[\d/.:]*$', port):
            shown.append((ln, port, port_state(status)))
            clean = clean and len(rest) >= header['fields']   # con menos, es una fila cortada
        elif not re.match(r'^Port\s+Name\s+Status\b', tt):   # el encabezado puede repetirse
            clean = False
        rec = dev.iface(port)
        rec.update((k, v) for k, v in extra.items() if v)
        if name and not rec['description']:
            rec['description_short'] = name
        if status == 'connected':
            rec['oper'] = 'up'
            rec['admin'] = rec['admin'] or 'up'
        elif status == 'disabled':
            rec['admin'] = 'down'
            rec['oper'] = 'down'
        else:
            rec['oper'] = status
            if status in ('notconnect', 'err-disabled'):
                rec['admin'] = rec['admin'] or 'up'
        if vlan:
            rec['vlan'] = vlan
        rec['refs'].append(block.ref(ln))
        rec['status_ref'] = block.ref(ln)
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


def _parse_route_tail(tail):
    """'[110/20] via 10.1.1.1, 5d02h, Vlan10' -> (ad, metric, next_hop, age, interface)."""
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
        if not o:
            continue
        if ROUTE_AGE_RE.match(o):
            age = o
        elif ' ' in o or o in ('onlink', 'inactive', 'blackhole'):
            continue   # FRR/VyOS: 'weight 1', 'label ...', 'onlink' no son interfaces
        else:
            iface = o
    return ad, metric, nh, age, iface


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

    Si la salida es de NX-OS ('ubest/mbest') o de ISE ('Destination Gateway'), se delega (validado=no).
    """
    if any('ubest/mbest' in t for _, t in block.lines[:400]):
        return parse_nxos_routes(block, dev, ctx)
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
    unread = False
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
                pending.update({'ad': ad, 'metric': metric, 'next_hop': nh, 'age': age, 'interface': iface})
                dev.routes.append(pending)
                last = pending
                pending = None
                n += 1
            elif mc and last is not None:
                ad, metric, nh, age, iface = _parse_route_tail(s)
                new = last.copy()
                new.update({'ad': ad, 'metric': metric, 'next_hop': nh, 'age': age, 'interface': iface,
                            'ecmp_index': last['ecmp_index'] + 1, 'ref': block.ref(ln)})
                dev.routes.append(new)
                last = new
                n += 1
            elif pending is not None and s.startswith('is directly connected'):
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
        if not tail:
            pending = route
            continue
        ad, metric, nh, age, iface = _parse_route_tail(tail)
        route.update({'ad': ad, 'metric': metric, 'next_hop': nh, 'age': age, 'interface': iface})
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
    for name in nets:
        route_table_shown(dev, block, name, nets[name], _is_whole_route_table(block) and not unread)
    return n


def ospf_established(state):
    """Adyacencia OSPF completa (FULL)."""
    return (state or '').upper().replace('-', '').split('/')[0] == 'FULL'


OSPF_NBR_RE = re.compile(r'^\s*(?P<id>\d+\.\d+\.\d+\.\d+)\s+(?P<pri>\d+)\s+(?P<state>[A-Za-z0-9-]+(?:/\s*[A-Za-z-]+)?)\s+'
                         r'(?P<t>\S+)\s+(?P<addr>\d+\.\d+\.\d+\.\d+)\s+(?P<if>\S+)')


@register(('cisco', 'edgeos'), ['show:2 ospf:1 neighbor:1', 'show:2 ip:2 ospf:1 neighbor:1'])
def parse_ospf_neighbors(block, dev, ctx):
    """show [ip] ospf neighbor (IOS, ASA/FTD, EdgeOS)."""
    n = 0
    uptime_col = False
    for ln, t in block.lines:
        if 'Neighbor ID' in t and 'State' in t:
            uptime_col = 'Up Time' in t
            continue
        m = OSPF_NBR_RE.match(t.expandtabs())
        if not m:
            continue
        state = re.sub(r'\s+', '', m.group('state'))
        rec = _new_neighbor('ospf', block, ln, neighbor_id=m.group('id'), neighbor_ip=m.group('addr'),
                            local_interface=m.group('if'), state=state,
                            uptime=m.group('t') if uptime_col else '', established=ospf_established(state))
        dev.neighbors.append(rec)
        n += 1
    return n


BGP_ROW_RE = re.compile(r'^\*?(?P<nbr>\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+:[0-9a-fA-F:]*)\s+(?P<v>\d)\s+(?P<as>[\d.]+)\s+'
                        r'(?P<rcvd>\d+)\s+(?P<sent>\d+)\s+(?P<tbl>\d+)\s+(?P<inq>\d+)\s+(?P<outq>\d+)\s+'
                        r'(?P<updown>\S+)\s+(?P<state>.+?)\s*$')


@register(('cisco',), ['show:2 bgp:1 summary:1', 'show:2 ip:2 bgp:1 summary:1', 'show:2 bgp:1 ipv4 unicast:1 summary:1',
                       'show:2 ip:2 bgp:1 ipv4 unicast:1 summary:1', 'show:2 bgp:1 all summary:1',
                       'show:2 bgp:1 vrf <ARG> summary:1'])
def parse_bgp_summary(block, dev, ctx):
    """show [ip] bgp summary: router-id, AS local y estado o prefijos por vecino."""
    n = 0
    in_table = False
    carry = None
    for ln, t in block.lines:
        s = t.strip()
        m = re.search(r'BGP router identifier (\S+?), local AS number (\S+)', s)
        if m:
            dev.set_fact('bgp_router_id', m.group(1))
            dev.set_fact('bgp_local_as', m.group(2))
            continue
        if s.startswith('Neighbor') and 'State/PfxRcd' in s:
            in_table = True
            continue
        if not in_table or not s:
            continue
        if carry is not None:
            s = carry + ' ' + s
            carry = None
        elif re.match(r'^\S+$', s):
            carry = s
            continue
        m = BGP_ROW_RE.match(s)
        if not m:
            continue
        st = m.group('state')
        established = st.isdigit()
        rec = _new_neighbor('bgp', block, ln, neighbor_ip=m.group('nbr'), remote_as=m.group('as'),
                            uptime=m.group('updown'), state='Established' if established else st,
                            prefixes_received=int(st) if established else '', established=established)
        dev.neighbors.append(rec)
        n += 1
    return n


@register(('cisco',), 'show:2 nat:3 detail:1')
def parse_asa_nat_detail(block, dev, ctx):
    """show nat detail: sección manual/auto, línea, tipo, interfaces, original/traducido, contadores."""
    section = ''
    cur = None
    origen = ''   # 1.8.0: la línea 'Source - Origin' abierta; con muchas redes ocupa varias
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        if s.startswith('Source - '):
            origen = s
        elif re.match(r'\w+ - |\d+\s+\(|\w+ NAT Policies', s):
            origen = ''
        elif origen and '%' not in s:   # un mensaje de consola en medio no es parte del origen
            s = origen = origen + (', ' if origen[-1].isalnum() and s[0].isdigit() else ' ') + s
        m = re.match(r'^(Manual|Auto) NAT Policies \(Section (\d+)\)', s)
        if m:
            if m.group(1) == 'Auto':
                section = 'auto'
            else:
                section = 'manual' if m.group(2) == '1' else 'manual-after-auto'
            cur = None
            continue
        m = re.match(r'^(\d+)\s+\((\S+?)\)\s+to\s+\((\S+?)\)\s+(?:after-auto\s+)?(source|destination)\s+(static|dynamic)\b(.*)$',
                     s)
        if m and not t[:1].isspace():
            cur = {'section': section, 'line': int(m.group(1)), 'type': m.group(5), 'real_if': m.group(2),
                   'mapped_if': m.group(3), 'original': '', 'translated': '', 'translate_hits': '',
                   'untranslate_hits': '', 'spec': m.group(6).strip(), 'ref': block.ref(ln), 'dst_original': '',
                   'dst_translated': '', 'service': ''}
            dev.nat.append(cur)
            n += 1
            continue
        if cur is None:
            continue
        m = re.search(r'translate_hits\s*=\s*(\d+),\s*untranslate_hits\s*=\s*(\d+)', s)
        if m:
            cur['translate_hits'], cur['untranslate_hits'] = int(m.group(1)), int(m.group(2))
            continue
        m = re.match(r'^Source - Origin:\s*(.+?),\s*Translated(?: \(PAT\))?:\s*(.+?)\s*$', s)
        if m:
            cur['original'], cur['translated'] = m.group(1).strip(), m.group(2).strip()
            continue
        m = re.match(r'^Destination - Origin:\s*(.+?),\s*Translated(?: \(PAT\))?:\s*(.+?)\s*$', s)
        if m:
            cur['dst_original'], cur['dst_translated'] = m.group(1).strip(), m.group(2).strip()
            continue
        m = re.match(r'^Service - (.+)$', s)
        if m:
            cur['service'] = m.group(1).strip()
    if cur is not None and not cur['original'] and not block.has_filter() and 'detail' in block.cmd.lower():
        dev.nat.pop()   # 1.8.0: 'detail' escribe el origen de cada regla; a la última se le cortó
        block.truncated = True
        n -= 1
    return n


ADDR_START = ('any', 'any4', 'any6', 'host', 'object', 'object-group', 'interface', 'ifc')
PORT_OPS = ('eq', 'neq', 'lt', 'gt', 'range')


def port_number(tok):
    """Nombre o número de puerto -> número (None si desconocido)."""
    if tok is None:
        return None
    t = tok.lower()
    if t.isdigit():
        return int(t)
    return PORT_NAMES.get(t)


def _take_addr(toks, i):
    """Lee una dirección de una ACE ASA desde toks[i]. Devuelve (texto, i_nuevo)."""
    if i >= len(toks):
        return '', i
    t = toks[i]
    if t in ('any', 'any4', 'any6'):
        return 'any', i + 1
    if t == 'host' and i + 1 < len(toks):
        return toks[i + 1] + '/32' if is_ipv4(toks[i + 1]) else toks[i + 1], i + 2
    if t in ('object', 'object-group', 'interface', 'object-group-network-service', 'fqdn') and i + 1 < len(toks):
        return '%s %s' % (t, toks[i + 1]), i + 2
    if t in ('user', 'user-group', 'object-group-user', 'security-group', 'object-group-security') and i + 1 < len(toks):
        return _take_addr(toks, i + 2)
    if is_ipv4(t) and i + 1 < len(toks) and is_ipv4(toks[i + 1]):
        net = make_net(t, toks[i + 1])
        return (str(net) if net is not None else '%s %s' % (t, toks[i + 1])), i + 2
    if '/' in t or ':' in t:
        return t, i + 1
    return t, i + 1


def _take_port(toks, i):
    """Lee un operador de puerto (eq/range/lt/gt/neq). Devuelve (texto, i_nuevo)."""
    if i >= len(toks):
        return '', i
    op = toks[i]
    if op == 'eq' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return (str(p) if p is not None else toks[i + 1]), i + 2
    if op == 'range' and i + 2 < len(toks):
        a, b = port_number(toks[i + 1]), port_number(toks[i + 2])
        return '%s-%s' % (a if a is not None else toks[i + 1], b if b is not None else toks[i + 2]), i + 3
    if op == 'lt' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return ('0-%d' % (p - 1) if p else 'lt ' + toks[i + 1]), i + 2
    if op == 'gt' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return ('%d-65535' % (p + 1) if p is not None else 'gt ' + toks[i + 1]), i + 2
    if op == 'neq' and i + 1 < len(toks):
        return 'neq ' + toks[i + 1], i + 2
    return '', i


def parse_ace_body(body, net_group=None):
    """Interpreta el cuerpo de una ACE de ASA/FTD (desde la acción).

    net_group(nombre) -> True si el object-group es de red (se conoce en la configuración); resuelve la
    ambigüedad 'object-group A object-group B' (A puede ser grupo de puertos de origen o red destino).
    """
    ace = {'action': '', 'protocol': '', 'src_if': '', 'src': '', 'src_port': '', 'dst_if': '', 'dst': '',
           'dst_port': '', 'rule_id': '', 'hitcnt': None, 'inactive': False, 'log': False}
    m = re.search(r'\(hitcnt=(\d+)\)', body)
    if m:
        ace['hitcnt'] = int(m.group(1))
    if re.search(r'\binactive\b', body):
        ace['inactive'] = True
    m = re.search(r'\brule-id (\d+)', body)
    if m:
        ace['rule_id'] = m.group(1)
    m = re.search(r'\btime-range (\S+)', body)
    if m:
        ace['time_range'] = m.group(1)   # ACE condicionada: no cubre siempre a las siguientes
    if re.search(r'\b(?:log|event-log)\b', body):
        ace['log'] = True
    core = re.split(r'\s(?:rule-id|log|event-log|time-range|inactive|\(hitcnt=)', ' ' + body, maxsplit=1)[0].split()
    if not core:
        return ace
    i = 0
    ace['action'] = core[i].lower()
    i += 1
    if i < len(core):
        if core[i] in ('object-group', 'object') and i + 1 < len(core):
            ace['protocol'] = '%s %s' % (core[i], core[i + 1])
            i += 2
        else:
            ace['protocol'] = core[i].lower()
            i += 1
    if i + 1 < len(core) and core[i] == 'ifc':
        ace['src_if'] = core[i + 1]
        i += 2
    ace['src'], i = _take_addr(core, i)
    if i < len(core) and core[i] in PORT_OPS:
        ace['src_port'], i = _take_port(core, i)
    elif (i + 2 < len(core) and core[i] == 'object-group' and
          not (net_group is not None and net_group(core[i + 1]))):
        nxt = core[i + 2]
        src_port = False
        if nxt != 'object-group' and (nxt in ADDR_START or is_ipv4(nxt)):
            src_port = True   # 'object-group A host X': A solo puede ser de puertos de origen
        elif nxt == 'object-group' and i + 3 < len(core):
            # 'object-group A object-group B': lo habitual es destino A + puertos destino B; A es de puertos de origen
            # solo si después de B sigue la especificación de puertos destino, o si B es un grupo de red conocido.
            after = core[i + 4:]
            if (after and (after[0] in PORT_OPS or after[0] == 'object-group')) or \
                    (net_group is not None and net_group(core[i + 3])):
                src_port = True
        if src_port:
            ace['src_port'] = 'object-group ' + core[i + 1]
            i += 2
    if i + 1 < len(core) and core[i] == 'ifc':
        ace['dst_if'] = core[i + 1]
        i += 2
    ace['dst'], i = _take_addr(core, i)
    if i < len(core) and core[i] in PORT_OPS:
        ace['dst_port'], i = _take_port(core, i)
    elif i + 1 < len(core) and core[i] in ('object-group', 'object'):   # 1.8.0: también 'object SERVICIO'
        ace['dst_port'] = '%s %s' % (core[i], core[i + 1])
        i += 2
    elif i < len(core) and ace['protocol'] in ('icmp', 'icmp6', '1', '58'):
        ace['dst_port'] = core[i]  # tipo ICMP (echo, unreachable, número...)
        i += 1
    return ace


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
    for ln, t in block.lines:
        s = t.strip()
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
        if kind == 'standard':
            # ACL estándar (split tunnel, route-map): la dirección es el destino
            base['acl_kind'] = 'standard'
            parts = re.split(r'\s(?:\(hitcnt=|0x[0-9a-f]+\b)', ' ' + body, maxsplit=1)[0].split()
            ace = parse_ace_body(body)
            ace['action'] = parts[0].lower() if parts else ''
            ace['protocol'] = 'ip'
            ace['src'] = 'any'
            ace['src_port'] = ace['dst_port'] = ''
            ace['dst'] = _take_addr(parts, 1)[0] if len(parts) > 1 else 'any'
        else:
            if net_groups is None:
                net_groups = set(o['name'] for o in dev.objects if o['kind'] == 'object-group network')
            ace = parse_ace_body(body, net_group=net_groups.__contains__ if net_groups else None)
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
    is_asa = any(t.startswith(('ASA Version', 'NGFW Version', ': Saved', ': Written by', ': Serial Number',
                               ': Hardware:', ' nameif ')) for _, t in lines)
    if lines and RANCID_HEADER_RE.match(lines[0][1]):
        _parse_rancid_cisco_header(block, dev, ctx, is_asa)
    tokens = command_tokens('cisco', block.cmd)
    extra = [x for x in tokens[2:] if x.lower() not in ('all',)]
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


def _parse_rancid_cisco_header(block, dev, ctx, is_asa):
    """Encabezado de comentarios de un respaldo RANCID de Cisco: modelo, series, versión e inventario.

    Formato tomado de respaldos reales de RANCID (IOS-XE y ASA en Firepower); otras variantes, validado=no.
    """
    serials = []
    slots = []
    ha = {}
    inv = None
    n = 0
    for ln, t in block.lines:
        if not t.strip():
            continue
        if not t.startswith('!'):
            break  # el encabezado termina con la primera línea de configuración
        s = t[1:].strip()
        m = re.match(r'^Chassis type:\s*(\S+)(.*)$', s)
        if m:
            dev.set_fact('model_rancid', m.group(1))
            if re.search(r'\bPIX\b|\bASA\b', m.group(2)):
                ctx.platform('cisco_asa')
            n += 1
            continue
        m = re.match(r'^Serial Number:\s*(\S+)\s*$', s)
        if m:
            if m.group(1) not in serials:
                serials.append(m.group(1))
            continue
        m = re.match(r'^Image: Software:\s*([^,]+),\s*([^,]+),', s)
        if m:
            image, version = m.group(1).strip(), m.group(2).strip()
            xe = bool(re.search(r'IOSXE|IOS-XE|CAT9K', image))
            ctx.platform('cisco_iosxe' if xe else 'cisco_ios')
            dev.set_fact('sw_version', strip_version_zeros(version) if xe else version)
            n += 1
            continue
        m = re.match(r'^Slot (\d+): type (\S+)\s+(\S+)', s)
        if m:
            slots.append((int(m.group(1)), m.group(2), m.group(3)))
            continue
        m = re.match(r'^(Active|Standby):PID:(\S+?),SN:(\S+)', s)
        if m:
            ha[m.group(3)] = m.group(1).lower()
            continue
        m = re.match(r'^NAME:\s*"([^"]*)"\s*,\s*DESCR:\s*"([^"]*)"', s)
        if m:
            inv = {'name': m.group(1), 'descr': m.group(2), 'pid': '', 'vid': '', 'sn': '', 'ref': block.ref(ln)}
            dev.inventory.append(inv)
            continue
        m = re.match(r'^(PID|VID|SN):\s*(.*?)\s*$', s)
        if m and inv is not None:
            inv[m.group(1).lower()] = m.group(2)
    model = dev.facts.get('model_rancid', '')
    if slots:
        for num, smodel, sn in sorted(set(slots)):
            dev.units.append({'unit': 'switch %d' % num, 'model': smodel, 'serial': sn, 'ha_role': ha.get(sn, ''),
                              'ha_state': '', 'source': 'RANCID', 'ref': block.ref(block.line_start)})
        if len(slots) > 1:
            dev.set_fact('ha_mode', 'stack (%d)' % len(set(slots)))
    elif serials:
        for i, sn in enumerate(serials, 1):
            dev.units.append({'unit': 'chassis' if len(serials) == 1 else 'unit %d' % i, 'model': model, 'serial': sn,
                              'ha_role': ha.get(sn, ''), 'ha_state': '', 'source': 'RANCID',
                              'ref': block.ref(block.line_start)})
    if is_asa and serials:
        dev.set_fact('serial', serials[0])
    return n


def _snmp_host_version(toks):
    """Versión SNMP de una línea snmp-server host (ASA usa v1 por defecto si hay comunidad)."""
    if 'version' in toks:
        i = toks.index('version')
        return toks[i + 1] if i + 1 < len(toks) else ''
    return '1' if ('community' in toks or not any(x in toks for x in ('v3',))) else ''


def _new_acl_row(acl, line_no, ref_):
    return {'acl': acl, 'line': line_no, 'row_type': 'ace', 'rule_id': '', 'rule_name': '', 'action': '',
            'protocol': '', 'src_if': '', 'src': '', 'src_port': '', 'dst_if': '', 'dst': '', 'dst_port': '',
            'hitcnt': None, 'inactive': False, 'children': 0, 'parent': None, 'ref': ref_, 'remark': ''}


def _acl_remark_info(body):
    """remark de FTD: (rule_id, nombre, (política, sección)) o Nones."""
    mr = re.match(r'^rule-id (\d+):\s*(.*)$', body)
    if not mr:
        return None, None, None
    rid, text = mr.group(1), mr.group(2)
    name = section = None
    mm = re.match(r'^(?:L7 RULE|L4 RULE|RULE):\s*(.+?)\s*$', text)
    if mm:
        name = mm.group(1)
    mm = re.match(r'^ACCESS POLICY:\s*(.+?)\s*-\s*(Mandatory|Default)\s*$', text)
    if mm:
        section = (mm.group(1), mm.group(2))
    mm = re.match(r'^PREFILTER POLICY:\s*(.+?)\s*$', text)
    if mm:
        section = (mm.group(1), 'prefilter')
    return rid, name, section


def _config_acl_row(dev, toks, line, ref_, block_id):
    """Una línea 'access-list NOMBRE extended|remark|standard ...' de la configuración ASA/FTD.

    Las líneas se numeran por ACL en el orden de la configuración (igual que 'show access-list') y no
    traen contadores. Se usan solo si la ACL no se capturó con 'show access-list'.
    """
    acl = toks[1]
    rest = toks[2:]
    if rest and rest[0] == 'line' and len(rest) > 1 and rest[1].isdigit():
        rest = rest[2:]
    if not rest or rest[0] not in ('extended', 'remark', 'standard', 'advanced', 'webtype', 'ethertype'):
        return None
    counter = dev.__dict__.setdefault('_acl_line_counter', {})
    key = (block_id, acl)
    counter[key] = counter.get(key, 0) + 1
    row = _new_acl_row(acl, counter[key], ref_)
    row['source'] = 'config'
    row['cfg_block'] = block_id
    body = line.split(None, 2)[2] if len(line.split(None, 2)) > 2 else ''
    body = re.sub(r'^line \d+ ', '', body)
    kind, _, body = body.partition(' ')
    if kind == 'remark':
        row['row_type'] = 'remark'
        row['remark'] = body
        rid, name, section = _acl_remark_info(body)
        if rid:
            row['rule_id'] = rid
            meta = dev.acl_meta.setdefault(acl, {'applied': []})
            if name:
                meta.setdefault('cfg_rule_names', {}).setdefault(rid, name)
            if section:
                meta.setdefault('cfg_rule_sections', {})[rid] = section
        return row
    if kind == 'standard':
        parts = body.split()
        row['acl_kind'] = 'standard'
        row['action'] = parts[0].lower() if parts else ''
        row['protocol'] = 'ip'
        row['src'] = 'any'
        row['dst'], _i = _take_addr(parts, 1) if len(parts) > 1 else ('any', 0)
        return row
    net_groups = set(o['name'] for o in dev.objects if o['kind'] == 'object-group network')
    row.update(parse_ace_body(body, net_group=net_groups.__contains__))
    return row


def _parse_asa_config(block, dev, ctx):
    n = 0
    ctxl = None
    cur_if = None
    obj = None
    for ln, t in block.lines:
        if not t.strip():
            continue
        r = block.ref(ln)
        if t.startswith('!'):
            ctxl = None
            continue
        if not t[0].isspace():
            s = t.strip()
            toks = s.split()
            ctxl = None
            k = toks[0]
            if k in ('ASA', 'NGFW') and len(toks) >= 3 and toks[1] == 'Version':
                dev.set_fact('ngfw_version' if k == 'NGFW' else 'asa_config_version', toks[2])
                ctx.platform('cisco_ftd' if k == 'NGFW' else 'cisco_asa')
            elif k == 'hostname' and len(toks) > 1:
                dev.set_fact('config_hostname', toks[1])
                ctx.set_hostname(toks[1], 'config')
            elif k == 'interface' and len(toks) > 1:
                ctxl = 'interface'
                cur_if = dev.iface(toks[1])
                if cur_if['management_only'] is None:
                    cur_if['management_only'] = False
                cur_if['refs'].append(r)
                cur_if['in_config'] = True
                n += 1
            elif k in ('object', 'object-group') and len(toks) >= 3:
                ctxl = 'object'
                kind = '%s %s' % (k, toks[1])
                # 'object network X' aparece dos veces en la configuración del ASA (definición y bloque 'nat'):
                # es el mismo objeto de este bloque de configuración
                oidx = dev.__dict__.setdefault('_obj_index', {})
                obj = oidx.get((id(block), kind, toks[2]))
                if obj is None:
                    obj = {'kind': kind, 'name': toks[2], 'members': [], 'ref': r,
                           'proto': toks[3] if len(toks) > 3 else ''}
                    oidx[(id(block), kind, toks[2])] = obj
                    dev.objects.append(obj)
                n += 1
            elif k == ':' and s.startswith(': Hardware:'):
                hw = s.split(':', 2)[2].split(',')[0].strip()
                if hw:
                    dev.set_fact('hw_model', hw)
            elif k == ':' and s.startswith(': Serial Number:'):
                dev.set_fact('serial', s.split(':', 2)[2].strip())
            elif k == 'access-list' and len(toks) >= 3:
                for i, tok in enumerate(toks[:-1]):
                    if tok in ('object-group', 'object'):
                        dev.cfg['acl_object_refs'].append(toks[i + 1])
                row = _config_acl_row(dev, toks, s, r, '%s:%s' % (block.file, block.line_start))
                if row is not None:
                    dev.cfg['acl_config_rows'].append(row)
            elif k == 'access-group' and len(toks) >= 3:
                # access-group NOMBRE global | in|out interface IF [control-plane]
                cp = toks[-1] == 'control-plane'
                ifname = toks[4] if len(toks) > 4 and toks[3] == 'interface' else toks[-1]
                applied = 'global' if toks[2] == 'global' else '%s:%s' % (toks[2], ifname)
                meta = dev.acl_meta.setdefault(toks[1], {'applied': []})
                meta.setdefault('applied', [])
                if applied not in meta['applied']:
                    meta['applied'].append(applied)
                if cp:
                    meta['control_plane'] = True
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'ospf':
                ctxl = 'ospf'
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'bgp':
                ctxl = 'bgp'
                dev.set_fact('bgp_local_as_cfg', toks[2])
            elif k == 'logging' and len(toks) >= 4 and toks[1] == 'host':
                dev.cfg['logging_hosts'].append({'value': s, 'ref': r})
            elif k == 'ntp' and len(toks) >= 3 and toks[1] in ('server', 'peer'):
                dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
            elif k == 'snmp-server' and len(toks) >= 2:
                if toks[1] == 'community':
                    dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
                elif toks[1] == 'host':
                    ver = _snmp_host_version(toks)
                    if ver in ('1', '2c') and 'community' in toks:
                        dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
                    elif ver == '3':
                        dev.cfg['snmp_v3'].append({'value': s, 'ref': r})
                elif toks[1] in ('user', 'group') and 'v3' in toks:
                    dev.cfg['snmp_v3'].append({'value': s, 'ref': r})
            elif k in ('ssh', 'http', 'telnet') and len(toks) >= 4 and is_ipv4(toks[1]) and is_ipv4(toks[2]):
                dev.cfg[k + '_access'].append({'net': toks[1], 'mask': toks[2], 'if': toks[3], 'value': s, 'ref': r})
            elif k in ('ssh', 'http', 'telnet') and len(toks) >= 3 and '/' in toks[1] and ':' in toks[1]:
                dev.cfg[k + '_access'].append({'net': toks[1], 'mask': '', 'if': toks[2], 'value': s, 'ref': r,
                                               'v6': True})
            elif s.startswith('http server enable'):
                dev.cfg['http_server'].append({'value': s, 'ref': r})
            elif k in ('aaa', 'aaa-server'):
                dev.cfg['aaa'].append({'value': s, 'ref': r})
            elif k == 'clock' and len(toks) >= 3 and toks[1] == 'timezone':
                dev.cfg['timezone'].append({'value': ' '.join(toks[2:]), 'ref': r})
            elif k == 'clock' and len(toks) >= 3 and toks[1] == 'summer-time':
                dev.cfg['summer_time'].append({'value': ' '.join(toks[2:]), 'ref': r})   # 1.5.0 (D27)
            elif k == 'tunnel-group' and len(toks) >= 4 and toks[2] == 'type':
                dev.cfg['vpn_peers'].append({'value': toks[1], 'type': toks[3], 'ref': r})
            elif k == 'route' and len(toks) >= 5:
                dev.cfg['static_routes'].append({'value': s, 'ref': r})
                _config_route(dev, toks[1], toks[2], toks[3], toks[4], toks[5] if len(toks) > 5 and
                              toks[5].isdigit() else '1', r, 'static_config')
            elif k == 'nat' and len(toks) >= 4 and toks[1].startswith('('):
                _config_nat(dev, s, toks, r, None)
            elif toks[:3] == ['failover', 'lan', 'unit'] and len(toks) > 3:
                dev.set_fact('failover_lan_unit', toks[3].capitalize())
                dev.set_fact('failover_lan_unit_ref', r)
            elif s == 'failover':
                dev.set_fact('failover_configured', True)
            continue
        s = t.strip()
        toks = s.split()
        if ctxl == 'object' and obj is not None and toks[0] == 'nat' and len(toks) >= 3 and \
                toks[1].startswith('(') and obj['kind'] == 'object network':
            _config_nat(dev, s, toks, r, obj['name'])
        if ctxl == 'interface' and cur_if is not None:
            if toks[0] == 'nameif' and len(toks) > 1:
                cur_if['nameif'] = toks[1]
            elif toks[0] == 'security-level' and len(toks) > 1:
                cur_if['security_level'] = toks[1]
            elif toks[:2] == ['ip', 'address'] and len(toks) >= 4 and is_ipv4(toks[2]):
                cur_if['ipv4'] = toks[2]
                plen = mask_to_len(toks[3])
                cur_if['prefix_len'] = plen if plen is not None else ''
                if 'standby' in toks:
                    i = toks.index('standby')
                    if i + 1 < len(toks):
                        cur_if['standby_ip'] = toks[i + 1]
            elif toks[0] == 'description':
                cur_if['description'] = s[len('description'):].strip()
            elif toks[0] == 'shutdown':
                cur_if['admin'] = 'down'
                cur_if['cfg_shutdown'] = True
            elif toks[0] == 'management-only':
                cur_if['management_only'] = True
            elif toks[0] == 'vlan' and len(toks) > 1:
                cur_if['vlan'] = toks[1]
            elif toks[:2] == ['vrf', 'forwarding'] and len(toks) > 2:
                cur_if['vrf'] = toks[2]
        elif ctxl == 'object' and obj is not None and not (toks[0] == 'nat' and obj['kind'] == 'object network'):
            obj['members'].append(s)   # el bloque 'nat' de un object network es una regla NAT, no un miembro
        elif ctxl == 'ospf' and toks[0] == 'router-id' and len(toks) > 1:
            dev.cfg['ospf_router_id'].append({'value': toks[1], 'ref': r})
        elif ctxl == 'bgp' and toks[:2] == ['bgp', 'router-id'] and len(toks) > 2:
            dev.cfg['bgp_router_id'].append({'value': toks[2], 'ref': r})
    return n


def config_iface_vrf(toks):
    """VRF de una línea de interfaz: '[ip] vrf forwarding X' (IOS, ASA) o 'vrf member X' (NX-OS); None si es otra línea.
    'vrf member default' es la tabla global: ''."""
    if toks[:2] == ['vrf', 'member'] and len(toks) > 2:
        return '' if toks[2] == 'default' else toks[2]
    if (toks[:2] == ['vrf', 'forwarding'] or toks[:3] == ['ip', 'vrf', 'forwarding']) and len(toks) >= 3:
        return toks[-1]
    return None


def config_syslog_server(line, firewall):
    """(servidor, nameif en ASA y FTD o VRF en IOS y NX-OS) de una línea 'logging host|server ...', o None. La VRF es ''
    si la línea no la nombra."""
    toks = line.split()
    if line[:1].isspace() or toks[:1] != ['logging'] or len(toks) < 2:
        return None
    if firewall:
        return (toks[3], toks[2]) if toks[1] == 'host' and len(toks) > 3 else None
    rest = toks[2:] if toks[1] in ('host', 'server') else toks[1:] if is_ipv4(toks[1].split(':')[0]) else []
    vrf = ''
    for i, x in enumerate(rest[:-1]):
        if x in ('vrf', 'use-vrf'):
            vrf, rest = rest[i + 1], rest[:i] + rest[i + 2:]
            break
    rest = rest[1:] if rest[:1] == ['ipv6'] else rest
    if not rest:
        return None
    return rest[0].split(':')[0] if is_ipv4(rest[0].split(':')[0]) else rest[0], vrf


def _parse_ios_config(block, dev, ctx):
    n = 0
    ctxl = None
    cur_if = None
    cur_line = None
    cur_vrf = None
    cur_vlans = []
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        r = block.ref(ln)
        if s.startswith('!VLAN:'):
            _rancid_vlan_line(dev, s, r)
            continue
        if s.startswith('!'):
            m = re.match(r'^!\s*Last configuration change at (.+?)(?:\s+by\s+(\S+))?\s*$', s)
            if m:
                val = normalize_cisco_timestamp(m.group(1))
                if m.group(2):
                    val += ' by ' + m.group(2)
                dev.set_fact('last_config_change', val)
            m = re.match(r'^!Running configuration last done at:\s*(.+?)\s*$', s)   # NX-OS, sin zona (1.8.0, R-10)
            if m:
                dev.set_fact('last_config_change', m.group(1))
            if not t[:1].isspace():
                ctxl = None
            continue
        toks = s.split()
        if not t[0].isspace():
            ctxl = None
            k = toks[0]
            if k == 'hostname' and len(toks) > 1:
                dev.set_fact('config_hostname', toks[1])
                ctx.set_hostname(toks[1], 'config')
            elif k == 'version' and len(toks) > 1:
                dev.set_fact('config_version', toks[1])
            elif k == 'interface' and len(toks) > 1:
                ctxl = 'interface'
                cur_if = dev.iface(toks[1])
                cur_if['refs'].append(r)
                cur_if['in_config'] = True
                n += 1
            elif (toks[:2] == ['vrf', 'definition'] or toks[:2] == ['ip', 'vrf']) and len(toks) > 2:
                ctxl = 'vrf'
                cur_vrf = dev.vrfs.setdefault(toks[2], {'rd': '', 'interfaces': [], 'ref': r})
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'ospf':
                ctxl = 'ospf'
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'bgp':
                ctxl = 'bgp'
                dev.set_fact('bgp_local_as_cfg', toks[2])
            elif s == 'ip http server':
                dev.cfg['ios_http_server'].append({'value': s, 'ref': r})
            elif s == 'feature telnet':
                dev.cfg['telnet_access'].append({'value': s, 'ref': r})   # NX-OS
            elif s.startswith('ip http secure-server'):
                dev.cfg['ios_https_server'].append({'value': s, 'ref': r})
            elif k == 'logging' and len(toks) >= 2 and (toks[1] in ('host', 'server') or
                                                        is_ipv4(toks[1].split(':')[0])):
                dev.cfg['logging_hosts'].append({'value': s, 'ref': r})
            elif k == 'ntp' and len(toks) >= 3 and toks[1] in ('server', 'peer'):
                dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
            elif k == 'snmp-server' and len(toks) >= 2:
                if toks[1] == 'community':
                    dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
                elif toks[1] == 'host' and 'version 3' not in s:
                    dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
                elif toks[1] in ('user', 'group') and 'v3' in toks:
                    dev.cfg['snmp_v3'].append({'value': s, 'ref': r})
            elif k == 'line' and len(toks) >= 2:
                ctxl = 'line'
                cur_line = {'name': s, 'vty': toks[1] == 'vty', 'access_class': '', 'transport': None, 'ref': r}
                dev.cfg['lines'].append(cur_line)
            elif k == 'clock' and len(toks) >= 3 and toks[1] == 'timezone':
                dev.cfg['timezone'].append({'value': ' '.join(toks[2:]), 'ref': r})
            elif k == 'clock' and len(toks) >= 3 and toks[1] == 'summer-time':
                dev.cfg['summer_time'].append({'value': ' '.join(toks[2:]), 'ref': r})   # 1.5.0 (D27)
            elif k == 'aaa' or (k in ('tacacs', 'radius') and len(toks) > 1 and toks[1] == 'server') or \
                    k in ('tacacs-server', 'radius-server'):
                dev.cfg['aaa'].append({'value': s, 'ref': r})
                if k in ('tacacs', 'radius'):
                    ctxl = 'aaa_server'
            elif s == 'service password-encryption':
                dev.cfg['password_encryption'].append({'value': s, 'ref': r})
            elif k == 'ip' and len(toks) >= 3 and toks[1] == 'route':
                dev.cfg['static_routes'].append({'value': s, 'ref': r})
                _ios_config_route(dev, toks, r)
            elif k == 'vlan' and len(toks) == 2 and re.match(r'^\d[\d,-]*$', toks[1]):
                ctxl = 'vlan'
                cur_vlans = expand_vlan_list(toks[1])
                for v in cur_vlans:
                    dev.cfg['vlans_cfg'].append({'vlan': v, 'name': '', 'ref': r})
            continue
        if ctxl == 'vlan' and toks[0] == 'name' and len(toks) > 1:
            for e in dev.cfg['vlans_cfg']:
                if e['vlan'] in cur_vlans:
                    e['name'] = ' '.join(toks[1:])
            continue
        if ctxl == 'interface' and cur_if is not None:
            if toks[:2] == ['ip', 'address'] and len(toks) >= 3 and re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', toks[2]):
                ip, plen = toks[2].split('/')  # Dell OS10: ip address A/len
                if 'secondary' in toks:
                    cur_if['secondary'].append(toks[2])
                else:
                    cur_if['ipv4'], cur_if['prefix_len'] = ip, int(plen)
            elif toks[:2] == ['ip', 'address'] and len(toks) >= 4 and is_ipv4(toks[2]):
                plen = mask_to_len(toks[3])
                if 'secondary' in toks:
                    cur_if['secondary'].append('%s/%s' % (toks[2], plen))
                else:
                    cur_if['ipv4'] = toks[2]
                    cur_if['prefix_len'] = plen if plen is not None else ''
            elif toks[0] == 'description':
                cur_if['description'] = s[len('description'):].strip()
            elif toks[0] == 'shutdown':
                cur_if['admin'] = 'down'
                cur_if['cfg_shutdown'] = True
            elif toks[:2] == ['vrf', 'member'] and len(toks) > 2:   # NX-OS (1.8.0, R-06)
                cur_if['vrf'] = config_iface_vrf(toks)
                dev.flags.add('vrf_member')
            elif config_iface_vrf(toks) is not None:
                vname = config_iface_vrf(toks)
                cur_if['vrf'] = vname
                v = dev.vrfs.setdefault(vname, {'rd': '', 'interfaces': [], 'ref': r})
                if cur_if['interface'] not in v['interfaces']:
                    v['interfaces'].append(cur_if['interface'])
            elif toks[:3] == ['switchport', 'access', 'vlan'] and len(toks) > 3:
                cur_if['vlan'] = toks[3]
                cur_if['access_vlan'] = toks[3]
                cur_if.setdefault('vlan_ref', r)
            elif toks[:3] == ['switchport', 'mode', 'trunk']:
                cur_if['vlan'] = 'trunk'
                cur_if['switchport_mode'] = 'trunk'
            elif toks[:3] == ['switchport', 'mode', 'access']:
                cur_if['switchport_mode'] = 'access'
            elif toks[:4] == ['switchport', 'trunk', 'allowed', 'vlan'] and len(toks) > 4:
                lst = toks[5] if toks[4] == 'add' and len(toks) > 5 else toks[4]
                cur_if.setdefault('trunk_ref', r)
                if toks[4] in ('none', 'all', 'except', 'remove'):
                    cur_if['trunk_allowed'] = toks[4]
                else:
                    prev = cur_if.get('trunk_allowed') if toks[4] == 'add' else ''
                    cur_if['trunk_allowed'] = (prev + ',' + lst) if prev and prev not in ('all', 'none') else lst
            elif toks[0] == 'channel-group' and len(toks) >= 2 and toks[1].isdigit():
                mode = toks[3] if len(toks) > 3 and toks[2] == 'mode' else ''
                dev.cfg['channel_groups'].append({'iface': cur_if['interface'], 'group': toks[1], 'mode': mode,
                                                  'ref': r})
        elif ctxl == 'vrf' and cur_vrf is not None and toks[0] == 'rd' and len(toks) > 1:
            cur_vrf['rd'] = toks[1]
        elif ctxl == 'ospf' and toks[0] == 'router-id' and len(toks) > 1:
            dev.cfg['ospf_router_id'].append({'value': toks[1], 'ref': r})
        elif ctxl == 'bgp' and toks[:2] == ['bgp', 'router-id'] and len(toks) > 2:
            dev.cfg['bgp_router_id'].append({'value': toks[2], 'ref': r})
        elif ctxl == 'line' and cur_line is not None:
            if toks[0] == 'access-class' and len(toks) > 1:
                cur_line['access_class'] = toks[1]
            elif toks[:2] == ['transport', 'input']:
                cur_line['transport'] = [x.lower() for x in toks[2:]]
    return n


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
            m = re.match(r'^Interface:\s*(\S+?)\s*,\s*Port ID \(outgoing port\):\s*(\S+(?: \d+)?)\s*$', s)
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
            m = re.match(r'^(?:Local Intf|Local Port id):\s*(\S+)', s, re.I)
            if m:
                d['local'] = m.group(1)
                first_ln = ln
                continue
            m = re.match(r'^Management Address:\s*(\d+\.\d+\.\d+\.\d+)', s, re.I)
            if m and 'ip' not in d:
                d['ip'] = m.group(1)
                continue
            m = re.match(r'^Port id:\s*(\S+)', s, re.I)
            if m:
                d['remote'] = m.group(1)
                continue
            m = re.match(r'^System Name:\s*(.*)$', s, re.I)
            if m:
                d['name'] = m.group(1).strip().strip('"')
                continue
            m = re.match(r'^Chassis id:\s*(\S+)', s, re.I)
            if m:
                d['chassis'] = m.group(1)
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
        if d.get('local') and (d.get('name') or d.get('chassis')):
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


def parse_vrf_other(block, dev, ctx):
    """show vrf (NX-OS 'VRF-Name VRF-ID State' / FTD 'Name VRF ID ... Interfaces')."""
    n = 0
    header = None
    for ln, t in block.lines:
        tt = t.expandtabs()
        if header is None:
            if re.search(r'VRF-Name\s+VRF-ID', tt) or re.search(r'Name\s+VRF ID', tt):
                header = 'nx' if 'VRF-Name' in tt else 'ftd'
            continue
        toks = tt.split()
        if len(toks) < 2:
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
        rec['oper'] = m.group(3)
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
            nh = m.group(1).strip()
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
    return n
