# -*- coding: utf-8 -*-
"""Configuración de IOS, IOS-XE, NX-OS y Dell, y encabezado de RANCID"""

import re

from ..ipv4 import is_ipv4, mask_to_len
from ..modelo import iface_key
from ..util import normalize_cisco_timestamp, strip_version_zeros
from .comunes import _ios_config_route, _rancid_vlan_line, expand_vlan_list, nombre_iface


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
    cur_ospf = ''
    passive = []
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
            elif k == 'interface' and nombre_iface(toks):
                ctxl = 'interface'
                cur_if = dev.iface(nombre_iface(toks))
                cur_if['refs'].append(r)
                cur_if['in_config'] = True
                n += 1
            elif (toks[:2] == ['vrf', 'definition'] or toks[:2] == ['ip', 'vrf']) and len(toks) > 2:
                ctxl = 'vrf'
                cur_vrf = dev.vrfs.setdefault(toks[2], {'rd': '', 'interfaces': [], 'ref': r})
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'ospf':
                ctxl = 'ospf'
                cur_ospf = toks[2]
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
        elif ctxl == 'ospf' and 'passive-interface' in toks[:2] and toks[-1] != 'passive-interface':
            name = nombre_iface(toks[toks.index('passive-interface'):])
            passive.append({'iface': '*' if name == 'default' else iface_key(name), 'on': toks[0] != 'no',
                            'process': cur_ospf, 'ref': r})
        elif ctxl == 'ospf' and toks[0] == 'router-id' and len(toks) > 1:
            dev.cfg['ospf_router_id'].append({'value': toks[1], 'ref': r})
        elif ctxl == 'bgp' and toks[:2] == ['bgp', 'router-id'] and len(toks) > 2:
            dev.cfg['bgp_router_id'].append({'value': toks[2], 'ref': r})
        elif ctxl == 'line' and cur_line is not None:
            if toks[0] == 'access-class' and len(toks) > 1:
                cur_line['access_class'] = toks[1]
            elif toks[:2] == ['transport', 'input']:
                cur_line['transport'] = [x.lower() for x in toks[2:]]
    # Cortada dentro de 'router ospf', un 'no passive-interface' pudo quedar fuera: 'default' no prueba nada
    cut = cur_ospf if ctxl == 'ospf' and block.sin_final() else None
    dev.cfg['ospf_passive'].extend(x for x in passive if x['iface'] != '*' or x['process'] != cut)
    return n
