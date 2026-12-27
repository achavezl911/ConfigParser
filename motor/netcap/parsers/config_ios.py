# -*- coding: utf-8 -*-
"""Configuración de IOS, IOS-XE, NX-OS y Dell, y encabezado de RANCID"""

import re

from ..comandos import exclusiones, patron_exclusion
from ..ipv4 import is_ipv4, mask_to_len
from ..modelo import iface_key
from ..util import _unique, normalize_cisco_timestamp, strip_version_zeros
from .comunes import _ios_config_route, _rancid_vlan_line, expand_vlan_list, nombre_iface
from .nat_cisco import config_nat_ios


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


# Palabras que pueden seguir a 'logging' en IOS, NX-OS y Dell: 'logging syslog.planta.example' (Dell OS9) es un servidor
LOGGING_WORDS = frozenset((
    'abort', 'alarm', 'audit', 'audit-log', 'buffered', 'buginf', 'cns-events', 'commit', 'console', 'console-guaranteed',
    'coredump', 'count', 'delimiter', 'discriminator', 'distribute', 'dmvpn', 'drop', 'enable', 'esm', 'ethernet', 'event',
    'exception', 'extended', 'facility', 'file', 'filter', 'history', 'host', 'interface', 'ip', 'ipv6', 'kernel-coredump',
    'level', 'linecard', 'listen', 'log-file', 'logfile', 'message', 'message-counter', 'module', 'monitor', 'on', 'origin-id',
    'permit-hostdown', 'persistent', 'policy-firewall', 'queue-limit', 'quiet', 'radius', 'rate-limit', 'redundancy',
    'reload', 'security-profile', 'sequence-nums', 'server', 'server-arp', 'smartlog', 'snmp-authfail', 'snmp-trap',
    'source-interface', 'standby', 'synchronous', 'system', 'timestamp', 'trap', 'unresolved', 'userinfo', 'version', 'vrf',
    'xml'))
_LOGGING_NAME_RE = re.compile(r'^(?=[\d.-]*[A-Za-z])[A-Za-z0-9][\w.-]*$|^[0-9A-Fa-f]*:[0-9A-Fa-f:]*:[0-9A-Fa-f.:]*$')


def _logging_name(toks):
    """True si 'logging X ...' nombra un servidor por nombre o IPv6 (Dell OS9): X no es palabra de 'logging' y lo que sigue
    es lo que lleva un servidor."""
    return toks[1].lower() not in LOGGING_WORDS and _LOGGING_NAME_RE.match(toks[1]) is not None and \
        (len(toks) == 2 or toks[2] in ('udp', 'tcp', 'secure', 'vrf'))


def config_syslog_server(line, firewall):
    """(servidor, nameif en ASA y FTD o VRF en IOS y NX-OS) de una línea 'logging host|server ...' o 'logging X', o None. La
    VRF es '' si la línea no la nombra."""
    toks = line.split()
    if line[:1].isspace() or toks[:1] != ['logging'] or len(toks) < 2:
        return None
    if firewall:
        return (toks[3], toks[2]) if toks[1] == 'host' and len(toks) > 3 else None
    rest = toks[2:] if toks[1] in ('host', 'server') else \
        toks[1:] if is_ipv4(toks[1].split(':')[0]) or _logging_name(toks) else []
    vrf = ''
    for i, x in enumerate(rest[:-1]):
        if x in ('vrf', 'use-vrf'):
            vrf, rest = rest[i + 1], rest[:i] + rest[i + 2:]
            break
    rest = rest[1:] if rest[:1] == ['ipv6'] else rest
    if not rest:
        return None
    return rest[0].split(':')[0] if is_ipv4(rest[0].split(':')[0]) else rest[0], vrf


# Lo que un filtro o RANCID dejan en lugar de un secreto: las huellas que reconoce la redacción
_REMOVED = r'["\']?(?:<removed>|\*+|<REDACTED:[^>\s]*>)["\']?(?=\s|$)'
_REMOVED_SECRET_RE = re.compile(r'(?<!\S)(?:password|secret|key|key-string|\S+-key|authentication|md5|text)\s+(?:\d+\s+)?' + _REMOVED)
_LOGIN = (r'^(?:(?P<enable>enable)\s+(?:algorithm-type\s+\S+\s+)?|username\s+(?P<user>\S+)\s+(?:\S+\s+)*?)?'
          r'(?P<word>password|secret)\s+(?:level\s+\d+\s+)?(?:(?P<type>\d+)\s+)?')
_REMOVED_LOGIN_RE = re.compile(_LOGIN + _REMOVED)
# En una línea comentada solo vale la forma de RANCID: asteriscos los escribe cualquiera, y '<REDACTED:' puede ser de esta misma
# corrida, que tapa lo que el operador dejó comentado. Se guarda solo lo que casa: lo que siga lo escribió una persona.
_RANCID = r'["\']?<removed>["\']?(?=\s|$)'
_RANCID_LOGIN_RE = re.compile(_LOGIN + _RANCID)
_RANCID_SNMP_RE = re.compile(r'^!\s*snmp-server\s+(?:community\s+(?:\d+\s+)?' + _RANCID + r'(?:\s+[Rr][OoWw](?=\s|$))?|'
                             r'host\s+\S+\s+(?:(?:(?:use-)?vrf\s+\S+|traps?|informs?)\s+)*(?:version\s+(?:1|2c)\s+)?' + _RANCID + ')')


def _virtual_ip(toks):
    """La IP virtual que da una línea de interfaz, o ''. HSRP: 'standby [N] ip X' (IOS) o 'ip X' bajo 'hsrp N' (NX-OS).
    VRRP: 'vrrp N ip X' o 'address X [primary|secondary]'."""
    if toks[0] in ('standby', 'vrrp') and 'ip' in toks[1:3]:
        rest = toks[toks.index('ip') + 1:]
    else:
        rest = toks[1:] if toks[0] in ('ip', 'address') else []
    return rest[0] if rest and is_ipv4(rest[0]) else ''


def snmp_host_v12(toks):
    """True si 'snmp-server host X ...' es de SNMP v1 o v2c: trae 'version 1|2c' o, sin versión, una comunidad. use-vrf,
    source-interface y filter-vrf (NX-OS) solo dicen por dónde se llega al servidor."""
    rest = toks[3:]
    if 'version' in rest:
        return rest[rest.index('version') + 1:][:1] in (['1'], ['2c'])
    while rest:
        if rest[0] in ('vrf', 'use-vrf', 'filter-vrf', 'udp-port'):
            rest = rest[2:]
        elif rest[0] in ('trap', 'traps', 'inform', 'informs'):
            rest = rest[1:]
        else:
            return rest[0] != 'source-interface'
    return False


def _removed_login(dev, m, line_name, ref_):
    """Una contraseña de acceso que ya venía quitada ('password 7 <removed>'): prueba que existe y cómo se guarda.
    m: lo que casó con _REMOVED_LOGIN_RE o, en una línea comentada, con _RANCID_LOGIN_RE.
    line_name: la sección 'line' que la contiene, o ''. storage es 'unknown' si no se ve el tipo, y con 'password 5' (NX-OS),
    donde el tipo lo dice el principio del hash. Si la quitó esta corrida, ya está en dev.creds."""
    if not m or not (m.group('enable') or m.group('user') or line_name):
        return
    if any(c['kind'] == 'login' and c['ref'] == ref_ for c in dev.creds):
        return
    kind = m.group('type')
    label = 'enable' if m.group('enable') else 'user %s' % m.group('user') if m.group('user') else line_name
    dev.cfg['credenciales_quitadas'].append({
        'kind': 'login', 'label': label, 'ref': ref_,
        'storage': 'unknown' if kind is None or (kind, m.group('word')) == ('5', 'password') else 'type_%s' % kind})


_SECTION_RE = re.compile(r'^(?:interface|line|router|vrf (?:definition|context)|vlan) \S')
_INSIDE_RE = re.compile(r'^(?:no )?(?:ip address|description|shutdown|switchport|access-class|transport (?:input|output)|'
                        r'login(?: local)?$|exec-timeout|encapsulation|channel-group|network|neighbor|router-id|rd|name)\b')


def _sin_sangria(block, dev):
    """D-76: True si la configuración se pegó sin sangría: tiene secciones, lo que va dentro de ellas está a la vista y
    ninguna línea empieza con espacio. No se sabe dónde acaba cada sección: no prueba nada, y se avisa como cortada."""
    texto = [t for _ln, t in block.lines if t.strip()]
    if any(t[0].isspace() for t in texto) or not any(_SECTION_RE.match(t) for t in texto) or \
            not any(_INSIDE_RE.match(t) for t in texto):
        return False
    dev.flags.add('sin_sangria')
    block.truncated = True
    for cb in dev.config_blocks:
        if (cb['file'], cb['start']) == (block.file, block.line_start):
            cb.update(complete=False, closed=False, exclude=None, truncated=True)
    if not any(cb.get('complete') and cb.get('closed') for cb in dev.config_blocks):
        dev.flags.discard('config_complete')
    return True


def _nxos_ospf_ifaces(block, secciones, cortada):
    """Filas de dev.cfg['ospf_passive'] de las interfaces de NX-OS: lo que se vio en su sección, sin decidir si son pasivas (lo
    hace ST-04, con todas las capturas). `on` es None si la sección no dice nada; `vrf`, None si pudo no mostrarse, y '' es la
    VRF por omisión. De una sección cortada o de un '| include' solo cuenta lo que se ve.
    secciones: las que tienen una línea de OSPF; cortada: la última del bloque si no se le ve el final, o None."""
    orden, _barra, filtro = block.cmd.lower().partition('|')
    quita = exclusiones(block.cmd)   # False: el filtro no es de exclusión
    con_ospf = re.match(r'\s*sec', filtro) is not None or quita is not False and not any(
        patron_exclusion(x).search(t) for x in quita or () for t in ('  no ip ospf passive-interface', '  vrf member X'))
    entera = con_ospf and re.search(r'\sos', orden) is None   # 'show running-config ospf' no trae 'vrf member'
    rows = []
    for e in secciones:
        if e['vrf'] is None and entera and e is not cortada:
            e['vrf'] = ''
        if e['on'] is not None or con_ospf and e is not cortada:
            rows.append(e)
    return rows


def _parse_ios_config(block, dev, ctx):
    n = 0
    flat = _sin_sangria(block, dev)
    nat = []
    nat_ifaces = {'inside': [], 'outside': []}
    # 'no snmp-server' apaga las comunidades de este bloque, esté antes o después: no se cargan
    snmp = [] if any(t.rstrip() == 'no snmp-server' for _ln, t in block.lines) else dev.cfg['snmp_v12']
    cur_ctx = ''
    no_routes = False
    ctxl = None
    cur_if = None
    cur_line = None
    cur_vrf = None
    cur_ospf = ''
    ospf_vrf, sub_vrf, sub_indent = '', '', 0
    passive = []
    if_ospf = {}
    ospf_ifaces = []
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
            body = s[1:].strip()
            if '<removed>' in body:   # la línea que RANCID comenta al quitarle el secreto prueba que el dato existe
                m = _RANCID_SNMP_RE.match(s)
                if m:
                    snmp.append({'value': m.group(0), 'ref': r})
                _removed_login(dev, _RANCID_LOGIN_RE.match(body),
                               cur_line['name'] if ctxl == 'line' and (t[:1].isspace() or s[1:2].isspace()) else '', r)
            # Una línea de la sección a la que se le quitó el secreto ('! password 7 <removed>') no la cierra
            if not t[:1].isspace() and not (s[1:2].isspace() and _REMOVED_SECRET_RE.search(body)):
                ctxl = None
            continue
        toks = s.split()
        if '<' in s or '*' in s:
            _removed_login(dev, _REMOVED_LOGIN_RE.match(s), cur_line['name'] if ctxl == 'line' and t[0].isspace() else '', r)
        if not t[0].isspace():
            ctxl = None
            k = toks[0]
            if k == 'hostname' and len(toks) > 1:
                dev.set_fact('config_hostname', toks[1])
                ctx.set_hostname(toks[1], 'config')
            elif k == 'version' and len(toks) > 1:
                dev.set_fact('config_version', toks[1])
            elif flat and (k in ('interface', 'line') or toks[:2] == ['vrf', 'context']):
                # lo suyo no se distingue de lo demás; tampoco de qué VRF son las rutas que siguen a un 'vrf context'
                no_routes = no_routes or k == 'vrf'
            elif k == 'interface' and nombre_iface(toks):
                ctxl = 'interface'
                cur_if = dev.iface(nombre_iface(toks))
                cur_if['refs'].append(r)
                cur_if['in_config'] = True
                if_ospf = {'iface': iface_key(cur_if['interface']), 'on': None, 'process': '', 'vrf': None, 'ref': r}
                m = re.match(r'^vlan ?(\d+)$', cur_if['interface'], re.I)
                if m:
                    cur_if['vlan'] = m.group(1)
                n += 1
            elif (toks[:2] == ['vrf', 'definition'] or toks[:2] == ['ip', 'vrf']) and len(toks) > 2:
                ctxl = 'vrf'
                cur_vrf = dev.vrfs.setdefault(toks[2], {'rd': '', 'interfaces': [], 'ref': r})
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'ospf':
                ctxl = 'ospf'
                cur_ospf = toks[2]
                ospf_vrf, sub_vrf = ''.join(toks[4:5]) if toks[3:4] == ['vrf'] else '', ''   # IOS la dice aquí
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'bgp':
                ctxl = 'bgp'
                dev.set_fact('bgp_local_as_cfg', toks[2])
            elif s == 'ip http server':
                dev.cfg['ios_http_server'].append({'value': s, 'ref': r})
            elif s == 'feature telnet':
                dev.cfg['telnet_access'].append({'value': s, 'ref': r})   # NX-OS
            elif s.startswith('ip http secure-server'):
                dev.cfg['ios_https_server'].append({'value': s, 'ref': r})
            elif config_syslog_server(s, False) is not None:
                dev.cfg['logging_hosts'].append({'value': s, 'ref': r})
            elif toks == ['no', 'logging', 'on']:   # apaga lo que dicen los 'logging host'
                dev.cfg['logging_off'].append({'value': s, 'ref': r})
            elif k == 'ntp' and len(toks) >= 3 and toks[1] in ('server', 'peer'):
                dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
            elif k == 'snmp-server' and len(toks) >= 2:
                if toks[1] == 'community' or (toks[1] == 'host' and snmp_host_v12(toks)):
                    snmp.append({'value': s, 'ref': r})
                elif toks[1] in ('user', 'group') and 'v3' in toks:
                    dev.cfg['snmp_v3'].append({'value': s, 'ref': r})
            elif k == 'line' and len(toks) >= 2:
                ctxl = 'line'
                cur_line = {'name': s, 'vty': toks[1] == 'vty', 'access_class': '', 'access_class_all': [], 'transport': None,
                            'ref': r}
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
            elif toks[:2] == ['ip', 'nat'] and len(toks) > 4 and (
                    toks[2:4] in (['inside', 'source'], ['source', 'static']) or toks[3] == 'destination'):
                nat.append((s, r))
            elif k == 'ip' and len(toks) >= 3 and toks[1] == 'route' and not no_routes:
                dev.cfg['static_routes'].append({'value': s, 'ref': r})
                _ios_config_route(dev, toks, r)
            elif toks[:2] == ['vrf', 'context'] and len(toks) > 2:   # NX-OS: trae las rutas de esa VRF
                ctxl = 'vrf_context'
                cur_ctx = toks[2]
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
            elif toks[:3] == ['ip', 'router', 'ospf'] and len(toks) > 3 or \
                    toks[toks[0] == 'no':] == ['ip', 'ospf', 'passive-interface']:   # NX-OS, en cualquier orden
                if if_ospf not in ospf_ifaces[-1:]:
                    ospf_ifaces.append(if_ospf)
                if toks[1] == 'router':
                    if_ospf['process'] = toks[3]
                else:
                    if_ospf.update(on=toks[0] != 'no', ref=r)
            elif toks[:2] == ['ip', 'nat'] and toks[2:] in (['inside'], ['outside']):
                nat_ifaces[toks[2]].append(cur_if)
            elif _virtual_ip(toks):
                cur_if['vip'] = _unique(cur_if['vip'] + [_virtual_ip(toks)])
            elif toks[0] == 'encapsulation' and len(toks) > 2 and toks[1].lower() == 'dot1q' and toks[2].isdigit() and \
                    '.' in cur_if['interface']:   # en un puerto físico es de una 'service instance', no de la interfaz
                cur_if['vlan'] = toks[2]
            elif toks[0] == 'description':
                cur_if['description'] = s[len('description'):].strip()
            elif toks[0] == 'shutdown':
                cur_if['admin'] = 'down'
                cur_if['cfg_shutdown'] = True
            elif toks[:2] == ['vrf', 'member'] and len(toks) > 2:   # NX-OS (1.8.0, R-06)
                cur_if['vrf'] = config_iface_vrf(toks)
                if_ospf['vrf'] = cur_if['vrf']
                dev.flags.add('vrf_member')
            elif config_iface_vrf(toks) is not None:
                vname = config_iface_vrf(toks)
                cur_if['vrf'] = vname
                v = dev.vrfs.setdefault(vname, {'rd': '', 'interfaces': [], 'ref': r})
                if cur_if['interface'] not in v['interfaces']:
                    v['interfaces'].append(cur_if['interface'])
            elif toks[:3] == ['switchport', 'access', 'vlan'] and len(toks) > 3:
                if cur_if.get('switchport_mode') != 'trunk':   # 1.8.0 (R06-6): OS10 la escribe después de 'mode trunk'
                    cur_if['vlan'] = toks[3]
                cur_if['access_vlan'] = toks[3]
                cur_if.setdefault('vlan_ref', r)
            elif toks[:3] == ['switchport', 'voice', 'vlan'] and len(toks) > 3 and toks[3].isdigit():
                cur_if['voice_vlan'] = toks[3]   # 'dot1p', 'none' y 'untagged' no son una VLAN
                cur_if['voice_vlan_ref'] = r
            elif toks[:3] == ['switchport', 'mode', 'trunk']:
                cur_if['vlan'] = 'trunk'
                cur_if['switchport_mode'] = 'trunk'
            elif toks[:3] == ['switchport', 'mode', 'access']:
                cur_if['switchport_mode'] = 'access'
                if cur_if['vlan'] == 'trunk' and cur_if.get('access_vlan'):
                    cur_if['vlan'] = cur_if['access_vlan']   # la misma interfaz, dicha dos veces: vale lo último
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
        elif ctxl == 'vrf_context' and toks[:2] == ['ip', 'route']:
            dev.cfg['static_routes'].append({'value': s, 'ref': r})
            _ios_config_route(dev, toks, r, cur_ctx)
        elif ctxl == 'vrf' and cur_vrf is not None and toks[0] == 'rd' and len(toks) > 1:
            cur_vrf['rd'] = toks[1]
        elif ctxl == 'ospf' and toks[0] == 'vrf' and len(toks) == 2:   # NX-OS: lo que sigue, con más sangría, es de esa VRF
            sub_vrf, sub_indent = toks[1], len(t) - len(t.lstrip())
        elif ctxl == 'ospf' and 'passive-interface' in toks[:2] and toks[-1] != 'passive-interface':
            name = nombre_iface(toks[toks.index('passive-interface'):])
            vrf = sub_vrf if sub_vrf and len(t) - len(t.lstrip()) > sub_indent else ospf_vrf
            passive.append({'iface': '*' if name == 'default' else iface_key(name), 'on': toks[0] != 'no',
                            'process': cur_ospf, 'vrf': vrf, 'ref': r})
        elif ctxl == 'ospf' and toks[0] == 'router-id' and len(toks) > 1:
            dev.cfg['ospf_router_id'].append({'value': toks[1], 'ref': r})
        elif ctxl == 'bgp' and toks[:2] == ['bgp', 'router-id'] and len(toks) > 2:
            dev.cfg['bgp_router_id'].append({'value': toks[2], 'ref': r})
        elif ctxl == 'line' and cur_line is not None:
            acl = toks[1:] if toks[0] == 'ip' else toks   # NX-OS y Dell OS10: 'ip access-class X in'
            if acl[:1] == ['access-class'] and len(acl) > 1:
                way = 'out' if 'out' in acl[2:] else 'in'   # Dell no escribe el sentido: es de entrada
                cur_line['access_class_all'].append((acl[1], way))
                if way == 'in' and not cur_line['access_class']:
                    cur_line['access_class'] = acl[1]
            elif toks[:2] == ['transport', 'input']:
                cur_line['transport'] = [x.lower() for x in toks[2:]]
    config_nat_ios(dev, nat, nat_ifaces['inside'], nat_ifaces['outside'])
    # Cortada dentro de 'router ospf', un 'no passive-interface' pudo quedar fuera: 'default' no prueba nada. En NX-OS va en la
    # interfaz, y ST-04 no se fía de 'default' sin ver su sección
    nxos = bool(ospf_ifaces) or any(t.startswith('!Command:') for _ln, t in block.lines)
    cut = cur_ospf if ctxl == 'ospf' and block.sin_final() and not nxos else None
    dev.cfg['ospf_passive'].extend(x for x in passive if x['iface'] != '*' or x['process'] != cut)
    dev.cfg['ospf_passive'].extend(_nxos_ospf_ifaces(block, ospf_ifaces, if_ospf if ctxl == 'interface' and block.sin_final() else None))
    return n
