# -*- coding: utf-8 -*-
"""Configuración de ASA y FTD"""

from ..comandos import patron_exclusion
from ..ipv4 import is_ipv4, mask_to_len
from .acl_cisco import sin_alias, tabla_names
from .comunes import _config_route, nombre_iface
from .config_cisco import _config_acl_row, _snmp_host_version
from .nat_cisco import config_nat, config_static

LOGGING_ON, TRAP, ASA = 'logging enable', 'logging trap', 'ASA Version'
LEVELS = ('emergencies', 'alerts', 'critical', 'errors', 'warnings', 'notifications', 'informational', 'debugging') + tuple('01234567')
LOG_CLASSES = ('auth', 'bridge', 'ca', 'config', 'eigrp', 'email', 'ha', 'ids', 'ip', 'np', 'ospf', 'rip', 'session', 'snmp', 'sys',
               'vpdn', 'vpn', 'vpnc', 'vpnfo', 'vpnlb', 'webvpn')
# Las líneas que encienden el envío: un filtro que quite alguna deja en duda si falta
TRAP_LINES = tuple('%s %s' % (x, n) for x in (TRAP,) + tuple('logging class %s trap' % c for c in LOG_CLASSES) for n in LEVELS)
# 1.8.0 (D-55): 'table' de una ruta por defecto 'tunneled'. Solo lleva lo que sale de los túneles: no es la salida del equipo
TUNNELED = 'tunneled'


def _aplicar_acl(dev, toks):
    """access-group NOMBRE global | in|out interface IF [control-plane | per-user-override]. meta['cp_only']: las aplicaciones
    que solo filtran el tráfico hacia el equipo; meta['control_plane']: todas lo son."""
    ifname = toks[4] if len(toks) > 4 and toks[3] == 'interface' else toks[-1]
    applied = 'global' if toks[2] == 'global' else '%s:%s' % (toks[2], ifname)
    meta = dev.acl_meta.setdefault(toks[1], {'applied': []})
    todas, control = meta.setdefault('applied', []), meta.setdefault('cp_only', set())
    if toks[-1] != 'control-plane':
        control.discard(applied)
    elif applied not in todas:
        control.add(applied)
    if applied not in todas:
        todas.append(applied)
    meta['control_plane'] = control == set(todas)


def _ruta(dev, toks, s, r):
    """route IF RED MÁSCARA SALTO [AD] [tunneled | track N], o la de descarte, sin salto: route Null0 RED MÁSCARA [AD]."""
    dev.cfg['static_routes'].append({'value': s, 'ref': r})
    nh, resto = toks[4] if len(toks) > 4 else '', toks[5:]
    ifname = toks[1]
    if ifname.lower() == 'null0':
        nh, resto = '', toks[4:]
    elif nh.lower() == 'null0':
        ifname, nh = nh, ''
    ad = resto[0] if resto and resto[0].isdigit() else ''
    if TUNNELED in resto:
        _config_route(dev, ifname, toks[2], toks[3], nh, ad or '255', r, TUNNELED)   # 255: la que escribe 'show route'
    else:
        _config_route(dev, ifname, toks[2], toks[3], nh, ad or '1', r, 'static_config')


def _se_veria(block, dev, lineas):
    """True si cualquiera de esas líneas se vería en esta configuración: es la que está en uso, entera, con su cierre a la vista y
    sin un filtro que las quite. None si un filtro pudo quitarlas; False si no está entera por otra causa."""
    cb = next((x for x in reversed(dev.config_blocks) if x['file'] == block.file and x['start'] == block.line_start), None)
    if cb is None or cb.get('truncated') or cb.get('startup'):
        return False
    if cb.get('exclude') is None:
        return bool(cb.get('complete')) or (None if block.has_filter() else False)   # 'complete': con su ': end'
    patrones = [patron_exclusion(p) for p in cb['exclude']]
    return None if any(p is None or p.search(x) for p in patrones for x in lineas) else True


def _apagados(block, dev, vistas, hosts, antes):
    """1.8.0 (D-104): lo que está escrito pero apagado, en cualquier orden. Los 'logging host' se conservan y logging_off dice
    que no envían nada; logging_unseen, que un filtro pudo quitar la línea que los enciende. A un servidor solo le llega lo que
    diga 'logging trap' o 'logging class X trap'; en un FTD los eventos de las reglas salen por otro camino, y no se exige. Con
    'no snmp-server enable', las comunidades de esta configuración no se cargan."""
    faltan = [] if LOGGING_ON in vistas else [(LOGGING_ON,)]
    ftd = any(t.startswith('access-group CSM_FW_ACL_') for _ln, t in block.lines)   # la ACL que solo escribe un FTD
    if ASA in vistas and TRAP not in vistas and not ftd:
        faltan.append(TRAP_LINES)
    ven = [_se_veria(block, dev, lineas) for lineas in faltan] if hosts else []
    apagado = vistas.get('no ' + LOGGING_ON) or True in ven and hosts[0]
    if apagado:
        dev.cfg['logging_off'].append(dict(apagado))
    elif None in ven:
        dev.cfg['logging_unseen'].append(dict(hosts[0]))
    if 'no snmp-server enable' in vistas:
        del dev.cfg['snmp_v12'][antes:]


def _parse_asa_config(block, dev, ctx):
    n = 0
    tabla = tabla_names(dev, block.lines)
    ctxl = None
    cur_if = None
    obj = None
    transparente = False
    vistas, hosts, antes = {}, [], len(dev.cfg['snmp_v12'])   # para _apagados
    for ln, t in block.lines:
        if not t.strip():
            continue
        r = block.ref(ln)
        if t.startswith('!'):
            ctxl = None
            continue
        t = sin_alias(tabla, t)
        if not t[0].isspace():
            s = t.strip()
            toks = s.split()
            ctxl = None
            k = toks[0]
            if len(toks) <= 3 and toks[-1] == 'enable':
                vistas[' '.join(toks)] = {'value': s, 'ref': r}
            elif k == 'logging' and (toks[1:2] == ['trap'] and len(toks) > 2 or toks[1:2] == ['class'] and 'trap' in toks[3:]):
                vistas[TRAP] = {'value': s, 'ref': r}
            if k in ('ASA', 'NGFW') and len(toks) >= 3 and toks[1] == 'Version':
                vistas['%s Version' % k] = {'value': s, 'ref': r}
                dev.set_fact('ngfw_version' if k == 'NGFW' else 'asa_config_version', toks[2])
                ctx.platform('cisco_ftd' if k == 'NGFW' else 'cisco_asa')
            elif k == 'hostname' and len(toks) > 1:
                dev.set_fact('config_hostname', toks[1])
                ctx.set_hostname(toks[1], 'config')
            elif k == 'interface' and nombre_iface(toks):
                ctxl = 'interface'
                cur_if = dev.iface(nombre_iface(toks))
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
                _aplicar_acl(dev, toks)
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'ospf':
                ctxl = 'ospf'
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'bgp':
                ctxl = 'bgp'
                dev.set_fact('bgp_local_as_cfg', toks[2])
            elif k == 'logging' and len(toks) >= 4 and toks[1] == 'host':
                hosts.append({'value': s, 'ref': r})
                dev.cfg['logging_hosts'].append(hosts[-1])
            elif k == 'ntp' and len(toks) >= 3 and toks[1] in ('server', 'peer'):
                dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
            elif k == 'snmp-server' and len(toks) >= 2:
                if toks[1] == 'community':
                    dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
                elif toks[1] in ('host', 'host-group') and len(toks) > 3:
                    # host|host-group IF EQUIPO|GRUPO [trap|poll] [community X] [version 1|2c|3 USUARIO] [udp-port N]
                    ver = _snmp_host_version(toks[4:])
                    if ver in ('1', '2c') and 'community' in toks[4:]:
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
            elif k == 'route' and (len(toks) >= 5 or len(toks) == 4 and toks[1].lower() == 'null0'):
                _ruta(dev, toks, s, r)
            elif k == 'nat' and len(toks) >= 4 and toks[1].startswith('('):
                config_nat(dev, s, toks, r, None)
            elif k == 'static' and len(toks) >= 2 and toks[1].startswith('('):
                config_static(dev, s, toks, r)
            elif toks[:3] == ['failover', 'lan', 'unit'] and len(toks) > 3:
                dev.set_fact('failover_lan_unit', toks[3].capitalize())
                dev.set_fact('failover_lan_unit_ref', r)
            elif s == 'firewall transparent':
                transparente = True   # va antes de las interfaces
            elif s == 'failover':
                dev.set_fact('failover_configured', True)
            continue
        s = t.strip()
        toks = s.split()
        if ctxl == 'object' and obj is not None and toks[0] == 'nat' and len(toks) >= 3 and \
                toks[1].startswith('(') and obj['kind'] == 'object network':
            config_nat(dev, s, toks, r, obj['name'])
        if ctxl == 'interface' and cur_if is not None:
            if toks[0] == 'nameif' and len(toks) > 1:
                cur_if['nameif'] = toks[1]
                cur_if['transparente'] = transparente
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
            elif toks[:2] == ['ip', 'address'] and len(toks) > 2 and toks[2] in ('dhcp', 'pppoe'):
                cur_if['ip_dynamic'] = toks[2]
            elif toks[0] == 'bridge-group' and len(toks) > 1:
                cur_if['bridge_group'] = toks[1]
            elif toks[0] == 'ipv6' and toks[1:2] in (['address'], ['enable']):
                cur_if['ipv6_on'] = True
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
    _apagados(block, dev, vistas, hosts, antes)
    return n
