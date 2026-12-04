# -*- coding: utf-8 -*-
"""Catálogo de comandos y lista de comandos de solo lectura que faltan"""

import difflib
import re

from .constantes import __version__
from .ipv4 import mask_to_len
from .comandos import EXPORT_ONLY_PLATFORMS, RUNNING_CONFIG_FILTER, RUNNING_CONFIG_FILTER_NXOS
from .redaccion.crudo import command_blocked
from .parsers.registro import find_parser
from .verificaciones.ayudas import MOTIVO_FILTRO


# --- Comandos faltantes ------------------------------------------------------------------

PLATFORM_FAMILY = {'cisco_asa': 'cisco', 'cisco_ftd': 'cisco', 'cisco_ios': 'cisco', 'cisco_iosxe': 'cisco',
                   'cisco_nxos': 'cisco', 'cisco_wlc9800': 'cisco', 'edgeos': 'edgeos', 'pfsense': 'pfsense',
                   'routeros': 'routeros', 'hios': 'hios', 'dell_os9': 'cisco', 'dell_os10': 'cisco',
                   'unknown': 'cisco'}
# (comando, para qué, protocolo requerido o '')
COMMAND_CATALOG = {
    'cisco_asa': [('show version', 'identidad, modelo y versión', ''),
                  (RUNNING_CONFIG_FILTER, 'configuración (filtrada, sin secretos)', ''),
                  ('show failover', 'estado de alta disponibilidad', 'failover'),
                  ('show failover history', 'eventos de HA', 'failover'),
                  ('show route', 'tabla de ruteo', ''), ('show route summary', 'resumen de rutas', ''),
                  ('show access-list', 'contadores de ACL (FW-02, FW-03)', ''),
                  ('show nat detail', 'NAT con contadores', ''), ('show xlate count', 'traducciones', ''),
                  ('show interface ip brief', 'interfaces', ''), ('show nameif', 'nameif y niveles de seguridad', ''),
                  ('show vpn-sessiondb l2l', 'túneles (ST-06)', 'ipsec'),
                  ('show crypto ikev2 sa', 'SA IKEv2 (ST-06)', 'ipsec'), ('show ntp associations', 'NTP', ''),
                  ('show clock', 'reloj (MG-11)', ''), ('show arp', 'ARP (RT-01)', ''),
                  ('show ospf neighbor', 'vecinos OSPF', 'ospf'), ('show bgp summary', 'vecinos BGP', 'bgp')],
    'cisco_ftd': [('show version', 'identidad y versión', ''),
                  (RUNNING_CONFIG_FILTER, 'configuración (filtrada, sin secretos)', ''),
                  ('show access-control-config', 'política de acceso', ''),
                  ('show failover', 'alta disponibilidad', 'failover'), ('show route', 'tabla de ruteo', ''),
                  ('show nat detail', 'NAT con contadores', ''), ('show access-list', 'contadores de ACL', ''),
                  ('show clock', 'reloj (MG-11)', '')],
    'cisco_ios': [('show version', 'identidad y versión', ''), ('show inventory', 'componentes y series', ''),
                  (RUNNING_CONFIG_FILTER, 'configuración (filtrada, sin secretos)', ''),
                  ('show ip interface brief', 'interfaces', ''), ('show interfaces status', 'estado de puertos', ''),
                  ('show ip route', 'tabla de ruteo', ''), ('show ip ospf neighbor', 'vecinos OSPF', 'ospf'),
                  ('show ip ospf interface', 'interfaces OSPF (ST-04)', 'ospf'),
                  ('show ip bgp summary', 'vecinos BGP', 'bgp'), ('show cdp neighbors detail', 'topología CDP', ''),
                  ('show lldp neighbors detail', 'topología LLDP', ''), ('show vlan brief', 'VLAN', ''),
                  ('show etherchannel summary', 'port-channels', ''), ('show interfaces trunk', 'troncales', ''),
                  ('show spanning-tree', 'STP', ''), ('show mac address-table', 'tabla MAC', ''),
                  ('show ip arp', 'ARP (RT-01)', ''), ('show ntp associations', 'NTP', ''),
                  ('show clock', 'reloj (MG-11)', ''), ('show interfaces transceiver', 'ópticos', ''),
                  ('show interfaces counters errors', 'errores', ''),
                  ('show ip http server status', 'servidor HTTP', '')],
    'cisco_nxos': [('show version', 'identidad y versión', ''),
                   (RUNNING_CONFIG_FILTER_NXOS, 'configuración (filtrada, sin secretos)', ''),
                   ('show ip interface brief vrf all', 'interfaces', ''), ('show ip route vrf all', 'ruteo', ''),
                   ('show ip ospf neighbors vrf all', 'vecinos OSPF', 'ospf'),
                   ('show ip bgp summary vrf all', 'vecinos BGP', 'bgp'), ('show vpc', 'vPC', ''),
                   ('show clock', 'reloj (MG-11)', '')],
    'edgeos': [('show version', 'identidad y versión', ''), ('show interfaces', 'interfaces', ''),
               ('show ip route', 'tabla de ruteo', ''), ('show ip ospf neighbor', 'vecinos OSPF', 'ospf'),
               ('show ip ospf interface', 'interfaces OSPF (ST-04)', 'ospf'),
               ('show ip ospf database router', 'LSDB router', 'ospf'),
               ('show ip ospf database external', 'LSDB externa', 'ospf'),
               ('show ip bgp summary', 'vecinos BGP', 'bgp'),
               ('show ip bgp neighbors', 'estabilidad BGP (ST-07)', 'bgp'),
               ('show vpn ipsec sa', 'SA IPsec (ST-06)', 'ipsec'),
               ('sudo wg show all latest-handshakes', 'WireGuard (ST-05)', 'wireguard'),
               ('sudo wg show all endpoints', 'WireGuard (pares)', 'wireguard'), ('show arp', 'ARP (RT-01)', ''),
               ('show ntp', 'NTP', ''), ('show date', 'reloj (MG-11)', ''),
               ('show ubnt discover', 'descubrimiento', ''), ('show lldp neighbors', 'LLDP', '')],
    'pfsense': [('cat /etc/version', 'versión', ''), ('hostname', 'nombre', ''),
                ('ifconfig -a', 'interfaces, CARP y pfsync', ''), ('netstat -rn -f inet', 'tabla de ruteo', ''),
                ('pfctl -s rules -v', 'reglas con contadores', ''), ('pfctl -s nat', 'NAT', ''),
                ('pfctl -s info', 'estado de pf', ''), ('arp -an', 'ARP (RT-01)', ''),
                ('swanctl --list-sas', 'SA IPsec (ST-06)', 'ipsec'),
                ('swanctl --list-conns', 'pares IPsec configurados', 'ipsec'), ('date', 'reloj (MG-11)', '')],
    'routeros': [('/system identity print', 'nombre', ''), ('/system resource print', 'versión y modelo', ''),
                 ('/ip address print', 'direcciones', ''), ('/ip route print', 'tabla de ruteo', ''),
                 ('/routing ospf neighbor print', 'vecinos OSPF', 'ospf'), ('/ip arp print', 'ARP (RT-01)', ''),
                 ('/system ntp client print', 'NTP', ''), ('/system clock print', 'reloj', '')],
}
COMMAND_CATALOG['cisco_iosxe'] = COMMAND_CATALOG['cisco_ios']
# D26: comando operativo que resuelve una verificación no evaluada por el filtro de la captura ({plataforma: comando};
# None = las demás)
FILTER_RESOLVERS = {'MG-05': {'cisco_nxos': 'show ntp peer-status', None: 'show ntp associations'}}
PROTOCOL_LABEL = {'ospf': 'OSPF', 'bgp': 'BGP', 'wireguard': 'WireGuard', 'ipsec': 'IPsec', 'failover': 'failover'}
COMMENT_CHAR = {'edgeos': '#', 'pfsense': '#', 'routeros': '#'}  # Cisco, Dell y Hirschmann: '!'


_CMD_FIX_EDGE_MASK = re.compile(r'^(show ip route) (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)(?: longer-prefixes)?$')
_CMD_FIX_EDGE_LONGER = re.compile(r'^(show ip route \d+\.\d+\.\d+\.\d+/\d+) longer-prefixes$')


def _suggest_fix(platform, cmd):
    """Sintaxis correcta (solo lectura) para un comando que falló en la fuente, o ''."""
    c = ' '.join(cmd.split())
    if platform == 'edgeos':
        # EdgeOS exige prefijo/len exacto: sin máscara punteada ni longer-prefixes (C-03)
        m = _CMD_FIX_EDGE_MASK.match(c)
        if m:
            plen = mask_to_len(m.group(3))
            if plen is not None:
                return '%s %s/%d' % (m.group(1), m.group(2), plen)
        m = _CMD_FIX_EDGE_LONGER.match(c)
        if m:
            return m.group(1)
    if re.match(r'^show ip bgp neighbors\s+advertised-routes$', c):
        return 'show ip bgp neighbors <ip-del-vecino> advertised-routes'
    if c.startswith('how '):
        c = 's' + c
    if c == 'show cry':
        return 'show crypto ikev2 sa' if platform in ('cisco_asa', 'cisco_ftd') else 'show crypto isakmp sa'
    if c != ' '.join(cmd.split()) and find_parser(PLATFORM_FAMILY.get(platform, 'cisco'), c)[0] is not None:
        return c
    words = c.split()
    cands = [x for x, _p, _r in COMMAND_CATALOG.get(platform, [])]
    if platform == 'routeros' and '/' in c[1:] and ' ' not in c:
        # sintaxis de ruta con barras (/routing/ospf/neighbor/print) -> catálogo con espacios
        c2 = '/' + ' '.join(x for x in c.split('/') if x)
        best = difflib.get_close_matches(c2, cands, n=1, cutoff=0.75)
        if best:
            return best[0]
    best = difflib.get_close_matches(' '.join(words[:3]), [' '.join(x.split()[:3]) for x in cands], n=1, cutoff=0.75)
    if best:
        fixed = best[0] + (' ' + ' '.join(words[3:]) if len(words) > 3 else '')
        return fixed if fixed != c else ''
    if c != ' '.join(cmd.split()):
        return c
    return ''


def device_protocols(dev):
    """Funciones presentes en la configuración del equipo (C-02). None si no hay configuración en la fuente."""
    if not dev.config_blocks:
        return None
    found = set()
    for cb in dev.config_blocks:
        for _ln, text in cb['lines']:
            s = text.strip()
            if re.match(r'^(?:router ospf\b|set protocols ospf\b)', s):
                found.add('ospf')
            elif re.match(r'^(?:router bgp\b|set protocols bgp\b)', s):
                found.add('bgp')
            elif re.match(r'^set interfaces wireguard\b', s):
                found.add('wireguard')
            elif re.match(r'^(?:crypto map\b|tunnel-group \S+ type ipsec-l2l|set vpn ipsec site-to-site|crypto isakmp)',
                          s):
                found.add('ipsec')
            elif re.match(r'^failover\b', s):
                found.add('failover')
    return found


PF_SYSTEM_TABLES = ('bogons', 'bogonsv6', 'snort2c', 'sshguard', 'virusprot', 'webconfiguratorlockout',
                    'negate_networks', 'vpn_networks', 'tonatsubnets')


def _missing_object_commands(dev):
    """Objetos referenciados en reglas sin miembros en la fuente (C-04): [(comando, motivo)]."""
    out = []
    if dev.platform == 'pfsense':
        shown = set(c['command'].split()[2] for c in dev.commands
                    if re.match(r'^pfctl -t \S+ -T show$', c['command']))
        tables = []
        for r in dev.pf_rules:
            if 'USER_RULE' not in (r.get('label') or ''):
                continue  # solo reglas del usuario; las tablas internas de pfSense no se piden
            for f in (r.get('src') or '', r.get('dst') or ''):
                for name in re.findall(r'<([^<>\s]+)>', f):
                    if name not in tables and name.lower() not in PF_SYSTEM_TABLES:
                        tables.append(name)
        for name in tables:
            if name not in shown:
                out.append(('pfctl -t %s -T show' % name, 'miembros de la tabla <%s> que usan las reglas' % name))
    elif dev.platform in ('cisco_asa', 'cisco_ftd'):
        defined = set(o['name'] for o in dev.objects)
        used = []
        for r in dev.cfg.get('acl_object_refs', []):
            if r not in defined and r not in used:
                used.append(r)
        for name in used[:50]:
            out.append(('show object-group id %s' % name, 'miembros del grupo %s que usan las ACL' % name))
    return out


def missing_command_rows(run, devices, tables):
    """Por equipo: comandos de solo lectura que faltan para completar tablas y verificaciones, y los que fallaron
    en la fuente con la sintaxis correcta de la plataforma. Cada comando pasa por la lista de bloqueo (C-01)."""
    cached = getattr(run, '_missing_rows', None)
    if cached is not None:
        return cached
    rows = []
    for dev in devices:
        plat = dev.platform
        catalog = COMMAND_CATALOG.get(plat)
        fam = PLATFORM_FAMILY.get(plat, 'cisco')
        protos = device_protocols(dev)
        seen_protos = set(n['protocol'] for n in dev.neighbors)
        if dev.lsdb_router or dev.lsdb_external or dev.ospf_border_routers or dev.ospf_interfaces:
            seen_protos.add('ospf')
        if dev.bgp_rib or dev.bgp_advertised:
            seen_protos.add('bgp')
        if dev.vpn:
            seen_protos.add('wireguard' if any(v['kind'] == 'wireguard' for v in dev.vpn) else 'ipsec')
        have = set()
        for c in dev.commands:
            if c['status'] in ('parsed', 'empty', 'vacio_esperado', 'truncated') and c.get('parser'):
                have.add(c['parser'])
        if catalog:
            for cmd, why, req in catalog:
                func, _v = find_parser(fam, cmd)
                if func is None or func.__name__ in have:
                    continue
                if func.__name__ in ('parse_cisco_running_config', 'parse_edgeos_config') and dev.config_blocks:
                    continue
                cond = ''
                if req:
                    if protos is not None and req not in protos and req not in seen_protos:
                        continue  # la configuración no tiene esa función (C-02)
                    if protos is None and req not in seen_protos:
                        cond = 'si el equipo corre %s' % PROTOCOL_LABEL.get(req, req)
                rows.append({'device_id': dev.device_id, 'platform': plat, 'command': cmd, 'reason': why,
                             'condition': cond})
        # D26: una verificación no evaluada porque el filtro de la captura pudo quitar sus líneas pide el comando
        # operativo que la resuelve, si existe y no está capturado
        for c in (tables or {}).get('checks_coverage', []):
            if c['device_id'] != dev.device_id or c['evaluated'] != 'no' or c['reason'] != MOTIVO_FILTRO:
                continue
            res = FILTER_RESOLVERS.get(c['check'], {})
            cmd = res.get(plat, res.get(None))
            func = find_parser(fam, cmd)[0] if cmd else None
            if func is None or func.__name__ in have:
                continue
            why = '%s no evaluada (%s)' % (c['check'], MOTIVO_FILTRO)
            prev = next((r for r in rows if r['device_id'] == dev.device_id and r['command'] == cmd), None)
            if prev is not None:
                prev['reason'] += '; ' + why
            else:
                rows.append({'device_id': dev.device_id, 'platform': plat, 'command': cmd, 'reason': why,
                             'condition': ''})
        for cmd, why in _missing_object_commands(dev):
            rows.append({'device_id': dev.device_id, 'platform': plat, 'command': cmd, 'reason': why,
                         'condition': ''})
        for c in dev.commands:
            if c['status'] != 'error_en_fuente':
                continue
            fix = _suggest_fix(plat, c['command'])
            if fix and find_parser(fam, fix)[0] is not None and find_parser(fam, fix)[0].__name__ in have:
                fix = ''  # la sintaxis correcta ya está capturada en la misma fuente
            if fix:
                rows.append({'device_id': dev.device_id, 'platform': plat, 'command': fix,
                             'reason': 'falló en la fuente como "%s" (%s:%s)' % (c['command'], c['file'],
                                                                                c['line_start']),
                             'condition': ''})
    out = []
    for r in rows:
        why = command_blocked(r['platform'], r['command'])
        if why:
            run.log('comandos_faltantes: comando bloqueado (%s) para %s: %s' % (why, r['device_id'], r['command']))
            continue
        out.append(r)
    run._missing_rows = out
    return out


def export_requests(run, devices):
    """Equipos cuya configuración se pide como export del repositorio (sección «Exports» de comandos_faltantes)."""
    out = []
    for dev in devices:
        if dev.platform in EXPORT_ONLY_PLATFORMS and not dev.config_blocks:
            out.append(dev)
    return out


def missing_commands_text(run, devices, tables):
    rows = missing_command_rows(run, devices, tables)
    exports = export_requests(run, devices)
    if not rows and not exports:
        return ''
    out = ['# Comandos de solo lectura que faltan (netcap_parser %s)' % __version__,
           '# Cada nota va en su propia línea, antes del comando. Capture cada comando con el prompt del equipo.',
           '# Ningún comando muestra secretos ni modifica la configuración.']
    cur = None
    for r in rows:
        ch = COMMENT_CHAR.get(r['platform'], '!')
        if r['device_id'] != cur:
            cur = r['device_id']
            out.append('')
            out.append('%s ===== %s (%s) =====' % (ch, cur, r['platform']))
        note = r['reason'] + ('; %s' % r['condition'] if r['condition'] else '')
        out.append('%s %s' % (ch, note.replace('\t', ' ')))
        out.append(r['command'])
    if exports:
        out.append('')
        out.append('# ===== Exports =====')
        out.append('# La configuración de estas plataformas se pide como export del repositorio de configuraciones')
        out.append('# (por ejemplo, RANCID), con el filtro de secretos del repositorio activo, no como comando.')
        for dev in exports:
            out.append('# - %s (%s): export de configuración del repositorio' % (dev.device_id, dev.platform))
    text = '\n'.join(out).strip() + '\n'
    return text.replace('\t', ' ')
