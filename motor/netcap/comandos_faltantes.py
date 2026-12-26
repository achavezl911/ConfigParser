# -*- coding: utf-8 -*-
"""Catálogo de comandos y lista de comandos de solo lectura que faltan"""

import difflib
import re

from .constantes import __version__
from .ipv4 import mask_to_len
from .fuentes import FILTRADA, PARTE, por_que, por_repetir, rechazado, sin_filtro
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
    'cisco_asa': [('show version', 'identity, model and version', ''),
                  (RUNNING_CONFIG_FILTER, 'configuration (filtered, no secrets)', ''),
                  ('show failover', 'high availability status', 'failover'),
                  ('show failover history', 'HA events', 'failover'),
                  ('show route', 'routing table', ''), ('show route summary', 'route summary', ''),
                  ('show access-list', 'ACL counters (FW-02, FW-03)', ''),
                  ('show nat detail', 'NAT with counters', ''), ('show xlate count', 'translations', ''),
                  ('show interface ip brief', 'interfaces', ''), ('show nameif', 'nameif and security levels', ''),
                  ('show vpn-sessiondb l2l', 'tunnels (ST-06)', 'ipsec'),
                  ('show crypto ikev2 sa', 'IKEv2 SAs (ST-06)', 'ipsec'), ('show ntp associations', 'NTP', ''),
                  ('show ntp status', 'NTP synchronization (MG-11)', ''),
                  ('show clock', 'clock (MG-11)', ''), ('show arp', 'ARP (RT-01)', ''),
                  ('show ospf neighbor', 'OSPF neighbors', 'ospf'), ('show bgp summary', 'BGP neighbors', 'bgp')],
    'cisco_ftd': [('show version', 'identity and version', ''),
                  (RUNNING_CONFIG_FILTER, 'configuration (filtered, no secrets)', ''),
                  ('show access-control-config', 'access policy', ''),
                  ('show failover', 'high availability', 'failover'), ('show route', 'routing table', ''),
                  ('show nat detail', 'NAT with counters', ''), ('show access-list', 'ACL counters', ''),
                  ('show clock', 'clock (MG-11)', '')],
    'cisco_ios': [('show version', 'identity and version', ''), ('show inventory', 'components and serial numbers', ''),
                  (RUNNING_CONFIG_FILTER, 'configuration (filtered, no secrets)', ''),
                  ('show ip interface brief', 'interfaces', ''), ('show interfaces status', 'port status', ''),
                  ('show ip route', 'routing table', ''), ('show ip ospf neighbor', 'OSPF neighbors', 'ospf'),
                  ('show ip ospf interface', 'OSPF interfaces (ST-04)', 'ospf'),
                  ('show ip bgp summary', 'BGP neighbors', 'bgp'), ('show cdp neighbors detail', 'CDP topology', ''),
                  ('show lldp neighbors detail', 'LLDP topology', ''), ('show vlan brief', 'VLAN', ''),
                  ('show etherchannel summary', 'port-channels', ''), ('show interfaces trunk', 'trunks', ''),
                  ('show spanning-tree', 'STP', ''), ('show mac address-table', 'MAC table', ''),
                  ('show ip arp', 'ARP (RT-01)', ''), ('show ntp associations', 'NTP', ''),
                  ('show ntp status', 'NTP synchronization (MG-11)', ''),
                  ('show clock', 'clock (MG-11)', ''), ('show interfaces transceiver', 'optics', ''),
                  ('show interfaces counters errors', 'errors', ''),
                  ('show ip http server status', 'HTTP server', '')],
    'cisco_nxos': [('show version', 'identity and version', ''),
                   (RUNNING_CONFIG_FILTER_NXOS, 'configuration (filtered, no secrets)', ''),
                   ('show ip interface brief vrf all', 'interfaces', ''), ('show ip route vrf all', 'routing', ''),
                   ('show ip ospf neighbors vrf all', 'OSPF neighbors', 'ospf'),
                   ('show ip bgp summary vrf all', 'BGP neighbors', 'bgp'), ('show vpc', 'vPC', ''),
                   ('show clock', 'clock (MG-11)', '')],
    'edgeos': [('show version', 'identity and version', ''), ('show interfaces', 'interfaces', ''),
               ('show ip route', 'routing table', ''), ('show ip ospf neighbor', 'OSPF neighbors', 'ospf'),
               ('show ip ospf interface', 'OSPF interfaces (ST-04)', 'ospf'),
               ('show ip ospf database router', 'LSDB router', 'ospf'),
               ('show ip ospf database external', 'external LSDB', 'ospf'),
               ('show ip bgp summary', 'BGP neighbors', 'bgp'),
               ('show ip bgp neighbors', 'BGP stability (ST-07)', 'bgp'),
               ('show vpn ipsec sa', 'IPsec SAs (ST-06)', 'ipsec'),
               ('sudo wg show all latest-handshakes', 'WireGuard (ST-05)', 'wireguard'),
               ('sudo wg show all endpoints', 'WireGuard (peers)', 'wireguard'), ('show arp', 'ARP (RT-01)', ''),
               ('show ntp', 'NTP', ''), ('show date', 'clock (MG-11)', ''),
               ('show ubnt discover', 'discovery', ''), ('show lldp neighbors', 'LLDP', '')],
    'pfsense': [('cat /etc/version', 'version', ''), ('hostname', 'name', ''),
                ('ifconfig -a', 'interfaces, CARP and pfsync', ''), ('netstat -rn -f inet', 'routing table', ''),
                ('pfctl -s rules -v', 'rules with counters', ''), ('pfctl -s nat', 'NAT', ''),
                ('pfctl -s info', 'pf status', ''), ('arp -an', 'ARP (RT-01)', ''),
                ('swanctl --list-sas', 'IPsec SAs (ST-06)', 'ipsec'),
                ('swanctl --list-conns', 'configured IPsec peers', 'ipsec'), ('date', 'clock (MG-11)', '')],
    'routeros': [('/system identity print', 'name', ''), ('/system resource print', 'version and model', ''),
                 ('/ip address print', 'addresses', ''), ('/ip route print', 'routing table', ''),
                 ('/routing ospf neighbor print', 'OSPF neighbors', 'ospf'), ('/ip arp print', 'ARP (RT-01)', ''),
                 ('/system ntp client print', 'NTP', ''), ('/system clock print', 'clock', '')],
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
        return 'show ip bgp neighbors <neighbor-ip> advertised-routes'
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
                out.append(('pfctl -t %s -T show' % name, 'members of table <%s> used by the rules' % name))
    elif dev.platform in ('cisco_asa', 'cisco_ftd'):
        defined = set(o['name'] for o in dev.objects)
        used = []
        for r in dev.cfg.get('acl_object_refs', []):
            if r not in defined and r not in used:
                used.append(r)
        for name in used[:50]:
            out.append(('show object-group id %s' % name, 'members of group %s used by the ACLs' % name))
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
            if c['status'] in ('parsed', 'empty', 'expected_empty', 'truncated') and c.get('parser'):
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
                        cond = 'if the device runs %s' % PROTOCOL_LABEL.get(req, req)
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
            why = '%s not evaluated (%s)' % (c['check'], MOTIVO_FILTRO)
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
            if c['status'] != 'source_error':
                continue
            fix = _suggest_fix(plat, c['command'])
            if fix and find_parser(fam, fix)[0] is not None and find_parser(fam, fix)[0].__name__ in have:
                fix = ''  # la sintaxis correcta ya está capturada en la misma fuente
            if fix:
                rows.append({'device_id': dev.device_id, 'platform': plat, 'command': fix,
                             'reason': 'failed in the source as "%s" (%s:%s)' % (c['command'], c['file'],
                                                                                c['line_start']),
                             'condition': ''})
        # 1.8.0 (M3): lo que quedó incompleto se pide otra vez; si su comando muestra secretos, la forma del catálogo
        for c in por_repetir(dev, [x['check'] for x in (tables or {}).get('checks_coverage', ())
                                   if x['device_id'] == dev.device_id and x['reason'].startswith(PARTE)]):
            cmd = sin_filtro(c) if por_que(c) == FILTRADA else c['command']
            if command_blocked(plat, cmd):
                cmd = next((x for x, _w, _r in catalog or () if getattr(find_parser(fam, x)[0], '__name__', '') == c['parser']), '')
            if cmd and not any(r['device_id'] == dev.device_id and r['command'] == cmd for r in rows):
                rows.append({'device_id': dev.device_id, 'platform': plat, 'command': cmd, 'condition': '',
                             'reason': '%s: capture it again' % ('the capture is cut' if c['status'] == 'truncated' else
                                                                  por_que(c))})
    out = []
    por_id = dict((dev.device_id, dev) for dev in devices)
    for r in rows:
        if rechazado(por_id[r['device_id']], r['command']):
            continue   # 1.8.0: el equipo ya dijo que no lo tiene
        why = command_blocked(r['platform'], r['command'])
        if why:
            run.log('missing_commands: command blocked (%s) for %s: %s' % (why, r['device_id'], r['command']))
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
    out = ['# Missing read-only commands (netcap_parser %s)' % __version__,
           '# Each note goes on its own line, before the command. Capture each command with the device prompt.',
           '# No command shows secrets or changes the configuration.']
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
        out.append('# The configuration of these platforms is requested as an export from the configuration')
        out.append('# repository (for example, RANCID), with the repository secret filter active, not as a command.')
        for dev in exports:
            out.append('# - %s (%s): configuration export from the repository' % (dev.device_id, dev.platform))
    text = '\n'.join(out).strip() + '\n'
    return text.replace('\t', ' ')
