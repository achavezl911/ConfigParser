# -*- coding: utf-8 -*-
"""Catálogo de comandos y lista de comandos de solo lectura que faltan"""

import collections
import difflib
import re

from .constantes import __version__
from .ipv4 import mask_to_len
from .fuentes import (CONFIG, FILTRADA, OTRA_TABLA, PARTE, con_salida, funciones, por_que, por_repetir, rechazado, sin_filtro,
                      version_capturada)
from .comandos import EXPORT_ONLY_PLATFORMS, RUNNING_CONFIG_FILTER, RUNNING_CONFIG_FILTER_NXOS, exclusiones
from .redaccion.crudo import command_blocked
from .parsers.registro import find_parser, identidad
from .parsers.pf_lectura import opciones_pfctl
from .politicas.pf_redes import tablas_que_faltan
from .verificaciones.ayudas import MOTIVO_FILTRO, SA_PARSERS
from .verificaciones.vpn import pide_parte


# --- Comandos faltantes ------------------------------------------------------------------

PLATFORM_FAMILY = {'cisco_asa': 'cisco', 'cisco_ftd': 'clish', 'cisco_ios': 'cisco', 'cisco_iosxe': 'cisco',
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
                  ('show ntp', 'NTP of the platform (MG-05)', ''), ('show clock', 'clock (MG-11)', ''),
                  ('show arp', 'ARP (RT-01)', ''), ('show interface ip brief', 'interfaces', ''),
                  ('show ospf neighbor', 'OSPF neighbors', 'ospf'),
                  ('show vpn-sessiondb l2l', 'tunnels (ST-06)', 'ipsec'),
                  ('show crypto ikev2 sa', 'IKEv2 SAs (ST-06)', 'ipsec')],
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
                  ('show crypto isakmp sa', 'IKEv1 SAs (ST-06)', 'ipsec'),
                  ('show crypto ikev2 sa', 'IKEv2 SAs (ST-06)', 'ipsec'),
                  ('show crypto ipsec sa', 'IPsec SAs (ST-06)', 'ipsec'),
                  ('show ip http server status', 'HTTP server', '')],
    'cisco_nxos': [('show version', 'identity and version', ''),
                   (RUNNING_CONFIG_FILTER_NXOS, 'configuration (filtered, no secrets)', ''),
                   ('show ip interface brief vrf all', 'interfaces', ''), ('show ip route vrf all', 'routing', ''),
                   ('show ip ospf neighbors vrf all', 'OSPF neighbors', 'ospf'),
                   ('show ip bgp summary vrf all', 'BGP neighbors', 'bgp'), ('show vpc', 'vPC', ''),
                   ('show clock', 'clock (MG-11)', ''), ('show ip arp vrf all', 'ARP (RT-01)', '')],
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
                 ('/interface print', 'interface status (ST-03)', ''), ('/ip address print', 'addresses', ''),
                 ('/ip route print', 'routing table', ''),
                 ('/snmp print', 'whether SNMP is enabled (MG-04); on screen it also shows the trap community', ''),
                 ('/routing ospf neighbor print', 'OSPF neighbors', 'ospf'), ('/ip arp print', 'ARP (RT-01)', ''),
                 ('/system ntp client print', 'NTP', ''), ('/system clock print', 'clock', '')],
}
COMMAND_CATALOG['cisco_iosxe'] = COMMAND_CATALOG['cisco_ios']
# Comando operativo que resuelve una verificación no evaluada por el filtro de la captura ({plataforma: comando};
# None = las demás)
FILTER_RESOLVERS = {'MG-05': {'cisco_nxos': 'show ntp peer-status', None: 'show ntp associations'}}
PROTOCOL_LABEL = {'ospf': 'OSPF', 'bgp': 'BGP', 'wireguard': 'WireGuard', 'ipsec': 'IPsec', 'failover': 'failover'}
# 1.8.0: los grupos y objetos de un ASA o FTD, con un comando que sí se lee. La lista de bloqueo no admite partes de la
# configuración; estas dos, escritas exactamente así, no traen claves
OBJECT_COMMANDS = {'object-group': 'show running-config object-group', 'object': 'show running-config object'}
EXPORT_REQUEST = 'configuration export from the repository'
AVISO_SNMP = 'on screen it also shows the trap community'   # va siempre que se pide '/snmp print', por lo que sea
NO_LIST = 'no command list for this brand'
_ROS_EXPORT_RE = re.compile(r'^/?export(?:\s+(?:verbose|compact|terse|hide-sensitive|show-sensitive))*$')
COMMENT_CHAR = {'edgeos': '#', 'pfsense': '#', 'routeros': '#'}  # Cisco, Dell y Hirschmann: '!'


_CMD_FIX_EDGE_MASK = re.compile(r'^(show ip route) (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)(?: longer-prefixes)?$')
_CMD_FIX_EDGE_LONGER = re.compile(r'^(show ip route \d+\.\d+\.\d+\.\d+/\d+) longer-prefixes$')


def _casi(tecleada, palabra):
    """Cuánto se parecen dos palabras (0 a 1): 1, la misma o su abreviatura; 0, otra palabra y no un error de dedo."""
    a, b = tecleada.lower(), palabra.lower()
    if a == b or len(a) > 1 and b.startswith(a):
        return 1
    if a == 'mroute':   # la tabla de multicast: existe, y solo le sobra una letra para ser 'route'
        return 0
    igual = difflib.SequenceMatcher(None, a, b).ratio()
    return igual if igual >= 0.8 or sorted(a) == sorted(b) else 0


def _parecido(platform, cmd):
    """El comando del catálogo, tal cual, del que cmd es un error de dedo, o ''. Se compara palabra por palabra: uno que se escribe
    parecido ('show ip mroute', 'show vtp status') es otro comando. De 'show crypto' no se sugiere nada: 'ikev1' e 'ikev2'
    existen los dos, y el catálogo ya pide los que hacen falta."""
    palabras = cmd.split('|')[0].split()
    if platform == 'routeros' and '/' in cmd[1:] and ' ' not in cmd:
        palabras = ('/' + cmd.replace('/', ' ').strip()).split()   # RouterOS 7: /routing/ospf/neighbor/print
    if len(palabras[1:2]) == 1 and len(palabras[1]) > 1 and 'crypto'.startswith(palabras[1].lower()):
        return ''
    mejor, cual = 0, ''
    for x, _para, _req in COMMAND_CATALOG.get(platform, ()):
        suyas = x.split('|')[0].split()
        notas = [_casi(a, b) for a, b in zip(palabras, suyas)] if len(suyas) == len(palabras) else [0]
        if all(notas) and sum(notas) > mejor:
            mejor, cual = sum(notas), x
    return '' if cual.split('|')[0].split() == cmd.split('|')[0].split() else cual


def _suggest_fix(platform, cmd):
    """Sintaxis correcta (solo lectura) para un comando que falló en la fuente, o ''."""
    c = ' '.join(cmd.split())
    if platform == 'edgeos':
        # EdgeOS exige prefijo/len exacto: sin máscara punteada ni longer-prefixes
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
    if c != ' '.join(cmd.split()) and find_parser(PLATFORM_FAMILY.get(platform, 'cisco'), c)[0] is not None:
        return c
    return _parecido(platform, c) or (c if c != ' '.join(cmd.split()) else '')


def device_protocols(dev):
    """Funciones presentes en la configuración del equipo. None si no hay configuración en la fuente."""
    if not dev.config_blocks:
        return None
    # Config.xml de pfSense declara cada par IPsec en un <phase1>
    pf = dev.platform == 'pfsense' and any('<phase1>' in t for cb in dev.config_blocks for _, t in cb.get('lines', ()))
    return funciones(dev) | set(['ipsec'] if pf else [])


def _bloqueado(plat, cmd):
    """Motivo de la lista de bloqueo, o '' si el comando se puede pedir."""
    if plat in ('cisco_asa', 'cisco_ftd') and cmd in OBJECT_COMMANDS.values():
        return ''
    return command_blocked(plat, cmd)


def _es_trozo(cb):
    """True si se pidió solo una parte de la configuración: con '| section', '| include'..., o con el nombre de una sección. La
    que solo excluye líneas y la cortada no son trozos."""
    if cb.get('complete') or cb.get('exclude') is not None:
        return False
    fam, cmd = cb.get('family'), cb.get('cmd') or ''
    if fam == 'pfsense' and cmd.split()[:1] not in ([], ['cat'], ['more'], ['less']):
        return True   # 'grep community /conf/config.xml'
    partes = identidad(fam, cmd)[1] if fam in ('cisco', 'clish', 'edgeos') else ()
    return exclusiones(cmd) is False or any(a.lower() not in ('all', 'brief', 'view', 'full', 'linenum', 'expand-port-profile') for a in partes)


def _config_pedida(dev):
    """True si alguna de las configuraciones del equipo se pidió entera."""
    return any(not _es_trozo(cb) for cb in dev.config_blocks)


def _tabla(cmd):
    """La tabla de rutas que enseña un comando: el nombre de su VRF, 'all', 'management-only' o 'default'."""
    palabras = cmd.split('|')[0].lower().split()
    for w in OTRA_TABLA:
        if w in palabras[:-1] and w == 'vrf':
            nombre = palabras[palabras.index(w) + 1]
            return 'all' if nombre == '*' else nombre
        if w in palabras and w != 'vrf':
            return w
    return 'default'


def _vrfs(dev):
    """Las VRF que se conocen del equipo, en minúsculas: de 'show vrf', de sus interfaces y de 'vrf context' (NX-OS)."""
    nombres = [t.split()[2] for cb in dev.config_blocks for _, t in cb.get('lines', ()) if re.match(r'vrf context \S', t)]
    # 'unknown': dos fuentes no coinciden
    return set(v.lower() for v in nombres + list(dev.vrfs) + [i.get('vrf') for i in dev.ifaces.values()] if v and v != 'unknown')


def _sa_de_parte(c):
    """True si es una salida de SA que se pidió solo de unos túneles ('peer X', 'filter ...'): no vale por la entera."""
    return c.get('parser') in SA_PARSERS and pide_parte(c)


def _leidos(dev, cmd, req=''):
    """Pares (familia del prompt, lector) de lo capturado que enseñan la tabla de cmd: la de una VRF no dice nada de otra. Con
    'vrf all' hacen falta la global y las de las VRF que se conocen; en la de administración no hay OSPF ni BGP."""
    faltan = set([_tabla(cmd)])
    if 'all' in faltan:
        faltan = set(['default']) | _vrfs(dev) - set(['management'] if req else [])
    tablas = collections.defaultdict(set)
    for c in dev.commands:
        if c['status'] in ('parsed', 'empty', 'expected_empty', 'truncated') and c.get('parser') and not _sa_de_parte(c):
            tablas[c.get('family'), c['parser']].add(_tabla(c['command']))
    return set(k for k, vistas in tablas.items() if 'all' in vistas or faltan <= vistas)


_IKE = {'show crypto isakmp sa': 1, 'show crypto ikev2 sa': 2, 'show crypto ipsec sa': 0}
_IKE_RE = {1: re.compile(r'\s*(?:crypto isakmp (?:policy|key|profile)|set isakmp-profile)\b'),
           2: re.compile(r'\s*(?:crypto ikev2 (?:policy|proposal|profile|keyring)|set ikev2-profile)\b')}


def _sobra_ike(dev, cmd):
    """True si ese comando de IPsec no hace falta en un IOS: 'show crypto session' ya da el estado de todos, o es de una versión de
    IKE que la configuración entera no declara (declara la otra, o el equipo no tiene el comando de IKEv2)."""
    if dev.platform not in ('cisco_ios', 'cisco_iosxe') or cmd not in _IKE:
        return False
    if any(c.get('parser') == 'parse_crypto_session' and c['status'] == 'parsed' and '|' not in c['command'] and not pide_parte(c)
           for c in dev.commands):
        return True
    if not _IKE[cmd] or not _config_pedida(dev):
        return False
    usa = set(v for v, rx in _IKE_RE.items() for cb in dev.config_blocks if any(rx.match(t) for _, t in cb.get('lines', ())))
    sin_v2 = any(c.get('parser') == 'parse_crypto_ikev2_sa' and c.get('rejected') and not (c.get('mistyped') or c.get('user_mode'))
                 for c in dev.commands)
    return bool(usa) and _IKE[cmd] not in usa or _IKE[cmd] == 2 and sin_v2 and 2 not in usa


def _ya_leido(fam, cmd, leidos):
    """True si cmd ya se leyó: lo leyó el lector que le toca en la familia del equipo o en la del prompt donde se capturó (el FTD
    tiene dos lectores de show version). leidos: pares (familia, lector)."""
    for f in set([fam] + [x for x, _lector in leidos if x]):
        lector = getattr(find_parser(f, cmd)[0], '__name__', '')
        if (f, lector) in leidos or f == fam and any(lector == x for _f, x in leidos):
            return True
    return False


PF_SYSTEM_TABLES = ('bogons', 'bogonsv6', 'snort2c', 'sshguard', 'virusprot', 'webconfiguratorlockout',
                    'negate_networks', 'vpn_networks', 'tonatsubnets')


def _missing_object_commands(dev):
    """Objetos referenciados en reglas sin miembros en la fuente: [(comando, motivo)]."""
    out = []
    if dev.platform == 'pfsense':
        fallidas = set(v for c in dev.commands if c['status'] == 'source_error'
                       for k, v in opciones_pfctl(c['command']) or () if k == 't')
        for name in tablas_que_faltan(dev):
            if name.lower() not in PF_SYSTEM_TABLES and name not in fallidas:
                out.append(('pfctl -t %s -T show' % name, 'members of table <%s> used by the rules' % name))
    elif dev.platform in ('cisco_asa', 'cisco_ftd'):
        defined = set(o['name'] for o in dev.objects)
        pedidos = set(c['ident'] for c in dev.commands if c['status'] == 'parsed')
        for tipo, cmd in OBJECT_COMMANDS.items():
            used = []
            for cb in dev.config_blocks:
                for _ln, t in cb.get('lines', ()):
                    toks = t.split() if t.strip().startswith('access-list ') and ' remark ' not in t else ()
                    for a, b in zip(toks, toks[1:]):
                        if a == tipo and b not in defined and b not in used:
                            used.append(b)
            if used and identidad('cisco', cmd) not in pedidos:
                out.append((cmd, 'members of the %ss used by the ACLs: %s%s' % (
                    tipo, ', '.join(used[:10]), ' and %d more' % (len(used) - 10) if len(used) > 10 else '')))
    return out


def missing_command_rows(run, devices, tables):
    """Por equipo: comandos de solo lectura que faltan para completar tablas y verificaciones, y los que fallaron
    en la fuente con la sintaxis correcta de la plataforma. Cada comando sale una vez y pasa por la lista de bloqueo."""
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
        entera = _config_pedida(dev)
        suyas = collections.OrderedDict()   # comando -> su fila

        def pide(cmd, motivo, cond=''):
            if cmd in suyas:
                suyas[cmd]['reason'] += '; ' + motivo
            else:
                suyas[cmd] = {'device_id': dev.device_id, 'platform': plat, 'command': cmd, 'reason': motivo, 'condition': cond}

        if catalog:
            for cmd, why, req in catalog:
                func, _v = find_parser(fam, cmd)
                trozo = func is not None and func.__name__ in CONFIG and dev.config_blocks and not entera
                if func is None or not trozo and _ya_leido(fam, cmd, _leidos(dev, cmd, req)) or _sobra_ike(dev, cmd):
                    continue
                if func.__name__ in CONFIG and entera:
                    continue
                trozo = trozo or any(c.get('parser') == func.__name__ and c['status'] == 'parsed' and _sa_de_parte(c) for c in dev.commands)
                cond = ''
                if req:
                    if req not in (protos or ()) and req not in seen_protos:
                        if entera:
                            continue  # la configuración no tiene esa función
                        cond = 'if the device runs %s' % PROTOCOL_LABEL.get(req, req)
                pide(cmd, why + ('; only a part of it was captured' if trozo else ''), cond)
        if plat == 'unknown' and (dev.config_blocks or con_salida(dev)) and not version_capturada(dev):
            pide('show version', 'identity: nothing in its captures says which brand it is')
        # Una verificación no evaluada porque el filtro de la captura pudo quitar sus líneas pide el comando
        # operativo que la resuelve, si existe y no está capturado
        for c in (tables or {}).get('checks_coverage', []):
            if c['device_id'] != dev.device_id or c['evaluated'] != 'no' or c['reason'] != MOTIVO_FILTRO:
                continue
            res = FILTER_RESOLVERS.get(c['check'], {})
            cmd = res.get(plat, res.get(None))
            func = find_parser(fam, cmd)[0] if cmd else None
            if func is not None and not _ya_leido(fam, cmd, _leidos(dev, cmd)):
                pide(cmd, '%s not evaluated (%s)' % (c['check'], MOTIVO_FILTRO))
        for cmd, why in _missing_object_commands(dev):
            pide(cmd, why)
        for c in dev.commands:
            if c['status'] != 'source_error':
                continue
            fix = _suggest_fix(plat, c['command'])
            if fix and not _ya_leido(fam, fix, _leidos(dev, fix)):   # si no, la sintaxis correcta ya está capturada
                pide(fix, 'failed in the source as "%s" (%s:%s)' % (c['command'], c['file'], c['line_start']))
        # Lo que quedó incompleto se pide otra vez; si su comando muestra secretos, la forma del catálogo
        for c in por_repetir(dev, [x['check'] for x in (tables or {}).get('checks_coverage', ())
                                   if x['device_id'] == dev.device_id and x['reason'].startswith(PARTE)]):
            cmd = sin_filtro(c) if por_que(c) == FILTRADA else c['command']
            if _bloqueado(plat, cmd):
                cmd = next((x for x, _w, _r in catalog or () if getattr(find_parser(fam, x)[0], '__name__', '') == c['parser']), '')
            if cmd and cmd not in suyas:
                pide(cmd, '%s: capture it again' % ('the capture is cut' if c['status'] == 'truncated' else por_que(c)))
        for r in suyas.values():
            if getattr(find_parser(fam, r['command'])[0], '__name__', '') == 'parse_ros_snmp' and AVISO_SNMP not in r['reason']:
                r['reason'] += '; ' + AVISO_SNMP
        rows.extend(suyas.values())
    out = []
    por_id = dict((dev.device_id, dev) for dev in devices)
    for r in rows:
        if rechazado(por_id[r['device_id']], r['command']):
            continue   # el equipo ya dijo que no lo tiene
        why = _bloqueado(r['platform'], r['command'])
        if why:
            run.log('missing_commands: command blocked (%s) for %s: %s' % (why, r['device_id'], r['command']))
            continue
        out.append(r)
    run._missing_rows = out
    return out


def export_requests(devices):
    """Equipos cuya configuración se pide como export del repositorio (sección «Exports» de comandos_faltantes). Un /export entero
    de MikroTik no va a config_blocks: el que ya se leyó no se pide; el cortado, el que acaba sin prompt o el de una sola sección, sí."""
    return [dev for dev in devices if dev.platform in EXPORT_ONLY_PLATFORMS and not _config_pedida(dev) and not any(
        c.get('parser') == 'parse_ros_export' and c['status'] == 'parsed' and
        _ROS_EXPORT_RE.match(' '.join(c['command'].lower().split())) for c in dev.commands)]


def export_rows(devices):
    """Lo mismo, con las columnas de missing_command_rows, para la hoja del Excel."""
    return [{'device_id': dev.device_id, 'platform': dev.platform, 'command': EXPORT_REQUEST, 'condition': '',
             'reason': 'the full configuration was not captured; it is requested as an export, not as a command'}
            for dev in export_requests(devices)]


def sin_lista(devices):
    """Equipos capturados de una marca sin catálogo: que no se les pida nada no quiere decir que estén completos. Al que no se sabe
    de qué marca es se le pide show version; si ya lo trae o el equipo no lo admite, también va aquí."""
    return [dev for dev in devices if dev.platform not in COMMAND_CATALOG and (
        (dev.config_blocks or con_salida(dev)) and (dev.platform != 'unknown' or version_capturada(dev)) or
        dev.platform == 'unknown' and rechazado(dev, 'show version'))]


def sin_lista_rows(devices):
    """Lo mismo, con las columnas de missing_command_rows."""
    return [{'device_id': dev.device_id, 'platform': dev.platform, 'command': NO_LIST, 'condition': '',
             'reason': 'what is missing is not known; capture at least show version and the configuration, without its secrets'}
            for dev in sin_lista(devices)]


def missing_commands_text(run, devices, tables):
    rows = missing_command_rows(run, devices, tables)
    exports, otras = export_requests(devices), sin_lista(devices)
    if not rows and not exports and not otras:
        return ''
    out = ['# Missing read-only commands (netcap_parser %s)' % __version__,
           '# Each note goes on its own line, before the command. Capture each command with the device prompt.',
           '# No command changes the configuration or shows secrets, unless its note says so. Secrets are hidden in the package.']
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
            out.append('# - %s (%s): %s' % (dev.device_id, dev.platform, EXPORT_REQUEST))
    if otras:
        out.append('')
        out.append('# ===== Devices without a command list =====')
        out.append('# ConfigParser has no list of commands for the brand of these devices: what they are missing is not known.')
        out.append('# Capture at least show version and the configuration, without its secrets.')
        for dev in otras:
            out.append('# - %s (%s): %s' % (dev.device_id, dev.platform, NO_LIST))
    text = '\n'.join(out).strip() + '\n'
    return text.replace('\t', ' ')
