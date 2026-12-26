# -*- coding: utf-8 -*-
"""Auxiliares de las verificaciones (redes públicas, bordes, ACL, modelo EdgeOS)"""

import collections
import datetime
import ipaddress
import re

from ..constantes import EXTERNAL_LIKE, INFERRED_SOURCE, MAP_SOURCES, SEVERITIES, UNKNOWN_DOMAIN
from ..util import ref
from ..ipv4 import iface_net, is_ipv4
from ..fuentes import SIN_FINAL, TRAS_EDGEOS, sin_final_edgeos
from ..modelo import iface_key
from ..dominios import iface_domain
from ..parsers.comunes import RANCID_HEADER_RE
from ..parsers.cisco import port_number
from ..parsers.edgeos import _split_quoted


# =============================================================================
# AUSENCIA EN UNA CONFIGURACIÓN FILTRADA (D26)
# =============================================================================

# Motivo fijo de una verificación que no se evalúa porque el filtro de la captura pudo quitar sus líneas
MOTIVO_FILTRO = 'line excluded by the capture filter'
# 1.8.0 (M1): NX-OS, Dell OS10 y una configuración de ISE sin su última línea
MOTIVO_SIN_CIERRE = 'the configuration has no end mark on this platform: a missing line cannot be told from a cut capture'
# 1.5.0 (D27): MG-11 sin referencia de hora no mide el desfase (nunca contra la hora de la corrida)
MOTIVO_SIN_REFERENCIA = 'no time reference with an explicit time zone in the capture'
# 1.5.0 (D27, ajuste en D30): con '*' o '.' en show clock y sin referencia hay hallazgo, pero el desfase no se mide
MOTIVO_MARCA_SIN_REFERENCIA = ('show clock flag evaluated; the clock offset was not measured because the capture has '
                               'no time reference with an explicit time zone')
# 1.8.0 (R-09): MG-11 con salida de NTP y sin desfase medido, y con una salida de NTP que no permite decidir
MOTIVO_SOLO_NTP = 'NTP output only: the clock offset is not measured'
MOTIVO_NTP_DUDOSO = ('NTP output not conclusive: partial output, captures that disagree, or less than 30 minutes '
                     'after a restart')
# 1.8.0 (R-06, P-2): RT-02 cuando el empalme depende de una VRF que no se pudo decidir
MOTIVO_VRF_DUDOSA = 'the captures of the device disagree on the VRF of an interface'
# 1.8.0 (R-10): MG-12 sin las dos marcas comparables
MOTIVO_SIN_GUARDADO = 'no saved-configuration time in the capture'
# 1.8.0 (R-09): MG-13 sin servidor de syslog (lo dice MG-06), y por qué no se sabe si hay camino hacia uno
MOTIVO_SIN_SYSLOG = 'no remote logging server in the captured running configuration'
MOTIVOS_SYSLOG = {
    'address': 'logging server configured by name, IPv6 or a special address',
    'captures': 'the captures of the device disagree on the logging server or its path',
    'interface': 'no interface output for the interface of the logging server',
    'table': 'no complete routing table with routes for the VRF of the logging server',
    'vrf': 'logging server without use-vrf: the complete routing tables of VRF default and management are needed and must '
           'give the same result'}
# 1.8.0 (R-11): por qué no se evalúan L2-02 y L2-03
MOTIVO_SIN_SPAN = 'no complete show monitor session output or running configuration in the capture'
MOTIVOS_SPAN = {
    'platform': 'only IOS, IOS-XE, NX-OS, Dell and Hirschmann',
    'session': 'no complete show monitor session output as recent as the configuration',
    'captures': 'the captures of the device disagree on the mirror session or on the status of its ports',
    'sources': 'the sources of the mirror sessions are not ports',
    'interfaces': 'no interface status in the capture',
    'port': 'the interface output does not tell the status of every source port',
    'scope': 'only local mirror sessions with ports as sources and no VLAN filter are compared',
    'rates': 'the rates of the ports of the mirror session are missing or not from the same command and interval'}

_EJ_TELNET = ('line vty 0 4', ' transport input telnet', ' transport input all',
              'telnet 192.0.2.0 255.255.255.0 inside', 'feature telnet')
_EJ_SNMP = ('snmp-server community x RO', 'snmp-server host 192.0.2.1 version 2c x',
            'snmp-server host inside 192.0.2.1 community x')
_EJ_CREDENCIALES = ('username admin privilege 15 secret 9 x', 'username admin password 0 x', 'enable secret 9 x',
                    ' password 7 x')
_EJ_ACL_REF = ('access-group ACL in interface inside', 'access-group ACL global', ' ip access-group ACL in',
               ' access-class ACL in', ' match access-group name ACL', 'crypto map M 10 match address ACL')

# Líneas de ejemplo que busca cada verificación (o fila de mgmt_plane) para afirmar que faltan
LINEAS_EJEMPLO = {
    'MG-01': _EJ_TELNET,
    'MG-02': ('line vty 0 4', ' access-class 10 in', ' transport input none'),
    'MG-03': ('ip http server',),
    'MG-04': _EJ_SNMP,
    'MG-05': ('ntp server 192.0.2.1', 'ntp server 192.0.2.1 key 1', 'ntp peer 192.0.2.1 key 1'),
    'MG-06': ('logging host 192.0.2.1', 'logging 192.0.2.1', 'logging host inside 192.0.2.1',
              'logging server 192.0.2.1'),
    'MG-07': _EJ_CREDENCIALES,
    'MG-10': (' path tftp://192.0.2.1/cfg', 'copy running-config ftp://192.0.2.1/cfg'),
    'FW-11': _EJ_ACL_REF,
    'FW-12': ('access-group ACL in interface inside', 'access-group ACL global'),
    # filas de mgmt_plane
    'ssh_access': ('ssh 192.0.2.0 255.255.255.0 inside', 'line vty 0 4', ' transport input ssh'),
    'telnet_access': _EJ_TELNET,
    'http_access': ('http 192.0.2.0 255.255.255.0 inside',),
    'http_server': ('ip http server', 'ip http secure-server', 'http server enable'),
    'snmp': _EJ_SNMP,
    'aaa': ('aaa new-model', 'aaa authentication login default local', 'aaa-server TAC protocol tacacs+'),
    'timezone': ('clock timezone CST -6 0', 'clock summer-time CDT recurring'),
    'password_storage': _EJ_CREDENCIALES,
}
LINEAS_EJEMPLO['ntp'] = LINEAS_EJEMPLO['MG-05']
LINEAS_EJEMPLO['logging_host'] = LINEAS_EJEMPLO['MG-06']


def afirma_ausencia(dev, clave):
    """True si se puede afirmar que faltan las líneas que busca `clave` (verificación o fila de mgmt_plane):
    configuración completa, o filtrada con un filtro que no quita sus líneas de ejemplo; en EdgeOS y VyOS basta con que se
    vea un nodo posterior al que se busca. En alcance parcial es False: cada verificación decide como antes, con la
    evidencia presente."""
    if 'config_complete' in dev.flags or clave in TRAS_EDGEOS and \
            any(cb.get('visto', '') > TRAS_EDGEOS[clave] for cb in dev.config_blocks):
        return True
    return dev.config_scope() == 'filtrada' and any(cb.get('closed') for cb in dev.config_blocks if cb.get('exclude') is not None) \
        and not dev.config_hides(*LINEAS_EJEMPLO[clave])


def excluida_por_filtro(dev, clave):
    """True si la configuración es filtrada y el filtro pudo quitar las líneas que busca `clave`."""
    return dev.config_scope() == 'filtrada' and dev.config_hides(*LINEAS_EJEMPLO[clave])


def sin_cierre(dev):
    """True si se pidió la configuración entera, pero su equipo no escribe una marca de cierre."""
    enteras = [cb for cb in dev.config_blocks if cb.get('complete') or cb.get('exclude') is not None]
    return any(cb.get('family') != 'edgeos' for cb in enteras) and not any(cb.get('closed') for cb in enteras)


def motivo_sin_afirmar(dev, clave, otro):
    """Por qué no se puede afirmar que faltan las líneas de `clave`; si no es por el filtro ni por el cierre, `otro`."""
    if excluida_por_filtro(dev, clave):
        return MOTIVO_FILTRO
    return SIN_FINAL if any(m == SIN_FINAL for _cb, m in sin_final_edgeos(dev, clave)) else MOTIVO_SIN_CIERRE if sin_cierre(dev) else otro


def seccion_entera(dev, ref_):
    """True si la sección de la configuración que empieza en ref_ ('archivo:línea') se ve entera: detrás hay otra línea sin
    sangría."""
    f, _sep, n = ref_.rpartition(':')
    if not n.isdigit():
        return False
    n = int(n)
    return any(cb['file'] == f and cb['start'] <= n <= cb['end'] and
               any(ln > n and t.strip() and not t[0].isspace() for ln, t in cb['lines']) for cb in dev.config_blocks)


# =============================================================================
# VERIFICACIONES (sección 11)
# =============================================================================

def _pairs_cross(src, dst):
    return any(s != d for s in src for d in dst)


def _unknown_involved(*sets):
    return any(UNKNOWN_DOMAIN in s for s in sets)


# Notas de dominio de un hallazgo; CheckEngine.add las lee de vuelta (INFERRED_NOTE_RE) para bajar la confianza
NOTE_UNKNOWN_DOMAIN = 'UNKNOWN domain: the lower severity was applied'
NOTE_INFERRED_DOMAIN = 'domain INFERRED from the name'
INFERRED_NOTE_RE = re.compile(r'\b(?:%s|%s)\b' % (UNKNOWN_DOMAIN, INFERRED_SOURCE))


def _domain_note(v):
    notes = []
    if _unknown_involved(v['src_domains'], v['dst_domains']):
        notes.append(NOTE_UNKNOWN_DOMAIN)
    if INFERRED_SOURCE in v['domain_sources']:
        notes.append(NOTE_INFERRED_DOMAIN)
    return '; '.join(notes)


def _lower_severity(sev):
    i = SEVERITIES.index(sev)
    return SEVERITIES[min(i + 1, len(SEVERITIES) - 1)]


# =============================================================================
# v1.2.0: VERIFICACIONES NUEVAS Y AYUDAS (sección 4)
# =============================================================================

NON_PUBLIC_NETS = [ipaddress.IPv4Network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
                                                       '100.64.0.0/10', '169.254.0.0/16', '127.0.0.0/8',
                                                       '0.0.0.0/8')]


def is_public_ipv4(ip):
    """IPv4 pública: fuera de RFC 1918, RFC 6598, enlace local y loopback (las de documentación cuentan como públicas)."""
    try:
        a = ipaddress.IPv4Address(str(ip).split('/')[0])
    except ValueError:
        return False
    if a.is_multicast or a.is_unspecified:
        return False
    return not any(a in n for n in NON_PUBLIC_NETS)


def _default_next_hops(dev):
    out = []
    for r in dev.routes:
        if r['prefix'] == '0.0.0.0' and str(r['prefix_len']) == '0' and is_ipv4(r['next_hop'] or ''):
            out.append((r['next_hop'], r['interface']))
    return out


def is_external_iface(run, dev, name):
    """Interfaz EXTERNAL o THIRD-PARTY por dominio (mapas), por dirección pública o porque contiene el next-hop por defecto.

    Devuelve (bool, motivo).
    """
    rec = dev.iface_by_nameif(name) or dev.ifaces.get(iface_key(name))
    dom, src = iface_domain(run, dev, name) if name else (UNKNOWN_DOMAIN, '')
    if dom in EXTERNAL_LIKE:
        return True, '%s domain' % dom
    if src in MAP_SOURCES and dom != UNKNOWN_DOMAIN:
        return False, ''   # el mapa del usuario dice que la interfaz no es EXTERNAL: se respeta
    if rec is None:
        return False, ''
    if rec['ipv4'] and is_public_ipv4(rec['ipv4']):
        return True, 'public IP %s' % rec['ipv4']
    net = iface_net(rec)
    for nh, via in _default_next_hops(dev):
        if net is not None and ipaddress.IPv4Address(nh) in net:
            return True, 'contains the next-hop of the default route (%s)' % nh
        if via and via.lower() in ((rec['nameif'] or '').lower(), rec['interface'].lower()):
            return True, 'interface of the default route'
    return False, ''


# --- EdgeOS: interfaces, firewall y servicios desde 'show configuration commands' -----------

EDGE_IF_TYPES = ('ethernet', 'bonding', 'switch', 'wireguard', 'vti', 'openvpn', 'tunnel', 'pseudo-ethernet',
                 'l2tpv3', 'bridge', 'loopback')


def edgeos_model(dev):
    """Interfaces (dirección y firewall in/out/local), firewalls con sus reglas y puertos de servicio."""
    m = {'ifaces': collections.OrderedDict(), 'firewalls': collections.OrderedDict(), 'ssh_port': 22,
         'gui_ports': set([443]), 'snmp': False, 'puertos_leidos': set(), 'refs': {},
         'groups': {'address-group': collections.OrderedDict(), 'network-group': collections.OrderedDict(),
                    'port-group': collections.OrderedDict()}}
    for cb in dev.config_blocks:
        if cb.get('family') != 'edgeos':
            continue
        for ln, text in cb['lines']:
            toks = _split_quoted(text.strip()) if text.startswith('set ') else []
            if len(toks) < 3:
                continue
            r = ref(cb['file'], ln)
            if toks[1] == 'interfaces' and len(toks) >= 4 and toks[2] in EDGE_IF_TYPES:
                name = toks[3]
                rest = toks[4:]
                if rest[:1] == ['vif'] and len(rest) >= 2:
                    name, rest = '%s.%s' % (name, rest[1]), rest[2:]
                if rest[:1] == ['pppoe'] and len(rest) >= 2:
                    name, rest = 'pppoe%s' % rest[1], rest[2:]
                e = m['ifaces'].setdefault(name, {'type': toks[2], 'addresses': [], 'fw': {}, 'ref': r,
                                                  'description': ''})
                if rest[:1] == ['address'] and len(rest) > 1:
                    e['addresses'].append(rest[1])
                elif rest[:1] == ['description'] and len(rest) > 1:
                    e['description'] = rest[1]
                elif rest[:1] == ['firewall'] and len(rest) >= 4 and rest[1] in ('in', 'out', 'local') and \
                        rest[2] == 'name':
                    e['fw'][rest[1]] = rest[3]
            elif toks[1] == 'firewall' and len(toks) >= 6 and toks[2] == 'group' and toks[3] in m['groups'] and \
                    toks[5] in ('address', 'network', 'port') and len(toks) > 6:
                m['groups'][toks[3]].setdefault(toks[4], []).append(toks[6])
            elif toks[1] == 'firewall' and len(toks) >= 4 and toks[2] == 'name':
                fw = m['firewalls'].setdefault(toks[3], {'rules': collections.OrderedDict(), 'default': '',
                                                         'ref': r})
                rest = toks[4:]
                if rest[:1] == ['default-action'] and len(rest) > 1:
                    fw['default'] = rest[1]
                elif rest[:1] == ['rule'] and len(rest) >= 3:
                    rule = fw['rules'].setdefault(rest[1], {'action': '', 'dport': '', 'src': '', 'proto': '',
                                                            'disabled': False, 'states': set(), 'ref': r,
                                                            'src_groups': [], 'dport_groups': []})
                    k = rest[2:]
                    if k[:1] == ['action'] and len(k) > 1:
                        rule['action'] = k[1]
                    elif k[:2] == ['destination', 'port'] and len(k) > 2:
                        rule['dport'] = k[2]
                    elif k[:2] == ['source', 'address'] and len(k) > 2:
                        rule['src'] = k[2]
                    elif k[:2] == ['source', 'group'] and len(k) > 3:
                        rule['src_groups'].append((k[2], k[3]))
                    elif k[:2] == ['destination', 'group'] and len(k) > 3 and k[2] == 'port-group':
                        rule['dport_groups'].append(k[3])
                    elif k[:1] == ['protocol'] and len(k) > 1:
                        rule['proto'] = k[1]
                    elif k[:1] == ['disable']:
                        rule['disabled'] = True
                    elif k[:1] == ['state'] and len(k) > 2 and k[2] == 'enable':
                        rule['states'].add(k[1])
            elif toks[1] == 'service' and len(toks) >= 4:
                if toks[2] == 'ssh' and toks[3] == 'port' and len(toks) > 4 and toks[4].isdigit():
                    m['ssh_port'] = int(toks[4])
                    m['puertos_leidos'].add(int(toks[4]))
                elif toks[2] == 'gui' and toks[3] in ('https-port', 'http-port') and len(toks) > 4 and \
                        toks[4].isdigit():
                    m['gui_ports'].add(int(toks[4]))
                    m['puertos_leidos'].add(int(toks[4]))
                elif toks[2] == 'snmp':
                    m['snmp'] = True
            elif toks[1] == 'zone-policy':
                for t in toks:
                    m['refs'][t] = r
                zp = m.setdefault('_zones', {'ifs': collections.defaultdict(list), 'local': set(), 'from': {}})
                if len(toks) >= 6 and toks[2] == 'zone' and toks[4] == 'interface':
                    zp['ifs'][toks[3]].append(toks[5])
                elif len(toks) >= 5 and toks[2] == 'zone' and toks[4] == 'local-zone':
                    zp['local'].add(toks[3])
                elif len(toks) >= 9 and toks[2] == 'zone' and toks[4] == 'from' and toks[6:8] == ['firewall', 'name']:
                    zp['from'][(toks[3], toks[5])] = toks[8]
    zp = m.get('_zones')
    if zp:
        # zone-policy: una zona con política hacia la zona local equivale al firewall local de sus interfaces
        for (to_zone, from_zone), fw in zp['from'].items():
            if to_zone in zp['local']:
                for ifn in zp['ifs'].get(from_zone, []):
                    if ifn in m['ifaces']:
                        m['ifaces'][ifn]['fw'].setdefault('local', fw)
    return m


def _port_list(text):
    out = set()
    for part in str(text or '').split(','):
        part = part.strip()
        mm = re.match(r'^(\d+)-(\d+)$', part)
        if mm:
            a, b = int(mm.group(1)), int(mm.group(2))
            if b - a <= 70000:
                out.update(range(a, b + 1))
        else:
            p = port_number(part) if part else None
            if p is not None:
                out.add(p)
    return out


def _edge_is_lan_or_tunnel(name, e):
    if e['type'] in ('wireguard', 'vti', 'openvpn', 'tunnel', 'l2tpv3'):
        return True
    if e['type'] == 'loopback':
        return False
    addrs = [a for a in e['addresses'] if re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', a)]
    return bool(addrs) and not any(is_public_ipv4(a) for a in addrs)


def _edge_is_wan(name, e, dev):
    """WAN de un EdgeOS: IP pública, PPPoE, DHCP o descripción WAN/Internet/ISP.

    No se usa la ruta por defecto: en un router interno apunta hacia el núcleo, no hacia Internet.
    """
    if name.startswith('pppoe') or any(is_public_ipv4(a) for a in e['addresses'] if '.' in a) or \
            any(a == 'dhcp' for a in e['addresses']):
        return True
    return bool(re.search(r'\b(?:wan|internet|isp|inet)\b', e.get('description') or '', re.I))


def _sources_public(src):
    """Origen de una regla: vacío = cualquiera (público); lista: público si alguno lo es; grupo: no se evalúa."""
    if not src:
        return True
    if src.startswith('grupo') or src.startswith('!'):
        return False
    parts = [x.strip() for x in src.split(',') if x.strip()]
    return any(is_public_ipv4(x.split('/')[0]) for x in parts if re.match(r'^[\d./-]+$', x))


def _role_key(device_id):
    """Rol por nombre: el hostname sin el sufijo numérico final (r232 y r233 -> mismo rol)."""
    return re.sub(r'\d+$', '', device_id)


ADMIN_SNMP_PORT = 161
ESTABLISHED_SA = re.compile(r'^(?:conectado|established|ready|up|ui?a|ui|un|up-active|active|qm_idle|mm_active|instalada|'
                            r'installed|connected)$', re.I)
SA_PARSERS = ('parse_vpn_sessiondb_l2l', 'parse_crypto_ikev2_sa', 'parse_crypto_isakmp_sa', 'parse_crypto_session',
              'parse_crypto_ipsec_sa', 'parse_swanctl_sas', 'parse_edgeos_ipsec_sa', 'parse_ros_ipsec')


P2P_IFACE_RE = re.compile(r'^(?:vti|tun|tunnel|wg|ppp|pppoe|gre|l2tp|ipsec|openvpn|ovpn|vtun|dialer|virtual-ppp)',
                          re.I)


def _parse_handshake(state):
    m = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', state or '')
    if not m:
        return None
    try:
        return datetime.datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S')
    except ValueError:
        return None


ACL_REF_KEYWORDS = frozenset(['access-group', 'access-class', 'address', 'list', 'access-list', 'value', 'filter',
                              'distribute-list', 'traffic-filter', 'boundary', 'access', 'ro', 'rw', 'acl',
                              'vpn-filter', 'source-list', 'permit-list', 'deny-list', 'rx'])
_ACL_REF_FREE_RE = re.compile(r'^(?:description|remark|name|names|banner|alias|nameif|hostname|interface)\b', re.I)


def _acl_names_and_refs(dev):
    """Nombres de ACL definidos y líneas de la configuración que los referencian (fuera de su definición)."""
    defined = collections.OrderedDict()
    refs = collections.defaultdict(list)
    kinds = {}
    lines = []
    for cb in dev.config_blocks:
        if cb.get('family') not in ('cisco', None):
            continue
        for ln, text in cb['lines']:
            s = text.strip()
            toks = s.split()
            if len(toks) >= 2 and toks[0] == 'access-list' and toks[1] not in ('alert-interval', 'deny-flow-max'):
                defined.setdefault(toks[1], ref(cb['file'], ln))
                if toks[1].isdigit() and (1 <= int(toks[1]) <= 99 or 1300 <= int(toks[1]) <= 1999):
                    kinds[toks[1]] = 'standard'
                elif len(toks) > 2 and toks[2] == 'standard':
                    kinds[toks[1]] = 'standard'
            elif toks[:2] == ['ip', 'access-list'] and len(toks) >= 4:
                defined.setdefault(toks[3], ref(cb['file'], ln))
                kinds[toks[3]] = toks[2]
            else:
                lines.append((s, ref(cb['file'], ln)))
    names = set(defined)
    for s, r in lines:
        if not s or s.startswith('!') or _ACL_REF_FREE_RE.match(s):
            continue
        toks = re.split(r'[\s,]+', s)
        low = [x.lower() for x in toks]
        for i, tok in enumerate(toks):
            # Una referencia es el nombre justo después de una palabra que remite a una ACL (access-group,
            # access-class, match address, snmp-server community ... RO <acl>, split-tunnel ... value <acl>), o después
            # de otra ACL de la misma lista ('match ip address 101 102'): no un nameif, una descripción ni el número
            # de una VLAN con el mismo texto.
            if tok not in names or i == 0:
                continue
            j = i - 1
            while j > 0 and toks[j] in names:
                j -= 1
            prev = low[j]
            if prev in ACL_REF_KEYWORDS or (prev in ('name', 'peer', 'serve', 'serve-only', 'query-only') and
                                            'access-group' in low[:j]):
                refs[tok].append(r)
    dev.cfg['_acl_kinds'] = kinds
    return defined, refs


def rancid_without_snmp_community(dev):
    """Export RANCID sin líneas snmp-server community (RANCID las quita): referencias SNMP no verificables (C-06)."""
    rancid = False
    community = False
    for cb in dev.config_blocks:
        if cb['lines'] and RANCID_HEADER_RE.match(cb['lines'][0][1]):
            rancid = True
        for _ln, text in cb['lines']:
            if re.match(r'^\s*snmp-server\s+community\b', text):
                community = True
                break
    return rancid and not community


def _opt(opts, name, default):
    """Umbral de la línea de comandos: 0 es un valor válido (no se reemplaza por el valor por defecto)."""
    v = getattr(opts, name, None)
    return default if v is None else v


def _first_ref(s):
    """Primera referencia archivo:línea de un texto 'campo=archivo:línea; ...' o 'archivo:línea;...'."""
    for part in re.split(r';\s*', s or ''):
        part = part.split('=', 1)[1] if re.match(r'^[a-z_]+=', part) else part
        if re.match(r'^.+:\d+(?:-\d+)?$', part.strip()):
            return part.strip()
    return ''
