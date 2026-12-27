# -*- coding: utf-8 -*-
"""Auxiliares de las verificaciones (redes públicas, bordes, ACL, modelo EdgeOS)"""

import datetime
import ipaddress
import re

from ..constantes import EXTERNAL_LIKE, INFERRED_SOURCE, MAP_SOURCES, SEVERITIES, UNKNOWN_DOMAIN
from ..dominios import iface_domain
from ..fuentes import SIN_FINAL, TRAS_EDGEOS, sin_final_edgeos
from ..ipv4 import iface_net, is_ipv4
from ..modelo import iface_key
from ..parsers.comunes import RANCID_HEADER_RE
from .edgeos_modelo import _edge_is_lan_or_tunnel, _edge_is_wan, _port_list, _role_key, edgeos_model, is_public_ipv4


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


def _default_next_hops(dev):
    """[(siguiente salto, interfaz)] de las rutas por defecto. La 'tunneled' de ASA solo lleva lo que sale de los túneles, casi
    siempre hacia adentro: no es la salida del equipo."""
    out = []
    for r in dev.routes:
        if r['prefix'] == '0.0.0.0' and str(r['prefix_len']) == '0' and is_ipv4(r['next_hop'] or '') and \
                r.get('table') != 'tunneled':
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

ADMIN_SNMP_PORT = 161
# 'u' con otras letras: 'show crypto session brief' de IOS (U - Up; A - Active, I - Idle, K - No IKE...). AM_ACTIVE: modo agresivo
ESTABLISHED_SA = re.compile(r'^\s*(?:u[aikns]{0,2}|active)(?:\s|$)|'
                            r'\b(?:up|established|conectado|instalada|ready|qm_idle|[ma]m_active|connected|installed)\b', re.I)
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
