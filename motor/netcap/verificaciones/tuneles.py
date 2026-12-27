# -*- coding: utf-8 -*-
"""Tabla de túneles y túneles sin cifrar (RT-04)."""

import collections
import ipaddress
import re

from ..constantes import CONF_CONFIG, CONF_INFERRED, INFERRED_SOURCE, UNKNOWN_DOMAIN
from ..util import ref
from ..entradas import iter_file_lines
from ..ipv4 import iface_net, is_ipv4, make_net, mask_to_len
from ..comandos import exclusiones, patron_exclusion
from ..fuentes import PARTE, SIN_FINAL
from ..modelo import iface_key
from ..dominios import iface_domain
from ..parsers.cisco import config_iface_vrf
from ..parsers.edgeos import _edgeos_braces_to_set, _split_quoted, forma_edgeos
from ..consolidacion import route_is_artifact
from .ayudas import MOTIVO_FILTRO, MOTIVO_SIN_CIERRE as SIN_CIERRE, NOTE_INFERRED_DOMAIN, NOTE_UNKNOWN_DOMAIN

# =============================================================================
# TABLA tunnels Y CATÁLOGO: lo que registran esquema, constantes y los reportes
# =============================================================================

COLUMNAS = ['device_id', 'interface', 'mode', 'source', 'source_ip', 'destination', 'tunnel_vrf', 'overlay_vrf', 'protected',
            'protection', 'overlay_domains', 'underlay_domains', 'source_ref']
DESCRIPCION = 'tunnels, their protection and the domains they join, without keys'
ETIQUETAS = {
    'mode': ('Mode', 'Tunnel encapsulation; unknown if the capture does not show it'),
    'source_ip': ('Source address', 'Address of the source interface of the tunnel'),
    'tunnel_vrf': ('Tunnel VRF', 'VRF that carries the encapsulated traffic; empty if it is the global table'),
    'overlay_vrf': ('Overlay VRF', 'VRF of the traffic inside the tunnel; empty if it is the global table'),
    'protected': ('Protected', 'Whether this device encrypts the tunnel: yes, no or unknown'),
    'protection': ('Protection', 'What encrypts the tunnel or, if unknown, what prevents telling; never a key'),
    'overlay_domains': ('Overlay domains', 'Domains of the traffic inside the tunnel: its interface and the routes through it'),
    'underlay_domains': ('Underlay domains', 'Domains that carry the tunnel: its source interface and its destination'),
}
CATALOGO = collections.OrderedDict([
    ('RT-04', ('Unencrypted tunnel carries OT traffic over another domain', 'encrypt the tunnel (IPsec)', 'presence')),
])

# =============================================================================
# MOTIVOS DE COBERTURA
# =============================================================================

SIN_MAPA = 'requires config/zones_map.csv (defined domains)'
SIN_CONFIG = 'no configuration captured (show running-config / show configuration commands)'
CONFIG_PARCIAL = 'partial or filtered configuration: no evidence in the capture (absence is not asserted)'
SIN_EXPORT = 'no configuration captured (/export)'
ROS_NO_DICE = 'the RouterOS export hides ipsec-secret: a tunnel cannot be asserted to be unencrypted'
SIN_LECTOR = 'not applicable or no parser for the platform'
SIN_PROTECCION = 'whose protection could not be determined'
SIN_DOMINIO = 'without a domain'
SIN_DESTINO = 'without a destination'
TOPE_NOMBRES = 8

UNKNOWN = 'unknown'
FIREWALLS = ('cisco_asa', 'cisco_ftd')   # su túnel solo existe con IPsec: sin la línea a la vista, no se sabe
IOS = ('cisco_ios', 'cisco_iosxe', 'cisco_wlc9800', 'cisco_nxos')
CON_TUNELES = FIREWALLS + IOS + ('edgeos', 'routeros')
# Encapsulados que van en claro si nada los protege. Con otro (ipsec, sdwan, uno desconocido) no se afirma nada
EN_CLARO_RE = re.compile(r'(?:gre|ipip|ip6|ipv6ip|sit|erspan|mpls|nos|dvmrp)')
# Los que no llevan un destino fijo y aun así transportan
SIN_DESTINO_FIJO_RE = re.compile(r'multipoint|6to4|isatap|auto-tunnel|decapsulate-any')
# Interfaces que cifran por sí mismas lo que sale por ellas
CIFRA_RE = re.compile(r'(?:vti|wg|wireguard|openvpn|ovpn|vtun|ipsec|pptp|l2tp|sstp|openconnect|macsec|virtual-(?:access|template))', re.I)
TUNEL_RE = re.compile(r'tun(?:nel)?\d', re.I)
# Lo que deja un filtro de secretos en lugar del valor o de la línea (como en redaccion.redactor)
MARCA_RE = re.compile(r'<(?:removed|redacted|hidden|omitted|masked)\b[^>]*>|\*{3,}', re.I)
RETIRADA = 'line removed by a filter'
# Por qué no se sabe si un túnel va protegido (columna protection)
AJENA = 'an unexpected line interrupts %s'
SUELTA = 'a tunnel or crypto line without its interface'
ILEGIBLE = 'a tunnel line that could not be read'
SIN_LINEA = 'no protection line in the capture: that does not prove it is unencrypted in this mode or platform'
SOLO_ARRANQUE = 'only the startup configuration is in the capture'
SIN_RUTA = 'may be carried over %s: the route to its destination is not known'
# Mensaje de consola: '%SYS-5-CONFIG_I'
MENSAJE_RE = re.compile(r'%[A-Z][\w-]*-[0-7]-\w+')
# Si trae pegada detrás una línea que cambia lo que se afirma de un túnel, o el final de una: el programa quita el mensaje entero
PEGADA_RE = re.compile(MENSAJE_RE.pattern + r'.*(?:protection|rypto (?:map|ipsec)|ipsec profile|utdown\b)')
MENSAJE = '%SYS-5-CONFIG_I: message with a configuration line behind it'


def _retirada(s):
    """True si un filtro quitó la línea, o su valor, y lo que queda no dice que fuera otra cosa: pudo ser la protección."""
    comentada = s.startswith(('!', '#'))
    m = MARCA_RE.search(s)
    if m is None:
        return comentada and 'tunnel protection' in s
    toks = s[:m.start()].strip('!# \t"\'').split()
    if not toks or toks == ['tunnel'] or toks[0] == 'crypto':
        return True
    return toks[:2] == ['tunnel', 'protection'] and (comentada or toks[2:3] != ['ipsec'])


def _filtrada(cb):
    return bool(cb.get('exclude')) or exclusiones(cb.get('cmd') or '') not in (None, [])


def _cerrada(cb, todo=True):
    """True si la configuración prueba que una línea no está: entera, sin filtro, en uso y con su cierre a la vista (M1). En EdgeOS
    y VyOS los nodos van en orden alfabético: que falte un par IPsec (`todo`) solo lo prueba un nodo posterior a 'vpn ipsec'."""
    if todo and cb.get('family') == 'edgeos' and (cb.get('visto') or '') <= 'vpn ipsec':
        return False
    return bool(cb.get('complete') and cb.get('closed')) and not (_filtrada(cb) or cb.get('truncated') or cb.get('startup'))


def _bloques(dev):
    """Las configuraciones que cuentan: las vigentes y las que solo perdieron por el orden de los archivos o por ser copias (P-2).
    La de arranque, solo si no hay otra."""
    todas = dev.config_blocks + [cb for cb in dev.superseded_config_blocks if cb.get('duplicate') or cb.get('sin_orden')]
    return [cb for cb in todas if not cb.get('startup')] or todas


# =============================================================================
# LECTURA: cada bloque da sus túneles y lo que podría cifrarlos. Solo se copian los CAMPOS: ninguna llave
# =============================================================================

CAMPOS = ('modo', 'local', 'destino', 'vrf_tunel', 'vrf', 'nameif', 'ip', 'largo')


def _nuevo(nombre, ref_):
    t = dict((c, '') for c in CAMPOS)
    t.update(nombre=nombre, ref=ref_, proteccion='', duda='', apagado=False, entera=False, rota=False)
    return t


def _leido(cb):
    """Lo que se lee de un bloque. `cifra`: por qué ningún túnel suyo se puede dar por sin cifrar; `oculta`: por qué puede faltar un
    túnel entero en la tabla; `otras`: interfaces que cifran lo que sale por ellas y no son un túnel de la tabla; `desvia`: el
    equipo no decide su salida solo con la tabla de rutas."""
    return {'tuneles': collections.OrderedDict(), 'cifra': '', 'oculta': '', 'otras': {}, 'desvia': False, 'vpn': None,
            'cerrada': _cerrada(cb), 'entera': bool(cb.get('complete')) and not _filtrada(cb)}


def _duda(out, motivo, oculta=False):
    """Apunta por qué no se afirma nada del bloque y, con `oculta`, que puede faltar un túnel entero en la tabla."""
    out['cifra'] = out['cifra'] or motivo
    out['oculta'] = out['oculta'] or motivo if oculta else out['oculta']


def _junto(toks):
    """'Ethernet 1/1' -> 'Ethernet1/1'; lo que sigue al nombre no cuenta."""
    if len(toks) > 1 and toks[0].isalpha() and toks[1][:1].isdigit():
        return toks[0] + toks[1]
    return toks[0] if toks else ''


TUNEL_LINEAS = ('source', 'destination', 'mode', 'vrf', 'use-vrf', 'protection', 'key', 'checksum', 'path-mtu-discovery', 'ttl', 'tos',
                'bandwidth', 'flow', 'route-via', 'sequence-datagrams', 'sequence', 'df', 'udlr', '6to4', 'rbscp', 'entropy', 'mpls',
                'endpoint', 'qos', 'raw', 'vlan')


def _linea_tunel(t, toks, s):
    """Una línea 'tunnel ...' de la interfaz."""
    clave, resto = toks[1] if len(toks) > 1 else '', toks[2:]
    if clave == 'source':
        t['local'] = _junto(resto[1:] if resto[:1] == ['interface'] else resto)
    elif clave == 'destination':
        t['destino'] = resto[0] if resto else ''
    elif clave == 'mode':
        t['modo'] = ' '.join(resto[:4])
    elif clave in ('vrf', 'use-vrf'):
        t['vrf_tunel'] = resto[0] if resto else ''
    elif clave == 'protection' and resto[:1] == ['ipsec']:
        m = re.search(r'\bipsec (profile|policy)(?: ipv[46])? (\S+)', s)
        t['proteccion'] = 'ipsec %s %s' % m.groups() if m else 'ipsec'
    elif clave == 'protection' or clave not in TUNEL_LINEAS:
        t['duda'] = ILEGIBLE   # partida: el resto pudo ser la protección


# Lo que cierra una interfaz. En IOS, IOS-XE y ASA siempre es '!', otra interfaz o el final; NX-OS pone la orden siguiente
_CIERRE_RE = re.compile(r'(?:!|:? ?end)$|interface\s+\S', re.I)
_ORDEN_RE = re.compile(r'[a-z][\w-]*(?: [^%*]*)?$')
# Lo que hace que una interfaz que no es un túnel cifre
_CIFRA_LINEA_RE = re.compile(r'tunnel\b|ppp encrypt|macsec\b|mka\b|cts\b')


def _con_mensajes(run, cb):
    """Las líneas de la configuración, con los mensajes de consola que se llevaron pegada una línea del túnel o de su salida: sin su
    texto, para que la interfaz quede interrumpida."""
    estan = set(ln for ln, _ in cb['lines'])
    info = next((f for f in run.files if f.name == cb['file']), None)
    if info is None or not any(re.match(r'interface\s+tunnel', t, re.I) for _, t in cb['lines']):
        return cb
    quitados = [(n, MENSAJE) for n, t, _ in iter_file_lines(info)
                if cb['start'] <= n <= cb['end'] and n not in estan and PEGADA_RE.search(t)]
    return dict(cb, lines=sorted(list(cb['lines']) + quitados)) if quitados else cb


def _leer_cisco(cb, plataforma):
    """interface Tunnel de IOS, IOS-XE, NX-OS y ASA. Una línea sin sangría que no cierra la interfaz (un mensaje de consola, un texto
    pegado sin sangría) la interrumpe: lo que se lea después cuenta, pero lo que falte ya no se afirma."""
    out = _leido(cb)
    t, interfaz, seccion = None, '', False
    for ln, texto in cb['lines']:
        s = texto.strip()
        if not s:
            continue
        # '! texto' es una línea que un filtro comentó: no cierra la interfaz; '!' solo, sí
        if not texto[0].isspace() and (s == '!' or not s.startswith('!')):
            m = re.match(r'interface\s+([A-Za-z-]+\s*\d\S*|\S+)', s, re.I)
            if interfaz and not _CIERRE_RE.match(s) and not (plataforma == 'cisco_nxos' and _ORDEN_RE.match(s)):
                _duda(out, AJENA % interfaz)
                if t is not None:
                    t['rota'] = True
                continue
            if t is not None:
                t['entera'] = not t['rota'] and not _filtrada(cb)
            interfaz, t, seccion = ''.join(m.group(1).split()) if m else '', None, s != '!'
            if m and MENSAJE_RE.search(s):
                interfaz = 'an interface'
                _duda(out, AJENA % interfaz, True)
            elif re.match(r'tunnel\d', interfaz, re.I):
                t = out['tuneles'].setdefault(iface_key(interfaz), _nuevo(interfaz, ref(cb['file'], ln)))
            out['desvia'] = out['desvia'] or bool(re.match(r'ip(?:v6)? local policy\b', s))
            continue
        if not interfaz:
            if re.match(r'tunnel\s|crypto (?:map|ipsec client)\b' if seccion else r'(?:tunnel|crypto|shutdown)\b', s):
                _duda(out, SUELTA, s.startswith('tunnel'))
            continue
        if MENSAJE_RE.search(s):
            _duda(out, AJENA % interfaz)
            if t is not None:
                t['rota'] = True
            continue
        if _retirada(s):
            if t is not None:
                t['duda'] = RETIRADA
            _duda(out, '%s on %s' % (RETIRADA, interfaz))
            continue
        m = re.match(r'(?:ipv6 )?crypto\b(?: map\b)?', s)
        if m:
            out['cifra'] = '%s applied on %s' % ('crypto map' if s.endswith('map') or ' map' in m.group(0) else 'crypto', interfaz)
        if t is None:
            if s.startswith('tunnel ') and not interfaz.lower().startswith('virtual-'):
                _duda(out, SUELTA, True)   # el encabezado de su túnel se perdió
            elif _CIFRA_LINEA_RE.match(s):
                out['otras'][iface_key(interfaz)] = interfaz
            continue
        if s.startswith('!'):
            continue
        toks = s.split()
        vrf = config_iface_vrf(toks)
        if vrf is not None:
            t['vrf'] = vrf
        elif toks[0] == 'tunnel':
            _linea_tunel(t, toks, s)
            out['desvia'] = out['desvia'] or toks[1:2] == ['route-via']
        elif toks[:2] == ['ip', 'address'] and 'secondary' not in toks and len(toks) > 2:
            ip, _, largo = toks[2].partition('/')
            if is_ipv4(ip) and (largo or len(toks) > 3):
                largo = largo or mask_to_len(toks[3])
                t['ip'], t['largo'] = ip, '' if largo is None else str(largo)
        elif toks[0] == 'nameif' and len(toks) > 1:
            t['nameif'] = toks[1]
        elif toks[0] == 'shutdown' and not t['rota']:
            t['apagado'] = True
    for t in out['tuneles'].values():
        if t['entera'] and not t['modo'] and plataforma in IOS:
            t['modo'] = 'gre ip'   # el modo por defecto no se escribe
    return out


_EDGE_CAMPOS = {'encapsulation': 'modo', 'local-ip': 'local', 'source-address': 'local', 'source-interface': 'local',
                'dhcp-interface': 'local', 'remote-ip': 'destino', 'remote': 'destino', 'vrf': 'vrf'}


# Interfaces de EdgeOS y VyOS que cifran, y los servicios de acceso remoto, que crean las suyas al conectarse
_EDGE_CIFRAN = ('openvpn', 'wireguard', 'vti', 'pptp-client', 'l2tp-client', 'sstpc', 'openconnect', 'macsec')
_EDGE_REMOTO = ('l2tp', 'pptp', 'sstp', 'openconnect')
# Líneas de un par que, si un filtro las quita, cambian lo que protege
_PAR_LINEAS = tuple('set vpn ipsec site-to-site peer 192.0.2.1 ' + x for x in (
    'disable', 'remote-address 192.0.2.1', 'vti bind vti0', 'tunnel 1 disable', 'tunnel 1 protocol gre',
    'tunnel 1 local prefix 192.0.2.0/24', 'tunnel 1 remote prefix 192.0.2.0/24'))


def _llaves_en_orden(lineas):
    """True si cada renglón lleva la sangría de su nivel y todas las llaves cierran: no se cortó ni se metió otro texto."""
    nivel, paso = 0, 0
    for _, texto in lineas:
        s = texto.strip()
        if not s:
            continue
        nivel -= s == '}'
        sangria = len(texto) - len(texto.lstrip(' '))
        paso = paso or sangria
        if nivel < 0 or sangria != nivel * (paso or 4) or not nivel and s != '}' and not s.endswith('{') and not s.startswith('/'):
            return False
        nivel += s.endswith('{')
    return nivel == 0


def _pares_a_la_vista(cb):
    """True si el filtro de la captura no pudo quitar una línea que cambia lo que un par protege."""
    filtro = exclusiones(cb.get('cmd') or '')
    pats = [patron_exclusion(p) for p in filtro or []]
    return filtro is not False and not any(p is None or p.search(x) for p in pats for x in _PAR_LINEAS)


def _leer_edgeos(cb):
    """interfaces tunnel y vpn ipsec de EdgeOS y VyOS, en líneas set o en llaves."""
    out = _leido(cb)
    lineas = cb.get('source_lines') or cb['lines']   # en llaves se ve dónde cierra cada nodo
    if forma_edgeos(lineas) != 'llaves':   # 'set {' es un nodo
        bien = all(x.lstrip().startswith('set ') for _, x in lineas if x.strip())
    else:
        bien = _llaves_en_orden(lineas)
        lineas = _edgeos_braces_to_set(lineas)
    vpn = out['vpn'] = {'pares': collections.OrderedDict(), 'perfiles': {}}
    ultimo = None
    for ln, texto in lineas:
        s = texto.strip()
        if _retirada(s[4:] if s.startswith('set ') else s):
            out['cifra'] = RETIRADA
        if not s.startswith('set '):
            continue
        p = _split_quoted(s)[1:]
        ultimo = None
        if p[:2] == ['interfaces', 'tunnel'] and len(p) > 2:
            t = out['tuneles'].setdefault(iface_key(p[2]), _nuevo(p[2], ref(cb['file'], ln)))
            t['entera'] = out['entera'] and bien
            campo = _EDGE_CAMPOS.get(p[3]) if len(p) > 4 else None
            if campo:
                t[campo] = p[4]
            elif p[3:4] == ['address'] and len(p) > 4 and not t['ip'] and '/' in p[4] and make_net(p[4]) is not None:
                t['ip'], t['largo'] = p[4].split('/')
            elif p[3:4] == ['disable']:
                t['apagado'] = bien
        elif p[:1] == ['interfaces'] and len(p) > 2 and p[1] in _EDGE_CIFRAN:
            out['otras'][iface_key(p[2])] = p[2]
        elif p[:1] == ['vpn'] and len(p) > 1 and p[1] in _EDGE_REMOTO:
            out['otras'][p[1]] = p[1]
        elif p[:2] == ['policy', 'local-route']:
            out['desvia'] = True
        elif p[:4] == ['vpn', 'ipsec', 'site-to-site', 'peer'] and len(p) > 4:
            ultimo = vpn['pares'].setdefault(p[4], {'ips': [], 'local': '', 'apagado': False, 'vti': False, 'entero': True,
                                                    'selectores': {}})
            _linea_par(ultimo, p[5:])
        elif p[:3] == ['vpn', 'ipsec', 'profile'] and p[4:6] == ['bind', 'tunnel'] and len(p) > 6:
            vpn['perfiles'][iface_key(p[6])] = p[3]
    if not bien:
        _duda(out, AJENA % 'the configuration' if out['entera'] else SIN_FINAL, True)
    # El último par de una lista de líneas set pudo seguir: entre llaves, se ve dónde cierra
    if ultimo is not None and lineas is cb['lines']:
        ultimo['entero'] = False
    for par in vpn['pares'].values():
        par['entero'] = par['entero'] and bien and _pares_a_la_vista(cb)
    return out


def _linea_par(par, p):
    """Lo que sigue a 'vpn ipsec site-to-site peer X'."""
    if p[:1] == ['remote-address'] and len(p) > 1:
        par['ips'].append(p[1])
    elif p[:1] == ['local-address'] and len(p) > 1:
        par['local'] = p[1]
    elif p[:1] == ['disable']:
        par['apagado'] = True
    elif p[:1] == ['vti']:
        par['vti'] = True
    elif p[:1] == ['tunnel'] and len(p) > 1:
        sel = par['selectores'].setdefault(p[1], {'apagado': False, 'protocolo': '', 'puerto': False, 'local': [], 'remote': []})
        if p[2:3] == ['disable']:
            sel['apagado'] = True
        elif p[2:3] == ['protocol'] and len(p) > 3:
            sel['protocolo'] = p[3].lower()
        elif p[2:3] in (['local'], ['remote']) and len(p) > 4:
            if p[3] in ('prefix', 'subnet'):
                sel[p[2]].append(p[4])
            elif p[3] == 'port':
                sel['puerto'] = True


_ROS_SECCION_RE = re.compile(r'^/interface[ /](gre|eoip|ipip)(?:v?6)?(?:\s+(add\s.*))?$')
_ROS_CLAVE_RE = re.compile(r'(?<!\S)([\w.-]+)=("(?:[^"\\]|\\.)*"|\S*)')


def _lineas_ros(lineas):
    """Las líneas de un export, con las que siguen en otra ('\\') unidas."""
    inicio, junto = None, ''
    for ln, texto in lineas:
        inicio, junto = (ln, texto.strip()) if inicio is None else (inicio, junto + texto.strip())
        if junto.endswith('\\'):
            junto = junto[:-1]
            continue
        yield inicio, junto
        inicio = None
    if inicio is not None:
        yield inicio, junto


def _leer_routeros(cb):
    """/interface gre, eoip e ipip de un export."""
    out = _leido(cb)
    modo = ''
    for ln, s in _lineas_ros(cb['lines']):
        if s.startswith('/'):
            m = _ROS_SECCION_RE.match(s)
            modo, s = (m.group(1), m.group(2) or '') if m else ('', '')
        if not modo or not s.startswith('add'):
            continue
        kv = dict((k, v.strip('"')) for k, v in _ROS_CLAVE_RE.findall(s))
        nombre = kv.get('name') or UNKNOWN
        t = out['tuneles'].setdefault(iface_key(nombre), _nuevo(nombre, ref(cb['file'], ln)))
        t.update(modo=modo, local=kv.get('local-address', ''), destino=kv.get('remote-address', ''), entera=out['entera'],
                 apagado=kv.get('disabled') == 'yes', proteccion='ipsec-secret' if kv.get('ipsec-secret') else '')
        t['local'], t['destino'] = ['' if x == '0.0.0.0' else x for x in (t['local'], t['destino'])]
    return out


# =============================================================================
# QUÉ PROTEGE A CADA TÚNEL
# =============================================================================

def _direccion(texto):
    """Dirección IPv4 o IPv6 de un equipo; None si es un nombre, 'any' o 0.0.0.0."""
    try:
        a = ipaddress.ip_address(texto)
    except ValueError:
        return None
    return None if a.is_unspecified else a


def _contiene(red, a):
    try:
        n = ipaddress.ip_network(red, strict=False)
    except ValueError:
        return False
    return n.version == a.version and a in n


# Protocolo IP de cada encapsulado, como lo escribe un selector
_PROTOCOLOS = (('gre', ('gre', '47')), ('ipip', ('ipip', 'ipencap', 'ip-in-ip', '4')), ('sit', ('sit', 'ipv6', '41')))


def _cubre(par, ips, sel, t, origen, destino):
    """True si el selector lleva el tráfico del túnel: su protocolo, desde su origen y hacia su destino."""
    protocolos = [y for x, ys in _PROTOCOLOS if t['modo'].startswith(x) for y in ys]
    if sel['puerto'] or sel['protocolo'] not in ['', 'all', 'any'] + protocolos:
        return False
    # Sin redes, el selector va de la dirección local del par a la remota; con varias remotas, no se sabe a cuál
    remoto = any(_contiene(r, destino) for r in sel['remote']) if sel['remote'] else ips == [destino]
    if not remoto:
        return False
    if sel['local']:
        return origen is not None and any(_contiene(r, origen) for r in sel['local'])
    local = _direccion(par['local'])
    return local is None or local == origen


def _par_ipsec(vpn, clave, t, origen):
    """(protección, duda) de un túnel de EdgeOS o VyOS: el par IPsec entero y activo con un selector que lo cubre."""
    a, origen = _direccion(t['destino']), _direccion(origen)
    duda = ''
    for nombre, par in sorted(vpn['pares'].items()):
        ips = [_direccion(x) for x in par['ips'] or [nombre]]
        activos = [] if par['apagado'] else [x for x in par['selectores'].values() if not x['apagado']]
        cubren = a is not None and any(_cubre(par, ips, x, t, origen, a) for x in activos)
        if cubren and par['entero']:
            return 'ipsec peer %s' % nombre, ''
        toca = cubren or a is None or None in ips or a in ips or \
            any(_contiene(r, a) for x in par['selectores'].values() for r in x['remote'])
        if toca and not duda:
            duda = 'ipsec peer %s: %s' % (nombre, 'not whole in the capture' if not par['entero'] else 'it is disabled' if not activos and (
                par['apagado'] or par['selectores']) else 'its selectors are not seen to cover the tunnel')
    if clave in vpn['perfiles']:
        duda = 'ipsec profile %s' % vpn['perfiles'][clave]
    return '', duda


def _unir(partes):
    """Un túnel visto en varias configuraciones: lo que se contradice es 'unknown' (P-2)."""
    t = _nuevo(min(p['nombre'] for p in partes), ';'.join(sorted(set(p['ref'] for p in partes))[:4]))
    for campo in CAMPOS:
        vals = set(p[campo] for p in partes if p[campo] or p['entera'])
        t[campo] = '' if not vals else vals.pop() if len(vals) == 1 else UNKNOWN
    dicen = [p['apagado'] for p in partes if p['entera'] or p['apagado']]
    t['apagado'] = bool(dicen) and all(dicen)
    return t


def _proteger(dev, clave, t, leidos):
    """Deja en el túnel si está protegido y con qué, o por qué no se sabe (la tabla de §7 del diseño)."""
    si, dudas, falta = set(), set(), False
    origen = t['local'] if _direccion(t['local']) else (dev.ifaces.get(iface_key(t['local'])) or {}).get('ipv4') or ''
    for b in leidos:
        p = b['tuneles'].get(clave)
        if b['vpn'] is not None:
            texto, duda = _par_ipsec(b['vpn'], clave, t, origen)
            falta = falta or b['entera'] and not texto
        elif p is not None:
            texto, duda = p['proteccion'], '' if p['proteccion'] else p['duda']
            # Una línea que quitó un filtro, o el valor que oculta el export de RouterOS, no contradice a la captura que sí la trae
            falta = falta or p['entera'] and not texto and not duda and dev.platform != 'routeros'
        else:
            continue
        si |= {texto} - {''}
        dudas |= {duda} - {''}
    if si:
        t['protegido'] = UNKNOWN if falta else 'yes'
        t['proteccion'] = ('the captures disagree: ' if falta else '') + '; '.join(sorted(si))
        return
    if not dudas:
        dudas = set(b['cifra'] for b in leidos) - {''}
    if not dudas and any(v['peer'] == t['destino'] for v in dev.vpn if t['destino']):
        dudas = {'VPN peer %s' % t['destino']}
    prueba = any(b['cerrada'] and clave in b['tuneles'] and b['tuneles'][clave]['entera'] for b in leidos)
    if prueba and not dudas and dev.platform in IOS + ('edgeos',) and EN_CLARO_RE.match(t['modo']):
        t['protegido'], t['proteccion'] = 'no', ''
    else:
        t['protegido'], t['proteccion'] = UNKNOWN, '; '.join(sorted(dudas)) or _sin_prueba(dev, True) or SIN_LINEA


def _con_ip(dev, ip):
    """Las interfaces del equipo que tienen esa dirección: {clave: registro}."""
    return dict((k, rec) for k, rec in dev.ifaces.items()
                if ip in [rec['ipv4'], rec['standby_ip']] + [x.split('/')[0] for x in rec['secondary'] + rec['vip']])


def _tablas_enteras(dev):
    """Las VRF cuya tabla de rutas en uso está entera en la captura, sin filtro; '*' si son todas."""
    out = set()
    for c in dev.commands:
        m = re.match(r'(?:do )?sh\w* ip ro\w*(?: vrf (\S+))?\s*(?:\||$)', c['command'].strip())
        if m and c['status'] == 'parsed' and not c.get('superseded') and exclusiones(c['command']) in (None, []):
            vrf = m.group(1) or ''
            out.add('*' if vrf in ('*', 'all') else '' if vrf == 'default' else vrf)
    return out


class _Rutas(object):
    """Las rutas de un equipo, (red, tabla, ruta), por red, por interfaz de salida y sin interfaz: puede haber cientos de miles."""

    def __init__(self, dev):
        self.redes, self.por_interfaz, self.sin_interfaz = {}, {}, []
        self.enteras = _tablas_enteras(dev)
        for r in dev.routes:
            n = make_net('%s/%s' % (r['prefix'], r['prefix_len']))
            if n is None:
                continue
            # La tabla 'tunneled' de ASA no es la global: su ruta solo lleva lo que sale de los túneles
            x = (n, '' if r['table'] in ('', 'global', 'default', 'main', 'static_config') else r['table'], r)
            if r['data_source'] != 'config' and not route_is_artifact(r):
                self.redes.setdefault((n.prefixlen, int(n.network_address)), []).append(x)
            if r['interface']:
                for k in {iface_key(r['interface']), r['interface'].lower()}:
                    self.por_interfaz.setdefault(k, []).append(x)
            elif is_ipv4(r['next_hop'] or ''):
                self.sin_interfaz.append(x)

    def hacia(self, ip, vrf):
        """Las rutas en uso más específicas hacia una dirección, en una VRF."""
        for largo in range(32, -1, -1):
            red = int(make_net('%s/%d' % (ip, largo)).network_address)
            out = [r for _, tabla, r in self.redes.get((largo, red), ()) if tabla == vrf]
            if out:
                return out
        return []

    def salida(self, ip, vrf):
        """Las interfaces por las que el equipo alcanza una dirección, siguiendo el siguiente salto. None si no se sabe: solo lo dice
        la tabla en uso y entera, porque a la configuración le faltan las rutas que aprende."""
        if not is_ipv4(ip) or not self.enteras & {vrf, '*'}:
            return None
        out, faltan, vistas = set(), [ip], set()
        while faltan:
            x = faltan.pop()
            if x in vistas:
                continue
            vistas.add(x)
            rutas = self.hacia(x, vrf)
            if not rutas or not all(r['interface'] or is_ipv4(r['next_hop'] or '') for r in rutas):
                return None
            out |= set(iface_key(r['interface']) for r in rutas if r['interface'])
            faltan += [r['next_hop'] for r in rutas if not r['interface']]
        return out or None

    def por(self, clave, nameif, red, vrf):
        """Las redes que se alcanzan por una interfaz: rutas que la nombran o con el siguiente salto en su red. Sin la ruta por
        defecto, las conectadas ni las que no son rutas."""
        salen = self.por_interfaz.get(clave, []) + (self.por_interfaz.get(nameif, []) if nameif else [])
        if red is not None:
            salen = salen + [x for x in self.sin_interfaz if x[1] == vrf and ipaddress.IPv4Address(x[2]['next_hop']) in red]
        return set(n for n, _, r in salen
                   if n.prefixlen and r['protocol'] not in ('connected', 'local') and not route_is_artifact(r))


def _por_otro_tunel(dev, rutas, tuneles_, leidos):
    """Si algo en el equipo cifra o podría cifrar, un túnel solo se afirma sin cifrar si se sabe por dónde sale y va en claro (D92)."""
    otras = dict((k, rec['interface']) for k, rec in dev.ifaces.items()
                 if k not in tuneles_ and (CIFRA_RE.match(k) or TUNEL_RE.match(k)))
    for b in leidos:
        otras.update(b['otras'])
    desvia = any(b['desvia'] for b in leidos)
    salidas = dict((k, None if desvia else rutas.salida(t['destino'], t['vrf_tunel'])) for k, t in tuneles_.items())
    cambio = True
    while cambio:
        cambio = False
        for clave, t in tuneles_.items():
            cifran = dict((k, x['nombre']) for k, x in tuneles_.items() if k != clave and x['protegido'] != 'no' and not x['apagado'])
            cifran.update(otras)
            if t['protegido'] != 'no' or not cifran:
                continue
            origen = set(_con_ip(dev, t['local'])) if is_ipv4(t['local']) else {iface_key(t['local'])}
            por = sorted(k for k in (salidas[clave] or set()) | origen
                         if k in cifran or k not in tuneles_ and (CIFRA_RE.match(k) or TUNEL_RE.match(k)))
            if por or salidas[clave] is None:
                # Se nombra antes el que cifra que el que solo podría cifrar
                k = por[0] if por else min(cifran, key=lambda x: (x in tuneles_ and tuneles_[x]['protegido'] != 'yes', _orden(x)))
                t['proteccion'] = ('carried over %s' if por else SIN_RUTA) % cifran.get(k, k)
                t['protegido'], cambio = UNKNOWN, True


# =============================================================================
# DOMINIOS
# =============================================================================

def _conocidos(doms):
    """{dominio: fuente} sin UNKNOWN, salvo que ninguno resuelva."""
    return dict((d, s) for d, s in doms.items() if d and d != UNKNOWN_DOMAIN) or {UNKNOWN_DOMAIN: ''}


def _por_fuera(run, dev, t):
    """(IP de origen, {dominio: fuente}) de por dónde viaja: la interfaz de origen y la IP de destino."""
    origen, ip, por = t['local'], '', {}
    if is_ipv4(origen):
        ip = origen
        suyas = set((rec['domain'], rec['domain_source']) for rec in _con_ip(dev, ip).values())
        dom = run.resolver.by_ip(ip)
        por = dict(suyas) if len(suyas) == 1 else {dom: 'networks_map'} if dom and not suyas else {}   # en dos VRF, no se sabe
    elif origen not in ('', UNKNOWN):
        rec = dev.iface_by_nameif(origen) or dev.ifaces.get(iface_key(origen)) or {}
        ip = rec.get('ipv4') or ''
        dom, src = iface_domain(run, dev, origen)
        por[dom] = src
    dom = run.resolver.by_ip(t['destino']) if is_ipv4(t['destino']) else None
    if dom:
        por[dom] = 'networks_map'
    return ip, _conocidos(por)


def _por_dentro(run, dev, rutas, clave, t):
    """{dominio: fuente} de lo que viaja dentro: la interfaz del túnel y las redes de las rutas que salen por él."""
    rec = dev.ifaces.get(clave)
    if rec is None or UNKNOWN in (t['ip'], t['largo'], t['vrf'], t['nameif']):
        # Solo la nombra otra captura, o las capturas se contradicen: vale lo que todas dicen
        propio = dict((c, '' if t[c] == UNKNOWN else t[c]) for c in CAMPOS)
        rec = {'interface': t['nombre'], 'nameif': propio['nameif'], 'vrf': propio['vrf'], 'ipv4': propio['ip'],
               'prefix_len': propio['largo']}
        dom, src = run.resolver.resolve_iface(dev.device_id, rec)
    else:
        dom, src = rec['domain'], rec['domain_source']
    out = {dom: src}
    for n in rutas.por(clave, (rec['nameif'] or '').lower(), iface_net(rec), rec['vrf'] or ''):
        for d, s in run.resolver.domains_of(n).items():
            if out.get(d, INFERRED_SOURCE) == INFERRED_SOURCE:
                out[d] = s
    return _conocidos(out)


# =============================================================================
# FILAS
# =============================================================================

def _orden(clave):
    return [(0, int(x), '') if x.isdigit() else (1, 0, x) for x in re.split(r'([0-9]+)', clave) if x]


def _leer(run, dev):
    """Lo leído de cada bloque de configuración del equipo."""
    leidos = []
    for cb in _bloques(dev):
        if cb.get('family') == 'edgeos':
            leidos.append(_leer_edgeos(cb))
        elif cb.get('family') in ('cisco', None):
            leidos.append(_leer_cisco(_con_mensajes(run, cb), dev.platform))
    return leidos + [_leer_routeros(cb) for cb in dev.export_config_blocks if cb.get('family') == 'routeros']


def leer_tuneles(run, dev, leidos=None):
    """Los túneles de un equipo, en orden, con lo que necesitan la tabla y RT-04."""
    leidos = _leer(run, dev) if leidos is None else leidos
    out = collections.OrderedDict()
    for clave in sorted(set(k for b in leidos for k in b['tuneles']), key=_orden):
        t = out[clave] = _unir([b['tuneles'][clave] for b in leidos if clave in b['tuneles']])
        t['modo'] = t['modo'] or UNKNOWN
        _proteger(dev, clave, t, leidos)
        if clave in dev.ifaces:
            t['nombre'] = dev.ifaces[clave]['interface']
    rutas = _Rutas(dev) if out else None
    if out:
        _por_otro_tunel(dev, rutas, out, leidos)
    for clave, t in out.items():
        t['ip_local'], t['por'] = _por_fuera(run, dev, t)
        t['dentro'] = _por_dentro(run, dev, rutas, clave, t)
    return list(out.values())


def filas(run, dev):
    """Filas de la tabla tunnels: una por túnel, también sin mapas y con el túnel apagado."""
    return [dict(zip(COLUMNAS, (dev.device_id, t['nombre'], t['modo'], t['local'], t['ip_local'], t['destino'], t['vrf_tunel'],
                                t['vrf'], t['protegido'], t['proteccion'], sorted(t['dentro']), sorted(t['por']), t['ref'])))
            for t in leer_tuneles(run, dev)]


# =============================================================================
# RT-04
# =============================================================================

def severidad(dentro, por):
    """'high' si OT va en un lado y otro dominio conocido en el otro; 'medium' si el otro es UNKNOWN; '' si no hay cruce."""
    a, b = set(dentro) - {UNKNOWN_DOMAIN}, set(por) - {UNKNOWN_DOMAIN}
    if any(x != y and 'OT' in (x, y) for x in a for y in b):
        return 'high'
    return 'medium' if 'OT' in a and not b or 'OT' in b and not a else ''


def _cuenta(nombres, que):
    resto = len(nombres) - TOPE_NOMBRES
    return '%d tunnel%s %s: %s%s' % (len(nombres), '' if len(nombres) == 1 else 's', que, ', '.join(nombres[:TOPE_NOMBRES]),
                                     ' and %d more' % resto if resto > 0 else '')


def _sin_prueba(dev, dudosos):
    """'' si una configuración prueba lo que no está; si no, el motivo con que lo dicen las demás verificaciones."""
    if dev.platform == 'routeros':
        return SIN_EXPORT if not dev.export_config_blocks else ROS_NO_DICE if dudosos else SIN_CIERRE
    bloques = [cb for cb in _bloques(dev) if cb.get('family') in ('cisco', 'edgeos', None)]
    if not bloques:
        return SIN_CONFIG
    if any(_cerrada(cb, dudosos) for cb in bloques):
        return ''
    if dev.config_hides(' tunnel protection ipsec profile X', ' crypto map X', 'interface Tunnel0', *_PAR_LINEAS):
        return MOTIVO_FILTRO
    enteras = [cb for cb in bloques if cb.get('complete') and not cb.get('startup')]
    if not enteras:
        return SOLO_ARRANQUE if all(cb.get('startup') for cb in bloques) else CONFIG_PARCIAL
    return SIN_FINAL if all(cb.get('family') == 'edgeos' for cb in enteras) else SIN_CIERRE


class Tuneles(object):
    """RT-04: túneles sin cifrar que llevan tráfico de OT por otro dominio, o el de otro dominio por OT."""

    def rt04(self, devices):
        for dev in devices:
            if getattr(self.run.opts, 'zones', None):
                self._rt04(dev)
            else:
                self.cover(dev.device_id, 'RT-04', False, SIN_MAPA)

    def _rt04(self, dev):
        faltan = collections.OrderedDict((x, []) for x in (SIN_PROTECCION, SIN_DOMINIO, SIN_DESTINO))
        leidos = _leer(self.run, dev)
        for t in leer_tuneles(self.run, dev, leidos):
            sev = severidad(t['dentro'], t['por'])
            if t['apagado'] or t['protegido'] == 'yes' or not sev and UNKNOWN_DOMAIN not in list(t['dentro']) + list(t['por']):
                continue
            if t['protegido'] == UNKNOWN:
                faltan[SIN_PROTECCION].append(t['nombre'])
            elif not sev:
                faltan[SIN_DOMINIO].append(t['nombre'])
            elif t['destino'] in ('', UNKNOWN) and not SIN_DESTINO_FIJO_RE.search(t['modo']):
                faltan[SIN_DESTINO].append(t['nombre'])   # punto a punto sin destino: no se sabe si transporta algo
            else:
                self._sin_cifrar(dev, t, sev)
        motivos = [_cuenta(x, que) for que, x in faltan.items() if x]
        motivos += sorted(set(b['oculta'] for b in leidos if b['cerrada']) - {''})
        if dev.platform not in CON_TUNELES and not motivos:
            self.cover(dev.device_id, 'RT-04', False, SIN_LECTOR)
            return
        falta = _sin_prueba(dev, motivos)
        if falta:
            self.cover(dev.device_id, 'RT-04', False, '; '.join([falta] + motivos))
        else:
            self.cover(dev.device_id, 'RT-04', not motivos, PARTE + '; '.join(motivos) if motivos else 'evaluated')

    def _sin_cifrar(self, dev, t, sev):
        notas = [NOTE_UNKNOWN_DOMAIN] if sev == 'medium' else []
        if INFERRED_SOURCE in list(t['dentro'].values()) + list(t['por'].values()):
            notas.append(NOTE_INFERRED_DOMAIN)
        self.add('RT-04', sev, dev.device_id, t['nombre'], 'Tunnel %s (%s) to %s is not protected on this device: %s traffic over %s.'
                 % (t['nombre'], t['modo'], t['destino'] or 'multiple destinations', ', '.join(sorted(t['dentro'])),
                    ', '.join(sorted(t['por']))), t['ref'], '; '.join(notas), CONF_INFERRED if notas else CONF_CONFIG)
