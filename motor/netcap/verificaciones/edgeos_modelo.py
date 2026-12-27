# -*- coding: utf-8 -*-
"""EdgeOS: qué interfaz es WAN, qué puertos abre una regla y si su origen es público"""

import collections
import ipaddress
import re

from ..fuentes import visto_tras
from ..parsers.cisco import port_number
from ..parsers.edgeos import _split_quoted
from ..util import ref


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


EDGE_IF_TYPES = ('ethernet', 'bonding', 'switch', 'wireguard', 'vti', 'openvpn', 'tunnel', 'pseudo-ethernet',
                 'l2tpv3', 'bridge', 'loopback', 'pppoe')
_SIN_RED = ('dummy', 'input')   # tipos que no se leen y por los que no entra nada de fuera


def _da_ipv6(rest):
    """True si esa línea de una interfaz le da una dirección IPv6 más allá de su enlace."""
    if rest[:1] == ['address']:
        return rest[1:2] == ['dhcpv6'] or ':' in ''.join(rest[1:2]) and not rest[1].lower().startswith('fe80:')
    return rest[:1] in (['dhcpv6-pd'], ['dhcpv6-options']) or \
        rest[:2] in (['ipv6', 'address'], ['ipv6', 'enable']) and rest[2:3] != ['no-default-link-local']


def edgeos_model(dev):
    """Interfaces (dirección, firewall in/out/local y si está apagada), firewalls con sus reglas y grupos, y servicios (puerto
    y direcciones donde escuchan)."""
    m = {'ifaces': collections.OrderedDict(), 'firewalls': collections.OrderedDict(), 'ssh_port': 22,
         'gui_ports': set([443]), 'snmp': False, 'telnet_port': None, 'puertos_leidos': set(), 'refs': {},
         'sin_leer': collections.OrderedDict(), 'listen': {'ssh': [], 'gui': [], 'telnet': [], 'snmp': []},
         'groups': {'address-group': collections.OrderedDict(), 'network-group': collections.OrderedDict(),
                    'port-group': collections.OrderedDict()}}
    for cb in dev.config_blocks:
        if cb.get('family') != 'edgeos':
            continue
        for ln, text in cb['lines']:
            text = text.strip()
            toks = _split_quoted(text) if text.startswith('set ') else []
            if len(toks) < 3:
                continue
            r = ref(cb['file'], ln)
            if toks[1] == 'interfaces' and len(toks) >= 4 and toks[2] in EDGE_IF_TYPES:
                name = toks[3]
                rest, sobre = toks[4:], ''
                if rest[:1] == ['vif'] and len(rest) >= 2:
                    name, rest, sobre = '%s.%s' % (name, rest[1]), rest[2:], name
                if rest[:1] == ['pppoe'] and len(rest) >= 2:
                    name, rest, sobre = 'pppoe%s' % rest[1], rest[2:], name
                e = m['ifaces'].setdefault(name, {'type': toks[2], 'addresses': [], 'fw': {}, 'ref': r,
                                                  'description': '', 'disabled': False, 'sobre': sobre, 'ipv6': False,
                                                  'lleva_pppoe': False})
                e['ipv6'] = e['ipv6'] or _da_ipv6(rest)
                if toks[2] == 'pppoe' and rest[:1] in (['source-interface'], ['link']) and len(rest) > 1:
                    e['sobre'] = rest[1]   # VyOS 1.3: 'interfaces pppoe pppoe0'
                if rest[:1] == ['address'] and len(rest) > 1:
                    e['addresses'].append(rest[1])
                elif rest[:1] == ['description'] and len(rest) > 1:
                    e['description'] = rest[1]
                elif rest == ['disable']:
                    e['disabled'] = True
                elif rest[:1] == ['firewall'] and len(rest) >= 4 and rest[1] in ('in', 'out', 'local') and \
                        rest[2] == 'name':
                    e['fw'][rest[1]] = rest[3]
            elif toks[1] == 'interfaces' and len(toks) >= 4:
                m['sin_leer'].setdefault(toks[3], toks[2])
                if 'firewall' in toks:
                    m['refs'][toks[-1]] = r   # el firewall está en uso, aunque su interfaz no se lea
            elif toks[1] == 'firewall' and len(toks) >= 5 and toks[2] == 'group' and toks[3] in m['groups']:
                miembros = m['groups'][toks[3]].setdefault(toks[4], [])   # definido, aunque no tenga miembros
                if len(toks) > 6 and toks[5] in ('address', 'network', 'port'):
                    miembros.append(toks[6])
            elif toks[1] == 'firewall' and len(toks) >= 4 and toks[2] == 'name':
                fw = m['firewalls'].setdefault(toks[3], {'rules': collections.OrderedDict(), 'default': '',
                                                         'ref': r})
                rest = toks[4:]
                if rest[:1] == ['default-action'] and len(rest) > 1:
                    fw['default'] = rest[1]
                elif rest[:1] == ['rule'] and len(rest) >= 3:
                    rule = fw['rules'].setdefault(rest[1], {'action': '', 'dport': '', 'src': '', 'proto': '',
                                                            'disabled': False, 'states': set(), 'ref': r,
                                                            'src_groups': [], 'dport_groups': [], 'texto': []})
                    k = rest[2:]
                    rule['texto'].append(tuple(k))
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
            elif toks[1] == 'service' and toks[2] in m['listen']:
                k, puerto = toks[3:], int(toks[4]) if len(toks) > 4 and toks[4].isdigit() else None
                if toks[2] == 'snmp' and k:
                    m['snmp'] = True
                elif toks[2] == 'telnet':
                    m['telnet_port'] = m['telnet_port'] or 23
                if k[:1] == ['listen-address'] and len(k) > 1:
                    m['listen'][toks[2]].append(k[1])
                elif puerto is not None and toks[2] == 'ssh' and k[0] == 'port':
                    m['ssh_port'] = puerto
                    m['puertos_leidos'].add(puerto)
                elif puerto is not None and toks[2] == 'telnet' and k[0] == 'port':
                    m['telnet_port'] = puerto
                elif puerto is not None and toks[2] == 'gui' and k[0] in ('https-port', 'http-port'):
                    m['gui_ports'].add(puerto)
                    m['puertos_leidos'].add(puerto)
            elif toks[1] == 'zone-policy':
                for t in toks:
                    m['refs'][t] = r
                zp = m.setdefault('_zones', {'todas': set(), 'ifs': collections.defaultdict(list), 'local': set(), 'from': {}})
                zp['todas'].update(toks[3:4] if toks[2] == 'zone' else ())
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
    for _nivel in (1, 2):
        # una VLAN o un PPPoE no funcionan si la interfaz de la que cuelgan está apagada (PPPoE sobre VLAN: dos niveles)
        for e in m['ifaces'].values():
            e['disabled'] = e['disabled'] or m['ifaces'].get(e['sobre'], {}).get('disabled', False)
    for name, e in m['ifaces'].items():
        if name.startswith('pppoe') and not e['disabled'] and e['sobre'] in m['ifaces']:   # apagado, la WAN puede ser el cable
            m['ifaces'][e['sobre']]['lleva_pppoe'] = True
    for name, e in m['ifaces'].items():
        # Un puerto «WAN» sin dirección: la WAN va en su VLAN. Con otra VLAN o PPPoE, o si ella dice otra cosa, no se sabe en cuál
        puerto = m['ifaces'].get(e['sobre'])
        if puerto and name.startswith(e['sobre'] + '.') and e['addresses'] and not puerto['addresses'] and \
                _DICE_WAN_RE.search(puerto['description']):
            sola = not e['description'] and not any(
                (x['sobre'] + '.').startswith(e['sobre'] + '.') and not x['disabled'] for x in m['ifaces'].values() if x is not e)
            e['de_puerto_wan'] = 'sola' if sola else 'duda'
    return m


_DICE_WAN_RE = re.compile(r'\b(?:wan|internet|isp|inet)\b', re.I)
TODOS_LOS_PUERTOS = frozenset(range(1, 65536))


def _puertos(text):
    """(puertos, partes que no se entienden) de '22', 'ssh', '20-25', una lista con comas o su negación con '!' delante."""
    out, malas = set(), []
    text = str(text or '').strip()
    for part in text.lstrip('!').split(','):
        part = part.strip()
        mm = re.match(r'^(\d+)-(\d+)$', part)
        a, b = (int(mm.group(1)), int(mm.group(2))) if mm else (port_number(part) if part else None,) * 2
        if a is not None and a <= b <= 65535:
            out.update(range(a, b + 1))
        elif part:
            malas.append(part)
    if text.startswith('!'):
        out = set() if malas or not out else set(TODOS_LOS_PUERTOS - out)
    return out, malas


def _port_list(text):
    return _puertos(text)[0]


def _edge_is_lan_or_tunnel(name, e):
    if e['type'] in ('wireguard', 'vti', 'openvpn', 'tunnel', 'l2tpv3'):
        return True
    if e['type'] == 'loopback':
        return False
    addrs = [a for a in e['addresses'] if re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', a)]
    return bool(addrs) and not any(is_public_ipv4(a) for a in addrs)


def _edge_is_wan(name, e, dev):
    """WAN de un EdgeOS: encendida, y con IP pública, PPPoE, DHCP o descripción WAN/Internet/ISP.

    No se usa la ruta por defecto: en un router interno apunta hacia el núcleo, no hacia Internet. La descripción solo cuenta si
    la interfaz tiene dirección y no lleva un PPPoE: la que lo lleva es el cable, y la WAN es la PPPoE. La de un puerto sin
    dirección vale para su única VLAN.
    """
    if e.get('disabled'):
        return False
    if name.startswith('pppoe') or any(is_public_ipv4(a) for a in e['addresses'] if '.' in a) or \
            any(a == 'dhcp' for a in e['addresses']):
        return True
    return bool(e['addresses'] and not e.get('lleva_pppoe') and
                (_DICE_WAN_RE.search(e.get('description') or '') or e.get('de_puerto_wan') == 'sola'))


SIN_WAN = 'no interface identified as WAN'


def wan_sin_ver(m, dev):
    """Lo que falta para saber si por una WAN se llega al equipo: ninguna reconocida, un tipo de interfaz que no se lee, IPv6
    o una VLAN de un puerto «WAN» de la que no se sabe."""
    wan = [n for n, e in m['ifaces'].items() if _edge_is_wan(n, dict(e, disabled=False), dev)]
    out = ['interface %s (%s) not read' % (n, tipo) for n, tipo in m['sin_leer'].items() if tipo not in _SIN_RED]
    out += ['IPv6 of WAN %s not read' % n for n in wan if m['ifaces'][n]['ipv6'] and not m['ifaces'][n]['disabled']]
    out += ['%s, on WAN port %s, may be a WAN' % (n, e['sobre']) for n, e in m['ifaces'].items()
            if e.get('de_puerto_wan') == 'duda' and not (e['disabled'] or e['lleva_pppoe'] or n in wan)]
    return out if wan else [SIN_WAN] + out


def _solo_en_lan(m, svc, dev):
    """True si el servicio tiene 'listen-address' y todas son direcciones propias que no están en una WAN.

    Una dirección que no es de ninguna interfaz puede ser la que recibe una WAN por DHCP o PPPoE: con una así no se descarta."""
    if not m['listen'][svc]:
        return False
    en_wan, en_lan, dinamica = set(), set(), False
    for n, e in m['ifaces'].items():
        ips = set(a.split('/')[0] for a in e['addresses'] if re.match(r'^\d+\.', a))
        if _edge_is_wan(n, e, dev):
            en_wan |= ips
            dinamica = dinamica or not ips or 'dhcp' in e['addresses']
        else:
            en_lan |= ips
    for a in m['listen'][svc]:
        if a.startswith('127.') or a == '::1':
            continue
        if not re.match(r'^\d+\.\d+\.\d+\.\d+$', a) or a == '0.0.0.0' or is_public_ipv4(a) or a in en_wan or \
                (dinamica and a not in en_lan):
            return False
    return True


class Servicio(object):
    """Un servicio de administración, en un puerto. 'visto' es False si es el de fábrica y no se ve si la configuración lo cambia."""

    def __init__(self, nombre, proto, puerto, visto):
        self.nombre, self.proto, self.puerto, self.visto = nombre, proto, puerto, visto


def servicios_admin(m, dev, snmp_port):
    """Los servicios de administración a los que se llega por una WAN: [Servicio], sin los que solo escuchan en la LAN."""
    out = []
    for svc, nombre, proto, puertos in (('ssh', 'SSH', 'tcp', [m['ssh_port']]), ('gui', 'GUI', 'tcp', sorted(m['gui_ports'])),
                                        ('telnet', 'Telnet', 'tcp', [m['telnet_port']] if m['telnet_port'] else []),
                                        ('snmp', 'SNMP', 'udp', [snmp_port] if m['snmp'] else [])):
        if not _solo_en_lan(m, svc, dev):
            out += [Servicio(nombre, proto, p, p in m['puertos_leidos'] or svc == 'snmp' or visto_tras(dev, 'service ' + svc))
                    for p in puertos]
    return out


def nombres_admin(servicios):
    """'GUI/SSH': los nombres de unos servicios, para el texto del hallazgo."""
    return '/'.join(sorted(set(s.nombre for s in servicios)))


def zonas_sin_ver(dev):
    """True si la configuración viene en llaves, no cierran y ninguna otra se ve entera: 'zone-policy' va al final, así que una
    interfaz sin firewall local pudo tenerlo por su zona. En líneas 'set' un corte ahí no se nota."""
    cbs = [cb for cb in dev.config_blocks if cb.get('family') == 'edgeos']
    return any(cb.get('sin_cerrar') for cb in cbs) and not any(cb.get('closed') for cb in cbs)


EDGE_SIN_CERRAR = 'the braces of the configuration do not close, zone-policy may be missing'


def zona_local(dev):
    """(hay firewall local por zonas, por qué no se sabe). Lo hay si la zona local ('local-zone') tiene un firewall desde otra zona.
    Sin zona local, las zonas no filtran lo que va al propio equipo [supuesto]."""
    zonas = edgeos_model(dev).get('_zones') or {'todas': set(), 'ifs': {}, 'local': set(), 'from': {}}
    if any(hacia in zonas['local'] for hacia, _desde in zonas['from']):
        return True, ''
    sueltas = zonas['todas'] - set(zonas['ifs']) - zonas['local']   # cada zona tiene interfaces o es la local
    return False, ('local zone %s without a firewall name from another zone' % ', '.join(sorted(zonas['local'])) if zonas['local'] else
                   'zone %s without its interfaces or local-zone in the capture' % ', '.join(sorted(sueltas)) if sueltas else
                   EDGE_SIN_CERRAR if zonas_sin_ver(dev) else '')


SINTAXIS_NUEVA = 'not evaluated: VyOS 1.4 or later syntax is not read'
_NUEVA_RE = re.compile(r'^set (?:(firewall (?:ipv4|ipv6|zone|interface))|service ntp|system syslog remote)(?=\s|$)')


def sin_lector(dev):
    """Las verificaciones que no se pueden hacer porque la configuración usa la sintaxis de VyOS 1.4 o posterior, que no se lee:
    el NTP, el registro, los pares de IPsec y el cortafuegos se escriben en otros nodos. MG-02 mira si hay un
    cortafuegos local: solo se deja si lo que cambió no es el cortafuegos."""
    vistos = [m for cb in dev.config_blocks if cb.get('family') == 'edgeos'
              for m in (_NUEVA_RE.match(t.strip()) for _ln, t in cb['lines']) if m]
    if not vistos:
        return ()
    return ('MG-05', 'MG-06', 'MG-08', 'MG-09', 'ST-06') + (('MG-02',) if any(m.group(1) for m in vistos) else ())


_NO_PUBLICAS = sorted((int(n.network_address), int(n.broadcast_address))
                      for n in NON_PUBLIC_NETS + [ipaddress.IPv4Network('224.0.0.0/4')])


def _tiene_publicas(a, b):
    """True si entre las direcciones a y b (números) hay alguna pública."""
    for lo, hi in _NO_PUBLICAS:
        if lo <= a <= hi:
            a = hi + 1
    return a <= b


def _sources_public(src):
    """Origen de una regla: vacío = cualquiera (público). Dirección, red, rango 'a-b', su negación con '!' o una lista: True si
    admite alguna dirección pública, False si ninguna, y None si alguna parte no se entiende (nunca se toma por privada)."""
    if not src:
        return True
    malas = False
    for x in (x.strip() for x in src.split(',')):
        texto = x.lstrip('!').strip()
        try:
            if '-' in texto:
                a, b = (int(ipaddress.IPv4Address(t.strip())) for t in texto.split('-', 1))
            else:
                red = ipaddress.IPv4Network(texto, strict=False)
                a, b = int(red.network_address), int(red.broadcast_address)
        except ValueError:
            a, b = 1, 0
        if a > b:
            malas = malas or bool(x)
            continue
        if (_tiene_publicas(0, a - 1) or _tiene_publicas(b + 1, 2 ** 32 - 1)) if x.startswith('!') else _tiene_publicas(a, b):
            return True
    return None if malas else False


def _origen_regla(m, rule):
    """(público, origen para el texto, motivos) de una regla: su dirección y sus grupos. Público es None si falta un grupo o no
    se entiende una dirección, y nada más es público; los motivos dicen qué."""
    if not rule['src'] and not rule['src_groups']:
        return True, 'any source', []
    vistos, desc, motivos = [], [], []
    if rule['src']:
        vistos.append(_sources_public(rule['src']))
        desc.append(', '.join(x.strip() for x in rule['src'].split(',')))
        if vistos[-1] is None:
            motivos.append('source %s not read' % rule['src'])
    for kind, gname in rule['src_groups']:
        nombre = gname.lstrip('!')
        members = m['groups'].get(kind, {}).get(nombre)
        if gname.startswith('!'):
            # todas menos las del grupo: es público aunque el grupo no esté, salvo que el grupo ya las abarque
            vistos.append(all(_sources_public('!' + x) is not False for x in members or []))
        elif members is None:
            vistos.append(None)
            motivos.append('group %s %s' % (nombre, 'not captured' if kind in m['groups'] else 'not read'))
        else:
            vistos.append(_sources_public(','.join(members)) if members else False)
            if vistos[-1] is None:
                motivos.append('members of group %s not read' % nombre)
        desc.append('%s %s (%s)' % (kind, gname, 'not captured' if members is None else
                                    ', '.join(members) or 'no members in the source'))
    return True if True in vistos else None if None in vistos else False, '; '.join(desc), motivos


def _puertos_regla(m, rule):
    """(puertos de destino, motivos) de una regla; los puertos son None si no pide ninguno: todos."""
    if not rule['dport'] and not rule['dport_groups']:
        return None, []
    out, malas = _puertos(rule['dport'])
    motivos = ['port %s not read' % x for x in malas]
    for g in rule['dport_groups']:
        nombre = g.lstrip('!')
        members = m['groups']['port-group'].get(nombre)
        if members is None:
            motivos.append('group %s not captured' % nombre)
            continue
        suyos, malas = _puertos(','.join(members))
        motivos += ['port %s of group %s not read' % (x, nombre) for x in malas]
        if not g.startswith('!'):
            out |= suyos
        elif not malas:
            out |= TODOS_LOS_PUERTOS - suyos
    return out, motivos


_PROTOS = {'': ('tcp', 'udp'), 'all': ('tcp', 'udp'), '0': ('tcp', 'udp'), 'ip': ('tcp', 'udp'), 'tcp_udp': ('tcp', 'udp'),
           'tcp': ('tcp',), '6': ('tcp',), 'udp': ('udp',), '17': ('udp',)}


def _protocolos(proto):
    """De TCP y UDP, los que abarca el protocolo de una regla: sin protocolo o 'all', los dos; '!tcp', UDP; 'icmp', ninguno."""
    p = proto.lower()
    suyos = _PROTOS.get(p.lstrip('!').strip(), ())
    return tuple(x for x in ('tcp', 'udp') if x not in suyos) if p.startswith('!') else suyos


def regla_expuesta(m, rule, admin):
    """Qué administración abre a Internet una regla de un firewall local de la WAN: (servicios, puertos, origen, motivos).

    'admin' es [Servicio]. Sin servicios, no abre nada que se sepa. Los motivos dicen lo que falta para saberlo
    ('group X not captured'), y solo salen si eso puede cambiar la respuesta."""
    nada = ([], '', '', [])
    admin = [s for s in admin if s.proto in _protocolos(rule['proto'])]
    if rule['disabled'] or rule['action'] != 'accept' or not admin:
        return nada
    if rule['states'] and not ({'new', 'invalid'} & rule['states']):
        return nada   # solo established/related: no abre acceso nuevo
    publico, origen, mot_origen = _origen_regla(m, rule)
    if publico is False:
        return nada   # orígenes privados: no es administración desde Internet
    puertos, motivos = _puertos_regla(m, rule)
    abre = admin if puertos is None else [s for s in admin if s.visto and s.puerto in puertos]
    if publico is None:
        if abre or motivos:
            motivos = mot_origen + motivos
        abre = []
    return (sorted(set(s.nombre for s in abre)),
            'all' if puertos is None else ', '.join(str(p) for p in sorted(set(s.puerto for s in abre))), origen, motivos)


def _reglas_que_valen(m, fwname):
    """(acción por defecto, [(número, contenido)]) de un firewall, en su orden; None si no está definido.

    El contenido no lleva número, descripción ni registro, y los grupos van por sus miembros: si filtran igual, son iguales."""
    fw = m['firewalls'].get(fwname)
    if fw is None:
        return None
    out = []
    for rid, rule in sorted(fw['rules'].items(), key=lambda x: (not x[0].isdigit(), int(x[0]) if x[0].isdigit() else 0, x[0])):
        if rule['disabled']:
            continue
        partes = set()
        for k in rule['texto']:
            if k[0] in ('description', 'log') or k == ('protocol', 'all') or (k[0] == 'state' and k[-1] == 'disable'):
                continue
            if k[1:2] == ('group',) and len(k) > 3:
                members = m['groups'].get(k[2], {}).get(k[3].lstrip('!'))
                if members is not None:
                    k = k[:3] + ('!' if k[3].startswith('!') else '',) + tuple(sorted(set(members)))
            partes.add(k)
        out.append((rid, frozenset(partes)))
    return fw['default'] or 'drop', out


def diferencias_local(m, otro):
    """Qué tiene el firewall local de cada interfaz de un equipo y no el de otro del mismo rol: ['eth0=WAN_LOCAL (rule 40)'].

    Compara las reglas, no el nombre del firewall. Si cada uno tiene reglas que el otro no, cada uno dice las suyas."""
    out = []
    for name, e in m['ifaces'].items():
        fw = e['fw'].get('local')
        if not fw:
            continue
        suyo = otro['ifaces'].get(name, {'fw': {}})['fw'].get('local')
        a, b = _reglas_que_valen(m, fw), _reglas_que_valen(otro, suyo)
        if a is None or b is None:
            if a is not b or fw != suyo:
                out.append('%s=%s' % (name, fw))
            continue
        quedan, mas, comunes = [c for _r, c in b[1]], [], []
        for rid, c in a[1]:
            if c in quedan:
                quedan.remove(c)
                comunes.append(c)
            else:
                mas.append(rid)
        partes = ['default-action %s' % a[0]] if a[0] != b[0] else []
        if mas:
            partes.append('rule %s%s' % (', '.join(mas[:8]), ' and %d more' % (len(mas) - 8) if len(mas) > 8 else ''))
        if not mas and not quedan and comunes != [c for _r, c in b[1]] and \
                len(set(k for c in comunes for k in c if k[0] == 'action')) > 1:
            partes.append('rule order')   # entre reglas con la misma acción, el orden no cambia nada
        if partes:
            out.append('%s=%s (%s)' % (name, fw, '; '.join(partes)))
    return out


def _role_key(device_id):
    """Rol por nombre: el hostname sin el sufijo numérico final (r232 y r233 -> mismo rol)."""
    return re.sub(r'\d+$', '', device_id)
