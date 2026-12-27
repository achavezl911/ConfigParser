# -*- coding: utf-8 -*-
"""Rutas: RT-01, RT-02 y RT-03"""

import collections
import ipaddress
import re

from .. import fuentes
from ..comandos import exclusiones
from ..consolidacion import route_is_artifact
from ..constantes import CONF_CONFIG, CONF_OUTPUT, UNKNOWN_DOMAIN
from ..dominios import iface_domain
from ..ipv4 import ip_to_int, is_ipv4, make_net
from ..modelo import _ref_inside, iface_key
from ..util import _unique
from .ayudas import MOTIVO_VRF_DUDOSA

# =============================================================================
# INTERFACES, VRF Y REDES CONECTADAS (1.8.0)
# =============================================================================

# Enlaces punto a punto, túneles y PPP: nunca tienen ARP. Se busca con sin_arp, que mira el nombre real y no el nameif
SIN_ARP_RE = re.compile(r'^(?:(?:serial|cellular|multilink|pos|bri|async|gif)\d|(?:dialer|virtual-(?:access|ppp|template)|vti|'
                        r'tun(?:n?el)?|vtun|ppp(?:oe)?|l2tp|gre|ipsec|wg|wireguard|openvpn|ovpn[cs]?)(?![a-z]))', re.I)
# Lo que entra por aquí no sale del equipo: no lleva a ningún dominio
NO_SALE_RE = re.compile(r'^(?:null|lo|loopback)\d*$|^(?:blackhole|discard|prohibit|reject|unreachable)$', re.I)
# El puerto de gestión de IOS-XE, y las VRF en las que sale de fábrica
GESTION_XE_RE = re.compile(r'^gigabitethernet0(?:/0)?$')
VRF_GESTION_XE = frozenset(['Mgmt-vrf', 'Mgmt-intf'])


def sin_arp(dev, name):
    """True si en esa interfaz no hay ARP por diseño. En ASA la ruta trae el nameif: se mira el nombre real."""
    rec = dev.iface_by_nameif(name)
    return bool(SIN_ARP_RE.match(rec['interface'] if rec is not None else name or ''))


GLOBALES = ('global', 'default', 'main', 'static_config', 'tunneled')   # 'tunneled', la ruta por defecto de los túneles del ASA


def _vrf(name):
    """La VRF de una tabla o de una interfaz; '' es la global, que cada comando nombra a su manera."""
    return '' if (name or '').lower() in GLOBALES else name or ''


def _vrfs(dev, rec):
    """Las VRF en las que puede estar la interfaz: más de una es que no se sabe. En RouterOS una tabla de ruteo no es una VRF."""
    key = iface_key(rec['interface'])
    if dev.platform == 'routeros':
        return {''}
    if dev.platform == 'cisco_nxos' and key == 'mgmt0':
        return {'management'}   # NX-OS no deja cambiarla
    vrfs = set(_vrf(v) for v in rec.get('vrf_options') or [rec['vrf']])
    if vrfs == {''} and dev.platform in ('cisco_iosxe', 'cisco_wlc9800') and GESTION_XE_RE.match(key) and \
            (not rec.get('in_config') or dev.config_hides(' vrf forwarding Mgmt-vrf')):
        return vrfs | VRF_GESTION_XE   # ninguna salida dijo su VRF
    return vrfs


def _apagada(dev, rec, ip):
    """True si esa dirección no da una red conectada: la interfaz está apagada o, en RouterOS, la dirección deshabilitada.
    None si las salidas se contradicen."""
    said = set(a['disabled'] or a['invalid'] for a in dev.cfg.get('ros_addresses', ())
               if a['ip'] == ip and iface_key(a['iface']) == iface_key(rec['interface']))
    if said:
        return said.pop() if len(said) == 1 else None
    if rec.get('cfg_shutdown') and 'up' in (rec['admin'], rec['oper']):
        return None
    return bool(rec.get('cfg_shutdown')) or rec['admin'] in ('down', 'disabled')


def _direcciones(rec):
    """(dirección, red) de la interfaz, también las secundarias; la red es None si la captura no trae su máscara."""
    for cidr in ['%s/%s' % (rec['ipv4'], rec['prefix_len'])] + list(rec['secondary']):
        ip, _sep, plen = cidr.partition('/')
        if is_ipv4(ip) and ip != '0.0.0.0':
            yield ip, make_net(ip, plen) if plen else None


def _nombrar(names):
    """Tres nombres como máximo y cuántos faltan."""
    names = sorted(names)
    return ', '.join(names[:3]) + (' and %d more' % (len(names) - 3) if len(names) > 3 else '')


# =============================================================================
# LO QUE RT-01 Y RT-03 SABEN DE CADA EQUIPO (1.8.0)
# =============================================================================

# Una interfaz que recibe su dirección: su red no está en la configuración
_DIRECCION_DINAMICA_RE = re.compile(r'\baddress (?:dhcp|negotiated)\b|<ipaddr>(?!\d)|\bpppoe\b')
LECTORES_DE_RUTAS = ('parse_cisco_routes', 'parse_edgeos_routes', 'parse_ros_routes', 'parse_pf_netstat', 'parse_hios_routes')
CONECTADAS = ('connected', 'direct')   # 'direct', en HiOS
# Lo que, detrás de 'route', pide solo una parte de la tabla; también abreviado
PARTES_DE_TABLA = ('static', 'connected', 'direct', 'local', 'ospf', 'bgp', 'eigrp', 'rip', 'isis', 'odr', 'summary', 'longer-prefixes')
_VRF_PEDIDA_RE = re.compile(r'\bvrf\s+(\S+)', re.I)
# Con esto en la configuración, sus rutas estáticas no son toda la tabla
_RUTAS_DINAMICAS_RE = re.compile(r'^\s*(?:router\s+\S|ip address (?:dhcp|negotiated)|(?:ip )?route\s.*\bdhcp\b|.*\breverse-route\b)')
_RUTA_ESTATICA_RE = re.compile(r'^\s*(?:ip )?route\s')

CONTRADICEN = 'the captures disagree on whether the interface is shut down'
# Por qué RT-01 no miró una ruta estática
SIN_ARP_DE = 'no ARP table for'
NO_CONECTADO = 'next hop not in a connected network'
EN_OTRA_VRF = 'next hop in the network of another VRF'
ARP_EN_PARTE = 'the ARP table was asked for only some entries'
ARP_SIN_VRF = 'the ARP table does not state the VRF of the next hop'
# Por qué RT-03 no comparó una ruta. Detrás va el nombre de lo que faltó
SIN_DOMINIO = 'through an interface with no domain'
DOS_DOMINIOS = 'with a next hop in the network of interfaces of different domains'
SIN_RED = 'with a next hop outside the connected networks of its VRF'
REPETIDO = 'with a next hop that more than one captured device has'
SIN_SU_RUTA = 'to a captured device with no such prefix in its captured routes'
SIN_IDENTIFICAR = 'with a next hop that may be a captured device'


def _vrf_pedida(dev, c):
    """La VRF de la que habla un comando: '' es la global y '*', todas."""
    m = _VRF_PEDIDA_RE.search(c['command']) or re.search(r'\sroute\s+(management-only)\b', c['command'], re.I)
    v = '' if m is None or dev.platform == 'routeros' else _vrf(m.group(1))
    return '*' if v.lower() in ('all', '*') else v


def _pide_una_parte(c):
    words = [w.lower() for w in _VRF_PEDIDA_RE.sub('', fuentes.sin_filtro(c)).split()]
    start = next((i for i, w in enumerate(words) if w.startswith('ro')), len(words))
    return any(re.match(r'\d+\.\d+\.', w) or any(x.startswith(w) for x in PARTES_DE_TABLA) for w in words[start + 1:])


def _con_filtro(c):
    return c.get('filtered', exclusiones(c['command']) not in (None, []))


class _Equipo(object):
    """Redes conectadas, direcciones propias y rutas de un equipo, cada una en su VRF."""

    def __init__(self, dev):
        self.dev = dev
        self.redes = collections.defaultdict(list)       # VRF -> [(red, interfaz)]
        self.propias = collections.defaultdict(dict)     # dirección -> {VRF: True si es física, False si es virtual o de la otra unidad}
        self.con_red = set()                             # las VRF de sus interfaces con red
        self.apagadas = []                               # [(red, interfaz, VRF, True si las salidas se contradicen)]
        for rec in dev.ifaces.values():
            vrfs = _vrfs(dev, rec)
            for ip, net in _direcciones(rec):
                if net is not None and _apagada(dev, rec, ip) is not False:
                    self.apagadas.append((net, rec['interface'], vrfs, _apagada(dev, rec, ip) is None))
            on = [(ip, net) for ip, net in _direcciones(rec) if not _apagada(dev, rec, ip)]
            for ip, net in on:
                for v in vrfs:
                    self.propias[ip][v] = True
                    if net is not None and net.prefixlen < 32:
                        self.redes[v].append((net, rec['nameif'] or rec['interface']))
                        if len(vrfs) == 1:
                            self.con_red.add(v)
            if on or not rec['ipv4']:
                self._virtuales([rec['standby_ip']] + [re.split(r'[/ ]', x)[0] for x in rec['vip']], vrfs)
        for n in dev.neighbors:
            if n['protocol'] in ('hsrp', 'vrrp'):
                rec = dev.ifaces.get(iface_key(n['local_interface']))
                self._virtuales([n['neighbor_ip']], _vrfs(dev, rec) if rec is not None else {''})
        self.en_uso, self.de_config = [], []
        for r in dev.routes:
            if r['data_source'] == 'config':
                self.de_config.append(r)
                continue
            self.en_uso.append(r)
            if r['protocol'] in CONECTADAS and not route_is_artifact(r):
                net = make_net('%s/%s' % (r['prefix'], r['prefix_len']))
                if net is not None and net.prefixlen < 32:
                    self.redes[self.tabla(r)].append((net, r['interface']))
            elif self.es_propia(r):
                self.propias[r['prefix']].setdefault(self.tabla(r), r['protocol'] == 'local')
        self.salto_en_otra = dict(((x['table'], x['prefix'], str(x['prefix_len']), x['next_hop']), _vrf(x['vrf']))
                                  for x in dev.cfg.get('next_hop_vrf', ()))
        self.vrf_de = {}                                 # interfaz -> su VRF, si alguna salida la dice
        for rec in dev.ifaces.values():
            if (rec.get('in_config') or rec['vrf']) and len(_vrfs(dev, rec)) == 1:
                self.vrf_de[iface_key(rec['interface'])] = list(_vrfs(dev, rec))[0]
        for r in self.en_uso:
            if r['protocol'] in CONECTADAS + ('local',) and r['interface']:
                self.vrf_de.setdefault(iface_key(r['interface']), self.tabla(r))
        self._saltos_de_la_configuracion()
        self._tablas()
        self._rutas, self._hacia, self._sigue = {}, {}, {}

    def _virtuales(self, ips, vrfs):
        for ip in ips:
            if is_ipv4(ip or ''):
                for v in vrfs:
                    self.propias[ip].setdefault(v, False)

    def tabla(self, r):
        return '' if self.dev.platform == 'routeros' else _vrf(r['table'])

    @staticmethod
    def es_propia(r):
        """Ruta /32 a una dirección del equipo. La 'am' de NX-OS es la de un vecino que respondió al ARP."""
        return r['protocol'] in ('local', 'hsrp', 'vrrp') and str(r['prefix_len']) == '32' and r['code'] != 'am'

    def _saltos_de_la_configuracion(self):
        """en_config: la VRF del siguiente salto de cada ruta estática de la configuración. La dice su línea, detrás del salto
        ('global' en IOS, 'vrf X' en NX-OS), o su interfaz; si no, es la de la ruta."""
        self.en_config = {}
        lines = dict(('%s:%s' % (cb['file'], ln), t) for cb in self.dev.config_blocks if self.de_config
                     for ln, t in cb['lines'] if _RUTA_ESTATICA_RE.match(t))
        for r in self.de_config:
            text, nh = re.sub(r'\sname\s+\S+', '', lines.get(r['ref'], '')), r['next_hop'] or ''
            m = re.search(r'\s%s\s(?:.*\s)?(?:global|vrf\s+(\S+))(?:\s|$)' % re.escape(nh), text) if nh else None
            if text:
                self.en_config[self._ruta(r)] = _vrf(m.group(1)) if m else \
                    self.vrf_de.get(iface_key(r['interface'] or ''), self.tabla(r))

    def _ruta(self, r):
        return self.tabla(r), r['prefix'], str(r['prefix_len']), r['next_hop'] or ''

    def vrf_del_salto(self, r):
        """(VRF en la que se busca el siguiente salto, True si se sabe): la de 'via <ip>%<vrf>' en NX-OS, la de la configuración o la
        de su interfaz. Si ninguna salida la dice, la de la ruta."""
        own, nh = self.tabla(r), r['next_hop'] or ''
        said = self.salto_en_otra.get((r['table'],) + self._ruta(r)[1:])
        if said is None:
            said = self.en_config.get(self._ruta(r))
        if said is None:
            said = self.vrf_de.get(iface_key(r['interface'] or ''))
        if said is None and r['data_source'] != 'config' and {own, '*'} & self.enteras and is_ipv4(nh) and \
                not self.hacia(nh, own) and not self.alcanza(r, own):
            others = [v for v in self.redes if v != own and self.hacia(nh, v)]
            said = others[0] if len(others) == 1 else None   # está en uso y en su VRF nada llega al salto: es de la otra
        return (own, False) if said is None else (said, True)

    def alcanza(self, r, vrf):
        """True si otra ruta de esa VRF llega al siguiente salto de esta, sin contar las que van por él mismo."""
        ip, own = ip_to_int(r['next_hop']), (ip_to_int(r['prefix']), int(r['prefix_len']))
        nets = [(ip >> (32 - q) << (32 - q), q) for q in range(33)]
        return any(self.rutas(vrf).get(x, set()) - {r['next_hop']} for x in nets if x != own)

    def recursivo(self, r, vrf, dicha):
        """True si el siguiente salto, que no está en una red conectada de su VRF, se alcanza por otra ruta de ella. Para decirlo hay
        que conocer todas las redes de esa VRF; y si está en una red de otra, que alguna salida diga en cuál se busca."""
        return not r['interface'] and self.redes_a_la_vista(vrf) and (dicha or not self.en_su_red(r['next_hop'])) and \
            self.alcanza(r, vrf)

    def _tablas(self):
        """Qué tablas de ruteo se capturaron (vistas), cuáles enteras, y las salidas que solo traen una parte."""
        self.vistas, self.enteras, self.a_medias = set(self.tabla(r) for r in self.en_uso), set(), []
        parts = []
        for c in self.dev.commands:
            if c.get('parser') not in LECTORES_DE_RUTAS or c.get('superseded') or c['status'] in fuentes.SIN_CONTENIDO:
                continue
            v = _vrf_pedida(self.dev, c)
            self.vistas.add(v)
            if _pide_una_parte(c):
                parts.append((v, fuentes.sin_filtro(c)[:60] + ': only a part of the routing table'))
            elif c['status'] == 'parsed' and not _con_filtro(c):   # de las demás avisa fuentes (CheckEngine.settle)
                self.enteras.add(v)
        self.a_medias = sorted(set(text for v, text in parts if not {v, '*'} & self.enteras))

    def redes_a_la_vista(self, vrf):
        """True si se conocen todas las redes conectadas de esa VRF: su tabla de ruteo entera o la configuración completa."""
        return bool({vrf, '*'} & self.enteras) or 'config_complete' in self.dev.flags and \
            not any(_DIRECCION_DINAMICA_RE.search(t) for cb in self.dev.config_blocks for _ln, t in cb['lines'])

    def hacia(self, ip, vrf):
        """Las interfaces cuya red conectada contiene la dirección en esa VRF, solo las de la red más específica."""
        if (ip, vrf) not in self._hacia:
            addr = ipaddress.IPv4Address(ip)
            found = [(net.prefixlen, name) for net, name in self.redes.get(vrf, ()) if addr in net]
            best = max(found)[0] if found else None
            self._hacia[ip, vrf] = sorted(set(name for plen, name in found if plen == best and name))
        return self._hacia[ip, vrf]

    def en_su_red(self, ip):
        """True si la dirección está en una red conectada de este equipo, en cualquier VRF."""
        return is_ipv4(ip) and any(self.hacia(ip, v) for v in list(self.redes))

    def rutas(self, vrf):
        """{(red, longitud): siguientes saltos} de la tabla en uso o, si no se capturó, de la configuración."""
        if vrf not in self._rutas:
            rows = [r for r in self.en_uso if self.tabla(r) == vrf] or [r for r in self.de_config if self.tabla(r) == vrf]
            out = self._rutas[vrf] = {}
            for r in rows:
                if r['protocol'] not in CONECTADAS + ('local',) and not self.es_propia(r):
                    out.setdefault((ip_to_int(r['prefix']), int(r['prefix_len'])), set()).add(r['next_hop'] or '')
        return self._rutas[vrf]

    def _tabla_entera(self, vrf):
        """True si a la vista están todas las rutas de esa VRF: su tabla o, sin ella, una configuración completa sin enrutamiento
        dinámico."""
        if {vrf, '*'} & self.enteras:
            return True
        if vrf in self.vistas or 'config_complete' not in self.dev.flags or \
                self.dev.platform not in ('cisco_ios', 'cisco_iosxe', 'cisco_asa'):
            return False
        lines = [t for cb in self.dev.config_blocks for _ln, t in cb['lines']]
        return not any(_RUTAS_DINAMICAS_RE.match(t) for t in lines) and \
            sum(1 for t in lines if _RUTA_ESTATICA_RE.match(t)) <= len(self.de_config)   # si no, alguna no se leyó

    def sigue(self, nh, vrf, net, origen):
        """Qué hace este equipo con lo que `origen` le manda en nh para esa red: True, la lleva a otro lado o es suya (ahí se
        compara); False, no tiene ninguna ruta hacia ella o la devuelve; None, no se puede decir."""
        key = (nh, vrf, net, origen.dev.device_id)
        if key not in self._sigue:
            self._sigue[key] = self._decide(nh, vrf, net, origen)
        return self._sigue[key]

    def _decide(self, nh, vrf, net, origen):
        rutas = self.rutas(vrf)
        first, last, plen = int(net.network_address), int(net.broadcast_address), net.prefixlen
        if (first, plen) in rutas:
            return any(x not in origen.propias for x in rutas[first, plen])
        redes = [n for n, _name in self.redes.get(vrf, ())]
        if any(net.subnet_of(n) for n in redes):
            return True
        addr = ipaddress.IPv4Address(nh)
        if any((first >> (32 - q) << (32 - q), q) in rutas for q in range(plen)) or \
                any(first <= a <= last for a, _q in rutas) or any(n.subnet_of(net) and addr not in n for n in redes):
            return None   # solo con otro prefijo: el suyo no se compara con este
        return False if self._tabla_entera(vrf) else None


# 'show ip arp 10.0.0.1', '... vlan 10', '... Gi0/1': sin la VRF, un argumento que solo trae unas entradas
_ARP_PEDIDO_RE = re.compile(r'\sarp\s(?:.*\s)?(?:\S*\d\S*|vl\w*|int\w*|static|dyn\w*|incomplete)(?:\s|$)', re.I)


class _Arp(object):
    """Qué direcciones respondieron al ARP en cada VRF, y de qué VRF se capturó la tabla."""

    def __init__(self, eq):
        dev = eq.dev
        self.vistas, self.con_mac, self.sin_mac, self.sin_vrf = set(), collections.defaultdict(set), collections.defaultdict(set), set()
        cmds = [(c, _vrf_pedida(dev, c)) for c in dev.commands if c.get('parser') == 'parse_arp' and c['status'] == 'parsed']
        en_parte = [c for c, _v in cmds if dev.platform != 'routeros' and
                    _ARP_PEDIDO_RE.search(_VRF_PEDIDA_RE.sub(' ', c['command'].split('|')[0]))]
        self.en_parte = set(v for c, v in cmds if c in en_parte)
        self.vistas.update(v for c, v in cmds if c not in en_parte)
        todas = [c for c, v in cmds if v == '*']   # estas no dicen de qué VRF es cada entrada: la da su interfaz
        for a in dev.arp:
            v = _vrf(a['vrf'])
            if any(_ref_inside(a['ref'], c['file'], c['line_start'], c['line_end']) for c in todas):
                v = eq.vrf_de.get(iface_key(a['interface'] or ''))
            elif not any(_ref_inside(a['ref'], c['file'], c['line_start'], c['line_end']) for c in en_parte):
                self.vistas.add(v)   # la VRF se capturó aunque solo tenga entradas incompletas
            if a['mac'] != '(incomplete)':   # una entrada Incomplete no es ARP resuelto
                (self.sin_vrf if v is None else self.con_mac[v]).add(a['ip'])
            elif v is not None:
                self.sin_mac[v].add(a['ip'])

    def dice(self, ip, vrf):
        """True si la dirección tiene ARP en esa VRF, False si no, o el motivo por el que no se sabe. El ASA tiene una sola tabla."""
        vrf = '' if vrf == 'management-only' else vrf
        if not {vrf, '*'} & self.vistas:
            if ip in self.con_mac[vrf] or ip in self.sin_mac[vrf]:   # lo que una salida en parte sí muestra, vale
                return ip in self.con_mac[vrf]
            return ARP_EN_PARTE if {vrf, '*'} & self.en_parte else SIN_ARP_DE
        return ip in self.con_mac[vrf] or (ARP_SIN_VRF if ip in self.sin_vrf else False)


class _Equipos(object):
    """Todos los equipos de la corrida, para saber a cuál llega un siguiente salto."""

    def __init__(self, devices):
        self.todos = [_Equipo(d) for d in devices]
        self.duenos = collections.defaultdict(list)   # dirección -> los equipos que la tienen
        for eq in self.todos:
            for ip in eq.propias:
                self.duenos[ip].append(eq)
        self._con_esa_red = {}

    def con_esa_red(self, nh):
        """[(equipo, VRF, si se conoce su dirección en esa red)] de los que tienen conectada la red del siguiente salto."""
        if nh not in self._con_esa_red:
            addr, out = ipaddress.IPv4Address(nh), []
            for o in self.todos:
                for v, redes in o.redes.items():
                    mine = [n for n, _name in redes if addr in n]
                    if mine:
                        out.append((o, v, any(v in vrfs and any(ipaddress.IPv4Address(ip) in n for n in mine)
                                              for ip, vrfs in o.propias.items())))
            self._con_esa_red[nh] = out
        return self._con_esa_red[nh]

    def tramo(self, eq, r, vrf):
        """True si la ruta es un tramo de tránsito hacia otro equipo capturado (se compara donde termina el prefijo), False si
        termina en este, o (motivo, nombre) si no se puede decir."""
        nh, net = r['next_hop'] or '', make_net('%s/%s' % (r['prefix'], r['prefix_len']))
        if not is_ipv4(nh) or net is None:
            return False
        owners = [o for o in self.duenos.get(nh, ()) if o is not eq]
        if owners:
            said = set(o.sigue(nh, v, net, eq) for o in owners for v in o.propias[nh])
            names = '%s (%s)' % (nh, _nombrar(o.dev.device_id for o in owners))
            if said == {False}:
                return False   # ninguno la lleva a otro lado, sea cual sea el del salto
            if len(owners) > 1 and (said != {True} or sum(1 for o in owners if any(o.propias[nh].values())) > 1):
                return REPETIDO, names
            return said == {True} or (SIN_SU_RUTA, names)
        # nadie tiene esa dirección a la vista: otro equipo de esa red que lleva el prefijo hacia afuera, sin volver a las de este
        key, maybe = (int(net.network_address), net.prefixlen), set()
        for o, v, known in self.con_esa_red(nh):
            hops = o.rutas(v).get(key) if o is not eq else None
            if not hops or any(eq.en_su_red(x) for x in hops):
                continue
            if not known:
                return True
            maybe.add(o.dev.device_id)   # su dirección es otra: el salto puede ser su IP virtual o un equipo sin capturar
        return (SIN_IDENTIFICAR, '%s (%s)' % (nh, _nombrar(maybe))) if maybe else False


class Rutas(object):
    """Métodos de CheckEngine: Rutas: RT-01, RT-02 y RT-03."""

    def _rt01(self, dev):
        did = dev.device_id
        if not dev.arp:
            self.cover(did, 'RT-01', False, 'no ARP table captured')
            return
        def tabla(r):
            t = (r['table'] or '').lower()
            return '' if t in ('global', 'default', 'main', 'static_config', 'tunneled') else t
        # 1.8.0: las estáticas de la configuración solo valen en la VRF de la que no se ve ninguna en uso ni su tabla entera:
        # las demás son de respaldo o de una interfaz apagada
        statics = [r for r in dev.routes if r['protocol'] == 'static' and r['data_source'] != 'config']
        vistas = set(tabla(r) for r in statics) | set(tabla(x) for x in dev.cfg['route_tables'] if x['whole'])
        statics += [r for r in dev.routes if r['data_source'] == 'config' and tabla(r) not in vistas]
        if not statics:
            self.cover(did, 'RT-01', False, 'no static routes')
            return
        why = fuentes.sin_prueba(dev, 'arp')
        if why:
            self.cover(did, 'RT-01', False, why)
            return
        eq = _Equipo(dev)
        arp, seen, missing = _Arp(eq), set(), collections.defaultdict(list)
        for r in statics:
            nh = r['next_hop'] or ''
            if not is_ipv4(nh):
                continue
            (vrf, dicha), addr = eq.vrf_del_salto(r), ipaddress.IPv4Address(nh)
            names = [r['interface']] if r['interface'] else eq.hacia(nh, vrf)
            if names and all(sin_arp(dev, x) for x in names):
                continue   # C-07: VTI, túnel, serial o PPP no tienen ARP por diseño
            off = [(name, unsure) for net, name, vrfs, unsure in eq.apagadas if vrf in vrfs and addr in net]
            if not any(addr in net for net, _name in eq.redes.get(vrf, ())):
                if not off and not eq.recursivo(r, vrf, dicha):   # por una interfaz apagada, la ruta no está en uso
                    missing[EN_OTRA_VRF if eq.en_su_red(nh) else NO_CONECTADO].append(nh)
                continue
            said = arp.dice(nh, vrf)
            if said is SIN_ARP_DE:
                missing[SIN_ARP_DE].append('VRF ' + vrf if vrf else 'the global table')
            elif said in (ARP_SIN_VRF, ARP_EN_PARTE):
                missing[said].append(nh)
            elif not said and any(unsure for _name, unsure in off):
                missing[CONTRADICEN].append(', '.join(sorted(set(name for name, unsure in off if unsure))))
            elif not said and (vrf, nh) not in seen:
                seen.add((vrf, nh))
                self.add('RT-01', 'medium', did, nh, 'Static route %s/%s with next-hop %s that has no ARP entry.'
                         % (r['prefix'], r['prefix_len'], nh), r['ref'])
        why = ['%d static route%s not evaluated: %s%s%s' % (len(missing[k]), '' if len(missing[k]) == 1 else 's', k,
                                                            ' ' if k is SIN_ARP_DE else ': ', _nombrar(set(missing[k])))
               for k in (SIN_ARP_DE, NO_CONECTADO, EN_OTRA_VRF, ARP_SIN_VRF, ARP_EN_PARTE, CONTRADICEN) if k in missing]
        part = sum(len(x) for x in missing.values()) < len(statics)
        self.cover(did, 'RT-01', not why, (fuentes.PARTE if part else '') + '; '.join(why) if why else 'evaluated')

    def _rt02(self, dev):
        did = dev.device_id
        nets, off, no_mask = [], 0, []
        asa = dev.platform in ('cisco_asa', 'cisco_ftd') and any(rec['nameif'] for rec in dev.ifaces.values())
        for rec in dev.ifaces.values():
            for ip, n in _direcciones(rec):
                state = _apagada(dev, rec, ip)
                if n is None and not state and (rec['nameif'] or not asa):   # sin nameif es el enlace de failover
                    no_mask.append('%s (%s)' % (rec['interface'], ip))
                elif n is not None and n.prefixlen < 32:
                    if state:   # 1.8.0: una interfaz apagada no tiene red conectada
                        off += 1
                    else:
                        nets.append((_vrfs(dev, rec), n, rec, state is None))
        if len(nets) + off + len(no_mask) < 2:
            self.cover(did, 'RT-02', False, 'not enough interfaces with addressing')
            return
        done, doubtful, unstated, unsure = set(), False, set(), set()
        for i in range(len(nets)):
            for j in range(i + 1, len(nets)):
                (va, na, ra, sa), (vb, nb, rb, sb) = nets[i], nets[j]
                if not va & vb or ra is rb or not na.overlaps(nb):
                    continue
                if len(va | vb) > 1:   # 1.8.0 (P-2): solo se empalman si las dos están en la misma VRF, y no se sabe
                    puede = [rec['interface'] for rec, v in ((ra, va), (rb, vb)) if len(v) > 1]
                    if any(len(rec.get('vrf_options') or ()) > 1 for rec in (ra, rb)):
                        doubtful = True
                    else:
                        unstated.update(puede)   # nadie se contradice: ninguna salida dijo la VRF
                    continue
                if sa or sb:
                    unsure.update(rec['interface'] for rec, x in ((ra, sa), (rb, sb)) if x)
                    continue
                k = tuple(sorted((ra['interface'], rb['interface'])))
                if k in done:
                    continue
                done.add(k)
                runtime = [x for rec in (ra, rb) for x in rec['refs']
                           if not any(_ref_inside(x, cb['file'], cb['start'], cb['end']) for cb in dev.config_blocks)]
                self.add('RT-02', 'low', did, '%s / %s' % k, 'Overlapping connected prefixes: %s on %s and %s on %s.'
                         % (na, ra['interface'], nb, rb['interface']), (ra['refs'] or [''])[0],
                         conf=CONF_OUTPUT if runtime or not (ra.get('in_config') and rb.get('in_config'))
                         else CONF_CONFIG)
        missing = [MOTIVO_VRF_DUDOSA] if doubtful and not done else []
        if unstated:
            missing.append('VRF not stated in the captures: ' + _nombrar(unstated))
        if unsure:
            missing.append('%s: %s' % (CONTRADICEN, _nombrar(unsure)))
        if no_mask:
            missing.append('no mask read for ' + _nombrar(no_mask))
        if missing and missing != [MOTIVO_VRF_DUDOSA] and len(nets) + off > 1:
            missing[0] = fuentes.PARTE + missing[0]
        self.cover(did, 'RT-02', not missing, '; '.join(missing) or 'evaluated')

    def _rt03(self, devices):
        if not getattr(self.run.opts, 'zones', None):
            for d in devices:
                self.cover(d.device_id, 'RT-03', False, 'requires config/zones_map.csv (defined domains)')
            return
        where = collections.defaultdict(lambda: collections.defaultdict(list))
        equipos = _Equipos(devices)
        for eq in equipos.todos:
            self._rt03_dev(equipos, eq, where)
        for prefix, doms in where.items():
            # 1.8.0 (R-06): dos VRF de un solo equipo en dominios distintos son lo normal, no un hallazgo
            if len(doms) < 2 or len(set(x[0] for v in doms.values() for x in v)) < 2:
                continue
            text = '; '.join('%s on %s' % (dom, ', '.join(sorted(set(x[0] for x in v)))) for dom, v in sorted(doms.items()))
            for dom, v in doms.items():
                for did, r in _unique(v):
                    self.add('RT-03', 'medium', did, prefix, 'Prefix %s is routed to different domains: %s.'
                             % (prefix, text), r)

    def _rt03_dev(self, equipos, eq, where):
        """Agrega a `where` el dominio de cada ruta en uso del equipo y dice en la cobertura cuáles no se pudieron comparar."""
        d, did = eq.dev, eq.dev.device_id
        if not eq.en_uso:
            self.cover(did, 'RT-03', False, 'no routes captured')
            return
        compared, missing = 0, collections.defaultdict(list)
        for r in eq.en_uso:
            name, nh = r['interface'], r['next_hop'] or ''
            if r['protocol'] in CONECTADAS + ('local',) or eq.es_propia(r) or str(r['prefix_len']) == '0' or \
                    route_is_artifact(r) or NO_SALE_RE.match(name or ''):
                continue
            vrf = eq.vrf_del_salto(r)[0]
            leg = equipos.tramo(eq, r, vrf)
            if leg is True:
                compared += 1   # tramo de tránsito hacia otro equipo capturado: se compara donde termina el prefijo
                continue
            if leg:
                missing[leg[0]].append(leg[1])
                continue
            names = [name] if name else eq.hacia(nh, vrf) if is_ipv4(nh) else []
            doms = set(iface_domain(self.run, d, x)[0] for x in names)
            if not names:
                missing[SIN_RED].append(nh or '%s/%s' % (r['prefix'], r['prefix_len']))
            elif len(doms) > 1 or UNKNOWN_DOMAIN in doms:
                missing[SIN_DOMINIO if doms == {UNKNOWN_DOMAIN} else DOS_DOMINIOS].append(' / '.join(names))
            else:
                compared += 1
                where['%s/%s' % (r['prefix'], r['prefix_len'])][doms.pop()].append((did, r['ref']))
        why = ['%d route%s %s: %s' % (len(missing[k]), '' if len(missing[k]) == 1 else 's', k, _nombrar(set(missing[k])))
               for k in (SIN_DOMINIO, DOS_DOMINIOS, SIN_RED, REPETIDO, SIN_SU_RUTA, SIN_IDENTIFICAR) if k in missing]
        part = compared or not why
        unseen = set() if '*' in eq.vistas else eq.con_red - eq.vistas
        if unseen:
            why.append('no routes captured for ' + _nombrar('VRF ' + v if v else 'the global table' for v in unseen))
        why += eq.a_medias
        self.cover(did, 'RT-03', not why, (fuentes.PARTE if part else '') + '; '.join(why) if why else 'evaluated')
