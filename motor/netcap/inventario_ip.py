# -*- coding: utf-8 -*-
"""Tabla inventario_ip (solo lee las tablas ya construidas)"""

import collections
import ipaddress
import re

from .constantes import UNKNOWN_DOMAIN
from .esquema import TABLE_COLUMNS
from .util import _cell, _unique, ref, to_int
from .fabricantes import fill_vendors
from .dominios import ZONE_SOURCES, map_notices
from .ipv4 import ip_to_int, is_contiguous_mask, is_contiguous_wildcard, is_ipv4, mask_to_len
from .politicas.acp import ACP_PLATFORM


# =============================================================================
# 1.5.0: INVENTARIO DE IP (ConfigParser 1.2.0, ARQUITECTURA §14): solo lee las tablas ya construidas
# =============================================================================

# Separadores de un valor de celda; '_', '.', '-', ':' y '/' no separan (un nombre como 10.1.1.1_srv no es una IP).
_INV_SPLIT_RE = re.compile(r'[\s;,()\[\]{}<>"\'=|]+')
_INV_CIDR_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$')
_INV_RANGE_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$')
_INV_PORT_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}(?:/[A-Za-z0-9]+)?$')   # pfSense: ip:puerto[/proto]
_INV_LOOPBACK = ipaddress.IPv4Network('127.0.0.0/8')
INVENTARIO_RANGE_CAP = 64   # CIDR exactos de un rango (un rango absurdo no inunda la tabla)


def _inv_mask_shape(ip):
    return is_contiguous_mask(ip) or is_contiguous_wildcard(ip)


def _inv_net(ip, plen):
    """(tipo, entero, prefijo): un CIDR con bits de host (10.1.1.5/24) es la dirección de ese host."""
    v = ip_to_int(ip)
    if v is None or plen is None or not 0 <= plen <= 32:
        return []
    net = ipaddress.IPv4Network((v, plen), strict=False)
    if plen == 32 or int(net.network_address) != v:
        return [('host', v, 32)]
    return [('network', v, plen)]


def _inv_range(a, b):
    lo, hi = ip_to_int(a), ip_to_int(b)
    if lo is None or hi is None or lo > hi:
        return []
    nets = []
    for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(lo), ipaddress.IPv4Address(hi)):
        nets.append(('host', int(n.network_address), 32) if n.prefixlen == 32
                    else ('network', int(n.network_address), n.prefixlen))
        if len(nets) >= INVENTARIO_RANGE_CAP:
            break
    return nets


def inv_addresses(text):
    """IPv4 de un valor de celda: [(tipo, entero, prefijo)].

    Cuenta un token solo si es exactamente una IPv4, un CIDR, un rango a-b o ip:puerto. Una IPv4 seguida de una
    máscara o wildcard forma una red (0.0.0.0 después de una dirección es la wildcard de host); un valor con forma de
    máscara o wildcard que aparece solo no cuenta. 'range a b' (ASA) es un rango."""
    toks = [t for t in _INV_SPLIT_RE.split(text or '') if t]
    out = []
    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ''
        if t.lower() == 'range' and is_ipv4(nxt) and i + 2 < len(toks) and is_ipv4(toks[i + 2]):
            out += _inv_range(nxt, toks[i + 2])
            i += 3
            continue
        if is_ipv4(t):
            if _inv_mask_shape(t):
                i += 2 if is_ipv4(nxt) and _inv_mask_shape(nxt) else 1   # 0.0.0.0 0.0.0.0 (any): fuera
                continue
            if is_ipv4(nxt) and _inv_mask_shape(nxt):
                if nxt == '0.0.0.0':
                    plen = 32
                elif is_contiguous_mask(nxt):
                    plen = mask_to_len(nxt)
                else:
                    plen = 32 - bin(ip_to_int(nxt)).count('1')
                out += _inv_net(t, plen)
                i += 2
                continue
            out += _inv_net(t, 32)
            i += 1
            continue
        m = _INV_CIDR_RE.match(t)
        if m and is_ipv4(m.group(1)):
            out += _inv_net(m.group(1), int(m.group(2)))
        else:
            m = _INV_RANGE_RE.match(t)
            if m and is_ipv4(m.group(1)) and is_ipv4(m.group(2)):
                out += _inv_range(m.group(1), m.group(2))
            else:
                m = _INV_PORT_RE.match(t)
                if m and is_ipv4(m.group(1)) and not _inv_mask_shape(m.group(1)):
                    out += _inv_net(m.group(1), 32)
        i += 1
    return [x for x in out if _inv_keep(*x)]


def _inv_keep(kind, v, plen):
    """Fuera: 0.0.0.0 (también 0.0.0.0/0), 255.255.255.255 y 127.0.0.0/8."""
    if v == 0 or v == 0xFFFFFFFF:
        return False
    return not ipaddress.IPv4Network((v, plen), strict=False).subnet_of(_INV_LOOPBACK)


def _inv_connected(r):
    """Redes conectadas (menos de /32) de una fila de interfaces: la de la dirección principal y las secundarias con prefijo."""
    cidrs = ['%s/%s' % (_cell(r.get('ipv4', '')), _cell(r.get('prefix_len', '')))]
    cidrs += [x.strip() for x in _cell(r.get('secondary_ips', '')).split(';')]
    found = [_INV_CIDR_RE.match(c) for c in cidrs]
    return [ipaddress.IPv4Network(m.group(0), strict=False) for m in found
            if m and is_ipv4(m.group(1)) and int(m.group(2)) < 32]


class _InvDomains(object):
    """1.8.0 (C-15): dominio de una dirección o red del inventario. Gana la red más específica entre las filas de networks_map
    y las redes conectadas de las interfaces con dominio de zones_map (nombre o vrf:); con el mismo largo, la interfaz.
    Cada equipo se mira primero a sí mismo: la interfaz de la fila, luego su VRF, luego las demás. Solo si ninguna red suya
    contiene la dirección valen las interfaces de otros equipos. Una interfaz sin fila en zones_map no tapa a la que la tiene,
    aunque su red sea más chica. Si a ese largo hay dos dominios distintos (celdas con las
    mismas direcciones), las interfaces no deciden."""

    def __init__(self, resolver, interfaces):
        self.resolver = resolver
        self.own = {}      # device_id -> {(red, prefijo): [(dominio, viene de zones_map, interfaz, vrf)]}
        self.shared = {}   # (red, prefijo) -> [(dominio, True, device_id)]: solo las de zones_map
        self.vrfs = set()  # (device_id, vrf) con alguna interfaz
        for r in interfaces:
            did, ifname, vrf, dom = [_cell(r.get(k, '')) for k in ('device_id', 'interface', 'vrf', 'domain')]
            named = _cell(r.get('domain_source', '')) in ZONE_SOURCES   # con UNKNOWN, su fila no se pudo aplicar
            nets = [(int(n.network_address), n.prefixlen) for n in _inv_connected(r)]
            for col in ('ipv4', 'secondary_ips', 'standby_ip', 'vip'):   # sus direcciones son suyas, aunque no haya prefijo
                nets += [(v, 32) for kind, v, _plen in inv_addresses(_cell(r.get(col, ''))) if kind == 'host']
            if vrf:
                self.vrfs.add((did, vrf))
            for key in _unique(nets):
                self.own.setdefault(did, {}).setdefault(key, []).append((dom, named, ifname, vrf))
                if named and dom != UNKNOWN_DOMAIN:
                    self.shared.setdefault(key, []).append((dom, True, did))

    @staticmethod
    def _closest(index, net, accept):
        """(prefijo, dominio o '', viene de zones_map) de la red más específica que contiene net; None si no hay."""
        v = int(net.network_address)
        for plen in range(net.prefixlen, -1, -1):
            found = [e for e in index.get((v >> (32 - plen) << (32 - plen), plen), ()) if accept(e)]
            if found:
                same = len(set(e[0] for e in found)) == 1 and (found[0][1] or found[0][0] != UNKNOWN_DOMAIN)
                return plen, found[0][0] if same else '', any(e[1] for e in found)
        return None

    def _interface(self, did, net, interfaz, vrf):
        mine = self.own.get(did, {})
        hit = self._closest(mine, net, lambda e: e[2] == interfaz) if interfaz else None
        if hit is None:
            known = (did, vrf) in self.vrfs   # el nombre de la tabla de rutas puede no ser el de una VRF
            hit = self._closest(mine, net, lambda e: e[1] and (not known or e[3] == vrf)) or \
                self._closest(mine, net, lambda e: not known or e[3] == vrf)
        return hit or self._closest(self.shared, net, lambda e: e[2] != did) or (-1, '', False)

    def of(self, did, net, interfaz, vrf):
        """El dominio, o '' si ni los mapas ni las interfaces lo dicen."""
        row, mapped = (self.resolver.map_row(net) if self.resolver is not None else None) or (None, '')
        longest = row.prefixlen if row else -1
        plen, dom, named = self._interface(did, net, interfaz, vrf)
        return dom if dom and named and plen >= longest else mapped or dom


def _inv_refs(*values):
    refs = []
    for v in values:
        refs += [x for x in _cell(v).split(';') if x]
    return ';'.join(_unique(refs)[:4])


def inventario_ip_rows(run, tables):
    """Tabla inventario_ip: una fila por (dirección, equipo, rol, contexto) a partir de las demás tablas."""
    def g(r, k):
        return _cell(r.get(k, ''))

    domains = _InvDomains(getattr(run, 'resolver', None), tables['interfaces'])
    platform = dict((g(r, 'device_id'), g(r, 'platform')) for r in tables['devices'])
    connected = {}     # device_id -> [(red, vrf, interfaz)]
    if_domain = {}     # (device_id, interfaz) -> dominio
    for r in tables['interfaces']:
        did, ifname = g(r, 'device_id'), g(r, 'interface')
        if g(r, 'domain') and g(r, 'domain') != UNKNOWN_DOMAIN:
            if_domain[(did, ifname)] = g(r, 'domain')
        for net in _inv_connected(r):
            connected.setdefault(did, []).append((net, g(r, 'vrf'), ifname))
    rows = {}

    def add(did, kind, v, plen, rol, tabla, ref, interfaz='', vrf='', mac='', detalle='', domain=None):
        net = ipaddress.IPv4Network((v, plen), strict=False)
        if kind == 'network':
            red = str(net)
        else:
            addr = ipaddress.IPv4Address(v)
            cands = [c for c in connected.get(did, []) if addr in c[0]]
            cands.sort(key=lambda c: (-c[0].prefixlen, c[1] != vrf, c[2]))
            red = str(cands[0][0]) if cands else ''
        if not domain:
            domain = domains.of(did, net, interfaz, vrf) or if_domain.get((did, interfaz)) or UNKNOWN_DOMAIN
        row = {'ip': str(ipaddress.IPv4Address(v)), 'prefix_len': str(plen), 'type': kind, 'role': rol,
               'device_id': did, 'interface': interfaz, 'vrf': vrf, 'mac': mac, 'network': red, 'domain': domain,
               'detail': detalle, 'source_table': tabla}
        key = tuple(row[c] for c in TABLE_COLUMNS['ip_inventory'] if c not in ('source_ref', 'vendor'))
        prev = rows.get(key)
        row['source_ref'] = _inv_refs(prev['source_ref'] if prev else '', ref)
        rows[key] = row

    def add_text(did, text, rol, tabla, ref, **kw):
        for kind, v, plen in inv_addresses(text):
            add(did, kind, v, plen, rol, tabla, ref, **kw)

    for r in tables['interfaces']:
        did, ifname, ref = g(r, 'device_id'), g(r, 'interface'), g(r, 'source_ref')
        kw = {'interfaz': ifname, 'vrf': g(r, 'vrf'), 'domain': g(r, 'domain') or UNKNOWN_DOMAIN}
        add_text(did, g(r, 'ipv4'), 'interface', 'interfaces', ref, **kw)
        for sec in [x.strip() for x in g(r, 'secondary_ips').split(';') if x.strip()]:
            add_text(did, sec, 'secondary', 'interfaces', ref, **kw)
        for n in _inv_connected(r):
            if _inv_keep('network', int(n.network_address), n.prefixlen):
                add(did, 'network', int(n.network_address), n.prefixlen, 'connected_network', 'interfaces', ref, **kw)
        add_text(did, g(r, 'standby_ip'), 'standby', 'interfaces', ref, **kw)
        for vip in [x for x in g(r, 'vip').split(';') if x]:
            add_text(did, vip, 'vip', 'interfaces', ref, **kw)
    if_refs = dict(((g(r, 'device_id'), g(r, 'ipv4')), g(r, 'source_ref')) for r in tables['interfaces'])
    for r in tables['devices']:
        did, mip = g(r, 'device_id'), g(r, 'management_ip')
        add_text(did, mip, 'management', 'devices', if_refs.get((did, mip.split('/')[0]), ''))
    for r in tables['arp']:
        add_text(g(r, 'device_id'), g(r, 'ip'), 'arp', 'arp', g(r, 'source_ref'), interfaz=g(r, 'interface'),
                 vrf=g(r, 'vrf'), mac=g(r, 'mac'))
    for r in tables['neighbors']:
        did, ref, proto = g(r, 'device_id'), g(r, 'source_ref'), g(r, 'protocol')
        kw = {'interfaz': g(r, 'local_interface'),
              'detalle': ' '.join(x for x in (proto, g(r, 'remote_name')) if x)}
        if proto in ('hsrp', 'vrrp'):
            # IOS no llena standby_ip/vip de interfaces: la IP del grupo es la virtual y 'standby=<ip>' (show standby
            # brief) es el router en espera; 'active=<ip>' es un vecino.
            add_text(did, g(r, 'neighbor_ip'), 'vip', 'neighbors', ref, **kw)
            for part in g(r, 'remote_name').split(';'):
                k, _s, val = part.strip().partition('=')
                if k in ('standby', 'active'):
                    add_text(did, val, 'standby' if k == 'standby' else 'neighbor', 'neighbors', ref, **kw)
            continue
        add_text(did, g(r, 'neighbor_ip'), 'neighbor', 'neighbors', ref, **kw)
    for r in tables['routes']:
        did, ref, kw = g(r, 'device_id'), g(r, 'source_ref'), {'interfaz': g(r, 'interface'), 'vrf': g(r, 'table')}
        if g(r, 'prefix_len').isdigit() and is_ipv4(g(r, 'prefix')) and int(g(r, 'prefix_len')) <= 32:
            n = ipaddress.IPv4Network((ip_to_int(g(r, 'prefix')), int(g(r, 'prefix_len'))), strict=False)
            if _inv_keep('network', int(n.network_address), n.prefixlen):   # fuera 0.0.0.0/0
                add(did, 'network', int(n.network_address), n.prefixlen, 'routed_network', 'routes', ref,
                    detalle=g(r, 'protocol'), **kw)
        add_text(did, g(r, 'next_hop'), 'next_hop', 'routes', ref, **kw)
    for r in tables['vpn_peers']:
        did, ref = g(r, 'device_id'), g(r, 'source_ref')
        kw = {'interfaz': g(r, 'interface'), 'detalle': g(r, 'kind')}
        add_text(did, g(r, 'peer'), 'vpn_peer', 'vpn_peers', ref, **kw)
        add_text(did, g(r, 'local_address'), 'vpn_local', 'vpn_peers', ref, **kw)
        add_text(did, g(r, 'remote_networks'), 'vpn_remote_network', 'vpn_peers', ref, **kw)
    for r in tables['ntp_associations']:
        add_text(g(r, 'device_id'), g(r, 'server'), 'ntp', 'ntp_associations', g(r, 'source_ref'))
    for r in tables['mgmt_plane']:
        add_text(g(r, 'device_id'), g(r, 'value_sanitized'), 'management_service', 'mgmt_plane', g(r, 'evidence'),
                 detalle=g(r, 'item'))
    for r in tables['nat_rules']:
        did, ref, det = g(r, 'device_id'), g(r, 'source_ref'), 'section %s, line %s' % (g(r, 'section'), g(r, 'line'))
        add_text(did, g(r, 'original'), 'nat_original', 'nat_rules', ref, detalle=det)
        add_text(did, g(r, 'translated'), 'nat_translated', 'nat_rules', ref, detalle=det)
    for r in tables['objects']:
        rol = 'acp_object' if platform.get(g(r, 'device_id')) == ACP_PLATFORM else 'object'
        add_text(g(r, 'device_id'), g(r, 'members'), rol, 'objects', g(r, 'source_ref'), detalle=g(r, 'name'))
    agg = collections.OrderedDict()   # flujos: (equipo, rol, ip) -> [conexiones, flujos, refs]
    for r in tables['flows']:
        for col, rol in (('src_ip', 'flow_source'), ('dst_ip', 'flow_destination')):
            for kind, v, _plen in inv_addresses(g(r, col)):
                if kind != 'host':
                    continue
                a = agg.setdefault((g(r, 'device'), rol, v), [0, 0, []])
                a[0] += to_int(g(r, 'connections'), 0) or 0
                a[1] += 1
                a[2].append(g(r, 'source_ref'))
    for (did, rol, v), (conn, nflows, refs) in agg.items():
        add(did, 'host', v, 32, rol, 'flows', _inv_refs(*refs),
            detalle='%d connection%s in %d flow%s' % (conn, '' if conn == 1 else 's', nflows, '' if nflows == 1 else 's'))
    out = list(rows.values())
    out.sort(key=lambda r: (0 if r['type'] == 'network' else 1, ip_to_int(r['ip']), int(r['prefix_len']),
                            r['device_id'], r['role'], r['interface'], r['detail'], r['vrf'], r['mac'], r['network'],
                            r['domain'], r['source_table'], r['source_ref']))
    fill_vendors(getattr(run, 'vendors', None), out)   # 1.8.0 (R-12)
    if getattr(run, 'resolver', None) is not None:   # es la última tabla que mira los mapas
        map_notices(run, dict(tables, ip_inventory=out))
    return out


def inventario_resumen(tables):
    """(hosts únicos, redes únicas, filas) de inventario_ip."""
    rows = tables.get('ip_inventory', [])
    hosts = set(r['ip'] for r in rows if r['type'] == 'host')
    redes = set((r['ip'], r['prefix_len']) for r in rows if r['type'] == 'network')
    return len(hosts), len(redes), len(rows)


def inventario_linea(tables):
    h, m, k = inventario_resumen(tables)   # TX-29: singular y plural
    return 'IP inventory: %d unique %s and %d unique %s (%d %s)' % (
        h, 'host' if h == 1 else 'hosts', m, 'network' if m == 1 else 'networks', k, 'row' if k == 1 else 'rows')
