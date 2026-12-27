# -*- coding: utf-8 -*-
"""Dominios de red: heurística, DomainResolver, dominios por interfaz"""

import csv
import ipaddress
import os
import re

from .constantes import DOMAINS, INFERRED_SOURCE, VRF_SOURCE, FatalError, UNKNOWN_DOMAIN
from .util import _cell, fs_path, host_key, host_name, same_host
from .ipv4 import iface_net, ip_to_int, is_private, make_net
from .modelo import FREE_NAMES, expand_iface, iface_key


# =============================================================================
# DOMINIOS (sección 8)
# =============================================================================

def domain_heuristic(name):
    """Heurística por nombre (fuente=INFERIDO). Devuelve dominio o None."""
    if not name:
        return None
    up = name.upper()
    tokens = set(t for t in re.split(r'[^A-Z0-9]+|(?<=[A-Z])(?=\d)|(?<=\d)(?=[A-Z])', up) if t)

    def has(longs, shorts):
        return any(x in up for x in (longs or ())) or any(x in tokens for x in (shorts or ()))

    if has(('OUTSIDE', 'INTERNET'), ('WAN', 'ISP')):
        return 'EXTERNAL'
    if has(('MGMT', 'MANAGEMENT', 'DIAGNOSTIC'), ('OOB',)):
        return 'MGMT'
    if 'OT' in tokens and 'DMZ' in up:
        return 'OT-DMZ'
    if has(('SCADA',), ('OT', 'ICS', 'PLC')):
        return 'OT'
    if has(('USER', 'CORP'), ('IT',)):
        return 'IT'
    return None


VRF_PREFIX = 'vrf:'   # 1.8.0 (R-06): fila de --zones que asigna el dominio por VRF
LOOPBACK_NET = ipaddress.IPv4Network('127.0.0.0/8')
ZONE_SOURCES = ('zones_map', VRF_SOURCE)   # el dominio lo dio una fila de --zones, por nombre o por VRF
MAP_NOTICES_MAX = 20   # filas de los mapas que no se usaron y se nombran en run.log
CONTRADICTORY = 'its rows give different domains'
SHARED = 'the name %s can be more than one device; write the full name'


def _device(name):
    """El equipo de una fila, como su device_id: sin dominio. Una política ACP (acp-...) no es un hostname."""
    n = (name or '').lower()
    return n if n == '*' or n.startswith('acp-') else host_key(n)


def _full_name(name):
    """El nombre completo de un equipo (fw1.planta.local); vacío si solo trae el corto."""
    n = (name or '').strip().lower().split('/')[0]
    return n if n and _device(n) != n else ''


def _agreed(rows):
    """{llave: dominio} en el orden de las filas; UNKNOWN si dos filas de la misma llave dan dominios distintos."""
    out = {}
    for key, dom in rows:
        out[key] = dom if out.get(key, dom) == dom else UNKNOWN_DOMAIN
    return out


def _cut(value, plen):
    """La red de ese largo que contiene la dirección, como (entero, largo)."""
    return value >> (32 - plen) << (32 - plen), plen


def connected_nets(rec):
    """Redes conectadas de una interfaz (menos de /32): la de su dirección y las de sus secundarias con prefijo."""
    nets = [iface_net(rec)] + [make_net(x) for x in rec.get('secondary') or () if '/' in x]
    return [n for n in nets if n is not None and n.prefixlen < 32]


class DomainResolver(object):
    """Resuelve el dominio de una interfaz, zona o IP: --zones (nombre y luego VRF), --networks, heurística,
    DESCONOCIDO."""

    def __init__(self, zones_rows, network_rows):
        self.rows = [(_full_name(dev), _device(dev), name, dom, dev) for dev, name, dom in zones_rows]
        self._keys = [iface_key(r[2]) for r in self.rows]
        self.same_name = {}   # C-14: equipo separado de otro con su mismo nombre ('sw1 (2)') -> ese nombre, el de sus filas
        self._names = {}   # device_id -> nombres completos con los que se capturó
        self._free = set()   # equipos donde el nombre de una interfaz es libre
        self.used = set()   # posición en rows y redes de nets que coincidieron con algo
        self.refused = {}   # posición en rows o red -> por qué no se aplicó
        self.zones, self.vrfs = [], []   # (equipo sin dominio, nombre, dominio), una vez cada una
        for k, dom in _agreed(((r[1], r[0], r[2]), r[3]) for r in self.rows).items():
            vrf = k[2].startswith(VRF_PREFIX)
            (self.vrfs if vrf else self.zones).append((k[0], k[2][len(VRF_PREFIX):] if vrf else k[2], dom))
        nets = _agreed(network_rows)
        for n, dom in network_rows:
            if nets[n] != dom:
                self.refused[n] = CONTRADICTORY
        self.nets = sorted(nets.items(), key=lambda x: -x[0].prefixlen)

    def learn(self, dev):
        """Lo que hay que saber de un equipo capturado para leer sus filas: sus nombres completos y si nombra libremente."""
        own = self.same_name.get(dev.device_id, dev.device_id)
        self._names[dev.device_id] = set(_full_name(h) for _s, h in dev.hostnames if same_host(host_name(h), own)) - {''}
        if dev.platform in FREE_NAMES:
            self._free.add(dev.device_id)

    @staticmethod
    def load_zones(path):
        rows = []
        if not path:
            return rows
        if not os.path.isfile(fs_path(path)):
            raise FatalError('--zones does not exist.')
        with open(fs_path(path), 'r', encoding='utf-8-sig', newline='') as fh:
            rd = csv.DictReader(fh)
            cols = set((c or '').strip().lower() for c in (rd.fieldnames or []))
            if not {'interface_or_zone', 'domain'} <= cols:
                raise FatalError('--zones must have the columns device,interface_or_zone,domain (missing: %s).'
                                 % ', '.join(sorted({'interface_or_zone', 'domain'} - cols)))
            for rec in rd:
                rec = dict((k.strip().lower(), (v or '').strip()) for k, v in rec.items() if k)
                dom = rec.get('domain', '').upper()
                if dom not in DOMAINS:
                    raise FatalError('Invalid domain in --zones: %s' % dom)
                name = rec.get('interface_or_zone', '')
                if name.lower().startswith(VRF_PREFIX):   # 1.8.0 (R-06): el nombre, como se escribió, para run.log
                    name = VRF_PREFIX + name[len(VRF_PREFIX):].strip()
                    if name == VRF_PREFIX:
                        raise FatalError('Invalid row in --zones: vrf: without a name (use vrf:<name>).')
                else:
                    name = name.lower()
                rows.append((rec.get('device', '*').lower() or '*', name, dom))
        return rows

    @staticmethod
    def load_networks(path):
        rows = []
        if not path:
            return rows
        if not os.path.isfile(fs_path(path)):
            raise FatalError('--networks does not exist.')
        with open(fs_path(path), 'r', encoding='utf-8-sig', newline='') as fh:
            for rec in csv.DictReader(fh):
                rec = dict((k.strip().lower(), (v or '').strip()) for k, v in rec.items() if k)
                dom = rec.get('domain', '').upper()
                net = make_net(rec.get('cidr', ''))
                if net is None or dom not in DOMAINS:
                    raise FatalError('Invalid row in --networks (cidr or domain).')
                rows.append((net, dom))
        return rows

    def _pick(self, device, rank):
        """Dominio de las filas que coinciden, sin que cuente su orden; rank(i) es 0 si la fila i trae el nombre igual, 1 si lo
        trae en otra forma y None si es otro. Gana la fila con el nombre completo del equipo, luego la que trae el corto y luego
        la de '*'. Si el corto puede ser de dos equipos o las filas se contradicen, no se aplica ninguna: UNKNOWN."""
        d = self.same_name.get(device, _device(device))
        names = self._names.get(device if device in self.same_name else d) or {_full_name(device)} - {''}
        mine = names | {d}
        hits, own = {}, set()   # nombre completo, '' (el corto) o '*' -> [(rank, posición)]; los completos de sus filas
        for i, (full, short, _name, _dom, _dev) in enumerate(self.rows):
            if short not in ('*', d) and not any(same_host(full or short, n) for n in mine):
                continue
            own.add(full)
            if rank(i) is not None:
                hits.setdefault('*' if short == '*' else full, []).append((rank(i), i))
        if not hits:
            return None
        if names:
            groups = set(next((k for k in (n, '', '*') if k in hits), None) for n in names)
            shared = len(names) > 1 and '' in groups
        else:   # solo se sabe el corto
            groups, full = set(hits) - {'*'} or {'*'}, own - {''}
            shared = len(full) > 1 and '*' not in groups and groups != full
        found, doms = [], set()
        for k in groups:
            best = [i for r, i in hits.get(k, ()) if r == min(hits[k])[0]]
            found += best
            doms.update([self.rows[i][3] for i in best] or [None])
            self.used.update(i for _r, i in hits.get(k, ()))   # también la que no gana: su nombre sí existe
        self.used.update(i for _r, i in hits.get('*', []) + hits.get('', []))
        if not shared and len(doms) == 1:
            return doms.pop()
        for i in found:
            self.refused[i] = SHARED % d if shared or len(groups) > 1 else CONTRADICTORY
        return UNKNOWN_DOMAIN

    def by_name(self, device, name, forms=False):
        """Dominio de una fila de zones_map por nombre. Con forms, el nombre de una interfaz vale en cualquiera de sus formas
        (Gi1/0/1, Vlan 10), salvo donde es libre: eth1 de EdgeOS no es Ethernet1 (1.8.0)."""
        if not name:
            return None
        n, key = name.lower(), iface_key(name)
        if not forms or _device(device) in self._free or name == n and expand_iface(n).lower() != n:
            key = None
        return self._pick(device, lambda i: 0 if self.rows[i][2] == n else 1 if key and self._keys[i] == key else None)

    def by_vrf(self, device, vrf):
        """Dominio de una fila vrf:<nombre>, sin distinguir mayúsculas."""
        want = VRF_PREFIX + (vrf or '').lower()
        return self._pick(device, lambda i: 0 if self.rows[i][2].lower() == want else None) if vrf else None

    def map_row(self, net):
        """(red, dominio) de la fila más específica de networks_map que contiene la red; None si no hay."""
        if net.subnet_of(LOOPBACK_NET):
            return None  # el loopback es interno al equipo: no se clasifica por --networks
        for n, dom in self.nets:
            if net.subnet_of(n) and (n.prefixlen or not is_private(net)):
                self.used.add(n)
                return n, dom   # 1.8.0: una dirección privada nunca cae en la fila 0.0.0.0/0
        return None

    def by_ip(self, addr):
        net = make_net(addr) if isinstance(addr, str) else addr
        row = self.map_row(net) if net is not None else None
        return row[1] if row else None

    def domains_of(self, net, ifaces=()):
        """1.8.0: todos los dominios que toca una red, {dominio: fuente}: el de la red más específica que la contiene y los de
        las filas e interfaces que contiene ella. Entre una fila de --networks y la red conectada de una interfaz con dominio de
        --zones gana la más específica; con el mismo largo, la interfaz. Un dominio supuesto nunca le gana a la fila ni quita el
        de una zona que también la contiene: valen los dos. Una interfaz cuya fila no se pudo aplicar cuenta como UNKNOWN. Si
        nada la contiene, el resto de la red es UNKNOWN: lo que contiene no dice de quién es lo demás."""
        row = self.map_row(net)
        holds, near, zoned = [], {}, set()
        for rec in ifaces:
            dom, src = rec['domain'], rec['domain_source'] or 'connected network'
            if dom in (UNKNOWN_DOMAIN, '', None) and src not in ZONE_SOURCES:
                continue
            for n in connected_nets(rec):
                if net.subnet_of(n):
                    holds.append((n.prefixlen, dom, src))
                elif n.subnet_of(net) and not rec['management_only']:
                    near.setdefault(dom, set()).add(src)
                    if src in ZONE_SOURCES:
                        zoned.add(n)
        longest = max([h[0] for h in holds if h[2] in ZONE_SOURCES] or [-1])
        if row and longest < row[0].prefixlen:
            best = [(row[1], 'networks_map')]
        else:
            best = [(d, src) for n, d, src in holds if (n == longest if src in ZONE_SOURCES else n >= longest and not row)]
        out = {}
        for n, d in self.nets:
            if n != net and n.subnet_of(net):
                self.used.add(n)
                if n not in zoned:
                    out[d] = 'networks_map'
        for d, src in best:
            near.setdefault(d, set()).add(src)
        for d, srcs in near.items():   # el nombre (INFERIDO) solo si nada más lo dice, en cualquier orden
            out.setdefault(d, sorted(srcs, key=lambda x: (x == INFERRED_SOURCE, x))[0])
        if not best:
            out[UNKNOWN_DOMAIN] = ''
        return out

    def named_domains(self):
        """1.8.0: los dominios que nombran los mapas y EXTERNAL; vacío sin mapas."""
        doms = set(d for _n, d in self.nets) | set(r[3] for r in self.rows)
        return doms | {'EXTERNAL'} if doms else doms

    def resolve_iface(self, device, rec):
        """Dominio de una interfaz: (dominio, fuente)."""
        names = (rec.get('nameif'), rec.get('alias'))   # 1.8.0: pfSense tiene el nombre interno (opt1) y el visible
        found = [self.by_name(device, x) for x in names] + [self.by_name(device, rec.get('interface'), True)]
        for dom in found:   # se buscan todos: la fila que no gana también coincidió
            if dom:
                return dom, 'zones_map'
        dom = self.by_vrf(device, rec.get('vrf'))
        if dom:
            return dom, VRF_SOURCE
        if rec.get('ipv4') and rec.get('prefix_len') not in ('', None):
            dom = self.by_ip('%s/32' % rec['ipv4'])
            if dom:
                return dom, 'networks_map'
        elif rec.get('ipv4'):
            dom = self.by_ip(rec['ipv4'])
            if dom:
                return dom, 'networks_map'
        for name in names + (rec.get('interface'), rec.get('vrf')):
            dom = domain_heuristic(name)
            if dom:
                return dom, INFERRED_SOURCE
        return UNKNOWN_DOMAIN, ''

    def resolve_zone(self, device, zone):
        """Dominio de una zona o nameif: (dominio, fuente)."""
        dom = self.by_name(device, zone)
        if dom:
            return dom, 'zones_map'
        dom = domain_heuristic(zone)
        if dom:
            return dom, INFERRED_SOURCE
        return UNKNOWN_DOMAIN, ''


def iface_domain(run, dev, name):
    """Dominio de una interfaz por nameif/zona o nombre de interfaz."""
    rec = dev.iface_by_nameif(name)
    if rec is None:
        k = iface_key(name)
        rec = dev.ifaces.get(k)
    if rec is not None:
        return rec['domain'], rec['domain_source']
    return run.resolver.resolve_zone(dev.device_id, name)


def map_notices(run, tables):
    """1.8.0: las filas de los mapas que no coincidieron con nada en la corrida y las redes escritas sin su largo, en run.log
    (las de vrf: las nombra interface_vrfs). Los nombres y las direcciones que nadie resolvió se buscan en las tablas."""
    res = run.resolver
    out = ['zones_map.csv: %s,%s was not applied: %s' % (res.rows[i][4], res.rows[i][2], res.refused[i])
           for i in range(len(res.rows)) if i in res.refused]
    nets = sorted(n for n, _dom in res.nets)
    out += ['networks_map.csv: %s was not applied: %s' % (n, res.refused[n]) for n in nets if n in res.refused]
    out += ['networks_map.csv: %s is read as one host (/32); add the length if it is a network' % n.network_address
            for n in nets if n.prefixlen == 32 and str(n).endswith('.0/32')]
    zones = set()   # (equipo, zona) de las reglas y los eventos; las del PDF de la política valen para cualquier equipo
    for table, device in (('policy_rules', 'device_id'), ('flows', 'device')):
        for r in tables.get(table, ()):
            did = _device(r.get(device))
            for z in re.split(r'[;,]', ';'.join(_cell(r.get(c, '')) for c in ('src_zones', 'dst_zones', 'src_zone', 'dst_zone'))):
                zones.add(('*' if did.startswith('acp-') else did, z.strip().lower()))
    names = set(z for _did, z in zones)
    for i, (_full, dev, name, _dom, written) in enumerate(res.rows):
        if i not in res.used and not name.startswith(VRF_PREFIX) and \
                not (name in names if dev == '*' else zones & {(dev, name), ('*', name)}):
            out.append('zones_map.csv: %s,%s did not match any interface or zone' % (written, name))
    left = dict(((int(n.network_address), n.prefixlen), n) for n in nets if n not in res.used)
    seen = set((ip_to_int(r['ip']), int(r['prefix_len'])) for r in tables.get('ip_inventory', ())) if left else set()
    met = set(k for k in left if any(_cut(k[0], p) in seen for p in range(k[1] + 1)))   # dentro de una red vista
    lengths = set(p for _v, p in left)
    for v, plen in seen:
        met.update(_cut(v, p) for p in lengths if p <= plen)
    out += ['networks_map.csv: %s did not match any address' % n for k, n in sorted(left.items()) if k not in met]
    for line in out[:MAP_NOTICES_MAX]:
        run.log(line)
    if len(out) > MAP_NOTICES_MAX:
        run.log('zones_map.csv, networks_map.csv: %d more rows like these' % (len(out) - MAP_NOTICES_MAX))


def all_domains(run, dev):
    """Dominios de todas las interfaces con nameif (no management-only) o, si no hay, con IP no loopback. Sin interfaces a
    la vista (FTD por consola), los de los mapas y EXTERNAL (1.8.0)."""
    doms = set()
    srcs = set()
    named = [r for r in dev.ifaces.values() if r['nameif'] and not r['management_only'] and
             dev.platform in ('cisco_asa', 'cisco_ftd')]
    if named:
        for r in named:
            doms.add(r['domain'])
            srcs.add(r['domain_source'])
    else:
        for r in dev.ifaces.values():
            if r['ipv4'] and not r['ipv4'].startswith('127.') and r['admin'] not in ('disabled',):
                if r['management_only'] and dev.platform in ('cisco_asa', 'cisco_ftd'):
                    continue
                doms.add(r['domain'])
                srcs.add(r['domain_source'])
    if not doms:
        doms = run.resolver.named_domains()
        srcs = {'networks_map' if run.resolver.nets else 'zones_map'} if doms else set()
    return doms or {UNKNOWN_DOMAIN}, srcs
