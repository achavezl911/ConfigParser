# -*- coding: utf-8 -*-
"""Topología, matriz de segmentación, desfase de reloj, ciclo de vida y grafo OSPF"""

import collections
import csv
import datetime
import ipaddress
import os
import re

from .constantes import INFERRED_SOURCE, UNKNOWN_DOMAIN, FatalError
from .util import (dot_id, fs_path, host_key, host_name, is_mac_name, longest_names, names_of, norm_space, normalize_cisco_timestamp, ref, same_host,
                   si_no, to_int)
from .ipv4 import is_ipv4, make_net
from .comandos import patron_exclusion
from .modelo import expand_iface, iface_key
from .parsers.comunes import TZ_OFFSETS, expand_vlan_list, nombre_iface
from .parsers.cisco import config_iface_vrf, config_syslog_server
from .parsers.conmutacion import config_span
from .politicas.vistas import entry_ifs, passes_on
from .consolidacion import interface_management_ip


# =============================================================================
# TOPOLOGÍA LÓGICA
# =============================================================================

def _topo_ifname(dev, name):
    """Nombre de interfaz para la topología (1.2.5): el de la interfaz del equipo si se capturó; si no, la abreviatura
    de CDP/LLDP expandida ('Ten 1/1/1', 'Gig 0' -> TenGigabitEthernet1/1/1, GigabitEthernet0). Así un mismo enlace visto
    en la tabla breve y en el detalle no aparece dos veces."""
    if not name:
        return name
    if dev is not None:
        rec = dev.ifaces.get(iface_key(name.replace(' ', '')))
        if rec is not None:
            return rec['interface']
    if re.match(r'^[A-Za-z][A-Za-z-]*\s?\d[\d/.:]*$', name):
        joined = name.replace(' ', '')
        if expand_iface(joined) != joined:
            return expand_iface(joined)
    return name


# Protocolos en los que el vecino dice su nombre
NAMED_NEIGHBORS = ('cdp', 'lldp', 'ubnt', 'mndp')
# 1.8.0 (D-145): lo que se escribe cuando el vecino no dio nombre, y los nombres con los que sale de fábrica. Ninguno
# identifica a un equipo: dos vecinos que lo comparten no son el mismo
NO_NAME = frozenset(('', '-', '--', 'not advertised', 'unknown', 'none', 'null', 'n/a', 'unspecified', 'not available'))
FACTORY_NAMES = frozenset(('switch', 'router', 'firewall', 'ciscoasa', 'asa', 'firepower', 'nexus', 'cisco', 'dell', 'dellemc',
                           'force10', 'ftos', 'os10', 'mikrotik', 'routeros', 'ubnt', 'ubiquiti', 'edgerouter', 'edgeswitch',
                           'edgeos', 'unifi', 'pfsense', 'opnsense', 'vyos', 'hirschmann', 'localhost', 'default'))
LLDP_BRIEF_NAME = 20   # letras del nombre que caben en la tabla de 'show lldp neighbors' de IOS


def _said_name(nb):
    """El nombre que dijo un vecino CDP, LLDP, MNDP o de Ubiquiti, sin el número de serie de NX-OS; '' si no dijo ninguno
    (una MAC o 'not advertised' no lo son)."""
    raw = re.sub(r'\([^()]*\)$', '', norm_space(nb['remote_name'] or nb['neighbor_id'] or '')).strip()
    return '' if is_mac_name(raw) or raw.lstrip('- ').lower() in NO_NAME else raw


def _device_names(dev):
    """Los nombres de un equipo capturado, con su dominio; de un contexto de ASA, también el del equipo. De dos que son el mismo
    (same_host) vale el largo: con él ya no puede ser uno de otro dominio."""
    out = set()
    for _src, name in dev.hostnames:
        out.update((host_name(name), host_name(name.split('/')[0])))
    return set(n for longest in longest_names(sorted(out - {''})).values() for n in longest)


def _may_be(said, names):
    """True si el nombre que dijo el vecino puede ser de un equipo con esos nombres: igual, con un dominio de más o de menos,
    o solo su primera palabra (la tabla de RouterOS). Un equipo sin nombre conocido no lo contradice. Aquí vale cualquier cola tras
    el punto, no solo la de same_host: la IP o los puertos ya dicen cuál es."""
    return not names or any(n == said or said.startswith(n + '.') or n.startswith((said + '.', said + ' ')) for n in names)


class _Neighbors(object):
    """Decide a qué equipo capturado corresponde un vecino que dice su nombre (1.8.0, D-145). La IP sola no basta: en dos
    celdas iguales la misma IP es de dos equipos."""

    def __init__(self, devices, index):
        self.index = index
        self.names = dict((d.device_id, _device_names(d)) for d in devices)
        self.by_name = collections.defaultdict(set)
        for did, names in self.names.items():
            for n in names if any(same_host(did, x) for x in names) else names | {did}:
                self.by_name[n].add(did)
        self.first = collections.defaultdict(set)        # primera parte -> nombres que empiezan con ella
        for n in self.by_name:
            self.first[n.split('.')[0]].add(n)
        self.said = dict((d.device_id, [nb for nb in d.neighbors if nb['protocol'] in NAMED_NEIGHBORS]) for d in devices)
        self.doubts = {}                                 # nombre que puede ser de varios equipos capturados -> cuáles
        self.heard = set()                               # nombres enteros que dijo algún vecino
        self.heard_at = collections.defaultdict(set)     # los mismos, por equipo y puerto que los oyó
        for d in devices:
            for nb in d.neighbors:
                said = _said_name(nb) if nb['protocol'] in NAMED_NEIGHBORS else ''
                if said and not self.is_cut(nb, said) and host_key(said) not in FACTORY_NAMES:
                    self.heard.add(host_name(said))
                    self.heard_at[d.device_id, iface_key(nb['local_interface'] or '')].add(host_name(said))
        self.idents = self._idents()
        self.shared = set(d for d, names in self.names.items() for n in names if self._is_shared(n))

    def _is_shared(self, name):
        """True si los vecinos dan ese nombre con dominios distintos: no se sabe cuál es el del equipo."""
        longer = [n for n in self.heard if n.startswith(name + '.')]
        return len(longer) > 1 and len(longest_names(longer + [name])[name]) > 1

    def _idents(self):
        """Con qué nombre sale cada vecino que no se capturó: el corto, o el entero si el corto es de varios."""
        first = collections.defaultdict(list)
        for n in sorted(self.heard):
            first[n.split('.')[0]].append(n)
        groups = collections.defaultdict(list)
        for names in first.values():
            for n, longest in longest_names(names).items():
                groups[longest[0] if len(longest) == 1 else n].append(n)
        short = dict((g, min((host_key(n) for n in names), key=lambda x: (len(x), x))) for g, names in groups.items())
        times = collections.Counter(short.values())
        return dict((n, short[g] if times[short[g]] == 1 else g) for g, names in groups.items() for n in names)

    def owners(self, said):
        """Los equipos capturados que pueden llamarse así (same_host)."""
        return set().union(*(self.by_name[n] for n in names_of(said, self.first.get(said.split('.')[0], ()))))

    @staticmethod
    def is_cut(nb, said):
        """True si el nombre llena la columna de la tabla breve de LLDP de IOS: puede estar cortado. Solo el lector de esa
        tabla da capacidades sin la versión; los de HiOS, EdgeOS y Dell no dan capacidades, y el detallado da la versión."""
        return nb['protocol'] == 'lldp' and 'capabilities' in nb and 'remote_version' not in nb and \
            len(said) == LLDP_BRIEF_NAME

    @staticmethod
    def fits(said, names):
        """Los nombres que pueden ser el entero de uno cortado, también si se cortó dentro del dominio; uno que solo agrega
        el dominio a otro no es otro candidato."""
        cut = said.lower()
        out = set(n for n in names if n.startswith(cut) or cut.startswith(n + '.'))
        return set(n for n in out if not any(n.startswith(m + '.') for m in out))

    def sees(self, other, did):
        """True si algún vecino LLDP de other puede ser did, con el nombre entero o cortado."""
        own = self.names[did] | {did}
        return any(self.fits(said, own) if self.is_cut(x, said) else said and _may_be(host_name(said), own)
                   for x, said in ((x, _said_name(x)) for x in self.said[other] if x['protocol'] == 'lldp'))

    def names_whole(self, other, did, nb):
        """True si other vio a did con su nombre entero, por los mismos dos puertos por los que did vio a nb."""
        return any(said and not self.is_cut(x, said) and _may_be(host_name(said), self.names[did] | {did}) and
                   all(nb[p] and iface_key(nb[p]) == iface_key(x[q] or '') for p, q in (
                       ('local_interface', 'remote_interface'), ('remote_interface', 'local_interface')))
                   for x, said in ((x, _said_name(x)) for x in self.said[other]))

    def whole(self, did, nb, said):
        """El nombre entero de uno cortado, o None si no es seguro: el que se oyó en ese mismo puerto o, si no, el único que
        empieza así entre los equipos capturados y los demás vecinos. Nunca el del equipo que mira. Si el suyo también
        empieza así, puede haber más hermanos sin capturar y los puertos se repiten en un anillo: solo vale el que lo vio a
        él con su nombre entero. Un candidato con su LLDP capturado que no lo vio tampoco es, salvo que se llame así."""
        own = self.names[did] | {did}
        here = self.fits(said, self.heard_at[did, iface_key(nb['local_interface'] or '')]) - own
        if here:
            return here.pop() if len(here) == 1 else None
        found = self.fits(said, set(self.by_name) | self.heard) - own
        if self.fits(said, own):
            found = set(n for n in found if any(self.names_whole(d, did, nb) for d in self.owners(n)))
        if len(found) != 1:
            return None
        name = found.pop()
        unseen = any(any(x['protocol'] == 'lldp' for x in self.said[d]) and not self.sees(d, did)
                     for d in self.owners(name))
        return name if name == said.lower() or not unseen else None

    def resolve(self, did, nb):
        """(device_id o None, nombre que lo identifica o '' si no tiene uno propio)."""
        said = _said_name(nb)
        by_ip = self.index.get(nb['neighbor_ip'] or '', set()) - {did}
        if len(self.index.get(nb['neighbor_ip'] or '', ())) != 1:
            by_ip = set()
        if not said:
            raw = (nb['remote_name'] or nb['neighbor_id'] or '').strip()
            ident = raw.lower() if is_mac_name(raw) else '' if raw else nb['neighbor_ip']
            return next(iter(by_ip), None), ident
        if is_ipv4(said):
            found = self.index.get(said, set())
            return next(iter(found)) if len(found) == 1 and did not in found else next(iter(by_ip), None), said
        key = host_name(said)
        same = set(d for d in by_ip if _may_be(key, self.names[d]))
        if host_key(said) in FACTORY_NAMES:
            return next(iter(same), None), ''
        if self.is_cut(nb, said):
            key = self.whole(did, nb, said)
            if key is None:
                return None, ''   # puede ser de varios: no identifica
        found, ident = self.owners(key), self.idents.get(key, key)
        if len(found) == 1 and did not in found:
            if same or not found & self.shared or any(n.startswith(key) for d in found for n in self.names[d]):
                return next(iter(found)), ident
            self.doubts[ident] = sorted(found)
        if not same and len(set(max(self.names[d] or {d}, key=lambda n: (len(n), n)) for d in found - {did})) > 1:
            self.doubts[ident] = sorted(found - {did})   # con el mismo nombre entero ya avisó Run.formar_equipos
        return next(iter(same), None), ident


def _join_ports(a, b):
    """Une dos juegos de puertos {(lado, llave): nombre}; de un puerto escrito de dos maneras queda siempre la misma."""
    out = dict(a)
    for k, name in b.items():
        out[k] = max(out.get(k, name), name, key=lambda x: (len(x), x))
    return out


def _port_key(name):
    """Llave de un puerto para emparejarlo. RouterOS puede dar 'ether1,bridge1': vale el puerto, no el bridge, que es de
    varios enlaces."""
    parts = name.split(',')
    return iface_key(next((x for x in parts if not x.lower().startswith('bridge')), parts[0]))


def _known_ports(dev):
    """Llaves de los puertos que se conocen de un equipo: sus interfaces y aquellos por los que vio un vecino."""
    return set(dev.ifaces) | set(_port_key(nb['local_interface']) for nb in dev.neighbors if nb['local_interface'])


def _said_port(dev, name, known):
    """El puerto que anunció un vecino capturado, con el nombre que le da él: RouterOS anuncia 'bridge1/ether5' por ether5."""
    tail = (name or '').partition('/')[2]
    if tail[:1].isalpha() and iface_key(name) not in known and iface_key(tail) in known:
        name = tail
    return _topo_ifname(dev, name)


def _pair_links(seen, known):
    """Los enlaces entre dos equipos, de lo que vio cada vecino: [(puertos de a, puertos de b, protocolos, referencias)].
    seen: (lado que lo vio, sus puertos, protocolo, referencia); known: los puertos conocidos de cada lado. Dos
    observaciones con un puerto en común son del mismo enlace. Si el puerto anunciado no es uno conocido del otro equipo (la
    MAC del puerto, un número) no se sabe con cuál va: lo que quedó así de los dos lados se junta en una fila, para no
    contar un enlace dos veces. Lo que no dice puerto remoto (OSPF, BGP) se suma al enlace si hay uno solo; si hay varios,
    queda en su propia fila."""
    links = []    # [puertos {(lado, llave): nombre}, protocolos, referencias, lados que lo vieron]
    for who, ports, proto, where in seen:
        new = [dict(((side, _port_key(name)), name) for side, name in ports if name), {proto}, [where], {who}]
        rest = []
        for x in links:
            if set(x[0]) & set(new[0]):
                new = [_join_ports(x[0], new[0]), x[1] | new[1], x[2] + new[2], x[3] | new[3]]
            else:
                rest.append(x)
        links = rest + [new]
    alone, groups, unpaired = [], [], ([], [])
    for x in links:
        if len(set(side for side, _k in x[0])) < 2 and not (x[0] and x[1] & {'cdp', 'lldp'}):
            alone.append(x)
        elif len(x[3]) == 1 and not any(side not in x[3] and k in known[side] for side, k in x[0]):
            unpaired[min(x[3])].append(x)
        else:
            groups.append([x])
    if unpaired[0] and unpaired[1]:
        groups.append(unpaired[0] + unpaired[1])
    else:
        groups.extend([x] for x in unpaired[0] + unpaired[1])
    if len(groups) <= 1:
        groups = [links]
    elif alone:
        groups.append(alone)
    out = []
    for g in groups:
        ports = [set(), set()]
        for x in g:
            for (side, _k), name in x[0].items():
                ports[side].add(name)
        out.append((ports[0], ports[1], set().union(*(x[1] for x in g)), [r for x in g for r in x[2]]))
    return out


def build_topology(run, devices):
    """Resuelve vecinos contra equipos capturados (hostname, router-id, IP de interfaz o de gestión). 1.8.0 (D-145): una
    fila por enlace entre dos equipos capturados, y un vecino con nombre no se resuelve solo por su IP (_Neighbors)."""
    index = collections.defaultdict(set)
    by_id = dict((d.device_id, d) for d in devices)
    for dev in devices:
        did = dev.device_id
        index[did].add(did)
        for _src, name in dev.hostnames:
            index[host_key(name)].add(did)
        for key in ('ospf_router_id', 'bgp_router_id'):
            for e in dev.cfg.get(key, []):
                index[e['value']].add(did)
        if dev.facts.get('bgp_router_id'):
            index[dev.facts['bgp_router_id']].add(did)
        for rec in dev.ifaces.values():
            if rec['admin'] == 'disabled':
                continue
            for ip in [rec['ipv4'], rec['standby_ip']] + [s.split('/')[0] for s in rec['secondary']]:
                if is_ipv4(ip) and not ip.startswith('127.') and ip != '0.0.0.0':
                    index[ip].add(did)
        mip = str(dev.facts.get('management_ip', '')).split('/')[0]
        if is_ipv4(mip):
            index[mip].add(did)

    def lookup(value):
        s = index.get(value)
        if s and len(s) == 1:
            return next(iter(s))
        return None

    named = _Neighbors(devices, index)
    known = dict((d.device_id, _known_ports(d)) for d in devices)
    pairs = collections.OrderedDict()
    unresolved = collections.OrderedDict()
    for dev in devices:
        did = dev.device_id
        for nb in dev.neighbors:
            proto = nb['protocol']
            if proto in ('hsrp', 'vrrp', 'vpc', 'vlt'):
                continue  # grupos de redundancia y pares de chasis: no son adyacencias resolubles por nombre/IP
            # nombre completo de la interfaz local (Gi1/0/46 -> GigabitEthernet1/0/46)
            local = _topo_ifname(dev, nb['local_interface'])
            if proto in NAMED_NEIGHBORS:
                target, ident = named.resolve(did, nb)
            else:
                cands = [nb['neighbor_ip'], nb['neighbor_id']] if proto == 'bgp' else [nb['neighbor_id'], nb['neighbor_ip']]
                ident = cands[0] or cands[1]
                target = next((t for t in (lookup(c) for c in cands if c) if t and t != did), None)
            if target:
                pair = tuple(sorted((did, target)))
                side = pair.index(did)
                remote = _said_port(by_id[target], nb['remote_interface'], known[target])
                pairs.setdefault(pair, []).append((side, ((side, local), (1 - side, remote)), proto, nb['ref']))
                continue
            remote = _topo_ifname(None, nb['remote_interface'])
            key = (proto, ident)
            if not ident and proto in NAMED_NEIGHBORS:
                # Sin nombre propio: un nodo por vecino y puerto
                said = norm_space(nb['remote_name'] or nb['neighbor_id'] or '').lstrip('- ') or 'no name'
                key = (proto, said, did, local or nb['ref'], iface_key(remote or ''))
            u = unresolved.setdefault(key, {'seen_by': set(), 'ifaces': set(), 'remote': set(), 'refs': []})
            u['seen_by'].add(did)
            u['refs'].append(nb['ref'])
            if local:
                u['ifaces'].add('%s:%s' % (did, local))
            if remote:
                u['remote'].add(remote)
    rows = []
    for (a, b), seen in pairs.items():
        for ports_a, ports_b, via, refs in _pair_links(seen, (known[a], known[b])):
            rows.append({'a_device': a, 'a_interface': ';'.join(sorted(ports_a)), 'b_device': b,
                         'b_interface': ';'.join(sorted(ports_b)), 'via': ';'.join(sorted(via)),
                         'resolved': 'yes', 'source_ref': ';'.join(sorted(set(refs))[:6])})
    for ident, owners in sorted(named.doubts.items()):
        run.warn('Neighbor %s: this name can be %s, and nothing says which one it is; it is shown apart, as not resolved'
                 % (ident, ' or '.join(owners)))
    on_port = collections.Counter(key[:4] for key in unresolved)
    for key, u in unresolved.items():
        node = 'UNRESOLVED:%s:%s' % key[:2]
        if len(key) > 2:
            node += ' (%s:%s%s)' % (key[2], key[3], ' to %s' % (min(u['remote']) if u['remote'] else 'unknown port')
                                    if on_port[key[:4]] > 1 else '')
        rows.append({'a_device': ';'.join(sorted(u['seen_by'])), 'a_interface': ';'.join(sorted(u['ifaces'])),
                     'b_device': node, 'b_interface': ';'.join(sorted(u['remote'])), 'via': key[0],
                     'resolved': 'no', 'source_ref': ';'.join(sorted(set(u['refs']))[:6])})
    rows.sort(key=lambda r: (r['resolved'] != 'yes', r['a_device'], r['b_device'], r['a_interface'], r['b_interface'],
                             r['via']))
    # 1.5.0 (D29): aristas de la LSDB al final; además del índice, el RID del encabezado de la LSDB de cada equipo
    rids = collections.defaultdict(set)
    for dev in devices:
        for rid in dev.facts.get('ospf_lsdb_rids') or ():
            rids[rid].add(dev.device_id)

    def lookup_rid(value):
        s = index.get(value, set()) | rids.get(value, set())
        return next(iter(s)) if len(s) == 1 else None
    rows.extend(lsdb_edges(devices, lookup_rid))
    return rows


# =============================================================================
# MATRIZ DE SEGMENTACIÓN
# =============================================================================

def _action_label(action):
    a = (action or '').lower()
    if a in ('permit', 'pass', 'allow'):
        return 'Allow'
    if a in ('deny', 'block', 'drop'):
        return 'Block'
    return action or ''


def build_segmentation(run, devices, flows):
    """Matriz zona x zona y dominio x dominio: permitido por política vs. observado."""
    acc = collections.OrderedDict()

    def add(level, src, dst, basis, action, rule, services, amount):
        k = (level, src, dst, basis, action)
        e = acc.setdefault(k, {'rules': set(), 'services': set(), 'amount': 0})
        if rule:
            e['rules'].add(rule)
        e['services'] |= set(services)
        e['amount'] += amount or 0

    for dev in devices:
        for v in run.rule_views.get(dev.device_id, []):
            if v['category'] not in ('user', 'default'):
                continue
            action = 'Analyze' if passes_on(v) else _action_label(v['action'])
            svcs = ['%s/%s' % (p, lo if lo == hi else '%d-%d' % (lo, hi)) for p, lo, hi in v['services']] or ['any']
            szones = v['src_zones'] or sorted(set(a.src_if for a in v['aces'] if a.src_if)) or \
                sorted(set(x.lower() for x in entry_ifs(v['applied']))) or ['any']
            dzones = v['dst_zones'] or sorted(set(a.dst_if for a in v['aces'] if a.dst_if)) or ['any']
            sdoms = sorted(v['src_domains'])
            ddoms = sorted(v['dst_domains'])
            if v['category'] == 'default':
                szones = dzones = sdoms = ddoms = ['any']
            hits = v['hits_acl'] if v['hits_acl'] is not None else v['hits_policy']
            label = '%s:%s' % (dev.device_id, v['name'] or v['object'])
            if hits is not None:
                label += ' (hits=%s)' % hits
            # Los aciertos solo se suman cuando la regla corresponde a un único par; si abarca varios
            # pares no se pueden repartir y quedan solo en la columna de reglas.
            zh = (hits or 0) if len(szones) * len(dzones) == 1 else 0
            dh = (hits or 0) if len(sdoms) * len(ddoms) == 1 else 0
            for sz in szones:
                for dz in dzones:
                    add('zone', sz, dz, 'policy', action, label, svcs, zh)
            for sd in sdoms:
                for dd in ddoms:
                    add('domain', sd, dd, 'policy', action, label, svcs, dh)
    for r in flows:
        svc = '%s/%s' % (r['protocol'], r['dst_port'])
        label = '%s:%s' % (r['device_id'], r['rule'])
        add('zone', r['src_zone'] or '(no zone)', r['dst_zone'] or '(no zone)', 'observed', r['action'], label, [svc],
            r['connections'])
        add('domain', r['src_domain'], r['dst_domain'], 'observed', r['action'], label, [svc], r['connections'])
    rows = []
    for (level, src, dst, basis, action), e in acc.items():
        rows.append({'level': level, 'src': src, 'dst': dst, 'basis': basis, 'action': action,
                     'rules': ';'.join(sorted(e['rules'])), 'services': ';'.join(sorted(e['services'])),
                     'hits_or_connections': e['amount']})
    rows.sort(key=lambda r: (r['level'] != 'zone', r['basis'], r['src'], r['dst'], r['action']))
    return rows


MG11 = ('MG-11', ('Device clock off or not synchronized via NTP', 'synchronize the time with NTP', 'presence'))


# 1.5.0 (D27): reloj del equipo a UTC con su configuración (IOS, IOS-XE, ASA, NX-OS)
_CLOCK_TZ_RE = re.compile(r'^(\S+)\s+([+-]?)(\d{1,2})(?:\s+(\d{1,2}))?\s*$')
_WEEKDAYS = {'mon': 0, 'tue': 1, 'wed': 2, 'thu': 3, 'fri': 4, 'sat': 5, 'sun': 6}
_MONTHS = {'jan': 1, 'feb': 2, 'mar': 3, 'apr': 4, 'may': 5, 'jun': 6, 'jul': 7, 'aug': 8, 'sep': 9, 'oct': 10,
           'nov': 11, 'dec': 12}
_WEEK_NUM = {'first': 1, 'second': 2, 'third': 3, 'fourth': 4, 'last': 5}
_US_RULE = ['2', 'sunday', 'march', '02:00', '1', 'sunday', 'november', '02:00']   # regla por defecto


def _hhmm(tok):
    m = re.match(r'^(\d{1,2}):(\d{2})$', tok)
    return (int(m.group(1)), int(m.group(2))) if m and int(m.group(1)) < 24 and int(m.group(2)) < 60 else None


def _nth_weekday(year, month, week, wd):
    """Día del mes del n-ésimo día de la semana (week 5 = el último)."""
    first = datetime.date(year, month, 1)
    day = 1 + (wd - first.weekday()) % 7 + 7 * (week - 1)
    last = (datetime.date(year + month // 12, month % 12 + 1, 1) - datetime.timedelta(days=1)).day
    while day > last:
        day -= 7
    return day


def _recurring_edge(toks, year):
    """['2', 'sunday', 'march', '02:00'] -> datetime local del año, o None."""
    week = _WEEK_NUM.get(toks[0].lower()) or (int(toks[0]) if toks[0].isdigit() and 1 <= int(toks[0]) <= 5 else None)
    wd = _WEEKDAYS.get(toks[1].lower()[:3])
    mon = _MONTHS.get(toks[2].lower()[:3])
    hm = _hhmm(toks[3])
    if not (week and wd is not None and mon and hm):
        return None
    return datetime.datetime(year, mon, _nth_weekday(year, mon, week, wd), hm[0], hm[1])


def _date_edge(toks):
    """['8', 'March', '2026', '02:00'] o ['March', '8', '2026', '02:00'] -> datetime local, o None."""
    day, mon = (toks[0], toks[1]) if toks[0].isdigit() else (toks[1], toks[0])
    mon = _MONTHS.get(mon.lower()[:3])
    hm = _hhmm(toks[3])
    if not (mon and day.isdigit() and toks[2].isdigit() and hm):
        return None
    try:
        return datetime.datetime(int(toks[2]), mon, int(day), hm[0], hm[1])
    except ValueError:
        return None


def _summer_time(value, year):
    """'EDT recurring [...] [offset]', 'EDT date ... [offset]' o la forma de NX-OS (sin palabra clave) ->
    (nombre, inicio, fin, minutos) con inicio y fin en hora local del año, o None si no se entiende."""
    toks = value.split()
    if len(toks) < 2:
        return None
    name, kind, rest = toks[0], toks[1].lower(), toks[2:]
    if kind == 'date':
        if len(rest) not in (8, 9):
            return None
        start, end = _date_edge(rest[:4]), _date_edge(rest[4:8])
    else:
        if kind != 'recurring':
            rest = toks[1:]   # NX-OS: clock summer-time <zona> <semana> <día> <mes> <hh:mm> ... <minutos>
        elif len(rest) <= 1:
            rest = _US_RULE + rest
        if len(rest) not in (8, 9):
            return None
        start, end = _recurring_edge(rest[:4], year), _recurring_edge(rest[4:8], year)
    minutes = rest[8] if len(rest) == 9 else '60'
    if start is None or end is None or not minutes.isdigit():
        return None
    return name, start, end, int(minutes)


def device_clock_utc(dev, c):
    """1.5.0 (D27): hora del reloj del equipo en UTC. Con 'clock timezone <nombre> <h> [<m>]' cuyo nombre es el que
    muestra show clock, la zona sale de la configuración; con 'clock summer-time', decide la abreviatura si el
    nombre de verano es distinto y la regla (EE. UU. por defecto) aplicada a la hora local si es el mismo. Sin esa
    configuración, la tabla de abreviaturas (c['utc'])."""
    tz = (c.get('tz') or '').upper()
    for e in dev.cfg.get('timezone') or []:
        m = _CLOCK_TZ_RE.match(e['value'])
        if m:
            break
    else:
        return c.get('utc')
    name = m.group(1).upper()
    minutes = int(m.group(3)) * 60 + int(m.group(4) or 0)
    base = datetime.timedelta(minutes=-minutes if m.group(2) == '-' else minutes)
    local = c['local']
    st = None
    for e in dev.cfg.get('summer_time') or []:
        st = _summer_time(e['value'], local.year)
        if st:
            break
    if st is None:
        return local - base if tz == name else c.get('utc')
    sname, start, end, dst = st[0].upper(), st[1], st[2], datetime.timedelta(minutes=st[3])
    if sname != name:
        return local - base - dst if tz == sname else (local - base if tz == name else c.get('utc'))
    if tz != name:
        return c.get('utc')
    summer = (start <= local < end) if start <= end else (local >= start or local < end)
    return local - base - (dst if summer else datetime.timedelta(0))


def clock_offsets(run, devices):
    """Desfase del reloj de cada equipo (devices.csv: clock, clock_offset_s, clock_ref). 1.5.0 (D27): la referencia
    es, en este orden, la hora UTC anotada tras show clock, el sello con zona del prefijo de su línea, el del
    encabezado del archivo o el del nombre del archivo; nunca la hora de la corrida. Sin referencia no hay desfase."""
    for dev in devices:
        c = dev.facts.get('clock_info')
        if not c:
            continue
        dev.facts['clock'] = c['raw']
        cr = dev.facts.get('clock_ref_utc')
        cr = dict(cr, source='anotacion') if cr else c.get('ref_alt')
        if cr:
            dev.facts['clock_ref'] = cr
        utc = device_clock_utc(dev, c)
        if utc is not None:
            dev.facts['clock_dt_utc'] = utc
            if cr:
                dev.facts['clock_offset_s'] = int((utc - cr['utc']).total_seconds())


# --- Configuración sin guardar (1.8.0, R-10; varias capturas: P-1) -------------------------
#
# Una captura es un dict con 'change' (marca del cambio, SIN_CAMBIOS o None si no la dice) y 'save' (marca de guardado o
# None). En IOS las dos salen del mismo bloque; en ASA, 'change' sale de show version y 'save' de la configuración, que
# pueden venir en archivos distintos: a esa captura le falta la otra clave.

IOS_SAVE_PLATFORMS = ('cisco_ios', 'cisco_iosxe', 'cisco_wlc9800')
SIN_CAMBIOS = 'unchanged'
_SAVE_MARKS = (
    ('change', re.compile(r'^!\s*Last configuration change at (?P<when>.+?)(?:\s+by\s+(?P<user>\S+))?\s*$')),
    ('change', re.compile(r'^!Running configuration last done at:\s*(?P<when>.+?)\s*$')),   # NX-OS, sin zona
    ('save', re.compile(r'^!\s*NVRAM config last updated at (?P<when>.+?)(?:\s+by\s+(?P<user>\S+))?\s*$')),
    ('save', re.compile(r'^: Written by (?P<user>\S+) at (?P<when>.+?)\s*$')),
    (SIN_CAMBIOS, re.compile(r'^!\s*No configuration change since last restart')))
_NORMAL_STAMP_RE = re.compile(r'^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d) (\S+)$')
_NXOS_STAMP_RE = re.compile(r'^[A-Za-z]{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\d{4})$')
_ZoneConfig = collections.namedtuple('_ZoneConfig', 'cfg')   # lo que device_clock_utc lee de un equipo


def _zone_configs(dev):
    """Las configuraciones de zona horaria distintas que hay en los bloques del equipo (las de show startup-config, solo
    si no hay otra). No se usa dev.cfg: al unir archivos conserva solo la del bloque vigente."""
    blocks = dev.config_blocks + dev.superseded_config_blocks
    for startup in (False, True):
        out = []
        for cb in blocks:
            if bool(cb.get('startup')) != startup:
                continue
            zc = {'timezone': [], 'summer_time': []}
            for _ln, t in cb['lines']:
                for key, prefix in (('timezone', 'clock timezone '), ('summer_time', 'clock summer-time ')):
                    if t.startswith(prefix):
                        zc[key].append({'value': ' '.join(t.split()[2:])})
            if zc['timezone'] and zc not in out:
                out.append(zc)
        if out:
            return [_ZoneConfig(zc) for zc in out]
    return [_ZoneConfig({})]


def _config_mark(zones, when, user, evidence):
    """Una marca de hora: como la escribe el equipo ('raw'), normalizada ('text'), en hora local y en UTC (None si no se
    conoce), y entre qué horas UTC pudo ser ('lo', 'hi'): con zona desconocida, de UTC-12 a UTC+14; ilegible,
    cualquiera."""
    mk = {'raw': when + (' by ' + user if user else ''), 'text': normalize_cisco_timestamp(when), 'user': user or '',
          'ref': evidence, 'local': None, 'utc': None, 'tz': '', 'lo': datetime.datetime.min,
          'hi': datetime.datetime.max}
    m, nx = _NORMAL_STAMP_RE.match(mk['text']), _NXOS_STAMP_RE.match(mk['text'])
    try:
        if m:
            local, tz = datetime.datetime(*[int(x) for x in m.groups()[:6]]), m.group(7).upper()
        elif nx:
            local, tz = datetime.datetime(int(nx.group(6)), _MONTHS.get(nx.group(1).lower(), 0),
                                          *[int(x) for x in nx.groups()[1:5]]), ''
        else:
            return mk
        off = TZ_OFFSETS.get(tz)
        clock = {'tz': tz, 'local': local, 'utc': local - datetime.timedelta(hours=off) if off is not None else None}
        utcs = set(device_clock_utc(z, clock) for z in zones)
        utc = utcs.pop() if len(utcs) == 1 else None
        lo, hi = (utc, utc) if utc else (local - datetime.timedelta(hours=14), local + datetime.timedelta(hours=12))
    except (ValueError, OverflowError):
        return mk
    # con dos configuraciones de la misma zona, el nombre no basta para comparar las horas locales
    mk.update(local=local, utc=utc, tz=tz if len(zones) == 1 else '', lo=lo, hi=hi)
    return mk


def _later(a, b):
    """True si la marca a es con seguridad posterior a la b."""
    if a['tz'] and a['tz'] == b['tz'] and not (a['utc'] and b['utc']):
        return a['local'] > b['local']
    return a['lo'] > b['hi']


def _mark_order(mk):
    """Clave para elegir la hora mayor conocida; una ilegible va antes que cualquiera."""
    return mk['local'] is not None, mk['utc'] or mk['local'] or datetime.datetime.min, mk['text'], mk['user'], mk['ref']


def _block_marks(zones, cb):
    """La primera marca de cada clase de un bloque de configuración."""
    out = {}
    for ln, t in cb['lines']:
        if t[:1] not in ('!', ':'):
            continue
        for kind, rx in _SAVE_MARKS:
            m = rx.match(t.strip()) if kind not in out else None
            if m:
                g = m.groupdict()
                out[kind] = SIN_CAMBIOS if kind == SIN_CAMBIOS else _config_mark(zones, g['when'], g.get('user'),
                                                                               ref(cb['file'], ln))
    return out


def _captures(dev, zones, asa, startup=False, truncated=False):
    """Las capturas del equipo, sin orden, cada una con su lugar ('file', 'start') y sus bloques. Entran también los
    bloques que merge() dejó como copia: la huella no ve las marcas, y la copia puede ser la de después de guardar.
    startup: las de show startup-config, en lugar de las de la configuración en uso; truncated: también las truncadas
    sin marcas."""
    pieces = []
    for cb in dev.config_blocks + dev.superseded_config_blocks:
        if bool(cb.get('startup')) != startup:
            continue
        marks = _block_marks(zones, cb)
        whole = cb.get('complete') or cb.get('exclude') is not None
        if not (marks or whole or truncated and cb.get('truncated')):
            continue
        cap = {'save': marks.get('save')}
        if not asa:
            cap['change'] = marks.get('change') or marks.get(SIN_CAMBIOS)
            if not whole and '|' in cb['cmd']:   # '| include ...': lo que falta lo pudo quitar el filtro
                cap = dict((k, v) for k, v in cap.items() if v)
        pieces.append((cb['file'], cb['start'], cap, [cb]))
    for e in dev.cfg.get('config_modified', []):
        mk = _config_mark(zones, e['value'], e['user'], e['ref']) if e['value'] else SIN_CAMBIOS
        pieces.append((e['file'], e['start'], {'change': mk}, []))
    # En un archivo, show version y la configuración que le sigue (o al revés) son la misma captura
    out, last = [], None
    for name, start, cap, blocks in sorted(pieces, key=lambda x: x[:2]):
        if name == last and not set(cap) & set(out[-1]):
            out[-1].update(cap)
            out[-1]['blocks'] += blocks
        else:
            out.append(dict(cap, file=name, start=start, blocks=blocks))
        last = name
    return out


def _newer(a, b):
    """True si las horas prueban que la captura a es posterior a la b: alguna de a es mayor que todas las de b o, si no
    la hay en ningún sentido, se guardó después. «Sin cambios desde el reinicio» no trae hora y el reinicio borra la del
    cambio anterior: contra esa captura solo cuenta la hora de guardado."""
    def hours(c, kinds=('change', 'save')):
        return [c[k] for k in kinds if isinstance(c.get(k), dict)]

    def beats(x, y):
        theirs = hours(y)
        mine = hours(x, ('save',)) if y.get('change') == SIN_CAMBIOS else hours(x)
        return bool(theirs) and any(all(_later(m, t) for t in theirs) for m in mine)
    if beats(a, b) or beats(b, a):
        return beats(a, b)
    return SIN_CAMBIOS not in (a.get('change'), b.get('change')) and bool(a.get('save') and b.get('save')) and \
        _later(a['save'], b['save'])


def _newest(captures, kind):
    """Las capturas que pueden ser la más reciente entre las que traen 'change' o 'save': una, si las horas alcanzan."""
    have = [c for c in captures if kind in c]
    return [c for c in have if not any(_newer(o, c) for o in have if o is not c)] or have


def _save_state(change, save):
    if change == SIN_CAMBIOS:
        return 'no'
    if not (change and save and change['utc'] and save['utc']):
        return 'unknown'
    return 'yes' if change['utc'] > save['utc'] else 'no'


def config_saves(run, devices):
    """devices.csv: last_config_saved y unsaved_changes ('yes', 'no', 'unknown'), y last_config_change con la hora mayor
    conocida. P-1: nada depende del nombre ni del orden de los archivos. Se evalúan todas las capturas que pueden ser la
    más reciente; si no llevan todas al mismo valor, 'unknown'. Nunca se compara con la hora de la corrida."""
    for dev in devices:
        zones = _zone_configs(dev)
        captures = _captures(dev, zones, dev.platform == 'cisco_asa')
        changes = [c['change'] for c in captures if isinstance(c.get('change'), dict)]
        if not captures:   # solo show startup-config
            changes = [mk['change'] for mk in (_block_marks(zones, cb) for cb in dev.config_blocks +
                                               dev.superseded_config_blocks) if 'change' in mk]
        if changes:
            mk = max(changes, key=_mark_order)
            dev.facts['last_config_change'] = mk['text'] + (' by ' + mk['user'] if mk['user'] else '')
        elif captures:
            dev.facts.pop('last_config_change', None)   # la que hubiera es de show startup-config
        state = 'unknown'
        if dev.platform in IOS_SAVE_PLATFORMS or dev.platform == 'cisco_asa':
            newest, saves = _newest(captures, 'change'), _newest(captures, 'save')
            raws = set(c['save']['raw'] if c['save'] else '' for c in saves)
            if len(raws) == 1:
                dev.facts['last_config_saved'] = raws.pop()
            # las dos marcas, de la misma captura; de dos solo si a alguna le falta la otra parte (ASA)
            pairs = [(a.get('change'), b.get('save')) for a in newest or [{}] for b in saves or [{}]
                     if a is b or 'save' not in a or 'change' not in b]
            states = set(_save_state(*p) for p in pairs)
            if len(states) == 1:
                state = states.pop()
            if state == 'yes':
                change, save = max(pairs, key=lambda p: (_mark_order(p[0]), _mark_order(p[1])))
                dev.facts['config_save_marks'] = {'changed': change['text'], 'saved': save['text'],
                                                  'ref': change['ref'] + ';' + save['ref']}
        dev.facts['unsaved_changes'] = state


# --- VRF y dominio de una interfaz con varias capturas (1.8.0, R-06; P-3) -----------------

def _config_vrfs(cb):
    """{interfaz: (VRF, línea que la dice)} de un bloque de configuración. ('', '') si la interfaz está y no dice VRF: solo
    en una completa o con un filtro de solo exclusión; una truncada o parcial no dice nada (P-3)."""
    out, cur = {}, None
    for _ln, t in cb['lines']:
        toks = t.split()
        if not toks:
            continue
        if not t[0].isspace():
            cur = iface_key(nombre_iface(toks)) or None if toks[0] == 'interface' else None
            if cur is not None:
                out.setdefault(cur, ('', ''))
        elif cur is not None and config_iface_vrf(toks) is not None:
            out[cur] = config_iface_vrf(toks), t
    whole = (cb.get('complete') or cb.get('exclude') is not None) and not cb.get('truncated')
    return dict((key, said) for key, said in out.items() if said[0] or whole)


def _capture_at(captures, name, start):
    """La captura a la que pertenece un comando: la que lo precede en su archivo o, si no, la primera. Un archivo sin
    capturas es una sin hora, que se agrega."""
    near = [c for c in captures if c['file'] == name]
    if not near:
        near = [{'file': name, 'start': start, 'blocks': []}]
        captures += near
    return ([c for c in near if c['start'] <= start] or near[:1])[-1]


def _iface_vrfs(dev, startup=False):
    """{interfaz: VRF que cuentan} (P-3): las de las capturas que hablan de ella y no son anteriores a otra sin truncar.
    Más de una, si se contradicen. Una sección suelta o un comando show son de la captura que los precede en su archivo
    o, si no, de la primera; en un archivo sin capturas, son una sin hora. Una filtrada sin VRF dice las que otras
    capturas nombran en esa interfaz con una línea que su filtro quita (P-3.5)."""
    captures = _captures(dev, _zone_configs(dev), dev.platform == 'cisco_asa', startup, True)
    said = [(cb['file'], cb['start'], key, vrf, line, cb.get('exclude') or [])
            for cb in dev.config_blocks + dev.superseded_config_blocks if bool(cb.get('startup')) == startup
            for key, (vrf, line) in _config_vrfs(cb).items()]
    if not startup:
        said += [(r['file'], r['start'], r['iface'], r['vrf'], ' vrf forwarding ' + r['vrf'], []) for r in dev.vrf_shown]
    named = {}
    for _name, _start, key, vrf, line, _exclude in said:
        if vrf:
            named.setdefault(key, set()).add((vrf, line))
    for name, start, key, vrf, line, exclude in said:
        hidden = set(v for v, x in named.get(key, ()) if not line and any(patron_exclusion(p).search(x) for p in exclude))
        _capture_at(captures, name, start).setdefault('vrfs', {}).setdefault(key, set()).update(hidden or {vrf})
    out = {}
    for key in set(k for c in captures for k in c.get('vrfs', ())):
        have = [c for c in captures if key in c.get('vrfs', ())]
        whole = [c for c in have if not any(cb.get('truncated') for cb in c['blocks'])]
        out[key] = set()
        for c in have:
            if not any(_newer(o, c) for o in whole if o is not c):
                out[key] |= c['vrfs'][key] - {''} or c['vrfs'][key]   # en una captura, la VRF que se nombra gana a la que falta
    return out


def interface_vrfs(run, devices):
    """1.8.0 (R-06): interfaces.vrf y su dominio con varias capturas, sin depender del nombre ni del orden de los archivos
    (P-1): vale la captura más reciente; si se contradicen y no se sabe cuál es, la VRF es 'unknown' y el dominio,
    UNKNOWN, salvo que con todas salga el mismo (P-2, P-3). La IP de gestión sale de esa VRF. Deja en run.log las filas
    vrf: de --zones que no coincidieron."""
    seen = set()
    for dev in devices:
        said = _iface_vrfs(dev, startup=True)   # solo valen si nadie más habla de la interfaz
        said.update(_iface_vrfs(dev))
        for key, rec in dev.ifaces.items():
            vrfs = said.get(key) or {rec['vrf'] or ''}
            seen.update((dev.device_id.lower(), v.lower()) for v in vrfs if v)
            if vrfs == {rec['vrf'] or ''}:
                continue
            found = [run.resolver.resolve_iface(dev.device_id, dict(rec, vrf=v)) for v in sorted(vrfs)]
            rec['vrf_options'] = vrfs   # las lee RT-02
            rec['vrf'] = min(vrfs) if len(vrfs) == 1 else 'unknown'
            if len(set(dom for dom, _src in found)) == 1:   # la fuente menos firme de las que coinciden
                rec['domain'], rec['domain_source'] = max(found, key=lambda x: (x[1] == INFERRED_SOURCE, x[1]))
            else:
                rec['domain'], rec['domain_source'] = UNKNOWN_DOMAIN, ''
        interface_management_ip(dev)
    for want, name, _dom in run.resolver.vrfs:
        if not any(vrf == name.lower() and want in ('*', did) for did, vrf in seen):
            run.log('zones_map.csv: vrf:%s did not match any interface' % name)


# --- Servidor de syslog sin camino (1.8.0, R-09; varias capturas: P-1 y P-2) ---------------

SYSLOG_FIREWALLS = ('cisco_asa', 'cisco_ftd')
SYSLOG_ROUTED = IOS_SAVE_PLATFORMS + ('cisco_nxos',)


def _config_syslog(cb, firewall):
    """De un bloque de configuración: {(servidor, nameif o VRF): (línea, referencia)} y el nameif de cada interfaz."""
    servers, nameifs, cur = {}, [], None
    for ln, t in cb['lines']:
        toks = t.split()
        if not toks:
            continue
        key = config_syslog_server(t, firewall)
        if key:
            servers.setdefault(key, (t, ref(cb['file'], ln)))
        if not t[0].isspace():
            cur = iface_key(nombre_iface(toks)) or None if toks[0] == 'interface' else None
        elif firewall and cur is not None and toks[0] == 'nameif' and len(toks) > 1:
            nameifs.append({'iface': cur, 'nameif': toks[1], 'state': ''})
    return servers, nameifs


def _says_server(cap, key, lines):
    """True si la captura trae ese servidor; False si su configuración está entera y no lo trae; None si no se sabe
    (sin configuración, parcial, truncada o con un filtro que quita la línea con que otra lo nombra)."""
    configs = cap.get('configs', ())
    if any(key in servers for servers, _cb in configs):
        return True
    for _servers, cb in configs:
        if (cb.get('complete') or cb.get('exclude') is not None) and not cb.get('truncated') and \
                not any(patron_exclusion(p).search(x) for p in cb.get('exclude') or [] for x in lines):
            return False
    return None


def _iface_path(ifaces, nameif):
    """ASA y FTD: si la interfaz con ese nameif está arriba en la salida de interfaces. Si las capturas no dicen lo mismo
    del nameif o del estado, no se sabe."""
    nameif = nameif.lower()
    mine = set(e['iface'] for e in ifaces if e['nameif'].lower() == nameif)
    states = [e for e in ifaces if e['iface'] in mine and e['state']]
    if not states:
        return {'path': None, 'why': 'interface'}
    renamed = any(e['iface'] in mine and e['nameif'].lower() not in ('', nameif) for e in ifaces)
    if len(mine) > 1 or renamed or len(set(e['state'] == 'up' for e in states)) > 1:
        return {'path': None, 'why': 'captures'}
    e = min(states, key=lambda x: (x['state'], x['name'], x['ref']))
    return {'path': e['state'] == 'up', 'iface': e['name'], 'state': e['state'], 'ref': e['ref']}


def _route_path(tables, server, vrf, nxos):
    """IOS, IOS-XE y NX-OS: si una ruta de la tabla de esa VRF contiene la IP. «No» solo con la tabla entera y con rutas.
    NX-OS sin use-vrf: según la versión, la VRF es default o management; tienen que decir lo mismo las dos."""
    ip = int(ipaddress.IPv4Address(server))
    names = ['global', 'management'] if nxos and not vrf else ['global' if nxos and vrf == 'default' else vrf or 'global']
    said, refs = [], []
    for name in names:
        rows = [(any(a <= ip <= b for a, b in e['covered']) or (False if e['whole'] else None), e['ref'])
                for e in tables if e['table'] == name]
        rows = [r for r in rows if r[0] is not None]
        said.append(set(r[0] for r in rows))
        refs += [min(r[1] for r in rows)] if rows else []
    if all(s == said[0] and len(s) == 1 for s in said):
        return {'path': said[0].pop(), 'ref': ';'.join(refs)}
    return {'path': None, 'why': 'vrf' if len(names) > 1 else 'captures' if said[0] else 'table'}


def syslog_paths(run, devices):
    """MG-13: los servidores de syslog de la configuración en uso y si hay camino hacia cada uno (True, False o None con su
    motivo). No depende del nombre ni del orden de los archivos: cuentan las capturas que no son anteriores a otra que
    habla del servidor, también para la salida de interfaces y las tablas; si se contradicen, no se sabe."""
    for dev in devices:
        firewall = dev.platform in SYSLOG_FIREWALLS
        if not firewall and dev.platform not in SYSLOG_ROUTED:
            continue
        captures = _captures(dev, _zone_configs(dev), dev.platform == 'cisco_asa', False, True)
        lines = {}   # servidor -> las líneas que lo nombran en todas las capturas
        for cb in dev.config_blocks + dev.superseded_config_blocks:
            if cb.get('startup'):
                continue
            servers, nameifs = _config_syslog(cb, firewall)
            for key in servers:
                lines.setdefault(key, set()).add(servers[key][0])
            cap = _capture_at(captures, cb['file'], cb['start'])
            cap.setdefault('configs', []).append((servers, cb))
            cap.setdefault('ifaces', []).extend(nameifs)
        for kind, rows in (('ifaces', 'iface_shown'), ('tables', 'route_tables')):
            for e in dev.cfg.get(rows, []):
                _capture_at(captures, e['file'], e['start']).setdefault(kind, []).append(e)
        out = []
        for key in sorted(lines):
            server, place = key
            says = [(c, _says_server(c, key, lines[key])) for c in captures]
            speak = [c for c, yes in says if yes is not None]
            current = [(c, yes) for c, yes in says if not any(_newer(o, c) for o in speak if o is not c)]
            said = set(yes for _c, yes in current if yes is not None)
            if said == {False}:
                continue   # ya no está en la configuración en uso
            ip = ipaddress.IPv4Address(server) if is_ipv4(server) else None
            if len(said) != 1:
                found = {'path': None, 'why': 'captures'}
            elif ip is None or ip.is_multicast or ip.is_reserved or ip.is_loopback:
                found = {'path': None, 'why': 'address'}
            elif firewall:
                found = _iface_path([e for c, _yes in current for e in c.get('ifaces', ())], place)
            else:
                found = _route_path([e for c, _yes in current for e in c.get('tables', ())], server, place,
                                    dev.platform == 'cisco_nxos')
            refs = [servers[key][1] for c, _yes in current for servers, _cb in c.get('configs', ()) if key in servers]
            out.append(dict(found, server=server, place=place, line_ref=min(refs) if refs else ''))
        dev.facts['syslog_paths'] = out


# --- Tasas de una interfaz (1.8.0, R-11; varias capturas: P-1 y P-2) -----------------------

def interface_rates(run, devices):
    """interfaces.in_rate_bps, out_rate_bps y rate_interval: los de la captura más reciente que los trae y, en ella, los del
    último comando. Si las horas no dicen cuál es y no coinciden, 'unknown'. rate_cmds: archivo y línea de cada comando que
    las da, para comparar solo tasas de una misma salida."""
    for dev in devices:
        shown = dev.cfg.get('rates_shown')
        if not shown:
            continue
        captures = _captures(dev, _zone_configs(dev), dev.platform == 'cisco_asa', False, True)
        for e in sorted(shown, key=lambda x: (x['file'], x['start'], x['line'])):
            _capture_at(captures, e['file'], e['start']).setdefault('rates', {})[e['iface']] = e
        for key, rec in dev.ifaces.items():
            have = [c for c in captures if key in c.get('rates', ())]
            last = [c['rates'][key] for c in have if not any(_newer(o, c) for o in have if o is not c)]
            said = set((e['in'], e['out'], e['interval']) for e in last)
            if len(said) == 1:
                rec['in_rate_bps'], rec['out_rate_bps'], rec['rate_interval'] = said.pop()
                rec['rate_cmds'] = set((e['file'], e['start']) for e in last)
            elif said:
                rec['in_rate_bps'] = rec['out_rate_bps'] = rec['rate_interval'] = 'unknown'


# --- Sesiones SPAN y el estado de sus puertos (1.8.0, R-11; varias capturas: P-1 y P-2) ------

SPAN_PLATFORMS = IOS_SAVE_PLATFORMS + ('cisco_nxos', 'dell_os9', 'dell_os10', 'hios')
# Los puertos que show interfaces status siempre lista; de otro (Vlan1, sup-eth0, Gi0/0.10) no se dice que no existe
_LISTED_PORT_RE = re.compile(r'^(?:[a-z]*ethernet|[a-z]*gige|port-channel)\d+(?:/\d+)*$')
_SPEED_PORT_RE = re.compile(r'^((?!app)[a-z]*ethernet|[a-z]*gige)(\d+(?:/\d+)+)$')


def _config_sessions(cb):
    """Las sesiones que nombra un bloque de configuración, con lo que dice de cada una, y si está entero (una que no
    nombra, no está)."""
    named = config_span(t for _ln, t in cb['lines'])
    lines = ('monitor session 1', 'monitor session 1 source interface Gi1/0/1', 'monitor session 1 destination interface Gi1/0/2')
    hidden = any(patron_exclusion(p).search(x) for p in cb.get('exclude') or [] for x in lines)
    return named, (cb.get('complete') or cb.get('exclude') is not None) and not cb.get('truncated') and not hidden


def _says_session(cap, num):
    """Lo que una captura dice de una sesión: su contenido (dict), 'configured' (está, sin su salida), 'absent' o None."""
    if num in cap.get('sessions', ()):
        return cap['sessions'][num]
    if cap.get('all_sessions'):
        return 'absent'
    if any(num in named for named, _whole in cap.get('span_config', ())):
        return 'configured'
    return 'absent' if any(whole for _named, whole in cap.get('span_config', ())) else None


def _session_content(s):
    """El contenido de una sesión, comparable entre capturas: orígenes {(puerto, sentido, clase)}, destinos y lo demás."""
    ways = {'rx': ('in',), 'tx': ('out',)}
    return (tuple(sorted(set((iface_key(p), way, kind) for p, d, kind in s['sources'] for way in ways.get(d, ('in', 'out'))))),
            tuple(sorted(set(iface_key(d) for d in s['dest']))), tuple(sorted(set(s['kinds']))), s['filter'], s['cut'])


def _ways(sources):
    return set((iface_key(p), way) for p, d, kind in sources if kind == 'interface'
               for way in {'rx': ('in',), 'tx': ('out',)}.get(d, ('in', 'out')))


def _dest_ports(dest):
    """Los destinos que son puertos: ni una dirección de ERSPAN ('remote-ip' en Dell OS10) ni la VLAN remota de RSPAN."""
    return set(iface_key(d) for d in dest if re.search(r'\d', d) and not is_ipv4(d) and not d.lower().startswith('vlan'))


def _config_disagrees(cap, num, s):
    """True si la configuración de una captura sin la salida de la sesión no dice lo mismo que s, la salida de otra captura
    (P-2). A una configuración que no está entera le pueden faltar líneas, no sobrar."""
    for named, whole in cap.get('span_config', ()):
        c = named.get(num)
        if c is None:
            continue
        pairs = [(_ways(c['sources']), _ways(s['sources'])),
                 (_dest_ports(c['dest']), _dest_ports(s['dest'])),
                 (set(expand_vlan_list(c['filter'])), set(expand_vlan_list(s['filter'].replace(';', ',')))),
                 (set('v' if c['vlan'] else ''), set('v' if any(k == 'vlan' for _p, _d, k in s['sources']) else ''))]
        if any(a - b or whole and a != b for a, b in pairs):
            return True
    return False


def _port_status(captures, key):
    """(estado, referencia) de un puerto según las capturas más recientes que hablan de él: 'up', 'down', 'missing' (no está
    en una salida entera), '' (no se sabe) o None (se contradicen)."""
    said = []
    for c in captures:
        if key in c.get('ports', ()):
            said.append((c, c['ports'][key][1], c['ports'][key][2]))
        elif c.get('all_ports') and _LISTED_PORT_RE.match(key):
            said.append((c, 'missing', c['all_ports']))
    last = [x for x in said if not any(_newer(o[0], x[0]) for o in said if o is not x)]
    states = set(x[1] for x in last)
    return (states.pop() if len(states) == 1 else None if states else ''), min([x[2] for x in last] or [''])


def _port_order(key):
    return re.sub(r'\d+', '', key), [int(x) for x in re.findall(r'\d+', key)]


def _place(e):
    return e['file'], e['start']


def _mirror_ports(captures, s):
    """L2-02: agrega a la sesión sus puertos de origen, cada uno con su estado, su evidencia y, si no está arriba, otro de
    la misma posición y otra velocidad que sí lo está."""
    names = dict((iface_key(p), p) for p, _d, kind in s['sources'] if kind == 'interface')
    active = {}
    for key in sorted(set(k for c in captures for k in c.get('ports', ()))):
        m = _SPEED_PORT_RE.match(key)
        if m:
            active.setdefault(m.group(2), []).append(key)
    out = []
    for key in sorted(names, key=_port_order):
        state, evidence = _port_status(captures, key)
        p = {'name': names[key], 'state': state, 'ref': evidence, 'twin': ''}
        m = _SPEED_PORT_RE.match(key)
        for other in active.get(m.group(2), ()) if m and state in ('down', 'missing') else ():
            if other != key and not p['twin'] and _port_status(captures, other)[0] == 'up':
                p['twin'] = min(c['ports'][other][0] for c in captures if other in c.get('ports', ()))
        out.append(p)
    return out


def _mirror_rates(dev, commands, s, sources):
    """L2-03: por cada destino, su tasa de salida y la suma de sus orígenes según el sentido; None si falta una o no salen
    todas del mismo comando (de commands) y del mismo intervalo."""
    out = []
    for dest in sorted(set(s['dest']), key=lambda d: _port_order(iface_key(d))):
        need = [(key, 'in_rate_bps' if way == 'in' else 'out_rate_bps') for key, way, _kind in sources]
        need.append((iface_key(dest), 'out_rate_bps'))
        recs = [dev.ifaces.get(key) or {} for key, _col in need]
        rates = [rec.get(col, '') for rec, (_key, col) in zip(recs, need)]
        common = set(commands).intersection(*[rec.get('rate_cmds', ()) for rec in recs])
        every = set(rec.get('rate_interval') for rec in recs)
        if common and len(every) == 1 and all(r.isdigit() for r in rates):
            out.append({'dest': dest, 'out': int(rates[-1]), 'total': sum(int(r) for r in rates[:-1]),
                        'interval': every.pop(), 'ref': ref(*min(common))})
        else:
            out.append(None)
    return out


def mirror_sessions(run, devices):
    """L2-02 y L2-03: las sesiones SPAN vigentes con el estado y las tasas de sus puertos, o por qué no se sabe ('why').
    No depende del nombre ni del orden de los archivos: de cada sesión cuentan las capturas que no son anteriores a otra
    que habla de ella, y de sus puertos, las que no son anteriores a esas; si se contradicen, no se sabe. Una
    configuración más reciente que nombra la sesión no dice sus puertos: tampoco se sabe."""
    for dev in devices:
        if dev.platform not in SPAN_PLATFORMS and not dev.cfg.get('span_shown'):
            continue
        captures = _captures(dev, _zone_configs(dev), dev.platform == 'cisco_asa', False, True)
        for cb in dev.config_blocks + dev.superseded_config_blocks:
            if not cb.get('startup'):
                _capture_at(captures, cb['file'], cb['start']).setdefault('span_config', []).append(_config_sessions(cb))
        for e in sorted(dev.cfg.get('span_shown', []), key=_place):
            cap = _capture_at(captures, e['file'], e['start'])
            if e['whole']:
                cap.update(sessions={}, all_sessions=True)
            cap.setdefault('sessions', {}).update(e['sessions'])
        for e in sorted(dev.cfg.get('ports_shown', []), key=_place):
            cap = _capture_at(captures, e['file'], e['start'])
            cap.setdefault('ports', {}).update(e['ports'])
            cap['all_ports'] = e['ref'] if e['whole'] else cap.get('all_ports', '')
        commands = [_place(e) for e in dev.cfg.get('rates_shown', [])]
        nums = set(n for c in captures for n in c.get('sessions', ()))
        nums.update(n for c in captures for named, _whole in c.get('span_config', ()) for n in named)
        out = []
        for num in sorted(nums, key=int):
            says = [(c, _says_session(c, num)) for c in captures]
            says = [(c, x) for c, x in says if x is not None]
            says = [(c, x) for c, x in says if not any(_newer(o, c) for o, _x in says if o is not c)]
            shown = [(c, x) for c, x in says if isinstance(x, dict)]
            if all(x == 'absent' for _c, x in says):
                continue   # ya no está
            s = {'session': num, 'why': 'session'}
            out.append(s)
            if any(x == 'absent' for _c, x in says) or len(set(_session_content(x) for _c, x in shown)) > 1:
                s['why'] = 'captures'
                continue
            if not shown or shown[0][1]['cut']:
                continue
            if any(x == 'configured' and _config_disagrees(c, num, shown[0][1]) for c, x in says):
                s['why'] = 'captures'
                continue
            found = min((x for _c, x in shown), key=lambda x: (x['sources'], x['dest'], x['ref']))
            sources = _session_content(found)[0]
            usable = [c for c in captures if not any(_newer(o, c) for o, _x in shown if o is not c)]
            s.update(why='', ref=min(x['ref'] for _c, x in shown), kinds=set(found['kinds']), filter=found['filter'],
                     source_kinds=set(kind for _p, _way, kind in sources), interfaces=any(c.get('ports') for c in usable),
                     ports=_mirror_ports(usable, found))
            s['rates'] = _mirror_rates(dev, [c for c in commands if any(_capture_at(captures, *c) is u for u in usable)],
                                       found, sources)
        known = out or nums or any(c.get('all_sessions') or any(whole for _n, whole in c.get('span_config', ()))
                                   for c in captures)
        dev.facts['mirror_sessions'] = out if known else None


# --- Ciclo de vida provisto por el usuario -----------------------------------------------

# Encabezado de lifecycle.csv (también los de la 1.6.0) -> columna
LIFECYCLE_COLUMNS = {'type': 'type', 'tipo': 'type', 'value': 'value', 'valor': 'value', 'match': 'value',
                     'end_of_sale': 'end_of_sale', 'fin_venta': 'end_of_sale', 'end_of_support': 'end_of_support',
                     'fin_soporte': 'end_of_support', 'note': 'note', 'nota': 'note'}
LIFECYCLE_CELL = 32767   # letras que caben en una celda de Excel
DATE_YMD_RE = re.compile(r'^(\d{4})([-/.])(\d{1,2})\2(\d{1,2})$')
DATE_XXY_RE = re.compile(r'^(\d{1,2})([-/.])(\d{1,2})\2(\d{4})$')


class Lifecycle(list):
    """Las filas de lifecycle.csv; en notes, lo que no se pudo usar, con su línea (annotate_lifecycle lo avisa)."""

    def __init__(self):
        super(Lifecycle, self).__init__()
        self.notes = []


def _lifecycle_date(text):
    """(AAAA-MM-DD, '') o ('', por qué no se usa). Excel escribe la fecha como la región de Windows: 31/01/2031 solo puede
    ser enero, pero 01/02/2031 es febrero en México y enero en Estados Unidos."""
    m = DATE_YMD_RE.match(text)
    if m:
        ways = [(m.group(1), m.group(3), m.group(4))]
    else:
        m = DATE_XXY_RE.match(text)
        ways = [(m.group(4), m.group(3), m.group(1)), (m.group(4), m.group(1), m.group(3))] if m else []
    dates = set()
    for y, mo, d in ways:
        try:
            dates.add(datetime.date(int(y), int(mo), int(d)).isoformat())
        except ValueError:
            pass
    if len(dates) == 1:
        return dates.pop(), ''
    return '', 'can be day/month or month/day' if dates else 'is not a date'


def _lifecycle_header(line):
    """(separador, {columna: posición}) del encabezado: coma o punto y coma, el que dé más columnas conocidas."""
    best = (',', {})
    for sep in (',', ';'):
        names = [c.strip().lower() for c in next(csv.reader([line], delimiter=sep), [])]
        cols = {}
        for i, name in enumerate(names):
            if name in LIFECYCLE_COLUMNS:
                cols.setdefault(LIFECYCLE_COLUMNS[name], i)
        if len(cols) > len(best[1]):
            best = (sep, cols)
    return best


def load_lifecycle(path):
    """CSV del usuario: type (model|version), value, end_of_sale, end_of_support[, note] (EN-G; también los encabezados
    y valores de la 1.6.0: tipo, modelo, valor, fin_venta, fin_soporte, nota). Sin fechas en el código. 1.8.0 (D-154):
    con comas o punto y coma (Excel en español); sin sus columnas, FatalError; una fila o una fecha que no se entiende no
    se usa y queda en notes con su línea."""
    if not path:
        return []
    if not os.path.isfile(fs_path(path)):
        raise FatalError('--lifecycle does not exist.')
    rows = Lifecycle()
    with open(fs_path(path), 'r', encoding='utf-8-sig', newline='') as fh:
        lines = list(fh)
    first = next((i for i, t in enumerate(lines) if t.strip(' \t\r\n,;')), 0)
    line = first + 1
    try:
        sep, cols = _lifecycle_header(lines[first] if lines else '')
        missing = [c for c in ('type', 'value', 'end_of_sale', 'end_of_support') if c not in cols]
        if missing:
            raise FatalError('--lifecycle must have the columns type,value,end_of_sale,end_of_support,note, separated by '
                             'commas or semicolons (line %d; missing: %s).' % (line, ', '.join(missing)))
        end = line
        rd = csv.reader(lines[first + 1:], delimiter=sep, strict=True)   # strict: una comilla sin cerrar es un error
        while True:
            line = end + 1   # donde empieza la fila, aunque una comilla abierta la alargue
            rec = next(rd, None)
            if rec is None:
                break
            end = first + 1 + rd.line_num
            # csv.field_size_limit no sirve: es de todo el proceso y otro módulo lo sube
            if any(len(c) > LIFECYCLE_CELL for c in rec) or \
                    any('\n' in rec[i] or '\r' in rec[i] for c, i in cols.items() if c != 'note' and i < len(rec)):
                raise csv.Error
            if not any(c.strip() for c in rec):
                continue
            r = dict((c, norm_space(rec[i]) if i < len(rec) else '') for c, i in cols.items())
            kind = 'version' if r['type'].lower().startswith('ver') else 'model' if r['type'].lower().startswith('mod') else ''
            if not kind or not r['value']:
                rows.notes.append('line %d is not used: %s' % (
                    line, 'the value is empty' if kind else 'the type must be model or version'))
                continue
            for c in ('end_of_sale', 'end_of_support'):
                if r[c]:
                    text = r[c]
                    r[c], why = _lifecycle_date(text)
                    if why:
                        rows.notes.append('line %d: %s "%s" is not used, it %s; write it as YYYY-MM-DD' % (
                            line, c, text[:20], why))
            rows.append({'tipo': kind, 'valor': r['value'], 'fin_venta': r['end_of_sale'],
                         'fin_soporte': r['end_of_support'], 'nota': r.get('note', '')})
    except csv.Error:
        raise FatalError('--lifecycle is not a valid CSV file (line %d: a quote is misplaced or not closed, or a cell is '
                         'too long).' % line)
    if not rows and not rows.notes:
        rows.notes.append('line %d: there are no rows below the header, no date is checked' % (first + 1))
    return rows


def _lifecycle_applies(r, target):
    """True si la fila es de ese modelo o versión, entera o por su principio. En una versión el corte no puede partir un
    número: 9.14 es de 9.14(3)18 y 15.2(7)E de 15.2(7)E3, pero 9.1 no es de 9.14."""
    target, value = target.lower(), r['valor'].lower()
    return target.startswith(value) and not (
        r['tipo'] == 'version' and value[-1:].isdigit() and target[len(value):][:1].isdigit())


def annotate_lifecycle(run, devices):
    rows = run.lifecycle
    for note in getattr(rows, 'notes', ()):
        run.warn('lifecycle.csv, ' + note)
    if not rows:
        return
    today = run.started.date().isoformat()
    for dev in devices:
        notes = []
        for r in rows:
            target = dev.model if r['tipo'] == 'model' else dev.sw_version
            if target and _lifecycle_applies(r, target):
                txt = '%s %s: end of sale %s, end of support %s' % (r['tipo'], r['valor'], r['fin_venta'] or '?',
                                                                   r['fin_soporte'] or '?')
                if r['fin_soporte'] and r['fin_soporte'] < today:
                    txt += ' (unsupported as of the run date)'
                if r['nota']:
                    txt += ' - ' + r['nota']
                notes.append(txt)
        if notes:
            dev.facts['lifecycle'] = '; '.join(notes)


# --- Grafo OSPF desde la LSDB ------------------------------------------------------------

def decode_ospf_tag(tag):
    """Etiqueta automática de BGP en LSA externas: 0xD0000000 + AS -> 'BGP AS n'."""
    v = to_int(str(tag), None) if not str(tag).lower().startswith('0x') else int(str(tag), 16)
    if v is None:
        return str(tag)
    if 0xD0000000 <= v < 0xE0000000:
        return 'BGP AS %d' % (v - 0xD0000000)
    return str(v)


def ospf_area_key(area):
    """Área como clave (1.5.0): sin la marca '[Stub]' y punteada ('0' y '0.0.0.0' son la misma área)."""
    parts = str(area or '').split()
    a = parts[0] if parts else ''
    if a.isdigit() and int(a) <= 0xFFFFFFFF:
        v = int(a)
        return '%d.%d.%d.%d' % (v >> 24, (v >> 16) & 255, (v >> 8) & 255, v & 255)
    return a


def lsa_seq_rank(seq):
    """Secuencia del LSA para comparar versiones (1.5.0, D29): entero con signo de 32 bits, así 0x80000001 es la menor
    y 0x7FFFFFFF la mayor. (False, 0) si no hay secuencia, de modo que cualquier versión con secuencia la supera."""
    s = str(seq or '').strip().lower()
    s = s[2:] if s.startswith('0x') else s
    if not re.match(r'^[0-9a-f]{1,8}$', s):
        return (False, 0)
    v = int(s, 16)
    return (True, v - 0x100000000 if v & 0x80000000 else v)


def lsdb_unique(devices):
    """Cada LSA una vez aunque lo reporten varios equipos o procesos (1.5.0, D29). La identidad no lleva la secuencia:
    LSA de router (área, anunciante, LSA); externa (anunciante, prefijo, longitud); de red (área, anunciante, LSA).
    De cada LSA se usa una sola versión completa, la de mayor secuencia (lsa_seq_rank: una con secuencia gana a una
    sin ella); a igual secuencia, o si ninguna la tiene, la del primero que lo reporta. Así un LSA refrescado entre dos capturas cuenta una vez y todos
    los enlaces de un LSA de router salen de la misma versión (equipo, proceso, secuencia). Devuelve tres listas de
    (device_id, registro) en el orden en que aparece cada LSA: enlaces de los LSA de router, externas y LSA de red."""
    best = collections.OrderedDict()    # identidad -> [rango, versión, [(device_id, registro)]]

    def offer(k, version, did, r):
        rank = lsa_seq_rank(r.get('seq', ''))
        x = best.get(k)
        if x is None or (x[1] != version and rank > x[0]):
            x = best[k] = [rank, version, []]
        if x[1] == version:
            x[2].append((did, r))

    for dev in devices:
        did = dev.device_id
        for r in dev.lsdb_router:
            offer(('router', ospf_area_key(r['area']), r['adv_router'] or r['lsa_id'], r['lsa_id']),
                  (did, r.get('process', ''), r.get('seq', '')), did, r)
        for r in dev.lsdb_external:
            offer(('external', r['adv_router'], r['prefix'], str(r.get('prefix_len', ''))), id(r), did, r)
        for r in dev.lsdb_network:
            offer(('network', ospf_area_key(r['area']), r['adv_router'], r['lsa_id']), id(r), did, r)
    out = {'router': [], 'external': [], 'network': []}
    for k, x in best.items():
        out[k[0]].extend(x[2])
    return out['router'], out['external'], out['network']


def _lsdb_transit_names(nets):
    """(área, DR) -> 'network <prefijo>/<máscara>' según el LSA de red (Link State ID = IP del DR, Network Mask)."""
    names = {}
    for _did, r in nets:
        mlen = r.get('mask_len')
        net = make_net(r['lsa_id'], mlen) if is_ipv4(r['lsa_id']) and str(mlen).isdigit() else None
        if net is not None:
            names.setdefault((ospf_area_key(r['area']), r['lsa_id']), 'network %s' % net)
    return names


def _lsdb_graph(devices):
    """Grafo de la LSDB sin duplicados: {área: {'name', 'routers', 'nets', 'edges'}}. Aristas punto a punto
    (router <-> router) y de red de tránsito (cada router adjunto <-> red); la red es 'network <prefijo>/<máscara>'
    si hay LSA de red, si no 'network DR <IP del DR>'. edges: (a, b) -> {'metric', 'refs'}."""
    links, _exts, nets = lsdb_unique(devices)
    names = _lsdb_transit_names(nets)
    areas = collections.OrderedDict()

    def area(raw):
        k = ospf_area_key(raw)
        return areas.setdefault(k, {'name': k if not raw else str(raw).split()[0], 'routers': set(),
                                    'nets': collections.OrderedDict(), 'edges': collections.OrderedDict()})

    def edge(g, a, b, metric, ref):
        e = g['edges'].setdefault((a, b), {'metric': '', 'refs': []})
        if e['metric'] == '' and metric not in ('', None):
            e['metric'] = metric
        if ref:
            e['refs'].append(ref)

    def transit(g, ak, dr):
        name = names.get((ak, dr)) or 'network DR %s' % dr
        g['nets'].setdefault(name, dr)
        return name

    for _did, r in links:
        g = area(r['area'])
        a = r['adv_router'] or r['lsa_id']
        g['routers'].add(a)
        lt = (r['link_type'] or '').lower()
        if lt == 'point-to-point' and r['link_id']:
            g['routers'].add(r['link_id'])
            edge(g, min(a, r['link_id']), max(a, r['link_id']), r['metric'], r.get('ref', ''))
        elif lt == 'transit' and r['link_id']:
            edge(g, a, transit(g, ospf_area_key(r['area']), r['link_id']), r['metric'], r.get('ref', ''))
    for _did, r in nets:
        g = area(r['area'])
        name = transit(g, ospf_area_key(r['area']), r['lsa_id'])
        for rid in (r.get('attached') or str(r.get('attached_routers', '')).split(';')):
            if rid:
                g['routers'].add(rid)
                edge(g, rid, name, '', r.get('ref', ''))
    return areas


def lsdb_edges(devices, lookup):
    """Aristas de topology_edges con via = lsdb (1.5.0, D29). Un extremo es el device_id si su RID es de un equipo
    capturado (lookup); si no, el RID. resolved = si cuando todos los extremos que son routers se resolvieron."""
    edges = collections.OrderedDict()
    for g in _lsdb_graph(devices).values():
        for (a, b), e in g['edges'].items():
            ends = []
            for x in (a, b):
                if x.startswith('network '):
                    ends.append((x, True))
                else:
                    d = lookup(x)
                    ends.append((d, True) if d else (x, False))
            (na, ra), (nb, rb) = ends
            if na == nb:
                continue
            if not b.startswith('network '):
                (na, ra), (nb, rb) = sorted(ends)
            x = edges.setdefault((na, nb), {'resolved': True, 'refs': set()})
            x['resolved'] = x['resolved'] and ra and rb
            x['refs'].update(e['refs'])
    rows = [{'a_device': a, 'a_interface': '', 'b_device': b, 'b_interface': '', 'via': 'lsdb',
             'resolved': si_no(x['resolved']), 'source_ref': ';'.join(sorted(x['refs'])[:6])}
            for (a, b), x in edges.items()]
    rows.sort(key=lambda r: (r['resolved'] != 'yes', r['a_device'], r['b_device']))
    return rows


def diagram_ospf_areas(tables, devices):
    """ospf_area_<área>.dot (1.5.0, D29): un grafo por área con cada LSA una vez. Devuelve [(área, texto)]."""
    routers = dict((r['router_id'], r) for r in tables.get('ospf_routers', []))
    out = []
    for _k, g in sorted(_lsdb_graph(devices).items()):
        if not g['name']:
            continue
        lines = ['graph ospf_area {', '  label=%s; labelloc=t;' % dot_id('OSPF area ' + g['name']),
                 '  layout=neato; overlap=false; node [shape=box, fontsize=10];']
        for rid in sorted(g['routers']):
            r = routers.get(rid, {})
            tag = (' (ABR)' if r.get('abr') == 'yes' else '') + (' (ASBR)' if r.get('asbr') == 'yes' else '')
            lines.append('  %s [label=%s];' % (dot_id(rid), dot_id(rid + tag)))
        for name, dr in sorted(g['nets'].items()):
            label = 'transit\\n%s' % (name[len('network '):] if not name.startswith('network DR ') else 'DR ' + dr)
            lines.append('  %s [shape=ellipse, label=%s];' % (dot_id(name), dot_id(label)))
        for (a, b), e in sorted(g['edges'].items()):
            attr = ' [label=%s]' % dot_id(str(e['metric'])) if e['metric'] != '' else ''
            lines.append('  %s -- %s%s;' % (dot_id(a), dot_id(b), attr))
        lines.append('}')
        out.append((g['name'], '\n'.join(lines) + '\n'))
    return out


def ospf_router_rows(run, devices):
    """Routers vistos en la LSDB: áreas, ABR/ASBR, enlaces y externas agrupadas por router anunciante. 1.5.0 (D29):
    los enlaces y las externas cuentan cada LSA una vez aunque lo reporten varios equipos, en su versión más nueva
    (lsdb_unique)."""
    info = collections.OrderedDict()
    links, exts, _nets = lsdb_unique(devices)
    once = set(id(r) for _did, r in links + exts)

    def rec(rid):
        return info.setdefault(rid, {'router_id': rid, 'areas': set(), 'abr': False, 'asbr': False, 'links': 0,
                                     'externals': 0, 'tags': collections.Counter(), 'devices': set(), 'ref': ''})
    for dev in devices:
        for r in dev.lsdb_router:
            x = rec(r['adv_router'] or r['lsa_id'])
            x['areas'].add(r['area'])
            if id(r) in once:
                x['links'] += 1
            x['devices'].add(dev.device_id)
            x['ref'] = x['ref'] or r.get('ref', '')
        for r in dev.lsdb_external:
            x = rec(r['adv_router'])
            x['asbr'] = True
            x['devices'].add(dev.device_id)
            if id(r) in once:
                x['externals'] += 1
                if r.get('tag') not in ('', None, '0', 0):
                    x['tags'][decode_ospf_tag(r['tag'])] += 1
            x['ref'] = x['ref'] or r.get('ref', '')
        for rid, flags in (dev.facts.get('ospf_flags') or {}).items():
            x = rec(rid)
            x['abr'] = x['abr'] or 'ABR' in flags
            x['asbr'] = x['asbr'] or 'ASBR' in flags
        for r in dev.ospf_border_routers:
            x = rec(r['router_id'])
            x['devices'].add(dev.device_id)
            if 'ABR' in r['kind']:
                x['abr'] = True
            if 'ASBR' in r['kind']:
                x['asbr'] = True
            if r.get('area'):
                x['areas'].add(r['area'])
    rows = []
    for rid, x in info.items():
        areas = set()
        stub = set()
        for a in x['areas']:
            if not a:
                continue
            m = re.match(r'^(\S+)(?:\s*\[(\w+)\])?', a)
            areas.add(m.group(1))
            if m.group(2) and m.group(2).lower() in ('stub', 'nssa', 'totally'):
                stub.add(m.group(1))
        x['areas'] = areas
        rows.append({'router_id': rid, 'areas': ';'.join(sorted(areas)), 'stub_areas': ';'.join(sorted(stub)),
                     'abr': si_no(x['abr'] or len(areas) > 1), 'asbr': si_no(x['asbr']),
                     'links': x['links'], 'externals': x['externals'],
                     'external_tags': '; '.join('%s=%d' % (k, v) for k, v in x['tags'].most_common(10)),
                     'seen_by': ';'.join(sorted(x['devices'])), 'source_ref': x['ref']})
    return rows


def diagram_ospf(run, tables):
    """ospf_graph.dot: routers, enlaces punto a punto y redes de tránsito (desde la LSDB)."""
    rows = [r for r in tables.get('ospf_lsdb_router', [])]
    if not rows:
        return ''
    routers = dict((r['router_id'], r) for r in tables.get('ospf_routers', []))
    lines = ['graph ospf {', '  layout=neato; overlap=false; node [shape=box, fontsize=10];']
    seen_nodes = set()
    seen_edges = set()
    for rid, r in sorted(routers.items()):
        tag = ' (ABR)' if r['abr'] == 'yes' else ''
        tag += ' (ASBR)' if r['asbr'] == 'yes' else ''
        lines.append('  %s [label=%s];' % (dot_id(rid), dot_id(rid + tag)))
        seen_nodes.add(rid)
    for r in rows:
        a = r['adv_router'] or r['lsa_id']
        lt = (r['link_type'] or '').lower()
        if 'point' in lt or 'another router' in lt:
            k = tuple(sorted((a, r['link_id'])))
            if k not in seen_edges:
                seen_edges.add(k)
                lines.append('  %s -- %s [label=%s];' % (dot_id(k[0]), dot_id(k[1]), dot_id(str(r['metric']))))
        elif 'transit' in lt:
            net = 'network ' + r['link_id']
            if net not in seen_nodes:
                seen_nodes.add(net)
                lines.append('  %s [shape=ellipse, label=%s];' % (dot_id(net), dot_id('transit\\nDR ' + r['link_id'])))
            k = (a, net)
            if k not in seen_edges:
                seen_edges.add(k)
                lines.append('  %s -- %s [label=%s];' % (dot_id(a), dot_id(net), dot_id(str(r['metric']))))
    lines.append('}')
    return '\n'.join(lines) + '\n'
