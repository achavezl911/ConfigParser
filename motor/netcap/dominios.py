# -*- coding: utf-8 -*-
"""Dominios de red: heurística, DomainResolver, dominios por interfaz"""

import csv
import ipaddress
import os
import re

from .constantes import DOMAINS, INFERRED_SOURCE, VRF_SOURCE, FatalError, UNKNOWN_DOMAIN
from .util import fs_path
from .ipv4 import iface_net, is_private, make_net
from .modelo import iface_key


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


class DomainResolver(object):
    """Resuelve el dominio de una interfaz, zona o IP: --zones (nombre y luego VRF), --networks, heurística,
    DESCONOCIDO."""

    def __init__(self, zones_rows, network_rows):
        self.zones = [r for r in zones_rows if not r[1].startswith(VRF_PREFIX)]
        self.vrfs = [(dev, name[len(VRF_PREFIX):], dom) for dev, name, dom in zones_rows if name.startswith(VRF_PREFIX)]
        self.nets = sorted(network_rows, key=lambda x: -x[0].prefixlen)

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

    def by_name(self, device, name):
        if not name:
            return None
        n = name.lower()
        d = (device or '').lower()
        for want in (d, '*'):
            for dev, nm, dom in self.zones:
                if dev == want and nm == n:
                    return dom
        return None

    def by_vrf(self, device, vrf):
        """Dominio de una fila vrf:<nombre>, sin distinguir mayúsculas; la del equipo gana a la de '*'."""
        if not vrf:
            return None
        for want in ((device or '').lower(), '*'):
            for dev, name, dom in self.vrfs:
                if dev == want and name.lower() == vrf.lower():
                    return dom
        return None

    def by_ip(self, addr):
        net = make_net(addr) if isinstance(addr, str) else addr
        if net is None:
            return None
        if net.subnet_of(LOOPBACK_NET):
            return None  # el loopback es interno al equipo: no se clasifica por --networks
        for n, dom in self.nets:
            if net.subnet_of(n) and (n.prefixlen or not is_private(net)):
                return dom   # 1.8.0: una dirección privada nunca cae en la fila 0.0.0.0/0
        return None

    def domains_of(self, net, ifaces=()):
        """1.8.0: todos los dominios que toca una red, {dominio: fuente}: el de la fila de --networks que la contiene (o el de
        su interfaz conectada) y los de las filas e interfaces que contiene ella. Si nada la contiene, el resto de la red es
        UNKNOWN: lo que contiene no dice de quién es lo demás."""
        dom = self.by_ip(net)
        out = {dom: 'networks_map'} if dom else {}
        for n, d in self.nets:
            if n != net and n.subnet_of(net):
                out[d] = 'networks_map'
        near, whole = {}, bool(dom)
        for rec in ifaces:
            n = iface_net(rec)
            if n is None or n.prefixlen >= 32 or rec['domain'] in (UNKNOWN_DOMAIN, '', None):
                continue
            inside = not dom and net.subnet_of(n)
            whole = whole or inside
            if inside or (n != net and n.subnet_of(net) and not rec['management_only']):
                near.setdefault(rec['domain'], set()).add(rec['domain_source'] or 'connected network')
        for d, srcs in near.items():   # el nombre (INFERIDO) solo si nada más lo dice, en cualquier orden
            out.setdefault(d, sorted(srcs, key=lambda x: (x == INFERRED_SOURCE, x))[0])
        if not whole:
            out[UNKNOWN_DOMAIN] = ''
        return out

    def named_domains(self):
        """1.8.0: los dominios que nombran los mapas y EXTERNAL; vacío sin mapas."""
        doms = set(d for _n, d in self.nets) | set(r[2] for r in self.zones) | set(r[2] for r in self.vrfs)
        return doms | {'EXTERNAL'} if doms else doms

    def resolve_iface(self, device, rec):
        """Dominio de una interfaz: (dominio, fuente)."""
        for name in (rec.get('nameif'), rec.get('interface')):
            dom = self.by_name(device, name)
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
        for name in (rec.get('nameif'), rec.get('interface'), rec.get('vrf')):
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
