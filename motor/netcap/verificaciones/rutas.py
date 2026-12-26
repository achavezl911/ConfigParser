# -*- coding: utf-8 -*-
"""Rutas: RT-01, RT-02 y RT-03"""

import collections
import ipaddress

from .. import fuentes
from ..consolidacion import route_is_artifact
from ..constantes import CONF_CONFIG, CONF_OUTPUT, UNKNOWN_DOMAIN
from ..dominios import iface_domain
from ..ipv4 import iface_net, is_ipv4, make_net
from ..modelo import _ref_inside
from ..util import _unique
from .ayudas import MOTIVO_VRF_DUDOSA, P2P_IFACE_RE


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
        self.cover(did, 'RT-01', not why, why or 'evaluated')
        if why:
            return
        arp_by_vrf = collections.defaultdict(set)
        for a in dev.arp:
            v = (a['vrf'] or '').lower()
            v = '' if v in ('global', 'default') else v
            arp_by_vrf[v]   # la VRF se capturó aunque solo tenga entradas incompletas
            if a['mac'] != '(incomplete)':
                arp_by_vrf[v].add(a['ip'])   # una entrada Incomplete no es ARP resuelto
        encendidas = [rec for rec in dev.ifaces.values() if rec['admin'] != 'down' and not rec.get('cfg_shutdown')]
        nets = [n for n in (iface_net(rec) for rec in encendidas) if n is not None and n.prefixlen < 32]
        seen = set()
        nets_if = [(iface_net(rec), rec) for rec in encendidas]
        nets_if = [(n, rec) for n, rec in nets_if if n is not None and n.prefixlen < 32]
        for r in statics:
            nh = r['next_hop']
            if not is_ipv4(nh or '') or nh in seen:
                continue
            addr = ipaddress.IPv4Address(nh)
            if not any(addr in n for n in nets):
                continue  # next-hop recursivo: no se espera ARP
            via = r['interface'] or next((rec['interface'] for n, rec in nets_if if addr in n), '')
            if P2P_IFACE_RE.match(via or ''):
                continue  # C-07: VTI, túnel, WireGuard o PPP no tienen ARP por diseño
            rv = tabla(r)
            if rv not in arp_by_vrf:
                continue  # no se capturó el ARP de esa VRF: no se puede afirmar que falta
            seen.add(nh)
            if nh not in arp_by_vrf[rv]:
                self.add('RT-01', 'medium', did, nh, 'Static route %s/%s with next-hop %s that has no ARP entry.'
                         % (r['prefix'], r['prefix_len'], nh), r['ref'])

    def _rt02(self, dev):
        did = dev.device_id
        nets = []
        for rec in dev.ifaces.values():
            for cidr in ['%s/%s' % (rec['ipv4'], rec['prefix_len'])] + list(rec['secondary']):
                try:
                    n = ipaddress.IPv4Network(cidr, strict=False)
                except ValueError:
                    continue
                if n.prefixlen >= 32 or n.network_address == ipaddress.IPv4Address('0.0.0.0'):
                    continue
                nets.append((rec.get('vrf_options') or {rec['vrf'] or ''}, n, rec))
        if len(nets) < 2:
            self.cover(did, 'RT-02', False, 'not enough interfaces with addressing')
            return
        done, doubtful = set(), False
        for i in range(len(nets)):
            for j in range(i + 1, len(nets)):
                (va, na, ra), (vb, nb, rb) = nets[i], nets[j]
                if not va & vb or ra is rb or not na.overlaps(nb):
                    continue
                if len(va | vb) > 1:   # 1.8.0 (P-2): solo se empalman si las dos están en la misma VRF, y no se sabe
                    doubtful = True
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
        ok = bool(done) or not doubtful
        self.cover(did, 'RT-02', ok, 'evaluated' if ok else MOTIVO_VRF_DUDOSA)

    def _rt03(self, devices):
        if not getattr(self.run.opts, 'zones', None):
            for d in devices:
                self.cover(d.device_id, 'RT-03', False, 'requires config/zones_map.csv (defined domains)')
            return
        where = collections.defaultdict(lambda: collections.defaultdict(list))
        owner = {}
        conn = {}
        routed = collections.defaultdict(list)
        for d in devices:
            nets = []
            for rec in d.ifaces.values():
                for ip in [rec['ipv4'], rec.get('standby_ip')] + [x.split('/')[0] for x in rec['secondary']]:
                    if ip:
                        owner.setdefault(ip, d.device_id)
                n = iface_net(rec)
                if n is not None and n.prefixlen < 32:
                    nets.append(n)
            for r in d.routes:
                if r['protocol'] == 'connected':
                    n = make_net('%s/%s' % (r['prefix'], r['prefix_len']))
                    if n is not None and n.prefixlen < 32:
                        nets.append(n)
                elif r['protocol'] != 'local':
                    routed[(d.device_id, '%s/%s' % (r['prefix'], r['prefix_len']))].append(r['next_hop'] or '')
            conn[d.device_id] = nets

        def _in(ip, nets):
            return is_ipv4(ip or '') and any(ipaddress.IPv4Address(ip) in n for n in nets)

        def transit(d, r):
            """Tramo de tránsito: el next-hop es otro equipo capturado (su IP), o está en una red conectada de otro
            equipo que enruta el mismo prefijo hacia afuera (sin volver a las redes de este equipo)."""
            nh = r['next_hop'] or ''
            if not is_ipv4(nh):
                return False
            if owner.get(nh, d.device_id) != d.device_id:
                return True
            pfx = '%s/%s' % (r['prefix'], r['prefix_len'])
            for o, nets in conn.items():
                if o == d.device_id or (o, pfx) not in routed or not _in(nh, nets):
                    continue
                if not any(_in(x, conn[d.device_id]) for x in routed[(o, pfx)]):
                    return True
            return False
        for d in devices:
            nets = [(iface_net(rec), rec) for rec in d.ifaces.values()]
            nets = [(n, rec) for n, rec in nets if n is not None]
            for r in d.routes:
                if r['data_source'] == 'config' or route_is_artifact(r) or r['protocol'] in ('connected', 'local') or \
                        str(r['prefix_len']) == '0':
                    continue
                if transit(d, r):
                    continue   # tramo de tránsito hacia otro equipo capturado: se compara donde termina el prefijo
                name = r['interface']
                if not name and is_ipv4(r['next_hop'] or ''):
                    a = ipaddress.IPv4Address(r['next_hop'])
                    name = next((rec['nameif'] or rec['interface'] for n, rec in nets if a in n), '')
                if not name:
                    continue
                dom = iface_domain(self.run, d, name)[0]
                if dom != UNKNOWN_DOMAIN:
                    where['%s/%s' % (r['prefix'], r['prefix_len'])][dom].append((d.device_id, r['ref']))
        for d in devices:
            self.cover(d.device_id, 'RT-03', True, 'evaluated')
        for prefix, doms in where.items():
            # 1.8.0 (R-06): dos VRF de un solo equipo en dominios distintos son lo normal, no un hallazgo
            if len(doms) < 2 or len(set(x[0] for v in doms.values() for x in v)) < 2:
                continue
            text = '; '.join('%s on %s' % (dom, ', '.join(sorted(set(x[0] for x in v)))) for dom, v in sorted(doms.items()))
            for dom, v in doms.items():
                for did, r in _unique(v):
                    self.add('RT-03', 'medium', did, prefix, 'Prefix %s is routed to different domains: %s.'
                             % (prefix, text), r)
