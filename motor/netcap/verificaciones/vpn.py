# -*- coding: utf-8 -*-
"""Túneles y vecinos caídos: ST-05, ST-06 y ST-07"""

import collections
import re

from .. import fuentes
from ..constantes import CONF_CONFIG
from ..ipv4 import is_ipv4
from ..parsers.comunes import nombre_iface
from ..util import ref
from .ayudas import ESTABLISHED_SA, SA_PARSERS, _opt, _parse_handshake


class Vpn(object):
    """Métodos de CheckEngine: Túneles y vecinos caídos: ST-05, ST-06 y ST-07."""

    # --- ST-05 ---
    def _st05(self, dev):
        did = dev.device_id
        wg = [v for v in dev.vpn if v['kind'] == 'wireguard']
        if not wg:
            self.cover(did, 'ST-05', False, 'no wg show')
            return
        self.cover(did, 'ST-05', True, 'evaluated')
        times = [_parse_handshake(v['state']) for v in wg]
        ref_time = dev.facts.get('clock_dt_utc') or max([x for x in times if x] or [None])
        days = _opt(self.run.opts, 'stale_days', 7)
        for v, ts in zip(wg, times):
            obj = '%s %s' % (v.get('interface', ''), v['peer'] or '')
            if v['state'] == 'no handshake' or (ts is None and v['state'] == ''):
                self.add('ST-05', 'medium', did, obj.strip(), 'WireGuard peer %s with no handshake.' % obj.strip(), v['ref'])
            elif ts is not None and ref_time is not None and (ref_time - ts).days >= days:
                self.add('ST-05', 'medium', did, obj.strip(), 'WireGuard peer %s with last handshake %s (%d days before '
                         'the capture).' % (obj.strip(), ts.strftime('%Y-%m-%d'), (ref_time - ts).days), v['ref'])

    # --- ST-06 ---
    def _st06(self, dev):
        did = dev.device_id
        sa_captured = any(c.get('parser') in SA_PARSERS and not c.get('rejected') for c in dev.commands)
        configured = collections.OrderedDict()
        tunnel_groups = collections.OrderedDict()
        for e in dev.cfg.get('vpn_peers', []):
            if e.get('type') in ('ipsec-l2l', None, ''):
                tunnel_groups.setdefault(e['value'], e['ref'])
        disabled_vti = set()
        peer_vti = {}
        crypto_peers = collections.OrderedDict()
        peer_groups = collections.OrderedDict()
        for cb in dev.config_blocks:
            cur_if = None
            vti = {}
            for ln, text in cb['lines']:
                if text and not text[0].isspace():
                    cur_if = nombre_iface(text.split()) if text.startswith('interface ') else None
                elif cur_if:
                    md = re.match(r'^\s+tunnel destination (\d+\.\d+\.\d+\.\d+)', text)
                    if md:
                        vti.setdefault(cur_if, {})['dst'] = (md.group(1), ref(cb['file'], ln))
                    if re.match(r'^\s+tunnel protection ipsec\b', text):
                        vti.setdefault(cur_if, {})['prot'] = True
            for e in vti.values():
                if e.get('prot') and e.get('dst'):
                    crypto_peers.setdefault(e['dst'][0], e['dst'][1])   # VTI: el par del túnel usa el tunnel-group
            for ln, text in cb['lines']:
                m = re.match(r'^set vpn ipsec site-to-site peer (\S+)', text)
                if m:
                    configured.setdefault(m.group(1).strip("'"), ref(cb['file'], ln))
                    mv = re.search(r'\svti bind (\S+)', text)
                    if mv:
                        peer_vti[m.group(1).strip("'")] = mv.group(1)
                m = re.match(r'^set interfaces vti (\S+) disable\s*$', text)
                if m:
                    disabled_vti.add(m.group(1))
                m = re.match(r'^\s*set peer (\d+\.\d+\.\d+\.\d+)', text)
                if m:
                    configured.setdefault(m.group(1), ref(cb['file'], ln))
                m = re.match(r'^crypto map (\S+ \d+) set peer (.+)$', text.strip())
                if m:
                    ips = [ip for ip in m.group(2).split() if is_ipv4(ip)]
                    for ip in ips:
                        crypto_peers.setdefault(ip, ref(cb['file'], ln))
                    peer_groups.setdefault(m.group(1), []).extend(ips)   # par primario y de respaldo
        # C-08: en el ASA, ST-06 evalúa los pares de un crypto map; un tunnel-group L2L sin crypto map es huérfano
        if dev.platform in ('cisco_asa', 'cisco_ftd') and (crypto_peers or tunnel_groups):
            for ip, r in crypto_peers.items():
                configured.setdefault(ip, r)
            self._orphans = [(tg, r) for tg, r in tunnel_groups.items() if tg not in crypto_peers]
        else:
            for tg, r in tunnel_groups.items():
                configured.setdefault(tg, r)
            self._orphans = []
        for v in dev.vpn:
            if v['state'] == 'configured' and v['peer']:
                configured.setdefault(v['peer'], v['ref'])
        # C-09: túnel deshabilitado administrativamente (EdgeOS: vti con 'disable' ligado al par)
        disabled = [(p, peer_vti[p], configured[p]) for p in list(configured) if peer_vti.get(p) in disabled_vti]
        if configured or disabled:
            self.cover(did, 'ST-09', True, 'evaluated')
        else:
            self.cover(did, 'ST-09', False, 'no configured IPsec peers')
        for p, vti, r in disabled:
            configured.pop(p, None)
            self.add('ST-09', 'informational', did, p, 'IPsec peer %s with tunnel %s administratively disabled '
                     '(set interfaces vti %s disable): not evaluated as "no SA".' % (p, vti, vti), r,
                     conf=CONF_CONFIG)
        up_any = set()
        caidos = set()
        for v in dev.vpn:
            st = v['state'] or ''
            if st != 'configured' and (ESTABLISHED_SA.match(st.split()[0] if st else '') or
                                        re.search(r'\b(?:up|established|conectado|instalada|ready|qm_idle|mm_active|'
                                                  r'connected|installed)\b', st, re.I)):
                up_any.add((v['peer'] or '').split(':')[0])
            elif st and st != 'configured' and v['peer']:
                caidos.add(v['peer'].split(':')[0])   # una salida lo muestra, sin SA establecida
        # 1.8.0 (M3): un par que no se ve en una salida de SA cortada, filtrada o ilegible puede estar en lo que falta
        sin_sa = fuentes.sin_prueba(dev, 'sa')
        if dev.platform in ('cisco_asa', 'cisco_ftd') and (crypto_peers or tunnel_groups):
            self.cover(did, 'ST-08', True, 'evaluated')
            for tg, r in self._orphans:
                if tg in up_any:
                    continue  # tiene SA activa (mapa dinámico): no es huérfano
                self.add('ST-08', 'low', did, tg, 'tunnel-group %s (ipsec-l2l) with no crypto map using it%s.'
                         % (tg, '' if sa_captured and not sin_sa else '; no SA output to confirm whether it is in use'), r,
                         conf=CONF_CONFIG)
        else:
            self.cover(did, 'ST-08', False, 'only ASA/FTD with an L2L tunnel-group')
        if not configured or not sa_captured:
            self.cover(did, 'ST-06', False, 'no configured IPsec peers' if not configured else
                       'no SA output (show vpn-sessiondb l2l, show crypto ikev2 sa, show vpn ipsec sa, '
                       'swanctl --list-sas)')
            return
        self.cover(did, 'ST-06', not sin_sa, sin_sa or 'evaluated')
        up = set()
        for v in dev.vpn:
            st = v['state'] or ''
            if st != 'configured' and (ESTABLISHED_SA.match(st.split()[0] if st else '') or
                                        re.search(r'\b(?:up|established|conectado|instalada|ready|qm_idle|mm_active|'
                                                  r'connected|installed)\b', st, re.I)):
                up.add(v['peer'])
                up.add((v['peer'] or '').split(':')[0])
        for peer, r in configured.items():
            if peer in up or peer.split('/')[0] in up:
                continue
            if any(peer in g and any(x in up for x in g) for g in peer_groups.values()):
                continue   # par de respaldo de una entrada cuyo par primario tiene SA
            if sin_sa and peer not in caidos:
                continue
            self.add('ST-06', 'medium', did, peer, 'IPsec peer %s configured with no established SA in the captured output.'
                     % peer, r)

    # --- ST-07 ---
    def _st07(self, dev):
        did = dev.device_id
        bgp = [n for n in dev.neighbors if n['protocol'] == 'bgp' and (n.get('drops') != '' and
                                                                        n.get('drops') is not None or n.get('last_reset'))]
        if not bgp:
            self.cover(did, 'ST-07', False, 'no show ip bgp neighbors (detail)')
            return
        self.cover(did, 'ST-07', True, 'evaluated')
        limit = _opt(self.run.opts, 'bgp_drops', 10)
        for n in bgp:
            drops = n.get('drops')
            why = []
            if isinstance(drops, int) and drops > limit:
                why.append('%d dropped connections (threshold %d)' % (drops, limit))
            lr = n.get('last_reset') or ''
            notif = n.get('notification') or ''
            admin = re.search(r'administrative|admin(?:istratively)? (?:reset|shutdown)|cease/admin', lr + ' ' + notif,
                              re.I)
            if (re.search(r'notification|error|hold time expired', lr, re.I) or notif) and not admin:
                direction = ('notification sent' if re.search(r'notification sent', lr, re.I) else
                             'notification received' if re.search(r'notification received', lr, re.I) else '')
                part = 'last reset %s' % lr
                if notif:
                    part += '; message: %s' % notif
                if direction:
                    part += ' (%s)' % direction
                why.append(part)
            if why:
                self.add('ST-07', 'medium', did, n['neighbor_ip'], 'Unstable BGP neighbor %s: %s.'
                         % (n['neighbor_ip'], '; '.join(why)), n['ref'])
