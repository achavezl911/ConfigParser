# -*- coding: utf-8 -*-
"""CheckEngineV12: verificaciones añadidas en la 1.2.0"""

import collections
import ipaddress
import re

from ..constantes import CONF_CONFIG, CONF_INFERRED, CONF_NOT_CONCLUSIVE, CONF_OUTPUT, UNKNOWN_DOMAIN
from ..util import _unique, human_seconds, ref
from ..ipv4 import iface_net, is_ipv4, make_net
from ..modelo import _ref_inside, iface_key
from ..dominios import iface_domain
from ..parsers.comunes import expand_vlan_list
from ..consolidacion import route_is_artifact
from .ayudas import (ADMIN_SNMP_PORT, ESTABLISHED_SA, MOTIVO_FILTRO, MOTIVO_MARCA_SIN_REFERENCIA, MOTIVO_SIN_REFERENCIA,
                     P2P_IFACE_RE, SA_PARSERS,
                     _acl_names_and_refs, _default_next_hops, _edge_is_lan_or_tunnel, _edge_is_wan, _first_ref, _opt,
                     _parse_handshake,
                     _port_list, _role_key, afirma_ausencia, edgeos_model, excluida_por_filtro, is_public_ipv4,
                     rancid_without_snmp_community)

# 1.5.0 (D27): de dónde salió la referencia de hora del desfase (MG-11), en el texto del hallazgo
CLOCK_REF_SOURCES = {'anotacion': 'la hora UTC anotada por la herramienta de captura tras show clock',
                     'prefijo': 'el sello de hora con zona de la línea de show clock',
                     'encabezado': 'el sello de hora con zona del encabezado del archivo',
                     'nombre': 'el sello de hora del nombre del archivo'}


class CheckEngineV12(object):
    """Mezcla de métodos de verificación v1.2.0 (se agregan a CheckEngine)."""

    def clock(self, dev):
        """MG-11: show clock con '*' o '.' (hora no autoritativa o sin sincronizar) y desfase contra la referencia de
        hora de la captura. 1.5.0 (D27): nunca contra la hora de la corrida; sin referencia no se mide el desfase."""
        did = dev.device_id
        c = dev.facts.get('clock_info')
        if not c:
            self.cover(did, 'MG-11', False, 'sin show clock / date')
            return
        cr = dev.facts.get('clock_ref')
        utc = dev.facts.get('clock_dt_utc')
        if cr is None:
            # Sin referencia no se mide el desfase; la marca '*' o '.' sí se evalúa (hay hallazgo, como en MG-01)
            if c.get('unsynced'):
                self.cover(did, 'MG-11', True, MOTIVO_MARCA_SIN_REFERENCIA)
            else:
                self.cover(did, 'MG-11', False, MOTIVO_SIN_REFERENCIA)
        elif not c.get('unsynced') and utc is None:
            self.cover(did, 'MG-11', False, 'zona horaria %s no reconocida: no se calcula el desfase' % c.get('tz', ''))
            return
        else:
            self.cover(did, 'MG-11', True, 'evaluada')
        ntp_ok = bool(dev.cfg['ntp_servers']) or any(a.get('synced') in (True, 'si') for a in dev.ntp_assoc)
        if c.get('unsynced'):
            # No depende de la referencia de hora: lo dice la salida del equipo
            self.add('MG-11', 'media', did, 'show clock', 'show clock marca la hora como %s: el equipo no está '
                     'sincronizado por NTP.' % ('no autoritativa (*)' if c.get('flag') == '*' else
                                                'autoritativa pero sin sincronizar (.)'), c.get('ref', ''),
                     conf=CONF_OUTPUT)
        off = dev.facts.get('clock_offset_s')
        limit = _opt(self.run.opts, 'clock_skew', 300)
        if cr is not None and off is not None and abs(off) > limit:
            # La referencia la declara el operador o su herramienta de captura: inferido
            fxos = (dev.facts.get('time_source') or {}).get('value', '').upper() == 'FXOS'
            tail = ('; la hora viene de FXOS: revise el NTP del chasis' if fxos else
                    ('' if ntp_ok else '; sin NTP configurado'))
            self.add('MG-11', 'baja' if ntp_ok else 'media', did, 'desfase', 'Reloj desfasado %+d s (%s) respecto '
                     'de %s (umbral %d s)%s.' % (off, human_seconds(off), CLOCK_REF_SOURCES[cr['source']], limit, tail),
                     '%s;%s' % (c.get('ref', ''), cr['ref']), conf=CONF_INFERRED)

    def v12_checks(self, dev, devices):
        did = dev.device_id
        self._mg08_mg09(dev)
        self._fw11_fw12(dev)
        self._st04(dev)
        self._st05(dev)
        self._st06(dev)
        self._st07(dev)
        self._ha(dev)
        self._rt01(dev)
        self._rt02(dev)
        self._l201(dev)
        return did

    # --- MG-08 / MG-09 ---
    def _mg08_mg09(self, dev):
        did = dev.device_id
        plat = dev.platform
        if plat == 'edgeos' and any(cb.get('family') == 'edgeos' for cb in dev.config_blocks) and \
                'config_complete' not in dev.flags:
            self.cover(did, 'MG-08', False, 'configuración parcial o filtrada (show configuration commands | ...)')
            self.cover(did, 'MG-09', False, 'configuración parcial o filtrada (show configuration commands | ...)')
        elif plat == 'edgeos' and any(cb.get('family') == 'edgeos' for cb in dev.config_blocks):
            m = edgeos_model(dev)
            dev.cfg['_edge_model'] = m
            self.cover(did, 'MG-08', True, 'evaluada')
            used = set()
            for e in m['ifaces'].values():
                used |= set(e['fw'].values())
            for name, e in m['ifaces'].items():
                if _edge_is_lan_or_tunnel(name, e) and 'local' not in e['fw']:
                    self.add('MG-08', 'media', did, name, 'Interfaz %s (%s) sin firewall local.' % (name, e['type']),
                             e['ref'], conf=CONF_CONFIG)
            for fw, d in m['firewalls'].items():
                if fw not in used and fw not in m['refs']:
                    self.add('MG-08', 'media', did, 'firewall name %s' % fw, 'Firewall "%s" definido y sin uso '
                             '(ninguna interfaz ni zona lo referencia).' % fw, d['ref'], conf=CONF_CONFIG)
            # MG-09: reglas del firewall local de interfaces WAN
            self.cover(did, 'MG-09', True, 'evaluada')
            admin = {m['ssh_port']: 'SSH'}
            for p in m['gui_ports']:
                admin[p] = 'GUI'
            if m['snmp']:
                admin[ADMIN_SNMP_PORT] = 'SNMP'
            wan_by_fw = collections.OrderedDict()
            for name, e in m['ifaces'].items():
                if not _edge_is_wan(name, e, dev):
                    continue
                fwname = e['fw'].get('local')
                if not fwname:
                    self.add('MG-09', 'alta', did, name, 'Interfaz WAN %s sin firewall local: %s del equipo '
                             'expuestos a orígenes públicos.' % (name, '/'.join(sorted(set(admin.values())))),
                             e['ref'], conf=CONF_CONFIG)
                    continue
                wan_by_fw.setdefault(fwname, []).append(name)
                fwd = m['firewalls'].get(fwname, {})
                if (fwd.get('default') or '').lower() == 'accept':
                    self.add('MG-09', 'alta', did, '%s default-action' % fwname, 'Firewall local "%s" de la WAN %s con '
                             'default-action accept: %s del equipo expuestos a orígenes públicos salvo lo que bloqueen '
                             'sus reglas.' % (fwname, name, '/'.join(sorted(set(admin.values())))),
                             fwd.get('ref', e['ref']), conf=CONF_CONFIG)
            # C-10: grupos resueltos; una ocurrencia por regla con todas sus interfaces WAN y todos sus orígenes
            for fwname, ifnames in wan_by_fw.items():
                fw = m['firewalls'].get(fwname, {'rules': {}})
                for rid, rule in fw['rules'].items():
                    if rule['disabled'] or rule['action'] != 'accept':
                        continue
                    if rule['states'] and not ({'new', 'invalid'} & rule['states']):
                        continue  # solo established/related: no abre acceso nuevo
                    sources = [x.strip() for x in rule['src'].split(',') if x.strip()] if rule['src'] else []
                    src_desc = []
                    for kind, gname in rule['src_groups']:
                        members = m['groups'].get(kind, {}).get(gname, [])
                        sources += members
                        src_desc.append('%s %s (%s)' % (kind, gname, ', '.join(members) if members else
                                                        'sin miembros en la fuente'))
                    if rule['src']:
                        src_desc.insert(0, ', '.join(x.strip() for x in rule['src'].split(',')))
                    if (rule['src'] or rule['src_groups']) and not any(
                            is_public_ipv4(x.split('/')[0]) for x in sources if re.match(r'^[\d./]+$', x)):
                        continue  # orígenes privados: no es administración desde Internet
                    ports = _port_list(rule['dport'])
                    for g in rule['dport_groups']:
                        ports |= _port_list(','.join(m['groups']['port-group'].get(g, [])))
                    hit = sorted(set(admin[p] for p in ports if p in admin)) if ports else \
                        (sorted(set(admin.values())) if rule['proto'] in ('', 'all', 'tcp', 'udp') else [])
                    if hit:
                        self.add('MG-09', 'alta', did, '%s rule %s' % (fwname, rid), 'Firewall local "%s" (WAN: %s), '
                                 'regla %s: acepta %s (puertos %s) desde %s.'
                                 % (fwname, ', '.join(ifnames), rid, '/'.join(hit),
                                    ', '.join(str(p) for p in sorted(p for p in ports if p in admin)) or 'todos',
                                    '; '.join(src_desc) or 'cualquier origen'), rule['ref'], conf=CONF_CONFIG)
        elif plat == 'pfsense' and dev.pf_rules:
            self.cover(did, 'MG-08', False, 'solo EdgeOS/VyOS')
            self.cover(did, 'MG-09', True, 'evaluada')
            wan = set()
            for rec in dev.ifaces.values():
                if (rec['ipv4'] and is_public_ipv4(rec['ipv4'])) or (rec['description'] or '').upper() == 'WAN':
                    wan.add(rec['interface'])
            for nh, via in _default_next_hops(dev):
                if via:
                    wan.add(via)
            for r in dev.pf_rules:
                if r.get('reply_to_gw') and is_public_ipv4(r['reply_to_gw']):
                    wan.add(r['interface'])  # C-11: regla con reply-to a un gateway público
            admin = {22: 'SSH', 443: 'GUI', 80: 'GUI', ADMIN_SNMP_PORT: 'SNMP'}
            shown = set(c['command'].split()[2] for c in dev.commands
                        if re.match(r'^pfctl -t \S+ -T show$', c['command']))
            for r in dev.pf_rules:
                if r['action'] != 'pass' or r['direction'] not in ('in', '') or r['interface'] not in wan:
                    continue
                label = r.get('label') or ''
                if 'USER_RULE' not in label:
                    continue
                src = r['src'] or 'any'
                table = re.match(r'^<([^<>\s]+)>$', src)
                if src != 'any' and not table and not is_public_ipv4(src.split('/')[0].strip('()<>')):
                    continue
                ports = _port_list(r['dst_port'].replace('=', '').strip()) if r['dst_port'] else set()
                if r['dst_port'] and not ports:
                    continue  # puerto con nombre no reconocido: no se presume administración
                to_self = r['dst'] in ('any', '(self)', 'self') or 'self' in r['dst']
                named = re.search(r'\b(?:ssh|gui|webconfigurator|webgui|management|admin|gestion|gestión)\b', label,
                                  re.I)
                hit = sorted(set(admin[p] for p in ports if p in admin)) if ports else \
                    (['SSH/GUI/SNMP'] if to_self and r['protocol'] in ('', 'tcp', 'udp') else [])
                if not hit and named and ports:
                    hit = ['administración']
                if not (hit and to_self):
                    continue
                note = ''
                if table:
                    note = ('; miembros de la tabla <%s> no capturados' % table.group(1)
                            if table.group(1) not in shown else '; orígenes de la tabla <%s>' % table.group(1))
                self.add('MG-09', 'alta', did, '%s (%s)' % (label or r['interface'], r['interface']),
                         'Regla de la WAN %s permite %s (puerto %s) hacia el propio firewall desde %s%s.'
                         % (r['interface'], '/'.join(hit), r['dst_port'].replace('=', '').strip() or 'cualquiera',
                            src, note), r['ref'], note=note.strip('; '), conf=CONF_OUTPUT)
        else:
            self.cover(did, 'MG-08', False, 'solo EdgeOS/VyOS con show configuration commands')
            self.cover(did, 'MG-09', False, 'solo EdgeOS, pfSense o MikroTik con reglas capturadas')

    # --- FW-11 / FW-12 ---
    def _fw11_fw12(self, dev):
        did = dev.device_id
        if dev.platform in ('cisco_asa', 'cisco_ftd', 'cisco_ios', 'cisco_iosxe') and dev.config_blocks and \
                not afirma_ausencia(dev, 'FW-11'):
            self.cover(did, 'FW-11', False, MOTIVO_FILTRO if excluida_por_filtro(dev, 'FW-11') else
                       'configuración parcial o filtrada: no se puede afirmar que una ACL no tiene referencias')
        elif dev.platform in ('cisco_asa', 'cisco_ftd', 'cisco_ios', 'cisco_iosxe') and dev.config_blocks:
            self.cover(did, 'FW-11', True, 'evaluada')
            defined, refs = _acl_names_and_refs(dev)
            anyany = set()
            for r in dev.acl_rows:
                if r.get('row_type') == 'ace' and r.get('action') == 'permit' and \
                        r.get('src') in ('any', 'any4', '0.0.0.0/0') and r.get('dst') in ('any', 'any4', '0.0.0.0/0') \
                        and r.get('protocol') in ('ip', ''):
                    anyany.add(r['acl'])
            rancid_nosnmp = dev.platform in ('cisco_ios', 'cisco_iosxe') and (
                rancid_without_snmp_community(dev) or dev.config_hides('snmp-server community x RO 10'))
            kinds = dev.cfg.get('_acl_kinds') or {}
            for name, r in defined.items():
                if refs.get(name):
                    continue
                if rancid_nosnmp and kinds.get(name) == 'standard':
                    # C-06: RANCID quita 'snmp-server community'; la referencia pudo estar en una línea eliminada
                    self.add('FW-11', 'informativa', did, name, 'ACL estándar "%s" sin referencia en una configuración '
                             'sin líneas snmp-server (export RANCID o filtro de secretos): no concluyente (la '
                             'referencia pudo estar en una línea eliminada).' % name, r, conf=CONF_NOT_CONCLUSIVE)
                    continue
                note = ' Contiene permit ip any any.' if name in anyany else ''
                self.add('FW-11', 'media', did, name, 'ACL "%s" definida sin access-group ni otra referencia.%s'
                         % (name, note), r, conf=CONF_CONFIG)
        else:
            self.cover(did, 'FW-11', False, 'sin configuración de ASA/FTD/IOS')
        if dev.platform == 'cisco_asa' and any(cb.get('family') in ('cisco', None) for cb in dev.config_blocks) and \
                not afirma_ausencia(dev, 'FW-12'):
            self.cover(did, 'FW-12', False, MOTIVO_FILTRO if excluida_por_filtro(dev, 'FW-12') else
                       'configuración parcial: no se puede afirmar que falta una ACL de entrada')
        elif dev.platform == 'cisco_asa' and any(cb.get('family') in ('cisco', None) for cb in dev.config_blocks):
            self.cover(did, 'FW-12', True, 'evaluada')
            applied_in = set()
            has_global = False
            for name, meta in dev.acl_meta.items():
                if meta.get('control_plane'):
                    continue
                for a in meta.get('applied', []):
                    if a == 'global':
                        has_global = True
                    elif a.startswith('in:'):
                        applied_in.add(a[3:].lower())
            if not has_global:
                for rec in dev.ifaces.values():
                    if not rec['nameif'] or rec['management_only'] or rec.get('cfg_shutdown') or not rec['ipv4']:
                        continue
                    if rec['nameif'].lower() not in applied_in:
                        self.add('FW-12', 'media', did, rec['nameif'], 'Interfaz %s (%s, security-level %s) sin ACL '
                                 'de entrada: el filtrado queda en los niveles de seguridad.'
                                 % (rec['nameif'], rec['interface'], rec['security_level'] or '?'),
                                 rec['refs'][0] if rec['refs'] else '', conf=CONF_CONFIG)
        else:
            self.cover(did, 'FW-12', False, 'solo ASA con configuración')

    # --- ST-04 ---
    def _st04(self, dev):
        did = dev.device_id
        if not dev.ospf_interfaces:
            self.cover(did, 'ST-04', False, 'sin show ip ospf interface')
            return
        self.cover(did, 'ST-04', True, 'evaluada')
        with_nbr = set(iface_key(n['local_interface']) for n in dev.neighbors
                       if n['protocol'] == 'ospf' and n.get('local_interface'))
        for oi in dev.ospf_interfaces:
            if oi['enabled'] != 'si' or oi['passive'] == 'si' or oi['network_type'].upper() == 'LOOPBACK' or \
                    not oi['status'].startswith('up') or oi['interface'].lower().startswith('lo'):
                continue
            if oi['neighbors'] == 0 and iface_key(oi['interface']) not in with_nbr:
                self.add('ST-04', 'media', did, oi['interface'], 'Interfaz %s con OSPF (área %s, no pasiva) sin '
                         'vecinos.' % (oi['interface'], oi['area']), oi['ref'])

    # --- ST-05 ---
    def _st05(self, dev):
        did = dev.device_id
        wg = [v for v in dev.vpn if v['kind'] == 'wireguard']
        if not wg:
            self.cover(did, 'ST-05', False, 'sin wg show')
            return
        self.cover(did, 'ST-05', True, 'evaluada')
        times = [_parse_handshake(v['state']) for v in wg]
        ref_time = dev.facts.get('clock_dt_utc') or max([x for x in times if x] or [None])
        days = _opt(self.run.opts, 'stale_days', 7)
        for v, ts in zip(wg, times):
            obj = '%s %s' % (v.get('interface', ''), v['peer'] or '')
            if v['state'] == 'sin handshake' or (ts is None and v['state'] == ''):
                self.add('ST-05', 'media', did, obj.strip(), 'Par WireGuard %s sin handshake.' % obj.strip(), v['ref'])
            elif ts is not None and ref_time is not None and (ref_time - ts).days >= days:
                self.add('ST-05', 'media', did, obj.strip(), 'Par WireGuard %s con último handshake %s (%d días antes '
                         'de la captura).' % (obj.strip(), ts.strftime('%Y-%m-%d'), (ref_time - ts).days), v['ref'])

    # --- ST-06 ---
    def _st06(self, dev):
        did = dev.device_id
        sa_captured = any(c.get('parser') in SA_PARSERS for c in dev.commands)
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
                    mi = re.match(r'^interface (\S+)', text)
                    cur_if = mi.group(1) if mi else None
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
            if v['state'] == 'configurado' and v['peer']:
                configured.setdefault(v['peer'], v['ref'])
        # C-09: túnel deshabilitado administrativamente (EdgeOS: vti con 'disable' ligado al par)
        disabled = [(p, peer_vti[p], configured[p]) for p in list(configured) if peer_vti.get(p) in disabled_vti]
        if configured or disabled:
            self.cover(did, 'ST-09', True, 'evaluada')
        else:
            self.cover(did, 'ST-09', False, 'sin pares IPsec configurados')
        for p, vti, r in disabled:
            configured.pop(p, None)
            self.add('ST-09', 'informativa', did, p, 'Par IPsec %s con el túnel %s deshabilitado administrativamente '
                     '(set interfaces vti %s disable): no se evalúa como «sin SA».' % (p, vti, vti), r,
                     conf=CONF_CONFIG)
        up_any = set()
        for v in dev.vpn:
            st = v['state'] or ''
            if st != 'configurado' and (ESTABLISHED_SA.match(st.split()[0] if st else '') or
                                        re.search(r'\b(?:up|established|conectado|instalada|ready|qm_idle|mm_active|'
                                                  r'connected|installed)\b', st, re.I)):
                up_any.add((v['peer'] or '').split(':')[0])
        if dev.platform in ('cisco_asa', 'cisco_ftd') and (crypto_peers or tunnel_groups):
            self.cover(did, 'ST-08', True, 'evaluada')
            for tg, r in self._orphans:
                if tg in up_any:
                    continue  # tiene SA activa (mapa dinámico): no es huérfano
                self.add('ST-08', 'baja', did, tg, 'tunnel-group %s (ipsec-l2l) sin crypto map que lo use%s.'
                         % (tg, '' if sa_captured else '; sin salida de SA para confirmar si está en uso'), r,
                         conf=CONF_CONFIG)
        else:
            self.cover(did, 'ST-08', False, 'solo ASA/FTD con tunnel-group L2L')
        if not configured or not sa_captured:
            self.cover(did, 'ST-06', False, 'sin pares IPsec configurados' if not configured else
                       'sin salida de SA (show vpn-sessiondb l2l, show crypto ikev2 sa, show vpn ipsec sa, '
                       'swanctl --list-sas)')
            return
        self.cover(did, 'ST-06', True, 'evaluada')
        up = set()
        for v in dev.vpn:
            st = v['state'] or ''
            if st != 'configurado' and (ESTABLISHED_SA.match(st.split()[0] if st else '') or
                                        re.search(r'\b(?:up|established|conectado|instalada|ready|qm_idle|mm_active|'
                                                  r'connected|installed)\b', st, re.I)):
                up.add(v['peer'])
                up.add((v['peer'] or '').split(':')[0])
        for peer, r in configured.items():
            if peer in up or peer.split('/')[0] in up:
                continue
            if any(peer in g and any(x in up for x in g) for g in peer_groups.values()):
                continue   # par de respaldo de una entrada cuyo par primario tiene SA
            self.add('ST-06', 'media', did, peer, 'Par IPsec %s configurado sin SA establecida en la salida capturada.'
                     % peer, r)

    # --- ST-07 ---
    def _st07(self, dev):
        did = dev.device_id
        bgp = [n for n in dev.neighbors if n['protocol'] == 'bgp' and (n.get('drops') != '' and
                                                                        n.get('drops') is not None or n.get('last_reset'))]
        if not bgp:
            self.cover(did, 'ST-07', False, 'sin show ip bgp neighbors (detalle)')
            return
        self.cover(did, 'ST-07', True, 'evaluada')
        limit = _opt(self.run.opts, 'bgp_drops', 10)
        for n in bgp:
            drops = n.get('drops')
            why = []
            if isinstance(drops, int) and drops > limit:
                why.append('%d conexiones caídas (umbral %d)' % (drops, limit))
            lr = n.get('last_reset') or ''
            notif = n.get('notification') or ''
            admin = re.search(r'administrative|admin(?:istratively)? (?:reset|shutdown)|cease/admin', lr + ' ' + notif,
                              re.I)
            if (re.search(r'notification|error|hold time expired', lr, re.I) or notif) and not admin:
                direction = ('notificación enviada' if re.search(r'notification sent', lr, re.I) else
                             'notificación recibida' if re.search(r'notification received', lr, re.I) else '')
                part = 'último reinicio %s' % lr
                if notif:
                    part += '; mensaje: %s' % notif
                if direction:
                    part += ' (%s)' % direction
                why.append(part)
            if why:
                self.add('ST-07', 'media', did, n['neighbor_ip'], 'Vecino BGP %s inestable: %s.'
                         % (n['neighbor_ip'], '; '.join(why)), n['ref'])

    # --- HA-01 / HA-02 ---
    def _ha(self, dev):
        did = dev.device_id
        if dev.platform in ('cisco_asa', 'cisco_ftd'):
            units = [u for u in dev.units if u.get('ha_role') or u.get('ha_state')]
            if units or dev.failover_events:
                self.cover(did, 'HA-01', True, 'evaluada')
                for u in units:
                    if (u.get('ha_role') or '').lower().startswith('secondary') and \
                            (u.get('ha_state') or '').lower() == 'active':
                        ev = _first_ref(u.get('ref', '')) or dev.facts.get('ha_prompt_ref', '')
                        if 'prompt' in (u.get('fuente_ha') or '') and dev.facts.get('ha_prompt_ref'):
                            ev = dev.facts['ha_prompt_ref']
                        self.add('HA-01', 'baja', did, u.get('unit') or 'unidad', 'La unidad secundaria está activa '
                                 '(%s).' % (u.get('fuente_ha') or u.get('source') or 'salida'), ev,
                                 conf=CONF_OUTPUT)
                        break
                manual = [e for e in dev.failover_events if re.search(r'Set by the config command|failover active',
                                                                      e['reason'], re.I)]
                if manual:
                    e = manual[-1]
                    self.add('HA-01', 'baja', did, 'failover manual', 'Último failover manual el %s: %s -> %s (%s).'
                             % (e['time'] or '(sin fecha)', e['from_state'], e['to_state'], e['reason']), e['ref'])
            else:
                self.cover(did, 'HA-01', False, 'sin datos de alta disponibilidad')
        else:
            self.cover(did, 'HA-01', False, 'solo ASA/FTD')
        carp = dev.cfg.get('carp', [])
        if dev.platform == 'pfsense' and carp:
            self.cover(did, 'HA-02', True, 'evaluada')
            pf = dev.facts.get('pfsync') or {}
            sync = dev.ifaces.get(iface_key(pf.get('syncdev', ''))) if pf.get('syncdev') else None
            all_master = all(c['state'].upper() == 'MASTER' for c in carp)
            down = sync is not None and sync['oper'] == 'down'
            nopeer = bool(pf) and not pf.get('syncpeer')
            if all_master and (down or nopeer):
                why = 'interfaz de pfsync %s sin portadora' % pf['syncdev'] if down else 'pfsync sin par'
                self.add('HA-02', 'media', did, pf.get('syncdev') or 'pfsync', 'CARP en MASTER en todas las VIP '
                         '(%d) con %s: alta disponibilidad degradada.' % (len(carp), why), pf.get('ref') or
                         carp[0]['ref'])
        else:
            self.cover(did, 'HA-02', False, 'solo pfSense con CARP')

    # --- RT-01 / RT-02 ---
    def _l201(self, dev):
        """L2-01 (C-13): VLAN referenciada en un puerto (acceso o troncal) que no existe en la base de VLAN."""
        did = dev.device_id
        base_sources = bool(dev.cfg.get('vlans_rancid') or dev.cfg.get('vlans_cfg') or
                            any('show_vlan' in (v.get('fuente') or '') for v in dev.vlans))
        if not base_sources or not dev.config_blocks:
            self.cover(did, 'L2-01', False, 'sin base de VLAN (!VLAN: de RANCID, vlan N o show vlan) y configuración')
            return
        self.cover(did, 'L2-01', True, 'evaluada')
        base = set(str(v['vlan']) for v in dev.vlans) | {'1', '1002', '1003', '1004', '1005'}
        for rec in dev.ifaces.values():
            mode = rec.get('switchport_mode')
            trunk = mode == 'trunk' or rec.get('vlan') == 'trunk' or (bool(rec.get('trunk_allowed')) and mode != 'access')
            acc = rec.get('access_vlan')
            if acc and not trunk and acc not in base:
                self.add('L2-01', 'media', did, rec['interface'], 'Puerto %s en acceso a la VLAN %s, que no existe en '
                         'la base de VLAN: el puerto no reenvía.' % (rec['interface'], acc),
                         rec.get('vlan_ref') or (rec['refs'] or [''])[0], conf=CONF_CONFIG)
            ta = rec.get('trunk_allowed') if mode != 'access' else None   # sobrante en un puerto de acceso
            if ta and ta not in ('all', 'none', 'except', 'remove'):
                allowed = expand_vlan_list(ta)
                if len(allowed) > 100:
                    continue  # rango amplio (equivale a 'todas'): no se evalúa VLAN por VLAN
                miss = [v for v in allowed if v not in base]
                if miss:
                    self.add('L2-01', 'baja', did, rec['interface'], 'Troncal %s permite la(s) VLAN %s, que no '
                             'existen en la base de VLAN.' % (rec['interface'], ', '.join(miss)),
                             rec.get('trunk_ref') or (rec['refs'] or [''])[0], conf=CONF_CONFIG)

    def _rt01(self, dev):
        did = dev.device_id
        if not dev.arp:
            self.cover(did, 'RT-01', False, 'sin tabla ARP capturada')
            return
        statics = [r for r in dev.routes if r['protocol'] == 'static' and r['fuente'] != 'config'] or \
            [r for r in dev.routes if r['fuente'] == 'config']
        if not statics:
            self.cover(did, 'RT-01', False, 'sin rutas estáticas')
            return
        self.cover(did, 'RT-01', True, 'evaluada')
        arp_by_vrf = collections.defaultdict(set)
        for a in dev.arp:
            v = (a['vrf'] or '').lower()
            v = '' if v in ('global', 'default') else v
            arp_by_vrf[v]   # la VRF se capturó aunque solo tenga entradas incompletas
            if a['mac'] != '(incompleta)':
                arp_by_vrf[v].add(a['ip'])   # una entrada Incomplete no es ARP resuelto
        nets = [n for n in (iface_net(rec) for rec in dev.ifaces.values()) if n is not None and n.prefixlen < 32]
        seen = set()
        nets_if = [(iface_net(rec), rec) for rec in dev.ifaces.values()]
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
            rv = (r['table'] or '').lower()
            rv = '' if rv in ('global', 'default', 'main', 'config_estatica') else rv
            if rv not in arp_by_vrf:
                continue  # no se capturó el ARP de esa VRF: no se puede afirmar que falta
            seen.add(nh)
            if nh not in arp_by_vrf[rv]:
                self.add('RT-01', 'media', did, nh, 'Ruta estática %s/%s con next-hop %s sin entrada ARP.'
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
                nets.append((rec['vrf'] or '', n, rec))
        if len(nets) < 2:
            self.cover(did, 'RT-02', False, 'sin interfaces con direccionamiento suficiente')
            return
        self.cover(did, 'RT-02', True, 'evaluada')
        done = set()
        for i in range(len(nets)):
            for j in range(i + 1, len(nets)):
                (va, na, ra), (vb, nb, rb) = nets[i], nets[j]
                if va != vb or ra is rb or not na.overlaps(nb):
                    continue
                k = tuple(sorted((ra['interface'], rb['interface'])))
                if k in done:
                    continue
                done.add(k)
                runtime = [x for rec in (ra, rb) for x in rec['refs']
                           if not any(_ref_inside(x, cb['file'], cb['start'], cb['end']) for cb in dev.config_blocks)]
                self.add('RT-02', 'baja', did, '%s / %s' % k, 'Prefijos conectados traslapados: %s en %s y %s en %s.'
                         % (na, ra['interface'], nb, rb['interface']), (ra['refs'] or [''])[0],
                         conf=CONF_OUTPUT if runtime or not (ra.get('in_config') and rb.get('in_config'))
                         else CONF_CONFIG)

    # --- entre equipos ---
    def cross_device(self, devices):
        self._mg08_roles(devices)
        self._rt03(devices)

    def _mg08_roles(self, devices):
        groups = collections.defaultdict(list)
        for d in devices:
            if d.platform == 'edgeos' and d.cfg.get('_edge_model'):
                groups[_role_key(d.device_id)].append(d)
        for role, devs in groups.items():
            if len(devs) < 2:
                continue
            sigs = {}
            for d in devs:
                m = d.cfg['_edge_model']
                sigs[d.device_id] = set((n, e['fw'].get('local', '')) for n, e in m['ifaces'].items()
                                        if e['fw'].get('local'))
            for d in devs:
                for o in devs:
                    if o is d:
                        continue
                    only = sigs[d.device_id] - sigs[o.device_id]
                    if only:
                        self.add('MG-08', 'media', d.device_id, 'rol %s' % role, 'Firewall local distinto al de %s '
                                 '(mismo rol): %s.' % (o.device_id, ', '.join('%s=%s' % x for x in sorted(only)[:8])),
                                 self._cfg_ref(d), conf=CONF_CONFIG)

    def _rt03(self, devices):
        if not getattr(self.run.opts, 'zones', None):
            for d in devices:
                self.cover(d.device_id, 'RT-03', False, 'requiere --zones (dominios definidos)')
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
                if r['fuente'] == 'config' or route_is_artifact(r) or r['protocol'] in ('connected', 'local') or \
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
            self.cover(d.device_id, 'RT-03', True, 'evaluada')
        for prefix, doms in where.items():
            if len(doms) < 2:
                continue
            text = '; '.join('%s en %s' % (dom, ', '.join(sorted(set(x[0] for x in v)))) for dom, v in sorted(doms.items()))
            for dom, v in doms.items():
                for did, r in _unique(v):
                    self.add('RT-03', 'media', did, prefix, 'El prefijo %s se enruta hacia dominios distintos: %s.'
                             % (prefix, text), r)
