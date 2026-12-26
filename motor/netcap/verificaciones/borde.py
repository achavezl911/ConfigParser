# -*- coding: utf-8 -*-
"""Firewall local y administración expuesta: MG-08 y MG-09"""

import collections
import re

from .. import fuentes
from ..constantes import CONF_CONFIG, CONF_OUTPUT
from .ayudas import (ADMIN_SNMP_PORT, _default_next_hops, _edge_is_lan_or_tunnel, _edge_is_wan, _port_list, _role_key,
                     afirma_ausencia, edgeos_model, is_public_ipv4, motivo_sin_afirmar)


EDGE_PARCIAL = 'partial or filtered configuration (show configuration commands | ...)'


class Borde(object):
    """Métodos de CheckEngine: Firewall local y administración expuesta: MG-08 y MG-09."""

    # --- MG-08 / MG-09 ---
    def _mg08_mg09(self, dev):
        did = dev.device_id
        plat = dev.platform
        if plat == 'edgeos' and any(cb.get('family') == 'edgeos' for cb in dev.config_blocks) and \
                not afirma_ausencia(dev, 'MG-08'):
            for c in ('MG-08', 'MG-09'):
                self.cover(did, c, False, motivo_sin_afirmar(dev, c, EDGE_PARCIAL))
        elif plat == 'edgeos' and any(cb.get('family') == 'edgeos' for cb in dev.config_blocks):
            m = edgeos_model(dev)
            dev.cfg['_edge_model'] = m
            self.cover(did, 'MG-08', True, 'evaluated')
            used = set()
            for e in m['ifaces'].values():
                used |= set(e['fw'].values())
            for name, e in m['ifaces'].items():
                if _edge_is_lan_or_tunnel(name, e) and 'local' not in e['fw']:
                    self.add('MG-08', 'medium', did, name, 'Interface %s (%s) without a local firewall.' % (name, e['type']),
                             e['ref'], conf=CONF_CONFIG)
            for fw, d in m['firewalls'].items():
                if fw not in used and fw not in m['refs']:
                    self.add('MG-08', 'medium', did, 'firewall name %s' % fw, 'Firewall "%s" defined but unused '
                             '(no interface or zone references it).' % fw, d['ref'], conf=CONF_CONFIG)
            # MG-09: reglas del firewall local de interfaces WAN, con los puertos de 'service'
            self.cover(did, 'MG-09', True, 'evaluated')
            admin = {m['ssh_port']: 'SSH'}
            for p in m['gui_ports']:
                admin[p] = 'GUI'
            if m['snmp']:
                admin[ADMIN_SNMP_PORT] = 'SNMP'
            # 1.8.0: un puerto de fábrica solo vale si se ve que la configuración no lo cambia; si no, settle la deja en parte
            conocidos = set(p for p, s in admin.items() if p in m['puertos_leidos'] or s == 'SNMP' or
                            fuentes.visto_tras(dev, 'service ssh' if s == 'SSH' else 'service gui'))
            wan_by_fw = collections.OrderedDict()
            for name, e in m['ifaces'].items():
                if not _edge_is_wan(name, e, dev):
                    continue
                fwname = e['fw'].get('local')
                if not fwname:
                    self.add('MG-09', 'high', did, name, 'WAN interface %s without a local firewall: device %s '
                             'exposed to public sources.' % (name, '/'.join(sorted(set(admin.values())))),
                             e['ref'], conf=CONF_CONFIG)
                    continue
                wan_by_fw.setdefault(fwname, []).append(name)
                fwd = m['firewalls'].get(fwname, {})
                if (fwd.get('default') or '').lower() == 'accept':
                    self.add('MG-09', 'high', did, '%s default-action' % fwname, 'Local firewall "%s" of WAN %s with '
                             'default-action accept: device %s exposed to public sources except what its rules '
                             'block.' % (fwname, name, '/'.join(sorted(set(admin.values())))),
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
                                                        'no members in the source'))
                    if rule['src']:
                        src_desc.insert(0, ', '.join(x.strip() for x in rule['src'].split(',')))
                    if (rule['src'] or rule['src_groups']) and not any(
                            is_public_ipv4(x.split('/')[0]) for x in sources if re.match(r'^[\d./]+$', x)):
                        continue  # orígenes privados: no es administración desde Internet
                    ports = _port_list(rule['dport'])
                    for g in rule['dport_groups']:
                        ports |= _port_list(','.join(m['groups']['port-group'].get(g, [])))
                    hit = sorted(set(admin[p] for p in ports if p in conocidos)) if ports else \
                        (sorted(set(admin.values())) if rule['proto'] in ('', 'all', 'tcp', 'udp') else [])
                    if hit:
                        self.add('MG-09', 'high', did, '%s rule %s' % (fwname, rid), 'Local firewall "%s" (WAN: %s), '
                                 'rule %s: accepts %s (ports %s) from %s.'
                                 % (fwname, ', '.join(ifnames), rid, '/'.join(hit),
                                    ', '.join(str(p) for p in sorted(p for p in ports if p in conocidos)) or 'all',
                                    '; '.join(src_desc) or 'any source'), rule['ref'], conf=CONF_CONFIG)
        elif plat == 'pfsense' and dev.pf_rules:
            self.cover(did, 'MG-08', False, 'only EdgeOS/VyOS')
            self.cover(did, 'MG-09', True, 'evaluated')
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
                    hit = ['management']
                if not (hit and to_self):
                    continue
                note = ''
                if table:
                    note = ('; members of table <%s> not captured' % table.group(1)
                            if table.group(1) not in shown else '; sources from table <%s>' % table.group(1))
                self.add('MG-09', 'high', did, '%s (%s)' % (label or r['interface'], r['interface']),
                         'Rule on WAN %s permits %s (port %s) to the firewall itself from %s%s.'
                         % (r['interface'], '/'.join(hit), r['dst_port'].replace('=', '').strip() or 'any',
                            src, note), r['ref'], note=note.strip('; '), conf=CONF_OUTPUT)
        else:
            self.cover(did, 'MG-08', False, 'only EdgeOS/VyOS with show configuration commands')
            self.cover(did, 'MG-09', False, 'only EdgeOS, pfSense or MikroTik with captured rules')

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
                        self.add('MG-08', 'medium', d.device_id, 'role %s' % role, 'Local firewall different from the '
                                 'one on %s (same role): %s.' % (o.device_id, ', '.join('%s=%s' % x
                                                                                      for x in sorted(only)[:8])),
                                 self._cfg_ref(d), conf=CONF_CONFIG)
