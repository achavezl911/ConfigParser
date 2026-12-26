# -*- coding: utf-8 -*-
"""CheckEngineV12: verificaciones añadidas en la 1.2.0"""

import collections
import ipaddress
import re

from ..constantes import CONF_CONFIG, CONF_INFERRED, CONF_NOT_CONCLUSIVE, CONF_OUTPUT, UNKNOWN_DOMAIN
from ..util import _unique, human_seconds, ref
from .. import fuentes
from ..ipv4 import iface_net, is_ipv4, make_net
from ..modelo import _ref_inside, iface_key
from ..dominios import iface_domain
from ..parsers.comunes import expand_vlan_list, nombre_iface
from ..consolidacion import route_is_artifact
from .ayudas import (ADMIN_SNMP_PORT, ESTABLISHED_SA, MOTIVO_MARCA_SIN_REFERENCIA, MOTIVO_NTP_DUDOSO,
                     MOTIVO_SIN_REFERENCIA, MOTIVO_SIN_SPAN, MOTIVO_SOLO_NTP, MOTIVO_VRF_DUDOSA, MOTIVOS_SPAN, P2P_IFACE_RE,
                     SA_PARSERS,
                     _default_next_hops, _edge_is_lan_or_tunnel, _edge_is_wan, _first_ref, _opt,
                     _parse_handshake,
                     _port_list, _role_key, afirma_ausencia, edgeos_model, is_public_ipv4, motivo_sin_afirmar,
                     rancid_without_snmp_community)
from .usos_acl import nombres_y_usos, sin_acl_de_entrada

# 1.5.0 (D27): de dónde salió la referencia de hora del desfase (MG-11), en el texto del hallazgo
CLOCK_REF_SOURCES = {'anotacion': 'the UTC time annotated by the capture tool after show clock',
                     'prefijo': 'the timestamp with time zone on the show clock line',
                     'encabezado': 'the timestamp with time zone in the file header',
                     'nombre': 'the timestamp in the file name'}


EDGE_PARCIAL = 'partial or filtered configuration (show configuration commands | ...)'
# 1.8.0 (R-09): un equipo recién reiniciado tarda varios minutos en elegir servidor
NTP_SETTLE_MINUTES = 30
# 1.8.0 (R-11): con menos tráfico en los orígenes, L2-03 no compara
MIRROR_MIN_BPS = 1000000
_UPTIME_UNITS = (('y', 525600), ('w', 10080), ('d', 1440), ('h', 60), ('m', 1), ('s', 1 / 60.0))


def uptime_minutes(text):
    """Minutos de un uptime como lo escribe cada equipo ('1 week, 2 days', '5 mins 30 secs', '0 day(s), 3 hour(s)',
    '1w2d03:04:05', '3:45'), o None si no se entiende."""
    text = (text or '').lower()
    out = [int(n) * next((k for p, k in _UPTIME_UNITS if u.startswith(p)), 0)
           for n, u in re.findall(r'(\d+)\s*([ywdhms][a-z]*)', text)]
    m = re.search(r'(\d+):(\d\d)(?::(\d\d))?', text)
    if m:
        out.append(int(m.group(1)) * 60 + int(m.group(2)) + int(m.group(3) or 0) / 60.0)
    return sum(out) if out else None


def _ntp_sync(dev):
    """Lo que dicen juntas todas las salidas de NTP del equipo: (estado, texto del hallazgo, evidencia). Estados:
    'synced', 'unsynced', 'doubtful' (se contradicen, parcial o recién reiniciado: P-2) o '' (sin salida, o la hora
    viene de FXOS). No depende del orden de los archivos."""
    states = dev.cfg['ntp_state']
    if not states or any(e['value'] == 'FXOS' for e in dev.cfg['time_sources']):
        return '', '', ''

    def restarted(e):
        ups = [u for u in dev.cfg['uptimes'] if u['file'] == e['file']] or dev.cfg['uptimes']
        return any(m is not None and m < NTP_SETTLE_MINUTES for m in (uptime_minutes(u['value']) for u in ups))
    synced = any(e['synced'] for e in states)
    unsynced = [e for e in states if e['synced'] is False]
    if synced:
        return 'doubtful' if unsynced else 'synced', '', ''
    unsynced = [e for e in unsynced if not restarted(e)]
    if not unsynced:
        return 'doubtful', '', ''
    # La salida con más servidores; entre iguales decide su contenido, no el archivo
    e = min(unsynced, key=lambda x: (-len(x['servers']), x['servers'], x['text'], x['ref']))
    if not e['servers']:
        return 'unsynced', 'NTP is not synchronized: show ntp status reports %s.' % e['text'], e['ref']
    rows = collections.OrderedDict()
    for r in e['servers']:   # ISE nombra cada servidor dos veces: en su lista y en la tabla
        if r[0] not in rows or r[1]:
            rows[r[0]] = r
    shown = ['%s stratum %s, reach %s' % r[:3] if r[1] else ('%s status %s' % (r[0], r[3]) if r[3] else r[0])
             for r in list(rows.values())[:4]]
    return 'unsynced', 'NTP is configured but not synchronized: %d server%s, none selected (%s%s).' % (
        len(rows), '' if len(rows) == 1 else 's', '; '.join(shown), '; ...' if len(rows) > 4 else ''), e['ref']


def _ospf_passive_cfg(dev, oi):
    """True si la configuración declara pasiva esa interfaz en su proceso; lo que dice de ella gana a 'default'."""
    rows = [x for x in dev.cfg['ospf_passive'] if x['process'] == oi.get('process')]
    said = set(x['on'] for x in rows if x['iface'] == iface_key(oi['interface'])) or \
        set(x['on'] for x in rows if x['iface'] == '*')
    return said == {True}


class CheckEngineV12(object):
    """Mezcla de métodos de verificación v1.2.0 (se agregan a CheckEngine)."""

    def clock(self, dev):
        """MG-11: show clock con '*' o '.' (hora no autoritativa o sin sincronizar), NTP que no sincroniza (1.8.0, R-09) y
        desfase contra la referencia de hora de la captura. 1.5.0 (D27): nunca contra la hora de la corrida; sin
        referencia no se mide el desfase."""
        did = dev.device_id
        c = dev.facts.get('clock_info') or {}
        cr = dev.facts.get('clock_ref')
        utc = dev.facts.get('clock_dt_utc')
        ntp, ntp_text, ntp_ref = _ntp_sync(dev)
        # Cuenta la marca de cualquier captura, no solo la de clock_info: así el orden de los archivos no decide (P-1) y
        # no se pierde el hallazgo que ya daba la 1.6.1 (P-4)
        flags = dev.cfg['clock_flags']
        flag = min(flags, key=lambda e: (e['flag'], e['ref'] != c.get('ref'), e['ref'])) if flags else None
        if not c:
            ok, why = False, 'no show clock / date'
        elif cr is None:
            # Sin referencia no se mide el desfase; la marca '*' o '.' sí se evalúa (hay hallazgo, como en MG-01)
            ok, why = bool(flag), MOTIVO_MARCA_SIN_REFERENCIA if flag else MOTIVO_SIN_REFERENCIA
        elif not flag and utc is None:
            ok, why = False, 'time zone %s not recognized: the clock offset is not calculated' % c.get('tz', '')
        else:
            ok, why = True, 'evaluated'
        ntp_ok = bool(dev.cfg['ntp_servers']) or any(a.get('synced') in (True, 'yes') for a in dev.ntp_assoc)
        if flag:
            # No depende de la referencia de hora: lo dice la salida del equipo
            self.add('MG-11', 'medium', did, 'show clock', 'show clock flags the time as %s: the device is not '
                     'synchronized via NTP.' % ('not authoritative (*)' if flag['flag'] == '*' else
                                                'authoritative but not synchronized (.)'), flag['ref'],
                     conf=CONF_OUTPUT)
        elif ntp == 'unsynced':
            self.add('MG-11', 'medium', did, 'ntp', ntp_text, ntp_ref, conf=CONF_OUTPUT)
        off = dev.facts.get('clock_offset_s')
        limit = _opt(self.run.opts, 'clock_skew', 300)
        skewed = cr is not None and off is not None and abs(off) > limit
        if skewed:
            # La referencia la declara el operador o su herramienta de captura: inferido
            fxos = (dev.facts.get('time_source') or {}).get('value', '').upper() == 'FXOS'
            tail = ('; the time comes from FXOS: check the chassis NTP' if fxos else
                    ('' if ntp_ok or dev.ntp_assoc else '; no NTP in the capture'))
            self.add('MG-11', 'low' if ntp_ok else 'medium', did, 'clock offset', 'Clock offset %+d s (%s) relative '
                     'to %s (threshold %d s)%s.' % (off, human_seconds(off), CLOCK_REF_SOURCES[cr['source']], limit, tail),
                     '%s;%s' % (c.get('ref', ''), cr['ref']), conf=CONF_INFERRED)
        if ntp == 'doubtful' and not flag and not skewed:
            ok, why = False, MOTIVO_NTP_DUDOSO
        elif ntp in ('synced', 'unsynced') and not ok:
            ok, why = True, MOTIVO_SOLO_NTP
        self.cover(did, 'MG-11', ok, why)

    def v12_checks(self, dev, devices):
        did = dev.device_id
        self._oper_conflicts(dev)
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
        self._l202_l203(dev)
        return did

    def _oper_conflicts(self, dev):
        """Aviso (código 2) de las interfaces que una captura da por err-disabled y otra no, sin saber cuál es posterior."""
        rows = sorted('%s (%s)' % (rec['interface'], ', '.join('%s %s' % (x[2], x[1]) for x in rec['oper_conflict']))
                      for rec in dev.ifaces.values() if rec.get('oper_conflict'))
        if rows:
            self.run.warn('Device %s: the captures disagree on the status of %s%s, and which one is newer is not known: '
                          'err-disabled is used' % (dev.device_id, '; '.join(rows[:8]),
                                                    ' and %d more' % (len(rows) - 8) if len(rows) > 8 else ''))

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

    # --- FW-11 / FW-12 ---
    def _fw11_fw12(self, dev):
        did = dev.device_id
        if dev.platform in ('cisco_asa', 'cisco_ftd', 'cisco_ios', 'cisco_iosxe') and dev.config_blocks and \
                not afirma_ausencia(dev, 'FW-11'):
            self.cover(did, 'FW-11', False, motivo_sin_afirmar(
                dev, 'FW-11', 'partial or filtered configuration: an ACL cannot be asserted to have no references'))
        elif dev.platform in ('cisco_asa', 'cisco_ftd', 'cisco_ios', 'cisco_iosxe') and dev.config_blocks:
            defined, refs = nombres_y_usos(dev)
            self.cover(did, 'FW-11', not dev.cfg.get('_fw11_parte'), dev.cfg.get('_fw11_parte') or 'evaluated')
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
                    self.add('FW-11', 'informational', did, name, 'Standard ACL "%s" with no reference in a '
                             'configuration without snmp-server lines (RANCID export or secret filter): inconclusive '
                             '(the reference may have been in a removed line).' % name, r, conf=CONF_NOT_CONCLUSIVE)
                    continue
                note = ' Contains permit ip any any.' if name in anyany else ''
                self.add('FW-11', 'medium', did, name, 'ACL "%s" defined with no access-group or other reference.%s'
                         % (name, note), r, conf=CONF_CONFIG)
        else:
            self.cover(did, 'FW-11', False, 'no ASA/FTD/IOS configuration')
        if dev.platform == 'cisco_asa' and any(cb.get('family') in ('cisco', None) for cb in dev.config_blocks) and \
                not afirma_ausencia(dev, 'FW-12'):
            self.cover(did, 'FW-12', False, motivo_sin_afirmar(
                dev, 'FW-12', 'partial configuration: a missing inbound ACL cannot be asserted'))
        elif dev.platform == 'cisco_asa' and any(cb.get('family') in ('cisco', None) for cb in dev.config_blocks):
            self.cover(did, 'FW-12', True, 'evaluated')
            for rec in sin_acl_de_entrada(self.run, dev):
                self.add('FW-12', 'medium', did, rec['nameif'], 'Interface %s (%s, security-level %s) without '
                         'an inbound ACL: filtering relies on the security levels.'
                         % (rec['nameif'], rec['interface'], rec['security_level'] or '?'),
                         rec['refs'][0] if rec['refs'] else '', conf=CONF_CONFIG)
        else:
            self.cover(did, 'FW-12', False, 'only ASA with configuration')

    # --- ST-04 ---
    def _st04(self, dev):
        did = dev.device_id
        if not dev.ospf_interfaces:
            self.cover(did, 'ST-04', False, 'no show ip ospf interface')
            return
        self.cover(did, 'ST-04', True, 'evaluated')
        with_nbr = set(iface_key(n['local_interface']) for n in dev.neighbors
                       if n['protocol'] == 'ospf' and n.get('local_interface'))
        known = set(iface_key(oi['interface']) for oi in dev.ospf_interfaces if oi['passive'])
        for oi in dev.ospf_interfaces:
            if oi['enabled'] != 'yes' or oi['passive'] == 'yes' or oi['network_type'].upper() == 'LOOPBACK' or \
                    not oi['status'].startswith('up') or oi['interface'].lower().startswith('lo') or \
                    oi['ospf_state'].upper() == 'LOOP':
                continue
            if oi['neighbors'] != 0 or iface_key(oi['interface']) in with_nbr:
                continue
            if oi['passive']:
                self.add('ST-04', 'medium', did, oi['interface'], 'Interface %s with OSPF (area %s, not passive) with no '
                         'neighbors.' % (oi['interface'], oi['area']), oi['ref'])
            elif iface_key(oi['interface']) not in known and not _ospf_passive_cfg(dev, oi):
                # La forma breve no lo dice, ni la forma larga (known) ni la configuración
                self.add('ST-04', 'medium', did, oi['interface'], 'Interface %s with OSPF (area %s; the brief output does '
                         'not say whether it is passive) with no neighbors.' % (oi['interface'], oi['area']), oi['ref'],
                         conf=CONF_INFERRED)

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

    # --- HA-01 / HA-02 ---
    def _ha(self, dev):
        did = dev.device_id
        if dev.platform in ('cisco_asa', 'cisco_ftd'):
            units = [u for u in dev.units if u.get('ha_role') or u.get('ha_state')]
            if units or dev.failover_events:
                self.cover(did, 'HA-01', True, 'evaluated')
                for u in units:
                    # En activo/activo ('Group 1 Active; Group 2 Active') cuenta si tiene todos los grupos
                    estados = re.sub(r'group [0-9]+ ', '', (u.get('ha_state') or '').lower()).split('; ')
                    if (u.get('ha_role') or '').lower().startswith('secondary') and set(estados) == {'active'}:
                        ev = _first_ref(u.get('ref', '')) or dev.facts.get('ha_prompt_ref', '')
                        if 'prompt' in (u.get('ha_source') or '') and dev.facts.get('ha_prompt_ref'):
                            ev = dev.facts['ha_prompt_ref']
                        self.add('HA-01', 'low', did, u.get('unit') or 'unit', 'The secondary unit is active '
                                 '(%s).' % (u.get('ha_source') or u.get('source') or 'output'), ev,
                                 conf=CONF_OUTPUT)
                        break
                manual = [e for e in dev.failover_events if re.search(r'Set by the config command|failover active',
                                                                      e['reason'], re.I)]
                if manual:
                    e = manual[-1]
                    self.add('HA-01', 'low', did, 'manual failover', 'Last manual failover on %s: %s -> %s (%s).'
                             % (e['time'] or '(no date)', e['from_state'], e['to_state'], e['reason']), e['ref'])
            else:
                self.cover(did, 'HA-01', False, 'no high-availability data')
        else:
            self.cover(did, 'HA-01', False, 'only ASA/FTD')
        carp = dev.cfg.get('carp', [])
        if dev.platform == 'pfsense' and carp:
            self.cover(did, 'HA-02', True, 'evaluated')
            pf = dev.facts.get('pfsync') or {}
            sync = dev.ifaces.get(iface_key(pf.get('syncdev', ''))) if pf.get('syncdev') else None
            all_master = all(c['state'].upper() == 'MASTER' for c in carp)
            down = sync is not None and sync['oper'] == 'down'
            nopeer = bool(pf) and not pf.get('syncpeer')
            if all_master and (down or nopeer) and not fuentes.impiden(dev, 'HA-02'):   # 'on all VIPs'
                why = 'pfsync interface %s without carrier' % pf['syncdev'] if down else 'pfsync without a peer'
                self.add('HA-02', 'medium', did, pf.get('syncdev') or 'pfsync', 'CARP in MASTER on all VIPs '
                         '(%d) with %s: degraded high availability.' % (len(carp), why), pf.get('ref') or
                         carp[0]['ref'])
        else:
            self.cover(did, 'HA-02', False, 'only pfSense with CARP')

    # --- RT-01 / RT-02 ---
    def _l201(self, dev):
        """L2-01 (C-13): VLAN referenciada en un puerto (acceso o troncal) que no existe en la base de VLAN."""
        did = dev.device_id
        base_sources = bool(dev.cfg.get('vlans_rancid') or dev.cfg.get('vlans_cfg') or
                            any('show_vlan' in (v.get('data_source') or '') for v in dev.vlans))
        if not base_sources or not dev.config_blocks:
            self.cover(did, 'L2-01', False, 'no VLAN database (RANCID !VLAN:, vlan N or show vlan) and configuration')
            return
        why = '' if dev.cfg.get('vlans_rancid') or dev.cfg.get('vlans_cfg') else fuentes.sin_prueba(dev, 'vlans')
        self.cover(did, 'L2-01', not why, why or 'evaluated')
        if why:
            return   # la VLAN que no se ve puede estar en lo que falta
        base = set(str(v['vlan']) for v in dev.vlans) | {'1', '1002', '1003', '1004', '1005'}
        for rec in dev.ifaces.values():
            mode = rec.get('switchport_mode')
            trunk = mode == 'trunk' or rec.get('vlan') == 'trunk' or (bool(rec.get('trunk_allowed')) and mode != 'access')
            acc = rec.get('access_vlan')
            if acc and not trunk and acc not in base:
                self.add('L2-01', 'medium', did, rec['interface'], 'Port %s in access mode on VLAN %s, which does not '
                         'exist in the VLAN database: the port does not forward.' % (rec['interface'], acc),
                         rec.get('vlan_ref') or (rec['refs'] or [''])[0], conf=CONF_CONFIG)
            ta = rec.get('trunk_allowed') if mode != 'access' else None   # sobrante en un puerto de acceso
            if ta and ta not in ('all', 'none', 'except', 'remove'):
                allowed = expand_vlan_list(ta)
                if len(allowed) > 100:
                    continue  # rango amplio (equivale a 'todas'): no se evalúa VLAN por VLAN
                miss = [v for v in allowed if v not in base]
                if miss:
                    self.add('L2-01', 'low', did, rec['interface'], 'Trunk %s allows VLAN(s) %s, which do not '
                             'exist in the VLAN database.' % (rec['interface'], ', '.join(miss)),
                             rec.get('trunk_ref') or (rec['refs'] or [''])[0], conf=CONF_CONFIG)

    def _l202_l203(self, dev):
        """1.8.0 (R-11). L2-02: un puerto de origen de una sesión SPAN no está en la salida de interfaces o está caído.
        L2-03: el destino envía menos de la mitad de la suma de sus orígenes. Los datos, de analisis.mirror_sessions."""
        did = dev.device_id
        sessions = dev.facts.get('mirror_sessions')
        if not sessions:   # [] es que no hay sesiones: evaluada y sin hallazgo
            why = 'evaluated' if sessions is not None else MOTIVO_SIN_SPAN if 'mirror_sessions' in dev.facts else \
                MOTIVOS_SPAN['platform']
            self.cover(did, 'L2-02', sessions is not None, why)
            self.cover(did, 'L2-03', sessions is not None, why)
            return
        for check, one in (('L2-02', self._mirror_sources), ('L2-03', self._mirror_traffic)):
            said = [one(did, s) if not s['why'] else s['why'] for s in sessions]   # 'found', '' (sin hallazgo) o el motivo
            doubts = set(said) - {'found', '', 'sources', 'scope'}
            ok = 'found' in said or '' in said and not doubts   # las que no aplican no cuentan si hay otra evaluada
            self.cover(did, check, ok, 'evaluated' if ok else '; '.join(sorted(MOTIVOS_SPAN[w] for w in doubts or set(said))))

    def _mirror_sources(self, did, s):
        ports = s['ports']
        if 'vlan' in s['source_kinds'] or not ports:
            return 'sources'
        if not s['interfaces']:
            return 'interfaces'
        missing = [p for p in ports if p['state'] == 'missing']
        down = sorted((p for p in ports if p['state'] == 'down'), key=lambda p: not p['twin'])
        unknown = len(ports) - len(missing) - len(down) - sum(1 for p in ports if p['state'] == 'up')
        if not missing and not down:
            return ('captures' if any(p['state'] is None for p in ports) else 'port') if unknown else ''
        none_up = len(missing) + len(down) == len(ports) and s['source_kinds'] == {'interface'}
        room, parts, refs = 8, [], [s['ref']]   # 8 puertos como máximo en el texto, con los de la misma posición
        for group, label in ((missing, 'not in the interface output'), (down, 'down')):
            names = []
            for p in group:
                room -= 2 if p['twin'] else 1
                if room < 0:
                    names.append('...')
                    break
                names.append(p['name'] + (' [%s, in the same position, is up]' % p['twin'] if p['twin'] else ''))
                refs.append(p['ref'])
            if group:
                parts.append('%d %s (%s)' % (len(group), label, ', '.join(names)))
        if unknown:
            parts.append('%d not evaluated' % unknown)
        severe = missing or none_up or any(p['twin'] for p in down)
        self.add('L2-02', 'medium' if severe else 'low', did, 'monitor session %s' % s['session'],
                 'Mirror session %s has %d source port%s: %s%s.' % (
                     s['session'], len(ports), '' if len(ports) == 1 else 's', ', '.join(parts),
                     '; none of its sources is up' if none_up else ''),
                 ';'.join(_unique(refs)), conf=CONF_OUTPUT)
        return 'found'

    def _mirror_traffic(self, did, s):
        if s['kinds'] != {'local'} or s['filter'] or s['source_kinds'] != {'interface'}:
            return 'scope'
        found = False
        for r in s['rates']:
            if r and r['total'] > MIRROR_MIN_BPS and 2 * r['out'] < r['total']:
                found = True
                self.add('L2-03', 'informational', did, 'monitor session %s destination %s' % (s['session'], r['dest']),
                         'Destination %s of mirror session %s sends %d bps, less than half of the %d bps that its sources '
                         'add up to in the mirrored directions (averages over %s s). A destination slower than its sources '
                         'also explains it.' % (r['dest'], s['session'], r['out'], r['total'], r['interval']),
                         '%s;%s' % (s['ref'], r['ref']), conf=CONF_INFERRED)
        return 'found' if found else '' if s['rates'] and all(s['rates']) else 'rates'

    def _rt01(self, dev):
        did = dev.device_id
        if not dev.arp:
            self.cover(did, 'RT-01', False, 'no ARP table captured')
            return
        def tabla(r):
            t = (r['table'] or '').lower()
            return '' if t in ('global', 'default', 'main', 'static_config') else t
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
                        self.add('MG-08', 'medium', d.device_id, 'role %s' % role, 'Local firewall different from the '
                                 'one on %s (same role): %s.' % (o.device_id, ', '.join('%s=%s' % x
                                                                                      for x in sorted(only)[:8])),
                                 self._cfg_ref(d), conf=CONF_CONFIG)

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
