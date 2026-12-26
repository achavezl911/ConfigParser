# -*- coding: utf-8 -*-
"""Construcción de las tablas normalizadas"""

import collections

from .esquema import TABLE_COLUMNS
from .util import _unique, host_key, si_no
from .redaccion.depuracion import build_scrubber, scrub_text
from .politicas.vistas import ANY
from .politicas.acp import acp_policy_row
from .consolidacion import route_is_artifact
from .analisis import decode_ospf_tag, ospf_router_rows
from .comparacion import diff_rows
from .fabricantes import fill_vendors
from .inventario_ip import inventario_ip_rows
from .verificaciones.ayudas import afirma_ausencia
from .verificaciones.tuneles import filas as filas_tuneles

try:
    from .verificaciones.edgeos_modelo import sin_lector
except ImportError:   # llega con D-112
    def sin_lector(dev):
        return ()


# (tabla, atributo de DeviceData) de las tablas de la fase 2
PHASE2_TABLES = (('vlans', 'vlans'), ('port_channels', 'port_channels'), ('arp', 'arp'), ('mac_table', 'macs'),
                 ('span_sessions', 'span'), ('vpn_peers', 'vpn'), ('ntp_associations', 'ntp_assoc'),
                 ('ospf_lsdb_router', 'lsdb_router'), ('ospf_lsdb_external', 'lsdb_external'),
                 # v1.2.0
                 ('failover_events', 'failover_events'), ('route_summary', 'route_summary'),
                 ('nat_stats', 'nat_stats'), ('route_lookups', 'route_lookups'), ('transceivers', 'transceivers'),
                 ('interface_errors', 'interface_errors'), ('stp', 'stp'), ('ospf_interfaces', 'ospf_interfaces'),
                 ('ospf_border_routers', 'ospf_border_routers'), ('ospf_lsdb_network', 'lsdb_network'),
                 ('ospf_lsdb_summary', 'lsdb_summary'), ('bgp_rib', 'bgp_rib'), ('bgp_advertised', 'bgp_advertised'),
                 ('pf_state_stats', 'pf_state_stats'))



# EN-F1: textos fijos que el programa escribe en value_sanitized de mgmt_plane (una columna con valores de la entrada
# que el detector de español no revisa celda por celda; tests/test_sin_espanol.py cuenta estos textos por separado)
TEXTOS_VALOR = {
    'default': '(default)',
    'none': '(none)',
    'not_configured': '(not configured)',
    'no_evidence': '(no evidence)',
    'http_status': ('show ip http server status: HTTP %s (port %s); HTTPS %s (port %s); access-class %s; '
                    'authentication %s'),
    'ntp_association': 'association %s (synchronized: %s)',
}

def build_tables(run, devices, flows, findings, coverage, topology, segmentation):
    """Arma todas las tablas (listas de dicts) en orden estable."""
    t = collections.OrderedDict((name, []) for name in TABLE_COLUMNS)
    for info in run.files:
        t['files'].append({'file': info.name, 'sha256': info.sha256, 'size_bytes': info.size,
                           'encoding': info.encoding, 'line_endings': info.line_endings, 'status': info.status,
                           'devices': ';'.join(sorted(info.devices)), 'images_ignored': info.images_ignored,
                           'message': info.message, 'profile': info.profile,
                           'profile_counts': info.profile_counts})
    for dev in devices:
        did = dev.device_id
        f = dev.facts
        mgr = f.get('manager')
        t['devices'].append({
            'device_id': did, 'hostname': dev.hostname, 'platform': dev.platform, 'model': dev.model,
            'sw_version': dev.sw_version, 'lina_version': dev.lina_version, 'serials': ';'.join(dev.serials),
            'uptime': f.get('uptime', ''), 'last_config_change': f.get('last_config_change', ''),
            'last_reload_reason': f.get('last_reload_reason', ''), 'ha_mode': f.get('ha_mode', ''),
            'management_ip': f.get('management_ip', ''),
            'manager': ('host=%s; version=%s; registration=%s' % (mgr['host'], mgr['version'], mgr['registration'])
                        if mgr else ''),
            'config_complete': si_no(dev.config_complete), 'source_files': ';'.join(sorted(dev.source_files)),
            'hostname_source': f.get('hostname_source', ''), 'platform_source': f.get('platform_source', ''),
            'platform_validated': f.get('platform_validated', ''), 'clock': f.get('clock', ''),
            'clock_offset_s': f.get('clock_offset_s', ''), 'lifecycle': f.get('lifecycle', ''),
            'rom_version': f.get('rom_version', ''), 'image_file': f.get('image_file', ''),
            'config_register': f.get('config_register', ''), 'license': f.get('license', ''),
            'config_filter': ';'.join(dev.config_exclusions()),
            'clock_ref': (f.get('clock_ref') or {}).get('ref', ''),
            'last_config_saved': f.get('last_config_saved', ''),
            'unsaved_changes': f.get('unsaved_changes', 'unknown')})
        for u in dev.units:
            t['units'].append({'device_id': did, 'unit': u['unit'], 'model': u.get('model', ''),
                               'serial': u.get('serial', ''), 'ha_role': u.get('ha_role', ''),
                               'ha_state': u.get('ha_state', ''), 'ha_source': u.get('ha_source', ''),
                               'source_ref': u.get('ref', '')})
        for c in dev.inventory:
            row = dict((k, c.get(k, '')) for k in ('name', 'descr', 'pid', 'vid', 'sn'))
            row.update({'device_id': did, 'source_ref': c.get('ref', '')})
            t['inventory_components'].append(row)
        for c in sorted(dev.commands, key=lambda x: (x['file'], x['line_start'])):
            row = dict((k, c[k]) for k in TABLE_COLUMNS['commands'] if k in c)
            row['device_id'] = did
            t['commands'].append(row)
        for rec in dev.ifaces.values():
            t['interfaces'].append({
                'device_id': did, 'interface': rec['interface'], 'nameif_or_zone': rec['nameif'],
                'domain': rec['domain'], 'domain_source': rec['domain_source'], 'vrf': rec['vrf'],
                'ipv4': rec['ipv4'], 'prefix_len': rec['prefix_len'], 'standby_ip': rec['standby_ip'],
                'secondary_ips': rec['secondary'], 'vip': rec['vip'], 'admin_status': rec['admin'],
                'oper_status': rec['oper'], 'vlan': rec['vlan'], 'security_level': rec['security_level'],
                'management_only': rec['management_only'],
                'description': rec['description'] or rec.get('description_short', ''),
                'port_status': rec.get('port_status', ''), 'duplex': rec.get('duplex', ''),
                'speed': rec.get('speed', ''), 'media_type': rec.get('media_type', ''),
                'ip_method': rec.get('ip_method', ''),
                'source_ref': ';'.join(_unique([r for r in rec['refs'] if r])[:4]),
                'in_rate_bps': rec.get('in_rate_bps', ''), 'out_rate_bps': rec.get('out_rate_bps', ''),
                'rate_interval': rec.get('rate_interval', '')})
        for name in sorted(dev.vrfs):
            v = dev.vrfs[name]
            t['vrfs'].append({'device_id': did, 'vrf': name, 'rd': v['rd'], 'interfaces': v['interfaces'],
                              'source_ref': v.get('ref', '')})
        for r in dev.routes:
            r['device_id'] = did  # se reutiliza el registro (sin copia) para no duplicar memoria
            if not r['data_source']:
                r['data_source'] = 'runtime'
            r['artifact'] = 'yes' if route_is_artifact(r) else 'no'
            t['routes'].append(r)
        for n in sorted(dev.neighbors, key=lambda x: ({'ospf': 0, 'bgp': 1, 'eigrp': 2, 'cdp': 3, 'lldp': 4}
                                                         .get(x['protocol'], 9), x['ref'])):
            row = dict((k, n.get(k, '')) for k in TABLE_COLUMNS['neighbors'] if k not in ('device_id', 'source_ref'))
            row['device_id'] = did
            row['source_ref'] = n.get('ref', '')
            t['neighbors'].append(row)
        for r in dev.acl_rows:
            meta = dev.acl_meta.get(r['acl'], {})
            if r['row_type'] == 'remark':
                r['rule_name'] = r['remark']
            r['device_id'] = did  # se reutiliza el registro (sin copia)
            r['applied_as'] = ';'.join(meta.get('applied', [])) + (' (control-plane)' if meta.get('control_plane')
                                                                   else '')
            r['source_ref'] = r.get('ref', '')
            t['acl_entries'].append(r)
        for v in run.rule_views.get(did, []):
            lg = v['logging'] or {}
            pfr = v.get('pf')
            if v.get('acp') is not None:
                t['policy_rules'].append(acp_policy_row(v))
                continue
            t['policy_rules'].append({
                'device_id': did, 'policy': v['policy'] or (v.get('acl', '') if v.get('acl') else
                                                            ('pf' if pfr else '')),
                'section': v['section'] or (('filter' if pfr else '')), 'order': v['order'], 'rule_id': v['rule_id'],
                'rule_name': v['name'], 'category': v['category'], 'action': v['action'],
                'src_zones': v['src_zones'], 'dst_zones': v['dst_zones'], 'src_domains': sorted(v['src_domains']),
                'dst_domains': sorted(v['dst_domains']),
                'src_networks': v['src_networks'] or ([pfr['src']] if pfr else sorted(set(a_src_text(a) for a in v['aces']))),
                'dst_networks': v['dst_networks'] or ([pfr['dst']] if pfr else sorted(set(a_dst_text(a) for a in v['aces']))),
                'dst_ports': v['dst_ports'] or ['%s/%s' % (p, lo if lo == hi else '%d-%d' % (lo, hi))
                                                for p, lo, hi in v['services']],
                'log_dc': lg.get('dc', ''), 'log_begin': lg.get('begin', ''), 'log_end': lg.get('end', ''),
                'ips_policy': v['ips_policy'], 'hits_acl': v['hits_acl'], 'hits_policy': v['hits_policy'],
                'shadowed_by': v['shadowed_by'],
                'source_ref': ';'.join(_unique([x for x in (v['ref'], v.get('acc_ref', '')) if x]))})
        for n in dev.nat:
            t['nat_rules'].append({'device_id': did, 'section': n['section'], 'line': n['line'], 'type': n['type'],
                                   'real_if': n['real_if'], 'mapped_if': n['mapped_if'], 'original': n['original'],
                                   'translated': n['translated'], 'translate_hits': n['translate_hits'],
                                   'untranslate_hits': n['untranslate_hits'], 'real_domain': n.get('real_domain', ''),
                                   'data_source': n.get('data_source', 'runtime'), 'source_ref': n.get('ref', '')})
        for o in dev.objects:
            t['objects'].append({'device_id': did, 'kind': o['kind'], 'name': o['name'], 'members': o['members'],
                                 'source_ref': o.get('ref', '')})
        t['mgmt_plane'].extend(mgmt_plane_rows(dev))
        t['tunnels'].extend(filas_tuneles(run, dev))   # 1.8.0 (R-07)
        for table, attr in PHASE2_TABLES:
            cols = [k for k in TABLE_COLUMNS[table] if k not in ('device_id', 'source_ref')]
            for rec in getattr(dev, attr):
                row = dict((k, rec.get(k, '')) for k in cols)
                row['device_id'] = did
                row['source_ref'] = rec.get('ref', '')
                t[table].append(row)
    for table in ('arp', 'mac_table'):   # 1.8.0 (R-12)
        fill_vendors(run.vendors, t[table])
    for row in t['ospf_lsdb_external']:   # 1.5.0 (D29)
        row['tag_decoded'] = decode_ospf_tag(row['tag']) if row['tag'] not in ('', None) else ''
    for r in flows:
        row = dict((k, r[k]) for k in TABLE_COLUMNS['flows'][:-1])
        row['source_ref'] = r.get('ref', '')
        t['flows'].append(row)
    t['segmentation_matrix'] = segmentation
    t['topology_edges'] = topology
    t['findings'] = [dict((k, f[k]) for k in TABLE_COLUMNS['findings']) for f in findings]
    t['finding_items'] = [dict((k, f.get(k, '')) for k in TABLE_COLUMNS['finding_items'])
                          for f in getattr(run, 'finding_items', [])]
    t['checks_coverage'] = coverage
    reds = []
    for dev in devices:
        for file_name, line, rtype, klass in dev.redactions:
            reds.append({'file': file_name, 'line': line, 'device_id': dev.device_id, 'type': rtype,
                         'classification': klass})
    reds.sort(key=lambda r: (r['file'], int(r['line']), r['type']))
    t['redactions'] = reds
    t['rancid_inventory'] = rancid_inventory_rows(run, devices)
    t['ospf_routers'] = ospf_router_rows(run, devices)
    t['ip_inventory'] = inventario_ip_rows(run, t)   # 1.5.0: solo lee las tablas anteriores
    if getattr(run, 'prev_tables', None) is not None:
        build_scrubber(run)   # la exportación previa trae los valores reusados ya depurados
        t['changes'] = diff_rows(run.prev_tables, t, norm=lambda v: scrub_text(run, v))
    return t


def rancid_inventory_rows(run, devices):
    """router.db cruzado con los equipos capturados: por hostname (con o sin dominio) o por IP de una interfaz.

    cross_check: 'captured' (en el inventario y con captura), 'not_captured' (en el inventario, sin captura) o
    'outside_inventory' (capturado y ausente del router.db). Solo se cruza si hay un router.db.
    """
    if not run.rancid_inventory:
        return []
    idx = {}
    for dev in devices:
        for name in [dev.device_id, dev.hostname] + [h for _s, h in dev.hostnames]:
            if name:
                idx.setdefault(host_key(name), dev.device_id)
                idx.setdefault(host_key(name).split('.')[0], dev.device_id)
        for rec in dev.ifaces.values():
            for ip in [rec['ipv4'], rec['standby_ip']] + [x.split('/')[0] for x in rec['secondary']]:
                if ip:
                    idx.setdefault(ip, dev.device_id)
        mip = (dev.facts.get('management_ip') or '').split('/')[0]
        if mip:
            idx.setdefault(mip, dev.device_id)
    rows = []
    seen = set()
    for r in run.rancid_inventory:
        k = host_key(r['host'])
        did = idx.get(r['host']) or idx.get(k) or idx.get(k.split('.')[0], '')
        row = dict(r)
        row['captured'] = si_no(bool(did))
        row['device_id'] = did
        row['cross_check'] = 'captured' if did else 'not_captured'
        if did:
            seen.add(did)
        rows.append(row)
    for dev in devices:
        if dev.device_id not in seen:
            rows.append({'host': '', 'type': '', 'state': '', 'comment': '', 'format': '', 'captured': 'yes',
                         'device_id': dev.device_id, 'cross_check': 'outside_inventory', 'source_ref': ''})
    return rows


def _net_text(a):
    if a == ANY:
        return 'any'
    if a == 'unknown':
        return 'object'
    return str(a)


def a_src_text(a):
    return _net_text(a.src)


def a_dst_text(a):
    return _net_text(a.dst)


def mgmt_plane_rows(dev):
    """Filas de mgmt_plane.csv: una por evidencia; si no hay, una fila que dice si se evaluó."""
    cfg = dev.cfg
    rows = []
    items = collections.OrderedDict((k, []) for k in ('ssh_access', 'telnet_access', 'http_access', 'http_server',
                                                      'snmp', 'ntp', 'logging_host', 'aaa', 'timezone',
                                                      'password_storage'))
    for e in cfg['ssh_access']:
        items['ssh_access'].append((e['value'], e['ref']))
    for e in cfg['telnet_access']:
        items['telnet_access'].append((e['value'], e['ref']))
    for ln in cfg['lines']:
        if ln['vty']:
            tr = ' '.join(ln['transport'] or [TEXTOS_VALOR['default']])
            val = '%s transport input %s; access-class %s' % (ln['name'], tr, ln['access_class'] or TEXTOS_VALOR['none'])
            if ln['transport'] and any(x in ('telnet', 'all') for x in ln['transport']):
                items['telnet_access'].append((val, ln['ref']))
            items['ssh_access'].append((val, ln['ref']))
    for e in cfg['edgeos_services']:
        if e['svc'] in ('ssh', 'telnet', 'gui'):
            key = {'ssh': 'ssh_access', 'telnet': 'telnet_access', 'gui': 'http_server'}[e['svc']]
            items[key].append((e['value'], e['ref']))
    for e in cfg['http_access']:
        items['http_access'].append((e['value'], e['ref']))
    for e in cfg['http_server'] + cfg['ios_http_server'] + cfg['ios_https_server']:
        items['http_server'].append((e['value'], e['ref']))
    for e in cfg['http_status']:
        # show ip http server status (salida en ejecución)
        items['http_server'].append((TEXTOS_VALOR['http_status']
                                     % (e['http'] or '?', e['http_port'] or '?', e['https'] or '?',
                                        e['https_port'] or '?', e['access_class'] or TEXTOS_VALOR['none'],
                                        e['auth'] or '?'),
                                     e['ref']))
    for e in cfg['snmp_v12']:
        items['snmp'].append(('v1/v2c: ' + e['value'], e['ref']))
    for e in cfg['snmp_v3']:
        items['snmp'].append(('v3: ' + e['value'], e['ref']))
    for e in cfg['ntp_servers']:
        items['ntp'].append((e['value'], e['ref']))
    for a in dev.ntp_assoc:
        items['ntp'].append((TEXTOS_VALOR['ntp_association'] % (a['server'], si_no(a['synced'])), a['ref']))
    for e in cfg['logging_hosts']:
        items['logging_host'].append((e['value'], e['ref']))
    for e in cfg['aaa']:
        items['aaa'].append((e['value'], e['ref']))
    for e in cfg['timezone'] + cfg['timezone_clock']:
        items['timezone'].append((e['value'], e['ref']))
    for c in dev.creds:
        if c['kind'] in ('login', 'key'):
            items['password_storage'].append(('%s (%s): %s' % (c['label'], c['type'], c['storage']), c['ref']))
    for item, entries in items.items():
        if entries:
            for val, r in entries:
                rows.append({'device_id': dev.device_id, 'item': item, 'value_sanitized': val, 'evaluated': 'yes',
                             'evidence': r})
        else:
            if item == 'snmp' and 'snmp_evidence' in dev.flags:
                ev = True
            else:
                # D26: la misma regla que las verificaciones; una parte no prueba que algo falte, ni VyOS 1.4, que los escribe en otro nodo
                ev = afirma_ausencia(dev, item) and not (item in ('ntp', 'logging_host') and sin_lector(dev))
            rows.append({'device_id': dev.device_id, 'item': item,
                         'value_sanitized': TEXTOS_VALOR['not_configured' if ev else 'no_evidence'], 'evaluated': si_no(ev),
                         'evidence': ''})
    return rows
