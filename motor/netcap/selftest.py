# -*- coding: utf-8 -*-
"""Autoprueba (--selftest)"""

import collections
import datetime
import html
import html.parser
import io
import json
import os
import re
import shutil
import tempfile
import zipfile
import xml.parsers.expat

from .constantes import SHEET_COVER, SHEET_DICTIONARY, FatalError, V1_CHECKS
from .esquema import TABLE_COLUMNS
from .util import _cell, fs_path, safe_name, to_int
from .ipv4 import find_ipv4
from .entradas import FileInfo, iter_file_lines, sniff_text_file
from .seudonimizacion import Pseudonymizer
from .redaccion.reglas import CLASS_SECRET
from .redaccion.crudo import command_blocked
from .modelo import iface_key
from .parsers.cisco import route_code_norm
from .parsers.fmc_csv import parse_fmc_port
from .comandos_faltantes import _suggest_fix, missing_command_rows
from .salidas.xlsx import COLUMN_LABELS, _INT_RE, column_label
from .pipeline import Options, run_pipeline


# =============================================================================
# SELFTEST: aserciones contra samples/expected/expected_results.json
# (test_netcap_parser.py reutiliza exactamente estas aserciones)
# =============================================================================

def _expand_zip(prefix, data, out):
    """Agrega a out el contenido de un zip (y de los .xlsx que contenga) como texto."""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for n in zf.namelist():
            raw = zf.read(n)
            if n.lower().endswith('.xlsx') and raw[:4] == b'PK\x03\x04':
                _expand_zip(prefix + '!' + n, raw, out)
                out[prefix + '!name:' + n] = n
                continue
            out[prefix + '!' + n] = raw.decode('utf-8', 'replace')
            out[prefix + '!name:' + n] = n


def _read_all_outputs(root):
    """Devuelve {ruta_relativa: texto} de todo lo escrito en root, incluido el contenido de los .zip y .xlsx."""
    out = {}
    for base, _dirs, files in os.walk(fs_path(root)):
        for f in files:
            full = os.path.join(base, f)
            rel = os.path.relpath(full, fs_path(root)).replace(os.sep, '/')
            with open(fs_path(full), 'rb') as fh:
                data = fh.read()
            if f.lower().endswith(('.zip', '.xlsx')) and data[:4] == b'PK\x03\x04':
                _expand_zip(rel, data, out)
            else:
                out[rel] = data.decode('utf-8', 'replace')
    return out


SELFTEST_RUN_TIME = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)


def _decoded_input_lines(path):
    """Líneas decodificadas de una entrada de texto (para las aserciones de señuelos)."""
    info = FileInfo(os.path.basename(path), path)
    if not sniff_text_file(info):
        return []
    return [t for _n, t, _e in iter_file_lines(info)]


def _rows(t, name, device=None, key='device_id'):
    return [r for r in t[name] if device is None or r.get(key) == device]


def _route_stats(rows):
    prefixes = set((r['table'], r['prefix'], str(r['prefix_len'])) for r in rows)
    by_proto = collections.Counter()
    seen = set()
    for r in rows:
        k = (r['table'], r['prefix'], str(r['prefix_len']))
        if k in seen:
            continue
        seen.add(k)
        by_proto[route_code_norm(r['code'])] += 1
    return len(prefixes), len(rows), dict(by_proto)


def _assert_device(check, run, t, did, exp):
    """Aserciones de un equipo de expected_results.json."""
    dev = run.registry.get(did)
    drow = [r for r in t['devices'] if r['device_id'] == did]
    check('devices.%s.exists' % did, dev is not None and drow, '')
    if dev is None or not drow:
        return
    drow = drow[0]
    ifs = _rows(t, 'interfaces', did)
    units = _rows(t, 'units', did)
    nbrs = _rows(t, 'neighbors', did)
    # v1.2.0: las rutas estáticas de la configuración (data_source=config) no son parte de la tabla en ejecución.
    routes = [r for r in _rows(t, 'routes', did) if r.get('data_source') != 'config']
    cmds = _rows(t, 'commands', did)

    def iface_lookup(name):
        for r in ifs:
            if r['nameif_or_zone'] == name or r['interface'] == name:
                return r
        return None

    for k, v in exp.items():
        p = 'devices.%s.%s' % (did, k)
        if k in ('platform', 'model', 'sw_version', 'lina_version', 'last_config_change', 'last_reload_reason',
                 'management_ip'):
            check(p, drow[k] == v, 'obtenido=%r esperado=%r' % (drow[k], v))
        elif k == 'units':
            for u in v:
                ok = any(x['serial'] == u['serial'] and x['ha_role'] == u['ha_role'] and x['ha_state'] == u['ha_state']
                         for x in units)
                check('%s.%s' % (p, u['serial']), ok, 'unidad %r' % u)
        elif k == 'stack_units':
            for u in v:
                ok = any(x['unit'] == 'switch %d' % u['switch'] and x['serial'] == u['serial'] for x in units)
                check('%s.switch%d' % (p, u['switch']), ok, '')
        elif k == 'serial':
            check(p, v in drow['serials'].split(';'), 'series=%r' % drow['serials'])
        elif k == 'serials_that_must_not_be_reported_as_system_serial':
            check(p, not any(s in drow['serials'].split(';') for s in v), 'series=%r' % drow['serials'])
        elif k == 'manager':
            check(p, all('%s=%s' % (kk, vv) in drow['manager'] for kk, vv in v.items()), drow['manager'])
        elif k == 'interfaces_with_ipv4':
            n = sum(1 for r in ifs if r['ipv4'])
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'interfaces_ipv4':
            for name, val in v.items():
                r = iface_lookup(name)
                got = '%s/%s' % (r['ipv4'], r['prefix_len']) if r else None
                check('%s.%s' % (p, name), got == val, 'obtenido=%r' % got)
        elif k == 'standby_ips':
            for name, val in v.items():
                r = iface_lookup(name)
                check('%s.%s' % (p, name), r is not None and r['standby_ip'] == val, '')
        elif k == 'interfaces':
            check(p, len(ifs) == v, 'obtenido=%d' % len(ifs))
        elif k == 'lo_addresses':
            r = iface_lookup('lo')
            got = (['%s/%s' % (r['ipv4'], r['prefix_len'])] + [x for x in _cell(r['secondary_ips']).split(';') if x]) if r else []
            check(p, got == v, 'obtenido=%r' % got)
        elif k == 'routes':
            if isinstance(v, int):
                check(p, len(routes) == v, 'obtenido=%d' % len(routes))
            elif 'entries' in v:
                check(p + '.entries', len(routes) == v['entries'], 'obtenido=%d' % len(routes))
                sel = sum(1 for r in routes if r['selected'] in (True, 'yes'))
                check(p + '.selected', sel == v['selected'], 'obtenido=%d' % sel)
            elif 'prefixes' in v:
                np_, nh, bp = _route_stats(routes)
                check(p + '.prefixes', np_ == v['prefixes'], 'obtenido=%d' % np_)
                if 'next_hop_entries' in v:
                    check(p + '.next_hop_entries', nh == v['next_hop_entries'], 'obtenido=%d' % nh)
                if 'by_protocol' in v:
                    check(p + '.by_protocol', bp == v['by_protocol'], 'obtenido=%r' % bp)
            else:
                for table, tv in v.items():
                    rr = [r for r in routes if r['table'] == table]
                    np_, nh, bp = _route_stats(rr)
                    check('%s.%s.prefixes' % (p, table), np_ == tv['prefixes'], 'obtenido=%d' % np_)
                    if 'next_hop_entries' in tv:
                        check('%s.%s.next_hop_entries' % (p, table), nh == tv['next_hop_entries'], 'obtenido=%d' % nh)
                    if 'by_protocol' in tv:
                        check('%s.%s.by_protocol' % (p, table), bp == tv['by_protocol'], 'obtenido=%r' % bp)
        elif k == 'routes_parsed':
            check(p, len(routes) == v, 'obtenido=%d' % len(routes))
        elif k == 'ospf_router_id':
            rids = [e['value'] for e in dev.cfg.get('ospf_router_id', [])]
            check(p, v in rids, 'obtenido=%r' % rids)
        elif k == 'ospf_neighbors':
            on = [r for r in nbrs if r['protocol'] == 'ospf']
            if isinstance(v, int):
                check(p, len(on) == v, 'obtenido=%d' % len(on))
            else:
                check(p + '.count', len(on) == len(v), 'obtenido=%d' % len(on))
                for e in v:
                    nid = e.get('neighbor_id') or e.get('router_id')
                    ok = any(r['neighbor_id'] == nid and r['state'] == e['state'] and
                             ('interface' not in e or r['local_interface'] == e['interface']) for r in on)
                    check('%s.%s' % (p, nid), ok, '')
        elif k == 'bgp':
            bn = [r for r in nbrs if r['protocol'] == 'bgp']
            if 'local_as' in v:
                check(p + '.local_as', str(dev.facts.get('bgp_local_as')) == str(v['local_as']), '')
            if 'router_id' in v:
                check(p + '.router_id', dev.facts.get('bgp_router_id') == v['router_id'], '')
            if 'neighbors_total' in v:
                check(p + '.neighbors_total', len(bn) == v['neighbors_total'], 'obtenido=%d' % len(bn))
            if 'neighbors_established' in v:
                ne = sum(1 for r in bn if r['established'] in (True, 'yes'))
                check(p + '.neighbors_established', ne == v['neighbors_established'], 'obtenido=%d' % ne)
            for e in v.get('neighbors', []):
                ok = any(r['neighbor_ip'] == e['ip'] and str(r['remote_as']) == str(e['remote_as']) and
                         r['state'] == e['state'] and
                         (r['prefixes_received'] if r['prefixes_received'] != '' else None) == e['prefixes_received']
                         for r in bn)
                check('%s.%s' % (p, e['ip']), ok, '')
        elif k == 'acl':
            rows = [r for r in _rows(t, 'acl_entries', did) if r['acl'] == v['name']]
            meta = dev.acl_meta.get(v['name'], {})
            if 'declared_elements' in v:
                check(p + '.declared_elements', meta.get('declared') == v['declared_elements'], '')
            if 'effective_aces' in v:
                n = sum(1 for r in rows if r['row_type'] == 'ace')
                check(p + '.effective_aces', n == v['effective_aces'], 'obtenido=%d' % n)
            if 'object_group_parent_rows' in v:
                n = sum(1 for r in rows if r['row_type'] == 'object_group_parent')
                check(p + '.object_group_parent_rows', n == v['object_group_parent_rows'], 'obtenido=%d' % n)
            if 'remarks' in v:
                n = sum(1 for r in rows if r['row_type'] == 'remark')
                check(p + '.remarks', n == v['remarks'], 'obtenido=%d' % n)
            if 'applied' in v:
                check(p + '.applied', v['applied'] in meta.get('applied', []), '')
            if 'hitcnt' in v:
                hc = [r['hitcnt'] for r in rows if r['row_type'] == 'ace']
                check(p + '.hitcnt', hc and all(h == v['hitcnt'] for h in hc), '')
        elif k == 'policy_rules':
            pr = _rows(t, 'policy_rules', did)
            if 'total_rows' in v:
                check(p + '.total_rows', len(pr) == v['total_rows'], 'obtenido=%d' % len(pr))
            if 'by_category' in v:
                bc = dict(collections.Counter(r['category'] for r in pr))
                check(p + '.by_category', bc == v['by_category'], 'obtenido=%r' % bc)
            if 'default_action' in v:
                check(p + '.default_action', (dev.acc or {}).get('default_action') == v['default_action'], '')
            for rid, rv in v.get('rules', {}).items():
                rr = [r for r in pr if r['rule_id'] == rid]
                if not rr:
                    check('%s.%s' % (p, rid), False, 'regla no encontrada')
                    continue
                r = rr[0]
                for kk, vv in rv.items():
                    if kk == 'name':
                        ok = r['rule_name'] == vv
                    elif kk in ('action', 'category'):
                        ok = r[kk] == vv
                    elif kk in ('hits_acl', 'hits_policy'):
                        ok = r[kk] == vv
                    elif kk == 'ips_policy':
                        ok = (r['ips_policy'] or None) == vv
                    elif kk == 'logging_end':
                        ok = r['log_end'].lower().startswith('enabled') == vv
                    elif kk == 'logging_any':
                        ok = any(r[x].lower().startswith('enabled') for x in ('log_dc', 'log_begin', 'log_end')) == vv
                    else:
                        ok = False
                    check('%s.%s.%s' % (p, rid, kk), ok, 'obtenido=%r' % r.get(kk, r.get('rule_name')))
        elif k == 'nat_rules':
            nr = _rows(t, 'nat_rules', did)
            if isinstance(v, int):
                check(p, len(nr) == v, 'obtenido=%d' % len(nr))
            else:
                kinds = collections.Counter(n.get('pf_kind', n['type']) for n in dev.nat)
                for kk, vv in v.items():
                    check('%s.%s' % (p, kk), kinds.get(kk, 0) == vv, 'obtenido=%d' % kinds.get(kk, 0))
        elif k == 'nat':
            nr = _rows(t, 'nat_rules', did)
            for e in v:
                rr = [r for r in nr if r['section'] == e['section'] and r['line'] == e['line']]
                ok = bool(rr) and all(rr[0][kk] == vv for kk, vv in e.items())
                check('%s.%s_%s' % (p, e['section'], e['line']), ok, 'obtenido=%r' % (rr[0] if rr else None))
        elif k == 'conn_count':
            cc = dev.facts.get('conn_count', {})
            check(p, cc.get('in_use') == v['in_use'] and cc.get('most_used') == v['most_used'], '')
        elif k == 'commands_with_error':
            n = sum(1 for c in cmds if c['status'] in ('error', 'source_error'))
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'management_only_interfaces':
            got = sorted(r['nameif_or_zone'] or r['interface'] for r in ifs if r['management_only'] is True)
            check(p, got == sorted(v), 'obtenido=%r' % got)
        elif k in ('pager_artifacts_in_outputs', 'ansi_sequences_in_outputs'):
            pass  # se evalúan sobre todo export/ más abajo
        elif k == 'inventory_components':
            n = len(_rows(t, 'inventory_components', did))
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'vrfs':
            got = sorted(r['vrf'] for r in _rows(t, 'vrfs', did))
            check(p, got == sorted(v), 'obtenido=%r' % got)
        elif k in ('interfaces_ip_brief', 'interfaces_status_rows'):
            want = 'parse_ip_int_brief' if k == 'interfaces_ip_brief' else 'parse_ios_int_status'
            n = sum(int(c['records'] or 0) for c in cmds if c['parser'] == want)
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'err_disabled':
            got = sorted(iface_key(r['interface']) for r in ifs if r['oper_status'] == 'err-disabled')
            check(p, got == sorted(iface_key(x) for x in v), 'obtenido=%r' % got)
        elif k == 'cdp_neighbors':
            cn = [r for r in nbrs if r['protocol'] == 'cdp']
            for e in v:
                ok = any(r['remote_name'] == e['device'] and
                         iface_key(r['local_interface']) == iface_key(e['local_if']) and
                         r['remote_interface'] == e['remote_if'] and r['neighbor_ip'] == e['ip'] and
                         r['remote_platform'] == e['platform'] for r in cn)
                check('%s.%s' % (p, e['device']), ok, '')
        elif k == 'lldp_neighbors':
            ln_ = [r for r in nbrs if r['protocol'] == 'lldp']
            if isinstance(v, int):
                check(p, len(ln_) == v, 'obtenido=%d' % len(ln_))
            else:
                for e in v:
                    ok = any(r['remote_name'] == e['system_name'] and
                             iface_key(r['local_interface']) == iface_key(e['local_if']) and
                             r['remote_interface'] == e['port_id'] and r['neighbor_ip'] == e['ip'] for r in ln_)
                    check('%s.%s' % (p, e['system_name']), ok, '')
        elif k in ('ip_addresses', 'ip_addresses_disabled'):
            addrs = dev.cfg.get('ros_addresses', [])
            n = len(addrs) if k == 'ip_addresses' else sum(1 for a in addrs if a['disabled'])
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'carp_vips':
            for e in v:
                r = iface_lookup(e['interface'])
                ok = r is not None and ('%s vhid %s' % (e['ip'], e['vhid'])) in _cell(r['vip']).split(';')
                check('%s.%s' % (p, e['ip']), ok, '')
        elif k == 'filter_rules':
            pr = _rows(t, 'policy_rules', did)
            check(p + '.total', len(pr) == v['total'], 'obtenido=%d' % len(pr))
            nu = sum(1 for r in pr if r['category'] == 'user')
            check(p + '.user', nu == v['user'], 'obtenido=%d' % nu)
        elif k == 'truncated_commands':
            got = [c['command'] for c in cmds if c['status'] == 'truncated']
            check(p, sorted(got) == sorted(v), 'obtenido=%r' % got)
        elif k == 'timestamps_prefix_removed':
            files = [f for f in run.files if did in f.devices]
            check(p, any(f.timestamps_removed > 0 for f in files) == v, '')
        elif k == 'failover':
            check(p, drow['ha_mode'].endswith(v), 'obtenido=%r' % drow['ha_mode'])
        elif k == 'source':
            check(p, v in drow['source_files'].split(';'), '')
        else:
            check(p, False, 'clave esperada sin aserción implementada')


def _xlsx_sheets(outputs):
    """{nombre de hoja: XML} del .xlsx de export/ (para las aserciones de C-23..C-25)."""
    pref = [k.split('!')[0] for k in outputs if k.startswith('export/netcap_') and k.endswith('!xl/workbook.xml')]
    if not pref:
        return [], {}
    wb = outputs[pref[0] + '!xl/workbook.xml']
    names = [html.unescape(n) for n in re.findall(r'<sheet name="([^"]*)"', wb)]
    return names, dict((n, outputs.get('%s!xl/worksheets/sheet%d.xml' % (pref[0], i + 1), ''))
                       for i, n in enumerate(names))


def _xlsx_row1(xml):
    m = re.search(r'<row r="1"[^>]*>(.*?)</row>', xml, re.S)
    return [html.unescape(x) for x in re.findall(r'<t[^>]*>([^<]*)</t>', m.group(1))] if m else []


def _assert_v122(check, run, t, outputs, v):
    """Aserciones de la 1.2.2: capturas con basura (sección v122 de expected_results.json)."""
    names, sheets = _xlsx_sheets(outputs)
    if 'version' in v:
        for name in ('export/manifest.json', 'export/00_README_REVIEW.md', 'export/report.html'):
            check('v122.version.%s' % name.split('/')[-1], v['version'] in outputs.get(name, ''), '')
        check('v122.version.xlsx', v['version'] in sheets.get(SHEET_COVER, ''), '')
    items = t['finding_items']
    for fp in v.get('findings_present', ()):
        rows = [f for f in items if f['device_id'] == fp['device'] and f['check'] == fp['check'] and
                f['object'] == fp['object']]
        ok = len(rows) == 1 and rows[0]['severity'] == fp.get('severity', rows[0]['severity'])
        check('v122.%s.present.%s.%s.%s' % (fp['id'], fp['device'], fp['check'], fp['object']), ok,
              'obtenido=%d' % len(rows))
    for fa in v.get('findings_absent', ()):
        rows = [f for f in items if f['device_id'] == fa['device'] and f['check'] == fa['check']]
        check('v122.%s.absent.%s.%s' % (fa['id'], fa['device'], fa['check']), not rows, 'disparados=%d' % len(rows))
    for tr in v.get('table_rows', ()):
        rows = [r for r in t[tr['table']] if all(str(r.get(k, '')) == val for k, val in tr['match'].items())]
        ok = len(rows) == 1 and all(str(rows[0].get(k, '')) == val for k, val in tr['expect'].items())
        check('v122.%s.%s.%s' % (tr['id'], tr['table'], ','.join(tr['match'].values())), ok,
              'obtenido=%r' % [dict((k, r.get(k)) for k in tr['expect']) for r in rows])
    for tn in v.get('table_rows_absent', ()):
        rows = [r for r in t[tn['table']] if all(str(r.get(k, '')) == val for k, val in tn['match'].items())]
        check('v122.%s.sin_filas.%s.%s' % (tn['id'], tn['table'], ','.join(tn['match'].values())), not rows,
              'filas=%d' % len(rows))
    for fname, parts in v.get('files_message_contains', {}).items():
        msg = ''.join(r['message'] for r in t['files'] if r['file'] == fname)
        check('v122.files_message.%s' % fname, all(x in msg for x in parts), 'obtenido=%r' % msg[:120])
    for x in v.get('outputs_must_not_contain', ()):
        n = sum(1 for k, val in outputs.items() if x in val)
        check('v122.salidas_sin.%s' % x, n == 0, 'archivos=%d' % n)
    for s_ in v.get('no_status', ()):
        n = sum(1 for c in t['commands'] if c['status'] == s_ and c['device_id'] in v['devices'])
        check('v122.sin_estado.%s' % s_, n == 0, 'comandos=%d' % n)


def _assert_v123(check, run, t, outputs, v):
    """Aserciones de la 1.2.3 (sección v123 de expected_results.json). Reutiliza el evaluador de la v122."""
    sub = []
    _assert_v122(lambda n, c, d='': sub.append((n.replace('v122.', 'v123.', 1), c, d)), run, t, outputs, v)
    for name, ok, detail in sub:
        check(name, ok, detail)
    for tc in v.get('table_counts', ()):
        n = sum(1 for r in t[tc['table']] if all(str(r.get(k, '')) == val for k, val in tc['match'].items()))
        check('v123.%s.cuenta.%s.%s' % (tc['id'], tc['table'], ','.join(tc['match'].values())), n == tc['count'],
              'obtenido=%d' % n)
    for rl in v.get('redaction_lines', ()):
        ok = any(r['file'] == rl['file'] and int(r['line']) == rl['line'] and r['type'] == rl['type']
                 for r in t['redactions'])
        check('v123.%s.redaccion.%s.%d' % (rl['id'], rl['file'], rl['line']), ok, '')
    for cm in v.get('configs_sanitized_meta', ()):
        meta = outputs.get('export/configs_sanitized/%s.meta.json' % cm['device'], '')
        files = json.loads(meta).get('files', []) if meta else []
        rows = [f for f in files if f.get('source_file') == cm['source_file']]
        ok = len(rows) == 1
        if ok and 'evaluated' in cm:
            ok = all(b.get('evaluated') == cm['evaluated'] for b in rows[0]['blocks'])
        if ok and 'contains' in cm:
            ok = cm['contains'] in outputs.get('export/' + rows[0]['sanitized_file'], '')
        check('v123.configs_sanitized.%s.%s' % (cm['device'], cm['source_file']), ok, '')


def _assert_v124(check, run, t, outputs, v):
    """Aserciones de la 1.2.4 (sección v124 de expected_results.json). Reutiliza el evaluador de la v123."""
    sub = []
    _assert_v123(lambda n, c, d='': sub.append((n.replace('v123.', 'v124.', 1), c, d)), run, t, outputs, v)
    for name, ok, detail in sub:
        check(name, ok, detail)


def _assert_v125(check, run, t, outputs, v):
    """Aserciones de la 1.2.5 (sección v125): sin pérdida de información. Reutiliza el evaluador de la v124."""
    sub = []
    _assert_v123(lambda n, c, d='': sub.append((n.replace('v123.', 'v125.', 1), c, d)), run, t, outputs, v)
    for name, ok, detail in sub:
        check(name, ok, detail)
    for tr in v.get('table_rows_contains', ()):
        rows = [r for r in t[tr['table']] if all(str(r.get(k, '')) == val for k, val in tr['match'].items())]
        ok = len(rows) >= 1 and any(all(val in str(r.get(k, '')) for k, val in tr['contains'].items()) for r in rows)
        check('v125.%s.contiene.%s.%s' % (tr['id'], tr['table'], ','.join(tr['match'].values())), ok,
              'filas=%d' % len(rows))
    # Todo comando con salida está en raw_sanitized/ (o es una configuración en configs_sanitized/)
    if v.get('raw_for_every_command'):
        cfg = set()
        for k, val in outputs.items():
            if k.startswith('export/configs_sanitized/') and k.endswith('.meta.json'):
                for f in json.loads(val).get('files', []):
                    for b in f.get('blocks', []):
                        cfg.add((f.get('source_file'), b.get('line_start')))
        missing = 0
        for c in t['commands']:
            if c['status'] in ('control', 'empty', 'expected_empty') or c['device_id'] not in v['devices']:
                continue
            if (c['file'], c['line_start']) in cfg:
                continue
            rel = 'export/raw_sanitized/%s/%s_%s.txt' % (safe_name(c['device_id']), safe_name(c['file']),
                                                         c['line_start'])
            if rel not in outputs:
                missing += 1
        check('v125.raw_todos_los_comandos', missing == 0, 'faltan=%d' % missing)
    for rc in v.get('raw_contains', ()):
        txt = outputs.get('export/raw_sanitized/' + rc['path'], None)
        ok = txt is not None and all(x in txt for x in rc.get('contains', ())) and \
            not any(x in txt for x in rc.get('not_contains', ()))
        check('v125.raw.%s.%s' % (rc['id'], rc['path']), ok, 'existe=%s' % (txt is not None))


def _assert_v121(check, run, t, outputs, v):
    """Aserciones de los casos sintéticos de la 1.2.1 (sección v121 de expected_results.json)."""
    names, sheets = _xlsx_sheets(outputs)
    if 'version' in v:
        for name in ('export/manifest.json', 'export/00_README_REVIEW.md', 'export/report.html'):
            check('v121.version.%s' % name.split('/')[-1], v['version'] in outputs.get(name, ''), '')
        check('v121.version.xlsx', v['version'] in sheets.get(SHEET_COVER, ''), '')
    items = t['finding_items']
    for fp in v['findings_present']:
        rows = [f for f in items if f['device_id'] == fp['device'] and f['check'] == fp['check'] and
                f['object'] == fp['object']]
        name = 'v121.%s.present.%s.%s.%s' % (fp['id'], fp['device'], fp['check'], fp['object'])
        ok = len(rows) == 1
        if ok and 'severity' in fp:
            ok = rows[0]['severity'] == fp['severity']
        if ok and 'confidence' in fp:
            ok = rows[0]['confidence'] == fp['confidence']
        if ok:
            ok = all(x in rows[0]['description'] for x in fp.get('description_contains', ())) and \
                not any(x in rows[0]['description'] for x in fp.get('description_not_contains', ()))
        check(name, ok, 'obtenido=%r' % [(r['severity'], r['confidence']) for r in rows])
    for fa in v['findings_absent']:
        rows = [f for f in items if f['device_id'] == fa['device'] and f['check'] == fa['check'] and
                f['object'] == fa['object']]
        check('v121.%s.absent.%s.%s.%s' % (fa['id'], fa['device'], fa['check'], fa['object']), not rows,
              'disparados=%d' % len(rows))
    for plat, cmd, blocked in v['command_blocklist']:
        got = bool(command_blocked(plat, cmd))
        check('v121.C-01.blocklist.%s.%s' % (plat, cmd[:60]), got == blocked, 'bloqueado=%r' % got)
    for plat, cmd, want in v['suggest_fix']:
        got = _suggest_fix(plat, cmd)
        check('v121.C-03.suggest.%s.%s' % (plat, cmd), got == want, 'obtenido=%r' % got)
    mc = v['missing_commands']
    txt = outputs.get('export/missing_commands.txt', '')
    lines = txt.split('\n')
    lset = set(lines)
    for x in mc['must_include_lines']:
        check('v121.C-01.comandos.incluye.%s' % x[:60], x in lset, '')
    for x in mc['must_not_include_lines']:
        check('v121.C-01.comandos.excluye.%s' % x[:60], x not in lset, '')
    rows = missing_command_rows(run, run.devices, t)
    for u in mc['unconditional']:
        r = [x for x in rows if x['device_id'] == u['device'] and x['command'] == u['command']]
        check('v121.C-02.incondicional.%s.%s' % (u['device'], u['command']), len(r) == 1 and not r[0]['condition'],
              '')
    for u in mc['conditional']:
        r = [x for x in rows if x['device_id'] == u['device'] and x['command'] == u['command']]
        check('v121.C-02.condicional.%s.%s' % (u['device'], u['command']),
              len(r) == 1 and r[0]['condition'] == u['condition'], '')
    for u in mc['absent_for_device']:
        r = [x for x in rows if x['device_id'] == u['device'] and x['command'] == u['command']]
        check('v121.C-02.ausente.%s.%s' % (u['device'], u['command']), not r, '')
    if mc.get('every_command_preceded_by_comment'):
        bad = 0
        for i, ln in enumerate(lines):
            if ln.strip() and not ln.startswith(('#', '!')):
                prev = lines[i - 1] if i else ''
                if not prev.startswith(('#', '!')):
                    bad += 1
        check('v121.C-01.comandos.nota_en_linea_previa', bad == 0, 'comandos sin nota=%d' % bad)
    if mc.get('no_tabs'):
        check('v121.C-01.comandos.sin_tabuladores', '\t' not in txt, '')
    for bl in v['blocked_log']:
        n = sum(1 for x in run.logs if x == bl['line'])
        check('v121.C-01.log_bloqueo', n == bl['times'], 'apariciones=%d' % n)
    for cl in v['configs_sanitized_lines']:
        cfg = outputs.get('export/configs_sanitized/%s.txt' % cl['device'], '').split('\n')
        got = cfg[cl['line'] - 1] if len(cfg) >= cl['line'] else None
        if 'text' in cl:
            ok = got == cl['text']
        else:
            ok = got is not None and cl['not_contains'] not in got
        check('v121.%s.config.%s.%d' % (cl['id'], cl['device'], cl['line']), ok, '')
    for tr in v['table_rows']:
        rows = [r for r in t[tr['table']] if all(str(r.get(k, '')) == val for k, val in tr['match'].items())]
        ok = len(rows) == 1 and all(str(rows[0].get(k, '')) == val for k, val in tr['expect'].items())
        check('v121.%s.%s.%s' % (tr['id'], tr['table'], ','.join(tr['match'].values())), ok,
              'obtenido=%r' % [dict((k, r.get(k)) for k in tr['expect']) for r in rows])
    for table, col in v['columns_appended_last'].items():
        hdr = outputs.get('export/tables/%s.csv' % table, '').lstrip('\ufeff').split('\n')[0].strip()
        check('v121.columna_al_final.%s.%s' % (table, col), TABLE_COLUMNS[table][-1] == col and
              hdr.split(',')[-1] == col, '')
    leeme = outputs.get('export/00_README_REVIEW.md', '')
    for x in v.get('leeme_must_contain', ()):
        check('v121.C-25.leeme.%s' % x, x in leeme, '')
    hv = v['html']
    page = outputs.get('export/report.html', '')
    for x in hv['must_contain']:
        check('v121.html.contiene.%s' % x[:50], x in page, '')
    for x in hv['must_not_contain']:
        check('v121.html.no_contiene.%s' % x[:50], x not in page, '')
    xv = v['xlsx']
    for n in xv['sheets_must_include']:
        check('v121.xlsx.hoja.%s' % n, n in sheets, '')
    check('v121.xlsx.ultima_hoja', bool(names) and names[-1] == xv['last_sheet'], '')
    for n, cols in xv['header_must_include'].items():
        row1 = _xlsx_row1(sheets.get(n, ''))
        check('v121.xlsx.encabezados.%s' % n, all(c in row1 for c in cols), '')
    if xv.get('no_technical_headers'):
        tech = set(k for k in COLUMN_LABELS if column_label(k) != k)
        bad = [n for n, xml in sheets.items() if n != SHEET_DICTIONARY and any(c in tech for c in _xlsx_row1(xml))]
        check('v121.xlsx.encabezados_en_espanol', not bad, 'hojas=%r' % bad[:5])
    if xv.get('no_integers_as_text'):
        bad = 0
        for n, xml in sheets.items():
            if n == SHEET_DICTIONARY:
                continue
            for m in re.finditer(r'<c r="[A-Z]+(\d+)"[^>]*t="inlineStr"><is><t[^>]*>([^<]*)</t>', xml):
                if m.group(1) != '1' and _INT_RE.match(m.group(2)):
                    bad += 1
        check('v121.xlsx.sin_enteros_como_texto', bad == 0, 'celdas=%d' % bad)
    allxml = ''.join(sheets.values())
    for x in xv['numeric_values_must_appear']:
        check('v121.xlsx.numero.%s' % x, '<v>%s</v>' % x in allxml, '')
    grouped = [f for f in t['findings'] if int(f['occurrences']) > 1]
    check('v121.C-25.descripcion_agrupada', bool(grouped) and all(
        f['description'].endswith(xv['grouped_descriptions_end_with']) and
        xv['grouped_descriptions_must_not_contain'] not in f['description'] for f in grouped), '')


def selftest_assertions(samples_dir, workdir, expected=None):
    """Ejecuta las corridas de prueba y devuelve [(nombre, ok, detalle)]. Nunca imprime contenido sensible."""
    results = []

    def check(name, cond, detail=''):
        results.append((name, bool(cond), detail))

    if expected is None:
        with open(fs_path(os.path.join(samples_dir, 'expected', 'expected_results.json')), 'r', encoding='utf-8') as fh:
            expected = json.load(fh)
    exp = expected
    inputs = os.path.join(samples_dir, 'inputs')
    zones = os.path.join(samples_dir, 'maps', 'zones_map.csv')
    nets = os.path.join(samples_dir, 'maps', 'networks_map.csv')
    out1 = os.path.join(workdir, 'run1')
    # 1.2.5: como la línea de comandos, con la salida cruda (raw_sanitized/) incluida
    run = run_pipeline(Options([inputs], out1, zones, nets, include_raw=True, quiet=True, run_time=SELFTEST_RUN_TIME))
    t = run.tables
    # --- corrida ---
    check('run.input_files', len(t['files']) == exp['run']['input_files'], 'obtenido=%d' % len(t['files']))
    check('run.exit_code', run.exit_code == exp['run']['exit_code'], 'obtenido=%d' % run.exit_code)
    infos = dict((f.name, f) for f in run.files)
    for fname, fe in exp['run']['files'].items():
        rows = [r for r in t['files'] if r['file'] == fname]
        if not rows:
            check('files.%s' % fname, False, 'archivo no listado')
            continue
        r = rows[0]
        check('files.%s.status' % fname, r['status'] == fe['status'], 'obtenido=%r' % r['status'])
        if 'encoding' in fe:
            check('files.%s.encoding' % fname, r['encoding'] == fe['encoding'], 'obtenido=%r' % r['encoding'])
        if 'line_endings' in fe:
            check('files.%s.line_endings' % fname, r['line_endings'] == fe['line_endings'], '')
        if 'devices' in fe:
            got = sorted(x for x in r['devices'].split(';') if x)
            check('files.%s.devices' % fname, got == sorted(fe['devices']), 'obtenido=%r' % got)
        if 'kind' in fe:
            check('files.%s.kind' % fname, infos[fname].kind == fe['kind'], 'obtenido=%r' % infos[fname].kind)
        if 'rows' in fe:
            check('files.%s.rows' % fname, infos[fname].rows == fe['rows'], 'obtenido=%d' % infos[fname].rows)
    check('run.devices_total', len(t['devices']) == exp['run']['devices_total'], 'obtenido=%d' % len(t['devices']))
    # --- secretos ---
    sec = exp['secrets']
    reds = [r for r in t['redactions'] if r['classification'] == CLASS_SECRET]
    certs = [r for r in t['redactions'] if r['type'] == 'certificate_block']
    check('secrets.redactions_total', len(reds) == sec['redactions_total'], 'obtenido=%d' % len(reds))
    check('secrets.certificate_blocks_removed', len(certs) == sec['certificate_blocks_removed'],
          'obtenido=%d' % len(certs))
    marker = sec['canary_marker']
    canary_total = 0
    for fname, n in sec['canary_lines_by_file'].items():
        lines = _decoded_input_lines(os.path.join(inputs, fname))
        nin = sum(1 for x in lines if marker in x)
        canary_total += nin
        nred = len(set(r['line'] for r in reds if r['file'] == fname))
        extra = sec.get('redacted_lines_without_canary_by_file', {}).get(fname, 0)
        scrub = sec.get('canary_lines_scrubbed_by_file', {}).get(fname, 0)   # 1.2.4: reúso depurado, no redacción
        # 1.2.5: líneas cuyo señuelo no lo redacta una regla sino la salida cruda (bloque omitido o candidato)
        scrub += sec.get('canary_lines_raw_only_by_file', {}).get(fname, 0)
        check('secrets.canary_lines.%s' % fname, nin == n and nred == n + extra - scrub,
              'entrada=%d redactadas=%d' % (nin, nred))
    check('secrets.canary_lines_in_inputs', canary_total == sec['canary_lines_in_inputs'], 'obtenido=%d' % canary_total)
    outputs = _read_all_outputs(out1)
    occ = sum(v.count(marker) for v in outputs.values())
    check('secrets.no_canary_in_output_dir', occ == sec['canary_occurrences_allowed_in_any_output'],
          'apariciones=%d' % occ)
    for did, lines in sec['lines_that_must_survive_unchanged_in_configs_sanitized'].items():
        txt = outputs.get('export/configs_sanitized/%s.txt' % did, '')
        have = set(txt.split('\n'))
        have_lstripped = set(x.lstrip('\t ') for x in have)
        for i, line in enumerate(lines):
            # Línea completa idéntica; si el valor esperado no trae sangría (fragmentos XML de pfSense),
            # se acepta la línea con su sangría original, que configs_sanitized conserva.
            ok = line in have or (line == line.lstrip() and line in have_lstripped)
            check('secrets.survive.%s.%d' % (did, i + 1), ok, '')
    for table, values in sec['values_that_must_survive_in_tables'].items():
        txt = outputs.get('export/tables/%s' % table, '')
        for v in values:
            check('secrets.survive_table.%s.%s' % (table, v), v in txt, '')
    decoys = re.compile(r'DECOY|Key Version|authentication mode pre-shared-secret|key-chain OSPF-KC|'
                        r'^ key 1$|ntp server 10\.50\.1\.123 key 1')
    bad = 0
    for fname in sorted(set(r['file'] for r in reds)):
        path = os.path.join(inputs, fname)
        if not os.path.isfile(path) or fname.endswith('.docx'):
            continue
        lines = _decoded_input_lines(path)
        for r in reds:
            if r['file'] == fname and 0 < int(r['line']) <= len(lines) and decoys.search(lines[int(r['line']) - 1]):
                bad += 1
    check('secrets.must_not_be_redacted', bad == 0, 'líneas señuelo redactadas=%d' % bad)
    # --- equipos ---
    for did, dexp in exp['devices'].items():
        _assert_device(check, run, t, did, dexp)
    pager = sum(1 for k, v in outputs.items() if k.startswith('export/') and
                ('<--- More --->' in v or '--More--' in v or '\x08' in v))
    ansi = sum(1 for k, v in outputs.items() if k.startswith('export/') and '\x1b' in v)
    check('outputs.pager_artifacts', pager == 0, 'archivos=%d' % pager)
    check('outputs.ansi_sequences', ansi == 0, 'archivos=%d' % ansi)
    # --- flujos ---
    fl = exp['flows']
    check('flows.input_rows', run.flow_rows_in == fl['input_rows'], 'obtenido=%d' % run.flow_rows_in)
    check('flows.aggregated_rows', len(t['flows']) == fl['aggregated_rows'], 'obtenido=%d' % len(t['flows']))
    tot = sum(int(r['connections']) for r in t['flows'])
    check('flows.connections_total', tot == fl['connections_total'], 'obtenido=%d' % tot)
    for zm in fl['zone_matrix']:
        rows = [r for r in t['segmentation_matrix'] if r['level'] == 'zone' and r['basis'] == 'observed' and
                r['src'] == zm['src_zone'] and r['dst'] == zm['dst_zone'] and r['action'] == zm['action']]
        name = 'flows.zone_matrix.%s>%s.%s' % (zm['src_zone'], zm['dst_zone'], zm['action'])
        check(name, len(rows) == 1 and rows[0]['hits_or_connections'] == zm['connections'],
              'obtenido=%r' % (rows[0]['hits_or_connections'] if rows else None))
        if 'initiator_bytes' in zm:
            ib = sum(r['initiator_bytes'] for r in t['flows'] if r['src_zone'] == zm['src_zone'] and
                     r['dst_zone'] == zm['dst_zone'] and r['action'] == zm['action'])
            check(name + '.initiator_bytes', ib == zm['initiator_bytes'], 'obtenido=%d' % ib)
    for txt, (port, proto) in fl['port_parsing_examples'].items():
        check('flows.port_parsing.%s' % txt, parse_fmc_port(txt) == (port, proto), '')
    for txt, val in fl['number_parsing_examples'].items():
        check('flows.number_parsing.%s' % txt, to_int(txt) == val, '')
    # --- topología ---
    topo = exp['topology']
    got_edges = set((frozenset((r['a_device'], r['b_device'])), r['via']) for r in t['topology_edges']
                    if r['resolved'] == 'yes')
    want_edges = set((frozenset((e['a'], e['b'])), ';'.join(sorted(e['via']))) for e in topo['resolved_edges'])
    check('topology.resolved_edges', got_edges == want_edges, 'obtenido=%d aristas' % len(got_edges))
    check('topology.resolved_edges_count', len(got_edges) == topo['resolved_edges_count'], '')
    for u in topo['unresolved_must_include']:
        rows = [r for r in t['topology_edges'] if r['b_device'] == u['key']]
        ok = bool(rows) and set(rows[0]['a_device'].split(';')) == set(u['seen_by'])
        check('topology.unresolved.%s' % u['key'], ok, '')
    # --- hallazgos ---
    fx = exp['findings']
    # v1.2.0: findings.csv agrupa por (equipo, verificación); las ocurrencias (semántica de expected_results.json
    # v1.0) están en finding_items.csv. Se comparan solo las verificaciones del catálogo v1.0.
    v1_items = [f for f in t['finding_items'] if f['check'] in V1_CHECKS]
    check('findings.total', len(v1_items) == fx['total'], 'obtenido=%d' % len(v1_items))
    for did, counts in fx['by_device'].items():
        got = dict(collections.Counter(f['check'] for f in v1_items if f['device_id'] == did))
        check('findings.by_device.%s' % did, got == counts, 'obtenido=%r' % got)
    for sc in fx['severity_checks']:
        rows = [f for f in v1_items if f['device_id'] == sc['device'] and f['check'] == sc['check'] and
                f['object'] == sc['object']]
        name = 'findings.severity.%s.%s.%s' % (sc['device'], sc['check'], sc['object'])
        if 'severity' in sc:
            check(name, len(rows) == 1 and rows[0]['severity'] == sc['severity'],
                  'obtenido=%r' % [r['severity'] for r in rows])
        if 'covered_by' in sc:
            pr = [r for r in t['policy_rules'] if r['device_id'] == sc['device'] and r['rule_id'] == sc['object']]
            check(name + '.covered_by', len(rows) == 1 and pr and sc['covered_by'] in pr[0]['shadowed_by'], '')
    for mn in fx['must_not_fire']:
        rows = [f for f in v1_items if f['device_id'] == mn['device'] and f['check'] == mn['check'] and
                ('object' not in mn or f['object'] == mn['object'])]
        check('findings.must_not_fire.%s.%s.%s' % (mn['device'], mn['check'], mn.get('object', '*')), not rows,
              'disparados=%d' % len(rows))
    for ne in fx['not_evaluated_examples']:
        for c in ne['checks']:
            rows = [r for r in t['checks_coverage'] if r['device_id'] == ne['device'] and r['check'] == c]
            check('findings.not_evaluated.%s.%s' % (ne['device'], c), rows and rows[0]['evaluated'] == 'no', '')
    if 'v121' in exp:
        _assert_v121(check, run, t, outputs, exp['v121'])
    if 'v122' in exp:
        _assert_v122(check, run, t, outputs, exp['v122'])
    if 'v123' in exp:
        _assert_v123(check, run, t, outputs, exp['v123'])
    if 'v124' in exp:
        _assert_v124(check, run, t, outputs, exp['v124'])
    if 'v125' in exp:
        _assert_v125(check, run, t, outputs, exp['v125'])
    check('package.zip_exists', os.path.isfile(fs_path(os.path.join(out1, 'export.zip'))), '')
    check('package.secret_scan_ok', run.secret_scan.get('result') == 'ok', '')
    check('package.leeme', 'export/00_README_REVIEW.md' in outputs, '')
    # --- determinismo ---
    out2 = os.path.join(workdir, 'run2')
    run_pipeline(Options([inputs], out2, zones, nets, include_raw=True, quiet=True, run_time=SELFTEST_RUN_TIME))
    a = dict((k, v) for k, v in _read_all_outputs(os.path.join(out1, 'export')).items() if k != 'manifest.json')
    b = dict((k, v) for k, v in _read_all_outputs(os.path.join(out2, 'export')).items() if k != 'manifest.json')
    diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    check('determinism.export_identical', not diff, 'archivos distintos=%d' % len(diff))
    # --- seudonimización ---
    out3 = os.path.join(workdir, 'run3')
    run3 = run_pipeline(Options([inputs], out3, zones, nets, pseudonymize=True, include_raw=True, quiet=True,
                                run_time=SELFTEST_RUN_TIME))
    o3 = _read_all_outputs(out3)
    in_ips = set()
    for fname in os.listdir(inputs):
        p = os.path.join(inputs, fname)
        for line in _decoded_input_lines(p):
            for ip in find_ipv4(line):
                if not Pseudonymizer.exempt(ip):
                    in_ips.add(ip)
    leaked = set()
    for k, v in o3.items():
        if k.startswith('export/') or k.startswith('export.zip!'):
            for ip in find_ipv4(v):
                if ip in in_ips:
                    leaked.add(ip)
    check('pseudonymize.no_input_ipv4_in_export', not leaked, 'IP not pseudonymized=%d' % len(leaked))
    same_counts = all(len(run3.tables[n]) == len(t[n]) for n in TABLE_COLUMNS)
    check('pseudonymize.counts_unchanged', same_counts, '')
    f1 = collections.Counter((f['device_id'], f['check'], f['severity']) for f in t['finding_items'])
    f3 = collections.Counter((f['device_id'], f['check'], f['severity']) for f in run3.tables['finding_items'])
    check('pseudonymize.findings_unchanged', f1 == f3, '')
    pmap = {}
    for line in o3.get('local_only/pseudonym_map.csv', '').lstrip('﻿').splitlines()[1:]:
        if ',' in line:
            ip, tok = line.split(',', 1)
            pmap[ip] = tok
    for group in exp['pseudonymize_run']['same_slash24_same_token']:
        toks = [pmap.get(ip, '') for ip in group]
        ok = all(toks) and len(set(x.split('.')[0] for x in toks)) == 1
        check('pseudonymize.same_slash24.%s' % group[0], ok, '')
    check('pseudonymize.map_only_local', not any('pseudonym' in k for k in o3 if k.startswith('export')) and
          'local_only/pseudonym_map.csv' in o3 and 'local_only/pseudonym_key.txt' in o3, '')
    return results


def run_selftest(samples_dir):
    """--selftest: imprime PASS/FAIL por aserción; código 0 solo si todo pasa."""
    if not os.path.isdir(fs_path(samples_dir)):
        raise FatalError('The --samples folder does not exist.')
    work = tempfile.mkdtemp(prefix='netcap_selftest_')
    try:
        results = selftest_assertions(samples_dir, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    failed = 0
    for name, ok, detail in results:
        if ok:
            print('PASS %s' % name)
        else:
            failed += 1
            print('FAIL %s%s' % (name, (' - ' + detail) if detail else ''))
    print('')
    print('Resultado: %d aserciones, %d PASS, %d FAIL' % (len(results), len(results) - failed, failed))
    return 0 if failed == 0 else 1
