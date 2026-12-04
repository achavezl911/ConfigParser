# -*- coding: utf-8 -*-
"""Topología, matriz de segmentación, desfase de reloj, ciclo de vida y grafo OSPF"""

import collections
import csv
import os
import re

from .constantes import FatalError
from .util import dot_id, fs_path, host_key, si_no, to_int
from .ipv4 import is_ipv4
from .modelo import expand_iface, iface_key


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


def build_topology(run, devices):
    """Resuelve vecinos contra equipos capturados (hostname, router-id, IP de interfaz o de gestión)."""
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

    edges = collections.OrderedDict()
    unresolved = collections.OrderedDict()
    for dev in devices:
        did = dev.device_id
        for nb in dev.neighbors:
            proto = nb['protocol']
            if proto in ('hsrp', 'vrrp', 'vpc', 'vlt'):
                continue  # grupos de redundancia y pares de chasis: no son adyacencias resolubles por nombre/IP
            if proto in ('cdp', 'lldp', 'ubnt', 'mndp'):
                cands = [host_key(nb['remote_name'] or nb['neighbor_id']), nb['neighbor_ip']]
                ident = host_key(nb['remote_name'] or nb['neighbor_id']) or nb['neighbor_ip']
            elif proto == 'bgp':
                cands = [nb['neighbor_ip'], nb['neighbor_id']]
                ident = nb['neighbor_ip'] or nb['neighbor_id']
            else:
                cands = [nb['neighbor_id'], nb['neighbor_ip']]
                ident = nb['neighbor_id'] or nb['neighbor_ip']
            target = None
            for c in cands:
                if c:
                    t = lookup(c)
                    if t and t != did:
                        target = t
                        break
            if target:
                pair = tuple(sorted((did, target)))
                e = edges.setdefault(pair, {'via': set(), 'ifaces': collections.defaultdict(set), 'refs': []})
                e['via'].add(proto)
                if nb['local_interface']:
                    # nombre completo de la interfaz local (Gi1/0/46 -> GigabitEthernet1/0/46)
                    e['ifaces'][did].add(_topo_ifname(dev, nb['local_interface']))
                if nb['remote_interface']:
                    e['ifaces'][target].add(_topo_ifname(by_id.get(target), nb['remote_interface']))
                e['refs'].append(nb['ref'])
            else:
                key = 'UNRESOLVED:%s:%s' % (proto, ident)
                u = unresolved.setdefault(key, {'seen_by': set(), 'ifaces': set(), 'remote': set(), 'proto': proto,
                                                'refs': []})
                u['seen_by'].add(did)
                u['refs'].append(nb['ref'])
                if nb['local_interface']:
                    u['ifaces'].add('%s:%s' % (did, _topo_ifname(dev, nb['local_interface'])))
                if nb['remote_interface']:
                    u['remote'].add(_topo_ifname(None, nb['remote_interface']))
    rows = []
    for (a, b), e in edges.items():
        rows.append({'a_device': a, 'a_interface': ';'.join(sorted(e['ifaces'][a])), 'b_device': b,
                     'b_interface': ';'.join(sorted(e['ifaces'][b])), 'via': ';'.join(sorted(e['via'])),
                     'resolved': 'si', 'source_ref': ';'.join(sorted(set(e['refs']))[:6])})
    for key, u in unresolved.items():
        rows.append({'a_device': ';'.join(sorted(u['seen_by'])), 'a_interface': ';'.join(sorted(u['ifaces'])),
                     'b_device': key, 'b_interface': ';'.join(sorted(u['remote'])), 'via': u['proto'],
                     'resolved': 'no', 'source_ref': ';'.join(sorted(set(u['refs']))[:6])})
    rows.sort(key=lambda r: (r['resolved'] != 'si', r['a_device'], r['b_device']))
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
            action = _action_label(v['action'])
            svcs = ['%s/%s' % (p, lo if lo == hi else '%d-%d' % (lo, hi)) for p, lo, hi in v['services']] or ['any']
            szones = v['src_zones'] or sorted(set(a.src_if for a in v['aces'] if a.src_if)) or ['any']
            dzones = v['dst_zones'] or sorted(set(a.dst_if for a in v['aces'] if a.dst_if)) or ['any']
            sdoms = sorted(v['src_domains'])
            ddoms = sorted(v['dst_domains'])
            if v['category'] == 'default':
                szones = dzones = sdoms = ddoms = ['any']
            hits = v['hits_acl'] if v['hits_acl'] is not None else v['hits_policy']
            label = '%s:%s' % (dev.device_id, v['name'] or v['object'])
            if hits is not None:
                label += ' (aciertos=%s)' % hits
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
        add('zone', r['src_zone'] or '(sin zona)', r['dst_zone'] or '(sin zona)', 'observed', r['action'], label, [svc],
            r['connections'])
        add('domain', r['src_domain'], r['dst_domain'], 'observed', r['action'], label, [svc], r['connections'])
    rows = []
    for (level, src, dst, basis, action), e in acc.items():
        rows.append({'level': level, 'src': src, 'dst': dst, 'basis': basis, 'action': action,
                     'rules': ';'.join(sorted(e['rules'])), 'services': ';'.join(sorted(e['services'])),
                     'hits_or_connections': e['amount']})
    rows.sort(key=lambda r: (r['level'] != 'zone', r['basis'], r['src'], r['dst'], r['action']))
    return rows


MG11 = ('MG-11', ('Reloj del equipo desfasado o sin sincronización NTP', 'sincronizar la hora con NTP', 'presencia'))


def clock_offsets(run, devices):
    """Desfase del reloj de cada equipo (devices.csv: clock, clock_offset_s). La referencia es la hora UTC que la
    herramienta de captura anotó justo después de 'show clock'; si no hay, la hora de la corrida."""
    run_time = run.started.replace(tzinfo=None)
    for dev in devices:
        c = dev.facts.get('clock_info')
        if not c:
            continue
        dev.facts['clock'] = c['raw']
        if c['utc'] is not None:
            dev.facts['clock_dt_utc'] = c['utc']
            cr = dev.facts.get('clock_ref_utc')
            ref_time = cr['utc'] if cr else run_time
            dev.facts['clock_offset_ref'] = 'captura' if cr else 'corrida'
            dev.facts['clock_offset_s'] = int((c['utc'] - ref_time).total_seconds())


# --- Ciclo de vida provisto por el usuario -----------------------------------------------

def load_lifecycle(path):
    """CSV del usuario: tipo (modelo|version), valor, fin_venta, fin_soporte[, nota]. Sin fechas en el código."""
    if not path:
        return []
    if not os.path.isfile(fs_path(path)):
        raise FatalError('No existe --lifecycle.')
    rows = []
    with open(fs_path(path), 'r', encoding='utf-8-sig', newline='') as fh:
        for r in csv.DictReader(fh):
            r = dict((k.strip().lower(), (v or '').strip()) for k, v in r.items() if k)
            tipo = r.get('tipo') or r.get('type') or ''
            valor = r.get('valor') or r.get('value') or r.get('match') or ''
            if not valor:
                continue
            rows.append({'tipo': 'version' if tipo.lower().startswith('ver') else 'modelo', 'valor': valor,
                         'fin_venta': r.get('fin_venta') or r.get('end_of_sale') or '',
                         'fin_soporte': r.get('fin_soporte') or r.get('end_of_support') or '',
                         'nota': r.get('nota') or r.get('note') or ''})
    return rows


def annotate_lifecycle(run, devices):
    rows = run.lifecycle
    if not rows:
        return
    today = run.started.date().isoformat()
    for dev in devices:
        notes = []
        for r in rows:
            target = dev.model if r['tipo'] == 'modelo' else dev.sw_version
            if target and (target.lower() == r['valor'].lower() or target.lower().startswith(r['valor'].lower())):
                txt = '%s %s: fin de venta %s, fin de soporte %s' % (r['tipo'], r['valor'], r['fin_venta'] or '?',
                                                                     r['fin_soporte'] or '?')
                if r['fin_soporte'] and r['fin_soporte'] < today:
                    txt += ' (sin soporte a la fecha de la corrida)'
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


def ospf_router_rows(run, devices):
    """Routers vistos en la LSDB: áreas, ABR/ASBR, enlaces y externas agrupadas por router anunciante."""
    info = collections.OrderedDict()

    def rec(rid):
        return info.setdefault(rid, {'router_id': rid, 'areas': set(), 'abr': False, 'asbr': False, 'links': 0,
                                     'externals': 0, 'tags': collections.Counter(), 'devices': set(), 'ref': ''})
    for dev in devices:
        for r in dev.lsdb_router:
            x = rec(r['adv_router'] or r['lsa_id'])
            x['areas'].add(r['area'])
            x['links'] += 1
            x['devices'].add(dev.device_id)
            x['ref'] = x['ref'] or r.get('ref', '')
        for r in dev.lsdb_external:
            x = rec(r['adv_router'])
            x['asbr'] = True
            x['externals'] += 1
            x['devices'].add(dev.device_id)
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
        tag = ' (ABR)' if r['abr'] == 'si' else ''
        tag += ' (ASBR)' if r['asbr'] == 'si' else ''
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
            net = 'red ' + r['link_id']
            if net not in seen_nodes:
                seen_nodes.add(net)
                lines.append('  %s [shape=ellipse, label=%s];' % (dot_id(net), dot_id('tránsito\\nDR ' + r['link_id'])))
            k = (a, net)
            if k not in seen_edges:
                seen_edges.add(k)
                lines.append('  %s -- %s [label=%s];' % (dot_id(a), dot_id(net), dot_id(str(r['metric']))))
    lines.append('}')
    return '\n'.join(lines) + '\n'
