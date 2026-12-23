# -*- coding: utf-8 -*-
"""Políticas ACP del FMC (PDF) dentro de las verificaciones"""

import collections
import re

from ..constantes import INFERRED_SOURCE, UNKNOWN_DOMAIN
from ..util import host_key
from ..seudonimizacion import Pseudonymizer
from ..modelo import DeviceData, determine_platform
from ..dominios import domain_heuristic
from .vistas import (ACE_EXPANSION_CAP, ANY, FULL_PORTS, NAce, _new_view, ace_covers, build_asa_views,
                     build_ftd_views, build_pf_views)


# =============================================================================
# 1.4.0 (ConfigParser 1.1.0): POLÍTICAS ACP DEL FMC (PDF) EN LAS VERIFICACIONES
# =============================================================================
# Cada política que llega en un PDF "Access Control Policy Report" se evalúa una vez, en un equipo virtual
# acp-<política> (plataforma cisco_fmc_acp), con las mismas verificaciones de firewall que show
# access-control-config (docs/ARQUITECTURA.md §13, D11-D19). El manejador externo entrega la política normalizada
# (motor/acp_politica.py) con politicas(carga); sin manejadores con politicas(), nada de esto se ejecuta.

ACP_PLATFORM = 'cisco_fmc_acp'
ACP_PLATFORM_SOURCE = 'PDF ACP'
ACP_DISABLED_NOTE = 'rule marked as disabled in its name'
ACP_NA_REASON = 'not applicable: virtual device of an ACP policy (PDF); no platform data'
ACP_NA_FLOWS = ('not applicable: virtual device of an ACP policy (PDF); events are evaluated on its target '
                'devices')
# 1.8.0 (R-08): condiciones con las que «cualquier puerto» no es cualquier servicio
ACP_SERVICE_CONDITIONS = ('Applications', 'Application Filters', 'URLs', 'Time Range')
# 1.4.0: estado de evaluación de cada PDF ACP (run.acp_status y la fila del archivo); cli.py y html.py cuentan por el
# comienzo (ACP_EVALUATED_PREFIX, ACP_REPLACED_PREFIX)
ACP_NOT_EVALUATED_ERROR = 'not evaluated: ERROR validation'
ACP_REPLACED = 'replaced by %s'
ACP_CLI_WINS = 'not evaluated: the CLI of %s has the same policy (show access-control-config)'
ACP_EVALUATED = 'evaluated as %s'
ACP_EVALUATED_PREFIX = ACP_EVALUATED.split('%')[0]
ACP_REPLACED_PREFIX = ACP_REPLACED.split('%')[0]


def acp_ref(par):
    """(archivo, página) -> 'archivo.pdf:p.N' (en las referencias del PDF la "línea" es la página)."""
    archivo, pagina = par
    return '%s:p.%s' % (archivo, pagina) if pagina not in (None, '') else archivo


def _acp_note(info, text):
    if not info.message:
        info.message = text[:1].upper() + text[1:]
    elif info.message.rstrip().endswith('.'):
        info.message = '%s %s%s.' % (info.message.rstrip(), text[:1].upper(), text[1:])
    else:
        info.message = '%s; %s' % (info.message, text)


def _acp_device_id(run, politica, taken):
    """acp-<política> en minúsculas; con seudonimización, la política ya seudonimizada (un nombre de archivo de
    export/ nunca lleva una IPv4 real)."""
    name = politica or 'unnamed'
    key = getattr(run, 'pseudo_key', None)
    if key is not None:
        name = Pseudonymizer(key).apply(name)
    base = 'acp-' + (re.sub(r'[^a-z0-9._-]+', '-', name.lower()).strip('-.') or 'unnamed')
    did, n = base, 1
    while did in taken:
        n += 1
        did = '%s-%d' % (base, n)
    return did


def _acp_cli_device(run, pol):
    """D13: FTD capturado (cisco_ftd) cuyo hostname coincide con un destino de la política y que trae show
    access-control-config de la misma política. Devuelve su device_id o ''."""
    dests = set(host_key(d) for d in pol['destinos'] if d)
    name = (pol['politica'] or '').strip().lower()
    if not name or not dests:
        return ''
    for did in sorted(run.registry):
        dev = run.registry[did]
        if getattr(dev, 'acp', None) is not None or not dev.acc:
            continue
        if determine_platform(dev) != 'cisco_ftd':
            continue
        if (dev.acc.get('policy') or '').strip().lower() != name:
            continue
        names = set([did, host_key(run.display_names.get(did, '')), host_key(dev.facts.get('config_hostname', ''))])
        if names & dests:
            return did
    return ''


def register_acp_policies(run):
    """D12 y D13 sobre las cargas de los manejadores con politicas(); registra un equipo virtual por política
    evaluada. Se llama después de procesar todos los archivos y antes de finalize_device."""
    run.acp_status = []
    cands = []
    for e in run.external:
        fn = getattr(e['handler'], 'politicas', None)
        if fn is None:
            continue
        pol = fn(e['carga'])
        if pol is None:
            e['evaluacion'] = ACP_NOT_EVALUATED_ERROR
            _acp_note(e['info'], 'policy not evaluated (ERROR validation)')
            run.acp_status.append((e['info'].name, '', ACP_NOT_EVALUATED_ERROR))
            continue
        cands.append((e, pol))
    groups = collections.OrderedDict()
    for e, pol in sorted(cands, key=lambda x: x[0]['info'].name):
        groups.setdefault(((pol['politica'] or '').lower(), (pol['dominio'] or '').lower()), []).append((e, pol))
    taken = set(run.registry)
    for _k, items in groups.items():
        # clave_version (de acp_politica): Last Modified, si no la fecha de creación del PDF; empate: archivo
        ranked = sorted(items, key=lambda x: x[1]['clave_version'])
        win_e, win = ranked[-1]
        basis = win['base_version']
        for e, pol in ranked[:-1]:
            e['evaluacion'] = ACP_REPLACED % win_e['info'].name
            _acp_note(e['info'], 'policy not evaluated: replaced by %s (newer according to %s)'
                      % (win_e['info'].name, basis))
            run.acp_status.append((e['info'].name, pol['politica'], ACP_REPLACED % win_e['info'].name))
        cli = _acp_cli_device(run, win)
        if cli:
            msg = ACP_CLI_WINS % cli
            win_e['evaluacion'] = msg
            _acp_note(win_e['info'], 'policy not evaluated: the CLI of %s has the same policy (show '
                      'access-control-config); the CLI wins' % cli)
            run.acp_status.append((win_e['info'].name, win['politica'], msg))
            continue
        dev = DeviceData()
        dev.device_id = _acp_device_id(run, win['politica'], taken)
        taken.add(dev.device_id)
        dev.acp = win
        dev.source_files.add(win_e['info'].name)
        dev.facts['hostname_source'] = 'PDF ACP (Name)'
        dev.facts['platform_source'] = ACP_PLATFORM_SOURCE
        dev.facts['platform_validated'] = 'yes'
        dev.facts['manager'] = {'host': 'FMC', 'version': '', 'registration': ''}
        for o in win['objetos']:
            dev.objects.append({'kind': o['kind'], 'name': o['name'], 'members': o['members'],
                                'ref': acp_ref((win['archivo'], o['pagina']))})
        run.registry[dev.device_id] = dev
        run.display_names[dev.device_id] = win['politica']
        win_e['info'].devices.add(dev.device_id)
        win_e['evaluacion'] = ACP_EVALUATED % dev.device_id
        _acp_note(win_e['info'], 'policy evaluated as the virtual device %s' % dev.device_id)
        run.acp_status.append((win_e['info'].name, win['politica'], ACP_EVALUATED % dev.device_id))


def finalize_acp_device(run, dev):
    """Campos de devices.csv del equipo virtual de una política ACP."""
    dev.platform = ACP_PLATFORM
    dev.hostname = dev.acp['politica']
    dev.model = ''
    dev.sw_version = ''
    dev.lina_version = ''
    dev.serials = []
    dev.config_complete = False


def _acp_zone_domains(run, dev, zone):
    """Dominio de una zona del PDF: mapa del equipo virtual, de cada destino y '*'; luego heurística (INFERIDO).
    Devuelve (dominios, fuente); dominios vacío si la zona no resuelve."""
    z = zone.lower()
    rows = run.resolver.zones
    for dom_dev, nm, dom in rows:
        if dom_dev == dev.device_id and nm == z:
            return {dom}, 'zones_map'
    dests = [host_key(d) for d in dev.acp['destinos']]
    found = set(dom for dom_dev, nm, dom in rows if dom_dev in dests and nm == z)
    if found:
        return found, 'zones_map'
    for dom_dev, nm, dom in rows:
        if dom_dev == '*' and nm == z:
            return {dom}, 'zones_map'
    dom = domain_heuristic(zone)
    if dom:
        return {dom}, INFERRED_SOURCE
    return set(), ''


def _acp_net_domains(run, conj):
    """Dominios de un conjunto de redes del PDF por networks_map (any y lo no resuelto: DESCONOCIDO)."""
    doms, srcs = set(), set()
    if conj.any or conj.unknown or not conj.elementos:
        doms.add(UNKNOWN_DOMAIN)
    for n in conj.elementos:
        d = run.resolver.by_ip(n)
        if d:
            doms.add(d)
            srcs.add('networks_map')
        else:
            doms.add(UNKNOWN_DOMAIN)
    return doms, srcs


def _acp_side_domains(run, dev, zonas, redes):
    doms, srcs = set(), set()
    if zonas.elementos and not zonas.any:
        by_net = False
        for z in zonas.elementos:
            d, s = _acp_zone_domains(run, dev, z)
            if d:
                doms |= d
                srcs.add(s)
            else:
                by_net = True
        if zonas.unknown:
            by_net = True
        if by_net:
            d, s = _acp_net_domains(run, redes)
            doms |= d
            srcs |= s
    else:
        doms, srcs = _acp_net_domains(run, redes)
    return doms, srcs


def _acp_services(dports, sports):
    """[(proto, sport, dport, icmp_type)] de los puertos de una regla; 'unknown' si algo no se resolvió."""
    out = []
    if dports.unknown or sports.unknown:
        out.append('unknown')
    d = [] if dports.any else dports.elementos
    s = [] if sports.any else sports.elementos

    def icmp(p):
        return '' if (p[1], p[2]) == FULL_PORTS else str(p[1])

    if dports.any and sports.any:
        out.append((None, FULL_PORTS, FULL_PORTS, ''))
    elif dports.any:
        for p in s:
            out.append((p[0], (p[1], p[2]) if p[0] in ('tcp', 'udp') else FULL_PORTS, FULL_PORTS, ''))
    elif sports.any:
        for p in d:
            if p[0] in ('icmp', 'icmp6'):
                out.append((p[0], FULL_PORTS, FULL_PORTS, icmp(p)))
            else:
                out.append((p[0], FULL_PORTS, (p[1], p[2]) if p[0] in ('tcp', 'udp') else FULL_PORTS, ''))
    else:
        for q in s:
            for p in d:
                if p[0] == q[0]:
                    out.append((p[0], (q[1], q[2]), (p[1], p[2]), ''))
        if not any(x != 'unknown' for x in out):
            out.append('unknown')
    return out


def build_acp_views(run, dev):
    """Vistas de las reglas de una política ACP del PDF (D11-D16), reutilizando _new_view, NAce y los dominios."""
    pol = dev.acp
    views = []
    index = 0
    for r in pol['reglas']:
        num = r['numero']
        obj = str(num) if num is not None else r['nombre']
        v = _new_view(dev, obj, r['nombre'], 'user', r['accion'], acp_ref(r['referencia']))
        v['acp'] = r
        v['rule_id'] = obj
        v['policy'] = pol['politica']
        v['section'] = r['seccion']
        v['order'] = num if num is not None else len(views) + 1
        v['src_zones'] = list(r['zonas_origen'].elementos)
        v['dst_zones'] = list(r['zonas_destino'].elementos)
        v['logging'] = dict(r['registro'])
        v['ips_policy'] = r['politica_intrusion']
        v['is_permit'] = r['tipo_accion'] == 'permit'
        sd, ss = _acp_side_domains(run, dev, r['zonas_origen'], r['redes_origen'])
        dd, ds = _acp_side_domains(run, dev, r['zonas_destino'], r['redes_destino'])
        v['src_domains'], v['dst_domains'], v['domain_sources'] = sd, dd, ss | ds
        # 1.8.0 (R-08): any en zona y red incluye todos los dominios (solo para FW-13 y FW-14); lo no resuelto, ninguno
        for side, doms, zonas, redes in (('src', sd, r['zonas_origen'], r['redes_origen']),
                                         ('dst', dd, r['zonas_destino'], r['redes_destino'])):
            if zonas.any and redes.any:
                v['any_sides'].add(side)
            elif UNKNOWN_DOMAIN in doms and any(c.unknown or not (c.any or c.elementos) for c in (zonas, redes)):
                v['unread_sides'].add(side)
        svcs = []
        for p in ([] if r['puertos_destino'].any else r['puertos_destino'].elementos):
            if p[0] in ('tcp', 'udp') and (p[1], p[2]) != FULL_PORTS:
                svcs.append((p[0], p[1], p[2]))
        v['services'] = sorted(set(svcs))
        v['any_any_ip'] = (v['is_permit'] and r['redes_origen'].es_any() and r['redes_destino'].es_any() and
                           r['puertos_origen'].es_any() and r['puertos_destino'].es_any() and not r['capa7'])
        # 1.8.0 (R-08): una regla filtrada por aplicación, URL u horario no dice con el puerto qué deja pasar
        dports, sports = r['puertos_destino'], r['puertos_origen']
        tcp = sports.any or any(p[0] == 'tcp' for p in sports.elementos)
        full = dports.any and tcp or any(p[0] == 'tcp' and (p[1], p[2]) == FULL_PORTS for p in dports.elementos)
        v['any_service'] = bool(full and not sports.unknown and not set(r['capa7']) & set(ACP_SERVICE_CONDITIONS))
        v['service_doubt'] = not v['any_service'] and bool(full or dports.unknown or sports.unknown)
        v['acp_cap'] = False
        if not r['disable']:
            szs = [z.lower() for z in r['zonas_origen'].elementos] if not r['zonas_origen'].any else ['']
            dzs = [z.lower() for z in r['zonas_destino'].elementos] if not r['zonas_destino'].any else ['']
            if r['zonas_origen'].unknown:
                szs.append('unknown')
            if r['zonas_destino'].unknown:
                dzs.append('unknown')

            def addrs(c):
                out = [ANY] if c.any else list(c.elementos)
                if c.unknown:
                    out.append('unknown')
                return out

            srcs, dsts = addrs(r['redes_origen']), addrs(r['redes_destino'])
            services = _acp_services(r['puertos_destino'], r['puertos_origen'])
            total = len(szs) * len(dzs) * len(srcs) * len(dsts) * len(services)
            if total > ACE_EXPANSION_CAP:
                v['acp_cap'] = True
            else:
                action = {'permit': 'permit', 'deny': 'deny'}.get(r['tipo_accion'], r['tipo_accion'])
                cond = bool(r['capa7']) or r['tipo_accion'] != 'permit' and r['tipo_accion'] != 'deny'
                for sz in szs:
                    for dz in dzs:
                        for sa in srcs:
                            for da in dsts:
                                for svc in services:
                                    index += 1
                                    a = NAce(dev, {}, obj, index)
                                    a.src_if, a.dst_if, a.src, a.dst = sz, dz, sa, da
                                    a.action, a.permit, a.conditional = action, action == 'permit', cond
                                    unknown = 'unknown' in (sz, dz, sa, da) or svc == 'unknown'
                                    if unknown:
                                        a.proto = 'unknown'   # lo no resuelto nunca cubre ni es cubierto (D15)
                                    else:
                                        a.proto, a.sport, a.dport, a.icmp_type = svc
                                    v['aces'].append(a)
        views.append(v)
    return views


def acp_policy_row(v):
    """Fila de policy_rules de una regla del PDF: valores originales unidos con '; ', sin contadores (hits_*
    vacíos) y source_ref = archivo.pdf:p.N."""
    r = v['acp']
    o = r['originales']
    lg = v['logging'] or {}
    return {'device_id': v['device_id'], 'policy': v['policy'], 'section': v['section'], 'order': v['order'],
            'rule_id': v['rule_id'], 'rule_name': v['name'], 'category': v['category'], 'action': v['action'],
            'src_zones': o.get('Source Zones', '') or 'any', 'dst_zones': o.get('Destination Zones', '') or 'any',
            'src_domains': sorted(v['src_domains']), 'dst_domains': sorted(v['dst_domains']),
            'src_networks': o.get('Source Networks', '') or 'any',
            'dst_networks': o.get('Destination Networks', '') or 'any',
            'dst_ports': o.get('Destination Ports', '') or 'any',
            'log_dc': lg.get('dc', ''), 'log_begin': lg.get('begin', ''), 'log_end': lg.get('end', ''),
            'ips_policy': v['ips_policy'], 'hits_acl': None, 'hits_policy': None, 'shadowed_by': v['shadowed_by'],
            'source_ref': v['ref']}


def acp_check_reason(dev, views, check):
    """Motivo de cobertura del equipo virtual (D14: cuántas reglas "(disable)"; el PDF no trae el estado)."""
    n = len(views)
    dis = sum(1 for v in views if v['acp']['disable'])
    base = 'evaluated from the PDF (%d %s' % (n, 'rule' if n == 1 else 'rules')   # TX-29
    if dis:
        base += '; %d marked "(disable)" in their name, evaluated with informational severity: the PDF does not ' \
                'show whether the rule is enabled' % dis
    if check == 'FW-03':
        cap = sum(1 for v in views if v.get('acp_cap'))
        if dis:
            base += '; the ones marked "(disable)" are not considered for shadowing'
        if cap:
            base += '; %d left out for exceeding %d zone, network and service combinations' % (cap, ACE_EXPANSION_CAP)
    return base + ')'


def build_rule_views(run, dev):
    if dev.platform == ACP_PLATFORM:
        return build_acp_views(run, dev)
    if dev.platform == 'cisco_ftd':
        return build_ftd_views(run, dev)
    if dev.platform == 'cisco_asa':
        return build_asa_views(run, dev)
    if dev.platform == 'pfsense':
        return build_pf_views(run, dev)
    return []


def compute_shadowing(views):
    """FW-03: una regla de usuario cuyas ACE efectivas están todas cubiertas por ACE anteriores de otra regla."""
    all_aces = []
    for v in views:
        for a in v['aces']:
            all_aces.append((a.index, a, v))
    all_aces.sort(key=lambda x: x[0])
    for v in views:
        if v['category'] != 'user' or not v['aces']:
            continue
        coverers = []
        ok = True
        for a in v['aces']:
            found = None
            for idx, b, bv in all_aces:
                if idx >= a.index:
                    break
                if bv is v or bv.get('acl') != v.get('acl'):
                    continue
                if ace_covers(b, a):
                    found = bv
                    break
            if found is None:
                ok = False
                break
            coverers.append(found)
        if ok and coverers:
            names = []
            same = True
            for c in coverers:
                if c['object'] not in names:
                    names.append(c['object'])
                if c['is_permit'] != v['is_permit']:
                    same = False
            v['shadowed_by'] = names
            v['shadow_kind'] = 'redundant' if same else 'conflicting'
