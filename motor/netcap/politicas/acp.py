# -*- coding: utf-8 -*-
"""Políticas ACP del FMC (PDF) dentro de las verificaciones"""

import collections
import re

from ..constantes import INFERRED_SOURCE, UNKNOWN_DOMAIN
from ..util import _unique, host_name, same_host
from ..seudonimizacion import Pseudonymizer
from ..modelo import DeviceData, determine_platform
from ..dominios import domain_heuristic
from .vistas import (ANY, FULL_PORTS, PORTED, UNREAD, NAce, _new_view, ace_covers, build_asa_views, build_ftd_views,
                     build_pf_views, combine, join_services, passes_on)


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
# 1.4.0: estado de evaluación de cada PDF ACP (run.acp_status y la fila del archivo); cli.py y html.py cuentan por el
# comienzo (ACP_EVALUATED_PREFIX, ACP_REPLACED_PREFIX)
ACP_NOT_EVALUATED_ERROR = 'not evaluated: ERROR validation'
ACP_REPLACED = 'replaced by %s'
ACP_CLI_WINS = 'not evaluated: the CLI of %s has the same policy (show access-control-config)'
ACP_EVALUATED = 'evaluated as %s'
ACP_EVALUATED_PREFIX = ACP_EVALUATED.split('%')[0]
ACP_REPLACED_PREFIX = ACP_REPLACED.split('%')[0]
# 1.8.0 (§21.7): las condiciones del PDF que también deciden el puerto; sin él, la regla puede dejar pasar cualquiera
ACP_SERVICE_FIELDS = frozenset(('Applications', 'Application Filters', 'URLs'))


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
    dests = set(run.equipo_de(d) for d in pol['destinos'] if d)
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
        if did in dests:
            return did
    return ''


def register_acp_policies(run):
    """D12 y D13 sobre las cargas de los manejadores con politicas(); registra un equipo virtual por política
    evaluada. Se llama después de procesar todos los archivos y antes de finalize_device."""
    run.acp_status = []
    cands = []
    for e in run.external:   # lo que el manejador tapó por su lugar se busca también en el resto del paquete, como en una captura
        for valor, pagina in getattr(e['handler'], 'claves', lambda carga: ())(e['carga']):
            run.note_secret(valor, 'candidate', e['info'].name, pagina, strict=True)
        for valor, pagina in getattr(e['handler'], 'lejanas', lambda carga: ())(e['carga']):
            run.nota_lejano(valor, e['info'].name, pagina)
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
            tie = pol['clave_version'][0] and pol['clave_version'][0] == win['clave_version'][0]
            _acp_note(e['info'], 'policy not evaluated: replaced by %s (%s)' % (
                win_e['info'].name, 'same %s; the last file name is used' % basis if tie else 'newer according to %s' % basis))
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
    dests = [host_name(d) for d in dev.acp['destinos'] if d]
    mine = set(short for _full, short, _name, _dom, raw in run.resolver.rows
               if short != '*' and any(same_host(host_name(raw), n) for n in dests))
    found = set(dom for dom_dev, nm, dom in rows if dom_dev in mine and nm == z)
    if found:
        return found, 'zones_map'
    for dom_dev, nm, dom in rows:
        if dom_dev == '*' and nm == z:
            return {dom}, 'zones_map'
    dom = domain_heuristic(zone)
    if dom:
        return {dom}, INFERRED_SOURCE
    return set(), ''


def _acp_any(conj):
    """True si el conjunto de redes es any; 0.0.0.0/0 (el objeto any-ipv4) también lo es (1.8.0)."""
    return conj.es_any() or any(not n.prefixlen for n in conj.elementos)


def _acp_net_domains(run, conj, zoned, widest):
    """Dominios de un conjunto de redes del PDF por networks_map: any son todos los que nombran los mapas, y lo no resuelto
    solo cuenta en la lectura máxima o si no hay nada más. Con una zona sin dominio (zoned), any no se sabe."""
    doms, srcs = set(), set()
    if _acp_any(conj) or (widest and conj.unknown):
        named = set() if zoned else run.resolver.named_domains()
        return named or {UNKNOWN_DOMAIN}, {'networks_map'} if named else set()
    for n in conj.elementos:
        found = run.resolver.domains_of(n)
        doms |= set(found)
        srcs |= set(found.values()) - {''}
    return doms or {UNKNOWN_DOMAIN}, srcs


def _acp_side_domains(run, dev, zonas, redes, widest=False):
    doms, srcs = set(), set()
    if zonas.any:
        return _acp_net_domains(run, redes, False, widest)
    by_net = bool(zonas.unknown) or not zonas.elementos
    for z in zonas.elementos:
        d, s = _acp_zone_domains(run, dev, z)
        if d:
            doms |= d
            srcs.add(s)
        else:
            by_net = True
    if by_net:
        d, s = _acp_net_domains(run, redes, not (widest and zonas.unknown), widest)
        doms |= d
        srcs |= s
    return doms, srcs


def _acp_services(dports, sports):
    """Servicios de los puertos de una regla (join_services); 'unknown' si algo no se resolvió."""
    def ports(c):
        return None if c.any else [(p[0], (p[1], p[2])) for p in c.elementos] + ([UNREAD] if c.unknown else [])
    return join_services(ports(dports), ports(sports))


def acp_unknown_service(r):
    """True si la regla trae un campo que no se conoce y que podría decir qué servicio pasa; uno de un lado ('Source …') dice
    quién."""
    return any(not f.startswith(('Source ', 'Destination ')) for f in r.get('desconocidos', ()))


def _acp_wide_services(r, services):
    """Servicios de una regla en la lectura máxima: todos los puertos si alguno no se resolvió, o si una aplicación o una URL
    decide el puerto y la regla no lo nombra."""
    dports, sports = r['puertos_destino'], r['puertos_origen']
    protos = set(('tcp', 'udp')) if dports.unknown else set()
    if ACP_SERVICE_FIELDS & set(r['capa7']) or acp_unknown_service(r):
        if not dports.any:
            protos |= set(p[0] for p in dports.elementos if (p[1], p[2]) == FULL_PORTS)
        elif sports.any or sports.unknown:
            protos |= set(('tcp', 'udp'))
        else:
            protos |= set(p[0] for p in sports.elementos)
    return sorted(set(services) | set((p,) + FULL_PORTS for p in protos & set(('tcp', 'udp'))))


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
        svcs = []
        for p in ([] if r['puertos_destino'].any else r['puertos_destino'].elementos):
            if p[0] in ('tcp', 'udp') and (p[1], p[2]) != FULL_PORTS:
                svcs.append((p[0], p[1], p[2]))
        v['services'] = sorted(set(svcs))
        nets, ports = (r['redes_origen'], r['redes_destino']), (r['puertos_origen'], r['puertos_destino'])
        v['any_any_ip'] = (v['is_permit'] and all(_acp_any(c) for c in nets) and all(c.es_any() for c in ports) and
                           not r['capa7'])
        strange = bool(r['accion']) and r['tipo_accion'] not in ('permit', 'deny', 'monitor')   # podría ser un permiso
        v['strange'], v['shadow_doubt'] = strange, bool(r.get('desconocidos'))
        if r['capa7'] or strange or any(c.unknown for c in nets + ports + (r['zonas_origen'], r['zonas_destino'])):
            # 1.8.0: la lectura máxima, con lo no resuelto como cualquier cosa y sin condiciones
            v['wide'] = dict(
                v, services=_acp_wide_services(r, v['services']), is_permit=v['is_permit'] or strange,
                src_domains=_acp_side_domains(run, dev, r['zonas_origen'], nets[0], True)[0],
                dst_domains=_acp_side_domains(run, dev, r['zonas_destino'], nets[1], True)[0],
                any_any_ip=(v['is_permit'] or strange) and all(_acp_any(c) or c.unknown for c in nets) and
                all(c.es_any() or c.unknown for c in ports))
        if not r['disable'] and r['tipo_accion'] != 'monitor':   # Monitor solo registra: no permite, no bloquea y no tapa
            szs = [z.lower() for z in r['zonas_origen'].elementos] if not r['zonas_origen'].any else ['']
            dzs = [z.lower() for z in r['zonas_destino'].elementos] if not r['zonas_destino'].any else ['']
            if r['zonas_origen'].unknown:
                szs.append(UNREAD)
            if r['zonas_destino'].unknown:
                dzs.append(UNREAD)

            def addrs(c):
                return ([ANY] if _acp_any(c) else list(c.elementos)) + ([UNREAD] if c.unknown else [])

            combos, v['capped'] = combine(szs, dzs, addrs(nets[0]), addrs(nets[1]),
                                          _acp_services(r['puertos_destino'], r['puertos_origen']))
            action = {'permit': 'permit', 'deny': 'deny'}.get(r['tipo_accion'], r['tipo_accion'])
            base = NAce(dev, {'action': action}, obj, 0)
            base.conditional = bool(r['capa7']) or r['tipo_accion'] != 'permit' and r['tipo_accion'] != 'deny'
            base.strict = True   # lo no resuelto nunca cubre ni es cubierto (D15)
            for sz, dz, sa, da, svc in combos:
                index += 1
                v['aces'].append(base.but(src_if=sz, dst_if=dz, src=sa, dst=da, proto=svc[0], sport=svc[1], dport=svc[2],
                                          icmp_type=svc[3], index=index))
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
    base = 'evaluated from the PDF (%d %s' % (n, 'rule' if n == 1 else 'rules')
    if dis:
        base += '; %d marked "(disable)" in their name, evaluated with informational severity: the PDF does not ' \
                'show whether the rule is enabled' % dis
    if check == 'FW-03':
        if dis:
            base += '; the ones marked "(disable)" are not considered for shadowing'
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


# Un intervalo que contiene a todos y uno que cabe en todos, para lo que no se compara con números
EVERYTHING, NOTHING = (-1, 1 << 130), (1 << 130, -1)


def _addr_span(addr):
    """(primera, última) dirección en números, como la que tapa y como la tapada."""
    if isinstance(addr, str):
        return EVERYTHING, EVERYTHING if addr == ANY else NOTHING
    first = int(addr.network_address) + (1 << 32 if addr.version == 6 else 0)   # las IPv6, detrás de las IPv4
    return ((first, first + (1 << (addr.max_prefixlen - addr.prefixlen)) - 1),) * 2


def _port_span(ports, proto):
    """Lo mismo de un rango de puertos; una ACE de un protocolo sin puertos tapa a cualquiera."""
    if ports == UNREAD:
        return EVERYTHING, NOTHING
    return ports if proto in PORTED else EVERYTHING, ports


def _spans(a):
    """Origen, destino, puerto de origen y puerto de destino de una ACE en números: (como la que tapa, como la tapada). Si no
    caben los de la segunda en los de la primera, ace_covers dice que no con duda o sin ella."""
    pairs = (_addr_span(a.src), _addr_span(a.dst), _port_span(a.sport, a.proto), _port_span(a.dport, a.proto))
    return tuple(x for cover, _own in pairs for x in cover), tuple(x for _cover, own in pairs for x in own)


def _shadow_kind(v, found):
    """Qué le hacen a una regla las que la tapan. Una de prefiltro que pasa el tráfico no hace lo mismo que una que lo bloquea."""
    def effect(x):
        return 'passes on' if passes_on(x) else x['is_permit']
    if v.get('strange'):
        return 'action not recognized'
    return 'conflicting' if any(effect(c) != effect(v) for c in found) else 'redundant'


def compute_shadowing(views):
    """FW-03: una regla de usuario cuyas ACE efectivas están todas cubiertas por ACE anteriores de otra regla. 1.8.0: marca
    (shadow_doubt) las reglas con algo sin leer que podrían estar tapadas o tapar a otra; una que pasó del tope de
    combinaciones sí tapa a las demás, pero no se sabe si está tapada. Primero se comparan números (_spans) y solo si caben,
    las ACE: con miles de reglas, casi ninguna pasa."""
    groups = collections.OrderedDict()   # las ACE que pueden tapar, por ACL
    for v in views:
        groups.setdefault(v.get('acl'), []).extend((a.index, a, v) for a in v['aces'])
    before = {}
    for acl, group in groups.items():
        group.sort(key=lambda x: x[0])
        for access in (True, False):   # a una regla de acceso no la tapa una de prefiltro que le pasa el tráfico
            rows = [x for x in group if not x[1].conditional and not (access and passes_on(x[2]))]
            before[acl, access] = [_spans(a)[0] + (idx, a, v) for idx, a, v in rows]
    unread = set(v.get('acl') for v in views if any(a.unread() for a in v['aces']))

    def coverers(v, doubt=False):
        """La regla que cubre a cada ACE de v; None si a alguna no la cubre ninguna."""
        rows, out = before[v.get('acl'), v['section'] != 'prefilter'], []
        for a in v['aces']:
            (s0, s1, d0, d1, p0, p1, q0, q1), found = _spans(a)[1], None
            for bs0, bs1, bd0, bd1, bp0, bp1, bq0, bq1, idx, b, bv in rows:
                if idx >= a.index:
                    break
                if bd0 <= d0 and d1 <= bd1 and bs0 <= s0 and s1 <= bs1 and bq0 <= q0 and q1 <= bq1 and bp0 <= p0 and \
                        p1 <= bp1 and bv is not v and ace_covers(b, a, doubt):
                    found = bv
                    break
            if found is None:
                return None
            out.append(found)
        return out

    for v in views:
        if v['category'] != 'user' or not v['aces'] or v['capped']:
            continue
        found = coverers(v)
        if found:
            v['shadowed_by'] = _unique(c['object'] for c in found)
            v['shadow_kind'] = _shadow_kind(v, found)
        elif v.get('acl') in unread:
            found = coverers(v, True) or []
            blame = [x for x in found + [v] if x['category'] == 'user' and any(a.unread() for a in x['aces'])]
            for x in (blame or [v]) if found else []:
                x['shadow_doubt'] = True
