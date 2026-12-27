# -*- coding: utf-8 -*-
"""Integridad y consolidación por equipo (finalize_device)"""

import collections
import ipaddress
import re

from .util import _unique, host_key, ref, si_no
from .ipv4 import is_ipv4, make_net
from .firmas import familias_config, plataforma_config
from .fuentes import con_salida, version_capturada
from .modelo import _ref_inside, determine_platform, iface_key
from .copias import avisar_de_mas
from .parsers.comunes import expand_vlan_list
from .parsers.nat_cisco import reunir_nat, usar_config
from .parsers.cisco import route_code_norm
from .parsers.routeros import cierra_ros
from .politicas.vistas import NAce, ace_covers, literales, resolve_network_object, sin_resolver
from .politicas.acp import finalize_acp_device


def _one_line(v):
    """Ningún campo de CSV lleva saltos de línea: se normaliza a una línea y se recorta."""
    if '\n' in v or '\r' in v:
        return ' '.join(v.split())
    return v


def route_is_artifact(r):
    """Ruta conectada 0.0.0.0/len con len != 0 (interfaz WireGuard de EdgeOS sin dirección en esa familia)."""
    connected = r['protocol'] == 'connected' or route_code_norm(r['code'] or '') == 'C'
    return bool(connected and r['prefix'] == '0.0.0.0' and str(r['prefix_len']) not in ('', '0'))


def _vlan_key(v):
    try:
        return (0, int(v), '')
    except (TypeError, ValueError):
        return (1, 0, str(v))


def _merge_vlans(dev):
    """VLAN por fuente (show_vlan > rancid_header > config); la columna data_source lista todas las que la traen."""
    prio = ('show_vlan', 'rancid_header', 'config')
    by = collections.OrderedDict()
    for v in dev.vlans:
        v.setdefault('data_source', 'show_vlan')
        by.setdefault(str(v['vlan']), []).append(v)
    for v in dev.cfg.get('vlans_rancid', []):
        by.setdefault(str(v['vlan']), []).append(dict(v, data_source='rancid_header'))
    cfg_vlans = dev.cfg.get('vlans_cfg', [])
    if cfg_vlans:
        access = collections.defaultdict(list)
        trunk = collections.defaultdict(list)
        for rec in dev.ifaces.values():
            # Una SVI o una subinterfaz tiene VLAN (C-01), pero no es un puerto de ella
            if str(rec.get('vlan', '')).isdigit() and not re.search(r'^vlan ?\d|\.\d+$', rec['interface'], re.I):
                access[rec['vlan']].append(rec['interface'])
            ta = rec.get('trunk_allowed')
            if ta and ta not in ('all', 'none', 'except', 'remove'):
                for vid in expand_vlan_list(ta):
                    trunk[vid].append(rec['interface'])
        for v in cfg_vlans:
            ports = access.get(v['vlan'], []) + ['%s (trunk)' % x for x in trunk.get(v['vlan'], [])]
            by.setdefault(v['vlan'], []).append({'vlan': v['vlan'], 'name': v['name'], 'status': '',
                                                 'ports': ', '.join(ports), 'ref': v['ref'], 'data_source': 'config'})
    out = []
    for vid in sorted(by, key=_vlan_key):
        recs = sorted(by[vid], key=lambda x: prio.index(x['data_source']) if x['data_source'] in prio else 9)
        row = {'vlan': vid, 'data_source': ';'.join(_unique(r['data_source'] for r in recs)),
               'ref': recs[0].get('ref', '')}
        for k in ('name', 'status', 'ports'):
            row[k] = next((r.get(k) for r in recs if r.get(k)), '')
        row['name'] = row['name'] or next((r['description'] for r in recs if r.get('description')), '')   # Dell: no da el nombre
        out.append(row)
    dev.vlans = out


PC_PROTOCOL = {'active': 'LACP', 'passive': 'LACP', 'desirable': 'PAgP', 'auto': 'PAgP', 'on': 'static'}


def _config_port_channels(dev):
    """Sin show etherchannel summary: miembros y modo desde la configuración (estado desconocido)."""
    for pc in dev.port_channels:
        pc.setdefault('data_source', 'show')
    if dev.port_channels or not dev.cfg.get('channel_groups'):
        return
    groups = collections.OrderedDict()
    for e in dev.cfg['channel_groups']:
        groups.setdefault(e['group'], []).append(e)
    for gid, members in groups.items():
        po = None
        for rec in dev.ifaces.values():
            m = re.match(r'^(?:port-channel|po)(\d+)$', rec['interface'], re.I)
            if m and m.group(1) == gid:
                po = rec
                break
        modes = _unique(e['mode'] for e in members if e['mode'])
        dev.port_channels.append({'port_channel': po['interface'] if po else 'Port-channel%s' % gid,
                                  'protocol': ';'.join(_unique(PC_PROTOCOL.get(m, m) for m in modes)),
                                  'status': 'unknown', 'members': ';'.join(e['iface'] for e in members),
                                  'ref': (po['refs'][0] if po and po['refs'] else members[0]['ref']),
                                  'data_source': 'config'})


def _resolve_nat_text(dev, name):
    if not name or is_ipv4(name.split('/')[0]) or name in ('interface', 'any', 'any4'):
        return name
    nets = resolve_network_object(dev, name)
    if nets:
        return '%s (%s)' % (';'.join(nets[:4]) + (';...' if len(nets) > 4 else ''), name)
    return name


def _config_nat_rules(dev):
    """NAT de la configuración del ASA cuando no hay un show nat detail entero. Devuelve las reglas que solo enseñó el show."""
    for n in dev.nat:
        n.setdefault('data_source', 'runtime')
    if not usar_config(dev):
        return []
    textos = {}   # muchas reglas nombran el mismo grupo

    def texto(nombre):
        if nombre not in textos:
            textos[nombre] = _resolve_nat_text(dev, nombre)
        return textos[nombre]
    order = collections.Counter()
    reglas = []
    for e in dev.cfg['nat_config']:
        order[e['section']] += 1
        reglas.append({'section': e['section'], 'line': order[e['section']], 'type': e['type'],
                       'real_if': e['real_if'], 'mapped_if': e['mapped_if'], 'original': texto(e['original']),
                       'translated': texto(e['translated']), 'translate_hits': '', 'untranslate_hits': '',
                       'spec': e['value'], 'ref': e['ref'], 'dst_original': texto(e['dst_original']),
                       'dst_translated': texto(e['dst_translated']), 'service': e['service'],
                       'data_source': 'config', 'disabled': e['disabled'], 'one_way': e['one_way']})
    return reunir_nat(dev, reglas)


HA_SUFFIX_ROLE = {'pri': 'Primary', 'sec': 'Secondary'}
HA_SUFFIX_STATE = {'act': 'Active', 'stby': 'Standby'}


def _derive_ha(dev):
    """Rol y estado HA del ASA/FTD: show failover > sufijo del prompt (/pri/act) > failover lan unit (rol)."""
    for u in dev.units:
        if u.get('ha_role') or u.get('ha_state'):
            u.setdefault('ha_source', u.get('source', '') if u.get('source') == 'show failover' else 'output')
    if dev.platform not in ('cisco_asa', 'cisco_ftd'):
        return
    if any(u.get('ha_role') or u.get('ha_state') for u in dev.units):
        return
    role = state = ''
    role_src = state_src = ''
    for src, name in dev.hostnames:
        parts = name.lower().split('/')[1:]
        if src == 'prompt' and parts:
            role = HA_SUFFIX_ROLE.get(parts[0], '')
            state = HA_SUFFIX_STATE.get(parts[1], '') if len(parts) > 1 else ''
            if role:
                role_src = 'prompt (/%s)' % parts[0]
            if state:
                state_src = 'prompt (/%s)' % parts[1]
            if role or state:
                break
    fo = dev.facts.get('failover_history_state')
    if fo and not state:
        state, state_src = fo['state'], 'show failover history'
    if not role and dev.facts.get('failover_lan_unit'):
        role, role_src = dev.facts['failover_lan_unit'], 'config (failover lan unit)'
    if not role and not state:
        return
    if not dev.units:
        dev.units.append({'unit': 'this_host', 'model': dev.model, 'serial': '', 'ha_role': '', 'ha_state': '',
                          'source': 'HA', 'ref': dev.facts.get('failover_lan_unit_ref', '')})
    u = dev.units[0]
    u['ha_role'], u['ha_state'] = role, state
    u['ha_source'] = '; '.join(x for x in ('role: ' + role_src if role_src else '',
                                            'state: ' + state_src if state_src else '') if x)
    # C-16: una referencia por campo cuando salen de archivos distintos
    refs = {'serial': u.get('ref', '')}
    prompt_ref = dev.facts.get('ha_prompt_ref', '')
    for fld, src in (('ha_role', role_src), ('ha_state', state_src)):
        if src.startswith('prompt'):
            refs[fld] = prompt_ref
        elif src.startswith('config'):
            refs[fld] = dev.facts.get('failover_lan_unit_ref', '')
        elif src.startswith('show failover history'):
            refs[fld] = (dev.facts.get('failover_history_state') or {}).get('ref', '')
    files = set(r.rsplit(':', 1)[0] for r in refs.values() if r)
    if len(files) > 1:
        u['ref'] = '; '.join('%s=%s' % (k, v) for k, v in refs.items() if v)


def _drop_self_discovery(dev):
    """show ubnt discover lista al propio equipo: se descarta por hostname o por IP de una interfaz local."""
    names = set(host_key(x) for x in [dev.device_id, dev.hostname] + [h for _s, h in dev.hostnames] if x)
    names |= set(n.split('.')[0] for n in list(names))
    ips = set()
    for rec in dev.ifaces.values():
        if rec['ipv4']:
            ips.add(rec['ipv4'])
        for sec in rec['secondary']:
            ips.add(sec.split('/')[0])
    keep = []
    for nb in dev.neighbors:
        if nb['protocol'] == 'ubnt' and (host_key(nb.get('remote_name') or '') in names or
                                         nb.get('neighbor_ip') in ips):
            continue
        keep.append(nb)
    dev.neighbors = keep


ROUTE_SUMMARY_CODES = {'connected': ('C',), 'static': ('S',), 'ospf': ('O',), 'bgp': ('B',), 'eigrp': ('D',),
                       'rip': ('R',), 'isis': ('i',)}


def _route_summary_check(dev):
    """show route summary contra routes.csv (rutas en ejecución, sin locales ni artefactos)."""
    if not dev.route_summary:
        return
    runtime = [r for r in dev.routes if r['data_source'] != 'config' and not route_is_artifact(r)]
    prefixes = collections.defaultdict(set)
    for r in runtime:
        code = route_code_norm(r['code'] or '')
        prefixes[code[:1]].add((r['table'], r['prefix'], str(r['prefix_len'])))
    for rec in dev.route_summary:
        src = rec['source']
        if not runtime:
            rec['routes_csv'], rec['matches'] = '', 'no routing table'
            continue
        if src == 'total':
            n = len(set().union(*[v for k, v in prefixes.items() if k != 'L'])) if prefixes else 0
            internal = next((x for x in dev.route_summary if x['source'] == 'internal'), None)
            if internal and isinstance(rec['networks'], int):
                rec['routes_csv'] = n
                exp = rec['networks'] + (rec['subnets'] or 0) - (internal['networks'] or 0) - \
                    (internal['subnets'] or 0)
                rec['matches'] = si_no(exp == n)
                continue
        elif src in ROUTE_SUMMARY_CODES:
            n = len(set().union(*[prefixes.get(c, set()) for c in ROUTE_SUMMARY_CODES[src]]))
        else:
            continue
        expected = (rec['networks'] or 0) + (rec['subnets'] or 0) if isinstance(rec['networks'], int) else None
        rec['routes_csv'] = n
        rec['matches'] = si_no(expected == n) if expected is not None else ''


def _avisar_nat(run, dev, solo_show):
    """1.8.0: un show nat detail incompleto enseña reglas que la configuración no trae: se conservan y se avisa (§21.5)."""
    for c in dev.commands if solo_show and dev.config_blocks else ():
        if c['parser'] == 'parse_asa_nat_detail' and any(_ref_inside(n['ref'], c['file'], c['line_start'], c['line_end']) for n in solo_show):
            cb = dev.config_blocks[-1]
            avisar_de_mas(run, dev, c, ref(c['file'], c['line_start']), ref(cb['file'], cb['start']), 'it is kept')


def _plataforma_por_firma(dev):
    """Plataforma cuando ninguna salida la dice: la de la sintaxis de la configuración, con prompt o sin él (1.8.0, D-63). Con un
    prompt de Cisco basta una señal: un comando que solo existe en ASA, o la línea 'version' de IOS."""
    lineas = [x for cb in dev.config_blocks for x in cb['lines']]
    firma = plataforma_config(lineas)
    if firma or 'cisco' not in dev.prompt_families or familias_config(lineas):   # con señales de dos equipos, no se adivina
        return firma
    if 'asa_signature' in dev.flags:
        return 'cisco_asa'
    if 'ios_signature' in dev.flags:
        # 'version 16.x'/'17.x' en la configuración es IOS-XE; 15.x y anteriores, IOS
        return 'cisco_iosxe' if (dev.facts.get('config_version_major') or 0) >= 16 else 'cisco_ios'
    return ''


def _avisar_sin_marca(run, dev):
    """1.8.0: nada de lo capturado dice qué equipo es (código 2). Un equipo sin ninguna salida no lo lleva."""
    que_hacer = 'Capture show version in the same session'
    if dev.config_blocks:
        de, archivos = 'its configuration', [cb['file'] for cb in dev.config_blocks]
    else:
        de, archivos = 'its captures', [c['file'] for c in con_salida(dev)]
        if version_capturada(dev):
            que_hacer = 'Its show version was captured, but no known brand could be read from it'
    if archivos:
        run.warn('Device %s: the platform could not be identified from %s (%s), so the checks that need it are not evaluated. %s'
                 % (dev.device_id, de, ', '.join(sorted(set(archivos))), que_hacer))


def finalize_v12(run, dev):
    """Completa los datos de la v1.2.0: plataforma y hostname con su fuente, HA, VLAN, port-channels, NAT."""
    f = dev.facts
    firma = _plataforma_por_firma(dev) if dev.platform == 'unknown' else ''
    if dev.platform == 'unknown' and not firma:
        _avisar_sin_marca(run, dev)
    if firma:
        dev.platform = firma
        f['platform_source'], f['platform_validated'] = 'signature', 'no'
    elif 'clish' in dev.prompt_families:
        f['platform_source'], f['platform_validated'] = 'prompt', 'yes'
    elif dev.platform in dev.platform_hits:
        f['platform_source'], f['platform_validated'] = 'content', 'yes'
    elif dev.platform != 'unknown':
        f['platform_source'], f['platform_validated'] = 'prompt', 'yes'
    if f.get('device_id_source'):
        dev.hostname = dev.hostname or dev.device_id
        f['hostname_source'] = 'label'
    elif dev.hostnames:
        f['hostname_source'] = dev.hostnames[0][0]
    _derive_ha(dev)
    unit_role = next((u.get('ha_role') for u in dev.units if u.get('ha_role')), '') or 'this unit'
    for ev in dev.failover_events:
        ev['unit'] = ev['unit'] or unit_role
    _route_summary_check(dev)
    _merge_vlans(dev)
    _config_port_channels(dev)
    _avisar_nat(run, dev, _config_nat_rules(dev))
    _drop_self_discovery(dev)


def desglosar_listas(dev):
    """1.8.0: de una lista incompleta mandan las reglas de la configuración (copias), con el desglose que enseñó la lista donde la
    configuración no resuelve sus objetos o trae menos. La lista solo está completa si de cada regla se sabe a qué tráfico toca;
    si no, queda en parte, y la cobertura nombra las reglas al leerlas (§21.7)."""
    for madre, hijas, entero in dev.desgloses:
        lugar = next((n for n, r in enumerate(dev.acl_rows) if r is madre), None)
        if lugar is None:
            continue
        escritas = literales(dev, madre)
        propias = [dict(er, source='', hitcnt=None) for er in escritas or ()]
        vistas = [NAce(dev, r, '', 0) for r in propias]
        hijas = [r for r in hijas if not any(ace_covers(v, NAce(dev, r, '', 0)) for v in vistas)]
        if not hijas:
            continue
        if escritas is None and not entero:
            propias = [dict(madre, hitcnt=None)]   # ella misma, sin leer: puede tocar más de lo que enseñó la lista
        for r in propias + hijas:
            r.update(parent=madre, line=madre['line'], cfg_block=madre['cfg_block'], children=0)
        madre['row_type'], madre['children'] = 'object_group_parent', len(propias) + len(hijas)
        dev.acl_rows[lugar + 1:lugar + 1] = propias + hijas
    if any(r['row_type'] == 'ace' and not r['inactive'] and sin_resolver(dev, r) for r in dev.acl_rows):
        dev.flags.discard('acl_in_config')


def merge_config_acls(dev):
    """Agrega las ACL de la configuración que no se capturaron con 'show access-list' (sin contadores).

    Si la misma ACL aparece en varios bloques de configuración, se usa el primero.
    """
    present = set(r['acl'] for r in dev.acl_rows)
    first_block = {}
    rows = []
    for r in dev.cfg.get('acl_config_rows', []):
        if r['acl'] in present:
            continue
        blk = first_block.setdefault(r['acl'], r['cfg_block'])
        if blk != r['cfg_block']:
            continue
        rows.append(r)
    for r in rows:
        meta = dev.acl_meta.setdefault(r['acl'], {'applied': []})
        meta['source'] = 'config'
        names = meta.get('cfg_rule_names', {})
        sections = meta.get('cfg_rule_sections', {})
        meta.setdefault('rule_names', {}).update(names)
        meta.setdefault('rule_sections', {}).update(sections)
        if r['rule_id'] and r['rule_id'] in names and r['row_type'] != 'remark':
            r['rule_name'] = names[r['rule_id']]
    dev.acl_rows.extend(rows)
    dev.cfg['acl_config_rows'] = []


def _quitar_ip_imposibles(run, dev):
    """1.6.1: una dirección que no puede existir ('372.17.60.3': la captura llegó dañada) no detiene la corrida: el campo
    queda vacío, con una nota y un aviso que dicen dónde está."""
    def mala(ip):
        return bool(re.match(r'^\d+\.\d+\.\d+\.\d+(?:/|$)', ip or '')) and not is_ipv4(ip.split('/')[0])
    for rec in dev.ifaces.values():
        malas = 0
        if mala(rec['ipv4']):
            rec['ipv4'] = rec['prefix_len'] = ''
            malas += 1
        if mala(rec['standby_ip']):
            rec['standby_ip'] = ''
            malas += 1
        buenas = [x for x in rec['secondary'] if not mala(x)]
        malas += len(rec['secondary']) - len(buenas)
        rec['secondary'] = buenas
        if malas:
            ref = rec['refs'][0] if rec['refs'] else dev.device_id
            dev.notes.append(('bad_ip', ref, rec['interface'], malas))
            run.warn('Device %s, interface %s: %d IP address(es) that cannot exist were left empty (%s)'
                     % (dev.device_id, rec['interface'], malas, ref))


def _unir_pila(units):
    """1.8.0: 'show switch' (rol y estado) y 'show version' (modelo y serie) de una pila, en archivos distintos: cada miembro es
    una fila, como si vinieran juntos. Si dos capturas no dicen lo mismo del mismo lugar, quedan las dos filas."""
    filas = collections.OrderedDict()
    for u in units:
        filas.setdefault(u['unit'], []).append(u)
    for unit, suyas in filas.items():
        if len(suyas) > 1 and re.match(r'switch \d+$', unit) and \
                all(len(set(u.get(k) for u in suyas) - {'', None}) < 2 for k in ('model', 'serial', 'ha_role', 'ha_state')):
            for u in suyas[1:]:   # la que trae la serie va primero: la fuente y la referencia son las suyas
                suyas[0].update((k, v) for k, v in u.items() if v and not suyas[0].get(k))
            del suyas[1:]
    return [u for suyas in filas.values() for u in suyas]


def finalize_device(run, dev):
    """Calcula los campos de devices.csv/units.csv y completa interfaces."""
    if getattr(dev, 'acp', None) is not None:
        return finalize_acp_device(run, dev)
    for text in cierra_ros(dev, final=True):   # 1.8.0 (P-MK): lo que un comando de RouterOS dice de otro, ya vistos todos
        run.warn(text)
    _quitar_ip_imposibles(run, dev)
    f = dev.facts
    dev.platform = determine_platform(dev)
    plat = dev.platform
    dev.hostname = run.display_names.get(dev.device_id) or f.get('config_hostname') or \
        ('' if f.get('device_id_source') else dev.device_id)
    model = f.get('model') or f.get('hw_model') or f.get('model_number') or f.get('model_rancid') or ''
    if plat == 'cisco_asa' and f.get('hw_model'):
        model = f['hw_model']
    dev.model = model
    if plat == 'cisco_ftd':
        dev.sw_version = f.get('ftd_version') or f.get('ngfw_version', '')
        dev.lina_version = f.get('lina_version', '')
    elif plat == 'cisco_asa':
        dev.sw_version = f.get('lina_version') or f.get('asa_config_version', '')
        dev.lina_version = ''
    else:
        dev.sw_version = f.get('sw_version', '')
        dev.lina_version = ''
    # Unidades y series
    if not dev.units:
        serial = f.get('serial') or ''
        if not serial:
            for comp in dev.inventory:
                # La serie de una tarjeta de Catalyst (show module) no es la del chasis
                if comp.get('sn') and not comp.get('card'):
                    serial = comp['sn']
                    break
            if not serial and any(c.get('sn') for c in dev.inventory):
                run.log('Device %s: serial number left empty: show module only gives the serial number of each module; '
                        'capture show version or show inventory' % dev.device_id)
        if serial:
            dev.units.append({'unit': 'chassis', 'model': model, 'serial': serial, 'ha_role': '', 'ha_state': '',
                              'source': 'show version/inventory', 'ref': f.get('serial_ref', '')})
    # La misma unidad puede venir de show failover, show version y del respaldo RANCID: una por serie
    prio = {'show failover': 0, 'show version': 1, 'show version/inventory': 2, 'RANCID': 3}
    seen_serials = set()
    units = []
    for u in sorted(dev.units, key=lambda x: prio.get(x.get('source'), 9)):
        sn = u.get('serial')
        if sn and sn in seen_serials:
            continue
        seen_serials.add(sn)
        units.append(u)
    dev.units = units = _unir_pila(units)
    for u in dev.units:
        if not u.get('model'):
            u['model'] = model
    dev.serials = [u['serial'] for u in dev.units if u.get('serial')]
    merge_config_acls(dev)
    desglosar_listas(dev)
    # Interfaces: IPs de standby desde show failover si la configuración no las trae
    fo = f.get('failover')
    if fo and fo.get('state') == 'On':
        for which in ('this', 'other'):
            h = fo.get(which)
            if h and h['state'].lower().startswith('standby'):
                for nameif, ip in h['ifaces'].items():
                    rec = dev.iface_by_nameif(nameif)
                    if rec is not None and not rec['standby_ip'] and is_ipv4(ip):
                        rec['standby_ip'] = ip
    # Prefijo desde rutas conectadas si falta
    for rec in dev.ifaces.values():
        if rec['ipv4'] and rec['prefix_len'] in ('', None):
            ip = ipaddress.IPv4Address(rec['ipv4'])
            nameif = (rec['nameif'] or '').lower()
            for r in dev.routes:   # un nameif como 'CE1' se compara como está escrito: no es una interfaz abreviada
                if r['protocol'] == 'connected' and r['interface'] and (
                        iface_key(r['interface']) == iface_key(rec['interface']) or
                        nameif and nameif in (iface_key(r['interface']), r['interface'].lower())):
                    net = make_net(r['prefix'], r['prefix_len'])
                    if net is not None and ip in net and net.prefixlen < 32:
                        rec['prefix_len'] = net.prefixlen
                        break
    run.resolver.learn(dev)   # C-15: sus nombres completos y si nombra libremente, para zones_map
    for rec in dev.ifaces.values():
        dom, src = run.resolver.resolve_iface(dev.device_id, rec)
        rec['domain'], rec['domain_source'] = dom, src
    dev.config_complete = 'config_complete' in dev.flags
    _dedupe_bgp_neighbors(dev)
    finalize_v12(run, dev)
    if not dev.model:
        pid = next((c.get('pid') for c in dev.inventory if c.get('pid')), '')
        if pid:
            dev.model = pid
            for u in dev.units:
                u['model'] = u.get('model') or pid


def interface_management_ip(dev):
    """devices.management_ip si no la dio show network (FTD): la de una interfaz management-only o en la VRF de gestión.
    1.8.0 (R-06): se llama con la VRF ya resuelta entre capturas. En NX-OS, mgmt0 primero y luego por nombre: el orden de
    las interfaces depende del de los archivos."""
    if dev.facts.get('management_ip'):
        return
    recs = list(dev.ifaces.items())
    if 'vrf_member' in dev.flags:   # NX-OS: con solo la configuración, la plataforma puede ser 'unknown'
        recs.sort(key=lambda x: (x[0] != 'mgmt0', x[0]))
    for _key, rec in recs:
        if rec['ipv4'] and (rec['management_only'] or (rec['vrf'] or '').lower() in ('mgmt-vrf', 'management', 'mgmt')):
            dev.facts['management_ip'] = '%s/%s' % (rec['ipv4'], rec['prefix_len']) \
                if rec['prefix_len'] not in ('', None) else rec['ipv4']
            return


def _dedupe_bgp_neighbors(dev):
    """Un vecino BGP puede venir del resumen y del detalle: se une en una fila (gana el resumen)."""
    out = []
    seen = {}
    for nb in dev.neighbors:
        if nb['protocol'] != 'bgp' or not nb['neighbor_ip']:
            out.append(nb)
            continue
        prev = seen.get(nb['neighbor_ip'])
        if prev is None:
            seen[nb['neighbor_ip']] = nb
            out.append(nb)
            continue
        for k, v in nb.items():
            if k in ('ref',):
                continue
            if prev.get(k) in ('', None) and v not in ('', None):
                prev[k] = v
    dev.neighbors = out
