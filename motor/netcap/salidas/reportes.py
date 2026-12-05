# -*- coding: utf-8 -*-
"""Reportes en Markdown, diagramas y LEEME de revisión"""

import collections
import re

from ..constantes import CHECKS, NOT_WRITTEN_ACTION, SEVERITIES, SEVERITY_LABEL, __version__
from ..util import _cell, dot_id, safe_name, si_no
from ..redaccion.reglas import CLASS_FILE_REF, CLASS_FIXED, CLASS_PUBLIC_BLOCK, CLASS_SECRET
from ..parsers.registro import PARSER_REGISTRY
from ..inventario_ip import inventario_linea
from .exportador import external_rows


# =============================================================================
# REPORTES (Markdown en español) Y DIAGRAMAS
# =============================================================================

def md_escape(s):
    return _cell(s).replace('|', '\\|').replace('\n', ' ')


def md_table(columns, rows, headers=None):
    """Tabla Markdown simple."""
    hdr = headers or columns
    out = ['| ' + ' | '.join(hdr) + ' |', '|' + '|'.join('---' for _ in hdr) + '|']
    for r in rows:
        out.append('| ' + ' | '.join(md_escape(r.get(c, '') if isinstance(r, dict) else r[i])
                                     for i, c in enumerate(columns)) + ' |')
    return '\n'.join(out)


def report_resumen(run, tables, devices):
    sev = collections.Counter(f['severity'] for f in tables['findings'])
    lines = ['# Resumen de la corrida', '',
             'Generado por netcap_parser %s. Este paquete solo contiene información redactada.' % __version__, '',
             '## Equipos (%d)' % len(devices), '',
             md_table(['device_id', 'platform', 'model', 'sw_version', 'serials', 'config_complete'],
                      tables['devices'], ['Equipo', 'Plataforma', 'Modelo', 'Versión', 'Series', 'Config. completa']),
             '', '## Conteos', '']
    for name in ('interfaces', 'routes', 'neighbors', 'acl_entries', 'policy_rules', 'nat_rules', 'flows',
                 'topology_edges', 'findings', 'vlans', 'port_channels', 'arp', 'mac_table', 'span_sessions',
                 'vpn_peers', 'ntp_associations', 'ospf_lsdb_router', 'ospf_lsdb_external'):
        lines.append('- %s: %d filas' % (name, len(tables[name])))
    lines.append('- ' + inventario_linea(tables) + ' (tables/inventario_ip.csv)')
    kl = collections.Counter(r['clasificacion'] for r in tables['redactions'])
    lines.append('- redacciones: %d secretos; %d bloque(s) de certificado conservados (son públicos); no '
                 'redactados por no ser secretos: %d referencia(s) a archivo, %d valor(es) fijo(s)'
                 % (kl.get(CLASS_SECRET, 0), kl.get(CLASS_PUBLIC_BLOCK, 0), kl.get(CLASS_FILE_REF, 0),
                    kl.get(CLASS_FIXED, 0)))
    lines += ['', '## Hallazgos por severidad', '']
    for s in SEVERITIES:
        lines.append('- %s: %d' % (SEVERITY_LABEL[s], sev.get(s, 0)))
    skipped = [f for f in tables['files'] if f['status'] != 'parsed']
    lines += ['', '## Archivos omitidos (%d)' % len(skipped), '']
    if skipped:
        lines.append(md_table(['file', 'status', 'message'], skipped, ['Archivo', 'Estado', 'Acción para recuperarlo']))
    else:
        lines.append('Ninguno.')
    for kind, items in external_rows(run).items():
        lines += ['', '## Reportes %s (%d)' % (kind.upper(), len(items)), '']
        lines.append(md_table(['c%d' % i for i in range(len(items[0]))],
                              [dict(('c%d' % i, v) for i, (_k, v) in enumerate(p)) for p in items],
                              [k for k, _v in items[0]]))
    cmds = collections.Counter(c['status'] for c in tables['commands'])
    lines += ['', '## Comandos', '', ', '.join('%s: %d' % (k, cmds[k]) for k in sorted(cmds)), '']
    return '\n'.join(lines) + '\n'


def report_hallazgos(tables):
    lines = ['# Hallazgos', '',
             'Cada hallazgo cita su evidencia como `archivo:línea` del archivo de entrada. Las recomendaciones son '
             'categorías, no comandos de configuración.', '']
    if any(':p.' in (f['evidence_ref'] or '') for f in tables['findings']):   # 1.4.0
        lines += ['En las reglas del PDF de la Access Control Policy (equipos `acp-<política>`) la evidencia es '
                  '`archivo.pdf:p.N`: N es la página del PDF. Las reglas marcadas "(disable)" en su nombre se '
                  'informan con severidad informativa (el PDF no indica si la regla está habilitada).', '']
    for s in SEVERITIES:
        rows = [f for f in tables['findings'] if f['severity'] == s]
        lines += ['## %s (%d)' % (SEVERITY_LABEL[s], len(rows)), '']
        if rows:
            lines.append(md_table(['finding_id', 'check', 'device_id', 'object', 'description', 'evidence_ref',
                                   'recommendation_category', 'domain_note'], rows,
                                  ['ID', 'Verificación', 'Equipo', 'Objeto', 'Descripción', 'Evidencia',
                                   'Recomendación', 'Nota de dominio']))
        else:
            lines.append('Sin hallazgos.')
        lines.append('')
    lines += ['## Catálogo de verificaciones', '']
    lines.append(md_table(['c', 't', 'r'], [{'c': k, 't': v[0], 'r': v[1]} for k, v in CHECKS.items()],
                          ['Código', 'Qué detecta', 'Categoría de recomendación']))
    return '\n'.join(lines) + '\n'


def report_cobertura(run, tables, devices):
    lines = ['# Cobertura', '',
             'Qué se procesó por equipo, qué quedó sin parser, qué verificaciones no se evaluaron y por qué.', '']
    for dev in devices:
        did = dev.device_id
        cmds = [c for c in tables['commands'] if c['device_id'] == did]
        cnt = collections.Counter(c['status'] for c in cmds)
        lines += ['## %s (%s)' % (did, dev.platform), '',
                  'Comandos: ' + ', '.join('%s=%d' % (k, cnt[k]) for k in sorted(cnt)), '']
        for status, title in (('unparsed', 'Sin parser'), ('error', 'Con error'), ('truncated', 'Truncados')):
            rows = [c for c in cmds if c['status'] == status]
            if rows:
                lines += ['### %s' % title, '', md_table(['command', 'file', 'line_start'], rows,
                                                         ['Comando', 'Archivo', 'Línea']), '']
        nov = [c for c in tables['checks_coverage'] if c['device_id'] == did and c['evaluated'] == 'no']
        if nov:
            lines += ['### Verificaciones no evaluadas', '', md_table(['check', 'reason'], nov, ['Verificación', 'Motivo']),
                      '']
        nv = sorted(set(c['parser'] for c in cmds if c.get('validated') == 'no'))
        if nv:
            lines += ['### Parsers no validados con salida real (validado=no)', '', ', '.join(nv), '']
        notes = [n for n in run.counter_notes if n[0] == did]
        if notes:
            lines += ['### Diferencias de contadores', '']
            for _d, obj, txt in notes:
                lines.append('- %s: %s' % (obj, txt))
            lines.append('')
        else:
            if any(v['has_counters'] for v in run.rule_views.get(did, [])):
                lines += ['Contadores por regla: la suma de ACE efectivas coincide con la fila padre y con Rule Hits.',
                          '']
        for acl, meta in dev.acl_meta.items():
            if 'declared' in meta:
                lines.append('- ACL %s: %s elementos declarados, %s ACE efectivas.' % (acl, meta['declared'],
                                                                                    meta.get('effective', '')))
        errs = [n for n in dev.notes if n[0] == 'parser_error']
        for n in errs:
            lines.append('- Parser %s falló en %s (excepción %s); el bloque quedó como unparsed.' % (n[2], n[1], n[3]))
        lines.append('')
    lines += ['## Parsers registrados', '',
              md_table(['p', 'c', 'v'], [{'p': f.__name__, 'c': '/'.join(fams), 'v': 'si' if val else 'no'}
                                          for fams, _s, f, val in _unique_parsers()],
                       ['Parser', 'Familia de prompt', 'Validado con muestra']), '',
              '## Límites conocidos', '',
              '- Seudonimización: cada /24 recibe un prefijo de token propio; una red /16 no queda relacionada con '
              'sus /24 (sección 7).',
              '- Las verificaciones de ausencia (MG-05, MG-06, MG-02 en IOS y EdgeOS) solo se evalúan con la '
              'configuración completa.',
              '- La salida de cada comando, con o sin parser, se copia ya redactada a raw_sanitized/ (salvo con '
              '--no-raw): las tablas no guardan todas las columnas.', '']
    return '\n'.join(lines) + '\n'


def _unique_parsers():
    seen = set()
    out = []
    for fams, spec, func, val in PARSER_REGISTRY:
        if func.__name__ in seen:
            continue
        seen.add(func.__name__)
        out.append((fams, spec, func, val))
    return out


def report_segmentacion(tables):
    lines = ['# Segmentación', '',
             'Se distinguen siempre dos bases: **policy** (lo que la política permite o bloquea, con aciertos de '
             'regla) y **observed** (lo que se observó en eventos de conexión del FMC).', '',
             'En la base policy, los aciertos de una regla que abarca varios pares no se pueden repartir entre ellos: '
             'se muestran junto al nombre de la regla y no se suman en la columna de aciertos. La acción por defecto '
             'se muestra como any -> any.', '']
    for level, title in (('domain', 'Dominio x dominio'), ('zone', 'Zona x zona')):
        for basis, btitle in (('policy', 'Permitido/bloqueado por política'), ('observed', 'Observado (conexiones)')):
            rows = [r for r in tables['segmentation_matrix'] if r['level'] == level and r['basis'] == basis]
            lines += ['## %s - %s' % (title, btitle), '']
            if rows:
                lines.append(md_table(['src', 'dst', 'action', 'services', 'rules', 'hits_or_connections'], rows,
                                      ['Origen', 'Destino', 'Acción', 'Servicios', 'Reglas',
                                       'Aciertos' if basis == 'policy' else 'Conexiones']))
            else:
                lines.append('Sin datos.')
            lines.append('')
    return '\n'.join(lines) + '\n'


def report_flujos(tables):
    flows = tables['flows']
    lines = ['# Flujos de comunicación', '', 'Fuente: eventos de conexión del FMC (CSV), agregados por equipo, zonas, '
             'IP, protocolo, puerto, acción y regla.', '']
    by_dom = collections.OrderedDict()
    by_svc = collections.OrderedDict()
    for r in flows:
        k = (r['src_domain'], r['dst_domain'], r['action'])
        by_dom[k] = by_dom.get(k, 0) + int(r['connections'])
        s = ('%s/%s' % (r['protocol'], r['dst_port']), r['action'])
        by_svc[s] = by_svc.get(s, 0) + int(r['connections'])
    lines += ['## Top por par de dominios', '']
    rows = [{'a': k[0], 'b': k[1], 'c': k[2], 'n': v} for k, v in sorted(by_dom.items(), key=lambda x: (-x[1], x[0]))]
    lines += [md_table(['a', 'b', 'c', 'n'], rows, ['Origen', 'Destino', 'Acción', 'Conexiones']) if rows else 'Sin datos.',
              '', '## Top por servicio', '']
    rows = [{'s': k[0], 'c': k[1], 'n': v} for k, v in sorted(by_svc.items(), key=lambda x: (-x[1], x[0]))]
    lines += [md_table(['s', 'c', 'n'], rows, ['Servicio', 'Acción', 'Conexiones']) if rows else 'Sin datos.', '',
              '## Top de flujos (por conexiones)', '']
    top = sorted(flows, key=lambda r: (-int(r['connections']), r['src_ip'], r['dst_ip']))[:50]
    lines.append(md_table(['device', 'src_zone', 'dst_zone', 'src_ip', 'dst_ip', 'protocol', 'dst_port', 'action',
                           'rule', 'connections'], top) if top else 'Sin datos.')
    return '\n'.join(lines) + '\n'


def diagram_flows(tables):
    lines = ['digraph flows {', '  rankdir=LR;', '  node [shape=box];']
    agg = collections.OrderedDict()
    for r in tables['flows']:
        k = (r['src_zone'] or r['src_domain'], r['dst_zone'] or r['dst_domain'], r['action'])
        agg[k] = agg.get(k, 0) + int(r['connections'])
    for (s, d, a), n in sorted(agg.items()):
        style = 'solid' if not re.search(r'block|deny', a, re.I) else 'dashed'
        lines.append('  %s -> %s [label=%s, style=%s];' % (dot_id(s), dot_id(d), dot_id('%s %d' % (a, n)), style))
    lines.append('}')
    return '\n'.join(lines) + '\n'


def diagram_topology(tables, devices):
    lines = ['graph topology {', '  node [shape=box];']
    for d in devices:
        lines.append('  %s [label=%s];' % (dot_id(d.device_id), dot_id('%s\\n%s' % (d.device_id, d.platform))))
    for e in tables['topology_edges']:
        if e['via'] == 'lsdb':
            continue   # 1.5.0 (D29): las aristas de la LSDB tienen sus DOT (ospf_graph.dot, ospf_area_<área>.dot)
        if e['resolved'] == 'si':
            lines.append('  %s -- %s [label=%s];' % (dot_id(e['a_device']), dot_id(e['b_device']), dot_id(e['via'])))
        else:
            lines.append('  %s [shape=ellipse, style=dashed];' % dot_id(e['b_device']))
            for a in e['a_device'].split(';'):
                lines.append('  %s -- %s [style=dashed, label=%s];' % (dot_id(a), dot_id(e['b_device']), dot_id(e['via'])))
    lines.append('}')
    return '\n'.join(lines) + '\n'


def report_device(run, dev, tables):
    did = dev.device_id
    f = dev.facts

    def rows(name):
        return [r for r in tables[name] if r.get('device_id') == did]

    lines = ['# %s' % did, '', '## Identidad y alta disponibilidad', '',
             md_table(['k', 'v'], [{'k': k, 'v': v} for k, v in (
                 ('Hostname', dev.hostname), ('Plataforma', dev.platform), ('Modelo', dev.model),
                 ('Versión', dev.sw_version), ('Versión lina', dev.lina_version), ('Series', ';'.join(dev.serials)),
                 ('Uptime', f.get('uptime', '')), ('Último cambio de configuración', f.get('last_config_change', '')),
                 ('Motivo de la última recarga', f.get('last_reload_reason', '')), ('HA', f.get('ha_mode', '')),
                 ('IP de gestión', f.get('management_ip', '')),
                 ('Gestor', tables['devices'][[d['device_id'] for d in tables['devices']].index(did)]['manager']),
                 ('UUID', f.get('uuid', '')), ('VDB', f.get('vdb', '')),
                 ('Router-id OSPF', ';'.join(e['value'] for e in dev.cfg.get('ospf_router_id', []))),
                 ('BGP (AS local / router-id)', ('%s / %s' % (f.get('bgp_local_as', f.get('bgp_local_as_cfg', '')),
                                                              f.get('bgp_router_id', ''))) if
                  (f.get('bgp_local_as') or f.get('bgp_local_as_cfg')) else ''),
                 ('Conexiones (en uso / máximo)', ('%s / %s' % (f['conn_count']['in_use'], f['conn_count']['most_used']))
                  if f.get('conn_count') else ''),
                 ('Configuración completa', si_no(dev.config_complete))) if v], ['Dato', 'Valor']), '']
    u = rows('units')
    if u:
        lines += ['### Unidades', '', md_table(['unit', 'model', 'serial', 'ha_role', 'ha_state'], u), '']
    sections = [
        ('Interfaces', 'interfaces', ['interface', 'nameif_or_zone', 'domain', 'domain_source', 'vrf', 'ipv4',
                                      'prefix_len', 'standby_ip', 'admin_status', 'oper_status', 'vlan',
                                      'description']),
        ('VRF', 'vrfs', ['vrf', 'rd', 'interfaces']),
        ('Vecinos', 'neighbors', ['protocol', 'neighbor_id', 'neighbor_ip', 'local_interface', 'remote_name', 'state',
                                  'remote_as', 'prefixes_received']),
        ('NAT', 'nat_rules', ['section', 'line', 'type', 'real_if', 'mapped_if', 'original', 'translated',
                              'translate_hits', 'untranslate_hits', 'real_domain']),
        ('Política (reglas)', 'policy_rules', ['order', 'rule_id', 'rule_name', 'category', 'action', 'src_zones',
                                               'dst_zones', 'dst_ports', 'log_dc', 'log_begin', 'log_end',
                                               'ips_policy', 'hits_acl', 'hits_policy', 'shadowed_by']),
        ('Plano de gestión', 'mgmt_plane', ['item', 'value_sanitized', 'evaluated', 'evidence']),
        ('VLAN (validado=no)', 'vlans', ['vlan', 'name', 'status', 'ports']),
        ('Port-channels (validado=no)', 'port_channels', ['port_channel', 'protocol', 'status', 'members']),
        ('Pares de VPN (validado=no)', 'vpn_peers', ['peer', 'local_address', 'kind', 'state', 'interface',
                                                     'remote_networks', 'uptime']),
        ('NTP (validado=no)', 'ntp_associations', ['server', 'reference', 'stratum', 'reach', 'status', 'synced']),
        ('Sesiones SPAN (validado=no)', 'span_sessions', ['session', 'type', 'state', 'source', 'direction',
                                                          'destination']),
    ]
    for title, name, cols in sections:
        r = rows(name)
        if not r:
            continue
        lines += ['## %s' % title, '', md_table(cols, r), '']
        if name == 'interfaces':
            routes = rows('routes')
            if routes:
                cnt = collections.Counter((x['table'], x['protocol']) for x in routes)
                defaults = [x for x in routes if x['prefix'] == '0.0.0.0' and str(x['prefix_len']) == '0']
                lines += ['## Resumen de ruteo', '',
                          md_table(['t', 'p', 'n'], [{'t': k[0], 'p': k[1], 'n': v} for k, v in sorted(cnt.items())],
                                   ['Tabla', 'Protocolo', 'Entradas']), '']
                if defaults:
                    lines.append('Ruta por defecto: ' + '; '.join('%s via %s (%s, tabla %s)' % (
                        x['code'], x['next_hop'] or x['interface'], x['protocol'], x['table']) for x in defaults))
                else:
                    lines.append('Ruta por defecto: no capturada.')
                lines.append('')
    if dev.acc:
        lines += ['Acción por defecto de la política %s: %s.' % (dev.acc.get('policy', ''),
                                                               dev.acc.get('default_action', '')), '']
    fnd = rows('findings')
    lines += ['## Hallazgos (%d)' % len(fnd), '']
    lines.append(md_table(['finding_id', 'check', 'severity', 'object', 'evidence_ref'], fnd) if fnd else 'Sin hallazgos.')
    unp = [c for c in rows('commands') if c['status'] in ('unparsed', 'error', 'truncated')]
    lines += ['', '## Comandos sin parser, con error o truncados', '']
    lines.append(md_table(['command', 'status', 'file', 'line_start'], unp) if unp else 'Ninguno.')
    return '\n'.join(lines) + '\n'


def _ranges(nums):
    """[1,2,3,7,9,10] -> '1-3, 7, 9-10'."""
    out = []
    nums = sorted(set(nums))
    i = 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        out.append(str(nums[i]) if i == j else '%d-%d' % (nums[i], nums[j]))
        i = j + 1
    return ', '.join(out)


def config_sanitized_files(dev):
    """Configuraciones redactadas alineadas con la fuente: la línea N del archivo es la línea N de la fuente.

    Sin encabezado. Los valores redactados se reemplazan en su lugar; cada línea omitida (interior de un
    certificado) se sustituye por una línea marcador; las líneas fuera de la configuración quedan vacías y la
    primera de ellas lo indica. Devuelve [(nombre_archivo, texto, meta)]; la meta va a <equipo>.meta.json.
    """
    by_file = collections.OrderedDict()
    for cb in dev.config_blocks + [dict(x, superseded=True) for x in dev.superseded_config_blocks] + \
            list(dev.export_config_blocks):
        by_file.setdefault(cb['file'], []).append(cb)
    order = sorted(by_file, key=lambda f: (not any(cb['complete'] for cb in by_file[f]), list(by_file).index(f)))
    out = []
    for i, fname in enumerate(order):
        blocks = by_file[fname]
        lines = {}
        omitted = set()
        for cb in blocks:
            for ln, t in cb['lines']:
                lines[ln] = t
            omitted.update(cb.get('omitted', []))
        nums = list(lines) + list(omitted)
        if not nums:
            continue
        first, last = min(nums), max(nums)
        fam = blocks[0].get('family')
        cert_marker = '! <omitido: llave privada>' if fam in ('cisco', 'clish', None) else '# <omitido>'
        body = []
        outside = []
        for n in range(1, last + 1):
            if n in lines:
                body.append(lines[n])
            elif n in omitted:
                body.append(cert_marker)
            else:
                body.append('')
                if n < first:
                    outside.append(n)
        if first > 1:
            mark = '!' if cert_marker.startswith('!') else '#'
            body[0] = '%s <líneas 1-%d de la fuente: fuera de la configuración>' % (mark, first - 1)
        name = safe_name(dev.device_id) + ('' if i == 0 else '__%d' % (i + 1))
        meta = {'sanitized_file': 'configs_sanitized/%s.txt' % name, 'source_file': fname,
                'alignment': 'línea N = línea N de la fuente',
                'blocks': [dict({'line_start': cb['start'], 'line_end': cb['end'], 'command': cb['cmd'],
                                 'complete': bool(cb['complete'])},
                                **({'evaluada': 'no (idéntica a otra captura del mismo equipo)'}
                                   if cb.get('duplicate') else
                                   ({'evaluada': 'no (reemplazada por una configuración más reciente)'}
                                    if cb.get('superseded') else {})))
                           for cb in blocks],
                'omitted_lines_certificates': _ranges(omitted),
                'lines_outside_configuration': _ranges(outside),
                'redaction_marker': '<REDACTED:tipo>'}
        out.append((name, '\n'.join(body) + '\n', meta))
    return out


def ip_aviso(opts):
    """1.5.0: (título, texto) del aviso para el revisor sobre las direcciones IP del paquete."""
    producto = (opts.manifest_extra or {}).get('product') == 'ConfigParser'
    if opts.pseudonymize:
        return ('Las direcciones IP de este paquete están seudonimizadas',
                'Las IPv4 se reemplazaron por seudónimos (N<6 hex>.<último octeto>) en todo el paquete, también en '
                'el inventario de IP; el mapa y la llave quedaron fuera del paquete.')
    return ('Aviso: este paquete contiene las direcciones IP reales',
            'Las IPv4 de interfaces, rutas, vecinos, objetos, NAT, flujos y el inventario de IP (tables/'
            'inventario_ip.csv) son las reales. Revise que puedan enviarse; si no, %s.'
            % ('vuelva a correr con seudonimizar = si en config/opciones.ini' if producto
               else 'vuelva a correr con --pseudonymize'))


def leeme_not_written(run):
    """1.6.0 (D40): sección de las salidas derivadas que no se pudieron escribir (solo si hay alguna)."""
    fallas = getattr(run, 'outputs_not_written', None) or []
    if not fallas:
        return []
    return (['## Salidas no escritas', '',
             '- %d salida(s) no se pudieron escribir y no están en el paquete. %s' % (len(fallas), NOT_WRITTEN_ACTION)]
            + ['- `%s` (%s, errno %s)' % (f['path'], f['type'], f['errno']) for f in fallas] + [''])


def leeme_revision(run, tables, outputs_info):
    pseudo = run.opts.pseudonymize
    aviso_t, aviso_x = ip_aviso(run.opts)
    red = collections.Counter(r['type'] for r in tables['redactions'] if r['clasificacion'] == CLASS_SECRET)
    lines = ['# LÉAME - Revisión antes de enviar', '',
             'Este paquete lo generó netcap_parser %s en el equipo del cliente. El proveedor solo recibe la carpeta '
             '`export/` (o `export.zip`) **después** de que el área de seguridad la revise y la apruebe.' % __version__,
             '', '**%s.** %s' % (aviso_t, aviso_x), '',
             '- ' + inventario_linea(tables) + '.',
             '', '## Qué se quitó', '',
             '- Contraseñas, hashes, llaves precompartidas, llaves privadas y comunidades SNMP se reemplazaron por '
             '`<REDACTED:tipo>`. El valor nunca se escribió en ningún archivo.',
             '- Los certificados (públicos) se conservan completos.',
             '- Redacciones por tipo: ' + (', '.join('%s=%d' % (k, red[k]) for k in sorted(red)) or 'ninguna'),
             '- `tables/redactions.csv` lista cada redacción con archivo, línea, equipo y tipo (sin valor).',
             '- Salidas crudas: %s.' % (('incluidas en `raw_sanitized/` (ya redactadas; todos los comandos, también '
                                         'los que tienen parser, y el texto sin prompt; %d candidato(s) a secreto '
                                         'junto a una palabra clave quedaron como `<REDACTED:candidato>`)'
                                         % run.raw_candidates_redacted) if run.opts.include_raw
                                        else 'no incluidas (--no-raw): lo que las tablas no guardan no está en el '
                                        'paquete'), '',
             '## Direcciones IP', '',
             ('- Las IPv4 son **seudónimos** (`N<6 hex>.<último octeto>`); el mapa y la llave quedaron solo en '
              '`local_only/`, que nunca se envía.' if pseudo else
              '- Las IPv4 son **reales**. Para enviar seudónimos vuelva a correr con %s.'
              % ('`seudonimizar = si` en `config/opciones.ini`'
                 if (run.opts.manifest_extra or {}).get('product') == 'ConfigParser' else '`--pseudonymize`')),
             '- Límite conocido: una red /16 no queda relacionada con sus /24 al seudonimizar.', '',
             '## Cómo verificarlo', '',
             '1. Abra los CSV de `tables/` en Excel y busque: `password`, `secret`, `key`, `community`, `$1$`, `$9$`, '
             '`$sha512$`, `BEGIN`. Solo deben aparecer como palabra de la configuración seguida de `<REDACTED:...>`.',
             '2. Revise `configs_sanitized/`: la línea N de cada archivo es la línea N de la fuente; el archivo y las '
             'líneas de origen están en `<equipo>.meta.json`.',
             '3. Compare `manifest.json`: SHA-256 de cada entrada y de cada salida, y el resultado de la verificación '
             'automática de secretos (%s).' % run.secret_scan.get('result', ''),
             '4. Verifique el SHA-256 de `export.zip` contra `export.zip.sha256`.', '',
             '## Cómo leer los hallazgos', '',
             '- **Hallazgos** (`tables/findings.csv`) tiene un renglón por equipo y verificación. Cuando hay varias '
             'ocurrencias, la descripción termina en «Detalle en Ocurrencias».',
             '- **Ocurrencias** es la hoja del libro Excel que corresponde a `tables/finding_items.csv`: una fila por '
             'ocurrencia, con objeto, archivo, línea y evidencia.',
             '- **Confianza**: «confirmado por config», «confirmado por salida», «inferido» o «no concluyente». Por '
             'ejemplo, una ACL estándar sin referencia en un export RANCID que no trae `snmp-server community` es «no '
             'concluyente», porque RANCID quita esas líneas.',
             '- El libro Excel usa encabezados en español; la hoja **Diccionario** da, para cada columna, la clave '
             'técnica que usan los CSV.',
             '- `comandos_faltantes.txt` solo trae comandos de lectura. Cada comando lleva su nota en la línea '
             'anterior (`!` en Cisco, Dell y Hirschmann; `#` en EdgeOS, pfSense y RouterOS). La configuración de '
             'EdgeOS, pfSense y RouterOS se pide como export del repositorio, en la sección «Exports», nunca como '
             'comando.', ''] + leeme_not_written(run) + [
             '## Contenido', '',
             md_table(['path', 'records', 'desc'], outputs_info, ['Archivo', 'Registros', 'Qué contiene']), '',
             '## Aprobación', '',
             '- [ ] Revisé que no aparezcan contraseñas, llaves privadas ni comunidades.',
             '- [ ] Revisé que las IP %s.' % ('estén seudonimizadas' if pseudo else 'puedan enviarse (son reales)'),
             '- [ ] Revisé que no se incluyan salidas crudas no autorizadas.',
             '- [ ] Apruebo el envío de `export.zip` (SHA-256 en `export.zip.sha256`).', '',
             'Nombre: ______________________  Área: ______________________  Fecha: ____________', '']
    return '\n'.join(lines) + '\n'


TABLE_DESCRIPTIONS = {
    'files': 'archivos de entrada: estado, codificación, SHA-256', 'devices': 'inventario de equipos',
    'units': 'unidades físicas (failover, stack) y series', 'inventory_components': 'componentes de show inventory',
    'commands': 'cada comando capturado y su estado', 'interfaces': 'interfaces, IP, dominio y estado',
    'vrfs': 'VRF', 'routes': 'tablas de ruteo',
    'neighbors': 'vecinos OSPF, BGP, EIGRP, CDP, LLDP, HSRP, VRRP, vPC/VLT y descubrimiento',
    'acl_entries': 'entradas de ACL (ASA/FTD)', 'policy_rules': 'reglas de política (FTD, ASA, pfSense)',
    'nat_rules': 'reglas NAT', 'objects': 'objetos y grupos', 'mgmt_plane': 'plano de gestión',
    'flows': 'flujos agregados (FMC)', 'segmentation_matrix': 'matriz de segmentación',
    'topology_edges': 'topología lógica', 'findings': 'hallazgos', 'checks_coverage': 'verificaciones evaluadas o no',
    'redactions': 'redacciones (sin valores)',
    'vlans': 'VLAN (fase 2, validado=no)', 'port_channels': 'port-channels y miembros (fase 2, validado=no)',
    'arp': 'tabla ARP (fase 2, validado=no)', 'mac_table': 'tabla MAC (fase 2, validado=no)',
    'span_sessions': 'sesiones SPAN (fase 2, validado=no)',
    'vpn_peers': 'pares de VPN y estado, sin llaves (fase 2, validado=no)',
    'ntp_associations': 'asociaciones NTP (fase 2, validado=no)',
    'ospf_lsdb_router': 'LSDB de OSPF: LSA de router por enlace (fase 2, validado=no)',
    'ospf_lsdb_external': 'LSDB de OSPF: LSA externas (fase 2, validado=no)',
    'inventario_ip': 'inventario de IP: cada IPv4 de las demás tablas por equipo, rol y contexto (1.5.0)',
}


# =============================================================================
# ESCRITURA, VERIFICACIÓN DE SECRETOS, MANIFIESTO Y ZIP (secciones 6, 13)
# =============================================================================

# --- Productos v1.2.0 (se completan en sus secciones) ---

def extra_reports(run, tables, devices):
    """Reportes adicionales [(ruta, texto)]."""
    return []
