# -*- coding: utf-8 -*-
"""Comparación con una exportación anterior (diff)"""

import collections
import csv
import io
import os
import re
import zipfile

from .constantes import FatalError
from .util import _cell, fs_path


# --- Diff contra una corrida previa ------------------------------------------------------

DIFF_KEYS = [
    ('devices', 'devices', ('device_id',), ('platform', 'model', 'sw_version', 'serials', 'ha_mode')),
    ('interfaces', 'interfaces', ('device_id', 'interface'), ('ipv4', 'prefix_len', 'nameif_or_zone', 'admin_status',
                                                               'oper_status', 'vlan', 'description')),
    ('routes', 'routes', ('device_id', 'table', 'prefix', 'prefix_len', 'next_hop'), ()),
    ('neighbors', 'neighbors', ('device_id', 'protocol', 'neighbor_ip', 'neighbor_id', 'remote_name'), ('state',)),
    ('acl', 'acl_entries', ('device_id', 'acl', 'row_type', 'action', 'protocol', 'src', 'src_port', 'dst',
                            'dst_port'), ()),
    ('nat', 'nat_rules', ('device_id', 'section', 'line'), ('type', 'original', 'translated')),
    ('vpn', 'vpn_peers', ('device_id', 'peer', 'kind', 'interface'), ('state',)),
    ('findings', 'finding_items', ('device_id', 'check', 'object'), ('severity',)),
]
DIFF_CAP = 5000


def _read_previous_tables(path):
    """Tablas CSV de una corrida previa: carpeta export/, carpeta de salida o export.zip."""
    out = {}
    p = path
    if os.path.isdir(fs_path(p)) and os.path.isdir(fs_path(os.path.join(p, 'export'))):
        p = os.path.join(p, 'export')
    if os.path.isdir(fs_path(p)):
        tdir = os.path.join(p, 'tables')
        for name in os.listdir(fs_path(tdir)) if os.path.isdir(fs_path(tdir)) else []:
            if name.endswith('.csv'):
                with open(fs_path(os.path.join(tdir, name)), 'r', encoding='utf-8-sig', newline='') as fh:
                    out[name[:-4]] = list(csv.DictReader(fh))
    elif os.path.isfile(fs_path(p)) and zipfile.is_zipfile(fs_path(p)):
        with zipfile.ZipFile(fs_path(p)) as zf:
            for member in zf.namelist():
                m = re.match(r'^(?:export/)?tables/([^/]+)\.csv$', member)
                if m:
                    text = zf.read(member).decode('utf-8-sig', 'replace')
                    out[m.group(1)] = list(csv.DictReader(io.StringIO(text)))
    else:
        raise FatalError('--diff must be the export/ folder (or the output folder) or export.zip of a previous run.')
    for viejo, nuevo in LEGACY_TABLES.items():   # EN-P3: paquete 1.6.0 o 1.6.1 anterior al cambio de nombres
        if viejo in out and nuevo not in out:
            out[nuevo] = out.pop(viejo)
    if 'finding_items' not in out and 'findings' in out:
        out['finding_items'] = out['findings']  # corridas 1.1.0: hallazgos sin agrupar
    return out


# EN-P3: tablas con nombre en español en un paquete anterior (1.6.0 y 1.6.1 antes de EN-P3) -> nombre de hoy
LEGACY_TABLES = {'cambios': 'changes', 'inventario_ip': 'ip_inventory'}


# EN-Q1: columnas con nombre en español en un paquete 1.6.0 o anterior -> nombre de hoy, por tabla. Solo las que lee
# diff_rows; se traducen antes que LEGACY_VALUES, que ya usa los nombres de hoy.
LEGACY_COLUMNS = {'routes': {'fuente': 'data_source'}}


# EN-F1: valores de una exportación previa (1.6.0 o anterior) en español que la 1.6.1 escribe en inglés. Se traducen
# al leerla para que --diff no informe como cambio la sola traducción. Por tabla: {campo: {valor viejo: valor nuevo}}.
LEGACY_VALUES = {
    'finding_items': {
        'severity': {'critica': 'critical', 'alta': 'high', 'media': 'medium', 'baja': 'low',
                     'informativa': 'informational'},
        'object': {'credenciales': 'credentials', 'desfase': 'clock offset', 'unidad': 'unit',
                   'failover manual': 'manual failover'},
    },
    'vpn_peers': {'state': {'conectado': 'connected', 'instalada': 'installed', 'configurado': 'configured',
                            'sin handshake': 'no handshake'}},
    # EN-F3: tabla de ruteo de la configuración, origen del dato y NAT 'masquerade' de EdgeOS
    'routes': {'table': {'config_estatica': 'static_config'}, 'data_source': {'ejecucion': 'runtime'}},
    'nat_rules': {'translated': {'interfaz': 'interface'}},
}
LEGACY_PATTERNS = {   # (tabla, campo): [(regex, reemplazo)]
    # EN-Q2: regla de pfSense sin etiqueta ('pf regla 12')
    ('finding_items', 'object'): [(re.compile(r'^rol '), 'role '), (re.compile(r'^pf regla (?=\d+$)'), 'pf rule ')],
    ('vpn_peers', 'state'): [(re.compile(r'^último handshake '), 'last handshake '),
                             (re.compile(r'túnel '), 'tunnel ')],
    # EN-F3: grupos HSRP/VRRP ('grupo 10', 'activo=<ip>; standby=<ip>')
    # EN-Q2: y dominio vPC/VLT ('dominio 10')
    ('neighbors', 'neighbor_id'): [(re.compile(r'^grupo (?=\S+$)'), 'group '),
                                   (re.compile(r'^dominio (?=\S+$)'), 'domain ')],
    ('neighbors', 'remote_name'): [(re.compile(r'^activo=(?=\S*; standby=)'), 'active=')],
    # EN-Q2: 'redundancia sso' (show redundancy) y 'trunk (permitidas 10,20)' (show interfaces trunk)
    ('devices', 'ha_mode'): [(re.compile(r'^redundancia '), 'redundancy ')],
    ('interfaces', 'vlan'): [(re.compile(r'^trunk \(permitidas (?=\S+\)$)'), 'trunk (allowed ')],
}


def _legacy(table, row):
    """La fila de la exportación previa con las columnas de LEGACY_COLUMNS y los valores de LEGACY_VALUES y
    LEGACY_PATTERNS traducidos, en ese orden."""
    cols = LEGACY_COLUMNS.get(table, {})
    maps = LEGACY_VALUES.get(table, {})
    pats = dict((f, p) for (t, f), p in LEGACY_PATTERNS.items() if t == table)
    if not cols and not maps and not pats:
        return row
    row = dict(row)
    for viejo, nuevo in cols.items():
        if viejo in row and nuevo not in row:
            row[nuevo] = row.pop(viejo)
    for field in set(maps) | set(pats):
        v = row.get(field)
        if not isinstance(v, str):
            continue
        v = maps.get(field, {}).get(v, v)
        for rx, sub in pats.get(field, ()):
            v = rx.sub(sub, v)
        row[field] = v
    return row


# 1.8.0 (D96): hallazgos de verificaciones que el paquete anterior no tenía: una sola fila, no «added» uno por uno
NEW_CHECKS = '(%d findings from checks that the previous package did not have: %s)'


def _new_checks(prev, items):
    """Verificaciones de items (finding_items) que no están en checks_coverage del paquete anterior. Sin esa tabla, o
    vacía, no se sabe cuáles tenía: ninguna."""
    known = set(r.get('check') for r in prev.get('checks_coverage') or ())
    return set(r['check'] for r in items) - known if known else set()


# El número de una marca ('Clave <REDACTED:candidate2>') sale del orden de lectura: entre dos corridas no dice nada
MARCA = '<REDACTED:candidate'
MARCA_RE = re.compile('(' + MARCA + r')\d+(?=>)')


def _por_clave(rows, clave):
    """{clave: [filas]}. Dos filas con la misma clave son la misma y queda la última, salvo que la clave lleve una marca: ahí
    pueden ser dos nombres distintos y quedan todas."""
    out = collections.OrderedDict()
    for r in rows:
        k = clave(r)
        if any(MARCA in x for x in k):
            out.setdefault(k, []).append(r)
        else:
            out[k] = [r]
    return out


def _parejas(viejas, nuevas, cambios):
    """[(vieja o None, nueva o None)] de las filas de una misma clave, sin las que están iguales en los dos lados."""
    viejas, resto = list(viejas), []
    for r in nuevas:
        i = next((i for i, v in enumerate(viejas) if not cambios(v, r)), None)
        if i is None:
            resto.append(r)
        else:
            del viejas[i]
    n = max(len(viejas), len(resto))
    return zip(viejas + [None] * (n - len(viejas)), resto + [None] * (n - len(resto)))


def diff_rows(prev, tables, norm=None):
    """changes.csv: agregado / eliminado / modificado por categoría, con antes y después. norm normaliza el valor
    actual como quedó escrito (depurado) para compararlo con el de la exportación previa."""
    rows = []
    depura = norm or (lambda v: v)

    def cell(v):
        return MARCA_RE.sub(r'\1', _cell(v))

    def norm(v):
        return MARCA_RE.sub(r'\1', depura(_cell(v)))
    for cat, table, key, fields in DIFF_KEYS:
        old = prev.get(table)
        if old is None:
            continue
        old = [_legacy(table, r) for r in old]
        new = tables.get(table, [])
        if table == 'routes':
            new = [r for r in new if r.get('data_source') != 'config']
            old = [r for r in old if r.get('data_source', 'runtime') != 'config']

        def cambios(v, r):
            return [(f, cell(v[f]), norm(r.get(f, ''))) for f in fields if f in v and cell(v[f]) != norm(r.get(f, ''))]
        om = _por_clave(old, lambda r: tuple(cell(r.get(c, '')) for c in key))
        nm = _por_clave(new, lambda r: tuple(norm(r.get(c, '')) for c in key))   # también el nombre va depurado
        nuevas = _new_checks(prev, new) if table == 'finding_items' else set()
        omitidos = [r for kk in nm for r in nm[kk] if r.get('check') in nuevas]
        for kk in [kk for kk in nm if nuevas and nm[kk][0]['check'] in nuevas]:
            del nm[kk]
        n = 0

        def push(row):
            rows.append(row)
        for kk in list(nm) + [kk for kk in om if kk not in nm]:
            for vieja, nueva in _parejas(om.get(kk, ()), nm.get(kk, ()), cambios):
                n += 1
                if n > DIFF_CAP:
                    continue
                diffs = cambios(vieja, nueva) if vieja is not None and nueva is not None else ()
                push({'category': cat, 'device_id': kk[0], 'object': ' '.join(x for x in kk[1:] if x),
                      'change': 'modified' if diffs else 'added' if vieja is None else 'removed',
                      'before': '; '.join('%s=%s' % (f, a) for f, a, _b in diffs),
                      'after': '; '.join('%s=%s' % (f, b) for f, _a, b in diffs)})
        if n > DIFF_CAP:
            push({'category': cat, 'device_id': '', 'object': '(%d more changes not listed)' % (n - DIFF_CAP),
                  'change': 'summary', 'before': '', 'after': ''})
        if omitidos:
            push({'category': cat, 'device_id': '', 'object': NEW_CHECKS % (len(omitidos), ', '.join(sorted(nuevas))),
                  'change': 'summary', 'before': '', 'after': ''})
    return rows
