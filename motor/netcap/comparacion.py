# -*- coding: utf-8 -*-
"""Comparación con una exportación anterior (diff)"""

import collections
import csv
import io
import os
import re
import sys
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

# 1.8.0 (C-17): lo que --diff no compara. Se dice siempre, en la consola y en la primera fila de changes.csv
NOT_COMPARED = ('Not compared: policy rules, management plane, objects, VLANs, units, port channels, rule order and '
                'inactive state in ASA access lists.')
# Tablas que la comparación lee del paquete anterior: sin una de ellas no se compara nada
REQUIRED_TABLES = tuple(d[1] for d in DIFF_KEYS) + ('checks_coverage', 'commands')


class PreviousPackage(dict):
    """Tablas leídas de un paquete anterior completo: {tabla: filas}."""


def _csv_rows(fh):
    """Filas de una tabla, o None si el archivo no tiene ni encabezado."""
    csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))   # D-147: como en corrida.py, una celda de más de 128 KB
    reader = csv.DictReader(fh)
    return None if reader.fieldnames is None else list(reader)


def _read_previous_tables(path):
    """Tablas CSV de una corrida previa: carpeta export/, carpeta de salida o export.zip. Si falta alguna de
    REQUIRED_TABLES (D-146), FatalError con sus nombres."""
    out = PreviousPackage()
    p = path
    if os.path.isdir(fs_path(p)) and os.path.isdir(fs_path(os.path.join(p, 'export'))):
        p = os.path.join(p, 'export')
    if os.path.isdir(fs_path(p)):
        tdir = os.path.join(p, 'tables')
        for name in os.listdir(fs_path(tdir)) if os.path.isdir(fs_path(tdir)) else []:
            if name.endswith('.csv'):
                with open(fs_path(os.path.join(tdir, name)), 'r', encoding='utf-8-sig', newline='') as fh:
                    out[name[:-4]] = _csv_rows(fh)
    elif os.path.isfile(fs_path(p)) and zipfile.is_zipfile(fs_path(p)):
        with zipfile.ZipFile(fs_path(p)) as zf:
            for member in zf.namelist():
                m = re.match(r'^(?:export/)?tables/([^/]+)\.csv$', member)
                if m:
                    text = zf.read(member).decode('utf-8-sig', 'replace')
                    out[m.group(1)] = _csv_rows(io.StringIO(text))
    else:
        raise FatalError('--diff must be the export/ folder (or the output folder) or export.zip of a previous run.')
    for name in [n for n in out if out[n] is None]:   # un archivo vacío no es una tabla sin filas
        del out[name]
    for viejo, nuevo in LEGACY_TABLES.items():   # EN-P3: paquete 1.6.0 o 1.6.1 anterior al cambio de nombres
        if viejo in out and nuevo not in out:
            out[nuevo] = out.pop(viejo)
    if 'finding_items' not in out and 'findings' in out:
        out['finding_items'] = out['findings']  # corridas 1.1.0: hallazgos sin agrupar
    missing = [t for t in REQUIRED_TABLES if t not in out]
    if missing:
        raise FatalError('--diff is not a complete package of a previous run. Missing: %s. Use its export/ folder, its '
                         'output folder or its export.zip.' % ', '.join('tables/%s.csv' % t for t in missing))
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


def _sin_numero(v):
    return MARCA_RE.sub(r'\1', v)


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


# D-148: la hora del último saludo de WireGuard cambia en cada captura; que haya saludo o no, sí es un cambio
_HANDSHAKE_RE = re.compile(r'^last handshake \d.*$')


def _same(table, field, before, after):
    if table == 'vpn_peers' and field == 'state':
        before, after = (_HANDSHAKE_RE.sub('last handshake', v) for v in (before, after))
    return before == after


_WIREGUARD_RE = re.compile(r'\bwg show all (?:latest-handshakes|endpoints)$')


def _wireguard_groups(rows, key):
    """Los pares de WireGuard sin IP comparten clave: cada grupo repetido queda en una fila con los estados que hay, sin
    cuántos, porque dos pares con el mismo estado ya vienen en una sola fila de vpn_peers. Las demás no cambian."""
    groups = collections.OrderedDict()
    for r in rows:
        groups.setdefault(key(r) if r.get('kind') == 'wireguard' else id(r), []).append(r)
    out = []
    for g in groups.values():
        states = sorted(set(_HANDSHAKE_RE.sub('last handshake', r.get('state') or 'unknown') for r in g))
        out.append(g[-1] if len(states) == 1 else dict(g[-1], state=', '.join(states)))
    return out


def _wireguard_counts(tables):
    """{equipo: cuántos pares de WireGuard leyó}, solo de los equipos con algún par sin IP. Sale de commands, porque
    vpn_peers junta los que son iguales. Sin una salida completa, el equipo no está."""
    unnamed = set(r.get('device_id') for r in tables.get('vpn_peers') or ()
                  if r.get('kind') == 'wireguard' and not r.get('peer'))
    out = {}
    for c in tables.get('commands') or ():
        n = _cell(c.get('records', ''))
        if (c.get('device_id') in unnamed and c.get('status') not in UNUSABLE_STATUS and n.isdigit() and
                _WIREGUARD_RE.search(_NO_MORE_RE.sub('', c.get('command') or '').strip())):
            out[c['device_id']] = max(int(n), out.get(c['device_id'], 0))
    return out


def _wireguard_changes(prev, tables):
    """[(equipo, pares de antes, pares de ahora)] de los equipos con otra cuenta de pares."""
    antes, hoy = _wireguard_counts(prev), _wireguard_counts(tables)
    return [(did, antes[did], hoy[did]) for did in sorted(set(antes) & set(hoy)) if antes[did] != hoy[did]]


PARTLY = 'partly evaluated: '
# Estados de un comando cuya salida no permite decir que algo ya no está
UNUSABLE_STATUS = ('truncated', 'parser_error', 'source_error', 'empty', 'unparsed')
_REF_RE = re.compile(r'^(.+):(\d+)(?:-\d+)?$')
_NO_MORE_RE = re.compile(r'\s*\|\s*no-?more\s*$')


def _same_command(a, b):
    """El mismo comando, palabra por palabra. No se aceptan abreviaturas ni otra caja: 'OUT' no es 'OUT-OT', y aquí no
    se sabe qué palabra es del comando y cuál un nombre. Con otro filtro es otro comando: puede dejar fuera la línea."""
    return _NO_MORE_RE.sub('', a).split() == _NO_MORE_RE.sub('', b).split()


class _Evaluated(object):
    """D-146: si un hallazgo que ya no sale se puede dar por eliminado. No se puede si su equipo no está en esta
    corrida, si checks_coverage dice que su verificación no se evaluó (o solo en parte) o si no se capturó completo el
    comando del que salió. Lo último hace falta porque una verificación con varias fuentes cuenta como evaluada con una
    sola. ST-03 cita una fuente del puerto, que puede no ser la de su estado: cuentan todas las que tenía el puerto,
    salvo que esta vez se vea arriba."""

    def __init__(self, prev, tables, norm):
        self.norm = norm
        self.devices = set(r['device_id'] for r in tables.get('devices') or ())
        self.coverage = dict(((r['device_id'], r['check']), r) for r in tables.get('checks_coverage') or ())
        self.before = set((r.get('device_id'), r.get('check')) for r in prev.get('checks_coverage') or ())
        self.commands = collections.defaultdict(list)
        for c in tables.get('commands') or ():
            self.commands[c['device_id']].append(c)
        self.up = set((r['device_id'], r['interface']) for r in tables.get('interfaces') or ()
                      if r.get('oper_status') == 'up')
        self.ports = dict(((r.get('device_id'), r.get('interface')), r.get('source_ref') or '')
                          for r in prev.get('interfaces') or ())
        self.sources = collections.defaultdict(list)
        for c in prev.get('commands') or ():
            if c.get('command') and (c.get('line_start') or '').isdigit():
                self.sources[c.get('file')].append((int(c['line_start']), c))

    def reason(self, row):
        """Por qué no se compara el hallazgo row del paquete anterior, o '' si de verdad ya no está."""
        did, check = row.get('device_id'), row.get('check')
        if did and self.devices and did not in self.devices:
            return 'the device is not in this run'
        cov = self.coverage.get((did, check))
        if cov is None:
            if self.coverage and (did, check) in self.before:
                return 'the check was not evaluated in this run'
        elif cov['evaluated'] != 'yes' or cov['reason'].startswith(PARTLY):
            return cov['reason'] or 'the check was not evaluated in this run'
        refs = row.get('evidence_ref') or ''
        port = (did, row.get('object'))
        if check == 'ST-03':
            if port in self.up:
                return ''
            refs += ';' + self.ports.get(port, '')
        for ref in refs.split(';'):
            cmd = self._missing_source(ref)
            if cmd:
                return 'no complete output of "%s" in this run' % cmd
        return ''

    def _missing_source(self, ref):
        """El comando del paquete anterior en que cae la referencia, si esta corrida no lo trae completo."""
        m = _REF_RE.match(ref)
        if not m:
            return ''
        line = int(m.group(2))
        found = [(start, c) for start, c in self.sources.get(m.group(1), ())
                 if start <= line <= int(c['line_end'] if (c.get('line_end') or '').isdigit() else start)]
        if not found:
            return ''
        c = max(found, key=lambda x: x[0])[1]   # el más interior: una sección de show tech-support
        for now in self.commands.get(c['device_id'], ()):
            if (now['status'] not in UNUSABLE_STATUS and
                    _same_command(self.norm(now['command']), _sin_numero(c['command']))):
                return ''
        return c['command']


def diff_rows(prev, tables, norm=None):
    """changes.csv: agregado / eliminado / modificado por categoría, con antes y después. norm normaliza el valor
    actual como quedó escrito (depurado) para compararlo con el de la exportación previa. Contra un paquete leído con
    _read_previous_tables, la primera fila y la consola dicen además lo que no se compara (NOT_COMPARED)."""
    rows = []
    depura = norm or (lambda v: v)

    def cell(v):
        return _sin_numero(_cell(v))

    def norm(v):
        return _sin_numero(depura(_cell(v)))
    evaluated = _Evaluated(prev, tables, norm)
    total = unknown = 0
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
            pares = [(f, cell(v[f]), norm(r.get(f, ''))) for f in fields if f in v]
            return [x for x in pares if not _same(table, *x)]

        def antes(r):
            return tuple(cell(r.get(c, '')) for c in key)

        def ahora(r):   # también el nombre va depurado
            return tuple(norm(r.get(c, '')) for c in key)
        if table == 'vpn_peers':
            old, new = _wireguard_groups(old, antes), _wireguard_groups(new, ahora)
        om, nm = _por_clave(old, antes), _por_clave(new, ahora)
        nuevas = _new_checks(prev, new) if table == 'finding_items' else set()
        omitidos = [r for kk in nm for r in nm[kk] if r.get('check') in nuevas]
        for kk in [kk for kk in nm if nuevas and nm[kk][0]['check'] in nuevas]:
            del nm[kk]
        n = sin_comparar = 0
        cuentas = _wireguard_changes(prev, tables) if table == 'vpn_peers' else ()

        def push(row):
            rows.append(row)
        for kk in list(nm) + [None] + [kk for kk in om if kk not in nm]:
            if kk is None:   # un par sin IP que se pierde o se agrega no cambia ninguna fila
                for did, a, h in cuentas:
                    n += 1
                    if n <= DIFF_CAP:
                        push({'category': cat, 'device_id': did, 'object': 'wireguard', 'change': 'modified',
                              'before': 'peers=%d' % a, 'after': 'peers=%d' % h})
                continue
            for vieja, nueva in _parejas(om.get(kk, ()), nm.get(kk, ()), cambios):
                row = {'category': cat, 'device_id': kk[0], 'object': ' '.join(x for x in kk[1:] if x),
                       'change': 'added', 'before': '', 'after': ''}
                why = evaluated.reason(vieja) if nueva is None and table == 'finding_items' else ''
                if why:
                    sin_comparar += 1
                    if sin_comparar <= DIFF_CAP:
                        push(dict(row, change='not compared', after=why))
                    continue
                n += 1
                if n > DIFF_CAP:
                    continue
                if nueva is None:
                    row['change'] = 'removed'
                elif vieja is not None:
                    diffs = cambios(vieja, nueva)
                    row.update(change='modified', before='; '.join('%s=%s' % (f, a) for f, a, _b in diffs),
                               after='; '.join('%s=%s' % (f, b) for f, _a, b in diffs))
                push(row)
        if n > DIFF_CAP:
            push({'category': cat, 'device_id': '', 'object': '(%d more changes not listed)' % (n - DIFF_CAP),
                  'change': 'summary', 'before': '', 'after': ''})
        if sin_comparar > DIFF_CAP:
            push({'category': cat, 'device_id': '',
                  'object': '(%d more findings not compared)' % (sin_comparar - DIFF_CAP),
                  'change': 'summary', 'before': '', 'after': ''})
        total += n
        unknown += sin_comparar
        if omitidos:
            push({'category': cat, 'device_id': '', 'object': NEW_CHECKS % (len(omitidos), ', '.join(sorted(nuevas))),
                  'change': 'summary', 'before': '', 'after': ''})
    if isinstance(prev, PreviousPackage):
        rows.insert(0, {'category': 'scope', 'device_id': '', 'object': NOT_COMPARED, 'change': 'not compared',
                        'before': '', 'after': ''})
        print('Changes since the previous run: %d (previous findings not compared: %d)' % (total, unknown))
        print(NOT_COMPARED)
    return rows
