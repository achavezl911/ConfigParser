# -*- coding: utf-8 -*-
"""EN-Q1 (1.6.1): los 28 encabezados de CSV que seguían en español, con su nombre en inglés en la misma posición; las
etiquetas del Excel (COLUMN_LABELS) sin claves repetidas y completas; y --diff contra un paquete con las columnas y los
valores de la 1.6.0.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import ast
import collections
import csv
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import netcap_parser as N  # noqa: E402
from motor.netcap import comparacion  # noqa: E402
from motor.netcap.esquema import TABLE_COLUMNS  # noqa: E402
from motor.netcap.salidas import xlsx as X  # noqa: E402

ENTRADAS = os.path.join(HERE, 'netcap', 'fixtures_v12', 'inputs')

# (tabla, posición, nombre de la 1.6.0, nombre de hoy, etiqueta del Excel)
COLUMNAS = [
    ('devices', 15, 'fuente_hostname', 'hostname_source', 'Hostname source'),
    ('devices', 16, 'fuente_plataforma', 'platform_source', 'Platform source'),
    ('devices', 17, 'plataforma_validada', 'platform_validated', 'Platform validated'),
    ('units', 6, 'fuente_ha', 'ha_source', 'HA source'),
    ('routes', 13, 'fuente', 'data_source', 'Source'),
    ('routes', 14, 'artefacto', 'artifact', 'Artifact'),
    ('nat_rules', 11, 'fuente', 'data_source', 'Source'),
    ('vlans', 5, 'fuente', 'data_source', 'Source'),
    ('port_channels', 5, 'fuente', 'data_source', 'Source'),
    ('route_summary', 8, 'coincide', 'matches', 'Matches'),
    ('changes', 0, 'categoria', 'category', 'Category'),
    ('changes', 2, 'objeto', 'object', 'Object'),
    ('changes', 3, 'cambio', 'change', 'Change'),
    ('changes', 4, 'antes', 'before', 'Before'),
    ('changes', 5, 'despues', 'after', 'After'),
    ('findings', 9, 'condicion', 'condition', 'Condition'),
    ('findings', 10, 'confianza', 'confidence', 'Confidence'),
    ('findings', 11, 'ocurrencias', 'occurrences', 'Occurrences'),
    ('finding_items', 12, 'confianza', 'confidence', 'Confidence'),
    ('redactions', 4, 'clasificacion', 'classification', 'Classification'),
    ('rancid_inventory', 7, 'cruce', 'cross_check', 'Cross-check'),
    ('ip_inventory', 2, 'tipo', 'type', 'Type'),
    ('ip_inventory', 3, 'rol', 'role', 'Role'),
    ('ip_inventory', 5, 'interfaz', 'interface', 'Interface'),
    ('ip_inventory', 8, 'red', 'network', 'Network'),
    ('ip_inventory', 9, 'dominio', 'domain', 'Domain'),
    ('ip_inventory', 10, 'detalle', 'detail', 'Detail'),
    ('ip_inventory', 11, 'tabla_origen', 'source_table', 'Source table'),
]
TAMANOS = {'devices': 29, 'units': 8, 'routes': 16, 'nat_rules': 13, 'vlans': 7, 'port_channels': 7,
           'route_summary': 10, 'changes': 6, 'findings': 12, 'finding_items': 13, 'redactions': 5,
           'rancid_inventory': 9, 'ip_inventory': 14}
# Valores de la 1.6.0 en las tablas que lee --diff: {(tabla, columna de hoy): {valor de hoy: valor de la 1.6.0}}
VALORES_160 = {
    ('routes', 'table'): {'static_config': 'config_estatica'},
    ('routes', 'data_source'): {'runtime': 'ejecucion'},
    ('nat_rules', 'data_source'): {'runtime': 'ejecucion'},
    ('nat_rules', 'translated'): {'interface': 'interfaz'},
    ('finding_items', 'severity'): {'critical': 'critica', 'high': 'alta', 'medium': 'media', 'low': 'baja',
                                    'informational': 'informativa'},
}
TABLAS_160 = {'changes': 'cambios', 'ip_inventory': 'inventario_ip'}

ALCANCE = {'category': 'scope', 'device_id': '', 'object': comparacion.NOT_COMPARED, 'change': 'not compared',
           'before': '', 'after': ''}   # 1.8.0 (C-17): primera fila de changes.csv con --diff


def _leer_csv(path):
    with open(path, encoding='utf-8-sig', newline='') as fh:
        return list(csv.DictReader(fh))


class TestColumnas(unittest.TestCase):
    def test_los_28_en_la_posicion_del_viejo(self):
        self.assertEqual((len(COLUMNAS), len(TAMANOS), len(TABLE_COLUMNS)), (28, 13, 49))
        for tabla, i, viejo, nuevo, _etiqueta in COLUMNAS:
            with self.subTest(tabla=tabla, columna=viejo):
                self.assertEqual(TABLE_COLUMNS[tabla][i], nuevo)
        self.assertEqual(dict((t, len(TABLE_COLUMNS[t])) for t in TAMANOS), TAMANOS)

    def test_ningun_nombre_viejo(self):
        viejos = set(c[2] for c in COLUMNAS)
        self.assertEqual(len(viejos), 24)
        self.assertEqual([(t, c) for t, cols in TABLE_COLUMNS.items() for c in cols if c in viejos], [])

    def test_sin_columnas_repetidas_en_una_tabla(self):
        for tabla, cols in TABLE_COLUMNS.items():
            self.assertEqual(len(cols), len(set(cols)), tabla)


class TestEtiquetas(unittest.TestCase):
    def test_sin_claves_repetidas_en_el_codigo(self):
        """Python acepta una clave repetida en un diccionario literal y se queda con la última, sin avisar."""
        with open(X.__file__, encoding='utf-8') as fh:
            arbol = ast.parse(fh.read())
        dic = [n.value for n in arbol.body if isinstance(n, ast.Assign) and
               [getattr(t, 'id', '') for t in n.targets] == ['COLUMN_LABELS']]
        self.assertEqual(len(dic), 1)
        claves = [ast.literal_eval(k) for k in dic[0].keys]
        self.assertEqual([k for k, n in collections.Counter(claves).items() if n > 1], [])
        self.assertEqual(set(claves), set(X.COLUMN_LABELS))

    def test_cubre_todas_las_columnas(self):
        columnas = set(c for cols in TABLE_COLUMNS.values() for c in cols)
        self.assertEqual(sorted(columnas - set(X.COLUMN_LABELS)), [])
        for c in columnas:
            self.assertTrue(all(X.COLUMN_LABELS[c]), c)
        self.assertEqual([c[2] for c in COLUMNAS if c[2] in X.COLUMN_LABELS], [])

    def test_la_etiqueta_del_excel_no_cambia(self):
        for _tabla, _i, _viejo, nuevo, etiqueta in COLUMNAS:
            self.assertEqual(X.column_label(nuevo), etiqueta, nuevo)


class TestCorrida(unittest.TestCase):
    """Una corrida con rutas de configuración (ASA e IOS) y en ejecución (EdgeOS)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='columnas_')
        cls.addClassCleanup(shutil.rmtree, cls.tmp, ignore_errors=True)
        cls.entrada = os.path.join(cls.tmp, 'in')
        os.makedirs(cls.entrada)
        for f in ('int_asa_fw2.txt', 'int_ios_sw2.txt', 'int_edge_r2.txt', 'int_router.db'):
            shutil.copy(os.path.join(ENTRADAS, f), cls.entrada)
        cls.salida = os.path.join(cls.tmp, 'out')
        N.run_pipeline(N.Options([cls.entrada], cls.salida, quiet=True))
        cls.tablas = os.path.join(cls.salida, 'export', 'tables')

    def paquete_160(self, nombre):
        """Copia del paquete con las tablas, las columnas y los valores como los escribía la 1.6.0."""
        dest = os.path.join(self.tmp, nombre)
        shutil.copytree(os.path.join(self.salida, 'export'), dest)
        tdir = os.path.join(dest, 'tables')
        for tabla, cols in TABLE_COLUMNS.items():
            path = os.path.join(tdir, tabla + '.csv')
            filas = _leer_csv(path)
            viejas = dict((n, v) for t, _i, v, n, _e in COLUMNAS if t == tabla)
            os.remove(path)
            with open(os.path.join(tdir, TABLAS_160.get(tabla, tabla) + '.csv'), 'w', encoding='utf-8-sig',
                      newline='') as fh:
                w = csv.writer(fh)
                w.writerow([viejas.get(c, c) for c in cols])
                for r in filas:
                    w.writerow([VALORES_160.get((tabla, c), {}).get(r[c], r[c]) for c in cols])
        return dest

    def comparar(self, previo, nombre):
        run = N.run_pipeline(N.Options([self.entrada], os.path.join(self.tmp, nombre), quiet=True, diff=previo))
        return run.tables['changes']

    def test_encabezados_escritos(self):
        for tabla, cols in TABLE_COLUMNS.items():
            with open(os.path.join(self.tablas, tabla + '.csv'), encoding='utf-8-sig', newline='') as fh:
                self.assertEqual(next(csv.reader(fh)), cols, tabla)

    def test_diff_contra_la_160_sin_cambios(self):
        previo = self.paquete_160('v160')
        rutas = _leer_csv(os.path.join(previo, 'tables', 'routes.csv'))
        self.assertEqual(set(r['fuente'] for r in rutas), {'config', 'ejecucion'})
        self.assertIn('config_estatica', set(r['table'] for r in rutas))
        self.assertTrue(os.path.isfile(os.path.join(previo, 'tables', 'cambios.csv')))
        self.assertEqual(self.comparar(previo, 'd160'), [ALCANCE])
        with mock.patch.object(comparacion, 'LEGACY_COLUMNS', {}):   # sin traducir la columna sí habría cambios
            falsos = self.comparar(previo, 'd160_sin')
        self.assertEqual(falsos.pop(0), ALCANCE)
        self.assertEqual(set((r['category'], r['change']) for r in falsos), {('routes', 'removed')})
        self.assertEqual(len(falsos), len([r for r in rutas if r['fuente'] == 'config']))

    def quitar(self, previo, checks, tablas=('checks_coverage', 'finding_items', 'findings')):
        """Deja el paquete como si su versión no tuviera esas verificaciones."""
        for tabla in tablas:
            path = os.path.join(previo, 'tables', tabla + '.csv')
            filas = _leer_csv(path)
            with open(path, 'w', encoding='utf-8-sig', newline='') as fh:
                w = csv.DictWriter(fh, list(filas[0]))
                w.writeheader()
                w.writerows(r for r in filas if r['check'] not in checks)

    def test_diff_verificacion_que_el_previo_no_tenia(self):
        """180-A (D96): paquete de la 1.6.0 y de la 1.6.1 sin dos verificaciones: una sola fila y ningún added."""
        items = _leer_csv(os.path.join(self.tablas, 'finding_items.csv'))
        checks = sorted(set(r['check'] for r in items))[:2]
        n = len(set((r['device_id'], r['check'], r['object']) for r in items if r['check'] in checks))
        self.assertGreater(n, 1)
        fila = {'category': 'findings', 'device_id': '', 'change': 'summary', 'before': '', 'after': '',
                'object': '(%d findings from checks that the previous package did not have: %s)'
                          % (n, ', '.join(checks))}
        v161 = os.path.join(self.tmp, 'sin161')
        shutil.copytree(os.path.join(self.salida, 'export'), v161)
        for nombre, previo in (('161', v161), ('160', self.paquete_160('sin160'))):
            with self.subTest(previo=nombre):
                self.quitar(previo, checks)
                self.assertEqual(self.comparar(previo, 'dsin' + nombre), [ALCANCE, fila])

    def test_toda_verificacion_con_hallazgos_tiene_cobertura(self):
        cobertura = set(r['check'] for r in _leer_csv(os.path.join(self.tablas, 'checks_coverage.csv')))
        self.assertEqual(set(r['check'] for r in _leer_csv(os.path.join(self.tablas, 'finding_items.csv'))) - cobertura,
                         set())

    def test_diff_contra_un_paquete_de_hoy(self):
        self.assertEqual(self.comparar(os.path.join(self.salida, 'export.zip'), 'dhoy'), [ALCANCE])

    def test_ajuste_de_linea_por_hoja(self):
        """'condition' se ajusta en Findings (como antes 'condicion') y no en la hoja de comandos faltantes."""
        _nombres, hojas = N._xlsx_sheets(N._read_all_outputs(self.salida))
        def estilos(hoja, letra):
            return set(int(s) for s in re.findall(r'<c r="%s(?!1")\d+" s="(\d+)"' % letra, hojas[hoja]))
        est = X.XlsxStyles
        self.assertEqual(estilos(X.SHEET_FINDINGS, 'J') - {est.WRAP, est.WRAP_ALT}, set())
        self.assertEqual(estilos(X.SHEET_MISSING, 'C') - {est.CELL, est.CELL_ALT}, set())
        self.assertTrue(estilos(X.SHEET_FINDINGS, 'J') and estilos(X.SHEET_MISSING, 'C'))


class TestDiffVerificaciones(unittest.TestCase):
    """180-A (D96): diff_rows con verificaciones que el paquete anterior no tenía."""

    @staticmethod
    def item(check, objeto='x', equipo='sw1'):
        return {'device_id': equipo, 'check': check, 'object': objeto, 'severity': 'low'}

    def filas(self, cobertura, viejos, nuevos):
        previo = {'finding_items': viejos}
        if cobertura is not None:
            previo['checks_coverage'] = [{'device_id': 'sw1', 'check': c, 'evaluated': 'no'} for c in cobertura]
        return [(r['device_id'], r['object'], r['change'])
                for r in comparacion.diff_rows(previo, {'finding_items': nuevos})]

    def test_verificacion_nueva_una_fila(self):
        nuevos = [self.item('MG-13'), self.item('MG-12'), self.item('MG-12'), self.item('MG-12', 'y'),
                  self.item('MG-01', 'nuevo')]
        self.assertEqual(self.filas(['MG-01'], [self.item('MG-01', 'viejo')], nuevos), [
            ('sw1', 'MG-01 nuevo', 'added'), ('sw1', 'MG-01 viejo', 'removed'),
            ('', '(3 findings from checks that the previous package did not have: MG-12, MG-13)', 'summary')])

    def test_verificacion_no_evaluada_antes_si_se_lista(self):
        self.assertEqual(self.filas(['MG-01'], [], [self.item('MG-01')]), [('sw1', 'MG-01 x', 'added')])

    def test_sin_checks_coverage_como_antes(self):
        for cobertura in (None, []):
            with self.subTest(cobertura=cobertura):
                self.assertEqual(self.filas(cobertura, [], [self.item('MG-12')]), [('sw1', 'MG-12 x', 'added')])

    def test_no_cuenta_para_el_tope(self):
        nuevos = [self.item('MG-01')] + [self.item('MG-12', str(i)) for i in range(3)]
        with mock.patch.object(comparacion, 'DIFF_CAP', 1):
            self.assertEqual([c for _d, _o, c in self.filas(['MG-01'], [], nuevos)], ['added', 'summary'])


class TestDiffFilas(unittest.TestCase):
    RUTA = {'device_id': 'r1', 'table': 'global', 'prefix': '10.9.0.0', 'prefix_len': '16', 'next_hop': '10.0.0.1'}

    def test_la_columna_se_traduce_antes_que_el_valor(self):
        self.assertEqual(comparacion._legacy('routes', dict(self.RUTA, fuente='ejecucion')),
                         dict(self.RUTA, data_source='runtime'))
        self.assertEqual(comparacion._legacy('routes', dict(self.RUTA, fuente='config')),
                         dict(self.RUTA, data_source='config'))

    def test_paquete_110_sin_la_columna(self):
        """Sin columna de origen (1.1.0), toda ruta previa cuenta como de ejecución, igual que antes."""
        nuevo = {'routes': [dict(self.RUTA, data_source='runtime')]}
        self.assertEqual(comparacion.diff_rows({'routes': [dict(self.RUTA)]}, nuevo), [])
        otra = dict(self.RUTA, prefix='10.8.0.0')
        self.assertEqual(comparacion.diff_rows({'routes': [dict(self.RUTA), otra]}, nuevo),
                         [{'category': 'routes', 'device_id': 'r1', 'object': 'global 10.8.0.0 16 10.0.0.1',
                           'change': 'removed', 'before': '', 'after': ''}])


if __name__ == '__main__':
    unittest.main()
