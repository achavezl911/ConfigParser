# -*- coding: utf-8 -*-
"""Fase 2 (ConfigParser 1.1.0, Netcap 1.4.0): la ACP del FMC dentro de las verificaciones (docs/ARQUITECTURA.md §13).

Fixture sintético v2 (tests/acp/fixture/v2/, generado por generar_fixture_v2.py) con los mapas de muestra de Netcap
(tests/netcap/samples/maps): IT_USERS=IT, OT_SCADA=OT, OT_DMZ=OT-DMZ, OUTSIDE=EXTERNAL.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import contextlib
import csv
import io
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(os.path.dirname(HERE))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import netcap_parser as N  # noqa: E402
from motor.manejador_acp import ManejadorACP  # noqa: E402

V2 = os.path.join(HERE, 'fixture', 'v2')
MUESTRAS = os.path.join(RAIZ, 'tests', 'netcap', 'samples')
MAPAS = os.path.join(MUESTRAS, 'maps')
PLANTA = 'acp-acp-planta'
OFICINAS = 'acp-acp-oficinas'

# Resultados esperados del fixture v2: (verificación, equipo, objeto = número de regla, severidad).
# Es la lista COMPLETA de ocurrencias de los equipos virtuales y de los destinos de ACP-Planta.
ESPERADO = sorted([
    # 5 AnyAny-IT-OT: any-any de IT a OT
    ('FW-01', PLANTA, '5', 'critical'),
    # 2 Modbus-IT-OT: Modbus de IT a OT
    ('FW-10', PLANTA, '2', 'high'),
    # 7 Historiador-FQDN: cualquier puerto de IT a OT (1.8.0); 5 no, porque ya tiene FW-01
    ('FW-13', PLANTA, '7', 'medium'),
    # 3 Telnet-DMZ-Planta y 15 Telnet-Posterior: Telnet entre OT-DMZ y OT
    ('FW-04', PLANTA, '3', 'high'),
    ('FW-04', PLANTA, '15', 'high'),
    # 14 Telnet-Viejo (disable): hallazgos informativos (D14)
    ('FW-04', PLANTA, '14', 'informational'),
    ('FW-06', PLANTA, '14', 'informational'),
    # 8 Sin-Registro-Permiso: permiso sin campos de registro
    ('FW-05', PLANTA, '8', 'medium'),
    # 9 Sin-IPS-DMZ: permiso OT-DMZ -> IT sin política de intrusión
    ('FW-06', PLANTA, '9', 'medium'),
    # 10 Web-Usuarios-Dup (redundante) y 11 Bloqueo-Conflicto (conflicto), sombreadas por 1 Web-Usuarios
    ('FW-03', PLANTA, '10', 'medium'),
    ('FW-03', PLANTA, '11', 'medium'),
    # 6 AnyAny-Usuarios-Identidad: registro activo y sin eventos
    ('FL-05', PLANTA, '6', 'low'),
    # ACP-Oficinas: acción por defecto Intrusion Prevention
    ('FW-09', OFICINAS, 'default action', 'critical'),
    # flujo del CSV por la regla any-any del PDF en el destino lab-ftd-11 (D18)
    ('FL-03', 'lab-ftd-11', '10.10.10.40 -> 10.20.30.50/8080', 'high'),
])


def _leer_csv(path):
    with open(path, encoding='utf-8-sig', newline='') as fh:
        return list(csv.DictReader(fh))


def _correr(entradas, salida, extra=(), manejador=ManejadorACP):
    entrada = os.path.join(salida + '_in')
    os.makedirs(entrada)
    for e in entradas:
        shutil.copy(e, entrada)
    args = ['--input', entrada, '--output', salida, '--zones', os.path.join(MAPAS, 'zones_map.csv'),
            '--networks', os.path.join(MAPAS, 'networks_map.csv')] + list(extra)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        opts = N.options_from_args(N.build_arg_parser().parse_args(args), external_handlers={'.pdf': manejador()})
        run, code = N.run_guarded(opts)
        if run is not None:
            N.print_console_summary(run)
    return run, code, out.getvalue()


def _v2(*nombres):
    return [os.path.join(V2, n) for n in nombres]


TODO_V2 = _v2('acp_planta_v2.pdf', 'acp_planta_v1.pdf', 'acp_oficinas.pdf', 'eventos_fmc.csv')


class TestFixtureV2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='fase2_')
        cls.corrida, cls.code, cls.consola = _correr(TODO_V2, os.path.join(cls.tmp, 'out'))
        t = os.path.join(cls.tmp, 'out', 'export', 'tables')
        cls.t = dict((n, _leer_csv(os.path.join(t, n + '.csv'))) for n in (
            'finding_items', 'findings', 'checks_coverage', 'devices', 'policy_rules', 'objects', 'files'))
        cls.items = [r for r in cls.t['finding_items']
                     if r['device_id'].startswith('acp-') or r['device_id'] in ('lab-ftd-11', 'lab-ftd-12')]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def cov(self, did, check):
        return [c for c in self.t['checks_coverage'] if c['device_id'] == did and c['check'] == check][0]

    def test_codigo_0(self):
        self.assertEqual(self.code, 0, self.consola)

    def test_resultados_esperados_por_verificacion(self):
        obtenido = sorted((r['check'], r['device_id'], r['object'], r['severity']) for r in self.items)
        self.assertEqual(obtenido, ESPERADO)

    def test_lo_que_no_debe_dispararse(self):
        planta = dict(((r['check'], r['object']) for r in self.items if r['device_id'] == PLANTA))
        # 6: any-any con Users y URLs (capa 7) no es FW-01; 7: destino FQDN no es FW-01 ni queda sombreada por 5
        for obj in ('6', '7'):
            self.assertNotIn(('FW-01', obj), planta)
        self.assertNotIn(('FW-03', '7'), planta)
        # 8: no sombreada aunque 6 (any-any) la cubriría: 6 tiene capa 7; 12: otra zona de origen que 1;
        # 15: la única regla anterior que la cubre es 14, marcada "(disable)"; 5: 4 es Monitor (no termina)
        for obj in ('8', '12', '15', '5'):
            self.assertNotIn(('FW-03', obj), planta)
        # 4 Monitor y 13 Trust (mismo dominio) sin hallazgos
        self.assertEqual([k for k in planta if k[1] in ('4', '13')], [])
        # 2 y 3 tienen solo Defense Center (sin Beginning ni End): no evaluables para FL-05
        self.assertNotIn(('FL-05', '2'), planta)
        # la versión anterior (acp_planta_v1.pdf) no se evalúa
        self.assertFalse([r for r in self.t['finding_items'] if 'Regla-Antigua' in r['description']])

    def test_d12_version_mas_reciente(self):
        dev = [d['device_id'] for d in self.t['devices'] if d['platform'] == 'cisco_fmc_acp']
        self.assertEqual(sorted(dev), [OFICINAS, PLANTA])
        f = dict((r['file'], r) for r in self.t['files'])
        self.assertIn('replaced by acp_planta_v2.pdf (newer according to Last Modified)',
                      f['acp_planta_v1.pdf']['message'])
        self.assertEqual(f['acp_planta_v1.pdf']['devices'], '')
        self.assertIn('virtual device acp-acp-planta', f['acp_planta_v2.pdf']['message'])
        with open(os.path.join(self.tmp, 'out', 'export', 'reports', 'summary.md'), encoding='utf-8') as fh:
            resumen = fh.read()
        self.assertIn('| acp_planta_v1.pdf | ACP-Planta | 1 | 1 | 0 | OK | acp/acp_planta_v1.xlsx | '
                      'replaced by acp_planta_v2.pdf |', resumen)
        self.assertIn('ACP policies evaluated: 2 (replaced by a newer version 1, evaluated from the CLI 0, '
                      'with ERROR validation 0)', self.consola)

    def test_d14_disable(self):
        for r in self.items:
            if r['object'] == '14':
                self.assertEqual(r['severity'], 'informational')
                self.assertIn('rule marked as disabled in its name', r['domain_note'])
        self.assertIn('1 marked "(disable)"', self.cov(PLANTA, 'FW-01')['reason'])
        self.assertIn('the PDF does not show whether the rule is enabled', self.cov(PLANTA, 'FW-01')['reason'])
        self.assertIn('are not considered for shadowing', self.cov(PLANTA, 'FW-03')['reason'])

    def test_d16_confianza(self):
        for r in self.items:
            if r['device_id'].startswith('acp-'):
                self.assertEqual(r['confidence'], 'inferred' if r['check'] == 'FL-05' else 'confirmed by config',
                                 r)

    def test_d17_fl05(self):
        r = [x for x in self.items if x['check'] == 'FL-05'][0]
        self.assertIn('Rule "AnyAny-Usuarios-Identidad" with no connections in the exported FMC events '
                      '(169 events from lab-ftd-11, lab-ftd-12; period 2026-11-28 08:00:00 – 2026-11-30 18:30:00)',
                      r['description'])
        c = self.cov(PLANTA, 'FL-05')
        self.assertEqual(c['evaluated'], 'yes')
        self.assertIn('6 rules with logging enabled; 9 without logging enabled cannot be evaluated', c['reason'])
        o = self.cov(OFICINAS, 'FL-05')   # sin eventos de lab-ftd-13
        self.assertEqual((o['evaluated'], o['reason']),
                         ('no', 'no FMC connection events from the target devices (lab-ftd-13)'))

    def test_d19_y_no_aplica(self):
        c = self.cov(PLANTA, 'FW-02')
        self.assertEqual(c['evaluated'], 'no')
        self.assertIn('see FL-05', c['reason'])
        for chk in ('MG-01', 'ST-01', 'RT-01', 'SEC-01', 'FW-11', 'FW-12'):
            self.assertTrue(self.cov(PLANTA, chk)['reason'].startswith('not applicable'), chk)
        for chk in ('FW-07', 'FW-08'):
            self.assertIn('has no NAT rules', self.cov(PLANTA, chk)['reason'])
        n = sum(1 for c in self.t['checks_coverage'] if c['device_id'] == PLANTA)
        self.assertEqual(n, len(N.CHECKS))
        self.assertEqual(len(N.CHECKS), 52)

    def test_tablas(self):
        d = [x for x in self.t['devices'] if x['device_id'] == PLANTA][0]
        self.assertEqual((d['hostname'], d['platform'], d['platform_source'], d['source_files']),
                         ('ACP-Planta', 'cisco_fmc_acp', 'PDF ACP', 'acp_planta_v2.pdf'))
        self.assertTrue(d['manager'].startswith('host=FMC'))
        pr = [x for x in self.t['policy_rules'] if x['device_id'] == PLANTA]
        self.assertEqual(len(pr), 15)
        r10 = [x for x in pr if x['rule_id'] == '10'][0]
        self.assertEqual((r10['rule_name'], r10['src_networks'], r10['dst_ports'], r10['hits_acl'],
                          r10['hits_policy'], r10['shadowed_by'], r10['log_dc'], r10['log_end']),
                         ('Web-Usuarios-Dup', '10.10.10.21', 'TCP (6):443', '', '', '1', 'Yes', 'No'))
        self.assertTrue(re.match(r'^acp_planta_v2\.pdf:p\.\d+$', r10['source_ref']), r10['source_ref'])
        obj = [x for x in self.t['objects'] if x['device_id'] == PLANTA and x['name'] == 'RANGO-PLC'][0]
        self.assertEqual(obj['members'], '10.20.30.10-10.20.30.20')
        self.assertTrue(obj['source_ref'].startswith('acp_planta_v2.pdf:p.'))
        it = [x for x in self.items if x['check'] == 'FW-01'][0]
        self.assertEqual(it['file'], 'acp_planta_v2.pdf')
        self.assertTrue(it['line'].startswith('p.'))
        fw03 = dict((x['object'], x['description']) for x in self.items if x['check'] == 'FW-03')
        self.assertEqual(fw03['10'], 'Rule "Web-Usuarios-Dup" shadowed (redundant) by: 1 "Web-Usuarios".')
        self.assertEqual(fw03['11'], 'Rule "Bloqueo-Conflicto" shadowed (conflicting) by: 1 "Web-Usuarios".')


class TestCliGana(unittest.TestCase):
    """D13: el FTD de muestra lab-ftd-01 trae show access-control-config de LAB-ACP; acp_lab.pdf no se evalúa."""

    def test_cli_gana(self):
        tmp = tempfile.mkdtemp(prefix='fase2_')
        try:
            run, code, consola = _correr([os.path.join(MUESTRAS, 'inputs', '01_ftd_lab-ftd-01.txt')] +
                                         _v2('acp_lab.pdf'), os.path.join(tmp, 'out'))
            t = os.path.join(tmp, 'out', 'export', 'tables')
            devs = [d['device_id'] for d in _leer_csv(os.path.join(t, 'devices.csv'))]
            self.assertEqual(devs, ['lab-ftd-01'])
            f = [r for r in _leer_csv(os.path.join(t, 'files.csv')) if r['file'] == 'acp_lab.pdf'][0]
            self.assertIn('the CLI of lab-ftd-01 has the same policy (show access-control-config); the CLI wins',
                          f['message'])
            with open(os.path.join(tmp, 'out', 'export', 'reports', 'summary.md'), encoding='utf-8') as fh:
                resumen = fh.read()
            self.assertIn('not evaluated: the CLI of lab-ftd-01 has the same policy', resumen)
            self.assertIn('evaluated from the CLI 1', consola)
            # sin el FTD capturado, la misma política sí se evalúa desde el PDF
            run, code, consola = _correr(_v2('acp_lab.pdf'), os.path.join(tmp, 'out2'))
            devs = [d['device_id'] for d in _leer_csv(os.path.join(tmp, 'out2', 'export', 'tables', 'devices.csv'))]
            self.assertEqual(devs, ['acp-lab-acp'])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


SECRETO = 'CANARY-ftd-failover-key'   # valor que Netcap redacta en 01_ftd_lab-ftd-01.txt
IP_POLITICA = '10.20.30.40'


class AnyMasNoResuelto(ManejadorACP):
    """C7: el destino de 7 Historiador-FQDN pasa a ser any más un FQDN (sin resolver)."""

    def procesar(self, ruta, nombre):
        res = ManejadorACP.procesar(self, ruta, nombre)
        if res.get('carga') is not None:
            for r in res['carga']['rep'].rules:
                if r.name == 'Historiador-FQDN':
                    r.fields['Destination Networks'] = ['any', 'FQDN-HISTORIADOR']
        return res


class TestAnyAbsorbeNoResuelto(unittest.TestCase):
    """C7: un campo con any literal y un objeto sin resolver es any para FW-01, el sombreado y FL-03."""

    def test_any_mas_no_resuelto(self):
        tmp = tempfile.mkdtemp(prefix='fase2_')
        try:
            _run, code, consola = _correr(TODO_V2, os.path.join(tmp, 'out'), (), AnyMasNoResuelto)
            self.assertEqual(code, 0, consola)
            items = _leer_csv(os.path.join(tmp, 'out', 'export', 'tables', 'finding_items.csv'))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        obtenido = sorted((r['check'], r['device_id'], r['object'], r['severity']) for r in items
                          if r['device_id'].startswith('acp-') or r['device_id'] in ('lab-ftd-11', 'lab-ftd-12'))
        sin_fw13 = [x for x in ESPERADO if x[0] != 'FW-13']   # 1.8.0: con FW-01, la regla 7 ya no da FW-13
        self.assertEqual(obtenido, sorted(sin_fw13 + [
            ('FW-01', PLANTA, '7', 'critical'),   # any-any de IT a OT
            ('FW-03', PLANTA, '7', 'medium'),     # sombreada (redundante) por 5 AnyAny-IT-OT
            ('FL-03', 'lab-ftd-12', '10.10.10.41 -> 10.20.30.60/443', 'high'),   # su flujo del CSV (D18)
        ]))
        fw03 = [r for r in items if r['check'] == 'FW-03' and r['object'] == '7'][0]
        self.assertIn('5 "AnyAny-IT-OT"', fw03['description'])


class Renombra(ManejadorACP):
    """Política con una IPv4 en el nombre y un secreto conocido de las capturas en el nombre de una regla."""

    def procesar(self, ruta, nombre):
        res = ManejadorACP.procesar(self, ruta, nombre)
        if res.get('carga') is not None:
            rep = res['carga']['rep']
            rep.policy['Name'] = IP_POLITICA + '_' + rep.policy.get('Name', '')
            rep.rules[0].name = 'Regla ' + SECRETO
        return res


class TestSeudonimizacionYAutochequeo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='fase2_')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def entradas(self):
        return [os.path.join(MUESTRAS, 'inputs', '01_ftd_lab-ftd-01.txt')] + TODO_V2

    def test_sin_ipv4_reales_ni_secreto(self):
        out = os.path.join(self.tmp, 'out')
        run, code, consola = _correr(self.entradas(), out, ['--pseudonymize'], Renombra)
        self.assertEqual(code, 0, consola)
        # IPv4 de los objetos y reglas del fixture (y la del nombre de la política)
        ips = {'10.10.10.0', '10.20.30.0', '10.20.40.20', '203.0.113.10', '10.20.30.10', '10.20.30.20',
               '10.10.10.21', '10.20.40.21', '198.51.100.0', IP_POLITICA}
        with zipfile.ZipFile(os.path.join(out, 'export.zip')) as z:
            for n in z.namelist():
                for ip in ips:
                    self.assertNotIn(ip, n)
                data = z.read(n)
                blobs = [data]
                if n.endswith('.xlsx'):
                    with zipfile.ZipFile(io.BytesIO(data)) as x:
                        blobs = [x.read(m) for m in x.namelist()]
                for b in blobs:
                    txt = b.decode('utf-8', 'replace')
                    self.assertNotIn(SECRETO, txt, n)
                    for ip in ips:
                        self.assertIsNone(re.search(r'(?<![\d.])%s(?![\d])' % re.escape(ip), txt), (n, ip))
        devs = [d['device_id'] for d in _leer_csv(os.path.join(out, 'export', 'tables', 'devices.csv'))]
        virt = [d for d in devs if d.startswith('acp-')]
        self.assertEqual(len(virt), 2)
        for d in virt:
            self.assertTrue(re.match(r'^acp-n[0-9a-f]{6}\.40_', d), d)
            self.assertTrue(os.path.isfile(os.path.join(out, 'export', 'devices', '%s.md' % d)))
        pr = _leer_csv(os.path.join(out, 'export', 'tables', 'policy_rules.csv'))
        self.assertTrue([r for r in pr if '<REDACTED' in r['rule_name']])
        # FL-03 sigue funcionando con seudónimos (los destinos no llevan IP)
        items = _leer_csv(os.path.join(out, 'export', 'tables', 'finding_items.csv'))
        self.assertTrue([r for r in items if r['check'] == 'FL-03' and r['device_id'] == 'lab-ftd-11'])

    def test_autochequeo_cubre_policy_rules(self):
        """Si las tablas nuevas no se redactaran, el autochequeo lo detecta (código 3, sin paquete)."""
        out = os.path.join(self.tmp, 'out')

        def sin_redaccion(self_, text):
            return self_.pseudo.apply(text) if self_.pseudo is not None else text
        with mock.patch.object(N.Exporter, '_csv_chunk', sin_redaccion):
            run, code, consola = _correr(self.entradas(), out, ['--pseudonymize'], Renombra)
        self.assertEqual(code, 3, consola)
        self.assertFalse(os.path.exists(os.path.join(out, 'export.zip')))
        self.assertIn('tables/policy_rules.csv', consola)
        self.assertNotIn(SECRETO, consola)


if __name__ == '__main__':
    unittest.main()
