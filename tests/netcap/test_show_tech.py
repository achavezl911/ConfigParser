# -*- coding: utf-8 -*-
"""
Pruebas de Netcap 1.6.0 (ConfigParser 1.3.0): show tech-support por secciones (D22-D25).

Ejecutar desde la raíz del repositorio:
    python -m unittest tests/netcap/test_show_tech.py

Fixtures sintéticos en tests/netcap/fixtures_v130/inputs (datos inventados, nombres lab-*, IP privadas):
  a_tech_ios122_sin_prompt.txt          IOS 12.2, Catalyst 3750-X en stack, CRLF, sin prompt inicial ('sh tech'),
                                        prompt solo al final
  b_tech_iosxe16_con_prompt.txt         IOS-XE 16.12, 'term le 0' suelto con basura de terminal, 'lab-sw-62#sh tech'
                                        y cierre 'lab-sw-62#exit'
  c_tech_mayusculas_sin_prompt_final.txt 'SH TECH', sin prompt inicial ni final: el nombre sale de la configuración
  d_texto_sin_prompt.txt                negativo: texto sin prompt que no es un show tech (sigue omitido)
  e_encabezado_fuera_de_tech.txt        negativo: salida normal con líneas con forma de encabezado (no se parte)
"""

import collections
import contextlib
import csv
import io
import os
import shutil
import sys
import tempfile
import time
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
MOTOR = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'motor')
if MOTOR not in sys.path:
    sys.path.insert(0, MOTOR)

import netcap_parser as N  # noqa: E402

FIX = os.path.join(HERE, 'fixtures_v130', 'inputs')
A = 'a_tech_ios122_sin_prompt.txt'
B = 'b_tech_iosxe16_con_prompt.txt'
C = 'c_tech_mayusculas_sin_prompt_final.txt'
D = 'd_texto_sin_prompt.txt'
E = 'e_encabezado_fuera_de_tech.txt'
SECRETO_LOGGING = 'Zq7-Inventada-Logging-4417'     # comando de configuración registrado en show logging de (a)
HASH_ENABLE = 'Lb7qGm2XcV9pRt4WsZ1yHk8NdJ3fUe6QaMo5BiTxEl0'   # enable secret 4 sin remover en (a)

# Secciones de cada muestra: (línea de inicio, comando, estado, parser). La línea es la del encabezado en el archivo.
ESPERADO_A = [
    (1, 'sh tech', 'control', ''),
    (3, 'show clock', 'parsed', 'parse_show_clock'),
    (7, 'show version', 'parsed', 'parse_cisco_show_version'),
    (63, 'show running-config', 'parsed', 'parse_cisco_running_config'),
    (183, 'show stacks', 'tech_section', ''),
    (200, 'show interfaces', 'parsed', 'parse_interface_detail'),
    (247, 'show interfaces status', 'parsed', 'parse_ios_int_status'),
    (260, 'show interfaces switchport', 'tech_section', ''),
    (283, 'show interfaces trunk', 'parsed', 'parse_interfaces_trunk'),
    (299, 'show vlan', 'parsed', 'parse_vlan_brief'),
    (319, 'show spanning-tree', 'parsed', 'parse_stp'),
    (343, 'show spanning-tree summary', 'tech_section', ''),
    (359, 'show etherchannel summary', 'parsed', 'parse_port_channel'),
    (376, 'show mac-address-table', 'parsed', 'parse_mac_table'),
    (392, 'show mac-address-table count', 'parsed', 'parse_mac_table'),
    (404, 'show cdp neighbors detail', 'parsed', 'parse_cdp_detail'),
    (438, 'show inventory', 'parsed', 'parse_inventory'),
    (452, 'show switch detail', 'parsed', 'parse_show_switch'),
    (471, 'show switch stack-ring speed', 'tech_section', ''),
    (479, 'show buffers', 'tech_section', ''),
    (492, 'show logging', 'tech_section', ''),
    (507, 'remote command all show platform port-asic stats drop', 'tech_section', ''),
    (527, 'remote command all show mac-address-table count', 'tech_section', ''),
    (547, 'show platform spanning-tree synchronization detail', 'tech_section', ''),      # encabezado recortado
    (555, 'show controllers ethernet-controller tengigabitethernet1/1/1 phy detail', 'tech_section', ''),  # sin guiones
]
ESPERADO_B = [
    (2, 'sh tech', 'control', ''),
    (4, 'show clock', 'parsed', 'parse_show_clock'),
    (8, 'show version', 'parsed', 'parse_cisco_show_version'),
    (52, 'show version running', 'tech_section', ''),
    (64, 'show running-config', 'parsed', 'parse_cisco_running_config'),
    (171, 'show switch', 'parsed', 'parse_show_switch'),
    (184, 'show redundancy', 'parsed', 'parse_show_redundancy'),
    (213, 'show redundancy switchover history', 'parsed', 'parse_show_redundancy'),
    (221, 'show interfaces status', 'parsed', 'parse_ios_int_status'),
    (231, 'show interfaces history', 'parsed', 'parse_interface_detail'),
    (247, 'show cdp neighbor', 'parsed', 'parse_cdp_kv_ise'),
    (260, 'show lldp neighbors', 'parsed', 'parse_lldp_brief_dell'),
    (273, 'show mac address-table', 'parsed', 'parse_mac_table'),
    (287, 'show inventory', 'parsed', 'parse_inventory'),
    (301, 'show license udi', 'tech_section', ''),
    (310, 'show env all', 'tech_section', ''),
    (319, 'show power inline', 'tech_section', ''),
    (329, 'show vtp status', 'tech_section', ''),
    (339, 'show sdm prefer', 'tech_section', ''),
    (348, 'show platform software fed switch active ifm mappings', 'tech_section', ''),
    (355, 'show memory statistics', 'tech_section', ''),
    (363, 'show logging', 'tech_section', ''),
    (374, 'exit', 'control', ''),
]
ESPERADO_C = [
    (3, 'SH TECH', 'control', ''),
    (5, 'show clock', 'parsed', 'parse_show_clock'),
    (9, 'show running-config', 'parsed', 'parse_cisco_running_config'),
    (75, 'show version', 'parsed', 'parse_cisco_show_version'),
    (100, 'show interfaces status', 'parsed', 'parse_ios_int_status'),
    (109, 'show vlan brief', 'parsed', 'parse_vlan_brief'),
    (122, 'show cdp neighbors detail', 'parsed', 'parse_cdp_detail'),
    (138, 'show mac address-table', 'parsed', 'parse_mac_table'),
    (151, 'show logging', 'tech_section', ''),
]
# Secciones sin parser cuya salida sí va a raw_sanitized/ (lista de permitidos TECH_RAW_SAFE_RES)
CRUDO_PERMITIDO = {'show interfaces switchport', 'show spanning-tree summary', 'show switch stack-ring speed',
                   'show version running', 'show env all', 'show power inline', 'show vtp status', 'show sdm prefer'}


def correr(rutas, salida):
    return N.run_pipeline(N.Options(rutas, salida, include_raw=True, quiet=True, run_time=N.SELFTEST_RUN_TIME))


def leer_tabla(salida, nombre):
    with open(os.path.join(salida, 'export', 'tables', nombre + '.csv'), encoding='utf-8-sig') as fh:
        return list(csv.DictReader(fh))


def textos_del_paquete(salida):
    """{ruta: texto} de todo lo escrito en la corrida (export/, local_only/ y el interior de export.zip y .xlsx)."""
    out = {}
    for root, _d, files in os.walk(salida):
        for f in files:
            p = os.path.join(root, f)
            with open(p, 'rb') as fh:
                data = fh.read()
            if f.endswith(('.zip', '.xlsx')):
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    for n in z.namelist():
                        d = z.read(n)
                        if n.endswith('.xlsx'):
                            with zipfile.ZipFile(io.BytesIO(d)) as x:
                                for m in x.namelist():
                                    out['%s!%s!%s' % (p, n, m)] = x.read(m).decode('utf-8', 'replace')
                        else:
                            out['%s!%s' % (p, n)] = d.decode('utf-8', 'replace')
            else:
                out[p] = data.decode('utf-8', 'replace')
    return out


class _ConCorrida(unittest.TestCase):
    """Una corrida de (a)+(b)+(c) juntas (código 0) compartida por las pruebas de la clase."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='nc_tech_')
        cls.salida = os.path.join(cls.tmp, 'abc')
        cls.corrida = correr([os.path.join(FIX, x) for x in (A, B, C)], cls.salida)
        # Las filas se comparan como las ve el cliente: los CSV escritos en export/tables/
        cls.t = dict((n[:-4], leer_tabla(cls.salida, n[:-4]))
                     for n in os.listdir(os.path.join(cls.salida, 'export', 'tables')) if n.endswith('.csv'))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def cmds(self, device):
        return [(int(c['line_start']), c['command'], c['status'], c['parser'])
                for c in self.t['commands'] if c['device_id'] == device]

    def fila(self, tabla, device, **kw):
        rows = [r for r in self.t[tabla] if r['device_id'] == device and
                all(str(r.get(k)) == str(v) for k, v in kw.items())]
        self.assertEqual(len(rows), 1, '%s %s %r: %d filas' % (tabla, device, kw, len(rows)))
        return rows[0]

    def hallazgos(self, device):
        return sorted(f['check'] for f in self.t['findings'] if f['device_id'] == device)


class TestCorridaConjunta(_ConCorrida):
    def test_codigo_0_tres_equipos_sin_advertencias(self):
        self.assertEqual(self.corrida.exit_code, 0)
        self.assertEqual(self.corrida.warnings, 0)
        self.assertEqual(sorted(d['device_id'] for d in self.t['devices']), ['lab-sw-61', 'lab-sw-62', 'lab-sw-63'])
        self.assertEqual([f['status'] for f in self.t['files']], ['parsed'] * 3)
        self.assertEqual(self.corrida.secret_scan['result'], 'ok')

    def test_conteo_de_estados(self):
        cnt = collections.Counter(c['status'] for c in self.t['commands'])
        self.assertEqual(dict(cnt), {'control': 4, 'parsed': 33, 'tech_section': 20})

    def test_consola_cuenta_tech_section(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            N.print_console_summary(self.corrida)
        txt = out.getvalue()
        self.assertIn('Commands: control=4, parsed=33, tech_section=20', txt)
        self.assertIn('Input files: 3 (parsed 3, skipped or with errors 0)', txt)
        self.assertNotIn('Details per file', txt)   # solo cuando hay archivos omitidos

    def test_tech_section_no_es_sin_parser_en_reportes(self):
        with open(os.path.join(self.salida, 'export', 'reports', 'coverage.md'), encoding='utf-8') as fh:
            cob = fh.read()
        self.assertNotIn('### Sin parser', cob)
        self.assertIn('tech_section=10', cob)


class TestMuestraA(_ConCorrida):
    """(a) IOS 12.2, stack, sin prompt inicial, CRLF, prompt solo al final."""

    def test_secciones(self):
        self.assertEqual(self.cmds('lab-sw-61'), ESPERADO_A)

    def test_equipo(self):
        d = self.fila('devices', 'lab-sw-61')
        self.assertEqual((d['hostname'], d['platform'], d['model'], d['sw_version']),
                         ('lab-sw-61', 'cisco_ios', 'WS-C3750X-48P', '12.2(55)SE12'))
        self.assertEqual(d['hostname_source'], 'show version')   # 'lab-sw-61 uptime is ...'
        self.assertEqual(d['config_complete'], 'yes')            # show running-config dentro del show tech
        self.assertEqual(d['serials'], 'FDO1111A0AA;FDO1111A0AB')
        self.assertEqual(d['ha_mode'], 'stack (2)')
        self.assertEqual(d['clock'], '.17:32:29.271 MX Tue Mar 12 2024')   # show clock con punto inicial

    def test_interfaces_vlan_vecinos_mac(self):
        r = self.fila('interfaces', 'lab-sw-61', interface='Vlan99')
        self.assertEqual((r['ipv4'], r['prefix_len']), ('10.61.99.11', '24'))
        r = self.fila('interfaces', 'lab-sw-61', interface='GigabitEthernet1/0/2')
        self.assertEqual((r['oper_status'], r['vlan'], r['description']), ('err-disabled', '20', 'CAM-LAB-02'))
        r = self.fila('interfaces', 'lab-sw-61', interface='Port-channel1')
        self.assertEqual(r['vlan'], 'trunk (allowed 10,20,99)')
        self.assertIn('a_tech_ios122_sin_prompt.txt:287', r['source_ref'])   # línea real de show interfaces trunk
        r = self.fila('vlans', 'lab-sw-61', vlan='10')
        self.assertEqual((r['name'], r['ports'], r['source_ref']),
                         ('LAB-USUARIOS', 'Gi1/0/1;Gi2/0/1', 'a_tech_ios122_sin_prompt.txt:305'))
        r = self.fila('neighbors', 'lab-sw-61', local_interface='GigabitEthernet1/1/1')
        self.assertEqual((r['protocol'], r['neighbor_id'], r['neighbor_ip'], r['remote_interface']),
                         ('cdp', 'lab-dist-01', '10.61.99.1', 'TenGigabitEthernet1/1/1'))
        r = self.fila('mac_table', 'lab-sw-61', mac='0050.56aa.1001')
        self.assertEqual((r['vlan'], r['type'], r['port'], r['source_ref']),
                         ('10', 'dynamic', 'Gi1/0/1', 'a_tech_ios122_sin_prompt.txt:386'))
        self.assertEqual(len([m for m in self.t['mac_table'] if m['device_id'] == 'lab-sw-61']), 5)
        r = self.fila('port_channels', 'lab-sw-61', port_channel='Po1')
        self.assertEqual((r['protocol'], r['members']), ('LACP', 'Gi1/1/1(P);Gi2/1/1(P)'))
        r = self.fila('stp', 'lab-sw-61', interface='Po1')
        self.assertEqual((r['role'], r['root_port']), ('Root', 'Port-channel1'))
        u = sorted((x['unit'], x['ha_role'], x['serial']) for x in self.t['units'] if x['device_id'] == 'lab-sw-61')
        self.assertEqual(u, [('switch 1', 'Master', 'FDO1111A0AA'), ('switch 2', 'Member', 'FDO1111A0AB')])

    def test_hallazgos(self):
        # MG-01 telnet en vty, MG-02 vty sin access-class, MG-03 'ip http server', MG-04 comunidad SNMP v2c,
        # MG-06 sin 'logging host', MG-11 reloj de 2024 frente a la hora fija de la prueba, ST-03 Gi1/0/2 err-disabled,
        # SEC-01 por el 'enable secret 4' que IOS no removió, MG-07 por ese mismo tipo 4 (1.8.0, D-115) y por 'username lab …
        # secret 5 <removed>': la clave no se ve, pero el tipo sí, y el 5 es MD5 (1.8.0, D-107).
        self.assertEqual(self.hallazgos('lab-sw-61'),
                         ['MG-01', 'MG-02', 'MG-03', 'MG-04', 'MG-06', 'MG-07', 'MG-11', 'SEC-01', 'ST-03'])

    def test_removed_no_es_secreto_y_enable_secret_4_si(self):
        red = [(r['line'], r['type']) for r in self.t['redactions'] if r['device_id'] == 'lab-sw-61']
        self.assertEqual(red, [('84', 'enable_secret')])   # solo el 'enable secret 4'; los '<removed>' no
        self.assertNotIn('<removed>', self.corrida.secret_values)
        self.assertNotIn('<removed>', self.corrida.secret_candidates)
        with open(os.path.join(self.salida, 'export', 'configs_sanitized', 'lab-sw-61.txt'), encoding='utf-8') as fh:
            cfg = fh.read()
        self.assertIn('username lab privilege 15 secret 5 <removed>', cfg)
        self.assertIn('snmp-server community <removed> RO', cfg)
        self.assertIn('snmp-server host 10.0.0.5 informs version 2c <removed>', cfg)
        self.assertIn('enable secret 4 <REDACTED:', cfg)

    def test_secretos_en_ningun_archivo(self):
        self.assertIn(SECRETO_LOGGING, self.corrida.secret_candidates)   # el autochequeo lo vigila
        for valor in (SECRETO_LOGGING, HASH_ENABLE):
            hits = [p for p, txt in textos_del_paquete(self.salida).items() if valor in txt]
            self.assertEqual(hits, [], valor)

    def test_un_solo_equipo_por_archivo(self):
        # 'Switch#  Role ...', 'Switch#  Port 1 ...' (show switch detail) no son prompts
        f = [x for x in self.t['files'] if x['file'] == A][0]
        self.assertEqual(f['devices'], 'lab-sw-61')


class TestMuestraB(_ConCorrida):
    """(b) IOS-XE 16.12 con 'term le 0' suelto (basura de terminal) y prompt."""

    def test_secciones(self):
        self.assertEqual(self.cmds('lab-sw-62'), ESPERADO_B)   # 'term le0...' antes del prompt no es un comando

    def test_equipo(self):
        d = self.fila('devices', 'lab-sw-62')
        self.assertEqual((d['hostname'], d['platform'], d['model'], d['sw_version']),
                         ('lab-sw-62', 'cisco_iosxe', 'C9300-48P', '16.12.4'))
        self.assertEqual(d['hostname_source'], 'prompt')
        self.assertEqual(d['config_complete'], 'yes')
        f = [x for x in self.t['files'] if x['file'] == B][0]
        self.assertEqual(f['devices'], 'lab-sw-62')   # 'Switch#   Role', 'Switch#<TAB><TAB>UDI' no son prompts

    def test_filas(self):
        r = self.fila('interfaces', 'lab-sw-62', interface='TenGigabitEthernet1/1/1')
        self.assertEqual((r['vlan'], r['description'], r['port_status']), ('trunk', 'UPLINK-lab-core-01', 'connected'))
        # show interfaces history usa parse_interface_detail sin crear interfaces (salida de gráficas)
        self.assertEqual(sorted(i['interface'] for i in self.t['interfaces'] if i['device_id'] == 'lab-sw-62'),
                         ['GigabitEthernet0/0', 'GigabitEthernet1/0/1', 'GigabitEthernet1/0/2',
                          'GigabitEthernet2/0/1', 'TenGigabitEthernet1/1/1', 'Vlan1', 'Vlan99'])
        r = self.fila('neighbors', 'lab-sw-62', protocol='lldp')
        self.assertEqual((r['neighbor_id'], r['local_interface'], r['remote_interface']),
                         ('lab-core-01', 'Te1/1/1', 'Twe1/0/3'))
        r = self.fila('neighbors', 'lab-sw-62', protocol='cdp')
        self.assertEqual((r['neighbor_id'], r['remote_platform']), ('lab-core-01', 'C9500-24Y'))
        r = self.fila('mac_table', 'lab-sw-62', mac='0050.56bb.3021')
        self.assertEqual((r['vlan'], r['port']), ('30', 'Gi2/0/1'))
        u = sorted((x['unit'], x['ha_role'], x['ha_state']) for x in self.t['units'] if x['device_id'] == 'lab-sw-62')
        self.assertEqual(u, [('current processor', 'current', 'ACTIVE'), ('peer processor', 'peer', 'STANDBY HOT'),
                             ('switch 1', 'Active', 'Ready'), ('switch 2', 'Standby', 'Ready')])

    def test_hallazgos(self):
        # Configuración más cuidada: MG-04 (comunidad SNMP v2c), MG-07 (enable y usuario con 'secret 5 <removed>', MD5) y MG-11
        # (reloj de 2024); sin SEC-01: todo <removed>
        self.assertEqual(self.hallazgos('lab-sw-62'), ['MG-04', 'MG-07', 'MG-11'])
        self.assertEqual([r for r in self.t['redactions'] if r['device_id'] == 'lab-sw-62'], [])


class TestMuestraC(_ConCorrida):
    """(c) 'SH TECH' en mayúsculas, sin prompt inicial ni final: el nombre sale de la configuración."""

    def test_secciones(self):
        self.assertEqual(self.cmds('lab-sw-63'), ESPERADO_C)

    def test_equipo(self):
        d = self.fila('devices', 'lab-sw-63')
        self.assertEqual((d['hostname'], d['platform'], d['model'], d['sw_version']),
                         ('lab-sw-63', 'cisco_ios', 'WS-C2960X-48TS-L', '15.2(7)E8'))
        self.assertEqual(d['hostname_source'], 'config')   # no del nombre del archivo (no lo lleva)
        self.assertEqual(d['config_complete'], 'yes')

    def test_filas_y_hallazgos(self):
        r = self.fila('vlans', 'lab-sw-63', vlan='40')
        self.assertEqual((r['name'], r['ports']), ('LAB-OT-PLC', 'Gi1/0/1;Gi1/0/2'))
        r = self.fila('neighbors', 'lab-sw-63', protocol='cdp')
        self.assertEqual((r['neighbor_id'], r['local_interface'], r['neighbor_ip']),
                         ('lab-sw-61', 'GigabitEthernet1/0/52', '10.61.99.11'))
        self.assertEqual(sorted(m['mac'] for m in self.t['mac_table'] if m['device_id'] == 'lab-sw-63'),
                         ['0050.56cc.4001', '0050.56cc.4002'])
        # MG-02 vty sin access-class, MG-04 comunidad SNMP, MG-05 sin NTP, MG-07 'secret 5 <removed>', MG-11 reloj
        self.assertEqual(self.hallazgos('lab-sw-63'), ['MG-02', 'MG-04', 'MG-05', 'MG-07', 'MG-11'])


class TestCrudo(_ConCorrida):
    """D23: una sección sin parser fuera de la lista de permitidos no se copia a raw_sanitized/."""

    def test_raw_sanitized(self):
        base = os.path.join(self.salida, 'export', 'raw_sanitized')
        vistos = 0
        for dev, muestra, esperado in (('lab-sw-61', A, ESPERADO_A), ('lab-sw-62', B, ESPERADO_B),
                                       ('lab-sw-63', C, ESPERADO_C)):
            for linea, cmd, status, _parser in esperado:
                if status != 'tech_section':
                    continue
                p = os.path.join(base, dev, '%s_%d.txt' % (muestra, linea))
                with open(p, encoding='utf-8') as fh:
                    lineas = fh.read().splitlines()
                self.assertTrue(lineas[0].endswith('command: %s' % cmd), lineas[0])
                if cmd in CRUDO_PERMITIDO:
                    self.assertGreater(len([x for x in lineas[1:] if x.strip()]), 1, cmd)
                else:
                    self.assertEqual(lineas[1:], ['# <block omitted: show tech-support section without a parser>'], cmd)
                vistos += 1
        self.assertEqual(vistos, 20)

    def test_contenido_de_secciones_omitidas_en_ningun_archivo(self):
        textos = textos_del_paquete(self.salida)
        for marca in ('RxQueue 0 Drop Stats Slice0', 'Router Init', 'Interrupt Level 1', 'lsmpi_io',
                      'PID:C9300-48P,SN:FOC2222X0AB', 'Configured from console by lab on vty0'):
            self.assertEqual([p for p, t in textos.items() if marca in t], [], marca)


class TestNegativos(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='nc_tech_')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_d_texto_sin_prompt_sigue_omitido_con_mensaje(self):
        run = correr([os.path.join(FIX, D)], os.path.join(self.tmp, 'd'))
        self.assertEqual(run.exit_code, 2)
        self.assertEqual(run.tables['devices'], [])
        f = run.tables['files'][0]
        # 1.6.1 (161-H): el motivo es el texto fijo del veredicto del perfil («show clock» decorado: 1 comando)
        self.assertEqual((f['status'], f['message'], f['profile']), ('skipped_unsupported', N.MESSAGES['other'],
                                                                      'other'))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            N.print_console_summary(run)
        txt = out.getvalue()
        self.assertIn('  - d_texto_sin_prompt.txt: skipped_unsupported\n      No device prompts or known '
                      'configuration found. Each command must follow the device prompt', txt)
        self.assertIn('Details per file: export/tables/files.csv', txt)
        self.assertNotIn('Notas de la ventana', txt)   # nunca el contenido del archivo

    def test_e_encabezado_fuera_de_show_tech_no_parte(self):
        run = correr([os.path.join(FIX, E)], os.path.join(self.tmp, 'e'))
        cmds = [(int(c['line_start']), int(c['line_end']), c['command'], c['status']) for c in run.tables['commands']]
        self.assertEqual(cmds, [(1, 1, 'terminal length 0', 'control'),
                                (2, 25, 'show running-config', 'parsed'),
                                (26, 31, 'show logging', 'unparsed'),
                                (32, 35, 'show interfaces status', 'parsed'),
                                (36, 36, 'exit', 'control')])
        self.assertEqual([d['device_id'] for d in run.tables['devices']], ['lab-sw-64'])
        self.assertEqual(run.tables['devices'][0]['config_complete'], 'yes')   # el banner no cortó la configuración

    def _texto(self, nombre, texto, crlf=False):
        p = os.path.join(self.tmp, nombre)
        with open(p, 'wb') as fh:
            fh.write((texto.replace('\n', '\r\n') if crlf else texto).encode('utf-8'))
        return p

    def test_show_tech_despues_de_otra_linea_no_relaja(self):
        p = self._texto('notas.txt', 'Captura del switch\nsh tech\n------------------ show clock ------------------\n'
                                     '*10:01:02.003 UTC Thu Mar 14 2024\n')
        run = correr([p], os.path.join(self.tmp, 'o'))
        self.assertEqual(run.tables['files'][0]['status'], 'skipped_unsupported')

    def test_lineas_de_control_antes_de_sh_tech_sin_prompt(self):
        # 'term le0' con retrocesos y campanas, y 'terminal length 0', antes del 'sh tech' suelto: no cierran D24
        p = self._texto('captura_sw.txt', '\nterm le0\x08\x08 0\x07\x07\nterminal length 0\n\nsh tech\n\n'
                                          '------------------ show version ------------------\n'
                                          'Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version '
                                          '15.2(7)E8, RELEASE SOFTWARE (fc3)\n'
                                          'lab-sw-67 uptime is 1 day, 2 hours, 3 minutes\n'
                                          '------------------ show buffers ------------------\nBuffer elements:\n',
                        crlf=True)
        run = correr([p], os.path.join(self.tmp, 'o'))
        self.assertEqual([d['device_id'] for d in run.tables['devices']], ['lab-sw-67'])
        self.assertEqual([(c['line_start'], c['command'], c['status']) for c in run.tables['commands']],
                         [(5, 'sh tech', 'control'), (7, 'show version', 'parsed'),
                          (10, 'show buffers', 'tech_section')])
        self.assertEqual(run.exit_code, 0)

    def test_sin_nombre_en_ningun_lado(self):
        p = self._texto('captura.txt', 'sh tech\n------------------ show clock ------------------\n'
                                       '*10:01:02.003 UTC Thu Mar 14 2024\n'
                                       '------------------ show buffers ------------------\nBuffer elements:\n')
        run = correr([p], os.path.join(self.tmp, 'o'))
        self.assertEqual([d['device_id'] for d in run.tables['devices']], ['unknown-captura-1'])
        self.assertEqual(sorted(c['status'] for c in run.tables['commands']), ['control', 'parsed', 'tech_section'])

    def test_modo_termina_con_el_prompt_real(self):
        p = self._texto('lab-x.txt', 'lab-sw-65#sh tech\n'
                                     '------------------ show clock ------------------\n'
                                     '*10:01:02.003 UTC Thu Mar 14 2024\n'
                                     'otro-equipo#show version\n'           # salida: no es el prompt del equipo
                                     'Switch#  Role   Mac Address     Priority Version  State\n'
                                     'lab-sw-65#show logging\n'
                                     '------------------ show clock ------------------\n'   # ya fuera del show tech
                                     'lab-sw-65#exit\n')
        run = correr([p], os.path.join(self.tmp, 'o'))
        cmds = [(int(c['line_start']), c['command'], c['status']) for c in run.tables['commands']]
        self.assertEqual(cmds, [(1, 'sh tech', 'control'), (2, 'show clock', 'parsed'), (6, 'show logging', 'unparsed'),
                                (8, 'exit', 'control')])
        self.assertEqual([d['device_id'] for d in run.tables['devices']], ['lab-sw-65'])

    def test_sin_nombre_aun_solo_prompt_con_comando_conocido(self):
        # Antes de conocer el nombre, 'pool#in free list' (sin verbo de comando conocido) no termina el modo ni abre
        # otro equipo; 'lab-sw-66#' (prompt solo) sí lo termina y fija el nombre
        p = self._texto('t.txt', 'sh tech\n------------------ show buffers ------------------\n'
                                 'pool#in free list (500 max allowed)\nlab-sw-66#\n')
        run = correr([p], os.path.join(self.tmp, 'o'))
        self.assertEqual([d['device_id'] for d in run.tables['devices']], ['lab-sw-66'])
        self.assertEqual([(c['command'], c['status'], c['line_end']) for c in run.tables['commands']],
                         [('sh tech', 'control', 1), ('show buffers', 'tech_section', 3)])

    def test_otras_familias_no_parten(self):
        # Solo la familia cisco: en un prompt de EdgeOS, 'show tech-support' sigue como hoy
        p = self._texto('lab-er.txt', 'lab@lab-er-70:~$ show tech-support\n'
                                      '------------------ show clock ------------------\nx\n')
        run = correr([p], os.path.join(self.tmp, 'o'))
        self.assertEqual([c['command'] for c in run.tables['commands']], ['show tech-support'])

    def test_docx_y_rtf(self):
        """D24 vale también para Word y RTF: el mismo contenido de (c) da el mismo equipo y las mismas secciones."""
        with open(os.path.join(FIX, C), encoding='utf-8') as fh:
            lineas = fh.read().split('\n')
        ns = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
        paras = ''.join('<w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>'
                        % x.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;') for x in lineas)
        pd = os.path.join(self.tmp, 'captura_c.docx')
        with zipfile.ZipFile(pd, 'w') as z:
            z.writestr('[Content_Types].xml', '<Types/>')
            z.writestr('word/document.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document '
                                            'xmlns:w="%s"><w:body>%s</w:body></w:document>' % (ns, paras))
        pr = os.path.join(self.tmp, 'captura_c.rtf')
        with open(pr, 'w', encoding='ascii') as fh:
            fh.write('{\\rtf1\\ansi\\deff0 {\\fonttbl{\\f0 Courier New;}}\\f0 ' +
                     '\\par\n'.join(x.replace('\\', '\\\\').replace('{', '\\{').replace('}', '\\}') for x in lineas) +
                     '}')
        for p in (pd, pr):
            run = correr([p], os.path.join(self.tmp, 'o_' + os.path.basename(p)))
            self.assertEqual([d['device_id'] for d in run.tables['devices']], ['lab-sw-63'], p)
            self.assertEqual(collections.Counter(c['status'] for c in run.tables['commands']),
                             collections.Counter({'parsed': 7, 'tech_section': 1, 'control': 1}), p)


class TestReglas(unittest.TestCase):
    def test_encabezados(self):
        si = {'------------------ show clock ------------------': 'show clock',
              '------ show version': 'show version',
              '------------------ show interfaces history -----------------': 'show interfaces history',
              '------------------ show redundancy switchover history ------': 'show redundancy switchover history',
              '------------------ sh ip int br ------------------': 'sh ip int br',
              '------------------ dir nvram: ------------------': 'dir nvram:',
              '------------------ more flash:/info ------------------': 'more flash:/info',
              '------------------ remote command all show env ------------------': 'remote command all show env',
              '------------------ show platform software fed switch active ifm mappings': (
                  'show platform software fed switch active ifm mappings')}
        for linea, cmd in si.items():
            m = N.TECH_SECTION_RE.match(linea)
            self.assertTrue(m, linea)
            self.assertEqual(m.group('cmd').strip(), cmd)
        for linea in ('------ ----- -----              ----------            ------',
                      '---- --- --------- --------', '------------------------------------------------',
                      '----- show clock -----',                      # cinco guiones
                      ' ------------------ show clock ------------',  # no empieza en la columna 0
                      '------------------ Switch 1 ------------------', '------------------ ping 10.0.0.1 ---',
                      '------\t\t---', '------------------ showclock ------------------'):
            self.assertIsNone(N.TECH_SECTION_RE.match(linea), linea)

    def test_show_tech_y_preambulo(self):
        for c in ('sh tech', 'SH TECH', 'show tech', 'show tech-support', 'sho tech-supp', 'show tech-support detail'):
            self.assertTrue(N.is_show_tech(c), c)
        for c in ('show te', 'show techno', 'sh', 'show version', 's tech', 'show tech-supportx'):
            self.assertFalse(N.is_show_tech(c), c)
        for t in ('term le 0', 'term le0', 'term l 0', 'terminal length 0', 'term len 0', 'TERM LE 0',
                  'term width 512', 'terminal monitor'):
            self.assertTrue(N.TECH_PRELUDE_RE.match(t), t)
        for t in ('Notas', 'terminales del sitio norte: lista', 'termometro', 'sh tech', 'term a b c d'):
            self.assertIsNone(N.TECH_PRELUDE_RE.match(t), t)

    def test_lista_de_permitidos(self):
        self.assertTrue(N.tech_raw_safe('show interfaces switchport'))
        self.assertTrue(N.tech_raw_safe('show  ENV   all'))
        for c in ('show logging', 'show interfaces switchport | i x', 'show vtp password', 'show running-config',
                  'show version installed detail', 'remote command all show vtp status'):
            self.assertFalse(N.tech_raw_safe(c), c)

    def test_remote_command_sin_parser(self):
        self.assertIsNotNone(N.find_parser('cisco', 'show mac-address-table count')[0])
        self.assertTrue(N.TECH_NO_PARSER_RE.match('remote command all show mac-address-table count'))
        self.assertTrue(N.TECH_NO_PARSER_RE.match('remote command 2 show interfaces status'))
        self.assertIsNone(N.TECH_NO_PARSER_RE.match('show interfaces history'))

    def test_trampas_de_prefijo_sin_filas_basura(self):
        """Secciones cuyo comando casa por prefijo con un parser de otra salida: con salida realista no crean filas."""
        historia = ('GigabitEthernet1/0/1     input rate(mbits/sec)    (last 60 seconds)\nGigabitEthernet1/0/1\n'
                    '                  11111\n     8    ########\n'
                    '      0....5....1....1....2....2....3....3....4....4....5....5....6\n')
        cuenta = ('Mac Entries for Vlan 10:\n---------------------------\nDynamic Address Count  : 2\n'
                  'Total Mac Addresses    : 2\n\nTotal Mac Address Space Available: 5989\n')
        for cmd, texto in (('show interfaces history', historia), ('show mac-address-table count', cuenta)):
            func = N.find_parser('cisco', cmd)[0]
            b = N.Block('cisco', cmd, 1, 't.txt')
            b.buffer = True
            for i, linea in enumerate(texto.split('\n'), 2):
                b.add(i, linea)
            dev = N.DeviceData()
            self.assertEqual(func(b, dev, _Ctx()), 0, cmd)
            self.assertEqual((list(dev.ifaces), dev.macs), ([], []), cmd)

    def test_motivo_de_consola_nunca_cita_la_entrada(self):
        info = N.FileInfo('x.txt', 'x.txt')
        info.status = 'skipped_unsupported'
        info.message = '1 comando(s) con eco incompleto reconstruidos (línea 3: "ow X" -> "show X")'
        info.message_cites_input = True
        self.assertEqual(N.console_file_reason(info), N.FILE_STATUS_REASONS['skipped_unsupported'])
        info.message_cites_input = False
        info.message = ''
        self.assertEqual(N.console_file_reason(info), N.FILE_STATUS_REASONS['skipped_unsupported'])
        self.assertEqual(N.wrap_words('a bb ccc dddd', 6), ['a bb', 'ccc', 'dddd'])


class _Ctx(object):
    def set_hostname(self, name, source):
        pass

    def platform(self, name):
        pass


class TestRendimiento(unittest.TestCase):
    """Un show tech sintético de ~70,000 líneas se procesa en pocos segundos (referencia: unos 3 s)."""

    def test_70000_lineas(self):
        tmp = tempfile.mkdtemp(prefix='nc_tech_')
        try:
            with open(os.path.join(FIX, A), 'rb') as fh:
                base = fh.read().decode('utf-8').split('\r\n')
            cuerpo, fin, extra, i = base[:-1], base[-1], [], 0
            while len(cuerpo) + len(extra) < 70000:
                i += 1
                extra.append('------------------ show platform pm port-data gi1/0/%d ------------------' % (i % 48 + 1))
                extra += [' 0x%08X  %6d  %6d  Gi1/0/%-3d Port-asic %d buffer used %d free %d'
                          % (i * 64 + k, k, i, k % 48 + 1, k % 4, i % 997, k * 13) for k in range(40)]
                extra.append('------------------ show process cpu sorted ------------------')
                extra += [' %3d   %10d   %8d   %5d   0.00%%  0.01%%  0.00%%   0 Proceso %d'
                          % (k + 1, i * 1000 + k, i * 10 + k, k * 7, k) for k in range(30)]
            p = os.path.join(tmp, 'grande.txt')
            with open(p, 'wb') as fh:
                fh.write('\r\n'.join(cuerpo + extra + [fin]).encode('utf-8'))
            t0 = time.time()
            run = correr([p], os.path.join(tmp, 'o'))
            dt = time.time() - t0
            self.assertEqual(run.exit_code, 0)
            self.assertEqual([d['device_id'] for d in run.tables['devices']], ['lab-sw-61'])
            cnt = collections.Counter(c['status'] for c in run.tables['commands'])
            self.assertEqual(cnt['parsed'], 14)
            self.assertEqual(cnt['tech_section'], 10 + 2 * i)
            self.assertLess(dt, 60, 'show tech de 70,000 líneas: %.1f s' % dt)   # tope holgado para máquinas lentas
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
