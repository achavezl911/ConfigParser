# -*- coding: utf-8 -*-
"""Modo script: capturas sin prompts leídas como «<equipo># <comando>» (ConfigParser 1.6.1, 161-I, EN-B2;
motor/netcap/perfil.py: read_script y ScriptProcessor).

- Comandos conocidos: el catálogo y el despacho de parsers ('show interface status' de NX-OS); la prosa no cuenta.
- JSON con sangría: json_or_xml. Nombre del equipo: configuración, show version (Device name), nombre del archivo.
- Una corrida de Netcap: NX-OS y FTD estilo Netmiko (CRLF), decoraciones, nombre desde el archivo (INFERIDO) y los
  casos que siguen omitidos (un solo comando, dos nombres, sin nombre, prosa).
- La corrida completa del orquestador: código 2, la advertencia en la consola y el equipo en el Excel.
- EN-B3: con el nombre del archivo hace falta un comando con registros; un comando sin decoración abre un comando solo
  en columna 0; run.log y la traza (plantilla SCRIPT) llevan el estado final; un FTD usa la familia de CLISH.

Las capturas son sintéticas (RFC 5737) y se generan aquí, en un directorio temporal: no van a tests/netcap/samples
(el selftest no cambia). Ejecutar desde la raíz:  python -m unittest tests.test_modo_script
"""

import contextlib
import csv
import io
import os
import shutil
import tempfile
import unittest
import zipfile
from unittest import mock

from motor import diagnostico_completo as DC
from motor import orquestador as O
from motor import traza as TR
from motor.netcap import cli, perfil, pipeline, selftest
from motor.netcap.comandos_faltantes import missing_command_rows
from motor.netcap.entradas import FileInfo, sniff_text_file
from motor.netcap.segmentacion import INFERRED_FILENAME_SOURCE


def _bloque(comando, salida):
    return comando + '\n' + salida.rstrip('\n') + '\n'


def nxos_version(nombre=None):
    return ('Cisco Nexus Operating System (NX-OS) Software\nCopyright (C) 2002-2026, synthetic sample.\n\nSoftware\n'
            '  BIOS: version 05.45\n  NXOS: version 9.3(8)\n  NXOS image file is: bootflash:///nxos.9.3.8.bin\n\n'
            'Hardware\n  cisco Nexus9000 C93180YC-EX chassis\n  Processor Board ID FDO00000011\n\n'
            + ('  Device name: %s\n' % nombre if nombre else '')
            + 'Kernel uptime is 10 day(s), 1 hour(s), 2 minute(s), 3 second(s)\n')


# 30 filas: la configuración queda fuera de las primeras 40 líneas (si no, la primera pasada ya la lee como respaldo)
NXOS_STATUS = ('-' * 80 + '\nPort          Name               Status    Vlan      Duplex  Speed   Type\n' + '-' * 80
               + '\n' + ''.join('Eth1/%-8d --                 connected 10        full    10G     10Gbase-SR\n' % i
                                for i in range(1, 31)))
NXOS_VLAN = ('VLAN Name                             Status    Ports\n'
             '---- -------------------------------- --------- -------------------------------\n'
             '1    default                          active    Eth1/3\n'
             '10   USERS                            active    Eth1/1, Eth1/2\n')


def nxos_run(nombre):
    return ('!Command: show running-config\n!Time: Thu Dec 10 10:00:00 2026\n\nversion 9.3(8) Bios:version 05.45\n'
            'hostname %s\n\nfeature lacp\n\nvlan 1,10\nvlan 10\n  name USERS\n\ninterface Ethernet1/1\n'
            '  description to-lab-sw\n  switchport access vlan 10\n\ninterface mgmt0\n  vrf member management\n'
            '  ip address 192.0.2.31/24\n' % nombre)


def ftd_version(nombre):
    return ('-------------------[ %s ]--------------------\n'
            'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.2.5 (Build 208)\n'
            'UUID                      : 00000000-0000-0000-0000-000000000000\n'
            'VDB version               : 300\n----------------------------------------------------\n\n'
            'Cisco Adaptive Security Appliance Software Version 9.18(3)53\nConfig file at boot was "startup-config"\n\n'
            '%s up 10 days 1 hour\n' % (nombre, nombre))


FTD_BRIEF = ('Interface                  IP-Address      OK? Method Status                Protocol\n'
             + ''.join('Ethernet1/%-16d 192.0.2.%-7d YES CONFIG up                    up\n' % (i, i)
                       for i in range(1, 31)))
FTD_ROUTE = ('Codes: L - local, C - connected, S - static\n\nGateway of last resort is 192.0.2.254 to network 0.0.0.0\n\n'
             'S*       0.0.0.0 0.0.0.0 [1/0] via 192.0.2.254, outside\n'
             'C        192.0.2.0 255.255.255.0 is directly connected, outside\n')
FTD_RUN = (': Saved\n\nNGFW Version 7.2.5\n!\nhostname lab-ftd-06\n!\ninterface Ethernet1/1\n nameif outside\n'
           ' security-level 0\n ip address 192.0.2.1 255.255.255.0\n!\n: end\n')
CLOCK = '10:00:04.123 UTC Fri Dec 11 2026\n'

# EN-B3 (b): comandos con sangría dentro de la salida (banner de la configuración): no abren un comando
NXOS_BANNER = (_bloque('show version', nxos_version('lab-nx-18')) + _bloque('show interface status', NXOS_STATUS)
               + _bloque('show running-config', nxos_run('lab-nx-18') + 'banner motd #\nBefore a change, run:\n'
                         '  show version\n  show interface status\n  show clock\n#\n'))
# EN-B3 (d): FTD estilo Netmiko con comandos solo de CLISH (show network, show managers)
FTD_NETWORK = ('===============[ System Information ]===============\nHostname                  : lab-ftd-08\n'
               'DNS Servers               : 192.0.2.53\nManagement port           : 8305\nIPv4 Default route\n'
               '  Gateway                 : 192.0.2.254\n\n======================[ management0 ]=======================\n'
               'Admin State               : enabled\nState                     : Enabled\n'
               'Link                      : Up\nMTU                       : 1500\n'
               '----------------------[ IPv4 ]----------------------\nConfiguration             : Manual\n'
               'Address                   : 192.0.2.8\nNetmask                   : 255.255.255.0\n'
               'Gateway                   : 192.0.2.254\n')
FTD_MANAGERS = ('Type                      : Manager\nHost                      : 192.0.2.40\n'
                'Version                   : 7.2.5 (Build 208)\nRegistration              : Completed\n')
FTD_CLISH = (_bloque('show version', ftd_version('lab-ftd-08')) + _bloque('show interface ip brief', FTD_BRIEF)
             + _bloque('show network', FTD_NETWORK) + _bloque('show managers', FTD_MANAGERS)
             + _bloque('show running-config', FTD_RUN.replace('lab-ftd-06', 'lab-ftd-08')))
# EN-B3 (a): documento de procedimientos con comandos sueltos y un nombre de archivo con guion y dígito
PROCEDIMIENTO = ('Procedure for the lab switches\n\nshow version\nCheck that the version is on the approved list.\n'
                 'show clock\nCompare the time with the NTP server before the change.\n')

NXOS = (_bloque('show version', nxos_version('lab-nx-11')) + _bloque('show interface status', NXOS_STATUS)
        + _bloque('show vlan brief', NXOS_VLAN) + _bloque('show running-config', nxos_run('lab-nx-11')))
FTD = (_bloque('show version', ftd_version('lab-ftd-06')) + _bloque('show interface ip brief', FTD_BRIEF)
       + _bloque('show route', FTD_ROUTE) + _bloque('show failover', 'Failover Off\n')
       + _bloque('show running-config', FTD_RUN))

# nombre: (contenido, final de línea, equipo, plataforma, comandos, fuente del nombre)
LEIDAS = {
    'netmiko_nxos.txt': (NXOS, '\r\n', 'lab-nx-11', 'cisco_nxos', 4, 'config'),
    'netmiko_ftd.txt': (FTD, '\r\n', 'lab-ftd-06', 'cisco_ftd', 5, 'config'),
    # FTD sin show running-config (sin «NGFW Version»): la firma del encabezado de show version; nombre del archivo
    'lab-ftd-07.txt': (_bloque('show version', ftd_version('lab-ftd-06')) + _bloque('show interface ip brief', FTD_BRIEF)
                       + _bloque('show route', FTD_ROUTE), '\r\n', 'lab-ftd-07', 'cisco_ftd', 3, 'filename'),
    'decoracion_igual.txt': ('===== show version =====\n' + nxos_version('lab-nx-13') + '===== show clock =====\n'
                             + CLOCK, '\n', 'lab-nx-13', 'cisco_nxos', 2, 'version'),
    'decoracion_etiqueta.txt': ('Command: show version\n' + nxos_version('lab-nx-14') + 'COMMAND: show clock\n' + CLOCK,
                                '\n', 'lab-nx-14', 'cisco_nxos', 2, 'version'),
    'netmiko_nxos_banner.txt': (NXOS_BANNER, '\r\n', 'lab-nx-18', 'cisco_nxos', 3, 'config'),
    'netmiko_ftd_clish.txt': (FTD_CLISH, '\r\n', 'lab-ftd-08', 'cisco_ftd', 5, 'config'),
}
# nombre: (contenido, veredicto, motivo en run.log o None)
OMITIDAS = {
    'un_comando.txt': (_bloque('show version', nxos_version('lab-nx-15')), 'other', None),
    'dos_nombres.txt': (_bloque('show version', nxos_version('lab-nx-15')) + _bloque('show clock', CLOCK)
                        + 'switchname lab-nx-16\n', 'script_without_prompts', 'two different device names'),
    'sin_nombre.txt': (_bloque('show version', nxos_version()) + _bloque('show clock', CLOCK),
                       'script_without_prompts', 'no device name'),
    'prosa.txt': ('Capture notes for lab-nx-17\n\nPlease run show version first, then the rest of the list.\n'
                  'Running show clock on each switch also helps.\nshow interfaces and then check the counters\n'
                  'Show running-config is restricted.\n', 'other', None),
    'procedimiento-v2.txt': (PROCEDIMIENTO, 'script_without_prompts', perfil.SCRIPT_NOT_READ_REASONS['no_records']),
}


def escribir(carpeta, nombre, texto, fin='\n'):
    with open(os.path.join(carpeta, nombre), 'w', encoding='utf-8', newline=fin) as fh:
        fh.write(texto)


def info_de(carpeta, nombre, texto):
    escribir(carpeta, nombre, texto)
    info = FileInfo(nombre, os.path.join(carpeta, nombre))
    assert sniff_text_file(info)
    return info


class TestFunciones(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='script_')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_comandos_del_despacho(self):
        self.assertNotIn('show interface status', perfil.KNOWN_COMMANDS)   # no está en el catálogo
        for linea, vale in (('show interface status', True), ('sh int status', True), ('show clock detail', True),
                            ('show interface Ethernet1/1', True), ('show vlan brief | no-more', True),
                            ('run show version first', False), ('show version now', False),
                            ('show clock on each switch also helps.', False), ('show interfaces and then check', False),
                            ('Show running-config is restricted.', False), ('show version.', False),
                            ('hostname lab-nx-11', False), ('interface Ethernet1/1', False), ('', False)):
            self.assertEqual(perfil.is_known_command(linea), vale, linea)
        self.assertIn('show:2', perfil._first_words())

    def test_columna_cero(self):
        # EN-B3 (b): sin decoración, solo en columna 0; las decoradas no cambian
        for linea, esperado in (('show version', ('cmd_bare', 'show version')), ('  show version', None),
                                ('\tshow clock', None), ('show version  ', ('cmd_bare', 'show version')),
                                ('  ===== show version =====', ('cmd_decorated', 'show version')),
                                ('  Command: show clock', ('cmd_decorated', 'show clock'))):
            self.assertEqual(perfil.command_line(linea), esperado, linea)
        p = perfil.perfilar(info_de(self.tmp, 'banner.txt', NXOS_BANNER))
        self.assertEqual((p['cmd_bare'], p['cmd_decorated'], p['verdict']), (3, 0, 'script_without_prompts'))

    def test_json_con_sangria(self):
        texto = ('{\n  "header_str": "Cisco Nexus Operating System (NX-OS) Software",\n  "host_name": "lab-nx-04",\n'
                 '  "TABLE_interface": {\n    "ROW_interface": [\n      {\n        "interface": "Ethernet1/1",\n'
                 '        "state": "connected"\n      }\n    ]\n  }\n}\n')
        p = perfil.perfilar(info_de(self.tmp, 'nxapi.txt', texto))
        self.assertEqual((p['verdict'], p['json_xml'], p['nonblank']), ('json_or_xml', 12, 12))

    def test_nombre_del_equipo(self):
        version = _bloque('show version', nxos_version('lab-nx-11'))
        for nombre, texto, esperado in (
                ('a.txt', version + 'hostname LAB-NX-11.lab.example\n', ('LAB-NX-11.lab.example', 'config')),
                ('b.txt', 'switchname lab-nx-21\n' + _bloque('show clock', CLOCK), ('lab-nx-21', 'config')),
                ('c.txt', version, ('lab-nx-11', 'version')),
                ('lab-nx-22.txt', _bloque('show clock', CLOCK), ('lab-nx-22', 'filename')),
                ('d.txt', version + 'hostname lab-nx-12\n', (None, 'conflict')),
                ('e.txt', version + 'switchname lab-nx-12\nhostname lab-nx-13\n', (None, 'conflict')),
                ('f.txt', '  hostname lab-nx-12\n' + _bloque('show clock', CLOCK), (None, 'none'))):
            self.assertEqual(perfil.script_device_name(info_de(self.tmp, nombre, texto)), esperado, nombre)


class TestCorrida(unittest.TestCase):
    """Una corrida de Netcap con las capturas leídas y las omitidas: files.csv, tablas, consola y run.log."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='script_')
        entrada = os.path.join(cls.tmp, 'input')
        os.makedirs(entrada)
        for nombre, (texto, fin, _e, _p, _n, _f) in LEIDAS.items():
            escribir(entrada, nombre, texto, fin)
        for nombre, (texto, _v, _m) in OMITIDAS.items():
            escribir(entrada, nombre, texto)
        cls.salida = os.path.join(cls.tmp, 'output')
        cls.corrida = pipeline.run_pipeline(pipeline.Options([entrada], cls.salida, quiet=True,
                                                             run_time=selftest.SELFTEST_RUN_TIME))
        with open(os.path.join(cls.salida, 'export', 'tables', 'files.csv'), encoding='utf-8-sig') as fh:
            cls.filas = {f['file']: f for f in csv.DictReader(fh)}
        with open(os.path.join(cls.salida, 'local_only', 'run.log'), encoding='utf-8') as fh:
            cls.log = fh.read()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_console_summary(cls.corrida)
        cls.consola = out.getvalue()
        cls.equipos = {d['device_id']: d for d in cls.corrida.tables['devices']}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_leidas(self):
        for nombre, (_t, _f, equipo, plataforma, n, fuente) in LEIDAS.items():
            with self.subTest(archivo=nombre):
                f = self.filas[nombre]
                texto = perfil.SCRIPT_SOURCE_TEXT[fuente]
                self.assertEqual((f['status'], f['devices'], f['profile'], f['message']),
                                 ('parsed', equipo, 'script_without_prompts', perfil.SCRIPT_MESSAGE % (n, texto)))
                self.assertEqual(self.equipos[equipo]['platform'], plataforma)
                self.assertIn(perfil.SCRIPT_WARNING % (nombre, texto) + '\n', self.consola)
                self.assertIn('WARNING: ' + perfil.SCRIPT_WARNING % (nombre, texto), self.log)
        self.assertEqual(self.corrida.exit_code, 2)

    def test_nxos_datos_y_referencias(self):
        self.assertEqual(sorted(self.filas['netmiko_nxos.txt']['devices'].split(';')), ['lab-nx-11'])
        d = self.equipos['lab-nx-11']
        self.assertEqual((d['hostname_source'], d['sw_version'], d['model']), ('config', '9.3(8)',
                                                                               'Nexus9000 C93180YC-EX'))
        filas = [r for r in self.corrida.tables['interfaces'] if r['device_id'] == 'lab-nx-11']
        self.assertEqual(sum(1 for r in filas if r['port_status'] == 'connected'), 30)
        lineas = NXOS.split('\n')
        eth5 = [r for r in filas if r['interface'] == 'Eth1/5'][0]
        archivo, linea = eth5['source_ref'].split(':')
        self.assertEqual(archivo, 'netmiko_nxos.txt')
        self.assertTrue(lineas[int(linea) - 1].startswith('Eth1/5 '), eth5['source_ref'])
        cmds = dict((c['command'], c) for c in self.corrida.tables['commands'] if c['device_id'] == 'lab-nx-11')
        self.assertEqual(sorted(cmds), ['show interface status', 'show running-config', 'show version',
                                        'show vlan brief'])
        ultimo = max(cmds, key=lambda x: cmds[x]['line_start'])
        for cmd, c in cmds.items():   # cada comando abre en su línea real y lo anterior al primero no existe
            self.assertEqual(lineas[c['line_start'] - 1], cmd)
            # 1.8.0: detrás del último no hay nada que diga que está entero
            self.assertEqual(c['status'], 'no_end' if cmd == ultimo else 'parsed', cmd)
        faltan = [r['command'] for r in missing_command_rows(self.corrida, self.corrida.devices, self.corrida.tables)
                  if r['device_id'] == 'lab-nx-11']
        self.assertTrue(faltan)
        self.assertFalse(set(faltan) & set(cmds))
        # 1.8.0: y se pide otra vez, con el filtro de secretos
        self.assertEqual([c.split(' | ')[0] for c in faltan if c.startswith('show running-config')], [ultimo])

    def test_nombre_desde_el_archivo(self):
        dev = self.corrida.registry['lab-ftd-07']
        self.assertEqual(dev.facts.get('device_id_source'), INFERRED_FILENAME_SOURCE)
        self.assertEqual(self.equipos['lab-ftd-07']['hostname_source'], 'label')
        # el nombre del encabezado de show version (lab-ftd-06, el equipo de netmiko_ftd.txt) no lo reemplaza
        self.assertEqual((self.equipos['lab-ftd-07']['source_files'], self.equipos['lab-ftd-06']['source_files']),
                         ('lab-ftd-07.txt', 'netmiko_ftd.txt'))
        cmds = [c for c in self.corrida.tables['commands'] if c['device_id'] == 'lab-ftd-07']
        self.assertTrue([c for c in cmds if c['status'] == 'parsed' and c['records']])   # EN-B3 (a)

    def test_sangria_no_parte_el_bloque(self):
        # EN-B3 (b): los comandos del banner siguen dentro de show running-config
        cmds = [c['command'] for c in self.corrida.tables['commands'] if c['device_id'] == 'lab-nx-18']
        self.assertEqual(cmds, ['show version', 'show interface status', 'show running-config'])
        self.assertIn('cmd_bare=3;cmd_decorated=0;', self.filas['netmiko_nxos_banner.txt']['profile_counts'])

    def test_ftd_con_clish(self):
        # EN-B3 (d): con contenido de FTD, la familia de CLISH: show network y show managers con parser
        cmds = dict((c['command'], c) for c in self.corrida.tables['commands'] if c['device_id'] == 'lab-ftd-08')
        for cmd in ('show network', 'show managers', 'show version', 'show interface ip brief', 'show running-config'):
            self.assertEqual(cmds[cmd]['status'], 'parsed', cmd)
        familias = set(c['family'] for c in self.corrida.registry['lab-ftd-08'].commands)
        self.assertEqual((familias, cmds['show version']['parser']), (set(['clish']), 'parse_ftd_clish_version'))
        self.assertEqual(self.equipos['lab-ftd-08']['management_ip'], '192.0.2.8/24')
        # NX-OS sigue con la familia genérica
        self.assertEqual(set(c['family'] for c in self.corrida.registry['lab-nx-11'].commands), set(['cisco']))

    def test_run_log_con_el_estado_final(self):
        # EN-B3 (c): la línea de cada archivo va después del perfil, con el estado final
        lineas = self.log.splitlines()
        for nombre, (_t, _f, equipo, _p, _n, _s) in LEIDAS.items():
            mias = [ln for ln in lineas if ln.startswith('File %s: ' % nombre) and ' device(s)' in ln]
            self.assertEqual(mias, ['File %s: parsed, 1 device(s)' % nombre], nombre)
            perfil_ = [ln for ln in lineas if ln.startswith('File %s: structure profile ' % nombre)][0]
            self.assertLess(lineas.index(perfil_), lineas.index(mias[0]))
        for nombre in OMITIDAS:
            self.assertIn('File %s: skipped_unsupported, 0 device(s)' % nombre, lineas)

    def test_siguen_omitidas(self):
        for nombre, (_t, veredicto, motivo) in OMITIDAS.items():
            with self.subTest(archivo=nombre):
                f = self.filas[nombre]
                esperado = perfil.MESSAGES[veredicto] % 2 if veredicto == 'script_without_prompts' else \
                    perfil.MESSAGES[veredicto]
                self.assertEqual((f['status'], f['devices'], f['profile'], f['message']),
                                 ('skipped_unsupported', '', veredicto, esperado))
                self.assertIn('  - %s: skipped_unsupported\n' % nombre, self.consola)
                self.assertNotIn('File %s: read as a script' % nombre, self.consola)
                self.assertNotIn('WARNING: ' + perfil.SCRIPT_WARNING % (nombre, perfil.SCRIPT_SOURCE_TEXT['filename']),
                                 self.log)
                if motivo:
                    self.assertIn(perfil.SCRIPT_NOT_READ % (nombre, motivo), self.log)
        for nombre in ('lab-nx-15', 'lab-nx-16', 'lab-nx-17', 'procedimiento-v2'):
            self.assertNotIn(nombre, self.equipos)


class TestOrquestador(unittest.TestCase):
    """La corrida completa del orquestador con una captura de script."""

    def test_codigo_consola_y_excel(self):
        raiz = tempfile.mkdtemp(prefix='script_')
        self.addCleanup(shutil.rmtree, raiz, True)
        for d in ('input', 'config'):
            os.makedirs(os.path.join(raiz, d))
        escribir(os.path.join(raiz, 'input'), 'netmiko_nxos.txt', NXOS, '\r\n')
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            codigo = O.main(raiz)
        consola = out.getvalue() + err.getvalue()
        self.assertEqual(codigo, 2, consola)
        self.assertIn(perfil.SCRIPT_WARNING % ('netmiko_nxos.txt', perfil.SCRIPT_SOURCE_TEXT['config']) + '\n', consola)
        self.assertIn('Input files: 1 (parsed 1, skipped or with errors 0)', consola)
        corrida = [d for d in os.listdir(os.path.join(raiz, 'output')) if d[:1].isdigit()][0]
        with zipfile.ZipFile(os.path.join(raiz, 'output', corrida, 'export.zip')) as z:
            libro = [n for n in z.namelist() if n.endswith('.xlsx')]
            self.assertEqual(len(libro), 1)
            with zipfile.ZipFile(io.BytesIO(z.read(libro[0]))) as x:
                hojas = ''.join(x.read(n).decode('utf-8') for n in x.namelist() if n.startswith('xl/'))
        for texto in ('lab-nx-11', 'cisco_nxos', perfil.SCRIPT_MESSAGE % (4, perfil.SCRIPT_SOURCE_TEXT['config'])):
            self.assertIn(texto, hojas)
        # EN-B3 (c): la traza y run.log con el estado final; el fin de la corrida ya no lo cuenta como omitido
        local = os.path.join(raiz, 'output', corrida, 'local_only')
        with open(os.path.join(local, TR.ARCHIVO), encoding='utf-8') as fh:
            traza = fh.read().splitlines()
        with open(os.path.join(local, 'run.log'), encoding='utf-8') as fh:
            log = fh.read().splitlines()
        cuerpo = [ln.split(' ', 1)[1] for ln in traza if ' file 1' in ln]
        self.assertEqual([c.split(':', 1)[0] for c in cuerpo[1:]], ['end file 1', 'profile file 1',
                                                                    'file 1 read as a script capture'])
        self.assertTrue(cuerpo[0].startswith('start file 1 ('), cuerpo)
        self.assertTrue(cuerpo[1].startswith('end file 1: skipped_unsupported, 0 devices, '), cuerpo)
        self.assertEqual(cuerpo[3], 'file 1 read as a script capture: parsed, 1 device')
        self.assertTrue([ln for ln in traza if ln.endswith('end: code 2 (package generated; 0 files skipped or '
                                                           'with errors)')], traza)
        for ln in traza:
            self.assertIsNotNone(TR.plantilla_de(ln), ln)
        mias = [ln for ln in log if ln.startswith('File netmiko_nxos.txt: ') and ' device(s)' in ln]
        self.assertEqual(mias, ['File netmiko_nxos.txt: parsed, 1 device(s)'])

    def test_excepcion_en_la_relectura(self):
        # EN-G (pendiente de EN-B3): una excepción en la relectura deja error_archivo en la traza (excepción con su
        # referencia, huella y pila), sigue omitido y run.log da solo el tipo; en las dos etapas de read_script
        for etapa, parche in (('scan', mock.patch.object(perfil, '_script_scan', side_effect=KeyError('lab-nx-11'))),
                              ('process', mock.patch.object(perfil.ScriptProcessor, 'process',
                                                            side_effect=KeyError('lab-nx-11')))):
            with self.subTest(etapa=etapa):
                raiz = tempfile.mkdtemp(prefix='script_')
                self.addCleanup(shutil.rmtree, raiz, True)
                for d in ('input', 'config'):
                    os.makedirs(os.path.join(raiz, d))
                escribir(os.path.join(raiz, 'input'), 'netmiko_nxos.txt', NXOS, '\r\n')
                out = io.StringIO()
                with parche, contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    codigo = O.main(raiz)
                self.assertEqual(codigo, 2, out.getvalue())
                corrida = [d for d in os.listdir(os.path.join(raiz, 'output')) if d[:1].isdigit()][0]
                local = os.path.join(raiz, 'output', corrida, 'local_only')
                with open(os.path.join(local, TR.ARCHIVO), encoding='utf-8') as fh:
                    traza = fh.read().splitlines()
                with open(os.path.join(local, 'run.log'), encoding='utf-8') as fh:
                    log = fh.read()
                nombres = [TR.plantilla_de(ln) for ln in traza]
                self.assertNotIn(None, nombres, traza)
                i = nombres.index('PERFIL')
                self.assertEqual(nombres[i + 1:i + 3], ['EXCEPCION', 'PILA'], traza)
                self.assertNotIn('SCRIPT', nombres)
                self.assertIn(' exception KeyError [ref perfil:', traza[i + 1])
                self.assertTrue(traza[-1].endswith('end: code 2 (package generated; 1 files skipped or with errors)'),
                                traza)
                self.assertIn('File netmiko_nxos.txt: script capture not read (exception type: KeyError)', log)
                self.assertNotIn('lab-nx-11', '\n'.join(traza))


class TestPlantillaScript(unittest.TestCase):
    """EN-B3 (c): la plantilla SCRIPT y sus huecos tipados, con el validador de diagnostico_completo."""

    BUENA = '00:01.2 file 3 read as a script capture: parsed, 1 device'

    def test_huecos(self):
        malas = [self.BUENA.replace('parsed', 'leido'), self.BUENA.replace('1 device', 'x device'),
                 self.BUENA.replace('device', 'equipo'), self.BUENA.replace('file 3', 'file lab-nx-11'),
                 self.BUENA + ' lab-nx-11']
        buenas, omitidas, nombres = DC.validar_traza([self.BUENA] + malas, TR.PLANTILLAS, {'motor/traza.py'}, '.')
        self.assertEqual((buenas[0], nombres[0], omitidas), (self.BUENA, 'SCRIPT', len(malas)))

    def test_evento_del_observador(self):
        t = TR.Traza(tempfile.gettempdir(), 'process', ultimo_error=False)
        t('inicio_archivo', {'numero': 3, 'extension': '.txt', 'tamano': 10, 'sha256': 'ab' * 32})
        t('fin_archivo', {'numero': 3, 'estado': 'skipped_unsupported', 'equipos': 0})
        self.assertEqual(t.omitidos, 1)
        t('script_archivo', {'numero': 3, 'estado': 'parsed', 'equipos': 2})
        t('script_archivo', {'numero': 3, 'estado': 'lab-nx-11', 'equipos': 1})   # -> other
        self.assertEqual(t.omitidos, 0)
        self.assertEqual([ln.split(' ', 1)[1] for ln in t.lineas if 'script capture' in ln],
                         ['file 3 read as a script capture: parsed, 2 devices',
                          'file 3 read as a script capture: other, 1 device'])


if __name__ == '__main__':
    unittest.main()
