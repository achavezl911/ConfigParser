# -*- coding: utf-8 -*-
"""Modo script: capturas sin prompts leídas como «<equipo># <comando>» (ConfigParser 1.6.1, 161-I, EN-B2;
motor/netcap/perfil.py: read_script y ScriptProcessor).

- Comandos conocidos: el catálogo y el despacho de parsers ('show interface status' de NX-OS); la prosa no cuenta.
- JSON con sangría: json_or_xml. Nombre del equipo: configuración, show version (Device name), nombre del archivo.
- Una corrida de Netcap: NX-OS y FTD estilo Netmiko (CRLF), decoraciones, nombre desde el archivo (INFERIDO) y los
  casos que siguen omitidos (un solo comando, dos nombres, sin nombre, prosa).
- La corrida completa del orquestador: código 2, la advertencia en la consola y el equipo en el Excel.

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

from motor import orquestador as O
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
        entrada = os.path.join(cls.tmp, 'entrada')
        os.makedirs(entrada)
        for nombre, (texto, fin, _e, _p, _n, _f) in LEIDAS.items():
            escribir(entrada, nombre, texto, fin)
        for nombre, (texto, _v, _m) in OMITIDAS.items():
            escribir(entrada, nombre, texto)
        cls.salida = os.path.join(cls.tmp, 'salida')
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
                self.assertIn('ADVERTENCIA: ' + perfil.SCRIPT_WARNING % (nombre, texto), self.log)
        self.assertEqual(self.corrida.exit_code, 2)

    def test_nxos_datos_y_referencias(self):
        self.assertEqual(sorted(self.filas['netmiko_nxos.txt']['devices'].split(';')), ['lab-nx-11'])
        d = self.equipos['lab-nx-11']
        self.assertEqual((d['fuente_hostname'], d['sw_version'], d['model']), ('config', '9.3(8)',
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
        for cmd, c in cmds.items():   # cada comando abre en su línea real y lo anterior al primero no existe
            self.assertEqual(lineas[c['line_start'] - 1], cmd)
            self.assertEqual(c['status'], 'parsed', cmd)
        faltan = [r['command'] for r in missing_command_rows(self.corrida, self.corrida.devices, self.corrida.tables)
                  if r['device_id'] == 'lab-nx-11']
        self.assertTrue(faltan)
        self.assertFalse(set(faltan) & set(cmds))

    def test_nombre_desde_el_archivo(self):
        dev = self.corrida.registry['lab-ftd-07']
        self.assertEqual(dev.facts.get('device_id_source'), INFERRED_FILENAME_SOURCE)
        self.assertEqual(self.equipos['lab-ftd-07']['fuente_hostname'], 'etiqueta')
        # el nombre del encabezado de show version (lab-ftd-06, el equipo de netmiko_ftd.txt) no lo reemplaza
        self.assertEqual((self.equipos['lab-ftd-07']['source_files'], self.equipos['lab-ftd-06']['source_files']),
                         ('lab-ftd-07.txt', 'netmiko_ftd.txt'))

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
                if motivo:
                    self.assertIn(perfil.SCRIPT_NOT_READ % (nombre, motivo), self.log)
        for nombre in ('lab-nx-15', 'lab-nx-16', 'lab-nx-17'):
            self.assertNotIn(nombre, self.equipos)


class TestOrquestador(unittest.TestCase):
    """La corrida completa del orquestador con una captura de script."""

    def test_codigo_consola_y_excel(self):
        raiz = tempfile.mkdtemp(prefix='script_')
        self.addCleanup(shutil.rmtree, raiz, True)
        for d in ('entrada', 'config'):
            os.makedirs(os.path.join(raiz, d))
        escribir(os.path.join(raiz, 'entrada'), 'netmiko_nxos.txt', NXOS, '\r\n')
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            codigo = O.main(raiz)
        consola = out.getvalue() + err.getvalue()
        self.assertEqual(codigo, 2, consola)
        self.assertIn(perfil.SCRIPT_WARNING % ('netmiko_nxos.txt', perfil.SCRIPT_SOURCE_TEXT['config']) + '\n', consola)
        self.assertIn('Archivos de entrada: 1 (procesados 1, omitidos o con error 0)', consola)
        corrida = [d for d in os.listdir(os.path.join(raiz, 'salida')) if d[:1].isdigit()][0]
        with zipfile.ZipFile(os.path.join(raiz, 'salida', corrida, 'export.zip')) as z:
            libro = [n for n in z.namelist() if n.endswith('.xlsx')]
            self.assertEqual(len(libro), 1)
            with zipfile.ZipFile(io.BytesIO(z.read(libro[0]))) as x:
                hojas = ''.join(x.read(n).decode('utf-8') for n in x.namelist() if n.startswith('xl/'))
        for texto in ('lab-nx-11', 'cisco_nxos', perfil.SCRIPT_MESSAGE % (4, perfil.SCRIPT_SOURCE_TEXT['config'])):
            self.assertIn(texto, hojas)


if __name__ == '__main__':
    unittest.main()
