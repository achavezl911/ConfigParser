# -*- coding: utf-8 -*-
"""Perfil de estructura de un .txt sin prompts (ConfigParser 1.6.1, 161-H, EN-B1; motor/netcap/perfil.py).

- Un veredicto por captura: estilo Netmiko (comandos solos de NX-OS y de FTD), decoración «===== show version =====»
  y «Command: show version», prompts con marca de tiempo antes, JSON, archivo vacío, prosa que menciona comandos
  (no cuentan) y una configuración completa sin prompts (sigue parsed, sin perfil). Desde EN-B2 (161-I), las cuatro
  capturas de script traen el nombre del equipo y se leen en modo script (LEIDOS; detalle en test_modo_script.py).
- Dónde sale: motivo de la consola (texto fijo del veredicto), files.csv (profile y profile_counts), run.log y la
  traza (plantilla PERFIL con huecos tipados, que el validador de diagnostico_completo no omite).
- Garantía: una marca sembrada en una captura sin prompts no aparece en la consola, files.csv, el Excel, run.log,
  diagnostico.txt ni el paquete.

Las capturas son sintéticas (RFC 5737) y se generan aquí, en un directorio temporal: no van a tests/netcap/samples
(el selftest no cambia). Ejecutar desde la raíz:  python -m unittest tests.test_perfil
"""

import contextlib
import csv
import io
import os
import re
import shutil
import tempfile
import unittest
import zipfile

from motor import orquestador as O
from motor import previa as P
from motor import traza as TR
from motor import diagnostico_completo as DC
from motor.netcap import cli, constantes, perfil, pipeline, selftest
from motor.netcap.entradas import FileInfo, sniff_text_file

MARCA = 'Zq8MarcaPerfil'


def _bloque(comando, salida):
    return comando + '\n' + salida.rstrip('\n') + '\n'


NXOS_VERSION = '''Cisco Nexus Operating System (NX-OS) Software
Copyright (C) 2002-2026, synthetic sample.

Software
  BIOS: version 05.45
  NXOS: version 9.3(8)
  BIOS compile time:  01/01/2026
  NXOS image file is: bootflash:///nxos.9.3.8.bin

Hardware
  cisco Nexus9000 C93180YC-EX chassis
  Processor Board ID FDO00000000

  Device name: lab-nx-01
Kernel uptime is 10 day(s), 1 hour(s), 2 minute(s), 3 second(s)
'''
NXOS_STATUS = ('-' * 80 + '\nPort          Name               Status    Vlan      Duplex  Speed   Type\n'
               + '-' * 80 + '\n'
               + ''.join('Eth1/%-8d --                 connected 10        full    10G     10Gbase-SR\n' % i
                         for i in range(1, 31)))
NXOS_VLAN = '''VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Eth1/3
10   VLAN0010                         active    Eth1/1, Eth1/2
'''
NXOS_RUN = '''!Command: show running-config
!Time: Thu Dec 10 10:00:00 2026

version 9.3(8) Bios:version 05.45
hostname lab-nx-01

feature lacp
feature lldp

vlan 1,10
vlan 10
  name USERS

interface Ethernet1/1
  description to-lab-sw
  switchport access vlan 10

interface mgmt0
  vrf member management
  ip address 192.0.2.21/24
'''
FTD_VERSION = '''-------------------[ lab-ftd-01 ]--------------------
Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.2.5 (Build 208)
UUID                      : 00000000-0000-0000-0000-000000000000
VDB version               : 300
----------------------------------------------------

Cisco Adaptive Security Appliance Software Version 9.18(3)53
Config file at boot was "startup-config"

lab-ftd-01 up 10 days 1 hour
'''
FTD_BRIEF = ('Interface                  IP-Address      OK? Method Status                Protocol\n'
             + ''.join('Ethernet1/%-16d 192.0.2.%-7d YES CONFIG up                    up\n' % (i, i)
                       for i in range(1, 31)))
FTD_ROUTE = '''Codes: L - local, C - connected, S - static

Gateway of last resort is 192.0.2.254 to network 0.0.0.0

S*       0.0.0.0 0.0.0.0 [1/0] via 192.0.2.254, outside
C        192.0.2.0 255.255.255.0 is directly connected, outside
'''
FTD_FAILOVER = 'Failover Off\nFailover unit Primary\n'
FTD_RUN = ''': Saved

NGFW Version 7.2.5
!
hostname lab-ftd-01
!
interface Ethernet1/1
 nameif outside
 security-level 0
 ip address 192.0.2.1 255.255.255.0
'''

# nombre: (contenido, final de línea, veredicto, conteos de files.csv, motivo)
CAPTURAS = {
    'netmiko_nxos.txt': (
        _bloque('show version', NXOS_VERSION) + _bloque('show interface status', NXOS_STATUS)
        + _bloque('show vlan brief', NXOS_VLAN) + _bloque('show running-config', NXOS_RUN), '\r\n',
        'script_without_prompts',
        'lines=76;nonblank=68;max_len=<=80;cmd_bare=4;cmd_decorated=0;prefixed_prompt=0;config_sig=8;json_xml=0',
        perfil.SCRIPT_MESSAGE % (4, perfil.SCRIPT_SOURCE_TEXT['config'])),
    'netmiko_ftd.txt': (
        _bloque('show version', FTD_VERSION) + _bloque('show interface ip brief', FTD_BRIEF)
        + _bloque('show route', FTD_ROUTE) + _bloque('show failover', FTD_FAILOVER)
        + _bloque('show running-config', FTD_RUN), '\r\n',
        'script_without_prompts',
        'lines=64;nonblank=59;max_len=<=200;cmd_bare=5;cmd_decorated=0;prefixed_prompt=0;config_sig=4;json_xml=0',
        perfil.SCRIPT_MESSAGE % (5, perfil.SCRIPT_SOURCE_TEXT['config'])),
    'decoracion_igual.txt': (
        '===== show version =====\n' + NXOS_VERSION + '===== show clock =====\n10:00:04.123 UTC Fri Dec 11 2026\n',
        '\r\n', 'script_without_prompts',
        'lines=18;nonblank=15;max_len=<=80;cmd_bare=0;cmd_decorated=2;prefixed_prompt=0;config_sig=0;json_xml=0',
        perfil.SCRIPT_MESSAGE % (2, perfil.SCRIPT_SOURCE_TEXT['version'])),
    'decoracion_etiqueta.txt': (
        'Command: show version\n' + NXOS_VERSION + 'COMMAND: show failover\n' + FTD_FAILOVER, '\n',
        'script_without_prompts',
        'lines=19;nonblank=16;max_len=<=80;cmd_bare=0;cmd_decorated=2;prefixed_prompt=0;config_sig=0;json_xml=0',
        perfil.SCRIPT_MESSAGE % (2, perfil.SCRIPT_SOURCE_TEXT['version'])),
    'marca_de_tiempo.txt': (
        '2026-12-11 10:00:01 lab-nx-03# show version\n' + NXOS_VERSION
        + '2026-12-11 10:00:04 lab-nx-03# show clock\n10:00:04.123 UTC Fri Dec 11 2026\n'
        + '[10:00:09] lab-nx-03# show vlan brief\n' + NXOS_VLAN, '\r\n',
        'prefixed_prompts',
        'lines=23;nonblank=20;max_len=<=80;cmd_bare=0;cmd_decorated=0;prefixed_prompt=3;config_sig=0;json_xml=1',
        perfil.MESSAGES['prefixed_prompts'] % 3),
    'nxapi.txt': (
        '{"header_str": "Cisco Nexus Operating System (NX-OS) Software", "nxos_ver_str": "9.3(8)", '
        '"host_name": "lab-nx-04"}\n'
        '{"TABLE_interface": {"ROW_interface": [{"interface": "Ethernet1/1", "state": "connected"}]}}\n', '\n',
        'json_or_xml',
        'lines=2;nonblank=2;max_len=<=200;cmd_bare=0;cmd_decorated=0;prefixed_prompt=0;config_sig=0;json_xml=2',
        perfil.MESSAGES['json_or_xml']),
    'vacio.txt': (
        '', '\n', 'empty',
        'lines=0;nonblank=0;max_len=<=80;cmd_bare=0;cmd_decorated=0;prefixed_prompt=0;config_sig=0;json_xml=0',
        perfil.MESSAGES['empty']),
    'prosa.txt': (
        'Capture notes for the lab switches\n\nPlease run show version first, then the rest of the list.\n'
        'After that, run show running-config and save the output.\nRunning show clock on each switch also helps.\n'
        'The team reviews the output of show failover as well.\n', '\n',
        'other',
        'lines=6;nonblank=5;max_len=<=80;cmd_bare=0;cmd_decorated=0;prefixed_prompt=0;config_sig=0;json_xml=0',
        perfil.MESSAGES['other']),
}
CONFIG = ('config_completa.txt', NXOS_RUN.replace('lab-nx-01', 'lab-nx-05'))
# EN-B2: capturas de script con nombre del equipo, leídas en modo script -> fuente del nombre
LEIDOS = {'netmiko_nxos.txt': 'config', 'netmiko_ftd.txt': 'config', 'decoracion_igual.txt': 'version',
          'decoracion_etiqueta.txt': 'version'}


def escribir(carpeta, nombre, texto, fin='\n'):
    with open(os.path.join(carpeta, nombre), 'w', encoding='utf-8', newline=fin) as fh:
        fh.write(texto)


def textos(carpeta):
    """{ruta: texto} de todo lo escrito bajo carpeta, con el interior de los .zip y .xlsx (también anidados)."""
    out = {}

    def zip_(nombre, data):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                d = z.read(n)
                if n.endswith(('.zip', '.xlsx')):
                    zip_('%s!%s' % (nombre, n), d)
                else:
                    out['%s!%s' % (nombre, n)] = d.decode('utf-8', 'replace')

    for raiz, _d, nombres in os.walk(carpeta):
        for nombre in nombres:
            ruta = os.path.join(raiz, nombre)
            with open(ruta, 'rb') as fh:
                data = fh.read()
            if nombre.endswith(('.zip', '.xlsx')):
                zip_(ruta, data)
            else:
                out[ruta] = data.decode('utf-8', 'replace')
    return out


class TestFunciones(unittest.TestCase):

    def test_comandos_conocidos_del_catalogo(self):
        self.assertEqual(len(perfil.KNOWN_COMMANDS), 73)
        for cmd in ('show version', 'show running-config', 'show interfaces status', 'show ntp peer-status',
                    '/ip route print', 'pfctl -s rules -v'):
            self.assertIn(cmd, perfil.KNOWN_COMMANDS)
        self.assertNotIn('show interface status', perfil.KNOWN_COMMANDS)   # NX-OS: no está en el catálogo
        for linea, vale in (('SHOW   Version', True), ('show running-config | exclude password', True),
                            ('show version | json', True), ('run show version first', False),
                            ('show version now', False), ('show', False), ('', False)):
            self.assertEqual(perfil.is_known_command(linea), vale, linea)

    def test_decoracion(self):
        for linea, nucleo in (('===== show version =====', 'show version'), ('Command: show version', 'show version'),
                              ('--- Output of show clock ---', 'show clock'), ('### show route', 'show route'),
                              ('Executing: show failover', 'show failover'), ('cmd : show arp', 'show arp'),
                              ('salida de show vpc:', 'show vpc'), ('show version', None),
                              ('Running show version on each switch.', 'show version on each switch.'),
                              ('running-config', None)):
            self.assertEqual(perfil.undecorated(linea), nucleo, linea)

    def test_prefijos(self):
        for linea, tipo in (('2026-12-11 10:00:01 lab-nx-03# show version', 'prefix_timestamp'),
                            ('Dec 11 10:00:01 lab-nx-03# show clock', 'prefix_timestamp'),
                            ('[10:00:09] lab-nx-03# show vlan brief', 'prefix_timestamp'),
                            ('[session 2] lab-nx-03# show vlan brief', 'prefix_bracket'),
                            ('lab-nx-03: lab-nx-03# show version', 'prefix_label'),
                            ('   lab-nx-03# show version', 'prefix_spaces'),
                            ('lab-nx-03# show version', None),                 # ya es un prompt
                            ('Description: to-core#1', None),                  # «1» no tiene forma de comando
                            ('  description to-core#1', None), ('[x]', None), ('10:00:04.123 UTC Fri', None)):
            self.assertEqual(perfil.prefix_type(linea), tipo, linea)

    def test_veredicto_en_su_orden(self):
        base = dict.fromkeys(perfil.COUNT_KEYS + perfil.PREFIX_KEYS, 0)
        for cambios, v in (({}, 'empty'), ({'nonblank': 4, 'cmd_bare': 1, 'cmd_decorated': 1, 'prefixed_prompt': 9,
                                             'json_xml': 4}, 'script_without_prompts'),
                           ({'nonblank': 4, 'cmd_bare': 1, 'prefixed_prompt': 2, 'json_xml': 4}, 'prefixed_prompts'),
                           ({'nonblank': 4, 'prefixed_prompt': 1, 'json_xml': 2}, 'json_or_xml'),
                           ({'nonblank': 5, 'json_xml': 2}, 'other')):
            p = dict(base, **cambios)
            self.assertEqual(perfil.verdict(p), v, cambios)
        self.assertEqual([perfil.max_len_range(n) for n in (0, 80, 81, 200, 1000, 1001)],
                         ['<=80', '<=80', '<=200', '<=200', '<=1000', '>1000'])

    def test_listas_de_la_traza_iguales(self):
        self.assertEqual(TR.VEREDICTOS, perfil.VERDICTS)
        self.assertEqual(TR.CLAVES_PERFIL, perfil.COUNT_KEYS + perfil.PREFIX_KEYS)
        self.assertEqual(TR.RANGOS_LINEA, perfil.MAX_LEN_RANGES)
        self.assertEqual(sorted(perfil.MESSAGES), sorted(perfil.VERDICTS))
        for texto in perfil.MESSAGES.values():   # textos fijos: a lo sumo un entero
            self.assertEqual(re.findall(r'%.', texto), ['%d'] if '%' in texto else [])

    def test_no_cambia_los_conteos_de_info(self):
        tmp = tempfile.mkdtemp(prefix='perfil_')
        self.addCleanup(shutil.rmtree, tmp, True)
        escribir(tmp, 'a.txt', '\x1b[1mshow version\x1b[0m\n[2026-12-11 10:00:01] x\nshow clock --More-- \n')
        info = FileInfo('a.txt', os.path.join(tmp, 'a.txt'))
        self.assertTrue(sniff_text_file(info))
        p = perfil.perfilar(info)
        self.assertEqual((p['cmd_bare'], p['lines'], p['verdict']), (2, 3, 'script_without_prompts'))
        self.assertEqual((info.ansi_removed, info.pager_removed, info.timestamps_removed), (0, 0, 0))
        self.assertTrue(all(isinstance(p[k], int) for k in p if k not in ('verdict', 'max_len')))


class TestCorrida(unittest.TestCase):
    """Una corrida de Netcap con todas las capturas: files.csv, consola y run.log."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='perfil_')
        entrada = os.path.join(cls.tmp, 'entrada')
        os.makedirs(entrada)
        for nombre, (texto, fin, _v, _c, _m) in CAPTURAS.items():
            escribir(entrada, nombre, texto, fin)
        escribir(entrada, CONFIG[0], CONFIG[1], '\r\n')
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

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_veredicto_conteos_y_motivo(self):
        for nombre, (_t, _f, veredicto, conteos, motivo) in CAPTURAS.items():
            with self.subTest(archivo=nombre):
                f = self.filas[nombre]
                estado = 'parsed' if nombre in LEIDOS else 'skipped_unsupported'
                self.assertEqual((f['status'], f['profile'], f['profile_counts'], f['message']),
                                 (estado, veredicto, conteos, motivo))
                if nombre in LEIDOS:   # EN-B2: la advertencia del modo script, no el motivo
                    self.assertIn(perfil.SCRIPT_WARNING % (nombre, perfil.SCRIPT_SOURCE_TEXT[LEIDOS[nombre]]) + '\n',
                                  self.consola)
                    self.assertNotIn('  - %s:' % nombre, self.consola)
                else:
                    self.assertIn('  - %s: skipped_unsupported\n' % nombre, self.consola)
                    self.assertIn(' '.join(cli.wrap_words(motivo, 104)[0].split()), self.consola)
                self.assertEqual(len(re.findall(r'File %s: structure profile %s \(%s;prefix_timestamp=[0-9]+;'
                                                r'prefix_bracket=[0-9]+;prefix_label=[0-9]+;prefix_spaces=[0-9]+\)'
                                                % (re.escape(nombre), veredicto, re.escape(conteos)), self.log)), 1)
        self.assertIn('prefix_timestamp=3;prefix_bracket=0;prefix_label=0;prefix_spaces=0)', self.log)
        self.assertNotIn(constantes.TEXT_WITHOUT_PROMPTS_MESSAGE, self.consola)

    def test_configuracion_completa_sigue_parsed_sin_perfil(self):
        f = self.filas[CONFIG[0]]
        self.assertEqual((f['status'], f['devices'], f['profile'], f['profile_counts']),
                         ('parsed', 'lab-nx-05', '', ''))
        self.assertNotIn('File %s: structure profile' % CONFIG[0], self.log)

    def test_excel_con_las_columnas(self):
        with zipfile.ZipFile(os.path.join(self.salida, 'export.zip')) as z:
            libro = [n for n in z.namelist() if n.endswith('.xlsx')]
            self.assertEqual(len(libro), 1)
            with zipfile.ZipFile(io.BytesIO(z.read(libro[0]))) as x:
                hojas = ''.join(x.read(n).decode('utf-8') for n in x.namelist() if n.startswith('xl/'))
        for texto in ('Profile counts', 'script_without_prompts', 'prefixed_prompt=3;config_sig=0;json_xml=1'):
            self.assertIn(texto, hojas)


class Base(unittest.TestCase):

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='perfil_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        for d in ('entrada', 'config'):
            os.makedirs(os.path.join(self.raiz, d))

    def correr(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            codigo = O.main(self.raiz)
        return codigo, out.getvalue() + err.getvalue()


class TestMarcaSembrada(Base):
    """Garantía: ningún texto del archivo sale por ninguna vía."""

    def test_la_marca_no_sale(self):
        entrada = os.path.join(self.raiz, 'entrada')
        escribir(entrada, 'a_captura.txt', P.CAPTURA)
        # EN-B2: «switchname lab-sw-08» y el Device name de la marca son dos nombres: no se lee en modo script
        escribir(entrada, 'b_script.txt', (
            'show version\n  Device name: %s-sw\nswitchname lab-sw-08\n===== show clock =====\n10:00:01 UTC %s\n'
            '[%s] lab-sw-09# show clock\n%s: lab-sw-09# show version\n{"host_name": "%s"}\n'
            'interface %s\n  description %s\n' % ((MARCA,) * 7)), '\r\n')
        codigo, consola = self.correr()
        self.assertEqual(codigo, 2, consola)
        motivo = perfil.MESSAGES['script_without_prompts'] % 2
        self.assertIn('  - b_script.txt: skipped_unsupported\n', consola)
        self.assertIn(cli.wrap_words(motivo, 104)[0], consola)
        corrida = [os.path.join(self.raiz, 'salida', d) for d in os.listdir(os.path.join(self.raiz, 'salida'))
                   if d[:1].isdigit()][0]
        todo = textos(os.path.join(self.raiz, 'salida'))
        conteos = ('lines=10;nonblank=10;max_len=<=80;cmd_bare=1;cmd_decorated=1;prefixed_prompt=2;config_sig=1;'
                   'json_xml=2')
        # que cada vía sí lleva el perfil (si no, la prueba de la marca no diría nada)
        filas = {f['file']: f for f in csv.DictReader(io.StringIO(todo[os.path.join(
            corrida, 'export', 'tables', 'files.csv')].lstrip('﻿')))}
        self.assertEqual((filas['b_script.txt']['profile'], filas['b_script.txt']['profile_counts']),
                         ('script_without_prompts', conteos))
        self.assertIn('File b_script.txt: structure profile script_without_prompts (%s;' % conteos,
                      todo[os.path.join(corrida, 'local_only', 'run.log')])
        self.assertIn(perfil.SCRIPT_NOT_READ % ('b_script.txt', 'two different device names'),
                      todo[os.path.join(corrida, 'local_only', 'run.log')])
        traza = todo[os.path.join(corrida, 'local_only', TR.ARCHIVO)]
        linea = [ln for ln in traza.splitlines() if ' perfil archivo ' in ln]
        self.assertEqual(len(linea), 1, traza)
        self.assertRegex(linea[0], r'^[0-9]{2}:[0-9]{2}\.[0-9] perfil archivo 2: script_without_prompts \(%s;'
                                   r'prefix_timestamp=0;prefix_bracket=1;prefix_label=1;prefix_spaces=0\)\Z'
                         % re.escape(conteos))
        lineas = traza.splitlines()
        anterior = lineas[lineas.index(linea[0]) - 1]   # tras el fin de su archivo (lo aplica run_pipeline)
        self.assertIn(' fin archivo 2: skipped_unsupported, 0 equipos, ', anterior)
        for ln in lineas:
            self.assertIsNotNone(TR.plantilla_de(ln), ln)
        self.assertTrue([r for r in todo if r.endswith('.xlsx!xl/workbook.xml')])
        self.assertTrue([r for r in todo if '!' in r and r.split('!')[0].endswith('export.zip')])
        # la marca: en ningún archivo de salida/ (con el interior de export.zip y del Excel) ni en la consola
        self.assertNotIn(MARCA.lower(), consola.lower())
        self.assertEqual([r for r, t in todo.items() if MARCA.lower() in t.lower()], [])


class TestPlantillaPerfil(unittest.TestCase):
    """La plantilla PERFIL y sus huecos tipados, con el validador de diagnostico_completo."""

    BUENA = ('00:01.2 perfil archivo 3: prefixed_prompts (lines=23;nonblank=20;max_len=<=80;cmd_bare=0;'
             'cmd_decorated=0;prefixed_prompt=3;config_sig=0;json_xml=1;prefix_timestamp=3;prefix_bracket=0;'
             'prefix_label=0;prefix_spaces=0)')

    def test_huecos(self):
        rutas = {'motor/traza.py'}
        malas = [self.BUENA.replace('prefixed_prompts', 'scripted'),               # veredicto fuera de la lista
                 self.BUENA.replace('lines=23', 'lines=x23'),                       # no es un entero
                 self.BUENA.replace('max_len=<=80', 'max_len=81'),                  # rango fuera de la lista
                 self.BUENA.replace('json_xml=1', 'hostname=1'),                    # clave fuera de la lista
                 self.BUENA.replace(';prefix_spaces=0', ''),                        # falta una clave
                 self.BUENA.replace('cmd_bare=0', 'cmd_bare=0 %s' % MARCA),
                 self.BUENA.replace(')', ';extra=%s)' % MARCA)]
        buenas, omitidas, nombres = DC.validar_traza([self.BUENA] + malas, TR.PLANTILLAS, rutas, '.')
        self.assertEqual((buenas[0], nombres[0], omitidas), (self.BUENA, 'PERFIL', len(malas)))

    def test_evento_del_observador(self):
        t = TR.Traza(tempfile.gettempdir(), 'procesar', ultimo_error=False)
        conteos = self.BUENA.split('(', 1)[1][:-1]
        t('inicio_archivo', {'numero': 3, 'extension': '.txt', 'tamano': 10, 'sha256': 'ab' * 32})
        t('perfil_archivo', {'numero': 3, 'veredicto': 'prefixed_prompts', 'conteos': conteos})
        t('perfil_archivo', {'numero': 3, 'veredicto': MARCA, 'conteos': conteos})               # -> other
        t('perfil_archivo', {'numero': 3, 'veredicto': 'other', 'conteos': conteos + MARCA})    # no se escribe
        lineas = [ln for ln in t.lineas if ' perfil archivo ' in ln]
        self.assertEqual([re.sub(r'^\S+ ', '', ln) for ln in lineas],
                         [self.BUENA.split(' ', 1)[1], self.BUENA.split(' ', 1)[1].replace('prefixed_prompts',
                                                                                             'other')])
        self.assertFalse([ln for ln in t.lineas if MARCA in ln])


if __name__ == '__main__':
    unittest.main()
