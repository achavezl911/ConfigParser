# -*- coding: utf-8 -*-
"""C-17: --diff no afirma de más (D-146, D-147 y la hora de WireGuard de D-148). Capturas sintéticas."""

import contextlib
import csv
import io
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import netcap_parser as N  # noqa: E402
from motor.netcap import comparacion as C  # noqa: E402
from motor.netcap.constantes import FatalError  # noqa: E402

AVISO = {'category': 'scope', 'device_id': '', 'object': C.NOT_COMPARED, 'change': 'not compared', 'before': '',
         'after': ''}
VERSION = ('show version', 'Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE '
                           'SOFTWARE (fc3)\nlab-sw uptime is 3 weeks, 1 day')
CONFIG = ('show running-config', 'Building configuration...\n\nCurrent configuration : 900 bytes\n!\nversion 15.2\n'
          'hostname lab-sw\n!\ninterface GigabitEthernet1/0/7\n switchport access vlan 1\n!\nntp server 10.44.0.9\n'
          'logging host 10.44.0.8\nend')
ESTADO = ('show interfaces status', 'Port      Name               Status       Vlan       Duplex  Speed Type\n'
          'Gi1/0/7   PRENSA             err-disabled 1            auto   auto 10/100/1000BaseTX')
ESTADO_BIEN = (ESTADO[0], ESTADO[1].replace('err-disabled', 'connected   '))
BREVE = ('show ip interface brief', 'Interface              IP-Address      OK? Method Status                Protocol\n'
         'Vlan1                  10.44.0.1       YES NVRAM  up                    up      \n'
         'GigabitEthernet1/0/7   unassigned      YES unset  down                  down    ')


def captura(*comandos):
    return ''.join('lab-sw#%s\n%s\n' % c for c in comandos) + 'lab-sw#\n'


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='c17_')
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.n = 0

    def correr(self, texto, diff=None):
        """(filas de changes.csv, consola, carpeta de salida)."""
        self.n += 1
        entrada, salida = (os.path.join(self.tmp, '%s%d' % (x, self.n)) for x in 'es')
        os.makedirs(entrada)
        with open(os.path.join(entrada, 'sw.txt'), 'w', encoding='utf-8', newline='') as fh:
            fh.write(texto)
        consola = io.StringIO()
        with contextlib.redirect_stdout(consola):
            run = N.run_pipeline(N.Options([entrada], salida, quiet=True, diff=diff))
        with open(os.path.join(salida, 'export', 'tables', 'changes.csv'), encoding='utf-8-sig', newline='') as fh:
            filas = list(csv.DictReader(fh))
        self.assertEqual(filas, run.tables['changes'])
        return filas, consola.getvalue(), salida

    def paquete(self, tablas):
        """Paquete mínimo: cada tabla con su texto."""
        self.n += 1
        dest = os.path.join(self.tmp, 'p%d' % self.n)
        os.makedirs(os.path.join(dest, 'tables'))
        for nombre, texto in tablas.items():
            with open(os.path.join(dest, 'tables', nombre + '.csv'), 'w', encoding='utf-8-sig', newline='') as fh:
                fh.write(texto)
        return dest

    def error(self, ruta):
        with self.assertRaises(FatalError) as e:
            C._read_previous_tables(ruta)
        return str(e.exception)


class TestPaquete(Base):
    COMPLETO = dict((t, 'device_id\r\n') for t in C.REQUIRED_TABLES)

    def test_lo_que_se_lee_es_obligatorio(self):
        self.assertEqual(set(C.REQUIRED_TABLES), set(t for _c, t, _k, _f in C.DIFF_KEYS) | {'checks_coverage',
                                                                                         'commands'})

    def test_completo(self):
        self.assertEqual(set(C._read_previous_tables(self.paquete(self.COMPLETO))), set(C.REQUIRED_TABLES))

    def test_carpeta_que_no_es_un_paquete(self):
        texto = self.error(self.tmp)
        for t in C.REQUIRED_TABLES:
            self.assertIn('tables/%s.csv' % t, texto)
        dentro = os.path.join(self.paquete(self.COMPLETO), 'tables')   # la propia carpeta tables/
        self.assertIn('tables/devices.csv', self.error(dentro))

    def test_sin_una_tabla_dice_cual(self):
        for falta in C.REQUIRED_TABLES:
            for vacia in (False, True):   # el archivo no está, o está sin encabezado
                with self.subTest(tabla=falta, vacia=vacia):
                    tablas = dict(self.COMPLETO)
                    del tablas[falta]
                    if vacia:
                        tablas[falta] = ''
                    texto = self.error(self.paquete(tablas))
                    self.assertEqual([t for t in C.REQUIRED_TABLES if 'tables/%s.csv' % t in texto], [falta])

    def test_zip(self):
        ruta = os.path.join(self.tmp, 'x.zip')
        with zipfile.ZipFile(ruta, 'w') as zf:
            for t in C.REQUIRED_TABLES[1:]:
                zf.writestr('export/tables/%s.csv' % t, 'device_id\r\n')
        self.assertIn('Missing: tables/devices.csv.', self.error(ruta))

    def test_hallazgos_de_un_paquete_viejo(self):
        """Un paquete sin finding_items pero con findings (hallazgos sin agrupar) sigue valiendo."""
        tablas = dict(self.COMPLETO)
        tablas['findings'] = tablas.pop('finding_items')
        self.assertIn('finding_items', C._read_previous_tables(self.paquete(tablas)))

    def test_celda_grande(self):
        """D-147: más de 131 072 caracteres en una celda, en carpeta y en zip."""
        grande = 'x' * 200000
        tablas = dict(self.COMPLETO, objects='device_id,members\r\nfw1,%s\r\n' % grande)
        carpeta = self.paquete(tablas)
        ruta = os.path.join(self.tmp, 'g.zip')
        with zipfile.ZipFile(ruta, 'w') as zf:
            for t, texto in tablas.items():
                zf.writestr('export/tables/%s.csv' % t, texto)
        antes = csv.field_size_limit()
        self.addCleanup(csv.field_size_limit, antes)
        for previo in (carpeta, ruta):
            csv.field_size_limit(131072)
            self.assertEqual(C._read_previous_tables(previo)['objects'][0]['members'], grande)


class TestCorrida(Base):
    def test_siempre_dice_lo_que_no_compara(self):
        texto = captura(VERSION, CONFIG, ESTADO, BREVE)
        _f, consola, salida = self.correr(texto)
        self.assertNotIn(C.NOT_COMPARED, consola)   # sin --diff no se dice nada
        filas, consola, _s = self.correr(texto, salida)
        self.assertEqual(filas, [AVISO])
        self.assertIn('Changes since the previous run: 0 (previous findings not compared: 0)\n%s\n' % C.NOT_COMPARED,
                      consola)

    def test_hallazgo_sin_su_comando(self):
        """El puerto sigue mal, pero la segunda visita no trae show interfaces status; ST-03 dice «evaluated»."""
        _f, _c, salida = self.correr(captura(VERSION, CONFIG, ESTADO, BREVE))
        def st03(*comandos):
            filas, consola, _s = self.correr(captura(*comandos), salida)
            return [(r['change'], r['after']) for r in filas if r['object'] == 'ST-03 GigabitEthernet1/0/7'], consola
        filas, consola = st03(VERSION, CONFIG, BREVE)
        self.assertEqual(filas, [('not compared', 'no complete output of "show interfaces status" in this run')])
        self.assertIn('previous findings not compared: 1)', consola)
        self.assertEqual(st03(VERSION, CONFIG, ESTADO_BIEN, BREVE)[0], [('removed', '')])


def hallazgo(check='MG-04', objeto='snmp', ref='a.txt:12', equipo='r1'):
    return {'device_id': equipo, 'check': check, 'object': objeto, 'severity': 'high', 'evidence_ref': ref}


def comando(texto, ini='10', fin='20', estado='parsed', archivo='a.txt'):
    return {'device_id': 'r1', 'file': archivo, 'line_start': ini, 'line_end': fin, 'command': texto, 'status': estado}


def cobertura(evaluada='yes', motivo='evaluated', check='MG-04'):
    return [{'device_id': 'r1', 'check': check, 'evaluated': evaluada, 'reason': motivo}]


class TestHallazgos(unittest.TestCase):
    def filas(self, previo, hoy, viejo=None):
        previo = dict({'finding_items': [viejo or hallazgo()], 'checks_coverage': cobertura(),
                       'commands': [comando('show running-config')]}, **previo)
        hoy = dict({'finding_items': [], 'devices': [{'device_id': 'r1'}], 'checks_coverage': cobertura(),
                    'commands': [comando('show running-config')]}, **hoy)
        return [(r['change'], r['after']) for r in C.diff_rows(previo, hoy)]

    def test_corregido(self):
        self.assertEqual(self.filas({}, {}), [('removed', '')])

    def test_verificacion_no_evaluada(self):
        for evaluada, motivo in (('no', 'no configuration'), ('yes', 'partly evaluated: show run: cut')):
            with self.subTest(motivo=motivo):
                self.assertEqual(self.filas({}, {'checks_coverage': cobertura(evaluada, motivo)}),
                                 [('not compared', motivo)])
        self.assertEqual(self.filas({}, {'checks_coverage': cobertura(check='MG-01')}),
                         [('not compared', 'the check was not evaluated in this run')])

    def test_equipo_que_no_vino(self):
        self.assertEqual(self.filas({}, {'devices': [{'device_id': 'r2'}]}),
                         [('not compared', 'the device is not in this run')])

    def test_comando_que_no_vino_o_vino_mal(self):
        falta = [('not compared', 'no complete output of "show running-config" in this run')]
        self.assertEqual(self.filas({}, {'commands': []}), falta)
        for estado in C.UNUSABLE_STATUS:
            with self.subTest(estado=estado):
                self.assertEqual(self.filas({}, {'commands': [comando('show running-config', estado=estado)]}), falta)

    def test_cada_fuente_cuenta(self):
        previo = {'commands': [comando('show running-config'), comando('show logging', '30', '40')]}
        self.assertEqual(self.filas(previo, {}, hallazgo(ref='a.txt:12;a.txt:33-35')),
                         [('not compared', 'no complete output of "show logging" in this run')])

    def test_seccion_dentro_de_otra(self):
        previo = {'commands': [comando('show tech-support', '1', '90'), comando('show running-config')]}
        self.assertEqual(self.filas(previo, {}), [('removed', '')])

    def test_puerto_que_ya_esta_arriba(self):
        """ST-03: cuentan todas las fuentes del puerto, pero verlo arriba basta."""
        previo = {'commands': [comando('show running-config'), comando('show interfaces status', '30', '40')],
                  'interfaces': [{'device_id': 'r1', 'interface': 'Gi1', 'source_ref': 'a.txt:12;a.txt:31'}]}
        for estado, sale in (('up', 'removed'), ('down', 'not compared')):
            hoy = {'interfaces': [{'device_id': 'r1', 'interface': 'Gi1', 'oper_status': estado}],
                   'checks_coverage': cobertura(check='ST-03')}
            filas = self.filas(previo, hoy, hallazgo('ST-03', 'Gi1'))
            self.assertEqual([c for c, _a in filas if c != 'modified'], [sale])

    def test_otra_acl_de_nombre_parecido(self):
        """La ACL OUT no se volvió a pedir; OUT-OT, que empieza igual, sí."""
        previo = {'commands': [comando('show access-list OUT'), comando('show access-list OUT-OT', '30', '40')]}
        self.assertEqual(self.filas(previo, {'commands': [comando('show access-list OUT-OT')]}),
                         [('not compared', 'no complete output of "show access-list OUT" in this run')])

    def test_tope(self):
        viejos = [hallazgo(objeto=str(i)) for i in range(5)]
        with mock.patch.object(C, 'DIFF_CAP', 2):
            filas = C.diff_rows({'finding_items': viejos}, {'devices': [{'device_id': 'r2'}]})
        self.assertEqual([r['change'] for r in filas], ['not compared'] * 2 + ['summary'])
        self.assertEqual(filas[-1]['object'], '(3 more findings not compared)')

    def test_mismo_comando(self):
        for a, b, igual in (('show  version', 'show version', True), ('show run | no-more', 'show run', True),
                            ('show access-list OUT', 'show access-list OUT-OT', False),
                            ('show access-list OUT', 'show access-list Out', False),
                            ('show ip route vrf OT', 'show ip route vrf OTB', False),
                            ('show running-config', 'sh run', False), ('show run', 'show run | include ntp', False),
                            ('show ip route', 'show ip route vrf OT', False),
                            ('show ip route 10.1.1.1', 'show ip route 10.1.1.10', False),
                            ('show interfaces status', 'show interfaces', False), ('show vlan', 'show version', False)):
            with self.subTest(a=a, b=b):
                self.assertEqual((C._same_command(a, b), C._same_command(b, a)), (igual, igual))


class TestWireGuard(unittest.TestCase):
    def grupos(self, antes, despues, clase='wireguard'):
        a, b = ([{'device_id': 'r1', 'peer': '', 'kind': clase, 'interface': 'wg0', 'state': e} for e in estados]
                for estados in (antes, despues))
        return [(r['before'], r['after']) for r in C.diff_rows({'vpn_peers': a}, {'vpn_peers': b})]

    def filas(self, antes, despues):
        return self.grupos([antes], [despues])

    def test_estados_de_los_pares_sin_ip(self):
        """Comparten clave: se nota si uno cualquiera se queda sin saludo; no la hora, el orden ni cuántas filas son."""
        a, b, no = 'last handshake 2026-12-01 10:00:00 UTC', 'last handshake 2026-12-02 11:00:00 UTC', 'no handshake'
        self.assertEqual(self.grupos([a] * 3, [b] * 3), [])
        self.assertEqual(self.grupos([a, no], [no, b]), [])
        self.assertEqual(self.grupos([a], [a, b]), [])   # la misma hora en los dos ya venía en una fila
        self.assertEqual(self.grupos([a, b], [no, b]), [('state=' + b, 'state=last handshake, no handshake')])
        self.assertEqual(self.grupos([no, a], [no, no]), [('state=last handshake, no handshake', 'state=' + no)])

    def test_cuantos_pares(self):
        def corrida(n, orden='wg show all latest-handshakes', par='', estado='parsed'):
            return {'vpn_peers': [{'device_id': 'r1', 'peer': par, 'kind': 'wireguard', 'interface': 'wg0',
                                   'state': 'last handshake 2026-12-01 10:00:00 UTC'}],
                    'commands': [dict(comando(orden, estado=estado), records=n)]}
        def filas(antes, despues):
            return [(r['object'], r['before'], r['after']) for r in C.diff_rows(antes, despues)]
        uno = [('wireguard', 'peers=3', 'peers=2')]
        self.assertEqual(filas(corrida('3'), corrida(2)), uno)
        self.assertEqual(filas(corrida('3', 'sudo wg show all endpoints'), corrida(2)), uno)
        self.assertEqual(filas(corrida('3'), corrida(3)), [])
        self.assertEqual(filas(corrida('3'), corrida(2, estado='truncated')), [])
        self.assertEqual(filas(corrida('3', par='192.0.2.1'), corrida(2, par='192.0.2.1')), [])   # ya sale por su IP

    def test_la_hora_no_es_un_cambio(self):
        hora = 'last handshake 2026-12-0%d 10:00:00 UTC'
        self.assertEqual(self.filas(hora % 1, hora % 2), [])
        self.assertEqual(self.filas('último handshake 2026-12-01 10:00:00 UTC', hora % 2), [])
        self.assertEqual(self.filas(hora % 1, 'no handshake'), [('state=' + hora % 1, 'state=no handshake')])
        self.assertEqual(self.filas('no handshake', hora % 1), [('state=no handshake', 'state=' + hora % 1)])


if __name__ == '__main__':
    unittest.main()
