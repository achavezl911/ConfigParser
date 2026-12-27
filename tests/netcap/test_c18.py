# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-18): un error interno en un equipo no detiene el reporte de los demás, nada de lo que falló queda
como evaluado, y lo que tapa claves o escribe la entrega sigue deteniendo la corrida. Solo muestras sintéticas."""

import collections
import contextlib
import csv
import inspect
import io
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from tests.netcap.test_v150 import N

PIPELINE = sys.modules['netcap.pipeline']
MOTOR = sys.modules['netcap.verificaciones.motor']
CORRIDA = sys.modules['netcap.corrida']
COPIAS = sys.modules['netcap.copias']
EDGEOS = sys.modules['netcap.parsers.edgeos']
SEGMENTACION = sys.modules['netcap.segmentacion']
REPORTES = sys.modules['netcap.salidas.reportes']
TABLAS = sys.modules['netcap.tablas']
R = sys.modules['netcap.resguardo']
MUESTRAS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'samples', 'inputs')
POLITICA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'acp', 'fixture', 'acp_sintetico.pdf')
CON_VERIFICACIONES = 'revisar(' in inspect.getsource(MOTOR.evaluate_checks)
CON_COPIAS = 'COPIAS' in inspect.getsource(CORRIDA.Run.elegir_copias)
CON_REPORTES = hasattr(REPORTES, 'INTERNAL_ERRORS')
CON_EQUIPOS = hasattr(CORRIDA.Run, '_decidir_equipos')
V12 = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures_v12', 'inputs')
ESPERA = 'el motor todavía no llama a sus grupos con resguardo (se engancha al integrar)'

MALO = 'sw-malo-3'
CLAVE = 'Lab-Tapar-77'           # escrita en la captura: no sale nunca
EXCEPCION = 'Lab-Excepcion-88'   # lo que diría el mensaje de la excepción
ARCHIVOS = ('devices', 'interfaces', 'routes', 'checks_coverage', 'findings', 'finding_items', 'mgmt_plane', 'commands')


ENTRE = ('topology_edges', 'segmentation_matrix')
SIN_EL = {}


def ios(host, n, reloj='10:00:00.000 UTC Mon Dec 14 2026'):
    p = host + '#'
    return '\n'.join([
        p + 'show running-config', 'Building configuration...', '', 'version 15.2', 'hostname ' + host, '!',
        'username admin privilege 15 password 0 ' + CLAVE, 'snmp-server community %s RW' % CLAVE, '!',
        'interface GigabitEthernet0/1', ' ip address 10.20.%d.1 255.255.255.0' % n, '!',
        'interface GigabitEthernet0/2', ' ip address 10.30.%d.1 255.255.255.0' % n, ' shutdown', '!',
        'ip http server', 'ip route 0.0.0.0 0.0.0.0 10.20.%d.254' % n, '!', 'line vty 0 4', ' transport input telnet', '!',
        'end', '', p + 'show clock', reloj, p + 'show ip arp',
        'Protocol  Address          Age (min)  Hardware Addr   Type   Interface',
        'Internet  10.20.%d.1              -   0200.0a14.0%d01  ARPA   GigabitEthernet0/1' % (n, n), p, ''])


def eventos(*equipos):
    cols = ['Initiator IP', 'Responder IP', 'Destination Port / ICMP Code', 'Protocol', 'Action', 'Access Control Rule',
            'Ingress Security Zone', 'Egress Security Zone', 'Device', 'Count']
    return '\n'.join([','.join(cols)] + ['10.20.1.5,10.30.1.5,443 (https) / tcp,tcp,Allow,Regla-1,inside,outside,%s,5' % e
                                        for e in equipos]) + '\n'


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='c18_')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.n = 0

    def correr(self, textos, **opciones):
        """Una corrida: (run, carpeta). `textos`: {nombre: contenido} o rutas de archivos que ya existen."""
        self.n += 1
        ent, self.salida = os.path.join(self.tmp, 'e%d' % self.n), os.path.join(self.tmp, 's%d' % self.n)
        os.mkdir(ent)
        rutas = list(textos)
        if isinstance(textos, dict):
            rutas = [os.path.join(ent, k) for k in textos]
            for ruta, t in zip(rutas, textos.values()):
                with open(ruta, 'w', encoding='utf-8', newline='\n') as fh:
                    fh.write(t)
        return N.run_pipeline(N.Options(rutas, self.salida, quiet=True, **opciones))

    def tres(self):
        return collections.OrderedDict([('a.txt', ios('sw-uno-1', 1)), ('b.txt', ios('sw-dos-2', 2)), ('z.txt', ios(MALO, 3))])

    def tabla(self, nombre):
        with open(os.path.join(self.salida, 'export', 'tables', nombre + '.csv'), encoding='utf-8-sig', newline='') as fh:
            return list(csv.DictReader(fh))

    def de_los_demas(self, malos=(MALO,)):
        """Lo que salió de los equipos que no fallaron, sin los folios de los hallazgos (se numeran entre todos)."""
        return dict((t, [dict((k, v) for k, v in f.items() if k not in ('finding_id', 'item_id'))
                         for f in self.tabla(t) if f['device_id'] not in malos]) for t in ARCHIVOS)

    def sin_el(self):
        """Lo de los otros dos equipos en una corrida sin el que falla (se corre una vez)."""
        if not SIN_EL:
            textos = self.tres()
            del textos['z.txt']
            self.assertEqual(self.correr(textos).exit_code, 0)
            SIN_EL.update(self.de_los_demas(), **dict((t, self.tabla(t)) for t in ENTRE))
        return dict((k, v) for k, v in SIN_EL.items() if k not in ENTRE)

    def cobertura(self, run, did=MALO):
        filas = [c for c in run.coverage if c['device_id'] == did]
        self.assertEqual(len(filas), len(set(c['check'] for c in filas)))
        return dict((c['check'], (c['evaluated'], c['reason'])) for c in filas)

    def completa(self, run, did=MALO):
        cob = self.cobertura(run, did)
        self.assertEqual([c for c in N.CHECKS if c not in cob and c != 'FL-05'], [])
        return cob

    def nada_se_ve(self, consola=''):
        """Ni la clave de la captura ni el mensaje de la excepción, en nada de lo que queda en la carpeta."""
        for carpeta, _s, archivos in os.walk(self.salida):
            for a in archivos:
                with open(os.path.join(carpeta, a), 'rb') as fh:
                    datos = fh.read()
                for texto in (CLAVE, EXCEPCION):
                    self.assertNotIn(texto.encode(), datos, a)
        for texto in (CLAVE, EXCEPCION):
            self.assertNotIn(texto, consola)

    def texto(self, rel):
        with open(os.path.join(self.salida, 'export', rel), encoding='utf-8') as fh:
            return fh.read()

    def avisos(self, run):
        return [x for x in run.logs if R.ERROR_INTERNO in x]


def es_malo(x, malos):
    if isinstance(x, (list, tuple)):
        return any(es_malo(y, malos) for y in x)
    return getattr(x, 'device_id', None) in malos


@contextlib.contextmanager
def falla(modulo, nombre, malos=(MALO,), exc=None):
    """`nombre`, como lo busca `modulo`, falla con los equipos `malos`; None, con cualquiera."""
    real = getattr(modulo, nombre)

    def doble(*args, **kw):
        if malos is None or any(es_malo(a, malos) for a in list(args) + list(kw.values())):
            raise exc or TypeError(EXCEPCION)
        return real(*args, **kw)
    with mock.patch.object(modulo, nombre, doble):
        yield


# (nombre que busca pipeline, paso, verificación que depende de él o None)
PASOS = (('finalize_device', R.CONSOLIDAR, 'MG-01'), ('clock_offsets', R.RELOJ, 'MG-11'),
         ('config_saves', R.GUARDADO, 'MG-12'), ('interface_vrfs', R.VRF, 'MG-02'), ('syslog_paths', R.SYSLOG, 'MG-13'),
         ('interface_rates', R.TASAS, None), ('mirror_sessions', R.ESPEJO, 'L2-02'), ('annotate_lifecycle', R.CICLO, None))
GRUPOS = (('firewall', R.G_REGLAS), ('nat', R.G_NAT), ('mgmt', R.G_ADMIN), ('state', R.G_ESTADO), ('secrets', R.G_SECRETOS),
          ('backups', R.G_RESPALDOS), ('unsaved', R.G_GUARDADO), ('syslog_path', R.G_SYSLOG), ('clock', R.G_RELOJ),
          ('_st04', R.G_V12))


class TestPasos(Base):
    def test_cada_paso_de_un_equipo(self):
        sin_el = self.sin_el()
        for nombre, paso, check in PASOS:
            with self.subTest(nombre), falla(PIPELINE, nombre):
                run = self.correr(self.tres())
                self.assertEqual(run.exit_code, 2)
                self.assertEqual(self.de_los_demas(), sin_el)
                self.assertEqual(len(self.avisos(run)), 1, self.avisos(run))
                self.assertIn('Device %s: internal error in the program, step "%s" (exception type: TypeError)'
                              % (MALO, paso.nombre), self.avisos(run)[0])
                cob = self.completa(run)
                for _como, checks in paso.depende:
                    for c in checks:
                        self.assertNotEqual(cob.get(c, ('no', ''))[0], 'yes', c)
                if check:
                    self.assertIn(R.MOTIVO_INTERNO, cob[check][1])
                self.nada_se_ve()

    def test_consolidar_a_medias_en_cualquier_punto(self):
        """El equipo queda con lo que alcanzó a leer, sin nada evaluado y con su renglón en todas partes."""
        con = sys.modules['netcap.consolidacion']
        for nombre in ('determine_platform', 'cierra_ros'):
            if not hasattr(con, nombre):
                continue
            with self.subTest(nombre), falla(con, nombre):
                run = self.correr(self.tres())
                self.assertEqual(run.exit_code, 2)
                cob = self.completa(run)
                self.assertEqual([c for c, (e, m) in cob.items() if e == 'yes' or R.MOTIVO_INTERNO not in m], [])
                self.assertIn(MALO, [d['device_id'] for d in self.tabla('devices')])
                self.nada_se_ve()

    def test_dos_equipos_que_fallan(self):
        textos = self.tres()
        textos['y.txt'] = ios('sw-malo-4', 4)
        malos = (MALO, 'sw-malo-4')
        sin_ellos = self.sin_el()
        with falla(PIPELINE, 'finalize_device', malos):
            run = self.correr(textos)
        self.assertEqual((run.exit_code, len(self.avisos(run))), (2, 2))
        self.assertEqual(self.de_los_demas(malos), sin_ellos)
        for did in malos:
            self.assertNotIn('yes', [e for e, _m in self.completa(run, did).values()])

    def test_todos_los_equipos_fallan(self):
        with falla(PIPELINE, 'finalize_device', None):
            run = self.correr(self.tres())
        self.assertEqual((run.exit_code, len(self.avisos(run))), (2, 3))
        self.assertEqual([c for c in run.coverage if c['evaluated'] == 'yes'], [])

    def test_la_pila_solo_va_al_observador(self):
        vistos = []

        def observador(evento, datos):
            vistos.append((evento, datos))
        with falla(PIPELINE, 'clock_offsets'):
            self.correr(self.tres(), observer=observador)
        errores = [d['excepcion'] for e, d in vistos if e == 'error_comando']
        self.assertEqual([type(e).__name__ for e in errores], ['TypeError'])
        self.nada_se_ve()

    def test_lo_que_no_se_atrapa(self):
        for exc, clase in ((MemoryError(), MemoryError), (N.FatalError('x'), N.FatalError),
                           (KeyboardInterrupt(), KeyboardInterrupt)):
            for nombre in ('finalize_device', 'interface_vrfs', 'build_topology', 'build_tables', 'flow_rows'):
                with self.subTest(clase.__name__ + ' ' + nombre), falla(PIPELINE, nombre, None, exc):
                    self.assertRaises(clase, self.correr, self.tres())


class TestEventosYPoliticas(Base):
    def test_eventos(self):
        textos = self.tres()
        textos['ev.csv'] = eventos('sw-uno-1', 'fw-solo-eventos')
        with falla(PIPELINE, 'flow_rows', None):
            run = self.correr(textos)
        self.assertEqual(run.exit_code, 2)
        for did in ('sw-uno-1', 'fw-solo-eventos'):
            cob = self.cobertura(run, did)
            for c in ('FL-01', 'FL-02', 'FL-03', 'FL-04'):
                self.assertEqual(cob[c], ('no', R.MOTIVO_INTERNO), (did, c))
        self.assertNotIn(R.MOTIVO_INTERNO, str(self.cobertura(run, 'sw-dos-2')))   # de este no hay eventos

    @staticmethod
    def con_pdf(textos):
        from motor.manejador_acp import ManejadorACP
        return {'external_handlers': {'.pdf': ManejadorACP()}}

    def test_politica(self):
        rutas = [os.path.join(MUESTRAS, x) for x in sorted(os.listdir(MUESTRAS)) if x[:3] in ('02_', '03_')] + [POLITICA]
        run = self.correr(rutas, **self.con_pdf(rutas))
        virtual = [d.device_id for d in run.devices if getattr(d, 'acp', None) is not None]
        self.assertEqual(len(virtual), 1)
        acp = sys.modules['netcap.politicas.acp']
        for texto in (acp.ACP_NA_REASON, acp.ACP_NA_FLOWS):   # lo que no aplica sigue sin aplicar aunque algo falle
            self.assertTrue(texto.startswith(R.NO_APLICA))
        with falla(PIPELINE, 'register_acp_policies', None):
            run = self.correr(rutas, **self.con_pdf(rutas))
        self.assertEqual((run.exit_code, len(run.devices)), (2, 2))
        self.assertIn('File acp_sintetico.pdf: internal error in the program, step "policy PDF" (exception type: TypeError): '
                      'the policy is not evaluated', self.avisos(run)[0])
        self.assertEqual([e for _n, _d, e in run.acp_status], ['not evaluated: ' + R.MOTIVO_INTERNO])
        with falla(PIPELINE, 'finalize_device', virtual):
            run = self.correr(rutas, **self.con_pdf(rutas))
        cob = self.cobertura(run, virtual[0])
        self.assertEqual(set(cob), set(N.CHECKS))
        self.assertNotIn('yes', [e for e, _m in cob.values()])
        self.assertIn(R.MOTIVO_INTERNO, cob['FL-05'][1])
        self.assertTrue(cob['MG-01'][1].startswith(R.NO_APLICA))


class TestEntreEquipos(Base):
    def test_por_un_equipo(self):
        """El que lo hace fallar queda fuera; de los demás sale lo mismo que en una corrida sin él."""
        for nombre, tabla in zip(('build_topology', 'build_segmentation'), ENTRE):
            self.sin_el()
            with self.subTest(nombre), falla(PIPELINE, nombre):
                run = self.correr(self.tres())
                self.assertEqual((run.exit_code, len(self.avisos(run))), (2, 1))
                self.assertIn('Device ' + MALO, self.avisos(run)[0])
                self.assertEqual(self.tabla(tabla), SIN_EL[tabla])

    def test_por_todos(self):
        for nombre, tabla in zip(('build_topology', 'build_segmentation'), ENTRE):
            with self.subTest(nombre), falla(PIPELINE, nombre, None):
                run = self.correr(self.tres())
                self.assertEqual(run.exit_code, 2)
                self.assertIn('All devices: internal error in the program', ' '.join(self.avisos(run)))
                self.assertEqual(self.tabla(tabla), [])

    def test_el_que_no_se_consolido_no_se_compara(self):
        vistos = []
        real = PIPELINE.build_topology

        def topologia(run, devices):
            vistos.append([d.device_id for d in devices])
            return real(run, devices)
        with falla(PIPELINE, 'finalize_device'), mock.patch.object(PIPELINE, 'build_topology', topologia):
            self.correr(self.tres())
        self.assertEqual(vistos, [['sw-dos-2', 'sw-uno-1']])


class TestTablas(Base):
    def test_un_equipo(self):
        sin_el = self.sin_el()
        real = TABLAS.mgmt_plane_rows

        def filas(dev):
            if dev.device_id == MALO and dev.ifaces:   # sus datos la hacen fallar
                raise KeyError(EXCEPCION)
            return real(dev)
        with mock.patch.object(TABLAS, 'mgmt_plane_rows', filas):
            run = self.correr(self.tres())
        self.assertEqual(run.exit_code, 2)
        self.assertIn('step "tables" (exception type: KeyError)', self.avisos(run)[0])
        self.assertEqual(self.de_los_demas(), sin_el)
        for t in ('devices', 'commands', 'checks_coverage', 'findings'):
            self.assertIn(MALO, [f['device_id'] for f in self.tabla(t)], t)
        self.assertNotIn(MALO, [f['device_id'] for f in self.tabla('interfaces')])
        self.nada_se_ve()


@unittest.skipUnless(CON_VERIFICACIONES, ESPERA)
class TestVerificaciones(Base):
    def test_cada_grupo_de_un_equipo(self):
        sin_el = self.sin_el()
        for nombre, paso in GRUPOS:
            with self.subTest(nombre), falla(MOTOR.CheckEngine, nombre):
                run = self.correr(self.tres())
                self.assertEqual((run.exit_code, len(self.avisos(run))), (2, 1))
                self.assertEqual(self.de_los_demas(), sin_el)
                cob = self.completa(run)
                for check in paso.depende[0][1]:
                    self.assertEqual(cob[check][0], 'no')
                    self.assertIn(R.MOTIVO_INTERNO, cob[check][1])
                self.nada_se_ve()

    def test_los_hallazgos_que_dio_se_conservan(self):
        run = self.correr(self.tres())
        self.assertIn('MG-01', [f['check'] for f in run.findings if f['device_id'] == MALO])
        real = MOTOR.CheckEngine.mgmt

        def mgmt(eng, dev):
            real(eng, dev)
            if dev.device_id == MALO:
                raise TypeError(EXCEPCION)
        with mock.patch.object(MOTOR.CheckEngine, 'mgmt', mgmt):
            run = self.correr(self.tres())
        self.assertIn('MG-01', [f['check'] for f in run.findings if f['device_id'] == MALO])
        evaluada, motivo = self.cobertura(run)['MG-01']
        self.assertEqual(evaluada, 'no')
        self.assertTrue(motivo.startswith('partly evaluated: ' + R.MOTIVO_INTERNO), motivo)

    def test_las_reglas_de_un_equipo(self):
        with falla(MOTOR, 'build_rule_views'):
            run = self.correr(self.tres())
        cob = self.completa(run)
        for check in ('FW-01', 'FW-05', 'FW-10'):
            self.assertEqual(cob[check], ('no', R.MOTIVO_INTERNO))
        self.assertNotIn(R.MOTIVO_INTERNO, cob['MG-01'][1])

    def test_la_comparacion_entre_equipos(self):
        zonas = os.path.join(self.tmp, 'zonas.csv')
        with open(zonas, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('device,interface_or_zone,domain\nsw-uno-1,GigabitEthernet0/1,OT\n')
        with falla(MOTOR.CheckEngine, 'cross_device', None):
            run = self.correr(self.tres(), zones=zonas)
        self.assertEqual((run.exit_code, len(self.avisos(run))), (2, 1))
        self.assertTrue(self.avisos(run)[0].startswith('WARNING: All devices: internal error in the program'))
        for did in ('sw-uno-1', 'sw-dos-2', MALO):
            self.assertIn(R.MOTIVO_INTERNO, self.completa(run, did)['RT-03'][1])

    def test_el_que_fallo_no_entra_en_la_comparacion(self):
        for modulo, nombre in ((PIPELINE, 'finalize_device'), (PIPELINE, 'interface_vrfs')):
            vistos = []
            real = MOTOR.CheckEngine.cross_device

            def cruce(eng, devices):
                vistos.append([d.device_id for d in devices])
                return real(eng, devices)
            with self.subTest(nombre), falla(modulo, nombre), mock.patch.object(MOTOR.CheckEngine, 'cross_device', cruce):
                self.completa(self.correr(self.tres()))
                self.assertEqual(vistos, [['sw-dos-2', 'sw-uno-1']])

    def test_sin_sus_reglas_no_se_evaluan_sus_eventos(self):
        """FL-03 compara los eventos con las reglas any-any del equipo: si no se pudieron leer, no queda evaluada."""
        textos = self.tres()
        textos['ev.csv'] = eventos(MALO, 'sw-uno-1')
        for modulo, nombre in ((MOTOR, 'build_rule_views'), (MOTOR.CheckEngine, 'firewall')):
            with self.subTest(nombre), falla(modulo, nombre):
                run = self.correr(textos)
                self.assertIn(R.MOTIVO_INTERNO, self.cobertura(run)['FL-03'][1])
                self.assertNotIn(R.MOTIVO_INTERNO, self.cobertura(run)['FL-01'][1])
                self.assertNotIn(R.MOTIVO_INTERNO, str(self.cobertura(run, 'sw-uno-1')))

    def test_sin_consolidar_no_hay_hallazgos_de_lo_consolidado(self):
        """L2-01 diría que las VLAN de sus puertos no existen: la base de VLAN la junta el paso que falló."""
        rutas = [os.path.join(V12, x) for x in ('int_ios_sw2.txt', 'sec_ios_sw1.txt', 'chk_edge_r5.txt')]
        antes = self.correr(rutas)
        for did in ('sw2', 'sw1', 'r5'):
            with self.subTest(did), falla(PIPELINE, 'finalize_device', (did,)):
                run = self.correr(rutas)
                self.assertEqual(set(f['check'] for f in run.finding_items if f['device_id'] == did) - set(R.CIERTAS), set())
                for check, (evaluada, motivo) in self.completa(run, did).items():
                    self.assertEqual(evaluada, 'no', check)
                    if check not in R.CIERTAS:
                        self.assertEqual(motivo, R.MOTIVO_INTERNO)
                for f in antes.finding_items:   # las que solo leen líneas de la captura siguen siendo ciertas
                    if f['device_id'] == did and f['check'] in R.CIERTAS:
                        self.assertIn((f['check'], f['object']), [(x['check'], x['object']) for x in run.finding_items
                                                                 if x['device_id'] == did])

    def test_cobertura_de_las_capturas(self):
        for nombre in ('say_saved', 'settle'):
            with self.subTest(nombre), falla(MOTOR.CheckEngine, nombre):
                run = self.correr(self.tres())
                self.assertNotIn('yes', [e for e, _m in self.completa(run).values()])
                self.assertIn('yes', [e for e, _m in self.completa(run, 'sw-uno-1').values()])


@unittest.skipUnless(CON_COPIAS, ESPERA)
class TestCopias(Base):
    def test_elegir_entre_copias(self):
        sin_el = self.sin_el()
        with falla(CORRIDA, 'elegir_copias'):
            run = self.correr(self.tres())
        self.assertEqual((run.exit_code, len(self.avisos(run))), (2, 1))
        self.assertEqual(self.de_los_demas(), sin_el)
        self.assertEqual([c for c, (e, m) in self.completa(run).items() if e == 'yes' or R.MOTIVO_INTERNO not in m], [])
        self.nada_se_ve()

    def test_contar_los_hallazgos_de_una_copia(self):
        """Se elige sin esa cuenta: con aviso, y nada de ese equipo queda como evaluado del todo."""
        textos = self.tres()
        textos['z.txt'] = re.sub('.*show clock\n.*\n', '', textos['z.txt'])   # sin hora, no se sabe cuál es la posterior
        textos['z2.txt'] = textos['z.txt'].replace('ip http server', 'no ip http server')

        def cuenta(run, dev, parte):
            raise TypeError(EXCEPCION)
        with mock.patch.object(PIPELINE, 'hallazgos_de', cuenta):
            run = self.correr(textos)
        self.assertEqual((run.exit_code, len(self.avisos(run))), (2, 1))
        self.assertIn('Device %s: %s, step "%s"' % (MALO, R.ERROR_INTERNO, R.CONTAR.nombre), self.avisos(run)[0])
        cob = self.completa(run)
        self.assertNotIn('yes', [e for e, _m in cob.values()])
        self.assertTrue(cob['MG-01'][1].startswith('partly evaluated: ' + R.MOTIVO_INTERNO))
        self.assertIn('MG-01', [f['check'] for f in run.findings if f['device_id'] == MALO])
        self.nada_se_ve()


def asa(serie, red, comando='show running-config'):
    """Un ASA que solo dice su serie en su configuración, o en show failover, y su tabla ARP."""
    p = 'fw-gem# '
    salida = [': Saved', '', ': Serial Number: ' + serie, ': Hardware:   ASA5516', ':', 'ASA Version 9.12(4)', '!',
              'hostname fw-gem', '!', 'interface GigabitEthernet1/1', ' nameif inside', ' security-level 100',
              ' ip address 10.%d.0.1 255.255.255.0' % red, '!', 'ntp server 10.%d.0.9' % red, 'Cryptochecksum:0', ': end']
    if comando == 'show failover':
        salida = ['Failover On', 'Failover unit Primary', 'Failover LAN Interface: fo GigabitEthernet1/8 (up)',
                  'Version: Ours 9.12(4), Mate 9.12(4)', 'Serial Number: Ours %s, Mate Unknown' % serie,
                  '\tThis host: Primary - Active', '\tOther host: Secondary - Failed']
    return '\n'.join([p + comando] + salida + [p + 'show arp', '\tinside 10.%d.0.7 0200.0a14.000%d 30' % (red, red), p, ''])


@contextlib.contextmanager
def primera_lectura(archivo, comando):
    """El lector de esa salida falla desde la primera vez."""
    real = SEGMENTACION.find_parser

    def lector(func):
        def doble(block, dev, ctx):
            if (block.file, block.cmd) == (archivo, comando):
                raise TypeError(EXCEPCION)
            return func(block, dev, ctx)
        doble.__name__ = func.__name__
        return doble

    def buscar(*args):
        func, validado = real(*args)
        return func and lector(func), validado
    with mock.patch.object(SEGMENTACION, 'find_parser', buscar):
        yield


@contextlib.contextmanager
def segunda_lectura(archivo, comando, exc=None):
    """El lector de esa salida falla cuando copias la lee otra vez; la primera lectura fue bien."""
    real = COPIAS.Copia.leer

    def leer(copia, dev):
        if (copia.block.file, copia.block.cmd) != (archivo, comando):
            return real(copia, dev)

        def lector(*_args):
            raise exc or TypeError(EXCEPCION)
        with mock.patch.object(copia.block, 'parser', lector):
            return real(copia, dev)
    with mock.patch.object(COPIAS.Copia, 'leer', leer):
        yield


class TestSegundaLectura(Base):
    def test_la_configuracion(self):
        sin_el = self.sin_el()
        previa = os.path.join(self.correr(self.tres()).opts.output, 'export')
        with segunda_lectura('z.txt', 'show running-config'):
            run = self.correr(self.tres(), diff=previa)
        self.assertEqual((run.exit_code, len(self.avisos(run))), (2, 1))
        self.assertIn('Device %s, output at z.txt:1: %s, step "%s" (exception type: TypeError)'
                      % (MALO, R.ERROR_INTERNO, R.LECTURA.nombre), self.avisos(run)[0])
        self.assertEqual(self.de_los_demas(), sin_el)
        cob = self.completa(run)
        for check in ('MG-01', 'MG-02', 'MG-03', 'MG-04', 'MG-05', 'MG-06', 'MG-10', 'MG-12', 'MG-13', 'RT-02', 'SEC-01',
                      'L2-02'):
            self.assertEqual(cob[check][0], 'no', check)
            self.assertIn(R.MOTIVO_INTERNO, cob[check][1], check)
        for check in ('MG-05', 'MG-06', 'L2-01'):   # nada se da por ausente
            self.assertNotIn(check, [f['check'] for f in run.findings if f['device_id'] == MALO])
        self.assertEqual([c['status'] for c in self.tabla('commands') if c['device_id'] == MALO and
                          c['command'] == 'show running-config'], ['parser_error'])
        cambios = [c for c in self.tabla('changes') if c['device_id'] == MALO]
        self.assertTrue(cambios)
        self.assertEqual(set(c['change'] for c in cambios) - {'added'}, {'not compared'})
        self.nada_se_ve()

    def test_lo_que_no_se_atrapa(self):
        for exc in (MemoryError(), N.FatalError('x')):
            with self.subTest(type(exc).__name__), segunda_lectura('z.txt', 'show running-config', exc):
                self.assertRaises(type(exc), self.correr, self.tres())

    def test_si_la_primera_ya_lo_dijo_no_se_repite(self):
        copia = COPIAS.Copia.__new__(COPIAS.Copia)
        for status, cuantas in (('parser_error', 0), ('parsed', 1)):
            copia.__dict__.update(block=mock.Mock(truncated=False, lines=[], parser=mock.Mock(side_effect=TypeError())),
                                  cortada=False, leidas=None, secretos=([], 0), cmd={'status': status}, fallas=[])
            copia.leer(sys.modules['netcap.modelo'].DeviceData())
            self.assertEqual(len(copia.fallas), cuantas, status)

    def test_a_medio_leer_nada_se_da_por_ausente(self):
        """El lector ya dijo que la configuración está completa cuando falla, en la segunda lectura o en las dos."""
        real, leer = EDGEOS._split_quoted, COPIAS.Copia.leer
        ruta = os.path.join(MUESTRAS, '04_edgeos_lab-wan-r1.txt')
        with open(ruta, encoding='utf-8') as fh:
            self.assertIn('set system ntp server', fh.read())
        ausente = 'in the full configuration'
        for siempre in (False, True):
            falla_ya = [siempre]

            def partir(texto):
                if falla_ya[0] and texto.startswith('set system ntp'):
                    raise TypeError(EXCEPCION)
                return real(texto)

            def otra_vez(copia, dev):
                falla_ya[0] = True
                try:
                    return leer(copia, dev)
                finally:
                    falla_ya[0] = siempre
            with self.subTest(siempre), mock.patch.object(EDGEOS, '_split_quoted', partir), \
                    mock.patch.object(COPIAS.Copia, 'leer', otra_vez):
                run = self.correr([ruta])
                self.assertEqual(run.exit_code, 2)
                self.assertEqual([f['description'] for f in run.findings if ausente in f['description']], [])
                self.assertEqual([self.cobertura(run, 'lab-wan-r1')[c][0] for c in ('MG-05', 'MG-06')], ['no', 'no'])
        copia = COPIAS.Copia.__new__(COPIAS.Copia)
        for status in ('parser_error', 'parsed'):
            def lector(_b, dev, _ctx):
                dev.flags.add('config_complete')
                dev.config_blocks.append({'complete': True, 'closed': True, 'visto': 'system', 'lines': []})
                raise TypeError()
            copia.__dict__.update(block=mock.Mock(truncated=False, lines=[], parser=lector), cortada=False, leidas=None,
                                  secretos=([], 0), cmd={'status': status}, fallas=[])
            dev = copia.leer(sys.modules['netcap.modelo'].DeviceData())
            self.assertNotIn('config_complete', dev.flags)
            self.assertEqual(dev.config_blocks, [{'complete': False, 'closed': False, 'visto': '', 'lines': []}])


class TestUnEquipoDependeDeOtro(Base):
    """Lo que compara dos equipos no queda evaluado en el sano si el otro falló: dice con cuál no se comparó."""

    def setUp(self):
        Base.setUp(self)
        with open(os.path.join(V12, 'chk_edge_r5.txt'), encoding='utf-8') as fh:
            otro = os.path.join(self.tmp, 'otro.txt')
            with open(otro, 'w', encoding='utf-8', newline='\n') as sal:
                sal.write(fh.read().replace('r5', 'borde-1'))
        self.rutas = [os.path.join(V12, x) for x in ('chk_edge_r5.txt', 'chk_edge_r6.txt', 'chk_rt3_a.txt')] + [otro]
        self.zonas = os.path.join(V12, 'chk_zones.csv')

    def test_todos_los_pasos(self):
        antes = self.correr(self.rutas, zones=self.zonas)
        previa = os.path.join(self.salida, 'export')
        hall = lambda run, did: set((f['check'], f['object']) for f in run.finding_items if f['device_id'] == did)
        self.assertIn(('MG-08', 'role r'), hall(antes, 'r5'))
        self.assertIn(('RT-03', '10.99.0.0/16'), hall(antes, 'fwa'))
        casos = [(PIPELINE, 'finalize_device', 'r6', 'r5', 'MG-08', 'role r'),
                 (PIPELINE, 'finalize_device', 'fwb', 'fwa', 'RT-03', '10.99.0.0/16'),
                 (PIPELINE, 'interface_vrfs', 'fwb', 'fwa', 'RT-03', '10.99.0.0/16')]
        if CON_COPIAS:
            casos.append((CORRIDA, 'elegir_copias', 'r6', 'r5', 'MG-08', 'role r'))
            casos.append((CORRIDA, 'elegir_copias', 'fwb', 'fwa', 'RT-03', '10.99.0.0/16'))
        if CON_VERIFICACIONES:
            casos.append((MOTOR.CheckEngine, '_mg08_mg09', 'r6', 'r5', 'MG-08', 'role r'))
            casos.append((MOTOR.CheckEngine, '_st04', 'r6', 'r5', 'MG-08', None))
        for modulo, nombre, malo, sano, check, objeto in casos:
            with self.subTest(nombre + ' ' + malo), falla(modulo, nombre, (malo,)):
                run = self.correr(self.rutas, zones=self.zonas, diff=previa)
                evaluada, motivo = self.cobertura(run, sano)[check]
                self.assertEqual((evaluada, motivo), (
                    'no', 'partly evaluated: internal error in the program (see run.log): not compared with ' + malo))
                if objeto and CON_VERIFICACIONES:
                    self.assertEqual(hall(antes, sano) - hall(run, sano), {(check, objeto)})   # lo que encontró solo, se queda
                    self.assertIn((check + ' ' + objeto, 'not compared', motivo), [
                        (c['object'], c['change'], c['after']) for c in self.tabla('changes') if c['device_id'] == sano])
                for did in ('r5', 'fwa', 'borde-1', malo):
                    self.assertNotIn('removed', [c['change'] for c in self.tabla('changes') if c['device_id'] == did], did)
                self.assertEqual(self.cobertura(run, 'borde-1')['MG-08'], ('yes', 'evaluated'))   # tiene otro rol
                self.nada_se_ve()


class TestReportes(Base):
    """run.log no viaja en el paquete: lo que falló, de quién y qué falta se dice también en los reportes."""
    PASOS = (('build_segmentation', None, 'All devices', R.SEGMENTACION),
             ('build_segmentation', (MALO,), 'Device ' + MALO, R.SEGMENTACION),
             ('build_topology', None, 'All devices', R.TOPOLOGIA), ('annotate_lifecycle', (MALO,), 'Device ' + MALO, R.CICLO),
             ('finalize_device', (MALO,), 'Device ' + MALO, R.CONSOLIDAR))

    def dicen(self, quien, paso):
        for rel in ('reports/summary.md', 'report.html'):
            texto = self.texto(rel)
            for x in ('Internal errors', quien, paso.nombre, 'TypeError', paso.queda):
                self.assertIn(x, texto, rel)

    @unittest.skipUnless(CON_REPORTES, ESPERA)
    def test_resumen_e_informe(self):
        for nombre, malos, quien, paso in self.PASOS:
            with self.subTest(nombre, malos=malos), falla(PIPELINE, nombre, malos):
                self.correr(self.tres())
                self.dicen(quien, paso)
                self.nada_se_ve()
        self.correr(self.tres())
        for rel in ('reports/summary.md', 'report.html'):
            self.assertNotIn('nternal error', self.texto(rel))

    def test_el_reporte_de_la_tabla_incompleta(self):
        for malos, quien in ((None, 'All devices'), ((MALO,), 'Device ' + MALO)):
            with self.subTest(quien), falla(PIPELINE, 'build_segmentation', malos):
                self.correr(self.tres())
                self.assertTrue(self.texto('reports/segmentation.md').startswith(
                    '# Segmentation\n\nNot complete. %s: internal error in the program, step "segmentation matrix".' % quien))
        with falla(PIPELINE, 'flow_rows', None):
            self.correr(dict(self.tres(), **{'ev.csv': eventos('sw-uno-1')}))
        self.assertIn('Not complete. ', self.texto('reports/flows.md'))
        self.correr(self.tres())
        self.assertNotIn('Not complete', self.texto('reports/segmentation.md') + self.texto('reports/flows.md'))

    def test_tablas(self):
        self.correr(self.tres())
        previa = os.path.join(self.salida, 'export')
        real = TABLAS.mgmt_plane_rows

        def filas(dev):
            if dev.device_id == MALO and dev.ifaces:
                raise TypeError(EXCEPCION)
            return real(dev)
        with mock.patch.object(TABLAS, 'mgmt_plane_rows', filas):
            run = self.correr(self.tres(), diff=previa)
        cambios = [(c['category'], c['change']) for c in self.tabla('changes') if c['device_id'] == MALO]
        self.assertIn(('interfaces', 'not compared'), cambios)
        self.assertEqual(set(x for _c, x in cambios), {'not compared'})
        self.assertIn('changes.csv: %d row(s) say "not compared" because' % len(cambios), ' '.join(run.logs))
        if CON_REPORTES:
            self.dicen('Device ' + MALO, R.TABLAS)

    def test_lo_que_de_verdad_cambio_se_dice(self):
        """Solo calla lo del equipo que falló: en los demás un cambio sigue siendo un cambio."""
        self.correr(self.tres())
        previa = os.path.join(self.salida, 'export')
        textos = self.tres()
        textos['a.txt'] = textos['a.txt'].replace('ip http server\n', '').replace(
            'interface GigabitEthernet0/2\n ip address 10.30.1.1 255.255.255.0\n shutdown\n!\n', '')
        with falla(PIPELINE, 'finalize_device'):
            self.correr(textos, diff=previa)
        cambios = [(c['category'], c['change']) for c in self.tabla('changes') if c['device_id'] == 'sw-uno-1']
        self.assertIn(('interfaces', 'removed'), cambios)
        self.assertIn(('findings', 'removed'), cambios)


@unittest.skipUnless(CON_EQUIPOS, ESPERA)
class TestFormarEquipos(Base):
    """C-14: qué sesiones son de un equipo se decide con todas a la vista."""

    def test_si_falla_al_decidir(self):
        textos = self.tres()
        textos['z2.txt'] = ios(MALO, 3).replace('ip http server', 'no ip http server')
        sin_el = self.sin_el()
        self.correr(textos)
        previa = os.path.join(self.salida, 'export')
        for nombre in ('agrupar', 'Huella'):
            real = getattr(CORRIDA, nombre)

            def doble(cosas, *args):
                if any('z.txt' in str(getattr(x, 'archivos', getattr(x, 'source_files', ''))) for x in cosas):
                    raise TypeError(EXCEPCION)
                return real(cosas, *args)
            with self.subTest(nombre), mock.patch.object(CORRIDA, nombre, doble):
                run = self.correr(textos, diff=previa)
                self.assertEqual(run.exit_code, 2)
                self.assertEqual([x for x in self.avisos(run) if R.EQUIPOS.nombre not in x], [])
                self.assertEqual(len(self.avisos(run)), 1)
                malos = (MALO, MALO + ' (2)')
                self.assertEqual([d.device_id for d in run.devices], ['sw-dos-2'] + list(malos) + ['sw-uno-1'])
                self.assertEqual(self.de_los_demas(malos), sin_el)
                for did in malos:
                    self.assertNotIn('yes', [e for e, _m in self.completa(run, did).values()])
                    self.assertNotIn('removed', [c['change'] for c in self.tabla('changes') if c['device_id'] == did])
                self.assertEqual(sorted(f['devices'] for f in self.tabla('files')),
                                 sorted(['sw-uno-1', 'sw-dos-2'] + list(malos)))
                self.nada_se_ve()

    def test_si_no_se_lee_de_quien_es(self):
        """Dos ASA con el mismo nombre y distinta serie no salen como uno porque falle el lector de la salida que la dice."""
        dos = ['fw-gem', 'fw-gem (2)']
        for comando in ('show running-config', 'show failover'):
            textos = collections.OrderedDict((
                ('a.txt', asa('JAD00000001', 1, comando)), ('b.txt', asa('JAD00000002', 2, comando))))
            run = self.correr(textos)
            self.assertEqual(([d.device_id for d in run.devices], self.avisos(run)), (dos, []))
            for rompe, tipo in ((segunda_lectura, 'TypeError'), (primera_lectura, 'UnreadIdentity')):
                for archivo in textos:
                    with self.subTest('%s %s %s' % (comando, tipo, archivo)), rompe(archivo, comando):
                        run = self.correr(textos)
                        self.assertEqual((run.exit_code, [d.device_id for d in run.devices]), (2, dos))
                        self.assertEqual([x.split(' (exception type: ')[1].split(')')[0] for x in self.avisos(run)
                                          if R.EQUIPOS.nombre in x], [tipo])
                        for did in dos:
                            self.assertNotIn('yes', [e for e, _m in self.completa(run, did).values()])
                        self.nada_se_ve()

    def test_si_otra_salida_dice_de_quien_es(self):
        """Sin leer una de las salidas que dan la serie, la otra basta para saber que son del mismo equipo."""
        ver = 'fw-gem# show inventory\nName: "Chassis", DESCR: "ASA 5516-X"\nPID: ASA5516  , VID: V01  , SN: JAD00000001\n'
        textos = collections.OrderedDict((k, ver + asa('JAD00000001', 1)) for k in ('a.txt', 'b.txt'))
        textos['b.txt'] = textos['b.txt'].replace('10.1.0.7', '10.1.0.8')
        with primera_lectura('b.txt', 'show running-config'):
            run = self.correr(textos)
        self.assertEqual(([d.device_id for d in run.devices], self.avisos(run)), (['fw-gem'], []))

    def test_los_lectores_que_dan_la_serie(self):
        nombres = set(f.__name__ for _fam, _pat, f, _v in sys.modules['netcap.parsers.registro'].PARSER_REGISTRY)
        self.assertEqual(sys.modules['netcap.firmas'].DAN_IDENTIDAD - nombres, set())

    def test_si_falla_al_sumarlas_se_detiene(self):
        """Un equipo a medio sumar mezcla dos capturas. Con una sola no hay mezcla, y falla ese equipo nada más."""
        textos = self.tres()
        clase = sys.modules['netcap.modelo'].DeviceData
        with falla(clase, 'dedupe_lists'):
            run = self.correr(textos)
        self.assertEqual((run.exit_code, len(run.devices)), (2, 3))
        self.assertNotIn('yes', [e for e, _m in self.completa(run).values()])
        textos['z2.txt'] = textos['z.txt'].replace('ip http server', 'no ip http server')
        with falla(clase, 'merge'):
            self.assertRaises(TypeError, self.correr, textos)


class TestSigueDeteniendo(Base):
    """Lo que tapa claves o escribe la entrega: código 1 y nada que entregar."""

    def test_sin_entrega(self):
        textos = self.tres()
        for nombre in ('hide_candidates', 'write_outputs'):
            with self.subTest(nombre), falla(PIPELINE, nombre, None):
                ent, sal = os.path.join(self.tmp, 'ent_' + nombre), os.path.join(self.tmp, 'sal_' + nombre)
                os.makedirs(ent, exist_ok=True)
                for k, t in textos.items():
                    with open(os.path.join(ent, k), 'w', encoding='utf-8', newline='\n') as fh:
                        fh.write(t)
                consola = io.StringIO()
                with contextlib.redirect_stdout(consola), contextlib.redirect_stderr(consola):
                    codigo = N.main(['--input'] + [os.path.join(ent, k) for k in textos] + ['--output', sal, '--overwrite'])
                self.assertEqual(codigo, 1)
                self.assertFalse(os.path.exists(os.path.join(sal, 'export')))
                self.assertFalse(os.path.exists(os.path.join(sal, 'export.zip')))
                self.salida = sal
                self.nada_se_ve(consola.getvalue())

    def test_la_revision_de_claves_no_se_salta(self):
        """Con un paso que falla, lo que se escribe pasa por la misma revisión de claves."""
        with falla(PIPELINE, 'finalize_device'):
            run = self.correr(self.tres())
        self.assertEqual(run.secret_scan.get('result'), 'ok')
        self.nada_se_ve()
        with falla(PIPELINE, 'finalize_device'):
            run = self.correr(self.tres(), inject_secret_for_test=True)
        self.assertEqual(run.exit_code, 3)
        self.assertFalse(os.path.exists(os.path.join(self.salida, 'export.zip')))


class TestNoEscondeErrores(Base):
    def test_las_muestras_no_tienen_errores_internos(self):
        """Un error nuestro con las muestras del repositorio hace fallar esta prueba: el texto fijo se cuenta."""
        for carpeta in (MUESTRAS, os.path.join(os.path.dirname(MUESTRAS), '..', 'fixtures_v12', 'inputs'),
                        os.path.join(os.path.dirname(MUESTRAS), '..', 'fixtures_v130', 'inputs')):
            run = self.correr([os.path.join(carpeta, x) for x in sorted(os.listdir(carpeta))])
            self.assertEqual(self.avisos(run), [])
            self.assertEqual([c for c in run.coverage if R.ERROR_INTERNO in c['reason']], [])
            self.assertEqual(getattr(run, 'fallas', []), [])

    def test_el_texto_es_uno(self):
        self.assertIn(R.ERROR_INTERNO, R.MOTIVO_INTERNO)
        self.assertNotIn('; ', R.MOTIVO_INTERNO)   # la cobertura separa sus motivos así
        self.assertTrue(R.MOTIVO_INTERNO.isascii())

    def test_cada_verificacion_esta_en_un_grupo(self):
        en = collections.Counter(c for g in R.GRUPOS + (R.CRUCE,) for _como, checks in g.depende for c in checks)
        self.assertEqual([c for c in N.CHECKS if not en[c]], [])

    def test_de_que_depende_cada_verificacion(self):
        """La tabla, escrita aparte: quitar una verificación de un paso la dejaría como evaluada sin estarlo."""
        F, M, reglas = R.FALTA, R.MEDIA, ['FW-%02d' % n for n in (1, 2, 3, 4, 5, 6, 9, 10, 13, 14)]
        dominios = reglas + ['FW-07', 'FW-08', 'FW-11', 'FW-12', 'MG-02', 'MG-08', 'MG-09', 'RT-04']
        fl = ['FL-01', 'FL-02', 'FL-03', 'FL-04', 'FL-06', 'FL-07', 'FL-05']
        for paso, esperado, ajenas in (
                (R.COPIAS, {F: list(N.CHECKS)}, ['MG-08', 'RT-03']), (R.CONSOLIDAR, {F: list(N.CHECKS)}, ['MG-08', 'RT-03']),
                (R.EQUIPOS, {F: ['L2-01'], M: list(N.CHECKS)}, ['MG-08', 'RT-03']), (R.CONTAR, {M: list(N.CHECKS)}, []),
                (R.RELOJ, {F: ['MG-11'], M: ['ST-05']}, []), (R.GUARDADO, {F: ['MG-12']}, []), (R.SYSLOG, {F: ['MG-13']}, []),
                (R.VRF, {F: ['RT-02', 'RT-03'], M: dominios}, ['RT-03']), (R.TASAS, {M: ['L2-03']}, []),
                (R.ESPEJO, {F: ['L2-02', 'L2-03']}, []), (R.CICLO, {}, []), (R.POLITICAS, {M: ['FL-03']}, []),
                (R.FLUJOS, {F: fl}, []), (R.VISTAS, {F: reglas + ['FL-05']}, []), (R.CRUCE, {M: ['MG-08', 'RT-03']}, []),
                (R.GUARDADA, {M: list(N.CHECKS)}, []), (R.COBERTURA, {M: list(N.CHECKS)}, [])):
            with self.subTest(paso.nombre):
                self.assertEqual(dict((como, sorted(checks)) for como, checks in paso.depende),
                                 dict((como, sorted(checks)) for como, checks in esperado.items()))
                self.assertEqual(sorted(paso.ajenas), ajenas)
                if paso.previo:   # el que no entra en la comparación conserva sus renglones
                    self.assertTrue(set(R._COMPARAN) - {'MG-08'} <= set(c for _m, checks in paso.depende for c in checks))
        self.assertIn('MG-08', R.G_V12.ajenas)


class TestAsentar(unittest.TestCase):
    """La cobertura, sin correr nada."""

    class Equipo(object):
        def __init__(self, device_id):
            self.device_id = device_id

    def asentar(self, filas, *fallas, **otros):
        run = mock.Mock(spec=['fallas'])
        run.fallas = [R.Falla(R._paso('x', *d, **otros.get('paso', {})), e if e is None else (e,), d) for e, d in fallas]
        cob = [dict(zip(('device_id', 'check', 'evaluated', 'reason'), f)) for f in filas]
        res = R.asentar(run, [self.Equipo('a'), self.Equipo('b')], otros.get('hallazgos', []), cob)
        return [(c['device_id'], c['check'], c['evaluated'], c['reason']) for c in res]

    def test_sin_fallas_no_cambia_nada(self):
        filas = [('b', 'MG-01', 'yes', 'evaluated'), ('a', 'MG-01', 'no', 'x')]
        self.assertEqual(self.asentar(filas), filas)   # ni el orden

    def test_cada_modo(self):
        M, parte = R.MOTIVO_INTERNO, 'partly evaluated: '
        for modo, evaluada, motivo, hallazgo, esperado in (
                (R.FALTA, 'yes', 'evaluated', False, M), (R.FALTA, 'yes', 'evaluated', True, parte + M),
                (R.FALTA, 'no', 'no config', False, M), (R.FALTA, 'no', parte + 'x', True, parte + M),
                (R.PROPIA, 'yes', 'evaluated', False, M), (R.PROPIA, 'no', 'no config', False, M + '; no config'),
                (R.PROPIA, 'no', parte + 'x', True, parte + M + '; x'), (R.PROPIA, 'no', parte + 'x', False, M + '; x'),
                (R.MEDIA, 'yes', 'evaluated', False, parte + M), (R.MEDIA, 'no', parte + 'x', False, parte + M + '; x'),
                (R.MEDIA, 'no', 'no config', False, 'no config'),
                (R.FALTA, 'no', R.NO_APLICA + ' x', False, R.NO_APLICA + ' x')):
            with self.subTest(modo=modo, motivo=motivo, hallazgo=hallazgo):
                hall = [{'device_id': 'a', 'check': 'MG-01'}] if hallazgo else []
                res = self.asentar([('a', 'MG-01', evaluada, motivo)], ('a', ((modo, ('MG-01',)),)), hallazgos=hall)
                self.assertEqual(res, [('a', 'MG-01', 'no', esperado)])

    def test_a_medio_leer(self):
        M, parte = R.MOTIVO_INTERNO, 'partly evaluated: '
        for evaluada, motivo, esperado in (
                ('yes', 'evaluated', parte + M), ('yes', 'evaluated; taken from x', parte + M + '; taken from x'),
                ('no', parte + 'x', parte + M + '; x'), ('no', 'no config', M + '; no config'),
                ('no', 'not applicable: x', 'not applicable: x'), ('no', 'requires x', 'requires x')):
            with self.subTest(motivo):
                self.assertEqual(self.asentar([('a', 'MG-01', evaluada, motivo)], ('a', ((R.MITAD, ('MG-01',)),))),
                                 [('a', 'MG-01', 'no', esperado)])

    def test_la_que_se_compara_con_otro(self):
        M, parte = R.MOTIVO_INTERNO, 'partly evaluated: '
        for evaluada, motivo, esperado in (
                ('yes', 'evaluated', parte + M + ': not compared with b'),
                ('no', parte + 'x', parte + M + ': not compared with b; x'),
                ('no', 'only EdgeOS/VyOS', 'only EdgeOS/VyOS'), ('no', M, M)):
            with self.subTest(motivo):
                self.assertEqual(self.asentar([('a', 'MG-08', evaluada, motivo)], ('b', ()), paso={'ajenas': ('MG-08',)}),
                                 [('a', 'MG-08', 'no', esperado)])

    def test_renglones_que_faltan_y_orden(self):
        res = self.asentar([('b', 'MG-01', 'yes', 'evaluated')], (None, ((R.FALTA, ('MG-02', 'MG-01', 'FL-05')),)))
        self.assertEqual([x[:2] for x in res], sorted((x[:2] for x in res), key=lambda x: (x[0], list(N.CHECKS).index(x[1]))))
        self.assertEqual(set(x[:2] for x in res), {('a', 'MG-01'), ('a', 'MG-02'), ('b', 'MG-01'), ('b', 'MG-02')})


class TestRepartir(unittest.TestCase):
    def test_repartir(self):
        def suma(xs):
            if 3 in xs:
                raise ValueError('tres')
            return sum(xs)
        res, malos, primera = R.repartir(suma, [1, 2, 3, 4])
        self.assertEqual((res, [m for m, _e in malos], primera), (7, [3], None))

    def test_sin_culpable(self):
        def juntos(xs):
            if len(xs) > 1:
                raise ValueError('juntos')
            return xs
        res, malos, primera = R.repartir(juntos, [1, 2])
        self.assertEqual((res, malos, type(primera)), (None, [], ValueError))

    def test_deshace_antes_de_repetir(self):
        hechos = []

        def paso(xs):
            hechos.extend(xs)
            if 2 in xs:
                raise ValueError('dos')
            return list(hechos)
        self.assertEqual(R.repartir(paso, [1, 2, 3], lambda: hechos.__delitem__(slice(None)))[0], [1, 3])


if __name__ == '__main__':
    unittest.main()
