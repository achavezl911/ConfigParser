# -*- coding: utf-8 -*-
"""diagnose.py autónomo (1.6.1, 161-D1; DISENO_DIAGNOSTICO_161.md D79 a D81 y ensayos EG).

- Estático: tamaño, solo ALLOWED_MODULES más diagnose_templates y, dentro de _motor, motor.diagnostico_completo
  (161-D2), listas cerradas iguales a motor/traza.py, aviso D85 igual al de motor/ubicacion.py (también con la forma
  8.3, simulada con un enlace), lanzadores derivados de los de procesar (simulación del .cmd) y entrada con
  SHA256SUMS.txt.
- EG8: una prueba por hueco del validador y las plantillas del registro del aplicador (161-E).
- Sobre la entrega extraída: EG4 (archivo alterado), EG7 (.sh con el Python de la suite: 3.13 y 3.8 en ci_local),
  EG10 (sin escritura), EG11 (sin motor en sys.modules salvo con la copia íntegra), EG12 (presupuesto), fuga (EG1,
  parte de D1) y listas del aplicador. La parte completa de 161-D2 está en tests/test_diagnostico_completo.py.
  En todas, una línea propia que no casa cuenta como falla: «Líneas omitidas» debe dar lo esperado.

Ejecutar desde la raíz del repositorio:  python -m unittest tests.test_diagnostico
"""

import ast
import contextlib
import glob
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
for _p in (RAIZ, os.path.join(RAIZ, 'tools')):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import armar_entrega as E  # noqa: E402
import diagnose as DG  # noqa: E402
import diagnose_templates as DP  # noqa: E402
from motor import previa as P  # noqa: E402
from motor import traza as T  # noqa: E402
from motor import ubicacion as U  # noqa: E402
from tests.netcap.test_netcap_parser import ALLOWED_MODULES  # noqa: E402

MARCA = 'MARCAFUGA'
DIARIO = {'parche': '1.6.0_to_1.6.1', 'base': '1.6.0', 'destino': '1.6.1', 'sentido': 'aplicar', 'paso': 6,
          'huella_objetivo': 'ab' * 32}
MODULOS = ("import sys, json; sys.dont_write_bytecode = True; sys.path.insert(0, sys.argv[1]); import diagnose; "
           "c = diagnose.main(sys.argv[1]); print('MOTOR=' + json.dumps(sorted(m for m in sys.modules "
           "if m == 'motor' or m.startswith('motor.')))); sys.exit(c)")
REGISTRO = [
    '2026-12-08 10:00:00 · apply 1.6.0_to_1.6.1 · start · version by fingerprint 1.6.0',
    '2026-12-08 10:00:01 · apply 1.6.0_to_1.6.1 · step 6 · done',
    '2026-12-08 10:00:01 · apply 1.6.0_to_1.6.1 · step 6 · motor/previa.py · replaced',
    '2026-12-08 10:00:02 · apply 1.6.0_to_1.6.1 · in base 0 · in target 85 · missing 0 · other 0',
    '2026-12-08 10:00:02 · apply 1.6.0_to_1.6.1 · Kit Python python/ matches',
    '2026-12-08 10:00:02 · apply 1.6.0_to_1.6.1 · typed confirmation REPAIR · accepted',
    '2026-12-08 10:00:03 · revert 1.6.0_to_1.6.1 · step 7 · failure PermissionError [PAR-03]',
    '2026-12-08 10:00:03 · apply 1.6.0_to_1.6.1 · step 10 · new/ left undeleted (OSError)',
    '2026-12-08 10:00:04 · apply 1.6.0_to_1.6.1 · end · applied · code 0',
    '2026-12-08 10:00:04 · apply 1.6.0_to_1.6.1 · end · no changes · code 1 [PAR-02]',
]
EDITADAS = [   # el registro editado a mano: ninguna casa
    '2026-12-08 10:00:01 · apply 1.6.0_to_1.6.1 · step 6 · C:/Users/%s/motor/previa.py · replaced' % MARCA,
    '2026-12-08 10:00:03 · apply 1.6.0_to_1.6.1 · step 7 · failure %s [PAR-03]' % MARCA,
    '2026-12-08 10:00:00 · apply 1.6.0_to_10.1.2.3 · start · version by fingerprint 1.6.0',
    'nota a mano: equipo %s 10.1.2.3' % MARCA,
]


def _leer(rel, raiz=RAIZ):
    with open(os.path.join(raiz, *rel.split('/')), 'rb') as fh:
        return fh.read()


def _escribir(ruta, datos):
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, 'wb') as fh:
        fh.write(datos if isinstance(datos, bytes) else datos.encode('utf-8'))


def _correr(args, cwd, env=None, timeout=300):
    """W-01: el hijo de Python corre con -X utf8 (con -I no lee PYTHONIOENCODING y en Windows escribiría en la página
    de la consola); su salida trae \r\n en Windows, así que se compara por líneas. W-16: sin __pycache__."""
    e = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONDONTWRITEBYTECODE='1')
    e.update(env or {})
    if isinstance(args, list) and args[:1] == [sys.executable]:
        args = args[:1] + ['-X', 'utf8'] + args[1:]
    r = subprocess.run(args, cwd=cwd, env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return r.returncode, r.stdout.decode('utf-8', 'replace')


class TestEstatico(unittest.TestCase):

    def test_tamano_y_modulos(self):
        """Solo ALLOWED_MODULES y diagnose_templates; motor, solo en _motor y solo motor.diagnostico_completo."""
        for rel, extra in (('diagnose.py', {'diagnose_templates'}), ('diagnose_templates.py', set())):
            datos = _leer(rel)
            self.assertLessEqual(len(datos), 25600)
            arbol = ast.parse(datos.decode('utf-8'))
            del_motor = [n for f in ast.walk(arbol) if isinstance(f, ast.FunctionDef) and f.name == '_motor'
                         for n in ast.walk(f) if isinstance(n, (ast.Import, ast.ImportFrom))]
            modulos = set()
            for nodo in ast.walk(arbol):
                if isinstance(nodo, ast.Import):
                    modulos.update(a.name.split('.')[0] for a in nodo.names)
                elif isinstance(nodo, ast.ImportFrom):
                    self.assertEqual(nodo.level, 0)
                    if nodo.module == 'motor':
                        self.assertIn(nodo, del_motor)
                        self.assertEqual([a.name for a in nodo.names], ['diagnostico_completo'])
                    else:
                        modulos.add(nodo.module.split('.')[0])
            self.assertLessEqual(modulos, set(ALLOWED_MODULES) | extra, rel)
            self.assertNotIn('motor', modulos)
        self.assertEqual(len([n for f in ast.walk(ast.parse(_leer('diagnose.py').decode('utf-8')))
                              if isinstance(f, ast.FunctionDef) and f.name == '_motor' for n in ast.walk(f)
                              if isinstance(n, ast.ImportFrom)]), 1)

    def test_listas_cerradas_como_traza(self):
        self.assertEqual(DP.EXTENSIONES, T.EXTENSIONES)
        self.assertEqual(DP.CODIFICACIONES, T.CODIFICACIONES)
        self.assertEqual(DP.SERVICIOS, T.SERVICIOS)

    def test_aviso_d85_igual_to_ubicacion(self):
        self.assertEqual((DG.VARIABLES, DG.COMPONENTES, DG.RED), (U.VARIABLES, U.COMPONENTES, U.RED))
        tmp = tempfile.mkdtemp(prefix='d85_')
        self.addCleanup(shutil.rmtree, tmp, True)
        casos = [(os.path.join(tmp, *p), env) for p in (('local',), ('OneDrive - Empresa', 'k'), ('Mi unidad', 'k'),
                                                         ('DROPBOX', 'k'), ('iCloud Drive', 'k'), ('od', 'k'))
                 for env in ({}, {'OneDrive': os.path.join(tmp, 'od')}, {'OneDriveCommercial': '  '})]
        casos += [('\\\\servidor\\recurso\\k', {}), ('\\\\?\\UNC\\srv\\k', {}), ('\\\\?\\C:\\k', {})]
        for ruta, env in casos:
            with self.subTest(ruta=ruta, env=env):
                self.assertEqual(DG.servicio(ruta, env), U.servicio(ruta, env))
        with mock.patch('os.path.realpath', return_value='\\\\srv\\recurso\\k'):
            self.assertEqual(DG.servicio(tmp, {}), U.servicio(tmp, {}))
            self.assertEqual(DG.servicio(tmp, {}), U.RED)

    @unittest.skipUnless(hasattr(os, 'symlink') and os.name == 'posix', 'enlaces simbólicos de POSIX')
    def test_aviso_d85_con_la_forma_8_3(self):
        """161-D2: la variable trae la forma corta (8.3) y la raíz la larga; en Linux, un enlace entre las dos."""
        tmp = tempfile.mkdtemp(prefix='d85_83_')
        self.addCleanup(shutil.rmtree, tmp, True)
        larga = os.path.join(tmp, 'Usuario.Ejemplo', 'Nube')
        os.makedirs(os.path.join(larga, 'kit'))
        os.symlink(os.path.join(tmp, 'Usuario.Ejemplo'), os.path.join(tmp, 'USUARI~1.EJE'))
        corta = os.path.join(tmp, 'USUARI~1.EJE', 'Nube')
        raiz = os.path.join(larga, 'kit')
        for variable in DG.VARIABLES:
            with self.subTest(variable=variable):
                self.assertEqual(DG.servicio(raiz, {variable: corta}), 'OneDrive')
                self.assertEqual(U.servicio(raiz, {variable: corta}), 'OneDrive')
        with mock.patch.object(os.path, 'realpath', side_effect=lambda r: r):   # sin realpath del valor: no avisaba
            self.assertIsNone(DG.servicio(raiz, {'OneDrive': corta}))
            self.assertIsNone(U.servicio(raiz, {'OneDrive': corta}))
        self.assertIsNone(DG.servicio(raiz, {'OneDrive': os.path.join(tmp, 'otra')}))

    def test_lanzadores_derivados_de_procesar(self):
        """Simulación del .cmd: es process.cmd (probado en Windows) con otra cabecera y otro guion."""
        cmd, proc = _leer('diagnose.cmd').decode('ascii'), _leer('process.cmd').decode('ascii')
        self.assertEqual(cmd.count('\n'), cmd.count('\r\n'))
        self.assertIsNone(re.search(r'[A-Za-z]:[\\/]|\\\\', cmd))
        quitar = 'if /i "%~1"=="check" set "CP_GUION=check.py"\r\n'
        cuerpo = lambda t: t[t.index('setlocal'):]   # noqa: E731
        pre01 = ('Run diagnose.cmd and follow', 'Follow')   # EN-M: sin diagnose.py no manda a correrlo
        self.assertEqual(cuerpo(cmd), cuerpo(proc).replace(quitar, '').replace('CP_GUION=process.py',
                                                                                 'CP_GUION=diagnose.py')
                         .replace(*pre01))
        self.assertNotIn('process.py', cmd)
        sh, psh = _leer('diagnose.sh').decode('ascii'), _leer('process.sh').decode('ascii')
        self.assertTrue(sh.startswith('#!/bin/sh\n'))
        self.assertNotIn('\r', sh)
        viejo = 'guion=process.py\nif [ "${1:-}" = check ]; then\n    guion=check.py\nfi\n'
        self.assertEqual(sh[sh.index('aqui='):], psh[psh.index('aqui='):].replace(viejo, 'guion=diagnose.py\n')
                         .replace(*pre01))

    def test_entrega(self):
        tmp = tempfile.mkdtemp(prefix='diag_entrega_')
        self.addCleanup(shutil.rmtree, tmp, True)
        zpath, _, rels = E.armar(tmp)
        base = 'ConfigParser_v%s/' % E.version()
        with zipfile.ZipFile(zpath) as zf:
            sums = zf.read(base + 'SHA256SUMS.txt').decode('ascii')
            for nombre, modo in (('diagnose.py', 0o100644), ('diagnose.cmd', 0o100644),
                                 ('diagnose.sh', 0o100755)):
                self.assertIn(nombre, rels)
                zi = zf.getinfo(base + nombre)
                self.assertEqual(zi.external_attr >> 16, modo)
                self.assertEqual(zf.read(zi), _leer(nombre))
                self.assertIn('%s  %s\r\n' % (hashlib.sha256(_leer(nombre)).hexdigest(), nombre), sums)


class TestValidador(unittest.TestCase):
    """EG8: una prueba por hueco; swplantanorte01 no es excepción, 10.1.2.3 no es versión, una ruta ajena no casa."""

    MUESTRAS = {
        'fecha': (['2026-12-08 10:00:00'], ['2026-12-08 10:00', '10.1.2.3']),
        'n': (['0', '123'], ['1.5', '-1', '10.1.2.3', 'swplantanorte01']),
        'version': (['1.6', '3.8.20', 'unknown'], ['10.1.2.3', '1', 'v1.6', 'desconocida']),
        'lista': (['1.6.1', 'SHA256SUMS.txt', 'none'], ['1.6', '10.1.2.3', 'otra.txt', 'ninguna']),
        'parche': (['1.6.0_to_1.6.1'], ['1.6_to_1.6.1', '1.6.0_to_10.1.2.3']),
        'sentido': (['apply', 'revert'], ['otro', 'aplicar']),
        'paso': (['1', '9', '11'], ['0', '12', '1.5']),
        'salida': (['0', '4'], ['10', '-1']),
        'sha8': (['deadbeef', 'no hash'], ['DEADBEEF', 'deadbee', 'deadbeef0', 'swplanta']),
        'codigo': (['PRE-01', 'PAR-12'], ['XYZ-01', 'PRE-1']),
        'extension': (['txt', 'other', 'none'], ['exe', 'swplantanorte01', 'otra']),
        'tamano': (['5 B', '1.5 MB'], ['1.55 MB', '10.1.2.3 MB', '5 TB']),
        'ruta': (['motor/previa.py', 'python/python.exe'],
                 ['motor/otro.py', '/home/u/motor/previa.py', 'C:/Users/u/motor/previa.py', 'motor\\previa.py',
                  '../motor/previa.py', 'swplantanorte01']),
        'excepcion': (['ValueError', 'OtherException', 'zipfile.BadZipFile', 'json.decoder.JSONDecodeError'],
                      ['swplantanorte01', 'Swplanta.Error', 'os.Inventada']),
        'extensiones': (['none', 'txt 3', 'txt 3, pdf 1'], ['swplantanorte01 1', 'txt 3,pdf 1']),
        'sobrantes': (['none', 'py 1, other 2'], ['swplantanorte01 1', 'ninguno']),
        'tipo': (['ole', 'text'], ['docx', 'texto']),
        'python': (['python\\', 'python38\\', 'external'], ['python', 'C:\\Python313\\', 'externo']),
        'carpeta_python': (['python/', 'python38/'], ['python39/']),
        'estado_python': (['matches', 'no list'], ['roto', 'coincide']),
        'sistema': (['Windows 10.0.19045', 'Linux', 'other'], ['Windows 10.0.19045.1', 'swplantanorte01']),
        'codificacion': (['utf-8', 'cp850', 'other', 'none'], ['koi8-r', 'otra']),
        'servicio': (['no', 'OneDrive', 'network'], ['a network folder', '\\\\srv\\x', 'red']),
        'si_no': (['yes', 'no'], ['si', 'sí']),
        'modo': (['intact copy', 'patch journal', 'damaged copy', 'copy not checked'], ['copy', 'copia íntegra']),
        'fuente': (['SHA256SUMS.txt', 'patch tool list'], ['lista.txt', 'lista del aplicador']),
        'estado_ruta': (['in base', 'missing', 'mismatch'], ['otro', 'falta']),
        'seccion': (['Integrity', 'Input', 'Patch log'], ['swplantanorte01', 'Integridad']),
        'archivo_registro': (['log.txt', 'apply_20261208_101010.txt'], ['apply_swplantanorte01.txt']),
        'carpeta': (['diagnose_20261208_101010', 'diagnose_20261208_101010_2'],
                    ['diagnose_x', 'diagnostico_20261208_101010']),
        'estado_paso': (['start', 'failure'], ['roto', 'inicio']),
        'accion': (['replaced', 'set aside'], ['borrado', 'reemplazado']),
        'resultado': (['applied', 'terminal state'], ['roto', 'estado terminal']),
        'archivo_config': (['zones_map.csv', 'output/pseudonym_key.txt'], ['swplantanorte01.csv', 'zones.csv']),
        'estado_config': (['valid', 'present', 'not present'], ['roto', 'válido']),
        'nombre_viejo': (['config/opciones.ini', 'salida/', 'output/llave_seudonimos.txt'],   # EN-P2
                         ['config/options.ini', 'salida', 'config/swplantanorte01.ini']),
        'nombre_nuevo': (['config/options.ini', 'input/', 'output/pseudonym_key.txt'], ['config/opciones.ini', 'x/']),
        'llave8': (['qpzry9x8', 'acdefghj'], ['qpzry9x', 'qpzry9xb', 'QPZRY9X8', 'swbio1no']),
        'corrida': (['20261208_101010', '20261208_101010_12'], ['check_20261208_101010', '2026120_101010']),
        'final': (['0', '4', '-1', 'unknown', 'no final line'], ['swplantanorte01', '1.5', 'desconocido']),
        'pregunta': (['REPAIR', 'run in progress'], ['SI', 'REPARAR']),
        'respuesta': (['accepted', 'rejected'], ['si', 'aceptada']),
    }

    def setUp(self):
        DP.RUTAS.clear()
        DP.RUTAS.update({'motor/previa.py', 'python/python.exe'})
        self.addCleanup(DP.RUTAS.clear)

    def test_cada_hueco(self):
        self.assertEqual(set(self.MUESTRAS), set(DP.HUECOS))
        for hueco, (buenos, malos) in self.MUESTRAS.items():
            plantilla = '<{%s}>' % hueco
            for v in buenos:
                with self.subTest(hueco=hueco, valor=v):
                    self.assertTrue(DP.casa('<%s>' % v, plantilla))
            for v in malos:
                with self.subTest(hueco=hueco, valor=v):
                    self.assertFalse(DP.casa('<%s>' % v, plantilla))

    def test_casos_del_diseno(self):
        self.assertIsNone(DP.plantilla_de('Internal diagnostic error [COR-03]: swplantanorte01'))
        self.assertEqual(DP.plantilla_de('Internal diagnostic error [COR-03]: OSError'), 'error')
        self.assertIsNone(DP.plantilla_de('Environment: Python 10.1.2.3 (external) · Linux · CPU 4'))
        self.assertIsNone(DP.plantilla_de('Integrity: mismatch /home/u/ConfigParser/motor/previa.py'))
        self.assertEqual(DP.plantilla_de('Integrity: mismatch motor/previa.py'), 'ruta')

    def test_registro_del_aplicador(self):
        nombres = {n for n, _ in DP.PLANTILLAS_REGISTRO}
        vistos = {DP.plantilla_de(ln, DP.PLANTILLAS_REGISTRO) for ln in REGISTRO}
        self.assertNotIn(None, vistos)
        self.assertEqual(vistos | {'omitida'}, nombres)
        for ln in EDITADAS:
            with self.subTest(linea=ln):
                self.assertIsNone(DP.plantilla_de(ln, DP.PLANTILLAS_REGISTRO))
        self.assertEqual(DP.validar(REGISTRO + EDITADAS, DP.PLANTILLAS_REGISTRO),
                         (REGISTRO + ['line omitted'] * len(EDITADAS), len(EDITADAS)))

    def test_nombre_excepcion(self):
        self.assertEqual(DP.nombre_excepcion(PermissionError()), 'PermissionError')
        self.assertEqual(DP.nombre_excepcion(zipfile.BadZipFile()), 'zipfile.BadZipFile')
        self.assertEqual(DP.nombre_excepcion(type('swplantanorte01', (Exception,), {})()), 'OtherException')


class _ConKit(unittest.TestCase):
    """Entrega armada una vez por clase; cada prueba la copia a tmp/<carpeta>/ConfigParser_v<versión>/ (self.raiz)."""

    CARPETA = 'kit (ñ)'

    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.mkdtemp(prefix='diag_kit_')
        zpath = E.armar(os.path.join(cls.base, 'dist'))[0]
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(os.path.join(cls.base, 'limpio'))
        cls.nombre = os.path.splitext(os.path.basename(zpath))[0]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, True)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='diag_')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.raiz = os.path.join(self.tmp, self.CARPETA, self.nombre)
        shutil.copytree(os.path.join(self.base, 'limpio', self.nombre), self.raiz)

    def ruta(self, rel):
        return os.path.join(self.raiz, *rel.split('/'))

    def diag(self, env=None):
        return _correr([sys.executable, '-I', '-B', self.ruta('diagnose.py')], self.tmp, env)

    def paquete(self):
        """(texto de diagnostic.txt, {miembro: texto} del zip, correspondencia) del único paquete."""
        carpetas = glob.glob(os.path.join(glob.escape(self.ruta('output')), 'diagnose_*'))
        self.assertEqual(len(carpetas), 1)
        self.assertEqual(sorted(os.listdir(carpetas[0])), ['diagnostic.txt', 'diagnostic.zip', 'local_only'])
        txt = _leer('diagnostic.txt', carpetas[0]).decode('utf-8')
        with zipfile.ZipFile(os.path.join(carpetas[0], 'diagnostic.zip')) as zf:   # en claro
            miembros = {n: zf.read(n).decode('utf-8') for n in zf.namelist()}
        self.assertEqual(miembros['diagnostic.txt'], txt)
        return txt, miembros, _leer('local_only/file_map.txt', carpetas[0]).decode('utf-8')

    def assert_valido(self, txt, omitidas=0):
        """Cada línea casa con una plantilla; «Líneas omitidas» da lo esperado (las propias, siempre 0)."""
        lineas = txt.split('\r\n')
        self.assertEqual(lineas[-1], '')
        self.assertIn('Diagnostic file: unencrypted; review it before sending it', lineas)
        self.assertEqual(lineas[-2], 'Omitted lines: %d' % omitidas)
        self.assertEqual(lineas.count('line omitted'), 0)

    def sin_motor(self, motor=False):
        """Corre main() con -I y devuelve diagnostic.txt; ningún módulo de motor queda en sys.modules (EG11). Con
        motor=True (copia íntegra y sin diario, 161-D2), sí: la parte completa lo importa."""
        codigo, salida = _correr([sys.executable, '-I', '-c', MODULOS, self.raiz], self.tmp)
        self.assertEqual(codigo, 0, salida)
        self.assertEqual('MOTOR=[]' in salida, not motor, salida)
        txt, miembros, _ = self.paquete()
        self.assert_valido(txt)
        self.assertFalse(glob.glob(os.path.join(glob.escape(self.raiz), '**', '*.age'), recursive=True))
        self.assertFalse(glob.glob(os.path.join(glob.escape(self.raiz), '**', '__pycache__'), recursive=True))
        return txt

    def sumas(self, extra=()):
        """Reescribe SHA256SUMS.txt con lo que hay más los archivos extra (rutas relativas)."""
        with open(self.ruta('SHA256SUMS.txt'), encoding='ascii', newline='') as fh:
            rels = [ln.split('  ', 1)[1] for ln in fh.read().split('\r\n') if ln] + list(extra)
        _escribir(self.ruta('SHA256SUMS.txt'), E.sumas([(r, _leer(r, self.raiz)) for r in rels]))


class TestEG4_Alterado(_ConKit):

    def test_procesar_da_1_y_diagnose_nombra_el_archivo(self):
        with open(self.ruta('motor/netcap/util.py'), 'ab') as fh:
            fh.write(b'# alterado\n')
        _escribir(self.ruta('input/' + P.CAPTURA_NOMBRE), P.CAPTURA)   # la previa mira input/ antes
        codigo, salida = _correr([sys.executable, '-I', '-B', self.ruta('process.py')], self.tmp)
        self.assertEqual(codigo, 1, salida)
        self.assertIn(P.COPIA_DANADA % 'motor/netcap/util.py', salida)
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        self.assertIn('Integrity: mismatch motor/netcap/util.py', salida)
        txt, miembros, _ = self.paquete()
        self.assertEqual(sorted(miembros), ['diagnostic.txt'])
        self.assertIn('Mode: standalone, without importing the engine · damaged copy\r\n', txt)
        self.assertRegex(txt, r'Integrity: version by fingerprint none · base none · target SHA256SUMS\.txt · '
                              r'in base 0 · in target [0-9]+ · in both 0 · missing 0 · other 1 \[PRE-01\]\r\n'
                              r'Integrity: mismatch motor/netcap/util\.py\r\n')
        self.assertNotIn('Parte completa', txt)
        self.assert_valido(txt)

    def test_carpeta_de_parche_extraida_no_es_sobrante(self):
        """161-G (ensayo en Windows real): la carpeta del zip del parche extraída dentro del kit («Extraer aquí» o
        «Extraer todo») va en su propia línea y no en los sobrantes; un archivo suelto sí es sobrante."""
        with open(self.ruta('motor/netcap/util.py'), 'ab') as fh:
            fh.write(b'# alterado\n')   # copia no íntegra: sin la parte completa
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt = self.paquete()[0]
        self.assertIn('Integrity: extra files none\r\n', txt)
        self.assertNotIn('carpeta de parche', txt)
        shutil.rmtree(self.ruta('output'))
        aqui, todo = 'ConfigParser_patch_1.6.0_to_1.6.1', 'ConfigParser_patch_1.6.1_to_1.6.2'
        _escribir(self.ruta(aqui + '/PATCH.txt'), b'parche sintetico\r\n')
        _escribir(self.ruta(aqui + '/applier/aplicar.py'), b'# sintetico\n')
        _escribir(self.ruta(aqui + '/payload/motor/previa.py'), b'# sintetico\n')
        _escribir(self.ruta('%s/%s/APPLY_PATCH.cmd' % (todo, todo)), b'@echo off\r\n')
        _escribir(self.ruta('suelto.py'), b'# sobrante\n')
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt = self.paquete()[0]
        self.assertIn('Integrity: extra files py 1\r\nIntegrity: extracted patch folders: 2\r\n', txt)
        self.assert_valido(txt)

    def test_sin_plantillas_codigo_1_sin_traza(self):
        """161-D2: sin diagnose_templates.py (o dañado) no hay paquete: texto fijo con PRE-01 y código 1."""
        for datos in (None, b'def roto(:\n'):
            with self.subTest(datos=datos):
                if datos is None:
                    os.remove(self.ruta('diagnose_templates.py'))
                else:
                    _escribir(self.ruta('diagnose_templates.py'), datos)
                codigo, salida = self.diag()
                self.assertEqual((codigo, salida.splitlines()), (1, [
                    'Diagnostic [PRE-01]: diagnose_templates.py is missing or damaged; follow the field guide, '
                    'section "Reinstall without losing data".']))
                self.assertFalse(os.path.exists(self.ruta('output')))

    def test_sin_plantillas_y_con_un_parche_a_medias(self):
        """AUD-06: antes de mandar a reinstalar dice que hay un parche a medias y qué CONTINUE.cmd lo termina."""
        os.remove(self.ruta('diagnose_templates.py'))
        sin_version = 'CONTINUE.cmd in the patch folder inside patch_history'
        for datos, donde in ((b'{"destino": "1.6.1"}', 'patch_history\\1.6.1\\CONTINUE.cmd'), (b'{}', sin_version), (b'[1]', sin_version),
                             (b'\xff{', sin_version), (b'{"destino": "../x"}', sin_version), (b'{"destino": 7}', sin_version)):
            with self.subTest(datos=datos):
                _escribir(self.ruta('patch_history/IN_PROGRESS.json'), datos)
                codigo, salida = self.diag()
                lineas = salida.splitlines()
                self.assertEqual((codigo, len(lineas)), (1, 2), salida)
                self.assertEqual(lineas[0], 'Diagnostic [PRE-07]: A patch is half-applied or half-reverted. First run %s. Until it '
                                 'finishes, do not copy anything over the folder or delete it.' % donde)
                self.assertTrue(lineas[1].startswith('Diagnostic [PRE-01]: '), salida)
                self.assertFalse(os.path.exists(self.ruta('output')))


class TestEG7_Lanzadores(_ConKit):

    def comprobar(self, codigo, salida):
        self.assertEqual(codigo, 0, salida)
        self.assertIn('Environment: Python %d.%d.%d (external) · ' % tuple(sys.version_info[:3]), salida)
        self.assertNotIn('Traceback', salida)
        txt = self.paquete()[0]
        self.assertIn('Integrity: version by fingerprint %s (SHA256SUMS.txt) · ' % E.version(), txt)
        self.assertIn('Mode: full, with the engine · intact copy\r\n', txt)
        self.assertIn('Check run: check · code 0\r\n', txt)
        self.assert_valido(txt)
        self.assertEqual(sorted(os.listdir(self.ruta('output'))), [os.path.basename(
            glob.glob(os.path.join(glob.escape(self.ruta('output')), 'diagnose_*'))[0])])

    @unittest.skipUnless(os.name == 'posix', 'diagnose.sh solo corre en POSIX')
    def test_sh(self):
        self.comprobar(*_correr([shutil.which('sh'), self.ruta('diagnose.sh')], self.tmp,
                                {'CONFIGPARSER_PYTHON': sys.executable}))

    @unittest.skipUnless(os.name == 'nt', 'diagnose.cmd solo corre en Windows')
    def test_cmd(self):
        self.comprobar(*_correr('cmd.exe /d /s /c ""%s""' % self.ruta('diagnose.cmd'), self.tmp,
                                {'CONFIGPARSER_PYTHON': sys.executable}))

    def test_py_aislado_desde_otra_carpeta(self):
        self.comprobar(*self.diag())


class TestEG10_SinEscritura(_ConKit):

    def setUp(self):
        super().setUp()
        _escribir(self.ruta('patch_history/IN_PROGRESS.json'), json.dumps(DIARIO))

    def comprobar(self, codigo, salida):
        self.assertEqual(codigo, 1, salida)
        lineas = salida.splitlines()
        self.assertEqual(lineas[-1], 'No package [PRE-02]: could not write to output/; copy this summary')
        self.assertIn('Patch journal: patch 1.6.0_to_1.6.1 · direction apply · step 6 [PRE-07]', lineas)
        self.assertNotIn('Traceback', salida)
        for ln in lineas:
            self.assertTrue(DP.plantilla_de(ln), ln)

    def test_salida_es_un_archivo(self):
        _escribir(self.ruta('output'), b'no es carpeta')
        self.comprobar(*self.diag())
        self.assertEqual(_leer('output', self.raiz), b'no es carpeta')

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() != 0, 'permisos POSIX sin root')
    def test_salida_sin_permiso(self):
        os.makedirs(self.ruta('output'))
        _escribir(self.ruta('output/IN_USE.txt'), b'marca')
        os.chmod(self.ruta('output'), 0o500)
        self.addCleanup(os.chmod, self.ruta('output'), 0o700)
        codigo, salida = self.diag()
        self.comprobar(codigo, salida)
        self.assertIn('In-use marker: output/IN_USE.txt from 0 min ago · read-only: no [PRE-08]', salida)
        self.assertEqual(os.listdir(self.ruta('output')), ['IN_USE.txt'])

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() != 0, 'permisos POSIX sin root')
    def test_seccion_que_falla_no_muestra_traza(self):
        os.makedirs(self.ruta('output'))
        os.chmod(self.ruta('output'), 0o200)   # sin permiso de lectura ni de paso: stat falla
        self.addCleanup(os.chmod, self.ruta('output'), 0o700)
        codigo, salida = self.diag()
        self.comprobar(codigo, salida)
        self.assertIn('In-use marker: could not be read (PermissionError)', salida)


class TestEG11_SinMotor(_ConKit):

    def test_con_diario(self):
        _escribir(self.ruta('patch_history/IN_PROGRESS.json'), json.dumps(DIARIO))
        txt = self.sin_motor()
        self.assertIn('Mode: standalone, without importing the engine · patch journal\r\n', txt)
        self.assertIn('Patch journal: patch 1.6.0_to_1.6.1 · direction apply · step 6 [PRE-07]\r\n', txt)
        self.assertNotIn('Parte completa', txt)

    def test_diario_ilegible(self):
        for malo in (dict(DIARIO, paso=True), dict(DIARIO, paso=12), dict(DIARIO, parche='1.6.0_to_1.6.2'),
                     dict(DIARIO, sentido='otro'), dict(DIARIO, huella_objetivo='ab'), dict(DIARIO, extra=1),
                     dict(DIARIO, base='1.6')):
            with self.subTest(diario=malo):
                _escribir(self.ruta('patch_history/IN_PROGRESS.json'), json.dumps(malo))
                self.assertIs(DG.leer_diario(self.raiz), False)
        for crudo in (b'{', b'\xff\xfe', b'[]', b' ' * 70000 + b'{}'):
            _escribir(self.ruta('patch_history/IN_PROGRESS.json'), crudo)
            self.assertIs(DG.leer_diario(self.raiz), False)
        txt = self.sin_motor()
        self.assertIn('Patch journal: unreadable [PRE-07]\r\n', txt)

    def test_copia_no_integra(self):
        os.remove(self.ruta('motor/previa.py'))
        txt = self.sin_motor()
        self.assertIn('Mode: standalone, without importing the engine · damaged copy\r\n', txt)
        self.assertIn('Integrity: missing motor/previa.py\r\n', txt)
        self.assertIn('Patch journal: none\r\n', txt)

    def test_sin_lista(self):
        os.remove(self.ruta('SHA256SUMS.txt'))
        txt = self.sin_motor()
        self.assertIn('Integrity: not checked; there is no SHA256SUMS.txt and no lists [PRE-10]\r\n', txt)
        self.assertIn('Mode: standalone, without importing the engine · copy not checked\r\n', txt)   # W-15

    def test_copia_integra(self):
        txt = self.sin_motor(motor=True)
        self.assertIn('Mode: full, with the engine · intact copy\r\n', txt)
        self.assertNotIn('autónomo', txt)

    def test_error_interno_sin_traza(self):
        _escribir(self.ruta('patch_history/IN_PROGRESS.json'), json.dumps(DIARIO))
        codigo_c = ("import json, runpy, sys; sys.dont_write_bytecode = True\n"
                    "def roto(*a, **k):\n    raise TypeError('%s')\n"
                    "json.loads = roto\nrunpy.run_path(sys.argv[1], run_name='__main__')" % MARCA)
        codigo, salida = _correr([sys.executable, '-I', '-c', codigo_c, self.ruta('diagnose.py')], self.tmp)
        self.assertEqual((codigo, salida.splitlines()), (1, ['Internal diagnostic error [COR-03]: TypeError']))


class TestEG12_Presupuesto(_ConKit):

    def main(self, **parches):
        out = io.StringIO()
        with contextlib.ExitStack() as pila:
            for nombre, valor in parches.items():
                pila.enter_context(mock.patch.object(DG, nombre, valor))
            pila.enter_context(contextlib.redirect_stdout(out))
            inicio = time.monotonic()
            codigo = DG.main(self.raiz)
        return codigo, out.getvalue(), time.monotonic() - inicio

    def test_entrada_grande_por_bytes(self):
        with open(self.ruta('input/grande.bin'), 'wb') as fh:
            fh.truncate(512 << 20)   # disperso: 512 MB sin ocupar disco
        for i in range(5):
            _escribir(self.ruta('input/z%d.txt' % i), b'hostname r%d\n' % i)
        codigo, salida, segundos = self.main(PRESUPUESTO_B=16 << 20)
        self.assertEqual(codigo, 0, salida)
        self.assertLess(segundos, 60)
        self.assertIn('Input: files: 6 · other 1, txt 5 · 512.0 MB', salida)
        self.assertIn('Input: files with no hash: 6 (time budget of 120 s or 16.0 MB)', salida)
        txt, _, corr = self.paquete()
        self.assertIn('Input: file 1 · other · 512.0 MB · no hash · other\r\n', txt)
        self.assertIn('Input: file 2 · txt · 12 B · no hash · text\r\n', txt)
        self.assertIn('1  --------  grande.bin', corr.splitlines())
        self.assert_valido(txt)

    def test_tiempo_agotado_y_detalle_acotado(self):
        for i in range(4):
            _escribir(self.ruta('input/sub/a%d.cfg' % i), b'interface x\n')
        codigo, salida, segundos = self.main(PRESUPUESTO_S=0, MAX_DETALLE=3)
        self.assertEqual(codigo, 0, salida)
        txt = self.paquete()[0]
        self.assertIn('Input: files with no hash: 3 (time budget of 0 s or 2.0 GB)\r\n', txt)
        self.assertIn('Input: files with no details: 1\r\n', txt)
        self.assertEqual(txt.count('Input: file '), 3)
        self.assert_valido(txt)


class TestFuga(_ConKit):
    """Parte de EG1: marcas en nombres de input/, un sobrante, la ruta del kit, el diario y el registro."""

    CARPETA = '%s_ruta (ñ)' % MARCA

    def test_ninguna_marca_sale(self):
        r = self.ruta
        _escribir(r('input/%s_swplantanorte01.txt' % MARCA), 'hostname %s\nip address 10.1.2.3\n' % MARCA)
        _escribir(r('input/%s_dir/sub.%s' % (MARCA, MARCA)), b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + b'x' * 50)
        _escribir(r('input/b.docx'), b'PK\x03\x04' + MARCA.encode())
        _escribir(r('motor/%s_sobrante.py' % MARCA), '# %s\n' % MARCA)
        _escribir(r('%s.docx' % MARCA), MARCA)
        _escribir(r('patch_history/IN_PROGRESS.json'), json.dumps(dict(DIARIO, nota=MARCA)))
        _escribir(r('patch_history/log.txt'), '\r\n'.join(REGISTRO[:2] + EDITADAS[:2]) + '\r\n')
        _escribir(r('patch_history/apply_20261208_100000.txt'), '\n'.join(REGISTRO + EDITADAS[2:]) + '\n')
        _escribir(r('patch_history/apply_%s.txt' % MARCA), MARCA)
        _escribir(r('patch_history/1.6.1/lists/%s.txt' % MARCA), MARCA)
        _escribir(r('patch_history/1.6.1/lists/1.6.0.txt'), '%s  motor/%s.py\n' % ('0' * 64, MARCA) + '@\n')
        codigo, salida = self.diag({'USERNAME': MARCA, 'COMPUTERNAME': MARCA, 'USER': MARCA})
        self.assertEqual(codigo, 0, salida)
        txt, miembros, corr = self.paquete()
        self.assertEqual(sorted(miembros), ['diagnostic.txt', 'patch_history/apply_20261208_100000.txt',
                                            'patch_history/log.txt'])
        for texto in [salida, txt] + list(miembros) + list(miembros.values()):
            self.assertNotIn(MARCA.lower(), texto.lower())
            self.assertNotIn('swplantanorte01', texto)
            self.assertNotIn('10.1.2.3', texto)
            self.assertNotIn(self.tmp, texto)
        with open(glob.glob(os.path.join(glob.escape(self.ruta('output')), 'diagnose_*', 'diagnostic.zip'))[0],
                  'rb') as fh:
            self.assertNotIn(MARCA.encode(), fh.read())
        self.assert_valido(txt, omitidas=len(EDITADAS))
        self.assertEqual(miembros['patch_history/log.txt'].split('\r\n'),
                         REGISTRO[:2] + ['line omitted'] * 2 + [''])
        self.assertIn('Patch log: log.txt · lines: 4 · omitted: 2\r\n', txt)
        self.assertIn('Patch log: apply_20261208_100000.txt · lines: %d · omitted: 2\r\n' % (len(REGISTRO) + 2),
                      txt)
        self.assertIn('Patch journal: unreadable [PRE-07]\r\n', txt)
        self.assertIn('Integrity: unreadable lists: 1\r\n', txt)
        self.assertIn('Integrity: extra files other 1, py 1\r\n', txt)
        self.assertIn('Input: file 2 · txt · ', txt)
        self.assertIn('· ole\r\n', txt)
        self.assertIn('· zip\r\n', txt)
        self.assertIn('%s_dir/sub.%s' % (MARCA, MARCA), corr)   # los nombres, solo aquí
        self.assertIn('%s_swplantanorte01.txt' % MARCA, corr)


class TestListasDelAplicador(_ConKit):
    """Diario y listas de patch_history/1.6.1/lists/ (DISENO_PARCHES_161.md §3.4), con SHA256SUMS.txt retirada."""

    def preparar(self):
        with open(self.ruta('SHA256SUMS.txt'), 'rb') as fh:
            base = fh.read()
        os.remove(self.ruta('SHA256SUMS.txt'))
        nuevo = {'motor/previa.py': b'# previa 1.6.1\n', 'motor/marca.py': b'# marca 1.6.1\n'}
        _escribir(self.ruta('patch_history/1.6.1/lists/1.6.0.txt'), base.replace(b'\r\n', b'\n'))
        _escribir(self.ruta('patch_history/1.6.1/lists/1.6.1.txt'), self.lista_destino(base, nuevo))
        return nuevo

    @staticmethod
    def lista_destino(base, nuevo):
        out = []
        for ln in base.decode('ascii').split('\r\n'):
            if ln:
                h, rel = ln.split('  ', 1)
                out.append('%s  %s' % (hashlib.sha256(nuevo[rel]).hexdigest() if rel in nuevo else h, rel))
        return ('\r\n'.join(out) + '\r\n').encode('ascii')

    def test_mezcla(self):
        nuevo = self.preparar()
        _escribir(self.ruta('motor/previa.py'), nuevo['motor/previa.py'])   # en destino; marca.py sigue en base
        _escribir(self.ruta('patch_history/IN_PROGRESS.json'), json.dumps(DIARIO))
        txt = self.sin_motor()
        self.assertRegex(txt, r'Integrity: version by fingerprint none · base 1\.6\.0 · target 1\.6\.1 · in base 1 · '
                              r'in target 1 · in both [0-9]+ · missing 0 · other 0 \[PRE-01\]\r\n'
                              r'Integrity: in base motor/marca\.py\r\n')

    def test_version_por_huella_destino(self):
        nuevo = self.preparar()
        for rel, datos in nuevo.items():
            _escribir(self.ruta(rel), datos)
        txt = self.sin_motor(motor=True)   # íntegra por la lista: intenta la parte completa; los módulos no son reales
        self.assertIn('Mode: standalone, without importing the engine · intact copy\r\n', txt)
        self.assertIn('Full: could not be read (ImportError)\r\n', txt)
        self.assertRegex(txt, r'Integrity: version by fingerprint 1\.6\.1 \(patch tool list\) · files: [0-9]+\r\n'
                              r'Integrity: extra files none\r\n')

    def test_python_del_kit(self):
        _escribir(self.ruta('python/python.exe'), b'MZ no se ejecuta')
        _escribir(self.ruta('python/python313._pth'), b'python313.zip\n.\n')
        os.makedirs(self.ruta('python38'))
        self.sumas(['python/python.exe', 'python/python313._pth'])
        txt = self.sin_motor(motor=True)
        self.assertIn('Kit Python: python/ matches\r\nKit Python: python38/ no list\r\n', txt)
        _escribir(self.ruta('python/python.exe'), b'MZ alterado')
        shutil.rmtree(self.ruta('output'))
        txt = self.sin_motor()
        self.assertIn('Integrity: mismatch python/python.exe\r\n', txt)
        self.assertIn('Kit Python: python/ mismatch\r\n', txt)


class TestMarca(_ConKit):

    def test_marca_vieja_de_solo_lectura_no_se_toca(self):
        ruta = self.ruta('output/IN_USE.txt')
        _escribir(ruta, b'1.6.1 2026-12-08 08:00:00')
        hace = time.time() - 3600
        os.utime(ruta, (hace, hace))
        os.chmod(ruta, stat.S_IREAD)
        self.addCleanup(os.chmod, ruta, stat.S_IREAD | stat.S_IWRITE)
        antes = os.stat(ruta)
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        self.assertRegex(salida, r'In-use marker: output/IN_USE\.txt from (60|61) min ago · read-only: yes \[PRE-08\]')
        despues = os.stat(ruta)
        self.assertEqual((despues.st_mtime, despues.st_mode), (antes.st_mtime, antes.st_mode))
        self.assertEqual(_leer('output/IN_USE.txt', self.raiz), b'1.6.1 2026-12-08 08:00:00')
        self.assert_valido(self.paquete()[0])


if __name__ == '__main__':
    unittest.main()
