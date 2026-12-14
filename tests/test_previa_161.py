# -*- coding: utf-8 -*-
"""La previa en la 1.6.1 (161-B): aviso de carpeta sincronizada o de red (D85), diario de parches y lista ausente
(DISENO_PARCHES_161.md D73).

- Aviso: una línea de texto fijo que nombra el servicio, nunca la ruta; con aviso y sin aviso el código es el mismo.
  Se prueba con variables y carpetas temporales; la red, con os.path.realpath simulado.
- Diario: con historial_parches/EN_CURSO.json, procesar y comprobar dan código 1 (PRE-07) con el texto de la
  compuerta, antes de leer config/ y de comprobar la copia; si el diario no es válido, el texto sin versión.
- Sin SHA256SUMS.txt la previa sigue (regresión: el aplicador de parches retira la lista antes de la compuerta).

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
for _p in (RAIZ, os.path.join(RAIZ, 'tools')):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import armar_entrega as E  # noqa: E402
from motor import diario_parches as D  # noqa: E402
from motor import orquestador as O  # noqa: E402
from motor import previa as P  # noqa: E402
from motor import ubicacion as U  # noqa: E402

AISLADO = [sys.executable, '-I', '-X', 'utf8']
TEXTO = 'A patch is half-applied or half-reverted. Run %s. Do not copy anything over the folder or delete it.'
GATE = 'ERROR [PRE-07]: ' + TEXTO + '\n'
CON_DESTINO = 'historial_parches\\1.6.1\\CONTINUAR.cmd'
SIN_DESTINO = 'CONTINUAR.cmd in the patch folder inside historial_parches'


def _orq(funcion, raiz):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        codigo = funcion(raiz)
    return codigo, out.getvalue(), err.getvalue()


def _arbol(raiz):
    """Árbol mínimo (sin SHA256SUMS.txt) con la captura sintética en entrada/."""
    os.makedirs(os.path.join(raiz, 'entrada'))
    os.makedirs(os.path.join(raiz, 'config'))
    with open(os.path.join(raiz, 'entrada', P.CAPTURA_NOMBRE), 'w', encoding='ascii') as fh:
        fh.write(P.CAPTURA)
    return raiz


@contextlib.contextmanager
def _entorno(variables):
    """os.environ sin las variables de OneDrive de la máquina, más las dadas."""
    with mock.patch.dict(os.environ):
        for v in U.VARIABLES:
            os.environ.pop(v, None)
        os.environ.update(variables)
        yield


class TestAvisoDeteccion(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ubicacion_')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def carpeta(self, *partes):
        ruta = os.path.join(self.tmp, *partes)
        os.makedirs(ruta, exist_ok=True)
        return ruta

    def test_componentes(self):
        for nombre, servicio in (('OneDrive - Ejemplo', 'OneDrive'), ('onedrive', 'OneDrive'),
                                 ('Google Drive', 'Google Drive'), ('GoogleDrive', 'Google Drive'),
                                 ('My Drive', 'Google Drive'), ('Mi unidad', 'Google Drive'),
                                 ('Dropbox (Personal)', 'Dropbox'), ('iCloudDrive', 'iCloud'),
                                 ('iCloud Drive', 'iCloud')):
            with self.subTest(nombre=nombre):
                raiz = self.carpeta(nombre, 'ConfigParser_v1.6.1')
                self.assertEqual(U.servicio(raiz, {}), servicio)
                self.assertEqual(U.aviso(raiz, {}), U.AVISO % servicio)
                self.assertNotIn(nombre, U.aviso(raiz, {}).replace(servicio, ''))

    def test_sin_aviso(self):
        raiz = self.carpeta('Documentos', 'ConfigParser_v1.6.1')
        self.assertIsNone(U.servicio(raiz, {}))
        self.assertIsNone(U.aviso(raiz, {}))

    def test_variables(self):
        nube = self.carpeta('nube')
        kit = self.carpeta('nube', 'kit')
        for variable in U.VARIABLES:
            with self.subTest(variable=variable):
                self.assertEqual(U.servicio(kit, {variable: nube}), 'OneDrive')
                self.assertEqual(U.servicio(nube, {variable: nube + os.sep}), 'OneDrive')
                self.assertIsNone(U.servicio(self.carpeta('nube2', 'kit'), {variable: nube}))   # por componente
                self.assertIsNone(U.servicio(kit, {variable: ''}))
                self.assertIsNone(U.servicio(kit, {variable.upper() + 'X': nube}))

    def test_variables_sin_distinguir_mayusculas_en_windows(self):
        nube = self.carpeta('Nube')
        kit = os.path.join(nube, 'kit')
        with mock.patch('motor.ubicacion.os.path.normcase', side_effect=lambda r: r.lower()):   # como ntpath
            self.assertEqual(U.servicio(kit, {'OneDrive': nube.upper()}), 'OneDrive')
        if os.path.normcase('A') == 'A':   # POSIX: sí distingue
            self.assertIsNone(U.servicio(kit, {'OneDrive': nube.upper()}))

    def test_red(self):
        for ruta, red in (('\\\\servidor\\recurso\\kit', True), ('\\\\?\\UNC\\servidor\\recurso\\kit', True),
                          ('\\\\.\\UNC\\servidor\\recurso', True), ('\\\\?\\C:\\kit', False), ('C:\\kit', False),
                          ('/home/kit', False)):
            with self.subTest(ruta=ruta):
                self.assertEqual(U._red(ruta), red)
        kit = self.carpeta('kit')
        with mock.patch('motor.ubicacion.os.path.realpath', return_value='\\\\servidor\\recurso\\kit'):
            self.assertEqual(U.servicio(kit, {}), U.RED)   # unidad de red asignada: realpath la devuelve como \\…
            self.assertEqual(U.aviso(kit, {}), U.AVISO % 'a network folder')


class TestAvisoConsola(unittest.TestCase):
    """procesar y comprobar, correctos y con config/ inválida: el aviso no cambia el código ni muestra la ruta."""

    def test_mismo_codigo_y_sin_ruta(self):
        base = tempfile.mkdtemp(prefix='aviso_')
        self.addCleanup(shutil.rmtree, base, True)
        casos = ((_arbol(os.path.join(base, 'local', 'kit')), {}, None),
                 (_arbol(os.path.join(base, 'Dropbox', 'kit')), {}, 'Dropbox'),
                 (_arbol(os.path.join(base, 'nube', 'kit')), {'OneDrive': os.path.join(base, 'nube')}, 'OneDrive'))
        for funcion in (O.main, O.comprobar):
            for ini, esperado in ((None, 0), ('[otra]\n', 1)):
                for raiz, variables, servicio in casos:
                    with self.subTest(funcion=funcion.__name__, ini=ini, servicio=servicio):
                        opciones = os.path.join(raiz, 'config', 'opciones.ini')
                        if ini:
                            with open(opciones, 'w', encoding='utf-8') as fh:
                                fh.write(ini)
                        elif os.path.exists(opciones):
                            os.remove(opciones)
                        with _entorno(variables):
                            codigo, out, err = _orq(funcion, raiz)
                        self.assertEqual(codigo, esperado, out + err)
                        avisos = [ln for ln in (out + err).splitlines()
                                  if ln.startswith('Warning [PRE-09]: the ConfigParser folder')]
                        self.assertEqual(avisos, [] if servicio is None else [U.AVISO % servicio])
                        for linea in avisos:
                            for parte in (raiz, base, os.path.basename(base), 'kit'):
                                self.assertNotIn(parte, linea)
                        self.assertNotIn('Warning [PRE-09]: the ConfigParser folder', err)


class TestDiario(unittest.TestCase):

    def setUp(self):
        self.raiz = _arbol(tempfile.mkdtemp(prefix='diario_'))
        self.addCleanup(shutil.rmtree, self.raiz, True)
        self.ruta = os.path.join(self.raiz, 'historial_parches', 'EN_CURSO.json')
        # una copia que la previa daría por dañada (PRE-01) y un opciones.ini inválido: el diario va antes
        with open(os.path.join(self.raiz, P.SUMAS), 'w', encoding='ascii') as fh:
            fh.write('%s  motor/no_existe.py\r\n' % ('0' * 64))
        with open(os.path.join(self.raiz, 'config', 'opciones.ini'), 'w', encoding='utf-8') as fh:
            fh.write('[otra]\n')

    def diario(self, datos):
        os.makedirs(os.path.dirname(self.ruta), exist_ok=True)
        if not isinstance(datos, bytes):
            datos = json.dumps(datos).encode('utf-8')
        with open(self.ruta, 'wb') as fh:
            fh.write(datos)

    def assert_compuerta(self, carpeta):
        for funcion in (O.main, O.comprobar):
            with self.subTest(funcion=funcion.__name__), \
                    mock.patch.object(P, 'copia_integra', wraps=P.copia_integra) as copia:
                codigo, out, err = _orq(funcion, self.raiz)
                self.assertEqual((codigo, err), (1, GATE % carpeta), out + err)
                copia.assert_not_called()
                self.assertFalse(os.path.exists(os.path.join(self.raiz, 'salida')))
                self.assertNotIn('Configuration:', out)

    def test_con_destino(self):
        self.diario({'destino': '1.6.1', 'origen': '1.6.0', 'paso': 3, 'sentido': 'aplicar'})
        self.assert_compuerta(CON_DESTINO)

    def test_diario_no_valido(self):
        self.diario(b'no es JSON')
        self.assert_compuerta(SIN_DESTINO)
        casos = (b'', b'[1, 2]', b'"1.6.1"', b'{}', {'destino': 161}, {'destino': '1.6'}, {'destino': '1.6.1.2'},
                 {'destino': '..\\otra'}, {'destino': '1.6.1\\..\\..'}, {'destino': '1.6.1\n'}, {'destino': '١.٦.١'},
                 {'destino': None}, '{"destino": "1.6.1"}'.encode('utf-16'), b'[' * 100000,
                 b'{"destino": "1.6.1"}' + b' ' * (D.MAXIMO + 1 - 20))   # un byte más que el máximo
        for datos in casos:
            with self.subTest(datos=repr(datos)[:40]):
                self.diario(datos)
                with self.assertRaises(P.ErrorConfig) as cm:
                    D.revisar(self.raiz)
                self.assertEqual((cm.exception.codigo, str(cm.exception)), ('PRE-07', TEXTO % SIN_DESTINO))
        os.remove(self.ruta)
        os.makedirs(self.ruta)   # una carpeta con ese nombre: existe, pero no se puede leer
        self.assert_compuerta(SIN_DESTINO)

    def test_limite_64_kb_y_bom(self):
        justo = b'{"destino": "1.6.1"}'
        for datos in (justo + b' ' * (D.MAXIMO - len(justo)), b'\xef\xbb\xbf' + justo):
            with self.subTest(largo=len(datos)):
                self.diario(datos)
                with self.assertRaises(P.ErrorConfig) as cm:
                    D.revisar(self.raiz)
                self.assertEqual(str(cm.exception), TEXTO % CON_DESTINO)

    def test_sin_diario(self):
        os.makedirs(os.path.dirname(self.ruta))   # historial_parches/ sin diario: nada que decir
        self.assertIsNone(D.revisar(self.raiz))


class TestSinLista(unittest.TestCase):
    """D73, regla para toda versión: la previa tolera que falte SHA256SUMS.txt. El aplicador de parches la retira
    antes de la compuerta y la instala al final; si la previa fallara sin ella, un parche a medias no se podría
    comprobar."""

    def test_kit_sin_lista(self):
        tmp = tempfile.mkdtemp(prefix='sin_lista_')
        self.addCleanup(shutil.rmtree, tmp, True)
        zpath = E.armar(os.path.join(tmp, 'dist'))[0]
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(os.path.join(tmp, 'kit'))
        raiz = os.path.join(tmp, 'kit', os.path.splitext(os.path.basename(zpath))[0])
        os.remove(os.path.join(raiz, P.SUMAS))
        with open(os.path.join(raiz, 'entrada', P.CAPTURA_NOMBRE), 'w', encoding='ascii') as fh:
            fh.write(P.CAPTURA)
        self.assertIsNone(P.copia_integra(raiz))
        for guion in ('procesar.py', 'comprobar.py'):
            with self.subTest(guion=guion):
                r = subprocess.run(AISLADO + [os.path.join(raiz, guion)], cwd=tmp, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300,
                                   env=dict(os.environ, PYTHONIOENCODING='utf-8'))
                salida = r.stdout.decode('utf-8', 'replace').replace('\r\n', '\n')
                self.assertEqual(r.returncode, 0, salida)
                self.assertIn('\n%s\n' % P.LINEA_SIN_SUMAS, salida)
                self.assertIn('(intact copy: not checked; ', salida)
                self.assertNotIn('ERROR', salida)


if __name__ == '__main__':
    unittest.main()
