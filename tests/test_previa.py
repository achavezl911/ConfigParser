# -*- coding: utf-8 -*-
"""Verificación previa y comprobar (1.6.0, D44): criterios (a) a (i) del contrato.

(a), (b), (c) y (d) arman la entrega en una carpeta temporal (con espacios, ñ, & y paréntesis) y corren los guiones
o el orquestador sobre ella. comprobar.cmd solo corre en Windows y comprobar.sh solo en POSIX. El disco y la
escritura se simulan parcheando motor.previa (shutil.disk_usage, open).

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import ast
import builtins
import collections
import contextlib
import glob
import hashlib
import io
import os
import re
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
from motor import orquestador as O  # noqa: E402
from motor import previa as P  # noqa: E402

CARPETA = 'entrega (ñ) & co'
MB = P.MB
Uso = collections.namedtuple('Uso', 'total used free')
LINEA = re.compile(r'^Verificación previa: correcta \(copia íntegra: (\d+ archivos|no verificada); '
                   r'espacio libre: \d+ MB\)$', re.M)
CORRIDA = re.compile(r'^\d{8}_\d{6}(_\d+)?$')
AISLADO = [sys.executable, '-I', '-X', 'utf8']   # -X utf8 sí vale en modo aislado (PYTHONIOENCODING no)


def _correr(args, cwd, **env):
    """(código, salida). Con -I Python ignora PYTHONIOENCODING: quien lo use agrega -X utf8 (AISLADO).
    La consola de Windows termina las líneas en \\r\\n: se normaliza a \\n para LINEA ($ con re.M)."""
    entorno = dict(os.environ, PYTHONIOENCODING='utf-8', **env)
    r = subprocess.run(args, cwd=cwd, env=entorno, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=300)
    return r.returncode, r.stdout.decode('utf-8', 'replace').replace('\r\n', '\n')


def _orq(funcion, raiz):
    """Corre O.main u O.comprobar con la consola capturada: (código, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        codigo = funcion(raiz)
    return codigo, out.getvalue(), err.getvalue()


def _escribir(ruta, texto, modo='w'):
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, modo, encoding='utf-8', newline='') as fh:
        fh.write(texto)


def _con_captura(raiz):
    """entrada/ con la captura sintética (corre rápido y da código 0)."""
    _escribir(os.path.join(raiz, 'entrada', P.CAPTURA_NOMBRE), P.CAPTURA)


def _corridas(raiz):
    """Carpetas de corrida (salida/<AAAAMMDD_HHMMSS>) y de comprobación que hay en salida/."""
    salida = os.path.join(raiz, 'salida')
    if not os.path.isdir(salida):
        return []
    return sorted(n for n in os.listdir(salida) if CORRIDA.match(n) or n.startswith('comprobacion_'))


def _sumas(raiz):
    """Rutas listadas en SHA256SUMS.txt fuera de config/."""
    with open(os.path.join(raiz, 'SHA256SUMS.txt'), encoding='ascii', newline='') as fh:
        rels = [ln.split('  ', 1)[1] for ln in fh.read().split('\r\n') if ln]
    return [r for r in rels if not r.startswith('config/')]


class _ConEntrega(unittest.TestCase):
    """Entrega armada y extraída en tmp/<CARPETA>/ConfigParser_v<versión>/ (self.raiz)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='previa_')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        zpath = E.armar(os.path.join(self.tmp, 'dist'))[0]
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(os.path.join(self.tmp, CARPETA))
        self.raiz = os.path.join(self.tmp, CARPETA, os.path.splitext(os.path.basename(zpath))[0])

    def assert_listo(self, codigo, salida):
        self.assertEqual(codigo, 0, salida)
        self.assertEqual(salida.strip().splitlines()[-1], P.LISTO)
        self.assertEqual(LINEA.findall(salida), ['%d archivos' % len(_sumas(self.raiz))])
        zips = glob.glob(os.path.join(glob.escape(self.raiz), 'salida', 'comprobacion_*', 'resultado', 'export.zip'))
        self.assertEqual(len(zips), 1, salida)
        self.assertTrue(os.path.isfile(zips[0] + '.sha256'))
        carpeta = os.path.dirname(os.path.dirname(zips[0]))
        self.assertEqual(os.listdir(os.path.join(carpeta, 'entrada_sintetica')), [P.CAPTURA_NOMBRE])
        self.assertEqual(os.listdir(os.path.join(self.raiz, 'entrada')), [])        # intacta y vacía
        # 161-C: con salida/ultimo_error.txt «sin error» (la previa pasó)
        self.assertEqual(sorted(os.listdir(os.path.join(self.raiz, 'salida'))), [os.path.basename(carpeta),
                                                                               'ultimo_error.txt'])


class TestA_Comprobar(_ConEntrega):
    """(a) comprobar en un árbol limpio: código 0, «LISTO», export.zip en salida/comprobacion_*/, entrada/ vacía."""

    def test_a_comprobar_py_aislado(self):
        # -I: Python no agrega la carpeta del guion a sys.path (como el portátil con ._pth); desde otra carpeta
        codigo, salida = _correr(AISLADO + [os.path.join(self.raiz, 'comprobar.py')], self.tmp)
        self.assert_listo(codigo, salida)
        self.assertIn('Python %s (' % sys.version.split()[0], salida)

    @unittest.skipUnless(os.name == 'posix', 'comprobar.sh solo corre en POSIX')
    def test_a_comprobar_sh(self):
        # extractall no conserva el modo 755: comprobar.sh llama a procesar.sh con sh
        codigo, salida = _correr([shutil.which('sh'), os.path.join(self.raiz, 'comprobar.sh')], self.tmp,
                                 CONFIGPARSER_PYTHON=sys.executable)
        self.assert_listo(codigo, salida)
        self.assertIn('Python %s (%s)' % (sys.version.split()[0], sys.executable), salida)

    @unittest.skipUnless(os.name == 'nt', 'comprobar.cmd solo corre en Windows')
    def test_a_comprobar_cmd(self):
        ruta = os.path.join(self.raiz, 'comprobar.cmd')
        codigo, salida = _correr('cmd.exe /d /s /c ""%s""' % ruta, self.tmp, CONFIGPARSER_PYTHON=sys.executable)
        self.assert_listo(codigo, salida)


class TestB_CopiaDanada(_ConEntrega):
    """(b) Un .py de motor/ alterado con SHA256SUMS.txt presente: código 1, cita la ruta, no se crea la corrida."""

    def test_b_py_alterado(self):
        _con_captura(self.raiz)
        _escribir(os.path.join(self.raiz, 'motor', 'fmc_acp.py'), '# alterado\n', 'a')
        esperado = P.COPIA_DANADA % 'motor/fmc_acp.py'
        for guion in ('procesar.py', 'comprobar.py'):
            with self.subTest(guion=guion):
                codigo, salida = _correr(AISLADO + [os.path.join(self.raiz, guion)], self.tmp)
                self.assertEqual(codigo, 1, salida)
                self.assertIn('ERROR [PRE-01]: ' + esperado, salida)
                self.assertNotIn('Verificación previa: correcta', salida)
                self.assertEqual(_corridas(self.raiz), [])
                self.assertEqual(os.listdir(os.path.join(self.raiz, 'entrada')), [P.CAPTURA_NOMBRE])

    def test_b_archivo_faltante(self):
        os.remove(os.path.join(self.raiz, 'motor', 'netcap', 'util.py'))
        with self.assertRaises(P.ErrorConfig) as cm:
            P.copia_integra(self.raiz)
        self.assertEqual(str(cm.exception), P.COPIA_DANADA % 'motor/netcap/util.py')


class TestB_Lista(unittest.TestCase):
    """SHA256SUMS.txt: líneas con CRLF o LF, «*» de sha256sum, config/ fuera; una lista dañada es copia dañada."""

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='previa_lista_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        self.archivos = {'procesar.py': b'x\r\n', 'motor/a.py': b'y\n', 'config/opciones.ini': b'z'}
        for rel, data in self.archivos.items():
            os.makedirs(os.path.dirname(os.path.join(self.raiz, rel)), exist_ok=True)
            with open(os.path.join(self.raiz, rel), 'wb') as fh:
                fh.write(data)

    def lista(self, lineas, fin):
        with open(os.path.join(self.raiz, P.SUMAS), 'wb') as fh:
            fh.write(fin.join(lineas).encode('ascii') + fin.encode('ascii'))

    def linea(self, rel, sep='  '):
        return hashlib.sha256(self.archivos[rel]).hexdigest() + sep + rel

    def test_crlf_lf_y_asterisco(self):
        for fin in ('\r\n', '\n'):
            with self.subTest(fin=repr(fin)):
                self.lista([self.linea('procesar.py'), self.linea('motor/a.py', ' *'),
                            self.linea('config/opciones.ini')], fin)
                self.assertEqual(P.copia_integra(self.raiz), 2)

    def test_lista_danada(self):
        for linea, cita in (('basura', P.SUMAS), ('a' * 64 + '  ../fuera.py', P.SUMAS),
                            ('a' * 64 + '  /etc/x', P.SUMAS), (self.linea('procesar.py')[:-1], 'procesar.p'),
                            ('b' * 64 + '  motor/a.py', 'motor/a.py')):
            with self.subTest(linea=linea):
                self.lista([self.linea('procesar.py'), linea], '\r\n')
                with self.assertRaises(P.ErrorConfig) as cm:
                    P.copia_integra(self.raiz)
                self.assertEqual(str(cm.exception), P.COPIA_DANADA % cita)


class TestC_Config(_ConEntrega):
    """(c) config/opciones.ini cambiado (está en SHA256SUMS.txt): no falla."""

    def test_c_opciones_cambiado(self):
        with open(os.path.join(self.raiz, 'SHA256SUMS.txt'), encoding='ascii') as fh:
            self.assertIn('  config/opciones.ini\n', fh.read())
        _escribir(os.path.join(self.raiz, 'config', 'opciones.ini'),
                  '[general]\norganizacion = Laboratorio de ejemplo\n')
        codigo, out, err = _orq(O.comprobar, self.raiz)
        self.assertEqual(err, '')
        self.assert_listo(codigo, out)


class TestD_SinLista(_ConEntrega):
    """(d) Sin SHA256SUMS.txt: sigue y lo dice."""

    def test_d_sin_sumas(self):
        os.remove(os.path.join(self.raiz, 'SHA256SUMS.txt'))
        _con_captura(self.raiz)
        codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertIn('\n%s\n' % P.LINEA_SIN_SUMAS, out)
        self.assertEqual(LINEA.findall(out), ['no verificada'])
        self.assertEqual(len(glob.glob(os.path.join(glob.escape(self.raiz), 'salida', '*', 'export.zip'))), 1)


class _Arbol(unittest.TestCase):
    """Árbol mínimo (sin SHA256SUMS.txt) con la captura sintética en entrada/."""

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='previa_arbol_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        _con_captura(self.raiz)
        self.salida = os.path.join(self.raiz, 'salida')
        self.prueba = os.path.join(self.salida, P.PRUEBA)

    def assert_error(self, mensaje, parches, motivo='PRE-02'):
        """procesar y comprobar: código 1 con el mensaje y su código de motivo, y ninguna carpeta de corrida."""
        for funcion in (O.main, O.comprobar):
            with self.subTest(funcion=funcion.__name__):
                with contextlib.ExitStack() as pila:
                    for p in parches:
                        pila.enter_context(p())
                    codigo, out, err = _orq(funcion, self.raiz)
                self.assertEqual(codigo, 1, out + err)
                self.assertEqual(err, 'ERROR [%s]: %s\n' % (motivo, mensaje))
                self.assertEqual(_corridas(self.raiz), [])
                self.assertFalse(os.path.exists(self.prueba))


def _open_que_falla(modo_que_falla, exc=PermissionError):
    """open de motor.previa que falla con exc al abrir el archivo de prueba en ese modo; lo demás, el open real."""
    def abrir(ruta, modo='r', *a, **k):
        if os.path.basename(ruta) == P.PRUEBA and modo == modo_que_falla:
            raise exc('simulado')
        return builtins.open(ruta, modo, *a, **k)
    return lambda: mock.patch('motor.previa.open', side_effect=abrir, create=True)


class TestE_Escritura(_Arbol):
    """(e) Escritura imposible (simulada): código 1 y su texto; el archivo de prueba se borra siempre."""

    def test_e_no_se_puede_escribir(self):
        self.assert_error(P.SIN_ESCRITURA % (self.salida, 'PermissionError'), [_open_que_falla('wb')])

    def test_e_relectura_falla_y_se_borra(self):
        self.assert_error(P.SIN_ESCRITURA % (self.salida, 'OSError'), [_open_que_falla('rb', OSError)])

    def test_e_relectura_distinta_y_se_borra(self):
        def abrir(ruta, modo='r', *a, **k):
            if os.path.basename(ruta) == P.PRUEBA and modo == 'rb':
                self.assertTrue(os.path.isfile(ruta))         # se escribió
                return io.BytesIO(b'otra cosa')
            return builtins.open(ruta, modo, *a, **k)
        self.assert_error(P.SIN_ESCRITURA % (self.salida, 'OSError'),
                          [lambda: mock.patch('motor.previa.open', side_effect=abrir, create=True)])

    def test_e_sin_falla_no_queda_nada(self):
        P.escritura(self.salida)
        self.assertEqual(os.listdir(self.salida), [])


class TestF_Espacio(_Arbol):
    """(f) Espacio insuficiente (simulado): código 1 con las dos cifras; se necesita máx(200 MB, 4 × entrada/)."""

    def test_f_minimo_200(self):
        parche = lambda: mock.patch('motor.previa.shutil.disk_usage', return_value=Uso(10 ** 12, 0, 150 * MB))  # noqa
        self.assert_error(P.SIN_ESPACIO % (P.unidad(self.salida), 150, 200), [parche], 'PRE-03')

    def test_f_cuatro_veces_la_entrada(self):
        for libre, falla in ((220, True), (240, False)):
            with self.subTest(libre=libre), \
                    mock.patch('motor.previa.shutil.disk_usage', return_value=Uso(10 ** 12, 0, libre * MB)):
                if falla:
                    with self.assertRaises(P.ErrorConfig) as cm:
                        P.espacio(self.salida, 60 * MB)
                    self.assertEqual(str(cm.exception), 'Espacio libre insuficiente en %s: hay 220 MB y se '
                                     'necesitan 240 MB.' % P.unidad(self.salida))
                else:
                    self.assertEqual(P.espacio(self.salida, 60 * MB), 240)

    def test_f_tamano_de_entrada(self):
        _escribir(os.path.join(self.raiz, 'entrada', 'sub', 'b.txt'), 'x' * 1000)
        self.assertEqual(P.tamano(os.path.join(self.raiz, 'entrada')), len(P.CAPTURA) + 1000)
        self.assertEqual(P.tamano(None), 0)


class TestG_Orden(unittest.TestCase):
    """(g) procesar.py ejecuta 1 a 4 (copia, escritura, espacio, línea) antes de crear salida/<fecha_hora>/."""

    def test_g_orden(self):
        raiz = tempfile.mkdtemp(prefix='previa_orden_')
        self.addCleanup(shutil.rmtree, raiz, True)
        _con_captura(raiz)
        _escribir(os.path.join(raiz, 'procesar.py'), 'x')
        _escribir(os.path.join(raiz, P.SUMAS), '%s  procesar.py\r\n' % hashlib.sha256(b'x').hexdigest())
        orden = []

        def espiar(nombre, original):
            def f(*a):
                orden.append((nombre, _corridas(raiz)))
                return original(*a)
            return mock.patch('motor.previa.' + nombre, side_effect=f)
        with espiar('copia_integra', P.copia_integra), espiar('escritura', P.escritura), \
                espiar('espacio', P.espacio):
            codigo, out, err = _orq(O.main, raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertEqual(orden, [('copia_integra', []), ('escritura', []), ('espacio', [])])
        lineas = out.splitlines()
        i = [n for n, ln in enumerate(lineas) if LINEA.match(ln)]
        self.assertEqual(len(i), 1, out)
        self.assertEqual(LINEA.match(lineas[i[0]]).group(1), '1 archivos')
        self.assertTrue(lineas[i[0] - 1].startswith('Configuración: '))
        self.assertTrue(lineas[i[0] + 1].startswith('netcap_parser '))   # después, la corrida
        self.assertEqual(len(_corridas(raiz)), 1)


class TestH_Entrega(unittest.TestCase):
    """(h) La entrega y su SHA256SUMS.txt traen comprobar.py y sus lanzadores."""

    def test_h_entrega(self):
        tmp = tempfile.mkdtemp(prefix='previa_entrega_')
        self.addCleanup(shutil.rmtree, tmp, True)
        zpath, _, rels = E.armar(tmp)
        base = 'ConfigParser_v%s/' % E.version()
        with zipfile.ZipFile(zpath) as zf:
            sums = zf.read(base + 'SHA256SUMS.txt').decode('ascii')
            for nombre, modo in (('comprobar.py', 0o100644), ('comprobar.cmd', 0o100644), ('comprobar.sh', 0o100755)):
                with self.subTest(nombre=nombre):
                    self.assertIn(nombre, rels)
                    zi = zf.getinfo(base + nombre)
                    self.assertEqual(zi.external_attr >> 16, modo)
                    data = zf.read(zi)
                    with open(os.path.join(RAIZ, nombre), 'rb') as fh:
                        self.assertEqual(data, fh.read())
                    self.assertIn('%s  %s\r\n' % (hashlib.sha256(data).hexdigest(), nombre), sums)

    def test_h_lanzadores(self):
        """Los de comprobar son los de procesar con otro guion: no repiten la búsqueda de Python."""
        def leer(nombre):
            with open(os.path.join(RAIZ, nombre), 'rb') as fh:
                return fh.read()
        cmd, sh = leer('comprobar.cmd'), leer('comprobar.sh')
        self.assertEqual(cmd.count(b'\n'), cmd.count(b'\r\n'))
        texto = cmd.decode('ascii')
        self.assertEqual(texto.split('\r\n')[0], '@echo off')
        self.assertEqual(texto.rstrip().splitlines()[-1], '"%~dp0procesar.cmd" comprobar')   # sin call
        self.assertNotIn('python.exe', texto)
        self.assertNotIn('CONFIGPARSER_PYTHON', texto)
        self.assertNotIn(b'\r', sh)
        texto = sh.decode('ascii')
        self.assertTrue(texto.startswith('#!/bin/sh\n'))
        self.assertEqual(texto.rstrip().splitlines()[-1], 'exec sh "$(dirname "$0")/procesar.sh" comprobar')
        self.assertNotIn('python3', texto)
        self.assertIn('if /i "%~1"=="comprobar" set "CP_GUION=comprobar.py"', leer('procesar.cmd').decode('ascii'))

    def test_h_modulos_del_producto(self):
        """previa.py importa solo hashlib, os, shutil y datetime (y de motor); comprobar.py, solo os, sys y motor."""
        for nombre, permitidos in (('motor/previa.py', {'hashlib', 'os', 'shutil', 'datetime'}),
                                   ('comprobar.py', {'os', 'sys', 'motor'})):
            with open(os.path.join(RAIZ, *nombre.split('/')), encoding='utf-8') as fh:
                arbol = ast.parse(fh.read())
            usados = set()
            for nodo in ast.walk(arbol):
                if isinstance(nodo, ast.Import):
                    usados.update(a.name.split('.')[0] for a in nodo.names)
                elif isinstance(nodo, ast.ImportFrom) and not nodo.level:
                    usados.add(nodo.module.split('.')[0])
            with self.subTest(nombre=nombre):
                self.assertLessEqual(usados, permitidos)


class TestI_ConfigInvalida(unittest.TestCase):
    """(i) Con una config/ inválida, comprobar da el mismo error que procesar (y no crea nada en salida/)."""

    def test_i_mismo_error(self):
        for ini, motivo in (('[general]\nclave_rara = 1\n', 'CFG-03'),
                            ('[general]\nseudonimizar = tal vez\n', 'CFG-04'),
                            ('[otra]\n', 'CFG-02'), ('sin sección', 'CFG-01')):
            with self.subTest(ini=ini):
                raiz = tempfile.mkdtemp(prefix='previa_config_')
                self.addCleanup(shutil.rmtree, raiz, True)
                _con_captura(raiz)
                _escribir(os.path.join(raiz, 'config', 'opciones.ini'), ini)
                errores = []
                for funcion in (O.main, O.comprobar):
                    codigo, out, err = _orq(funcion, raiz)
                    self.assertEqual(codigo, 1, out + err)
                    self.assertTrue(err.startswith('ERROR [%s]: config/opciones.ini' % motivo), err)
                    errores.append(err)
                self.assertEqual(errores[0], errores[1])
                self.assertFalse(os.path.exists(os.path.join(raiz, 'salida')))


if __name__ == '__main__':
    unittest.main()
