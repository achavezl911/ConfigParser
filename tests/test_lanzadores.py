# -*- coding: utf-8 -*-
"""Lanzadores process.cmd y process.sh (1.6.0, D43): criterios (a) a (g).

(a), (b) y (g) corren en cualquier sistema (leen los archivos, arman la entrega o llaman al orquestador). Las que
ejecutan process.cmd solo corren en Windows y las que ejecutan process.sh solo en POSIX; el CI corre ambas. (h), la
elección python\\ / python38\\ según la versión de Windows, la comprueba el arquitecto en el ensayo; TestCmd comprueba
que, si python\\python.exe no corre, se usa python38\\ antes que el Python del sistema.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import contextlib
import glob
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
for _p in (RAIZ, os.path.join(RAIZ, 'tools')):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import armar_entrega as E  # noqa: E402
from motor import orquestador as O  # noqa: E402
from motor import previa as P  # noqa: E402

MENSAJE = 'Python 3.8 or later was not found. Use the full kit (python folder) or set CONFIGPARSER_PYTHON.'
AVISO_PY = "Warning: CONFIGPARSER_PYTHON does not point to Python 3.8 or later; using the kit's Python."   # W-17
MUESTRA = os.path.join(HERE, 'netcap', 'samples', 'inputs', '01_ftd_lab-ftd-01.txt')
CARPETA = 'con espacios (ñ) & co'
VERSION_PY = sys.version.split()[0]
PRODUCTO = ('process.py', 'process.cmd', 'process.sh')


def _leer(nombre):
    with open(os.path.join(RAIZ, nombre), 'rb') as fh:
        return fh.read()


def _producto(tmp):
    """Copia el producto (lanzadores, process.py y motor/) a tmp/<CARPETA> y devuelve esa carpeta."""
    destino = os.path.join(tmp, CARPETA)
    shutil.copytree(os.path.join(RAIZ, 'motor'), os.path.join(destino, 'motor'),
                    ignore=shutil.ignore_patterns('__pycache__'))
    for nombre in PRODUCTO:
        shutil.copy2(os.path.join(RAIZ, nombre), destino)
    return destino


def _python_instalado():
    """Ejecutable de un Python instalado (no de un venv ni bajo WindowsApps) con python.exe en su carpeta, o None."""
    def en_venv(exe):
        d = os.path.dirname(exe)
        return any(os.path.isfile(os.path.join(x, 'pyvenv.cfg')) for x in (d, os.path.dirname(d)))

    def en_windowsapps(exe):   # Tienda de Microsoft: alias de ejecución que no corre desde una unión
        return 'windowsapps' in (p.lower() for p in re.split(r'[\\/]', exe))
    for exe in (sys.executable, getattr(sys, '_base_executable', None)):
        if (exe and os.path.isfile(os.path.join(os.path.dirname(exe), 'python.exe'))
                and not en_venv(exe) and not en_windowsapps(exe)):
            return os.path.abspath(exe)
    return None


def _correr(args, cwd, env, timeout=300):
    r = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=timeout)
    return r.returncode, r.stdout.decode('utf-8', 'replace')


def _icacls(ruta, *args):
    """Corre icacls sobre ruta; (código, salida), o (None, motivo) si no pudo correr o no terminó en 30 s."""
    icacls = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'icacls.exe')
    try:
        return _correr([icacls, ruta] + list(args), os.path.dirname(ruta), dict(os.environ), timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)


class _ConCarpeta(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='lanzadores_')
        self.carpeta = _producto(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def con_muestra(self):
        os.makedirs(os.path.join(self.carpeta, 'input'), exist_ok=True)
        shutil.copy(MUESTRA, os.path.join(self.carpeta, 'input'))

    def paquetes(self):
        return glob.glob(os.path.join(glob.escape(self.carpeta), 'output', '*', 'export.zip'))


class TestA_Archivos(unittest.TestCase):
    """(a) .cmd: solo ASCII y CRLF; .sh: LF y #!/bin/sh; ninguno trae rutas absolutas."""

    def test_a_cmd_ascii_crlf(self):
        data = _leer('process.cmd')
        texto = data.decode('ascii')
        self.assertTrue(data.endswith(b'\r\n'))
        self.assertEqual(data.count(b'\n'), data.count(b'\r\n'))
        self.assertEqual(data.count(b'\r'), data.count(b'\r\n'))
        self.assertEqual(texto.split('\r\n')[0], '@echo off')
        self.assertIn('setlocal EnableExtensions DisableDelayedExpansion', texto)
        self.assertNotIn('enabledelayedexpansion', texto.lower())   # una ruta puede traer '!'
        self.assertIn('set "CP_DIR=%~dp0"', texto)
        self.assertIn('exit /b %errorlevel%', texto)
        self.assertIn(MENSAJE, texto)

    def test_a_sh_lf_y_shebang(self):
        data = _leer('process.sh')
        texto = data.decode('ascii')
        self.assertNotIn(b'\r', data)
        self.assertTrue(data.startswith(b'#!/bin/sh\n'))
        self.assertTrue(data.endswith(b'\n'))
        self.assertIn('aqui=$(dirname "$0")', texto)
        self.assertIn('guion=process.py\n', texto)
        self.assertIn('exec "$py" "$aqui/$guion"', texto)   # D44: con el argumento comprobar, check.py
        self.assertIn(MENSAJE, texto)

    def test_a_pausa_en_ingles(self):
        """EN-D: «pause» escribe su texto en el idioma de Windows; los .cmd escriben el suyo y usan «pause >nul»."""
        for rel in (('process.cmd',), ('diagnose.cmd',), ('parche', 'APPLY_PATCH.cmd')):
            lineas = _leer(os.path.join(*rel)).decode('ascii').split('\r\n')
            pausas = [i for i, ln in enumerate(lineas) if ln.strip().lower().startswith('pause')]
            with self.subTest(lanzador='/'.join(rel)):
                self.assertTrue(pausas)
                for i in pausas:
                    self.assertEqual((lineas[i - 1], lineas[i]),
                                     ('echo Press any key to close this window.', 'pause >nul'))
        for rel in (('process.sh',), ('diagnose.sh',), ('parche', 'apply_patch.sh')):
            self.assertIn("printf 'Press Enter to close...'", _leer(os.path.join(*rel)).decode('ascii'))

    def test_a_sin_rutas_absolutas(self):
        cmd = _leer('process.cmd').decode('ascii')
        self.assertIsNone(re.search(r'[A-Za-z]:[\\/]|\\\\', cmd))
        sh = _leer('process.sh').decode('ascii').split('\n', 1)[1].replace('>/dev/null', '>')
        self.assertIsNone(re.search(r'(^|[\s"\'=(<>|;:])/', sh, re.M))


    def test_a_sin_guion_pre01_y_aviso(self):
        """W-03 y W-17: el texto de PRE-01 de los lanzadores es el de motor/previa.py con el nombre del guion; la
        comprobación va antes de buscar Python; la pausa de siempre y código 1 (en .sh sin pausa). EN-M: el de los
        lanzadores del diagnóstico no manda a correr el diagnóstico (falta justo diagnose.py)."""
        self.assertNotIn('diagnose', P.COPIA_DANADA_DIAG)
        self.assertTrue(P.COPIA_DANADA_DIAG.endswith(
            ' Follow the field guide, section "Reinstall without losing data".'))
        for rel in ('process.cmd', 'diagnose.cmd'):
            with self.subTest(lanzador=rel):
                lineas = _leer(rel).decode('ascii').split('\r\n')
                i = lineas.index('if not exist "%CP_DIR%%CP_GUION%" goto sin_guion')
                self.assertLess(i, lineas.index('if not defined CONFIGPARSER_PYTHON goto kit'))
                j = lineas.index(':sin_guion')
                texto = P.COPIA_DANADA_DIAG if rel == 'diagnose.cmd' else P.COPIA_DANADA   # EN-M
                self.assertEqual(lineas[j + 2:j + 6], [
                    '>&2 echo ERROR [PRE-01]: ' + texto % '%CP_GUION%',
                    'echo Press any key to close this window.', 'pause >nul', 'exit /b 1'])
                k = lineas.index('if not defined CONFIGPARSER_PYTHON goto kit')
                self.assertEqual(lineas[k + 4], 'echo ' + AVISO_PY)
        self.assertNotIn('CP_GUION', _leer('check.cmd').decode('ascii'))   # pasa por process.cmd
        self.assertIn('"%~dp0process.cmd" check', _leer('check.cmd').decode('ascii'))
        for rel in ('process.sh', 'diagnose.sh'):
            with self.subTest(lanzador=rel):
                texto = _leer(rel).decode('ascii')
                danada = P.COPIA_DANADA_DIAG if rel == 'diagnose.sh' else P.COPIA_DANADA   # EN-M
                self.assertIn("    printf 'ERROR [PRE-01]: %s\\n' \"$guion\" >&2\n    exit 1\n" % danada, texto)
                self.assertLess(texto.index('if [ ! -f "$aqui/$guion" ]'), texto.index('CONFIGPARSER_PYTHON:-'))
                self.assertIn('    echo "%s"\n' % AVISO_PY, texto)
        self.assertIn('exec sh "$(dirname "$0")/process.sh" check', _leer('check.sh').decode('ascii'))

class TestB_Entrega(unittest.TestCase):
    """(b) La entrega incluye los dos lanzadores tal cual; el .sh con modo 755 (zip de sistema Unix)."""

    def test_b_lanzadores_en_el_zip(self):
        tmp = tempfile.mkdtemp(prefix='entrega_')
        self.addCleanup(shutil.rmtree, tmp, True)
        zpath, _, rels = E.armar(tmp)
        self.assertIn('process.cmd', rels)
        self.assertIn('process.sh', rels)
        base = 'ConfigParser_v%s/' % E.version()
        with zipfile.ZipFile(zpath) as zf:
            for nombre, modo in (('process.sh', 0o100755), ('process.cmd', 0o100644), ('process.py', 0o100644)):
                zi = zf.getinfo(base + nombre)
                self.assertEqual((zi.external_attr >> 16, zi.create_system), (modo, 3), nombre)
                self.assertEqual(zf.read(zi), _leer(nombre), nombre)
            sums = zf.read(base + 'SHA256SUMS.txt').decode('ascii')
        self.assertIn('  process.cmd\r\n', sums)
        self.assertIn('  process.sh\r\n', sums)


@unittest.skipUnless(os.name == 'nt', 'process.cmd solo corre en Windows')
class TestCmd(_ConCarpeta):
    """(c) y (e) con process.cmd en una carpeta con espacios, ñ, & y paréntesis."""

    def cmd(self, env, timeout=300):
        ruta = os.path.join(self.carpeta, 'process.cmd')
        return _correr('cmd.exe /d /s /c ""%s""' % ruta, self.tmp, env, timeout)   # /s: conserva comillas internas

    def test_c_uno_sin_entradas_y_cero_con_muestra(self):
        env = dict(os.environ, CONFIGPARSER_PYTHON=sys.executable)
        codigo, salida = self.cmd(env)
        self.assertEqual(codigo, 1, salida)
        self.assertIn('Python %s (' % VERSION_PY, salida)   # (g)
        self.con_muestra()
        codigo, salida = self.cmd(env)
        self.assertEqual(codigo, 0, salida)
        self.assertEqual(len(self.paquetes()), 1)

    def test_codigo_2_a_la_vista(self):
        """1.8.0 (COR-16): process.cmd y CONTINUE.cmd (que al terminar corre check.py) muestran los avisos y el error interno."""
        env = dict(os.environ, CONFIGPARSER_PYTHON=sys.executable)
        with open(os.path.join(self.carpeta, 'motor', 'netcap', 'pipeline.py'), 'a', encoding='utf-8') as fh:
            fh.write('\n\ndef finalize_device(run, dev):\n    raise ValueError("cita-la-captura")\n')
        self.con_muestra()
        shutil.copy2(os.path.join(RAIZ, 'check.py'), self.carpeta)
        historial = os.path.join(self.carpeta, 'patch_history', '9.9.9')
        os.makedirs(os.path.join(historial, 'applier'))
        shutil.copy2(os.path.join(RAIZ, 'parche', 'APPLY_PATCH.cmd'), os.path.join(historial, 'CONTINUE.cmd'))
        with open(os.path.join(historial, 'applier', 'aplicar.py'), 'w', encoding='ascii') as fh:
            fh.write('print("applied")\n')   # el parche ya terminó: solo interesa lo que corre después
        for ruta in ('process.cmd', os.path.join('patch_history', '9.9.9', 'CONTINUE.cmd')):
            with self.subTest(ruta):
                codigo, salida = _correr('cmd.exe /d /s /c ""%s""' % os.path.join(self.carpeta, ruta), self.tmp, env)
                self.assertEqual(codigo, 2, salida)
                self.assertRegex(salida, r'(?m)^Internal errors: [1-9][0-9]* \([^()]+\)\. See "Internal errors" in '
                                         r'export/reports/summary\.md\r?\nWarnings: [1-9][0-9]*\. Look for WARNING in '
                                         r'local_only/run\.log\r?\nPackage: ')
                self.assertNotIn('cita-la-captura', salida)

    def test_e_sin_python(self):
        env = dict(os.environ, CONFIGPARSER_PYTHON=os.path.join(self.tmp, 'no existe', 'python.exe'),
                   PATH=os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32'))
        codigo, salida = self.cmd(env)
        self.assertEqual(codigo, 1, salida)
        self.assertIn(MENSAJE, salida)
        self.assertIn(AVISO_PY, salida)   # W-17
        self.assertFalse(os.path.exists(os.path.join(self.carpeta, 'input')))   # el producto no corrió

    def test_sin_guion(self):
        """W-03: sin process.py, PRE-01 con su nombre, código 1 (no el 2 de Python) y el producto no corre."""
        os.remove(os.path.join(self.carpeta, 'process.py'))
        codigo, salida = self.cmd(dict(os.environ, CONFIGPARSER_PYTHON=sys.executable))
        self.assertEqual(codigo, 1, salida)
        self.assertEqual(salida.splitlines()[0], 'ERROR [PRE-01]: ' + P.COPIA_DANADA % 'process.py')
        self.assertFalse(os.path.exists(os.path.join(self.carpeta, 'input')))

    def test_kit_python_que_no_corre_pasa_a_python38(self):
        """python\\python.exe bloqueado (ejecución denegada): se usa python38\\ aunque no haya Python en PATH."""
        base = _python_instalado()
        if base is None:
            self.skipTest('no hay un Python instalado fuera de un venv y de WindowsApps')
        sistema = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')
        bloqueado = os.path.join(self.carpeta, 'python', 'python.exe')
        os.makedirs(os.path.dirname(bloqueado))
        shutil.copyfile(os.path.join(sistema, 'where.exe'), bloqueado)   # ejecutable real que no es Python
        try:
            codigo, salida = _icacls(bloqueado, '/deny', '*S-1-1-0:(X)')   # Todos: sin ejecución
            if codigo != 0:
                self.skipTest('icacls no pudo negar la ejecución de python\\python.exe: %s' % salida.strip())
            motivo = None
            try:
                if _correr([bloqueado, '-c', 'import sys'], self.tmp, dict(os.environ), timeout=30)[0] == 0:
                    motivo = 'terminó con código 0'
            except OSError:   # PermissionError (acceso denegado): lo esperado
                pass
            except subprocess.TimeoutExpired:
                motivo = 'no terminó en 30 s'
            if motivo:
                self.skipTest('python\\python.exe con la ejecución denegada no falla: %s' % motivo)
            self._con_python38(base)
        finally:
            _icacls(bloqueado, '/reset')   # quita la regla antes de que tearDown borre la carpeta

    def _con_python38(self, base):
        union = os.path.join(self.carpeta, 'python38')   # unión a la carpeta real: python.exe halla sus DLL
        codigo, salida = _correr(['cmd', '/d', '/c', 'mklink', '/J', union, os.path.dirname(base)], self.tmp,
                                 dict(os.environ))
        self.assertEqual(codigo, 0, salida)
        try:
            try:
                prueba, _ = _correr([os.path.join(union, 'python.exe'), '-c', 'import sys'], self.tmp,
                                    dict(os.environ))
            except OSError:
                prueba = None
            if prueba != 0:
                self.skipTest('el Python de la prueba no corre desde una unión de directorio '
                              '(p. ej. el de la Tienda de Microsoft)')
            self.con_muestra()
            env = dict(os.environ, PATH=os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32'))
            env.pop('CONFIGPARSER_PYTHON', None)
            try:
                codigo, salida = self.cmd(env, timeout=120)
            except subprocess.TimeoutExpired:
                codigo = None
            if codigo is None:   # fuera del except: falla clara, sin la traza de TimeoutExpired
                self.fail('el lanzador no terminó en 120 s')
            self.assertEqual(codigo, 0, salida)
            linea = [x for x in salida.splitlines() if x.startswith('Python ')]
            self.assertEqual(len(linea), 1, salida)
            self.assertIn('\\python38\\python.exe)', linea[0])
            self.assertEqual(len(self.paquetes()), 1)
        finally:
            os.rmdir(union)   # quita solo la unión; shutil.rmtree entraría en la carpeta real


@unittest.skipUnless(os.name == 'posix', 'process.sh solo corre en POSIX')
class TestSh(_ConCarpeta):
    """(d), (e) y (f) con process.sh en una carpeta con espacios, ñ, & y paréntesis."""

    def setUp(self):
        super().setUp()
        self.sh = shutil.which('sh')
        self.ruta = os.path.join(self.carpeta, 'process.sh')
        self.registro = os.path.join(self.tmp, 'falso.log')

    def bin(self, nombre, python=False):
        """Carpeta para PATH con dirname y, si se pide, un `python` que es el intérprete de la prueba."""
        d = os.path.join(self.tmp, nombre)
        os.makedirs(d)
        os.symlink(shutil.which('dirname'), os.path.join(d, 'dirname'))
        if python:
            os.symlink(sys.executable, os.path.join(d, 'python'))
        return d

    def python3_falso(self):
        """python3 que dice ser 3.7: sale con 1 ante la comprobación de versión y anota cada llamada."""
        d = os.path.join(self.tmp, 'falso')
        os.makedirs(d)
        p = os.path.join(d, 'python3')
        with open(p, 'w', encoding='ascii', newline='\n') as fh:
            fh.write("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\ncase \"$1\" in\n"
                     "    --version|-V) echo 'Python 3.7.17' ;;\n    -c) exit 1 ;;\n    *) exit 3 ;;\nesac\n"
                     % self.registro)
        os.chmod(p, 0o755)
        return d

    def llamadas(self):
        if not os.path.isfile(self.registro):
            return []
        with open(self.registro, encoding='ascii') as fh:
            return fh.read().splitlines()

    def test_d_uno_sin_entradas_y_cero_con_muestra(self):
        env = dict(os.environ, CONFIGPARSER_PYTHON=sys.executable)
        codigo, salida = _correr([self.sh, self.ruta], self.tmp, env)   # desde otra carpeta
        self.assertEqual(codigo, 1, salida)
        self.assertIn('Python %s (%s)' % (VERSION_PY, sys.executable), salida)   # (g)
        self.con_muestra()
        codigo, salida = _correr(['./process.sh'], self.carpeta, env)   # el modo 755 y #!/bin/sh
        self.assertEqual(codigo, 0, salida)
        self.assertEqual(len(self.paquetes()), 1)

    def test_e_sin_python(self):
        env = dict(os.environ, PATH=self.bin('bin'),
                   CONFIGPARSER_PYTHON=os.path.join(self.tmp, 'no existe', 'python3'))
        codigo, salida = _correr([self.sh, self.ruta], self.tmp, env)
        self.assertEqual(codigo, 1, salida)
        self.assertEqual(salida.strip().splitlines(), [AVISO_PY, MENSAJE])   # W-17: la variable no sirve
        self.assertFalse(os.path.exists(os.path.join(self.carpeta, 'input')))   # el producto no corrió
        # W-17: con un Python válido detrás, el aviso y el producto corre igual que hoy
        env['PATH'] = self.bin('bin2', python=True)
        codigo, salida = _correr([self.sh, self.ruta], self.tmp, env)
        self.assertEqual(codigo, 1, salida)   # input/ vacía
        self.assertEqual(salida.splitlines()[0], AVISO_PY)
        self.assertIn('Python %s (' % VERSION_PY, salida)

    def test_sin_guion(self):
        """W-03: sin el guion, PRE-01 con su nombre y código 1 (no el 2 de Python), sin pausa; diagnose.sh igual."""
        env = dict(os.environ, CONFIGPARSER_PYTHON=sys.executable)
        shutil.copy2(os.path.join(RAIZ, 'diagnose.sh'), self.carpeta)
        for args, guion in (([self.ruta, 'check'], 'check.py'), ([self.ruta], 'process.py'),
                            ([os.path.join(self.carpeta, 'diagnose.sh')], 'diagnose.py')):
            with self.subTest(guion=guion):
                if os.path.exists(os.path.join(self.carpeta, guion)):
                    os.remove(os.path.join(self.carpeta, guion))
                codigo, salida = _correr([self.sh] + args, self.tmp, env)
                danada = P.COPIA_DANADA_DIAG if guion == 'diagnose.py' else P.COPIA_DANADA   # EN-M
                self.assertEqual((codigo, salida), (1, 'ERROR [PRE-01]: %s\n' % (danada % guion)))
        self.assertFalse(os.path.exists(os.path.join(self.carpeta, 'input')))

    def test_f_python3_de_37_se_descarta(self):
        falso = self.python3_falso()
        env = dict(os.environ, PATH=os.pathsep.join([falso, self.bin('bin')]))
        env.pop('CONFIGPARSER_PYTHON', None)
        codigo, salida = _correr([self.sh, self.ruta], self.tmp, env)
        self.assertEqual(codigo, 1, salida)
        self.assertEqual(salida.strip(), MENSAJE)
        self.assertEqual([c.split()[0] for c in self.llamadas()], ['-c'])   # se probó y no corrió process.py
        # con un `python` válido detrás, el producto corre con ese y no con el falso
        env['PATH'] = os.pathsep.join([falso, self.bin('bin2', python=True)])
        codigo, salida = _correr([self.sh, self.ruta], self.tmp, env)
        self.assertEqual(codigo, 1, salida)   # input/ vacía
        self.assertIn('Python %s (' % VERSION_PY, salida)
        self.assertEqual([c.split()[0] for c in self.llamadas()], ['-c', '-c'])
        self.assertTrue(os.path.isdir(os.path.join(self.carpeta, 'input')))


class TestG_Cabecera(unittest.TestCase):
    """(g) La cabecera muestra «Python <versión> (<ruta del ejecutable>)»; Python viejo remite al kit."""

    def test_g_cabecera(self):
        tmp = tempfile.mkdtemp(prefix='cabecera_')
        self.addCleanup(shutil.rmtree, tmp, True)
        os.makedirs(os.path.join(tmp, 'input'))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            codigo = O.main(tmp)
        self.assertEqual(codigo, 1)
        lineas = out.getvalue().splitlines()
        self.assertTrue(lineas[0].startswith('ConfigParser '))
        self.assertEqual(lineas[1], 'Python %s (%s)' % (VERSION_PY, sys.executable))

    def test_g_python_viejo_remite_al_kit(self):
        texto = _leer('process.py').decode('utf-8')
        self.assertNotIn('python.org', texto)
        self.assertIn('Run process.cmd from the full kit', texto)
        self.assertIn('CONFIGPARSER_PYTHON', texto)


if __name__ == '__main__':
    unittest.main()
