# -*- coding: utf-8 -*-
"""1.6.0 (D42): tools/ci_local.py y .github/workflows/ci.yml.

(a) ci_local devuelve 0 en el árbol limpio. Los pasos 2 a 6 corren de verdad; el paso 1 (la suite) no se puede
    correr desde dentro de la suite sin recursión: se comprueba su comando aparte, y la corrida completa es la de
    `python tools/ci_local.py` al cerrar cada micro cambio y la de cada celda de CI. El paso 7 (161-F) corre
    tests/test_parche_invariante.py, que la suite ya corre: aquí se comprueba que detecta la falla y la omisión.
(b) Devuelve distinto de 0 si un paso falla (cada paso simulado) y el resumen dice cuál.
(c) Prueba estática del flujo, leído como texto (la biblioteca estándar no trae analizador de YAML).

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if os.path.join(RAIZ, 'tools') not in sys.path:
    sys.path.insert(0, os.path.join(RAIZ, 'tools'))

import ci_local as ci  # noqa: E402

PASOS = ('suite', 'selftest', 'entrega', 'comprobar', 'procesar', 'cifrado', 'parche')
FLUJO = os.path.join(RAIZ, '.github', 'workflows', 'ci.yml')


def _main():
    """Corre ci.main() con la consola capturada; devuelve (código, texto)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        codigo = ci.main()
    return codigo, out.getvalue()


def _resumen(texto):
    """{paso: 'OK'|'FALLA'} a partir de las líneas del resumen final."""
    cola = texto.split('Resumen (Python', 1)[1]
    res = {}
    for ln in cola.splitlines():
        ln = ln.strip()
        for p in PASOS:
            if ln.startswith(p + ': '):
                res[p] = ln[len(p) + 2:].split(' ', 1)[0]
    return res


class _Hecho(object):
    """Resultado falso de subprocess.run."""
    def __init__(self, returncode, stdout=b''):
        self.returncode, self.stdout = returncode, stdout


class TestA(unittest.TestCase):
    def test_a_cero_en_el_arbol_limpio(self):
        creadas = []
        original = tempfile.mkdtemp

        def registrar(*a, **k):
            p = original(*a, **k)
            creadas.append(p)
            return p

        with mock.patch.object(ci, 'paso_suite', return_value=(True, 'la suite es la que está corriendo')), \
                mock.patch.object(ci, 'paso_parche', return_value=(True, 'lo corre la suite')), \
                mock.patch.object(ci.tempfile, 'mkdtemp', side_effect=registrar):
            codigo, texto = _main()
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(_resumen(texto), dict.fromkeys(PASOS, 'OK'))
        self.assertIn('608 aserciones, 608 PASS, 0 FAIL', texto)
        self.assertIn('«%s»' % ci.RUTA_RARA, texto)
        self.assertIn(' ', ci.RUTA_RARA)
        self.assertTrue({'ñ', 'á'} <= set(ci.RUTA_RARA))
        self.assertIn('READY', texto.split('comprobar: OK', 1)[1].splitlines()[0])   # D44
        self.assertEqual(len(creadas), 4)                       # entrega, comprobar, procesar y cifrado
        self.assertIn('age-encryption.org/v1', texto.split('cifrado: OK', 1)[1].splitlines()[0])   # D45
        self.assertEqual([p for p in creadas if os.path.exists(p)], [])   # se borran al terminar

    def test_a_paso_suite_comando(self):
        for rc, bien in ((0, True), (1, False)):
            salida = ('Ran 3 tests in 0.1s\n\n%s\n' % ('OK' if rc == 0 else 'FAILED (failures=1)')).encode()
            with mock.patch.object(ci.subprocess, 'run', return_value=_Hecho(rc, salida)) as run, \
                    contextlib.redirect_stdout(io.StringIO()):
                r = ci.paso_suite()
            self.assertEqual(r[0], bien)
            self.assertIn('Ran 3 tests', r[1])
            args, kw = run.call_args
            self.assertEqual(args[0], [sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-t', '.'])
            self.assertEqual(kw['cwd'], ci.RAIZ)

    def test_a_todo_con_sys_executable(self):
        with mock.patch.object(ci.subprocess, 'run', return_value=_Hecho(1)) as run:
            codigo, texto = _main()
        self.assertEqual(codigo, 1)
        cmds = [c[0][0] for c in run.call_args_list]
        self.assertTrue(cmds)
        self.assertEqual({c[0] for c in cmds}, {sys.executable})
        hechos = ' '.join(' '.join(c[1:]) for c in cmds)
        for parte in ('unittest', 'netcap_parser.py', 'armar_entrega.py'):
            self.assertIn(parte, hechos)


class TestB(unittest.TestCase):
    def _con(self, fallas, efectos=None):
        """Parchea los seis pasos (OK salvo los de fallas; efectos: paso -> excepción) y corre main()."""
        parches = {p: mock.Mock(return_value=(p not in fallas, 'simulado ' + p)) for p in PASOS}
        for p, exc in (efectos or {}).items():
            parches[p].side_effect = exc
        with contextlib.ExitStack() as pila:
            for p, m in parches.items():
                pila.enter_context(mock.patch.object(ci, 'paso_' + p, m))
            codigo, texto = _main()
        for m in parches.values():
            m.assert_called_once_with()          # un paso que falla no impide correr los demás
        return codigo, texto

    def test_b_todos_ok(self):
        codigo, texto = self._con(())
        self.assertEqual(codigo, 0)
        self.assertEqual(_resumen(texto), dict.fromkeys(PASOS, 'OK'))
        self.assertIn('Resultado: OK', texto)

    def test_b_cada_paso_que_falla(self):
        for p in PASOS:
            with self.subTest(paso=p):
                codigo, texto = self._con((p,))
                self.assertNotEqual(codigo, 0)
                esperado = dict.fromkeys(PASOS, 'OK')
                esperado[p] = 'FALLA'
                self.assertEqual(_resumen(texto), esperado)
                self.assertIn('  %s: FALLA (simulado %s)' % (p, p), texto)
                self.assertIn('Resultado: FALLA', texto)

    def test_b_excepcion_y_tiempo_agotado_son_falla(self):
        for p, exc in (('entrega', OSError('x')), ('procesar', subprocess.TimeoutExpired(['x'], 1))):
            with self.subTest(paso=p):
                codigo, texto = self._con((), {p: exc})
                self.assertNotEqual(codigo, 0)
                self.assertEqual(_resumen(texto)[p], 'FALLA')

    def test_b_pasos_detectan_la_falla(self):
        with mock.patch.object(ci.subprocess, 'run', return_value=_Hecho(1, b'FAILED (errors=1)')), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(ci.paso_suite()[0])
            self.assertFalse(ci.paso_selftest()[0])
        self.assertIn('FAILED (errors=1)', out.getvalue())      # la salida del hijo queda en el registro
        with tempfile.TemporaryDirectory() as tmp:
            zips = []
            for n in ('a', 'b'):
                zips.append(os.path.join(tmp, n, 'ConfigParser_v9.zip'))
                os.makedirs(os.path.dirname(zips[-1]))
                with open(zips[-1], 'wb') as fh:
                    fh.write(n.encode())
            with mock.patch.object(ci, 'armar', side_effect=zips):
                bien, detalle = ci.paso_entrega()
            self.assertFalse(bien)
            self.assertIn('no es reproducible', detalle)
            os.makedirs(os.path.join(tmp, 'vacia'))
            with mock.patch.object(ci, 'MUESTRAS', os.path.join(tmp, 'vacia')), \
                    contextlib.redirect_stdout(io.StringIO()):
                bien, detalle = ci.paso_procesar()      # entrada/ vacía: procesar.py da código 1
            self.assertFalse(bien)
            self.assertIn('código 1', detalle)
            real = ci.correr

            def comprobar_falla(args, cwd=ci.RAIZ):   # D44: comprobar.py con código 1 es FALLA
                return (1, 'ERROR: simulado') if args == ['comprobar.py'] else real(args, cwd)
            with mock.patch.object(ci, 'correr', side_effect=comprobar_falla), \
                    contextlib.redirect_stdout(io.StringIO()):
                bien, detalle = ci.paso_comprobar()
            self.assertFalse(bien)
            self.assertIn('código 1; sin «READY»; 0 export.zip', detalle)

            def cifrado_falla(args, cwd=ci.RAIZ):   # D45: procesar.py con código 4 (sin .age) es FALLA
                return (4, 'ERROR: simulado') if args == ['procesar.py'] else real(args, cwd)
            with mock.patch.object(ci, 'correr', side_effect=cifrado_falla), \
                    contextlib.redirect_stdout(io.StringIO()):
                bien, detalle = ci.paso_cifrado()
            self.assertFalse(bien)
            self.assertIn('código 4; 0 export.zip.age; sin la línea «Encryption: export.zip.age»', detalle)
        # 161-F: el paso parche exige EP12 y EP15 «ok», sin omisiones (CONFIGPARSER_CI_LOCAL=1) y código 0
        ep12, ep15 = ('test_ep12_x (tests.test_parche_invariante.T) ... ok',
                      'test_ep15_x (tests.test_parche_invariante.T) ... ok')
        for codigo, salida, bien in ((0, ep12 + '\n' + ep15 + '\nOK', True),
                                     (0, ep12 + '\nOK', False),
                                     (0, "ep12 skipped 'sin la historia de git'\nOK (skipped=2)", False),
                                     (1, ep12 + '\n' + ep15 + '\nFAILED (failures=1)', False)):
            with self.subTest(salida=salida), mock.patch.object(ci, 'correr', return_value=(codigo, salida)) as c, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ci.paso_parche()[0], bien)
            self.assertEqual(c.call_args[0][0], ['-m', 'unittest', '-v', 'tests.test_parche_invariante'])


class TestGuionAislado(unittest.TestCase):
    """D2: con -I (modo aislado) Python no agrega la carpeta del guion a sys.path, como el Python portátil de
    Windows con archivo ._pth; netcap_parser.py como guion debe encontrar su paquete igual."""

    def test_selftest_aislado_desde_otra_carpeta(self):
        with tempfile.TemporaryDirectory(prefix='ci_aislado_') as tmp:
            # -X utf8: en modo aislado Python ignora PYTHONIOENCODING; la consola de Windows no sería UTF-8
            r = subprocess.run([sys.executable, '-I', '-X', 'utf8', os.path.join(RAIZ, 'motor', 'netcap_parser.py'),
                                '--selftest',
                                '--samples', os.path.join(RAIZ, 'tests', 'netcap', 'samples')], cwd=tmp,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=ci.LIMITE_S)
        salida = r.stdout.decode('utf-8', 'replace')
        self.assertEqual(r.returncode, 0, salida[-2000:])
        self.assertIn(' 0 FAIL', ci._ultima(salida, 'Resultado:'))


class TestC(unittest.TestCase):
    def setUp(self):
        with open(FLUJO, encoding='utf-8') as fh:
            self.yml = fh.read()

    def test_c_flujo_estatico(self):
        for texto in ('on: [push, pull_request]', 'permissions:\n  contents: read', 'cancel-in-progress: true',
                      'fail-fast: false', 'ubuntu-', 'windows-', "'3.8'", "'3.x'", 'actions/checkout@',
                      'actions/setup-python@', 'run: python tools/ci_local.py'):
            self.assertIn(texto, self.yml)
        self.assertIn('group: ci-${{ github.ref }}', self.yml)    # concurrencia por rama

    def test_c_sin_secretos_artefactos_ni_cache(self):
        for texto in ('secrets.', 'upload-artifact', 'actions/cache', 'cache:', ': write', 'write-all'):
            self.assertNotIn(texto, self.yml)
        # pasos propios: ci_local.py, age en Linux y los tres del trabajo «kit» (D48; ver tests/test_kit.py)
        self.assertEqual(self.yml.count('run:'), 5)

    def test_c_acciones_fijadas_y_sin_credenciales(self):
        usos = re.findall(r'^\s*- uses: (\S+)', self.yml, re.M)
        self.assertEqual(len(usos), 4)                          # checkout y setup-python en cada trabajo
        for uso in usos:
            self.assertRegex(uso, r'^actions/[a-z-]+@[0-9a-f]{40}$')
        self.assertEqual(self.yml.count('persist-credentials: false'), self.yml.count('actions/checkout@'))
        prueba = self.yml.split('\n  kit:\n', 1)[0]   # 161-F: ci_local necesita la historia (base b714045)
        self.assertIn('fetch-depth: 0', prueba.split('actions/checkout@', 1)[1].split('- uses:', 1)[0])

    def test_c_kit_cifra_y_prueba_python38(self):
        """AUD-13 (N4): el trabajo «kit» pone un destinatario de prueba, exige export.zip.age, lo descifra y repite
        con python38\\ por CONFIGPARSER_PYTHON."""
        kit = self.yml.split('\n  kit:\n', 1)[1]
        for texto in ('age_destinatarios.txt', 'export.zip.age', 'descifrar.py', 'CONFIGPARSER_PYTHON',
                      'tools\\llaves.py" generar', '$env:RUNNER_TEMP', 'Encryption: export.zip.age', 'Get-FileHash',
                      "[Text.Encoding]::ASCII", 'python38\\python.exe', 'Write-Host'):
            self.assertIn(texto, kit)


if __name__ == '__main__':
    unittest.main()
