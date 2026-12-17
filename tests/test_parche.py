# -*- coding: utf-8 -*-
"""Aplicador de parches (1.6.1, 161-E1): catálogo PAR, plantillas del registro, compuerta y lanzadores.

Lo que no necesita la base 1.6.0. Los ensayos EP (con el kit sintético) están en test_parche_ensayos.py.
Ejecutar desde la raíz: python -m unittest tests.test_parche
"""

import ast
import datetime
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import kit_parche as K
import ap_codigos   # noqa: E402  (kit_parche pone parche/aplicador/ en sys.path)
import ap_comun   # noqa: E402
import ap_plantillas   # noqa: E402
import diagnose_templates as DP
from motor import motivos

RAIZ = K.RAIZ
PARCHE = os.path.join(RAIZ, 'parche')
CODIGO_RE = re.compile(r'\b(?:PRE|CFG|COR|PAR)-[0-9]{2}\b')


def _leer(*partes):
    with open(os.path.join(RAIZ, *partes), 'rb') as fh:
        return fh.read()


class TestCatalogo(unittest.TestCase):

    def test_igual_al_de_motivos_y_al_final(self):
        par = tuple(f for f in motivos.CATALOGO if f[0].startswith('PAR-'))
        self.assertEqual(par, ap_codigos.CATALOGO)
        self.assertEqual(motivos.CATALOGO[-len(par):], ap_codigos.CATALOGO)
        self.assertEqual(motivos.PARCHE, tuple(c for c, _ in ap_codigos.CATALOGO))
        self.assertEqual(len(par), 24)

    def test_textos_y_formato(self):
        self.assertEqual(set(ap_codigos.TEXTOS), set(ap_codigos.DESCRIPCION))
        self.assertLessEqual(set(ap_codigos.AVISOS), set(ap_codigos.DESCRIPCION))
        self.assertEqual(ap_codigos.linea('PAR-02', 'x'), 'ERROR [PAR-02]: x')
        self.assertEqual(ap_codigos.linea('PAR-04', 'x'), 'Warning [PAR-04]: x')

    def test_todo_codigo_literal_esta_en_el_catalogo(self):
        catalogo = {c for c, _ in motivos.CATALOGO}
        for base, _, nombres in os.walk(PARCHE):
            for n in nombres:
                if n.endswith(('.py', '.cmd', '.sh')):
                    with open(os.path.join(base, n), encoding='utf-8') as fh:
                        with self.subTest(archivo=n):
                            self.assertEqual(set(CODIGO_RE.findall(fh.read())) - catalogo, set())


class TestNombres160(unittest.TestCase):
    """EN-P4: los nombres de la 1.6.0 que el aplicador mira para su aviso son los de CFG-11."""

    def test_iguales_a_los_de_la_previa(self):
        from motor import previa
        self.assertEqual(ap_comun.NOMBRES_160, tuple(v for v, _, _ in previa.NOMBRES_VIEJOS))

    def test_nombres_160(self):
        with tempfile.TemporaryDirectory() as kit:
            self.assertFalse(ap_comun.nombres_160(kit))
            with open(os.path.join(kit, 'salida'), 'wb'):   # un archivo, no la carpeta
                pass
            self.assertFalse(ap_comun.nombres_160(kit))
            os.makedirs(os.path.join(kit, 'config'))
            with open(os.path.join(kit, 'config', 'opciones.ini'), 'wb'):
                pass
            self.assertTrue(ap_comun.nombres_160(kit))


class TestPlantillas(unittest.TestCase):

    def test_copia_igual_a_la_del_diagnostico(self):
        self.assertEqual(ap_plantillas.PLANTILLAS_REGISTRO, DP.PLANTILLAS_REGISTRO)
        usados = {h for _, p in DP.PLANTILLAS_REGISTRO for h in re.findall(r'\{([a-z_0-9]+)\}', p)}
        self.assertEqual(set(ap_plantillas.HUECOS), usados)
        for h in sorted(usados):
            with self.subTest(hueco=h):
                self.assertEqual(ap_plantillas.HUECOS[h], DP.HUECOS[h])
        self.assertEqual(ap_plantillas.EXCEPCIONES, DP.EXCEPCIONES)
        self.assertLessEqual({'ErrorParche', 'FuenteDanada', 'FallaVerificacion'}, DP.EXCEPCIONES)

    def test_nombre_excepcion(self):
        class Rara(Exception):
            pass
        self.assertEqual(ap_plantillas.nombre_excepcion(ap_comun.ErrorParche('PAR-02', 'x')), 'ErrorParche')
        self.assertEqual(ap_plantillas.nombre_excepcion(ap_comun.FuenteDanada('x')), 'FuenteDanada')
        self.assertEqual(ap_plantillas.nombre_excepcion(ValueError()), 'ValueError')
        self.assertEqual(ap_plantillas.nombre_excepcion(Rara()), 'OtherException')

    def test_registro_solo_con_plantillas(self):
        hist = tempfile.mkdtemp(prefix='registro_')
        self.addCleanup(shutil.rmtree, hist, True)
        fijo = datetime.datetime(2026, 12, 8, 9, 30, 0)
        reg = ap_plantillas.Registro(hist, ahora=lambda: fijo)
        reg.archivo('motor/previa.py', 'reemplazado')   # antes de iniciar(): nada
        self.assertEqual(os.listdir(hist), [])
        reg.iniciar('1.6.0_to_1.6.1', 'aplicar', {'motor/previa.py'})
        reg.inicio('1.6.0')
        reg.en_paso(6, 'inicio')
        reg.archivo('motor/previa.py', 'reemplazado')
        reg.archivo('config/options.ini', 'reemplazado')   # no es del producto: no va
        reg.python('python38', 'no coincide')
        reg.falla(OSError(), 'PAR-16')
        reg._escribir('inicio', ('C:/Users/alguien',))   # no casa: «line omitted»
        self.assertEqual(ap_plantillas.mostrar('resultado', 'estado terminal'), 'terminal state')   # EN-G
        self.assertEqual(ap_plantillas.mostrar('ruta', 'motor/aplicado.py'), 'motor/aplicado.py')   # solo su hueco
        reg.fin('compuerta activa', 1, 'PAR-16')
        reg.fin('aplicado', 0)   # una sola línea de fin
        self.assertEqual(sorted(os.listdir(hist)), ['apply_20261208_093000.txt', 'log.txt'])
        with open(os.path.join(hist, 'apply_20261208_093000.txt'), 'rb') as fh:
            lineas = fh.read().decode('utf-8').split('\r\n')[:-1]
        p = '2026-12-08 09:30:00 · apply 1.6.0_to_1.6.1 · '
        self.assertEqual(lineas, [p + 'start · version by fingerprint 1.6.0', p + 'step 6 · start',
                                  p + 'step 6 · motor/previa.py · replaced', p + 'Kit Python python38/ mismatch',
                                  p + 'step 6 · failure OSError [PAR-16]', 'line omitted',
                                  p + 'end · locked · code 1 [PAR-16]'])
        DP.RUTAS.add('motor/previa.py')
        self.addCleanup(DP.RUTAS.discard, 'motor/previa.py')
        self.assertEqual(DP.validar(lineas, DP.PLANTILLAS_REGISTRO), (lineas, 0))
        with open(os.path.join(hist, 'log.txt'), 'rb') as fh:
            self.assertEqual(fh.read().decode('utf-8').split('\r\n')[:-1], [lineas[0], lineas[-1]])


class TestCompuerta(unittest.TestCase):

    def test_ascii_una_marca_y_la_pausa_de_procesar(self):
        datos = _leer('parche', 'compuerta.py')
        datos.decode('ascii')
        self.assertEqual(datos.count(b'<destino>'), 1)

        def pausa(fuente):
            return next(ast.dump(n) for n in ast.parse(fuente).body if getattr(n, 'name', '') == '_pausa')
        self.assertEqual(pausa(datos), pausa(_leer('process.py')))
        self.assertIn(b'sys.dont_write_bytecode = True', datos)
        importa = [n for n in ast.walk(ast.parse(datos)) if isinstance(n, (ast.Import, ast.ImportFrom))]
        self.assertEqual([a.name for n in importa for a in n.names], ['sys'])

    def test_corre_sin_motor_con_pausa_y_codigo_1(self):
        tmp = tempfile.mkdtemp(prefix='compuerta_')
        self.addCleanup(shutil.rmtree, tmp, True)
        guion = os.path.join(tmp, 'process.py')
        with open(guion, 'wb') as fh:
            fh.write(_leer('parche', 'compuerta.py').replace(b'<destino>', b'1.6.1'))
        envoltura = os.path.join(tmp, 'envoltura.py')
        with open(envoltura, 'w', encoding='utf-8') as fh:
            fh.write('''import builtins, io, json, runpy, sys
pausas = []
builtins.input = lambda p='': pausas.append(p) or ''
class Tty(io.StringIO):
    def isatty(self):
        return True
real, sys.stdout, sys.stdin = sys.stdout, Tty(), Tty()
sys.path.insert(0, %r)   # motor importable: la compuerta no debe tocarlo
try:
    runpy.run_path(%r, run_name='__main__')
    codigo = 0
except SystemExit as exc:
    codigo = exc.code
texto, sys.stdout = sys.stdout.getvalue(), real
print(json.dumps({'codigo': codigo, 'pausas': pausas, 'texto': texto,
                  'motor': sorted(m for m in sys.modules if m.split('.')[0] == 'motor')}))
''' % (RAIZ, guion))
        r = subprocess.run([sys.executable, envoltura], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL)
        datos = json.loads(r.stdout.decode('utf-8'))
        self.assertEqual(datos['codigo'], 1)
        self.assertEqual(datos['pausas'], ['Press Enter to close...'])
        self.assertEqual(datos['motor'], [])
        self.assertEqual(datos['texto'], 'ERROR [PRE-07]: A patch is half-applied or half-reverted. Run '
                                         'patch_history\\1.6.1\\CONTINUE.cmd. Do not copy anything over the '
                                         'folder or delete it.\n')
        r = subprocess.run([sys.executable, guion], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(b'Traceback', r.stdout)
        self.assertFalse(os.path.exists(os.path.join(tmp, '__pycache__')))


class TestPreguntaSinRespuesta(unittest.TestCase):
    """W-18: la pregunta escrita sin respuesta (fin de entrada; en Windows, NUL cuenta como consola) deja un salto de
    línea: el error que sigue empieza en su propia línea."""

    class Tty(io.StringIO):
        def isatty(self):
            return True

    def test_fin_de_entrada(self):
        import ap_guardas as G
        salida = io.StringIO()
        with mock.patch.object(sys, 'stdin', self.Tty('')), mock.patch.object(sys, 'stdout', salida):
            self.assertIsNone(G.preguntar_consola('Type REPAIR and press Enter: '))
            print('ERROR [PAR-02]: sintetico')
        self.assertEqual(salida.getvalue(), 'Type REPAIR and press Enter: \nERROR [PAR-02]: sintetico\n')

    def test_con_respuesta_sin_salto_extra(self):
        import ap_guardas as G
        salida = io.StringIO()
        with mock.patch.object(sys, 'stdin', self.Tty('REPAIR\n')), mock.patch.object(sys, 'stdout', salida):
            self.assertEqual(G.preguntar_consola('Type REPAIR: '), 'REPAIR')
        self.assertEqual(salida.getvalue(), 'Type REPAIR: ')


class TestLanzadores(unittest.TestCase):

    @staticmethod
    def _bloques(texto):
        """{etiqueta: líneas hasta la siguiente etiqueta} de un .cmd."""
        out, actual = {}, None
        for ln in texto.split('\r\n'):
            if ln.startswith(':'):
                actual = ln
                out[actual] = []
            elif actual:
                out[actual].append(ln)
        return out

    def test_cmd_busca_python_como_procesar_cmd(self):
        cmd, proc = _leer('parche', 'APPLY_PATCH.cmd'), _leer('process.cmd')
        cmd.decode('ascii')
        self.assertEqual(cmd.count(b'\n'), cmd.count(b'\r\n'))
        a, b = self._bloques(cmd.decode('ascii')), self._bloques(proc.decode('ascii'))
        for etiqueta in (':kit', ':kit10', ':kit38', ':sistema', ':probar', ':version_windows', ':numero'):
            with self.subTest(etiqueta=etiqueta):
                self.assertEqual(a[etiqueta], b[etiqueta])
        texto = cmd.decode('ascii')
        for fragmento in ('if /i "%~n0"=="CONTINUE" set "CP_ACCION=continuar"',
                          'if /i "%~n0"=="REVERT" set "CP_ACCION=revertir"',
                          '"%CP_EXE%" %CP_ARG% "%CP_AQUI%applier\\aplicar.py" %CP_ACCION% --kit "%CP_DIR%."\r\n'
                          'if not "%errorlevel%"=="0" exit /b %errorlevel%\r\n'
                          'set "CP_GUION=check.py"\r\n'   # EN-P1: comprobar.py si el kit quedó en la 1.6.0
                          'if not exist "%CP_DIR%check.py" set "CP_GUION=comprobar.py"\r\n'
                          '"%CP_EXE%" %CP_ARG% "%CP_DIR%%CP_GUION%"'):
            self.assertIn(fragmento, texto)

    def test_par01_igual_que_ap_codigos(self):
        """EN-D: el texto de PAR-01 que repiten los lanzadores (sin kit no hay Python que corra el aplicador)."""
        esperado = ap_codigos.linea('PAR-01', ap_codigos.TEXTOS['PAR-01'])
        cmd = _leer('parche', 'APPLY_PATCH.cmd').decode('ascii')
        sh = _leer('parche', 'apply_patch.sh').decode('ascii')
        self.assertIn('>&2 echo %s\r\n' % esperado, cmd)
        self.assertIn("echo '%s' >&2\n" % esperado, sh)

    def test_sh_busca_python_como_procesar_sh(self):
        sh = _leer('parche', 'apply_patch.sh').decode('ascii')
        proc = _leer('process.sh').decode('ascii')
        bucle = 'for py in "${CONFIGPARSER_PYTHON:-}" python3 python; do'
        self.assertIn(bucle, sh)
        self.assertIn(bucle, proc)
        self.assertIn('"$py" "$aqui/applier/aplicar.py" "$accion" --kit "$kit" || exit $?\n'
                      '        guion=check.py\n'
                      '        [ -f "$kit/$guion" ] || guion=comprobar.py   # el kit quedo en la 1.6.0\n'
                      '        exec "$py" "$kit/$guion"', sh)
        self.assertNotIn('\r', sh)
        if os.name == 'posix':
            self.assertTrue(os.access(os.path.join(PARCHE, 'apply_patch.sh'), os.X_OK))


class TestSinKit(unittest.TestCase):
    """Fallas del paso 1 que no necesitan la base: nada se escribe."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='parche_sin_kit_')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_sin_kit_par01(self):
        casa = os.path.join(self.tmp, 'ConfigParser_patch_x')
        os.makedirs(casa)
        codigo, texto = K.aplicar('aplicar', self.tmp, casa)
        self.assertEqual(codigo, 1)
        self.assertIn('ERROR [PAR-01]', texto)
        self.assertEqual(os.listdir(self.tmp), ['ConfigParser_patch_x'])

    def test_sin_listas_par07(self):
        kit = os.path.join(self.tmp, 'kit')
        K.escribir_arbol(kit, {'process.py': b'', 'motor/__init__.py': b''})
        casa = K.armar_parche(kit, {}, {})
        codigo, texto = K.aplicar('aplicar', kit, casa)
        self.assertEqual((codigo, 'ERROR [PAR-07]' in texto), (1, True))
        self.assertEqual(sorted(os.listdir(kit)), sorted([K.PARCHE, 'process.py', 'motor']))

    def test_uso(self):
        dichas = []
        self.assertEqual(K.ap_aplicar.main(['otra'], casa=self.tmp, decir=dichas.append), 1)
        self.assertEqual(K.ap_aplicar.main([], casa=self.tmp, decir=dichas.append), 1)
        self.assertEqual(dichas, [K.ap_aplicar.USO] * 2)

    def test_aplicador_incompleto_sin_traza(self):
        kit = os.path.join(self.tmp, 'kit')
        K.escribir_arbol(kit, {'process.py': b'', 'motor/__init__.py': b''})
        casa = K.armar_parche(kit, {}, {})
        os.remove(os.path.join(casa, 'applier', 'ap_llevar.py'))
        codigo, salida = K.correr([os.path.join(casa, 'applier', 'aplicar.py'), 'aplicar'])
        self.assertEqual(codigo, 1)
        self.assertIn('ERROR [PAR-07]', salida)
        self.assertNotIn('Traceback', salida)
        self.assertFalse(os.path.exists(os.path.join(casa, 'applier', '__pycache__')))


if __name__ == '__main__':
    unittest.main()
