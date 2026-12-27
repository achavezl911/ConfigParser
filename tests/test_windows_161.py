# -*- coding: utf-8 -*-
"""Arreglos para Windows del producto (1.6.1, EN-L; pruebas de Fable en Windows 11, W-04, W-05 y W-07).

Corren en cualquier sistema simulando lo de Windows: el límite de ruta (W-05) con EN_WINDOWS fijado en los dos
sentidos (EN-M) y una carpeta honda; las rutas
\\\\?\\ (W-04) con un fs_path que manda la escritura a otra carpeta (si algo no pasa por fs_path, cae en la original);
el archivo tomado por un antivirus (W-07) con PermissionError simulado. W-02 está en test_diagnostico_completo, W-03
y W-17 en test_lanzadores, W-06 en test_marca y W-08, W-11 y W-18 en test_parche y test_parche_e2.
Ejecutar desde la raíz: python -m unittest tests.test_windows_161
"""

import contextlib
import datetime
import glob
import inspect
import io
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

import diagnose as DG  # noqa: E402
import diagnose_templates as DP  # noqa: E402
from motor import orquestador as O  # noqa: E402
from motor import previa as P  # noqa: E402
from motor import traza as TR  # noqa: E402
from motor.netcap import cli, pipeline, util  # noqa: E402
from tests.test_cifrado import generar  # noqa: E402


def _orq(funcion, raiz):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        codigo = funcion(raiz)
    return codigo, out.getvalue(), err.getvalue()


def _honda(base, largo):
    """Una carpeta bajo base cuya ruta absoluta tiene exactamente largo caracteres (largo > len(base) + 2)."""
    ruta = base
    while len(ruta) < largo:
        ruta = os.path.join(ruta, 'k' * min(50, largo - len(ruta) - 1))
    os.makedirs(ruta)
    return ruta


def _kit(raiz):
    """Árbol mínimo (sin SHA256SUMS.txt) con la captura sintética en input/: procesar da código 0."""
    os.makedirs(os.path.join(raiz, 'input'), exist_ok=True)
    with open(os.path.join(raiz, 'input', P.CAPTURA_NOMBRE), 'w', encoding='ascii') as fh:
        fh.write(P.CAPTURA)
    return raiz


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='win161_')
        self.addCleanup(self.borrar)

    def borrar(self):
        """180-A: por fs_path (en Windows, lo de más de 260 caracteres no se borra sin \\\\?\\); no queda ninguna."""
        shutil.rmtree(util.fs_path(self.tmp), ignore_errors=True)
        self.assertEqual(glob.glob(glob.escape(self.tmp) + '*'), [])


class TestRutaLarga(_Tmp):
    """W-05: con la carpeta del kit de más de 190 caracteres, PRE-01, PRE-02 y el diagnóstico agregan la frase."""

    def copias(self, rel):
        return runpy.run_path(os.path.join(RAIZ, rel), run_name='copia')

    def test_copias_iguales(self):
        for rel in ('process.py', 'check.py'):
            g = self.copias(rel)
            self.assertEqual((g['RUTA_LARGA'], g['RUTA_LARGA_TEXTO']), (P.RUTA_LARGA, P.RUTA_LARGA_TEXTO), rel)
        self.assertEqual(DG.RUTA_LARGA, P.RUTA_LARGA)
        plantilla = dict(DP.PLANTILLAS)['ruta_larga']
        frase = P.RUTA_LARGA_TEXTO.strip().rstrip('.') % 0
        self.assertEqual(plantilla.format(n=0), 'Environment: ' + frase[0].lower() + frase[1:])
        self.assertEqual(P.RUTA_LARGA, 190)
        self.assertIn('C:\\ConfigParser\\', P.RUTA_LARGA_TEXTO)

    def test_ruta_larga(self):
        corta, larga = self.tmp, _honda(os.path.join(self.tmp, 'a'), P.RUTA_LARGA + 1)
        with mock.patch.object(P, 'EN_WINDOWS', False):   # EN-M: fuera de Windows sin límite (sin suponer Linux)
            self.assertEqual(P.ruta_larga(larga), '')
        with mock.patch.object(P, 'EN_WINDOWS', True):
            self.assertEqual(P.ruta_larga(corta), '')
            self.assertEqual(P.ruta_larga(_honda(os.path.join(self.tmp, 'b'), P.RUTA_LARGA)), '')   # 190 justo: funciona
            self.assertEqual(P.ruta_larga(larga), P.RUTA_LARGA_TEXTO % (P.RUTA_LARGA + 1))

    def test_entradas_en_carpetas_hondas(self):
        """AUD-11: una captura a más de 260 letras se cuenta; antes process decía CFG-09, «There are no files»."""
        entrada = os.path.join(self.tmp, 'input')
        honda = os.path.join(entrada, *['Capturas de la visita al sitio %02d' % i for i in range(7)])
        os.makedirs(util.fs_path(os.path.join(honda, '.oculta')))
        for n, cuenta in (('core.txt', 1), ('.gitkeep', 1), (os.path.join('.oculta', 'x.txt'), 1), ('acceso.txt', 2)):
            ruta = os.path.join(honda, n)
            self.assertGreater(len(ruta), 260)
            with open(util.fs_path(ruta), 'w', encoding='ascii') as fh:
                fh.write('x')
            self.assertEqual(O.contar_entradas(entrada), cuenta, n)
        # el espacio que se pide, la traza y el diagnóstico (que sí cuenta los ocultos) recorren la misma carpeta
        self.assertEqual(P.tamano(entrada), 4)
        self.assertEqual(TR.contar([entrada])[::2], (2, 2))
        ctx = {'inicio': datetime.datetime.now(), 'correspondencia': []}
        lineas = DG.entrada(self.tmp, ctx)
        self.assertTrue(lineas[0].startswith('Input: files: 4 '), lineas)
        self.assertFalse([x for x in lineas if 'no hash' in x], lineas)
        self.assertEqual([x.split('  ')[2].count('/') for x in ctx['correspondencia']], [7, 8, 7, 7])
        for ruta in (entrada, honda, util.fs_path(honda), '\\\\servidor\\recurso\\input', '.'):
            self.assertEqual(DG.ruta_extendida(ruta), util.fs_path(ruta))

    def test_pre01_y_pre02_de_procesar_y_comprobar(self):
        raiz = _kit(_honda(self.tmp, 230))
        with open(os.path.join(raiz, 'output'), 'w', encoding='ascii') as fh:   # PRE-02: salida es un archivo
            fh.write('x')
        frase = P.RUTA_LARGA_TEXTO % 230
        with mock.patch.object(P, 'EN_WINDOWS', True):
            for funcion in (O.main, O.comprobar):
                codigo, out, err = _orq(funcion, raiz)
                self.assertEqual(codigo, 1, out + err)
                self.assertTrue(err.startswith('ERROR [PRE-02]: '), err)
                self.assertTrue(err.endswith('.' + frase + '\n'), err)
            os.remove(os.path.join(raiz, 'output'))
            with open(os.path.join(raiz, P.SUMAS), 'w', encoding='ascii') as fh:   # PRE-01: no coincide
                fh.write('%s  process.py\n' % ('0' * 64))
            codigo, out, err = _orq(O.main, raiz)
            self.assertEqual((codigo, err), (1, 'ERROR [PRE-01]: %s%s\n' % (P.COPIA_DANADA % 'process.py', frase)))
            os.remove(os.path.join(raiz, P.SUMAS))
            shutil.rmtree(os.path.join(raiz, 'input'))
            os.makedirs(os.path.join(raiz, 'input'))
            codigo, out, err = _orq(O.main, raiz)   # otro código: sin la frase
            self.assertEqual(codigo, 1, out + err)
            self.assertTrue(err.startswith('ERROR [CFG-09]: '), err)
            self.assertNotIn(frase, err)
        with mock.patch.object(P, 'EN_WINDOWS', False):   # sin Windows (simulado), nada
            codigo, out, err = _orq(O.comprobar, raiz)
        self.assertNotIn('Windows cannot handle it', out + err)

    def test_pre01_sin_motor(self):
        """process.py y check.py sin motor/ (desde unos 212 caracteres no se importa en Windows)."""
        simular = ("import os, runpy, sys; sys.dont_write_bytecode = True; os.name = sys.argv[2]; "
                   "runpy.run_path(sys.argv[1], run_name='__main__')")
        for largo in (120, 230):
            carpeta = _honda(os.path.join(self.tmp, str(largo)), largo)
            for guion in ('process.py', 'check.py'):
                shutil.copy2(os.path.join(RAIZ, guion), carpeta)
                for nombre in ('nt', 'posix'):
                    with self.subTest(largo=largo, guion=guion, sistema=nombre):
                        r = subprocess.run([sys.executable, '-X', 'utf8', '-I', '-c', simular,
                                            os.path.join(carpeta, guion), nombre], stdin=subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
                        fin = P.RUTA_LARGA_TEXTO % largo if nombre == 'nt' and largo > P.RUTA_LARGA else ''
                        self.assertEqual(r.returncode, 1)
                        self.assertEqual(r.stderr.decode('utf-8').splitlines(),
                                         ['ERROR [PRE-01]: ' + P.COPIA_DANADA % 'motor' + fin])

    def test_diagnostico(self):
        raiz = _honda(self.tmp, 200)
        ctx = {'omitidas': 0}
        with mock.patch.object(DG, 'EN_WINDOWS', True):
            lineas = DG.ambiente(raiz, ctx)
        larga = [ln for ln in lineas if 'Windows cannot handle it' in ln]
        self.assertEqual(larga, [DG.L('ruta_larga', 200)])
        self.assertEqual(DG.validar(lineas)[1], 0)   # casa con su plantilla
        with mock.patch.object(DG, 'EN_WINDOWS', False):   # EN-M: fuera de Windows (simulado), sin la línea
            self.assertFalse([ln for ln in DG.ambiente(raiz, ctx) if 'Windows cannot' in ln])


class TestRutasExtendidas(_Tmp):
    """W-04: previa.escribir_captura y la escritura de la previa, y el paquete del diagnóstico, pasan por fs_path
    (\\\\?\\ en Windows). El fs_path simulado manda todo a otra carpeta: lo que no pasa por él cae en la original."""

    def desvio(self):
        a, b = os.path.join(self.tmp, 'a'), os.path.join(self.tmp, 'b')
        return a, b, lambda ruta: ruta.replace(a, b, 1)

    def test_fs_path_del_diagnose_es_copia(self):
        self.assertEqual(inspect.getsource(DG.fs_path), inspect.getsource(util.fs_path))

    def test_previa(self):
        a, b, fs = self.desvio()
        os.makedirs(os.path.join(b, 'output', 'check_1'))
        with mock.patch.object(P, 'netcap', mock.Mock(fs_path=fs)):   # previa solo usa netcap.fs_path
            P.escribir_captura(os.path.join(a, 'output', 'check_1', 'synthetic_input'))
            P.escritura(os.path.join(a, 'output'))
        self.assertTrue(os.path.isfile(os.path.join(b, 'output', 'check_1', 'synthetic_input',
                                                    P.CAPTURA_NOMBRE)))
        self.assertEqual(os.listdir(os.path.join(b, 'output')), ['check_1'])   # la prueba se borró
        self.assertFalse(os.path.exists(a))

    def test_paquete_del_diagnostico(self):
        a, b, fs = self.desvio()
        with mock.patch.object(DG, 'fs_path', side_effect=fs):
            nombre, finales = DG.escribir_paquete(a, '20261214_100000', [DG.L('diario_no')],
                                                  {'omitidas': 0, 'zip': [], 'correspondencia': ['1  --------  x']})
        carpeta = os.path.join(b, 'output', nombre)
        for rel in ('diagnostic.txt', 'diagnostic.zip', os.path.join('local_only', 'file_map.txt')):
            self.assertTrue(os.path.isfile(os.path.join(carpeta, rel)), rel)
        self.assertFalse(os.path.exists(a))
        self.assertEqual(finales[-1], DG.L('omitidas', 0))


class TestArchivoTomado(_Tmp):
    """W-07: export.zip tomado un momento por otro programa (antivirus, respaldo): reintentos breves al leerlo para su
    SHA-256 y para cifrarlo (5 × 1 s, como el aplicador); lo que la limpieza no pudo borrar se dice con su ruta."""

    def setUp(self):
        super().setUp()
        self.pausas = []
        parche = mock.patch.object(O, 'DORMIR', self.pausas.append)
        parche.start()
        self.addCleanup(parche.stop)

    def falla(self, real, veces, nombre='export.zip'):
        """real con PermissionError las primeras veces que lee nombre (como el error 32 de Windows)."""
        cuenta = []

        def f(ruta, *a, **k):
            if os.path.basename(ruta) == nombre and len(cuenta) < veces:
                cuenta.append(ruta)
                raise PermissionError(13, 'tomado por otro proceso (simulado)')
            return real(ruta, *a, **k)
        return f, cuenta

    def test_con_reintentos(self):
        llamadas, pausas = [], []

        def f():
            llamadas.append(1)
            if len(llamadas) < 5:
                raise PermissionError(13, 'simulado')
            return 'ok'
        opts = mock.Mock(retry_wait=pausas.append)
        self.assertEqual(util.with_retries(opts, f), 'ok')
        self.assertEqual(pausas, [util.RETRY_SECONDS] * 4)
        siempre, pausas[:] = [], []

        def tomado():
            siempre.append(1)
            raise PermissionError(13, 'simulado')
        with self.assertRaises(PermissionError):   # sigue tomado: el error después del quinto intento
            util.with_retries(opts, tomado)
        self.assertEqual((len(siempre), len(pausas)), (5, 4))
        siempre[:] = []
        with self.assertRaises(PermissionError):   # sin retry_wait (Netcap suelto): un intento, como antes
            util.with_retries(mock.Mock(retry_wait=None), tomado)
        self.assertEqual(len(siempre), 1)
        self.assertEqual((util.RETRY_ATTEMPTS, util.RETRY_SECONDS), (5, 1.0))
        self.assertEqual((O.REINTENTOS, O.PAUSA), (5, 1.0))

    def test_sha256_de_export_zip(self):
        raiz = _kit(self.tmp)
        f, cuenta = self.falla(pipeline.sha256_file, 3)
        with mock.patch.object(pipeline, 'sha256_file', side_effect=f):
            codigo, out, err = _orq(O.main, raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertEqual((len(cuenta), self.pausas), (3, [1.0] * 3))

    def test_cifrado_de_export_zip(self):
        raiz = _kit(self.tmp)
        os.makedirs(os.path.join(raiz, 'config'))
        with open(os.path.join(raiz, 'config', P.DESTINATARIOS), 'w', encoding='ascii') as fh:
            fh.write(generar()[1] + '\n' + generar()[1] + '\n')
        f, cuenta = self.falla(O.cifrado.cifrar_archivo, 2)
        with mock.patch.object(O.cifrado, 'cifrar_archivo', side_effect=f):
            codigo, out, err = _orq(O.main, raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertIn('Encryption: export.zip.age (2 recipients)', out)
        self.assertEqual((len(cuenta), self.pausas), (2, [1.0] * 2))
        f, cuenta = self.falla(O.cifrado.cifrar_archivo, 99)   # sigue tomado: COR-01 y código 4, como antes
        with mock.patch.object(O.cifrado, 'cifrar_archivo', side_effect=f):
            codigo, out, err = _orq(O.main, raiz)
        self.assertEqual(codigo, 4, out + err)
        self.assertIn('ERROR [COR-01]: The output could not be encrypted (PermissionError)', err)
        self.assertEqual(len(cuenta), 5)

    def test_limpieza_que_no_pudo_borrar(self):
        out = os.path.join(self.tmp, '20261214_100000')
        for rel in ('export/reports/summary.md', 'export.zip', 'export.zip.sha256'):
            ruta = os.path.join(out, *rel.split('/'))
            os.makedirs(os.path.dirname(ruta), exist_ok=True)
            with open(ruta, 'w', encoding='ascii') as fh:
                fh.write('sintetico\n')
        opts = mock.Mock(output=out, output_prepared=True)
        real = os.remove

        def quitar(ruta, *a, **k):
            if os.path.basename(ruta) == 'export.zip':
                raise PermissionError(13, 'tomado por otro proceso (simulado)')
            return real(ruta, *a, **k)
        err = io.StringIO()
        with mock.patch.object(cli.shutil, 'rmtree'), mock.patch.object(cli.os, 'remove', side_effect=quitar), \
                contextlib.redirect_stderr(err):
            self.assertTrue(cli._emergency_cleanup(opts))
        self.assertEqual(err.getvalue().splitlines(), [cli.NOT_DELETED % os.path.join(out, 'export'),
                                                       cli.NOT_DELETED % os.path.join(out, 'export.zip')])
        self.assertFalse(os.path.exists(os.path.join(out, 'export.zip.sha256')))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):   # sin bloqueo: borra todo y no dice nada
            self.assertTrue(cli._emergency_cleanup(opts))
        self.assertEqual(err.getvalue(), '')
        self.assertEqual(os.listdir(out), [])

    def test_codigo_1_dice_lo_que_queda(self):
        """El caso de Fable: export.zip tomado en exclusiva al crearse y sin soltarse: código 1 y, si no se pudo
        borrar, la consola lo dice con la ruta."""
        raiz = _kit(self.tmp)
        f, _ = self.falla(pipeline.sha256_file, 99)
        real = os.remove

        def quitar(ruta, *a, **k):
            if os.path.basename(ruta) == 'export.zip':
                raise PermissionError(13, 'tomado por otro proceso (simulado)')
            return real(ruta, *a, **k)
        with mock.patch.object(pipeline, 'sha256_file', side_effect=f), \
                mock.patch.object(cli.os, 'remove', side_effect=quitar):
            codigo, out, err = _orq(O.main, raiz)
        self.assertEqual(codigo, 1, out + err)
        carpeta = [n for n in os.listdir(os.path.join(raiz, 'output')) if n[:1].isdigit()][0]
        self.assertIn(cli.NOT_DELETED % os.path.join(raiz, 'output', carpeta, 'export.zip'), err.splitlines())
        self.assertEqual(self.pausas, [1.0] * 4)


if __name__ == '__main__':
    unittest.main()
