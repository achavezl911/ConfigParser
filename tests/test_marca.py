# -*- coding: utf-8 -*-
"""Marca de corrida en curso salida/EN_USO.txt (1.6.1, 161-B; DISENO_PARCHES_161.md §3.2).

Criterios: la marca existe durante la corrida de procesar (comprobar no la toma) y se borra en todos los finales,
antes de la pausa; una huérfana no bloquea; dos procesos a la vez (el segundo da código 1, PRE-08); un proceso
muerto a media corrida y la siguiente corre sin intervención. La rama de Windows (renombre sobre sí misma) se
simula con _CANDADO en False; en Windows corren las mismas pruebas de procesos con la rama real.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import __version__  # noqa: E402
from motor import marca as M  # noqa: E402
from motor import orquestador as O  # noqa: E402
from motor import previa as P  # noqa: E402

ENTORNO = dict(os.environ, PYTHONIOENCODING='utf-8')
CORRIDA = re.compile(r'^\d{8}_\d{6}(_\d+)?$')

# Primer proceso: procesar con la marca tomada, detenido justo antes de Netcap hasta recibir una línea.
RETENER = r'''
import sys
from unittest import mock
sys.path.insert(0, sys.argv[1])
from motor import orquestador as O
real = O.netcap.run_guarded

def retener(opts):
    print('EN CURSO', flush=True)
    sys.stdin.readline()
    return real(opts)

with mock.patch.object(O.netcap, 'run_guarded', retener):
    sys.exit(O.main(sys.argv[2]))
'''
SEGUNDO = ('import sys; sys.path.insert(0, sys.argv[1]); from motor import orquestador as O; '
           'sys.exit(O.main(sys.argv[2]))')


def _orq(funcion, raiz):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        codigo = funcion(raiz)
    return codigo, out.getvalue(), err.getvalue()


class _Base(unittest.TestCase):
    """Árbol mínimo (sin SHA256SUMS.txt) con la captura sintética en entrada/: procesar da código 0."""

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='marca_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        os.makedirs(os.path.join(self.raiz, 'entrada'))
        with open(os.path.join(self.raiz, 'entrada', P.CAPTURA_NOMBRE), 'w', encoding='ascii') as fh:
            fh.write(P.CAPTURA)
        self.salida = os.path.join(self.raiz, 'salida')
        self.marca = os.path.join(self.salida, M.NOMBRE)

    def corridas(self):
        return sorted(n for n in os.listdir(self.salida) if CORRIDA.match(n)) if os.path.isdir(self.salida) else []

    def huerfana(self):
        os.makedirs(self.salida, exist_ok=True)
        with open(self.marca, 'w', encoding='ascii') as fh:
            fh.write('ConfigParser 1.6.1\r\nde una corrida que ya no existe\r\n')

    def retener(self):
        """Lanza RETENER y espera a que tenga la marca. Devuelve el proceso (stdin abierto)."""
        p = subprocess.Popen([sys.executable, '-c', RETENER, RAIZ, self.raiz], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENTORNO)
        vigia = threading.Timer(120, p.kill)
        vigia.start()
        self.addCleanup(vigia.cancel)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        salida = b''
        for linea in iter(p.stdout.readline, b''):
            salida += linea
            if linea.strip() == b'EN CURSO':
                break
        self.assertTrue(salida.endswith(b'EN CURSO\n') or salida.endswith(b'EN CURSO\r\n'), salida)
        self.assertTrue(os.path.isfile(self.marca))
        return p


class TestFinales(_Base):
    """Existe durante la corrida de procesar; se borra con cada final y antes de la pausa. comprobar no la toma."""

    def espia(self, registro, efecto):
        def f(*a, **k):
            registro.append(os.path.isfile(self.marca))
            return efecto(*a, **k)
        return f

    def test_codigo_0_real(self):
        durante, pausa = [], []
        real = O.netcap.run_guarded
        with mock.patch.object(O.netcap, 'run_guarded', self.espia(durante, real)), \
                mock.patch.object(O, 'pausa', self.espia(pausa, lambda: None)):
            codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual((codigo, durante, pausa), (0, [True], [False]), out + err)
        self.assertFalse(os.path.exists(self.marca))
        self.assertEqual(len(self.corridas()), 1)

    def test_todos_los_finales(self):
        def lanza(exc):
            def f(*a, **k):
                raise exc
            return f
        casos = (
            ('código 2', 'O._ejecutar', lambda *a, **k: 2, 2, ''),
            ('código 3', 'O._ejecutar', lambda *a, **k: 3, 3, ''),
            ('código 4', 'O._ejecutar', lambda *a, **k: 4, 4, ''),
            ('código 1 (ErrorConfig)', 'O._ejecutar', lanza(P.ErrorConfig('CFG-08', 'llave simulada')), 1,
             'ERROR [CFG-08]: llave simulada\n'),
            ('código 1 (FatalError de Netcap, genérico)', 'O.netcap.options_from_args',
             lanza(O.netcap.FatalError('--zones simulado')), 1, 'ERROR [CFG-07]: config/zones_map.csv simulado\n'),
            ('excepción', 'O._ejecutar', lanza(RuntimeError('simulada')), 1, 'ERROR interno: RuntimeError'),
            ('Ctrl+C', 'O._ejecutar', lanza(KeyboardInterrupt()), 1, 'Interrumpido.\n'),
        )
        for nombre, donde, efecto, esperado, error in casos:
            with self.subTest(final=nombre):
                durante, pausa = [], []
                objeto = O.netcap if donde.startswith('O.netcap') else O
                with mock.patch.object(objeto, donde.rsplit('.', 1)[1], self.espia(durante, efecto)), \
                        mock.patch.object(O, 'pausa', self.espia(pausa, lambda: None)):
                    codigo, out, err = _orq(O.main, self.raiz)
                self.assertEqual((codigo, durante, pausa), (esperado, [True], [False]), out + err)
                self.assertTrue(err.startswith(error), err)
                self.assertFalse(os.path.exists(self.marca))

    def test_comprobar_no_la_toma(self):
        durante = []
        with mock.patch.object(O.netcap, 'run_guarded', self.espia(durante, O.netcap.run_guarded)):
            codigo, out, err = _orq(O.comprobar, self.raiz)
        self.assertEqual((codigo, durante), (0, [False]), out + err)
        self.assertFalse(os.path.exists(self.marca))


class TestTomar(_Base):
    """La marca por dentro: contenido, huérfanas, candado y errores."""

    def test_contenido_sin_rutas(self):
        os.makedirs(self.salida)
        with M.tomar(self.salida) as m:
            os.lseek(m.fd, 0, 0)   # se lee por el mismo descriptor: abrir y cerrar otro soltaría el candado
            datos = os.read(m.fd, 4096).decode('ascii')
        self.assertRegex(datos, r'^ConfigParser %s\r\nCorrida en curso desde \d{4}-\d\d-\d\d \d\d:\d\d:\d\d '
                                r'\(hora local\)\. Se borra sola al terminar\.\r\n$' % re.escape(__version__))
        for ruta in (self.raiz, self.salida, os.path.basename(self.raiz)):
            self.assertNotIn(ruta, datos)
        self.assertFalse(os.path.exists(self.marca))
        m.soltar()   # una segunda vez no hace nada

    def test_huerfana_no_bloquea(self):
        for rama in (True, False) if M._CANDADO else (False,):
            with self.subTest(candado=rama), mock.patch.object(M, '_CANDADO', rama):
                self.huerfana()
                codigo, out, err = _orq(O.main, self.raiz)
                self.assertEqual(codigo, 0, out + err)
                self.assertFalse(os.path.exists(self.marca))

    def test_windows_viva_da_codigo_1(self):
        """Sin os.lockf: el renombre sobre sí misma falla (error 32): otra corrida viva; la marca no se toca."""
        self.huerfana()
        with mock.patch.object(M, '_CANDADO', False), \
                mock.patch('motor.marca.os.replace', side_effect=PermissionError(13, 'simulado')):
            codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 1, out + err)
        self.assertEqual(err, 'ERROR [PRE-08]: %s\n' % M.EN_CURSO)
        self.assertTrue(os.path.isfile(self.marca))
        self.assertEqual(self.corridas(), [])
        self.assertNotIn('Verificación previa: correcta', out)

    def test_no_se_puede_crear(self):
        os.makedirs(self.salida)
        with mock.patch('motor.marca.os.open', side_effect=PermissionError(13, 'simulado')):
            with self.assertRaises(P.ErrorConfig) as cm:
                M.tomar(self.salida)
        self.assertEqual((cm.exception.codigo, str(cm.exception)),
                         ('PRE-02', P.SIN_ESCRITURA % (self.salida, 'PermissionError')))

    @unittest.skipUnless(M._CANDADO, 'sin os.lockf')
    def test_sin_candados_no_protege(self):
        """Un sistema de archivos sin candados (ENOLCK): la corrida sigue, como en una carpeta de red."""
        os.makedirs(self.salida)
        with mock.patch('motor.marca.os.lockf', side_effect=OSError(37, 'simulado')):
            m = M.tomar(self.salida)
        self.assertTrue(os.path.isfile(self.marca))
        m.soltar()
        self.assertFalse(os.path.exists(self.marca))

    @unittest.skipUnless(M._CANDADO, 'sin os.lockf')
    def test_ruta_cambia_antes_del_candado(self):
        """Otro proceso reemplaza la marca entre abrir y tomar el candado: se intenta de nuevo con la nueva."""
        os.makedirs(self.salida)
        real, llamadas = os.lockf, []

        def lockf(fd, *a):
            llamadas.append(fd)
            if len(llamadas) == 1:
                os.remove(self.marca)
                with open(self.marca, 'w') as fh:
                    fh.write('otra')
            return real(fd, *a)
        with mock.patch('motor.marca.os.lockf', side_effect=lockf):
            m = M.tomar(self.salida)
        self.assertEqual(len(llamadas), 2)
        self.assertEqual(os.fstat(m.fd).st_ino, os.stat(self.marca).st_ino)
        m.soltar()


class TestProcesos(_Base):
    """Procesos reales: dos a la vez, y uno muerto a media corrida."""

    def test_dos_procesos_a_la_vez(self):
        p = self.retener()
        try:
            r = subprocess.run([sys.executable, '-c', SEGUNDO, RAIZ, self.raiz], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENTORNO, timeout=120)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertEqual(r.stderr.decode('utf-8').replace('\r\n', '\n'), 'ERROR [PRE-08]: %s\n' % M.EN_CURSO)
            self.assertNotIn('Verificación previa: correcta', r.stdout.decode('utf-8'))
            codigo, out, err = _orq(O.main, self.raiz)   # también desde este proceso
            self.assertEqual((codigo, err), (1, 'ERROR [PRE-08]: %s\n' % M.EN_CURSO), out + err)
            self.assertTrue(os.path.isfile(self.marca))   # la del primero sigue
            self.assertEqual(self.corridas(), [])
            codigo, out, err = _orq(O.comprobar, self.raiz)   # comprobar no la toma: corre igual
            self.assertEqual(codigo, 0, out + err)
        finally:
            p.stdin.write(b'\n')
            p.stdin.close()
        resto = p.stdout.read()
        p.stdout.close()
        self.assertEqual(p.wait(timeout=300), 0, resto)
        self.assertFalse(os.path.exists(self.marca))
        self.assertEqual(len(self.corridas()), 1)

    def test_proceso_muerto_a_media_corrida(self):
        p = self.retener()
        p.kill()
        p.wait(timeout=60)
        p.stdin.close()
        p.stdout.close()
        self.assertTrue(os.path.isfile(self.marca))   # huérfana
        codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertFalse(os.path.exists(self.marca))
        self.assertEqual(len(self.corridas()), 1)


if __name__ == '__main__':
    unittest.main()
