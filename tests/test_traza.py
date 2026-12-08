# -*- coding: utf-8 -*-
"""Traza técnica, último error y referencia legible (1.6.1, 161-C; DISENO_DIAGNOSTICO_161.md D77, D77b y D78).

- Formato: cada línea de local_only/diagnostico.txt y de salida/ultimo_error.txt casa con una plantilla de
  motor/traza.py; la consola lleva «[ref …]» en el error por archivo y en el error interno.
- EG2: la misma referencia y la misma huella en dos corridas y con la raíz del kit en otra ruta (proceso aparte); la
  pila trae módulo, función y línea, y ninguna ruta absoluta.
- EG3: un proceso real cortado a media corrida deja la traza en la línea de inicio del archivo en curso.
- EG6: export.zip es idéntico byte a byte con el observador encendido y apagado.
- 161-D2: gancho por comando (falla de un parser): tipo, referencia, huella y pila; el mismo export.zip y la
  misma consola.
- EG9: con secretos registrados, la traza no provoca un código 3 (y sin sus dos defensas, sí).
- EG13: ultimo_error.txt se reemplaza tras una corrida buena, comprobar(ultimo_error=False) no lo toca, lleva la
  referencia y un salida/ sin escritura no falla.
- Fuga: marcas en el nombre de archivo, el nombre de equipo, una IP del contenido y el mensaje de una excepción no
  aparecen en diagnostico.txt ni en ultimo_error.txt (tampoco la ruta del kit ni el usuario).

Solo muestras sintéticas (rangos de documentación RFC 5737). Ejecutar desde la raíz:  python -m unittest tests.test_traza
"""

import contextlib
import datetime
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

from tests import test_orquestador as T
from motor import netcap_parser as netcap
from motor import orquestador as O
from motor import previa as P
from motor import traza as TR
from motor.netcap import cli, corrida, pipeline, segmentacion
from motor.netcap.redaccion import autochequeo

HORA = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
ORIGINAL = corrida.FileProcessor
MARCA_ARCHIVO = 'Zq7Archivo'
MARCA_EQUIPO = 'zq7equipo-sw'
MARCA_IP = '198.51.100.77'
MARCA_EXC = 'Zq7Mensaje'
DANADO = 'PK\x03\x04 no es un zip'
SECRETO_PILA = 'Zq7secreto_fn'   # EG9: nombre de función que solo aparece en la pila de la traza


def Zq7secreto_fn():
    raise ValueError('simulada')


def captura(host='lab-sw-01', ip='192.0.2.10', extra=''):
    """La captura sintética de comprobar con otro equipo, otra IP y líneas extra tras «hostname»."""
    texto = P.CAPTURA.replace('lab-sw-01', host).replace('192.0.2.10', ip)
    return texto.replace('hostname %s\n!\n' % host, 'hostname %s\n!\n%s' % (host, extra))


def falla_en(parte, exc):
    """corrida.FileProcessor que lanza exc al procesar el archivo cuyo nombre contiene parte (exc puede ser una
    función que lanza)."""
    class Falla(ORIGINAL):
        def process(self):
            if parte in self.info.name:
                if callable(exc) and not isinstance(exc, BaseException):
                    exc()
                raise exc
            return ORIGINAL.process(self)
    return mock.patch.object(corrida, 'FileProcessor', Falla)


def copiar_kit(destino):
    os.makedirs(destino)
    shutil.copy(os.path.join(T.RAIZ, 'procesar.py'), destino)
    shutil.copytree(os.path.join(T.RAIZ, 'motor'), os.path.join(destino, 'motor'),
                    ignore=shutil.ignore_patterns('__pycache__'))
    return destino


def sin_tiempo(lineas):
    return [re.sub(r'^[0-9]{2,}:[0-9]{2}\.[0-9] ', '', ln) for ln in lineas]


class Base(unittest.TestCase):

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='traza_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        for d in ('entrada', 'config'):
            os.makedirs(os.path.join(self.raiz, d))

    def escribir(self, nombre, texto):
        with open(os.path.join(self.raiz, 'entrada', nombre), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(texto)

    def correr(self, funcion=O.main, **kw):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            codigo = funcion(self.raiz, **kw)
        return codigo, out.getvalue(), err.getvalue()

    def corridas(self):
        base = os.path.join(self.raiz, 'salida')
        return sorted(os.path.join(base, d) for d in os.listdir(base) if d[:1].isdigit())

    def traza(self, carpeta=None):
        with open(os.path.join(carpeta or self.corridas()[-1], 'local_only', TR.ARCHIVO), encoding='utf-8') as fh:
            return fh.read()

    def ultimo(self):
        with open(os.path.join(self.raiz, 'salida', TR.ULTIMO), encoding='utf-8') as fh:
            return fh.read()

    def assert_plantillas(self, texto, plantillas=TR.PLANTILLAS):
        self.assertTrue(texto.endswith('\n'))
        for linea in texto.splitlines():
            self.assertIsNotNone(TR.plantilla_de(linea, plantillas), linea)


class TestFormato(Base):
    """D77: cabecera, previa, entrada, inicio y fin por archivo y la línea final, todas con plantilla."""

    def test_corrida_con_un_archivo_omitido(self):
        self.escribir('a.txt', captura())
        self.escribir('b.docx', DANADO)
        codigo, out, err = self.correr()
        self.assertEqual(codigo, 2, out + err)
        texto = self.traza()
        self.assert_plantillas(texto)
        lineas = texto.splitlines()
        self.assertEqual([TR.plantilla_de(ln) for ln in lineas], [
            'CABECERA', 'AMBIENTE', 'PREVIA_SIN_LISTA', 'ENTRADA', 'INICIO', 'FIN_ARCHIVO', 'INICIO', 'FIN_ARCHIVO',
            'FIN_2'])
        self.assertTrue(lineas[0].startswith('ConfigParser %s (Netcap %s, ACP %s) · Python %d.%d.%d (' % (
            (O.__version__, netcap.__version__, O.fmc_acp.__version__) + tuple(sys.version_info[:3]))), lineas[0])
        self.assertIn(' · ruta del kit: %d caracteres · sincronizada: no' % len(self.raiz), lineas[1])
        a, b = captura().encode('utf-8'), DANADO.encode('utf-8')
        cuerpo = sin_tiempo(lineas[3:])
        self.assertEqual(cuerpo[0], 'entrada: 2 archivos (docx 1, txt 1), %s' % TR.tamano(len(a) + len(b)))
        self.assertEqual(cuerpo[1], 'inicio archivo 1 (txt, %s, %s)' % (TR.tamano(len(a)),
                                                                       hashlib.sha256(a).hexdigest()[:8]))
        self.assertTrue(re.match(r'fin archivo 1: parsed, 1 equipo, [0-9]+\.[0-9] s\Z', cuerpo[2]), cuerpo[2])
        self.assertEqual(cuerpo[3], 'inicio archivo 2 (docx, %d B, %s)' % (len(b), hashlib.sha256(b).hexdigest()[:8]))
        self.assertTrue(cuerpo[4].startswith('fin archivo 2: skipped_corrupted, 0 equipos, '), cuerpo[4])
        self.assertEqual(cuerpo[5], 'fin: código 2 (paquete generado; 1 archivos omitidos o con error)')
        with zipfile.ZipFile(os.path.join(self.corridas()[-1], 'export.zip')) as z:
            self.assertFalse([n for n in z.namelist() if TR.ARCHIVO in n])
        self.assertEqual(self.ultimo().split(' · ')[:3], ['sin error', 'procesar', 'ConfigParser ' + O.__version__])

    def test_error_por_archivo_ref_en_consola_y_pila_en_traza(self):
        self.escribir('a.txt', captura())
        self.escribir('b.txt', captura('lab-sw-02', '192.0.2.11'))
        with falla_en('b.txt', ValueError('simulada')):
            codigo, out, err = self.correr()
        self.assertEqual(codigo, 2, out + err)
        texto = self.traza()
        self.assert_plantillas(texto)
        exc = [ln for ln in texto.splitlines() if TR.plantilla_de(ln) == 'EXCEPCION']
        self.assertEqual(len(exc), 1)
        ref = re.search(r'\[ref (\S+), huella ([A-Z2-7]{6})\]', exc[0]).group(1)
        self.assertTrue(re.match(r'corrida:[0-9]+@%s\Z' % re.escape(O.__version__), ref), ref)
        self.assertIn('excepción ValueError [ref %s, ' % ref, exc[0])
        self.assertIn('  - b.txt: error [ref %s]\n' % ref, out)
        pila = [ln.strip() for ln in texto.splitlines() if TR.plantilla_de(ln) == 'PILA']
        self.assertTrue(pila[0].startswith('motor/netcap/corrida.py:process_file:'), pila)
        self.assertTrue(pila[-1].startswith('tests/test_traza.py:process:'), pila)
        self.assertIn('fin archivo 2: error, 0 equipos, ', texto)
        for nombre in ('files.csv', 'commands.csv'):
            with zipfile.ZipFile(os.path.join(self.corridas()[-1], 'export.zip')) as z:
                self.assertNotIn(ref, z.read('export/tables/' + nombre).decode('utf-8-sig'))

    def test_error_interno_ref_en_consola(self):
        self.escribir('a.txt', captura())
        with mock.patch.object(O, '_config', side_effect=RuntimeError('simulada')):
            codigo, out, err = self.correr()
        self.assertEqual(codigo, 1)
        m = re.search(r'^ERROR interno: RuntimeError en \w+ \(línea [0-9]+ del script\) \[ref (orquestador:[0-9]+@'
                      r'[0-9.]+)\]\. No se generó el paquete\.$', err, re.M)
        self.assertIsNotNone(m, err)
        with mock.patch.object(cli, 'run_pipeline', side_effect=KeyError('simulada')):
            codigo, out, err = self.correr()
        self.assertEqual(codigo, 1)
        self.assertTrue(re.search(r'ERROR interno: KeyError en \w+ \(línea [0-9]+ del script\) \[ref [a-z_]+:[0-9]+@',
                                  err), err)


class TestEG2_Referencia(Base):
    """EG2: referencia y huella estables entre corridas y entre raíces; pila sin rutas absolutas."""

    GUION = '''import os, sys
sys.dont_write_bytecode = True
kit = sys.argv[1]
sys.path.insert(0, kit)
from motor import traza
from motor.netcap.salidas import exportador
try:
    exportador.write_zip(os.path.join(kit, 'motor'), os.path.join(kit, 'no_existe', 'x.zip'))
except Exception as exc:
    marcos = traza.pila(exc)
    print(traza.tipo(exc))
    print(traza.referencia(marcos))
    print(traza.huella(traza.tipo(exc), marcos))
    print('\\n'.join(traza.lineas_pila(marcos)))
'''

    def test_dos_corridas_misma_ref_y_huella(self):
        self.escribir('a.txt', captura())
        lineas = []
        for _ in range(2):
            with falla_en('a.txt', ValueError('simulada')):
                codigo, out, err = self.correr()
            self.assertEqual(codigo, 2, out + err)
            texto = self.traza().splitlines()
            lineas.append(sin_tiempo([ln for ln in texto if TR.plantilla_de(ln) in ('EXCEPCION', 'PILA')]))
        self.assertEqual(len(self.corridas()), 2)
        self.assertEqual(lineas[0], lineas[1])
        self.assertGreaterEqual(len(lineas[0]), 3)

    def test_otra_raiz_en_otro_proceso(self):
        base = tempfile.mkdtemp(prefix='traza_eg2_')
        self.addCleanup(shutil.rmtree, base, True)
        guion = os.path.join(base, 'guion', 'eg2.py')
        os.makedirs(os.path.dirname(guion))
        with open(guion, 'w', encoding='utf-8') as fh:
            fh.write(self.GUION)
        kits = [copiar_kit(os.path.join(base, 'a')), copiar_kit(os.path.join(base, 'otra', 'ruta', 'mas', 'larga'))]
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONIOENCODING='utf-8')
        salidas = [subprocess.run([sys.executable, guion, kit], env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=120) for kit in kits + kits[:1]]
        textos = [s.stdout.decode('utf-8') for s in salidas]
        for s in salidas:
            self.assertEqual(s.returncode, 0, s.stderr.decode('utf-8', 'replace'))
        self.assertEqual(textos[0], textos[1])
        self.assertEqual(textos[0], textos[2])
        tipo, ref, firma = textos[0].splitlines()[:3]
        pila = textos[0].splitlines()[3:]
        self.assertEqual(tipo, 'FileNotFoundError')
        self.assertTrue(re.match(r'exportador:[0-9]+@%s\Z' % re.escape(O.__version__), ref), ref)
        self.assertTrue(re.match(r'[A-Z2-7]{6}\Z', firma), firma)
        llamada = [i for i, ln in enumerate(self.GUION.splitlines(), 1) if 'exportador.write_zip(' in ln][0]
        self.assertEqual(pila[0], '        <otro>:<module>:%d' % llamada)
        self.assertTrue(pila[1].startswith('        motor/netcap/salidas/exportador.py:write_zip:'), pila)
        self.assertTrue(pila[-1].startswith('        <python>/zipfile'), pila)
        for linea in pila:
            self.assertEqual(TR.plantilla_de(linea), 'PILA', linea)
        for kit in kits + [base, os.path.expanduser('~')]:
            self.assertNotIn(kit, textos[0])
        self.assertNotIn(':\\', textos[0])
        self.assertFalse(re.search(r'(^|\s)/', textos[0]), textos[0])

    def test_huella_sin_numeros_de_linea(self):
        marcos = [('motor/netcap/corrida.py', 'process_file', 244), ('<python>/zipfile', '__init__', 10)]
        otra = [('motor/netcap/corrida.py', 'process_file', 250), ('<python>/zipfile', '__init__', 99)]
        self.assertEqual(TR.huella('ValueError', marcos), TR.huella('ValueError', otra))
        self.assertNotEqual(TR.huella('ValueError', marcos), TR.huella('KeyError', marcos))
        self.assertNotEqual(TR.huella('ValueError', marcos), TR.huella('ValueError', marcos[:1]))
        self.assertEqual(TR.referencia(otra), 'corrida:250@%s' % O.__version__)

    def test_rutas_tipos_y_huecos(self):
        self.assertEqual(TR._ruta(os.path.join(TR.KIT, 'motor', 'netcap', 'corrida.py')), 'motor/netcap/corrida.py')
        self.assertEqual(TR._ruta(os.path.join(TR.KIT, 'procesar.py')), 'procesar.py')
        self.assertEqual(TR._ruta(os.path.join(TR.STDLIB, 'json', 'decoder.py')), '<python>/json/decoder')
        self.assertEqual(TR._ruta('<frozen importlib._bootstrap>'), '<python>/importlib/_bootstrap')
        self.assertEqual(TR._ruta(os.path.join(TR.STDLIB, 'site-packages', 'x.py')), '<otro>')
        self.assertEqual(TR._ruta(os.path.join(TR.KIT, 'python', 'Lib', 'x.py')), '<otro>')
        self.assertEqual(TR._ruta(os.path.join(os.sep, 'otra', 'cosa.py')), '<otro>')
        self.assertEqual(TR._ruta('<string>'), '<otro>')
        self.assertEqual(TR.tipo(ValueError()), 'ValueError')
        self.assertEqual(TR.tipo(zipfile.BadZipFile()), 'zipfile.BadZipFile')
        self.assertEqual(TR.tipo(netcap.FatalError('x')), 'FatalError')
        self.assertEqual(TR.tipo(P.ErrorConfig('CFG-01', 'x')), 'ErrorConfig')
        self.assertEqual(TR.tipo(type('Zq7Clase', (Exception,), {})()), TR.OTRA_EXCEPCION)
        self.assertIsNone(TR.plantilla_de('00:00.0 previa: correcta (copia íntegra: 1.2.3.4 archivos)'))
        self.assertIsNone(TR.plantilla_de('ConfigParser 1.6.1.2 · cabecera incompleta (ValueError)'))
        self.assertIsNone(TR.plantilla_de('        /home/x/motor/a.py:f:1'))


class TestEG3_CorridaCortada(Base):
    """EG3: proceso real cortado mientras procesa el tercer archivo: la traza termina en su línea de inicio."""

    GUION = '''import os, sys, time
sys.dont_write_bytecode = True
kit, marca = sys.argv[1], sys.argv[2]
sys.path.insert(0, kit)
from motor import orquestador
from motor.netcap import corrida
ORIGINAL = corrida.FileProcessor
class Lento(ORIGINAL):
    def process(self):
        if self.info.name.startswith('c_'):
            open(marca, 'w').close()
            time.sleep(300)
        return ORIGINAL.process(self)
corrida.FileProcessor = Lento
sys.exit(orquestador.main(kit))
'''

    def test_cortada_en_el_archivo_en_curso(self):
        base = tempfile.mkdtemp(prefix='traza_eg3_')
        self.addCleanup(shutil.rmtree, base, True)
        kit = copiar_kit(os.path.join(base, 'kit'))
        os.makedirs(os.path.join(kit, 'entrada'))
        os.makedirs(os.path.join(kit, 'config'))
        for i, nombre in enumerate(('a_sw.txt', 'b_sw.txt', 'c_sw.txt', 'd_sw.txt'), 1):
            with open(os.path.join(kit, 'entrada', nombre), 'w', encoding='utf-8') as fh:
                fh.write(captura('lab-sw-%02d' % i, '192.0.2.%d' % (10 + i)))
        guion, marca = os.path.join(base, 'eg3.py'), os.path.join(base, 'en_c.marca')
        with open(guion, 'w', encoding='utf-8') as fh:
            fh.write(self.GUION)
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONIOENCODING='utf-8')
        proc = subprocess.Popen([sys.executable, guion, kit, marca], env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            limite = time.time() + 120
            while not os.path.exists(marca) and proc.poll() is None and time.time() < limite:
                time.sleep(0.1)
            self.assertTrue(os.path.exists(marca), 'el proceso no llegó al tercer archivo')
        finally:
            proc.kill()
            proc.wait(60)
        corridas = [d for d in os.listdir(os.path.join(kit, 'salida')) if d[:1].isdigit()]
        self.assertEqual(len(corridas), 1)
        texto = self.traza(os.path.join(kit, 'salida', corridas[0]))
        self.assert_plantillas(texto)
        lineas = texto.splitlines()
        self.assertEqual(TR.plantilla_de(lineas[-1]), 'INICIO', lineas[-1])
        self.assertTrue(sin_tiempo(lineas[-1:])[0].startswith('inicio archivo 3 (txt, '), lineas[-1])
        self.assertEqual(sum(1 for ln in lineas if TR.plantilla_de(ln) == 'FIN_ARCHIVO'), 2)
        self.assertFalse(os.path.exists(os.path.join(kit, 'salida', corridas[0], 'local_only', O.CONSOLA)))


class TestEG6_Determinismo(Base):
    """EG6: export.zip idéntico byte a byte con el observador y sin él (también con secretos y un error)."""

    def correr_netcap(self, salida, observador):
        opts = O._opciones(self.raiz, ['--input', os.path.join(self.raiz, 'entrada'), '--output', salida])
        opts.run_time = HORA
        opts.observer = observador
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with falla_en('c.txt', ValueError('simulada')):
                run, codigo = netcap.run_guarded(opts)
        self.assertEqual(codigo, 2)
        with open(run.zip_path, 'rb') as fh:
            return fh.read()

    def test_zip_identico(self):
        shutil.copy(os.path.join(T.MUESTRAS, 'inputs', '01_ftd_lab-ftd-01.txt'), os.path.join(self.raiz, 'entrada'))
        self.escribir('b.txt', captura())
        self.escribir('c.txt', captura('lab-sw-02', '192.0.2.11'))
        traza = TR.Traza(self.raiz, 'procesar')
        con = self.correr_netcap(os.path.join(self.raiz, 'con'), traza)
        sin = self.correr_netcap(os.path.join(self.raiz, 'sin'), None)
        self.assertEqual(hashlib.sha256(con).hexdigest(), hashlib.sha256(sin).hexdigest())
        self.assertTrue(os.path.isfile(os.path.join(self.raiz, 'con', 'local_only', TR.ARCHIVO)))
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'sin', 'local_only', TR.ARCHIVO)))
        self.assertEqual(sum(1 for ln in traza.lineas if TR.plantilla_de(ln) == 'INICIO'), 3)
        self.assertIsNotNone(traza.depurar)


class TestEG9_SinCodigo3(Base):
    """EG9: un secreto registrado (contraseña) que la traza escribe en la pila de un error por archivo y que no está
    en el paquete."""

    def preparar(self):
        self.escribir('a.txt', captura(extra='username admin privilege 15 password 0 %s\n!\n' % SECRETO_PILA))
        self.escribir('b.txt', captura('lab-sw-02', '192.0.2.11'))
        return falla_en('b.txt', Zq7secreto_fn)

    def test_traza_no_provoca_codigo_3(self):
        with self.preparar():
            codigo, out, err = self.correr()
        self.assertEqual(codigo, 2, out + err)
        self.assertIn('Verificación de secretos por valor: OK', out)
        texto = self.traza()
        self.assertNotIn(SECRETO_PILA, texto)
        self.assertIn('tests/test_traza.py:<REDACTED:', texto)   # la depuración de run.log
        self.assertEqual(TR.plantilla_de(texto.splitlines()[-1]), 'FIN_2')

    def test_control_sin_defensas_si_hay_codigo_3(self):
        """Sin la depuración ni la exclusión del autochequeo, el mismo caso da código 3: la prueba de arriba mide."""
        escanear = autochequeo.SecretValueCheck.scan
        with self.preparar(), mock.patch.object(pipeline, '_observer_scrub', lambda run: (lambda texto: texto)), \
                mock.patch.object(autochequeo.SecretValueCheck, 'scan',
                                  lambda self_, root, only=None, skip=None: escanear(self_, root, only)):
            codigo, out, err = self.correr()
        self.assertEqual(codigo, 3, out + err)
        self.assertIn(SECRETO_PILA, self.traza())


class TestEG13_UltimoError(Base):
    """EG13 y D77b."""

    def setUp(self):
        super(TestEG13_UltimoError, self).setUp()
        self.escribir('a.txt', captura())
        os.makedirs(os.path.join(self.raiz, 'salida'))

    def test_error_con_ref_luego_sin_error(self):
        with mock.patch.object(O, '_seudonimos', side_effect=RuntimeError(MARCA_EXC)):
            codigo, out, err = self.correr()
        self.assertEqual(codigo, 1)
        ref = re.search(r'\[ref (\S+)\]', err).group(1)
        ultimo = self.ultimo()
        self.assert_plantillas(ultimo, TR.PLANTILLAS_ULTIMO)
        self.assertEqual(TR.plantilla_de(ultimo.strip(), TR.PLANTILLAS_ULTIMO), 'ULTIMO_ERROR_REF')
        self.assertTrue(ultimo.startswith('error COR-03 · procesar · ConfigParser %s · ' % O.__version__), ultimo)
        self.assertIn(' · ref %s · huella ' % ref, ultimo)
        self.assertEqual(os.listdir(os.path.join(self.raiz, 'salida')), [TR.ULTIMO])   # sin temporales
        codigo, out, err = self.correr()
        self.assertEqual(codigo, 0, out + err)
        self.assertTrue(self.ultimo().startswith('sin error · procesar · '))
        self.assertEqual(TR.plantilla_de(self.ultimo().strip(), TR.PLANTILLAS_ULTIMO), 'ULTIMO_SIN_ERROR')

    def test_comprobar_con_el_parametro_no_lo_toca(self):
        with mock.patch.object(O, '_config', side_effect=RuntimeError('simulada')):
            self.assertEqual(self.correr()[0], 1)
        antes = self.ultimo()
        with mock.patch.object(O, '_config', side_effect=P.ErrorConfig('CFG-01', 'simulada')):
            self.assertEqual(self.correr(O.comprobar, ultimo_error=False)[0], 1)
        self.assertEqual(self.correr(O.comprobar, ultimo_error=False)[0], 0)
        self.assertEqual(self.ultimo(), antes)
        with mock.patch.object(O, '_config', side_effect=P.ErrorConfig('CFG-01', 'simulada')):
            self.assertEqual(self.correr(O.comprobar)[0], 1)
        self.assertTrue(self.ultimo().startswith('error CFG-01 · comprobar · '), self.ultimo())
        self.assertEqual(TR.plantilla_de(self.ultimo().strip(), TR.PLANTILLAS_ULTIMO), 'ULTIMO_ERROR')

    def test_salida_sin_escritura_no_falla(self):
        os.makedirs(os.path.join(self.raiz, 'salida', '%s.%d.tmp' % (TR.ULTIMO, os.getpid())))
        with mock.patch.object(O, '_config', side_effect=P.ErrorConfig('CFG-01', 'simulada')):
            codigo, out, err = self.correr()
        self.assertEqual((codigo, err), (1, 'ERROR [CFG-01]: simulada\n'))
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'salida', TR.ULTIMO)))

    def test_sin_salida_no_la_crea(self):
        shutil.rmtree(os.path.join(self.raiz, 'salida'))
        with mock.patch.object(O, '_config', side_effect=P.ErrorConfig('CFG-01', 'simulada')):
            self.assertEqual(self.correr()[0], 1)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'salida')))


class TestFuga(Base):
    """Marcas en el nombre de archivo, el nombre de equipo, una IP del contenido y el mensaje de una excepción."""

    def test_ninguna_marca_en_traza_ni_ultimo_error(self):
        os.makedirs(os.path.join(self.raiz, 'salida'))
        self.escribir('%s_sw.txt' % MARCA_ARCHIVO, captura(MARCA_EQUIPO, MARCA_IP))
        self.escribir('%s_falla.txt' % MARCA_ARCHIVO, captura('lab-sw-02', '192.0.2.11'))
        mensaje = '%s %s %s %s' % (MARCA_EXC, MARCA_EQUIPO, MARCA_IP, self.raiz)
        with falla_en('_falla', ValueError(mensaje)):
            codigo, out, err = self.correr()
        self.assertEqual(codigo, 2, out + err)
        self.assertIn(MARCA_EQUIPO, out + err)   # la consola sí los muestra: la traza no
        traza = self.traza()
        with mock.patch.object(O, '_seudonimos', side_effect=RuntimeError(mensaje)):
            self.assertEqual(self.correr()[0], 1)
        ultimo = self.ultimo()
        self.assert_plantillas(traza)
        self.assert_plantillas(ultimo, TR.PLANTILLAS_ULTIMO)
        for texto in (traza, ultimo):
            for marca in (MARCA_ARCHIVO, MARCA_EQUIPO, MARCA_IP, MARCA_EXC, '198.51.100', self.raiz, T.RAIZ,
                          os.path.expanduser('~'), tempfile.gettempdir()):
                self.assertNotIn(marca.lower(), texto.lower())


# --- 161-D2: gancho por comando (D78) -------------------------------------------------------------------------------

ENCONTRAR = segmentacion.find_parser


def _roto(bloque, equipo, contexto):
    raise ValueError(MARCA_EXC)   # el mensaje nunca debe salir


def falla_en_show_version():
    """segmentacion.find_parser con un parser que lanza para «show version» (falla forzada de un parser)."""
    def buscar(familia, comando):
        func, validado = ENCONTRAR(familia, comando)
        return (_roto, validado) if func is not None and func.__name__ == 'parse_cisco_show_version' else (
            func, validado)
    return mock.patch.object(segmentacion, 'find_parser', buscar)


class TestGanchoPorComando(Base):
    """La falla de un parser deja tipo, referencia, huella y pila en la traza; export.zip y la consola no cambian y
    sin observador Netcap se comporta igual."""

    def setUp(self):
        super().setUp()
        self.escribir('a.txt', captura('lab-sw-07'))
        self.escribir('b.txt', captura('lab-sw-08', '192.0.2.11'))

    def correr_netcap(self, salida, observador):
        opts = O._opciones(self.raiz, ['--input', os.path.join(self.raiz, 'entrada'), '--output', salida])
        opts.run_time = HORA
        opts.observer = observador
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with falla_en_show_version():
                run, codigo = netcap.run_guarded(opts)
        with open(run.zip_path, 'rb') as fh:
            return codigo, hashlib.sha256(fh.read()).hexdigest()

    def test_tipo_referencia_huella_y_pila_con_el_mismo_zip(self):
        traza = TR.Traza(self.raiz, 'procesar')
        con = self.correr_netcap(os.path.join(self.raiz, 'con'), traza)
        self.assertEqual(con, self.correr_netcap(os.path.join(self.raiz, 'sin'), None))
        lineas = traza.lineas
        nombres = [TR.plantilla_de(ln) for ln in lineas]
        self.assertNotIn(None, nombres)
        self.assertEqual(nombres.count('EXCEPCION_COMANDO'), 2)   # uno por archivo
        i = nombres.index('EXCEPCION_COMANDO')
        linea = sin_tiempo([lineas[i]])[0]
        self.assertRegex(linea, r'excepción en un comando del archivo 1: ValueError \[ref segmentacion:([0-9]+)@%s, '
                                r'huella [A-Z2-7]{6}\]\Z' % re.escape(O.__version__))
        self.assertEqual(nombres[i - 1], 'INICIO')
        self.assertTrue(lineas[i + 1].startswith('        motor/netcap/segmentacion.py:_close_block:'), lineas[i + 1])
        self.assertTrue(lineas[i + 2].startswith('        tests/test_traza.py:_roto:'), lineas[i + 2])
        self.assertNotIn(MARCA_EXC, '\n'.join(lineas))
        numero = int(re.search(r'ref segmentacion:([0-9]+)@', linea).group(1))
        with open(segmentacion.__file__, encoding='utf-8') as fh:
            self.assertIn('res = b.parser(b, dev, ctx)', fh.read().split('\n')[numero - 1])

    def correr_main(self):
        with falla_en_show_version():
            codigo, out, err = self.correr()
        # lo que cambia entre dos corridas iguales: carpeta, huellas, duraciones y espacio libre
        consola = re.sub(r'[0-9]{8}_[0-9]{6}(?:_[0-9]+)?|[0-9a-f]{64}|[0-9]+\.[0-9]+ s\b|[0-9]+ MB\b', 'X',
                         out + err)
        return codigo, consola, self.traza()

    def test_consola_igual_y_traza_termina_como_hoy(self):
        codigo, consola, texto = self.correr_main()
        with mock.patch.object(segmentacion, 'observe', lambda *a, **k: None):   # como antes de 161-D2
            codigo_antes, consola_antes, texto_antes = self.correr_main()
        self.assertEqual((codigo, consola), (codigo_antes, consola_antes))
        self.assertNotIn('excepción en un comando', consola)
        self.assert_plantillas(texto)
        ultima = texto.splitlines()[-1]
        self.assertTrue(TR.plantilla_de(ultima).startswith('FIN_'), ultima)
        self.assertEqual(TR.plantilla_de(ultima), TR.plantilla_de(texto_antes.splitlines()[-1]))
        self.assertIn('excepción en un comando del archivo', texto)
        self.assertNotIn('excepción en un comando del archivo', texto_antes)


if __name__ == '__main__':
    unittest.main()
