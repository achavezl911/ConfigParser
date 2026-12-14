# -*- coding: utf-8 -*-
"""Códigos de motivo y textos nuevos (1.6.1, 161-B; DISENO_DIAGNOSTICO_161.md §1.2, DISENO_PARCHES_161.md §5.6).

- Todo ErrorConfig del producto (guiones de la raíz y motor/) lleva un código del catálogo (motor/motivos.py), y un
  código no se usa para motivos distintos (todas sus llamadas usan la misma plantilla de texto).
- La consola los muestra como «ERROR [PRE-02]: <texto>»; los FatalError de Netcap que muestra el orquestador llevan
  el código genérico CFG-07.
- Los textos nuevos de COPIA_DANADA y AUTOPRUEBA_FALLA son exactos y «Vuelva a copiar la carpeta» ya no está en motor/.
- 161-C: todo aviso de la previa lleva su código («Aviso [PRE-09]: …» en adelante) y toda salida con código 1 o 4
  tiene el suyo (PRE, CFG o COR) en salida/ultimo_error.txt; el cifrado no hecho dice «ERROR [COR-01]: …».

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import ast
import collections
import contextlib
import io
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import diario_parches as D  # noqa: E402
from motor import marca as M  # noqa: E402
from motor import motivos  # noqa: E402
from motor import orquestador as O  # noqa: E402
from motor import previa as P  # noqa: E402
from motor import cifrado as C  # noqa: E402
from motor import traza as TR  # noqa: E402
from motor import ubicacion as U  # noqa: E402
from tests.test_cifrado import generar  # noqa: E402

CODIGO = re.compile(r'^(PRE|CFG|COR|PAR)-[0-9]{2}$')
TEXTO_COPIA = ('The ConfigParser copy is incomplete or damaged (%s). Do not copy anything over the folder or delete '
               'it: you would lose your configuration. Run diagnostico.cmd and follow the field guide, section '
               '"Reinstall without losing data".')


def _producto():
    """{ruta relativa: fuente} de los .py del producto: los de la raíz y todo motor/ (sin __pycache__)."""
    rutas = [n for n in os.listdir(RAIZ) if n.endswith('.py')]
    for base, dirs, nombres in os.walk(os.path.join(RAIZ, 'motor')):
        dirs[:] = sorted(d for d in dirs if d != '__pycache__')
        rutas += [os.path.relpath(os.path.join(base, n), RAIZ).replace(os.sep, '/') for n in nombres
                  if n.endswith('.py')]
    out = {}
    for rel in sorted(rutas):
        with open(os.path.join(RAIZ, *rel.split('/')), encoding='utf-8') as fh:
            out[rel] = fh.read()
    return out


def _nombre(nodo):
    if isinstance(nodo, ast.Name):
        return nodo.id
    if isinstance(nodo, ast.Attribute):
        return nodo.attr
    return None


def _plantilla(nodo):
    """La plantilla del texto: el operando izquierdo de «%», el nombre de la constante, el literal o la expresión."""
    if isinstance(nodo, ast.BinOp) and isinstance(nodo.op, ast.Mod):
        return _plantilla(nodo.left)
    if isinstance(nodo, (ast.Name, ast.Attribute)):
        return _nombre(nodo)
    if isinstance(nodo, ast.Constant):
        return nodo.value
    return ast.dump(nodo)


def _llamadas():
    """[(ruta:línea, nodo Call)] de cada ErrorConfig(...) del producto."""
    out = []
    for rel, fuente in _producto().items():
        for nodo in ast.walk(ast.parse(fuente)):
            if isinstance(nodo, ast.Call) and _nombre(nodo.func) == 'ErrorConfig':
                out.append(('%s:%d' % (rel, nodo.lineno), nodo))
    return out


def _orq(funcion, raiz):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        codigo = funcion(raiz)
    return codigo, out.getvalue(), err.getvalue()


class TestCatalogo(unittest.TestCase):

    def test_catalogo(self):
        codigos = [c for c, _ in motivos.CATALOGO]
        descripciones = [d for _, d in motivos.CATALOGO]
        self.assertEqual(len(set(codigos)), len(codigos))                 # sin códigos repetidos
        self.assertEqual(len(set(descripciones)), len(descripciones))     # ni dos códigos para un mismo motivo
        self.assertEqual(motivos.DESCRIPCION, dict(motivos.CATALOGO))
        for codigo, descripcion in motivos.CATALOGO:
            with self.subTest(codigo=codigo):
                self.assertRegex(codigo, CODIGO)
                self.assertTrue(descripcion.strip())
                self.assertNotIn('\n', descripcion)                      # una línea
        for prefijo in ('PRE', 'CFG', 'COR', 'PAR'):   # numeración seguida desde 01, por grupo
            numeros = [int(c[4:]) for c in codigos if c.startswith(prefijo)]
            self.assertEqual(numeros, list(range(1, len(numeros) + 1)))

    def test_cada_error_config_lleva_un_codigo_del_catalogo(self):
        llamadas = _llamadas()
        self.assertGreaterEqual(len(llamadas), 25)
        archivos = {donde.split(':')[0] for donde, _ in llamadas}
        self.assertLessEqual({'motor/previa.py', 'motor/orquestador.py', 'motor/marca.py',
                              'motor/diario_parches.py'}, archivos)
        usados = set()
        for donde, nodo in llamadas:
            with self.subTest(donde=donde):
                self.assertEqual((len(nodo.args), nodo.keywords), (2, []))
                primero = nodo.args[0]
                self.assertIsInstance(primero, ast.Constant)              # literal: se ve junto al raise
                self.assertIn(primero.value, motivos.DESCRIPCION)
                usados.add(primero.value)
        # ningún código del catálogo sin uso: los avisos, COR y PAR (aplicador de parches) no son ErrorConfig
        self.assertEqual(usados, set(motivos.DESCRIPCION) - set(motivos.AVISOS) - set(motivos.CORRIDA)
                         - set(motivos.PARCHE))

    def test_un_codigo_no_se_usa_para_motivos_distintos(self):
        plantillas = collections.defaultdict(set)
        for donde, nodo in _llamadas():
            plantillas[nodo.args[0].value].add(_plantilla(nodo.args[1]))
        for codigo, usadas in sorted(plantillas.items()):
            with self.subTest(codigo=codigo):
                self.assertEqual(len(usadas), 1, usadas)

    def test_error_config(self):
        exc = P.ErrorConfig('PRE-02', 'texto')
        self.assertEqual((exc.codigo, str(exc)), ('PRE-02', 'texto'))
        self.assertIs(O.ErrorConfig, P.ErrorConfig)
        with self.assertRaises(TypeError):
            P.ErrorConfig('sin código')


class TestConsola(unittest.TestCase):

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='motivos_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        os.makedirs(os.path.join(self.raiz, 'entrada'))
        os.makedirs(os.path.join(self.raiz, 'config'))
        with open(os.path.join(self.raiz, 'entrada', P.CAPTURA_NOMBRE), 'w', encoding='ascii') as fh:
            fh.write(P.CAPTURA)

    def test_formato(self):
        for funcion, interna in ((O.main, '_correr'), (O.comprobar, '_comprobar')):
            with self.subTest(funcion=funcion.__name__), \
                    mock.patch.object(O, interna, side_effect=P.ErrorConfig('CFG-09', 'texto de hoy')):
                codigo, out, err = _orq(funcion, self.raiz)
            self.assertEqual((codigo, err), (1, 'ERROR [CFG-09]: texto de hoy\n'))

    def test_fatal_error_de_netcap_codigo_generico(self):
        """Un mapa que Netcap rechaza (FatalError traducido por el orquestador): CFG-07, en procesar y comprobar."""
        with open(os.path.join(self.raiz, 'config', 'zones_map.csv'), 'w', encoding='ascii') as fh:
            fh.write('a,b,c\n1,2,3\n')
        for funcion in (O.main, O.comprobar):
            with self.subTest(funcion=funcion.__name__):
                codigo, out, err = _orq(funcion, self.raiz)
                self.assertEqual(codigo, 1, out + err)
                self.assertTrue(err.startswith('ERROR [CFG-07]: config/zones_map.csv must have the columns '), err)

    def test_sin_entradas(self):
        os.remove(os.path.join(self.raiz, 'entrada', P.CAPTURA_NOMBRE))
        codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 1, out + err)
        self.assertTrue(err.startswith('ERROR [CFG-09]: There are no files in '), err)


class TestTextos(unittest.TestCase):

    def test_pre01_tres_copias_iguales(self):
        """EN-D: procesar.py y comprobar.py repiten el texto de PRE-01 (motor/ puede no importarse)."""
        import importlib.util
        textos = []
        for nombre in ('procesar', 'comprobar'):
            spec = importlib.util.spec_from_file_location('_en_d_' + nombre, os.path.join(RAIZ, nombre + '.py'))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            textos.append(mod.COPIA_DANADA)
        self.assertEqual(textos, [P.COPIA_DANADA % 'motor'] * 2)

    def test_textos_nuevos_exactos(self):
        self.assertEqual(P.COPIA_DANADA, TEXTO_COPIA)
        self.assertEqual(P.AUTOPRUEBA_FALLA, TEXTO_COPIA)
        self.assertEqual(M.EN_CURSO, 'Another ConfigParser run is in progress in this folder. Wait for it to finish '
                                     'or close its window, and run again.')
        self.assertEqual(D.PARCHE_A_MEDIAS % (D.CONTINUAR % '1.6.1'),
                         'A patch is half-applied or half-reverted. Run '
                         'historial_parches\\1.6.1\\CONTINUAR.cmd. Do not copy anything over the folder or delete it.')

    def test_frase_vieja_fuera_de_motor(self):
        """«Vuelva a copiar la carpeta» mandaba copiar encima y perder la configuración: ya no está en motor/."""
        vistos = 0
        for base, dirs, nombres in os.walk(os.path.join(RAIZ, 'motor')):
            dirs[:] = [d for d in dirs if d != '__pycache__']
            for nombre in nombres:
                with open(os.path.join(base, nombre), 'rb') as fh:
                    texto = fh.read().decode('utf-8', 'replace')
                vistos += 1
                with self.subTest(archivo=nombre):
                    self.assertNotIn('vuelva a copiar la carpeta', texto.lower())
        self.assertGreater(vistos, 40)


class TestCodigos161C(unittest.TestCase):
    """161-C: todo aviso de la previa tiene su código y toda salida con código 1 o 4, el suyo (ultimo_error.txt)."""

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='motivos161c_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        for carpeta in ('entrada', 'config', 'salida'):
            os.makedirs(os.path.join(self.raiz, carpeta))
        with open(os.path.join(self.raiz, 'entrada', P.CAPTURA_NOMBRE), 'w', encoding='ascii') as fh:
            fh.write(P.CAPTURA)

    def ultimo(self):
        with open(os.path.join(self.raiz, 'salida', TR.ULTIMO), encoding='utf-8') as fh:
            return fh.read().strip()

    def test_avisos_de_la_previa(self):
        self.assertEqual(motivos.AVISOS, ('PRE-09', 'PRE-10', 'PRE-11', 'PRE-12'))
        self.assertEqual(motivos.CORRIDA, ('COR-01', 'COR-02', 'COR-03'))
        aviso = re.compile(r'^Warning \[(PRE-[0-9]{2})\]: \S')
        textos = [U.AVISO % 'OneDrive', P.LINEA_SIN_SUMAS] + ['Warning [%s]: %s.' % (c, a) for a, c in
                                                               sorted(O.AVISOS_DESTINATARIOS.items())]
        textos += [O.CORTADA % 'salida', O.CORTADA_QUEDA % 'salida']   # W-06
        self.assertEqual(sorted(set(aviso.match(t).group(1) for t in textos)), list(motivos.AVISOS))
        # cada aviso que puede devolver previa.destinatarios (cifrado.AVISO_*) tiene su código
        self.assertEqual(set(O.AVISOS_DESTINATARIOS), {getattr(C, n) for n in dir(C) if n.startswith('AVISO')})
        # los tres en una corrida real: carpeta en OneDrive, sin SHA256SUMS.txt y un solo destinatario
        with open(os.path.join(self.raiz, 'config', P.DESTINATARIOS), 'w', encoding='ascii') as fh:
            fh.write(generar()[1] + '\n')
        with mock.patch.dict(os.environ, {'OneDrive': self.raiz}):
            codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 0, out + err)
        vistos = [ln for ln in (out + err).splitlines() if ln.startswith('Warning')]
        self.assertEqual([aviso.match(ln).group(1) for ln in vistos], ['PRE-09', 'PRE-10', 'PRE-11'], vistos)

    def assert_codigo(self, esperado, codigo, motivo, out, err):
        self.assertEqual(codigo, esperado, out + err)
        ultimo = self.ultimo()
        self.assertIsNotNone(TR.plantilla_de(ultimo, TR.PLANTILLAS_ULTIMO), ultimo)
        self.assertTrue(ultimo.startswith('error %s · procesar · ' % motivo), ultimo)
        self.assertIn(motivo, motivos.DESCRIPCION)
        self.assertNotIn('Zq7', ultimo)

    def test_salidas_con_codigo_1_o_4(self):
        cli = sys.modules['motor.netcap.cli']
        casos = (
            ('CFG-09 (sin entradas)', mock.patch.object(O, 'contar_entradas', return_value=0), 1, 'CFG-09', ''),
            ('PRE-03 (previa)', mock.patch.object(P, 'MINIMO_MB', 10 ** 12), 1, 'PRE-03', 'ERROR [PRE-03]: '),
            ('COR-01 (cifrado)', mock.patch.object(C, 'cifrar_archivo', side_effect=OSError('Zq7')), 4, 'COR-01',
             'ERROR [COR-01]: The output could not be encrypted (OSError)'),
            ('COR-02 (FatalError)', mock.patch.object(cli, 'run_pipeline', side_effect=O.netcap.FatalError('Zq7')),
             1, 'COR-02', 'ERROR: Zq7'),
            ('COR-03 (en Netcap)', mock.patch.object(cli, 'run_pipeline', side_effect=KeyError('Zq7')), 1, 'COR-03',
             'Internal ERROR: KeyError'),
            ('COR-03 (en el orquestador)', mock.patch.object(O, '_seudonimos', side_effect=OSError('Zq7')), 1,
             'COR-03', 'Internal ERROR: OSError'),
        )
        with open(os.path.join(self.raiz, 'config', P.DESTINATARIOS), 'w', encoding='ascii') as fh:
            fh.write(generar()[1] + '\n' + generar()[1] + '\n')
        for nombre, parche, esperado, motivo, consola in casos:
            with self.subTest(caso=nombre):
                with parche:
                    codigo, out, err = _orq(O.main, self.raiz)
                self.assert_codigo(esperado, codigo, motivo, out, err)
                self.assertTrue(err.startswith(consola), err)
                if motivo.startswith('COR-0') and motivo != 'COR-01':
                    self.assertIn(' · ref ', self.ultimo())
                if motivo == 'COR-03':
                    self.assertIn('[ref ', err)


CODIGO_RE = re.compile(r'\b(?:PRE|CFG|COR|PAR)-[0-9]{2}\b')


class TestCodigosDelDiagnostico(unittest.TestCase):

    def test_todo_codigo_literal_esta_en_el_catalogo(self):
        """161-D2: los códigos que escriben diagnostico.py, sus plantillas y la parte completa existen en CATALOGO."""
        catalogo = {c for c, _ in motivos.CATALOGO}
        vistos = set()
        for rel in ('diagnostico.py', 'diagnostico_plantillas.py', 'motor/diagnostico_completo.py'):
            with open(os.path.join(RAIZ, *rel.split('/')), encoding='utf-8') as fh:
                codigos = set(CODIGO_RE.findall(fh.read()))
            with self.subTest(archivo=rel):
                self.assertEqual(codigos - catalogo, set())
            vistos |= codigos
        self.assertGreaterEqual(vistos, {'PRE-01', 'PRE-02', 'PRE-05', 'PRE-07', 'PRE-08', 'PRE-09', 'PRE-10',
                                         'CFG-09', 'COR-01', 'COR-03'})

    def test_la_prueba_muerde(self):
        self.assertEqual(set(CODIGO_RE.findall("L('x', 'PRE-99') [CFG-01]")) - {c for c, _ in motivos.CATALOGO},
                         {'PRE-99'})


if __name__ == '__main__':
    unittest.main()
