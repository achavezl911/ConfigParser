# -*- coding: utf-8 -*-
"""Prueba estática de módulos en todo el producto (1.6.1, 161-A): lee el código con ast, no lo ejecuta.

Alcance (descubierto al correr): los .py de motor/ (con motor/netcap/**), los de la raíz del repositorio y los de
parche/** si la carpeta existe. No entran tests/ ni tools/.

Reglas, sobre el árbol sintáctico (ast, sin ast.unparse; compatible con Python 3.8):
  [importación] Nivel 0: solo ALLOWED_MODULES y __future__ (las listas de tests/netcap/test_netcap_parser.py),
                nunca FORBIDDEN_MODULES. Los guiones de la raíz pueden importar motor, salvo SIN_MOTOR (161-D2).
                EXCEPCIONES, por archivo: diagnostico_plantillas solo desde diagnostico.py.
                Las relativas solo en motor/ y sin salir de motor/.
                161-E1: un .py de parche/ importa además sus módulos hermanos (los .py de su misma carpeta) por
                nombre, y nunca motor ni nada de la raíz del kit (lo reemplaza mientras corre).
  [capas]       ARQUITECTURA.md §16.4: fuera de motor/netcap/ nada importa netcap ni .netcap…, salvo la fachada.
  [llamada]     FORBIDDEN_CALLS y os.system, os.popen, os.exec*, os.spawn*, os.kill (también os.startfile,
                os.posix_spawn* y os.killpg), llamadas o importadas con from os import.
  [entrada]     Un .py de la raíz (o de parche/ o parche/aplicador/) con if __name__ == '__main__' asigna
                sys.dont_write_bytecode = True antes de cualquier importación de motor o de un módulo hermano.

Las pruebas por módulo (test_previa, test_cifrado, test_cifrado_primitivas, tests/netcap) siguen como están.
Ejecutar desde la raíz: python -m unittest tests.test_modulos
"""

import ast
import os
import shutil
import tempfile
import unittest
from unittest import mock

from tests.netcap.test_netcap_parser import ALLOWED_MODULES, FORBIDDEN_CALLS, FORBIDDEN_MODULES

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACHADA = 'motor/netcap_parser.py'

# Excepciones declaradas: {archivo: {módulo de nivel 0: motivo en una línea}}. Nunca un módulo de FORBIDDEN_MODULES.
EXCEPCIONES = {
    'motor/orquestador.py': {'configparser': 'lee config/opciones.ini',
                             'time': 'pausa entre reintentos al leer export.zip (W-07)'},
    'motor/cifrado_primitivas.py': {'struct': 'empaqueta y desempaqueta enteros de las primitivas de cifrado'},
    'diagnostico.py': {'diagnostico_plantillas': 'sus plantillas y el validador, en la raíz y sin motor (161-D2)'},
    'motor/fmc_acp.py': {
        'time': 'sello de fecha UTC (time.gmtime) de la herramienta ACP',
        'bisect': 'subsecuencia creciente máxima en _lis (hallado en 161-A)',
        'tkinter': 'modo ventana de la herramienta suelta (gui_mode, main sin argumentos); el producto no lo usa '
                   '(hallado en 161-A)',
    },
    'parche/aplicador/ap_reintentos.py': {'time': 'pausa entre reintentos (161-E2)'},
}

SIN_MOTOR = ('diagnostico_plantillas.py',)   # 161-D2: se importa con la copia dañada o mezclada

ENTRADAS_PARCHE = ('parche', 'parche/aplicador')   # 161-E1: carpetas de parche/ con puntos de entrada
TAMANO_MAXIMO = 25600   # 161-E1: cada .py de parche/, 25 KB como máximo
LLAMADAS_OS = ('system', 'popen', 'startfile')
PREFIJOS_OS = ('exec', 'spawn', 'posix_spawn', 'kill')


def archivos(raiz=RAIZ):
    """{ruta relativa con '/': texto} de cada .py del alcance."""
    rutas = [n for n in os.listdir(raiz) if n.endswith('.py') and os.path.isfile(os.path.join(raiz, n))]
    for carpeta in ('motor', 'parche'):
        for base, dirs, nombres in os.walk(os.path.join(raiz, carpeta)):
            dirs[:] = sorted(d for d in dirs if d != '__pycache__')
            rutas += [os.path.relpath(os.path.join(base, n), raiz).replace(os.sep, '/')
                      for n in nombres if n.endswith('.py')]
    out = {}
    for rel in sorted(rutas):
        with open(os.path.join(raiz, *rel.split('/')), encoding='utf-8') as fh:
            out[rel] = fh.read()
    return out


def hermanos(ruta, raiz=RAIZ):
    """161-E1: los módulos que un .py de parche/ puede importar por nombre: los .py de su misma carpeta en el
    repositorio (vacío fuera de parche/ o si la carpeta no existe)."""
    partes = ruta.split('/')
    if partes[0] != 'parche':
        return set()
    try:
        nombres = os.listdir(os.path.join(raiz, *partes[:-1]))
    except OSError:
        return set()
    return {n[:-3] for n in nombres if n.endswith('.py')}


def _prohibida_os(nombre):
    return nombre in LLAMADAS_OS or nombre.startswith(PREFIJOS_OS)


def _es_main(prueba):
    """True si la condición es __name__ == '__main__' (en cualquier orden)."""
    if not (isinstance(prueba, ast.Compare) and len(prueba.ops) == 1 and isinstance(prueba.ops[0], ast.Eq)):
        return False
    lados = [prueba.left, prueba.comparators[0]]
    nombre = [x for x in lados if isinstance(x, ast.Name) and x.id == '__name__']
    texto = [x for x in lados if isinstance(x, ast.Constant) and x.value == '__main__']
    return bool(nombre and texto)


def _asigna_dont_write_bytecode(sentencia):
    return (isinstance(sentencia, ast.Assign) and isinstance(sentencia.value, ast.Constant)
            and sentencia.value.value is True
            and any(isinstance(t, ast.Attribute) and t.attr == 'dont_write_bytecode'
                    and isinstance(t.value, ast.Name) and t.value.id == 'sys' for t in sentencia.targets))


def _importaciones(arbol, ruta):
    """[(nodo, destinos, problema)] de cada importación. destinos: nombres absolutos desde la raíz, como listas
    (para 'from X import n', X + [n]); problema: texto si la relativa no se puede o sale de motor/."""
    partes = ruta.split('/')
    out = []
    for nodo in ast.walk(arbol):
        if isinstance(nodo, ast.Import):
            out.append((nodo, [a.name.split('.') for a in nodo.names], None))
        elif isinstance(nodo, ast.ImportFrom):
            mod = (nodo.module or '').split('.') if nodo.module else []
            if getattr(nodo, 'level', 0) == 0:
                base = mod
            elif partes[0] != 'motor' or nodo.level > len(partes) - 1:
                out.append((nodo, [], '%s:%d: [importación] la relativa sale de motor/: %s%s' % (
                    ruta, nodo.lineno, '.' * nodo.level, nodo.module or '')))
                continue
            else:
                base = partes[:len(partes) - nodo.level] + mod
            out.append((nodo, [base + [a.name] for a in nodo.names], None))
    return out


def problemas(fuente, ruta):
    """Problemas de un archivo (texto y ruta relativa a la raíz, con '/'). Lista vacía si está bien."""
    arbol = ast.parse(fuente)
    partes = ruta.split('/')
    propios = hermanos(ruta)
    permitidos = set(ALLOWED_MODULES) | {'__future__'} | set(EXCEPCIONES.get(ruta, ())) | propios
    if len(partes) == 1 and ruta not in SIN_MOTOR:
        permitidos.add('motor')
    if ruta == FACHADA:
        permitidos.add('netcap')   # modo suelto; el bloque de fachada lo revisa tests/netcap (TestStatic)
    probs = []
    alias_os = {'os'}
    lineas_motor = []
    for nodo, destinos, problema in _importaciones(arbol, ruta):
        if problema:
            probs.append(problema)
            continue
        if getattr(nodo, 'level', 0) == 0:
            nombres = [a.name for a in nodo.names] if isinstance(nodo, ast.Import) else [nodo.module]
            for nombre in nombres:
                tope = nombre.split('.')[0]
                if tope in FORBIDDEN_MODULES:
                    probs.append('%s:%d: [importación] prohibida: %s' % (ruta, nodo.lineno, nombre))
                elif tope not in permitidos:
                    probs.append('%s:%d: [importación] no permitida: %s' % (ruta, nodo.lineno, nombre))
                if tope == 'motor' or tope in propios:
                    lineas_motor.append(nodo.lineno)
            if isinstance(nodo, ast.Import):
                alias_os.update(a.asname for a in nodo.names if a.name == 'os' and a.asname)
            elif nodo.module == 'os':
                probs += ['%s:%d: [llamada] importa os.%s' % (ruta, nodo.lineno, a.name)
                          for a in nodo.names if _prohibida_os(a.name)]
        if ruta != FACHADA and not ruta.startswith('motor/netcap/'):
            for d in destinos:
                if d[0] == 'netcap' or d[:2] == ['motor', 'netcap']:
                    probs.append('%s:%d: [capas] importa el paquete netcap fuera de motor/netcap/: %s' % (
                        ruta, nodo.lineno, '.'.join(d)))
    for nodo in ast.walk(arbol):
        if isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name) and nodo.func.id in FORBIDDEN_CALLS:
            probs.append('%s:%d: [llamada] prohibida: %s' % (ruta, nodo.lineno, nodo.func.id))
        elif isinstance(nodo, ast.Attribute) and isinstance(nodo.value, ast.Name) and nodo.value.id in alias_os \
                and _prohibida_os(nodo.attr):
            probs.append('%s:%d: [llamada] prohibida: os.%s' % (ruta, nodo.lineno, nodo.attr))
    if len(partes) == 1 or '/'.join(partes[:-1]) in ENTRADAS_PARCHE:
        probs += _problemas_de_entrada(arbol, ruta, lineas_motor)
    return probs


def _problemas_de_entrada(arbol, ruta, lineas_motor):
    principal = [n for n in arbol.body if isinstance(n, ast.If) and _es_main(n.test)]
    if not principal:
        return []
    sentencias = list(arbol.body) + [s for n in principal for s in n.body]
    asigna = [s.lineno for s in sentencias if _asigna_dont_write_bytecode(s)]
    if not asigna:
        return ["%s: [entrada] tiene if __name__ == '__main__' y no asigna sys.dont_write_bytecode = True "
                "(en el módulo o en ese bloque)" % ruta]
    return ['%s:%d: [entrada] importa motor (o un módulo hermano) antes de sys.dont_write_bytecode = True' % (ruta, n)
            for n in sorted(lineas_motor) if n < min(asigna)]


def _con_regla(probs, regla):
    return [p for p in probs if '[%s]' % regla in p]


class TestModulosDelProducto(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.archivos = archivos()
        cls.problemas = {rel: problemas(fuente, rel) for rel, fuente in cls.archivos.items()}

    def test_alcance(self):
        for rel in ('procesar.py', 'comprobar.py', 'motor/__init__.py', 'motor/orquestador.py', FACHADA,
                    'motor/netcap/util.py', 'motor/netcap/parsers/cisco.py'):
            self.assertIn(rel, self.archivos)
        self.assertEqual([r for r in self.archivos if r.split('/')[0] in ('tests', 'tools')], [])
        self.assertEqual(os.path.isdir(os.path.join(RAIZ, 'parche')),
                         any(r.startswith('parche/') for r in self.archivos))

    def _sin(self, regla):
        for rel, probs in sorted(self.problemas.items()):
            with self.subTest(archivo=rel):
                self.assertEqual(_con_regla(probs, regla), [])

    def test_importaciones(self):
        self._sin('importación')

    def test_capas(self):
        self._sin('capas')

    def test_llamadas(self):
        self._sin('llamada')

    def test_puntos_de_entrada(self):
        self._sin('entrada')
        self.assertTrue(set(self.problemas) >= {'procesar.py', 'comprobar.py'})

    def test_sin_problemas_de_otra_clase(self):
        for rel, probs in sorted(self.problemas.items()):
            with self.subTest(archivo=rel):
                self.assertEqual(probs, [])

    def test_excepciones_vigentes(self):
        """Cada excepción declarada existe, se usa, tiene motivo de una línea y no es un módulo prohibido."""
        for rel, modulos in sorted(EXCEPCIONES.items()):
            self.assertIn(rel, self.archivos)
            usados = set()
            for nodo, destinos, _ in _importaciones(ast.parse(self.archivos[rel]), rel):
                if getattr(nodo, 'level', 0) == 0:
                    usados.update(d[0] for d in destinos)
            for modulo, motivo in sorted(modulos.items()):
                with self.subTest(archivo=rel, modulo=modulo):
                    self.assertNotIn(modulo, FORBIDDEN_MODULES)
                    self.assertNotIn(modulo, ALLOWED_MODULES)
                    self.assertIn(modulo, usados)
                    self.assertTrue(motivo.strip() and '\n' not in motivo)


ENTRADA_SIN = "import os\nimport sys\n\nif __name__ == '__main__':\n    from motor import orquestador\n" \
              "    sys.exit(orquestador.main(os.getcwd()))\n"
ENTRADA_TARDE = "import sys\nfrom motor import orquestador\nsys.dont_write_bytecode = True\n\n" \
                "if __name__ == '__main__':\n    sys.exit(orquestador.main())\n"
ENTRADA_BUENA = "import os\nimport sys\n\nsys.dont_write_bytecode = True\n\nif __name__ == '__main__':\n" \
                "    from motor import orquestador\n    sys.exit(orquestador.main(os.getcwd()))\n"
ENTRADA_EN_MAIN = "import sys\n\nif '__main__' == __name__:\n    sys.dont_write_bytecode = True\n" \
                  "    import motor.orquestador\n"
ENTRADA_EN_FUNCION = "import sys\n\ndef f():\n    sys.dont_write_bytecode = True\n\n" \
                     "if __name__ == '__main__':\n    f()\n"


class TestProblemasMuerde(unittest.TestCase):
    """La prueba de la prueba: problemas() marca lo sembrado y deja pasar lo permitido."""

    def assertMarca(self, regla, ruta, fuente):
        probs = problemas(fuente, ruta)
        self.assertTrue(_con_regla(probs, regla), 'no marcó [%s] en %s: %r -> %r' % (regla, ruta, fuente, probs))

    def _real(self, rel):
        with open(os.path.join(RAIZ, *rel.split('/')), encoding='utf-8') as fh:
            return fh.read()

    def test_marca_unicodedata_y_subprocess(self):
        for rel in ('motor/orquestador.py', 'motor/netcap/util.py', 'procesar.py', 'parche/aplicar.py'):
            for linea in ('import unicodedata', 'import subprocess', 'from subprocess import run'):
                with self.subTest(archivo=rel, linea=linea):
                    self.assertMarca('importación', rel, linea + '\n')
        for rel in ('motor/orquestador.py', 'motor/netcap/util.py', 'procesar.py'):   # sembrado en el texto real
            for linea in ('import unicodedata', 'import subprocess'):
                with self.subTest(sembrado=rel, linea=linea):
                    self.assertMarca('importación', rel, self._real(rel) + '\n' + linea + '\n')

    def test_marca_from_os_import_system_y_os_kill(self):
        for fuente in ('from os import system\n', 'from os import kill as k\n', 'import os\nos.kill(1, 0)\n',
                       'import os\nos.system("x")\n', 'import os\nos.popen("x")\n', 'import os\nos.execv("x", [])\n',
                       'import os\nos.spawnl(0, "x")\n', 'import os as o\no.system("x")\n',
                       'import os\nf = os.system\n', 'x = eval("1")\n', 'exec("x = 1")\n', 'compile("1", "", "eval")\n',
                       '__import__("os")\n'):
            for rel in ('motor/orquestador.py', 'procesar.py', 'parche/bases/x.py'):
                with self.subTest(archivo=rel, fuente=fuente):
                    self.assertMarca('llamada', rel, fuente)

    def test_marca_netcap_fuera_del_paquete(self):
        for rel, fuente in (('motor/orquestador.py', 'import netcap.util\n'),
                            ('motor/orquestador.py', 'from netcap import util\n'),
                            ('motor/orquestador.py', 'from .netcap import util\n'),
                            ('motor/orquestador.py', 'from .netcap.util import fs_path\n'),
                            ('motor/orquestador.py', 'from . import netcap\n'),
                            ('procesar.py', 'import netcap.util\n'),
                            ('procesar.py', 'from motor.netcap import util\n'),
                            ('procesar.py', 'import motor.netcap.util\n'),
                            ('parche/aplicar.py', 'import netcap.util\n')):
            with self.subTest(archivo=rel, fuente=fuente):
                self.assertMarca('capas', rel, fuente)

    def test_marca_entrada_sin_dont_write_bytecode(self):
        for rel in ('procesar.py', 'comprobar.py', 'parche/aplicar.py'):
            for fuente in (ENTRADA_SIN, ENTRADA_TARDE, ENTRADA_EN_FUNCION):
                with self.subTest(archivo=rel, fuente=fuente):
                    self.assertMarca('entrada', rel, fuente)
        real = self._real('procesar.py').replace('sys.dont_write_bytecode = True', 'pass')
        self.assertMarca('entrada', 'procesar.py', real)

    def test_marca_relativas_y_motor_fuera_de_lugar(self):
        for rel, fuente in (('motor/orquestador.py', 'from .. import tools\n'),
                            ('motor/netcap/util.py', 'from ... import tests\n'),
                            ('procesar.py', 'from . import motor\n'),
                            ('parche/aplicar.py', 'from .comun import x\n'),
                            ('motor/orquestador.py', 'import motor.previa\n'),
                            ('motor/previa.py', 'import configparser\n'),    # la excepción es solo de orquestador
                            ('motor/netcap/util.py', 'import netcap.modelo\n')):
            with self.subTest(archivo=rel, fuente=fuente):
                self.assertMarca('importación', rel, fuente)

    def test_plantillas_del_diagnostico(self):
        """161-D2: diagnostico_plantillas.py no importa motor; solo diagnostico.py importa diagnostico_plantillas."""
        for fuente in ('import motor\n', 'from motor import traza\n', 'import motor.previa\n'):
            with self.subTest(fuente=fuente):
                self.assertMarca('importación', 'diagnostico_plantillas.py', fuente)
        self.assertEqual(problemas(self._real('diagnostico_plantillas.py'), 'diagnostico_plantillas.py'), [])
        for rel in ('procesar.py', 'comprobar.py', 'motor/orquestador.py', 'motor/diagnostico_completo.py',
                    'diagnostico_plantillas.py', 'parche/aplicar.py'):
            with self.subTest(archivo=rel):
                self.assertMarca('importación', rel, 'import diagnostico_plantillas\n')
        self.assertEqual(problemas('from diagnostico_plantillas import L\n', 'diagnostico.py'), [])

    def test_una_excepcion_no_habilita_un_prohibido(self):
        with mock.patch.dict(EXCEPCIONES, {'motor/orquestador.py': {'subprocess': 'prueba'}}):
            self.assertMarca('importación', 'motor/orquestador.py', 'import subprocess\n')

    def test_deja_pasar_lo_permitido(self):
        for rel, fuente in (
                ('motor/a.py', 'from __future__ import print_function\nimport os\nimport xml.etree.ElementTree as ET\n'
                               'from .previa import ErrorConfig\nfrom .netcap_parser import safe_name\n'
                               'os.makedirs("x")\nos.path.join("a", "b")\n'),
                ('motor/orquestador.py', 'import configparser\n'),
                ('motor/netcap/parsers/a.py', 'import re\nfrom ..util import fs_path\nfrom .registro import _p2\n'),
                (FACHADA, 'import sys\nfrom .netcap import util as _m_util\nfrom netcap import util as _m_util\n'),
                ('procesar.py', ENTRADA_BUENA),
                ('procesar.py', ENTRADA_EN_MAIN),
                ('procesar.py', 'from motor import netcap_parser\n'),
                ('parche/aplicar.py', 'import sys\nsys.dont_write_bytecode = True\n\nif __name__ == "__main__":\n'
                                      '    pass\n'),
                ('motor/a.py', 'if __name__ == "__main__":\n    pass\n'),
                ('parche/bases/a.py', 'if __name__ == "__main__":\n    pass\n')):
            with self.subTest(archivo=rel, fuente=fuente):
                self.assertEqual(problemas(fuente, rel), [])


class TestParche(unittest.TestCase):
    """161-E1: parche/ importa sus propios módulos hermanos por nombre, nunca motor ni nada de la raíz del kit."""

    APLICADOR = 'parche/aplicador/ap_prueba.py'

    def test_hermanos_si_motor_y_raiz_no(self):
        self.assertGreaterEqual(hermanos(self.APLICADOR), {'aplicar', 'ap_comun', 'ap_secuencia'})
        for fuente in ('import ap_comun\n', 'from ap_comun import J, sha256\n', 'import ap_codigos as C\n'):
            with self.subTest(fuente=fuente):
                self.assertEqual(problemas(fuente, self.APLICADOR), [])
        raiz = [n[:-3] for n in os.listdir(RAIZ) if n.endswith('.py')]
        self.assertTrue({'procesar', 'comprobar', 'diagnostico', 'diagnostico_plantillas'} <= set(raiz))
        for modulo in ['motor', 'motor.previa', 'ap_inexistente', 'netcap'] + raiz:
            for fuente in ('import %s\n' % modulo, 'from %s import x\n' % modulo):
                with self.subTest(fuente=fuente):
                    self.assertTrue(_con_regla(problemas(fuente, self.APLICADOR), 'importación')
                                    or _con_regla(problemas(fuente, self.APLICADOR), 'capas'))
        for fuente in ('from .ap_comun import J\n', 'from . import ap_comun\n'):
            with self.subTest(fuente=fuente):
                self.assertTrue(_con_regla(problemas(fuente, self.APLICADOR), 'importación'))
        self.assertTrue(_con_regla(problemas('import ap_comun\n', 'parche/compuerta.py'), 'importación'))

    def test_nombres_que_no_tapan_otros(self):
        """Un hermano nunca se llama como un módulo de la biblioteca, motor, netcap o un .py de la raíz."""
        raiz = {n[:-3] for n in os.listdir(RAIZ) if n.endswith('.py')}
        prohibidos = set(ALLOWED_MODULES) | set(FORBIDDEN_MODULES) | {'motor', 'netcap', '__future__'} | raiz
        for carpeta in ENTRADAS_PARCHE:
            for nombre in sorted(hermanos(carpeta + '/x.py')):
                with self.subTest(modulo=nombre):
                    self.assertNotIn(nombre, prohibidos)

    def test_entrada_del_aplicador(self):
        rel = 'parche/aplicador/aplicar.py'
        self.assertIn(rel, archivos())
        for fuente in ('import sys\nimport ap_secuencia\nsys.dont_write_bytecode = True\n'
                       "if __name__ == '__main__':\n    ap_secuencia.correr()\n",
                       "import ap_secuencia\nif __name__ == '__main__':\n    pass\n"):
            with self.subTest(fuente=fuente):
                self.assertMarca('entrada', rel, fuente)
        self.assertEqual(problemas(archivos()[rel], rel), [])

    def assertMarca(self, regla, ruta, fuente):
        self.assertTrue(_con_regla(problemas(fuente, ruta), regla), (regla, ruta, fuente))

    def test_tamano(self):
        for rel, fuente in sorted(archivos().items()):
            if rel.startswith('parche/'):
                with self.subTest(archivo=rel):
                    self.assertLessEqual(len(fuente.encode('utf-8')), TAMANO_MAXIMO)


class TestAlcanceConParche(unittest.TestCase):

    def test_cubre_parche_cuando_aparece(self):
        raiz = tempfile.mkdtemp(prefix='modulos_')
        self.addCleanup(shutil.rmtree, raiz, True)
        for rel in ('x.py', 'motor/a.py', 'motor/netcap/b.py', 'motor/__pycache__/c.py', 'tests/t.py', 'tools/u.py'):
            os.makedirs(os.path.dirname(os.path.join(raiz, rel)), exist_ok=True)
            with open(os.path.join(raiz, rel), 'w', encoding='utf-8') as fh:
                fh.write('import os\n')
        self.assertEqual(sorted(archivos(raiz)), ['motor/a.py', 'motor/netcap/b.py', 'x.py'])
        for rel in ('parche/aplicar.py', 'parche/bases/d.py', 'parche/LEEME.txt'):
            os.makedirs(os.path.join(raiz, 'parche', 'bases'), exist_ok=True)
            with open(os.path.join(raiz, rel), 'w', encoding='utf-8') as fh:
                fh.write('import subprocess\n')
        encontrados = archivos(raiz)
        self.assertEqual(sorted(encontrados), ['motor/a.py', 'motor/netcap/b.py', 'parche/aplicar.py',
                                               'parche/bases/d.py', 'x.py'])
        for rel in ('parche/aplicar.py', 'parche/bases/d.py'):
            self.assertTrue(_con_regla(problemas(encontrados[rel], rel), 'importación'))


if __name__ == '__main__':
    unittest.main()
