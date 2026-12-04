# -*- coding: utf-8 -*-
"""Estructura del paquete motor/netcap/: fachada, capas y parches a la fachada.

No hay ninguna lista de módulos escrita a mano: el orden de capas ES el orden de carga del bloque de fachada de
motor/netcap_parser.py.
Las tres comprobaciones reciben TEXTOS y devuelven la lista de problemas (vacía si todo está bien), así que también
se prueban con textos inventados en memoria:

  problemas_fachada(texto)        -> (problemas, orden)  bloque de fachada de netcap_parser.py
  problemas_capas(orden, textos)  -> problemas           cada módulo importa solo módulos anteriores en el orden
  problemas_parches(textos)       -> problemas           parches o reasignaciones sobre la fachada en tests/

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(os.path.dirname(HERE))
MOTOR = os.path.join(RAIZ, 'motor')
TESTS = os.path.join(RAIZ, 'tests')
FACHADA_INICIO = '# --- fachada: inicio ---'
FACHADA_FIN = '# --- fachada: fin ---'
CONSEJO = ("no surte efecto: parchee el módulo de motor/netcap/ que usa el nombre "
           "(p. ej. mock.patch('motor.netcap.<módulo>.<nombre>'))")


def _textos(carpeta, prefijo):
    """{prefijo + ruta relativa con '/': texto} de cada .py bajo carpeta, sin entrar en __pycache__."""
    out = {}
    for raiz, dirs, nombres in os.walk(carpeta):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        for n in nombres:
            if n.endswith('.py'):
                p = os.path.join(raiz, n)
                with open(p, encoding='utf-8') as fh:
                    out[prefijo + os.path.relpath(p, carpeta).replace(os.sep, '/')] = fh.read()
    return out


def _es_absoluto_del_paquete(nombre):
    """Nombre de una importación absoluta que toca el paquete: netcap..., motor... o ...netcap_parser."""
    partes = nombre.split('.')
    return partes[0] in ('netcap', 'motor', 'netcap_parser') or partes[-1] == 'netcap_parser'


def _toca_el_paquete(nodo):
    if isinstance(nodo, ast.ImportFrom):
        return nodo.level > 0 or _es_absoluto_del_paquete(nodo.module or '')
    return any(_es_absoluto_del_paquete(a.name) for a in nodo.names)


def _diferencia(a, b):
    i = next((k for k in range(min(len(a), len(b))) if a[k] != b[k]), min(len(a), len(b)))
    return 'posición %d: %s | %s (%d y %d elementos)' % (
        i + 1, a[i] if i < len(a) else '(nada)', b[i] if i < len(b) else '(nada)', len(a), len(b))


# =============================================================================
# Fachada
# =============================================================================

def alias_de(modulo):
    """Alias con que la fachada carga un módulo: 'parsers.cisco' -> '_m_parsers_cisco'."""
    return '_m_' + modulo.replace('.', '_')


def problemas_fachada(texto):
    """(problemas, orden) del texto de netcap_parser.py.

    El bloque entre FACHADA_INICIO y FACHADA_FIN carga los mismos módulos, en el mismo orden y con los mismos alias,
    en la rama 'if __package__:' (from .netcap[.sub] import m as _m_...) y en la rama 'else:' (from netcap[.sub]
    import m as _m_...); el alias de cada módulo es '_m_' + el módulo con '.' -> '_' (redaccion.reglas se carga como
    _m_redaccion_reglas); _reexportar(...) recibe exactamente esos alias en ese orden; fuera del bloque la fachada no
    importa nada del paquete. 'orden' son los módulos de la rama 'if __package__:' ('constantes', 'redaccion.reglas',
    ...)."""
    lineas = texto.split('\n')
    ini = [i + 1 for i, ln in enumerate(lineas) if ln.strip() == FACHADA_INICIO]
    fin = [i + 1 for i, ln in enumerate(lineas) if ln.strip() == FACHADA_FIN]
    if len(ini) != 1 or len(fin) != 1 or fin[0] < ini[0]:
        return ['marcadores de fachada mal puestos (inicio %d, fin %d)' % (len(ini), len(fin))], []
    try:
        arbol = ast.parse(texto)
    except SyntaxError as exc:
        return ['la fachada no es Python válido: %s (línea %s)' % (exc.msg, exc.lineno)], []

    def dentro(n):
        return ini[0] < n.lineno and getattr(n, 'end_lineno', n.lineno) < fin[0]

    probs = []
    ifs = [n for n in arbol.body if isinstance(n, ast.If) and dentro(n) and isinstance(n.test, ast.Name) and
           n.test.id == '__package__']
    if len(ifs) != 1:
        return ['el bloque de fachada debe tener un solo «if __package__:» (tiene %d)' % len(ifs)], []
    cargas, en_ramas = {}, set()
    for rama, cuerpo, nivel in (('if __package__', ifs[0].body, 1), ('else', ifs[0].orelse, 0)):
        cargas[rama] = []
        for st in cuerpo:
            en_ramas.add(id(st))
            if not (isinstance(st, ast.ImportFrom) and st.level == nivel and st.module and
                    (st.module == 'netcap' or st.module.startswith('netcap.'))):
                probs.append('línea %d: la rama %s solo admite «from %snetcap[.sub] import <módulo> as _m_...»' % (
                    st.lineno, rama, '.' * nivel))
                continue
            sub = st.module[len('netcap.'):]
            for a in st.names:
                cargas[rama].append(('%s.%s' % (sub, a.name) if sub else a.name, a.asname))
    if not cargas['if __package__']:
        probs.append('la rama if __package__ no carga ningún módulo')
    if cargas['if __package__'] != cargas['else']:
        probs.append('las ramas if __package__ y else no cargan los mismos módulos con los mismos alias y en el '
                     'mismo orden: %s' % _diferencia(['%s as %s' % c for c in cargas['if __package__']],
                                                     ['%s as %s' % c for c in cargas['else']]))
    for rama in ('if __package__', 'else'):
        for m, a in cargas[rama]:
            if a != alias_de(m):
                probs.append('rama %s: %s se carga como %s; el alias es _m_ + el módulo con «.» -> «_» (se esperaba '
                             '%s)' % (rama, m, a, alias_de(m)))
    orden = [m for m, _a in cargas['if __package__']]
    alias = [a for _m, a in cargas['if __package__']]
    llamadas = [n for n in arbol.body if dentro(n) and isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and
                isinstance(n.value.func, ast.Name) and n.value.func.id == '_reexportar']
    if len(llamadas) != 1:
        probs.append('el bloque de fachada debe llamar una sola vez a _reexportar(...) (la llama %d)' % len(llamadas))
    else:
        c = llamadas[0].value
        args = [x.id if isinstance(x, ast.Name) else ast.dump(x) for x in c.args]
        if c.keywords or args != alias:
            probs.append('_reexportar(...) debe recibir exactamente los alias cargados, en ese orden: %s' %
                         _diferencia(alias, args + ['%s=' % k.arg for k in c.keywords]))
    for nodo in ast.walk(arbol):
        if isinstance(nodo, (ast.Import, ast.ImportFrom)) and _toca_el_paquete(nodo):
            if not dentro(nodo):
                probs.append('línea %d: fuera del bloque de fachada no se importa nada del paquete' % nodo.lineno)
            elif id(nodo) not in en_ramas:
                probs.append('línea %d: dentro del bloque, el paquete solo se carga en las dos ramas' % nodo.lineno)
    return probs, orden


# =============================================================================
# Capas
# =============================================================================

def _modulo(rel):
    """('parsers.cisco', False) para 'netcap/parsers/cisco.py'; ('parsers', True) para 'netcap/parsers/__init__.py'."""
    partes = rel[:-len('.py')].split('/')[1:]
    if partes[-1] == '__init__':
        return '.'.join(partes[:-1]), True
    return '.'.join(partes), False


def problemas_capas(orden, textos):
    """Problemas de capas del paquete.

    'orden': módulos en orden de carga (el de problemas_fachada). 'textos': {ruta relativa a motor/ ('netcap/util.py',
    'netcap/parsers/__init__.py', ...): texto} de cada .py del paquete. Cada .py que no es __init__.py está en el orden
    una sola vez y cada módulo del orden existe; los __init__.py no importan nada del paquete; cada módulo importa del
    paquete solo con importaciones relativas y solo módulos ANTERIORES a él en el orden; ninguna importación absoluta
    de netcap, motor ni netcap_parser; ninguna relativa sale del paquete."""
    probs = []
    existentes = set(m for m, es_init in map(_modulo, textos) if not es_init)
    for m in sorted(set(orden)):
        if orden.count(m) > 1:
            probs.append('%s aparece %d veces en el orden de la fachada' % (m, orden.count(m)))
        if m not in existentes:
            probs.append('%s está en el orden de la fachada y no existe en el paquete' % m)
    pos = {}
    for i, m in enumerate(orden):
        pos.setdefault(m, i)
    for rel in sorted(textos):
        mod, es_init = _modulo(rel)
        if not es_init and mod not in pos:
            probs.append('%s: módulo huérfano (%s no está en el orden de la fachada)' % (rel, mod))
        pkg = [p for p in (mod.split('.') if es_init else mod.split('.')[:-1]) if p]
        try:
            arbol = ast.parse(textos[rel])
        except SyntaxError as exc:
            probs.append('%s: no es Python válido: %s (línea %s)' % (rel, exc.msg, exc.lineno))
            continue
        for nodo in ast.walk(arbol):
            if isinstance(nodo, ast.Import):
                for a in nodo.names:
                    if _es_absoluto_del_paquete(a.name):
                        probs.append('%s:%d: importación absoluta no permitida: import %s' % (rel, nodo.lineno, a.name))
                continue
            if not isinstance(nodo, ast.ImportFrom):
                continue
            if nodo.level == 0:
                if _es_absoluto_del_paquete(nodo.module or ''):
                    probs.append('%s:%d: importación absoluta no permitida: from %s import ...' % (
                        rel, nodo.lineno, nodo.module))
                continue
            if es_init:
                probs.append('%s:%d: un __init__.py no importa nada del paquete' % (rel, nodo.lineno))
                continue
            subir = nodo.level - 1
            if subir > len(pkg):
                probs.append('%s:%d: la importación relativa sale del paquete (nivel %d)' % (
                    rel, nodo.lineno, nodo.level))
                continue
            destino = pkg[:len(pkg) - subir] + (nodo.module.split('.') if nodo.module else [])
            deps = ['.'.join(destino)] if '.'.join(destino) in pos else []
            if not deps:
                for a in nodo.names:
                    cand = '.'.join(destino + [a.name])
                    if cand in pos:
                        deps.append(cand)
                    else:
                        probs.append('%s:%d: importa %s, que no es un módulo del orden de la fachada' % (
                            rel, nodo.lineno, cand))
            for dep in deps:
                if mod in pos and pos[dep] >= pos[mod]:
                    probs.append('%s:%d: %s importa %s, que no está antes en el orden de la fachada' % (
                        rel, nodo.lineno, mod, dep))
    return probs


# =============================================================================
# Parches a la fachada
# =============================================================================

def _es_patch(f):
    """patch, mock.patch, unittest.mock.patch..."""
    return (isinstance(f, ast.Name) and f.id == 'patch') or (isinstance(f, ast.Attribute) and f.attr == 'patch')


def _destino(llamada):
    if llamada.args:
        return llamada.args[0]
    return next((k.value for k in llamada.keywords if k.arg == 'target'), None)


def _cadena(n):
    return n.value.split('.') if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


def problemas_parches(textos):
    """Parches o reasignaciones de nombres en la fachada dentro de las pruebas ({ruta: texto} de tests/**/*.py).

    La fachada solo reexporta: quien usa un nombre lo busca en los globales de su módulo de motor/netcap/, así que
    parchear o reasignar el nombre en la fachada no surte efecto. Para todo nombre ligado a la fachada
    (import netcap_parser as X, from motor import netcap_parser as X, import motor.netcap_parser as X) es un problema:
    patch.object(X, ...), patch.multiple(X, ...), setattr(X, ...), delattr(X, ...), asignar, aumentar o borrar
    X.nombre, y patch('...netcap_parser.nombre') con destino en cadena."""
    probs = []
    for rel in sorted(textos):
        try:
            arbol = ast.parse(textos[rel])
        except SyntaxError as exc:
            probs.append('%s: no es Python válido: %s (línea %s)' % (rel, exc.msg, exc.lineno))
            continue
        ligados = set()
        for nodo in ast.walk(arbol):
            if isinstance(nodo, ast.Import):
                for a in nodo.names:
                    if a.name == 'netcap_parser' or (a.name == 'motor.netcap_parser' and a.asname):
                        ligados.add(a.asname or a.name)
            elif isinstance(nodo, ast.ImportFrom) and nodo.level == 0 and nodo.module == 'motor':
                ligados.update(a.asname or a.name for a in nodo.names if a.name == 'netcap_parser')

        def es_fachada(n):
            return (isinstance(n, ast.Name) and n.id in ligados) or (
                isinstance(n, ast.Attribute) and n.attr == 'netcap_parser' and isinstance(n.value, ast.Name) and
                n.value.id == 'motor')

        aumentos = set(id(n.target) for n in ast.walk(arbol) if isinstance(n, ast.AugAssign))
        for nodo in ast.walk(arbol):
            que = None
            if isinstance(nodo, ast.Call):
                f, d = nodo.func, _destino(nodo)
                if d is None:
                    pass
                elif isinstance(f, ast.Attribute) and f.attr in ('object', 'multiple') and _es_patch(f.value):
                    cad = _cadena(d)
                    if es_fachada(d) or (f.attr == 'multiple' and cad and cad[-1] == 'netcap_parser'):
                        que = 'patch.%s sobre la fachada' % f.attr
                elif _es_patch(f):
                    cad = _cadena(d)
                    if cad and len(cad) >= 2 and cad[-2] == 'netcap_parser':
                        que = 'patch(%r)' % d.value
                elif isinstance(f, ast.Name) and f.id in ('setattr', 'delattr') and es_fachada(d):
                    que = '%s sobre la fachada' % f.id
            elif isinstance(nodo, ast.Attribute) and isinstance(nodo.ctx, (ast.Store, ast.Del)) and \
                    es_fachada(nodo.value):
                que = '%s %s en la fachada' % ('borrar' if isinstance(nodo.ctx, ast.Del) else
                                               'aumentar' if id(nodo) in aumentos else 'asignar', nodo.attr)
            if que:
                probs.append('%s:%d: %s %s' % (rel, nodo.lineno, que, CONSEJO))
    return probs


# =============================================================================
# Pruebas
# =============================================================================

def _fachada_real():
    with open(os.path.join(MOTOR, 'netcap_parser.py'), encoding='utf-8') as fh:
        return fh.read()


class TestArbolReal(unittest.TestCase):
    """El árbol real no tiene problemas en ninguna de las tres comprobaciones."""

    def test_fachada(self):
        probs, orden = problemas_fachada(_fachada_real())
        self.assertEqual(probs, [])
        self.assertTrue(orden)

    def test_capas(self):
        probs, orden = problemas_fachada(_fachada_real())
        textos = _textos(os.path.join(MOTOR, 'netcap'), 'netcap/')
        self.assertIn('netcap/__init__.py', textos)
        self.assertEqual(problemas_capas(orden, textos), [])

    def test_parches(self):
        textos = _textos(TESTS, 'tests/')
        self.assertIn('tests/netcap/test_estructura.py', textos)
        self.assertEqual(problemas_parches(textos), [])


class TestDosFormasDeCarga(unittest.TestCase):
    """'from motor import netcap_parser' (raíz en sys.path) e 'import netcap_parser' (motor/ en sys.path) exportan
    el mismo conjunto de nombres. Cada forma en su propio subproceso, desde una carpeta temporal."""

    def _nombres(self, ruta, importacion):
        codigo = 'import json, sys\nsys.path.insert(0, %r)\n%s\nprint(json.dumps(sorted(dir(N))))\n' % (
            ruta, importacion)
        trabajo = tempfile.mkdtemp(prefix='netcap_estructura_')
        try:
            r = subprocess.run([sys.executable, '-I', '-c', codigo], cwd=trabajo, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=300)
        finally:
            shutil.rmtree(trabajo, ignore_errors=True)
        self.assertEqual(r.returncode, 0, r.stderr.decode('utf-8', 'replace'))
        return json.loads(r.stdout.decode('utf-8'))

    def test_mismos_nombres(self):
        paquete = self._nombres(RAIZ, 'from motor import netcap_parser as N')
        directo = self._nombres(MOTOR, 'import netcap_parser as N')
        self.assertIn('PARSER_REGISTRY', paquete)
        self.assertEqual(paquete, directo)


FACHADA = '''import sys

# --- fachada: inicio ---
def _reexportar(*modulos):
    pass


if __package__:
    from .netcap import base as _m_base
    from .netcap.sub import medio as _m_sub_medio
    from .netcap import alto as _m_alto
else:
    from netcap import base as _m_base
    from netcap.sub import medio as _m_sub_medio
    from netcap import alto as _m_alto
_reexportar(_m_base, _m_sub_medio, _m_alto)
# --- fachada: fin ---

if __name__ == '__main__':
    sys.exit(main())
'''

PAQUETE = {
    'netcap/__init__.py': '"""Paquete."""\n',
    'netcap/base.py': 'import os\nimport re\n',
    'netcap/sub/__init__.py': '',
    'netcap/sub/medio.py': 'from ..base import x\n',
    'netcap/alto.py': ('from .base import x\nfrom .sub import medio\nfrom .sub.medio import y\n\n'
                       'def f():\n    from .sub.medio import z\n'),
}

ORDEN = ['base', 'sub.medio', 'alto']


class TestReglasMuerden(unittest.TestCase):
    """Cada regla muerde con un texto inventado; los textos buenos no dan problemas."""

    def test_buenos(self):
        self.assertEqual(problemas_fachada(FACHADA), ([], ORDEN))
        self.assertEqual(problemas_capas(ORDEN, PAQUETE), [])
        bueno = ('from unittest import mock\nfrom motor import netcap_parser as N\nimport os\n'
                 'mock.patch("motor.netcap.tablas.f")\nmock.patch.object(N.Options, "f")\nN.Options.f = 1\n'
                 'x = N.f\nos.f = 1\nsetattr(os, "f", 1)\n')
        self.assertEqual(problemas_parches({'tests/t.py': bueno}), [])

    def fachada(self, *cambios):
        texto = FACHADA
        for viejo, nuevo in cambios:
            self.assertIn(viejo, texto)
            texto = texto.replace(viejo, nuevo)
        return problemas_fachada(texto)[0]

    def test_fachada(self):
        casos = {
            'ramas con módulos distintos': [('from netcap import alto as _m_alto',
                                             'from netcap import otro as _m_otro')],
            'ramas en distinto orden': [('    from netcap import base as _m_base\n    from netcap.sub import medio as '
                                         '_m_sub_medio', '    from netcap.sub import medio as _m_sub_medio\n    from '
                                         'netcap import base as _m_base')],
            'rama else incompleta': [('    from netcap import alto as _m_alto\n', '')],
            'rama con otra sentencia': [('    from netcap import alto as _m_alto\n',
                                         '    from netcap import alto as _m_alto\n    import os\n')],
            'alias que no corresponde al módulo': [('_m_sub_medio', '_m_medio')],
            'alias numerado': [('_m_sub_medio', '_m02')],
            'alias intercambiados': [('medio as _m_sub_medio', 'medio as _m_alto'),
                                     ('alto as _m_alto', 'alto as _m_sub_medio'),
                                     ('_reexportar(_m_base, _m_sub_medio, _m_alto)',
                                      '_reexportar(_m_base, _m_alto, _m_sub_medio)')],
            'alias que no corresponde solo en la rama else': [('netcap import alto as _m_alto\n_',
                                                              'netcap import alto as _m_otro\n_')],
            '_reexportar incompleto': [('_reexportar(_m_base, _m_sub_medio, _m_alto)',
                                        '_reexportar(_m_base, _m_sub_medio)')],
            '_reexportar desordenado': [('_reexportar(_m_base, _m_sub_medio, _m_alto)',
                                         '_reexportar(_m_base, _m_alto, _m_sub_medio)')],
            '_reexportar ausente': [('_reexportar(_m_base, _m_sub_medio, _m_alto)\n', '')],
            'sin if __package__': [('if __package__:', 'if True:')],
            'importa fuera del bloque': [('import sys\n', 'import sys\nfrom .netcap import base\n')],
            'importa absoluto fuera del bloque': [('import sys\n', 'import sys\nimport netcap.base\n')],
            'importa después del bloque': [('# --- fachada: fin ---\n',
                                            '# --- fachada: fin ---\nfrom netcap import alto as _m_alto\n')],
            'falta el fin del bloque': [('# --- fachada: fin ---\n', '')],
        }
        for nombre, cambios in casos.items():
            with self.subTest(caso=nombre):
                probs = self.fachada(*cambios)
                self.assertNotEqual(probs, [])
                if nombre.startswith('alias'):
                    self.assertTrue(any('el alias es _m_ + el módulo' in p for p in probs), probs)

    def test_capas(self):
        casos = {
            'importa un módulo posterior': ({'netcap/base.py': 'from .alto import x\n'}, ORDEN),
            'importa a sí mismo': ({'netcap/alto.py': 'from .alto import x\n'}, ORDEN),
            'importa posterior dentro de una función': ({'netcap/sub/medio.py': 'def f():\n    from ..alto import x\n'},
                                                        ORDEN),
            'importación absoluta from netcap': ({'netcap/alto.py': 'from netcap.base import x\n'}, ORDEN),
            'importación absoluta import motor': ({'netcap/alto.py': 'import motor.netcap.base\n'}, ORDEN),
            'importa netcap_parser': ({'netcap/alto.py': 'import netcap_parser\n'}, ORDEN),
            'sale del paquete': ({'netcap/sub/medio.py': 'from ... import orquestador\n'}, ORDEN),
            'sale del paquete desde la raíz': ({'netcap/base.py': 'from .. import netcap_parser\n'}, ORDEN),
            'importa algo que no es módulo': ({'netcap/alto.py': 'from .sub import inexistente\n'}, ORDEN),
            'módulo huérfano': ({'netcap/suelto.py': ''}, ORDEN),
            '__init__ importa del paquete': ({'netcap/sub/__init__.py': 'from . import medio\n'}, ORDEN),
            '__init__ raíz importa del paquete': ({'netcap/__init__.py': 'from .base import x\n'}, ORDEN),
            'módulo del orden inexistente': ({}, ORDEN + ['fantasma']),
            'módulo repetido en el orden': ({}, ORDEN + ['base']),
        }
        for nombre, (cambios, orden) in casos.items():
            with self.subTest(caso=nombre):
                textos = dict(PAQUETE)
                textos.update(cambios)
                self.assertNotEqual(problemas_capas(orden, textos), [])

    def test_parches(self):
        usos = ['mock.patch.object(X, "f", None)', 'patch.object(X, "f", None)', 'mock.patch.multiple(X, f=None)',
                'patch.object(target=X, attribute="f")', '@mock.patch.object(X, "f")\ndef g():\n    pass',
                'setattr(X, "f", None)', 'delattr(X, "f")', 'X.f = None', 'X.f += 1', 'del X.f', 'X.f, y = 1, 2']
        ligaduras = ['import netcap_parser as X', 'from motor import netcap_parser as X',
                     'import motor.netcap_parser as X', 'from motor import orquestador, netcap_parser as X']
        casos = ['%s\nfrom unittest import mock\nfrom unittest.mock import patch\n%s\n' % (lig, uso)
                 for lig in ligaduras for uso in usos]
        casos += [
            'from unittest import mock\nmock.patch("motor.netcap_parser.f")\n',
            'from unittest.mock import patch\n@patch("netcap_parser.f")\ndef g():\n    pass\n',
            'from unittest import mock\nmock.patch.multiple("motor.netcap_parser", f=None)\n',
            'import netcap_parser\nnetcap_parser.f = 1\n',
            'import motor.netcap_parser\nmotor.netcap_parser.f = 1\n',
            'from motor import netcap_parser\nsetattr(netcap_parser, "f", 1)\n',
        ]
        for texto in casos:
            with self.subTest(texto=texto):
                probs = problemas_parches({'tests/inventado.py': texto})
                self.assertEqual(len(probs), 1, probs)
                self.assertIn('parchee el módulo de motor/netcap/ que usa el nombre', probs[0])


if __name__ == '__main__':
    unittest.main()
