# -*- coding: utf-8 -*-
"""tools/armar_entrega.py: lista exacta de lo que se entrega (1.4.0: también el paquete motor/netcap/, recursivo).

Se arma sobre un árbol de juguete en una carpeta temporal (no toca dist/ ni el repositorio), así la lista esperada
no cambia cuando se agregan módulos al paquete.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import contextlib
import hashlib
import io
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if os.path.join(RAIZ, 'tools') not in sys.path:
    sys.path.insert(0, os.path.join(RAIZ, 'tools'))

import armar_entrega as E  # noqa: E402

ARBOL = {
    'procesar.py': 'x',
    'procesar.cmd': 'x',
    'procesar.sh': 'x',
    'comprobar.py': 'x',
    'comprobar.cmd': 'x',
    'comprobar.sh': 'x',
    'diagnostico.py': 'x',
    'diagnostico.cmd': 'x',
    'diagnostico.sh': 'x',
    'diagnostico_plantillas.py': 'x',
    'LEEME.txt': 'x',
    'README.md': 'no va',
    'motor/__init__.py': "__version__ = '9.9.9'\n",
    'motor/netcap_parser.py': 'x',
    'motor/notas.txt': 'no va',
    'motor/__pycache__/netcap_parser.cpython-313.pyc': 'no va',
    'motor/netcap/__init__.py': 'x',
    'motor/netcap/util.py': 'x',
    'motor/netcap/leeme.md': 'no va',
    'motor/netcap/__pycache__/util.cpython-313.pyc': 'no va',
    'motor/netcap/__pycache__/raro.py': 'no va',
    'motor/netcap/parsers/__init__.py': 'x',
    'motor/netcap/parsers/cisco.py': 'x',
    'motor/netcap/parsers/__pycache__/cisco.py': 'no va',
    'motor/netcap/redaccion/reglas.py': 'x',
    'config/LEEME.txt': 'x',
    'config/opciones.ini': 'x',
    'config/zones_map.ejemplo.csv': 'x',
    'config/zones_map.csv': 'no va',
    'config/age_destinatarios.txt': 'no va',
    'docs/GUIA_CAMPO.md': 'guía',
    'docs/CONSTANCIA_CIFRADO.txt': 'constancia',
    'docs/ARQUITECTURA.md': 'no va',
    'tests/test_x.py': 'no va',
    'tools/armar_entrega.py': 'no va',
    'tools/ci_local.py': 'no va',
    '.github/workflows/ci.yml': 'no va',
}

ESPERADO = [
    'LEEME.txt', 'comprobar.cmd', 'comprobar.py', 'comprobar.sh', 'config/LEEME.txt', 'config/opciones.ini', 'config/zones_map.ejemplo.csv',
    'diagnostico.cmd', 'diagnostico.py', 'diagnostico.sh', 'diagnostico_plantillas.py', 'motor/__init__.py',
    'motor/netcap/__init__.py', 'motor/netcap/parsers/__init__.py', 'motor/netcap/parsers/cisco.py',
    'motor/netcap/redaccion/reglas.py', 'motor/netcap/util.py', 'motor/netcap_parser.py', 'procesar.cmd',
    'procesar.py', 'procesar.sh',
]
# D48: generados o copiados de docs/ (no salen de archivos())
D48 = ['COMANDOS_CAPTURA.txt', 'CONSTANCIA_CIFRADO.txt', 'GUIA_CAMPO.txt']
ENTREGA = sorted(ESPERADO + D48)


class TestEntrega(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='entrega_')
        self.raiz = os.path.join(self.tmp, 'arbol')
        for rel, texto in ARBOL.items():
            p = os.path.join(self.raiz, *rel.split('/'))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'w', encoding='utf-8', newline='\n') as fh:
                fh.write(texto)
        self.parche = mock.patch.object(E, 'RAIZ', self.raiz)
        self.parche.start()

    def tearDown(self):
        self.parche.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_lista_exacta_con_el_paquete_recursivo(self):
        self.assertEqual(E.archivos(), ESPERADO)

    def test_zip_exacto_y_reproducible(self):
        shas = []
        for n in ('d1', 'd2'):
            zpath, zsha, rels = E.armar(os.path.join(self.tmp, n))
            self.assertEqual(rels, ENTREGA + ['SHA256SUMS.txt'])
            with zipfile.ZipFile(zpath) as zf:
                self.assertEqual(zf.namelist(), ['ConfigParser_v9.9.9/entrada/'] +
                                 ['ConfigParser_v9.9.9/' + r for r in sorted(ENTREGA + ['SHA256SUMS.txt'])])
                self.assertEqual(zf.read('ConfigParser_v9.9.9/GUIA_CAMPO.txt'), 'guía'.encode('utf-8'))
                self.assertEqual(zf.read('ConfigParser_v9.9.9/CONSTANCIA_CIFRADO.txt'), b'constancia')
            with open(zpath, 'rb') as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), zsha)
            shas.append(zsha)
        self.assertEqual(shas[0], shas[1])

    def test_no_empaqueta_github_ni_tools(self):   # 1.6.0 (D42; D48: ni docs/ ni destinatarios)
        self.assertEqual([r for r in E.archivos() if r.startswith(('.github/', 'tools/', 'docs/'))], [])
        zpath = E.armar(os.path.join(self.tmp, 'd'))[0]
        with zipfile.ZipFile(zpath) as zf:
            self.assertEqual([n for n in zf.namelist() if '/.github/' in n or '/tools/' in n or '/docs/' in n
                              or n.endswith('/age_destinatarios.txt')], [])

    def test_sin_paquete_es_igual_que_antes(self):
        shutil.rmtree(os.path.join(self.raiz, 'motor', 'netcap'))
        self.assertEqual(E.archivos(), [r for r in ESPERADO if not r.startswith('motor/netcap/')])

    def test_opcion_no_es_carpeta(self):   # 1.6.0 (M2): «--help» no crea una carpeta «--help»
        antes = os.getcwd()
        os.chdir(self.tmp)
        try:
            for argv in (['--help'], ['-h'], [os.path.join(self.tmp, 'd'), '--x']):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(E.main(argv), 2)
                self.assertIn('Uso: python tools/armar_entrega.py', err.getvalue())
                self.assertEqual(out.getvalue(), '')
                self.assertEqual(sorted(os.listdir(self.tmp)), ['arbol'])
                self.assertFalse(os.path.exists(os.path.join(self.raiz, 'dist')))
        finally:
            os.chdir(antes)


if __name__ == '__main__':
    unittest.main()
