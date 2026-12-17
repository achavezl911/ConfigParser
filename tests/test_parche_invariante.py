# -*- coding: utf-8 -*-
"""Invariante del parche (1.6.1, 161-F; DISENO_PARCHES_161.md D67, EP12, EP14 y EP15), con versiones sintéticas.

  1. Kit base sintético: el kit 1.6.0 que arma su propia herramienta (tools/armar_kit.py de git archive b714045) con
     zips de Python sintéticos (y su terceros.json).
  2. Parches armados con tools/armar_parche.py de copias de esta rama con una versión destino sintética mayor
     (1.6.5 con un módulo de más, y 1.6.9), con las listas del kit base (y de la 1.6.5) y los mismos zips.
  3. Cada zip se extrae dentro del kit y se aplica con aplicar_parche.sh (paso 11 incluido: comprobar da READY).
  4. EP12: el kit parchado es idéntico al kit completo destino que arma tools/armar_kit.py de la rama con el mismo
     Python, fuera de config/, input/, output/, historial_parches/ y la carpeta extraída del parche, incluida la
     lista (SHA256SUMS.txt) byte a byte, que es también listas/<destino>.txt del parche.
     EP15: 1.6.0 → 1.6.5 → 1.6.9 (dos parches) da el mismo árbol que 1.6.0 → 1.6.9 con el parche que acepta las
     dos bases (y que el kit completo 1.6.9).
  5. 161-G, armado real: con la versión del árbol (1.6.1), armar_parche.py arma 1.6.0_a_1.6.1 de una copia de la rama
     (lista base del kit 1.6.0 de git, con los zips sintéticos); aplicado, el kit queda igual al kit completo 1.6.1.
Sin la historia de git se omite con su motivo; con CONFIGPARSER_CI_LOCAL=1 (tools/ci_local.py) falla en lugar de
omitirse. Corre con el Python de la suite (3.13 y 3.8, EP14); en Linux comprueba el bit de ejecución de los .sh.
"""

import glob
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

from tests import kit_parche as K

INTERMEDIA, FINAL = '1.6.5', '1.6.9'
SOBRA = 'motor/_cadena_intermedia.py'   # solo en la 1.6.5: la 1.6.9 lo quita
EXCLUIDAS = ('config', 'input', 'output', 'historial_parches')


def herramienta(codigo, nombre, argv, salida):
    """Corre codigo/tools/<nombre> con el Python de la suite; devuelve el único zip que deja en salida."""
    r = subprocess.run([sys.executable, os.path.join(codigo, 'tools', nombre)] + argv + ['--destino', salida],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                       cwd=os.path.dirname(salida),
                       env=dict(os.environ, PYTHONIOENCODING='utf-8'), timeout=600)
    zips = glob.glob(os.path.join(salida, '*.zip'))
    if r.returncode != 0 or len(zips) != 1:
        raise AssertionError('%s falló: %s' % (nombre, r.stdout.decode('utf-8', 'replace')))
    return zips[0]


def extraer(zpath, donde):
    """Extrae el zip en donde (como «Extraer aquí») y devuelve su única carpeta raíz."""
    with zipfile.ZipFile(zpath) as zf:
        raices = set(n.split('/')[0] for n in zf.namelist())
        zf.extractall(donde)
    assert len(raices) == 1, raices
    return os.path.join(donde, raices.pop())


def leer(ruta):
    with open(ruta, 'rb') as fh:
        return fh.read()


def arbol(kit):
    """{ruta: huella} del kit fuera de EXCLUIDAS y de las carpetas de parche extraídas (incluye SHA256SUMS.txt,
    python/, python38/ y LICENSES/; un temporal o un PARCHE_A_MEDIAS_LEAME.txt olvidados se notan)."""
    out = {}
    for base, dirs, nombres in os.walk(kit):
        rel = os.path.relpath(base, kit).replace(os.sep, '/')
        if rel == '.':
            dirs[:] = [d for d in dirs if d not in EXCLUIDAS and not d.startswith('ConfigParser_parche_')]
        for n in nombres:
            r = n if rel == '.' else rel + '/' + n
            out[r] = K.sha(leer(os.path.join(base, n)))
    return out


class TestInvariante(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        K.exigir_base()
        cls.tmp = tempfile.mkdtemp(prefix='parche_invariante_')
        try:
            cls._armar()
        except BaseException:
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise

    @classmethod
    def _armar(cls):
        t = cls.tmp
        py, py38, terceros = K.zips_python(os.path.join(t, 'zips'))
        cls.python = ['--python', py, '--python38', py38, '--terceros', terceros]
        fuente = os.path.join(t, 'fuente_base')
        os.makedirs(fuente)
        tar = subprocess.run(['git', '-C', K.RAIZ, 'archive', '--format=tar', K.COMMIT_BASE], stdout=subprocess.PIPE,
                             check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
            tf.extractall(fuente, **({'filter': 'data'} if hasattr(tarfile, 'data_filter') else {}))
        cls.kit_base = herramienta(fuente, 'armar_kit.py', cls.python, os.path.join(t, 'kit_base'))
        intermedia = K.copiar_rama(os.path.join(t, 'rama_' + INTERMEDIA), INTERMEDIA,
                                   {SOBRA: b'# modulo sintetico de la version intermedia\n'})
        final = K.copiar_rama(os.path.join(t, 'rama_' + FINAL), FINAL)
        cls.kit_final = herramienta(final, 'armar_kit.py', cls.python, os.path.join(t, 'kit_final'))
        cls.lista_final = leer(os.path.join(extraer(cls.kit_final, os.path.join(t, 'kit_final_x')), K.SUMAS))
        cls.arbol_final = arbol(os.path.join(t, 'kit_final_x', 'ConfigParser_v' + FINAL))
        lista_base = leer(os.path.join(extraer(cls.kit_base, os.path.join(t, 'kit_base_x')), K.SUMAS))
        bases = os.path.join(t, 'bases_160')
        K.escribir_arbol(bases, {K.BASE + '.txt': lista_base})
        cls.bases = bases
        cls.parche = herramienta(final, 'armar_parche.py', ['--bases', bases] + cls.python, os.path.join(t, 'p1'))
        cls.parche_a = herramienta(intermedia, 'armar_parche.py', ['--bases', bases] + cls.python,
                                   os.path.join(t, 'pa'))
        with zipfile.ZipFile(cls.parche_a) as zf:
            lista_intermedia = zf.read('ConfigParser_parche_%s_a_%s/listas/%s.txt' % (K.BASE, INTERMEDIA, INTERMEDIA))
        K.escribir_arbol(bases + '_y_165', {K.BASE + '.txt': lista_base, INTERMEDIA + '.txt': lista_intermedia})
        cls.parche_b = herramienta(final, 'armar_parche.py', ['--bases', bases + '_y_165'] + cls.python,
                                   os.path.join(t, 'pb'))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def kit(self, nombre):
        """Una copia nueva del kit base extraído de su zip."""
        return extraer(self.kit_base, os.path.join(self.tmp, nombre))

    def aplicar(self, kit, zpath, version):
        casa = extraer(zpath, kit)   # «Extraer aquí» dentro del kit: una sola carpeta raíz
        self.assertEqual(os.path.dirname(casa), kit)
        codigo, salida = K.correr(['sh', os.path.join(casa, 'aplicar_parche.sh')])
        self.assertEqual(codigo, 1, salida)   # EN-P2 (R4): aplicado; el check final da CFG-11 (nombres de la 1.6.0)
        self.assertIn('Patch applied', salida)
        self.assertIn(K.CFG11, salida)
        self.assertIn("__version__ = '%s'" % version, leer(os.path.join(kit, 'motor', '__init__.py')).decode('utf-8'))
        self.assertFalse(os.path.exists(os.path.join(kit, 'historial_parches', 'EN_CURSO.json')))

    def assertIgualAlFinal(self, kit):
        actual = arbol(kit)
        self.assertEqual(sorted(set(actual) ^ set(self.arbol_final)), [])
        self.assertEqual(sorted(r for r in actual if actual[r] != self.arbol_final[r]), [])
        self.assertEqual(leer(os.path.join(kit, K.SUMAS)), self.lista_final)
        self.assertTrue(any(r.startswith('LICENSES/') for r in actual))
        if os.name == 'posix':
            for sh in ('process.sh', 'check.sh', 'diagnose.sh'):
                self.assertTrue(os.access(os.path.join(kit, sh), os.X_OK), sh)

    def test_ep12_parchado_igual_al_kit_completo(self):
        with zipfile.ZipFile(self.parche) as zf:
            lista = zf.read('ConfigParser_parche_%s_a_%s/listas/%s.txt' % (K.BASE, FINAL, FINAL))
            modos = dict((i.filename.split('/', 1)[1], i.external_attr >> 16) for i in zf.infolist())
        self.assertEqual(lista, self.lista_final)
        self.assertEqual(modos['aplicar_parche.sh'] & 0o777, 0o755)
        kit = self.kit('ep12')
        opciones = leer(os.path.join(kit, 'config', 'opciones.ini')) + b'; ajuste del cliente (sintetico)\r\n'
        K.escribir_arbol(kit, {'config/opciones.ini': opciones})   # la base 1.6.0: el nombre de la 1.6.0
        self.aplicar(kit, self.parche, FINAL)
        self.assertIgualAlFinal(kit)
        self.assertEqual(leer(os.path.join(kit, 'config', 'opciones.ini')), opciones)   # D69
        self.assertEqual(os.listdir(os.path.join(kit, 'entrada')), [])   # la base 1.6.0: el parche no toca entrada/

    def test_ep15_cadena(self):
        cadena = self.kit('ep15_cadena')
        self.aplicar(cadena, self.parche_a, INTERMEDIA)
        self.assertTrue(os.path.isfile(os.path.join(cadena, *SOBRA.split('/'))))
        self.aplicar(cadena, self.parche_b, FINAL)
        directo = self.kit('ep15_directo')
        self.aplicar(directo, self.parche_b, FINAL)
        self.assertEqual(arbol(cadena), arbol(directo))
        self.assertFalse(os.path.exists(os.path.join(cadena, *SOBRA.split('/'))))
        self.assertIgualAlFinal(cadena)
        self.assertIgualAlFinal(directo)

    def test_armado_real_160_a_161(self):
        with open(os.path.join(K.RAIZ, 'motor', '__init__.py'), encoding='utf-8') as fh:
            version = re.search(r"__version__ = '([^']+)'", fh.read()).group(1)
        self.assertEqual(version, K.DESTINO)
        rama = K.copiar_rama(os.path.join(self.tmp, 'rama_real'), version)   # la versión del árbol, sin cambiarla
        zpath = herramienta(rama, 'armar_parche.py', ['--bases', self.bases] + self.python,
                            os.path.join(self.tmp, 'p_real'))
        self.assertEqual(os.path.basename(zpath), K.PARCHE + '.zip')
        completo = extraer(herramienta(rama, 'armar_kit.py', self.python, os.path.join(self.tmp, 'kit_real')),
                           os.path.join(self.tmp, 'kit_real_x'))
        lista = leer(os.path.join(completo, K.SUMAS))
        with zipfile.ZipFile(zpath) as zf:
            self.assertEqual(zf.read('%s/listas/%s.txt' % (K.PARCHE, version)), lista)
            texto = zf.read(K.PARCHE + '/PARCHE.txt').decode('utf-8')
        self.assertIn('ConfigParser: patch from %s to %s\r\n' % (K.BASE, version), texto)
        self.assertIn('What %s brings\r\n' % version, texto)
        kit = self.kit('real')
        self.aplicar(kit, zpath, version)
        self.assertEqual(arbol(kit), arbol(completo))
        self.assertEqual(leer(os.path.join(kit, K.SUMAS)), lista)


if __name__ == '__main__':
    unittest.main()
