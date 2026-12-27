# -*- coding: utf-8 -*-
"""Armador del parche (1.6.1, 161-F; DISENO_PARCHES_161.md D67, D68, D74 y D75): tools/armar_parche.py y parche/bases/.

Sobre una copia de esta rama con una versión destino sintética (1.6.9) y listas base sintéticas (1.6.0 y 1.6.5),
sin la historia de git:
  - la lista base real parche/bases/1.6.0.txt tiene su huella (156 líneas CRLF); parche/bases/ guarda solo .txt;
  - dos armados dan el mismo zip byte a byte;
  - una sola carpeta raíz y nada del producto fuera de payload/; lanzadores en CRLF y LF, con 755 en los .sh;
    applier/ con la compuerta; payload/ = la entrega del árbol; lists/ = las bases y el destino;
  - la lista destino es el SHA256SUMS.txt del kit completo (tools/armar_kit.py) con el mismo Python, byte a byte, y
    LICENSES/ va en payload/;
  - D74: la huella del zip no va dentro del zip; PATCH.txt dice cómo calcularla con certutil (dos formatos);
  - rechazos (código 1, sin zip): destino no mayor que una base, bases con Python distinto, LICENSES/ sin zips,
    zips de otro Python, datos del cliente o llaves en el árbol;
  - D75: armar_parche.py y lo que importa, sin subprocess, ctypes ni red.
EP12 y EP15 (con la base 1.6.0 de git) están en test_parche_invariante.py.
"""

import ast
import contextlib
import io
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

from tests import kit_parche as K
from tests.netcap.test_netcap_parser import FORBIDDEN_CALLS, FORBIDDEN_MODULES

if os.path.join(K.RAIZ, 'tools') not in sys.path:
    sys.path.insert(0, os.path.join(K.RAIZ, 'tools'))

import armar_entrega as E  # noqa: E402
import armar_kit as AK  # noqa: E402
import armar_parche as AP  # noqa: E402

HUELLA_BASE = '02a2ff9377ad11257325422fdddbd7f7c00078263544322016ec951d87f32605'
DESTINO = '1.6.9'
RAIZ_ZIP = 'ConfigParser_patch_1.6.0_to_%s' % DESTINO
PYTHON = {'python/python.exe': 'a' * 64, 'python/python315._pth': 'b' * 64, 'python38/python.exe': 'c' * 64}


def lista(python, producto):
    """Lista sintética (formato SHA256SUMS.txt, CRLF, en orden)."""
    lineas = dict((r, K.sha(('producto sintetico %s' % r).encode('ascii'))) for r in producto)
    lineas.update(python)
    return ''.join('%s  %s\r\n' % (h, r) for r, h in sorted(lineas.items())).encode('ascii')


def leer(ruta):
    with open(ruta, 'rb') as fh:
        return fh.read()


def escribir_bases(carpeta, listas):
    shutil.rmtree(carpeta, ignore_errors=True)
    K.escribir_arbol(carpeta, dict(('%s.txt' % v, d) for v, d in listas.items()))
    return carpeta


def leer_zip(zpath):
    with open(zpath, 'rb') as fh:
        crudo = fh.read()
    with zipfile.ZipFile(io.BytesIO(crudo)) as zf:
        infos = zf.infolist()
        datos = dict((i.filename, zf.read(i)) for i in infos)
    return crudo, infos, datos


class TestArmarParche(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='armar_parche_')
        cls.arbol = K.copiar_rama(os.path.join(cls.tmp, 'arbol'), DESTINO)
        cls.raiz = mock.patch.object(E, 'RAIZ', cls.arbol)
        cls.raiz.start()
        cls.bases = {'1.6.0': lista(PYTHON, ('process.py', 'motor/__init__.py')),
                     '1.6.5': lista(PYTHON, ('process.py', 'motor/__init__.py', 'motor/sintetico.py'))}
        cls.carpeta_bases = escribir_bases(os.path.join(cls.tmp, 'bases'), cls.bases)
        cls.zpath, cls.zsha, cls.rels = AP.armar(cls.carpeta_bases, os.path.join(cls.tmp, 'd1'))
        cls.zpath2, cls.zsha2, _ = AP.armar(cls.carpeta_bases, os.path.join(cls.tmp, 'd2'))
        cls.crudo, cls.infos, cls.datos = leer_zip(cls.zpath)
        cls.entrega = dict(E.contenido())

    @classmethod
    def tearDownClass(cls):
        cls.raiz.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def leer(self, rel):
        return self.datos['%s/%s' % (RAIZ_ZIP, rel)]

    def sin_zip(self, argv, *textos):
        """main(argv) da código 1, «ERROR: …» con los textos y ningún zip en el destino."""
        destino = os.path.join(self.tmp, 'rechazo')
        shutil.rmtree(destino, ignore_errors=True)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            codigo = AP.main(argv + ['--destino', destino])
        self.assertEqual(codigo, 1)
        self.assertTrue(err.getvalue().startswith('ERROR: '), err.getvalue())
        for texto in textos:
            self.assertIn(texto, err.getvalue())
        self.assertFalse(os.path.exists(destino) and os.listdir(destino))
        return err.getvalue()

    def test_a_lista_base_real(self):
        ruta = os.path.join(K.RAIZ, 'parche', 'bases', '1.6.0.txt')
        with open(ruta, 'rb') as fh:
            datos = fh.read()
        self.assertEqual(K.sha(datos), HUELLA_BASE)
        self.assertEqual(datos.count(b'\r\n'), 156)
        self.assertEqual(datos.count(b'\n'), 156)
        lineas = AP.lineas(datos, '1.6.0.txt')
        cuenta = {}
        for r, _ in lineas:
            cuenta[r.split('/')[0]] = cuenta.get(r.split('/')[0], 0) + 1
        self.assertEqual((cuenta['python'], cuenta['python38'], cuenta['config']), (39, 32, 7))
        self.assertEqual([r for r, _ in lineas], sorted(r for r, _ in lineas))

    def test_a_bases_solo_txt(self):
        carpeta = os.path.join(K.RAIZ, 'parche', 'bases')
        nombres = sorted(os.listdir(carpeta))
        self.assertIn('1.6.0.txt', nombres)
        for n in nombres:
            with self.subTest(archivo=n):
                self.assertTrue(os.path.isfile(os.path.join(carpeta, n)))
                self.assertTrue(n.endswith('.txt') and AP.V3.match(n[:-4]))
        self.assertEqual(sorted(AP.leer_bases(carpeta)), [n[:-4] for n in nombres])
        otra = escribir_bases(os.path.join(self.tmp, 'bases_py'), dict(self.bases))
        K.escribir_arbol(otra, {'convertir.py': b'# no va en parche/bases/\n'})
        self.sin_zip(['--bases', otra], 'convertir.py')

    def test_b_reproducible(self):
        self.assertEqual(os.path.basename(self.zpath), RAIZ_ZIP + '.zip')
        self.assertEqual(os.path.basename(self.zpath2), RAIZ_ZIP + '.zip')
        with open(self.zpath2, 'rb') as fh:
            self.assertEqual(fh.read(), self.crudo)
        self.assertEqual(self.zsha, self.zsha2)
        self.assertEqual(self.zsha, K.sha(self.crudo))
        with open(self.zpath + '.sha256', 'rb') as fh:
            self.assertEqual(fh.read(), ('%s  %s.zip\n' % (self.zsha, RAIZ_ZIP)).encode('ascii'))

    def test_c_una_raiz_y_nada_del_producto_fuera_de_carga(self):
        nombres = [i.filename for i in self.infos]
        self.assertEqual(nombres, sorted(nombres))
        self.assertTrue(all(n.startswith(RAIZ_ZIP + '/') for n in nombres))
        rels = [n[len(RAIZ_ZIP) + 1:] for n in nombres]
        self.assertEqual(rels, self.rels)
        self.assertEqual(set(r.split('/')[0] for r in rels),
                         {'APPLY_PATCH.cmd', 'apply_patch.sh', 'PATCH.txt', 'applier', 'lists', 'payload'})
        fuera = [r for r in rels if not r.startswith('payload/')]
        self.assertEqual([r for r in fuera if r in self.entrega or r.split('/')[0] in
                          ('motor', 'config', 'python', 'python38', 'input', 'output', 'LICENSES', 'LICENCIAS')], [])
        for info in self.infos:
            with self.subTest(miembro=info.filename):
                self.assertEqual(info.date_time, E.FECHA)
                self.assertEqual(info.create_system, 3)
                self.assertEqual(info.external_attr >> 16, 0o100755 if info.filename.endswith('.sh') else 0o100644)

    def test_c_lanzadores_aplicador_carga_y_listas(self):
        cmd, sh = self.leer('APPLY_PATCH.cmd'), self.leer('apply_patch.sh')
        self.assertEqual(cmd.count(b'\n'), cmd.count(b'\r\n'))
        self.assertNotIn(b'\r', sh)
        self.assertEqual(sh, AP._texto(leer(os.path.join(K.RAIZ, 'parche', 'apply_patch.sh')), b'\n'))
        aplicador = sorted(n for n in os.listdir(K.APLICADOR) if n.endswith('.py')) + ['compuerta.py']
        self.assertEqual(sorted(r[8:] for r in self.rels if r.startswith('applier/')), sorted(aplicador))
        self.assertEqual(self.leer('applier/compuerta.py'), leer(os.path.join(K.RAIZ, 'parche', 'compuerta.py')))
        self.assertEqual(self.leer('applier/ap_secuencia.py'), leer(os.path.join(K.APLICADOR, 'ap_secuencia.py')))
        carga = dict((r[8:], self.leer(r)) for r in self.rels if r.startswith('payload/'))
        self.assertEqual(carga, self.entrega)   # sin python/, python38/, input/, output/ ni SHA256SUMS.txt
        for rel in ('config/options.ini', 'config/README.txt', 'config/zones_map.example.csv', 'motor/__init__.py',
                    'CAPTURE_COMMANDS.txt', 'process.cmd'):
            self.assertIn(rel, carga)
        self.assertIn(b"__version__ = '%s'" % DESTINO.encode('ascii'), carga['motor/__init__.py'])
        listas = sorted(r for r in self.rels if r.startswith('lists/'))
        self.assertEqual(listas, ['lists/1.6.0.txt', 'lists/1.6.5.txt', 'lists/1.6.9.txt'])
        for v, datos in self.bases.items():
            self.assertEqual(self.leer('lists/%s.txt' % v), datos)

    def test_d_lista_destino(self):
        datos = self.leer('lists/%s.txt' % DESTINO)
        self.assertEqual(datos.count(b'\n'), datos.count(b'\r\n'))
        lineas = AP.lineas(datos, DESTINO)
        self.assertEqual([r for r, _ in lineas], sorted(r for r, _ in lineas))
        esperado = dict((r, K.sha(d)) for r, d in self.entrega.items())
        esperado.update(PYTHON)
        self.assertEqual(dict(lineas), esperado)

    def test_d_lista_destino_igual_al_kit_completo_con_licencias(self):
        """Con los zips de Python: la lista destino = SHA256SUMS.txt de armar_kit, byte a byte; LICENSES/ en payload/."""
        zdir = os.path.join(self.tmp, 'zips')
        py, py38, terceros = K.zips_python(zdir)
        _, _, rels = AK.armar(py, py38, os.path.join(self.tmp, 'kit'), terceros)
        kit = leer_zip(os.path.join(self.tmp, 'kit', 'ConfigParser_kit_v%s.zip' % DESTINO))[2]
        sumas = kit['ConfigParser_v%s/SHA256SUMS.txt' % DESTINO]
        sin_producto = b''.join(ln for ln in sumas.splitlines(True)
                                if re.search(rb'  (python|python38|LICENSES)/', ln))
        bases = escribir_bases(os.path.join(self.tmp, 'bases_kit'), {'1.6.0': sin_producto + lista({}, ('a.py',))})
        destino = os.path.join(self.tmp, 'd_kit')
        zpath, _, prels = AP.armar(bases, destino, py, py38, terceros)
        datos = leer_zip(zpath)[2]
        self.assertEqual(datos['%s/lists/%s.txt' % (RAIZ_ZIP, DESTINO)], sumas)
        licencias = [r for r in rels if r.startswith('LICENSES/')]
        self.assertEqual(len(licencias), 2)
        for r in licencias:
            self.assertEqual(datos['%s/payload/%s' % (RAIZ_ZIP, r)], kit['ConfigParser_v%s/%s' % (DESTINO, r)])
        self.assertFalse([r for r in prels if r.startswith(('payload/python', 'payload/SHA256SUMS'))])
        # EN-P1: una base como la 1.6.0, con LICENCIAS/: la misma lista destino (LICENSES/) y la misma carga
        vieja = escribir_bases(os.path.join(self.tmp, 'bases_160'),
                               {'1.6.0': sin_producto.replace(b'  LICENSES/', b'  LICENCIAS/') + lista({}, ('a.py',))})
        self.assertIn(b'  LICENCIAS/', leer(os.path.join(vieja, '1.6.0.txt')))
        zvieja = AP.armar(vieja, os.path.join(self.tmp, 'd_kit_160'), py, py38, terceros)[0]
        base_160 = '%s/lists/1.6.0.txt' % RAIZ_ZIP   # la lista base va tal cual; lo demás, igual
        self.assertEqual({r: d for r, d in leer_zip(zvieja)[2].items() if r != base_160},
                         {r: d for r, d in datos.items() if r != base_160})
        otra = escribir_bases(os.path.join(self.tmp, 'bases_otra'), {'1.6.0': sumas.replace(b'Lib/', b'lib/')})
        self.sin_zip(['--bases', otra, '--python', py, '--python38', py38, '--terceros', terceros],
                     'no son los de la base', 'python38/Lib/sintetico.py')

    def test_e_huella_fuera_del_zip_y_parche_txt(self):
        for nombre, datos in self.datos.items():
            self.assertNotIn(self.zsha.encode('ascii'), datos, nombre)
        texto = self.leer('PATCH.txt')
        self.assertEqual(texto.count(b'\n'), texto.count(b'\r\n'))
        texto = texto.decode('utf-8')
        for parte in ('1.6.0 or 1.6.5 to 1.6.9', 'certutil -hashfile %s.zip SHA256' % RAIZ_ZIP,
                      '%s.zip.sha256' % RAIZ_ZIP,
                      '64 characters in a row', '32 pairs separated by spaces', 'by phone',
                      '%s\\APPLY_PATCH.cmd' % RAIZ_ZIP):
            self.assertIn(parte, texto)
        for hueco in AP.HUECOS:
            self.assertNotIn(hueco, texto)
        self.assertIn(('    ' + AP.NOMBRES_MEZCLA + '\n').replace('\n', '\r\n'), texto)   # EN-P4: bases 1.6.0 y 1.6.5

    def test_e_nombres_segun_las_bases(self):
        """EN-P4: desde la 1.6.0 los nombres pasan a inglés (CFG-11, config\\ no se toca); entre 1.6.1+ no cambian."""
        self.assertEqual(AP.nombres(['1.6.0']), AP.NOMBRES_DESDE_160)
        self.assertEqual(AP.nombres(['1.6.1', '1.6.5']), 'File and folder names do not change.')
        self.assertEqual(AP.nombres(['1.6.0', '1.6.5']), AP.NOMBRES_MEZCLA)
        for parte in ('now in English', 'never touches config\\', 'CFG-11'):
            self.assertIn(parte, AP.NOMBRES_DESDE_160)
        self.assertNotIn('do not change', AP.NOMBRES_DESDE_160)
        self.assertTrue(all(len(ln) <= 100 for ln in ('    ' + AP.NOMBRES_MEZCLA).splitlines()))

    def test_e_parche_txt_final(self):
        """161-G: PATCH.txt final (DISENO_PARCHES_161.md §2, §4 y D74; D85), en UTF-8 sin BOM como README.txt y
        FIELD_GUIDE.txt. El título lleva la versión del parche (<target>) y lo que dice de los lanzadores es cierto para cada base."""
        plantilla = leer(os.path.join(K.RAIZ, *AP.PLANTILLA.split('/')))
        for datos in (plantilla, leer(os.path.join(K.RAIZ, 'README.txt')), self.entrega['FIELD_GUIDE.txt']):
            self.assertFalse(datos.startswith(b'\xef\xbb\xbf'))
            datos.decode('utf-8')
        texto = plantilla.decode('utf-8').replace('\r\n', '\n')   # checkout con CRLF en Windows
        self.assertIn('What <target> brings\n', texto)   # EN-H: en inglés; COR-16: la versión sale del hueco
        # COR-16: la lista de lo que trae se escribe a mano en cada parche. Mientras el árbol sea la 1.8.0 va el texto que lo pide;
        # al subir la versión, esta prueba falla hasta que se llene
        if "__version__ = '1.8.0'" not in leer(os.path.join(K.RAIZ, 'motor', '__init__.py')).decode('utf-8'):
            self.assertNotIn('TO BE WRITTEN', texto)
        self.assertNotIn('provisional', texto)
        self.assertEqual([ln for ln in texto.splitlines() if len(ln) > 100], [])
        pasos = ('1. Check the SHA-256', 'certutil -hashfile <zip> SHA256', '64 characters in a row',
                 '32 pairs separated by spaces', 'the project team reads it out to you by\n  phone',
                 '2. Close ConfigParser', '3. Extract the zip INSIDE the ConfigParser folder',
                 '4. Apply the patch', '<folder>\\APPLY_PATCH.cmd, with the same Windows user',
                 '5. If something fails: do not delete or copy anything', 'PATCH_INCOMPLETE_README.txt',
                 'patch_history\\<target>\\CONTINUE.cmd', 'patch_history\\apply_<date_time>.txt',
                 'the PAR-', '6. With "READY", delete the extracted folder', 'Do not delete patch_history\\',
                 'patch_history\\<target>\\REVERT.cmd', 'Use it only if',
                 'Last resort', 'into a NEW folder', 'Move (cut and paste) config\\, input\\ and output\\',
                 'Do not delete the old folder until check says "READY"',
                 'OneDrive, Google Drive, Dropbox, iCloud or in a network\n  folder',
                 'move it whole (cut and paste) to a local disk', 'Never copy anything over')
        for parte in pasos:
            self.assertIn(parte, texto)
        posiciones = [texto.index(p) for p in pasos[:1] + pasos[5:8] + pasos[9:10] + pasos[14:15]]
        self.assertEqual(posiciones, sorted(posiciones))
        # EN-P1: los lanzadores cambian de nombre en cada base; EN-P5: lo dice el hueco <names> (nombres(bases)), no
        # una línea fija, que sería falsa entre versiones 1.6.1 o posteriores
        self.assertNotIn('renames procesar.cmd', texto)
        self.assertIn('<names>', texto)
        for v, datos in AP.leer_bases(os.path.join(K.RAIZ, 'parche', 'bases')).items():
            base = dict(AP.lineas(datos, v))
            for viejo, nuevo in (('procesar.cmd', 'process.cmd'), ('comprobar.cmd', 'check.cmd')):
                with self.subTest(base=v, lanzador=nuevo):
                    self.assertIn(viejo, base)
                    self.assertNotIn(nuevo, base)
                    self.assertIn(nuevo, self.entrega)
                    self.assertNotIn(viejo, self.entrega)

    def test_f_rechazo_por_version(self):
        for bases, texto in (({'1.6.9': self.bases['1.6.0']}, 'base 1.6.9'),
                             ({'1.6.0': self.bases['1.6.0'], '1.7.0': self.bases['1.6.0']}, 'base 1.7.0'),
                             ({'1.6.10': self.bases['1.6.0']}, 'base 1.6.10')):
            with self.subTest(bases=sorted(bases)):
                carpeta = escribir_bases(os.path.join(self.tmp, 'bases_v'), bases)
                self.sin_zip(['--bases', carpeta], 'El destino 1.6.9 no es mayor que la %s' % texto)

    def test_f_rechazo_por_python_distinto(self):
        otro = dict(PYTHON, **{'python38/python.exe': 'd' * 64})
        carpeta = escribir_bases(os.path.join(self.tmp, 'bases_py'), {'1.6.0': self.bases['1.6.0'],
                                                                       '1.6.5': lista(otro, ('process.py',))})
        self.sin_zip(['--bases', carpeta], 'difieren en Python')

    def test_f_base_real_sin_zips(self):
        self.sin_zip(['--bases', os.path.join(K.RAIZ, 'parche', 'bases')], 'LICENSES/',
                     'indique --python y --python38 con los zips del kit base')

    def test_g_rechazo_por_secretos(self):
        llave = b'AGE-SECRET-KEY-1' + b'Q' * 58 + b'\n'
        trampas = (('config/age_recipients.txt', b'# destinatario sintetico\nage1sintetico\n'),
                   ('input/lab-sw-01.txt', b'hostname lab-sw-01\n'),
                   ('input/sub/.gitkeep', b''),
                   ('output/20261201_090000/export.zip', b'PK sintetico'),
                   ('mi_identidad.txt', b'sintetica\n'),
                   ('config/notas.txt', b'# llave sintetica\n' + llave),
                   ('motor/_sintetico.py', b'# ' + llave),
                   ('docs/GUIA_CAMPO.md', leer(os.path.join(K.RAIZ, 'docs', 'GUIA_CAMPO.md')) + llave))
        for rel, datos in trampas:
            with self.subTest(trampa=rel):
                ruta = os.path.join(self.arbol, *rel.split('/'))
                previo = leer(ruta) if os.path.exists(ruta) else None
                K.escribir_arbol(self.arbol, {rel: datos})
                try:
                    self.sin_zip(['--bases', self.carpeta_bases],
                                 'FIELD_GUIDE.txt' if rel.startswith('docs/') else rel)
                finally:
                    if previo is None:
                        os.remove(ruta)
                    else:
                        K.escribir_arbol(self.arbol, {rel: previo})
        for carpeta in ('input/sub', 'output'):
            shutil.rmtree(os.path.join(self.arbol, carpeta), ignore_errors=True)
        self.assertEqual(AP.armar(self.carpeta_bases, os.path.join(self.tmp, 'd3'))[1], self.zsha)

    def test_h_d75_sin_subprocess_ctypes_ni_red(self):
        for nombre in ('armar_parche.py', 'armar_entrega.py', 'armar_kit.py'):
            with self.subTest(archivo=nombre):
                arbol = ast.parse(leer(os.path.join(K.RAIZ, 'tools', nombre)).decode('utf-8'))
                modulos, llamadas, de_os = set(), set(), set()
                for nodo in ast.walk(arbol):
                    if isinstance(nodo, ast.Import):
                        modulos.update(a.name.split('.')[0] for a in nodo.names)
                    elif isinstance(nodo, ast.ImportFrom) and nodo.module:
                        modulos.add(nodo.module.split('.')[0])
                    elif isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name):
                        llamadas.add(nodo.func.id)
                    elif (isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Attribute)
                          and isinstance(nodo.func.value, ast.Name) and nodo.func.value.id == 'os'):
                        de_os.add(nodo.func.attr)
                self.assertIn('os', modulos)
                self.assertEqual(modulos & set(FORBIDDEN_MODULES), set())
                self.assertEqual(llamadas & set(FORBIDDEN_CALLS), set())
                self.assertEqual([f for f in de_os if f in ('system', 'popen', 'startfile', 'kill')
                                  or f.startswith(('exec', 'spawn', 'posix_spawn'))], [])


if __name__ == '__main__':
    unittest.main()
