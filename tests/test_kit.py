# -*- coding: utf-8 -*-
"""Kit de campo (1.6.0, D48): tools/armar_kit.py y lo que D48 agrega a la entrega.

Criterios (ARQUITECTURA_160.md §14), con zips falsos pequeños (un python.exe de texto y un LICENSE.txt) y un
terceros.json temporal con sus huellas; el kit se arma sobre una copia del árbol con trampas (destinatarios, lista de
equipos, tests/, tools/):
  (a) estructura y SHA256SUMS.txt completos; la verificación previa pasa en el kit extraído (comprobar.py: «LISTO»);
  (b) dos armados idénticos;
  (c) huella desconocida, zip de la otra carpeta o miembros con ruta absoluta o «..»: error y sin kit;
  (d) COMANDOS_CAPTURA.txt trae cada comando del catálogo, por plataforma y en su orden;
  (e) el kit no incluye tests/, tools/, docs/ ni destinatarios;
  (f) el trabajo «kit» de CI en verde: lo comprueba el arquitecto.
Además (entrega real): CONSTANCIA_CIFRADO.txt idéntica a docs/ y en SHA256SUMS.txt, de 60 líneas o menos y ninguna de
más de 80 columnas, con el fin de línea de LEEME.txt; GUIA_CAMPO.txt = docs/GUIA_CAMPO.md; tools/terceros.json.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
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
import armar_kit as K  # noqa: E402
from motor.netcap import comandos_faltantes as CF  # noqa: E402

PY = [('python.exe', b'python falso 3.15\r\n'), ('LICENSE.txt', b'licencia falsa 3.15\r\n'),
      ('python315._pth', b'python315.zip\r\n.\r\n'), ('sub/', b''), ('sub/extra.dll', b'dll falsa\r\n')]
PY38 = [('python.exe', b'python falso 3.8\r\n'), ('LICENSE.txt', b'licencia falsa 3.8\r\n')]
MALOS = {'relativa': '../fuera.txt', 'interna': 'sub/../../fuera.txt', 'absoluta': '/abs.txt',
         'unidad': 'C:/abs.txt'}
TRAMPAS = {'config/age_destinatarios.txt': '# destinatario de prueba\n',
           'config/equipos_esperados.txt': 'lab-sw-01\n', 'config/zones_map.csv': 'x\n',
           'tests/test_x.py': 'x\n', 'tools/x.py': 'x\n', '.github/workflows/ci.yml': 'x\n'}
RUTA_RARA = 'kit prueba ñá'


def _zip(ruta, miembros):
    with zipfile.ZipFile(ruta, 'w', zipfile.ZIP_DEFLATED) as zf:
        for nombre, datos in miembros:
            zf.writestr(nombre, datos)
    with open(ruta, 'rb') as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _entrada(nombre, huella, carpeta):
    return {'nombre': nombre, 'version': '0.0', 'url': 'https://example.com/' + nombre, 'sha256': huella,
            'licencia': 'PSF-2.0', 'carpeta': carpeta}


def _copiar_arbol(destino):
    """Lo que armar_entrega lee del repositorio, más las trampas de (e)."""
    for rel in ('procesar.py', 'procesar.cmd', 'procesar.sh', 'comprobar.py', 'comprobar.cmd', 'comprobar.sh',
                'LEEME.txt', 'diagnostico.py', 'diagnostico.cmd', 'diagnostico.sh', 'diagnostico_plantillas.py'):
        os.makedirs(destino, exist_ok=True)
        shutil.copy(os.path.join(RAIZ, rel), destino)
    ignorar = shutil.ignore_patterns('__pycache__')
    for carpeta in ('motor', 'config', 'docs'):
        shutil.copytree(os.path.join(RAIZ, carpeta), os.path.join(destino, carpeta), ignore=ignorar)
    for rel, texto in TRAMPAS.items():
        p = os.path.join(destino, *rel.split('/'))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(texto)


def _sumas(texto):
    """{ruta: huella} de un SHA256SUMS.txt."""
    out = {}
    for linea in texto.decode('ascii').splitlines():
        huella, _, rel = linea.partition('  ')
        out[rel] = huella
    return out


class TestKit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='kit_')
        cls.arbol = os.path.join(cls.tmp, 'arbol')
        _copiar_arbol(cls.arbol)
        cls.parche = mock.patch.object(E, 'RAIZ', cls.arbol)
        cls.parche.start()
        zdir = os.path.join(cls.tmp, 'zips')
        os.makedirs(zdir)
        cls.py = os.path.join(zdir, 'python-falso.zip')
        cls.py38 = os.path.join(zdir, 'python38-falso.zip')
        zips = [_entrada('python-falso.zip', _zip(cls.py, PY), 'python'),
                _entrada('python38-falso.zip', _zip(cls.py38, PY38), 'python38')]
        cls.malos = {}
        for clave, nombre in MALOS.items():
            ruta = os.path.join(zdir, 'malo-%s.zip' % clave)
            zips.append(_entrada(os.path.basename(ruta), _zip(ruta, PY + [(nombre, b'x')]), 'python'))
            cls.malos[clave] = ruta
        cls.terceros = os.path.join(cls.tmp, 'terceros.json')
        with open(cls.terceros, 'w', encoding='utf-8') as fh:
            json.dump({'zips': zips}, fh)
        cls.zpath, cls.zsha, cls.rels = K.armar(cls.py, cls.py38, os.path.join(cls.tmp, 'd1'), cls.terceros)
        with zipfile.ZipFile(cls.zpath) as zf:
            cls.infos = zf.infolist()
            cls.datos = dict((i.filename, zf.read(i)) for i in cls.infos)
        cls.base = 'ConfigParser_v%s/' % E.version()

    @classmethod
    def tearDownClass(cls):
        cls.parche.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def leer(self, rel):
        return self.datos[self.base + rel]

    def _sin_kit(self, argv, destino):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            codigo = K.main(argv + ['--destino', destino, '--terceros', self.terceros])
        self.assertEqual(codigo, 1)
        self.assertTrue(err.getvalue().startswith('ERROR: '))
        self.assertFalse(os.path.exists(destino) and os.listdir(destino))
        return err.getvalue()

    def test_a_estructura_y_sumas(self):
        self.assertEqual(os.path.basename(self.zpath), 'ConfigParser_kit_v%s.zip' % E.version())
        self.assertTrue(all(n.startswith(self.base) for n in self.datos))
        archivos = sorted(n[len(self.base):] for n in self.datos if not n.endswith('/'))
        self.assertEqual([n for n in self.datos if n.endswith('/')], [self.base + 'entrada/'])
        entrega = [r for r, _ in E.contenido()]
        terceros = (['python/' + n for n, _ in PY if not n.endswith('/')] + ['python38/' + n for n, _ in PY38] +
                    ['LICENCIAS/python-falso-LICENSE.txt', 'LICENCIAS/python38-falso-LICENSE.txt'])
        self.assertEqual(archivos, sorted(entrega + terceros + ['SHA256SUMS.txt']))
        self.assertEqual(self.leer('python/sub/extra.dll'), b'dll falsa\r\n')
        self.assertEqual(self.leer('LICENCIAS/python38-falso-LICENSE.txt'), b'licencia falsa 3.8\r\n')
        sumas = _sumas(self.leer('SHA256SUMS.txt'))
        self.assertEqual(sorted(sumas), [a for a in archivos if a != 'SHA256SUMS.txt'])
        for rel, huella in sumas.items():
            self.assertEqual(hashlib.sha256(self.leer(rel)).hexdigest(), huella, rel)
        for i in self.infos:
            self.assertEqual(i.date_time, E.FECHA)
            modo = i.external_attr >> 16
            self.assertEqual(modo, 0o40755 if i.filename.endswith('/') else
                             0o100755 if i.filename.endswith('.sh') else 0o100644, i.filename)
        with open(self.zpath + '.sha256', encoding='ascii') as fh:
            self.assertEqual(fh.read(), '%s  %s\n' % (self.zsha, os.path.basename(self.zpath)))

    def test_a_verificacion_previa_en_el_kit_extraido(self):
        destino = os.path.join(self.tmp, RUTA_RARA)
        with zipfile.ZipFile(self.zpath) as zf:
            zf.extractall(destino)
        raiz = os.path.join(destino, self.base.rstrip('/'))
        fuera_de_config = [r for r in _sumas(self.leer('SHA256SUMS.txt')) if not r.startswith('config/')]
        env = dict(os.environ, PYTHONIOENCODING='utf-8')
        r = subprocess.run([sys.executable, 'comprobar.py'], cwd=raiz, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
        salida = r.stdout.decode('utf-8', 'replace').replace('\r\n', '\n')
        self.assertEqual(r.returncode, 0, salida)
        self.assertIn('intact copy: %d files' % len(fuera_de_config), salida)
        self.assertIn('READY: this computer can process.', salida)

    def test_b_dos_armados_identicos(self):
        zpath, zsha, rels = K.armar(self.py, self.py38, os.path.join(self.tmp, 'd2'), self.terceros)
        self.assertEqual((os.path.basename(zpath), zsha, rels), (os.path.basename(self.zpath), self.zsha, self.rels))
        with open(zpath, 'rb') as f1, open(self.zpath, 'rb') as f2:
            self.assertEqual(f1.read(), f2.read())

    def test_b_sin_python38(self):
        zpath = K.armar(self.py, None, os.path.join(self.tmp, 'd3'), self.terceros)[0]
        with zipfile.ZipFile(zpath) as zf:
            nombres = zf.namelist()
        self.assertIn(self.base + 'python/python.exe', nombres)
        self.assertEqual([n for n in nombres if '/python38/' in n or 'python38-falso' in n], [])

    def test_c_huella_desconocida(self):
        otro = os.path.join(self.tmp, 'python-otro.zip')
        _zip(otro, PY + [('extra.txt', b'no listado')])
        err = self._sin_kit(['--python', otro], os.path.join(self.tmp, 'c1'))
        self.assertIn('no está en terceros.json', err)
        err = self._sin_kit(['--python', self.py, '--python38', otro], os.path.join(self.tmp, 'c2'))
        self.assertIn('python-otro.zip', err)

    def test_c_zip_de_la_otra_carpeta(self):
        err = self._sin_kit(['--python', self.py38], os.path.join(self.tmp, 'c3'))
        self.assertIn('va con --python38, no con --python', err)

    def test_c_miembros_con_ruta_no_admitida(self):
        for clave, ruta in sorted(self.malos.items()):
            with self.subTest(clave):
                err = self._sin_kit(['--python', ruta], os.path.join(self.tmp, 'c-' + clave))
                self.assertIn('ruta no admitida', err)

    def test_c_terceros_real(self):
        conocidos = K.leer_terceros(K.TERCEROS)
        self.assertEqual(sorted((z['nombre'], z['carpeta'], z['licencia']) for z in conocidos.values()),
                         [('python-3.15.2-embed-amd64.zip', 'python', 'PSF-2.0'),
                          ('python-3.8.10-embed-amd64.zip', 'python38', 'PSF-2.0')])
        for huella, z in conocidos.items():
            self.assertEqual(z['url'], 'https://www.python.org/ftp/python/%s/%s' % (z['version'], z['nombre']))
        self.assertIn('d012f3aa29cf07436dae8aea1fec0fd195c2612a0b059b1f915ae0afb9ad1f62', conocidos)
        self.assertIn('abbe314e9b41603dde0a823b76f5bbbe17b3de3e5ac4ef06b759da5466711271', conocidos)

    def test_d_comandos_captura(self):
        lineas = self.leer('COMANDOS_CAPTURA.txt').decode('utf-8').split('\n')
        secciones, actual = {}, None
        for i, linea in enumerate(lineas):
            if ' ===== ' in linea and linea.endswith(' ====='):
                actual = linea.split(' ===== ')[1][:-6]
                for plat in actual.split(', '):
                    secciones[plat] = []
            elif actual and linea and linea[0] not in '!#':
                for plat in actual.split(', '):
                    secciones[plat].append((lineas[i - 1], linea))
        self.assertEqual(sorted(secciones), sorted(CF.COMMAND_CATALOG))
        for plat, catalogo in CF.COMMAND_CATALOG.items():
            with self.subTest(plat):
                self.assertEqual([c for _, c in secciones[plat]], [c for c, _, _ in catalogo])
                for (nota, _), (_, para, proto) in zip(secciones[plat], catalogo):
                    self.assertIn(para, nota)
                    self.assertEqual('if the device runs' in nota, bool(proto), nota)

    def test_e_sin_tests_tools_docs_ni_destinatarios(self):
        rels = [n[len(self.base):] for n in self.datos]
        self.assertEqual([r for r in rels if r.split('/')[0] in ('tests', 'tools', 'docs', '.github')], [])
        config = sorted(r for r in rels if r.startswith('config/'))
        self.assertTrue(config)
        for r in config:
            self.assertTrue(r in ('config/LEEME.txt', 'config/opciones.ini') or '.ejemplo.' in r, r)


class TestFlujoKit(unittest.TestCase):
    """(f) solo se comprueba en GitHub (arquitecto); aquí, que el flujo lo pide como dice el contrato."""

    def test_f_flujo_estatico(self):
        with open(os.path.join(RAIZ, '.github', 'workflows', 'ci.yml'), encoding='utf-8') as fh:
            yml = fh.read()
        for texto in ('  kit:\n', 'runs-on: windows-latest', 'tools/armar_kit.py', 'comprobar.cmd', 'procesar.cmd',
                      'C:\\kit prueba ñá', 'tests\\netcap\\samples\\inputs', "if: runner.os == 'Linux'",
                      'age-v1.4.0-linux-amd64.tar.gz', 'sha256sum -c',
                      '63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd', 'CONFIGPARSER_AGE='):
            self.assertIn(texto, yml)
        for z in K.leer_terceros(K.TERCEROS).values():   # las descargas son las URL oficiales de terceros.json
            self.assertIn(z['url'], yml)


class TestEntregaD48(unittest.TestCase):
    """La entrega real (sin parches): los tres archivos de D48."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='entrega_d48_')
        zpath = E.armar(cls.tmp)[0]
        base = os.path.splitext(os.path.basename(zpath))[0] + '/'
        with zipfile.ZipFile(zpath) as zf:
            cls.datos = dict((n[len(base):], zf.read(n)) for n in zf.namelist())

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _repo(self, rel):
        with open(os.path.join(RAIZ, *rel.split('/')), 'rb') as fh:
            return fh.read()

    def test_constancia(self):
        datos = self.datos['CONSTANCIA_CIFRADO.txt']
        self.assertEqual(datos, self._repo('docs/CONSTANCIA_CIFRADO.txt'))
        self.assertEqual(_sumas(self.datos['SHA256SUMS.txt'])['CONSTANCIA_CIFRADO.txt'],
                         hashlib.sha256(datos).hexdigest())
        texto = datos.decode('utf-8')
        self.assertFalse(texto.startswith('\ufeff'))
        self.assertLessEqual(len(texto.splitlines()), 60)
        self.assertLessEqual(max(len(ln) for ln in texto.splitlines()), 80)
        self.assertEqual(b'\r\n' in datos, b'\r\n' in self._repo('LEEME.txt'))
        for campo in ('Place', 'age_destinatarios.txt', 'last 8 characters', 'delivered their public key',
                      'declined to generate their key', 'opens', 'does not open', 'export.zip.age', '(64 characters)',
                      'salida\\', 'Name:', 'Title:', 'Signature:', 'Date:'):   # EN-H: en inglés
            self.assertIn(campo, texto)

    def test_guia_y_comandos(self):
        self.assertEqual(self.datos['GUIA_CAMPO.txt'], self._repo('docs/GUIA_CAMPO.md'))
        sumas = _sumas(self.datos['SHA256SUMS.txt'])
        for rel in ('COMANDOS_CAPTURA.txt', 'GUIA_CAMPO.txt', 'CONSTANCIA_CIFRADO.txt'):
            self.assertEqual(sumas[rel], hashlib.sha256(self.datos[rel]).hexdigest())


if __name__ == '__main__':
    unittest.main()
