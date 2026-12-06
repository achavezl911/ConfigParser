# -*- coding: utf-8 -*-
"""Herramientas de oficina (1.6.0, D45, micro cambio I): tools/llaves.py y tools/descifrar.py.

Criterios del contrato (§11): (a) descifrar abre el archivo cifrado por age 1.4.0 real (ESPEC §5) con la identidad
B; (b) abre kat1 a kat4, y kat2 también con la A; (c) identidad equivocada, archivo truncado, un byte cambiado en
cada zona de kat1 o agregado al final: error y sin archivo de salida (más los casos de rigor del encabezado y de la
carga, armados aquí con MAC correcto); (d) generar + cifrar + descifrar: ida y vuelta; (e) generar no sobrescribe;
(f) la entrega no incluye tools/; (g) huella que no coincide: error. Con CONFIGPARSER_AGE apuntando a un age real,
prueba cruzada en los dos sentidos (si no, se omite).

Los guiones se corren con -I -X utf8 (sin la carpeta del guion en sys.path, como el Python portátil). Solo llaves y
datos sintéticos (las de §4 son las de prueba del RFC 7748).
"""

import base64
import contextlib
import errno
import hashlib
import hmac
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
TOOLS = os.path.join(RAIZ, 'tools')
for _p in (RAIZ, TOOLS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import armar_entrega as E  # noqa: E402
import descifrar as D  # noqa: E402
import llaves as L  # noqa: E402
from motor import cifrado as C  # noqa: E402
from motor import cifrado_primitivas as P  # noqa: E402
from tests.test_cifrado import (A_IDENTIDAD, B_DESTINATARIO, B_IDENTIDAD, KAT1_ENCABEZADO, KATS,  # noqa: E402
                                _escribir, _leer, fuente_de_prueba, generar, publica_de)

# ESPEC §5: archivo cifrado por age 1.4.0 real (claro = el de kat1, destinatario B); las tres líneas unidas.
AGE_REAL = base64.b64decode(
    'YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSA4VTN3SEpLU2NWVjVucVV4ZG1acWpsTHVnNkxKRUJxZkNmdk1VOWFKcHpRCml4c3R6bk9j'
    'Rzh1VnBKM2dQU1UwVVd6bTRJalFSNEdwZWhUUnNpY3FBRXcKLS0tIHZKMERCKzdQbDF0RjNmOXZLVW04LzFxd2pDcmVBTGVQaUlzaXV5cnVIRjQK'
    'acKw3/erMEukxKtXjxNnNrGuaUyxYWVRN86SoXI3MqmiLAt/wZh0TgRMuR9kODOhIg==')
AGE_REAL_SHA256 = '352a5b29fd71166f8f62b0ad9cc58af85e12ed9f9cc2f55c27fbcf65f092123e'
KAT1_CLARO = KATS[0][1]
_E = len(KAT1_ENCABEZADO)   # 168: kat1 = encabezado ‖ nonce (16) ‖ cifrado (17) ‖ etiqueta (16)
ZONAS_KAT1 = (('intro', 3), ('tipo de estrofa', 25), ('compartida', 40), ('cuerpo', 90), ('---', 121),
              ('MAC', 140), ('nonce', _E + 5), ('carga', _E + 16 + 5), ('etiqueta', _E + 16 + 17 + 5))
SECRETOS = ('AGE-SECRET-KEY-', B_IDENTIDAD, A_IDENTIDAD)


def _guion(nombre, *args):
    """Corre tools/<nombre> con -I -X utf8; (código, stdout, stderr) con \\r\\n normalizado."""
    r = subprocess.run([sys.executable, '-I', '-X', 'utf8', os.path.join(TOOLS, nombre)] + list(args),
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    return (r.returncode,) + tuple(t.decode('utf-8', 'replace').replace('\r\n', '\n') for t in (r.stdout, r.stderr))


def _main(modulo, *args):
    """modulo.main(args) en el mismo proceso: (código, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        codigo = modulo.main(list(args))
    return codigo, out.getvalue(), err.getvalue()


def _b64(datos):
    return base64.b64encode(datos).rstrip(b'=')


def armar(trozos, antes=b'', despues=b'', estrofa=None, crlf=False):
    """Archivo age para B con llave de archivo fija y MAC correcto. trozos: [(claro, indicador de último)];
    antes/despues: estrofas extra alrededor de la X25519; estrofa: función que altera la X25519 (bytes -> bytes)."""
    llave, nonce = bytes(range(16)), bytes(range(16, 32))
    x = C._estrofa(llave, publica_de(B_DESTINATARIO), fuente_de_prueba())
    encabezado = C.INTRO + b'\n' + antes + (estrofa(x) if estrofa else x) + despues + b'---'
    linea = encabezado + b' ' + _b64(hmac.new(P.hkdf_sha256(llave, b'', b'header', 32), encabezado,
                                              hashlib.sha256).digest()) + b'\n'
    if crlf:
        linea = linea.replace(b'\n', b'\r\n')
    clave = P.hkdf_sha256(llave, nonce, b'payload', 32)
    return linea + nonce + b''.join(P.chacha20_poly1305_sellar(
        clave, i.to_bytes(11, 'big') + (b'\x01' if ultimo else b'\x00'), claro) for i, (claro, ultimo) in
        enumerate(trozos))


def _no_canonico(estrofa):
    """La compartida con los 2 bits sobrantes de su último carácter en 1: mismos 32 octetos, otro texto."""
    alfabeto = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    fin = estrofa.index(b'\n')
    return estrofa[:fin - 1] + bytes((alfabeto[alfabeto.index(estrofa[fin - 1]) | 3],)) + estrofa[fin:]


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='oficina_')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.id_b = self.ruta('b.txt', '# identidad sintética B\n%s\n' % B_IDENTIDAD)
        self.id_a = self.ruta('a.txt', '%s\r\n' % A_IDENTIDAD)       # también con CRLF

    def ruta(self, nombre, datos=None):
        p = os.path.join(self.tmp, nombre)
        if datos is not None:
            _escribir(p, datos)
        return p

    def kat(self, nombre, carpeta='k'):
        """carpeta/export.zip.age con el caso de respuesta conocida nombre (comprobado byte a byte)."""
        caso = [k for k in KATS if k[0] == nombre][0]
        origen, destino = self.ruta(carpeta + '_claro', caso[1]), self.ruta(os.path.join(carpeta, 'export.zip.age'))
        os.makedirs(os.path.dirname(destino), exist_ok=True)
        C.cifrar_archivo(origen, destino, [publica_de(d) for d in caso[2]], fuente_de_prueba())
        self.assertEqual(hashlib.sha256(_leer(destino)).hexdigest(), caso[4])
        return destino, caso[1]

    def sin_salida(self, carpeta):
        self.assertEqual(sorted(os.listdir(carpeta)), ['export.zip.age'])

    def sin_secretos(self, *textos):
        for t in textos:
            for s in SECRETOS:
                self.assertNotIn(s.upper(), t.upper())


class TestA_AgeReal(_Base):
    """(a) El archivo de age 1.4.0 real abre con la identidad B (y no con la A)."""

    def test_a(self):
        self.assertEqual(hashlib.sha256(AGE_REAL).hexdigest(), AGE_REAL_SHA256)
        ruta = self.ruta(os.path.join('r', 'real.age'), AGE_REAL)
        codigo, out, err = _guion('descifrar.py', self.id_b, ruta)
        self.assertEqual((codigo, err), (0, ''))
        self.assertEqual(_leer(ruta[:-4]), KAT1_CLARO)
        self.assertEqual(out.splitlines(), [D.HECHO % (ruta[:-4], 17), D.HECHO_SHA % KATS[0][5],
                                            D.HUELLA_NO % 'real.sha256'])
        codigo, out, err = _guion('descifrar.py', self.id_a, ruta, self.ruta('otra'))
        self.assertEqual((codigo, out), (D.CODIGO_IDENTIDAD, ''))
        self.assertIn('la identidad no abre este archivo', err)
        self.assertFalse(os.path.lexists(self.ruta('otra')) or os.path.lexists(self.ruta('otra.tmp')))
        self.sin_secretos(out, err)


class TestB_Kats(_Base):
    """(b) kat1 a kat4 abren con la identidad B; kat2 también con la A."""

    def test_b(self):
        for nombre, _, destinatarios, _, _, sha in KATS:
            for identidad in (self.id_b, self.id_a)[:len(destinatarios)]:
                with self.subTest(caso=nombre, identidad=os.path.basename(identidad)):
                    carpeta = '%s_%s' % (nombre, os.path.basename(identidad)[0])
                    ruta, claro = self.kat(nombre, carpeta)
                    codigo, out, err = _main(D, identidad, ruta)
                    self.assertEqual((codigo, err), (0, ''))
                    self.assertEqual(_leer(ruta[:-4]), claro)
                    self.assertIn(D.HECHO_SHA % sha, out)
                    self.assertEqual(sorted(os.listdir(os.path.dirname(ruta))), ['export.zip', 'export.zip.age'])


class TestC_Errores(_Base):
    """(c) Identidad equivocada, truncado, un byte cambiado en cada zona de kat1 o agregado: error, sin salida."""

    def falla(self, datos, codigo=D.CODIGO_DANADO, identidad=None):
        carpeta = self.ruta('c%d' % len(os.listdir(self.tmp)))
        ruta = self.ruta(os.path.join(carpeta, 'export.zip.age'), datos)
        r = _main(D, identidad or self.id_b, ruta)
        self.assertEqual(r[:2], (codigo, ''), r[2])
        self.assertIn({D.CODIGO_DANADO: 'archivo dañado o alterado', D.CODIGO_IDENTIDAD:
                       'la identidad no abre este archivo'}[codigo], r[2])
        self.sin_salida(carpeta)
        self.sin_secretos(r[2])

    def test_c_identidad_equivocada(self):
        otra = self.ruta('otra.txt', '%s\n' % generar()[2])
        self.falla(_leer(self.kat('kat1')[0]), D.CODIGO_IDENTIDAD, otra)
        self.falla(_leer(self.kat('kat1')[0]), D.CODIGO_IDENTIDAD, self.id_a)

    def test_c_cada_zona_de_kat1(self):
        kat1 = _leer(self.kat('kat1')[0])
        self.assertEqual(kat1[:_E], KAT1_ENCABEZADO)
        for zona, i in ZONAS_KAT1:
            with self.subTest(zona=zona):
                alterado = bytearray(kat1)
                alterado[i] ^= 0x01
                # en la estrofa X25519 la identidad ya no abre nada; en el resto, dañado
                codigo = D.CODIGO_IDENTIDAD if zona in ('tipo de estrofa', 'compartida', 'cuerpo') else D.CODIGO_DANADO
                self.falla(bytes(alterado), codigo)
        with self.subTest(zona='byte agregado'):
            self.falla(kat1 + b'\x00')

    def test_c_truncado(self):
        kat1 = _leer(self.kat('kat1')[0])
        for n in (0, 10, _E - 1, _E, _E + 15, _E + 16, _E + 16 + 15, len(kat1) - 1):
            with self.subTest(octetos=n):
                self.falla(kat1[:n])
        kat4 = _leer(self.kat('kat4')[0])
        for n in (_E + 16 + 65552, _E + 16 + 65552 + 1, len(kat4) - 1):   # en el borde de un bloque: indicador
            with self.subTest(kat4=n):
                self.falla(kat4[:n])
        self.falla(kat4 + b'\x00')

    def test_c_rigor_del_encabezado(self):
        claro = [(b'datos sinteticos', True)]
        otra = b'-> ejemplo uno 2\n' + _b64(bytes(range(60)))[:64] + b'\n' + _b64(bytes(range(60)))[64:] + b'\n'
        ok = (('otra estrofa antes', dict(antes=otra)), ('otra estrofa después, cuerpo vacío',
                                                        dict(despues=b'-> vacio\n\n')))
        for nombre, kw in ok:
            with self.subTest(caso=nombre):
                ruta = self.ruta(os.path.join(nombre.replace(' ', '_'), 'x.age'), armar(claro, **kw))
                self.assertEqual(_main(D, self.id_b, ruta)[0], 0)
                self.assertEqual(_leer(ruta[:-4]), b'datos sinteticos')
        malos = (
            ('compartida no canónica', dict(estrofa=_no_canonico)),
            ('compartida con relleno', dict(estrofa=lambda x: x.replace(b'\n', b'=\n', 1))),
            ('X25519 con un argumento de más', dict(estrofa=lambda x: x.replace(b'\n', b' extra\n', 1))),
            ('dos espacios', dict(estrofa=lambda x: x.replace(b'X25519 ', b'X25519  ', 1))),
            ('cuerpo de 64 sin línea corta', dict(despues=b'-> e\n' + _b64(bytes(48)) + b'\n')),
            ('cuerpo con caracteres fuera de base64', dict(despues=b'-> e\nab*d\n')),
            ('argumento vacío', dict(despues=b'-> \n\n')),
            ('CRLF', dict(crlf=True)),
        )
        for nombre, kw in malos:
            with self.subTest(caso=nombre):
                self.falla(armar(claro, **kw))
        with self.subTest(caso='sin estrofas'):
            self.falla(C.INTRO + b'\n--- ' + _b64(bytes(32)) + b'\n' + bytes(32))
        with self.subTest(caso='MAC con relleno'):
            datos = armar(claro)
            fin = datos.index(b'\n--- ') + 48
            self.falla(datos[:fin] + b'=' + datos[fin:])

    def test_c_rigor_de_la_carga(self):
        lleno = bytes(65536)
        bien = (('vacío', [(b'', True)]), ('un bloque lleno', [(lleno, True)]),
                ('dos bloques', [(lleno, False), (b'x', True)]))
        for nombre, trozos in bien:
            with self.subTest(caso=nombre):
                ruta = self.ruta(os.path.join(nombre.replace(' ', '_'), 'x.age'), armar(trozos))
                self.assertEqual(_main(D, self.id_b, ruta)[0], 0)
                self.assertEqual(_leer(ruta[:-4]), b''.join(c for c, _ in trozos))
        malos = (('bloque final vacío tras uno lleno', [(lleno, False), (b'', True)]),
                 ('sin indicador de último', [(b'x', False)]),
                 ('indicador antes del final', [(lleno, True), (b'x', True)]),
                 ('bloque corto que no es el último', [(b'x', False), (b'y', True)]))
        for nombre, trozos in malos:
            with self.subTest(caso=nombre):
                self.falla(armar(trozos))

    def test_c_interrumpido_y_tmp_previo(self):
        ruta, _ = self.kat('kat1')
        with mock.patch.object(D, 'abrir_carga', side_effect=KeyboardInterrupt):
            self.assertEqual(_main(D, self.id_b, ruta)[0], D.CODIGO_ERROR)
        self.sin_salida(os.path.dirname(ruta))
        with mock.patch.object(D, 'abrir_carga', side_effect=OSError(errno.ENOSPC, 'x')):
            codigo, _, err = _main(D, self.id_b, ruta)
        self.assertEqual(codigo, D.CODIGO_ERROR)
        self.assertIn('OSError', err)
        self.sin_salida(os.path.dirname(ruta))
        _escribir(ruta[:-4] + '.tmp', b'previo')
        codigo, _, err = _main(D, self.id_b, ruta)
        self.assertEqual((codigo, err.strip()), (D.CODIGO_ERROR, 'ERROR: ' + D.ERROR_TMP % (ruta[:-4] + '.tmp')))
        self.assertEqual(_leer(ruta[:-4] + '.tmp'), b'previo')


class TestD_IdaYVuelta(_Base):
    """(d) generar + cifrar con el producto + descifrar; publica; salida por defecto y que no sobrescribe."""

    def test_d(self):
        identidad = self.ruta('mia.txt')
        codigo, out, err = _guion('llaves.py', 'generar', identidad)
        self.assertEqual((codigo, err), (0, ''))
        destinatario = out.strip()
        self.assertEqual(out, destinatario + '\n')                  # en pantalla solo la llave pública
        self.assertTrue(destinatario.startswith('age1') and len(destinatario) == 62)
        self.sin_secretos(out)
        lineas = _leer(identidad).decode('ascii').split('\n')
        self.assertTrue(lineas[0].startswith('# created: 20'))
        self.assertEqual(lineas[1], '# public key: ' + destinatario)
        self.assertTrue(lineas[2].startswith('AGE-SECRET-KEY-1') and lineas[3:] == [''])
        self.assertEqual(L.publica(L.leer_identidades(identidad)[0]), destinatario)
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(os.stat(identidad).st_mode), 0o600)
        self.assertEqual(_guion('llaves.py', 'publica', identidad), (0, destinatario + '\n', ''))
        claro = os.urandom(2 * 65536 + 7)
        origen, ruta = self.ruta('claro', claro), self.ruta(os.path.join('d', 'export.zip.age'))
        os.makedirs(os.path.dirname(ruta))
        C.cifrar_archivo(origen, ruta, [publica_de(generar()[1]), publica_de(destinatario)])
        codigo, out, err = _guion('descifrar.py', identidad, ruta)
        self.assertEqual((codigo, err), (0, ''))
        self.assertEqual(_leer(ruta[:-4]), claro)
        self.sin_secretos(out)
        codigo, out, err = _guion('descifrar.py', identidad, ruta)    # la salida ya existe: no se sobrescribe
        self.assertEqual((codigo, out), (D.CODIGO_ERROR, ''))
        self.assertIn(D.ERROR_EXISTE % ruta[:-4], err)
        self.assertEqual(_leer(ruta[:-4]), claro)

    def test_d_errores_de_uso(self):
        self.assertEqual(_main(L, 'otra', 'x')[0], 1)
        self.assertEqual(_main(D, 'x')[0], 1)
        ruta, _ = self.kat('kat1')
        sin_age = self.ruta('kat1.bin', _leer(ruta))
        self.assertIn(D.ERROR_SIN_SALIDA % sin_age, _main(D, self.id_b, sin_age)[2])
        r = _main(D, self.id_b, sin_age, self.ruta('kat1.txt'))
        self.assertEqual((r[0], r[1].splitlines()[-1]), (0, D.HUELLA_SIN_AGE))
        publica = self.ruta('pub.txt', B_DESTINATARIO + '\n')
        pq = self.ruta('pq.txt', '# sintética\n%s\n' % P.bech32_codificar('age-secret-key-pq-', bytes(32)).upper())
        for archivo, texto in ((publica, L.ERROR_ES_PUBLICA % (1, publica)), (pq, L.ERROR_LINEA % (2, pq)),
                               (self.ruta('vacia.txt', '# nada\n'), L.ERROR_SIN_IDENTIDAD % self.ruta('vacia.txt')),
                               (self.ruta('no_hay.txt'), L.ERROR_LEER % (self.ruta('no_hay.txt'),
                                                                         'FileNotFoundError'))):
            with self.subTest(archivo=os.path.basename(archivo)):
                self.assertEqual(_main(L, 'publica', archivo), (1, '', 'ERROR: %s\n' % texto))
                self.assertEqual(_main(D, archivo, ruta)[:2], (1, ''))
        self.sin_salida(os.path.dirname(ruta))


class TestE_NoSobrescribe(_Base):
    """(e) generar no sobrescribe un archivo existente; si la escritura falla, no deja el archivo a medias."""

    def test_e(self):
        existente = self.ruta('ya.txt', 'contenido previo\n')
        codigo, out, err = _guion('llaves.py', 'generar', existente)
        self.assertEqual((codigo, out, err), (1, '', 'ERROR: %s\n' % (L.ERROR_EXISTE % existente)))
        self.assertEqual(_leer(existente), b'contenido previo\n')
        nueva = self.ruta('nueva.txt')
        with mock.patch.object(L.os, 'fdopen', side_effect=OSError(errno.ENOSPC, 'x')):
            self.assertEqual(_main(L, 'generar', nueva), (1, '', 'ERROR: %s\n' % (L.ERROR_CREAR % (nueva, 'OSError'))))
        self.assertFalse(os.path.lexists(nueva))
        if hasattr(os, 'symlink') and os.name == 'posix':           # tampoco a través de un enlace roto
            enlace = self.ruta('enlace.txt')
            os.symlink(self.ruta('destino.txt'), enlace)
            self.assertEqual(_main(L, 'generar', enlace)[0], 1)
            self.assertFalse(os.path.lexists(self.ruta('destino.txt')))


class TestE_FueraDeRaiz(_Base):
    """(e) Corrección N3: generar rechaza una ruta dentro de la carpeta de ConfigParser (código 1, texto fijo, sin crear
    archivo ni carpeta); fuera de ella, como siempre. Una ruta relativa se resuelve desde el directorio actual."""

    NOMBRE = 'n3_prueba_identidad.txt'

    def setUp(self):
        super().setUp()
        self.addCleanup(os.chdir, os.getcwd())

    def test_dentro_de_raiz(self):
        carpetas = (RAIZ, os.path.join(RAIZ, 'config'))
        for carpeta in carpetas:   # si la regla fallara, que no quede una llave en el repositorio
            self.addCleanup(lambda r=os.path.join(carpeta, self.NOMBRE): os.path.lexists(r) and os.remove(r))
        antes = [sorted(os.listdir(c)) for c in carpetas]
        esperado = (1, '', 'ERROR: %s\n' % L.ERROR_EN_RAIZ)
        rutas = [os.path.join(RAIZ, self.NOMBRE), os.path.join(RAIZ, 'config', self.NOMBRE),
                 os.path.join(RAIZ, 'n3_carpeta_nueva', self.NOMBRE), os.path.join(RAIZ, 'tests', '..', self.NOMBRE)]
        if hasattr(os, 'symlink') and os.name == 'posix':           # por un enlace a la carpeta: se compara la real
            os.symlink(RAIZ, self.ruta('enlace'))
            rutas.append(os.path.join(self.ruta('enlace'), 'config', self.NOMBRE))
        for ruta in rutas:
            with self.subTest(ruta=ruta):
                self.assertEqual(_main(L, 'generar', ruta), esperado)
        self.assertEqual(_guion('llaves.py', 'generar', rutas[0]), esperado)
        for actual, relativas in ((RAIZ, (self.NOMBRE, os.path.join('config', self.NOMBRE))),
                                  (os.path.join(RAIZ, 'config'), (self.NOMBRE, os.path.join('..', self.NOMBRE)))):
            os.chdir(actual)
            for relativa in relativas:
                with self.subTest(actual=actual, relativa=relativa):
                    self.assertEqual(_main(L, 'generar', relativa), esperado)
        self.assertEqual([sorted(os.listdir(c)) for c in carpetas], antes)
        self.assertFalse(os.path.lexists(os.path.join(RAIZ, 'n3_carpeta_nueva')))

    def test_fuera_de_raiz(self):
        os.chdir(self.tmp)                                          # relativa, desde una carpeta fuera de RAIZ
        codigo, out, err = _main(L, 'generar', self.NOMBRE)
        self.assertEqual((codigo, err), (0, ''))
        self.assertEqual(L.publica(L.leer_identidades(self.ruta(self.NOMBRE))[0]), out.strip())
        os.makedirs(self.ruta('llaves_configparser'))
        ruta = self.ruta(os.path.join('llaves_configparser', self.NOMBRE))
        codigo, out, err = _guion('llaves.py', 'generar', ruta)
        self.assertEqual((codigo, err), (0, ''))
        self.assertEqual(L.publica(L.leer_identidades(ruta)[0]), out.strip())
        with mock.patch.object(L, 'RAIZ', self.ruta('cp')):          # un hermano con el mismo prefijo no está dentro
            self.assertFalse(L.dentro_de_raiz(self.ruta(os.path.join('cp_otra', self.NOMBRE))))
            self.assertTrue(L.dentro_de_raiz(self.ruta(os.path.join('cp', 'sub', self.NOMBRE))))


class TestF_Entrega(unittest.TestCase):
    """(f) La entrega no incluye tools/ (tampoco las herramientas de oficina)."""

    def test_f(self):
        for nombre in ('llaves.py', 'descifrar.py'):
            self.assertTrue(os.path.isfile(os.path.join(TOOLS, nombre)))
        self.assertEqual([r for r in E.archivos() if r.startswith('tools/') or r.endswith(('llaves.py',
                                                                                         'descifrar.py'))], [])


class TestG_Huella(_Base):
    """(g) Con export.zip.sha256 junto al .age: huella que no coincide (o ilegible) es error; la que coincide, OK."""

    def test_g(self):
        ruta, claro = self.kat('kat1')
        huella = os.path.join(os.path.dirname(ruta), 'export.zip.sha256')
        for texto in ('0' * 64 + '  export.zip\n', 'no es una huella\n', ''):
            with self.subTest(contenido=texto[:8]):
                _escribir(huella, texto)
                codigo, out, err = _guion('descifrar.py', self.id_b, ruta)
                self.assertEqual((codigo, out), (D.CODIGO_HUELLA, ''))
                self.assertIn('la huella no coincide con export.zip.sha256', err)
                self.assertEqual(sorted(os.listdir(os.path.dirname(ruta))), ['export.zip.age', 'export.zip.sha256'])
        _escribir(huella, '%s  export.zip\n' % hashlib.sha256(claro).hexdigest().upper())
        codigo, out, err = _guion('descifrar.py', self.id_b, ruta)
        self.assertEqual((codigo, err, out.splitlines()[-1]), (0, '', D.HUELLA_SI % 'export.zip.sha256'))
        self.assertEqual(_leer(ruta[:-4]), claro)


class TestCruzada_AgeReal(_Base):
    """Con CONFIGPARSER_AGE (age real; age-keygen en la misma carpeta): los dos sentidos. Si no, se omite."""

    def setUp(self):
        self.age = os.environ.get('CONFIGPARSER_AGE')
        if not self.age:
            self.skipTest('CONFIGPARSER_AGE no está definida')
        super().setUp()
        self.keygen = os.path.join(os.path.dirname(self.age), 'age-keygen' + ('.exe' if os.name == 'nt' else ''))

    def _age(self, *args):
        r = subprocess.run([self.age] + list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr.decode('utf-8', 'replace'))
        return r.stdout

    def test_age_cifra_y_descifrar_abre(self):
        identidad = self.ruta('mia.txt')
        destinatario = _guion('llaves.py', 'generar', identidad)[1].strip()
        claro = os.urandom(65536 + 3)
        os.makedirs(self.ruta('x'))
        self._age('-r', generar()[1], '-r', destinatario, '-o', self.ruta('x/export.zip.age'), self.ruta('claro', claro))
        self.assertEqual(_guion('descifrar.py', identidad, self.ruta('x/export.zip.age'))[0], 0)
        self.assertEqual(_leer(self.ruta('x/export.zip')), claro)

    def test_producto_cifra_y_age_abre(self):
        identidad = self.ruta('mia.txt')
        destinatario = _guion('llaves.py', 'generar', identidad)[1].strip()
        claro = os.urandom(2 * 65536)
        C.cifrar_archivo(self.ruta('claro', claro), self.ruta('c.age'), [publica_de(destinatario)])
        self.assertEqual(self._age('-d', '-i', identidad, self.ruta('c.age')), claro)

    def test_identidad_de_age_keygen(self):
        if not os.path.isfile(self.keygen):
            self.skipTest('no hay age-keygen junto a CONFIGPARSER_AGE')
        identidad = self.ruta('keygen.txt')
        subprocess.run([self.keygen, '-pq=false', '-o', identidad], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=True)
        r = subprocess.run([self.keygen, '-y', identidad], stdout=subprocess.PIPE, timeout=60, check=True)
        destinatario = r.stdout.decode('ascii').strip()
        self.assertEqual(_guion('llaves.py', 'publica', identidad), (0, destinatario + '\n', ''))
        os.makedirs(self.ruta('y'))
        self._age('-r', destinatario, '-o', self.ruta('y/export.zip.age'), self.ruta('claro', b'x' * 70000))
        self.assertEqual(_guion('descifrar.py', identidad, self.ruta('y/export.zip.age'))[0], 0)
        self.assertEqual(_leer(self.ruta('y/export.zip')), b'x' * 70000)


if __name__ == '__main__':
    unittest.main()
