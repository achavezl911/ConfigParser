# -*- coding: utf-8 -*-
"""Salida cifrada en formato age (1.6.0, D45, micro cambio H): criterios (a), (b), (j) y (k) del contrato; los
de las corridas, (c) a (i), están en test_cifrado_salida.py (que usa el descifrador y las llaves de aquí).

(a) kat1 a kat4 byte a byte con la fuente de prueba de ESPEC_CIFRADO_160.md §5 (definida aquí). (b) ida y vuelta con
el descifrador de este archivo (estrofa X25519 con identidades generadas aquí con las primitivas); el descifrador se
prueba antes con el archivo que cifró age 1.4.0 real (§5). (j) solo con CONFIGPARSER_AGE apuntando a un age real.
(k) los errores citan a lo sumo 8 caracteres de la línea. Además: se lee y escribe por trozos de 64 KiB, el ejemplo
no trae llaves, .gitignore y la entrega dejan fuera el archivo real y el módulo cumple las garantías.

Llaves y datos: solo sintéticos (las de §4 son las de prueba del RFC 7748).

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import ast
import base64
import builtins
import fnmatch
import hashlib
import hmac
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
for _p in (RAIZ, os.path.join(RAIZ, 'tools')):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import armar_entrega as E  # noqa: E402
from motor import cifrado as C  # noqa: E402
from motor import cifrado_primitivas as P  # noqa: E402
from motor import previa as PR  # noqa: E402

MODULO = os.path.join(RAIZ, 'motor', 'cifrado.py')
h = bytes.fromhex

# ESPEC §4 (llaves de prueba) y §5 (casos de respuesta conocida y archivo de age real)
B_DESTINATARIO = 'age1m60dkltm0hqmf56mv8pweep4xulcxs7gtduxwnddl3lpgmug9d8s0dmj33'
B_IDENTIDAD = 'AGE-SECRET-KEY-1TK4SSLNZF29YK70P079C8QQWUEHNHVFFYCVTDLGU979J0LUGUR4SMHZYQ2'
A_DESTINATARIO = 'age1s5s0qzvfxzn4gayt0hwtg0hhtgxm7wsdycup4a8t5j5ca25mfe4qt4hs7q'
A_IDENTIDAD = 'AGE-SECRET-KEY-1WURK6ZNNRZJH60QKC9E9RVNXGH05CTU8A0QFJ243WLA628DE9S4QRFH26J'
KATS = (   # nombre, claro, destinatarios, tamaño, SHA-256 del cifrado, SHA-256 del claro
    ('kat1', b'ConfigParser KAT\n', (B_DESTINATARIO,), 217,
     'a44d5c613b783c1425ba48f344062d45ed2e3dcaae91d27e69b464b5837284f7',
     '8952776b88a3e3465c7bd1a2a66b665644788feda6ce888c6c7c95784c26d9e4'),
    ('kat2', bytes(i % 251 for i in range(65537)), (B_DESTINATARIO, A_DESTINATARIO), 65851,
     '972a8a1054806342c30cd405a4be7578fe33a94ea97e5802cc8557121bdea25a',
     '237356e18b503616912abb8ffaed3a72591e397d4ac294c4637917d48a3f529d'),
    ('kat3', b'', (B_DESTINATARIO,), 200,
     'a20b7736bc75d4b61f4ae79b3cf040610a82c6303fac45b2350f52c53c2098bf', hashlib.sha256(b'').hexdigest()),
    ('kat4', bytes(i % 251 for i in range(131072)), (B_DESTINATARIO,), 131288,
     '1d8f12b1ed8f6f99c01185e18335469446dfc00257919d6d690b895007e8c2f9',
     'feb1e4409d009e0ec502eaabe321f86b5197a881e9b765252ec8a75d6957596d'),
)
KAT1_ENCABEZADO = (b'age-encryption.org/v1\n'
                   b'-> X25519 2J47rXlDfb7Z+ENBgwT0YP8Fx/6B/kqVd6gEy5Nn/2Y\n'
                   b'XqF7Azitgoa7pnG92uhFAv1+gyy/10GLVgC6Z/gDPg0\n'
                   b'--- CmOrlzs1iYqzXxzqW2MxOkwH1xX/jYHN/RVIAUzmr8g\n')
AGE_REAL = base64.b64decode(
    'YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSA4VTN3SEpLU2NWVjVucVV4ZG1acWpsTHVnNkxKRUJxZkNmdk1VOWFKcHpRCml4c3R6bk9j'
    'Rzh1VnBKM2dQU1UwVVd6bTRJalFSNEdwZWhUUnNpY3FBRXcKLS0tIHZKMERCKzdQbDF0RjNmOXZLVW04LzFxd2pDcmVBTGVQaUlzaXV5cnVIRjQK'
    'acKw3/erMEukxKtXjxNnNrGuaUyxYWVRN86SoXI3MqmiLAt/wZh0TgRMuR9kODOhIg==')
AGE_REAL_SHA256 = '352a5b29fd71166f8f62b0ad9cc58af85e12ed9f9cc2f55c27fbcf65f092123e'
# Puntos de orden bajo de Curve25519 (u = 0, u = 1 y uno de orden 8): con cualquier escalar ajustado dan 32 ceros.
ORDEN_BAJO = (bytes(32), (1).to_bytes(32, 'little'),
              h('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800'))
TROZO_CIFRADO = 65536 + 16


def fuente_de_prueba():
    """ESPEC §5: un contador desde 0; cada petición de n bytes devuelve los n siguientes valores i mod 256."""
    contador = [0]

    def aleatorio(n):
        datos = bytes(i % 256 for i in range(contador[0], contador[0] + n))
        contador[0] += n
        return datos
    return aleatorio


def generar():
    """(secreto, destinatario age1…, identidad AGE-SECRET-KEY-1…) nuevos, con las primitivas."""
    secreto = os.urandom(32)
    publica = P.x25519(secreto, P.X25519_BASE)
    return secreto, P.bech32_codificar('age', publica), P.bech32_codificar('age-secret-key-', secreto).upper()


def secreto_de(identidad):
    prefijo, secreto = P.bech32_decodificar(identidad)
    assert prefijo == 'age-secret-key-' and len(secreto) == 32
    return secreto


def publica_de(destinatario):
    return P.bech32_decodificar(destinatario)[1]


def _b64d(texto):
    return base64.b64decode(texto + b'=' * (-len(texto) % 4), validate=True)


def descifrar(datos, secreto):
    """Descifrador independiente de motor/cifrado.py (ESPEC §1): abre la estrofa X25519 de la identidad, comprueba
    el MAC del encabezado y descifra la carga. ValueError si algo no cuadra."""
    publica = P.x25519(secreto, P.X25519_BASE)
    lineas = datos.split(b'\n')
    if lineas[0] != b'age-encryption.org/v1':
        raise ValueError('intro')
    llave, i, pos = None, 1, len(lineas[0]) + 1
    while not lineas[i].startswith(b'--- '):
        tipo, efimera = lineas[i].split(b' ')[1:], None
        if lineas[i].split(b' ')[0] != b'->' or tipo[0] != b'X25519' or len(tipo) != 2:
            raise ValueError('estrofa')
        efimera, cuerpo = _b64d(tipo[1]), _b64d(lineas[i + 1])
        if llave is None:
            compartido = P.x25519(secreto, efimera)
            envoltura = P.hkdf_sha256(compartido, efimera + publica, b'age-encryption.org/v1/X25519', 32)
            llave = P.chacha20_poly1305_abrir(envoltura, bytes(12), cuerpo)
        pos += len(lineas[i]) + len(lineas[i + 1]) + 2
        i += 2
    if llave is None:
        raise ValueError('ninguna estrofa es para esta identidad')
    encabezado = datos[:pos + 3]
    mac = hmac.new(P.hkdf_sha256(llave, b'', b'header', 32), encabezado, hashlib.sha256).digest()
    if mac != _b64d(lineas[i][4:]):
        raise ValueError('MAC del encabezado')
    pos += len(lineas[i]) + 1
    nonce, carga = datos[pos:pos + 16], datos[pos + 16:]
    clave = P.hkdf_sha256(llave, nonce, b'payload', 32)
    trozos = [carga[j:j + TROZO_CIFRADO] for j in range(0, len(carga), TROZO_CIFRADO)]
    claro = []
    for n, trozo in enumerate(trozos):
        ultimo = n == len(trozos) - 1
        abierto = P.chacha20_poly1305_abrir(clave, n.to_bytes(11, 'big') + (b'\x01' if ultimo else b'\x00'), trozo)
        if abierto is None:
            raise ValueError('trozo %d' % n)
        claro.append(abierto)
    return b''.join(claro)


def tamano(claro, n_destinatarios):
    """ESPEC §1: len(encabezado) + 16 + len(claro) + 16 × max(1, ceil(len(claro) / 65536))."""
    encabezado = 22 + n_destinatarios * (54 + 44) + 48
    return encabezado + 16 + len(claro) + 16 * max(1, -(-len(claro) // 65536))


def _leer(ruta):
    with open(ruta, 'rb') as fh:
        return fh.read()


def _escribir(ruta, datos):
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, 'wb') as fh:
        fh.write(datos.encode('utf-8') if isinstance(datos, str) else datos)


class TestA_RespuestaConocida(unittest.TestCase):
    """(a) kat1 a kat4 byte a byte con la fuente de prueba, desde archivos (cifrar_archivo)."""

    def test_a_kats(self):
        tmp = tempfile.mkdtemp(prefix='cifrado_kat_')
        self.addCleanup(shutil.rmtree, tmp, True)
        for nombre, claro, destinatarios, tam, sha_cifrado, sha_claro in KATS:
            with self.subTest(caso=nombre):
                self.assertEqual(hashlib.sha256(claro).hexdigest(), sha_claro)
                origen, destino = os.path.join(tmp, nombre), os.path.join(tmp, nombre + '.age')
                _escribir(origen, claro)
                llave = C.cifrar_archivo(origen, destino, [publica_de(d) for d in destinatarios],
                                         aleatorio=fuente_de_prueba())
                self.assertEqual(llave, bytes(range(16)))
                cifrado = _leer(destino)
                self.assertEqual(len(cifrado), tam)
                self.assertEqual(len(cifrado), tamano(claro, len(destinatarios)))
                self.assertEqual(hashlib.sha256(cifrado).hexdigest(), sha_cifrado)
                if nombre == 'kat1':
                    self.assertTrue(cifrado.startswith(KAT1_ENCABEZADO))
                C.verificar_archivo(destino, llave, sha_claro)
                self.assertEqual(descifrar(cifrado, secreto_de(B_IDENTIDAD)), claro)
                if nombre == 'kat2':
                    self.assertEqual(descifrar(cifrado, secreto_de(A_IDENTIDAD)), claro)

    def test_fuente_del_modulo(self):
        """La fuente de la autoprueba es la de §5."""
        a, b = fuente_de_prueba(), C.fuente_de_prueba()
        for n in (16, 32, 300, 1):
            self.assertEqual(a(n), b(n))

    def test_autoprueba(self):
        C.autoprueba()

    def test_autoprueba_lanza(self):
        for parche, nombre in (('x25519', 'X25519'), ('hkdf_sha256', 'HKDF-SHA256'), ('poly1305', 'Poly1305'),
                               ('chacha20_bloques', 'ChaCha20-Poly1305'), ('chacha20_poly1305_sellar',
                                                                           'ChaCha20-Poly1305'),
                               ('bech32_decodificar', 'bech32'), ('bech32_codificar', 'bech32')):
            original = getattr(P, parche)

            def roto(*a, _f=original):   # el primer octeto (o carácter) cambiado
                r = _f(*a)
                if isinstance(r, tuple):
                    return r[0], bytes((r[1][0] ^ 1,)) + r[1][1:]
                return bytes((r[0] ^ 1,)) + r[1:] if isinstance(r, bytes) else 'x' + r[1:]
            with self.subTest(parche=parche), mock.patch.object(P, parche, side_effect=roto):
                with self.assertRaises(C.ErrorAutoprueba) as cm:
                    C.autoprueba()
                self.assertEqual(cm.exception.args, (nombre,))
        with mock.patch.object(C, 'KAT1_SHA256', '0' * 64), self.assertRaises(C.ErrorAutoprueba) as cm:
            C.autoprueba()
        self.assertEqual(cm.exception.args, ('kat1',))


class TestB_IdaYVuelta(unittest.TestCase):
    """(b) Ida y vuelta con el descifrador de esta prueba, con 1 y 3 destinatarios generados aquí."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='cifrado_ida_')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_descifrador_abre_age_real(self):
        """El descifrador de la prueba abre lo que cifró age 1.4.0 (ESPEC §5) y rechaza un byte agregado."""
        self.assertEqual(hashlib.sha256(AGE_REAL).hexdigest(), AGE_REAL_SHA256)
        self.assertEqual(descifrar(AGE_REAL, secreto_de(B_IDENTIDAD)), KATS[0][1])
        with self.assertRaises(ValueError):
            descifrar(AGE_REAL + b'\0', secreto_de(B_IDENTIDAD))
        with self.assertRaises(ValueError):
            descifrar(AGE_REAL, secreto_de(A_IDENTIDAD))

    def test_b_uno_y_tres(self):
        for n in (1, 3):
            llaves = [generar() for _ in range(n)]
            for largo in (0, 1, 65535, 65536, 65537, 2 * 65536 + 5):
                with self.subTest(destinatarios=n, largo=largo):
                    claro = os.urandom(largo)
                    origen, destino = os.path.join(self.tmp, 'claro'), os.path.join(self.tmp, 'claro.age')
                    _escribir(origen, claro)
                    llave = C.cifrar_archivo(origen, destino, [publica_de(d) for _, d, _ in llaves])
                    self.assertEqual(len(llave), 16)
                    cifrado = _leer(destino)
                    self.assertEqual(len(cifrado), tamano(claro, n))
                    C.verificar_archivo(destino, llave, hashlib.sha256(claro).hexdigest())
                    for secreto, _, identidad in llaves:
                        self.assertEqual(descifrar(cifrado, secreto_de(identidad)), claro)
                    with self.assertRaises(ValueError):
                        descifrar(cifrado, generar()[0])   # una identidad que no es destinataria

    def test_verificar_detecta_alteraciones(self):
        _, d, _ = generar()
        origen, destino = os.path.join(self.tmp, 'claro'), os.path.join(self.tmp, 'claro.age')
        claro = os.urandom(65536 + 100)
        _escribir(origen, claro)
        llave = C.cifrar_archivo(origen, destino, [publica_de(d)])
        bueno, sha = _leer(destino), hashlib.sha256(claro).hexdigest()
        n_encabezado = bueno.index(b'\n---') + 49
        casos = {
            'bit del encabezado': bytearray(bueno), 'bit de la carga': bytearray(bueno),
            'byte agregado': bueno + b'\0', 'cortado': bueno[:-1], 'sin el último trozo': bueno[:-116],
            'sin carga': bueno[:n_encabezado], 'otro intro': b'age-encryption.org/v2' + bueno[21:],
        }
        casos['bit del encabezado'][30] ^= 1
        casos['bit de la carga'][-50] ^= 1
        for nombre, datos in casos.items():
            with self.subTest(caso=nombre):
                _escribir(destino, bytes(datos))
                with self.assertRaises(C.ErrorVerificacion):
                    C.verificar_archivo(destino, llave, sha)
        _escribir(destino, bueno)
        C.verificar_archivo(destino, llave, sha)
        for llave_mala, sha_malo in ((bytes(16), sha), (llave, '0' * 64)):
            with self.assertRaises(C.ErrorVerificacion):
                C.verificar_archivo(destino, llave_mala, sha_malo)

    def test_por_trozos_de_64_kib(self):
        """cifrar_archivo y verificar_archivo nunca leen ni escriben de una vez más de un trozo (+ encabezado)."""
        _, d, _ = generar()
        origen, destino = os.path.join(self.tmp, 'claro'), os.path.join(self.tmp, 'claro.age')
        claro = os.urandom(5 * 65536 + 7)
        _escribir(origen, claro)
        lecturas, escrituras = [], []

        class Espia:
            def __init__(self, fh):
                self.fh = fh

            def read(self, n=-1):
                lecturas.append(n)
                return self.fh.read(n)

            def readline(self, n=-1):
                lecturas.append(n)
                return self.fh.readline(n)

            def write(self, datos):
                escrituras.append(len(datos))
                return self.fh.write(datos)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.fh.close()

        with mock.patch('motor.cifrado.open', create=True, side_effect=lambda *a, **k: Espia(builtins.open(*a, **k))):
            llave = C.cifrar_archivo(origen, destino, [publica_de(d)])
            C.verificar_archivo(destino, llave, hashlib.sha256(claro).hexdigest())
        self.assertTrue(lecturas and all(0 < n <= TROZO_CIFRADO for n in lecturas), lecturas)
        self.assertLessEqual(max(escrituras), TROZO_CIFRADO)
        self.assertEqual(len(escrituras), 2 + 6)   # encabezado, nonce y 6 trozos

    def test_destinatarios_y_azar_incorrectos(self):
        origen = os.path.join(self.tmp, 'claro')
        _escribir(origen, b'x')
        destino = os.path.join(self.tmp, 'claro.age')
        _, d, _ = generar()
        for malos in ([], [b'x' * 31], 'texto', [publica_de(d)] * 21, [d]):
            with self.subTest(destinatarios=malos), self.assertRaises(ValueError) as cm:
                C.cifrar_archivo(origen, destino, malos)
            self.assertEqual(str(cm.exception), C.ERROR_DESTINATARIOS)
        with self.assertRaises(ValueError) as cm:
            C.cifrar_archivo(origen, destino, [publica_de(d)], aleatorio=lambda n: b'\0' * (n - 1))
        self.assertEqual(str(cm.exception), C.ERROR_AZAR)
        for punto in ORDEN_BAJO:   # nota del arquitecto: el secreto compartido de 32 ceros se rechaza al cifrar
            with self.subTest(punto=punto.hex()[:8]), self.assertRaises(ValueError) as cm:
                C.cifrar_archivo(origen, destino, [punto])
            self.assertEqual(str(cm.exception), C.ERROR_COMPARTIDA)


class TestJ_AgeReal(unittest.TestCase):
    """(j) Con CONFIGPARSER_AGE apuntando a un age real, age descifra lo que cifra el producto (si no, se omite)."""

    def setUp(self):
        self.age = os.environ.get('CONFIGPARSER_AGE')
        if not self.age:
            self.skipTest('CONFIGPARSER_AGE no está definida')
        self.tmp = tempfile.mkdtemp(prefix='cifrado_age_')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def descifrar_con_age(self, cifrado, identidad):
        ruta_id = os.path.join(self.tmp, 'identidad.txt')
        _escribir(ruta_id, '# identidad sintética\n%s\n' % identidad)
        ruta = os.path.join(self.tmp, 'entrada.age')
        _escribir(ruta, cifrado)
        r = subprocess.run([self.age, '-d', '-i', ruta_id, ruta], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr.decode('utf-8', 'replace'))
        return hashlib.sha256(r.stdout).hexdigest()

    def test_j_kats(self):
        for nombre, claro, destinatarios, _, _, sha_claro in KATS:
            with self.subTest(caso=nombre):
                origen, destino = os.path.join(self.tmp, 'claro'), os.path.join(self.tmp, 'claro.age')
                _escribir(origen, claro)
                C.cifrar_archivo(origen, destino, [publica_de(d) for d in destinatarios], fuente_de_prueba())
                for identidad in (B_IDENTIDAD, A_IDENTIDAD)[:len(destinatarios)]:
                    self.assertEqual(self.descifrar_con_age(_leer(destino), identidad), sha_claro)

    def test_j_generadas(self):
        llaves = [generar() for _ in range(3)]
        claro = os.urandom(3 * 65536 + 11)
        origen, destino = os.path.join(self.tmp, 'claro'), os.path.join(self.tmp, 'claro.age')
        _escribir(origen, claro)
        C.cifrar_archivo(origen, destino, [publica_de(d) for _, d, _ in llaves])
        for _, _, identidad in llaves:
            self.assertEqual(self.descifrar_con_age(_leer(destino), identidad), hashlib.sha256(claro).hexdigest())


class TestK_Muestra(unittest.TestCase):
    """(k) El error de una línea no muestra más de 8 caracteres de ella (tampoco si es una llave privada)."""

    def test_k(self):
        tmp = tempfile.mkdtemp(prefix='cifrado_k_')
        self.addCleanup(shutil.rmtree, tmp, True)
        ruta = os.path.join(tmp, PR.DESTINATARIOS)
        _, d, identidad = generar()
        for linea in (d[:-1] + ('q' if d[-1] != 'q' else 'p'), identidad, identidad.lower(), 'age1pq1' + 'z' * 60,
                      B_DESTINATARIO, 'contraseña secreta de alguien', 'age1\x07\x1b' + 'ñ' * 30):
            with self.subTest(linea=linea[:12]):
                _escribir(ruta, '\n' + linea + '\n')
                with self.assertRaises(C.ErrorDestinatarios) as cm:
                    C.leer_destinatarios(ruta)
                mensaje = cm.exception.args[0]
                self.assertTrue(mensaje.startswith('config/age_destinatarios.txt, line 2 ("'), mensaje)
                citado = mensaje.split('"', 1)[1].split('"', 1)[0]
                self.assertLessEqual(len(citado), 8)
                for i in range(len(linea) - 8):
                    self.assertNotIn(linea[i:i + 9], mensaje)
                self.assertTrue(all(32 <= ord(c) <= 126 for c in citado), citado)


class TestArchivos(unittest.TestCase):
    """El ejemplo no trae llaves, .gitignore y la entrega dejan fuera el archivo real; el módulo cumple las
    garantías."""

    def test_ejemplo_sin_llaves(self):
        ruta = os.path.join(RAIZ, 'config', 'age_destinatarios.ejemplo.txt')
        with open(ruta, encoding='utf-8') as fh:
            texto = fh.read()
        utiles = [ln for ln in texto.splitlines() if ln.strip() and not ln.strip().startswith('#')]
        self.assertEqual(utiles, [])
        with self.assertRaises(C.ErrorDestinatarios) as cm:
            C.leer_destinatarios(ruta)
        self.assertEqual(cm.exception.args[0], C.ERROR_VACIO)
        for palabra in ('age1', 'one or two', 'responsible consultant', 'tools/llaves.py generar',
                        'age-keygen -pq=false'):   # EN-G: comentarios en inglés
            self.assertIn(palabra, texto)
        self.assertNotIn('put two', texto.lower())
        self.assertNotIn('office', texto.lower())

    def test_textos_de_campo_n1(self):
        """N1 (auditoría 1.6.0): la guía y LEEME.txt advierten de las carpetas sincronizadas y de «Cifrado: no»; los
        motivos que mandan generar una llave dicen dónde (generar <archivo>). EN-H: «Encryption: no»."""
        for rel in ('docs/GUIA_CAMPO.md', 'LEEME.txt'):
            with open(os.path.join(RAIZ, rel), encoding='utf-8') as fh:
                texto = fh.read()
            for palabra in ('OneDrive', 'Encryption: no'):   # EN-H
                self.assertIn(palabra, texto, rel)
        for motivo in (C.MOTIVO_PQ, C.MOTIVO_ORDEN_BAJO):
            self.assertIn('generar <', motivo)
        self.assertIn('consultant in charge', C.ERROR_VACIO)
        self.assertNotIn('ponga dos', C.ERROR_VACIO)
        self.assertIn('config/age_destinatarios.ejemplo.txt', E.archivos())

    def test_gitignore(self):
        """.gitignore ignora config/age_destinatarios.txt y no el ejemplo (gana la última regla que coincide)."""
        with open(os.path.join(RAIZ, '.gitignore'), encoding='utf-8') as fh:
            reglas = [ln.strip() for ln in fh if ln.strip() and not ln.startswith('#')]

        def ignorado(rel):
            estado = False
            for regla in reglas:
                negada = regla.startswith('!')
                patron = regla.lstrip('!').rstrip('/')
                if fnmatch.fnmatchcase(rel, patron) or ('/' not in patron and fnmatch.fnmatchcase(
                        rel.rsplit('/', 1)[-1], patron)):
                    estado = not negada
            return estado
        self.assertTrue(ignorado('config/age_destinatarios.txt'))
        self.assertFalse(ignorado('config/age_destinatarios.ejemplo.txt'))
        git = shutil.which('git')
        if git and os.path.isdir(os.path.join(RAIZ, '.git')):
            r = subprocess.run([git, 'check-ignore', '-q', 'config/age_destinatarios.txt'], cwd=RAIZ,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
            self.assertEqual(r.returncode, 0)
            r = subprocess.run([git, 'check-ignore', '-q', 'config/age_destinatarios.ejemplo.txt'], cwd=RAIZ,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
            self.assertEqual(r.returncode, 1)

    def test_entrega_no_lo_empaqueta(self):
        tmp = tempfile.mkdtemp(prefix='cifrado_entrega_')
        self.addCleanup(shutil.rmtree, tmp, True)
        for rel in ('motor/__init__.py', 'motor/netcap/__init__.py', 'config/LEEME.txt', 'config/opciones.ini',
                    'config/age_destinatarios.txt', 'config/age_destinatarios.ejemplo.txt'):
            _escribir(os.path.join(tmp, *rel.split('/')), 'x')
        with mock.patch.object(E, 'RAIZ', tmp):
            rels = E.archivos()
        self.assertNotIn('config/age_destinatarios.txt', rels)
        self.assertIn('config/age_destinatarios.ejemplo.txt', rels)

    def test_modulo(self):
        with open(MODULO, encoding='utf-8') as fh:
            fuente = fh.read()
        arbol = ast.parse(fuente, feature_version=(3, 8))
        importados = set()
        for nodo in ast.walk(arbol):
            if isinstance(nodo, ast.Import):
                importados.update(a.name for a in nodo.names)
            elif isinstance(nodo, ast.ImportFrom):
                self.assertEqual((nodo.level, nodo.module, [a.name for a in nodo.names]),
                                 (1, None, ['cifrado_primitivas']))
        self.assertEqual(importados, {'base64', 'hashlib', 'hmac', 'os'})
        for palabra in ('subprocess', 'socket', 'ctypes', 'importlib', 'eval(', 'exec(', 'pickle', 'print(',
                        'input('):
            self.assertNotIn(palabra, fuente)
        self.assertLess(os.path.getsize(MODULO), 25 * 1024)

    def test_rendimiento_1_mib(self):
        """Cifrar y verificar 1 MiB termina en un tiempo razonable (aquí ~0,2 s; holgura para el CI)."""
        tmp = tempfile.mkdtemp(prefix='cifrado_rend_')
        self.addCleanup(shutil.rmtree, tmp, True)
        origen, destino = os.path.join(tmp, 'claro'), os.path.join(tmp, 'claro.age')
        claro = os.urandom(1 << 20)
        _escribir(origen, claro)
        inicio = time.perf_counter()
        llave = C.cifrar_archivo(origen, destino, [publica_de(generar()[1])])
        C.verificar_archivo(destino, llave, hashlib.sha256(claro).hexdigest())
        self.assertLess(time.perf_counter() - inicio, 30)


if __name__ == '__main__':
    unittest.main()
