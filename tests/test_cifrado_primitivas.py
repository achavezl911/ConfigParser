# -*- coding: utf-8 -*-
"""Primitivas del cifrado (1.6.0, D45): criterios (a) a (f) del contrato (micro cambio G).

(a) vectores de los RFC, copiados tal cual de la especificación del cifrado (§3); (b) ChaCha20 por carriles = la
implementación simple de este archivo (un bloque por vez), y Poly1305 de 4 en 4 = Horner simple; (c) abrir invierte
a sellar y rechaza un bit cambiado; (d) bech32; (e) sellar 1 MiB termina; (f) el módulo importa solo hashlib, hmac
y struct y no trae nada de lo que busca docs/ARQUITECTURA.md §11.6 (TestStatic de Netcap no se toca). Además:
toda entrada de tipo o tamaño incorrecto da ValueError con el texto fijo de la función. Solo datos sintéticos.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import ast
import hashlib
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import cifrado_primitivas as C  # noqa: E402

MODULO = os.path.join(RAIZ, 'motor', 'cifrado_primitivas.py')
h = bytes.fromhex

# RFC 8439 §2.8.2 (ESPEC_CIFRADO_160.md §3)
AEAD_CLAVE = bytes(range(0x80, 0xa0))
AEAD_NONCE = h('070000004041424344454647')
AEAD_ASOCIADOS = h('50515253c0c1c2c3c4c5c6c7')
AEAD_CLARO = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
              b"sunscreen would be it.")
AEAD_INICIO = 'd31a8d34648e60db7b86afbc53ef7ec2'
AEAD_ETIQUETA = '1ae10b594f09e26a7e902ecbd0600691'


def pseudo(semilla, n):
    """n octetos sintéticos y deterministas (SHA-256 en modo contador)."""
    trozos = (hashlib.sha256(b'%s-%d' % (semilla, i)).digest() for i in range(-(-n // 32)))
    return b''.join(trozos)[:n]


def _rotar(v, k):
    return ((v << k) | (v >> (32 - k))) & 0xFFFFFFFF


def chacha20_simple(clave, contador, nonce, n):
    """ChaCha20 de referencia (RFC 8439 §2.3): un bloque por vez, con una lista de 16 palabras. Lenta y obvia."""
    palabras = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574] + list(struct.unpack('<8I', clave))
    salida = b''
    for i in range(n):
        inicial = palabras + [contador + i] + list(struct.unpack('<3I', nonce))
        x = list(inicial)
        for _ in range(10):
            for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                               (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
                x[a] = (x[a] + x[b]) & 0xFFFFFFFF
                x[d] = _rotar(x[d] ^ x[a], 16)
                x[c] = (x[c] + x[d]) & 0xFFFFFFFF
                x[b] = _rotar(x[b] ^ x[c], 12)
                x[a] = (x[a] + x[b]) & 0xFFFFFFFF
                x[d] = _rotar(x[d] ^ x[a], 8)
                x[c] = (x[c] + x[d]) & 0xFFFFFFFF
                x[b] = _rotar(x[b] ^ x[c], 7)
        salida += struct.pack('<16I', *[(x[j] + inicial[j]) & 0xFFFFFFFF for j in range(16)])
    return salida


def poly1305_simple(clave, mensaje):
    """Poly1305 de referencia (RFC 8439 §2.5.1): un trozo de 16 octetos por vez, con el octeto 01 detrás."""
    r = int.from_bytes(clave[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    p = 2 ** 130 - 5
    acumulador = 0
    for i in range(0, len(mensaje), 16):
        acumulador = (acumulador + int.from_bytes(mensaje[i:i + 16] + b'\x01', 'little')) * r % p
    return ((acumulador + int.from_bytes(clave[16:], 'little')) % 2 ** 128).to_bytes(16, 'little')


def datos_etiqueta(asociados, cifrado):
    """Lo que cubre la etiqueta del AEAD (RFC 8439 §2.8), armado a mano."""
    return (asociados + bytes(-len(asociados) % 16) + cifrado + bytes(-len(cifrado) % 16)
            + struct.pack('<QQ', len(asociados), len(cifrado)))


def cambiar_bit(datos, i, bit=0):
    b = bytearray(datos)
    b[i] ^= 1 << bit
    return bytes(b)


class TestVectores(unittest.TestCase):
    """(a) Vectores de la especificación §3, tal cual."""

    def test_x25519_rfc7748_5_2(self):
        self.assertEqual(C.x25519(h('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'),
                                  h('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c')).hex(),
                         'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552')

    def test_x25519_rfc7748_6_1(self):
        ka = h('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
        kb = h('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
        pa = C.x25519(ka, C.X25519_BASE)
        pb = C.x25519(kb, (9).to_bytes(32, 'little'))
        self.assertEqual(pa.hex(), '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
        self.assertEqual(pb.hex(), 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
        compartida = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'
        self.assertEqual(C.x25519(ka, pb).hex(), compartida)
        self.assertEqual(C.x25519(kb, pa).hex(), compartida)

    def test_hkdf_rfc5869_a1(self):
        self.assertEqual(C.hkdf_sha256(h('0b' * 22), h('000102030405060708090a0b0c'), h('f0f1f2f3f4f5f6f7f8f9'),
                                       42).hex(),
                         '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865')

    def test_poly1305_rfc8439_2_5_2(self):
        clave = h('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b')
        for f in (C.poly1305, poly1305_simple):
            with self.subTest(f=f.__name__):
                self.assertEqual(f(clave, b'Cryptographic Forum Research Group').hex(),
                                 'a8061dc1305136c6c22b8baf0c0127a9')

    def test_aead_rfc8439_2_8_2(self):
        sellado = C.chacha20_poly1305_sellar(AEAD_CLAVE, AEAD_NONCE, AEAD_CLARO, AEAD_ASOCIADOS)
        self.assertEqual(len(sellado), len(AEAD_CLARO) + 16)
        self.assertEqual(sellado[:16].hex(), AEAD_INICIO)
        self.assertEqual(sellado[-16:].hex(), AEAD_ETIQUETA)
        self.assertEqual(C.chacha20_poly1305_abrir(AEAD_CLAVE, AEAD_NONCE, sellado, AEAD_ASOCIADOS), AEAD_CLARO)

    def test_aead_rfc8439_2_8_2_con_las_simples(self):
        """El mismo vector armado con chacha20_simple y poly1305_simple: las referencias de (b) también valen."""
        clave_poly = chacha20_simple(AEAD_CLAVE, 0, AEAD_NONCE, 1)[:32]
        flujo = chacha20_simple(AEAD_CLAVE, 1, AEAD_NONCE, 2)
        cifrado = bytes(a ^ b for a, b in zip(AEAD_CLARO, flujo))
        self.assertEqual(cifrado[:16].hex(), AEAD_INICIO)
        self.assertEqual(poly1305_simple(clave_poly, datos_etiqueta(AEAD_ASOCIADOS, cifrado)).hex(), AEAD_ETIQUETA)


class TestCarriles(unittest.TestCase):
    """(b) Carriles = simple para 1, 2, 1024 y 1025 bloques, y con el contador cerca de 2**32."""

    CLAVE = pseudo(b'clave-b', 32)
    NONCE = pseudo(b'nonce-b', 12)

    def test_igual_a_la_simple(self):
        for n in (1, 2, 1024, 1025):
            for contador in (1, 2 ** 32 - n):      # el segundo termina justo en el último contador (2**32 - 1)
                with self.subTest(n=n, contador=contador):
                    self.assertEqual(C.chacha20_bloques(self.CLAVE, contador, self.NONCE, n),
                                     chacha20_simple(self.CLAVE, contador, self.NONCE, n))

    def test_varias_pasadas(self):
        """2049 bloques = tres pasadas: los bloques de cada costura coinciden con la simple."""
        flujo = C.chacha20_bloques(self.CLAVE, 7, self.NONCE, 2049)
        self.assertEqual(len(flujo), 64 * 2049)
        for desde, cuantos in ((0, 2), (1023, 3), (2046, 3)):
            with self.subTest(desde=desde):
                self.assertEqual(flujo[64 * desde:64 * (desde + cuantos)],
                                 chacha20_simple(self.CLAVE, 7 + desde, self.NONCE, cuantos))

    def test_cero_bloques_y_sin_vuelta_del_contador(self):
        self.assertEqual(C.chacha20_bloques(self.CLAVE, 5, self.NONCE, 0), b'')
        for contador, n in ((2 ** 32 - 1, 2), (2 ** 32, 1), (0, 2 ** 32 + 1)):
            with self.subTest(contador=contador, n=n):
                with self.assertRaises(ValueError) as cm:
                    C.chacha20_bloques(self.CLAVE, contador, self.NONCE, n)
                self.assertEqual(str(cm.exception), C.ERROR_CHACHA20)

    def test_poly1305_de_a_cuatro_igual_a_horner(self):
        largos = list(range(0, 200)) + [1000, 65536, 65536 + 15, 65536 + 16 + 12]
        for largo in largos:
            clave = pseudo(b'poly-%d' % largo, 32)
            mensaje = pseudo(b'mensaje-%d' % largo, largo)
            with self.subTest(largo=largo):
                self.assertEqual(C.poly1305(clave, mensaje), poly1305_simple(clave, mensaje))


class TestSellarAbrir(unittest.TestCase):
    """(c) abrir invierte a sellar; un bit cambiado en el cifrado o en la etiqueta da None."""

    CLAVE = pseudo(b'clave-c', 32)
    NONCE = pseudo(b'nonce-c', 12)

    def test_ida_y_vuelta_y_un_bit_cambiado(self):
        for largo in (0, 1, 63, 64, 65, 65536):
            claro = pseudo(b'claro-%d' % largo, largo)
            sellado = C.chacha20_poly1305_sellar(self.CLAVE, self.NONCE, claro)
            with self.subTest(largo=largo):
                self.assertEqual(len(sellado), largo + 16)
                self.assertEqual(C.chacha20_poly1305_abrir(self.CLAVE, self.NONCE, sellado), claro)
                # el cuerpo es el claro XOR el flujo desde el contador 1 (RFC 8439 §2.8)
                if largo <= 65:
                    flujo = chacha20_simple(self.CLAVE, 1, self.NONCE, 2)
                    self.assertEqual(sellado[:largo], bytes(a ^ b for a, b in zip(claro, flujo)))
                posiciones = [largo, largo + 15]                       # etiqueta: primer y último octeto
                if largo:
                    posiciones += [0, largo - 1]                       # cifrado: primer y último octeto
                for i in posiciones:
                    for bit in (0, 7):
                        self.assertIsNone(
                            C.chacha20_poly1305_abrir(self.CLAVE, self.NONCE, cambiar_bit(sellado, i, bit)))

    def test_asociados_nonce_clave_y_cortos(self):
        asociados = b'encabezado sintetico'
        claro = pseudo(b'claro-asoc', 100)
        sellado = C.chacha20_poly1305_sellar(self.CLAVE, self.NONCE, claro, asociados)
        self.assertEqual(C.chacha20_poly1305_abrir(self.CLAVE, self.NONCE, sellado, asociados), claro)
        self.assertIsNone(C.chacha20_poly1305_abrir(self.CLAVE, self.NONCE, sellado))
        self.assertIsNone(C.chacha20_poly1305_abrir(self.CLAVE, self.NONCE, sellado, cambiar_bit(asociados, 3)))
        self.assertIsNone(C.chacha20_poly1305_abrir(self.CLAVE, cambiar_bit(self.NONCE, 11), sellado, asociados))
        self.assertIsNone(C.chacha20_poly1305_abrir(cambiar_bit(self.CLAVE, 0), self.NONCE, sellado, asociados))
        self.assertIsNone(C.chacha20_poly1305_abrir(self.CLAVE, self.NONCE, sellado[:-1], asociados))
        for largo in range(16):
            self.assertIsNone(C.chacha20_poly1305_abrir(self.CLAVE, self.NONCE, bytes(largo)))

    def test_acepta_bytearray(self):
        claro = pseudo(b'claro-ba', 70)
        sellado = C.chacha20_poly1305_sellar(bytearray(self.CLAVE), bytearray(self.NONCE), bytearray(claro))
        self.assertIsInstance(sellado, bytes)
        self.assertEqual(sellado, C.chacha20_poly1305_sellar(self.CLAVE, self.NONCE, claro))
        self.assertEqual(C.chacha20_poly1305_abrir(self.CLAVE, self.NONCE, bytearray(sellado)), claro)


class TestBech32(unittest.TestCase):
    """(d) Ida y vuelta; rechaza mayúsculas mezcladas, suma mala, relleno inválido y caracteres fuera del alfabeto."""

    def assertError(self, texto, error):
        with self.assertRaises(ValueError) as cm:
            C.bech32_decodificar(texto)
        self.assertEqual(str(cm.exception), error)

    def armar(self, prefijo, valores, constante=1):
        """prefijo + «1» + valores de 5 bits + una suma calculada aparte (constante 1 = bech32, otra = bech32m)."""
        resto = C._polimodo(C._expandir(prefijo) + valores + [0] * 6) ^ constante
        suma = [(resto >> (5 * (5 - i))) & 31 for i in range(6)]
        return prefijo + '1' + ''.join('qpzry9x8gf2tvdw0s3jn54khce6mua7l'[v] for v in valores + suma)

    def test_ida_y_vuelta(self):
        for prefijo in ('age', 'age-secret-key-', 'a', 'x1y'):
            for datos in (b'', b'\x00', b'\xff', pseudo(b'b32', 20), pseudo(b'b32', 32), pseudo(b'b32', 33)):
                with self.subTest(prefijo=prefijo, largo=len(datos)):
                    texto = C.bech32_codificar(prefijo, datos)
                    self.assertEqual(texto, texto.lower())
                    self.assertEqual(C.bech32_decodificar(texto), (prefijo, datos))
                    self.assertEqual(C.bech32_decodificar(texto.upper()), (prefijo, datos))
        self.assertEqual(C.bech32_codificar('age', bytearray(3)), C.bech32_codificar('age', bytes(3)))

    def test_largos_de_age(self):
        destinatario = C.bech32_codificar('age', pseudo(b'pub', 32))
        identidad = C.bech32_codificar('age-secret-key-', pseudo(b'sec', 32)).upper()
        self.assertTrue(destinatario.startswith('age1'))
        self.assertEqual(len(destinatario), 4 + 58)
        self.assertTrue(identidad.startswith('AGE-SECRET-KEY-1'))
        self.assertEqual(len(identidad), 16 + 58)
        self.assertEqual(C.bech32_decodificar(identidad), ('age-secret-key-', pseudo(b'sec', 32)))

    def test_vectores_bip173(self):
        self.assertEqual(C.bech32_decodificar('A12UEL5L'), ('a', b''))
        self.assertEqual(C.bech32_decodificar('a12uel5l'), ('a', b''))
        esperado = int(''.join(format(i, '05b') for i in range(32)), 2).to_bytes(20, 'big')   # valores 0 … 31
        self.assertEqual(C.bech32_decodificar('abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw'),
                         ('abcdef', esperado))
        # dirección segwit de BIP-173: suma buena, pero 33 valores de 5 bits dejan 5 bits sobrantes
        self.assertError('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', C.ERROR_BECH32_RELLENO)

    def test_mayusculas_mezcladas(self):
        texto = C.bech32_codificar('age', pseudo(b'pub', 32))
        i = max(j for j, c in enumerate(texto) if c.isalpha())        # la última letra (no un dígito)
        for malo in ('A12uEL5L', 'Age' + texto[3:], texto[:i] + texto[i].upper() + texto[i + 1:],
                     texto[:10] + texto[10:].upper()):
            with self.subTest(texto=malo):
                self.assertError(malo, C.ERROR_BECH32_MAYUSCULAS)

    def test_suma_mala(self):
        texto = C.bech32_codificar('age', pseudo(b'pub', 32))
        for i in (4, 30, len(texto) - 1):                            # un dato, otro dato y la suma
            otro = 'q' if texto[i] != 'q' else 'p'
            with self.subTest(i=i):
                self.assertError(texto[:i] + otro + texto[i + 1:], C.ERROR_BECH32_SUMA)
        self.assertError('agf' + texto[3:], C.ERROR_BECH32_SUMA)      # otro prefijo
        self.assertError(self.armar('age', [0] * 52, constante=0x2bc830a3), C.ERROR_BECH32_SUMA)   # bech32m
        self.assertEqual(C.bech32_decodificar(self.armar('age', [0] * 52)), ('age', bytes(32)))

    def test_relleno_invalido(self):
        valores = [0] * 52                                            # 32 octetos = 52 valores, 4 bits de relleno
        self.assertEqual(C.bech32_decodificar(self.armar('age', valores)), ('age', bytes(32)))
        self.assertError(self.armar('age', valores[:-1] + [1]), C.ERROR_BECH32_RELLENO)   # relleno distinto de 0
        self.assertError(self.armar('age', [0]), C.ERROR_BECH32_RELLENO)                  # sobran 5 bits

    def test_fuera_del_alfabeto(self):
        texto = C.bech32_codificar('age', pseudo(b'pub', 32))
        for c in 'bio':
            with self.subTest(c=c):
                self.assertError(texto[:20] + c + texto[21:], C.ERROR_BECH32_ALFABETO)

    def test_forma(self):
        texto = C.bech32_codificar('age', pseudo(b'pub', 32))
        for malo in ('', 'qpzry9x8gf', '1qpzry9x8', 'a1qpzry', texto + ' ', 'age1 ' + texto[4:], 'é' + texto,
                     texto.encode('ascii'), None):
            with self.subTest(texto=malo):
                self.assertError(malo, C.ERROR_BECH32_FORMA)

    def test_codificar_rechaza(self):
        for prefijo, datos in (('', b'x'), ('Age', b'x'), ('a b', b'x'), ('añ', b'x'), (b'age', b'x'),
                               ('age', 'texto'), ('age', 5)):
            with self.subTest(prefijo=prefijo, datos=datos):
                with self.assertRaises(ValueError) as cm:
                    C.bech32_codificar(prefijo, datos)
                self.assertEqual(str(cm.exception), C.ERROR_BECH32_CODIFICAR)


class TestMegabyte(unittest.TestCase):
    """(e) Sellar 1 MiB termina (sin exigir tiempo) y se abre."""

    def test_un_mebibyte(self):
        clave, nonce = pseudo(b'clave-e', 32), pseudo(b'nonce-e', 12)
        claro = bytes(range(256)) * 4096
        sellado = C.chacha20_poly1305_sellar(clave, nonce, claro)
        self.assertEqual(len(sellado), (1 << 20) + 16)
        self.assertEqual(C.chacha20_poly1305_abrir(clave, nonce, sellado), claro)


class TestEstatica(unittest.TestCase):
    """(f) El módulo cumple las garantías por sí mismo (TestStatic solo recorre la fachada y motor/netcap/)."""

    @classmethod
    def setUpClass(cls):
        with open(MODULO, 'r', encoding='utf-8') as fh:
            cls.fuente = fh.read()
        cls.arbol = ast.parse(cls.fuente, feature_version=(3, 8))

    def test_importa_solo_hashlib_hmac_struct(self):
        importados = set()
        for nodo in ast.walk(self.arbol):
            if isinstance(nodo, ast.ImportFrom):
                self.fail('importación from en la línea %d' % nodo.lineno)
            if isinstance(nodo, ast.Import):
                importados.update(a.name for a in nodo.names)
        self.assertEqual(importados, {'hashlib', 'hmac', 'struct'})

    def test_sin_lo_que_busca_11_6(self):
        for palabra in ('subprocess', 'socket', 'urllib', 'eval(', 'exec(', 'pickle', 'ctypes', '__import__',
                        'os.system', 'importlib', 'open(', 'print('):
            with self.subTest(palabra=palabra):
                self.assertNotIn(palabra, self.fuente)
        for nodo in ast.walk(self.arbol):
            if isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name):
                self.assertNotIn(nodo.func.id, {'eval', 'exec', 'compile', '__import__', 'open', 'print', 'input'})

    def test_tamano(self):
        self.assertLess(os.path.getsize(MODULO), 25 * 1024)


class TestEntradasIncorrectas(unittest.TestCase):
    """Tipo o tamaño incorrecto → ValueError con el texto fijo de la función."""

    def casos(self, error, llamadas):
        for i, llamada in enumerate(llamadas):
            with self.subTest(caso=i):
                with self.assertRaises(ValueError) as cm:
                    llamada()
                self.assertEqual(str(cm.exception), error)

    def test_x25519(self):
        base = C.X25519_BASE
        self.casos(C.ERROR_X25519, [lambda: C.x25519(bytes(31), base), lambda: C.x25519(bytes(33), base),
                                    lambda: C.x25519(bytes(32), bytes(31)), lambda: C.x25519('a' * 32, base),
                                    lambda: C.x25519(bytes(32), 9)])

    def test_x25519_orden_bajo_no_se_rechaza_aqui(self):
        self.assertEqual(C.x25519(pseudo(b'esc', 32), bytes(32)), bytes(32))

    def test_hkdf(self):
        self.assertEqual(len(C.hkdf_sha256(b'k', b'', b'', 255 * 32)), 255 * 32)
        self.assertEqual(C.hkdf_sha256(b'k', b'', b'i', 32), C.hkdf_sha256(b'k', bytes(32), b'i', 32))
        self.casos(C.ERROR_HKDF, [lambda: C.hkdf_sha256(b'k', b'', b'', 0),
                                  lambda: C.hkdf_sha256(b'k', b'', b'', 255 * 32 + 1),
                                  lambda: C.hkdf_sha256(b'k', b'', b'', 32.0),
                                  lambda: C.hkdf_sha256('k', b'', b'', 32),
                                  lambda: C.hkdf_sha256(b'k', None, b'', 32),
                                  lambda: C.hkdf_sha256(b'k', b'', 'header', 32)])

    def test_chacha20(self):
        k, n = bytes(32), bytes(12)
        self.casos(C.ERROR_CHACHA20, [lambda: C.chacha20_bloques(bytes(31), 0, n, 1),
                                      lambda: C.chacha20_bloques(k, 0, bytes(8), 1),
                                      lambda: C.chacha20_bloques(k, -1, n, 1),
                                      lambda: C.chacha20_bloques(k, 0, n, -1),
                                      lambda: C.chacha20_bloques(k, 0, n, 1.0),
                                      lambda: C.chacha20_bloques(k, 2 ** 32 - 1, n, 2)])

    def test_poly1305(self):
        self.casos(C.ERROR_POLY1305, [lambda: C.poly1305(bytes(16), b''), lambda: C.poly1305(bytes(32), 'texto')])

    def test_aead(self):
        k, n = bytes(32), bytes(12)
        self.casos(C.ERROR_AEAD, [lambda: C.chacha20_poly1305_sellar(bytes(16), n, b''),
                                  lambda: C.chacha20_poly1305_sellar(k, bytes(24), b''),
                                  lambda: C.chacha20_poly1305_sellar(k, n, 'texto'),
                                  lambda: C.chacha20_poly1305_sellar(k, n, b'', 'asociados'),
                                  lambda: C.chacha20_poly1305_abrir(bytes(31), n, bytes(16)),
                                  lambda: C.chacha20_poly1305_abrir(k, bytes(8), bytes(16)),
                                  lambda: C.chacha20_poly1305_abrir(k, n, None)])


if __name__ == '__main__':
    unittest.main()
