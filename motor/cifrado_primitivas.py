# -*- coding: utf-8 -*-
"""Primitivas del cifrado (1.6.0, D45): X25519, HKDF-SHA256, ChaCha20-Poly1305 y bech32 en Python puro.

Funciones puras: sin estado, sin E/S y sin azar (los bytes aleatorios los pone quien llama). Solo usa hashlib,
hmac y struct. Una entrada de tipo o tamaño incorrecto lanza ValueError con uno de los textos fijos de abajo;
ningún texto cita la entrada. El formato age (encabezado, estrofas, carga en trozos) no vive aquí.

ChaCha20 calcula muchos bloques a la vez «por carriles»: cada una de las 16 palabras del estado es un entero de
Python con un carril de 64 bits por bloque (32 de valor y 32 de holgura, para que las sumas no se pasen al carril
vecino). Así el intérprete hace el mismo número de operaciones para 1 que para 1024 bloques.

Python no garantiza tiempo constante con enteros grandes; la escalera de X25519 al menos no ramifica según el
secreto y la etiqueta se compara con hmac.compare_digest.
"""

import hashlib
import hmac
import struct

ERROR_X25519 = 'x25519: el escalar y u deben ser bytes de 32 octetos.'
ERROR_HKDF = 'hkdf_sha256: ikm, sal e info deben ser bytes y n un entero de 1 a 8160.'
ERROR_CHACHA20 = ('chacha20_bloques: la clave debe medir 32 octetos y el nonce 12; contador y n son enteros no '
                  'negativos y contador + n no pasa de 2**32.')
ERROR_POLY1305 = 'poly1305: la clave debe medir 32 octetos y el mensaje deben ser bytes.'
ERROR_AEAD = ('chacha20_poly1305: la clave debe medir 32 octetos y el nonce 12; claro, cifrado y asociados deben '
              'ser bytes y el claro no pasa de 274877906880 octetos.')
ERROR_BECH32_FORMA = ('bech32: el texto no tiene la forma prefijo + «1» + datos con al menos 6 caracteres de '
                      'suma, o trae caracteres fuera del ASCII imprimible.')
ERROR_BECH32_MAYUSCULAS = 'bech32: el texto mezcla mayúsculas y minúsculas.'
ERROR_BECH32_ALFABETO = 'bech32: los datos traen un carácter fuera del alfabeto.'
ERROR_BECH32_SUMA = 'bech32: la suma de comprobación no coincide.'
ERROR_BECH32_RELLENO = 'bech32: el relleno de los datos no es válido.'
ERROR_BECH32_CODIFICAR = ('bech32_codificar: el prefijo debe ser de caracteres ASCII imprimibles sin mayúsculas y '
                          'los datos deben ser bytes.')

X25519_BASE = (9).to_bytes(32, 'little')   # u = 9: punto base de Curve25519 (RFC 7748 §4.1)

_P25519 = 2 ** 255 - 19
_A24 = 121665
_P1305 = 2 ** 130 - 5
_MASCARA_R = 0x0ffffffc0ffffffc0ffffffc0fffffff
_SIGMA = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)   # "expand 32-byte k"
_CARRILES = 1024            # bloques por pasada: enteros de 8 KB, cómodos para la caché
_CLARO_MAX = (2 ** 32 - 1) * 64
_ALFABETO = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
_VALOR = {c: i for i, c in enumerate(_ALFABETO)}
_GENERADOR = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)


def _octetos(valor, tam, error):
    """valor como bytes si es bytes o bytearray (de tam octetos si tam no es None); si no, ValueError(error)."""
    if not isinstance(valor, (bytes, bytearray)) or (tam is not None and len(valor) != tam):
        raise ValueError(error)
    return bytes(valor)


def _xor(a, b):
    """a XOR b, dos bytes del mismo largo."""
    return (int.from_bytes(a, 'little') ^ int.from_bytes(b, 'little')).to_bytes(len(a), 'little')


# --- X25519 ---------------------------------------------------------------------------------------------------------

def x25519(escalar, u):
    """X25519 (RFC 7748 §5): multiplica el punto de coordenada u por el escalar, con la escalera de Montgomery.

    escalar y u: 32 octetos en little-endian. El escalar se ajusta como en §5 (decodeScalar25519); de u se ignora
    el bit 255 y un valor no canónico (≥ p) se reduce. Devuelve 32 octetos. La llave pública es
    x25519(secreto, X25519_BASE). Un u de orden bajo da 32 ceros y no se rechaza aquí: lo decide quien llama
    (age lo rechaza). El intercambio condicional es aritmético (sin rama según el bit del escalar).
    """
    k = bytearray(_octetos(escalar, 32, ERROR_X25519))
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    n = int.from_bytes(k, 'little')
    x1 = int.from_bytes(_octetos(u, 32, ERROR_X25519), 'little') & (2 ** 255 - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    cambiado = 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        m = -(cambiado ^ bit)            # 0 o -1 (todos los bits en 1)
        d = m & (x2 ^ x3)
        x2 ^= d
        x3 ^= d
        d = m & (z2 ^ z3)
        z2 ^= d
        z3 ^= d
        cambiado = bit
        a = x2 + z2
        aa = a * a % _P25519
        b = x2 - z2
        bb = b * b % _P25519
        e = aa - bb
        da = (x3 - z3) * a % _P25519
        cb = (x3 + z3) * b % _P25519
        x3 = (da + cb) ** 2 % _P25519
        z3 = x1 * (da - cb) ** 2 % _P25519
        x2 = aa * bb % _P25519
        z2 = e * (aa + _A24 * e) % _P25519
    m = -cambiado
    d = m & (x2 ^ x3)
    x2 ^= d
    d = m & (z2 ^ z3)
    z2 ^= d
    return (x2 * pow(z2, _P25519 - 2, _P25519) % _P25519).to_bytes(32, 'little')


# --- HKDF-SHA256 ----------------------------------------------------------------------------------------------------

def hkdf_sha256(ikm, sal, info, n):
    """HKDF con SHA-256 (RFC 5869 §2.2 extraer y §2.3 expandir): n octetos, de 1 a 255 × 32.

    Sal vacía = 32 ceros (§2.2).
    """
    ikm = _octetos(ikm, None, ERROR_HKDF)
    sal = _octetos(sal, None, ERROR_HKDF)
    info = _octetos(info, None, ERROR_HKDF)
    if type(n) is not int or not 1 <= n <= 255 * 32:
        raise ValueError(ERROR_HKDF)
    prk = hmac.new(sal or bytes(32), ikm, hashlib.sha256).digest()
    salida = bytearray()
    t = b''
    i = 0
    while len(salida) < n:
        i += 1
        t = hmac.new(prk, t + info + bytes((i,)), hashlib.sha256).digest()
        salida += t
    return bytes(salida[:n])


# --- ChaCha20 y Poly1305 --------------------------------------------------------------------------------------------

def _pasada(palabras_clave, contador, palabras_nonce, c, salida, base):
    """Escribe en salida[base:base + 64·c] los bloques con contador … contador + c − 1, un carril por bloque."""
    unos = int.from_bytes(b'\x01\x00\x00\x00\x00\x00\x00\x00' * c, 'little')
    m = unos * 0xFFFFFFFF
    inicial = [w * unos for w in _SIGMA + palabras_clave]
    inicial.append(int.from_bytes(struct.pack('<%dQ' % c, *range(contador, contador + c)), 'little'))
    inicial.extend(w * unos for w in palabras_nonce)
    x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15 = inicial
    for _ in range(10):
        # columnas: (0, 4, 8, 12) (1, 5, 9, 13) (2, 6, 10, 14) (3, 7, 11, 15)
        x0 = (x0 + x4) & m; x12 ^= x0; x12 = ((x12 << 16) | (x12 >> 16)) & m
        x8 = (x8 + x12) & m; x4 ^= x8; x4 = ((x4 << 12) | (x4 >> 20)) & m
        x0 = (x0 + x4) & m; x12 ^= x0; x12 = ((x12 << 8) | (x12 >> 24)) & m
        x8 = (x8 + x12) & m; x4 ^= x8; x4 = ((x4 << 7) | (x4 >> 25)) & m
        x1 = (x1 + x5) & m; x13 ^= x1; x13 = ((x13 << 16) | (x13 >> 16)) & m
        x9 = (x9 + x13) & m; x5 ^= x9; x5 = ((x5 << 12) | (x5 >> 20)) & m
        x1 = (x1 + x5) & m; x13 ^= x1; x13 = ((x13 << 8) | (x13 >> 24)) & m
        x9 = (x9 + x13) & m; x5 ^= x9; x5 = ((x5 << 7) | (x5 >> 25)) & m
        x2 = (x2 + x6) & m; x14 ^= x2; x14 = ((x14 << 16) | (x14 >> 16)) & m
        x10 = (x10 + x14) & m; x6 ^= x10; x6 = ((x6 << 12) | (x6 >> 20)) & m
        x2 = (x2 + x6) & m; x14 ^= x2; x14 = ((x14 << 8) | (x14 >> 24)) & m
        x10 = (x10 + x14) & m; x6 ^= x10; x6 = ((x6 << 7) | (x6 >> 25)) & m
        x3 = (x3 + x7) & m; x15 ^= x3; x15 = ((x15 << 16) | (x15 >> 16)) & m
        x11 = (x11 + x15) & m; x7 ^= x11; x7 = ((x7 << 12) | (x7 >> 20)) & m
        x3 = (x3 + x7) & m; x15 ^= x3; x15 = ((x15 << 8) | (x15 >> 24)) & m
        x11 = (x11 + x15) & m; x7 ^= x11; x7 = ((x7 << 7) | (x7 >> 25)) & m
        # diagonales: (0, 5, 10, 15) (1, 6, 11, 12) (2, 7, 8, 13) (3, 4, 9, 14)
        x0 = (x0 + x5) & m; x15 ^= x0; x15 = ((x15 << 16) | (x15 >> 16)) & m
        x10 = (x10 + x15) & m; x5 ^= x10; x5 = ((x5 << 12) | (x5 >> 20)) & m
        x0 = (x0 + x5) & m; x15 ^= x0; x15 = ((x15 << 8) | (x15 >> 24)) & m
        x10 = (x10 + x15) & m; x5 ^= x10; x5 = ((x5 << 7) | (x5 >> 25)) & m
        x1 = (x1 + x6) & m; x12 ^= x1; x12 = ((x12 << 16) | (x12 >> 16)) & m
        x11 = (x11 + x12) & m; x6 ^= x11; x6 = ((x6 << 12) | (x6 >> 20)) & m
        x1 = (x1 + x6) & m; x12 ^= x1; x12 = ((x12 << 8) | (x12 >> 24)) & m
        x11 = (x11 + x12) & m; x6 ^= x11; x6 = ((x6 << 7) | (x6 >> 25)) & m
        x2 = (x2 + x7) & m; x13 ^= x2; x13 = ((x13 << 16) | (x13 >> 16)) & m
        x8 = (x8 + x13) & m; x7 ^= x8; x7 = ((x7 << 12) | (x7 >> 20)) & m
        x2 = (x2 + x7) & m; x13 ^= x2; x13 = ((x13 << 8) | (x13 >> 24)) & m
        x8 = (x8 + x13) & m; x7 ^= x8; x7 = ((x7 << 7) | (x7 >> 25)) & m
        x3 = (x3 + x4) & m; x14 ^= x3; x14 = ((x14 << 16) | (x14 >> 16)) & m
        x9 = (x9 + x14) & m; x4 ^= x9; x4 = ((x4 << 12) | (x4 >> 20)) & m
        x3 = (x3 + x4) & m; x14 ^= x3; x14 = ((x14 << 8) | (x14 >> 24)) & m
        x9 = (x9 + x14) & m; x4 ^= x9; x4 = ((x4 << 7) | (x4 >> 25)) & m
    final = (x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15)
    fin = base + 64 * c
    for j in range(0, 16, 2):
        # Dos palabras seguidas en un carril de 64 bits: sus 8 octetos ya están en el orden del bloque.
        bajo = (final[j] + inicial[j]) & m
        alto = (final[j + 1] + inicial[j + 1]) & m
        par = (bajo | (alto << 32)).to_bytes(8 * c, 'little')
        for b in range(8):
            salida[base + 4 * j + b:fin:64] = par[b::8]


def chacha20_bloques(clave, contador, nonce, n):
    """Flujo de ChaCha20 (RFC 8439 §2.3 bloque y §2.4 cifrado): n bloques de 64 octetos seguidos.

    clave de 32 octetos, nonce de 12; los bloques llevan los contadores contador … contador + n − 1. El contador
    es de 32 bits y no da la vuelta: contador + n > 2**32 es error (repetiría flujo). n = 0 devuelve b''. Se
    calcula por carriles, hasta _CARRILES bloques por pasada.
    """
    clave = _octetos(clave, 32, ERROR_CHACHA20)
    nonce = _octetos(nonce, 12, ERROR_CHACHA20)
    if type(contador) is not int or type(n) is not int or contador < 0 or n < 0 or contador + n > 2 ** 32:
        raise ValueError(ERROR_CHACHA20)
    palabras_clave = struct.unpack('<8I', clave)
    palabras_nonce = struct.unpack('<3I', nonce)
    salida = bytearray(64 * n)
    for hecho in range(0, n, _CARRILES):
        _pasada(palabras_clave, contador + hecho, palabras_nonce, min(_CARRILES, n - hecho), salida, 64 * hecho)
    return bytes(salida)


def poly1305(clave, mensaje):
    """Poly1305 (RFC 8439 §2.5): etiqueta de 16 octetos del mensaje con una clave de un solo uso de 32 octetos.

    r = primera mitad de la clave con los bits que fija §2.5 en cero; s = segunda mitad. Por cada trozo de 16
    octetos (con un octeto 01 detrás): acumulador = (acumulador + trozo) · r mod 2**130 − 5; al final + s.
    Los trozos van de 4 en 4 con r⁴, r³, r² y r (mismo resultado, una reducción por cada 4).
    """
    clave = _octetos(clave, 32, ERROR_POLY1305)
    mensaje = _octetos(mensaje, None, ERROR_POLY1305)
    r = int.from_bytes(clave[:16], 'little') & _MASCARA_R
    s = int.from_bytes(clave[16:], 'little')
    r2 = r * r % _P1305
    r3 = r2 * r % _P1305
    r4 = r3 * r % _P1305
    uno = 1 << 128
    largo = len(mensaje)
    de_a_cuatro = largo - largo % 64
    completos = largo - largo % 16
    vista = memoryview(mensaje)
    acumulador = 0
    for a0, b0, a1, b1, a2, b2, a3, b3 in struct.iter_unpack('<8Q', vista[:de_a_cuatro]):
        acumulador = ((acumulador + ((b0 << 64) | a0 | uno)) * r4 + ((b1 << 64) | a1 | uno) * r3
                      + ((b2 << 64) | a2 | uno) * r2 + ((b3 << 64) | a3 | uno) * r) % _P1305
    for a0, b0 in struct.iter_unpack('<QQ', vista[de_a_cuatro:completos]):
        acumulador = (acumulador + ((b0 << 64) | a0 | uno)) * r % _P1305
    if completos < largo:
        acumulador = (acumulador + int.from_bytes(mensaje[completos:] + b'\x01', 'little')) * r % _P1305
    return ((acumulador + s) % (1 << 128)).to_bytes(16, 'little')


def _etiqueta(clave_poly, asociados, cifrado):
    """Etiqueta del AEAD (RFC 8439 §2.8): Poly1305 de asociados y cifrado rellenados a 16 y de sus largos."""
    datos = b''.join((asociados, bytes(-len(asociados) % 16), cifrado, bytes(-len(cifrado) % 16),
                      struct.pack('<QQ', len(asociados), len(cifrado))))
    return poly1305(clave_poly, datos)


def chacha20_poly1305_sellar(clave, nonce, claro, asociados=b''):
    """Cifrado autenticado ChaCha20-Poly1305 (RFC 8439 §2.8): devuelve cifrado ‖ etiqueta (claro + 16 octetos).

    La clave de Poly1305 son los primeros 32 octetos del bloque con contador 0 (§2.6); el claro se cifra desde el
    contador 1. asociados: datos que la etiqueta cubre sin cifrarlos (vacío en age).
    """
    clave = _octetos(clave, 32, ERROR_AEAD)
    nonce = _octetos(nonce, 12, ERROR_AEAD)
    claro = _octetos(claro, None, ERROR_AEAD)
    asociados = _octetos(asociados, None, ERROR_AEAD)
    if len(claro) > _CLARO_MAX:
        raise ValueError(ERROR_AEAD)
    flujo = chacha20_bloques(clave, 0, nonce, 1 + (len(claro) + 63) // 64)
    cifrado = _xor(claro, flujo[64:64 + len(claro)])
    return cifrado + _etiqueta(flujo[:32], asociados, cifrado)


def chacha20_poly1305_abrir(clave, nonce, cifrado, asociados=b''):
    """Abre lo que sella chacha20_poly1305_sellar (RFC 8439 §2.8): devuelve el claro, o None si no es auténtico.

    cifrado = cifrado ‖ etiqueta. Con menos de 16 octetos, o con una etiqueta que no coincide (comparada con
    hmac.compare_digest), devuelve None; el claro solo se calcula si la etiqueta coincide. Una clave o un nonce de
    tamaño incorrecto sí son error (ValueError).
    """
    clave = _octetos(clave, 32, ERROR_AEAD)
    nonce = _octetos(nonce, 12, ERROR_AEAD)
    cifrado = _octetos(cifrado, None, ERROR_AEAD)
    asociados = _octetos(asociados, None, ERROR_AEAD)
    if not 16 <= len(cifrado) <= _CLARO_MAX + 16:
        return None
    cuerpo, etiqueta = cifrado[:-16], cifrado[-16:]
    clave_poly = chacha20_bloques(clave, 0, nonce, 1)[:32]
    if not hmac.compare_digest(_etiqueta(clave_poly, asociados, cuerpo), etiqueta):
        return None
    return _xor(cuerpo, chacha20_bloques(clave, 1, nonce, (len(cuerpo) + 63) // 64)[:len(cuerpo)])


# --- bech32 ---------------------------------------------------------------------------------------------------------

def _polimodo(valores):
    """Resto del código BCH de bech32 (BIP-173, «Checksum»)."""
    resto = 1
    for v in valores:
        arriba = resto >> 25
        resto = ((resto & 0x1ffffff) << 5) ^ v
        for i, g in enumerate(_GENERADOR):
            if (arriba >> i) & 1:
                resto ^= g
    return resto


def _expandir(prefijo):
    """Prefijo como valores de 5 bits para la suma (BIP-173: bits altos, 0, bits bajos)."""
    return [ord(c) >> 5 for c in prefijo] + [0] + [ord(c) & 31 for c in prefijo]


def _suma(prefijo, valores):
    """Los 6 valores de la suma de comprobación bech32 (constante 1; no bech32m)."""
    resto = _polimodo(_expandir(prefijo) + list(valores) + [0] * 6) ^ 1
    return [(resto >> (5 * (5 - i))) & 31 for i in range(6)]


def _reagrupar(valores, de, a, rellenar):
    """Pasa una lista de valores de `de` bits a valores de `a` bits (BIP-173, «convertbits»).

    Con rellenar completa con ceros el último valor; sin rellenar, devuelve None si sobran `de` bits o más o si los
    bits sobrantes no son cero.
    """
    acumulado = bits = 0
    tope = (1 << a) - 1
    guarda = (1 << (de + a - 1)) - 1
    salida = []
    for v in valores:
        acumulado = ((acumulado << de) | v) & guarda
        bits += de
        while bits >= a:
            bits -= a
            salida.append((acumulado >> bits) & tope)
    if rellenar:
        if bits:
            salida.append((acumulado << (a - bits)) & tope)
    elif bits >= de or (acumulado << (a - bits)) & tope:
        return None
    return salida


def _imprimible(texto):
    return all(33 <= ord(c) <= 126 for c in texto)


def bech32_decodificar(texto):
    """Decodifica bech32 (BIP-173; no bech32m): devuelve (prefijo en minúsculas, datos en bytes).

    Acepta todo en minúsculas o todo en mayúsculas (las identidades de age van en mayúsculas). El separador es el
    último «1»; los datos llevan al menos los 6 caracteres de la suma. Como age, no aplica el límite de 90
    caracteres de BIP-173. Errores, en este orden, con texto fijo: ERROR_BECH32_FORMA, _MAYUSCULAS, _ALFABETO,
    _SUMA y _RELLENO (los datos se pasan de 5 a 8 bits sin relleno de más).
    """
    if not isinstance(texto, str) or not _imprimible(texto):
        raise ValueError(ERROR_BECH32_FORMA)
    if texto != texto.lower() and texto != texto.upper():
        raise ValueError(ERROR_BECH32_MAYUSCULAS)
    texto = texto.lower()
    corte = texto.rfind('1')
    if corte < 1 or len(texto) - corte - 1 < 6:
        raise ValueError(ERROR_BECH32_FORMA)
    prefijo, datos = texto[:corte], texto[corte + 1:]
    if any(c not in _VALOR for c in datos):
        raise ValueError(ERROR_BECH32_ALFABETO)
    valores = [_VALOR[c] for c in datos]
    if _polimodo(_expandir(prefijo) + valores) != 1:
        raise ValueError(ERROR_BECH32_SUMA)
    octetos = _reagrupar(valores[:-6], 5, 8, False)
    if octetos is None:
        raise ValueError(ERROR_BECH32_RELLENO)
    return prefijo, bytes(octetos)


def bech32_codificar(prefijo, datos):
    """Codifica en bech32 (BIP-173; no bech32m): prefijo + «1» + datos en 5 bits + suma, en minúsculas.

    prefijo: al menos un carácter ASCII imprimible, sin mayúsculas (para una identidad de age se pasa el resultado
    a mayúsculas después). datos: bytes de cualquier largo.
    """
    if not isinstance(prefijo, str) or not prefijo or not _imprimible(prefijo) or prefijo != prefijo.lower():
        raise ValueError(ERROR_BECH32_CODIFICAR)
    valores = _reagrupar(_octetos(datos, None, ERROR_BECH32_CODIFICAR), 8, 5, True)
    return prefijo + '1' + ''.join(_ALFABETO[v] for v in valores + _suma(prefijo, valores))
