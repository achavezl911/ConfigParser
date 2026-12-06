# -*- coding: utf-8 -*-
"""Salida cifrada en formato age v1 con destinatarios X25519 (1.6.0, D45), sin programa externo.

Formato y reglas: ESPEC_CIFRADO_160.md §1 y §6 (anexo del contrato de la 1.6.0). Las primitivas están en
cifrado_primitivas.py; aquí viven el encabezado, las estrofas, la carga en trozos de 64 KiB, la lectura de
config/age_destinatarios.txt, la autoprueba y la verificación de ida y vuelta.

- cifrar_archivo y verificar_archivo leen y escriben por trozos: nunca cargan el archivo entero.
- La llave de archivo solo vive en memoria: cifrar_archivo la devuelve para verificar_archivo y nada la escribe ni
  la imprime.
- Sin frase de paso, sin SSH, sin complementos y sin estrofa post-cuántica (§7). No es de tiempo constante: quien
  cifra solo tiene llaves públicas.
- Los errores llevan textos fijos: nunca citan una llave completa ni el contenido del archivo cifrado.
"""

import base64
import hashlib
import hmac
import os

from . import cifrado_primitivas as P

NOMBRE = 'config/age_destinatarios.txt'
INTRO = b'age-encryption.org/v1'
TIPO = b'X25519'
INFO_X25519 = b'age-encryption.org/v1/X25519'
TROZO = 65536
TROZO_CIFRADO = TROZO + 16
MAXIMO = 20
MUESTRA = 8                       # caracteres de una línea que puede citar un error (criterio k)
_CEROS = bytes(32)
_NONCE_ESTROFA = bytes(12)
_ESCALAR_ORDEN_BAJO = bytes(range(1, 33))   # cualquiera sirve: el ajuste lo vuelve múltiplo de 8

# Llaves públicas de prueba (RFC 7748 §6.1; ESPEC §4): cualquiera tiene su secreto.
LLAVES_DE_PRUEBA = (bytes.fromhex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'),   # B
                    bytes.fromhex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'))   # A

ERROR_LINEA = NOMBRE + ', línea %d («%s»): %s'
MOTIVO_FORMA = ('no es una llave pública age válida (age1 y 58 caracteres más, en minúsculas). Copie la línea '
                'completa del archivo de la llave pública.')
MOTIVO_PQ = ('llave post-cuántica: esta versión cifra solo para llaves X25519; genere la llave con «python '
             'tools/llaves.py generar <archivo>» o «age-keygen -pq=false -o <archivo>», con <archivo> fuera de la '
             'carpeta de ConfigParser y de cualquier carpeta sincronizada.')
MOTIVO_PRIVADA = ('es una llave PRIVADA: no debe estar en este equipo. Bórrela de este archivo y de este equipo y '
                  'ponga solo las llaves públicas (age1…).')
MOTIVO_PRUEBA = ('es una llave de prueba pública: cualquiera puede abrir lo cifrado con ella. Use las llaves '
                 'públicas del proyecto.')
MOTIVO_ORDEN_BAJO = ('no es una llave pública utilizable (punto de orden bajo: lo cifrado no quedaría protegido). '
                     'Genere la llave con «python tools/llaves.py generar <archivo>» o con age-keygen, con <archivo> '
                     'fuera de la carpeta de ConfigParser y de cualquier carpeta sincronizada.')
ERROR_LEER = 'No se pudo leer %s (%%s). Guárdelo como texto UTF-8, una llave pública por línea.' % NOMBRE
ERROR_VACIO = ('%s no tiene ningún destinatario. Escriba las llaves públicas del proyecto (age1…), una por línea '
               '(la del consultor responsable y, si la hay, la del cliente).' % NOMBRE)
ERROR_DEMASIADOS = '%s tiene %%d destinatarios distintos; el máximo es %d. Deje solo los del proyecto.' % (
    NOMBRE, MAXIMO)
AVISO_UNO = 'un solo destinatario: si se pierde su llave privada nadie podrá abrir la salida'

ERROR_DESTINATARIOS = 'cifrar: se necesitan de 1 a %d llaves públicas de 32 octetos.' % MAXIMO
ERROR_AZAR = 'cifrar: la fuente de azar no devolvió los octetos pedidos.'
ERROR_COMPARTIDA = 'cifrar: el secreto compartido con un destinatario dio 32 ceros (punto de orden bajo).'
ERROR_VERIFICACION = 'verificar: el archivo cifrado no coincide con export.zip (%s).'


class ErrorDestinatarios(ValueError):
    """config/age_destinatarios.txt no cumple ESPEC §6. args[0]: texto fijo para el operador."""


class ErrorAutoprueba(Exception):
    """Una primitiva o kat1 no dio el resultado conocido. args[0]: el nombre de lo que falló."""


class ErrorVerificacion(Exception):
    """El archivo cifrado, vuelto a leer, no reproduce export.zip. args[0]: texto fijo."""


def _b64(datos):
    """base64 estándar sin relleno (age)."""
    return base64.b64encode(datos).rstrip(b'=')


def _azar(aleatorio, n):
    datos = aleatorio(n)
    if not isinstance(datos, (bytes, bytearray)) or len(datos) != n:
        raise ValueError(ERROR_AZAR)
    return bytes(datos)


def _leer(fh, n):
    """Hasta n octetos; menos solo al final del archivo."""
    partes, falta = [], n
    while falta:
        parte = fh.read(falta)
        if not parte:
            break
        partes.append(parte)
        falta -= len(parte)
    return b''.join(partes)


def _nonce_carga(i, ultimo):
    """Nonce del trozo i de la carga: contador de 11 octetos en big-endian ‖ 01 en el último, 00 en los demás."""
    return i.to_bytes(11, 'big') + (b'\x01' if ultimo else b'\x00')


def _clave_mac(llave):
    return P.hkdf_sha256(llave, b'', b'header', 32)


# --- config/age_destinatarios.txt -----------------------------------------------------------------------------------

def _muestra(linea):
    """Los primeros MUESTRA caracteres de la línea; lo que no es ASCII imprimible sale como «?»."""
    return ''.join(c if 32 <= ord(c) <= 126 else '?' for c in linea[:MUESTRA])


def llave_publica(texto):
    """age1… → 32 octetos. ErrorDestinatarios(motivo) si no es un destinatario X25519 utilizable (ESPEC §6)."""
    if texto.lower().startswith('age-secret-key-1'):
        raise ErrorDestinatarios(MOTIVO_PRIVADA)
    if texto.startswith('age1pq1'):
        raise ErrorDestinatarios(MOTIVO_PQ)
    if texto != texto.lower():
        raise ErrorDestinatarios(MOTIVO_FORMA)
    try:
        prefijo, datos = P.bech32_decodificar(texto)
    except ValueError:
        raise ErrorDestinatarios(MOTIVO_FORMA) from None
    if prefijo != 'age' or len(datos) != 32:
        raise ErrorDestinatarios(MOTIVO_FORMA)
    if datos in LLAVES_DE_PRUEBA:
        raise ErrorDestinatarios(MOTIVO_PRUEBA)
    if P.x25519(_ESCALAR_ORDEN_BAJO, datos) == _CEROS:
        raise ErrorDestinatarios(MOTIVO_ORDEN_BAJO)
    return datos


def leer_destinatarios(ruta):
    """Lee config/age_destinatarios.txt (ESPEC §6). Devuelve (llaves públicas de 32 octetos, avisos).

    UTF-8 con o sin BOM; se ignoran las líneas vacías y las que empiezan con «#»; se quitan los espacios de los
    extremos. Las duplicadas cuentan una vez, en el orden del archivo. De 1 a 20. Error: ErrorDestinatarios con el
    número de línea y a lo sumo sus primeros 8 caracteres."""
    try:
        with open(ruta, 'rb') as fh:
            lineas = fh.read().decode('utf-8-sig').splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise ErrorDestinatarios(ERROR_LEER % type(exc).__name__) from None
    llaves = []
    for numero, linea in enumerate(lineas, 1):
        linea = linea.strip()
        if not linea or linea.startswith('#'):
            continue
        try:
            llave = llave_publica(linea)
        except ErrorDestinatarios as exc:
            raise ErrorDestinatarios(ERROR_LINEA % (numero, _muestra(linea), exc.args[0])) from None
        if llave not in llaves:
            llaves.append(llave)
    if not llaves:
        raise ErrorDestinatarios(ERROR_VACIO)
    if len(llaves) > MAXIMO:
        raise ErrorDestinatarios(ERROR_DEMASIADOS % len(llaves))
    return llaves, [AVISO_UNO] if len(llaves) == 1 else []


# --- cifrar ---------------------------------------------------------------------------------------------------------

def _estrofa(llave, destinatario, aleatorio):
    """Las dos líneas de la estrofa X25519 que envuelve la llave de archivo para un destinatario."""
    efimero = _azar(aleatorio, 32)
    compartida_efimera = P.x25519(efimero, P.X25519_BASE)
    secreto = P.x25519(efimero, destinatario)
    if hmac.compare_digest(secreto, _CEROS):
        raise ValueError(ERROR_COMPARTIDA)
    envoltura = P.hkdf_sha256(secreto, compartida_efimera + destinatario, INFO_X25519, 32)
    cuerpo = P.chacha20_poly1305_sellar(envoltura, _NONCE_ESTROFA, llave)
    return b'-> ' + TIPO + b' ' + _b64(compartida_efimera) + b'\n' + _b64(cuerpo) + b'\n'


def _cifrar(fuente, sumidero, destinatarios, aleatorio):
    """Cifra lo que da fuente.read en sumidero.write. Devuelve la llave de archivo (16 octetos).

    Orden de los octetos aleatorios (ESPEC §1): 16 de la llave, 32 por destinatario y 16 del nonce de la carga."""
    if not isinstance(destinatarios, (list, tuple)) or not 1 <= len(destinatarios) <= MAXIMO or any(
            not isinstance(d, (bytes, bytearray)) or len(d) != 32 for d in destinatarios):
        raise ValueError(ERROR_DESTINATARIOS)
    llave = _azar(aleatorio, 16)
    encabezado = INTRO + b'\n' + b''.join(_estrofa(llave, bytes(d), aleatorio) for d in destinatarios) + b'---'
    mac = hmac.new(_clave_mac(llave), encabezado, hashlib.sha256).digest()
    sumidero.write(encabezado + b' ' + _b64(mac) + b'\n')
    nonce = _azar(aleatorio, 16)
    sumidero.write(nonce)
    clave_carga = P.hkdf_sha256(llave, nonce, b'payload', 32)
    actual, i = _leer(fuente, TROZO), 0
    while True:
        siguiente = _leer(fuente, TROZO) if len(actual) == TROZO else b''
        ultimo = not siguiente
        sumidero.write(P.chacha20_poly1305_sellar(clave_carga, _nonce_carga(i, ultimo), actual))
        if ultimo:
            return llave
        actual, i = siguiente, i + 1


def cifrar_archivo(origen, destino, destinatarios, aleatorio=os.urandom):
    """Cifra origen en destino (lo crea o lo reemplaza) por trozos de 64 KiB. Devuelve la llave de archivo, que
    quien llama solo pasa a verificar_archivo: no se escribe ni se imprime nunca."""
    with open(origen, 'rb') as fuente, open(destino, 'wb') as sumidero:
        return _cifrar(fuente, sumidero, destinatarios, aleatorio)


# --- verificar ------------------------------------------------------------------------------------------------------

def _linea(fh):
    """Una línea del encabezado, sin el salto; error si falta el salto o pasa de 256 octetos."""
    linea = fh.readline(257)
    if not linea.endswith(b'\n') or len(linea) > 256:
        raise ErrorVerificacion(ERROR_VERIFICACION % 'encabezado')
    return linea[:-1]


def _leer_encabezado(fh):
    """(encabezado hasta «---» inclusive, MAC). Comprueba la forma: intro, estrofas X25519 de dos líneas, «--- »."""
    if _linea(fh) != INTRO:
        raise ErrorVerificacion(ERROR_VERIFICACION % 'encabezado')
    partes = [INTRO + b'\n']
    for _ in range(MAXIMO + 1):
        linea = _linea(fh)
        if linea.startswith(b'--- '):
            mac = base64.b64decode(linea[4:] + b'=', validate=True) if len(linea) == 47 else b''
            if len(partes) == 1 or len(mac) != 32:
                break
            partes.append(b'---')
            return b''.join(partes), mac
        args = linea.split(b' ')
        cuerpo = _linea(fh)
        if args[:2] != [b'->', TIPO] or len(args) != 3 or len(args[2]) != 43 or len(cuerpo) != 43:
            break
        partes.append(linea + b'\n' + cuerpo + b'\n')
    raise ErrorVerificacion(ERROR_VERIFICACION % 'encabezado')


def verificar_archivo(destino, llave_de_archivo, sha256_esperado):
    """Vuelve a leer destino (por trozos), comprueba el MAC del encabezado, descifra la carga con la llave de
    archivo y compara el SHA-256 del claro con sha256_esperado (hex). ErrorVerificacion si algo no coincide."""
    h = hashlib.sha256()
    with open(destino, 'rb') as fh:
        try:
            encabezado, mac = _leer_encabezado(fh)
        except ValueError:   # base64 inválido
            raise ErrorVerificacion(ERROR_VERIFICACION % 'encabezado') from None
        esperado = hmac.new(_clave_mac(llave_de_archivo), encabezado, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, esperado):
            raise ErrorVerificacion(ERROR_VERIFICACION % 'MAC del encabezado')
        nonce = _leer(fh, 16)
        if len(nonce) != 16:
            raise ErrorVerificacion(ERROR_VERIFICACION % 'carga')
        clave_carga = P.hkdf_sha256(llave_de_archivo, nonce, b'payload', 32)
        actual, i = _leer(fh, TROZO_CIFRADO), 0
        while True:
            siguiente = _leer(fh, TROZO_CIFRADO) if len(actual) == TROZO_CIFRADO else b''
            ultimo = not siguiente
            claro = P.chacha20_poly1305_abrir(clave_carga, _nonce_carga(i, ultimo), actual)
            if claro is None or (ultimo and i and not claro):
                raise ErrorVerificacion(ERROR_VERIFICACION % 'carga')
            h.update(claro)
            if ultimo:
                break
            actual, i = siguiente, i + 1
    if not hmac.compare_digest(h.hexdigest(), sha256_esperado.lower()):
        raise ErrorVerificacion(ERROR_VERIFICACION % 'SHA-256')


# --- autoprueba -----------------------------------------------------------------------------------------------------

class _Memoria:
    """Lectura y escritura en memoria para la autoprueba (lo justo de un archivo binario)."""

    def __init__(self, datos=b''):
        self.datos, self.pos, self.escrito = datos, 0, []

    def read(self, n):
        parte = self.datos[self.pos:self.pos + n]
        self.pos += len(parte)
        return parte

    def write(self, datos):
        self.escrito.append(datos)


def fuente_de_prueba():
    """Fuente de azar de las pruebas de respuesta conocida (ESPEC §5): 0, 1, 2… módulo 256, sin repetir."""
    estado = [0]

    def aleatorio(n):
        inicio = estado[0]
        estado[0] += n
        return bytes(i % 256 for i in range(inicio, inicio + n))
    return aleatorio


_h = bytes.fromhex
_VECTORES = (   # ESPEC §3 y §5: (nombre, función que da el resultado, SHA-256 esperado del resultado)
    ('X25519', lambda: P.x25519(
        _h('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'),
        _h('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c')),
     _h('c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552')),
    ('HKDF-SHA256', lambda: P.hkdf_sha256(b'\x0b' * 22, _h('000102030405060708090a0b0c'),
                                          _h('f0f1f2f3f4f5f6f7f8f9'), 42),
     _h('3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865')),
    ('Poly1305', lambda: P.poly1305(_h('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b'),
                                    b'Cryptographic Forum Research Group'),
     _h('a8061dc1305136c6c22b8baf0c0127a9')),
    ('ChaCha20-Poly1305', lambda: (lambda s: s[:16] + s[-16:])(P.chacha20_poly1305_sellar(
        bytes(range(0x80, 0xa0)), _h('070000004041424344454647'),
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        b"sunscreen would be it.", _h('50515253c0c1c2c3c4c5c6c7'))),
     _h('d31a8d34648e60db7b86afbc53ef7ec21ae10b594f09e26a7e902ecbd0600691')),
    ('bech32', lambda: P.bech32_decodificar('age1m60dkltm0hqmf56mv8pweep4xulcxs7gtduxwnddl3lpgmug9d8s0dmj33')[1],
     LLAVES_DE_PRUEBA[0]),
)
KAT1_CLARO = b'ConfigParser KAT\n'
KAT1_SHA256 = 'a44d5c613b783c1425ba48f344062d45ed2e3dcaae91d27e69b464b5837284f7'
KAT1_TAMANO = 217


def autoprueba():
    """Un vector de cada primitiva y kat1 (ESPEC §3 y §5), byte a byte. ErrorAutoprueba(nombre) si algo no coincide.

    kat1 se cifra en memoria con la fuente de prueba y el destinatario B, y se verifica de vuelta."""
    for nombre, calcular, esperado in _VECTORES:
        try:
            bien = calcular() == esperado
        except ValueError:
            bien = False
        if not bien:
            raise ErrorAutoprueba(nombre)
    if (P.bech32_codificar('age', LLAVES_DE_PRUEBA[0]) != 'age1m60dkltm0hqmf56mv8pweep4xulcxs7gtduxwnddl3lpgmug9'
                                                          'd8s0dmj33'):
        raise ErrorAutoprueba('bech32')
    sumidero = _Memoria()
    try:
        _cifrar(_Memoria(KAT1_CLARO), sumidero, [LLAVES_DE_PRUEBA[0]], fuente_de_prueba())
    except ValueError:
        raise ErrorAutoprueba('kat1') from None
    cifrado = b''.join(sumidero.escrito)
    if len(cifrado) != KAT1_TAMANO or hashlib.sha256(cifrado).hexdigest() != KAT1_SHA256:
        raise ErrorAutoprueba('kat1')
