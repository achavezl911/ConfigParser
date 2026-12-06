# -*- coding: utf-8 -*-
"""Descifra un archivo age v1 con destinatarios X25519 (1.6.0, D45), sin programa externo.

Uso:  python tools/descifrar.py <identidad> <archivo.age> [salida]

<identidad>: archivo de la llave privada (AGE-SECRET-KEY-1…, de «tools/llaves.py generar <archivo>» o «age-keygen
-pq=false»). [salida]: por defecto, el nombre del archivo sin «.age»; nunca se sobrescribe. Si junto al archivo hay
<nombre sin .age>.sha256 (export.zip.sha256 para export.zip.age), el SHA-256 de lo descifrado debe coincidir.

No va en la entrega ni en el kit: corre en el equipo del dueño de la llave. Usa las primitivas del producto
(motor/cifrado_primitivas.py); formato: ESPEC_CIFRADO_160.md §1. El encabezado se analiza con rigor: primera línea
exacta; estrofas «-> tipo argumentos» con cuerpo en base64 canónico sin relleno, en líneas de 64 columnas y la
última más corta; las X25519 deben ser «-> X25519 <43 caracteres>» con un cuerpo de 43; las de otro tipo se saltan;
al final «--- <43 caracteres>» (MAC). La carga se lee por bloques de 64 KiB + 16: el indicador de último bloque
debe estar donde termina el archivo, no pueden sobrar bytes y un bloque final vacío solo vale si la carga entera
está vacía. Lo descifrado va a <salida>.tmp y solo se renombra a <salida> si todo abrió y la huella coincide; si
no, se borra. Ningún mensaje imprime ni cita la llave privada ni el contenido del archivo.

Códigos: 0 bien; 1 uso, lectura o escritura; 2 la identidad no abre el archivo; 3 archivo dañado o alterado;
4 la huella no coincide. Procedimiento completo: docs/CIFRADO.md.
"""

import base64
import hashlib
import hmac
import os
import re
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
for _p in (RAIZ, AQUI):   # con -I o con el Python portátil (._pth) no se agrega la carpeta del guion
    if _p not in sys.path:
        sys.path.insert(0, _p)

import llaves as L  # noqa: E402
from motor import cifrado as C  # noqa: E402
from motor import cifrado_primitivas as P  # noqa: E402

CODIGO_ERROR = 1
CODIGO_IDENTIDAD = 2
CODIGO_DANADO = 3
CODIGO_HUELLA = 4
COLUMNAS = 64                 # cuerpo de una estrofa: líneas de 64 caracteres y la última más corta
LINEA_MAX = 4096              # octetos de una línea del encabezado, con el salto
ENCABEZADO_MAX = 1024 * 1024
HEX64 = re.compile(r'[0-9a-fA-F]{64}\Z')
_B64 = re.compile(rb'[A-Za-z0-9+/]*\Z')

NO_ABRE = 'la identidad no abre este archivo. Use la llave privada de uno de sus destinatarios.'
DANADO = ('archivo dañado o alterado. No se dejó archivo de salida; vuelva a copiar el archivo cifrado desde el '
          'original y compare su .sha256.')
HUELLA = ('la huella no coincide con %s. No se dejó archivo de salida; vuelva a copiar el archivo cifrado y su '
          '.sha256 desde el original.')
USO = 'Uso: python tools/descifrar.py <identidad> <archivo.age> [salida]'
ERROR_SIN_SALIDA = '%s no termina en .age: indique el nombre de la salida (tercer argumento).'
ERROR_EXISTE = 'ya existe %s; no se sobrescribe. Indique otra salida (tercer argumento) o mueva ese archivo.'
ERROR_TMP = 'ya existe %s (de un intento anterior); bórrelo y vuelva a intentar.'
ERROR_LEER = 'no se pudo leer %s (%s). Revise el nombre y los permisos.'
ERROR_ESCRIBIR = ('no se pudo escribir %s (%s); no quedó archivo de salida. Revise la carpeta, el espacio en disco y '
                  'los permisos.')
HECHO = 'Descifrado: %s (%d octetos)'
HECHO_SHA = 'SHA-256: %s'
HUELLA_SI = 'Huella: coincide con %s'
HUELLA_NO = 'Huella: no se comprobó (no hay %s junto al archivo cifrado).'
HUELLA_SIN_AGE = 'Huella: no se comprobó (el nombre del archivo cifrado no termina en .age).'


def _danado():
    return L.Fallo(DANADO, CODIGO_DANADO)


def b64_canonico(texto):
    """base64 estándar sin relleno y canónico (bits sobrantes en cero) -> bytes; None si no lo es."""
    if not _B64.match(texto) or len(texto) % 4 == 1:
        return None
    datos = base64.b64decode(texto + b'=' * (-len(texto) % 4))
    return datos if base64.b64encode(datos).rstrip(b'=') == texto else None


def _visible(arg):
    """Argumento de estrofa: no vacío y solo ASCII visible (%x21-7E)."""
    return bool(arg) and all(0x21 <= c <= 0x7e for c in bytearray(arg))


def leer_encabezado(fh):
    """Lee el encabezado de fh. Devuelve (estrofas X25519 [(compartida, cuerpo)], encabezado hasta «---», MAC).

    Fallo(DANADO) si no tiene la forma de age v1; el archivo queda justo después de la línea del MAC."""
    partes, leido = [], [0]

    def linea():
        texto = fh.readline(LINEA_MAX + 1)
        partes.append(texto)
        leido[0] += len(texto)
        if not texto.endswith(b'\n') or len(texto) > LINEA_MAX or leido[0] > ENCABEZADO_MAX:
            raise _danado()
        return texto[:-1]

    if linea() != C.INTRO:
        raise _danado()
    x25519, n = [], 0
    actual = linea()
    while actual.startswith(b'-> '):
        args = actual[3:].split(b' ')
        if not all(_visible(a) for a in args):
            raise _danado()
        cuerpo = []
        while True:
            texto = linea()
            if len(texto) > COLUMNAS or b64_canonico(texto) is None:
                raise _danado()
            cuerpo.append(texto)
            if len(texto) < COLUMNAS:
                break
        if args[0] == C.TIPO:
            compartida = b64_canonico(args[1]) if len(args) == 2 and len(args[1]) == 43 else None
            if compartida is None or len(cuerpo) != 1 or len(cuerpo[0]) != 43:
                raise _danado()
            x25519.append((compartida, b64_canonico(cuerpo[0])))
        n += 1
        actual = linea()
    if not n or not actual.startswith(b'--- ') or len(actual) != 47:
        raise _danado()
    mac = b64_canonico(actual[4:])
    if mac is None:
        raise _danado()
    return x25519, b''.join(partes)[:-(len(actual) + 1)] + b'---', mac


def llave_de_archivo(estrofas, secretos):
    """La llave de archivo (16 octetos) de la primera estrofa X25519 que abre alguno de los secretos (en el orden
    del archivo de identidad). Fallo(NO_ABRE) si ninguna abre; un secreto compartido de 32 ceros es DANADO."""
    for secreto in secretos:
        nuestra = P.x25519(secreto, P.X25519_BASE)
        for compartida, cuerpo in estrofas:
            comun = P.x25519(secreto, compartida)
            if hmac.compare_digest(comun, bytes(32)):
                raise _danado()
            envoltura = P.hkdf_sha256(comun, compartida + nuestra, C.INFO_X25519, 32)
            llave = P.chacha20_poly1305_abrir(envoltura, bytes(12), cuerpo)
            if llave is not None:
                return llave
    raise L.Fallo(NO_ABRE, CODIGO_IDENTIDAD)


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


def abrir_carga(fh, llave, sumidero):
    """Descifra la carga (nonce y bloques) de fh en sumidero.write. Devuelve (octetos, SHA-256 en hex)."""
    nonce = _leer(fh, 16)
    if len(nonce) != 16:
        raise _danado()
    clave = P.hkdf_sha256(llave, nonce, b'payload', 32)
    h, total = hashlib.sha256(), 0
    actual, i = _leer(fh, C.TROZO_CIFRADO), 0
    while True:
        siguiente = _leer(fh, C.TROZO_CIFRADO) if len(actual) == C.TROZO_CIFRADO else b''
        ultimo = not siguiente
        claro = P.chacha20_poly1305_abrir(clave, i.to_bytes(11, 'big') + (b'\x01' if ultimo else b'\x00'), actual)
        if claro is None or (ultimo and i and not claro):
            raise _danado()
        h.update(claro)
        sumidero.write(claro)
        total += len(claro)
        if ultimo:
            return total, h.hexdigest()
        actual, i = siguiente, i + 1


def _huella(ruta_age):
    """(nombre de <archivo sin .age>.sha256, SHA-256 esperado o None si ese archivo no está junto al cifrado).
    Sin «.age» al final no hay nombre que buscar: (None, None)."""
    if not ruta_age.endswith('.age'):
        return None, None
    ruta = ruta_age[:-4] + '.sha256'
    nombre = os.path.basename(ruta)
    if not os.path.isfile(ruta):
        return nombre, None
    try:
        with open(ruta, 'rb') as fh:
            primero = fh.read(4096).decode('utf-8-sig').split()[:1]
    except (OSError, UnicodeDecodeError) as exc:
        raise L.Fallo(ERROR_LEER % (ruta, type(exc).__name__)) from None
    if not primero or not HEX64.match(primero[0]):
        raise L.Fallo(HUELLA % nombre, CODIGO_HUELLA)
    return nombre, primero[0].lower()


def _colocar(tmp, salida):
    """Renombra tmp a salida sin sobrescribir: enlace duro y borrado (falla si salida ya existe); donde no hay
    enlaces duros, comprobación y rename (que en Windows tampoco sobrescribe)."""
    try:
        os.link(tmp, salida)
    except FileExistsError:
        raise L.Fallo(ERROR_EXISTE % salida) from None
    except (OSError, AttributeError, NotImplementedError):
        if os.path.lexists(salida):
            raise L.Fallo(ERROR_EXISTE % salida) from None
        os.rename(tmp, salida)
        return
    os.remove(tmp)


def descifrar(ruta_identidad, ruta_age, salida=None):
    """Descifra ruta_age con las identidades de ruta_identidad. Devuelve (salida, octetos, SHA-256, nombre del
    .sha256 comprobado o None). Fallo con texto fijo y código si algo no cuadra; entonces no queda salida."""
    if salida is None:
        if not ruta_age.endswith('.age') or not os.path.basename(ruta_age)[:-4]:
            raise L.Fallo(ERROR_SIN_SALIDA % ruta_age)
        salida = ruta_age[:-4]
    if os.path.lexists(salida):
        raise L.Fallo(ERROR_EXISTE % salida)
    secretos = L.leer_identidades(ruta_identidad)
    huella = _huella(ruta_age)
    try:
        fh = open(ruta_age, 'rb')
    except OSError as exc:
        raise L.Fallo(ERROR_LEER % (ruta_age, type(exc).__name__)) from None
    with fh:
        try:
            estrofas, encabezado, mac = leer_encabezado(fh)
        except OSError as exc:
            raise L.Fallo(ERROR_LEER % (ruta_age, type(exc).__name__)) from None
        llave = llave_de_archivo(estrofas, secretos)
        if not hmac.compare_digest(hmac.new(P.hkdf_sha256(llave, b'', b'header', 32), encabezado,
                                            hashlib.sha256).digest(), mac):
            raise _danado()
        tmp = salida + '.tmp'
        try:
            sumidero = L.crear_exclusivo(tmp)
        except FileExistsError:
            raise L.Fallo(ERROR_TMP % tmp) from None
        except OSError as exc:
            raise L.Fallo(ERROR_ESCRIBIR % (tmp, type(exc).__name__)) from None
        listo = False
        try:
            try:
                with sumidero:
                    total, sha = abrir_carga(fh, llave, sumidero)
            except OSError as exc:
                raise L.Fallo(ERROR_ESCRIBIR % (salida, type(exc).__name__)) from None
            if huella[1] is not None and not hmac.compare_digest(sha, huella[1]):
                raise L.Fallo(HUELLA % huella[0], CODIGO_HUELLA)
            try:
                _colocar(tmp, salida)
            except OSError as exc:
                raise L.Fallo(ERROR_ESCRIBIR % (salida, type(exc).__name__)) from None
            listo = True
        finally:
            if not listo:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
    return salida, total, sha, huella[0], huella[1] is not None


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) not in (2, 3):
        print(USO, file=sys.stderr)
        return CODIGO_ERROR
    try:
        salida, total, sha, huella, comprobada = descifrar(*argv)
    except L.Fallo as exc:
        print('ERROR: ' + exc.args[0], file=sys.stderr)
        return exc.codigo
    except KeyboardInterrupt:
        print('ERROR: interrumpido; no quedó archivo de salida.', file=sys.stderr)
        return CODIGO_ERROR
    except Exception as exc:   # nunca una traza: tipo y texto fijo
        print('ERROR: falla inesperada (%s); no quedó archivo de salida.' % type(exc).__name__, file=sys.stderr)
        return CODIGO_ERROR
    print(HECHO % (salida, total))
    print(HECHO_SHA % sha)
    print(HUELLA_SIN_AGE if huella is None else (HUELLA_SI if comprobada else HUELLA_NO) % huella)
    return 0


if __name__ == '__main__':
    sys.exit(main())
