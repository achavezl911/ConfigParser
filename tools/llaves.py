# -*- coding: utf-8 -*-
"""Llaves age X25519 para la oficina (1.6.0, D45): generar un par y ver la llave pública de una identidad.

Uso:
  python tools/llaves.py generar <archivo>   crea la identidad (llave privada) en <archivo> e imprime solo su
                                              llave pública (age1…), la que se entrega
  python tools/llaves.py publica <archivo>   imprime la llave pública de cada identidad de <archivo>

No va en la entrega ni en el kit: corre en el equipo del dueño de la llave, nunca en el equipo donde se procesa.
Usa las primitivas del producto (motor/cifrado_primitivas.py). El archivo de identidad es como el de age-keygen:
«# created:», «# public key:» y la línea AGE-SECRET-KEY-1…; se crea con permisos 600 donde el sistema lo permite,
nunca se sobrescribe ni se crea dentro de la carpeta de ConfigParser. Ningún mensaje imprime ni cita la llave privada. Códigos: 0 bien, 1 error (texto fijo).
Procedimiento completo: docs/CIFRADO.md.
"""

import datetime
import os
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
if RAIZ not in sys.path:   # con -I o con el Python portátil (._pth) no se agrega la carpeta del guion
    sys.path.insert(0, RAIZ)

from motor import cifrado_primitivas as P  # noqa: E402

PREFIJO_IDENTIDAD = 'age-secret-key-'
PREFIJO_PUBLICA = 'age'

USO = ('Uso: python tools/llaves.py generar <archivo>   (crea la llave privada e imprime la pública)\n'
       '     python tools/llaves.py publica <archivo>   (imprime la llave pública de una identidad)')
ERROR_EXISTE = 'ya existe %s; no se sobrescribe. Elija otro nombre de archivo.'
ERROR_CREAR = 'no se pudo crear %s (%s). Revise la carpeta y los permisos.'
ERROR_LEER = 'no se pudo leer la identidad %s (%s). Debe ser el archivo de texto de la llave privada.'
ERROR_LINEA = ('la línea %d de %s no es una identidad age X25519 (AGE-SECRET-KEY-1…). Genere la llave con «python '
               'tools/llaves.py generar <archivo>» o «age-keygen -pq=false».')
ERROR_EN_RAIZ = ('No cree la llave privada dentro de la carpeta de ConfigParser: use una carpeta suya, fuera de ella '
                 'y fuera de carpetas sincronizadas (por ejemplo %USERPROFILE%\\llaves_configparser\\).')
ERROR_ES_PUBLICA = ('la línea %d de %s es una llave pública (age1…), no la privada. Indique el archivo de la llave '
                    'privada.')
ERROR_SIN_IDENTIDAD = '%s no tiene ninguna identidad (AGE-SECRET-KEY-1…). Indique el archivo de la llave privada.'


class Fallo(Exception):
    """Error para el operador. args[0]: texto fijo (solo nombres de archivo y números); codigo: el de salida."""

    def __init__(self, texto, codigo=1):
        super().__init__(texto)
        self.codigo = codigo


def publica(secreto):
    """Llave pública age1… del secreto (32 octetos)."""
    return P.bech32_codificar(PREFIJO_PUBLICA, P.x25519(secreto, P.X25519_BASE))


def identidad(secreto):
    """Identidad AGE-SECRET-KEY-1… del secreto (32 octetos), en mayúsculas como age-keygen."""
    return P.bech32_codificar(PREFIJO_IDENTIDAD, secreto).upper()


def leer_identidades(ruta):
    """Secretos X25519 (32 octetos cada uno) de un archivo de identidad, en orden.

    UTF-8 con o sin BOM; se ignoran las líneas vacías y las que empiezan con «#»; se quitan los espacios de los
    extremos (también el \\r de un archivo con CRLF). Cualquier otra línea que no sea AGE-SECRET-KEY-1… es error."""
    try:
        with open(ruta, 'rb') as fh:
            lineas = fh.read().decode('utf-8-sig').splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise Fallo(ERROR_LEER % (ruta, type(exc).__name__)) from None
    secretos = []
    for numero, linea in enumerate(lineas, 1):
        linea = linea.strip()
        if not linea or linea.startswith('#'):
            continue
        if linea.startswith('age1'):
            raise Fallo(ERROR_ES_PUBLICA % (numero, ruta))
        try:
            prefijo, secreto = P.bech32_decodificar(linea)
        except ValueError:
            prefijo, secreto = None, b''
        if prefijo != PREFIJO_IDENTIDAD or len(secreto) != 32:
            raise Fallo(ERROR_LINEA % (numero, ruta))
        secretos.append(secreto)
    if not secretos:
        raise Fallo(ERROR_SIN_IDENTIDAD % ruta)
    return secretos


def _creado():
    """Fecha y hora local con zona, como «# created:» de age-keygen (RFC 3339, sin fracciones de segundo)."""
    texto = datetime.datetime.now().astimezone().replace(microsecond=0).isoformat()
    return texto[:-6] + 'Z' if texto.endswith('+00:00') else texto


def crear_exclusivo(ruta):
    """Crea ruta y la abre para escribir en binario: O_EXCL (FileExistsError si ya existe, también si es un enlace
    roto) y permisos 600 donde el sistema lo permite. Si no se puede abrir el archivo creado, lo cierra y lo borra."""
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
    try:
        return os.fdopen(fd, 'wb')
    except BaseException:
        os.close(fd)
        try:
            os.remove(ruta)
        except OSError:
            pass
        raise


def dentro_de_raiz(ruta):
    """True si la carpeta de ruta (una relativa, desde el directorio actual) es RAIZ o queda dentro de ella, comparando
    las rutas reales (enlaces resueltos; sin distinguir mayúsculas donde el sistema no las distingue)."""
    carpeta = os.path.normcase(os.path.realpath(os.path.dirname(ruta) or os.curdir))
    raiz = os.path.normcase(os.path.realpath(RAIZ))
    try:
        return os.path.commonpath([carpeta, raiz]) == raiz
    except ValueError:   # en Windows, otra unidad
        return False


def generar(ruta, aleatorio=os.urandom):
    """Crea la identidad en ruta (nunca sobrescribe ni la crea dentro de RAIZ; permisos 600 donde el sistema lo
    permite) y devuelve su llave pública. Si la escritura falla a medias, borra el archivo que creó."""
    if dentro_de_raiz(ruta):
        raise Fallo(ERROR_EN_RAIZ)
    secreto = aleatorio(32)
    if not isinstance(secreto, bytes) or len(secreto) != 32:
        raise Fallo(ERROR_CREAR % (ruta, 'azar'))
    destinatario = publica(secreto)
    texto = '# created: %s\n# public key: %s\n%s\n' % (_creado(), destinatario, identidad(secreto))
    try:
        fh = crear_exclusivo(ruta)
    except FileExistsError:
        raise Fallo(ERROR_EXISTE % ruta) from None
    except OSError as exc:
        raise Fallo(ERROR_CREAR % (ruta, type(exc).__name__)) from None
    try:
        with fh:
            fh.write(texto.encode('ascii'))
    except BaseException as exc:
        try:
            os.remove(ruta)
        except OSError:
            pass
        if isinstance(exc, OSError):
            raise Fallo(ERROR_CREAR % (ruta, type(exc).__name__)) from None
        raise
    return destinatario


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or argv[0] not in ('generar', 'publica'):
        print(USO, file=sys.stderr)
        return 1
    try:
        if argv[0] == 'generar':
            print(generar(argv[1]))
        else:
            for secreto in leer_identidades(argv[1]):
                print(publica(secreto))
    except Fallo as exc:
        print('ERROR: ' + exc.args[0], file=sys.stderr)
        return exc.codigo
    except KeyboardInterrupt:
        print('ERROR: interrumpido.', file=sys.stderr)
        return 1
    except Exception as exc:   # nunca una traza: podría citar una línea del archivo de identidad
        print('ERROR: falla inesperada (%s).' % type(exc).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
