# -*- coding: utf-8 -*-
"""Guardas del paso 1 del aplicador de parches (1.6.1, 161-E2; docs/ARQUITECTURA.md §19, D68 a D70).

- Rutas (EP13): la carpeta del kit en una ruta de red (\\\\servidor\\recurso, también por realpath, que resuelve una
  unidad asignada) se rechaza (PAR-23). En Windows, una carpeta del kit larga usa el prefijo \\\\?\\ (sin el límite de
  260 caracteres); espacios, acentos, paréntesis y & no necesitan nada (las rutas nunca pasan por un intérprete).
- Versión más nueva (EP16, EP17): la declarada en motor/__init__.py (__version__), leída como texto, sin importar
  motor/. Solo es una guarda: la versión se reconoce por huella (§3.1).
- Archivos a tocar (EP8, D70): cada uno se renombra sobre sí mismo y se abre en r+b, sin cambiarlo, y su carpeta
  admite escritura. Uno de solo lectura o abierto por otro proceso: PAR-19, sin cambios.
- Corrida en curso (EP9, §3.2): la sonda de la 1.6.1 sobre salida/EN_USO.txt (sin crearla, escribirla ni borrarla)
  y, si la versión instalada no toma la marca (1.6.0), la heurística de la carpeta de corrida más reciente. Nunca
  escribe en salida/ (D69).
- Confirmación escrita (REPARAR y corrida en curso; EN-D: se escribe REPAIR o CONTINUE):
  la pide ctx.preguntar (la consola; inyectable en las pruebas) y
  queda en el registro («confirmación escrita»).

Gancho de pruebas: punto 'sonda:<ruta>' antes de sondear cada archivo (una prueba simula «abierto por otro proceso»
con PermissionError).
"""

import os
import re
import sys

import ap_codigos as C
from ap_comun import HISTORIAL, PUNTOS, SUMAS, V3, ErrorParche, J, clave, gancho, sha256

VERSION = re.compile(rb"^__version__ = '([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})'\s*$", re.M)
LOCAL_EXTENDIDA = re.compile(r'\\\\\?\\[A-Za-z]:')   # \\?\C:\... es local; \\?\UNC\... es de red
MARCA = 'salida/EN_USO.txt'
TOMA_MARCA = 'motor/marca.py'   # las versiones con este módulo toman la marca (1.6.1 en adelante)
NO_CORRIDA = ('comprobacion_', 'diagnostico_', '_acumulado')
CONSOLA = ('local_only', 'consola.txt')
CANDADO = hasattr(os, 'lockf')
LARGA = 150   # Windows: lo que el parche agrega bajo la carpeta del kit suma hasta ~110 caracteres


# --- rutas

def _real(ruta):
    try:
        return os.path.realpath(ruta)
    except (OSError, ValueError):
        return ruta


def es_red(ruta):
    """True si la ruta, o su realpath, es de red: \\\\servidor\\recurso, //servidor/recurso o \\\\?\\UNC\\..."""
    for r in (ruta, _real(ruta)):
        r = r.replace('/', '\\')
        if r.startswith('\\\\') and not LOCAL_EXTENDIDA.match(r):
            return True
    return False


def extendida(ruta, nt=os.name == 'nt'):
    """En Windows, una ruta absoluta larga con el prefijo \\\\?\\ (los demás sistemas no lo necesitan)."""
    if nt and len(ruta) > LARGA and not ruta.startswith('\\\\'):
        return '\\\\?\\' + ruta
    return ruta


# --- versión declarada (EP16, EP17)

def version_declarada(kit):
    """La __version__ de motor/__init__.py como texto, o None si falta o no se lee."""
    try:
        with open(J(kit, 'motor/__init__.py'), 'rb') as fh:
            m = VERSION.search(fh.read(1 << 18))
    except OSError:
        return None
    return m.group(1).decode('ascii') if m else None


def ultimo_parche(kit, declarada, destino):
    """La carpeta del último parche en historial_parches/ (la de la versión declarada o la más nueva que destino)."""
    hist = os.path.join(kit, HISTORIAL)
    try:
        nombres = [n for n in os.listdir(hist) if V3.match(n) and clave(n) > clave(destino)
                   and os.path.isfile(os.path.join(hist, n, 'REVERTIR.cmd'))]
    except OSError:
        return None
    if declarada in nombres:
        return declarada
    return max(nombres, key=clave) if nombres else None


def mas_nueva(ctx):
    """PAR-18 sin cambios si la versión declarada es más nueva que la destino; REVERTIR señala el del último
    parche."""
    v = version_declarada(ctx.kit)
    if not v or clave(v) <= clave(ctx.destino):
        return
    if ctx.accion == 'aplicar':
        que = C.YA_NO_APLICA
    else:
        ultimo = ultimo_parche(ctx.kit, v, ctx.destino)
        que = C.ULTIMO % ultimo if ultimo else C.ULTIMO_SIN_CARPETA
    raise ErrorParche('PAR-18', C.TEXTOS['PAR-18'] % (v, ctx.destino, que))


# --- archivos a tocar (EP8, D70)

def _sondear(ruta):
    os.replace(ruta, ruta)   # no cambia nada; falla si otro proceso lo tiene abierto (Windows, error 32)
    with open(ruta, 'r+b'):  # falla si es de solo lectura
        pass


def bloqueos(ctx, sentido, objetivo, resultado='sin cambios', puntos=True):
    """Lo que el parche va a cambiar hacia objetivo se deja renombrar y abrir en r+b, y su carpeta (la más cercana
    que exista) admite escritura. puntos: los puntos de entrada cuentan aunque coincidan (el paso 5 les pone la
    compuerta). PAR-19 con la ruta nuestra; con un diario, la compuerta sigue y se indica CONTINUAR."""
    fin = C.SIN_CAMBIOS if resultado == 'sin cambios' else C.SEGUIR % ctx.destino
    carpetas = set()
    for r, x in sorted(objetivo.items()):
        ruta = J(ctx.kit, r)
        existe = os.path.isfile(ruta)
        if not ((puntos and existe and (r in PUNTOS or r == SUMAS)) or sha256(ruta) != x):
            continue
        if existe:
            try:
                gancho(sentido, 'sonda:' + r)
                _sondear(ruta)
            except OSError as exc:
                raise ErrorParche('PAR-19', C.TEXTOS['PAR-19'] % (r, type(exc).__name__) + fin, resultado)
        d = os.path.dirname(ruta)
        while len(d) > len(ctx.kit) and not os.path.isdir(d):
            d = os.path.dirname(d)
        if len(d) > len(ctx.kit):
            carpetas.add(d)
    if os.name != 'nt':   # en Windows el atributo de solo lectura de una carpeta no impide escribir en ella
        for d in sorted(carpetas):
            if not os.access(d, os.W_OK | os.X_OK):
                rel = os.path.relpath(d, ctx.kit).replace(os.sep, '/') + '/'
                raise ErrorParche('PAR-19', C.TEXTOS['PAR-19'] % (rel, 'PermissionError') + fin, resultado)


# --- corrida en curso (EP9, §3.2)

def sonda(kit):
    """True: una corrida viva tiene salida/EN_USO.txt; False: no hay marca o es huérfana; None: no se puede saber.
    No crea, no escribe ni borra la marca."""
    ruta = J(kit, MARCA)
    if not os.path.isfile(ruta):
        return False
    if not CANDADO:   # Windows: renombre sobre sí misma; abierta por la corrida, error 32 (PermissionError)
        try:
            os.replace(ruta, ruta)
        except FileNotFoundError:
            return False
        except PermissionError:
            return True
        except OSError:
            return None
        return False
    try:
        fd = os.open(ruta, os.O_RDONLY)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    try:
        os.lockf(fd, os.F_TEST, 0)   # prueba el candado de la corrida sin tomarlo
    except (PermissionError, BlockingIOError):
        return True
    except OSError:
        return None   # sistema de archivos sin candados
    finally:
        os.close(fd)
    return False


def _cambio(ruta):
    try:
        return os.path.getmtime(ruta)
    except OSError:
        return 0


def corrida_sin_terminar(kit):
    """Heurística de la 1.6.0 (sin marca): la carpeta de corrida más reciente (por nombre, AAAAMMDD_HHMMSS, y por
    fecha de cambio) no tiene local_only/consola.txt. Excluye comprobacion_*, diagnostico_*, _acumulado*,
    inventario_vigente y los archivos sueltos. Solo lee."""
    salida = J(kit, 'salida')
    try:
        nombres = os.listdir(salida)
    except OSError:
        return False
    carpetas = [n for n in nombres if not n.startswith(NO_CORRIDA) and n != 'inventario_vigente'
                and os.path.isdir(os.path.join(salida, n))]
    if not carpetas:
        return False
    recientes = {max(carpetas), max(carpetas, key=lambda n: (_cambio(os.path.join(salida, n)), n))}
    return any(not os.path.isfile(os.path.join(salida, n, *CONSOLA)) for n in recientes)


def corrida(ctx, version, resultado='sin cambios'):
    """PAR-21 con una corrida viva. Confirmación escrita (PAR-22 si no se da) si la marca no se puede probar o si la
    versión instalada no toma la marca y su corrida más reciente no terminó (version None: solo la sonda)."""
    viva = sonda(ctx.kit)
    if viva:
        raise ErrorParche('PAR-21', C.TEXTOS['PAR-21'], resultado)
    texto = C.CORRIDA_SIN_CANDADO if viva is None else None
    if texto is None and version and TOMA_MARCA not in ctx.listas[version][1] and corrida_sin_terminar(ctx.kit):
        texto = C.CORRIDA_160
    if texto and not confirmar(ctx, 'corrida en curso', texto, C.PALABRA_SEGUIR):
        raise ErrorParche('PAR-22', C.TEXTOS['PAR-22'], resultado)


# --- confirmación escrita

def preguntar_consola(texto):
    """La respuesta escrita en la consola; None sin consola (nunca se confirma sola) o con Ctrl+C. W-18: si la pregunta
    quedó sin respuesta (fin de entrada; en Windows, NUL cuenta como consola), un salto de línea antes de lo que
    sigue."""
    try:
        if sys.stdin is None or not sys.stdin.isatty():
            return None
        return input(texto)
    except (EOFError, KeyboardInterrupt):
        _salto()
        return None
    except (OSError, ValueError, UnicodeError):
        return None


def _salto():
    try:
        print('', flush=True)
    except (OSError, ValueError):
        pass


def confirmar(ctx, pregunta, texto, palabra):
    """True solo si el cliente escribe palabra (sin importar mayúsculas ni espacios alrededor)."""
    ctx.decir(texto)
    respuesta = ctx.preguntar(C.ESCRIBA % palabra)
    ok = isinstance(respuesta, str) and respuesta.strip().upper() == palabra
    ctx.registro.confirmacion(pregunta, 'aceptada' if ok else 'rechazada')
    return ok
