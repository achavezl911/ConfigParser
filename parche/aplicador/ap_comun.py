# -*- coding: utf-8 -*-
"""Lo común del aplicador de parches (1.6.1, 161-E1; docs/ARQUITECTURA.md §19).

Huellas, listas (formato SHA256SUMS.txt, LF o CRLF), escritura atómica (temporal en la misma carpeta, fsync y
os.replace), el diario patch_history/IN_PROGRESS.json y previous_state.json. Solo biblioteca estándar: el aplicador
nunca importa motor/ ni nada de la raíz del kit (los reemplaza mientras corre), solo sus módulos hermanos por nombre.

GANCHO es para las pruebas y vale None en uso real. Una prueba pone una función (sentido, punto) que simula un corte;
punto es 'pasoN' al empezar el paso N (ya anotado en el diario), 'pasoN:<ruta>' después de cada archivo de los pasos
5, 6 y 8, o 'entre8y9'.
"""

import hashlib
import json
import os
import re
import shutil
import stat

SUMAS = 'SHA256SUMS.txt'
HISTORIAL = 'patch_history'
DIARIO = 'IN_PROGRESS.json'
PREVIO = 'previous_state.json'   # EN-P4b: antes previous_state.json
LEEME = 'PATCH_INCOMPLETE_README.txt'
NUEVO, RESPALDO, APLICADOR = 'new', 'backup', 'applier'   # EN-P4: carpetas de la carpeta del parche y del historial
APARTE, LISTAS, CARGA = 'set_aside', 'lists', 'payload'   # EN-P4b: antes aparte/, listas/ y carga/
# EN-P4: los nombres de la 1.6.0 que el check nombra con CFG-11 (las rutas viejas de motor/previa.NOMBRES_VIEJOS,
# que el aplicador no puede importar; una prueba fija que son iguales). El parche nunca los renombra (D69).
NOMBRES_160 = ('config/opciones.ini', 'config/age_destinatarios.txt', 'config/equipos_esperados.txt',
               'config/ciclo.csv', 'entrada/', 'salida/', 'output/llave_seudonimos.txt')
REGISTRO = 'log.txt'
PUNTOS = ('process.py', 'check.py', 'inventario.py',   # puntos de entrada (§3): llevan la compuerta
          'procesar.py', 'comprobar.py')   # EN-P1: los de la 1.6.0, que un parche quita o restaura
KIT = ('process.py', 'procesar.py')   # EN-P1: el kit es la carpeta con uno de estos (1.6.1+, 1.6.0) y motor/
PYTHONS = ('python', 'python38')
TMP = '.patch_tmp'
PARCHE = '%s_to_%s'   # EN-P4b: el valor «parche» del diario y del registro (antes %s_a_%s)
MAXIMO = 64 * 1024
CLAVES = ['base', 'destino', 'huella_objetivo', 'parche', 'paso', 'sentido']   # §3.4, en orden
V3 = re.compile(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z')
HEX = re.compile(r'[0-9a-fA-F]{64}\Z')
RUTA = re.compile(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\Z')   # = HUECOS['ruta'] del diagnóstico
# D69: solo si están intactos. EN-P2: también LEEME.txt y *.ejemplo.*, sus nombres en la 1.6.0
CONFIG_NUESTRO = re.compile(r'config/(?:README\.txt|[^/]+\.example\.[^/]+|LEEME\.txt|[^/]+\.ejemplo\.[^/]+)\Z')
AUSENTE = 'ausente'
BLOQUE = 1 << 20
GANCHO = None


class ErrorParche(Exception):
    """Motivo PAR-nn con su texto para la consola y el resultado que anota el registro."""

    def __init__(self, codigo, texto, resultado='sin cambios'):
        Exception.__init__(self, texto)
        self.codigo = codigo
        self.resultado = resultado


class FuenteDanada(Exception):
    """Un archivo de new/ o backup/ (o de la carga) no coincide con su huella al usarlo (EP4)."""


def gancho(sentido, punto):
    if GANCHO is not None:
        GANCHO(sentido, punto)


def J(base, rel):
    """La ruta de rel (con '/') bajo base."""
    return os.path.join(base, *rel.split('/'))


def clave(version):
    return tuple(int(x) for x in version.split('.'))


def sha256_datos(datos):
    return hashlib.sha256(datos).hexdigest()


def sha256(ruta, tomado=False):
    """SHA-256 en hexadecimal, o None si falta, es una carpeta o no se puede leer. W-08: con tomado, un archivo que
    existe y no se deja leer (PermissionError: en Windows, abierto por otro programa sin compartir) lanza el error."""
    h = hashlib.sha256()
    try:
        with open(ruta, 'rb') as fh:
            for bloque in iter(lambda: fh.read(BLOQUE), b''):
                h.update(bloque)
    except PermissionError:
        if tomado and os.path.isfile(ruta):   # en Windows, abrir una carpeta también da PermissionError
            raise
        return None
    except OSError:
        return None
    return h.hexdigest()


def nombres_160(kit):
    """EN-P4: ¿queda algún nombre de la 1.6.0 (como previa.nombres_viejos: las carpetas, solo si son carpetas)?"""
    for rel in NOMBRES_160:
        ruta = J(kit, rel.rstrip('/'))
        if os.path.isdir(ruta) if rel.endswith('/') else os.path.lexists(ruta):
            return True
    return False


def leer(ruta):
    with open(ruta, 'rb') as fh:
        return fh.read()


def parsear_lista(datos):
    """{ruta: huella} de una lista (formato SHA256SUMS.txt, LF o CRLF). ValueError si no es válida o está vacía."""
    out = {}
    for ln in datos.decode('ascii').splitlines():
        if not ln.strip():
            continue
        h, _, rel = ln.partition(' ')
        rel = rel.lstrip(' *')
        if not HEX.match(h) or not RUTA.match(rel) or rel in out or set(rel.split('/')) & {'.', '..'}:
            raise ValueError('línea no válida')
        out[rel] = h.lower()
    if not out:
        raise ValueError('lista vacía')
    return out


def producto(lista):
    """Las rutas del producto: sin Python ni config/ (la lista del disco no se cuenta)."""
    return {r: x for r, x in lista.items() if r.split('/')[0] not in PYTHONS + ('config',)}


def fsync_carpeta(carpeta):
    if os.name == 'nt':
        return
    try:
        fd = os.open(carpeta, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _con_x(modo):
    """El modo con permiso de ejecución donde hay de lectura (0o644 -> 0o755)."""
    return modo | ((modo & 0o444) >> 2)


def ejecutable(ruta):
    """EP14: deja ejecutable un .sh del producto (Linux); una falla no detiene el parche."""
    if os.name == 'nt':
        return
    try:
        modo = stat.S_IMODE(os.stat(ruta).st_mode)
        if _con_x(modo) != modo:
            os.chmod(ruta, _con_x(modo))
    except OSError:
        pass


def escribir(ruta, datos, ejecutable=False):
    """Escritura atómica: temporal en la misma carpeta, fsync y os.replace. Conserva el modo del archivo que
    reemplaza (con escritura para el dueño); un .sh (ejecutable=True) queda ejecutable, nuevo o reemplazado."""
    carpeta = os.path.dirname(ruta)
    os.makedirs(carpeta, exist_ok=True)
    tmp = ruta + TMP
    try:
        modo = stat.S_IMODE(os.stat(ruta).st_mode) | stat.S_IWUSR
        modo = _con_x(modo) if ejecutable else modo
    except OSError:
        modo = 0o755 if ejecutable else None
    with open(tmp, 'wb') as fh:
        fh.write(datos)
        fh.flush()
        os.fsync(fh.fileno())
    if modo is not None:
        os.chmod(tmp, modo)
    os.replace(tmp, ruta)
    fsync_carpeta(carpeta)


def copiar_verificado(origen, destino, esperado, ejecutable=False):
    """Copia origen en destino solo si su huella es la esperada (se verifica al leerlo); si no, FuenteDanada."""
    try:
        datos = leer(origen)
    except OSError:
        raise FuenteDanada(origen)
    if sha256_datos(datos) != esperado:
        raise FuenteDanada(origen)
    escribir(destino, datos, ejecutable)


def quitar(ruta):
    """Borra un archivo (que falte no es falla) y deja la carpeta en disco."""
    try:
        os.remove(ruta)
    except FileNotFoundError:
        return
    fsync_carpeta(os.path.dirname(ruta))


def quitar_vacias(kit, rel):
    """Después de quitar rel, borra sus carpetas que quedaron vacías (nunca la raíz del kit ni config/)."""
    partes = rel.split('/')[:-1]
    while partes and partes != ['config']:
        try:
            os.rmdir(J(kit, '/'.join(partes)))
        except OSError:
            return
        partes.pop()


def borrar_carpeta(ruta):
    shutil.rmtree(ruta, ignore_errors=True)
    if os.path.lexists(ruta):
        raise OSError('no se pudo borrar una carpeta del historial')


def huella(objetivo):
    """La huella de un objetivo {ruta: huella o None}: va al diario (huella_objetivo)."""
    datos = json.dumps({r: x or AUSENTE for r, x in objetivo.items()}, sort_keys=True, separators=(',', ':'))
    return sha256_datos(datos.encode('ascii'))


# --- diario (§3.4): un objeto JSON en UTF-8, 64 KB como máximo, con las claves de CLAVES y nada más

def leer_diario(kit):
    """None si no hay; False si es ilegible o no es válido; el diario si lo es (validado como diagnose.py)."""
    ruta = os.path.join(kit, HISTORIAL, DIARIO)
    if not os.path.lexists(ruta):
        return None
    try:
        with open(ruta, 'rb') as fh:
            datos = fh.read(MAXIMO + 1)
        d = json.loads(datos.decode('utf-8')) if len(datos) <= MAXIMO else None
    except (OSError, ValueError, RecursionError):
        return False
    ok = isinstance(d, dict) and sorted(d) == CLAVES and all(
        type(d[k]) is (int if k == 'paso' else str) for k in d) and V3.match(d['base']) and V3.match(d['destino']) \
        and d['parche'] == PARCHE % (d['base'], d['destino']) and d['sentido'] in ('aplicar', 'revertir') \
        and 1 <= d['paso'] <= 11 and HEX.match(d['huella_objetivo'])
    return d if ok else False


def escribir_diario(kit, base, destino, sentido, paso, huella_objetivo):
    d = {'parche': PARCHE % (base, destino), 'base': base, 'destino': destino, 'sentido': sentido, 'paso': paso,
         'huella_objetivo': huella_objetivo}
    escribir(os.path.join(kit, HISTORIAL, DIARIO), json.dumps(d, sort_keys=True).encode('ascii'))


def quitar_tmp_diario(kit):
    """EN-I (guion x4 de la auditoría): el temporal del diario que deja un corte entre su escritura y su reemplazo."""
    quitar(os.path.join(kit, HISTORIAL, DIARIO) + TMP)


def quitar_diario(kit):
    quitar(os.path.join(kit, HISTORIAL, DIARIO))
    quitar_tmp_diario(kit)


# --- previous_state.json: ruta y huella (o «ausente») de cada archivo que el parche toca, tal como estaban

def escribir_previo(carpeta, base, destino, archivos):
    d = {'base': base, 'destino': destino, 'archivos': {r: x or AUSENTE for r, x in sorted(archivos.items())}}
    escribir(os.path.join(carpeta, PREVIO), json.dumps(d, sort_keys=True, indent=0).encode('ascii'))


def leer_previo(carpeta, destino, bases, permitidas):
    """(base, {ruta: huella o None}); None si falta o no es válido. permitidas: las rutas que el parche puede tocar
    (un previous_state.json alterado nunca hace borrar otra cosa)."""
    try:
        with open(os.path.join(carpeta, PREVIO), 'rb') as fh:
            d = json.loads(fh.read(1 << 22).decode('ascii'))
        archivos = d['archivos']
        ok = sorted(d) == ['archivos', 'base', 'destino'] and d['destino'] == destino and d['base'] in bases and \
            isinstance(archivos, dict) and SUMAS in archivos and all(
                r in permitidas and isinstance(x, str) and (x == AUSENTE or HEX.match(x))
                for r, x in archivos.items())
    except (OSError, ValueError, RecursionError, KeyError, TypeError):
        return None
    return (d['base'], {r: (None if x == AUSENTE else x.lower()) for r, x in archivos.items()}) if ok else None


def verificar_fuente(objetivo, fuente):
    """Las rutas del objetivo cuya copia en fuente (new/ o backup/) falta o no coincide con su huella (EP4)."""
    return sorted(r for r, x in objetivo.items() if x and sha256(J(fuente, r)) != x)


def barrer_temporales(kit, rutas):
    """Quita los temporales de escritura que dejó un corte junto a las rutas del parche."""
    for rel in sorted(rutas):
        quitar(J(kit, rel) + TMP)
