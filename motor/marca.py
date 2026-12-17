# -*- coding: utf-8 -*-
"""Marca de corrida en curso output/IN_USE.txt (1.6.1, 161-B; docs/ARQUITECTURA.md §19).

procesar la toma (O_CREAT | O_EXCL) después de la verificación previa, que ya comprobó la escritura en output/, y
la deja abierta toda la corrida; comprobar no la toma. Se usa con «with»: al salir (código 0 a 4, excepción o
Ctrl+C) se cierra y se borra, antes de la pausa final. Contenido: versión y fecha local de inicio; nunca rutas.

Si la marca ya existe, una sonda que no la borra decide si hay otra corrida viva:
- Sin os.lockf (Windows): se renombra sobre sí misma. Un archivo abierto por otro proceso no se deja renombrar
  (error 32, PermissionError): hay otra corrida. Si se renombra, es huérfana: se borra y se toma.
- Con os.lockf (Linux): la corrida tiene os.lockf(fd, F_TLOCK, 0) sobre la marca abierta. Quien la encuentra la
  abre y prueba F_TLOCK con su propio descriptor: si está tomada, hay otra corrida; si no, la huérfana pasa a ser
  suya y se reescribe en su lugar (borrarla y crearla de nuevo dejaría una carrera con un tercero). Después del
  candado se comprueba que la ruta siga siendo ese archivo. Un sistema de archivos sin candados (otro error de
  lockf) no protege, igual que una carpeta de red (D85).
Los candados de os.lockf son por proceso: si este proceso abre y cierra la marca por otro descriptor, lo pierde.

W-06 (1.6.1): Marca.huerfana dice si se tomó una huérfana (la corrida anterior no terminó: ventana cerrada con la X o
equipo apagado, sin limpieza de emergencia); el orquestador busca entonces su export/ sin verificar (PRE-12).
"""

import datetime
import os

from . import __version__
from .previa import SIN_ESCRITURA, ErrorConfig

NOMBRE = 'IN_USE.txt'
EN_CURSO = ('Another ConfigParser run is in progress in this folder. Wait for it to finish or close its window, '
            'and run again.')
CONTENIDO = 'ConfigParser %s\r\nRun in progress since %s (local time). It is deleted when the run ends.\r\n'
INTENTOS = 3   # carreras con otra corrida que crea o suelta la marca a la vez; después, «en curso»
_CANDADO = hasattr(os, 'lockf')
_BANDERAS = os.O_RDWR | getattr(os, 'O_BINARY', 0)


class _EnCurso(Exception):
    """Otra corrida viva tiene la marca."""


class Marca(object):
    """La marca tomada por esta corrida."""

    def __init__(self, ruta, fd, huerfana=False):
        self.ruta = ruta
        self.fd = fd
        self.huerfana = huerfana   # W-06: se tomó la marca de una corrida que no terminó

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.soltar()
        return False

    def soltar(self):
        """Cierra y borra la marca (una sola vez, nunca lanza). Si no se puede borrar queda huérfana: no bloquea.
        Con candado se borra antes de cerrar (quien abrió la vieja lo nota al comparar la ruta); sin candado
        (Windows) primero se cierra, porque un archivo abierto no se puede borrar."""
        fd, self.fd = self.fd, None
        if fd is None:
            return
        if _CANDADO:
            _quitar(self.ruta)
        try:
            os.close(fd)
        except OSError:
            pass
        if not _CANDADO:
            _quitar(self.ruta)


def tomar(salida):
    """Toma output/IN_USE.txt y devuelve la Marca (para «with»). Otra corrida viva: ErrorConfig PRE-08. No se puede
    crear o escribir: PRE-02, con el texto de la escritura imposible."""
    ruta = os.path.join(salida, NOMBRE)
    try:
        fd, huerfana = _abrir(ruta)
        marca = Marca(ruta, fd, huerfana)
        try:
            ahora = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            os.ftruncate(fd, 0)   # una huérfana reusada (Linux) trae el contenido de la corrida muerta
            os.write(fd, (CONTENIDO % (__version__, ahora)).encode('ascii'))
        except BaseException:
            marca.soltar()
            raise
    except _EnCurso:
        raise ErrorConfig('PRE-08', EN_CURSO)
    except OSError as exc:
        raise ErrorConfig('PRE-02', SIN_ESCRITURA % (salida, type(exc).__name__))
    return marca


def _abrir(ruta):
    """(descriptor de la marca, ya de esta corrida; había una huérfana). _EnCurso si otra corrida viva la tiene."""
    huerfana = False
    for _ in range(INTENTOS):
        fd, vieja = _con_candado(ruta) if _CANDADO else _con_renombre(ruta)
        huerfana = huerfana or vieja
        if fd is not None:
            return fd, huerfana
    raise _EnCurso()


def _con_renombre(ruta):
    """Sin os.lockf (Windows). (descriptor o None si hay que intentar de nuevo, se borró una huérfana)."""
    try:
        return os.open(ruta, _BANDERAS | os.O_CREAT | os.O_EXCL, 0o644), False
    except FileExistsError:
        pass
    try:
        os.replace(ruta, ruta)   # sonda: no cambia nada; falla si otro proceso la tiene abierta
        os.remove(ruta)          # huérfana: se borra y se toma en el próximo intento
    except FileNotFoundError:
        return None, False
    except PermissionError:
        raise _EnCurso()
    return None, True


def _con_candado(ruta):
    """Con os.lockf (Linux). (descriptor o None si la ruta cambió entre abrir y tomar el candado, era huérfana)."""
    vieja = False
    try:
        fd = os.open(ruta, _BANDERAS | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        try:
            fd = os.open(ruta, _BANDERAS)   # sonda con el propio descriptor
        except FileNotFoundError:
            return None, False
        vieja = True
    try:
        try:
            os.lockf(fd, os.F_TLOCK, 0)
        except (PermissionError, BlockingIOError):   # EACCES o EAGAIN: otra corrida tiene el candado
            raise _EnCurso()
        except OSError:
            vieja = False   # sistema de archivos sin candados: la marca existe, pero no protege ni dice si es huérfana
        if _mismo(fd, ruta):
            return fd, vieja
    except BaseException:
        os.close(fd)
        raise
    os.close(fd)
    return None, False


def _mismo(fd, ruta):
    """La ruta sigue siendo el archivo abierto en fd."""
    try:
        a, b = os.fstat(fd), os.stat(ruta)
    except FileNotFoundError:
        return False
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _quitar(ruta):
    try:
        os.remove(ruta)
    except OSError:
        pass
