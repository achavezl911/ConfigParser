# -*- coding: utf-8 -*-
"""Marca de corrida en curso salida/EN_USO.txt (1.6.1, 161-B; DISENO_PARCHES_161.md §3.2).

procesar la toma (O_CREAT | O_EXCL) después de la verificación previa, que ya comprobó la escritura en salida/, y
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
"""

import datetime
import os

from . import __version__
from .previa import SIN_ESCRITURA, ErrorConfig

NOMBRE = 'EN_USO.txt'
EN_CURSO = ('Hay otra corrida de ConfigParser en curso en esta carpeta. Espere a que termine o cierre su ventana y '
            'vuelva a ejecutar')
CONTENIDO = 'ConfigParser %s\r\nCorrida en curso desde %s (hora local). Se borra sola al terminar.\r\n'
INTENTOS = 3   # carreras con otra corrida que crea o suelta la marca a la vez; después, «en curso»
_CANDADO = hasattr(os, 'lockf')
_BANDERAS = os.O_RDWR | getattr(os, 'O_BINARY', 0)


class _EnCurso(Exception):
    """Otra corrida viva tiene la marca."""


class Marca(object):
    """La marca tomada por esta corrida."""

    def __init__(self, ruta, fd):
        self.ruta = ruta
        self.fd = fd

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
    """Toma salida/EN_USO.txt y devuelve la Marca (para «with»). Otra corrida viva: ErrorConfig PRE-08. No se puede
    crear o escribir: PRE-02, con el texto de la escritura imposible."""
    ruta = os.path.join(salida, NOMBRE)
    try:
        fd = _abrir(ruta)
        marca = Marca(ruta, fd)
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
    """El descriptor de la marca, ya de esta corrida. _EnCurso si otra corrida viva la tiene."""
    for _ in range(INTENTOS):
        fd = _con_candado(ruta) if _CANDADO else _con_renombre(ruta)
        if fd is not None:
            return fd
    raise _EnCurso()


def _con_renombre(ruta):
    """Sin os.lockf (Windows). None si hay que intentar de nuevo (la marca desapareció o se borró una huérfana)."""
    try:
        return os.open(ruta, _BANDERAS | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        pass
    try:
        os.replace(ruta, ruta)   # sonda: no cambia nada; falla si otro proceso la tiene abierta
        os.remove(ruta)          # huérfana: se borra y se toma en el próximo intento
    except FileNotFoundError:
        pass
    except PermissionError:
        raise _EnCurso()
    return None


def _con_candado(ruta):
    """Con os.lockf (Linux). None si la ruta cambió entre abrir y tomar el candado."""
    try:
        fd = os.open(ruta, _BANDERAS | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        try:
            fd = os.open(ruta, _BANDERAS)   # sonda con el propio descriptor
        except FileNotFoundError:
            return None
    try:
        try:
            os.lockf(fd, os.F_TLOCK, 0)
        except (PermissionError, BlockingIOError):   # EACCES o EAGAIN: otra corrida tiene el candado
            raise _EnCurso()
        except OSError:
            pass   # sistema de archivos sin candados: la marca existe, pero no protege
        if _mismo(fd, ruta):
            return fd
    except BaseException:
        os.close(fd)
        raise
    os.close(fd)
    return None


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
