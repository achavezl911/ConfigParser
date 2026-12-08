# -*- coding: utf-8 -*-
"""Aviso de carpeta sincronizada o de red (1.6.1, 161-B; DISENO_DIAGNOSTICO_161.md D85).

Heurística sobre la raíz del kit (la ruta tal cual y os.path.realpath):
- OneDrive: la raíz está bajo el valor de OneDrive, OneDriveCommercial u OneDriveConsumer, tal cual o con
  os.path.realpath (161-D2: la forma larga de un valor 8.3), con os.path.normcase (sin distinguir mayúsculas en
  Windows);
- un componente de la ruta contiene OneDrive, Google Drive, GoogleDrive, My Drive, Mi unidad, Dropbox, iCloudDrive o
  iCloud Drive (sin distinguir mayúsculas);
- red: la ruta empieza con \\\\ (también \\\\?\\UNC\\), o así la devuelve os.path.realpath (unidad de red asignada).
El aviso es una línea de texto fijo que nombra el servicio, nunca la ruta, y no cambia el código de salida. En red
la marca de corrida en curso puede no proteger (algunos recursos compartidos no respetan el candado).
"""

import os

AVISO = ('Aviso [PRE-09]: la carpeta de ConfigParser está en %s. Se recomienda moverla a un disco local que no se '
         'sincronice; esta corrida sigue igual.')   # 161-C: código de motivo
VARIABLES = ('OneDrive', 'OneDriveCommercial', 'OneDriveConsumer')
COMPONENTES = (('onedrive', 'OneDrive'), ('google drive', 'Google Drive'), ('googledrive', 'Google Drive'),
               ('my drive', 'Google Drive'), ('mi unidad', 'Google Drive'), ('dropbox', 'Dropbox'),
               ('iclouddrive', 'iCloud'), ('icloud drive', 'iCloud'))
RED = 'una carpeta de red'


def aviso(raiz, entorno=None):
    """La línea de aviso, o None si la carpeta no parece sincronizada ni de red."""
    nombre = servicio(raiz, entorno)
    return None if nombre is None else AVISO % nombre


def servicio(raiz, entorno=None):
    """El servicio (OneDrive, Google Drive, Dropbox, iCloud o una carpeta de red), o None. entorno: os.environ."""
    entorno = os.environ if entorno is None else entorno
    rutas = [os.path.abspath(raiz)]
    try:
        rutas.append(os.path.realpath(raiz))
    except (OSError, ValueError):
        pass
    for variable in VARIABLES:
        valor = (entorno.get(variable) or '').strip()
        if valor and any(_dentro(ruta, base) for ruta in rutas for base in (valor, _real(valor))):
            return 'OneDrive'
    for ruta in rutas:
        for componente in ruta.replace('\\', '/').split('/'):
            componente = componente.lower()
            for clave, nombre in COMPONENTES:
                if clave in componente:
                    return nombre
    if any(_red(ruta) for ruta in rutas):
        return RED
    return None


def _real(ruta):
    """os.path.realpath o la ruta tal cual. 161-D2: en Windows da la forma larga de una ruta 8.3
    (USUARI~1), que es como puede venir la variable OneDrive."""
    try:
        return os.path.realpath(ruta)
    except (OSError, ValueError):
        return ruta


def _dentro(ruta, base):
    """ruta es base o está debajo (componente a componente)."""
    try:
        base = os.path.join(os.path.normcase(os.path.abspath(base)), '')
    except (OSError, ValueError):
        return False
    return os.path.join(os.path.normcase(ruta), '').startswith(base)


def _red(ruta):
    """\\\\servidor\\recurso, \\\\?\\UNC\\… o \\\\.\\UNC\\…; \\\\?\\C:\\… es local."""
    if ruta[:4] in ('\\\\?\\', '\\\\.\\'):
        return ruta[4:8].upper() == 'UNC\\'
    return ruta.startswith('\\\\')
