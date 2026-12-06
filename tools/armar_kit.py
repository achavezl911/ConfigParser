# -*- coding: utf-8 -*-
"""Arma el kit de campo (1.6.0, D48): ConfigParser_kit_v<versión>.zip. Solo biblioteca estándar; no descarga nada.

Uso:  python tools/armar_kit.py --python <zip> [--python38 <zip>] [--destino <carpeta>] [--terceros <json>]

El kit es la entrega (armar_entrega.contenido(): producto, COMANDOS_CAPTURA.txt, GUIA_CAMPO.txt y
CONSTANCIA_CIFRADO.txt) más python/ y python38/ (cada zip de Python embebible extraído en la carpeta que le da
tools/terceros.json), LICENCIAS/ (el LICENSE.txt de cada zip) y un único SHA256SUMS.txt de todo el kit, dentro de
ConfigParser_v<versión>/ (los lanzadores buscan python\\ y python38\\ junto a ellos). Destino por omisión: dist/.

Un zip se admite solo si su SHA-256 está en terceros.json y la carpeta que le corresponde es la de la opción
(--python → python, --python38 → python38). Se rechaza el zip con miembros de ruta absoluta, con unidad, «\\», «..»,
componentes vacíos, nombres no ASCII o repetidos, y el que no trae python.exe y LICENSE.txt en su raíz. Todo se
comprueba antes de escribir: ante un error, mensaje y código 1, sin kit. Reproducible: orden, fecha y permisos fijos
(con un mismo intérprete; la compresión puede cambiar entre versiones de Python).
"""

import argparse
import io
import json
import os
import re
import sys
import zipfile

import armar_entrega as E

TERCEROS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'terceros.json')
OPCIONES = (('python', '--python'), ('python38', '--python38'))   # carpeta en el kit, opción
CAMPOS = ('nombre', 'version', 'url', 'sha256', 'licencia', 'carpeta')
REQUERIDOS = ('python.exe', 'LICENSE.txt')
LICENCIAS = 'LICENCIAS/%s-LICENSE.txt'   # nombre del zip sin .zip

TERCEROS_MAL = '%s no es una lista válida de terceros (%s).'
HUELLA_DESCONOCIDA = ('%s: su SHA-256 (%s) no está en %s. Descargue el zip de la URL oficial que da ese archivo y '
                      'vuelva a ejecutar.')
OTRA_CARPETA = '%s es %s y va con %s, no con %s.'
MIEMBRO_MAL = '%s: el miembro «%s» tiene una ruta no admitida (absoluta, con unidad, «\\», «..» o no ASCII).'
REPETIDO = '%s: el miembro «%s» está repetido.'
FALTA = '%s no trae %s en su raíz.'
NO_ZIP = '%s no es un zip válido (%s).'


class ErrorKit(Exception):
    """Error de armado: mensaje fijo, código 1 y sin kit."""


def leer_terceros(ruta):
    """{sha256: entrada} de terceros.json; cada entrada con CAMPOS de texto no vacío, huella de 64 hexadecimales en
    minúsculas y carpeta python o python38."""
    nombre = os.path.basename(ruta)
    try:
        with open(ruta, encoding='utf-8') as fh:
            datos = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ErrorKit(TERCEROS_MAL % (nombre, type(exc).__name__))
    zips = datos.get('zips') if isinstance(datos, dict) else None
    if not isinstance(zips, list) or not zips:
        raise ErrorKit(TERCEROS_MAL % (nombre, 'sin «zips»'))
    conocidos = {}
    for z in zips:
        if not isinstance(z, dict) or not all(isinstance(z.get(c), str) and z.get(c) for c in CAMPOS):
            raise ErrorKit(TERCEROS_MAL % (nombre, 'faltan campos'))
        if not re.match(r'^[0-9a-f]{64}$', z['sha256']) or z['carpeta'] not in dict(OPCIONES):
            raise ErrorKit(TERCEROS_MAL % (nombre, 'huella o carpeta inválida'))
        conocidos[z['sha256']] = z
    return conocidos


def _ruta_mala(nombre):
    """True si el nombre de un miembro no se puede extraer tal cual dentro de su carpeta."""
    partes = nombre.rstrip('/').split('/')
    return (not nombre or nombre.startswith('/') or '\\' in nombre or ':' in nombre or '\x00' in nombre
            or any(p in ('', '.', '..') for p in partes) or not all(ord(c) < 128 for c in nombre))


def miembros(datos, etiqueta):
    """[(nombre, bytes)] de los archivos del zip (sin directorios), en el orden del zip. Rechaza rutas peligrosas,
    repetidos (sin distinguir mayúsculas) y la falta de REQUERIDOS en la raíz."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(datos))
    except (zipfile.BadZipFile, OSError) as exc:
        raise ErrorKit(NO_ZIP % (etiqueta, type(exc).__name__))
    out, vistos = [], set()
    with zf:
        for info in zf.infolist():
            if _ruta_mala(info.filename):
                raise ErrorKit(MIEMBRO_MAL % (etiqueta, info.filename))
            if info.filename.endswith('/'):
                continue
            clave = info.filename.lower()
            if clave in vistos:
                raise ErrorKit(REPETIDO % (etiqueta, info.filename))
            vistos.add(clave)
            try:
                out.append((info.filename, zf.read(info)))
            except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError) as exc:
                raise ErrorKit(NO_ZIP % (etiqueta, type(exc).__name__))
    nombres = set(n for n, _ in out)
    for req in REQUERIDOS:
        if req not in nombres:
            raise ErrorKit(FALTA % (etiqueta, req))
    return out


def terceros_del_kit(rutas, terceros):
    """rutas: {carpeta: ruta del zip o None}. Devuelve [(ruta en el kit, bytes)] de python/, python38/ y
    LICENCIAS/. Todo se comprueba aquí, antes de escribir nada."""
    conocidos = leer_terceros(terceros)
    out = []
    for carpeta, opcion in OPCIONES:
        ruta = rutas.get(carpeta)
        if ruta is None:
            continue
        etiqueta = os.path.basename(ruta)
        try:
            with open(ruta, 'rb') as fh:
                datos = fh.read()
        except OSError as exc:
            raise ErrorKit(NO_ZIP % (etiqueta, type(exc).__name__))
        huella = E.sha256(datos)
        z = conocidos.get(huella)
        if z is None:
            raise ErrorKit(HUELLA_DESCONOCIDA % (etiqueta, huella, os.path.basename(terceros)))
        if z['carpeta'] != carpeta:
            raise ErrorKit(OTRA_CARPETA % (etiqueta, z['nombre'], dict(OPCIONES)[z['carpeta']], opcion))
        lista = miembros(datos, etiqueta)
        out += [('%s/%s' % (carpeta, n), d) for n, d in lista]
        base = z['nombre'][:-4] if z['nombre'].lower().endswith('.zip') else z['nombre']
        out.append((LICENCIAS % base, dict(lista)['LICENSE.txt']))
    return out


def armar(python, python38=None, destino=None, terceros=TERCEROS):
    """Arma el kit. Devuelve (ruta del zip, su SHA-256, rutas del kit). ErrorKit sin escribir nada."""
    extra = terceros_del_kit({'python': python, 'python38': python38}, terceros)
    datos = sorted(E.contenido() + extra)   # extra solo va en python/, python38/ y LICENCIAS/: sin choques
    datos.append((E.SUMAS, E.sumas(datos)))
    destino = destino or os.path.join(E.RAIZ, 'dist')
    os.makedirs(destino, exist_ok=True)
    ver = E.version()
    zpath = os.path.join(destino, 'ConfigParser_kit_v%s.zip' % ver)
    zsha = E.escribir(zpath, 'ConfigParser_v%s' % ver, datos)
    return zpath, zsha, [r for r, _ in datos]


def main(argv=None):
    p = argparse.ArgumentParser(prog='armar_kit.py', description='Arma el kit de campo (D48); no descarga nada.')
    p.add_argument('--python', required=True, metavar='ZIP', help='Python embebible para python/')
    p.add_argument('--python38', metavar='ZIP', help='Python 3.8 embebible para python38/')
    p.add_argument('--destino', metavar='CARPETA', help='carpeta del kit (por omisión, dist/)')
    p.add_argument('--terceros', metavar='JSON', default=TERCEROS, help='lista de zips admitidos')
    a = p.parse_args(argv)
    try:
        zpath, zsha, rels = armar(a.python, a.python38, a.destino, a.terceros)
    except ErrorKit as exc:
        print('ERROR: %s' % exc, file=sys.stderr)
        return 1
    print('Kit: %s (%d archivos)' % (zpath, len(rels)))
    for carpeta in ('python/', 'python38/', 'LICENCIAS/'):
        print('  %s: %d archivos' % (carpeta, sum(1 for r in rels if r.startswith(carpeta))))
    print('SHA-256: %s' % zsha)
    return 0


if __name__ == '__main__':
    sys.exit(main())
