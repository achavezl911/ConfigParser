# -*- coding: utf-8 -*-
"""Arma la entrega del cliente: dist/ConfigParser_v<versión>.zip y SHA256SUMS.txt (solo biblioteca estándar).

Uso, desde cualquier carpeta:  python tools/armar_entrega.py

El zip contiene solo: procesar.py, procesar.cmd, procesar.sh (modo 755), comprobar.py, comprobar.cmd, comprobar.sh
(modo 755; D44), motor/*.py, motor/netcap/**/*.py (el paquete de Netcap, recursivo), entrada/
(vacía), config/ (LEEME.txt, opciones.ini y *.ejemplo.*), LEEME.txt y SHA256SUMS.txt, dentro de la carpeta
ConfigParser_v<versión>/. Es reproducible: orden fijo, fecha fija
y permisos fijos, así que dos ejecuciones sobre el mismo árbol dan el mismo archivo. No incluye pruebas, muestras,
documentación de desarrollo ni __pycache__.
"""

import fnmatch
import hashlib
import os
import re
import sys
import zipfile

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FECHA = (2026, 12, 3, 0, 0, 0)


def version():
    with open(os.path.join(RAIZ, 'motor', '__init__.py'), encoding='utf-8') as fh:
        return re.search(r"__version__ = '([^']+)'", fh.read()).group(1)


def archivos():
    """Rutas relativas (con '/') de lo que se entrega, en orden."""
    rels = ['procesar.py', 'procesar.cmd', 'procesar.sh', 'comprobar.py', 'comprobar.cmd', 'comprobar.sh', 'LEEME.txt']
    rels += ['motor/' + f for f in os.listdir(os.path.join(RAIZ, 'motor')) if f.endswith('.py')]
    rels += _paquete('motor/netcap')
    rels += ['config/' + f for f in os.listdir(os.path.join(RAIZ, 'config'))
             if f in ('LEEME.txt', 'opciones.ini') or fnmatch.fnmatch(f, '*.ejemplo.*')]
    return sorted(rels)


def _paquete(rel):
    """Los *.py de un paquete y sus subpaquetes, sin __pycache__ (vacío si la carpeta no existe)."""
    rels = []
    for raiz, dirs, nombres in os.walk(os.path.join(RAIZ, *rel.split('/'))):
        dirs[:] = sorted(d for d in dirs if d != '__pycache__')
        base = os.path.relpath(raiz, RAIZ).replace(os.sep, '/')
        rels += [base + '/' + f for f in sorted(nombres) if f.endswith('.py')]
    return rels


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _miembro(zf, nombre, data, directorio=False):
    zi = zipfile.ZipInfo(nombre, date_time=FECHA)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3   # Unix en cualquier plataforma: unzip respeta el modo (procesar.sh 755, D43)
    modo = 0o40755 if directorio else (0o100755 if nombre.endswith('.sh') else 0o100644)
    zi.external_attr = (modo << 16) | (0x10 if directorio else 0)
    zf.writestr(zi, data)


def armar(destino=None):
    ver = version()
    destino = destino or os.path.join(RAIZ, 'dist')
    os.makedirs(destino, exist_ok=True)
    base = 'ConfigParser_v%s' % ver
    contenido = []
    for rel in archivos():
        with open(os.path.join(RAIZ, *rel.split('/')), 'rb') as fh:
            contenido.append((rel, fh.read()))
    sums = ''.join('%s  %s\r\n' % (sha256(d), rel) for rel, d in contenido).encode('ascii')
    contenido.append(('SHA256SUMS.txt', sums))
    zpath = os.path.join(destino, base + '.zip')
    with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED) as zf:
        _miembro(zf, base + '/entrada/', b'', directorio=True)
        for rel, data in sorted(contenido):
            _miembro(zf, '%s/%s' % (base, rel), data)
    with open(os.path.join(destino, 'SHA256SUMS.txt'), 'wb') as fh:
        fh.write(sums)
    with open(zpath, 'rb') as fh:
        zsha = sha256(fh.read())
    with open(zpath + '.sha256', 'w', encoding='ascii', newline='\n') as fh:
        fh.write('%s  %s\n' % (zsha, os.path.basename(zpath)))
    return zpath, zsha, [rel for rel, _ in contenido]


def main():
    zpath, zsha, rels = armar(sys.argv[1] if len(sys.argv) > 1 else None)
    print('Entrega: %s (%d archivos)' % (zpath, len(rels)))
    for rel in rels:
        print('  ' + rel)
    print('SHA-256: %s' % zsha)
    return 0


if __name__ == '__main__':
    sys.exit(main())
