# -*- coding: utf-8 -*-
"""Arma la entrega del cliente: dist/ConfigParser_v<versión>.zip y SHA256SUMS.txt (solo biblioteca estándar).

Uso, desde cualquier carpeta:  python tools/armar_entrega.py [carpeta_destino]   (sin carpeta: dist/)
Un argumento que empieza con «-» no es una carpeta: imprime el uso en stderr, código 2 y no escribe nada.

El zip contiene solo: process.py, process.cmd, process.sh (modo 755), check.py, check.cmd, check.sh
(modo 755; D44), diagnose.py, diagnose.cmd, diagnose.sh (modo 755; 1.6.1, D79), diagnose_templates.py
(161-D2), motor/*.py,
motor/netcap/**/*.py (el paquete de Netcap, recursivo), input/ (vacía), config/ (README.txt, options.ini y *.example.*), README.txt, CAPTURE_COMMANDS.txt (generado de
COMMAND_CATALOG), FIELD_GUIDE.txt (docs/GUIA_CAMPO.md), ENCRYPTION_RECORD.txt (copia exacta de
docs/CONSTANCIA_CIFRADO.txt; D48) y SHA256SUMS.txt, dentro de la carpeta ConfigParser_v<versión>/. Es reproducible:
orden fijo, fecha fija y permisos fijos, así que dos ejecuciones sobre el mismo árbol dan el mismo archivo. No
incluye pruebas, muestras, documentación de desarrollo ni __pycache__. tools/armar_kit.py reutiliza contenido(),
sumas() y escribir().
"""

import fnmatch
import hashlib
import os
import re
import sys
import zipfile

# CODIGO: el repositorio de esta herramienta (de ahí se lee el catálogo de comandos). RAIZ: el árbol que se
# empaqueta (las pruebas lo cambian por uno de juguete).
CODIGO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAIZ = CODIGO
FECHA = (2026, 12, 12, 0, 0, 0)
SUMAS = 'SHA256SUMS.txt'
COMANDOS = 'CAPTURE_COMMANDS.txt'
GUIA = ('FIELD_GUIDE.txt', 'docs/GUIA_CAMPO.md')
CONSTANCIA = ('ENCRYPTION_RECORD.txt', 'docs/CONSTANCIA_CIFRADO.txt')
USO = 'Uso: python tools/armar_entrega.py [carpeta_destino]   (sin carpeta: dist/ del repositorio)'

COMANDOS_INTRO = (   # EN-H: en inglés, como missing_commands.txt
    'Capture commands (ConfigParser %s): read-only, per platform, in the order of the product catalog.\n'
    'None of them changes the configuration or shows secrets, unless its note says so. Capture each command with the\n'
    'device prompt (device# command; on the FTD, > command), one text file per device, and save it in input\\ (the\n'
    'input folder). On switches, run terminal length 0 first and, on IOS and NX-OS, terminal width 511\n'
    '(not on ASA: there it is a configuration command). The configuration goes with the secret filter\n'
    'exactly as it is here. Each note goes on its own line, before the command: what it is for and, if it\n'
    'depends on a protocol, "if the device runs ..." (only if the device has that feature).\n'
    '%s: the configuration is requested as an export from the configuration repository\n'
    '(for example, RANCID), with the repository secret filter on, not as a command.')


def version():
    with open(os.path.join(RAIZ, 'motor', '__init__.py'), encoding='utf-8') as fh:
        return re.search(r"__version__ = '([^']+)'", fh.read()).group(1)


def archivos():
    """Rutas relativas (con '/') de lo que se copia del árbol, en orden (sin los archivos de D48)."""
    rels = ['process.py', 'process.cmd', 'process.sh', 'check.py', 'check.cmd', 'check.sh', 'README.txt',
            'diagnose.py', 'diagnose.cmd', 'diagnose.sh', 'diagnose_templates.py']
    rels += ['motor/' + f for f in os.listdir(os.path.join(RAIZ, 'motor')) if f.endswith('.py')]
    rels += _paquete('motor/netcap')
    rels += ['config/' + f for f in os.listdir(os.path.join(RAIZ, 'config'))
             if f in ('README.txt', 'options.ini') or fnmatch.fnmatch(f, '*.example.*')]
    return sorted(rels)


def _paquete(rel):
    """Los *.py de un paquete y sus subpaquetes, sin __pycache__ (vacío si la carpeta no existe)."""
    rels = []
    for raiz, dirs, nombres in os.walk(os.path.join(RAIZ, *rel.split('/'))):
        dirs[:] = sorted(d for d in dirs if d != '__pycache__')
        base = os.path.relpath(raiz, RAIZ).replace(os.sep, '/')
        rels += [base + '/' + f for f in sorted(nombres) if f.endswith('.py')]
    return rels


def _leer(rel):
    with open(os.path.join(RAIZ, *rel.split('/')), 'rb') as fh:
        return fh.read()


def comandos_captura():
    """D48: CAPTURE_COMMANDS.txt (UTF-8, LF) de COMMAND_CATALOG: por plataforma y en el orden del catálogo, cada
    comando precedido de su nota (comentario de la plataforma, como en missing_commands.txt). Las plataformas que
    comparten lista van juntas en la primera."""
    if CODIGO not in sys.path:
        sys.path.insert(0, CODIGO)
    from motor.netcap import comandos_faltantes as cf
    grupos = []   # [(plataformas, lista)]
    for plat, lista in cf.COMMAND_CATALOG.items():
        previo = next((g for g in grupos if g[1] is lista), None)
        if previo is not None:
            previo[0].append(plat)
        else:
            grupos.append(([plat], lista))
    intro = COMANDOS_INTRO % (version(), ', '.join(cf.EXPORT_ONLY_PLATFORMS))
    lineas = ['# ' + t for t in intro.split('\n')]
    for plats, lista in grupos:
        ch = cf.COMMENT_CHAR.get(plats[0], '!')
        lineas += ['', '%s ===== %s =====' % (ch, ', '.join(plats))]
        for cmd, para, proto in lista:
            nota = para + ('; if the device runs %s' % cf.PROTOCOL_LABEL.get(proto, proto) if proto else '')
            lineas += ['%s %s' % (ch, nota), cmd]
    return ('\n'.join(lineas) + '\n').encode('utf-8')


def contenido():
    """[(ruta relativa, bytes)] de la entrega sin SHA256SUMS.txt, en orden."""
    out = [(rel, _leer(rel)) for rel in archivos()]
    out.append((COMANDOS, comandos_captura()))
    out += [(nombre, _leer(origen)) for nombre, origen in (GUIA, CONSTANCIA)]
    return sorted(out)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def sumas(contenido):
    """SHA256SUMS.txt (ASCII, CRLF) de [(ruta, bytes)], en el orden dado."""
    return ''.join('%s  %s\r\n' % (sha256(d), rel) for rel, d in contenido).encode('ascii')


def _miembro(zf, nombre, data, directorio=False):
    zi = zipfile.ZipInfo(nombre, date_time=FECHA)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3   # Unix en cualquier plataforma: unzip respeta el modo (process.sh 755, D43)
    modo = 0o40755 if directorio else (0o100755 if nombre.endswith('.sh') else 0o100644)
    zi.external_attr = (modo << 16) | (0x10 if directorio else 0)
    zf.writestr(zi, data)


def escribir(zpath, base, contenido):
    """Escribe zpath (base/input/ vacía y contenido en orden, en .tmp y luego renombra) y zpath.sha256; devuelve
    el SHA-256 del zip."""
    tmp = zpath + '.tmp'
    try:
        with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED) as zf:
            _miembro(zf, base + '/input/', b'', directorio=True)
            for rel, data in sorted(contenido):
                _miembro(zf, '%s/%s' % (base, rel), data)
        os.replace(tmp, zpath)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    with open(zpath, 'rb') as fh:
        zsha = sha256(fh.read())
    with open(zpath + '.sha256', 'w', encoding='ascii', newline='\n') as fh:
        fh.write('%s  %s\n' % (zsha, os.path.basename(zpath)))
    return zsha


def armar(destino=None):
    destino = destino or os.path.join(RAIZ, 'dist')
    os.makedirs(destino, exist_ok=True)
    base = 'ConfigParser_v%s' % version()
    datos = contenido()
    sums = sumas(datos)
    datos.append((SUMAS, sums))
    zpath = os.path.join(destino, base + '.zip')
    zsha = escribir(zpath, base, datos)
    with open(os.path.join(destino, SUMAS), 'wb') as fh:
        fh.write(sums)
    return zpath, zsha, [rel for rel, _ in datos]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if any(a.startswith('-') for a in argv):
        print(USO, file=sys.stderr)
        return 2
    zpath, zsha, rels = armar(argv[0] if argv else None)
    print('Entrega: %s (%d archivos)' % (zpath, len(rels)))
    for rel in rels:
        print('  ' + rel)
    print('SHA-256: %s' % zsha)
    return 0


if __name__ == '__main__':
    sys.exit(main())
