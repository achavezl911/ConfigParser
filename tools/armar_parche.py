# -*- coding: utf-8 -*-
"""Arma el parche (1.6.1, 161-F; docs/ARQUITECTURA.md §19, D67, D68, D74 y D75):
ConfigParser_patch_<base>_to_<destino>.zip y su .sha256. Solo biblioteca estándar; no descarga nada.

Uso:  python tools/armar_parche.py [--bases <carpeta>] [--python <zip>] [--python38 <zip>] [--terceros <json>]
                                   [--destino <carpeta>]

- Versiones: el destino es el __version__ de motor/__init__.py del árbol; las bases, las listas <versión>.txt de
  parche/bases/ (o de --bases). <base> es la más antigua. No arma si el destino no es mayor que cada base.
- Una sola carpeta raíz ConfigParser_patch_<base>_to_<destino>/ con APPLY_PATCH.cmd (CRLF), apply_patch.sh (LF,
  modo 755), PATCH.txt (de parche/PARCHE.plantilla.txt), applier/ (parche/aplicador/*.py y la compuerta), payload/
  (el producto destino completo, como en el kit completo: sin python/, python38/, input/, output/ ni
  SHA256SUMS.txt; con config/README.txt, options.ini y los ejemplos) y lists/ (<base>.txt de cada base y
  <destino>.txt).
- La lista destino es el SHA256SUMS.txt que tendría el kit completo destino (tools/armar_kit.py) con el mismo Python:
  las líneas del producto y de config/ se calculan del árbol (armar_entrega.contenido(), mismo formato y orden);
  las de Python (python/, python38/ y LICENSES/, que sale de los zips de Python) se toman de la base, porque el
  parche no cambia Python. Si las bases difieren en Python, no arma.
- LICENSES/ es producto para el aplicador (va en payload/): si las bases la listan, hacen falta --python y --python38
  (los zips del kit base, admitidos por terceros.json como en armar_kit.py), y sus líneas deben ser las de la base.
- D74: la huella del zip no va dentro del zip; PATCH.txt dice cómo calcularla (certutil) y viaja en el .sha256.
- Sin secretos: rechaza el árbol con config/age_recipients.txt, algo en input/ (salvo .gitkeep vacío) o en
  output/, o una llave privada (en la raíz, en config/ o en lo que se empaqueta).
- Reproducible: orden, fecha y permisos fijos (con un mismo intérprete). Todo se comprueba antes de escribir: ante
  un error, mensaje, código 1 y sin zip.
"""

import argparse
import os
import re
import sys
import zipfile

import armar_entrega as E
import armar_kit as K

V3 = re.compile(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z')
LINEA = re.compile(r'([0-9a-f]{64})  ([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)\Z')
PYTHON = ('python/', 'python38/', 'LICENSES/')   # lo que sale de los zips de Python (armar_kit)
LICENCIAS_160 = 'LICENCIAS/'   # EN-P1: el nombre de LICENSES/ en la 1.6.0 (su lista base)
NOMBRE = 'ConfigParser_patch_%s_to_%s'   # EN-P4: antes ConfigParser_parche_%s_a_%s
PLANTILLA = 'parche/PARCHE.plantilla.txt'   # EN-P4: en el zip, PATCH.txt
APLICADOR = 'applier/'   # EN-P4: parche/aplicador/ del repositorio va al zip como applier/
CARGA, LISTAS = 'payload/', 'lists/'   # EN-P4b: antes carga/ y listas/
HUECOS = ('<bases>', '<target>', '<zip>', '<folder>', '<names>')   # EN-H: en inglés, como la plantilla
INGLES = (1, 6, 1)   # EN-P4: la primera versión con los nombres de archivos y carpetas en inglés
NOMBRES_IGUALES = 'File and folder names do not change.'
NOMBRES_DESDE_160 = ('File and folder names are now in English too (for example process.cmd,\n'
                     '    check.cmd and output\\). The patch never touches config\\: until you rename\n'
                     '    what is left, check stops with CFG-11, which names each file or folder to rename.')
NOMBRES_MEZCLA = ('From 1.6.0: ' + NOMBRES_DESDE_160[0].lower() + NOMBRES_DESDE_160[1:] +
                  '\n    From 1.6.1 or later: file and folder names do not change.')
LANZADORES = (('APPLY_PATCH.cmd', b'\r\n'), ('apply_patch.sh', b'\n'))
FUERA_DE_CARGA = ('python', 'python38', 'input', 'output', E.SUMAS)
LLAVE = re.compile(rb'AGE-SECRET-KEY-1[0-9A-Z]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----')
NOMBRE_LLAVE = re.compile(r'(?i).*identidad.*|.*\.age\Z')

BASES_MAL = 'En %s solo van listas <versión>.txt; sobra «%s».'
SIN_BASES = 'No hay listas base en %s.'
LISTA_MAL = 'La lista base %s no es un SHA256SUMS.txt válido (línea %d).'
VERSION_MAL = 'La versión del árbol (%s) no es de la forma d.d.d.'
NO_MAYOR = 'El destino %s no es mayor que la base %s: no se arma.'
OTRO_PYTHON = ('Las bases difieren en Python (%s): no se arma; un cambio de Python va con un kit completo (D66).')
FALTAN_ZIPS = ('Las bases listan LICENSES/ (%s): indique --python y --python38 con los zips del kit base para '
               'llevarla en payload/.')
ZIPS_OTROS = 'Los zips de Python no son los de la base (%s): no se arma.'
SECRETO = 'El árbol tiene %s (%s): no se arma un parche con datos del cliente ni llaves.'
ARBOL_MAL = 'El árbol no trae %s.'
FUERA_MAL = 'La entrega del árbol trae %s, que no va en payload/.'
PLANTILLA_MAL = 'La plantilla %s no tiene el hueco %s.'


class ErrorParche(Exception):
    """Error de armado: mensaje fijo, código 1 y sin zip."""


def clave(version):
    return tuple(int(p) for p in version.split('.'))


def _ruta(rel):
    return os.path.join(E.RAIZ, *rel.split('/'))


def _leer(rel):
    try:
        with open(_ruta(rel), 'rb') as fh:
            return fh.read()
    except OSError:
        raise ErrorParche(ARBOL_MAL % rel)


def lineas(datos, nombre):
    """[(ruta, huella)] de un SHA256SUMS.txt (CRLF o LF), en su orden. ErrorParche si una línea no es válida o se
    repite una ruta."""
    out, vistas = [], set()
    try:
        texto = datos.decode('ascii')
    except UnicodeDecodeError:
        raise ErrorParche(LISTA_MAL % (nombre, 1))
    for n, ln in enumerate(texto.splitlines(), 1):
        m = LINEA.match(ln)
        if not m or m.group(2) in vistas or set(m.group(2).split('/')) & {'.', '..'}:
            raise ErrorParche(LISTA_MAL % (nombre, n))
        vistas.add(m.group(2))
        out.append((m.group(2), m.group(1)))
    if not out:
        raise ErrorParche(LISTA_MAL % (nombre, 1))
    return out


def leer_bases(carpeta):
    """{versión: bytes} de las listas <versión>.txt de carpeta (nada más puede haber en ella)."""
    try:
        nombres = sorted(os.listdir(carpeta))
    except OSError:
        raise ErrorParche(SIN_BASES % carpeta)
    bases = {}
    for n in nombres:
        ruta = os.path.join(carpeta, n)
        if not (n.endswith('.txt') and V3.match(n[:-4]) and os.path.isfile(ruta)):
            raise ErrorParche(BASES_MAL % (carpeta, n))
        with open(ruta, 'rb') as fh:
            bases[n[:-4]] = fh.read()
    if not bases:
        raise ErrorParche(SIN_BASES % carpeta)
    return bases


def _licencias_destino(rel):
    return 'LICENSES/' + rel[len(LICENCIAS_160):] if rel.startswith(LICENCIAS_160) else rel


def python_de_las_bases(bases):
    """{ruta: huella} de las líneas de Python (python/, python38/, LICENSES/), iguales en todas las bases. EN-P1: la
    LICENCIAS/ de la 1.6.0 se lee como LICENSES/, el nombre del destino; en el kit es otra ruta (se quita y se
    agrega)."""
    orden = sorted(bases, key=clave)
    vistas = [dict((_licencias_destino(r), h) for r, h in lineas(bases[v], v + '.txt')
                   if r.startswith(PYTHON + (LICENCIAS_160,))) for v in orden]
    if any(v != vistas[0] for v in vistas):
        raise ErrorParche(OTRO_PYTHON % ', '.join(orden))
    return vistas[0]


def licencias(python_base, python, python38, terceros):
    """[(ruta, bytes)] de LICENSES/ para payload/, de los zips de Python (armar_kit), que deben dar exactamente las
    líneas de Python de la base. Sin zips: [] si la base no lista LICENSES/."""
    if python is None and python38 is None:
        faltan = sorted(r for r in python_base if r.startswith('LICENSES/'))
        if faltan:
            raise ErrorParche(FALTAN_ZIPS % ', '.join(faltan))
        return []
    try:
        extra = K.terceros_del_kit({'python': python, 'python38': python38}, terceros)
    except K.ErrorKit as exc:
        raise ErrorParche(str(exc))
    propias = dict((r, E.sha256(d)) for r, d in extra)
    if propias != python_base:
        distintas = sorted(set(propias.items()) ^ set(python_base.items()))
        raise ErrorParche(ZIPS_OTROS % distintas[0][0])
    return [(r, d) for r, d in extra if r.startswith('LICENSES/')]


def revisar_secretos(paquete):
    """Rechaza el árbol con datos del cliente o llaves (y lo empaquetado con una llave)."""
    if os.path.exists(_ruta('config/age_recipients.txt')):
        raise ErrorParche(SECRETO % ('config/age_recipients.txt', 'destinatarios del cliente'))
    for carpeta in ('input', 'output'):
        for raiz, _, nombres in os.walk(_ruta(carpeta)):
            for n in sorted(nombres):
                ruta = os.path.join(raiz, n)
                if not (carpeta == 'input' and raiz == _ruta(carpeta) and n == '.gitkeep'
                        and os.path.getsize(ruta) == 0):
                    rel = os.path.relpath(ruta, E.RAIZ).replace(os.sep, '/')
                    raise ErrorParche(SECRETO % (rel, 'datos del cliente'))
    sueltos = []
    for carpeta in ('', 'config'):
        donde = _ruta(carpeta) if carpeta else E.RAIZ
        if os.path.isdir(donde):
            sueltos += [(carpeta + '/' if carpeta else '') + n for n in sorted(os.listdir(donde))
                        if os.path.isfile(os.path.join(donde, n))]
    for rel in sueltos:
        if NOMBRE_LLAVE.match(os.path.basename(rel)):
            raise ErrorParche(SECRETO % (rel, 'llave privada'))
        with open(_ruta(rel), 'rb') as fh:
            if LLAVE.search(fh.read()):
                raise ErrorParche(SECRETO % (rel, 'llave privada'))
    for rel, datos in paquete:
        if LLAVE.search(datos):
            raise ErrorParche(SECRETO % (rel, 'llave privada'))


def lista_destino(producto, python_base):
    """SHA256SUMS.txt del kit completo destino: como armar_kit (sorted y armar_entrega.sumas), con las huellas de
    Python de la base."""
    todas = sorted([(r, E.sha256(d)) for r, d in producto] + list(python_base.items()))
    return ''.join('%s  %s\r\n' % (h, r) for r, h in todas).encode('ascii')


def _texto(datos, fin):
    return datos.replace(b'\r\n', b'\n').replace(b'\n', fin)


def nombres(bases):
    """EN-P4: la línea de PATCH.txt sobre los nombres: desde la 1.6.0 pasan a inglés (config\\ no se toca, D69; lo
    que falte renombrar lo nombra CFG-11); entre versiones 1.6.1 o posteriores no cambian."""
    viejas = [v for v in bases if clave(v) < INGLES]
    if not viejas:
        return NOMBRES_IGUALES
    return NOMBRES_DESDE_160 if len(viejas) == len(bases) else NOMBRES_MEZCLA


def parche_txt(bases, destino, zip_nombre, carpeta):
    plantilla = _leer(PLANTILLA).decode('utf-8')
    for hueco in HUECOS:
        if hueco not in plantilla:
            raise ErrorParche(PLANTILLA_MAL % (PLANTILLA, hueco))
    texto_bases = bases[0] if len(bases) == 1 else '%s or %s' % (', '.join(bases[:-1]), bases[-1])
    for hueco, valor in zip(HUECOS, (texto_bases, destino, zip_nombre, carpeta, nombres(bases))):
        plantilla = plantilla.replace(hueco, valor)
    return _texto(plantilla.encode('utf-8'), b'\r\n')


def contenido(bases, python=None, python38=None, terceros=K.TERCEROS):
    """(nombre de la carpeta raíz, [(ruta dentro de ella, bytes)]) del parche. Todo se comprueba aquí."""
    destino = E.version()
    if not V3.match(destino):
        raise ErrorParche(VERSION_MAL % destino)
    orden = sorted(bases, key=clave)
    for v in orden:
        if clave(destino) <= clave(v):
            raise ErrorParche(NO_MAYOR % (destino, v))
    python_base = python_de_las_bases(bases)
    producto = E.contenido()
    for rel, _ in producto:
        if rel.split('/')[0] in FUERA_DE_CARGA or rel.startswith(PYTHON):
            raise ErrorParche(FUERA_MAL % rel)
    lista = lista_destino(producto, python_base)
    producto += licencias(python_base, python, python38, terceros)
    carpeta = NOMBRE % (orden[0], destino)
    datos = [(n, _texto(_leer('parche/' + n), fin)) for n, fin in LANZADORES]
    datos.append(('PATCH.txt', parche_txt(orden, destino, carpeta + '.zip', carpeta)))
    try:
        aplicador = sorted(n for n in os.listdir(_ruta('parche/aplicador')) if n.endswith('.py'))
    except OSError:
        raise ErrorParche(ARBOL_MAL % 'parche/aplicador/')
    datos += [(APLICADOR + n, _leer('parche/aplicador/' + n)) for n in aplicador]
    datos.append((APLICADOR + 'compuerta.py', _leer('parche/compuerta.py')))
    datos += [(CARGA + r, d) for r, d in producto]
    datos += [(LISTAS + '%s.txt' % v, bases[v]) for v in orden]
    datos.append((LISTAS + '%s.txt' % destino, lista))
    revisar_secretos(datos)
    return carpeta, sorted(datos)


def escribir(zpath, carpeta, datos):
    """Escribe zpath (en .tmp y luego renombra; orden, fecha y permisos fijos de armar_entrega) y zpath.sha256;
    devuelve el SHA-256 del zip."""
    tmp = zpath + '.tmp'
    try:
        with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED) as zf:
            for rel, data in datos:
                E._miembro(zf, '%s/%s' % (carpeta, rel), data)
        os.replace(tmp, zpath)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    with open(zpath, 'rb') as fh:
        zsha = E.sha256(fh.read())
    with open(zpath + '.sha256', 'w', encoding='ascii', newline='\n') as fh:
        fh.write('%s  %s\n' % (zsha, os.path.basename(zpath)))
    return zsha


def armar(bases=None, destino=None, python=None, python38=None, terceros=K.TERCEROS):
    """Arma el parche. Devuelve (ruta del zip, su SHA-256, rutas dentro de la carpeta raíz). ErrorParche sin
    escribir nada."""
    carpeta, datos = contenido(leer_bases(bases or _ruta('parche/bases')), python, python38, terceros)
    destino = destino or os.path.join(E.RAIZ, 'dist')
    os.makedirs(destino, exist_ok=True)
    zpath = os.path.join(destino, carpeta + '.zip')
    return zpath, escribir(zpath, carpeta, datos), [r for r, _ in datos]


def main(argv=None):
    p = argparse.ArgumentParser(prog='armar_parche.py', description='Arma el parche (D67, D68); no descarga nada.')
    p.add_argument('--bases', metavar='CARPETA', help='listas <versión>.txt de las bases (por omisión, '
                   'parche/bases/)')
    p.add_argument('--python', metavar='ZIP', help='Python embebible del kit base (para LICENSES/)')
    p.add_argument('--python38', metavar='ZIP', help='Python 3.8 embebible del kit base (para LICENSES/)')
    p.add_argument('--terceros', metavar='JSON', default=K.TERCEROS, help='lista de zips admitidos')
    p.add_argument('--destino', metavar='CARPETA', help='carpeta del parche (por omisión, dist/)')
    a = p.parse_args(argv)
    try:
        zpath, zsha, rels = armar(a.bases, a.destino, a.python, a.python38, a.terceros)
    except ErrorParche as exc:
        print('ERROR: %s' % exc, file=sys.stderr)
        return 1
    print('Parche: %s (%d archivos)' % (zpath, len(rels)))
    for carpeta in (APLICADOR, CARGA, LISTAS):
        print('  %s: %d archivos' % (carpeta, sum(1 for r in rels if r.startswith(carpeta))))
    print('SHA-256: %s' % zsha)
    print('La huella no va dentro del zip (D74): viaja en %s.sha256 y se dicta por teléfono.'
          % os.path.basename(zpath))
    return 0


if __name__ == '__main__':
    sys.exit(main())
