# -*- coding: utf-8 -*-
"""Exporter, zip, preparación de la carpeta de salida y filas externas"""

import collections
import csv
import io
import os
import re
import shutil
import zipfile

from ..constantes import WRITE_FATAL_TEXT, FatalError
from ..util import _cell, _is_link_or_junction, fs_path, safe_name
from ..consolidacion import _one_line


# 1.6.0 (D40): salidas derivadas (una por archivo de entrada, equipo o política). Las de los manejadores externos
# (p. ej. acp/) se agregan en Exporter.external_dirs. Todas las demás son comunes.
DERIVED_DIRS = ('raw_sanitized', 'configs_sanitized', 'devices')
MAX_DERIVED_FAILURES = 20

# 1.8.0 (D-153): el paquete se escribe con este nombre y solo al final, comprobado, toma el suyo
ZIP_TMP = '.tmp'
ZIP_BAD = 5   # errno (EIO) de un paquete que no se lee igual que se escribió

# 1.8.0 (D-150): lo que una hoja de cálculo toma por fórmula, salvo que sea un número. Los apóstrofos del principio
# cuentan para que csv_restore devuelva siempre el texto original.
_CSV_FORMULA_RE = re.compile(r"'*(?![+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z)[=+\-@]")


def is_disk_full(exc):
    """Disco lleno: errno 28 (ENOSPC); en Windows winerror 39 (ERROR_HANDLE_DISK_FULL) o 112 (ERROR_DISK_FULL)."""
    return exc.errno == 28 or getattr(exc, 'winerror', None) in (39, 112)


def write_fatal(exc):
    """FatalError de texto fijo con el tipo y el errno; nunca str(exc), que puede citar una ruta de la entrada."""
    return FatalError(WRITE_FATAL_TEXT % (type(exc).__name__, exc.errno if exc.errno is not None else '-'))


def csv_protect(cell):
    """1.8.0 (D-150): la celda con un apóstrofo delante si una hoja de cálculo la tomaría por fórmula."""
    return "'" + cell if _CSV_FORMULA_RE.match(cell) else cell


def csv_restore(cell):
    """Inversa de csv_protect. Una celda de un paquete anterior a la 1.8.0, sin apóstrofo, queda igual."""
    return cell[1:] if cell[:1] == "'" and _CSV_FORMULA_RE.match(cell) else cell


class SafeNames(object):
    """1.8.0 (D-151, D-152): nombres de los archivos y carpetas de export/ que salen de la captura (equipo, archivo de
    entrada). Pasan por el mismo tapado de secretos y el mismo seudónimo que el contenido, en ese orden, y dentro de
    una carpeta no se repiten: el segundo lleva _2. Todo nombre que venga de la captura se pide aquí."""

    def __init__(self, pseudo=None, scrub=None):
        self.pseudo = pseudo
        self.scrub = scrub
        self._used = {}    # carpeta -> claves tomadas

    def clean(self, original):
        """Nombre seguro de original, sin secretos conocidos y, con seudónimos, sin IPv4. Puede repetirse."""
        name = original
        if self.scrub is not None:
            name = self.scrub(name, False)
        if self.pseudo is not None:
            name = self.pseudo.name(name)
        return self.path(safe_name(name))

    def path(self, rel):
        """rel como lo citan el contenido y el índice del paquete, que pasan por el seudónimo: un número agregado al
        nombre (sw_1_2_3 y la línea 40) puede formar una dirección. Se usa en toda ruta que se arma con piezas."""
        return rel if self.pseudo is None else self.pseudo.apply(rel)

    def unique(self, folder, original, keep_ext=False):
        """clean(original), o con _2, _3... si ya se dio ese nombre en folder; con keep_ext, antes de la extensión."""
        used = self._used.setdefault(folder, set())
        name, n = self.clean(original), 1
        base, ext = os.path.splitext(name) if keep_ext else (name, '')
        while name.lower().rstrip('.') in used:   # Windows no distingue mayúsculas ni el punto final
            n += 1
            name = self.path('%s_%d%s' % (base, n, ext))
        used.add(name.lower().rstrip('.'))
        return name

    def assign(self, folder, originals):
        """{original: nombre único en folder}. Se reparten en orden alfabético: el de llegada no cambia nada."""
        return collections.OrderedDict((o, self.unique(folder, o)) for o in sorted(set(originals)))


class Exporter(object):
    """Escribe solo dentro de --output; aplica la seudonimización a todo lo que va a export/."""

    def __init__(self, outdir, pseudo, scrub=None):
        self.outdir = outdir
        self.export_dir = os.path.join(outdir, 'export')
        self.local_dir = os.path.join(outdir, 'local_only')
        self.pseudo = pseudo
        self.scrub = scrub   # callable(texto, xml) -> texto con los valores secretos conocidos redactados
        self.names = SafeNames(pseudo, scrub)   # 1.8.0 (D-151, D-152)
        self.written = []
        self.external_dirs = set()   # 1.6.0 (D40): carpetas de los manejadores externos (derivadas)
        self.not_written = []        # 1.6.0 (D40): [{'path', 'type', 'errno', 'source'}]

    def is_derived(self, rel):
        """1.6.0 (D40): único lugar de la clasificación derivada / común, por la ruta relativa dentro de export/."""
        top = rel.split('/', 1)[0] if '/' in rel else ''
        return top in DERIVED_DIRS or top in self.external_dirs

    def _guarded(self, base, rel, write, source=None, partial=True):
        """Llama a write(ruta). Con OSError borra el parcial (salvo partial=False: agregado a un archivo previo); una
        derivada se registra y devuelve False; una común, el disco lleno o más de MAX_DERIVED_FAILURES derivadas son
        fatales (texto fijo)."""
        path = os.path.join(base, *rel.split('/'))
        try:
            os.makedirs(fs_path(os.path.dirname(path)), exist_ok=True)
            write(fs_path(path))
            return True
        except OSError as exc:
            try:
                if partial and os.path.isfile(fs_path(path)):
                    os.remove(fs_path(path))
            except OSError:
                pass
            if base != self.export_dir or not self.is_derived(rel) or is_disk_full(exc):
                raise write_fatal(exc) from None
            self.not_written.append({'path': rel, 'type': type(exc).__name__, 'errno': exc.errno,
                                     'source': source})
            if len(self.not_written) > MAX_DERIVED_FAILURES:
                raise write_fatal(exc) from None
            return False

    def _write(self, base, rel, data, source=None):
        def write(path):
            with open(path, 'wb') as fh:
                fh.write(data)
        return self._guarded(base, rel, write, source)

    def text(self, rel, text, source=None):
        """source: archivo de entrada del que sale (si es uno solo), para el aviso de files.csv (D40)."""
        if self.scrub is not None:
            text = self.scrub(text, rel.endswith(('.html', '.xml')))
        if self.pseudo is not None:
            text = self.pseudo.apply(text)
        if not self._write(self.export_dir, rel, text.encode('utf-8'), source):
            return False
        self.written.append(rel)
        return True

    def csv(self, rel, columns, rows):
        """CSV UTF-8 con BOM, escrito por tramos de filas (sin armar el archivo completo en memoria). Cada celda pasa
        por csv_protect; quien lea estas tablas de vuelta usa read_back."""
        def write(path):
            with open(path, 'w', encoding='utf-8-sig', newline='') as fh:
                buf = io.StringIO()
                w = csv.writer(buf, lineterminator='\r\n')
                w.writerow(columns)
                n = 0
                for r in rows:
                    w.writerow([csv_protect(_one_line(_cell(r.get(c)))) for c in columns])
                    n += 1
                    if n >= 2000:
                        fh.write(self._csv_chunk(buf.getvalue()))
                        buf.seek(0)
                        buf.truncate()
                        n = 0
                fh.write(self._csv_chunk(buf.getvalue()))
        if self._guarded(self.export_dir, rel, write):
            self.written.append(rel)

    @staticmethod
    def read_back(tables):
        """1.8.0 (D-150): deja las tablas {tabla: filas} leídas de los CSV de un paquete con las celdas como eran antes de
        csv_protect. Devuelve el mismo objeto: comparacion mira si es un PreviousPackage."""
        for name, rows in list(tables.items()):
            tables[name] = [dict((k, csv_restore(v) if isinstance(v, str) else v) for k, v in row.items()) for row in rows]
        return tables

    def _csv_chunk(self, text):
        if self.scrub is not None:
            text = self.scrub(text, False)
        if self.pseudo is not None:
            text = self.pseudo.apply(text)
        return text

    def binary(self, rel, data, source=None):
        """Archivo binario ya armado (el .xlsx aplica la seudonimización celda por celda)."""
        if data is None:
            return False
        if not self._write(self.export_dir, rel, data, source):
            return False
        self.written.append(rel)
        return True

    def local(self, rel, text, csv_bom=False):
        if self.scrub is not None and rel.endswith('.log'):
            text = self.scrub(text, False)
        data = (('\ufeff' if csv_bom else '') + text).encode('utf-8')
        self._write(self.local_dir, rel, data)

    def append_local(self, rel, text):
        """1.6.0 (D40): agrega texto a un archivo de local_only/ (común: una falla es fatal; no se borra)."""
        def write(path):
            with open(path, 'ab') as fh:
                fh.write(text.encode('utf-8'))
        self._guarded(self.local_dir, rel, write, partial=False)


def write_zip(src_dir, zip_path):
    """ZIP determinista: orden fijo y fecha fija.

    1.8.0 (D-153): se escribe en zip_path + ZIP_TMP, se cierra, se vuelve a abrir para comprobarlo y solo entonces toma
    su nombre: si el proceso muere a la mitad, no hay un zip_path que parezca entero. Ante un error o una interrupción,
    el temporal se borra."""
    tmp = fs_path(zip_path + ZIP_TMP)
    try:
        _write_zip(src_dir, tmp)
        os.replace(tmp, fs_path(zip_path))
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass   # no se llegó a crear, o está tomado: con este nombre no pasa por el paquete
        raise


def _write_zip(src_dir, tmp):
    """Escribe el ZIP en tmp, lo lleva al disco y comprueba que se lee entero."""
    entries = []
    for root, _dirs, files in os.walk(fs_path(src_dir)):
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, fs_path(src_dir)).replace(os.sep, '/')
            entries.append((rel, full))
    entries.sort()
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED) as zf:
        for rel, full in entries:
            zi = zipfile.ZipInfo('export/' + rel, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            with open(fs_path(full), 'rb') as fh:
                zf.writestr(zi, fh.read())
    with open(tmp, 'r+b') as fh:   # el nombre definitivo no puede llegar al disco antes que el contenido
        os.fsync(fh.fileno())
    try:
        with zipfile.ZipFile(tmp) as zf:
            whole = zf.testzip() is None and zf.namelist() == ['export/' + rel for rel, _full in entries]
    except OSError:
        raise
    except Exception:   # BadZipFile, zlib.error...: el disco no devolvió lo que se escribió
        whole = False
    if not whole:
        raise OSError(ZIP_BAD, 'zip')


def prepare_output(outdir, overwrite):
    """Valida --output: si existe y no está vacío exige --overwrite; solo borra artefactos propios."""
    if os.path.exists(fs_path(outdir)):
        if not os.path.isdir(fs_path(outdir)):
            raise FatalError('--output exists and is not a folder.')
        if os.listdir(fs_path(outdir)):
            if not overwrite:
                raise FatalError('The --output folder exists and is not empty; use --overwrite to replace '
                                 'export/, local_only/ and export.zip.')
            for name in ('export', 'local_only'):
                p = os.path.join(outdir, name)
                if _is_link_or_junction(p):
                    raise FatalError('--output has a link or junction at %s/; use another output folder.' % name)
                if os.path.isdir(fs_path(p)):
                    shutil.rmtree(fs_path(p))
            for name in ('export.zip', 'export.zip.sha256', 'export.zip' + ZIP_TMP):
                p = os.path.join(outdir, name)
                if os.path.isfile(fs_path(p)):
                    os.remove(fs_path(p))
    else:
        try:
            os.makedirs(fs_path(outdir))
        except OSError:
            raise FatalError('Could not create the --output folder (permissions or invalid path).')
    try:
        os.makedirs(fs_path(os.path.join(outdir, 'local_only')), exist_ok=True)
        os.makedirs(fs_path(os.path.join(outdir, 'export')), exist_ok=True)
    except OSError:
        raise FatalError('Cannot write to --output (permissions).')


def external_rows(run):
    """Filas para los reportes: [(encabezados, [valores])] por tipo de manejador, con el archivo de salida."""
    out = collections.OrderedDict()
    for e in run.external:
        pairs = [('File', e['info'].name)] + list(e['handler'].describir(e['carga'])) + \
            [('Output', ', '.join(e['outputs']))]
        if 'evaluacion' in e:   # 1.4.0: política evaluada, reemplazada (D12), CLI (D13) o ERROR
            pairs.append(('Evaluation', e['evaluacion']))
        out.setdefault(e['info'].kind, []).append(pairs)
    return out
