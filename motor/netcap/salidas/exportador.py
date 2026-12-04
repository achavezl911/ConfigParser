# -*- coding: utf-8 -*-
"""Exporter, zip, preparación de la carpeta de salida y filas externas"""

import collections
import csv
import io
import os
import shutil
import zipfile

from ..constantes import FatalError
from ..util import _cell, _is_link_or_junction, fs_path
from ..consolidacion import _one_line


class Exporter(object):
    """Escribe solo dentro de --output; aplica la seudonimización a todo lo que va a export/."""

    def __init__(self, outdir, pseudo, scrub=None):
        self.outdir = outdir
        self.export_dir = os.path.join(outdir, 'export')
        self.local_dir = os.path.join(outdir, 'local_only')
        self.pseudo = pseudo
        self.scrub = scrub   # callable(texto, xml) -> texto con los valores secretos conocidos redactados
        self.written = []

    def _write(self, base, rel, data):
        path = os.path.join(base, *rel.split('/'))
        os.makedirs(fs_path(os.path.dirname(path)), exist_ok=True)
        with open(fs_path(path), 'wb') as fh:
            fh.write(data)
        return path

    def text(self, rel, text):
        if self.scrub is not None:
            text = self.scrub(text, rel.endswith(('.html', '.xml')))
        if self.pseudo is not None:
            text = self.pseudo.apply(text)
        self._write(self.export_dir, rel, text.encode('utf-8'))
        self.written.append(rel)

    def csv(self, rel, columns, rows):
        """CSV UTF-8 con BOM, escrito por tramos de filas (sin armar el archivo completo en memoria)."""
        path = os.path.join(self.export_dir, *rel.split('/'))
        os.makedirs(fs_path(os.path.dirname(path)), exist_ok=True)
        with open(fs_path(path), 'w', encoding='utf-8-sig', newline='') as fh:
            buf = io.StringIO()
            w = csv.writer(buf, lineterminator='\r\n')
            w.writerow(columns)
            n = 0
            for r in rows:
                w.writerow([_one_line(_cell(r.get(c))) for c in columns])
                n += 1
                if n >= 2000:
                    fh.write(self._csv_chunk(buf.getvalue()))
                    buf.seek(0)
                    buf.truncate()
                    n = 0
            fh.write(self._csv_chunk(buf.getvalue()))
        self.written.append(rel)

    def _csv_chunk(self, text):
        if self.scrub is not None:
            text = self.scrub(text, False)
        if self.pseudo is not None:
            text = self.pseudo.apply(text)
        return text

    def binary(self, rel, data):
        """Archivo binario ya armado (el .xlsx aplica la seudonimización celda por celda)."""
        if data is None:
            return
        self._write(self.export_dir, rel, data)
        self.written.append(rel)

    def local(self, rel, text, csv_bom=False):
        if self.scrub is not None and rel.endswith('.log'):
            text = self.scrub(text, False)
        data = (('\ufeff' if csv_bom else '') + text).encode('utf-8')
        self._write(self.local_dir, rel, data)


def write_zip(src_dir, zip_path):
    """ZIP determinista: orden fijo y fecha fija."""
    entries = []
    for root, _dirs, files in os.walk(fs_path(src_dir)):
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, fs_path(src_dir)).replace(os.sep, '/')
            entries.append((rel, full))
    entries.sort()
    with zipfile.ZipFile(fs_path(zip_path), 'w', zipfile.ZIP_DEFLATED) as zf:
        for rel, full in entries:
            zi = zipfile.ZipInfo('export/' + rel, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            with open(fs_path(full), 'rb') as fh:
                zf.writestr(zi, fh.read())


def prepare_output(outdir, overwrite):
    """Valida --output: si existe y no está vacío exige --overwrite; solo borra artefactos propios."""
    if os.path.exists(fs_path(outdir)):
        if not os.path.isdir(fs_path(outdir)):
            raise FatalError('--output existe y no es un directorio.')
        if os.listdir(fs_path(outdir)):
            if not overwrite:
                raise FatalError('El directorio --output existe y no está vacío; use --overwrite para reemplazar '
                                 'export/, local_only/ y export.zip.')
            for name in ('export', 'local_only'):
                p = os.path.join(outdir, name)
                if _is_link_or_junction(p):
                    raise FatalError('--output contiene un enlace o unión en %s/; use otra carpeta de salida.' % name)
                if os.path.isdir(fs_path(p)):
                    shutil.rmtree(fs_path(p))
            for name in ('export.zip', 'export.zip.sha256'):
                p = os.path.join(outdir, name)
                if os.path.isfile(fs_path(p)):
                    os.remove(fs_path(p))
    else:
        try:
            os.makedirs(fs_path(outdir))
        except OSError:
            raise FatalError('No se pudo crear el directorio --output (permisos o ruta inválida).')
    try:
        os.makedirs(fs_path(os.path.join(outdir, 'local_only')), exist_ok=True)
        os.makedirs(fs_path(os.path.join(outdir, 'export')), exist_ok=True)
    except OSError:
        raise FatalError('No se puede escribir en --output (permisos).')


def external_rows(run):
    """Filas para los reportes: [(encabezados, [valores])] por tipo de manejador, con el archivo de salida."""
    out = collections.OrderedDict()
    for e in run.external:
        pairs = [('Archivo', e['info'].name)] + list(e['handler'].describir(e['carga'])) + \
            [('Salida', ', '.join(e['outputs']))]
        if 'evaluacion' in e:   # 1.4.0: política evaluada, reemplazada (D12), CLI (D13) o ERROR
            pairs.append(('Evaluación', e['evaluacion']))
        out.setdefault(e['info'].kind, []).append(pairs)
    return out
