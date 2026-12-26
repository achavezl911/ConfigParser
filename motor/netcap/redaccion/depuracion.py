# -*- coding: utf-8 -*-
"""Búsqueda de secretos en las salidas y depuración de textos (scrubber)"""

import codecs
import html
import html.parser
import io
import json
import os
import re
import zipfile
import xml.parsers.expat

from ..constantes import SECRET_SCAN_PATTERNS
from ..util import fs_path
from .contexto import palabra_comun as _weak_secret_shape   # no se depura en las salidas; fuera de su posición se informa


def scan_secrets(paths_root):
    """Busca patrones de secreto de alta confianza en todos los archivos escritos. Devuelve [(archivo, patrón)]."""
    hits = []
    count = 0
    for root, _dirs, files in os.walk(fs_path(paths_root)):
        for f in sorted(files):
            full = os.path.join(root, f)
            if f.endswith('.zip'):
                continue
            count += 1
            with open(fs_path(full), 'rb') as fh:
                text = fh.read().decode('utf-8', 'replace')
            for name, rx in SECRET_SCAN_PATTERNS:
                if rx.search(text):
                    rel = os.path.relpath(full.replace('\\\\?\\', ''), paths_root.replace('\\\\?\\', ''))
                    hits.append((rel.replace(os.sep, '/'), name))
    return hits, count


def _is_boundary_char(c):
    """Carácter que continúa un valor (mismo criterio que SECRET_BOUNDARY): letra, dígito, _ . -"""
    return c.isalnum() and c.isascii() or c in '_.-'


SECRET_SCAN_ANY = re.compile('|'.join('(?:%s)' % rx.pattern for _n, rx in SECRET_SCAN_PATTERNS))
SECRET_MIN_LEN = 4
SECRET_BOUNDARY = r'A-Za-z0-9_.\-'


def _secret_variants(v):
    """Formas en que un valor puede aparecer escrito: tal cual y con escape XML/HTML, CSV, JSON o Markdown."""
    out = set([v, html.escape(v, quote=True), html.escape(v, quote=False), v.replace('"', '""'),
               json.dumps(v)[1:-1], v.replace('|', '\\|'),
               v.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')
               .replace("'", '&apos;')])
    return [x for x in out if x]


def _iter_output_texts(root):
    """(ruta_relativa, texto) de cada archivo escrito; los .zip y .xlsx se descomprimen en memoria."""
    for base, _dirs, files in os.walk(fs_path(root)):
        for f in sorted(files):
            full = os.path.join(base, f)
            rel = os.path.relpath(full, fs_path(root)).replace(os.sep, '/')
            with open(fs_path(full), 'rb') as fh:
                data = fh.read()
            if f.lower().endswith(('.zip', '.xlsx')) and data[:4] == b'PK\x03\x04':
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as zf:
                        for member in zf.namelist():
                            yield '%s!%s' % (rel, member), zf.read(member).decode('utf-8', 'replace')
                except zipfile.BadZipfile:
                    yield rel, data.decode('utf-8', 'replace')
                continue
            yield rel, data.decode('utf-8', 'replace')


SCAN_READ_BYTES = 4 * 1024 * 1024


def _line_chunks(reader):
    """Texto en bloques de líneas completas (un valor secreto nunca cruza un salto de línea): (texto, línea_base)."""
    dec = codecs.getincrementaldecoder('utf-8')('replace')
    carry = ''
    base = 1
    while True:
        b = reader.read(SCAN_READ_BYTES)
        final = not b
        buf = carry + dec.decode(b, final=final)
        if final:
            if buf:
                yield buf, base
            return
        nl = buf.rfind('\n')
        if nl == -1:
            if len(buf) < 2 * SCAN_READ_BYTES:
                carry = buf
                continue
            # Sin saltos de línea (XML en una línea): se corta después de un '>' o de un espacio, donde no
            # puede haber un valor (dentro de XML, '>' va escapado).
            nl = max(buf.rfind('>'), buf.rfind(' '))
            if nl <= 0:
                nl = len(buf) - 1
        out, carry = buf[:nl + 1], buf[nl + 1:]
        yield out, base
        base += out.count('\n')


def _iter_output_chunks(root):
    """(ruta_relativa, bloque, línea_base) de todo lo escrito; .zip y .xlsx se leen miembro por miembro."""
    for base, _dirs, files in os.walk(fs_path(root)):
        for f in sorted(files):
            full = os.path.join(base, f)
            rel = os.path.relpath(full, fs_path(root)).replace(os.sep, '/')
            with open(fs_path(full), 'rb') as fh:
                head = fh.read(4)
                fh.seek(0)
                if f.lower().endswith(('.zip', '.xlsx')) and head == b'PK\x03\x04':
                    try:
                        with zipfile.ZipFile(fh) as zf:
                            for member in zf.namelist():
                                with zf.open(member) as mh:
                                    for chunk, lb in _line_chunks(mh):
                                        yield '%s!%s' % (rel, member), chunk, lb
                        continue
                    except zipfile.BadZipfile:
                        fh.seek(0)
                for chunk, lb in _line_chunks(fh):
                    yield rel, chunk, lb


_TOKEN_RE = re.compile(r'[A-Za-z0-9_.\-]+')


_ALNUM_RE = re.compile(r'[A-Za-z0-9]+')
SECRET_SUBSTRING_LEN = 8   # 1.4.0: un valor con forma de secreto de esta longitud o más se busca como subcadena pura


def _is_ascii_alnum(c):
    return c.isalnum() and c.isascii()


def _trie_pattern(words):
    """Expresión regular en forma de árbol de prefijos para cadenas de la misma longitud: cada intento de
    coincidencia recorre a lo sumo esa longitud, así que la búsqueda es lineal en el texto."""
    root = {}
    for w in words:
        node = root
        for ch in w:
            node = node.setdefault(ch, {})

    def emit(node):
        if not node:
            return ''
        alts = [re.escape(ch) + emit(node[ch]) for ch in sorted(node)]
        return alts[0] if len(alts) == 1 else '(?:%s)' % '|'.join(alts)
    return emit(root)


class SecretMatcher(object):
    """Busca un conjunto de valores (y sus formas con escape) en un texto, en tiempo lineal.

    Desde la 1.4.0 hay tres criterios de frontera según el valor:
      - forma de palabra común, número o dirección (_weak_secret_shape): el de siempre; la aparición cuenta si
        no la continúa un carácter de valor (SECRET_BOUNDARY: letra, dígito, _ . -). Índice: tramo más largo de
        caracteres de valor, que en el texto es una palabra completa;
      - forma de secreto de menos de SECRET_SUBSTRING_LEN caracteres: cuenta si el carácter anterior y el
        siguiente no son alfanuméricos ASCII ('.', '-', '_', comillas o paréntesis ya no la impiden). Índice:
        tramo alfanumérico más largo, que en el texto también es una palabra alfanumérica completa;
      - forma de secreto de SECRET_SUBSTRING_LEN caracteres o más: cuenta cualquier aparición (subcadena pura).
        Índice: sus primeros SECRET_SUBSTRING_LEN caracteres, buscados con un árbol de prefijos.
    En los tres casos se verifica la forma completa solo donde coincide el índice.
    """

    def __init__(self, values):
        self.anchor = {}      # criterio de siempre: tramo -> [(forma, desplazamiento, valor)]
        self.plain = []       # formas sin ningún carácter de valor (solo símbolos): búsqueda literal
        self.anchor_an = {}   # secreto corto: tramo alfanumérico -> [(forma, desplazamiento, valor)]
        self.plain_an = []    # secreto corto sin alfanuméricos: búsqueda literal
        self.grams = {}       # secreto largo: primeros caracteres -> [(forma, valor)]
        for v in values:
            weak = _weak_secret_shape(v)
            long_ = not weak and len(v) >= SECRET_SUBSTRING_LEN
            for var in _secret_variants(v):
                if long_:
                    lst = self.grams.setdefault(var[:SECRET_SUBSTRING_LEN], [])
                    if (var, v) not in lst:
                        lst.append((var, v))
                    continue
                anchor, plain = (self.anchor, self.plain) if weak else (self.anchor_an, self.plain_an)
                runs = [(m.start(), m.group(0)) for m in (_TOKEN_RE if weak else _ALNUM_RE).finditer(var)]
                if not runs:
                    if (var, v) not in plain:
                        plain.append((var, v))
                    continue
                off, tok = max(runs, key=lambda x: (len(x[1]), -x[0]))
                lst = anchor.setdefault(tok, [])
                if (var, off, v) not in lst:
                    lst.append((var, off, v))
        self.keys = frozenset(self.anchor)
        self.keys_an = frozenset(self.anchor_an)
        self.gram_rx = re.compile(_trie_pattern(self.grams)) if self.grams else None

    def __bool__(self):
        return bool(self.keys or self.plain or self.keys_an or self.plain_an or self.grams)

    __nonzero__ = __bool__

    @staticmethod
    def _by_anchor(text, keys, anchor, token_re, cls, is_cont, out):
        for tok in keys.intersection(token_re.findall(text)):
            lst = anchor[tok]
            for m in re.finditer(r'(?<![%s])%s(?![%s])' % (cls, re.escape(tok), cls), text):
                for var, off, v in lst:
                    s = m.start() - off
                    if s < 0 or not text.startswith(var, s):
                        continue
                    e = s + len(var)
                    if (s > 0 and is_cont(text[s - 1])) or (e < len(text) and is_cont(text[e])):
                        continue
                    out.append((s, e, v))

    @staticmethod
    def _literal(text, plain, is_cont, out):
        for var, v in plain:
            pos = text.find(var)
            while pos != -1:
                e = pos + len(var)
                if (pos == 0 or not is_cont(text[pos - 1])) and (e >= len(text) or not is_cont(text[e])):
                    out.append((pos, e, v))
                pos = text.find(var, pos + 1)

    def find(self, text):
        """[(inicio, fin, valor)] de cada aparición según el criterio de frontera de su valor."""
        out = []
        if self.keys:
            self._by_anchor(text, self.keys, self.anchor, _TOKEN_RE, SECRET_BOUNDARY, _is_boundary_char, out)
        self._literal(text, self.plain, _is_boundary_char, out)
        if self.keys_an:
            self._by_anchor(text, self.keys_an, self.anchor_an, _ALNUM_RE, 'A-Za-z0-9', _is_ascii_alnum, out)
        self._literal(text, self.plain_an, _is_ascii_alnum, out)
        if self.gram_rx is not None:
            m = self.gram_rx.search(text)
            while m:
                s = m.start()
                for var, v in self.grams[m.group(0)]:
                    if text.startswith(var, s):
                        out.append((s, s + len(var), v))
                m = self.gram_rx.search(text, s + 1)
        return out

    def replace(self, text, marker_for):
        """Reemplaza cada aparición por marker_for(valor). Devuelve (texto, reemplazos)."""
        found = self.find(text)
        if not found:
            return text, 0
        found.sort(key=lambda x: (x[0], -(x[1] - x[0])))
        out = []
        last = 0
        n = 0
        for s, e, v in found:
            if s < last:   # 1.4.0: apariciones solapadas: se redacta también la parte que sobresale
                last = max(last, e)
                continue
            out.append(text[last:s])
            out.append(marker_for(v))
            last = e
            n += 1
        out.append(text[last:])
        return ''.join(out), n


def build_scrubber(run):
    """Valores redactados con forma de secreto: si aparecen en otra parte de una salida (reúso en una forma que
    ninguna regla cubre, filtro '| include <valor>', descripción) también se redactan ahí. También los candidatos de
    run.candidates_hidden."""
    vals = [v for v in run.secret_values if len(v) >= SECRET_MIN_LEN and not _weak_secret_shape(v)]
    vals += [v for v in run.candidates_hidden if v not in run.secret_values]
    run.scrubber = SecretMatcher(vals) if vals else None
    run.scrubbed = 0
    run.candidates_used = set()


def scrub_text(run, text, xml=False):
    m = getattr(run, 'scrubber', None)
    if not m or not text:
        return text
    sv = run.secret_values

    def marker(v):
        if v not in sv:
            run.candidates_used.add(v)
        t = '<REDACTED:%s>' % (sv[v]['type'] if v in sv else 'candidate')
        return t.replace('<', '&lt;').replace('>', '&gt;') if xml else t
    out, n = m.replace(text, marker)
    run.scrubbed += n
    return out
