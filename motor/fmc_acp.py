#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fmc_acp_pdf_a_excel.py
======================

Convierte el "Access Control Policy Report" en PDF que exporta Cisco
Firepower Management Center (FMC) en un libro de Excel (.xlsx) con:

  * Resumen ............. datos de la política, conteos y resultado de la validación
  * Reglas ACP .......... una fila por regla, una columna por campo
  * Reglas (detalle) .... una fila por cada valor de cada campo (ideal para filtrar)
  * Objetos ............. todos los "Referenced Objects" (Network, Port, URL,
                          grupos, Variable Sets, Syslog, Security Intelligence...)
                          con su uso en reglas y en grupos
  * Miembros de grupos .. una fila por miembro, con su valor resuelto
  * Variable Sets ....... una fila por variable
  * Configuración ....... información de la política, dispositivos, Security
                          Intelligence, acción por defecto, ajustes avanzados, logging
  * Validación .......... controles de integridad de la extracción

No necesita Internet ni librerías externas: solo Python 3.6 o superior
(biblioteca estándar). Pensado para auditorías en equipos sin herramientas de IA.

USO
---
  Doble clic (o sin argumentos): abre un diálogo para elegir uno o varios PDF.

  Línea de comandos:
      python fmc_acp_pdf_a_excel.py reporte.pdf
      python fmc_acp_pdf_a_excel.py reporte1.pdf reporte2.pdf -o C:\\salida
      python fmc_acp_pdf_a_excel.py C:\\carpeta_con_pdfs
      python fmc_acp_pdf_a_excel.py reporte.pdf --sobrescribir

  Por cada PDF se genera un .xlsx con el mismo nombre (en la misma carpeta del
  PDF o en la indicada con -o). Si el .xlsx ya existe NO se sobrescribe (se
  agrega fecha y hora al nombre), salvo que se use --sobrescribir.

COMPARAR DOS REPORTES (p. ej. la auditoría anterior contra la actual)
  python fmc_acp_pdf_a_excel.py --comparar anterior.pdf nuevo.pdf

  Genera "Comparacion_<anterior>__vs__<nuevo>.xlsx" con: reglas agregadas,
  eliminadas, modificadas (campo por campo), renombradas y movidas; objetos,
  Variable Sets y configuración que cambiaron.  Con doble clic, al elegir
  exactamente dos PDF el programa ofrece compararlos (ordena por fecha).

Código de salida: 0 = todo correcto, 1 = algún archivo con errores.
"""

from __future__ import print_function

import argparse
import datetime
import hashlib
import io
import os
import re
import sys
import time
import zipfile
import zlib
from collections import Counter, OrderedDict

__version__ = '1.2.1'

if sys.version_info < (3, 6):
    sys.stderr.write('Este script requiere Python 3.6 o superior (versión actual: %s).\n' % sys.version.split()[0])
    sys.exit(2)


def _lp(path):
    """Ruta utilizable en Windows aunque supere 260 caracteres (prefijo \\\\?\\)."""
    if os.name != 'nt' or not path:
        return path
    p = os.path.abspath(path)
    if len(p) < 240 or p.startswith('\\\\?\\'):
        return p
    if p.startswith('\\\\'):
        return '\\\\?\\UNC\\' + p[2:]
    return '\\\\?\\' + p

# =============================================================================
# 1. LECTOR PDF MÍNIMO (solo biblioteca estándar)
# =============================================================================

GLYPHS = {
    'space': ' ', 'exclam': '!', 'quotedbl': '"', 'numbersign': '#', 'dollar': '$',
    'percent': '%', 'ampersand': '&', 'quotesingle': "'", 'quoteright': '\u2019',
    'parenleft': '(', 'parenright': ')', 'asterisk': '*', 'plus': '+', 'comma': ',',
    'hyphen': '-', 'minus': '-', 'period': '.', 'slash': '/', 'zero': '0', 'one': '1',
    'two': '2', 'three': '3', 'four': '4', 'five': '5', 'six': '6', 'seven': '7',
    'eight': '8', 'nine': '9', 'colon': ':', 'semicolon': ';', 'less': '<',
    'equal': '=', 'greater': '>', 'question': '?', 'at': '@', 'bracketleft': '[',
    'backslash': '\\', 'bracketright': ']', 'asciicircum': '^', 'underscore': '_',
    'grave': '`', 'quoteleft': '\u2018', 'braceleft': '{', 'bar': '|',
    'braceright': '}', 'asciitilde': '~', 'exclamdown': '\u00a1', 'cent': '\u00a2',
    'sterling': '\u00a3', 'currency': '\u00a4', 'yen': '\u00a5', 'brokenbar': '\u00a6',
    'section': '\u00a7', 'dieresis': '\u00a8', 'copyright': '\u00a9',
    'ordfeminine': '\u00aa', 'guillemotleft': '\u00ab', 'logicalnot': '\u00ac',
    'sfthyphen': '\u00ad', 'registered': '\u00ae', 'macron': '\u00af',
    'degree': '\u00b0', 'plusminus': '\u00b1', 'twosuperior': '\u00b2',
    'threesuperior': '\u00b3', 'acute': '\u00b4', 'mu': '\u00b5', 'paragraph': '\u00b6',
    'periodcentered': '\u00b7', 'cedilla': '\u00b8', 'onesuperior': '\u00b9',
    'ordmasculine': '\u00ba', 'guillemotright': '\u00bb', 'onequarter': '\u00bc',
    'onehalf': '\u00bd', 'threequarters': '\u00be', 'questiondown': '\u00bf',
    'Agrave': '\u00c0', 'Aacute': '\u00c1', 'Acircumflex': '\u00c2', 'Atilde': '\u00c3',
    'Adieresis': '\u00c4', 'Aring': '\u00c5', 'AE': '\u00c6', 'Ccedilla': '\u00c7',
    'Egrave': '\u00c8', 'Eacute': '\u00c9', 'Ecircumflex': '\u00ca', 'Edieresis': '\u00cb',
    'Igrave': '\u00cc', 'Iacute': '\u00cd', 'Icircumflex': '\u00ce', 'Idieresis': '\u00cf',
    'Eth': '\u00d0', 'Ntilde': '\u00d1', 'Ograve': '\u00d2', 'Oacute': '\u00d3',
    'Ocircumflex': '\u00d4', 'Otilde': '\u00d5', 'Odieresis': '\u00d6', 'multiply': '\u00d7',
    'Oslash': '\u00d8', 'Ugrave': '\u00d9', 'Uacute': '\u00da', 'Ucircumflex': '\u00db',
    'Udieresis': '\u00dc', 'Yacute': '\u00dd', 'Thorn': '\u00de', 'germandbls': '\u00df',
    'agrave': '\u00e0', 'aacute': '\u00e1', 'acircumflex': '\u00e2', 'atilde': '\u00e3',
    'adieresis': '\u00e4', 'aring': '\u00e5', 'ae': '\u00e6', 'ccedilla': '\u00e7',
    'egrave': '\u00e8', 'eacute': '\u00e9', 'ecircumflex': '\u00ea', 'edieresis': '\u00eb',
    'igrave': '\u00ec', 'iacute': '\u00ed', 'icircumflex': '\u00ee', 'idieresis': '\u00ef',
    'eth': '\u00f0', 'ntilde': '\u00f1', 'ograve': '\u00f2', 'oacute': '\u00f3',
    'ocircumflex': '\u00f4', 'otilde': '\u00f5', 'odieresis': '\u00f6', 'divide': '\u00f7',
    'oslash': '\u00f8', 'ugrave': '\u00f9', 'uacute': '\u00fa', 'ucircumflex': '\u00fb',
    'udieresis': '\u00fc', 'yacute': '\u00fd', 'thorn': '\u00fe', 'ydieresis': '\u00ff',
    'Euro': '\u20ac', 'quotesinglbase': '\u201a', 'florin': '\u0192',
    'quotedblbase': '\u201e', 'ellipsis': '\u2026', 'dagger': '\u2020',
    'daggerdbl': '\u2021', 'circumflex': '\u02c6', 'perthousand': '\u2030',
    'Scaron': '\u0160', 'guilsinglleft': '\u2039', 'OE': '\u0152', 'Zcaron': '\u017d',
    'quotedblleft': '\u201c', 'quotedblright': '\u201d', 'bullet': '\u2022',
    'endash': '\u2013', 'emdash': '\u2014', 'tilde': '\u02dc', 'trademark': '\u2122',
    'scaron': '\u0161', 'guilsinglright': '\u203a', 'oe': '\u0153', 'zcaron': '\u017e',
    'Ydieresis': '\u0178', 'nbspace': '\u00a0', 'dotlessi': '\u0131', 'fi': 'fi',
    'fl': 'fl', 'fraction': '\u2044', 'breve': '\u02d8', 'dotaccent': '\u02d9',
    'ring': '\u02da', 'hungarumlaut': '\u02dd', 'ogonek': '\u02db', 'caron': '\u02c7',
    'Lslash': '\u0141', 'lslash': '\u0142',
}
for _c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz':
    GLYPHS[_c] = _c


def glyph_to_unicode(name):
    if name in GLYPHS:
        return GLYPHS[name]
    if re.match(r'^uni(?:[0-9A-Fa-f]{4})+$', name):
        h = name[3:]
        return ''.join(chr(int(h[i:i + 4], 16)) for i in range(0, len(h), 4))
    m = re.match(r'^u([0-9A-Fa-f]{4,6})$', name)
    if m:
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return None
    base = re.split(r'[._]', name)[0]
    if base != name and base in GLYPHS:
        return GLYPHS[base]
    return None


class PdfError(Exception):
    pass


class NoEsACP(PdfError):
    """La portada dice que es otro reporte del FMC (p. ej. "NAT Policy Report"), no un Access Control (1.2.0)."""


class Ref(object):
    __slots__ = ('num', 'gen')

    def __init__(self, num, gen):
        self.num, self.gen = num, gen


class Name(str):
    pass


class Keyword(str):
    pass


class Stream(object):
    def __init__(self, dic, raw, objnum):
        self.dic, self.raw, self.objnum = dic, raw, objnum


_WS = b' \t\r\n\f\x00'
_NUM_RE = re.compile(rb'^[+-]?(?:\d+\.?\d*|\.\d+)$')
_REG_RE = re.compile(rb'[^\s()<>\[\]{}/%\x00]+')
_ESC = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12, 0x28: 0x28, 0x29: 0x29, 0x5C: 0x5C}


class Lexer(object):
    """Tokenizador de sintaxis PDF (objetos y flujos de contenido)."""

    def __init__(self, data, pos=0):
        self.d = data
        self.pos = pos
        self.n = len(data)

    def skip_ws(self):
        d, n, p = self.d, self.n, self.pos
        while p < n:
            c = d[p]
            if c in _WS:
                p += 1
            elif c == 0x25:  # comentario
                while p < n and d[p] not in (10, 13):
                    p += 1
            else:
                break
        self.pos = p

    def next(self):
        self.skip_ws()
        d, p = self.d, self.pos
        if p >= self.n:
            return None
        c = d[p]
        if c == 0x2F:  # /Nombre
            m = _REG_RE.match(d, p + 1)
            raw = m.group(0) if m else b''
            self.pos = p + 1 + len(raw)
            if b'#' in raw:
                raw = re.sub(rb'#([0-9A-Fa-f]{2})', lambda mm: bytes([int(mm.group(1), 16)]), raw)
            return Name(raw.decode('latin-1'))
        if c == 0x28:
            return self._literal()
        if c == 0x3C:
            if p + 1 < self.n and d[p + 1] == 0x3C:
                self.pos = p + 2
                return Keyword('<<')
            e = d.find(b'>', p)
            if e < 0:
                e = self.n
            hx = re.sub(rb'[^0-9A-Fa-f]', b'', d[p + 1:e])
            if len(hx) % 2:
                hx += b'0'
            self.pos = e + 1
            return bytes.fromhex(hx.decode('ascii'))
        if c == 0x3E:
            if p + 1 < self.n and d[p + 1] == 0x3E:
                self.pos = p + 2
                return Keyword('>>')
            self.pos = p + 1
            return Keyword('>')
        if c in b'[]{})':
            self.pos = p + 1
            return Keyword(chr(c))
        m = _REG_RE.match(d, p)
        tok = m.group(0)
        self.pos = p + len(tok)
        if _NUM_RE.match(tok):
            return float(tok) if b'.' in tok else int(tok)
        return Keyword(tok.decode('latin-1'))

    def _literal(self):
        d, n = self.d, self.n
        p = self.pos + 1
        depth = 1
        out = bytearray()
        while p < n:
            c = d[p]
            if c == 0x5C:
                p += 1
                if p >= n:
                    break
                c = d[p]
                if c in _ESC:
                    out.append(_ESC[c])
                    p += 1
                elif 0x30 <= c <= 0x37:
                    j = p
                    while j < n and j < p + 3 and 0x30 <= d[j] <= 0x37:
                        j += 1
                    out.append(int(d[p:j], 8) & 0xFF)
                    p = j
                elif c == 0x0D:
                    p += 1
                    if p < n and d[p] == 0x0A:
                        p += 1
                elif c == 0x0A:
                    p += 1
                else:
                    out.append(c)
                    p += 1
                continue
            if c == 0x28:
                depth += 1
            elif c == 0x29:
                depth -= 1
                if depth == 0:
                    p += 1
                    break
            out.append(c)
            p += 1
        self.pos = p
        return bytes(out)


def _build(lex, tok):
    if isinstance(tok, Keyword):
        if tok == '<<':
            dic = {}
            while True:
                k = lex.next()
                if k is None or (isinstance(k, Keyword) and k == '>>'):
                    return dic
                if not isinstance(k, Name):
                    continue
                v = _build(lex, lex.next())
                if isinstance(v, Keyword) and v == '>>':
                    dic[str(k)] = None
                    return dic
                dic[str(k)] = v
        if tok == '[':
            arr = []
            while True:
                t = lex.next()
                if t is None or (isinstance(t, Keyword) and t == ']'):
                    return arr
                arr.append(_build(lex, t))
        if tok == 'true':
            return True
        if tok == 'false':
            return False
        if tok == 'null':
            return None
        return tok
    if isinstance(tok, int) and not isinstance(tok, bool):
        save = lex.pos
        t2 = lex.next()
        if isinstance(t2, int) and not isinstance(t2, bool):
            t3 = lex.next()
            if isinstance(t3, Keyword) and t3 == 'R':
                return Ref(tok, t2)
        lex.pos = save
    return tok


def parse_object(lex):
    return _build(lex, lex.next())


_OBJ_RE = re.compile(rb'(?<![0-9])(\d+)\s+(\d+)\s+obj\b')
_BAD = object()


class PdfDocument(object):
    """Acceso a objetos, flujos y páginas, con recuperación ante daños."""

    def __init__(self, path):
        with open(_lp(path), 'rb') as fh:
            self.data = fh.read()
        self.path = path
        self.warnings = []
        if b'%PDF' not in self.data[:1024]:
            raise PdfError('El archivo no parece un PDF.')
        self.offsets = {}
        self.cache = {}
        self.trailer = {}
        self._scan = None
        self.recovered = 0
        self._xref_seen = set()
        self._load_xref()
        if 'Encrypt' in self.trailer:
            raise PdfError('El PDF está cifrado (protegido con contraseña).')

    def _warn(self, msg):
        if msg not in self.warnings:
            self.warnings.append(msg)

    def _scan_all(self):
        if self._scan is None:
            offs = {}
            for m in _OBJ_RE.finditer(self.data):
                offs.setdefault(int(m.group(1)), []).append(m.start())
            self._scan = offs
        return self._scan

    def _load_xref(self):
        d = self.data
        ok = False
        try:
            sx = d.rfind(b'startxref')
            if sx < 0:
                raise PdfError('no "startxref" found')
            off = Lexer(d, sx + 9).next()
            seen = set()
            first = True
            while isinstance(off, int) and off not in seen and 0 <= off < len(d):
                seen.add(off)
                trailer = self._read_xref(off)
                if first:
                    self.trailer = trailer
                    first = False
                off = trailer.get('Prev')
            ok = bool(self.offsets) and 'Root' in self.trailer
            # Tablas xref que la cadena final (/Prev) no alcanza: restos de otro
            # documento escrito en el mismo archivo (p. ej. dos exportaciones).
            self.stale_xref = sum(1 for m in re.finditer(rb'startxref\s+(\d+)', d)
                                  if int(m.group(1)) not in seen and int(m.group(1)) != 0)
        except Exception as e:
            self._warn('Unreadable cross-reference table (xref) (%s); it was rebuilt by scanning the file.' % e)
        if not ok:
            self._rebuild()

    stale_xref = 0

    def _read_xref(self, off):
        d = self.data
        lex = Lexer(d, off)
        if lex.next() != 'xref':
            raise PdfError('non-classic xref at %d' % off)
        while True:
            save = lex.pos
            start = lex.next()
            if isinstance(start, Keyword) and start == 'trailer':
                break
            count = lex.next()
            if not isinstance(start, int) or not isinstance(count, int):
                raise PdfError('corrupt xref')
            lex.skip_ws()
            p = lex.pos
            for i in range(count):
                m = re.match(rb'\s*(\d{10})\s+(\d{5})\s+([nf])', d[p:p + 24])
                if not m:
                    raise PdfError('invalid xref entry')
                p += m.end()
                while p < len(d) and d[p] in b' \r\n':
                    p += 1
                num = start + i
                # la sección más reciente manda, también cuando marca el objeto como libre ('f')
                if num not in self._xref_seen:
                    self._xref_seen.add(num)
                    if m.group(3) == b'n':
                        self.offsets[num] = int(m.group(1))
            lex.pos = p
            if lex.pos == save:
                raise PdfError('xref does not advance')
        trailer = parse_object(lex)
        if not isinstance(trailer, dict):
            raise PdfError('invalid trailer')
        return trailer

    def _rebuild(self):
        offs = self._scan_all()
        self.offsets = dict((k, v[-1]) for k, v in offs.items())
        t = self.data.rfind(b'trailer')
        if t >= 0:
            try:
                tr = parse_object(Lexer(self.data, t + 7))
                if isinstance(tr, dict):
                    self.trailer = tr
            except Exception:
                pass
        if 'Root' not in self.trailer:
            for num in sorted(self.offsets):
                o = self.get(num)
                if isinstance(o, dict) and o.get('Type') == 'Catalog':
                    self.trailer['Root'] = Ref(num, 0)
                    break
        if 'Root' not in self.trailer:
            # Archivo incompleto (p. ej. descarga cortada): se intentará recuperar
            # las páginas escaneando el archivo.
            self.no_catalog = True

    no_catalog = False

    def _scan_pages(self):
        pages = []
        for num in sorted(self.offsets):
            o = self.get(num)
            if isinstance(o, dict) and o.get('Type') == 'Page':
                pages.append(o)
        if not pages:
            raise PdfError('El PDF está incompleto o muy dañado: no se encontró ninguna página legible.')
        return pages

    def resolve(self, o):
        depth = 0
        while isinstance(o, Ref):
            o = self.get(o.num)
            depth += 1
            if depth > 32:
                return None
        return o

    def get(self, num):
        if num in self.cache:
            return self.cache[num]
        self.cache[num] = None  # evita ciclos
        off = self.offsets.get(num)
        obj = self._parse_at(num, off) if off is not None else _BAD
        if obj is _BAD:
            obj = None
            for c in reversed(self._scan_all().get(num, [])):
                o2 = self._parse_at(num, c)
                if o2 is not _BAD:
                    obj = o2
                    self.recovered += 1
                    break
        self.cache[num] = obj
        return obj

    def _parse_at(self, num, off):
        d = self.data
        m = _OBJ_RE.match(d, off)
        if not m or int(m.group(1)) != num:
            return _BAD
        lex = Lexer(d, m.end())
        try:
            obj = parse_object(lex)
        except Exception:
            return _BAD
        if isinstance(obj, dict):
            save = lex.pos
            kw = lex.next()
            if isinstance(kw, Keyword) and kw == 'stream':
                p = lex.pos
                if d[p:p + 2] == b'\r\n':
                    p += 2
                elif d[p:p + 1] in (b'\n', b'\r'):
                    p += 1
                return Stream(obj, self._stream_bytes(obj, p), num)
            lex.pos = save
        return obj

    def _stream_bytes(self, dic, start):
        d = self.data
        length = dic.get('Length')
        if isinstance(length, Ref):
            length = self.resolve(length)
        if isinstance(length, int) and length >= 0 and start + length <= len(d):
            if d[start + length:start + length + 40].lstrip(b'\r\n \t').startswith(b'endstream'):
                return d[start:start + length]
        e = d.find(b'endstream', start)
        if e < 0:
            return d[start:]
        raw = d[start:e]
        if raw.endswith(b'\r\n'):
            raw = raw[:-2]
        elif raw[-1:] in (b'\n', b'\r'):
            raw = raw[:-1]
        return raw

    def stream_data(self, s):
        """Devuelve (datos, ok)."""
        filt = self.resolve(s.dic.get('Filter'))
        filters = filt if isinstance(filt, list) else ([filt] if filt else [])
        data = s.raw
        ok = True
        if not filters and len(data) > 2 and data[0] == 0x78 and (data[0] * 256 + data[1]) % 31 == 0:
            filters = ['FlateDecode']  # diccionario dañado pero datos zlib
        for f in filters:
            f = self.resolve(f)
            if f in ('FlateDecode', 'Fl'):
                try:
                    data = zlib.decompress(data)
                except zlib.error:
                    try:
                        data = zlib.decompressobj().decompress(data)
                    except zlib.error:
                        return b'', False
                    ok = False
            elif f in ('ASCIIHexDecode', 'AHx'):
                hx = re.sub(rb'[^0-9A-Fa-f]', b'', data.split(b'>')[0])
                if len(hx) % 2:
                    hx += b'0'
                data = bytes.fromhex(hx.decode())
            elif f in ('ASCII85Decode', 'A85'):
                import base64
                body = data.strip()
                if body.endswith(b'~>'):
                    body = body[:-2]
                if body.startswith(b'<~'):
                    body = body[2:]
                try:
                    data = base64.a85decode(body, ignorechars=b' \t\r\n')
                except Exception:
                    return b'', False
            else:
                return b'', False
        return data, ok

    def pages(self):
        root = self.resolve(self.trailer.get('Root'))
        out = []
        self.lost_pages = 0
        self.declared_pages = None
        if isinstance(root, dict):
            tree = self.resolve(root.get('Pages'))
            self._walk(tree, {}, out, set())
            if isinstance(tree, dict):
                cnt = self.resolve(tree.get('Count'))
                self.declared_pages = cnt if isinstance(cnt, int) else None
        if not out:
            self.no_catalog = True
            out = self._scan_pages()
        return out

    def _walk(self, node, inherited, out, seen):
        if not isinstance(node, dict):
            # una entrada del árbol de páginas que no se puede leer = página perdida
            self.lost_pages = getattr(self, 'lost_pages', 0) + 1
            return
        inh = dict(inherited)
        for k in ('Resources', 'MediaBox'):
            if k in node:
                inh[k] = node[k]
        kids = self.resolve(node.get('Kids'))
        if node.get('Type') == 'Pages' or (node.get('Type') is None and isinstance(kids, list)):
            for k in kids or []:
                key = k.num if isinstance(k, Ref) else id(k)
                if key in seen:
                    continue
                seen.add(key)
                self._walk(self.resolve(k), inh, out, seen)
        else:
            page = dict(node)
            for k, v in inh.items():
                page.setdefault(k, v)
            out.append(page)


_WINANSI = {}
for _i in range(256):
    try:
        _WINANSI[_i] = bytes([_i]).decode('cp1252')
    except UnicodeDecodeError:
        _WINANSI[_i] = bytes([_i]).decode('latin-1')


class Font(object):
    def __init__(self, doc, fdict):
        self.name = str(doc.resolve(fdict.get('BaseFont')) or 'Desconocida')
        self.two_byte = doc.resolve(fdict.get('Subtype')) == 'Type0'
        self.map = dict(_WINANSI)
        first = doc.resolve(fdict.get('FirstChar'))
        self.first = first if isinstance(first, int) else 0
        widths = doc.resolve(fdict.get('Widths')) or []
        self.widths = []
        for w in widths if isinstance(widths, list) else []:
            w = doc.resolve(w)
            self.widths.append(w if isinstance(w, (int, float)) else 0)
        self.default_width = 600 if 'Courier' in self.name else 556
        enc = doc.resolve(fdict.get('Encoding'))
        if isinstance(enc, dict):
            code = 0
            for it in doc.resolve(enc.get('Differences')) or []:
                it = doc.resolve(it)
                if isinstance(it, int):
                    code = it
                elif isinstance(it, Name):
                    u = glyph_to_unicode(str(it))
                    if u is not None:
                        self.map[code] = u
                    code += 1
        self.tounicode = {}
        tu = doc.resolve(fdict.get('ToUnicode'))
        if isinstance(tu, Stream):
            data, _ = doc.stream_data(tu)
            self._cmap(data)

    def _cmap(self, data):
        def h2s(h):
            try:
                return bytes.fromhex(h.decode()).decode('utf-16-be')
            except Exception:
                return ''
        for blk in re.findall(rb'beginbfchar(.*?)endbfchar', data, re.S):
            for a, b in re.findall(rb'<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]*)>', blk):
                self.tounicode[int(a, 16)] = h2s(b)
        for blk in re.findall(rb'beginbfrange(.*?)endbfrange', data, re.S):
            for a, b, rest in re.findall(
                    rb'<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(<[0-9A-Fa-f]+>|\[[^\]]*\])', blk):
                lo, hi = int(a, 16), int(b, 16)
                if rest.startswith(b'['):
                    for i, it in enumerate(re.findall(rb'<([0-9A-Fa-f]*)>', rest)):
                        self.tounicode[lo + i] = h2s(it)
                else:
                    base = bytearray(bytes.fromhex(rest[1:-1].decode()))
                    for c in range(lo, min(hi, lo + 65535) + 1):
                        v = bytearray(base)
                        v[-1] = (v[-1] + c - lo) & 0xFF
                        try:
                            self.tounicode[c] = bytes(v).decode('utf-16-be')
                        except UnicodeDecodeError:
                            pass

    def codes(self, s):
        if self.two_byte:
            return [(s[i] << 8) | s[i + 1] for i in range(0, len(s) - 1, 2)]
        return list(s)

    def char(self, code):
        if code in self.tounicode:
            return self.tounicode[code]
        if self.two_byte:
            return chr(code)
        return self.map.get(code, '')

    def width(self, code):
        i = code - self.first
        if 0 <= i < len(self.widths):
            return self.widths[i]
        return self.default_width

    def text_width(self, text, size):
        """Ancho aproximado de un texto Unicode (para detectar saltos de línea)."""
        inv = getattr(self, '_inv', None)
        if inv is None:
            inv = {}
            for code, ch in self.map.items():
                inv.setdefault(ch, code)
            self._inv = inv
        total = 0
        for ch in text:
            code = inv.get(ch)
            total += self.width(code) if code is not None else self.default_width
        return total / 1000.0 * size


def _mul(m, n):
    a, b, c, d, e, f = m
    a2, b2, c2, d2, e2, f2 = n
    return (a * a2 + b * c2, a * b2 + b * d2, c * a2 + d * c2, c * b2 + d * d2,
            e * a2 + f * c2 + e2, e * b2 + f * d2 + f2)


def _num(v, default=0.0):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else default


class TextRun(object):
    __slots__ = ('x', 'y', 'x1', 'size', 'font', 'fobj', 'text')

    def __init__(self, x, y, x1, size, fobj, text):
        self.x, self.y, self.x1, self.size, self.fobj, self.text = x, y, x1, size, fobj, text
        self.font = fobj.name if fobj else '?'


class FillRect(object):
    __slots__ = ('x0', 'y0', 'x1', 'y1', 'color')

    def __init__(self, x0, y0, x1, y1, color):
        self.x0, self.y0, self.x1, self.y1, self.color = x0, y0, x1, y1, color


class PageContent(object):
    def __init__(self, number, width, height):
        self.number, self.width, self.height = number, width, height
        self.runs, self.rects = [], []
        self.ok = True
        self.problem = ''


def extract_page(doc, page, number, font_cache):
    try:
        mb = [_num(doc.resolve(v)) for v in (doc.resolve(page.get('MediaBox')) or [])]
        width, height = mb[2] - mb[0], mb[3] - mb[1]
        if width <= 0 or height <= 0:
            raise ValueError
    except Exception:
        width, height = 612.0, 792.0
    pc = PageContent(number, width, height)
    res = doc.resolve(page.get('Resources'))
    fonts = {}
    fd = doc.resolve(res.get('Font')) if isinstance(res, dict) else None
    if isinstance(fd, dict):
        for k, v in fd.items():
            key = v.num if isinstance(v, Ref) else id(v)
            if key not in font_cache:
                fo = doc.resolve(v)
                font_cache[key] = Font(doc, fo) if isinstance(fo, dict) else None
            fonts[k] = font_cache[key]
    contents = doc.resolve(page.get('Contents'))
    parts = contents if isinstance(contents, list) else [contents]
    data = b''
    for p in parts:
        s = doc.resolve(p)
        if isinstance(s, Stream):
            chunk, ok = doc.stream_data(s)
            if not ok:
                pc.ok = False
                pc.problem = 'damaged or incomplete content stream'
            data += chunk + b'\n'
        else:
            pc.ok = False
            pc.problem = 'missing or unreadable content stream'
    if data:
        _interpret(data, fonts, pc)
    return pc


def _interpret(data, fonts, pc):
    lex = Lexer(data)
    ctm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    gstack = []
    color = (0.0,)
    st = {'font': None, 'size': 0.0, 'tc': 0.0, 'tw': 0.0, 'th': 1.0, 'tl': 0.0, 'rise': 0.0}
    tm = tlm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    rects = []
    operands = []

    def decode(sb):
        font, size = st['font'], st['size']
        if font is None:
            return sb.decode('latin-1'), len(sb) * size * 0.5
        out = []
        adv = 0.0
        for code in font.codes(sb):
            out.append(font.char(code))
            sp = st['tw'] if (code == 32 and not font.two_byte) else 0.0
            adv += (font.width(code) / 1000.0 * size + st['tc'] + sp) * st['th']
        return ''.join(out), adv

    def emit(text, adv):
        trm = _mul((st['size'] * st['th'], 0, 0, st['size'], 0, st['rise']), _mul(tm, ctm))
        end = _mul((1, 0, 0, 1, adv, 0), _mul(tm, ctm))
        if text:
            size = abs(trm[3]) or abs(st['size'])
            pc.runs.append(TextRun(trm[4], trm[5], end[4], size, st['font'], text))

    while True:
        tok = lex.next()
        if tok is None:
            break
        if not isinstance(tok, Keyword) or tok in ('<<', '['):
            operands.append(_build(lex, tok))
            continue
        op = str(tok)
        o = operands
        operands = []
        try:
            if op == 'BT':
                tm = tlm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
            elif op == 'q':
                gstack.append((ctm, color))
            elif op == 'Q':
                if gstack:
                    ctm, color = gstack.pop()
            elif op == 'cm' and len(o) >= 6:
                ctm = _mul(tuple(_num(v) for v in o[-6:]), ctm)
            elif op == 'Tf' and len(o) >= 2:
                st['font'] = fonts.get(str(o[-2]))
                st['size'] = _num(o[-1])
            elif op in ('Td', 'TD') and len(o) >= 2:
                if op == 'TD':
                    st['tl'] = -_num(o[-1])
                tlm = _mul((1, 0, 0, 1, _num(o[-2]), _num(o[-1])), tlm)
                tm = tlm
            elif op == 'Tm' and len(o) >= 6:
                tlm = tm = tuple(_num(v) for v in o[-6:])
            elif op == 'T*':
                tlm = _mul((1, 0, 0, 1, 0, -st['tl']), tlm)
                tm = tlm
            elif op == 'TL' and o:
                st['tl'] = _num(o[-1])
            elif op == 'Tc' and o:
                st['tc'] = _num(o[-1])
            elif op == 'Tw' and o:
                st['tw'] = _num(o[-1])
            elif op == 'Tz' and o:
                st['th'] = _num(o[-1], 100.0) / 100.0
            elif op == 'Ts' and o:
                st['rise'] = _num(o[-1])
            elif op in ('Tj', "'", '"') and o and isinstance(o[-1], bytes):
                if op != 'Tj':
                    if op == '"' and len(o) >= 3:
                        st['tw'], st['tc'] = _num(o[-3]), _num(o[-2])
                    tlm = _mul((1, 0, 0, 1, 0, -st['tl']), tlm)
                    tm = tlm
                txt, adv = decode(o[-1])
                emit(txt, adv)
                tm = _mul((1, 0, 0, 1, adv, 0), tm)
            elif op == 'TJ' and o and isinstance(o[-1], list):
                buf = []
                total = 0.0
                for el in o[-1]:
                    if isinstance(el, bytes):
                        txt, adv = decode(el)
                        buf.append(txt)
                        total += adv
                    elif isinstance(el, (int, float)):
                        shift = -_num(el) / 1000.0 * st['size'] * st['th']
                        if shift > st['size'] * 0.2:
                            buf.append(' ')
                        total += shift
                emit(''.join(buf), total)
                tm = _mul((1, 0, 0, 1, total, 0), tm)
            elif op in ('rg', 'g', 'k', 'sc', 'scn'):
                color = tuple(round(_num(v), 3) for v in o if isinstance(v, (int, float)))
            elif op == 're' and len(o) >= 4:
                x, y, w, h = (_num(v) for v in o[-4:])
                rects.append((x, y, x + w, y + h))
            elif op in ('f', 'F', 'f*', 'B', 'B*', 'b', 'b*'):
                for (x0, y0, x1, y1) in rects:
                    p0 = _mul((1, 0, 0, 1, x0, y0), ctm)
                    p1 = _mul((1, 0, 0, 1, x1, y1), ctm)
                    pc.rects.append(FillRect(min(p0[4], p1[4]), min(p0[5], p1[5]),
                                             max(p0[4], p1[4]), max(p0[5], p1[5]), color))
                rects = []
            elif op in ('n', 'S', 's'):
                rects = []
            elif op == 'BI':
                e = data.find(b'EI', lex.pos)
                lex.pos = e + 2 if e >= 0 else len(data)
        except Exception:
            continue


# =============================================================================
# 2. RECONSTRUCCIÓN DEL DISEÑO (líneas, celdas, filas, tablas)
# =============================================================================

_FOOTER_RE = re.compile(r'^\s*(?:\d+|[ivxlcdm]+)\s*$', re.I)
_PAD = 2.5  # relleno de celda que usa htmldoc en estos reportes


class Line(object):
    __slots__ = ('text', 'x', 'x1', 'top', 'page', 'size', 'bold', 'fobj', 'sig', 'edge', 'edge_out',
                 'used', 'kind')

    def __init__(self, run, top, page):
        self.text = run.text
        self.x, self.x1, self.top, self.page = run.x, run.x1, top, page
        self.size, self.fobj = run.size, run.fobj
        self.bold = 'Bold' in run.font or 'Black' in run.font
        self.sig = ()
        self.edge = None       # borde derecho del fondo sombreado más interno que contiene la línea
        self.edge_out = None   # borde derecho del fondo sombreado más externo
        self.used = False
        self.kind = 'text'

    def __repr__(self):
        return 'Line(p%d %.1f,%.1f %r)' % (self.page, self.x, self.top, self.text)


class Cell(object):
    __slots__ = ('x', 'lines')

    def __init__(self, line):
        self.x = line.x
        self.lines = [line]

    def label(self):
        return ' '.join(l.text for l in self.lines if l.text).strip()


class Row(object):
    __slots__ = ('cells', 'merged')

    def __init__(self, cell):
        self.cells = [cell]
        self.merged = False

    @property
    def page(self):
        return self.cells[0].lines[0].page

    def first_line(self):
        return self.cells[0].lines[0]

    def last_page(self):
        return max(l.page for c in self.cells for l in c.lines)

    def all_lines(self):
        return [l for c in self.cells for l in c.lines]


def _brightness(color):
    """Luminosidad aproximada (0 = negro, 1 = blanco) de un color gris, RGB o CMYK."""
    if not color:
        return 0.0
    if len(color) == 4:
        c, m, y, k = color
        return (1 - min(1.0, k)) * (1 - min(1.0, max(c, m, y)))
    return max(color)


def _is_shade(r):
    if (r.y1 - r.y0) < 3 or (r.x1 - r.x0) < 3:
        return False
    return _brightness(r.color) >= 0.2  # negro = líneas/separadores


def _visual_rows(lines):
    """Agrupa líneas que están a la misma altura (un renglón visual), de izquierda a derecha."""
    rows = []
    for L in sorted(lines, key=lambda L: (round(L.top, 1), L.x)):
        if rows and abs(rows[-1][0].top - L.top) < 0.6:
            rows[-1].append(L)
        else:
            rows.append([L])
    return rows


def _is_toc_page(lines):
    """Página de índice: la mayoría de sus renglones terminan en línea de puntos."""
    rows = _visual_rows([L for L in lines if L.text.strip()])
    dots = sum(1 for row in rows if '.....' in ''.join(L.text for L in row))
    return dots >= 3 and dots * 2 >= len(rows)


def page_lines(pc):
    """Une los fragmentos de texto contiguos de una misma línea visual."""
    H = pc.height
    shades = [r for r in pc.rects if _is_shade(r)]
    lines = []
    for r in pc.runs:
        top = H - r.y
        if lines:
            L = lines[-1]
            if abs(top - L.top) < 0.6 and abs(r.size - L.size) < 0.6:
                gap = r.x - L.x1
                if -1.5 <= gap <= 0.4 * r.size:
                    sep = ''
                    if gap > 0.15 * r.size and not L.text.endswith(' ') and not r.text.startswith(' '):
                        sep = ' '
                    L.text += sep + r.text
                    L.x1 = max(L.x1, r.x1)
                    continue
        lines.append(Line(r, top, pc.number))
    for L in lines:
        px = L.x + 0.6
        py = H - L.top + L.size * 0.3
        inside = [s for s in shades if s.x0 - 0.5 <= px <= s.x1 + 0.5 and s.y0 - 0.3 <= py <= s.y1 + 0.3]
        inside.sort(key=lambda s: -(s.x1 - s.x0))
        L.sig = tuple(s.color for s in inside)
        L.edge = inside[-1].x1 if inside else None
        L.edge_out = inside[0].x1 if inside else None
        L.text = L.text.strip('\r\n')
    return lines


class Heading(object):
    def __init__(self, level, line):
        self.level = level
        self.text = line.text.strip()
        self.lines = [line]
        self.page = line.page


class Header(object):
    def __init__(self, line):
        self.text = line.text.strip()
        self.lines = [line]
        self.page = line.page


class Table(object):
    def __init__(self, path, header, rows):
        self.path = path          # (h1, h2, h3)
        self.header = header      # Header o None
        self.rows = rows
        xs = sorted(set(round(c.x, 1) for r in rows for c in r.cells))
        cols = []
        for x in xs:
            if not cols or x - cols[-1][-1] > 1.0:
                cols.append([x])
            else:
                cols[-1].append(x)
        self.columns = [sum(c) / len(c) for c in cols]
        # Borde derecho del contenido de cada columna, por página (para detectar
        # líneas que htmldoc partió por falta de ancho).
        self.col_edges = {}
        for r in rows:
            for c in r.cells:
                ci = self.col(c)
                for L in c.lines:
                    if L.edge is not None:
                        k = (ci, L.page)
                        self.col_edges[k] = max(self.col_edges.get(k, 0), L.edge)

    def right_edge(self, colidx, page):
        """Borde derecho útil del texto en la columna indicada (o None si se desconoce)."""
        if colidx + 1 < len(self.columns):
            return self.columns[colidx + 1] - 2 * _PAD
        e = self.col_edges.get((colidx, page))
        if e is None:
            vals = [v for (ci, p), v in self.col_edges.items() if ci == colidx]
            if not vals or max(vals) - min(vals) > 1.0:
                return None   # ancho de tabla variable entre páginas: no se arriesga
            e = vals[0]
        return e - _PAD

    def col(self, cell):
        best, bd = 0, 1e9
        for i, x in enumerate(self.columns):
            d = abs(cell.x - x)
            if d < bd:
                best, bd = i, d
        return best

    @property
    def page(self):
        if self.header:
            return self.header.page
        return self.rows[0].page if self.rows else None


class ReportLayout(object):
    """Convierte las páginas del PDF en encabezados, títulos de tabla y filas."""

    def __init__(self, pages):
        self.pages = pages
        self.cover_lines = []
        self.toc = []                 # (nivel, título)
        self.body_start = None
        self.footers = {}
        self.items = []               # Heading / Header / Line
        self.all_lines = []
        self.heading_sizes = []
        self.merges = []              # (página, texto) de filas unidas entre páginas
        self.row_pairs = 0            # pares de filas seguidas en la misma página
        self.same_shade_pairs = 0     # ... de ellos, con el mismo sombreado
        self.page_heights = dict((pc.number, pc.height) for pc in pages)
        self._split()

    def _split(self):
        per_page = []
        for pc in self.pages:
            lines = page_lines(pc)
            # Pie de página: solo la línea más baja que parezca un número de página
            # (un valor numérico del cuerpo cerca del pie no se descarta).
            cands = [L for L in lines if not L.bold and L.top > pc.height - 60 and _FOOTER_RE.match(L.text)]
            foot = max(cands, key=lambda L: L.top) if cands else None
            body = []
            for L in lines:
                if L is foot:
                    L.used = True
                    L.kind = 'footer'
                    self.footers[pc.number] = L.text.strip()
                    continue
                body.append(L)
            per_page.append((pc, body))
        # portada y tabla de contenido
        idx = 0
        if per_page:
            pc, body = per_page[0]
            if not _is_toc_page(body) and (len(body) <= 8 or any(re.search(r'\bReport\s*$', L.text)
                                                                   for L in body)):
                for L in body:
                    L.used = True
                    L.kind = 'cover'
                self.cover_lines = [L.text.strip() for L in body if L.text.strip()]
                idx = 1
        toc_x = []
        while idx < len(per_page) and _is_toc_page(per_page[idx][1]):
            # htmldoc escribe el título y la línea de puntos como fragmentos que se
            # solapan; se unen por renglón antes de leer el título.
            for row in _visual_rows(per_page[idx][1]):
                for L in row:
                    L.used = True
                    L.kind = 'toc'
                text = ''.join(L.text for L in row)
                m = re.match(r'^(.*?)\s*\.{4,}\s*\S*\s*$', text)
                if m and m.group(1).strip():
                    self.toc.append([row[0].x, m.group(1).strip()])
                    toc_x.append(round(row[0].x))
            idx += 1
        levels = sorted(set(toc_x))
        self.toc = [(levels.index(round(x)) + 1, t) for x, t in self.toc]
        self.body_start = per_page[idx][0].number if idx < len(per_page) else None
        body_lines = []
        for pc, body in per_page[idx:]:
            body_lines.extend(body)
        for pc, body in per_page:
            self.all_lines.extend(body)
        sizes = sorted(set(round(L.size, 1) for L in body_lines if L.bold and L.size >= 9.0), reverse=True)
        self.heading_sizes = sizes
        for L in body_lines:
            if L.bold and round(L.size, 1) in sizes:
                lvl = sizes.index(round(L.size, 1)) + 1
                prev = self.items[-1] if self.items else None
                if (isinstance(prev, Heading) and prev.level == lvl and prev.page == L.page
                        and 0 < L.top - prev.lines[-1].top <= L.size * 1.35):
                    prev.text = (prev.text + ' ' + L.text.strip()).strip()
                    prev.lines.append(L)
                else:
                    self.items.append(Heading(min(lvl, 3), L))
                L.kind = 'heading'
            elif L.bold:
                self.items.append(Header(L))
                L.kind = 'header'
            else:
                self.items.append(L)

    # --- tablas ---------------------------------------------------------------
    def tables(self):
        """Devuelve la secuencia de encabezados y tablas en orden del documento."""
        out = []
        path = ['', '', '']
        header = None
        header_page = 0               # página del último encabezado de la tabla, repetido o no
        rows = []

        def flush():
            if rows or header is not None:
                out.append(Table(tuple(path), header, self._merge_pages(list(rows))))

        cell = None
        for it in self.items:
            if isinstance(it, Heading):
                flush()
                rows, header, cell = [], None, None
                lvl = it.level
                path[lvl - 1] = it.text
                for j in range(lvl, 3):
                    path[j] = ''
                out.append(it)
                continue
            if isinstance(it, Header):
                # encabezado de tabla repetido al inicio de página (thead): se ignora
                if (header is not None and it.text == header.text and rows
                        and it.page > header_page and self._sobre_la_tabla(it, rows)):
                    it.lines[0].used = True
                    header_page = it.page
                    continue
                flush()
                rows, header, cell, header_page = [], it, None, it.page
                continue
            L = it
            if cell is not None:
                last = cell.lines[-1]
                if (last.page == L.page and abs(L.x - cell.x) < 0.6 and
                        0 < L.top - last.top <= max(L.size, last.size) * 1.2 * 1.3):
                    cell.lines.append(L)
                    continue
            cell = Cell(L)
            if rows and rows[-1].cells[-1].x + 0.5 < cell.x and rows[-1].page == L.page:
                rows[-1].cells.append(cell)
            elif rows and rows[-1].cells[-1].x + 0.5 < cell.x and rows[-1].last_page() == L.page:
                rows[-1].cells.append(cell)
            else:
                rows.append(Row(cell))
        flush()
        return out

    @staticmethod
    def _sobre_la_tabla(encabezado, rows):
        """True si en la página del encabezado ninguna línea de la tabla queda más arriba que él (1.2.1).

        htmldoc dibuja el encabezado repetido hasta arriba de la página, pero lo escribe en el PDF después del resto
        de la celda partida: el orden de escritura no sirve para reconocerlo y la posición sí. Un encabezado por
        debajo de esas líneas es el de otra tabla con el mismo título.
        """
        top = encabezado.lines[0].top
        for r in reversed(rows):
            if r.last_page() < encabezado.page:
                break
            if any(L.page == encabezado.page and L.top < top for L in r.all_lines()):
                return False
        return True

    def _merge_pages(self, rows):
        """Une filas partidas por un salto de página.

        En estos reportes las filas de cada tabla alternan fondo sombreado y
        blanco.  Si la última fila de una página y la primera de la siguiente
        tienen el mismo patrón de sombreado, son la MISMA fila partida.
        """
        if len(rows) < 2:
            return rows
        # Control del supuesto: dentro de una misma página, dos filas seguidas no
        # deberían tener el mismo sombreado (ver _validate).
        for a, b in zip(rows, rows[1:]):
            if a.page == b.page and a.last_page() == b.page:
                self.row_pairs += 1
                if a.cells[0].lines[0].sig == b.cells[0].lines[0].sig:
                    self.same_shade_pairs += 1
        out = [rows[0]]
        for r in rows[1:]:
            prev = out[-1]
            if r.page != prev.last_page():
                lp = prev.cells[-1].lines[0]
                fp = r.cells[0].lines[0]
                page_bottom = max(l.top for l in prev.all_lines() if l.page == prev.last_page())
                ph = self.page_heights.get(prev.last_page(), 792.0)
                if fp.sig == lp.sig and r.page == prev.last_page() + 1 and page_bottom > ph * 0.75:
                    for c in r.cells:
                        tgt = None
                        for pc_ in prev.cells:
                            if abs(pc_.x - c.x) < 1.0:
                                tgt = pc_
                                break
                        if tgt is None:
                            prev.cells.append(c)
                            prev.cells.sort(key=lambda cc: cc.x)
                        else:
                            tgt.lines.extend(c.lines)
                    prev.merged = True
                    self.merges.append((r.page, ' | '.join(c.label() for c in prev.cells)[:120]))
                    continue
            out.append(r)
        return out


# =============================================================================
# 3. INTERPRETACIÓN DEL REPORTE FMC
# =============================================================================

KNOWN_RULE_FIELDS = [
    'Action', 'Source Zones', 'Destination Zones', 'Source Tunnels', 'Source Networks',
    'Original Client Networks', 'Destination Networks', 'Safe Search', 'Youtube EDU',
    'VLAN Tags', 'Users', 'Applications', 'Application Filters', 'Source Ports',
    'Destination Ports', 'Source ISE Metadata', 'Destination ISE Metadata',
    'Security Group Tag', 'Time Range', 'URLs', 'Intrusion Policy', 'Variable Set',
    'File Policy', 'Log at Beginning of Connection', 'Log at End of Connection',
    'Log File Events', 'Send Events to Defense Center', 'Send Events to Syslog',
    'Send Events to SNMP Trap', 'Send using specific syslog alert', 'Comments',
]

# Campos de regla que referencian objetos de red, de puerto y de URL
_NET_FIELDS = ('Source Networks', 'Destination Networks', 'Original Client Networks')
_PORT_FIELDS = ('Source Ports', 'Destination Ports')
_URL_FIELDS = ('URLs',)

LOGGING_FIELDS = ('Log at Beginning of Connection', 'Log at End of Connection', 'Log File Events',
                  'Send Events to Defense Center', 'Send Events to Syslog', 'Send Events to SNMP Trap',
                  'Send using specific syslog alert')

_IP_RE = re.compile(r'^!?\s*(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?:\s*-\s*(?:\d{1,3}\.){3}\d{1,3})?$')
_IP6_RE = re.compile(r'^!?[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?:/\d{1,3})?$')
_PORT_RE = re.compile(r'^(?:TCP|UDP|ICMP|ICMPV6|SCTP|GRE|ESP|AH|IP|[A-Z0-9-]+)\s*\(\d+\)', re.I)


def norm(s):
    return re.sub(r'\s+', ' ', s or '').strip()


def _literal_type(v):
    """Tipo de un valor literal (no objeto): Network / Port / URL / None."""
    v = v.strip()
    if v.lower() in ('any', 'any-ipv4', 'any-ipv6'):
        return 'Network'
    if _IP_RE.match(v) or (_IP6_RE.match(v) and v.count(':') >= 2):
        return 'Network'
    if _PORT_RE.match(v):
        return 'Port'
    if ' ' not in v and ('://' in v or v.startswith('*.')
                         or re.match(r'^(?:[\w*-]+\.)+[A-Za-z]{2,}(?::\d+)?(?:/\S*)?$', v)
                         or ('/' in v and '.' in v.split('/')[0] and not v[0].isdigit())):
        return 'URL'
    return None


class Issue(object):
    def __init__(self, level, check, detail, page=None):
        self.level, self.check, self.detail, self.page = level, check, detail, page


class Rule(object):
    def __init__(self, number, name, category, header_text, page):
        self.number, self.name, self.category = number, name, category
        self.header_text, self.page = header_text, page
        self.fields = OrderedDict()   # campo -> [valores]
        self.pages = set([page])


class ObjectRec(object):
    def __init__(self, otype, name, values, page, attrs=None):
        self.otype, self.name, self.values, self.page = otype, name, values, page
        self.attrs = attrs or []      # [(campo, valor)]
        self.subtype = ''
        self.groups = []              # los grupos que lo contienen (analyze)


class ParsedReport(object):
    def __init__(self):
        self.source = ''
        self.created = ''             # fecha de generación del PDF (metadato CreationDate)
        self.producer = None          # metadato Producer (None si el PDF no tiene /Info)
        self.sha256 = ''
        self.size = 0
        self.npages = 0
        self.cover = []
        self.toc = []
        self.headings = []
        self.rules = []
        self.objects = []
        self.variables = []           # (set, variable, tipo, valor, página)
        self.config = []              # (sección, subsección, grupo, campo, valor, página)
        self.issues = []
        self.policy = OrderedDict()
        self.devices = []
        self.bad_pages = []
        self.merges = []
        self.unused_lines = []

    def issue(self, level, check, detail, page=None):
        self.issues.append(Issue(level, check, detail, page))


class Val(str):
    """Texto de una línea de celda.  .cand = True si geométricamente PODRÍA ser
    la continuación (ajuste automático de htmldoc) de la línea anterior."""
    cand = False
    page = None


def cell_items(cell, table, colidx):
    """Convierte las líneas de una celda en elementos: una línea = un elemento.

    En el reporte cada valor va en su propia línea.  htmldoc solo parte una línea
    por falta de ancho cuando el texto tiene espacios y no cabe; como un salto así
    es geométricamente indistinguible de un salto real, aquí NO se une nada: solo
    se marca la línea como "candidata" (.cand) y, más adelante, se une únicamente
    si el texto resultante coincide con el nombre de un objeto del reporte.
    """
    items = []
    prev = None
    for L in cell.lines:
        L.used = True
        t = L.text.strip()
        if not t:
            continue
        v = Val(t)
        v.page = L.page
        if prev is not None and prev.page == L.page:
            edge = table.right_edge(colidx, L.page)
            if edge is not None:
                first = t.split(' ')[0]
                fobj = L.fobj or prev.fobj
                if fobj is not None:
                    wfirst = fobj.text_width(first, L.size)
                    wspace = fobj.text_width(' ', L.size)
                else:
                    wfirst = len(first) * L.size * 0.5
                    wspace = L.size * 0.28
                # la palabra no cabía al final de la línea anterior pero sí en una vacía
                if prev.x1 + wspace + wfirst > edge + 0.5 and L.x + wfirst <= edge + 0.5:
                    v.cand = True
        items.append(v)
        prev = L
    return items


def rejoin_wrapped(values, known):
    """Une líneas candidatas cuando el texto unido es un nombre de objeto conocido.

    Devuelve (nuevos_valores, uniones, ambiguos)."""
    out, joins, amb = [], [], []
    i = 0
    n = len(values)
    while i < n:
        v = values[i]
        j = i + 1
        while j < n and getattr(values[j], 'cand', False):
            j += 1
        if j - i > 1:
            # prueba la unión más larga primero
            done = False
            for k in range(j, i + 1, -1):
                joined = ' '.join(values[i:k])
                if joined in known:
                    out.append(joined)
                    joins.append(joined)
                    i = k
                    done = True
                    break
            if done:
                continue
            x = values[i + 1]
            if x not in known and v not in known:
                amb.append((v, x, getattr(x, 'page', None)))
        out.append(v)
        i += 1
    return out, joins, amb


def parse_report(path):
    rep = ParsedReport()
    rep.source = os.path.abspath(path)
    with open(_lp(path), 'rb') as fh:
        raw = fh.read()
    rep.sha256 = hashlib.sha256(raw).hexdigest()
    rep.size = len(raw)
    doc = PdfDocument(path)
    try:
        info = doc.resolve(doc.trailer.get('Info'))
        prod = doc.resolve(info.get('Producer')) if isinstance(info, dict) else None
        if isinstance(prod, bytes):
            rep.producer = (prod[2:].decode('utf-16-be', 'replace') if prod[:2] == b'\xfe\xff'
                            else prod.decode('latin-1', 'replace')).strip()
        elif isinstance(info, dict):
            rep.producer = ''
        cd = info.get('CreationDate') if isinstance(info, dict) else None
        if isinstance(cd, bytes):
            mm = re.search(r'(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?', cd.decode('latin-1'))
            if mm:
                g = [x or '00' for x in mm.groups()]
                rep.created = '%s-%s-%s %s:%s:%s' % tuple(g)
                tz = re.search(r'\d{14}(Z|[+-]\d{2}\'?\d{2})', cd.decode('latin-1'))
                if tz:
                    rep.created += ' (UTC)' if tz.group(1) in ('Z', '+0000', "+00'00") else ' (%s)' % tz.group(1)
    except Exception:
        pass
    pages_d = doc.pages()
    rep.npages = len(pages_d)
    if not pages_d:
        raise PdfError('El PDF no contiene páginas legibles.')
    font_cache = {}
    pcs = []
    for i, p in enumerate(pages_d, 1):
        try:
            pc = extract_page(doc, p, i, font_cache)
        except Exception as e:
            pc = PageContent(i, 612.0, 792.0)
            pc.ok = False
            pc.problem = 'error reading the page (%s)' % e
        pcs.append(pc)
        if not pc.ok:
            rep.bad_pages.append(i)
            rep.issue('ERROR', CHECK_INTEGRITY,
                      'Page %d: %s. The content of this page may be missing or wrong.' % (i, pc.problem), i)
    for w in doc.warnings:
        rep.issue('ADVERTENCIA', CHECK_INTEGRITY, w)
    if doc.no_catalog:
        rep.issue('ERROR', CHECK_INTEGRITY,
                  'The PDF is incomplete or damaged (it has no page index; e.g. an interrupted download). '
                  'Pages recovered by scanning the file: %d, but information may be missing. '
                  'Export or download the report from the FMC again.' % len(pages_d))
    if doc.recovered:
        rep.issue('ERROR' if rep.bad_pages else 'ADVERTENCIA', CHECK_INTEGRITY,
                  'Internal objects not where the PDF index says (damaged or overwritten file): %d. They were '
                  'recovered by scanning.' % doc.recovered)
    if len(re.findall(rb'%%EOF', raw)) > 1 and (doc.recovered or doc.stale_xref):
        rep.issue('ERROR', CHECK_INTEGRITY,
                  'The file contains two document ends (%%EOF) and remains of another document: two FMC exports '
                  'seem to have been written over the same file. Generate the report in the FMC again; the data '
                  'in this file is NOT reliable.')
    elif doc.stale_xref:
        rep.issue('ERROR', CHECK_INTEGRITY,
                  'Cross-reference tables the final document does not use (remains of another document): %d. '
                  'Generate the report in the FMC again; the data in this file is NOT reliable.'
                  % doc.stale_xref)
    if doc.lost_pages or (doc.declared_pages and doc.declared_pages > len(pages_d)):
        rep.issue('ERROR', CHECK_INTEGRITY,
                  'The PDF declares %s pages but only %d could be read (damaged page tree entries: %d). Content '
                  'is missing: export or download the report from the FMC again.'
                  % (doc.declared_pages if doc.declared_pages else '?', len(pages_d), doc.lost_pages))
    if rep.producer is not None and 'htmldoc' not in rep.producer.lower():
        rep.issue('ADVERTENCIA', CHECK_INTEGRITY,
                  'The PDF was not generated by htmldoc (the FMC report generator) but by "%s": it was probably '
                  'saved again or printed with another program. This program is made for the PDF the FMC '
                  'exports; check the data against the original.' % rep.producer)

    lay = ReportLayout(pcs)
    rep.cover = lay.cover_lines
    # El FMC exporta otros reportes con el mismo formato (p. ej. "NAT Policy Report").
    # Si la portada dice claramente que es otro reporte, se rechaza en lugar de
    # interpretarlo como si fuera de Access Control.
    title = norm(rep.cover[0]) if rep.cover else ''
    if re.search(r'\bReport$', title, re.I) and title.lower() != 'access control policy report':
        raise NoEsACP('Este PDF es un "%s", no un "Access Control Policy Report". Este programa solo '
                       'procesa el reporte de la política de Access Control; expórtelo desde el FMC.' % title)
    rep.toc = lay.toc
    seq = lay.tables()
    rep.merges = lay.merges
    _interpret_tables(rep, seq)
    _validate(rep, lay)
    return rep


def _section_key(s):
    return norm(s).lower()


def _interpret_tables(rep, seq):
    current_rule = None
    for it in seq:
        if isinstance(it, Heading):
            for L in it.lines:
                L.used = True
            rep.headings.append((it.level, it.text, it.page))
            continue
        t = it
        h1, h2, h3 = t.path
        k1 = _section_key(h1)
        if t.header is not None:
            for L in t.header.lines:
                L.used = True
        is_rule_header = t.header is not None and re.match(r'^\s*\d+\s*:', t.header.text)
        if k1 == 'rules':
            _rule_table(rep, t, h2 or h1)
        elif is_rule_header and k1 != 'referenced objects':
            # Título "N:nombre" fuera de la sección Rules (p. ej. si se perdió el
            # encabezado "Rules" por una página dañada): se trata como regla.
            _rule_table(rep, t, h2 or '(unidentified section)')
            if not getattr(rep, '_warned_rules_outside', False):
                rep._warned_rules_outside = True
                rep.issue('ADVERTENCIA', 'Sections', 'Rules were found outside the "Rules" section (from rule '
                          '"%s"); they were processed as rules.' % t.header.text, t.page)
        elif k1 == 'referenced objects':
            _object_table(rep, t)
        else:
            _config_table(rep, t)


def _rows_records(t):
    """Normaliza filas (con tablas anidadas) a registros: grupo, celdas por columna."""
    recs = []
    group = ''
    for r in t.rows:
        cols = OrderedDict()
        for c in sorted(r.cells, key=lambda cc: cc.x):
            ci = t.col(c)
            if ci in cols:          # dos celdas en la misma columna: se concatenan
                cols[ci].lines.extend(c.lines)
            else:
                cols[ci] = c
        idx = list(cols.keys())
        start = idx[0]
        if start == 0 and len(idx) >= 3:
            group = cols[0].label()
            for L in cols[0].lines:
                L.used = True
            rest = [(i, cols[i]) for i in idx[1:]]
        elif start == 0:
            group = ''
            rest = [(i, cols[i]) for i in idx]
        else:
            rest = [(i, cols[i]) for i in idx]
        recs.append((group, rest, r))
    return recs


def _rule_table(rep, t, category):
    page = t.page
    if t.header is None:
        # filas sin título de regla (p. ej. "No Data")
        for r in t.rows:
            txt = ' | '.join(c.label() for c in r.cells)
            for L in r.all_lines():
                L.used = True
            rep.config.append(('Rules', category, '', txt, '', r.page))
        return
    htxt = t.header.text
    m = re.match(r'^\s*(\d+)\s*:\s*(.*)$', htxt)
    if m:
        number, name = int(m.group(1)), m.group(2).strip()
    else:
        number, name = None, htxt
        rep.issue('ADVERTENCIA', 'Rules', 'Rule title without a number: "%s"' % htxt, page)
    rule = Rule(number, name, category, htxt, page)
    last_field = None
    for r in t.rows:
        rule.pages.update(l.page for l in r.all_lines())
        cols = sorted(((t.col(c), c) for c in r.cells), key=lambda x: x[0])
        if cols[0][0] == 0:
            label_cell = cols[0][1]
            label = label_cell.label()
            for L in label_cell.lines:
                L.used = True
            values = []
            for ci, c in cols[1:]:
                values.extend(cell_items(c, t, ci))
            if label in rule.fields:
                rep.issue('ADVERTENCIA', 'Rules', 'Rule %s: the field "%s" appears twice; the values were joined.'
                          % (number, label), r.page)
                rule.fields[label].extend(values)
            else:
                rule.fields[label] = values
            last_field = label
        else:
            values = []
            for ci, c in cols:
                values.extend(cell_items(c, t, ci))
            if last_field is None:
                last_field = '(no label)'
                rule.fields.setdefault(last_field, [])
            rule.fields[last_field].extend(values)
            rep.issue('ADVERTENCIA', 'Rules', 'Rule %s: values without a label added to the field "%s": %s'
                      % (number, last_field, ', '.join(values)[:200]), r.page)
    rep.rules.append(rule)


def _object_table(rep, t):
    h1, h2, h3 = t.path
    otype = h2 or 'Object'
    if h3:
        otype = '%s - %s' % (h2, h3)
    k2 = _section_key(h2)
    if t.header is not None:
        otype = '%s - %s' % (otype, t.header.text)
    if k2 == 'variable sets':
        _variable_table(rep, t)
        return
    ncols = len(t.columns)
    if ncols >= 3:
        # Objetos con atributos (tabla anidada): la 1ª columna es el nombre del
        # objeto y las siguientes son pares atributo | valor.
        cur = None
        created = []
        for r in t.rows:
            cols = sorted(((t.col(c), c) for c in r.cells), key=lambda x: x[0])
            if cols[0][0] == 0:
                namecell = cols[0][1]
                for L in namecell.lines:
                    L.used = True
                cur = ObjectRec(otype, namecell.label(), [], namecell.lines[0].page)
                rep.objects.append(cur)
                created.append(cur)
                cols = cols[1:]
            if not cols:
                continue
            if cur is None:
                cur = ObjectRec(otype, '(no name)', [], r.page)
                rep.objects.append(cur)
                created.append(cur)
                rep.issue('ADVERTENCIA', 'Objects', 'Row of "%s" without an object name.' % otype, r.page)
            ci0, fcell = cols[0]
            if ci0 == ncols - 1:
                # solo valor (continuación del atributo anterior)
                vals = cell_items(fcell, t, ci0)
                if cur.attrs:
                    a, b = cur.attrs[-1]
                    cur.attrs[-1] = (a, '\n'.join([x for x in [b] + vals if x]))
                else:
                    cur.attrs.append(('', '\n'.join(vals)))
                continue
            for L in fcell.lines:
                L.used = True
            vals = []
            for ci, c in cols[1:]:
                vals.extend(cell_items(c, t, ci))
            cur.attrs.append((fcell.label(), '\n'.join(vals)))
        for o in created:
            o.values = ['%s: %s' % (a, b) if b else '%s:' % a for a, b in o.attrs]
        return
    # tabla simple: nombre | valor(es)
    for r in t.rows:
        cols = sorted(((t.col(c), c) for c in r.cells), key=lambda x: x[0])
        if cols[0][0] != 0:
            vals = []
            for ci, c in cols:
                vals.extend(cell_items(c, t, ci))
            if rep.objects and rep.objects[-1].otype == otype:
                rep.objects[-1].values.extend(vals)
                rep.issue('ADVERTENCIA', 'Objects', 'Values without a name added to "%s" (%s): %s'
                          % (rep.objects[-1].name, otype, ', '.join(vals)[:200]), r.page)
            else:
                rep.issue('ERROR', 'Objects', 'Values without an object name in "%s": %s'
                          % (otype, ', '.join(vals)[:200]), r.page)
            continue
        namecell = cols[0][1]
        name = namecell.label()
        for L in namecell.lines:
            L.used = True
        vals = []
        for ci, c in cols[1:]:
            vals.extend(cell_items(c, t, ci))
        rep.objects.append(ObjectRec(otype, name, vals, namecell.lines[0].page))


def _variable_table(rep, t):
    cur_set = ''
    for group, rest, r in _rows_records(t):
        if group:
            cur_set = group
        if not rest:
            continue
        if (len(rest) == 1 and len(t.columns) >= 3 and rest[0][0] == len(t.columns) - 1):
            # Solo la columna de valores: continuación de la variable anterior que no se
            # unió (p. ej. fila partida entre páginas). Se agrega a esa variable y se avisa.
            vals = [L.text.strip() for L in rest[0][1].lines]
            for L in rest[0][1].lines:
                L.used = True
            if rep.variables:
                s_, v_, t_, val_, p_ = rep.variables[-1]
                for p in vals:
                    val_ = (val_ + p) if (not val_ or val_.endswith(',')) else (val_ + ' ' + p)
                rep.variables[-1] = (s_, v_, t_, val_, p_)
                rep.issue('ADVERTENCIA', 'Variable Sets', 'Values without a variable name added to "%s": %s. '
                          'Check in the PDF.' % (v_, ', '.join(vals)[:200]), r.page)
            else:
                rep.issue('ERROR', 'Variable Sets', 'Values without a variable name: %s' % ', '.join(vals)[:200],
                          r.page)
            continue
        if len(t.columns) < 3 and rest[0][0] == 0 and len(rest) >= 2:
            # Variable set sin tabla anidada: nombre | valor
            cur_set = rest[0][1].label()
        label_cell = rest[0][1]
        label = label_cell.label()
        for L in label_cell.lines:
            L.used = True
        parts = []
        for ci, c in rest[1:]:
            for L in c.lines:
                L.used = True
                parts.append(L.text.strip())
        value = ''
        for p in parts:
            if not value:
                value = p
            elif value.endswith(','):
                value += p
            else:
                value += ' ' + p
        m = re.match(r'^(.*?)\s*\(([^()]*)\)\s*$', label)
        var, vtype = (m.group(1).strip(), m.group(2).strip()) if m else (label, '')
        rep.variables.append((cur_set, var, vtype, value, label_cell.lines[0].page))


def _config_table(rep, t):
    h1, h2, h3 = t.path
    sub = ' / '.join(x for x in (h2, h3) if x)
    hdr = t.header.text if t.header is not None else ''
    for group, rest, r in _rows_records(t):
        g = ' / '.join(x for x in (hdr, group) if x)
        if not rest:
            continue
        if len(rest) == 1:
            ci, c = rest[0]
            vals = cell_items(c, t, ci)
            if ci == 0 or (group and ci == 1):
                rep.config.append((h1, sub, g, ' '.join(vals), '', r.page))
            else:
                rep.config.append((h1, sub, g, '', '\n'.join(vals), r.page))
                rep.issue('ADVERTENCIA', 'Configuration', 'Value without a field name in "%s": %s. It may be the '
                          'continuation of the previous row; check in the PDF.'
                          % (' / '.join(x for x in (h1, sub, g) if x), ', '.join(vals)[:200]), r.page)
            continue
        field = rest[0][1].label()
        for L in rest[0][1].lines:
            L.used = True
        vals = []
        for ci, c in rest[1:]:
            vals.extend(cell_items(c, t, ci))
        value = '\n'.join(vals)
        rep.config.append((h1, sub, g, field, value, r.page))
        if _section_key(h1) == 'policy information':
            rep.policy[field] = value
        elif _section_key(h1) == 'device targets':
            rep.devices.append(value)


# =============================================================================
# 4. VALIDACIÓN Y ANÁLISIS
# =============================================================================

def _validate(rep, lay):
    # Texto no utilizado (garantiza que no se pierde información)
    unused = [L for L in lay.all_lines if not L.used and L.text.strip()]
    rep.unused_lines = unused
    for L in unused[:200]:
        rep.issue('ERROR', CHECK_UNASSIGNED,
                  'PDF text that could not be placed in any table: "%s"' % L.text.strip()[:200], L.page)
    if len(unused) > 200:
        rep.issue('ERROR', CHECK_UNASSIGNED, '... and %d more lines.' % (len(unused) - 200))

    # Las filas partidas entre páginas se reconocen porque las filas alternan sombreado;
    # si el PDF no sigue ese patrón, la unión de filas no es confiable.
    # (En los 26 reportes reales probados no hay ningún par con el mismo sombreado.)
    if lay.same_shade_pairs >= 3:
        rep.issue('ADVERTENCIA', 'Report layout',
                  'Consecutive rows with the same shading: %d of %d. The PDF does not alternate the row background '
                  'as expected, so rows split across pages may have been joined wrongly. Check the rows at the '
                  'start of each page against the PDF.' % (lay.same_shade_pairs, lay.row_pairs))

    # Índice vs. secciones encontradas
    # Cada entrada del índice debe aparecer en el cuerpo, en el mismo orden y con el
    # mismo nivel; y cada título del cuerpo debe figurar en el índice.
    body = [(lvl, norm(t).lower()) for lvl, t, p in rep.headings]
    pos = 0
    missing = []
    matched = set()
    for lvl, title in rep.toc:
        key = norm(title).lower()
        found = False
        for j in range(pos, len(body)):
            if body[j] == (lvl, key):
                pos = j + 1
                matched.add(j)
                found = True
                break
        if not found:
            missing.append(title)
    if rep.toc:
        if missing:
            rep.issue('ERROR', 'Sections', 'Sections of the table of contents not found in the body (or at another '
                      'level): %s. The data of those sections may be missing or may have ended up in another section.'
                      % ', '.join(missing))
        else:
            rep.issue('OK', 'Sections', 'All sections of the table of contents were found in the report body: %d.'
                      % len(rep.toc))
        extra = [rep.headings[j] for j in range(len(body)) if j not in matched]
        if extra:
            rep.issue('ADVERTENCIA', 'Sections', 'Body titles not in the table of contents: %s.'
                      % ', '.join('"%s" (p. %s)' % (t, p) for lvl, t, p in extra[:10]))
    else:
        rep.issue('ADVERTENCIA', 'Sections', 'No table of contents was found to compare against.')

    # Reglas: numeración continua
    nums = [r.number for r in rep.rules if r.number is not None]
    if rep.rules:
        cnt = Counter(nums)
        dups = sorted(n for n, k in cnt.items() if k > 1)
        expected = list(range(1, len(nums) + 1))
        if dups:
            rep.issue('ERROR', 'Rules', 'Duplicate rule numbers: %s' % ', '.join(map(str, dups)))
        if sorted(nums) != expected:
            top = max(nums) if nums else 0
            missing_n = sorted(set(range(1, top + 1)) - set(nums))
            rep.issue('ERROR', 'Rules', 'The rule numbering is not continuous (expected 1 to %d). Missing: %s'
                      % (top, _ranges(missing_n) or '-'))
        elif nums != expected:
            rep.issue('ADVERTENCIA', 'Rules', 'The rules are not in numerical order.')
        else:
            rep.issue('OK', 'Rules', 'Rules with continuous numbering: %d, from 1 to %d.' % (len(nums), len(nums)))
        # campos por regla.  FMC omite TODAS las filas de logging cuando la regla no
        # registra conexiones, así que se validan por separado: bloque principal
        # idéntico en todas las reglas y bloque de logging completo o ausente.
        core_sets = Counter(tuple(k for k in r.fields if k not in LOGGING_FIELDS) for r in rep.rules)
        log_sets = Counter(tuple(k for k in r.fields if k in LOGGING_FIELDS) for r in rep.rules)
        core = core_sets.most_common(1)[0][0]
        nonempty = [s for s, n in log_sets.most_common() if s]
        logset = set(nonempty[0]) if nonempty else set()
        bad = 0
        nolog = 0
        for r in rep.rules:
            keys = list(r.fields.keys())
            kcore = [k for k in keys if k not in LOGGING_FIELDS]
            klog = set(k for k in keys if k in LOGGING_FIELDS)
            miss = [k for k in core if k not in kcore]
            extra = [k for k in kcore if k not in core]
            unknown = [k for k in keys if k not in KNOWN_RULE_FIELDS]
            if not klog:
                nolog += 1
            elif klog != logset:
                miss += sorted(logset - klog)
                extra += sorted(klog - logset)
            if miss or extra:
                bad += 1
                rep.issue('ADVERTENCIA', 'Rules', 'Rule %s (%s): missing fields [%s] / extra fields [%s] '
                          'compared with the other rules.' % (r.number, r.name, ', '.join(miss), ', '.join(extra)),
                          r.page)
            if unknown:
                rep.issue('ADVERTENCIA', 'Rules', 'Rule %s (%s): unrecognized fields [%s]. Check in the PDF '
                          'that they are not fragments of another cell.' % (r.number, r.name, ', '.join(unknown)), r.page)
            if not r.fields.get('Action'):
                rep.issue('ERROR', 'Rules', 'Rule %s (%s) without an action.' % (r.number, r.name), r.page)
        if not bad:
            rep.issue('OK', 'Rules', 'All rules have the same set of main fields: %d.' % len(core))
        if nolog:
            rep.issue('INFO', 'Rules', 'Rules that show no logging fields in the PDF (FMC omits them when the rule '
                      'does not log connections): %d. In the "%s" sheet they appear as "%s".'
                      % (nolog, SHEET_RULES, NOT_SHOWN))
    else:
        rep.issue('ADVERTENCIA', 'Rules', 'No rules were found in the report.')

    # Objetos duplicados
    seen = {}
    for o in rep.objects:
        key = (o.otype, o.name)
        if key in seen:
            rep.issue('ADVERTENCIA', 'Objects', 'Duplicate object in "%s": %s' % (o.otype, o.name), o.page)
        seen[key] = o
    if rep.merges:
        rep.issue('INFO', 'Page breaks', 'Cells split across two pages that were joined automatically: %d '
                  '(for example, page %d: %s).' % (len(rep.merges), rep.merges[0][0], rep.merges[0][1]))
    if not unused and not rep.bad_pages:
        rep.issue('OK', CHECK_UNASSIGNED, 'All the text of the PDF body was assigned to a sheet.')


def analyze(rep):
    """Tipos de grupo, resolución de miembros y uso de objetos en reglas."""
    by_name = {}
    for o in rep.objects:
        by_name.setdefault(o.name, []).append(o)

    def base_type(o):
        t = o.otype.lower()
        for k in ('network', 'port', 'url'):
            if t == k or t.startswith(k + ' '):
                return k.capitalize() if k != 'url' else 'URL'
        return None

    literal_type = _literal_type

    # 1) Re-unir líneas partidas por ancho SOLO si forman un nombre de objeto real
    known = set(by_name)
    joins, amb = [], []
    for r in rep.rules:
        for f in list(r.fields):
            vals = r.fields[f]
            if f == 'Comments':
                if vals:
                    r.fields[f] = ['\n'.join(vals)]
                continue
            new, j, a = rejoin_wrapped(vals, known)
            r.fields[f] = new
            joins.extend('rule %s, %s: "%s"' % (r.number, f, x) for x in j)
            amb.extend((r.number, f, x, y, p) for x, y, p in a)
    for o in rep.objects:
        if o.values and not o.attrs:
            new, j, a = rejoin_wrapped(o.values, known)
            o.values = new
            joins.extend('object %s: "%s"' % (o.name, x) for x in j)
            amb.extend(('object ' + o.name, '', x, y, p) for x, y, p in a)
    by_name = {}
    for o in rep.objects:
        by_name.setdefault(o.name, []).append(o)
    if joins:
        rep.issue('INFO', 'Split lines', 'Values the PDF split into two lines for lack of width that were joined '
                  'again because they match an object of the report: %d. %s'
                  % (len(joins), '; '.join(joins[:20])))
    # Un literal (IP/URL/puerto) o una entrada con prefijo FMC ("User:", "Group:",
    # "Realm:"...) nunca contiene espacios: esas parejas son valores distintos.
    amb = [a for a in amb if not literal_type(a[2]) and not literal_type(a[3])
           and not re.match(r'^[A-Za-z]+:\S', a[3])]
    for who, f, x, y, p in amb[:50]:
        rep.issue('ADVERTENCIA', 'Split lines',
                  '%s%s: the lines "%s" and "%s" could be a single value split by the column width; they were '
                  'left as two values. Check in the PDF.'
                  % (('rule %s' % who) if isinstance(who, int) else who, (', ' + f) if f else '', x, y), p)

    groups = [o for o in rep.objects if _section_key(o.otype) == 'object groups']
    gnames = set(g.name for g in groups)
    memo = {}

    def gtype(g, depth=0):
        if g.name in memo:
            return memo[g.name]
        if depth > 20:
            return None
        memo[g.name] = None
        votes = {}
        for m in g.values:
            ts = set()
            for o in by_name.get(m, []):
                if o is g:
                    continue
                t = base_type(o) or (gtype(o, depth + 1) if o.name in gnames else None)
                if t:
                    ts.add(t)
            if not ts:
                t = literal_type(m)
                if t:
                    ts.add(t)
            # un miembro cuyo nombre corresponde a objetos de distinto tipo no decide el tipo
            if len(ts) == 1:
                t = ts.pop()
                votes[t] = votes.get(t, 0) + 1
        res = max(votes.items(), key=lambda kv: kv[1])[0] if votes else None
        memo[g.name] = res
        return res

    for g in groups:
        t = gtype(g)
        g.subtype = 'Group of %s (inferred)' % t if t else 'Group (type not determined)'

    # Familia de cada objeto (Network / Port / URL, o None si no se sabe) para que un
    # nombre solo cuente como uso en los campos de regla de su mismo tipo (p. ej. la
    # aplicación "RDP" no es un uso del objeto de puerto "RDP").
    for o in rep.objects:
        fam = base_type(o) or (memo.get(o.name) if o.name in gnames else None)
        if fam is None and o.otype.startswith('Security Intelligence'):
            fam = 'URL' if 'URL' in o.otype else ('Network' if 'Network' in o.otype else None)
        o.family = fam

    def field_family(f):
        if f in _NET_FIELDS:
            return 'Network'
        if f in _PORT_FIELDS:
            return 'Port'
        if f in _URL_FIELDS:
            return 'URL'
        # campo conocido que no lleva objetos de red/puerto/URL, o campo desconocido (None)
        return '-' if f in KNOWN_RULE_FIELDS else None

    def compatible(fa, fb):
        return fa is None or fb is None or fa == fb

    # uso en reglas
    rule_refs = {}
    for r in rep.rules:
        for f, vals in r.fields.items():
            ff = field_family(f)
            for v in vals:
                rule_refs.setdefault(v, set()).add((r.number, ff))

    def rules_using(name, fam):
        return set(n for n, ff in rule_refs.get(name, ()) if n is not None and compatible(fam, ff))

    gfam = dict((g.name, g.family) for g in groups)
    parents = {}
    for g in groups:
        for m in g.values:
            parents.setdefault(m, set()).add(g.name)
    var_refs = {}
    for vset, var, vtype, value, page in rep.variables:
        for ref in re.findall(r'\$\{([^}]+)\}', value):
            var_refs.setdefault(ref, set()).add('%s/%s' % (vset, var))

    def ancestors(name, fam, seen=None):
        """Grupos que contienen al objeto (directa o indirectamente) y son de su mismo tipo."""
        seen = seen if seen is not None else set()
        for p in parents.get(name, ()):
            if p not in seen and compatible(fam, gfam.get(p)):
                seen.add(p)
                ancestors(p, fam if fam is not None else gfam.get(p), seen)
        return seen

    for o in rep.objects:
        o.rule_direct = sorted(rules_using(o.name, o.family))
        anc = ancestors(o.name, o.family)
        o.groups = sorted(p for p in parents.get(o.name, ()) if p in anc)
        via = set()
        for a in anc:
            via.update(rules_using(a, gfam.get(a)))
        o.rule_via_group = sorted(via - set(o.rule_direct))
        o.var_refs = sorted(var_refs.get(o.name, ()))
    rep.by_name = by_name
    rep.groups = groups

    # Elementos de reglas que no figuran como objeto (solo informativo)
    known = set(by_name)
    missing = {}
    for r in rep.rules:
        for f in ('Source Networks', 'Destination Networks', 'Original Client Networks',
                  'Source Ports', 'Destination Ports'):
            for v in r.fields.get(f, []):
                if v in known or v.lower() == 'any' or literal_type(v):
                    continue
                missing.setdefault(v, set()).add(r.number)
    if missing:
        sample = ', '.join('%s (rules %s)' % (k, ', '.join(str(x) for x in sorted(v)[:5]))
                           for k, v in sorted(missing.items())[:15])
        rep.issue('INFO', 'References', 'Names used in rules that are not in "Referenced Objects" (they may be '
                  'system objects or literals): %d. %s' % (len(missing), sample))


# =============================================================================
# 5. ESCRITOR XLSX MÍNIMO (sin dependencias)
# =============================================================================

ST_DEFAULT, ST_HEADER, ST_WRAP, ST_BOLD, ST_TITLE, ST_OK, ST_WARN, ST_ERR, ST_NUM, ST_INFO, ST_LINK = range(11)
# Caracteres que XML no admite (controles, sustitutos sueltos, U+FFFE/U+FFFF):
# se reemplazan por U+FFFD para que la p\u00e9rdida quede visible en la celda.
_XML_BAD = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]')
# Excel interpreta "_xHHHH_" dentro del texto como un car\u00e1cter escapado; el "_"
# que inicia esa secuencia se escribe como "_x005F_" para conservar el texto literal.
_XLSX_ESCAPE_LIKE = re.compile('_(?=x[0-9A-Fa-f]{4}_)')
MAX_CELL = 32767


def _esc(s):
    s = _XML_BAD.sub('\ufffd', s)
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')


def _esc_text(s):
    """Texto de celda (sharedStrings)."""
    return _esc(_XLSX_ESCAPE_LIKE.sub('_x005F_', s))


def col_letter(i):
    s = ''
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


class XlsxBook(object):
    def __init__(self, transformar=None):
        self.sheets = []
        self.sst = OrderedDict()
        self.truncated = 0
        # 1.2.0: callable(texto) -> texto que se aplica a toda cadena antes de la tabla de cadenas compartidas
        # (seudonimización y redacción de ConfigParser). Sin él, el libro es idéntico al de la 1.1.0.
        self.transformar = transformar
        self.application = 'fmc_acp_pdf_a_excel.py'   # docProps/app.xml (1.2.0: lo puede cambiar build_workbook)

    def _sid(self, s):
        if self.transformar is not None:
            s = self.transformar(s)
        if len(s) > MAX_CELL:
            s = s[:MAX_CELL - 60] + '\n[... TEXT TRUNCATED: exceeds the Excel limit ...]'
            self.truncated += 1
        if s not in self.sst:
            self.sst[s] = len(self.sst)
        return self.sst[s]

    def add_sheet(self, name, rows, widths=None, freeze_rows=1, autofilter=True, freeze_cols=0):
        name = re.sub(r'[\[\]:*?/\\]', '_', name)[:31]
        self.sheets.append((name, rows, widths or [], freeze_rows, autofilter, freeze_cols))

    def _sheet_xml(self, idx, rows, widths, freeze_rows, autofilter, freeze_cols):
        out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
               '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
               'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">']
        ncols = max([len(r) for r in rows] + [1])
        nrows = max(len(rows), 1)
        out.append('<dimension ref="A1:%s%d"/>' % (col_letter(ncols - 1), nrows))
        out.append('<sheetViews><sheetView workbookViewId="0"%s>' % (' tabSelected="1"' if idx == 0 else ''))
        if freeze_rows or freeze_cols:
            tl = '%s%d' % (col_letter(freeze_cols), freeze_rows + 1)
            pane = 'bottomRight' if (freeze_rows and freeze_cols) else ('bottomLeft' if freeze_rows else 'topRight')
            attrs = ''
            if freeze_cols:
                attrs += ' xSplit="%d"' % freeze_cols
            if freeze_rows:
                attrs += ' ySplit="%d"' % freeze_rows
            out.append('<pane%s topLeftCell="%s" activePane="%s" state="frozen"/>' % (attrs, tl, pane))
            out.append('<selection pane="%s" activeCell="%s" sqref="%s"/>' % (pane, tl, tl))
        out.append('</sheetView></sheetViews><sheetFormatPr defaultRowHeight="15"/>')
        if widths:
            out.append('<cols>')
            for i, w in enumerate(widths):
                if w:
                    out.append('<col min="%d" max="%d" width="%.1f" customWidth="1"/>' % (i + 1, i + 1, w))
            out.append('</cols>')
        out.append('<sheetData>')
        for ri, row in enumerate(rows, 1):
            cells = []
            for ci, v in enumerate(row):
                style = None
                if isinstance(v, tuple):
                    v, style = v
                if v is None or v == '':
                    if style:
                        cells.append('<c r="%s%d" s="%d"/>' % (col_letter(ci), ri, style))
                    continue
                ref = '%s%d' % (col_letter(ci), ri)
                if isinstance(v, bool):
                    v = 'Yes' if v else 'No'
                if isinstance(v, (int, float)):
                    s = style if style is not None else ST_NUM
                    cells.append('<c r="%s" s="%d"><v>%s</v></c>' % (ref, s, repr(v) if isinstance(v, float) else v))
                else:
                    s = style if style is not None else ST_WRAP
                    cells.append('<c r="%s" s="%d" t="s"><v>%d</v></c>' % (ref, s, self._sid(str(v))))
            out.append('<row r="%d">%s</row>' % (ri, ''.join(cells)))
        out.append('</sheetData>')
        if autofilter and len(rows) >= 1 and ncols > 0:
            out.append('<autoFilter ref="A%d:%s%d"/>' % (freeze_rows or 1, col_letter(ncols - 1), nrows))
        out.append('<pageMargins left="0.5" right="0.5" top="0.75" bottom="0.75" header="0.3" footer="0.3"/>')
        out.append('</worksheet>')
        return ''.join(out)

    def to_bytes(self):
        """El .xlsx completo en memoria (1.2.0)."""
        sheet_xml = [self._sheet_xml(i, *s[1:]) for i, s in enumerate(self.sheets)]
        n = len(self.sheets)
        ct = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
              '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
              '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
              '<Default Extension="xml" ContentType="application/xml"/>'
              '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>']
        for i in range(n):
            ct.append('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % (i + 1))
        ct.append('<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                  '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
                  '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
                  '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
                  '</Types>')
        rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
                '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>'
                '</Relationships>')
        wb = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
              '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
              'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
              '<bookViews><workbookView activeTab="0"/></bookViews><sheets>']
        for i, s in enumerate(self.sheets):
            wb.append('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (_esc(s[0]), i + 1, i + 1))
        wb.append('</sheets>')
        names = []
        for i, s in enumerate(self.sheets):
            name, rows, widths, fr, af, fc = s
            if af and rows:
                ncols = max(len(r) for r in rows)
                names.append('<definedName name="_xlnm._FilterDatabase" localSheetId="%d" hidden="1">\'%s\'!$A$%d:$%s$%d</definedName>'
                             % (i, _esc(name.replace("'", "''")), fr or 1, col_letter(ncols - 1), len(rows)))
        if names:
            wb.append('<definedNames>%s</definedNames>' % ''.join(names))
        wb.append('</workbook>')
        wbrels = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                  '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">']
        for i in range(n):
            wbrels.append('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>' % (i + 1, i + 1))
        wbrels.append('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' % (n + 1))
        wbrels.append('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>' % (n + 2))
        wbrels.append('</Relationships>')
        sst = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
               '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="%d" uniqueCount="%d">'
               % (len(self.sst), len(self.sst))]
        for s in self.sst:
            sst.append('<si><t xml:space="preserve">%s</t></si>' % _esc_text(s))
        sst.append('</sst>')
        now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
                'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                '<dc:title>Access Control Policy extraction (FMC)</dc:title>'
                '<dc:creator>fmc_acp %s</dc:creator>'
                '<dcterms:created xsi:type="dcterms:W3CDTF">%s</dcterms:created>'
                '<dcterms:modified xsi:type="dcterms:W3CDTF">%s</dcterms:modified>'
                '</cp:coreProperties>' % (__version__, now, now))
        app = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
               '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
               'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
               '<Application>%s</Application></Properties>' % _esc(self.application))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('[Content_Types].xml', ''.join(ct))
            z.writestr('_rels/.rels', rels)
            z.writestr('docProps/core.xml', core)
            z.writestr('docProps/app.xml', app)
            z.writestr('xl/workbook.xml', ''.join(wb))
            z.writestr('xl/_rels/workbook.xml.rels', ''.join(wbrels))
            z.writestr('xl/styles.xml', _STYLES)
            z.writestr('xl/sharedStrings.xml', ''.join(sst))
            for i, x in enumerate(sheet_xml):
                z.writestr('xl/worksheets/sheet%d.xml' % (i + 1), x)
        return buf.getvalue()

    def save(self, path):
        data = self.to_bytes()
        tmp = path + '.tmp'
        try:
            with open(_lp(tmp), 'wb') as fh:
                fh.write(data)
            os.replace(_lp(tmp), _lp(path))
        except BaseException:
            # no dejar un .tmp a medias, ni uno completo junto a un .xlsx desactualizado
            try:
                os.remove(_lp(tmp))
            except OSError:
                pass
            raise


_STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    '<fonts count="8">'
    '<font><sz val="10"/><name val="Calibri"/><family val="2"/></font>'
    '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/><family val="2"/></font>'
    '<font><b/><sz val="10"/><name val="Calibri"/><family val="2"/></font>'
    '<font><b/><sz val="14"/><color rgb="FF1F4E78"/><name val="Calibri"/><family val="2"/></font>'
    '<font><b/><sz val="10"/><color rgb="FF006100"/><name val="Calibri"/><family val="2"/></font>'
    '<font><b/><sz val="10"/><color rgb="FF9C5700"/><name val="Calibri"/><family val="2"/></font>'
    '<font><b/><sz val="10"/><color rgb="FF9C0006"/><name val="Calibri"/><family val="2"/></font>'
    '<font><sz val="10"/><color rgb="FF1F4E78"/><name val="Calibri"/><family val="2"/></font>'
    '</fonts>'
    '<fills count="7">'
    '<fill><patternFill patternType="none"/></fill>'
    '<fill><patternFill patternType="gray125"/></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FF1F4E78"/><bgColor indexed="64"/></patternFill></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFC6EFCE"/><bgColor indexed="64"/></patternFill></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFFFEB9C"/><bgColor indexed="64"/></patternFill></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFFFC7CE"/><bgColor indexed="64"/></patternFill></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFDDEBF7"/><bgColor indexed="64"/></patternFill></fill>'
    '</fills>'
    '<borders count="2">'
    '<border><left/><right/><top/><bottom/><diagonal/></border>'
    '<border><left style="thin"><color rgb="FFBFBFBF"/></left><right style="thin"><color rgb="FFBFBFBF"/></right>'
    '<top style="thin"><color rgb="FFBFBFBF"/></top><bottom style="thin"><color rgb="FFBFBFBF"/></bottom><diagonal/></border>'
    '</borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="11">'
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
    '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>'
    '<xf numFmtId="49" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '<xf numFmtId="0" fontId="2" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '<xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
    '<xf numFmtId="0" fontId="4" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '<xf numFmtId="0" fontId="5" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '<xf numFmtId="0" fontId="6" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '<xf numFmtId="1" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="top"/></xf>'
    '<xf numFmtId="0" fontId="7" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '<xf numFmtId="49" fontId="7" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '</cellXfs>'
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
    '</styleSheet>')


# =============================================================================
# 6. ARMADO DEL LIBRO DE EXCEL
# =============================================================================

# 1.6.1 (EN-F2): textos del libro de la extracción (los lee Netcap y el operador). El nivel ADVERTENCIA se guarda así
# (lo leen manejador_acp y la comparación) y se muestra como WARNING.
SHEET_RULES, SHEET_RULES_DETAIL, SHEET_CONFIG, SHEET_VALIDATION = 'ACP rules', 'Rules (detail)', 'Configuration', \
    'Validation'
PDF_PAGE = 'PDF page'
NOT_SHOWN = '(not shown)'
LEVEL_TEXT = {'ADVERTENCIA': 'WARNING'}
CHECK_INTEGRITY, CHECK_UNASSIGNED = 'PDF integrity', 'Unassigned text'


def _hdr(cols):
    return [(c, ST_HEADER) for c in cols]


def _level_style(level):
    return {'OK': ST_OK, 'INFO': ST_INFO, 'ADVERTENCIA': ST_WARN, 'ERROR': ST_ERR}.get(level, ST_WRAP)


def _ranges(nums):
    """[1,2,3,7,9,10] -> '1-3, 7, 9-10'. None (regla sin número) se indica aparte."""
    nums = list(nums)
    unnumbered = any(n is None for n in nums)
    nums = sorted(set(n for n in nums if n is not None))
    out = []
    i = 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        out.append(str(nums[i]) if i == j else '%d-%d' % (nums[i], nums[j]))
        i = j + 1
    if unnumbered:
        out.append('(rule without a number)')
    return ', '.join(out)


def rule_field_order(rules):
    order = []
    for r in rules:
        for f in r.fields:
            if f not in order:
                order.append(f)
    known = [f for f in KNOWN_RULE_FIELDS if f in order]
    # respeta el orden del reporte; los campos desconocidos van en su posición de aparición
    return order if order else known


def expand_value(field, v):
    """Separa listas compactas (p. ej. 'User:a,b,c') en elementos individuales."""
    m = re.match(r'^([A-Za-z ]+):(.+)$', v)
    if field == 'Users' and m and ',' in m.group(2):
        pre = m.group(1)
        return ['%s:%s' % (pre, x.strip()) for x in m.group(2).split(',') if x.strip()]
    return [v]


def status_of(rep):
    levels = set(i.level for i in rep.issues)
    if 'ERROR' in levels:
        return 'ERROR', ST_ERR, 'WITH ERRORS – review the "%s" sheet before using the data' % SHEET_VALIDATION
    if 'ADVERTENCIA' in levels:
        return 'ADVERTENCIA', ST_WARN, 'WITH WARNINGS – review the "%s" sheet' % SHEET_VALIDATION
    return 'OK', ST_OK, 'OK – extraction complete and verified'


_TRUNC_CHECK = 'Excel limit'


def _long_cells(rows):
    """Cantidad de celdas de texto que superan el límite de Excel (32.767 caracteres)."""
    n = 0
    for row in rows:
        for v in row:
            if isinstance(v, tuple):
                v = v[0]
            if isinstance(v, str) and len(v) > MAX_CELL:
                n += 1
    return n


def _note_truncation(owner, sheets):
    """Registra como ADVERTENCIA las celdas que se truncarán al guardar.

    Se llama ANTES de armar las hojas Resumen y Validación para que el estado
    global y el conteo de controles reflejen el truncamiento.  Es idempotente:
    si el libro se vuelve a generar, el aviso no se duplica."""
    owner.issues = [i for i in owner.issues if i.check != _TRUNC_CHECK]
    per_sheet = [(s[0], _long_cells(s[1])) for s in sheets]
    total = sum(n for _, n in per_sheet)
    if total:
        owner.issues.append(Issue(
            'ADVERTENCIA', _TRUNC_CHECK,
            'Cells over the Excel limit of 32,767 characters that were truncated (they end with '
            '"[... TEXT TRUNCATED: exceeds the Excel limit ...]"): %d; the full text is in the PDF. '
            'Sheets: %s.' % (total, ', '.join('%s (%d)' % (name, n) for name, n in per_sheet if n))))
    return total


_RESUMEN_MAX = 4000


def build_workbook(rep, out_path=None, transformar=None, herramienta=None):
    """Arma el libro; lo guarda en out_path si se indica (1.2.0: opcional) y devuelve el XlsxBook.

    herramienta (1.2.0): texto de la fila "Herramienta" de la hoja Resumen y de docProps/app.xml; sin él, el de la
    1.1.0 (fmc_acp_pdf_a_excel.py)."""
    book = XlsxBook(transformar)
    if herramienta:
        book.application = herramienta
    fields = rule_field_order(rep.rules)
    data = []    # hojas de datos: (nombre, filas, anchos, opciones); van después de Resumen

    # ---- Reglas ACP ----------------------------------------------------------------
    widths = [6, 14, 34]
    head = ['#', 'Category', 'Rule name']
    for f in fields:
        head.append(f)
        if f in ('Users', 'Comments'):
            widths.append(45)
        elif f in ('Source Networks', 'Destination Networks', 'Destination Ports', 'Source Ports', 'URLs',
                   'Applications', 'Application Filters'):
            widths.append(28)
        elif f.startswith('Log ') or f.startswith('Send ') or f in ('Safe Search', 'Youtube EDU'):
            widths.append(12)
        else:
            widths.append(18)
    head += [PDF_PAGE]
    widths += [10]
    rows = [_hdr(head)]
    for r in rep.rules:
        row = [r.number if r.number is not None else '', r.category, r.name]
        for f in fields:
            row.append('\n'.join(r.fields.get(f, [])) if f in r.fields else NOT_SHOWN)
        row.append(_ranges(r.pages))
        rows.append(row)
    data.append((SHEET_RULES, rows, widths, dict(freeze_rows=1, freeze_cols=3)))

    # ---- Reglas (detalle) -------------------------------------------------------------
    rows = [_hdr(['#', 'Category', 'Rule name', 'Action', 'Field', 'Value', PDF_PAGE])]
    for r in rep.rules:
        action = ', '.join(r.fields.get('Action', []))
        for f in fields:
            if f not in r.fields:
                continue
            vals = r.fields[f]
            if not vals:
                rows.append([r.number, r.category, r.name, action, f, '', r.page])
            for v in vals:
                for e in expand_value(f, v):
                    rows.append([r.number, r.category, r.name, action, f, e, r.page])
    data.append((SHEET_RULES_DETAIL, rows, [6, 14, 34, 12, 26, 60, 10], {}))

    # ---- Objetos ------------------------------------------------------------------------
    rows = [_hdr(['Type', 'Subtype', 'Name', 'Value(s) / Members', 'Number of values',
                  'Rules that use it (direct)', 'Rules that use it (via group)', 'Contained in groups',
                  'Referenced in Variable Sets', PDF_PAGE])]
    for o in rep.objects:
        rows.append([o.otype, o.subtype, o.name, '\n'.join(o.values), len(o.values),
                     _ranges(o.rule_direct), _ranges(o.rule_via_group), '\n'.join(o.groups),
                     '\n'.join(o.var_refs), o.page])
    # Variable sets como objetos
    vsets = OrderedDict()
    for vset, var, vtype, value, page in rep.variables:
        vsets.setdefault(vset, []).append((var, vtype, value, page))
    for vset, items in vsets.items():
        refs = [r.number for r in rep.rules if vset in r.fields.get('Variable Set', [])]
        rows.append(['Variable Sets', 'Variable Set', vset,
                     '\n'.join('%s (%s) = %s' % (v, t, val) if t else '%s = %s' % (v, val) for v, t, val, p in items),
                     len(items), _ranges(refs), '', '', '', items[0][3]])
    data.append(('Objects', rows, [22, 24, 34, 50, 10, 22, 22, 26, 22, 10], dict(freeze_cols=3)))

    # ---- Miembros de grupos ------------------------------------------------------------
    rows = [_hdr(['Group', 'Group type', 'Member', 'Member type', 'Member value', PDF_PAGE])]
    for g in getattr(rep, 'groups', []):
        for m in g.values:
            objs = [o for o in rep.by_name.get(m, []) if o is not g]
            # si hay objetos de distinto tipo con ese nombre, se prefiere el del tipo del grupo
            gf = getattr(g, 'family', None)
            objs.sort(key=lambda o: 0 if (gf is None or getattr(o, 'family', None) in (None, gf)) else 1)
            if gf is None and len(set(getattr(o, 'family', None) for o in objs)) > 1:
                # nombre compartido por objetos de distinto tipo y grupo de tipo desconocido
                mt = 'Ambiguous: ' + ' / '.join(o.subtype or o.otype for o in objs)
                mv = '\n'.join('%s: %s' % (o.subtype or o.otype, ', '.join(o.values)) for o in objs)
            elif objs:
                o = objs[0]
                mt = o.subtype or o.otype
                mv = '\n'.join(o.values)
            else:
                mt = '(literal value)'
                mv = m
            rows.append([g.name, g.subtype, m, mt, mv, g.page])
    data.append(('Group members', rows, [32, 26, 36, 26, 40, 10], {}))

    # ---- Variable Sets ---------------------------------------------------------------------
    rows = [_hdr(['Variable Set', 'Variable', 'Type', 'Value', 'Number of elements', PDF_PAGE])]
    for vset, var, vtype, value, page in rep.variables:
        n = len([x for x in value.split(',') if x.strip()]) if value else 0
        rows.append([vset, var, vtype, value, n, page])
    data.append(('Variable Sets', rows, [18, 22, 12, 90, 12, 10], {}))

    # ---- Configuración ---------------------------------------------------------------------
    rows = [_hdr(['Section', 'Subsection', 'Group', 'Field', 'Value', PDF_PAGE])]
    for c in rep.config:
        rows.append(list(c))
    data.append((SHEET_CONFIG, rows, [26, 34, 28, 44, 60, 10], {}))

    # El truncamiento se registra antes de calcular el estado que muestran
    # Resumen y Validación.
    _note_truncation(rep, data)
    status, sstyle, stext = status_of(rep)

    # ---- Resumen ----------------------------------------------------------------
    rows = [[('Access Control Policy extraction – Cisco FMC', ST_TITLE)], []]

    def kv(k, v, style=None):
        rows.append([(k, ST_BOLD), (v, style) if style is not None else v])

    def kv_conf(k, v):
        # Datos que también están completos en la hoja Configuración: en el Resumen se
        # acortan de forma explícita en lugar de dejar que Excel los trunque.
        if isinstance(v, str) and len(v) > _RESUMEN_MAX:
            cut = v.rfind('\n', 0, _RESUMEN_MAX)
            v = v[:cut if cut > 0 else _RESUMEN_MAX] + '\n… (full list in the "%s" sheet)' % SHEET_CONFIG
        kv(k, v)
    kv('Validation result', stext, sstyle)
    kv('PDF file', os.path.basename(rep.source))
    kv('PDF path', rep.source)
    kv('PDF SHA-256', rep.sha256)
    kv('Size (bytes)', rep.size)
    kv('PDF pages', rep.npages)
    kv('PDF generation date', rep.created or '(not available)')
    kv('Extraction date', datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    kv('Tool', herramienta or 'fmc_acp_pdf_a_excel.py v%s' % __version__)
    rows.append([])
    rows.append([('Policy', ST_HEADER), ('', ST_HEADER)])
    if rep.cover:
        kv('Report title', rep.cover[0])
    for k, v in rep.policy.items():
        kv_conf(k, v)
    kv_conf('Assigned devices', '\n'.join(rep.devices) if rep.devices else '(none)')
    da = [c for c in rep.config if _section_key(c[0]) == 'default action' and c[3] == 'Default Action']
    if da:
        kv('Default action', da[0][4])
    rows.append([])
    rows.append([('Rules', ST_HEADER), ('', ST_HEADER)])
    kv('Total rules', len(rep.rules))
    cats = OrderedDict()
    acts = OrderedDict()
    for r in rep.rules:
        cats[r.category] = cats.get(r.category, 0) + 1
        a = ', '.join(r.fields.get('Action', [])) or '(no action)'
        acts[a] = acts.get(a, 0) + 1
    for c, n in cats.items():
        kv('  Category: %s' % c, n)
    for a, n in acts.items():
        kv('  Action: %s' % a, n)
    rows.append([])
    rows.append([('Referenced objects', ST_HEADER), ('', ST_HEADER)])
    kv('Total objects', len(rep.objects))
    types = OrderedDict()
    for o in rep.objects:
        types[o.otype] = types.get(o.otype, 0) + 1
    for t, n in types.items():
        kv('  %s' % t, n)
    kv('Variables (Variable Sets)', len(rep.variables))
    rows.append([])
    rows.append([(SHEET_VALIDATION, ST_HEADER), ('', ST_HEADER)])
    for lvl in ('ERROR', 'ADVERTENCIA', 'INFO', 'OK'):
        n = sum(1 for i in rep.issues if i.level == lvl)
        kv('%s checks' % LEVEL_TEXT.get(lvl, lvl), n, _level_style(lvl) if n else None)
    rows.append([])
    rows.append([('Reading notes', ST_HEADER), ('', ST_HEADER)])
    kv('Multiple values', 'Each PDF value goes on its own line inside the cell. The "%s" sheet has one row per '
       'value for easy filtering (e.g. all the rules that use an object).' % SHEET_RULES_DETAIL)
    kv(NOT_SHOWN, 'The field does not appear in the PDF for that rule. FMC omits all the logging fields when the '
       'rule does not log connections.')
    kv('Empty cell', 'The field appears in the PDF but without a value (e.g. "Time Range" or "File Policy" not '
       'assigned).')
    kv(PDF_PAGE, 'Page number of the PDF file (the one the viewer shows), not the one printed at the bottom.')
    kv('Integrity', 'The SHA-256 identifies the exact PDF the information was extracted from (audit evidence).')
    book.add_sheet('Summary', rows, [34, 100], freeze_rows=0, autofilter=False)
    for name, rows, widths, opts in data:
        book.add_sheet(name, rows, widths, **opts)

    # ---- Validación ------------------------------------------------------------------------
    rows = [_hdr(['Level', 'Check', 'Detail', PDF_PAGE])]
    order = {'ERROR': 0, 'ADVERTENCIA': 1, 'INFO': 2, 'OK': 3}
    for i in sorted(rep.issues, key=lambda x: order.get(x.level, 9)):
        rows.append([(LEVEL_TEXT.get(i.level, i.level), _level_style(i.level)), i.check, i.detail,
                     i.page if i.page else ''])
    book.add_sheet(SHEET_VALIDATION, rows, [14, 22, 110, 10])
    if out_path is not None:
        book.save(out_path)
    return book


def build_workbook_bytes(rep, transformar=None, herramienta=None):
    """(bytes del .xlsx, XlsxBook) sin tocar el disco (1.2.0)."""
    book = build_workbook(rep, None, transformar, herramienta)
    return book.to_bytes(), book


# =============================================================================
# 7. COMPARACIÓN DE DOS REPORTES
# =============================================================================

_DISABLE_MARK = re.compile(r'[\s_-]*[\(\[]\s*disabled?\s*[\)\]]\s*$|[\s_-]+disabled?\s*$', re.I)


_HOW_NORM = 'nombre sin marca "disable" ni mayúsculas'


def _norm_rule_name(n):
    """Nombre sin la(s) marca(s) '(disable)' que algunos equipos agregan al deshabilitar."""
    n = n or ''
    prev = None
    while prev != n:
        prev, n = n, _DISABLE_MARK.sub('', n)
    return re.sub(r'\s+', ' ', n).strip().lower()


def _ms_diff(old, new):
    """Diferencia de multiconjuntos conservando el orden: (agregados, eliminados)."""
    pend = Counter(old)
    added = []
    for v in new:
        if pend[v] > 0:
            pend[v] -= 1
        else:
            added.append(v)
    pend = Counter(new)
    removed = []
    for v in old:
        if pend[v] > 0:
            pend[v] -= 1
        else:
            removed.append(v)
    return added, removed


def _lis(seq):
    """Índices de una subsecuencia creciente de longitud máxima de seq."""
    import bisect
    tails, tidx = [], []
    prev = [-1] * len(seq)
    for i, x in enumerate(seq):
        j = bisect.bisect_left(tails, x)
        if j == len(tails):
            tails.append(x)
            tidx.append(i)
        else:
            tails[j] = x
            tidx[j] = i
        prev[i] = tidx[j - 1] if j else -1
    out = set()
    k = tidx[-1] if tidx else -1
    while k >= 0:
        out.add(k)
        k = prev[k]
    return out


def _rvals(rule, field):
    out = []
    for v in rule.fields.get(field, []):
        out.extend(expand_value(field, v))
    return out


def _rule_sig(r):
    return (r.category, tuple((f, tuple(sorted(_rvals(r, f)))) for f in sorted(r.fields)))


def _keyed(items, keyf):
    """OrderedDict (clave, n-ésima aparición) -> elemento; soporta claves repetidas."""
    seen = Counter()
    out = OrderedDict()
    for it in items:
        k = keyf(it)
        out[(k, seen[k])] = it
        seen[k] += 1
    return out


class RuleDiff(object):
    def __init__(self, a, b, how):
        self.a, self.b, self.how = a, b, how
        self.changes = []         # (campo, cambio, valor)
        self.moved = False
        self.sort_key = 0.0

    @property
    def kind(self):
        if self.a is None:
            return 'Agregada'
        if self.b is None:
            return 'Eliminada'
        parts = []
        if self.a.name != self.b.name:
            parts.append('Renombrada')
        if any(c[0] != 'Nombre' for c in self.changes):
            parts.append('Modificada')
        if self.moved:
            parts.append('Movida')
        if not parts:
            return 'Sin cambios'
        return ' y '.join([parts[0]] + [p.lower() for p in parts[1:]]) if len(parts) <= 2 else \
            '%s, %s y %s' % (parts[0], parts[1].lower(), parts[2].lower())

    def summary(self):
        if self.a is None or self.b is None:
            r = self.b or self.a
            return 'Acción: %s' % ', '.join(r.fields.get('Action', [])) if r.fields.get('Action') else ''
        parts = OrderedDict()
        kinds = OrderedDict()
        for f, c, v in self.changes:
            if c == 'Modificado':
                txt = v
            elif c == 'Agregado':
                txt = '+' + v
            elif c == 'Eliminado':
                txt = '-' + v
            elif c == 'Campo nuevo':
                txt = '(campo nuevo) ' + v.replace('\n', ', ')
            else:
                txt = '(ya no figura; antes: %s)' % v.replace('\n', ', ')
            parts.setdefault(f, []).append(txt)
            kinds.setdefault(f, set()).add(c)
        logf = [f for f in parts if f in LOGGING_FIELDS]
        head, mid, body = [], [], []
        if logf and all(kinds[f] == set(['Campo nuevo']) for f in logf):
            mid.append('Logging: los campos de logging ahora figuran (la regla registra conexiones)')
            parts = OrderedDict((f, t) for f, t in parts.items() if f not in logf)
        elif logf and all(kinds[f] == set(['Campo ya no figura']) for f in logf):
            mid.append('Logging: los campos de logging ya no figuran (la regla dejó de registrar conexiones)')
            parts = OrderedDict((f, t) for f, t in parts.items() if f not in logf)
        if self.moved:
            mid.append('Posición: %s → %s (cambió su orden relativo)' % (self.a.number, self.b.number))
        for f, t in parts.items():
            more = ' ... (+%d más)' % (len(t) - 25) if len(t) > 25 else ''
            (head if f in ('Nombre', 'Categoría') else body).append('%s: %s%s' % (f, ', '.join(t[:25]), more))
        return '\n'.join(head + mid + body)


def _diff_rule_pair(a, b):
    ch = []
    if a.name != b.name:
        note = ''
        if _norm_rule_name(a.name) == _norm_rule_name(b.name):
            if _DISABLE_MARK.search(b.name) and not _DISABLE_MARK.search(a.name):
                note = ' (se agregó la marca "disable" al nombre)'
            elif _DISABLE_MARK.search(a.name) and not _DISABLE_MARK.search(b.name):
                note = ' (se quitó la marca "disable" del nombre)'
        ch.append(('Nombre', 'Modificado', '%s → %s%s' % (a.name, b.name, note)))
    if a.category != b.category:
        ch.append(('Categoría', 'Modificado', '%s → %s' % (a.category, b.category)))
    for f in list(b.fields) + [x for x in a.fields if x not in b.fields]:
        ina, inb = f in a.fields, f in b.fields
        va, vb = _rvals(a, f), _rvals(b, f)
        if ina and not inb:
            ch.append((f, 'Campo ya no figura', '\n'.join(va) or '(vacío)'))
        elif inb and not ina:
            ch.append((f, 'Campo nuevo', '\n'.join(vb) or '(vacío)'))
        else:
            added, removed = _ms_diff(va, vb)
            if not added and not removed:
                continue
            if len(va) <= 1 and len(vb) <= 1:
                ch.append((f, 'Modificado', '%s → %s' % (va[0] if va else '(vacío)', vb[0] if vb else '(vacío)')))
            else:
                for v in removed:
                    ch.append((f, 'Eliminado', v))
                for v in added:
                    ch.append((f, 'Agregado', v))
    return ch


def _order_key(rep):
    """Clave cronológica: 'Last Modified' de la política y fecha de generación del PDF."""
    lm = rep.policy.get('Last Modified', '') or ''
    m = re.search(r'(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?)', lm)
    return (m.group(1).replace('T', ' ') if m else '', rep.created or '')


class Comparison(object):
    def __init__(self, a, b):
        self.a, self.b = a, b
        self.rules = []          # RuleDiff (todas, incluidas las sin cambios)
        self.objects = []        # filas
        self.variables = []
        self.config = []
        self.issues = []

    def issue(self, level, check, detail):
        self.issues.append(Issue(level, check, detail))

    def count(self, kind_word):
        return sum(1 for d in self.rules if kind_word in d.kind)


def compare_reports(a, b):
    """Compara el reporte anterior (a) con el nuevo (b)."""
    cmp_ = Comparison(a, b)
    # ---- Reglas: emparejamiento ----------------------------------------------
    # 1) mismo nombre. El FMC permite nombres repetidos: en ese caso se emparejan
    #    primero las reglas de contenido idéntico y después las más parecidas
    #    (menos cambios), nunca solo por orden de aparición.
    ga, gb = OrderedDict(), OrderedDict()
    for r in a.rules:
        ga.setdefault(r.name, []).append(r)
    for r in b.rules:
        gb.setdefault(r.name, []).append(r)
    pairs = []
    ambiguous = []
    for name, la in ga.items():
        lb = gb.get(name)
        if not lb:
            continue
        if len(la) == 1 and len(lb) == 1:
            pairs.append((la[0], lb[0], 'nombre'))
            continue
        la, lb = list(la), list(lb)
        for ra in list(la):
            sig = _rule_sig(ra)
            for rb in lb:
                if _rule_sig(rb) == sig:
                    pairs.append((ra, rb, 'nombre repetido, contenido idéntico'))
                    la.remove(ra)
                    lb.remove(rb)
                    break
        while la and lb:
            _, _, i, j = min((len(_diff_rule_pair(x, y)), abs(i - j), i, j)
                             for i, x in enumerate(la) for j, y in enumerate(lb))
            pairs.append((la.pop(i), lb.pop(j), 'nombre repetido, mayor parecido'))
            ambiguous.append(name)
    paired = set(id(p[0]) for p in pairs) | set(id(p[1]) for p in pairs)
    una = [r for r in a.rules if id(r) not in paired]
    unb = [r for r in b.rules if id(r) not in paired]
    # 2) mismo nombre sin la marca "(disable)" (solo si es inequívoco)
    na = Counter(_norm_rule_name(r.name) for r in una)
    nb = Counter(_norm_rule_name(r.name) for r in unb)
    byn = dict((_norm_rule_name(r.name), r) for r in unb if nb[_norm_rule_name(r.name)] == 1)
    rest_a = []
    for r in una:
        n = _norm_rule_name(r.name)
        if na[n] == 1 and n in byn:
            pairs.append((r, byn.pop(n), _HOW_NORM))
        else:
            rest_a.append(r)
    used_b = set(id(p[1]) for p in pairs)
    unb = [r for r in unb if id(r) not in used_b]
    # 3) contenido idéntico (regla renombrada)
    bysig = OrderedDict()
    for r in unb:
        bysig.setdefault(_rule_sig(r), []).append(r)
    removed = []
    for r in rest_a:
        lst = bysig.get(_rule_sig(r))
        if lst:
            pairs.append((r, lst.pop(0), 'contenido idéntico'))
        else:
            removed.append(r)
    used_b = set(id(p[1]) for p in pairs)
    added = [r for r in b.rules if id(r) not in used_b]

    pos_a = dict((id(r), i) for i, r in enumerate(a.rules))
    pos_b = dict((id(r), i) for i, r in enumerate(b.rules))
    pairs.sort(key=lambda p: pos_a[id(p[0])])
    keep = _lis([pos_b[id(p[1])] for p in pairs])
    diffs = []
    for i, (ra, rb, how) in enumerate(pairs):
        d = RuleDiff(ra, rb, how)
        d.changes = _diff_rule_pair(ra, rb)
        d.moved = i not in keep
        d.sort_key = pos_b[id(rb)]
        diffs.append(d)
    # Ubicar las eliminadas justo después de su regla anterior (en A) que sigue existiendo
    matched_b_of_a = dict((id(p[0]), pos_b[id(p[1])]) for p in pairs)
    for r in removed:
        anchor = -1.0
        for j in range(pos_a[id(r)] - 1, -1, -1):
            prev = a.rules[j]
            if id(prev) in matched_b_of_a:
                anchor = matched_b_of_a[id(prev)]
                break
        d = RuleDiff(r, None, None)
        d.sort_key = anchor + 0.5 + pos_a[id(r)] * 1e-6
        diffs.append(d)
    for r in added:
        d = RuleDiff(None, r, None)
        d.sort_key = pos_b[id(r)]
        diffs.append(d)
    diffs.sort(key=lambda d: d.sort_key)
    cmp_.rules = diffs

    # ---- Objetos --------------------------------------------------------------
    oa = _keyed(a.objects, lambda o: (o.otype, o.name))
    ob = _keyed(b.objects, lambda o: (o.otype, o.name))
    for k in list(ob.keys()) + [k for k in oa if k not in ob]:
        x, y = oa.get(k), ob.get(k)
        if x is None:
            cmp_.objects.append(('Agregado', y.otype, y.name, '\n'.join(y.values), '', '', '\n'.join(y.values),
                                 _ranges(getattr(y, 'rule_direct', [])), y.page))
        elif y is None:
            cmp_.objects.append(('Eliminado', x.otype, x.name, '', '\n'.join(x.values), '\n'.join(x.values), '',
                                 _ranges(getattr(x, 'rule_direct', [])), x.page))
        else:
            ad, rm = _ms_diff(x.values, y.values)
            if ad or rm:
                cmp_.objects.append(('Modificado', y.otype, y.name, '\n'.join(ad), '\n'.join(rm),
                                     '\n'.join(x.values), '\n'.join(y.values),
                                     _ranges(getattr(y, 'rule_direct', [])), y.page))

    # ---- Variable Sets ----------------------------------------------------------
    def vitems(v):
        return [t.strip() for t in v.split(',') if t.strip()]
    va = _keyed(a.variables, lambda v: (v[0], v[1]))
    vb = _keyed(b.variables, lambda v: (v[0], v[1]))
    for k in list(vb.keys()) + [k for k in va if k not in vb]:
        x, y = va.get(k), vb.get(k)
        if x is None:
            cmp_.variables.append(('Agregada', y[0], y[1], y[2], ', '.join(vitems(y[3])), '', '', y[3]))
        elif y is None:
            cmp_.variables.append(('Eliminada', x[0], x[1], x[2], '', ', '.join(vitems(x[3])), x[3], ''))
        else:
            ad, rm = _ms_diff(vitems(x[3]), vitems(y[3]))
            tchg = x[2] != y[2]
            if ad or rm or tchg:
                tipo = y[2] if not tchg else '%s → %s' % (x[2], y[2])
                cmp_.variables.append(('Modificada', y[0], y[1], tipo, ', '.join(ad), ', '.join(rm), x[3], y[3]))

    # ---- Configuración -----------------------------------------------------------
    def cfg_map(rep):
        d = OrderedDict()
        for sec, sub, grp, campo, valor, page in rep.config:
            d.setdefault((sec, sub, grp, campo), []).append(valor)
        return d
    ca, cb = cfg_map(a), cfg_map(b)
    for k in list(cb.keys()) + [k for k in ca if k not in cb]:
        x, y = ca.get(k), cb.get(k)
        if x is not None and y is not None and Counter(x) == Counter(y):
            continue
        cambio = 'Agregado' if x is None else ('Eliminado' if y is None else 'Modificado')
        cmp_.config.append((cambio,) + k + ('\n'.join(x or []), '\n'.join(y or [])))

    # ---- Controles ---------------------------------------------------------------
    for tag, rep in (('anterior (A)', a), ('nuevo (B)', b)):
        st = status_of(rep)[0]
        if st == 'ERROR':
            cmp_.issue('ERROR', 'Reportes de entrada', 'La extracción del reporte %s tiene ERRORES (%s). La comparación '
                       'NO es confiable: regenere ese PDF en el FMC.' % (tag, os.path.basename(rep.source)))
        elif st == 'ADVERTENCIA':
            cmp_.issue('ADVERTENCIA', 'Reportes de entrada', 'La extracción del reporte %s tiene advertencias (%s); '
                       'revise su hoja "Validación".' % (tag, os.path.basename(rep.source)))
    if a.sha256 == b.sha256:
        cmp_.issue('INFO', 'Reportes de entrada', 'Ambos archivos son idénticos (mismo SHA-256).')
    pa, pb = a.policy.get('Name', ''), b.policy.get('Name', '')
    if pa != pb:
        cmp_.issue('ADVERTENCIA', 'Reportes de entrada', 'Las políticas tienen nombres distintos ("%s" y "%s"). '
                   'Verifique que compara la misma política.' % (pa, pb))
    if _order_key(a) > _order_key(b):
        cmp_.issue('ADVERTENCIA', 'Orden', 'El reporte "anterior" (A) es más reciente que el "nuevo" (B) según '
                   '"Last Modified" (%s vs %s). Los cambios se muestran de A hacia B.'
                   % (a.policy.get('Last Modified', '?'), b.policy.get('Last Modified', '?')))
    nadd = sum(1 for d in diffs if d.a is None)
    nrem = sum(1 for d in diffs if d.b is None)
    if len(a.rules) - nrem + nadd == len(b.rules) and len(pairs) + nrem == len(a.rules):
        cmp_.issue('OK', 'Cuadre de reglas', '%d (A) - %d eliminadas + %d agregadas = %d (B). Cada regla de A y de B '
                   'aparece exactamente una vez en la comparación.' % (len(a.rules), nrem, nadd, len(b.rules)))
    else:
        cmp_.issue('ERROR', 'Cuadre de reglas', 'El conteo de reglas no cuadra: %d - %d + %d != %d.'
                   % (len(a.rules), nrem, nadd, len(b.rules)))
    hows = Counter(d.how for d in diffs if d.a is not None and d.b is not None)
    if hows.get(_HOW_NORM) or hows.get('contenido idéntico'):
        cmp_.issue('INFO', 'Emparejamiento', 'Reglas emparejadas por nombre: %d; por nombre sin la marca "disable" '
                   'ni mayúsculas: %d; '
                   'por contenido idéntico (renombradas): %d. Las demás se consideran agregadas o eliminadas.'
                   % (hows.get('nombre', 0) + hows.get('nombre repetido, contenido idéntico', 0)
                      + hows.get('nombre repetido, mayor parecido', 0),
                      hows.get(_HOW_NORM, 0), hows.get('contenido idéntico', 0)))
    dupa = [n for n, k in Counter(r.name for r in a.rules).items() if k > 1]
    dupb = [n for n, k in Counter(r.name for r in b.rules).items() if k > 1]
    if dupa or dupb:
        cmp_.issue('INFO', 'Emparejamiento', 'Hay nombres de regla repetidos (%s). Las reglas con el mismo nombre se '
                   'emparejan primero por contenido idéntico y después por mayor parecido (columna "Emparejada por").'
                   % ', '.join(sorted(set(dupa + dupb))[:10]))
    if ambiguous:
        cmp_.issue('ADVERTENCIA', 'Emparejamiento', 'Reglas con nombre repetido que cambiaron (%s): no hay forma segura '
                   'de saber cuál regla de A corresponde a cuál de B; se emparejaron por mayor parecido. Verifique '
                   'esas filas contra los PDF.' % ', '.join(sorted(set(ambiguous))[:10]))
    return cmp_


_KIND_STYLE = {'Agregada': ST_OK, 'Eliminada': ST_ERR, 'Sin cambios': ST_WRAP,
               'Agregado': ST_OK, 'Eliminado': ST_ERR, 'Modificado': ST_WARN}


def _kind_style(kind):
    if kind in _KIND_STYLE:
        return _KIND_STYLE[kind]
    if 'odificad' in kind:
        return ST_WARN
    return ST_INFO   # renombrada / movida


def build_compare_workbook(c, out_path):
    a, b = c.a, c.b
    book = XlsxBook()
    data = []    # hojas de datos: (nombre, filas, anchos, opciones); van después de Resumen

    # ---- Cambios en reglas ------------------------------------------------------
    rows = [_hdr(['Tipo de cambio', '# en A', '# en B', 'Nombre (B)', 'Nombre (A)', 'Categoría', 'Acción',
                  'Resumen de cambios', 'Emparejada por', 'Página PDF (A)', 'Página PDF (B)'])]
    for d in c.rules:
        r = d.b or d.a
        k = d.kind
        rows.append([(k, _kind_style(k)),
                     d.a.number if d.a is not None else '', d.b.number if d.b is not None else '',
                     d.b.name if d.b is not None else '', d.a.name if d.a is not None else '',
                     r.category, ', '.join(r.fields.get('Action', [])), d.summary(), d.how or '',
                     d.a.page if d.a is not None else '', d.b.page if d.b is not None else ''])
    data.append(('Cambios en reglas', rows, [22, 7, 7, 34, 34, 15, 10, 70, 18, 9, 9], dict(freeze_cols=1)))

    # ---- Detalle ------------------------------------------------------------------
    rows = [_hdr(['# en A', '# en B', 'Nombre', 'Campo', 'Cambio', 'Valor'])]
    for d in c.rules:
        if d.a is not None and d.b is not None:
            for f, ch, v in d.changes:
                rows.append([d.a.number, d.b.number, d.b.name, f, (ch, _kind_style(ch)), v])
            if d.moved:
                rows.append([d.a.number, d.b.number, d.b.name, 'Posición', ('Movida', ST_INFO),
                             '%s → %s' % (d.a.number, d.b.number)])
        else:
            r = d.b or d.a
            ch = 'Regla agregada' if d.a is None else 'Regla eliminada'
            sty = ST_OK if d.a is None else ST_ERR
            for f in r.fields:
                vals = _rvals(r, f) or ['']
                for v in vals:
                    rows.append([d.a.number if d.a is not None else '', d.b.number if d.b is not None else '',
                                 r.name, f, (ch, sty), v])
    data.append(('Cambios reglas (detalle)', rows, [7, 7, 34, 28, 18, 60], {}))

    # ---- Objetos, Variable Sets y configuración ------------------------------------
    rows = [_hdr(['Cambio', 'Tipo de objeto', 'Nombre', 'Valores agregados', 'Valores eliminados',
                  'Valor en A', 'Valor en B', 'Reglas que lo usan (directo)', 'Página PDF'])]
    for o in c.objects:
        rows.append([(o[0], _kind_style(o[0]))] + list(o[1:]))
    data.append(('Cambios en objetos', rows, [12, 22, 32, 32, 32, 36, 36, 18, 9], {}))

    rows = [_hdr(['Cambio', 'Variable Set', 'Variable', 'Tipo', 'Elementos agregados', 'Elementos eliminados',
                  'Valor en A', 'Valor en B'])]
    for v in c.variables:
        rows.append([(v[0], _kind_style(v[0]))] + list(v[1:]))
    data.append(('Cambios en Variable Sets', rows, [12, 16, 20, 12, 36, 36, 50, 50], {}))

    rows = [_hdr(['Cambio', 'Sección', 'Subsección', 'Grupo', 'Campo', 'Valor en A', 'Valor en B'])]
    for x in c.config:
        rows.append([(x[0], _kind_style(x[0]))] + list(x[1:]))
    data.append(('Cambios en configuración', rows, [12, 24, 30, 24, 40, 40, 40], {}))

    # El truncamiento se registra antes de calcular el estado que muestran
    # Resumen y Validación (y el que devuelve run_compare).
    _note_truncation(c, data)
    levels = set(i.level for i in c.issues)
    if 'ERROR' in levels:
        st, sty = 'NO CONFIABLE – revise la hoja "Validación"', ST_ERR
    elif 'ADVERTENCIA' in levels:
        st, sty = 'CON ADVERTENCIAS – revise la hoja "Validación"', ST_WARN
    else:
        st, sty = 'CORRECTO – ambos reportes se extrajeron sin errores', ST_OK

    rows = [[('Comparación de Access Control Policy – Cisco FMC', ST_TITLE)], [],
            [('Resultado', ST_BOLD), (st, sty)], [],
            _hdr(['Concepto', 'Reporte anterior (A)', 'Reporte nuevo (B)'])]

    def row3(k, x, y):
        rows.append([(k, ST_BOLD), x, y])
    row3('Archivo PDF', os.path.basename(a.source), os.path.basename(b.source))
    row3('Ruta del PDF', a.source, b.source)
    row3('SHA-256 del PDF', a.sha256, b.sha256)
    row3('Política', a.policy.get('Name', ''), b.policy.get('Name', ''))
    row3('Last Modified (política)', a.policy.get('Last Modified', ''), b.policy.get('Last Modified', ''))
    row3('Modified By', a.policy.get('Modified By', ''), b.policy.get('Modified By', ''))
    row3('Fecha de generación del PDF', a.created, b.created)
    row3('Páginas', a.npages, b.npages)
    row3('Reglas', len(a.rules), len(b.rules))
    row3('Objetos', len(a.objects), len(b.objects))
    row3('Variables', len(a.variables), len(b.variables))
    sa, sb = status_of(a), status_of(b)
    rows.append([('Validación de la extracción', ST_BOLD), (sa[0], sa[1]), (sb[0], sb[1])])
    rows.append([])
    rows.append(_hdr(['Cambios de A a B', 'Cantidad', '']))

    def cnt(k, n, style=None):
        rows.append([(k, ST_BOLD), (n, style) if (style is not None and n) else n, ''])
    cnt('Reglas agregadas', sum(1 for d in c.rules if d.a is None), ST_OK)
    cnt('Reglas eliminadas', sum(1 for d in c.rules if d.b is None), ST_ERR)
    cnt('Reglas modificadas', c.count('odificada'), ST_WARN)
    cnt('Reglas renombradas', c.count('enombrada'), ST_INFO)
    cnt('Reglas movidas (cambio de orden relativo)', c.count('ovida'), ST_INFO)
    cnt('Reglas sin cambios', c.count('Sin cambios'))
    cnt('Objetos agregados', sum(1 for o in c.objects if o[0] == 'Agregado'), ST_OK)
    cnt('Objetos eliminados', sum(1 for o in c.objects if o[0] == 'Eliminado'), ST_ERR)
    cnt('Objetos modificados', sum(1 for o in c.objects if o[0] == 'Modificado'), ST_WARN)
    cnt('Variables con cambios', len(c.variables), ST_WARN)
    cnt('Parámetros de configuración con cambios', len(c.config), ST_WARN)
    rows.append([])
    rows.append(_hdr(['Notas de lectura', '', '']))
    notes = [
        ('Emparejamiento', 'Las reglas se emparejan por nombre (no por número, que cambia al insertar reglas). Si '
         'no coincide, por nombre sin la marca "(disable)" y luego por contenido idéntico (renombrada).'),
        ('Movida', 'La regla cambió de orden respecto de las demás reglas que siguen existiendo. Un simple cambio '
         'de número por reglas insertadas o eliminadas encima NO cuenta como movida.'),
        ('Valores', 'Los valores de cada campo se comparan como conjunto: cambiar solo el orden dentro de un campo '
         'no es un cambio. Los usuarios se comparan uno por uno.'),
        ('Logging', 'FMC omite los campos de logging cuando la regla no registra; si aparecen o desaparecen se indica '
         '"campo nuevo" / "ya no figura".'),
    ]
    for k, v in notes:
        rows.append([(k, ST_BOLD), v, ''])
    book.add_sheet('Resumen', rows, [40, 62, 62], freeze_rows=0, autofilter=False)
    for name, rows, widths, opts in data:
        book.add_sheet(name, rows, widths, **opts)

    rows = [_hdr(['Nivel', 'Control', 'Detalle'])]
    order = {'ERROR': 0, 'ADVERTENCIA': 1, 'INFO': 2, 'OK': 3}
    for i in sorted(c.issues, key=lambda x: order.get(x.level, 9)):
        rows.append([(i.level, _level_style(i.level)), i.check, i.detail])
    book.add_sheet('Validación', rows, [14, 22, 120])
    book.save(out_path)
    return book


def compare_output_path(pa, pb, out_dir, overwrite):
    ba = os.path.splitext(os.path.basename(pa))[0]
    bb = os.path.splitext(os.path.basename(pb))[0]
    common = os.path.commonprefix([ba, bb])
    cut = max(common.rfind(ch) for ch in '-_ .')   # cortar en un separador
    common = common[:cut] if cut > 0 else ''
    if len(common) >= 12 and len(bb) > len(common):
        bb = '...' + bb[len(common):]          # p. ej. reporte-13__vs__...-14
    d = out_dir or os.path.dirname(os.path.abspath(pb))
    fixed = len('Comparacion_') + len('__vs__')
    room = max(_name_room(d, overwrite), _MIN_NAME + fixed)
    if len(ba) + len(bb) + fixed > room:
        avail = room - fixed
        kb = min(len(bb), max(6, avail // 3))
        ba, bb = _middle_trunc(ba, max(6, avail - kb)), _middle_trunc(bb, kb)
    return _unique_path(d, 'Comparacion_%s__vs__%s' % (ba, bb), overwrite)


def run_compare(path_a, path_b, out_dir=None, overwrite=False, log=print, auto_order=False):
    """Compara dos PDF. Devuelve (comparación, ruta_excel, estado)."""
    for p in (path_a, path_b):
        if not os.path.isfile(_lp(p)):
            raise PdfError('No existe el archivo: %s' % p)
    log('Leyendo: %s' % path_a)
    ra = parse_report(path_a)
    analyze(ra)
    log('Leyendo: %s' % path_b)
    rb = parse_report(path_b)
    analyze(rb)
    ka, kb = _order_key(ra), _order_key(rb)
    # solo se invierte si ambos tienen (o ninguno tiene) fecha "Last Modified"
    if auto_order and bool(ka[0]) == bool(kb[0]) and ka > kb:
        ra, rb = rb, ra
        path_a, path_b = path_b, path_a
    log('Comparando:')
    log('  A (anterior): %s  [Last Modified: %s]' % (os.path.basename(path_a), ra.policy.get('Last Modified', '?')))
    log('  B (nuevo):    %s  [Last Modified: %s]' % (os.path.basename(path_b), rb.policy.get('Last Modified', '?')))
    c = compare_reports(ra, rb)
    out = compare_output_path(path_a, path_b, out_dir, overwrite)
    path_warning(out, log)
    try:
        build_compare_workbook(c, out)
    except (IOError, OSError):
        if os.path.exists(_lp(out)):
            out = _retry_path(out)
            log('  No se pudo escribir (¿archivo abierto en Excel?). Se guarda como: %s' % out)
            build_compare_workbook(c, out)
        else:
            raise
    levels = set(i.level for i in c.issues)
    status = 'ERROR' if 'ERROR' in levels else ('ADVERTENCIA' if 'ADVERTENCIA' in levels else 'OK')
    log('  Reglas: +%d agregadas, -%d eliminadas, %d modificadas, %d renombradas, %d movidas, %d sin cambios'
        % (sum(1 for d in c.rules if d.a is None), sum(1 for d in c.rules if d.b is None), c.count('odificada'),
           c.count('enombrada'), c.count('ovida'), c.count('Sin cambios')))
    log('  Objetos: +%d, -%d, %d modificados | Variables con cambios: %d | Configuración con cambios: %d'
        % (sum(1 for o in c.objects if o[0] == 'Agregado'), sum(1 for o in c.objects if o[0] == 'Eliminado'),
           sum(1 for o in c.objects if o[0] == 'Modificado'), len(c.variables), len(c.config)))
    for i in c.issues:
        if i.level in ('ERROR', 'ADVERTENCIA'):
            log('    [%s] %s' % (i.level, i.detail[:220]))
    log('  Excel de comparación: %s' % out)
    return c, out, status


# =============================================================================
# 8. PROGRAMA PRINCIPAL
# =============================================================================

EXCEL_PATH_LIMIT = 218   # Excel no abre archivos cuya ruta completa supere ~218 caracteres
_MIN_NAME = 24


def _middle_trunc(s, n):
    """Acorta por el centro conservando el inicio y el final (donde suelen estar
    las diferencias, p. ej. '...-13' / '...-14')."""
    if len(s) <= n:
        return s
    # Una huella corta del nombre completo evita que dos PDF distintos terminen
    # con el mismo nombre de Excel al acortarse.
    h = hashlib.sha1(s.encode('utf-8')).hexdigest()[:6]
    rest = max(n, 14) - len(h) - 2
    tail = max(2, rest // 3)
    head = max(2, rest - tail)
    return s[:head] + '~' + h + '~' + s[-tail:]


def _name_room(d, overwrite):
    """Caracteres disponibles para el nombre (sin '.xlsx') respetando el límite de Excel."""
    reserve = 0 if overwrite else len('_20260101_000000_9')
    return EXCEL_PATH_LIMIT - len(os.path.abspath(d)) - 1 - len('.xlsx') - reserve


def _path_id(p):
    return os.path.normcase(os.path.abspath(p))


def _unique_path(d, stem, overwrite, taken=()):
    """Ruta de salida. 'taken' son las rutas ya generadas en esta ejecución: nunca
    se reutilizan, aunque se pida sobrescribir (p. ej. dos PDF con el mismo nombre)."""
    d = os.path.abspath(d)
    p = os.path.join(d, stem + '.xlsx')
    if _path_id(p) not in taken and (overwrite or not os.path.exists(_lp(p))):
        return p
    stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    p = os.path.join(d, '%s_%s.xlsx' % (stem, stamp))
    k = 2
    while os.path.exists(_lp(p)) or _path_id(p) in taken:
        p = os.path.join(d, '%s_%s_%d.xlsx' % (stem, stamp, k))
        k += 1
    return p


def path_warning(p, log):
    """Avisa si Excel podría no abrir el archivo por la longitud de su ruta."""
    n = len(os.path.abspath(p))
    if n > EXCEL_PATH_LIMIT:
        log('  [AVISO] La ruta completa del Excel tiene %d caracteres; Excel puede no abrir archivos con rutas de '
            'más de %d. Muévalo a una carpeta más corta o use -o C:\\Auditoria.' % (n, EXCEL_PATH_LIMIT))
        return True
    return False


def output_path_for(pdf, out_dir, overwrite, taken=()):
    base = os.path.splitext(os.path.basename(pdf))[0]
    d = out_dir or os.path.dirname(os.path.abspath(pdf))
    room = _name_room(d, overwrite)
    if len(base) > room:
        base = _middle_trunc(base, max(room, _MIN_NAME))
    return _unique_path(d, base, overwrite, taken)


def _retry_path(out, taken=()):
    """Ruta alternativa (con fecha y hora) cuando no se pudo reemplazar 'out'."""
    return _unique_path(os.path.dirname(out), os.path.splitext(os.path.basename(out))[0], False,
                        set(taken) | set([_path_id(out)]))


def process(pdf, out_dir=None, overwrite=False, log=print, taken=()):
    rep = parse_report(pdf)
    analyze(rep)
    out = output_path_for(pdf, out_dir, overwrite, taken)
    path_warning(out, log)
    try:
        book = build_workbook(rep, out)
    except (IOError, OSError) as e:
        if overwrite and os.path.exists(_lp(out)):
            out = _retry_path(out, taken)
            log('  No se pudo escribir (¿archivo abierto en Excel?). Se guarda como: %s' % out)
            book = build_workbook(rep, out)
        else:
            raise
    status = status_of(rep)[0]
    if book.truncated and status == 'OK':
        status = 'ADVERTENCIA'
    return rep, out, status


def collect_inputs(args):
    files = []
    for a in args:
        if os.path.isdir(_lp(a)):
            for n in sorted(os.listdir(_lp(a))):
                if n.lower().endswith('.pdf'):
                    files.append(os.path.join(a, n))
        else:
            files.append(a)
    return files


def run(files, out_dir=None, overwrite=False, log=print):
    results = []
    any_error = False
    taken = set()          # rutas de Excel ya generadas en esta ejecución
    for f in files:
        log('Procesando: %s' % f)
        try:
            if not os.path.isfile(_lp(f)):
                raise PdfError('No existe el archivo.')
            rep, out, status = process(f, out_dir, overwrite, log, taken)
            taken.add(_path_id(out))
            n_err = sum(1 for i in rep.issues if i.level == 'ERROR')
            n_warn = sum(1 for i in rep.issues if i.level == 'ADVERTENCIA')
            log('  Política: %s' % (rep.policy.get('Name') or '?'))
            log('  Reglas: %d | Objetos: %d | Variables: %d | Páginas: %d'
                % (len(rep.rules), len(rep.objects), len(rep.variables), rep.npages))
            log('  Validación: %s (%d errores, %d advertencias)' % (status, n_err, n_warn))
            errs = [i for i in rep.issues if i.level == 'ERROR']
            pages_bad = [i.page for i in errs if i.check == CHECK_INTEGRITY and i.page]
            if pages_bad:
                log('    [ERROR] Páginas dañadas en el PDF: %s' % _ranges(pages_bad))
            shown = [i for i in errs if not (i.check == CHECK_INTEGRITY and i.page)]
            for i in shown[:6]:
                log('    [ERROR] %s%s' % (i.detail[:200], (' (pág. %s)' % i.page) if i.page else ''))
            if len(shown) > 6:
                log('    ... y %d errores más.' % (len(shown) - 6))
            if n_err or n_warn:
                log('    Detalle completo en la hoja "Validación" del Excel.')
            log('  Excel generado: %s' % out)
            results.append((f, out, status, None))
            if status == 'ERROR':
                any_error = True
        except Exception as e:
            any_error = True
            msg = '%s: %s' % (type(e).__name__, e)
            log('  [FALLÓ] %s' % msg)
            results.append((f, None, 'FALLÓ', msg))
    return results, any_error


def gui_mode():
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox
    except Exception:
        print(__doc__)
        return 1
    root = tk.Tk()
    root.withdraw()
    files = filedialog.askopenfilenames(title='Seleccione los reportes PDF de Access Control Policy (FMC)',
                                        filetypes=[('Reportes PDF', '*.pdf'), ('Todos', '*.*')])
    if not files:
        return 0
    lines = []

    def log(s):
        print(s)
        lines.append(s)
    if len(files) == 2:
        ans = messagebox.askyesnocancel(
            'Dos reportes seleccionados',
            '¿Desea COMPARAR los dos reportes?\n\n'
            'Sí: genera un Excel con las diferencias (reglas, objetos, variables y configuración).\n'
            '     El más antiguo se toma como "anterior" según su fecha "Last Modified".\n'
            'No: extrae cada reporte en su propio Excel.')
        if ans is None:
            return 0
        if ans:
            try:
                c, out, status = run_compare(files[0], files[1], log=log, auto_order=True)
            except Exception as e:
                messagebox.showerror('Comparación', 'No se pudo comparar:\n%s: %s' % (type(e).__name__, e))
                return 1
            txt = ('A (anterior): %s\nB (nuevo): %s\n\n%s\n\nExcel generado:\n%s\n\nResultado: %s'
                   % (os.path.basename(c.a.source), os.path.basename(c.b.source),
                      '\n'.join(l.strip() for l in lines if l.strip().startswith(('Reglas:', 'Objetos:', '[AVISO]'))),
                      out, status))
            (messagebox.showwarning if status != 'OK' else messagebox.showinfo)('Comparación terminada', txt[:3000])
            return 1 if status == 'ERROR' else 0
    results, any_error = run(list(files), log=log)
    summary = []
    for f, out, status, err in results:
        summary.append('%s\n   -> %s [%s]' % (os.path.basename(f), out or err, status))
    avisos = sorted(set(l.strip() for l in lines if '[AVISO]' in l))
    if avisos:
        summary.append('\n'.join(avisos))
    (messagebox.showwarning if any_error else messagebox.showinfo)(
        'Extracción terminada', '\n\n'.join(summary)[:3000])
    return 1 if any_error else 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return gui_mode()
    ap = argparse.ArgumentParser(
        description='Convierte reportes PDF "Access Control Policy Report" de Cisco FMC a Excel (.xlsx).')
    ap.add_argument('entradas', nargs='*', help='Archivos PDF o carpetas que contienen PDF')
    ap.add_argument('-c', '--comparar', nargs=2, metavar=('ANTERIOR.pdf', 'NUEVO.pdf'),
                    help='Compara dos reportes y genera un Excel con las diferencias (de ANTERIOR a NUEVO)')
    ap.add_argument('-o', '--salida', help='Carpeta donde guardar los .xlsx (por defecto, junto a cada PDF)')
    ap.add_argument('--sobrescribir', action='store_true', help='Sobrescribe el .xlsx si ya existe')
    ap.add_argument('--version', action='version', version='%(prog)s ' + __version__)
    a = ap.parse_args(argv)
    if a.salida and not os.path.isdir(_lp(a.salida)):
        try:
            os.makedirs(_lp(a.salida))
        except OSError as e:
            print('[FALLÓ] No se pudo crear la carpeta de salida "%s": %s' % (a.salida, e))
            return 1
    if a.comparar:
        if a.entradas:
            ap.error('con --comparar no se indican otras entradas')
        try:
            c, out, status = run_compare(a.comparar[0], a.comparar[1], a.salida, a.sobrescribir)
        except Exception as e:
            print('  [FALLÓ] %s: %s' % (type(e).__name__, e))
            return 1
        return 1 if status == 'ERROR' else 0
    if not a.entradas:
        ap.error('indique al menos un PDF o carpeta (o use --comparar ANTERIOR.pdf NUEVO.pdf)')
    try:
        files = collect_inputs(a.entradas)
    except OSError as e:
        print('[FALLÓ] No se pudo leer la carpeta de entrada: %s' % e)
        return 1
    if not files:
        print('No se encontraron archivos PDF.')
        return 1
    results, any_error = run(files, a.salida, a.sobrescribir)
    return 1 if any_error else 0


if __name__ == '__main__':
    try:
        enc = getattr(sys.stdout, 'encoding', None) or ''
        if enc.lower() not in ('utf-8', 'utf8') and hasattr(sys.stdout, 'reconfigure'):
            sys.stdout.reconfigure(errors='replace')
    except Exception:
        pass
    sys.exit(main())
