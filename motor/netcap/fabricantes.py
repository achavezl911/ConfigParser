# -*- coding: utf-8 -*-
"""Fabricante de una MAC con la lista del usuario (ConfigParser 1.8.0, R-12): formato manuf de Wireshark"""

import hashlib
import os
import re

from .constantes import FatalError
from .util import fs_path


PREFIX_BITS = (36, 28, 24)   # los tres tamaños de bloque del IEEE, del más largo al más corto
_PREFIX_RE = re.compile(r'^([0-9A-Fa-f]+(?:[:.-][0-9A-Fa-f]+)*)(?:/(\d{1,2}))?$')
_MAC_RES = ((re.compile(r'^[0-9A-Fa-f]{1,2}(?:([:-])[0-9A-Fa-f]{1,2})(?:\1[0-9A-Fa-f]{1,2}){4}$'), 2),
            (re.compile(r'^[0-9A-Fa-f]{1,4}(?:\.[0-9A-Fa-f]{1,4}){2}$'), 4),
            (re.compile(r'^[0-9A-Fa-f]{12}$'), 12))


def mac_to_int(text):
    """Entero de 48 bits de una MAC (aa:bb:cc:dd:ee:ff, con guiones, aabb.ccdd.eeff o 12 dígitos), o None."""
    text = str(text or '').strip()
    for rx, width in _MAC_RES:
        if rx.match(text):
            return int(''.join(p.zfill(width) for p in re.split(r'[:.-]', text)), 16)
    return None


def _parse_prefix(text):
    """(bits, valor) de un prefijo de 24, 28 o 36 bits, o None. Sin /bits, el tamaño es el de los dígitos escritos;
    con /bits, los dígitos deben alcanzar y los que sobran no cuentan."""
    m = _PREFIX_RE.match(text)
    if not m:
        return None
    digits = re.sub(r'[:.-]', '', m.group(1))
    size = 4 * len(digits)
    bits = int(m.group(2)) if m.group(2) else size
    if bits not in PREFIX_BITS or not bits <= size <= 48:
        return None
    return bits, int(digits, 16) >> (size - bits)


class VendorTable(object):
    """Prefijos de la lista: vendor(mac) y, para el manifiesto, el SHA-256 del archivo y cuántos prefijos tiene."""

    def __init__(self, prefixes, sha256):
        self.prefixes = prefixes   # {(bits, valor): nombre}
        self.sha256 = sha256

    def vendor(self, mac):
        """Nombre del prefijo más largo; '' si no hay, si no es una MAC o si no identifica una tarjeta (multicast,
        administrada localmente o toda en ceros)."""
        value = mac_to_int(mac)
        if not value or (value >> 40) & 0x03:   # bits I/G y U/L del primer octeto
            return ''
        for bits in PREFIX_BITS:
            name = self.prefixes.get((bits, value >> (48 - bits)))
            if name:
                return name
        return ''


def load_manuf(path):
    """Lista «prefijo<TAB>corto<TAB>largo» (UTF-8). None sin archivo. Una línea que no empieza con un prefijo (vacía,
    comentario «#» u otra) se ignora; si dos dan el mismo prefijo, vale la primera. Mal codificada (también UTF-16 sin
    marca, que deja bytes NUL): ValueError. Sin ningún prefijo válido: FatalError."""
    if not path:
        return None
    if not os.path.isfile(fs_path(path)):
        raise FatalError('--manuf does not exist.')
    with open(fs_path(path), 'rb') as fh:
        data = fh.read()
    if b'\x00' in data:
        raise ValueError('NUL bytes: not UTF-8 text')
    prefixes = {}
    for line in data.decode('utf-8-sig').splitlines():
        cells = [' '.join(c.split()) for c in line.split('\t')]
        prefix = _parse_prefix(cells[0])
        name = next((c for c in cells[2:3] + cells[1:2] if c), '')
        if prefix and name:
            prefixes.setdefault(prefix, name)
    if not prefixes:
        raise FatalError('--manuf has no valid prefix (each line: prefix, tab, short name, tab, long name).')
    return VendorTable(prefixes, hashlib.sha256(data).hexdigest())


def fill_vendors(table, rows):
    """Columna vendor de filas que tienen mac; sin lista (table None), vacía."""
    for row in rows:
        row['vendor'] = table.vendor(row['mac']) if table is not None else ''
