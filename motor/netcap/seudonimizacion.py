# -*- coding: utf-8 -*-
"""Pseudonymizer (seudónimos deterministas, solo con seudonimizar = si)"""

import hashlib
import hmac
import re

from .ipv4 import IPV4_RE, is_contiguous_mask, is_contiguous_wildcard


# =============================================================================
# SEUDONIMIZACIÓN (sección 7)
# =============================================================================

# 1.8.0 (D-152): una IPv4 también se escribe con guiones (10-0-0-1), con ceros (010.000.000.001) o pegada a otro número
# (10.0.0.1.2026.log, 2026-12-26-10-0-0-1). Por eso se mira la serie entera de números con un mismo separador, no solo
# cuatro números sueltos, y ante la duda se tapa. Lo que se reconoce como otra cosa se deja: fecha, OID, MAC, versión.
_SERIES = tuple((sep, re.compile(r'(?<![0-9])[0-9]+(?:%s[0-9]+){3,}' % re.escape(sep))) for sep in '._-')
_NAME_SERIES_RE = re.compile(r'(?<![0-9])[0-9]+([^0-9A-Za-z._-])[0-9]+(?:\1[0-9]+){2,}')   # solo en nombres: 10 0 0 1
_TOKEN_END_RE = re.compile(r'N[0-9a-f]{6}(\.[0-9]{1,3})?\Z')
_PRIVATE_RE = re.compile(r'(?:10|192\.168|169\.254|172\.(?:1[6-9]|2[0-9]|3[01])|'
                         r'100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\.')
_OID_RE = re.compile(r'(?:1\.3\.(?:6|14|132)|1\.2\.840|1\.0\.8802|0\.9\.2342|2\.5\.(?:4|29)|2\.16\.840|2\.23)(?:\.|\Z)')
# Lo que sigue a la versión en el nombre de una imagen: asa9-16-4-19-smp-k8.bin, fxos-npu.2.10.1.217.SPA
_IMAGE_RE = re.compile(r'[0-9A-Za-z._-]{0,40}\.(?:spa|bin|pkg|img|ova|qcow2|smu|aes|rpm)(?![0-9A-Za-z])', re.I)
_KNOWN, _PRIVATE, _OTHER = 0, 1, 2   # qué tan seguro es que cuatro números sean una dirección


class Pseudonymizer(object):
    """Reemplaza IPv4 por N<6 hex>.<último octeto>; los 6 hex son HMAC-SHA256 de la /24."""

    def __init__(self, key):
        self.key = key
        self.map = {}
        self.known = frozenset()      # direcciones de la captura (learn): deciden en lo que se lee de dos maneras
        self.versions = frozenset()   # versiones de cuatro números de los equipos (learn): no son direcciones
        self.names = []               # [(nombre, con seudónimo)] de los que apply no reconoce solo por su forma
        self._tokens = set()

    @staticmethod
    def exempt(ip):
        if ip in ('0.0.0.0', '127.0.0.1'):
            return True
        return is_contiguous_mask(ip) or is_contiguous_wildcard(ip)

    def token(self, ip):
        a, b, c, d = ip.split('.')
        h = hmac.new(self.key, ('%s.%s.%s' % (a, b, c)).encode('ascii'), hashlib.sha256).hexdigest()[:6]
        return 'N%s.%s' % (h, d)

    def learn(self, tables, names=()):
        """1.8.0: lo que la captura ya dice, antes de escribir nada: sus direcciones (ip_inventory), las versiones de
        sus equipos y los nombres de archivos y equipos, que salen en el contenido."""
        self.known = frozenset(ip for r in tables.get('ip_inventory', ())
                               for ip in IPV4_RE.findall(str(r.get('ip') or '')))
        self.versions = frozenset(v for r in tables.get('devices', ())
                                  for v in IPV4_RE.findall(str(r.get('sw_version') or ''))) - self.known
        self.names = []
        found = [(n, self.name(n)) for n in sorted(set(names), key=lambda n: (-len(n), n))]
        self.names = [(n, p) for n, p in found if p != self.apply(n)]

    def apply(self, text, is_name=False):
        if not text:
            return text
        for name, pseudonym in self.names:
            if name in text:
                text = text.replace(name, pseudonym)
        for sep, rx in _SERIES:
            if text.count(sep) >= 3:
                text = rx.sub(lambda m, sep=sep: self._series(m, sep, is_name), text)
        return text

    def name(self, text):
        """Como apply, para un nombre de archivo o de equipo: ahí también '10 0 0 1' o '10/0/0/1' es una dirección, y no
        vale la excepción de las imágenes (sw-203-0-113-9.bin)."""
        return self.apply(_NAME_SERIES_RE.sub(lambda m: self._series(m, m.group(1), True), text), True)

    def _replace(self, ip):
        tok = self.map.get(ip)
        if tok is None:
            tok = self.map[ip] = self.token(ip)
            self._tokens.add(tok)
        return tok

    def _own(self, text, start, groups):
        """Cuántos de los primeros números son de un seudónimo ya puesto (Nabc012.77-10-0-0-1): no se tocan."""
        end = start + len(groups[0])
        m = _TOKEN_END_RE.search(text[max(0, end - 11):end])
        if m is None:
            return 0
        if m.group(1):
            return 1 if m.group(0) in self._tokens else 0
        return 2 if '%s.%s' % (m.group(0), groups[1]) in self._tokens else 0

    def _series(self, m, sep, is_name=False):
        """Una serie de cuatro o más números con el separador sep, con cada dirección cambiada por su seudónimo. Si dos
        lecturas valen igual (4-203-0-113-9), van los seudónimos de las dos: uno es el bueno y nada queda a la vista."""
        text, groups = m.string, m.group(0).split(sep)
        dotted = sep == '.' and text[max(0, m.start() - 1):m.start()] != '.'
        own = self._own(text, m.start(), groups)
        rest = groups[own:]
        if len(rest) < 4:
            return m.group(0)
        if dotted and len(groups) == 4 and IPV4_RE.match(m.group(0)):   # la forma normal
            ip = m.group(0)
            return ip if self.exempt(ip) or ip in self.versions else self._replace(ip)
        return sep.join(groups[:own] + self._cover(rest, self._readings(rest, sep, m, is_name)))

    def _readings(self, groups, sep, m, is_name):
        """[(posición, dirección, seguridad)] de cada cuatro números seguidos que pueden ser una dirección."""
        limit = self._limit(groups, sep, m, is_name)
        dates = set()
        for i in range(len(groups) - 2):
            y, mo, d = groups[i:i + 3]
            if (len(y) == 4 and 1990 <= int(y) <= 2099 and len(mo) <= 2 and len(d) <= 2 and 1 <= int(mo) <= 12
                    and 1 <= int(d) <= 31):
                dates.update((i, i + 1, i + 2))
        out = []
        for i in range(len(groups) - 3):
            four = groups[i:i + 4]
            if any(len(g) > 3 or int(g) > 255 for g in four) or int(four[0]) == 0:
                continue
            ip = '.'.join(str(int(g)) for g in four)
            if self.exempt(ip):
                continue
            sure = _KNOWN if ip in self.known else _PRIVATE if _PRIVATE_RE.match(ip) else _OTHER
            padded = any(len(g) > 1 and g[0] == '0' for g in four) and any(len(g) != 3 for g in four)
            if sure > limit or (sure == _OTHER and padded) or (sure != _KNOWN and dates & set(range(i, i + 4))):
                continue
            out.append((i, ip, sure))
        return out

    def _limit(self, groups, sep, m, is_name):
        """Hasta qué seguridad se acepta: en una serie que se reconoce como otra cosa, solo una dirección sabida."""
        text, series = m.string, m.group(0)
        if sep == '.' and (_OID_RE.match(series) or
                           any('.'.join(groups[i:i + 4]) in self.versions for i in range(len(groups) - 3))):
            return _KNOWN
        if not is_name and _IMAGE_RE.match(text, m.end()):
            return _PRIVATE
        # MAC o DUID: seis o más pares hexadecimales, con alguna letra o algún cero a la izquierda
        pair = r'(?<![0-9A-Za-z])[0-9A-Fa-f]{2}(?:%s[0-9A-Fa-f]{2}){5,}(?![0-9A-Za-z])' % re.escape(sep)
        begin = max(0, m.start() - 64)
        for x in re.finditer(pair, text[begin:m.end() + 64]):
            if x.start() + begin < m.end() and x.end() + begin > m.start() and \
                    (re.search('[A-Fa-f]', x.group(0)) or any(p[0] == '0' for p in x.group(0).split(sep))):
                return _KNOWN
        return _OTHER

    def _cover(self, groups, readings):
        """Las partes de groups con sus direcciones cambiadas: primero las más seguras y, en lo que dejan libre, las
        demás. Las que valen igual y se enciman van todas."""
        taken, starts = set(), {}
        for level in (_KNOWN, _PRIVATE, _OTHER):
            now = [(i, ip) for i, ip, sure in readings if sure == level and taken.isdisjoint(range(i, i + 4))]
            starts.update(now)
            for i, _ip in now:
                taken.update(range(i, i + 4))
        return [self._replace(starts[i]) if i in starts else g for i, g in enumerate(groups)
                if i in starts or i not in taken]
