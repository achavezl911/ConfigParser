# -*- coding: utf-8 -*-
"""Pseudonymizer (seudónimos deterministas, solo con seudonimizar = si)"""

import hashlib
import hmac

from .ipv4 import IPV4_RE, is_contiguous_mask, is_contiguous_wildcard


# =============================================================================
# SEUDONIMIZACIÓN (sección 7)
# =============================================================================

class Pseudonymizer(object):
    """Reemplaza IPv4 por N<6 hex>.<último octeto>; los 6 hex son HMAC-SHA256 de la /24."""

    def __init__(self, key):
        self.key = key
        self.map = {}

    @staticmethod
    def exempt(ip):
        if ip in ('0.0.0.0', '127.0.0.1'):
            return True
        return is_contiguous_mask(ip) or is_contiguous_wildcard(ip)

    def token(self, ip):
        a, b, c, d = ip.split('.')
        h = hmac.new(self.key, ('%s.%s.%s' % (a, b, c)).encode('ascii'), hashlib.sha256).hexdigest()[:6]
        return 'N%s.%s' % (h, d)

    def apply(self, text):
        if not text or '.' not in text:
            return text

        def rep(m):
            ip = m.group(1)
            if self.exempt(ip):
                return ip
            tok = self.map.get(ip)
            if tok is None:
                tok = self.map[ip] = self.token(ip)
            return tok

        return IPV4_RE.sub(rep, text)
