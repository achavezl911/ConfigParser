# -*- coding: utf-8 -*-
"""Direcciones, máscaras y redes IPv4"""

import ipaddress
import re


# =============================================================================
# UTILIDADES IPv4
# =============================================================================

IPV4_RE = re.compile(
    r'(?<![\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?!\d|\.\d)')
IPV4_FULL_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')


def find_ipv4(text):
    """Lista de IPv4 que aparecen en un texto (mismo criterio que la seudonimización)."""
    return IPV4_RE.findall(text)


def ip_to_int(ip):
    """IPv4 punteada -> entero (None si no es válida)."""
    try:
        return int(ipaddress.IPv4Address(ip))
    except (ipaddress.AddressValueError, ValueError):
        return None


def is_contiguous_mask(ip):
    """True si es una máscara de unos contiguos (incluye 0.0.0.0 y 255.255.255.255)."""
    v = ip_to_int(ip)
    if v is None:
        return False
    inv = (~v) & 0xFFFFFFFF
    return (inv & (inv + 1)) == 0


def is_contiguous_wildcard(ip):
    """True si es una wildcard de ceros contiguos (0.0.0.255, 0.0.0.3, ...)."""
    v = ip_to_int(ip)
    if v is None:
        return False
    return (v & (v + 1)) == 0


def mask_to_len(mask):
    """Máscara punteada o hexadecimal (0xffffff00) -> longitud de prefijo."""
    if mask is None:
        return None
    m = str(mask).strip()
    if m.lower().startswith('0x'):
        try:
            v = int(m, 16)
        except ValueError:
            return None
    else:
        v = ip_to_int(m)
        if v is None:
            return None
    inv = (~v) & 0xFFFFFFFF
    if (inv & (inv + 1)) != 0:
        return None
    return bin(v).count('1')


def len_to_mask(length):
    """Longitud de prefijo -> máscara punteada."""
    v = (0xFFFFFFFF << (32 - int(length))) & 0xFFFFFFFF if int(length) > 0 else 0
    return str(ipaddress.IPv4Address(v))


def classful_len(addr):
    """Largo de la red con clase (A /8, B /16, C /24; 32 para D/E): así resume IOS las subredes en 'show ip route'."""
    try:
        first = int(addr.split('.')[0])
    except (ValueError, AttributeError):
        return 32
    return 8 if first < 128 else (16 if first < 192 else (24 if first < 224 else 32))


def make_net(addr, mask_or_len=None):
    """Construye un IPv4Network tolerante (None si no se puede)."""
    try:
        if mask_or_len is None:
            if '/' in addr:
                return ipaddress.IPv4Network(addr, strict=False)
            return ipaddress.IPv4Network(addr + '/32', strict=False)
        if isinstance(mask_or_len, int) or str(mask_or_len).isdigit():
            return ipaddress.IPv4Network('%s/%s' % (addr, mask_or_len), strict=False)
        plen = mask_to_len(mask_or_len)
        if plen is None:
            # Wildcard (IOS): 0.0.0.255
            if is_contiguous_wildcard(mask_or_len):
                plen = 32 - bin(ip_to_int(mask_or_len)).count('1')
            else:
                return None
        return ipaddress.IPv4Network('%s/%s' % (addr, plen), strict=False)
    except (ValueError, ipaddress.AddressValueError, ipaddress.NetmaskValueError):
        return None


def is_ipv4(text):
    """True si el texto es una IPv4 válida."""
    return bool(text) and bool(IPV4_FULL_RE.match(text)) and ip_to_int(text) is not None


def iface_net(rec):
    if not rec['ipv4'] or rec['prefix_len'] in ('', None):
        return None
    try:
        return ipaddress.IPv4Network('%s/%s' % (rec['ipv4'], rec['prefix_len']), strict=False)
    except ValueError:
        return None
