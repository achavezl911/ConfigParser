# -*- coding: utf-8 -*-
"""Eventos de conexión del FMC (CSV): alias de columnas, puertos y protocolos"""

import collections
import re

from ..constantes import PROTOCOL_NUMBERS


FMC_ALIASES = collections.OrderedDict([
    ('src_ip', ('initiator ip', 'source ip')),
    ('dst_ip', ('responder ip', 'destination ip')),
    ('dst_port', ('destination port / icmp code', 'destination port')),
    ('protocol', ('protocol',)),
    ('action', ('action',)),
    ('rule', ('access control rule',)),
    ('src_zone', ('ingress security zone',)),
    ('dst_zone', ('egress security zone',)),
    ('device', ('device',)),
    ('connections', ('count', 'connections', 'number of connections')),
    ('initiator_bytes', ('initiator bytes',)),
    ('responder_bytes', ('responder bytes',)),
    ('first_seen', ('first packet',)),
    ('last_seen', ('last packet',)),
    ('app', ('application protocol',)),
])
FMC_REQUIRED = ('src_ip', 'dst_ip', 'dst_port', 'action')


def parse_fmc_port(text):
    """'443 (https) / tcp' -> (443, 'tcp'); '502 / tcp' -> (502, 'tcp')."""
    m = re.match(r'^\s*(\d+)\s*(?:\([^)]*\))?\s*(?:/\s*([A-Za-z0-9-]+))?', text or '')
    if not m:
        return '', ''
    return int(m.group(1)), (m.group(2) or '').lower()


def parse_fmc_protocol(text):
    """'tcp (6)' -> 'tcp'; '6' -> 'tcp'."""
    t = (text or '').strip()
    if not t:
        return ''
    m = re.match(r'^([A-Za-z][\w-]*)', t)
    if m:
        return m.group(1).lower()
    m = re.match(r'^(\d+)', t)
    if m:
        return PROTOCOL_NUMBERS.get(m.group(1), m.group(1))
    return t.lower()
