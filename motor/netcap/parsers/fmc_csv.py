# -*- coding: utf-8 -*-
"""Eventos de conexión del FMC (CSV): alias de columnas, puertos y protocolos"""

import collections
import csv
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


def _bien_escrita(lineas, delim):
    """True si las líneas forman una fila en la que toda comilla abierta se cierra donde termina su celda."""
    try:
        next(csv.reader(lineas, delimiter=delim, strict=True))
    except csv.Error:
        return False
    return True


def _comilla_suelta(lineas, fila, bien, anchos, delim):
    """True si lo que juntó estas líneas en una fila fue una comilla suelta y no una celda con saltos de línea.

    `anchos`: cuántas filas ya leídas hay de cada número de columnas. Una línea parece por sí sola una fila si tiene uno
    de ellos o, aunque sus comillas estén mal, tantos separadores como la mayoría. Si la fila quedó bien escrita y con
    esas columnas, puede ser una celda con saltos: es comilla suelta si una línea de en medio parece una fila, o si lo
    parecen la primera y la última. Si quedó mal, basta con cualquiera de las que siguen a la primera."""
    usual = max(anchos, key=anchos.get) if anchos else len(FMC_REQUIRED)

    def parece(x):
        return x.count(delim) + 1 >= usual or len(next(csv.reader([x], delimiter=delim), ())) in anchos

    if bien and not anchos:
        return False   # el encabezado, con un salto de línea en el nombre de una columna
    if bien and len(fila) in anchos:
        return any(parece(x) for x in lineas[1:-1]) or parece(lineas[0]) and parece(lineas[-1])
    return any(parece(x) for x in lineas[1:])


def filas_csv(lineas, delim):
    """Produce (número de línea, celdas) de cada fila del CSV.

    Una comilla suelta junta las líneas que siguen en una sola fila, hasta la próxima comilla o el final del archivo
    (`_comilla_suelta`): entonces la primera línea se lee sola y se sigue en la siguiente, así que solo se pierde esa."""
    origen = iter(lineas)
    devueltas = collections.deque()
    usadas = []

    def siguientes():
        while True:
            x = devueltas.popleft() if devueltas else next(origen, None)
            if x is None:
                return
            usadas.append(x)
            yield x

    anchos = collections.Counter()   # columnas de las filas bien escritas que pueden ser de eventos (no de un título)
    lector = csv.reader(siguientes(), delimiter=delim)
    n = 0
    while True:
        fila = next(lector, None)
        if fila is None:
            return
        bien = len(usadas) == 1 or _bien_escrita(usadas, delim)
        if len(usadas) > 1 and _comilla_suelta(usadas, fila, bien, anchos, delim):
            devueltas.extendleft(reversed(usadas[1:]))
            fila = next(csv.reader(usadas[:1], delimiter=delim))
            n += 1
            lector = csv.reader(siguientes(), delimiter=delim)   # el anterior pudo llegar al final del archivo
        else:
            n += len(usadas)
            if bien and len(fila) >= len(FMC_REQUIRED):
                anchos[len(fila)] += 1
        del usadas[:]
        yield n, fila
