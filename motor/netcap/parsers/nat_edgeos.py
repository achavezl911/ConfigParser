# -*- coding: utf-8 -*-
"""NAT de EdgeOS y VyOS: port-forward, nat static y reglas apagadas."""

import collections

from ..util import to_int


NAT_VYOS = ('source', 'destination', 'static')


def es_nat(p):
    """True si las palabras de una línea 'set …' (sin 'set') son de NAT."""
    return p[:1] == ['port-forward'] or p[:3] == ['service', 'nat', 'rule'] or \
        len(p) > 2 and p[0] == 'nat' and p[1] in NAT_VYOS and p[2] == 'rule'


def _campos(palabras):
    """('destination port', '8443') de las palabras de una regla; una sola palabra ('disable') es una marca."""
    return (' '.join(palabras[:-1]), palabras[-1]) if len(palabras) > 1 else (palabras[0], palabras[0])


def _con_puerto(host, puerto):
    return host + (':' + puerto if host and puerto else '')


def _publica(donde, puerto, protocolo):
    return donde + (':' + puerto if puerto else '') + ('/' + protocolo if protocolo else '')


def _grupo(campos, lado):
    """Nombre del grupo de direcciones de un lado ('destination group address-group PLC'), o ''."""
    return next((v for k, v in campos.items() if k.startswith(lado + ' group ') and 'port-group' not in k), '')


def _fila(line, tipo, mapped_if, original, translated, host, campos, ref):
    return {'section': 'edgeos', 'line': line, 'type': tipo, 'real_if': '', 'mapped_if': mapped_if, 'original': original,
            'translated': translated, 'translate_hits': '', 'untranslate_hits': '', 'internal_host': host, 'ref': ref,
            'data_source': 'config', 'disabled': 'disable' in campos}


def _port_forward(num, c, wan, ref):
    host = c.get('forward-to address', '')
    return _fila('port-forward %s' % num, 'rdr', wan,
                 _publica(wan, c.get('original-port', 'any'), c.get('protocol', 'any')),
                 _con_puerto(host, c.get('forward-to port', '')), host, c, ref)


def _regla(clase, num, c, ref):
    """Una regla de 'service nat' (clase '') de EdgeOS o de 'nat source|destination|static' de VyOS."""
    entra = c.get('inbound-interface') or c.get('inbound-interface name') or ''
    sale = c.get('outbound-interface') or c.get('outbound-interface name') or ''
    tipo = c.get('type') or ('masquerade' if c.get('translation address') == 'masquerade' else clase) or \
        ('destination' if any(k.startswith('inside-address') for k in c) else '')   # solo la de destino la lleva
    line = to_int(num, num)
    destino = c.get('destination address') or _grupo(c, 'destination')
    traducida = c.get('translation address', '')
    if clase == 'static':   # 1:1 de VyOS: 'destination address' es la pública y 'translation address' el equipo
        return _fila(line, 'static', entra or sale, traducida, destino, traducida, c, ref)
    if 'exclude' in c:      # tráfico que no se traduce: no publica nada
        return _fila(line, 'exclude', entra or sale, destino or 'any', '', '', c, ref)
    if tipo == 'destination':
        host = c.get('inside-address address') or traducida
        puerto = c.get('inside-address port') or c.get('translation port', '')
        return _fila(line, 'rdr', entra or sale,
                     _publica(destino or entra, c.get('destination port', ''), c.get('protocol', '')),
                     _con_puerto(host, puerto), host, c, ref)
    return _fila(line, 'dynamic' if tipo in ('masquerade', 'source') else tipo, entra or sale,
                 c.get('source address') or _grupo(c, 'source') or 'any',
                 c.get('outside-address address') or traducida or ('interface' if tipo == 'masquerade' else ''), '', c, ref)


def reglas_nat(lineas):
    """Reglas de NAT de [(palabras, referencia)], las palabras de cada línea 'set …' sin 'set' (es_nat). El orden de las
    líneas de una regla no cambia el resultado; 'disabled' marca las apagadas, que se listan pero no publican."""
    wan = ''
    reglas = collections.OrderedDict()   # (clase, número) -> [campos, referencia]
    for p, ref in lineas:
        if p[0] == 'port-forward':
            if p[1:2] == ['wan-interface'] and len(p) > 2:
                wan = p[2]
            if p[1:2] != ['rule']:
                continue
            clase, resto = 'port-forward', p[2:]
        else:
            clase, resto = ('' if p[0] == 'service' else p[1]), p[3:]
        if len(resto) < 2:
            continue
        k, v = _campos(resto[1:])
        reglas.setdefault((clase, resto[0]), [{}, ref])[0][k] = v
    out = []
    for (clase, num), (c, ref) in reglas.items():
        out.append(_port_forward(num, c, wan, ref) if clase == 'port-forward' else _regla(clase, num, c, ref))
    return out
