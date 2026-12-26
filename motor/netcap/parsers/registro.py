# -*- coding: utf-8 -*-
"""PARSER_REGISTRY, @register, _p2, find_parser e identidad"""

import re

from ..comandos import command_matches, desabreviar, filtro_normal


# =============================================================================
# REGISTRO DE PARSERS: (familia de prompt, patrón de comando) -> función
# =============================================================================

PARSER_REGISTRY = []


def register(families, spec, validated=True):
    """Decorador: registra un parser para (familias, especificación de comando).

    spec es una cadena para command_matches o una función (tokens, cmd) -> bool.
    validated=True significa que el parser se validó contra una muestra (prioridad 1).
    """
    def deco(func):
        specs = spec if isinstance(spec, (list, tuple)) else [spec]
        for s in specs:
            PARSER_REGISTRY.append((families, s, func, validated))
        return func
    return deco


def command_tokens(family, cmd):
    """Palabras del comando sin filtro; RouterOS 7 (/ip/route/print) se normaliza a palabras."""
    base = cmd.split('|')[0].strip()
    if family == 'routeros':
        head, _, tail = base.partition(' ')
        if head.startswith('/'):
            head = ' '.join(x for x in head.strip('/').split('/') if x)
        base = (head + ' ' + tail).strip()
    return base.split()


def find_parser(family, cmd):
    """Devuelve (función, validado) para un comando, o (None, None)."""
    tokens = command_tokens(family, cmd)
    if not tokens:
        return None, None
    for fams, spec, func, validated in PARSER_REGISTRY:
        if family not in fams:
            continue
        if callable(spec):
            if spec(tokens, cmd):
                return func, validated
        elif command_matches(tokens, spec):
            return func, validated
    if family == 'clish':
        return find_parser('cisco', cmd)   # el FTD acepta en CLISH comandos de lina (show route, show failover...)
    return None, None


# Otras formas de pedir la misma salida en un mismo equipo: comienzo del comando, ya sin abreviar -> el que se toma por nombre
MISMO_COMANDO = {('write', 'terminal'): ('show', 'running-config'), ('more', 'system:running-config'): ('show', 'running-config'),
                 ('show', 'running-configuration'): ('show', 'running-config'),
                 ('show', 'ip', 'arp'): ('show', 'arp'), ('arp', '-an'): ('arp', '-a'),
                 ('show', 'ip', 'route'): ('show', 'route'), ('netstat', '-nr'): ('netstat', '-rn'),
                 ('show', 'interface', 'ip', 'brief'): ('show', 'ip', 'interface', 'brief'), ('ifconfig', '-a'): ('ifconfig',),
                 ('show', 'ip', 'ospf'): ('show', 'ospf'), ('show', 'ospf', 'neighbors'): ('show', 'ospf', 'neighbor'),
                 ('show', 'ip', 'bgp'): ('show', 'bgp'), ('show', 'bgp', 'ipv4', 'unicast'): ('show', 'bgp'),
                 ('show', 'ip', 'eigrp'): ('show', 'eigrp'), ('show', 'vlan', 'brief'): ('show', 'vlan'),
                 ('show', 'mac-address-table'): ('show', 'mac', 'address-table'),
                 ('show', 'mac-addr-table'): ('show', 'mac', 'address-table'),
                 ('show', 'vpc', 'brief'): ('show', 'vpc'), ('show', 'port', 'all'): ('show', 'port'), ('sudo', 'wg'): ('wg',)}
_PF_DETALLE_RE = re.compile(r'^-v+$')   # 'pfctl -sr -vv': la misma lista, con sus contadores


def _mismo(palabras):
    """Las palabras del comando con el nombre que toma en MISMO_COMANDO; uno puede llevar a otro ('show ip bgp ipv4 unicast')."""
    while True:
        n = next((n for n in range(len(palabras), 0, -1) if palabras[:n] in MISMO_COMANDO), 0)
        if not n:
            return palabras
        palabras = MISMO_COMANDO[palabras[:n]] + palabras[n:]


def identidad(family, cmd):
    """1.8.0: qué comando es, sin importar cómo se tecleó: (palabras completas, argumentos, filtro). Dos capturas con la
    misma identidad son copias de la misma salida. Con una palabra tapada no se sabe cuál es (lo decide quien llama)."""
    tokens, filtro = command_tokens(family, cmd), filtro_normal(cmd)
    if family == 'pfsense':
        tokens = [t for t in tokens if not _PF_DETALLE_RE.match(t)]
        if tokens[:1] == ['pfctl'] and tokens[1:] and tokens[1].startswith('-s'):   # '-s rules' es '-sr'
            corto = tokens[1] == '-s' and len(tokens) > 2
            que = tokens[2] if corto else tokens[1][2:]
            return ('pfctl', que[:1]), tuple(tokens[3 if corto else 2:]), filtro
    for fams, spec, _func, _validated in PARSER_REGISTRY:
        found = desabreviar(tokens, spec) if family in fams and not callable(spec) else None
        if found is not None:
            return _mismo(found[0]), tuple(a for a in found[1] if a != 'without-paging'), filtro
    if family == 'clish':
        return identidad('cisco', cmd)   # como find_parser
    tokens = [t.lower() for t in tokens]
    found = desabreviar(tokens, 'show:2 interfaces:3 <REST>') if family == 'cisco' else None
    if found is not None:   # 'show interfaces [nombre]' no tiene patrón: lo reconoce una función
        return found + (filtro,)
    return tuple(tokens), (), filtro


def _p2(families, spec):
    """Registro de un parser de prioridad 2 (validado=no)."""
    return register(families, spec, validated=False)
