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


# Otras formas de pedir la misma salida
MISMO_COMANDO = {('write', 'terminal'): ('show', 'running-config'), ('more', 'system:running-config'): ('show', 'running-config'),
                 ('show', 'running-configuration'): ('show', 'running-config')}
_PF_DETALLE_RE = re.compile(r'^-v+$')   # 'pfctl -sr -vv': la misma lista, con sus contadores


def identidad(family, cmd):
    """1.8.0: qué comando es, sin importar cómo se tecleó: (palabras completas, argumentos, filtro). Dos capturas con la
    misma identidad son copias de la misma salida. Con una palabra tapada no se sabe cuál es (lo decide quien llama)."""
    tokens, filtro = command_tokens(family, cmd), filtro_normal(cmd)
    if family == 'pfsense':
        tokens = [t for t in tokens if not _PF_DETALLE_RE.match(t)]
        if tokens[:2] in (['pfctl', '-s'], ['pfctl', '-sr'], ['pfctl', '-sn']):   # '-s rules' es '-sr'
            corto = tokens[1] == '-s'
            que = tokens[2][:1] if corto and len(tokens) > 2 else tokens[1][2:]
            return ('pfctl', que), tuple(tokens[3 if corto else 2:]), filtro
    for fams, spec, _func, _validated in PARSER_REGISTRY:
        found = desabreviar(tokens, spec) if family in fams and not callable(spec) else None
        if found is not None:
            return MISMO_COMANDO.get(found[0], found[0]), tuple(a for a in found[1] if a != 'without-paging'), filtro
    if family == 'clish':
        return identidad('cisco', cmd)   # como find_parser
    return tuple(t.lower() for t in tokens), (), filtro


def _p2(families, spec):
    """Registro de un parser de prioridad 2 (validado=no)."""
    return register(families, spec, validated=False)
