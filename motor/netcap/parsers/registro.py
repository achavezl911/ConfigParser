# -*- coding: utf-8 -*-
"""PARSER_REGISTRY, @register, _p2 y find_parser"""

from ..comandos import command_matches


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


def _p2(families, spec):
    """Registro de un parser de prioridad 2 (validado=no)."""
    return register(families, spec, validated=False)
