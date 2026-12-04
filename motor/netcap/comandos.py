# -*- coding: utf-8 -*-
"""Comparación de comandos con abreviaturas y filtros de running-config"""


# =============================================================================
# COMPARACIÓN DE COMANDOS CON ABREVIATURAS
# =============================================================================

def _tokenize_cmd(cmd):
    """Separa el comando base del filtro '|' y lo divide en palabras."""
    base, _, filt = cmd.partition('|')
    return base.strip().split(), filt.strip()


def _spec_word_match(token, spec):
    """Compara una palabra del comando contra 'palabra:n' (abreviable a n letras) o literal."""
    t = token.lower()
    if spec == '<ARG>':
        return True
    if ':' in spec:
        word, n = spec.rsplit(':', 1)
        n = int(n)
        return len(t) >= n and word.startswith(t)
    if '|' in spec:
        return t in spec.split('|')
    return t == spec


def command_matches(cmd_tokens, spec):
    """True si las palabras del comando cumplen la especificación.

    La especificación es una cadena de palabras: 'show:2 ip:2 route:2 vrf:1 <ARG>'.
    'palabra:n' acepta abreviaturas de al menos n letras; '<ARG>' es un argumento
    cualquiera; '<REST>' acepta cero o más palabras restantes; '?' al final de una
    palabra la vuelve opcional.
    """
    specs = spec.split()

    def rec(i, j):
        if j == len(specs):
            return i == len(cmd_tokens)
        s = specs[j]
        if s == '<REST>':
            return True
        optional = s.endswith('?')
        core = s[:-1] if optional else s
        if i < len(cmd_tokens) and _spec_word_match(cmd_tokens[i], core):
            if rec(i + 1, j + 1):
                return True
        if optional:
            return rec(i, j + 1)
        return False

    return rec(0, 0)
# Filtro exacto de la configuración (C-01): nunca se pide la configuración completa sin filtro.
RUNNING_CONFIG_FILTER = 'show running-config | exclude password|passwd|secret|key|community|snmp-server|authentication|://'
RUNNING_CONFIG_FILTER_NXOS = ('show running-config | exclude password | exclude passwd | exclude secret | exclude key | '
                              'exclude community | exclude snmp-server | exclude authentication | exclude ://')
# Plataformas cuya configuración se pide como export del repositorio (RANCID), nunca como comando.
EXPORT_ONLY_PLATFORMS = ('edgeos', 'pfsense', 'routeros')
