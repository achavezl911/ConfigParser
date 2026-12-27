# -*- coding: utf-8 -*-
"""Comparación de comandos con abreviaturas y filtros de running-config"""

import re

# =============================================================================
# COMPARACIÓN DE COMANDOS CON ABREVIATURAS
# =============================================================================

def _tokenize_cmd(cmd):
    """Separa el comando base del filtro '|' y lo divide en palabras."""
    base, _, filt = cmd.partition('|')
    return base.strip().split(), filt.strip()


def casa_palabra(token, spec):
    """Compara una palabra del comando contra 'palabra:n' (la palabra completa o un prefijo suyo de al menos n
    letras, sin distinguir mayúsculas), '<ARG>', 'a|b' (literales) o un literal.

    D30: es la única forma de comparar palabras del comando; la usan los patrones del registro y los comparadores
    por función (LSDB de OSPF, detalle de interfaz, rutas y BGP). El mínimo de cada palabra es el menor prefijo que no
    es ambiguo entre las palabras registradas en esa posición para la familia; si dos palabras comparten prefijo, el
    prefijo común es de la más común (vl = vlan; vlt pide sus tres letras)."""
    t = token.lower()
    if spec == '<ARG>':
        return True
    if ':' in spec:
        word, n = spec.rsplit(':', 1)
        if n.isdigit():
            return len(t) >= int(n) and word.startswith(t)
    if '|' in spec:
        return t in spec.split('|')
    return t == spec


def resto_tras(tokens, spec):
    """Palabras que quedan tras casar el inicio del comando con spec (mismas reglas que command_matches, incluido '?'
    para una palabra opcional), o None si no casa. Si hay varias formas de casar, la que consume más palabras."""
    specs = spec.split()
    best = None
    stack = [(0, 0)]
    while stack:
        i, j = stack.pop()
        if j == len(specs):
            if best is None or i > best:
                best = i
            continue
        s = specs[j]
        optional = s.endswith('?')
        core = s[:-1] if optional else s
        if optional:
            stack.append((i, j + 1))
        if i < len(tokens) and casa_palabra(tokens[i], core):
            stack.append((i + 1, j + 1))
    return None if best is None else list(tokens[best:])


def desabreviar(cmd_tokens, spec):
    """(palabras completas, argumentos) si las palabras del comando cumplen la especificación; None si no.

    La especificación es una cadena de palabras: 'show:2 ip:2 route:1 vrf <ARG>'.
    'palabra:n' acepta abreviaturas de al menos n letras; '<ARG>' es un argumento
    cualquiera; '<REST>' acepta cero o más palabras restantes; '?' al final de una
    palabra la vuelve opcional.
    """
    specs = spec.split()

    def rec(i, j):
        if j == len(specs):
            return ((), ()) if i == len(cmd_tokens) else None
        s = specs[j]
        if s == '<REST>':
            return (), tuple(cmd_tokens[i:])
        optional = s.endswith('?')
        core = s[:-1] if optional else s
        if i < len(cmd_tokens) and casa_palabra(cmd_tokens[i], core):
            resto = rec(i + 1, j + 1)
            if resto is not None:
                if core == '<ARG>':
                    return resto[0], (cmd_tokens[i],) + resto[1]
                word, _, n = core.rpartition(':')
                return (word if word and n.isdigit() else cmd_tokens[i].lower(),) + resto[0], resto[1]
        return rec(i, j + 1) if optional else None

    return rec(0, 0)


def command_matches(cmd_tokens, spec):
    """True si las palabras del comando cumplen la especificación (ver desabreviar)."""
    return desabreviar(cmd_tokens, spec) is not None


# Filtro exacto de la configuración (C-01): nunca se pide la configuración completa sin filtro.
RUNNING_CONFIG_FILTER = 'show running-config | exclude password|passwd|secret|key|community|snmp-server|authentication|://'
RUNNING_CONFIG_FILTER_NXOS = ('show running-config | exclude password | exclude passwd | exclude secret | exclude key | '
                              'exclude community | exclude snmp-server | exclude authentication | exclude ://')
# Plataformas cuya configuración se pide como export del repositorio (RANCID), nunca como comando.
EXPORT_ONLY_PLATFORMS = ('edgeos', 'pfsense', 'routeros')


# =============================================================================
# FILTROS DE SOLO EXCLUSIÓN (D26)
# =============================================================================

# '_' de la sintaxis de IOS: inicio, fin, espacio, coma, llave o paréntesis. 1.8.0: o el propio '_' ('exclude CORP_in' quita la lista
# CORP_in en un ASA): de un filtro importa lo que pudo quitar
_IOS_DELIMITER = r'(?:^|$|[ ,{}()_])'
_NEUTRAL_STAGES = ('no-more', 'nomore', 'cat', 'more', 'less')   # no quitan ninguna línea
_STAGE_SPLIT_RE = re.compile(r'\s+\|\s+')
_PATTERN_CACHE = {}


def _ios_regex(pat):
    """Traduce el '_' de IOS (fuera de clases de caracteres y sin escapar) a delimitador."""
    out = []
    i, n, in_class = 0, len(pat), False
    while i < n:
        c = pat[i]
        if c == '\\' and i + 1 < n:
            out.append(pat[i:i + 2])
            i += 2
            continue
        if in_class:
            if c == ']':
                in_class = False
            out.append(c)
        elif c == '[':
            in_class = True
            out.append(c)
            # ']' justo después de '[' o '[^' es literal
            j = i + 1 + (1 if pat[i + 1:i + 2] == '^' else 0)
            if pat[j:j + 1] == ']':
                out.append(pat[i + 1:j + 1])
                i = j
        elif c == '_':
            out.append(_IOS_DELIMITER)
        else:
            out.append(c)
        i += 1
    return ''.join(out)


def patron_exclusion(pat):
    """Patrón de exclusión compilado con re (sensible a mayúsculas), o None si no compila."""
    if pat not in _PATTERN_CACHE:
        try:
            _PATTERN_CACHE[pat] = re.compile(_ios_regex(pat))
        except (re.error, OverflowError, RecursionError):
            _PATTERN_CACHE[pat] = None
    return _PATTERN_CACHE[pat]


def _exclusion_word(word):
    """'exclude' o 'except', completos o abreviados (las abreviaturas comunes son de exclusión en las dos)."""
    w = word.lower()
    return len(w) >= 2 and ('exclude'.startswith(w) or 'except'.startswith(w))


def exclusiones(cmd):
    """Filtro de un comando: None si no tiene '|'; la lista de patrones si todas las etapas solo excluyen líneas
    (o son neutras, como no-more); False si alguna etapa hace otra cosa o su patrón no compila.

    Las etapas son lo que sigue al primer '|', separadas por ' | ' con espacios a los lados; el '|' pegado es
    alternancia dentro del patrón ('exclude password|secret')."""
    _base, sep, rest = cmd.partition('|')
    if not sep:
        return None
    pats = []
    for stage in _STAGE_SPLIT_RE.split(rest.strip()):
        words = stage.split()
        if not words:
            return False
        w = words[0].lower()
        if w in _NEUTRAL_STAGES and len(words) == 1:
            continue
        if _exclusion_word(w) and len(words) >= 2:
            pat = stage.split(None, 1)[1].strip()
        elif w in ('grep', 'egrep') and len(words) >= 3 and words[1] == '-v':
            pat = stage.split(None, 2)[2].strip()
        else:
            return False
        if patron_exclusion(pat) is None:
            return False
        if pat not in pats:
            pats.append(pat)
    return pats


# Verbos de un filtro. En este orden: 'e' es exclude y 'i', include, como en IOS; 'except' (Dell OS10) quita lo mismo
_FILTER_VERBS = ('include', 'exclude', 'begin', 'section', 'count', 'match', 'grep', 'egrep')


def filtro_normal(cmd):
    """El filtro de un comando sin sus abreviaturas ni lo que no quita nada ('| no-more'); '' si pide la salida entera."""
    if exclusiones(cmd) in (None, []):
        return ''
    out = []
    for stage in _STAGE_SPLIT_RE.split(cmd.partition('|')[2].strip()):
        w, _, rest = ' '.join(stage.split()).partition(' ')
        w = w.lower()
        if w not in _NEUTRAL_STAGES:
            verb = 'exclude' if _exclusion_word(w) else next((v for v in _FILTER_VERBS if w and v.startswith(w)), w)
            out.append((verb + ' ' + rest).strip())
    return ' | '.join(out)
