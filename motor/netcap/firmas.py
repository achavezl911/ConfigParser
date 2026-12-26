# -*- coding: utf-8 -*-
"""Líneas que solo escribe un equipo: reconocer un ASA por su sintaxis, aunque falte el encabezado."""

import re

# Encabezado de una configuración completa de ASA o FTD
ENCABEZADOS_ASA = ('ASA Version', 'NGFW Version', ': Saved', ': Written by', ': Serial Number', ': Hardware:')

_IP = r'\d{1,3}(?:\.\d{1,3}){3}'
_PAR = r'\([^\s(),]+,[^\s(),]+\)'
# Una alternativa por comando que ningún otro equipo de la familia escribe así: basta una línea, así que cada una exige
# la forma entera. 'access-list N remark|permit|deny' es normal en IOS (D-61) y no está aquí: en IOS la acción va
# detrás del número; en ASA, detrás de la clase (extended, standard…).
LINEAS_SOLO_ASA = (
    r'\s*(?:no )?nameif\b',
    r'\s*(?:no security-level\s*$|security-level \d{1,3}\s*$)',
    r'access-list \S+ (?:line \d+ )?(?:extended|standard|advanced|ethertype|webtype) (?:permit|deny|trust)\b',
    r'access-group \S+ (?:(?:in|out) interface \S|global\b)',
    r'\s*nat (?:%s|\([^\s(),]+\)) \S' % _PAR,
    r'static %s \S' % _PAR,
    r'global \([^\s(),]+\) \d',
    r'(?:ssh|telnet|http) (?:\S+ %s|[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*/\d{1,3}) \S+\s*$' % _IP,
    r'route \S+ \S+ %s \S' % _IP,
    r'object (?:network|service) \S',
)
_SOLO_ASA_RE = re.compile('|'.join('(?:%s)' % x for x in LINEAS_SOLO_ASA))


def es_config_asa(lineas):
    """True si una configuración de Cisco es de un ASA o FTD, completa o pedida por secciones; si no, es de IOS o afín.

    lineas: pares (número, texto).
    """
    return any(t.startswith(ENCABEZADOS_ASA) or _SOLO_ASA_RE.match(t) for _ln, t in lineas)
