# -*- coding: utf-8 -*-
"""Qué comandos pueden guardarse en crudo y cuáles se bloquean"""

import re

from ..comandos import EXPORT_ONLY_PLATFORMS, RUNNING_CONFIG_FILTER, RUNNING_CONFIG_FILTER_NXOS
from .candidatos import vistos
from .contexto import (SUELTA_RE, aparte, apariciones, campos, depurable, en_zona, marca, minusculas, partes_de_clave, recortar,
                       tiene_raiz, valores, zonas_de_texto)


SAFE_COMMAND_RE = re.compile(r'^(?:show |sh |cat /etc/version$|ifconfig|netstat |pfctl -s|pfctl -t \S+ -T show$|'
                             r'arp -an|swanctl --list|/[a-z /-]+ print$|sudo wg show all (?:latest-handshakes|'
                             r'endpoints)$|wg show all (?:latest-handshakes|endpoints)$|hostname$|date$|uptime$)', re.I)
UNSAFE_COMMAND_RE = re.compile(r'\b(?:clear|debug|reload|reboot|configure|conf\s+t|write|copy|delete|erase|format|'
                               r'shutdown|set|commit|undebug|backup|archive)\b', re.I)
BLOCKED_COMMAND_RES = [
    (re.compile(r'^\s*show\s+tech', re.I), 'show tech-support'),
    (re.compile(r'^\s*show\s+startup-config', re.I), 'show startup-config'),
    (re.compile(r'^\s*more\s+system:', re.I), 'more system:'),
    (re.compile(r'^\s*show\s+snmp\b', re.I), 'show snmp'),
    (re.compile(r'^\s*show\s+vtp\s+password', re.I), 'show vtp password'),
    (re.compile(r'^\s*show\s+configuration\b', re.I), 'full configuration (ask for the repository export)'),
    (re.compile(r'\bwg\s+showconf\b', re.I), 'wg showconf'),
    (re.compile(r'config\.xml', re.I), 'config.xml'),
    (re.compile(r'^\s*/export\b|^\s*export\b', re.I), '/export'),
]


# 1.2.5: lista corta. Solo se omiten los comandos cuya salida muestra secretos sin una palabra clave en la línea
# (tablas de comunidades, llaves o usuarios con contraseña) o sin el contexto de configuración que usan las reglas.
# El resto se copia ya redactado línea por línea (las mismas reglas que configs_sanitized) y el autochequeo vigila
# los candidatos de la fuente en su posición.
RAW_BLOCKED_RES = [
    (re.compile(r'^\s*show\s+tech', re.I), 'show tech-support'),
    (re.compile(r'^\s*more\s+system:', re.I), 'more system:'),
    (re.compile(r'^\s*show\s+snmp\b', re.I), 'show snmp'),
    (re.compile(r'^\s*show\s+vtp\s+password', re.I), 'show vtp password'),
    # 1.6.1: comandos cuyo resultado es un secreto, sin una palabra clave en la línea
    (re.compile(r'\bwg\s+(?:showconf|show\s+\S+\s+(?:dump|private-key|preshared-keys))\b', re.I), 'wg showconf'),
    (re.compile(r'\bip\s+xfrm\s+state|\bsetkey\s+-D', re.I), 'ip xfrm state'),
    (re.compile(r'^\s*(?:sudo\s+)?ps\s+\S*[aAeEfFwW]', re.I), 'process list'),
    (re.compile(r'\bcrypto\s+(?:ca|pki|key)\s+(?:export|import)', re.I), 'crypto export'),
]
# 1.6.0 (D23): una sección de show tech-support sin parser no se copia a raw_sanitized/ (volcados de memoria,
# bitácoras con comandos de configuración registrados) salvo que su comando esté en esta lista corta y explícita.
# Editable: un comando por cadena, completo, tal como aparece en el encabezado de la sección.
TECH_RAW_SAFE_RES = [re.compile(r'^%s$' % r'\s+'.join(re.escape(w) for w in c.split()), re.I) for c in (
    'show interfaces switchport', 'show interfaces status err-disabled', 'show vtp status', 'show env all',
    'show environment all', 'show power inline', 'show sdm prefer', 'show spanning-tree summary',
    'show lacp neighbor detail', 'show lacp counters', 'show switch stack-ring speed', 'show version installed',
    'show version running')]
TECH_RAW_REASON = 'show tech-support section without a parser'


def tech_raw_safe(cmd):
    """True si la salida cruda de una sección de show tech-support sin parser se puede publicar (D23)."""
    c = ' '.join((cmd or '').split())
    return any(rx.match(c) for rx in TECH_RAW_SAFE_RES)


RAW_SECRET_CMD_RE = re.compile(
    r'\bkeys?\b|key-?chain|keyring|key-string|private-key|community|passw|secret|\bpsk\b|pre-?shared|credential|'
    r'\bsnmp\b|\b(?:standby|vrrp|glbp|hsrp)\b(?!.*\bbrief\b)|wireguard|hotspot|e-mail|\bemail\b|\bscripts?\b|scheduler|'
    r'archive|\bcat\b|\bmore\b|\btype\b|\btech(?:-support)?\b|backup|\bwlan\b(?!.*\bsummary\b)|security-profile|'
    r'\bwifi\s+security|\bwireless\s+security|ldap|ipsec\s+(?:identity|peer|installed-sa)|'
    r'\bradius\s+pr(?:i|in|int)?\b|\buser-manager\b|\bsmb\s+users?\b|\bcontainer\s+envs\b|\bev\w*\s+man\w*\s+env',
    re.I)


# En español ('clave enable X', 'Contraseña: dos palabras') se redacta el resto de la línea
RAW_EXTRA_ES_RE = re.compile(r'(?i)(?<![\w-])(?:clave|contrase(?:ñ|n)a)s?(?![\w-])\s*[:=]?\s*(?P<v>[^\s<].*?)\s*$')


def ver(text):
    """Lo que ve cada reconocedor en una línea que no es configuración."""
    return valores(text, False), vistos(text)


def tramos(text, visto=None):
    """[(inicio, fin, tipo)] de lo que ven los dos reconocedores en una línea que no es configuración, sin traslapes: lo que
    uno olvide lo tapa el otro. 'visto' es ver(text), si ya se tiene."""
    otro = (visto or ver(text))[1]
    low, out = minusculas(text), valores(text, False, lejos=True)
    es = ()
    if 'clave' in low or 'contrase' in low:
        fuera = aparte(text)[0]   # 'remark rule-id 5: L7 RULE: Clave Bancaria' es un nombre
        # dentro de unas comillas, hasta que se cierran: 'label "USER_RULE: Clave Norte" label "id:17"'
        es = [m.group('v').split('"')[0] if fuera.count('"', 0, m.start('v')) % 2 else m.group('v')
              for a, b in campos(fuera) for m in RAW_EXTRA_ES_RE.finditer(fuera, a, b)]
    if not (out or otro or es):
        return []
    # el mismo valor, repetido en la línea, se tapa todas las veces
    enteros = {text[a:b]: t for a, b, t in out if b - a >= 4 and (t != 'candidate' or depurable(text[a:b]))}
    sueltos = {v.strip('"\'') for v in [v for _k, v in otro] + list(es)}
    out += [(a, b, enteros[v]) for a, b, v in apariciones(text, enteros, True)]
    out += [(a, b, 'candidate') for a, b, v in apariciones(text, {v for v in sueltos if len(v) >= 4 and '<REDACTED' not in v})]
    fin, sin = 0, []
    for a, b, t in sorted(out, key=lambda x: (x[0], -x[1], x[2])):
        if b <= fin or '<REDACTED' in text[a:b]:
            continue
        if a < fin:   # sobresale del anterior: se tapan juntos
            sin[-1] = (sin[-1][0], b, sin[-1][2])
        else:
            sin.append((a, b, t))
        fin = b
    return [recortar(text, a, b) + (t,) for a, b, t in sin]


def cubrir(text, tapados):
    out, pos = [], 0
    for a, b, t in tapados:
        out.append(text[pos:a] + marca(t, text[a:b]))
        pos = b
    return ''.join(out) + text[pos:]


def tapar_con_lector(text, visto=None):
    """(línea, veces) de la salida de un comando que sí alimenta tablas y verificaciones: solo se tapa lo que está en un texto
    libre (el comentario de una regla), es parte de una contraseña ('clave bomba=V') o no puede ser un nombre;
    del resto decide pipeline.hide_candidates."""
    suyos = tramos(text, visto)
    fuera, nombres = aparte(text) if suyos else ('', ())
    zonas = list(zonas_de_texto(text)) + [x[:2] for x in nombres] if suyos else ()   # y lo tapado en un nombre
    partes = partes_de_clave(fuera)
    suyos = [y for a, b, t in suyos for y in (
        [(a, b, t)] if en_zona(zonas, a) or text[a - 1:a] in ('"', "'") and depurable(text[a:b]) or
        any(a <= x < b for x, _y in partes) else
        # fuera de un texto y sin comillas, palabra por palabra: lo demás son campos del lector
        [(a + m.start(), a + m.end(), t) for m in SUELTA_RE.finditer(text[a:b]) if depurable(m.group(0))])]
    return cubrir(text, suyos), len(suyos)


def tapar_nombre(v):
    """El nombre de una regla que llega suelto (la columna de un CSV), escrito como en las salidas del equipo."""
    titulo = '[ Rule: '
    return tapar_con_lector(titulo + v)[0][len(titulo):] if tiene_raiz(v) else v


def raw_candidate_redact(run, text):
    """Salida cruda (1.2.5): un candidato a secreto (el valor junto a key, password, secret, community...) que ninguna
    regla redactó se reemplaza por <REDACTED:candidate> en su línea. La salida cruda no alimenta verificaciones; perder
    una palabra junto a una palabra clave es preferible a una fuga o a una corrida sin paquete (código 3).
    1.6.1: se une lo que ven los dos reconocedores, cada uno sobre la misma línea (tramos); run.seen guarda lo que
    ya se vio al registrar los candidatos del bloque."""
    suyos = tramos(text, getattr(run, 'seen', {}).get(text))
    run.raw_candidates_redacted += len(suyos)
    return cubrir(text, suyos)


COLUMNA_CLAVE_RE = re.compile(r'(?i)^(?:contrase(?:ñ|n)a|clave|password|passwd|pwd|pass|psk|secret)s?$')
SEPARADORES = ('\t', ';', '|', ',')


def tapar_columnas(lines):
    """Tabla pegada con encabezado (tabuladores, ; | o ,): la columna de la contraseña se tapa hasta la línea vacía."""
    out, col, sep = [], None, None
    for ln, t in lines:
        if not t.strip():
            col = None
        elif col is not None:
            c = t.split(sep)
            if col < len(c) and c[col].strip():
                c[col] = '<REDACTED:password>'
                t = sep.join(c)
        else:
            for x in SEPARADORES:
                c = [y.strip() for y in t.split(x)]
                k = [i for i, y in enumerate(c) if COLUMNA_CLAVE_RE.match(y)]
                if len(c) > 1 and k:
                    col, sep = k[0], x
                    break
        out.append((ln, t))
    return out


def raw_block_secret_reason(cmd):
    """Motivo por el que un bloque no se copia a raw_sanitized/ (S-08, lista corta desde la 1.2.5), o ''.

    Solo los comandos cuya salida muestra secretos en formas que ninguna regla reconoce de forma segura (tablas de
    comunidades o llaves, valores sin palabra clave en la línea, configuración sin su contexto)."""
    low = ' '.join((cmd or '').split()).lower()
    for rx, why in RAW_BLOCKED_RES:
        if rx.search(low):
            return 'the command shows secrets (%s)' % why
    if RAW_SECRET_CMD_RE.search(low.split('|')[0].replace('/', ' ')):   # RouterOS 7: '/radius/print'
        return 'the command may show secrets'
    return ''


def command_blocked(platform, cmd):
    """Lista de bloqueo de comandos_faltantes (C-01). Devuelve el motivo o '' si el comando se puede pedir."""
    c = ' '.join(cmd.split())
    low = c.lower()
    base = low.split('|')[0]
    for rx, why in BLOCKED_COMMAND_RES:
        if rx.search(low):
            return why
    if re.search(r'key|community|password|secret', base):
        return 'secret keyword before the filter'
    if platform in ('cisco_ios', 'cisco_iosxe', 'cisco_asa', 'cisco_ftd', 'unknown', 'cisco_wlc9800', 'dell_os9',
                    'dell_os10') and re.match(r'^show\s+(?:standby|vrrp)\b', low) and 'brief' not in low:
        return 'show standby / show vrrp without brief'
    if re.match(r'^(?:show|sh)\s+run', low):
        if platform == 'cisco_nxos':
            return '' if c == RUNNING_CONFIG_FILTER_NXOS else 'running-config without the exact filter'
        if c != RUNNING_CONFIG_FILTER:
            return 'running-config without the exact filter'
        return ''
    if platform in EXPORT_ONLY_PLATFORMS and re.search(r'\bconfiguration\b|(?<![a-z])config\b|\bbackup\b|/export', low):
        return '%s configuration: only as a repository export' % platform
    if not SAFE_COMMAND_RE.match(c) or UNSAFE_COMMAND_RE.search(c):
        return 'not an allowed read-only command'
    return ''
