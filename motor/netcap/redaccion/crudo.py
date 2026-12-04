# -*- coding: utf-8 -*-
"""Qué comandos pueden guardarse en crudo y cuáles se bloquean"""

import re

from ..comandos import EXPORT_ONLY_PLATFORMS, RUNNING_CONFIG_FILTER, RUNNING_CONFIG_FILTER_NXOS
from .candidatos import secret_candidates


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
    (re.compile(r'^\s*show\s+configuration\b', re.I), 'configuración completa (pedir export del repositorio)'),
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
    (re.compile(r'\bwg\s+showconf\b', re.I), 'wg showconf'),
]
# 1.6.0 (D23): una sección de show tech-support sin parser no se copia a raw_sanitized/ (volcados de memoria,
# bitácoras con comandos de configuración registrados) salvo que su comando esté en esta lista corta y explícita.
# Editable: un comando por cadena, completo, tal como aparece en el encabezado de la sección.
TECH_RAW_SAFE_RES = [re.compile(r'^%s$' % r'\s+'.join(re.escape(w) for w in c.split()), re.I) for c in (
    'show interfaces switchport', 'show interfaces status err-disabled', 'show vtp status', 'show env all',
    'show environment all', 'show power inline', 'show sdm prefer', 'show spanning-tree summary',
    'show lacp neighbor detail', 'show lacp counters', 'show switch stack-ring speed', 'show version installed',
    'show version running')]
TECH_RAW_REASON = 'sección de show tech-support sin parser'


def tech_raw_safe(cmd):
    """True si la salida cruda de una sección de show tech-support sin parser se puede publicar (D23)."""
    c = ' '.join((cmd or '').split())
    return any(rx.match(c) for rx in TECH_RAW_SAFE_RES)


RAW_SECRET_CMD_RE = re.compile(
    r'\bkeys?\b|key-?chain|keyring|key-string|private-key|community|passw|secret|\bpsk\b|pre-?shared|credential|'
    r'\bsnmp\b|\b(?:standby|vrrp|glbp|hsrp)\b(?!.*\bbrief\b)|wireguard|hotspot|e-mail|\bemail\b|script|scheduler|'
    r'archive|\bcat\b|\bmore\b|\btype\b|\btech(?:-support)?\b|backup|\bwlan\b(?!.*\bsummary\b)|security-profile|'
    r'\bwifi\s+security|\bwireless\s+security|ldap|ipsec\s+(?:identity|peer|installed-sa)|\bradius\s+print',
    re.I)


RAW_EXTRA_SECRET_RE = re.compile(r'(?i)(?<![\w-])(?:password|passwd|pwd|secret|psk|token)\s*[:=]\s*'
                                 r'(?P<v>"[^"]+"|[^\s<]\S*)')
# En español ('clave enable X', 'Contraseña: dos palabras') se redacta el resto de la línea
RAW_EXTRA_ES_RE = re.compile(r'(?i)(?<![\w-])(?:clave|contrase(?:ñ|n)a)s?(?![\w-])\s*[:=]?\s*(?P<v>[^\s<].*?)\s*$')


def raw_candidate_redact(run, text):
    """Salida cruda (1.2.5): un candidato a secreto (el valor junto a key, password, secret, community...) que ninguna
    regla redactó se reemplaza por <REDACTED:candidato> en su línea. La salida cruda no alimenta verificaciones; perder
    una palabra junto a una palabra clave es preferible a una fuga o a una corrida sin paquete (código 3)."""
    cands = [v for _kind, v in secret_candidates(text)]
    # Además (solo en la salida cruda): 'Password: X', 'Contraseña = X', 'clave X' en cualquier caja; una nota pegada
    # entre comandos puede traer una contraseña así, y la salida cruda no alimenta verificaciones.
    cands += [m.group('v') for m in RAW_EXTRA_SECRET_RE.finditer(text)]
    cands += [m.group('v') for m in RAW_EXTRA_ES_RE.finditer(text)]
    for v in cands:
        v = v.strip('"\'')
        if len(v) < 4 or '<REDACTED' in v or v not in text:
            continue
        text = text.replace(v, '<REDACTED:candidato>')
        run.raw_candidates_redacted += 1
    return text


def raw_block_secret_reason(cmd):
    """Motivo por el que un bloque no se copia a raw_sanitized/ (S-08, lista corta desde la 1.2.5), o ''.

    Solo los comandos cuya salida muestra secretos en formas que ninguna regla reconoce de forma segura (tablas de
    comunidades o llaves, valores sin palabra clave en la línea, configuración sin su contexto)."""
    low = ' '.join((cmd or '').split()).lower()
    for rx, why in RAW_BLOCKED_RES:
        if rx.search(low):
            return 'el comando muestra secretos (%s)' % why
    if RAW_SECRET_CMD_RE.search(low.split('|')[0]):
        return 'el comando puede mostrar secretos'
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
        return 'palabra de secreto antes del filtro'
    if platform in ('cisco_ios', 'cisco_iosxe', 'cisco_asa', 'cisco_ftd', 'unknown', 'cisco_wlc9800', 'dell_os9',
                    'dell_os10') and re.match(r'^show\s+(?:standby|vrrp)\b', low) and 'brief' not in low:
        return 'show standby / show vrrp sin brief'
    if re.match(r'^(?:show|sh)\s+run', low):
        if platform == 'cisco_nxos':
            return '' if c == RUNNING_CONFIG_FILTER_NXOS else 'running-config sin el filtro exacto'
        if c != RUNNING_CONFIG_FILTER:
            return 'running-config sin el filtro exacto'
        return ''
    if platform in EXPORT_ONLY_PLATFORMS and re.search(r'\bconfiguration\b|(?<![a-z])config\b|\bbackup\b|/export', low):
        return 'configuración de %s: solo como export del repositorio' % platform
    if not SAFE_COMMAND_RE.match(c) or UNSAFE_COMMAND_RE.search(c):
        return 'no es un comando de lectura permitido'
    return ''
