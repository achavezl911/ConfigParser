# -*- coding: utf-8 -*-
"""Reglas de redacción de secretos y sus funciones de contexto y forma"""

import re

from .contexto import excepcion


# =============================================================================
# REDACCIÓN DE SECRETOS (sección 6)
# =============================================================================

_V = r'(?P<v>(?!<REDACTED)(?!\d+\s+<REDACTED)[^\s]+)'
_VQ = r'(?P<v>(?![\'"]?<REDACTED)(?:\'[^\']*\'|"[^"]*"|[^\s]+))'
_T = r'(?:(?P<t>\d)\s+)?'


def _VR(stops=''):
    """Valor hasta el fin de línea (IOS toma el resto de la línea como contraseña o llave), entre comillas o no,
    que se detiene antes de las palabras clave finales indicadas (ASA: '... encrypted privilege 15')."""
    if stops:
        tail = r'(?:[ \t]+(?!(?:%s)\b)\S+)*' % stops
        end = r'(?=[ \t]*$|[ \t]+(?:%s)\b)' % stops
    else:
        tail = r'(?:[ \t]+\S+)*'
        end = r'(?=[ \t]*$)'
    return (r'(?P<v>(?![\'"]?<REDACTED)(?!\d+\s+<REDACTED)(?:"[^"]*"(?=[ \t]|$)|\'[^\']*\'(?=[ \t]|$)|\S+'
            + tail + r'))' + end)


# Prefijos de hash que storage_type reconoce y que no son MD5 ('$1$')
HASH_PREFIXES = ('$5$', '$6$', '$8$', '$9$', '$sha512$', '$2y$', '$2a$', '$2b$')


def storage_type(t, value, line):
    """Clasifica el almacenamiento de una credencial antes de redactarla (para MG-07).

    1.8.0 (D-26): NX-OS escribe 'password 5' delante de cualquier hash; el que manda es el prefijo del hash. Con otro
    tipo manda el número: en 'password 0 $5$x' el texto es la contraseña."""
    v = (value or '').strip('\'"')
    if t is not None and not (t == '5' and v.startswith(HASH_PREFIXES)):
        return 'type_%s' % t
    if v.startswith('$1$'):
        return 'type_5'
    if v.startswith('$5$'):
        return 'sha256'
    if v.startswith('$6$'):
        return 'sha512'
    if v.startswith('$8$'):
        return 'type_8'
    if v.startswith('$9$'):
        return 'type_9'
    if v.startswith('$sha512$'):
        return 'pbkdf2' if re.search(r'\bpbkdf2\b', line) else 'sha512'
    if v.startswith(('$2y$', '$2a$', '$2b$')):
        return 'bcrypt'
    if re.search(r'\bpbkdf2\b', line):
        return 'pbkdf2'
    if re.search(r'\s(?:encrypted|nt-encrypted)\b', line):
        return 'md5'
    return 'cleartext'


class RedactionRule(object):
    """Regla de redacción: reemplaza solo el grupo 'v' por <REDACTED:tipo>.

    'shape' clasifica el valor antes de redactar: devuelve 'secret' (se redacta) u otra clasificación
    ('file_reference', 'fixed_value'), en cuyo caso la línea queda igual y solo se registra la clasificación.
    """

    def __init__(self, rtype, pattern, families, context=None, cred=None, flags=0, storage_fixed=None, shape=None):
        self.rtype = rtype
        self.regex = re.compile(pattern, flags)
        self.families = families
        self.context = context
        self.cred = cred
        self.storage_fixed = storage_fixed
        self.shape = shape


# Clasificaciones de redactions.csv (sección 1.2 de la v1.2.0)
CLASS_SECRET = 'secret'
CLASS_FILE_REF = 'file_reference'
CLASS_FIXED = 'fixed_value'
CLASS_PUBLIC_BLOCK = 'public_block'
CLASS_CANDIDATE = 'candidate'           # 1.6.1: posible secreto, tapado solo en su línea; no cuenta en SEC-01
CLASS_UNLISTED = 'unlisted_section'     # 1.6.1: sección de config.xml que el programa no lee

WG_KEY_RE = re.compile(r'^[A-Za-z0-9+/]{43}=$')
FIXED_SECRET_VALUES = ('none', 'disable', 'disabled', 'enable', 'enabled', 'default')


def _shape_key_or_path(value):
    """Llave privada (WireGuard u otra): secreto solo si tiene forma de llave; una ruta es referencia a archivo."""
    v = value.strip('\'"')
    if v.startswith('/') or re.match(r'^[A-Za-z]:[\\/]', v) or re.search(r'\.(?:key|pem|priv|der)$', v, re.I):
        return CLASS_FILE_REF
    if v.lower() in FIXED_SECRET_VALUES:
        return CLASS_FIXED
    return CLASS_SECRET


def _shape_fixed(value):
    """Palabras fijas ('storage-key none') no son secretos."""
    return CLASS_FIXED if value.strip('\'"').lower() in FIXED_SECRET_VALUES else CLASS_SECRET


def _ctx_aaa_server(red):
    top = red.top_line
    return bool(re.match(r'^(?:aaa-server\s+\S+.*\bhost\b|tacacs\s+server\b|radius\s+server\b|'
                         r'tacacs-server\s+host\b|radius-server\s+host\b)', top))


def _ctx_line(red):
    return red.top_line.startswith('line ')


def _ctx_config_generic(red):
    if not red.in_config or excepcion(red.current_line):
        return False
    s = red.current_line.strip().lower()
    for prefix in ('description', 'remark', 'alias', 'banner', 'name ', 'names', 'object', 'network-object',
                   'group-object', 'aaa ', 'no ', 'service ', 'password encryption', 'password-policy',
                   'password-management', 'security passwords', 'snmp-server enable', 'ip ospf authentication key-chain',
                   'access-list', 'crypto key', 'ssh ', 'authentication ', 'username', 'enable '):
        if s.startswith(prefix):
            return False
    if re.match(r'^\S+\s+remark\b', s) or ' description ' in s:
        return False
    return True


def _ctx_not_asa(red):
    """La forma 'snmp-server host <host> <comunidad>' no existe en el ASA (allí siempre va 'community')."""
    return not red.asa


def _ctx_not_descr(red):
    """Las reglas sin ancla no actúan sobre descripciones, comentarios ni banners."""
    s = red.current_line.lstrip().lower()
    return not (s.startswith(('description', 'remark', 'banner', 'alias', '!', 'name ')) or ' description ' in s or
                re.match(r'^\S+\s+remark\b', s))


def _ctx_routeros_snmp(red):
    return 'snmp community' in red.cmd_lower or 'snmp/community' in red.cmd_lower or \
        red.ros_section.startswith('/snmp community') or red.ros_section.startswith('/snmp/community')


def _ctx_edgeos_config(red):
    line = red.current_line
    s = line.lstrip()
    if ' description ' in s or s.startswith('description ') or excepcion(line):
        return False
    if red.family == 'edgeos':
        return line.startswith('set ') or red.in_config
    return line.startswith('set ')


CISCO = ('cisco', 'clish', None)
_I = re.I
# Palabras clave que pueden seguir a una contraseña o llave en la misma línea (ASA, NX-OS): el valor termina antes.
_STOP_USER = r'encrypted|nt-encrypted|pbkdf2|privilege|role|mschap|expire|view|attributes'
_STOP_AAA = (r'authentication|accounting|timeout|retransmit|port|auth-port|acct-port|single-connection|test|'
             r'directed-request|key-wrap|ignore-acct-port|ignore-auth-port')
# Valor de autenticación FHRP: hasta el fin de línea, sin tomar 'md5'/'text'/'key-chain' como valor.
_VFHRP = (r'(?P<v>(?![\'"]?<REDACTED)(?!\d+\s+<REDACTED)(?!(?:md5|text|key-chain|key-string)(?:\s|$))'
          r'\S+(?:[ \t]+(?!(?:timeout|compatibility)\b)\S+)*)(?=[ \t]*$|[ \t]+(?:timeout|compatibility)\b)')
# 1.8.0 (D-106) [sup.]: en NX-OS, 'password 5 !' o 'password 5 *' es un usuario sin contraseña utilizable (p. ej. el que
# crea SNMPv3): no hay hash que tapar ni credencial que evaluar. Solo el signo suelto; con algo más, es un valor.
_NO_PASSWORD = r'(?!5\s+[!*](?:[ \t]*$|[ \t]+(?:%s)\b))' % _STOP_USER
REDACTION_RULES = [
    # --- Cisco IOS / IOS-XE / NX-OS / ASA / FTD (sin distinguir mayúsculas: plantillas y comandos tecleados) ---
    RedactionRule('enable_secret', r'^\s*enable\s+(?:algorithm-type\s+\S+\s+)?(?:secret|password)\s+'
                  r'(?:level\s+\d+\s+)?' + _T + _VR(r'encrypted|pbkdf2|level'), CISCO, cred='login', flags=_I),
    RedactionRule('user_password', r'^\s*username\s+\S+(?:\s+\S+)*?\s+(?:secret|password)\s+'
                  r'(?:(?:hash|plain|encrypted)\s+)?' + _NO_PASSWORD + _T + _VR(_STOP_USER), CISCO, cred='login',
                  flags=_I),
    # ASA 8.x-9.6: contraseña de acceso por telnet/ssh ('passwd <hash> encrypted')
    RedactionRule('line_password', r'^\s*passwd\s+' + _V, CISCO, cred='login', flags=_I),
    RedactionRule('key_string', r'(?<![\w-])key-string\s+' + _T +
                  r'(?P<v>(?!<REDACTED)(?!\d+\s+<REDACTED)\S.*?)\s*$', CISCO, context=_ctx_not_descr, cred='key',
                  flags=_I),
    RedactionRule('aaa_server_key', r'^\s+key\s+' + _T + _VR(_STOP_AAA), CISCO, context=_ctx_aaa_server, cred='key',
                  flags=_I),
    RedactionRule('aaa_server_key', r'^\s*(?:tacacs-server|radius-server)\s+(?:host\s+\S+\s+(?:\S+\s+)*?)?key\s+'
                  + _T + _VR(_STOP_AAA), CISCO, cred='key', flags=_I),
    RedactionRule('aaa_server_key', r'^\s*aaa-server\s+\S+\s+(?:\(\S+\)\s+)?host\s+\S+\s+key\s+' + _VR(_STOP_AAA),
                  CISCO, cred='key', flags=_I),
    # ASA: clave RADIUS común por servidor (aaa-server ... host -> radius-common-pw)
    RedactionRule('radius_key', r'^\s*radius-common-pw\s+' + _T + _VR(), CISCO, cred='key', flags=_I),
    # IOS: aaa group server -> server-private <ip> [...] key [tipo] <valor>
    RedactionRule('aaa_server_key', r'^\s*server-private\s+\S+\s+(?:\S+\s+)*?key\s+' + _T + _VR(_STOP_AAA), CISCO,
                  cred='key', flags=_I),
    # IOS: contraseñas de cliente FTP/HTTP/SCP/TFTP/rcmd
    RedactionRule('client_password', r'^\s*ip\s+(?:ftp|tftp|scp|rcmd|http\s+client)\s+(?:\S+\s+)*?password\s+'
                  + _T + _V, CISCO, cred='key', flags=_I),
    # RANCID: '!VTP: MD5 digest : 0x..' (digest derivado de la contraseña VTP)
    RedactionRule('vtp_md5_digest', r'^!VTP:\s*MD5 digest\s*:\s*(?P<v>(?!<REDACTED)0x[0-9A-Fa-f]{2}(?:\s+0x[0-9A-Fa-f]{2})*)',
                  CISCO, cred='key'),
    RedactionRule('snmp_community', r'^\s*snmp-server\s+community\s+' + _T + _VQ, CISCO, cred='snmp', flags=_I),
    RedactionRule('snmp_community', r'^\s*snmp-server\s+host\s+.*?\scommunity\s+' + _T + _VQ, CISCO, cred='snmp',
                  flags=_I),
    # snmp-server host <IPv4|IPv6|nombre> [vrf X] [traps|informs] [version 1|2c] <comunidad> (IOS / NX-OS). No aplica
    # al ASA ('snmp-server host <interfaz> <ip|objeto> ... community X', que cubre la regla anterior).
    RedactionRule('snmp_community', r'^\s*snmp-server\s+host\s+\S+\s+(?!.*\bversion\s+3\b)(?!.*\scommunity\s)'
                  r'(?:(?:vrf|use-vrf)\s+\S+\s+)?(?:(?:traps?|informs?)\s+)?(?:version\s+(?:1|2c)\s+)?'
                  r'(?P<v>(?!<REDACTED)(?!(?:use-vrf|source-interface|filter-vrf|udp-port|vrf|version|traps?|informs?|'
                  r'poll|community)(?:\s|$))(?!\d+\.\d+\.\d+\.\d+(?:\s|$))(?![0-9A-Fa-f]*:[0-9A-Fa-f:]*(?:\s|$))\S+)',
                  CISCO, context=_ctx_not_asa, cred='snmp', flags=_I),
    RedactionRule('snmp_user_auth', r'^\s*snmp-server\s+user\s+.*?\sauth\s+(?:md5|sha\S*)\s+(?:encrypted\s+)?' + _V,
                  CISCO, cred='key', flags=_I),
    RedactionRule('snmp_user_priv', r'^\s*snmp-server\s+user\s+.*?\spriv\s+(?:(?:des|3des|aes(?:[- ]?\d+)?)\s+)?'
                  r'(?P<v>(?!<REDACTED)(?!\d+\s+<REDACTED)(?!localizedkey\b)[^\s]+)', CISCO, cred='key', flags=_I),
    # Junos: 'pre-shared-key ascii-text "X"; ## SECRET-DATA'
    RedactionRule('pre_shared_key', r'(?<![\w-])ascii-text\s+(?P<v>(?!"?<REDACTED)(?:"[^"]*"|[^\s;"][^\s;]*))', None, cred='key', flags=_I),
    RedactionRule('isakmp_key', r'^\s*crypto\s+isakmp\s+key\s+' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('pre_shared_key', r'(?<![<\w-])pre-shared-key\s+(?:(?:local|remote|hex|ascii-text)\s+)?'
                  r'(?:address\s+\S+(?:\s+\d+\.\d+\.\d+\.\d+)?\s+key\s+)?' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('ospf_key', r'\bmessage-digest-key\s+\d+\s+md5\s+' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('ospf_key', r'\bospf\s+authentication-key\s+' + _T + _V, CISCO, cred='key', flags=_I),
    # OSPFv3 con IPsec: 'authentication ipsec spi N sha1 <llave>' y 'encryption ipsec spi N esp <cifrado> <llave> sha1 <llave>'
    RedactionRule('ospf_key', r'\bencryption\s+ipsec\s+spi\s+\d+\s+esp\s+(?:des|3des|aes-cbc(?:\s+\d+)?)\s+' + _T + _V,
                  CISCO, cred='key', flags=_I),
    RedactionRule('ospf_key', r'\b(?:authentication|encryption)\s+ipsec\s+spi\s+\d+\s+.*?\b(?:md5|sha1)\s+' + _T + _V,
                  CISCO, cred='key', flags=_I),
    # Autenticación de primer salto (HSRP, VRRP, GLBP) y NHRP
    RedactionRule('fhrp_auth', r'\b(?:standby|vrrp|glbp)\s+(?:\d+\s+)?authentication\s+(?:text\s+|md5\s+key-string\s+)?'
                  + _T + _VFHRP, CISCO, context=_ctx_not_descr, cred='key', flags=_I),
    RedactionRule('fhrp_auth', r'^\s+authentication\s+(?:text|md5\s+key-string)\s+' + _T + _VFHRP, CISCO, cred='key',
                  flags=_I),
    RedactionRule('nhrp_auth', r'\bip\s+nhrp\s+authentication\s+' + _V, CISCO, context=_ctx_not_descr, cred='key',
                  flags=_I),
    RedactionRule('bgp_password', r'^\s*neighbor\s+\S+\s+password\s+' + _T + _VR(), CISCO, cred='key', flags=_I),
    RedactionRule('line_password', r'^\s+password\s+' + _T + _VR(r'encrypted'), CISCO, context=_ctx_line,
                  cred='login', flags=_I),
    RedactionRule('ppp_password', r'\bppp\s+(?:chap|pap)\s+(?:\S+\s+)*?password\s+' + _T + _V, CISCO, cred='key',
                  flags=_I),
    RedactionRule('wpa_psk', r'\bwpa-psk\s+(?:ascii|hex)\s+' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('failover_key', r'^\s*failover\s+key\s+(?:hex\s+)?' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('ldap_password', r'^\s*ldap-login-password\s+' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('ntp_key', r'^\s*ntp\s+authentication-key\s+\d+\s+(?:md5|sha\d*|cmac\S*)\s+' + _T + _V, CISCO,
                  cred='key', flags=_I),
    # IOS 'password-encrypt' / ASA 'password-encryption <nueva> [<anterior>]'
    RedactionRule('config_key', r'^\s*key\s+config-key\s+password-encrypt(?:ion)?\s+' + _VR(), CISCO, cred='key',
                  flags=_I),
    RedactionRule('storage_key', r'^\s*storage-key\s+' + _V, CISCO, cred='key', shape=_shape_fixed, flags=_I),
    RedactionRule('eigrp_key', r'^\s*authentication\s+key\s+eigrp\s+\d+\s+' + _T + _V, CISCO, cred='key', flags=_I),
    # 'test aaa' en EXEC: la contraseña es un argumento posicional
    RedactionRule('password', r'^\s*test\s+aaa\s+(?:group\s+\S+\s+(?:server\s+\S+\s+)?|server\s+\S+\s+\S+\s+)'
                  r'(?:vrf\s+\S+\s+)?\S+\s+' + _V, CISCO, cred='key', flags=_I),
    RedactionRule('password', r'^\s*test\s+aaa-server\s+.*?\bpassword\s+' + _V, CISCO, cred='key', flags=_I),
    # authentication-key genérico (OSPF de interfaz, IS-IS, NTP sin algoritmo, etc.)
    RedactionRule('authentication_key', r'(?<![\w-])authentication-key\s+(?:\d+\s+(?=\S+\s+\S))?'
                  r'(?:(?:md5|sha\d*|cmac\S*|hmac\S*)\s+)?' + _T +
                  r'(?P<v>(?!<REDACTED)(?!(?:md5|sha\d*|cmac\S*|hmac\S*)(?:\s|$))(?!\d+\s+<REDACTED)[^\s]+)',
                  CISCO, cred='key', flags=_I),
    RedactionRule('password', r'(?<![\w-])(?:password|secret)\s+' + _T + _V, CISCO, context=_ctx_config_generic,
                  cred='key', flags=_I),
    # --- EdgeOS / VyOS ---
    RedactionRule('private_key', r'(?<![\w-])private-key\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='key', shape=_shape_key_or_path),
    RedactionRule('md5_key', r'(?<![\w-])md5-key\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='key'),
    RedactionRule('pre_shared_secret', r'(?<![\w-])(?<!mode )pre-shared-secret\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='key'),
    # WireGuard: PSK del par; SNMPv3: llaves de autenticación y privacidad
    RedactionRule('pre_shared_key', r'(?<![\w-])(?:preshared-key|plaintext-key|encrypted-key)\s+' + _VQ,
                  ('edgeos', None), context=_ctx_edgeos_config, cred='key'),
    RedactionRule('radius_key', r'(?<![\w-])radius-server\s+\S+\s+key\s+' + _VQ, ('edgeos', None),
                  context=_ctx_edgeos_config, cred='key'),
    RedactionRule('password_hash', r'(?<![\w-])encrypted-password\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='login'),
    RedactionRule('plaintext_password', r'(?<![\w-])plaintext-password\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='login', storage_fixed='cleartext'),
    RedactionRule('snmp_community', r'(?<![\w-])community\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='snmp'),
    RedactionRule('secret', r'(?<![\w-])(?:secret|password)\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='key'),
    # --- RouterOS ---
    RedactionRule('secret', r'(?<![\w-])(?:secret|password|authentication-password|encryption-password|private-key|'
                  r'passphrase|wpa-pre-shared-key|wpa2-pre-shared-key|pre-shared-key|preshared-key|ipsec-secret|'
                  r'authentication-key|trap-community|tcp-md5-key|mschapv2-password|static-key-\d|auth-key|enc-key|psk)='
                  # 1.2.5: un valor cortado ('valor\' o 'valor\n' y el resto tras espacios, sin '=') es un solo valor
                  # y uno entre comillas llega hasta el corte
                  r'(?P<v>(?!"?<REDACTED)"[^"]*(?:"|\\$)|[^\s]*\\n?\s+[^\s=]+(?=\s|$)|[^\s]+)', ('routeros',), cred='key'),
    RedactionRule('snmp_community', r'^\s*trap-community:\s*' + _V, ('routeros',), cred='snmp'),
    RedactionRule('snmp_community', r'(?<![\w-])name=(?P<v>(?!"?<REDACTED)"[^"]*"|[^\s]+)', ('routeros',),
                  context=_ctx_routeros_snmp, cred='snmp'),
    # /snmp community print sin 'detail': la comunidad es la segunda columna de la tabla
    RedactionRule('snmp_community', r'^\s*\d+\s+(?:[*XI]{1,3}\s+)?(?P<v>(?!"?<REDACTED)(?![\w-]+=)[^\s]+)',
                  ('routeros',), context=_ctx_routeros_snmp, cred='snmp'),
    # show snmp community (IOS / NX-OS)
    RedactionRule('snmp_community', r'^\s*Community name:\s*' + _V, CISCO, cred='snmp'),
    # show snmp host (IOS): con v1/v2c el campo 'user' es la comunidad; con v3 es un usuario y no se redacta
    RedactionRule('snmp_community', r'^\s*user:\s*' + _V + r'(?=\s+security model:\s*v(?:1|2c)\b)', CISCO,
                  cred='snmp'),
    # --- Hirschmann HiOS y Cisco AireOS (prompt entre paréntesis) ---
    RedactionRule('snmp_community', r'^\s*snmp\s+community\s+(?:ro|rw)\s+' + _V, ('hios',), cred='snmp', flags=_I),
    RedactionRule('snmp_community', r'(?<![\w-])community\s+(?!(?:ro|rw|create|delete|accessmode|ipaddr|mode)(?:\s|$))'
                  + _V, ('hios',), cred='snmp', flags=_I),
    RedactionRule('user_password', r'^\s*users\s+password\s+\S+\s+' + _V, ('hios',), cred='login', flags=_I),
    RedactionRule('aaa_server_key', r'^\s*radius\s+server\s+.*?\bsecret\s+' + _V, ('hios',), cred='key', flags=_I),
    RedactionRule('snmp_community', r'^\s*config\s+snmp\s+community\s+(?:create|delete|accessmode\s+\S+|ipaddr\s+\S+'
                  r'\s+\S+|mode\s+\S+)\s+' + _V, ('hios',), cred='snmp', flags=_I),
    RedactionRule('aaa_server_key', r'^\s*config\s+(?:radius|tacacs)\s+\S+\s+add\s+.*?\b(?:ascii|hex)\s+' + _V,
                  ('hios',), cred='key', flags=_I),
    RedactionRule('user_password', r'^\s*config\s+mgmtuser\s+(?:add|password)\s+\S+\s+' + _V, ('hios',),
                  cred='login', flags=_I),
    # --- Cualquier plataforma ---
    # PSK de WLAN (Catalyst 9800 'security wpa psk set-key ascii 0 X'; AireOS '... psk set-key ascii X')
    RedactionRule('wpa_psk', r'(?<![\w-])set-key\s+(?:ascii|hex)\s+' + _T + _V, None, context=_ctx_not_descr,
                  cred='key', flags=_I),
    # wg showconf (WireGuard)
    RedactionRule('private_key', r'^\s*(?:PrivateKey|PresharedKey)\s*=\s*' + _V, None, cred='key'),
    # Contraseña con eco tras el aviso del equipo o del sistema ('Password: X', '[sudo] password for u: X')
    RedactionRule('password', r'^\s*(?:\[sudo\]\s+)?(?:enter\s+|new\s+|old\s+|retype\s+|re-enter\s+|confirm\s+)?'
                  r'(?:password|passphrase|passwd)(?:\s+for\s+\S+)?\s*:\s*(?P<v>(?!<REDACTED)\S+)\s*$', None, cred='key',
                  shape=_shape_fixed, flags=_I),
    # Contraseña en URL (EEM, archive path, kron, scheduler, copy)
    RedactionRule('url_password', r'(?i)\b(?:ftp|sftp|scp|tftp|https?|smb)://[^:/\s@"\']+:'
                  r'(?P<v>(?!<REDACTED)[^\s"\']+)@(?=[^\s@"\']+)', None, cred='key'),
]


# Palabras clave de comandos con secretos: un comando tecleado con abreviaturas se expande antes de redactar.
TYPED_KEYWORDS = ('snmp-server', 'community', 'host', 'user', 'username', 'password', 'secret', 'privilege',
                  'enable', 'tacacs-server', 'radius-server', 'key', 'key-string', 'crypto', 'isakmp', 'standby',
                  'authentication', 'neighbor', 'server-private', 'ntp', 'authentication-key', 'message-digest-key',
                  'pre-shared-key', 'version', 'traps', 'informs', 'algorithm-type', 'failover', 'passwd',
                  'ldap-login-password', 'radius-common-pw', 'vrrp', 'glbp', 'nhrp', 'level')


def expand_typed_keywords(cmd):
    """Expande las abreviaturas no ambiguas de las primeras palabras ('usern x priv 15 sec Y' ->
    'username x privilege 15 secret Y'). Solo se usa para redactar."""
    toks = cmd.split(' ')
    out = []
    for i, t in enumerate(toks):
        low = t.lower()
        if i < 8 and len(low) >= 2 and low not in TYPED_KEYWORDS and re.match(r'^[a-z][a-z-]*$', low):
            cands = [k for k in TYPED_KEYWORDS if k.startswith(low)]
            if len(cands) == 1:
                t = cands[0]
        out.append(t)
    return ' '.join(out)


# Tipos PEM públicos: se conservan (1.2.5). Todo otro tipo se omite como llave privada.
PEM_PUBLIC_KINDS = frozenset(('CERTIFICATE', 'TRUSTED CERTIFICATE', 'X509 CERTIFICATE', 'PUBLIC KEY',
                              'RSA PUBLIC KEY', 'CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST', 'X509 CRL',
                              'PKCS7', 'DH PARAMETERS', 'EC PARAMETERS'))
_PEM_BODY_RE = re.compile(r'^(?:[A-Za-z0-9+/=]+|[A-Za-z][\w-]*:\s.*)$')   # base64 o encabezado (Proc-Type:)
_CERT_HEX_RE = re.compile(r'^[0-9A-Fa-f]+(?:\s+[0-9A-Fa-f]+)*$')
_ROS_SCRIPT_RE = re.compile(r'(?<![\w-])(?:source|on-event|on-up|on-down|on-login|on-logout|lease-script|'
                            r'up-script|down-script|test-script|script)=')
ROS_EXPORT_HEADER_RE = re.compile(r'^#.*\bby RouterOS\b')


def _ros_quote_end(s, i):
    """Índice de la comilla de cierre no escapada desde i, o -1 si el valor sigue en la línea siguiente."""
    n = len(s)
    while i < n:
        c = s[i]
        if c == '\\':
            i += 2
            continue
        if c == '"':
            return i
        i += 1
    return -1
