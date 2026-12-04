# -*- coding: utf-8 -*-
"""Candidatos a secreto en la fuente cruda (autochequeo por valor)"""

import re


# =============================================================================
# CANDIDATOS A SECRETO EN LA FUENTE CRUDA (autochequeo por valor, sección 1.3 de la v1.2.0)
# =============================================================================

_CAND_TRIGGER_RE = re.compile(r'key|passw|secret|community|pw\b|pw>|psk|shared|auth|priv|prv|md5|sha|hash|://',
                              re.I)
_CAND_XML_RE = re.compile(r'<([A-Za-z0-9_:.-]*(?:pw|pass|secret|key|psk|community|prv|hash|tls)[A-Za-z0-9_.-]*)'
                          r'(?:\s[^<>]*)?>(?:<!\[CDATA\[)?([^<\s\]][^<\]]*)(?:\]\]>)?</\1>', re.I)
# Etiquetas que contienen esas palabras sin guardar un secreto (llaves públicas, identificadores, tipos)
_CAND_XML_NOT_RE = re.compile(r'pub|authorized|keyid|keylen|keytype|_type$|algorithm|^type$|hash_alg|keyonly|'
                              r'_enable$|lifetime|expires', re.I)
_CAND_KEYWORDS = frozenset(['key', 'password', 'passwd', 'secret', 'community', 'pw', 'psk', 'pre-shared-key',
                            'auth', 'priv', 'md5', 'sha', 'shared', 'key-string'])
# Autenticación de primer salto (HSRP/VRRP/GLBP): el valor sigue a 'authentication [text]'
_CAND_FHRP_RE = re.compile(r'\b(?:standby|vrrp|glbp|hsrp)\s+(?:\d+\s+)?authentication\s+(?:text\s+)?'
                           r'(?!md5\b|text\b|key-chain\b)(\S+)\s*$|^\s+authentication\s+text\s+(\S+)\s*$')
# Líneas cuyo texto es libre (descripciones, banners, ubicación): no se toman candidatos
_CAND_FREE_TEXT_RE = re.compile(r'^\s*(?:description|remark|banner|alias|title|motd|snmp-server\s+(?:location|contact|enable)|'
                                r'snmp\s+(?:location|contact)|location|contact|name\s+\S+\s+\S+\s+description)\b|'
                                r'^\s*\S+\s+remark\b|\sdescription\s|^\s*(?:set\s+)?\S.*\sdescription\s', re.I)
_CAND_SUFFIXES = ('-key', '-password', '-passwd', '-secret', '-pw', '-psk', '-community')
# 1.2.5: salidas de estado cuyas columnas de texto son descripciones o nombres (texto libre, como 'description' en la
# configuración). Sin esto, una descripción 'key Server01' terminaba en las tablas y la corrida, sin paquete (código 3).
FREE_TEXT_PARSERS = frozenset((
    'parse_ios_int_status', 'parse_interfaces_description', 'parse_ip_int_brief', 'parse_nxos_ip_brief',
    'parse_interface_detail', 'parse_interfaces_trunk', 'parse_port_channel', 'parse_transceivers',
    'parse_interface_errors', 'parse_cdp_detail', 'parse_cdp_kv_ise', 'parse_lldp_detail', 'parse_lldp_brief_dell',
    'parse_lldpd_neighbors', 'parse_hios_lldp', 'parse_hios_ports', 'parse_vlan_brief', 'parse_mac_table', 'parse_arp',
    'parse_stp', 'parse_inventory', 'parse_show_switch', 'parse_show_module', 'parse_ros_interfaces', 'parse_ros_vlans',
    'parse_ros_neighbors', 'parse_edgeos_interfaces', 'parse_aireos_interfaces', 'parse_ubnt_discover'))
# Palabras con esas terminaciones que no anteceden un secreto (telemetry transform: 'join-key <campo>')
_CAND_NOT_KEYWORDS = frozenset(['join-key', 'primary-key', 'sort-key', 'hash-key', 'lookup-key', 'match-key'])
_CAND_SKIP_TOKENS = frozenset(['0', '5', '6', '7', '8', '9', 'md5', 'sha', 'sha1', 'sha-1', 'sha256', 'sha384',
                               'sha512', 'aes', 'aes128', 'aes192', 'aes256', '128', '192', '256', 'des', '3des',
                               'hash', 'plain', 'encrypted', 'ascii', 'hex', 'unencrypted', 'cleartext', 'level',
                               'cipher', 'local', 'remote', 'string', 'hmac-sha1', 'hmac-md5', 'aes-128', 'aes-192',
                               'aes-256', 'text', 'key-string', 'set-key'])
# Palabras que siguen a esas claves en salidas y configuraciones sin ser secretos.
_CAND_STOP = frozenset("""
none chain generate exchange config-key password-encryption group digest entries sent received list string
connection connections network networks
config-register encryption authentication policy management recovery reset prompt encrypt enable disable
enabled disabled default lifetime timeout type mode required optional local remote rsa ec label usage
signature server client version source interface port host trap traps inform informs view read write
access-class access-list key-chain key-string key-id keyring keychain id name level all any vrf info
information database authentication-key message-digest message-digest-key accept-lifetime send-lifetime
cryptographic-algorithm md5 sha sha1 sha256 sha512 aes des 3des hmac-sha1 hmac-md5 hmac-sha-256 hash
integrity prf group-object network-object object-group object auth-type priv-type authpriv authnopriv
noauth noauthnopriv auth priv private public shared non-shared unshared yes no true false on off
address strength-check export import restriction zeroize decrypt rotation length minimum-length history lockout
expiry expire reuse-interval aging localizedkey ssh-rsa ssh-ed25519 ecdsa-sha2-nistp256 login exec dot1x mac-move
open key-management key-exchange public-keys public-key modulus usage-keys general-keys storage linkdown linkup
coldstart warmstart failure success retries order priority periodic host-mode port-control violation event fallback
""".split())


def _candidate_shape(v):
    """Un candidato debe parecer un valor secreto: no palabra clave, IP, número corto, ruta ni asteriscos."""
    if len(v) < 4 or v.lower() in _CAND_STOP or v.startswith(('<', '/', '[', '(', '{', '$(')):
        return False
    if set(v) <= set('*'):
        return False   # así muestra el ASA las llaves en 'show running-config' (no es un valor)
    if re.match(r'^[\d.:/]+$', v) or re.match(r'^\d+\.\d+\.\d+\.\d+', v):
        return False
    if re.match(r'^(?:0x)?[0-9a-f]{1,3}$', v, re.I):
        return False
    return True


_CAND_KEYS = ('key', 'passw', 'secret', 'community', 'pw', 'psk', 'shared', 'auth', 'priv', 'prv', 'md5', 'sha',
              'hash', '://')


_CAND_SNMP_HOST_RE = re.compile(r'^\s*user:\s*(\S+)\s+security model:\s*v(?:1|2c)\b', re.I)


def secret_candidates(line):
    """Candidatos amplios a secreto en una línea cruda: [(tipo, valor)]. Nunca se escriben en disco."""
    m = _CAND_SNMP_HOST_RE.match(line)
    if m and not m.group(1).startswith('<REDACTED'):
        return [('snmp_host_user', m.group(1))]
    low = line.lower()
    for k in _CAND_KEYS:
        if k in low:
            break
    else:
        return []
    if not _CAND_TRIGGER_RE.search(line):
        return []
    out = []
    for m in _CAND_XML_RE.finditer(line):
        v = m.group(2).strip()
        if len(v) >= 4 and not v.startswith('<REDACTED') and v.lower() not in _CAND_STOP and \
                not _CAND_XML_NOT_RE.search(m.group(1)) and not set(v) <= set('*'):
            out.append(('xml:' + m.group(1).lower(), v))
    for m in re.finditer(r'(?i)\b(?:ftp|sftp|scp|tftp|https?|smb)://[^:/\s@"\']+:([^\s"\']+)@(?=[^\s@"\']+)', line):
        out.append(('url_password', m.group(1)))
    if _CAND_FREE_TEXT_RE.search(line):
        return out   # texto libre: solo cuentan las formas explícitas (XML, URL)
    if 'comment=' in line:
        line = re.sub(r'comment=(?:"[^"]*"|\S+)', '', line)
    mf = _CAND_FHRP_RE.search(line)
    if mf:
        fv = mf.group(1) or mf.group(2)
        if not fv.startswith('<REDACTED'):
            out.append(('fhrp_auth', fv))
    toks = line.replace('=', ' ').split()
    n = len(toks)
    consumed = set()
    pub_at = next((i for i, x in enumerate(toks) if x.lower() in ('public-keys', 'public-key', 'pubkey',
                                                                  'authorized-keys')), n)
    for i, tok in enumerate(toks):
        if i in consumed:
            continue  # un valor ya tomado no actúa como palabra clave
        raw = tok.strip('"\'')
        if raw.endswith(':') and len(raw) > 1:
            raw = raw[:-1]   # 'Password: X'
        t = raw.lower()
        # Las palabras clave de configuración van en minúsculas (o todo en mayúsculas en una plantilla); 'Valor-psk' o
        # 'Shared License : Disabled' (texto de una salida) no son palabras clave.
        if raw != t and raw != raw.upper():
            continue
        if t not in _CAND_KEYWORDS and not (raw == t and t.endswith(_CAND_SUFFIXES)):
            continue
        if t in _CAND_NOT_KEYWORDS:
            continue
        if t == 'key' and pub_at < i:
            continue   # llave pública SSH ('authentication public-keys <id> key <llave>')
        j = i + 1
        while j < n and toks[j].strip('"\'').lower() in _CAND_SKIP_TOKENS:
            j += 1
        if j >= n:
            continue
        v = toks[j].strip('"\'')
        if _candidate_shape(v) and v.lower() not in _CAND_KEYWORDS and                 not (v == v.lower() and v.endswith(_CAND_SUFFIXES)):
            out.append((t, v))
            consumed.add(j)
    return out
