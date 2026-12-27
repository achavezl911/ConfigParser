# -*- coding: utf-8 -*-
"""Segundo reconocedor de secretos, independiente del contexto: clave y valor juntos o separados por un signo"""

import re

from .contexto import (_CAND_KEYWORDS, _CAND_SUFFIXES, FILTRO_RE, SOBRE, aparte, es_candidata, es_clave, es_sintaxis,
                       excepcion, inicio_texto, minusculas, otro_campo, recordar, sin_nombres, textos_citados,
                       tramos_con)


# =============================================================================
# CANDIDATOS A SECRETO EN LA FUENTE CRUDA (autochequeo por valor, sección 1.3 de la v1.2.0)
# =============================================================================

_CAND_XML_RE = re.compile(r'<([A-Za-z0-9_:.-]*(?:pw|pass|secret|key|psk|community|prv|hash|tls)[A-Za-z0-9_.-]*)'
                          r'(?:\s[^<>]*)?>(?:<!\[CDATA\[)?([^<\s\]][^<\]]*)(?:\]\]>)?</\1>', re.I)
# Etiquetas que contienen esas palabras sin guardar un secreto (llaves públicas, identificadores, tipos)
_CAND_XML_NOT_RE = re.compile(r'pub|authorized|keyid|keylen|keytype|_type$|algorithm|^type$|hash_alg|keyonly|'
                              r'_enable$|lifetime|expires', re.I)
# Autenticación de primer salto (HSRP/VRRP/GLBP): el valor sigue a 'authentication [text]'
_CAND_FHRP_RE = re.compile(r'\b(?:standby|vrrp|glbp|hsrp)\s+(?:\d+\s+)?authentication\s+(?:text\s+)?'
                           r'(?!md5\b|text\b|key-chain\b)(\S+)\s*$|^\s+authentication\s+text\s+(\S+)\s*$')
# Líneas cuyo texto es libre (descripciones, banners, ubicación): no se toman candidatos
_CAND_FREE_TEXT_RE = re.compile(r'^\s*(?:description|remark|banner|alias|title|motd|snmp-server\s+(?:location|contact|enable)|'
                                r'snmp\s+(?:location|contact)|location|contact|name\s+\S+\s+\S+\s+description)\b|'
                                r'^\s*\S+\s+remark\b|\sdescription\s')
_CAND_NAME_RE = re.compile(r'^\s+name\s')   # el nombre de una VLAN
# 1.2.5: salidas de estado cuyas columnas de texto son descripciones o nombres (texto libre, como 'description' en la
# configuración). Sin esto, una descripción 'key Server01' terminaba en las tablas y la corrida, sin paquete (código 3).
FREE_TEXT_PARSERS = frozenset((
    'parse_ios_int_status', 'parse_interfaces_description', 'parse_ip_int_brief', 'parse_nxos_ip_brief',
    'parse_interface_detail', 'parse_interfaces_trunk', 'parse_port_channel', 'parse_transceivers',
    'parse_interface_errors', 'parse_cdp_detail', 'parse_cdp_kv_ise', 'parse_lldp_detail', 'parse_lldp_brief_dell',
    'parse_lldpd_neighbors', 'parse_hios_lldp', 'parse_hios_ports', 'parse_vlan_brief', 'parse_mac_table', 'parse_arp',
    'parse_stp', 'parse_inventory', 'parse_show_switch', 'parse_show_module', 'parse_ros_interfaces', 'parse_ros_vlans',
    'parse_ros_neighbors', 'parse_edgeos_interfaces', 'parse_aireos_interfaces', 'parse_ubnt_discover'))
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
open rfc3576 key-management key-exchange public-keys public-key modulus usage-keys general-keys storage linkdown linkup
coldstart warmstart failure success retries order priority periodic host-mode port-control violation event fallback
""".split())


def _candidate_shape(v):
    """Un candidato debe parecer un valor secreto: no palabra clave, IP, número corto, ruta ni asteriscos."""
    if len(v) < 4 or v.lower() in _CAND_STOP or v.startswith(('<', '/', '[', '(', '{', '$(')):
        return False
    if ',' in v and _CAND_STOP.union(_CAND_SKIP_TOKENS).issuperset(v.lower().split(',')):
        return False   # 'auth=sha1,md5'
    if set(v) <= set('*=-[](){}|'):
        return False   # así muestra el ASA las llaves en 'show running-config' (no es un valor); o la raya de un título
    if re.match(r'^[\d.:/]+$', v) or re.match(r'^\d+\.\d+\.\d+\.\d+', v):
        return False
    if re.match(r'^(?:0x)?[0-9a-f]{1,3}$', v, re.I):
        return False
    return True


_CAND_KEYS = ('key', 'passw', 'secret', 'community', 'pw', 'psk', 'shared', 'auth', 'priv', 'prv', 'md5', 'sha',
              'hash', '://')
_CAND_KEYS_RE = re.compile('|'.join(_CAND_KEYS))


URL_RE = re.compile(r'(?i)\b(?:ftp|sftp|scp|tftp|https?|smb)://[^:/\s@"\']+:([^\s"\']+)@(?=[^\s@"\']+)')
_CAND_SNMP_HOST_RE = re.compile(r'^\s*user:\s*(\S+)\s+security model:\s*v(?:1|2c)\b', re.I)


_PALABRA_RE = re.compile(r'[^\s=]+(?:=+(?=\s|$))?|=')
_DOS_PUNTOS_RE = re.compile(r':(?=(?:password|passwd|secret|key|community|psk)$)', re.I)


def _palabras_en(line):
    """[(inicio, fin, es_parámetro)] de cada palabra. 'psk=X' son dos, y 'psk' es un parámetro: nunca es un valor; una
    palabra que termina en '=' (base64) sí puede serlo. 'command:password' también son dos."""
    out = []
    for m in _PALABRA_RE.finditer(line):
        a, b = m.start(), m.end()
        if m.group(0) == '=':
            if out and out[-1][1] == a and line[b:b + 1].strip():
                out[-1] = out[-1][:2] + (True,)
            continue
        d = _DOS_PUNTOS_RE.search(m.group(0))
        if d:
            out.append((a, a + d.end(), False))
            a += d.end()
        out.append((a, b, False))
    return out


def secret_candidates(line, config=False, tecleado=False):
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
    out = []
    for m in _CAND_XML_RE.finditer(line) if '</' in line else ():
        v = m.group(2).strip()
        if len(v) >= 4 and not v.startswith('<REDACTED') and v.lower() not in _CAND_STOP and \
                not _CAND_XML_NOT_RE.search(m.group(1)) and not set(v) <= set('*'):
            out.append(('xml:' + m.group(1).lower(), v))
    for m in URL_RE.finditer(line) if '://' in line else ():
        out.append(('url_password', m.group(1)))
    if _CAND_FREE_TEXT_RE.search(minusculas(line)) or _CAND_NAME_RE.match(line) or excepcion(line):
        return out   # texto libre: solo cuentan las formas explícitas (XML, URL)
    if 'comment=' in line:
        line = re.sub(r'comment=(?:"[^"]*"|\S+)', lambda x: ' ' * len(x.group(0)), line)
    mf = _CAND_FHRP_RE.search(line) if 'authentication' in low else None
    if mf:
        fv = mf.group(1) or mf.group(2)
        if not fv.startswith('<REDACTED'):
            out.append(('fhrp_auth', fv))
    visto = sin_nombres(line, config, 0, tecleado)   # un nombre propio no es una clave
    toks = _palabras_en(line)
    n, miran = len(toks), tramos_con(_CAND_KEYS_RE, minusculas(visto), toks)
    consumed = set()
    pub_at = next((i for i, x in enumerate(toks) if line[x[0]:x[1]].lower() in (
        'public-keys', 'public-key', 'pubkey', 'authorized-keys')), n) if 'pub' in low or 'authorized' in low else n
    for i, (a, b, _par) in enumerate(toks):
        if i not in miran or i in consumed:
            continue  # un valor ya tomado no actúa como palabra clave
        raw = visto[a:b].rstrip('=').strip('"\'')
        if raw.endswith(':') and len(raw) > 1:
            raw = raw[:-1]   # 'Password: X'
        # Las palabras clave de configuración van en minúsculas (o todo en mayúsculas en una plantilla); 'Valor-psk' o
        # 'Shared License : Disabled' (texto de una salida) no son palabras clave.
        if not es_candidata(raw):
            continue
        t = raw.lower()
        if t == 'key' and re.match(r'\s+size\s*[:=]?\s*\d', line[b:], re.I):
            continue   # 'Diffie Hellman key size : 2048 bits'
        if t == 'key' and pub_at < i:
            continue   # llave pública SSH ('authentication public-keys <id> key <llave>')
        j = i + 1
        while j < n and line[toks[j][0]:toks[j][1]].strip('"\'').lower() in _CAND_SKIP_TOKENS:
            j += 1
        if j >= n or toks[j][2] or not config and otro_campo(line, a, toks[j][0]):
            continue
        v = line[toks[j][0]:toks[j][1]].strip('"\'')
        if _candidate_shape(v) and v.lower() not in _CAND_KEYWORDS and not (v == v.lower() and v.endswith(_CAND_SUFFIXES)):
            out.append((t, v))
            consumed.add(j)
    return out


# La clave y su valor separados por un signo o una frase corta: 'Password: X', '"psk": "X"', 'Key......... X', 'token set
# to X', 'Password (juan): X', 'Llave VPN: X'. Busca la raíz en cualquier lugar de la palabra: no comparte la regla de las
# partes con el primer reconocedor.
SEPARADO_RE = re.compile(
    r'(?i)(?<![\w-])(?P<k>[\w-]{0,40}(?:passw(?:or)?d|pwd|passphrase|passcode|secret|psk|pmk|token|key|community|clave|'
    r'contrase(?:ñ|n)a|comunidad|llave|secreto|credencial|credential)[\w-]{0,40}|[\w-]{0,30}pw\d?(?![\w-])|pin(?![\w-]))'
    r'["\'\])\\]*(?:\s+(?:for|de|del|para)\s+\S+|\s*\((?![\d.]+\))[^()]{0,40}\)|\s(?P<q>[\w-]{1,30})(?=\s*(?:\.{2,}|:\s)))?'
    r'(?:\s*(?:\.{2,}\s*:?|[-=]>|[:=|;,])\s*|\s+(?:is|was|es|era|value|(?:set|changed)\s+to|type\s+\d|mode\s+\w+)\s+)'
    r'(?!""|\'\')["\'(\[\\]*(?P<v>"[^"]+"|(?!<REDACTED)[^\s"\'][^\s"]*)')
SEPARABLES_RE = re.compile('key|pass|pwd|secret|psk|pmk|token|community|clave|contrase|comuni|llave|credential|credencial|pw|pin')
# 'key-id: 5', 'Public key: ...', 'keyboard = us': habla de la llave o es otra palabra
NO_SEPARADO_RE = re.compile(r'(?i)pub|ext?comm|host|monkey|keyb|keyw|keyn|keyp|(?:id|type|size|len(?:gth)?|usage|name|version|'
                            r'index|chain|list|policy|status|count|algorithm)s?$')
PEGADO_RE = re.compile(r'(?<![\w-])(?:password|passwd|pwd|secret|psk|token)\s*(?:=>|[:=])\s*(?P<v>"[^"]+"|[^\s<]\S*)')


def _es_nombre(line, m):
    """'"SRV_KEY", is up' o 'route-map token_in, permit': una coma, un punto y coma o una barra no separan una clave de su
    valor si la palabra no está escrita como clave."""
    signo = line[m.end('k'):m.start('v')]
    return re.search(r'[:=]|\.\.|->', signo) is None and re.search(r'[|;,]', signo) and not (
        es_sintaxis(m.group('k'), True) and es_clave(m.group('k'), True))


def separados(line, config=False, tecleado=False):
    """Valores separados de su clave por un signo o una frase corta."""
    if not SEPARABLES_RE.search(minusculas(line)):
        return []
    out = [line[m.start('v'):m.end('v')] for m in PEGADO_RE.finditer(minusculas(line))]
    if excepcion(line):
        return out
    visto = sin_nombres(line, config, inicio_texto(line), tecleado)
    filtro = tecleado or '|' in line and FILTRO_RE.search(line)
    fin = 0
    for r in SEPARABLES_RE.finditer(minusculas(visto)):
        a = r.start()
        while a > fin and (visto[a - 1].isalnum() or visto[a - 1] in '_-'):
            a -= 1
        m = SEPARADO_RE.match(visto, a) if a >= fin else None
        fin = max(fin, m.end() if m else r.end())
        if m is None:
            continue
        if filtro and visto[m.end('k'):m.start('v')] == '|':
            continue   # 'show run | exclude password|ntp': son las palabras que se buscan
        q = (m.group('q') or '').lower()
        de_la_llave = q in SOBRE or q in _CAND_STOP   # 'Key Size: 2048'; en 'Community Name: X', X es la comunidad
        if NO_SEPARADO_RE.search(m.group('k')) or _es_nombre(visto, m) or otro_campo(line, m.start('k'), m.start('v')) or \
                de_la_llave and not (q == 'name' and 'community' in m.group('k').lower()):
            continue
        v = line[m.start('v'):m.end('v')].strip('"\'').rstrip(')],;|')
        if _candidate_shape(v):
            out.append(v)
    return out


def vistos(line, config=False, tecleado=False):
    """[(tipo, valor)]: todo lo que ve el segundo reconocedor en una línea. El texto de 'comment="..."' se mira aparte."""
    return list(_vistos(line, config, tecleado))


@recordar(16)
def _vistos(line, config, tecleado):
    entera = line
    line, suyos = aparte(line)   # el nombre de una regla o de una política
    resto, textos = textos_citados(line)
    return [('candidate', entera[a:b]) for a, b, _t in suyos] + secret_candidates(resto, config, tecleado) + [
        ('candidate', v) for x in [resto] + [' ' + line[a:b] for a, b in textos] for v in separados(x, config, tecleado)]
