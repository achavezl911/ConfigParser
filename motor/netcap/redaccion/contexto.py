# -*- coding: utf-8 -*-
"""Qué es secreto por su lugar: el valor que sigue a una palabra clave, sin mirar su forma (ARQUITECTURA §20.10)"""

import re


def recordar(maximo):
    """Decorador: recuerda los últimos resultados de una función pura, porque la misma línea y las mismas palabras se miran
    varias veces."""
    def con(f):
        visto = {}

        def g(*args):
            r = visto.get(args, visto)
            if r is visto:   # no estaba
                r = f(*args)
                if len(visto) >= maximo:
                    visto.clear()
                visto[args] = r
            return r
        g.cache_clear, g.__wrapped__, g.__doc__ = visto.clear, f, f.__doc__
        return g
    return con


# =============================================================================
# 1. PALABRAS CLAVE
# =============================================================================

# Una palabra es clave si lo es alguna de sus partes, separadas por '-', '_' o mayúscula interna ('key-octet-string',
# 'RADIUS_SECRET', 'apiKey'), pegadas ('sharedsecret', 'rootpw') o con una cifra al final ('key1'), salvo que la última
# hable de la llave y no la traiga (SOBRE). De 'snmp.community' o 'user/pass' cuenta lo último.
RAICES = frozenset("""
password passwd pass pwd pw secret community psk passphrase passcode pmk otp key token idtoken clave contraseña
contrasena llave secreto credential credencial comunidad pin
""".split())
PEGADA_RE = re.compile(
    r'^(?!(?:by|com|encom|tres|over|under|sur)pass$|(?:re|mon|tur|don|hoc|hot|joc|whis|lac|smo|pub|public|host)key$)[a-zñ][a-zñ0-9]+'
    r'(?:password|passwd|pass|pwd|pw|secret|psk|passphrase|key|token)$|^(?:ro|rw|snmp|trap|read|write)community$')
PUBLICAS = frozenset('join primary foreign sort hash lookup match public pub host trusted send on trustpoint ssh'.split())
SOBRE = frozenset("""
chain chains id ids type size length len list map policy encryption exchange management usage source server bucket ring
through prompt index name names version interval lifetime timeout rotation history recovery group config generation
strength required count number age expiry expires status state algorithm protect
""".split())
# Las palabras del segundo reconocedor (redaccion.candidatos). Están aquí porque los lugares de nombre valen para toda
# palabra que cualquiera de los dos tome por clave.
_CAND_KEYWORDS = frozenset("""
key pmk key-octet-string passcode password passwd secret community pw psk pre-shared-key auth priv md5 sha shared
key-string
""".split())
_CAND_SUFFIXES = ('-key', '-password', '-passwd', '-secret', '-pw', '-psk', '-community')
# Terminan igual y no anteceden un secreto: 'join-key <campo>' (telemetry transform) y las llaves públicas
_CAND_NOT_KEYWORDS = frozenset('join-key primary-key sort-key hash-key lookup-key match-key public-key'.split())

# De qué está hecho un compuesto de la sintaxis ('message-digest-key'); 'bomba-pw' o 'site-key' son nombres
VOCABULARIO = frozenset("""
pre shared auth authentication login bind ldap radius tacacs snmp encryption encrypted message digest md5 sha master
session private privacy priv wep wpa wpa2 wpa3 key secret admin root user enable server client string static dynamic
plaintext clear http https web ftp bgp ospf ppp chap isakmp ike ikev1 ikev2 ipsec vpn wifi wlan access api ssh ssl tls
peer local remote old new default current sae ap mesh guest auto common
""".split())
FUERTES = frozenset('password passwd passphrase passcode pwd secret clave contraseña contrasena secreto'.split())
DEBILES = frozenset('token idtoken otp pass llave credential credencial comunidad pin'.split())   # también son nombres
# Una orden de un equipo dice 'password X'; 'pin X' o 'clave X' las escribe una persona
NO_ORDEN = DEBILES | frozenset('clave contraseña contrasena secreto'.split())
FORMAS = frozenset('string octet value material hash phrase word ascii hex text data'.split())
# Lo que tiene que haber en una línea o en una palabra para que valga la pena mirarla
_CLAVES = RAICES | frozenset('auth priv md5 sha'.split())
_MINIMAS = '|'.join(sorted(x for x in _CLAVES if not any(o != x and o in x for o in _CLAVES)))
RAIZ_RE, MIRA_RE = re.compile(_MINIMAS), re.compile(_MINIMAS + '|plain|hmac')


@recordar(16)
def minusculas(line):
    """La línea en minúsculas y del mismo largo ('İ'.lower() son dos caracteres). Las expresiones que se buscan en todas las
    líneas van sobre ella: con re.I tardan diez veces más."""
    low = line.lower()
    return low if len(low) == len(line) else ''.join(x.lower() if len(x.lower()) == 1 else x for x in line)


def tiene_raiz(t):
    """True si hay una raíz de clave. Casi todas las líneas salen aquí: así tarda diez veces menos que con re.I."""
    return RAIZ_RE.search(t.lower()) is not None


@recordar(4096)
def es_clave(t, amplia=False):
    """True si la palabra anuncia un secreto. Con 'amplia' basta cualquiera de sus partes, también en mayúsculas:
    'KEY-VPN' es el nombre de algo, salvo que lo que sigue no pueda ser otra cosa que una clave."""
    if len(t) > 80 or not tiene_raiz(t):   # más larga no es una palabra
        return False
    t = t.strip('"\'\\([{').rstrip(':=,.').lstrip('-')
    if not re.match(r'^[A-Za-zñÑ][\w./-]*$', t):
        return False
    t = re.split(r'[./]', t)[-1]
    partes = [re.sub(r'(?<=[^\d])\d+$', '', x.lower()) for x in re.split(r'[-_]|(?<=[a-z0-9])(?=[A-Z])', t) if x]
    if not partes or partes[-1] in SOBRE or PUBLICAS.intersection(partes[:-1]):
        return False
    return any(x in RAICES or PEGADA_RE.match(x) for x in (partes if amplia or t == t.lower() else partes[-1:]))


@recordar(4096)
def es_candidata(raw):
    """True si el segundo reconocedor toma la palabra por clave: en minúsculas, o entera en mayúsculas si es de la lista
    corta; 'Valor-psk' o 'Shared License' (texto de una salida) no lo son."""
    t = raw.lower()
    if raw != t and raw != raw.upper() or t in _CAND_NOT_KEYWORDS:
        return False
    return t in _CAND_KEYWORDS or raw == t and t.endswith(_CAND_SUFFIXES)


@recordar(4096)
def es_sintaxis(w, amplia=False):
    """True si la palabra está escrita como la escriben los equipos: la raíz sola, o un compuesto en minúsculas y con
    guiones de palabras conocidas ('pre-shared-key' sí; 'bomba-pw' y 'SRV-KEY' no)."""
    if len(w) > 80:
        return False
    p = w.lower().split('-')
    if len(p) > 1 and w != w.lower() or re.search(r'[_./]', w):
        return False
    while len(p) > 1 and p[-1] in FORMAS:
        p.pop()
    p[-1] = re.sub(r'(?<=[a-z])\d+$', '', p[-1])   # 'key1', 'password2'
    if p[-1] in FUERTES:   # 'area-password'
        return True
    if p[-1] not in RAICES:
        return bool(PEGADA_RE.match(p[-1])) and w == w.lower()
    return amplia or VOCABULARIO.issuperset(p[:-1])


def es_orden(w):
    """True si es la palabra de una orden conocida: solo su valor cuenta en SEC-01. Lo demás se reconoce por parecido."""
    w = w.strip('"\'\\([{').rstrip(':=,.')
    return w == w.lower() and es_sintaxis(w) and re.split(r'[-_]', w)[-1] not in NO_ORDEN


# Una política dice cómo debe ser la clave y no la trae: opciones de este vocabulario, cada una con su número o su estado,
# hasta el final de la orden ('min-length 8', 'case-check enabled', 'max-retry 3 lockout-period 5')
_ESTADO = r'(?:\d{1,5}|enabled?|disabled?|on|off|yes|no|true|false)(?=\s|$)'
_OPCION = (r'(?:[a-z]+-){0,3}(?:min|max|minimum|maximum|length|checks?|retry|retries|period|attempts?|lockout|aging|age|'
           r'expir[ey]|expiration|history|reuse|complexity|strength|restriction|uppercase|lowercase|upper|lower|case|'
           r'digits?|numeric|special|char|characters?|consecutive|repeat|warning|warn|warntime|gracetime|lifetime|days|'
           r'interval|timeout)(?:-[a-z]+){0,3}')
POLITICA_RE = re.compile(r'(?:\s+%s(?:\s+(?!%s)[a-z][a-z-]*){0,2}\s+%s)+\s*$' % (_OPCION, _ESTADO, _ESTADO))


# =============================================================================
# 2. FORMA DE UN VALOR
# =============================================================================

INTERFAZ_RE = re.compile(
    r'^(?:(?:(?:App|Two|Ten|TwentyFive|Forty|Fifty|Hundred|FourHundred)?Gig(?:abit)?E(?:thernet)?|Gi|Te|Twe?|Fo|Fi|Hu|'
    r'Fa(?:stEthernet)?|Eth?(?:ernet)?|Po(?:rt-?channel)?|Bundle-Ether|Vl(?:an)?|Lo(?:opback)?|Tu(?:nnel)?|'
    r'Se(?:rial)?|Mg(?:mt)?|Management(?:Ethernet)?|Di(?:aler)?|Vi(?:rtual-(?:Access|Template))?|Cellular|Ap|N[Vv][Ee]|'
    r'B[DV]I)[\d/.:]+|[\d./:]+|(?:[0-9a-f]{2,4}[.:-]){2,}[0-9a-f]{2,4})$', re.I)
# 'Planta2026' o 'Norte-2024' pueden ser un nombre; letras y cifras alternadas ('Zx7kQm41pT'), casi nunca
NOMBRE_RE = re.compile(r'^(?:[A-Za-z][A-Za-z-]*[\d/.:]+|(?=.*-)[A-Za-z0-9-]+)$')
BASE64_RE = re.compile(r'^(?=.*[a-z])(?=.*[A-Z])[A-Za-z0-9+/]{7,}={1,2}$')


MEZCLA_RE = re.compile(r'(?=.{8})(?=[^a-z]*[a-z])(?=[^A-Z]*[A-Z])(?=\D*\d)', re.S)


def parece_clave(v):
    """Mayúsculas, minúsculas y cifras mezcladas, 8 o más, que no son una interfaz ni una dirección."""
    return MEZCLA_RE.match(v) is not None and not INTERFAZ_RE.match(v)


def nombre_no(v):
    """True si no puede ser un nombre: solo esto vence a una excepción, a un lugar de nombre o al texto libre."""
    return parece_clave(v) and not NOMBRE_RE.match(v) or bool(BASE64_RE.match(v))


# Palabras enteras con cifras ('Torre2Norte'): pueden ser un nombre
COMPUESTO_RE = re.compile(r'^(?:[A-Z]?[a-z]{3,}|[A-Z]{2,}|\d+|[-_./+])+$')


def es_de_verdad(v):
    """True si un valor visto lejos de la palabra clave es una clave y no un nombre."""
    return nombre_no(v) and not COMPUESTO_RE.match(v)


HEX_RE = re.compile(r'^(?=.*\d)(?=.*[a-f])[0-9a-f]{32,}$|^(?=.*\d)(?=.*[A-F])[0-9A-F]{32,}$')


CON_ANIO_RE = re.compile(r'^(?=.{8})[^\W\d_]{4,}\d{2,}$')


def depurable(v):
    """True si un valor reconocido solo por parecido se busca también en el resto del paquete: no puede ser un nombre, o es una
    palabra con cifras al final ('Colmena2031'). Si la fuente lo usa de nombre, SecretValueCheck.nombres lo protege."""
    return seguro(v) or bool(CON_ANIO_RE.match(v)) and not INTERFAZ_RE.match(v)


# Una palabra con cifras que no es una dirección (IPv4, IPv6, MAC, 6/443)
DUDOSO_RE = re.compile(r'^(?=\S*\d)(?!(?:\d{1,3}\.){3}\d{1,3}(?:[/-][\d./]+)?$|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}$|\d+/\d+$|'
                       r'[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,}(?:/\d+)?$)[^\s<]\S{3,}$')
NUMEROS = {}   # texto tapado como 'candidate' -> su número, por orden de aparición en la corrida (pipeline la empieza vacía)


def seguro(v):
    """True si tiene forma inconfundible de clave."""
    return nombre_no(v) or bool(HEX_RE.match(v))


def marca(t, v):
    """La marca que sustituye al valor 'v'. Una palabra dudosa ('Girasol2031', 'Xk29fj3') o con forma de clave lleva un número,
    para que dos nombres distintos no queden iguales: el mismo texto, el mismo número en toda la corrida. Sale del orden, no dice
    nada del texto."""
    t = 'candidate' if t == 'nearby' else t
    if t == 'candidate' and (DUDOSO_RE.match(v) or seguro(v)):
        t += str(NUMEROS.setdefault(v, len(NUMEROS) + 1))
    return '<REDACTED:%s>' % t


def numerar(numeros):
    """Vuelve a esa numeración: se miró una línea sin escribir el resultado."""
    NUMEROS.clear()
    NUMEROS.update(numeros)


def partes_depurables(v):
    return [x for x in re.split(r'[\s"\',;()]+', v) if depurable(x)]


COMUN_RE = re.compile(r'^(?:[a-z]+(?:-[a-z]+)*|\d+|[\d.:/]+)$')


def palabra_comun(v):
    """Valor con forma de palabra común, número o dirección: puede aparecer en las salidas sin ser el secreto
    ('public', 'cisco', '1234')."""
    return len(v) <= 20 and bool(COMUN_RE.match(v))


# =============================================================================
# 3. LUGARES DE NOMBRE Y EXCEPCIONES: lo único que comparten los dos reconocedores
# =============================================================================

# La gramática hace seguir a estas palabras de un nombre propio ('access-list token_in', 'object network SRV-OTP')
NOMBRA = frozenset("""
access-list access-lists access-group access-class access-map addrgroup vlan source-zone destination-zone object
object-group object-group-security group-object network-object network service service-object protocol icmp-type security
user-group nameif ifc interface interfaces allocate-interface source-interface dynamic-interface pat-pool static dynamic
global standard extended resequence map dynamic-map route-map class-map policy-map parameter-map attribute-map
ldap-attribute-map class service-policy inspect regex qos subscriber match-any match-all input output policy-list
prefix-list prefix distribute-list as-path transform-set ipsec-proposal proposal profile ikev2-profile policy trustpoint
trust-point tunnel-group group-policy default-group-policy vpn-group-policy group-alias address-pool address-pools value
aaa-server keyring chain key-chain eigrp ospf isis vrf definition context member forwarding peer peer-group peer-session
peer-policy neighbor inherit template zone zone-member from source destination time-range reflect evaluate record exporter
monitor sampler applet occurrence pool host hostname host-name switchname sysname domain domain-name name name-server
names username user users server view read write notify access group group-name address address-group network-group
port-group interface-group esp-group ike-group list login exec exec enable console command method method-list
authentication-list attach-policy filter discriminator feature feature-set port-profile single-hop ethernet policy-tag
site-tag rf-tag wlan ssid role tag ipv6-name modify shared-network-name static-mapping task shaper table on in out to ip
dns track range execute server-group authentication-server-group accounting-server-group authorization-server-group
interface-mapping add create apply cpu acl action port rate mtu route link lan descr description status assign id drop
buffered trap key-id identity profile-name prompt syscontact syslocation webtitle apgroup firewall-group domain-lookup
management-access monitor-interface default-domain capture packet-tracer rule rulebase bridge-group channel-group
nat-group port-object security-group split-tunnel-network-list vpn-filter ipv6-prefix-list intercept
""".split())
# De esas, las que también anteceden a una clave en la sintaxis ('enable secret X', 'security psk X'). Tras las demás solo
# va un nombre: 'ssl trust-point key WAN'.
ADMITE = frozenset("""
access action add address class console context create default-domain domain dynamic eigrp enable exec
execute forwarding from global group group-policy host hostname host-name identity in ip isis key-id lan
link list login member method method-list modify network on ospf out peer peer-group policy pool port profile prompt rate
role security server server-group service ssid static table tag template to trap user username users view wlan write read
""".split())
# Lo que en la configuración sigue a un nombre: después de una palabra clave dice que era un nombre
GRAMATICA = NOMBRA | frozenset("""
permit deny seq line remark webtype ethertype advanced trust eq gt lt neq any any4 any6 inet inet6 proto tcp udp icmp
icmp6 igmp gre esp ah sctp bpdu tcp-udp remote-as update-source ebgp-multihop activate soft-reconfiguration inbound
outbound overload extendable vlan-list severity decrement local-address local-zone snooping firewall log ikev1 ikev2 ipv4
ipv6 dynamic-filter-snoop ether vlan-filter priq bandwidth persistent tunnel facility full-name default-action default-log
enable-default-log interval always builtin client-services internal external attributes round-robin control-plane
autonomous-system metric tcp-state inactive bypass persist quick keep label flags entries elements webvpn-attributes
general-attributes ipsec-attributes ppp-attributes mandatory primary secondary both redundancy no-proxy-arp route-lookup
unidirectional after-auto netmask ipsec-isakmp discover match set type mode next-hop-self route-reflector-client
send-community shutdown fall-over timers weight allowas-in maximum-prefix address-family rd import export v1 v2c v3
version included excluded iso cluster warnings notifications informational errors debugging absolute periodic start end
esp-aes esp-aes-192 esp-aes-256 esp-3des esp-des esp-null esp-gcm esp-gmac esp-sha-hmac esp-md5-hmac esp-sha256-hmac
esp-sha384-hmac esp-sha512-hmac esp-none ah-sha-hmac ah-md5-hmac ah-sha256-hmac comp-lzs ipsec-l2l remote-access
webvpn radius tacacs tacacs+ ldap kerberos nt http-form local none disable accept reject inspect count tcp-flags
""".split())
# Lo que en una salida sigue a un nombre: solo cuenta si la palabra no es de las que escriben los equipos
ESTADOS = frozenset("""
up down active running drops denied connected notconnect err-disabled disabled idle planned suspended normal failed
act/unsup act/lshut inactive monitored
""".split())
DATO_RE = re.compile(r'^\W*(?:\d{1,5}|\d+\.\d+\.\d+\.\d+\S*|\d+:\d+|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4})\W*$')
PAR_CLAVE_VALOR_RE = re.compile(r'^\W*[\w.-]+=[^\s=]')   # 'disabled=no'; una palabra que termina en '=' no es un dato
VACIO_RE = re.compile(r'^[\w.-]+=(?:""|\'\')')   # 'eap-methods=""'
ENUMERA_RE = re.compile(r'!?[a-z-]+(?:[,"\s]|$)')   # 'policy=read,write,password,web': una lista de palabras
DIRECCION6_RE = re.compile(r'\s+(?=[0-9A-Fa-f.]*:[0-9A-Fa-f]*:)[0-9A-Fa-f:.]+(?:/\d+)?(?=[\s,]|$)')
FILA_RE = re.compile(r'\s{2,}(?:<not set>|\d+\s{2,})')
SEPARA_RE = re.compile(r'["\'\])]*\s*(?:\.{2,}|:(?![\d:])|=|[-=]>)')
CABEZA_RE = re.compile(r'^\W*(?:(?:no|set|default|do|config)\s+)*$', re.I)
TABLA_PF_RE = re.compile(r'(?:\bfrom|\bto|\btable|\bon|->)\s+!?\s*<$')   # 'from <SRV_KEY>' de pf no es una etiqueta XML
# dos nombres seguidos: el segundo no es el valor del primero
PAR_RE = re.compile(r'(?:\bsource|\bdestination|\))\s+(?:static|dynamic)\s+\S+\s+$|\bwlan\s+create\s+\d+\s+(?:\S+\s+)?$|'
                    r'(?:\bsource|\bdestination)\s+(?:static|dynamic)\s+$|^\s*name\s+\d\S+\s+$')
ENTRE_RE = re.compile(r'\((?:[\w.-]+,)?$')   # 'nat (SRV_KEY,WAN)'
REGLA_RE = re.compile(r'\bremark\s+rule-id\s+\d+:')   # FTD: el resto es el nombre de la política o de la regla
PALABRA_RE = re.compile(r'(?:[(\s]\d:)?(?P<w>[A-Za-zñÑ](?:[\w./-]*[\w-])?)')   # también 'KEY' en '(0:KEY, 0:LAN)'
CALIFICADO_RE = re.compile(
    r'(?:["\'\])>]*\s*(?:\.{2,}|[:=|;,]|[-=]>)?\s*(?:(?:\d|encrypted|ascii|hex|plain|text|cleartext|snmp|SNMP|is|was|'
    r'es|era|value|(?:set|changed)\s+to)\s)?)*(?P<v>\S{0,200})')

# Lista cerrada: la palabra tras la clave es un nombre, una opción o un número de llave, no su valor. Cada una, con lo que
# tiene que haber en la línea para que valga la pena buscarla, y con su ejemplo en test_contexto.EXCEPCIONES: una que ya no
# hace falta se quita, porque calla a los dos reconocedores.
EXCEPCIONES = [(p, re.compile(x, re.I)) for p, x in (
    ('community-list', r'\bcommunity-list\b'),
    ('set', r'\bset\s+(?:\S+-)?community\s+(?:\d+:\d+|\d+\s|none|additive|internet|local-as|no-\w+)'),
    ('policy', r'\bset\s+policy\b'), ('bgp-community', r'^\s*(?:no\s+)?ip\s+bgp-community\b'),
    ('send-community', r'\bsend-community\b'), ('feature', r'^\s*(?:no\s+)?feature\s'),
    ('ntp', r'^\s*(?:no\s+)?ntp\s+(?:trusted-key|authenticate)\b'),
    ('ntp', r'^\s*(?:no\s+)?s?ntp\s+(?:server|peer)\s(?!.*\skey\s+\D)'),
    ('crypto', r'^\s*(?:no\s+)?crypto\s+key\s+(?:generate|zeroize|param)'), ('ssh', r'^\s*(?:no\s+)?ip\s+ssh\b'),
    ('version', r'\bversion\s+3\s+(?:auth|priv|noauth)\s+\S+\s*$'),
    ('', r'^\s*(?:no\s+)?(?:match|collect|record|fields?)\s'), ('wlan', r'^\s*(?:no\s+)?wlan\s+\S+\s+\d+\s+\S+\s*$'),
    # menos 'aaa authorization group psk list L password X': calla sus palabras, no la clave que cierra la línea
    ('aaa', r'^\s*(?:no\s+)?aaa\s+(?:authentication|authorization|accounting|local)\b'
            r'(?!.*\spassword\s+(?:\d\s+)?(?!(?:local|none|enable|line)\s*$)\S+\s*$)'))]
# Texto libre: lo escribe una persona. Tras estas palabras lo es el resto de la línea; en 'comment="..."', lo citado.
_TEXTO = (r'description|descr|remark|comment|banner|title|motd|location|contact|full-name|port-name|note|'
          r'message-of-the-day|login-message|syscontact|syslocation')
TEXTO_LIBRE_RE = re.compile(
    r'^\s*(?:(?:set|config|no)\s+)*(?:%s|label|alias|group-alias|ssid|[a-z]+-name|names?(?!\s+\d+\.\d+\.\d+\.\d+\s))\b(?![=-])|'
    r'\s(?:%s)\s|\s(?:label|alias|name|msg|puts)\s+(?=["\'])|;;;|/\*|'
    r'\b[a-z]+_rule:|\bapgroup\s+description\s+\S+\s' % (_TEXTO, _TEXTO))
TEXTO_CITADO_RE = re.compile(
    r'(?<![\w-])(?:%s|log-prefix)=(?:"(?P<t>(?:[^"\\]|\\.)*)|(?P<u>[^\s"]+(?:\s+(?![\w.-]+=)[^\s"]+)*))|'
    r'<(?:%s|detail|label|text|message)>(?:<!\[CDATA\[)?(?P<x>[^<\]]+)'.replace('CDATA', 'cdata') % (_TEXTO, _TEXTO))


# Dónde empieza un campo en 'campo=valor campo=valor' (RouterOS, FortiGate) y en 'Campo: valor, Campo: valor' (FTD); lo que
# está entre comillas se salta
CAMPO_RE = re.compile(r'"(?:[^"\\]|\\.)*"|(?<==)\'[^\']*\'|(?:^|(?<=[\s,;]))(?P<c>[A-Za-z_.][\w.-]*)=(?=[^\s=])|'
                      r'(?:^|(?<=, )|(?<=\d: ))(?P<d>[A-Z][\w-]*): ')
PISTAS_TEXTO = ('descr', 'name', 'remark', 'comment', 'note', 'alias', 'label', 'title', 'motd', 'banner', 'location', 'contact',
                'message', ' msg ', ' puts ', 'ssid', 'log-prefix', 'detail', '<text', '_rule:', ';;;', '/*')


DE_LA_CLAVE_RE = re.compile(r'(?i)(?:wifi|wlan|ssid|vpn)$')
# 1.8.0: tras una palabra que anuncia una clave, 'x=V' solo es otro campo si x es uno de estos, los que escriben
# RouterOS ('print', /export) y FortiGate; si no, es parte de la contraseña ('comment=clave de wifi bomba=V type=ether').
# Un campo que falte aquí se tapa solo ahí, tras la palabra.
CAMPOS_DE_TEXTO = frozenset("""
comment name msg message description descr label alias detail reason logdesc note remark location contact ssid title banner
motd log-prefix
""".split())
CAMPOS_CONOCIDOS = CAMPOS_DE_TEXTO | frozenset("""
default-name type mtu actual-mtu l2mtu max-l2mtu mac-address orig-mac-address address addresses network netmask broadcast
interface actual-interface interfaces interface-list in-interface out-interface in-interface-list out-interface-list
disabled running slave dynamic invalid inactive active enabled status state arp arp-timeout loop-protect
loop-protect-status loop-protect-send-interval loop-protect-disable-time last-link-up-time last-link-down-time link-downs
rx-byte tx-byte rx-packet tx-packet rx-drop tx-drop rx-error tx-error tx-queue-drop fp-rx-byte fp-tx-byte fp-rx-packet
fp-tx-packet rate speed full-duplex auto-negotiation advertise bandwidth switch cable-settings poe-out poe-priority
poe-voltage sfp-rate-select sfp-shutdown-temperature rx-flow-control tx-flow-control
vlan-id vlan-ids vlan-filtering vlan-mode vlan-header use-service-tag tagged untagged current-tagged current-untagged bridge
pvid frame-types ingress-filtering hw hw-offload horizon edge point-to-point path-cost internal-path-cost priority
protocol-mode ageing-time auto-mac admin-mac max-message-age forward-delay transmit-hold-count igmp-snooping dhcp-snooping
trusted learn role port ports designated-bridge root-path-cost bonding slaves primary mode transmit-hash-policy lacp-rate
link-monitoring mii-interval master
dst-address src-address dst-port src-port any-port dst-address-list src-address-list address-list list protocol chain
action jump-target reject-with connection-state connection-nat-state connection-mark new-connection-mark packet-mark
new-packet-mark routing-mark new-routing-mark passthrough to-addresses to-ports in-bridge-port out-bridge-port icmp-options
tcp-flags tcp-mss new-mss limit dst-limit log bytes packets hits timeout creation-time place-before ipsec-policy layer7-protocol
gateway gateway-status immediate-gw check-gateway distance scope target-scope pref-src routing-table table vrf suppress-hw-offload
router-id area area-id instance networks cost dead-interval hello-interval retransmit-interval transmit-delay
authentication auth authentication-protocol encryption-protocol auth-method auth-algorithms enc-algorithms enc-algorithm
hash-algorithm dh-group pfs-group lifetime lifebytes proposal proposal-check peer peers profile policy-template-group
generate-policy exchange-mode send-initial-contact nat-traversal dpd-interval dpd-maximum-failures my-id remote-id match-by
sa-src-address sa-dst-address tunnel level ipsec-protocols template group remote-address local-address remote-as local-as
remote-port local-port remote.address local.address remote.as local.role as update-source multihop ttl hold-time keepalive-time
keepalive keepalive-timeout nexthop-choice route-reflect default-originate redistribute-connected redistribute-static
redistribute-ospf redistribute-other-ospf redistribute-bgp redistribute-rip distribute-default metric-default
metric-connected metric-static metric-rip metric-bgp metric-other-ospf in-filter out-filter output.network
adjacency dr-address backup-dr-address state-changes ls-retransmits ls-requests db-summaries
listen-port endpoint endpoint-address endpoint-port current-endpoint-address current-endpoint-port allowed-address
persistent-keepalive last-handshake rx tx connect-to user users service services caller-id default-profile use-encryption
only-one change-tcp-mss use-compression max-mru mrru max-mtu add-default-route default-route-distance use-peer-dns use-peer-ntp
dial-on-demand service-name ac-name encoding uptime idle-time last-logged-in last-logged-out session-timeout
policy permissions read-access write-access security trap-version trap-target engine-id
band channel channel-width frequency country installation wireless-protocol wps-mode radio-name antenna-gain tx-power
security-profile authentication-types unicast-ciphers group-ciphers management-protection hide-ssid default-authentication
default-forwarding max-station-count distance-mode multicast-helper signal-strength tx-rate rx-rate
address-pool pool ranges next-pool lease-time server dhcp-option boot-file-name dns-server wins-server ntp-server domain
host-name client-id active-address active-mac-address active-client-id active-server expires-after last-seen always-broadcast
servers allow-remote-requests cache-size cache-max-ttl cname text time date start-date start-time interval next-run run-count
on-event source owner dont-require-permissions last-started topics prefix remote bsd-syslog syslog-facility syslog-severity
from flags options secondary vlan model serial-number routerboard revision firmware-type factory-firmware current-firmware
upgrade-firmware
version platform board identity board-name architecture-name factory-software software-id unpack interface-name discovered-by
system-caps system-caps-enabled system-description age mac tls-version certificate max-sessions
target parent queue max-limit limit-at burst-limit burst-threshold burst-time packet-marks total-queue kind size
url src-path dst-path file file-name buffers primary-ntp secondary-ntp time-zone-name time-zone-autodetect contents
devname devid logid subtype eventtime tz vd logtime itime srcip srcport srcintf srcintfrole srccountry srcname srcmac srcuuid
srcserver srcfamily srchwvendor srchwversion srcswversion mastersrcmac dstip dstport dstintf dstintfrole dstcountry dstname
dstmac dstuuid dstserver dstfamily dsthwvendor dstosname masterdstmac osname osversion devtype devcategory
sessionid proto policyid policyname policytype poluuid trandisp transip transport tranip tranport duration sentbyte rcvdbyte
sentpkt rcvdpkt sentdelta rcvddelta app appid appcat apprisk applist appact countapp countweb countips utmaction utmref
crscore craction crlevel direction eventtype hostname agent referralurl method cat catdesc reqtype ref attack attackid severity
incidentserialno virus dtype filename filehash filesize quarskip analyticscksum ui sn cfgtid cfgpath cfgobj cfgattr
remip locip remport locport outintf cookies xauthuser xauthgroup assignip vpntunnel tunnelip tunnelid tunneltype
stage dir init result exch nextstat rcvdbytes sentbytes interface-id ip ip6 cpu mem totalsession disk setuprate disklograte
fazlograte fctemsname fctemssn unauthuser unauthusersource authserver profiletype
""".split())
CITADO_RE = re.compile(r'"(?:[^"\\]|\\.)*"|(?<==)\'[^\']*\'')


def _anuncia(line, a, b, inicio):
    """True si lo escrito entre 'a' y 'b' anuncia una clave, sin contar lo citado, que ya terminó. En un campo que no es de texto
    su valor no la anuncia ('authentication-types=wpa2-psk'). 'inicio': en 'a' empieza el campo."""
    texto = CITADO_RE.sub(' ', line[a:b])
    if inicio:
        nombre, igual, valor = texto.partition('=')
        if igual and nombre.lower() in CAMPOS_CONOCIDOS:
            if nombre.lower() not in CAMPOS_DE_TEXTO:
                return False
            texto = valor
    return con_raiz(texto) != [] and any(es_clave(x) for x in re.split(r'[\s=:,;|]+', texto))


def _es_campo(line, m, nombre):
    """False en 'clave de wifi Zx7=kQm41' (parte de una contraseña) y en 'clave wifi=Norte9'."""
    if re.search(r'\d', nombre) and nombre != nombre.lower():
        return False
    if DE_LA_CLAVE_RE.match(nombre):
        antes = line[max(0, m.start() - 40):m.start()].split()
        return not (antes and es_clave(antes[-1].rpartition('=')[2]))
    return True


@recordar(16)
def _partir(line):
    """(campos, parte): los campos de la línea (campos) y [(inicio, fin)] de cada V de un 'x=V' que no es otro campo, porque
    sigue a una palabra que anuncia una clave."""
    cortes, parte = [], []
    if '=' in line or ': ' in line:
        for grupo in 'cd':
            suyos, desde, anunciada = [], 0, False
            for m in CAMPO_RE.finditer(line):
                nombre = m.group(grupo)
                if not nombre or not _es_campo(line, m, nombre):
                    continue
                a = m.start(grupo)
                if grupo == 'c':
                    anunciada = anunciada or _anuncia(line, desde, a, desde == (suyos[-1] if suyos else 0))
                    desde = a
                    if anunciada and line[m.end()] not in '"\'<' and not (nombre in CAMPOS_CONOCIDOS or es_clave(nombre)):
                        parte.append((m.end(), m.end() + len(line[m.end():].split(None, 1)[0].rstrip(').,;"\''))))
                        continue
                    anunciada = False
                suyos.append(a)
            if len(suyos) > 1:
                cortes += suyos
    cortes = sorted({0, *cortes})
    return list(zip(cortes, cortes[1:] + [len(line)])), parte


def campos(line):
    """[(inicio, fin)] de los campos de una línea con al menos dos: un texto termina donde empieza el campo siguiente, y ahí se
    vuelve a mirar. Toda la línea si no tiene ese formato."""
    return _partir(line)[0]


def partes_de_clave(line):
    """[(inicio, fin)] de cada V de un 'x=V' que es parte de una contraseña (_partir), también dentro de un texto citado."""
    trozos = [(0, line)] + [(m.start() + 1, m.group(0)[1:-1]) for m in CITADO_RE.finditer(line) if '=' in m.group(0)]
    return [(x + a, x + b) for x, t in trozos for a, b in _partir(t)[1] if b - a >= 4]


def campo_de(line, a):
    """El número del campo donde cae la columna 'a' (búsqueda binaria: una línea puede traer miles)."""
    suyos = campos(line)
    lo, hi = 0, len(suyos)
    while hi - lo > 1:
        medio = (lo + hi) // 2
        if suyos[medio][0] <= a:
            lo = medio
        else:
            hi = medio
    return lo


def otro_campo(line, a, b):
    """True si lo que empieza en 'b' ya no es del campo de la clave que empieza en 'a'."""
    suyos = campos(line)
    return len(suyos) > 1 and campo_de(line, a) != campo_de(line, b)


@recordar(16)
def excepcion(line):
    """True si la palabra tras la clave es un nombre. No protege a un valor que no puede ser un nombre."""
    low = line.lower()
    for p, rx in EXCEPCIONES:
        if p in low and rx.search(line):
            return not any(nombre_no(t.strip('"\',;')) for t in line.split())
    return False


def inicio_texto(line, libre=False):
    """Columna donde empieza el texto libre de la línea (1 si toda lo es), o 0."""
    m = TEXTO_LIBRE_RE.search(minusculas(line)) if _con_texto(line) else None
    return m.end() if m else int(bool(libre))


def _con_texto(line):
    low = minusculas(line)
    for p in PISTAS_TEXTO:
        if p in low:
            return True
    return False


def textos_citados(line):
    """(la línea con el texto de cada 'comment="..."' cambiado por equis, [(inicio, fin)] de esos textos)."""
    tramos = []
    if ('=' in line or '<' in line) and _con_texto(line):
        tramos = [m.span(m.lastgroup) for m in TEXTO_CITADO_RE.finditer(minusculas(line)) if m.group(m.lastgroup)]
    if not tramos:
        return line, tramos
    out, pos = [], 0
    for a, b in tramos:
        out.append(line[pos:a] + 'x' * (b - a))
        pos = b
    return ''.join(out) + line[pos:], tramos


def zonas_de_texto(line):
    """[(inicio, fin)] de lo que es texto libre en la línea."""
    resto, zonas = textos_citados(line)
    desde = inicio_texto(resto)
    return zonas + ([(desde, len(line))] if desde else [])


def en_zona(zonas, a):
    return any(x <= a < y for x, y in zonas)


def con_raiz(line):
    """(inicio, fin) de cada palabra que tiene una raíz de clave, sin recorrer las demás."""
    out, fin = [], 0
    for r in RAIZ_RE.finditer(minusculas(line)):
        a = r.start()
        if a < fin:
            continue
        while a > fin and (line[a - 1].isalnum() or line[a - 1] in '_.@/:$-'):
            a -= 1
        if a == fin and a and (line[a - 1].isalnum() or line[a - 1] in '_.@/:$-'):
            fin = r.end()   # sigue la misma palabra
            continue
        m = PALABRA_RE.match(line, a) if line[a].isalpha() else PALABRA_RE.match(line, a - 1) if a else None
        if m and m.start('w') <= r.start() < m.end('w'):
            out.append(m.span('w'))
        fin = max(r.end(), m.end('w') if m else 0)
    return out


def tramos_con(rx, low, toks):
    """Los índices de los tramos [(inicio, fin, ...)] de una línea donde está la expresión, en una sola pasada."""
    out, k, n = set(), 0, len(toks)
    for m in rx.finditer(low):
        while k < n and toks[k][1] <= m.start():
            k += 1
        if k < n and toks[k][0] <= m.start():
            out.add(k)
    return out


def _no_es_valor(sigue, conocida, salida):
    """Lo que sigue a la palabra no es un valor: no hay nada, o es gramática, un número corto, una dirección o una
    interfaz. Tras una palabra que los equipos escriben ('server-key Vlan2026') se exige más para decirlo."""
    if not sigue or sigue in GRAMATICA or DATO_RE.match(sigue):
        return True
    if conocida and not salida:
        return '/' in sigue and bool(INTERFAZ_RE.match(sigue))
    if PAR_CLAVE_VALOR_RE.match(sigue) or INTERFAZ_RE.match(sigue) and (not conocida or '/' in sigue):
        return not sigue.isdigit()
    return not conocida and (sigue.lower() in GRAMATICA or sigue.lower() in ESTADOS)


@recordar(16)   # los dos reconocedores la piden para la misma línea
def sin_nombres(line, config, texto=0, tecleado=False):
    """La línea con las palabras clave que ocupan el lugar de un nombre propio cambiadas por equis del mismo largo.

    Vale para toda palabra que cualquiera de los dos reconocedores tome por clave. Desde la columna 'texto' la línea es
    texto libre: ahí es clave la que está escrita como sintaxis o la que precede a un valor que no puede ser un nombre."""
    if not tiene_raiz(line):
        return line
    salida = not config and not tecleado
    out, pos, valor, otra, fin, regla = [], 0, 0, None, len(line.rstrip()), None
    if texto:
        regla = REGLA_RE.search(line)
    for a, b in con_raiz(line):
        w = line[a:b]
        if a < valor:
            continue
        candidata = es_candidata(w)
        algoritmo = not candidata and bool(ALGORITMO_RE.match(w))   # 'sha256 X': 'valores' también lo toma por clave
        if not candidata and not algoritmo and not es_clave(w, True):
            continue
        antes = line[max(0, a - 200):a]   # una línea patológica no se recorre entera por cada palabra
        if antes[-1:] == '<' and not TABLA_PF_RE.search(antes):
            continue   # etiqueta XML
        antes = antes.rstrip('"<!')
        v = CALIFICADO_RE.match(line, b)
        sigue = v.group('v').strip('"\'(),;:')
        sintaxis = es_sintaxis(w)
        conocida = sintaxis or candidata
        fuerte = nombre_no(sigue)
        nada = bool(DIRECCION6_RE.match(line, b) or VACIO_RE.match(v.group('v'))) or _no_es_valor(sigue, conocida, salida)
        previa = re.sub(r'\s\([^()]*\)\s+$', ' ', antes) if ')' in antes else antes
        previa = (previa.rsplit(None, 1) or [''])[-1].rstrip(':').lower() if previa[-1:].isspace() else ''
        if algoritmo:
            if previa not in NOMBRA or previa in ADMITE:
                continue
            es = fuerte   # donde solo cabe un nombre: 'authentication-server-group sha1 LOCAL'
        elif POLITICA_RE.match(line, b):
            es = False
        elif antes[-1:] == ',' and line[b:b + 1] in ',"' and ENUMERA_RE.match(line, b + 1) and not fuerte:
            es = False
        elif sigue == w or antes[-1:] == ':':
            es = False   # 'source static SRV_KEY SRV_KEY', '(0:SRV_KEY, 0:LAN)'
        elif salida and line[b:b + 2].isspace() and sigue.lower() in ESTADOS:
            es = False   # la columna siguiente de una tabla
        elif antes.endswith('='):   # RouterOS: 'list=SRV_KEY disabled=no', 'authentication-types=wpa2-psk,wpa2-eap'
            es = not nada and line[b:b + 1] != ',' and not PAR_CLAVE_VALOR_RE.match(sigue)
        elif SEPARA_RE.match(line, b):
            es = es_sintaxis(w, True) or fuerte or sigue.lower() not in GRAMATICA
        elif ENTRE_RE.search(antes) and line[b:b + 1] in ',)':
            es = False
        elif line[a - 1:a] == '"' == line[b:b + 1] and line[b + 1:b + 3] not in (',"', ';"'):
            es = False   # sola entre comillas es un valor
        elif a >= texto > 0:
            es = fuerte or sintaxis and (regla is None or a < regla.end())
        elif ('ic ' in antes or 'create' in antes or 'name' in antes) and PAR_RE.search(antes):   # static, dynamic
            es = False
        elif fuerte:
            es = True
        elif previa and (previa == otra or previa in NOMBRA):
            es = (previa == otra or previa in ADMITE) and not nada and (
                sintaxis and (w == w.lower() or salida and w.lower() in FUERTES) or
                candidata and (salida or not palabra_comun(sigue)))
        elif conocida:
            es = sintaxis and w == w.lower() and w not in DEBILES or not nada or \
                not salida and bool(CABEZA_RE.match(antes)) and not (w in DEBILES and sigue in GRAMATICA)   # 'pass log'
            if es and salida and not candidata and w not in FUERTES and _celda(line, a, b):
                es = False
        else:   # a media línea es un nombre; al inicio de una salida, también si le sigue más de una palabra
            es = not nada and a < 200 and bool(CABEZA_RE.match(antes)) and (
                not salida or v.end() == fin and not line[b:b + 2].isspace())
        if es:   # lo que sigue a una clave es su valor, aunque también parezca una clave
            valor = b if es_sintaxis(sigue) else v.end()
        else:
            out += [line[pos:a], 'x' * (b - a)]
            pos, otra = b, w.lower()
    return ''.join(out) + line[pos:]


def _celda(line, a, b):
    """La palabra es una celda de una tabla: dos espacios a cada lado, o la sigue una columna de números."""
    return line[b:b + 2].isspace() and line[max(0, a - 2):a].isspace() and bool(line[max(0, a - 200):a].strip()) or \
        bool(FILA_RE.match(line, b))


# =============================================================================
# 4. PRIMER RECONOCEDOR
# =============================================================================

# NX-OS, dentro de 'hsrp N' (dos niveles bajo la interfaz): 'authentication X'. IOS escribe ahí 'authentication open'
HSRP_RE = re.compile(r'^\s*authentication\s+(?!(?:text|md5|open|periodic|key-chain|pre-share|rsa-\S+)\s*$)(?P<v>[^\s<]\S*)\s*$')
ALGORITMO_RE = re.compile(r'^(?:hmac-)?(?:md5|sha)(?:-?\d+)?(?:-\d+)*$|^hmac\S*$', re.I)
CLAVES = RAICES | frozenset('key-string pre-shared-key pre-shared-secret shared-secret plain'.split())
# Lo que va entre la clave y su valor
CALIFICA_RE = re.compile(
    r'^(?:\d|\d-\S+|is|was|value|changed|to|=|:|--?|[-=]?>|ascii(?:-text)?|hex|plain|text|encrypted|unencrypted|cleartext|clear|'
    r'cipher|string|hash|des|3des|aes(?:-?\d+)?|aes-(?:cbc|gcm|cfb)-?\d*|128|192|256|local|remote|key-string|'
    r'set-key|add|create|snmp|(?:hmac-?)?(?:md5|sha)(?:-?\d+)*|ro|rw|hmacsha|hmacmd5|aescfb128)$', re.I)
# Después de una clave significa que no hay valor; dentro del valor, que terminó
SINTAXIS = frozenset("""
none chain key-chain encrypted generate exchange config-key password-encryption group digest entries sent received list
encryption authentication policy management recovery reset prompt encrypt enable disable enabled disabled default
lifetime timeout type mode required optional rsa dsa ec ecdsa label usage signature server client version source
interface port host trap traps inform informs view read write access access-class access-list keyring keychain id name
level all any vrf info information database authentication-key message-digest message-digest-key accept-lifetime
send-lifetime cryptographic-algorithm integrity prf group-object network-object object-group object auth-type priv-type
noauth auth priv shared yes no true false on off address strength-check export import restriction zeroize decrypt
rotation length minimum-length history lockout expiry expire reuse-interval aging localizedkey localizedv2key ssh-rsa
ssh-ed25519 login exec dot1x open key-management key-exchange public-keys public-key modulus usage-keys general-keys
storage failure success retries order priority periodic fallback privilege role pbkdf2 nt-encrypted mschap attributes
accounting retransmit auth-port acct-port single-connection key-wrap read-only read-write network-admin network-operator
engineid and or for with from to in is not the of was has option retry timestamps hidden visible md5 sha ro rw print
detail authorization profile attribute size index strength cannot must set used pubkey-chain secure-mode accessmode
ipaddr
""".split())
ORDENES = SINTAXIS | frozenset('ipv4 ipv6 ip6 dot1x dot1q dot11 802.1x l2vpn l3vpn l2tp l2tp-class nat44 nat64 nat66 e911'.split())
DURACIONES = frozenset('lifetime timeout length rotation age aging history expiry expire'.split())


def _texto(sep):
    """Clave dentro de un texto libre: la palabra que la sigue o, en español ('clave de wifi X'), el resto del texto. La
    última forma es la de un nombre compuesto ('PSK-2', 'clave_wifi'): pide un signo o un valor que no sea un nombre."""
    raices = '|'.join(sorted(RAICES | {'key-string', 'octet-string'}, key=lambda x: (-len(x), x)))
    return (re.compile(r'(?i)(?<![\w.-])(?P<k>clave|contrase(?:ñ|n)a|llave|secreto)s?(?![\w-]|\.\w)' + sep + r'[:=]?' +
                       sep + r'(?:<REDACTED:\w+>\s*)?(?P<v>[^\s<][^<]*?)\s*(?:\]\]>|"|<|\s{2}|$)'),
            re.compile(r'(?i)(?<![\w.-])(?P<k>[\w-]*(?:%s))s?\d?(?![\w-]|\.\w)' % raices + sep +
                       r'(?:string:|(?:es|is|ascii|hex|\d)\s+|[-=]?>|[:=])?' + sep + r'(?P<v>[^\s<](?:(?!\]\]>)[^\s<])*)'),
            re.compile(r'(?i)(?<![\w.-])(?P<k>[\w.-]{0,40}(?:%s)(?:[\w.-]{0,40}[\w-])?)(?![\w-])' % raices + sep +
                       r'(?P<s>[-=]?>|[:=])?' + sep + r'(?P<v>[^\s<](?:(?!\]\]>)[^\s<])*)'))


TEXTO_RES, TABLA_RES = _texto(r'\s*'), _texto(' ?')   # en una tabla, dos espacios son otra columna
TEXTO_PAR_RE = re.compile(r'(?i)(?<![\w-])(?:usuario|user|username|login|admin|root|acceso|cuenta)\b[ :=]*'
                          r'(?:[\w.@-]+\s*)?/\s*(?P<v>[^\s<)]{4,})')
# Lo que una plantilla o una captura ya limpia trae en lugar del valor
MARCADOR_RE = re.compile(r'<(?:empty|none|null|unset|not\b[^>]*|removed|hidden|redacted|omitted|masked|password|passwd|'
                         r'secret|key|community|psk|string|value|clave|your\b[^>]*)>$', re.I)


def es_marcador(line, a):
    """True si lo que empieza en la columna 'a' es una marca y no un valor ('<none>', '"<not set>"')."""
    a += line[a:a + 1] in ('"', "'")
    return line[a:a + 1] == '<' and bool(MARCADOR_RE.match(line[a:line.find('>', a) + 1]))


NUM_LLAVE_RE = re.compile(r'^\d{1,3}$')
HEX_LARGO_RE = re.compile(r'(?<![\w])(?P<v>0x[0-9a-fA-F]{32,})(?!\w)')
CURL_RE = re.compile(r'(?:\s-u|--user)[ =](?P<u>[^\s:]+):(?P<v>[^\s<]+)')
EEM_RE = re.compile(r'^\s*action\s+\S+\s+cli\s+command\s+"(?P<v>(?!(?:enable|end|exit|conf\S*(?: t\S*)?|(?:show|no|write|'
                    r'clear|interface|shut\S*|terminal|copy|ping)\b.*)")[^"<][^"]*)"', re.I)
# Secretos sin una palabra clave delante: lista cerrada de formas, cada una con lo que tiene que haber en la línea para que
# valga la pena buscarla
PROPIAS = [(p, re.compile(x, re.I)) for p, x in (
    ('encryption', r'^\s*encryption\s+(?:vlan\s+\d+\s+)?key\s+\d\s+size\s+\d+\s*bits?\s+(?:\d\s+)?(?P<v>[^\s<]\S*)'),
    ('/', r'(?:\b(?:user\w*|usuario|login)\s*/\s*(?:pass\w*|pw\w*|clave|contrase(?:ñ|n)a)|\bcredencial(?:es)?|\bcredentials?)'
     r'\s*[:=]?\s+[\w.@\\-]+\s*/\s*(?P<v>(?!pass(?:word)?(?:\s|$))[^\s<]\S{3,})'),
    # AireOS: 'config' solo va en lo tecleado; 'show run-config commands' no lo escribe
    ('mgmtuser', r'^\s*(?:config\s+)?mgmtuser\s+(?:add|password)\s+\S+\s+(?P<v>[^\s<]\S*)'),
    ('community', r'^\s*(?:config\s+)?snmp\s+community\s+(?:create|delete|accessmode\s+\S+|ipaddr\s+\S+\s+\S+|mode\s+\S+)\s+'
     r'(?P<v>[^\s<]\S*)'),
    ('add', r'^\s*(?:config\s+)?(?:radius|tacacs)\s+\S+\s+add\s+.*?\b(?:ascii|hex)\s+(?P<v>[^\s<]\S*)'),
    ('v3user', r'^\s*(?:config\s+)?snmp\s+v3user\s+create\s+\S+\s+\S+\s+\S+\s+\S+\s+(?P<v>[^\s<].*?)\s*$'),
    ('netuser', r'^\s*(?:config\s+)?netuser\s+(?:add|password)\s+\S+\s+(?P<v>[^\s<]\S*)'),
    ('users', r'^\s*users\s+(?:\S+\s+)?password\s+\S+\s+(?P<v>[^\s<]\S*)'),   # HiOS
    ('simple-bind', r'^\s*(?:config\s+)?ldap\s+simple-bind\s+authenticated\s+\S+\s+(?P<v>[^\s<]\S*)'),
    ('netuser', r'^\s*(?:config\s+)?netuser\s+guest-lan\s+\S+\s+(?!\d{1,4}\s*$)(?P<v>[^\s<]\S*)'),
    ('mobility', r'^\s*(?:config\s+)?mobility\s+.*?\sencrypt\s+(?!(?:en|dis)able\b)(?P<v>[^\s<]\S*)'),
    # ISE escribe las dos claves de SNMPv3 tras 'hash' o 'plain'
    ('snmp-server user', r'^\s*snmp-server\s+user\s+.*?\s(?:hash|plain)\s+(?P<v>[^\s<]\S*)'),
    ('snmp-server user', r'^\s*snmp-server\s+user\s+.*?\s(?:hash|plain)\s+\S+\s+(?P<v>[^\s<]\S*)'),
    ('simple', r'\b(?:simple-text|authentication-type\s+simple)\s+(?:\d\s+)?(?!auth)(?P<v>[^\s<]\S*)\s*$'),   # Dell
    ('msdp', r'\bip\s+msdp\s+(?:vrf\s+\S+\s+)?password\s+peer\s+\S+\s+(?:\d\s+)?(?P<v>[^\s<]\S*)'),
    ('spi', r'\bipsec\s+spi\s+\d+\s+(?:esp\s+\S+\s+(?:.{0,80}?\s)?)?(?:md5|sha1)\s+(?:\d\s+)?(?P<v>[^\s<]\S*)'),
    ('mpls', r'^\s*mpls\s+ldp\s+.*?password\s+.*?\s(?:\d\s+)?(?P<v>[^\s<]\S*)\s*$'),
    ('event', r'^\s*event\s+manager\s+environment\s+\S+\s+(?P<v>[^\s<].*?)\s*$'),
    ('community-map', r'^\s*snmp\s+mib\s+community-map\s+(?P<v>[^\s<]\S*)'),
    ('authentication', r'^\s*(?:no\s+)?(?:nhrp\s+authentication|authentication\s+text)\s+(?P<v>[^\s<]\S*)\s*$'),
    ('aaa-server', r'^\s*(?:no\s+)?aaa-server\s+\S+\s+(?:\([^()]*\)\s+)?host\s+\S+\s+(?!(?:timeout|key)\b)(?P<v>[^\s<]\S*)'),
    ('manager', r'^\s*configure\s+manager\s+add\s+\S+\s+(?P<v>[^\s<].*?)\s*$'),
    ('pkcs12', r'^\s*crypto\s+ca\s+(?:export|import)\s+\S+\s+pkcs12\s+(?P<v>[^\s<]\S*)'),
    ('crypto', r'^\s*crypto\s+(?:key|pki)\s+(?:export|import)\s+.*?\b(?:3des|des|aes|password)\s+(?P<v>[^\s<]\S*)\s*$'),
    ('passphrase', r'^\s*crypto\s+key\s+encrypt\s+.*?passphrase\s+(?P<v>[^\s<]\S*)'),
    ('aaa', r'\btest\s+aaa\s+(?:group|server)\s+.{0,300}?\s(?P<v>[^\s<]\S*)\s+(?:new-code|legacy|port)\b'),
    ('mail', r'\bmail[ -]server\s+"?[^"\s:@]+:(?P<v>[^"@<\s]+)@'),
    (' -c', r'\bsnmp(?:walk|bulkwalk|get|getnext|bulkget|table|set)\s.{0,300}?-c\s*(?P<v>[^\s<-]\S*)'),
    ('sshpass', r'\bsshpass\s+-p\s*(?P<v>[^\s<]\S*)'),
    ('authorization', r'\bAuthorization:\s*(?:Bearer|Basic|Digest)\s+(?P<v>[^\s<]\S*)'),
    # el token es parte de la dirección: Telegram; Slack, Discord y Teams
    ('/bot', r'(?<!/)/bot\d+:(?P<v>[^\s/"\'\\<]+)'),
    ('hook', r'(?:hooks\.slack\.com/[a-z]+|discord(?:app)?\.com/api/webhooks|webhook\.office\.com/webhookb2)/'
     r'(?P<v>[^\s"\'\\<]+)'),
    ('ws', r'\bwss?://[^\s+]+\+(?P<v>[^\s+\'"<]+)'))]
SNMP3_RE = re.compile(r'(?<![\w-])(?:auth|priv)\s+(?:md5|sha(?:-?\d+)?|des|3des|aes(?:[- ]?\d+)?)\s+'
     r'(?P<v>(?!localized|encrypted|priv\b|<|\d{1,3}\s)\S+)', re.I)
# La línea termina justo en la palabra que pide un valor: el terminal lo pasó a la siguiente
ESPERA_RE = re.compile(
     r'^\s*(?:snmp-server\s+(?:community|user\s.*\b(?:priv|auth)\s+(?:md5|sha\S*|des|3des|aes(?:[- ]?\d+)?))|'
     r'enable\s+(?:password|secret)(?:\s+\d)?|username\s.*(?:password|secret)(?:\s+\d)?|password(?:\s+\d)?|'
    r'(?:tacacs|radius)-server\s.*\bkey(?:\s+\d)?|key-string(?:\s+\d)?|neighbor\s+\S+\s+password(?:\s+\d)?|'
    r'pre-shared-key.*)\s*$', re.I)
FILTRO_RE = re.compile(r'\|\s*(?:i|inc|incl|include|b|begin|sec|section|e|exclude|e?grep|match)\s+(?P<v>.+?)\s*$|'
                       r'\bwhere\s+[\w-]+[=~]+(?P<w>.+?)\s*$', re.I)
# Prefiltro: sin una de estas no hay posición de secreto, y la mayoría de las líneas sale aquí
_PISTAS = RAICES | frozenset('contrase plain auth priv action snmp radius tacacs event crypto configure user usuario '
                             'login admin root acceso cuenta octet'.split())
PISTAS = tuple(sorted(x for x in _PISTAS if not any(o != x and o in x for o in _PISTAS))) + (
    ' -u', ' aaa ', 'aaa-server', 'mail server', 'mail-server', 'wss://', 'mobility', 'simple-text', 'type simple',
    ' spi ', '/bot', 'hook')


def _limpio(t):
    t = t.strip('"\'').rstrip(':,').strip('"\'')
    return (t.rstrip('.') if t.endswith('..') else t).lower()


def _anunciado(toks, j):
    """Tras una palabra de sintaxis, el valor todavía puede venir anunciado por 'ascii', 'hex', '0', '7' o ':' en las
    palabras que siguen; no se recorre toda la línea por cada clave."""
    for k in range(j, min(len(toks) - 1, j + 8)):
        x, sig = _limpio(toks[k]), _limpio(toks[k + 1])
        if es_clave(toks[k]) or x in DURACIONES or '<redacted' in sig:
            return None
        anuncia = x in ('ascii', 'hex') or toks[k].endswith(':') or toks[k] == '=' and k <= j + 1 or \
            x in ('0', '7') and (k + 2 == len(toks) or parece_clave(toks[k + 1]))
        if anuncia and len(sig) >= 4 and sig not in SINTAXIS and (
                x in ('ascii', 'hex') or re.search(r'[a-z]|^\d{6,}$', sig)):
            return k + 1
    return None


# 1.8.0: dónde termina un valor entre comillas: en la comilla sin '\\' que lo cierra, no en un espacio ni en '\\"'
CITA_RE = re.compile(r'"(?:[^"\\]|\\.)*"|(?<!\w)\'[^\']*\'')


@recordar(16)
def citas(line):
    """La línea, del mismo largo, con cada texto entre comillas como una sola palabra."""
    if '"' not in line and "'" not in line:
        return line
    return CITA_RE.sub(lambda m: m.group(0)[0] + re.sub(r'\s', '\ue000', re.sub('["\']', '\ue001', m.group(0)[1:-1])) +
                       m.group(0)[-1], line)


def buscar(rx, line, pos=0):
    """rx.search(line, pos); si su valor ('v') empieza con una comilla, llega hasta la que lo cierra. Valen las posiciones."""
    m, junta = rx.search(line, pos), citas(line)
    n = rx.search(junta, pos) if junta != line else None
    return n if n and n.group('v')[:1] in ('"', "'") and (m is None or n.start('v') <= m.start('v')) else m


PALABRAS_RE = re.compile(r'"(?:[^"\\]|\\.)*"|"[^"]*"|\'[^\']*\'|[^\s=]+(?:=+(?=\s|$)|=)?|=')
CON_NUMERO_RE = re.compile(r'\W*\d+:')
AUTH_RE = re.compile(r'\bauth')


def _palabras(line):
    """[(inicio, fin, texto)]. Los dos puntos separan si a un lado hay una clave ('logged command:password X', 'psk:X')."""
    out = []
    for m in PALABRAS_RE.finditer(line):
        a, b, x = m.start(), m.end(), m.group(0)
        if x[:1] not in '"\'' and ':' in x[1:-1] and not CON_NUMERO_RE.match(x):
            izq, _, der = x.rpartition(':')
            if es_clave(der) and '//' not in x:
                a, x = a + len(izq) + 1, der
            else:
                izq, _, der = x.partition(':')
                if es_clave(izq) and not der.startswith('//'):
                    out.append((a, a + len(izq) + 1, izq + ':'))
                    a, x = a + len(izq) + 1, der
        out.append((a, b, x))
    return out


def _parametro(line, tok):
    """'psk=' es un parámetro; una palabra que termina en '=' y nada más la sigue (base64) es un valor."""
    return tok[2].endswith('=') and bool(line[tok[1]:tok[1] + 1].strip())


def _anuncia_texto(w):
    """True si la palabra anuncia una clave en un texto, también en plural ('credenciales'). 'SRV_KEY' es un nombre."""
    return es_clave(w) and es_sintaxis(w, True) or re.sub(r'e?s$', '', w.lower()) in RAICES


SIMBOLO_RE = re.compile(r' (?P<v>(?=\S*\d)(?=\S*[A-Za-z])(?=\S*[#@$%&*!?])[^\s<]{4,})')


def _en_texto(line, completa, desde, tabla):
    """Valores dentro de un texto libre. Lo que podría ser un nombre es un candidato: se tapa solo en su línea. 'nearby' es lo
    que tiene forma de clave sin estar junto a la palabra: puede ser un equipo o un modelo.
    pipeline.hide_candidates decide si se busca en el resto."""
    out, regla = [], REGLA_RE.search(line)
    partes = [(max(a, desde), b) for a, b in campos(line) if b > desde]
    for rx in TABLA_RES if tabla else TEXTO_RES + (TEXTO_PAR_RE,):
        for m in (m for a, b in partes for m in rx.finditer(completa if rx is TEXTO_PAR_RE else line, a, b)):
            v = m.group('v').rstrip(').,;')
            if len(v) < 4 or v.lower() in SINTAXIS or rx is TEXTO_PAR_RE and v.lower() in RAICES or \
                    not v.isdigit() and DATO_RE.match(v):   # la dirección que sigue al nombre en una tabla
                continue
            fuerte = [x for x in re.finditer(r'[^\s"\',;()]+', v) if nombre_no(x.group(0))]
            signo = m.groupdict().get('s')
            if not es_clave(m.groupdict().get('k') or 'key', bool(fuerte or signo)) or \
                    's' in rx.groupindex and not (fuerte or signo) or \
                    not fuerte and regla and m.start() >= regla.end():
                continue
            a, cierra = m.start('v'), line.find("'", m.start('v') + 1) if v[0] == "'" else -1
            if cierra > a + len(v) - 1:   # entre comillas simples puede llevar espacios
                out.append((a, cierra, 'candidate'))
                continue
            w = SIMBOLO_RE.match(line, a + len(v)) if line[:a].rstrip()[-1:] in (':', '=') else None
            if w:   # 'Password: P@ss w0rd#406'
                out.append(w.span('v') + ('nearby',))
            # 'clave Zx7kQm41pT del radio': solo la palabra que no puede ser otra cosa
            out += [(a + x.start(), a + x.end(), 'candidate') for x in fuerte] or [(a, a + len(v), 'candidate')]
    # 'PSK sucursal Norte: Zx7kQm41pT': la palabra que sigue no siempre es la clave. Si sí lo es, no se busca más
    ya = {i: seguro(line[p:q]) for p, q, _t in out for i in range(p, q)}
    anuncian = [(x, y) for x, y in con_raiz(line) if x >= desde and _anuncia_texto(line[x:y]) and not depurable(line[x:y])]
    for (x, k), (fin, _y) in zip(anuncian, anuncian[1:] + [(len(line), 0)]):
        fin = min(fin, campos(line)[campo_de(line, x)][1])
        corte = re.search(r'\s{2}', line[k:fin]) if tabla else None
        fin = k + corte.start() if corte else fin
        if not any(ya.get(i) for i in range(k, fin)):
            out += [w.span() + ('nearby',) for w in SUELTA_RE.finditer(line, k, fin) if depurable(w.group(0)) and
                    '<REDACTED' not in w.group(0) and not any(i in ya for i in range(*w.span()))]
    return sorted(set(out))


def valores(line, config, top='', tecleado=False, libre=False, lejos=False):
    """[(inicio, fin, tipo)] de los valores en posición de secreto de una línea (_valores). Con 'lejos', también los
    'nearby': se tapan en su línea y se anotan aparte (Run.nota_lejano)."""
    fuera, suyos = aparte(line)
    otros = [recortar(line, a, b, config) + (t,) for a, b, t in _valores(fuera, config, top, tecleado, libre)]
    out = otros + [x for x in suyos if not any(a < x[1] and x[0] < b for a, b, _t in otros)]
    return out if lejos else [x for x in out if x[2] != 'nearby']


# Dónde escribe un equipo el nombre de una regla, una política, una zona, un objeto o un grupo, que puede llevar espacios: FTD,
# el comentario de la lista, el título y el campo del desglose; FortiGate, 'edit' y 'set name'
NOMBRES_RE = re.compile(
    r'(?i)(?:\bremark\s+rule-id\s+\d+:(?:[^:]*\b(?:rule|policy):)?|^\s*[-=]+\[|^\s*\[(?=\s*rule\b)|'
    r'^\W*(?:(?:source|destination)(?: [a-z]+)+|(?:[a-z]+ )*policy|variable set)\s*:(?=\s)|'
    r'^\s*(?:edit|set\s+(?:name|(?:src|dst)(?:intf|addr|zone)|groups?|member))\s+(?=["\']))(.*)')
# Una palabra, sin la puntuación de los extremos, salvo el '=' con que termina un base64
SUELTA_RE = re.compile(r'[^\s"\',;:()\[\]=-](?:\S*[^\s"\',;:()\[\]=-])?(?:(?<=[\w+/]{7})={1,2}(?![^\s"\',;:()\[\]]))?')
CON_CLAVE_RE = re.compile(r'(?P<k>[^\W\d_]+)[-_/:.](?P<v>(?=\S*[a-z])(?=\S*[A-Z])(?=\S*\d[A-Za-z])[\w+/=.-]{6,})$')
PUERTO_RE = re.compile(r'(?i)\(protocol\b[^()]*\)')   # el contenido de un objeto: 'HTTPS (protocol 6, port 443)'


@recordar(16)
def aparte(line):
    """(la línea con el nombre propio cambiado por equis, [(inicio, fin, 'candidate')] de lo que se tapa en él).

    El mismo nombre sale en varias salidas y los lectores las unen por él: se decide mirando solo el nombre, para que quede
    igual en todas. Tras una palabra clave se tapa lo que tiene forma de clave ('Clave Zx7kQm41pT') y, con un número, toda
    palabra con cifras ('Clave Girasol2031', marca); una palabra sin ellas queda a la vista ('Clave Bancaria', 'Clave: WiFi')."""
    suyos = []
    if tiene_raiz(line):
        m = NOMBRES_RE.search(line)
        a, b = m.span(1) if m else (0, 0)
        texto = PUERTO_RE.sub(lambda x: ' ' * len(x.group(0)), line[a:b])
        hay = False
        for n in re.finditer(r'[^"]+' if texto[:1] == '"' else r'.+', texto):   # FortiGate: "uno" "otro"
            suya = next(((x, y) for x, y in con_raiz(n.group(0)) if es_clave(n.group(0)[x:y], True) or
                         es_candidata(n.group(0)[x:y])), None)
            if suya is not None:
                hay, clave = True, suya[1]
                pegada = CON_CLAVE_RE.match(n.group(0), suya[0], clave)   # 'Clave-Xk29fj3'; 'KEY-VPN2' es un nombre
                if pegada and es_clave(pegada.group('k')):
                    clave = pegada.start('v')
                suyos += [(a + n.start() + x.start(), a + n.start() + x.end(), 'candidate')
                          for x in SUELTA_RE.finditer(n.group(0), clave)
                          if '<REDACTED' not in x.group(0) and (seguro(x.group(0)) or DUDOSO_RE.match(x.group(0)))]
        if hay:
            line = line[:a] + 'x' * (b - a)
    return line, suyos


ARCHIVO_RE = re.compile(r'(?P<s>=\s*)?(?P<v>(?!REDACTED)[^\s_,;()\[\]{}&=:.-](?:[^\s_,;()\[\]{}&=:]*[^\s_,;()\[\]{}&=:.-])?)')


def tapar_archivo(ruta):
    """1.8.0: el nombre de un archivo de entrada, sin la clave que lleve ('community=Hj7kWm2pXc sw.log'). Se tapa una vez, al
    leer la entrada, para que salga igual en todo el paquete y en la consola. Tras una palabra clave: lo que sigue a '=', lo que
    tiene forma de clave o, si nada la tiene, las palabras con letras y cifras y los números que no son una fecha."""
    out = []
    for parte in ruta.split('/'):
        fin = len(re.sub(r'\.\w{1,5}$', '', parte))
        clave = next((m.end() for m in re.finditer(r'[^\W\d_]+', parte[:fin]) if es_clave(m.group(0))), None)
        suyas = list(ARCHIVO_RE.finditer(parte, clave, fin)) if clave is not None else []
        firmes = [m for m in suyas if m.group('s') and len(m.group('v')) >= 4 or seguro(m.group('v'))]
        for m in reversed(firmes or [m for m in suyas if DUDOSO_RE.match(m.group('v')) and (
                re.search(r'[^\W\d_]', m.group('v')) or re.match(r'(?!(?:19|20)\d\d)\d+$', m.group('v')))]):
            parte = parte[:m.start('v')] + 'REDACTED' + parte[m.end('v'):]
        out.append(parte)
    return '/'.join(out)


def apariciones(text, valores, entera=False):
    """[(inicio, fin, valor)] de cada valor (de cuatro caracteres o más) en una línea; con 'entera', solo donde no lo
    continúa una letra, una cifra, '_' o '-'. Con muchos valores el texto se recorre una sola vez."""
    out = []
    if len(valores) > 16:
        valores, largos = set(valores), {}   # sus primeros caracteres -> los largos posibles
        for v in valores:
            largos.setdefault(v[:4], set()).add(len(v))
        for i in range(len(text) - 3):
            for n in largos.get(text[i:i + 4], ()):
                if i + n <= len(text) and text[i:i + n] in valores:
                    out.append((i, i + n, text[i:i + n]))
    else:
        for v in valores:
            i = text.find(v)
            while i >= 0:
                out.append((i, i + len(v), v))
                i = text.find(v, i + 1)
    if entera:
        out = [(a, b, v) for a, b, v in out if not (
            a and (text[a - 1].isalnum() or text[a - 1] in '_.-') or
            text[b:b + 1].isalnum() or text[b:b + 1] in ('_', '-'))]
    return out


CIERRA = {')': '(', ']': '[', '}': '{', '"': '"', "'": "'"}
ABRE = {b: a for a, b in CIERRA.items()}


def recortar(line, a, b, config=False):
    """(inicio, fin) de un valor sin los delimitadores que no son suyos: la comilla o el paréntesis que se abrió antes, y la
    coma o el ';' que lo separa de lo que sigue. Sin ellos un lector tomaría otro campo ('name="KEY NORTE" type="ether"').
    En una salida tampoco se lleva el campo siguiente."""
    if not config and ' ' in line[a:b]:
        b = a + len(line[a:min(b, campos(line)[campo_de(line, a)][1])].rstrip())
    while b - a > 1:
        x, abre = line[b - 1], CIERRA.get(line[b - 1])
        if abre is None:
            if x not in ',;' or config and not line[b:b + 80].strip():   # al final de una orden puede ser de la contraseña
                break
        elif not config and line[a] == abre and b - a > 2:
            a += 1
        elif abre == x and not (line.count(x, a, b) % 2 and line.count(x, 0, a) % 2) or abre != x and not (
                line.count(x, a, b) > line.count(abre, a, b) and line.count(abre, 0, a) > line.count(x, 0, a)):
            break
        b -= 1
    while not config and b - a > 1 and line[a] in ABRE and ABRE[line[a]] not in line[a + 1:b]:
        a += 1
    return a, b


def olvidar():
    """Vacía lo recordado de las últimas líneas: solo hace falta si una prueba cambia una lista."""
    for f in (minusculas, es_clave, es_candidata, es_sintaxis, _partir, excepcion, sin_nombres, aparte, citas, _valores):
        f.cache_clear()


@recordar(16)   # la misma línea se mira al registrar y al tapar
def _valores(line, config, top, tecleado, libre):
    """[(inicio, fin, tipo)] de los valores en posición de secreto de una línea, sin los ya tapados. En la configuración y
    en lo tecleado, 'candidate' dice que no lo pide una orden conocida (está en un texto libre, o la palabra solo se parece
    a una clave): se tapa ahí, no cuenta en SEC-01 y solo se busca en el resto del paquete si es 'depurable'. 'libre' es
    True dentro de un banner y 'table' en una salida cuyas columnas son texto libre."""
    low, original = minusculas(line), line
    for p in PISTAS:
        if p in low:
            break
    else:
        if not (tecleado and ('|' in line or ' where ' in low)) and not ('0x' in low and HEX_LARGO_RE.search(line)):
            return []
    out, orden = [], not config and not tecleado
    if '=' in line and not excepcion(line):   # 'clave de wifi bomba=V': V es parte de la contraseña, aunque parezca un nombre
        out += [(a, b, 'candidate') for a, b in partes_de_clave(line)]
    if libre != 'table':
        line, citados = textos_citados(line)
        for a, b in citados:   # el espacio hace que la primera palabra no sea el inicio de una orden
            out += [(a + x - 1, a + y - 1, t) for x, y, t in valores(' ' + original[a:b], config, '', tecleado, True, True)]
    texto = inicio_texto(line, libre)
    raiz = MIRA_RE.search(low) is not None
    completa, line = line, sin_nombres(line, config, texto, tecleado)
    for p, rx in PROPIAS:
        m = buscar(rx, completa) if p in low else None
        if m and not re.match(r'\d\s+<REDACTED', completa[m.start('v'):m.start('v') + 20]):   # la cifra del cifrado
            out.append((m.start('v'), m.end('v'), 'secret'))
    if top.startswith('hsrp') or line[:4].isspace() and top.startswith('interface'):
        m = buscar(HSRP_RE, completa)
        if m and m.group('v') != '{':   # 'authentication {' bajo 'interfaces {' (EdgeOS) abre un nodo
            out.append((m.start('v'), m.end('v'), 'password'))
    if 'auth ' in low or 'priv ' in low:
        out += [m.span('v') + ('snmp_user_auth',) for x in {line, citas(line)} for m in SNMP3_RE.finditer(x)]
    for p, rx, t in (('0x', HEX_LARGO_RE, 'key'), ('-u', CURL_RE, 'password'), ('action', EEM_RE, 'script')):
        if p in low:
            out += [m.span('v') + (t,) for m in rx.finditer(line)]
    if tecleado:
        for m in FILTRO_RE.finditer(completa):
            g = 'v' if m.group('v') is not None else 'w'
            for x in re.finditer(r'[^\s|"\']+', m.group(g)):
                if parece_clave(x.group(0)):
                    out.append((m.start(g) + x.start(), m.start(g) + x.end(), 'candidate'))
    if texto:
        out += _en_texto(line, completa, texto if texto > 1 else 0, libre == 'table')
        line = line[:texto if texto > 1 else 0]   # 'neighbor 10.1.1.1 password X description ...'
    if not raiz or excepcion(completa):
        return out
    toks = _palabras(line)
    escritas, miran = [x[2] for x in toks], tramos_con(MIRA_RE, low, toks)
    if not miran:
        return out
    auth = AUTH_RE.search(low)
    n, i = len(toks), 0
    while i < n:
        raw = toks[i][2]
        i += 1
        if i - 1 not in miran:
            continue
        t = _limpio(raw.rstrip('=').lstrip('([{'))
        if raw[:1] in '"\'' and ' ' in raw.strip():   # puede citar un comando ('%ASA-5-111008: ... executed the ...')
            a = toks[i - 1][0] + 1
            out += [(a + x, a + y, tp if orden or tp == 'nearby' else 'candidate')
                    for x, y, tp in valores(raw[1:-1], config, top, lejos=True)]
            continue
        citada = raw[:1] in '"\'' and i < n and toks[i][2][:1] in (':', '=')   # JSON: "psk": "X"
        if raw[:1] == '<' or raw[:1] in '"\'' and not citada:
            continue
        alg = auth is not None and auth.end() <= toks[i - 1][0] and bool(ALGORITMO_RE.match(t))
        de_orden = orden or alg or t == 'plain' or es_orden(raw)
        if t == 'plain':
            if not low.lstrip().startswith(('snmp', 'user')):
                continue
        elif not (es_clave(raw) or alg):
            # 'KEY-VPN X': solo si X no puede ser un nombre, o si es lo único que trae la línea de una nota
            sola = not config and not tecleado and i == 1 and n == 2
            if i == n or not (sola or nombre_no(toks[i][2].strip('"\''))) or not es_clave(raw, True):
                continue
        j = i
        while j < n and j < i + 12 and toks[j][2] not in ('""', "''") and CALIFICA_RE.match(
                _limpio(toks[j][2]) or ':') and j + 1 < n:
            j += 1
        if j >= n:
            continue
        w = _limpio(toks[j][2])
        if not w or w[0] == '<' and es_marcador(line, toks[j][0]) or 'community' in t and re.match(r'^\d+:\d+$|^0x', w):
            continue
        if t.endswith('key') and NUM_LLAVE_RE.match(w) and (
                top.startswith('key chain') or not config or t == 'key' and j == n - 1 and len(w) < 3):
            continue   # 'key 1': el número de la llave
        citado = toks[j][2][:1] in '"\''
        if not citado and (w in SINTAXIS or t in CLAVES and w in CLAVES or
                           alg and (_parametro(line, toks[j]) or w.startswith('key') or es_clave(w))):
            j = _anunciado(escritas, j)
            if j:
                out.append((toks[j][0], toks[j][1], ('key' if 'key' in t else 'password') if de_orden else 'candidate'))
                i = j + 1
            continue
        una = not config or citado or 'community' in t or raw.endswith('=')   # el valor es una sola palabra
        k = j
        if '<redacted' in w:   # tapado por una regla con nombre: lo que sigue hasta la sintaxis es parte de la contraseña
            if 'community' in t or raw.endswith('=') or not config:
                continue
            j += 1
            k = j
            if j < n and (_parametro(line, toks[j]) or re.match(r'^\d$', toks[j][2])):
                continue
        while k < n and '<redacted' not in toks[k][2].lower() and (
                k == j and '<redacted' not in w or _limpio(toks[k][2]) not in SINTAXIS and not es_clave(toks[k][2])):
            if k > j and una:
                break
            k += 1
        if k == j:
            continue
        a, b = toks[j][0], toks[k - 1][1]
        if not config and otro_campo(line, toks[i - 1][0], a):
            continue   # 'Message: la llave, SrcIP: 10.1.1.1'
        otra = toks[k][2].strip('"\'(),;') if k < n and not config and t in FUERTES else ''
        if otra and (i == 1 and n == j + 2 and _limpio(otra) not in SINTAXIS or parece_clave(otra) or nombre_no(otra)):
            b = toks[k][1]   # nota pegada: 'Password juan X'; o 'users password juan Xx7...'
        v = line[a:b]
        if v[:1] in '"\'' and v[-1:] == v[:1] and len(v) > 2:
            a, b = a + 1, b - 1
        v = line[a:b]
        if set(v) <= set('*') or v in ('""', "''", '!', '{', '}', '[', ']') or v.startswith(('$(', '/')):
            continue
        if not config and (len(v) < 4 or re.match(r'^[\d.:/]+$', v) and len(v) < 6 or not re.search(r'[^\W_]', v) or
                           re.match(r'^\(?(?:\d+\.\d+\.\d+\.\d+|\d+:\d+\W*$)', v) or
                           v[0] == '(' and not nombre_no(v.strip('(),;'))):
            continue
        out.append((a, b, ('community' if 'community' in t else 'key' if 'key' in t else 'password') if de_orden else
                    'candidate'))
        i = max(k, i)
    return out


def tapar(line, config, top='', tecleado=False, libre=False):
    """(línea tapada, [(valor, tipo, cifrado)]) según el primer reconocedor. 'cifrado' es la cifra que precede al valor
    ('7' en 'key 7 0822...'), o None."""
    vs = sorted(set(valores(line, config, top, tecleado, libre, True)), key=lambda x: (x[0], -x[1], x[2]))
    out, pos, hallados = [], 0, []
    for a, b, t in vs:
        if a < pos or '<REDACTED' in line[a:b]:
            continue
        out.append(line[pos:a] + marca(t, line[a:b]))
        cifra = re.search(r'\s([05-9])\s+$', line[max(0, a - 20):a])
        hallados.append((line[a:b], t, cifra.group(1) if cifra else None))
        pos = b
    return (''.join(out) + line[pos:], hallados) if hallados else (line, [])
