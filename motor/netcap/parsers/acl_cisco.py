# -*- coding: utf-8 -*-
"""Lector de una ACE de ASA, FTD e IOS (direcciones, puertos, opciones) y alias de names."""

import ipaddress
import re

from ..constantes import PORT_NAMES, PROTOCOL_NUMBERS
from ..ipv4 import is_contiguous_mask, is_ipv4, make_net


ADDR_START = ('any', 'any4', 'any6', 'host', 'object', 'object-group', 'interface', 'ifc')
PORT_OPS = ('eq', 'neq', 'lt', 'gt', 'range')
ACE_ACTIONS = ('permit', 'deny', 'trust')
UNREAD = 'unknown'                          # lo que no se pudo leer: nunca 'any'
IDENTITY = 'user or security group'         # condición que no se ve en las direcciones ni en los puertos
USER_WORDS = ('user', 'user-group', 'object-group-user', 'object-group-security')
NAMED_ADDR = ('object', 'object-group', 'interface', 'object-group-network-service')
ACE_PROTOCOLS = frozenset(list(PROTOCOL_NUMBERS.values()) +
                          ['ip', 'ipv4', 'icmp6', 'igmp', 'igrp', 'ahp', 'ipsec', 'nos', 'pcp', 'pptp', 'snp'])
NO_PORT_PROTOCOLS = ('ip', 'ipv4', '0')
ICMP_PROTOCOLS = ('icmp', 'icmp6', '1', '58')
ICMP_NAMES = frozenset((
    'alternate-address conversion-error echo echo-reply information-reply information-request mask-reply mask-request '
    'membership-query membership-reduction membership-report mobile-redirect neighbor-advertisement neighbor-redirect '
    'neighbor-solicitation packet-too-big parameter-problem redirect router-advertisement router-renumbering '
    'router-solicitation source-quench time-exceeded timestamp-reply timestamp-request traceroute unreachable '
    # los que solo escribe IOS
    'administratively-prohibited dod-host-prohibited dod-net-prohibited general-parameter-problem host-isolated '
    'host-precedence-unreachable host-redirect host-tos-redirect host-tos-unreachable host-unknown host-unreachable '
    'net-redirect net-tos-redirect net-tos-unreachable net-unreachable network-unknown no-room-for-option '
    'option-missing port-unreachable precedence-unreachable protocol-unreachable reassembly-timeout '
    'source-route-failed ttl-exceeded').split())
LOG_LEVELS = frozenset(('emergencies alerts critical errors warnings notifications informational debugging '
                        '0 1 2 3 4 5 6 7 default disable').split())
OPTION_WORDS = ('rule-id', 'log', 'log-input', 'event-log', 'time-range', 'inactive')
FLOW_EVENTS = ('flow-start', 'flow-end', 'both')
HITCNT_RE = re.compile(r'^\(hitc(?:ou)?nt=(\d+)\)$')
NOTE_RE = re.compile(r'^\((?!hitc(?:ou)?nt=|inactive\)).*\)$')    # el nombre que show access-list agrega a una IP
TAG_RE = re.compile(r'\(tag=[^()]*\)$')
HASH_RE = re.compile(r'^0x[0-9a-f]+$', re.I)
# Tras estas palabras va un nombre puesto por el usuario: ahí 'log' o 'inactive' no son opciones, ni un alias una IP
NAME_AFTER = frozenset(NAMED_ADDR + USER_WORDS + ('ifc', 'host', 'fqdn', 'tag', 'name', 'time-range'))
# Empiezan un dato de la regla, no una opción
FIELD_WORDS = NAME_AFTER.union(ADDR_START, PORT_OPS, ICMP_NAMES, ('security-group',))


def _is_option(t):
    """True si la palabra es una opción o una nota '(…)'."""
    return t in OPTION_WORDS or t.startswith('(')


def _starts_other(t):
    """True si la palabra empieza otro dato de la regla: no es el puerto, la interfaz ni el usuario que se esperaba."""
    return t in ADDR_START or t in PORT_OPS or _is_option(t) or is_ipv4(t) or _is_prefix(t)


def port_number(tok):
    """Nombre o número de puerto -> número (None si desconocido)."""
    if tok is None:
        return None
    t = tok.lower()
    if t.isdecimal():
        return int(t)
    return PORT_NAMES.get(t)


def _is_prefix(t):
    """True si es una red con prefijo o una IPv6 (10.0.0.0/8, 2001:db8::1, 2001:db8::/32)."""
    if '/' not in t and ':' not in t:
        return False
    try:
        ipaddress.ip_network(t, strict=False)
        return True
    except ValueError:
        return False


def _is_range(a, b):
    """True si a-b es un rango de direcciones. Tras 'range' van dos IP, también si la segunda parece una máscara."""
    return ipaddress.IPv4Address(a) <= ipaddress.IPv4Address(b)


def _starts_addr(toks, i):
    """True si en toks[i] empieza una dirección que no es un object-group."""
    t = toks[i]
    if t == 'object-group':
        return False
    if t == 'range':
        return i + 1 < len(toks) and is_ipv4(toks[i + 1])
    return (t in ADDR_START or t in USER_WORDS or t in ('fqdn', 'security-group') or is_ipv4(t) or _is_prefix(t) or
            i + 1 < len(toks) and is_contiguous_mask(toks[i + 1]))


def _takes_name(toks, i, spare):
    """True si la palabra que sigue a toks[i] ('ifc', 'user'…) es su nombre.

    Decide el lugar, no el parecido: en 'ifc CORP 0.0.0.0 0.0.0.0', CORP es la interfaz aunque lo que sigue también
    sirva de máscara. Si esa palabra puede empezar una dirección, falta el nombre solo cuando la regla se lee entera
    sin toks[i], que entonces es la que sobra (spare).
    """
    if i + 1 >= len(toks) or toks[i + 1].startswith('('):
        return False
    if not (_starts_other(toks[i + 1]) or _starts_addr(toks, i + 1)):
        return True
    return spare is not False and not (spare and spare(i))


def _read_addr(toks, i, ace, spare=None):
    """Lee la dirección que empieza en toks[i]: (texto, i_nuevo), o (None, i) si ahí no hay una dirección.

    Un usuario o un grupo de seguridad queda en ace['condition']: acota la regla y no dice a qué red va.
    spare(k): la regla se lee entera sin toks[k]. False = se está probando eso, y no vale lo dudoso: un nombre que es
    otra dirección ('object any') o un rango que acaba en máscara.
    """
    strict = spare is False
    n = len(toks)
    while i < n and (toks[i] in USER_WORDS or toks[i] == 'security-group'):
        if toks[i] != 'security-group':
            if toks[i + 1:i + 2] != ['any'] and not _takes_name(toks, i, spare):    # 'user any' sí existe
                return None, i
            j = i + 2
        elif i + 2 < n and toks[i + 1] in ('tag', 'name'):
            j = i + 3
            if j < n and TAG_RE.match(toks[j]):
                j += 1                                          # name INGENIERIA (tag=12)
            elif toks[i + 1] == 'name' and not TAG_RE.search(toks[i + 2]):
                k = i + 3                                       # name Ingenieria Planta(tag=12)
                while k < n and not TAG_RE.search(toks[k]) and not _starts_addr(toks, k) and toks[k] != 'object-group':
                    k += 1
                if k < n and TAG_RE.search(toks[k]):
                    j = k + 1
        else:
            return None, i
        if j >= n:
            return None, i
        ace['condition'] = IDENTITY
        i = j
    if i >= n:
        return None, i
    t = toks[i]
    if t in ('any', 'any4', 'any6'):
        return 'any6' if t == 'any6' else 'any', i + 1
    if i + 1 < n:
        a = toks[i + 1]
        if (t == 'host' or strict and t in NAMED_ADDR + ('fqdn',)) and (
                a in ('any', 'any4', 'any6') or strict and '/' in a and _is_prefix(a)):
            return None, i
        if t in ('host', 'fqdn'):
            j = i + 3 if i + 2 < n and NOTE_RE.match(toks[i + 2]) else i + 2
            return ('fqdn ' + a if t == 'fqdn' else a + '/32' if is_ipv4(a) else a), j
        if t in NAMED_ADDR:
            return '%s %s' % (t, a), i + 2
        if t == 'range':
            if i + 2 < n and is_ipv4(a) and is_ipv4(toks[i + 2]) and _is_range(a, toks[i + 2]) and not (
                    strict and is_contiguous_mask(toks[i + 2])):
                return '%s-%s' % (a, toks[i + 2]), i + 3
            return None, i
        if is_ipv4(t) and is_ipv4(a):
            net = make_net(t, a)
            return (None, i) if net is None else (str(net), i + 2)      # lo segundo no es una máscara
        if is_contiguous_mask(a) and not is_ipv4(t) and not _is_prefix(t):
            return '%s %s' % (t, a), i + 2                      # un alias de 'name' cuya tabla no está en la captura
    return (t, i + 1) if _is_prefix(t) else (None, i)


def _take_addr(toks, i):
    """Lee una dirección de una ACE desde toks[i]. Devuelve (texto, i_nuevo); 'unknown' si no la reconoce."""
    text, j = _read_addr(toks, i, {})
    return (UNREAD, i + 1) if text is None else (text, j)


def _take_port(toks, i):
    """Lee un operador de puerto (eq/range/lt/gt/neq). Devuelve (texto, i_nuevo)."""
    if i >= len(toks) or any(_starts_other(t) for t in toks[i + 1:i + 2 + (toks[i] == 'range')]):
        return '', i                      # al operador le falta su puerto
    op = toks[i]
    if op == 'range' and i + 1 < len(toks) and is_ipv4(toks[i + 1]):
        return '', i   # 'range A B' de direcciones: es el destino, no un puerto de origen
    if op == 'eq' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return (str(p) if p is not None else toks[i + 1]), i + 2
    if op == 'range' and i + 2 < len(toks):
        a, b = port_number(toks[i + 1]), port_number(toks[i + 2])
        return '%s-%s' % (a if a is not None else toks[i + 1], b if b is not None else toks[i + 2]), i + 3
    if op == 'lt' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return ('0-%d' % (p - 1) if p else 'lt ' + toks[i + 1]), i + 2
    if op == 'gt' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return ('%d-65535' % (p + 1) if p is not None else 'gt ' + toks[i + 1]), i + 2
    if op == 'neq' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return 'neq %s' % (p if p is not None else toks[i + 1]), i + 2
    return '', i


def _new_ace():
    return {'action': '', 'protocol': '', 'src_if': '', 'src': '', 'src_port': '', 'dst_if': '', 'dst': '',
            'dst_port': '', 'rule_id': '', 'hitcnt': None, 'inactive': False, 'log': False}


def _read_rule_id(toks, i, ace):
    """Lee el número que sigue a rule-id. Devuelve (posición de lo que sigue, si se leyó).

    El número pegado a rule-id es el de la regla; un número que venga después de otra palabra no la cambia. Si la
    palabra sobra en medio ('rule-id xqz 268440001'), vale el primero antes de la opción siguiente: sin su número, la
    regla de FTD no tendría a qué unirse y nadie la contaría. De dos seguidos no se sabe cuál es: vale el mayor. En los
    dos casos, la fila queda sin leer.
    """
    n, k = len(toks), i
    if k + 1 < n and toks[k] in OPTION_WORDS and toks[k + 1].isdecimal():
        k += 1                                                  # una opción en medio
    while k < n and not (toks[k].isdecimal() or toks[k] in OPTION_WORDS or toks[k] == '(inactive)' or
                         HITCNT_RE.match(toks[k])):
        k += 1
    j = k
    while j < n and toks[j].isdecimal():
        j += 1
    known = k == i and j == i + 1 and not ace['rule_id']
    if j > k and not ace['rule_id']:
        ace['rule_id'] = max(toks[k:j], key=int)
    return i + known, known


def _read_options(toks, i, ace, clean):
    """Lee las opciones desde toks[i], palabra por palabra. Devuelve False si algo no se pudo leer.

    clean: lo anterior se leyó entero. Si no, se buscan las opciones entre lo que quedó, y un 'inactive' detrás de una
    palabra sin leer puede ser un nombre: la regla no se da por apagada.
    Detrás de una opción ya leída, una palabra desconocida es parte de ella: no cambia direcciones ni puertos, y no
    marca la fila, salvo que empiece un dato de la regla (FIELD_WORDS: 'log eq 23' no es una regla sin puerto) o ponga
    en duda otra opción: el número de regla, el horario o si está apagada. Tras una palabra que pide un nombre, una
    opción o un '(…)' se lee, no se salta: 'log host (hitcnt=0)' conserva su contador.
    """
    n = len(toks)
    ok = sure = all_read = clean
    started = False
    before = ''
    while i < n:
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < n else ''
        i += 1
        known = True
        m = HITCNT_RE.match(t)
        if m:
            ace['hitcnt'] = int(m.group(1))
        elif t == 'rule-id':
            i, known = _read_rule_id(toks, i, ace)
            ok = ok and sure
        elif t in ('log', 'log-input'):
            ace['log'] = True
            if nxt in LOG_LEVELS:
                i += 1
            if i + 1 < n and toks[i] == 'interval' and toks[i + 1].isdecimal():
                i += 2
        elif t == 'event-log':
            ace['log'] = True
            if nxt in FLOW_EVENTS:
                i += 1
                t = nxt                    # completa: lo que sigue ya no es su valor
        elif t == 'time-range':
            # Otra opción no es su nombre, ni el valor que falta a 'event-log' o 'interval'; lo demás sí: 'echo', '24'
            known = not (not nxt or ace.get('time_range') or _is_option(nxt) or HASH_RE.match(nxt) or
                         before == 'event-log' and nxt in FLOW_EVENTS or before == 'interval')
            ace['time_range'] = nxt if known else UNREAD   # ACE condicionada: no cubre siempre a las siguientes
            i += known
        elif t == '(inactive)':
            # Con time-range es fuera de horario, no apagada; si antes hay algo sin leer, no se sabe cuál de las dos
            if not ace.get('time_range') and not ace['inactive']:
                ace['inactive'] = all_read
                ok = ok and all_read
        elif t == 'inactive':
            ace['inactive'] = ace['inactive'] or sure
            ok = ok and sure
        elif not HASH_RE.match(t):
            known = False
            if before == 'inactive':
                ace['inactive'] = False    # la regla sigue: no se sabe si está apagada
            if t in FIELD_WORDS or t.isdecimal() and sure:
                ok = False                 # un dato de la regla detrás de una opción: puede ser su puerto
            if t in NAME_AFTER:
                # Entre las direcciones que no se leyeron, una opción puede ser un nombre; el número de regla, no
                option = nxt in OPTION_WORDS and (
                    clean or started or nxt == 'rule-id' and i + 1 < n and toks[i + 1].isdecimal())
                i += not (option or nxt.startswith('('))
        if not known and (not started or t in ('rule-id', 'time-range') or
                          before in ('rule-id', 'time-range', 'inactive')):
            ok = False
        started = started or known
        all_read = all_read and known
        sure, before = known, t
    return ok


def _known_protocol(p):
    return p in ACE_PROTOCOLS or p.isdecimal() and int(p) <= 255


def _read_fields(core, ace, net_group, spare):
    """Lee acción, protocolo, direcciones y puertos. Devuelve (posición de lo que sigue, si se leyó todo)."""
    n = len(core)
    ace['action'] = core[0].lower()
    if ace['action'] not in ACE_ACTIONS:
        ace['action'] = next((t for t in core if t in ACE_ACTIONS), ace['action'])
        ace['protocol'] = UNREAD
        return 1, False
    i = 1
    if i + 1 < n and core[i] in ('object-group', 'object'):
        ace['protocol'] = '%s %s' % (core[i], core[i + 1])
        i += 2
    elif i < n and _known_protocol(core[i].lower()):
        ace['protocol'] = core[i].lower()
        i += 1
    else:
        ace['protocol'] = UNREAD
        return i, False
    ported = ace['protocol'] not in NO_PORT_PROTOCOLS + ICMP_PROTOCOLS
    if i + 1 < n and core[i] == 'ifc' and _takes_name(core, i, spare):
        ace['src_if'] = core[i + 1]
        i += 2
    text, i = _read_addr(core, i, ace, spare)
    if text is None:
        return i, False
    ace['src'] = text
    if i < n and core[i] in PORT_OPS and ported:
        ace['src_port'], i = _take_port(core, i)
    elif ported and i + 2 < n and core[i] == 'object-group' and not (net_group is not None and net_group(core[i + 1])):
        src_port = _starts_addr(core, i + 2)   # 'object-group A host X': A solo puede ser de puertos de origen
        if core[i + 2] == 'object-group' and i + 3 < n:
            # 'object-group A object-group B': lo habitual es destino A + puertos destino B; A es de puertos de origen
            # solo si después de B sigue la especificación de puertos destino, o si B es un grupo de red conocido.
            after = core[i + 4:]
            src_port = bool(after and (after[0] in PORT_OPS or after[0] == 'object-group') or
                            net_group is not None and net_group(core[i + 3]))
        if src_port:
            ace['src_port'] = 'object-group ' + core[i + 1]
            i += 2
    if i + 1 < n and core[i] == 'ifc' and _takes_name(core, i, spare):
        ace['dst_if'] = core[i + 1]
        i += 2
    text, i = _read_addr(core, i, ace, spare)
    if text is None:
        return i, False
    ace['dst'] = text
    if i < n and core[i] in PORT_OPS and ported:
        ace['dst_port'], i = _take_port(core, i)
    elif i + 1 < n and core[i] == 'object' and ace['protocol'] in ('tcp', 'udp', '6', '17', 'sctp') and not _is_option(core[i + 1]):
        ace['dst_port'] = 'object ' + core[i + 1]      # 1.8.0: FTD, un servicio por su nombre
        i += 2
    elif i + 1 < n and core[i] == 'object-group' and not (
            ace['protocol'] in NO_PORT_PROTOCOLS or _is_option(core[i + 1]) or
            net_group is not None and net_group(core[i + 1])):
        ace['dst_port'] = 'object-group ' + core[i + 1]
        i += 2
    elif i < n and ace['protocol'] in ICMP_PROTOCOLS and (
            core[i] in ICMP_NAMES or core[i].isdecimal() and int(core[i]) <= 255):
        ace['dst_port'] = core[i]              # tipo ICMP (echo, unreachable, número...)
        i += 1
        if i < n and core[i].isdecimal() and int(core[i]) <= 255:
            ace['dst_port'] += ' ' + core[i]   # y su código
            i += 1
    return i, True


def _reads_whole(core, net_group):
    ace = _new_ace()
    i, clean = _read_fields(core, ace, net_group, False)
    return _read_options(core, i, ace, clean)


def parse_ace_body(body, net_group=None):
    """Interpreta el cuerpo de una ACE de ASA/FTD (desde la acción).

    net_group(nombre) -> True si el object-group es de red (se conoce en la configuración); resuelve la
    ambigüedad 'object-group A object-group B' (A puede ser grupo de puertos de origen o red destino).

    Si sobra una palabra que no se reconoce ni es parte de una opción, la fila lleva 'unread' y ninguna dirección ni
    puerto es seguro: quedan 'unknown', y también las interfaces si la regla las trae. Se conservan la acción, el
    protocolo (si se leyó) y las opciones.
    'condition' = usuario o grupo de seguridad.
    """
    ace = _new_ace()
    core = body.split() if '"' not in body else re.findall(r'(?:"[^"]*"|\S)+', body)   # user-group "LAB\\Domain Users"
    if not core:
        return ace

    def spare(k):
        return _reads_whole(core[:k] + core[k + 1:], net_group)

    i, clean = _read_fields(core, ace, net_group, spare)
    if not _read_options(core, i, ace, clean):
        ace['unread'] = True
        ace['src_if'] = ace['dst_if'] = UNREAD if 'ifc' in core else ''
        ace['src'] = ace['dst'] = UNREAD
        ace['src_port'] = ace['dst_port'] = '' if ace['protocol'] in NO_PORT_PROTOCOLS else UNREAD
    return ace


def clase_acl(kind):
    """acl_kind de una fila: 'standard' (una sola dirección), 'ethertype' o 'webtype' (no filtran IP); '' = regla."""
    return kind if kind in ('standard', 'ethertype', 'webtype') else ''


def leer_ace(kind, body, net_group=None):
    """Una ACE de cualquier clase, desde la acción. Las que no son de la política llevan 'acl_kind'."""
    clase = clase_acl(kind)
    if not clase:
        return parse_ace_body(body, net_group=net_group)
    toks = body.split()
    ace = _new_ace()
    ace['acl_kind'] = clase
    ace['action'] = toks[0].lower() if toks else ''
    if clase == 'standard':
        # ACL estándar (split tunnel, route-map): la dirección es el destino
        ace['protocol'], ace['src'] = 'ip', 'any'
        if len(toks) == 2 and is_ipv4(toks[1]):
            text, i = toks[1], 2
        else:
            text, i = _read_addr(toks, 1, ace)
        ace['dst'] = text
        if not _read_options(toks, i, ace, text is not None):
            ace['unread'], ace['dst'] = True, UNREAD
        return ace
    ace['protocol'] = clase
    for t in toks:
        m = HITCNT_RE.match(t)
        if m:
            ace['hitcnt'] = int(m.group(1))
    return ace


# ---------------------------------------------------------------------------------------------------------------------
# names: 'name IP ALIAS' y las líneas que escriben el alias en lugar de la IP
# ---------------------------------------------------------------------------------------------------------------------

NAME_RE = re.compile(r'^name (\S+) (\S+)')


def tabla_names(dev, lineas):
    """Alias -> IP de las líneas 'name IP ALIAS' (pares número, texto). Se suma a la que el equipo ya tenía."""
    tabla = dev.__dict__.setdefault('_names', {})
    for _ln, t in lineas:
        m = NAME_RE.match(t)
        if m and is_ipv4(m.group(1)):
            tabla[m.group(2)] = m.group(1)
    return tabla


def _alias_acl(w):
    """Posiciones de una IP en una línea access-list: tras 'host', delante de una máscara o en 'range A B'."""
    k = 4 if w[2:3] == ['line'] else 2
    if len(w) <= k or w[k] not in ('extended', 'advanced', 'standard'):
        return []
    out = []
    for i in range(k + (2 if w[k] == 'standard' else 3), len(w)):
        antes, sigue = w[i - 1], w[i + 1] if i + 1 < len(w) else ''
        if antes == 'host':
            if w[i - 2] not in NAME_AFTER:
                out.append(i)
        elif antes in NAME_AFTER or antes in PORT_OPS and antes != 'range':
            continue
        elif is_contiguous_mask(sigue):
            out.append(i)
        elif antes == 'range' and sigue and not (port_number(w[i]) is not None and port_number(sigue) is not None):
            out += [i, i + 1]
    return out


def _alias_static(w):
    """static (real,mapped) [tcp|udp] PUBLICADA [puerto] REAL [puerto] [netmask M]"""
    return [3, 5] if w[2:3] in (['tcp'], ['udp']) else [2, 3]


def _alias_nat(w):
    """nat (IF) N RED MÁSCARA, o la IP traducida dentro de un objeto. En 'source static A B' son nombres de objeto."""
    return [3] if 'source' not in w and len(w) > 3 and (
        w[2] in ('static', 'dynamic') or w[2].isdecimal() and is_contiguous_mask(w[4] if len(w) > 4 else '')) else []


def _alias_red(w):
    """RED MÁSCARA IF de ssh, telnet y http."""
    return [1] if len(w) > 2 and is_contiguous_mask(w[2]) else []


ALIAS_POS = {
    'access-list': _alias_acl, 'static': _alias_static, 'nat': _alias_nat,
    'ssh': _alias_red, 'telnet': _alias_red, 'http': _alias_red, 'subnet': _alias_red,
    'route': lambda w: [2, 4],                                             # el 1 es la interfaz
    'global': lambda w: [3],
    'host': lambda w: [1],
    'range': lambda w: [1, 2],
    'network-object': lambda w: [2] if w[1:2] == ['host'] else _alias_red(w),
    'logging': lambda w: [3] if w[1:2] == ['host'] else [],                # el 2 es la interfaz
    'snmp-server': lambda w: [3] if w[1:2] == ['host'] else [],
    'ntp': lambda w: [2] if w[1:2] in (['server'], ['peer']) else [],
    'aaa-server': lambda w: [i for i in range(3, len(w)) if w[i - 1] == 'host'],
    'ip': lambda w: [2] + [i for i in range(4, len(w)) if w[i - 1] == 'standby'] if w[1:2] == ['address'] else [],
}


def sin_alias(tabla, texto):
    """La línea con cada alias cambiado por su IP, solo donde el comando lleva una IP.

    Un objeto, un grupo, una ACL, una interfaz o un puerto con el mismo nombre que un alias no cambian, ni un remark.
    """
    w = texto.split()
    if not tabla or not w or w[0] not in ALIAS_POS:
        return texto
    pos = [i for i in ALIAS_POS[w[0]](w) if i < len(w) and w[i] in tabla]
    if not pos:
        return texto
    piezas = re.split(r'(\s+)', texto)
    base = 0 if piezas[0] else 2
    for i in pos:
        piezas[base + 2 * i] = tabla[w[i]]
    return ''.join(piezas)
