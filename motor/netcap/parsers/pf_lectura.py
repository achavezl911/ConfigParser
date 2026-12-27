# -*- coding: utf-8 -*-
"""pfSense: formas de pfctl, contadores, tablas y modelo del config.xml."""

import re

from ..ipv4 import make_net


# =============================================================================
# FORMAS DE pfctl
# =============================================================================

# Opciones de pfctl que llevan un valor, pegado (-sr) o en la palabra siguiente (-s rules)
PFCTL_CON_VALOR = 'aDFfiKkopsTtx'


def opciones_pfctl(cmd):
    """[(letra, valor)] de un comando pfctl sin su filtro, como las lee getopt; None si no es pfctl."""
    palabras = cmd.split('|')[0].split()
    if not palabras or palabras[0].rsplit('/', 1)[-1] != 'pfctl':
        return None
    out = []
    i = 1
    while i < len(palabras):
        letras = palabras[i]
        i += 1
        if not letras.startswith('-'):
            continue
        for k, c in enumerate(letras[1:], 1):
            if c not in PFCTL_CON_VALOR:
                out.append((c, ''))
                continue
            valor = letras[k + 1:]
            if not valor and i < len(palabras):
                valor = palabras[i]
                i += 1
            out.append((c, valor.strip('"\'')))
            break
    return out


def _pide(valor, palabra):
    return bool(valor) and palabra.startswith(valor)   # pfctl acepta el principio: -s r, -sr, -s rules


def es_pfctl(que):
    """Predicado de registro: 'pfctl -s QUE' en cualquiera de sus formas (-sr, -s rules, -vvsr, -vvs rules, -sr -vv)."""
    def casa(tokens, cmd):
        return any(c == 's' and _pide(v, que) for c, v in opciones_pfctl(cmd) or ())
    return casa


def es_tabla(tokens, cmd):
    """Predicado de registro: 'pfctl -t X -T show', en cualquier orden y con -v."""
    ops = opciones_pfctl(cmd) or ()
    return any(c == 't' and v for c, v in ops) and any(c == 'T' and _pide(v, 'show') for c, v in ops)


def reglas_enteras(block):
    """True si la salida trae todas las reglas: sin filtro y no solo las de un ancla (-a X; -a '*' las trae todas)."""
    return not block.has_filter() and all(v == '*' for c, v in opciones_pfctl(block.cmd) or () if c == 'a')


# =============================================================================
# REGLAS, NAT Y TABLAS DE pfctl
# =============================================================================

PF_CONTADOR_RE = re.compile(r'^\s*\[\s*Evaluations:\s*\d+\s+Packets:\s*(\d+)')
PF_NUMERO_RE = re.compile(r'^\s*@\d+(?:\(\d+\))?\s+')
# Con -v, pf agrega cuántas direcciones tiene la tabla o la interfaz: <PLC:3>, (igb1:network:1), (self:*).
# (igb1:0) no es una cuenta: es «sin los alias de la interfaz».
PF_CUENTA_RE = re.compile(r':(?:\*|[1-9]\d*)(?=[>)]$)')
PF_NAT_RE = re.compile(r'^(nat|rdr|binat)\s+(?:pass\s+)?(?:log\s+(?:\([^)]*\)\s+)?)?on\s+((?:!\s*)?\S+)\s+(.*?)\s+->\s+'
                       r'(\{[^}]*\}|\S+(?:\s+-\s+\d\S*)?)(?:\s+port\s+(?:=\s+)?(\S+))?')
PF_COMPARA = ('=', '!=', '<', '>', '<=', '>=')
PF_RANGOS = ('><', '<>', ':')


# Cómo empieza todo lo que pfctl escribe al listar reglas o NAT; un mensaje de error no empieza así
PF_SENTENCIA_RE = re.compile(r'^\s*(?:@\d+\S*\s+)?(?:\[|no\s+(?:nat|rdr|binat|scrub)\b|(?:pass|block|match|scrub|antispoof|'
                             r'nat|rdr|binat|anchor|nat-anchor|rdr-anchor|binat-anchor|altq|queue|dummynet|dummynet-anchor|ether|'
                             r'table|set|load)\b)')


def _es_listado(block):
    """False si la salida tiene texto y ninguna línea es de pf ('pfctl: /dev/pf: Permission denied'): no se leyó nada, que
    no es lo mismo que no tener reglas."""
    textos = [t for _ln, t in block.lines if t.strip()]
    return not textos or any(PF_SENTENCIA_RE.match(t) for t in textos)


def _pf_tokens(line):
    """Tokens de una regla pf: respeta comillas, paréntesis y llaves."""
    toks = []
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if c.isspace():
            i += 1
            continue
        cierra = {'"': '"', '(': ')', '{': '}'}.get(c)
        if cierra:
            j = line.find(cierra, i + 1)
            j = n - 1 if j < 0 else j
        else:
            j = i
            while j + 1 < n and not line[j + 1].isspace():
                j += 1
        toks.append(line[i:j + 1])
        i = j + 1
    return toks


def _pf_addr_port(toks, i):
    """Lee 'any|addr [port spec]' desde toks[i] (después de from/to). Lo que falta porque la línea se cortó es '?'."""
    no = ''
    if i < len(toks) and toks[i] == '!':
        no = '!'
        i += 1
    if i >= len(toks) or toks[i] in ('to', 'port'):
        return '?', '', i
    addr = no + PF_CUENTA_RE.sub('', toks[i])
    i += 1
    if i + 1 < len(toks) and toks[i] == '-' and make_net(toks[i + 1]) is not None:
        addr += '-' + toks[i + 1]   # rango: 10.0.0.1 - 10.0.0.9
        i += 2
    port = ''
    if i < len(toks) and toks[i] == 'port':
        i += 1
        if i < len(toks) and toks[i] in PF_COMPARA:
            op = toks[i]
            i += 1
            port = (op + ' ' if op != '=' else '') + (toks[i] if i < len(toks) else '?')
            i += 1
        elif i < len(toks):
            port = toks[i]
            i += 1
            if i + 1 < len(toks) and toks[i] in PF_RANGOS:
                port = '%s%s%s' % (port, toks[i], toks[i + 1])
                i += 2
        else:
            port = '?'
    return addr, port.strip(), i


def parse_pf_rule_line(line):
    """Interpreta una regla de 'pfctl -s rules'. Devuelve dict o None (scrub/anchor).

    pf escribe siempre los dos extremos o la palabra 'all': el que no está se perdió en un corte y queda '?'."""
    line = PF_NUMERO_RE.sub('', line)
    toks = _pf_tokens(line.strip())
    if not toks or toks[0] not in ('pass', 'block', 'match'):
        return None
    r = {'action': toks[0], 'direction': '', 'quick': False, 'log': False, 'interface': '', 'af': '',
         'protocol': '', 'src': '', 'src_port': '', 'dst': '', 'dst_port': '', 'label': '', 'all': False}
    mr = re.search(r'\breply-to\s+\((\S+)\s+(\d+\.\d+\.\d+\.\d+)\)', line)
    r['reply_to_gw'] = mr.group(2) if mr else ''
    i = 1
    while i < len(toks):
        t = toks[i]
        if t in ('in', 'out'):
            r['direction'] = t
            i += 1
        elif t == 'log' or t.startswith('log('):
            r['log'] = True
            i += 1
            if i < len(toks) and toks[i].startswith('('):
                i += 1
        elif t == 'quick':
            r['quick'] = True
            i += 1
        elif t == 'on' and i + 1 < len(toks):
            i += 1
            if toks[i] == '!' and i + 1 < len(toks):
                i += 1
                r['interface'] = '!'
            r['interface'] += toks[i]
            i += 1
        elif t in ('reply-to', 'route-to', 'dup-to') and i + 1 < len(toks):
            i += 2
        elif t in ('inet', 'inet6'):
            r['af'] = t
            i += 1
        elif t == 'proto' and i + 1 < len(toks):
            r['protocol'] = toks[i + 1].strip('{}').strip()
            i += 2
        elif t == 'all':
            r['all'] = True
            r['src'] = r['dst'] = 'any'
            i += 1
        elif t == 'from':
            r['src'], r['src_port'], i = _pf_addr_port(toks, i + 1)
        elif t == 'to':
            r['dst'], r['dst_port'], i = _pf_addr_port(toks, i + 1)
        elif t == 'label' and i + 1 < len(toks):
            lbl = toks[i + 1].strip('"')
            # Varias 'label': gana la que identifica la regla de usuario ('USER_RULE: ...')
            if not r['label'] or (lbl.startswith('USER_RULE') and not r['label'].startswith('USER_RULE')):
                r['label'] = lbl
            i += 2
        else:
            i += 1
    r['src'] = r['src'] or '?'
    r['dst'] = r['dst'] or '?'
    return r


def leer_reglas(block):
    """Reglas de 'pfctl -s rules': USER_RULE = usuario, el resto sistema; scrub y anchor no son reglas de filtrado.
    'hits' solo está si la salida trae los contadores (-v). None si la salida no es un listado de pf."""
    if not _es_listado(block):
        return None
    out = []
    ultima = None
    for ln, t in block.lines:
        mc = PF_CONTADOR_RE.match(t)
        if mc:
            if ultima is not None:
                ultima['hits'] = int(mc.group(1))
            continue
        if not t.strip() or t.strip()[0] == '[':
            continue
        ultima = r = parse_pf_rule_line(t)
        if r is None:
            continue
        r['line'] = len(out) + 1
        r['category'] = 'user' if r['label'].startswith('USER_RULE') else 'system'
        r['ref'] = block.ref(ln)
        out.append(r)
    return out


def leer_nat(block):
    """NAT de 'pfctl -s nat': 'nat', 'rdr' y 'binat' ('no nat' no cuenta). El contador de pf es uno para los dos
    sentidos. None si la salida no es un listado de pf."""
    if not _es_listado(block):
        return None
    out = []
    ultima = None
    for ln, t in block.lines:
        mc = PF_CONTADOR_RE.match(t)
        if mc:
            if ultima is not None:
                ultima['translate_hits'] = ultima['untranslate_hits'] = int(mc.group(1))
            continue
        s = PF_NUMERO_RE.sub('', t).strip()
        if not s or s[0] == '[':
            continue
        ultima = None
        m = PF_NAT_RE.match(s)
        if not m:
            continue
        kind, iface, spec, target, tport = m.groups()
        target = PF_CUENTA_RE.sub('', target)
        toks = _pf_tokens(spec)
        src = dst = dport = proto = ''
        i = 0
        while i < len(toks):
            if toks[i] == 'proto' and i + 1 < len(toks):
                proto = toks[i + 1]
                i += 2
            elif toks[i] == 'from':
                src, _sport, i = _pf_addr_port(toks, i + 1)
            elif toks[i] == 'to':
                dst, dport, i = _pf_addr_port(toks, i + 1)
            else:
                i += 1
        if not src and 'all' in toks:
            src = 'any'   # 'nat on igb0 inet all -> ...'
        if kind == 'rdr':
            original = dst + ((':' + dport) if dport else '') + (('/' + proto) if proto else '')
            translated = target + ((':' + tport) if tport else '')
        else:
            original, translated = src, target
        ultima = {'section': 'pf', 'line': len(out) + 1, 'type': {'nat': 'dynamic', 'rdr': 'rdr'}.get(kind, 'static'),
                  'pf_kind': kind, 'real_if': '', 'mapped_if': iface, 'original': original, 'translated': translated,
                  'translate_hits': '', 'untranslate_hits': '', 'internal_host': target if kind == 'rdr' else src,
                  'ref': block.ref(ln)}
        out.append(ultima)
    return out


PF_MIEMBRO_RE = re.compile(r'^\s*(!?\s*(?:\d+\.\d+\.\d+\.\d+|[0-9A-Fa-f]*:[0-9A-Fa-f:.]*)(?:/\d+)?)\s*$')


PF_TABLA_V_RE = re.compile(r'^\s*(?:Cleared:|(?:In|Out)/\w+:)')   # con -v, la fecha y los contadores de cada dirección


def leer_tabla(block):
    """'pfctl -t X -T show': las direcciones de una tabla (un alias). None si el comando no es ese o si contestó otra cosa
    ('pfctl: Table does not exist.'): no se sabe qué tiene la tabla, que no es lo mismo que estar vacía.
    'partial': la salida está filtrada, cortada o con líneas que no son de la tabla, así que puede tener más direcciones."""
    if not es_tabla((), block.cmd):
        return None
    name = next(v for c, v in opciones_pfctl(block.cmd) if c == 't')
    members, ajenas = [], False
    for _ln, t in block.lines:
        m = PF_MIEMBRO_RE.match(t)
        if m:
            members.append(re.sub(r'\s+', '', m.group(1)))
        elif t.strip() and not PF_TABLA_V_RE.match(t):
            ajenas = True
    if ajenas and not members:
        return None
    out = {'kind': 'pf table', 'name': name, 'members': members, 'ref': block.ref()}
    if ajenas or block.has_filter() or block.truncated or getattr(block, 'no_end', False):
        out['partial'] = True
    return out


# =============================================================================
# config.xml
# =============================================================================

CIERRE = object()
XML_OBJETOS = {('nat', 'rule'): 'nat', ('nat', 'onetoone'): 'onetoone', ('filter', 'rule'): 'filter',
               ('aliases', 'alias'): 'alias'}


def recorrer_xml(lines):
    """[(línea, ruta, valor)] de config.xml (redactado, una etiqueta por línea). Valor None = apertura de un nodo;
    CIERRE = su cierre."""
    stack = []
    out = []
    for ln, t in lines:
        s = t.strip()
        if not s or s.startswith(('<?', '<!--')):
            continue
        m = re.match(r'^<([\w.:-]+)(?:\s[^<>]*)?>(.*?)</\1>$', s)
        if m:
            v = m.group(2)
            if v.startswith('<![CDATA[') and v.endswith(']]>'):
                v = v[9:-3]
            out.append((ln, tuple(stack + [m.group(1)]), v))
            continue
        m = re.match(r'^<([\w.:-]+)(?:\s[^<>]*)?/>$', s)
        if m:
            out.append((ln, tuple(stack + [m.group(1)]), ''))
            continue
        m = re.match(r'^</([\w.:-]+)>$', s)
        if m:
            if m.group(1) in stack:
                while stack and stack.pop() != m.group(1):
                    pass
                out.append((ln, tuple(stack + [m.group(1)]), CIERRE))
            continue
        m = re.match(r'^<([\w.:-]+)(?:\s[^<>]*)?>$', s)
        if m:
            stack.append(m.group(1))
            out.append((ln, tuple(stack), None))
    return out


def _extremo(o, lado):
    """Un extremo de una regla de config.xml: 'any', una red, un alias o una interfaz, con '!' delante si está negado.
    Sin un dato legible es '?', nunca any."""
    if lado + '/any' in o:
        return 'any'   # con 'not' también: any no tiene nada que negar [supuesto]
    a = (o.get(lado + '/network') or o.get(lado + '/address') or '').strip()
    return ('!' if lado + '/not' in o else '') + a if a else '?'


def _nat_puertos(o, line, ref):
    dst = _extremo(o, 'destination')
    port, lport = o.get('destination/port', ''), o.get('local-port', '')
    target = o.get('target', '').strip()
    return {'section': 'pf', 'line': line, 'type': 'rdr', 'pf_kind': 'rdr', 'real_if': '',
            'mapped_if': o.get('interface', ''),
            'original': dst + (':' + port if port else '') + ('/' + o['protocol'] if o.get('protocol') else ''),
            'translated': target + (':' + lport if target and lport else ''), 'translate_hits': '',
            'untranslate_hits': '', 'internal_host': target, 'ref': ref, 'data_source': 'config',
            'disabled': 'disabled' in o or 'nordr' in o}


def _nat_uno_a_uno(o, line, ref):
    host = _extremo(o, 'source')
    return {'section': 'pf', 'line': '1:1 %d' % line, 'type': 'static', 'pf_kind': 'binat', 'real_if': '',
            'mapped_if': o.get('interface', ''), 'original': host, 'translated': o.get('external', '').strip(),
            'translate_hits': '', 'untranslate_hits': '', 'internal_host': '' if host == '?' else host, 'ref': ref,
            'data_source': 'config', 'disabled': 'disabled' in o or 'nobinat' in o}


def _regla(o, line, ref):
    descr = o.get('descr', '')
    flotante = o.get('floating', '') == 'yes'
    direccion = o.get('direction', '') if flotante else 'in'
    return {'action': o.get('type') or 'pass', 'direction': direccion if direccion in ('in', 'out') else '',
            'quick': 'quick' in o if flotante else True, 'log': 'log' in o, 'interface': o.get('interface', ''),
            'af': o.get('ipprotocol', ''), 'protocol': o.get('protocol', ''), 'src': _extremo(o, 'source'),
            'src_port': o.get('source/port', ''), 'dst': _extremo(o, 'destination'),
            'dst_port': o.get('destination/port', ''), 'label': ('USER_RULE: ' + descr) if descr else 'USER_RULE',
            'all': False, 'reply_to_gw': '', 'line': line, 'category': 'user', 'ref': ref}


def modelo_xml(block):
    """config.xml de pfSense: {'hostname': (valor, ref) o None, 'ssh': [ref], 'interfaces', 'nat', 'rules', 'objects'}.

    'line' es la posición en el archivo, contando las que no se cargan: las reglas apagadas y las que un corte dejó a
    medias (sin su etiqueta de cierre)."""
    out = {'hostname': None, 'ssh': [], 'interfaces': [], 'nat': [], 'rules': [], 'objects': []}
    ifs = {}
    cur = None
    cuenta = dict.fromkeys(XML_OBJETOS.values(), 0)
    for ln, path, v in recorrer_xml(block.lines):
        if path[:1] != ('pfsense',):
            continue
        p = path[1:]
        r = block.ref(ln)
        clase = XML_OBJETOS.get(p)
        if clase and v is None:
            cuenta[clase] += 1
            cur = ({}, r)
        elif clase and v is CIERRE and cur is not None:
            o, desde = cur
            cur = None
            n = cuenta[clase]
            if clase == 'nat':
                out['nat'].append(_nat_puertos(o, n, desde))
            elif clase == 'onetoone':
                out['nat'].append(_nat_uno_a_uno(o, n, desde))
            elif clase == 'filter' and 'disabled' not in o:
                out['rules'].append(_regla(o, n, desde))
            elif clase == 'alias' and o.get('name'):
                out['objects'].append({'kind': 'alias %s' % o.get('type', ''), 'name': o['name'],
                                       'members': (o.get('address') or '').split(), 'ref': desde})
        elif len(p) >= 2 and p[0] == 'interfaces' and v is not CIERRE:
            d = ifs.setdefault(p[1], {'id': p[1], 'ref': r})
            if len(p) == 3 and v is not None:
                d.setdefault(p[2], v)
        elif v is None or v is CIERRE:
            continue
        elif cur is not None and p[:2] in XML_OBJETOS:
            cur[0]['/'.join(p[2:])] = v
        elif p == ('system', 'hostname'):
            out['hostname'] = (v, r)
        elif p == ('system', 'ssh', 'enable') and v:
            out['ssh'].append(r)
    out['interfaces'] = [d for d in ifs.values() if d.get('if')]
    return out


# Interfaces de túnel, y los nombres con que pfSense junta las de cada servidor de VPN: ninguna es una salida a Internet
PF_TUNEL_RE = re.compile(r'^(?:openvpn|wireguard|l2tp|pptp|pppoe|lo0|(?:enc|ovpn[sc]|gre|gif|ipsec|tun_wg|wg)\d+)$', re.I)
_IP_DE_WAN = ('dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp', 'dhcp6', 'slaac', '6rd', '6to4')


def grupos_y_salidas(lines):
    """({grupo de interfaces en minúsculas: [miembros]}, [identificador de cada WAN]) de config.xml. Es WAN la que pfSense trata
    así: encendida, con su puerta de enlace en la propia interfaz o con una dirección que le da el proveedor."""
    grupos, ifs, cur = {}, {}, {}
    for _ln, path, v in recorrer_xml(lines):
        p = path[1:]
        if p[:2] == ('ifgroups', 'ifgroupentry'):
            if len(p) == 2 and v is None:
                cur = {}
            elif len(p) == 2 and v is CIERRE and cur.get('ifname'):
                grupos.setdefault(cur['ifname'].lower(), []).extend(re.split(r'[\s,]+', cur.get('members', '')))
            elif len(p) == 3 and isinstance(v, str):
                cur[p[2]] = v.strip()
        elif p[:1] == ('interfaces',) and len(p) == 3 and isinstance(v, str):
            ifs.setdefault(p[1], {}).setdefault(p[2], v.strip().lower())
    return grupos, [k for k, d in ifs.items() if 'enable' in d and not PF_TUNEL_RE.match(d.get('if', '')) and (
        any(d.get(x) in _IP_DE_WAN for x in ('ipaddr', 'ipaddrv6')) or
        any(d.get(x, 'none') not in ('', 'none') for x in ('gateway', 'gatewayv6')))]


SYSLOG_XML = ('remoteserver', 'remoteserver2', 'remoteserver3')
SNMP_XML = ('rocommunity', 'rwcommunity')


def servicios_xml(block):
    """{'ntp', 'syslog', 'snmp': {'filas': [{'value', 'ref'}], 'visto', 'encendido'}} de config.xml.

    'visto': su sección está entera en la captura; solo entonces «no hay» quiere decir que no hay. 'encendido': True,
    False o None (no se sabe). 'filas' trae lo que cuenta: nada si el servicio está apagado. Con un grep la sección no se
    ve y lo capturado cuenta, porque nada prueba que esté apagado. Una etiqueta vacía no es un servidor."""
    filas = {'ntp': [], 'syslog': [], 'snmp': []}
    enable = {}
    cerradas = set()
    textos = dict(block.lines)
    for ln, path, v in recorrer_xml(block.lines):
        tag = path[-1]
        if v is CIERRE:
            cerradas.add(tag)
            continue
        if v is None:
            continue
        seccion = path[-2] if len(path) > 1 else ''
        r = block.ref(ln)
        if tag == 'enable' and seccion in ('snmpd', 'syslog', 'ntpd'):
            enable[seccion] = v.strip().lower()
        elif tag == 'timeservers' and v.strip():
            filas['ntp'].append({'value': textos[ln].strip(), 'ref': r})
        elif tag in SYSLOG_XML and v.strip():
            filas['syslog'].append({'value': textos[ln].strip(), 'ref': r})
        elif tag in SNMP_XML:
            filas['snmp'].append({'value': '<%s>' % tag, 'ref': r})
    out = {}
    for que, contenedor in (('ntp', 'system'), ('syslog', 'syslog'), ('snmp', 'snmpd')):
        visto = contenedor in cerradas or 'pfsense' in cerradas
        valor = enable.get('ntpd' if que == 'ntp' else contenedor)
        if que == 'ntp':   # el de hora viene encendido: pfSense solo escribe la marca cuando se apaga
            encendido = False if valor == 'disabled' else True if visto else None
        else:
            encendido = True if valor is not None else False if visto else None
        out[que] = {'filas': [] if encendido is False else filas[que], 'visto': visto, 'encendido': encendido}
    return out
