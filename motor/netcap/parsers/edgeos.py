# -*- coding: utf-8 -*-
"""Ubiquiti EdgeOS / VyOS"""

import collections
import re

from ..util import norm_space
from ..ipv4 import is_ipv4, make_net
from ..fuentes import config_cerrada, visto_edgeos
from ..modelo import RouteRec
from .registro import command_tokens, register
from .comunes import KV_COLON_RE
from .cisco import _parse_route_tail, route_protocol
from .nat_edgeos import es_nat, reglas_nat


# =============================================================================
# PARSERS EdgeOS (prioridad 1)
# =============================================================================

def _split_quoted(s):
    """Divide respetando comillas simples (dentro, una comilla sale como '\\'') o dobles, sin quitar el contenido."""
    return [a.replace("'\\''", "'") or b or c for a, b, c in re.findall(r"'((?:[^']|'\\'')*)'|\"([^\"]*)\"|(\S+)", s)]


@register(('edgeos',), 'show:2 version:2')
def parse_edgeos_version(block, dev, ctx):
    """show version (EdgeOS): versión, modelo, serie y uptime."""
    n = 0
    for ln, t in block.lines:
        m = KV_COLON_RE.match(t)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), m.group(2).strip()
        if k == 'version':
            dev.set_fact('sw_version', v)
            n += 1
        elif k == 'hw model':
            dev.set_fact('model', v)
            if 'EdgeRouter' in v or 'EdgeSwitch' in v:
                ctx.platform('edgeos')
            n += 1
        elif k == 'hw s/n':
            dev.set_fact('serial', v)
            n += 1
        elif k == 'uptime':
            mu = re.search(r'\bup\s+(.+?),\s+\d+\s+users?', v)
            dev.set_fact('uptime', norm_space(mu.group(1)) if mu else v)
    ctx.platform('edgeos')
    return n


@register(('edgeos',), 'show:2 interfaces:2')
def parse_edgeos_interfaces(block, dev, ctx):
    """show interfaces (EdgeOS): una línea sin nombre agrega otra dirección a la interfaz anterior."""
    started = False
    last = None
    n = 0
    for ln, t in block.lines:
        if re.match(r'^-{5,}', t.strip()):
            started = True
            continue
        if not started or not t.strip():
            continue
        if t[0].isspace():
            extra = t.strip().split()[0]
            if last is not None and extra != '-':
                if extra not in last['secondary']:
                    last['secondary'].append(extra)
            continue
        parts = t.split()
        name = parts[0]
        ip = parts[1] if len(parts) > 1 else ''
        k = next((i for i, x in enumerate(parts[2:], 2) if re.match(r'^[uDA]/[uD]$', x)), None)
        sl = parts[k] if k is not None else (parts[2] if len(parts) > 2 else '')
        desc = ' '.join(parts[k + 1:]) if k is not None else ''
        if not re.match(r'^[A-Za-z][\w.@:-]*$', name) or not re.match(r'^[uDA]/[uD]$', sl):
            last = None   # basura o línea que no es de la tabla (banner, aviso): no es una interfaz
            continue
        rec = dev.iface(name)
        rec['refs'].append(block.ref(ln))
        if desc and not rec['description']:
            rec['description'] = desc
        if ip and ip != '-':
            addr = ip.split('/')[0]
            if is_ipv4(addr) and '/' in ip and not rec['ipv4']:
                rec['ipv4'] = addr
                rec['prefix_len'] = int(ip.split('/')[1])
            elif ip not in rec['secondary']:
                rec['secondary'].append(ip)
        if '/' in sl:
            st, lk = sl.split('/', 1)
            rec['admin'] = 'down' if st.upper() == 'A' else 'up'
            rec['oper'] = 'up' if lk.lower() == 'u' else 'down'
        last = rec
        n += 1
    return n


EDGE_ROUTE_RE = re.compile(r'^(?P<code>[A-Za-z][A-Za-z0-9]*(?:\s[A-Z][A-Z0-9])?)\s*(?P<flags>[*>pqrbto=]{0,4})\s*'
                           r'(?P<prefix>\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s*(?P<rest>.*)$')


@register(('edgeos',), ['show:2 ip:2 route:1', 'show:2 ip:2 route:1 static|connected|ospf|bgp'])
def parse_edgeos_routes(block, dev, ctx):
    """show ip route (EdgeOS): '>' marca la ruta seleccionada."""
    n = 0
    last = None
    for ln, t in block.lines:
        if not t.strip() or t.startswith(('Codes:', 'IP Route Table')) or re.match(r'^\s+\S+ - ', t):
            continue
        m = EDGE_ROUTE_RE.match(t)
        if m:
            ad, metric, nh, age, iface = _parse_route_tail(m.group('rest'))
            code = m.group('code')
            rec = RouteRec(**{'table': 'global', 'code': code, 'protocol': route_protocol(code), 'prefix': '', 'prefix_len': '',
                   'next_hop': nh, 'interface': iface, 'ad': ad, 'metric': metric, 'age': age,
                   'selected': '>' in m.group('flags'), 'ecmp_index': 0, 'ref': block.ref(ln)})
            net = make_net(m.group('prefix'))
            if net is None:
                continue
            rec['prefix'], rec['prefix_len'] = str(net.network_address), net.prefixlen
            dev.routes.append(rec)
            last = rec
            n += 1
            continue
        if t[:1].isalpha():
            last = None   # línea de ruta no reconocida: sus continuaciones no se cuelgan de la ruta anterior
            continue
        mc = re.match(r'^\s+(?P<flags>[*>]{0,3})\s+(?P<admet>\[\d+/\d+\]\s+)?via\s+(?P<rest>.*)$', t)
        if mc and last is not None:
            ad, metric, nh, age, iface = _parse_route_tail((mc.group('admet') or '') + 'via ' + mc.group('rest'))
            new = last.copy()
            new.update({'next_hop': nh, 'interface': iface, 'age': age or last['age'],
                        'selected': '>' in mc.group('flags'), 'ecmp_index': last['ecmp_index'] + 1,
                        'ref': block.ref(ln)})
            dev.routes.append(new)
            last = new
            n += 1
    return n


_CIERRA_RE = {'"': re.compile(r'(?<!\\)"(?=\s|$)'), "'": re.compile(r"'(?=\s|$)")}


def _palabras_llaves(s):
    """Palabras de una línea en llaves: (texto, iba entre comillas). Con la comilla sin cerrar, todo lo que quede es el valor."""
    out, i = [], 0
    while i < len(s):
        q = s[i]
        if q.isspace():
            i += 1
        elif q in _CIERRA_RE:
            m = _CIERRA_RE[q].search(s, i + 1)
            fin = m.start() if m else len(s)
            texto = s[i + 1:fin]
            if m is None and texto.endswith(q):
                texto = texto[:-1]   # "C:\\": la diagonal es del valor, no protege la comilla
            out.append((texto.replace('\\"', '"') if q == '"' else texto, True))
            i = fin + 1
        else:
            w = s[i:].split(None, 1)[0]
            i += len(w)
            if len(w) > 1 and w.endswith('{') and not s[i:].strip():
                out.append((w[:-1], False))
                w = '{'
            out.append((w, False))
    return out


def _linea_set(palabras):
    """Línea 'set ...' como la escribe el equipo: comillas simples en lo que iba entre comillas, y solo ahí."""
    def escrita(texto, comillas):
        if not comillas:
            return texto
        if "'" in texto and '"' not in texto:
            return '"%s"' % texto
        return "'%s'" % texto.replace("'", "'\\''")
    return 'set ' + ' '.join(escrita(t, c) for t, c in palabras)


def _sin_comentarios(lines):
    """[(número, texto sin sangría, sangría)] de las líneas que no están en blanco ni son un comentario."""
    lines = [(ln, t.strip(), len(t) - len(t.lstrip())) for ln, t in lines]
    out, i = [], 0
    while i < len(lines):
        ln, s, sangria = lines[i]
        i += 1
        while s.startswith('/*'):
            fin = s.find('*/', 2)
            if fin < 0:
                # comentario de varias líneas; si no se ve su cierre antes de otro comentario, solo se salta esta línea
                j = next((j for j in range(i, len(lines)) if lines[j][1].startswith('/*') or lines[j][1].endswith('*/')), None)
                if j is not None and not lines[j][1].startswith('/*'):
                    i = j + 1
                s = ''
            else:
                s = s[fin + 2:].strip()
        if s and not s.startswith(('//', '#')):
            out.append((ln, s, sangria))
    return out


def forma_edgeos(lines):
    """En qué forma viene una configuración: 'llaves' (show configuration), 'set' (show configuration commands) o '' si no trae
    nada de ninguna. Es la única que lo decide: 'set {' es un nodo ('policy route-map X rule 10 set'), no una línea set, y lo que
    dice un comentario no cuenta. Entre las dos, la que tenga más líneas: un texto ajeno no la cambia."""
    textos = [s for _ln, s, _sangria in _sin_comentarios(lines)]
    abren = sum(s.endswith('{') for s in textos)
    puestas = sum(s.startswith('set ') and not s.endswith('{') for s in textos)
    return 'llaves' if abren > puestas else 'set' if puestas else ''


def _convertir(lines):
    """(líneas de llaves_a_set, True si está en orden: cada línea con la sangría de su nivel y todas las llaves cerradas)."""
    out, pila, orden = [], [], True   # pila: [palabras del nodo, número de línea, tiene algo dentro]
    lines = _sin_comentarios(lines)
    # La sangría de un nodo de primer nivel: toda la captura puede traer un margen. Si la perdió, no dice nada
    margen = min([n for _ln, s, n in lines if s == '}' or s.endswith('{')] or [0])
    con_sangria, paso = any(n > margen for _ln, _s, n in lines), 0

    def emite(ln, palabras):
        out.append((ln, _linea_set([p for nodo in pila for p in nodo[0]] + palabras)))
        if pila:
            pila[-1][2] = True

    def cierra():
        palabras, ln, lleno = pila.pop()
        if not lleno:
            emite(ln, palabras)

    for i, (ln, s, sangria) in enumerate(lines):
        sangria -= margen
        palabras, leidas = [], _palabras_llaves(s)
        if len(leidas) > 1 and leidas[-1][0].startswith('<REDACTED') and lines[i + 1:] and lines[i + 1][2] - margen > sangria:
            leidas[-1] = ('{', False)
        if con_sangria:
            if sangria <= 0 and ('{', False) not in leidas and leidas[0] != ('}', False):
                out.append((ln, s))   # un nodo de primer nivel siempre abre: es un texto ajeno, y se deja como llegó
                continue
            nivel = len(pila) - (leidas[0] == ('}', False))
            paso = paso or (sangria // nivel if nivel > 0 else 0)
            orden = orden and sangria == paso * nivel
            while pila and not sangria and leidas[0] != ('}', False):   # el nodo de primer nivel anterior no cerró
                cierra()
        for p in leidas:
            if p == ('{', False):
                if pila:
                    pila[-1][2] = True
                pila.append([palabras, ln, False])
                palabras = []
            elif p == ('}', False):
                if palabras:
                    emite(ln, palabras)
                    palabras = []
                if pila:
                    cierra()
                else:
                    orden = False
            else:
                palabras.append(p)
        if palabras:
            emite(ln, palabras)
    orden = orden and not pila
    while pila:
        cierra()
    return out, orden


def llaves_a_set(lines):
    """'show configuration' de EdgeOS/VyOS (en llaves) -> las líneas de 'show configuration commands', [(número, texto)].

    Cada una lleva el número de la línea original donde está su valor; un nodo vacío, el de la línea que lo abre. Los
    comentarios no salen. Lo que un corte deja abierto y sin nada dentro sale como nodo vacío: se vio. Si el redactor tomó por
    contraseña la llave que abre un nodo ('authentication <REDACTED:password>', con sus líneas debajo), el nodo se abre igual:
    sin eso, todo lo que sigue quedaría en otro sitio. Un texto ajeno metido en medio queda como llegó, sin 'set', igual que
    en la otra forma.
    """
    return _convertir(lines)[0]


_edgeos_braces_to_set = llaves_a_set   # el nombre que importan verificaciones/tuneles.py (P-J) y copias.py (COR-5)


def _ruta_estatica(p, r, rutas):
    """Junta en `rutas` las líneas de cada siguiente salto de una ruta estática: destino, distancia y si está apagado (D-80, D-92).
    'set protocols static route|interface-route RED next-hop|next-hop-interface SALTO [distance N|description X|disable]'."""
    salto = rutas.setdefault(tuple(p[2:6]), {'ref': r, 'distancia': '1', 'apagado': False})
    if p[6:7] == ['disable']:
        salto['apagado'] = True
    elif p[6:7] == ['distance'] and len(p) > 7:
        salto['distancia'] = p[7]


def _rutas_estaticas(rutas):
    """Una ruta por siguiente salto, aunque venga en varias líneas; la que está apagada no es una ruta."""
    out = []
    for (tipo, red, _que, salto), v in rutas.items():
        net = make_net(red)
        if net is not None and not v['apagado']:
            por_interfaz = tipo == 'interface-route'
            out.append(RouteRec(table='static_config', code='S', protocol='static', prefix=str(net.network_address),
                                prefix_len=net.prefixlen, next_hop='' if por_interfaz else salto,
                                interface=salto if por_interfaz else '', ad=v['distancia'], metric='', age='', selected='',
                                ecmp_index='', ref=v['ref'], data_source='config', artifact=''))
    return out


@register(('edgeos',), ['show:2 configuration:2 commands:1 <REST>', 'show:2 configuration:2'])
def parse_edgeos_config(block, dev, ctx):
    """show configuration [commands] (EdgeOS/VyOS): router-id, servicios, ntp, syslog, firewall, interfaces."""
    complete = not block.has_filter() and not block.truncated and not block.no_end and \
        len(command_tokens('edgeos', block.cmd)) <= 3
    lines, forma = list(block.lines), forma_edgeos(block.lines)
    fuente, orden = {}, True
    if forma == 'llaves':
        lines, orden = _convertir(lines)   # las verificaciones solo conocen las líneas 'set' (D-79)
        fuente = {'source_lines': list(block.lines), 'sin_cerrar': not orden}
    if not forma:
        complete = False   # sin ninguna línea de configuración reconocible no se afirma nada por ausencia
    dev.flags.add('config')
    closed = complete and orden and config_cerrada('edgeos', lines)
    if closed:
        dev.flags.add('config_complete')
    dev.config_blocks.append(dict({'file': block.file, 'start': block.line_start, 'end': block.line_end,
                                   'cmd': block.cmd, 'omitted': list(block.omitted), 'family': block.family, 'lines': lines,
                                   'complete': complete, 'closed': closed, 'filtered': block.has_filter(),
                                   'visto': visto_edgeos(lines) if complete else ''}, **fuente))
    ctx.platform('edgeos')
    n = 0
    lineas_nat, rutas = [], collections.OrderedDict()
    for ln, t in lines:
        s = t.strip()
        if not s.startswith('set '):
            continue
        r = block.ref(ln)
        p = _split_quoted(s)[1:]
        n += 1
        if p[:2] == ['system', 'host-name'] and len(p) > 2:
            dev.set_fact('config_hostname', p[2])
            ctx.set_hostname(p[2], 'config')
        elif p[:4] == ['protocols', 'ospf', 'parameters', 'router-id'] and len(p) > 4:
            dev.cfg['ospf_router_id'].append({'value': p[4], 'ref': r})
        elif p[:1] == ['service'] and len(p) > 1 and p[1] != 'nat':
            dev.cfg['edgeos_services'].append({'svc': p[1], 'path': p[2:], 'value': s, 'ref': r})
            if p[1] == 'snmp' and len(p) > 2 and p[2] == 'community':
                dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
        elif p[:2] == ['protocols', 'static'] and len(p) >= 6 and (p[2], p[4]) in (
                ('route', 'next-hop'), ('interface-route', 'next-hop-interface')):
            _ruta_estatica(p, r, rutas)
            if p[2] == 'route':
                dev.cfg['static_routes'].append({'value': s, 'ref': r})
        elif es_nat(p):
            lineas_nat.append((p, r))
        elif p[:3] == ['system', 'ntp', 'server'] and len(p) > 3:
            dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
        elif p[:3] == ['system', 'syslog', 'host'] and len(p) > 3:
            dev.cfg['logging_hosts'].append({'value': s, 'ref': r})
        elif p[:2] == ['system', 'time-zone'] and len(p) > 2:
            dev.cfg['timezone'].append({'value': p[2], 'ref': r})
        elif p[:1] == ['interfaces'] and len(p) > 2:
            name = p[2]
            rest = p[3:]
            if rest[:1] == ['vif'] and len(rest) > 1:
                name = '%s.%s' % (name, rest[1])
                rest = rest[2:]
            if rest[:1] == ['pppoe'] and len(rest) > 1:
                dev.iface(name)['refs'].append(r)   # la que lo lleva también es una interfaz
                name = 'pppoe' + rest[1]
                rest = rest[2:]
            if rest[:1] == ['peer']:
                continue
            rec = dev.iface(name)
            rec['refs'].append(r)
            if rest[:1] == ['address'] and len(rest) > 1:
                ip = rest[1]
                addr = ip.split('/')[0]
                if is_ipv4(addr) and '/' in ip:
                    if not rec['ipv4']:
                        rec['ipv4'], rec['prefix_len'] = addr, int(ip.split('/')[1])
                    elif addr != rec['ipv4'] and ip not in rec['secondary']:
                        rec['secondary'].append(ip)
            elif rest[:1] == ['description'] and len(rest) > 1:
                rec['description'] = rest[1]
            elif rest[:1] == ['disable']:
                rec['admin'] = 'down'
            elif rest[:2] == ['firewall', 'local']:
                dev.cfg['edgeos_fw_local'].append({'value': s, 'ref': r})
        elif p[:1] == ['firewall']:
            dev.cfg['edgeos_firewall'].append({'value': s, 'ref': r})
        elif p[:4] == ['vpn', 'ipsec', 'site-to-site', 'peer'] and len(p) > 4:
            if not any(v['value'] == p[4] for v in dev.cfg['vpn_peers']):
                dev.cfg['vpn_peers'].append({'value': p[4], 'type': 'ipsec', 'ref': r})
        elif p[:3] == ['protocols', 'static', 'route']:
            dev.cfg['static_routes'].append({'value': s, 'ref': r})
    dev.nat.extend(reglas_nat(lineas_nat))
    dev.routes.extend(_rutas_estaticas(rutas))
    return n
