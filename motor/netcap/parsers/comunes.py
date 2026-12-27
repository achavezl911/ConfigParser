# -*- coding: utf-8 -*-
"""Auxiliares compartidos por varias familias (reloj, vecinos, líneas de configuración)"""

import collections
import datetime
import re

from ..util import MONTHS, _unique, to_int
from ..ipv4 import is_ipv4, mask_to_len
from ..comandos import exclusiones, resto_tras
from ..modelo import RouteRec, expand_iface, iface_key
from .registro import register


# Respaldos de RANCID: la primera línea declara el tipo de contenido.
RANCID_HEADER_RE = re.compile(r'^!RANCID-CONTENT-TYPE:\s*(\S+)')


# =============================================================================
# PARSERS COMUNES
# =============================================================================

KV_COLON_RE = re.compile(r'^\s*([A-Za-z][A-Za-z0-9 /&()._-]*?)\s*:\s?(.*)$')


def _new_neighbor(protocol, block, lineno, **kw):
    rec = {'protocol': protocol, 'neighbor_id': '', 'neighbor_ip': '', 'local_interface': '',
           'remote_interface': '', 'remote_name': '', 'remote_platform': '', 'state': '', 'uptime': '',
           'remote_as': '', 'prefixes_received': '', 'established': None, 'ref': block.ref(lineno)}
    rec.update(kw)
    return rec


@register(('cisco', 'clish', 'edgeos', 'pfsense'), ['show:2 clock:2 <REST>', 'show:2 date', 'date'])
def parse_show_clock(block, dev, ctx):
    """show clock / show date / date: zona horaria mostrada ('show clock detail': fuente de la hora). La hora es la primera
    línea que tiene su forma: antes puede ir una advertencia ('Warning: No NTP peer/server configured')."""
    for ln, t in block.lines:
        mt = re.match(r'^\s*Time source is (\S+)', t)
        if mt:
            dev.facts['time_source'] = {'value': mt.group(1), 'ref': block.ref(ln)}
            dev.cfg['time_sources'].append({'value': mt.group(1).upper(), 'ref': block.ref(ln)})   # de cada captura
    for ln, t in block.lines:
        s = t.strip().lstrip('*.')
        if not s:
            continue
        if re.match(r'^Warning:.*\bNTP\b', s, re.I):   # el equipo avisa que su hora no viene de NTP
            dev.cfg['clock_warnings'].append({'value': s, 'ref': block.ref(ln)})
        m = re.match(r'^\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\s+([A-Za-z][A-Za-z0-9+-]{1,9})\s', s)
        if not m:
            m = re.match(r'^[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2}\s+([A-Za-z][A-Za-z0-9+-]{1,9})\s+\d{4}',
                         s)
        if m:
            dev.cfg['timezone_clock'].append({'value': m.group(1), 'ref': block.ref(ln)})
            ci = parse_device_clock(t.strip())
            if ci:
                ci['ref'] = block.ref(ln)
                dev.facts.setdefault('clock_info', ci)
                if not ci['unsynced']:   # 1.8.0 (M2): cuándo se hizo cada captura (copias)
                    dev.cfg['clock_seen'].append(dict((k, ci[k]) for k in ('utc', 'local', 'tz', 'ref')))
                if ci['unsynced']:   # 1.8.0 (R-09): las marcas de todas las capturas; clock_info es de una
                    dev.cfg['clock_flags'].append({'flag': ci['flag'], 'ref': ci['ref']})
            return 1
    return 0


def _cmd_vrf(block):
    m = re.search(r'\bvrf\s+(\S+)', block.base_cmd(), re.I)
    return m.group(1) if m and m.group(1).lower() not in ('all', '*') else ''


def _kv_dict(block, sep=r'\s*:\s*'):
    d = collections.OrderedDict()
    for ln, t in block.lines:
        m = re.match(r'^\s*([^:=]+?)' + sep + r'(.*)$', t)
        if m:
            d.setdefault(m.group(1).strip().lower(), (m.group(2).strip(), ln))
    return d


# Un nombre de interfaz al principio de un texto. Dell y Cisco ISE lo escriben con espacio: 'TenGigabitEthernet 1/5'.
IFACE_NAME_RE = re.compile(r'^[A-Za-z][A-Za-z-]* ?\d[\d/.:]*(?=[\s,]|$)')


def nombre_iface(toks):
    """El nombre que sigue a la primera palabra de una línea ya partida ('interface', 'passive-interface'). Letras, espacio
    y número son un solo nombre; en 'Gi0/0.5 point-to-point' o 'Tunnel7 mode ...', lo demás no es parte de él. Vacío si no
    hay nombre: 'interface breakout 1/1/25 map ...' (Dell OS10) es una orden que divide un puerto."""
    if len(toks) < 2 or toks[1].lower() == 'breakout':
        return ''
    junto = ' '.join(toks[1:3])
    m = IFACE_NAME_RE.match(junto)
    return junto if m and m.end() == len(junto) else toks[1]


_ERR_DISABLED_RE = re.compile(r'\berr(?:or)?[-\s]?disab', re.I)


def norm_oper(texto):
    """Un estado en minúsculas; 'err-disabled' en cualquiera de sus formas (errDisabl, errDisable, errDisabled, Error
    disabled, err-disabled), solo o dentro de la línea de estado de 'show interface'."""
    return 'err-disabled' if _ERR_DISABLED_RE.search(texto or '') else (texto or '').strip().lower()


def expand_vlan_list(text, cap=4094):
    """'1-3,5' -> ['1', '2', '3', '5'] (como texto, sin repetir)."""
    out = []
    for part in str(text).split(','):
        part = part.strip()
        m = re.match(r'^(\d+)-(\d+)$', part)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            for v in range(a, min(b, a + cap) + 1):
                out.append(str(v))
        elif part.isdigit():
            out.append(str(int(part)))
    return _unique(out)


def iface_shown(dev, block, ln, name, nameif='', state=''):
    """1.8.0 (R-09): el nameif y el estado ('up', 'down', 'administratively down') que un comando show da a una interfaz,
    con su archivo, para MG-13. En dev.ifaces, al unir archivos, queda solo uno."""
    dev.cfg['iface_shown'].append({'iface': iface_key(name), 'name': expand_iface(name), 'nameif': nameif, 'state': state,
                                   'file': block.file, 'start': block.line_start, 'ref': block.ref(ln)})


_PORT_DOWN_RE = re.compile(r'^(?:down|administratively|notconnec|disabled|err-?disab|sfpabsen|xcvrabsen|xcvrinval|faulty|inactive|'
                           r'suspended|suspnd|linkflap|nooperme)', re.I)


def port_state(word):
    """'up', 'down' o '' (no se sabe; así 'monitoring', el destino de una sesión SPAN) del estado que da un comando show."""
    if word.lower() in ('up', 'connected'):
        return 'up'
    return 'down' if _PORT_DOWN_RE.match(word) else ''


def anotar_oper(rec, oper, ref_, apagado=False, cita=False):
    """Anota el estado que da otra salida de la misma sesión. Vale el último, pero 'down' y 'notconnect' no contradicen un
    err-disabled: lo cuentan con menos detalle (Dell solo escribe 'Down'). Sí lo contradicen un puerto arriba y uno
    apagado. status_ref, la evidencia de ST-03, es la línea del estado si el lector la cita o si cuenta un err-disabled."""
    if rec['oper'] == 'err-disabled' and oper != 'err-disabled' and not apagado and port_state(oper) != 'up':
        return
    if cita or 'err-disabled' in (rec['oper'], oper):
        rec['status_ref'] = ref_
    rec['oper'] = oper


_INTERRUPTED_RE = re.compile(r'\^[CZ]|%\s*Interrupted', re.I)


def interrupted(block):
    """1.8.0 (R-11): True si alguien cortó la salida con Ctrl-C."""
    return any(_INTERRUPTED_RE.search(t) for _ln, t in block.lines)


def ports_shown(dev, block, rows, spec, clean, last):
    """1.8.0 (R-11): los puertos de una salida de interfaces, con su archivo, para L2-02. rows: [(línea, nombre, estado)].
    whole: la salida los lista todos, así que uno que falta no existe: el comando es spec sin argumentos ni filtro, se
    entendieron todas las líneas (clean) y no se cortó, tampoco en el paginador (last: la última línea entendida)."""
    if not rows:
        return
    whole = clean and not block.sin_final() and not interrupted(block) and last >= block.paged and exclusiones(block.cmd) in (None, []) and \
        resto_tras(block.base_cmd().split(), spec) == []
    dev.cfg['ports_shown'].append({'ports': dict((iface_key(name), (name, state, block.ref(ln))) for ln, name, state in rows),
                                   'whole': whole, 'file': block.file, 'start': block.line_start, 'ref': block.ref()})


def route_table_shown(dev, block, table, nets, whole):
    """1.8.0 (R-09): los rangos de direcciones que cubre una tabla de ruteo capturada, con su archivo, para MG-13. No sale
    de dev.routes porque al unir archivos pierde las rutas repetidas. whole: la tabla está entera y se leyó completa;
    si no, solo sirve para decir que una ruta está."""
    covered = []
    for a, b in sorted((int(n.network_address), int(n.broadcast_address)) for n in nets if n is not None):
        if covered and a <= covered[-1][1] + 1:
            covered[-1] = (covered[-1][0], max(b, covered[-1][1]))
        else:
            covered.append((a, b))
    if covered:   # sin rutas (switch de capa 2) no dice nada
        dev.cfg['route_tables'].append({'table': table, 'covered': tuple(covered), 'whole': whole, 'file': block.file,
                                        'start': block.line_start, 'ref': block.ref()})


def _config_route(dev, ifname, net, mask, nh, ad, ref_, table):
    plen = mask_to_len(mask) if '.' in str(mask) else to_int(mask)
    dev.routes.append(RouteRec(table=table, code='S', protocol='static', prefix=net,
                               prefix_len=plen if plen is not None else '', next_hop=nh, interface=ifname, ad=ad,
                               metric='', age='', selected='', ecmp_index='', ref=ref_, data_source='config',
                               artifact=''))


_PREFIX_RE = re.compile(r'^(\d+\.\d+\.\d+\.\d+)/(\d|[12]\d|3[0-2])$')
_ROUTE_WORDS = ('permanent', 'global', 'dhcp', 'multicast')


def _ios_config_route(dev, toks, ref_, table='static_config'):
    """ip route [vrf X] RED MÁSCARA [interfaz] [next-hop] [AD] [name/tag/track/permanent] (IOS, Dell OS9, ISE).
    ip route [vrf X] RED/LARGO [interfaz] [next-hop] [name N] [tag T] [AD] (NX-OS, Dell): ahí la distancia puede ir al final.
    table: la VRF de la sección 'vrf context' que contiene la línea."""
    i = 2
    if len(toks) > i + 1 and toks[i] == 'vrf':
        table = toks[i + 1]
        i += 2
    pref = _PREFIX_RE.match(toks[i]) if len(toks) > i else None
    if pref and is_ipv4(pref.group(1)):
        net, mask = pref.groups()
        rest = toks[i + 1:]
    elif len(toks) > i + 1 and is_ipv4(toks[i]) and is_ipv4(toks[i + 1]):
        pref = None
        net, mask = toks[i], toks[i + 1]
        rest = toks[i + 2:]
    else:
        return
    if not rest:
        return
    iface = nh = ad = ''
    skip = False
    for j, tok in enumerate(rest):
        junto = nombre_iface(['', tok] + [x for x in rest[j + 1:j + 2] if not is_ipv4(x)])   # Dell, ISE: 'Null 0'
        if skip:
            skip = False
        elif tok in ('name', 'tag', 'track'):
            if not pref:
                break   # con máscara, la distancia va antes: lo que sigue es libre
            skip = True
        elif tok in _ROUTE_WORDS:
            break
        elif tok in ('gateway', 'interface'):   # palabras de ISE y de Dell OS10, no nombres
            continue
        elif not nh and is_ipv4(tok[:-3] if tok.endswith('/32') else tok):
            nh = tok[:-3] if tok.endswith('/32') else tok
        elif tok.isdigit() and not ad and (nh or iface):
            ad = tok
        elif not iface and not nh:
            iface, skip = junto, junto != tok
    _config_route(dev, iface, net, mask, nh, ad or '1', ref_, table)


def _rancid_vlan_line(dev, s, ref_):
    """Encabezado '!VLAN:' de RANCID (salida de show vlan): VLAN, nombre, estado y puertos."""
    body = s[len('!VLAN:'):]
    st = dev.cfg.setdefault('_rancid_vlan_state', [False])
    if re.match(r'^\s*VLAN\s+(?:Type|Name)\b', body) or re.match(r'^\s*(?:Remote SPAN|Primary\s+Secondary)', body):
        st[0] = body.strip().startswith('VLAN Name') or ' Name ' in body[:40]
        return
    if re.match(r'^\s*-{3,}', body) or not body.strip():
        return
    # El nombre puede llevar espacios (D-74): el estado es el último de la línea, detrás solo hay puertos
    m = re.match(r'^\s*(\d+)\s+(\S(?:.*\S)?)\s+(active|suspended|act/\S+|sus/\S+)(?:\s+(.*))?$', body)
    if m and st[0]:
        dev.cfg['vlans_rancid'].append({'vlan': m.group(1), 'name': m.group(2), 'status': m.group(3),
                                        'ports': (m.group(4) or '').strip(), 'ref': ref_})
        return
    m = re.match(r'^\s{20,}(\S.*)$', body)
    if m and st[0] and dev.cfg['vlans_rancid']:
        last = dev.cfg['vlans_rancid'][-1]
        last['ports'] = (last['ports'] + ', ' if last['ports'] else '') + m.group(1).strip().rstrip(',')
        return
    if st[0] and re.match(r'^\s*\d{1,4}\s', body):
        dev.flags.add('vlans_parcial')   # una VLAN que no se entendió: que falte no dice que no exista, y las demás siguen
        return
    st[0] = False


# =============================================================================
# v1.2.0: FUNCIONALIDAD NUEVA (sección 6): diff, comandos faltantes, grafo OSPF, reloj y ciclo de vida
# =============================================================================

TZ_OFFSETS = {'UTC': 0, 'GMT': 0, 'Z': 0, 'EST': -5, 'EDT': -4, 'CST': -6, 'CDT': -5, 'MST': -7, 'MDT': -6,
              'PST': -8, 'PDT': -7, 'CET': 1, 'CEST': 2, 'WET': 0, 'WEST': 1, 'EET': 2, 'EEST': 3}
_CLOCK_RES = [
    re.compile(r'^(?P<flag>[*.]?)(?P<h>\d{1,2}):(?P<m>\d{2}):(?P<s>\d{2})(?:\.\d+)?\s+(?P<tz>[A-Za-z][A-Za-z0-9+-]{0,9})'
               r'\s+[A-Za-z]{3}\s+(?P<mon>[A-Za-z]{3})\s+(?P<d>\d{1,2})\s+(?P<y>\d{4})'),
    re.compile(r'^[A-Za-z]{3}\s+(?P<mon>[A-Za-z]{3})\s+(?P<d>\d{1,2})\s+(?P<h>\d{1,2}):(?P<m>\d{2}):(?P<s>\d{2})\s+'
               r'(?P<tz>[A-Za-z][A-Za-z0-9+-]{0,9})\s+(?P<y>\d{4})'),
]


def parse_device_clock(text):
    """'*10:20:30.123 UTC Mon Mar 2 2026' o 'Mon Mar  2 10:20:30 UTC 2026' -> dict o None."""
    s = text.strip()
    for rx in _CLOCK_RES:
        m = rx.match(s)
        if not m:
            continue
        mon = MONTHS.get(m.group('mon').lower()[:3])
        if not mon:
            return None
        try:
            local = datetime.datetime(int(m.group('y')), mon, int(m.group('d')), int(m.group('h')), int(m.group('m')),
                                      int(m.group('s')))
        except ValueError:
            return None
        tz = m.group('tz').upper()
        off = TZ_OFFSETS.get(tz)
        utc = local - datetime.timedelta(hours=off) if off is not None else None
        flag = m.groupdict().get('flag') or ''
        if not flag and s[:1] in '*.':
            flag = s[:1]
        # IOS: '*' = hora no autoritativa; '.' = autoritativa pero NTP sin sincronizar
        return {'raw': s, 'local': local, 'tz': tz, 'utc': utc, 'unsynced': flag in ('*', '.'), 'flag': flag}
    return None
