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
    """show clock / show date / date: zona horaria mostrada ('show clock detail': fuente de la hora)."""
    for ln, t in block.lines:
        mt = re.match(r'^\s*Time source is (\S+)', t)
        if mt:
            dev.facts['time_source'] = {'value': mt.group(1), 'ref': block.ref(ln)}
            dev.cfg['time_sources'].append({'value': mt.group(1).upper(), 'ref': block.ref(ln)})   # de cada captura
    for ln, t in block.lines:
        s = t.strip().lstrip('*.')
        if not s:
            continue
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
                if ci['unsynced']:   # 1.8.0 (R-09): las marcas de todas las capturas; clock_info es de una
                    dev.cfg['clock_flags'].append({'flag': ci['flag'], 'ref': ci['ref']})
            return 1
        return 0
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


def _ios_config_route(dev, toks, ref_):
    """ip route [vrf X] RED MÁSCARA [interfaz] [next-hop] [AD] [name/tag/track/permanent]."""
    i = 2
    table = 'static_config'
    if len(toks) > i + 1 and toks[i] == 'vrf':
        table = toks[i + 1]
        i += 2
    if len(toks) < i + 3 or not is_ipv4(toks[i]) or not is_ipv4(toks[i + 1]):
        return
    net, mask = toks[i], toks[i + 1]
    iface = nh = ad = ''
    for tok in toks[i + 2:]:
        if tok in ('name', 'tag', 'track', 'permanent', 'global', 'dhcp', 'multicast'):
            break
        if is_ipv4(tok) and not nh:
            nh = tok
        elif tok.isdigit() and not ad and (nh or iface):
            ad = tok
        elif not iface and not nh:
            iface = tok
    _config_route(dev, iface, net, mask, nh, ad or '1', ref_, table)


def _config_nat(dev, s, toks, ref_, objname):
    """NAT del ASA en la configuración: manual (antes/después de la automática) o de objeto."""
    pair = toks[1].strip('()').split(',')
    real_if, mapped_if = (pair + ['', ''])[:2]
    e = {'real_if': real_if, 'mapped_if': mapped_if, 'value': s, 'ref': ref_, 'type': '', 'original': '',
         'translated': '', 'dst_original': '', 'dst_translated': '', 'service': ''}
    if objname is not None:
        e['section'] = 'auto'
        if len(toks) > 2:
            e['type'] = toks[2]
        e['original'] = objname
        if len(toks) > 3:
            e['translated'] = toks[3]
        if 'service' in toks:
            e['service'] = ' '.join(toks[toks.index('service') + 1:])
    else:
        e['section'] = 'manual-after-auto' if 'after-auto' in toks else 'manual'
        if 'source' in toks:
            j = toks.index('source')
            e['type'] = toks[j + 1] if len(toks) > j + 1 else ''
            e['original'] = toks[j + 2] if len(toks) > j + 2 else ''
            e['translated'] = toks[j + 3] if len(toks) > j + 3 and toks[j + 3] not in ('destination', 'service') \
                else ''
        if 'destination' in toks:
            j = toks.index('destination')
            e['dst_original'] = toks[j + 2] if len(toks) > j + 2 else ''
            e['dst_translated'] = toks[j + 3] if len(toks) > j + 3 else ''
        if 'service' in toks:
            e['service'] = ' '.join(toks[toks.index('service') + 1:])
    dev.cfg['nat_config'].append(e)


def _rancid_vlan_line(dev, s, ref_):
    """Encabezado '!VLAN:' de RANCID (salida de show vlan): VLAN, nombre, estado y puertos."""
    body = s[len('!VLAN:'):]
    st = dev.cfg.setdefault('_rancid_vlan_state', [False])
    if re.match(r'^\s*VLAN\s+(?:Type|Name)\b', body) or re.match(r'^\s*(?:Remote SPAN|Primary\s+Secondary)', body):
        st[0] = body.strip().startswith('VLAN Name') or ' Name ' in body[:40]
        return
    if re.match(r'^\s*-{3,}', body) or not body.strip():
        return
    m = re.match(r'^\s*(\d+)\s+(\S+)\s+(active|suspended|act/\S+|sus/\S+)\s*(.*)$', body)
    if m and st[0]:
        dev.cfg['vlans_rancid'].append({'vlan': m.group(1), 'name': m.group(2), 'status': m.group(3),
                                        'ports': m.group(4).strip(), 'ref': ref_})
        return
    m = re.match(r'^\s{20,}(\S.*)$', body)
    if m and st[0] and dev.cfg['vlans_rancid']:
        last = dev.cfg['vlans_rancid'][-1]
        last['ports'] = (last['ports'] + ', ' if last['ports'] else '') + m.group(1).strip().rstrip(',')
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
