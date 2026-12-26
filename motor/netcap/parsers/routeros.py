# -*- coding: utf-8 -*-
"""MikroTik RouterOS"""

import re

from ..ipv4 import is_ipv4, make_net
from ..modelo import RouteRec
from .registro import register
from .comunes import _new_neighbor
from .cisco import ospf_established


# =============================================================================
# PARSERS MikroTik RouterOS (prioridad 1)
# =============================================================================

def _ros_kv(block):
    """Salida 'clave: valor' de los print de /system."""
    d = {}
    for ln, t in block.lines:
        m = re.match(r'^\s*([\w-]+):\s?(.*)$', t)
        if m:
            d.setdefault(m.group(1).lower(), (m.group(2).strip(), ln))
    return d


def _ros_records(block):
    """Registros 'N flags clave=valor ...' con continuación en varias líneas."""
    recs = []
    cur = None
    cur_indent = 0
    for ln, t in block.lines:
        if not t.strip():
            continue
        s = t.strip()
        if re.match(r'^(?:Flags|Columns):', s) or s.startswith(';;;') or re.match(r'^#\s', s):
            continue
        indent = len(t) - len(t.lstrip())
        m = re.match(r'^\s*(\d+)\s+(?:([A-Z*]{1,4}(?:\s[A-Z*]{1,4})*)\s+)?(.*)$', t)
        if m and (cur is None or indent <= cur_indent):
            cur = {'_ln': ln, '_flags': (m.group(2) or '').replace(' ', ''), '_text': m.group(3)}
            cur_indent = indent
            recs.append(cur)
        elif cur is not None:
            cur['_text'] += ' ' + s
    for rec in recs:
        prefix = ''
        for k, v in re.findall(r'(?<![^\s])(\.?[\w-]+(?:\.[\w-]+)*)=("(?:[^"\\]|\\.)*"|\S*)', rec['_text']):
            if k.startswith('.'):
                k = prefix + k   # RouterOS 7: '.as' hereda el prefijo de 'remote.address'
            elif '.' in k:
                prefix = k.split('.', 1)[0]
            rec.setdefault(k, v.strip('"'))
    return recs


def _ros_rows(block):
    """Registros de un 'print' de RouterOS en tabla (claves de columna en minúsculas) o en clave=valor."""
    table = _ros_table(block)
    if table is None:
        return _ros_records(block)
    out = []
    for r in table:
        rec = {'_ln': r['_ln'], '_flags': r['_flags']}
        for k, v in r.items():
            if not k.startswith('_'):
                rec[k.lower()] = v
        out.append(rec)
    return out


_ROS_HEADER_RE = re.compile(r'^\s*#\s+[A-Z][A-Z0-9-]*(?:\s+[A-Z][A-Z0-9-]*)*\s*$')


def _ros_table(block):
    """Tabla de un 'print' de RouterOS 6 y 7, leída por las columnas del encabezado.

    Las banderas van entre el número de fila y la primera columna (separadas o juntas: 'A S', 'ADC', 'As'; RouterOS 7
    omite el número en las filas dinámicas). Una fila con comentario (';;;') lleva sus datos en la línea siguiente.
    Una línea sin número ni banderas y sin valor en la primera columna continúa la fila anterior (ECMP).
    Devuelve [{'_ln', '_flags', '_comment', COLUMNA: valor, '_extra': {COLUMNA: [valores]}}] o None sin encabezado.
    """
    hdr = None
    recs = []
    pending = None
    for ln, t in block.lines:
        if not t.strip():
            continue
        tt = t.expandtabs()
        s = tt.strip()
        if hdr is None:
            if _ROS_HEADER_RE.match(tt):
                hdr = [(mm.start(), mm.group(0)) for mm in re.finditer(r'[A-Z][A-Z0-9-]*', tt)]
            continue
        if re.match(r'^(?:Flags|Columns):', s) or _ROS_HEADER_RE.match(tt):
            continue
        first = hdr[0][0]
        if ';;;' in tt:
            idx = tt.index(';;;')
            mh = re.match(r'^\s*(\d+)?\s*([A-Za-z*+ ]*?)\s*$', tt[:idx])
            if mh:
                pending = (ln, (mh.group(2) or '').replace(' ', ''), tt[idx + 3:].strip(), mh.group(1))
            continue
        head, body = tt[:first], tt[first:]
        mh = re.match(r'^\s*(\d+)?\s*([A-Za-z*+ ]*?)\s*$', head)
        if not mh:
            continue
        num, flags = mh.group(1), (mh.group(2) or '').replace(' ', '')
        vals = {}
        for mm in re.finditer(r'\S+', body):
            pos = mm.start() + first
            ci = 0
            for i, (cpos, _name) in enumerate(hdr):
                if cpos <= pos + 1:
                    ci = i
            name = hdr[ci][1]
            vals[name] = (vals[name] + ' ' + mm.group(0)) if name in vals else mm.group(0)
        if not vals:
            continue
        if num is None and not flags and pending is None and hdr[0][1] not in vals and recs:
            ex = recs[-1]['_extra']
            for k, v in vals.items():
                ex.setdefault(k, []).append(v)
            continue
        rec = {'_ln': ln, '_flags': flags, '_comment': '', '_extra': {}, '_num': num}
        if pending is not None:
            rec['_flags'], rec['_comment'] = pending[1] or flags, pending[2]   # evidencia: la línea de los datos
            rec['_num'] = pending[3]
            pending = None
        rec.update(vals)
        recs.append(rec)
    return recs if hdr is not None else None


def _ros_export_lines(block):
    """(línea, sección, comando) de un export de RouterOS, con las líneas continuadas ('\\') unidas."""
    section = ''
    out = []
    buf = None
    for ln, t in block.lines:
        s = t.strip()
        if buf is not None:
            buf = (buf[0], buf[1] + s)
            if not s.endswith('\\'):
                out.append((buf[0], section, buf[1]))
                buf = None
            else:
                buf = (buf[0], buf[1][:-1])
            continue
        if not s or s.startswith('#'):
            continue
        if s.startswith('/'):
            section = s.lower()
            continue
        if s.endswith('\\'):
            buf = (ln, s[:-1])
            continue
        out.append((ln, section, s))
    return out


@register(('routeros',), 'export <REST>')
def parse_ros_export(block, dev, ctx):
    """/export (RouterOS): identidad, direcciones, rutas estáticas y VLAN. Desde la 1.2.5 va a configs_sanitized
    (redactado; los cuerpos de scripts se redactan enteros), sin alimentar las verificaciones de configuración."""
    n = 0
    ctx.platform('routeros')
    for ln, section, s in _ros_export_lines(block):
        kv = dict((k, v.strip('"')) for k, v in re.findall(r'([\w.-]+)=("(?:[^"\\]|\\.)*"|\S*)', s))
        r = block.ref(ln)
        if section == '/system identity' and kv.get('name'):
            ctx.set_hostname(kv['name'], 'config')
            n += 1
        elif section == '/ip address' and s.startswith('add') and kv.get('address') and kv.get('interface'):
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)/(\d+)$', kv['address'])
            if m:
                rec = dev.iface(kv['interface'])
                rec['refs'].append(r)
                if not rec['ipv4']:
                    rec['ipv4'], rec['prefix_len'] = m.group(1), int(m.group(2))
                else:
                    rec['secondary'].append(kv['address'])
                if kv.get('disabled') == 'yes':
                    rec['admin'] = 'disabled'
                n += 1
        elif section == '/ip route' and s.startswith('add'):
            net = make_net(kv.get('dst-address', '0.0.0.0/0'))
            if net is not None:
                for i, gw in enumerate([g for g in kv.get('gateway', '').split(',') if g] or ['']):
                    dev.routes.append(RouteRec(table=kv.get('routing-table') or kv.get('routing-mark') or
                                               'static_config', code='S', protocol='static',
                                               prefix=str(net.network_address), prefix_len=net.prefixlen,
                                               next_hop=gw if is_ipv4(gw) else '', interface='' if is_ipv4(gw) else gw,
                                               ad=kv.get('distance', '1'), metric='', age='', selected='',
                                               ecmp_index=i, ref=r, data_source='config', artifact=''))
                n += 1
        elif section == '/interface vlan' and s.startswith('add') and kv.get('vlan-id') and kv.get('name'):
            dev.vlans.append({'vlan': kv['vlan-id'], 'name': kv['name'], 'status': 'disabled' if
                              kv.get('disabled') == 'yes' else 'active', 'ports': [kv.get('interface', '')], 'ref': r})
            dev.iface(kv['name'])['vlan'] = kv['vlan-id']
            n += 1
        elif section.startswith(('/interface ethernet', '/interface bridge', '/interface wireguard')) and \
                s.startswith('add') and kv.get('name'):
            dev.iface(kv['name'])['refs'].append(r)
    base = ' '.join(block.cmd.split()).lower()
    full = bool(re.match(r'^/?export(?:\s+(?:verbose|compact|terse|hide-sensitive|show-sensitive))*$', base)) and \
        not block.has_filter() and not block.truncated and not block.no_end
    dev.export_config_blocks.append({'file': block.file, 'start': block.line_start, 'end': block.line_end,
                                     'cmd': block.cmd, 'omitted': list(block.omitted), 'family': 'routeros',
                                     'lines': list(block.lines), 'complete': full, 'closed': False})
    return n


@register(('routeros',), 'system identity print')
def parse_ros_identity(block, dev, ctx):
    d = _ros_kv(block)
    if 'name' in d:
        ctx.set_hostname(d['name'][0], '/system identity')
        dev.set_fact('config_hostname', d['name'][0])
        ctx.platform('routeros')
        return 1
    return 0


@register(('routeros',), 'system resource print')
def parse_ros_resource(block, dev, ctx):
    d = _ros_kv(block)
    if 'version' in d:
        dev.set_fact('sw_version', re.sub(r'\s*\(.*\)\s*$', '', d['version'][0]))
    if 'board-name' in d:
        dev.set_fact('model', d['board-name'][0])
        ctx.platform('routeros')
    if 'uptime' in d:
        dev.set_fact('uptime', d['uptime'][0])
    if d.get('platform', ('',))[0] == 'MikroTik':
        ctx.platform('routeros')
    return len(d)


@register(('routeros',), 'system routerboard print')
def parse_ros_routerboard(block, dev, ctx):
    d = _ros_kv(block)
    if 'model' in d:
        dev.set_fact('model', d['model'][0])
    if 'serial-number' in d:
        dev.set_fact('serial', d['serial-number'][0])
    if 'current-firmware' in d:
        dev.set_fact('firmware', d['current-firmware'][0])
    return len(d)


@register(('routeros',), 'system clock print')
def parse_ros_clock(block, dev, ctx):
    d = _ros_kv(block)
    if 'time-zone-name' in d:
        dev.cfg['timezone'].append({'value': d['time-zone-name'][0], 'ref': block.ref(d['time-zone-name'][1])})
        return 1
    return 0


@register(('routeros',), 'ip address print <REST>')
def parse_ros_ip_address(block, dev, ctx):
    """/ip address print [detail]: banderas X (deshabilitada), I (inválida), D (dinámica)."""
    n = 0
    items = []
    table = _ros_table(block)
    if table is not None:
        for r in table:
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)/(\d+)$', r.get('ADDRESS', ''))
            if m and r.get('INTERFACE'):
                items.append((r['_ln'], r['_flags'], m.group(1), int(m.group(2)), r['INTERFACE'].split()[0]))
    else:
        for r in _ros_records(block):   # print detail: address=... interface=...
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)/(\d+)$', r.get('address', ''))
            if m and r.get('interface'):
                items.append((r['_ln'], r['_flags'], m.group(1), int(m.group(2)), r['interface']))
    for ln, flags, ip, plen, iface in items:
        rec = dev.iface(iface)
        rec['refs'].append(block.ref(ln))
        entry = {'ip': ip, 'len': plen, 'iface': iface, 'disabled': 'X' in flags, 'invalid': 'I' in flags,
                 'dynamic': 'D' in flags, 'ref': block.ref(ln)}
        dev.cfg['ros_addresses'].append(entry)
        if not rec['ipv4']:
            rec['ipv4'], rec['prefix_len'] = ip, plen
        else:
            rec['secondary'].append('%s/%s' % (ip, plen))
        if 'X' in flags:
            rec['admin'] = 'disabled'
        elif 'I' in flags:
            rec['oper'] = 'invalid'
        n += 1
    return n


@register(('routeros',), 'ip route print <REST>')
def parse_ros_routes(block, dev, ctx):
    """/ip route print [detail] (RouterOS 6 y 7): banderas A (activa), o/S/s/C/c/b/r, distancia, ECMP."""
    items = []
    table = _ros_table(block)
    if table is not None:
        for r in table:
            dst = r.get('DST-ADDRESS', '')
            if not re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', dst):
                continue
            gws = (r.get('GATEWAY', '').split() + [g for x in r['_extra'].get('GATEWAY', []) for g in x.split()])
            items.append((r['_ln'], r['_flags'], dst, gws or [''], r.get('DISTANCE', '').split()[0]
                          if r.get('DISTANCE') else '', r.get('ROUTING-TABLE', '') or r.get('ROUTING-MARK', '')))
    else:
        for r in _ros_records(block):   # print detail: dst-address=... gateway=a,b distance=...
            dst = r.get('dst-address', '')
            if re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', dst):
                items.append((r['_ln'], r['_flags'], dst, [g for g in r.get('gateway', '').split(',') if g] or [''],
                              r.get('distance', ''), r.get('routing-table', '') or r.get('routing-mark', '')))
    n = 0
    for ln, flags, dst, gws, dist, rtable in items:
        proto = 'ospf' if 'o' in flags else 'static' if ('S' in flags or 's' in flags) else \
            'connected' if ('C' in flags or 'c' in flags) else 'bgp' if 'b' in flags else \
            'rip' if 'r' in flags else ''
        net = make_net(dst)
        for i, gw in enumerate(gws):
            iface = ''
            if '%' in gw:
                gw, iface = gw.split('%', 1)   # RouterOS 7: 'ip%interfaz'
            dev.routes.append(RouteRec(**{'table': rtable if rtable and rtable != 'main' else 'global', 'code': flags,
                                          'protocol': proto, 'prefix': str(net.network_address),
                                          'prefix_len': net.prefixlen, 'next_hop': gw if is_ipv4(gw) else '',
                                          'interface': iface or ('' if is_ipv4(gw) else gw), 'ad': dist, 'metric': '',
                                          'age': '', 'selected': 'A' in flags, 'ecmp_index': i,
                                          'ref': block.ref(ln)}))
            n += 1
    return n


@register(('routeros',), 'routing ospf instance print <REST>')
def parse_ros_ospf_instance(block, dev, ctx):
    n = 0
    for rec in _ros_records(block):
        if rec.get('router-id'):
            dev.cfg['ospf_router_id'].append({'value': rec['router-id'], 'ref': block.ref(rec['_ln'])})
            n += 1
    return n


@register(('routeros',), 'routing ospf neighbor print <REST>')
def parse_ros_ospf_neighbors(block, dev, ctx):
    n = 0
    for rec in _ros_records(block):
        if not rec.get('router-id') and not rec.get('address'):
            continue
        dev.neighbors.append(_new_neighbor('ospf', block, rec['_ln'], neighbor_id=rec.get('router-id', ''),
                                           neighbor_ip=rec.get('address', ''), local_interface=rec.get('interface', ''),
                                           state=rec.get('state', ''), uptime=rec.get('adjacency', ''),
                                           established=ospf_established(rec.get('state', ''))))
        n += 1
    return n


@register(('routeros',), 'snmp community print <REST>')
def parse_ros_snmp_community(block, dev, ctx):
    """/snmp community print [detail]: comunidad (redactada) y modelo de seguridad."""
    n = 0
    for rec in _ros_records(block):
        sec = rec.get('security', '')
        if not sec:
            m = re.search(r'\b(none|authorized|private)\b', rec['_text'])
            sec = m.group(1) if m else ''
        r = block.ref(rec['_ln'])
        if sec in ('none', ''):
            dev.cfg['snmp_v12'].append({'value': 'SNMP community (security=%s)' % (sec or '?'), 'ref': r})
        else:
            dev.cfg['snmp_v3'].append({'value': 'SNMP community (security=%s)' % sec, 'ref': r})
        n += 1
    dev.flags.add('snmp_evidence')
    return n
