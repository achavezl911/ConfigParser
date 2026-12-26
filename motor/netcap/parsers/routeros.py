# -*- coding: utf-8 -*-
"""MikroTik RouterOS"""

import re

from ..util import _unique
from ..ipv4 import is_ipv4, make_net
from ..modelo import RouteRec, iface_key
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


_ROS_CLAVE = r'\.?[\w-]+(?:\.[\w-]+)*='
_ROS_NUM_RE = re.compile(r'^\s*(\d+)\s+(?:([A-Z*]{1,4}(?:\s[A-Z*]{1,4})*)\s+)?(.*)$')
# 1.8.0 (D-90): banderas en mayúscula o minúscula ('As', 'DAc', 'D v'), con número o sin él, ante 'clave=' o ';;;'
_ROS_BANDERAS_RE = re.compile(r'^\s*(\d+\s+)?([A-Za-z*+]{1,6}(?:\s+[A-Za-z*+]{1,6}){0,3})\s+(?=;;;|' + _ROS_CLAVE + ')')
# 1.8.0 (D-77): 'print terse' no pone comillas; un nombre llega hasta la clave siguiente
_ROS_NOMBRE_RE = re.compile(r'(?<!\S)(name|interface|gateway)=([^"\s=][^="]*?)(?=\s+' + _ROS_CLAVE + r'|\s*$)')


_ROS_ESCAPES = {'_': ' ', 'n': '\n', 'r': '\r', 't': '\t', 'a': '', 'b': '', 'f': '', 'v': ''}


def _ros_escape(m):
    if not m.group(1):
        return _ROS_ESCAPES.get(m.group(2), m.group(2))
    data = bytes(int(x, 16) for x in m.group(1).split('\\')[1:])
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return data.decode('cp1252', 'replace')   # WinBox escribe en la página de códigos de Windows


def _ros_valor(k, v):
    """El valor de 'clave=valor' sin sus comillas. En un nombre, los escapes valen lo que representan: '/export' escribe
    '\\_' por el espacio donde parte la línea, '\\"' por una comilla y '\\C3' por un byte. En lo demás solo '\\_': una clave
    repetida en un comentario tiene que seguir escrita como se registró, para que la depuración la tape."""
    if not v.startswith('"'):
        return v
    v = v[1:-1] if len(v) > 1 and v.endswith('"') else v[1:]
    if k in ('name', 'interface', 'gateway'):
        return re.sub(r'((?:\\[0-9A-F]{2})+)|\\(.)', _ros_escape, v)
    return v.replace('\\_', ' ')


def _ros_records(block):
    """Registros 'N banderas clave=valor ...' con continuación en varias líneas. RouterOS 7 no numera las filas dinámicas:
    empiezan por sus banderas, a la izquierda de las claves; lo que está más a la derecha continúa el registro."""
    recs = []
    cur = None
    cur_indent = 0
    key_col = None
    for ln, t in block.lines:
        if not t.strip():
            continue
        t = t.expandtabs()
        s = t.strip()
        if re.match(r'^(?:Flags|Columns):', s) or s.startswith(';;;') or re.match(r'^#\s', s):
            continue
        indent = len(t) - len(t.lstrip())
        m, mb = _ROS_NUM_RE.match(t), _ROS_BANDERAS_RE.match(t)
        new = None
        if m and (cur is None or indent <= cur_indent):
            new = (m.group(1), mb.group(2), t[mb.end():]) if mb else (m.group(1), m.group(2) or '', m.group(3))
        elif mb and not mb.group(1) and (key_col is None or indent < key_col):
            new = ('', mb.group(2), t[mb.end():])
        if new:
            text = new[2]
            cur = {'_ln': ln, '_num': new[0], '_flags': ''.join(new[1].split()),
                   '_text': '' if text.startswith(';;;') else text}
            if new[0] or len(recs) == 0:
                cur_indent = indent
            if cur['_text']:
                key_col = len(t.rstrip()) - len(text.rstrip())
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
            rec.setdefault(k, _ros_valor(k, v))
        for k, v in _ROS_NOMBRE_RE.findall(rec['_text']):
            if rec.get(k) == v.split()[0] and not is_ipv4(v.split()[0].split(',')[0]):
                rec[k] = v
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


class RowOutsideColumns(ValueError):
    """Una fila no cuadra con el encabezado de su tabla. Con ella la salida queda 'parser_error': se avisa y las
    verificaciones que la usan salen evaluadas en parte."""


def ros_cuadra(block):
    """1.8.0: la llama cada lector de una tabla de RouterOS al terminar, ya guardado lo que sí se pudo leer."""
    lines = getattr(block, 'ros_fuera', None)
    if lines:
        raise RowOutsideColumns('%s: %d' % (block.ref(lines[0]), len(lines)))


def _ros_toca(hdr, a, b):
    """Los títulos sobre los que cae el tramo [a, b): cada valor está alineado con su título, por la izquierda o por la
    derecha, así que siempre cae sobre él."""
    return [i for i, (x, name) in enumerate(hdr) if a < x + len(name) and b > x]


def _ros_trozos(line, first):
    """[[(inicio, fin), ...]] palabras de una fila desde la primera columna, juntas las que separa un solo espacio."""
    out = []
    for m in re.finditer(r'\S+', line):
        if m.end() <= first:
            continue
        if out and m.start() - out[-1][-1][1] == 1:
            out[-1].append(m.span())
        else:
            out.append([m.span()])
    return out


def _ros_izquierdas(hdr, rows):
    """Columnas alineadas a la izquierda: cada valor que está solo empieza donde su título, y no todos terminan donde él."""
    seen = {}
    for chunks in rows:
        for ws in chunks:
            t = _ros_toca(hdr, ws[0][0], ws[-1][1])
            if len(t) == 1:
                x, name = hdr[t[0]]
                seen.setdefault(t[0], []).append((ws[0][0] == x, ws[-1][1] == x + len(name)))
    return set(i for i, v in seen.items() if all(a for a, _b in v) and not all(b for _a, b in v))


def _ros_celdas(line, hdr, chunks, left):
    """({COLUMNA: valor}, True si la fila cuadra). Lo que no se sabe de qué columna es no se da a ninguna. Una fila corrida
    (una tabla pegada que perdió espacios) cuadra si trae un valor por cada título."""
    cells, doubt = {}, set()
    ends = [x + len(name) for x, name in hdr]
    for ws in chunks:
        t = _ros_toca(hdr, ws[0][0], ws[-1][1])
        parts = []   # [columna, inicio, fin]
        if len(t) == 1:
            parts = [[t[0], ws[0][0], ws[-1][1]]]
        elif not t and cells and max(cells) == len(hdr) - 1:
            parts = [[len(hdr) - 1, ws[0][0], ws[-1][1]]]   # tras la última columna no hay otra
        elif t:   # varias columnas con un solo espacio en medio
            loose = []
            for a, b in ws:
                w = _ros_toca(hdr, a, b)
                if len(w) > 1:
                    doubt.update(w)
                    parts = []
                    break
                if not w:
                    loose.append((a, b))
                    continue
                if parts and parts[-1][0] == w[0]:
                    parts[-1][2], loose = b, []
                    continue
                start = a
                if loose and parts and a == hdr[w[0]][0] and w[0] in left:
                    parts[-1][2] = loose[-1][1]     # la columna que sigue empieza en su título: lo suelto es de la anterior
                elif loose and w[0] not in left and (not parts or parts[-1][0] not in left and parts[-1][2] == ends[parts[-1][0]]):
                    start = loose[0][0]             # la anterior termina en su título: lo suelto es de la que sigue
                elif loose:
                    doubt.update([w[0]] + [p[0] for p in parts[-1:]])
                loose = []
                parts.append([w[0], start, b])
            if loose and parts:
                parts[-1][2] = loose[-1][1]
        if not parts:
            doubt.update(t or [None])
        for i, a, b in parts:
            if i in cells and i != len(hdr) - 1:
                doubt.add(i)
            cells[i] = (cells[i] + ' ' if i in cells else '') + line[a:b]
    if doubt and len(chunks) == len(hdr):
        return dict((name, line[ws[0][0]:ws[-1][1]]) for (_x, name), ws in zip(hdr, chunks)), True
    return dict((hdr[i][1], v) for i, v in cells.items() if i not in doubt), not doubt


def _ros_table(block):
    """Tabla de un 'print' de RouterOS 6 y 7, leída por las columnas del encabezado. Las líneas que no cuadran quedan en
    block.ros_fuera (ver ros_cuadra).

    Las banderas van entre el número de fila y la primera columna (separadas o juntas: 'A S', 'ADC', 'As'; RouterOS 7
    omite el número en las filas dinámicas). Una fila con comentario (';;;') lleva sus datos en la línea siguiente.
    Una línea sin número ni banderas y sin valor en la primera columna continúa la fila anterior (ECMP).
    Devuelve [{'_ln', '_flags', '_comment', COLUMNA: valor, '_extra': {COLUMNA: [valores]}}] o None sin encabezado.
    """
    hdr = None
    recs = []
    pending = None
    block.ros_fuera = []
    lines = [(ln, t.expandtabs()) for ln, t in block.lines if t.strip()]
    for i, (ln, tt) in enumerate(lines):
        s = tt.strip()
        if hdr is None:
            if _ROS_HEADER_RE.match(tt):
                hdr = [(mm.start(), mm.group(0)) for mm in re.finditer(r'[A-Z][A-Z0-9-]*', tt)]
                first = hdr[0][0]
                left = _ros_izquierdas(hdr, [_ros_trozos(x, first) for _ln, x in lines[i + 1:] if ';;;' not in x])
            continue
        if re.match(r'^(?:Flags|Columns):', s) or _ROS_HEADER_RE.match(tt) or s.startswith('-- ['):
            continue
        if ';;;' in tt:
            idx = tt.index(';;;')
            mh = re.match(r'^\s*(\d+)?\s*([A-Za-z*+ ]*?)\s*$', tt[:idx])
            if mh:
                pending = (ln, (mh.group(2) or '').replace(' ', ''), tt[idx + 3:].strip(), mh.group(1))
            elif re.match(r'\s*\d+\s', tt):
                block.ros_fuera.append(ln)
            continue
        head = tt[:first]
        mh = re.match(r'^\s*(\d+)?\s*([A-Za-z*+ ]*?)\s*$', head)
        if not mh or head[-1:].strip() and tt[first:first + 1].strip():
            if re.match(r'\s*\d+\s', tt):
                block.ros_fuera.append(ln)   # sin número no es una fila: es basura de la captura
            continue
        num, flags = mh.group(1), (mh.group(2) or '').replace(' ', '')
        vals, fits = _ros_celdas(tt, hdr, _ros_trozos(tt, first), left)
        if not fits:
            block.ros_fuera.append(ln)
        if not vals:
            continue
        if num is None and not flags and pending is None and hdr[0][1] not in vals and recs:
            ex = recs[-1]['_extra']
            for k, v in vals.items():
                ex.setdefault(k, []).append(v)
            continue
        rec = {'_ln': ln, '_flags': flags, '_comment': '', '_extra': {}, '_num': num, '_fuera': not fits}
        if pending is not None:
            rec['_flags'], rec['_comment'] = pending[1] or flags, pending[2]   # evidencia: la línea de los datos
            rec['_num'] = pending[3]
            pending = None
        rec.update(vals)
        recs.append(rec)
    return recs if hdr is not None else None


def _ros_nombre(v):
    """1.8.0 (D-77): el nombre de una interfaz es toda la columna o todo el valor: 'ENLACE NORTE' no es 'ENLACE'."""
    return ' '.join((v or '').split())


def _ros_salto(gw):
    """(siguiente salto, interfaz) de un GATEWAY: una IP, 'ip%interfaz' (RouterOS 7) o el nombre de una interfaz."""
    ip, _, iface = _ros_nombre(gw).partition('%')
    return (ip, iface) if is_ipv4(ip) else ('', _ros_nombre(gw))


def _ros_saltos(cell):
    """Los GATEWAY de una celda. Los espacios separan saltos solo si cada trozo es una IP; si no, son de un nombre."""
    parts = cell.split()
    return parts if all(is_ipv4(x.split('%')[0]) for x in parts) else [_ros_nombre(cell)]


# --- 1.8.0 (P-MK): lo que dos comandos dicen de lo mismo. Cada lector guarda lo suyo en dev.cfg y llama a cierra_ros,
# que se puede repetir; así el orden de los comandos no cambia el resultado. Al unir archivos la llama la consolidación.

def cierra_snmp(dev):
    """Las comunidades cuentan si SNMP está encendido (D-104: el equipo sale de fábrica con 'public' y SNMP apagado). Si no
    se sabe, cuentan y se dice qué capturar. Con dos capturas que se contradicen, gana 'yes'."""
    rows = dev.cfg.get('ros_snmp')
    if not rows:
        return
    states = set(e['enabled'] for e in rows if 'enabled' in e)
    off = states == {'no'}
    for k in ('snmp_v12', 'snmp_v3'):
        dev.cfg[k] = [e for e in dev.cfg[k] if not e.get('ros')]
    for e in rows:
        if off or 'security' not in e:
            continue
        sec = e['security']
        v12 = sec in ('none', '')
        value = 'SNMP community (security=%s)' % (sec or '?')
        if v12 and 'yes' not in states:
            value += '; capture /snmp print to confirm that SNMP is enabled'
        dev.cfg['snmp_v12' if v12 else 'snmp_v3'].append({'value': value, 'ref': e['ref'], 'ros': True})
    if off or any('listed' in e for e in rows):
        dev.flags.add('snmp_evidence')
    else:
        dev.flags.discard('snmp_evidence')   # encendido y sin ver las comunidades: no prueba nada


_ROS_TAPADO_RE = re.compile(r'<REDACTED:[^>]*>|\*{4,}')


def _ros_rango(name):
    """Cuánto se ve de un nombre: 2, entero; 1, 'PW <REDACTED:password>'; 0, 'PW *****'."""
    return 2 if not _ROS_TAPADO_RE.search(name) else 1 if '<REDACTED' in name else 0


def _ros_mismo(a, b):
    """True si a y b pueden ser el mismo nombre, tapado de distinta manera: con asteriscos, del mismo largo; con
    <REDACTED>, de cualquiera."""
    if a == b:
        return True
    if _ros_rango(a) == _ros_rango(b):
        return False
    a, b = sorted((a, b), key=_ros_rango)
    if _ros_rango(b) == 1:
        return _ROS_TAPADO_RE.sub('*', a) == _ROS_TAPADO_RE.sub('*', b)
    rx, last = '', 0
    for m in _ROS_TAPADO_RE.finditer(a):
        rx += re.escape(a[last:m.start()]) + ('.+' if m.group(0)[0] == '<' else '.{%d}' % len(m.group(0)))
        last = m.end()
    return re.match(rx + re.escape(a[last:]) + '$', b, re.I) is not None


# Los comandos que nombran todas las interfaces: sin 'where' ni otro filtro
_ROS_TODAS_RE = re.compile(r'^/?(?:interface[ /]+print(?: (?:detail|terse|brief|stats|stats-detail|without-paging))*|'
                           r'export(?: (?:verbose|compact|terse|hide-sensitive|show-sensitive))*)$')


def _ros_anota(block, dev, rows, whole=True):
    """Guarda qué interfaces nombra una salida: [(nombre, apagada)]. 'todas' si las trae todas: sin filtro y sin cortar."""
    base = ' '.join(block.cmd.split()).lower()
    if rows:
        dev.cfg['ros_nombres'].append({
            'rows': rows, 'export': 'export' in base, 'ref': block.ref(),
            'todas': whole and bool(_ROS_TODAS_RE.match(base)) and not block.has_filter() and not block.truncated})


def _ros_unico(dev, name):
    """True si se sabe que un nombre tapado es de una sola interfaz: ninguna salida lo repite y, en las que traen todas las
    interfaces (/interface print y, si no está, /export), solo una puede llamarse así."""
    lists = dev.cfg.get('ros_nombres', [])
    if any(sum(x == name for x, _off in e['rows']) > 1 for e in lists):
        return False
    whole = [e for e in lists if e['todas']]
    whole = [e for e in whole if not e['export']] or whole
    return bool(whole) and all(sum(_ros_mismo(name, x) for x, _off in e['rows']) == 1 for e in whole)


def _cierra_direcciones_tapadas(dev):
    """La misma dirección con el nombre entero en /ip address print y tapado en /export: vale el entero."""
    addrs = dev.cfg.get('ros_addresses', [])
    for e in addrs:
        same = set(x['iface'] for x in addrs if (x['ip'], x['len']) == (e['ip'], e['len']) and
                   _ros_rango(x['iface']) > _ros_rango(e['iface']) and _ros_mismo(e['iface'], x['iface']))
        if len(same) == 1:
            old, e['iface'] = dev.ifaces.get(iface_key(e['iface'])), same.pop()
            if old is not None:
                old['ipv4'], old['prefix_len'], old['secondary'] = '', '', []   # si le queda otra, la pone _cierra_direcciones


def _cierra_nombres(dev):
    """'PW NORTE' lleva una palabra clave: la redacción lo deja entero en un comando, 'PW *****' en otro y
    'PW <REDACTED:password>' en /export. Es una sola interfaz: si no, su estado y su IP quedan en dos y se pierde ST-03.
    Solo se unen si no pueden ser dos: el estado de una no se le da a otra. Devuelve los que quedan sin unir.

    Va al final, vistos todos los comandos: antes, un nombre que aún no se ha leído haría parecer único al que no lo es."""
    if not any(_ros_rango(rec['interface']) < 2 for rec in dev.ifaces.values()):
        return []
    _cierra_direcciones_tapadas(dev)
    lists = [e for x in ('ros_states', 'ros_comments', 'ros_addresses') for e in dev.cfg.get(x, [])]
    names = dict((k, rec['interface']) for k, rec in dev.ifaces.items())
    target = {}
    for k, name in names.items():
        same = [x for x in names if _ros_rango(names[x]) > _ros_rango(name) and _ros_mismo(name, names[x])]
        same = [x for x in same if _ros_rango(names[x]) == max(_ros_rango(names[y]) for y in same)]
        if len(same) == 1 and _ros_unico(dev, name) and (_ros_rango(names[same[0]]) == 2 or _ros_unico(dev, names[same[0]])):
            target[k] = same[0]
    clash = [(k, to) for k, to in target.items() if to in target and not _ros_mismo(names[k], names[target[to]])]
    for k in set(x for pair in clash for x in pair):
        del target[k]   # 'PW *****', 'PW <REDACTED>' y 'PW ORIENTE': por el largo, la primera y la última no son la misma
    for k, to in sorted(target.items(), key=lambda x: (-_ros_rango(names[x[0]]), x[0])):
        rec, real = dev.ifaces.pop(k), dev.ifaces[target.get(to, to)]
        for field, value in rec.items():
            if isinstance(value, list):
                real[field] = _unique(real[field] + value)
            elif value and not real.get(field):
                real[field] = value
        for e in lists:
            if e['iface'] == rec['interface']:
                e['iface'] = real['interface']
        for v in dev.vlans:
            if v.get('ros'):
                v['ros'] = [tuple(real['interface'] if x == rec['interface'] else x for x in row) for row in v['ros']]
    used = set(iface_key(e['iface']) for e in lists) | \
        set(iface_key(x) for e in dev.cfg.get('ros_nombres', []) for x, _off in e['rows'])
    out = []
    for k, rec in sorted(dev.ifaces.items()):
        name = rec['interface']
        if _ros_rango(name) == 2:
            continue
        others = [x for x in dev.ifaces if x != k and _ros_mismo(name, names[x])]
        if k not in used and others:
            del dev.ifaces[k]   # solo venía de una dirección que ya tiene su nombre entero
        elif others or _ros_repetido(dev, name) or k in used and not _ros_apagada(dev, name):
            out.append(name)
    return out


def _ros_viva(dev, name):
    """True si hay una dirección encendida con ese nombre."""
    return any(e['iface'] == name and not e['disabled'] for e in dev.cfg.get('ros_addresses', []))


def _ros_repetido(dev, name):
    """True si una misma salida trae dos filas con ese nombre."""
    return any(sum(x == name for x, _off in e['rows']) > 1 for e in dev.cfg.get('ros_nombres', []))


def _ros_apagada(dev, name):
    """False si el nombre está tapado y puede ser de varias interfaces, y alguna está encendida o tiene una dirección: una
    interfaz activa no sale apagada por llevar el mismo nombre tapado que otra."""
    rows = [off for e in dev.cfg.get('ros_nombres', []) for x, off in e['rows'] if x == name]
    if not rows or _ros_rango(name) == 2 and not name.endswith('...') or \
            not _ros_repetido(dev, name) and (_ros_rango(name) == 2 or _ros_unico(dev, name)):
        return True
    return all(rows) and not _ros_viva(dev, name)


def _cierra_interfaces(dev):
    """Estado: vale lo que diga /interface print; sin él, lo que otro comando da por apagado. Descripción: el comentario de
    la interfaz y, si no hay, el de su dirección."""
    shown = {}
    for e in dev.cfg.get('ros_states', []):
        if e['shown']:
            shown.setdefault(iface_key(e['iface']), []).append((e['admin'], e['oper'], e['ref']))
    for e in dev.cfg.get('ros_states', []):
        if not e['shown'] and iface_key(e['iface']) not in shown:
            dev.iface(e['iface'])['admin'] = e['admin'] if _ros_apagada(dev, e['iface']) else ''
    for k, states in shown.items():
        rec = dev.ifaces.get(k)
        if rec is None:
            continue
        if not _ros_apagada(dev, rec['interface']):   # de varias interfaces, la que está abajo; ninguna, si todas llevan X
            rec['admin'], rec['oper'], rec['status_ref'] = min(
                [x for x in states if x[0] != 'disabled'] or [('', '', states[0][2])], key=lambda x: x[1])
        elif (rec['admin'], rec['oper']) not in [x[:2] for x in states]:
            rec['admin'], rec['oper'], rec['status_ref'] = states[-1]
    comments = {}
    for e in sorted(dev.cfg.get('ros_comments', []), key=lambda x: x['of'] != 'interface'):
        comments.setdefault(iface_key(e['iface']), []).append(e['text'])
    for k, texts in comments.items():
        rec = dev.ifaces.get(k)
        if rec is not None and _ros_rango(rec['interface']) < 2 and _ros_repetido(dev, rec['interface']):
            rec['description'] = '; '.join(sorted(set(texts)))
        elif rec is not None and (not rec['description'] or rec['description'] in texts):
            rec['description'] = texts[0]


def _cierra_direcciones(dev):
    """La IP principal y las secundarias salen de todas las direcciones encendidas que se vieron de la interfaz, una vez cada
    una: primero las de /ip address print, en su orden, y después las que solo trae /export."""
    by = {}
    for e in dev.cfg.get('ros_addresses', []):
        if not e['disabled']:
            place, addr = (e['export'], e['pos']), (e['ip'], e['len'])
            seen = by.setdefault(iface_key(e['iface']), {})
            seen[addr] = min(place, seen.get(addr, place))
    for k, seen in by.items():
        rec = dev.ifaces.get(k)
        if rec is not None:
            addrs = sorted(seen, key=lambda a: (seen[a], [int(x) for x in a[0].split('.')], a[1]))
            rec['ipv4'], rec['prefix_len'] = addrs[0]
            rec['secondary'] = ['%s/%s' % a for a in addrs[1:]]


def _cierra_vlans(dev):
    """D-90: la misma VLAN en dos puertos son dos interfaces de RouterOS con el mismo número: una fila con los dos nombres
    y los dos puertos, ordenados por nombre. 'ros' guarda de dónde sale: [(nombre, puerto, referencia, estado)]."""
    out, by = [], {}
    for v in dev.vlans:
        if not v.get('ros'):
            out.append(v)
        elif v['vlan'] in by:
            by[v['vlan']]['ros'] = by[v['vlan']]['ros'] + v['ros']
        else:
            by[v['vlan']] = v
            out.append(v)
    for v in by.values():
        v['ros'] = sorted(set(v['ros']))
        v['name'] = ';'.join(_unique([x[0] for x in v['ros']]))
        v['ports'] = _unique([x[1] for x in v['ros'] if x[1]])
        v['ref'] = v['ros'][0][2]
        v['status'] = 'active' if any(x[3] == 'active' for x in v['ros']) else 'disabled'
    dev.vlans = out


def _cierra_identidad(dev):
    """Modelo, serie y versión: el encabezado de /export solo cuenta si ningún print de /system los trae."""
    shown, header = {}, {}
    for e in dev.cfg.get('ros_identity', []):
        (shown if e['shown'] else header).setdefault(e['key'], []).append(e['value'])
    for k, values in header.items():
        if k not in shown:
            dev.set_fact(k, values[0])
        elif dev.facts.get(k) not in shown[k]:
            dev.set_fact(k, shown[k][0], override=True)


def cierra_ros(dev, final=False):
    """Todo lo anterior. No hace nada en un equipo que no es RouterOS. Con final=True, ya vistos todos los comandos y
    archivos, une los nombres tapados. Devuelve los avisos."""
    cierra_snmp(dev)
    loose = _cierra_nombres(dev) if final else []
    _cierra_interfaces(dev)
    _cierra_direcciones(dev)
    _cierra_vlans(dev)
    _cierra_identidad(dev)
    return ['%s: redaction hides part of these interface names, so what each command says about them could not be joined: '
            '%s. ST-03 and RT-02 may miss an interface' % (dev.device_id, ', '.join(loose))] if loose else []


def _ros_estado(dev, iface, admin, oper, ref, shown):
    dev.cfg['ros_states'].append({'iface': iface, 'admin': admin, 'oper': oper, 'shown': shown, 'ref': ref})


def _ros_identidad(dev, key, value, ref, shown=True):
    if value:
        dev.cfg['ros_identity'].append({'key': key, 'value': value, 'shown': shown, 'ref': ref})
        if shown:
            dev.set_fact(key, value)


def _ros_direccion(dev, iface, ip, plen, flags, ref, pos, export=False):
    """Una dirección de una interfaz. Crea la interfaz, también si está apagada (X), para que no falte en las tablas; cuál es
    la principal lo decide _cierra_direcciones (D-80)."""
    rec = dev.iface(iface)
    rec['refs'].append(ref)
    if 'I' in flags and 'X' not in flags:
        rec['oper'] = 'invalid'
    dev.cfg['ros_addresses'].append({'ip': ip, 'len': plen, 'iface': iface, 'disabled': 'X' in flags, 'invalid': 'I' in flags,
                                     'dynamic': 'D' in flags, 'export': export, 'pos': pos, 'ref': ref})


def _ros_vlan(dev, vid, name, port, off, ref):
    dev.vlans.append({'vlan': vid, 'name': name, 'status': 'disabled' if off else 'active', 'ports': [port] if port else [],
                      'ref': ref, 'ros': [(name, port, ref, 'disabled' if off else 'active')]})
    dev.iface(name)['vlan'] = vid


_ROS_VERBOS = ('add', 'set')


def _ros_seccion(s):
    """('/ip address', 'add address=...') de una línea de '/export terse'; el comando vacío si la línea es solo la sección."""
    toks = s.split()
    for i, x in enumerate(toks):
        if x in _ROS_VERBOS:
            return ' '.join(toks[:i]).lower(), s.split(None, i)[i]
        if '=' in x or x.startswith(('[', '"')):
            break
    return s.lower(), ''


def _ros_export_lines(block):
    """(línea, sección, comando) de un export de RouterOS, con las líneas continuadas ('\\') unidas. '/export terse' escribe
    la sección en cada línea."""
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
            section, s = _ros_seccion(s)
            if not s:
                continue
        if s.endswith('\\'):
            buf = (ln, s[:-1])
            continue
        out.append((ln, section, s))
    return out


# Secciones de /export cuyas líneas son interfaces ('/interface list', '/interface bridge port' y otras no lo son)
_ROS_INTERFACES = frozenset('/interface ' + x for x in (
    'ethernet bridge vlan wireguard bonding vrrp eoip gre ipip l2tp-client pppoe-client pptp-client sstp-client ovpn-client '
    'vxlan lte wireless wifi macvlan veth').split())
_ROS_ENCABEZADO = (('sw_version', re.compile(r'^#.*\bby RouterOS (\d\S*)')), ('model', re.compile(r'^# model = (\S.*)$')),
                   ('serial', re.compile(r'^# serial number = (\S+)')))


@register(('routeros',), 'export <REST>')
def parse_ros_export(block, dev, ctx):
    """/export (RouterOS): identidad, direcciones, rutas estáticas, VLAN y si SNMP está encendido. Desde la 1.2.5 va a
    configs_sanitized (redactado; los cuerpos de scripts se redactan enteros), sin alimentar las verificaciones de
    configuración. Lo que lleva disabled=yes se cuenta, pero no es una dirección ni una ruta (1.8.0, D-80)."""
    n = 0
    listed, whole = [], True
    ctx.platform('routeros')
    for ln, t in block.lines:
        if t.strip() and not t.strip().startswith('#'):
            break   # el encabezado va delante de todo
        for key, rx in _ROS_ENCABEZADO:
            m = rx.match(t.strip())
            if m:
                _ros_identidad(dev, key, m.group(1), block.ref(ln), shown=False)
    for ln, section, s in _ros_export_lines(block):
        kv = dict((k, _ros_valor(k, v)) for k, v in re.findall(r'([\w.-]+)=("(?:[^"\\]|\\.)*"|\S*)', s))
        r = block.ref(ln)
        off = kv.get('disabled') == 'yes'
        iface = _ros_nombre(kv.get('name') or kv.get('default-name', '').rstrip(']')) if section in _ROS_INTERFACES else ''
        if section == '/system identity' and kv.get('name'):
            ctx.set_hostname(kv['name'], 'config')
            n += 1
        elif section == '/snmp' and kv.get('enabled') in ('yes', 'no'):
            dev.cfg['ros_snmp'].append({'enabled': kv['enabled'], 'ref': r})
            n += 1
        elif section == '/ip address' and s.startswith('add') and kv.get('address') and kv.get('interface'):
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)/(\d+)$', kv['address'])
            if m:
                name = _ros_nombre(kv['interface'])
                _ros_direccion(dev, name, m.group(1), int(m.group(2)), 'X' if off else '', r, n, export=True)
                if kv.get('comment') and not off:
                    dev.cfg['ros_comments'].append({'iface': name, 'text': kv['comment'], 'of': 'address', 'ref': r})
                n += 1
        elif section == '/ip route' and s.startswith('add'):
            net = make_net(kv.get('dst-address', '0.0.0.0/0'))
            if net is not None:
                for i, gw in enumerate([] if off else [g for g in kv.get('gateway', '').split(',') if g] or ['']):
                    hop, out = _ros_salto(gw)
                    dev.routes.append(RouteRec(table=kv.get('routing-table') or kv.get('routing-mark') or
                                               'static_config', code='S', protocol='static',
                                               prefix=str(net.network_address), prefix_len=net.prefixlen,
                                               next_hop=hop, interface=out, ad=kv.get('distance', '1'), metric='', age='',
                                               selected='', ecmp_index=i, ref=r, data_source='config', artifact=''))
                n += 1
        elif section == '/interface vlan' and s.startswith('add') and kv.get('vlan-id') and iface:
            _ros_vlan(dev, kv['vlan-id'], iface, _ros_nombre(kv.get('interface')), off, r)
            n += 1
        elif section.startswith(('/interface ethernet', '/interface bridge', '/interface wireguard')) and \
                s.startswith('add') and kv.get('name'):
            dev.iface(_ros_nombre(kv['name']))['refs'].append(r)
        if iface and off:
            if r not in dev.iface(iface)['refs']:
                dev.iface(iface)['refs'].append(r)
            _ros_estado(dev, iface, 'disabled', '', r, shown=False)
        if iface:
            listed.append((iface, off))
        elif section.startswith('/interface ') and _ros_rango(_ros_nombre(kv.get('name'))) < 2:
            whole = False   # puede ser una interfaz de un tipo que no se lee
        if iface and kv.get('comment'):
            dev.cfg['ros_comments'].append({'iface': iface, 'text': kv['comment'], 'of': 'interface', 'ref': r})
    _ros_anota(block, dev, listed, whole)
    cierra_ros(dev)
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
        _ros_identidad(dev, 'sw_version', re.sub(r'\s*\(.*\)\s*$', '', d['version'][0]), block.ref(d['version'][1]))
    if 'board-name' in d:
        _ros_identidad(dev, 'model', d['board-name'][0], block.ref(d['board-name'][1]))
        ctx.platform('routeros')
    if 'uptime' in d:
        dev.set_fact('uptime', d['uptime'][0])
    if d.get('platform', ('',))[0] == 'MikroTik':
        ctx.platform('routeros')
    cierra_ros(dev)
    return len(d)


@register(('routeros',), 'system routerboard print')
def parse_ros_routerboard(block, dev, ctx):
    d = _ros_kv(block)
    if 'model' in d:
        _ros_identidad(dev, 'model', d['model'][0], block.ref(d['model'][1]))
    if 'serial-number' in d:
        _ros_identidad(dev, 'serial', d['serial-number'][0], block.ref(d['serial-number'][1]))
    if 'current-firmware' in d:
        dev.set_fact('firmware', d['current-firmware'][0])
    cierra_ros(dev)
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
    """/ip address print [detail]: banderas X (deshabilitada), I (inválida), D (dinámica). Una deshabilitada queda solo en
    ros_addresses."""
    n = 0
    items = []
    table = _ros_table(block)
    if table is not None:
        for r in table:
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)/(\d+)$', r.get('ADDRESS', ''))
            if m and r.get('INTERFACE'):
                items.append((r['_ln'], r['_flags'], m.group(1), int(m.group(2)), _ros_nombre(r['INTERFACE'])))
            else:
                block.ros_fuera.append(r['_ln'])
    else:
        for r in _ros_records(block):   # print detail: address=... interface=...
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)/(\d+)$', r.get('address', ''))
            if m and r.get('interface'):
                items.append((r['_ln'], r['_flags'], m.group(1), int(m.group(2)), _ros_nombre(r['interface'])))
    for ln, flags, ip, plen, iface in items:
        _ros_direccion(dev, iface, ip, plen, flags, block.ref(ln), n)
        n += 1
    cierra_ros(dev)
    ros_cuadra(block)
    return n


# parse_ros_interfaces y parse_ros_vlans: hasta el enganche hay otras con el mismo nombre en parsers.variantes; gana la que
# se registra antes, que es esta.

@register(('routeros',), 'interface print <REST>', validated=False)
def parse_ros_interfaces(block, dev, ctx):
    """/interface print (RouterOS): nombre, tipo y banderas R (running) / X (deshabilitada)."""
    n = 0
    seen, names, listed = {}, set(), []
    rows = _ros_rows(block)
    whole = not getattr(block, 'ros_fuera', None) and all(r.get('name') for r in rows)
    for r in rows:
        name = _ros_nombre(r.get('name'))
        if not name:
            continue
        rec, flags, ref = dev.iface(name), r['_flags'], block.ref(r['_ln'])
        rec['admin'] = 'disabled' if 'X' in flags else 'up'
        rec['oper'] = 'up' if 'R' in flags else ('down' if 'X' not in flags else '')
        state = (rec['admin'], rec['oper'])
        if seen.setdefault(iface_key(name), state) != state or name in names and re.search(r'\.\.\.$|\*{4}', name):
            block.ros_fuera.append(r['_ln'])   # dos cortados ('ENLACE...') o tapados igual: no se sabe cuál es cuál
        names.add(name)
        listed.append((name, 'X' in flags))
        rec['refs'].append(ref)
        rec['status_ref'] = ref   # evidencia de ST-03: esta línea, no la de una dirección
        _ros_estado(dev, name, rec['admin'], rec['oper'], ref, shown=True)
        n += 1
    _ros_anota(block, dev, listed, whole)
    cierra_ros(dev)
    ros_cuadra(block)
    return n


@register(('routeros',), 'interface vlan print <REST>', validated=False)
def parse_ros_vlans(block, dev, ctx):
    """/interface vlan print (RouterOS): VLAN e interfaz padre."""
    n = 0
    listed = []
    for r in _ros_rows(block):
        name, parent = _ros_nombre(r.get('name')), _ros_nombre(r.get('interface'))
        vid = (r.get('vlan-id', '').split() or [''])[0]
        if not name or not vid.isdigit():
            continue
        off = 'X' in r['_flags']
        _ros_vlan(dev, vid, name, parent, off, block.ref(r['_ln']))
        if off:
            _ros_estado(dev, name, 'disabled', '', block.ref(r['_ln']), shown=False)
        listed.append((name, off))
        n += 1
    _ros_anota(block, dev, listed)
    cierra_ros(dev)
    ros_cuadra(block)
    return n


def filas_arp(block):
    """([(línea, IP, MAC, interfaz)], cuántas se leyeron) de '/ip arp print', en tabla, detail o terse; la MAC, vacía si no
    la hay. Una entrada con X se cuenta y no sale: no resuelve nada, y para RT-01 es como si no estuviera."""
    out, n = [], 0
    for r in _ros_rows(block):
        if is_ipv4(r.get('address', '')) and 'X' in r['_flags']:
            n += 1
        elif is_ipv4(r.get('address', '')):
            n += bool(r.get('mac-address'))
            out.append((r['_ln'], r['address'], r.get('mac-address', '').lower(), _ros_nombre(r.get('interface'))))
        else:
            block.ros_fuera.append(r['_ln'])
    return out, n


@register(('routeros',), 'ip route print <REST>')
def parse_ros_routes(block, dev, ctx):
    """/ip route print [detail | terse] (RouterOS 6 y 7): banderas A (activa), o/S/s/C/c/b/r, distancia, ECMP. Una ruta
    deshabilitada (X) se cuenta y no entra; una inactiva entra con selected falso."""
    items = []
    table = _ros_table(block)
    if table is not None:
        for r in table:
            dst = r.get('DST-ADDRESS', '')
            if not re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', dst) or r['_fuera']:
                continue
            gws = [g for x in [r.get('GATEWAY', '')] + r['_extra'].get('GATEWAY', []) for g in _ros_saltos(x) if g]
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
        if 'X' in flags:
            n += 1
            continue
        proto = 'ospf' if 'o' in flags else 'static' if ('S' in flags or 's' in flags) else \
            'connected' if ('C' in flags or 'c' in flags) else 'bgp' if 'b' in flags else \
            'rip' if 'r' in flags else ''
        net = make_net(dst)
        for i, gw in enumerate(gws):
            hop, iface = _ros_salto(gw)
            dev.routes.append(RouteRec(**{'table': rtable if rtable and rtable != 'main' else 'global', 'code': flags,
                                          'protocol': proto, 'prefix': str(net.network_address),
                                          'prefix_len': net.prefixlen, 'next_hop': hop,
                                          'interface': iface, 'ad': dist, 'metric': '',
                                          'age': '', 'selected': 'A' in flags, 'ecmp_index': i,
                                          'ref': block.ref(ln)}))
            n += 1
    ros_cuadra(block)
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


@register(('routeros',), 'snmp print <REST>', validated=False)
def parse_ros_snmp(block, dev, ctx):
    """/snmp print: solo 'enabled'. Con un valor que no es yes ni no, no se sabe si SNMP está encendido."""
    value, ln = _ros_kv(block).get('enabled', ('', None))
    known = value in ('yes', 'no')
    dev.cfg['ros_snmp'].append({'enabled': value if known else '', 'ref': block.ref(ln)})
    cierra_ros(dev)
    return int(known)


@register(('routeros',), 'snmp community print <REST>')
def parse_ros_snmp_community(block, dev, ctx):
    """/snmp community print [detail]: comunidad (redactada) y modelo de seguridad. Si cuentan, lo decide cierra_snmp."""
    n = 0
    head = ([t.expandtabs().find('NAME') for _ln, t in block.lines if _ROS_HEADER_RE.match(t.expandtabs())] + [None])[0]
    text = dict(block.lines)
    legend = set(x for _ln, t in block.lines if t.strip().startswith('Flags:') for x in re.findall(r'(\S) - ', t))
    for rec in _ros_records(block):
        n += 1
        # En detail y terse la redacción tapa las banderas, si llevan una letra, como si fueran la comunidad. Son X o I
        if head is None and rec['_text'].startswith('<REDACTED') and not rec['_flags'] and legend <= set('XI*'):
            continue
        # Una comunidad con X no responde a nadie. En tabla las banderas van antes de la columna NAME: 'XX' es un nombre
        if 'X' in (rec['_flags'] if head is None else text[rec['_ln']].expandtabs()[:head]):
            continue
        sec = rec.get('security', '')
        if not sec:
            m = re.search(r'\b(none|authorized|private)\b', rec['_text'])
            sec = m.group(1) if m else ''
        dev.cfg['ros_snmp'].append({'security': sec, 'num': rec['_num'], 'ref': block.ref(rec['_ln'])})
    dev.cfg['ros_snmp'].append({'listed': True, 'ref': block.ref()})
    cierra_ros(dev)
    return n
