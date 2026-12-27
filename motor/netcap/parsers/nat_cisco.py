# -*- coding: utf-8 -*-
"""NAT del ASA: show nat detail, nat y static de la configuración."""

import re

from ..fuentes import prueba_ausencia
from ..ipv4 import mask_to_len

SECCION_RE = re.compile(r'^(Manual|Auto) NAT Policies \(Section (\d+)\)')
REGLA_RE = re.compile(r'^(\d+)\s+\((\S+?)\)\s+to\s+\((\S+?)\)\s+(?:after-auto\s+)?(source|destination)\s+'
                      r'(static|dynamic)\b(.*)$')
CONTADORES_RE = re.compile(r'translate_hits\s*=\s*(\d+),\s*untranslate_hits\s*=\s*(\d+)')
ORIGEN_RE = re.compile(r'^(Source|Destination) - Origin:')
DIRECCIONES_RE = re.compile(r'^(Source|Destination) - Origin:\s*(.+?),\s*Translated(?: \(PAT\))?:\s*(.+?)\s*$')
SERVICIO_RE = re.compile(r'^Service - (.+)$')
RENGLONES = (SECCION_RE, REGLA_RE, CONTADORES_RE, ORIGEN_RE, SERVICIO_RE)
PROTOCOLOS = ('tcp', 'udp', 'sctp')
LADOS = ('original', 'translated', 'dst_original', 'dst_translated')


# =============================================================================
# PALABRAS DE UNA REGLA
# =============================================================================

def _nombre(toks, i):
    """(nombre en la posición i, posición que sigue); 'interface ipv6' es un solo nombre y '' es que falta."""
    if i >= len(toks):
        return '', i
    return toks[i], i + (2 if toks[i:i + 2] == ['interface', 'ipv6'] else 1)


def _partes(toks):
    """Reparte lo que sigue a 'static' o 'dynamic' (dirección real, dirección traducida y el resto) por su posición.

    Un objeto puede llamarse como una opción, y la descripción puede decir cualquier cosa: solo es opción la palabra
    que no ocupa el lugar de un nombre.
    """
    p = {'dst_original': '', 'dst_translated': '', 'service': '', 'opciones': []}
    p['original'], i = _nombre(toks, 0)
    p['translated'] = ''
    if toks[i:i + 1] and toks[i] not in ('destination', 'service'):
        p['translated'], i = (toks[i], i) if toks[i] == 'pat-pool' else _nombre(toks, i)
    while i < len(toks) and toks[i] != 'description':
        if toks[i] == 'destination':
            p['dst_original'], i = _nombre(toks, i + 2)
            p['dst_translated'], i = _nombre(toks, i)
        elif toks[i] == 'service':
            fin = i + (4 if toks[i + 1:i + 2] and toks[i + 1] in PROTOCOLOS else 3)
            p['service'] = ' '.join(toks[i + 1:fin])
            i = fin
        elif toks[i] == 'pat-pool':
            i += 2
        else:
            p['opciones'].append(toks[i])
            i += 1
    return p


def marcas(n, toks):
    """Marca la regla apagada (inactive) y la de un solo sentido (unidirectional).

    `toks` son las palabras que siguen a 'static' o 'dynamic', desde la dirección real.
    """
    opciones = _partes(toks)['opciones']
    n['disabled'] = 'inactive' in opciones
    n['one_way'] = 'unidirectional' in opciones


# =============================================================================
# SHOW NAT DETAIL
# =============================================================================

def _renglones(lines):
    """[(línea, texto)] con las listas de direcciones completas: siguen en los renglones de abajo, con sangría."""
    out = []
    for ln, t in lines:
        s = t.strip()
        if not s:
            continue
        if out and t[:1].isspace() and ORIGEN_RE.match(out[-1][1].strip()) and not any(r.search(s) for r in RENGLONES):
            antes = out[-1][1].rstrip()
            out[-1] = (out[-1][0], antes + (' ' if antes.endswith((',', ':')) or s[0] == ',' else ', ') + s)
        else:
            out.append((ln, t))
    return out


def leer_nat_detail(block, dev, ctx):
    """show nat detail: sección manual/auto, línea, tipo, interfaces, original/traducido, contadores."""
    section = ''
    cur = None
    n = 0
    for ln, t in _renglones(block.lines):
        s = t.strip()
        m = SECCION_RE.match(s)
        if m:
            if m.group(1) == 'Auto':
                section = 'auto'
            else:
                section = 'manual' if m.group(2) == '1' else 'manual-after-auto'
            cur = None
            continue
        m = REGLA_RE.match(s)
        if m and not t[:1].isspace():
            cur = {'section': section, 'line': int(m.group(1)), 'type': m.group(5), 'real_if': m.group(2),
                   'mapped_if': m.group(3), 'original': '', 'translated': '', 'translate_hits': '',
                   'untranslate_hits': '', 'spec': m.group(6).strip(), 'ref': block.ref(ln), 'dst_original': '',
                   'dst_translated': '', 'service': ''}
            marcas(cur, cur['spec'].split())
            dev.nat.append(cur)
            n += 1
            continue
        if cur is None:
            continue
        m = CONTADORES_RE.search(s)
        if m:
            cur['translate_hits'], cur['untranslate_hits'] = int(m.group(1)), int(m.group(2))
            continue
        m = DIRECCIONES_RE.match(s)
        if m:
            lado = '' if m.group(1) == 'Source' else 'dst_'
            cur[lado + 'original'], cur[lado + 'translated'] = m.group(2).strip(), m.group(3).strip()
            continue
        m = SERVICIO_RE.match(s)
        if m:
            cur['service'] = m.group(1).strip()
    if cur is not None and not cur['original'] and not block.has_filter() and 'detail' in block.cmd.lower():
        block.truncated = True   # 'detail' escribe el origen de cada regla; a la última se le cortó
    return n


# =============================================================================
# CONFIGURACIÓN
# =============================================================================

def _regla(s, toks, ref_):
    """Regla vacía de la configuración con sus dos interfaces: (real,traducida)."""
    real_if, mapped_if = (toks[1].strip('()').split(',') + ['', ''])[:2]
    return {'real_if': real_if, 'mapped_if': mapped_if, 'value': s, 'ref': ref_, 'type': '', 'original': '',
            'translated': '', 'dst_original': '', 'dst_translated': '', 'service': '', 'disabled': False,
            'one_way': False}


def config_nat(dev, s, toks, ref_, objname):
    """NAT del ASA en la configuración: manual (antes/después de la automática) o de objeto."""
    e = _regla(s, toks, ref_)
    resto = None
    if objname is not None:
        e['section'] = 'auto'
        e['type'] = toks[2] if len(toks) > 2 else ''
        resto = [objname] + toks[3:]
    else:
        j = toks.index('source') if 'source' in toks else len(toks)
        e['section'] = 'manual-after-auto' if 'after-auto' in toks[2:j] else 'manual'
        if j < len(toks):
            e['type'] = toks[j + 1] if len(toks) > j + 1 else ''
            resto = toks[j + 2:]
    if resto is not None:
        p = _partes(resto)
        for k in ('original', 'translated', 'dst_original', 'dst_translated', 'service'):
            e[k] = p[k]
        marcas(e, resto)
    dev.cfg['nat_config'].append(e)


def config_static(dev, s, toks, ref_):
    """static (real,publicada) del ASA 8.2 y anteriores; lo que falte queda vacío y la regla se cuenta igual.

    static (dentro,fuera) IP|interface IP [netmask M]
    static (dentro,fuera) tcp|udp IP|interface puerto IP puerto [netmask M]
    """
    e = _regla(s, toks, ref_)
    e['type'] = e['section'] = 'static'
    a = toks[2:]
    proto = a.pop(0) if a and a[0] in ('tcp', 'udp') else ''
    publica = a[0] if a else ''
    puerto = a[1] if proto and len(a) > 1 else ''
    dentro = a[2:] if proto else a[1:]
    if dentro and dentro[0] != 'access-list':   # con una lista, la dirección real no está en esta línea
        e['original'] = dentro[0]
    mask = dentro[dentro.index('netmask') + 1:][:1] if 'netmask' in dentro else []
    largo = mask_to_len(mask[0]) if mask else 32
    if largo != 32:
        red = '/%s' % (mask[0] if largo is None else largo)   # una máscara ilegible se queda a la vista
        e['original'] += red if e['original'] else ''
        publica += red if publica != 'interface' else ''
    e['translated'] = publica + (':%s/%s' % (puerto, proto) if puerto else '')
    e['service'] = ' '.join([proto, puerto] + dentro[1:2]).strip() if proto else ''
    dev.cfg['nat_config'].append(e)


# =============================================================================
# DE DÓNDE SALE EL NAT: SHOW NAT DETAIL O LA CONFIGURACIÓN
# =============================================================================

def _del_show(dev):
    """Las reglas leídas de show nat detail."""
    return [n for n in dev.nat if n.get('section') not in ('pf', 'edgeos') and n.get('data_source') != 'config']


def nat_incompleto(dev):
    """Por qué show nat detail no trae todo el NAT: 'cut', 'filtered' o '' (está entero, o no se capturó)."""
    if any(n['translate_hits'] == '' or not n['original'] or not n['translated'] or
           ' destination static ' in ' %s ' % n['spec'] and not n['dst_original'] for n in _del_show(dev)):
        return 'cut'   # a una regla le faltan renglones
    cmds = [c for c in dev.commands if c.get('parser') == 'parse_asa_nat_detail' and not c.get('superseded') and
            c['status'] not in ('source_error', 'empty')]
    if not cmds or prueba_ausencia(dev, 'nat'):
        return ''
    return 'filtered' if all(c.get('filtered', '|' in c['command']) for c in cmds) else 'cut'


def usar_config(dev):
    """True si hace falta el NAT de la configuración: no hay show nat detail o no está entero (queda marcado)."""
    motivo = nat_incompleto(dev)
    if motivo:
        dev.flags.add('nat_' + motivo)
    return bool(dev.cfg.get('nat_config')) and (bool(motivo) or not _del_show(dev))


def _identidad(n, p):
    """Lo que hace que una regla del show y una de la configuración sean la misma: dónde está y qué nombra."""
    return (n['section'], n['real_if'].lower(), n['mapped_if'].lower(), n['type'], p['service']) + tuple(p[k] for k in LADOS)


def reunir_nat(dev, de_config):
    """Junta en dev.nat las reglas de la configuración con las de un show nat detail que falta o no está entero.

    `de_config` son las de dev.cfg['nat_config'], en su orden y con las direcciones resueltas. De la regla que está en los dos
    valen los contadores del show; con la configuración completa manda lo que ella dice, y si no, lo que falta lo pone la otra.
    Ninguna fuente quita nada a la otra: devuelve las que solo enseñó el show, para avisar (§21.5).
    """
    solas = _del_show(dev)
    completa = 'config_complete' in dev.flags
    por = {}
    for n in solas:
        por.setdefault(_identidad(n, _partes(n['spec'].split())), []).append(n)
    reglas, usadas = [], set()
    for e, c in zip(dev.cfg['nat_config'], de_config):
        # un filtro que quita los títulos ('| exclude Section') deja las reglas del show sin su sección
        iguales = [n for k in (e['section'], '') for n in por.get(_identidad(dict(e, section=k), e), ()) if id(n) not in usadas]
        if iguales:
            n = next((n for n in iguales if n['line'] == c['line']), iguales[0])
            usadas.add(id(n))
            if completa:
                c['translate_hits'], c['untranslate_hits'] = n['translate_hits'], n['untranslate_hits']
                reglas.append(c)
            else:
                for k in LADOS:
                    n[k] = n[k] or c[k]
        else:
            if not completa and solas:
                c['line'] = 'config %s' % c['line']   # su número en el equipo no se sabe
            reglas.append(c)
    solo_show = [n for n in solas if id(n) not in usadas]
    if completa:   # primero las de la configuración, con su número
        for n in solo_show:
            n['line'] = 'show %s' % n['line']   # la configuración puede tener otra con ese número
        vistas = set(id(n) for n in solas)
        dev.nat = [n for n in dev.nat if id(n) not in vistas] + reglas + solo_show
    else:
        dev.nat = dev.nat + reglas
    return solo_show
