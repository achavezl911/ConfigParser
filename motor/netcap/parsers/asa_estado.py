# -*- coding: utf-8 -*-
"""Estado del ASA: failover por grupos y show module por columnas."""

import collections
import re

_ANFITRION_RE = re.compile(r'^(This|Other) host:\s*(\S+?)(?:\s*-\s*(.+?))?\s*$')
# Dentro de un contexto no salen los equipos: 'This context: Active' y 'Peer context: Standby Ready'
_CONTEXTO_RE = re.compile(r'^(This|Peer) context:\s*(\S.*?)\s*$')
_GRUPO_RE = re.compile(r'^Group (\d+)\s+State:\s*(.+?)\s*$')
_SLOT_RE = re.compile(r'^slot (\d+):\s*(\S+)\s+hw/sw')
# 'Interface CORP (10.1.1.1): Normal (Monitored)'; con contextos, 'ctx1 Interface …'; con IPv6, '(10.1.1.1/fe80::1)'
_INTERFAZ_RE = re.compile(r'^(?:(\S+)\s+)?Interface (\S+) \(([^()]*)\)\s*:?\s*(.*?)\s*$')
_IPV4_RE = re.compile(r'^(\d+\.\d+\.\d+\.\d+)(?:/|$)')
# Una interfaz sin vigilar no cuenta para el failover, diga lo que diga su estado
_CAIDA_RE = re.compile(r'^(?:Failed|No Link)\b(?!.*\(Not-Monitored\))', re.I)
_ENLACES = (('failover', re.compile(r'^Failover LAN Interface:\s*(\S+)\s.*?\((.+)\)\s*$')),
            ('state', re.compile(r'^Link\s*:\s*(\S+)\s.*?\((.+)\)\s*$')))


def anotar_failover(dev, fo):
    """Lo que se sabe del failover pasa al equipo: modo, rol, estado y serie de cada unidad."""
    dev.facts['failover'] = fo
    if fo['state']:
        dev.set_fact('ha_mode', 'failover %s' % fo['state'], override=True)
    # Con filtro ('show failover | include This host|Other host') no sale 'Failover On', pero las dos unidades sí
    # Un contexto no dice qué equipo es: no llena dev.units, y el rol queda para el prompt o la configuración
    contexto = any(h and h['role'].endswith(' context') for h in (fo['this'], fo['other']))
    if not contexto and (fo['state'] == 'On' or (not fo['state'] and fo['this'] and fo['other'])):
        for which, serial, unit in (('this', fo['serial_ours'], 'this_host'),
                                    ('other', fo['serial_mate'], 'other_host')):
            h = fo[which]
            if h:
                dev.units.append({'unit': unit, 'model': h['model'], 'serial': serial, 'ha_role': h['role'],
                                  'ha_state': h['state'], 'source': 'show failover', 'ref': h['ref']})


def unidades_degradadas(fo):
    """Las unidades del failover que no están como deben: la otra solo está bien en espera o activa, en cada uno de sus grupos."""
    bad = [h for h in (fo.get('this'), fo.get('other')) if h and re.search(r'Failed|Cold Standby|Disabled', h['state'], re.I)]
    other = fo.get('other')
    estados = [g[1] for g in other['groups']] or [other['state']] if other else []
    if any(x not in ('Standby Ready', 'Active') for x in estados) and other not in bad:
        bad.append(other)
    return bad


def leer_failover(block, dev, ctx):
    """show failover: estado, rol y estado de cada unidad, series Ours/Mate, IP y estado de sus interfaces.

    Llena dev.facts['failover']. Cada unidad ('this', 'other') trae:
      role     'Primary' o 'Secondary'; dentro de un contexto, que no dice el equipo, 'This context' o 'Peer context'
      state    el estado; en activo/activo, 'Group 1 Active; Group 2 Standby Ready'
      groups   [(grupo, estado)], vacío en activo/en espera
      ifaces   {nombre: IPv4}; en un equipo con contextos el nombre es 'contexto/nameif'
      estados  {nombre: estado como lo escribe el equipo}
      caidas   [nombre] de las interfaces vigiladas 'Failed' o 'No Link'
    y 'enlaces', [(cuál, nombre, estado)] del enlace de failover y del de estado.
    """
    fo = {'state': '', 'unit': '', 'this': None, 'other': None, 'serial_ours': '', 'serial_mate': '',
          'enlaces': [], 'ref': block.ref()}
    host = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^Failover (On|Off)\b', s)
        if m:
            fo['state'] = m.group(1)
            n += 1
            continue
        m = re.match(r'^Failover unit (\S+)', s)
        if m:
            fo['unit'] = m.group(1)
            continue
        m = re.match(r'^Serial Number:\s*Ours\s+(\S+?),\s*Mate\s+(\S+)', s)
        if m:
            fo['serial_ours'], fo['serial_mate'] = m.group(1), m.group(2)
            continue
        c = _CONTEXTO_RE.match(s)
        m = c or _ANFITRION_RE.match(s)
        if m:
            host = 'this' if m.group(1) == 'This' else 'other'
            rol, estado = ('%s context' % c.group(1), c.group(2)) if c else (m.group(2), m.group(3) or '')
            fo[host] = {'role': rol, 'state': estado, 'model': '', 'groups': [],
                        'ifaces': collections.OrderedDict(), 'estados': collections.OrderedDict(), 'caidas': [],
                        'ref': block.ref(ln)}
            n += 1
            continue
        enlace = next(((cual, x.group(1), x.group(2)) for cual, x in ((c, r.match(s)) for c, r in _ENLACES) if x), None)
        if enlace:
            fo['enlaces'].append(enlace)
            continue
        if s.startswith('Stateful Failover'):
            host = None
            continue
        if host:
            _leer_unidad(fo[host], s)
    for which in ('this', 'other'):
        h = fo[which]
        if h and h['groups']:
            h['state'] = '; '.join('Group %s %s' % g for g in h['groups'])
        elif h and not h['state']:
            # Activo/activo sin sus grupos (filtro '| include host' o corte): no se sabe el estado, y no se inventa
            fo[which] = None
            n -= 1
    if fo['state'] == 'On' and not (fo['this'] and fo['other']) and not block.has_filter():
        block.truncated = True   # con failover encendido el equipo siempre escribe las dos partes
    if n:
        dev.flags.add('asa_signature')  # 'show failover' solo existe en ASA/FTD (también con '| include')
    anotar_failover(dev, fo)
    return n


def _leer_unidad(h, s):
    """Una línea de la parte de una unidad o de un contexto: su grupo, su ranura o una interfaz."""
    m = _GRUPO_RE.match(s)
    if m:
        h['groups'].append((m.group(1), m.group(2)))
        return
    m = _SLOT_RE.match(s)
    if m:
        # El equipo es la ranura 0; en los modelos que no la tienen, la primera. Las demás son módulos (SFR, SSM).
        if m.group(1) == '0' or not h['model']:
            h['model'] = m.group(2)
        return
    m = _INTERFAZ_RE.match(s)
    if m:
        ctx, nombre, ip, estado = m.groups()
        nombre = '%s/%s' % (ctx, nombre) if ctx else nombre
        ip = _IPV4_RE.match(ip.strip())
        if ip:
            h['ifaces'][nombre] = ip.group(1)
        if estado:
            h['estados'][nombre] = estado
            if _CAIDA_RE.match(estado) and nombre not in h['caidas']:
                h['caidas'].append(nombre)


_MODULOS_RE = re.compile(r'^\s*Mod\s+(?=Card Type\s+Model\s+Serial No)')
_SIN_DATO = ('N/A', 'Unknown')


def leer_modulos(lineas):
    """Tabla 'Mod  Card Type  Model  Serial No.' de show module (ASA), por columna: el tipo de tarjeta lleva espacios.

    lineas: pares (número, texto). Devuelve [{'mod', 'descr', 'pid', 'sn', 'linea'}]; [] si la salida no trae esa tabla.
    """
    out = []
    cols = None
    for ln, t in lineas:
        t = t.expandtabs().rstrip()
        m = _MODULOS_RE.match(t)
        if m:
            cols = (m.end(), t.index('Model'), t.index('Serial No'))
            continue
        if cols is None or not t.strip():
            cols = None   # la tabla termina en la línea vacía; las siguientes repiten 'Mod' con otras columnas
            continue
        if not t.strip('- '):
            continue
        cortes = (0,) + cols
        if all(len(t) <= c or t[c - 1] == ' ' for c in cols):
            mod, descr, pid, sn = [t[a:b].strip() for a, b in zip(cortes, cols + (None,))]
        else:   # un valor más ancho que su columna corre a los demás: modelo y serie son las dos últimas palabras
            m = re.match(r'^\s*(\S+)\s+(.+?)\s+(\S+)\s+(\S+)$', t)
            if not m:
                continue
            mod, descr, pid, sn = m.groups()
        if mod and (descr or pid or sn):
            out.append({'mod': mod, 'descr': descr, 'pid': '' if pid in _SIN_DATO else pid,
                        'sn': '' if sn in _SIN_DATO else sn, 'linea': ln})
    return out
