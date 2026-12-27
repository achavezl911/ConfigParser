# -*- coding: utf-8 -*-
"""Dónde se usa una ACL y qué interfaz externa no tiene ninguna (FW-11 y FW-12)."""

import collections
import re

from ..util import ref
from ..fuentes import PARTE

# Palabras tras las que el nombre siguiente es de una ACL. Bastan para un nombre dudoso: un número, o un nombre que la
# configuración también da a otra cosa (interfaz, objeto, política…).
TRAS_ACL = frozenset(['access-group', 'access-class', 'address', 'next-hop', 'route-source', 'list', 'access-list',
                      'value', 'filter', 'traffic-filter', 'distribute-list', 'boundary', 'access', 'ro', 'rw', 'acl',
                      'network-acl', 'vpn-filter', 'neighbor-filter', 'rx'])
# Palabras tras las que el nombre siguiente es de otra cosa: nunca es un uso de la ACL. Una línea que empieza con una
# de ellas define o nombra esa otra cosa.
TRAS_OTRO = frozenset([
    'interface', 'nameif', 'object', 'object-group', 'network-object', 'group-object', 'service-object', 'port-object',
    'network', 'service', 'vlan', 'vrf', 'zone', 'zone-pair', 'zone-member', 'member', 'username', 'user', 'group',
    'user-group', 'group-policy', 'default-group-policy', 'tunnel-group', 'server', 'aaa-server', 'server-group',
    'authentication-server-group', 'accounting-server-group', 'authorization-server-group', 'route-map', 'class-map',
    'policy-map', 'class', 'policy', 'service-policy', 'match-any', 'match-all', 'map', 'dynamic-map', 'prefix-list',
    'filter-list', 'community-list', 'extcommunity-list', 'url-list', 'dialer-list', 'priority-list', 'queue-list',
    'pool', 'address-pool', 'address-pools', 'default-domain', 'split-dns', 'domain-name', 'trustpoint', 'profile',
    'proposal', 'ipsec-proposal', 'transform-set', 'keyring', 'key', 'chain', 'key-chain', 'context', 'time-range',
    'peer-group', 'neighbor', 'hostname', 'applet', 'instance'])
# En 'ntp access-group peer 10' o 'ip http access-class ipv4 10' hay una palabra entre la orden y la ACL
_INTERMEDIAS = frozenset(['name', 'peer', 'serve', 'serve-only', 'query-only', 'ipv4', 'ipv6'])
_LISTA_MATCH = frozenset(['address', 'next-hop', 'route-source'])
_TEXTO_LIBRE_RE = re.compile(r'^(?:description|remark|name|names|banner|alias|nameif|hostname|interface|no|'
                             r'(?:mac|ipv6|arp) access-list|ip as-path|'
                             r'snmp-server (?:location|contact|chassis-id))\b', re.I)
_NOTAS = ('description', 'remark', 'banner')
_COLA_LIBRE_RE = re.compile(r'\s(?:description|remark)\s.*$', re.I)
_PARES_RE = re.compile(r'^((?:nat|static|global)\s*)\([^()]*\)', re.I)
# Órdenes de IOS que abren un texto de varias líneas, hasta que vuelve a salir el delimitador
_ABRE_TEXTO_RE = re.compile(r'^(banner\s+\S+|menu\s+\S+\s+title|aaa authentication (?:banner|fail-message)|'
                            r'(?:vacant|refuse)-message)\s+(\^C|\x03)(.*)$', re.I)
# Aviso cuyo delimitador se perdió al limpiar los caracteres de control, o es otro ('#', que también puede ser texto)
_SIN_DELIMITADOR_RE = re.compile(r'^(banner\s+\S+)(?:\s+[^\w\s])?$', re.I)
# 'access-list X' y 'ip access-list X' que no definen una lista
_NO_ES_LISTA = frozenset(['alert-interval', 'deny-flow-max', 'compiled', 'dynamic-extended', 'hardware', 'rate-limit'])
_NO_ES_LISTA_IP = frozenset(['logging', 'log-update', 'helper', 'persistent', 'match-local-traffic', 'resequence'])
_ASA = ('cisco_asa', 'cisco_ftd')
_SIN_FILTRO_IP = ('ethertype', 'webtype')


def nombres_y_usos(dev):
    """Nombres de ACL definidos y líneas de la configuración que las usan: ({nombre: ref}, {nombre: [ref]}).

    Toda mención del nombre como palabra suelta es un uso, salvo tras una palabra que nombra otra cosa (TRAS_OTRO), en
    el par de interfaces de 'nat (X,Y)' o en texto libre. Un nombre dudoso exige además que la palabra anterior remita
    a una ACL. Deja en dev.cfg['_acl_kinds'] la clase de cada una y en dev.cfg['_fw11_parte'] el motivo de cobertura
    si no se sabe dónde termina un aviso ('' si todo se leyó).
    """
    defined = collections.OrderedDict()
    refs = collections.defaultdict(list)
    kinds = {}
    lines = []
    sin_cierre = []
    for cb in dev.config_blocks:
        if cb.get('family') not in ('cisco', None):
            continue
        texto, abiertos = (set(), []) if dev.platform in _ASA else _textos(cb['lines'])
        sin_cierre.extend('"%s" (%s)' % (orden, ref(cb['file'], ln)) for ln, orden in abiertos)
        for ln, text in cb['lines']:
            if ln in texto:
                continue
            s = text.strip()
            toks = s.split()
            if len(toks) >= 2 and toks[0] == 'access-list':
                if toks[1] in _NO_ES_LISTA:
                    continue
                defined.setdefault(toks[1], ref(cb['file'], ln))
                if toks[1].isdigit() and (1 <= int(toks[1]) <= 99 or 1300 <= int(toks[1]) <= 1999):
                    kinds[toks[1]] = 'standard'
                elif len(toks) > 2 and toks[2] == 'standard':
                    kinds[toks[1]] = 'standard'
            elif toks[:2] == ['ip', 'access-list'] and len(toks) >= 4:
                if toks[2] in _NO_ES_LISTA_IP:
                    continue
                defined.setdefault(toks[3], ref(cb['file'], ln))
                kinds[toks[3]] = toks[2]
            elif toks:
                lines.append((s, ref(cb['file'], ln)))
    dev.cfg['_acl_kinds'] = kinds
    dev.cfg['_fw11_parte'] = PARTE + 'it is not known where the text of %s ends; its lines were read as configuration, ' \
        'so an ACL named in it counts as used' % ', '.join(sin_cierre) if sin_cierre else ''
    partidas = [(_palabras(s), r) for s, r in lines if not s.startswith('!')]
    otros = _nombres_de_otros(p for p, _r in partidas)
    for toks, r in partidas:
        if not toks or _TEXTO_LIBRE_RE.match(' '.join(toks[:2])):
            continue
        low = [x.lower() for x in toks]
        for i, tok in enumerate(toks):
            if i and tok in defined and _es_uso(toks, low, i, otros):
                refs[tok].append(r)
    return defined, refs


def _textos(lineas):
    """Líneas de los avisos y demás textos de IOS: (números de línea, [(línea, orden)] de los que no se cierran).

    Si el delimitador no vuelve a salir, o antes empieza otro texto, no se sabe dónde termina: solo cuenta la línea que
    lo abre, y lo que sigue se lee como configuración. No vale para un ASA, donde cada línea del aviso lleva su orden.
    """
    dentro = set()
    abiertos = []
    cola = []   # líneas del texto abierto; la primera es la orden
    orden = fin = ''
    for ln, text in lineas:
        s = text.strip()
        m = _ABRE_TEXTO_RE.match(s)
        if m:
            if cola:
                abiertos.append((cola[0], orden))
            orden, fin = m.group(1), m.group(2).upper()
            dentro.add(ln)
            cola = [] if fin in m.group(3).upper() else [ln]
        elif not cola and _SIN_DELIMITADOR_RE.match(s):
            abiertos.append((ln, _SIN_DELIMITADOR_RE.match(s).group(1)))
        elif cola:
            cola.append(ln)
            if fin in s.upper():
                dentro.update(cola)
                cola = []
    if cola:
        abiertos.append((cola[0], orden))
    return dentro, abiertos


def _palabras(s):
    """Palabras de una línea, sin la descripción que lleve al final ni el par de interfaces de nat, static y global."""
    return re.split(r'[\s,]+', _PARES_RE.sub(r'\1', _COLA_LIBRE_RE.sub('', s)).strip())


def _nombres_de_otros(lineas):
    """Nombres que la configuración da a algo que no es una ACL."""
    out = set()
    for toks in lineas:
        low = [x.lower() for x in toks]
        if low[0] in _NOTAS:
            continue
        if low[0] in TRAS_OTRO:
            out.update(toks[1:])
        else:
            out.update(b for a, b in zip(low, toks[1:]) if a in TRAS_OTRO)
    return out


def _es_uso(toks, low, i, otros):
    """True si la palabra i de la línea, que es el nombre de una ACL, la usa."""
    prev = low[i - 1]
    if prev == 'value' and i > 1 and low[i - 2] in TRAS_OTRO:
        prev = low[i - 2]   # 'address-pools value X' es un grupo de direcciones; 'vpn-filter value X', una ACL
    if prev in TRAS_OTRO:
        return False
    if prev in TRAS_ACL or prev.endswith('-list'):
        return True
    if low[0] == 'match' and 'prefix-list' not in low and _LISTA_MATCH.intersection(low[:i]):
        return True   # 'match ip address 101 102': todas las de la lista
    if prev in _INTERMEDIAS and ('access-group' in low[:i] or 'access-class' in low[:i]):
        return True
    if prev == 'match' and low[0] == 'aaa':
        return True
    if i > 2 and low[i - 2] == 'rp-address':   # 'pim rp-address IP ACL'
        return True
    if low[:2] == ['snmp-server', 'community'] and i > 2 and i == len(low) - 1 and prev != 'view':
        return True
    # Un número o un nombre compartido está en muchas líneas que no hablan de la ACL
    return not (toks[i].isdigit() or toks[i] in otros or low[0] in TRAS_OTRO)


def sin_acl_de_entrada(run, dev):
    """Interfaces de datos del ASA sin ninguna ACL de entrada (FW-12), en el orden de la configuración.

    Cuenta la que toma su IPv4 por DHCP o PPPoE ('ip_dynamic'): suele ser la externa. También las que pasan tráfico sin IPv4
    propia: con IPv6, o en un puente ('bridge-group'; hasta la 8.3, todas las de un equipo transparente). La ACL del BVI
    vale para las de su puente. No protegen una interfaz las ACL ethertype o webtype, que no filtran IP, ni las aplicaciones
    'control-plane' (meta['cp_only']), que solo filtran el tráfico hacia el propio equipo. run no se usa hoy: FW-12 vale para todo dominio.
    """
    otra_clase = set(r['acl'] for r in dev.acl_rows if r.get('acl_kind') in _SIN_FILTRO_IP)
    con_acl = set()
    for name, meta in dev.acl_meta.items():
        solo_control = meta.get('cp_only', meta.get('control_plane'))
        if name in otra_clase or solo_control is True:
            continue
        for a in meta.get('applied', []):
            if a in (solo_control or ()):
                continue
            if a == 'global':
                return []
            if a.startswith('in:'):
                con_acl.add(a[3:].lower())
    puentes = set(rec['bridge_group'] for rec in dev.ifaces.values() if rec.get('bridge_group'))
    con_bvi = set(rec['interface'].lower() for rec in dev.ifaces.values() if rec['nameif'].lower() in con_acl)
    return [rec for rec in dev.ifaces.values()
            if rec['nameif'] and not rec['management_only'] and not rec.get('cfg_shutdown') and
            (rec['ipv4'] or rec.get('ip_dynamic') or rec.get('ipv6_on') or rec.get('bridge_group') or
             rec.get('transparente') and not puentes) and
            rec['nameif'].lower() not in con_acl and 'bvi%s' % rec.get('bridge_group') not in con_bvi]
