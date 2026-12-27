# -*- coding: utf-8 -*-
"""Túneles y vecinos caídos: ST-05, ST-06 y ST-07"""

import collections
import re

from .. import fuentes
from ..constantes import CONF_CONFIG
from ..ipv4 import is_ipv4, make_net
from ..parsers.comunes import nombre_iface
from ..util import ref
from .ayudas import ESTABLISHED_SA, SA_PARSERS, _opt, _parse_handshake


ASA = ('cisco_asa', 'cisco_ftd')
# IKE arriba no prueba el túnel: hace falta la SA de IPsec. UP-IDLE ('UI' en la forma breve): hay IKE y ninguna SA de IPsec
_IDLE_RE = re.compile(r'^\s*(?:up-idle|ui)\b', re.I)
_CON_IPSEC = ('parse_crypto_ipsec_sa', 'parse_crypto_session', 'parse_vpn_sessiondb_l2l')
# Lo que sigue a un comando de SA y no deja túneles fuera; con otra cosa ('peer X', 'map X', 'filter ...') solo salen los pedidos
_DE_TODOS_RE = re.compile(r'^(?:\s*(?:det\w*|br\w*|entry|identity|sort\s+\S+|--?(?:noblock|raw|pretty|[nrP])|terse)(?=\s|$))*\s*$', re.I)
_COMANDO_SA_RE = re.compile(r'^(?:.*\sl2l|.*?(?:\bsa|\bses\w*|\s--list-sas|\s-l|\bprint))(?=\s|$)', re.I)
# Conexiones de EdgeOS y VyOS que dicen de quién son: la de otro par y la de los clientes L2TP
_CON_DUENO_RE = re.compile(r'^(?:peer[-_].+[-_]tunnel[-_][^-_]+|remote-access.*)$', re.I)
_CUALQUIERA_RE = re.compile(r'^(?:0\.0\.0\.0(?:/0)?|%?any|::(?:/0)?),?$', re.I)
_VERSION_RE = re.compile(r'\bset (?:(ikev2-profile|ikev2 ipsec-proposal)|(isakmp-profile|(?:ikev1 )?transform-set)) ')

_POR_LINEA_RE = re.compile(r'^[^|]*\|\s*(?!\s|sec|beg|no-more)', re.I)   # un filtro que deja líneas sueltas, sin su sección


def _config_ipsec(dev):
    """Lo que la configuración de Cisco dice de sus túneles. Devuelve (entradas, túneles):
    entradas, {nombre y número del crypto map: {'peers': {par: ref}, 'v': versiones de IKE que declara}};
    túneles con 'tunnel protection ipsec', {interfaz: {'dst': {par: ref}, 'otro': destino que no es una IPv4, 'v', 'shut', 'ref'}}.
    En IOS, 'set transform-set' vale para las dos versiones. Un crypto map sin perfil de IKEv2 es IKEv1 si se declara ISAKMP; si
    no, 'v' queda vacío. Un túnel es de la versión de su perfil, y de IKEv1 si el perfil se ve y no trae el de IKEv2. Si el perfil
    no se ve, no se sabe: 'v' trae las dos y hacen falta las dos salidas."""
    entradas, tuneles, perfiles = collections.OrderedDict(), collections.OrderedDict(), {}
    isakmp = any(re.match(r'^crypto isakmp (?:policy|key|profile)\b', t) for cb in dev.config_blocks for _, t in cb['lines'])
    flexvpn = any(re.match(r'^crypto ikev2 profile default\s*$', t) for cb in dev.config_blocks for _, t in cb['lines'])
    vistos = set()   # los perfiles de IPsec con alguna de sus líneas a la vista

    def version(texto, out):
        m = _VERSION_RE.search(texto + ' ')
        if m and (m.group(1) or dev.platform in ASA or m.group(2) == 'isakmp-profile'):
            out.add(2 if m.group(1) else 1)

    for cb in dev.config_blocks:
        cur = None    # la entrada, el perfil o el túnel de las líneas que siguen
        aqui = collections.OrderedDict()
        for ln, text in cb['lines']:
            s = text.strip()
            if text and not text[0].isspace():
                m = re.match(r'^crypto map (\S+ \d+)\s+(.*)$', s)
                p = re.match(r'^crypto ipsec profile (\S+)', s)
                if m:
                    cur = entradas.setdefault(m.group(1), {'peers': collections.OrderedDict(), 'v': set()})
                    s = m.group(2)   # en ASA, 'set ...' va en la misma línea
                elif p:
                    cur = {'peers': {}, 'v': perfiles.setdefault(p.group(1), set()), 'name': p.group(1)}
                elif re.match(r'^interface \S', s):
                    cur = aqui.setdefault(nombre_iface(s.split()), {'dst': collections.OrderedDict(), 'otro': '', 'multi': False,
                                                                    'prot': None, 'shut': False, 'ref': ref(cb['file'], ln)})
                elif not re.match(r'^(?:set|match|description|reverse-route)\b', s):   # sin sangría siguen siendo de su entrada
                    cur = None
            e = cur
            if s.startswith('set peer ') and (cur is None or 'peers' not in cur):
                # Sin su encabezado (una captura filtrada) no se sabe de qué entrada es: cada línea va por su cuenta
                e = entradas.setdefault('? ' + s, {'peers': collections.OrderedDict(), 'v': set()})
            if e is None:
                continue
            if 'peers' in e:
                version(s, e['v'])
                if s.startswith('set ') and 'name' in e and not _POR_LINEA_RE.search(cb.get('cmd') or ''):
                    vistos.add(e['name'])
                if s.startswith('set peer '):
                    toks = s.split()[2:]
                    for ip in toks:
                        if is_ipv4(ip) or toks[1:2] == ['dynamic'] and ip == toks[0]:   # 'set peer vpn.example.com dynamic', de IOS
                            e['peers'].setdefault(ip, ref(cb['file'], ln))
                continue
            if not text[:1].isspace():
                continue
            m = re.match(r'^tunnel destination (\S+)', s)
            if m and is_ipv4(m.group(1)):
                cur['dst'].setdefault(m.group(1), ref(cb['file'], ln))
            elif m:
                cur['otro'] = m.group(1)
            elif re.match(r'^tunnel protection ipsec\b', s):
                cur['prot'] = s
            elif s.startswith('tunnel mode gre multipoint'):
                cur['multi'] = True
            elif s == 'shutdown':
                cur['shut'] = True
        for name, t in aqui.items():
            if t['prot'] is None:
                continue
            if t['multi']:
                t['dst'] = {}
            a = tuneles.setdefault(name, dict(t, dst=collections.OrderedDict()))
            for ip, r in t['dst'].items():
                a['dst'].setdefault(ip, r)
            a['shut'] = a['shut'] and t['shut']   # con dos copias, basta que en una esté encendido
    for t in tuneles.values():
        m = re.search(r' profile (\S+)', t['prot'])
        perfil = m.group(1) if m else ''
        t['v'] = set(perfiles.get(perfil, ()))
        for v, palabra in ((2, ' ikev2-profile '), (1, ' isakmp-profile ')):
            if palabra in t['prot']:
                t['v'].add(v)
        if not t['v'] and perfil == 'default' and perfil not in vistos and flexvpn:
            t['v'].add(2)   # el perfil de IPsec 'default' de IOS no sale en la configuración y usa el de IKEv2 del mismo nombre
        t['v'] = t['v'] or set([1] if perfil in vistos and dev.platform not in ASA else [1, 2])
    if isakmp and dev.platform not in ASA:
        for e in entradas.values():
            e['v'] = e['v'] or set([1])
    return entradas, tuneles


def _pares_isakmp(dev):
    """'show crypto isakmp sa' de IOS da destino y origen: si el túnel lo inició el otro extremo, el destino es este equipo.
    Deja en 'peer' la dirección que no es suya. Devuelve los id de las filas en que ninguna lo es: ahí valen las dos."""
    propias = set()
    for rec in dev.ifaces.values():
        propias.update(x.split('/')[0] for x in [rec['ipv4'], rec['standby_ip']] + list(rec['secondary']) + list(rec['vip']))
    propias.update(v['local_address'] for v in dev.vpn if v['kind'] in ('ipsec sa', 'ikev2'))
    propias.discard('')
    dudosas = set()
    for v in dev.vpn:
        if v['kind'] != 'ikev1' or not v['local_address'] or v['local_address'] in propias:
            continue
        if v['peer'] in propias:
            v['peer'], v['local_address'] = v['local_address'], v['peer']
        else:
            dudosas.add(id(v))
    return dudosas


def _versiones(dev, c):
    """Las versiones de IKE de las que habla una salida de SA."""
    if c['parser'] == 'parse_crypto_ikev2_sa':
        return (2,)
    if c['parser'] == 'parse_crypto_isakmp_sa' and (dev.platform not in ASA or re.search(r'\bikev1\b', c['command'], re.I)):
        return (1,)
    return (1, 2)


def _pide_parte(c):
    """True si la salida de SA se pidió solo de unos túneles: de los demás no dice nada."""
    return not _DE_TODOS_RE.match(_COMANDO_SA_RE.sub('', c['command'].split('|')[0].strip(), count=1))


def _conexion(v):
    """El nombre de la conexión de una SA de strongSwan; EdgeOS y VyOS 1.3 le ponen 'peer-<par>-tunnel-<n>'."""
    m = re.match(r'^peer[-_](.+)[-_]tunnel[-_][^-_]+$', v['interface'] or '')
    return m.group(1) if m else v['interface'] or ''


def _plano(nombre):
    return re.sub(r'[^a-z0-9]+', '-', nombre.lower()).strip('-')   # VyOS cambia los signos del par en el nombre de la conexión


class _Nombrados(object):
    """Los pares que no se configuran con una IPv4 fija (FQDN, '@id', '0.0.0.0', un nombre) y las SA de cada uno. La SA trae la IP
    del momento: se reconoce por el nombre de su conexión, por la dirección del par o por sus redes."""

    def __init__(self, dev, configurados, direcciones, redes):
        self.direcciones = direcciones
        self.pares = set(p for p in configurados if _CUALQUIERA_RE.match(p) or not is_ipv4(p.split('/')[0]))
        self.de_la_sa = {}        # id de la fila -> sus pares
        self.sin_dueno = False    # hay una SA arriba que no se puede atribuir a nadie
        self.conexiones, vistas = collections.defaultdict(set), set()
        for v in dev.vpn:
            if v['state'] == 'configured' and v['peer'] and v['interface']:
                self.conexiones[v['peer']].add(v['interface'])
        por_nombre, por_plano = collections.defaultdict(set), collections.defaultdict(set)
        for p in configurados:
            for n in self.conexiones.get(p) or [p]:
                por_nombre[n].add(p)
                por_plano[_plano(n)].add(p)
        por_red = collections.defaultdict(set)
        for (p, _n), x in redes.items():
            for red in x:
                por_red[red].add(p)
        con_dueno = set(v['interface'] for v in dev.vpn if v['state'] == 'configured')   # también si de esa conexión no se leyó el par
        for v in dev.vpn if self.pares else ():
            if v['kind'] == 'wireguard' or v['state'] == 'configured':
                continue
            n = _conexion(v)
            duenos = por_nombre.get(n) or por_plano.get(_plano(n)) or set()
            if len(duenos) != 1:
                # 'show crypto isakmp sa' de IOS puede traer al par en la otra dirección
                extremos = {v['peer'], v['local_address']} - {''}
                duenos = set(p for p in configurados if extremos & set([p.split('/')[0]] + direcciones.get(p, [])))
            ajena = not duenos and (v['interface'] in con_dueno or _CON_DUENO_RE.match(v['interface'] or ''))
            if not duenos and not ajena and v['remote_networks']:
                duenos = set.union(*[por_red.get(x, set()) for x in v['remote_networks'].split(';')])
                duenos = duenos if len(duenos) == 1 and duenos <= self.pares else set()
            if duenos:
                self.de_la_sa[id(v)] = duenos & self.pares
                vistas.add(n)
            elif not ajena and ESTABLISHED_SA.search(v['state']):
                self.sin_dueno = True
        self.a_medias = set(p for p in self.pares if self.conexiones.get(p, set()) - vistas)   # una conexión suya no tiene SA

    def en_duda(self, p):
        """True si no ver una SA de ese par no prueba que esté caído: puede ser la que no tiene dueño, o una entrada de pfSense para
        quien llame."""
        return p in self.pares and not self.direcciones.get(p) and (
            self.sin_dueno or bool(self.conexiones.get(p) and _CUALQUIERA_RE.match(p)))


def _solo_ike(v):
    """True si la fila, que está arriba, solo prueba la SA de IKE. En ASA, UP-ACTIVE dice que hay SA hija; en strongSwan se ven
    sus redes; en 'show vpn-sessiondb', el protocolo la nombra."""
    if v['kind'] in ('ikev1', 'ikev2'):
        return not (v['remote_networks'] or 'up-active' in v['state'].lower())
    return v['kind'].startswith('l2l ') and 'ipsec' not in v['kind'].lower()


def _estado_pares(dev, nombrados):
    """(arriba, caídos, sin ver, versiones, con IKE, en duda): los pares con una SA de IPsec, los que una salida muestra sin ella,
    los que salen sin que se vea su estado, las versiones de IKE de las que hay una salida entera, que prueba lo que no trae, los
    que tienen IKE arriba y, de esos, los que ninguna salida dice si tienen SA de IPsec."""
    dudosas = _pares_isakmp(dev)
    cmds = [c for c in dev.commands if c.get('parser') in SA_PARSERS and not c.get('superseded') and not c.get('rejected')]
    arriba, caidos, sesion, sin_ver, a_medias, con_ike, sin_ike = set(), set(), set(), set(), set(), set(), set()
    for v in dev.vpn:
        pares = [v['peer'], v['peer'].split(':')[0]] if v['peer'] else []
        for p in nombrados.de_la_sa.get(id(v), ()):
            pares += [p, p.split('/')[0]]
        if v['kind'] == 'wireguard' or v['state'] == 'configured' or not pares:
            continue
        pares += [v['local_address']] if id(v) in dudosas else []
        f, _sep, ln = v['ref'].rpartition(':')
        c = next((c for c in cmds if c['file'] == f and ln.isdigit() and c['line_start'] <= int(ln) <= c['line_end']), None)
        ike = v['kind'] in ('ikev1', 'ikev2', 'ipsec sa')
        if _IDLE_RE.match(v['state']):
            sesion.update(pares)
            con_ike.update(pares)
        elif ESTABLISHED_SA.search(v['state']):
            (con_ike if _solo_ike(v) else arriba).update(pares)
        elif not v['state'] and ike:
            sin_ver.update(pares)
            a_medias.add(id(c))   # la salida se cortó ahí, o su filtro quitó el estado
        elif v['state'] and not ike:
            sesion.update(pares)
        elif v['state'] and (c is None or c['status'] == 'parsed'):
            # en una salida cortada, otra SA del mismo par puede estar en lo que falta
            (caidos if v['kind'] == 'ipsec sa' else sin_ike).update(pares)
    enteras = [c for c in cmds if c['status'] == 'parsed' and not c.get('filtered') and id(c) not in a_medias and
               not _pide_parte(c)]
    caidos = sesion | ((caidos | (sin_ike - con_ike)) - sin_ver)
    probado = any(c['parser'] in _CON_IPSEC for c in enteras)
    return arriba, caidos, sin_ver, set(x for c in enteras for x in _versiones(dev, c)), con_ike, \
        set() if probado else con_ike - arriba - caidos - sin_ver


def _tuneles_abajo(dev, par):
    """Los túneles de un par que la tabla de EdgeOS 1.x da por caídos y ninguna otra fila por arriba."""
    vistos = [x for v in dev.vpn if v['kind'] == 'ipsec' and v['peer'] == par for x in re.findall(r'tunnel (\S+) (up|down)', v['state'])]
    return sorted(set(n for n, e in vistos if e == 'down') - set(n for n, e in vistos if e == 'up'))


class Vpn(object):
    """Métodos de CheckEngine: Túneles y vecinos caídos: ST-05, ST-06 y ST-07."""

    # --- ST-05 ---
    def _st05(self, dev):
        did = dev.device_id
        wg = [v for v in dev.vpn if v['kind'] == 'wireguard']
        if not wg:
            self.cover(did, 'ST-05', False, 'no wg show')
            return
        times = [_parse_handshake(v['state']) for v in wg]
        # Sin la hora del equipo, el saludo más reciente es solo una cota: los pares que quedan muy atrás de
        # él se reportan, pero de los demás no se sabe, y con un solo par la referencia sería él mismo
        clock = dev.facts.get('clock_dt_utc')
        ref_time = clock or max([x for x in times if x] or [None])
        faltan = []
        if any(v['state'] == '' for v in wg):   # el par sale en 'endpoints', que no dice nada del saludo
            faltan.append('capture wg show all latest-handshakes')
        if ref_time and not clock:
            tz = (dev.facts.get('clock_info') or {}).get('tz')
            faltan.append('time zone %s not recognized: the last handshake is not dated' % tz if tz else
                          'capture date to date the last handshake')
        self.cover(did, 'ST-05', not faltan, fuentes.PARTE + '; '.join(faltan) if faltan else 'evaluated')
        days = _opt(self.run.opts, 'stale_days', 7)
        for v, ts in zip(wg, times):
            obj = '%s %s' % (v.get('interface', ''), v['peer'] or '')
            if v['state'] == 'no handshake':
                self.add('ST-05', 'medium', did, obj.strip(), 'WireGuard peer %s with no handshake.' % obj.strip(), v['ref'])
            elif ts is not None and ref_time is not None and (ref_time - ts).days >= days:
                self.add('ST-05', 'medium', did, obj.strip(), 'WireGuard peer %s with last handshake %s (%s%d days before '
                         'the capture).' % (obj.strip(), ts.strftime('%Y-%m-%d'), '' if clock else 'at least ',
                                            (ref_time - ts).days), v['ref'])

    # --- ST-06 ---
    def _st06(self, dev):
        did = dev.device_id
        es_asa = dev.platform in ASA
        sa_captured = any(c.get('parser') in SA_PARSERS and not c.get('rejected') for c in dev.commands)
        configured = collections.OrderedDict()
        tunnel_groups = collections.OrderedDict()
        for e in dev.cfg.get('vpn_peers', []):
            if e.get('type') in ('ipsec-l2l', None, ''):
                tunnel_groups.setdefault(e['value'], e['ref'])
        entradas, tuneles = _config_ipsec(dev)
        vivos = collections.OrderedDict((k, t) for k, t in tuneles.items() if not t['shut'])
        crypto_peers = collections.OrderedDict()   # los que usa un crypto map o un túnel, también apagado
        for e in entradas.values():
            for ip, r in e['peers'].items():
                crypto_peers.setdefault(ip, r)
                configured.setdefault(ip, r)
        for t in tuneles.values():
            for ip, r in t['dst'].items():
                crypto_peers.setdefault(ip, r)
                if not t['shut']:
                    configured.setdefault(ip, r)
        usos = collections.defaultdict(list)   # par -> [(los pares de esa entrada, versiones de IKE)]
        for e in entradas.values():
            for ip in e['peers']:
                usos[ip].append((list(e['peers']), e['v']))
        for t in vivos.values():
            for ip in t['dst']:
                usos[ip].append(([ip], t['v']))
        disabled_vti = set()
        peer_vti = {}
        direcciones = collections.defaultdict(list)   # VyOS 1.4: el par es un nombre y su IP va aparte
        redes = collections.defaultdict(set)   # EdgeOS y VyOS: (par, túnel) -> sus redes remotas, o 'disable'
        for cb in dev.config_blocks:
            for ln, text in cb['lines']:
                m = re.match(r'^set vpn ipsec site-to-site peer (\S+)', text)
                if m:
                    configured.setdefault(m.group(1).strip("'"), ref(cb['file'], ln))
                    mv = re.search(r'\svti bind (\S+)', text)
                    if mv:
                        peer_vti[m.group(1).strip("'")] = mv.group(1)
                    mv = re.search(r"\sremote-address '?([^\s']+)", text)
                    if mv and is_ipv4(mv.group(1)) and not _CUALQUIERA_RE.match(mv.group(1)):
                        direcciones[m.group(1).strip("'")].append(mv.group(1))
                m = re.match(r"^set vpn ipsec site-to-site peer '?([^\s']+)'? tunnel (\S+) (?:remote (?:prefix|subnet) )?'?([^\s']+)'?\s*$", text)
                if m and ('/' in m.group(3) or m.group(3) == 'disable'):
                    redes[m.group(1), m.group(2)].add(str(make_net(m.group(3)) or m.group(3)))   # la SA trae la red, no '10.21.0.1/16'
                m = re.match(r'^set interfaces vti (\S+) disable\s*$', text)
                if m:
                    disabled_vti.add(m.group(1))
        # En el ASA, ST-06 evalúa los pares de un crypto map; un tunnel-group L2L sin crypto map es huérfano
        self._orphans = []
        if es_asa and (crypto_peers or tunnel_groups):
            self._orphans = [(tg, r) for tg, r in tunnel_groups.items() if tg not in crypto_peers]
        else:
            for tg, r in tunnel_groups.items():
                configured.setdefault(tg, r)
        for v in dev.vpn:
            if v['state'] == 'configured' and v['peer']:
                configured.setdefault(v['peer'], v['ref'])
        nombrados = _Nombrados(dev, configured, direcciones, redes)
        # Túnel deshabilitado administrativamente (EdgeOS: vti con 'disable' ligado al par; Cisco: 'shutdown')
        disabled = [(p, peer_vti[p], configured[p]) for p in list(configured) if peer_vti.get(p) in disabled_vti]
        apagados = [(k, t) for k, t in tuneles.items() if t['shut']]
        # Los pares de config.xml no se leen: los que se conocen salen de swanctl, que no trae los apagados
        en_xml = any(t.strip() == '<phase1>' for cb in dev.config_blocks if cb.get('family') == 'pfsense' for _ln, t in cb['lines'])
        if en_xml:
            self.cover(did, 'ST-09', False, 'the IPsec tunnels of config.xml are not read')
        elif configured or disabled or tuneles:
            self.cover(did, 'ST-09', True, 'evaluated')
        else:
            self.cover(did, 'ST-09', False, 'no configured IPsec peers')
        for p, vti, r in disabled:
            configured.pop(p, None)
            self.add('ST-09', 'informational', did, p, 'IPsec peer %s with tunnel %s administratively disabled '
                     '(set interfaces vti %s disable): not evaluated as "no SA".' % (p, vti, vti), r,
                     conf=CONF_CONFIG)
        for name, t in apagados:
            for p, r in list(t['dst'].items()) or [('', t['ref'])]:
                self.add('ST-09', 'informational', did, p or name, 'IPsec tunnel %s%s administratively disabled (shutdown): not '
                         'evaluated as "no SA".' % (name, ' to peer ' + p if p else ''), r, conf=CONF_CONFIG)
        up, caidos, sin_ver, versiones, con_ike, en_duda = _estado_pares(dev, nombrados)
        # Un par que no se ve en una salida de SA cortada, filtrada o ilegible puede estar en lo que falta
        sin_sa = fuentes.sin_prueba(dev, 'sa')
        # Las salidas pedidas solo de unos túneles, si no hay otra entera
        de_parte = [] if versiones else [c for c in dev.commands if c.get('parser') in SA_PARSERS and c['status'] == 'parsed' and
                                         not c.get('superseded') and _pide_parte(c)]
        if es_asa and (crypto_peers or tunnel_groups):
            self.cover(did, 'ST-08', True, 'evaluated')
            por_nombre = set(v['interface'] for v in dev.vpn if v['kind'].startswith('l2l') and v['interface'])
            for tg, r in self._orphans:
                if tg in up or tg in con_ike or tg in por_nombre:
                    continue  # tiene SA activa (mapa dinámico): no es huérfano
                self.add('ST-08', 'low', did, tg, 'tunnel-group %s (ipsec-l2l) with no crypto map using it%s.'
                         % (tg, '' if sa_captured and not sin_sa and not de_parte else '; no SA output to confirm whether it is in use'), r,
                         conf=CONF_CONFIG)
        else:
            self.cover(did, 'ST-08', False, 'only ASA/FTD with an L2L tunnel-group')
        sin_par = [t for t in vivos.values() if not t['dst']]
        ipv6 = sum(1 for t in sin_par if ':' in t['otro'] and not t['multi'])
        if not configured and not sin_par:
            self.cover(did, 'ST-06', False, 'no IPsec peer to evaluate: administratively disabled (ST-09)' if disabled or apagados
                       else 'no configured IPsec peers' if not en_xml else
                       'the IPsec peers of config.xml are not read: capture swanctl --list-conns' +
                       ('' if sa_captured else ' and swanctl --list-sas'))
            return
        if not sa_captured:
            self.cover(did, 'ST-06', False, 'no SA output (IOS: show crypto isakmp sa or show crypto ikev2 sa, and show crypto '
                       'ipsec sa, ASA: show vpn-sessiondb l2l, EdgeOS: show vpn ipsec sa, pfSense: swanctl --list-sas)')
            return
        dudas = collections.Counter()
        con_sa = collections.defaultdict(set)   # las redes remotas de las SA hijas de cada par, donde se ven
        for v in dev.vpn:
            if v['kind'] in ('ikev1', 'ikev2') and v['remote_networks']:
                for p in {v['peer']} | nombrados.de_la_sa.get(id(v), set()):
                    con_sa[p].update(v['remote_networks'].split(';'))

        def con_su_sa(p, x):
            """True si el par tiene una SA de esas redes, o de una parte de ellas que ningún otro túnel suyo pide: al negociar pueden
            quedar más chicas."""
            otras = set.union(*[y for (q, _n), y in redes.items() if q == p])
            amplias = [r for r in map(make_net, x) if r]
            return bool(x & con_sa[p]) or any(s.prefixlen > r.prefixlen and s.subnet_of(r) for s in map(make_net, con_sa[p] - otras)
                                              if s for r in amplias)
        dudas['red'] = sum(1 for (p, _n), x in redes.items() if p in con_sa and 'disable' not in x and not con_su_sa(p, x))

        def duda(p, v):
            """Por qué no se sabe si el par, que no se vio arriba, está caído; None si una salida lo muestra o prueba que no está."""
            if p in caidos:
                return None
            if p.split('/')[0] in en_duda:
                return 'ike'
            if sin_sa:
                return 'output'   # ya la nombra sin_sa
            if de_parte and p.split('/')[0] not in sin_ver:
                return 'parte'
            if p.split('/')[0] in sin_ver or not versiones:
                return 'state'
            if nombrados.en_duda(p):
                return 'nombre'
            return (min(v - versiones), len(v)) if v - versiones else None

        for peer, r in configured.items():
            corto = peer.split('/')[0]
            # Basta un par de cada entrada (primario o de respaldo); el mismo par en otra entrada se mira aparte
            caidas = [(pares, v) for pares, v in usos.get(peer) or [([peer], set())] if not any(
                x in up or x in en_duda and corto not in en_duda for x in pares)]
            abajo = _tuneles_abajo(dev, corto)
            if (peer in up or corto in up) and abajo:
                self.add('ST-06', 'medium', did, peer, 'IPsec peer %s with tunnel %s down in the captured output; another tunnel '
                         'of the same peer is up.' % (peer, ', '.join(abajo)), r)
            if peer in up or corto in up or not caidas:
                dudas['nombre'] += peer in nombrados.a_medias
                continue
            v = set.union(*[x for _, x in caidas]) if all(x for _, x in caidas) else set()
            porque = duda(peer, v)
            # Con respaldo, la entrada está caída si lo están todos sus pares
            if porque is None and all(any(duda(x, v) for x in pares) for pares, _ in caidas):
                porque = 'backup'
            if porque is not None:
                dudas[porque] += 1
                continue
            self.add('ST-06', 'medium', did, peer, ('IPsec peer %s configured with IKE up but no IPsec SA in the captured output.'
                                                   if corto in con_ike else
                                                   'IPsec peer %s configured with no established SA in the captured output.') % peer, r)
        ike1 = 'show crypto %s sa' % ('ikev1' if es_asa else 'isakmp')
        otros = [texto % (n, '' if n == 1 else 's') for n, texto in (
            (len(sin_par) - ipv6, '%d tunnel%s without a fixed peer'), (ipv6, '%d tunnel%s with an IPv6 peer, not read'),
            (dudas['ike'], '%d peer%s with IKE up and no IPsec SA seen' + (
                ': capture show crypto ipsec sa' if entradas or tuneles or es_asa else '')),
            (dudas['red'], '%d configured tunnel%s with no IPsec SA seen, on a peer that is up'),
            (dudas['parte'], '%d peer%s not seen: ' + '%s lists only the tunnels that were asked for' % (
                de_parte[0]['command'].split('|')[0].strip()[:60].replace('%', '%%') if de_parte else '')),
            (dudas['nombre'], '%d peer%s without a fixed address, not matched to an SA in the output'),
            (dudas['state'], '%d peer%s without the state of its SA in the output'),
            (dudas['backup'], '%d peer%s with no SA whose backup peer was not seen'),
            (dudas[1, 1], '%d IKEv1 peer%s: capture ' + ike1), (dudas[2, 1], '%d IKEv2 peer%s: capture show crypto ikev2 sa'),
            (dudas[1, 2], '%d peer%s that may use IKEv1: capture ' + ike1),
            (dudas[2, 2], '%d peer%s that may use IKEv2: capture show crypto ikev2 sa')) if n]
        if otros:
            self.cover(did, 'ST-06', False, fuentes.PARTE + '; '.join(otros))   # settle suma las salidas cortadas o filtradas
        else:
            self.cover(did, 'ST-06', not sin_sa, sin_sa or 'evaluated')

    # --- ST-07 ---
    def _st07(self, dev):
        did = dev.device_id
        bgp = [n for n in dev.neighbors if n['protocol'] == 'bgp' and (n.get('drops') != '' and
                                                                        n.get('drops') is not None or n.get('last_reset'))]
        if not bgp:
            self.cover(did, 'ST-07', False, 'no show ip bgp neighbors (detail)')
            return
        self.cover(did, 'ST-07', True, 'evaluated')
        limit = _opt(self.run.opts, 'bgp_drops', 10)
        for n in bgp:
            drops = n.get('drops')
            why = []
            if isinstance(drops, int) and drops > limit:
                why.append('%d dropped connections (threshold %d)' % (drops, limit))
            lr = n.get('last_reset') or ''
            notif = n.get('notification') or ''
            admin = re.search(r'administrative|admin(?:istratively)? (?:reset|shutdown)|cease/admin', lr + ' ' + notif,
                              re.I)
            if (re.search(r'notification|error|hold time expired', lr, re.I) or notif) and not admin:
                direction = ('notification sent' if re.search(r'notification sent', lr, re.I) else
                             'notification received' if re.search(r'notification received', lr, re.I) else '')
                part = 'last reset %s' % lr
                if notif:
                    part += '; message: %s' % notif
                if direction:
                    part += ' (%s)' % direction
                why.append(part)
            if why:
                self.add('ST-07', 'medium', did, n['neighbor_ip'], 'Unstable BGP neighbor %s: %s.'
                         % (n['neighbor_ip'], '; '.join(why)), n['ref'])
