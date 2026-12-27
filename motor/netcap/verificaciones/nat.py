# -*- coding: utf-8 -*-
"""Publicaciones y NAT sin uso (FW-07 y FW-08)."""

import collections
import ipaddress
import re

from ..constantes import EXTERNAL_LIKE, UNKNOWN_DOMAIN
from ..fuentes import PARTE
from ..ipv4 import iface_net, make_net
from ..dominios import iface_domain
from ..politicas.pf_redes import PROPIO, Extremos
from ..politicas.vistas import resolve_network_object
from ..politicas.acp import ACP_PLATFORM
from .ayudas import NOTE_UNKNOWN_DOMAIN, is_external_iface

TOPE = 8   # cuántas direcciones, reglas o motivos se nombran
PF = ('pf', 'edgeos')   # NAT escrito desde la interfaz pública: sin interfaz real
CUALQUIERA = ('any', 'any4')
NOMBRE_RE = re.compile(r'\s*\(([^()]+)\)\s*$')   # 'redes (OBJETO)', como lo escribe la consolidación
DIRECCION_RE = re.compile(r'^\d+(?:\.\d+){1,3}(?:/\S*)?$')
RANGO_RE = re.compile(r'^[\d.]+-[\d.]+$')


# =============================================================================
# DIRECCIONES DE UNA REGLA
# =============================================================================

def _nombrar(items):
    """Los primeros TOPE y cuántos faltan."""
    mas = len(items) - TOPE
    return ', '.join(items[:TOPE]) + (' and %d more' % mas if mas > 0 else '')


def _palabras(texto):
    """Las direcciones y los nombres de un lado; vacío si no trae ninguno."""
    return [x for x in re.split(r'[;,\s{}]+', NOMBRE_RE.sub('', texto or '')) if re.search(r'\w', x)]


def _rango(t):
    """Redes de 'IP-IP'; None si no es un rango legible."""
    a, b = t.split('-', 1)
    try:
        return list(ipaddress.summarize_address_range(ipaddress.IPv4Address(a), ipaddress.IPv4Address(b)))
    except (ValueError, TypeError):
        return None


class Lados(object):
    """Los lados de las reglas de NAT de un equipo: sus direcciones, sus dominios y si dan a la red externa.

    Muchas reglas repiten el mismo grupo y las mismas interfaces: cada respuesta se calcula una sola vez.
    """

    def __init__(self, run, dev):
        self.run = run
        self.dev = dev
        self._pf = Extremos(dev) if dev.platform == 'pfsense' else None   # alias y tablas de otra salida
        self._textos = {}
        self._leidas = {}
        self._redes = {}
        self._dominios = {}
        self._externos = {}
        self._nombres = None
        self._conectadas = [(int(n.network_address), int(n.broadcast_address), rec)
                            for rec in dev.ifaces.values() for n in [iface_net(rec)] if n is not None]

    # --- direcciones ---
    def palabras(self, texto):
        """Lo que responde `_palabras`."""
        if texto not in self._textos:
            self._textos[texto] = _palabras(texto)
        return self._textos[texto]

    def corto(self, texto):
        """El texto de la regla; de una lista larga, sus primeras direcciones y cuántas faltan."""
        palabras = self.palabras(texto)
        if texto.startswith('{') or len(palabras) > TOPE:
            m = NOMBRE_RE.search(texto)
            return _nombrar(palabras) + (' (%s)' % m.group(1) if m else '')
        return texto

    def direcciones(self, texto):
        """(redes, nombres, ilegibles) de un lado: una dirección, una lista, un rango o un objeto.

        Un objeto se resuelve por su nombre: el texto solo enseña sus primeras redes. `nombres` son los que no se resuelven y
        las IPv6, que no tienen dominio propio; `ilegibles`, lo que parece una dirección IPv4 y no lo es, y la lista abierta.
        """
        texto = texto or ''
        if texto not in self._leidas:
            self._leidas[texto] = self._leer(texto)
        return self._leidas[texto]

    def _miembros(self, nombre):
        """Las redes de un objeto o, en pfSense, de un alias o una tabla, que puede venir de otra salida; con ellas, el nombre si
        le falta algo por resolver. None si no se sabe nada."""
        if self._pf is None:
            return resolve_network_object(self.dev, nombre)
        nets = [x for x in self._pf.redes('<%s>' % nombre.strip('<>')) if x != PROPIO]
        si = [x for x in nets if x[:1] != '?']
        return si + [nombre] * (len(si) < len(nets)) if si else None

    def _leer(self, texto):
        redes, nombres, ilegibles = [], [], []

        def leer(t, objetos=True):
            if t.count(':') == 1:
                t = t.split(':')[0]   # IP:puerto de pf
            if t in CUALQUIERA:
                redes.append(make_net('0.0.0.0/0'))
            elif DIRECCION_RE.match(t):
                net = make_net(t)
                (ilegibles if net is None else redes).append(t if net is None else net)
            elif RANGO_RE.match(t):
                nets = _rango(t)
                (ilegibles if nets is None else redes).extend([t] if nets is None else nets)
            else:
                miembros = self._miembros(t) if objetos else None
                for x in miembros or ():
                    leer(x, False)
                if not miembros:
                    nombres.append(t)

        m = NOMBRE_RE.search(texto)
        del_objeto = self._miembros(m.group(1)) if m else None
        for palabra in del_objeto or self.palabras(texto):
            leer(palabra, not del_objeto)
        if texto.count('{') != texto.count('}'):
            ilegibles.append(texto)   # solo llegó una parte de la lista
        return redes, nombres, ilegibles

    def legible(self, texto):
        """True si el lado trae al menos una dirección o un nombre."""
        redes, nombres, _ilegibles = self.direcciones(texto)
        return bool(redes or nombres)

    def ilegible(self, texto):
        """True si el lado no trae nada legible, o si alguna de sus direcciones no se puede leer."""
        return bool(self.direcciones(texto)[2]) or not self.legible(texto)

    def iguales(self, a, b):
        """True si los dos lados dicen lo mismo (identidad), aunque uno lleve /32 o el nombre del objeto."""
        if not self.palabras(a) or not self.palabras(b):
            return False
        return a == b or self.direcciones(a) == self.direcciones(b)

    # --- interfaces ---
    def interfaces(self):
        """Nombres de las interfaces por las que pasa tráfico; sin interfaces capturadas, los de las reglas y el mapa."""
        if self._nombres is None:
            con_nombre = [r for r in self.dev.ifaces.values() if r['nameif']]
            vistos = collections.OrderedDict()
            if con_nombre:
                nombres = [r['nameif'] for r in con_nombre if not r['management_only']]
            else:
                propio = (self.dev.device_id or '').lower()
                nombres = [n.get(k) for n in self.dev.nat for k in ('real_if', 'mapped_if')] + \
                    [z[1] for z in self.run.resolver.zones if z[0] in (propio, '*')]
            for x in nombres:
                if x and x.lower() != 'any':
                    vistos.setdefault(x.lower(), x)
            self._nombres = list(vistos.values())
        return self._nombres

    def externo(self, nombre, otra=''):
        """Lo que responde `lado_externo`."""
        clave = ((nombre or '').lower(), (otra or '').lower())
        if clave[0] != 'any':
            clave = (clave[0], '')
        if clave not in self._externos:
            self._externos[clave] = self._cualquiera(nombre, clave[1]) if clave[0] == 'any' else self._una(nombre)
        return self._externos[clave]

    def _una(self, nombre):
        if not nombre:
            return None, ''
        dom = iface_domain(self.run, self.dev, nombre)[0]
        if is_external_iface(self.run, self.dev, nombre)[0]:
            return True, dom if dom in EXTERNAL_LIKE else 'EXTERNAL'
        return (None, nombre) if dom == UNKNOWN_DOMAIN else (False, dom)

    def _cualquiera(self, nombre, otra):
        lados = [(x, self.externo(x)) for x in self.interfaces() if x.lower() != otra]
        externas = sorted(set(e for _x, (v, e) in lados if v))
        if externas:
            return True, '/'.join(externas)
        dudosas = sorted(x for x, (v, _e) in lados if v is None)
        if dudosas or not lados:
            return None, '/'.join(dudosas[:TOPE]) or nombre
        return False, ''

    # --- dominios ---
    def _de_red(self, red):
        """Dominios que toca una red; UNKNOWN, que es el resto de la red, no cuenta."""
        if red not in self._redes:
            desde, hasta = int(red.network_address), int(red.broadcast_address)
            cercanas = [rec for a, b, rec in self._conectadas if a <= hasta and desde <= b]   # las demás no dicen nada
            doms = self.run.resolver.domains_of(red, cercanas)
            self._redes[red] = frozenset(doms) - {UNKNOWN_DOMAIN, '', None}
        return self._redes[red]

    def dominio(self, texto, interfaz):
        """Dominio de un extremo que puede traer varias redes: vale el de cada una y gana el más sensible.

        La interfaz decide cuando es externa (entre EXTERNAL y THIRD-PARTY no se publica un equipo interno), cuando la red no
        tiene dominio, cuando la red también abarca el suyo o cuando el mapa solo la conoce como externa.
        """
        clave = (texto or '', (interfaz or '').lower())
        if clave not in self._dominios:
            self._dominios[clave] = self._calcular(self.direcciones(texto)[0], interfaz)
        return self._dominios[clave]

    def _calcular(self, redes, interfaz):
        propio = ''
        if interfaz and interfaz.lower() != 'any':
            externo, etiqueta = self.externo(interfaz)
            if externo:
                return etiqueta
            propio = '' if externo is None else etiqueta
        doms = set()
        for red in redes:
            if red.prefixlen == 0:
                continue   # 'any' no dice qué hay detrás: lo dice la interfaz
            suyos = self._de_red(red)
            if propio:
                suyos = suyos - set(EXTERNAL_LIKE)
                suyos = {propio} if propio in suyos or not suyos else suyos
            doms |= suyos
        if not doms:
            return propio or UNKNOWN_DOMAIN
        return min(doms, key=lambda d: (d in EXTERNAL_LIKE, d != 'OT', d != 'OT-DMZ', d))


def lado_externo(run, dev, nombre, otra=''):
    """(True, False o None, etiqueta) de un lado de un NAT: si da a la red externa, y con qué dominio.

    'any' son todas las interfaces menos la del otro lado (`otra`). Una interfaz con IP pública o con la ruta por
    defecto es externa sin mapa. None es que no se sabe: la etiqueta trae las interfaces a las que les falta dominio.
    """
    return Lados(run, dev).externo(nombre, otra)


# =============================================================================
# VERIFICACIONES
# =============================================================================

class Nat(object):
    """FW-07 y FW-08: qué publica el NAT hacia afuera y qué reglas no se usan."""

    def nat(self, dev):
        did = dev.device_id
        if dev.platform == ACP_PLATFORM:
            for c in ('FW-07', 'FW-08'):
                self.cover(did, c, False, 'not applicable: the Access Control Policy PDF has no NAT rules')
            return
        if not dev.nat:
            self.cover(did, 'FW-07', False, 'no NAT rules captured (show nat detail / pfctl -s nat)')
            self.cover(did, 'FW-08', False, 'no NAT rules captured')
            return
        lados = Lados(self.run, dev)
        faltan = [m for m in [self._publicacion(lados, n) for n in dev.nat] if m]
        self._cubrir_nat(dev, 'FW-07', len(faltan), sorted(set(x for m in faltan for x in m)))
        self._nat_sin_uso(dev)

    def _cubrir_nat(self, dev, check, cuantas, motivos):
        partes = ['show nat detail: %s' % x for x in ('cut', 'filtered') if 'nat_' + x in dev.flags]
        if cuantas:
            partes.append('%d NAT %s not evaluated: %s' % (cuantas, 'rule' if cuantas == 1 else 'rules', _nombrar(motivos)))
        self.cover(dev.device_id, check, not partes, PARTE + '; '.join(partes) if partes else 'evaluated')

    def _publicacion(self, lados, n):
        """FW-07 de una regla: da sus hallazgos y devuelve por qué no se pudo evaluar entera (vacío: se pudo)."""
        did = lados.dev.device_id
        obj = '%s %s' % (n['section'], n['line'])
        dentro = n.get('original') or ''
        if n.get('section') in PF:
            dentro = n.get('internal_host') or (n['type'] == 'rdr' and n.get('translated')) or ''
        real_dom = n['real_domain'] = lados.dominio(dentro, n['real_if'])
        if n.get('disabled'):
            return []
        motivos = []
        # 'destination static' escrito desde la interfaz externa: el destino traducido queda expuesto. También con
        # 'unidirectional', que solo impide empezar la conexión desde el destino.
        do, dt = (n.get('dst_original') or '').strip(), (n.get('dst_translated') or '').strip()
        cortada = not do and not dt and ' destination static ' in ' %s ' % n.get('spec', '')
        if cortada or (do or dt) and not lados.iguales(do, dt):
            afuera, etiqueta = lados.externo(n['real_if'], n['mapped_if'])
            host_dom = lados.dominio(dt, n['mapped_if'])
            if afuera is not False and host_dom not in EXTERNAL_LIKE:
                if not lados.palabras(do) or lados.ilegible(dt):
                    motivos.append('address of %s' % obj)
                if afuera is None:
                    motivos.append('no domain for %s' % (etiqueta or obj))
                elif lados.palabras(do) and lados.legible(dt):
                    self.add('FW-07', 'critical' if host_dom == 'OT' else 'high', did, obj,
                             'Destination NAT exposes %s (%s) to %s as %s.' % (lados.corto(dt), host_dom, etiqueta, do),
                             n['ref'], NOTE_UNKNOWN_DOMAIN if host_dom == UNKNOWN_DOMAIN else '')
                    return motivos
        if n['type'] not in ('static', 'rdr') or n.get('one_way') or real_dom in EXTERNAL_LIKE:
            return motivos
        # en rdr la dirección pública es la original; sin ella, la regla vale para toda la interfaz
        publica = (n.get('original') or n['mapped_if']) if n['type'] == 'rdr' else n.get('translated') or ''
        if n['type'] == 'static' and lados.iguales(n.get('original'), publica):
            return motivos
        afuera, etiqueta = lados.externo(n['mapped_if'], n['real_if'])
        if afuera is False:
            return motivos
        if not lados.palabras(publica) or lados.ilegible(dentro):
            motivos.append('address of %s' % obj)
        if afuera is None:
            motivos.append('no domain for %s' % (etiqueta or obj))
        elif lados.palabras(publica) and lados.legible(dentro):
            self.add('FW-07', 'critical' if real_dom == 'OT' else 'high', did, obj, 'NAT %s exposes %s (%s) to %s as %s.'
                     % (n['type'], lados.corto(dentro), real_dom, etiqueta, lados.corto(publica)), n['ref'],
                     NOTE_UNKNOWN_DOMAIN if real_dom == UNKNOWN_DOMAIN else '')
        return motivos

    def _nat_sin_uso(self, dev):
        """FW-08: reglas con sus dos contadores en cero. La apagada y la de un solo sentido no cuentan."""
        did = dev.device_id
        con, sin = [], []
        for n in dev.nat:
            if n.get('translate_hits', '') != '' and n.get('untranslate_hits', '') != '':
                con.append(n)
            elif n.get('section') not in PF and n.get('data_source') != 'config':
                # show nat detail da los contadores de cada regla: la que no los trae no se leyó entera
                sin.append('no counters for %s %s' % (n['section'], n['line']))
        if not con:
            self.cover(did, 'FW-08', False, 'no NAT counters')
            return
        self._cubrir_nat(dev, 'FW-08', len(sin), sin)
        for n in con:
            if n['translate_hits'] == 0 and n['untranslate_hits'] == 0 and not n.get('disabled') and not n.get('one_way'):
                self.add('FW-08', 'low', did, '%s %s' % (n['section'], n['line']),
                         'NAT rule %s %s with no translations in either direction.' % (n['section'], n['line']), n['ref'])
