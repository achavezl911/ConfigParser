# -*- coding: utf-8 -*-
"""Extremos y puertos de una regla de pf: alias, tablas, interfaces, listas y negación."""

import ipaddress
import re

from ..constantes import PORT_NAMES
from ..ipv4 import iface_net, is_ipv4, make_net
from ..modelo import iface_key


# =============================================================================
# EXTREMOS Y PUERTOS DE UNA REGLA DE pf
# =============================================================================

ANY = 'any'
PROPIO = 'self'            # una dirección del propio cortafuegos: no es ninguna de las redes que protege
TOPE_COMBINACIONES = 512
TOPE_COMPLEMENTO = 4096    # redes en que se parte, como mucho, un extremo negado
PUERTO_MAX = 65535

# Nombres de puerto con que pfctl escribe las reglas (/etc/services de FreeBSD), en minúsculas [de memoria: SUPUESTOS].
# Mandan sobre constantes.PORT_NAMES, que son los de Cisco y completan los que valen igual en los dos.
PF_SERVICES = {
    # industriales
    'iso-tsap': 102, 'asa-appl-proto': 502, 'mbap': 502, 'mbap-s': 802, 'ff-annunc': 1089, 'ff-fms': 1090, 'ff-sm': 1091,
    'ethernet-ip-s': 2221, 'ethernet-ip-1': 2222, 'ethernet/ip-1': 2222, 'iec-104': 2404, 'opcua-tcp': 4840, 'opcua-tls': 4843,
    'iec-104-sec': 19998, 'dnp-sec': 19999, 'profinet-rt': 34962, 'profinet-rtm': 34963, 'profinet-cm': 34964,
    'ethercat': 34980, 'ethernet-ip-2': 44818, 'ethernet/ip-2': 44818, 'bacnet': 47808,
    # acceso remoto y archivos
    'shell': 514, 'printer': 515, 'ntalk': 518, 'ipp': 631, 'rsync': 873, 'ftps-data': 989, 'ftps': 990, 'telnets': 992,
    'socks': 1080, 'nfsd': 2049, 'iscsi': 860, 'iscsi-target': 3260, 'svn': 3690, 'rfb': 5900, 'vnc-server': 5900,
    'pcanywheredata': 5631, 'pcanywherestat': 5632, 'wsman': 5985, 'wsmans': 5986, 'x11': 6000, 'jetdirect': 9100,
    'pdl-datastream': 9100,
    # web
    'squid': 3128, 'fcp-addr-srvr1': 5500, 'http-alt': 8080, 'webcache': 8080, 'https-alt': 8443, 'pcsync-https': 8443,
    # correo y mensajes
    'imap': 143, 'smtps': 465, 'submissions': 465, 'nntps': 563, 'submission': 587, 'imaps': 993, 'pop3s': 995, 'mqtt': 1883,
    'sip-tls': 5061, 'xmpp-client': 5222, 'xmpp-server': 5269, 'amqps': 5671, 'amqp': 5672, 'secure-mqtt': 8883,
    # dominio de Windows, directorio e identidad
    'kerberos': 88, 'kerberos-sec': 88, 'epmap': 135, 'loc-srv': 135, 'kpasswd': 464, 'kpasswd5': 464, 'kerberos-adm': 749,
    'kerberos-iv': 750, 'radius': 1812, 'radius-acct': 1813, 'msft-gc': 3268, 'msft-gc-ssl': 3269,
    # bases de datos
    'ms-sql-s': 1433, 'ms-sql-m': 1434, 'oracle': 1521, 'ncube-lm': 1521, 'mysql': 3306, 'postgresql': 5432,
    # red y administración
    'rpcbind': 111, 'auth': 113, 'smux': 199, 'svrloc': 427, 'router': 520, 'ripng': 521, 'ldp': 646, 'openvpn': 1194,
    'l2f': 1701, 'l2tp': 1701, 'h323gatestat': 1719, 'h323hostcall': 1720, 'ssdp': 1900, 'hsrp': 1985, 'cisco-sccp': 2000,
    'stun': 3478, 'ipsec-nat-t': 4500, 'ipsec-msft': 4500, 'sae-urn': 4500, 'mdns': 5353, 'syslog-tls': 6514,
    'zabbix-agent': 10050, 'zabbix-trapper': 10051, 'nicname': 43,
}

IF_PROPIA_RE = re.compile(r'^(wan|lan|opt\d+)ip$')   # config.xml: wanip es la dirección de la interfaz wan
RANGO_IP_RE = re.compile(r'^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)$')


def _es_ipv6(t):
    return ':' in t and bool(re.match(r'^!?[0-9A-Fa-f:.]+(?:%\w+)?(?:/\d+)?$', t))


def _unicos(valores):
    return list(dict.fromkeys(valores))


def _lista(t):
    """Elementos de una lista '{ a, b }' de pf."""
    return [x for x in re.split(r'[\s,]+', re.sub(r'!\s+', '!', t.strip('{} '))) if x]


def _tramos(nets):
    """Redes -> [(inicio, fin)] ordenados, sin traslapes."""
    out = []
    for a, b in sorted((int(n.network_address), int(n.broadcast_address)) for n in nets):
        if out and a <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def _resta(net, fuera, tope=TOPE_COMPLEMENTO):
    """Lo que queda de una red al quitarle otras, como redes; None si son más de las que se pueden revisar."""
    a, fin = int(net.network_address), int(net.broadcast_address)
    out = []
    for x, y in _tramos(fuera) + [[fin + 1, fin + 1]]:
        if y < a:
            continue
        if x > a:
            out.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(a), ipaddress.IPv4Address(min(x - 1, fin))))
            if len(out) > tope:
                return None
        a = y + 1
        if a > fin:
            break
    return out


class Extremos(object):
    """Resuelve los extremos y los puertos de las reglas de pf de un equipo. Se arma una vez por equipo.

    Una red sale como '192.0.2.0/24'; todas, como 'any'; la dirección del propio cortafuegos, como 'self'; lo que no se
    pudo resolver, como '?texto': nunca desaparece ni pasa por any."""

    def __init__(self, dev):
        tablas, partes, alias, alias_puertos = {}, {}, {}, {}
        for o in dev.objects:
            if o['kind'] == 'pf table':
                donde = partes if o.get('partial') else tablas
            elif o['kind'].startswith('alias'):
                donde = alias_puertos if 'port' in o['kind'] else alias
            else:
                continue
            donde.setdefault(o['name'], []).append(o['members'])
        # Lo que pf tiene cargado (la tabla) gana a lo escrito (el alias): trae resueltos los nombres de DNS. De una tabla
        # a medias vale lo que se ve, y se sabe que falta el resto. Dos copias se unen: el orden de los archivos no cuenta.
        self.enteras = set(tablas)
        for name, copias in partes.items():
            if name not in tablas:
                tablas[name] = copias + alias.get(name, []) + [['?<%s>' % name]]
        self.grupos = dict((k, self._unidas(v)) for k, v in list(alias.items()) + list(tablas.items()))
        self.grupos_puertos = dict((k, self._unidas(v)) for k, v in alias_puertos.items())
        self.ifaces = {}
        for ident, fisica in (dev.facts.get('pf_ifaces') or {}).items():
            if iface_key(fisica) in dev.ifaces:
                self.ifaces.setdefault(ident.lower(), dev.ifaces[iface_key(fisica)])
        for campo in ('interface', 'nameif'):
            for rec in dev.ifaces.values():
                if rec[campo]:
                    self.ifaces.setdefault(rec[campo].lower(), rec)
        self.propias = set()
        for rec in dev.ifaces.values():
            for t in [rec['ipv4']] + rec['secondary'] + rec['vip']:
                ip = (t or '').split('/')[0].strip()
                if is_ipv4(ip):
                    self.propias.add(ip)
        self.hechas = {}

    @staticmethod
    def _unidas(copias):
        return copias[0] if len(copias) == 1 else sorted(set(m for c in copias for m in c))

    @staticmethod
    def _miembros(name, grupos):
        """Miembros de un grupo con los de los grupos que contiene. Cada uno se abre una vez: el que se contiene a sí
        mismo no agrega nada."""
        out, vistos, faltan = [], {name}, [name]
        while faltan:
            for m in grupos[faltan.pop(0)]:
                if m not in grupos:
                    out.append(m)
                elif m not in vistos:
                    vistos.add(m)
                    faltan.append(m)
        return _unicos(out)

    # --- direcciones ---
    def redes(self, texto):
        """Un extremo de una regla como lista de redes."""
        t = (texto or '').strip()
        if t not in self.hechas:
            self.hechas[t] = _unicos(self._redes(t)) or ['?' + t]
        return list(self.hechas[t])

    def _redes(self, t):
        if t.startswith('!'):
            return self._negada(t)
        if t.startswith('{'):
            return self._ipv4([y for x in _lista(t) for y in self.redes(x)])
        if t.startswith('<'):
            return self._con_nombre(t.strip('<>')) or ['?' + t]
        if t.startswith('('):
            return self._interfaz(t.strip('()'), True) or ['?' + t]
        return self._literal(t) or self._con_nombre(t) or self._interfaz(t, False) or ['?' + t.lstrip('?')]

    @staticmethod
    def _ipv4(nets):
        """Una IPv6 en una lista no cuenta para IPv4, como en los grupos del ASA; si todas lo son, no hay nada leído."""
        return [n for n in nets if not (n.startswith('?') and _es_ipv6(n[1:]))] or nets

    def _literal(self, t):
        """any, una dirección, una red o un rango; [] si no es nada de eso."""
        if t in (ANY, '0.0.0.0/0'):
            return [ANY]
        m = RANGO_IP_RE.match(t)
        if m:
            try:
                return [str(n) for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(m.group(1)),
                                                                          ipaddress.IPv4Address(m.group(2)))]
            except ValueError:
                return []
        net = make_net(t) if re.match(r'^\d+\.\d+\.\d+\.\d+(?:/\d+)?$', t) else None
        if net is None:
            return []
        return [PROPIO if net.prefixlen == 32 and str(net.network_address) in self.propias else str(net)]

    def _con_nombre(self, name):
        """Una tabla o un alias; [] si no está en la captura."""
        if name not in self.grupos:
            return []
        si, no = [], []
        for m in self._miembros(name, self.grupos):
            nets = self._literal(m.lstrip('!')) or ['?' + m.lstrip('?')]
            if m.startswith('!') and not nets[0].startswith('?'):
                no += nets
            else:
                si += nets
        return self._ipv4(self._excepciones(name, si, no))

    def _excepciones(self, name, si, no):
        """'!red' dentro de una tabla es una excepción: en pf gana la red más específica."""
        dentro = {}   # red -> sus excepciones
        presentes = set(si)
        for n in (make_net(x) for x in no if x not in (ANY, PROPIO)):
            for largo in range(n.prefixlen):
                t = str(n.supernet(new_prefix=largo)) if largo else ANY
                if t in presentes:
                    dentro.setdefault(t, []).append(n)
        out = []
        for t in si:
            queda = _resta(make_net('0.0.0.0/0' if t == ANY else t), dentro[t]) if t in dentro else [t]
            out += ['?<%s>' % name] if queda is None else [str(n) for n in queda]
        return out

    def _negada(self, t):
        """'!x': todo menos x. Si algo de x no se sabe, tampoco se sabe lo que queda."""
        fuera = []
        for n in self.redes(t[1:]):
            if n == PROPIO:
                fuera += [make_net(ip) for ip in self.propias]
            else:
                fuera.append(None if n == ANY or n.startswith('?') else make_net(n))
        queda = _resta(make_net('0.0.0.0/0'), fuera) if fuera and None not in fuera else None
        return [str(n) for n in queda] if queda else ['?' + t]

    def _interfaz(self, t, dinamica):
        """Una interfaz por su nombre físico, el de config.xml (lan, opt1) o el visible. 'lan' es su red; '(igb1)' y
        'lanip', su dirección, que es del cortafuegos; '(igb1:network)', su red; 'self', todas las direcciones."""
        base, *mods = t.split(':')
        base = base.lower()
        if set(mods) - {'network', '0'}:
            return []   # ':peer' y ':broadcast' no son direcciones que la captura diga
        if base == PROPIO:
            return self._red_de(self.ifaces.values()) if 'network' in mods else [PROPIO]
        rec = self.ifaces.get(base)
        if 'network' in mods or rec is not None and not dinamica:
            return self._red_de([rec] if rec is not None else [])
        return [PROPIO] if dinamica or IF_PROPIA_RE.match(base) else []

    @staticmethod
    def _red_de(recs):
        nets = []
        for rec in recs:
            nets.append(iface_net(rec))
            nets += [make_net(x) for x in rec['secondary'] if '/' in x]
        return _unicos(str(n) for n in nets if n is not None)

    # --- puertos ---
    def puertos(self, texto):
        """Un puerto de una regla como lista de 'N' o 'A-B'; '' = cualquiera; '?texto' lo que no se resuelve."""
        t = (texto or '').strip()
        if t in ('', ANY):
            return ['']
        if t.startswith('{'):
            return _unicos(y for x in _lista(re.sub(r'=\s*', '', t)) for y in self.puertos(x)) or ['?' + t]
        if t in self.grupos_puertos:
            return _unicos(y for x in self._miembros(t, self.grupos_puertos) for y in self._rango(x) or ['?' + x]) or ['?' + t]
        return self._rango(t) or ['?' + t.lstrip('?')]

    def _rango(self, t):
        """'502', '8000:8010', '!= 443', '5000><6000' (entre los dos, sin ellos) o '5000<>6000' (fuera de los dos)."""
        m = re.match(r'^(\d+)()\s*-\s*(\d+)$', t) or re.match(r'^([^\s<>:=!]+)\s*(><|<>|:)\s*([^\s<>:=!]+)$', t)
        if m:
            a, b = self._puerto(m.group(1)), self._puerto(m.group(3))
            if a is None or b is None:
                return []
            pares = {'><': [(a + 1, b - 1)], '<>': [(0, a - 1), (b + 1, PUERTO_MAX)]}.get(m.group(2), [(a, b)])
        else:
            m = re.match(r'^(!=|<=|>=|=|<|>|)\s*([^\s<>=!]+)$', t)
            n = self._puerto(m.group(2)) if m else None
            if n is None:
                return []
            pares = {'!=': [(0, n - 1), (n + 1, PUERTO_MAX)], '<': [(0, n - 1)], '<=': [(0, n)], '>': [(n + 1, PUERTO_MAX)],
                     '>=': [(n, PUERTO_MAX)]}.get(m.group(1), [(n, n)])
        return ['%d' % a if a == b else '%d-%d' % (a, b) for a, b in pares if a <= b]

    @staticmethod
    def _puerto(t):
        t = t.lower()
        n = int(t) if t.isdigit() else PF_SERVICES.get(t, PORT_NAMES.get(t))
        return n if n is not None and n <= PUERTO_MAX else None


def redes(dev, texto):
    """Redes de un extremo de una regla de pf (Extremos.redes)."""
    return Extremos(dev).redes(texto)


def puertos(dev, texto):
    """Puertos de una regla de pf (Extremos.puertos)."""
    return Extremos(dev).puertos(texto)


def protocolos(texto):
    """'tcp/udp' (config.xml) y 'tcp udp' (una lista) son dos protocolos; '' es cualquiera."""
    return _unicos(x for x in re.split(r'[\s,/{}]+', (texto or '').strip().lower()) if x and x != ANY) or ['']


def _peso(valor):
    """Primero any, luego lo que no se pudo leer (podría ser any), al final lo demás."""
    if isinstance(valor, tuple):   # (protocolo, puerto de destino)
        return _peso(valor[1]), _peso(valor[0])
    return 0 if valor in ('', ANY) else 1 if valor.startswith('?') else 2


def combinaciones(protos, origenes, destinos, puertos_origen, puertos_destino, tope=TOPE_COMBINACIONES):
    """([(protocolo, origen, destino, puerto de origen, puerto de destino)], hubo tope) de una regla.

    Hasta 'tope', todas. Si no caben, cada origen, destino y puerto de origen sale al menos una vez, y cada puerto de
    destino con cada protocolo, porque juntos dicen el servicio: basta para dominios y servicios. Los any van delante,
    así que la primera combinación dice si la regla es any-any. Nunca se arma el producto completo."""
    servicios = [(p, d) for p in protos for d in puertos_destino]
    listas = [servicios, origenes, destinos, puertos_origen]
    total = 1
    for x in listas:
        total *= len(x)
    if total <= tope:
        return [(p, s, d, sp, dp) for p, dp in servicios for s in origenes for d in destinos for sp in puertos_origen], False
    listas = [sorted(x, key=_peso) for x in listas]
    out = []
    for k in range(max(len(x) for x in listas)):
        (p, dp), s, d, sp = [x[k % len(x)] for x in listas]
        out.append((p, s, d, sp, dp))
    return out, True


# =============================================================================
# TABLAS QUE FALTAN
# =============================================================================

def tablas_que_faltan(dev):
    """Tablas y alias de las reglas del usuario cuyos miembros no están en la captura, o no del todo (un nombre de DNS):
    los da 'pfctl -t X -T show'."""
    ext = Extremos(dev)
    out = []
    for r in dev.pf_rules:
        if 'USER_RULE' not in (r.get('label') or ''):
            continue   # las tablas internas de pfSense no se piden
        for x in _lista(r.get('src') or '') + _lista(r.get('dst') or ''):
            name = x.lstrip('!').strip('<>')
            if name in out or name in ext.enteras:
                continue
            if name not in ext.grupos:
                if '<' in x:
                    out.append(name)
            elif any(n.startswith('?') and not _es_ipv6(n[1:]) for n in ext.redes('<%s>' % name)):
                out.append(name)
    return out
