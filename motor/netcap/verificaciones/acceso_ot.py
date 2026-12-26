# -*- coding: utf-8 -*-
"""Acceso remoto a OT y salida desde OT (FW-13, FW-14, FL-06 y FL-07)."""

import collections
import re

from ..constantes import (CLEAR_ADMIN_PORTS, CONF_CONFIG, CONF_INFERRED, CONF_OUTPUT, DOMAINS, EXTERNAL_LIKE,
                          FIREWALL_PLATFORMS, INSECURE_PORTS, UNKNOWN_DOMAIN)
from ..dominios import iface_domain
from ..politicas.vistas import ANY, FULL_PORTS, addr_domains
from ..politicas.acp import ACP_PLATFORM, acp_check_reason
from .ayudas import INFERRED_NOTE_RE, NOTE_INFERRED_DOMAIN, _domain_note


# =============================================================================
# ACCESO REMOTO A OT Y SALIDA DESDE OT (1.8.0, R-08)
# =============================================================================

# Acceso remoto a OT (FW-13, FL-06). Los puertos que ya reporta FW-04 o FL-02 no se repiten.
REMOTE_ACCESS_PORTS = [
    ('tcp', 22, 'ssh'),
    ('tcp', 23, 'telnet'),
    ('tcp', 135, 'msrpc'),
    ('tcp', 139, 'netbios-ssn'),
    ('tcp', 445, 'smb'),
    ('tcp', 3389, 'rdp'),
    ('tcp', 5900, 'vnc'),
    ('tcp', 5985, 'winrm'),
    ('tcp', 5986, 'winrm-https'),
]
_ZONA_INTERMEDIA = 'use an intermediate zone (OT-DMZ)'
# Entradas de constantes.CHECKS: id, (título, recomendación, tipo)
CATALOGO = collections.OrderedDict([
    ('FW-13', ('Remote access permitted directly to OT', _ZONA_INTERMEDIA, 'presence')),
    ('FW-14', ('Direct outbound access permitted from OT', _ZONA_INTERMEDIA, 'presence')),
    ('FL-06', ('Permitted remote access flow directly to OT', _ZONA_INTERMEDIA, 'presence')),
    ('FL-07', ('Permitted outbound flow from OT', _ZONA_INTERMEDIA, 'presence')),
])

PARTE = 'partly evaluated: '
HACIA_OT = ('IT',) + EXTERNAL_LIKE   # orígenes de FW-13 y FL-06
TOPE_NOMBRES = 8                     # puertos de un hallazgo de salida y nombres de un motivo de cobertura
SIN_RESOLVER = 'with a condition or object that could not be resolved'
SIN_DOMINIO = 'without a domain'
UNREAD = 'unknown'                   # lo que no se pudo leer de una regla (politicas.vistas)
CUALQUIERA = (ANY, 'any6')            # destinos que son todas las redes
PROPIO = 'self'                      # una dirección del propio cortafuegos (politicas.pf_redes)
POR_IDENTIDAD = 'user or security group'   # condición que dice quién pasa, no qué servicio
# Condiciones de una regla del PDF con las que el puerto no dice qué deja pasar (Users no es una de ellas)
ACP_SERVICE_CONDITIONS = ('Applications', 'Application Filters', 'URLs', 'Time Range')
NOT_FIREWALL = 'not applicable: the platform is not a firewall (ASA, FTD or pfSense)'
NO_POLICY = 'no policy captured (show access-list, show access-control-config or pfctl -s rules)'

_INSEGUROS = frozenset((p, port) for p, port, _name in INSECURE_PORTS)
_SIN_CIFRAR = frozenset((p, port) for p, port, _name in CLEAR_ADMIN_PORTS)


def _nombres(items):
    """Los primeros TOPE_NOMBRES y cuántos faltan."""
    mas = len(items) - TOPE_NOMBRES
    return ', '.join(items[:TOPE_NOMBRES]) + (' and %d more' % mas if mas > 0 else '')


# --- reglas ---

def _del_pdf(src, dst):
    """(protocolo, puertos de origen, puertos de destino) de un puerto de origen y uno de destino, (protocolo, lo, hi)."""
    protos = (dst[0], src[0])
    proto = next((p for p in protos if p not in (None, UNREAD)), UNREAD if UNREAD in protos else None)
    return (proto,) + tuple(UNREAD if x[0] == UNREAD else x[1:] for x in (src, dst))


def _servicios(v):
    """[(protocolo, puertos de origen, puertos de destino, tiene una condición de servicio)] de una regla."""
    if v.get('acp'):   # el PDF: una regla marcada "(disable)" no tiene ACE
        r = v['acp']
        cond = bool(set(r['capa7']) & set(ACP_SERVICE_CONDITIONS))
        src, dst = [[(None,) + FULL_PORTS] if c.any else list(c.elementos) + ([(UNREAD, 0, 0)] if c.unknown else [])
                    for c in (r['puertos_origen'], r['puertos_destino'])]
        return [_del_pdf(s, d) + (cond,) for s in src for d in dst if s[0] in (None, UNREAD, d[0]) or d[0] in (None, UNREAD)]
    regla = bool(v.get('service_condition'))
    return [(a.proto, a.sport, a.dport, regla or a.conditional and getattr(a, 'condition', '') != POR_IDENTIDAD)
            for a in v['aces']]


def cualquier_servicio(v):
    """(la regla permite cualquier servicio, podría permitirlo y no se sabe). Es ip, o TCP con todos los puertos de
    destino; con un horario, una aplicación o algo sin leer no se afirma."""
    si = duda = False
    for proto, sport, dport, cond in _servicios(v):
        if proto == UNREAD or proto == 'tcp' and (dport == UNREAD or dport == FULL_PORTS and sport == UNREAD):
            duda = True
        elif proto is None or proto == 'tcp' and dport == FULL_PORTS:
            si, duda = si or not cond, duda or bool(cond)
    return si, duda and not si


def puertos_remotos(v):
    """Puertos de acceso remoto que permite la regla, sin los que ya reporta FW-04."""
    return ['%s/%d (%s)' % (p, port, name) for p, port, name in REMOTE_ACCESS_PORTS
            if (p, port) not in _INSEGUROS and any(p == proto and lo <= port <= hi for proto, lo, hi in v['services'])]


def direcciones_propias(dev):
    """Direcciones de las interfaces del equipo, incluidas las virtuales y la de su par en espera."""
    out = set()
    for rec in dev.ifaces.values():
        for ip in [rec['ipv4'], rec['standby_ip']] + rec['secondary'] + rec['vip']:
            out.add((ip or '').split('/')[0].strip())
    return out - {''}


def _es_propia(dst, propias):
    """True si el destino es una dirección del propio cortafuegos: una regla hacia él no llega a la planta (D-94)."""
    if isinstance(dst, str):
        return dst == PROPIO
    return dst.prefixlen == dst.max_prefixlen and str(dst.network_address) in propias


def dominios_de_origen(run, dev, v):
    """Dominios de origen de una regla. Si la ACL filtra la entrada de una interfaz y además es global o de salida, una red sin
    dominio puede venir de cualquier lado, no solo de esa interfaz."""
    applied = v.get('applied') or []
    if len(set(a.startswith('in:') for a in applied)) < 2:
        return v['src_domains']
    return v['src_domains'].union(*[addr_domains(run, dev, a.src, '')[0] for a in v['aces']])


def dominios_de_destino(run, dev, v, propias):
    """(dominios de destino de una regla sin lo que va al propio cortafuegos, sus fuentes); (None, …) si todo va a él. En una
    ACL de ASA que solo filtra lo que sale por unas interfaces, any vale por todas; una red sin dominio, por ellas si dan el
    mismo: si no, no se sabe detrás de cuál está. Es una sola lectura, no el cruce con v['dst_domains']: un UNKNOWN de una de
    las dos se perdería, y la regla con él."""
    destinos = set((a.dst, a.dst_if) for a in v['aces'])
    fuera = set(x for x in destinos if not _es_propia(x[0], propias))
    if destinos and not fuera:
        return None, set()
    applied = v.get('applied') or []
    salidas = [a.split(':', 1)[1] for a in applied] if all(a.startswith('out:') for a in applied) else []
    if fuera == destinos and not salidas:
        return v['dst_domains'], set()
    zonas = [iface_domain(run, dev, z) for z in v['dst_zones']]
    doms, fuentes = set(d for d, _f in zonas), set(f for _d, f in zonas)
    if zonas and UNKNOWN_DOMAIN not in doms:
        return doms, fuentes
    doms.discard(UNKNOWN_DOMAIN)
    varias = len(set(iface_domain(run, dev, name)[0] for name in salidas)) > 1
    for dst, ifname in fuera:
        if dst == UNREAD or zonas and getattr(dst, 'version', None) != 4:   # any detrás de una zona sin dominio no son todos
            doms.add(UNKNOWN_DOMAIN)
            continue
        for name in [ifname] if not salidas else [''] if varias and dst not in CUALQUIERA else salidas:
            d, f = addr_domains(run, dev, dst, name)
            doms |= d
            fuentes |= f
    return doms, fuentes


def _confianza(v, nota):
    """La de las demás FW: inferida si el dominio salió del nombre; por configuración si todas sus filas vienen de ella."""
    if INFERRED_NOTE_RE.search(nota):
        return CONF_INFERRED
    rows = v.get('acl_rows') or []
    return CONF_CONFIG if rows and all(r.get('source') == 'config' for r in rows) else CONF_OUTPUT


def _todos_si_no_se_sabe(doms):
    return set(DOMAINS) if UNKNOWN_DOMAIN in doms else doms


class _Regla(object):
    """Una regla que permite, con sus dos lecturas (docs/ARQUITECTURA.md §21.7): lo leído y, si algo no se pudo leer, eso
    mismo como cualquier cosa (v['wide'])."""

    def __init__(self, run, dev, v, propias):
        self.v, self.amplia = v, v.get('wide') or v
        self.src, self.src_amplia = [dominios_de_origen(run, dev, x) for x in (v, self.amplia)]
        self.dst, self.fuentes = dominios_de_destino(run, dev, v, propias)
        self.dst_amplia = dominios_de_destino(run, dev, self.amplia, propias)[0]
        self.todo, self.duda = cualquier_servicio(v)

    def fw13(self):
        """(severidad, texto, orígenes, destinos) del hallazgo de lo leído, o None."""
        src, dst = self.src & set(HACIA_OT), (self.dst or set()) & {'OT'}
        puertos = puertos_remotos(self.v)
        if not src or not dst or not (self.todo or puertos):
            return None
        origen = '/'.join(sorted(src))
        texto = 'any service from %s to OT, including remote access and industrial ports.' % origen if self.todo else \
            'remote access port %s from %s to OT.' % (', '.join(puertos), origen)
        return 'high' if src & set(EXTERNAL_LIKE) else 'medium', texto, src, dst

    def fw14(self):
        src, dst = self.src & {'OT'}, (self.dst or set()) & set(EXTERNAL_LIKE)
        if not src or not dst:
            return None
        puertos = ['%s/%s' % (p, lo if lo == hi else '%d-%d' % (lo, hi)) for p, lo, hi in self.v['services']]
        que = 'any service' if self.todo else not self.duda and _nombres(puertos) or 'traffic'
        return 'medium', '%s from OT to %s.' % (que, '/'.join(sorted(dst))), src, dst

    def podria(self, check, cambia=lambda doms: doms):
        """True si la lectura más amplia da el hallazgo."""
        src, dst = cambia(self.src_amplia), cambia(self.dst_amplia or set())
        if check == 'FW-14':
            return 'OT' in src and bool(dst & set(EXTERNAL_LIKE))
        return bool(src & set(HACIA_OT)) and 'OT' in dst and (
            any(cualquier_servicio(self.amplia)) or bool(puertos_remotos(self.amplia)))


# --- eventos ---

SIN_ACCION = 'action not recognized'
SIN_PUERTO = 'no destination port'
SIN_DOMINIO_DE = 'no domain for '

# Copia de verificaciones.eventos hasta el enganche
ACCION_BLOQUEA_RE = re.compile(r'block|deny|denied|drop|reset|reject')
ACCION_PERMITE_RE = re.compile(r'\b(?:allow|trust|fast[ -]?path|permit|monitor|inspect)')
ACCION_DUDOSA_RE = re.compile(r'\b(?:not|would|without|non|never)\b')


def flow_action(texto):
    """'allow', 'block' o '' si el evento no dice qué se hizo."""
    t = ' '.join((texto or '').lower().split())
    if ACCION_DUDOSA_RE.search(t):
        return ''
    if ACCION_BLOQUEA_RE.search(t):
        return 'block'
    return 'allow' if ACCION_PERMITE_RE.search(t) else ''


class SinEvaluar(object):
    """Los eventos que una verificación no pudo evaluar: cuántos y por qué. Cada evento cuenta una vez."""

    def __init__(self):
        self.n = 0
        self.motivos = collections.Counter()
        self.lados = collections.Counter()

    def agrega(self, motivos, lados=()):
        self.n += 1
        self.motivos.update(set(motivos))
        self.lados.update(set(lados))

    def texto(self):
        if not self.n:
            return ''

        def orden(c):
            return [k for k, _n in sorted(c.items(), key=lambda x: (-x[1], x[0]))]

        partes = orden(self.motivos)
        if self.lados:
            partes.append(SIN_DOMINIO_DE + _nombres(orden(self.lados)))
        return '%d %s not evaluated: %s' % (self.n, 'flow' if self.n == 1 else 'flows', '; '.join(partes))


def _sin_dominio(r):
    """Zonas (o direcciones, si el evento no trae la zona) del evento que no tienen dominio."""
    return [r[z] or r[ip] or 'an empty address' for d, z, ip in (('src_domain', 'src_zone', 'src_ip'),
                                                                 ('dst_domain', 'dst_zone', 'dst_ip'))
            if r[d] == UNKNOWN_DOMAIN]


def _servicio(r, puertos):
    """('tcp/22 (ssh)' o '', True si falta el puerto y el evento podría ser de uno de los servicios). Un evento sin
    protocolo vale por su puerto, y el texto lo dice."""
    proto, port = r['protocol'], r['dst_port']
    if not isinstance(port, int):
        return '', any(proto in (p, '') for p, _port, _name in puertos)
    for p, q, name in puertos:
        if q == port and proto in (p, ''):
            return ('%s/%d (%s)' % (p, port, name) if proto else
                    '%d (%s; the event has no protocol)' % (port, name)), False
    return '', False


FLOW_REMOTE_PORTS = [x for x in REMOTE_ACCESS_PORTS if x[:2] not in _SIN_CIFRAR]   # los demás los da FL-02


def _puerto(r):
    """Puerto de un evento para FL-07, con su orden: (protocolo, puerto, texto)."""
    proto, port = r['protocol'], r['dst_port']
    if not isinstance(port, int):
        return proto, -1, proto or 'unknown protocol'
    return proto, port, '%s/%d' % (proto, port) if proto else 'port %d' % port


# --- verificaciones ---

class AccesoOT(object):
    """Verificaciones del tráfico directo entre OT y las redes de IT, externas o de terceros; CheckEngine la hereda."""

    def ot_access(self, dev, views):
        """FW-13 y FW-14 sobre las mismas vistas que las demás FW. Una regla con FW-01 no se repite; una que solo da el
        hallazgo con lo que no se pudo leer como cualquier cosa se cuenta y se nombra."""
        did = dev.device_id
        if dev.platform not in FIREWALL_PLATFORMS or not views:
            for check in ('FW-13', 'FW-14'):
                self.cover(did, check, False, NO_POLICY if dev.platform in FIREWALL_PLATFORMS else NOT_FIREWALL)
            return
        propias = direcciones_propias(dev)
        reglas = [_Regla(self.run, dev, v, propias) for v in views
                  if v['category'] == 'user' and v['is_permit'] and not v['any_any_ip'] and (v['aces'] or v.get('acp'))]
        for check, da in (('FW-13', _Regla.fw13), ('FW-14', _Regla.fw14)):
            hallazgos, sin_leer, sin_dominio = [], [], []
            for regla in reglas:
                v, item = regla.v, da(regla)
                if item:
                    hallazgos.append((dict(v, domain_sources=v['domain_sources'] | regla.fuentes), item))
                elif regla.podria(check):
                    sin_leer.append(v)
                elif regla.podria(check, _todos_si_no_se_sabe):
                    sin_dominio.append(v)
            self._cover_ot(did, check, acp_check_reason(dev, views, check) if dev.platform == ACP_PLATFORM else 'evaluated',
                           (sin_leer, SIN_RESOLVER), (sin_dominio, SIN_DOMINIO))
            for v, (severidad, texto, src, dst) in hallazgos:
                nota = _domain_note(dict(v, src_domains=src, dst_domains=dst))   # un UNKNOWN de más no baja la confianza
                self.add(check, severidad, did, v['object'], 'Rule "%s" permits %s' % (v['name'] or v['object'], texto),
                         v['ref'], nota, conf=_confianza(v, nota))

    def _cover_ot(self, did, check, base, *grupos):
        partes = ['%d %s %s: %s' % (len(vs), 'rule' if len(vs) == 1 else 'rules', por, _nombres(
            [str(v['name'] or v['object']) for v in vs])) for vs, por in grupos if vs]
        if partes and base != 'evaluated':
            partes.append(base)
        self.cover(did, check, not partes, PARTE + '; '.join(partes) if partes else base)

    def flows_ot(self, did, rows, captured):
        """FL-06 y FL-07. Cada evento se lee dos veces, como en FL-01: lo que dice da el hallazgo; si lo que no dice podría
        darlo, se cuenta."""
        if not rows:
            for check in ('FL-06', 'FL-07') if captured else ():
                self._sin_eventos(did, check, 'no FMC connection events for the device')
            return
        sin06, sin07 = SinEvaluar(), SinEvaluar()
        remotos, salidas = collections.OrderedDict(), collections.OrderedDict()
        for r in rows:
            act = flow_action(r['action'])
            if act == 'block':
                continue
            src, dst, lados = r['src_domain'], r['dst_domain'], _sin_dominio(r)
            sin_accion = [] if act else [SIN_ACCION]
            svc, falta = _servicio(r, FLOW_REMOTE_PORTS)
            if src in HACIA_OT + (UNKNOWN_DOMAIN,) and dst in ('OT', UNKNOWN_DOMAIN) and (svc or falta):
                if lados or falta or sin_accion:
                    sin06.agrega(sin_accion + [SIN_PUERTO] * falta, lados)
                else:
                    # las filas que solo cambian en algo que el hallazgo no dice (zona, equipo) son una, con sus conexiones
                    remotos.setdefault((r['src_ip'], r['dst_ip'], r['dst_port'], svc, src, r['rule']), []).append(r)
            if src in ('OT', UNKNOWN_DOMAIN) and dst in EXTERNAL_LIKE + (UNKNOWN_DOMAIN,):
                if lados or sin_accion:
                    sin07.agrega(sin_accion, lados)
                else:
                    salidas.setdefault(r['src_ip'] or r['src_zone'], []).append(r)
        self.cover_events(did, 'FL-06', sin06)
        self.cover_events(did, 'FL-07', sin07)

        def nota(filas):
            return NOTE_INFERRED_DOMAIN if any(r.get('domain_inferred') for r in filas) else ''

        for (sip, dip, port, svc, src, regla), filas in remotos.items():
            self.add('FL-06', 'high' if src in EXTERNAL_LIKE else 'medium', did, '%s -> %s/%s' % (sip, dip, port),
                     'Permitted remote access flow %s from %s to OT: %s connections (rule "%s").'
                     % (svc, src, sum(r['connections'] or 0 for r in filas), regla), filas[0]['ref'], nota(filas))
        for origen, filas in salidas.items():
            n = len(set(r['dst_ip'] for r in filas))
            self.add('FL-07', 'medium', did, origen, 'Permitted outbound flows from %s (OT) to %d %s in %s: %s; %s connections.'
                     % (origen, n, 'destination' if n == 1 else 'destinations',
                        '/'.join(sorted(set(r['dst_domain'] for r in filas))),
                        _nombres([x[2] for x in sorted(set(_puerto(r) for r in filas))]),
                        sum(r['connections'] or 0 for r in filas)), filas[0]['ref'], nota(filas))

    # Copia de verificaciones.eventos.Eventos hasta el enganche: una fila del CSV que no se pudo leer no dice de qué equipo
    # era, y deja sin completar las verificaciones de eventos de todos
    def _filas_perdidas(self):
        n = getattr(self.run, 'fmc_lost_rows', 0)
        return '%d CSV %s could not be read' % (n, 'row' if n == 1 else 'rows') if n else ''

    def cover_events(self, did, check, sin):
        partes = [x for x in (sin.texto(), self._filas_perdidas()) if x]
        self.cover(did, check, not partes, PARTE + '; '.join(partes) if partes else 'evaluated')

    def _sin_eventos(self, did, check, motivo):
        self.cover(did, check, False, '; '.join(x for x in (motivo, self._filas_perdidas()) if x))
