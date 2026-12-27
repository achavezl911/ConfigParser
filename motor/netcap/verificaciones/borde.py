# -*- coding: utf-8 -*-
"""Firewall local y administración expuesta: MG-08 y MG-09"""

import collections
import ipaddress
import re

from .. import fuentes
from ..constantes import CONF_CONFIG, CONF_OUTPUT
from ..modelo import _ref_inside
from ..parsers.pf_lectura import PF_TUNEL_RE, grupos_y_salidas, recorrer_xml
from ..politicas.pf_redes import ANY, PROPIO, Extremos, protocolos
from .ayudas import (ADMIN_SNMP_PORT, _default_next_hops, _edge_is_lan_or_tunnel, _edge_is_wan, _role_key, afirma_ausencia,
                     edgeos_model, is_public_ipv4, motivo_sin_afirmar)
from .edgeos_modelo import (EDGE_SIN_CERRAR, SIN_WAN, SINTAXIS_NUEVA, Servicio, _sources_public, diferencias_local, nombres_admin,
                            regla_expuesta, servicios_admin, sin_lector, wan_sin_ver, zona_local, zonas_sin_ver)


EDGE_PARCIAL = 'partial or filtered configuration (show configuration commands | ...)'


# =============================================================================
# ADMINISTRACIÓN DE pfSense
# =============================================================================

ADMIN_PF = (('SSH', 'tcp'), ('GUI', 'tcp'), ('SNMP', 'udp'))   # en el orden en que se nombran
_DICE_ADMIN_RE = re.compile(r'\b(?:ssh|gui|webconfigurator|webgui|management|admin|gestion|gestión)\b', re.I)


def _servicios_pf(dev):
    """[Servicio] de pfSense, con los puertos que dice config.xml (la GUI y SSH pueden tener el suyo) o, si no, los de fábrica. El
    80 va con la GUI, que redirige desde ahí, salvo que config.xml apague la redirección."""
    dicho = {}
    for cb in dev.config_blocks:
        for _ln, ruta, v in recorrer_xml(cb['lines']) if cb.get('family') == 'pfsense' else ():
            if not isinstance(v, str):
                continue
            que = '/'.join(ruta[1:])
            if que in ('system/webgui/port', 'system/ssh/port', 'snmpd/pollport') and v.strip().isdigit():
                dicho.setdefault(que, set()).add(int(v))
            elif que == 'system/webgui/disablehttpredirect':
                dicho[que] = True
    gui = set(dicho.get('system/webgui/port') or [443])
    if 'system/webgui/disablehttpredirect' not in dicho:
        gui.add(80)
    puertos = {'SSH': dicho.get('system/ssh/port') or [22], 'GUI': gui, 'SNMP': dicho.get('snmpd/pollport') or [ADMIN_SNMP_PORT]}
    return [Servicio(n, proto, p, True) for n, proto in ADMIN_PF for p in sorted(puertos[n])]


class _BordePf(object):
    """Las interfaces WAN de un pfSense y qué administración abre cada regla en ellas (D-103)."""

    def __init__(self, dev):
        self.dev, self.ext, self.admin = dev, Extremos(dev), _servicios_pf(dev)
        self.wan = collections.OrderedDict()   # nombre físico en minúsculas -> como se escribe
        self.por_enlace = set()   # las que solo lo son por lo que dice config.xml de ellas
        self.grupos = {}   # grupo de interfaces en minúsculas -> sus miembros
        for rec in dev.ifaces.values():
            if (rec['ipv4'] and is_public_ipv4(rec['ipv4'])) or (rec['description'] or '').upper() == 'WAN' or \
                    (rec['nameif'] or '').lower() == 'wan' and not rec['ipv4']:
                self._es_wan(rec['interface'])
        for _nh, via in _default_next_hops(dev):
            self._es_wan(via)
        for r in dev.pf_rules:
            if r.get('reply_to_gw') and (is_public_ipv4(r['reply_to_gw']) or not PF_TUNEL_RE.match(r['interface'])):
                self._es_wan(r['interface'])   # C-11: pfSense solo pone reply-to en una interfaz con su puerta de enlace
        for cb in dev.config_blocks:
            grupos, salidas = grupos_y_salidas(cb['lines']) if cb.get('family') == 'pfsense' else ({}, [])
            for x in salidas:
                if self._fisica(x).lower() not in self.wan:
                    self.por_enlace.add(self._fisica(x))
                self._es_wan(x)
            for g, miembros in grupos.items():
                self.grupos.setdefault(g, []).extend(x for x in miembros if x)
        self.sin_wan = not self.wan   # no se sabe cuál es
        if 'wan' not in self.ext.ifaces:
            self._es_wan('wan')   # una regla de config.xml sin sus interfaces a la vista

    def _fisica(self, nombre):
        """'wan' en config.xml y 'em0' en pfctl son la misma interfaz."""
        rec = self.ext.ifaces.get(nombre.lower())
        return rec['interface'] if rec is not None else nombre

    def _es_wan(self, nombre):
        if nombre:
            self.wan.setdefault(self._fisica(nombre).lower(), self._fisica(nombre))

    def _nombradas(self, texto):
        """(las interfaces de una regla, las que excluye con '!'), en minúsculas; un grupo son sus miembros."""
        out = (set(), set())
        for x in re.split(r'[\s,{}]+', texto):
            suelto = x.lstrip('!')
            if suelto:
                out[x.startswith('!')].update(self._fisica(y).lower() for y in self.grupos.get(suelto.lower()) or [suelto])
        return out

    def desconocida(self, texto):
        """True si la regla nombra una interfaz o un grupo que la captura no trae: puede ser una WAN."""
        return any(x not in self.ext.ifaces and x not in self.wan and not PF_TUNEL_RE.match(x) for x in self._nombradas(texto)[0])

    def interfaces(self, texto):
        """Las WAN en las que vale una regla: la suya, varias o todas (regla flotante), o todas menos una ('!em1')."""
        suyas, menos = self._nombradas(texto)
        return [v for k, v in self.wan.items() if (k in suyas if suyas else k not in menos) and (k != 'wan' or k in suyas)]

    def _origen(self, texto):
        """(público, qué no se leyó) del origen de una regla. Todo menos una tabla es público, aunque la tabla no esté."""
        redes = self.ext.redes(texto)
        publico = any(x == ANY or x.startswith('?!') or x[0] != '?' and x != PROPIO and _sources_public(x) for x in redes)
        return publico, [x[1:] for x in redes if x[0] == '?']

    def _destino(self, texto, wan):
        """(es el cortafuegos, qué falta) del destino: any, 'self', una dirección suya o una red que contiene la de su WAN u otra
        pública suya. Sin la dirección de la WAN a la vista, una pública puede ser esa."""
        redes = self.ext.redes(texto)
        nets = [ipaddress.IPv4Network(x) for x in redes if x[0] != '?' and x not in (ANY, PROPIO)]
        ips = [(self.ext.ifaces.get(w.lower()) or {}).get('ipv4') for w in wan]
        suyas = [ipaddress.IPv4Address(ip) for ip in self.ext.propias if ip in ips or is_public_ipv4(ip)]
        if ANY in redes or PROPIO in redes or any(ip in n for n in nets for ip in suyas):
            return True, []
        falta = ['members of table %s not captured' % x[1:] if x[1:2] == '<' else 'destination %s not read' % x[1:]
                 for x in redes if x[0] == '?']
        if not all(ips):
            falta += ['address of %s not captured (destination %s)' % (', '.join(wan), n.network_address) for n in nets
                      if n.prefixlen == 32 and is_public_ipv4(n.network_address)]
        return False, falta

    def regla(self, r, wan):
        """(servicios, nota, motivos) de una regla que vale en esas WAN. Sin servicios, no abre nada que se sepa; los motivos dicen
        lo que falta para saberlo."""
        nada = ([], '', [])
        protos = protocolos(r['protocol'])
        publico, sin_origen = self._origen(r['src'])
        suyo, sin_destino = self._destino(r['dst'], wan)
        if not (publico or sin_origen) or not (suyo or sin_destino) or not {'', 'tcp', 'udp'} & set(protos):
            return nada
        puertos = self.ext.puertos(r['dst_port'])
        tramos = [tuple(int(n) for n in (x.split('-') * 2)[:2]) for x in puertos if x and x[0] != '?']
        abre = [s for s in self.admin if ('' in protos or s.proto in protos) and
                ('' in puertos or any(a <= s.puerto <= b for a, b in tramos))]
        nombres = [n for n, _p in ADMIN_PF if any(s.nombre == n for s in abre)]
        if not nombres and tramos and _DICE_ADMIN_RE.search(r.get('label') or ''):
            nombres = ['management']
        motivos = [] if nombres else ['port %s not read' % x[1:] for x in puertos if x[:1] == '?']
        if not nombres and not motivos:
            return nada
        tabla = re.match(r'^<[^<>\s]+>$', r['src'] or '')
        nota = '' if not tabla else ('sources from table %s' if publico else 'members of table %s not captured') % r['src']
        if not publico and not tabla:
            motivos += ['source %s not read' % x for x in sin_origen]
        if not suyo:
            motivos += sin_destino
        return ([], '', motivos) if motivos else (nombres, nota, [])


class Borde(object):
    """Métodos de CheckEngine: Firewall local y administración expuesta: MG-08 y MG-09."""

    # --- MG-02: el firewall local por zonas ---
    def _zona_local(self, dev):
        return zona_local(dev)

    # --- MG-08 / MG-09 ---
    def _mg08_mg09(self, dev):
        did = dev.device_id
        plat = dev.platform
        if plat == 'edgeos' and any(cb.get('family') == 'edgeos' for cb in dev.config_blocks) and \
                not afirma_ausencia(dev, 'MG-08'):
            for c in ('MG-08', 'MG-09'):
                self.cover(did, c, False, motivo_sin_afirmar(dev, c, EDGE_PARCIAL))
        elif plat == 'edgeos' and any(cb.get('family') == 'edgeos' for cb in dev.config_blocks):
            m = edgeos_model(dev)
            cortada = zonas_sin_ver(dev)   # lo que se ve cuenta; que falte un firewall local no se afirma
            if not cortada:
                dev.cfg['_edge_model'] = m   # con él se compara con los de su mismo rol
            self.cover(did, 'MG-08', not cortada, fuentes.PARTE + EDGE_SIN_CERRAR if cortada else 'evaluated')
            used = set()
            for e in m['ifaces'].values():
                used |= set(e['fw'].values())
            for name, e in m['ifaces'].items():
                if _edge_is_lan_or_tunnel(name, e) and 'local' not in e['fw'] and not cortada:
                    self.add('MG-08', 'medium', did, name, 'Interface %s (%s) without a local firewall.' % (name, e['type']),
                             e['ref'], conf=CONF_CONFIG)
            for fw, d in m['firewalls'].items():
                if fw not in used and fw not in m['refs'] and not cortada:
                    self.add('MG-08', 'medium', did, 'firewall name %s' % fw, 'Firewall "%s" defined but unused '
                             '(no interface or zone references it).' % fw, d['ref'], conf=CONF_CONFIG)
            # MG-09: reglas del firewall local de interfaces WAN, con los puertos de 'service'. 1.8.0: un puerto de fábrica solo
            # vale si se ve que la configuración no lo cambia; si no, settle la deja en parte
            admin = servicios_admin(m, dev, ADMIN_SNMP_PORT)
            nombres = nombres_admin(admin)
            wan_by_fw = collections.OrderedDict()
            for name, e in m['ifaces'].items():
                if not admin or not _edge_is_wan(name, e, dev):
                    continue
                fwname = e['fw'].get('local')
                if not fwname and cortada:
                    continue
                if not fwname:
                    self.add('MG-09', 'high', did, name, 'WAN interface %s without a local firewall: device %s '
                             'exposed to public sources.' % (name, nombres), e['ref'], conf=CONF_CONFIG)
                    continue
                wan_by_fw.setdefault(fwname, []).append(name)
                fwd = m['firewalls'].get(fwname, {})
                if (fwd.get('default') or '').lower() == 'accept':
                    self.add('MG-09', 'high', did, '%s default-action' % fwname, 'Local firewall "%s" of WAN %s with '
                             'default-action accept: device %s exposed to public sources except what its rules '
                             'block.' % (fwname, name, nombres), fwd.get('ref', e['ref']), conf=CONF_CONFIG)
            # C-10: grupos resueltos; una ocurrencia por regla con todas sus interfaces WAN y todos sus orígenes
            faltan = ([EDGE_SIN_CERRAR] if cortada else []) + (wan_sin_ver(m, dev) if admin else [])
            for fwname, ifnames in wan_by_fw.items():
                fw = m['firewalls'].get(fwname, {'rules': {}})
                for rid, rule in fw['rules'].items():
                    hit, ports, origen, motivos = regla_expuesta(m, rule, admin)
                    faltan += [x for x in motivos if x not in faltan]
                    if hit:
                        self.add('MG-09', 'high', did, '%s rule %s' % (fwname, rid), 'Local firewall "%s" (WAN: %s), '
                                 'rule %s: accepts %s (ports %s) from %s.'
                                 % (fwname, ', '.join(ifnames), rid, '/'.join(hit), ports, origen), rule['ref'],
                                 conf=CONF_CONFIG)
            self.cover(did, 'MG-09', not faltan, fuentes.PARTE + '; '.join(faltan) if faltan else 'evaluated')
        elif plat == 'pfsense' and dev.pf_rules:
            self.cover(did, 'MG-08', False, 'only EdgeOS/VyOS')
            self._mg09_pf(dev)
        else:
            self.cover(did, 'MG-08', False, 'only EdgeOS/VyOS with show configuration commands')
            self.cover(did, 'MG-09', False, 'this version does not evaluate the firewall rules of MikroTik' if plat == 'routeros'
                       else 'only EdgeOS, VyOS or pfSense with captured rules')

    def _mg09_pf(self, dev):
        """MG-09 en pfSense: las reglas del usuario que dejan pasar en una WAN hacia el propio cortafuegos."""
        borde, faltan = _BordePf(dev), []
        for r in dev.pf_rules:
            wan = borde.interfaces(r['interface'])
            label = r.get('label') or ''
            if r['action'] != 'pass' or r['direction'] not in ('in', '') or 'USER_RULE' not in label or \
                    not (wan or borde.sin_wan or borde.desconocida(r['interface'])):
                continue
            hit, nota, motivos = borde.regla(r, wan)
            if not wan:
                porque = SIN_WAN if borde.sin_wan else 'interface %s of a rule not identified' % r['interface']
                hit, motivos = [], [porque] if hit or motivos else []
            faltan += [x for x in motivos if x not in faltan]
            if hit:
                nota = '; '.join([nota] * bool(nota) + ['%s counts as WAN: it has its own gateway or a dynamic address in config.xml' % x
                                                        for x in wan if x in borde.por_enlace])
                de_config = any(_ref_inside(r['ref'], cb['file'], cb['start'], cb['end']) for cb in dev.config_blocks)
                self.add('MG-09', 'high', dev.device_id, '%s (%s)' % (label or ', '.join(wan), ', '.join(wan)),
                         'Rule on WAN %s permits %s (port %s) to the firewall itself from %s%s.'
                         % (', '.join(wan), '/'.join(hit), r['dst_port'] or 'any', r['src'] or 'any', nota and '; ' + nota),
                         r['ref'], note=nota, conf=CONF_CONFIG if de_config else CONF_OUTPUT)
        self.cover(dev.device_id, 'MG-09', not faltan, fuentes.PARTE + '; '.join(faltan) if faltan else 'evaluated')

    def _sin_lector(self, dev):
        """La sintaxis de VyOS 1.4 no se lee (D-112): lo que dirían estas verificaciones no vale, ni sus hallazgos."""
        checks = sin_lector(dev)
        self.findings = [f for f in self.findings if f['device_id'] != dev.device_id or f['check'] not in checks]
        self.coverage = [c for c in self.coverage if c['device_id'] != dev.device_id or c['check'] not in checks]
        for c in checks:
            self.cover(dev.device_id, c, False, SINTAXIS_NUEVA)

    def _mg08_roles(self, devices):
        for d in devices:
            if d.platform == 'pfsense':
                self._ipsec_pf(d)
            if d.platform == 'edgeos' and sin_lector(d):
                self._sin_lector(d)
                d.cfg.pop('_edge_model', None)
        groups = collections.defaultdict(list)
        for d in devices:
            if d.platform == 'edgeos' and d.cfg.get('_edge_model'):
                groups[_role_key(d.device_id)].append(d)
        for role, devs in groups.items():
            if len(devs) < 2:
                continue
            for d in devs:
                for o in devs:
                    if o is d:
                        continue
                    only = diferencias_local(d.cfg['_edge_model'], o.cfg['_edge_model'])
                    if only:
                        self.add('MG-08', 'medium', d.device_id, 'role %s' % role, 'Local firewall different from the '
                                 'one on %s (same role): %s.' % (o.device_id, ', '.join(sorted(only)[:8])),
                                 self._cfg_ref(d), conf=CONF_CONFIG)
