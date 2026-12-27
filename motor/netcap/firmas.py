# -*- coding: utf-8 -*-
"""Qué equipo es, por lo que escribe: la plataforma por la sintaxis de su configuración, y si dos capturas con el mismo nombre
son del mismo equipo (docs/ARQUITECTURA.md §16.2)"""

import collections
import re

from .util import FAILOVER_PROMPT_SEGMENTS, host_key

# Encabezado de una configuración completa de ASA o FTD
ENCABEZADOS_ASA = ('ASA Version', 'NGFW Version', ': Saved', ': Written by', ': Serial Number', ': Hardware:')

_IP = r'\d{1,3}(?:\.\d{1,3}){3}'
_PAR = r'\([^\s(),]+,[^\s(),]+\)'
# Una alternativa por comando que ningún otro equipo de la familia escribe así: basta una línea, así que cada una exige
# la forma entera. 'access-list N remark|permit|deny' es normal en IOS y no está aquí: en IOS la acción va
# detrás del número; en ASA, detrás de la clase (extended, standard…).
LINEAS_SOLO_ASA = (
    r'\s*(?:no )?nameif\b',
    r'\s*(?:no security-level\s*$|security-level \d{1,3}\s*$)',
    r'access-list \S+ (?:line \d+ )?(?:extended|standard|advanced|ethertype|webtype) (?:permit|deny|trust)\b',
    r'access-group \S+ (?:(?:in|out) interface \S|global\b)',
    r'\s*nat (?:%s|\([^\s(),]+\)) \S' % _PAR,
    r'static %s \S' % _PAR,
    r'global \([^\s(),]+\) \d',
    r'(?:ssh|telnet|http) (?:\S+ %s|[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*/\d{1,3}) \S+\s*$' % _IP,
    r'route \S+ \S+ %s \S' % _IP,
    r'object (?:network|service) \S',
    # Los grupos pedidos por secciones. IOS escribe 'object-group network|service X' y, dentro, 'host IP' o 'tcp eq 80'
    r'\s*(?:network-object (?:(?:host|object) \S|\S+ %s|[0-9A-Fa-f:.]+/\d)|port-object (?:eq|range) \S|'
    r'(?:service|protocol|icmp)-object \S)' % _IP,
    r'object-group (?:service \S+ (?:tcp|udp|tcp-udp)\s*$|(?:protocol|icmp-type) \S)',
)
_SOLO_ASA_RE = re.compile('|'.join('(?:%s)' % x for x in LINEAS_SOLO_ASA))


def es_config_asa(lineas):
    """True si una configuración de Cisco es de un ASA o FTD, completa o pedida por secciones; si no, es de IOS o afín.

    lineas: pares (número, texto).
    """
    return any(t.startswith(ENCABEZADOS_ASA) or _SOLO_ASA_RE.match(t) for _ln, t in lineas)


# =============================================================================
# PLATAFORMA POR LA SINTAXIS
# =============================================================================

# (familia, puntos, línea entera desde su comienzo). Con 2 puntos basta: la línea solo la escribe esa familia. Con 1 hace falta
# otra señal. Con 0, también la escriben las marcas que imitan a Cisco: solo acompaña a una de 1, y entre ellas no dicen nada.
# '' es otro equipo, sin parser, que comparte líneas con estos: una señal suya basta para no saber cuál es.
_FEATURE_NXOS = r'(?:interface-vlan|vpc|hsrp|fex|nxapi|private-vlan|vn-segment-vlan-based|fabric forwarding|tacacs\+|bash-shell|otv)\s*$'
_SENALES = tuple((fam, n, re.compile(x)) for fam, n, x in (
    ('nxos', 2, r'!Command: show (?:running|startup)-config'),
    ('nxos', 2, r'vrf context \S'),
    ('nxos', 2, r'vdc \S+ id \d'),
    ('nxos', 2, r'boot (?:nxos|kickstart) \S'),
    ('nxos', 2, r'vpc domain \d'),
    ('nxos', 1, r'feature ' + _FEATURE_NXOS),
    ('nxos', 0, r'feature (?!vrf\b|%s)[a-z][\w-]*\s*$' % _FEATURE_NXOS),
    ('nxos', 1, r'version \d+\.\d+\(\w+\)(?!B\d)\S*(?:\s+Bios:version\b.*)?\s*$'),
    ('nxos', 0, r'line console\s*$'),
    ('nxos', 0, r'line vty\s*$'),
    ('nxos', 1, r'interface mgmt0\s*$'),
    ('nxos', 0, r'snmp-server (?:community|user) \S+ (?:group )?network-(?:admin|operator)\b'),
    ('nxos', 1, r'copp profile \S'),
    ('ios', 2, r'boot-start-marker\s*$'),
    ('ios', 1, r'version (?:1[2-9]|2\d)\.\d+\s*$'),
    ('ios', 2, r'platform punt-keepalive\b'),
    ('ios', 1, r'license boot level \S'),
    ('ios', 0, r'service timestamps (?:debug|log) (?:datetime|uptime)\b'),
    ('ios', 0, r'(?:Current configuration : \d+ bytes|Using \d+ out of \d+ bytes)'),
    ('ios', 1, r'! ?Last configuration change at \d{1,2}:\d\d:\d\d'),
    ('ios', 0, r'line con 0\s*$'),
    ('ios', 0, r'line vty \d+ \d+\s*$'),
    ('ios', 0, r'(?:no )?aaa new-model\s*$'),
    ('ios', 1, r'ip forward-protocol nd\s*$'),
    ('ios', 0, r'(?:no )?ip http (?:secure-)?server\s*$'),
    ('ios', 1, r'(?:no )?ip cef\s*$'),
    ('ios', 1, r'spanning-tree extend system-id\s*$'),
    ('ios', 1, r'crypto pki trustpoint TP-self-signed-\d'),
    ('ios', 1, r'\s+standby (?:\d+ )?(?:ip|ipv6|priority|preempt|authentication|timers|track|version)\b'),   # HSRP; en NX-OS es 'hsrp'
    ('ios', 0, r'Building configuration\.\.\.'),
    ('dell_os10', 2, r'! ?Version 10\.\d+\.\d+'),
    ('dell_os10', 2, r'system-user linuxadmin\b'),
    ('dell_os10', 1, r'interface mgmt ?1/1/1\s*$'),
    ('dell_os10', 1, r'interface ethernet ?\d+/\d+/\d+'),
    ('dell_os10', 1, r'interface breakout \d'),
    ('dell_os10', 1, r'username \S+ .*\brole sysadmin\b'),
    ('dell_os10', 1, r'vlt-domain \d'),
    ('dell_os10', 1, r'! ?(?:Dell EMC )?(?:Smart)?Fabric OS10\b|! ?(?:Dell EMC )?(?:Networking )?OS10\b'),
    ('dell_os9', 2, r'! ?Version [89]\.\d+\(\d+\.\d+'),
    ('dell_os9', 2, r'boot system stack-unit \d'),
    ('dell_os9', 2, r'redundancy auto-synchronize full\s*$'),
    ('dell_os9', 1, r'stack-unit \d+ (?:provision|port|quad-port)\b'),
    ('dell_os9', 1, r'interface ManagementEthernet ?\d'),
    ('dell_os9', 1, r'feature vrf\s*$'),
    ('', 2, r'!! ?IOS XR Configuration'),
    ('', 2, r'interface MgmtEth\d'),
    ('', 2, r'! device: .*\bEOS\b'),
    # Las marcas que imitan a Cisco, por lo que él no escribe. Van por formato, no por el nombre del equipo, que lo pone el usuario
    ('', 2, r'[!#] ?(?:(?:Software )?[Vv]ersion:? )?\S*(?:ADTRAN|NetVanta|AlliedWare|Allied Telesis|Ruijie|RGOS|Edge-?[Cc]ore|'
            r'OcNOS|ZebOS|CNOS|ArubaOS\S*|BDCOM)\b'),
    ('', 2, r'(?:no )?service (?:ssh|telnet|http)\s*$'),                 # AlliedWare Plus
    ('', 2, r'interface port\d+\.\d+\.\d+'),
    ('', 2, r'version (?:\S*RGOS|\d+\.\d+\(\d+\)B\d)'),                 # Ruijie
    ('', 2, r'interface (?:AggregatePort|VLAN) \d'),
    ('', 2, r'line (?:telnet|ssh)\b'),                                    # ADTRAN, y otras con una sección por protocolo
    ('', 2, r'!<[A-Za-z]\w*>'),                                          # Edge-Core y ZTE
    ('', 2, r'username \S+ access-level \d'),
    ('', 2, r'(?:frr version|frr defaults|service integrated-vtysh-config)\b|password zebra\s*$'),
    ('', 2, r'version "\d'),                                             # Lenovo CNOS
    ('', 2, r'feature (?:telnet|ssh) vrf \S'),                           # OcNOS
    ('', 2, r'service timestamps (?:debug|log) date\s*$|!version \d+\.\d+\S* build \d'),   # BDCOM y FS
    ('', 2, r'config-file-header\s*$|file SSD indicator\b'),            # Cisco para oficinas pequeñas: no es IOS
))
# Dentro de la familia de IOS: qué dice que es IOS-XE y qué dice que es un WLC 9800
_VERSION_IOS_RE = re.compile(r'version (\d+)\.\d+\s*$')
_SOLO_XE_RE = re.compile(r'platform punt-keepalive\b')
_LICENCIA_XE_RE = re.compile(r'license boot level \S')
_WLC9800 = ((2, re.compile(r'wireless tag \S')), (1, re.compile(r'ap dot11 \S')),
            (1, re.compile(r'wireless profile (?:policy|flex|tag|fabric) \S|ap profile \S')))


def familias_config(lineas):
    """Las familias de equipo cuya sintaxis trae una configuración: con una señal exclusiva, o con dos si alguna no la escriben
    las marcas que imitan a Cisco. '' es una que no tiene parser. Más de una: el texto mezcla dos equipos y no se sabe cuál es.

    lineas: pares (número, texto).
    """
    textos = set(t for _ln, t in lineas)
    puntos, acompanan = collections.Counter(), set()
    for fam, n, patron in _SENALES:
        if any(patron.match(t) for t in textos):
            puntos[fam] += n
            if not n:
                acompanan.add(fam)
    if sum(n for n, patron in _WLC9800 if any(patron.match(t) for t in textos)) >= 2:
        puntos['ios'] += 2
    if es_config_asa(lineas):
        puntos['asa'] = 2
    return set(fam for fam, n in puntos.items() if n >= 2 or n and fam in acompanan)


def plataforma_config(lineas):
    """La plataforma que dice la sintaxis de una configuración, o '' si no se sabe: pocas señales, o de dos equipos.

    lineas: pares (número, texto).
    """
    familias = familias_config(lineas)
    if len(familias) != 1:
        return ''
    fam = familias.pop()
    if fam != 'ios':
        return {'nxos': 'cisco_nxos', 'asa': 'cisco_asa'}.get(fam, fam)
    textos = set(t for _ln, t in lineas)
    if sum(n for n, patron in _WLC9800 if any(patron.match(t) for t in textos)) >= 2:
        return 'cisco_wlc9800'
    xe = set(int(m.group(1)) >= 16 for m in (_VERSION_IOS_RE.match(t) for t in textos) if m)
    if len(xe) > 1:
        return ''   # una línea 'version' de IOS y otra de IOS-XE
    if any(_SOLO_XE_RE.match(t) for t in textos):
        return 'cisco_iosxe'   # la 3.x escribe 'version 15.2'
    if not xe:
        return 'cisco_iosxe' if any(_LICENCIA_XE_RE.match(t) for t in textos) else 'cisco_ios'
    return 'cisco_iosxe' if xe.pop() else 'cisco_ios'


# =============================================================================
# CAPTURAS CON EL MISMO NOMBRE
# =============================================================================
# Partir en dos un equipo esconde lo que solo se ve con todo junto; fundir dos le da a uno las direcciones y los faltantes del
# otro. Se decide con todos los archivos leídos y solo por series: una que coincide une, y separan dos que se pueden comparar.

_SERIE_RE = re.compile(r'(?=.*[1-9])[A-Z0-9][A-Z0-9./-]{4,}$')
_SERIE_CISCO_RE = re.compile(r'[A-Z]{3}\d{4}[A-Z0-9]{4}$')
_RANURAS_RE = re.compile(r'\(\d+ Slot\)', re.I)
# Filas de show inventory. Un FEX se conecta a dos equipos y una fuente o un transceptor pasan de uno a otro: no dicen cuál es
_FEX_RE = re.compile(r'\bfex\b|fabric extender', re.I)
_PIEZA_RE = re.compile(r'power ?supply|\bpem\b|\bpwr-|-pac-|\bpsu?[- ]?\d*\b|\bfans?\b|fan ?tray|transceiver|sfp|xfp|gbic|xcvr|optic|'
                       r'base-?[a-z]{1,2}\d?\b|cable|stack ?(?:port|adapter)|\busb|disk|\bssd\b', re.I)
_CHASIS_RE = re.compile(r'\bchassis\b|\bappliance\b|^switch system$|^switch \d+$|\bstack$', re.I)
_RANURA_RE = re.compile(r'^(?:switch \d+ )?(?:module|slot)\b|supervisor|line ?card|engine|\bWS-(?:X|SUP|F)\d?|\bVS-', re.I)
# De una configuración, las líneas que usa Huella: encabezados, nombre, failover, dominio y las interfaces con su IP y su VRF
LINEAS_IDENTIDAD_RE = re.compile(r'[!:]|hostname |failover|(?:ip )?domain[- ]name |interface |\s+(?:ip address|(?:ip )?vrf) ')
# Los lectores que dan una serie o un UUID. Si uno falló y la captura no dice la suya en otra salida, no se sabe de
# qué equipo es
DAN_IDENTIDAD = frozenset((
    'parse_cisco_running_config', 'parse_running_configuration', 'parse_ros_export', 'parse_cisco_show_version',
    'parse_mate_show_version', 'parse_ftd_clish_version', 'parse_edgeos_version', 'parse_hios_system_info', 'parse_ise_udi',
    'parse_ros_routerboard', 'parse_inventory', 'parse_show_module', 'parse_show_switch', 'parse_asa_failover'))
# El nombre con el que sale de fábrica un equipo: que dos capturas lo lleven no dice que sean del mismo
DE_FABRICA = frozenset(('switch', 'router', 'ciscoasa', 'pixfirewall', 'firewall', 'firepower', 'wlc', 'mikrotik', 'ubnt', 'vyos',
                        'pfsense', 'os10', 'dell', 'dellemc', 'force10', 'ftos', 'localhost'))
_ROLES = {'pri': 'primary', 'sec': 'secondary'}
_CONTEXTO_RE = re.compile(r'(?::\s*)?ASA Version \S+ <context>')
_ENLACE_RE = re.compile(r'failover (?:lan interface|link|interface ip) \S')
_DOMINIO_RE = re.compile(r'(?:ip )?domain[- ]name (?:vrf \S+ )?([A-Za-z0-9][\w.-]*)\s*$')
_DIRECCION_RE = re.compile(r'\s+ip address (\d[\d.]+) \d')
_MODELOS = ('model', 'hw_model', 'model_number', 'model_rancid')


class Huella(object):
    """Lo que dice qué equipo es, de una sesión o de varias que ya se sabe que son del mismo. `propias` son las series que da el
    sistema; `chasis` y `tarjetas`, las del inventario: en un Nexus 5000 o un ASA, la del sistema no es la del chasis."""

    def __init__(self, vistas=()):
        self.archivos, self.familias = set(), set()
        self.propias, self.chasis, self.tarjetas, self.uuid = set(), set(), set(), set()
        self.modelos, self.dominios = set(), set()   # pares (de dónde sale, valor)
        self.rol, self.estado, self.enlace, self.direcciones = set(), set(), set(), set()   # de su par de failover
        self.failover = self.sin_failover = self.sin_sufijo = self.con_mate = False
        self.modular = self.pila = self.contexto = False
        self.varias = False   # dos show version con distinta serie en la misma sesión
        for dev in vistas:   # antes que lo demás: la clase de una serie depende de la plataforma, y puede decirla otra vista
            self.familias |= dev.platform_hits
            if 'asa_signature' in dev.flags or 'clish' in dev.prompt_families:
                self.familias.add('cisco_asa')
        for dev in vistas:
            self._leer(dev)

    def sumar(self, otra):
        for k, v in vars(otra).items():
            setattr(self, k, getattr(self, k) | v)
        return self

    @property
    def fuertes(self):
        return self.propias | self.chasis

    @property
    def series(self):
        return self.fuertes or self.uuid

    @property
    def firewall(self):
        return bool(self.familias & {'cisco_asa', 'cisco_ftd'})

    def _leer(self, dev):
        """`dev` es un DeviceData: la sesión, o una de sus configuraciones leída aparte."""
        f = dev.facts
        self.archivos |= dev.source_files
        self.modular = self.modular or bool(_RANURAS_RE.search(f.get('model') or ''))
        self.pila = self.pila or sum(u['unit'].startswith('switch ') for u in dev.units) > 1
        self.varias = self.varias or len(set(u.get('serial') for u in dev.units if u['unit'] == 'chassis') - {'', None}) > 1
        self.con_mate = self.con_mate or any(u['unit'] == 'other_host' and u.get('serial') for u in dev.units)
        for sn in [u.get('serial') for u in dev.units] + [f.get(k) for k in ('serial', 'mate_serial', 'board_id')]:
            # En un Nexus de ranuras es la serie de la supervisora, que se cambia sin cambiar de equipo
            _anotar(self.tarjetas if self.modular and 'cisco_nxos' in self.familias else self.propias, sn)
        _anotar(self.uuid, f.get('uuid'))
        self._inventario([r for r in dev.inventory if not _FEX_RE.search('%s %s' % (r['name'], r['descr']))])
        for k in _MODELOS:
            if f.get(k):
                self.modelos.add((k, str(f[k]).upper()))
        self._par(dev)

    def _inventario(self, filas):
        def texto(r):
            return '%s %s %s' % (r['name'], r['descr'], r.get('pid') or '')
        filas = [r for r in filas if r.get('sn') and not _PIEZA_RE.search(texto(r))]
        chasis = [r for r in filas if not r.get('card') and (_CHASIS_RE.search(r['name']) or _CHASIS_RE.search(r['descr']))]
        if not chasis:   # una pila de 3750 los numera ('1', '2'); un equipo fijo solo trae su modelo, en la primera fila
            fijos = [r for r in filas if not r.get('card') and not _RANURA_RE.search(texto(r))]
            chasis = [r for r in fijos if r['name'].isdigit()] or fijos[:1]
        for r in filas:
            asa = 'cisco_asa' in self.familias and r['name'] == 'module 0'   # show module de un ASA: el módulo 0 es él
            _anotar(self.propias if asa else self.chasis if any(r is c for c in chasis) else self.tarjetas, r['sn'])

    def _par(self, dev):
        """Qué unidad de un par de failover es, por show failover, la configuración o el prompt; y el dominio de su nombre."""
        fo, este = dev.facts.get('failover') or {}, ''
        if fo.get('this') and fo.get('state') != 'Off':
            este = fo['this']['role'].lower()
            self.rol |= {este} & {'primary', 'secondary'}
        if este == 'this context':   # dentro de un contexto no dice cuál es la unidad, solo su estado
            self.contexto = True
            self.estado |= set(corto for largo, corto in (('active', 'act'), ('standby', 'stby'))
                               if fo['this']['state'].lower().startswith(largo))
        for fuente, nombre in dev.hostnames:
            partes = nombre.lower().split('/')
            if len(host_key(partes[0])) < len(partes[0]):
                self.dominios.add(('host', partes[0][len(host_key(partes[0])) + 1:]))
            if fuente == 'prompt':
                roles = set(_ROLES[p] for p in partes[1:] if p in _ROLES)
                estados = set(p for p in partes[1:] if p in ('act', 'stby'))
                self.rol |= roles
                self.estado |= estados
                self.sin_sufijo = self.sin_sufijo or not roles and not estados
                self.contexto = self.contexto or any(p not in FAILOVER_PROMPT_SEGMENTS for p in partes[1:])
        for cb in dev.config_blocks:
            for _ln, t in cb['lines']:
                if _ENLACE_RE.match(t):
                    self.enlace.add(' '.join(t.split()))
                m = _DIRECCION_RE.match(t)
                if m:
                    self.direcciones.add(m.group(1))
                m = _DOMINIO_RE.match(t)
                if m:
                    self.dominios.add(('config', m.group(1).lower()))
                self.contexto = self.contexto or bool(_CONTEXTO_RE.match(t))
        if dev.facts.get('failover_configured'):
            self.failover = True
            self.rol |= {(dev.facts.get('failover_lan_unit') or '').lower()} & {'primary', 'secondary'}
        elif any(cb.get('complete') for cb in dev.config_blocks):
            self.sin_failover = True   # la de un contexto nunca lo dice: está en la del sistema (_pareja)


def _anotar(donde, serie):
    s = (serie or '').strip().upper()
    if _SERIE_RE.match(s):
        donde.add(s)


def _coinciden(a, b):
    """Alguna serie que dice qué equipo es está en los dos. La de una tarjeta no lo dice: se cambia de un equipo a otro."""
    return bool(a.fuertes & (b.fuertes | b.tarjetas) or b.fuertes & a.tarjetas or a.uuid & b.uuid)


def _comparten_tarjeta(a, b):
    return bool(a.tarjetas & b.tarjetas)


def _distintas(a, b):
    """Las series prueban que son dos equipos: ninguna coincide y son de la misma clase. La del sistema y la del chasis lo son en
    IOS; en un Nexus fijo, la del sistema sale en alguna fila del inventario; en un ASA no se pueden comparar."""
    familias = a.familias | b.familias
    if a.chasis and b.chasis or a.uuid and b.uuid:
        return True
    if a.propias and b.propias:   # Dell da el número de serie o la etiqueta de servicio (7 letras), según el comando
        return not familias & {'dell_os9', 'dell_os10'} or \
            bool(set(len(s) == 7 for s in a.propias) & set(len(s) == 7 for s in b.propias))
    for x, y in ((a, b), (b, a)):
        if x.propias and y.chasis and ('cisco_nxos' in familias and y.tarjetas or familias & {'cisco_ios', 'cisco_iosxe', 'cisco_wlc9800'}
                                       and all(_SERIE_CISCO_RE.match(s) for s in x.propias | y.chasis)):
            return True
    return False


def _pareja(a, b, otras):
    """Las dos unidades de un par de failover: 3 si lo dicen las dos y su configuración es la misma, 2 si lo dicen las dos, 1 si lo
    dice una, 0 si no son un par. `otras`: alguna captura del mismo nombre, sin serie, es de un par."""
    if not (a.firewall and b.firewall) or a.con_mate or b.con_mate or \
            (a.sin_failover or b.sin_failover) and not (a.contexto or b.contexto) or \
            a.enlace and b.enlace and a.enlace != b.enlace or _cambia(a.modelos, b.modelos):
        return 0
    comunes = a.direcciones & b.direcciones
    if a.direcciones and b.direcciones and not comunes:
        return 0   # las dos unidades comparten configuración
    if a.rol and b.rol:
        if len(a.rol) > 1 or len(b.rol) > 1 or a.rol == b.rol:
            return 0
        return 3 if comunes and (a.enlace and a.enlace == b.enlace or a.contexto and b.contexto) else 2
    if a.estado and b.estado and not (a.rol or b.rol):
        return 0 if a.estado == b.estado else 2
    # El sufijo del prompt es parte de la configuración que comparten: si una lo enseña, la otra también
    for x, y in ((a, b), (b, a)):
        if (x.rol or x.estado) and not x.failover and y.sin_sufijo:
            return 0
    return int(bool(a.rol or b.rol or a.failover or b.failover or otras))


def _cambia(a, b):
    """True si dos conjuntos de (clase, valor) no comparten ningún valor de una clase que traen los dos."""
    clases = set(k for k, _v in a) & set(k for k, _v in b)
    return any(not (set(x for x in a if x[0] == k) & b) for k in clases)


class Grupo(object):
    """Las capturas de un equipo: sus índices en orden, `dudas` (qué hace dudar de que sea uno) y, si es un par de failover, los
    índices de cada unidad."""

    def __init__(self, indices, huella):
        self.indices, self.huella = sorted(indices), huella
        self.dudas, self.unidades, self.suelto = set(), [], False

    def unir(self, otro):
        self.indices = sorted(self.indices + otro.indices)
        self.huella = Huella().sumar(self.huella).sumar(otro.huella)
        self.dudas |= otro.dudas
        self.unidades += otro.unidades


def _juntar(grupos, relacion, al_unir):
    """Une los grupos que solo se relacionan entre ellos dos. Con dos candidatos no se sabe cuál es, y no se une ninguno."""
    suyos = [[j for j in range(len(grupos)) if j != i and relacion(grupos[i], grupos[j])] for i in range(len(grupos))]
    fuera = set()
    for i, js in enumerate(suyos):
        if len(js) == 1 and suyos[js[0]] == [i] and i < js[0]:
            al_unir(grupos[i], grupos[js[0]])
            grupos[i].unir(grupos[js[0]])
            fuera.add(js[0])
    return [g for i, g in enumerate(grupos) if i not in fuera]


def _cerrar(grupos, relacion):
    """Une todos los que se relacionan, también a través de otro: al unirse, un grupo puede coincidir con más."""
    out = []
    for nuevo in grupos:
        while True:
            otro = next((g for g in out if relacion(g.huella, nuevo.huella)), None)
            if otro is None:
                break
            out.remove(otro)
            nuevo.unir(otro)
        out.append(nuevo)
    return sorted(out, key=lambda g: (min(g.huella.series or {''}), sorted(g.huella.archivos), g.indices))


def _repartir(sueltos, equipos, relacion):
    """Cada captura sin serie, con el único equipo con el que se relaciona; devuelve las que no tienen uno, o tienen varios."""
    suyos = [[x for x in equipos if relacion(x.huella, g.huella)] for g in sueltos]
    for g, xs in zip(sueltos, suyos):
        if len(xs) == 1:
            xs[0].unir(g)
    return [g for g, xs in zip(sueltos, suyos) if len(xs) != 1]


def agrupar(huellas):
    """Reparte las capturas del mismo nombre, una Huella por cada una, en equipos (Grupo). El de la serie menor va primero, y al
    final, aparte, lo que no trae serie si hay dos equipos o más. No depende del orden de las capturas."""
    grupos = [Grupo([i], Huella().sumar(h)) for i, h in enumerate(huellas)]
    con = _cerrar([g for g in grupos if g.huella.series], _coinciden)
    sin = _cerrar([g for g in grupos if not g.huella.series], _comparten_tarjeta)
    par = any(g.huella.firewall and (g.huella.rol or g.huella.failover) for g in sin)

    def pareja(certeza):
        def al_unir(a, b):
            a.unidades = [list(a.indices), list(b.indices)]
            if certeza < 3:
                a.dudas.add('pair')
        return (lambda a, b: not a.unidades and not b.unidades and _pareja(a.huella, b.huella, par) >= certeza), al_unir

    for certeza in (3, 2, 1):
        con = _juntar(con, *pareja(certeza))
    con = _juntar(con, lambda a, b: not _distintas(a.huella, b.huella), lambda a, b: a.dudas.add('serial'))
    if len(con) > 1:   # por una tarjeta que solo tiene un equipo, o por venir en el archivo de uno solo
        sin = _repartir(sin, con, _comparten_tarjeta)
        sin = _repartir(sin, con, lambda a, b: bool(a.archivos & b.archivos))
    if len(con) == 1:
        con, sin = [], con + sin
    if sin:
        for g in sin[1:]:
            sin[0].unir(g)
        sin[0].suelto = bool(con)
        con.append(sin[0])
    for g in con:
        g.dudas |= _dudas([huellas[i] for i in g.indices])
    return con


def _dudas(huellas):
    """Qué cambia entre las capturas de un equipo que en un equipo no cambia."""
    def cambian(valores, cambia):
        distintos = set(frozenset(x) for x in valores)
        return any(cambia(a, b) for a in distintos for b in distintos)

    def ajenos(a, b):
        return bool(a and b and not a & b)
    out = set()
    if cambian([h.dominios for h in huellas], _cambia):
        out.add('domain')
    if not any(h.pila for h in huellas) and cambian([h.modelos for h in huellas], _cambia):
        out.add('model')   # en una pila, el modelo es el del miembro activo
    if cambian([set(_MARCA.get(f, f) for f in h.familias) for h in huellas], ajenos):
        out.add('platform')
    if any(h.varias for h in huellas) or not any(h.series for h in huellas) and cambian([h.tarjetas for h in huellas], ajenos):
        out.add('serial')
    return out


_MARCA = {'cisco_ftd': 'cisco_asa', 'cisco_iosxe': 'cisco_ios', 'cisco_wlc9800': 'cisco_ios'}
