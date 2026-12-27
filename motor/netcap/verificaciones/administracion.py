# -*- coding: utf-8 -*-
"""Plano de administración: MG-01 a MG-07, MG-10, MG-12 y MG-13"""

import collections
import ipaddress
import re

from .. import fuentes
from ..comandos import casa_palabra, resto_tras
from ..constantes import CONF_CONFIG, CONF_INFERRED, CONF_OUTPUT, WEAK_CREDENTIAL_STORAGE
from ..ipv4 import is_ipv4
from ..parsers.acl_cisco import port_number
from ..parsers.registro import command_tokens
from ..util import _unique, ref
from .ayudas import (LINEAS_EJEMPLO, MOTIVOS_SYSLOG, MOTIVO_FILTRO, MOTIVO_SIN_GUARDADO, MOTIVO_SIN_SYSLOG, afirma_ausencia,
                     is_external_iface, motivo_sin_afirmar, seccion_entera, sin_cierre)
from .usos_acl import _textos


# Motivo de no evaluada de una verificación de ausencia con configuración parcial o filtrada
PARTIAL_NO_EVIDENCE = 'partial or filtered configuration: no evidence in the capture (absence is not asserted)'

# 1.8.0 (D-76): sin sangría no se sabe qué va dentro de cada 'line' (marca 'sin_sangria', de parsers.config_ios)
SIN_SANGRIA = 'the configuration was pasted without indentation: capture it again'
DELL = ('dell_os9', 'dell_os10')
# 1.8.0 (D-105): por qué no se afirma que falta el NTP
NTP_FTD = 'on FTD the time is set in the platform; capture show ntp'
NTP_FXOS = 'the time comes from FXOS (show clock detail): NTP is configured on the chassis; capture show ntp on FXOS'
NTP_CONTEXTO = 'in a security context the time is set in the system context; capture show running-config ntp there'
# Órdenes de IOS que también son una fuente de hora, y la marca de un contexto de ASA
_OTRA_HORA_RE = re.compile(r'^(?:sntp server \S|s?ntp (?:broadcast|multicast) client\b)')
_CONTEXTO_RE = re.compile(r'^ASA Version \S+\s+<context>')
_TEXTO_RE = re.compile(r'^(?:description|remark|name|banner)\b')
_SIN_CLAVE_RE = re.compile(r'^username (\S+)(?: \S+)*? nopassword\b')
# El ASA enmascara el valor, pero deja escrito cómo lo guarda
_TAPADA_RE = re.compile(r'^(?:username (?P<user>\S+) password|(?P<enable>enable) password|passwd) \*+ (?P<kind>encrypted|pbkdf2)\b')


# --- líneas de la configuración ------------------------------------------------------------------------------------------

def _ordenes(dev):
    """(orden sin espacios, ref) de las configuraciones de Cisco y Dell, sin comentarios ni avisos."""
    for cb in dev.config_blocks:
        if cb.get('family') not in ('cisco', None):
            continue
        avisos = () if dev.platform in ('cisco_asa', 'cisco_ftd') else _textos(cb['lines'])[0]
        for ln, t in cb['lines']:
            s = t.strip()
            if s and s[0] != '!' and ln not in avisos:
                yield s, ref(cb['file'], ln)


def _bloque_de(dev, ref_):
    """La configuración que contiene esa línea ('archivo:línea') y el número de la línea, o (None, 0)."""
    f, _sep, n = ref_.rpartition(':')
    n = int(n) if n.isdigit() else 0
    return next(((cb, n) for cb in dev.config_blocks if cb['file'] == f and cb['start'] <= n <= cb['end']), (None, 0))


def _suelta(cb):
    """True si se pidió con un filtro que deja líneas sueltas ('| include'): de una sección solo se ve lo que casa."""
    return not cb.get('complete') and cb.get('exclude') is None and '|' in cb['cmd'] and \
        not re.search(r'\|\s*(?:sec|beg)', cb['cmd'], re.I)


def _seccion_vista(dev, ref_):
    """True si lo que no está en la sección que empieza en ref_ no lo tiene el equipo: ni la cortó la captura ni un filtro."""
    cb = _bloque_de(dev, ref_)[0]
    return cb is None or not _suelta(cb) and bool(cb.get('closed') or seccion_entera(dev, ref_))


def _tapadas(ordenes):
    """Credenciales del ASA con el valor enmascarado ('password ***** encrypted'), con la forma de credenciales_quitadas."""
    casos = [(_TAPADA_RE.match(s), r) for s, r in ordenes]
    return [{'kind': 'login', 'storage': 'md5' if m.group('kind') == 'encrypted' else 'pbkdf2', 'ref': r,
             'label': 'user ' + m.group('user') if m.group('user') else 'enable' if m.group('enable') else 'passwd'}
            for m, r in casos if m]


def _syslog_sin_ver(ordenes, entera):
    """Motivo si no se ve lo que hace falta para que un ASA mande algo a sus servidores de syslog, y no se puede decir que falte: la
    configuración no está entera o, para 'logging trap', no trae la línea 'ASA Version', sin la que parsers.config_asa no lo exige
    porque podría ser un FTD."""
    faltan = [] if entera or any(s == 'logging enable' for s, _r in ordenes) else ['"logging enable"']
    if not any(re.match(r'logging (?:trap|class .*\btrap) ', s) for s, _r in ordenes) and not (
            entera and any(s.startswith('ASA Version ') for s, _r in ordenes)):
        faltan.append('"logging trap"')
    return 'no %s line in the captured configuration' % ' or '.join(faltan) if faltan else ''


def _web_pfsense(dev):
    """[('http' o 'https', ref)] de la administración web en config.xml: <protocol> dentro de <webgui>."""
    out = []
    for cb in dev.config_blocks if dev.platform == 'pfsense' else ():
        dentro = False
        for ln, t in cb['lines']:
            for m in re.finditer(r'<(/?)webgui>|<protocol>\s*(?:<!\[CDATA\[)?\s*(https?)\b', t):
                if not m.group(2):
                    dentro = not m.group(1)
                elif dentro:
                    out.append((m.group(2), ref(cb['file'], ln)))
    return out


# --- access-class: qué deja entrar su ACL ---------------------------------------------------------------------------------

_ACL_RE = re.compile(r'^(?:ip access-list (?:(?P<acl_type>standard|extended) )?(?P<nombre>\S+)|'
                     r'access-list (?P<num>\d+) (?P<ace>.+))$')
_GRUPO_RE = re.compile(r'^object-group (?:network|ip address) (\S+)$')
_ACE_RE = re.compile(r'^(?:(?:seq )?\d+ )?(permit|deny) (.+)$')
_CUALQUIERA = ipaddress.IPv4Network('0.0.0.0/0')
_PUERTOS_ADMIN = {'ssh': 22, 'telnet': 23}


def _acls(cb):
    """Lo que define una configuración: {nombre: {'acl_type', 'aces': [(línea, texto)], 'fin'}} de sus ACL, y {nombre: [texto]} de
    sus grupos de direcciones. 'fin' es la última línea sin sangría de la ACL."""
    acls, grupos, actual, acl = {}, {}, None, None
    for ln, t in cb['lines']:
        s = ' '.join(t.split())
        if not s:   # la captura a doble espacio no cierra nada
            continue
        if s[0] == '!':
            actual = actual if t[0].isspace() else None
            continue
        if t[0].isspace() or actual is not None and _ACE_RE.match(s):   # la segunda, pegada sin sangría
            if actual is not None:
                actual.append((ln, s))
                if acl and not t[0].isspace():
                    acl['fin'] = ref(cb['file'], ln)
            continue
        m, g, acl = _ACL_RE.match(s), _GRUPO_RE.match(s), None
        actual = grupos.setdefault(g.group(1), []) if g else None
        if m:
            num = m.group('num')
            n = int(num or 0)
            acl = acls.setdefault(num or m.group('nombre'), {'aces': []})
            acl['acl_type'] = m.group('acl_type') or ('standard' if 1 <= n <= 99 or 1300 <= n <= 1999 else 'extended')
            acl['fin'] = ref(cb['file'], ln)
            if num:
                acl['aces'].append((ln, m.group('ace')))
            else:
                actual = acl['aces']
    return acls, grupos


def _direccion(toks, i):
    """(red, grupo, posición siguiente) de la dirección que empieza en toks[i], con máscara comodín. La red es None si es un
    grupo o no se entiende."""
    a = toks[i] if i < len(toks) else ''
    b = toks[i + 1] if i + 1 < len(toks) else ''
    if a == 'any':
        return _CUALQUIERA, '', i + 1
    if a in ('object-group', 'addrgroup') and b:
        return None, b, i + 2
    if a == 'host' and is_ipv4(b):
        return ipaddress.IPv4Network(b), '', i + 2
    try:
        if '/' in a:
            return ipaddress.IPv4Network(a, strict=False), '', i + 1
        if is_ipv4(a) and is_ipv4(b):   # con comodín: 0.0.0.0 es un equipo y 255.255.255.255, cualquiera
            n = int(ipaddress.IPv4Address(b))
            largo = 32 if n & (n + 1) else 32 - n.bit_length()   # uno salteado no abarca a cualquiera: basta su dirección
            return ipaddress.IPv4Network('%s/%d' % (a, largo), strict=False), '', i + 2
        if is_ipv4(a):
            return ipaddress.IPv4Network(a), '', i + 1
    except ValueError:
        pass
    return None, '', i


def _puertos(toks, i, piden):
    """(cuáles de los puertos `piden` abarca la condición que empieza en toks[i], posición siguiente). Sin condición, todos;
    None si no se entiende."""
    op = toks[i] if i < len(toks) else ''
    if op not in ('eq', 'neq', 'gt', 'lt', 'range'):
        return piden, i
    nums, j = [], i + 1
    while j < len(toks) and port_number(toks[j]) is not None and (op in ('eq', 'neq') or len(nums) < 1 + (op == 'range')):
        nums.append(port_number(toks[j]))
        j += 1
    if not nums or op == 'range' and len(nums) < 2:
        return None, j
    casa = {'eq': lambda p: p in nums, 'neq': lambda p: p not in nums, 'gt': lambda p: p > nums[0], 'lt': lambda p: p < nums[0],
            'range': lambda p: nums[0] <= p <= nums[-1]}[op]
    return set(p for p in piden if casa(p)), j


def _grupo_abierto(grupos, nombre, vistos=()):
    """True si el grupo de direcciones incluye cualquiera, False si no, y None si no está en la configuración."""
    if nombre not in grupos:
        return None
    for _ln, s in grupos[nombre]:
        toks = s.split()
        toks = toks[1:] if toks[0].isdigit() else toks
        if toks[:1] == ['group-object'] and len(toks) > 1 and toks[1] not in vistos:
            dentro = _grupo_abierto(grupos, toks[1], vistos + (nombre,))
            if dentro is not False:
                return dentro
        elif toks[:1] == ['any'] or toks[0].endswith('/0') or toks[0] == '0.0.0.0' and toks[1:2] in (['0.0.0.0'],
                                                                                                    ['255.255.255.255']):
            return True
    return False


def _acl_abierta(dev, nombre, acl, grupos, piden, archivo):
    """Qué deja entrar una ACL a los puertos de administración `piden`: ('open', ref de la entrada) si es cualquier origen,
    ('empty', '') si no tiene entradas, ('', '') si restringe, o ('unknown', motivo)."""
    piden, duda, hay = set(piden), '', False
    for ln, texto in acl['aces']:
        m = _ACE_RE.match(texto)
        if not m:
            if texto.split()[0] in ('evaluate', 'dynamic'):
                hay, duda = True, duda or 'ACL %s has an entry that was not read (%s)' % (nombre, ref(archivo, ln))
            continue
        hay = True
        accion, toks = m.group(1), m.group(2).split()
        red, grupo, i = None, '', 0
        destino, puertos = _CUALQUIERA, set(piden)
        if acl['acl_type'] == 'standard':
            red, grupo, i = _direccion(toks, 0)
        else:
            servicio = toks[0] == 'object-group'
            if not servicio and toks[0] not in ('ip', 'ipv4', 'tcp', '6') and (toks[0].isdigit() or toks[0].isalpha()):
                continue   # otro protocolo: no es administración
            red, grupo, i = _direccion(toks, 2 if servicio else 1)
            if red is not None or grupo:
                _origen, i = _puertos(toks, i, piden)
                destino, _g, i = _direccion(toks, i)
                puertos, i = _puertos(toks, i, piden)
            if servicio or destino is None:
                puertos = None
            if 'established' in toks[i:] or 'fragments' in toks[i:]:
                continue
        abierto = _grupo_abierto(grupos, grupo) if grupo else None if red is None else red == _CUALQUIERA
        if abierto is False or puertos is not None and not puertos & piden:
            continue
        if abierto is None or puertos is None:
            duda = duda or ('object-group %s of ACL %s not captured' % (grupo, nombre) if grupo and grupo not in grupos else
                            'ACL %s has an entry that was not read (%s)' % (nombre, ref(archivo, ln)))
        elif accion == 'deny':
            piden -= puertos if destino == _CUALQUIERA else set()
        elif not any(is_ipv4(a) and ipaddress.IPv4Address(a) in destino for a in ['0.0.0.0'] * (destino == _CUALQUIERA) + [
                r['ipv4'] for r in dev.ifaces.values()]):
            duda = duda or 'ACL %s permits any source to %s, not seen as an address of the device' % (nombre, destino)
        elif not duda:
            return 'open', ref(archivo, ln)
    return ('unknown', duda) if duda else ('', '') if hay else ('empty', '')


def _clases_de_acceso(dev, linea):
    """[(ACL, 'in' o 'out')] de una sección 'line'. 'access_class_all' las trae todas; sin ella se leen de la sección. Sin
    sentido escrito (Dell), la ACL es de entrada."""
    if 'access_class_all' in linea:
        return linea['access_class_all']
    out = []
    cb, n = _bloque_de(dev, linea['ref'])
    for ln, t in cb['lines'] if cb else ():
        if ln > n and t.strip():
            if not t[0].isspace():
                break
            m = re.match(r'^\s+(?:ip )?access-class (\S+)(.*)$', t)
            if m:
                out.append((m.group(1), 'out' if 'out' in m.group(2).split() else 'in'))
    return out or ([(linea['access_class'], 'in')] if linea['access_class'] else [])


def _esconde_clase(dev):
    """True si el filtro con que se capturó la configuración pudo quitar una access-class."""
    return dev.config_hides(*LINEAS_EJEMPLO['MG-02'] + ((' ip access-class 10 in',) if dev.platform in ('cisco_nxos', 'dell_os10')
                                                       else ()))


def _acceso(dev, linea, leidas):
    """Cómo queda una sección vty: [(texto del hallazgo, ref)] y [motivo de lo que no se pudo evaluar]. `leidas` guarda las ACL
    de cada configuración, para leerlas una vez."""
    clases = _clases_de_acceso(dev, linea)
    entrada = _unique([n for n, sentido in clases if sentido != 'out'])
    propio = _bloque_de(dev, linea['ref'])[0]
    bloques = [cb for cb in dev.config_blocks if cb.get('family') in ('cisco', None)]
    for cb in bloques:
        if id(cb) not in leidas:
            leidas[id(cb)] = _acls(cb)
    if not entrada:
        if not _seccion_vista(dev, linea['ref']) or _esconde_clase(dev) or \
                not afirma_ausencia(dev, 'MG-02') and not sin_cierre(dev):
            return [], []
        fuera = ' in (access-class %s is out)' % clases[0][0] if clases else ''
        return [('%s without access-class%s.' % (linea['name'], fuera), linea['ref'])], []
    piden = set(v for k, v in _PUERTOS_ADMIN.items() if k in (linea['transport'] or ())) or set(_PUERTOS_ADMIN.values())
    entera = propio is not None and propio.get('closed') and (propio.get('complete') or propio.get('exclude') is not None)
    juntas = 'config_saved_rest' in dev.flags   # COR-5: la guardada trae solo lo que la otra no enseña; las dos son una
    malas, dudas = [], []
    # Sin ACL o sin entradas, en IOS entra cualquiera. En NX-OS y Dell no consta: se dice y no es un hallazgo
    consta = dev.platform in ('cisco_ios', 'cisco_iosxe', 'cisco_wlc9800')
    sin_constar = 'ACL %s %s: not known whether that restricts access on this platform'
    for nombre in entrada:
        oculta = dev.config_hides('ip access-list standard ' + nombre, 'ip access-list extended ' + nombre,
                                  'access-list %s permit any' % nombre)
        define = [cb for cb in bloques if nombre in leidas[id(cb)][0]]
        if not juntas and (any(cb is propio for cb in define) or entera and not oculta):   # manda su misma configuración
            define = [cb for cb in define if cb is propio]
        if not define:
            if not afirma_ausencia(dev, 'MG-02') or oculta:
                dudas.append('ACL %s not captured' % nombre)
            elif consta:
                malas.append(('%s: access-class %s does not exist.' % (linea['name'], nombre), linea['ref']))
            else:
                dudas.append(sin_constar % (nombre, 'does not exist'))
            continue
        vistas = set()
        for cb in define:
            acl = leidas[id(cb)][0][nombre]
            que, dato = _acl_abierta(dev, nombre, acl, leidas[id(cb)][1], piden, cb['file'])
            if que in ('', 'empty') and (_suelta(cb) or dev.config_hides(' permit any', ' 10 permit ip any any',
                                                                         ' permit 10.0.0.0 0.0.0.255')):
                que, dato = 'unknown', 'ACL %s was captured with a filter' % nombre
            elif que in ('', 'empty') and not _seccion_vista(dev, acl['fin']):
                que, dato = 'unknown', 'ACL %s is cut' % nombre
            vistas.add((que, dato))
        que, dato = sorted(vistas)[0]
        if len(set(q for q, _d in vistas)) > 1:
            dudas.append('the captures of the device disagree on ACL %s' % nombre)
        elif que == 'unknown':
            dudas.append(dato)
        elif que == 'empty' and not consta:
            dudas.append(sin_constar % (nombre, 'has no entries'))
        elif que:
            malas.append(('%s: access-class %s %s.' % (linea['name'], nombre, 'permits any source' if que == 'open' else
                                                       'has no entries'), ';'.join(x for x in (linea['ref'], dato) if x)))
    return malas, dudas


# --- respaldos (MG-10) ----------------------------------------------------------------------------------------------------

_ENVIO_RE = re.compile(r'^((?:<[^<>]*>|[^<>])*?)\s*(?:\|\s*(?:r(?:e\w*)?|t(?:ee?)?|a(?:p\w*)?)|>)\s+(?:/append\s+)?(\S+)')
_COMANDO_RE = re.compile(r'(?:"[^"]*"|[^;])+')   # los que van en una línea separados por ';', con sus comillas enteras
_DICE_RE = re.compile(r'(?:syslog|puts|echo|comment|mail)\b')   # escriben un texto; no copian nada
_SALE_RE = re.compile(r'\bcopy\s|(?:\|\s*\w+|\s>)\s+(?:/\w+\s+)?"?\w+://', re.I)
_IMAGEN_RE = re.compile(r'\.(?:bin|pkg|iso|spa|img|swi|rpm|smu|p?cap|pcapng|html?|pem|pfx|p12|cer)$|-mz\b|packages\.conf$', re.I)
_CONFIG_RE = re.compile(r'conf|cfg|running|startup|backup', re.I)
_OTRO_RE = re.compile(r'\.(?:tar|gz|log|xml|dat|csv)$|^(?:crashinfo|core|syslog|logging|tech|dir)\b', re.I)


def _es_config(origen, escritos=()):
    """Si lo que se copia es la configuración: True, False o None si el nombre no lo dice. `escritos` son los archivos en los
    que la misma configuración manda guardarla."""
    nombre = re.split(r'[:/]', origen)[-1]
    if origen in escritos or casa_palabra(nombre, 'running-config:1') or casa_palabra(nombre, 'startup-config:1'):
        return True
    if _IMAGEN_RE.search(nombre):
        return False
    return True if _CONFIG_RE.search(nombre) else False if _OTRO_RE.search(nombre) else None


def _muestra_config(orden):
    """True si la orden escribe la configuración: show running-config, more system:running-config..."""
    toks = orden.split()
    return any(resto_tras(toks, x) is not None for x in ('show:2 running-config:1', 'show:2 startup-config:4',
                                                         'show:2 configuration:4')) or \
        toks[:1] == ['more'] and len(toks) > 1 and _es_config(toks[1]) is True


def _envios(orden, escritos, asa=False):
    """[(origen, destino, si es la configuración, 'copy' o 'redirect')] de los comandos de una línea. Agrega a `escritos` los
    archivos en los que guarda la configuración. De lo que solo escribe un texto sale (texto, '', False, 'text')."""
    m = re.search(r'\bcommand\s+"((?:\\.|[^"\\])*)"', orden)
    out = []
    for cmd in _COMANDO_RE.findall(m.group(1).replace('\\"', '"') if m else orden):
        cmd = re.sub(r'^(?:action\s+\S+\s+|alias\s+\S+\s+\S+\s+)?(?:cli\s+(?:command\s+)?)?(?:do\s+)?', '', cmd.strip().strip('"'))
        if _DICE_RE.match(cmd):
            out.append((cmd, '', False, 'text'))
            continue
        m = _ENVIO_RE.match(cmd)
        if m:
            fila = (m.group(1), m.group(2), _muestra_config(m.group(1)), 'redirect')
        else:
            m = re.search(r'\bcopy\s+(.*)$', cmd, re.I)
            args = [x.strip('"') for x in m.group(1).split() if x[0] != '/' or '/' in x[1:]] if m else []
            if asa and len(args) == 3 and re.match(r'[\w.-]+$', args[0]) and _es_config(args[0]) is not True:
                del args[0]   # la interfaz por la que sale
            if len(args) < 2:
                continue
            es = _es_config(args[0], escritos)
            fila = (args[0], next((x for x in args[1:] if es and '://' in x), args[1]), es, 'copy')
        out.append(fila)
        if fila[2]:
            escritos.add(fila[1])
    return out


# --- comandos capturados que ningún lector leyó -----------------------------------------------------------------------------

RESUMEN_BGP = 'show:2 * bgp:2 * summary:2'
# Por verificación, las palabras (con su abreviatura más corta) de los comandos que traen su dato y no tienen lector, o tienen una
# forma que el lector no conoce. '*' son palabras cualesquiera; '$', el final del comando. Lo que siga a lo escrito no importa.
SIN_LECTOR = {
    'MG-01': ('show:2 feature:4 $', 'show:2 * telnet:4', 'show:2 line:3', 'ip service print'),
    'MG-02': ('show:2 * access-lists:4', 'show:2 line:3', 'ip service print'),
    'MG-03': ('show:2 ip:2 http:2', 'show:2 http:2', 'show:2 feature:4 $', 'show:2 nxapi:2', 'ip service print'),
    'MG-04': ('show:2 snmp:2 $', 'show:2 snmp:2 community:4', 'show:2 snmp:2 host:1'),
    'MG-05': ('show:2 ntp:2', 'show:2 sntp:2'),
    'MG-06': ('show:2 logging:3 $', 'show:2 logging:3 server:4', 'show:2 logging:3 setting:3', 'system logging'),
    'MG-09': ('ip service print', 'ip firewall filter print'),
    'ST-01': (RESUMEN_BGP, 'show:2 * bgp:2 * neighbors:1', 'show:2 * ospf:2 * neighbors:1'),
    'ST-03': ('show:2 interfaces:3 $', 'show:2 interfaces:3 * status:4', 'show:2 interfaces:3 * brief:2',
              'show:2 interfaces:3 * description:3', 'show:2 ip:2 interface:1 brief:2'),
    'ST-04': ('show:2 * ospf:2 * interface:1', 'show:2 * ospf:2 * neighbors:1'),
    'ST-05': ('wg show', 'sudo wg show'),
    'ST-06': ('show:2 crypto:2 * sa:2', 'show:2 crypto:2 session:3', 'show:2 vpn-sessiondb:3', 'show:2 vpn:3 ipsec:3 sa:2',
              'ipsec status|statusall'),
    'ST-07': ('show:2 * bgp:2 * neighbors:1',),
}


def _trata_de(toks, palabras):
    """True si el comando empieza con esas palabras."""
    if not palabras or palabras[0] == '$':
        return not palabras or not toks
    if palabras[0] == '*':
        return any(_trata_de(toks[i:], palabras[1:]) for i in range(len(toks) + 1))
    return bool(toks) and casa_palabra(toks[0], palabras[0]) and _trata_de(toks[1:], palabras[1:])


def capturados_sin_lector(dev, check):
    """Comandos capturados que tratan de esa verificación y que ningún lector leyó, en orden y sin repetir."""
    out = set()
    for c in dev.commands:
        if c['status'] == 'no_records' or not c.get('parser') and c['status'] in ('unparsed', 'truncated', 'no_end'):
            toks = command_tokens('routeros' if dev.platform == 'routeros' else 'cisco', c['command'])
            if any(_trata_de(toks, spec.split()) for spec in SIN_LECTOR.get(check, ())):
                out.add(' '.join(c['command'].split()))
    return sorted(out)


def resumen_bgp_sin_lector(dev):
    """True si se capturó un resumen de BGP (VPNv6, EVPN, el de una VRF) que ningún lector lee: puede traer otros vecinos."""
    return any(not c.get('parser') and c['status'] in ('unparsed', 'truncated', 'no_end') and
               _trata_de(command_tokens('cisco', c['command']), RESUMEN_BGP.split()) for c in dev.commands)


class Administracion(object):
    """Métodos de CheckEngine: Plano de administración: MG-01 a MG-07, MG-10, MG-12 y MG-13."""

    # --- plano de gestión ---
    def mgmt(self, dev):
        did = dev.device_id
        plat = dev.platform
        cfg = dev.cfg
        has_cfg = 'config' in dev.flags
        full = 'config_complete' in dev.flags
        cisco_fw = plat in ('cisco_asa', 'cisco_ftd')
        ios = plat in ('cisco_ios', 'cisco_iosxe', 'cisco_nxos', 'cisco_wlc9800')
        dell = plat in DELL
        lineas = ios or dell   # sus vty van en secciones 'line'
        edge = plat == 'edgeos'
        ordenes = list(_ordenes(dev)) if cisco_fw or lineas else []
        nocfg = 'no configuration captured (show running-config / show configuration commands)'
        if has_cfg and plat == 'unknown':   # 1.8.0 (D-63): la configuración está; no se sabe de qué equipo es
            nocfg = 'the platform could not be identified'
        # R10-4: sin saber la marca no se sabe cómo escribe su NTP ni su registro. La de ISE se conoce por su cierre
        sin_marca = plat == 'unknown' and not any(fuentes.config_cerrada('ise', cb['lines']) for cb in dev.config_blocks)
        nofull = nocfg if has_cfg and sin_marca else \
            'no full configuration (show running-config without a filter and with its end marker)'
        noplat = 'not applicable or no parser for the platform'
        partial = PARTIAL_NO_EVIDENCE

        def no_ev(clave, otro):
            """Motivo de no evaluada: el fijo si el filtro (D26) o la falta de cierre pudo esconder las líneas."""
            return motivo_sin_afirmar(dev, clave, otro)

        def plana(clave):
            """True si las líneas vty no se leyeron por falta de sangría y ninguna otra captura entera las trae."""
            return lineas and 'sin_sangria' in dev.flags and not afirma_ausencia(dev, clave)

        # MG-01
        if has_cfg and (cisco_fw or lineas or edge):
            absent = afirma_ausencia(dev, 'MG-01')
            n0 = len(self.findings)
            telnet = [(s, r) for s, r in ordenes if dell and re.match(r'(?:no )?ip telnet server enable$', s)]
            for e in cfg['telnet_access'] + [{'value': s, 'ref': r} for s, r in telnet if s[:3] != 'no ']:
                self.add('MG-01', 'high', did, e['value'], 'Telnet management permitted: "%s".' % e['value'], e['ref'])
            for ln in cfg['lines']:
                if ln['vty'] and ln['transport'] and any(x in ('telnet', 'all') for x in ln['transport']):
                    self.add('MG-01', 'high', did, ln['name'], '%s accepts Telnet (transport input %s).'
                             % (ln['name'], ' '.join(ln['transport'])), ln['ref'])
            for e in cfg['edgeos_services']:
                if e['svc'] == 'telnet':
                    self.add('MG-01', 'high', did, 'service telnet', 'Telnet service enabled.', e['ref'])
                    break
            if absent and ios and plat != 'cisco_nxos':
                # CHK-15 y D-102: IOS e IOS-XE sin 'transport input' en las vty: el valor por defecto depende de la versión
                for ln in cfg['lines']:
                    if ln['vty'] and not ln['transport'] and not cfg['telnet_access'] and _seccion_vista(dev, ln['ref']):
                        self.add('MG-01', 'medium', did, ln['name'], 'Lines %s without transport input: on %s '
                                 'the default value may accept Telnet (verify with show line).' % (
                                     ln['name'], 'classic IOS' if plat == 'cisco_ios' else 'IOS-XE'), ln['ref'], conf=CONF_INFERRED)
            ok = absent or len(self.findings) > n0
            if absent and plat == 'dell_os9' and not telnet:
                self.cover(did, 'MG-01', False, fuentes.PARTE + 'the configuration does not say whether the Telnet server is on')
            elif plana('MG-01'):
                self.cover(did, 'MG-01', False, (fuentes.PARTE if ok else '') + SIN_SANGRIA)
            else:
                self.cover(did, 'MG-01', ok, 'evaluated' if ok else no_ev('MG-01', partial))
        else:
            self.cover(did, 'MG-01', False, nocfg if (cisco_fw or lineas or edge or plat == 'unknown') else noplat)
        # MG-02
        n0 = len(self.findings)
        if cisco_fw and has_cfg:
            http_on = bool(cfg['http_server'])
            for kind in ('ssh', 'http'):
                for e in cfg[kind + '_access']:
                    if kind == 'http' and not http_on:
                        continue
                    anyorig = (e['net'] == '0.0.0.0' and e['mask'] == '0.0.0.0') or e['net'] in ('::/0', '0::0/0')
                    # v1.2.0: EXTERNAL por dominio, por IP pública o por contener el next-hop de la ruta por defecto
                    ext, ext_why = is_external_iface(self.run, dev, e['if'])
                    if anyorig or ext:
                        why = 'from any source' if anyorig else 'through %s interface (%s)' % (
                            'a THIRD-PARTY' if ext_why.startswith('THIRD-PARTY') else 'an EXTERNAL', ext_why)
                        self.add('MG-02', 'high', did, e['value'], '%s management %s: "%s".'
                                 % (kind.upper(), why, e['value']), e['ref'])
            falta = next((k for k in ('ssh_access', 'http_access', 'http_server') if not afirma_ausencia(dev, k)), '')
            why = no_ev(falta, nofull) if falta else 'evaluated'   # D-109: un trozo no dice que no hay más accesos
            self.cover(did, 'MG-02', not falta, fuentes.PARTE + why if falta and len(self.findings) > n0 else why)
        elif lineas and has_cfg:
            dudas, leidas = [], {}
            for ln in cfg['lines']:
                if ln['vty'] and ln['transport'] != ['none']:
                    malas, otras = _acceso(dev, ln, leidas)
                    dudas.extend(otras)
                    for desc, ref_ in malas:
                        self.add('MG-02', 'high', did, ln['name'], desc, ref_)
            hay = len(self.findings) > n0
            oculta = _esconde_clase(dev)
            ok = not oculta and (afirma_ausencia(dev, 'MG-02') or sin_cierre(dev) and (hay or any(
                ln['vty'] and seccion_entera(dev, ln['ref']) for ln in cfg['lines'])))
            parte = fuentes.PARTE if dudas or hay else ''
            if plana('MG-02'):
                dudas.append(SIN_SANGRIA)
            why = '; '.join(_unique(dudas)) or ('' if ok else MOTIVO_FILTRO if oculta else no_ev('MG-02', nofull))
            self.cover(did, 'MG-02', not why, parte + why if why else 'evaluated')
        elif edge and afirma_ausencia(dev, 'MG-02'):
            local_fw, duda = (True, '') if cfg['edgeos_fw_local'] else self._zona_local(dev)
            abiertos = []
            for svc in ('ssh', 'gui'):
                entries = [e for e in cfg['edgeos_services'] if e['svc'] == svc]
                if entries and not any(e['path'][:1] == ['listen-address'] for e in entries) and not local_fw:
                    abiertos.append((svc, entries[0]['ref']))
            duda = abiertos and duda   # solo cuenta si cambia lo que se dice
            self.cover(did, 'MG-02', not duda, fuentes.PARTE + duda if duda else 'evaluated')
            for svc, r in () if duda else abiertos:
                self.add('MG-02', 'high', did, 'service %s' % svc, 'Service %s without listen-address and without a '
                         'local firewall: reachable from any source.' % svc, r)
        else:
            self.cover(did, 'MG-02', False, (no_ev('MG-02', nofull) if (lineas or edge) else nocfg)
                       if (cisco_fw or lineas or edge or plat == 'unknown') else noplat)
        # MG-03
        estado = [e for e in cfg['http_status'] if e['http'].lower() in ('enabled', 'disabled')]
        if ios and (has_cfg or estado):
            n0 = len(self.findings)
            for e in cfg['ios_http_server']:
                self.add('MG-03', 'medium', did, 'ip http server', 'Unencrypted HTTP server enabled.', e['ref'])
            nxapi = any(s == 'feature nxapi' for s, _r in ordenes)
            for s, r in ordenes if plat == 'cisco_nxos' else ():
                if s == 'feature http-server' or nxapi and s.startswith('nxapi http port '):
                    self.add('MG-03', 'medium', did, s, 'Unencrypted HTTP server enabled: "%s".' % s, r)
            for e in estado if len(self.findings) == n0 else ():
                if e['http'].lower() == 'enabled':
                    self.add('MG-03', 'medium', did, 'ip http server', 'Unencrypted HTTP server enabled (show ip http server '
                             'status).', e['ref'], conf=CONF_OUTPUT)
            ok = bool(estado) or len(self.findings) > n0 or afirma_ausencia(dev, 'MG-03')
            self.cover(did, 'MG-03', ok, 'evaluated' if ok else no_ev('MG-03', partial))
        elif plat == 'pfsense':
            webs = _web_pfsense(dev)
            for proto, r in webs:
                if proto == 'http':
                    self.add('MG-03', 'medium', did, 'webgui', 'Web administration over unencrypted HTTP.', r)
            self.cover(did, 'MG-03', bool(webs), 'evaluated' if webs else 'no protocol of the web administration in the captured '
                       'evidence (config.xml, webgui section)')
        else:
            self.cover(did, 'MG-03', False, nocfg if ios else 'only IOS/IOS-XE')
        # MG-04
        if has_cfg or 'snmp_evidence' in dev.flags:
            if cfg['snmp_v12']:
                e = cfg['snmp_v12'][0]
                self.add('MG-04', 'medium', did, 'snmp', 'SNMP v1/v2c with a configured community (%d line(s)).'
                         % len(cfg['snmp_v12']), e['ref'])
            # D-107: una línea de SNMPv3 no prueba que falte la comunidad
            ok = afirma_ausencia(dev, 'MG-04') or 'snmp_evidence' in dev.flags or bool(cfg['snmp_v12'])
            if ok and cfg['snmp_v12'] and cfg['ros_snmp'] and not any(e.get('enabled') for e in cfg['ros_snmp']):
                self.cover(did, 'MG-04', False, fuentes.PARTE + 'capture /snmp print to confirm that SNMP is enabled')
            else:
                self.cover(did, 'MG-04', ok, 'evaluated' if ok else no_ev('MG-04', partial))
        else:
            self.cover(did, 'MG-04', False, nocfg)
        # MG-05
        fxos_time = (dev.facts.get('time_source') or {}).get('value', '').upper() == 'FXOS'
        filtered = dev.config_scope() == 'filtrada'
        absent = afirma_ausencia(dev, 'MG-05') and plat != 'cisco_ftd' and not sin_marca
        otra_hora = lineas and any(_OTRA_HORA_RE.match(s) for s, _r in ordenes)
        # D-105: la hora va en otro lado y una configuración sin NTP es lo esperado. En un FTD, 'show ntp' es de la plataforma
        ajena = '' if cfg['ntp_servers'] or dev.ntp_assoc else NTP_FXOS if fxos_time else \
            NTP_FTD if plat == 'cisco_ftd' and not any(
                c.get('parser') == 'parse_ntp' and len(command_tokens('cisco', c['command'])) == 2 for c in dev.commands) else \
            NTP_CONTEXTO if any(_CONTEXTO_RE.match(s) for s, _r in ordenes) else ''
        if ajena:
            self.cover(did, 'MG-05', False, ajena)
        elif otra_hora and not cfg['ntp_servers'] and not dev.ntp_assoc:
            self.cover(did, 'MG-05', True, 'evaluated')
        elif absent or 'ntp_assoc' in dev.flags or cfg['ntp_servers']:
            why = '' if absent or cfg['ntp_servers'] or dev.ntp_assoc else fuentes.sin_prueba(dev, 'ntp')
            self.cover(did, 'MG-05', not why, why or 'evaluated')
            if absent and not cfg['ntp_servers']:
                self.add('MG-05', 'medium', did, 'ntp', 'No NTP server in the full configuration.' if not filtered else
                         'No NTP server in the configuration (captured with a filter that does not remove those lines).',
                         self._cfg_ref(dev))
            elif 'ntp_assoc' in dev.flags and not dev.ntp_assoc and fuentes.prueba_ausencia(dev, 'ntp'):
                # D30: también con el comando abreviado ('sh nt as'), por el parser que lo leyó
                ref_ = next((ref(c['file'], c['line_start'], c['line_end']) for c in dev.commands
                             if c.get('parser') in ('parse_ntp', 'parse_ros_ntp', 'parse_aireos_time') or
                             re.search(r'\bntp\b|ntp client|show time', c['command'], re.I)), '')
                self.add('MG-05', 'medium', did, 'ntp', 'No NTP associations (the NTP output shows no servers).',
                         ref_, conf=CONF_OUTPUT)
        else:
            self.cover(did, 'MG-05', False, fuentes.sin_prueba(dev, 'ntp') or no_ev('MG-05', nofull))
        # MG-06
        absent = afirma_ausencia(dev, 'MG-06') and not sin_marca
        if absent or cfg['logging_hosts']:
            duda = '' if cfg['logging_off'] or not cfg['logging_hosts'] else \
                'the capture filter may hide "logging enable" or "logging trap"' if cfg.get('logging_unseen') else \
                _syslog_sin_ver(ordenes, absent) if plat == 'cisco_asa' else ''
            self.cover(did, 'MG-06', not duda, fuentes.PARTE + duda if duda else 'evaluated')
            if cfg['logging_hosts'] and cfg['logging_off']:   # D-104
                self.add('MG-06', 'medium', did, 'logging', 'Remote logging is configured but logging is off.',
                         ';'.join(_unique([cfg['logging_off'][0]['ref'], cfg['logging_hosts'][0]['ref']])))
            elif absent and not cfg['logging_hosts']:
                self.add('MG-06', 'medium', did, 'logging', 'No remote logging server in the full configuration.'
                         if not filtered else 'No remote logging server in the configuration (captured with a filter that '
                         'does not remove those lines).', self._cfg_ref(dev))
        else:
            self.cover(did, 'MG-06', False, no_ev('MG-06', nofull))
        # MG-07
        n0 = len(self.findings)
        for s, r in ordenes:   # D-115: sin contraseña no hay valor que tapar, y nadie registra la credencial
            m = _SIN_CLAVE_RE.match(s)
            if m:
                self.add('MG-07', 'high', did, 'user %s' % m.group(1), 'User %s has no password.' % m.group(1), r)
        logins = [c for c in dev.creds if c['kind'] == 'login']
        vistas = set(c['ref'] for c in logins)
        logins += [c for c in cfg['credenciales_quitadas'] + _tapadas(ordenes) if c['ref'] not in vistas]
        if logins:
            weak = [c for c in logins if c['storage'] in WEAK_CREDENTIAL_STORAGE]
            if weak:
                cnt = collections.Counter(c['storage'] for c in weak)
                det = ', '.join('%s=%d' % (k, cnt[k]) for k in sorted(cnt))
                labels = ', '.join(sorted(set(c['label'] for c in weak)))
                self.add('MG-07', 'medium', did, 'credentials', 'Credentials in cleartext, reversible or weakly hashed (MD5 or '
                         'type 4): %s (%s).' % (det, labels), weak[0]['ref'])
            sin_tipo = sorted(set(c['label'] for c in logins if c['storage'] == 'unknown'))
            self.cover(did, 'MG-07', not sin_tipo, fuentes.PARTE + 'the storage type is not shown for: %s' % ', '.join(sin_tipo)
                       if sin_tipo else 'evaluated')
        elif len(self.findings) > n0:
            self.cover(did, 'MG-07', True, 'evaluated')
        else:
            self.cover(did, 'MG-07', False, no_ev('MG-07', 'no access credentials in the captured evidence'))

    def backups(self, dev):
        """MG-10: respaldo de configuración por FTP, TFTP o HTTP (EEM, archive, kron, scheduler, commit-archive)."""
        did = dev.device_id
        if not dev.config_blocks:
            self.cover(did, 'MG-10', False, 'no configuration captured')
            return
        n0 = len(self.findings)
        dudas = self._mg10_scan(dev)
        ok = afirma_ausencia(dev, 'MG-10') or len(self.findings) > n0
        self.cover(did, 'MG-10', ok and not dudas, fuentes.PARTE + '; '.join(dudas) if dudas else 'evaluated' if ok else
                   motivo_sin_afirmar(dev, 'MG-10', PARTIAL_NO_EVIDENCE))

    def _mg10_scan(self, dev):
        """Hallazgos de MG-10. Devuelve los envíos que no se sabe si son de la configuración, o que no se entienden."""
        did = dev.device_id
        asa = dev.platform in ('cisco_asa', 'cisco_ftd')
        dudas, tapadas = [], []
        for cb in dev.config_blocks:
            top = ''
            escritos = set()
            avisos = _textos(cb['lines'])[0] if cb.get('family') in ('cisco', None) and not asa else ()
            for ln, text in cb['lines']:
                st = text.strip()
                if text and not text[0].isspace():
                    top = st
                if ln in avisos or _TEXTO_RE.match(st):
                    continue
                if re.match(r'action\s+\S+\s+cli\s+command\s+"<REDACTED:', st):   # pudo ser un respaldo
                    tapadas.append(ref(cb['file'], ln))
                automatica = re.match(r'^(?:action\s|cli\s|copy\s|show\s|sh\s|more\s)', st)
                formas = []
                sueltas = len(self.BACKUP_URL_RE.findall(st)) if _SALE_RE.search(st) else 0
                for origen, destino, es, forma in _envios(st, escritos, asa) if re.search(r'\bcopy\b|[|>]', st, re.I) else ():
                    sueltas -= len(self.BACKUP_URL_RE.findall(origen + ' ' + destino))
                    m = self.BACKUP_URL_RE.match(destino)
                    if m and es:   # D-113: solo es respaldo si sale la configuración
                        formas.append(('EEM/kron/scheduler (%s)' % forma if automatica else forma, m))
                    elif m and es is None:
                        dudas.append('it is not known whether "%s" is the configuration (%s)' % (origen, ref(cb['file'], ln)))
                if sueltas > 0:   # ninguna copia con una dirección sin cifrar se calla
                    dudas.append('a copy with an unencrypted address was not understood (%s)' % ref(cb['file'], ln))
                m = self.BACKUP_URL_RE.search(text)
                if m and top.startswith('archive') and st.startswith('path '):
                    formas.append(('archive path', m))
                elif m and 'commit-archive' in st:
                    formas.append(('commit-archive', m))
                elif m and top.startswith('repository ') and st.startswith('url '):   # ISE
                    formas.append(('repository', m))
                for ctx, m in formas:
                    self.add('MG-10', 'high', did, '%s %s' % (ctx, m.group(1).lower()),
                             'Configuration backup over unencrypted %s (%s).' % (m.group(1).upper(), ctx),
                             ref(cb['file'], ln), conf=CONF_CONFIG)
        if tapadas:
            dudas.append('%d EEM command%s hidden by the redaction (%s)' % (len(tapadas), 's' * (len(tapadas) > 1), tapadas[0]))
        return _unique(dudas)

    def unsaved(self, dev):
        """MG-12 (1.8.0, R-10): la configuración en uso cambió después de la última vez que se guardó. Las marcas las
        compara analisis.config_saves; con 'unknown' no se evalúa."""
        did = dev.device_id
        state = dev.facts.get('unsaved_changes', 'unknown')
        if state == 'unknown':
            self.cover(did, 'MG-12', False, MOTIVO_SIN_GUARDADO)
            return
        self.cover(did, 'MG-12', True, 'evaluated')
        if state == 'yes':
            m = dev.facts['config_save_marks']
            self.add('MG-12', 'medium', did, 'running-config', 'Configuration changed at %s and last saved at %s: a '
                     'reload would lose the difference. Entering configuration mode without changing anything also '
                     'updates the first time.' % (m['changed'], m['saved']), m['ref'], conf=CONF_OUTPUT)

    def syslog_path(self, dev):
        """MG-13 (1.8.0, R-09): un servidor de syslog configurado al que no se llega: su interfaz está caída (ASA y FTD) o
        ninguna ruta lo contiene (IOS, IOS-XE y NX-OS). Lo decide analisis.syslog_paths."""
        did = dev.device_id
        servers = dev.facts.get('syslog_paths')
        if servers is None:
            self.cover(did, 'MG-13', False, 'only ASA, FTD, IOS, IOS-XE and NX-OS')
            return
        lost = [s for s in servers if s['path'] is False]
        reached = sum(1 for s in servers if s['path'])
        doubts = sorted(set(MOTIVOS_SYSLOG[s['why']] for s in servers if s['path'] is None))
        self.cover(did, 'MG-13', bool(lost or servers and not doubts),
                   'evaluated' if lost else '; '.join(doubts) or ('evaluated' if servers else MOTIVO_SIN_SYSLOG))
        unknown = len(servers) - len(lost) - reached
        tail = '%d of %d configured logging servers with a path%s.' % (
            reached, len(servers), ', %d not evaluated' % unknown if unknown else '')
        for s in lost:
            if 'iface' in s:
                obj = 'logging host %s %s' % (s['place'], s['server'])
                desc = 'Remote logging server %s uses interface %s (%s), which is %s' % (
                    s['server'], s['place'], s['iface'], s['state'])
            else:
                obj = 'logging host %s%s' % (s['server'], ' vrf ' + s['place'] if s['place'] else '')
                desc = 'No route in the captured routing table%s contains the remote logging server %s' % (
                    ' of VRF ' + s['place'] if s['place'] else '', s['server'])
            self.add('MG-13', 'medium', did, obj, '%s; %s' % (desc, tail), '%s;%s' % (s['ref'], s['line_ref']),
                     conf=CONF_OUTPUT)

    def _cfg_ref(self, dev):
        for cb in dev.config_blocks:
            if cb['complete']:
                return ref(cb['file'], cb['start'], cb['end'])
        for cb in dev.config_blocks:
            if cb.get('exclude') is not None:
                return ref(cb['file'], cb['start'], cb['end'])
        return ''
