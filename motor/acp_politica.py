# -*- coding: utf-8 -*-
"""Conversión de un reporte ACP ya analizado (fmc_acp.ParsedReport) a la política normalizada que evalúa Netcap.

Funciones puras, solo biblioteca estándar y sin E/S (ConfigParser 1.1.0, docs/ARQUITECTURA.md §13).

Reglas de resolución (D15):
- Solo un campo ausente o el literal "any" significan cualquiera.
- Un nombre se busca primero como objeto del reporte (coincidencia exacta) y solo después se interpreta como literal.
- FQDN, geolocalización, objeto desconocido, valor negado ("!"), IPv6 o profundidad de grupos excedida quedan como
  "unknown" (con su motivo): nunca disparan FW-01 y nunca cubren ni son cubiertos.
- Los rangos IPv4 a.b.c.d-e.f.g.h se convierten en los CIDR exactos (ipaddress.summarize_address_range).
"""

import collections
import ipaddress
import re

PROFUNDIDAD_MAX = 8

ANY = 'any'
FULL = (0, 65535)

PROTOCOLOS = {'1': 'icmp', '6': 'tcp', '17': 'udp', '47': 'gre', '50': 'esp', '51': 'ah', '58': 'icmp6',
              '132': 'sctp'}

# Criterios que hacen que una regla no sea "any-any" ni pueda cubrir a otra (capa 7 / identidad / condición).
CAMPOS_CAPA7 = ('Applications', 'Application Filters', 'Users', 'URLs', 'VLAN Tags', 'Source ISE Metadata',
                'Destination ISE Metadata', 'Security Group Tag', 'Time Range', 'Source Tunnels')

CAMPOS_MOSTRAR = ('Action', 'Source Zones', 'Destination Zones', 'Source Networks', 'Destination Networks',
                  'Source Ports', 'Destination Ports', 'Intrusion Policy') + CAMPOS_CAPA7

ACCIONES_PERMISO = ('allow', 'trust')

_DISABLE = re.compile(r'[\s_-]*[\(\[]\s*disabled?\s*[\)\]]\s*$|[\s_-]+disabled?\s*$', re.I)
_IPV4 = r'(?:\d{1,3}\.){3}\d{1,3}'
_RE_IP = re.compile(r'^%s$' % _IPV4)
_RE_CIDR = re.compile(r'^(%s)\s*/\s*(\d{1,2})$' % _IPV4)
_RE_RANGO = re.compile(r'^(%s)\s*-\s*(%s)$' % (_IPV4, _IPV4))
_RE_IPV6 = re.compile(r'^[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?:/\d{1,3})?$')
_RE_FQDN = re.compile(r'^(?:\*\.)?(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\.?$')
# "TCP (6)", "TCP (6):443", "TCP (6)/443", "UDP (17)/1-65535", "ICMP (1)", "ICMP (1):8"
_RE_PUERTO = re.compile(r'^([A-Za-z0-9-]+)\s*\(\s*(\d+)\s*\)\s*(?:[:/]\s*(.*?))?\s*$')


def norm(s):
    return re.sub(r'\s+', ' ', s or '').strip()


def marcada_disable(nombre):
    """Regla marcada "(disable)" en su nombre (misma expresión que fmc_acp._DISABLE_MARK)."""
    return bool(_DISABLE.search(nombre or ''))


# -----------------------------------------------------------------------------
# Índice de objetos
# -----------------------------------------------------------------------------

def _familia(o):
    """'network', 'port', 'group', 'geo', 'url' u 'otro' según el tipo del objeto del reporte."""
    t = (o.otype or '').lower()
    if 'geoloc' in t or 'country' in t or 'continent' in t:
        return 'geo'
    if t == 'object groups' or t.startswith('object groups '):
        return 'group'
    for k in ('network', 'port', 'url'):
        if t == k or t.startswith(k + ' '):
            return k
    return 'otro'


class Indice(object):
    """Objetos del reporte por nombre exacto."""

    def __init__(self, objetos):
        self.por_nombre = collections.OrderedDict()
        for o in objetos or []:
            self.por_nombre.setdefault(o.name, []).append(o)

    def buscar(self, nombre, familias):
        """Primer objeto con ese nombre exacto cuya familia está en familias."""
        for o in self.por_nombre.get(nombre, ()):
            if _familia(o) in familias:
                return o
        return None


# -----------------------------------------------------------------------------
# Redes
# -----------------------------------------------------------------------------

class Conjunto(object):
    """Resultado de resolver un campo: elementos concretos + any + motivos de lo no resuelto."""

    def __init__(self):
        self.elementos = []      # IPv4Network, o (proto, lo, hi), o nombres de zona
        self.any = False
        self.unknown = []        # motivos (texto) de lo que no se pudo resolver

    def agregar(self, x):
        if x not in self.elementos:
            self.elementos.append(x)

    def desconocido(self, motivo):
        if motivo not in self.unknown:
            self.unknown.append(motivo)

    def es_any(self):
        """Cualquiera: el campo tiene any. any absorbe a lo no resuelto (fase 2b, C7); lo no resuelto solo nunca es
        any (D15)."""
        return self.any

    def cerrar(self):
        """any absorbe a los elementos concretos y a lo no resuelto."""
        if self.any:
            self.elementos = []
            self.unknown = []
        return self

    def __repr__(self):
        return 'Conjunto(any=%r, elementos=%r, unknown=%r)' % (self.any, self.elementos, self.unknown)


def literal_red(v):
    """Literal de red -> (lista de IPv4Network, motivo_unknown)."""
    v = v.strip()
    if v.startswith('!'):
        return [], 'valor negado (%s)' % v
    if v.lower() == ANY:
        return None, None    # lo trata el llamador
    m = _RE_RANGO.match(v)
    if m:
        try:
            a, b = ipaddress.IPv4Address(m.group(1)), ipaddress.IPv4Address(m.group(2))
        except ValueError:
            return [], 'rango inválido (%s)' % v
        if a > b:
            return [], 'rango invertido (%s)' % v
        return list(ipaddress.summarize_address_range(a, b)), None
    m = _RE_CIDR.match(v)
    if m:
        try:
            return [ipaddress.IPv4Network('%s/%s' % (m.group(1), m.group(2)), strict=False)], None
        except ValueError:
            return [], 'red inválida (%s)' % v
    if _RE_IP.match(v):
        try:
            return [ipaddress.IPv4Network(v + '/32')], None
        except ValueError:
            return [], 'dirección inválida (%s)' % v
    if v.count(':') >= 2 and _RE_IPV6.match(v):
        return [], 'IPv6 (%s)' % v
    if _RE_FQDN.match(v):
        return [], 'FQDN (%s)' % v
    return [], 'objeto desconocido (%s)' % v


def _resolver_red(indice, nombre, out, prof, pila):
    nombre = norm(nombre)
    if not nombre:
        return
    if nombre.lower() == ANY:
        out.any = True
        return
    if nombre.startswith('!'):
        out.desconocido('valor negado (%s)' % nombre)
        return
    geo = indice.buscar(nombre, ('geo',))
    obj = indice.buscar(nombre, ('network', 'group'))
    if obj is None and geo is not None:
        out.desconocido('geolocalización (%s)' % nombre)
        return
    if obj is not None:
        if nombre in pila:   # miembro que ya está en la pila: literal si lo es; si no, ciclo
            nets, motivo = literal_red(nombre)
            if nets and not motivo:
                for n in nets:
                    out.agregar(n)
            else:
                out.desconocido('ciclo de grupos (%s)' % nombre)
            return
        if prof >= PROFUNDIDAD_MAX:
            out.desconocido('profundidad de grupos mayor que %d (%s)' % (PROFUNDIDAD_MAX, nombre))
            return
        if not obj.values:
            out.desconocido('objeto sin valores (%s)' % nombre)
            return
        if _familia(obj) != 'group':   # objeto simple: sus valores son siempre literales
            for m in obj.values:
                _literal_red_en(out, m)
            return
        for m in obj.values:   # miembros de un grupo: primero como nombre de objeto
            _resolver_red(indice, m, out, prof + 1, pila + (nombre,))
        return
    if indice.buscar(nombre, ('port', 'url', 'otro')) is not None:
        out.desconocido('objeto de otro tipo (%s)' % nombre)
        return
    _literal_red_en(out, nombre)


def _literal_red_en(out, v):
    v = norm(v)
    if not v:
        return
    if v.lower() == ANY:
        out.any = True
        return
    nets, motivo = literal_red(v)
    if motivo:
        out.desconocido(motivo)
    for n in nets or []:
        out.agregar(n)


def resolver_redes(indice, valores):
    """Valores de un campo de redes -> Conjunto. Campo ausente o vacío = any."""
    out = Conjunto()
    vals = [norm(v) for v in (valores or []) if norm(v)]
    if not vals:
        out.any = True
        return out
    for v in vals:
        _resolver_red(indice, v, out, 0, ())
    return out.cerrar()


# -----------------------------------------------------------------------------
# Puertos
# -----------------------------------------------------------------------------

def literal_puerto(v):
    """'TCP (6):443' / 'TCP (6)/1-65535' / 'ICMP (1)' -> ((proto, lo, hi), motivo_unknown)."""
    m = _RE_PUERTO.match(v.strip())
    if not m:
        return None, 'puerto no reconocido (%s)' % v
    num = m.group(2)
    proto = PROTOCOLOS.get(num, num)
    resto = (m.group(3) or '').strip()
    if not resto:
        return (proto, FULL[0], FULL[1]), None
    if proto in ('tcp', 'udp', 'sctp'):
        mm = re.match(r'^(\d+)(?:\s*-\s*(\d+))?$', resto)
        if not mm:
            return None, 'puerto no reconocido (%s)' % v
        lo, hi = int(mm.group(1)), int(mm.group(2) or mm.group(1))
        if lo > hi or hi > 65535:
            return None, 'rango de puertos inválido (%s)' % v
        return (proto, lo, hi), None
    if proto in ('icmp', 'icmp6'):
        mm = re.match(r'^(?:.*?\()?\s*(\d+)\s*\)?', resto)
        if not mm:
            return None, 'tipo ICMP no reconocido (%s)' % v
        t = int(mm.group(1))
        return (proto, t, t), None
    return None, 'puerto no reconocido (%s)' % v


def _resolver_puerto(indice, nombre, out, prof, pila):
    nombre = norm(nombre)
    if not nombre:
        return
    if nombre.lower() == ANY:
        out.any = True
        return
    obj = indice.buscar(nombre, ('port', 'group'))
    if obj is not None:
        if nombre in pila:   # miembro que ya está en la pila: literal si lo es; si no, ciclo
            p, motivo = literal_puerto(nombre)
            if motivo:
                out.desconocido('ciclo de grupos (%s)' % nombre)
            else:
                out.agregar(p)
            return
        if prof >= PROFUNDIDAD_MAX:
            out.desconocido('profundidad de grupos mayor que %d (%s)' % (PROFUNDIDAD_MAX, nombre))
            return
        if not obj.values:
            out.desconocido('objeto sin valores (%s)' % nombre)
            return
        if _familia(obj) != 'group':   # objeto simple: sus valores son siempre literales
            for m in obj.values:
                m = norm(m)
                if not m:
                    continue
                if m.lower() == ANY:
                    out.any = True
                    continue
                p, motivo = literal_puerto(m)
                if motivo:
                    out.desconocido(motivo)
                else:
                    out.agregar(p)
            return
        for m in obj.values:   # miembros de un grupo: primero como nombre de objeto
            _resolver_puerto(indice, m, out, prof + 1, pila + (nombre,))
        return
    p, motivo = literal_puerto(nombre)
    if motivo:
        out.desconocido(motivo if indice.buscar(nombre, ('network', 'url', 'geo', 'otro')) is None
                        else 'objeto de otro tipo (%s)' % nombre)
        return
    out.agregar(p)


def resolver_puertos(indice, valores):
    out = Conjunto()
    vals = [norm(v) for v in (valores or []) if norm(v)]
    if not vals:
        out.any = True
        return out
    for v in vals:
        _resolver_puerto(indice, v, out, 0, ())
    return out.cerrar()


# -----------------------------------------------------------------------------
# Zonas
# -----------------------------------------------------------------------------

def _resolver_zona(indice, nombre, out, prof, pila):
    nombre = norm(nombre)
    if not nombre:
        return
    if nombre.lower() == ANY:
        out.any = True
        return
    obj = indice.buscar(nombre, ('group',))
    if obj is not None:
        if nombre in pila:   # miembro que ya está en la pila: zona si hay una zona (objeto no grupo) con ese
            if indice.buscar(nombre, ('network', 'port', 'url', 'geo', 'otro')) is not None:   # nombre; si no, ciclo
                out.agregar(nombre)
            else:
                out.desconocido('ciclo de grupos (%s)' % nombre)
            return
        if prof >= PROFUNDIDAD_MAX:
            out.desconocido('profundidad de grupos mayor que %d (%s)' % (PROFUNDIDAD_MAX, nombre))
            return
        for m in obj.values:
            _resolver_zona(indice, m, out, prof + 1, pila + (nombre,))
        return
    out.agregar(nombre)


def resolver_zonas(indice, valores):
    out = Conjunto()
    vals = []
    for v in valores or []:
        for parte in re.split(r'\s*,\s*', norm(v)):
            if parte:
                vals.append(parte)
    if not vals:
        out.any = True
        return out
    for v in vals:
        _resolver_zona(indice, v, out, 0, ())
    return out.cerrar()


# -----------------------------------------------------------------------------
# Regla y política
# -----------------------------------------------------------------------------

def _si(valores):
    """Valor de un campo de registro: 'Yes' / 'No' (ausente = No)."""
    v = norm(valores[0]) if valores else ''
    return 'Yes' if v.lower() in ('yes', 'enabled', 'true', 'on') else 'No'


def tipo_accion(accion):
    a = norm(accion).lower()
    if a in ACCIONES_PERMISO:
        return 'permit'
    if a == 'monitor':
        return 'monitor'
    if a.startswith('block') or a.startswith('interactive block'):
        return 'deny'
    return 'unknown'


def _capa7(campos):
    out = []
    for f in CAMPOS_CAPA7:
        vals = [norm(v) for v in campos.get(f, []) if norm(v) and norm(v).lower() != ANY]
        if vals:
            out.append(f)
    return out


def convertir_regla(indice, r, archivo):
    campos = r.fields
    accion = norm((campos.get('Action') or [''])[0])
    ips = norm((campos.get('Intrusion Policy') or [''])[0])
    if ips.lower() in ('none', '-', 'no'):
        ips = ''
    return {
        'numero': r.number,
        'nombre': r.name,
        'seccion': r.category,
        'accion': accion,
        'tipo_accion': tipo_accion(accion),
        'disable': marcada_disable(r.name),
        'zonas_origen': resolver_zonas(indice, campos.get('Source Zones')),
        'zonas_destino': resolver_zonas(indice, campos.get('Destination Zones')),
        'redes_origen': resolver_redes(indice, campos.get('Source Networks')),
        'redes_destino': resolver_redes(indice, campos.get('Destination Networks')),
        'puertos_origen': resolver_puertos(indice, campos.get('Source Ports')),
        'puertos_destino': resolver_puertos(indice, campos.get('Destination Ports')),
        'registro': {'dc': _si(campos.get('Send Events to Defense Center')),
                     'begin': _si(campos.get('Log at Beginning of Connection')),
                     'end': _si(campos.get('Log at End of Connection'))},
        'registro_presente': any(f in campos for f in ('Log at Beginning of Connection', 'Log at End of Connection',
                                                       'Send Events to Defense Center')),
        'politica_intrusion': ips,
        'capa7': _capa7(campos),
        'originales': collections.OrderedDict((f, '; '.join(norm(v) for v in campos.get(f, []) if norm(v)))
                                              for f in CAMPOS_MOSTRAR if f in campos),
        'pagina': r.page,
        'referencia': (archivo, r.page),
    }


def _accion_por_defecto(rep):
    for sec, sub, grupo, campo, valor, pag in rep.config:
        if norm(campo).lower() == 'default action' and norm(valor):
            v = norm(valor.replace('\n', ' '))
            return re.sub(r'^Access Control:\s*', '', v, flags=re.I), pag
    return '', None


def destinos(rep):
    out = []
    for v in rep.devices or []:
        for x in (v or '').split('\n'):
            x = norm(x)
            if x and x not in out:
                out.append(x)
    return out


def objetos_csv(rep):
    """Filas para objects.csv: kind, name, members (lista), página."""
    out = []
    for o in rep.objects:
        out.append({'kind': o.otype, 'name': o.name, 'members': [norm(v) for v in o.values if norm(v)],
                    'pagina': o.page})
    return out


def politica(rep, archivo):
    """Política normalizada de un ParsedReport ya analizado (fmc_acp.analyze)."""
    indice = Indice(rep.objects)
    pol = rep.policy or {}
    da, da_pag = _accion_por_defecto(rep)
    out = {
        'archivo': archivo,
        'politica': norm(pol.get('Name', '')),
        'dominio': norm(pol.get('Domain', '')),
        'ultima_modificacion': norm(pol.get('Last Modified', '')),
        'creado': rep.created or '',
        'destinos': destinos(rep),
        'accion_por_defecto': da,
        'referencia_defecto': (archivo, da_pag),
        'reglas': [convertir_regla(indice, r, archivo) for r in rep.rules],
        'objetos': objetos_csv(rep),
    }
    out['clave_version'], out['base_version'] = clave_version(out)
    return out


# -----------------------------------------------------------------------------
# Fechas (D12)
# -----------------------------------------------------------------------------

_MESES = {'jan': 1, 'feb': 2, 'mar': 3, 'apr': 4, 'may': 5, 'jun': 6, 'jul': 7, 'aug': 8, 'sep': 9, 'oct': 10,
          'nov': 11, 'dec': 12}


def fecha_orden(texto):
    """'2026-11-30 10:15:00', '2026/11/30 10:15', 'Nov 30, 2026 10:15:00', 'Mon Nov 30 10:15:00 2026'... ->
    tupla (año, mes, día, h, m, s) o None si no se reconoce."""
    t = norm(texto)
    m = re.search(r'(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[ T,]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?', t)
    if m:
        g = [int(x) if x else 0 for x in m.groups()]
        return tuple(g)
    m = re.search(r'([A-Za-z]{3})[a-z]*\.?\s+(\d{1,2}),?\s+(?:(\d{4})\s+)?(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s+[A-Za-z]\S*)?'
                  r'(?:\s+(\d{4}))?', t)
    if m and m.group(1).lower() in _MESES and (m.group(3) or m.group(7)):
        return (int(m.group(3) or m.group(7)), _MESES[m.group(1).lower()], int(m.group(2)), int(m.group(4)),
                int(m.group(5)), int(m.group(6) or 0))
    m = re.search(r'(\d{1,2})/(\d{1,2})/(\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?', t)
    if m:
        # mes/día/año (formato de EE. UU. del FMC)
        return (int(m.group(3)), int(m.group(1)), int(m.group(2)), int(m.group(4) or 0), int(m.group(5) or 0),
                int(m.group(6) or 0))
    return None


def clave_version(pol):
    """Clave para elegir la versión más reciente de una política (D12): Last Modified; si no se puede leer, la
    fecha de creación del PDF; empate: nombre de archivo (gana el último en orden alfabético)."""
    f = fecha_orden(pol.get('ultima_modificacion', ''))
    base = 'Last Modified'
    if f is None:
        f = fecha_orden(pol.get('creado', ''))
        base = 'fecha de creación del PDF'
    if f is None:
        f = ()
        base = 'nombre de archivo'
    return (f, pol.get('archivo', '')), base
