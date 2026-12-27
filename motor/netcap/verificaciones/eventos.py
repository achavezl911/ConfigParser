# -*- coding: utf-8 -*-
"""Eventos de conexión del FMC (FL-01 a FL-05)."""

import collections
import re

from ..constantes import CLEAR_ADMIN_PORTS, EXTERNAL_LIKE, INDUSTRIAL_PORTS, INFERRED_SOURCE, UNKNOWN_DOMAIN
from ..util import host_key
from ..fuentes import PARTE
from ..ipv4 import is_ipv4
from ..redaccion.contexto import tiene_raiz
from ..redaccion.crudo import tapar_nombre
from .ayudas import NOTE_INFERRED_DOMAIN

EVENT_CHECKS = ('FL-01', 'FL-02', 'FL-03', 'FL-04')
EVENT_NAMES_CAP = 8   # nombres que caben en un motivo de cobertura

# Por qué no se pudo evaluar un evento. El de dominio lleva detrás las zonas o direcciones
SIN_ACCION = 'action not recognized'
SIN_PUERTO = 'no destination port'
SIN_REGLA = 'no Access Control Rule in the event'
REGLA_AJENA = 'the rule name is not in the captured policy'
SIN_POLITICA = 'the policy of this device was not captured'
SIN_DOMINIO_DE = 'no domain for '
REGLA_ILEGIBLE = 'with a condition or object that could not be resolved'

ACCION_BLOQUEA_RE = re.compile(r'block|deny|denied|drop|reset|reject')
ACCION_PERMITE_RE = re.compile(r'\b(?:allow|trust|fast[ -]?path|permit|monitor|inspect)')
# «Would have dropped», «Not allowed», «Do not block»: lo que se hizo no se sabe por la palabra que sigue
ACCION_DUDOSA_RE = re.compile(r'\b(?:not|would|without|non|never)\b')

# Lo que el FMC escribe en la columna de la regla si decidió la acción por defecto [supuesto]: no es una regla
ACCION_POR_DEFECTO = 'default action'

# Lo que puede distinguir dos filas de flows.csv con el mismo origen, destino y puerto
DISTINGUE = (('device', 'device "%s"'), ('src_zone', 'source zone "%s"'), ('dst_zone', 'destination zone "%s"'),
             ('protocol', 'protocol %s'), ('action', 'action %s'), ('rule', 'rule "%s"'))


def flow_action(texto):
    """'allow', 'block' o '' si el evento no dice qué se hizo."""
    t = ' '.join((texto or '').lower().split())
    if ACCION_DUDOSA_RE.search(t):
        return ''
    if ACCION_BLOQUEA_RE.search(t):
        return 'block'
    return 'allow' if ACCION_PERMITE_RE.search(t) else ''


def norm_rule(nombre):
    """Nombre de regla para comparar: sin distinguir mayúsculas ni espacios repetidos."""
    return ' '.join((nombre or '').split()).lower()


class ReglasConocidas(object):
    """Las reglas de una política, para reconocerlas en la columna de la regla de un evento."""

    def __init__(self, nombres):
        self.nombres = set(norm_rule(x) for x in nombres) - {''}
        tramos = collections.defaultdict(set)   # primer tramo de los nombres con comas -> cuántos tramos tienen
        for x in self.nombres:
            if ',' in x:
                tramos[norm_rule(x.split(',')[0])].add(x.count(',') + 1)
        self.tramos = dict((k, sorted(v, reverse=True)) for k, v in tramos.items())   # el nombre más largo, primero

    def lee(self, texto):
        """(reglas conocidas, True si el evento nombra además algo que no es de la política). El nombre entero o, si no es
        una regla conocida, los de una lista separada por comas (`Regla, Monitor`). Un nombre conocido que lleva comas se
        reconoce también dentro de la lista. El de la política ya viene tapado: el del evento se tapa igual para compararlo."""
        entero = norm_rule(tapar_nombre(texto or ''))
        if entero in self.nombres:
            return [entero], False
        out, ajena = collections.OrderedDict(), False
        for _i, _n, nombre in self._trozos((texto or '').split(',')):
            if nombre in self.nombres:
                out[nombre] = True
            elif nombre not in ('', ACCION_POR_DEFECTO):
                ajena = True
        return list(out), ajena

    def _trozos(self, partes):
        """[(primera parte, cuántas, nombre)] de cada regla de la lista."""
        out, i = [], 0
        while i < len(partes):
            uno = norm_rule(tapar_nombre(partes[i]))
            juntos = ((n, norm_rule(tapar_nombre(','.join(partes[i:i + n])))) for n in self.tramos.get(uno, ()))
            n, nombre = next((x for x in juntos if x[1] in self.nombres), (1, uno))
            out.append((i, n, nombre))
            i += n
        return out

    def tapa(self, texto):
        """1.8.0 (C-05): la columna de la regla, tapada. Una regla conocida, como en la política; lo demás se mira junto, porque la
        coma puede ser de su nombre ('Clave SAT, Xk29fj3')."""
        entero, partes = tapar_nombre(texto), texto.split(',')
        if norm_rule(entero) in self.nombres:
            return entero
        out, antes = [], 0   # antes: dónde empieza lo que no es una regla conocida
        for i, n, nombre in self._trozos(partes) + [(len(partes), 0, '')]:
            if nombre in self.nombres or not n:
                if antes < i:   # tras una regla conocida con una palabra clave, también
                    previa = ','.join(partes[:antes] + [''])
                    out.append(tapar_nombre(','.join(partes[antes:i])) if not tiene_raiz(previa) else
                               tapar_nombre('clave ' + ','.join(partes[antes:i]))[6:])
                out += [tapar_nombre(','.join(partes[i:i + n]))] * bool(n)
                antes = i + n
        return ','.join(out)


def event_rules(texto, conocidas):
    """Reglas conocidas (normalizadas) que nombra un evento."""
    return ReglasConocidas(conocidas).lee(texto)[0]


def nombres_de_reglas(equipos):
    """Los nombres de las reglas de las políticas de esos equipos."""
    for dev in equipos:
        for meta in dev.acl_meta.values():
            for x in meta.get('rule_names', {}).values():
                yield x
        for r in (dev.acc or {}).get('rules', []):
            yield r['name']
        for r in (getattr(dev, 'acp', None) or {}).get('reglas', []):   # la del PDF
            yield r['nombre']


def flow_rows(run, reglas=()):
    """Filas de flows.csv con dominios resueltos por zona (o por IP). `domain_inferred`: alguno salió del nombre. reglas: los
    nombres de las políticas capturadas; el evento que no nombra ninguna se tapa mirando entera su columna."""
    out = []
    conocidas = ReglasConocidas(tapar_nombre(x or '') for x in reglas)
    for key, acc in run.flows.items():
        device, sz, dz, sip, dip, proto, port, action, rule = key
        did = host_key(device)

        def dom(zone, ip):
            if zone:
                d, s = run.resolver.resolve_zone(did, zone)
                if d != UNKNOWN_DOMAIN or s:   # C-15: con fuente, su fila de zones_map no se pudo aplicar
                    return d, s == INFERRED_SOURCE
            return (run.resolver.by_ip(ip) if is_ipv4(ip) else None) or UNKNOWN_DOMAIN, False

        src, src_inferred = dom(sz, sip)
        dst, dst_inferred = dom(dz, dip)
        out.append({'device': device, 'src_zone': sz, 'dst_zone': dz, 'src_domain': src, 'dst_domain': dst,
                    'src_ip': sip, 'dst_ip': dip, 'protocol': proto,
                    'dst_port': port, 'app': ';'.join(sorted(acc['apps'])), 'action': action,
                    'rule': conocidas.tapa(rule),
                    'connections': acc['connections'], 'initiator_bytes': acc['initiator_bytes'],
                    'responder_bytes': acc['responder_bytes'], 'first_seen': acc['first_seen'] or '',
                    'last_seen': acc['last_seen'] or '', 'ref': acc['ref'], 'device_id': did,
                    'domain_inferred': src_inferred or dst_inferred})
    out.sort(key=lambda r: (r['device'], r['src_zone'], r['dst_zone'], r['src_ip'], r['dst_ip'], r['protocol'],
                            str(r['dst_port']), r['action'], r['rule']))
    return out


def _nombres(items):
    """Los primeros EVENT_NAMES_CAP y cuántos faltan."""
    mas = len(items) - EVENT_NAMES_CAP
    return ', '.join(items[:EVENT_NAMES_CAP]) + (' and %d more' % mas if mas > 0 else '')


def _sin_dominio(r):
    """Zonas (o direcciones, si el evento no trae la zona) del evento que no tienen dominio."""
    return [r[z] or r[ip] or 'an empty address' for d, z, ip in (('src_domain', 'src_zone', 'src_ip'),
                                                                 ('dst_domain', 'dst_zone', 'dst_ip'))
            if r[d] == UNKNOWN_DOMAIN]


def _servicio(r, puertos):
    """('tcp/502 (Modbus/TCP)' o '', True si falta el puerto y el evento podría ser de uno de los servicios de la tabla).
    Un evento sin protocolo vale por su puerto, y el texto lo dice."""
    proto, port = r['protocol'], r['dst_port']
    if not isinstance(port, int):
        return '', any(proto in (p, '') for p, _port, _name in puertos)
    for p, q, name in puertos:
        if q == port and proto in (p, ''):
            return ('%s/%d (%s)' % (p, port, name) if proto else
                    '%d (%s; the event has no protocol)' % (port, name)), False
    return '', False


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


class Eventos(object):
    """Verificaciones de los eventos de conexión del FMC (FL-01 a FL-05); CheckEngine la hereda."""

    def _filas_perdidas(self):
        """Filas de los eventos que no se pudieron leer (`run.fmc_lost_rows`). No se sabe de qué equipo eran, así que
        ninguna verificación de eventos de la corrida queda completa."""
        n = getattr(self.run, 'fmc_lost_rows', 0)
        return '%d CSV %s could not be read' % (n, 'row' if n == 1 else 'rows') if n else ''

    def cover_events(self, did, check, sin, base='evaluated', dudosas=()):
        """Cobertura de una verificación de eventos: `yes` solo si no quedó nada sin evaluar."""
        dudosas = sorted(set(dudosas))
        partes = [x for x in (
            sin.texto(),
            '%d %s %s: %s' % (len(dudosas), 'rule' if len(dudosas) == 1 else 'rules', REGLA_ILEGIBLE,
                              _nombres(dudosas)) if dudosas else '',
            self._filas_perdidas()) if x]
        if partes:
            self.cover(did, check, False, PARTE + '; '.join(partes) + base[len('evaluated'):])
        else:
            self.cover(did, check, True, base)

    def _sin_eventos(self, did, check, motivo):
        self.cover(did, check, False, '; '.join(x for x in (motivo, self._filas_perdidas()) if x))

    def flows(self, did, rows, fw01_names, captured, fw01_dudosas=(), known_rules=()):
        """FL-01 a FL-04. fw01_names: reglas any-any del equipo; None si su política no se capturó. fw01_dudosas: las que
        podrían serlo y no se pudieron leer. known_rules: todas las de la política; de un evento que nombra otra no se sabe
        si la regla es any-any.

        Cada evento se lee dos veces: lo que dice da el hallazgo; si lo que no dice podría darlo, se cuenta."""
        if not rows:
            for c in EVENT_CHECKS:
                if captured:
                    self._sin_eventos(did, c, 'no FMC connection events for the device')
            return
        sin = dict((c, SinEvaluar()) for c in EVENT_CHECKS)
        any_any = dict((norm_rule(x), x) for x in sorted(fw01_names or (), reverse=True))
        any_any.pop('', None)
        conocidas = ReglasConocidas(list(any_any) + list(fw01_dudosas) + list(known_rules))
        pendientes = []
        bloqueados = collections.OrderedDict()
        for r in rows:
            act = flow_action(r['action'])
            src, dst = r['src_domain'], r['dst_domain']
            lados = _sin_dominio(r)
            sin_accion, sin_puerto = [] if act else [SIN_ACCION], [SIN_PUERTO]
            obj = '%s -> %s/%s' % (r['src_ip'], r['dst_ip'], r['dst_port'])
            if act != 'block':
                # FL-01: con un extremo sin dominio, todavía puede ir de IT o de afuera hacia OT
                svc, falta = _servicio(r, INDUSTRIAL_PORTS)
                if src in ('IT', UNKNOWN_DOMAIN) + EXTERNAL_LIKE and dst in ('OT', UNKNOWN_DOMAIN) and (svc or falta):
                    if lados or falta or sin_accion:
                        sin['FL-01'].agrega(sin_accion + sin_puerto * falta, lados)
                    else:
                        accion = r['action'].strip()
                        pendientes.append(('FL-01', 'critical', obj, 'Permitted flow %s from %s to OT: %s '
                                           'connections (rule "%s"%s).' % (
                                               svc, src, r['connections'], r['rule'],
                                               '' if accion.lower() == 'allow' else ', ' + accion),
                                           NOTE_INFERRED_DOMAIN if r['domain_inferred'] else '', r))
                # FL-02
                svc, falta = _servicio(r, CLEAR_ADMIN_PORTS)
                if falta or svc and sin_accion:
                    sin['FL-02'].agrega(sin_accion + sin_puerto * falta)
                elif svc:
                    pendientes.append(('FL-02', 'high', obj, 'Permitted cleartext management flow %s: %s '
                                       'connections.' % (svc, r['connections']), '', r))
                # FL-03
                reglas, ajena = conocidas.lee(r['rule'])
                reglas = [x for x in reglas if x in any_any]
                if fw01_names is None:
                    sin['FL-03'].agrega(sin_accion + [SIN_POLITICA])
                elif not norm_rule(r['rule']):
                    sin['FL-03'].agrega(sin_accion + [SIN_REGLA])
                elif reglas and sin_accion:
                    sin['FL-03'].agrega(sin_accion)
                elif reglas:
                    pendientes.append(('FL-03', 'high', obj, 'Flow permitted by the any-any %s %s (FW-01): %s '
                                       'connections.' % ('rule' if len(reglas) == 1 else 'rules',
                                                         ', '.join('"%s"' % any_any[x] for x in reglas),
                                                         r['connections']), '', r))
                elif ajena:
                    sin['FL-03'].agrega(sin_accion + [REGLA_AJENA])
            if act != 'allow':
                cruza = src != dst and bool({'OT', 'OT-DMZ'} & {src, dst})
                if lados or cruza and sin_accion:
                    sin['FL-04'].agrega(sin_accion, lados)
                if cruza and act:
                    # sin zona, el dominio; la misma zona con otro dominio (por la IP) es otro par
                    k = (r['src_zone'] or src, src, r['dst_zone'] or dst, dst)
                    bp = bloqueados.setdefault(k, {'connections': 0, 'ref': r['ref']})
                    bp['connections'] += r['connections']
        for c in EVENT_CHECKS:
            self.cover_events(did, c, sin[c], dudosas=fw01_dudosas if c == 'FL-03' else ())
        self._agrega_flujos(did, pendientes)
        for (sz, sd, dz, dd), bp in bloqueados.items():
            self.add('FL-04', 'informational', did, '%s -> %s' % (sz, dz), 'Blocked flows %s (%s) -> %s (%s): %s '
                     'connections.' % (sz, sd, dz, dd, bp['connections']), bp['ref'])

    def _agrega_flujos(self, did, pendientes):
        """Un hallazgo por fila de flows.csv. CheckEngine.add descarta los que dicen lo mismo: si dos filas distintas dan
        el mismo texto, se agrega lo que las distingue."""
        iguales = collections.defaultdict(list)
        for check, _sev, obj, desc, _note, r in pendientes:
            iguales[(check, obj, desc)].append(r)
        varian = dict((k, [(campo, texto) for campo, texto in DISTINGUE if len(set(x[campo] for x in grupo)) > 1])
                      for k, grupo in iguales.items())
        for check, sev, obj, desc, note, r in pendientes:
            distinto = [texto % r[campo] for campo, texto in varian[(check, obj, desc)]]
            if distinto:
                desc = '%s (%s).' % (desc[:-1], ', '.join(distinto))
            self.add(check, sev, did, obj, desc, r['ref'], note)

    def acp_unused(self, dev, views, flows):
        """FL-05 (1.4.0, D17): regla de la política del PDF sin conexiones en los eventos exportados del FMC de sus
        equipos destino. Solo reglas con registro activo (Beginning o End = Yes y Defense Center = Yes)."""
        did = dev.device_id
        dests = sorted(set(host_key(d) for d in dev.acp['destinos'] if d))
        rows = [r for r in flows if r['device_id'] in dests]
        if not rows:
            self._sin_eventos(did, 'FL-05', 'no FMC connection events from the target devices (%s)'
                              % (', '.join(dests) or 'the PDF has no target devices'))
            return
        seen = ', '.join(sorted(set(r['device_id'] for r in rows)))
        conocidas = ReglasConocidas(v['name'] for v in views)
        by_rule = collections.Counter()
        sin, sabe = SinEvaluar(), False   # sabe: de algún evento se conoce la regla
        for r in rows:
            reglas, ajena = conocidas.lee(r['rule'])
            for x in reglas:
                by_rule[x] += r['connections'] or 0
            if ajena or not norm_rule(r['rule']):
                sin.agrega([REGLA_AJENA if ajena else SIN_REGLA])
                sabe = sabe or bool(reglas)
            else:
                sabe = True
        total = sum(r['connections'] or 0 for r in rows)
        first = min([r['first_seen'] for r in rows if r['first_seen']] or [''])
        last = max([r['last_seen'] for r in rows if r['last_seen']] or [''])
        user = [v for v in views if v['category'] == 'user']
        logged = [v for v in user if (v['logging'] or {}).get('dc') == 'Yes' and
                  'Yes' in ((v['logging'] or {}).get('begin'), (v['logging'] or {}).get('end'))]
        self.cover_events(did, 'FL-05', sin, 'evaluated (%d %s with logging enabled; %d without logging enabled cannot '
                          'be evaluated; events from %s)' % (len(logged), 'rule' if len(logged) == 1 else 'rules',
                                                            len(user) - len(logged), seen))
        period = '%s – %s' % (first or '?', last or '?')
        for v in logged if sabe else ():   # si no se sabe de ninguno, todas parecerían sin uso
            if by_rule[norm_rule(v['name'])] == 0:
                self.add('FL-05', 'low', did, v['object'],
                         'Rule "%s" with no connections in the exported FMC events (%d events from %s; period %s).'
                         % (v['name'] or v['object'], total, seen, period), v['ref'])
