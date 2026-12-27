# -*- coding: utf-8 -*-
"""Copias: qué captura vale cuando el mismo comando de un equipo aparece varias veces (docs/ARQUITECTURA.md §21.5)"""

import collections
import re

from .util import MONTHS, ref
from .comandos import exclusiones, patron_exclusion
from .fuentes import CONFIG, FAMILIAS, UNA_COPIA
from .resguardo import DETIENEN, segunda_lectura
from .modelo import CONFIG_VOLATILE_RE, Block, DeviceData, _ref_inside
from .piezas import contadores, contenido, de_mas, en_orden, id_ace, limpio, piezas, por_valor, sumar
from .parsers.registro import identidad
from .parsers.edgeos import _edgeos_braces_to_set, _split_quoted, forma_edgeos

# =============================================================================
# De una configuración, y de cada salida de UNA_COPIA, vale una captura si hay una entera; si no, la suma de lo que enseña cada
# una. El segmentador las lee aparte (abrir_copia) y el equipo no recibe nada de ellas. Con todos los archivos leídos,
# elegir_copias escoge y vuelve a leer sobre el equipo la que vale. Elegir una nunca tira lo que solo enseña otra: se conserva,
# o se avisa nombrando las dos, y la cobertura queda parcial ('aporta' en su fila de commands). El resultado no depende de en
# qué archivo venía cada una.
# =============================================================================

_TAPADO_RE = re.compile(r'<REDACTED[^>]*>|<removed>|\*{4,}')   # el mismo secreto, tapado de otra forma
# Además de CONFIG_VOLATILE_RE: lo que escribe la terminal, la suma del ASA y el encabezado de NX-OS
_RUIDO_RE = re.compile(r'Load for five secs:|Time source is |Cryptochecksum:|'
                       r'!(?:Command|Time|Running configuration last done at|Startup config saved at):')
_HORA = r'(\d{1,2}):(\d\d):(\d\d)(?:\.\d+)?'
_MARCAS = (   # cuándo se cambió la configuración: (hora, minuto, segundo, mes, día, año)
    re.compile(r'^!\s*Last configuration change at ' + _HORA + r'\s+\S+\s+\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d{4})'),
    re.compile(r'^: Written by \S+ at ' + _HORA + r'\s+\S+\s+\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d{4})'))
_MARCA_NXOS_RE = re.compile(r'^!Running configuration last done at:\s*\w{3}\s+(\w{3})\s+(\d{1,2})\s+' + _HORA + r'\s+(\d{4})')
_MARCA_PF_RE = re.compile(r'^<time>(\d{9,})</time>$')
# Lo que dice qué equipo es: de una configuración que no vale solo se usa si nadie más lo dice
_IDENTIDAD = ('serial', 'serial_ref', 'hw_model', 'model_rancid', 'sw_version')
ACL = FAMILIAS['acl']
GUARDADA = ('show', 'startup-config')
_CORTE_RE = re.compile(r'\^[CZ]\s*$|^\s*%\s*Interrupted.*$')   # quien capturaba detuvo la salida: no es parte de ella


class _Callado(object):
    """Contexto de la segunda lectura: el nombre del equipo ya se decidió en la primera."""

    def __init__(self, dev):
        self.dev = dev

    def set_hostname(self, name, source):
        pass

    set_hostname_if_unknown = set_hostname

    def platform(self, name):
        self.dev.platform_hits.add(name)


class Copia(object):
    """Una captura de un comando del que vale una sola si está entera."""

    def __init__(self, block, guardada=False, toda=True):
        self.block = block
        self.guardada = guardada        # show startup-config: lo que el equipo cargará, no lo que usa
        self.toda = toda                # False: una sección de la guardada
        self.cortada = block.truncated  # lo que vio el segmentador, antes de que el lector opine
        self.dev = DeviceData()         # lo que leyó la primera lectura; no pasa al equipo
        self.cmd = self.cb = self.sello = None
        self.corte = None               # (referencia, texto) de su última línea, si está cortada: puede estar a medias
        self.lineas = set()
        self.cuerpo = []
        self.hechos = {}
        self.secretos = ([], [])
        self.ifaces = {}
        self.leidas = None              # sus líneas, sin las que no se sabe de qué sección son (_ubicar)
        self.reloj = self.cambio = None   # cuándo se capturó (_poner_horas)
        self.fallas = []                # 1.8.0 (C-18): lo que falló al leerla otra vez, si la primera vez se leyó bien

    def cerrar(self, cmd, dev):
        """Con la fila de commands ya hecha: se queda con el bloque y la medida; los registros se vuelven a leer si vale. Los
        secretos que el redactor anotó en una configuración salen del equipo con ella."""
        self.cmd = cmd
        if self.block.parser_name in CONFIG:
            creds, snmp = dev.creds, dev.cfg.get('snmp_redacted', [])
            self.secretos = ([x for x in creds if self.dentro(x['ref'])], [x for x in snmp if self.dentro(x)])
            dev.creds = [x for x in creds if not self.dentro(x['ref'])]
            if self.secretos[1]:
                dev.cfg['snmp_redacted'] = [x for x in snmp if not self.dentro(x)]
        if self.dev.config_blocks:
            self.cb = self.dev.config_blocks[-1]
            self.guardada = self.guardada or bool(self.cb.get('startup'))
        lines = self.block.lines
        while lines and not lines[-1][1].strip():
            lines = lines[:-1]
        if lines and _CORTE_RE.search(lines[-1][1]):   # la marca de Ctrl-C no es parte de la línea que cortó
            lines = lines[:-1] + [(lines[-1][0], _CORTE_RE.sub('', lines[-1][1]))]
            if not (self.cb and self.cb.get('closed')):
                self.cortada = True
                self.block.lines = lines
                if self.cb:
                    self.cb['lines'] = lines
        if self.cb:
            self.cuerpo, self.sello = _cuerpo(self.cb)
        escritas = [(ln, t.strip()) for ln, t in lines if t.strip()]
        if escritas and (cmd['status'] != 'parsed' or self.cortada):
            self.corte = (self.block.ref(escritas[-1][0]), escritas[-1][1])
        if self.cb is None:
            self.lineas = set(t for _ln, t in escritas)
        self.ifaces = self.dev.ifaces
        self.hechos = dict((k, self.dev.facts[k]) for k in _IDENTIDAD if self.dev.facts.get(k))
        self.dev = None
        return self

    def leer(self, dev):
        """Lee la salida otra vez, sobre `dev`, con los secretos que el redactor anotó en ella: el lector no los cuenta otra vez.
        Si el lector falla, queda lo que alcanzó a leer; si la primera lectura no lo dijo, se anota, y con esto no se afirma que
        falte nada."""
        b = self.block
        dev.creds += self.secretos[0]
        if self.secretos[1]:
            dev.cfg['snmp_redacted'] += self.secretos[1]
        final, b.truncated = b.truncated, self.cortada
        todas, b.lines = b.lines, b.lines if self.leidas is None else self.leidas
        n = len(dev.config_blocks)
        try:
            b.parser(b, dev, _Callado(dev))
        except DETIENEN:
            raise
        except Exception as exc:
            if self.cmd is None or self.cmd['status'] != 'parser_error':
                self.fallas.append(exc)
            dev.flags.discard('config_complete')
            for cb in dev.config_blocks[n:]:
                cb['complete'] = cb['closed'] = False
                cb['visto'] = ''   # EdgeOS: hasta qué nodo se vio
        b.truncated, b.lines = final, todas
        for cb in dev.config_blocks[n:] if self.leidas is not None else ():
            cb['lines'] = todas   # la copia que se guarda, entera
        return dev

    def valer(self, dev):
        """Esta es la configuración que se evalúa: sus datos y sus secretos pasan al equipo. Se lee después de lo demás, y el
        resultado no depende de eso: su nombre de cada interfaz vale más que el que se dedujo de otra salida ('description' de
        ifconfig), y dice 'trunk' donde show interfaces trunk ya dijo con qué VLAN: vale lo segundo."""
        vlans = dict((k, rec['vlan']) for k, rec in dev.ifaces.items())
        self.leer(dev)
        for k, suya in self.ifaces.items():
            rec = dev.ifaces.get(k)
            if rec is not None:
                rec['interface'] = max(rec['interface'], suya['interface'], key=lambda x: (len(x), x))
                rec['nameif'] = suya['nameif'] or rec['nameif']
                if rec['vlan'] == 'trunk' and str(vlans.get(k)).startswith('trunk ('):
                    rec['vlan'] = vlans[k]

    def dentro(self, r):
        return _ref_inside(r, self.block.file, self.block.line_start, self.block.line_end)

    @property
    def entera(self):
        return self.cmd['status'] == 'parsed'

    @property
    def sin_filtro(self):
        return not self.cmd['ident'][2]

    @property
    def rango(self):
        """De una configuración: 2 con su cierre a la vista, 1 entera hasta donde se ve, 0 cortada."""
        if not self.entera or self.cb is None or not (self.cb.get('complete') or self.cb.get('exclude') is not None):
            return 0
        return 2 if self.cb.get('closed') else 1

    @property
    def filtrada(self):
        return self.cb is not None and self.cb.get('exclude') is not None and not self.cb.get('complete')

    def lugar(self):
        return ref(self.block.file, self.block.line_start)


def abrir_copia(block):
    """La copia en la que se lee este bloque, o None si sus datos van directo al equipo (siempre se suman a los demás)."""
    if block.parser_name in UNA_COPIA:
        return Copia(block)
    if block.parser_name not in CONFIG or block.parser_name == 'parse_ros_export':
        return None   # el export de RouterOS solo se escribe; sus datos salen de los print
    palabras, args, _filtro = identidad(block.family, block.cmd_entero())
    guardada = palabras[:2] == GUARDADA
    if block.family == 'pfsense':
        entera = block.cmd.split()[0] in ('cat', 'more', 'less') and '|' not in block.cmd
    else:   # una sección suelta de la configuración en uso se suma; con un filtro que solo excluye, es la configuración
        entera = not [a for a in args if a.lower() != 'all'] and exclusiones(block.cmd) is not False
    return Copia(block, guardada, entera) if entera or guardada else None


# =============================================================================
# CONFIGURACIONES
# =============================================================================

def _cuerpo(cb):
    """(líneas que cuentan, hora del último cambio) de una configuración. Sin las que cambian solas, sin importar con qué se
    tapó cada secreto y, en EdgeOS, sin importar el formato."""
    lines = cb['lines']
    if cb.get('family') == 'edgeos':
        if forma_edgeos(lines) == 'llaves':
            lines = _edgeos_braces_to_set(lines)
        lines = [(ln, ' '.join(_split_quoted(t))) for ln, t in lines]
    cuerpo, sello, revision = [], None, False
    for _ln, t in lines:
        st = t.strip()
        if sello is None:
            m = next((m for m in (p.match(st) for p in _MARCAS) if m), None)
            if m:
                h, mi, s, mes, dia, anio = m.groups()
            else:
                m = _MARCA_NXOS_RE.match(st)
                if m:
                    mes, dia, h, mi, s, anio = m.groups()
            if m:
                sello = (int(anio), MONTHS.get(mes.lower()[:3], 0), int(dia), int(h), int(mi), int(s))
        if st in ('<revision>', '</revision>'):
            revision = st == '<revision>'
        m = _MARCA_PF_RE.match(st) if revision else None
        if m:
            sello = (int(m.group(1)),)
        elif st and not CONFIG_VOLATILE_RE.match(st) and not _RUIDO_RE.match(st):
            cuerpo.append(_TAPADO_RE.sub('<*>', por_valor(st)))
    return cuerpo, sello


def _empieza_igual(corta, larga):
    """True si `corta` son las primeras líneas de `larga`; la última puede haber quedado a medias."""
    a, b = corta.cuerpo, larga.cuerpo
    return len(a) <= len(b) and a[:-1] == b[:len(a) - 1] and (not a or b[len(a) - 1].startswith(a[-1]))


def _con_all(c):
    return 'all' in [a.lower() for a in c.cmd['ident'][1]]


def _cercana(c, horas):
    """De [(archivo, línea, hora)], la que más cerca precede a la captura en su archivo o, si no hay, la primera que le sigue."""
    suyas = sorted(((ln, h) for f, ln, h in horas if f == c.block.file), key=lambda x: x[0])
    antes = [h for ln, h in suyas if ln <= c.block.line_start]
    return antes[-1] if antes else suyas[0][1] if suyas else None


def _poner_horas(dev, copias):
    """Cuándo se hizo cada captura: la hora de show clock y la del último cambio de la configuración en uso que la acompaña. La
    de una configuración guardada no dice nada: es la de un cambio viejo."""
    relojes = []
    for h in dev.cfg.get('clock_seen', ()):
        f, _sep, ln = h['ref'].rpartition(':')
        relojes.append((f, int(ln), h))
    cambios = [(c.block.file, c.block.line_start, c.sello) for c in copias if c.sello and not c.guardada]
    for c in copias:
        c.reloj, c.cambio = _cercana(c, relojes), _cercana(c, cambios)


def _posterior(a, b):
    """True si se sabe que la captura a se hizo después que la b. Si las dos horas se contradicen, no se sabe."""
    dicen = []
    if a.reloj and b.reloj:
        k = 'utc' if a.reloj['utc'] and b.reloj['utc'] else 'local' if a.reloj['tz'] == b.reloj['tz'] else None
        if k and a.reloj[k] != b.reloj[k]:
            dicen.append(a.reloj[k] > b.reloj[k])
    if a.cambio and b.cambio and a.cambio != b.cambio:
        dicen.append(a.cambio > b.cambio)
    return bool(dicen) and all(dicen)


SIN_HORA = 'no comparable time: the one with more findings is used'
SIN_FILTRO = 'the full unfiltered one wins over the filtered one'
_CAMBIO = 'Last configuration change'
SE_USA, MAS_NUEVA = 'the complete one is used', 'the complete one, which is newer, is used'


def _mejor_config(dev, copias, hallazgos):
    """(la que vale, {id de las demás: por qué no}). Criterios, en orden: entera; sin filtro; la que contiene a la otra; la del
    último cambio más reciente; la que se capturó después; la que da más hallazgos; la más larga. Entre cortadas, la más larga."""
    porque = {}
    quedan = list(copias)

    def quedarse(gana, motivo):
        for c in quedan:
            if not gana(c):
                porque[id(c)] = motivo
        quedan[:] = [c for c in quedan if gana(c)]

    entera = any(c.rango for c in quedan)
    quedarse(lambda c: bool(c.rango) == entera, '')   # las cortadas ya tienen su aviso
    if not entera:
        largo = max((len(c.cuerpo), c.cuerpo) for c in quedan)
        quedarse(lambda c: (len(c.cuerpo), c.cuerpo) == largo, '')
    if any(not c.filtrada for c in quedan):
        quedarse(lambda c: not c.filtrada, ('same Last configuration change: ' if len(set(c.sello for c in quedan)) == 1 and
                                            quedan[0].sello else '') + SIN_FILTRO)
    quedarse(lambda c: not any(o.cuerpo != c.cuerpo and not o.filtrada and not c.filtrada and _empieza_igual(c, o)
                               for o in list(quedan)), 'the other one only has its first lines')
    if any(_con_all(c) for c in quedan):   # 'all' escribe además los valores por omisión: no la contradice
        quedarse(lambda c: _con_all(c) or not any(_con_all(o) and set(c.cuerpo) <= set(o.cuerpo) for o in list(quedan)), '')
    sellos = [c.sello for c in quedan if c.sello]
    if sellos:
        ultimo = max(sellos)
        quedarse(lambda c: not c.sello or c.sello == ultimo, _CAMBIO)
    quedarse(lambda c: not any(_posterior(o, c) for o in list(quedan)) or
             all(any(_posterior(o, x) for o in quedan) for x in quedan), 'show clock')
    if any(c.cuerpo != quedan[0].cuerpo for c in quedan):
        cuantos = {}
        for c in quedan:
            parte = c.leer(DeviceData())
            cuantos[id(c)] = hallazgos(dev, parte), len(c.cuerpo), c.cuerpo
        mejor = max(cuantos.values())
        quedarse(lambda c: cuantos[id(c)] == mejor, SIN_HORA)
    # Entre iguales, la que trae más secretos a la vista (show tech-support los escribe como '<removed>') y la primera
    vale = max(quedan, key=lambda c: len(c.secretos[0]) + len(c.secretos[1]))
    for c in copias:
        if porque.get(id(c)) == _CAMBIO and not vale.sello:
            porque[id(c)] = SIN_HORA
    return vale, porque


def _lineas_de_mas(c, otras):
    """Las líneas de una configuración que las otras no traen. La última de una cortada no prueba nada."""
    vistas = set(t for o in otras for t in o.cuerpo)
    return [t for t in (c.cuerpo[:-1] if c.corte else c.cuerpo) if t not in vistas]


def avisar_de_mas(run, dev, cmd, donde, alla, queda=SE_USA):
    """Una captura incompleta enseña algo que la entera no trae: se dice, y deja su verificación evaluada en parte, salvo que
    se sepa que la entera es posterior (MAS_NUEVA): es lo que el equipo tenía antes."""
    if queda != MAS_NUEVA:
        cmd['superseded'], cmd['aporta'] = False, True
    run.avisar_copias('Device %s: the incomplete capture of "%s" at %s shows something that the complete one at %s does not have; %s'
                      % (dev.device_id, cmd['command'][:60], donde, alla, queda))


def _seccion(lines, i):
    """Dónde acaba la sección que empieza en la línea i: la siguiente con algo escrito y sin sangría."""
    j = i + 1
    while j < len(lines) and (not lines[j][1].strip() or lines[j][1][0].isspace()):
        j += 1
    return j


def _alcance(c, lines, lugares):
    """Hasta qué línea de la guardada llega a mostrar una configuración en uso: todas, si está entera; si no, hasta la última que se
    ve de su última sección. La última línea de una cortada no prueba nada."""
    if c.rango:
        return len(lines)
    suyas = [t for _ln, t in c.cb['lines'] if t.strip()][:-1]
    n = next((n for n in range(len(suyas) - 1, -1, -1) if len(lugares.get(suyas[n].rstrip(), ())) == 1), None)
    if n is None:
        return 0
    i = lugares[suyas[n].rstrip()][0]
    fin = _seccion(lines, i)
    if any(not t[0].isspace() for t in suyas[n + 1:]):
        return fin
    vistas = set(t.strip() for t in suyas[n + 1:])
    return max([i] + [j for j in range(i, fin) if lines[j][1].strip() in vistas]) + 1


def _rutas(lines):
    """De cada línea, los títulos de los que cuelga y ella: ('line vty 0 4', 'transport input ssh'). Una con sangría y sin título a la
    vista cuelga de None; un separador no tiene ruta."""
    out, pila = [], []
    for _ln, t in lines:
        st, sangria = t.strip(), len(t) - len(t.lstrip())
        if st in ('', '!'):
            pila = [] if st and not sangria else pila
            out.append(None)
            continue
        while pila and pila[-1][0] >= sangria:
            pila.pop()
        if sangria and not pila:
            pila = [(0, None)]
        pila.append((sangria, st))
        out.append(tuple(x for _s, x in pila))
    return out


def _debajo(lines, i):
    """Las líneas de la sección que abre la línea i."""
    sangria, out = len(lines[i][1]) - len(lines[i][1].lstrip()), []
    for j in range(i + 1, len(lines)):
        t = lines[j][1]
        if t.strip():
            if len(t) - len(t.lstrip()) <= sangria:
                break
            out.append(j)
    return out


def _patrones(c):
    """Lo que excluye su filtro, aunque quite también el cierre y la deje como cortada."""
    return [p for p in map(patron_exclusion, exclusiones(c.block.cmd) or ()) if p]


def _ubicar(c, base):
    """Un filtro que quita el título de una sección deja sus líneas debajo de otra. Con una configuración entera al lado (`base`) se
    sabe qué títulos quita: de la filtrada se leen solo las líneas de las que se sabe de qué sección son."""
    pats, lines = _patrones(c), base.cb['lines']

    def quita(t):
        return any(p.search(t) for p in pats)

    bajo, vecinas, antes, titulos = set(), set(), None, False
    for i, (_ln, t) in enumerate(lines):
        if t.strip() == '!':
            antes = antes if quita(t) else None
        suyas = _debajo(lines, i) if t.strip() and quita(t) else ()
        if suyas:
            titulos = True
            bajo.update(lines[j][1].strip() for j in suyas)
            vecinas.update(x.split()[0] for x in (t, antes) if x)
        if t.strip() and t.strip() != '!' and not t[0].isspace():
            antes = t
    if not titulos:
        return
    conocidas, fuera, quedan = set(_rutas(lines)), set(), []
    for (ln, t), ruta in zip(c.cb['lines'], _rutas(c.cb['lines'])):
        if ruta and len(ruta) > 1 and (ruta[0] is None or ruta[:-1] in fuera or ruta not in conocidas and (
                ruta[-1] in bajo or ruta[0].split()[0] in vecinas)):
            fuera.add(ruta)
        else:
            quedan.append((ln, t))
    if fuera:
        c.leidas = quedan
        c.ifaces = c.leer(DeviceData()).ifaces


def _resto(guardada, en_uso):
    """La copia con lo que las configuraciones en uso, cortadas o con un filtro que excluye, no alcanzan a mostrar de la guardada:
    lo que va detrás de lo último que se ve y lo que pudo quitar el filtro, debajo de su sección; si quitó un título, la sección
    entera. Una regla de una lista va con la que la precede, que dice su sitio."""
    lines = guardada.cb['lines']
    lugares = {}
    for i, (_ln, t) in enumerate(lines):
        if t.strip() and not t[0].isspace() and t[0] not in '!:':
            lugares.setdefault(t.strip(), []).append(i)
    ven = [(_alcance(c, lines, lugares), _patrones(c)) for c in en_uso]
    vistas = set(t.strip() for c in en_uso for _ln, t in c.cb['lines'])
    a_la_vista = set(r for c in en_uso for r in _rutas(c.cb['lines']))
    faltan = [i for i, ((_ln, t), ruta) in enumerate(zip(lines, _rutas(lines))) if t.strip() and all(
        i >= n or ruta not in a_la_vista and any(p.search(t) for p in pats) for n, pats in ven)]
    ultima = max([i for i, (_ln, t) in enumerate(lines) if t.strip()] or [0])
    van = set(faltan) | set([ultima])   # con su cierre: lo que tampoco está en la guardada, no está
    for i in faltan:
        t = lines[i][1]
        sangria = len(t) - len(t.lstrip())
        if t.strip() == '!':
            continue
        van.update(_debajo(lines, i))
        for j in range(i - 1, -1, -1):
            otra = lines[j][1]
            suya = len(otra) - len(otra.lstrip())
            if otra.strip() and suya < sangria:
                van.add(j)
                sangria = suya
            if not sangria:
                break
        if t.startswith('access-list '):
            van.update([j for j in list(range(i - 1, -1, -1)) + list(range(i + 1, len(lines)))
                        if lines[j][1].split()[:2] == t.split()[:2] and lines[j][1].strip() in vistas][:1])
    quedan = [lines[i] for i in sorted(van)]
    g = guardada.block
    b = Block(g.family, g.cmd, quedan[0][0] if quedan else g.line_end, g.file)
    b.parser, b.parser_name, b.ident = g.parser, g.parser_name, g.ident
    for ln, t in quedan:
        b.buffer = True
        b.add(ln, t)
    firma = next((x for x in lines[:12] if x[1].startswith((': Saved', 'ASA Version'))), None)   # de qué equipo es
    b.lines[:0] = [firma] if firma and firma[0] < b.line_start else []
    resto = Copia(b, True)
    resto.fallas = guardada.fallas
    resto.secretos = tuple([x for x in xs if resto.dentro(x['ref'] if isinstance(x, dict) else x)] for xs in guardada.secretos)
    resto.ifaces = resto.leer(DeviceData()).ifaces
    return resto


def _unir_lineas(dev, despues):
    """Una 'line vty' vista en dos configuraciones es una: cada una enseña lo que a la otra le quitó el corte o el filtro. Si no dicen
    lo mismo, quedan las dos, salvo que se sepa cuál es posterior (`despues`)."""
    out = []
    for rec in dev.cfg['lines']:
        otra = next((x for x in out if x['name'] == rec['name']), None)
        if otra is None:
            out.append(rec)
            continue
        nueva = any(c.dentro(rec['ref']) for c in despues)
        campos = [k for k in ('transport', 'access_class') if rec[k]]
        if not nueva and any(otra[k] and otra[k] != rec[k] for k in campos):
            out.append(rec)
            continue
        if 'transport' in campos and (nueva or not otra['transport']):
            otra['ref'] = rec['ref']   # donde se ve lo que se señala
        otra.update((k, rec[k]) for k in campos)
        clases = rec.get('access_class_all') or []   # C-01: todas, con su sentido; de cada sentido manda la posterior
        otra['access_class_all'] = clases + [x for x in otra.get('access_class_all') or [] if x not in clases and
                                             not (nueva and x[1] in [sentido for _acl, sentido in clases])]
    dev.cfg['lines'] = out


def _elegir_config(run, dev, copias, hallazgos):
    """Lee sobre el equipo la configuración que vale y aparta las demás en superseded_config_blocks. La guardada (show
    startup-config) cuenta solo si no hay otra, o por lo que la otra, cortada, no alcanza a mostrar."""
    en_uso = [c for c in copias if not c.guardada]
    guardadas = [c for c in copias if c.guardada]
    pedidos = set(c['ident'][1:] for c in dev.commands if c['parser'] in CONFIG and c['ident'][0][:2] != GUARDADA)
    secciones = [c for c in guardadas if not c.toda and c.cmd['ident'][1:] not in pedidos]
    candidatas = [c for c in en_uso if c.cuerpo]
    if candidatas:
        secciones = []
    else:
        candidatas = [c for c in guardadas if c.toda and c.cuerpo] or en_uso
        if secciones or any(c.guardada for c in candidatas):
            dev.flags.add('config_saved')
    valen, porque, suplente = list(secciones), {}, None
    if candidatas:
        vale, porque = _mejor_config(dev, candidatas, hallazgos)
        if not vale.rango or vale.filtrada:   # ninguna entera: se suma lo que solo enseña otra
            for c in sorted((c for c in candidatas if c is not vale), key=lambda c: (-len(c.cuerpo), c.cuerpo, c.cmd['status'])):
                otra_version = c.rango and (c.cmd['ident'] == vale.cmd['ident'] or porque.get(id(c)) in (_CAMBIO, 'show clock'))
                if not otra_version and _lineas_de_mas(c, valen + [vale]):
                    valen.insert(0, c)
            enteras = [c for c in guardadas if c.toda and c.rango and not c.filtrada]
            if enteras and not vale.guardada:
                suplente = _mejor_config(dev, enteras, hallazgos)[0]
        valen.append(vale)
    if suplente is not None:
        for c in valen:
            _ubicar(c, suplente)
        _resto(suplente, valen).valer(dev)
        dev.flags.add('config_saved_rest')
        for c in valen:
            c.cmd['aporta'] = True
        run.warn('Device %s: the running configuration at %s is %s; what it does not show is taken from show startup-config at %s'
                 % (dev.device_id, vale.lugar(), 'captured with a filter' if vale.rango else 'cut', suplente.lugar()))
        dev.superseded_config_blocks.append(dict(suplente.cb, why='only what the running configuration does not show is used'))
    despues = []
    if candidatas and vale.rango and not vale.filtrada:   # lo que enseña una filtrada posterior a la entera es lo que hay ahora
        for c in candidatas:
            if c.filtrada and c.rango and _posterior(c, vale) and _lineas_de_mas(c, valen):
                avisar_de_mas(run, dev, c.cmd, c.lugar(), vale.lugar(), 'it is kept')
                _ubicar(c, vale)
                despues.append(c)
        valen += despues
    for c in valen:
        c.valer(dev)
    if len(valen) + (suplente is not None) > 1:
        _unir_lineas(dev, despues)
    vale = vale if candidatas else None
    for c in copias:
        if c is suplente or any(c is x for x in valen):
            continue
        igual = vale is not None and c.cuerpo == vale.cuerpo
        if c.guardada or not (vale and vale.guardada):
            c.cmd['superseded'] = True
        if c.cb is not None:
            por_que = {'why': 'the running configuration is used'} if c.guardada and vale and not vale.guardada else \
                {'sin_orden': porque[id(c)] == SIN_HORA} if porque.get(id(c)) else {'why': 'another capture of it is used'}
            dev.superseded_config_blocks.append(dict(c.cb, duplicate=True) if igual else dict(c.cb, **por_que))
        for k, v in c.hechos.items():
            dev.facts.setdefault(k, v)
        if c.guardada and not (vale and vale.guardada):
            run.log('Device %s: %s (%s) is not evaluated: the running configuration is used'
                    % (dev.device_id, c.block.base_cmd()[:60], c.lugar()))
        elif porque.get(id(c)) and not igual and not (porque[id(c)].endswith(SIN_FILTRO) and _lineas_de_mas(c, [vale])):
            aqui, alla = vale.block.file, c.block.file
            run.avisar_reemplazo(dev.device_id, {
                'used': aqui if aqui != alla else vale.lugar(), 'superseded': alla, 'basis': porque[id(c)],
                'kind': 'filtrada' if c.filtrada else 'completa'})
        elif vale is not None and vale.rango and (c.filtrada or not c.rango) and _lineas_de_mas(c, [vale]):
            avisar_de_mas(run, dev, c.cmd, c.lugar(), vale.lugar(), MAS_NUEVA if _posterior(vale, c) else SE_USA)
        if c.cmd['status'] == 'no_end' and not igual:
            _avisar_corte(run, c)
    return vale


def _avisar_corte(run, c):
    """Una copia que acaba sin prompt y no trae lo mismo que la que vale está cortada: se dice, como con cualquier corte."""
    run.warn('Truncated block: %s (%s)' % (c.block.ref(), c.block.base_cmd()[:60]))


# =============================================================================
# SALIDAS DE LAS QUE VALE UNA COPIA (fuentes.UNA_COPIA)
# =============================================================================

def _mejor(run, dev, copias, medidas, hallazgos):
    """Posición de la captura que vale entre varias enteras, según [(registros, líneas, datos, equipo que solo la leyó a ella)]. Si
    dicen lo mismo, la de contadores más altos. Si no, avisa, y vale la que se sabe posterior; sin saberlo, la que da más hallazgos
    (un estado degradado gana a uno sano), la de más registros y la de más líneas."""
    limpios = [limpio(m[2]) for m in medidas]
    quedan = list(range(len(copias)))
    distintas = len(set(limpios)) > 1
    if distintas:
        quedan = [i for i in quedan if not any(_posterior(o, copias[i]) for o in copias)] or quedan
    cuantos = dict((i, hallazgos(dev, medidas[i][3]) if len(set(limpios[j] for j in quedan)) > 1 else ()) for i in quedan)
    gana = max(quedan, key=lambda i: (cuantos[i],) + medidas[i][:2] + (en_orden(medidas[i][2]), contadores(medidas[i][2]), _estado(copias[i])))
    if distintas:
        run.avisar_copias('Device %s: %d complete captures of "%s" differ (%s); the one at %s is used' % (
            dev.device_id, len(copias), copias[gana].block.base_cmd()[:60], ', '.join(sorted(c.lugar() for c in copias)),
            copias[gana].lugar()))
    return gana


def _estado(c):
    """Para elegir siempre la misma entre dos que enseñan lo mismo: la menos dañada."""
    return c.entera, c.block.nonblank, c.cmd['status'], c.cmd['ident']


def _en_orden(partes):
    """Las capturas incompletas de un comando, en un orden que no depende del de los archivos: sin filtro y con más datos."""
    return sorted(partes, key=lambda x: (x[0].sin_filtro, len(piezas(x[1])), x[0].block.nonblank, contadores(contenido(x[1])),
                                         en_orden(contenido(x[1])), _estado(x[0])), reverse=True)


def _elegir_salida(run, dev, copias, hallazgos):
    """Failover, NAT, reglas de pfSense y política del FTD. Si el comando tiene una captura entera y sin filtro, vale esa; si no, la
    suma de todas."""
    grupos = {}
    for c in copias:
        grupos.setdefault((c.cmd['parser'],) + c.cmd['ident'][:2], []).append(c)
    for grupo in grupos.values():
        if len(grupo) == 1:
            grupo[0].leer(dev)
            continue
        partes = [(c, c.leer(DeviceData())) for c in grupo]
        enteras = [x for x in partes if x[0].entera and x[0].sin_filtro]
        if enteras:
            vale, parte = enteras[_mejor(run, dev, [c for c, _p in enteras], [
                (int(c.cmd['records'] or 0), c.block.nonblank, contenido(p), p) for c, p in enteras], hallazgos)]
            vale.leer(dev)
            for c, suya in partes:
                if c is vale:
                    continue
                c.cmd['superseded'] = True
                if not (c.entera and c.sin_filtro) and de_mas(c, piezas(suya), vale, piezas(parte)):
                    avisar_de_mas(run, dev, c.cmd, c.lugar(), vale.lugar(), MAS_NUEVA if _posterior(vale, c) else SE_USA)
                if c.cmd['status'] == 'no_end' and limpio(contenido(suya)) != limpio(contenido(parte)):
                    _avisar_corte(run, c)
            continue
        partes = _en_orden(partes)
        antes = []
        for c, suya in partes:
            suyas = piezas(suya)
            nuevas = set(range(len(suyas)))
            for otra, tiene in antes:
                nuevas &= set(de_mas(c, suyas, otra, tiene))
            if antes and not nuevas:
                c.cmd['superseded'] = True   # todo lo que enseña ya lo enseñó otra
            if antes and c.cmd['status'] == 'no_end' and limpio(contenido(suya)) != limpio(contenido(partes[0][1])):
                _avisar_corte(run, c)
            antes.append((c, suyas))
        if sumar(dev, [(c, c.leer(DeviceData())) for c, _p in partes]):
            run.avisar_copias('Device %s: the incomplete captures of "%s" do not agree (%s); the one that raises a finding is used' % (
                dev.device_id, grupo[0].block.base_cmd()[:60], ', '.join(sorted(c.lugar() for c in grupo))))


# =============================================================================
# LISTAS DE ACCESO: una copia por nombre, entre 'show access-list' y 'show access-list NOMBRE'
# =============================================================================

def _a_medias(c, r):
    """True si la regla sale de la última línea de una captura cortada y no se le ve el contador: puede ser el principio de otra."""
    return c.corte is not None and c.corte[0] == r['ref'] and r['hitcnt'] is None and r['row_type'] != 'remark'


def _acl_entera(c, parte, nombre):
    """De una captura cortada, también están enteras las listas que declaran cuántas líneas tienen y las traen, y las que tienen
    otra detrás. Una última regla a medias no completa la cuenta."""
    if c.entera:
        return True
    meta = parte.acl_meta.get(nombre, {})
    ultima = parte.acl_rows[-1] if parte.acl_rows else None
    if ultima is not None and ultima['acl'] == nombre and _a_medias(c, ultima):
        return False
    if 'declared' in meta:
        return meta['effective'] >= meta['declared']
    return ultima is not None and ultima['acl'] != nombre


def _sumar_acl(tienen):
    """(reglas, capturas que las enseñan) de una lista de la que ninguna captura está entera: cada regla una vez, por línea."""
    filas, usadas, dudas = {}, [], []
    for c, _parte, suyas in tienen:
        nuevas = 0
        for r in suyas:
            k = (r['line'], id_ace(r))
            if k not in filas and _a_medias(c, r):
                dudas.append((c, r))
                continue
            nuevas += k not in filas
            otra = filas.setdefault(k, r)
            if otra is not r:
                if r['children'] and not otra['children']:
                    r, otra = otra, r
                    filas[k] = otra
                if r['hitcnt'] is not None:
                    otra['hitcnt'] = max(r['hitcnt'], otra['hitcnt'] or 0)
        if nuevas or not suyas:
            usadas.append(c)
    vistas = set(k[0] for k in filas)
    for c, r in dudas:
        if r['line'] not in vistas:
            filas[r['line'], id_ace(r)] = r
            usadas.append(c)
    return [filas[k] for k in sorted(filas, key=lambda k: k[0])], usadas


def _elegir_acl(run, dev, copias, hallazgos):
    """Lee de cada lista la captura entera que vale o, si no hay, la suma de las demás. Devuelve los nombres de las segundas."""
    partes = []
    for c in copias:
        parte = DeviceData()
        parte.objects = list(dev.objects)   # los nombres de object-group se distinguen con los objetos del equipo
        c.leer(parte)
        dev.flags |= parte.flags   # 'asa_signature': la sintaxis de la lista dice la plataforma, valga o no esta copia
        por_nombre = {}
        for r in parte.acl_rows:
            por_nombre.setdefault(r['acl'], []).append(r)
        for nombre in parte.acl_meta:
            por_nombre.setdefault(nombre, [])
        partes.append((c, parte, por_nombre))
    nombres = []
    for _c, _p, por_nombre in partes:
        nombres += [n for n in por_nombre if n not in nombres]
    usadas, cortadas = [], set()
    for nombre in nombres:
        tienen = [(c, parte, suyas[nombre]) for c, parte, suyas in partes if nombre in suyas]
        enteras = [x for x in tienen if x[0].sin_filtro and _acl_entera(x[0], x[1], nombre)]
        calla = [(c, parte, []) for c, parte, suyas in partes if nombre not in suyas and c.entera and c.sin_filtro and
                 c.cmd['ident'][1] in ((), (nombre,))]   # entera, y no la trae
        if enteras:
            cual = _mejor(run, dev, [x[0] for x in enteras + calla], [
                (len(suyas), 0, suyas, _con_lista(dev, parte, nombre, suyas)) for _c, parte, suyas in enteras + calla], hallazgos)
            vale, parte, filas = (enteras + calla)[cual]
            usadas.append(vale)
            if cual >= len(enteras):
                continue
            tiene = set(id_ace(r) for r in filas)
            for c, _p, suyas in tienen:
                if not any(c is x[0] for x in enteras) and any(id_ace(r) not in tiene and not _a_medias(c, r) for r in suyas):
                    vieja = _posterior(vale, c)
                    avisar_de_mas(run, dev, c.cmd, c.lugar(), vale.lugar(), MAS_NUEVA if vieja else SE_USA)
                    usadas += [] if vieja else [c]
            tienen = [(vale, parte, filas)]
        else:
            cortadas.add(nombre)
            tienen.sort(key=lambda x: (x[0].sin_filtro, len(x[2]), contadores(x[2]), en_orden(x[2]), _estado(x[0])), reverse=True)
            filas, suman = _sumar_acl(tienen)
            usadas += suman
            for c in suman if calla else ():
                avisar_de_mas(run, dev, c.cmd, c.lugar(), min(x[0].lugar() for x in calla), 'it is kept')
        dev.acl_rows.extend(filas)
        meta = dev.acl_meta.setdefault(nombre, {'applied': []})
        for _c, parte, _suyas in reversed(tienen):   # la que más trae, al final
            for k, v in parte.acl_meta.get(nombre, {}).items():
                if k != 'applied':
                    meta[k] = dict(meta.get(k, {}), **v) if isinstance(v, dict) else v
    for c in copias:
        _palabras, args, filtro = c.cmd['ident']
        if not any(c is u for u in usadas) and any(u.cmd['ident'] in ((_palabras, args, filtro), (_palabras, args, ''),
                                                                      (_palabras, (), '')) for u in usadas):
            c.cmd['superseded'] = True
            if c.cmd['status'] == 'no_end':
                _avisar_corte(run, c)
    return cortadas


def _con_lista(dev, parte, nombre, filas):
    """Un equipo que solo tiene esa lista, aplicada donde está."""
    solo = DeviceData()
    solo.objects = parte.objects
    solo.acl_rows = filas
    if filas:
        solo.acl_meta[nombre] = dict(parte.acl_meta.get(nombre, {}), applied=dev.acl_meta.get(nombre, {}).get('applied', []))
    return solo


def _intercalar(filas, otras, cubre=lambda r: False):
    """(las reglas de una lista en la configuración con las que solo trae otra captura, cuáles son esas). Cada una va detrás de la
    que la precede en la otra o, si es la primera, donde dice su número o delante de la que la sigue. A las demás les pasa el
    contador que sí se vio."""
    out, nuevas, lugar, lineas = list(filas), [], None, {}
    ids = dict((id_ace(r), r) for r in filas)
    for i, r in enumerate(otras):
        igual = ids.get(id_ace(r))
        vista = r.get('cfg_block') is None   # en show access-list, que sí numera las líneas como el equipo
        if igual is not None:
            igual['hitcnt'] = r['hitcnt'] if r['hitcnt'] is not None else igual['hitcnt']
            lugar = max(lugar or 0, next(n for n, x in enumerate(out) if x is igual) + 1)
            lineas[id(igual)] = r['line'] if vista else 0
        elif r['parent'] is None and not (vista and r['row_type'] == 'remark') and not cubre(r):
            if lugar is None:
                sigue = [ids[id_ace(x)] for x in otras[i + 1:] if id_ace(x) in ids][:1]
                lugar = next((n for n, x in enumerate(out) if (x['line'] >= r['line'] if vista else any(x is y for y in sigue))), len(out))
            grupo = [r] + [x for x in otras if x['parent'] is r]
            out[lugar:lugar] = grupo
            nuevas.append(r)
            lineas[id(r)] = r['line'] if vista else 0
            lugar += len(grupo)
    if nuevas:
        n = 0
        for r in out:
            if r['parent'] is None:
                n = max(n + 1, lineas.get(id(r), 0))
            r['line'], r['cfg_block'] = n, filas[0]['cfg_block']
    return out, nuevas


def _listas_en_config(dev, config, cortes):
    """({lista: sus reglas en la configuración}, las que no trae la configuración entera). Si vienen en varias capturas, la que vale
    o la que trae más, con las que solo enseña otra; la última línea de una cortada puede estar a medias."""
    bloques, listas, nuevas = {}, {}, []
    for r in dev.cfg.get('acl_config_rows') or ():
        bloques.setdefault(r['acl'], {}).setdefault(r['cfg_block'], []).append(r)
    for nombre, suyos in bloques.items():
        orden = sorted(suyos.values(), key=lambda x: (
            not (config and config.dentro(x[0]['ref'])), -len(x), en_orden(x), x[0]['cfg_block']))
        listas[nombre] = orden[0]
        for otras in orden[1:]:
            listas[nombre], extra = _intercalar(listas[nombre], otras, lambda r: r['ref'] in cortes and any(
                t.strip().startswith(cortes[r['ref']].corte[1]) for c in dev.config_blocks for ln, t in c['lines']
                if ref(c['file'], ln) != r['ref']))
            nuevas += extra if config and config.rango and not config.filtrada else []
    return listas, nuevas


def _desgloses(filas, de_lista, en_linea, sangradas, copias):
    """[(regla de la configuración, desglose que enseñó la lista, si se vio entero)], para consolidacion.desglosar_listas. Está entero
    si se pidió sin filtro y se ve otra regla detrás."""
    enteros = set()
    for c in copias:
        if c.block.parser_name in ACL and c.sin_filtro:
            suyas = [c.block.ref(ln) for ln, t in c.block.lines if t.startswith('access-list ')]
            enteros.update(suyas if c.entera else suyas[:-1])
    ids = dict((id_ace(r), r) for r in reversed(filas) if r['parent'] is None)
    hijas = collections.OrderedDict()
    for x in de_lista:
        madre = ids.get(id_ace(x['parent'])) if x['parent'] is not None else en_linea.get((x['line'], x['action'])) \
            if x['ref'] in sangradas else None   # un filtro deja el desglose sin su regla: la dice el número de línea
        if madre is not None and madre is not x['parent']:
            hijas.setdefault(id(madre), (madre, []))[1].append(x)
    return [(madre, suyas, any(x['parent'] is not None and x['parent']['ref'] in enteros for x in suyas))
            for madre, suyas in hijas.values()]


def _suplir_con_config(run, dev, config, copias, cortadas):
    """Una lista cortada, filtrada, vacía o con error, y un NAT cortado o filtrado, se completan con la configuración: sus reglas,
    los contadores que sí se vieron y las reglas que solo se vieron en la lista (las del NAT, en nat_cisco.reunir_nat). Con
    la configuración entera y sin filtro no le falta nada, salvo lo que se avisa."""
    cortes = dict((c.corte[0], c) for c in copias if c.corte)
    en_config, nuevas = _listas_en_config(dev, config, cortes)
    con_config = set(n for n, suyas in en_config.items() if any(r['row_type'] != 'remark' for r in suyas))
    con_reglas = set(r['acl'] for r in dev.acl_rows if r['row_type'] != 'remark')
    cambian = (set(r['acl'] for r in dev.acl_rows) - con_reglas | cortadas) & con_config
    sangradas = set(c.block.ref(ln) for c in copias if c.block.parser_name in ACL for ln, t in c.block.lines if t[:1].isspace())
    for nombre in sorted(cambian):
        suyas = en_config[nombre]
        en_linea = dict(((r['line'], r['action']), r) for r in reversed(suyas) if r['row_type'] != 'remark')
        de_lista = [r for r in dev.acl_rows if r['acl'] == nombre and not (r['ref'] in cortes and _a_medias(cortes[r['ref']], r))]
        # la regla que el equipo desglosa debajo de una con grupos no está escrita así en la configuración
        en_config[nombre], extra = _intercalar(suyas, [r for r in dev.acl_rows if r['acl'] == nombre], lambda r: (
            r['ref'] in cortes and _a_medias(cortes[r['ref']], r)) or r['ref'] in sangradas and (r['line'], r['action']) in en_linea)
        nuevas += extra
        dev.desgloses += _desgloses(en_config[nombre], de_lista, en_linea, sangradas, copias)
        for k in ('declared', 'effective'):
            dev.acl_meta.get(nombre, {}).pop(k, None)
    dev.acl_rows = [r for r in dev.acl_rows if r['acl'] not in cambian]
    if en_config:
        dev.cfg['acl_config_rows'] = [r for suyas in en_config.values() for r in suyas]
    for c in dev.commands:
        if any(_ref_inside(r['ref'], c['file'], c['line_start'], c['line_end']) for r in nuevas):
            avisar_de_mas(run, dev, c, ref(c['file'], c['line_start']), config.lugar() if config else 'the configuration', 'it is kept')
    if config is not None and config.rango == 2 and not config.filtrada and not config.guardada and con_config and \
            cortadas <= con_config:
        dev.flags.add('acl_in_config')
    if dev.cfg.get('nat_config'):   # la última regla de un show nat detail cortado puede estar a medias: la dice la configuración
        dev.nat = [n for n in dev.nat if n['section'] in ('pf', 'edgeos') or n['ref'] not in cortes]


def _limpiar_interfaces(run, dev):
    """Una dirección secundaria repetida, o igual a la principal, es la misma vista otra vez. Las referencias y las
    interfaces vuelven al orden de las capturas: la configuración se leyó al final, y la primera referencia es la que se cita."""
    archivos = dict((info.name, i) for i, info in enumerate(run.files))

    def lugar(r):
        nombre, _, linea = r.rpartition(':')
        linea = linea.split('-')[0]
        return archivos.get(nombre, len(archivos)), int(linea) if linea.isdigit() else 0

    for rec in dev.ifaces.values():
        rec['refs'].sort(key=lugar)
    for k in sorted(dev.ifaces, key=lambda k: lugar((dev.ifaces[k]['refs'] or [''])[0])):
        dev.ifaces[k] = dev.ifaces.pop(k)
    for rec in dev.ifaces.values():
        principal = '%s/%s' % (rec['ipv4'], rec['prefix_len'])
        rec['secondary'] = [x for i, x in enumerate(rec['secondary']) if x != principal and x not in rec['secondary'][:i]]
        rec['vip'] = [x for i, x in enumerate(rec['vip']) if x not in rec['vip'][:i]]


def elegir_copias(run, dev, hallazgos):
    """Con todos los archivos leídos: de cada comando pasa al equipo la captura que vale, o la suma de las incompletas.
    `hallazgos(dev, parte)`: los que da por sí sola una captura (verificaciones.motor.hallazgos_de). La configuración va primero:
    las listas se leen con sus objetos."""
    copias, dev.copias = dev.copias, []
    for c in copias:
        if c.corte and c.cmd['status'] == 'parsed':   # pedida con un filtro que solo excluye, y detenida con Ctrl-C
            c.cmd['status'] = 'truncated'
            _avisar_corte(run, c)
    _poner_horas(dev, copias)
    config = _elegir_config(run, dev, [c for c in copias if c.block.parser_name in CONFIG], hallazgos)
    _elegir_salida(run, dev, [c for c in copias if c.block.parser_name not in CONFIG + ACL], hallazgos)
    cortadas = _elegir_acl(run, dev, [c for c in copias if c.block.parser_name in ACL], hallazgos)
    _suplir_con_config(run, dev, config, copias, cortadas)
    dev.choose_opers()   # la configuración ya leída pudo apagar un puerto que otra sesión vio de otra forma
    _limpiar_interfaces(run, dev)
    dev.dedupe_lists()
    for c in copias:
        if c.fallas:   # aunque no sea la que vale: por eso pudo no elegirse
            c.cmd['status'] = 'parser_error'
            c.cmd.pop('superseded', None)
            segunda_lectura(run, dev.device_id, c.cmd['parser'], c.lugar(), c.fallas[0])
