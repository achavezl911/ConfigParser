# -*- coding: utf-8 -*-
"""Copias: qué captura vale cuando el mismo comando de un equipo aparece varias veces (docs/ARQUITECTURA.md §21.5)"""

import re

from .util import MONTHS, ref
from .comandos import exclusiones
from .fuentes import CONFIG, FAMILIAS, UNA_COPIA
from .modelo import CONFIG_VOLATILE_RE, DeviceData, _ref_inside
from .parsers.registro import identidad
from .parsers.edgeos import _edgeos_braces_to_set, _split_quoted

# =============================================================================
# De una configuración, y de cada salida de UNA_COPIA, vale una sola captura. El segmentador las lee aparte (abrir_copia) y
# el equipo no recibe nada de ellas. Con todos los archivos leídos, elegir_copias escoge y vuelve a leer la que vale sobre
# el equipo: de las demás no queda nada que evaluar, y el resultado no depende de en qué archivo venía cada una.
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
# Cambian entre dos capturas de lo mismo, o dicen dónde se vio
_CONTADORES = ('hitcnt', 'translate_hits', 'untranslate_hits', 'default_hits', 'rule hits')
_AJENOS = _CONTADORES + ('ref', 'default_action_ref', 'parent', 'children')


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
    """Una captura de un comando del que vale una sola."""

    def __init__(self, block, guardada=False, toda=True):
        self.block = block
        self.guardada = guardada        # show startup-config: lo que el equipo cargará, no lo que usa
        self.toda = toda                # False: una sección de la guardada
        self.cortada = block.truncated  # lo que vio el segmentador, antes de que el lector opine
        self.dev = DeviceData()         # lo que leyó la primera lectura; no pasa al equipo
        self.cmd = self.cb = self.sello = None
        self.cuerpo = []
        self.hechos = {}
        self.secretos = ([], [])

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
            self.cuerpo, self.sello = _cuerpo(self.cb)
        self.hechos = dict((k, self.dev.facts[k]) for k in _IDENTIDAD if self.dev.facts.get(k))
        self.dev = None
        return self

    def leer(self, dev):
        """Lee la salida otra vez, sobre `dev`. Si el lector falla, ya lo dijo la primera lectura."""
        b = self.block
        final, b.truncated = b.truncated, self.cortada
        try:
            b.parser(b, dev, _Callado(dev))
        except Exception:   # queda lo que alcanzó a leer, como con cualquier otro comando
            pass
        b.truncated = final
        return dev

    def valer(self, dev):
        """Esta es la configuración que se evalúa: sus datos y sus secretos pasan al equipo. Se lee después de lo demás, y dice
        'trunk' donde show interfaces trunk ya dijo con qué VLAN: vale lo segundo."""
        troncales = [(rec, rec['vlan']) for rec in dev.ifaces.values() if str(rec['vlan']).startswith('trunk (')]
        self.leer(dev)
        for rec, vlan in troncales:
            if rec['vlan'] == 'trunk':
                rec['vlan'] = vlan
        dev.creds += self.secretos[0]
        if self.secretos[1]:
            dev.cfg['snmp_redacted'] += self.secretos[1]

    def dentro(self, r):
        return _ref_inside(r, self.block.file, self.block.line_start, self.block.line_end)

    @property
    def entera(self):
        return self.cmd['status'] == 'parsed'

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
    """La copia en la que se lee este bloque, o None si sus datos van directo al equipo (se suman a los demás)."""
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
        if not any(t.lstrip().startswith('set ') for _, t in lines):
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
            cuerpo.append(_TAPADO_RE.sub('<*>', st))
    return cuerpo, sello


def _empieza_igual(corta, larga):
    """True si `corta` son las primeras líneas de `larga`; la última puede haber quedado a medias."""
    a, b = corta.cuerpo, larga.cuerpo
    return len(a) <= len(b) and a[:-1] == b[:len(a) - 1] and (not a or b[len(a) - 1].startswith(a[-1]))


def _con_all(c):
    return 'all' in [a.lower() for a in c.cmd['ident'][1]]


def _mejor_config(copias):
    """(la que vale, {id de las demás: por qué no}). Criterios, en orden: cerrada o entera; la que contiene a la otra; la
    del último cambio más reciente; sin filtro; la última que se leyó. Entre dos cortadas, la más larga."""
    porque = {}
    quedan = list(copias)

    def quedarse(gana, motivo):
        for c in quedan:
            if not gana(c):
                porque[id(c)] = motivo
        quedan[:] = [c for c in quedan if gana(c)]

    alto = max(c.rango for c in quedan)
    quedarse(lambda c: c.rango == alto, '')   # las cortadas ya tienen su aviso
    if alto == 0:
        largo = max((len(c.cuerpo), c.cuerpo) for c in quedan)
        quedarse(lambda c: (len(c.cuerpo), c.cuerpo) == largo, '')
    quedarse(lambda c: not any(o.cuerpo != c.cuerpo and not o.filtrada and not c.filtrada and _empieza_igual(c, o)
                               for o in list(quedan)), 'the other one only has its first lines')
    if any(_con_all(c) for c in quedan):   # 'all' escribe además los valores por omisión: no la contradice
        quedarse(lambda c: _con_all(c) or not any(_con_all(o) and set(c.cuerpo) <= set(o.cuerpo) for o in list(quedan)), '')
    sellos = [c.sello for c in quedan if c.sello]
    if sellos:
        ultimo = max(sellos)
        quedarse(lambda c: not c.sello or c.sello == ultimo, 'Last configuration change')
    if any(not c.filtrada for c in quedan):
        quedarse(lambda c: not c.filtrada, ('same Last configuration change: ' if all(c.sello for c in quedan) else '') +
                 'the full unfiltered one wins over the filtered one')
    # Entre iguales, la que trae más secretos a la vista (show tech-support los escribe como '<removed>') y la primera
    vale = max((c for c in quedan if c.cuerpo == quedan[-1].cuerpo), key=lambda c: len(c.secretos[0]) + len(c.secretos[1]))
    for c in quedan:
        if c is not vale:
            porque[id(c)] = 'file order (no comparable Last configuration change)'
    return vale, porque


def _elegir_config(run, dev, copias):
    """Lee sobre el equipo la configuración que vale y aparta las demás en superseded_config_blocks. La guardada (show
    startup-config) cuenta solo si no hay otra."""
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
    valen, porque = list(secciones), {}
    if candidatas:
        vale, porque = _mejor_config(candidatas)
        valen.append(vale)
    for c in valen:
        c.valer(dev)
    vale = valen[-1] if candidatas else None
    for c in copias:
        if any(c is x for x in valen):
            continue
        igual = vale is not None and c.cuerpo == vale.cuerpo
        if c.guardada or not (vale and vale.guardada):
            c.cmd['superseded'] = True
        if c.cb is not None:
            por_que = {'why': 'the running configuration is used'} if c.guardada and vale and not vale.guardada else \
                {} if porque.get(id(c)) else {'why': 'another capture of it is used'}
            dev.superseded_config_blocks.append(dict(c.cb, duplicate=True) if igual else dict(c.cb, **por_que))
        for k, v in c.hechos.items():
            dev.facts.setdefault(k, v)
        if c.guardada and not (vale and vale.guardada):
            run.log('Device %s: %s (%s) is not evaluated: the running configuration is used'
                    % (dev.device_id, c.block.base_cmd()[:60], c.lugar()))
        elif porque.get(id(c)) and not igual:
            aqui, alla = vale.block.file, c.block.file
            run.avisar_reemplazo(dev.device_id, {
                'used': aqui if aqui != alla else vale.lugar(), 'superseded': alla, 'basis': porque[id(c)],
                'kind': 'filtrada' if c.filtrada else 'completa'})
        elif c.cmd['status'] == 'no_end' and not igual:
            _avisar_corte(run, c)
    return vale


def _avisar_corte(run, c):
    """Una copia que acaba sin prompt y no trae lo mismo que la que vale está cortada: se dice, como con cualquier corte."""
    run.warn('Truncated block: %s (%s)' % (c.block.ref(), c.block.base_cmd()[:60]))


# =============================================================================
# SALIDAS DE LAS QUE VALE UNA COPIA (fuentes.UNA_COPIA)
# =============================================================================

def _limpio(x):
    """Los datos sin contadores ni referencias, para saber si dos capturas dicen lo mismo."""
    if isinstance(x, dict):
        return tuple(sorted((k, _limpio(v)) for k, v in x.items() if k not in _AJENOS))
    if isinstance(x, (list, tuple)):
        return tuple(_limpio(v) for v in x)
    return str(x)


def _suma(x):
    """La suma de sus contadores."""
    if isinstance(x, dict):
        return sum(_numero(v) if k in _CONTADORES else _suma(v) for k, v in x.items() if k != 'parent')
    return sum(_suma(v) for v in x) if isinstance(x, (list, tuple)) else 0


def _numero(v):
    v = v[0] if isinstance(v, list) and v else v
    return int(v) if str(v).isdigit() else 0


def _datos(dev):
    """Todo lo que una de estas salidas deja en el equipo, menos las listas de acceso, que van por nombre."""
    return [dev.nat, dev.pf_rules, dev.acc or {}, dev.facts.get('failover') or {}]


def _mejor(run, dev, copias, medidas):
    """(posición de la copia que vale, datos de cada una sin contadores), según [(entera, registros, líneas, datos)]: entera,
    con más registros, con más líneas, con los contadores más altos y, si todo es igual, por contenido. Avisa si dos
    enteras no dicen lo mismo."""
    limpios = [_limpio(m[3]) for m in medidas]
    alto = max(m[:3] for m in medidas)
    gana = max((i for i, m in enumerate(medidas) if m[:3] == alto),
               key=lambda i: (_suma(medidas[i][3]), limpios[i], str(medidas[i][3])))
    vale = copias[gana]
    enteras = [i for i, m in enumerate(medidas) if m[0]]
    if len(set(limpios[i] for i in enteras)) > 1:
        run.avisar_copias('Device %s: %d complete captures of "%s" differ (%s); the one at %s is used' % (
            dev.device_id, len(enteras), vale.block.base_cmd()[:60], ', '.join(sorted(copias[i].lugar() for i in enteras)),
            vale.lugar()))
    return gana, limpios


def _elegir_salida(run, dev, copias):
    """Failover, NAT, reglas de pfSense y política del FTD: una captura por comando. Una filtrada cede ante la entera."""
    grupos = {}
    for c in copias:
        grupos.setdefault((c.cmd['parser'],) + c.cmd['ident'][:2], []).append(c)
    for grupo in grupos.values():
        sin_filtro = [c for c in grupo if not c.cmd['ident'][2]]
        if any(c.entera for c in sin_filtro):
            for c in grupo:
                if c.cmd['ident'][2]:
                    c.cmd['superseded'] = True
            grupo = sin_filtro
        por_filtro = {}
        for c in grupo:
            por_filtro.setdefault(c.cmd['ident'][2], []).append(c)
        for iguales in por_filtro.values():
            vale = iguales[0]
            if len(iguales) > 1:
                partes = [c.leer(DeviceData()) for c in iguales]
                medidas = [(c.entera, int(c.cmd['records'] or 0), c.block.nonblank, _datos(p)) for c, p in zip(iguales, partes)]
                gana, limpios = _mejor(run, dev, iguales, medidas)
                vale = iguales[gana]
                for i, c in enumerate(iguales):
                    if c is not vale:
                        c.cmd['superseded'] = True
                        if c.cmd['status'] == 'no_end' and limpios[i] != limpios[gana]:
                            _avisar_corte(run, c)
            vale.leer(dev)


# =============================================================================
# LISTAS DE ACCESO: una copia por nombre, entre 'show access-list' y 'show access-list NOMBRE'
# =============================================================================

def _elegir_acl(run, dev, copias):
    """Lee de cada lista la captura que vale. Devuelve los nombres de las que no tienen ninguna entera."""
    partes = []
    for c in copias:
        parte = DeviceData()
        parte.objects = list(dev.objects)   # los nombres de object-group se distinguen con los objetos del equipo
        c.leer(parte)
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
        tienen = [x for x in partes if nombre in x[2]]
        medidas = [(not c.cmd['ident'][2] and _acl_entera(c, parte, nombre), len(por_nombre[nombre]), 0, por_nombre[nombre])
                   for c, parte, por_nombre in tienen]
        i = _mejor(run, dev, [x[0] for x in tienen], medidas)[0]
        vale, parte, por_nombre = tienen[i]
        filas = list(por_nombre[nombre])
        usadas.append(vale)
        if not medidas[i][0]:
            cortadas.add(nombre)
            lineas = set(r['line'] for r in filas)
            for c, _p, suyas in tienen:   # ninguna está entera: se suma lo que solo enseña otro filtro
                nuevas = [r for r in suyas[nombre] if r['line'] not in lineas] if c.cmd['ident'] != vale.cmd['ident'] else []
                lineas.update(r['line'] for r in nuevas)
                filas += nuevas
                usadas += [c] if nuevas else []
            filas.sort(key=lambda r: r['line'])
        dev.acl_rows.extend(filas)
        dev.acl_meta.setdefault(nombre, {'applied': []}).update(
            (k, v) for k, v in parte.acl_meta.get(nombre, {}).items() if k != 'applied')
    for c in copias:
        _palabras, args, filtro = c.cmd['ident']
        if not any(c is u for u in usadas) and any(u.cmd['ident'] in ((_palabras, args, filtro), (_palabras, args, ''),
                                                                      (_palabras, (), '')) for u in usadas):
            c.cmd['superseded'] = True
            if c.cmd['status'] == 'no_end':
                _avisar_corte(run, c)
    return cortadas


def _acl_entera(c, parte, nombre):
    """De una captura cortada, también están enteras las listas que declaran cuántas líneas tienen y las traen, y las que
    tienen otra detrás."""
    meta = parte.acl_meta.get(nombre, {})
    if c.entera or 'declared' in meta:
        return c.entera or meta['effective'] >= meta['declared']
    return bool(parte.acl_rows) and parte.acl_rows[-1]['acl'] != nombre


def _ace(r):
    """La regla como se escribe, para reconocerla en la lista y en la configuración."""
    return tuple(r[k] for k in ('acl', 'row_type', 'action', 'protocol', 'src', 'src_port', 'dst', 'dst_port', 'inactive'))


def _suplir_con_config(dev, config, cortadas):
    """Con la configuración que vale entera y sin filtro, una lista cortada, filtrada, vacía o con error sale de ella; y de un
    NAT cortado o filtrado, las reglas. Se conservan los contadores que sí se vieron (los del NAT, en
    consolidacion.contadores_nat)."""
    filas = dev.cfg.get('acl_config_rows') or []
    en_config = set(r['acl'] for r in filas if r['row_type'] != 'remark')
    con_reglas = set(r['acl'] for r in dev.acl_rows if r['row_type'] != 'remark')
    cambian = set(r['acl'] for r in dev.acl_rows) - con_reglas
    segura = config is not None and config.rango == 2 and not config.filtrada and not config.guardada
    if segura:
        cambian |= cortadas
        if en_config and cortadas <= en_config:
            dev.flags.add('acl_in_config')
    cambian &= en_config
    if cambian:
        vistas = dict((_ace(r), r['hitcnt']) for r in dev.acl_rows if r['acl'] in cambian and r['parent'] is None)
        for r in filas:
            r['hitcnt'] = vistas.get(_ace(r), r['hitcnt'])   # el contador que sí se vio
        dev.acl_rows = [r for r in dev.acl_rows if r['acl'] not in cambian]
        for nombre in cambian:
            for k in ('declared', 'effective'):
                dev.acl_meta[nombre].pop(k, None)
    # Si la misma lista viene en varias configuraciones: la que vale, la que trae más y, si no, por contenido
    bloques = {}
    for r in filas:
        bloques.setdefault((r['acl'], r['cfg_block']), []).append(r)
    if len(bloques) > len(set(a for a, _b in bloques)):
        filas.sort(key=lambda r: (not (config and config.dentro(r['ref'])), -len(bloques[r['acl'], r['cfg_block']]),
                                  str(_limpio(bloques[r['acl'], r['cfg_block']])), r['cfg_block']))
    entero = any(c['parser'] == 'parse_asa_nat_detail' and c['status'] == 'parsed' and not c['ident'][2] for c in dev.commands)
    vistas = [n for n in dev.nat if n['section'] not in ('pf', 'edgeos')]
    if vistas and not entero and (segura and dev.cfg.get('nat_config') or len(dev.cfg.get('nat_config') or ()) >= len(vistas)):
        dev.nat = [n for n in dev.nat if n['section'] in ('pf', 'edgeos')]
        dev.nat_vistas = vistas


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


def elegir_copias(run, dev):
    """Con todos los archivos leídos: la captura que vale de cada comando pasa al equipo; de las demás no queda nada que
    evaluar. La configuración va primero: las listas se leen con sus objetos."""
    copias, dev.copias = dev.copias, []
    config = _elegir_config(run, dev, [c for c in copias if c.block.parser_name in CONFIG])
    _elegir_salida(run, dev, [c for c in copias if c.block.parser_name not in CONFIG + ACL])
    cortadas = _elegir_acl(run, dev, [c for c in copias if c.block.parser_name in ACL])
    _suplir_con_config(dev, config, cortadas)
    _limpiar_interfaces(run, dev)
    dev.dedupe_lists()
