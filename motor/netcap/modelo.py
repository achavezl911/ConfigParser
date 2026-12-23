# -*- coding: utf-8 -*-
"""Estructuras por equipo: DeviceData, Record, Block y auxiliares"""

import collections
import hashlib
import re
import sys

from .constantes import IFACE_ABBREVIATIONS, PLATFORM_PRIORITY
from .util import MONTHS, ref
from .comandos import patron_exclusion


# =============================================================================
# MODELO DE DATOS POR EQUIPO
# =============================================================================

def _build_abbrev_map():
    m = {}
    for prefix, canon in IFACE_ABBREVIATIONS:
        m.setdefault(prefix, canon)
    return m


IFACE_ABBREV_MAP = _build_abbrev_map()


def expand_iface(name):
    """Expande abreviaturas Cisco: Gi1/0/1 -> GigabitEthernet1/0/1, Vl30 -> Vlan30."""
    m = re.match(r'^([A-Za-z][A-Za-z-]*?)(\d.*)$', name or '')
    if not m:
        return name
    prefix, rest = m.group(1), m.group(2)
    canon = IFACE_ABBREV_MAP.get(prefix.lower())
    if canon is None:
        for full in set(IFACE_ABBREV_MAP.values()):
            if full.lower() == prefix.lower():
                canon = full
                break
    return (canon + rest) if canon else name


def iface_key(name):
    """Llave de interfaz para unir fuentes con abreviaturas distintas."""
    return expand_iface(name).lower()


class DeviceData(object):
    """Todo lo extraído de un equipo, consolidado entre bloques, sesiones y archivos."""

    LIST_ATTRS = ('units', 'inventory', 'commands', 'routes', 'neighbors', 'acl_rows', 'nat', 'objects',
                  'pf_rules', 'redactions', 'creds', 'config_blocks', 'raw_blocks', 'notes', 'hostnames',
                  # fase 2
                  'vlans', 'port_channels', 'arp', 'macs', 'span', 'vpn', 'ntp_assoc', 'lsdb_router',
                  'lsdb_external',
                  # v1.2.0
                  'failover_events', 'route_summary', 'nat_stats', 'route_lookups', 'transceivers',
                  'interface_errors', 'stp', 'ospf_interfaces', 'ospf_border_routers', 'lsdb_network',
                  'lsdb_summary', 'bgp_rib', 'bgp_advertised', 'pf_state_stats',
                  'vrf_shown',   # 1.8.0 (R-06): VRF de una interfaz según un comando show
                  # v1.2.5: configuraciones que solo se escriben en configs_sanitized (no alimentan verificaciones)
                  'export_config_blocks')

    def __init__(self):
        self.device_id = ''
        self.platform_hits = set()
        self.prompt_families = set()
        self.facts = {}
        self.ifaces = collections.OrderedDict()
        self.vrfs = collections.OrderedDict()
        self.acl_meta = collections.OrderedDict()
        self.acl_hidden = set()   # 1.8.0 (R-08): ACL de las que solo se usan los remark y otra fuente trae sus reglas
        self.acc = None
        self.cfg = collections.defaultdict(list)
        self.flags = set()
        self.source_files = set()
        self.undated = False   # 1.8.0 (R-08): captura de la política con una hora que puede ser de otra
        for a in self.LIST_ATTRS:
            setattr(self, a, [])
        self.superseded_config_blocks = []   # configuraciones completas reemplazadas por una más reciente
        self.config_conflicts = []           # [{usada, reemplazada, criterio}]

    # --- hechos simples ---
    def set_fact(self, key, value, override=False):
        """Guarda un dato si aún no existe (o si override)."""
        if value is None or value == '':
            return
        if override or key not in self.facts:
            self.facts[key] = value

    # --- interfaces ---
    def iface(self, name):
        """Devuelve (creando si hace falta) la interfaz con ese nombre."""
        k = iface_key(name)
        rec = self.ifaces.get(k)
        if rec is None:
            rec = {'interface': name, 'nameif': '', 'vrf': '', 'ipv4': '', 'prefix_len': '', 'standby_ip': '',
                   'secondary': [], 'vip': [], 'admin': '', 'oper': '', 'vlan': '', 'security_level': '',
                   'management_only': None, 'description': '', 'refs': []}
            self.ifaces[k] = rec
        elif len(expand_iface(name)) > len(rec['interface']) and expand_iface(name) == name:
            rec['interface'] = name
        return rec

    def iface_by_nameif(self, nameif):
        """Busca una interfaz por su nameif/zona (sin distinguir mayúsculas)."""
        n = (nameif or '').lower()
        for rec in self.ifaces.values():
            if rec['nameif'] and rec['nameif'].lower() == n:
                return rec
        return None

    # --- alcance de la configuración (D26) ---
    def config_scope(self):
        """'completa', 'filtrada' (solo exclusión), 'parcial' o '' (sin configuración), según config_blocks."""
        if not self.config_blocks:
            return ''
        if any(cb.get('complete') for cb in self.config_blocks):
            return 'completa'
        if any(cb.get('exclude') is not None for cb in self.config_blocks):
            return 'filtrada'
        return 'parcial'

    def config_exclusions(self):
        """Patrones de exclusión de las configuraciones filtradas (vacío si el alcance no es 'filtrada')."""
        if self.config_scope() != 'filtrada':
            return []
        out = []
        for cb in self.config_blocks:
            for p in cb.get('exclude') or []:
                if p not in out:
                    out.append(p)
        return out

    def config_hides(self, *lineas):
        """True si el alcance es 'filtrada' y algún patrón de exclusión casa con alguna de las líneas de ejemplo."""
        pats = [patron_exclusion(p) for p in self.config_exclusions()]
        return any(p is not None and p.search(ln) for p in pats for ln in lineas)

    def latest_full_config(self):
        """Última configuración completa o filtrada del equipo: bloque, marca 'Last configuration change', huella
        y si es filtrada."""
        blocks = [cb for cb in self.config_blocks if cb.get('complete') or cb.get('exclude') is not None]
        if not blocks:
            return None
        cb = blocks[-1]
        stamp = None
        body = []
        for _ln, t in cb['lines']:
            st = t.strip()
            m = LAST_CONFIG_CHANGE_RE.match(st)
            if m and stamp is None:
                stamp = (int(m.group(6)), MONTHS.get(m.group(4).lower()[:3], 0), int(m.group(5)), int(m.group(1)),
                         int(m.group(2)), int(m.group(3)))
            if st and not CONFIG_VOLATILE_RE.match(st):
                body.append(st)
        return {'block': cb, 'stamp': stamp, 'sig': hashlib.sha256('\n'.join(body).encode('utf-8', 'replace')).hexdigest(),
                'filtered': not cb.get('complete')}

    def drop_config(self, cb):
        """Quita lo que salió de una configuración reemplazada por otra más reciente del mismo equipo. El bloque
        queda en superseded_config_blocks (sigue en configs_sanitized, marcado como reemplazado)."""
        f, a, b = cb['file'], cb['start'], cb['end']
        self.config_blocks = [x for x in self.config_blocks if x is not cb]
        self.superseded_config_blocks.append(cb)
        for k in list(self.cfg):
            v = self.cfg[k]
            if isinstance(v, list):
                self.cfg[k] = [e for e in v if not (isinstance(e, dict) and _ref_inside(e.get('ref', ''), f, a, b))]
        for attr in DEDUP_LIST_ATTRS:
            setattr(self, attr, [r for r in getattr(self, attr) if not _ref_inside(_row_ref(r), f, a, b)])
        for key, rec in list(self.ifaces.items()):
            kept = [x for x in rec['refs'] if not _ref_inside(x, f, a, b)]
            if rec['refs'] and not kept:
                del self.ifaces[key]   # la interfaz solo existía en la configuración reemplazada
                continue
            if len(kept) != len(rec['refs']):
                # También salió de la configuración reemplazada: sus campos de configuración (descripción, IP,
                # shutdown, VLAN...) no deben sobrevivir; los vuelve a llenar la configuración vigente.
                for fld in list(rec):
                    if fld in ('interface', 'refs', 'oper', 'oper_detail', 'status_ref', 'management_only',
                               'port_status', 'duplex', 'speed', 'media_type', 'ip_method'):
                        continue
                    v = rec[fld]
                    rec[fld] = [] if isinstance(v, list) else ('' if isinstance(v, str) else None)
            rec['refs'] = kept
        for k in [k for k, v in self.acl_meta.items() if _ref_inside(v.get('ref', ''), f, a, b)]:
            del self.acl_meta[k]
        if not any(x.get('complete') for x in self.config_blocks):
            self.flags.discard('config_complete')

    def merge(self, other):
        """Une los datos de otra sesión del mismo equipo. Si las dos traen una configuración completa o filtrada
        distinta, se evalúa la más reciente ('Last configuration change'; con la misma marca, la completa gana a la
        filtrada; sin esa marca, la del archivo procesado después) y la otra queda solo en configs_sanitized,
        marcada como reemplazada."""
        mine, theirs = self.latest_full_config(), other.latest_full_config()
        other_newer = False
        if mine and theirs and mine['sig'] != theirs['sig']:
            if mine['stamp'] and theirs['stamp'] and theirs['stamp'] != mine['stamp']:
                other_newer = theirs['stamp'] > mine['stamp']
                basis = 'Last configuration change'
            elif mine['stamp'] and theirs['stamp'] and mine['filtered'] != theirs['filtered']:
                other_newer = mine['filtered']
                basis = 'same Last configuration change: the full unfiltered one wins over the filtered one'
            else:
                other_newer = True
                basis = 'file order (no comparable Last configuration change)'
            old, new = (mine, theirs) if other_newer else (theirs, mine)
            (self if other_newer else other).drop_config(old['block'])
            self.config_conflicts.append({'used': new['block']['file'], 'superseded': old['block']['file'],
                                          'basis': basis, 'kind': 'filtrada' if old['filtered'] else 'completa'})
            if other_newer and other.facts.get('last_config_change'):
                self.facts['last_config_change'] = other.facts['last_config_change']
        elif mine and theirs:
            # Misma configuración en dos capturas: se evalúa una sola vez; la copia queda en configs_sanitized
            other.drop_config(theirs['block'])
            other.superseded_config_blocks[-1] = dict(theirs['block'], duplicate=True)
        self.superseded_config_blocks.extend(other.superseded_config_blocks)
        self.config_conflicts.extend(other.config_conflicts)
        self.platform_hits |= other.platform_hits
        self.prompt_families |= other.prompt_families
        for k, v in other.facts.items():
            self.facts.setdefault(k, v)
        for k, rec in other.ifaces.items():
            mine = self.ifaces.get(k)
            if mine is None:
                self.ifaces[k] = rec
                continue
            for field, val in rec.items():
                if field in ('secondary', 'vip', 'refs'):
                    for x in val:
                        if x not in mine[field]:
                            mine[field].append(x)
                elif field == 'management_only':
                    if mine[field] is None:
                        mine[field] = val
                elif val and (other_newer or not mine.get(field)):
                    mine[field] = val
        for k, v in other.vrfs.items():
            self.vrfs.setdefault(k, v)
        for k, v in other.acl_meta.items():
            if k in self.acl_meta:
                self.acl_meta[k].setdefault('applied', [])
                for a in v.get('applied', []):
                    if a not in self.acl_meta[k]['applied']:
                        self.acl_meta[k]['applied'].append(a)
                for kk, vv in v.items():
                    self.acl_meta[k].setdefault(kk, vv)
            else:
                self.acl_meta[k] = v
        if self.acc is None:
            self.acc = other.acc
        for k, v in other.cfg.items():
            self.cfg[k].extend(v)
            if isinstance(self.cfg[k], list) and all(isinstance(e, dict) for e in self.cfg[k]):
                self.cfg[k] = dedupe_rows(self.cfg[k])
        self.flags |= other.flags
        self.source_files |= other.source_files
        for a in self.LIST_ATTRS:
            getattr(self, a).extend(getattr(other, a))
        self.dedupe_lists()

    def dedupe_lists(self):
        """Quita los registros repetidos (el mismo comando dos veces, 'show ip route' + 'show ip route static')."""
        for k in list(self.cfg):
            if isinstance(self.cfg[k], list) and self.cfg[k] and all(isinstance(e, dict) for e in self.cfg[k]):
                self.cfg[k] = dedupe_rows(self.cfg[k])
        for a in DEDUP_LIST_ATTRS:
            setattr(self, a, dedupe_rows(getattr(self, a), DEDUP_IGNORE.get(a, ())))


def policy_capture(dev):
    """1.8.0 (R-08): lo que una captura dice de las reglas (ACL, objetos, access-control-config, pf e interfaces), antes de
    unirla con las demás del mismo equipo. merge() no conserva de qué captura salió cada regla."""
    cap = DeviceData()
    cap.device_id = dev.device_id
    cap.acc = dev.acc
    cap.undated = dev.undated
    for attr in ('acl_rows', 'objects', 'pf_rules', 'config_blocks', 'commands'):
        setattr(cap, attr, list(getattr(dev, attr)))
    for key in ('acl_config_rows', 'config_modified'):
        cap.cfg[key] = list(dev.cfg.get(key, []))
    for name, meta in dev.acl_meta.items():
        cap.acl_meta[name] = dict((k, v.copy() if isinstance(v, (dict, list)) else v) for k, v in meta.items())
    for key, rec in dev.ifaces.items():
        cap.ifaces[key] = dict(rec)
    return cap


def es_config_asa(lines):
    """True si una configuración de Cisco es de un ASA o FTD; si no, es de IOS."""
    return any(t.startswith(('ASA Version', 'NGFW Version', ': Saved', ': Written by', ': Serial Number', ': Hardware:',
                             ' nameif ')) for _ln, t in lines)


ALL_ACLS_RE = re.compile(r'^sh\S*\s+access-l\S*$', re.I)   # show access-list, sin nombre ni filtro
POLICY_PARSERS = ('parse_cisco_running_config', 'parse_asa_access_list', 'parse_cisco_show_version',
                  'parse_ftd_acc', 'parse_pf_rules', 'parse_pf_config_xml')
_ACE_FIELDS = ('line', 'action', 'protocol', 'src_if', 'src', 'src_port', 'dst_if', 'dst', 'dst_port')


class _QuietContext(object):
    """Contexto para leer otra vez un bloque: no cambia la sesión."""

    def platform(self, name):
        pass

    def set_hostname(self, name, source):
        pass

    set_hostname_if_unknown = set_hostname


class PolicySession(object):
    """1.8.0 (R-08): las capturas de la política que trae una sesión. Un archivo puede tener varias (la configuración del
    lunes y la del miércoles): cuando un bloque contradice lo que ya se leyó, empieza otra. DeviceData las mezcla."""

    def __init__(self, dev):
        self.dev = self.whole = dev   # dev: donde queda la captura en curso; whole: el equipo de la sesión
        self.facts, self.complete, self.parts = {}, set(), []
        self.hour_last = False   # lo último que se leyó de la política es la hora de un show version

    def before(self, block):
        """Lo que hay antes de leer un bloque que habla de la política."""
        if block.parser_name not in POLICY_PARSERS:
            return None
        dev = self.whole
        return [len(x) for x in self._lists(dev)], policy_capture(self.dev) if self.facts or self.complete else None

    def after(self, block, mark):
        if mark is not None:
            facts, complete = self._facts(block, mark[0])
            if any(self.facts.get(k, x) != x or k not in self.facts and k[0] in self.complete for k, x in facts.items()) or \
                    any(k not in facts and k[0] in complete for k in self.facts):
                # la hora de un show version que está entre dos capturas puede ser de cualquiera de las dos
                self._cut(mark[1], self.hour_last and ('modified', '') not in facts)
                self.facts, self.complete = {}, set()
            self.hour_last = ('modified', '') in facts
            self.facts.update(facts)
            self.complete |= complete
        if self.dev is not self.whole:
            block.parser(block, self.dev, _QuietContext())

    def command(self, entry):
        if self.dev is not self.whole:
            self.dev.commands.append(entry)

    def captures(self):
        return self.parts + [policy_capture(self.dev)]

    def _cut(self, cap, doubt):
        cap.undated = cap.undated or doubt
        self.parts.append(cap)
        self.dev = DeviceData()
        self.dev.undated = doubt

    @staticmethod
    def _lists(dev):
        return (dev.acl_rows, dev.cfg['acl_config_rows'], dev.objects, dev.pf_rules, dev.config_blocks,
                dev.cfg['config_modified'])

    def _facts(self, block, sizes):
        """({qué: lo que dice el bloque}, clases de las que el bloque dice todo: lo que no trae, no existe)."""
        shown, config, objects, pf, blocks, modified = [x[n:] for x, n in zip(self._lists(self.whole), sizes)]
        facts, complete = {}, set()
        for kind, rows in (('shown', shown), ('config', config)):
            for r in rows:
                if r['row_type'] == 'remark':
                    continue
                ace = [r[k] for k in _ACE_FIELDS]
                facts.setdefault((kind, r['acl']), []).append(ace + [r['inactive'], r.get('time_range')])
                if r['parent'] is None:   # se compara con la otra fuente: la configuración no despliega los grupos
                    facts.setdefault(('acl', r['acl']), []).append(ace)
        if facts and ALL_ACLS_RE.match(block.cmd.strip()):   # con solo remark está cortado: no dice qué ACL hay
            complete.update(('shown', 'acl'))
        for o in objects:
            facts.setdefault(('object', o['kind'], o['name']), []).append([o.get('proto', ''), o['members']])
        if pf:
            facts['pf', block.parser_name] = [sorted((k, r[k]) for k in r if k != 'ref') for r in pf]
        if block.parser_name == 'parse_ftd_acc':
            facts['acc', ''] = [[r['name'], r['section'], list(r['fields'].items())] for r in self.whole.acc['rules']]
        if modified:
            facts['modified', ''] = [e['value'] for e in modified]
        for cb in blocks if es_config_asa(block.lines) else ():
            iface = None
            for _ln, t in cb['lines']:
                if not t[:1].isspace():
                    iface = t.strip() if t.startswith('interface ') else None
                    if t.startswith('access-group '):
                        facts.setdefault(('applied', ''), []).append(t.split())
                elif iface and t.split()[:1] in (['nameif'], ['ip'], ['management-only']):
                    facts.setdefault(('iface', iface), []).append(t.split())
            if cb['complete'] or cb['exclude'] is not None:
                complete.update(('config', 'acl', 'object', 'applied', 'iface'))
        return facts, complete


class Record(object):
    """Registro compacto (con __slots__) que se usa como un dict: r['campo'], r.get(), r.update()."""
    __slots__ = ()
    INTERN = ()

    def __init__(self, **kw):
        for k in self.__slots__:
            v = kw.get(k, '')
            if k in self.INTERN and isinstance(v, str):
                v = sys.intern(v)
            setattr(self, k, v)

    def __getitem__(self, k):
        try:
            return getattr(self, k)
        except AttributeError:
            raise KeyError(k)

    def __setitem__(self, k, v):
        setattr(self, k, v)

    def __contains__(self, k):
        return k in self.__slots__

    def get(self, k, default=None):
        if k == 'source_ref' and 'ref' in self.__slots__:
            return self.ref
        return getattr(self, k, default)

    def update(self, d):
        for k, v in d.items():
            setattr(self, k, v)

    def copy(self):
        return type(self)(**dict((k, getattr(self, k)) for k in self.__slots__))


# Líneas que cambian entre dos capturas de la misma configuración sin que cambie la configuración
CONFIG_VOLATILE_RE = re.compile(r'^(?:!\s*Last configuration change|!\s*NVRAM config last updated|'
                                r'!\s*No configuration change since|Current configuration\s*:|Building configuration|'
                                r'ntp clock-period\b|: Written by|: Saved\b)')
LAST_CONFIG_CHANGE_RE = re.compile(r'^!\s*Last configuration change at (\d{1,2}):(\d\d):(\d\d)(?:\.\d+)?\s+\S+\s+'
                                   r'\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d{4})')
# Listas del equipo que vienen de la evidencia y pueden repetirse si el equipo aparece en varias capturas
DEDUP_LIST_ATTRS = ('units', 'inventory', 'routes', 'neighbors', 'acl_rows', 'nat', 'objects', 'pf_rules', 'creds',
                    'vlans', 'port_channels', 'arp', 'macs', 'span', 'vpn', 'ntp_assoc', 'lsdb_router',
                    'lsdb_external', 'failover_events', 'route_summary', 'nat_stats', 'route_lookups', 'transceivers',
                    'interface_errors', 'stp', 'ospf_interfaces', 'ospf_border_routers', 'lsdb_network',
                    'lsdb_summary', 'bgp_rib', 'bgp_advertised', 'pf_state_stats', 'vrf_shown')
_REF_KEYS = ('ref', 'refs', 'source_ref')
# 1.5.0 (D29): campos que cambian entre dos capturas del mismo registro y no lo hacen distinto (la edad del LSA)
DEDUP_IGNORE = {'lsdb_router': ('age',)}


def _row_key(r, ignore=()):
    """Contenido de un registro sin sus referencias de evidencia (para detectar repetidos)."""
    slots = getattr(type(r), '__slots__', None)
    if slots:
        return tuple((k, str(getattr(r, k, ''))) for k in slots if k not in _REF_KEYS and k not in ignore)
    if isinstance(r, dict):
        return tuple(sorted((k, repr(v)) for k, v in r.items() if k not in _REF_KEYS and k not in ignore))
    return ('#', repr(r))


def _row_ref(r):
    try:
        return r['ref'] if not isinstance(r, str) else ''
    except (KeyError, TypeError, IndexError):
        return ''


def _ref_inside(refstr, fname, start, end):
    """True si alguna referencia 'archivo:línea[-fin]' cae dentro del bloque [start, end] de fname."""
    for part in str(refstr or '').split(';'):
        f, sep, ln = part.rpartition(':')
        if not sep or f != fname:
            continue
        a = ln.split('-')[0]
        if a.isdigit() and start <= int(a) <= (end or start):
            return True
    return False


def dedupe_rows(rows, ignore=()):
    """Quita registros repetidos (mismo contenido, otra referencia), conservando el primero y el orden."""
    seen = set()
    out = []
    for r in rows:
        k = _row_key(r, ignore)
        if k in seen:
            continue
        seen.add(k)
        out.append(r)
    return out


class RouteRec(Record):
    """Una entrada de tabla de ruteo (una fila de routes.csv)."""
    __slots__ = ('device_id', 'table', 'code', 'protocol', 'prefix', 'prefix_len', 'next_hop', 'interface', 'ad',
                 'metric', 'age', 'selected', 'ecmp_index', 'ref', 'data_source', 'artifact')
    INTERN = ('table', 'code', 'protocol', 'next_hop', 'interface', 'age', 'ad', 'metric', 'data_source', 'artifact')


class MacRec(Record):
    """Una entrada de la tabla MAC (fase 2)."""
    __slots__ = ('vlan', 'mac', 'type', 'port', 'ref')
    INTERN = ('vlan', 'type', 'port')


class ArpRec(Record):
    """Una entrada de la tabla ARP (fase 2)."""
    __slots__ = ('vrf', 'ip', 'mac', 'interface', 'age', 'type', 'ref')
    INTERN = ('vrf', 'interface', 'type', 'age')


class Block(object):
    """Un bloque de comando: desde su prompt hasta el siguiente prompt."""

    def __init__(self, family, cmd, line_start, file_name):
        self.family = family
        self.cmd = cmd
        self.line_start = line_start
        self.line_end = line_start
        self.file = file_name
        self.lines = []
        self.head = []
        self.nonblank = 0
        self.parser = None
        self.parser_name = ''
        self.validated = ''
        self.buffer = False
        self.truncated = False
        self.paged = 0       # 1.8.0 (R-09): desde qué línea sigue la salida tras la última marca del paginador
        self.status = ''
        self.records = 0
        self.control = False
        self.last_text = ''
        self.backup = False  # respaldo de configuración (RANCID o archivo sin prompt): no hay sesión interactiva
        self.omitted = []    # líneas omitidas (interior de certificados), para alinear configs_sanitized
        self.tech = False    # 1.6.0 (D22): sección de un show tech-support
        self.tech_raw_reason = ''   # 1.6.0 (D23): motivo por el que la sección no va a raw_sanitized/

    def add(self, lineno, text):
        """Agrega una línea de salida (ya limpia y redactada)."""
        self.line_end = lineno
        self.last_text = text
        if text.strip():
            self.nonblank += 1
            if len(self.head) < 6:
                self.head.append(text)
        if self.buffer:
            self.lines.append((lineno, text))

    def ref(self, lineno=None):
        """Referencia archivo:línea de una línea del bloque o del bloque entero."""
        if lineno is None:
            return ref(self.file, self.line_start, self.line_end)
        return ref(self.file, lineno)

    def base_cmd(self):
        """Comando sin filtro '|'."""
        return self.cmd.split('|')[0].strip()

    def has_filter(self):
        return '|' in self.cmd


def determine_platform(dev):
    """Plataforma por prioridad de firmas de contenido; si no hay, por el estilo de prompt.

    El prompt '(nombre) >' lo comparten HiOS y AireOS: la firma de contenido decide.
    """
    def pick(hits):
        for p in PLATFORM_PRIORITY:
            if p in hits:
                if p == 'cisco_wlc9800' and 'cisco_iosxe' not in hits:
                    continue
                return p
        return None

    if 'clish' in dev.prompt_families:
        return 'cisco_ftd'
    found = pick(set(dev.platform_hits))
    if found:
        return found
    hints = set()
    for fam, plat in (('edgeos', 'edgeos'), ('routeros', 'routeros'), ('pfsense', 'pfsense'), ('hios', 'hios')):
        if fam in dev.prompt_families:
            hints.add(plat)
    return pick(hints) or 'unknown'
