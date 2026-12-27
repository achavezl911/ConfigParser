# -*- coding: utf-8 -*-
"""Estructuras por equipo: DeviceData, Record, Block y auxiliares"""

import collections
import datetime
import hashlib
import re
import sys

from .constantes import IFACE_ABBREVIATIONS, PLATFORM_PRIORITY
from .util import MONTHS, ref
from .comandos import exclusiones, patron_exclusion


# =============================================================================
# MODELO DE DATOS POR EQUIPO
# =============================================================================

def _build_abbrev_map():
    m = {}
    for prefix, canon in IFACE_ABBREVIATIONS:
        m.setdefault(prefix, canon)
    return m


IFACE_ABBREV_MAP = _build_abbrev_map()


_SPACED_IFACE_RE = re.compile(r'^([A-Za-z][A-Za-z-]*) (\d[\d/.:]*)$')


def expand_iface(name):
    """Expande abreviaturas Cisco: Gi1/0/1 -> GigabitEthernet1/0/1, Vl30 -> Vlan30. El espacio de Dell y Cisco ISE no
    cuenta, tampoco con un nombre que no se abrevia: Te 1/5 -> TenGigabitEthernet1/5, fibrechannel 1/1 -> fibrechannel1/1."""
    name = name and _SPACED_IFACE_RE.sub(r'\1\2', name)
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
    """Llave de interfaz para unir fuentes con abreviaturas distintas. El puerto de gestión tiene dos nombres en Dell OS10:
    mgmt1/1/1 en la configuración y Management 1/1/1 en 'show interface'."""
    return re.sub(r'^management(?=\d)', 'mgmt', expand_iface(name).lower())


# 1.8.0 (D-123): lo que quiere decir cada palabra con que un equipo da el estado de un puerto. NX-OS las corta en la novena
# letra: 'notconnec', 'xcvrAbsen', 'linkFlapE'. 'monitoring' (destino de SPAN) e 'invalid' (RouterOS) no son ni arriba ni caído.
_OPER_WORDS = {
    'up': ('up', 'connected'),
    'down': ('down', 'sfpabsent', 'xcvrabsent', 'xcvrinvalid', 'noopermembers', 'suspended', 'suspnd', 'faulty', 'inactive'),
    'notconnect': ('notconnect', 'notconnected'),
    'err-disabled': ('err-disabled', 'errdisabled', 'linkflaperrdisabled'),
    'disabled': ('disabled', 'administratively down', 'admin down'),
    'other': ('monitoring', 'invalid'),
}
_OPER_CUT = 7   # con menos letras, una palabra cortada no se distingue


def oper_class(oper):
    """La clave de _OPER_WORDS de un estado, entero o cortado; '' si no se reconoce, que no quiere decir que esté arriba."""
    word = (oper or '').lower()
    return next((k for k, full in _OPER_WORDS.items() for f in full
                 if word == f or len(word) >= _OPER_CUT and f.startswith(word)), '')


# En estas plataformas el nombre de una interfaz es libre: 'vlan 10' y 'vlan10' pueden ser dos (RouterOS)
FREE_NAMES = frozenset(('routeros', 'edgeos', 'pfsense', 'hios'))
_ADMIN_DOWN = 'administratively down'
_REF_LINE_RE = re.compile(r'^(.+):(\d+)(?:-\d+)?$')


# La hora a la que NX-OS escribió la configuración: '!Time: Tue Jun  2 10:00:00 2026'
_NXOS_TIME_RE = re.compile(r'^!Time:\s*\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d\d):(\d\d)\s+(\d{4})')


def _config_time(cb):
    """(hora, zona) de una configuración: 'Last configuration change' o, en NX-OS, '!Time:'. None si no se lee o si es de un
    reloj sin poner, que arranca en 1993 o en 2002."""
    for t in (t.strip() for _ln, t in cb['lines']):
        m, nx = LAST_CONFIG_CHANGE_RE.match(t), _NXOS_TIME_RE.match(t)
        if m:
            year, mon, rest, zone = m.group(6), m.group(4), m.group(5, 1, 2, 3), m.group(0).split()[-5].upper()
        elif nx:
            year, mon, rest, zone = nx.group(6), nx.group(1), nx.group(2, 3, 4, 5), ''
        else:
            continue
        try:
            when = datetime.datetime(int(year), MONTHS.get(mon.lower(), 0), *[int(x) for x in rest])
        except ValueError:
            return None
        return (when, zone) if when.year >= 2010 else None
    return None


def _capture_times(dev):
    """Las horas de las configuraciones en uso de una sesión, para saber si es posterior a otra. Vacío si no se sabe: sin una
    completa o si alguna completa no dice la suya. show startup-config no cuenta: su hora es la de un cambio viejo."""
    running = [cb for cb in dev.config_blocks + [c.cb for c in dev.copias if c.cb and not c.guardada] if not cb.get('startup')]
    full = [cb for cb in running if cb.get('complete') or cb.get('exclude') is not None]
    if not full or None in [_config_time(cb) for cb in full]:
        return ()
    return tuple(sorted(set(x for x in map(_config_time, running) if x)))


def _oper_seen(rec, times):
    """Cómo vio una sesión la interfaz: [(horas de su configuración, estado, línea, oper, admin)], para compararla con otras."""
    off = rec['admin'] == 'down' and oper_class(rec['oper']) not in ('err-disabled', 'up')
    if not rec['oper'] and not off:
        return []
    return [(times, _ADMIN_DOWN if off else rec['oper'], rec.get('status_ref') or (rec['refs'] or [''])[-1],
             rec['oper'] or 'down', rec['admin'])]


def _session_seen(dev):
    """{interfaz: _oper_seen} de una sesión. Al unir, su configuración aún espera en dev.copias: apaga un puerto igual que si ya se
    hubiera leído. La guardada, solo si no hay otra."""
    times = _capture_times(dev)
    copias = [c for c in dev.copias if c.cb and not c.guardada] or [c for c in dev.copias if c.cb]
    out = {}
    for k in dict.fromkeys(list(dev.ifaces) + [k for c in copias for k in c.ifaces]):
        suyas = [c.ifaces[k] for c in copias if k in c.ifaces]
        rec = dev.ifaces.get(k) or suyas[-1]
        out[k] = _oper_seen(dict(rec, admin='down') if any(x['admin'] == 'down' for x in suyas) else rec, times)
    return out


def _newest(x):
    """Para elegir siempre la misma fila de oper_seen entre varias, sin importar en qué orden se leyeron."""
    return x[0][-1:], x[1], x[3], x[4], x[2]


def _is_later(a, b):
    """True si se sabe que la fila a de oper_seen es posterior a la b: por las horas de su configuración (todas; con zonas
    distintas, por más de 26 h) o por ir después en el mismo archivo. Si las dos cosas se contradicen, no se sabe."""
    def after(xs, ys):
        return bool(xs and ys) and all(x[0] - y[0] > datetime.timedelta(hours=0 if x[1] == y[1] else 26)
                                       for x in xs for y in ys)
    ra, rb = _REF_LINE_RE.match(a[2]), _REF_LINE_RE.match(b[2])
    lines = int(ra.group(2)) - int(rb.group(2)) if ra and rb and ra.group(1) == rb.group(1) else 0
    return (after(a[0], b[0]) or lines > 0) and not (after(b[0], a[0]) or lines < 0)


def _choose_oper(rec, seen):
    """El estado que vale si alguna captura vio la interfaz err-disabled; admin y oper, los de la misma captura. Solo lo
    contradice un puerto arriba o apagado: 'down' y 'notconnect' lo cuentan con menos detalle. Vale el más reciente; si no se
    sabe cuál es, err-disabled, y oper_conflict lleva los dos para avisar. No depende del orden de los archivos."""
    rec['oper_conflict'] = ()
    err = [x for x in seen if oper_class(x[1]) == 'err-disabled']
    if not err:
        return
    clear = [x for x in seen if oper_class(x[1]) in ('up', 'disabled')]
    live = [x for x in err if not any(_is_later(o, x) for o in clear)]
    against = [x for x in clear if not any(_is_later(o, x) for o in err)]
    last = [x for x in seen if x not in err and not any(_is_later(o, x) for o in seen)]
    best = max(live or last or against or err, key=_newest)
    rec['status_ref'], rec['oper'], rec['admin'] = best[2:]
    if live and against:
        rec['oper_conflict'] = (max(live, key=_newest), max(against, key=_newest))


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
                  'export_config_blocks',
                  # 1.8.0: capturas de las que solo vale una por comando; las resuelve copias.elegir_copias
                  'copias')

    def __init__(self):
        self.device_id = ''
        self.platform_hits = set()
        self.prompt_families = set()
        self.facts = {}
        self.ifaces = collections.OrderedDict()
        self.vrfs = collections.OrderedDict()
        self.acl_meta = collections.OrderedDict()
        self.acc = None
        self.cfg = collections.defaultdict(list)
        self.flags = set()
        self.source_files = set()
        for a in self.LIST_ATTRS:
            setattr(self, a, [])
        self.superseded_config_blocks = []   # configuraciones completas reemplazadas por una más reciente
        self.config_conflicts = []           # [{usada, reemplazada, criterio}]
        self.oper_seen = None                # al unir: {interfaz: cómo la vio cada sesión} (_oper_seen)
        self.desgloses = []                  # 1.8.0: lo que enseñó una lista incompleta debajo de cada regla (copias)

    # --- hechos simples ---
    def set_fact(self, key, value, override=False):
        """Guarda un dato si aún no existe (o si override)."""
        if value is None or value == '':
            return
        if override or key not in self.facts:
            self.facts[key] = value

    # --- interfaces ---
    def iface_id(self, name):
        """La llave de una interfaz en este equipo: iface_key o, donde el nombre es libre, el nombre como está escrito."""
        if FREE_NAMES & (self.platform_hits | self.prompt_families) and _SPACED_IFACE_RE.match(name or ''):
            return name.lower()
        return iface_key(name)

    def iface(self, name):
        """Devuelve (creando si hace falta) la interfaz con ese nombre."""
        k = self.iface_id(name)
        rec = self.ifaces.get(k)
        if rec is None:
            rec = {'interface': name, 'nameif': '', 'vrf': '', 'ipv4': '', 'prefix_len': '', 'standby_ip': '',
                   'secondary': [], 'vip': [], 'admin': '', 'oper': '', 'vlan': '', 'security_level': '',
                   'management_only': None, 'description': '', 'refs': []}
            self.ifaces[k] = rec
        elif len(name) > len(rec['interface'].replace(' ', '')) and expand_iface(name) == name.replace(' ', ''):
            rec['interface'] = name
        return rec

    def iface_by_nameif(self, nameif):
        """Busca una interfaz por su nameif/zona (sin distinguir mayúsculas) o, donde el nombre es libre, por su nombre."""
        n = (nameif or '').lower()
        for rec in self.ifaces.values():
            if rec['nameif'] and rec['nameif'].lower() == n:
                return rec
        return self.ifaces.get(n) if n and self.iface_id(n) != iface_key(n) else None

    # --- alcance de la configuración (D26) ---
    def config_scope(self):
        """'completa', 'filtrada' (solo exclusión), 'parcial' o '' (sin configuración), según config_blocks."""
        if not self.config_blocks:
            return ''
        if any(cb.get('complete') and cb.get('closed') for cb in self.config_blocks):   # 1.8.0: con su final a la vista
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
        """True si el alcance es 'filtrada' y algún patrón de exclusión casa con alguna de las líneas de ejemplo. 1.8.0: si se suman
        dos filtradas (copias), una línea solo falta si la quitan las dos; la que no enseña su final no prueba que se vería."""
        if self.config_scope() != 'filtrada':
            return False
        filtradas = [cb for cb in self.config_blocks if cb.get('exclude') is not None]
        pats = [[patron_exclusion(p) for p in cb['exclude']] for cb in filtradas if cb.get('closed')] or \
            [[patron_exclusion(p) for cb in filtradas for p in cb['exclude']]]
        return any(all(any(p is not None and p.search(ln) for p in suyos) for suyos in pats) for ln in lineas)

    def puertas(self, acl):
        """Las líneas que aplicarían esa lista en cada interfaz con nombre."""
        nombres = sorted(set(r['nameif'] for r in self.ifaces.values() if r['nameif'])) or ['x']
        return ['access-group %s in interface %s' % (acl, n) for n in nombres]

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
                'filtered': not cb.get('complete'), 'body': body}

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
        if self.config_scope() != 'completa':
            self.flags.discard('config_complete')

    def choose_opers(self):
        """El estado de cada interfaz entre las sesiones que la vieron (_choose_oper). Con una sola sesión no hay qué elegir."""
        for k, seen in (self.oper_seen or {}).items():
            if k in self.ifaces:
                _choose_oper(self.ifaces[k], seen)

    def merge(self, other):
        """Une los datos de otra sesión del mismo equipo. Si las dos traen una configuración completa o filtrada
        distinta, se evalúa la más reciente ('Last configuration change'; con la misma marca, la completa gana a la
        filtrada; sin esa marca, la del archivo procesado después) y la otra queda solo en configs_sanitized,
        marcada como reemplazada."""
        mine, theirs = self.latest_full_config(), other.latest_full_config()
        for dev in (self, other):   # antes de quitar la configuración reemplazada
            if dev.oper_seen is None:
                dev.oper_seen = _session_seen(dev)
        other_newer = False
        if mine and theirs and mine['sig'] != theirs['sig']:
            short, long_ = sorted((mine['body'], theirs['body']), key=len)
            if not mine['filtered'] and not theirs['filtered'] and long_[:len(short)] == short:
                other_newer = long_ is theirs['body']   # 1.8.0: sin marca de cierre, la corta puede ser la misma, cortada
                basis = 'the other one only has its first lines'
            elif mine['stamp'] and theirs['stamp'] and theirs['stamp'] != mine['stamp']:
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
            unir_iface(mine, rec)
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
        for k, seen in other.oper_seen.items():
            mine = self.oper_seen.setdefault(k, [])
            mine.extend(x for x in seen if x not in mine)
        self.choose_opers()
        for k, v in other.vrfs.items():
            self.vrfs.setdefault(k, v)
        for k, v in other.acl_meta.items():
            if k in self.acl_meta:
                self.acl_meta[k].setdefault('applied', [])
                # 1.8.0 (D-28): solo de control es la aplicación que ninguna captura vio filtrar el tráfico de paso
                transit = set(a for m in (self.acl_meta[k], v) for a in m.get('applied', []) if a not in m.get('cp_only', ()))
                for a in v.get('applied', []):
                    if a not in self.acl_meta[k]['applied']:
                        self.acl_meta[k]['applied'].append(a)
                for kk, vv in v.items():
                    self.acl_meta[k].setdefault(kk, vv)
                if 'cp_only' in self.acl_meta[k]:
                    self.acl_meta[k]['cp_only'] = set(self.acl_meta[k]['applied']) - transit
                    self.acl_meta[k]['control_plane'] = not transit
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


def unir_iface(mine, rec):
    """1.8.0: lo que no depende de qué archivo se leyó antes al unir la misma interfaz: el nombre largo gana al corto. Sin una
    anterior (None), no hay nada que hacer."""
    if mine is None:
        return
    mine['interface'] = max(mine['interface'], rec['interface'], key=lambda x: (len(x), x))
    if rec.get('oper_detail') and not mine.get('oper_detail'):   # pfSense: 'status:' dice más que las banderas
        mine['oper'] = rec['oper']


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
        self.cut = False     # 1.8.0: el eco de su comando no cabía en la línea y le falta una parte
        self.truncated = False
        self.no_end = False  # 1.8.0: el archivo termina tras una línea entera, sin prompt ni cierre propio (fuentes)
        self.paged = 0       # 1.8.0 (R-09): desde qué línea sigue la salida tras la última marca del paginador
        self.status = ''
        self.records = 0
        self.control = False
        self.last_text = ''
        self.backup = False  # respaldo de configuración (RANCID o archivo sin prompt): no hay sesión interactiva
        self.omitted = []    # líneas omitidas (interior de certificados), para alinear configs_sanitized
        self.tech = False    # 1.6.0 (D22): sección de un show tech-support
        self.user_mode = False      # 1.8.0: se tecleó en modo usuario ('equipo>'), que rechaza comandos que el equipo sí tiene
        self.visto = {}      # 1.6.1: línea de una salida -> lo que ven en ella los dos reconocedores, hasta que se cierra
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

    def cmd_entero(self):
        """1.8.0: el comando que respondió el equipo, aunque el eco haya perdido sus primeras letras."""
        rebuilt = getattr(self, 'rebuilt', None)
        return rebuilt[1] if rebuilt else self.cmd

    def base_cmd(self):
        """Comando sin filtro '|'."""
        return self.cmd.split('|')[0].strip()

    def has_filter(self):
        """True si el comando pide solo una parte; '| no-more' y '| cat' no quitan nada. En RouterOS se filtra con 'print where'."""
        return exclusiones(self.cmd) not in (None, []) or \
            self.family == 'routeros' and re.search(r'\bprint\b.*\swhere\s', self.cmd) is not None

    def sin_final(self):
        """1.8.0: True si le puede faltar una parte: se cortó, o el archivo acaba sin prompt detrás. Lo que no se ve en ella no
        prueba que no esté."""
        return self.truncated or self.no_end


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
