# -*- coding: utf-8 -*-
"""Clase Run: estado de una corrida completa"""

import collections
import csv
import datetime
import io
import os
import re
import sys

from .constantes import (CORRUPTED_MESSAGE, DAMAGED_DOCUMENT_MESSAGE, FILE_IN_USE_MESSAGE, FILE_STATUS_REASONS, FILE_STATUS_REASON_DEFAULT,
                         FatalError, CSV_UNRECOGNIZED_MESSAGE, OLE_SIGNATURE, PROTECTED_MESSAGE,
                         TEXT_WITHOUT_PROMPTS_MESSAGE, UNSUPPORTED_EXTENSIONS, WARNING_PREFIX)
from .copias import elegir_copias
from .util import fs_path, host_key, host_name, longest_names, names_of, observe, ref, same_host, sha256_file, to_int
from .firmas import DAN_IDENTIDAD, DE_FABRICA, LINEAS_IDENTIDAD_RE, Grupo, Huella, agrupar, es_config_asa
from .entradas import DamagedDocument, extract_docx, extract_rtf, iter_file_lines, sniff_text_file
from .redaccion.candidatos import _candidate_shape
from .redaccion.contexto import depurable
from .modelo import _ADMIN_DOWN, DeviceData, _is_later, _newest, oper_class
from .parsers.fmc_csv import FMC_ALIASES, FMC_REQUIRED, filas_csv, parse_fmc_port, parse_fmc_protocol
from .resguardo import COPIAS, EQUIPOS, UnreadIdentity, arrastrar, contar, por_equipo
from .segmentacion import FileProcessor


# 1.6.0 (D47): avance en consola mientras se leen las entradas
PROGRESS_SECONDS = 5
PROGRESS_LINE = 'Processing file %d of %d'
# De qué hora salió que una configuración es más nueva; los demás motivos no son una hora
RELOJES = ('Last configuration change', 'show clock', 'file order (no comparable Last configuration change)')
# 1.8.0 (C-14): columnas de un evento que nunca vienen vacías; en Word, vacías son una celda combinada con la de arriba
FMC_NEVER_EMPTY = ('src_ip', 'dst_ip', 'action', 'device')
# 1.8.0 (C-14): qué hace dudar de que varias capturas con el mismo nombre sean de un equipo (firmas.Grupo.dudas)
DUDAS = {'domain': 'the domain of its name changes between captures',
         'factory': 'its name is the factory default and not every capture shows the serial number, so it cannot be known whether they '
                    'are the same device',
         'model': 'the model changes between captures',
         'name': 'these files do not say the name of the device and are called the same',
         'pair': 'two serial numbers were read as the two units of a failover pair, without a show failover that lists both',
         'platform': 'the platform changes between captures',
         'serial': 'its captures have different serial numbers that cannot be compared (system, chassis or module)'}
CONFIG_KIND_TEXT = {'completa': 'full', 'filtrada': 'filtered'}   # tipo de la configuración reemplazada (texto)


def _now():
    """Hora del avance (D47). Es un nombre de este módulo para que las pruebas simulen el reloj."""
    return datetime.datetime.now(datetime.timezone.utc)


def _quien_es(copia):
    """Lo que dice de qué equipo es una configuración o un show failover que se leyó aparte. De la configuración solo se vuelven a
    leer las líneas que lo dicen: una grande tarda. Si el lector falla, no se sabe de quién es: falla decidirlo (C-18)."""
    if copia.cb is None:
        vista = copia.leer(DeviceData())
        if copia.fallas:
            raise copia.fallas[0]
        return vista
    lineas = copia.cb['lines']
    de_asa = next((ln for ln, t in lineas if es_config_asa([(ln, t)])), None)
    antes, copia.leidas = copia.leidas, [(ln, t) for ln, t in lineas if ln == de_asa or LINEAS_IDENTIDAD_RE.match(t)]
    vista = copia.leer(DeviceData())
    copia.leidas = antes
    if copia.fallas:
        raise copia.fallas[0]
    for cb in vista.config_blocks:
        cb['complete'] = copia.cb['complete']
    return vista


# =============================================================================
# ORQUESTACIÓN DE LA CORRIDA
# =============================================================================

class Run(object):
    """Estado de una corrida: archivos, equipos consolidados, flujos y bitácora."""

    def __init__(self, opts):
        self.opts = opts
        self.include_raw = bool(opts.include_raw)
        self.raw_candidates_redacted = 0   # 1.2.5: candidatos redactados solo en raw_sanitized/
        self.registry = collections.OrderedDict()   # los equipos: se llena con todos los archivos leídos (formar_equipos)
        self.sesiones = collections.OrderedDict()   # 1.8.0 (C-14): nombre -> [(sesión, nombre como lo escribe el equipo)]
        self.detalles = {}   # equipo -> {(interfaz, línea): el 'status:' que escribió pfSense ahí}
        self.nombrados = {}    # nombre que usa el FMC (host_name) -> device_id (equipo_de)
        self.dudosos = set()   # equipos con nombre de fábrica que pueden ser dos
        self.seen_sha256 = {}   # SHA-256 -> FileInfo del primero con ese contenido, o del que se leyó
        self.display_names = {}
        self.files = []
        self.flows = collections.OrderedDict()
        self.flow_rows_in = 0
        self.fmc_lost_rows = 0   # filas de eventos que no se pudieron leer (todos los archivos)
        self.logs = []
        self.warnings = 0
        self.resolver = None
        self.vendors = None   # 1.8.0 (R-12): fabricantes.VendorTable con --manuf
        self.findings = []
        self.coverage = []
        self.tables = collections.OrderedDict()
        self.rule_views = {}
        self.counter_notes = []
        self.topology = []
        self.secret_scan = {}
        self.exit_code = 0
        self.outputs = []
        self.zip_path = ''
        self.zip_sha256 = ''
        # Autochequeo por valor (solo en memoria, nunca en disco ni en la bitácora)
        self.secret_values = {}      # valor redactado -> {'type', 'refs'}
        self.secret_candidates = {}  # candidato amplio de la fuente cruda -> {'type', 'refs'}
        self.seen = {}               # 1.6.1: línea -> lo que hallaron los dos reconocedores, mientras se cierra un bloque
        self.name_candidates = {}    # 1.6.1: candidato visto en la salida de un comando -> [(archivo, línea)]
        self.candidates_hidden = []  # de esos, los que se tapan en todo el paquete
        self.candidates_used = set()  # de esos, los que sí estaban en alguna salida: se avisan
        self.lejanos = {}            # tapado en su línea, lejos de la palabra clave -> {(archivo, línea)}
        self.secret_overflow = 0
        self.scrubber = None         # valores redactados que se depuran en todas las salidas
        self.scrubbed = 0
        self.line_maps = {}          # salida alineada con la fuente -> (archivo_fuente, [línea_fuente] o None)
        self.rancid_inventory = []   # filas de router.db de RANCID
        self.config_metas = []       # metadatos de configs_sanitized (manifest.json)
        self.external = []           # 1.3.0: [{'info', 'handler', 'carga', 'outputs'}] de manejadores externos
        self.acp_status = []         # 1.4.0: [(archivo, política, estado de evaluación)] de los PDF ACP
        self.progress_at = None      # 1.6.0 (D47): hora de la última línea de avance (o del comienzo de la lectura)
        self.observer_file = None    # 1.6.1 (161-C): archivo del observador en local_only/ (fuera del autochequeo)
        self.file_refs = {}          # 1.6.1 (161-C): número de archivo -> referencia del observador (solo consola)
        now = getattr(opts, 'run_time', None) or datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        self.started = now
        self.started_iso = now.strftime('%Y-%m-%dT%H:%M:%SZ')
        # 1.8.0 (180-A): solo para el nombre del Excel, el sello de la carpeta (hora local); run_time manda
        stamp = None if getattr(opts, 'run_time', None) else getattr(opts, 'file_stamp', None)
        self.started_file = stamp or now.strftime('%Y%m%d-%H%M%S')

    SECRET_REGISTRY_CAP = 1000000   # candidatos; los valores redactados no tienen tope

    def note_secret(self, value, kind, file_name, lineno, strict):
        """Registra en memoria un valor secreto (redactado o candidato) con su referencia archivo:línea.

        Si se supera el tope de candidatos, la verificación no puede garantizarse y la corrida falla cerrada
        (código 3, sin paquete): nunca se descarta un valor en silencio."""
        v = value if strict else value.strip('\'"')
        if not v or (not strict and not _candidate_shape(v)):
            return
        store = self.secret_values if strict else self.secret_candidates
        e = store.get(v)
        if e is None:
            if (not strict or kind == 'candidate') and len(store) >= self.SECRET_REGISTRY_CAP:
                self.secret_overflow += 1
                return
            e = store[v] = {'type': kind, 'refs': set()}
        elif e['type'] == 'candidate':   # reconocido por parecido y luego en una orden conocida
            e['type'] = kind
        if len(e['refs']) < 256:
            e['refs'].add((file_name, lineno))

    def nota_lejano(self, value, file_name, lineno):
        """Un valor tapado solo en su línea: pudo ser un nombre. pipeline.hide_candidates decide."""
        if depurable(value):
            refs = self.lejanos.setdefault(value, set())
            if len(refs) < 256:
                refs.add((file_name, lineno))

    def log(self, msg):
        self.logs.append(msg)

    def warn(self, msg):
        self.logs.append(WARNING_PREFIX + msg)
        self.warnings += 1

    def registry_merge(self, device_id, dev, display):
        """Una sesión leída. Aquí solo se guarda: si dos con el mismo nombre son del mismo equipo se decide en formar_equipos, con
        todas a la vista; si no, dependería de cuál se leyó antes."""
        self.sesiones.setdefault(device_id, []).append((dev, display))

    # --- capturas con el mismo nombre (1.8.0, C-14) ---
    def formar_equipos(self):
        """De las sesiones leídas, los equipos: uno por nombre o, si sus series dicen que son varios, uno por serie. Si falla al
        decidirlo, nada se ha sumado todavía y cada sesión queda como su propio equipo, con aviso (C-18). Si falla al sumarlas,
        detiene: un equipo a medio sumar mezcla dos capturas y ya no se puede separar."""
        por_equipo(self, EQUIPOS, sorted(self.sesiones), self._juntar_nombres)
        for nombre in sorted(self.sesiones):
            sesiones = self.sesiones[nombre]
            bien, decidido = por_equipo(self, EQUIPOS, nombre, self._decidir_equipos, nombre)
            if not bien:
                ids = self._nombres(nombre, len(sesiones))
                arrastrar(self, EQUIPOS, ids, EQUIPOS.depende)
                self.dudosos.difference_update(ids)
                decidido = ids, [Grupo([i], None) for i in range(len(ids))], [[dev] for dev, _d in sesiones], [[]] * len(ids)
            ids, grupos, vistas, pares = decidido
            if len(grupos) > 1:
                self._repartir_nombre(nombre, ids, [[v for i in g.indices for v in vistas[i]] for g in grupos])
            for device_id, g, filas in zip(ids, grupos, pares):
                for i in g.indices:
                    self._sumar_sesion(device_id, *sesiones[i])
                if filas:
                    dev, series = self.registry[device_id], set(x['serial'] for x in filas) - {''}
                    dev.units = [u for u in dev.units if (u.get('serial') or '').upper() not in series] + filas
            if bien:
                self._avisar_nombre(nombre, ids, grupos)
        self.sesiones.clear()

    def _juntar_nombres(self):
        """Qué nombres son del mismo equipo (util.same_host), con todas las sesiones a la vista: 'sw1' y 'sw1.empresa.com' lo son. El
        que puede ser de varios es del que tiene su serie y, si no se sabe, queda aparte con aviso. Los que se llaman igual en
        dominios distintos también son equipos distintos, salvo que tengan la misma serie."""
        claves = collections.defaultdict(set)   # nombre entero -> los cortos con los que salió
        vistos = set()   # todos los nombres, también el corto de una sesión que trae los dos

        def entero(nombre, dev):
            propios = [host_name(n) for _s, n in dev.hostnames]
            if not propios or host_key(dev.hostnames[0][1]) != nombre:
                propios = [nombre]
            propios = [n for n in propios if same_host(n, propios[0])]
            largo = max(propios, key=len)
            vistos.update(propios)
            claves[largo].update([nombre] + [host_key(n) for n in propios])
            return largo
        sesiones = [(entero(nombre, dev), nombre, dev, display) for nombre in sorted(self.sesiones) for dev, display in self.sesiones[nombre]]
        series = collections.defaultdict(set)
        for n, _nombre, dev, _d in sesiones:
            series[n].update(str(x).upper() for x in [u.get('serial') for u in dev.units] + [dev.facts.get(k) for k in ('serial', 'board_id')] if x)
        largos, dueno = longest_names(sorted(vistos)), {}
        largos = dict((n, [m for m in largos[n] if m in series] or [n]) for n in series)
        for n in sorted(series):
            suyos = [m for m in largos[n] if len(largos[n]) == 1 or series[m] & series[n]]
            dueno[n] = suyos[0] if len(suyos) == 1 else n
        for n in sorted(series):
            otro = next((m for m in sorted(series) if m < n and host_key(m) == host_key(n) and series[m] & series[n]), None)
            if otro is not None:
                dueno = dict((k, dueno[otro] if v == dueno[n] else v) for k, v in dueno.items())
        cortos, ids, nuevas = {}, {}, {}
        for d in sorted(set(dueno.values())):
            cortos[d] = min((k for n in dueno if dueno[n] == d for k in claves[n]), key=lambda x: (len(x), x))
            ids[d], i = cortos[d], 2
            while ids[d] in list(ids.values())[:-1]:
                ids[d], i = '%s (%d)' % (cortos[d], i), i + 1
        cambian = collections.defaultdict(set)   # (archivo, nombre anterior) -> los de ahora
        for n, nombre, dev, display in sesiones:
            nuevas.setdefault(ids[dueno[n]], []).append((dev, display))
            for archivo in dev.source_files:
                cambian[archivo, nombre].add(ids[dueno[n]])
        for info in self.files:
            info.devices = set(x for d in info.devices for x in cambian.get((info.name, d), (d,)))
        self.sesiones = nuevas
        self.resolver.same_name.update((ids[d], cortos[d]) for d in ids if ids[d] != cortos[d])
        for n in sorted(dueno):
            if dueno[n] == n and len(largos[n]) > 1:
                self.warn('Device %s: this name can be %s, and nothing says which one it is; it is reported on its own. Capture show '
                          'version in the same session' % (ids[n], ' or '.join(largos[n])))
        for corto in sorted(set(cortos.values())):
            varios = [d for d in sorted(ids) if cortos[d] == corto]
            if len(varios) > 1:
                self.warn('Device %s: %d devices with that name in different domains; each one is reported on its own: %s'
                          % (corto, len(varios), '; '.join('%s is %s' % (ids[d], d) for d in varios)))

    def _nombres(self, nombre, cuantos):
        """Los nombres de los equipos que traen el mismo: 'x', 'x (2)'…, sin repetir uno que ya sea de otra captura."""
        ids = [nombre]
        while len(ids) < cuantos:
            n = len(ids) + 1
            while '%s (%d)' % (nombre, n) in self.sesiones or '%s (%d)' % (nombre, n) in ids:
                n += 1
            ids.append('%s (%d)' % (nombre, n))
        return ids

    def _decidir_equipos(self, nombre):
        """(nombres, grupos de sesiones, lo que se ve de cada sesión, unidades de cada par). No cambia las sesiones."""
        sesiones = self.sesiones[nombre]
        # Las configuraciones y show failover se leen aparte (copias): si hay con qué comparar, se ve también qué dicen del equipo
        vistas = [[dev] + ([_quien_es(c) for c in dev.copias if c.block.family in ('cisco', 'clish') and (
            c.cb or c.block.parser_name == 'parse_asa_failover')] if len(sesiones) > 1 else []) for dev, _d in sesiones]
        huellas = [Huella(v) for v in vistas]
        for (dev, _d), h in zip(sesiones, huellas) if len(sesiones) > 1 else ():
            if not h.series and any(n[0] == 'parser_error' and n[2] in DAN_IDENTIDAD for n in dev.notes):
                raise UnreadIdentity()
        grupos = agrupar(huellas)
        ids = self._nombres(nombre, len(grupos))
        for device_id, g in zip(ids, grupos):
            if nombre.startswith('unknown-') and len(g.huella.archivos) > 1 and not g.huella.series:
                g.dudas.add('name')   # 'unknown-<archivo>-N' no es un nombre: dos carpetas con un archivo igual llamado
            elif nombre in DE_FABRICA and not g.suelto and len(g.huella.archivos) > 1 and not all(huellas[i].series for i in g.indices):
                g.dudas.add('factory')
                self.dudosos.add(device_id)
                # Sin depender del nombre de los archivos: primero la que trae serie, y luego por su contenido
                huella = dict((x.name, x.sha256) for x in self.files)
                g.indices.sort(key=lambda i: (not huellas[i].series, sorted(huella.get(a, a) for a in huellas[i].archivos)))
        # Antes de sumar las sesiones: la primera de cada equipo se queda con los datos de todas
        pares = [self._unidades_del_par([[v for i in u for v in vistas[i]] for u in g.unidades]) for g in grupos]
        return ids, grupos, vistas, pares

    def _sumar_sesion(self, device_id, dev, display):
        self.detalles.setdefault(device_id, {}).update(((k, rec.get('status_ref') or (rec['refs'] or [''])[-1]), rec['oper_detail'])
                                                       for k, rec in dev.ifaces.items() if rec.get('oper_detail'))
        if device_id in self.registry:
            reg = self.registry[device_id]
            n0 = len(reg.config_conflicts)
            reg.merge(dev)
            for c in reg.config_conflicts[n0:]:
                self.avisar_reemplazo(device_id, c)
        else:
            dev.device_id = device_id
            self.registry[device_id] = dev   # la primera no se mezcla con ninguna: si falla, solo pierde lo suyo (C-18)
            por_equipo(self, COPIAS, device_id, dev.dedupe_lists)
        if display:
            self.display_names.setdefault(device_id, display)

    def _repartir_nombre(self, nombre, ids, vistas):
        """Con varios equipos de un nombre: de cuáles es cada archivo, y a todos les tocan las filas de --zones de ese nombre."""
        de = [set(f for v in vs for f in v.source_files) for vs in vistas]
        for info in self.files:
            suyos = set(i for i, archivos in zip(ids, de) if info.name in archivos)
            if nombre in info.devices and suyos:   # los que nombra un evento del FMC se deciden después (equipo_de)
                info.devices = (info.devices - {nombre}) | suyos
        self.resolver.same_name.update((device_id, nombre) for device_id in ids[1:])

    @staticmethod
    def _unidades_del_par(vistas):
        """Las dos unidades de un par de failover capturadas por separado, sin un show failover que las nombre: la serie de cada
        una con su rol. El estado, solo si los dos prompts cuadran: pueden ser de momentos distintos."""
        if not vistas or any(u.get('ha_role') for vs in vistas for v in vs for u in v.units):
            return []
        filas = []
        for vs in vistas:
            h = Huella(vs)
            ref_ = next((v.facts[k] for k in ('ha_prompt_ref', 'failover_lan_unit_ref', 'serial_ref') for v in vs if v.facts.get(k)), '')
            filas.append((h, {'unit': '', 'model': next((v.facts['hw_model'] for v in vs if v.facts.get('hw_model')), ''),
                              'serial': min(h.propias or h.chasis or {''}), 'ha_role': ''.join(h.rol).capitalize() if len(h.rol) == 1 else '',
                              'ha_state': '', 'source': 'show version/inventory', 'ha_source': 'captures of each unit', 'ref': ref_}))
        (a, fa), (b, fb) = filas
        otro = {'Primary': 'Secondary', 'Secondary': 'Primary'}
        fa['ha_role'], fb['ha_role'] = fa['ha_role'] or otro.get(fb['ha_role'], ''), fb['ha_role'] or otro.get(fa['ha_role'], '')
        if sorted(a.estado | b.estado) == ['act', 'stby'] and len(a.estado) == len(b.estado) == 1:
            for h, fila in filas:
                fila['ha_state'] = 'Active' if h.estado == {'act'} else 'Standby'
        filas = sorted((fa, fb), key=lambda x: (x['ha_role'], x['serial']))
        for n, fila in enumerate(filas, 1):
            fila['unit'] = 'unit %d' % n
        return filas

    def _avisar_nombre(self, nombre, ids, grupos):
        """Lo que se decidió de un nombre que traen varias capturas, si no es seguro. Nombra archivos, nunca series."""
        def en(archivos):
            nombres = sorted(archivos)
            return ', '.join(nombres[:5]) + (' and %d more' % (len(nombres) - 5) if len(nombres) > 5 else '')
        propios = [(i, g) for i, g in zip(ids, grupos) if not g.suelto]
        if len(propios) > 1:
            self.warn('Device %s: %d devices with the same name and different serial numbers; each one is reported on its own: %s'
                      % (nombre, len(propios), '; '.join('%s in %s' % (i, en(g.huella.archivos)) for i, g in propios)))
        for device_id, g in zip(ids, grupos):
            if g.suelto:
                self.warn('Device %s: no serial number in %s, so it is not known which of the devices with the same name it is; it '
                          'is reported on its own. Capture show version in the same session'
                          % (device_id, en(g.huella.archivos)))
            for duda in sorted(g.dudas):
                self.warn('Device %s: %s; it was read as one device, but it may be two devices with the same name (%s)'
                          % (device_id, DUDAS[duda], en(g.huella.archivos)))

    # --- copias (1.8.0, M2) ---
    def avisar_reemplazo(self, device_id, c):
        """Dos configuraciones que se contradicen: cuál se evalúa y por qué. En run.log y en la fila del archivo."""
        msg = ('%s configuration of %s replaced by the one in %s (%s): not evaluated; '
               'kept in configs_sanitized' % (CONFIG_KIND_TEXT.get(c.get('kind', 'completa'), c.get('kind')),
                                              device_id, c['used'], (
                                                  'newer according to ' if c['basis'] in RELOJES else '') + c['basis']))
        for info in self.files:
            if info.name == c['superseded']:
                info.message = (info.message + '; ' if info.message else '') + msg
        self.warn('Device %s: %s' % (device_id, msg))

    def avisar_copias(self, msg):
        """Dos capturas enteras del mismo comando que no dicen lo mismo. Una vez, aunque difieran en varias listas."""
        if WARNING_PREFIX + msg not in self.logs:
            self.warn(msg)

    def elegir_copias(self, hallazgos):
        """Con todos los archivos leídos y antes de evaluar: qué equipos son (formar_equipos) y qué captura vale de cada comando de
        cada uno (copias.elegir_copias)."""
        self.formar_equipos()
        for device_id in sorted(self.registry):
            por_equipo(self, COPIAS, device_id, elegir_copias, self, self.registry[device_id],
                       lambda dev, parte: contar(self, hallazgos, dev, parte))
            por_equipo(self, COPIAS, device_id, self._sin_enlace, self.registry[device_id])
        for info in self.files:
            if info.fmc_devices:
                info.devices = set(d for d, dev in self.registry.items() if info.name in dev.source_files) | set(
                    self.equipo_de(n) for n in sorted(info.fmc_devices))

    def equipo_de(self, nombre):
        """El device_id del equipo que nombran los eventos o un PDF del FMC: el capturado que puede llamarse así (same_host) o, si
        ninguno, el que lo dice en su configuración. Si puede ser de varios no se elige: queda aparte, con aviso."""
        n = host_name(nombre)
        if n and n not in self.nombrados:
            suyos = self._capturados(n, True) or self._capturados(n, False)
            did = corto = host_key(nombre)
            i = 1
            if len(suyos) == 1:
                did = suyos[0]
            elif did in self.registry:   # ese device_id es de un equipo capturado que no es él, o que no se sabe si es él
                did = n
                while did in self.registry:
                    i += 1
                    did = '%s (%d)' % (n, i)
                self.resolver.same_name[did] = corto   # sus filas de --zones siguen siendo las de ese nombre
            if len(suyos) > 1:
                self.warn('Device %s: the FMC uses this name and it can be %s, and nothing says which one it is; its events and '
                          'policies are reported on their own, as %s' % (n, ' or '.join(suyos), did))
            self.nombrados[n] = did
        return self.nombrados.get(n, '')

    def _capturados(self, n, propio):
        """Los equipos capturados que pueden llamarse n. propio: solo cuentan los nombres que son el del equipo, no otro que diga
        su configuración. El que se llama justo así gana si ninguno trae un nombre más largo."""
        suyos = {}
        for did, dev in self.registry.items():
            if getattr(dev, 'acp', None) is None:
                own = self.resolver.same_name.get(did, did)
                nombres = set(host_name(x) for x in [own, dev.facts.get('config_hostname')] + [h for _s, h in dev.hostnames] if x)
                nombres = sorted(x for x in nombres if not propio or same_host(x, own))
                suyos[did] = set(x for largos in longest_names(nombres).values() for x in largos)
        valen = names_of(n, set(x for nombres in suyos.values() for x in nombres))
        suyos = dict((d, x.intersection(valen)) for d, x in suyos.items())
        if not any(len(x) > len(n) for nombres in suyos.values() for x in nombres):
            suyos = dict((d, x) for d, x in suyos.items() if n in x) or suyos
        return sorted(d for d in suyos if suyos[d])

    def _sin_enlace(self, dev):
        """Una interfaz que una captura vio caída y otra no: vale la posterior y, si no se sabe cuál es, la caída, con aviso, en
        cualquier orden de los archivos. Si pueden ser dos equipos, la hora no desmiente nada: vale la caída."""
        dudoso, detalles, avisos = dev.device_id in self.dudosos, self.detalles.get(dev.device_id, {}), []
        for k, vistas in (dev.oper_seen or {}).items():
            rec = dev.ifaces.get(k)
            vistas = [x for x in vistas if (k, x[2]) in detalles] or vistas   # pfSense: 'status:' dice más que las banderas
            apagadas = [x for x in vistas if x[1] == _ADMIN_DOWN]
            caidas = [x for x in vistas if oper_class(x[1]) in ('down', 'notconnect')]   # apagada a mano no cuenta (_oper_seen)
            if apagadas and 'estado_dell' in dev.flags:   # 'Down' de show interfaces status: Dell lo escribe también de una apagada
                vistas = [x for x in vistas if x[1] != 'notconnect']
                caidas = [x for x in caidas if x in vistas] or (apagadas if vistas == apagadas else [])
            if rec is None or rec['oper'] == 'err-disabled' or not caidas:
                continue
            otras = [x for x in vistas if x not in caidas]
            vivas = [x for x in caidas if dudoso or not any(_is_later(o, x) for o in otras)]
            contra = [x for x in otras if not any(_is_later(o, x) for o in caidas)]
            ref_, oper, admin = max(vivas or contra or caidas, key=_newest)[2:]
            admin = admin or ('' if rec['admin'] in ('down', 'disabled') else rec['admin'])
            if (rec['oper'], rec['admin']) != (oper, admin):
                rec.update({'status_ref': ref_, 'oper': oper, 'admin': admin, 'oper_detail': detalles.get((k, ref_), '')})
            if vivas and contra and not dudoso and (rec['ipv4'] or rec['nameif']):
                avisos.append('%s (%s)' % (rec['interface'], ', '.join('%s %s' % (x[2], x[1]) for x in (
                    max(vivas, key=_newest), max(contra, key=_newest)))))
        if avisos:
            self.warn('Device %s: the captures disagree on the status of %s%s, and which one is newer is not known: down is used'
                      % (dev.device_id, '; '.join(sorted(avisos)[:8]), ' and %d more' % (len(avisos) - 8) if len(avisos) > 8 else ''))

    # --- archivos ---
    def progress(self, i, n):
        """1.6.0 (D47): antes de leer el archivo i de n, «Procesando archivo i de n» si pasaron 5 s desde la última
        línea. La primera llamada (i = 1) solo marca el comienzo: una lectura de menos de 5 s no imprime nada. Con
        opts.quiet (selftest), nada. Solo conteos."""
        if getattr(self.opts, 'quiet', False):
            return
        now = _now()
        if self.progress_at is None:
            self.progress_at = now
        elif (now - self.progress_at).total_seconds() >= PROGRESS_SECONDS:
            print(PROGRESS_LINE % (i, n), flush=True)
            self.progress_at = now

    def process_file(self, info):
        numero = len(self.files)   # 1.6.1 (161-C): run_pipeline agrega info a files antes de llamar aquí
        try:
            st = os.stat(fs_path(info.path))
            info.size = st.st_size
            info.sha256 = sha256_file(info.path)
            ext = os.path.splitext(info.name)[1].lower()
            observe(self.opts, 'inicio_archivo', numero=numero, extension=ext, tamano=info.size, sha256=info.sha256)
            with open(fs_path(info.path), 'rb') as fh:
                head = fh.read(8)
            first = self.seen_sha256.get(info.sha256)
            if first is None or first.status != 'parsed' and not first.devices:
                # 1.8.0 (D-72): de uno que no se leyó no hay nada que duplicar: la copia .txt de un .csv omitido se lee
                self.seen_sha256[info.sha256], first = info, None
            handler = (getattr(self.opts, 'external_handlers', None) or {}).get(ext)
            if first is not None:
                # Mismo contenido que otro archivo: procesarlo de nuevo duplicaría registros del mismo equipo
                info.status = 'skipped_duplicate'
                info.message = 'Same content as %s (same SHA-256): not processed twice.' % first.name
            elif handler is not None:
                self.process_external(info, handler)
            elif head.startswith(b'{\\rtf'):
                if info.size > self.opts.max_file_mb * 1024 * 1024:
                    info.status, info.message = 'error', 'Exceeds --max-file-mb.'
                else:
                    extract_rtf(info)
                    info.kind = 'rtf'
                    if not any(t.strip() for t in info.docx_lines):
                        info.status = 'skipped_unsupported'
                        info.message = 'RTF without text.'
                    else:
                        FileProcessor(info, self).process()
                        info.status = 'parsed'
                        note = 'text extracted from RTF: line N is line N of the extracted text'
                        info.message = note + ('; ' + info.message if info.message else '')
                        if not info.devices:
                            info.status = 'skipped_unsupported'
                            info.message = ('RTF without device prompts or recognizable configuration. Paste each '
                                            'command with the device prompt (device# command).')
            elif head.startswith(OLE_SIGNATURE):
                info.status, info.message = 'skipped_protected', PROTECTED_MESSAGE
            elif ext in UNSUPPORTED_EXTENSIONS and ext != '.docx':
                info.status = 'skipped_unsupported'
                info.message = 'Unsupported format. ' + UNSUPPORTED_EXTENSIONS[ext]
            elif head.startswith(b'PK\x03\x04') and ext in ('.docx', '.docm'):
                if info.size > self.opts.max_file_mb * 1024 * 1024:
                    info.status, info.message = 'error', 'Exceeds --max-file-mb.'
                else:
                    extract_docx(info)
                    info.kind = 'docx'
                    bad = sum(t.count('�') + t.count('\x00') for t in info.docx_lines)
                    total = sum(len(t) for t in info.docx_lines) or 1
                    if bad / float(total) > 0.01:
                        info.status, info.message = 'skipped_corrupted', CORRUPTED_MESSAGE
                    else:
                        self.process_docx_fmc_tables(info)
                        FileProcessor(info, self).process()
                        info.status = 'parsed'
                        if not info.devices and not info.rows:
                            info.status = 'skipped_unsupported'
                            info.message = ('No device prompts, configuration or recognizable event tables. '
                                            'Paste each command with the device prompt (device# command).')
                        if info.images_ignored:
                            info.message = ((info.message + ' ') if info.message else '') + \
                                ('%d image(s) ignored: a screenshot is not processed; '
                                 'ask for the output as text.' % info.images_ignored)
            elif head.startswith(b'PK\x03\x04'):
                info.status = 'skipped_unsupported'
                info.message = 'Unsupported compressed or Office file. Export it as CSV or text (.txt).'
            elif ext == '.csv' and not sniff_text_file(info):
                info.status, info.message = 'skipped_corrupted', CORRUPTED_MESSAGE
            elif ext == '.csv':
                if not self.process_fmc_csv(info):
                    # 1.5.0 (D28): no pasa por el procesador de texto; files.csv solo lleva nombre, tamaño, huella,
                    # estado y el mensaje fijo (como el PDF que no es ACP)
                    info.status, info.message = 'skipped_unsupported', CSV_UNRECOGNIZED_MESSAGE
                    info.codec, info.encoding, info.line_endings = None, '', ''
            else:
                if info.size > self.opts.max_file_mb * 1024 * 1024:
                    info.status = 'error'
                    info.message = 'Exceeds --max-file-mb (%s MB); raise the limit if it is a legitimate output.' \
                        % self.opts.max_file_mb
                elif not sniff_text_file(info):
                    info.status, info.message = 'skipped_corrupted', CORRUPTED_MESSAGE
                else:
                    info.kind = 'text'
                    fp = FileProcessor(info, self)
                    fp.process()
                    info.status = 'parsed'
                    if not info.devices:
                        info.status = 'skipped_unsupported'
                        if fp.is_routerdb():
                            n = self.load_router_db(info)
                            info.status = 'parsed'
                            info.kind = 'rancid_router_db'
                            info.rows = n
                            info.message = ('RANCID router.db: %d inventory device(s) in '
                                            'rancid_inventory.csv (not a capture).' % n)
                        elif ext == '.xml':
                            info.message = ('XML without prompts or pfSense configuration (for example, an '
                                            'AnyConnect profile): not a device capture.')
                        else:
                            info.message = TEXT_WITHOUT_PROMPTS_MESSAGE   # 161-H: pipeline agrega el perfil
        except FatalError:
            raise
        except DamagedDocument:   # 1.6.0 (D41): docx o rtf ilegible, motivo fijo con instrucción
            info.status, info.message = 'skipped_corrupted', DAMAGED_DOCUMENT_MESSAGE
        except Exception as exc:  # se registra el tipo, nunca el contenido
            info.status = 'error'
            info.message = FILE_IN_USE_MESSAGE if isinstance(exc, PermissionError) else \
                'Error while processing the file (exception type: %s).' % type(exc).__name__
            referencia = observe(self.opts, 'error_archivo', numero=numero, excepcion=exc)   # 161-C: solo consola
            if referencia:
                self.file_refs[numero] = referencia
        if info.status != 'parsed':
            if not info.message:   # 1.6.0 (D25): todo archivo no procesado lleva su motivo (texto fijo)
                info.message = FILE_STATUS_REASONS.get(info.status, FILE_STATUS_REASON_DEFAULT)
            self.warn('File %s: %s' % (info.name, info.status))
        observe(self.opts, 'fin_archivo', numero=numero, estado=info.status, equipos=len(info.devices))
        info.docx_lines = None
        info.docx_tables = []

    def process_external(self, info, handler):
        """1.3.0: archivo cuya extensión tiene un manejador externo (p. ej. .pdf -> motor ACP).

        El manejador devuelve {'status', 'message', 'advertencias', 'carga', 'kind'}; sus advertencias van a
        run.warn (código 2) y la carga se guarda para write_outputs. Una excepción del manejador la captura
        process_file (se registra solo el tipo)."""
        if info.size > self.opts.max_file_mb * 1024 * 1024:
            info.status = 'error'
            info.message = 'Exceeds --max-file-mb (%s MB); raise the limit if it is a legitimate output.' \
                % self.opts.max_file_mb
            return
        res = handler.procesar(info.path, info.name) or {}
        status = res.get('status')
        info.status = status if status in ('parsed', 'skipped_unsupported', 'skipped_corrupted', 'error') else 'error'
        info.message = res.get('message') or ''
        info.kind = res.get('kind') or 'externo'
        for w in res.get('advertencias') or []:
            self.warn('File %s: %s' % (info.name, w))
        if info.status == 'parsed' and res.get('carga') is not None:
            self.external.append({'info': info, 'handler': handler, 'carga': res['carga'], 'outputs': []})

    def load_router_db(self, info):
        """router.db de RANCID: 'equipo;tipo;estado[;comentario]' (RANCID 3) o 'equipo:tipo:estado' (RANCID 2)."""
        n = 0
        for lineno, raw, _ended in iter_file_lines(info):
            text = raw.strip().lstrip('﻿')
            if not text or text.startswith('#'):
                continue
            parts = None
            # RANCID 3 separa con ';' y RANCID 2 con ':'; el comentario (cuarto campo) puede contener el otro
            # separador. El estado es cualquier palabra (up, down u otro que RANCID no recolecta).
            for sep in (';', ':'):
                cand = [x.strip() for x in text.split(sep, 3)]
                if len(cand) >= 3 and re.match(r'^[\w.:-]+$', cand[0]) and re.match(r'^[\w-]+$', cand[1]) and \
                        re.match(r'^[A-Za-z][\w-]*$', cand[2]):
                    parts = cand
                    break
            if parts is None:
                continue
            self.rancid_inventory.append({'host': parts[0], 'type': parts[1], 'state': parts[2].lower(),
                                          'comment': parts[3] if len(parts) > 3 else '',
                                          'format': 'rancid3' if sep == ';' else 'rancid2',
                                          'source_ref': ref(info.name, lineno)})
            n += 1
        return n

    def aggregate_fmc_rows(self, info, numbered_rows):
        """Agrega filas de eventos de conexión (CSV o tabla de Word) por la llave de flows.csv.

        numbered_rows produce (línea, lista_de_celdas). El encabezado se busca en las primeras 20
        filas no vacías y se mapea por nombre (sin distinguir mayúsculas, con alias), nunca por posición.
        Devuelve (mapa_de_columnas o None, columnas_encontradas, filas, equipos).
        """
        colmap = None
        first_cols = None
        header_norm = None
        rows = 0
        seen = 0
        devices = set()
        self.fmc_bad_rows = 0
        for line_num, row in numbered_rows:
            if not row or not any(c.strip() for c in row):
                continue
            if colmap is None:
                seen += 1
                norm = [c.strip().lstrip('﻿').strip().lower() for c in row]
                if first_cols is None:
                    first_cols = [c.strip().lstrip('﻿') for c in row]
                cm = {}
                for field, aliases in FMC_ALIASES.items():
                    for a in aliases:
                        if a in norm:
                            cm[field] = norm.index(a)
                            break
                if all(f in cm for f in FMC_REQUIRED):
                    colmap = cm
                    header_norm = norm
                elif seen >= 20:
                    break
                continue
            norm_row = [c.strip().lstrip('﻿').strip().lower() for c in row]
            if norm_row == header_norm:
                continue   # encabezado repetido (exportes concatenados)
            if len(row) != len(header_norm):
                self.fmc_bad_rows += 1   # comilla sin cerrar o fila corta: las columnas quedarían corridas
                continue
            rows += 1

            def get(field):
                idx = colmap.get(field)
                return row[idx].strip() if idx is not None and idx < len(row) else ''

            port, proto_port = parse_fmc_port(get('dst_port'))
            proto = parse_fmc_protocol(get('protocol')) or proto_port
            conns = to_int(get('connections'), 1) if 'connections' in colmap else 1
            device = get('device')
            devices.add(host_key(device))
            info.fmc_devices.update([device] if device else [])
            key = (device, get('src_zone'), get('dst_zone'), get('src_ip'), get('dst_ip'), proto,
                   port, get('action'), get('rule'))
            acc = self.flows.get(key)
            if acc is None:
                acc = self.flows[key] = {'connections': 0, 'initiator_bytes': 0, 'responder_bytes': 0,
                                         'first_seen': None, 'last_seen': None, 'apps': set(),
                                         'ref': ref(info.name, line_num)}
            acc['connections'] += conns if conns is not None else 1
            acc['initiator_bytes'] += to_int(get('initiator_bytes'), 0) or 0
            acc['responder_bytes'] += to_int(get('responder_bytes'), 0) or 0
            fs, ls = get('first_seen'), get('last_seen')
            if fs and (acc['first_seen'] is None or fs < acc['first_seen']):
                acc['first_seen'] = fs
            if ls and (acc['last_seen'] is None or ls > acc['last_seen']):
                acc['last_seen'] = ls
            if get('app'):
                acc['apps'].add(get('app'))
        self.fmc_lost_rows += self.fmc_bad_rows
        return colmap, first_cols, rows, devices

    def process_docx_fmc_tables(self, info):
        """Tablas de Word con encabezado de eventos de conexión del FMC: se agregan como flujos.

        Sus líneas se vacían del texto (conservando la numeración) para no tratarlas como salida de CLI.
        No validado con un reporte real (no hay muestra): ver supuestos. 1.8.0: una fila con celdas combinadas no se lee, y se
        avisa: a lo ancho faltan columnas; a lo alto, la celda llega vacía donde un evento siempre trae un valor.
        """
        total = lost = 0
        for start, rows in getattr(info, 'docx_tables', []):
            numbered = [(start + i + 1, cells) for i, cells in enumerate(rows)]
            probe = [(n, c) for n, c in numbered[:20]]
            colmap, _cols, _r, _d = self.aggregate_fmc_rows_probe(probe)
            if colmap is None:
                continue
            merged = [n for n, c in numbered if len(c) > max(colmap.values()) and any(x.strip() for x in c) and
                      any(f in colmap and not c[colmap[f]].strip() for f in FMC_NEVER_EMPTY)]
            _cm, _fc, n, devices = self.aggregate_fmc_rows(info, [x for x in numbered if x[0] not in merged])
            self.fmc_lost_rows += len(merged)
            total += n
            lost += len(merged) + self.fmc_bad_rows
            info.devices |= set(d for d in devices if d)
            for i in range(len(rows)):
                info.docx_lines[start + i] = ''
        if total:
            self.flow_rows_in += total
            info.rows += total
            info.message = (info.message + ' ' if info.message else '') + \
                'FMC connection event table(s): %d rows (validated=no).' % total
        if lost:
            info.message = (info.message + ' ' if info.message else '') + \
                ('%d row(s) of the FMC event tables skipped because of merged or missing cells; export the events as CSV.' % lost)
            self.warn('File %s: %d row(s) of an FMC event table skipped because of merged or missing cells' % (info.name, lost))
        return total

    @staticmethod
    def aggregate_fmc_rows_probe(numbered_rows):
        """Solo detecta si hay un encabezado de eventos de conexión (sin agregar nada)."""
        for _n, row in numbered_rows:
            norm = [c.strip().lower() for c in row]
            cm = {}
            for field, aliases in FMC_ALIASES.items():
                for a in aliases:
                    if a in norm:
                        cm[field] = norm.index(a)
                        break
            if all(f in cm for f in FMC_REQUIRED):
                return cm, None, 0, None
        return None, None, 0, None

    def process_fmc_csv(self, info):
        """CSV del FMC en flujo: agrega por llave sin cargar el archivo completo.

        Devuelve False si el archivo no tiene el encabezado de eventos de conexión (se omite sin
        procesarlo como texto, D28). Los mensajes nunca citan celdas de la entrada (ROB-01)."""
        with open(fs_path(info.path), 'rb') as fb:
            head = fb.read(65536).decode(info.codec, 'replace')
        first = next((x for x in head.splitlines() if x.strip()), '')
        delim = ','
        if first.count(';') > first.count(',') and first.count(';') >= 2:
            delim = ';'
        elif first.count('\t') > first.count(',') and first.count('\t') >= 2:
            delim = '\t'
        csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))   # una celda de más de 128 KB no detiene el archivo
        with open(fs_path(info.path), 'rb') as fb:
            tw = io.TextIOWrapper(fb, encoding=info.codec, errors='replace', newline='')
            colmap, _first_cols, rows, devices = self.aggregate_fmc_rows(info, filas_csv(tw, delim))
        if colmap is None:
            return False
        info.status = 'parsed'
        info.kind = 'fmc_connection_events'
        info.rows = rows
        info.devices |= set(d for d in devices if d)
        self.flow_rows_in += rows
        info.message = 'fmc_connection_events: %d rows' % rows
        if delim != ',':
            info.message += ' (delimiter %s)' % ('semicolon' if delim == ';' else 'tab')
        if self.fmc_bad_rows:
            info.message += ('; %d row(s) skipped because their number of columns differs from the header '
                             '(unclosed quote or incomplete row)' % self.fmc_bad_rows)
            self.warn('File %s: %d FMC CSV row(s) skipped because of shifted columns'
                      % (info.name, self.fmc_bad_rows))
        return True
