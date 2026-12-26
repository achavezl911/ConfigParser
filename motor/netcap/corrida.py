# -*- coding: utf-8 -*-
"""Clase Run: estado de una corrida completa"""

import collections
import csv
import datetime
import io
import os
import re
import sys

from .constantes import (CORRUPTED_MESSAGE, DAMAGED_DOCUMENT_MESSAGE, FILE_STATUS_REASONS, FILE_STATUS_REASON_DEFAULT,
                         FatalError, CSV_UNRECOGNIZED_MESSAGE, OLE_SIGNATURE, PROTECTED_MESSAGE,
                         TEXT_WITHOUT_PROMPTS_MESSAGE, UNSUPPORTED_EXTENSIONS, WARNING_PREFIX)
from .copias import elegir_copias
from .util import fs_path, host_key, observe, ref, sha256_file, to_int
from .entradas import DamagedDocument, extract_docx, extract_rtf, iter_file_lines, sniff_text_file
from .redaccion.candidatos import _candidate_shape
from .parsers.fmc_csv import FMC_ALIASES, FMC_REQUIRED, filas_csv, parse_fmc_port, parse_fmc_protocol
from .segmentacion import FileProcessor


# 1.6.0 (D47): avance en consola mientras se leen las entradas
PROGRESS_SECONDS = 5
PROGRESS_LINE = 'Processing file %d of %d'
# De qué hora salió que una configuración es más nueva; los demás motivos no son una hora
RELOJES = ('Last configuration change', 'show clock', 'file order (no comparable Last configuration change)')
CONFIG_KIND_TEXT = {'completa': 'full', 'filtrada': 'filtered'}   # tipo de la configuración reemplazada (texto)


def _now():
    """Hora del avance (D47). Es un nombre de este módulo para que las pruebas simulen el reloj."""
    return datetime.datetime.now(datetime.timezone.utc)


# =============================================================================
# ORQUESTACIÓN DE LA CORRIDA
# =============================================================================

class Run(object):
    """Estado de una corrida: archivos, equipos consolidados, flujos y bitácora."""

    def __init__(self, opts):
        self.opts = opts
        self.include_raw = bool(opts.include_raw)
        self.raw_candidates_redacted = 0   # 1.2.5: candidatos redactados solo en raw_sanitized/
        self.registry = collections.OrderedDict()
        self.seen_sha256 = {}   # SHA-256 -> primer archivo con ese contenido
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

    def log(self, msg):
        self.logs.append(msg)

    def warn(self, msg):
        self.logs.append(WARNING_PREFIX + msg)
        self.warnings += 1

    def registry_merge(self, device_id, dev, display):
        if device_id in self.registry:
            reg = self.registry[device_id]
            n0 = len(reg.config_conflicts)
            reg.merge(dev)
            for c in reg.config_conflicts[n0:]:
                self.avisar_reemplazo(device_id, c)
        else:
            dev.device_id = device_id
            dev.dedupe_lists()
            self.registry[device_id] = dev
        if display:
            self.display_names.setdefault(device_id, display)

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
        """Con todos los archivos leídos y antes de evaluar: qué captura vale de cada comando (copias.elegir_copias)."""
        for device_id in sorted(self.registry):
            elegir_copias(self, self.registry[device_id], lambda dev, parte: hallazgos(self, dev, parte))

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
            if first is None:
                self.seen_sha256[info.sha256] = info.name
            handler = (getattr(self.opts, 'external_handlers', None) or {}).get(ext)
            if first is not None:
                # Mismo contenido que otro archivo: procesarlo de nuevo duplicaría registros del mismo equipo
                info.status = 'skipped_duplicate'
                info.message = 'Same content as %s (same SHA-256): not processed twice.' % first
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
            info.message = 'Error while processing the file (exception type: %s).' % type(exc).__name__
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
        No validado con un reporte real (no hay muestra): ver supuestos.
        """
        total = 0
        for start, rows in getattr(info, 'docx_tables', []):
            numbered = [(start + i + 1, cells) for i, cells in enumerate(rows)]
            probe = [(n, c) for n, c in numbered[:20]]
            colmap, _cols, _r, _d = self.aggregate_fmc_rows_probe(probe)
            if colmap is None:
                continue
            _cm, _fc, n, devices = self.aggregate_fmc_rows(info, numbered)
            total += n
            info.devices |= set(d for d in devices if d)
            for i in range(len(rows)):
                info.docx_lines[start + i] = ''
        if total:
            self.flow_rows_in += total
            info.rows += total
            info.message = (info.message + ' ' if info.message else '') + \
                'FMC connection event table(s): %d rows (validated=no).' % total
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
