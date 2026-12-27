# -*- coding: utf-8 -*-
"""Options, run_pipeline, write_outputs y manifiesto"""

import collections
import ipaddress
import json
import os
import re
import shutil
import xml.parsers.expat

from .constantes import (IP_PSEUDONYMIZED, IP_REAL, NOT_WRITTEN_MESSAGE, SECRET_FILES_HEAD, SECRET_NOTIFY, SECRET_UNATTRIBUTED,
                         SECRET_WHAT_TO_DO, UNKNOWN_DOMAIN, WARNING_PREFIX, FatalError, __version__)
from .esquema import TABLE_COLUMNS
from .util import fs_path, observe, program_sha256, safe_name, sha256_file, with_retries
from .entradas import FileInfo, discover_inputs
from .seudonimizacion import Pseudonymizer
from .redaccion.contexto import NUMEROS, es_de_verdad, nombre_no, tapar_archivo
from .redaccion.crudo import raw_block_secret_reason
from .redaccion.depuracion import SECRET_MIN_LEN, _weak_secret_shape, build_scrubber, scrub_text
from .redaccion.autochequeo import SecretValueCheck
from .dominios import DomainResolver
from .fabricantes import load_manuf
from . import resguardo
from .modelo import DeviceData, determine_platform
from .corrida import Run
from .politicas.acp import ACP_PLATFORM, _acp_note, register_acp_policies
from .consolidacion import finalize_device
from .verificaciones.edgeos_modelo import _role_key
from .verificaciones.eventos import flow_rows, nombres_de_reglas
from .verificaciones.motor import evaluate_checks, hallazgos_de
from .analisis import (annotate_lifecycle, build_segmentation, build_topology, clock_offsets, config_saves,
                       diagram_ospf, diagram_ospf_areas, interface_rates, interface_vrfs, load_lifecycle,
                       mirror_sessions, syslog_paths)
from .comandos_faltantes import missing_commands_text
from .perfil import profile_file
from .comparacion import _read_previous_tables
from .tablas import build_tables
from .salidas.exportador import Exporter, prepare_output, write_fatal, write_zip
from .salidas.reportes import (TABLE_DESCRIPTIONS, config_sanitized_files, diagram_flows, diagram_topology,
                               extra_reports, leeme_revision, report_cobertura, report_device, report_flujos,
                               report_hallazgos, report_resumen, report_segmentacion)
from .salidas.xlsx import build_xlsx, validate_xlsx
from .salidas.html import build_html_report, validate_html


# =============================================================================
# CORRIDA COMPLETA
# =============================================================================

class Options(object):
    """Opciones de una corrida (equivalentes a la línea de comandos)."""

    def __init__(self, inputs, output, zones=None, networks=None, pseudonymize=False, pseudo_key_file=None,
                 include_raw=False, overwrite=False, max_file_mb=500, quiet=False, logo=None, org_label='',
                 project_label='', diff=None, lifecycle=None, stale_days=7, bgp_drops=10, clock_skew=300,
                 inject_secret_for_test=False, run_time=None, external_handlers=None, manifest_extra=None,
                 observer=None, retry_wait=None, file_stamp=None, manuf=None):
        # 1.3.0: {extensión: manejador} (p. ej. {'.pdf': ManejadorACP}); sin manejadores, igual que la 1.2.5
        self.observer = observer   # ConfigParser 1.6.1 (161-C): util.OBSERVER_EVENTS; sin observador, igual
        self.retry_wait = retry_wait   # ConfigParser 1.6.1 (W-07): util.with_retries; sin ella, un solo intento
        self.external_handlers = dict(external_handlers or {})
        self.manifest_extra = dict(manifest_extra or {})   # 1.3.0: claves que agrega el producto al manifiesto
        self.run_time = run_time  # solo pruebas: hora de corrida fija (determinismo)
        self.file_stamp = file_stamp   # ConfigParser 1.8.0 (180-A): sello del nombre del Excel; sin él, la hora UTC
        self.logo = logo
        self.org_label = org_label or ''
        self.project_label = project_label or ''
        self.diff = diff
        self.lifecycle = lifecycle
        self.manuf = manuf   # ConfigParser 1.8.0 (R-12): lista de fabricantes por prefijo de MAC
        self.stale_days = stale_days
        self.bgp_drops = bgp_drops
        self.clock_skew = clock_skew
        self.inject_secret_for_test = inject_secret_for_test  # solo pruebas (no hay opción de línea de comandos)
        self.inputs = list(inputs)
        self.output = output
        self.zones = zones
        self.networks = networks
        self.pseudonymize = pseudonymize
        self.pseudo_key_file = pseudo_key_file
        self.include_raw = include_raw
        self.overwrite = overwrite
        self.max_file_mb = max_file_mb
        self.quiet = quiet


def _load_pseudo_key(opts):
    if not opts.pseudonymize:
        return None
    if opts.pseudo_key_file:
        if not os.path.isfile(fs_path(opts.pseudo_key_file)):
            raise FatalError('--pseudo-key-file does not exist.')
        with open(fs_path(opts.pseudo_key_file), 'r', encoding='utf-8') as fh:
            txt = fh.read().strip()
        if not re.match(r'^[0-9a-fA-F]{32,128}$', txt):
            raise FatalError('--pseudo-key-file must contain the key in hexadecimal (pseudonym_key.txt file).')
        return bytes(bytearray.fromhex(txt))
    return os.urandom(32)


def run_pipeline(opts):
    """Ejecuta la corrida completa y devuelve el objeto Run (con exit_code)."""
    run = Run(opts)
    NUMEROS.clear()
    if not opts.inputs:
        raise FatalError('--input is missing.')
    if not opts.output:
        raise FatalError('--output is missing.')
    if opts.logo and not os.path.isfile(fs_path(opts.logo)):
        raise FatalError('--logo does not exist.')
    for name, val, minimum in (('--max-file-mb', opts.max_file_mb, 0), ('--stale-days', opts.stale_days, 0),
                               ('--bgp-drops', opts.bgp_drops, 0), ('--clock-skew', opts.clock_skew, 0)):
        if val is not None and (val < minimum or (name == '--max-file-mb' and val == 0)):
            raise FatalError('%s must be %s.' % (name, 'greater than 0' if name == '--max-file-mb' else
                                                 'greater than or equal to 0'))
    zones = DomainResolver.load_zones(opts.zones)
    nets = DomainResolver.load_networks(opts.networks)
    run.resolver = DomainResolver(zones, nets)
    key = _load_pseudo_key(opts)
    run.pseudo_key = key   # 1.4.0: device_id de los equipos virtuales ACP sin IPv4 reales
    run.lifecycle = load_lifecycle(opts.lifecycle)
    run.vendors = load_manuf(opts.manuf)
    run.prev_tables = Exporter.read_back(_read_previous_tables(opts.diff)) if opts.diff else None   # D-150
    omitted = []   # 1.8.0 (D-70): ocultos, enlaces y carpetas que no se dejan abrir
    inputs = discover_inputs(opts.inputs, opts.output, omitted, tapar_archivo)
    prepare_output(opts.output, opts.overwrite)
    opts.output_prepared = True
    run.observer_file = observe(opts, 'carpeta', carpeta=opts.output)   # 161-C
    for i, (name, path) in enumerate(inputs, 1):
        run.progress(i, len(inputs))   # 1.6.0 (D47)
        info = FileInfo(name, path)
        run.files.append(info)
        run.process_file(info)
        profile_file(run, info, i)   # 1.6.1 (161-H): perfil de un texto sin prompts
        # EN-B3: después del perfil, con el estado final (el modo script puede dejarlo parsed)
        run.log('File %s: %s, %d device(s)' % (info.name, info.status, len(info.devices)))
        for text in info.unread:   # 1.8.0 (D-69): parte de un Word o RTF que no se leyó
            if text not in info.message:
                info.message = (info.message + ' ' if info.message else '') + text
            run.warn('File %s: %s' % (info.name, text))
    for info in omitted:   # después de los leídos: no cambian su número
        run.files.append(info)
        run.warn('File %s: %s. %s' % (info.name, info.status, info.message))
    run.elegir_copias(hallazgos_de)   # 1.8.0 (M2)
    _policies(run)   # 1.4.0: D12, D13 y un equipo virtual por política ACP evaluada
    devices = [run.registry[k] for k in sorted(run.registry)]
    # 1.8.0 (C-18): lo que falla en un equipo no detiene a los demás (resguardo); lo que tapa claves o escribe la entrega, sí
    for dev in devices:
        if not resguardo.por_equipo(run, resguardo.CONSOLIDAR, dev.device_id, finalize_device, run, dev)[0]:
            _complete(run, dev)
    _each(run, resguardo.RELOJ, clock_offsets, devices)
    _each(run, resguardo.GUARDADO, config_saves, devices)   # 1.8.0 (R-10)
    _vrfs(run, devices)   # 1.8.0 (R-06)
    _each(run, resguardo.SYSLOG, syslog_paths, devices)   # 1.8.0 (R-09)
    _each(run, resguardo.TASAS, interface_rates, devices)   # 1.8.0 (R-11)
    _each(run, resguardo.ESPEJO, mirror_sessions, devices)   # 1.8.0 (R-11)
    _each(run, resguardo.CICLO, annotate_lifecycle, devices)
    flows = _flows(run, devices)
    findings, finding_items, coverage = evaluate_checks(run, devices, flows)
    coverage = resguardo.asentar(run, devices, finding_items, coverage, _compared(devices))
    run.finding_items = finding_items
    whole = resguardo.enteros(run, devices)
    topology = resguardo.entre_equipos(run, resguardo.TOPOLOGIA, lambda ds: build_topology(run, ds), whole, [])
    seg = resguardo.entre_equipos(run, resguardo.SEGMENTACION, lambda ds: build_segmentation(run, ds, flows), whole, [])
    hide_candidates(run)
    tables = _tables(run, devices, flows, findings, coverage, topology, seg)
    run.tables = tables
    run.findings = findings
    run.finding_items = finding_items
    run.coverage = coverage
    run.devices = devices
    unparsed = sum(1 for c in tables['commands'] if c['status'] in ('unparsed', 'truncated', 'parser_error'))
    skipped = sum(1 for f in run.files if f.status != 'parsed')
    write_outputs(run, opts, key, devices, tables)
    if run.secret_scan.get('result') != 'ok':
        run.exit_code = 3
    elif skipped or unparsed or run.warnings:
        run.exit_code = 2
    else:
        run.exit_code = 0
    return run


# --- pasos resguardados (1.8.0, C-18; docs/ARQUITECTURA.md §21.17) ---

def _each(run, step, function, devices):
    """Un paso que recorre los equipos por su cuenta: uno a la vez."""
    for dev in devices:
        resguardo.por_equipo(run, step, dev.device_id, function, run, [dev])


def _policies(run):
    """register_acp_policies. Si una política falla, las demás se registran igual y el archivo de esa dice que no se evaluó."""
    external = run.external
    ids, before = set(run.registry), [(e, e['info'].message, set(e['info'].devices)) for e in external]

    def undo():
        for did in [k for k in run.registry if k not in ids]:
            del run.registry[did]
            run.display_names.pop(did, None)
        for e, message, devices in before:
            e.pop('evaluacion', None)
            e['info'].message, e['info'].devices = message, set(devices)
        run.acp_status = []

    def register(chosen):
        run.external = chosen
        try:
            register_acp_policies(run)
        finally:
            run.external = external
    _res, bad, first = resguardo.repartir(register, external, undo)
    if first is not None:
        bad = [(e, first) for e in external if getattr(e['handler'], 'politicas', None) is not None]
        if not bad:
            resguardo.anotar(run, resguardo.POLITICAS, None, first)
    for e, exc in bad:
        resguardo.anotar(run, resguardo.POLITICAS, None, exc, 'File %s' % e['info'].name)
        e['evaluacion'] = 'not evaluated: ' + resguardo.MOTIVO_INTERNO
        _acp_note(e['info'], 'policy not evaluated: ' + resguardo.MOTIVO_INTERNO)
        run.acp_status.append((e['info'].name, '', e['evaluacion']))


def _complete(run, dev):
    """Lo que las verificaciones, las tablas y los reportes leen de todo equipo, en uno que finalize_device dejó a medias."""
    if getattr(dev, 'acp', None) is not None:
        platform = ACP_PLATFORM
    else:
        platform = resguardo.por_equipo(run, resguardo.CONSOLIDAR, dev.device_id, determine_platform, dev)[1] or 'unknown'
    for name, value in (('platform', platform), ('hostname', run.display_names.get(dev.device_id) or dev.device_id),
                        ('model', ''), ('sw_version', ''), ('lina_version', ''), ('serials', []),
                        ('config_complete', 'config_complete' in dev.flags)):
        if not hasattr(dev, name):
            setattr(dev, name, value)
    for rec in dev.ifaces.values():
        rec.setdefault('domain', UNKNOWN_DOMAIN)
        rec.setdefault('domain_source', '')


def _vrfs(run, devices):
    """interface_vrfs dice además, una vez, las VRF de --zones que no vio en ningún equipo: va con todos juntos. Repetirlo da lo
    mismo; al repetir, solo queda lo que dijo la última vez."""
    lines = len(run.logs)
    resguardo.entre_equipos(run, resguardo.VRF, lambda ds: interface_vrfs(run, ds), devices,
                            antes=lambda: run.logs.__delitem__(slice(lines, None)))


def _compared(devices):
    """¿Esa verificación compara a esos dos equipos? RT-03, a todos los reales; MG-08, a los EdgeOS del mismo rol."""
    known = dict((dev.device_id, dev) for dev in devices)

    def compared(check, did, other):
        platform = getattr(known.get(other), 'platform', 'unknown')
        if check == 'MG-08':
            return platform in ('edgeos', 'unknown') and _role_key(did) == _role_key(other)
        return platform != ACP_PLATFORM
    return compared


def _flows(run, devices):
    """flow_rows. Si falla, ningún equipo con eventos, ni la política de un PDF, tiene evaluado lo que sale de ellos."""
    try:
        return flow_rows(run, nombres_de_reglas(run.registry.values()))
    except resguardo.DETIENEN:
        raise
    except Exception as exc:
        with_events = set(run.equipo_de(key[0]) for key in run.flows) | set(
            dev.device_id for dev in devices if getattr(dev, 'acp', None) is not None)
        resguardo.anotar(run, resguardo.FLUJOS, sorted(with_events), exc)
        return []


def _tables(run, devices, *data):
    """build_tables. De un equipo cuyos datos la hacen fallar solo van su identificación, sus comandos, sus redacciones, sus
    hallazgos y su cobertura. Si no es por un equipo, no hay entrega."""
    def build(some):
        return build_tables(run, some, *data)

    def compared(tables):
        if tables.get('changes'):
            policies = [r['device_id'] for r in run.prev_tables.get('devices') or () if r.get('platform') == ACP_PLATFORM]
            resguardo.cambios(run, tables, lambda name: scrub_text(run, name), policies)
        return tables
    res, bad, first = resguardo.repartir(build, devices)
    if not bad and first is None:
        return compared(res)
    if not bad:
        raise first
    short = {}
    for dev, exc in bad:
        resguardo.anotar(run, resguardo.TABLAS, dev.device_id, exc)
        run.rule_views[dev.device_id] = []
        short[dev.device_id] = alone = DeviceData()
        for name in ('device_id', 'hostname', 'platform', 'model', 'sw_version', 'lina_version', 'serials', 'config_complete',
                     'source_files', 'commands', 'redactions'):
            setattr(alone, name, getattr(dev, name))
    return compared(build([short.get(dev.device_id, dev) for dev in devices]))


def _output_desc(rel, tables, external=None):
    for e in external or []:
        if rel in e['outputs']:
            return '', 'Excel workbook of %s: %s' % (e['info'].name, '; '.join('%s: %s' % kv for kv in
                                                                      e['handler'].describir(e['carga'])))
    name = rel.split('/')[-1].rsplit('.', 1)[0]
    if rel == 'missing_commands.txt':   # 1.6.1 (TX-01): por nombre exacto, antes de la regla general de .txt
        return '', 'list of the missing read-only commands'
    if rel.startswith('raw_sanitized/'):
        return '', ('metadata of the redacted raw output' if rel.endswith('.meta.json') else 'redacted raw output')
    if rel.startswith('tables/'):
        return len(tables.get(name, [])), TABLE_DESCRIPTIONS.get(name, '')
    if rel.startswith('reports/'):
        return '', 'report'
    if rel.startswith('devices/'):
        return '', 'documentation per device'
    if rel.startswith('configs_sanitized/'):
        return '', ('metadata of the redacted configuration' if rel.endswith('.meta.json')
                    else 'redacted configuration (line N = line N of the source)')
    if rel.startswith('diagrams/'):
        return '', 'Graphviz diagram'
    if rel.endswith('.xlsx'):
        return '', 'Excel workbook with all the tables'
    if rel.endswith('.html'):
        return '', 'printable report'
    return '', 'redacted raw output'


def _secret_failure(run, ex, leaks, checker, overflow=False):
    """Fuga detectada: no hay paquete; se borra export/ y se informa archivo, línea, tipo y longitud.

    La bitácora se reescribe sin ninguna línea que contenga un valor registrado (S-07)."""
    shown = ['%s:%d (type %s, length %d)' % (f, ln, t, n) for f, ln, t, n, _v in leaks[:200]]
    if overflow:
        shown = ['more than %d possible secrets in the source: the check cannot be guaranteed'
                 % Run.SECRET_REGISTRY_CAP]
    run.secret_scan = {'result': 'fallo', 'hits': shown}
    run.secret_scan.update(checker.summary())
    shutil.rmtree(fs_path(ex.export_dir), ignore_errors=True)
    for name in ('export.zip', 'export.zip.sha256'):
        p = os.path.join(ex.outdir, name)
        if os.path.isfile(fs_path(p)):
            os.remove(fs_path(p))
    run.log('Secret check FAILED (%d match(es)); export/ was deleted and no package was created.'
            % (len(leaks) if not overflow else 0))
    for h in shown:
        run.log('  secret value in ' + h if not overflow else '  ' + h)
    run.secret_scan['guidance'] = _secret_guidance(run, leaks, checker, overflow)
    for line in run.secret_scan['guidance']:
        run.log(line)
    safe = []
    for line in run.logs:
        safe.append('[line omitted: it contained a secret value]' if checker.contains_value(line) else line)
    ex.local('run.log', '\n'.join(['netcap_parser %s' % __version__] + safe) + '\n')


def _secret_guidance(run, leaks, checker, overflow):
    """1.6.0 (D46): líneas que siguen a las coincidencias en la consola y en run.log (solo nombres y conteos).

    Se calculan sobre todas las coincidencias, no sobre las 200 mostradas. Una coincidencia se atribuye a un archivo
    de entrada solo por line_maps (la posición de la fuente, como la decide el autochequeo) o por el origen único de
    una salida de manejador externo; cualquier otra (tablas, reportes, Excel, HTML, manifiesto, local_only/) queda sin
    archivo atribuible, y también la de un archivo cuyo nombre contiene un valor registrado (no se puede mostrar)."""
    if overflow:
        return [SECRET_NOTIFY]
    external = {}
    for e in run.external:
        for rel in e['outputs']:
            external[rel] = e['info'].name
    found = set()
    loose = 0
    for rel, line, _t, _n, _v in leaks:
        pos = checker._source_pos(rel, line)
        src = pos[0] if pos is not None else external.get(rel.split('!')[0])
        if src is None or checker.contains_value(src):
            loose += 1
        else:
            found.add(src)
    names = [f.name for f in run.files if f.name in found]
    names += sorted(found - set(names))
    out = [SECRET_FILES_HEAD % len(names)] + ['  - %s' % n for n in names]
    out.append(SECRET_UNATTRIBUTED % loose if loose else SECRET_WHAT_TO_DO)
    return out


def hide_candidates(run):
    """1.6.1: qué se hace en el resto del paquete con lo que solo se parece a una clave. Lo que no puede ser un nombre se
    depura en todas partes, salvo que la fuente lo use de nombre (de un objeto, una lista, una interfaz, un equipo o un
    usuario). Lo que sí puede serlo ('KEY NORTE') y solo está junto a la palabra clave en la salida de un comando se tapa en
    todas las salidas y, si estaba en alguna, se avisa (código 2, candidates_warning): el autochequeo lo tomaría por una
    fuga y no habría paquete. Si también está en otra parte de la fuente, ya es un texto común."""
    politica = _nombres_de_politica(run)
    conocidos = _nombres_conocidos(run) + '\n'.join(politica)
    for v in sorted(run.lejanos):   # lo que se tapó lejos de la palabra clave y es una clave, también en el resto
        if es_de_verdad(v) and v not in conocidos:
            for name, lineno in run.lejanos[v]:
                run.note_secret(v, 'candidate', name, lineno, strict=True)
    cands = [v for v in run.name_candidates if v in run.secret_candidates and v not in run.secret_values and
             len(v) >= SECRET_MIN_LEN and not _weak_secret_shape(v)]
    checker = SecretValueCheck(run)
    dudosos = [v for v, e in run.secret_values.items() if e['type'] == 'candidate']
    # Un nombre de la política se conserva si solo el PDF lo dio por clave; lo que una captura anunció como clave se tapa
    pdfs = set(e['info'].name for e in run.external)
    de_politica = set(v for v in set(dudosos) & set(politica) if all(f in pdfs for f, _ln in run.secret_values[v]['refs']))
    for v in set(checker.nombres(dudosos, cands)) | de_politica:
        run.secret_values.pop(v)
        run.secret_candidates.pop(v, None)
    run.candidates_hidden = sorted(set(cands) - checker._found_elsewhere(cands))
    # De las demás se avisa solo si no tienen forma de nombre ('Torre2Norte' sí avisa; 'BODEGA01' y 'Girasol2031', no)
    run.lejanos = {v: refs for v, refs in run.lejanos.items() if v not in run.secret_values and nombre_no(v) and not es_de_verdad(v)}


def _nombres_conocidos(run):
    """Los nombres de archivos, equipos, modelos y vecinos, en un solo texto."""
    out = [f.name for f in run.files]
    for dev in run.registry.values():
        out += [dev.device_id, dev.model] + [h for _s, h in dev.hostnames]
        out += [n[k] for n in dev.neighbors for k in ('neighbor_id', 'remote_name', 'remote_platform')]
    return ''.join('%s\n' % x for x in out if x)


def _nombres_de_politica(run):
    """Los nombres que da el manejador de cada política (reglas, objetos, grupos, zonas), enteros y por palabras."""
    out = [x for e in run.external for x in getattr(e['handler'], 'nombrados', lambda carga: ())(e['carga']) if x]
    return out + [w for x in out for w in x.split()]


def candidates_warning(run):
    """El aviso de los candidatos que hide_candidates tapó en alguna salida, con su lugar en la fuente; '' si no hubo."""
    refs = sorted(set(x for v in run.candidates_used for x in run.name_candidates[v]))
    if not refs:
        return ''
    return scrub_text(run, '%d word(s) next to a keyword (key, password, secret...) could be part of a name or a secret; '
                      'replaced by <REDACTED:candidate> in the whole package: %s%s' % (
                          len(run.candidates_used), ', '.join('%s:%d' % x for x in refs[:20]), '...' if refs[20:] else ''))


def write_outputs(run, opts, key, devices, tables):
    pseudo = Pseudonymizer(key) if key is not None else None
    if pseudo is not None:   # 1.8.0 (D-152): antes de escribir nada
        pseudo.learn(tables, [f.name for f in run.files] + [d.device_id for d in devices])
    build_scrubber(run)
    observe(opts, 'depuracion', depurar=_observer_scrub(run))   # 161-C
    run.as_in_package = external_transform(run, pseudo)   # 1.8.0: los nombres de cli.warning_lines
    ex = Exporter(opts.output, pseudo, scrub=lambda t, xml: scrub_text(run, t, xml))
    write_external(run, ex, pseudo)   # 1.3.0: primero, para que los reportes citen sus archivos de salida
    # 1.8.0 (D-151, D-152): un nombre por equipo, el mismo en devices/, configs_sanitized/, raw_sanitized/ y report.html
    run.file_names = ex.names.assign('devices', [d.device_id for d in devices])
    ex.text('reports/summary.md', report_resumen(run, tables, devices))
    ex.text('reports/findings.md', report_hallazgos(tables))
    ex.text('reports/coverage.md', report_cobertura(run, tables, devices))
    ex.text('reports/segmentation.md', resguardo.con_nota(
        run, report_segmentacion(tables), resguardo.COPIAS, resguardo.CONSOLIDAR, resguardo.VRF, resguardo.POLITICAS,
        resguardo.VISTAS, resguardo.FLUJOS, resguardo.SEGMENTACION))
    ex.text('reports/flows.md', resguardo.con_nota(run, report_flujos(tables), resguardo.FLUJOS))
    for rel, text in extra_reports(run, tables, devices):
        ex.text(rel, text)
    if tables['flows']:
        ex.text('diagrams/flows.dot', diagram_flows(tables))
    if any(e['via'] != 'lsdb' for e in tables['topology_edges']):   # 1.5.0: las aristas de la LSDB no entran
        ex.text('diagrams/topology.dot', diagram_topology(tables, devices))
    ospf_dot = diagram_ospf(run, tables)
    if ospf_dot:
        ex.text('diagrams/ospf_graph.dot', ospf_dot)
    for area, text in diagram_ospf_areas(tables, devices):   # 1.5.0 (D29): un DOT por área
        # el área punteada (0.0.0.5) se seudonimiza en el nombre igual que en el contenido
        ex.text('diagrams/ospf_area_%s.dot' % safe_name(pseudo.apply(area) if pseudo is not None else area), text)
    missing = missing_commands_text(run, devices, tables)
    if missing:
        ex.text('missing_commands.txt', missing)
    for dev in devices:
        dev_src = next(iter(dev.source_files)) if len(dev.source_files) == 1 else None
        dev_name = run.file_names[dev.device_id]
        ex.text('devices/%s.md' % dev_name, report_device(run, dev, tables), source=dev_src)
        metas = []
        for name, text, meta in config_sanitized_files(dev):
            name = dev_name + name[len(safe_name(dev.device_id)):]   # conserva el __2 de la segunda configuración
            meta['sanitized_file'] = 'configs_sanitized/%s.txt' % name
            ex.text('configs_sanitized/%s.txt' % name, text, source=meta['source_file'])
            run.line_maps['configs_sanitized/%s.txt' % name] = (meta['source_file'], None)
            metas.append(meta)
        if metas:
            run.config_metas.extend(dict(m, device_id=dev.device_id) for m in metas)
            ex.text('configs_sanitized/%s.meta.json' % dev_name,
                    json.dumps({'device_id': dev.device_id, 'files': metas}, indent=2, ensure_ascii=False,
                               sort_keys=True) + '\n', source=dev_src)
        if opts.include_raw:
            raw_names = ex.names.assign('raw_sanitized/' + dev_name, [b[0] for b in dev.raw_blocks])
            for file_name, start, end, cmd, lines, tech_why in dev.raw_blocks:
                body = ['# %s - %s, lines %s-%s - command: %s' % (dev.device_id, file_name, start, end, cmd)]
                # 1.6.1: el nombre del archivo de entrada puede traer una clave (SafeNames la tapa)
                rel = ex.names.path('raw_sanitized/%s/%s_%s.txt' % (dev_name, raw_names[file_name], start))
                why = tech_why or raw_block_secret_reason(cmd)   # 1.6.0 (D23): motivo fijo de la sección
                if why:
                    # S-08: el comando muestra secretos en formas que ninguna regla reconoce de forma segura
                    body.append('# <block omitted: %s>' % why)
                else:
                    body += [t for _, t in lines]   # candidatos ya redactados al cerrar el bloque
                    run.line_maps[rel] = (file_name, [None] + [ln for ln, _ in lines])
                ex.text(rel, '\n'.join(body) + '\n', source=file_name)
    # 1.6.0 (D40): las tablas van después de todas las derivadas, para que files.csv y el Excel citen las no escritas
    _note_not_written(run, ex, tables)
    for name, cols in TABLE_COLUMNS.items():
        ex.csv('tables/%s.csv' % name, cols, tables[name])
    if run.raw_candidates_redacted:
        run.log('Raw output: %d possible secret(s) next to a keyword redacted as '
                '<REDACTED:candidate> (only in raw_sanitized/)' % run.raw_candidates_redacted)
    xlsx_rel = 'netcap_%s.xlsx' % run.started_file
    xdata = build_xlsx(run, tables, devices, pseudo, scrub=lambda t: scrub_text(run, t, True))
    for err in validate_xlsx(xdata, tables):
        run.warn('Excel workbook validation: %s' % err)
    ex.binary(xlsx_rel, xdata)
    outputs_info = []
    for rel in sorted(ex.written):
        recs, desc = _output_desc(rel, tables, run.external)
        outputs_info.append({'path': rel, 'records': recs, 'desc': desc})
    for rel in ('report.html', '00_README_REVIEW.md', 'manifest.json'):
        outputs_info.append({'path': rel, 'records': '', 'desc': {
            'report.html': 'printable report (letter)', '00_README_REVIEW.md': 'review guide',
            'manifest.json': 'version, SHA-256 and result of the secret check'}[rel]})
    outputs_info.sort(key=lambda x: x['path'])
    run.secret_scan = {'result': 'pendiente'}
    # Bitácora local (solo conteos y nombres de archivo)
    ex.local('run.log', '\n'.join(['netcap_parser %s' % __version__] + run.logs) + '\n')
    if pseudo is not None:
        rows = ['ip,token'] + ['%s,%s' % (ip, tok) for ip, tok in sorted(pseudo.map.items(),
                                                                         key=lambda x: ipaddress.IPv4Address(x[0]))]
        ex.local('pseudonym_map.csv', '\r\n'.join(rows) + '\r\n', csv_bom=True)
        ex.local('pseudonym_key.txt', binascii_hex(key) + '\n')
    if getattr(opts, 'inject_secret_for_test', False) and run.secret_values:
        # Solo para la prueba negativa: se escribe a propósito un valor redactado en una salida.
        v = sorted(run.secret_values)[0]
        with open(fs_path(os.path.join(ex.export_dir, 'reports', 'summary.md')), 'ab') as fh:
            fh.write(('\n' + v + '\n').encode('utf-8'))
    # Autochequeo por valor sobre todo lo escrito (export/ y local_only/)
    checker = SecretValueCheck(run, pseudo, [d.device_id for d in devices])
    if run.secret_overflow:
        _secret_failure(run, ex, [], checker, overflow=True)
        return
    hits = checker.scan(ex.export_dir)
    hits += [('local_only/' + h[0],) + tuple(h[1:]) for h in checker.scan(ex.local_dir, skip=run.observer_file)
             if not h[0].endswith('pseudonym_key.txt')]
    leaks = checker.leaks(hits)
    if leaks:
        _secret_failure(run, ex, leaks, checker)
        return
    if checker.weak_hits:
        where = ['%s:%d (type %s, length %d)' % (f, ln, t, n) for f, ln, t, n, _v in checker.weak_hits[:20]]
        msg = ('Secret check: %d value(s) shaped like a common word remained in a position where they could be a '
               'secret; review before sending: %s' % (len(checker.weak_hits), '; '.join(where)))
        run.warn(msg)
        ex.append_local('run.log', WARNING_PREFIX + msg + '\n')
    msg = candidates_warning(run)
    if msg:
        run.warn(msg)
        ex.append_local('run.log', WARNING_PREFIX + msg + '\n')
    if checker.lejos:
        where = sorted(set('%s:%d' % (h[0], h[1]) for h in checker.lejos))
        msg = scrub_text(run, 'Secret check: %d word(s) hidden in a line with a keyword (key, password, secret...) are still visible '
                         'in other places; each one can be a name or a password. Review before sending: %s%s' % (
                             len(set(h[4] for h in checker.lejos)), ', '.join(where[:20]), '...' if where[20:] else ''))
        run.warn(msg)
        ex.append_local('run.log', WARNING_PREFIX + msg + '\n')
    run.secret_scan = {'result': 'ok'}
    run.secret_scan.update(checker.summary())
    leeme = leeme_revision(run, tables, outputs_info)
    ex.text('00_README_REVIEW.md', leeme)
    report_html = build_html_report(run, tables, devices, leeme)
    for err in validate_html(report_html):
        run.warn('HTML report validation: %s' % err)
    ex.text('report.html', report_html)
    ex.append_local('run.log', 'Secret check by value: %s (%d values, %d files)\n'
                    % ('REVIEW' if checker.lejos else 'OK', run.secret_scan['values_checked'], run.secret_scan['files_scanned']))
    manifest = build_manifest(run, opts, ex)
    ex.text('manifest.json', json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + '\n')
    late = checker.scan(ex.export_dir, only=set(['00_README_REVIEW.md', 'report.html', 'manifest.json']))
    leaks = checker.leaks(late)
    if leaks:
        _secret_failure(run, ex, leaks, checker)
        return
    run.zip_path = os.path.join(opts.output, 'export.zip')
    try:   # 1.6.0 (D40): el zip y su .sha256 son comunes: una falla es fatal (texto fijo)
        with_retries(opts, write_zip, ex.export_dir, run.zip_path)   # W-07: también al renombrarlo
        run.zip_sha256 = with_retries(opts, sha256_file, run.zip_path)   # W-07: un antivirus lo abre al crearse
        with open(fs_path(run.zip_path + '.sha256'), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('%s  export.zip\n' % run.zip_sha256)
    except OSError as exc:
        raise write_fatal(exc) from None


def _observer_scrub(run):
    """161-C: la depuración de run.log (scrub_text) para el archivo del observador, sin sumar a run.scrubbed: el
    paquete no cambia con el observador."""
    def depurar(text):
        n = run.scrubbed
        try:
            return scrub_text(run, text, False)
        finally:
            run.scrubbed = n
    return depurar


def _note_not_written(run, ex, tables):
    """1.6.0 (D40): cada derivada no escrita deja una advertencia (código 2) y, si sale de un solo archivo de entrada,
    el aviso en el message de ese archivo (files.csv y hoja Archivos del Excel)."""
    run.outputs_not_written = ex.not_written
    notes = collections.OrderedDict()
    for f in ex.not_written:
        run.warn('Output not written: %s (%s, errno %s)' % (f['path'], f['type'], f['errno']))
        if f['source']:
            notes.setdefault(f['source'], []).append(NOT_WRITTEN_MESSAGE % (f['path'], f['type']))
    for row in tables['files']:
        if row['file'] in notes:
            row['message'] = '; '.join(([row['message']] if row['message'] else []) + notes[row['file']])


def external_transform(run, pseudo):
    """Texto -> texto con la misma redacción de secretos conocidos y la misma seudonimización (misma instancia) que
    Netcap. Orden: primero la redacción y después el seudónimo (si el seudónimo va primero, un secreto que contiene
    una IPv4 deja de coincidir y queda visible el resto del valor)."""
    def transformar(text):
        text = scrub_text(run, text, False)
        if pseudo is not None and text:
            text = pseudo.apply(text)
        return text
    return transformar


def write_external(run, ex, pseudo):
    """1.3.0: salidas de los manejadores externos en export/<kind>/ (p. ej. export/acp/), antes del autochequeo."""
    transformar = external_transform(run, pseudo)
    for e in run.external:
        kind = safe_name(e['info'].kind or 'externo')
        ex.external_dirs.add(kind)   # 1.6.0 (D40): salidas derivadas
        for rel, data in e['handler'].escribir(e['carga'], transformar):
            rel = '%s/%s' % (kind, ex.names.unique(kind, rel, keep_ext=True))   # 1.8.0 (D-151, D-152)
            if ex.binary(rel, data, source=e['info'].name):
                e['outputs'].append(rel)


def binascii_hex(b):
    return ''.join('%02x' % x for x in bytearray(b))


def build_manifest(run, opts, ex):
    outputs = []
    for rel in sorted(ex.written):
        if rel == 'manifest.json':
            continue
        p = os.path.join(ex.export_dir, *rel.split('/'))
        outputs.append({'path': rel, 'sha256': sha256_file(p), 'size_bytes': os.path.getsize(fs_path(p))})
    try:
        script_sha = program_sha256()
    except (OSError, NameError):
        script_sha = ''
    manifest = {
        'tool': 'netcap_parser', 'version': __version__, 'script_sha256': script_sha,
        'arguments': {'input': [os.path.basename(os.path.normpath(p)) for p in opts.inputs],
                      'zones': os.path.basename(opts.zones) if opts.zones else '',
                      'networks': os.path.basename(opts.networks) if opts.networks else '',
                      'pseudonymize': bool(opts.pseudonymize),
                      'pseudo_key_file': bool(opts.pseudo_key_file), 'include_raw': bool(opts.include_raw),
                      'overwrite': bool(opts.overwrite), 'max_file_mb': opts.max_file_mb},
        'run_utc': run.started_iso,
        'inputs': [{'file': f.name, 'sha256': f.sha256, 'size_bytes': f.size, 'status': f.status} for f in run.files],
        'outputs': outputs,
        'counts': dict((name, len(rows)) for name, rows in run.tables.items()),
        'findings_by_severity': dict(collections.Counter(f['severity'] for f in run.findings)),
        'secret_scan': run.secret_scan,
        'configs_sanitized': getattr(run, 'config_metas', []),
        'ip_addresses': IP_PSEUDONYMIZED if opts.pseudonymize else IP_REAL,
    }
    if run.vendors is not None:   # 1.8.0 (R-12): solo con --manuf
        manifest['manuf'] = {'file': os.path.basename(opts.manuf), 'sha256': run.vendors.sha256,
                             'prefixes': len(run.vendors.prefixes)}
    if ex.not_written:   # 1.6.0 (D40): solo si hay alguna
        manifest['outputs_not_written'] = [{'path': f['path'], 'type': f['type'], 'errno': f['errno']}
                                           for f in ex.not_written]
    manifest.update(getattr(opts, 'manifest_extra', None) or {})
    return manifest
