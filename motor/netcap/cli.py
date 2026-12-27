# -*- coding: utf-8 -*-
"""Línea de comandos y resumen de consola"""

import argparse
import collections
import os
import shutil
import sys

from .politicas.acp import ACP_EVALUATED_PREFIX, ACP_REPLACED_PREFIX
from .constantes import (FILE_STATUS_REASONS, FILE_STATUS_REASON_DEFAULT, NOT_WRITTEN_ACTION, FatalError, SEVERITIES,
                         WARNING_PREFIX, __version__)
from .util import fs_path, observe
from .redaccion.reglas import CLASS_FILE_REF, CLASS_FIXED, CLASS_PUBLIC_BLOCK, CLASS_SECRET
from .inventario_ip import inventario_linea
from .perfil import SCRIPT_SOURCE_TEXT, SCRIPT_WARNING
from .pipeline import Options, run_pipeline
from .resguardo import errores, quienes
from .selftest import run_selftest


# =============================================================================
# LÍNEA DE COMANDOS
# =============================================================================

class _ArgParser(argparse.ArgumentParser):
    def error(self, message):
        raise FatalError('Invalid arguments: %s' % message)


def build_arg_parser():
    p = _ArgParser(prog='netcap_parser.py', description='Procesa salidas de equipos de red y seguridad y produce un '
                   'paquete export/ redactado para revisión.')
    p.add_argument('--input', nargs='+', metavar='RUTA', help='archivos o directorios de entrada')
    p.add_argument('--output', metavar='DIR', help='directorio de salida')
    p.add_argument('--zones', metavar='CSV', help='mapa device,interface_or_zone,domain')
    p.add_argument('--networks', metavar='CSV', help='mapa cidr,domain')
    p.add_argument('--pseudonymize', action='store_true', help='seudonimiza las IPv4 en export/')
    p.add_argument('--pseudo-key-file', metavar='ARCHIVO', help='reutiliza la llave de una corrida previa')
    p.add_argument('--include-raw', action='store_true',
                   help='compatibilidad: la salida cruda redactada ya se incluye por defecto')
    p.add_argument('--no-raw', action='store_true',
                   help='no copia la salida cruda redactada (raw_sanitized/): se pierde lo que las tablas no guardan')
    p.add_argument('--overwrite', action='store_true', help='permite un --output existente y no vacío')
    p.add_argument('--max-file-mb', type=float, default=500, metavar='MB', help='tamaño máximo de archivo de texto')
    p.add_argument('--logo', metavar='PNG', help='logo PNG que se incrusta en report.html')
    p.add_argument('--org-label', metavar='TEXTO', default='', help='organización/cliente para portada y pie')
    p.add_argument('--project-label', metavar='TEXTO', default='', help='nombre del proyecto para la portada')
    p.add_argument('--diff', metavar='EXPORT_ANTERIOR', help='carpeta export/ (o export.zip) de una corrida previa')
    p.add_argument('--lifecycle', metavar='CSV', help='ciclo de vida: modelo o versión -> fechas (lo provee el usuario)')
    p.add_argument('--manuf', metavar='ARCHIVO', help='fabricantes por prefijo de MAC (formato manuf de Wireshark)')
    p.add_argument('--stale-days', type=int, default=7, metavar='DÍAS', help='ST-05: handshake WireGuard antiguo')
    p.add_argument('--bgp-drops', type=int, default=10, metavar='N', help='ST-07: umbral de conexiones BGP caídas')
    p.add_argument('--clock-skew', type=int, default=300, metavar='SEG', help='desfase de reloj máximo (segundos)')
    p.add_argument('--selftest', action='store_true', help='corre las pruebas contra samples/')
    p.add_argument('--samples', metavar='DIR', help='directorio samples/ para --selftest')
    p.add_argument('--version', action='store_true', help='muestra la versión')
    return p


def options_from_args(args, **extra):
    """Options a partir de los argumentos ya interpretados por build_arg_parser() (1.3.0: también la usa el
    orquestador de ConfigParser; extra = external_handlers, manifest_extra...)."""
    if args.include_raw and args.no_raw:
        raise FatalError('--include-raw and --no-raw cannot be used together.')
    return Options(args.input or [], args.output, args.zones, args.networks, args.pseudonymize,
                   args.pseudo_key_file, not args.no_raw, args.overwrite, args.max_file_mb, logo=args.logo,
                   org_label=args.org_label, project_label=args.project_label, diff=args.diff,
                   lifecycle=args.lifecycle, manuf=args.manuf, stale_days=args.stale_days, bgp_drops=args.bgp_drops,
                   clock_skew=args.clock_skew, **extra)


def main(argv=None):
    """Punto de entrada. Devuelve 0 (todo procesado), 2 (advertencias) o 1 (error fatal)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors='replace')
        except (AttributeError, ValueError):
            pass
    try:
        args = build_arg_parser().parse_args(argv)
        if args.version:
            print('netcap_parser %s' % __version__)
            return 0
        if args.selftest:
            if not args.samples:
                raise FatalError('--selftest requires --samples DIR_SAMPLES.')
            return run_selftest(args.samples)
        opts = options_from_args(args)
    except FatalError as exc:
        print('ERROR: %s' % exc, file=sys.stderr)
        return 1
    except Exception as exc:   # nunca una traza: puede citar contenido de la entrada
        return _internal_error(exc, locals().get('opts'))
    run, code = run_guarded(opts)
    if run is not None:
        print_console_summary(run)
    return code


def run_guarded(opts):
    """Corre run_pipeline sin trazas en consola. Devuelve (run, código); run es None si falló o se interrumpió.

    1.3.0: una interrupción (Ctrl+C) o cualquier BaseException que no sea SystemExit también ejecuta la limpieza
    de emergencia: no queda nada sin verificar en export/ ni en export.zip."""
    try:
        run = run_pipeline(opts)
    except FatalError as exc:
        # 1.6.0 (D40): un FatalError con la salida ya preparada (falla de escritura) también limpia export/
        _emergency_cleanup(opts)
        observe(opts, 'fatal', excepcion=exc)   # 1.6.1 (161-C); la consola no cambia
        print('ERROR: %s' % exc, file=sys.stderr)
        return None, 1
    except Exception as exc:   # nunca una traza: puede citar contenido de la entrada
        return None, _internal_error(exc, opts, observe(opts, 'excepcion', excepcion=exc))
    except BaseException as exc:
        if isinstance(exc, SystemExit):
            _emergency_cleanup(opts)
            raise
        cleaned = _emergency_cleanup(opts)
        print('Interrupted (%s). %s' % (type(exc).__name__, NO_PACKAGE_CLEANED if cleaned else NO_PACKAGE),
              file=sys.stderr)
        return None, 1
    return run, run.exit_code


NO_PACKAGE_CLEANED = 'export/ was deleted and no package was created.'
NO_PACKAGE = 'No package was created.'


def _internal_error(exc, opts, referencia=None):
    """Error inesperado: tipo y lugar (nunca el mensaje, que puede citar la entrada), limpieza y código 1.
    1.6.1 (161-C): con referencia (la del observador o la del orquestador), «[ref <referencia>]» tras el lugar."""
    where = ''
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    if tb is not None:
        where = ' in %s (script line %d)' % (tb.tb_frame.f_code.co_name, tb.tb_lineno)
    cleaned = _emergency_cleanup(opts)
    if referencia:
        where += ' [ref %s]' % referencia
    print('Internal ERROR: %s%s. %s' % (type(exc).__name__, where, NO_PACKAGE_CLEANED if cleaned else NO_PACKAGE),
          file=sys.stderr)
    return 1


NOT_DELETED = 'Warning: %s could not be deleted (it is open in another program). Do not take it.'   # W-07


def _emergency_cleanup(opts):
    """Tras un error inesperado: nada sin verificar queda en export/ ni en export.zip. ConfigParser 1.6.1 (W-07): lo
    que no se pudo borrar (otro programa lo tiene abierto) se dice en la consola, con su ruta."""
    if opts is None or not getattr(opts, 'output_prepared', False):
        return False
    out = opts.output
    export = os.path.join(out, 'export')
    shutil.rmtree(fs_path(export), ignore_errors=True)
    left = [export] if os.path.lexists(fs_path(export)) else []
    for name in ('export.zip', 'export.zip.sha256', 'export.zip.tmp'):
        p = os.path.join(out, name)
        try:
            if os.path.isfile(fs_path(p)):
                os.remove(fs_path(p))
        except OSError:
            left.append(p)
    for p in left:
        print(NOT_DELETED % p, file=sys.stderr)
    return True


def wrap_words(text, width):
    """Parte un texto en líneas de hasta width caracteres por palabras (una palabra más larga va sola)."""
    lines, cur = [], ''
    for w in text.split():
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + ' ' + w) if cur else w
    if cur:
        lines.append(cur)
    return lines


def console_file_reason(info):
    """1.6.0 (D25): motivo de un archivo no procesado para la consola. Los mensajes de los archivos no procesados son
    textos fijos del programa (con nombres de archivo y conteos). La única nota que cita la entrada (comandos con eco
    incompleto reconstruidos) marca info.message_cites_input; con esa marca la consola muestra el motivo fijo del
    estado (regla S-07: la consola nunca muestra contenido de la entrada)."""
    msg = ' '.join((info.message or '').split())
    if not msg or getattr(info, 'message_cites_input', False):
        return FILE_STATUS_REASONS.get(info.status, FILE_STATUS_REASON_DEFAULT)
    return msg


INTERNAL_LINE = 'Internal errors: %d (%s). See "Internal errors" in export/reports/summary.md'
WARNINGS_LINE = 'Warnings: %d. Look for WARNING in local_only/run.log'
WARNINGS_FAILED = 'Warnings: see local_only/run.log'
MAX_NAMES = 30


def warning_lines(run):
    """1.8.0: lo que hace que el código 2 se vea en la pantalla: cuántos errores internos y de qué equipos, y cuántos avisos.
    Nunca el texto de un aviso ni de una excepción, que puede citar la captura. Los nombres, como en el paquete: depurados y con
    su seudónimo. Sin avisos, ninguna línea."""
    lines = []
    if errores(run):
        names = [run.as_in_package(name) for name in quienes(run)]
        more = [] if len(names) <= MAX_NAMES else ['… and %d more' % (len(names) - MAX_NAMES)]
        text = INTERNAL_LINE % (len(errores(run)), ', '.join(names[:MAX_NAMES] + more))
        lines += [('  ' if i else '') + line for i, line in enumerate(wrap_words(text, 104))]
    if run.warnings:
        lines.append(WARNINGS_LINE % run.warnings)
    return lines


def _lines_failed(run, exc):
    """Si falla el armado de esas líneas, el paquete ya está listo: una línea fija, y en run.log solo el tipo de la excepción."""
    try:
        with open(fs_path(os.path.join(run.opts.output, 'local_only', 'run.log')), 'a', encoding='utf-8', newline='\n') as fh:
            fh.write('%sthe lines about the warnings could not be built for the console (exception type: %s)\n'
                     % (WARNING_PREFIX, type(exc).__name__))
    except OSError:
        pass
    return [WARNINGS_FAILED]


def print_console_summary(run):
    """Consola: solo conteos y nombres de archivo, nunca contenido."""
    t = run.tables
    cmds = collections.Counter(c['status'] for c in t['commands'])
    sev = collections.Counter(f['severity'] for f in t['findings'])
    print('netcap_parser %s' % __version__)
    print('Input files: %d (parsed %d, skipped or with errors %d)'
          % (len(run.files), sum(1 for f in run.files if f.status == 'parsed'),
             sum(1 for f in run.files if f.status != 'parsed')))
    skipped = [f for f in run.files if f.status != 'parsed']
    for i, f in enumerate(run.files, 1):
        if f.status == 'parsed':
            continue
        referencia = getattr(run, 'file_refs', {}).get(i)   # 1.6.1 (161-C): la del observador, solo en consola
        print('  - %s: %s%s' % (f.name, f.status, ' [ref %s]' % referencia if referencia else ''))
        for line in wrap_words(console_file_reason(f), 104):   # 1.6.0 (D25): el motivo, en texto fijo
            print('      ' + line)
    for f in run.files:   # 1.6.1 (161-I): advertencia de cada archivo leído en modo script (nombre y texto fijo)
        if f.status == 'parsed' and getattr(f, 'script_source', ''):
            print(SCRIPT_WARNING % (f.name, SCRIPT_SOURCE_TEXT[f.script_source]))
    if skipped and run.secret_scan.get('result') == 'ok':
        print('Details per file: export/tables/files.csv')
    print('Devices: %d' % len(t['devices']))
    print('Commands: %s' % (', '.join('%s=%d' % (k, cmds[k]) for k in sorted(cmds)) or 'none'))   # W-13
    kl = collections.Counter(r['classification'] for r in t['redactions'])
    n_sec, n_cert, n_ref, n_fijo = (kl.get(c, 0) for c in (CLASS_SECRET, CLASS_PUBLIC_BLOCK, CLASS_FILE_REF,
                                                           CLASS_FIXED))
    print('Redactions: %d %s (%d %s kept; %d %s and %d %s not redacted)'   # EN-K: singular y plural
          % (n_sec, 'secret' if n_sec == 1 else 'secrets', n_cert,
             'certificate block' if n_cert == 1 else 'certificate blocks', n_ref,
             'file reference' if n_ref == 1 else 'file references', n_fijo,
             'fixed value' if n_fijo == 1 else 'fixed values'))
    print('Findings: %d (%s)' % (len(t['findings']), ', '.join('%s=%d' % (s, sev.get(s, 0)) for s in SEVERITIES)))
    print(inventario_linea(t))
    handlers = []
    for x in run.external:
        if x['handler'] not in handlers:
            handlers.append(x['handler'])
    for h in handlers:   # 1.3.0: una línea por manejador externo (solo conteos)
        if hasattr(h, 'linea_consola'):
            print(h.linea_consola([x['carga'] for x in run.external if x['handler'] is h]))
    not_written = getattr(run, 'outputs_not_written', None) or []
    if not_written:   # 1.6.0 (D40): solo rutas de export/ y tipo de excepción
        print('Outputs not written: %d' % len(not_written))
        for f in not_written:
            print('  - %s (%s)' % (f['path'], f['type']))
        for line in wrap_words(NOT_WRITTEN_ACTION, 104):
            print('      ' + line)
    if run.acp_status:   # 1.4.0: solo conteos
        st = [x[2] for x in run.acp_status]
        print('ACP policies evaluated: %d (replaced by a newer version %d, evaluated from the CLI %d, '
              'with ERROR validation %d)' % (sum(1 for x in st if x.startswith(ACP_EVALUATED_PREFIX)),
                                            sum(1 for x in st if x.startswith(ACP_REPLACED_PREFIX)),
                                            sum(1 for x in st if 'CLI' in x), sum(1 for x in st if 'ERROR' in x)))
    if run.secret_scan.get('result') != 'ok':
        print('Secret check: FAILED; export/ was deleted and there is no package (code 3). '
              'Secret values found in:')
        for h in run.secret_scan.get('hits', []):
            print('  - %s' % h)
        for line in run.secret_scan.get('guidance', []):   # 1.6.0 (D46): archivos implicados y qué hacer
            print(line)
        return
    ss = run.secret_scan
    print('Secret check by value: %s (%d values in %d files; %d ambiguous)'
          % ('REVIEW' if ss.get('words_to_review') else 'OK', ss.get('values_checked', 0), ss.get('files_scanned', 0), ss.get('values_ambiguous', 0)))
    try:
        lines = warning_lines(run)
    except Exception as exc:   # no cambia el código ni detiene la entrega
        lines = _lines_failed(run, exc)
    for line in lines:
        print(line)
    print('Package: %s' % os.path.abspath(run.zip_path))
    print('SHA-256: %s' % run.zip_sha256)
    print('Read export/00_README_REVIEW.md before sending')
