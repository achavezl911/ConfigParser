# -*- coding: utf-8 -*-
"""Flujo sin banderas de ConfigParser (docs/ARQUITECTURA.md, sección 6).

input/ -> Netcap (con el manejador ACP para .pdf) -> output/<AAAAMMDD_HHMMSS>/export.zip

Garantías: no modifica input/, escribe solo en output/ (y crea input/ si no existe), nunca muestra una traza
y, ante un error o una interrupción, no deja nada sin verificar en export/ ni en export.zip.

1.6.0 (D44): antes de crear la carpeta de la corrida, la verificación previa (previa.py). comprobar() la corre y
luego procesa una captura sintética en output/check_<AAAAMMDD_HHMMSS>/ (result/) sin leer input/.

1.6.0 (D45): con config/age_recipients.txt, la verificación previa corre la autoprueba del cifrado y lee las
llaves; tras una corrida con código 0 o 2, export.zip se cifra en formato age (cifrado.py) y se verifica de vuelta
antes de quedar como export.zip.age. Si el cifrado falla: código 4 (export.zip queda en claro).

1.6.0 (D47): lo impreso desde la cabecera hasta el final (salida y error) queda también en
local_only/console.txt de la corrida, si su carpeta existe. procesar() termina con el bloque «CIERRE DE SITIO» si
hay paquete; config/expected_devices.txt (opcional) agrega los equipos esperados sin captura y los capturados que
no estaban en la lista. Solo conteos, id de equipo, nombres de archivo y textos fijos.

1.6.1 (161-B): «ERROR [<código>]: <texto>» (motivos.py); aviso de carpeta sincronizada o de red (ubicacion.py) y
diario de parches antes de todo; procesar() toma output/IN_USE.txt durante la corrida (marca.py).

1.6.1 (161-C): traza local_only/trace.txt y output/last_error.txt (traza.py, observador de Netcap); errores
después de la previa con código COR-nn y avisos de la previa con PRE-09 en adelante (motivos.py).
"""

import collections
import configparser
import datetime
import os
import re
import shutil
import sys
import time

from . import __version__
from . import cifrado
from . import diario_parches
from . import fmc_acp
from . import marca
from . import netcap_parser as netcap
from . import previa
from . import ubicacion
from .consola import CONSOLA, Consola   # 161-C: D47 sale a consola.py sin cambios
from .manejador_acp import ManejadorACP
from .previa import ErrorConfig   # D44: definida en previa.py para que previa no importe este módulo
from .traza import ARCHIVO as TRAZA
from .traza import Traza

# config/<archivo> -> bandera de Netcap
CONFIG_ARCHIVOS = (('zones_map.csv', '--zones'), ('networks_map.csv', '--networks'), ('lifecycle.csv', '--lifecycle'),
                   ('manuf.txt', '--manuf'), ('logo.png', '--logo'))
OPCIONES = {'organization': '--org-label', 'project': '--project-label', 'pseudonymize': None}
SI_NO = {'yes': True, 'no': False}
# EN-G: claves de la 1.6.0; ya no se aceptan, CFG-03 dice cuál es la nueva
CLAVES_VIEJAS = {'organizacion': 'organization', 'proyecto': 'project', 'seudonimizar': 'pseudonymize'}
LLAVE = 'pseudonym_key.txt'

# D45: salida cifrada
CODIGO_CIFRADO = 4
CIFRADO_NO = 'Encryption: no (there is no config/%s)' % previa.DESTINATARIOS
CIFRADO_SI = 'Encryption: export.zip.age (%d %s)'
CIFRADO_SHA = 'SHA-256 (export.zip.age): %s'
LLEVAR = ('Take only export.zip.age, export.zip.age.sha256 and export.zip.sha256. export/ and export.zip stay '
          'unencrypted on this computer so the client can review them.')
NO_CIFRADO = ('The output could not be encrypted (%s); export.zip was left unencrypted in %s. Run process '
              'again; if it fails again, do not take export.zip without the client\'s written agreement.')
REINTENTOS, PAUSA = 5, 1.0   # W-07: export.zip tomado por otro programa (antivirus); como el aplicador de parches
DORMIR = time.sleep          # las pruebas lo cambian
UTF8 = 'Save it as UTF-8 text (Notepad: Save as > Encoding: UTF-8).'   # W-10: CFG-01 y CFG-06
AVISOS_DESTINATARIOS = {cifrado.AVISO_UNO: 'PRE-11'}   # 161-C: código de cada aviso de previa.destinatarios
# W-06 (decidido: «Avisar y borrar»): la marca huérfana dice que la corrida anterior no terminó (en Windows, cerrar la
# ventana con la X no llega a Python: no hay limpieza de emergencia). Su export/ sin export.zip no pasó la
# verificación de secretos: se borra solo ese export/ (local_only/ y lo demás quedan) y se avisa con PRE-12.
CORTADA = ('Warning [PRE-12]: The previous run did not finish (window closed or computer turned off); its unverified '
           'export folder was deleted: %s.')
CORTADA_QUEDA = ('Warning [PRE-12]: The previous run did not finish (window closed or computer turned off); its '
                 'unverified export folder could not be deleted: %s. Do not take anything from that folder.')
# 1.8.0 (D-153): de una corrida cortada tampoco queda el paquete: puede estar a medias o, si faltaba cifrarlo, en claro
PAQUETE = ('export.zip', 'export.zip.sha256', 'export.zip.tmp', 'export.zip.age', 'export.zip.age.sha256',
           'export.zip.age.tmp')
SIN_PAQUETE = ('Warning [PRE-12]: The previous run did not finish (window closed or computer turned off); its package, '
               'which may be incomplete or not encrypted, was deleted: %s.')
SIN_PAQUETE_QUEDA = ('Warning [PRE-12]: The previous run did not finish (window closed or computer turned off); its '
                     'package, which may be incomplete or not encrypted, could not be deleted: %s. Do not take it.')
CORRIDA = re.compile(r'[0-9]{8}_[0-9]{6}(?:_[0-9]+)?\Z')   # nombres de carpeta_salida(base) sin prefijo

# D47: cierre de sitio
ESPERADOS = 'expected_devices.txt'
ESPERADOS_ERROR = ('config/%s could not be read (%%s). Save it as UTF-8 text, with one device name per line, or '
                   'delete it, and run again.' % ESPERADOS)
CIERRE_TITULO = 'SITE WRAP-UP'
CIERRE_EQUIPOS = 'Devices processed: %d'
CIERRE_FALTAN = 'Missing read-only commands: %d on %d %s (export/missing_commands.txt)'
CIERRE_NO_FALTAN = 'Missing read-only commands: 0'
CIERRE_SIN_LISTA = 'Devices without a command list for their brand: %d (what they are missing is not known)'
CIERRE_EXPORTS = 'Missing configuration exports: %d (export/missing_commands.txt, Exports)'
CIERRE_NO_EVALUADAS = 'Checks not evaluated: %d of %d'
CIERRE_EN_PARTE = 'Partly evaluated: %d (see reports/coverage.md)'
CIERRE_OMITIDOS = 'Files skipped or with errors: %d'
CIERRE_SIN_CAPTURA = 'Expected devices without a capture (%d): %s'
CIERRE_NO_ESPERADOS = 'Captured devices that were not on the list (%d): %s'
CIERRE_NINGUNO = 'none'
CIERRE_MAS = '… and %d more'
CIERRE_ANTES = ('Before you leave: capture again what is missing, copy it to input\\ and run again; each run '
                'creates a new folder.')
CIERRE_ERROR = 'Warning: the site wrap-up could not be built (%s); the package does not change.'
CIERRE_MAX = 30   # equipos (o archivos, o nombres) por lista; el resto, «… y N más»


def main(raiz=None):
    """process.py. Devuelve el código de salida del producto: 0 a 4 (ver README.md)."""
    return _envolver(_correr, raiz, 'process')


def comprobar(raiz=None, ultimo_error=True, autoprueba=None):
    """check.py (D44): verificación previa y corrida sobre la captura sintética. Mismos códigos. 161-C: con
    ultimo_error=False (autoprueba de diagnostico) no toca output/last_error.txt. 161-D2: autoprueba, el dict de
    diagnostico con 'marca' (nombre, texto), recibe 'traza' (su código de motivo) y 'carpeta', con la marca dentro."""
    return _envolver(lambda r, c, t: _comprobar(r, c, t, autoprueba), raiz, 'check', ultimo_error)


def _envolver(funcion, raiz, comando, ultimo_error=True):
    """Consola tolerante, nunca una traza, local_only/console.txt (D47), pausa final y el código de salida. 161-C:
    la traza (traza.py) registra el código de motivo y la línea final."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors='replace')
        except (AttributeError, ValueError):
            pass
    consola = Consola()
    raiz = os.path.abspath(raiz or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    traza, codigo = Traza(raiz, comando, ultimo_error), None
    try:
        try:
            codigo = funcion(raiz, consola, traza)
        except ErrorConfig as exc:   # W-05: con la carpeta del kit muy larga, PRE-01 y PRE-02 lo dicen
            fin = previa.ruta_larga(raiz) if exc.codigo in ('PRE-01', 'PRE-02') else ''
            print('ERROR [%s]: %s%s' % (exc.codigo, exc, fin), file=sys.stderr)
            traza.error(exc.codigo)
            codigo = 1
        except Exception as exc:   # nunca una traza: puede citar contenido de la entrada
            # fuera de netcap.run_guarded no hay nada sin verificar en export/ (antes no existe; después ya se verificó)
            codigo = netcap._internal_error(exc, None, traza.error('COR-03', exc))
        except KeyboardInterrupt:
            print('Interrupted.', file=sys.stderr)
            codigo = 1
    finally:
        traza.terminar(codigo)
        consola.terminar()
    pausa()
    return codigo


def _correr(raiz, consola, traza):
    _cabecera()
    _inicio(raiz)
    entrada = os.path.join(raiz, 'input')
    n = contar_entradas(entrada)
    print('Input: %s (%s)' % (entrada, _archivos(n)))
    if n == 0:
        raise ErrorConfig('CFG-09', 'There are no files in %s. Copy there the command outputs (txt, log, docx, '
                          'rtf, csv from the FMC) and the Access Control Policy PDF, and run process again.'
                          % entrada)
    args, seudo, esperados = _config(raiz)
    destinatarios, en_uso = _previa(raiz, entrada, traza, True)
    with en_uso:   # 161-B: se cierra y se borra al salir (cualquier código, excepción o Ctrl+C), antes de la pausa
        base = os.path.join(raiz, 'output')
        cortada = corrida_cortada(base) if en_uso.huerfana else []   # W-06, antes de crear la carpeta nueva
        for linea in cortada:
            print(linea)
        extra, llave_previa = _seudonimos(base, seudo)
        carpeta = carpeta_salida(base)
        opts = _opciones(raiz, ['--input', entrada, '--output', carpeta] + args + extra)
        opts.file_stamp = sello(carpeta)
        return _ejecutar(opts, base, seudo, llave_previa, traza, destinatarios=destinatarios, consola=consola,
                         cierre=True, esperados=esperados, log=cortada)


def _comprobar(raiz, consola, traza, autoprueba=None):
    """No lee ni exige input/: en output/check_<fecha_hora>/ van la captura sintética (synthetic_input/)
    y la corrida con la config/ real (result/: Netcap no admite la entrada dentro de --output). La llave de
    seudónimos se usa si existe; no se crea. Con destinatarios, el paquete sintético también se cifra. D47: valida
    config/expected_devices.txt, pero no hay cierre de sitio (la captura es sintética)."""
    if autoprueba is not None:
        autoprueba['traza'] = traza
    _cabecera()
    print('Check: pre-check and one run with a synthetic capture (input/ is not read).')
    _inicio(raiz)
    args, seudo, _esperados = _config(raiz)
    destinatarios = _previa(raiz, None, traza)[0]
    base = os.path.join(raiz, 'output')
    extra, llave_previa = _seudonimos(base, seudo)
    carpeta = carpeta_salida(base, 'check_')
    entrada = os.path.join(carpeta, 'synthetic_input')
    opts = _opciones(raiz, ['--input', entrada, '--output', os.path.join(carpeta, 'result')] + args + extra)
    opts.file_stamp = sello(carpeta)
    previa.escribir_captura(entrada)
    if autoprueba is not None:   # 161-D2: la marca propia; diagnostico borra solo la carpeta que la tiene
        autoprueba['carpeta'] = carpeta
        with open(netcap.fs_path(os.path.join(carpeta, autoprueba['marca'][0])), 'x', encoding='ascii') as fh:   # W-04
            fh.write(autoprueba['marca'][1])
    codigo = _ejecutar(opts, base, seudo, llave_previa, traza, persistir_llave=False, destinatarios=destinatarios,
                       consola=consola)
    if codigo == 0:
        print(previa.LISTO)
    return codigo


def _cabecera():
    print('ConfigParser %s (Netcap %s, ACP %s)' % (__version__, netcap.__version__, fmc_acp.__version__))
    print('Python %s (%s)' % (sys.version.split()[0], sys.executable or '?'))   # D43: con qué Python corre


def _inicio(raiz):
    """161-B, antes de config/ y input/: el aviso D85 (no cambia el código) y el diario de parches (D73). EN-P2 (R4):
    después, los nombres de la 1.6.0 (CFG-11)."""
    aviso = ubicacion.aviso(raiz)
    if aviso:
        print(aviso)
    diario_parches.revisar(raiz)
    previa.revisar_nombres_viejos(raiz)


def _config(raiz):
    """leer_config, leer_esperados (D47) y la línea de consola. Devuelve (argumentos para Netcap, seudonimizar,
    equipos esperados o None)."""
    args, usados, seudo = leer_config(os.path.join(raiz, 'config'))
    esperados = leer_esperados(os.path.join(raiz, 'config'))
    print('Configuration: %s; pseudonymization: %s' % (
        ', '.join(usados) or '(none)', 'yes (IP addresses are pseudonymized)' if seudo
        else 'no (the package has the real IP addresses)'))
    return args, seudo, esperados


def _previa(raiz, entrada, traza, marcar=False):
    """D44: verificación previa (ErrorConfig si falla) y su línea de consola. Devuelve (lo de previa.destinatarios
    (D45: None sin config/age_recipients.txt; si no, (llaves, avisos)), la marca de 161-B o None). Con marcar
    (procesar), la marca se toma antes de la línea. 161-C: la previa pasó (traza y last_error.txt «sin error»)."""
    n, libre = previa.verificar(raiz, entrada)
    destinatarios = previa.destinatarios(raiz)
    en_uso = marca.tomar(os.path.join(raiz, 'output')) if marcar else None
    traza.previa(n)
    if n is None:
        print(previa.LINEA_SIN_SUMAS)
    print(previa.LINEA_CORRECTA % ('not checked' if n is None else _archivos(n), libre))
    return destinatarios, en_uso


def _seudonimos(base, seudo):
    """(argumentos, hay llave previa). Con seudonimización, la llave de output/ se valida y se usa si existe."""
    if not seudo:
        return [], False
    llave = os.path.join(base, LLAVE)
    if os.path.isfile(llave):
        validar_llave(llave)
        return ['--pseudonymize', '--pseudo-key-file', llave], True
    return ['--pseudonymize'], False


def _opciones(raiz, args):
    """Opciones de Netcap con su propio build_arg_parser(); sus errores citan config/<archivo>."""
    try:
        parsed = netcap.build_arg_parser().parse_args(args)
        return netcap.options_from_args(parsed, external_handlers={'.pdf': ManejadorACP()},
                                        manifest_extra=datos_manifiesto(raiz))
    except netcap.FatalError as exc:
        raise ErrorConfig('CFG-07', traducir(str(exc)))


def _ejecutar(opts, base, seudo, llave_previa, traza, persistir_llave=True, destinatarios=None, consola=None,
              cierre=False, esperados=None, log=()):
    """Corre Netcap. Sin llave previa, la generada se copia a output/ (base) solo si persistir_llave. Con código 0
    o 2, el paso de cifrado (D45), que puede cambiarlo a 4. D47: la carpeta de la corrida es la de console.txt;
    con cierre y paquete (verificación de secretos OK), el bloque «CIERRE DE SITIO» al final. W-06: las líneas de
    log se agregan a local_only/run.log de la corrida, si Netcap lo escribió."""
    llave = os.path.join(base, LLAVE)
    if consola is not None:
        consola.carpeta = opts.output
    traza.entrada(opts.inputs)
    opts.observer = traza   # 161-C: observador de Netcap (Options.observer)
    opts.retry_wait = lambda s: DORMIR(s)   # W-07: Netcap reintenta la huella de export.zip (sin time)
    run, codigo = netcap.run_guarded(opts)
    _agregar_log(opts.output, log)
    if seudo and not llave_previa and persistir_llave:
        generada = os.path.join(opts.output, 'local_only', 'pseudonym_key.txt')
        if os.path.isfile(generada):
            shutil.copyfile(generada, llave)
    if run is None:
        return codigo
    netcap.print_console_summary(run)
    if seudo and (llave_previa or persistir_llave):
        print('Pseudonym key: %s (%s). Do not send it: it reverses the pseudonyms.'
              % (llave, 'reused' if llave_previa else 'new'))
    if codigo in (0, 2):
        codigo = _cifrar(run, destinatarios, codigo, traza)
    if cierre and run.secret_scan.get('result') == 'ok':
        try:
            _cierre(run, esperados)
        except Exception as exc:   # el paquete ya está listo: un aviso de texto fijo, sin cambiar el código
            print(CIERRE_ERROR % type(exc).__name__, file=sys.stderr)
    return codigo


def corrida_cortada(base):
    """W-06: con una marca huérfana, la corrida que se cortó es la más reciente de output/ (nombre de carpeta_salida;
    la limpieza corre antes de crear la carpeta nueva). Si no terminó, se borran su export/ y todo archivo de su
    paquete; local_only/ queda. Devuelve las líneas PRE-12 (ruta relativa al kit). EN-M: las anteriores no se tocan
    aunque no tengan export.zip (p. ej. el cliente lo borró), ni una corrida que terminó.

    1.8.0 (D-153): no terminó si le falta local_only/console.txt, que se escribe al final, y hay algo que lo pruebe:
    local_only/trace.txt (se escribe desde el principio), un paquete temporal, o export/ sin export.zip."""
    try:
        nombres = [n for n in os.listdir(netcap.fs_path(base)) if CORRIDA.match(n)]
    except OSError:
        return []
    if not nombres:
        return []
    nombre = max(nombres, key=lambda n: (n[:15], int(n[16:] or 1)))   # _10 va después de _2
    carpeta = os.path.join(base, nombre)
    export = netcap.fs_path(os.path.join(carpeta, 'export'))
    con_export = os.path.isdir(export) and not os.path.islink(export)

    def hay(*partes):
        return os.path.lexists(netcap.fs_path(os.path.join(carpeta, *partes)))
    if hay('local_only', CONSOLA) or not (hay('local_only', TRAZA) or hay('export.zip.tmp') or hay('export.zip.age.tmp')
                                          or (con_export and not hay('export.zip'))):
        return []
    paquete, quedan = _quitar_paquete(carpeta)
    rel = os.path.join('output', nombre)
    lineas = []
    if con_export:
        lineas.append((CORTADA_QUEDA if 'export' in quedan else CORTADA) % os.path.join(rel, 'export'))
    for texto, nombres in ((SIN_PAQUETE, [n for n in paquete if n not in quedan]),
                           (SIN_PAQUETE_QUEDA, [n for n in paquete if n in quedan])):
        if nombres:
            lineas.append(texto % ', '.join(os.path.join(rel, n) for n in nombres))
    return lineas


def _quitar_paquete(carpeta):
    """1.8.0 (D-153): borra export/ y los archivos de PAQUETE de la carpeta de una corrida que no terminó. Primero el
    paquete: si esto también se corta, export/ sin paquete sigue diciendo que no terminó. Un enlace en lugar de export/
    no se sigue. Devuelve (los archivos del paquete que había, lo que no se pudo borrar)."""
    def queda(nombre):
        return os.path.lexists(netcap.fs_path(os.path.join(carpeta, nombre)))
    paquete = [n for n in PAQUETE if queda(n)]
    _borrar(os.path.join(carpeta, n) for n in paquete)
    export = netcap.fs_path(os.path.join(carpeta, 'export'))
    con_export = os.path.isdir(export) and not os.path.islink(export)
    if con_export:
        shutil.rmtree(export, ignore_errors=True)
    return paquete, [n for n in paquete + ['export'] * con_export if queda(n)]


def _agregar_log(carpeta, lineas):
    """W-06: agrega lineas a local_only/run.log de la corrida (solo si existe); una falla no cambia la corrida."""
    ruta = netcap.fs_path(os.path.join(carpeta, 'local_only', 'run.log'))
    if not lineas or not os.path.isfile(ruta):
        return
    try:
        with open(ruta, 'a', encoding='utf-8', newline='\n') as fh:
            fh.writelines(linea + '\n' for linea in lineas)
    except OSError:
        pass


def _cierre(run, esperados):
    """D47: bloque «CIERRE DE SITIO» con datos que ya están en run: tablas devices y checks_coverage, filas de
    comandos faltantes y archivos. Solo conteos, id de equipo, nombres de archivo y textos fijos."""
    t = run.tables
    print('')
    print(CIERRE_TITULO)
    print('-' * len(CIERRE_TITULO))
    print(CIERRE_EQUIPOS % len(t['devices']))
    faltan = collections.Counter(r['device_id'] for r in netcap.missing_command_rows(run, run.devices, t))
    if faltan:
        print(CIERRE_FALTAN % (sum(faltan.values()), len(faltan), 'device' if len(faltan) == 1 else 'devices'))
        for linea in _acotar(['  %s: %d' % (d, faltan[d]) for d in sorted(faltan)], '  '):
            print(linea)
    otras = sorted(dev.device_id for dev in netcap.sin_lista(run.devices))
    if not faltan and (not otras or len(otras) < len(t['devices'])):
        print(CIERRE_NO_FALTAN)
    if otras:
        print(CIERRE_SIN_LISTA % len(otras))
        for linea in _acotar(['  %s' % d for d in otras], '  '):
            print(linea)
    exports = sorted(dev.device_id for dev in netcap.export_requests(run.devices))
    if exports:
        print(CIERRE_EXPORTS % len(exports))
        for linea in _acotar(['  %s' % d for d in exports], '  '):
            print(linea)
    cobertura = t['checks_coverage']
    print(CIERRE_NO_EVALUADAS % (sum(1 for c in cobertura if c['evaluated'] == 'no'), len(cobertura)))
    en_parte = sum(1 for c in cobertura if c['reason'].startswith(netcap.PARTE))
    if en_parte:
        print(CIERRE_EN_PARTE % en_parte)
    omitidos = [f.name for f in run.files if f.status != 'parsed']
    print(CIERRE_OMITIDOS % len(omitidos))
    for linea in _acotar(['  - %s' % n for n in omitidos], '  '):
        print(linea)
    if esperados is not None:
        # una política del PDF ACP no es un equipo capturado; device_id puede traer el dominio a medias y hostname lo trae entero
        capturados = dict((d['device_id'], set(netcap.host_name(d[c]) for c in ('device_id', 'hostname') if d.get(c)))
                          for d in t['devices'] if d['platform'] != netcap.ACP_PLATFORM)
        claves = set(netcap.host_name(n) for _k, n in esperados)

        def es_uno(n, otros):
            return any(netcap.same_host(n, x) for x in otros)
        sin_captura = [n for _k, n in sorted(esperados) if not any(es_uno(netcap.host_name(n), c) for c in capturados.values())]
        no_esperados = [d for d in sorted(capturados) if not any(es_uno(n, claves) for n in capturados[d])]
        for texto, nombres in ((CIERRE_SIN_CAPTURA, sin_captura), (CIERRE_NO_ESPERADOS, no_esperados)):
            lista = ', '.join(nombres[:CIERRE_MAX]) or CIERRE_NINGUNO
            if len(nombres) > CIERRE_MAX:
                lista += ' ' + CIERRE_MAS % (len(nombres) - CIERRE_MAX)
            for i, linea in enumerate(netcap.wrap_words(texto % (len(nombres), lista), 102)):
                print(('  ' if i else '') + linea)
    print(CIERRE_ANTES)


def _archivos(n):
    """EN-D: «1 file» o «N files»."""
    return '%d %s' % (n, 'file' if n == 1 else 'files')


def _acotar(lineas, sangria):
    """Hasta CIERRE_MAX líneas; si hay más, la última dice cuántas faltan."""
    if len(lineas) <= CIERRE_MAX:
        return lineas
    return lineas[:CIERRE_MAX] + [sangria + CIERRE_MAS % (len(lineas) - CIERRE_MAX)]


def _cifrar(run, destinatarios, codigo, traza):
    """D45: export.zip -> export.zip.age.tmp, verificación de ida y vuelta, os.replace a export.zip.age y su .sha256.

    La llave de archivo pasa de cifrar_archivo a verificar_archivo sin guardarse en ningún nombre. Si algo falla se
    borran el .tmp, el .age y su .sha256, export.zip queda en claro y el código es 4. local_only/ y la llave de
    seudónimos no se tocan. 161-C: COR-01. 1.8.0 (D-153): una interrupción borra todo el paquete, también el que está
    en claro, y export/, como en cualquier otro momento de la corrida, y sigue su curso (código 1)."""
    if destinatarios is None:
        print(CIFRADO_NO)
        return codigo
    llaves, avisos = destinatarios
    zip_ = os.path.abspath(run.zip_path)
    age = zip_ + '.age'
    tmp = age + '.tmp'
    try:
        for intento in range(1, REINTENTOS + 1):   # W-07: ante PermissionError (export.zip tomado), otra vez
            try:
                cifrado.verificar_archivo(netcap.fs_path(tmp), cifrado.cifrar_archivo(
                    netcap.fs_path(zip_), netcap.fs_path(tmp), llaves), run.zip_sha256)
                break
            except PermissionError:
                if intento == REINTENTOS:
                    raise
                DORMIR(PAUSA)
        os.replace(netcap.fs_path(tmp), netcap.fs_path(age))
        sha = netcap.sha256_file(age)
        with open(netcap.fs_path(age + '.sha256'), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('%s  export.zip.age\n' % sha)
    except Exception as exc:   # nunca una traza ni el mensaje: tipo y texto fijo
        _borrar((tmp, age, age + '.sha256'))
        traza.error('COR-01', exc)
        print('ERROR [COR-01]: ' + NO_CIFRADO % (type(exc).__name__, os.path.dirname(zip_)), file=sys.stderr)
        return CODIGO_CIFRADO
    except BaseException:
        carpeta = os.path.dirname(zip_)
        for nombre in _quitar_paquete(carpeta)[1]:
            print(netcap.NOT_DELETED % os.path.join(carpeta, nombre), file=sys.stderr)
        raise
    print(CIFRADO_SI % (len(llaves), 'recipient' if len(llaves) == 1 else 'recipients'))
    print(CIFRADO_SHA % sha)
    print(LLEVAR)
    for aviso in avisos:
        print('Warning [%s]: %s.' % (AVISOS_DESTINATARIOS[aviso], aviso))
    return codigo


def _borrar(rutas):
    """Borra los archivos que existan; lo que no se pueda borrar se deja (ya se informa la falla)."""
    for ruta in rutas:
        try:
            os.remove(netcap.fs_path(ruta))
        except OSError:
            pass


def contar_entradas(entrada):
    """Crea input/ si no existe. Cuenta los archivos utilizables (sin ocultos, ~$*, .gitkeep)."""
    if not os.path.isdir(entrada):
        try:
            os.makedirs(entrada)
        except OSError:
            raise ErrorConfig('CFG-10', 'The folder %s could not be created.' % entrada)
        return 0
    n = 0
    for root, dirs, files in os.walk(netcap.fs_path(entrada)):   # AUD-11: también las de más de 260 letras en Windows
        dirs[:] = [d for d in dirs if not netcap._is_hidden(os.path.join(root, d), d)]
        n += sum(1 for f in files if not netcap._is_hidden(os.path.join(root, f), f))
    return n


def leer_config(carpeta):
    """(argumentos para Netcap, archivos usados, seudonimizar). Los *.example.* nunca se usan."""
    args, usados = [], []
    for nombre, bandera in CONFIG_ARCHIVOS:
        p = os.path.join(carpeta, nombre)
        if os.path.isfile(p):
            args += [bandera, p]
            usados.append(nombre)
    for nombre in usados:   # los mapas, aquí: el error cita config/<archivo> y no la bandera de Netcap
        validar_mapa(carpeta, nombre)
    seudo = False   # D20 (1.2.0): por defecto el paquete lleva las IP reales (inventario de IP)
    ini = os.path.join(carpeta, 'options.ini')
    if os.path.isfile(ini):
        extra, seudo = leer_opciones(ini)
        args += extra
        usados.append('options.ini')
    if os.path.exists(os.path.join(carpeta, previa.DESTINATARIOS)):   # D45: lo lee previa.destinatarios
        usados.append(previa.DESTINATARIOS)
    if os.path.exists(os.path.join(carpeta, ESPERADOS)):   # D47: lo lee leer_esperados; no va a Netcap
        usados.append(ESPERADOS)
    return args, usados, seudo


def validar_mapa(carpeta, nombre):
    """Un mapa de config/ (zones_map.csv, networks_map.csv, lifecycle.csv o manuf.txt; otro nombre no se valida). ErrorConfig
    CFG-07 (Netcap lo rechaza) o CFG-06 (ilegible). 161-D2: fuera de leer_config para diagnostico."""
    cargar = {'zones_map.csv': netcap.DomainResolver.load_zones, 'lifecycle.csv': netcap.load_lifecycle,
              'networks_map.csv': netcap.DomainResolver.load_networks, 'manuf.txt': netcap.load_manuf}.get(nombre)
    try:
        if cargar is not None:
            cargar(os.path.join(carpeta, nombre))
    except netcap.FatalError as exc:
        raise ErrorConfig('CFG-07', traducir(str(exc)))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ErrorConfig('CFG-06', 'config/%s could not be read (%s). %s' % (nombre, type(exc).__name__, UTF8))


def _mal_escrita(exc):
    """(qué línea de options.ini no se puede leer, qué hacer). Nunca cita la línea: solo la opción, si es una de las conocidas."""
    if isinstance(exc, configparser.DuplicateOptionError):
        opcion = '"%s"' % exc.option if exc.option in OPCIONES else 'an option'
        return 'line %d: %s is there twice' % (exc.lineno, opcion), 'Leave only one.'
    if isinstance(exc, configparser.DuplicateSectionError):
        return 'line %d: a [section] is there twice' % exc.lineno, 'Leave only one [general].'
    if isinstance(exc, configparser.MissingSectionHeaderError):
        return 'line %d: there is text before [general]' % exc.lineno, 'Put [general] in the first line.'
    linea = exc.errors[0][0] if getattr(exc, 'errors', None) else 0
    return 'line %d: it is not "option = value"' % linea, 'Write it that way, or put ; at the start of the line.'


def leer_opciones(ini):
    """config/options.ini: (argumentos para Netcap, seudonimizar). ErrorConfig CFG-01 a CFG-04. 161-D2: fuera de
    leer_config para diagnostico."""
    args, seudo = [], False
    cp = configparser.ConfigParser(interpolation=None)
    try:
        with open(ini, 'r', encoding='utf-8-sig') as fh:
            cp.read_file(fh)
    except configparser.Error as exc:
        raise ErrorConfig('CFG-01', 'config/options.ini is not valid (%s). %s' % _mal_escrita(exc))
    except (UnicodeDecodeError, OSError) as exc:
        raise ErrorConfig('CFG-01', 'config/options.ini is not valid (%s). %s' % (type(exc).__name__, UTF8))
    otras = [s for s in cp.sections() if s != 'general']
    if otras:
        raise ErrorConfig('CFG-02', 'config/options.ini: unknown section [%s]; only [general] is allowed.'
                          % otras[0])
    if cp.has_section('general'):
        for clave, valor in cp.items('general'):
            if clave not in OPCIONES:   # EN-G: una clave de la 1.6.0 dice cuál es la nueva
                ayuda = ('it is now ' + CLAVES_VIEJAS[clave]) if clave in CLAVES_VIEJAS else \
                    'valid options: ' + ', '.join(sorted(OPCIONES))
                raise ErrorConfig('CFG-03', 'config/options.ini: unknown option %s: %s.' % (clave, ayuda))
            if '\n' in valor:   # configparser toma una línea con sangría como parte del valor de arriba
                raise ErrorConfig('CFG-01', 'config/options.ini is not valid (%s). %s' % (
                    'a line after "%s" starts with a space' % clave, 'Remove the spaces at the start of that line.'))
            valor = valor.strip()
            if clave == 'pseudonymize':
                if valor.lower() not in SI_NO:
                    raise ErrorConfig('CFG-04', 'config/options.ini: pseudonymize must be "yes" or "no".')
                seudo = SI_NO[valor.lower()]
            elif valor:
                args.append('%s=%s' % (OPCIONES[clave], valor))   # '=' por si el valor empieza con '-'
    return args, seudo


def leer_esperados(carpeta):
    """D47: config/expected_devices.txt, opcional (por presencia). None si no existe; si no, [(clave, nombre)] sin
    claves repetidas, en el orden del archivo. UTF-8 (se tolera BOM), un nombre por línea; '#' empieza un
    comentario y las líneas vacías se ignoran. La clave es la de los equipos de Netcap (host_key: sin mayúsculas ni
    dominio). Ilegible, con bytes NUL o mal codificado: ErrorConfig (código 1 antes de procesar)."""
    ruta = os.path.join(carpeta, ESPERADOS)
    if not os.path.exists(ruta):
        return None
    try:
        with open(netcap.fs_path(ruta), 'rb') as fh:
            datos = fh.read()
        if b'\x00' in datos:
            raise ErrorConfig('CFG-05', ESPERADOS_ERROR % 'NUL bytes: not UTF-8 text')
        texto = datos.decode('utf-8-sig')
    except (OSError, UnicodeDecodeError) as exc:
        raise ErrorConfig('CFG-05', ESPERADOS_ERROR % type(exc).__name__)
    out, vistos = [], []
    for linea in texto.splitlines():
        nombre = linea.split('#', 1)[0].strip()
        clave = netcap.host_key(nombre)
        entero = netcap.host_name(nombre)
        if clave and not any(netcap.same_host(entero, x) for x in vistos):
            vistos.append(entero)
            out.append((clave, nombre))
    return out


def carpeta_salida(base, prefijo=''):
    """output/<prefijo><AAAAMMDD_HHMMSS>; si existe, _2, _3... Nunca se reutiliza una carpeta (Netcap la crea)."""
    sello = prefijo + datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    ruta, n = os.path.join(base, sello), 1
    while os.path.exists(ruta):
        n += 1
        ruta = os.path.join(base, '%s_%d' % (sello, n))
    return ruta


def sello(carpeta):
    """180-A: el AAAAMMDD_HHMMSS de una carpeta de carpeta_salida (sin prefijo ni _2), para el nombre del Excel."""
    return re.search(r'([0-9]{8}_[0-9]{6})(?:_[0-9]+)?\Z', os.path.basename(carpeta)).group(1)


def validar_llave(path):
    try:
        with open(path, 'r', encoding='utf-8') as fh:
            ok = re.match(r'^[0-9a-fA-F]{32,128}$', fh.read().strip())
    except (OSError, UnicodeDecodeError):
        ok = None
    if not ok:
        raise ErrorConfig('CFG-08', '%s is not a valid pseudonym key. Restore it from a backup or delete it (a new one is '
                          'created and the IP addresses get pseudonyms different from earlier runs).' % path)


def traducir(msg):
    """Mensajes de Netcap: la bandera se reemplaza por el archivo de config/ que la origina."""
    for nombre, bandera in CONFIG_ARCHIVOS:
        msg = msg.replace(bandera, 'config/' + nombre)
    return msg.replace('--org-label', 'organization (config/options.ini)').replace(
        '--project-label', 'project (config/options.ini)')


def datos_manifiesto(raiz):
    """Producto, versiones y SHA-256 de cada .py del producto (manifest.json)."""
    motor = []
    for base, dirs, nombres in os.walk(os.path.join(raiz, 'motor')):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        rel = os.path.relpath(base, raiz).replace(os.sep, '/')
        motor.extend(rel + '/' + n for n in nombres if n.endswith('.py'))
    archivos = ['process.py'] + sorted(motor)
    sha = {}
    for rel in archivos:
        p = os.path.join(raiz, *rel.split('/'))
        if os.path.isfile(p):
            sha[rel] = netcap.sha256_file(p)
    return {'product': 'ConfigParser', 'product_version': __version__,
            'engine_versions': {'netcap_parser': netcap.__version__, 'fmc_acp': fmc_acp.__version__},
            'product_files_sha256': sha}


def pausa():
    """Con doble clic la ventana no se cierra sola; sin consola interactiva no bloquea."""
    try:
        if sys.stdin is not None and sys.stdout is not None and sys.stdin.isatty() and sys.stdout.isatty():
            input('Press Enter to close...')
    except (EOFError, KeyboardInterrupt, OSError, ValueError):
        pass
