# -*- coding: utf-8 -*-
"""Flujo sin banderas de ConfigParser (docs/ARQUITECTURA.md, sección 6).

entrada/ -> Netcap (con el manejador ACP para .pdf) -> salida/<AAAAMMDD_HHMMSS>/export.zip

Garantías: no modifica entrada/, escribe solo en salida/ (y crea entrada/ si no existe), nunca muestra una traza
y, ante un error o una interrupción, no deja nada sin verificar en export/ ni en export.zip.

1.6.0 (D44): antes de crear la carpeta de la corrida, la verificación previa (previa.py). comprobar() la corre y
luego procesa una captura sintética en salida/comprobacion_<AAAAMMDD_HHMMSS>/ (resultado/) sin leer entrada/.
"""

import configparser
import datetime
import os
import re
import shutil
import sys

from . import __version__
from . import fmc_acp
from . import netcap_parser as netcap
from . import previa
from .manejador_acp import ManejadorACP
from .previa import ErrorConfig   # D44: definida en previa.py para que previa no importe este módulo

# config/<archivo> -> bandera de Netcap
CONFIG_ARCHIVOS = (('zones_map.csv', '--zones'), ('networks_map.csv', '--networks'), ('ciclo.csv', '--lifecycle'),
                   ('logo.png', '--logo'))
OPCIONES = {'organizacion': '--org-label', 'proyecto': '--project-label', 'seudonimizar': None}
SI_NO = {'si': True, 'sí': True, 'no': False}
LLAVE = 'llave_seudonimos.txt'


def main(raiz=None):
    """procesar.py. Devuelve el código de salida del producto: 0, 1, 2 o 3 (ver README.md)."""
    return _envolver(_correr, raiz)


def comprobar(raiz=None):
    """comprobar.py (D44): verificación previa y corrida sobre la captura sintética. Mismos códigos."""
    return _envolver(_comprobar, raiz)


def _envolver(funcion, raiz):
    """Consola tolerante, nunca una traza, pausa final y el código de salida."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors='replace')
        except (AttributeError, ValueError):
            pass
    try:
        codigo = funcion(os.path.abspath(raiz or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    except ErrorConfig as exc:
        print('ERROR: %s' % exc, file=sys.stderr)
        codigo = 1
    except Exception as exc:   # nunca una traza: puede citar contenido de la entrada
        # fuera de netcap.run_guarded no hay nada sin verificar en export/ (antes no existe; después ya se verificó)
        codigo = netcap._internal_error(exc, None)
    except KeyboardInterrupt:
        print('Interrumpido.', file=sys.stderr)
        codigo = 1
    pausa()
    return codigo


def _correr(raiz):
    _cabecera()
    entrada = os.path.join(raiz, 'entrada')
    n = contar_entradas(entrada)
    print('Entradas: %s (%d archivos)' % (entrada, n))
    if n == 0:
        raise ErrorConfig('No hay archivos en %s. Copie ahí las salidas de los comandos (txt, log, docx, rtf, csv '
                          'del FMC) y el PDF de la Access Control Policy, y vuelva a ejecutar procesar.py.' % entrada)
    args, seudo = _config(raiz)
    _previa(raiz, entrada)
    base = os.path.join(raiz, 'salida')
    extra, llave_previa = _seudonimos(base, seudo)
    opts = _opciones(raiz, ['--input', entrada, '--output', carpeta_salida(base)] + args + extra)
    return _ejecutar(opts, base, seudo, llave_previa)


def _comprobar(raiz):
    """No lee ni exige entrada/: en salida/comprobacion_<fecha_hora>/ van la captura sintética (entrada_sintetica/)
    y la corrida con la config/ real (resultado/: Netcap no admite la entrada dentro de --output). La llave de
    seudónimos se usa si existe; no se crea."""
    _cabecera()
    print('Comprobación: verificación previa y una corrida con una captura sintética (no lee entrada/).')
    args, seudo = _config(raiz)
    _previa(raiz, None)
    base = os.path.join(raiz, 'salida')
    extra, llave_previa = _seudonimos(base, seudo)
    carpeta = carpeta_salida(base, 'comprobacion_')
    entrada = os.path.join(carpeta, 'entrada_sintetica')
    opts = _opciones(raiz, ['--input', entrada, '--output', os.path.join(carpeta, 'resultado')] + args + extra)
    previa.escribir_captura(entrada)
    codigo = _ejecutar(opts, base, seudo, llave_previa, persistir_llave=False)
    if codigo == 0:
        print(previa.LISTO)
    return codigo


def _cabecera():
    print('ConfigParser %s (Netcap %s, ACP %s)' % (__version__, netcap.__version__, fmc_acp.__version__))
    print('Python %s (%s)' % (sys.version.split()[0], sys.executable or '?'))   # D43: con qué Python corre


def _config(raiz):
    """leer_config y su línea de consola. Devuelve (argumentos para Netcap, seudonimizar)."""
    args, usados, seudo = leer_config(os.path.join(raiz, 'config'))
    print('Configuración: %s; seudonimización: %s' % (
        ', '.join(usados) or '(ninguna)', 'sí (las direcciones IP van seudonimizadas)' if seudo
        else 'no (el paquete lleva las direcciones IP reales)'))
    return args, seudo


def _previa(raiz, entrada):
    """D44: verificación previa (ErrorConfig si falla) y su línea de consola."""
    n, libre = previa.verificar(raiz, entrada)
    if n is None:
        print(previa.LINEA_SIN_SUMAS)
    print(previa.LINEA_CORRECTA % ('no verificada' if n is None else '%d archivos' % n, libre))


def _seudonimos(base, seudo):
    """(argumentos, hay llave previa). Con seudonimización, la llave de salida/ se valida y se usa si existe."""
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
        raise ErrorConfig(traducir(str(exc)))


def _ejecutar(opts, base, seudo, llave_previa, persistir_llave=True):
    """Corre Netcap. Sin llave previa, la generada se copia a salida/ (base) solo si persistir_llave."""
    llave = os.path.join(base, LLAVE)
    run, codigo = netcap.run_guarded(opts)
    if seudo and not llave_previa and persistir_llave:
        generada = os.path.join(opts.output, 'local_only', 'pseudonym_key.txt')
        if os.path.isfile(generada):
            shutil.copyfile(generada, llave)
    if run is None:
        return codigo
    netcap.print_console_summary(run)
    if seudo and (llave_previa or persistir_llave):
        print('Llave de seudónimos: %s (%s). No la envíe: con ella se revierten los seudónimos.'
              % (llave, 'reutilizada' if llave_previa else 'nueva'))
    return codigo


def contar_entradas(entrada):
    """Crea entrada/ si no existe. Cuenta los archivos utilizables (sin ocultos, ~$*, .gitkeep)."""
    if not os.path.isdir(entrada):
        try:
            os.makedirs(entrada)
        except OSError:
            raise ErrorConfig('No se pudo crear la carpeta %s.' % entrada)
        return 0
    n = 0
    for root, dirs, files in os.walk(entrada):
        dirs[:] = [d for d in dirs if not netcap._is_hidden(os.path.join(root, d), d)]
        n += sum(1 for f in files if not netcap._is_hidden(os.path.join(root, f), f))
    return n


def leer_config(carpeta):
    """(argumentos para Netcap, archivos usados, seudonimizar). Los *.ejemplo.* nunca se usan."""
    args, usados = [], []
    for nombre, bandera in CONFIG_ARCHIVOS:
        p = os.path.join(carpeta, nombre)
        if os.path.isfile(p):
            args += [bandera, p]
            usados.append(nombre)
    # Los mapas se validan aquí para que el error cite config/<archivo> y no la bandera de Netcap.
    try:
        for nombre, bandera in CONFIG_ARCHIVOS[:3]:
            if nombre in usados:
                p = os.path.join(carpeta, nombre)
                {'--zones': netcap.DomainResolver.load_zones, '--networks': netcap.DomainResolver.load_networks,
                 '--lifecycle': netcap.load_lifecycle}[bandera](p)
    except netcap.FatalError as exc:
        raise ErrorConfig(traducir(str(exc)))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ErrorConfig('No se pudo leer un archivo de config/ (%s).' % type(exc).__name__)
    seudo = False   # D20 (1.2.0): por defecto el paquete lleva las IP reales (inventario de IP)
    ini = os.path.join(carpeta, 'opciones.ini')
    if os.path.isfile(ini):
        cp = configparser.ConfigParser(interpolation=None)
        try:
            with open(ini, 'r', encoding='utf-8-sig') as fh:
                cp.read_file(fh)
        except (configparser.Error, UnicodeDecodeError, OSError) as exc:
            raise ErrorConfig('config/opciones.ini no es válido (%s).' % type(exc).__name__)
        otras = [s for s in cp.sections() if s != 'general']
        if otras:
            raise ErrorConfig('config/opciones.ini: sección desconocida [%s]; solo se admite [general].' % otras[0])
        if cp.has_section('general'):
            for clave, valor in cp.items('general'):
                if clave not in OPCIONES:
                    raise ErrorConfig('config/opciones.ini: clave desconocida "%s" (válidas: %s).'
                                      % (clave, ', '.join(sorted(OPCIONES))))
                valor = valor.strip()
                if clave == 'seudonimizar':
                    if valor.lower() not in SI_NO:
                        raise ErrorConfig('config/opciones.ini: seudonimizar debe ser "si" o "no".')
                    seudo = SI_NO[valor.lower()]
                elif valor:
                    args.append('%s=%s' % (OPCIONES[clave], valor))   # '=' por si el valor empieza con '-'
        usados.append('opciones.ini')
    return args, usados, seudo


def carpeta_salida(base, prefijo=''):
    """salida/<prefijo><AAAAMMDD_HHMMSS>; si existe, _2, _3... Nunca se reutiliza una carpeta (Netcap la crea)."""
    sello = prefijo + datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    ruta, n = os.path.join(base, sello), 1
    while os.path.exists(ruta):
        n += 1
        ruta = os.path.join(base, '%s_%d' % (sello, n))
    return ruta


def validar_llave(path):
    try:
        with open(path, 'r', encoding='utf-8') as fh:
            ok = re.match(r'^[0-9a-fA-F]{32,128}$', fh.read().strip())
    except (OSError, UnicodeDecodeError):
        ok = None
    if not ok:
        raise ErrorConfig('%s no es una llave válida. Restáurela desde un respaldo o bórrela (se generará una nueva '
                          'y las IP tendrán seudónimos distintos a los de corridas anteriores).' % path)


def traducir(msg):
    """Mensajes de Netcap: la bandera se reemplaza por el archivo de config/ que la origina."""
    for nombre, bandera in CONFIG_ARCHIVOS:
        msg = msg.replace(bandera, 'config/' + nombre)
    return msg.replace('--org-label', 'organizacion (config/opciones.ini)').replace(
        '--project-label', 'proyecto (config/opciones.ini)')


def datos_manifiesto(raiz):
    """Producto, versiones y SHA-256 de cada .py del producto (manifest.json)."""
    motor = []
    for base, dirs, nombres in os.walk(os.path.join(raiz, 'motor')):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        rel = os.path.relpath(base, raiz).replace(os.sep, '/')
        motor.extend(rel + '/' + n for n in nombres if n.endswith('.py'))
    archivos = ['procesar.py'] + sorted(motor)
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
            input('Presione Enter para cerrar...')
    except (EOFError, KeyboardInterrupt, OSError, ValueError):
        pass
