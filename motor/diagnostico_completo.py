# -*- coding: utf-8 -*-
"""Parte completa del diagnóstico (1.6.1, 161-D2; docs/ARQUITECTURA.md §19, D80 y D81).

diagnose.py importa este módulo solo con la copia íntegra y sin diario de parche. Cada sección recibe (raiz, ctx)
y devuelve líneas armadas con ctx['L'] (las plantillas de diagnose_templates.py, que diagnose.py vuelve a
validar); lo que copia del disco va a ctx['zip'], ya validado. Nunca textos de ErrorConfig ni de comprobar, valores de
configuración, nombres de archivo del cliente ni rutas absolutas. Ninguna sección lanza por un archivo del cliente:
lo que no se puede leer sale como código de motivo, tipo de excepción o «line omitted».

- configuracion: cada archivo conocido de config/ (y output/pseudonym_key.txt) con su código de motivo, de las
  funciones del producto (orquestador.validar_mapa, leer_opciones, leer_esperados y validar_llave;
  previa.destinatarios). Los demás archivos de config/ se cuentan. De age_recipients.txt: cuántas llaves y los
  últimos 8 caracteres de cada llave válida (cifrado.llave_publica); de una línea no válida, solo el código. EN-P2:
  los nombres de la 1.6.0 que se encuentren (previa.nombres_viejos, CFG-11), uno por línea, sin detenerse.
- corridas: local_only/trace.txt de las CORRIDAS corridas más recientes (carpetas <AAAAMMDD_HHMMSS>[_n] de
  output/; nunca check_* ni diagnose_*; en el zip, bajo RUNS/) con su código final, y output/last_error.txt. Se
  validan línea por línea con las plantillas de traza.py y huecos tipados (validar_traza).
- autoprueba: orquestador.comprobar(raiz, ultimo_error=False) con la consola apartada (sus textos no salen); solo su
  código de salida y su código de motivo. Después borra su carpeta, con resguardo (borrar_autoprueba).
- cifrar_zip (D80): diagnostic.zip -> diagnostic.zip.age, verificado de ida y vuelta; luego borra el zip en claro.

Tiempo (EG12): corridas y autoprueba miran el mismo presupuesto que la entrada (ctx['inicio'], ctx['presupuesto']).
"""

import datetime
import hashlib
import io
import os
import re
import shutil
import stat
import sys
import zipfile

from . import cifrado
from . import motivos
from . import orquestador
from . import previa
from . import traza
from .previa import ErrorConfig

J = os.path.join
CONFIG = tuple(n for n, _ in orquestador.CONFIG_ARCHIVOS) + ('options.ini', previa.DESTINATARIOS,
                                                             orquestador.ESPERADOS)
LLAVE = 'output/' + orquestador.LLAVE
CODIGO_LLAVE = 'PRE-05'   # una línea de age_recipients.txt que no es una llave válida
LLAVES_MAX, LLAVES_BYTES = 30, 1 << 20   # llaves con detalle y bytes leídos del archivo
CORRIDAS = 3
RUNS = 'runs'   # EN-P4b: carpeta de las trazas en el zip del diagnóstico (antes corridas/)
CORRIDA = re.compile(r'([0-9]{8}_[0-9]{6})(?:_([0-9]+))?\Z')
TRAZA_MAX = 4 << 20   # de una traza más grande se leen los últimos TRAZA_MAX bytes
MARCA = 'diagnose_selftest.txt'
COMPROBACION = re.compile(r'check_[0-9]{8}_[0-9]{6}(?:_[0-9]+)?\Z')
ESPECIALES = frozenset(['<module>', '<lambda>', '<listcomp>', '<dictcomp>', '<setcomp>', '<genexpr>', 'unknown'])
PRODUCTO = ('motor', 'netcap')
_DEFINICION = re.compile(r'^[ \t]*(?:async[ \t]+)?(?:def|class)[ \t]+([A-Za-z_][A-Za-z0-9_]*)', re.M)


def _agotado(ctx):
    return (datetime.datetime.now() - ctx['inicio']).total_seconds() >= ctx['presupuesto']


# --- configuración ---------------------------------------------------------------------------------------------------

def configuracion(raiz, ctx):
    L, carpeta = ctx['L'], J(raiz, 'config')
    validadores = {'zones_map.csv': orquestador.validar_mapa, 'networks_map.csv': orquestador.validar_mapa,
                   'lifecycle.csv': orquestador.validar_mapa, 'manuf.txt': orquestador.validar_mapa, 'logo.png': None,
                   'options.ini': lambda c, n: orquestador.leer_opciones(J(c, n)),
                   orquestador.ESPERADOS: lambda c, n: orquestador.leer_esperados(c)}
    lineas = []
    for nombre in CONFIG:
        if nombre == previa.DESTINATARIOS:
            lineas += _destinatarios(raiz, ctx)
            continue
        ruta = J(carpeta, nombre)
        presente = (os.path.exists if nombre == orquestador.ESPERADOS else os.path.isfile)(ruta)   # como leer_config
        validar = validadores[nombre]
        lineas.append(_estado(ctx, nombre, presente, validar and (lambda v=validar, n=nombre: v(carpeta, n))))
    llave = J(raiz, 'output', orquestador.LLAVE)
    lineas.append(_estado(ctx, LLAVE, os.path.isfile(llave), lambda: orquestador.validar_llave(llave)))
    viejos = previa.nombres_viejos(raiz)   # EN-P2 (R4): process y check se detienen (CFG-11); aquí solo se listan
    nuestros = CONFIG + tuple(v[len('config/'):] for v, _, _ in viejos if v.startswith('config/'))
    otros = [n for n in os.listdir(carpeta) if n not in nuestros] if os.path.isdir(carpeta) else []
    return lineas + [L('cfg_otros', len(otros))] + [L('cfg_viejo', v, n) for v, n, _ in viejos]


def _estado(ctx, nombre, presente, validar):
    """La línea de un archivo: not present, present (no se valida), valid o su código de motivo (nunca el texto)."""
    L = ctx['L']
    if not presente:
        return L('cfg', nombre, 'not present')
    if validar is None:
        return L('cfg', nombre, 'present')
    try:
        validar()
    except ErrorConfig as exc:
        return L('cfg_motivo', nombre, exc.codigo)
    except Exception as exc:
        return L('cfg_falla', nombre, ctx['excepcion'](exc))
    return L('cfg', nombre, 'valid')


def _destinatarios(raiz, ctx):
    """previa.destinatarios (PRE-04, PRE-05 o PRE-06) y el detalle de las llaves. Con llaves, ctx['llaves'] (D80)."""
    nombre = previa.DESTINATARIOS
    resultado = []
    linea = _estado(ctx, nombre, True, lambda: resultado.append(previa.destinatarios(raiz)))
    if resultado and resultado[0] is None:
        return [ctx['L']('cfg', nombre, 'not present')]
    if resultado:
        ctx['llaves'] = resultado[0][0]
    return [linea] + _llaves(J(raiz, 'config', nombre), ctx['L'])


def _llaves(ruta, L):
    """Cuántas llaves y, de las primeras LLAVES_MAX, los últimos 8 caracteres de cada válida o el código."""
    try:
        with open(ruta, 'rb') as fh:
            texto = fh.read(LLAVES_BYTES).decode('utf-8-sig', 'replace')
    except OSError:
        return []
    llaves = [ln.strip() for ln in texto.splitlines() if ln.strip() and not ln.strip().startswith('#')]
    lineas = [L('cfg_llaves', len(llaves))]
    for i, linea in enumerate(llaves[:LLAVES_MAX], 1):
        try:
            cifrado.llave_publica(linea)
        except Exception:
            lineas.append(L('cfg_llave_mal', i, CODIGO_LLAVE))
        else:
            lineas.append(L('cfg_llave', i, linea[-8:]))
    if len(llaves) > LLAVES_MAX:
        lineas.append(L('cfg_llaves_mas', len(llaves) - LLAVES_MAX))
    return lineas


# --- corridas --------------------------------------------------------------------------------------------------------

def corridas(raiz, ctx):
    L, salida = ctx['L'], J(raiz, 'output')
    encontradas = []
    for nombre in (os.listdir(salida) if os.path.isdir(salida) else []):
        m = CORRIDA.match(nombre)
        if m and os.path.isdir(J(salida, nombre)):
            encontradas.append(((m.group(1), int(m.group(2) or 1)), nombre))
    lineas = [] if encontradas else [L('corridas_no')]
    for _orden, nombre in sorted(encontradas, reverse=True)[:CORRIDAS]:
        ruta = J(salida, nombre, 'local_only', traza.ARCHIVO)
        if _agotado(ctx):
            lineas.append(L('corrida_sin_leer', nombre))
        elif not os.path.isfile(ruta):
            lineas.append(L('corrida_sin_traza', nombre))
        else:
            buenas, omitidas, nombres, recortada = _copiar(ruta, '%s/%s/%s' % (RUNS, nombre, traza.ARCHIVO),
                                                           traza.PLANTILLAS, raiz, ctx)
            finales = [b for b, n in zip(buenas, nombres) if n and n.startswith('FIN_') and n != 'FIN_ARCHIVO']
            final = re.search(r' end: code (-?[0-9]+|unknown)', finales[-1]).group(1) if finales \
                else 'no final line'
            lineas.append(L('corrida', nombre, len(buenas), omitidas, final))
            if recortada:
                lineas.append(L('corrida_recortada', nombre, traza.tamano(TRAZA_MAX)))
    ruta = J(salida, traza.ULTIMO)
    if not os.path.isfile(ruta):
        return lineas + [L('ultimo_no')]
    buenas, omitidas, nombres, _ = _copiar(ruta, 'output/' + traza.ULTIMO, traza.PLANTILLAS_ULTIMO, raiz, ctx)
    lineas.append(L('ultimo', len(buenas), omitidas))
    errores = [b for b, n in zip(buenas, nombres) if n in ('ULTIMO_ERROR', 'ULTIMO_ERROR_REF')]
    if errores:
        lineas.append(L('ultimo_error', errores[-1].split(' ', 2)[1]))
    return lineas


def _copiar(ruta, miembro, plantillas, raiz, ctx):
    """Lee, valida y agrega al zip. (líneas, omitidas, plantilla de cada línea, recortada)."""
    with open(ruta, 'rb') as fh:
        fh.seek(0, 2)
        tam = fh.tell()
        fh.seek(max(0, tam - TRAZA_MAX))
        datos = fh.read(TRAZA_MAX)
    crudas = datos.decode('utf-8', 'replace').split('\n')
    if tam > TRAZA_MAX:
        crudas = crudas[1:]   # la primera, cortada
    if crudas and crudas[-1] == '':
        crudas.pop()
    buenas, omitidas, nombres = validar_traza([c[:-1] if c.endswith('\r') else c for c in crudas], plantillas,
                                              ctx['rutas'], raiz)
    ctx['zip'].append((miembro, buenas))
    ctx['omitidas'] += omitidas
    return buenas, omitidas, nombres, tam > TRAZA_MAX


# --- validador de líneas de traza (D81): plantillas de traza.py con huecos tipados ----------------------------------

_EXPRESIONES = {}
_DEFINIDAS = {}


def _expresion(plantilla):
    if plantilla not in _EXPRESIONES:
        partes = re.split(r'\{([a-z_0-9]+)\}', plantilla)
        _EXPRESIONES[plantilla] = (re.compile(''.join(
            re.escape(p) if i % 2 == 0 else '(%s)' % traza.HUECOS[p] for i, p in enumerate(partes)) + r'\Z'),
            partes[1::2])
    return _EXPRESIONES[plantilla]


def excepciones():
    """Conjunto cerrado de tipos (como traza.tipo): builtins, las clases del producto y las de la biblioteca estándar
    que usa el producto (traza.MODULOS_EXCEPCION), entre los módulos cargados, y OtraExcepcion."""
    tipos = {traza.OTRA_EXCEPCION}
    for modulo in list(sys.modules.values()):
        for valor in list(getattr(modulo, '__dict__', {}).values()):
            if isinstance(valor, type) and issubclass(valor, BaseException):
                origen = getattr(valor, '__module__', '') or ''
                raiz_ = origen.split('.')[0]
                if origen == 'builtins' or raiz_ in PRODUCTO:
                    tipos.add(valor.__name__)
                elif raiz_ in traza.MODULOS_EXCEPCION:
                    tipos.add('%s.%s' % (raiz_, valor.__name__))
    return tipos


def _archivo(ruta, rutas, raiz):
    """El archivo de una ruta de la pila, del producto (en rutas) o de la biblioteca estándar; None si no vale."""
    if ruta.startswith('<python>/'):
        miembros = traza.miembros_stdlib()
        if miembros:   # W-02: Python embebible; el módulo es un miembro de pythonNN.zip (.py o .pyc), sin isfile
            rel = ruta[9:]
            return next(((traza.STDLIB, m) for m in (rel + '.py', rel + '.pyc', rel + '/__init__.py',
                                                     rel + '/__init__.pyc') if m in miembros), None)
        base = J(traza.STDLIB, *ruta[9:].split('/'))
        return next((p for p in (base + '.py', J(base, '__init__.py')) if os.path.isfile(p)), None)
    return J(raiz, *ruta.split('/')) if ruta in rutas else None


def _definida(archivo, funcion):
    """La función (o clase) está definida en el archivo: se busca «def»/«class» con ese nombre."""
    if archivo not in _DEFINIDAS:
        try:
            if isinstance(archivo, tuple):   # W-02: (pythonNN.zip, miembro)
                _DEFINIDAS[archivo] = _definidas_zip(*archivo)
            else:
                with open(archivo, encoding='utf-8', errors='replace') as fh:
                    _DEFINIDAS[archivo] = frozenset(_DEFINICION.findall(fh.read()))
        except (OSError, zipfile.BadZipFile, ValueError, EOFError, TypeError):
            _DEFINIDAS[archivo] = frozenset()
    return funcion in _DEFINIDAS[archivo]


def _definidas_zip(zip_, miembro):
    """W-02: los nombres definidos en un miembro del zip de la biblioteca: «def»/«class» del .py o, en un .pyc, los
    nombres ASCII cortos que guarda (TYPE_SHORT_ASCII de marshal, con y sin FLAG_REF: tipo, largo y bytes). En un
    .pyc el nombre de la función está siempre así; sin marshal (prohibido en el producto)."""
    with zipfile.ZipFile(zip_) as zf:
        datos = zf.read(miembro)
    if not miembro.endswith('.pyc'):
        return frozenset(_DEFINICION.findall(datos.decode('utf-8', 'replace')))
    nombres = set()
    for m in _CORTO.finditer(datos):   # con solapamiento: cada posición
        i = m.start() + 2
        nombre = datos[i:i + datos[i - 1]]
        if re.match(br'[A-Za-z_][A-Za-z0-9_]*\Z', nombre):
            nombres.add(nombre.decode('ascii'))
    return frozenset(nombres)


_CORTO = re.compile(b'(?=[\x5a\x7a\xda\xfa][\x01-\xff])')   # marshal: «Z» o «z» (|0x80) y el largo


def _tipado(valores, rutas, raiz, tipos, modulos):
    archivo = None
    for hueco, valor in valores:
        if hueco == 'excepcion' and valor not in tipos:
            return False
        if hueco == 'codigo' and valor not in motivos.DESCRIPCION:
            return False
        if hueco == 'ref' and valor.split(':', 1)[0] not in modulos:
            return False
        if hueco == 'ruta':
            archivo = None if valor == traza.OTRO else _archivo(valor, rutas, raiz)
            if archivo is None and valor != traza.OTRO:
                return False
        if hueco == 'funcion' and valor not in ESPECIALES and (archivo is None or not _definida(archivo, valor)):
            return False
    return True


def validar_traza(lineas, plantillas, rutas, raiz):
    """(líneas, omitidas, plantilla de cada una o None). La que no casa con una plantilla y sus huecos tipados es
    «line omitted»: excepción del conjunto cerrado, código del catálogo, referencia de un módulo del producto, ruta
    del producto o de la biblioteca estándar y función definida en ese archivo (con <otro>, solo <module> y afines)."""
    tipos = excepciones()
    modulos = {r.rsplit('/', 1)[-1][:-3] for r in rutas if r.endswith('.py')} | {'unknown'}
    buenas, nombres = [], []
    for linea in lineas:
        nombre = None
        for candidata, plantilla in plantillas:
            rx, huecos = _expresion(plantilla)
            m = rx.match(linea)
            if m and _tipado(list(zip(huecos, m.groups())), rutas, raiz, tipos, modulos):
                nombre = candidata
                break
        buenas.append(linea if nombre else 'line omitted')
        nombres.append(nombre)
    return buenas, sum(1 for n in nombres if n is None), nombres


# --- autoprueba ------------------------------------------------------------------------------------------------------

def autoprueba(raiz, ctx):
    L = ctx['L']
    if _agotado(ctx):
        return [L('autoprueba_tiempo', ctx['presupuesto'])]
    registro = {'marca': (MARCA, 'diagnostico %d %s\n' % (os.getpid(), os.urandom(16).hex()))}
    originales = sys.stdout, sys.stderr
    sys.stdout = sys.stderr = io.StringIO()   # los textos de comprobar no se muestran ni van al paquete
    try:
        codigo = orquestador.comprobar(raiz, ultimo_error=False, autoprueba=registro)
    finally:
        sys.stdout, sys.stderr = originales
    motivo = getattr(registro.get('traza'), 'motivo', None)
    lineas = [L('autoprueba_motivo', codigo, motivo) if motivo else L('autoprueba', codigo)]
    if 'carpeta' in registro and not borrar_autoprueba(J(raiz, 'output'), registro['carpeta'], registro['marca']):
        lineas.append(L('autoprueba_queda'))
    return lineas


def _enlace(ruta):
    """Enlace simbólico, o en Windows cualquier punto de reanálisis (unión, montaje, nube): no se borra."""
    st = os.lstat(ruta)
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & 0x400)


def borrar_autoprueba(salida, carpeta, marca):
    """Borra la carpeta de la autoprueba solo si es hija directa de output/ con nombre check_<fecha>, no es
    un enlace ni tiene enlaces dentro y guarda la marca propia de este proceso (marca: (nombre, texto)). True si la
    borró; ante cualquier duda, no borra nada."""
    try:
        salida, nombre = os.path.abspath(salida), os.path.basename(carpeta)
        if os.path.dirname(os.path.abspath(carpeta)) != salida or not COMPROBACION.match(nombre):
            return False
        if os.path.normcase(os.path.realpath(carpeta)) != os.path.normcase(J(os.path.realpath(salida), nombre)) \
                or _enlace(carpeta):
            return False
        ruta = J(carpeta, marca[0])
        if _enlace(ruta) or not stat.S_ISREG(os.lstat(ruta).st_mode):
            return False
        with open(ruta, 'r', encoding='ascii') as fh:
            if fh.read(len(marca[1]) + 1) != marca[1]:
                return False
        for base, dirs, archivos in os.walk(carpeta):
            if any(_enlace(J(base, n)) for n in dirs + archivos):
                return False
        shutil.rmtree(carpeta)
        return True
    except (OSError, ValueError):
        return False


# --- cifrado (D80) ---------------------------------------------------------------------------------------------------

def cifrar_zip(ruta, llaves):
    """ruta -> ruta.age (cifrar_archivo y verificar_archivo, como el export.zip de D45) y borra ruta. Si algo falla,
    borra el .tmp y el .age, deja ruta y lanza."""
    age, tmp = ruta + '.age', ruta + '.age.tmp'
    try:
        h = hashlib.sha256()
        with open(ruta, 'rb') as fh:
            for bloque in iter(lambda: fh.read(1 << 20), b''):
                h.update(bloque)
        cifrado.verificar_archivo(tmp, cifrado.cifrar_archivo(ruta, tmp, llaves), h.hexdigest())
        os.replace(tmp, age)
        os.remove(ruta)
    except BaseException:
        for p in (tmp, age):
            try:
                os.remove(p)
            except OSError:
                pass
        raise
