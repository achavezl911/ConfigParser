# -*- coding: utf-8 -*-
"""Traza técnica, último error y referencia legible (1.6.1, 161-C; docs/ARQUITECTURA.md §19, D77, D77b y D78).

- output/<corrida>/local_only/diagnostico.txt (D77), siempre y sin bandera. Las líneas se juntan en memoria hasta que
  Netcap prepara la carpeta de la corrida (evento «carpeta» del observador, netcap util.OBSERVER_EVENTS); desde ahí
  cada línea se agrega al disco en cuanto se escribe. La de inicio de un archivo queda escrita antes de procesarlo:
  una corrida cortada termina en el archivo en curso.
- Cada línea sale de una plantilla fija de PLANTILLAS con huecos tipados (HUECOS, §1.1): versiones, conteos,
  tamaños, extensiones y estados de listas cerradas, SHA-256 corto, tipo de excepción, rutas del producto y códigos
  de motivo. Nunca nombres de archivo de la entrada, nombres de equipo, IP, contenido, str(exc), rutas absolutas,
  usuario ni máquina. El validador de 161-D usa estas plantillas: solo se agregan entre versiones.
- Pasa por la misma depuración que run.log (evento «depuracion») como defensa adicional. Netcap deja el archivo
  fuera de su autochequeo de secretos (no hay código 3 por la traza) y fuera de export/: export.zip no cambia.
- output/ultimo_error.txt (D77b): código de motivo, comando, versión, fecha local y la referencia si hay; nunca el
  texto del error. Lo escriben los errores (código 1 de la previa o de la configuración, cifrado no hecho,
  FatalError de Netcap y excepciones). Una corrida que pasa la previa lo reemplaza con «sin error». Archivo temporal
  en output/ y os.replace; si output/ no se puede escribir, no falla (la consola ya muestra el código).
- Pila normalizada, referencia y huella (D78): se recorre exc.__traceback__. Rutas relativas al kit con «/», la
  biblioteca estándar como <python>/<módulo> y lo demás como <otro>. Referencia <módulo>:<línea>@<versión> del marco
  más profundo del producto, para dictar por teléfono; huella de 6 caracteres base32 del tipo y la pila sin números
  de línea, para agrupar el mismo fallo entre versiones. Van a la traza las excepciones por archivo («error_archivo»),
  por comando (161-D2: «error_comando», la falla de un parser; la consola no cambia) y las del orquestador.

Nada de esto lanza: una falla de escritura apaga la escritura en disco y la corrida sigue igual.
"""

import base64
import codecs
import datetime
import hashlib
import io
import os
import re
import shutil
import sys
import zipfile

from . import __version__
from . import fmc_acp
from . import netcap_parser as netcap
from . import ubicacion

ARCHIVO = 'diagnostico.txt'
ULTIMO = 'ultimo_error.txt'
MB = 1024 * 1024
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STDLIB = os.path.dirname(os.path.abspath(shutil.__file__))   # W-02: en el Python embebible, …\pythonNN.zip
PILA_MAX = 40        # marcos escritos: los PILA_PRIMEROS primeros y los últimos; los del medio se cuentan
PILA_PRIMEROS = 10

# --- listas cerradas (enumerados del validador); lo demás sale como «other» u «OtherException» (EN-G) --------------
EXTENSIONES = ('txt', 'log', 'cfg', 'conf', 'text', 'out', 'csv', 'docx', 'docm', 'doc', 'rtf', 'pdf', 'xml', 'json',
               'htm', 'html', 'md', 'xls', 'xlsx', 'zip', 'png', 'jpg')
CODIFICACIONES = ('utf-8', 'utf-16', 'ascii', 'cp437', 'cp850', 'cp852', 'cp858', 'cp1250', 'cp1252', 'iso8859-1',
                  'iso8859-15', 'mbcs')
ESTADOS = ('parsed', 'error', 'skipped_unsupported', 'skipped_corrupted', 'skipped_protected', 'skipped_duplicate')
PYTHONS = ('python', 'python38')
SERVICIOS = ('no', 'OneDrive', 'Google Drive', 'Dropbox', 'iCloud', 'network', 'other')
COMANDOS = ('process', 'check')   # EN-P1: como los guiones (process.py, check.py)
# 161-H (EN-B1): veredictos y claves del perfil de estructura (= netcap perfil.VERDICTS, COUNT_KEYS y PREFIX_KEYS)
VEREDICTOS = ('empty', 'script_without_prompts', 'prefixed_prompts', 'json_or_xml', 'other')
CLAVES_PERFIL = ('lines', 'nonblank', 'max_len', 'cmd_bare', 'cmd_decorated', 'prefixed_prompt', 'config_sig',
                 'json_xml', 'prefix_timestamp', 'prefix_bracket', 'prefix_label', 'prefix_spaces')
RANGOS_LINEA = ('<=80', '<=200', '<=1000', '>1000')   # max_len: el único valor que no es un entero
MODULOS_EXCEPCION = ('_csv', 'argparse', 'binascii', 'codecs', 'configparser', 'csv', 'datetime', 'hashlib', 'html',
                     'ipaddress', 'json', 'pyexpat', 're', 'shutil', 'struct', 'tempfile', 'xml', 'zipfile', 'zlib')
OTRA_EXCEPCION = 'OtherException'
OTRO = '<other>'

# --- plantillas (D81). {t}: tiempo desde el comienzo, mm:ss.d -------------------------------------------------------
CABECERA = ('ConfigParser {version} (Netcap {version_netcap}, ACP {version_acp}) · Python {version_python} ({python}) '
            '· {sistema} · CPU {cpu}')
AMBIENTE = ('console encoding {codificacion_consola}, file encoding {codificacion_archivos} · free space in output/: '
            '{libre_mb} MB · kit path: {largo_ruta} characters · synced: {servicio}')
CABECERA_INCOMPLETA = 'ConfigParser {version} · incomplete header ({excepcion})'
PREVIA = '{t} pre-check: passed (intact copy: {archivos} files)'
PREVIA_SIN_LISTA = '{t} pre-check: passed (intact copy: not checked)'
ENTRADA = '{t} input: {archivos} files ({extensiones}), {tamano}'
INICIO = '{t} start file {numero} ({extension}, {tamano}, {sha8})'
INICIO_SIN_DATOS = '{t} start file {numero} (no data)'
EXCEPCION = '{t} exception {excepcion} [ref {ref}, fingerprint {huella}]'
FIN_ARCHIVO = '{t} end file {numero}: {estado}, {equipos} {palabra_equipos}, {segundos} s'
ERROR = '{t} error {codigo}'
ERROR_EXCEPCION = '{t} error {codigo}: {excepcion} [ref {ref}, fingerprint {huella}]'
PILA = '        {ruta}:{funcion}:{linea}'
PILA_OMITIDOS = '        … {omitidos} frames'
FIN_0 = '{t} end: code 0 (package generated)'
FIN_1 = '{t} end: code 1 (error {codigo})'
FIN_1_INTERRUMPIDA = '{t} end: code 1 (interrupted)'
FIN_2 = '{t} end: code 2 (package generated; {omitidos} files skipped or with errors)'
FIN_3 = '{t} end: code 3 (no package: secret check)'
FIN_4 = '{t} end: code 4 (unencrypted package: encryption not done)'
FIN_OTRO = '{t} end: code {salida}'
# 161-D2: la falla de un parser (evento «error_comando»), seguida de su pila
EXCEPCION_COMANDO = '{t} exception in a command of file {numero}: {excepcion} [ref {ref}, fingerprint {huella}]'
# 161-H (EN-B1): perfil de estructura de un texto sin prompts (evento «perfil_archivo»), tras su fin de archivo
PERFIL = '{t} profile file {numero}: {veredicto} ({conteos})'
# EN-B3: estado final de un texto leído en modo script (evento «script_archivo»), tras su perfil
SCRIPT = '{t} file {numero} read as a script capture: {estado}, {equipos} {palabra_equipos}'
ULTIMO_ERROR = 'error {codigo} · {comando} · ConfigParser {version} · {fecha}'
ULTIMO_ERROR_REF = 'error {codigo} · {comando} · ConfigParser {version} · {fecha} · ref {ref} · fingerprint {huella}'
ULTIMO_SIN_ERROR = 'no error · {comando} · ConfigParser {version} · {fecha}'

PLANTILLAS = (('CABECERA', CABECERA), ('AMBIENTE', AMBIENTE), ('CABECERA_INCOMPLETA', CABECERA_INCOMPLETA),
              ('PREVIA', PREVIA), ('PREVIA_SIN_LISTA', PREVIA_SIN_LISTA), ('ENTRADA', ENTRADA), ('INICIO', INICIO),
              ('INICIO_SIN_DATOS', INICIO_SIN_DATOS), ('EXCEPCION', EXCEPCION), ('FIN_ARCHIVO', FIN_ARCHIVO),
              ('ERROR', ERROR), ('ERROR_EXCEPCION', ERROR_EXCEPCION), ('PILA', PILA), ('PILA_OMITIDOS', PILA_OMITIDOS),
              ('FIN_0', FIN_0), ('FIN_1', FIN_1), ('FIN_1_INTERRUMPIDA', FIN_1_INTERRUMPIDA), ('FIN_2', FIN_2),
              ('FIN_3', FIN_3), ('FIN_4', FIN_4), ('FIN_OTRO', FIN_OTRO), ('EXCEPCION_COMANDO', EXCEPCION_COMANDO),
              ('PERFIL', PERFIL), ('SCRIPT', SCRIPT))
PLANTILLAS_ULTIMO = (('ULTIMO_ERROR', ULTIMO_ERROR), ('ULTIMO_ERROR_REF', ULTIMO_ERROR_REF),
                     ('ULTIMO_SIN_ERROR', ULTIMO_SIN_ERROR))


def _lista(valores):
    return '|'.join(re.escape(v) for v in valores)


_VERSION = r'[0-9]+\.[0-9]+(?:\.[0-9]+)?'   # dos o tres grupos, nunca cuatro
_EXTENSION = _lista(EXTENSIONES + ('other', 'none'))
_CODIFICACION = _lista(CODIFICACIONES + ('other', 'none'))
_REF = r'[A-Za-z0-9_]+:[0-9]+@' + _VERSION
HUECOS = {
    't': r'[0-9]{2,}:[0-9]{2}\.[0-9]', 'segundos': r'-?[0-9]+\.[0-9]', 'tamano': r'[0-9]+(?:\.[0-9])? (?:B|KB|MB|GB)',
    'version': _VERSION, 'version_netcap': _VERSION, 'version_acp': _VERSION, 'version_python': _VERSION,
    'python': _lista([p + '\\' for p in PYTHONS] + ['external']), 'sistema': r'Windows [0-9]+\.[0-9]+\.[0-9]+|Linux|other',
    'cpu': '[0-9]+', 'codificacion_consola': _CODIFICACION, 'codificacion_archivos': _CODIFICACION,
    'libre_mb': '[0-9]+', 'largo_ruta': '[0-9]+', 'servicio': _lista(SERVICIOS), 'archivos': '[0-9]+',
    'extensiones': r'none|(?:%s) [0-9]+(?:, (?:%s) [0-9]+)*' % (_EXTENSION, _EXTENSION),
    'numero': '[0-9]+', 'extension': _EXTENSION, 'sha8': '[0-9a-f]{8}', 'estado': _lista(ESTADOS + ('other',)),
    'equipos': '[0-9]+', 'palabra_equipos': 'devices|device', 'excepcion': r'(?:[a-z_]+\.)?[A-Za-z_][A-Za-z0-9_]*',
    'ref': _REF, 'huella': '[A-Z2-7]{6}', 'codigo': '(?:PRE|CFG|COR|PAR)-[0-9]{2}',
    'ruta': r'[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*\.py|<python>(?:/[A-Za-z0-9_]+)+|<other>',
    'funcion': r'<?[A-Za-z_][A-Za-z0-9_]*>?', 'linea': '[0-9]+', 'omitidos': '[0-9]+', 'salida': '-?[0-9]+|unknown',
    'comando': _lista(COMANDOS), 'fecha': '[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}',
    # 161-H: «clave=entero» separados por «;», con las claves de CLAVES_PERFIL en su orden (max_len, un rango)
    'veredicto': _lista(VEREDICTOS),
    'conteos': ';'.join('%s=%s' % (re.escape(k), '(?:%s)' % _lista(RANGOS_LINEA) if k == 'max_len' else '[0-9]+')
                        for k in CLAVES_PERFIL),
}
_EXPRESIONES = {}


def expresion(plantilla):
    """La expresión regular de una plantilla: el texto fijo tal cual y cada hueco con la suya de HUECOS."""
    if plantilla not in _EXPRESIONES:
        partes = re.split(r'\{([a-z_0-9]+)\}', plantilla)
        _EXPRESIONES[plantilla] = re.compile(''.join(
            re.escape(p) if i % 2 == 0 else '(?:%s)' % HUECOS[p] for i, p in enumerate(partes)) + r'\Z')
    return _EXPRESIONES[plantilla]


def plantilla_de(linea, plantillas=PLANTILLAS):
    """El nombre de la plantilla con la que casa la línea, o None."""
    for nombre, plantilla in plantillas:
        if expresion(plantilla).match(linea):
            return nombre
    return None


# --- pila normalizada, referencia y huella (D78) --------------------------------------------------------------------

def miembros_stdlib():
    """W-02: los nombres de STDLIB cuando es un zip (Python embebible: pythonNN.zip con .pyc); vacío si es una
    carpeta o no se puede leer. Se lee una vez por ruta."""
    if STDLIB not in _MIEMBROS:
        miembros = frozenset()
        if os.path.isfile(STDLIB):
            try:
                with zipfile.ZipFile(STDLIB) as zf:
                    miembros = frozenset(zf.namelist())
            except (OSError, zipfile.BadZipFile, ValueError):
                pass
        _MIEMBROS[STDLIB] = miembros
    return _MIEMBROS[STDLIB]


_MIEMBROS = {}


def _sin_extension(rel):
    """«json/decoder.py» o «json/decoder.pyc» -> «json/decoder» (W-02: el zip del embebible trae .pyc)."""
    for ext in ('.pyc', '.py'):
        if rel.endswith(ext):
            return rel[:-len(ext)]
    return rel


def _ruta(archivo):
    """Ruta de un marco: relativa al kit con «/», <python>/<módulo> o <otro>. Nunca absoluta. W-02: con la biblioteca
    en pythonNN.zip, el marco trae la ruta dentro del zip (…\\python38.zip\\shutil.pyc) o el nombre relativo con el
    que se compiló (shutil.py); los dos son <python>/shutil."""
    if archivo.startswith('<frozen ') and archivo.endswith('>'):
        return _modulo_python(archivo[8:-1].replace('.', '/'))
    try:
        if not os.path.isabs(archivo):
            rel = _sin_extension(archivo.replace('\\', '/'))
            if miembros_stdlib() & {rel + '.py', rel + '.pyc'}:
                return _modulo_python(rel)
        ruta = os.path.abspath(archivo)
    except (TypeError, ValueError):
        return OTRO
    for base, es_python in ((STDLIB, True), (KIT, False)):
        prefijo = os.path.join(os.path.normcase(base), '')
        if os.path.normcase(ruta).startswith(prefijo):
            rel = ruta[len(prefijo):].replace(os.sep, '/')
            if es_python:
                return _modulo_python(_sin_extension(rel))
            partes = rel.split('/')
            if (rel.endswith('.py') and partes[0].lower() not in PYTHONS
                    and all(re.match(r'[A-Za-z0-9_]+\Z', p) for p in partes[:-1] + [partes[-1][:-3]])):
                return rel
            return OTRO
    return OTRO


def _modulo_python(rel):
    partes = rel.split('/')
    if partes[0] in ('site-packages', 'dist-packages') or not all(re.match(r'[A-Za-z0-9_]+\Z', p) for p in partes):
        return OTRO
    return '<python>/' + rel


def _funcion(nombre):
    return nombre if re.match(r'<?[A-Za-z_][A-Za-z0-9_]*>?\Z', nombre or '') else 'unknown'


def pila(exc):
    """[(ruta, función, línea)] de exc.__traceback__, del marco que atrapó al más profundo."""
    marcos = []
    tb = getattr(exc, '__traceback__', None)
    while tb is not None:
        codigo = tb.tb_frame.f_code
        marcos.append((_ruta(codigo.co_filename), _funcion(codigo.co_name), tb.tb_lineno))
        tb = tb.tb_next
    return marcos


def producto(ruta):
    """La ruta es del producto: motor/… o un guion de la raíz del kit."""
    return ruta.startswith('motor/') or ('/' not in ruta and ruta.endswith('.py'))


def referencia(marcos):
    """<módulo>:<línea>@<versión> del marco más profundo del producto (p. ej. conmutacion:412@1.6.1)."""
    for ruta, _funcion_, linea in reversed(marcos):
        if producto(ruta):
            return '%s:%d@%s' % (ruta.rsplit('/', 1)[-1][:-3], linea, __version__)
    return 'unknown:0@%s' % __version__


def huella(tipo_, marcos):
    """6 caracteres base32 del SHA-256 del tipo y la pila sin números de línea."""
    texto = '\n'.join([tipo_] + ['%s:%s' % (ruta, funcion) for ruta, funcion, _linea in marcos])
    return base64.b32encode(hashlib.sha256(texto.encode('utf-8')).digest()).decode('ascii')[:6]


def tipo(exc):
    """Nombre del tipo de excepción de un conjunto cerrado: builtins y las del producto por su nombre, las de la
    biblioteca estándar que usa el producto como <módulo>.<nombre>; las demás, OtraExcepcion."""
    clase = type(exc)
    nombre, modulo = getattr(clase, '__name__', ''), getattr(clase, '__module__', '') or ''
    if not re.match(r'[A-Za-z_][A-Za-z0-9_]*\Z', nombre):
        return OTRA_EXCEPCION
    raiz = modulo.split('.')[0]
    if modulo == 'builtins' or raiz in ('motor', 'netcap'):
        return nombre
    if raiz in MODULOS_EXCEPCION:
        return '%s.%s' % (raiz, nombre)
    return OTRA_EXCEPCION


def lineas_pila(marcos):
    """Las líneas PILA (y PILA_OMITIDOS si hay más de PILA_MAX marcos)."""
    if len(marcos) > PILA_MAX:
        resto = PILA_MAX - PILA_PRIMEROS
        omitidos = len(marcos) - PILA_MAX
        lineas = [_marco(m) for m in marcos[:PILA_PRIMEROS]] + [PILA_OMITIDOS.format(omitidos=omitidos)]
        return lineas + [_marco(m) for m in marcos[-resto:]]
    return [_marco(m) for m in marcos]


def _marco(marco):
    return PILA.format(ruta=marco[0], funcion=marco[1], linea=marco[2])


# --- ambiente -------------------------------------------------------------------------------------------------------

def _ahora():
    return datetime.datetime.now()


def extension(texto):
    """Extensión de la lista cerrada (sin punto); «none» si no tiene y «other» si no está en la lista."""
    e = (texto or '').lower().lstrip('.')
    return e if e in EXTENSIONES else ('other' if e else 'none')


def tamano(n):
    if n < 1024:
        return '%d B' % n
    for unidad, base in (('KB', 1024), ('MB', MB)):
        if n < base * 1024:
            return '%.1f %s' % (n / float(base), unidad)
    return '%.1f GB' % (n / float(MB * 1024))


def codificacion(nombre):
    if not nombre:
        return 'none'
    try:
        nombre = codecs.lookup(nombre).name
    except (LookupError, TypeError, ValueError):
        return 'other'
    return nombre if nombre in CODIFICACIONES else 'other'


def _python_usado():
    """python\\ o python38\\ si el Python que corre es el del kit; si no, external."""
    try:
        carpeta = os.path.dirname(os.path.abspath(sys.executable or ''))
        nombre = os.path.basename(carpeta).lower()
        if os.path.normcase(os.path.dirname(carpeta)) == os.path.normcase(KIT) and nombre in PYTHONS:
            return nombre + '\\'
    except (TypeError, ValueError):
        pass
    return 'external'


def _sistema():
    if hasattr(sys, 'getwindowsversion'):
        v = sys.getwindowsversion()
        return 'Windows %d.%d.%d' % (v[0], v[1], v[2])
    return 'Linux' if sys.platform.startswith('linux') else 'other'


def _libre_mb(raiz):
    salida = os.path.join(raiz, 'output')
    try:
        return shutil.disk_usage(salida if os.path.isdir(salida) else raiz).free // MB
    except (OSError, ValueError):
        return 0


def _servicio(raiz):
    try:
        nombre = ubicacion.servicio(raiz)
    except Exception:
        return 'no'
    if nombre is None:
        return 'no'
    return 'network' if nombre == ubicacion.RED else (nombre if nombre in SERVICIOS else 'other')


def contar(rutas):
    """(archivos, {extensión: cuántos}, bytes) de los archivos utilizables bajo rutas (sin ocultos), como Netcap."""
    conteo, total, n = {}, 0, 0
    for ruta in rutas:
        if os.path.isfile(ruta):
            lista = [(os.path.dirname(ruta), [], [os.path.basename(ruta)])]
        else:
            lista = os.walk(ruta)
        for base, dirs, nombres in lista:
            dirs[:] = [d for d in dirs if not netcap._is_hidden(os.path.join(base, d), d)]
            for nombre in nombres:
                p = os.path.join(base, nombre)
                if netcap._is_hidden(p, nombre):
                    continue
                n += 1
                e = extension(os.path.splitext(nombre)[1])
                conteo[e] = conteo.get(e, 0) + 1
                try:
                    total += os.path.getsize(netcap.fs_path(p))
                except OSError:
                    pass
    return n, conteo, total


class Traza(object):
    """La traza de una corrida y el observador de Netcap (se llama con el evento y sus campos)."""

    def __init__(self, raiz, comando, ultimo_error=True):
        self.raiz = raiz
        self.comando = comando if comando in COMANDOS else COMANDOS[0]
        self.ultimo_error = ultimo_error   # False: no toca output/ultimo_error.txt (autoprueba de diagnostico)
        self.comienzo = _ahora()
        self.lineas = []
        self.ruta = None      # local_only/diagnostico.txt, desde el evento «carpeta»
        self.depurar = None   # la depuración de run.log, desde el evento «depuracion»
        self.motivo = None    # el último código de motivo registrado
        self.archivos = {}    # número -> hora de inicio
        self.omitidos = 0
        self.no_parsed = set()   # EN-B3: números con fin de archivo omitido (el modo script puede dejarlos parsed)
        try:
            self._poner([CABECERA.format(
                version=__version__, version_netcap=netcap.__version__, version_acp=fmc_acp.__version__,
                version_python='%d.%d.%d' % tuple(sys.version_info[:3]), python=_python_usado(), sistema=_sistema(),
                cpu=os.cpu_count() or 0), AMBIENTE.format(
                codificacion_consola=codificacion(getattr(sys.stdout, 'encoding', None)),
                codificacion_archivos=codificacion(io.TextIOWrapper(io.BytesIO()).encoding),
                libre_mb=_libre_mb(raiz), largo_ruta=len(raiz), servicio=_servicio(raiz))])
        except Exception as exc:
            self.lineas = [CABECERA_INCOMPLETA.format(version=__version__, excepcion=tipo(exc))]

    # --- escritura ---
    def _t(self):
        decimas = max(0, int(round((_ahora() - self.comienzo).total_seconds() * 10)))
        minutos, resto = divmod(decimas, 600)
        return '%02d:%02d.%d' % (minutos, resto // 10, resto % 10)

    def _linea(self, plantilla, **campos):
        return plantilla.format(t=self._t(), **campos)

    def _poner(self, lineas):
        self.lineas.extend(lineas)
        if self.ruta is not None:
            self._escribir(lineas, 'a')

    def _escribir(self, lineas, modo):
        try:
            texto = ''.join((self.depurar(ln) if self.depurar else ln) + '\n' for ln in lineas)
            with open(netcap.fs_path(self.ruta), modo, encoding='utf-8', errors='replace', newline='\n') as fh:
                fh.write(texto)
        except Exception:
            self.ruta = None   # sin disco: lo que sigue queda solo en memoria

    # --- observador de Netcap (util.OBSERVER_EVENTS) ---
    def __call__(self, evento, campos):
        if evento == 'carpeta':
            self.ruta = os.path.join(campos['carpeta'], 'local_only', ARCHIVO)
            self._escribir(self.lineas, 'w')
            return ARCHIVO
        if evento == 'depuracion':
            self.depurar = campos['depurar']
            if self.ruta is not None:
                self._escribir(self.lineas, 'w')
            return None
        if evento in ('fatal', 'excepcion'):
            return self.error('COR-02' if evento == 'fatal' else 'COR-03', campos['excepcion'])
        numero = campos['numero']
        if evento == 'inicio_archivo':
            self.archivos[numero] = _ahora()
            sha = campos['sha256'] if re.match(r'[0-9a-f]{8}', campos['sha256'] or '') else '00000000'
            self._poner([self._linea(INICIO, numero=numero, extension=extension(campos['extension']),
                                     tamano=tamano(campos['tamano'] or 0), sha8=sha[:8])])
            return None
        if numero not in self.archivos:   # falló antes de leer el archivo (os.stat o SHA-256)
            self.archivos[numero] = _ahora()
            self._poner([self._linea(INICIO_SIN_DATOS, numero=numero)])
        if evento == 'perfil_archivo':   # 161-H: solo veredicto de la lista y conteos que casan con su hueco
            veredicto = campos['veredicto'] if campos['veredicto'] in VEREDICTOS else 'other'
            conteos = campos['conteos'] if isinstance(campos['conteos'], str) else ''
            if re.match('(?:%s)\\Z' % HUECOS['conteos'], conteos):
                self._poner([self._linea(PERFIL, numero=numero, veredicto=veredicto, conteos=conteos)])
            return None
        if evento in ('error_archivo', 'error_comando'):
            exc = campos['excepcion']
            marcos = pila(exc)
            ref, tipo_ = referencia(marcos), tipo(exc)
            firma = huella(tipo_, marcos)
            if evento == 'error_archivo':
                self._poner([self._linea(EXCEPCION, excepcion=tipo_, ref=ref, huella=firma)] + lineas_pila(marcos))
                return ref
            self._poner([self._linea(EXCEPCION_COMANDO, numero=numero, excepcion=tipo_, ref=ref, huella=firma)]
                        + lineas_pila(marcos))   # 161-D2: el bloque sigue sin datos; la consola no cambia
            return None
        if evento == 'script_archivo':   # EN-B3: estado final del modo script; deja de contar como omitido
            estado = campos['estado'] if campos['estado'] in ESTADOS else 'other'
            equipos = int(campos['equipos'] or 0)
            if estado == 'parsed' and numero in self.no_parsed:
                self.no_parsed.discard(numero)
                self.omitidos -= 1
            self._poner([self._linea(SCRIPT, numero=numero, estado=estado, equipos=equipos,
                                     palabra_equipos='device' if equipos == 1 else 'devices')])
            return None
        if evento == 'fin_archivo':
            estado = campos['estado'] if campos['estado'] in ESTADOS else 'other'
            if estado != 'parsed':
                self.omitidos += 1
                self.no_parsed.add(numero)
            equipos = int(campos['equipos'] or 0)
            segundos = (_ahora() - self.archivos[numero]).total_seconds()
            self._poner([self._linea(FIN_ARCHIVO, numero=numero, estado=estado, equipos=equipos,
                                     palabra_equipos='device' if equipos == 1 else 'devices',
                                     segundos='%.1f' % segundos)])
        return None

    # --- etapas del orquestador ---
    def previa(self, n):
        """La previa pasó: su línea y «sin error» en output/ultimo_error.txt."""
        try:
            self._poner([self._linea(PREVIA_SIN_LISTA) if n is None else self._linea(PREVIA, archivos=n)])
            self._ultimo(ULTIMO_SIN_ERROR)
        except Exception:
            pass

    def entrada(self, rutas):
        """Conteo por extensión y tamaño total de la entrada de Netcap."""
        try:
            n, conteo, total = contar(rutas)
            extensiones = ', '.join('%s %d' % (e, c) for e, c in sorted(conteo.items(), key=lambda x: (-x[1], x[0])))
            self._poner([self._linea(ENTRADA, archivos=n, extensiones=extensiones or 'none', tamano=tamano(total))])
        except Exception:
            pass

    def error(self, codigo, exc=None):
        """Un error con su código de motivo: línea (y pila si hay excepción) y output/ultimo_error.txt. Devuelve la
        referencia (None sin excepción)."""
        try:
            self.motivo = codigo
            if exc is None:
                self._poner([self._linea(ERROR, codigo=codigo)])
                self._ultimo(ULTIMO_ERROR, codigo=codigo)
                return None
            marcos = pila(exc)
            ref, tipo_ = referencia(marcos), tipo(exc)
            firma = huella(tipo_, marcos)
            self._poner([self._linea(ERROR_EXCEPCION, codigo=codigo, excepcion=tipo_, ref=ref, huella=firma)]
                        + lineas_pila(marcos))
            self._ultimo(ULTIMO_ERROR_REF, codigo=codigo, ref=ref, huella=firma)
            return ref
        except Exception:
            return None

    def terminar(self, codigo):
        """La línea final: código de salida y resumen."""
        try:
            if codigo == 1:
                linea = (self._linea(FIN_1, codigo=self.motivo) if self.motivo
                         else self._linea(FIN_1_INTERRUMPIDA))
            elif codigo == 2:
                linea = self._linea(FIN_2, omitidos=self.omitidos)
            elif codigo in (0, 3, 4):
                linea = self._linea({0: FIN_0, 3: FIN_3, 4: FIN_4}[codigo])
            else:
                linea = self._linea(FIN_OTRO, salida=codigo if isinstance(codigo, int) else 'unknown')
            self._poner([linea])
        except Exception:
            pass

    def _ultimo(self, plantilla, **campos):
        """output/ultimo_error.txt por archivo temporal y os.replace. Sin output/ (un código 1 temprano no la crea)
        o sin escritura en ella, nada: la consola ya muestra el código."""
        salida = os.path.join(self.raiz, 'output')
        if not self.ultimo_error or not os.path.isdir(netcap.fs_path(salida)):
            return
        tmp = os.path.join(salida, '%s.%d.tmp' % (ULTIMO, os.getpid()))
        texto = plantilla.format(comando=self.comando, version=__version__,
                                 fecha=_ahora().strftime('%Y-%m-%d %H:%M:%S'), **campos)
        try:
            with open(netcap.fs_path(tmp), 'w', encoding='utf-8', newline='\n') as fh:
                fh.write(texto + '\n')
            os.replace(netcap.fs_path(tmp), netcap.fs_path(os.path.join(salida, ULTIMO)))
        except OSError:
            try:
                os.remove(netcap.fs_path(tmp))
            except OSError:
                pass
