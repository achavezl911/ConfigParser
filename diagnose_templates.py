# -*- coding: utf-8 -*-
"""Plantillas y validador de diagnose.py (1.6.1; 161-D1, separado en 161-D2; docs/ARQUITECTURA.md §19, D81).

Toda línea que diagnose.py escribe o copia del disco casa con una plantilla de PLANTILLAS (o PLANTILLAS_REGISTRO,
el registro del aplicador de 161-E) cuyos huecos son tipados (HUECOS). Solo biblioteca estándar y nunca motor/: se
importa también con la copia dañada o con un parche a medio aplicar. Solo lo importa diagnose.py (excepción
declarada en tests/test_modulos.py). Las plantillas solo se agregan entre versiones.
"""

import re
import sys

# Listas cerradas (EXTENSIONES y CODIFICACIONES = motor/traza.py)
EXTENSIONES = tuple('txt log cfg conf text out csv docx docm doc rtf pdf xml json htm html md xls xlsx zip png jpg'
                    .split())
CODIFICACIONES = tuple('utf-8 utf-16 ascii cp437 cp850 cp852 cp858 cp1250 cp1252 iso8859-1 iso8859-15 mbcs'.split())
EXT_KIT = tuple('py pyc pyd cmd bat sh txt md ini csv json zip exe dll _pth cat'.split())
TIPOS = tuple('ole zip pdf rtf text empty other'.split())
SERVICIOS = ('no', 'OneDrive', 'Google Drive', 'Dropbox', 'iCloud', 'network', 'other')
EXCEPCIONES = frozenset([n for n, v in vars(sys.modules['builtins']).items()
                         if isinstance(v, type) and issubclass(v, BaseException)] + [
    'zipfile.BadZipFile', 'json.decoder.JSONDecodeError', 'shutil.Error', 'zlib.error',
    'ErrorConfig', 'FatalError', 'ErrorVerificacion', 'ErrorDestinatarios', 'ErrorAutoprueba', 'OtherException',
    'ErrorParche', 'FuenteDanada', 'FallaVerificacion'])   # 161-E1: las del aplicador de parches
# 161-D2: archivos conocidos de config/ (y la llave de seudónimos de output/), en el orden del paquete
CONFIG = ('zones_map.csv', 'networks_map.csv', 'lifecycle.csv', 'logo.png', 'options.ini', 'age_recipients.txt',
          'expected_devices.txt', 'output/pseudonym_key.txt')
# EN-P2 (R4): (nombre de la 1.6.0, nombre nuevo); copia de motor/previa.NOMBRES_VIEJOS (una prueba fija que son iguales)
NOMBRES_VIEJOS = (('config/opciones.ini', 'config/options.ini'),
                  ('config/age_destinatarios.txt', 'config/age_recipients.txt'),
                  ('config/equipos_esperados.txt', 'config/expected_devices.txt'),
                  ('config/ciclo.csv', 'config/lifecycle.csv'), ('entrada/', 'input/'), ('salida/', 'output/'),
                  ('output/llave_seudonimos.txt', 'output/pseudonym_key.txt'))


def _alt(valores):
    return '|'.join(re.escape(v) for v in valores)


_V, _V3 = r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', r'[0-9]+\.[0-9]+\.[0-9]+'   # versión: dos o tres grupos, nunca cuatro
_E, _K = _alt(EXTENSIONES + ('other', 'none')), _alt(EXT_KIT + ('other', 'none'))
_C = r'%s|(?:%s) [0-9]+(?:, (?:%s) [0-9]+)*'
HUECOS = {
    'fecha': '[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}', 'n': '[0-9]+', 'version': _V + '|unknown',
    'lista': _V3 + '|SHA256SUMS.txt|none',
    'parche': _V3 + '_a_' + _V3, 'sentido': 'apply|revert', 'paso': '1[01]|[1-9]', 'salida': '[0-9]',
    'sha8': '[0-9a-f]{8}|no hash', 'codigo': '(?:PRE|CFG|COR|PAR)-[0-9]{2}', 'extension': _E,
    'tamano': r'[0-9]+(?:\.[0-9])? (?:B|KB|MB|GB)', 'ruta': r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*',
    'excepcion': r'[A-Za-z_][A-Za-z0-9_.]*',
    'extensiones': _C % ('none', _E, _E), 'sobrantes': _C % ('none', _K, _K), 'tipo': _alt(TIPOS),
    'python': r'python\\|python38\\|external', 'carpeta_python': 'python/|python38/',
    'estado_python': 'matches|mismatch|missing|no list|not present',
    'sistema': r'Windows [0-9]+\.[0-9]+\.[0-9]+|Linux|other',
    'codificacion': _alt(CODIFICACIONES + ('other', 'none')), 'servicio': _alt(SERVICIOS), 'si_no': 'yes|no',
    'modo': 'patch journal|damaged copy|copy not checked|intact copy', 'fuente': 'SHA256SUMS.txt|patch tool list',
    'estado_ruta': 'in base|missing|mismatch',
    'seccion': 'Integrity|Patch log|Environment|In-use marker|Input|Full|Configuration|Runs|Check run',
    'archivo_registro': r'registro\.txt|aplicacion_[0-9]{8}_[0-9]{6}\.txt',
    'carpeta': 'diagnose_[0-9]{8}_[0-9]{6}(?:_[2-9])?', 'estado_paso': 'start|done|retry|failure',
    'pregunta': 'REPAIR|run in progress', 'respuesta': 'accepted|rejected',
    'accion': 'verified|backed up|replaced|added|removed|kept aside|mismatch|missing',
    'resultado': 'applied|reverted|already applied|repaired|no changes|locked|terminal state',
    # 161-D2: configuración, corridas y autoprueba
    'archivo_config': _alt(CONFIG), 'estado_config': 'valid|present|not present',
    'nombre_viejo': _alt(v for v, _ in NOMBRES_VIEJOS), 'nombre_nuevo': _alt(n for _, n in NOMBRES_VIEJOS),   # EN-P2
    'llave8': '[02-9ac-hj-np-z]{8}',   # alfabeto bech32: los últimos 8 caracteres de una llave age válida
    'corrida': '[0-9]{8}_[0-9]{6}(?:_[0-9]+)?', 'final': '-?[0-9]+|unknown|no final line',
}
_RUTA = re.compile('(?:%s)\\Z' % HUECOS['ruta'])
PLANTILLAS = (   # EN-G: en inglés
    ('titulo', 'ConfigParser diagnostic · {fecha}'),
    ('modo', 'Mode: standalone, without importing the engine · {modo}'),
    ('modo_completo', 'Mode: full, with the engine · intact copy'),
    ('producto', 'Product: ConfigParser {version} · Netcap {version} · ACP {version}'),
    ('huella', 'Integrity: version by fingerprint {version} ({fuente}) · files: {n}'),
    ('sin_huella', 'Integrity: version by fingerprint none · base {lista} · target {lista} · in base {n} · '
                   'in target {n} · in both {n} · missing {n} · other {n} [PRE-01]'),
    ('sin_lista', 'Integrity: not checked; there is no SHA256SUMS.txt and no lists [PRE-10]'),
    ('ruta', 'Integrity: {estado_ruta} {ruta}'),
    ('ilegibles', 'Integrity: unreadable lists: {n}'),
    ('sobrantes', 'Integrity: extra files {sobrantes}'),
    ('parche_extraido', 'Integrity: extracted patch folders: {n}'),   # 161-G
    ('python', 'Kit Python: {carpeta_python} {estado_python}'),
    ('diario_no', 'Patch journal: none'),
    ('diario', 'Patch journal: patch {parche} · direction {sentido} · step {paso} [PRE-07]'),
    ('diario_ilegible', 'Patch journal: unreadable [PRE-07]'),
    ('registro', 'Patch log: {archivo_registro} · lines: {n} · omitted: {n}'),
    ('ambiente', 'Environment: Python {version} ({python}) · {sistema} · CPU {n}'),
    ('ambiente2', 'Environment: console encoding {codificacion}, file encoding {codificacion} · free space in output/: '
                  '{n} MB · kit path: {n} characters · synced: {servicio}'),
    ('sincronizada', 'Environment: the folder seems to be synced or on the network [PRE-09]'),
    ('ruta_larga', 'Environment: the ConfigParser folder path has {n} characters and Windows cannot handle it: move '
                   'the whole folder to a short path, for example C:\\ConfigParser\\, and run again'),   # W-05
    ('marca_no', 'In-use marker: there is no output/IN_USE.txt'),
    ('marca', 'In-use marker: output/IN_USE.txt from {n} min ago · read-only: {si_no} [PRE-08]'),
    ('cfg', 'Configuration: {archivo_config} · {estado_config}'),
    ('cfg_motivo', 'Configuration: {archivo_config} · not valid [{codigo}]'),
    ('cfg_falla', 'Configuration: {archivo_config} · could not be read ({excepcion})'),
    ('cfg_otros', 'Configuration: other files in config/: {n}'),
    ('cfg_viejo', 'Configuration: {nombre_viejo} is the 1.6.0 name of {nombre_nuevo} [CFG-11]'),   # EN-P2 (R4)
    ('cfg_llaves', 'Configuration: age_recipients.txt · public keys: {n}'),
    ('cfg_llave', 'Configuration: public key {n} · ends in {llave8}'),
    ('cfg_llave_mal', 'Configuration: public key {n} · not valid [{codigo}]'),
    ('cfg_llaves_mas', 'Configuration: more public keys, no details: {n}'),
    ('corrida', 'Runs: {corrida} · lines: {n} · omitted: {n} · final code {final}'),
    ('corrida_recortada', 'Runs: {corrida} · only the last {tamano} of the trace'),
    ('corrida_sin_traza', 'Runs: {corrida} · no trace'),
    ('corrida_sin_leer', 'Runs: {corrida} · not read (time budget used up)'),
    ('corridas_no', 'Runs: there are no previous runs'),
    ('ultimo', 'Runs: output/last_error.txt · lines: {n} · omitted: {n}'),
    ('ultimo_error', 'Runs: last error [{codigo}]'),
    ('ultimo_no', 'Runs: there is no output/last_error.txt'),
    ('autoprueba', 'Check run: check · code {salida}'),
    ('autoprueba_motivo', 'Check run: check · code {salida} [{codigo}]'),
    ('autoprueba_queda', 'Check run: its folder in output/ was not deleted (safeguard)'),
    ('autoprueba_tiempo', 'Check run: not run (time budget of {n} s used up)'),
    ('entrada_no', 'Input: there is no input/ folder'),
    ('entrada_vacia', 'Input: empty [CFG-09]'),
    ('entrada', 'Input: files: {n} · {extensiones} · {tamano}'),
    ('archivo', 'Input: file {n} · {extension} · {tamano} · {sha8} · {tipo}'),
    ('presupuesto', 'Input: files with no hash: {n} (time budget of {n} s or {tamano})'),
    ('sin_detalle', 'Input: files with no details: {n}'),
    ('falla', '{seccion}: could not be read ({excepcion})'),
    ('cifrado', 'Diagnostic file: encrypted (diagnostic.zip.age) · recipients: {n}; diagnostic.txt stays '
                'unencrypted'),
    ('cifrado_falla', 'Diagnostic file: could not be encrypted ({excepcion}) [COR-01]'),
    ('claro', 'Diagnostic file: unencrypted; review it before sending it'),
    ('omitidas', 'Omitted lines: {n}'),
    ('omitida', 'line omitted'),
    ('paquete', 'Diagnostic file: output/{carpeta}/ (diagnostic.txt and diagnostic.zip)'),
    ('paquete_age', 'Diagnostic file: output/{carpeta}/ (diagnostic.txt and diagnostic.zip.age)'),
    ('sin_paquete', 'No package [PRE-02]: could not write to output/; copy this summary'),
    ('error', 'Internal diagnostic error [COR-03]: {excepcion}'),
)
_P = '{fecha} · {sentido} {parche} · '
PLANTILLAS_REGISTRO = (   # 161-E: registro.txt (inicio y fin) y aplicacion_<fecha>.txt (todo); EN-G: en inglés
    ('inicio', _P + 'start · version by fingerprint {lista}'),
    ('paso', _P + 'step {paso} · {estado_paso}'),
    ('archivo', _P + 'step {paso} · {ruta} · {accion}'),
    ('conteo', _P + 'in base {n} · in target {n} · missing {n} · other {n}'),
    ('python', _P + 'Kit Python {carpeta_python} {estado_python}'),
    ('confirmacion', _P + 'typed confirmation {pregunta} · {respuesta}'),
    ('falla', _P + 'step {paso} · failure {excepcion} [{codigo}]'),
    ('sin_borrar', _P + 'step {paso} · nuevo/ left undeleted ({excepcion})'),   # AUD-02: el cierre sigue
    ('fin', _P + 'end · {resultado} · code {salida}'),
    ('fin_motivo', _P + 'end · {resultado} · code {salida} [{codigo}]'),
    ('omitida', 'line omitted'),
)
# EN-G: los valores del diario (EN_CURSO.json) se quedan en el archivo y se muestran en inglés
SENTIDOS = {'aplicar': 'apply', 'revertir': 'revert'}
RUTAS = set()   # rutas del producto (SHA256SUMS.txt y listas del aplicador); diagnose.py la llena
_EXPRESIONES = {}


def expresion(plantilla):
    if plantilla not in _EXPRESIONES:
        partes = re.split(r'\{([a-z_0-9]+)\}', plantilla)
        _EXPRESIONES[plantilla] = (re.compile(''.join(
            re.escape(p) if i % 2 == 0 else '(%s)' % HUECOS[p] for i, p in enumerate(partes)) + r'\Z'), partes[1::2])
    return _EXPRESIONES[plantilla]


def casa(linea, plantilla):
    """Casa con la plantilla; la ruta, del producto; la excepción, del conjunto cerrado."""
    rx, huecos = expresion(plantilla)
    m = rx.match(linea)
    return bool(m) and all((h != 'ruta' or v in RUTAS) and (h != 'excepcion' or v in EXCEPCIONES)
                           for h, v in zip(huecos, m.groups()))


def plantilla_de(linea, plantillas=PLANTILLAS):
    return next((nombre for nombre, p in plantillas if casa(linea, p)), None)


def validar(lineas, plantillas=PLANTILLAS):
    """(líneas, omitidas): la que no casa se cambia por «line omitted»."""
    out = [ln if plantilla_de(ln, plantillas) else 'line omitted' for ln in lineas]
    return out, sum(1 for a, b in zip(lineas, out) if a != b)


_TEXTO = dict(PLANTILLAS)


def L(nombre, *valores):
    return re.sub(r'\{[a-z_0-9]+\}', lambda m, it=iter(valores): str(next(it)), _TEXTO[nombre])


def nombre_excepcion(exc):
    """Del conjunto cerrado: builtins y las del producto por su nombre; las demás, <módulo>.<nombre> u
    OtherException."""
    t = type(exc)
    m = t.__module__ or ''
    n = t.__name__ if m == 'builtins' or m.split('.')[0] in ('motor', 'netcap') else '%s.%s' % (m, t.__name__)
    return n if n in EXCEPCIONES else 'OtherException'
