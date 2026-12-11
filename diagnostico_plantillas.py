# -*- coding: utf-8 -*-
"""Plantillas y validador de diagnostico.py (1.6.1; 161-D1, separado en 161-D2; DISENO_DIAGNOSTICO_161.md D81 y §1.1).

Toda línea que diagnostico.py escribe o copia del disco casa con una plantilla de PLANTILLAS (o PLANTILLAS_REGISTRO,
el registro del aplicador de 161-E) cuyos huecos son tipados (HUECOS). Solo biblioteca estándar y nunca motor/: se
importa también con la copia dañada o con un parche a medio aplicar. Solo lo importa diagnostico.py (excepción
declarada en tests/test_modulos.py). Las plantillas solo se agregan entre versiones.
"""

import re
import sys

# Listas cerradas (EXTENSIONES y CODIFICACIONES = motor/traza.py)
EXTENSIONES = tuple('txt log cfg conf text out csv docx docm doc rtf pdf xml json htm html md xls xlsx zip png jpg'
                    .split())
CODIFICACIONES = tuple('utf-8 utf-16 ascii cp437 cp850 cp852 cp858 cp1250 cp1252 iso8859-1 iso8859-15 mbcs'.split())
EXT_KIT = tuple('py pyc pyd cmd bat sh txt md ini csv json zip exe dll _pth cat'.split())
TIPOS = tuple('ole zip pdf rtf texto vacio otro'.split())
SERVICIOS = ('no', 'OneDrive', 'Google Drive', 'Dropbox', 'iCloud', 'red', 'otro')
EXCEPCIONES = frozenset([n for n, v in vars(sys.modules['builtins']).items()
                         if isinstance(v, type) and issubclass(v, BaseException)] + [
    'zipfile.BadZipFile', 'json.decoder.JSONDecodeError', 'shutil.Error', 'zlib.error',
    'ErrorConfig', 'FatalError', 'ErrorVerificacion', 'ErrorDestinatarios', 'ErrorAutoprueba', 'OtraExcepcion',
    'ErrorParche', 'FuenteDanada', 'FallaVerificacion'])   # 161-E1: las del aplicador de parches
# 161-D2: archivos conocidos de config/ (y la llave de seudónimos de salida/), en el orden del paquete
CONFIG = ('zones_map.csv', 'networks_map.csv', 'ciclo.csv', 'logo.png', 'opciones.ini', 'age_destinatarios.txt',
          'equipos_esperados.txt', 'salida/llave_seudonimos.txt')


def _alt(valores):
    return '|'.join(re.escape(v) for v in valores)


_V, _V3 = r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', r'[0-9]+\.[0-9]+\.[0-9]+'   # versión: dos o tres grupos, nunca cuatro
_E, _K = _alt(EXTENSIONES + ('otra', 'sin')), _alt(EXT_KIT + ('otra', 'sin'))
_C = r'%s|(?:%s) [0-9]+(?:, (?:%s) [0-9]+)*'
HUECOS = {
    'fecha': '[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}', 'n': '[0-9]+', 'version': _V + '|desconocida',
    'lista': _V3 + '|SHA256SUMS.txt|ninguna',
    'parche': _V3 + '_a_' + _V3, 'sentido': 'aplicar|revertir', 'paso': '1[01]|[1-9]', 'salida': '[0-9]',
    'sha8': '[0-9a-f]{8}|sin huella', 'codigo': '(?:PRE|CFG|COR|PAR)-[0-9]{2}', 'extension': _E,
    'tamano': r'[0-9]+(?:\.[0-9])? (?:B|KB|MB|GB)', 'ruta': r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*',
    'excepcion': r'[A-Za-z_][A-Za-z0-9_.]*',
    'extensiones': _C % ('ninguna', _E, _E), 'sobrantes': _C % ('ninguno', _K, _K), 'tipo': _alt(TIPOS),
    'python': r'python\\|python38\\|externo', 'carpeta_python': 'python/|python38/',
    'estado_python': 'coincide|no coincide|ausente|sin lista|no hay',
    'sistema': r'Windows [0-9]+\.[0-9]+\.[0-9]+|Linux|otro',
    'codificacion': _alt(CODIFICACIONES + ('otra', 'ninguna')), 'servicio': _alt(SERVICIOS), 'si_no': 'sí|no',
    'modo': 'diario de parche|copia no íntegra|copia íntegra', 'fuente': 'SHA256SUMS.txt|lista del aplicador',
    'estado_ruta': 'en base|falta|no coincide',
    'seccion': 'Integridad|Registro|Ambiente|Marca|Entrada|Completa|Configuración|Corridas|Autoprueba',
    'archivo_registro': r'registro\.txt|aplicacion_[0-9]{8}_[0-9]{6}\.txt',
    'carpeta': 'diagnostico_[0-9]{8}_[0-9]{6}(?:_[2-9])?', 'estado_paso': 'inicio|hecho|reintento|falla',
    'pregunta': 'REPARAR|corrida en curso', 'respuesta': 'aceptada|rechazada',
    'accion': 'verificado|respaldado|reemplazado|agregado|quitado|guardado aparte|no coincide|ausente',
    'resultado': 'aplicado|revertido|ya aplicado|reparado|sin cambios|compuerta activa|estado terminal',
    # 161-D2: configuración, corridas y autoprueba
    'archivo_config': _alt(CONFIG), 'estado_config': 'válido|presente|no hay',
    'llave8': '[02-9ac-hj-np-z]{8}',   # alfabeto bech32: los últimos 8 caracteres de una llave age válida
    'corrida': '[0-9]{8}_[0-9]{6}(?:_[0-9]+)?', 'final': '-?[0-9]+|desconocido|sin línea final',
}
_RUTA = re.compile('(?:%s)\\Z' % HUECOS['ruta'])
PLANTILLAS = (
    ('titulo', 'Diagnóstico de ConfigParser · {fecha}'),
    ('modo', 'Modo: autónomo, sin importar el motor · {modo}'),
    ('modo_completo', 'Modo: completo, con el motor · copia íntegra'),
    ('producto', 'Producto: ConfigParser {version} · Netcap {version} · ACP {version}'),
    ('huella', 'Integridad: versión por huella {version} ({fuente}) · {n} archivos'),
    ('sin_huella', 'Integridad: versión por huella ninguna · base {lista} · destino {lista} · en base {n} · '
                   'en destino {n} · en ambas {n} · ausentes {n} · otros {n} [PRE-01]'),
    ('sin_lista', 'Integridad: no verificada; no hay SHA256SUMS.txt ni listas [PRE-10]'),
    ('ruta', 'Integridad: {estado_ruta} {ruta}'),
    ('ilegibles', 'Integridad: {n} listas ilegibles'),
    ('sobrantes', 'Integridad: sobrantes {sobrantes}'),
    ('parche_extraido', 'Integridad: carpeta de parche extraída: {n}'),   # 161-G
    ('python', 'Python del kit: {carpeta_python} {estado_python}'),
    ('diario_no', 'Diario: no hay'),
    ('diario', 'Diario: parche {parche} · sentido {sentido} · paso {paso} [PRE-07]'),
    ('diario_ilegible', 'Diario: ilegible [PRE-07]'),
    ('registro', 'Registro: {archivo_registro} · {n} líneas · {n} omitidas'),
    ('ambiente', 'Ambiente: Python {python} {version} · {sistema} · CPU {n}'),
    ('ambiente2', 'Ambiente: codificación consola {codificacion}, archivos {codificacion} · libre en salida: {n} MB · '
                  'ruta del kit: {n} caracteres · sincronizada: {servicio}'),
    ('sincronizada', 'Ambiente: la carpeta parece sincronizada o de red [PRE-09]'),
    ('marca_no', 'Marca: no hay salida/EN_USO.txt'),
    ('marca', 'Marca: salida/EN_USO.txt de hace {n} min · solo lectura: {si_no} [PRE-08]'),
    ('cfg', 'Configuración: {archivo_config} · {estado_config}'),
    ('cfg_motivo', 'Configuración: {archivo_config} · no válido [{codigo}]'),
    ('cfg_falla', 'Configuración: {archivo_config} · no se pudo leer ({excepcion})'),
    ('cfg_otros', 'Configuración: otros archivos en config/: {n}'),
    ('cfg_llaves', 'Configuración: age_destinatarios.txt · {n} llaves'),
    ('cfg_llave', 'Configuración: llave {n} · termina en {llave8}'),
    ('cfg_llave_mal', 'Configuración: llave {n} · no válida [{codigo}]'),
    ('cfg_llaves_mas', 'Configuración: {n} llaves más, sin detalle'),
    ('corrida', 'Corridas: {corrida} · {n} líneas · {n} omitidas · código final {final}'),
    ('corrida_recortada', 'Corridas: {corrida} · solo los últimos {tamano} de la traza'),
    ('corrida_sin_traza', 'Corridas: {corrida} · sin traza'),
    ('corrida_sin_leer', 'Corridas: {corrida} · sin leer (presupuesto agotado)'),
    ('corridas_no', 'Corridas: no hay corridas anteriores'),
    ('ultimo', 'Corridas: salida/ultimo_error.txt · {n} líneas · {n} omitidas'),
    ('ultimo_error', 'Corridas: último error [{codigo}]'),
    ('ultimo_no', 'Corridas: no hay salida/ultimo_error.txt'),
    ('autoprueba', 'Autoprueba: comprobar · código {salida}'),
    ('autoprueba_motivo', 'Autoprueba: comprobar · código {salida} [{codigo}]'),
    ('autoprueba_queda', 'Autoprueba: su carpeta en salida/ no se borró (resguardo)'),
    ('autoprueba_tiempo', 'Autoprueba: no se corrió (presupuesto de {n} s agotado)'),
    ('entrada_no', 'Entrada: no hay carpeta entrada/'),
    ('entrada_vacia', 'Entrada: vacía [CFG-09]'),
    ('entrada', 'Entrada: {n} archivos · {extensiones} · {tamano}'),
    ('archivo', 'Entrada: archivo {n} · {extension} · {tamano} · {sha8} · {tipo}'),
    ('presupuesto', 'Entrada: {n} archivos sin huella (presupuesto de {n} s o {tamano})'),
    ('sin_detalle', 'Entrada: {n} archivos sin detalle'),
    ('falla', '{seccion}: no se pudo leer ({excepcion})'),
    ('cifrado', 'Paquete: cifrado para {n} destinatarios (diagnostico.zip.age); diagnostico.txt queda en '
                'claro'),
    ('cifrado_falla', 'Paquete: no se pudo cifrar ({excepcion}) [COR-01]'),
    ('claro', 'Paquete: en claro (sin cifrar); revíselo antes de enviarlo'),
    ('omitidas', 'Líneas omitidas: {n}'),
    ('omitida', 'línea omitida'),
    ('paquete', 'Paquete: salida/{carpeta}/ (diagnostico.txt y diagnostico.zip)'),
    ('paquete_age', 'Paquete: salida/{carpeta}/ (diagnostico.txt y diagnostico.zip.age)'),
    ('sin_paquete', 'Sin paquete [PRE-02]: no se pudo escribir en salida/; copie este resumen'),
    ('error', 'Error interno del diagnóstico [COR-03]: {excepcion}'),
)
_P = '{fecha} · {sentido} {parche} · '
PLANTILLAS_REGISTRO = (   # 161-E: registro.txt (inicio y fin) y aplicacion_<fecha>.txt (todo)
    ('inicio', _P + 'inicio · versión por huella {lista}'),
    ('paso', _P + 'paso {paso} · {estado_paso}'),
    ('archivo', _P + 'paso {paso} · {ruta} · {accion}'),
    ('conteo', _P + 'en base {n} · en destino {n} · ausentes {n} · otros {n}'),
    ('python', _P + 'Python del kit {carpeta_python} {estado_python}'),
    ('confirmacion', _P + 'confirmación escrita {pregunta} · {respuesta}'),
    ('falla', _P + 'paso {paso} · falla {excepcion} [{codigo}]'),
    ('sin_borrar', _P + 'paso {paso} · nuevo/ queda sin borrar ({excepcion})'),   # AUD-02: el cierre sigue
    ('fin', _P + 'fin · {resultado} · código {salida}'),
    ('fin_motivo', _P + 'fin · {resultado} · código {salida} [{codigo}]'),
    ('omitida', 'línea omitida'),
)
RUTAS = set()   # rutas del producto (SHA256SUMS.txt y listas del aplicador); diagnostico.py la llena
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
    """(líneas, omitidas): la que no casa se cambia por «línea omitida»."""
    out = [ln if plantilla_de(ln, plantillas) else 'línea omitida' for ln in lineas]
    return out, sum(1 for a, b in zip(lineas, out) if a != b)


_TEXTO = dict(PLANTILLAS)


def L(nombre, *valores):
    return re.sub(r'\{[a-z_0-9]+\}', lambda m, it=iter(valores): str(next(it)), _TEXTO[nombre])


def nombre_excepcion(exc):
    """Del conjunto cerrado: builtins y las del producto por su nombre; las demás, <módulo>.<nombre> u
    OtraExcepcion."""
    t = type(exc)
    m = t.__module__ or ''
    n = t.__name__ if m == 'builtins' or m.split('.')[0] in ('motor', 'netcap') else '%s.%s' % (m, t.__name__)
    return n if n in EXCEPCIONES else 'OtraExcepcion'
