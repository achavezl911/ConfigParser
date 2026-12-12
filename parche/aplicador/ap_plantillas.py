# -*- coding: utf-8 -*-
"""Registro del aplicador de parches (1.6.1, 161-E1; DISENO_PARCHES_161.md D76 y §3.4).

historial_parches/registro.txt (inicio y fin de cada ejecución) y historial_parches/aplicacion_<AAAAMMDD_HHMMSS>.txt
(todo) se escriben solo con PLANTILLAS_REGISTRO, cuyos huecos son tipados (HUECOS). Es una copia de las de
diagnostico_plantillas.py, que el aplicador no puede importar (no existe en la 1.6.0 y es de la raíz del kit); una
prueba fija que son iguales, igual que EXCEPCIONES (que ya incluye las propias del aplicador). Toda línea se valida
antes de escribirla: la que no casa queda como «line omitted». Nunca rutas absolutas, nombres de usuario ni archivos
del cliente: las rutas son solo del producto (las de las listas del aplicador, sin config/).
"""

import datetime
import os
import re
import sys

EXCEPCIONES = frozenset([n for n, v in vars(sys.modules['builtins']).items()
                         if isinstance(v, type) and issubclass(v, BaseException)] + [
    'zipfile.BadZipFile', 'json.decoder.JSONDecodeError', 'shutil.Error', 'zlib.error',
    'ErrorConfig', 'FatalError', 'ErrorVerificacion', 'ErrorDestinatarios', 'ErrorAutoprueba', 'OtherException',
    'ErrorParche', 'FuenteDanada', 'FallaVerificacion'])
_V3 = r'[0-9]+\.[0-9]+\.[0-9]+'
HUECOS = {
    'fecha': '[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}', 'n': '[0-9]+',
    'lista': _V3 + '|SHA256SUMS.txt|none',
    'parche': _V3 + '_a_' + _V3, 'sentido': 'apply|revert', 'paso': '1[01]|[1-9]', 'salida': '[0-9]',
    'codigo': '(?:PRE|CFG|COR|PAR)-[0-9]{2}',
    'ruta': r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*',
    'excepcion': r'[A-Za-z_][A-Za-z0-9_.]*',
    'carpeta_python': 'python/|python38/',
    'estado_python': 'matches|mismatch|missing|no list|not present',
    'estado_paso': 'start|done|retry|failure',
    'pregunta': 'REPAIR|run in progress', 'respuesta': 'accepted|rejected',
    'accion': 'verified|backed up|replaced|added|removed|kept aside|mismatch|missing',
    'resultado': 'applied|reverted|already applied|repaired|no changes|gate active|terminal state',
}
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
OMITIDA = 'line omitted'
# EN-G: los valores internos (los que pasa el aplicador y guarda el diario) se escriben en inglés con este mapeo
MOSTRAR = {
    'sentido': {'aplicar': 'apply', 'revertir': 'revert'},
    'estado_paso': {'inicio': 'start', 'hecho': 'done', 'reintento': 'retry', 'falla': 'failure'},
    'accion': {'verificado': 'verified', 'respaldado': 'backed up', 'reemplazado': 'replaced', 'agregado': 'added',
               'quitado': 'removed', 'guardado aparte': 'kept aside', 'no coincide': 'mismatch', 'ausente': 'missing'},
    'estado_python': {'coincide': 'matches', 'no coincide': 'mismatch', 'ausente': 'missing', 'sin lista': 'no list',
                      'no hay': 'not present'},
    'pregunta': {'REPARAR': 'REPAIR', 'corrida en curso': 'run in progress'},
    'respuesta': {'aceptada': 'accepted', 'rechazada': 'rejected'},
    'resultado': {'aplicado': 'applied', 'revertido': 'reverted', 'ya aplicado': 'already applied',
                  'reparado': 'repaired', 'sin cambios': 'no changes', 'compuerta activa': 'gate active',
                  'estado terminal': 'terminal state'},
}
_TEXTO = dict(PLANTILLAS_REGISTRO)
_EXPRESIONES = {}
PROPIOS = ('aplicar', 'ap_codigos', 'ap_comun', 'ap_guardas', 'ap_llevar', 'ap_plantillas', 'ap_reintentos', 'ap_reparar',
           'ap_secuencia', 'ap_verificar')


def _expresion(plantilla):
    if plantilla not in _EXPRESIONES:
        partes = re.split(r'\{([a-z_0-9]+)\}', plantilla)
        _EXPRESIONES[plantilla] = (re.compile(''.join(
            re.escape(p) if i % 2 == 0 else '(%s)' % HUECOS[p] for i, p in enumerate(partes)) + r'\Z'), partes[1::2])
    return _EXPRESIONES[plantilla]


def mostrar(hueco, valor):
    """EN-G: el valor interno en inglés (MOSTRAR); los demás, tal cual."""
    return MOSTRAR.get(hueco, {}).get(valor, str(valor))


def valida(linea, rutas):
    """True si casa con una plantilla; la ruta, del producto; la excepción, del conjunto cerrado."""
    for _, plantilla in PLANTILLAS_REGISTRO:
        rx, huecos = _expresion(plantilla)
        m = rx.match(linea)
        if m and all((h != 'ruta' or v in rutas) and (h != 'excepcion' or v in EXCEPCIONES)
                     for h, v in zip(huecos, m.groups())):
            return True
    return False


def nombre_excepcion(exc):
    """Del conjunto cerrado: builtins y las del aplicador por su nombre; las demás, <módulo>.<nombre> u
    OtherException."""
    t = type(exc)
    m = t.__module__ or ''
    n = t.__name__ if m == 'builtins' or m in PROPIOS else '%s.%s' % (m, t.__name__)
    return n if n in EXCEPCIONES else 'OtherException'


class Registro(object):
    """Escribe en historial_parches/ solo después de iniciar() (kit y listas válidos). Una falla de escritura no
    detiene el parche: el registro se apaga."""

    def __init__(self, hist, ahora=None):
        self.hist = hist
        self.ahora = ahora or datetime.datetime.now
        self.nombre = 'aplicacion_%s.txt' % self.ahora().strftime('%Y%m%d_%H%M%S')
        self.activo = False
        self.cerrado = False
        self.rutas = frozenset()
        self.sentido = 'aplicar'
        self.parche = None
        self.paso = 1

    def iniciar(self, parche, sentido, rutas):
        self.parche, self.sentido, self.rutas, self.activo = parche, sentido, frozenset(rutas), True

    def _escribir(self, nombre, valores, en_registro=False):
        if not self.activo:
            return
        valores = (self.ahora().strftime('%Y-%m-%d %H:%M:%S'), self.sentido, self.parche) + tuple(valores)
        it = iter(valores)
        texto = re.sub(r'\{([a-z_0-9]+)\}', lambda m: mostrar(m.group(1), next(it)), _TEXTO[nombre])
        if not valida(texto, self.rutas):
            texto = OMITIDA
        try:
            os.makedirs(self.hist, exist_ok=True)
            for n in [self.nombre] + ['registro.txt'] * en_registro:
                with open(os.path.join(self.hist, n), 'ab') as fh:
                    fh.write((texto + '\r\n').encode('utf-8'))
        except OSError:
            self.activo = False

    def inicio(self, lista):
        self._escribir('inicio', (lista,), True)

    def en_paso(self, paso, estado):
        self.paso = paso
        self._escribir('paso', (paso, estado))

    def archivo(self, rel, accion):
        if rel in self.rutas:   # config/ y SHA256SUMS.txt no van (el diagnóstico solo admite rutas del producto)
            self._escribir('archivo', (self.paso, rel, accion))

    def conteo(self, en_base, en_destino, ausentes, otros):
        self._escribir('conteo', (en_base, en_destino, ausentes, otros))

    def python(self, carpeta, estado):
        self._escribir('python', (carpeta + '/', estado))

    def confirmacion(self, pregunta, respuesta):
        """161-E2: «typed confirmation REPAIR|run in progress · accepted|rejected» (EN-G: valores por MOSTRAR)."""
        self._escribir('confirmacion', (pregunta, respuesta))

    def falla(self, exc, codigo):
        self._escribir('falla', (self.paso, nombre_excepcion(exc), codigo))

    def sin_borrar(self, exc):
        """AUD-02: historial_parches/<destino>/nuevo/ no se dejó borrar en el cierre; se queda y el cierre sigue."""
        self._escribir('sin_borrar', (self.paso, nombre_excepcion(exc)))

    def fin(self, resultado, salida, codigo=None):
        if self.cerrado:
            return
        self.cerrado = True
        if codigo:
            self._escribir('fin_motivo', (resultado, salida, codigo), True)
        else:
            self._escribir('fin', (resultado, salida), True)
