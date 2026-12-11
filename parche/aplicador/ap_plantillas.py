# -*- coding: utf-8 -*-
"""Registro del aplicador de parches (1.6.1, 161-E1; DISENO_PARCHES_161.md D76 y §3.4).

historial_parches/registro.txt (inicio y fin de cada ejecución) y historial_parches/aplicacion_<AAAAMMDD_HHMMSS>.txt
(todo) se escriben solo con PLANTILLAS_REGISTRO, cuyos huecos son tipados (HUECOS). Es una copia de las de
diagnostico_plantillas.py, que el aplicador no puede importar (no existe en la 1.6.0 y es de la raíz del kit); una
prueba fija que son iguales, igual que EXCEPCIONES (que ya incluye las propias del aplicador). Toda línea se valida
antes de escribirla: la que no casa queda como «línea omitida». Nunca rutas absolutas, nombres de usuario ni archivos
del cliente: las rutas son solo del producto (las de las listas del aplicador, sin config/).
"""

import datetime
import os
import re
import sys

EXCEPCIONES = frozenset([n for n, v in vars(sys.modules['builtins']).items()
                         if isinstance(v, type) and issubclass(v, BaseException)] + [
    'zipfile.BadZipFile', 'json.decoder.JSONDecodeError', 'shutil.Error', 'zlib.error',
    'ErrorConfig', 'FatalError', 'ErrorVerificacion', 'ErrorDestinatarios', 'ErrorAutoprueba', 'OtraExcepcion',
    'ErrorParche', 'FuenteDanada', 'FallaVerificacion'])
_V3 = r'[0-9]+\.[0-9]+\.[0-9]+'
HUECOS = {
    'fecha': '[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}', 'n': '[0-9]+',
    'lista': _V3 + '|SHA256SUMS.txt|ninguna',
    'parche': _V3 + '_a_' + _V3, 'sentido': 'aplicar|revertir', 'paso': '1[01]|[1-9]', 'salida': '[0-9]',
    'codigo': '(?:PRE|CFG|COR|PAR)-[0-9]{2}',
    'ruta': r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*',
    'excepcion': r'[A-Za-z_][A-Za-z0-9_.]*',
    'carpeta_python': 'python/|python38/',
    'estado_python': 'coincide|no coincide|ausente|sin lista|no hay',
    'estado_paso': 'inicio|hecho|reintento|falla',
    'pregunta': 'REPARAR|corrida en curso', 'respuesta': 'aceptada|rechazada',
    'accion': 'verificado|respaldado|reemplazado|agregado|quitado|guardado aparte|no coincide|ausente',
    'resultado': 'aplicado|revertido|ya aplicado|reparado|sin cambios|compuerta activa|estado terminal',
}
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
OMITIDA = 'línea omitida'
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
    OtraExcepcion."""
    t = type(exc)
    m = t.__module__ or ''
    n = t.__name__ if m == 'builtins' or m in PROPIOS else '%s.%s' % (m, t.__name__)
    return n if n in EXCEPCIONES else 'OtraExcepcion'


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
        texto = re.sub(r'\{[a-z_0-9]+\}', lambda m: str(next(it)), _TEXTO[nombre])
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
        """161-E2: «confirmación escrita REPARAR|corrida en curso · aceptada|rechazada»."""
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
