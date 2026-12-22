# -*- coding: utf-8 -*-
"""Detector de español visible (1.6.1, EN-C; docs/ARQUITECTURA.md §19). Solo biblioteca estándar.

Todo lo que ven el operador, el cliente y quien lee el paquete pasa a inglés, también los nombres de archivos y
carpetas (EN-P, docs/ARQUITECTURA.md §20.9). Esta herramienta mide cuánto español queda a la vista: recibe textos o
archivos e informa cada coincidencia como «área · origen:línea · marca», nunca la línea completa (puede traer datos de
quien la corre).

Marcas:
- los caracteres de CARACTERES (á é í ó ú ü ñ ¿ ¡, en mayúsculas y minúsculas);
- las siglas y abreviaturas de SIGLAS, tal como están escritas (180-A: «E/S» son dos letras y ninguna palabra);
- las palabras de PALABRAS y los nombres viejos de NOMBRES_VIEJOS, como palabra completa y sin distinguir mayúsculas.
  El límite de palabra es cualquier carácter que no sea letra ni dígito, así que «_» separa («equipos_esperados» trae
  «equipos» y «esperados») y un hash no.

EN-P5: no hay excepciones generales de nombres. Solo dos, cerradas:
- COMPATIBILIDAD: un nombre viejo no cuenta en una línea que también trae su nombre nuevo (CFG-11, la tabla de
  reinstalación, PATCH.txt…): así se explica el cambio. Cada par dice por qué existe.
- FUENTES: los nombres viejos (no las PALABRAS) no cuentan dentro de una ruta del repositorio (motor/…, docs/…), que
  son nombres internos (R2, §20.9): las fuentes conservan su nombre.

Los formatos (Excel, HTML, CSV, lanzadores) se leen con las funciones textos_*; cada una devuelve pares
(línea, texto) para buscar(). Qué se revisa de cada área y qué se excluye lo decide quien llama
(tests/test_sin_espanol.py).

EN-Q3: la lista corta de PALABRAS no ve «usuario» ni «permitidas». Para los textos del código hay otra,
palabras_160.txt: las palabras que salían en los literales de la 1.6.0, cuando todo estaba en español, y ya no salen en los de hoy.
textos_codigo() saca los literales de un módulo y restos() dice qué palabras de esa lista trae cada uno.

Uso: python tools/buscar_espanol.py [--area ÁREA] ARCHIVO...    (código 0 siempre; el detalle va a stdout)
"""

import ast
import collections
import csv
import html.parser
import io
import os
import re
import sys
import zipfile
from xml.etree import ElementTree

CARACTERES = 'áéíóúüñ¿¡ÁÉÍÓÚÜÑ'
PALABRAS = ('de', 'la', 'el', 'los', 'las', 'del', 'que', 'se', 'no se', 'por', 'para', 'con', 'una', 'archivo',
            'archivos', 'equipo', 'equipos', 'carpeta', 'ejecute', 'revise', 'corrida', 'paquete', 'copia', 'falta',
            'faltan', 'hallazgo', 'verificación', 'aviso')
# 180-A: siglas y abreviaturas en español. Distinguen mayúsculas y no cuentan dentro de una ruta («e/s/x»).
SIGLAS = ('E/S', 'N/D', 'S/D', 'IHM', 'RRHH', 'EE. UU.', 'EE.UU.', 'y/o', 'c/u', 'p. ej.')
# EN-P5: nombres de la 1.6.0 y de la 1.6.1 anterior a EN-P que pasaron a inglés (docs/ARQUITECTURA.md §20.9).
# Son marca en cualquier parte, para que no vuelva ninguno; las piezas que ya son palabra de PALABRAS no se repiten.
# Con extensión, los que también son palabra de un dato de las muestras (una regla «Sin-Registro-Permiso», un archivo
# «basura_consola») o argumento interno del aplicador (aplicar.py aplicar|continuar|revertir, como IN_PROGRESS.json).
NOMBRES_VIEJOS = (
    'procesar', 'comprobar', 'diagnostico', 'LEEME', 'LEAME', 'GUIA_CAMPO', 'COMANDOS_CAPTURA', 'CONSTANCIA_CIFRADO',
    'LICENCIAS', 'entrada', 'salida', 'opciones', 'destinatarios', 'esperados', 'ciclo', 'ejemplo', 'comprobacion',
    'sintetica', 'resultado', 'correspondencia', 'consola.txt', 'ultimo_error', 'EN_USO', 'llave_seudonimos',
    'autoprueba', 'reporte', 'comandos_faltantes', 'resumen', 'hallazgos', 'cobertura', 'flujos', 'segmentacion',
    'cambios', 'inventario_ip', 'parche', 'parches', 'APLICAR_PARCHE', 'historial', 'EN_CURSO', 'registro.txt',
    'aplicacion', 'CONTINUAR.cmd', 'CONTINUAR.sh', 'REVERTIR.cmd', 'REVERTIR.sh', 'MEDIAS', 'respaldo', 'nuevo',
    'aparte', 'estado_previo', 'listas', 'carga',
)

# EN-P5: (nombre viejo, nombre nuevo, por qué). El viejo no cuenta solo en una línea que también trae el nuevo.
COMPATIBILIDAD = (
    # CFG-11 (motor/previa.NOMBRES_VIEJOS): el operador puede traerlos de una carpeta 1.6.0; el texto de CFG-11, su
    # fila en la tabla de códigos, la tabla de reinstalación de la guía y PATCH.txt (desde la 1.6.0) los nombran
    # junto al nombre nuevo
    ('opciones.ini', 'options.ini', 'CFG-11'),
    ('age_destinatarios.txt', 'age_recipients.txt', 'CFG-11'),
    ('equipos_esperados.txt', 'expected_devices.txt', 'CFG-11'),
    ('ciclo.csv', 'lifecycle.csv', 'CFG-11'),
    ('entrada', 'input', 'CFG-11'),
    ('salida', 'output', 'CFG-11'),
    ('llave_seudonimos.txt', 'pseudonym_key.txt', 'CFG-11'),
    # PRE-06 (previa._parecido) también reconoce un archivo de destinatarios con la palabra de la 1.6.0
    ('destinatarios', 'recipients', 'PRE-06 con la palabra de la 1.6.0'),
    # --diff (comparacion.LEGACY_TABLES) lee un paquete previo con las tablas de nombre viejo
    ('cambios', 'changes', '--diff con un paquete 1.6.0'),
    ('inventario_ip', 'ip_inventory', '--diff con un paquete 1.6.0'),
    # el aplicador acepta una base 1.6.0 (ap_comun.PUNTOS y KIT): sus puntos de entrada se quitan o se restauran
    ('procesar', 'process', 'aplicador sobre una base 1.6.0'),
    ('comprobar', 'check', 'aplicador sobre una base 1.6.0'),
    # ... y una corrida de la 1.6.0 a medias es la que no dejó salida\<fecha>\local_only\consola.txt (ap_guardas)
    ('consola.txt', 'console.txt', 'aplicador sobre una base 1.6.0'),
)

# EN-P5: rutas del repositorio (nombres internos; las fuentes de docs/ y parche/ conservan su nombre)
FUENTES = ('motor/', 'tests/', 'tools/', 'parche/', 'docs/', '.github/')

Coincidencia = collections.namedtuple('Coincidencia', 'area origen linea marca')

_ALNUM = r'[^\W_]'   # letra o dígito: los dígitos no separan, para que un hash («7de7») no dé «de»
_MARCAS = re.compile(r'(?<!%s)(%s)(?!%s)' % (
    _ALNUM, '|'.join(p.replace(' ', r'\s+') for p in sorted(PALABRAS, key=len, reverse=True)), _ALNUM),
    re.IGNORECASE)
_SIGLA = re.compile(r'(?<![\w/\\])(?:%s)(?![\w/\\])' % '|'.join(re.escape(s) for s in SIGLAS))
_CARACTER = re.compile('[%s]' % CARACTERES)
_PIEZA = re.compile(r'[^\s"\'`«»“”‘’()\[\]<>{},;|*]+')


def _palabra(texto):
    return r'(?<!%s)(?:%s)(?!%s)' % (_ALNUM, texto, _ALNUM)


_VIEJOS = re.compile(_palabra('|'.join(re.escape(n) for n in sorted(NOMBRES_VIEJOS, key=len, reverse=True))),
                     re.IGNORECASE)
_PARES = [(re.compile(_palabra(re.escape(v)), re.IGNORECASE), re.compile(_palabra(re.escape(n)), re.IGNORECASE))
          for v, n, _por in COMPATIBILIDAD]


def _tapar(m):
    return ' ' * len(m.group(0))


def _compatibles(linea):
    """La línea con los nombres viejos de COMPATIBILIDAD tapados, si la línea trae su nombre nuevo."""
    for viejo, nuevo in _PARES:
        if nuevo.search(linea):
            linea = viejo.sub(_tapar, linea)
    return linea


def _sin_fuentes(linea):
    """La línea con las rutas del repositorio (FUENTES) tapadas: ahí no se buscan los nombres viejos."""
    def pieza(m):
        p = m.group(0)
        return ' ' * len(p) if p.replace('\\', '/').lstrip('./').startswith(FUENTES) else p
    return _PIEZA.sub(pieza, linea)


def marcas(linea):
    """Marcas de una línea, en orden: palabras y nombres viejos (en minúsculas), siglas y caracteres que no son parte de
    una palabra marcada."""
    linea = _compatibles(linea)
    pos = [(m.start(), ' '.join(m.group(0).lower().split())) for m in _MARCAS.finditer(linea)]
    ocupadas = set(i for m in _MARCAS.finditer(linea) for i in range(m.start(), m.end()))
    pos.extend((m.start(), m.group(0).lower()) for m in _VIEJOS.finditer(_sin_fuentes(linea))
               if m.start() not in ocupadas)
    pos.extend((m.start(), m.group(0)) for m in _SIGLA.finditer(linea))
    linea = _MARCAS.sub(_tapar, linea)
    pos.extend((m.start(), m.group(0)) for m in _CARACTER.finditer(linea))
    return [marca for _i, marca in sorted(pos)]


def buscar(texto, area, origen, primera=1):
    """Coincidencias de un texto (str) o de pares (línea, texto)."""
    if isinstance(texto, str):
        texto = enumerate(texto.splitlines(), primera)
    return [Coincidencia(area, origen, n, m) for n, linea in texto for m in marcas(linea)]


def formato(c):
    return '%s · %s:%s · %s' % c


def leer(ruta):
    """Texto de un archivo: UTF-8 (sin BOM) y, si no lo es, cp1252."""
    with open(ruta, 'rb') as fh:
        datos = fh.read()
    if datos.startswith(b'\xff\xfe') or datos.startswith(b'\xfe\xff'):
        return datos.decode('utf-16')
    try:
        return datos.decode('utf-8-sig')
    except UnicodeDecodeError:
        return datos.decode('cp1252', 'replace')


# --- formatos --------------------------------------------------------------------------------------------------------

def textos_lineas(texto):
    return list(enumerate(texto.splitlines(), 1))


_ECHO = re.compile(r'(?<![\w-])(?:echo|printf)(?![\w-])(.*)', re.IGNORECASE)


def textos_lanzador(texto):
    """De un .cmd o .sh, lo que sigue a echo o printf en cada línea (lo que ve el operador)."""
    out = []
    for n, linea in enumerate(texto.splitlines(), 1):
        m = _ECHO.search(linea)
        if m and m.group(1).strip().lower() not in ('off', 'on', 'off >nul'):
            out.append((n, m.group(1)))
    return out


def textos_csv(texto, columnas):
    """Encabezado y las columnas pedidas de un CSV (línea 1 = encabezado)."""
    filas = list(csv.reader(io.StringIO(texto)))
    if not filas:
        return []
    out = [(1, ' '.join(filas[0]))]
    idx = [i for i, c in enumerate(filas[0]) if c in columnas]
    for n, fila in enumerate(filas[1:], 2):
        out.append((n, ' '.join(fila[i] for i in idx if i < len(fila))))
    return out


class _Html(html.parser.HTMLParser):
    VISIBLES = ('title', 'alt', 'aria-label', 'placeholder')
    OCULTOS = ('script', 'style')

    def __init__(self, excluir):
        super().__init__(convert_charrefs=True)
        self.excluir = tuple(excluir) + self.OCULTOS
        self.pila = []
        self.out = []

    def handle_starttag(self, tag, attrs):
        if tag not in ('br', 'hr', 'img', 'meta', 'link', 'input', 'col', 'wbr'):
            self.pila.append(tag)
        if not any(t in self.excluir for t in self.pila):
            for k, v in attrs:
                if k in self.VISIBLES and v:
                    self.out.append((self.getpos()[0], v))

    def handle_endtag(self, tag):
        if tag in self.pila:
            while self.pila and self.pila.pop() != tag:
                pass

    def handle_data(self, data):
        if data.strip() and not any(t in self.excluir for t in self.pila):
            fila = self.getpos()[0]
            self.out.extend((fila + i, t) for i, t in enumerate(data.split('\n')) if t.strip())


def textos_html(texto, excluir=()):
    """Texto visible de un HTML (nodos de texto y title/alt/aria-label/placeholder), sin script ni style ni lo que
    esté dentro de las etiquetas de excluir."""
    p = _Html(excluir)
    p.feed(texto)
    p.close()
    return p.out


_SEPARADOR = re.compile(r'^\s*\|?\s*:?-{3,}')


def _celdas(linea):
    return [c.strip() for c in re.split(r'(?<!\\)\|', linea.strip().strip('|'))]


def textos_markdown(texto, columnas=()):
    """Líneas de un .md; en las tablas, sin las celdas de las columnas cuyo encabezado está en columnas (el
    encabezado sí se revisa)."""
    lineas = texto.splitlines()
    out, excluidas = [], set()
    for i, linea in enumerate(lineas):
        if not linea.lstrip().startswith('|'):
            excluidas = set()
        elif i + 1 < len(lineas) and _SEPARADOR.match(lineas[i + 1]):
            excluidas = set(j for j, c in enumerate(_celdas(linea)) if c in columnas)
        elif excluidas and not _SEPARADOR.match(linea):
            linea = ' | '.join(c for j, c in enumerate(_celdas(linea)) if j not in excluidas)
        out.append((i + 1, linea))
    return out


_NS = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'


def _col(ref):
    letras = re.match('[A-Z]+', ref).group(0)
    n = 0
    for ch in letras:
        n = n * 26 + ord(ch) - 64
    return n - 1


def _texto_celda(c, compartidos):
    if c.get('t') == 'inlineStr':
        return ''.join(t.text or '' for t in c.iter(_NS + 't'))
    if c.get('t') == 's':
        v = c.find(_NS + 'v')
        return compartidos[int(v.text)] if v is not None and v.text else ''
    return ''


def textos_xlsx(datos, columnas_de=None):
    """{origen: [(línea, texto)]} de un .xlsx (bytes): 'hojas' con los nombres de hoja y, por hoja, la fila 1 y las
    celdas de texto (sharedStrings e inlineStr) de las demás filas. columnas_de(hoja, encabezados) devuelve los
    índices de columna que se excluyen en las filas de datos (no en el encabezado)."""
    with zipfile.ZipFile(io.BytesIO(datos)) as zf:
        nombres = set(zf.namelist())
        compartidos = []
        if 'xl/sharedStrings.xml' in nombres:
            raiz = ElementTree.fromstring(zf.read('xl/sharedStrings.xml'))
            compartidos = [''.join(t.text or '' for t in si.iter(_NS + 't')) for si in raiz.iter(_NS + 'si')]
        libro = ElementTree.fromstring(zf.read('xl/workbook.xml'))
        hojas = [h.get('name') for h in libro.iter(_NS + 'sheet')]
        out = {'hojas': list(enumerate(hojas, 1))}
        for i, hoja in enumerate(hojas, 1):
            ruta = 'xl/worksheets/sheet%d.xml' % i
            if ruta not in nombres:
                continue
            filas = ElementTree.fromstring(zf.read(ruta)).iter(_NS + 'row')
            lineas, excluidas = [], set()
            for fila in filas:
                n = int(fila.get('r'))
                celdas = [(_col(c.get('r')), _texto_celda(c, compartidos)) for c in fila.iter(_NS + 'c')]
                if n == 1 and columnas_de is not None:
                    excluidas = set(columnas_de(hoja, [t for _j, t in celdas]))
                elif n > 1:
                    celdas = [(j, t) for j, t in celdas if j not in excluidas]
                lineas.extend((n, t) for _j, t in celdas if t)
            out[hoja] = lineas
    return out


# --- textos literales del código (EN-Q3) -----------------------------------------------------------------------------

LISTA_160 = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'palabras_160.txt')
_IDENTIFICADOR = re.compile(r'\w+\Z')
_CONSTANTE = re.compile(r'[A-Z0-9]+(?:_[A-Z0-9]+)+\Z')
_HUECO = re.compile(r'\\[A-Za-z]|\{\w*\}|%\(\w+\)[a-z]?')


def textos_codigo(fuente):
    """[(definición de primer nivel, línea, texto)] de los literales de texto de un módulo de Python. Sin los docstrings
    ni los nombres internos (R2): un literal que es un identificador usado como clave de diccionario, como índice o en
    .get/.setdefault/.pop. Las claves que salen en el paquete las revisa la lista cerrada de nombres."""
    arbol = ast.parse(fuente)
    omitir = set()
    for n in ast.walk(arbol):
        claves = []
        if isinstance(n, ast.Expr):
            omitir.add(id(n.value))
        elif isinstance(n, ast.Dict):
            claves = n.keys
        elif isinstance(n, ast.Subscript):   # en 3.8 el índice viene dentro de ast.Index
            claves = [n.slice if isinstance(n.slice, ast.Constant) else getattr(n.slice, 'value', None)]
        elif isinstance(n, ast.Call) and getattr(n.func, 'attr', '') in ('get', 'setdefault', 'pop'):
            claves = n.args[:1]
        omitir.update(id(k) for k in claves if isinstance(k, ast.Constant) and isinstance(k.value, str) and
                      _IDENTIFICADOR.match(k.value))
    out = []
    for d in arbol.body:
        nombre = getattr(d, 'name', '')
        if isinstance(d, ast.Assign):
            nombre = getattr(d.targets[0], 'id', '')
        out.extend((nombre, n.lineno, n.value) for n in ast.walk(d)
                   if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in omitir)
    return out


def palabras(texto):
    """Palabras de un literal, en minúsculas: cada identificador completo («error_parser») y sus piezas. Sin los huecos
    ({nombre}, %(nombre)s) ni las secuencias de una expresión regular (\\b); un NOMBRE_DE_CONSTANTE cuenta solo entero."""
    if _CONSTANTE.match(texto):
        return {texto.lower()}
    out = set()
    for p in re.findall(r'[^\W\d]\w*', _HUECO.sub(' ', texto).lower()):
        out.add(p)
        out.update(re.findall(r'[^\W\d_]+', p))
    return out


def lista_160():
    """Las palabras de palabras_160.txt (su encabezado dice cómo se generó)."""
    return frozenset(p for ln in leer(LISTA_160).splitlines() if not ln.startswith('#') for p in ln.split())


def restos(texto, lista):
    """Palabras de la lista de la 1.6.0 y SIGLAS que trae un literal, en orden alfabético."""
    return sorted(palabras(texto) & lista | set(_SIGLA.findall(texto)))


# --- informe ---------------------------------------------------------------------------------------------------------

def conteos(coincidencias):
    """{área: (coincidencias, orígenes distintos)}."""
    por_area = collections.OrderedDict()
    for c in coincidencias:
        total, origenes = por_area.setdefault(c.area, [0, set()])
        por_area[c.area][0] = total + 1
        origenes.add(c.origen)
    return collections.OrderedDict((a, (t, len(o))) for a, (t, o) in por_area.items())


def tabla(coincidencias, areas=()):
    filas = conteos(coincidencias)
    out = ['%-14s %12s %9s' % ('área', 'coincidencias', 'orígenes')]
    for a in list(areas) + [a for a in filas if a not in areas]:
        t, o = filas.get(a, (0, 0))
        out.append('%-14s %12d %9d' % (a, t, o))
    out.append('%-14s %12d %9d' % ('total', len(coincidencias), len(set((c.area, c.origen) for c in coincidencias))))
    return '\n'.join(out)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    area = 'archivo'
    if len(argv) >= 2 and argv[0] == '--area':
        area, argv = argv[1], argv[2:]
    if not argv:
        print(__doc__.strip().splitlines()[-1])
        return 2
    todas = []
    for ruta in argv:
        ext = os.path.splitext(ruta)[1].lower()
        if ext == '.xlsx':
            with open(ruta, 'rb') as fh:
                for hoja, pares in textos_xlsx(fh.read()).items():
                    todas.extend(buscar(pares, area, '%s!%s' % (ruta, hoja)))
            continue
        texto = sys.stdin.read() if ruta == '-' else leer(ruta)
        lector = {'.cmd': textos_lanzador, '.bat': textos_lanzador, '.sh': textos_lanzador, '.html': textos_html,
                  '.htm': textos_html, '.md': textos_markdown}.get(ext, textos_lineas)
        todas.extend(buscar(lector(texto), area, ruta))
    for c in todas:
        print(formato(c))
    print(tabla(todas))
    return 0


if __name__ == '__main__':
    sys.exit(main())
