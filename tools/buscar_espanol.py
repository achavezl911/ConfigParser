# -*- coding: utf-8 -*-
"""Detector de español visible (1.6.1, EN-C; DISENO_161_INGLES.md §3, riesgo 2). Solo biblioteca estándar.

Todo lo que ven el operador, el cliente y quien lee el paquete pasa a inglés; los nombres de carpetas y archivos no
cambian. Esta herramienta mide cuánto español queda a la vista: recibe textos o archivos e informa cada coincidencia
como «área · origen:línea · marca», nunca la línea completa (puede traer datos de quien la corre).

Marcas:
- los caracteres de CARACTERES (á é í ó ú ü ñ ¿ ¡, en mayúsculas y minúsculas);
- las palabras de PALABRAS como palabra completa y sin distinguir mayúsculas. El límite de palabra es cualquier
  carácter que no sea letra ni dígito, así que «_» separa («equipos_esperados» trae «equipos») y un hash no.

PERMITIDOS: nombres que no cambian. Solo cuentan como permitidos dentro de una ruta o un nombre de archivo (una
pieza sin espacios con «/», «\\» o una extensión); como palabra suelta en una frase se revisan igual que el resto.

Los formatos (Excel, HTML, CSV, lanzadores) se leen con las funciones textos_*; cada una devuelve pares
(línea, texto) para buscar(). Qué se revisa de cada área y qué se excluye lo decide quien llama
(tests/test_sin_espanol.py).

Uso: python tools/buscar_espanol.py [--area ÁREA] ARCHIVO...    (código 0 siempre; el detalle va a stdout)
"""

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
PERMITIDOS = (
    # los del encargo
    'entrada', 'salida', 'procesar', 'comprobar', 'diagnostico', 'LEEME', 'historial_parches', 'age_destinatarios',
    'opciones.ini', 'local_only', 'llave_seudonimos', 'comandos_faltantes', 'reporte.html', '00_LEEME_REVISION',
    'APLICAR_PARCHE', 'CONTINUAR', 'REVERTIR', 'PARCHE_A_MEDIAS_LEAME', 'equipos_esperados',
    # demás nombres del kit, de la salida y del aplicador
    'diagnostico_plantillas', 'aplicar_parche', 'PARCHE', 'COMANDOS_CAPTURA', 'CONSTANCIA_CIFRADO', 'GUIA_CAMPO',
    'SHA256SUMS', 'config', 'motor', 'parche', 'aplicador', 'bases', 'zones_map', 'networks_map', 'ciclo', 'ejemplo',
    'logo.png', 'ultimo_error', 'EN_USO', 'EN_CURSO', 'estado_previo', 'respaldo', 'nuevo', 'registro', 'aplicacion',
    'correspondencia', 'consola', 'comprobacion', 'resultado', 'export', 'configs_sanitized', 'raw_sanitized',
    'reports', 'devices', 'tables', 'diagrams', 'cobertura', 'flujos', 'hallazgos', 'resumen', 'segmentacion',
    'cambios', 'inventario_ip', 'run.log', 'files.csv',
)

Coincidencia = collections.namedtuple('Coincidencia', 'area origen linea marca')

_ALNUM = r'[^\W_]'   # letra o dígito: los dígitos no separan, para que un hash («7de7») no dé «de»
_MARCAS = re.compile(r'(?<!%s)(%s)(?!%s)' % (
    _ALNUM, '|'.join(p.replace(' ', r'\s+') for p in sorted(PALABRAS, key=len, reverse=True)), _ALNUM),
    re.IGNORECASE)
_CARACTER = re.compile('[%s]' % CARACTERES)
_PIEZA = re.compile(r'[^\s"\'`«»“”‘’()\[\]<>{},;|*]+')
_ES_RUTA = re.compile(r'[/\\]|\w\.[A-Za-z0-9]{2,6}\b')
_PERMITIDO = re.compile(r'(?<![A-Za-z0-9_])(%s)(?![A-Za-z0-9_])' % '|'.join(
    re.escape(p) for p in sorted(PERMITIDOS, key=len, reverse=True)), re.IGNORECASE)


def _tapar(m):
    return ' ' * len(m.group(0))


def _sin_permitidos(linea):
    """La línea con los nombres permitidos tapados, solo dentro de las piezas que son ruta o nombre de archivo."""
    def pieza(m):
        p = m.group(0)
        return _PERMITIDO.sub(_tapar, p) if _ES_RUTA.search(p) else p
    return _PIEZA.sub(pieza, linea)


def marcas(linea):
    """Marcas de una línea, en orden: palabras (en minúsculas) y caracteres que no son parte de una palabra marcada."""
    linea = _sin_permitidos(linea)
    out = []
    pos = []
    for m in _MARCAS.finditer(linea):
        pos.append((m.start(), ' '.join(m.group(0).lower().split())))
    linea = _MARCAS.sub(_tapar, linea)
    pos.extend((m.start(), m.group(0)) for m in _CARACTER.finditer(linea))
    for _i, marca in sorted(pos):
        out.append(marca)
    return out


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
