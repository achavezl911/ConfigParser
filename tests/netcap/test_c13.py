# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-13): lo que llega se lee entero o se dice. Word y RTF (D-69), archivos que no se leen (D-70),
fines de línea (D-71), archivos sin prompts (D-64), nombres recortados (D-65) y equipos que no se conocen (D-67).
Solo muestras sintéticas."""

import csv
import inspect
import itertools
import re
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

from tests.netcap.test_v150 import N

ENTRADAS = sys.modules['netcap.entradas']
PIPELINE = sys.modules['netcap.pipeline']
ENGANCHADO = 'info.unread' in inspect.getsource(PIPELINE.run_pipeline)   # run_pipeline ya avisa de lo que no se leyó
ESPERA = 'run_pipeline todavía no pide lo que no se leyó (se engancha al integrar)'

NS = ' '.join('xmlns:%s="%s"' % x for x in (
    ('w', 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'),
    ('mc', 'http://schemas.openxmlformats.org/markup-compatibility/2006'),
    ('wps', 'http://schemas.microsoft.com/office/word/2010/wordprocessingShape'),
    ('v', 'urn:schemas-microsoft-com:vml'),
    ('r', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships')))
FMC = ['Initiator IP', 'Responder IP', 'Destination Port / ICMP Code', 'Protocol', 'Action', 'Access Control Rule',
       'Ingress Security Zone', 'Egress Security Zone', 'Device', 'Count']


def captura(host, ntp='10.20.0.5'):
    p = host + '#'
    return [p + 'show running-config', 'Building configuration...', '', 'version 15.2', 'hostname ' + host, '!',
            'ntp server ' + ntp, '!', 'line vty 0 4', ' transport input telnet', '!', 'end', '',
            p + 'show clock', '10:00:00.000 UTC Mon Dec 14 2026', p]


# --- piezas de un .docx -----------------------------------------------------------------------------------------------

def parrafos(*lineas):
    return ''.join('<w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>'
                   % x.replace('&', '&amp;').replace('<', '&lt;') for x in lineas)


def saltos(*lineas):
    """Un solo párrafo con saltos de línea manuales."""
    return '<w:p><w:r>%s</w:r></w:p>' % '<w:br/>'.join('<w:t xml:space="preserve">%s</w:t>' % x for x in lineas)


def fila(*celdas):
    return '<w:tr>%s</w:tr>' % ''.join('<w:tc>%s</w:tc>' % c for c in celdas)


def tabla(*filas):
    return '<w:tbl>%s</w:tbl>' % ''.join(filas)


def control(xml):
    return '<w:sdt><w:sdtContent>%s</w:sdtContent></w:sdt>' % xml


def cuadro(xml, respaldo=None):
    """Un cuadro de texto como lo guarda Word: el dibujo y su copia para versiones viejas."""
    return ('<w:p><w:r><mc:AlternateContent><mc:Choice Requires="wps"><w:drawing><wps:txbx><w:txbxContent>%s'
            '</w:txbxContent></wps:txbx></w:drawing></mc:Choice><mc:Fallback><w:pict><v:textbox><w:txbxContent>%s'
            '</w:txbxContent></v:textbox></w:pict></mc:Fallback></mc:AlternateContent></w:r></w:p>'
            % (xml, xml if respaldo is None else respaldo))


def dos_cuadros(a, b):
    """Dos cuadros viejos (VML) en el mismo párrafo."""
    return '<w:p><w:r><w:pict>%s</w:pict></w:r></w:p>' % ''.join(
        '<v:shape><v:textbox><w:txbxContent>%s</w:txbxContent></v:textbox></v:shape>' % x for x in (a, b))


def documento(cuerpo, raiz='document'):
    dentro = '<w:body>%s</w:body>' % cuerpo if raiz == 'document' else cuerpo
    return '<?xml version="1.0" encoding="UTF-8"?><w:%s %s>%s</w:%s>' % (raiz, NS, dentro, raiz)


def lugares():
    """{nombre: función(xml) -> cuerpo}: cada lugar de un Word donde puede estar pegada una captura."""
    out = {'párrafos': lambda x: x, 'control': control, 'cuadro': cuadro,
           'segundo cuadro': lambda x: dos_cuadros(parrafos('nota'), x),
           'cuadro solo en el respaldo': lambda x: cuadro('<w:p/>', x),
           'fila en un control': lambda x: '<w:tbl>%s</w:tbl>' % control(fila(parrafos('EQUIPO'), x)),
           'celda en un control': lambda x: '<w:tbl><w:tr>%s</w:tr></w:tbl>' % control('<w:tc>%s</w:tc>' % x)}
    for columnas in (1, 2, 3):
        for i in range(columnas):
            def celda(x, columnas=columnas, i=i):
                return tabla(fila(*[x if j == i else parrafos('nota %d' % j) for j in range(columnas)]))
            out['celda %d de %d' % (i + 1, columnas)] = celda
            out['cuadro en la celda %d de %d' % (i + 1, columnas)] = lambda x, c=celda: c(cuadro(x))
            out['control en la celda %d de %d' % (i + 1, columnas)] = lambda x, c=celda: c(control(x))
            out['tabla en la celda %d de %d' % (i + 1, columnas)] = lambda x, c=celda: c(tabla(fila(parrafos('n'), x)))
    return out


class _Carpeta(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='c13_')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.entrada = os.path.join(self.tmp, 'in')
        os.makedirs(self.entrada)

    def poner(self, nombre, datos=b'x'):
        ruta = os.path.join(self.entrada, *nombre.split('/'))
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, 'wb') as fh:
            fh.write(datos if isinstance(datos, bytes) else '\n'.join(datos).encode('utf-8'))
        return ruta

    def docx(self, cuerpo, partes=(), nombre='memoria.docx'):
        ruta = os.path.join(self.entrada, nombre)
        with zipfile.ZipFile(ruta, 'w') as z:
            z.writestr('[Content_Types].xml', '<Types/>')
            z.writestr('word/document.xml', documento(cuerpo))
            for parte, datos in partes:
                z.writestr(parte, datos)
        return ruta

    def leer(self, cuerpo, partes=()):
        info = N.FileInfo('memoria.docx', self.docx(cuerpo, partes))
        N.extract_docx(info)
        return info

    def correr(self, escribir=False):
        """La corrida entera; sin escribir, solo hasta las tablas (mucho más rápida)."""
        def sin_salidas(run, *_a):
            run.secret_scan = {'result': 'ok'}
        opts = N.Options([self.entrada], os.path.join(self.tmp, 'out%d' % len(os.listdir(self.tmp))), quiet=True)
        with mock.patch.object(PIPELINE, 'write_outputs', PIPELINE.write_outputs if escribir else sin_salidas):
            return N.run_pipeline(opts)


# =============================================================================
# D-69: Word
# =============================================================================

class TestWord(_Carpeta):

    def test_la_captura_se_lee_en_cualquier_lugar(self):
        """Con párrafos o con saltos de línea, la captura sale línea por línea, seguida, una sola vez y sin aviso."""
        lineas = captura('sw-b')
        for lugar, poner in lugares().items():
            for forma in (parrafos, saltos):
                with self.subTest(lugar=lugar, forma=forma.__name__):
                    info = self.leer(parrafos('Anexo') + poner(forma(*lineas)) + parrafos('Fin'))
                    salen = info.docx_lines
                    self.assertEqual(salen.count(lineas[0]), 1, salen)
                    i = salen.index(lineas[0])
                    self.assertEqual(salen[i:i + len(lineas)], lineas)
                    self.assertEqual((salen[0], salen[-1], info.unread), ('Anexo', 'Fin', []))

    def test_dos_equipos_dan_lo_mismo_que_en_texto(self):
        """Tras la captura de otro equipo, la segunda no se pierde ni se mezcla."""
        def huella(run):
            self.assertEqual([f['status'] for f in run.tables['files']], ['parsed'])
            return (sorted(d['device_id'] for d in run.tables['devices']),
                    sorted((f['device_id'], f['check'], f['object']) for f in run.tables['finding_items']))
        a, b = captura('sw-a'), captura('sw-b', '10.20.0.6')
        texto = self.poner('memoria.txt', a + b)
        espera = huella(self.correr())
        os.remove(texto)
        self.assertEqual(espera[0], ['sw-a', 'sw-b'])
        self.assertTrue([x for x in espera[1] if x[0] == 'sw-b'])
        for lugar in ('celda 2 de 2', 'segundo cuadro', 'cuadro en la celda 1 de 1', 'tabla en la celda 2 de 2'):
            with self.subTest(lugar=lugar):
                self.docx(parrafos(*a) + lugares()[lugar](parrafos(*b)))
                self.assertEqual(huella(self.correr()), espera)

    def test_celdas_en_orden(self):
        """Cada fila de izquierda a derecha, y cada celda completa antes de la siguiente."""
        info = self.leer(tabla(fila(parrafos('a', 'b'), parrafos('c', 'd')), fila(parrafos('e'), parrafos('f', 'g'))))
        self.assertEqual(info.docx_lines, list('abcdefg'))
        self.assertEqual(self.leer(dos_cuadros(parrafos('a', 'b'), parrafos('c'))).docx_lines, list('abc'))

    def test_tabla_de_datos_en_una_linea_por_fila(self):
        """Una salida convertida en tabla de Word conserva sus columnas."""
        info = self.leer(parrafos('sw-a#show ip interface brief') +
                         tabla(fila(parrafos('Interface'), parrafos('IP-Address')),
                               fila(parrafos('Vlan1'), parrafos('10.20.0.1'))))
        self.assertEqual(info.docx_lines, ['sw-a#show ip interface brief', 'Interface\tIP-Address', 'Vlan1\t10.20.0.1'])
        self.assertEqual(info.unread, [])

    def test_comando_y_salida_de_una_linea(self):
        """Una fila con su comando se lee por celdas; una línea de la captura por fila no se sabe leer, y se dice."""
        for una in (('sw-a', 'sw-a#show clock', '10:00'), ('sw-a#show clock', '10:00')):
            for otra, leida in (((), True), (('sw-b', 'sw-b#show clock', '10:01'), True), (('2', 'x', 'y'), False)):
                info = self.leer(tabla(*[fila(*map(parrafos, x)) for x in (una, otra) if x]))
                with self.subTest(una=una, otra=otra):
                    self.assertEqual('sw-a#show clock' in info.docx_lines, leida)
                    self.assertEqual(info.unread, [] if leida else [ENTRADAS.UNREAD_LINES % 1])

    def test_topes_de_tabulacion_no_son_texto(self):
        xml = parrafos('sw-a#show clock').replace(
            '<w:p>', '<w:p><w:pPr><w:tabs><w:tab w:val="left" w:pos="916"/></w:tabs></w:pPr>')
        self.assertEqual(self.leer(xml).docx_lines, ['sw-a#show clock'])

    def test_lo_que_no_se_lee_se_dice(self):
        nota = documento('<w:footnote>%s</w:footnote>' % parrafos('sw-a#show clock', '10:00'), 'footnotes')
        casos = [('imagen', '', [('word/media/image1.png', b'x')], ENTRADAS.UNREAD_IMAGES),
                 ('incrustado', '', [('word/embeddings/oleObject1.bin', b'x')], ENTRADAS.UNREAD_FILES),
                 ('altChunk', '<w:altChunk r:id="r1"/>', [], ENTRADAS.UNREAD_FILES)]
        casos += [(p, '', [('word/%s.xml' % p, nota)], ENTRADAS.UNREAD_SIDE_PARTS)
                  for p in ('footnotes', 'endnotes', 'comments', 'header1', 'footer2')]
        casos += [('parte rota', '', [('word/comments.xml', b'<w:comm')], ENTRADAS.UNREAD_SIDE_PARTS)]
        for nombre, cuerpo, partes, texto in casos:
            with self.subTest(nombre=nombre):
                info = self.leer(parrafos(*captura('sw-a')) + cuerpo, partes)
                self.assertEqual(info.unread, [texto % 1])
                self.assertEqual(info.docx_lines, captura('sw-a'))
        limpio = documento('<w:footnote>%s</w:footnote>' % parrafos('Informe de la nave 3'), 'footnotes')
        self.assertEqual(self.leer(parrafos('x'), [('word/footnotes.xml', limpio)]).unread, [])

    def test_imagen_del_encabezado(self):
        """Un logotipo del encabezado o del pie solo va a run.log. Si también lo usa el cuerpo, o nadie dice quién, es
        del cuerpo y se avisa."""
        def rels(*imagenes):
            return ''.join('<Relationship Id="r%d" Target="%s"/>' % x for x in enumerate(imagenes))
        logo, foto = ('word/media/logo.png', b'x'), ('word/media/foto.png', b'x')
        for parte in ('header1', 'footer2', 'header'):
            for destino in ('media/logo.png', '/word/media/logo.png'):
                lado = ('word/_rels/%s.xml.rels' % parte, rels(destino))
                for cuerpo, partes, total in (
                        ((), (logo,), 0), (('media/foto.png',), (logo, foto), 1), (('media/logo.png',), (logo,), 1),
                        ((), (logo, foto), 1)):
                    with self.subTest(parte=parte, destino=destino, cuerpo=cuerpo, partes=len(partes)):
                        info = self.leer(parrafos(*captura('sw-a')),
                                         partes + (lado, ('word/_rels/document.xml.rels', rels(*cuerpo))))
                        self.assertEqual((info.images_ignored, len(info.unread)), (total, total))
        self.leer(parrafos(*captura('sw-a')), (logo, ('word/_rels/header1.xml.rels', rels('media/logo.png'))))
        run = self.correr()
        self.assertEqual((run.warnings, run.tables['files'][0]['message']), (0, ''))
        self.assertTrue([x for x in run.logs if '1 image(s) used only in the header or footer' in x], run.logs)

    def test_tabla_del_fmc(self):
        """Con título, con una celda de dos párrafos y con una captura después: mismos flujos y ninguna línea de más."""
        datos = ['10.10.10.5', '10.20.30.7', '502 / tcp', 'tcp (6)', 'Allow', 'R1', 'IT', 'OT', 'lab-ftd-09', '7']
        partida = [parrafos(*(['R1', 'nota'] if x == 'R1' else [x])) for x in datos]
        titulos, eventos = fila(*map(parrafos, FMC)), fila(*map(parrafos, datos))
        for nombre, xml, regla, quedan in (
                ('simple', tabla(titulos, eventos), 'R1', []),
                ('título', tabla(fila(parrafos('Eventos')), titulos, eventos), 'R1', []),
                ('dos párrafos', tabla(titulos, fila(*partida), eventos), 'R1 nota', []),
                ('en una celda', tabla(fila(parrafos('Nave 3'), tabla(titulos, eventos))), 'R1', ['Nave 3'])):
            with self.subTest(nombre=nombre):
                self.docx(xml + parrafos(*captura('sw-a')))
                vistas = []
                real = N.Run.process_docx_fmc_tables

                def espia(run, info):
                    real(run, info)
                    vistas.append(list(info.docx_lines))
                with mock.patch.object(sys.modules['netcap.corrida'].Run, 'process_docx_fmc_tables', espia):
                    run = self.correr()
                self.assertIn((regla, 7), [(f['rule'], f['connections']) for f in run.tables['flows']])
                n = len(vistas[0]) - len(captura('sw-a'))
                self.assertEqual(([x for x in vistas[0][:n] if x], vistas[0][n:]), (quedan, captura('sw-a')))


# =============================================================================
# D-69: RTF
# =============================================================================

class TestRtf(unittest.TestCase):

    def leer(self, texto):
        unread = {}
        return N.rtf_to_lines(('{\\rtf1\\ansi ' + texto + '}').encode('latin-1'), unread), unread

    def test_cuadro_de_texto(self):
        cap = '\\par '.join(captura('sw-b'))
        nuevo = '{\\*\\shpinst{\\sp{\\sn shapeType}{\\sv 202}}{\\shptxt %s}}' % cap
        viejo = '{\\*\\do\\dptxbx{\\dptxbxtext %s}}' % cap
        for nombre, xml in (('nuevo con respaldo', '{\\shp%s{\\shprslt%s}}' % (nuevo, viejo)),
                            ('nuevo', '{\\shp%s}' % nuevo), ('viejo', viejo)):
            with self.subTest(nombre=nombre):
                lineas, unread = self.leer('sw-a#\\par nota ' + xml + 'sigue\\par ')
                self.assertEqual(lineas, ['sw-a#', 'nota'] + captura('sw-b') + ['sigue'])
                self.assertEqual(unread, {})

    def test_tabla(self):
        cap = captura('sw-b')
        for celdas in ((['EQUIPO'], cap), (cap, ['nota'])):   # Word repite \\trowd antes de \\row
            lineas, _u = self.leer('uno\\par dos\\par\\trowd\\intbl %s\\cell %s\\cell\\trowd\\row fin'
                                   % tuple('\\par '.join(x) for x in celdas))
            self.assertEqual([x for x in lineas if x],
                             ['uno', 'dos'] + [x for c in celdas for x in c if x] + ['fin'])
        lineas, _u = self.leer('uno\\par dos\\par\\trowd Vlan1\\cell 10.20.0.1\\cell\\row fin')
        self.assertEqual(lineas, ['uno', 'dos', 'Vlan1\t10.20.0.1', 'fin'])

    def test_imagenes_y_objetos_una_vez(self):
        pict = '{\\pict\\pngblip 8950}'
        for nombre, xml, espera in (
                ('sola', pict, {'pict': 1}),
                ('con copia', '{\\*\\shppict%s}{\\nonshppict%s}' % (pict, pict), {'pict': 1}),
                ('en una forma', '{\\shp{\\*\\shpinst{\\sp{\\sn pib}{\\sv %s}}}{\\shprslt%s}}' % (pict, pict),
                 {'pict': 1}),
                ('viñeta', '{\\*\\listpicture{\\*\\shppict%s}{\\nonshppict%s}}' % (pict, pict), {}),
                ('objeto', '{\\object\\objemb{\\*\\objdata 0105}{\\result%s}}' % pict, {'object': 1})):
            with self.subTest(nombre=nombre):
                self.assertEqual(self.leer('a\\par ' + xml + 'b'), (['a', 'b'], espera))


# =============================================================================
# D-70: archivos y carpetas que no se leen
# =============================================================================

class TestOmitidos(_Carpeta):

    def buscar(self, *rutas, salida='out'):
        omitidos = []
        leidos = N.discover_inputs(list(rutas) or [self.entrada], os.path.join(self.tmp, salida), omitidos)
        self.assertEqual(leidos, N.discover_inputs(list(rutas) or [self.entrada], os.path.join(self.tmp, salida)))
        self.assertEqual(set(i.status for i in omitidos) - {'skipped_unsupported'}, set())
        for i in omitidos:
            self.assertEqual(i.size, 0 if i.name.endswith('/') else os.path.getsize(i.path))
        return [n for n, _p in leidos], [(i.name, i.message) for i in omitidos]

    def test_ocultos(self):
        for n in ('a.txt', '.b.txt', 'sub/.c.txt', '.git/config', '.git/objects/x', 'd.txt'):
            self.poner(n)
        real = ENTRADAS._is_hidden
        with mock.patch.object(ENTRADAS, '_is_hidden', lambda p, n: n == 'd.txt' or real(p, n)):   # atributo oculto
            leidos, omitidos = self.buscar()
        self.assertEqual(leidos, ['a.txt'])
        archivo, carpeta = ENTRADAS.HIDDEN_FILE_MESSAGE, ENTRADAS.HIDDEN_FOLDER_MESSAGE
        self.assertEqual(omitidos, [('.b.txt', archivo), ('.git/', carpeta), ('d.txt', archivo),
                                    ('sub/.c.txt', archivo)])

    def test_los_del_sistema_no_se_listan(self):
        """Ni input/.gitkeep, ni el candado de un Word abierto, ni un archivo o una carpeta ocultos y vacíos."""
        for n in sorted(ENTRADAS.SYSTEM_FILES):
            self.poner(n if n.startswith('.') else '.x/' + n)
        for n in ('~$memoria.docx', '._a.txt'):
            self.poner(n)
        self.poner('.vacio.txt', b'')
        os.makedirs(os.path.join(self.entrada, '.vacia'))
        self.assertEqual(self.buscar(), ([], []))
        self.poner('~$captura.txt', b'x' * (ENTRADAS.OFFICE_LOCK_MAX_BYTES + 1))   # no es un candado
        self.assertEqual(self.buscar()[1], [('~$captura.txt', ENTRADAS.HIDDEN_FILE_MESSAGE)])

    def test_carpeta_enlazada(self):
        self.poner('a.txt')
        self.poner('enlace/b.txt')
        with mock.patch.object(ENTRADAS, '_is_link_or_junction', lambda p: os.path.basename(p) == 'enlace'):
            self.assertEqual(self.buscar(), (['a.txt'], [('enlace/', ENTRADAS.LINKED_FOLDER_MESSAGE)]))

    def test_carpeta_sin_permiso(self):
        """Una subcarpeta, la propia carpeta de entrada y una oculta: ninguna desaparece."""
        for n in ('a.txt', 'cerrada/b.txt', '.oculta/c.txt'):
            self.poner(n)
        real = os.scandir
        for cerrada, espera in (('cerrada', ('cerrada/', ENTRADAS.CLOSED_FOLDER_MESSAGE)),
                                ('in', ('in/', ENTRADAS.CLOSED_FOLDER_MESSAGE)),
                                ('.oculta', ('.oculta/', ENTRADAS.HIDDEN_FOLDER_MESSAGE))):
            def scandir(ruta, cerrada=cerrada):
                if os.path.basename(ruta) == cerrada:
                    raise PermissionError(13, 'sin permiso', ruta)
                return real(ruta)
            with self.subTest(cerrada=cerrada), mock.patch('os.scandir', scandir):
                self.assertIn(espera, self.buscar()[1])

    def test_la_salida_no_es_una_entrada(self):
        for n in ('a.txt', 'salida/run.log', 'salida/.x.txt'):
            self.poner(n)
        self.assertEqual(self.buscar(salida=os.path.join('in', 'salida')), (['a.txt'], []))

    def test_los_nombres_de_lo_leido_no_cambian(self):
        """Dos carpetas con el mismo nombre dentro: el archivo leído conserva el suyo y el omitido lleva el número."""
        otra = os.path.join(self.tmp, 'otra')
        self.poner('a.txt')
        self.poner('.b;1.txt')
        shutil.copytree(self.entrada, otra)
        real = ENTRADAS._is_hidden
        with mock.patch.object(ENTRADAS, '_is_hidden', lambda p, n: os.sep + 'in' + os.sep in p or real(p, n)):
            for rutas in ((self.entrada, otra), (otra, self.entrada)):
                leidos, omitidos = self.buscar(*rutas)
                self.assertEqual(leidos, ['a.txt'])
                self.assertEqual([n for n, _m in omitidos], ['.b_1.txt', '.b_1__2.txt', 'a__2.txt'])


@unittest.skipUnless(ENGANCHADO, ESPERA)
class TestAviso(_Carpeta):
    """Con el enganche: código 2, el motivo en run.log y en files.csv, y lo leído queda igual."""

    def filas(self, run):
        ruta = os.path.join(run.opts.output, 'export', 'tables', 'files.csv')
        with open(ruta, encoding='utf-8-sig', newline='') as fh:
            return dict((f['file'], (f['status'], f['message'])) for f in csv.DictReader(fh))

    def test_omitidos(self):
        self.poner('a.txt', captura('sw-a'))
        limpia = self.correr()
        self.poner('.b.txt', captura('sw-b'))
        run = self.correr(True)
        self.assertEqual(run.exit_code, 2)
        self.assertEqual(self.filas(run)['.b.txt'], ('skipped_unsupported', ENTRADAS.HIDDEN_FILE_MESSAGE))
        self.assertTrue([x for x in run.logs if '.b.txt' in x and ENTRADAS.HIDDEN_FILE_MESSAGE in x])
        for t in limpia.tables:
            if t != 'files':
                self.assertEqual(run.tables[t], limpia.tables[t], t)

    def test_parte_sin_leer(self):
        self.docx(parrafos(*captura('sw-a')), [('word/media/image1.png', b'x'), ('word/embeddings/a.xlsx', b'x')])
        self.poner('b.rtf', ('{\\rtf1 %s {\\pict 01}}' % '\\par '.join(captura('sw-b'))).encode('ascii'))
        run = self.correr(True)
        filas = self.filas(run)
        self.assertEqual(run.exit_code, 2)
        for archivo, textos in (('memoria.docx', (ENTRADAS.UNREAD_IMAGES, ENTRADAS.UNREAD_FILES)),
                                ('b.rtf', (ENTRADAS.UNREAD_IMAGES,))):
            self.assertEqual(filas[archivo][0], 'parsed')
            for texto in textos:
                self.assertEqual(filas[archivo][1].count(texto % 1), 1, filas[archivo])
                self.assertIn('WARNING: File %s: %s' % (archivo, texto % 1), run.logs)


# =============================================================================
# D-71: fines de línea
# =============================================================================

class TestFinDeLinea(_Carpeta):

    def lineas(self, texto):
        info = N.FileInfo('c.txt', self.poner('c.txt', texto.encode('utf-8')))
        N.sniff_text_file(info)
        return [N.clean_line(t, info)[0] for _n, t, _e in N.iter_file_lines(info)], info

    def test_cada_separador_termina_la_linea(self):
        """Con cualquiera de ellos salen las mismas líneas, con sus números, y files.csv dice 'mixed'."""
        for salto in ('\n', '\r\n'):
            for sep in '\r\x0b\x0c\x85\u2028\u2029':
                with self.subTest(salto=salto, sep=sep):
                    texto = salto.join(['vlan 1', 'uno%sdos%s tres' % (sep, sep), sep + 'cuatro', 'cinco' + sep, ''])
                    salen, info = self.lineas(texto)
                    self.assertEqual([x for x in salen if x], ['vlan 1', 'uno', 'dos', ' tres', 'cuatro', 'cinco'])
                    self.assertEqual(info.line_endings, 'mixed')
                    self.assertEqual([n for n, _t, _e in N.iter_file_lines(info)], list(range(1, len(salen) + 1)))

    def test_lo_que_sobrescribe_no_termina_la_linea(self):
        """Lo que en la pantalla quedó tapado sigue sin salir, y el archivo conserva su fin de línea."""
        for antes, despues in (
                ('<--- More --->\r              \rtexto', 'texto'), (' --More-- \r         \r texto', ' texto'),
                ('--More--\rtexto', 'texto'), ('raro: espacio\r             \rtexto', 'texto'),
                ('viejo\r\x1b[Ktexto', 'texto'), ('viejo\r\x1b[2Ktexto', 'texto'), ('viejo\x1b[2K\rtexto', 'texto'),
                ('SW-A#sho\rSW-A#show ver', 'SW-A#show ver'),
                ('SW-A#s\rSW-A#sh\rSW-A#sh ver', 'SW-A#sh ver'), ('texto\r\r', 'texto'), ('\rtexto', 'texto'),
                ('texto\r  ', 'texto')):
            with self.subTest(antes=antes):
                salen, info = self.lineas('a\r\n%s\r\nb\r\n' % antes)
                self.assertEqual((salen, info.line_endings), (['a', despues, 'b'], 'CRLF'))

    def test_en_la_duda_no_se_pierde(self):
        """Dos líneas parecidas, o unos espacios que no alcanzan a tapar la línea, siguen siendo dos."""
        for a, b in (('vlan 1', 'vlan 10'), (' ip address 10.0.0.1', ' ip address 10.0.0.10'), ('uno', 'dos')):
            for medio in ('\r', '\r \r'):
                with self.subTest(a=a, medio=medio):
                    self.assertEqual([x.rstrip() for x in self.lineas('x\n%s%s%s\ny\n' % (a, medio, b))[0]],
                                     ['x', a, b, 'y'])

    def test_un_hallazgo_no_se_pierde(self):
        for sep in '\r\x0b\x0c\u2028':
            with self.subTest(sep=sep):
                texto = '\r\n'.join(captura('sw-a')).replace('15.2\r\n', '15.2%sip http server%s' % (sep, sep))
                self.poner('c.txt', texto.encode('utf-8'))
                self.assertIn('MG-03', [f['check'] for f in self.correr().tables['finding_items']])


# =============================================================================
# D-64, D-65 y D-67: qué equipo y qué comando es cada línea
# =============================================================================

ARP = ['Protocol  Address          Age (min)  Hardware Addr   Type   Interface',
       'Internet  10.20.1.77              5   7c95.f3aa.0100  ARPA   Vlan1']
IPB = ['Interface              IP-Address      OK? Method Status                Protocol',
       'Vlan1                  10.20.1.1       YES NVRAM  up                    up',
       'GigabitEthernet0/2     unassigned      YES unset  up                    down']


CABECERA = ('Building configuration...', '', 'Current configuration : 900 bytes')


def config(host, cabecera=CABECERA, fin=('end',), extra=()):
    return list(cabecera) + ['version 15.2', 'hostname ' + host, '!'] + list(extra) + [
        'interface Vlan1', ' ip address 10.20.1.1 255.255.255.0', '!', 'line vty 0 4', ' transport input telnet', '!'
    ] + list(fin)


class _Equipos(_Carpeta):

    def con(self, regla):
        """Los equipos de la última corrida con un hallazgo de esa regla."""
        return [f['device_id'] for f in self.filas['finding_items'] if f['check'] == regla]

    def ver(self, lineas, nombre='captura.txt'):
        """({equipo: [comandos con datos]}, avisos) de un archivo."""
        self.poner(nombre, lineas)
        run = self.corrida = self.correr()
        self.filas = run.tables
        salen = dict((d['device_id'], []) for d in run.tables['devices'])
        for c in run.tables['commands']:
            if c['status'] in ('parsed', 'no_end', 'truncated'):
                salen[c['device_id']].append(c['command'])
        return salen, [x for x in run.logs if x.startswith('WARNING: ')]

    def sin_marca(self, avisos):
        """Los avisos, sin el de plataforma, que lleva cada equipo cuyas salidas no dicen su marca (1.8.0: también sin configuración),
        una vez y ninguno más."""
        marca = [x for x in avisos if 'the platform could not be identified' in x]
        self.assertEqual(sorted(re.match(r'WARNING: Device (\S+): ', x).group(1) for x in marca),
                         sorted(d['device_id'] for d in self.filas['devices'] if d['platform'] == 'unknown'))
        return [x for x in avisos if x not in marca]


class TestSinPrompts(_Equipos):

    def test_un_comando_solo_en_su_linea(self):
        """La configuración, antes, en medio o después de otras salidas: se leen todas, con su comando, y se avisa."""
        partes = {'show running-config': config('sw-a'), 'show ip arp': ARP, 'show ip interface brief': IPB}
        for orden in itertools.permutations(partes):
            for forma in ('%s', '===== %s =====', '! captura\n%s', 'Command: %s'):
                with self.subTest(orden=orden, forma=forma):
                    lineas = [x for c in orden for x in (forma % c).split('\n') + partes[c] + ['']]
                    salen, avisos = self.ver(lineas)
                    self.assertEqual(dict((k, sorted(v)) for k, v in salen.items()), {'sw-a': sorted(partes)})
                    self.assertEqual(len(avisos), 1, avisos)
                    self.assertIn('3 command(s) found alone on a line', avisos[0])

    def test_una_sola_configuracion_sigue_igual(self):
        """Sin nada que separar no hay aviso: con su comando delante, con restos detrás o con un banner que engaña."""
        banner = ['banner motd ^C', 'show ip arp', 'end', 'hostname otro', '<sw-x>display version', '^C']
        for nombre, lineas in (('sola', config('sw-a')), ('con comando', ['show running-config'] + config('sw-a')),
                               ('con restos', config('sw-a') + ['', '[OK]', 'exit', 'Connection to 10.20.1.1 closed.']),
                               ('banner', config('sw-a', extra=banner)), ('comentario', config('sw-a') + ['! fin'])):
            with self.subTest(nombre):
                self.assertEqual(self.ver(lineas), ({'sw-a': ['show running-config']}, []))

    def test_dos_equipos(self):
        """El segundo 'hostname', tras un 'end' o un encabezado, es otro equipo; un tercero, también."""
        otra = {'cabecera': ()}
        for nombre, a, b in (('end y encabezado', {}, {}), ('solo encabezado', {'fin': ()}, {}),
                             ('solo end', otra, otra)):
            with self.subTest(nombre):
                salen, avisos = self.ver(config('sw-a', **a) + config('sw-b', **b) + config('sw-c', **b))
                self.assertEqual(salen, dict((x, ['show running-config']) for x in ('sw-a', 'sw-b', 'sw-c')))
                self.assertFalse([x for x in avisos if 'not read' in x], avisos)
                self.assertIn('starts at line(s)', self.filas['files'][0]['message'])
                # de una configuración cortada (sin 'end') no se dice qué le falta
                enteras = ['sw-a'] * (nombre != 'solo encabezado') + ['sw-b', 'sw-c']
                self.assertEqual(sorted(f['device_id'] for f in self.filas['finding_items'] if f['check'] == 'MG-05'),
                                 enteras)

    def test_dos_equipos_de_otras_marcas(self):
        ros = ['# dec/14/2026 10:00:00 by RouterOS 7.10', '/ip address', 'add address=10.20.1.1/24 interface=ether1',
               '/system identity', 'set name=%s']
        edge = ['set firewall name WAN default-action drop', 'set interfaces ethernet eth0 address 10.20.1.1/24',
                'set service ssh port 22', 'set system host-name %s']
        for forma, comando in ((ros, '/export'), (edge, 'show configuration commands')):
            with self.subTest(comando):
                uno, otro = [[x.replace('%s', h) for x in forma] for h in ('eq-1', 'eq-2')]
                self.assertEqual(self.ver(uno)[0], {'eq-1': [comando]})
                self.assertEqual(self.ver(uno + otro), ({'eq-1': [comando], 'eq-2': [comando]}, []))

    def test_la_duda_de_otras_marcas(self):
        """Un EdgeOS que no sigue el orden de siempre es uno solo; si además trae otro nombre, no se sabe dónde
        empieza."""
        uno = ['set service ssh port 22', 'set system host-name eq-1', 'set system time-zone UTC',
               'set interfaces ethernet eth0 address 10.20.1.1/24', 'set firewall name WAN default-action drop']
        self.assertEqual(self.ver(uno), ({'eq-1': ['show configuration commands']}, []))
        salen, avisos = self.ver(uno + ['set system host-name eq-2'])
        self.assertEqual(list(salen), ['eq-1'])
        self.assertIn('lines 4-6 not read: a second hostname (eq-2)', avisos[0])

    def test_lo_que_va_antes_de_una_configuracion(self):
        """Una salida con su comando es del equipo de la configuración que sigue, aunque esta no traiga el suyo. Una
        configuración sin nombre no se junta con la de otro equipo."""
        self.assertEqual(self.ver(['show ip arp'] + ARP + config('sw-a'))[0],
                         {'sw-a': ['show ip arp', 'show running-config']})
        sin_nombre = [x for x in config('sw-x') if not x.startswith('hostname')]
        self.assertEqual(self.ver(['show running-config'] + sin_nombre + config('sw-a'))[0],
                         {'sw-a': ['show running-config'], 'unknown-captura-1': ['show running-config']})
        salen, avisos = self.ver(['Reporte del equipo', 'show running-config'] + config('sw-a') + ['show ip arp'] + ARP)
        self.assertEqual(salen, {'sw-a': ['show running-config', 'show ip arp']})
        self.assertTrue([x for x in avisos if 'lines 1-1 not read: text before the first command' in x], avisos)

    def test_ftd(self):
        """Con el contenido de un FTD, sus comandos se leen como en su prompt, y es un solo equipo."""
        ftd = [': Saved', 'NGFW Version 7.2.5', 'hostname ftd-a', 'interface GigabitEthernet0/0', ' nameif fuera',
               ' security-level 0', ' ip address 10.20.1.1 255.255.255.0', ': end']
        salen, _avisos = self.ver(ftd + ['show nameif', 'Interface                Name                     Security',
                                         'GigabitEthernet0/0       fuera                      0'])
        self.assertEqual(salen, {'ftd-a': ['show running-config', 'show nameif']})
        self.assertEqual([d['platform'] for d in self.filas['devices']], ['cisco_ftd'])

        # sin 'hostname' manda el nombre del archivo, no el que dé una salida
        salen, _avisos = self.ver([x for x in ftd if x[:8] != 'hostname'] + [
            'show version', '-------------------[ otro ]--------------------',
            'Model  : Cisco Firepower 2110 Threat Defense (77) Version 7.2.5 (Build 208)'], 'lab-ftd-53.txt')
        self.assertEqual(salen['lab-ftd-53'], ['show running-config', 'show version'])
        self.assertNotIn('otro', salen)

    def test_dos_copias_del_mismo_equipo(self):
        guardada = config('sw-a', cabecera=['Using 900 out of 262136 bytes'], extra=['ip http server'])
        self.assertEqual(self.ver(config('sw-a') + guardada)[0],
                         {'sw-a': ['show running-config', 'show startup-config']})

    def test_lo_que_no_se_puede_separar_se_dice(self):
        """Se lee la primera configuración; de lo demás se dicen las líneas, y nada suyo llega a las tablas."""
        otra = {'cabecera': (), 'fin': ()}
        for nombre, lineas, aviso in (
                ('salida sin comando', config('sw-a') + ARP, 'lines 14-15 not read'),
                ('salida sin comando ni end', config('sw-a', fin=()) + IPB, 'lines 13-15 not read'),
                ('texto', config('sw-a') + ['cualquier cosa'], 'lines 14-14 not read'),
                ('salida antes', IPB + config('sw-a'), 'lines 1-3 not read'),
                ('segundo nombre', config('sw-a', **otra)[1:] + config('sw-b', **otra)[1:], 'a second hostname (sw-b)'),
                ('antes de un prompt', config('sw-a') + ARP + ['sw-a#show clock', '10:00:00.000 UTC Mon Dec 14 2026',
                                                              'sw-a#'], 'lines 14-15 not read')):
            with self.subTest(nombre):
                salen, avisos = self.ver(lineas)
                self.assertEqual(list(salen), ['sw-a'])
                self.assertEqual(len([x for x in avisos if aviso in x]), 1, avisos)
                self.assertFalse(self.filas['arp'])
                self.assertFalse([x for x in self.filas['interfaces'] if x['interface'] != 'Vlan1'])

    MALA = ['snmp-server community public RO']
    VERSION = ['Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 15.2(4)E10, RELEASE SOFTWARE (fc2)',
               '%s uptime is 3 weeks, 2 days', 'System image file is "flash:x"']

    def test_dos_equipos_con_sus_comandos(self):
        """El segundo 'hostname' es otro equipo aunque cada configuración traiga su comando: ningún hallazgo del
        equipo malo queda en el bueno, en ningún orden."""
        run, brief = ['show running-config'], ['show ip interface brief'] + IPB
        titulo = ['=== show running-config ===']

        def version(h):
            return ['show version'] + [x.replace('%s', h) for x in self.VERSION]
        for nombre, antes, despues in (
                ('comando', lambda h: run, lambda h: []), ('título', lambda h: titulo, lambda h: []),
                ('version antes', lambda h: version(h) + run, lambda h: []),
                ('version después', lambda h: run, version),
                ('version y otro', lambda h: run, lambda h: version(h) + brief),
                ('otro comando', lambda h: run, lambda h: brief)):
            for bueno_antes in (True, False):
                with self.subTest(nombre, bueno_antes=bueno_antes):
                    lineas, orden = [], ('sw-bueno', 'sw-malo') if bueno_antes else ('sw-malo', 'sw-bueno')
                    for h in orden:
                        lineas += antes(h) + config(h, extra=self.MALA if h == 'sw-malo' else ()) + despues(h)
                    salen, avisos = self.ver(lineas)
                    self.assertEqual(sorted(salen), ['sw-bueno', 'sw-malo'])
                    self.assertIn('starts at line(s)', self.filas['files'][0]['message'])
                    for h in salen:
                        self.assertEqual(salen[h].count('show running-config'), 1)
                    self.assertEqual(self.con('MG-04'),
                                     ['sw-malo'])
                    # de quién es lo que quedó entre los dos, si no lo dice, no se sabe
                    entre = [x for x in avisos if 'between the outputs of two devices' in x]
                    self.assertEqual(len(entre), nombre in ('otro comando', 'version y otro'), avisos)
                    self.assertTrue(all('the next one is %s)' % orden[1] in x for x in entre), avisos)

    def test_solo_uno_trae_su_comando(self):
        for nombre, lineas in (
                ('el segundo', config('sw-a') + ['show running-config'] + config('sw-b', extra=self.MALA)),
                ('el primero', ['show running-config'] + config('sw-a') + config('sw-b', extra=self.MALA))):
            with self.subTest(nombre):
                self.assertEqual(self.ver(lineas)[0], dict((x, ['show running-config']) for x in ('sw-a', 'sw-b')))
                self.assertEqual(self.con('MG-04'), ['sw-b'])

    def test_de_quien_es_lo_que_no_trae_nombre(self):
        brief, arp = ['show ip interface brief'] + IPB, ['show ip arp'] + ARP

        def version(h):
            return ['show version'] + [x.replace('%s', h) for x in self.VERSION]
        run, sin_nombre = ['show running-config'], [x for x in config('x', extra=self.MALA) if x[:8] != 'hostname']
        # varias salidas entre dos equipos: ninguna se lee, y se dicen todas sus líneas
        salen, avisos = self.ver(run + config('sw-a') + brief + arp + run + config('sw-b') + [''])
        self.assertEqual(salen, {'sw-a': ['show running-config'], 'sw-b': ['show running-config']})
        self.assertEqual([x.split(': ')[2][:20] for x in avisos if 'between' in x], ['lines 15-21 not read'])
        # el segundo equipo sin el comienzo de su configuración: lo que sigue con su comando es de él
        otra = config('sw-b', cabecera=(), fin=())[1:]
        salen, avisos = self.ver(config('sw-a', cabecera=(), fin=()) + ['no service pad', '!'] + otra + arp + [''])
        self.assertEqual(salen, {'sw-a': ['show running-config'], 'sw-b': ['show ip arp']})
        self.assertTrue([x for x in avisos if 'lines 9-19 not read: a second hostname (sw-b)' in x], avisos)
        # 'show version' dice de quién es la configuración que no trae nombre
        for lineas, equipos in ((version('sw-b') + run + sin_nombre, ['sw-b']),
                                (run + config('sw-a') + version('sw-b') + sin_nombre, ['sw-a', 'sw-b'])):
            self.assertEqual(sorted(self.ver(lineas)[0]), equipos)
            self.assertEqual(self.con('MG-04'), ['sw-b'])
            self.assertEqual(set(c['reason'] for c in self.filas['checks_coverage'] if c['check'] == 'MG-04'),
                             {'evaluated'})

    def test_un_trozo_sin_encabezado_entre_dos_equipos(self):
        """Una línea suelta tras el 'end' de uno y antes de la configuración del otro no es de ninguno: se avisa."""
        salen, avisos = self.ver(config('sw-a') + self.MALA + config('sw-b') + [''])
        self.assertEqual(salen, {'sw-a': ['show running-config'], 'sw-b': ['show running-config']})
        self.assertEqual(self.con('MG-04'), [])
        self.assertEqual(len([x for x in avisos if 'lines 14-14 not read' in x and 'sw-b' in x]), 1, avisos)

    def test_show_version_sin_comando_tras_una_configuracion(self):
        """El nombre que da no prueba de quién es la configuración que va antes: los dos equipos no se juntan."""
        uno, otro = [[x.replace('%s', h) for x in self.VERSION] for h in ('sw-a', 'sw-b')]
        salen, avisos = self.ver(['show version'] + uno + config('sw-a') + otro + ['show running-config'] + config(
            'sw-b', extra=self.MALA) + [''])
        self.assertEqual(salen, {'sw-a': ['show version', 'show running-config'], 'sw-b': ['show running-config']})
        self.assertEqual(self.con('MG-04'), ['sw-b'])
        self.assertTrue([x for x in avisos if 'not read' in x and 'sw-b' in x], avisos)

    def test_el_nombre_que_da_show_version(self):
        """Va antes que el del archivo, si la configuración no trae el suyo."""
        asa = ['show version', 'Cisco Adaptive Security Appliance Software Version 9.12(4)', '',
               'fw-b up 3 days 2 hours', 'show running-config', ': Saved', 'ASA Version 9.12(4)',
               'interface GigabitEthernet1/1', ' nameif fuera', ' security-level 0',
               ' ip address 10.20.1.1 255.255.255.0', ': end']
        self.assertEqual(self.ver(asa, 'lab-fw-01.txt')[0], {'fw-b': ['show version', 'show running-config']})

    def test_no_se_dice_que_falta_lo_que_no_falta(self):
        """La cobertura solo baja si lo que no se leyó pudo ser de esa configuración."""
        brief = ['show ip interface brief'] + IPB
        for nombre, lineas in (
                ('la misma, con su nombre', ['show running-config'] + config('sw-a') + brief + config(
                    'sw-a', extra=self.MALA) + ['']),
                ('texto antes de otro equipo', config('sw-a') + ['cosa rara'] + config('sw-b') + [''])):
            with self.subTest(nombre):
                self.ver(lineas)
                self.assertEqual(set(c['reason'] for c in self.filas['checks_coverage'] if c['check'] == 'MG-04'),
                                 {'evaluated'})

    def test_tres_y_vuelta_al_primero(self):
        lineas = []
        for h in ('sw-a', 'sw-b', 'sw-c', 'sw-a'):
            lineas += ['show running-config'] + config(h)
        salen, _avisos = self.ver(lineas)
        self.assertEqual(sorted(salen), ['sw-a', 'sw-b', 'sw-c'])
        # el mismo nombre otra vez es el mismo equipo
        salen, avisos = self.ver(['show running-config'] + config('sw-a') + ['show ip interface brief'] + IPB + [
            'show running-config'] + config('sw-a') + ['show ip arp'] + ARP + [''])
        self.assertEqual((list(salen), [x for x in avisos if 'not read' in x]), (['sw-a'], []))
        self.assertEqual(len(self.filas['arp']), 1)

    def test_dos_equipos_de_otras_marcas_con_sus_comandos(self):
        asa = ['show running-config', ': Saved', ':', 'ASA Version 9.12(4)', '!', 'hostname %s', '!',
               'interface GigabitEthernet1/1', ' nameif fuera', ' security-level 0',
               ' ip address 10.20.1.1 255.255.255.0', '!', '%x', ': end', 'show route',
               'Gateway of last resort is not set']
        edge = ['show configuration commands', 'set firewall all-ping enable',
                'set interfaces ethernet eth0 address 10.20.1.1/24', '%x', 'set service ssh port 22',
                'set system host-name %s', 'show interfaces', 'Codes: S - State']
        for forma, mala in ((asa, 'telnet 0.0.0.0 0.0.0.0 fuera'), (edge, 'set service telnet port 23')):
            for malo in ('eq-1', 'eq-2'):
                with self.subTest(forma[0], malo=malo):
                    lineas = [x.replace('%s', h).replace('%x', mala if h == malo else '!' if forma is asa else
                                                         'set service gui https-port 443')
                              for h in ('eq-1', 'eq-2') for x in forma]
                    self.assertEqual(sorted(self.ver(lineas)[0]), ['eq-1', 'eq-2'])
                    self.assertEqual(self.con('MG-01'),
                                     [malo])

    def test_trozos_sin_nombre(self):
        """Varias 'show run …' pegadas sin comando ni 'hostname': se leen todas, como una sola configuración."""
        def trozo(*x):
            return list(CABECERA) + list(x) + ['end', '']
        vlan = trozo('interface Vlan1', ' ip address 10.20.1.1 255.255.255.0')
        snmp = trozo('snmp-server community public RO')

        def mg04(lineas):
            salen, avisos = self.ver(lineas)
            return (sorted(salen), self.con('MG-04'),
                    dict((c['device_id'], c['reason'].split(':')[0]) for c in self.filas['checks_coverage']
                         if c['check'] == 'MG-04'), [x for x in avisos if 'not read' in x])
        solo = 'unknown-captura-1'
        for nombre, lineas, equipo in (('dos', vlan + snmp, solo), ('tres', vlan + vlan + snmp, solo),
                                       ('con nombre', config('sw-a') + snmp, 'sw-a'),
                                       ('sin encabezado', config('sw-a') + snmp[3:], 'sw-a'),
                                       ('tras un comando', ['show ip interface brief'] + IPB + vlan + snmp, solo)):
            with self.subTest(nombre):
                self.assertEqual(mg04(lineas), ([equipo], [equipo], {equipo: 'evaluated'}, []))
        # con un comando en medio, el trozo no reemplaza a la configuración entera, y no se dice que todo se evaluó
        brief = ['show ip interface brief'] + IPB
        entera = config('sw-a', extra=['ip http server'])
        salen, _malos, cubre, _no = mg04(['show running-config'] + entera + brief + snmp)
        self.assertEqual((salen, cubre), (['sw-a'], {'sw-a': 'partly evaluated'}))
        self.assertIn('MG-02', [f['check'] for f in self.filas['finding_items']])
        # delante de una configuración con nombre es de un equipo sin nombre: ni se pierde ni pasa al otro
        for run in ([], ['show running-config']):
            self.assertEqual(mg04(snmp + brief + run + config('sw-a'))[:2], (['sw-a', solo], [solo]))
        for antes, sigue in ((snmp[:-2], config('sw-a')), (snmp, config('sw-a', cabecera=()))):
            self.assertEqual(mg04(vlan[:-2] + antes[3:] + sigue)[:2], (['sw-a', solo], [solo]))
        # entre dos equipos no se sabe de cuál es
        salen, malos, _cubre, no = mg04(entera + snmp + config('sw-b'))
        self.assertEqual((salen, malos, len(no)), (['sw-a', 'sw-b'], [], 1))
        # lo que no se lee le puede faltar a la primera
        salen, malos, cubre, no = mg04(vlan + ['cosa rara'] + ['snmp-server community public RO'])
        self.assertEqual((salen, malos, cubre, len(no)), ([solo], [], {solo: 'partly evaluated'}, 1))

    def test_banner_con_el_caracter_de_control(self):
        """Un 'end' dentro de un banner no termina la configuración, también si lo delimita el carácter 0x03."""
        for delimitador in ('^C', '\x03'):
            with self.subTest(repr(delimitador)):
                salen, avisos = self.ver(['show ip arp'] + ARP + ['show running-config'] + config('sw-a', extra=[
                    'banner motd ' + delimitador, 'Acceso restringido', 'end', 'texto libre', delimitador] + self.MALA))
                self.assertEqual((list(salen), [x for x in avisos if 'not read' in x]), (['sw-a'], []))
                self.assertEqual(self.con('MG-04'), ['sw-a'])

    def test_asa_con_su_lista_de_acceso(self):
        """'show access-list' detrás de la configuración no agrega listas ni reglas que no existen."""
        asa = [': Saved', 'ASA Version 9.12(4)', 'hostname fw-a', 'interface GigabitEthernet1/1', ' nameif fuera',
               ' security-level 0', ' ip address 10.20.1.1 255.255.255.0',
               'access-list ENTRA extended permit tcp any host 10.20.7.9 eq https',
               'access-group ENTRA in interface fuera', ': end']
        lista = ['access-list cached ACL log flows: total 0, denied 0 (deny-flow-max 4096)',
                 'access-list ENTRA; 1 elements; name hash: 0x1a2b3c4d',
                 'access-list ENTRA line 1 extended permit tcp any host 10.20.7.9 eq https (hitcnt=8) 0x11112222']
        banner = asa[:3] + ['banner motd # Acceso restringido'] + asa[3:]   # en ASA el '#' no abre un banner
        for nombre, lineas in (('con comando', asa + ['show access-list'] + lista), ('sin comando', asa + lista),
                               ('sin final', asa[:-1] + lista), ('banner', banner + lista + ['fin #'])):
            with self.subTest(nombre):
                salen, avisos = self.ver(lineas)
                self.assertEqual((list(salen), len([x for x in avisos if 'File ' in x])), (['fw-a'], 1))
                self.assertEqual(set(x['acl'] for x in self.filas['acl_entries']), {'ENTRA'})
                self.assertFalse([x for x in self.filas['finding_items'] if x['check'] in ('FW-03', 'FW-11')])


class TestNombreRecortado(_Equipos):
    LARGO = 'SW-ACCESO-EDIFICIO-CALDERAS'

    def test_modo_configuracion(self):
        """El prompt recortado a 20 letras es del equipo si su nombre entero ya se vio o lo da su configuración."""
        largo, corto = self.LARGO, self.LARGO[:20]
        cuerpo = [corto + '(config)#do show running-config'] + config(largo) + [
            corto + '(config-if)#do show ip interface brief'] + IPB + [corto + '(config-if)#end']
        fin = [largo + '#verify /md5 flash:x', largo + '#show ip arp'] + ARP + [largo + '#']
        for nombre, lineas, n in (('nombre antes', [largo + '#conf t'] + cuerpo + fin, 3), ('después', cuerpo + fin, 3),
                                  ('solo en la configuración', cuerpo, 2)):
            with self.subTest(nombre):
                salen, avisos = self.ver(lineas)
                self.assertEqual([(k, len(v)) for k, v in salen.items()], [(largo.lower(), n)])
                self.assertFalse(avisos)
                self.assertEqual([x['hostname'] for x in self.filas['devices']], [largo])
                self.assertEqual(set(x for _s, x in self.corrida.registry[largo.lower()].hostnames), {largo})
                self.assertEqual([x['command'] for x in self.filas['commands'] if x['command'].startswith('verify')],
                                 ['verify /md5 flash:x'] * (nombre != 'solo en la configuración'))

    def test_sin_haber_visto_el_entero_son_dos(self):
        largo, corto = self.LARGO, self.LARGO[:20]
        salen, _avisos = self.ver([corto + '(config)#do show ip interface brief'] + IPB + [
            corto + '(config)#end', largo + '#show ip arp'] + ARP + [largo + '#'])
        self.assertEqual(salen, {corto.lower(): ['do show ip interface brief'], largo.lower(): ['show ip arp']})

    def test_un_nombre_de_20_letras_justas(self):
        """'…ACC1(config)#' no es '…ACC10' recortado si los dos nombres están en el archivo, en cualquier orden y se
        sepan por el prompt o por la configuración. Lo que se lee nunca pasa de uno a otro."""
        uno, diez = 'SW-PLANTA-NORTE-ACC1', 'SW-PLANTA-NORTE-ACC10'
        self.assertEqual(len(uno), 20)
        en_config = [uno + '(config)#do show running-config'] + config(uno, extra=['snmp-server community public RO'])
        normal = [diez + '#show running-config'] + config(diez) + [diez + '#exit']
        corto = [uno + '(config)#do show ip arp'] + ARP
        for nombre, lineas, de_uno in (
                ('uno y diez', en_config + [uno + '(config)#exit', uno + '#exit'] + normal, 'do show running-config'),
                ('sin su prompt normal', en_config + [uno + '(config)#end'] + normal, 'do show running-config'),
                ('diez y uno', normal + en_config + [uno + '(config)#end', uno + '#'], 'do show running-config'),
                ('sin configuración', normal + corto + [uno + '(config)#end', uno + '#'], 'do show ip arp'),
                ('tras exit', normal + corto + [uno + '(config)#'], 'do show ip arp'),
                ('sin exit', normal[:-1] + corto + [uno + '(config)#end', uno + '#'], 'do show ip arp')):
            with self.subTest(nombre):
                salen, _avisos = self.ver(lineas)
                self.assertEqual(salen, {uno.lower(): [de_uno], diez.lower(): ['show running-config']})
                self.assertEqual(self.con('MG-04'),
                                 [uno.lower()] * ('running' in de_uno))

    def test_otro_equipo_que_empieza_por_conf_t(self):
        """Si la sesión de uno no cerró con 'exit' y lo primero del otro es 'conf t', lo que sigue es del otro."""
        uno, diez = 'SW-PLANTA-NORTE-ACC1', 'SW-PLANTA-NORTE-ACC10'
        for a, b in ((uno, diez), (diez, uno)):
            with self.subTest(b):
                salen, _avisos = self.ver([a + '#show ip arp'] + ARP + [
                    b + '#conf t', uno + '(config)#do show ip interface brief'] + IPB + [uno + '(config)#end', b + '#'])
                self.assertEqual(salen, {a.lower(): ['show ip arp'], b.lower(): ['do show ip interface brief']})

    def test_recien_entrado_en_modo_configuracion(self):
        """Tras su propio 'configure terminal' el equipo es el mismo, aunque otro se llame como el recorte."""
        uno, diez = 'SW-PLANTA-NORTE-ACC1', 'SW-PLANTA-NORTE-ACC10'
        for orden in ('conf t', 'configure terminal'):
            with self.subTest(orden):
                salen, _avisos = self.ver(
                    [uno + '#show clock', '10:00:00.000 UTC Mon Dec 14 2026', uno + '#exit', diez + '#' + orden,
                     uno + '(config)#interface Vlan1', uno + '(config-if)#exit', uno + '(config)#do show ip arp'
                     ] + ARP + [uno + '(config)#end', diez + '#'])
                self.assertEqual(salen, {uno.lower(): ['show clock'], diez.lower(): ['do show ip arp']})

    def test_un_nombre_mas_corto_no_se_completa(self):
        """'SW-1(config)#' no es 'SW-10': solo cuenta el recorte de 20 letras."""
        for salida in (['SW-10#exit'], []):
            salen, _avisos = self.ver(['SW-10#show ip arp'] + ARP + salida + [
                'SW-1(config)#do show ip interface brief'] + IPB + ['SW-1(config)#'])
            self.assertEqual(salen, {'sw-10': ['show ip arp'], 'sw-1': ['do show ip interface brief']})

    def test_dos_nombres_que_empiezan_igual(self):
        a, b, corto = self.LARGO + 'A', self.LARGO + 'B', self.LARGO[:20]
        lineas = [a + '#show ip arp'] + ARP + [a + '#exit', b + '#conf t', corto + '(config)#do show ip interface brief'
                                               ] + IPB + [corto + '(config)#end', b + '#']
        self.assertEqual(self.ver(lineas)[0], {a.lower(): ['show ip arp'], b.lower(): ['do show ip interface brief']})

    def test_show_sin_do(self):
        """NX-OS y ASA lo aceptan en modo configuración: se lee y no es un cambio en el equipo."""
        for modo in ('(config)', '(config-if)'):
            for verbo in ('show', 'sh', 'sho'):
                with self.subTest(modo=modo, verbo=verbo):
                    salen, avisos = self.ver(['nx-a%s# %s ip arp' % (modo, verbo)] + ARP + ['nx-a%s# ' % modo])
                    self.assertEqual((salen, self.sin_marca(avisos)), ({'nx-a': ['%s ip arp' % verbo]}, []))
                    self.assertEqual(len(self.filas['arp']), 1)
        # si el equipo lo rechaza ahí, eso no dice que no lo tenga
        self.poner('captura.txt', ['sw-a(config)#show ip arp', "% Invalid input detected at '^' marker.",
                                   'sw-a(config)#'])
        self.assertEqual([(c['status'], c['user_mode']) for c in self.correr().registry['sw-a'].commands],
                         [('source_error', True)])
        salen, avisos = self.ver(['nx-a(config)# interface mgmt0', 'nx-a(config-if)# shutdown', 'nx-a(config-if)# '])
        self.assertIn('2 command(s) that change the device', avisos[0])


class TestEquipoDesconocido(_Equipos):
    OTROS = {
        'FortiGate': ['FG-A # get system status', 'Version: FortiGate-60F v7.0.12', 'FG-A (root) # show',
                      'config system'],
        'Junos': ['admin@MX-A> show version', 'Model: mx204', 'admin@MX-A> show configuration', 'system {', '}'],
        'Palo Alto': ['admin@PA-A(active)> show system info', 'hostname: PA-A', 'admin@PA-A(active)> exit'],
        'Huawei': ['<HW-A>display version', 'Huawei Versatile Routing Platform Software', '[HW-A]quit'],
        'Comware': ['[~HW-A-GigabitEthernet0/0/1]display this', 'interface GigabitEthernet0/0/1', 'return'],
    }

    def test_ni_se_mezcla_ni_se_calla(self):
        """Con salto o sin él, antes, en medio o al final: lo del equipo conocido sale igual y lo otro se dice con sus
        líneas."""
        nombres = {'FortiGate': 'FG-A', 'Junos': 'MX-A', 'Palo Alto': 'PA-A', 'Huawei': 'HW-A', 'Comware': 'HW-A'}
        antes, despues = ['sw-a#show ip arp'] + ARP, ['sw-a#show ip interface brief'] + IPB + ['sw-a#']
        for marca, otro in self.OTROS.items():
            for salto in ([], ['sw-a#ssh -l admin 10.20.1.9'], ['sw-a#telnet 10.20.1.9', 'Password:']):
                for nombre, a, b in (('en medio', antes, despues), ('al final', antes, []),
                                     ('al principio', [], despues)):
                    if salto and not a:
                        continue
                    with self.subTest(marca=marca, salto=salto, lugar=nombre):
                        cierre = ['[Connection to 10.20.1.9 closed by foreign host]'] if salto else []
                        salen, avisos = self.ver(a + salto + otro + cierre + b)
                        espera = ['show ip arp'] * bool(a) + ['show ip interface brief'] * bool(b)
                        self.assertEqual(salen, {'sw-a': espera})
                        avisos = self.sin_marca(avisos)
                        primera = len(a + salto) + 1
                        self.assertEqual(len(avisos), 1, avisos)
                        self.assertIn('lines %d-' % primera, avisos[0])
                        self.assertIn('skipped_unsupported', avisos[0])
                        self.assertIn(nombres[marca], avisos[0])
                        self.assertEqual(len(self.filas['arp']), int(bool(a)))

    def test_tras_un_salto(self):
        """Un prompt de cualquier forma, o muchas líneas sin ninguno conocido, se dicen; la clave mal puesta y el
        aviso de entrada del equipo siguiente, no."""
        vuelta = ['sw-a#show ip arp'] + ARP + ['sw-a#']
        for nombre, dentro, n in (
                ('otro prompt', ['Password:', 'root@lnx:/tmp% uname -a', 'Linux'], 1),
                ('muchas líneas', ['texto'] * 21, 1),
                ('clave mal puesta', ['Password:', '% Authentication failed'], 0), ('pocas líneas', ['texto'] * 20, 0)):
            with self.subTest(nombre):
                salen, avisos = self.ver(['sw-a#ssh 10.20.1.9'] + dentro + vuelta)
                self.assertEqual((salen, len(self.sin_marca(avisos))), ({'sw-a': ['show ip arp']}, n), avisos)
        entrada = ['sw-a#ssh 10.20.1.9', 'Password:'] + ['aviso legal'] * 30 + ['sw-b#show ip arp'] + ARP
        for cierre in (['sw-b#exit'], ['[Connection to 10.20.1.9 closed by foreign host]']):
            salen, avisos = self.ver(entrada + cierre + ['sw-a#show ip interface brief'] + IPB + ['sw-a#'])
            self.assertEqual((salen, self.sin_marca(avisos)), ({'sw-a': ['show ip interface brief'], 'sw-b': ['show ip arp']}, []))
            self.ver(entrada + cierre + ['sw-a#conf t', 'sw-a(config)#'])
            self.assertIn(('sw-a', 'conf t'), [(c['device_id'], c['command']) for c in self.filas['commands']])

    def test_un_archivo_solo_de_otra_marca(self):
        """Sigue omitido entero, con su motivo: no hace falta decir además qué líneas."""
        salen, avisos = self.ver(self.OTROS['FortiGate'])
        self.assertEqual((salen, [f['status'] for f in self.filas['files']]), ({}, ['skipped_unsupported']))
        self.assertFalse([x for x in avisos if 'lines ' in x], avisos)

    def test_se_cae_la_conexion_a_media_salida(self):
        """El aviso se queda en la salida, que no pasa por entera, y el prompt que sigue puede ser de otro equipo."""
        for aviso in ('Connection closed by foreign host.', 'Connection to 10.20.1.1 closed.',
                      'Connection to 10.20.1.1 closed by remote host.',
                      '[Connection to 10.20.1.1 closed by foreign host]'):
            with self.subTest(aviso):
                self.ver(['sw-a#show ip arp'] + ARP + [aviso, ''])
                self.assertEqual([(c['command'], c['status'], c['line_end']) for c in self.filas['commands']],
                                 [('show ip arp', 'no_end', 4)])
                self.ver(['sw-a#show ip arp'] + ARP + [aviso, 'sw-b#verify /md5 flash:x', 'Done!', 'sw-b#'])
                self.assertEqual(sorted((c['device_id'], c['command']) for c in self.filas['commands']),
                                 [('sw-a', 'show ip arp'), ('sw-b', 'verify /md5 flash:x')])

    def test_la_frase_en_un_banner_no_es_una_caida(self):
        """El texto de un banner puede decir que la conexión se cierra y traer luego una línea con forma de prompt."""
        def config(cierre):
            return ['sw-a#show running-config', 'Building configuration...', '', 'version 15.2', 'hostname sw-a', 'banner motd ^C',
                    'Connection closed after 5 minutes without activity.', 'sw-x# aviso', cierre, 'line vty 0 4', ' transport input telnet',
                    'end', '', 'sw-a#show clock', '10:00:00.000 UTC Mon Jan 5 2026', 'sw-a#']
        salen, _avisos = self.ver(config('^C'))
        self.assertEqual(salen, {'sw-a': ['show running-config', 'show clock']})
        self.assertEqual([c['status'] for c in self.filas['commands']], ['parsed', 'parsed'])
        self.assertIn('sw-a', [f['device_id'] for f in self.filas['findings'] if f['check'] == 'MG-01'])
        salen, _avisos = self.ver(config('otra línea'))   # sin su cierre no se sabe dónde acaba: vale la frase
        self.assertIn('sw-x', salen)

    def test_ninguna_clave_sale(self):
        """Lo que no se lee tampoco se copia: ni su texto ni sus claves aparecen en ninguna salida."""
        clave = 'Zq7' + 'xW2pLk9'
        self.poner('c.txt', ['sw-a#show ip arp'] + ARP + self.OTROS['FortiGate'][:3] + [
            'set password ENC ' + clave, 'texto-raro', 'sw-a#show clock', '10:00:00.000 UTC Mon Dec 14 2026', 'sw-a#'])
        self.poner('d.txt', config('sw-b') + ['texto-raro', 'username x password ' + clave])
        self.poner('e.txt', ['show running-config'] + config('sw-c') + ['show clock', 'texto-raro ' + clave,
                                                                        'show running-config'] + config('sw-d'))
        run = self.correr(escribir=True)
        self.assertEqual(run.secret_scan['result'], 'ok')
        self.assertEqual(sorted(d['device_id'] for d in run.tables['devices']), ['sw-a', 'sw-b', 'sw-c', 'sw-d'])
        salidas = '\n'.join(N._read_all_outputs(run.opts.output).values())
        for x in (clave, 'texto-raro'):
            self.assertNotIn(x, salidas)


class TestUsuarioEnElPrompt(_Equipos):
    """R0-N1: en ISE el prompt es 'equipo/usuario#'; en ASA, 'equipo/contexto#', y cada contexto es un firewall."""
    HORA = ['show clock', '10:00:00.000 UTC Mon Dec 14 2026']
    PRUEBAS = {
        'show version': ['Cisco Application Deployment Engine OS Release: 3.2'],
        'show version, segunda línea': ['ADE-OS Build Version: 3.2.0.401'],
        'show version, tercera línea': ['ADE-OS System Architecture: x86_64'],
        'show application status ise': ['', 'ISE PROCESS NAME                       STATE            PROCESS ID',
                                        'Database Listener                      running          4310'],
        'show udi': ['SPID: SNS-3615-K9', 'VPID: V01', 'Serial: ABC1234567X'],
        'show running-config': ['Generating configuration...', '!', 'hostname ise-1', '!', 'service sshd enable'],
        'show running-config, otra línea': ['hostname ise-1', '!', 'logging loglevel 6'],
    }

    def usuario(self, nombre, comando, salida):
        return [nombre + '#' + comando.split(',')[0]] + salida + [nombre + '#']

    def test_dos_usuarios_en_un_archivo(self):
        for comando, salida in self.PRUEBAS.items():
            prueba = self.usuario('ise-1/admin', comando, salida)
            hora = self.usuario('ise-1/oper', self.HORA[0], self.HORA[1:])
            for lineas in (prueba + hora, hora + prueba):
                with self.subTest(comando, primero=lineas[0]):
                    _salen, avisos = self.ver(lineas)
                    self.assertEqual([(d['device_id'], d['hostname']) for d in self.filas['devices']],
                                     [('ise-1', 'ise-1')])
                    self.assertEqual(sorted(c['command'] for c in self.filas['commands']),
                                     sorted([comando.split(',')[0], 'show clock']))
                    # una sola línea de cada salida no basta para saber qué equipo es (D-63), y lo dice, con configuración o sin ella
                    self.assertEqual((self.sin_marca(avisos), len(avisos)), ([], 1))

    def test_dos_usuarios_en_dos_archivos(self):
        version = self.PRUEBAS['show version']
        self.poner('a.txt', self.usuario('ise-1/admin', 'show version', version))
        self.poner('b.txt', self.usuario('ise-1/oper', 'show version', version) + [
            'ise-1/oper#' + self.HORA[0]] + self.HORA[1:] + ['ise-1/oper#'])
        run = self.correr()
        self.assertEqual([d['hostname'] for d in run.tables['devices']], ['ise-1'])
        self.assertEqual([f['devices'] for f in run.tables['files']], ['ise-1', 'ise-1'])

    def test_sin_prueba_no_se_toca(self):
        salen, _avisos = self.ver(self.usuario('eq-1/oper', self.HORA[0], self.HORA[1:]))
        self.assertEqual(salen, {'eq-1_oper': ['show clock']})

    def test_los_contextos_de_asa_no_cambian(self):
        """También si uno se llama 'admin', y aunque en el mismo archivo haya un ISE."""
        version = ['Cisco Adaptive Security Appliance Software Version 9.12(4)', '', 'fw-a up 3 days 2 hours']
        asa = []
        for nombre in ('fw-a/admin', 'fw-a/cliente-a', 'fw-a/pri/act/cliente-b', 'fw-a/act'):
            asa += self.usuario(nombre, 'show version', version) + self.usuario(nombre, self.HORA[0], self.HORA[1:])
        equipos = ['fw-a', 'fw-a_admin', 'fw-a_cliente-a', 'fw-a_cliente-b']
        self.assertEqual(sorted(self.ver(asa)[0]), equipos)
        nombres = sorted(d['hostname'] for d in self.filas['devices'])
        self.assertEqual(nombres, ['fw-a', 'fw-a/admin', 'fw-a/cliente-a', 'fw-a/cliente-b'])
        ise = self.usuario('ise-1/admin', 'show version', self.PRUEBAS['show version'])
        for lineas in (asa + ise, ise + asa):
            self.assertEqual(sorted(self.ver(lineas)[0]), equipos + ['ise-1'])

    def test_un_banner_sin_cerrar_termina_en_el_prompt(self):
        """Lo que sigue al prompt del equipo no cierra su banner: el mensaje de consola se quita, como en los demás."""
        for equipo in ('sw-a', 'ise-1/admin'):
            with self.subTest(equipo):
                self.ver([equipo + '#show running-config', 'service sshd enable', 'banner motd #', 'texto',
                          '%SYS-5-CONFIG_I: Configured from console by vty0', equipo + '#'])
                self.assertEqual(self.corrida.files[0].annotations_removed, 1)


if __name__ == '__main__':
    unittest.main()
