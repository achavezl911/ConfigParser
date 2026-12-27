# -*- coding: utf-8 -*-
"""Pruebas del motor ACP 1.2.0 (motor/fmc_acp.py) y del manejador (motor/manejador_acp.py).

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
Usa los PDF sintéticos de tests/acp/fixture/ (generados con htmldoc por generar_fixture.py).
"""

import io
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(os.path.dirname(HERE))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import fmc_acp  # noqa: E402
from motor import netcap_parser as N  # noqa: E402
from motor.manejador_acp import HERRAMIENTA, NO_ES_ACP, ManejadorACP, es_acp  # noqa: E402

FIX = os.path.join(HERE, 'fixture')
ACP = os.path.join(FIX, 'acp_sintetico.pdf')
NAT = os.path.join(FIX, 'nat_sintetico.pdf')
ESPERADO_V110 = os.path.join(FIX, 'esperado_v110.xlsx')   # save() de la 1.1.0 con rep.source relativo


def _leer(pdf=ACP):
    rep = fmc_acp.parse_report(pdf)
    fmc_acp.analyze(rep)
    rep.source = os.path.basename(pdf)
    return rep


def _miembros(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return dict((n, z.read(n)) for n in z.namelist())


def _sin_fecha_ni_version(b):
    b = re.sub(rb'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}Z?', b'FECHA', b)
    return b.replace(b'v1.1.0', b'vX').replace(b'v1.2.1', b'vX').replace(b'excel 1.1.0', b'excel X') \
        .replace(b'excel 1.2.1', b'excel X')


def _sin_textos(b):
    """XML sin el contenido de los nodos de texto ni los nombres de hoja (1.6.1, EN-F2), y sin el título ni el autor
    de docProps/core.xml (EN-Q2)."""
    b = re.sub(rb'(<dc:(title|creator)>)[^<]*(</dc:\2>)', rb'\1\3', b)
    b = re.sub(rb'(<(?:t|vt:lpstr)(?: [^>]*)?>)[^<]*(</(?:t|vt:lpstr)>)', rb'\1\2', b)
    if b.find(b'<sst ') >= 0:   # tabla de cadenas: solo textos (dos textos pueden coincidir al traducirse)
        return b''
    b = re.sub(rb'(<c [^>]*t="s"[^>]*><v>)\d+(</v>)', rb'\1\2', b)   # índice en la tabla de cadenas
    b = re.sub(rb"(>)'[^']*'(!)", rb'\1\2', b)   # 'Hoja'!$A$1 de los nombres definidos
    return re.sub(rb'(<sheet name=")[^"]*(")', rb'\1\2', b)


def _cadenas(data):
    sst = _miembros(data)['xl/sharedStrings.xml'].decode('utf-8')
    return re.findall(r'<t xml:space="preserve">(.*?)</t>', sst, re.S)


class TestFixture(unittest.TestCase):
    def test_fixture_acp_correcto(self):
        rep = _leer()
        self.assertEqual(fmc_acp.status_of(rep)[0], 'OK', [(i.level, i.detail) for i in rep.issues])
        self.assertEqual(rep.cover[0], 'Access Control Policy Report')
        self.assertEqual([r.name for r in rep.rules], ['Permitir-Web', 'Servidores-DMZ', 'Bloquear-Externos',
                                                       'Gestion-SSH'])
        self.assertEqual(len(rep.objects), 10)
        self.assertEqual(len(rep.variables), 2)
        self.assertIn('htmldoc', rep.producer)

    def test_fixture_solo_ips_de_documentacion_o_privadas(self):
        import ipaddress
        doc = [ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24')]
        texto = '\n'.join(_cadenas(fmc_acp.build_workbook_bytes(_leer())[0]))
        ips = set(re.findall(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', texto))
        self.assertTrue(ips)
        for ip in ips:
            a = ipaddress.ip_address(ip)
            self.assertTrue(a.is_private or any(a in n for n in doc), ip)

    def test_nat_se_rechaza(self):
        with self.assertRaises(fmc_acp.NoEsACP) as cm:   # subclase de PdfError (1.2.0)
            fmc_acp.parse_report(NAT)
        self.assertIsInstance(cm.exception, fmc_acp.PdfError)
        self.assertIn('NAT Policy Report', str(cm.exception))


class TestMotor120(unittest.TestCase):
    def test_version(self):
        self.assertEqual(fmc_acp.__version__, '1.2.1')

    def test_to_bytes_igual_a_save_de_v110(self):
        """Sin transformar, el libro de la 1.2.0 tiene la misma estructura que el de la 1.1.0: mismos miembros, filas,
        celdas, estilos y anchos. 1.6.1 (EN-F2): los textos (nombres de hoja, encabezados, validación) pasaron a
        inglés, así que se comparan sin los nodos de texto ni los nombres de hoja."""
        with open(ESPERADO_V110, 'rb') as fh:
            viejo = _miembros(fh.read())
        data, book = fmc_acp.build_workbook_bytes(_leer())
        nuevo = _miembros(data)
        self.assertEqual(sorted(viejo), sorted(nuevo))
        for n in viejo:
            self.assertEqual(_sin_textos(_sin_fecha_ni_version(viejo[n])), _sin_textos(_sin_fecha_ni_version(nuevo[n])),
                             n)

    def test_save_usa_to_bytes_y_escribe_atomico(self):
        tmp = tempfile.mkdtemp()
        try:
            out = os.path.join(tmp, 'x.xlsx')
            book = fmc_acp.build_workbook(_leer(), out)
            self.assertEqual(os.listdir(tmp), ['x.xlsx'])   # sin .tmp
            with open(out, 'rb') as fh:
                guardado = _miembros(fh.read())
            self.assertEqual(sorted(guardado), sorted(_miembros(book.to_bytes())))
        finally:
            shutil.rmtree(tmp)

    def test_build_workbook_sin_ruta_no_toca_disco(self):
        tmp = tempfile.mkdtemp()
        cwd = os.getcwd()
        try:
            os.chdir(tmp)
            fmc_acp.build_workbook(_leer())
            self.assertEqual(os.listdir(tmp), [])
        finally:
            os.chdir(cwd)
            shutil.rmtree(tmp)

    def test_transformar_se_aplica_a_toda_cadena(self):
        vistos = []

        def t(s):
            vistos.append(s)
            return s.upper()
        data, _ = fmc_acp.build_workbook_bytes(_leer(), t)
        cadenas = _cadenas(data)
        self.assertTrue(vistos)
        self.assertIn('PERMITIR-WEB', cadenas)
        self.assertNotIn('Permitir-Web', cadenas)

    def test_transformar_antes_del_truncado(self):
        book = fmc_acp.XlsxBook(lambda s: s * 2)
        book._sid('x' * (fmc_acp.MAX_CELL // 2 + 10))
        self.assertEqual(book.truncated, 1)

    def test_rangos_y_cidr_seudonimizados_legibles(self):
        p = N.Pseudonymizer(b'k' * 32)
        cadenas = _cadenas(fmc_acp.build_workbook_bytes(_leer(), p.apply)[0])
        texto = '\n'.join(cadenas)
        self.assertNotRegex(texto, r'\b(?:10|192|198|203)\.\d+\.\d+\.\d+\b')
        rango = p.apply('192.0.2.10-192.0.2.20')
        self.assertRegex(rango, r'^N[0-9a-f]{6}\.10-N[0-9a-f]{6}\.20$')
        self.assertIn(rango, cadenas)
        cidr = p.apply('10.10.10.0/24')
        self.assertRegex(cidr, r'^N[0-9a-f]{6}\.0/24$')
        self.assertIn(cidr, texto)


class TestManejador(unittest.TestCase):
    def test_procesar_y_escribir(self):
        h = ManejadorACP()
        res = h.procesar(ACP, 'acp_sintetico.pdf')
        self.assertEqual((res['status'], res['kind'], res['advertencias']), ('parsed', 'acp', []))
        self.assertIn('validation OK', res['message'])
        salidas = h.escribir(res['carga'], lambda s: s)
        self.assertEqual([n for n, _ in salidas], ['acp_sintetico.xlsx'])
        cadenas = _cadenas(salidas[0][1])
        self.assertFalse([c for c in cadenas if os.sep in c and RAIZ in c])   # sin rutas absolutas
        self.assertIn(('Validation', 'OK'), h.describir(res['carga']))
        self.assertEqual(h.linea_consola([res['carga']]), 'ACP reports: 1 (OK 1, WARNING 0, ERROR 0)')

    def test_nombres_repetidos_sufijo_determinista(self):
        h = ManejadorACP()
        res = h.procesar(ACP, 'a/acp.pdf')
        n1 = h.escribir(res['carga'], None)[0][0]
        n2 = h.escribir(dict(res['carga'], nombre='a_acp.pdf'), None)[0][0]
        n3 = h.escribir(dict(res['carga'], nombre='A/acp.pdf'), None)[0][0]
        self.assertEqual((n1, n2, n3), ('a_acp.xlsx', 'a_acp_2.xlsx', 'A_acp_3.xlsx'))

    def test_nombre_de_salida_seudonimizado(self):
        h = ManejadorACP()
        res = h.procesar(ACP, 'fw_10.1.2.3.pdf')
        p = N.Pseudonymizer(b'k' * 32)
        nombre = h.escribir(res['carga'], p.apply)[0][0]
        self.assertNotIn('10.1.2.3', nombre)
        self.assertEqual(nombre, 'fw_%s.xlsx' % p.apply('10.1.2.3'))

    def test_nat_skipped_unsupported_mensaje_fijo(self):
        res = ManejadorACP().procesar(NAT, 'nat.pdf')
        self.assertEqual(res['status'], 'skipped_unsupported')
        self.assertEqual(res['message'], NO_ES_ACP)
        self.assertNotIn('NAT', res['message'])
        self.assertNotIn('carga', res)

    def test_portada_distinta_se_rechaza(self):
        h = ManejadorACP()
        rep = _leer()
        for portada, ok in ((['Access Control Policy Report'], True), (['  access   CONTROL policy report '], True),
                            (['Logo', 'Fecha', 'Access Control Policy Report'], True),
                            (['a', 'b', 'c', 'Access Control Policy Report'], False),
                            (['Access Control Policy Report (copia)'], False), ([], False)):
            rep.cover = portada
            self.assertEqual(es_acp(rep), ok, portada)
        orig = fmc_acp.parse_report
        fmc_acp.parse_report = lambda ruta: rep
        try:
            rep.cover = ['Contrato de servicios']
            res = h.procesar(ACP, 'x.pdf')
        finally:
            fmc_acp.parse_report = orig
        self.assertEqual((res['status'], res['message']), ('skipped_unsupported', NO_ES_ACP))

    def test_herramienta_en_el_libro(self):
        h = ManejadorACP()
        data = h.escribir(h.procesar(ACP, 'acp.pdf')['carga'], None)[0][1]
        self.assertIn(HERRAMIENTA, _cadenas(data))
        self.assertEqual(HERRAMIENTA, 'ConfigParser 1.8.0 (ACP engine 1.2.1)')
        app = _miembros(data)['docProps/app.xml'].decode('utf-8')
        self.assertIn('<Application>%s</Application>' % HERRAMIENTA, app)
        self.assertNotIn('fmc_acp_pdf_a_excel', ' '.join(_cadenas(data)) + app)

    def test_pdf_danado_no_propaga(self):
        tmp = tempfile.mkdtemp()
        try:
            with open(ACP, 'rb') as fh:
                data = fh.read()
            casos = {'vacio.pdf': b'', 'basura.pdf': b'%PDF-1.4\nCANARY-contenido\n',
                     'truncado.pdf': data[:len(data) // 3]}
            for nombre, contenido in casos.items():
                p = os.path.join(tmp, nombre)
                with open(p, 'wb') as fh:
                    fh.write(contenido)
                res = ManejadorACP().procesar(p, nombre)
                self.assertIn(res['status'], ('parsed', 'skipped_corrupted', 'error', 'skipped_unsupported'), nombre)
                self.assertNotIn('CANARY', res.get('message', ''))
                if res['status'] == 'parsed':   # leído a medias: debe quedar marcado
                    self.assertEqual(res['carga']['estado'], 'ERROR', nombre)
                    self.assertTrue(res['advertencias'])
        finally:
            shutil.rmtree(tmp)

    def test_excepcion_del_motor_no_propaga(self):
        orig = fmc_acp.analyze

        def falla(rep):
            raise ValueError('CANARY-texto-del-pdf')
        fmc_acp.analyze = falla
        try:
            res = ManejadorACP().procesar(ACP, 'x.pdf')
        finally:
            fmc_acp.analyze = orig
        self.assertEqual(res['status'], 'error')
        self.assertIn('ValueError', res['message'])
        self.assertNotIn('CANARY', res['message'])


if __name__ == '__main__':
    unittest.main()
