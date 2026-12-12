# -*- coding: utf-8 -*-
"""1.6.0 (D41): batería permanente de entradas dañadas (ARQUITECTURA_160 §5, criterios a-f; 31 casos de BRIEF_v160c
y los 32-33 de la corrección C2: docx con la compresión dañada).

Los casos se generan en una carpeta temporal con semilla fija, junto a un control válido (lab-sw-01, rangos de
documentación). Un solo proceso de procesar.py corre sobre todos a la vez; después se comprueba cada caso en
files.csv. P = se procesa (su equipo está en devices.csv); O = estado distinto de parsed con motivo fijo; L = lo que
sea, sin caída; C = skipped_corrupted con el motivo de docx/rtf dañados.
"""

import codecs
import csv
import io
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
import zlib
from xml.sax.saxutils import escape

from tests import test_orquestador as T
from motor.netcap.constantes import DAMAGED_DOCUMENT_MESSAGE
from motor.netcap.util import fs_path

SEMILLA = 41
CANARIO = 'CANARIO-D41-contenido'   # va dentro de los casos malos con texto: nunca debe salir en consola ni motivos
CARPETA = 'carpeta con espacios y acentos ñáé'
POSIX_SIN_ROOT = os.name == 'posix' and hasattr(os, 'geteuid') and os.geteuid() != 0
RANGOS = ('192.0.2', '198.51.100', '203.0.113')


def ip(n):
    return '%s.%d' % (RANGOS[n // 250], n % 250 + 1)


def captura(host, n, extra=''):
    """Captura IOS mínima y válida de un equipo (solo rangos de documentación)."""
    return ('{h}#show running-config\n'
            'Building configuration...\n'
            'hostname {h}\n'
            'interface Vlan10\n'
            ' description Gestion\n'
            ' ip address {ip} 255.255.255.0\n'
            '{extra}'
            'end\n'
            '{h}#show ip interface brief\n'
            'Interface              IP-Address      OK? Method Status                Protocol\n'
            'Vlan10                 {ip}       YES manual up                    up\n'
            '{h}#exit\n').format(h=host, ip=ip(n), extra=extra)


def zip_de(miembros):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for nombre, data in miembros:
            z.writestr(nombre, data)
    return buf.getvalue()


def docx_xml(texto):
    """word/document.xml válido: un párrafo por línea del texto."""
    parrafos = ''.join('<w:p><w:r><w:t>%s</w:t></w:r></w:p>' % escape(x) for x in texto.split('\n'))
    return ('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body>%s</w:body></w:document>' % parrafos)


def docx_partes(xml):
    """(docx, posición del método en el encabezado local y en el directorio central, inicio y tamaño de los datos
    comprimidos) con word/document.xml en deflate como última entrada."""
    data = bytearray(zip_de([('[Content_Types].xml', '<Types/>'), ('word/document.xml', xml)]))
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as z:
        zi = z.getinfo('word/document.xml')
    local = zi.header_offset
    nlen, xlen = struct.unpack('<HH', data[local + 26:local + 30])
    central = data.rfind(b'PK\x01\x02')   # la última entrada del directorio central es la de document.xml
    assert data[central + 46:central + 46 + nlen] == b'word/document.xml'
    return data, local + 8, central + 10, local + 30 + nlen + xlen, zi.compress_size


def docx_deflate_danado(xml):
    """16 bytes cambiados a mitad de los datos comprimidos de document.xml; encabezados del zip intactos. Desde la
    mitad se toma el primer tramo que rompe el deflate, para no depender del compresor de zlib instalado."""
    data, _ml, _mc, inicio, tam = docx_partes(xml)
    comprimido = bytes(data[inicio:inicio + tam])
    for desde in range(tam // 2, tam - 16):
        roto = comprimido[:desde] + b'\xff' * 16 + comprimido[desde + 16:]
        try:
            zlib.decompressobj(-15).decompress(roto)
        except zlib.error:
            data[inicio:inicio + tam] = roto
            return bytes(data)
    raise AssertionError('no se pudo dañar el deflate de la muestra')


def docx_metodo_desconocido(xml):
    """document.xml declara el método de compresión 99 (encabezado local y directorio central)."""
    data, ml, mc, _ini, _tam = docx_partes(xml)
    for pos in (ml, mc):
        data[pos:pos + 2] = struct.pack('<H', 99)
    return bytes(data)


def generar(entrada):
    """Escribe los casos en entrada. Devuelve {caso: (exigencia, [archivos en files.csv], [equipos])}."""
    rng = random.Random(SEMILLA)
    casos = {}

    def poner(rel, data):
        p = os.path.join(entrada, *rel.split('/'))
        os.makedirs(fs_path(os.path.dirname(p)), exist_ok=True)
        with open(fs_path(p), 'wb') as fh:
            fh.write(data.encode('utf-8') if isinstance(data, str) else data)
        return rel

    def azar(n):
        return bytes(rng.getrandbits(8) for _ in range(n))

    def caso(num, exige, data, nombre, equipos=()):
        casos[num] = (exige, [poner(nombre, data)], list(equipos))

    control = captura('lab-sw-01', 1)
    casos[0] = ('P', [poner('00_control_lab-sw-01.txt', control)], ['lab-sw-01'])
    caso(1, 'O', b'', 'c01_vacio.txt')
    caso(2, 'O', b' \t \n   \n' * 50, 'c02_espacios.txt')
    caso(3, 'O', codecs.BOM_UTF8, 'c03_solo_bom.txt')
    caso(4, 'O', azar(200 * 1024), 'c04_aleatorio.txt')
    caso(5, 'O', b'\x00' * (100 * 1024), 'c05_nul.txt')
    caso(6, 'P', codecs.BOM_UTF16_LE + captura('lab-sw-06', 6).encode('utf-16-le'), 'c06_utf16_bom.txt',
         ['lab-sw-06'])
    caso(7, 'P', captura('lab-sw-07', 7).encode('utf-16-le'), 'c07_utf16le_sin_bom.txt', ['lab-sw-07'])
    caso(8, 'P', captura('lab-sw-08', 8, ' description Enlace Peñón\n').encode('latin-1'), 'c08_latin1.txt',
         ['lab-sw-08'])
    lineas = captura('lab-sw-09', 9).split('\n')
    mezcla = ''.join(x + ('\r\n' if i % 2 else '\n') for i, x in enumerate(lineas[:-1]))
    caso(9, 'P', mezcla, 'c09_crlf_lf.txt', ['lab-sw-09'])
    caso(10, 'L', b'lab-sw-10#show logging\n' + b'relleno ' * (30 * 1024 * 1024 // 8) + b'\n', 'c10_linea_30mb.txt')
    caso(11, 'P', captura('lab-sw-11', 11) + 'lab-sw-11#show logging\n' +
         ''.join('linea %06d\n' % i for i in range(200000)), 'c11_200k_lineas.txt', ['lab-sw-11'])
    caso(12, 'O', b'%PDF-1.4\n' + b'\x00' * (64 * 1024), 'c12_pdf_truncado.pdf')
    caso(13, 'O', captura('lab-sw-13', 13, ' description %s\n' % CANARIO), 'c13_texto.pdf')
    caso(14, 'O', b'', 'c14_pdf_vacio.pdf')
    caso(15, 'C', b'PK\x03\x04' + azar(4096), 'c15_docx_basura.docx')
    caso(16, 'C', zip_de([('[Content_Types].xml', '<Types/>'), ('word/styles.xml', '<w:styles/>')]),
         'c16_docx_sin_document.docx')
    caso(17, 'C', zip_de([('[Content_Types].xml', '<Types/>'),
                          ('word/document.xml', '<w:document %s & <<' % CANARIO)]), 'c17_docx_xml_invalido.docx')
    caso(18, 'C', b'{\\rtf1\\ansi ' + b'\\' * 10000, 'c18_rtf_barras.rtf')   # 10 000 '\' y el grupo sin cerrar
    caso(19, 'C', b'{\\rtf1\\ansi ' + b'{' * 50000 + CANARIO.encode() + b'}' * 50001, 'c19_rtf_anidado.rtf')
    caso(20, 'O', 'a,b,"c\n1,2\n"x"y",,,%s\n;;;\n,,,,,,,,\n"sin cerrar,\n' % CANARIO, 'c20_malformado.csv')
    caso(21, 'O', zip_de([('captura_lab-sw-21.txt', captura('lab-sw-21', 21))]), 'c21_capturas.zip')
    caso(22, 'O', azar(64 * 1024), 'c22_binario')
    caso(23, 'P', captura('lab-sw-23', 23), 'equipo (ñ) & 100% !.txt', ['lab-sw-23'])
    largo = 'c24_' + 'n' * (200 - len('c24_') - len('.txt')) + '.txt'
    caso(24, 'P', captura('lab-sw-24', 24), largo, ['lab-sw-24'])
    caso(25, 'P', captura('lab-sw-25', 25), '/'.join([CARPETA] * 12) + '/c25_profunda.txt', ['lab-sw-25'])
    caso(26, 'D', control, 'c26_copia_control.txt')
    os.makedirs(fs_path(os.path.join(entrada, 'c27_subcarpeta_vacia')))
    casos[27] = ('X', [], [])
    lote = ['lab-ap-%03d' % i for i in range(1, 301)]
    casos[28] = ('P', [poner('c28_lote/ap_%03d.txt' % i, captura(h, 30 + i)) for i, h in enumerate(lote, 1)], lote)
    if POSIX_SIN_ROOT:
        caso(29, 'O', captura('lab-sw-29', 29), 'c29_sin_permiso.txt')
        os.chmod(os.path.join(entrada, 'c29_sin_permiso.txt'), 0)
        os.symlink(os.path.join(entrada, 'no_existe.txt'), os.path.join(entrada, 'c30_enlace_roto.txt'))
        casos[30] = ('O?', ['c30_enlace_roto.txt'], [])
        os.symlink('c31_ciclo_b.txt', os.path.join(entrada, 'c31_ciclo_a.txt'))
        os.symlink('c31_ciclo_a.txt', os.path.join(entrada, 'c31_ciclo_b.txt'))
        os.symlink('.', os.path.join(entrada, 'c31_bucle_dir'))
        casos[31] = ('O?', ['c31_ciclo_a.txt', 'c31_ciclo_b.txt'], [])
    xml32 = docx_xml(captura('lab-sw-32', 32, ' description %s\n' % CANARIO))
    caso(32, 'C', docx_deflate_danado(xml32), 'c32_docx_deflate_danado.docx')
    caso(33, 'C', docx_metodo_desconocido(docx_xml(captura('lab-sw-33', 33))), 'c33_docx_metodo_99.docx')
    return casos


def leer_csv(path):
    with open(fs_path(path), encoding='utf-8-sig', newline='') as fh:
        return list(csv.DictReader(fh))


class TestRobustez(unittest.TestCase):
    """Una corrida de procesar.py con los 33 casos y el control (criterios a-e); el (f) revisa LEEME.txt."""

    @classmethod
    def setUpClass(cls):
        cls.raiz = tempfile.mkdtemp(prefix='cp_rob_')
        shutil.copy(os.path.join(T.RAIZ, 'procesar.py'), cls.raiz)
        shutil.copytree(os.path.join(T.RAIZ, 'motor'), os.path.join(cls.raiz, 'motor'),
                        ignore=shutil.ignore_patterns('__pycache__'))
        os.makedirs(os.path.join(cls.raiz, 'config'))
        entrada = os.path.join(cls.raiz, 'entrada')
        os.makedirs(entrada)
        cls.casos = generar(entrada)
        env = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONDONTWRITEBYTECODE='1')
        t0 = time.time()
        p = subprocess.run([sys.executable, 'procesar.py'], cwd=cls.raiz, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1800)
        cls.segundos = time.time() - t0
        cls.codigo = p.returncode
        cls.consola = (p.stdout + p.stderr).decode('utf-8', 'replace')
        base = os.path.join(cls.raiz, 'salida')
        corridas = sorted(n for n in os.listdir(base) if n != 'ultimo_error.txt') if os.path.isdir(base) else []
        cls.salida = os.path.join(base, corridas[0]) if len(corridas) == 1 else None
        cls.files = cls.devices = None
        if cls.salida:
            tablas = os.path.join(cls.salida, 'export', 'tables')
            cls.files = dict((r['file'], r) for r in leer_csv(os.path.join(tablas, 'files.csv')))
            cls.devices = set(r['hostname'] for r in leer_csv(os.path.join(tablas, 'devices.csv')))
        if os.environ.get('ROBUSTEZ_INFORME'):   # tabla caso -> estado para el informe del micro cambio
            sys.stderr.write('\nbatería D41: %.1f s, código %s\n' % (cls.segundos, cls.codigo))
            for num in sorted(cls.casos):
                filas = [(cls.files or {}).get(f, {}) for f in cls.casos[num][1]]
                estados = sorted(set(r.get('status', '(sin fila)') for r in filas)) or ['(sin fila)']
                motivo = filas[0].get('message', '')[:70] if len(filas) == 1 else '%d archivo(s)' % len(filas)
                sys.stderr.write('%2d %-3s %-22s %s\n' % (num, cls.casos[num][0], ','.join(estados), motivo))

    @classmethod
    def tearDownClass(cls):
        p = os.path.join(cls.raiz, 'entrada', 'c29_sin_permiso.txt')
        if os.path.isfile(p):
            os.chmod(p, 0o600)
        shutil.rmtree(fs_path(cls.raiz), ignore_errors=True)

    def fila(self, f):
        self.assertIn(f, self.files, 'sin fila en files.csv')
        return self.files[f]

    def test_a_codigo_2_paquete_control_sin_traza(self):
        self.assertEqual(self.codigo, 2, self.consola[-2000:])
        self.assertIsNotNone(self.salida)
        self.assertTrue(os.path.isfile(os.path.join(self.salida, 'export.zip')))
        self.assertEqual(self.fila('00_control_lab-sw-01.txt')['status'], 'parsed')
        self.assertIn('lab-sw-01', self.devices)
        for texto in ('Traceback', 'Internal ERROR', CANARIO):
            self.assertNotIn(texto, self.consola)

    def test_b_cada_caso_malo_motivo_fijo(self):
        for num, (exige, archivos, _eq) in sorted(self.casos.items()):
            for f in archivos:
                with self.subTest(caso=num, archivo=f):
                    if exige == 'O?' and f not in self.files:
                        continue   # enlace ignorado al recorrer la entrada: vale
                    r = self.fila(f)
                    self.assertNotIn(CANARIO, r['message'])
                    if exige in ('O', 'O?', 'C', 'D'):
                        self.assertNotEqual(r['status'], 'parsed')
                        self.assertTrue(r['message'].strip())
        self.assertEqual(self.fila('c26_copia_control.txt')['status'], 'skipped_duplicate')

    def test_c_codificaciones_y_casos_validos(self):
        for num, (exige, archivos, equipos) in sorted(self.casos.items()):
            if exige != 'P' or num == 28:
                continue
            with self.subTest(caso=num):
                self.assertEqual(self.fila(archivos[0])['status'], 'parsed')
                self.assertTrue(set(equipos) <= self.devices, equipos)

    def test_d_docx_y_rtf_danados(self):
        for num in (15, 16, 17, 18, 19, 32, 33):
            with self.subTest(caso=num):
                r = self.fila(self.casos[num][1][0])
                self.assertEqual((r['status'], r['message']), ('skipped_corrupted', DAMAGED_DOCUMENT_MESSAGE))

    def test_d2_docx_32_33_llegan_como_zlib_y_metodo(self):
        """Las muestras 32 y 33 ejercen zlib.error y NotImplementedError en zipfile (no BadZipFile)."""
        for num, exc in ((32, zlib.error), (33, NotImplementedError)):
            with self.subTest(caso=num):
                with zipfile.ZipFile(fs_path(os.path.join(self.raiz, 'entrada', self.casos[num][1][0]))) as z:
                    self.assertRaises(exc, z.read, 'word/document.xml')

    def test_e_300_capturas_300_equipos(self):
        _exige, archivos, equipos = self.casos[28]
        self.assertEqual(len(set(equipos) & self.devices), 300)
        self.assertEqual(set(self.files[f]['status'] for f in archivos), {'parsed'})

    def test_subcarpeta_vacia_no_cuenta(self):
        self.assertFalse([f for f in self.files if f.startswith('c27_')])
        esperados = sum(len(a) for e, a, _q in self.casos.values() if e != 'O?')
        self.assertEqual(len([f for f in self.files if not f.startswith(('c30_', 'c31_'))]), esperados)

    def test_f_leeme_recoge_el_motivo(self):
        with open(os.path.join(T.RAIZ, 'LEEME.txt'), encoding='utf-8') as fh:
            leeme = ' '.join(fh.read().split())
        self.assertIn('The document is damaged or is not a valid Word/RTF file', leeme)   # EN-H
        self.assertIn('skipped_corrupted', leeme.split('The document is damaged')[0][-400:])


if __name__ == '__main__':
    unittest.main()
