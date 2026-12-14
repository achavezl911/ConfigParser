# -*- coding: utf-8 -*-
"""Parte completa del diagnóstico y gancho por comando (1.6.1, 161-D2; DISENO_DIAGNOSTICO_161.md §2, D78, D80, D81).

- EG1 completo: marcas sembradas en nombres de archivo y de equipo, una IP, una contraseña, valores de opciones.ini,
  un archivo duplicado, dos configuraciones del mismo equipo, un sobrante con nombre marcado, la ruta del kit,
  equipos_esperados.txt, una línea no válida en age_destinatarios.txt y una traza vieja editada a mano: ninguna sale
  en la consola, en diagnostico.txt ni en el zip (descifrado, en la prueba del cifrado).
- EG5: configuración no válida: el código de motivo, sin contenido. EG13: la autoprueba no toca ultimo_error.txt.
- Resguardo del borrado de la autoprueba; cifrado del paquete (D80); presupuesto (EG12); validador de trazas con
  huecos tipados. El gancho por comando está en tests/test_traza.py y los códigos literales del diagnóstico en
  tests/test_motivos.py.

Ejecutar desde la raíz del repositorio:  python -m unittest tests.test_diagnostico_completo
"""

import contextlib
import datetime
import glob
import io
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

from tests.test_diagnostico import RAIZ, _ConKit, _correr, _escribir, _leer
import diagnostico as DG  # noqa: E402  (tests.test_diagnostico ya agregó la raíz a sys.path)
import diagnostico_plantillas as DP  # noqa: E402
from motor import cifrado  # noqa: E402
from motor import diagnostico_completo as DC  # noqa: E402
from motor import motivos  # noqa: E402
from motor import previa as P  # noqa: E402
from motor import traza as TR  # noqa: E402
from tests.test_cifrado import descifrar, generar  # noqa: E402

MARCA = 'Zq9Fuga'
EQUIPO = 'zq9fuga-sw-norte'
IP = '198.51.100.93'
CLAVE = 'Zq9Clave77'
ORG = 'Zq9Organizacion'


def captura(host, ip=None, extra=''):
    texto = P.CAPTURA.replace('lab-sw-01', host)
    if ip:
        texto = texto.replace('192.0.2.10', ip)
    return texto.replace('hostname %s\n!\n' % host, 'hostname %s\n!\n%s' % (host, extra))


def _carpeta(raiz):
    """La única carpeta salida/diagnostico_*."""
    carpetas = glob.glob(os.path.join(glob.escape(os.path.join(raiz, 'salida')), 'diagnostico_*'))
    assert len(carpetas) == 1, carpetas
    return carpetas[0]


class _Base(_ConKit):

    def paquete_age(self, secreto):
        """(diagnostico.txt, {miembro: texto} del zip descifrado) del paquete cifrado; no hay zip en claro."""
        carpeta = _carpeta(self.raiz)
        self.assertEqual(sorted(os.listdir(carpeta)), ['diagnostico.txt', 'diagnostico.zip.age', 'local_only'])
        txt = _leer('diagnostico.txt', carpeta).decode('utf-8')
        claro = descifrar(_leer('diagnostico.zip.age', carpeta), secreto)
        with zipfile.ZipFile(io.BytesIO(claro)) as zf:
            miembros = {n: zf.read(n).decode('utf-8') for n in zf.namelist()}
        self.assertEqual(miembros['diagnostico.txt'], txt)
        return txt, miembros

    def sin_marcas(self, textos, extra=()):
        for texto in textos:
            for marca in (MARCA, EQUIPO, IP, CLAVE, ORG, self.tmp) + tuple(extra):
                self.assertNotIn(marca.lower(), texto.lower())

    def assert_final(self, txt, omitidas=0, claro=True):
        lineas = txt.split('\r\n')
        self.assertEqual(lineas[-2], 'Omitted lines: %d' % omitidas)
        self.assertEqual(lineas.count('line omitted'), 0)
        self.assertEqual('Diagnostic file: unencrypted; review it before sending it' in lineas, claro)
        for ln in lineas[:-1]:
            self.assertIsNotNone(DP.plantilla_de(ln), ln)

    def procesar(self):
        codigo, salida = _correr([sys.executable, '-I', '-B', self.ruta('procesar.py')], self.tmp)
        self.assertIn(codigo, (0, 2), salida)
        return salida


# --- EG1 completo ----------------------------------------------------------------------------------------------------

TRAZA_EDITADA = [   # una traza vieja editada a mano: buenas, y las que llevan marcas (no casan)
    'ConfigParser 1.6.1 (Netcap 1.9.0, ACP 1.2.0) · Python 3.13.5 (external) · Linux · CPU 4',
    '00:00.1 input: 1 files (txt 1), 1.0 KB',
    '00:00.2 start file 1 (txt, 1.0 KB, deadbeef)',
    '00:00.3 exception ValueError [ref segmentacion:656@1.6.1, fingerprint ABCDEF]',
    '        motor/netcap/segmentacion.py:_close_block:656',
    '        <python>/zipfile:main:10',
    '00:00.4 end file 1: error, 0 devices, 0.1 s',
    '00:00.9 end: code 2 (package generated; 1 files skipped or with errors)',
]
EDITADAS = [
    '00:00.3 exception %s [ref segmentacion:656@1.6.1, fingerprint ABCDEF]' % MARCA,             # tipo inventado
    '00:00.3 exception ValueError [ref %s:656@1.6.1, fingerprint ABCDEF]' % MARCA,               # módulo inventado
    '        motor/%s.py:_close_block:656' % MARCA,                                         # ruta ajena
    '        motor/netcap/segmentacion.py:%s:656' % MARCA,                                  # función inventada
    '        <python>/%s:main:1' % MARCA,                                                   # módulo inventado
    '        <other>:%s:1' % EQUIPO.replace('-', '_'),                                       # función con <other>
    '00:00.5 error PRE-77',                                                                 # código fuera del catálogo
    '00:00.1 input: 1 files (%s 1), 1.0 KB' % MARCA,
    '00:00.2 start file 1 (txt, 1.0 KB, deadbeef) %s %s' % (EQUIPO, IP),
    'hostname %s' % EQUIPO,
]


class TestEG1_Fuga(_Base):

    CARPETA = '%s_ruta (ñ)' % MARCA

    def test_ninguna_marca_sale(self):
        r = self.ruta
        secreto = 'enable secret 0 %s\nusername admin password 0 %s\n' % (CLAVE, CLAVE)
        _escribir(r('entrada/%s_norte.txt' % MARCA), captura(EQUIPO, IP, secreto))
        _escribir(r('entrada/%s_copia.txt' % MARCA), captura(EQUIPO, IP, secreto))          # duplicado
        _escribir(r('entrada/%s_otra.log' % MARCA), captura(EQUIPO, IP, '! otra\n'))         # mismo equipo
        _escribir(r('config/opciones.ini'), '[general]\norganization = %s\nproject = %s %s\n' % (ORG, MARCA, IP))
        _escribir(r('config/equipos_esperados.txt'), '%s\n%s-dos\n' % (EQUIPO, EQUIPO))
        self.procesar()   # una corrida real: su traza y ultimo_error.txt («sin error»)
        _, publica, _ = generar()
        _escribir(r('config/age_destinatarios.txt'), '# %s\n%s\nage1%s%s\n' % (MARCA, publica, MARCA.lower(), IP))
        _escribir(r('config/%s_notas.txt' % MARCA), MARCA)
        _escribir(r('motor/%s_sobrante.py' % MARCA), '# %s\n' % MARCA)
        _escribir(r('salida/20261201_090000/local_only/diagnostico.txt'),
                  '\n'.join(TRAZA_EDITADA[:4] + EDITADAS + TRAZA_EDITADA[4:]) + '\n')
        _escribir(r('salida/comprobacion_20261201_080000/local_only/diagnostico.txt'), MARCA)   # no es corrida
        _escribir(r('salida/diagnostico_20261201_070000/diagnostico.txt'), MARCA)
        codigo, salida = self.diag({'USERNAME': MARCA, 'COMPUTERNAME': MARCA, 'USER': MARCA})
        self.assertEqual(codigo, 0, salida)
        shutil.rmtree(r('salida/diagnostico_20261201_070000'))   # sembrada: no es corrida ni se lee
        txt, miembros, corr = self.paquete()
        self.sin_marcas([salida, txt] + list(miembros) + list(miembros.values()))
        with open(os.path.join(_carpeta(self.raiz), 'diagnostico.zip'), 'rb') as fh:
            self.assertNotIn(MARCA.encode(), fh.read())
        self.assert_final(txt, omitidas=len(EDITADAS))
        corrida = sorted(d for d in os.listdir(r('salida')) if re.match(r'2026[0-9]{4}_[0-9]{6}\Z', d)
                         and d != '20261201_090000')[0]
        self.assertEqual(sorted(miembros), ['corridas/20261201_090000/diagnostico.txt',
                                            'corridas/%s/diagnostico.txt' % corrida, 'diagnostico.txt',
                                            'salida/ultimo_error.txt'])
        vieja = miembros['corridas/20261201_090000/diagnostico.txt'].split('\r\n')
        self.assertEqual(vieja, TRAZA_EDITADA[:4] + ['line omitted'] * len(EDITADAS) + TRAZA_EDITADA[4:] + [''])
        self.assertIn('Runs: 20261201_090000 · lines: %d · omitted: %d · final code 2\r\n'
                      % (len(TRAZA_EDITADA) + len(EDITADAS), len(EDITADAS)), txt)
        self.assertRegex(txt, r'Runs: %s · lines: [0-9]+ · omitted: 0 · final code 2\r\n' % corrida)
        self.assertIn('Runs: salida/ultimo_error.txt · lines: 1 · omitted: 0\r\n', txt)
        self.assertIn('Configuration: opciones.ini · valid\r\n', txt)
        self.assertIn('Configuration: equipos_esperados.txt · valid\r\n', txt)
        self.assertIn('Configuration: age_destinatarios.txt · not valid [PRE-05]\r\n'
                      'Configuration: age_destinatarios.txt · public keys: 2\r\n'
                      'Configuration: public key 1 · ends in %s\r\n'
                      'Configuration: public key 2 · not valid [PRE-05]\r\n' % publica[-8:], txt)
        self.assertIn('Configuration: other files in config/: %d\r\n'
                      % (len(os.listdir(r('config'))) - 3), txt)
        self.assertIn('Check run: comprobar · code 1 [PRE-05]\r\n', txt)
        self.assertIn('Integrity: extra files py 1\r\n', txt)
        self.assertIn('%s_norte.txt' % MARCA, corr)   # los nombres, solo en local_only/correspondencia.txt


# --- EG5 y EG13 ------------------------------------------------------------------------------------------------------

class TestEG5_ConfiguracionInvalida(_Base):

    def test_codigo_sin_contenido(self):
        r = self.ruta
        _escribir(r('config/zones_map.csv'), 'zona;%s;%s\n\xff' % (MARCA, IP))
        _escribir(r('config/networks_map.csv'), 'cidr,domain\n%s,%s\n' % (IP, MARCA))
        _escribir(r('config/opciones.ini'), '[general]\n%s = %s\n' % (MARCA.lower(), ORG))
        _escribir(r('config/equipos_esperados.txt'), b'%s\x00\n' % EQUIPO.encode())
        _escribir(r('config/logo.png'), MARCA)
        _escribir(r('salida/llave_seudonimos.txt'), MARCA)
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt, miembros, _ = self.paquete()
        self.sin_marcas([salida, txt] + list(miembros.values()))
        bloque = re.findall(r'Configuration: (\S+) · (?:not valid \[([A-Z]{3}-[0-9]{2})\]|(.+))\r\n', txt)
        estados = {n: c or e for n, c, e in bloque}
        self.assertEqual(estados['opciones.ini'], 'CFG-03')
        self.assertEqual(estados['equipos_esperados.txt'], 'CFG-05')
        self.assertEqual(estados['salida/llave_seudonimos.txt'], 'CFG-08')
        self.assertEqual(estados['logo.png'], 'present')
        self.assertIn(estados['zones_map.csv'], ('CFG-06', 'CFG-07'))
        self.assertIn(estados['networks_map.csv'], ('CFG-06', 'CFG-07'))
        self.assertRegex(txt, r'Check run: comprobar · code 1 \[CFG-0[67]\]\r\n')
        self.assert_final(txt)
        self.assertEqual([d for d in os.listdir(r('salida')) if d.startswith('comprobacion_')], [])


class TestEG13_UltimoError(_Base):

    def test_la_autoprueba_no_lo_toca(self):
        ruta = self.ruta('salida/ultimo_error.txt')
        _escribir(ruta, 'error CFG-09 · procesar · ConfigParser 1.6.1 · 2026-12-01 10:00:00\n')
        hace = datetime.datetime(2026, 12, 1, 10, 0).timestamp()
        os.utime(ruta, (hace, hace))
        antes = (_leer('salida/ultimo_error.txt', self.raiz), os.stat(ruta).st_mtime)
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        self.assertIn('Check run: comprobar · code 0', salida)
        self.assertEqual((_leer('salida/ultimo_error.txt', self.raiz), os.stat(ruta).st_mtime), antes)
        self.assertIn('Runs: last error [CFG-09]', salida)
        os.remove(ruta)
        shutil.rmtree(_carpeta(self.raiz))
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        self.assertFalse(os.path.exists(ruta))
        self.assertEqual(sorted(n for n in os.listdir(self.ruta('salida')) if not n.startswith('diagnostico_')), [])


# --- resguardo del borrado de la autoprueba -------------------------------------------------------------------------

class TestResguardo(unittest.TestCase):

    MARCA_PROPIA = (DC.MARCA, 'diagnostico 1 propia\n')

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='resguardo_')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.salida = os.path.join(self.tmp, 'salida')
        os.makedirs(self.salida)

    def carpeta(self, nombre, marca=MARCA_PROPIA, base=None):
        ruta = os.path.join(base or self.salida, nombre)
        _escribir(os.path.join(ruta, 'resultado', 'export.zip'), b'x')
        if marca:
            _escribir(os.path.join(ruta, marca[0]), marca[1])
        return ruta

    def test_borra_solo_la_propia(self):
        propia = self.carpeta('comprobacion_20261208_101010')
        self.assertTrue(DC.borrar_autoprueba(self.salida, propia, self.MARCA_PROPIA))
        self.assertFalse(os.path.exists(propia))

    def test_no_borra_ajena_sin_marca_ni_fuera_de_lugar(self):
        casos = [
            self.carpeta('comprobacion_20261208_101011', (DC.MARCA, 'diagnostico 2 ajena\n')),   # marca de otro
            self.carpeta('comprobacion_20261208_101012', None),                                    # sin marca
            self.carpeta('comprobacion_20261208_101013', (DC.MARCA, self.MARCA_PROPIA[1] + 'x')),
            self.carpeta('otra_20261208_101014'),                                                  # otro nombre
            self.carpeta('comprobacion_20261208_101015', base=os.path.join(self.salida, 'sub')),   # no es hija
            self.carpeta('comprobacion_20261208_101016', base=self.tmp),                           # fuera de salida
        ]
        for ruta in casos:
            with self.subTest(ruta=os.path.relpath(ruta, self.tmp)):
                self.assertFalse(DC.borrar_autoprueba(self.salida, ruta, self.MARCA_PROPIA))
                self.assertTrue(os.path.isfile(os.path.join(ruta, 'resultado', 'export.zip')))
        self.assertFalse(DC.borrar_autoprueba(self.salida, os.path.join(self.salida, 'comprobacion_20261208_1'),
                                              self.MARCA_PROPIA))

    @unittest.skipUnless(hasattr(os, 'symlink') and os.name == 'posix', 'enlaces simbólicos de POSIX')
    def test_no_borra_enlaces(self):
        destino = self.carpeta('comprobacion_20261208_101020', base=self.tmp)
        enlace = os.path.join(self.salida, 'comprobacion_20261208_101021')
        os.symlink(destino, enlace)
        self.assertFalse(DC.borrar_autoprueba(self.salida, enlace, self.MARCA_PROPIA))
        self.assertTrue(os.path.isfile(os.path.join(destino, DC.MARCA)))
        con_enlace = self.carpeta('comprobacion_20261208_101022')
        ajeno = os.path.join(self.tmp, 'ajeno')
        _escribir(os.path.join(ajeno, 'dato.txt'), b'no se toca')
        os.symlink(ajeno, os.path.join(con_enlace, 'resultado', 'enlace'))
        self.assertFalse(DC.borrar_autoprueba(self.salida, con_enlace, self.MARCA_PROPIA))
        self.assertTrue(os.path.isdir(con_enlace))
        self.assertEqual(_leer('dato.txt', ajeno), b'no se toca')
        marca_enlace = self.carpeta('comprobacion_20261208_101023', None)
        os.symlink(os.path.join(destino, DC.MARCA), os.path.join(marca_enlace, DC.MARCA))
        self.assertFalse(DC.borrar_autoprueba(self.salida, marca_enlace, self.MARCA_PROPIA))
        self.assertTrue(os.path.isdir(marca_enlace))


class TestResguardoEnElKit(_Base):

    def test_la_ajena_queda_y_la_propia_se_borra(self):
        ajena = self.ruta('salida/comprobacion_20261201_080000')
        _escribir(os.path.join(ajena, DC.MARCA), 'diagnostico 1 ajena\n')
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        self.assertNotIn('no se borró', salida)
        self.assertEqual(sorted(n for n in os.listdir(self.ruta('salida')) if not n.startswith('diagnostico_')),
                         ['comprobacion_20261201_080000'])
        self.assertEqual(_leer(DC.MARCA, ajena), b'diagnostico 1 ajena\n')

    def test_sin_marca_no_se_borra_y_se_informa(self):
        original = DC.borrar_autoprueba

        def sin_marca(salida, carpeta, marca):   # la carpeta de la autoprueba perdió su marca propia
            os.remove(os.path.join(carpeta, marca[0]))
            return original(salida, carpeta, marca)
        out = io.StringIO()
        with mock.patch.object(DC, 'borrar_autoprueba', sin_marca), contextlib.redirect_stdout(out):
            self.assertEqual(DG.main(self.raiz), 0)
        self.assertIn('Check run: its folder in salida/ was not deleted (safeguard)', out.getvalue())
        quedan = [n for n in os.listdir(self.ruta('salida')) if n.startswith('comprobacion_')]
        self.assertEqual(len(quedan), 1)
        self.assertTrue(os.path.isdir(self.ruta('salida/%s/resultado' % quedan[0])))
        self.assert_final(self.paquete()[0])


# --- cifrado del paquete (D80) ---------------------------------------------------------------------------------------

class TestCifrado(_Base):

    def destinatarios(self, n=2):
        llaves = [generar() for _ in range(n)]
        _escribir(self.ruta('config/age_destinatarios.txt'), '\n'.join(p for _, p, _ in llaves) + '\n')
        return llaves

    def test_con_destinatarios_sale_age_sin_zip_en_claro(self):
        llaves = self.destinatarios()
        _escribir(self.ruta('config/opciones.ini'), '[general]\norganization = %s\n' % ORG)
        _escribir(self.ruta('entrada/%s.txt' % MARCA), captura(EQUIPO, IP))
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt, miembros = self.paquete_age(llaves[1][0])
        self.assertEqual(sorted(miembros), ['diagnostico.txt'])
        self.sin_marcas([salida, txt] + list(miembros.values()))
        self.assertIn('Diagnostic file: encrypted (diagnostico.zip.age) · recipients: 2; diagnostico.txt stays unencrypted\r\n',
                      txt)
        for i, (_, publica, _) in enumerate(llaves, 1):
            self.assertIn('Configuration: public key %d · ends in %s\r\n' % (i, publica[-8:]), txt)
        self.assertIn('Configuration: age_destinatarios.txt · valid\r\n', txt)
        self.assertIn('Check run: comprobar · code 0\r\n', txt)
        self.assertTrue(salida.rstrip().endswith('(diagnostico.txt and diagnostico.zip.age)'), salida)
        self.assert_final(txt, claro=False)
        self.assertFalse(glob.glob(os.path.join(glob.escape(self.ruta('salida')), '**', 'diagnostico.zip'),
                                   recursive=True))

    def correr_main(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            codigo = DG.main(self.raiz)
        return codigo, out.getvalue()

    def test_cifrado_que_falla_queda_en_claro_con_aviso(self):
        self.destinatarios(1)
        with mock.patch.object(cifrado, 'verificar_archivo', side_effect=cifrado.ErrorVerificacion('x')):
            codigo, salida = self.correr_main()
        self.assertEqual(codigo, 0, salida)
        txt, miembros, _ = self.paquete()   # diagnostico.txt, diagnostico.zip y local_only: sin .age ni .tmp
        self.assertIn('Diagnostic file: could not be encrypted (ErrorVerificacion) [COR-01]\r\n'
                      'Diagnostic file: unencrypted; review it before sending it\r\nOmitted lines: 0\r\n', txt)
        self.assertNotIn('encrypted for', txt)
        self.assertIn('Check run: comprobar · code 4 [COR-01]\r\n', txt)
        self.assertTrue(salida.rstrip().endswith('(diagnostico.txt and diagnostico.zip)'), salida)
        self.assert_final(txt)

    def test_sin_destinatarios_en_claro(self):
        codigo, salida = self.correr_main()
        self.assertEqual(codigo, 0, salida)
        txt = self.paquete()[0]
        self.assertIn('Configuration: age_destinatarios.txt · not present\r\n', txt)
        self.assert_final(txt)

    def test_copia_no_integra_no_cifra(self):
        self.destinatarios(1)
        with open(self.ruta('motor/netcap/util.py'), 'ab') as fh:
            fh.write(b'# alterado\n')
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt = self.paquete()[0]
        self.assertIn('damaged copy', txt)
        self.assertNotIn('Configuración:', txt)
        self.assert_final(txt)


# --- presupuesto (EG12) ----------------------------------------------------------------------------------------------

class TestEG12_ParteCompleta(_Base):

    def test_sin_tiempo_no_corre_la_autoprueba_ni_lee_corridas(self):
        _escribir(self.ruta('salida/20261201_090000/local_only/diagnostico.txt'), '\n'.join(TRAZA_EDITADA) + '\n')
        out = io.StringIO()
        with mock.patch.object(DG, 'PRESUPUESTO_S', 0), contextlib.redirect_stdout(out):
            self.assertEqual(DG.main(self.raiz), 0)
        txt = self.paquete()[0]
        self.assertIn('Runs: 20261201_090000 · not read (time budget used up)\r\n', txt)
        self.assertIn('Check run: not run (time budget of 0 s used up)\r\n', txt)
        self.assertEqual([n for n in os.listdir(self.ruta('salida')) if n.startswith('comprobacion_')], [])
        self.assert_final(txt)

    def test_tres_corridas_mas_recientes(self):
        for nombre in ('20261201_090000', '20261201_090000_2', '20261201_090000_10', '20261130_090000'):
            _escribir(self.ruta('salida/%s/local_only/diagnostico.txt' % nombre), '\n'.join(TRAZA_EDITADA[:3]) + '\n')
        os.makedirs(self.ruta('salida/20261202_090000'))   # sin traza (1.6.0 o código 1 temprano)
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt = self.paquete()[0]
        self.assertEqual(re.findall(r'Runs: ([0-9_]+) · ', txt),
                         ['20261202_090000', '20261201_090000_10', '20261201_090000_2'])
        self.assertIn('Runs: 20261202_090000 · no trace\r\n', txt)
        self.assertIn('Runs: 20261201_090000_10 · lines: 3 · omitted: 0 · final code no final line\r\n', txt)
        self.assert_final(txt)


# --- validador de trazas y códigos -----------------------------------------------------------------------------------

class TestBibliotecaEnZip(unittest.TestCase):
    """W-02: en el Python embebible del kit la biblioteca estándar está en pythonNN.zip, con .pyc. Se simula con un
    zip propio importado por zipimport: la traza escribe <python>/módulo y el validador la acepta sin isfile."""

    FUENTE = ('def zq_falla(x):\n    return 1 / x\n\n\nclass ZqClase(object):\n    def zq_metodo(self):\n'
              '        return zq_falla(0)\n')
    MODULOS = ('zqw02_mod', 'zqw02_paq', 'zqw02_fuente')

    def setUp(self):
        import py_compile
        base = tempfile.mkdtemp(prefix='traza_w02_')
        self.addCleanup(shutil.rmtree, base, True)
        fuente = os.path.join(base, 'm.py')
        _escribir(fuente, self.FUENTE)
        self.zip = os.path.join(base, 'python315.zip')
        with zipfile.ZipFile(self.zip, 'w') as zf:
            # como el kit: .pyc compilado con el nombre relativo dentro del zip (y en Windows con «\»)
            for miembro, nombre in (('zqw02_mod.pyc', 'zqw02_mod.py'),
                                    ('zqw02_paq/__init__.pyc', 'zqw02_paq\\__init__.py')):
                pyc = os.path.join(base, 'x.pyc')
                py_compile.compile(fuente, pyc, dfile=nombre, doraise=True)
                zf.write(pyc, miembro)
            zf.writestr('zqw02_fuente.py', self.FUENTE)   # .py en el zip: el marco trae <zip>/zqw02_fuente.py
        parche = mock.patch.object(TR, 'STDLIB', self.zip)
        parche.start()
        self.addCleanup(parche.stop)
        self.addCleanup(DC._DEFINIDAS.clear)
        sys.path.insert(0, self.zip)
        self.addCleanup(sys.path.remove, self.zip)
        for nombre in self.MODULOS:
            self.addCleanup(sys.modules.pop, nombre, None)

    def test_traza_y_validador(self):
        import zipimport
        for nombre, ruta in (('zqw02_mod', '<python>/zqw02_mod'), ('zqw02_paq', '<python>/zqw02_paq/__init__'),
                             ('zqw02_fuente', '<python>/zqw02_fuente')):
            with self.subTest(modulo=nombre):
                modulo = __import__(nombre)
                self.assertIsInstance(modulo.__loader__, zipimport.zipimporter)
                try:
                    modulo.ZqClase().zq_metodo()
                except ZeroDivisionError as exc:
                    lineas = TR.lineas_pila(TR.pila(exc))
                self.assertEqual(lineas[-2:], ['        %s:zq_metodo:7' % ruta, '        %s:zq_falla:2' % ruta])
                for linea in lineas:
                    self.assertEqual(TR.plantilla_de(linea), 'PILA', linea)
                buenas, omitidas, _ = DC.validar_traza(lineas[1:], TR.PLANTILLAS, set(), RAIZ)
                self.assertEqual(omitidas, 0, buenas)
                self.assertEqual(DC.validar_traza(['        %s:zq_inventada:2' % ruta], TR.PLANTILLAS, set(),
                                                  RAIZ)[1], 1)
        self.assertEqual(DC.validar_traza(['        <python>/zqw02_nada:zq_falla:2'], TR.PLANTILLAS, set(), RAIZ)[1], 1)
        self.assertEqual(TR._ruta(os.path.join(self.zip, 'site-packages', 'x.pyc')), '<other>')


class TestValidadorDeTrazas(unittest.TestCase):

    def setUp(self):
        self.rutas = {'motor/netcap/segmentacion.py', 'motor/traza.py', 'motor/orquestador.py'}

    def validar(self, lineas, plantillas=TR.PLANTILLAS):
        return DC.validar_traza(lineas, plantillas, self.rutas, RAIZ)

    def test_buenas_y_editadas(self):
        buenas, omitidas, nombres = self.validar(TRAZA_EDITADA + EDITADAS)
        self.assertEqual(buenas, TRAZA_EDITADA + ['line omitted'] * len(EDITADAS))
        self.assertEqual(omitidas, len(EDITADAS))
        self.assertEqual(nombres[:len(TRAZA_EDITADA)], [
            'CABECERA', 'ENTRADA', 'INICIO', 'EXCEPCION', 'PILA', 'PILA', 'FIN_ARCHIVO', 'FIN_2'])

    def test_huecos_tipados(self):
        for linea, vale in (
                ('        <other>:<module>:3', True), ('        <other>:main:3', False),
                ('        motor/traza.py:pila:10', True), ('        motor/traza.py:Traza:10', True),
                ('        motor/traza.py:inventada:10', False), ('        motor/previa.py:destinatarios:1', False),
                ('        <python>/zipfile:main:1', True), ('        <python>/no_existe_zq9:main:1', False),
                ('00:00.1 error COR-03: OtherException [ref traza:1@1.6.1, fingerprint AAAAAA]', True),
                ('00:00.1 error COR-03: ErrorConfig [ref orquestador:1@1.6.1, fingerprint AAAAAA]', True),
                ('00:00.1 error COR-03: zipfile.BadZipFile [ref unknown:0@1.6.1, fingerprint AAAAAA]', True),
                ('00:00.1 error COR-03: zipfile.Inventada [ref traza:1@1.6.1, fingerprint AAAAAA]', False),
                ('00:00.1 error COR-99: ValueError [ref traza:1@1.6.1, fingerprint AAAAAA]', False),
                ('00:00.1 error COR-03: ValueError [ref previa:1@1.6.1, fingerprint AAAAAA]', False)):
            with self.subTest(linea=linea):
                self.assertEqual(self.validar([linea])[1], 0 if vale else 1)

    def test_ultimo_error(self):
        buenas, omitidas, _ = self.validar([
            'error CFG-09 · procesar · ConfigParser 1.6.1 · 2026-12-08 10:00:00',
            'error COR-03 · procesar · ConfigParser 1.6.1 · 2026-12-08 10:00:00 · ref %s:1@1.6.1 · fingerprint AAAAAA'
            % MARCA], TR.PLANTILLAS_ULTIMO)
        self.assertEqual(omitidas, 1)
        self.assertEqual(buenas[1], 'line omitted')

    def test_huecos_de_traza_sin_grupos(self):
        for hueco, expresion in TR.HUECOS.items():
            with self.subTest(hueco=hueco):
                self.assertEqual(re.compile(expresion).groups, 0)


class TestConfig(unittest.TestCase):

    def test_config_igual_en_las_plantillas(self):
        self.assertEqual(DP.CONFIG, DC.CONFIG + (DC.LLAVE,))
        self.assertIn(DC.CODIGO_LLAVE, motivos.DESCRIPCION)


if __name__ == '__main__':
    unittest.main()
