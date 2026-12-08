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
        self.assertEqual(lineas[-2], 'Líneas omitidas: %d' % omitidas)
        self.assertEqual(lineas.count('línea omitida'), 0)
        self.assertEqual('Paquete: en claro (sin cifrar); revíselo antes de enviarlo' in lineas, claro)
        for ln in lineas[:-1]:
            self.assertIsNotNone(DP.plantilla_de(ln), ln)

    def procesar(self):
        codigo, salida = _correr([sys.executable, '-I', '-B', self.ruta('procesar.py')], self.tmp)
        self.assertIn(codigo, (0, 2), salida)
        return salida


# --- EG1 completo ----------------------------------------------------------------------------------------------------

TRAZA_EDITADA = [   # una traza vieja editada a mano: buenas, y las que llevan marcas (no casan)
    'ConfigParser 1.6.1 (Netcap 1.9.0, ACP 1.2.0) · Python 3.13.5 (externo) · Linux · CPU 4',
    '00:00.1 entrada: 1 archivos (txt 1), 1.0 KB',
    '00:00.2 inicio archivo 1 (txt, 1.0 KB, deadbeef)',
    '00:00.3 excepción ValueError [ref segmentacion:656@1.6.1, huella ABCDEF]',
    '        motor/netcap/segmentacion.py:_close_block:656',
    '        <python>/zipfile:main:10',
    '00:00.4 fin archivo 1: error, 0 equipos, 0.1 s',
    '00:00.9 fin: código 2 (paquete generado; 1 archivos omitidos o con error)',
]
EDITADAS = [
    '00:00.3 excepción %s [ref segmentacion:656@1.6.1, huella ABCDEF]' % MARCA,             # tipo inventado
    '00:00.3 excepción ValueError [ref %s:656@1.6.1, huella ABCDEF]' % MARCA,               # módulo inventado
    '        motor/%s.py:_close_block:656' % MARCA,                                         # ruta ajena
    '        motor/netcap/segmentacion.py:%s:656' % MARCA,                                  # función inventada
    '        <python>/%s:main:1' % MARCA,                                                   # módulo inventado
    '        <otro>:%s:1' % EQUIPO.replace('-', '_'),                                       # función con <otro>
    '00:00.5 error PRE-77',                                                                 # código fuera del catálogo
    '00:00.1 entrada: 1 archivos (%s 1), 1.0 KB' % MARCA,
    '00:00.2 inicio archivo 1 (txt, 1.0 KB, deadbeef) %s %s' % (EQUIPO, IP),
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
        _escribir(r('config/opciones.ini'), '[general]\norganizacion = %s\nproyecto = %s %s\n' % (ORG, MARCA, IP))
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
        self.assertEqual(vieja, TRAZA_EDITADA[:4] + ['línea omitida'] * len(EDITADAS) + TRAZA_EDITADA[4:] + [''])
        self.assertIn('Corridas: 20261201_090000 · %d líneas · %d omitidas · código final 2\r\n'
                      % (len(TRAZA_EDITADA) + len(EDITADAS), len(EDITADAS)), txt)
        self.assertRegex(txt, r'Corridas: %s · [0-9]+ líneas · 0 omitidas · código final 2\r\n' % corrida)
        self.assertIn('Corridas: salida/ultimo_error.txt · 1 líneas · 0 omitidas\r\n', txt)
        self.assertIn('Configuración: opciones.ini · válido\r\n', txt)
        self.assertIn('Configuración: equipos_esperados.txt · válido\r\n', txt)
        self.assertIn('Configuración: age_destinatarios.txt · no válido [PRE-05]\r\n'
                      'Configuración: age_destinatarios.txt · 2 llaves\r\n'
                      'Configuración: llave 1 · termina en %s\r\n'
                      'Configuración: llave 2 · no válida [PRE-05]\r\n' % publica[-8:], txt)
        self.assertIn('Configuración: otros archivos en config/: %d\r\n'
                      % (len(os.listdir(r('config'))) - 3), txt)
        self.assertIn('Autoprueba: comprobar · código 1 [PRE-05]\r\n', txt)
        self.assertIn('Integridad: sobrantes py 1\r\n', txt)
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
        bloque = re.findall(r'Configuración: (\S+) · (?:no válido \[([A-Z]{3}-[0-9]{2})\]|(.+))\r\n', txt)
        estados = {n: c or e for n, c, e in bloque}
        self.assertEqual(estados['opciones.ini'], 'CFG-03')
        self.assertEqual(estados['equipos_esperados.txt'], 'CFG-05')
        self.assertEqual(estados['salida/llave_seudonimos.txt'], 'CFG-08')
        self.assertEqual(estados['logo.png'], 'presente')
        self.assertIn(estados['zones_map.csv'], ('CFG-06', 'CFG-07'))
        self.assertIn(estados['networks_map.csv'], ('CFG-06', 'CFG-07'))
        self.assertRegex(txt, r'Autoprueba: comprobar · código 1 \[CFG-0[67]\]\r\n')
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
        self.assertIn('Autoprueba: comprobar · código 0', salida)
        self.assertEqual((_leer('salida/ultimo_error.txt', self.raiz), os.stat(ruta).st_mtime), antes)
        self.assertIn('Corridas: último error [CFG-09]', salida)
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
        self.assertIn('Autoprueba: su carpeta en salida/ no se borró (resguardo)', out.getvalue())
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
        _escribir(self.ruta('config/opciones.ini'), '[general]\norganizacion = %s\n' % ORG)
        _escribir(self.ruta('entrada/%s.txt' % MARCA), captura(EQUIPO, IP))
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt, miembros = self.paquete_age(llaves[1][0])
        self.assertEqual(sorted(miembros), ['diagnostico.txt'])
        self.sin_marcas([salida, txt] + list(miembros.values()))
        self.assertIn('Paquete: cifrado para 2 destinatarios (diagnostico.zip.age); diagnostico.txt queda en claro\r\n',
                      txt)
        for i, (_, publica, _) in enumerate(llaves, 1):
            self.assertIn('Configuración: llave %d · termina en %s\r\n' % (i, publica[-8:]), txt)
        self.assertIn('Configuración: age_destinatarios.txt · válido\r\n', txt)
        self.assertIn('Autoprueba: comprobar · código 0\r\n', txt)
        self.assertTrue(salida.rstrip().endswith('(diagnostico.txt y diagnostico.zip.age)'), salida)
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
        self.assertIn('Paquete: no se pudo cifrar (ErrorVerificacion) [COR-01]\r\n'
                      'Paquete: en claro (sin cifrar); revíselo antes de enviarlo\r\nLíneas omitidas: 0\r\n', txt)
        self.assertNotIn('cifrado para', txt)
        self.assertIn('Autoprueba: comprobar · código 4 [COR-01]\r\n', txt)
        self.assertTrue(salida.rstrip().endswith('(diagnostico.txt y diagnostico.zip)'), salida)
        self.assert_final(txt)

    def test_sin_destinatarios_en_claro(self):
        codigo, salida = self.correr_main()
        self.assertEqual(codigo, 0, salida)
        txt = self.paquete()[0]
        self.assertIn('Configuración: age_destinatarios.txt · no hay\r\n', txt)
        self.assert_final(txt)

    def test_copia_no_integra_no_cifra(self):
        self.destinatarios(1)
        with open(self.ruta('motor/netcap/util.py'), 'ab') as fh:
            fh.write(b'# alterado\n')
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt = self.paquete()[0]
        self.assertIn('copia no íntegra', txt)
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
        self.assertIn('Corridas: 20261201_090000 · sin leer (presupuesto agotado)\r\n', txt)
        self.assertIn('Autoprueba: no se corrió (presupuesto de 0 s agotado)\r\n', txt)
        self.assertEqual([n for n in os.listdir(self.ruta('salida')) if n.startswith('comprobacion_')], [])
        self.assert_final(txt)

    def test_tres_corridas_mas_recientes(self):
        for nombre in ('20261201_090000', '20261201_090000_2', '20261201_090000_10', '20261130_090000'):
            _escribir(self.ruta('salida/%s/local_only/diagnostico.txt' % nombre), '\n'.join(TRAZA_EDITADA[:3]) + '\n')
        os.makedirs(self.ruta('salida/20261202_090000'))   # sin traza (1.6.0 o código 1 temprano)
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt = self.paquete()[0]
        self.assertEqual(re.findall(r'Corridas: ([0-9_]+) · ', txt),
                         ['20261202_090000', '20261201_090000_10', '20261201_090000_2'])
        self.assertIn('Corridas: 20261202_090000 · sin traza\r\n', txt)
        self.assertIn('Corridas: 20261201_090000_10 · 3 líneas · 0 omitidas · código final sin línea final\r\n', txt)
        self.assert_final(txt)


# --- validador de trazas y códigos -----------------------------------------------------------------------------------

class TestValidadorDeTrazas(unittest.TestCase):

    def setUp(self):
        self.rutas = {'motor/netcap/segmentacion.py', 'motor/traza.py', 'motor/orquestador.py'}

    def validar(self, lineas, plantillas=TR.PLANTILLAS):
        return DC.validar_traza(lineas, plantillas, self.rutas, RAIZ)

    def test_buenas_y_editadas(self):
        buenas, omitidas, nombres = self.validar(TRAZA_EDITADA + EDITADAS)
        self.assertEqual(buenas, TRAZA_EDITADA + ['línea omitida'] * len(EDITADAS))
        self.assertEqual(omitidas, len(EDITADAS))
        self.assertEqual(nombres[:len(TRAZA_EDITADA)], [
            'CABECERA', 'ENTRADA', 'INICIO', 'EXCEPCION', 'PILA', 'PILA', 'FIN_ARCHIVO', 'FIN_2'])

    def test_huecos_tipados(self):
        for linea, vale in (
                ('        <otro>:<module>:3', True), ('        <otro>:main:3', False),
                ('        motor/traza.py:pila:10', True), ('        motor/traza.py:Traza:10', True),
                ('        motor/traza.py:inventada:10', False), ('        motor/previa.py:destinatarios:1', False),
                ('        <python>/zipfile:main:1', True), ('        <python>/no_existe_zq9:main:1', False),
                ('00:00.1 error COR-03: OtraExcepcion [ref traza:1@1.6.1, huella AAAAAA]', True),
                ('00:00.1 error COR-03: ErrorConfig [ref orquestador:1@1.6.1, huella AAAAAA]', True),
                ('00:00.1 error COR-03: zipfile.BadZipFile [ref desconocido:0@1.6.1, huella AAAAAA]', True),
                ('00:00.1 error COR-03: zipfile.Inventada [ref traza:1@1.6.1, huella AAAAAA]', False),
                ('00:00.1 error COR-99: ValueError [ref traza:1@1.6.1, huella AAAAAA]', False),
                ('00:00.1 error COR-03: ValueError [ref previa:1@1.6.1, huella AAAAAA]', False)):
            with self.subTest(linea=linea):
                self.assertEqual(self.validar([linea])[1], 0 if vale else 1)

    def test_ultimo_error(self):
        buenas, omitidas, _ = self.validar([
            'error CFG-09 · procesar · ConfigParser 1.6.1 · 2026-12-08 10:00:00',
            'error COR-03 · procesar · ConfigParser 1.6.1 · 2026-12-08 10:00:00 · ref %s:1@1.6.1 · huella AAAAAA'
            % MARCA], TR.PLANTILLAS_ULTIMO)
        self.assertEqual(omitidas, 1)
        self.assertEqual(buenas[1], 'línea omitida')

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
