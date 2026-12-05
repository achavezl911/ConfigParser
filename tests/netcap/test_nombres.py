# -*- coding: utf-8 -*-
"""
Pruebas de ConfigParser 1.6.0 (D39): nombres derivados acotados en export/ (util.safe_name con max_len=120).

Ejecutar desde la raíz del repositorio:
    python -m unittest tests/netcap/test_nombres.py

Muestra sintética: tests/netcap/samples/inputs/23_v123_lab-sw-42_reciente.txt (código 0, con configuración y salida
cruda), copiada bajo carpetas profundas o con el nombre del equipo alargado. Un criterio por prueba: (a) a (g).
"""

import contextlib
import csv
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MOTOR = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'motor')
if MOTOR not in sys.path:
    sys.path.insert(0, MOTOR)

import netcap_parser as N  # noqa: E402

SAMPLES = os.path.join(HERE, 'samples')
MUESTRA = '23_v123_lab-sw-42_reciente.txt'
EQUIPO = 'lab-sw-42'
CARPETA = 'carpeta con espacios y acentos ñáé'


def safe_name_150(s):
    """safe_name de la 1.5.0 (sin límite de longitud): referencia para (g)."""
    out = re.sub(r'[^A-Za-z0-9._-]+', '_', s)
    if out.split('.')[0].lower() in N.WINDOWS_RESERVED_NAMES:
        out = '_' + out
    return out


def componentes(export):
    """Nombres de todos los archivos y carpetas bajo export/."""
    out = []
    for _root, dirs, files in os.walk(N.fs_path(export)):
        out.extend(dirs + files)
    return out


def leer_tabla(salida, nombre):
    with open(N.fs_path(os.path.join(salida, 'export', 'tables', nombre + '.csv')), encoding='utf-8-sig',
              newline='') as fh:
        return list(csv.DictReader(fh))


class _ConTemporal(unittest.TestCase):

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='nc_nombres_')

    def tearDown(self):
        shutil.rmtree(N.fs_path(self.work), ignore_errors=True)

    def copiar(self, carpeta, data=None):
        """Copia la muestra en carpeta (creada con util.fs_path: en Windows la ruta pasa de 260)."""
        os.makedirs(N.fs_path(carpeta), exist_ok=True)
        if data is None:
            with open(os.path.join(SAMPLES, 'inputs', MUESTRA), 'rb') as fh:
                data = fh.read()
        with open(N.fs_path(os.path.join(carpeta, MUESTRA)), 'wb') as fh:
            fh.write(data)

    def main(self, entrada, sub):
        o = os.path.join(self.work, sub)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = N.main(['--input', entrada, '--output', o])
        return code, o, out.getvalue()

    def crudos(self, o, equipo=EQUIPO):
        return sorted(os.listdir(N.fs_path(os.path.join(o, 'export', 'raw_sanitized', N.safe_name(equipo)))))


class TestNombresAcotados(_ConTemporal):

    def test_a_carpetas_profundas_con_espacios_y_acentos(self):
        for niveles in (8, 12):
            with self.subTest(niveles=niveles):
                entrada = os.path.join(self.work, 'in%d' % niveles)
                partes = [CARPETA] * niveles
                self.copiar(os.path.join(entrada, *partes))
                rel = '/'.join(partes + [MUESTRA])
                self.assertGreater(len(safe_name_150(rel)), 255)   # el nombre de la 1.5.0 no se podía crear
                code, o, consola = self.main(entrada, 'out%d' % niveles)
                self.assertEqual(code, 0, consola[-400:])
                self.assertTrue(os.path.isfile(N.fs_path(os.path.join(o, 'export.zip'))))
                nombre = N.safe_name(rel)
                self.assertEqual(len(nombre), 120)
                crudos = self.crudos(o)
                self.assertTrue(crudos)
                for c in crudos:
                    self.assertTrue(c.startswith(nombre + '_') and c.endswith('.txt'), c)
                self.assertLessEqual(max(len(c) for c in componentes(os.path.join(o, 'export'))), 140)

    def test_b_mismos_extremos_distinto_origen(self):
        ini, fin = 'lab-' + 'i' * 26, 'f' * 76 + '.txt'
        a, b = N.safe_name(ini + 'medio-numero-uno' + fin), N.safe_name(ini + 'medio-numero-dos' + fin)
        self.assertEqual((len(a), len(b)), (120, 120))
        self.assertEqual((a[:30], a[-80:]), (b[:30], b[-80:]))
        self.assertNotEqual(a, b)
        # la misma forma saneada (ñ y é pasan a '_') y distinto origen: el hash sale del origen, no del saneado
        c, d = ini + 'ñ' + 'm' * 20 + fin, ini + 'é' + 'm' * 20 + fin
        self.assertEqual(safe_name_150(c), safe_name_150(d))
        self.assertNotEqual(N.safe_name(c), N.safe_name(d))

    def test_c_dos_corridas_mismo_nombre(self):
        entrada = os.path.join(self.work, 'in')
        self.copiar(os.path.join(entrada, *([CARPETA] * 8)))
        code1, o1, _ = self.main(entrada, 'out1')
        code2, o2, _ = self.main(entrada, 'out2')
        self.assertEqual((code1, code2), (0, 0))
        self.assertTrue(self.crudos(o1))
        self.assertEqual(self.crudos(o1), self.crudos(o2))
        # el mismo valor en cualquier proceso y equipo: SHA-256, no hash() de Python
        self.assertEqual(N.safe_name('lab-' + 'nombre-largo-' * 10),
                         'lab-nombre-largo-nombre-largo-~af9a7576~o-nombre-largo-nombre-largo-nombre-largo-'
                         'nombre-largo-nombre-largo-nombre-largo-')

    def test_d_120_sin_cambio_121_acotado(self):
        s120 = 'a' * 60 + '-' + 'b' * 59
        self.assertEqual(N.safe_name(s120), s120)
        s121 = s120 + 'c'
        r = N.safe_name(s121)
        self.assertEqual(len(r), 120)
        self.assertEqual(r, '%s~%s~%s' % (s121[:30], hashlib.sha256(s121.encode('utf-8')).hexdigest()[:8],
                                          s121[-80:]))
        self.assertEqual(len(N.safe_name('x' * 1000)), 120)

    def test_e_nombres_reservados_de_windows(self):
        self.assertEqual(N.safe_name('CON'), '_CON')
        self.assertEqual(N.safe_name('NUL.txt'), '_NUL.txt')
        self.assertEqual(N.safe_name('con-sw'), 'con-sw')
        largo = N.safe_name('CON.' + 'x' * 200)   # reservado y largo: el '_' se queda y el resultado mide 120
        self.assertTrue(largo.startswith('_CON.'), largo)
        self.assertEqual(len(largo), 120)
        self.assertNotIn(largo.split('.')[0].lower(), N.WINDOWS_RESERVED_NAMES)
        self.assertEqual(N.safe_name('lpt1' + 'x' * 200)[:5], 'lpt1x')   # 'lpt1xxx…' no es reservado

    def test_f_equipo_con_nombre_de_200_caracteres(self):
        largo = 'lab-sw-' + ('largo-' * 40)[:193]
        self.assertEqual(len(largo), 200)
        with open(os.path.join(SAMPLES, 'inputs', MUESTRA), 'rb') as fh:
            data = fh.read().replace(EQUIPO.encode('ascii'), largo.encode('ascii'))
        entrada = os.path.join(self.work, 'in')
        self.copiar(entrada, data)
        code, o, consola = self.main(entrada, 'out')
        self.assertEqual(code, 0, consola[-400:])
        self.assertEqual(set(c['device_id'] for c in leer_tabla(o, 'commands')), {largo})
        nombre = N.safe_name(largo)
        self.assertEqual(len(nombre), 120)
        export = os.path.join(o, 'export')
        self.assertTrue(os.path.isfile(N.fs_path(os.path.join(export, 'devices', nombre + '.md'))))
        self.assertTrue(os.path.isfile(N.fs_path(os.path.join(export, 'configs_sanitized', nombre + '.txt'))))
        with open(N.fs_path(os.path.join(export, 'configs_sanitized', nombre + '.meta.json')), encoding='utf-8') as fh:
            meta = json.load(fh)
        self.assertEqual(meta['device_id'], largo)
        self.assertEqual([f['sanitized_file'] for f in meta['files']], ['configs_sanitized/%s.txt' % nombre])
        self.assertTrue(self.crudos(o, largo))
        with open(N.fs_path(os.path.join(export, 'reporte.html')), encoding='utf-8') as fh:
            self.assertIn('id="dev-%s"' % nombre, fh.read())
        self.assertLessEqual(max(len(c) for c in componentes(export)), 140)

    def test_g_muestras_mismo_export(self):
        o = os.path.join(self.work, 'muestras')
        run = N.run_pipeline(N.Options([os.path.join(SAMPLES, 'inputs')], o, include_raw=True, quiet=True,
                                       run_time=N.SELFTEST_RUN_TIME))
        self.assertIn(run.exit_code, (0, 2))
        filas = leer_tabla(o, 'commands')
        self.assertTrue(filas)
        for x in sorted(set(c['device_id'] for c in filas) | set(c['file'] for c in filas)):
            self.assertEqual(N.safe_name(x), safe_name_150(x), x)
        nombres = componentes(os.path.join(o, 'export'))
        self.assertTrue(nombres)
        for c in nombres:   # ningún nombre acotado: la forma acotada siempre lleva '~'
            self.assertNotIn('~', c)
            self.assertLessEqual(len(c), 120)


if __name__ == '__main__':
    unittest.main()
