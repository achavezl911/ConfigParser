# -*- coding: utf-8 -*-
"""1.6.0 (D40): una falla de escritura por archivo no tumba el paquete (ARQUITECTURA_160 §4, criterios a-f).

El fallo se simula en el módulo que escribe (motor.netcap.salidas.exportador), nunca en la fachada: su open deja
un archivo parcial y lanza OSError (con una ruta CANARY que nunca debe llegar a la consola).
"""

import csv
import errno
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from tests import test_orquestador as T
from motor.netcap.constantes import WRITE_FATAL_TEXT, FatalError
from motor.netcap.salidas import exportador as E

ABRIR = 'motor.netcap.salidas.exportador.open'
_open = open
V2 = os.path.join(T.HERE, 'acp', 'fixture', 'v2')
DERIVADAS = ('/export/raw_sanitized/', '/export/configs_sanitized/', '/export/devices/')


def falla(pred, err=errno.EACCES, winerror=None):
    """open de exportador: para cada escritura cuya ruta cumple pred deja un parcial y lanza OSError."""
    def abrir(path, mode='r', *a, **kw):
        fh = _open(path, mode, *a, **kw)
        if 'w' in mode or 'a' in mode:
            if pred(str(path).replace(os.sep, '/')):
                fh.write(b'parcial' if 'b' in mode else 'parcial')
                fh.close()
                exc = OSError(err, os.strerror(err), 'CANARY-ruta')
                if winerror is not None:
                    exc.winerror = winerror
                raise exc
        return fh
    return mock.patch(ABRIR, abrir, create=True)


def primeras_derivadas(n):
    """Predicado: falla las primeras n escrituras de derivadas de Netcap."""
    cuenta = [0]

    def pred(p):
        if any(d in p for d in DERIVADAS):
            cuenta[0] += 1
            return cuenta[0] <= n
        return False
    return pred


class Base(T.Base):
    def tres(self):
        for carpeta, origen, nombre in (('Sitio Norte', 'a_tech_ios122_sin_prompt.txt', 'switch_core'),
                                        ('Sitio Norte/IDF 2', 'b_tech_iosxe16_con_prompt.txt', 'tech_idf'),
                                        ('Calidad', 'c_tech_mayusculas_sin_prompt_final.txt', 'sh-tech')):
            d = os.path.join(self.entrada, *carpeta.split('/'))
            os.makedirs(d, exist_ok=True)
            shutil.copy(os.path.join(T.TECH, origen), os.path.join(d, nombre))

    def files_csv(self, s):
        return dict((r['file'], r['message']) for r in csv.DictReader(io.StringIO(
            T._texto(os.path.join(s, 'export', 'tables', 'files.csv'), 'utf-8-sig'))))

    def manifiesto(self, s):
        return json.loads(T._texto(os.path.join(s, 'export', 'manifest.json')))

    def fatal(self, code, out, err, texto):
        self.assertEqual(code, 1)
        self.assertIn('ERROR: ' + texto, err)
        self.assertNotIn('Internal ERROR', out + err)
        self.assertNotIn('CANARY', out + err)
        self.assertNotIn('Traceback', out + err)
        s = self.corridas()[0]
        for n in ('export', 'export.zip', 'export.zip.sha256'):
            self.assertFalse(os.path.exists(os.path.join(s, n)), n)


class TestFallasDeEscritura(Base):
    def test_a_falla_la_cruda_de_un_archivo_de_tres(self):
        self.tres()
        with falla(lambda p: '/export/raw_sanitized/lab-sw-63/' in p):   # 7 crudas de Calidad/sh-tech
            code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        self.assertNotIn('CANARY', out + err)
        s = self.corridas()[0]
        self.assertTrue(os.path.isfile(os.path.join(s, 'export.zip')))
        raw = os.path.join(s, 'export', 'raw_sanitized')
        self.assertEqual(os.listdir(os.path.join(raw, 'lab-sw-63')), [])   # sin parcial
        for dev in ('lab-sw-61', 'lab-sw-62'):
            self.assertTrue(os.listdir(os.path.join(raw, dev)), dev)       # las otras dos existen
        man = self.manifiesto(s)
        fallas = man['outputs_not_written']
        self.assertTrue(fallas)
        self.assertEqual(set((f['type'], f['errno']) for f in fallas), {('PermissionError', errno.EACCES)})
        rutas = [f['path'] for f in fallas]
        self.assertTrue(all(r.startswith('raw_sanitized/lab-sw-63/') for r in rutas))
        self.assertFalse(set(rutas) & set(o['path'] for o in man['outputs']))
        # 1) consola
        self.assertIn('Outputs not written: %d\n' % len(rutas), out)
        for r in rutas:
            self.assertIn('  - %s (PermissionError)' % r, out)
        # 2) 00_LEEME_REVISION.md
        leeme = T._texto(os.path.join(s, 'export', '00_LEEME_REVISION.md'))
        self.assertIn('## Outputs not written', leeme)
        for r in rutas:
            self.assertIn('`%s` (PermissionError, errno %d)' % (r, errno.EACCES), leeme)
        # 3) manifest.json: arriba. 4) files.csv y Excel, solo en el archivo de origen
        avisos = ['output not written: %s (PermissionError)' % r for r in rutas]
        msgs = self.files_csv(s)
        for a in avisos:
            self.assertIn(a, msgs['Calidad/sh-tech'])
        for f in ('Sitio Norte/switch_core', 'Sitio Norte/IDF 2/tech_idf'):
            self.assertNotIn('output not written', msgs[f])
        libro = ''.join(t for n, t in T._miembros_zip(os.path.join(s, 'export.zip')).items()
                        if n.startswith('export/netcap_'))
        for a in avisos:
            self.assertIn(a, libro)

    def test_b_disco_lleno_en_una_cruda_es_fatal(self):
        self.tres()
        with falla(lambda p: '/export/raw_sanitized/lab-sw-62/' in p, err=errno.ENOSPC):
            code, out, err = self.correr()
        self.fatal(code, out, err, WRITE_FATAL_TEXT % ('OSError', 28))

    def test_b_disco_lleno_en_windows(self):
        """winerror 39 y 112 son disco lleno aunque el errno no sea 28; otro OSError en una derivada no es fatal."""
        d = tempfile.mkdtemp(prefix='cp_')
        self.addCleanup(shutil.rmtree, d, True)
        for w in (39, 112):
            ex = E.Exporter(d, None)
            with falla(lambda p: True, err=errno.EIO, winerror=w):
                with self.assertRaises(FatalError) as cm:
                    ex.text('raw_sanitized/x/y_1.txt', 'z')
            self.assertEqual(str(cm.exception), WRITE_FATAL_TEXT % ('OSError', errno.EIO))
            self.assertFalse(os.path.exists(os.path.join(d, 'export', 'raw_sanitized', 'x', 'y_1.txt')))
        ex = E.Exporter(d, None)
        with falla(lambda p: True, err=errno.EIO, winerror=5):
            self.assertFalse(ex.text('raw_sanitized/x/y_1.txt', 'z'))
        self.assertEqual(ex.not_written, [{'path': 'raw_sanitized/x/y_1.txt', 'type': 'OSError',
                                           'errno': errno.EIO, 'source': None}])

    def test_c_falla_una_comun_es_fatal(self):
        self.tres()
        with falla(lambda p: p.endswith('/export/tables/devices.csv')):
            code, out, err = self.correr()
        self.fatal(code, out, err, WRITE_FATAL_TEXT % ('PermissionError', errno.EACCES))

    def test_d_21_derivadas_fallidas_es_fatal(self):
        self.tres()
        with falla(primeras_derivadas(20)):
            code, out, _err = self.correr()
        self.assertEqual(code, 2)   # 20: todavía advertencia
        self.assertIn('Outputs not written: 20\n', out)
        shutil.rmtree(os.path.join(self.raiz, 'salida'))
        with falla(primeras_derivadas(21)):
            code, out, err = self.correr()
        self.fatal(code, out, err, WRITE_FATAL_TEXT % ('PermissionError', errno.EACCES))

    def test_e_sin_fallos_no_cambia_nada(self):
        self.tres()
        code, out, err = self.correr()
        self.assertEqual(code, 0, out + err)
        s = self.corridas()[0]
        man = self.manifiesto(s)
        self.assertNotIn('outputs_not_written', man)
        self.assertNotIn('Outputs not written', out)
        self.assertNotIn('Outputs not written', T._texto(os.path.join(s, 'export', '00_LEEME_REVISION.md')))
        self.assertFalse([m for m in self.files_csv(s).values() if 'output not written' in m])
        en_disco = set()
        for root, _dirs, files in os.walk(os.path.join(s, 'export')):
            en_disco |= set(os.path.relpath(os.path.join(root, f), os.path.join(s, 'export')).replace(os.sep, '/')
                            for f in files)
        self.assertEqual(en_disco, set(o['path'] for o in man['outputs']) | {'manifest.json'})

    def test_f_falla_una_derivada_de_la_acp(self):
        self.poner(*T.LIMPIAS)
        self.poner(os.path.join(V2, 'acp_lab.pdf'), os.path.join(V2, 'acp_oficinas.pdf'))
        with falla(lambda p: p.endswith('/export/acp/acp_lab.xlsx')):
            code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        self.assertIn('Outputs not written: 1\n  - acp/acp_lab.xlsx (PermissionError)\n', out)
        s = self.corridas()[0]
        self.assertTrue(os.path.isfile(os.path.join(s, 'export', 'acp', 'acp_oficinas.xlsx')))
        self.assertFalse(os.path.exists(os.path.join(s, 'export', 'acp', 'acp_lab.xlsx')))
        self.assertTrue(os.path.isfile(os.path.join(s, 'export.zip')))
        self.assertEqual(self.manifiesto(s)['outputs_not_written'],
                         [{'path': 'acp/acp_lab.xlsx', 'type': 'PermissionError', 'errno': errno.EACCES}])
        self.assertIn('output not written: acp/acp_lab.xlsx (PermissionError)', self.files_csv(s)['acp_lab.pdf'])


if __name__ == '__main__':
    unittest.main()
