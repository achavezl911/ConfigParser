# -*- coding: utf-8 -*-
"""1.6.1: una palabra junto a una clave dentro de un nombre ('KEY NORTE') no deja la corrida sin paquete. En la salida de
un comando con lector se tapa en todas las salidas, se avisa con archivo y línea, y la corrida termina con código 2."""

import io
import os
import shutil
import tempfile
import unittest
import zipfile

from motor.netcap_parser import Options, run_pipeline

ROS = '[admin@lab-ros] > '
HIOS = '(lab-hi1)#'
AVISO = 'could be part of a name or a secret'


def ros(nombre, *mas):
    return '\n'.join([ROS + '/ip address print detail',
                      ' 0   address=192.0.2.1/27 network=192.0.2.0 interface="%s"' % nombre] + list(mas) + [ROS, ''])


def hios(tipo):
    return '\n'.join([HIOS + 'show system info', 'System name.................................... lab-hi1',
                      'Device type.................................... %s' % tipo, HIOS + 'exit', ''])


class TestNombreConClave(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='netcap_nombres_')
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def corre(self, texto, nombre='sal', **kw):
        entrada = os.path.join(self.dir, 'toma.txt')
        with io.open(entrada, 'w', encoding='utf-8') as fh:
            fh.write(texto)
        return run_pipeline(Options([entrada], os.path.join(self.dir, nombre), quiet=True, include_raw=True, **kw))

    def paquete(self, run):
        """Todo lo que viaja, también por dentro del Excel, y la bitácora local."""
        out = []
        with zipfile.ZipFile(run.zip_path) as z:
            for n in z.namelist():
                data = z.read(n)
                if n.endswith('.xlsx'):
                    with zipfile.ZipFile(io.BytesIO(data)) as x:
                        data = b'\n'.join(x.read(m) for m in x.namelist())
                out.append(data.decode('utf-8', 'replace'))
        with io.open(os.path.join(run.opts.output, 'local_only', 'run.log'), encoding='utf-8') as fh:
            out.append(fh.read())
        return '\n'.join(out)

    def tapado(self, run, palabra, linea):
        self.assertEqual(run.exit_code, 2, run.secret_scan)
        todo = self.paquete(run)
        self.assertNotIn(palabra, todo)
        self.assertIn('<REDACTED:candidate>', todo)
        avisos = [x for x in run.logs if AVISO in x]
        self.assertEqual(len(avisos), 1, run.logs)
        self.assertIn('toma.txt:%d' % linea, avisos[0])

    def test_routeros(self):
        for nombre, palabra in (('KEY NORTE', 'NORTE'), ('PW NORTE', 'NORTE'), ('WIFI SHARED NORTE', 'NORTE'),
                                ('VPN PSK CENTRO', 'CENTRO'), ('RED KEY SUR9', 'SUR9')):
            with self.subTest(nombre=nombre):
                self.tapado(self.corre(ros(nombre), nombre.replace(' ', '')), palabra, 2)

    def test_otra_plataforma(self):
        self.tapado(self.corre(hios('RS KEY Norte9X')), 'Norte9X', 3)

    def test_dos_nombres_un_aviso(self):
        run = self.corre(ros('KEY NORTE', ' 1   address=192.0.2.65/27 network=192.0.2.64 interface="PSK ORIENTE"'))
        self.tapado(run, 'NORTE', 2)
        self.assertNotIn('ORIENTE', self.paquete(run))
        self.assertIn('toma.txt:2, toma.txt:3', [x for x in run.logs if AVISO in x][0])

    def test_si_no_sale_no_se_avisa(self):
        """La palabra está en la salida del comando y en ninguna tabla: no hay nada que tapar ni que avisar."""
        texto = hios('RS20').replace('Device type', 'System location................................ PLANTA KEY Norte9X\nDevice type')
        run = self.corre(texto)
        self.assertEqual((run.exit_code, [x for x in run.logs if AVISO in x]), (0, []), run.logs)
        self.assertNotIn('Norte9X', self.paquete(run))

    def test_tapada_en_una_tabla_y_entera_en_otra(self):
        """En '/interface print' la redacción ya la cambia por asteriscos: eso no la vuelve un texto común."""
        tabla = [ROS + '/interface print', ' #     NAME                TYPE       ACTUAL-MTU',
                 ' 0  R  PW NORTE            ether            1500']
        self.tapado(self.corre(ros('PW NORTE', *tabla)), 'NORTE', 2)

    def test_palabra_que_tambien_esta_fuera(self):
        """Ya se ve en otra parte de la fuente: es un texto común, no se tapa ni se avisa."""
        run = self.corre(ros('KEY NORTE', ' 1   address=192.0.2.65/27 network=192.0.2.64 interface="NORTE"'))
        self.assertEqual(run.exit_code, 0, run.logs)
        self.assertIn('KEY NORTE', self.paquete(run))

    def test_comparacion_sin_cambios_falsos(self):
        uno = self.corre(ros('KEY NORTE'), 'uno')
        dos = self.corre(ros('KEY NORTE'), 'dos', diff=os.path.join(uno.opts.output, 'export'))
        self.assertEqual([c for c in dos.tables['changes'] if 'KEY' in str(c)], [])


if __name__ == '__main__':
    unittest.main()
