# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (180-C, R-12): config/manuf.txt, --manuf y la columna vendor de arp, mac_table e ip_inventory.
Solo muestras sintéticas: prefijo de documentación (00:00:5E) y nombres inventados."""

import contextlib
import csv
import hashlib
import io
import itertools
import json
import os
import unittest

from motor import diagnostico_completo as DC
from motor import netcap_parser as N
from motor import orquestador as O
from motor.previa import ErrorConfig
from tests import test_orquestador as TO

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABLAS = ('arp', 'mac_table', 'ip_inventory')
MANUF = ('# lista inventada\n'
         '\n'
         '00:00:5E            \tAlfa\tAlfa Example Networks\n'
         '00:00:5E:00:00:00/28\tBeta\tBeta Example Devices\n'
         '00:00:5E:00:50:00/36\tGama\tGama Example Sensors\n'
         '00-00-5D\tDelta\n'
         '02:00:5E\tLocal\tLocal Example\n'
         '01:00:5E\tGrupo\tGrupo Example\n'
         '00:00:00\tCero\tCero Example\n')
ARP = ['lab-sw-91#show ip arp', 'Protocol  Address          Age (min)  Hardware Addr   Type   Interface',
       'Internet  10.91.1.11              5   0000.5e00.5311  ARPA   Vlan10',
       'Internet  10.91.1.12              5   0000.5e01.0012  ARPA   Vlan10',
       'Internet  10.91.1.13              5   0000.5e10.0013  ARPA   Vlan10',
       'Internet  10.91.1.14              5   0200.5e10.0014  ARPA   Vlan10',
       'Internet  10.91.1.15              0   Incomplete      ARPA', 'lab-sw-91#']
MACS = ['lab-sw-91#show mac address-table', '          Mac Address Table', '',
        'Vlan    Mac Address       Type        Ports', '----    -----------       --------    -----',
        '  10    0000.5e00.5311    DYNAMIC     Gi1/0/1', '  10    0000.5d10.0021    DYNAMIC     Gi1/0/2',
        '  10    0100.5e10.0022    STATIC      Gi1/0/3', '  10    0000.5c10.0023    DYNAMIC     Gi1/0/4',
        'lab-sw-91#']


class _Base(TO.Base):

    def lista(self, datos=MANUF):
        ruta = os.path.join(self.raiz, 'config', 'manuf.txt')
        with open(ruta, 'wb') as fh:
            fh.write(datos.encode('utf-8') if isinstance(datos, str) else datos)
        return ruta

    def leer(self, texto):
        return N.load_manuf(self.lista(texto))

    def captura(self, **archivos):
        os.makedirs(self.entrada, exist_ok=True)
        for nombre, lineas in archivos.items():
            with open(os.path.join(self.entrada, nombre + '.txt'), 'w', encoding='utf-8') as fh:
                fh.write('\n'.join(lineas) + '\n')

    def tabla(self, nombre, corrida=-1):
        ruta = os.path.join(self.corridas()[corrida], 'export', 'tables', nombre + '.csv')
        with open(ruta, encoding='utf-8-sig', newline='') as fh:
            return list(csv.DictReader(fh))


class TestLista(_Base):

    def test_gana_el_prefijo_mas_largo(self):
        lineas = MANUF.splitlines(True)[2:5]
        for orden in itertools.permutations(lineas):   # no depende del orden de las líneas
            t = self.leer(''.join(orden))
            self.assertEqual([t.vendor(m) for m in ('0000.5e00.5311', '0000.5e01.0012', '0000.5e10.0013')],
                             ['Gama Example Sensors', 'Beta Example Devices', 'Alfa Example Networks'])

    def test_nombre_largo_o_corto(self):
        t = self.leer('00:00:5E\tAlfa\tAlfa Largo\n00:00:5D\tDelta\n00:00:5C\tOmega\t \n')
        self.assertEqual([t.vendor(p + ':10:00:01') for p in ('00:00:5e', '00:00:5d', '00:00:5c')],
                         ['Alfa Largo', 'Delta', 'Omega'])

    def test_formas_de_escribir_la_mac(self):
        t = self.leer(MANUF)
        for mac in ('0000.5e10.0013', '00:00:5E:10:00:13', '00-00-5e-10-00-13', '00005e100013', '0:0:5e:10:0:13'):
            self.assertEqual(t.vendor(mac), 'Alfa Example Networks', mac)
        for mac in ('', None, '(incomplete)', '0000.5e10', '00:00:5e:10:00:13:01', '00:00-5e:10:00:13', 'x'):
            self.assertEqual(t.vendor(mac), '', mac)

    def test_multicast_local_y_ceros_no_se_adivinan(self):
        t = self.leer(MANUF)   # la lista trae esos prefijos: aun así, vacía
        for mac in ('0100.5e10.0022', '0200.5e10.0014', 'ffff.ffff.ffff', '0000.0000.0000'):
            self.assertEqual(t.vendor(mac), '', mac)
        self.assertEqual(t.vendor('0000.0000.0001'), 'Cero Example')

    def test_lineas_que_no_cuentan(self):
        t = self.leer(MANUF + 'texto suelto\n00:00:5B:00/32\tX\tX\n00:00:5A/28\tX\tX\n00:00:59\n00:00\tX\tX\n'
                      '#00:00:58\tX\tX\n00:00:5E\tRepetido\tRepetido\n')
        self.assertEqual(len(t.prefixes), 7)
        for mac in ('0000.5b00.0001', '0000.5a00.0001', '0000.5900.0001', '0000.5800.0001'):
            self.assertEqual(t.vendor(mac), '', mac)
        self.assertEqual(t.vendor('0000.5e10.0013'), 'Alfa Example Networks')

    def test_bom_y_crlf(self):
        t = self.leer(b'\xef\xbb\xbf' + '00:00:5E\tAlfa\tAlfa Example\r\n'.encode())
        self.assertEqual(t.vendor('0000.5e10.0013'), 'Alfa Example')

    def test_sin_archivo(self):
        self.assertIsNone(N.load_manuf(None))
        with self.assertRaises(N.FatalError):
            N.load_manuf(os.path.join(self.raiz, 'no_existe.txt'))

    def test_ejemplo_del_kit(self):
        t = N.load_manuf(os.path.join(RAIZ, 'config', 'manuf.example.txt'))
        self.assertEqual(sorted(b for b, _v in t.prefixes), [24, 28, 36])


class TestValidacion(_Base):
    """CFG-06 (ilegible) y CFG-07 (sin prefijos), en process, check y diagnose."""

    CASOS = (('vacio', b'', 'CFG-07'), ('comentarios', b'# nada\n\n', 'CFG-07'), ('html', b'<html>\n', 'CFG-07'),
             ('utf16', MANUF.encode('utf-16'), 'CFG-06'), ('utf16_sin_marca', MANUF.encode('utf-16-le'), 'CFG-06'),
             ('latin1', '00:00:5E\tA\tCompañía\n'.encode('latin-1'), 'CFG-06'))

    def estado(self):
        ctx = {'L': lambda *a: a, 'excepcion': lambda e: type(e).__name__}
        return [ln for ln in DC.configuracion(self.raiz, ctx) if ln[1] == 'manuf.txt']

    def test_codigos(self):
        self.captura(a=ARP)
        for nombre, datos, codigo in self.CASOS:
            with self.subTest(caso=nombre):
                self.lista(datos)
                with self.assertRaises(ErrorConfig) as cm:
                    O.validar_mapa(os.path.join(self.raiz, 'config'), 'manuf.txt')
                self.assertEqual(cm.exception.codigo, codigo)
                self.assertEqual(self.estado(), [('cfg_motivo', 'manuf.txt', codigo)])
                code, _out, err = self.correr()
                self.assertEqual(code, 1)
                self.assertTrue(err.startswith('ERROR [%s]: config/manuf.txt ' % codigo), err)
                self.assertNotIn('--manuf', err)
                self.assertEqual('Save it as UTF-8 text' in err, codigo == 'CFG-06')
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'output')))   # se detiene antes de procesar

    def test_valido_y_ausente(self):
        self.assertEqual(self.estado(), [('cfg', 'manuf.txt', 'not present')])
        self.lista()
        self.assertEqual(self.estado(), [('cfg', 'manuf.txt', 'valid')])

    def test_check_lo_lista_y_lo_valida(self):
        self.lista()
        code, out, err = self.check()
        self.assertEqual(code, 0, err)
        self.assertIn('Configuration: manuf.txt; ', out)
        self.lista(b'')
        code, _out, err = self.check()
        self.assertEqual(code, 1)
        self.assertIn('ERROR [CFG-07]: config/manuf.txt has no valid prefix', err)

    def check(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = O.comprobar(self.raiz)
        return code, out.getvalue(), err.getvalue()


class TestTablas(_Base):

    def procesar(self):
        code, _out, err = self.correr()
        self.assertIn(code, (0, 2), err)

    def test_columna_al_final(self):
        for t in TABLAS:
            self.assertEqual(N.TABLE_COLUMNS[t][-2:], ['source_ref', 'vendor'])
        self.assertIn('vendor', N.COLUMN_LABELS)

    def test_con_lista(self):
        ruta = self.lista()
        self.captura(a=ARP, b=MACS)
        self.procesar()
        por_ip = {'10.91.1.11': 'Gama Example Sensors', '10.91.1.12': 'Beta Example Devices',
                  '10.91.1.13': 'Alfa Example Networks', '10.91.1.14': '', '10.91.1.15': ''}
        self.assertEqual(dict((r['ip'], r['vendor']) for r in self.tabla('arp')), por_ip)
        self.assertEqual(dict((r['ip'], r['vendor']) for r in self.tabla('ip_inventory') if r['role'] == 'arp'), por_ip)
        self.assertEqual(dict((r['mac'], r['vendor']) for r in self.tabla('mac_table')),
                         {'0000.5e00.5311': 'Gama Example Sensors', '0000.5d10.0021': 'Delta', '0100.5e10.0022': '',
                          '0000.5c10.0023': ''})
        with open(os.path.join(self.corridas()[0], 'export', 'manifest.json'), encoding='utf-8') as fh:
            man = json.load(fh)
        with open(ruta, 'rb') as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(man['manuf'], {'file': 'manuf.txt', 'sha256': sha, 'prefixes': 7})

    def test_sin_lista_columna_vacia(self):
        self.captura(a=ARP, b=MACS)
        self.procesar()
        for t in TABLAS:
            filas = self.tabla(t)
            self.assertTrue(filas, t)
            self.assertEqual(set(r['vendor'] for r in filas), {''}, t)
        with open(os.path.join(self.corridas()[0], 'export', 'manifest.json'), encoding='utf-8') as fh:
            self.assertNotIn('manuf', json.load(fh))

    def test_no_depende_del_nombre_de_los_archivos(self):
        """P-1 y P-2: dos capturas del mismo equipo donde la misma IP cambió de MAC, en los dos órdenes."""
        self.lista()
        otra = [ln.replace('0000.5e00.5311', '0000.5d10.0021') for ln in ARP]
        vistos = []
        for a, b in ((ARP, otra), (otra, ARP)):
            self.captura(a=a, b=b)
            self.procesar()
            vistos.append([sorted((r['ip'], r['mac'], r['vendor']) for r in self.tabla(t))
                           for t in ('arp', 'ip_inventory')])
        self.assertEqual(vistos[0], vistos[1])
        self.assertIn(('10.91.1.11', '0000.5d10.0021', 'Delta'), vistos[0][1])
        self.assertIn(('10.91.1.11', '0000.5e00.5311', 'Gama Example Sensors'), vistos[0][1])


if __name__ == '__main__':
    unittest.main()
