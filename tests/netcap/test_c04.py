# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-04): abreviaturas de interfaz (D-75), tipos de contraseña débiles (D-115), celdas del Excel que no caben
(D-149), acceso a OT y túneles en el programa entero (R-07, R-08), comandos capturados sin lector (D-114, D-132) y show tech-support
de NX-OS (D-66). Solo muestras sintéticas."""

import csv
import io
import os
import re
import sys
import types
import unittest
import xml.etree.ElementTree as ET
import zipfile
from unittest import mock

from tests.netcap import test_p15 as P15, test_pj as PJ
from tests.netcap.test_v150 import N, _Corrida, ios

CONSTANTES = sys.modules['netcap.constantes']
MODELO = sys.modules['netcap.modelo']
FUENTES = sys.modules['netcap.fuentes']
MOTOR = sys.modules['netcap.verificaciones.motor']
REPORTES = sys.modules['netcap.salidas.reportes']
TABLAS = sys.modules['netcap.tablas']
TUNELES = sys.modules['netcap.verificaciones.tuneles']
XLSX = sys.modules['netcap.salidas.xlsx']
NS = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
NUEVAS = {'Se': 'Serial', 'Ser': 'Serial', 'Di': 'Dialer', 'BD': 'BDI', 'BV': 'BVI', 'Mu': 'Multilink', 'AT': 'ATM',
          'Ce': 'Cellular', 'Vi': 'Virtual-Access', 'Vt': 'Virtual-Template'}


def unidades(texto):
    return len(texto.encode('utf-16-le')) // 2


# =============================================================================
# D-75: cada abreviatura y su nombre largo son la misma interfaz
# =============================================================================

class TestAbreviaturas(_Corrida):

    def test_las_del_defecto_estan_en_la_tabla(self):
        for corta, larga in NUEVAS.items():
            self.assertEqual(MODELO.expand_iface(corta + '0/1/0'), larga + '0/1/0')

    def test_cada_abreviatura_con_su_nombre_largo(self):
        """Generada de la tabla: en el orden que lleguen y con cualquier caja, una sola interfaz, con el nombre largo."""
        for corta, larga in CONSTANTES.IFACE_ABBREVIATIONS:
            for resto in ('1', '0/1/0', '0/1/0.100'):
                for escrita in (corta, corta.upper(), corta.capitalize()):
                    for nombres in ((escrita, larga), (larga, escrita)):
                        dev = MODELO.DeviceData()
                        for n in nombres:
                            dev.iface(n + resto)
                        self.assertEqual(len(dev.ifaces), 1, (nombres, resto, list(dev.ifaces)))
                        self.assertEqual(next(iter(dev.ifaces)), re.sub('^management', 'mgmt', (larga + resto).lower()))

    def test_ninguna_abreviatura_nombra_dos_interfaces(self):
        vistas = {}
        for corta, larga in CONSTANTES.IFACE_ABBREVIATIONS:
            self.assertEqual(vistas.setdefault(corta, larga), larga, corta)

    def test_la_caida_queda_en_la_interfaz_que_tiene_la_ip(self):
        """De punta a punta con cada una: la dirección de la configuración, el estado de la salida abreviada y ST-03."""
        cortas = [(c, n) for c, n in sorted(NUEVAS.items()) if len(c) == 2]
        cuerpo, salida = [], ['lab-rt-04#show interfaces description',
                              'Interface                      Status         Protocol Description']
        for i, (corta, larga) in enumerate(cortas, 1):
            cuerpo += ['interface %s%d' % (larga, i), ' description ENLACE %d' % i,
                       ' ip address 10.71.%d.1 255.255.255.0' % i, '!']
            salida.append('%-31s%-15s%-9s%s' % ('%s%d' % (corta, i), 'down', 'down', 'ENLACE %d' % i))
        run = self.corrida({'rt.txt': ios('lab-rt-04', 'show running-config', cuerpo) + salida + ['lab-rt-04#']})
        filas = dict((r['interface'], r) for r in run.tables['interfaces'])
        self.assertEqual(sorted(filas), sorted('%s%d' % (n, i) for i, (_c, n) in enumerate(cortas, 1)))
        caidas = [f['object'] for f in self.hallazgos(run, 'lab-rt-04', 'ST-03')]
        for i, (_corta, larga) in enumerate(cortas, 1):
            fila = filas['%s%d' % (larga, i)]
            self.assertEqual((fila['ipv4'], fila['oper_status']), ('10.71.%d.1' % i, 'down'))
            # C-08: Virtual-Access y Virtual-Template están abajo sin que sea una falla: no dan ST-03
            self.assertEqual(any('%s%d' % (larga, i) in o for o in caidas), not larga.startswith('Virtual-'), (larga, caidas))


# =============================================================================
# D-115: secret 4 y password 6 son almacenamiento débil
# =============================================================================

class TestTiposDebiles(_Corrida):

    def test_cada_tipo_con_su_resultado(self):
        casos = [('username op privilege 15 secret 4 %s' % ('k' * 43), 'type_4=1'),
                 ('enable secret 4 %s' % ('k' * 43), 'type_4=1'),
                 ('username op privilege 15 password 6 QWERTYUIOPASDFGH', 'type_6=1'),
                 ('username op password 7 0011223344', 'type_7=1'),
                 ('username op secret 8 $8$%s$%s' % ('a' * 14, 'b' * 43), ''),
                 ('username op secret 9 $9$%s$%s' % ('a' * 14, 'b' * 43), '')]
        run = self.corrida(dict(('sw%d.txt' % i, ios('lab-sw-%d' % i, 'show running-config', [linea, '!']) +
                                 ['lab-sw-%d#' % i]) for i, (linea, _tipo) in enumerate(casos)))
        for i, (linea, tipo) in enumerate(casos):
            hallazgos = self.hallazgos(run, 'lab-sw-%d' % i, 'MG-07')
            self.assertEqual(self.cobertura(run, 'lab-sw-%d' % i, 'MG-07'), ('yes', 'evaluated'))
            self.assertEqual(len(hallazgos), 1 if tipo else 0, linea[:40])
            if tipo:
                self.assertEqual(hallazgos[0]['severity'], 'medium')
                self.assertIn(tipo, hallazgos[0]['description'])


# =============================================================================
# D-149: ninguna celda del Excel pasa de 32 767 letras, y se dice
# =============================================================================

class TestCeldaDelExcel(_Corrida):

    LISTA = ';'.join('host 198.51.100.%d' % (i % 250 + 1) for i in range(3000))

    def test_lo_que_cabe_no_cambia(self):
        for n in (0, 1, 16383, 16384, 32766, 32767):
            texto = 'x' * n
            self.assertIs(XLSX._fit_cell(texto), texto)

    def test_el_limite_y_la_cuenta(self):
        """Con separador, sin él y con letras que en UTF-16 ocupan dos lugares, que es como cuenta Excel."""
        for texto in ('x' * 32768, 'x' * 40000, self.LISTA, 'a, b' * 20000, '\U0001F512' * 16384,
                      'x' + '\U0001F512' * 30000, 'x' * 32000 + ';' + 'y' * 9000):
            corta = XLSX._fit_cell(texto)
            self.assertLessEqual(unidades(corta), XLSX.XLSX_MAX_CELL)
            queda, faltan = re.match(r'(?s)^(.*) … \[cut: (\d+) characters; see the CSV\]$', corta).groups()
            self.assertTrue(texto.startswith(queda))
            self.assertEqual(len(queda) + int(faltan), len(texto))
            self.assertGreater(unidades(queda), XLSX.XLSX_MAX_CELL - XLSX.XLSX_CUT_BACK - 100)

    def test_no_deja_un_elemento_a_medias(self):
        """Media dirección se leería como otra: el corte cae siempre entre dos elementos."""
        elementos = set(self.LISTA.split(';'))
        for relleno in range(25):
            queda = XLSX._fit_cell('z' * relleno + ';' + self.LISTA).split(' … [cut: ')[0]
            self.assertLessEqual(set(queda.split(';')[1:]), elementos)

    def libro(self, run):
        """{hoja: [texto de cada celda]} del Excel del paquete."""
        exp = os.path.join(run.opts.output, 'export')
        nombre = next(n for n in os.listdir(exp) if n.endswith('.xlsx'))
        with zipfile.ZipFile(os.path.join(exp, nombre)) as zf:
            hojas = [h.get('name') for h in ET.fromstring(zf.read('xl/workbook.xml')).iter(NS + 'sheet')]
            return dict((h, [t.text or '' for t in ET.fromstring(zf.read('xl/worksheets/sheet%d.xml' % i)).iter(NS + 't')])
                        for i, h in enumerate(hojas, 1))

    def grupo(self, equipos):
        """Un ASA con un object-group de tantos equipos: su columna members es una sola celda."""
        return (['lab-fw-04# show running-config', ': Saved', ':', 'ASA Version 9.12(4)', '!', 'hostname lab-fw-04', '!',
                 'object-group network GRUPO'] +
                [' network-object host 10.%d.%d.%d' % (72 + i // 62500, i // 250 % 250, i % 250 + 1) for i in range(equipos)] +
                [': end', 'lab-fw-04# '])

    def test_el_paquete_con_una_celda_que_no_cabe(self):
        run = self.corrida({'fw.txt': self.grupo(4000)})
        libro = self.libro(run)
        self.assertLessEqual(max(unidades(t) for ts in libro.values() for t in ts), XLSX.XLSX_MAX_CELL)
        cortadas = [(h, t) for h, ts in libro.items() for t in ts if t.endswith('characters; see the CSV]')]
        self.assertEqual([h for h, _t in cortadas], ['Objects'])
        with open(os.path.join(run.opts.output, 'export', 'tables', 'objects.csv'), encoding='utf-8-sig', newline='') as fh:
            csv.field_size_limit(2 ** 31 - 1)
            entera = max((r['members'] for r in csv.DictReader(fh)), key=len)
        self.assertIn('10.72.15.250', entera)   # el CSV sigue completo
        queda = cortadas[0][1].split(' … [cut: ')[0]
        self.assertTrue(entera.startswith(queda))
        avisos = [x for x in run.logs if 'Excel limit' in x]
        self.assertEqual(avisos, ['WARNING: Excel workbook: 1 cell(s) over the Excel limit of 32,767 characters were cut '
                                  '(sheets: Objects 1); the full text is in the CSV files of tables/'])
        with open(os.path.join(run.opts.output, 'local_only', 'run.log'), encoding='utf-8') as fh:
            self.assertIn(avisos[0], fh.read())
        self.assertEqual(run.exit_code, 2)

    def test_sin_celdas_largas_no_hay_aviso(self):
        run = self.corrida({'fw.txt': self.grupo(20)})
        self.assertEqual([x for x in run.logs if 'Excel' in x], [])
        self.assertFalse(any('see the CSV]' in t for ts in self.libro(run).values() for t in ts))

    def test_se_corta_despues_de_tapar(self):
        """Un secreto o una IP que cruza el límite no queda a medias a la vista: primero se tapa y luego se corta."""
        class Seudonimo(object):
            @staticmethod
            def apply(texto):
                return texto.replace('198.51.100.77', 'IP-abcdef')
        limpia = lambda t: t.replace('Secreto-Sintetico', '<REDACTED:password>')   # noqa: E731
        for antes in range(32680, 32770):
            for valor, malo in (('Secreto-Sintetico', 'Secr'), ('198.51.100.77', '198.')):
                w = XLSX.XlsxWriter(Seudonimo, scrub_cell=limpia)
                w.sheet('Hoja', ['members'], [{'members': 'x' * antes + valor + 'y' * 500}])
                self.assertEqual(dict(w.cut), {'Hoja': 1})
                with zipfile.ZipFile(io.BytesIO(w.close('t', '2026-01-01T00:00:00Z'))) as zf:
                    self.assertNotIn(malo, zf.read('xl/worksheets/sheet1.xml').decode('utf-8'))

    def test_la_portada_y_los_vinculos_pasan_por_el_mismo_corte(self):
        """_text sirve a la portada y al texto de los vínculos (enganche de C-05)."""
        self.assertLessEqual(unidades(XLSX.XlsxWriter()._text('x' * 50000)), XLSX.XLSX_MAX_CELL)
        self.assertEqual(XLSX.XlsxWriter()._text(''), '')



# =============================================================================
# R-08: FW-13 y FW-14 en el programa entero
# =============================================================================

class TestAccesoOT(P15._OT):

    def test_protocolo_que_no_se_leyo(self):
        """Nunca en silencio: cobertura en parte, con el nombre de la regla."""
        for check, regla in (('FW-13', 'IT_IN permit xqz-raro %s %s' % (P15.IT, P15.OT)),
                             ('FW-14', 'OT_IN permit xqz-raro %s any' % P15.OT)):
            with self.subTest(check=check):
                cobertura, items = self.reglas(regla, check=check)
                self.assertEqual(items, [])
                self.assertEqual(cobertura, P15.parcial(regla.split()[0] + ' line 1'))

    def test_acl_sin_aplicar_va_detras(self):
        """unapplied_acls (D-12) mira la cobertura que deja ot_access: tiene que ir después, con las mismas vistas."""
        orden = []
        ot = MOTOR.CheckEngine.ot_access

        def primero(eng, dev, views):
            orden.append(('ot_access', len(views)))
            ot(eng, dev, views)

        with mock.patch.object(MOTOR.CheckEngine, 'ot_access', primero), \
                mock.patch.object(MOTOR.CheckEngine, 'unapplied_acls', lambda eng, dev, views: orden.append(('unapplied', len(views))),
                                  create=True):
            self.reglas('IT_IN permit tcp %s %s eq 3389' % (P15.IT, P15.OT))
        self.assertEqual(orden[-2:], [('ot_access', 1), ('unapplied', 1)])

    def test_entre_dos_listas_que_se_contradicen(self):
        """Sin saber cuál es posterior vale la que enseña más hallazgos, y FW-13 cuenta."""
        abierta = P15.config('IT_IN permit tcp %s %s eq 3389' % (P15.IT, P15.OT))
        cerrada = P15.config('IT_IN permit tcp %s %s eq 443' % (P15.IT, P15.OT))   # lo demás, igual
        for a, b in ((abierta, cerrada), (cerrada, abierta)):
            run = self.correr({'a.txt': a, 'b.txt': b}, P15.ZONAS, P15.REDES)
            self.assertEqual(len(self.hallazgos(run, P15.FW, 'FW-13')), 1)


# =============================================================================
# R-07: el mensaje de consola con la línea del túnel pegada, y la ruta 'tunneled' de ASA
# =============================================================================

MENSAJE = '*Nov 26 08:00:01.123: %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.1.1.5)'


class TestTuneles(PJ._Tuneles):

    def test_linea_pegada_a_un_mensaje(self):
        """El programa quita el mensaje entero, con lo que lleva detrás: el túnel nunca se da por sin cifrar."""
        for i in (0, 1, 2, 8, len(' tunnel protection ')):
            with self.subTest(corte=i):
                partes = [x for x in (PJ.PROT[:i].rstrip(), MENSAJE + PJ.PROT[i:]) if x]
                self.assertEqual(self.protegido(PJ.ios(*PJ.tunel(*partes)))[0], 'unknown')
                self.assertEqual(self.hallazgos_, [])
        for linea in (' crypto map CMAP', ' shutdown'):
            with self.subTest(linea=linea):
                lineas = PJ.ios(*PJ.tunel(), wan=[MENSAJE + linea]) if 'crypto' in linea else PJ.ios(*PJ.tunel(MENSAJE + linea))
                self.assertEqual(self.protegido(lineas)[0], 'unknown')

    def test_mensaje_solo(self):
        self.assertEqual(self.protegido(PJ.ios(*PJ.tunel(MENSAJE)))[0], 'no')
        self.assertEqual(len(self.hallazgos_), 1)

    def test_lo_que_trae_el_mensaje_no_se_copia(self):
        self.evaluar(PJ.ios(*PJ.tunel(MENSAJE + ' tunnel protection ipsec profile CANARIO-77')))
        self.assertNotIn('CANARIO-77', repr(self.cob) + repr(self.hallazgos_) + repr(self.filas))
        lineas = TUNELES._con_mensajes(self.run_, self.dev.config_blocks[0])['lines']
        self.assertIn(TUNELES.MENSAJE, [t for _n, t in lineas])
        self.assertNotIn('CANARIO-77', repr(lineas))


class TestTunelesEnLlaves(unittest.TestCase):

    def test_se_leen_las_lineas_de_la_fuente(self):
        """Un par IPsec sin otro nodo detrás está entero si se ve dónde cierran sus llaves: las líneas 'set' no lo dicen."""
        par = [PJ.PAR % PJ.DEST + x for x in ('authentication mode pre-shared-secret', 'local-address 203.0.113.2', 'tunnel 1 esp-group E')]
        fuente = list(enumerate(PJ.edgeos(*par, cierre=(), llaves=True)[1:-1], 2))
        cb = {'file': 'e.txt', 'cmd': 'show configuration', 'family': 'edgeos', 'complete': True, 'closed': True,
              'lines': TUNELES._edgeos_braces_to_set(fuente)}
        self.assertFalse(TUNELES._leer_edgeos(cb)['vpn']['pares'][PJ.DEST]['entero'])
        self.assertTrue(TUNELES._leer_edgeos(dict(cb, source_lines=fuente))['vpn']['pares'][PJ.DEST]['entero'])


class TestRutasDeRT04(PJ._Mapas):

    def test_sin_tuneles_no_hacen_falta(self):
        """Con la configuración entera y ningún túnel, una tabla de rutas cortada no deja RT-04 en parte; con uno, sí."""
        rutas = [PJ.HOST + '#show ip route', 'S        10.95.0.0/16 [1/0] via 203.0.113.9', ' --More-- ']
        for tunel, espera in (([], ('yes', 'evaluated')), (PJ.tunel(PJ.PROT), ('no', 'partly evaluated: show ip route: cut'))):
            with self.subTest(tunel=bool(tunel)):
                run = self.correr({'a.txt': PJ.ios(*tunel) + rutas}, PJ.ZONAS)
                self.assertEqual(self.cobertura(run, PJ.HOST, 'RT-04'), espera)

    def test_como_se_escribe_un_tunel(self):
        for linea, hay in (('interface Tunnel0', 1), ('interface tunnel 5', 1), ('set interfaces tunnel tun0 mtu 1400', 1),
                           ('    tunnel tun0 {', 1), ('tunnel-group X type ipsec-l2l', 0), ('interface GigabitEthernet0/1', 0)):
            self.assertEqual(bool(FUENTES._TUNEL_RE.match(linea.strip())), bool(hay), linea)


class TestRutaTunneled(unittest.TestCase):
    """La ruta 'tunneled' de ASA solo lleva lo que sale de los túneles: no es la salida del equipo."""

    @staticmethod
    def ruta(tabla, interfaz='inside', salto='10.1.1.1'):
        return {'prefix': '0.0.0.0', 'prefix_len': 0, 'table': tabla, 'interface': interfaz, 'next_hop': salto, 'protocol': 'static',
                'code': 'S*', 'data_source': 'show'}

    def equipo(self, *rutas):
        return types.SimpleNamespace(routes=list(rutas), commands=[], platform='cisco_asa', flags=set(), config_blocks=[],
                                     config_scope=lambda: '')

    def test_no_basta_para_la_salida(self):
        for check in FUENTES.SOLO_SALIDA:
            with mock.patch.object(FUENTES, 'SOLO_EN', {}):
                self.assertIn('routes', FUENTES.necesarias(self.equipo(self.ruta('tunneled')), check))
                self.assertNotIn('routes', FUENTES.necesarias(self.equipo(self.ruta('tunneled'), self.ruta('global')), check))

    def test_no_lleva_un_tunel(self):
        rutas = TUNELES._Rutas(self.equipo(self.ruta('tunneled'), self.ruta('global', 'outside', '198.51.100.1')))
        self.assertEqual([r['interface'] for r in rutas.hacia('203.0.113.9', '')], ['outside'])
        self.assertEqual(TUNELES._Rutas(self.equipo(self.ruta('tunneled'))).hacia('203.0.113.9', ''), [])


NX = ['Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(8)', 'cisco Nexus9000 C93180YC-FX Chassis']
NX_CONFIG = ['!Command: show running-config', 'version 9.3(8) Bios:version', 'hostname lab-nx-04', 'feature telnet', 'line vty', '']


class TestPrograma(_Corrida):
    """Lo demás del catálogo y de los reportes, con el programa entero."""

    def aviso(self, run):
        return [x for x in run.logs if 'fewer than two sections' in x]

    def test_ruta_tunneled_en_el_reporte(self):
        run = self.corrida({'rt.txt': ios('lab-rt-05', 'show running-config', [
            'interface GigabitEthernet0/1', ' ip address 10.71.1.1 255.255.255.0', '!']) + ['lab-rt-05#']})
        dev, tablas = run.registry['lab-rt-05'], dict(run.tables)
        fila = dict((c, '') for c in N.TABLE_COLUMNS['routes'])
        fila.update(device_id='lab-rt-05', prefix='0.0.0.0', prefix_len=0, code='S*', protocol='static')
        tablas['routes'] = [dict(fila, next_hop='10.71.1.9', table='tunneled'), dict(fila, next_hop='198.51.100.1', table='global')]
        self.assertIn('\nDefault route: S* via 198.51.100.1 (static, table global)\n', REPORTES.report_device(run, dev, tablas))
        del tablas['routes'][1]
        self.assertIn('\nDefault route: not captured.\n', REPORTES.report_device(run, dev, tablas))

    # --- D-66 ---
    def tech(self, *secciones, **kw):
        """Una captura de NX-OS con su show tech-support: cada sección es (título, líneas)."""
        lineas = ['lab-nx-04# show tech-support' + kw.get('filtro', ''), '']
        for titulo, cuerpo in secciones:
            lineas += ([kw.get('forma', '`%s`') % titulo] if titulo else []) + list(cuerpo)
        run = self.corrida({'nx.txt': lineas + ['lab-nx-04# '] + list(kw.get('detras', ()))}, kw.get('sub', 'in'))
        return run, [(c['command'], c['status']) for c in run.registry['lab-nx-04'].commands]

    def test_tech_de_nxos_se_separa(self):
        run, cmds = self.tech(('show version', NX), ('show running-config', NX_CONFIG), ('show clock detail', ['']))
        self.assertEqual([c for c, _s in cmds][:3], ['show tech-support', 'show version', 'show running-config'])
        self.assertEqual(len(self.hallazgos(run, 'lab-nx-04', 'MG-01')), 1)
        self.assertEqual(self.aviso(run), [])

    def test_tech_con_menos_de_dos_secciones(self):
        """Una sola sección con lector no basta para dar por conocido el formato, ni los comandos que se teclearon después."""
        detras = ['lab-nx-04# show version'] + NX + ['lab-nx-04# show interface brief', '', 'lab-nx-04# ']
        for n, (secciones, kw) in enumerate((
                ([('show version', NX)], {}),
                ([('show version', NX), ('show zzz', ['texto'])], {'detras': detras}),
                ([('', NX + NX_CONFIG)], {}), ([('', NX + NX_CONFIG)], {'detras': detras}))):
            with self.subTest(n=n):
                run, _cmds = self.tech(*secciones, sub='t%d' % n, **kw)
                self.assertEqual(len(self.aviso(run)), 1)
                self.assertGreater(run.warnings, 0)
                cob = self.cobertura(run, 'lab-nx-04', 'MG-01')
                self.assertEqual(cob[0], 'no')
                self.assertTrue(cob[1].endswith('; captured but not read: show tech-support'), cob)
                self.assertEqual(self.cobertura(run, 'lab-nx-04', 'MG-08'), ('no', 'only EdgeOS/VyOS with show configuration commands'))

    def test_tech_sin_aviso(self):
        """Los guiones de siempre, una salida que se mandó a un archivo o una que no trae nada."""
        for n, (secciones, kw) in enumerate((
                ([('show version', NX)], {'forma': '------------------ %s ------------------'}),
                ([('', NX + NX_CONFIG)], {'filtro': ' > bootflash:tech.txt'}), ([('', [])], {}))):
            with self.subTest(n=n):
                run, _cmds = self.tech(*secciones, sub='s%d' % n, **kw)
                self.assertEqual(self.aviso(run), [])
                self.assertNotIn('captured but not read', repr(run.tables['checks_coverage']))

    # --- D-114 y D-132 ---
    def test_comando_capturado_sin_lector(self):
        """El motivo de una verificación sin evaluar lo nombra; el de una evaluada no cambia, y sin C-12 tampoco."""
        captura = {'sw.txt': ['lab-sw-06#show clock', '*09:10:11.222 UTC Tue Dec 1 2026', 'lab-sw-06#']}
        unidas = '; captured but not read: show ip bgp vpnv4 all summary, show ntp'

        def sin_lector(dev, check):
            return ['show ip bgp vpnv4 all summary', 'show ntp'] if check in ('ST-01', 'MG-11') else []

        with mock.patch.object(MOTOR, 'capturados_sin_lector', sin_lector):
            con = self.corrida(captura, 'con')
        with mock.patch.object(MOTOR, 'capturados_sin_lector', lambda dev, check: []):
            sin = self.corrida(captura, 'sin')
        antes, ahora = [dict((c['check'], (c['evaluated'], c['reason'])) for c in r.tables['checks_coverage']) for r in (sin, con)]
        cambian = dict((k, ahora[k]) for k in ahora if ahora[k] != antes[k])
        self.assertEqual(antes['MG-11'][0], 'yes')
        self.assertEqual(cambian, {'ST-01': ('no', 'no OSPF/BGP neighbors captured' + unidas)})

    def test_lo_que_ya_se_nombro_no_se_repite(self):
        """'show ntp' no es 'show ntp associations'; una salida que settle ya nombró no va dos veces; y el motivo del filtro queda
        entero, porque con él se pide el comando que falta."""
        dev = types.SimpleNamespace(device_id='a', commands=[], config_blocks=[])
        for motivo, espera in (('no NTP servers (show ntp associations)', '; captured but not read: show ntp'),
                               ('partly evaluated: show ntp: cut', ''), ('partly evaluated: show ntp status: cut', '; captured but not read: show ntp'),
                               ('only IOS', '; captured but not read: show ntp'), (MOTOR.MOTIVO_FILTRO, '')):
            eng = MOTOR.CheckEngine(types.SimpleNamespace(files=[]))
            eng.cover('a', 'MG-05', False, motivo)
            with mock.patch.object(MOTOR, 'capturados_sin_lector', lambda dev, check: ['show ntp']):
                eng.say_unread([dev])
            self.assertEqual(eng.coverage[0]['reason'], motivo + espera)

    # --- MG-03, MG-07 y la tabla mgmt_plane ---
    def test_titulos(self):
        self.assertEqual(N.CHECKS['MG-03'][0], 'Unencrypted HTTP server enabled')
        self.assertEqual(N.CHECKS['MG-07'][0], 'Credentials in cleartext, reversible or weakly hashed (MD5 or type 4)')

    def test_estado_del_servidor_http(self):
        """Con la configuración entera no hace falta; sin ella, la salida cortada se nombra."""
        self.assertNotIn('parse_http_server_status', FUENTES.SIN_VERIFICACION)
        cortada = ['lab-rt-07#show ip http server status', 'HTTP server status: Enabled', ' --More-- ']
        entera = ios('lab-rt-07', 'show running-config', ['no ip http server'])
        run = self.corrida({'rt.txt': entera + cortada}, 'a')
        self.assertEqual(self.cobertura(run, 'lab-rt-07', 'MG-03'), ('yes', 'evaluated'))
        version = ['lab-rt-07#show version', 'Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M3, RELEASE SOFTWARE (fc2)']
        run = self.corrida({'rt.txt': version + cortada}, 'b')
        si, motivo = self.cobertura(run, 'lab-rt-07', 'MG-03')
        self.assertEqual(si, 'no')
        self.assertIn('show ip http server status: cut', motivo)

    def test_mgmt_plane_no_afirma_lo_que_no_se_ve(self):
        """Una configuración sin marca de final, o una parte de ella, no prueba que algo falte."""
        cuerpo = ['interface Vlan10', ' ip address 10.71.1.1 255.255.255.0', '!']
        entera = ios('lab-sw-08', 'show running-config', cuerpo)
        for n, (lineas, espera) in enumerate(((entera, 'yes'), ([x for x in entera if x != 'end'], 'no'))):
            run = self.corrida({'sw.txt': lineas + ['lab-sw-08#']}, 'm%d' % n)
            filas = dict((r['item'], (r['value_sanitized'], r['evaluated'])) for r in run.tables['mgmt_plane'])
            for item in ('http_access', 'http_server', 'snmp', 'ntp', 'aaa', 'timezone', 'password_storage'):
                with self.subTest(n=n, item=item):
                    self.assertEqual(filas[item][1], espera)
                    self.assertEqual(filas[item][0] == '(not configured)', espera == 'yes')

    def test_mgmt_plane_con_la_sintaxis_de_vyos_1_4(self):
        """El NTP y el registro van en otros nodos, que no se leen (D-112): no se dice que falten. Lo demás sigue igual."""
        lineas = PJ.edgeos()
        lineas = [x for x in lineas if ' ntp ' not in x and ' syslog ' not in x]
        filas = {}
        for n, nueva in enumerate(((), ('MG-05', 'MG-06'))):
            with mock.patch.object(TABLAS, 'sin_lector', lambda dev: nueva):
                run = self.corrida({'er.txt': lineas}, 'v%d' % n)
            filas[n] = dict((r['item'], (r['value_sanitized'], r['evaluated'])) for r in run.tables['mgmt_plane'])
        for item in filas[0]:
            espera = ('no', False) if item in ('ntp', 'logging_host') else (filas[0][item][1], filas[0][item][0] == '(not configured)')
            self.assertEqual((filas[1][item][1], filas[1][item][0] == '(not configured)'), espera, item)
        self.assertEqual([filas[0][x] for x in ('ntp', 'logging_host')], [('(not configured)', 'yes')] * 2)

    # --- fuentes.FUNCIONES ---
    def test_tunnel_protection_declara_ipsec(self):
        def equipo(*lineas):
            return types.SimpleNamespace(config_blocks=[{'lines': list(enumerate(lineas, 1))}])
        self.assertEqual(FUENTES.funciones(equipo('interface Tunnel0', ' tunnel protection ipsec profile P')), {'ipsec'})
        self.assertEqual(FUENTES.funciones(equipo('interface Tunnel0', ' tunnel source Loopback0')), set())

    # --- D-79 y D-150 ---
    def test_configs_sanitized_usa_las_lineas_de_la_fuente(self):
        cb = {'file': 'e.txt', 'start': 1, 'end': 4, 'cmd': 'show configuration', 'complete': True, 'family': 'edgeos',
              'lines': [(2, 'set system host-name x')]}
        for fuente, espera in (([(2, 'system {'), (3, '    host-name x'), (4, '}')], ['system {', '    host-name x', '}']),
                               (None, ['set system host-name x'])):
            dev = MODELO.DeviceData()
            dev.device_id = 'er'
            dev.config_blocks = [dict(cb, source_lines=fuente) if fuente else cb]
            texto = REPORTES.config_sanitized_files(dev)[0][1]
            self.assertEqual(texto.splitlines()[1:], espera)

    def test_el_leeme_manda_al_excel(self):
        run = self.corrida({'rt.txt': ios('lab-rt-09', 'show running-config', []) + ['lab-rt-09#']})
        with open(os.path.join(run.opts.output, 'export', '00_README_REVIEW.md'), encoding='utf-8') as fh:
            texto = fh.read()
        self.assertIn('1. Open the Excel workbook `netcap_<date>.xlsx` and search every sheet for: `password`', texto)
        self.assertIn('do not review them in Excel, which changes some values', texto)
        self.assertNotIn('Open the CSV files', texto)


if __name__ == '__main__':
    unittest.main()
