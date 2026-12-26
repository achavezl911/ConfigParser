# -*- coding: utf-8 -*-
"""EN-Q2 (1.6.1): textos sueltos que seguían en español en el paquete, uno por uno, con un caso sintético mínimo que los
hace salir en un archivo de export/. Los que no se pueden provocar por la entrada normal se prueban en su función y su
prueba lo dice. También --diff contra un paquete con esos valores de la 1.6.0.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import contextlib
import csv
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import fmc_acp as F  # noqa: E402
from motor import netcap_parser as N  # noqa: E402
from motor.manejador_acp import ManejadorACP  # noqa: E402
from motor.netcap import comparacion  # noqa: E402
from motor.netcap.parsers import registro  # noqa: E402
from motor.netcap.politicas.acp import _acp_device_id  # noqa: E402

ACP_TEXTOS = os.path.join(HERE, 'acp', 'fixture', 'acp_textos.pdf')   # generar_fixture_textos.py
MUESTRAS = os.path.join(HERE, 'netcap', 'samples', 'inputs')
LARGO = 'NET ' + ' '.join('LAB-SEGMENT-%02d' % i for i in range(1, 9))
XREF = 'Unreadable cross-reference table (xref) (%s); it was rebuilt by scanning the file.'

CAPTURAS = {
    'rancid.txt': ['!RANCID-CONTENT-TYPE: labtype', '!', 'hostname lab-sw-71', '!', 'interface Vlan10',
                   ' ip address 10.71.0.1 255.255.255.0', '!', 'end'],
    'ios.txt': ['lab-ios-01#show ip bgp neighbors advertised-routes', '                                 ^',
                "% Invalid input detected at '^' marker.", '',
                'lab-ios-01#show ip arp', 'Protocol  Address          Age (min)  Hardware Addr   Type   Interface',
                'Internet  10.60.0.99               0   Incomplete      ARPA',
                'lab-ios-01#show redundancy', 'Current Processor Information :', 'Redundancy Mode (Operational) = sso',
                'Current Software state = ACTIVE',
                'lab-ios-01#show interfaces trunk',
                'Port        Mode             Encapsulation  Status        Native vlan',
                'Gi1/0/1     on               802.1q         trunking      1', '',
                'Port        Vlans allowed on trunk', 'Gi1/0/1     10,20',
                'lab-ios-01#show running-config', 'Building configuration...', '!', 'hostname lab-ios-01', '!',
                'username labadmin privilege 15 password 0 Zx9-Clave-77', '!', 'end', 'lab-ios-01#'],
    'asa.txt': ['lab-asa-09# show arp', '\toutside 192.0.2.7 0011.2233.4455 permanent',
                '\toutside 192.0.2.8 incomplete', 'lab-asa-09# '],
    'nxos.txt': ['lab-nx-01# show vpc', 'vPC domain id                     : 10',
                 'Peer status                       : peer adjacency formed ok', 'lab-nx-01# '],
    'os9.txt': ['lab-os9-01#show vlt brief', ' Domain ID:                 1', ' Role:                      Primary',
                ' VLT Peer Status:           Up', 'lab-os9-01#'],
    'ros.txt': ['[admin@lab-ros-01] > /interface vlan print', 'Flags: X - disabled, R - running',
                ' #   NAME      MTU ARP      VLAN-ID INTERFACE', ' 0 R vlan30   1500 enabled       30 ether1',
                ' 1 X vlan40   1500 enabled       40 ether1', '[admin@lab-ros-01] > /snmp community print detail',
                ' 0 *  name="lab-Comm-77" addresses=::/0 security=none read-access=yes write-access=no',
                ' 1    name="lab-Comm-78" addresses=::/0 security=private read-access=yes write-access=no',
                '[admin@lab-ros-01] > '],
    'ros2.txt': ['[admin@lab-ros-02] > /export', '# software id = LAB0-0001', '/interface vlan',
                 'add interface=ether1 name=vlan50 vlan-id=50', 'add disabled=yes interface=ether1 name=vlan60 vlan-id=60',
                 '/system identity', 'set name=lab-ros-02', '[admin@lab-ros-02] > '],
    # LSA de router hacia una red de tránsito sin su LSA de red: la arista usa la IP del DR
    'ospf.txt': ['lab-ospf-r1#show ip ospf database router', '',
                 '            OSPF Router with ID (10.255.1.1) (Process ID 1)', '',
                 '                Router Link States (Area 0)', '', '  LS age: 300', '  LS Type: Router Links',
                 '  Link State ID: 10.255.1.1', '  Advertising Router: 10.255.1.1', '  LS Seq Number: 80000011',
                 '  Number of Links: 1', '', '    Link connected to: a Transit Network',
                 '     (Link ID) Designated Router address: 10.10.0.1',
                 '     (Link Data) Router Interface address: 10.10.0.1', '       TOS 0 Metrics: 1', '', 'lab-ospf-r1#'],
}


def _leer(*ruta):
    with open(os.path.join(*ruta), encoding='utf-8-sig', newline='') as fh:
        return fh.read()


def _cadenas(xlsx):
    with zipfile.ZipFile(xlsx) as z:
        sst = z.read('xl/sharedStrings.xml').decode('utf-8')
    return [s.replace('&quot;', '"') for s in re.findall(r'<t xml:space="preserve">(.*?)</t>', sst, re.S)]


class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='textos_')
        cls.addClassCleanup(shutil.rmtree, cls.tmp, ignore_errors=True)

    @classmethod
    def correr(cls, nombre, archivos, **kw):
        """Corre el pipeline sobre {nombre: líneas o bytes}; devuelve (run, carpeta export/)."""
        entrada = os.path.join(cls.tmp, nombre + '_in')
        os.makedirs(entrada)
        for n, datos in archivos.items():
            with open(os.path.join(entrada, n), 'wb') as fh:
                fh.write(datos if isinstance(datos, bytes) else ('\n'.join(datos) + '\n').encode('utf-8'))
        salida = os.path.join(cls.tmp, nombre)
        run = N.run_pipeline(N.Options([entrada], salida, quiet=True, **kw))
        return run, os.path.join(salida, 'export')

    def tabla(self, export, nombre):
        return list(csv.DictReader(io.StringIO(_leer(export, 'tables', nombre + '.csv'))))


def _danar(datos):
    """{nombre de archivo: (PDF con la tabla xref dañada, texto esperado)}."""
    xref = datos.rfind(b'\nxref\n') + 1
    inicio = datos.rfind(b'startxref')
    numero = re.compile(rb'\d+').search(datos, inicio)
    assert int(numero.group(0)) == xref
    cuenta = re.compile(rb'xref\s+0 (?=\d)').match(datos, xref).end()
    entrada = re.compile(rb'\d{10} \d{5} f').search(datos, xref)

    def con(i, viejo, nuevo):
        assert datos[i:i + len(viejo)] == viejo
        return datos[:i] + nuevo + datos[i + len(viejo):]
    trailer = datos.rfind(b'trailer')
    return {
        'xref_a.pdf': (datos.replace(b'startxref', b'startxxxx'), 'no "startxref" found'),
        'xref_b.pdf': (con(numero.start(), numero.group(0), b'%d' % (xref + 5)), 'non-classic xref at %d' % (xref + 5)),
        'xref_c.pdf': (con(cuenta, datos[cuenta:cuenta + 1], b'x'), 'corrupt xref'),
        'xref_d.pdf': (con(entrada.end() - 1, b'f', b'x'), 'invalid xref entry'),
        'xref_e.pdf': (con(trailer, b'trailer', b'trailer 7 '), 'invalid trailer'),
    }


class TestAcp(_Base):
    """Excel de la ACP (export/acp/), por el manejador de la corrida normal."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with open(ACP_TEXTOS, 'rb') as fh:
            datos = fh.read()
        cls.danados = _danar(datos)
        archivos = dict((n, d) for n, (d, _t) in cls.danados.items())
        archivos['acp_textos.pdf'] = datos
        cls.run_, cls.export = cls.correr('acp', archivos, external_handlers={'.pdf': ManejadorACP()})
        cls.libro = os.path.join(cls.export, 'acp', 'acp_textos.xlsx')
        cls.textos = _cadenas(cls.libro)

    def test_tipo_de_grupo(self):
        self.assertIn('Group of Network (inferred)', self.textos)
        self.assertIn('Group (type not determined)', self.textos)

    def test_lineas_unidas(self):
        t = [x for x in self.textos if x.startswith('Values the PDF split')]
        self.assertEqual(len(t), 1)
        self.assertTrue(t[0].endswith('2. rule 1, Source Networks: "%s"; object GRP-WRAPPED: "%s"' % (LARGO, LARGO)), t)

    def test_lineas_ambiguas_de_un_objeto(self):
        self.assertEqual(len([x for x in self.textos if x.startswith('object ZONE-LAB: the lines "LAB fragment-01 ')]), 1)

    def test_nombres_sin_objeto(self):
        self.assertTrue([x for x in self.textos if x.endswith(': 1. NET-UNLISTED (rules 1)')])

    def test_objeto_sin_subseccion(self):
        self.assertIn('Object', self.textos)
        kinds = [o['kind'] for o in self.tabla(self.export, 'objects') if o['name'] == 'LOOSE-OBJECT']
        self.assertEqual(set(kinds), {'Object'})   # también en objects.csv

    def test_regla_fuera_de_rules(self):
        self.assertIn('(unidentified section)', self.textos)
        self.assertIn('  Category: (unidentified section)', self.textos)

    def test_xref_danada(self):
        for n, (_datos, texto) in self.danados.items():
            with self.subTest(texto=texto):
                self.assertIn(XREF % texto, _cadenas(os.path.join(self.export, 'acp', n.replace('.pdf', '.xlsx'))))

    def test_xref_sin_avance_en_su_funcion(self):
        """No se puede provocar con un archivo: tras leer «inicio cuenta» el lector siempre avanzó. Se prueba en
        _read_xref con un lector que no avanza."""
        class Quieto(object):
            pos = 0

            def __init__(self, _datos, _pos):
                self.fichas = ['xref', 0, 0]

            def next(self):
                return self.fichas.pop(0)

            def skip_ws(self):
                pass
        doc = F.PdfDocument.__new__(F.PdfDocument)
        doc.data = b''
        with mock.patch.object(F, 'Lexer', Quieto):
            with self.assertRaises(F.PdfError) as cm:
                doc._read_xref(0)
        self.assertEqual(str(cm.exception), 'xref does not advance')

    def test_valor_logico_en_su_funcion(self):
        """Ninguna hoja de la ACP lleva hoy un valor lógico: se prueba en XlsxBook."""
        libro = F.XlsxBook()
        libro.add_sheet('x', [['a'], [True], [False]])
        self.assertEqual(_cadenas(io.BytesIO(libro.to_bytes())), ['a', 'Yes', 'No'])

    def test_politica_sin_nombre(self):
        """EN-Q3: device_id de una política sin nombre, o cuyo nombre no deja ninguna letra."""
        run = mock.Mock(pseudo_key=None)
        self.assertEqual([_acp_device_id(run, n, set()) for n in ('', '¿?', 'LAB Policy')],
                         ['acp-unnamed', 'acp-unnamed', 'acp-lab-policy'])
        self.assertEqual(_acp_device_id(run, '', {'acp-unnamed'}), 'acp-unnamed-2')

    def test_propiedades_del_libro(self):
        with zipfile.ZipFile(self.libro) as z:
            core = z.read('docProps/core.xml').decode('utf-8')
        self.assertIn('<dc:title>Access Control Policy extraction (FMC)</dc:title>', core)
        self.assertIn('<dc:creator>fmc_acp %s</dc:creator>' % F.__version__, core)


class TestNetcap(_Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.run_, cls.export = cls.correr('netcap', CAPTURAS)

    def valores(self, nombre, columna, equipo):
        return [r[columna] for r in self.tabla(self.export, nombre) if r['device_id'] == equipo]

    def test_respaldo_rancid(self):
        self.assertIn('(RANCID backup: labtype)', [r['command'] for r in self.tabla(self.export, 'commands')])

    def test_vecino_en_comandos_faltantes(self):
        self.assertIn('\nshow ip bgp neighbors <neighbor-ip> advertised-routes\n',
                      _leer(self.export, 'missing_commands.txt').replace('\r\n', '\n'))

    def test_arp(self):
        self.assertEqual([(r['mac'], r['type']) for r in self.tabla(self.export, 'arp')],
                         [('0011.2233.4455', 'permanent'), ('(incomplete)', 'incomplete'), ('(incomplete)', 'ARPA')])

    def test_dominio_vpc_y_vlt(self):
        self.assertEqual(self.valores('neighbors', 'neighbor_id', 'lab-nx-01'), ['domain 10'])
        self.assertEqual(self.valores('neighbors', 'neighbor_id', 'lab-os9-01'), ['domain 1'])

    def test_redundancia(self):
        self.assertEqual(self.valores('devices', 'ha_mode', 'lab-ios-01'), ['redundancy sso'])

    def test_troncal(self):
        self.assertEqual(self.valores('interfaces', 'vlan', 'lab-ios-01'), ['trunk (allowed 10,20)'])

    def test_estado_de_vlan_de_routeros(self):
        for equipo in ('lab-ros-01', 'lab-ros-02'):   # print y export
            self.assertEqual(self.valores('vlans', 'status', equipo), ['active', 'disabled'], equipo)

    def test_comunidad_snmp_y_usuario(self):
        self.assertEqual([v for v in self.valores('mgmt_plane', 'value_sanitized', 'lab-ros-01') if 'SNMP' in v],
                         ['v1/v2c: SNMP community (security=none); capture /snmp print to confirm that SNMP is enabled',
                          'v3: SNMP community (security=private)'])   # 1.8.0 (P-MK): la captura no trae /snmp print
        self.assertIn('user labadmin (user_password): type_0',
                      self.valores('mgmt_plane', 'value_sanitized', 'lab-ios-01'))
        self.assertTrue([v for v in self.valores('findings', 'description', 'lab-ios-01')
                         if v.endswith('type_0=1 (user labadmin).')])

    def test_red_de_transito_por_su_dr(self):
        self.assertEqual([(r['a_device'], r['b_device']) for r in self.tabla(self.export, 'topology_edges')
                          if r['via'] == 'lsdb'], [('lab-ospf-r1', 'network DR 10.10.0.1')])
        dots = [n for n in os.listdir(os.path.join(self.export, 'diagrams')) if n.startswith('ospf_')]
        self.assertEqual(sorted(dots), ['ospf_area_0.dot', 'ospf_graph.dot'])
        self.assertIn('"network DR 10.10.0.1" [shape=ellipse, label="transit\\nDR 10.10.0.1"]',
                      _leer(self.export, 'diagrams', 'ospf_area_0.dot'))
        self.assertIn('"network 10.10.0.1" [shape=ellipse', _leer(self.export, 'diagrams', 'ospf_graph.dot'))

    def test_regla_de_pf_sin_etiqueta_en_su_funcion(self):
        """Una regla sin etiqueta es de sistema y hoy ningún archivo la nombra: se mira la vista de build_pf_views."""
        pf = '[2.7.2-RELEASE][admin@lab-pf-01.lab.example]/root: '
        run, _export = self.correr('pf', {'pf.txt': [
            pf + 'pfctl -s rules', 'pass in quick on igb0 inet proto tcp from any to any port = 23 keep state',
            'pass in quick all flags S/SA keep state', pf]})
        self.assertEqual([(v['object'], v['category']) for v in run.rule_views['lab-pf-01']],
                         [('pf rule 1', 'system'), ('pf rule 2', 'system')])

    def test_diff_contra_la_160(self):
        """Los valores de la 1.6.0 que lee --diff se traducen: sin eso, saldrían como cambios."""
        previo = os.path.join(self.tmp, 'v160')
        shutil.copytree(self.export, previo)
        for nombre, nuevo, viejo in (('neighbors', 'domain 1', 'dominio 1'),
                                     ('devices', 'redundancy sso', 'redundancia sso'),
                                     ('interfaces', 'trunk (allowed ', 'trunk (permitidas ')):
            ruta = os.path.join(previo, 'tables', nombre + '.csv')
            texto = _leer(ruta)
            self.assertIn(nuevo, texto)
            with open(ruta, 'w', encoding='utf-8-sig', newline='') as fh:
                fh.write(texto.replace(nuevo, viejo))
        run, _export = self.correr('d160', CAPTURAS, diff=previo)
        alcance = [{'category': 'scope', 'device_id': '', 'object': comparacion.NOT_COMPARED, 'change': 'not compared',
                    'before': '', 'after': ''}]   # 1.8.0 (C-17): primera fila siempre
        self.assertEqual(run.tables['changes'], alcance)
        with mock.patch.object(comparacion, 'LEGACY_PATTERNS', {}):
            run, _export = self.correr('d160_sin', CAPTURAS, diff=previo)
        self.assertEqual(sorted((r['category'], r['change']) for r in run.tables['changes']),
                         [('devices', 'modified'), ('interfaces', 'modified')] + [('neighbors', 'added')] * 2 +
                         [('neighbors', 'removed')] * 2 + [('scope', 'not compared')])

    def test_diff_regla_de_pf(self):
        fila = {'device_id': 'lab-pf-01', 'check': 'FW-01', 'object': 'pf regla 12', 'severity': 'alta'}
        hoy = {'finding_items': [dict(fila, object='pf rule 12', severity='high')]}
        self.assertEqual(comparacion.diff_rows({'finding_items': [fila]}, hoy), [])
        # una etiqueta del cliente que empieza igual no se toca
        self.assertEqual(comparacion._legacy('finding_items', dict(fila, object='pf regla 12 web'))['object'],
                         'pf regla 12 web')


class TestCasosAparte(_Base):
    def test_error_de_un_parser(self):
        """parser_error en commands.csv, y con código 2 solo por ese estado."""
        def falla(_block, _dev, _ctx):
            raise ValueError('contenido')
        rotos = [(f, s, falla if fn.__name__ == 'parse_vpc' else fn, v) for f, s, fn, v in registro.PARSER_REGISTRY]
        with mock.patch.object(registro, 'PARSER_REGISTRY', rotos):
            run, export = self.correr('parser', {'nxos.txt': CAPTURAS['nxos.txt']})
        self.assertEqual([(r['command'], r['status']) for r in self.tabla(export, 'commands')],
                         [('show vpc', 'parser_error')])
        self.assertEqual((run.exit_code, run.warnings), (2, 0))

    def test_configuracion_reemplazada(self):
        """Clave 'evaluated' de los .meta.json y de manifest.json, con sus dos valores."""
        def conf(sello, vlan):
            return ['lab-sw-72#show running-config', 'Building configuration...', '',
                    '! Last configuration change at %s' % sello, 'version 15.2', 'hostname lab-sw-72', '!',
                    'interface Vlan%d' % vlan, ' ip address 10.72.0.1 255.255.255.0', '!', 'end', 'lab-sw-72#']
        vieja, nueva = conf('10:00:00 UTC Mon Nov 2 2026', 10), conf('10:00:00 UTC Mon Nov 9 2026', 20)
        for nombre, archivos, valor in (
                ('reemplazada', {'a.txt': vieja, 'b.txt': nueva}, 'no (replaced by a newer configuration)'),
                ('repetida', {'a.txt': nueva, 'b.txt': nueva + ['']},
                 'no (identical to another capture of the same device)')):
            with self.subTest(caso=nombre):
                _run, export = self.correr(nombre, archivos)
                for texto in (_leer(export, 'configs_sanitized', 'lab-sw-72.meta.json'), _leer(export, 'manifest.json')):
                    self.assertIn('"evaluated": "%s"' % valor, texto)
                    self.assertNotIn('evaluada', texto)
                    json.loads(texto)

    def test_diferencia_de_contadores(self):
        """Suma de las ACE distinta de la fila padre (muestra 01 con un contador cambiado)."""
        nombre = '01_ftd_lab-ftd-01.txt'
        with open(os.path.join(MUESTRAS, nombre), 'rb') as fh:
            datos = fh.read()
        self.assertEqual(datos.count(b'(hitcnt=46000)'), 1)
        _run, export = self.correr('contadores', {nombre: datos.replace(b'(hitcnt=46000)', b'(hitcnt=45000)')})
        textos = [_leer(base, f) for base, _d, fs in os.walk(export) for f in fs if f.endswith('.md')]
        self.assertTrue([t for t in textos if '- 268435457: parent hitcnt=48211, ACE sum=47211' in t])

    def test_selftest_sin_muestras(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            codigo = N.main(['--selftest', '--samples', os.path.join(self.tmp, 'no_existe')])
        self.assertEqual((codigo, err.getvalue().strip()), (1, 'ERROR: The --samples folder does not exist.'))


if __name__ == '__main__':
    unittest.main()
