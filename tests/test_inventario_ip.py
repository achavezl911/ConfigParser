# -*- coding: utf-8 -*-
"""Inventario de IP (ConfigParser 1.2.0, Netcap 1.5.0; docs/ARQUITECTURA.md §14).

Resultados esperados explícitos sobre las muestras de Netcap (tests/netcap/samples), una captura IOS sintética
(lab-sw-95, con NTP, HSRP, secundaria y rutas estáticas) y el fixture v2 de la ACP (tests/acp/fixture/v2).

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import contextlib
import csv
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import netcap_parser as N  # noqa: E402
from motor.manejador_acp import ManejadorACP  # noqa: E402

MUESTRAS = os.path.join(HERE, 'netcap', 'samples')
MAPAS = os.path.join(MUESTRAS, 'maps')
V2 = os.path.join(HERE, 'acp', 'fixture', 'v2')
COLS = N.TABLE_COLUMNS['ip_inventory']

CAPTURA_SW95 = """lab-sw-95#show running-config
Building configuration...
!
hostname lab-sw-95
!
interface Vlan20
 ip address 10.95.20.2 255.255.255.0
 ip address 10.95.21.2 255.255.255.0 secondary
!
interface Vlan99
 ip address 10.95.99.2 255.255.255.0
!
ip route 0.0.0.0 0.0.0.0 10.95.99.1
ip route 10.96.0.0 255.255.0.0 10.95.99.1
!
ntp server 10.95.0.123
logging host 10.95.0.50
!
end

lab-sw-95#show ntp associations

  address         ref clock       st   when   poll reach  delay  offset   disp
*~10.95.0.123     .GPS.            1     45     64   377  1.234   0.123  0.456
 * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured
lab-sw-95#show standby brief
                     P indicates configured to preempt.
                     |
Interface   Grp  Pri P State   Active          Standby         Virtual IP
Vl20        20   110 P Active  local           10.95.20.3      10.95.20.1
lab-sw-95#exit
"""


def _leer_csv(path):
    with open(path, encoding='utf-8-sig', newline='') as fh:
        return list(csv.DictReader(fh))


def _correr(entradas, salida, textos=None, pdf=False):
    entrada = salida + '_in'
    os.makedirs(entrada)
    for e in entradas:
        shutil.copy(e, entrada)
    for nombre, texto in (textos or {}).items():
        with open(os.path.join(entrada, nombre), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(texto)
    args = ['--input', entrada, '--output', salida, '--zones', os.path.join(MAPAS, 'zones_map.csv'),
            '--networks', os.path.join(MAPAS, 'networks_map.csv')]
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        opts = N.options_from_args(N.build_arg_parser().parse_args(args),
                                   external_handlers={'.pdf': ManejadorACP()} if pdf else None)
        run, code = N.run_guarded(opts)
        if run is not None:
            N.print_console_summary(run)
    return run, code, out.getvalue()


def _fila(rows, **kw):
    """Las filas que coinciden con todos los campos dados."""
    return [r for r in rows if all(r[k] == v for k, v in kw.items())]


class TestDirecciones(unittest.TestCase):
    """inv_addresses: qué token cuenta como IPv4 y qué se excluye."""

    def ver(self, texto):
        return [(k, str(N.ipaddress.IPv4Address(v)), p) for k, v, p in N.inv_addresses(texto)]

    def test_exclusiones(self):
        for texto in ('0.0.0.0', 'http 0.0.0.0 0.0.0.0 management', '255.255.255.255', '255.255.255.0',
                      '0.0.0.255', '127.0.0.1', '127.0.0.0/8', '0.0.0.0/0', '10.1.1.1_srv', '10.1.1.1-srv',
                      'obj-10.1.1.1', '10.1.1.1x', '10.1.1', '10.1.1.256', 'v10.2.4.5a', 'fe80::1/64'):
            self.assertEqual(self.ver(texto), [], texto)

    def test_hosts_y_redes(self):
        self.assertEqual(self.ver('ssh 10.70.50.0 255.255.255.0 management'), [('network', '10.70.50.0', 24)])
        self.assertEqual(self.ver('access-list 10 permit 10.1.0.0 0.0.255.255'), [('network', '10.1.0.0', 16)])
        self.assertEqual(self.ver('permit host 10.1.1.9 0.0.0.0'), [('host', '10.1.1.9', 32)])
        self.assertEqual(self.ver('10.10.10.0/24;203.0.113.2/29'),
                         [('network', '10.10.10.0', 24), ('host', '203.0.113.2', 32)])
        self.assertEqual(self.ver('203.0.113.20:8443/tcp'), [('host', '203.0.113.20', 32)])
        self.assertEqual(self.ver('203.0.113.20/32 vhid 1'), [('host', '203.0.113.20', 32)])
        self.assertEqual(self.ver('aaa-server ISE (IT_USERS) host 10.10.10.40'), [('host', '10.10.10.40', 32)])
        self.assertEqual(self.ver('<REDACTED:snmp_community> 10.70.50.200'), [('host', '10.70.50.200', 32)])

    def test_rangos_a_cidr_exactos(self):
        self.assertEqual(self.ver('10.20.30.10-10.20.30.20'),
                         [('network', '10.20.30.10', 31), ('network', '10.20.30.12', 30), ('network', '10.20.30.16', 30),
                          ('host', '10.20.30.20', 32)])
        self.assertEqual(self.ver('range 192.0.2.0 192.0.2.255'), [('network', '192.0.2.0', 24)])
        self.assertEqual(self.ver('10.0.0.9-10.0.0.1'), [])   # rango invertido: nada

    def test_tablas_minimas(self):
        """Un nombre de objeto que empieza con una IP no cuenta; sin duplicados exactos y orden determinista."""
        t = dict((name, []) for name in N.TABLE_COLUMNS)
        t['devices'] = [{'device_id': 'fw-a', 'platform': 'cisco_asa', 'management_ip': ''}]
        t['objects'] = [
            {'device_id': 'fw-a', 'kind': 'object-group network', 'name': 'NG-1', 'source_ref': 'a.txt:3',
             'members': 'network-object object 10.1.1.1_srv;network-object host 192.0.2.10;'
                        'network-object 10.2.0.0 255.255.0.0'},
            {'device_id': 'fw-a', 'kind': 'object-group network', 'name': 'NG-1', 'source_ref': 'a.txt:9',
             'members': 'network-object host 192.0.2.10'}]
        t['mgmt_plane'] = [{'device_id': 'fw-a', 'item': 'http_access', 'value_sanitized': 'http 0.0.0.0 0.0.0.0 x',
                            'evaluated': 'yes', 'evidence': 'a.txt:5'}]
        run = mock.Mock(resolver=N.DomainResolver([], []))
        rows = N.inventario_ip_rows(run, t)
        self.assertEqual([(r['ip'], r['prefix_len'], r['type'], r['detail'], r['source_ref']) for r in rows],
                         [('10.2.0.0', '16', 'network', 'NG-1', 'a.txt:3'),
                          ('192.0.2.10', '32', 'host', 'NG-1', 'a.txt:3;a.txt:9')])
        self.assertEqual(set(r['domain'] for r in rows), {N.UNKNOWN_DOMAIN})
        self.assertEqual(list(rows[0].keys()), COLS)


class TestMuestras(unittest.TestCase):
    """Muestras de Netcap más la captura sintética lab-sw-95."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='inv_')
        entradas = [os.path.join(MUESTRAS, 'inputs', f) for f in sorted(os.listdir(os.path.join(MUESTRAS, 'inputs')))]
        cls.corrida, cls.code, cls.out = _correr(entradas, os.path.join(cls.tmp, 'o'),
                                             textos={'lab-sw-95.txt': CAPTURA_SW95})
        cls.export = os.path.join(cls.tmp, 'o', 'export')
        cls.rows = _leer_csv(os.path.join(cls.export, 'tables', 'ip_inventory.csv'))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def esperar(self, n=1, **kw):
        got = _fila(self.rows, **kw)
        self.assertEqual(len(got), n, (kw, got))
        return got

    def test_columnas_y_orden(self):
        with open(os.path.join(self.export, 'tables', 'ip_inventory.csv'), encoding='utf-8-sig') as fh:
            self.assertEqual(next(csv.reader(fh)), COLS)
        clave = [(0 if r['type'] == 'network' else 1, N.ip_to_int(r['ip']), int(r['prefix_len']), r['device_id'],
                  r['role'], r['interface'], r['detail']) for r in self.rows]
        self.assertEqual(clave, sorted(clave))
        self.assertEqual(len(set(tuple(r[c] for c in COLS) for r in self.rows)), len(self.rows))
        self.assertTrue(all(r['type'] in ('host', 'network') for r in self.rows))
        self.assertTrue(all(r['prefix_len'] == '32' for r in self.rows if r['type'] == 'host'))

    def test_ios_sintetico(self):
        d = 'lab-sw-95'
        self.esperar(ip='10.95.20.2', type='host', role='interface', device_id=d, interface='Vlan20',
                     network='10.95.20.0/24', source_table='interfaces')
        self.esperar(ip='10.95.20.0', prefix_len='24', type='network', role='connected_network', device_id=d,
                     interface='Vlan20', network='10.95.20.0/24')
        self.esperar(ip='10.95.21.2', role='secondary', device_id=d, network='10.95.21.0/24')
        self.esperar(ip='10.95.21.0', prefix_len='24', role='connected_network', device_id=d, interface='Vlan20')
        # HSRP (show standby brief): la IP virtual y el router en espera
        self.esperar(ip='10.95.20.1', role='vip', device_id=d, interface='Vl20', network='10.95.20.0/24',
                     source_table='neighbors')
        self.esperar(ip='10.95.20.3', role='standby', device_id=d, interface='Vl20', source_table='neighbors')
        self.esperar(ip='10.95.0.123', role='ntp', device_id=d, source_table='ntp_associations', network='')
        self.esperar(ip='10.95.0.123', role='management_service', device_id=d, detail='ntp', source_table='mgmt_plane')
        self.esperar(ip='10.95.0.50', role='management_service', device_id=d, detail='logging_host')
        self.assertTrue(_fila(self.rows, ip='10.95.99.1', role='next_hop', device_id=d, network='10.95.99.0/24'))
        self.assertTrue(_fila(self.rows, ip='10.96.0.0', prefix_len='16', type='network', role='routed_network',
                              device_id=d))

    def test_ios_muestras(self):
        self.esperar(ip='10.50.1.30', role='interface', device_id='lab-core-01', interface='GigabitEthernet0/0',
                     vrf='Mgmt-vrf', domain='MGMT', network='10.50.1.0/24')
        self.esperar(ip='10.50.1.30', role='management', device_id='lab-core-01', source_table='devices')
        self.esperar(ip='10.10.10.0', prefix_len='24', role='connected_network', device_id='lab-core-01',
                     interface='Vlan10', domain='IT')
        self.esperar(ip='10.50.1.123', role='management_service', device_id='lab-core-01', detail='ntp')
        self.esperar(ip='10.53.10.254', role='vip', device_id='lab-sw-53', interface='Vl10')
        self.esperar(ip='10.53.10.2', role='standby', device_id='lab-sw-53', interface='Vl10')

    def test_asa_y_ftd(self):
        self.esperar(ip='10.70.1.4', role='standby', device_id='lab-asa-01', interface='Ethernet1/1.101',
                     network='10.70.1.0/24', domain='OT')
        self.esperar(ip='10.70.50.0', prefix_len='24', type='network', role='management_service', device_id='lab-asa-01',
                     detail='ssh_access')
        self.esperar(ip='10.20.30.15', role='nat_original', device_id='lab-ftd-01', detail='section manual, line 2',
                     domain='OT')
        self.esperar(ip='203.0.113.5', role='nat_translated', device_id='lab-ftd-01', detail='section manual, line 2')
        self.esperar(ip='203.0.113.2', role='nat_translated', device_id='lab-ftd-01', network='203.0.113.0/29')
        self.esperar(ip='10.10.10.0', prefix_len='24', type='network', role='object', device_id='lab-ftd-01',
                     detail='NET_IT_USERS')
        self.esperar(ip='10.10.11.0', prefix_len='24', role='object', device_id='lab-ftd-01', detail='NG_IT_USERS')
        self.esperar(ip='10.20.40.20', role='object', device_id='lab-ftd-01', detail='OBJ_JUMP_HOST')
        self.esperar(ip='10.124.51.10', role='object', device_id='lab-fw-51', detail='NG_WEB')
        self.esperar(ip='10.10.80.1', role='vip', device_id='lab-pf-01', interface='igb1')
        self.esperar(ip='203.0.113.20', role='nat_original', device_id='lab-pf-01', detail='section pf, line 2')

    def test_arp_vecino_ruta_vpn_flujo(self):
        self.esperar(ip='10.30.0.5', role='arp', device_id='lab-er-22', mac='00:11:22:33:44:05', interface='eth2',
                     network='10.30.0.0/24', source_table='arp')
        self.esperar(ip='10.10.99.11', role='neighbor', device_id='lab-core-01', interface='GigabitEthernet1/0/47',
                     detail='cdp LAB-ACC-01.lab.local')
        self.esperar(ip='10.10.98.1', role='neighbor', device_id='lab-core-01', detail='lldp lab-wan-r1')
        self.esperar(ip='10.10.99.1', role='next_hop', device_id='lab-acc-01', vrf='global', network='10.10.99.0/24')
        self.esperar(ip='10.10.10.0', prefix_len='24', type='network', role='routed_network', device_id='lab-wan-r1',
                     detail='ospf', interface='eth1')
        self.esperar(ip='192.0.2.31', role='vpn_peer', device_id='lab-er-22', domain='EXTERNAL')
        self.esperar(ip='198.51.100.2', role='vpn_local', device_id='lab-er-22', network='198.51.100.0/30')
        self.esperar(ip='10.10.10.55', role='flow_source', device_id='lab-ftd-01', detail='6600 connections in 2 flows',
                     source_table='flows', domain='IT')
        self.esperar(ip='10.20.40.10', role='flow_destination', device_id='lab-ftd-01',
                     detail='2309 connections in 3 flows')

    def test_exclusiones(self):
        ips = set(r['ip'] for r in self.rows)
        self.assertFalse(ips & {'0.0.0.0', '255.255.255.255', '255.255.255.0', '255.255.0.0', '127.0.0.1'})
        self.assertFalse([r for r in self.rows if N.is_contiguous_mask(r['ip']) or N.is_contiguous_wildcard(r['ip'])])
        self.assertFalse([r for r in self.rows if r['ip'].startswith('127.')])
        # la ruta por defecto 0.0.0.0/0 de lab-sw-95 no entra; su next-hop sí
        self.assertFalse(_fila(self.rows, device_id='lab-sw-95', prefix_len='0'))

    def test_salidas(self):
        h, m, k = N.inventario_resumen(self.corrida.tables)
        linea = 'IP inventory: %d unique hosts and %d unique networks (%d rows)' % (h, m, k)
        self.assertEqual(k, len(self.rows))
        self.assertEqual(h, len(set(r['ip'] for r in self.rows if r['type'] == 'host')))
        self.assertIn(linea, self.out)
        for rel in ('reports/summary.md', '00_README_REVIEW.md', 'report.html'):
            with open(os.path.join(self.export, rel), encoding='utf-8') as fh:
                self.assertIn(linea, fh.read(), rel)
        with open(os.path.join(self.export, '00_README_REVIEW.md'), encoding='utf-8') as fh:
            self.assertIn('**Warning: this package contains the real IP addresses.**', fh.read())
        nombres, sheets = N._xlsx_sheets(N._read_all_outputs(os.path.join(self.tmp, 'o')))
        self.assertEqual(nombres[nombres.index('Interfaces') + 1], 'IP inventory')
        self.assertIn('ip_inventory', sheets['Data dictionary'])
        fila1 = N._xlsx_row1(sheets['IP inventory'])
        self.assertEqual(fila1[:4], ['IP', 'Prefix length', 'Type', 'Role'])

    def test_las_demas_tablas_no_cambian(self):
        """Sin la tabla nueva, las demás tablas son idénticas (la función solo lee).

        El parche va al módulo que llama a inventario_ip_rows (motor/netcap/tablas.py): parchear la fachada no
        surte efecto. Se comprueba que sí lo surtió: la corrida parcheada deja ip_inventory.csv sin filas."""
        tmp = os.path.join(self.tmp, 'sin')
        entradas = [os.path.join(MUESTRAS, 'inputs', f) for f in sorted(os.listdir(os.path.join(MUESTRAS, 'inputs')))]
        with mock.patch('motor.netcap.tablas.inventario_ip_rows', lambda run, t: []):
            _correr(entradas, tmp, textos={'lab-sw-95.txt': CAPTURA_SW95})
        self.assertTrue(_leer_csv(os.path.join(self.export, 'tables', 'ip_inventory.csv')))
        self.assertEqual(_leer_csv(os.path.join(tmp, 'export', 'tables', 'ip_inventory.csv')), [])
        nombres = [n for n in N.TABLE_COLUMNS if n != 'ip_inventory']
        self.assertEqual(len(nombres), 47)
        for n in nombres:
            a = _leer_csv(os.path.join(self.export, 'tables', n + '.csv'))
            b = _leer_csv(os.path.join(tmp, 'export', 'tables', n + '.csv'))
            self.assertEqual(a, b, n)


class TestFixtureV2(unittest.TestCase):
    """Objetos de la ACP del PDF (equipo virtual acp-acp-planta), incluidos rangos convertidos a CIDR."""

    def test_objetos_acp(self):
        tmp = tempfile.mkdtemp(prefix='inv_')
        try:
            entradas = [os.path.join(V2, f) for f in sorted(os.listdir(V2))]
            run, code, out = _correr(entradas, os.path.join(tmp, 'o'), pdf=True)
            self.assertIn(code, (0, 2), out)
            rows = _leer_csv(os.path.join(tmp, 'o', 'export', 'tables', 'ip_inventory.csv'))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        acp = [(r['ip'], r['prefix_len'], r['type'], r['detail'], r['domain']) for r in rows
               if r['device_id'] == 'acp-acp-planta' and r['role'] == 'acp_object']
        self.assertEqual(acp, [
            ('10.10.10.0', '24', 'network', 'NET-USUARIOS', 'IT'),
            ('10.20.30.0', '24', 'network', 'NET-PLC', 'OT'),
            ('10.20.30.10', '31', 'network', 'RANGO-PLC', 'OT'),
            ('10.20.30.12', '30', 'network', 'RANGO-PLC', 'OT'),
            ('10.20.30.16', '30', 'network', 'RANGO-PLC', 'OT'),
            ('10.20.30.20', '32', 'host', 'RANGO-PLC', 'OT'),
            ('10.20.40.20', '32', 'host', 'HOST-SALTO', 'OT-DMZ'),
            ('203.0.113.10', '32', 'host', 'HOST-EXTERNO', 'EXTERNAL'),
        ])
        self.assertTrue(all(r['source_table'] == 'objects' for r in rows if r['role'] == 'acp_object'))
        self.assertFalse([r for r in rows if r['role'] == 'object' and r['device_id'].startswith('acp-')])
        # flujos del CSV del FMC en sus equipos destino
        self.assertTrue(_fila(rows, ip='10.10.10.40', role='flow_source', device_id='lab-ftd-11',
                              detail='35 connections in 1 flow'))
        self.assertTrue(_fila(rows, ip='10.20.30.60', role='flow_destination', device_id='lab-ftd-12'))


if __name__ == '__main__':
    unittest.main()
