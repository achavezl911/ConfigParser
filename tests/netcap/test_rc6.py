# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (rc6), revisión a ciegas: puertos de 40, 50 y 400 Gb, la serie de un Dell, VRRP, OSPF y BGP de Dell, y las
troncales con la lista de VLAN en dos líneas o escritas por OS10. Solo muestras sintéticas."""

from tests.netcap.test_p13 import DELL, IOS, NXOS, OS10, _P13, captura

OS9_INV = 'Unit Type              Serial Number        Part Number  Rev  Piece Part ID             Rev  Svc Tag  Exprs Svc Code'
OS10_INV = 'Unit Type                      Part Number  Rev  Piece Part ID             Svc Tag  Exprs Svc Code'


def os9(marca, unidad, serie, tag):
    return '%1s %d  S4048-ON-01-FE-52T %-20s 0ABCD9      A01  CN-0ABCD9-28298-510-0001  A01  %-7s  739 123 456 78' % (marca, unidad, serie, tag)


def os10(marca, unidad, tag, modelo='S5248F-ON'):
    return ('%1s %d  %-25s 0ABCD1       X01  TW-0ABCD1-28298-713-0011  %-7s  198 985 746 26' % (marca, unidad, modelo, tag)).rstrip()


class _Rc6(_P13):

    def tabla(self, tabla, cols, *archivos):
        run = self.equipo(*archivos)
        return [tuple(r[c] for c in cols.split()) for r in run.tables[tabla]]

    def estado_de(self, run, comando):
        return [c['status'] for c in run.tables['commands'] if c['command'] == comando]


class Puertos(_Rc6):
    """R06-1."""

    def test_una_fila_por_puerto_y_su_caida(self):
        for version, cabeza, corto, largo in (
                (DELL, 'Port                 Description  Status Speed        Duplex Vlan', 'Fo 1/49', 'fortyGigE 1/49'),
                (DELL, 'Port                 Description  Status Speed        Duplex Vlan', 'Tf 1/3', 'twentyFiveGigE 1/3'),
                (DELL, 'Port                 Description  Status Speed        Duplex Vlan', 'Ma 1/1', 'ManagementEthernet 1/1'),
                (IOS, 'Port         Name               Status       Vlan       Duplex  Speed Type', 'Fif1/0/1', 'FiftyGigE1/0/1'),
                (IOS, 'Port         Name               Status       Vlan       Duplex  Speed Type', 'Fou1/0/3', 'FourHundredGigE1/0/3')):
            fila = '%-34sDown   Auto         Auto   --' % corto if version is DELL else '%-32snotconnect   routed       full    50G unknown' % corto
            conf = ('show running-config', 'hostname sw1', 'interface ' + largo, ' ip address 192.0.2.1 255.255.255.252', '!', 'end')
            salidas = [('show interfaces status', cabeza, fila), conf]
            for orden in (1, -1):
                run = self.equipo(captura(version, *salidas[::orden]))
                self.assertEqual([(r['interface'], r['ipv4'], r['oper_status']) for r in run.tables['interfaces']],
                                 [(largo, '192.0.2.1', 'notconnect')])
                self.assertEqual([f['object'] for f in self.check(run, 'ST-03')], [largo])

    def test_fi_sigue_siendo_de_cinco_gigas(self):
        self.assertEqual(self.tabla('interfaces', 'interface', captura(IOS, (
            'show interfaces status', 'Port         Name               Status       Vlan       Duplex  Speed Type',
            'Fi1/0/1                         connected    10         a-full a-5000 5GBase-T'), (
            'show running-config', 'interface FiveGigabitEthernet1/0/1', ' switchport access vlan 10', 'end'))),
            [('FiveGigabitEthernet1/0/1',)])


class SerieDell(_Rc6):
    """R06-2."""

    @staticmethod
    def inv(cabeza, *filas):
        return ('show inventory', 'Software Version     : 9.14(2.10)', '', cabeza, '-' * 100) + filas

    def equipos(self, version, *inventarios):
        _P13.cuantas += 1
        run = self.corrida(dict(('%d.txt' % i, captura(version, x)) for i, x in enumerate(inventarios)), 'i%d' % _P13.cuantas)
        return sorted((d['device_id'], d['serials']) for d in run.tables['devices']), run

    def test_mismo_nombre_y_distinta_etiqueta(self):
        for version, cabeza, fila in ((DELL, OS9_INV, lambda t: os9('*', 1, 'CN0ABCD928298510000' + t[0], t)), (OS10, OS10_INV, lambda t: os10('*', 1, t))):
            a, b, pwr = fila('1AAA111'), fila('2BBB222'), os10('', 1, '', 'S5248F-ON-PWR-1-AC')
            self.assertEqual(self.equipos(version, self.inv(cabeza, a, pwr), self.inv(cabeza, pwr, b))[0], [('sw1', '1AAA111'), ('sw1 (2)', '2BBB222')])
            self.assertEqual(self.equipos(version, self.inv(cabeza, a, pwr), self.inv(cabeza, pwr, a))[0], [('sw1', '1AAA111')])

    def test_una_pila_es_un_equipo(self):
        a = self.inv(OS9_INV, os9('*', 1, 'CN0ABCD9282985100001', 'AAA1111'), os9('', 2, 'CN0ABCD9282985100002', 'BBB2222'))
        b = self.inv(OS9_INV, os9('', 1, 'CN0ABCD9282985100001', 'AAA1111'), os9('*', 2, 'CN0ABCD9282985100002', 'BBB2222'))
        equipos, run = self.equipos(DELL, a, b)
        self.assertEqual(equipos, [('sw1', 'AAA1111;BBB2222')])
        self.assertEqual([(u['unit'], u['serial']) for u in run.tables['units']], [('switch 1', 'AAA1111'), ('switch 2', 'BBB2222')])

    def test_lo_que_no_se_lee(self):
        """Sin etiqueta vale el número de serie; una etiqueta que no se entiende no se inventa y la salida queda a medias."""
        for fila, serie, estado in ((os9('*', 1, 'CN0ABCD9282985100001', 'N/A'), 'CN0ABCD9282985100001', 'parsed'),
                                    (os10('*', 1, 'N/A'), '', 'parsed'), (os10('*', 1, 'AB?1'), '', 'truncated'),
                                    (os10('*', 1, 'BCDFGHJ'), 'BCDFGHJ', 'parsed'),
                                    (os9('*', 1, 'AAA1111', 'AAA1111'), 'AAA1111', 'parsed')):
            equipos, run = self.equipos(DELL if 'FE-52T' in fila else OS10, self.inv(OS9_INV if 'FE-52T' in fila else OS10_INV, fila))
            self.assertEqual((equipos, self.estado_de(run, 'show inventory')), ([('sw1', serie)], [estado]), fila)

    def test_tiempo_encendido_de_os9(self):
        version = DELL[:2] + ['Dell EMC Networking OS uptime is 14 week(s), 2 day(s)']
        self.assertEqual(self.tabla('devices', 'uptime', captura(version)), [('14 week(s), 2 day(s)',)])


class VecinosDell(_Rc6):
    """R06-4 y R06-9."""
    COLS = 'protocol neighbor_id neighbor_ip local_interface state'
    VRRP = 'Interface   Group     Pri  Pre  State    Master addr     Virtual addr(s)      Description'

    def test_vrrp(self):
        for grupo in ('IPv4 7', '7'):
            filas = ['%-11s %-9s 110  Y    Master   10.72.100.2     10.72.100.1' % ('Vl 100', grupo),
                     '%-11s %-9s 100  N    Backup   10.72.5.3       10.72.5.1     ENLACE' % ('Te 1/5', grupo)]
            run = self.equipo(captura(DELL, ('show vrrp brief', self.VRRP, '-' * 80) + tuple(filas)))
            self.assertEqual([tuple(r[c] for c in self.COLS.split()) for r in run.tables['neighbors']],
                             [('vrrp', 'group 7', '10.72.100.1', 'Vl 100', 'Master'), ('vrrp', 'group 7', '10.72.5.1', 'Te 1/5', 'Backup')])
            self.assertEqual(sorted(r['ip'] for r in run.tables['ip_inventory'] if r['role'] == 'vip'), ['10.72.100.1', '10.72.5.1'])
            self.assertEqual(self.estado_de(run, 'show vrrp brief'), ['parsed'])

    def test_vrrp_que_no_se_entiende(self):
        buena = 'Vl 100      7         110  Y    Master   10.72.100.2     10.72.100.1'
        for filas in (('Vl 100      IPv4 7    110  Y    Master   10.72.100.2',), (buena, ' ' * 58 + '10.72.100.9'), (buena + ', 10.72.100.9',)):
            run = self.equipo(captura(DELL, ('show vrrp brief', self.VRRP) + filas))
            self.assertEqual(self.estado_de(run, 'show vrrp brief'), ['truncated'], filas)
            self.assertEqual([r['neighbor_ip'] for r in run.tables['neighbors']], ['10.72.100.1'] * (buena in filas[0]))

    def test_vrrp_de_ios_igual_que_antes(self):
        self.assertEqual(self.tabla('neighbors', self.COLS, captura(IOS, (
            'show vrrp brief', 'Interface          Grp Pri Time  Own Pre State   Master addr     Group addr',
            'Vl10               10  110 3570       Y  Master  10.72.10.2      10.72.10.1'))),
            [('vrrp', 'group 10', '10.72.10.1', 'Vl10', 'Master')])

    def test_ospf(self):
        for version, puerto, resto in ((DELL, 'Fo 1/50', '    0'), (DELL, 'Vl 100', ' 0'), (IOS, 'Vlan100', '')):
            self.assertEqual(self.tabla('neighbors', self.COLS, captura(version, (
                'show ip ospf neighbor', 'Neighbor ID     Pri  State           Dead Time Address         Interface Area',
                '10.255.0.2        1  FULL/DR         00:00:33  10.50.0.2       ' + puerto + resto))),
                [('ospf', '10.255.0.2', '10.50.0.2', puerto, 'FULL/DR')])

    def test_bgp(self):
        os9_ = ('Neighbor        AS            MsgRcvd  MsgSent     TblVer  InQ  OutQ Up/Down   State/Pfx', '',
                '10.50.0.2       65001            1000     1001         12    0     0 3d04h            12',
                '10.50.0.6       65002              10       11          0    0     0 00:01:02 Active')
        os10_ = ('Neighbor        AS       MsgRcvd  MsgSent  Up/Down   State/Pfx', '10.50.0.2       65001    1000     1001     3d04h     12',
                 '10.50.0.6       65002    10       11       00:01:02  Active')
        nx = ('Neighbor        V    AS    MsgRcvd    MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd',
              '10.50.0.2       4 65001     123456     123456      100    0    0     3w2d 12', '10.50.0.6       4 65002          0          0        0    0    0 0.000000 Active')
        for version, filas in ((DELL, os9_), (OS10, os10_), (NXOS, nx)):
            run = self.equipo(captura(version, ('show ip bgp summary', 'BGP router identifier 10.255.0.50, local AS number 65050') + filas))
            self.assertEqual(sorted((r['neighbor_ip'], r['state'], str(r['prefixes_received'])) for r in run.tables['neighbors']),
                             [('10.50.0.2', 'Established', '12'), ('10.50.0.6', 'Active', '')])
            self.assertEqual([f['object'] for f in self.check(run, 'ST-01')], ['10.50.0.6'])
            self.assertEqual(self.estado_de(run, 'show ip bgp summary'), ['parsed'])

    def test_bgp_con_el_tiempo_en_palabras(self):
        """Más de un día, como lo escribe OS10: el tiempo es una columna y nunca pasa a ser el estado."""
        cabeza = ('show ip bgp summary', 'BGP router identifier 10.255.0.50, local AS number 65050', 'Neighbor        AS       MsgRcvd  MsgSent  Up/Down   State/Pfx')
        for tiempo, corto in (('2 weeks 3 days', '2w3d'), ('1 day 05:24:39', '1d05:24:39'), ('12 weeks 3 days 04:05:06', '12w3d04:05:06'), ('1 year 2 weeks', '1y2w')):
            for estado, espera in (('12', ('Established', '12')), ('Active', ('Active', ''))):
                run = self.equipo(captura(OS10, cabeza + ('10.40.0.2       65001    1000     1001     %s %s' % (tiempo, estado),)))
                self.assertEqual([(r['state'], str(r['prefixes_received']), r['uptime']) for r in run.tables['neighbors']], [espera + (corto,)])
                self.assertEqual(len(self.check(run, 'ST-01')), int(estado == 'Active'))
                self.assertEqual(self.estado_de(run, 'show ip bgp summary'), ['parsed'])

    def test_bgp_fila_que_no_cuadra(self):
        run = self.equipo(captura(DELL, ('show ip bgp summary', 'BGP router identifier 10.255.0.50, local AS number 65050',
                                         'Neighbor  AS  MsgRcvd  MsgSent  TblVer  InQ  OutQ Up/Down   State/Pfx', '10.50.0.6  65002  10  11  0  0  (0) 00:01:02 Active')))
        self.assertEqual((run.tables['neighbors'], self.estado_de(run, 'show ip bgp summary')), ([], ['truncated']))


class Troncales(_Rc6):
    """R06-5 y R06-6."""

    def trunk(self, version, *lista):
        run = self.equipo(captura(version, (
            'show interfaces trunk', 'Port        Mode             Encapsulation  Status        Native vlan', 'Po1         on               802.1q         trunking      1',
            'Po2         on               802.1q         trunking      1', '', 'Port        Vlans allowed on trunk') + lista + (
            '', 'Port        Vlans allowed and active in management domain', 'Po1         10,20,', '            30', 'Po2         7')))
        return dict((r['interface'], r['vlan']) for r in run.tables['interfaces']), self.estado_de(run, 'show interfaces trunk')

    def test_lista_en_varias_lineas(self):
        for version in (IOS, NXOS):
            for lista in (('Po1         10,20,', '            30-', '            40,50'), ('Po1         10,20', '            ,30-40,50')):
                self.assertEqual(self.trunk(version, *lista + ('Po2         7',)),
                                 ({'Po1': 'trunk (allowed 10,20,30-40,50)', 'Po2': 'trunk (allowed 7)'}, ['parsed']))

    def test_lista_a_medias_o_ajena(self):
        for lista in (('Po1         10,20,', 'Po2         7'), ('Po2         7', 'Po1         10,20,'), ('Po2         7', 'Po1         10,20', '            30'),
                      ('Po2         7', 'Po1         10,20,', 'Port        Vlans allowed on trunk', '            30')):
            vlan, estado = self.trunk(IOS, *lista)
            self.assertEqual((vlan['Po2'], estado), ('trunk (allowed 7)', ['truncated']), lista)
            self.assertNotIn('30', vlan['Po1'])

    def test_una_linea_como_siempre(self):
        self.assertEqual(self.trunk(IOS, 'Po1         none', 'Po2         1-4094'),
                         ({'Po1': 'trunk (allowed none)', 'Po2': 'trunk (allowed 1-4094)'}, ['parsed']))

    def test_configuracion(self):
        for lineas, vlan in (((' switchport mode trunk', ' switchport access vlan 1'), 'trunk'), ((' switchport access vlan 20', ' switchport mode trunk'), 'trunk'),
                             ((' switchport access vlan 20',), '20'), ((' switchport mode access', ' switchport access vlan 20'), '20'),
                             ((' switchport mode trunk', 'interface ethernet1/1/1', ' switchport access vlan 20', ' switchport mode access'), '20')):
            self.assertEqual(self.tabla('interfaces', 'vlan', captura(OS10, ('show running-configuration', '! Version 10.5.2.4', 'interface ethernet1/1/1') + lineas + ('!',))),
                             [(vlan,)], lineas)

    def test_estado_de_os10(self):
        def corre(*filas):
            run = self.equipo(captura(OS10, ('show interface status', 'Port            Description     Status   Speed    Duplex   Mode Vlan Tagged-Vlans') + filas))
            return [r['vlan'] for r in run.tables['interfaces']], self.estado_de(run, 'show interface status')
        puerto = 'Eth 1/1/%d       %-15s up       10G      full     %s'
        self.assertEqual(corre(puerto % (1, 'SW ACC 01 up', 'T    1    10,20,30-40'), puerto % (2, '', 'A    20   -'), puerto % (3, 'PISO DOS á', 'T    1    -'),
                               puerto % (4, '', 'T         10,20'), puerto % (5, '', '-')),
                         (['trunk (allowed 10,20,30-40)', '20', 'trunk', 'trunk (allowed 10,20)', ''], ['parsed']))
        for corte in ((puerto % (1, '', 'T    1    10,20,'),), (puerto % (1, '', 'T    1    10,20'), ' ' * 71 + '30')):
            self.assertEqual(corre(*corte)[1], ['truncated'])
