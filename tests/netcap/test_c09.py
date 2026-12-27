# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-09): vecinos BGP y OSPF por columnas (D-125, D-126), rutas de ASA, NX-OS y Dell (D-24, D-55, D-89),
estado de los puertos con acentos (D-124), puertos con espacio (D-78) e inventario de pilas y de NX-OS (D-86). Solo muestras
sintéticas."""

import itertools
import sys
import unittest
from unittest import mock

from tests.netcap.test_netcap_parser import P
from tests.netcap.test_v150 import N, _Corrida

PIPELINE = sys.modules['netcap.pipeline']

NXOS = ['Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(9)', '  Device name: eq1']
IOS = ['Cisco IOS Software, ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.5(3)S5, RELEASE SOFTWARE (fc2)',
       'eq1 uptime is 5 weeks, 2 days']

COLS = ['Neighbor', 'V', 'AS', 'MsgRcvd', 'MsgSent', 'TblVer', 'InQ', 'OutQ', 'Up/Down', 'State/PfxRcd']
RID = 'BGP router identifier 10.90.0.1, local AS number 4200000100'
# Lo que puede traer State/PfxRcd en un vecino caído
CAIDO = ['Idle', 'Active', 'Connect', 'OpenSent', 'OpenConfirm', 'Closing', 'Idle (Admin)', 'Shut (Admin)', 'Idle (PfxCt)', '(Policy)']
VECINOS = ['10.90.1.2', '*10.90.1.3', '2001:db8:90::2', '2001:db8:90:1:2:3:4:5']


def bgp(*filas, **kw):
    """Los vecinos (ip, AS, tiempo, estado, prefijos) de un resumen, y si la salida quedó como cortada."""
    cab = kw.get('cab', COLS)
    dev, _n, _ctx, block = P(N.parse_bgp_summary, kw.get('familia', 'cisco'), 'show ip bgp summary', RID, '', '  '.join(cab), *filas)
    return [(v['neighbor_ip'], v['remote_as'], v['uptime'], v['state'], v['prefixes_received']) for v in dev.neighbors], \
        block.truncated


def fila(ip, asn='65010', estado='7'):
    return [ip, '4', asn, '88112', '88100', '812', '0', '0', '5w2d', estado]


def leido(ip, asn='65010', estado='7'):
    return (ip.lstrip('*'), asn, '5w2d', 'Established' if estado.isdigit() else estado, int(estado) if estado.isdigit() else '')


class TestResumenBgp(unittest.TestCase):

    def test_partida_en_cualquier_columna(self):
        """D-125: la fila se une donde se parta, una o dos veces, y no se lleva la siguiente."""
        otra = fila('10.90.9.9', '65020', 'Idle')
        for ip, asn, estado in itertools.product(VECINOS, ('65010', '4200000101', '64086.59904'), ('7', 'Idle', 'Idle (Admin)')):
            f = fila(ip, asn, estado)
            for cortes in itertools.chain(itertools.combinations(range(1, len(f)), 1), itertools.combinations(range(1, len(f)), 2)):
                partes = [f[a:b] for a, b in zip((0,) + cortes, cortes + (len(f),))]
                lineas = ['  '.join(partes[0])] + [' ' * 27 + '  '.join(p) for p in partes[1:]]
                self.assertEqual(bgp(*(lineas + ['  '.join(otra)])),
                                 ([leido(ip, asn, estado), leido('10.90.9.9', '65020', 'Idle')], False), lineas)

    def test_columnas_de_mas(self):
        """D-126: lo que va detrás de State/PfxRcd no se pega al estado."""
        for extra, vals in (((), ()), (('PfxSnt',), ('14',)), (('PfxSnt', 'Desc'), ('14', 'N/A')),
                            (('PfxSnt', 'Desc'), ('0', 'Enlace a planta (norte)')), (('PfxSnt', 'Desc'), ('0', ''))):
            for estado in ['0', '12'] + CAIDO:
                self.assertEqual(bgp('  '.join(fila('10.90.1.2', '65010', estado)) + '     ' + '  '.join(vals),
                                     cab=COLS + list(extra), familia='edgeos'),
                                 ([leido('10.90.1.2', '65010', estado)], False), (extra, estado))

    def test_sin_una_columna(self):
        """Mandan los nombres del encabezado, no la posición."""
        i = COLS.index('TblVer')
        f = fila('10.90.1.2')
        self.assertEqual(bgp('  '.join(f[:i] + f[i + 1:]), cab=COLS[:i] + COLS[i + 1:]), ([leido('10.90.1.2')], False))

    def test_lo_que_no_se_leyo_se_avisa(self):
        """Una fila a medias, al final, ante otro vecino o ante el pie, o con otra cosa en sus columnas, no desaparece callada."""
        bien, mal = '  '.join(fila('10.90.1.2')), fila('10.90.1.6', '4200000101', 'Idle')
        for n in range(1, len(mal)):
            medias = '  '.join(mal[:n])
            for lineas in ([bien, medias], [medias, bien], [medias, '', bien], [medias, '', 'Total number of neighbors 2', bien]) + \
                    (([medias, 'Total number of neighbors 2', bien],) if n < 9 else ()):
                self.assertEqual(bgp(*lineas), ([leido('10.90.1.2')], True), lineas)
        for i in range(1, 10):
            roto = mal[:i] + ['?'] + mal[i + 1:]
            self.assertEqual(bgp('  '.join(roto), bien), ([leido('10.90.1.2')], True), roto)

    def test_vecino_por_interfaz_o_por_nombre(self):
        """FRR escribe la interfaz, o el nombre del equipo y la dirección; NX-OS, la dirección y la interfaz."""
        cab = COLS + ['PfxSnt', 'Desc']
        for (peer, ip, host, local), estado in itertools.product((
                ('eth1', 'eth1', '', 'eth1'), ('bond0.100', 'bond0.100', '', 'bond0.100'), ('nucleo(10.90.1.3)', '10.90.1.3', 'nucleo', ''),
                ('sw-1.planta(eth2)', 'eth2', 'sw-1.planta', 'eth2'), ('1a(2001:db8::3)', '2001:db8::3', '1a', ''),
                ('*10.90.1.4', '10.90.1.4', '', ''), ('fe80::1%Vlan10', 'fe80::1%Vlan10', '', 'Vlan10')), ('7', 'Active', 'Idle (Admin)')):
            f = fila(peer, estado=estado) + ['0', 'N/A']
            for lineas in (['  '.join(f)], [peer, ' ' * 16 + '  '.join(f[1:])]):
                dev, _n, _ctx, block = P(N.parse_bgp_summary, 'cisco', 'show ip bgp summary', RID, '', '  '.join(cab),
                                         *(['  '.join(fila('10.90.9.9'))] + lineas + ['', 'Total number of neighbors 2']))
                self.assertEqual([(v['neighbor_ip'], v['remote_name'], v['local_interface'], v['remote_as'], v['state'], v['established'])
                                  for v in dev.neighbors[1:]],
                                 [(ip, host, local, '65010', 'Established' if estado == '7' else estado, estado == '7')], lineas)
                self.assertFalse(block.truncated)

    def test_vecino_por_nombre_que_no_se_leyo(self):
        for peer in ('eth1', 'nucleo(10.90.1.3)', 'fe80::1%Vlan10'):
            for mala in (peer, peer + '  4  65010  88112', peer + '  4  65010  otra cosa en vez de los contadores y el estado'):
                self.assertEqual(bgp('  '.join(fila('10.90.9.9')), mala), ([leido('10.90.9.9')], True), mala)

    def test_el_pie_no_es_un_vecino(self):
        self.assertEqual(bgp('  '.join(fila('10.90.1.2')), '', 'Total number of neighbors 1', '* Dynamically created'),
                         ([leido('10.90.1.2')], False))


class TestDetalleBgp(unittest.TestCase):

    def test_caidas_y_as(self):
        for sep, asn in itertools.product(';,', ('65120', '4200000101', '64086.59904')):
            dev = P(N.parse_bgp_neighbors_detail, 'cisco', 'show ip bgp neighbors',
                    'BGP neighbor is 10.90.1.6, remote AS %s, ebgp link, Peer index 3' % asn,
                    '  BGP state = Established, up for 02:10:11',
                    '  Connections established 13%s dropped 12' % sep)[0]
            v = dev.neighbors[0]
            self.assertEqual((v['remote_as'], v['connections'], v['drops']), (asn, 13, 12))


class TestOspf(unittest.TestCase):

    @staticmethod
    def vecinos(rid, estado):
        dev = P(N.parse_ospf_neighbors, 'cisco', 'show ip ospf neighbor',
                'Neighbor ID     Pri   State           Dead Time   Address         Interface',
                '%s         1   %s   00:00:33    10.90.8.2       Serial0/1/0' % (rid, estado))[0]
        return [(v['neighbor_id'], v['neighbor_ip'], v['local_interface'], v['state'], v['established']) for v in dev.neighbors]

    def test_estados(self):
        for rol in ('/DR', '/BDR', '/DROTHER', '/  -', ''):
            for dice, queda in (('TWOWAY', '2WAY'), ('TWO-WAY', '2WAY'), ('2WAY', '2WAY'), ('FULL', 'FULL'), ('INIT', 'INIT'),
                                ('ATTEMPT', 'ATTEMPT'), ('DOWN', 'DOWN'), ('EXSTART', 'EXSTART')):
                for rid in ('10.90.0.7', 'N/A'):
                    self.assertEqual(self.vecinos(rid, dice + rol),
                                     [('' if rid == 'N/A' else rid, '10.90.8.2', 'Serial0/1/0', queda + rol.replace(' ', ''),
                                       queda == 'FULL')])


class TestRutas(unittest.TestCase):

    @staticmethod
    def rutas(*lineas, **kw):
        dev, _n, _ctx, block = P(kw.get('lector', N.parse_cisco_routes), 'cisco', kw.get('cmd', 'show route'), *lineas)
        return dev, block, [(r['prefix'], r['prefix_len'], r['protocol'], r['next_hop'], r['interface'], r['ad']) for r in dev.routes]

    def test_asa_en_una_o_dos_lineas(self):
        """D-55: cada forma de ruta de ASA, entera o partida tras la máscara, con y sin 'tunneled'."""
        formas = [('S', '[1/0] via 10.90.0.9, CORP', ('static', '10.90.0.9', 'CORP', '1')),
                  ('S', '[255/0] via 10.90.0.9, CORP tunneled', ('static', '10.90.0.9', 'CORP', '255')),
                  ('V', 'connected by VPN (advertised), WAN', ('vpn', '', 'WAN', '')),
                  ('C', 'is directly connected, CORP', ('connected', '', 'CORP', ''))]
        for combo in itertools.product(formas, (' ', '\n           '), formas, (' ', '\n           ')):
            lineas, debe = [], []
            for i in (0, 2):
                cod, cola, v = combo[i]
                lineas += ('%s        10.90.%d.0 255.255.255.0%s%s' % (cod, i, combo[i + 1], cola)).split('\n')
                debe.append(('10.90.%d.0' % i, 24) + v)
            _dev, block, rutas = self.rutas(*lineas)
            self.assertEqual((rutas, block.truncated), (debe, False), lineas)

    def test_tunneled_va_en_su_tabla(self):
        """Entera, partida o como segunda ruta de otra; la que sigue vuelve a la tabla global."""
        otra = 'S        10.90.4.0 255.255.255.0 [1/0] via 10.90.0.8, CORP'
        for sep in (' ', '\n           '):
            tun = ('S        0.0.0.0 0.0.0.0%s[255/0] via 10.90.0.9, CORP tunneled' % sep).split('\n')
            for lineas, tablas in ((tun + [otra], ['tunneled', 'global']), ([otra] + tun, ['global', 'tunneled']),
                                   (tun + ['           [255/0] via 10.90.0.7, CORP'], ['tunneled', 'global']),
                                   ([otra, '           [1/0] via 10.90.0.7, CORP tunneled'], ['global', 'tunneled'])):
                self.assertEqual([r['table'] for r in self.rutas(*lineas)[0].routes], tablas, lineas)

    def test_interfaz_con_espacio(self):
        """D-24: 'TenGigabitEthernet 1/5' es la interfaz; los atributos de FRR, no."""
        for o in ('TenGigabitEthernet 1/5', 'Te 1/5', 'Vlan 45', 'fortyGigE 1/49', 'Te1/5'):
            for cola in ('', ', weight 1', ', label 16', ', 2w3d'):
                self.assertEqual(self.rutas('S        10.90.5.0/24 [1/0] via 10.90.0.9, %s%s' % (o, cola), cmd='show ip route')[2],
                                 [('10.90.5.0', 24, 'static', '10.90.0.9', o, '1')])
        self.assertEqual(self.rutas('S        10.90.5.0/24 [1/0] via 10.90.0.9, weight 1')[2][0][4], '')

    # Cola de una ruta de cada equipo, con la interfaz en su lugar
    ATRIBUTOS = ('src 10.90.0.15', 'weight 1', 'label 16', 'label implicit-null', 'proto static', 'metric 20', 'tag 100', 'table 10',
                 'rmac 00:50:56:12:34:56', 'nexthop-group 7', 'onlink', 'Area 0.0.0.1', '[1/0]', '10.90.0.15', '1d02h', '01:02:03', 'ABR')

    def test_los_atributos_no_son_interfaz(self):
        """FRR: tras la interfaz pueden venir atributos, en cualquier orden, y ninguno la reemplaza."""
        for iface in ('vti0', 'eth0', 'eth1.20', 'wg0', 'eth0 onlink', 'eth0 inactive', 'eth0 (vrf ROJA)'):
            for extra in itertools.chain([()], itertools.permutations(self.ATRIBUTOS, 1), itertools.permutations(self.ATRIBUTOS, 2)):
                cola = ', '.join((iface,) + extra)
                for lector, fila_ in ((N.parse_edgeos_routes, 'S>* 10.90.8.0/24 [1/0] via 10.90.0.9, '),
                                      (N.parse_edgeos_routes, 'S    *> 10.90.8.0/24 [1/0] via 10.90.0.9, '),
                                      (N.parse_cisco_routes, 'S        10.90.8.0/24 [1/0] via 10.90.0.9, ')):
                    self.assertEqual(self.rutas(fila_ + cola, lector=lector)[2],
                                     [('10.90.8.0', 24, 'static', '10.90.0.9', iface.split()[0], '1')], cola)
        for extra in self.ATRIBUTOS[:-1]:   # sin interfaz, el atributo tampoco lo es
            self.assertEqual(self.rutas('S>* 10.90.8.0/24 [1/0] via 10.90.0.9, ' + extra, lector=N.parse_edgeos_routes)[2][0][4], '', extra)

    def test_segundo_salto_de_vyos(self):
        dev = self.rutas('B>* 10.90.8.0/24 [20/0] via 10.90.0.9, eth1, src 10.90.0.15, weight 1, 1d02h',
                         '  *                      via 10.90.0.8, vti0, src 10.90.0.15, weight 1, 1d02h',
                         'C>* 10.90.0.0/24 is directly connected, eth1, src 10.90.0.15, weight 1, 1d02h', lector=N.parse_edgeos_routes)[0]
        self.assertEqual([(r['next_hop'], r['interface'], r['age']) for r in dev.routes],
                         [('10.90.0.9', 'eth1', '1d02h'), ('10.90.0.8', 'vti0', '1d02h'), ('', 'eth1', '1d02h')])

    def test_cada_equipo(self):
        for lector, lineas, iface in (
                (N.parse_cisco_routes, ['O        10.90.8.0/24 [110/2] via 10.90.0.9, 1w2d, GigabitEthernet0/1'], 'GigabitEthernet0/1'),
                (N.parse_cisco_routes, ['O        10.90.8.0/24 [110/2] via 10.90.0.9, 00:01:02, Vlan10'], 'Vlan10'),
                (N.parse_cisco_routes, ['D        10.90.8.0/24 is a summary, 1w2d, Null0'], 'Null0'),
                (N.parse_cisco_routes, ['S        10.90.8.0 255.255.255.0 [1/0] via 10.90.0.9, IT_USERS'], 'IT_USERS'),
                (N.parse_cisco_routes, ['O        10.90.8.0 255.255.255.0', '           [110/2] via 10.90.0.9, 5d02h, OT'], 'OT'),
                (N.parse_cisco_routes, self.DELL + ['  S    10.90.8.0/24       via 10.90.0.9, Te 1/5       1/0      1d'], 'Te 1/5'),
                (N.parse_nxos_routes, ['10.90.8.0/24, ubest/mbest: 1/0', '    *via 10.90.0.9, Eth1/5, [110/2], 1w2d, ospf-1, intra, tag 100'],
                 'Eth1/5')):
            self.assertEqual([x[4] for x in self.rutas(*lineas, lector=lector)[2]], [iface], lineas)

    DELL = ['Codes: C - connected, S - static, R - RIP,', '       > - non-active route, + - summary route', '',
            '       Destination        Gateway                      Dist/Metric Last Change',
            '       -----------        -------                      ----------- -----------']

    def test_dell(self):
        dev, block, rutas = self.rutas(*(self.DELL + [
            '  *S   0.0.0.0/0          via 10.90.0.9, Te 1/5           1/0        2w3d',
            '  C    10.90.5.0/24       Direct, Vl 45                        0/0        2w3d',
            '  O E2 > 10.90.6.0/24     via 10.90.0.8, Te 1/5       110/20      01:02:03',
            '  S    10.90.7.0/24       via 10.90.0.8                1/0      1d']), cmd='show ip route')
        self.assertEqual(rutas, [('0.0.0.0', 0, 'static', '10.90.0.9', 'Te 1/5', '1'), ('10.90.5.0', 24, 'connected', '', 'Vl 45', '0'),
                                 ('10.90.6.0', 24, 'ospf', '10.90.0.8', 'Te 1/5', '110'), ('10.90.7.0', 24, 'static', '10.90.0.8', '', '1')])
        self.assertEqual([(r['selected'], r['age']) for r in dev.routes], [(True, '2w3d'), (True, '2w3d'), (False, '01:02:03'), (True, '1d')])
        self.assertEqual((block.truncated, [x['whole'] for x in dev.cfg['route_tables']]), (False, [True]))

    def test_dell_lo_que_no_se_leyo(self):
        for mala in ('  S    10.90.7.0/24       otra cosa', '                          via 10.90.0.7, Te 1/6', '  S    10.90.7.0/24   via 10.90.0.8, Te'):
            dev, block, rutas = self.rutas(*(self.DELL + ['  C    10.90.5.0/24       Direct, Vl 45     0/0     2w3d', mala]), cmd='show ip route')
            self.assertEqual((len(rutas), block.truncated, dev.cfg['route_tables'][0]['whole']), (1, True, False), mala)

    def test_ruta_a_medias(self):
        media, bien = 'S        10.90.5.0 255.255.255.0 ', 'S        10.90.6.0 255.255.255.0 [1/0] via 10.90.0.9, CORP'
        for lineas in ([media, bien], [bien, media]):
            dev, block, rutas = self.rutas(*lineas)
            self.assertEqual(len(rutas), 1)
            self.assertTrue(block.truncated)
            self.assertFalse(any(t['whole'] for t in dev.cfg['route_tables']))
        self.assertFalse(self.rutas(bien, media, cmd='show route | include 255.255.255.0')[1].truncated)

    def test_vrf_del_salto(self):
        """D-89: 'via <ip>%<vrf>' es el salto y su VRF; se anota si no es la de la tabla."""
        for tabla, vrf, iface in itertools.product(('default', 'OT'), ('', 'default', 'management', 'OT'), ('', 'Eth1/11, ')):
            dev, _b, rutas = self.rutas(
                'IP Route Table for VRF "%s"' % tabla, "'%<string>' in via output denotes VRF <string>", '',
                '10.90.0.0/16, ubest/mbest: 1/0', '    *via 10.90.70.254%s, %s[1/0], 3w2d, static' % (vrf and '%' + vrf, iface),
                cmd='show ip route vrf all')
            self.assertEqual(rutas, [('10.90.0.0', 16, 'static', '10.90.70.254', iface[:-2], '1')])
            self.assertEqual(dev.routes[0]['table'], 'global' if tabla == 'default' else tabla)
            self.assertEqual([(x['prefix'], x['prefix_len'], x['next_hop'], x['vrf']) for x in dev.cfg['next_hop_vrf']],
                             [('10.90.0.0', 16, '10.90.70.254', 'global' if vrf == 'default' else vrf)]
                             if vrf and vrf != tabla else [])

    def test_salto_que_es_interfaz(self):
        rutas = self.rutas('10.90.0.0/16, ubest/mbest: 1/0', '    *via Null0, [220/0], 3w2d, bgp-65010, discard',
                           lector=N.parse_nxos_routes)[2]
        self.assertEqual(rutas, [('10.90.0.0', 16, 'bgp', '', 'Null0', '220')])


class TestEstadoDePuertos(unittest.TestCase):
    CAB = '%-10s%-19s%-13s%-11s%-8s%-6s%s' % ('Port', 'Name', 'Status', 'Vlan', 'Duplex', 'Speed', 'Type')
    DELL = '%-21s%-13s%-7s%-13s%-7s%s' % ('Port', 'Description', 'Status', 'Speed', 'Duplex', 'Vlan')
    ESTADOS = ('connected', 'notconnect', 'notconnec', 'err-disabled', 'errDisabl', 'disabled', 'inactive', 'monitoring', 'suspended',
               'sfpAbsent', 'xcvrAbsen', 'noOperMem', 'linkFlapE')

    @staticmethod
    def lee(*lineas):
        dev, _n, _ctx, block = P(N.parse_ios_int_status, 'cisco', 'show interfaces status', *lineas)
        return dev, block

    @staticmethod
    def bytes_de(texto, ancho):
        """El equipo recorta y rellena contando bytes."""
        b = texto.encode('utf-8')[:ancho - 1].decode('utf-8', 'ignore').encode('utf-8')
        return (b + b' ' * (ancho - len(b))).decode('utf-8')

    def test_acentos(self):
        """D-124: con cualquier número de acentos, cada estado sale igual que sin ellos."""
        for estado, vlan, k in itertools.product(self.ESTADOS, ('30', 'trunk', 'routed', '1'), range(10)):
            for nombre in ('á' * k + 'x' * (18 - 2 * k), 'á' * k, 'up 20 ' + 'é' * min(k, 6), 'connected ' + 'ñ' * min(k, 4),
                           'disabled 20 ' + 'ñ' * min(k, 3)):
                fila = '%-10s' % 'Gi1/0/2' + self.bytes_de(nombre, 19) + '%-13s%-11s%-8s%-6s%s' % (estado, vlan, 'auto', 'auto', '1000BaseTX')
                dev, block = self.lee(self.CAB, fila)
                rec = dev.ifaces['gigabitethernet1/0/2']
                self.assertEqual((rec['port_status'], rec['vlan'], rec['duplex'], rec['media_type'], rec.get('description_short', ''), block.truncated),
                                 (estado, vlan, 'auto', '1000BaseTX', nombre.strip(), False), fila)
                self.assertEqual(rec['oper'] == 'err-disabled', estado in ('err-disabled', 'errDisabl'), fila)

    def test_acentos_en_dell(self):
        for estado, k, vel in itertools.product(('Up', 'Down'), range(7), ('Auto', '10000 Mbit')):
            fila = '%-21s' % 'Te 1/5' + self.bytes_de('á' * k, 13) + '%-7s%-13s%-7s%s' % (estado, vel, 'Full', '45')
            dev, block = self.lee(self.DELL, fila)
            rec = dev.ifaces['tengigabitethernet1/5']
            self.assertEqual((rec['port_status'], rec.get('description_short', ''), rec['vlan'], block.truncated),
                             (estado, 'á' * k, '45', False), fila)

    def test_descripcion_pegada_al_estado(self):
        """Una descripción que llena su columna no deja espacio: con acentos o sin ellos, el estado no se pierde."""
        for estado, vlan, k in itertools.product(self.ESTADOS + ('notconnected',), ('30', 'trunk'), range(10)):
            for nombre in ('á' * k + 'X' * (19 - 2 * k), 'up 30 ' + 'é' * min(k, 6) + 'X' * (13 - 2 * min(k, 6)),
                           'connected 30 ' + 'é' * min(k, 3) + 'X' * (6 - 2 * min(k, 3))):
                fila = '%-10s' % 'Gi1/0/2' + nombre + '%-13s%-11sauto    auto  1000BaseTX' % (estado, vlan)
                dev, block = self.lee(self.CAB, fila)
                rec = dev.ifaces['gigabitethernet1/0/2']
                self.assertEqual((rec['port_status'], rec['vlan'], rec['description_short'], block.truncated),
                                 (estado, vlan, nombre, False), fila)
        for estado, k in itertools.product(('Up', 'Down'), range(7)):
            nombre = 'á' * k + 'X' * (13 - 2 * k)
            rec = self.lee(self.DELL, '%-21s' % 'Te 1/5' + nombre + '%-7s%-13s%-7s%s' % (estado, 'Auto', 'Full', '45'))[0].ifaces[
                'tengigabitethernet1/5']
            self.assertEqual((rec['port_status'], rec['description_short'], rec['vlan']), (estado, nombre, '45'))

    def test_estado_desconocido(self):
        """En su columna se queda como viene; fuera de ella no se inventa: sin estado y la salida como cortada."""
        for nombre in ['á' * k for k in range(1, 9)] + ['connected é', 'err-disabled ñ', 'Xconnected 30 é']:
            fila = '%-10s' % 'Gi1/0/2' + self.bytes_de(nombre, 19) + '%-13s%-11sauto    auto  x' % ('channelDo', '30')
            dev, block = self.lee(self.CAB, fila)
            rec = dev.ifaces['gigabitethernet1/0/2']
            self.assertEqual((rec['oper'], rec['admin'], rec.get('port_status', ''), rec.get('vlan', '')), ('', '', '', ''), fila)
            self.assertTrue(block.truncated)
        dev, block = self.lee(self.CAB, '%-10s%-19s%-13s%-11sauto    auto  x' % ('Gi1/0/2', 'link down', 'channelDo', '30'))
        self.assertEqual((dev.ifaces['gigabitethernet1/0/2']['port_status'], block.truncated), ('channelDo', False))


class TestPuertosConEspacio(unittest.TestCase):
    """D-78: Dell OS9, y sus puertos vistos desde un vecino."""
    NOMBRES = ('TenGigabitEthernet 1/5', 'Te 1/5', 'Vlan 45', 'ManagementEthernet 1/1', 'Gi1/0/5', 'Eth1/1', 'mgmt', 'eth0')

    def test_brief(self):
        for nombre, ip, ok in itertools.product(self.NOMBRES, ('10.90.5.1', 'unassigned'), ('YES', 'NO')):
            dev = P(N.parse_ip_int_brief, 'cisco', 'show ip interface brief',
                    'Interface                     IP-Address      OK  Method Status                Protocol',
                    '%-29s %-15s %-3s Manual up                    down' % (nombre, ip, ok))[0]
            self.assertEqual([(k, r['ipv4'], r['oper']) for k, r in dev.ifaces.items()],
                             [(N.iface_key(nombre), ip if ip[0] == '1' else '', 'down')])

    def test_vecinos(self):
        for local, remoto in itertools.product(self.NOMBRES, self.NOMBRES + ('0050.56aa.0001',)):
            cdp = P(N.parse_cdp_detail, 'cisco', 'show cdp neighbors detail', '-------------------------', 'Device ID: vecino',
                    'Interface: %s,  Port ID (outgoing port): %s' % (local, remoto))[0]
            lldp = P(N.parse_lldp_detail, 'cisco', 'show lldp neighbors detail', '------------------------', 'Local Intf: ' + local,
                     'Chassis id: 0050.56aa.0009', 'Port id: ' + remoto, 'System Name: vecino')[0]
            for dev in (cdp, lldp):
                self.assertEqual([(v['local_interface'], v['remote_interface'], v['remote_name']) for v in dev.neighbors],
                                 [(local, remoto, 'vecino')])

    def test_lldp_sin_local(self):
        """Un IOS viejo no escribe 'Local Intf': el vecino sale sin puerto local. Un filtro que solo deja nombres no es un vecino."""
        uno = ['------------------------', 'Chassis id: 0050.56aa.000%d', 'Port id: Gi0/%d', 'System Name: vecino%d', '']
        dos = [x % i if '%' in x else x for i in (1, 2) for x in uno]
        dev = P(N.parse_lldp_detail, 'cisco', 'show lldp neighbors detail', 'Capability codes:', '', *dos)[0]
        self.assertEqual([(v['remote_name'], v['local_interface'], v['remote_interface']) for v in dev.neighbors],
                         [('vecino1', '', 'Gi0/1'), ('vecino2', '', 'Gi0/2')])
        refs = [int(v['ref'].rsplit(':', 1)[1]) for v in dev.neighbors]   # la línea de 'Chassis id' de cada uno
        self.assertEqual(refs[1] - refs[0], len(uno))
        junto = [x % 1 if '%' in x else x for x in uno]
        for antes in ([], ['', 'Capability codes:', '']):   # sin guiones que los separen
            dev = P(N.parse_lldp_detail, 'cisco', 'show lldp neighbors detail', *(antes + junto[1:]))[0]
            self.assertEqual(int(dev.neighbors[0]['ref'].rsplit(':', 1)[1]) - refs[0], len(antes) - 3)
        dev = P(N.parse_lldp_detail, 'cisco', 'show lldp neighbors detail | include Name', 'System Name: a', 'System Name: b')[0]
        self.assertEqual(dev.neighbors, [])


class TestVrf(unittest.TestCase):

    def test_show_vrf_interface(self):
        dev = P(N.parse_vrf_other, 'cisco', 'show vrf interface',
                'Interface                 VRF-Name                        VRF-ID  Site-of-Origin',
                'Vlan31                    CONTROL                              3  --',
                'Ethernet1/25              default                              1  --')[0]
        self.assertEqual(list(dev.vrfs), [])
        self.assertEqual([(r['interface'], r['vrf']) for r in dev.ifaces.values()], [('Vlan31', 'CONTROL'), ('Ethernet1/25', '')])
        self.assertEqual([(x['iface'], x['vrf']) for x in dev.vrf_shown], [('vlan31', 'CONTROL'), ('ethernet1/25', '')])

    def test_show_vrf_no_cambia(self):
        dev = P(N.parse_vrf_other, 'cisco', 'show vrf', 'VRF-Name                           VRF-ID State   Reason',
                'CONTROL                                 3 Up      --')[0]
        self.assertEqual((list(dev.vrfs), len(dev.ifaces)), (['CONTROL'], 0))


class TestInventario(unittest.TestCase):

    def test_cada_pid_es_de_su_pieza(self):
        """D-86: con comillas o sin ellas, en cualquier orden; una pieza sin PID no toma el de otra ni da el suyo."""
        piezas = {'a': (['NAME: "Fan 4",  DESCR: "Nexus9000 Fan, 30CFM"', 'PID: NXA-FAN     ,  VID: V01 ,  SN: N/A'],
                        ('Fan 4', 'Nexus9000 Fan, 30CFM', 'NXA-FAN', 'V01', 'N/A')),
                  'b': (['NAME: Ethernet1/49,  DESCR: CISCO-FINISAR  ', 'PID: QSFP-100G-SR4-S     ,  VID: V03 ,  SN: SERIE49'],
                        ('Ethernet1/49', 'CISCO-FINISAR', 'QSFP-100G-SR4-S', 'V03', 'SERIE49')),
                  'c': (['NAME: "Slot 2",  DESCR: "Vacio"'], ('Slot 2', 'Vacio', '', '', '')),
                  'd': (['NAME: ilegible', 'PID: OTRA     ,  VID: V09 ,  SN: SERIE9'], None),
                  'e': (['PID: SUELTA     ,  VID: V08 ,  SN: SERIE8'], None)}
        for orden in itertools.permutations(piezas):
            lineas = [x for k in orden if k != 'e' or orden[0] != 'e' for x in piezas[k][0] + ['']]
            if orden.index('e') and orden[orden.index('e') - 1] == 'c':
                continue   # ahí la suelta sí es de la pieza que tiene encima
            dev = P(N.parse_inventory, 'cisco', 'show inventory', *lineas)[0]
            self.assertEqual([(x['name'], x['descr'], x['pid'], x['vid'], x['sn']) for x in dev.inventory],
                             [piezas[k][1] for k in orden if piezas[k][1]], orden)


class TestVersion(unittest.TestCase):

    def test_hardware(self):
        for linea, modelo in (('Hardware:   ASA5516, 8192 MB RAM, CPU Atom C2000 series 2416 MHz', 'ASA5516'),
                              ('Hardware:   FPR4K-SM-24', 'FPR4K-SM-24'), ('Hardware:   FPR4K-SM-24   ', 'FPR4K-SM-24')):
            for lector, dato in ((N.parse_cisco_show_version, 'hw_model'), (N.parse_mate_show_version, 'mate_hw_model')):
                dev = P(lector, 'cisco', 'show version', 'Cisco Adaptive Security Appliance Software Version 9.14(3)18', linea,
                        '            256964 MB RAM, CPU Xeon E5 series 2200 MHz, 2 CPUs (48 cores)')[0]
                self.assertEqual(dev.facts[dato], modelo)


class _EnMemoria(_Corrida):

    def setUp(self):
        super(_EnMemoria, self).setUp()
        p = mock.patch.object(PIPELINE, 'write_outputs')   # se miran las tablas en memoria
        p.start()
        self.addCleanup(p.stop)
        self.cuantas = 0

    def sesion(self, version, *salidas):
        lineas = ['eq1#show version'] + version if version else []
        for s in salidas:
            lineas += ['eq1#' + s[0]] + list(s[1:])
        self.cuantas += 1
        return self.corrida({'a.txt': lineas + ['eq1#']}, 's%d' % self.cuantas)


class TestPila(_EnMemoria):
    SV = ['Cisco IOS XE Software, Version 17.06.05', 'eq1 uptime is 20 weeks, 1 day',
          'cisco C9300-48U (X86) processor with 1331521K/6147K bytes of memory.', 'System Serial Number               : SERIE1',
          '', 'Switch Ports Model              SW Version        SW Image              Mode',
          '------ ----- -----              ----------        ----------            ----',
          '*    1 65    C9300-48U          17.06.05          CAT9K_IOSXE           INSTALL',
          '     2 41    C9300-24UX         17.06.05          CAT9K_IOSXE           INSTALL', '', 'Switch 02', '---------',
          'Model Number                       : C9300-24UX', 'System Serial Number               : SERIE2', '']
    SS = ('show switch', '*1       Active   7018.a700.1100     15     V02     Ready',
          ' 2       Standby  7018.a700.2200     14     V02     Ready', '')

    def unidades(self, *salidas):
        run = self.sesion(None, *salidas)
        self.assertEqual(len(set(u['source_ref'] for u in run.tables['units'])), 1)   # la de show version, no la fila de show switch
        return [tuple(u[k] for k in ('unit', 'model', 'serial', 'ha_role', 'ha_state')) for u in run.tables['units']]

    def test_en_cualquier_orden(self):
        debe = [('switch 1', 'C9300-48U', 'SERIE1', 'Active', 'Ready'),
                ('switch 2', 'C9300-24UX', 'SERIE2', 'Standby', 'Ready')]
        sin_serie = [debe[0], ('switch 2', 'C9300-24UX', '', 'Standby', 'Ready')]
        for lineas, queda in ((self.SV, debe), (self.SV[:self.SV.index('Switch 02')], sin_serie)):
            sv = ['show version'] + lineas
            for salidas in ((sv, self.SS), (self.SS, sv), (self.SS, sv, self.SS), (self.SS, sv, sv), (sv, self.SS, sv)):
                self.assertEqual(sorted(self.unidades(*salidas)), queda, [s[0] for s in salidas])

    def test_un_miembro_cambiado_es_otro(self):
        otro = ['show version'] + [x.replace('SERIE2', 'SERIE3') for x in self.SV]
        run = self.sesion(None, self.SS, ['show version'] + self.SV, otro)
        self.assertEqual(sorted(u['serial'] for u in run.tables['units']), ['SERIE1', 'SERIE2', 'SERIE3'])


class TestVerificaciones(_EnMemoria):

    def hallazgos(self, check, version, *salidas):
        run = self.sesion(version, *salidas)
        return sorted(f['object'] for f in run.tables['finding_items'] if f['check'] == check)

    def test_st01_bgp(self):
        cab = '  '.join(COLS)
        partida = ['10.90.1.2      4 4200000101', ' ' * 27 + '1203       1199        0    0    0 00:12:11 Idle     ']
        self.assertEqual(self.hallazgos('ST-01', NXOS, ['show ip bgp summary', RID, '', cab] + partida +
                                        ['  '.join(fila('10.90.1.6'))]), ['10.90.1.2'])

    def test_st01_vecino_por_interfaz(self):
        self.assertEqual(self.hallazgos('ST-01', IOS, ['show ip bgp summary', RID, '', '  '.join(COLS + ['PfxSnt', 'Desc'])] + [
            '  '.join(fila(p, estado=e) + ['0', 'N/A']) for p, e in (('eth1', 'Active'), ('nucleo(10.90.1.3)', 'Idle'), ('eth2', '4'))]),
            ['10.90.1.3', 'eth1'])

    def test_st01_vpnv4(self):
        """B4-20.b: en un PE, el vecino VPNv4 solo sale en 'show bgp vpnv4 unicast ... summary' (la forma de IOS-XE)."""
        global_ = ['show ip bgp summary', RID, '', '  '.join(COLS), '  '.join(fila('10.90.1.2'))]
        for cmd in ('show bgp vpnv4 unicast all summary', 'sh bgp vpnv4 uni all sum', 'show bgp vpnv4 unicast vrf PLANTA summary',
                    'show ip bgp vpnv4 all summary'):
            vpn = [cmd, RID, '', '  '.join(COLS), '  '.join(fila('10.90.1.2')), '  '.join(fila('10.90.1.77', estado='Idle'))]
            for salidas in ((vpn,), (global_, vpn), (vpn, global_)):
                run = self.sesion(IOS, *salidas)
                self.assertEqual([f['object'] for f in run.tables['finding_items'] if f['check'] == 'ST-01'], ['10.90.1.77'], cmd)
                self.assertEqual([c['status'] for c in run.tables['commands']], ['parsed'] * (1 + len(salidas)), cmd)

    def test_st01_con_un_resumen_sin_lector(self):
        """El vecino caído de un resumen que nadie lee no sale: ST-01 queda en parte y nombra el comando."""
        leido = ['show ip bgp summary', RID, '', '  '.join(COLS), '  '.join(fila('10.90.1.2')), '  '.join(fila('10.90.1.3', estado='Idle'))]

        def st01(*salidas):
            run = self.sesion(IOS, *salidas)
            return [f['object'] for f in run.tables['finding_items'] if f['check'] == 'ST-01'], \
                [(c['evaluated'], c['reason']) for c in run.tables['checks_coverage'] if c['check'] == 'ST-01']
        for cmd in ('show ip bgp vpnv4 vrf PLANTA summary', 'show bgp vpnv6 unicast all summary', 'sh bgp l2vpn evpn sum'):
            otro = [cmd, RID, '', '  '.join(COLS), '  '.join(fila('10.90.1.77', estado='Idle'))]
            for salidas in ((leido, otro), (otro, leido)):
                self.assertEqual(st01(*salidas), (['10.90.1.3'], [('no', 'partly evaluated: not every BGP summary was read; captured but not '
                                                                   'read: ' + cmd)]))
            self.assertEqual(st01(otro), ([], [('no', 'no OSPF/BGP neighbors captured; captured but not read: ' + cmd)]))
        for otro in (['show ip bgp vpnv4 all summary', RID, '', '  '.join(COLS), '  '.join(fila('10.90.1.2'))],
                     ['show bgp l2vpn evpn summary', '              ^', "% Invalid input detected at '^' marker."],
                     ['show bgp l2vpn evpn summary'], ['show ip route summary', 'x y z']):
            self.assertEqual(st01(leido, otro), (['10.90.1.3'], [('yes', 'evaluated')]), otro)

    def test_st01_ospf(self):
        filas = [' 10.90.0.%d        1 %s 3w1d     10.90.9.%d      Vlan90 ' % (i, e, i) for i, e in enumerate(
            ('FULL/DR', 'TWOWAY/DROTHER', 'TWOWAY/DR', 'INIT/DROTHER'), 2)] + \
            ['N/A               0   ATTEMPT/DROTHER 00:01:43    10.90.8.2      Vlan91']
        self.assertEqual(self.hallazgos('ST-01', NXOS, ['show ip ospf neighbors', ' Neighbor ID     Pri State            Up Time  '
                                                        'Address         Interface'] + filas), ['10.90.0.4', '10.90.0.5', '10.90.8.2'])

    def test_st03_con_acentos(self):
        T = TestEstadoDePuertos
        filas = ['%-10s' % p + T.bytes_de(d, 19) + '%-13s%-11s%-8s%-6s%s' % (e, '30', 'auto', 'auto', '1000BaseTX') for p, d, e in (
            ('Gi1/0/1', 'Línea 3 báscula', 'err-disabled'), ('Gi1/0/2', 'áéíó', 'err-disabled'), ('Gi1/0/3', 'Línea', 'connected'),
            ('Gi1/0/5', 'áéíó', 'err-disabled'))]
        filas.append('%-10s%s%-13s%-11s%-8s%-6s%s' % ('Gi1/0/4', 'NOMBRE-DE-19-LETRAS', 'err-disabled', '30', 'auto', 'auto', '1000BaseTX'))
        self.assertEqual(self.hallazgos('ST-03', IOS, ['show interfaces status', T.CAB] + filas),
                         ['Gi1/0/1', 'Gi1/0/2', 'Gi1/0/4', 'Gi1/0/5'])

    def test_st07(self):
        for sep, version in ((',', NXOS), (';', IOS)):
            self.assertEqual(self.hallazgos('ST-07', version, [
                'show ip bgp neighbors', 'BGP neighbor is 10.90.1.6, remote AS 4200000101, ebgp link, Peer index 3',
                '  BGP state = Established, up for 02:10:11', '  Connections established 42%s dropped 41' % sep]), ['10.90.1.6'])


if __name__ == '__main__':
    unittest.main()
