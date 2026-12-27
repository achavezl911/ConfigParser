# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-10): show ntp de ISE 3 (D-83), VRRPv3 (D-87), STP, transceptores y tabla BGP de IOS (D-88), y HSRP y
CDP de NX-OS (D-133), OSPF por interfaz de NX-OS (D-85), show module de Catalyst (D-86) y puertos con espacio (D-78). Solo
muestras sintéticas."""

import itertools
import unittest
from unittest import mock

from tests.netcap.test_netcap_parser import P
from tests.netcap.test_v150 import N, _Corrida

DID = 'lab-ise-10'
LISTA = ['Configured NTP Servers:', '  10.95.0.5', '  10.95.0.6', '']
CAB = ['Reference ID    : 0A5F0005 (10.95.0.5)', 'Stratum         : 4', 'Leap status     : Normal', '',
       '210 Number of sources = 2', 'MS Name/IP address         Stratum Poll Reach LastRx Last sample', '=' * 79]
LEYENDA = ['', 'M indicates the mode of the source.', '^ server, = peer, # local reference clock.', '',
           'S indicates the state of the sources.',
           '* Current time source, + Candidate, x False ticker, ? Connectivity lost, ~ Too much variability']


def fuente(marca, servidor, estrato='3', alcance='377', ultimo='512'):
    return '%s %-30s %s  10   %s   %s   +123us[ +130us] +/-   25ms' % (marca, servidor, estrato, alcance, ultimo)


def ntp(lineas):
    dev, n, _ctx, _b = P(N.parse_ntp, 'cisco', 'show ntp', *lineas)
    return [(r['server'], r['synced'], r['stratum'], r['reach']) for r in dev.ntp_assoc], \
        [e['synced'] for e in dev.cfg['ntp_state']], n


class TestNtpIse(_Corrida):

    def test_la_fila_manda_sobre_la_lista(self):
        for m1, m2 in itertools.product('*+-x?~', repeat=2):
            filas, estado, n = ntp(LISTA + CAB + [fuente('^' + m1, '10.95.0.5'), fuente('^' + m2, '10.95.0.6', '2')] + LEYENDA)
            self.assertEqual(filas, [('10.95.0.5', m1 == '*', '3', '377'), ('10.95.0.6', m2 == '*', '2', '377')])
            quiere = True if '*' in (m1, m2) else (None if {m1, m2} & {'+', '-'} else False)
            self.assertEqual((estado, n), ([quiere], 2), (m1, m2))

    def test_solo_la_lista_no_dice_nada(self):
        self.assertEqual(ntp(LISTA + LEYENDA), ([('10.95.0.5', None, '', ''), ('10.95.0.6', None, '', '')], [], 2))
        # y otra salida del mismo equipo no lo cambia
        for otra in (CAB + [fuente('^?', '10.95.0.7', '0', '0', '-')], [LISTA[0], '  10.95.0.7', '', 'unsynchronised']):
            dev, _n, _ctx, _b = P(N.parse_ntp, 'cisco', 'show ntp', *LISTA)
            b = N.Block('cisco', 'show ntp', 1, 'y.txt')
            b.lines = list(enumerate(otra, 2))
            self.assertEqual(N.parse_ntp(b, dev, None), 1)
            self.assertEqual([r['synced'] for r in dev.ntp_assoc], [None, None, False])

    def test_servidor_con_otro_nombre(self):
        """La tabla trae la IP de un servidor que la lista da por nombre: el de la lista queda sin dato, no como caído."""
        filas, estado, _n = ntp(['Configured NTP Servers:', '  ntp1.lab.example', ''] + CAB + [fuente('^*', '10.95.0.5')])
        self.assertEqual((filas, estado), ([('ntp1.lab.example', None, '', ''), ('10.95.0.5', True, '3', '377')], [True]))
        self.assertEqual(ntp(CAB + [fuente('^*', '2001:db8:95::5')])[0], [('2001:db8:95::5', True, '3', '377')])

    def test_reloj_local(self):
        filas, estado, _n = ntp(LISTA[:2] + [''] + CAB + ['#* LOCL                           10  10   377   5   +0ns[   +0ns] +/-    0ns',
                                                          fuente('^?', '10.95.0.5', '0', '0', '-')])
        self.assertEqual((filas, estado), ([('10.95.0.5', False, '0', '0')], [None]))

    def test_formato_viejo(self):
        for extra, quiere in ((['unsynchronised'], [False, False]),
                              (['synchronised to NTP server (10.95.0.5) at stratum 3'], [True, False])):
            self.assertEqual([f[1] for f in ntp(LISTA + extra)[0]], quiere)

    def test_mg11(self):
        def mg11(sub, *lineas):
            run = self.corrida({'a.txt': ['%s#show ntp' % DID] + LISTA + CAB + list(lineas) + LEYENDA + ['%s#' % DID]}, sub)
            return [(f['severity'], f['description']) for f in self.hallazgos(run, DID, 'MG-11')], \
                self.cobertura(run, DID, 'MG-11')[0], [r['synced'] for r in run.tables['ntp_associations']]
        self.assertEqual(mg11('bien', fuente('^*', '10.95.0.5'), fuente('^+', '10.95.0.6')), ([], 'yes', [True, False]))
        self.assertEqual(mg11('lista'), ([], 'no', [None, None]))
        run = self.corrida({'a.txt': ['%s#show ntp' % DID] + LISTA + ['%s#' % DID]}, 'mgmt')
        self.assertEqual([r['value_sanitized'] for r in run.tables['mgmt_plane'] if r['item'] == 'ntp'],
                         ['association 10.95.0.%d (synchronized: unknown)' % i for i in (5, 6)])
        self.assertEqual(mg11('mal', fuente('^?', '10.95.0.5', '0', '0', '-'), fuente('^?', '10.95.0.6', '0', '0', '-')), ([(
            'medium', 'NTP is configured but not synchronized: 2 servers, none selected (10.95.0.5 stratum 0, reach 0; '
            '10.95.0.6 stratum 0, reach 0).')], 'yes', [False, False]))


HSRP_NX = ['*:IPv6 group   #:group belongs to a bundle', '                     P indicates configured to preempt.',
           '                     |', ' Interface   Grp  Prio P State    Active addr      Standby addr     Group addr']
FILAS_HSRP = [  # la fila por columnas y lo que debe salir
    (['Vlan10', '10', '110', 'P', 'Active', 'local', '10.90.10.3', '10.90.10.1', '(conf)'], ('Vlan10', 'group 10', '10.90.10.1', 'Active')),
    (['*Vlan20', '21', '110', 'P', 'Active', 'local', 'fe80::2a:3', 'fe80::5:73ff:fea0:15', '(impl', 'auto', 'EUI64)'],
     ('Vlan20', 'group 21', 'fe80::5:73ff:fea0:15', 'Active')),
    (['Ethernet1/20.1500', '30', '100', 'Standby', '10.90.30.2', 'local', '10.90.30.1', '(conf)'],
     ('Ethernet1/20.1500', 'group 30', '10.90.30.1', 'Standby')),
    (['Vl40', '40', '100', 'Init', 'unknown', 'unknown', 'unknown'], ('Vl40', 'group 40', '', 'Init')),
    (['Vl50', '50', '100', 'P', 'Active', 'local', 'unknown', 'FE80::5:73FF:FEA0:32'],
     ('Vl50', 'group 50', 'FE80::5:73FF:FEA0:32', 'Active')),
]


def grupos(*lineas):
    dev, _n, _ctx, b = P(N.parse_hsrp_brief, 'cisco', 'show hsrp brief', *(HSRP_NX + list(lineas)))
    return [(v['local_interface'], v['neighbor_id'], v['neighbor_ip'], v['state']) for v in dev.neighbors], b.truncated


class TestHsrp(unittest.TestCase):

    def test_partida_en_cualquier_columna(self):
        cola, sale_cola = FILAS_HSRP[0]
        for fila, sale in FILAS_HSRP:
            ultima = 6 + ('P' in fila)   # la IP virtual
            for r in (0, 1, 2):
                for cortes in itertools.combinations(range(1, ultima + 1), r):
                    partes = [fila[a:b] for a, b in zip((0,) + cortes, cortes + (len(fila),))]
                    lineas = [' ' * (2 if i == 0 else 13) + '  '.join(p) for i, p in enumerate(partes)]
                    self.assertEqual(grupos(*(lineas + ['  ' + '  '.join(cola)])), ([sale, sale_cola], False), lineas)

    def test_marcas(self):
        """'*' (IPv6) y '#' (bundle), solas o juntas, no son parte de la interfaz ni quitan el grupo."""
        for marca, (fila, sale) in itertools.product(('', '*', '#', '*#', '#*'), FILAS_HSRP):
            fila = [marca + fila[0].lstrip('*')] + fila[1:]
            self.assertEqual(grupos(' ' + '  '.join(fila)), ([sale], False), marca)
            self.assertEqual(grupos(' ' + fila[0], ' ' * 13 + '  '.join(fila[1:])), ([sale], False), marca)

    def test_fila_que_no_se_entiende(self):
        buena, sale = FILAS_HSRP[0]
        for mala in ('?Vlan20  20  110  P Active  local  10.90.20.3  10.90.20.1', 'Vlan20  20  110  Active  local  ---  ---',
                     'nombre  20  110  Standby  10.90.20.2  local  10.90.20.1'):
            self.assertEqual(grupos(mala, '  '.join(buena)), ([sale], True), mala)
            self.assertEqual(grupos('  '.join(buena), mala), ([sale], True), mala)

    def test_a_medias(self):
        """Una fila sin el resto no se lleva la siguiente, y la salida cuenta como cortada."""
        fila, sale = FILAS_HSRP[0]
        for k in range(1, 7):
            medias = '  ' + '  '.join(FILAS_HSRP[2][0][:k])
            self.assertEqual(grupos(medias, '  ' + '  '.join(fila)), ([sale], True), medias)
            self.assertEqual(grupos('  ' + '  '.join(fila), medias), ([sale], True), medias)
            self.assertEqual(grupos(medias, '  ???', '  ' + '  '.join(fila)), ([sale], True), medias)


VRRP3 = '  Interface          Grp  A-F Pri  Time Own Pre State   Master addr/Group addr'


def vrrp(*lineas):
    dev, _n, _ctx, b = P(N.parse_vrrp, 'cisco', 'show vrrp brief', *lineas)
    return [(v['local_interface'], v['neighbor_id'], v['neighbor_ip'], v['state']) for v in dev.neighbors], b.truncated


class TestVrrp(unittest.TestCase):

    def test_v3_ultima_columna(self):
        for est, fam, (maestro, vip) in itertools.product(
                ('MASTER', 'BACKUP', 'INIT'), ('IPv4', 'IPv6'),
                (('10.90.61.2(local)', '10.90.61.1'), ('10.90.61.2', '10.90.61.1'), ('AF-UNDEFINED', '10.90.61.1'),
                 ('FE80::2(local)', 'FE80::5:73FF:FEA0:3D'))):
            sale = [('Vl61', 'group 61', vip, est.capitalize())]
            ini = '  Vl61                61 %s 120     0  N   Y  %s  ' % (fam, est)
            self.assertEqual(vrrp(VRRP3, ini + maestro + ' ' + vip), (sale, False))
            self.assertEqual(vrrp(VRRP3, ini + maestro, ' ' * 40 + vip), (sale, False))

    def test_v3_sin_la_virtual(self):
        """La del maestro nunca se guarda como virtual."""
        for est, maestro in (('MASTER', '10.90.61.2(local)'), ('BACKUP', '10.90.61.2')):
            self.assertEqual(vrrp(VRRP3, '  Vl61                61 IPv4 120     0  N   Y  %s  %s' % (est, maestro)),
                             ([('Vl61', 'group 61', '', est.capitalize())], True))

    def test_las_otras_formas(self):
        self.assertEqual(vrrp('Interface          Grp Pri Time  Own Pre State   Master addr     Group addr',
                              'Vl10               10  110 3570       Y  Master  10.90.10.2      10.90.10.1'),
                         ([('Vl10', 'group 10', '10.90.10.1', 'Master')], False))
        self.assertEqual(vrrp('      Interface  VR IpVersion Pri   Time Pre State   VR IP addr',
                              '         Vlan10  10   IPV4     130    1 s  Y  Master  10.90.10.1'),
                         ([('Vlan10', 'group 10', '10.90.10.1', 'Master')], False))


class TestCdpNxos(unittest.TestCase):
    CAB = ['Capability Codes: R - Router, T - Trans-Bridge, B - Source-Route-Bridge',
           '                  S - Switch, H - Host, I - IGMP, r - Repeater,', '',
           'Device-ID          Local Intrfce  Hldtme Capability  Platform      Port ID']

    def cdp(self, *lineas):
        dev, _n, _ctx, b = P(N.parse_cdp_kv_ise, 'cisco', 'show cdp neighbors', *(self.CAB + list(lineas)))
        return [(v['neighbor_id'], v['local_interface'], v['capabilities'], v['remote_platform'], v['remote_interface'])
                for v in dev.neighbors], b.truncated

    def test_filas(self):
        nombres = ['sw1', 'swacceso22', 'leaf-b9(FDO3333C3CD)', 'un-nombre-muy-largo.lab.example']
        for nombre, local, caps, plat, puerto in itertools.product(
                nombres, ('Eth1/11', 'mgmt0', 'Eth101/1/48'), ('S I', 'R S I s', 'R T B S H I r', ''),
                ('WS-C2960X-24T', 'N9K-C93180YC-', 'VMware ESX', 'Linux'), ('Gig1/0/49', 'Te 1/5', 'mgmt0', 'vmnic2')):
            datos = '%-14s %-6s %-9s %-13s %s     ' % (local, '150', caps, plat, puerto)
            fila = ['%-19s %s' % (nombre, datos)] if len(nombre) < 19 else [nombre, ' ' * 20 + datos]
            sale = (nombre.split('(')[0], local, caps, plat, puerto)
            otra = 'sw9                 Eth1/9         120    S I       WS-C2960X-24T Gig1/0/9'
            self.assertEqual(self.cdp(*(fila + [otra, '', 'Total entries displayed: 2'])),
                             ([sale, ('sw9', 'Eth1/9', 'S I', 'WS-C2960X-24T', 'Gig1/0/9')], False), fila)

    def test_a_medias(self):
        buena = 'sw9                 Eth1/9         120    S I       WS-C2960X-24T Gig1/0/9'
        sale = [('sw9', 'Eth1/9', 'S I', 'WS-C2960X-24T', 'Gig1/0/9')]
        for lineas in (['leaf-b9(FDO3333C3CD)', buena], [buena, 'leaf-b9(FDO3333C3CD)'],
                       [buena, ' ' * 20 + 'Eth1/49        139    R S I s   N9K-C93180YC- Eth1/49'],
                       ['leaf-b9(FDO3333C3CD)', ' ' * 20 + 'Eth1/49', buena]):
            self.assertEqual(self.cdp(*lineas), (sale, True), lineas)


class TestNtpFtd(unittest.TestCase):

    @staticmethod
    def ficha(servidor, estado):
        return ['NTP Server                : %s' % servidor, 'Status                    : %s' % estado,
                'Offset                    : -8.344 (milliseconds)', 'Last Update               : 188 (seconds)', '']

    def test_elegido(self):
        self.assertEqual(ntp(self.ficha('10.95.0.6', 'Available') + self.ficha('10.95.0.5', 'Being Used')),
                         ([('10.95.0.6', False, '', ''), ('10.95.0.5', True, '', '')], [True], 2))

    def test_sin_elegido_no_se_sabe(self):
        for estado in ('Not Available', 'Pending', 'Available'):
            self.assertEqual(ntp(self.ficha('10.95.0.5', estado)), ([('10.95.0.5', None, '', '')], [None], 1))


class TestOspfNxos(_Corrida):
    CAB = ' Interface               ID     Area            Cost   State    Neighbors Status'
    FILAS = [' Vlan50                  3      0.0.0.0         40     DR       2         up',
             ' Vlan51                  4      0.0.0.0         40     DR       0         up',
             ' Vlan52                  5      0.0.0.0         40     DOWN     0         down',
             ' Lo0                     1      0.0.0.0         1      LOOPBACK 0         up']

    def ospf(self, *lineas):
        dev, _n, _ctx, b = P(N.parse_ospf_interfaces, 'cisco', 'show ip ospf interface brief', *lineas)
        return [(r['process'], r['interface'], r['neighbors'], r['status'], r['passive']) for r in dev.ospf_interfaces], b.truncated

    def test_tabla(self):
        lineas = [' OSPF Process ID 10 VRF default', ' Total number of interface: 1', self.CAB, self.FILAS[0],
                  ' OSPF Process ID RED-B VRF planta', ' Total number of interface: 1', self.CAB, self.FILAS[1]]
        sale = [('10', 'Vlan50', 2, 'up', ''), ('RED-B', 'Vlan51', 0, 'up', '')]
        self.assertEqual(self.ospf(*lineas), (sale, False))
        self.assertEqual(self.ospf(*(lineas + [' Vlan53                  6      0.0.0.0'])), (sale, True))

    def test_st04(self):
        casos = {'sin': ([], ['Vlan51']), 'pasiva': (['router ospf 10', '  passive-interface default'], []),
                 'otro': (['router ospf 20', '  passive-interface default'], ['Vlan51'])}
        for nombre, (conf, quiere) in casos.items():
            for orden in ('brief', 'brief vrf all'):
                run = self.corrida({'a.txt': [
                    'nx-10# show version', 'Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(9)',
                    'nx-10# show running-config', '!Command: show running-config', 'version 9.3(9)', 'hostname nx-10'] + conf + [
                    'nx-10# show ip ospf interface ' + orden, ' OSPF Process ID 10 VRF default',
                    ' Total number of interface: 4', self.CAB] + self.FILAS + ['nx-10# ']}, nombre + orden[-3:])
                self.assertEqual([f['object'] for f in self.hallazgos(run, 'nx-10', 'ST-04')], quiere, (nombre, orden))
                # 'default' sin la sección de la interfaz no prueba nada: ahí va 'no ip ospf passive-interface'
                self.assertEqual(self.cobertura(run, 'nx-10', 'ST-04'), ('yes', 'evaluated') if quiere else (
                    'no', 'partly evaluated: passive-interface default is configured, but the configuration of the interface '
                          'was not captured: Vlan51'), (nombre, orden))

    def test_st04_con_todas_las_capturas(self):
        """Una corrida entera con lo que da config_ios.py (C-01) puesto a mano: cada fila es algo que se vio en alguna captura."""
        def fila(iface, on, vrf='', proceso='10'):
            return {'iface': iface if iface == '*' else N.iface_key(iface), 'on': on, 'vrf': vrf, 'process': proceso, 'ref': 'a.txt:9'}
        def st04(filas, vrf, sub):
            def con_filas(motor, dev):
                dev.cfg['ospf_passive'] = list(filas)
                return original(motor, dev)
            original = N.CheckEngine._st04
            with mock.patch.object(N.CheckEngine, '_st04', con_filas):
                run = self.corrida({'a.txt': ['nx-10# show version', 'Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(9)'] +
                                             (['nx-10# show ip interface brief vrf all', 'IP Interface Status for VRF "%s"(1)' % vrf,
                                               'Vlan51               10.80.51.1      protocol-up/link-up/admin-up'] if vrf else []) +
                                             ['nx-10# show ip ospf interface brief', ' OSPF Process ID 10 VRF default', self.CAB,
                                              self.FILAS[1], 'nx-10# ']}, sub)
            motivo = self.cobertura(run, 'nx-10', 'ST-04')[1]
            return [f['object'] for f in self.hallazgos(run, 'nx-10', 'ST-04')], \
                'seccion' if 'was not captured: Vlan51' in motivo else 'vrf' if 'is not known: Vlan51' in motivo else motivo
        si, calla = (['Vlan51'], 'evaluated'), ([], 'evaluated')
        todo, planta = fila('*', True), fila('*', True, 'PLANTA')
        seccion, sin_vrf = fila('Vlan51', None), fila('Vlan51', None, None)
        casos = (([fila('Vlan51', True)], '', calla), ([fila('Vlan51', True, None, '')], '', calla),
                 ([fila('Vlan51', True, '', '20')], '', si), ([todo, seccion, fila('Vlan51', False)], '', si),
                 ([todo, seccion], '', calla), ([todo, fila('*', False), seccion], '', si), ([fila('*', True, '', '20'), seccion], '', si),
                 ([todo], '', ([], 'seccion')), ([todo], 'PLANTA', si), ([planta], 'PLANTA', ([], 'seccion')),
                 # el 'default' de una VRF es solo de esa VRF, y la VRF puede venir de otra captura
                 ([todo, fila('Vlan51', None, 'PLANTA')], '', si), ([planta, fila('Vlan51', None, 'PLANTA')], '', calla),
                 ([planta, sin_vrf], 'PLANTA', calla), ([planta, seccion], '', si), ([todo, sin_vrf], 'default', calla),
                 ([planta, sin_vrf], '', ([], 'vrf')), ([todo, sin_vrf], '', ([], 'vrf')), ([todo, planta, sin_vrf], '', ([], 'vrf')),
                 ([sin_vrf], '', si), ([], '', si))
        for k, (filas, vrf, quiere) in enumerate(casos):
            self.assertEqual(st04(filas, vrf, 'c%d' % k), quiere, (k, filas, vrf))

    def test_st04_pasiva_en_la_interfaz(self):
        """Lo que la configuración de NX-OS dice dentro de la interfaz, con la forma que da config_ios.py (C-01)."""
        def dice(iface, on, proceso='10'):
            return {'iface': N.iface_key(iface), 'on': on, 'process': proceso, 'ref': 'a.txt:9'}
        for filas, quiere in (([dice('Vlan51', True)], []),
                              ([{'iface': '*', 'on': True, 'process': '10', 'ref': 'a.txt:8'}, dice('Vlan51', False)], ['Vlan51']),
                              ([], ['Vlan51']), ([dice('Vlan51', True, '20')], ['Vlan51']), ([dice('Vlan50', True)], ['Vlan51'])):
            dev, _n, _ctx, _b = P(N.parse_ospf_interfaces, 'cisco', 'show ip ospf interface brief',
                                  ' OSPF Process ID 10 VRF default', self.CAB, *self.FILAS)
            dev.cfg['ospf_passive'].extend(filas)
            motor = N.CheckEngine(mock.Mock(opts=None))
            with mock.patch.object(motor, 'add') as add, mock.patch.object(motor, 'cover') as cover:
                motor._st04(dev)
            self.assertEqual([c[0][3] for c in add.call_args_list], quiere, filas)
            self.assertEqual([c[0][1:3] for c in cover.call_args_list], [('ST-04', True)])

    def test_st04_de_punta_a_punta(self):
        """Con la lectura de C-01: 'ip ospf passive-interface' dentro de la interfaz de NX-OS y el 'default' del proceso."""
        def st04(proceso, interfaz, sub, archivos):
            conf = ['nx-10# show running-config', '!Command: show running-config', 'version 9.3(9)', 'hostname nx-10', 'feature ospf',
                    'router ospf 10'] + proceso + ['interface Vlan51', '  ip address 10.80.51.1/24', '  ip router ospf 10 area 0.0.0.0'] + \
                interfaz + ['line console', 'nx-10# ']
            estado = ['nx-10# show version', 'Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(9)',
                      'nx-10# show ip ospf interface brief', ' OSPF Process ID 10 VRF default', self.CAB, self.FILAS[1], 'nx-10# ']
            junta = {'a.txt': estado + conf[:-1] + ['nx-10# ']}
            run = self.corrida([junta, {'a.txt': estado, 'b.txt': conf}, {'a.txt': conf, 'b.txt': estado}][archivos], sub)
            self.assertEqual(self.cobertura(run, 'nx-10', 'ST-04'), ('yes', 'evaluated'), (proceso, interfaz, archivos))
            return [f['object'] for f in self.hallazgos(run, 'nx-10', 'ST-04')]
        todo, pasiva, no = ['  passive-interface default'], ['  ip ospf passive-interface'], ['  no ip ospf passive-interface']
        casos = (([], pasiva, []), (todo, no, ['Vlan51']), ([], [], ['Vlan51']), (todo, [], []), ([], no, ['Vlan51']))
        for k, (proceso, interfaz, quiere) in enumerate(casos):
            for archivos in range(3):
                self.assertEqual(st04(proceso, interfaz, 'p%d%d' % (k, archivos), archivos), quiere, (proceso, interfaz, archivos))


class TestModulosCatalyst(unittest.TestCase):
    CAB = ['Mod Ports Card Type                              Model              Serial No.',
           '--- ----- -------------------------------------- ------------------ -----------']
    FIN = ['', 'Mod MAC addresses                       Hw    Fw           Sw           Status',
           '--- ---------------------------------- ------ ------------ ------------ -------',
           '  1  7018.a710.0000 to 7018.a710.002f   2.5   12.2(14r)S5  15.2(1)SY5   Ok', '',
           'Mod  Online Diag Status', '---- -------------------', '  1  Pass', '', 'Mod  Slots  Use', '---- -----  ----', '  1  2      50']
    PILA = ['Switch  Ports    Model                Serial No.   MAC address     Hw Ver.       Sw Ver.',
            '------  -----   ---------             -----------  --------------  -------       --------',
            ' 1       52     C9200L-48P-4X         ABC2502AAAA  7018.a720.1100  V02           17.06.05',
            ' 2       28     C9200L-24T-4G         ABC2502BBBB  7018.a720.2200  V01           17.06.05']
    SWITCH = ['Switch#   Role    Mac Address     Priority Version  State',
              '*1       Active   7018.a720.1100     15     V02     Ready',
              ' 2       Standby  7018.a720.2200     14     V01     Ready']

    @staticmethod
    def fila(mod, descr, pid, sn):
        return '%3s %4s  %-38s %-18s %s' % (mod, 48, descr, pid, sn)

    def modulos(self, *lineas):
        dev, n, _ctx, _b = P(N.parse_show_module, 'cisco', 'show module', *lineas)
        self.assertEqual((n, set(x.get('card') for x in dev.inventory)), (len(dev.inventory), {True}))
        return [(x['name'], x['descr'], x['pid'], x['sn']) for x in dev.inventory]

    def test_chasis(self):
        filas = [('1', 'CEF720 48 port 10/100/1000mb Ethernet', 'WS-X6748-GE-TX', 'ABC1801AAAA'),
                 ('5', 'Supervisor Engine 2T 10GE w/ CTS (Acti', 'VS-SUP2T-10G', 'ABC1801BBBB'),
                 ('6', 'Supervisor 7-E 10GE (SFP+), 1000BaseX (SFP)', 'WS-X45-SUP7-E', 'ABC1801CCCC'),
                 ('7', 'Tarjeta sin serie', 'WS-X6148', '')]
        sale = [('module ' + f[0],) + f[1:] for f in filas]
        tabla = self.CAB + [self.fila(*f) for f in filas] + self.FIN
        self.assertEqual(self.modulos(*tabla), sale)
        vss = [' Switch Number:     1   Role:   Virtual Switch Active'] + tabla + \
            [' Switch Number:     2   Role:  Virtual Switch Standby'] + tabla
        self.assertEqual(self.modulos(*vss), [('switch %d %s' % (c, f[0]),) + f[1:] for c in (1, 2) for f in sale])

    def test_pila_en_cualquier_orden(self):
        for orden in itertools.permutations((('show module', N.parse_show_module, self.PILA),
                                             ('show switch', N.parse_show_switch, self.SWITCH)), 2):
            dev = N.DeviceData()
            for cmd, lector, lineas in orden:
                b = N.Block('cisco', cmd, 1, 'x.txt')
                b.lines = list(enumerate(lineas, 2))
                dev_n = lector(b, dev, None)
                self.assertEqual(dev_n, 2)
            self.assertEqual([(u['unit'], u['model'], u['serial'], u['ha_role'], u['ha_state']) for u in dev.units],
                             [('switch 1', 'C9200L-48P-4X', 'ABC2502AAAA', 'Active', 'Ready'),
                              ('switch 2', 'C9200L-24T-4G', 'ABC2502BBBB', 'Standby', 'Ready')])

    def test_otra_serie_es_otro_equipo(self):
        dev = N.DeviceData()
        for serie in ('ABC2502AAAA', 'ABC2502ZZZZ', 'ABC2502AAAA'):
            b = N.Block('cisco', 'show module', 1, 'x.txt')
            b.lines = list(enumerate([x.replace('ABC2502AAAA', serie) for x in self.PILA[:3]], 2))
            N.parse_show_module(b, dev, None)
        self.assertEqual([u['serial'] for u in dev.units], ['ABC2502AAAA', 'ABC2502ZZZZ'])


class TestSerieDelChasis(_Corrida):

    def test_la_de_una_tarjeta_no_es_la_del_equipo(self):
        tabla = ['sw-10#show module'] + TestModulosCatalyst.CAB + [
            TestModulosCatalyst.fila(1, 'CEF720 48 port 10/100/1000mb Ethernet', 'WS-X6748-GE-TX', 'ABC1801AAAA')]
        chasis = ['sw-10#show inventory', 'NAME: "WS-C6509-E", DESCR: "Cisco Systems 9 slot Chassis"',
                  'PID: WS-C6509-E        , VID: V05, SN: ABC1801ZZZZ']
        for nombre, lineas, quiere in (('solo', tabla, ''), ('antes', chasis + tabla, 'ABC1801ZZZZ'),
                                       ('despues', tabla + chasis, 'ABC1801ZZZZ')):
            run = self.corrida({'a.txt': lineas + ['sw-10#']}, nombre)
            self.assertEqual(self.equipo(run, 'sw-10')['serials'], quiere, nombre)
            self.assertEqual([u['serial'] for u in run.tables['units'] if u['serial']], [quiere] if quiere else [])
            self.assertIn('ABC1801AAAA', [c['sn'] for c in run.tables['inventory_components']])
            self.assertEqual(any('sw-10: serial number left empty' in x for x in run.logs), not quiere, nombre)


class TestPuertoConEspacio(unittest.TestCase):

    def test_lldp_os9(self):
        dev, _n, _ctx, _b = P(N.parse_lldp_brief_dell, 'cisco', 'show lldp neighbors',
                              ' Loc PortID   Rem Host Name     Rem Port Id                     Rem Chassis Id',
                              ' ' + '-' * 75,
                              ' Te 1/5       sw-dell-03        TenGigabitEthernet 1/49         90:b1:1c:f4:01:02',
                              ' Po 10        sw-dell-04        90:b1:1c:f4:01:03               90:b1:1c:f4:01:03',
                              ' ethernet1/1/7 sw-dell-05       ethernet1/1/8                   90:b1:1c:f4:01:04')
        self.assertEqual([(v['local_interface'], v['remote_interface']) for v in dev.neighbors], [
            ('Te 1/5', 'TenGigabitEthernet 1/49'), ('Po 10', '90:b1:1c:f4:01:03'), ('ethernet1/1/7', 'ethernet1/1/8')])

    def test_ospf(self):
        for nombre in ('TenGigabitEthernet 1/5', 'Vlan 45', 'GigabitEthernet0/1'):
            dev, _n, _ctx, _b = P(N.parse_ospf_interfaces, 'cisco', 'show ip ospf interface',
                                  nombre + ' is up, line protocol is up', '  Internet Address 10.95.5.1/24, Area 0')
            self.assertEqual([(r['interface'], r['area']) for r in dev.ospf_interfaces], [(nombre, '0')])


class TestColumnas(unittest.TestCase):

    def test_bgp_marcas(self):
        """Una ruta con marca de RPKI o con el tipo de camino de NX-OS no se pierde."""
        cab = '     Network          Next Hop            Metric LocPrf Weight Path'
        for marca in ('*>', 'V*>', 'I*>', 'N*>', 'V* i', '*>e', '*|e', '*&e', '*>l', '* L', '* t'):
            dev, _n, _ctx, _b = P(N.parse_bgp_rib, 'cisco', 'show ip bgp', cab, '%-5s%-16s %-15s %10s %6s %6s %s' % (
                marca, '172.24.0.0/16', '198.51.100.129', 0, '', 0, '64999 i'))
            self.assertEqual([(r['prefix'], r['status'], r['weight'], r['as_path']) for r in dev.bgp_rib],
                             [('172.24.0.0/16', marca, 0, '64999')])

    def test_stp_estado_pegado_al_costo(self):
        for est, costo in itertools.product(('FWD ', 'BLK ', 'BKN*', 'BKN* '), ('4', '19', '20000', '2000000')):
            dev, n, _ctx, _b = P(N.parse_stp, 'cisco', 'show spanning-tree', 'VLAN0037',
                                 'Gi1/0/9             Desg %s%-9s 128.9    P2p *TYPE_Inc' % (est, costo))
            self.assertEqual([(r['interface'], r['state'], r['cost'], r['prio_nbr'], r['type']) for r in dev.stp],
                             [('Gi1/0/9', est.strip(), int(costo), '128.9', 'P2p *TYPE_Inc')])

    def test_transceptores(self):
        for con in (True, False):
            for alarma in ('', ' --'):
                dev, _n, _ctx, _b = P(
                    N.parse_transceivers, 'cisco', 'show interfaces transceiver',
                    'Port       (Celsius)    (Volts)  %s(dBm)     (dBm)' % ('(mA)      ' if con else ''),
                    '---------  -----------  -------  --------  --------',
                    'Te5/1      30.4         3.28     %s-2.3      -4.7%s' % ('6.1       ' if con else '', alarma),
                    'Te5/2      N/A          N/A      %sN/A       N/A' % ('N/A       ' if con else ''))
                r, vacio = dev.transceivers
                self.assertEqual([r[k] for k in ('temperature_c', 'voltage_v', 'current_ma', 'tx_dbm', 'rx_dbm', 'alarms')],
                                 [30.4, 3.28, 6.1 if con else '', -2.3, -4.7, 'rx_dbm --' if alarma else ''])
                self.assertEqual([vacio[k] for k in ('temperature_c', 'voltage_v', 'current_ma', 'tx_dbm', 'rx_dbm')], [''] * 5)

    def test_bgp_fila_corrida(self):
        """El peso no entra al AS path, vaya la fila alineada con el encabezado o corrida."""
        cab = '     Network          Next Hop            Metric LocPrf Weight Path'
        for corre, peso, camino, med, pref in itertools.product(
                (0, 1, 2), ('0', '100', '32768'), ('', '64999', '64999 64888'), ('', '0', '4294967295'), ('', '100')):
            fila = ' *>  ' + ' ' * corre + '%-16s %-15s %10s %6s %6s %s' % (
                '172.24.0.0/16', '198.51.100.129', med, pref, peso, (camino + ' i').strip())
            dev, _n, _ctx, _b = P(N.parse_bgp_rib, 'cisco', 'show ip bgp', cab, fila)
            self.assertEqual([(r['metric'], r['locprf'], r['weight'], r['as_path'], r['origin']) for r in dev.bgp_rib],
                             [(int(med) if med else '', int(pref) if pref else '', int(peso), camino, 'i')], fila)


if __name__ == '__main__':
    unittest.main()
