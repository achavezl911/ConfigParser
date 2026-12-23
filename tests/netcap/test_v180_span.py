# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (180-G, R-11): columnas nuevas de span_sessions y tasas de interfaces. Solo muestras sintéticas."""

import itertools
import unittest

from tests.netcap.test_v150 import N, _Corrida

SW, NX = 'lab-sw-95', 'lab-nx-95'
LUN, MIE = '10:00:00 UTC Mon Nov 23 2026', '10:00:00 UTC Wed Nov 25 2026'
TASAS = ('in_rate_bps', 'out_rate_bps', 'rate_interval')
DESCONOCIDAS = ('unknown',) * 3


def sesion(*lineas, tipo='Local Session', num='1'):
    return ['Session %s' % num, '---------', 'Type                   : %s' % tipo] + list(lineas)


def puertos(valor, sentido='Both', destino='Gi2/0/24'):
    return ['Source Ports           : ', '    %-19s: %s' % (sentido, valor), 'Destination Ports      : %s' % destino,
            '    Encapsulation      : Native', '          Ingress      : Disabled']


def config(sello=None):
    return (['%s#show running-config' % SW, 'Building configuration...', '', 'Current configuration : 900 bytes', '!'] +
            (['! Last configuration change at %s by admin' % sello] if sello else []) +
            ['version 15.2', '!', 'hostname %s' % SW, '!', 'interface GigabitEthernet2/0/19', '!', 'end', ''])


def tasas(entrada, salida, cada='5 minute', puerto='GigabitEthernet2/0/19', cmd='show interfaces'):
    return ['%s#%s' % (SW, cmd), '%s is up, line protocol is up (connected)' % puerto,
            '  Hardware is Gigabit Ethernet, address is 0011.2233.4455 (bia 0011.2233.4455)',
            '  %s input rate %s bits/sec, 1000 packets/sec' % (cada, entrada),
            '  %s output rate %s bits/sec, 900 packets/sec' % (cada, salida), '']


class _Base(_Corrida):

    n = 0

    def correr(self, archivos):
        self.n += 1
        return self.corrida(archivos, 'in%d' % self.n)

    def filas(self, *lineas, prompt=SW + '#'):
        run = self.correr({'a.txt': [prompt + 'show monitor session all'] + list(lineas) + ['', prompt]})
        return run.tables['span_sessions']

    def clases(self, *lineas, **kw):
        return [(r['source'], r['direction'], r['destination'], r['span_kind'], r['source_kind'], r['vlan_filter'])
                for r in self.filas(*lineas, **kw)]


class TestSesiones(_Base):

    def test_columnas_al_final_con_nombre(self):
        self.assertEqual(N.TABLE_COLUMNS['span_sessions'][-4:], ['source_ref', 'span_kind', 'source_kind', 'vlan_filter'])
        self.assertEqual(N.TABLE_COLUMNS['interfaces'][-4:], ['source_ref'] + list(TASAS))
        for c in TASAS + ('span_kind', 'source_kind', 'vlan_filter'):
            self.assertIn(c, N.COLUMN_LABELS)

    def test_sesion_simple_da_los_valores_de_hoy(self):
        filas = self.filas(*sesion(*puertos('Gi2/0/19')))
        self.assertEqual([dict(r) for r in filas], [{
            'device_id': SW, 'session': '1', 'type': 'Local Session', 'state': '', 'source': 'Gi2/0/19',
            'direction': 'both', 'destination': 'Gi2/0/24', 'source_ref': 'a.txt:2', 'span_kind': 'local',
            'source_kind': 'interface', 'vlan_filter': ''}])

    def test_rango_una_fila_por_puerto(self):
        cuatro = ['Gi2/0/%d' % i for i in (19, 20, 21, 22)]
        for texto, espero in (('Gi2/0/19-22', cuatro), ('Gi2/0/19 - 22', cuatro),
                              ('Gi2/0/19-20,Te1/1/1,Gi2/0/22', cuatro[:2] + ['Te1/1/1', 'Gi2/0/22']),
                              ('Po1-2', ['Po1', 'Po2']), ('Gi2/0/19-19', cuatro[:1])):
            filas = self.clases(*sesion(*puertos(texto, 'RX Only')))
            self.assertEqual(filas, [(p, 'rx', 'Gi2/0/24', 'local', 'interface', '') for p in espero], texto)

    def test_rango_tope_64(self):
        self.assertEqual(len(self.filas(*sesion(*puertos('Gi1/0/1-64')))), 64)
        for igual in ('Gi1/0/1-65', 'Gi1/0/9-3', 'Gi1/0/1-999999999'):
            self.assertEqual([r['source'] for r in self.filas(*sesion(*puertos(igual)))], [igual])

    def test_vlan_de_origen_y_filtro(self):
        filas = self.clases(*sesion('Source VLANs           : ', '    RX Only            : 10,20-22',
                                    'Destination Ports      : Gi2/0/24', 'Filter VLANs           : 5,7-9'))
        self.assertEqual(filas, [(v, 'rx', 'Gi2/0/24', 'local', 'vlan', '5;7-9') for v in ('10', '20-22')])

    def test_filtro_ausente(self):
        for nada in ('None', 'filter not specified', ''):
            self.assertEqual([r['vlan_filter'] for r in self.filas(*sesion(*(puertos('Gi1/0/1') + ['Filter VLANs : ' + nada])))],
                             [''])

    def test_filtro_de_paquetes_no_es_origen(self):
        filas = self.clases(*sesion('Source Ports           : ', '    Both               : Gi1/0/1',
                                    'Filter Pkt Type        : ', '    RX Only            : Good',
                                    'Dest RSPAN VLAN        : 900', tipo='Remote Source Session'))
        self.assertEqual(filas, [('Gi1/0/1', 'both', '', 'rspan', 'interface', '')])

    def test_rspan_la_vlan_remota_no_es_destino(self):
        filas = self.clases(*sesion('Source VLANs           : ', '    RX Only            : 10',
                                    'Dest RSPAN VLAN        : 900', 'Filter VLANs           : 5',
                                    tipo='Remote Source Session'))
        self.assertEqual(filas, [('10', 'rx', '', 'rspan', 'vlan', '5')])
        filas = self.clases(*sesion('Source RSPAN VLAN      : 900', 'Destination Ports      : Gi2/0/24',
                                    tipo='Remote Destination Session'))
        self.assertEqual(filas, [('900', 'both', 'Gi2/0/24', 'rspan', 'vlan', '')])
        # 'None' no hace remota una sesión local
        filas = self.clases(*sesion(*(puertos('Gi1/0/1') + ['Dest RSPAN VLAN        : None'])))
        self.assertEqual(filas, [('Gi1/0/1', 'both', 'Gi2/0/24', 'local', 'interface', '')])

    def test_erspan(self):
        filas = self.clases(*sesion('Source Ports           : ', '    Both               : Gi1/0/1',
                                    'Destination IP Address : 192.0.2.9', tipo='ERSPAN Source Session'))
        self.assertEqual(filas, [('Gi1/0/1', 'both', '192.0.2.9', 'erspan', 'interface', '')])
        filas = self.clases(*sesion('Source IP Address      : 192.0.2.9', 'Destination Ports      : Gi2/0/24',
                                    tipo='ERSPAN Destination Session'))
        self.assertEqual(filas, [('192.0.2.9', 'both', 'Gi2/0/24', 'erspan', '', '')])

    def test_tipo_desconocido_y_origen_que_no_es_puerto(self):
        self.assertEqual(self.clases(*sesion(*puertos('CPU'), tipo='-')), [('CPU', 'both', 'Gi2/0/24', '', '', '')])

    def test_rotulo_source_sin_mas(self):
        self.assertEqual(self.clases(*sesion('Source                 : 1/1-2', 'Destination Ports      : 1/8')),
                         [(p, 'both', '1/8', 'local', 'interface', '') for p in ('1/1', '1/2')])

    def test_none_no_es_un_puerto(self):
        filas = self.clases(*sesion('Source Ports           : ', '    RX Only            : None',
                                    '    Both               : Gi1/0/1', 'Destination Ports      : Gi2/0/24'))
        self.assertEqual(filas, [('Gi1/0/1', 'both', 'Gi2/0/24', 'local', 'interface', '')])

    def test_nxos(self):
        filas = self.clases('   session 1', '---------------', 'type              : local', 'state             : up',
                            'source intf       : ', '    rx            : Eth1/1        Eth1/2', '    tx            : Eth1/1',
                            'source VLANs      : ', '    rx            : 10,20-21', 'filter VLANs      : filter not specified',
                            'destination ports : Eth1/48', prompt=NX + '# ')
        self.assertEqual(filas, [(p, d, 'Eth1/48', 'local', k, '') for p, d, k in (
            ('Eth1/1', 'rx', 'interface'), ('Eth1/2', 'rx', 'interface'), ('Eth1/1', 'tx', 'interface'),
            ('10', 'rx', 'vlan'), ('20-21', 'rx', 'vlan'))])

    def test_dell_os10(self):
        dev = N.DeviceData()
        b = N.Block('cisco', 'show monitor session all', 1, 'a.txt')
        b.lines = list(enumerate((
            '1  ethernet1/1/1  ethernet1/1/2  both  N/A  N/A  N/A  N/A  true  Is UP',
            '2  vlan10  vlan100  rx  N/A  N/A  N/A  N/A  true  Is UP',
            '3  ethernet1/1/1  remote-ip  tx  192.0.2.1  192.0.2.2  0  255  false  Down'), 2))
        N.parse_span(b, dev, None)
        self.assertEqual([(r['source'], r['destination'], r['span_kind'], r['source_kind']) for r in dev.span],
                         [('ethernet1/1/1', 'ethernet1/1/2', 'local', 'interface'), ('vlan10', '', 'rspan', 'vlan'),
                          ('ethernet1/1/1', 'remote-ip', 'erspan', 'interface')])

    def test_dos_archivos_en_los_dos_ordenes(self):
        a = ['%s#show monitor session all' % SW] + sesion(*puertos('Gi2/0/19-20'))
        b = ['%s#show monitor session all' % SW] + sesion(*puertos('Gi2/0/20-21'))
        vistas = []
        for uno, otro in ((a, b), (b, a)):
            filas = self.correr({'a.txt': uno, 'b.txt': otro}).tables['span_sessions']
            vistas.append(sorted((r['source'], r['span_kind'], r['source_kind']) for r in filas))
        self.assertEqual(vistas[0], vistas[1])
        self.assertEqual([v[0] for v in vistas[0]], ['Gi2/0/19', 'Gi2/0/20', 'Gi2/0/21'])


class TestTasas(_Base):

    def leer(self, archivos, puerto='GigabitEthernet2/0/19', did=SW):
        run = self.correr(archivos)
        self.dev = run.registry[did]
        return next(tuple(r[c] for c in TASAS) for r in run.tables['interfaces']
                    if r['device_id'] == did and r['interface'] == puerto)

    def en_todos_los_ordenes(self, *capturas):
        vistas = set(self.leer(dict(zip(('a.txt', 'b.txt', 'c.txt'), orden))) for orden in itertools.permutations(capturas))
        self.assertEqual(len(vistas), 1, vistas)
        return vistas.pop()

    def test_ios(self):
        self.assertEqual(self.leer({'a.txt': tasas(400000000, 200000000)}), ('400000000', '200000000', '300'))
        self.assertEqual(self.leer({'a.txt': tasas(0, 5, '30 second')}), ('0', '5', '30'))

    def test_sin_tasas_queda_vacio(self):
        self.assertEqual(self.leer({'a.txt': tasas(1, 2)[:3]}), ('', '', ''))
        self.assertEqual(self.leer({'a.txt': tasas(1, 2)[:4]}), ('1', '', '300'))
        asa = ['lab-fw-95# show interface', 'Interface GigabitEthernet0/1 "inside", is up, line protocol is up',
               '      1 minute input rate 10 pkts/sec,  1234 bytes/sec']
        self.assertEqual(self.leer({'a.txt': asa}, 'GigabitEthernet0/1', 'lab-fw-95'), ('', '', ''))

    def test_cada_interfaz_la_suya(self):
        dos = tasas(10, 20) + tasas(30, 40, puerto='GigabitEthernet2/0/20')[1:]
        self.assertEqual(self.leer({'a.txt': dos}), ('10', '20', '300'))
        self.assertEqual(self.leer({'a.txt': dos}, 'GigabitEthernet2/0/20'), ('30', '40', '300'))

    def test_nxos_vale_el_primer_intervalo(self):
        nx = [NX + '# show interface Ethernet1/1', 'Ethernet1/1 is up', 'admin state is up, Dedicated Interface',
              '  Load-Interval #1: 30 seconds', '    30 seconds input rate 3928 bits/sec, 4 packets/sec',
              '    30 seconds output rate 4184 bits/sec, 5 packets/sec',
              '    input rate 3.93 Kbps, 4 pps; output rate 4.18 Kbps, 5 pps',
              '  Load-Interval #2: 5 minute (300 seconds)', '    300 seconds input rate 111 bits/sec, 1 packets/sec',
              '    300 seconds output rate 222 bits/sec, 1 packets/sec']
        self.assertEqual(self.leer({'a.txt': nx}, 'Ethernet1/1', NX), ('3928', '4184', '30'))
        # sin la salida del primer intervalo no se mezcla con la del segundo
        self.assertEqual(self.leer({'a.txt': nx[:5] + nx[6:]}, 'Ethernet1/1', NX), ('3928', '', '30'))
        self.assertEqual(self.leer({'a.txt': nx[:5] + nx[-1:]}, 'Ethernet1/1', NX), ('3928', '', '30'))

    def test_no_toma_las_tasas_de_otra_interfaz(self):
        """Falta o no se reconoce el encabezado de la segunda: sus tasas no son de la primera (validación 1)."""
        otra = tasas(0, 7, puerto='Serial0/0/0')[1:]
        hw = '  Hardware is GT96K Serial'
        una, sola = tasas(900, 800), tasas(1, 2)[:3]
        for cab in ('Serial0/0/0 is standby mode, line protocol is down', 'Serial0/0/1 is reset, line protocol is down',
                    ' --More--         Serial0/0/0 is down, line protocol is down', 'Ethernet1/2 is suspended'):
            for resto in ([cab] + otra[2:], [cab, hw] + otra[2:]):
                self.assertEqual(self.leer({'a.txt': una + resto}), ('900', '800', '300'), cab)
                self.assertEqual(self.leer({'a.txt': sola + resto}), ('', '', ''), cab)
        # sin encabezado: lo delata la segunda línea Hardware o la segunda tasa de entrada
        self.assertEqual(self.leer({'a.txt': sola + [hw] + otra[2:]}), ('', '', ''))
        self.assertEqual(self.leer({'a.txt': una + otra[2:]}), ('900', '800', '300'))
        self.assertEqual(self.leer({'a.txt': una[:4] + otra[2:]}), ('900', '', '300'))
        # IOS-XE sin el módulo: dos líneas Hardware de la misma interfaz
        self.assertEqual(self.leer({'a.txt': una[:2] + ['  Hardware is not present'] + una[2:]}), ('900', '800', '300'))
        # la descripción no es un encabezado
        desc = una[:3] + ['  Description: Gi1/0/9 is spare, line protocol is down'] + una[3:]
        self.assertEqual(self.leer({'a.txt': desc}), ('900', '800', '300'))

    def test_con_filtro_no_hay_tasas(self):
        for filtro in ('include line protocol is up|rate', 'exclude is down', 'include 0/19 is|input rate 0'):
            cmd = 'show interfaces | ' + filtro
            self.assertEqual(self.leer({'a.txt': tasas(900, 800, cmd=cmd) + tasas(0, 0)[3:]}), ('', '', ''), filtro)

    def test_comandos_que_dan_la_tasa(self):
        for uno, otro in itertools.permutations((tasas(10, 20) + tasas(1, 2, puerto='Vlan1')[1:], tasas(10, 20))):
            self.leer({'a.txt': uno, 'b.txt': otro})
            self.assertEqual(self.dev.ifaces['gigabitethernet2/0/19']['rate_cmds'], {('a.txt', 1), ('b.txt', 1)})

    def test_en_una_captura_vale_el_ultimo_comando(self):
        uno = tasas(10, 20) + tasas(30, 40, cmd='show interfaces GigabitEthernet2/0/19')
        self.assertEqual(self.leer({'a.txt': uno}), ('30', '40', '300'))
        self.assertEqual(self.dev.ifaces['gigabitethernet2/0/19']['rate_cmds'], {('a.txt', 7)})

    def test_varias_capturas_vale_la_mas_reciente(self):
        self.assertEqual(self.en_todos_los_ordenes(config(LUN) + tasas(10, 20), config(MIE) + tasas(30, 40)),
                         ('30', '40', '300'))
        # la más reciente no trae tasas: valen las de la otra
        self.assertEqual(self.en_todos_los_ordenes(config(LUN) + tasas(10, 20), config(MIE)), ('10', '20', '300'))

    def test_varias_capturas_que_no_se_pueden_ordenar(self):
        self.assertEqual(self.en_todos_los_ordenes(tasas(10, 20), tasas(30, 40)), DESCONOCIDAS)
        self.assertEqual(self.en_todos_los_ordenes(tasas(10, 20), tasas(10, 20, '30 second')), DESCONOCIDAS)
        self.assertEqual(self.en_todos_los_ordenes(config(LUN) + tasas(10, 20), config(MIE) + tasas(30, 40), tasas(5, 6)),
                         DESCONOCIDAS)
        self.assertEqual(self.en_todos_los_ordenes(tasas(10, 20), tasas(10, 20)), ('10', '20', '300'))


if __name__ == '__main__':
    unittest.main()
