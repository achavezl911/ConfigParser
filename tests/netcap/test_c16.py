# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-16): topología (D-145) y ciclo de vida (D-154). Solo muestras sintéticas."""

import csv
import datetime
import itertools
import os
import tempfile
import types
import unittest

from motor.netcap import analisis as A
from motor.netcap import util as U
from motor.netcap.modelo import Block, DeviceData
from motor.netcap.parsers import cisco, hios, redundancia_vecinos

MACS = ('0011.aabb.cc01', '00:11:aa:bb:cc:01', '00-11-aa-bb-cc-01', '0011-aabb-cc01', '0011aabbcc01')


def equipo(did, ip='', nombre=None, vecinos=()):
    dev = DeviceData()
    dev.device_id = did
    if nombre != '':
        dev.hostnames.append(('prompt', nombre or did))
    if ip:
        dev.iface('Vlan1')['ipv4'] = ip
    for i, v in enumerate(vecinos, 1):
        nb = {'protocol': 'cdp', 'neighbor_id': '', 'neighbor_ip': '', 'local_interface': '', 'remote_interface': '',
              'remote_name': '', 'ref': '%s.txt:%d' % (did, i)}
        nb.update(v)
        nb['neighbor_id'] = nb['neighbor_id'] or nb['remote_name']
        dev.neighbors.append(nb)
    return dev


def v(nombre='', local='', remoto='', ip='', proto='cdp', **otros):
    return dict(otros, protocol=proto, remote_name=nombre, local_interface=local, remote_interface=remoto, neighbor_ip=ip)


def leidos(lector, *lineas):
    """Los vecinos que saca de esas líneas el lector de verdad."""
    b, dev = Block('', '', 1, 'x.txt'), DeviceData()
    b.lines = list(enumerate(lineas, 2))
    lector(b, dev, None)
    return dev.neighbors


def filas(*equipos):
    return [(r['a_device'], r['a_interface'], r['b_device'], r['b_interface'], r['via'], r['resolved'])
            for r in A.build_topology(None, list(equipos))]


def nodos(*equipos):
    return [r[2] for r in filas(*equipos)]


class TestVecinoConNombre(unittest.TestCase):
    """(a) La IP sola no resuelve a un vecino que dijo otro nombre."""

    def test_ip_de_otra_celda(self):
        for proto in A.NAMED_NEIGHBORS:
            with self.subTest(proto=proto):
                sw = equipo('sw1', vecinos=[v('robot-c1.planta', 'Gi1/0/5', 'Gi0/1', '192.0.2.20', proto)])
                self.assertEqual(filas(sw, equipo('plc2', '192.0.2.20')),
                                 [('sw1', 'sw1:GigabitEthernet1/0/5', 'UNRESOLVED:%s:robot-c1.planta' % proto,
                                   'GigabitEthernet0/1', proto, 'no')])

    def test_la_ip_confirma_un_nombre_compatible(self):
        # dominio que host_key no quita, nombre capturado con dominio, primera palabra y equipo sin nombre conocido
        for dicho, did, nombre in (('robot.planta', 'robot', None), ('robot', 'robot.planta', None),
                                   ('Nave', 'nave 4', 'Nave 4'), ('robot', 'captura1', ''), ('fw', 'fw_cliente', 'fw/CLIENTE')):
            with self.subTest(dicho=dicho, did=did):
                sw = equipo('sw1', vecinos=[v(dicho, 'Gi1/0/5', ip='192.0.2.20')])
                r = filas(sw, equipo(did, '192.0.2.20', nombre))
                self.assertEqual([x[5] for x in r], ['yes'])
                self.assertEqual({r[0][0], r[0][2]}, {'sw1', did})

    def test_sin_nombre_vale_la_ip(self):
        for dicho in MACS + ('not advertised', '- not advertised', ''):
            with self.subTest(dicho=dicho):
                sw = equipo('sw1', vecinos=[v(dicho, 'Gi1/0/5', ip='192.0.2.20')])
                self.assertEqual(nodos(sw, equipo('zplc', '192.0.2.20')), ['zplc'])
                self.assertEqual(filas(sw, equipo('a', '192.0.2.20'), equipo('b', '192.0.2.20'))[0][5], 'no')

    def test_nombre_exacto_y_serie_de_nxos(self):
        for dicho in ('leaf9', 'LEAF9.lab.example', 'leaf9(FDO0000X0X0)'):
            sw = equipo('sw1', vecinos=[v(dicho, 'Eth1/1', ip='192.0.2.99')])
            self.assertEqual(filas(equipo('leaf9'), equipo('otro', '192.0.2.99'), sw)[0][:3:2], ('leaf9', 'sw1'))

    def test_una_ip_por_nombre(self):
        self.assertEqual(nodos(equipo('sw1', vecinos=[v('192.0.2.20', 'Gi1/0/5')]), equipo('zplc', '192.0.2.20')), ['zplc'])

    def test_ospf_y_bgp_siguen_por_ip(self):
        for proto in ('ospf', 'bgp', 'eigrp'):
            sw = equipo('sw1', vecinos=[v('', 'Vlan1', ip='192.0.2.20', proto=proto)])
            self.assertEqual(nodos(sw, equipo('zr', '192.0.2.20')), ['zr'])


class TestNoEsSuVecino(unittest.TestCase):
    """Ningún equipo se resuelve como vecino de sí mismo, por ninguno de los caminos."""

    def test_por_ip_por_nombre_y_por_nombre_con_forma_de_ip(self):
        for nb in (v('', 'Gi1/0/1', ip='192.0.2.1'), v('sw1', 'Gi1/0/1'), v('sw1', 'Gi1/0/1', ip='192.0.2.1'),
                   v('Switch', 'Gi1/0/1', ip='192.0.2.1'), v('192.0.2.1', 'Gi1/0/1')):
            with self.subTest(nb=nb):
                r = filas(equipo('sw1', '192.0.2.1', vecinos=[nb]), equipo('sw2'))
                self.assertEqual([x[5] for x in r], ['no'])


class TestUnNodoPorVecino(unittest.TestCase):
    """(b) Ni una MAC cortada ni un nombre que no identifica funden vecinos."""

    def test_host_key_no_corta_una_mac(self):
        for mac in MACS:
            self.assertEqual(U.host_key(mac.upper()), mac)
        self.assertEqual(U.host_key('0011.aabb.example'), '0011')
        self.assertEqual(U.host_key('sw1.lab.example'), 'sw1')

    def test_tres_telefonos(self):
        macs = ['0011.aabb.cc0%d' % i for i in (1, 2, 3)]
        sw = equipo('sw1', vecinos=[v(m, 'Gi1/0/%d' % i, m, proto='lldp') for i, m in enumerate(macs)])
        self.assertEqual(nodos(sw), ['UNRESOLVED:lldp:' + m for m in macs])

    def test_nombres_que_no_identifican(self):
        for nombre in sorted((A.NO_NAME | A.FACTORY_NAMES) - {''}):
            with self.subTest(nombre=nombre):
                vecinos = [v(nombre, 'Gi1/0/%d' % i, 'Gi0/1') for i in (1, 2)] + [v(nombre, 'Gi1/0/1', 'Gi0/2')]
                # un equipo capturado con ese mismo nombre no se los queda
                r = [x for x in nodos(equipo('sw1', vecinos=vecinos), equipo('sw2', vecinos=vecinos[:1]), equipo(nombre))]
                self.assertEqual(len(set(r)), 4)
                self.assertTrue(all(x.startswith('UNRESOLVED:cdp:') for x in r))

    def test_el_mismo_vecino_en_dos_comandos_es_un_nodo(self):
        sw = equipo('sw1', vecinos=[v('Switch', 'Gi1/0/1', 'Gi0/1'),
                                    v('Switch', 'GigabitEthernet1/0/1', 'GigabitEthernet0/1', '192.0.2.7')])
        self.assertEqual(nodos(sw), ['UNRESOLVED:cdp:Switch (sw1:GigabitEthernet1/0/1)'])

    def test_de_fabrica_con_su_ip(self):
        sw = equipo('sw1', vecinos=[v('Switch', 'Gi1/0/1', 'Gi0/1', '192.0.2.7')])
        self.assertEqual(nodos(sw, equipo('switch', '192.0.2.7')), ['switch'])
        self.assertIn('UNRESOLVED', nodos(sw, equipo('zplc', '192.0.2.7'))[0])

    def test_un_nombre_propio_visto_por_dos_sigue_en_un_nodo(self):
        r = filas(equipo('sw1', vecinos=[v('radio', 'Gi1/0/1')]), equipo('sw2', vecinos=[v('radio', 'Gi1/0/1')]))
        self.assertEqual([x[:3:2] for x in r], [('sw1;sw2', 'UNRESOLVED:cdp:radio')])


class TestParesDePuertos(unittest.TestCase):
    """(c) Una fila por enlace."""
    A1 = [v('sw2', 'Gi1/0/1', 'Gi1/0/2'), v('sw2', 'Gi1/0/2', 'Gi1/0/1')]
    B1 = [v('sw1', 'Gi1/0/2', 'Gi1/0/1'), v('sw1', 'Gi1/0/1', 'Gi1/0/2')]
    G1, G2 = 'GigabitEthernet1/0/1', 'GigabitEthernet1/0/2'

    def test_cruzados_en_cualquier_orden(self):
        for a in itertools.permutations(self.A1):
            for b in itertools.permutations(self.B1):
                self.assertEqual(filas(equipo('sw1', vecinos=a), equipo('sw2', vecinos=b)),
                                 [('sw1', self.G1, 'sw2', self.G2, 'cdp', 'yes'), ('sw1', self.G2, 'sw2', self.G1, 'cdp', 'yes')])

    def test_visto_de_un_solo_lado(self):
        self.assertEqual(len(filas(equipo('sw1', vecinos=self.A1), equipo('sw2'))), 2)

    def test_otro_protocolo(self):
        ospf = [v('', 'Vlan1', ip='192.0.2.2', proto='ospf')]
        uno = filas(equipo('sw1', vecinos=self.A1[:1] + ospf), equipo('sw2', '192.0.2.2'))
        self.assertEqual(uno, [('sw1', self.G1 + ';Vlan1', 'sw2', self.G2, 'cdp;ospf', 'yes')])
        dos = filas(equipo('sw1', vecinos=self.A1 + ospf), equipo('sw2', '192.0.2.2'))
        self.assertEqual([x[1:5:3] for x in dos], [(self.G1, 'cdp'), (self.G2, 'cdp'), ('Vlan1', 'ospf')])

    def test_puerto_con_dos_nombres_es_un_enlace(self):
        # LLDP da la MAC del puerto y CDP su nombre
        r = filas(equipo('sw1', vecinos=self.A1 + [v('sw2', 'Gi1/0/1', '0011.aabb.cc01', proto='lldp')]), equipo('sw2'))
        self.assertEqual([x[1:5] for x in r], [(self.G1, 'sw2', '0011.aabb.cc01;' + self.G2, 'cdp;lldp'),
                                               (self.G2, 'sw2', self.G1, 'cdp')])

    def test_sin_puerto_remoto(self):
        r = filas(equipo('sw1', vecinos=[v('sw2', 'Gi1/0/1'), v('sw2', 'Gi1/0/2')]), equipo('sw2'))
        self.assertEqual([x[1] for x in r], [self.G1, self.G2])
        r = filas(equipo('sw1', vecinos=[v('sw2', 'Gi1/0/1')]), equipo('sw2', vecinos=[v('sw1', 'Gi1/0/2')]))
        self.assertEqual([x[1:4] for x in r], [(self.G1, 'sw2', self.G2)])


class TestPuertoEscritoDistinto(unittest.TestCase):
    """(c) El puerto anunciado no siempre es el nombre que le da su equipo: un enlace no sale dos veces."""
    M = '0011.aabb.00%02d'

    def test_un_enlace_por_la_mac_de_sus_puertos(self):
        r = filas(equipo('sw1', vecinos=[v('sw2', 'Gi1/0/3', self.M % 21, proto='lldp')]),
                  equipo('sw2', vecinos=[v('sw1', 'Gi1/0/7', self.M % 11, proto='lldp')]))
        self.assertEqual(r, [('sw1', self.M % 11 + ';GigabitEthernet1/0/3', 'sw2', self.M % 21 + ';GigabitEthernet1/0/7',
                              'lldp', 'yes')])

    def test_varios_que_no_se_emparejan_van_en_una_fila(self):
        a = [v('sw2', 'Gi1/0/%d' % i, self.M % (20 + i), proto='lldp') for i in (1, 2)]
        b = [v('sw1', 'Gi1/0/%d' % i, self.M % (10 + i), proto='lldp') for i in (7, 8)]
        self.assertEqual(len(filas(equipo('sw1', vecinos=a), equipo('sw2', vecinos=b))), 1)
        # de un solo lado no hay nada que contar dos veces
        self.assertEqual(len(filas(equipo('sw1', vecinos=a), equipo('sw2'))), 2)
        # un tercer enlace que sí se empareja conserva su fila
        a.append(v('sw2', 'Gi1/0/3', 'Gi1/0/9', proto='lldp'))
        b.append(v('sw1', 'Gi1/0/9', 'Gi1/0/3', proto='lldp'))
        r = filas(equipo('sw1', vecinos=a), equipo('sw2', vecinos=b))
        self.assertEqual(len(r), 2)
        self.assertIn(('sw1', 'GigabitEthernet1/0/3', 'sw2', 'GigabitEthernet1/0/9', 'lldp', 'yes'), r)

    def test_un_puerto_conocido_del_otro_no_se_junta(self):
        sw2 = equipo('sw2', vecinos=[v('sw1', 'Gi1/0/7', self.M % 11, proto='lldp')])
        sw2.iface('GigabitEthernet1/0/8')
        self.assertEqual(len(filas(equipo('sw1', vecinos=[v('sw2', 'Gi1/0/3', 'Gi1/0/8', proto='lldp')]), sw2)), 2)

    def test_puerto_de_un_bridge(self):
        pares = ((1, 5), (2, 6))
        r = filas(equipo('mk1', vecinos=[v('mk2', 'ether%d' % a, 'bridge1/ether%d' % b, proto='mndp') for a, b in pares]),
                  equipo('mk2', vecinos=[v('mk1', 'ether%d' % b, 'bridge1/ether%d' % a, proto='mndp') for a, b in pares]))
        self.assertEqual([x[1:4] for x in r], [('ether1', 'mk2', 'ether5'), ('ether2', 'mk2', 'ether6')])


    def test_puerto_y_bridge_separados_por_coma(self):
        pares = ((1, 5), (2, 6))
        for forma in ('ether%d,bridge1', 'bridge1,ether%d'):
            for anuncio in ('ether%d', 'bridge1/ether%d'):
                with self.subTest(forma=forma, anuncio=anuncio):
                    r = filas(equipo('mk1', vecinos=[v('mk2', forma % a, anuncio % b, proto='mndp') for a, b in pares]),
                              equipo('mk2', vecinos=[v('mk1', forma % b, anuncio % a, proto='mndp') for a, b in pares]))
                    self.assertEqual([x[1:4] for x in r], [(forma % a, 'mk2', forma % b) for a, b in pares])


class TestNombreCortado(unittest.TestCase):
    """(d) La tabla breve de LLDP corta el nombre a 20 letras."""
    LARGO = 'sw-planta-ensamble-07'

    def corto(self, nombre=LARGO, local='Gi1/0/49', **k):
        return v(nombre[:20], local, 'Gi1/0/50', proto='lldp', capabilities='B,R', **k)

    def test_un_solo_candidato(self):
        self.assertEqual(filas(equipo('nucleo', vecinos=[self.corto()]), equipo(self.LARGO))[0][:3:2], ('nucleo', self.LARGO))

    def test_dos_candidatos(self):
        n = equipo('nucleo', vecinos=[self.corto()])
        cortado = 'UNRESOLVED:lldp:%s (nucleo:GigabitEthernet1/0/49)' % self.LARGO[:20]
        self.assertEqual(nodos(n, equipo(self.LARGO), equipo(self.LARGO[:-1] + '8')), [cortado])
        self.assertEqual(nodos(n, equipo(self.LARGO), equipo(self.LARGO[:20])), [cortado])
        # el segundo no se capturó, pero otro equipo lo nombra
        self.assertIn(cortado, nodos(n, equipo(self.LARGO), equipo('otro', vecinos=[v(self.LARGO[:-1] + '8', 'Gi1/0/1')])))

    def test_el_mismo_con_dominio_no_es_otro_candidato(self):
        n = equipo('nucleo', vecinos=[self.corto()])
        otro = equipo('otro', vecinos=[v(self.LARGO + '.planta', 'Gi1/0/1')])
        self.assertEqual(filas(n, equipo(self.LARGO), otro)[0][:3:2], ('nucleo', self.LARGO))

    def test_el_nombre_entero_en_el_mismo_puerto(self):
        otro = self.LARGO[:-1] + '8'
        n = equipo('nucleo', vecinos=[self.corto(), v(otro, 'GigabitEthernet1/0/49', 'Gi1/0/50')])
        self.assertEqual(sorted(nodos(n, equipo(self.LARGO))), ['UNRESOLVED:cdp:' + otro, 'UNRESOLVED:lldp:' + otro])

    def test_cortado_dentro_del_dominio(self):
        for entero in ('sw-planta-ensamb.lab.example', 'sw-planta-ensamble.planta'):
            with self.subTest(entero=entero):
                n = equipo('nucleo', vecinos=[self.corto(entero)])
                self.assertEqual(nodos(n, equipo(entero.split('.')[0])), [entero.split('.')[0]])

    def test_solo_si_puede_estar_cortado(self):
        for vecino in (v(self.LARGO[:20], 'Gi1/0/49', capabilities='S'), v(self.LARGO[:20], 'Gi1/0/49', proto='lldp'),
                       v(self.LARGO[:19], 'Gi1/0/49', proto='lldp', capabilities='B'),
                       self.corto(remote_version='')):
            self.assertIn('UNRESOLVED', nodos(equipo('nucleo', vecinos=[vecino]), equipo(self.LARGO))[0])


    def test_solo_la_tabla_breve_de_ios_corta(self):
        # los lectores de verdad, para que la marca siga siendo cierta si cambian
        corto, entero = self.LARGO[:20], equipo(self.LARGO)
        tabla = leidos(redundancia_vecinos.parse_lldp_brief_dell,
                       'Device ID           Local Intf     Hold-time  Capability      Port ID',
                       corto + 'Gi1/0/49       120        B,R             Gi1/0/50')
        self.assertEqual(nodos(equipo('nucleo', vecinos=tabla), entero), [self.LARGO])
        for lector, lineas in (
                (hios.parse_hios_lldp, ('Remote data, 1/1 - #1', 'Chassis ID........ 00:11:22:33:44:55',
                                        'System Name....... ' + corto, 'Port ID........... 1/2')),
                (redundancia_vecinos.parse_lldpd_neighbors, ('Interface:    eth1, via: LLDP, RID: 1, Time: 1 day',
                                                             '    SysName:      ' + corto, '    PortID:       ifname eth2')),
                (redundancia_vecinos.parse_lldp_brief_dell, ('Loc PortID       Rem Host Name          Rem Port Id',
                                                             'Te1/1            ' + corto + '   Te1/2')),
                (cisco.parse_lldp_detail, ('-' * 48, 'Local Intf: Gi1/0/49', 'Chassis id: 0011.aabb.cc01', 'Port id: Gi1/0/50',
                                           'System Name: ' + corto))):
            with self.subTest(lector=lector.__name__):
                vecinos = leidos(lector, *lineas)
                self.assertEqual([nb['remote_name'] for nb in vecinos], [corto])
                self.assertEqual(nodos(equipo('nucleo', vecinos=vecinos), entero), ['UNRESOLVED:lldp:' + corto])

    def hermano(self, n, *vistos):
        nombre = 'sw-planta-norte-acceso-%02d' % n
        return equipo(nombre, vecinos=[v(nombre[:20], a, b, proto='lldp', capabilities='B') for a, b in vistos])

    def nodo(self, uno):
        return 'UNRESOLVED:lldp:sw-planta-norte-acce (%s:GigabitEthernet1/0/49)' % uno.device_id

    def test_hermanos_con_solo_la_tabla_breve_no_se_unen(self):
        # en un anillo cableado 49 con 50 los puertos coinciden aunque no sean vecinos
        uno, dos = (self.hermano(n, ('Gi1/0/49', 'Gi1/0/50'), ('Gi1/0/50', 'Gi1/0/49')) for n in (1, 5))
        r = filas(uno, dos)
        self.assertEqual([x[5] for x in r], ['no'] * 4)
        self.assertIn(self.nodo(uno), [x[2] for x in r])

    def test_hermano_que_lo_vio_con_el_nombre_entero(self):
        uno = self.hermano(1, ('Gi1/0/49', 'Gi1/0/50'))
        for proto in ('cdp', 'lldp'):
            for dicho, local, remoto, vale in ((uno.device_id, 'Gi1/0/50', 'Gi1/0/49', True),
                                               (uno.device_id, 'Gi1/0/51', 'Gi1/0/49', False),
                                               (uno.device_id, 'Gi1/0/50', 'Gi1/0/48', False),
                                               ('sw-planta-norte-acceso-09', 'Gi1/0/50', 'Gi1/0/49', False)):
                with self.subTest(proto=proto, dicho=dicho, local=local, remoto=remoto):
                    dos = equipo('sw-planta-norte-acceso-02', vecinos=[v(dicho, local, remoto, proto=proto)])
                    r = [x[2] for x in filas(uno, dos, self.hermano(3))]
                    self.assertEqual(self.nodo(uno) in r, not vale)
                    self.assertEqual(len(r), 1 if vale else 2)

    def test_su_propio_nombre_en_el_mismo_puerto_no_lo_completa(self):
        uno = self.hermano(1, ('Gi1/0/49', 'Gi1/0/50'))
        uno.neighbors += equipo('', vecinos=[v(uno.device_id, 'Gi1/0/49', 'Gi1/0/50')]).neighbors
        self.assertNotIn('UNRESOLVED:lldp:' + uno.device_id, nodos(uno))

    def test_un_candidato_que_no_lo_vio_no_es(self):
        n = equipo('nucleo', vecinos=[self.corto()])
        for visto, vale in (('otro', False), ('nucleo', True)):
            r = filas(n, equipo(self.LARGO, vecinos=[v(visto, 'Gi1/0/50', 'Gi1/0/49', proto='lldp')]))
            self.assertEqual({x[5] for x in r}, {'yes'} if vale else {'no'})

    def test_un_nombre_de_20_que_puede_estar_cortado_no_es_el_entero(self):
        uno = equipo('sw-acceso-edificio-1', vecinos=[self.corto('sw-acceso-edificio-10')])   # se lee como el suyo
        diez = equipo('sw-acceso-edificio-10',
                      vecinos=[v(uno.device_id, 'Gi1/0/50', 'Gi1/0/49', proto='lldp', capabilities='B')])
        self.assertNotIn('yes', [x[5] for x in filas(uno, diez)])

    def test_nombre_exacto_aunque_su_tabla_no_traiga_al_que_mira(self):
        exacto = equipo(self.LARGO[:20], vecinos=[v('otro', 'Gi1/0/1', proto='lldp')])
        self.assertIn(('nucleo', self.LARGO[:20]), [x[:3:2] for x in filas(equipo('nucleo', vecinos=[self.corto()]), exacto)])

    def test_dos_cortados_sin_capturar_son_dos_nodos(self):
        self.assertEqual(len(nodos(equipo('nucleo', vecinos=[self.corto(), self.corto(local='Gi1/0/48')]))), 2)


class TestCiclo(unittest.TestCase):
    TITULO = 'type,value,end_of_sale,end_of_support,note\n'

    def leer(self, texto, titulo=TITULO):
        fd, ruta = tempfile.mkstemp(suffix='.csv', prefix='c16_')
        self.addCleanup(os.remove, ruta)
        with os.fdopen(fd, 'wb') as fh:
            fh.write((titulo + texto).encode('utf-8'))
        return A.load_lifecycle(ruta)

    def anotar(self, rows, version='', modelo=''):
        avisos = []
        dev = types.SimpleNamespace(model=modelo, sw_version=version, facts={})
        A.annotate_lifecycle(types.SimpleNamespace(lifecycle=rows, started=datetime.datetime(2026, 12, 1), warn=avisos.append),
                             [dev])
        return dev.facts.get('lifecycle', ''), avisos

    def test_punto_y_coma_igual_que_coma(self):
        fila = 'version,9.14(3)18,2020-01-01,2024-06-30,x\n'
        coma = self.leer(fila)
        self.assertEqual(coma, self.leer(fila.replace(',', ';'), self.TITULO.replace(',', ';')))
        self.assertEqual(coma, self.leer(fila.replace(',', ';') + ';;;;\r\n', '\ufeff;;;;\r\n' + self.TITULO.replace(',', ';')))
        self.assertEqual((len(coma), coma.notes), (1, []))
        self.assertEqual(self.leer('version;17.9;;2030-01-31;fin, según la carta\n', self.TITULO.replace(',', ';'))[0]['nota'],
                         'fin, según la carta')

    def test_sin_columnas_se_detiene_con_la_linea(self):
        columnas = self.TITULO.strip().split(',')
        malos = [('version,9.1,2020-01-01,2021-01-01,x\n', 1), ('', 1), ('"' + self.TITULO.strip() + '"\n', 1),
                 ('\n\ntipo|valor\n', 3)]
        malos += [(','.join(c for c in columnas if c != falta) + '\n', 1) for falta in columnas[:4]]
        for titulo, linea in malos:
            with self.subTest(titulo=titulo):
                with self.assertRaisesRegex(A.FatalError, r'--lifecycle must have .*\(line %d; missing: ' % linea):
                    self.leer('', titulo)

    def test_csv_roto(self):
        # el límite de csv es de todo el proceso y otro módulo lo sube: no puede cambiar el resultado
        antes = csv.field_size_limit()
        self.addCleanup(csv.field_size_limit, antes)
        buena = 'model,X1,,2030-01-31,\n'
        for limite in (131072, 2 ** 31 - 1):
            csv.field_size_limit(limite)
            for mala in ('model,X2,,2030-01-31,%s\n' % ('x' * 140000), 'model,X2,,2030-01-31,%s\n' % ('x' * 40000),
                         'model,"C9300,,2020-01-31,x\nversion,9.14,,2020-01-31,y\n', 'model,X2,,2020-01-31,"nota\n' + buena,
                         'model,"C9300,,2020-01-31,x\nversion,9.14,,2020-01-31,"y"\n',
                         'model,"C9300,,2020-01-31,x\nversion,",,2020-01-31,y\n'):
                with self.subTest(limite=limite, mala=mala[:60]):
                    with self.assertRaisesRegex(A.FatalError, r'not a valid CSV file \(line 4: a quote is misplaced or not closed'):
                        self.leer(buena + '\n' + mala)

    def test_nota_de_varias_lineas(self):
        rows = self.leer('model,X1,,2030-01-31,"una ""nota""\ny otra"\nequipo,X2,,,\n')
        self.assertEqual(rows[0]['nota'], 'una "nota" y otra')
        self.assertEqual(rows.notes, ['line 4 is not used: the type must be model or version'])

    def test_solo_el_encabezado_avisa_y_sigue(self):
        for resto in ('', '\n', ',,,,\n'):
            nota, avisos = self.anotar(self.leer(resto), '9.1')
            self.assertEqual((nota, avisos), ('', ['lifecycle.csv, line 1: there are no rows below the header, no date is checked']))
        self.assertEqual(self.anotar(A.load_lifecycle(None), '9.1'), ('', []))

    def test_fechas(self):
        for texto, iso in (('2031-02-01', '2031-02-01'), ('2031/2/1', '2031-02-01'), ('31/01/2021', '2021-01-31'),
                           ('01/31/2021', '2021-01-31'), ('31-01-2021', '2021-01-31'), ('31.1.2021', '2021-01-31'),
                           ('05/05/2030', '2030-05-05'), ('01/02/2031', ''), ('31/02/2031', ''), ('2031-13-01', ''),
                           ('31/01/21', ''), ('01/02-2031', ''), ('pronto', '')):
            with self.subTest(texto=texto):
                rows = self.leer('model,X1,,%s,\n' % texto)
                self.assertEqual(rows[0]['fin_soporte'], iso)
                self.assertEqual(len(rows.notes), 0 if iso else 1)

    def test_avisos_con_linea(self):
        rows = self.leer('version,9.14,01/02/2029,01/02/2031,x\n\nequipo,X1,,2030-01-31,\nmodel,,,2030-01-31,\n'
                         'version;17.9;;2030-01-31;\n')
        nota, avisos = self.anotar(rows, '9.14(3)18')
        self.assertEqual(nota, 'version 9.14: end of sale ?, end of support ? - x')
        self.assertEqual([a.split(':')[0] for a in avisos],
                         ['lifecycle.csv, line 2', 'lifecycle.csv, line 2', 'lifecycle.csv, line 4 is not used',
                          'lifecycle.csv, line 5 is not used', 'lifecycle.csv, line 6 is not used'])
        self.assertIn('end_of_support "01/02/2031" is not used, it can be day/month or month/day', avisos[1])

    def test_avisa_aunque_no_quede_ninguna_fila(self):
        self.assertEqual(self.anotar(self.leer('x,y,,,\n'), '9.1'),
                         ('', ['lifecycle.csv, line 2 is not used: the type must be model or version']))

    def test_prefijo_de_version(self):
        for valor, version, vale in (('9.1', '9.14(3)18', False), ('9.1', '9.1(7)', True), ('9.14', '9.14(3)18', True),
                                     ('17.1', '17.12.4', False), ('17.12', '17.12.4', True), ('17.', '17.12.4', True),
                                     ('17.12.4', '17.12.4', True), ('17.12.4', '17.12.4a', True),
                                     ('2.7.2', '2.7.2-RELEASE', True),
                                     ('9.14(3)', '9.14(3)18', True), ('12.2(55)', '12.2(55)SE10', True),
                                     ('15.2(7)', '15.2(7)E3', True), ('9.14(3)1', '9.14(3)18', False),
                                     ('15.2(7)E', '15.2(7)E3', True), ('12.2(55)SE', '12.2(55)SE10', True),
                                     ('15.1(4)M', '15.1(4)M12a', True), ('10.5.1', '10.5.1P3', True),
                                     ('15.2(7)E1', '15.2(7)E10', False), ('9.1', '9.10(1)', False),
                                     ('12.2(5', '12.2(55)SE10', False), ('17.12.4', '17.12', False)):
            with self.subTest(valor=valor, version=version):
                nota, _ = self.anotar(self.leer('version,%s,,2020-01-31,\n' % valor), version)
                self.assertEqual('unsupported' in nota, vale)

    def test_modelo_por_su_principio(self):
        self.assertTrue(self.anotar(self.leer('model,c9300,,2020-01-31,\n'), modelo='C9300-48P')[0])
        self.assertTrue(self.anotar(self.leer('model,ISR43,,2020-01-31,\n'), modelo='ISR4331/K9')[0])
        self.assertFalse(self.anotar(self.leer('model,C9300,,2020-01-31,\n'), version='C9300')[0])


if __name__ == '__main__':
    unittest.main()
