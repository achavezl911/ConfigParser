# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-15): archivos de config/ con el nombre casi bien (D-144), la red más específica de los mapas (D-134),
nombres en otra forma y filas sin coincidencia (D-143), y alias y nombres visibles de pfSense (D-91).
Solo muestras sintéticas."""

import ipaddress
import itertools
import os
import shutil
import tempfile
import unittest
from unittest import mock

from tests.netcap.test_netcap_parser import N, P
from tests.test_cifrado_salida import _orq
from tests.test_diagnostico import _escribir
from motor import orquestador as O
from motor import previa as PR

ZONAS = 'device,interface_or_zone,domain\n*,SINTETICA,OT\n'


def variantes(bueno):
    """Los errores de nombre que esconde Windows o que nacen al copiar, para cualquier archivo de config/."""
    base, ext = os.path.splitext(bueno)
    out = [base, bueno + ext, bueno + '.txt', bueno + ext + '.txt', base + '.xlsx', base + ' (1)' + ext, base + ' - copy' + ext,
           base + ' - copy (2)' + ext, bueno + ' (1)' + ext, base + 's' + ext, base + ' ' + ext]
    out += [base.replace('_', s) + ext for s in ('-', ' ', '', '.', '__')] if '_' in base else []
    return sorted(set(out) - {bueno})


class TestNombres(unittest.TestCase):

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='c15_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        _escribir(os.path.join(self.raiz, 'input', PR.CAPTURA_NOMBRE), PR.CAPTURA)

    def config(self, *nombres):
        shutil.rmtree(os.path.join(self.raiz, 'config'), True)
        for n in nombres:
            _escribir(os.path.join(self.raiz, 'config', n), ZONAS)

    def test_la_lista_es_la_del_orquestador(self):
        self.assertEqual(sorted(PR.EXACTOS), sorted([n for n, _ in O.CONFIG_ARCHIVOS] + ['options.ini', O.ESPERADOS]))
        self.assertEqual(len(set(PR._forma(n) for n in PR.EXACTOS)), len(PR.EXACTOS))

    def test_cada_variante_para_y_dice_el_nombre_correcto(self):
        for bueno in sorted(set(PR.EXACTOS) - {'logo.png'}):
            for malo in variantes(bueno):
                with self.subTest(malo=malo):
                    self.config(malo)
                    with self.assertRaises(PR.ErrorConfig) as e:
                        PR.revisar_nombres_viejos(self.raiz)
                    self.assertEqual(e.exception.codigo, 'PRE-06')
                    self.assertIn('config/%s is not used' % malo, str(e.exception))
                    self.assertIn(' it %s %s.' % ('as' if malo.endswith('.xlsx') else 'to', bueno), str(e.exception))

    def test_el_logo_solo_avisa(self):
        for malo in variantes('logo.png'):
            with self.subTest(malo=malo):
                self.config(malo)
                with mock.patch('builtins.print') as p:
                    PR.revisar_nombres_viejos(self.raiz)
                p.assert_called_once_with(PR.SOBRA % (malo, 'logo.png'))
        self.config('logo.png.png')
        codigo, out, err = _orq(O.comprobar, self.raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertIn('Warning: config/logo.png.png is not used; ConfigParser reads config/logo.png.\n', out)
        self.config('logo.png.png', 'zones-map.csv')   # con uno que sí detiene, el error nombra solo ese
        with self.assertRaises(PR.ErrorConfig) as e:
            PR.revisar_nombres_viejos(self.raiz)
        self.assertNotIn('logo', str(e.exception))

    def test_varios_se_nombran_todos(self):
        self.config('zones-map.csv', 'zones_map.csv.csv', 'expected_devices.txt.txt', 'networks_map.csv')
        self.assertEqual([x[0] for x in PR.parecidos(self.raiz)],
                         ['expected_devices.txt.txt', 'zones-map.csv', 'zones_map.csv.csv'])

    def test_lo_que_no_cuenta(self):
        ajenos = [n.replace('.', '.example.') for n in PR.EXACTOS] + [n + '.bak' for n in PR.EXACTOS]
        ajenos += [os.path.basename(v) for v, _n, _t in PR.NOMBRES_VIEJOS if v.startswith('config/')]
        ajenos += ['README.txt', '~$zones_map.xlsx', '.zones_map.csv', 'zones_map_2025.csv', 'zones.csv', PR.DESTINATARIOS]
        self.config(*ajenos)
        os.makedirs(os.path.join(self.raiz, 'config', 'zones-map.csv'))   # una carpeta
        self.assertEqual(PR.parecidos(self.raiz), [])
        shutil.rmtree(os.path.join(self.raiz, 'config'))
        self.assertEqual(PR.parecidos(self.raiz), [])   # sin config/

    def test_process_y_check_paran_sin_procesar(self):
        self.config('zones_map.csv.csv')
        for funcion in (O.main, O.comprobar):
            codigo, out, err = _orq(funcion, self.raiz)
            self.assertEqual((codigo, err), (1, 'ERROR [PRE-06]: config/zones_map.csv.csv is not used because of its name: rename '
                                                'it to zones_map.csv. %s\n' % PR.CASI_BIEN_FIN), out)
            self.assertNotIn('Configuration:', out)

    def test_con_el_bueno_solo_avisa(self):
        self.config('zones_map.csv', 'zones-map.csv')
        codigo, out, err = _orq(O.comprobar, self.raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertIn('Warning: config/zones-map.csv is not used; ConfigParser reads config/zones_map.csv.\n', out)
        self.assertIn('Configuration: zones_map.csv;', out)

    def test_mayusculas(self):
        """En Windows es el mismo archivo: ni error ni aviso. Donde no lo es, no se usaría: para."""
        self.config('Zones_Map.csv')
        mismo = os.path.isfile(os.path.join(self.raiz, 'config', 'zones_map.csv'))
        self.assertEqual(PR.parecidos(self.raiz), [] if mismo else [('Zones_Map.csv', 'zones_map.csv', False)])


def red(texto):
    return ipaddress.IPv4Network(texto)


def interfaz(did, nombre, ip, largo, dominio, fuente='zones_map', vrf='', **mas):
    return dict({'device_id': did, 'interface': nombre, 'ipv4': ip, 'prefix_len': largo, 'domain': dominio,
                 'domain_source': fuente, 'vrf': vrf, 'secondary_ips': []}, **mas)


def inventario(interfaces, redes=(), **tablas):
    t = dict((name, []) for name in N.TABLE_COLUMNS)
    t.update(tablas, interfaces=interfaces)
    run = mock.Mock(resolver=N.DomainResolver([], [(red(n), d) for n, d in redes]), vendors=None)
    return N.inventario_ip_rows(run, t)


def arp(did, ip, nombre='', vrf=''):
    return {'device_id': did, 'ip': ip, 'interface': nombre, 'vrf': vrf}


class TestInventario(unittest.TestCase):

    def dominio(self, rows, rol='arp'):
        doms = sorted(set(r['domain'] for r in rows if r['role'] == rol))
        self.assertEqual(len(doms), 1, doms)
        return doms[0]

    def test_gana_la_red_mas_especifica_y_a_igual_largo_la_interfaz(self):
        for mapa, largo, fuente in itertools.product((8, 16, 24, 25, 32), (16, 24, 28), ('zones_map', 'zones_map_vrf')):
            with self.subTest(mapa=mapa, largo=largo, fuente=fuente):
                fila = str(ipaddress.IPv4Network(('10.120.5.7', mapa), strict=False))
                rows = inventario([interfaz('a', 'Vlan5', '10.120.5.1', largo, 'OT', fuente)], [(fila, 'IT')],
                                  arp=[arp('a', '10.120.5.7', 'Vlan5')])
                self.assertEqual(self.dominio(rows), 'OT' if largo >= mapa else 'IT')

    def test_la_direccion_de_la_interfaz_es_suya(self):
        """El mapa es más específico que la red, pero no que la propia dirección: una IP no sale en dos dominios."""
        i = interfaz('a', 'Vlan5', '10.120.5.1', 24, 'OT', secondary_ips=['10.120.6.1/24'], standby_ip='10.120.5.2', vip='10.120.5.3')
        for ip in ('10.120.5.1', '10.120.6.1', '10.120.5.2', '10.120.5.3'):
            rows = inventario([i], [('10.120.5.0/29', 'IT'), ('10.120.6.0/29', 'IT')], arp=[arp('a', ip, 'Vlan5')])
            self.assertEqual(set(r['domain'] for r in rows if r['ip'] == ip), {'OT'}, ip)

    def test_dominio_supuesto_no_le_gana_al_mapa(self):
        for fuente in ('INFERRED', 'networks_map', ''):
            i = [interfaz('a', 'Vlan5', '10.120.5.1', 24, 'OT', fuente)]
            fila = [arp('a', '10.120.5.7', 'Vlan5')]
            self.assertEqual(self.dominio(inventario(i, [('10.0.0.0/8', 'IT')], arp=fila)), 'IT', fuente)
            self.assertEqual(self.dominio(inventario(i, arp=fila)), 'OT', fuente)   # sin fila del mapa, la interfaz

    def test_una_red_supuesta_mas_chica_solo_vale_en_su_interfaz(self):
        i = [interfaz('a', 'Vlan1', '10.120.0.1', 16, 'OT'), interfaz('a', 'Vlan5', '10.120.5.1', 24, 'IT', 'INFERRED')]
        for nombre, quiere in (('', 'OT'), ('Vlan5', 'IT')):
            self.assertEqual(self.dominio(inventario(i, arp=[arp('a', '10.120.5.7', nombre)])), quiere)

    def test_red_enrutada_y_objeto(self):
        i = [interfaz('a', 'Vlan5', '10.120.5.1', 24, 'OT')]
        for ruta, dom in (('10.120.5.0', 'OT'), ('10.120.0.0', 'IT')):
            largo = 24 if dom == 'OT' else 16   # una red más ancha que la conectada no es de la interfaz
            rows = inventario(i, [('10.0.0.0/8', 'IT')],
                              routes=[{'device_id': 'a', 'prefix': ruta, 'prefix_len': largo}],
                              objects=[{'device_id': 'a', 'name': 'PLC', 'members': 'host 10.120.5.7'}])
            self.assertEqual((self.dominio(rows, 'routed_network'), self.dominio(rows, 'object')), (dom, 'OT'))

    def test_la_vrf_de_la_fila(self):
        i = [interfaz('a', 'Vlan5', '10.120.5.1', 24, 'OT', vrf='PROC'), interfaz('a', 'Vlan6', '10.120.5.1', 24, 'IT', vrf='OFI')]
        mapa = [('10.0.0.0/8', 'MGMT')]
        for orden in (i, i[::-1]):
            for vrf, dom in (('PROC', 'OT'), ('OFI', 'IT'), ('', 'MGMT'), ('otra', 'MGMT')):   # sin saber cuál, el mapa
                self.assertEqual(self.dominio(inventario(orden, mapa, arp=[arp('a', '10.120.5.7', '', vrf)])), dom, vrf)
            for nombre, dom in (('Vlan5', 'OT'), ('Vlan6', 'IT')):   # la interfaz de la fila lo dice aunque no se vea la VRF
                self.assertEqual(self.dominio(inventario(orden, mapa, arp=[arp('a', '10.120.5.7', nombre)])), dom, nombre)

    def test_otro_equipo(self):
        ot = interfaz('b', 'Vlan5', '10.120.5.1', 24, 'OT')
        mapa = [('10.0.0.0/8', 'IT')]
        casos = (([ot], 'OT'),
                 ([ot, interfaz('c', 'Vlan5', '10.120.5.2', 24, 'OT')], 'OT'),
                 ([ot, interfaz('c', 'Vlan5', '10.120.5.2', 24, 'OT-DMZ')], 'IT'),   # celdas repetidas: no deciden
                 ([interfaz('b', 'Vlan5', '10.120.5.1', 24, 'OT', 'INFERRED')], 'IT'),
                 ([ot, interfaz('a', 'Gi1', '10.120.5.9', 24, 'MGMT')], 'MGMT'))   # primero, lo que ve el propio equipo
        for otros, dom in casos:
            for orden in (otros, otros[::-1]):
                self.assertEqual(self.dominio(inventario(orden, mapa, arp=[arp('a', '10.120.5.7')])), dom, otros)


def rec(ip='', largo='', dominio='', fuente='zones_map', nombre='Vlan5', **mas):
    return dict({'interface': nombre, 'nameif': '', 'vrf': '', 'ipv4': ip, 'prefix_len': largo, 'secondary': [], 'domain': dominio,
                 'domain_source': fuente, 'management_only': None}, **mas)


class TestDominiosDeUnaRed(unittest.TestCase):
    """D-134: domains_of da el mismo dominio que el inventario."""

    def test_gana_la_mas_especifica_y_a_igual_largo_la_interfaz(self):
        host = red('10.120.5.7/32')
        for mapa, largo, fuente in itertools.product((8, 16, 24, 25, 32), (16, 24, 28),
                                                     ('zones_map', 'zones_map_vrf', 'networks_map', 'INFERRED')):
            fila = ipaddress.IPv4Network(('10.120.5.7', mapa), strict=False)
            res = N.DomainResolver([], [(fila, 'IT')])
            quiere = 'OT' if largo >= mapa and fuente.startswith('zones') else 'IT'
            for r in (rec('10.120.5.1', largo, 'OT', fuente),
                      rec('10.9.9.1', 30, 'OT', fuente, secondary=['10.120.5.1/%d' % largo])):
                with self.subTest(mapa=mapa, largo=largo, fuente=fuente, secundaria=bool(r['secondary'])):
                    self.assertEqual(set(res.domains_of(host, [r])), {quiere})
            rows = inventario([interfaz('a', 'Vlan5', '10.120.5.1', largo, 'OT', fuente)], [(str(fila), 'IT')],
                              arp=[arp('a', '10.120.5.7', 'Vlan5')])
            self.assertEqual(set(x['domain'] for x in rows if x['role'] == 'arp'), {quiere})

    def test_la_red_de_la_interfaz_entera_y_lo_que_contiene(self):
        planta, oficina = rec('10.120.5.1', 24, 'OT'), rec('10.110.0.1', 16, 'IT')
        res = N.DomainResolver([], [(red('10.0.0.0/8'), 'IT'), (red('10.120.5.0/24'), 'IT')])
        for orden in ([planta, oficina], [oficina, planta]):
            self.assertEqual(res.domains_of(red('10.120.5.0/24'), orden), {'OT': 'zones_map'})
            self.assertEqual(set(res.domains_of(red('10.120.0.0/16'), orden)), {'IT', 'OT'})   # el resto es de la fila /8
        solo = N.DomainResolver([], [(red('10.120.5.0/24'), 'IT')])   # la fila igual a la red de la interfaz no agrega IT
        self.assertEqual(set(solo.domains_of(red('10.120.0.0/16'), [planta])), {'OT', 'UNKNOWN'})

    def test_dos_vrf_con_la_misma_red_dan_los_dos(self):
        dos = [rec('10.120.5.1', 24, 'OT', vrf='A'), rec('10.120.5.1', 24, 'IT', vrf='B')]
        for mapa in ([], [(red('10.0.0.0/8'), 'MGMT')]):
            self.assertEqual(set(N.DomainResolver([], mapa).domains_of(red('10.120.5.7/32'), dos)), {'IT', 'OT'})

    def test_sin_mapa_vale_la_conectada_mas_chica(self):
        r = [rec('10.120.0.1', 16, 'OT'), rec('10.120.5.1', 24, 'IT')]
        self.assertEqual(N.DomainResolver([], []).domains_of(red('10.120.5.7/32'), r), {'IT': 'zones_map'})

    def test_una_red_mas_chica_sin_fila_no_tapa_la_zona(self):
        """FTD con routers virtuales: la /26 de otra VRF no tiene fila en zones_map."""
        host = red('10.120.5.70/32')
        for largo, fuente, mapa in itertools.product((24, 26), ('INFERRED', 'networks_map', ''), ([], [(red('10.0.0.0/8'), 'IT')])):
            otra = rec('10.120.5.65', largo, 'IT' if fuente else 'UNKNOWN', fuente, vrf='LAB')
            zona = rec('10.120.5.1', 24, 'OT')
            quiere = {'OT'} | ({'IT'} if fuente and not mapa else set())
            for ifaces in ([zona, otra], [otra, zona]):
                with self.subTest(largo=largo, fuente=fuente, mapa=mapa):
                    self.assertEqual(set(N.DomainResolver([], mapa).domains_of(host, ifaces)), quiere)
            tabla = [interfaz('a', 'Vlan5', '10.120.5.1', 24, 'OT'),
                     interfaz('a', 'Vlan6', '10.120.5.65', largo, otra['domain'], fuente)]
            objeto = [{'device_id': 'a', 'kind': 'object', 'name': 'X', 'members': '10.120.5.70', 'source_ref': 'f:1'}]
            for orden in (tabla, tabla[::-1]):
                rows = inventario(orden, [(str(n), d) for n, d in mapa], objects=objeto)
                self.assertEqual([x['domain'] for x in rows if x['role'] == 'object'], ['OT'])

    def test_una_fila_que_no_se_pudo_aplicar_cuenta_como_unknown(self):
        """Ni la fila amplia de networks_map ni el nombre tapan la duda."""
        res = N.DomainResolver([], [(red('10.0.0.0/8'), 'IT')])
        self.assertEqual(set(res.domains_of(red('10.120.5.7/32'), [rec('10.120.5.1', 24, 'UNKNOWN')])), {'UNKNOWN'})
        self.assertEqual(set(res.domains_of(red('10.120.0.0/16'), [rec('10.120.5.1', 24, 'UNKNOWN')])), {'IT', 'UNKNOWN'})
        rows = inventario([interfaz('a', 'Vlan5', '10.120.5.1', 24, 'UNKNOWN')], [('10.0.0.0/8', 'IT')],
                          arp=[arp('a', '10.120.5.7', 'Vlan5')])
        self.assertEqual(set(x['domain'] for x in rows), {'UNKNOWN'})

    def test_resolve_iface_el_nombre_y_la_vrf_ganan_al_mapa(self):
        for fila, fuente in (('vlan5', 'zones_map'), ('vrf:PROC', 'zones_map_vrf')):
            res = N.DomainResolver([('*', fila, 'OT')], [(red('10.120.5.1/32'), 'IT')])
            self.assertEqual(res.resolve_iface('a', rec('10.120.5.1', 24, vrf='PROC')), ('OT', fuente))


class TestNombresDelMapa(unittest.TestCase):
    """D-143."""

    @staticmethod
    def dominio(filas, nombre, equipo='sw1', **mas):
        return N.DomainResolver(filas, []).resolve_iface(equipo, rec(nombre=nombre, **mas))[0]

    def test_cada_abreviatura(self):
        for corto, largo in N.IFACE_ABBREVIATIONS:
            for escrito, real in itertools.product((corto + '1/7', corto.upper() + '1/7', largo + ' 1/7'), (largo + '1/7', corto.capitalize() + '1/7')):
                with self.subTest(escrito=escrito, real=real):
                    self.assertEqual(self.dominio([('sw1', escrito.lower(), 'OT')], real), 'OT')
                    self.assertNotEqual(self.dominio([('sw1', escrito.lower().replace('7', '8'), 'OT')], real), 'OT')

    def test_el_equipo_con_o_sin_dominio(self):
        for fila, equipo in itertools.product(('sw1', 'sw1.planta.local'), ('sw1', 'sw1.planta.local')):
            self.assertEqual(self.dominio([(fila, 'vlan10', 'OT')], 'Vlan10', equipo), 'OT', (fila, equipo))
            self.assertEqual(self.dominio([(fila, 'vrf:PROC', 'OT')], 'Vlan10', equipo, vrf='proc'), 'OT', (fila, equipo))
            self.assertEqual(self.dominio([(fila.replace('1', '2'), 'vlan10', 'OT')], 'Vlan10', equipo), N.UNKNOWN_DOMAIN)

    def test_orden(self):
        """La fila del equipo gana a la de '*' aunque venga abreviada; en el mismo equipo, el nombre igual gana."""
        filas = [('*', 'vlan10', 'IT'), ('sw1', 'vl10', 'OT')]
        self.assertEqual([self.dominio(f, 'Vlan10') for f in (filas, filas[::-1])], ['OT', 'OT'])
        filas = [('sw1', 'vlan 10', 'IT'), ('sw1', 'vlan10', 'OT')]
        self.assertEqual([self.dominio(f, 'Vlan10') for f in (filas, filas[::-1])], ['OT', 'OT'])

    @staticmethod
    def capturado(filas, *nombres, **mas):
        res = N.DomainResolver(filas, [(red('10.0.0.0/8'), 'IT')])
        res.learn(mock.Mock(device_id='fw1', hostnames=[('prompt', n) for n in nombres], platform=mas.pop('platform', 'cisco_asa')))
        return res.resolve_iface('fw1', rec('10.120.5.1', 24, nombre=mas.pop('nombre', 'Vlan5'), nameif='CELDA4', vrf='PROC')), res

    def test_dos_equipos_con_el_mismo_nombre_corto(self):
        corp, planta, corto, todos = [(d, 'celda4', dom) for d, dom in (
            ('fw1.corp.local', 'MGMT'), ('fw1.planta.local', 'OT'), ('fw1', 'PARTNER'), ('*', 'THIRD-PARTY'))]
        nada, ajena = ('UNKNOWN', 'zones_map'), ('fw1.corp.local', 'otra', 'MGMT')
        P1, C1 = 'fw1.planta.local', 'fw1.corp.local'
        for filas, nombres, quiere in (
                ([corp, planta, corto, todos], [P1], 'OT'), ([corp, planta, corto, todos], [C1], 'MGMT'),
                ([corp, corto, todos], [P1], 'PARTNER'), ([corp, todos], [P1], 'THIRD-PARTY'), ([corp], [P1], 'IT'),
                ([corp, planta], ['fw1'], None), ([corp, planta, todos], ['fw1'], None), ([corp, corto], ['fw1'], None),
                ([planta, ajena], ['fw1'], None), ([corto, ajena, ('fw1.planta.local', 'otra', 'OT')], ['fw1'], None),
                ([planta, ajena[:2] + ('OT',)], [P1, C1], None), ([corto], [P1, C1], None), ([corp, planta], [P1, C1], None),
                ([todos], [P1, C1], 'THIRD-PARTY'), ([planta], ['fw1'], 'OT'), ([corto], ['fw1'], 'PARTNER'),
                ([planta, (C1, 'celda4', 'OT')], ['fw1'], 'OT')):
            for orden in itertools.permutations(filas):
                for vrf in (False, True):
                    usadas = [(d, 'vrf:Proc' if n == 'celda4' else n, x) for d, n, x in orden] if vrf else list(orden)
                    got, res = self.capturado(usadas, *nombres)
                    with self.subTest(filas=usadas, nombres=nombres):
                        self.assertEqual(got[0], quiere or 'UNKNOWN')
                        self.assertEqual(bool(res.refused), quiere is None)
                        if quiere is None and not vrf:
                            self.assertEqual(got, nada)

    def test_filas_que_se_contradicen(self):
        for filas in itertools.permutations([('sw1', 'vlan10', 'OT'), ('sw1', 'vlan10', 'IT')]):
            self.assertEqual(self.dominio(list(filas), 'Vlan10'), 'UNKNOWN')
            i = [interfaz('sw1', 'Vlan10', '10.120.5.1', 24, 'OT')]
            self.assertEqual(sorted(self.avisos(filas, interfaces=i)),
                             ['zones_map.csv: sw1,vlan10 was not applied: its rows give different domains'] * 2)
        for redes in itertools.permutations([('10.120.0.0/16', 'OT'), ('10.120.0.0/16', 'IT'), ('10.0.0.0/8', 'MGMT')]):
            res = N.DomainResolver([], [(red(n), d) for n, d in redes])
            self.assertEqual((res.by_ip('10.120.5.7'), res.by_ip('10.9.5.7')), ('UNKNOWN', 'MGMT'))
            self.assertIn('networks_map.csv: 10.120.0.0/16 was not applied: its rows give different domains', self.avisos(redes=redes))

    def test_aviso_de_un_nombre_corto_para_dos(self):
        filas = [('fw1.corp.local', 'vlan10', 'IT'), ('fw1.planta.local', 'vlan10', 'OT')]
        fin = ',vlan10 was not applied: the name fw1 can be more than one device; write the full name'
        self.assertEqual(self.avisos(filas, interfaces=[interfaz('fw1', 'Vlan10', '10.120.5.1', 24, '')]),
                         ['zones_map.csv: fw1.corp.local' + fin, 'zones_map.csv: fw1.planta.local' + fin])

    def test_donde_el_nombre_es_libre_no_se_abrevia(self):
        self.assertEqual(self.dominio([('*', 'ethernet1', 'OT')], 'eth1'), 'UNKNOWN')
        self.assertEqual(self.dominio([('*', 'ethernet1', 'OT')], 'Eth1'), 'OT')
        for platform in ('cisco_ios', 'routeros', 'edgeos', 'pfsense', 'hios'):
            for escrito in ('vlan 10', 'vlan10'):
                got = self.capturado([('*', escrito, 'OT')], nombre='vlan10', platform=platform)[0][0]
                self.assertEqual(got, 'OT' if platform == 'cisco_ios' or escrito == 'vlan10' else 'IT')

    def test_la_fila_que_no_gana_tambien_coincidio(self):
        i = [dict(interfaz('pf', 'igb1', '10.120.5.1', 24, 'OT'), nameif='lan', alias='PLANTA')]
        self.assertEqual(self.avisos([('*', 'lan', 'IT'), ('*', 'planta', 'OT')], interfaces=i), [])

    def test_un_nameif_no_se_abrevia(self):
        self.assertEqual(self.dominio([('*', 'port-channel1', 'OT')], 'Ethernet1/2', nameif='po1'), N.UNKNOWN_DOMAIN)

    @staticmethod
    def avisos(zonas=(), redes=(), interfaces=(), **tablas):
        t = dict((name, []) for name in N.TABLE_COLUMNS)
        t.update(tablas, interfaces=list(interfaces))
        run = mock.Mock(resolver=N.DomainResolver(list(zonas), [(red(n), d) for n, d in redes]), vendors=None)
        for i in interfaces:
            run.resolver.resolve_iface(i['device_id'], i)
        N.inventario_ip_rows(run, t)
        run.warn.assert_not_called()
        return [c[0][0] for c in run.log.call_args_list]

    def test_fila_sin_coincidencia(self):
        i = [interfaz('sw1', 'Vlan10', '10.120.5.1', 24, 'OT')]
        self.assertEqual(self.avisos([('sw1', 'vl10', 'OT'), ('*', 'vlan10', 'IT')], [('10.120.0.0/16', 'IT')], i), [])
        self.assertEqual(self.avisos([('sw1', 'vlan11', 'OT'), ('sw2', 'vlan10', 'OT')], [('10.130.0.0/16', 'IT')], i),
                         ['zones_map.csv: sw1,vlan11 did not match any interface or zone',
                          'zones_map.csv: sw2,vlan10 did not match any interface or zone',
                          'networks_map.csv: 10.130.0.0/16 did not match any address'])

    def test_zonas_de_reglas_y_eventos(self):
        pdf = [{'device_id': 'acp-p', 'src_zones': 'Z-IT;Z-OT', 'dst_zones': ''}]
        self.assertEqual(self.avisos([('ftd1', 'z-ot', 'OT'), ('*', 'z-it', 'IT')], policy_rules=pdf), [])
        flujo = [{'device': 'ftd1', 'src_zone': 'Z-IT', 'dst_zone': 'Z-OT', 'src_ip': '10.1.1.1', 'dst_ip': '10.2.2.2'}]
        self.assertEqual(self.avisos([('ftd1.planta.local', 'z-ot', 'OT'), ('*', 'z-it', 'IT')], [('10.2.0.0/16', 'OT')], flows=flujo), [])
        self.assertEqual(len(self.avisos([('ftd2', 'z-ot', 'OT')], flows=flujo)), 1)

    def test_redes_vistas(self):
        i = [interfaz('sw1', 'Vlan10', '10.120.5.1', 24, 'OT')]
        for n, vista in (('10.120.5.0/24', True), ('10.120.5.128/25', True), ('10.120.4.0/22', True), ('10.120.6.0/24', False),
                         ('0.0.0.0/0', True)):
            self.assertEqual(self.avisos(redes=[(n, 'OT')], interfaces=i),
                             [] if vista else ['networks_map.csv: %s did not match any address' % n])

    def test_red_sin_largo_y_tope(self):
        self.assertEqual(self.avisos(redes=[('10.10.0.0/32', 'OT'), ('10.10.0.7/32', 'OT')])[0],
                         'networks_map.csv: 10.10.0.0 is read as one host (/32); add the length if it is a network')
        for n in (20, 21, 30):
            out = self.avisos([('*', 'zona%d' % k, 'OT') for k in range(n)])
            self.assertEqual(len(out), min(n, 21))
            self.assertEqual(out[-1].endswith('%d more rows like these' % (n - 20)), n > 20)


XML = ['<?xml version="1.0"?>', '<pfsense>', '<interfaces>',
       '<wan>', '<if>igb0</if>', '<descr>WAN</descr>', '<ipaddr>198.51.100.20</ipaddr>', '<subnet>28</subnet>', '</wan>',
       '<opt1>', '<if>%s</if>', '<descr>PLANTA</descr>', '<ipaddr>10.120.5.1</ipaddr>', '<subnet>24</subnet>', '</opt1>', '</interfaces>',
       '<vlans>', '<vlan>', '<if>igb1</if>', '<tag>20</tag>', '<vlanif>igb1_v20</vlanif>', '</vlan>', '</vlans>',
       '<nat>', '<rule>', '<interface>wan</interface>', '<protocol>tcp</protocol>', '<target>%s</target>', '<local-port>502</local-port>',
       '<source>', '<any></any>', '</source>', '<destination>', '<network>wanip</network>', '<port>5020</port>', '</destination>',
       '</rule>', '</nat>', '<aliases>',
       '<alias>', '<name>PLC</name>', '<type>host</type>', '<address>10.120.5.7 GRUPO</address>', '</alias>',
       '<alias>', '<name>GRUPO</name>', '<type>host</type>', '<address>10.120.5.8 PLC</address>', '</alias>',
       '<alias>', '<name>NOMBRE</name>', '<type>host</type>', '<address>plc.lab.example</address>', '</alias>',
       '<alias>', '<name>PUERTO</name>', '<type>port</type>', '<address>502</address>', '</alias>',
       '<alias>', '<name>MIXTO</name>', '<type>host</type>', '<address>10.120.5.7 plc.lab.example</address>', '</alias>',
       '</aliases>', '</pfsense>']


def pf(fisica='igb1_v20', destino='PLC'):
    texto = '\n'.join(XML) % (fisica, destino)
    return P(N.parse_pf_config_xml, 'pfsense', 'cat /cf/conf/config.xml', *texto.split('\n'))[0]


class TestPfsense(unittest.TestCase):
    """D-91."""

    def test_los_dos_nombres(self):
        r = pf().ifaces['igb1_v20']
        self.assertEqual((r['nameif'], r['alias'], r['description']), ('opt1', 'PLANTA', 'PLANTA'))
        for nombre in ('planta', 'opt1', 'igb1_v20'):
            self.assertEqual(N.DomainResolver([('*', nombre, 'OT')], []).resolve_iface('pf', r), ('OT', 'zones_map'))

    def test_vlan(self):
        for fisica, vlan in (('igb1_v20', '20'), ('igb1.250', '250'), ('igb1', '')):
            self.assertEqual(next(r['vlan'] for r in pf(fisica).ifaces.values() if r['nameif'] == 'opt1'), vlan)

    def test_alias_del_nat(self):
        for destino, dentro in (('PLC', '10.120.5.7;10.120.5.8 (PLC)'), ('GRUPO', '10.120.5.8;10.120.5.7 (GRUPO)'),
                                ('NOMBRE', 'plc.lab.example (NOMBRE)'), ('10.120.5.7', '10.120.5.7'), ('OTRO', 'OTRO'),
                                ('PUERTO', 'PUERTO')):
            self.assertEqual(pf(destino=destino).nat[0]['internal_host'], dentro)


class TestAliasEnElNat(unittest.TestCase):

    def test_lo_que_no_se_resuelve_se_nombra(self):
        dev = pf()
        dev.platform = 'pfsense'
        lados = N.Lados(mock.Mock(), dev)
        for texto, redes, faltan in (('<GRUPO>', 2, 0), ('<MIXTO>', 1, 1), ('<NOMBRE>', 0, 1), ('<OTRO>', 0, 1)):
            nets, nombres, ilegibles = lados.direcciones(texto)
            self.assertEqual((len(nets), len(nombres), ilegibles), (redes, faltan, []), texto)


class TestDePuntaAPunta(unittest.TestCase):

    def correr(self, texto, zonas, redes=''):
        d = tempfile.mkdtemp(prefix='c15_')
        self.addCleanup(shutil.rmtree, d, True)
        for nombre, t in (('in/a.txt', texto), ('zonas.csv', 'device,interface_or_zone,domain\n' + zonas),
                          ('redes.csv', 'cidr,domain\n' + redes)):
            _escribir(os.path.join(d, *nombre.split('/')), t)
        o = N.Options([os.path.join(d, 'in')], os.path.join(d, 'out'), quiet=True, run_time=N.SELFTEST_RUN_TIME)
        o.zones, o.networks = os.path.join(d, 'zonas.csv'), os.path.join(d, 'redes.csv')
        return N.run_pipeline(o)

    def test_fw_10_con_una_red_amplia(self):
        """D-134 (B5-1): agregar 10.0.0.0/8,IT no quita el Modbus de IT a OT."""
        asa = ['fw-c15# show running-config', ': Saved', ':', 'ASA Version 9.14(3)18 ', '!', 'hostname fw-c15',
               'interface GigabitEthernet1/1', ' nameif OFICINA', ' security-level 50', ' ip address 10.110.0.1 255.255.0.0 ', '!',
               'interface GigabitEthernet1/2', ' nameif CELDA4', ' security-level 90', ' ip address 10.120.5.1 255.255.255.0 ', '!',
               'access-list DE extended permit tcp 10.110.0.0 255.255.0.0 host 10.120.5.7 eq 502 ',
               'access-group DE in interface OFICINA', ': end', 'fw-c15# ', '']
        for redes in ('', '10.0.0.0/8,IT\n', '10.0.0.0/8,IT\n10.120.5.0/24,IT\n'):
            run = self.correr('\n'.join(asa), 'fw-c15.planta.local,OFICINA,IT\n*,CELDA4,OT\n*,NADA,IT\n', redes)
            self.assertIn('FW-10', [f['check'] for f in run.tables['finding_items']], redes)
            self.assertEqual([x for x in run.logs if '_map.csv' in x],
                             ['zones_map.csv: *,nada did not match any interface or zone'], redes)

    def test_fw_10_dudoso_con_dos_equipos_del_mismo_nombre(self):
        asa = ['fw-c15# show running-config', ': Saved', ':', 'ASA Version 9.14(3)18 ', '!', 'hostname fw-c15',
               'interface GigabitEthernet1/1', ' nameif OFICINA', ' ip address 10.110.0.1 255.255.0.0 ', '!',
               'interface GigabitEthernet1/2', ' nameif CELDA4', ' ip address 10.120.5.1 255.255.255.0 ', '!',
               'access-list DE extended permit tcp 10.110.0.0 255.255.0.0 host 10.120.5.7 eq 502 ',
               'access-group DE in interface OFICINA', ': end', 'fw-c15# ', '']
        for filas in itertools.permutations(['fw-c15.corp.local,CELDA4,IT\n', 'fw-c15.planta.local,CELDA4,OT\n']):
            for redes in ('', '10.0.0.0/8,IT\n'):
                run = self.correr('\n'.join(asa), '*,OFICINA,IT\n' + ''.join(filas), redes)
                cob = [c['reason'] for c in run.tables['checks_coverage'] if c['check'] == 'FW-10']
                self.assertTrue(cob and all('partly' in x for x in cob), (redes, cob))
                self.assertEqual(len([x for x in run.logs if 'was not applied' in x]), 2)

    def test_fw_07_con_la_tabla_de_otra_salida(self):
        p = '[2.7.2-RELEASE][admin@pf-c15.lab.example]/root: '
        nat = p + 'pfctl -s nat\nrdr on igb0 inet proto tcp from any to 198.51.100.20 port = 5020 -> <%s> port 502\n'
        tabla = p + 'pfctl -t PLC -T show\n   10.120.5.7\n' + p + '\n'
        for nombre, quiere in (('PLC', ('critical', 'OT')), ('OTRA', ('high', 'UNKNOWN'))):
            run = self.correr(nat % nombre + tabla, '*,igb0,EXTERNAL\n', '10.120.5.0/24,OT\n')
            self.assertEqual([(f['severity'], f['description'].split('(')[1].split(')')[0])
                              for f in run.tables['finding_items'] if f['check'] == 'FW-07'], [quiere])
        xml = p + 'cat /cf/conf/config.xml\n%s\n' % ('\n'.join(XML) % ('igb1.20', 'NOMBRE'))
        run = self.correr(xml + tabla.replace('PLC', 'NOMBRE'), '*,WAN,EXTERNAL\n*,PLANTA,OT\n')   # el alias es un nombre de DNS
        self.assertEqual([f['severity'] for f in run.tables['finding_items'] if f['check'] == 'FW-07'], ['critical'])

    def test_fw_07_critical_con_un_alias(self):
        texto = 'pfSense - Netgate Device ID: x\n[2.7.2-RELEASE][admin@pf-c15.lab.example]/root: cat /cf/conf/config.xml\n%s\n' \
                '[2.7.2-RELEASE][admin@pf-c15.lab.example]/root: \n' % ('\n'.join(XML) % ('igb1.20', 'PLC'))
        run = self.correr(texto, '*,WAN,EXTERNAL\n*,PLANTA,OT\n')
        self.assertEqual([(f['severity'], '10.120.5.7;10.120.5.8 (PLC) (OT)' in f['description'])
                          for f in run.tables['finding_items'] if f['check'] == 'FW-07'], [('critical', True)])


if __name__ == '__main__':
    unittest.main()
