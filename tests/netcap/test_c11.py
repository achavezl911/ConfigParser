# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-11): RT-02 con interfaces apagadas y con la VRF de gestión (D-81, D-142); RT-03 dentro de la VRF, con la
IP virtual y con cobertura por equipo (D-139, D-140); RT-01 en su VRF, con todas las redes conectadas y sin las interfaces que no
tienen ARP (D-136, D-137); L2-01 con la VLAN de voz y con una lista de VLAN a medias (D-129, D-130). Solo muestras sintéticas."""

import collections
import itertools
import types
import unittest

from tests.netcap.test_v150 import N
from tests.netcap.test_v180_dominios import _Mapas, asa as _asa

SIN_ARP_RE, sin_arp = N.SIN_ARP_RE, N.sin_arp
VRF_DUDOSA = 'the captures of the device disagree on the VRF of an interface'
SIN_VRF = 'partly evaluated: VRF not stated in the captures: '
PARTE = 'partly evaluated: '
RED = '10.200.0.0/16'
DOMINIOS = {'ot': 'OT', 'it': 'IT', 'ext': 'EXTERNAL'}   # el dominio sale de las primeras letras del nombre
ZONAS = [('*', '%s%d' % (pre, i), dom) for pre, dom in DOMINIOS.items() for i in range(10)]


def iface(nombre, *ips, **campos):
    """(nombre, campos): la primera dirección es la principal; las demás, secundarias."""
    ip, _sep, plen = (ips[0] if ips else '').partition('/')
    return nombre, dict({'ipv4': ip, 'prefix_len': int(plen) if plen else '', 'secondary': list(ips[1:])}, **campos)


def ruta(salto='', interfaz='', red=RED, tabla='global', proto='static', **campos):
    pfx, plen = red.split('/')
    return dict({'table': tabla, 'protocol': proto, 'code': proto[:1].upper(), 'prefix': pfx, 'prefix_len': int(plen),
                 'next_hop': salto, 'interface': interfaz, 'ref': 'c.txt:9'}, **campos)


def cmd(texto, estado='parsed', lector='parse_cisco_routes'):
    return {'command': texto, 'status': estado, 'parser': lector, 'file': 'c.txt', 'line_start': 1, 'line_end': 9, 'records': 1,
            'filtered': ' where ' in texto or '|' in texto and 'no-more' not in texto}


def equipo(did, ifaces=(), rutas=(), plataforma='cisco_ios', cmds=('show ip route',), vecinos=(), config=None, **cfg):
    d = N.DeviceData()
    d.device_id, d.platform = did, plataforma
    resolver = N.DomainResolver(ZONAS, [])
    for nombre, campos in ifaces:
        rec = d.iface(nombre)
        rec.update(campos)
        rec['domain'], rec['domain_source'] = resolver.resolve_iface(did, rec)
    d.routes = [N.RouteRec(**r) for r in rutas]
    d.commands = [cmd(c) if isinstance(c, str) else c for c in cmds] if rutas else []
    d.neighbors = [dict({'protocol': 'hsrp', 'neighbor_ip': ip, 'local_interface': i}) for i, ip in vecinos]
    if config is not None:
        d.flags.add('config_complete')
        d.config_blocks.append({'file': 'c.txt', 'start': 1, 'end': 99, 'complete': True, 'cmd': 'show running-config',
                                'lines': list(enumerate(config, 1))})
    for k, v in cfg.items():
        d.cfg[k] = v
    return d


class _Motor(unittest.TestCase):

    def motor(self):
        run = types.SimpleNamespace(opts=types.SimpleNamespace(zones='z.csv'), resolver=N.DomainResolver(ZONAS, []))
        return N.CheckEngine(run)

    def rt02(self, plataforma, *ifaces, **kw):
        """(los pares que se empalman, la cobertura), igual en cualquier orden de las interfaces."""
        out = []
        for orden in itertools.permutations(ifaces):
            m = self.motor()
            m._rt02(equipo('eq1', orden, plataforma=plataforma, **kw))
            out.append((sorted(f['object'] for f in m.findings), (m.coverage[0]['evaluated'], m.coverage[0]['reason'])))
        self.assertEqual([x for x in out if x != out[0]], [])
        return out[0]

    def rt03(self, *equipos):
        """({prefijo: {equipo}} con hallazgo, {equipo: motivo o ''}), igual en cualquier orden de equipos y rutas."""
        out = []
        for orden in itertools.permutations(equipos):
            for vuelta in (1, -1):
                for d in orden:
                    d.routes = d.routes[::vuelta]
                m = self.motor()
                m._rt03(list(orden))
                m.settle(list(orden))
                found = collections.defaultdict(set)
                for f in m.findings:
                    found[f['object']].add((f['device_id'], f['description'].split('domains: ')[1]))
                cob = dict((c['device_id'], '' if c['evaluated'] == 'yes' else c['reason']) for c in m.coverage)
                self.assertTrue(all((c['evaluated'] == 'yes') == (c['reason'] == 'evaluated') for c in m.coverage))
                out.append((dict(found), cob))
        self.assertEqual([x for x in out if x != out[0]], [])
        return out[0]


class TestRT02(_Motor):
    SI, NO = ('yes', 'evaluated'), ('no', VRF_DUDOSA)
    PAR = ['Vlan10 / Vlan20']

    def test_interfaz_apagada(self):
        """D-81: no tiene red conectada. Cada forma de decirlo, en la dirección principal y en una secundaria."""
        for apagada in ({'admin': 'down'}, {'admin': 'disabled'}, {'admin': 'down', 'cfg_shutdown': True}, {'cfg_shutdown': True},
                        {'admin': 'down', 'oper': 'down'}):
            for ips in (['10.1.1.1/24'], ['10.9.9.1/24', '10.1.1.1/24']):
                with self.subTest(apagada=apagada, ips=ips):
                    otra = iface('Vlan20', '10.1.1.2/24', admin='up')
                    self.assertEqual(self.rt02('cisco_ios', iface('Vlan10', *ips, **apagada), otra), ([], self.SI))
        for encendida in ({}, {'admin': 'up'}, {'admin': 'up', 'oper': 'down'}, {'oper': 'down'}):   # caída no es apagada
            with self.subTest(encendida=encendida):
                self.assertEqual(self.rt02('cisco_ios', iface('Vlan10', '10.1.1.1/24', **encendida), iface('Vlan20', '10.1.1.2/24')),
                                 (self.PAR, self.SI))

    def test_apagada_en_una_salida_y_encendida_en_otra(self):
        for campos in ({'admin': 'up', 'cfg_shutdown': True}, {'admin': 'down', 'oper': 'up', 'cfg_shutdown': True}):
            pares, cob = self.rt02('cisco_ios', iface('Vlan10', '10.1.1.1/24', **campos), iface('Vlan20', '10.1.1.2/24'))
            self.assertEqual((pares, cob), ([], ('no', PARTE + 'the captures disagree on whether the interface is shut down: Vlan10')))
            # sin otra red igual, no cambia nada
            self.assertEqual(self.rt02('cisco_ios', iface('Vlan10', '10.1.1.1/24', **campos), iface('Vlan20', '10.1.2.2/24')),
                             ([], self.SI))

    def test_routeros_por_direccion(self):
        """'X' es de la dirección, no de la interfaz: las otras direcciones de ether7 siguen en uso."""
        def dirs(marca):
            return [{'ip': ip, 'len': 24, 'iface': 'ether7', 'disabled': marca == 'X' and ip == '10.1.1.2',
                     'invalid': marca == 'I' and ip == '10.1.1.2', 'dynamic': False, 'ref': ''} for ip in ('10.1.1.2', '10.2.2.2')]
        for marca, pares in (('', ['ether4 / ether7', 'ether5 / ether7']), ('X', ['ether5 / ether7']), ('I', ['ether5 / ether7'])):
            with self.subTest(marca=marca):
                siete = iface('ether7', '10.1.1.2/24', '10.2.2.2/24', admin='disabled' if marca == 'X' else 'up')
                self.assertEqual(self.rt02('routeros', iface('ether4', '10.1.1.1/24'), iface('ether5', '10.2.2.1/24'), siete,
                                           ros_addresses=dirs(marca)), (pares, self.SI))

    def test_mgmt0_de_nxos(self):
        """D-142: siempre está en management, lo diga o no la captura."""
        for dicho in ({}, {'vrf': 'management'}, {'vrf': 'unknown', 'vrf_options': {'', 'management'}}):
            for otra, pares in (({}, []), ({'vrf': 'default'}, []), ({'vrf': 'PLANT'}, []), ({'vrf': 'management'}, ['Vlan99 / mgmt0'])):
                with self.subTest(dicho=dicho, otra=otra):
                    self.assertEqual(self.rt02('cisco_nxos', iface('mgmt0', '10.1.1.1/24', **dicho),
                                               iface('Vlan99', '10.1.1.2/24', **otra)), (pares, self.SI))

    def test_puerto_de_gestion_de_iosxe(self):
        for nombre in ('GigabitEthernet0/0', 'GigabitEthernet0'):
            gestion, otra = iface(nombre, '10.1.1.1/24'), iface('Vlan20', '10.1.1.2/24')
            par = ['%s / Vlan20' % nombre]
            with self.subTest(nombre=nombre):
                self.assertEqual(self.rt02('cisco_iosxe', gestion, otra), ([], ('no', SIN_VRF + nombre)))
                self.assertEqual(self.rt02('cisco_iosxe', gestion, iface('Vlan20', '10.1.2.2/24')), ([], self.SI))   # no importa
                contradicen = iface(nombre, '10.1.1.1/24', in_config=True, vrf='unknown', vrf_options={'', 'Mgmt-vrf'})
                self.assertEqual(self.rt02('cisco_iosxe', contradicen, otra), ([], self.NO))
                self.assertEqual(self.rt02('cisco_iosxe', gestion, iface('Vlan20', '10.1.1.2/24', vrf='PLANT')), ([], self.SI))
                # la configuración sí la dice: la de otra VRF, o ninguna
                for vrf, pares in (('Mgmt-vrf', []), ('', par)):
                    dicha = iface(nombre, '10.1.1.1/24', in_config=True, vrf=vrf)
                    self.assertEqual(self.rt02('cisco_iosxe', dicha, otra), (pares, self.SI))
                self.assertEqual(self.rt02('cisco_ios', gestion, otra), (par, self.SI))   # en IOS es un puerto como los demás
        self.assertEqual(self.rt02('cisco_iosxe', iface('GigabitEthernet0/0/0', '10.1.1.1/24'), iface('Vlan20', '10.1.1.2/24')),
                         (['GigabitEthernet0/0/0 / Vlan20'], self.SI))

    def test_filtro_que_quita_la_vrf(self):
        d = equipo('eq1', [iface('GigabitEthernet0/0', '10.1.1.1/24', in_config=True), iface('Vlan20', '10.1.1.2/24', in_config=True)],
                   plataforma='cisco_iosxe')
        d.config_blocks.append({'file': 'c.txt', 'start': 1, 'end': 9, 'complete': False, 'exclude': ['vrf'], 'lines': []})
        m = self.motor()
        m._rt02(d)
        self.assertEqual((m.findings, m.coverage[0]['reason']), ([], SIN_VRF + 'GigabitEthernet0/0'))

    def test_direccion_sin_mascara(self):
        a, b, c = iface('Vlan10', '10.1.1.1/24'), iface('Vlan20', '10.1.2.1/24'), iface('Vlan30', '10.1.1.9')
        self.assertEqual(self.rt02('cisco_ios', a, b, c), ([], ('no', PARTE + 'no mask read for Vlan30 (10.1.1.9)')))
        self.assertEqual(self.rt02('cisco_ios', a, c), ([], ('no', 'no mask read for Vlan30 (10.1.1.9)')))
        self.assertEqual(self.rt02('cisco_ios', c), ([], ('no', 'not enough interfaces with addressing')))
        self.assertEqual(self.rt02('cisco_ios', a, b, iface('Vlan30', '10.1.1.9', admin='down')), ([], self.SI))
        # ASA: la interfaz sin nameif es el enlace de failover, no lleva tráfico
        fw = [iface('GigabitEthernet1/%d' % i, '10.1.%d.1/24' % i, nameif='it%d' % i) for i in (1, 2)]
        self.assertEqual(self.rt02('cisco_asa', *(fw + [iface('GigabitEthernet1/8', '10.1.8.1')])), ([], self.SI))
        self.assertEqual(self.rt02('cisco_asa', *(fw + [iface('GigabitEthernet1/8', '10.1.8.1', nameif='it8')]))[1][0], 'no')


OT = equipo('aa-ot', [iface('ot1', '10.1.1.1/24')], [ruta('10.1.1.9')])   # el otro equipo: manda la red a OT


def it(*rutas, **kw):
    """El equipo que se prueba: con la interfaz it1 en 10.2.2.0/24."""
    ifaces = [iface('it1', '10.2.2.1/24')] + list(kw.pop('ifaces', ()))
    return equipo('bb-it', ifaces, rutas or [ruta('10.2.2.9')], **kw)


HALLAZGO = {RED: set((d, 'IT on bb-it; OT on aa-ot.') for d in ('aa-ot', 'bb-it'))}


class TestCoberturaRT03(_Motor):
    """D-139: cada equipo dice lo suyo, y nada que no se comparó queda como evaluado."""

    def test_todo_a_la_vista(self):
        self.assertEqual(self.rt03(OT, it()), (HALLAZGO, {'aa-ot': '', 'bb-it': ''}))
        self.assertEqual(self.rt03(OT, it(ruta(red='10.2.2.0/24', interfaz='it1', proto='connected'),
                                          ruta('10.2.2.9', red='0.0.0.0/0'))), ({}, {'aa-ot': '', 'bb-it': ''}))

    def test_sin_rutas(self):
        for otro in (equipo('bb-it', [iface('it1', '10.2.2.1/24')]), it(ruta('10.2.2.9', data_source='config'))):
            self.assertEqual(self.rt03(OT, otro), ({}, {'aa-ot': '', 'bb-it': 'no routes captured'}))

    def test_interfaz_sin_dominio(self):
        una = '1 route through an interface with no domain: bodega1'
        bodega = iface('bodega1', '10.3.3.1/24')
        self.assertEqual(self.rt03(OT, it(ruta('10.3.3.9'), ifaces=[bodega])), ({}, {'aa-ot': '', 'bb-it': una}))
        self.assertEqual(self.rt03(OT, it(ruta('10.3.3.9', 'bodega1'), ifaces=[bodega])), ({}, {'aa-ot': '', 'bb-it': una}))
        self.assertEqual(self.rt03(OT, it(ruta('10.2.2.9'), ruta('10.3.3.9', red='10.201.0.0/16'), ifaces=[bodega])),
                         (HALLAZGO, {'aa-ot': '', 'bb-it': PARTE + una}))
        varias = [ruta('10.9.9.9', 'x%d' % i, red='10.%d.0.0/16' % (100 + i)) for i in range(1, 6)]
        self.assertEqual(self.rt03(it(*(varias + varias[:1])))[1],
                         {'bb-it': '6 routes through an interface with no domain: x1, x2, x3 and 2 more'})

    def test_salto_fuera_de_las_redes_conectadas(self):
        self.assertEqual(self.rt03(OT, it(ruta('10.8.8.8'))),
                         ({}, {'aa-ot': '', 'bb-it': '1 route with a next hop outside the connected networks of its VRF: 10.8.8.8'}))
        # la red puede venir de una secundaria o de la propia tabla
        for extra, kw in (([], {'ifaces': [iface('it2', '10.7.7.1/24', '10.8.8.1/24')]}),
                          ([ruta(red='10.8.8.0/24', interfaz='it2', proto='connected')], {}),
                          ([ruta(red='10.8.8.0/24', interfaz='it2', proto='direct')], {})):
            self.assertEqual(self.rt03(OT, it(ruta('10.8.8.8'), *extra, **kw)), (HALLAZGO, {'aa-ot': '', 'bb-it': ''}))
        # una interfaz apagada no tiene red conectada
        self.assertIn('outside', self.rt03(OT, it(ruta('10.8.8.8'), ifaces=[iface('it2', '10.8.8.1/24', admin='down')]))[1]['bb-it'])

    def test_red_de_dos_interfaces(self):
        dentro = [iface('ext1', '10.8.0.1/16'), iface('it2', '10.8.8.1/24')]   # la más específica
        self.assertEqual(self.rt03(OT, it(ruta('10.8.8.8'), ifaces=dentro)), (HALLAZGO, {'aa-ot': '', 'bb-it': ''}))
        for otra in ('ext1', 'bodega1'):
            iguales = [iface(otra, '10.8.8.1/24'), iface('it2', '10.8.8.2/24')]
            self.assertEqual(self.rt03(OT, it(ruta('10.8.8.8'), ifaces=iguales)), ({}, {
                'aa-ot': '', 'bb-it': '1 route with a next hop in the network of interfaces of different domains: %s / it2' % otra}))
        iguales = [iface('it3', '10.8.8.1/24'), iface('it2', '10.8.8.2/24')]
        self.assertEqual(self.rt03(OT, it(ruta('10.8.8.8'), ifaces=iguales)), (HALLAZGO, {'aa-ot': '', 'bb-it': ''}))

    def test_ruta_que_no_sale(self):
        for nombre in ('Null0', 'null0', 'Loopback0', 'lo0', 'lo', 'blackhole', 'discard'):
            self.assertEqual(self.rt03(OT, it(ruta('', nombre))), ({}, {'aa-ot': '', 'bb-it': ''}), nombre)

    def test_salida_a_medias(self):
        for cmds, motivo in (
                ([cmd('show ip route', 'truncated')], 'show ip route: cut'),
                (['show ip route static'], 'show ip route static: only a part of the routing table'),
                (['show ip route | include 10.2'], 'show ip route: captured with a filter'),
                (['show ip route 10.200.0.0'], 'show ip route 10.200.0.0: only a part of the routing table'),
                (['show ip route static', 'show ip route'], ''), (['show ip route | no-more'], ''),
                ([cmd('show ip route', 'truncated'), 'show ip route'], ''),
                (['sh ip ro st'], 'sh ip ro st: only a part of the routing table'), (['show ip route vrf all'], ''),
                (['show ip route vrf all static', 'show ip route vrf all'], ''),
                ([cmd('/ip route print where static', lector='parse_ros_routes')], '/ip route print: captured with a filter'),
                ([cmd('/ip/route/print', lector='parse_ros_routes')], ''),
                ([cmd('netstat -rn', lector='parse_pf_netstat')], '')):
            with self.subTest(cmds=cmds):
                self.assertEqual(self.rt03(OT, it(cmds=cmds)), (HALLAZGO, {'aa-ot': '', 'bb-it': PARTE + motivo if motivo else ''}))

    def test_vrf_sin_tabla(self):
        otra = [iface('it2', '10.6.6.1/24', vrf='PLANT')]
        falta = PARTE + 'no routes captured for VRF PLANT'
        self.assertEqual(self.rt03(OT, it(ifaces=otra)), (HALLAZGO, {'aa-ot': '', 'bb-it': falta}))
        for cmds in (['show ip route', 'show ip route vrf PLANT'], ['show ip route vrf all'], ['show ip route vrf *']):
            self.assertEqual(self.rt03(OT, it(ifaces=otra, cmds=cmds)), (HALLAZGO, {'aa-ot': '', 'bb-it': ''}), cmds)
        self.assertEqual(self.rt03(OT, it(ifaces=[iface('it2', '10.6.6.1/24', vrf='PLANT', admin='down')])),
                         (HALLAZGO, {'aa-ot': '', 'bb-it': ''}))
        # el puerto de gestión de IOS-XE, sin su VRF a la vista: no se sabe qué tabla falta
        self.assertEqual(self.rt03(OT, it(ifaces=[iface('GigabitEthernet0/0', '10.6.6.1/24')], plataforma='cisco_iosxe')),
                         (HALLAZGO, {'aa-ot': '', 'bb-it': ''}))
        # en ASA, show route management-only es otra tabla
        for cmds, cob in ((['show route management-only'], PARTE + 'no routes captured for the global table'),
                          (['show route management-only', 'show route'], '')):
            asa = it(ruta('10.2.2.9', tabla='management-only'), ruta('', 'it1', '10.2.2.0/24', 'management-only', 'connected'),
                     plataforma='cisco_asa', cmds=cmds)
            self.assertEqual(self.rt03(OT, asa), (HALLAZGO, {'aa-ot': '', 'bb-it': cob}))
        solo = equipo('bb-it', [iface('it1', '10.2.2.1/24'), iface('it2', '10.6.6.1/24', vrf='PLANT')],
                      [ruta('10.6.6.9', tabla='PLANT')], cmds=['show ip route vrf PLANT'])
        self.assertEqual(self.rt03(OT, solo), (HALLAZGO, {'aa-ot': '', 'bb-it': PARTE + 'no routes captured for the global table'}))


class TestSaltoRT03(_Motor):
    """D-140: a dónde llega el siguiente salto."""
    BIEN = {'aa-ot': '', 'bb-it': ''}

    def test_dos_vrf_con_la_misma_red(self):
        for vrfs in itertools.permutations(('GUEST', 'PLC', '')):
            ifaces = [iface(n, '10.8.8.1/24', vrf=v) for n, v in zip(('ext1', 'ot2', 'it2'), vrfs)]
            for n, v in zip(('EXTERNAL', 'OT', 'IT'), vrfs):
                eq = it(ruta('10.8.8.9', tabla=v or 'global'), ifaces=ifaces, cmds=['show ip route vrf all'])
                found, cob = self.rt03(OT, eq)
                with self.subTest(vrfs=vrfs, tabla=v):
                    self.assertEqual(cob, self.BIEN)
                    self.assertEqual(sorted(set(x[1] for x in found.get(RED, ()))),
                                     [] if n == 'OT' else ['%s on bb-it; OT on aa-ot.' % n])

    def test_salto_en_otra_vrf(self):
        """NX-OS 'via <ip>%<vrf>': C-09 deja la VRF del salto en dev.cfg['next_hop_vrf']."""
        ifaces = [iface('ext1', '10.8.8.1/24', vrf='CORP'), iface('it2', '10.8.8.1/24')]
        for r, otra in ((ruta('10.8.8.9', tabla='CORP'), 'global'), (ruta('10.8.8.9', tabla='CORP'), 'default')):
            nota = [{'table': r['table'], 'prefix': r['prefix'], 'prefix_len': 16, 'next_hop': '10.8.8.9', 'vrf': otra, 'ref': ''}]
            cmds = ['show ip route vrf all']
            self.assertEqual(self.rt03(OT, it(r, ifaces=ifaces, cmds=cmds, next_hop_vrf=nota)), (HALLAZGO, self.BIEN))
            self.assertEqual(self.rt03(OT, it(r, ifaces=ifaces, cmds=cmds))[0],
                             {RED: set((d, 'EXTERNAL on bb-it; OT on aa-ot.') for d in self.BIEN)})

    def nucleo(self, did='cc-nuc', **kw):
        """El que sigue tras 10.2.2.9: por omisión tiene esa dirección y manda la red a OT."""
        ifaces = kw.pop('ifaces', [iface('it1', kw.pop('ip', '10.2.2.9/24')), iface('ot1', '10.5.5.1/24')])
        return equipo(did, ifaces, kw.pop('rutas', [ruta('10.5.5.9')]), **kw)

    def test_transito(self):
        """El tramo hacia otro equipo capturado se compara donde termina, sea física o virtual la dirección."""
        propia = [iface('it1', '10.2.2.8/24'), iface('ot1', '10.5.5.1/24')]
        for kw in ({}, {'ifaces': [iface('it1', '10.2.2.8/24', '10.2.2.9/24'), propia[1]]},
                   {'ifaces': [iface('it1', '10.2.2.8/24', standby_ip='10.2.2.9'), propia[1]]},
                   {'ifaces': [iface('it1', '10.2.2.8/24', vip=['10.2.2.9']), propia[1]]},
                   {'ifaces': [iface('it1', '10.2.2.8/24', vip=['10.2.2.9/24 vhid 4']), propia[1]]},
                   {'ifaces': propia, 'vecinos': [('it1', '10.2.2.9')]},
                   {'ifaces': propia, 'rutas': [ruta('10.5.5.9'), ruta('10.2.2.9', 'it1', '10.2.2.9/32', proto='hsrp')]},
                   {'ifaces': [], 'rutas': [ruta('10.5.5.9', 'ot1'), ruta('', 'it1', '10.2.2.9/32', proto='local'),
                                            ruta('', 'ot1', '10.5.5.0/24', proto='connected')]},
                   # la red es suya
                   {'ifaces': [iface('it1', '10.2.2.9/24'), iface('ot1', '10.200.0.1/16')],
                    'rutas': [ruta('', 'it1', '10.2.2.0/24', proto='connected')]}):
            with self.subTest(kw=kw):
                self.assertEqual(self.rt03(OT, it(), self.nucleo(**kw)), ({}, dict(self.BIEN, **{'cc-nuc': ''})))

    def test_direccion_que_ya_no_tiene(self):
        """Una interfaz apagada con esa dirección no recibe nada."""
        viejo = self.nucleo(ifaces=[iface('it1', '10.2.2.9/24', admin='down'), iface('ot1', '10.5.5.1/24')])
        virtual = self.nucleo(ifaces=[iface('it1', '10.2.2.8/24', admin='down', vip=['10.2.2.9']), iface('ot1', '10.5.5.1/24')])
        for eq in (viejo, virtual):
            self.assertEqual(self.rt03(OT, it(), eq)[0], {RED: set((d, 'IT on bb-it; OT on aa-ot, cc-nuc.')
                                                                   for d in ('aa-ot', 'bb-it', 'cc-nuc'))})

    def test_am_es_la_direccion_de_un_vecino(self):
        nx = self.nucleo(ip='10.2.2.8/24', rutas=[ruta('10.5.5.9'), ruta('10.2.2.9', 'it1', '10.2.2.9/32', proto='local', code='am')])
        self.assertIn('may be a captured device', self.rt03(OT, it(), nx)[1]['bb-it'])

    def test_equipo_sin_ruta_hacia_la_red(self):
        """Otra celda que repite la dirección y no lleva esa red a ningún lado: la ruta se compara aquí."""
        def gemelo(did='cc-nuc', config=(), rutas=(), **kw):
            return equipo(did, [iface('it9', '10.2.2.9/24')], rutas, config=['hostname x', 'interface Vlan9'] + list(config), **kw)
        self.assertEqual(self.rt03(OT, it(), gemelo())[0], HALLAZGO)
        self.assertEqual(self.rt03(OT, it(), gemelo(), gemelo('dd-gem'))[0], HALLAZGO)
        self.assertEqual(self.rt03(OT, it(), gemelo(rutas=[ruta('', 'it9', '10.2.2.0/24', proto='connected')], cmds=['show ip route']))[0],
                         HALLAZGO)
        # si no se sabe, se cuenta: rutas dinámicas, una estática que no se leyó, tabla cortada o de otro protocolo, otra plataforma
        falta = '1 route to a captured device with no such prefix in its captured routes: 10.2.2.9 (cc-nuc)'
        conectada = [ruta('', 'it9', '10.2.2.0/24', proto='connected')]
        for kw in ({'config': ['router ospf 1']}, {'config': ['ip route 10.200.0.0 255.255.0.0 Te 1/5']},
                   {'config': [' ip address dhcp']}, {'rutas': conectada, 'cmds': [cmd('show ip route', 'truncated')]},
                   {'rutas': conectada, 'cmds': ['show ip route connected']}, {'plataforma': 'cisco_nxos'}):
            with self.subTest(kw=kw):
                found, cob = self.rt03(OT, it(), gemelo(**kw))
                self.assertEqual((found, cob['bb-it']), ({}, falta))

    def test_solo_con_otro_prefijo(self):
        """Lleva la red con una ruta más amplia o más específica: su prefijo no se compara con este, y se dice."""
        falta = '1 route to a captured device with no such prefix in its captured routes: 10.2.2.9 (cc-nuc)'
        for red in ('0.0.0.0/0', '10.0.0.0/8', '10.200.0.0/15', '10.200.7.0/24', '10.200.0.0/17', '10.200.255.255/32'):
            found, cob = self.rt03(OT, it(), self.nucleo(rutas=[ruta('10.5.5.9', red=red)]))
            self.assertEqual((found, cob['bb-it']), ({}, falta), red)
        suya = self.nucleo(ifaces=[iface('it1', '10.2.2.9/24'), iface('ot1', '10.200.7.1/24')], rutas=[ruta('', 'ot1', '10.200.7.0/24',
                                                                                                         proto='connected')])
        found, cob = self.rt03(OT, it(), suya)
        self.assertEqual((found, cob['bb-it']), ({}, falta))
        # la red por la que le llega no cuenta, aunque el prefijo la abarque
        ot, eq = (equipo(did, [iface(n, ip + '1/24')], [ruta(ip + '9', red='10.0.0.0/8')])
                  for did, n, ip in (('aa-ot', 'ot1', '10.1.1.'), ('bb-it', 'it1', '10.2.2.')))
        gemelo = equipo('cc-nuc', [iface('it9', '10.2.2.9/24')], config=['hostname x'])
        self.assertEqual(self.rt03(ot, eq, gemelo)[0], {'10.0.0.0/8': HALLAZGO[RED]})
        found, cob = self.rt03(OT, it(), self.nucleo(rutas=[ruta('10.5.5.9', red='10.201.0.0/16')]))
        self.assertEqual((found, cob['bb-it']), (HALLAZGO, ''))

    def test_en_la_vrf_del_salto(self):
        """El que sigue tiene la ruta en otra VRF: por la del salto no la lleva a ningún lado."""
        nuc = self.nucleo(rutas=[ruta('10.5.5.9', tabla='PLANT')], cmds=['show ip route vrf all'],
                          ifaces=[iface('it1', '10.2.2.9/24'), iface('ot1', '10.5.5.1/24', vrf='PLANT')])
        self.assertEqual(self.rt03(OT, it(), nuc)[0][RED], set((d, 'IT on bb-it; OT on aa-ot, cc-nuc.')
                                                              for d in ('aa-ot', 'bb-it', 'cc-nuc')))

    def test_dos_equipos_con_la_direccion(self):
        """No se elige uno. La IP virtual de una pareja no es una repetida: los dos la tienen y los dos llevan la red."""
        falta = '1 route with a next hop that more than one captured device has: 10.2.2.9 (cc-nuc, dd-nuc)'
        found, cob = self.rt03(OT, it(), self.nucleo(), self.nucleo('dd-nuc'))
        self.assertEqual((found, cob['bb-it']), ({}, falta))
        sin_ruta = equipo('dd-nuc', [iface('it9', '10.2.2.9/24')], config=['hostname x'])
        found, cob = self.rt03(OT, it(), self.nucleo(), sin_ruta)
        self.assertEqual((found, cob['bb-it']), ({}, falta))
        pareja = [self.nucleo(did, ip=ip, vecinos=[('it1', '10.2.2.9')])
                  for did, ip in (('cc-nuc', '10.2.2.7/24'), ('dd-nuc', '10.2.2.8/24'))]
        self.assertEqual(self.rt03(OT, it(), *pareja), ({}, dict((d, '') for d in ('aa-ot', 'bb-it', 'cc-nuc', 'dd-nuc'))))
        pareja[1] = self.nucleo('dd-nuc', ip='10.2.2.8/24', vecinos=[('it1', '10.2.2.9')], rutas=[ruta('10.5.5.9', red='10.201.0.0/16')])
        self.assertEqual(self.rt03(OT, it(), *pareja)[1]['bb-it'], falta)   # uno la lleva y el otro no

    def test_de_vuelta(self):
        """El que sigue devuelve la red a quien se la manda: no la lleva a otro lado."""
        vuelta = self.nucleo(rutas=[ruta('10.2.2.1')], ifaces=[iface('it1', '10.2.2.9/24')])
        self.assertEqual(self.rt03(OT, it(), vuelta)[0], {RED: set((d, 'IT on bb-it, cc-nuc; OT on aa-ot.')
                                                                   for d in ('aa-ot', 'bb-it', 'cc-nuc'))})

    def test_red_del_salto_sin_su_direccion(self):
        """Z-11: solo se ve que otro equipo tiene esa red y lleva el prefijo hacia afuera."""
        conectadas = [ruta('', 'it1', '10.2.2.0/24', proto='connected'), ruta('', 'ot1', '10.5.5.0/24', proto='connected')]
        self.assertEqual(self.rt03(OT, it(), self.nucleo(ifaces=[], rutas=[ruta('10.5.5.9')] + conectadas)),
                         ({}, dict(self.BIEN, **{'cc-nuc': ''})))
        # su dirección es otra: puede ser su IP virtual o un equipo sin capturar
        found, cob = self.rt03(OT, it(), self.nucleo(ip='10.2.2.8/24'))
        self.assertEqual((found, cob['bb-it']), ({}, '1 route with a next hop that may be a captured device: 10.2.2.9 (cc-nuc)'))
        # si vuelve a esta red, los dos van al mismo tercero
        vecino = self.nucleo(ip='10.2.2.8/24', rutas=[ruta('10.2.2.9')])
        self.assertEqual(self.rt03(OT, it(), vecino)[0], {RED: set((d, 'IT on bb-it, cc-nuc; OT on aa-ot.')
                                                                   for d in ('aa-ot', 'bb-it', 'cc-nuc'))})


def arp(ip, vrf='', interfaz='', mac='0011.2233.4401', linea=5):
    return N.ArpRec(vrf=vrf, ip=ip, mac=mac, interface=interfaz, age='', type='', ref='arp.txt:%d' % linea)


def cmd_arp(texto='show ip arp', estado='parsed', desde=1):
    return dict(cmd(texto, estado, 'parse_arp'), file='arp.txt', line_start=desde, line_end=desde + 8)


class TestRT01(_Motor):
    SALTO, UNA = '10.2.2.9', '1 static route not evaluated: '
    OTRA = arp('10.2.2.77')   # la tabla se capturó y tiene otras entradas

    def rt01(self, d, arps=(OTRA,), cmds=(cmd_arp(),)):
        d.arp, m = list(arps), self.motor()
        d.commands = d.commands + list(cmds)
        m._rt01(d)
        m.settle([d])
        self.assertEqual([c['reason'] for c in m.coverage if c['evaluated'] == 'yes' and c['reason'] != 'evaluated'], [])
        return [f['object'] for f in m.findings], '' if m.coverage[0]['evaluated'] == 'yes' else m.coverage[0]['reason']

    def test_redes_conectadas(self):
        """D-136: las de la interfaz, sus secundarias y las rutas conectadas de la tabla."""
        conectada = dict(red='10.2.2.0/24', interfaz='it1')
        for ifaces, rutas in (([iface('it1', '10.2.2.1/24')], []), ([iface('it1', '10.9.9.1/24', '10.2.2.1/24')], []),
                              ([], [ruta(proto='connected', **conectada)]), ([], [ruta(proto='direct', **conectada)])):
            with self.subTest(ifaces=ifaces, rutas=rutas):
                def eq():
                    return equipo('eq1', ifaces, [ruta(self.SALTO)] + rutas)
                self.assertEqual(self.rt01(eq()), ([self.SALTO], ''))
                self.assertEqual(self.rt01(eq(), [self.OTRA, arp(self.SALTO)]), ([], ''))
                self.assertEqual(self.rt01(eq(), [self.OTRA, arp(self.SALTO, mac='(incomplete)')]), ([self.SALTO], ''))

    def test_salto_fuera_de_las_redes_conectadas(self):
        """Con todas las redes a la vista y otra ruta que lo alcanza es un salto recursivo; si no, se cuenta."""
        arps = [self.OTRA, arp('10.2.2.5')]
        def eq(cmds=('show ip route',), config=None, alcanza=ruta('10.2.2.5', red='10.8.0.0/16')):
            return equipo('eq1', [iface('it1', '10.2.2.1/24')], [ruta(self.SALTO), ruta('10.8.8.8', red='10.77.0.0/16'), alcanza],
                          cmds=cmds, config=config)
        aviso = PARTE + self.UNA + 'next hop not in a connected network: 10.8.8.8'
        for cmds, config, cob in ((['show ip route'], None, ''), (['show ip route vrf all'], None, ''),
                                  (['show ip route static'], None, aviso), (['show ip route static'], ['hostname x'], ''),
                                  (['show ip route static'], [' ip address dhcp'], aviso),
                                  (['show ip route static'], ['set interfaces ethernet eth0 address dhcp'], aviso)):
            with self.subTest(cmds=cmds, config=config):
                self.assertEqual(self.rt01(eq(cmds, config), arps), ([self.SALTO], cob))
        # ninguna otra ruta lo alcanza: ni la suya, ni una que va por él mismo, ni una de otra VRF
        for otra, n in ((ruta('10.2.2.5', red='10.9.0.0/16'), 1), (ruta('10.8.8.8', red='10.8.0.0/16'), 2),
                        (ruta('10.2.2.5', red='10.77.0.0/16'), 1), (ruta('10.2.2.5', red='10.8.0.0/16', tabla='X'), 1)):
            self.assertIn('%d static route%s not evaluated: next hop not in a connected network: 10.8.8.8' % (n, 's' if n > 1 else ''),
                          self.rt01(eq(alcanza=otra), arps)[1])
        propia = equipo('eq1', [iface('it1', '10.2.2.1/24')], [ruta('10.8.8.8', red='10.8.0.0/16'), ruta('10.2.2.5', red='10.8.0.0/16')])
        self.assertIn('10.8.8.8', self.rt01(propia, arps)[1])   # dos saltos de la misma ruta: uno no lleva al otro
        self.assertEqual(self.rt01(eq(alcanza=ruta('10.2.2.5', red='0.0.0.0/0')), arps), ([self.SALTO], ''))
        con_interfaz = equipo('eq1', [iface('it1', '10.2.2.1/24')], [ruta('10.8.8.8', 'it1'), ruta('10.2.2.5', red='10.8.0.0/16')])
        self.assertIn('10.8.8.8', self.rt01(con_interfaz, arps)[1])   # la interfaz dice por dónde: no es recursivo
        for salida, motivo in ((cmd('show ip route', 'truncated'), 'cut'), ('show ip route | include via', 'captured with a filter')):
            found, cob = self.rt01(eq([salida]), arps)
            self.assertEqual((found, 'show ip route: ' + motivo in cob, aviso[len(PARTE):] in cob), ([self.SALTO], True, True))

    def test_en_su_vrf(self):
        ifaces = [iface('it1', '10.2.2.1/24'), iface('ot1', '10.2.2.1/24', vrf='PLANT')]
        def eq():
            return equipo('eq1', ifaces, [ruta(self.SALTO), ruta(self.SALTO, tabla='PLANT', red='10.77.0.0/16')],
                          cmds=['show ip route vrf all'])
        dos = [cmd_arp(), cmd_arp('show ip arp vrf PLANT', desde=20)]
        for con, n in (([], 2), ([''], 1), (['PLANT'], 1), (['', 'PLANT'], 0)):   # el mismo salto, una vez por VRF
            arps = [self.OTRA, arp('10.2.2.78', 'PLANT', linea=22)] + [arp(self.SALTO, v, linea=22 if v else 5) for v in con]
            self.assertEqual(self.rt01(eq(), arps, dos), ([self.SALTO] * n, ''), con)
        falta = PARTE + self.UNA + 'no ARP table for %s'
        self.assertEqual(self.rt01(eq()), ([self.SALTO], falta % 'VRF PLANT'))
        self.assertEqual(self.rt01(eq(), [arp('10.2.2.78', 'PLANT')], [cmd_arp('show ip arp vrf PLANT')]),
                         ([self.SALTO], falta % 'the global table'))
        # la tabla de esa VRF se pidió y no tiene ninguna entrada
        self.assertEqual(self.rt01(eq(), [self.OTRA, arp(self.SALTO)], dos), ([self.SALTO], ''))
        solo = equipo('eq1', ifaces, [ruta(self.SALTO, tabla='PLANT'), ruta('10.2.2.10', tabla='PLANT', red='10.77.0.0/16')])
        self.assertEqual(self.rt01(solo), ([], '2 static routes not evaluated: no ARP table for VRF PLANT'))   # no se miró ninguna

    def test_salto_en_otra_vrf(self):
        ifaces = [iface('it1', '10.2.2.1/24', vrf='CORP'), iface('it2', '10.2.2.1/24')]
        nota = [{'table': 'CORP', 'prefix': '10.200.0.0', 'prefix_len': 16, 'next_hop': self.SALTO, 'vrf': 'global', 'ref': ''}]
        for notas, n in ((nota, 0), ([], 1)):
            eq = equipo('eq1', ifaces, [ruta(self.SALTO, tabla='CORP')], next_hop_vrf=notas)
            self.assertEqual(self.rt01(eq, [arp(self.SALTO), arp('10.2.2.7', 'CORP')])[0], [self.SALTO] * n)

    SALIDA = [iface('it1', '10.2.2.1/24', in_config=True), iface('ot1', '10.5.5.1/24', vrf='PLANT', in_config=True)]
    DOS = [cmd_arp(), cmd_arp('show ip arp vrf PLANT', desde=20)]
    EN_OTRA = UNA + 'next hop in the network of another VRF: ' + SALTO

    def fuga(self, *rutas, **kw):
        """Una ruta de PLANT con el salto en una red de la global, con el ARP de las dos."""
        eq = equipo('eq1', kw.pop('ifaces', self.SALIDA), rutas, cmds=kw.pop('cmds', ()), config=kw.pop('config', None))
        return self.rt01(eq, kw.pop('arps', [self.OTRA, arp('10.5.5.9', 'PLANT', linea=22)]), kw.pop('dos', self.DOS))

    def test_salto_en_otra_vrf_por_la_interfaz(self):
        for campos in ({}, {'data_source': 'config'}):
            r = ruta(self.SALTO, 'it1', tabla='PLANT', **campos)
            for cmds in ((), ['show ip route vrf PLANT']):
                self.assertEqual(self.fuga(r, cmds=cmds), ([self.SALTO], ''))
                self.assertEqual(self.fuga(r, cmds=cmds, arps=[arp(self.SALTO), arp('10.5.5.9', 'PLANT', linea=22)]), ([], ''))
                # en el ARP de PLANT no prueba nada; sin el de la global, se cuenta
                self.assertEqual(self.fuga(r, cmds=cmds, arps=[self.OTRA, arp(self.SALTO, 'PLANT', linea=22)]), ([self.SALTO], ''))
                self.assertEqual(self.fuga(r, cmds=cmds, arps=[arp('10.5.5.9', 'PLANT', linea=22)], dos=self.DOS[1:]),
                                 ([], self.UNA + 'no ARP table for the global table'))
        # la misma red en las dos VRF: manda la interfaz
        clon = self.SALIDA + [iface('ot2', '10.2.2.1/24', vrf='PLANT', in_config=True)]
        arps = [self.OTRA, arp(self.SALTO, 'PLANT', linea=22)]
        self.assertEqual(self.fuga(ruta(self.SALTO, 'it1', tabla='PLANT'), ifaces=clon, arps=arps), ([self.SALTO], ''))
        self.assertEqual(self.fuga(ruta(self.SALTO, 'ot2', tabla='PLANT'), ifaces=clon, arps=arps), ([], ''))

    def test_salto_en_otra_vrf_por_la_configuracion(self):
        """'global' (IOS) o 'vrf X' (NX-OS) detrás del salto; un nombre de ruta no lo es."""
        def con(linea, *mas, **kw):
            de_config = ruta(self.SALTO, tabla='PLANT', data_source='config', ref='c.txt:2')
            return self.fuga(de_config, *mas, config=['hostname x', linea], **kw)
        ios = 'ip route vrf PLANT 10.200.0.0 255.255.0.0 10.2.2.9'
        en_uso, alcanza = ruta(self.SALTO, tabla='PLANT'), ruta('10.5.5.9', tabla='PLANT', red='10.2.0.0/16')
        for linea in (ios + ' global', ios + ' 250 global name X', ' ip route 10.200.0.0/16 10.2.2.9 vrf default'):
            for mas in ((), (en_uso,), (en_uso, alcanza)):
                for cmds in ((), ['show ip route vrf PLANT']):
                    self.assertEqual(con(linea, *mas, cmds=cmds), ([self.SALTO], ''), linea)
        por_interfaz = ruta(self.SALTO, 'it1', tabla='PLANT', data_source='config', ref='c.txt:2')
        self.assertEqual(self.fuga(por_interfaz, en_uso, alcanza, config=['hostname x', ios.replace('10.2.2.9', 'it1 10.2.2.9')],
                                   cmds=['show ip route vrf PLANT']), ([self.SALTO], ''))
        a_plant = ruta('10.5.5.7', data_source='config', ref='c.txt:2')
        self.assertEqual(self.fuga(a_plant, config=['hostname x', 'ip route 10.200.0.0/16 10.5.5.7 vrf PLANT']), (['10.5.5.7'], ''))
        for linea in (ios, ios + ' name global', ios + ' name vrf'):   # se busca en PLANT
            self.assertEqual(con(linea, en_uso, alcanza, cmds=['show ip route vrf PLANT']), ([], ''), linea)   # recursivo
            self.assertEqual(con(linea), ([], self.EN_OTRA), linea)

    def test_salto_en_otra_vrf_sin_que_nadie_lo_diga(self):
        en_uso, todo = ruta(self.SALTO, tabla='PLANT'), ['show ip route vrf PLANT']
        self.assertEqual(self.fuga(en_uso, cmds=todo), ([self.SALTO], ''))   # en uso, y en PLANT nada llega: solo puede ser la global
        self.assertEqual(self.fuga(en_uso, cmds=['show ip route vrf PLANT static'])[0], [])
        for mas, cmds in (([], ()), ([ruta('10.5.5.9', tabla='PLANT', red='10.2.0.0/16')], todo)):   # si no, se cuenta
            found, cob = self.fuga(en_uso, *mas, cmds=cmds)
            self.assertEqual((found, self.EN_OTRA in cob), ([], True))
        dos = self.SALIDA + [iface('ext1', '10.2.2.1/24', vrf='CORP', in_config=True)]
        self.assertEqual(self.fuga(en_uso, cmds=todo, ifaces=dos), ([], self.EN_OTRA))   # puede ser cualquiera de las otras dos

    def test_apagada_en_otra_vrf(self):
        """Celdas clonadas: lo que pasa con la interfaz de una VRF no dice nada de la otra."""
        for campos in ({'admin': 'up', 'cfg_shutdown': True}, {'admin': 'down'}):
            clon = [iface('ot1', '10.2.2.1/24', vrf='C1', **campos), iface('ot2', '10.2.2.1/24', vrf='C2')]
            eq = equipo('eq1', clon, [ruta(self.SALTO, tabla='C2')])
            self.assertEqual(self.rt01(eq, [arp('10.2.2.7', 'C2')], [cmd_arp('show ip arp vrf C2')]), ([self.SALTO], ''))
            eq = equipo('eq1', clon[:1], [ruta(self.SALTO, tabla='C2')])
            self.assertIn(self.UNA, self.rt01(eq, [arp('10.2.2.7', 'C2')], [cmd_arp('show ip arp vrf C2')])[1])

    def test_todas_las_vrf_en_una_salida(self):
        """'show ip arp vrf all' de NX-OS no dice la VRF de cada entrada: la da su interfaz."""
        todas = [cmd_arp('show ip arp vrf all')]
        dudosa = self.UNA + 'the ARP table does not state the VRF of the next hop: ' + self.SALTO
        for campos, extra, resultado in (
                ({'in_config': True, 'vrf': 'PLANT'}, [], ([], '')), ({'vrf': 'PLANT'}, [], ([], '')),
                ({'in_config': True}, [], ([self.SALTO], '')),                     # esa entrada es de la global
                ({}, [], ([], dudosa)),                                           # no se sabe de cuál es
                ({}, [ruta(red='10.2.2.0/24', interfaz='ot1', tabla='PLANT', proto='connected')], ([], ''))):
            with self.subTest(campos=campos, extra=extra):
                eq = equipo('eq1', [iface('ot1', '10.2.2.1/24', **campos), iface('ot2', '10.2.2.2/24', vrf='PLANT')],
                            [ruta(self.SALTO, tabla='PLANT')] + extra, 'cisco_nxos', ['show ip route vrf all'])
                self.assertEqual(self.rt01(eq, [arp(self.SALTO, interfaz='ot1')], todas), resultado)
                eq = equipo('eq1', [iface('ot2', '10.2.2.2/24', vrf='PLANT')], [ruta(self.SALTO, tabla='PLANT')], 'cisco_nxos')
                self.assertEqual(self.rt01(eq, [arp('10.2.2.7', interfaz='ot1')], todas), ([self.SALTO], ''))   # no está en ninguna

    def test_interfaz_apagada(self):
        def eq(**campos):
            return equipo('eq1', [iface('it2', '10.3.3.1/24'), iface('it1', '10.2.2.1/24', **campos)], [ruta(self.SALTO)],
                          cmds=['show ip route static'])
        self.assertEqual(self.rt01(eq()), ([self.SALTO], ''))
        for campos in ({'admin': 'down'}, {'cfg_shutdown': True}, {'admin': 'disabled'}):
            self.assertEqual(self.rt01(eq(**campos)), ([], ''))
        disputa = {'admin': 'up', 'cfg_shutdown': True}
        self.assertEqual(self.rt01(eq(**disputa)), ([], self.UNA + 'the captures disagree on whether the interface is shut down: it1'))
        self.assertEqual(self.rt01(eq(**disputa), [arp(self.SALTO)]), ([], ''))

    def test_interfaces_sin_arp(self):
        """D-137: por la interfaz de la ruta o por la red del salto, y en ASA por el nombre real."""
        for nombre in ('Serial0/0/0', 'Cellular0/2/0', 'Multilink1', 'Dialer1', 'Tunnel7', 'vti64', 'wg0', 'pppoe0', 'Ethernet1/1'):
            for por_la_ruta in (nombre, ''):
                eq = equipo('eq1', [iface(nombre, '10.2.2.1/24')], [ruta(self.SALTO, por_la_ruta)])
                self.assertEqual(self.rt01(eq), ([self.SALTO] if nombre == 'Ethernet1/1' else [], ''), nombre)
        for real, nameif, n in (('Tunnel1', 'NUBE', 0), ('GigabitEthernet1/1', 'tunnel', 1)):
            eq = equipo('fw', [iface(real, '10.2.2.1/24', nameif=nameif)], [ruta(self.SALTO, nameif)], 'cisco_asa', ['show route'])
            self.assertEqual(self.rt01(eq, cmds=[cmd_arp('show arp')]), ([self.SALTO] * n, ''))

    def test_tablas_que_no_son_una_vrf(self):
        for plataforma, tabla, cmds in (('cisco_asa', 'tunneled', ['show route']), ('routeros', 'to-isp2', ['/ip route print']),
                                        ('cisco_asa', 'management-only', ['show route', 'show route management-only'])):
            for campos in ({}, {'data_source': 'config'}):
                eq = equipo('eq1', [iface('it1', '10.2.2.1/24')], [
                    ruta(self.SALTO, tabla=tabla, red='0.0.0.0/0', **campos),
                    ruta('', 'it1', '10.2.2.0/24', tabla, 'connected')], plataforma, cmds)
                self.assertEqual(self.rt01(eq), ([self.SALTO], ''), tabla)

    def test_arp_filtrada(self):
        """D-62: no prueba que falte una entrada, y se dice."""
        eq = equipo('eq1', [iface('it1', '10.2.2.1/24')], [ruta(self.SALTO)])
        self.assertEqual(self.rt01(eq, cmds=[cmd_arp('show ip arp | include 0011')]), ([], PARTE + 'show ip arp: captured with a filter'))


class TestL201(_Motor):
    def l201(self, *cmds, **kw):
        """Un puerto de acceso en la VLAN 20 con la de voz 150, y otro en la 30."""
        campos = dict({'access_vlan': '20', 'voice_vlan': '150', 'voice_vlan_ref': 'c.txt:7', 'switchport_mode': 'access'},
                      **kw.pop('campos', {}))
        d = equipo('sw1', [iface('Gi1/0/1', **campos), iface('Gi1/0/2', access_vlan='30', switchport_mode='access')],
                   config=['hostname x'])
        d.vlans = [{'vlan': v, 'data_source': kw.get('fuente', 'show_vlan')} for v in kw.get('vlans', ('20', '30'))]
        d.commands = [cmd(x, lector='parse_vlan_brief') if isinstance(x, str) else x for x in cmds]
        d.flags.update(kw.get('marcas', ()))
        for k in ('vlans_cfg', 'vlans_rancid'):
            if k in kw:
                d.cfg[k] = kw[k]
        m = self.motor()
        m._l201(d)
        m.settle([d])
        return [(f['object'], f['severity'], f['evidence_ref'], f['description']) for f in m.findings], \
            '' if m.coverage[0]['evaluated'] == 'yes' else m.coverage[0]['reason']

    def test_vlan_de_voz(self):
        voz = [('Gi1/0/1', 'medium', 'c.txt:7', 'Port Gi1/0/1 uses voice VLAN 150, which does not exist in the VLAN database.')]
        self.assertEqual(self.l201('show vlan brief'), (voz, ''))
        self.assertEqual(self.l201('show vlan brief', vlans=('20', '30', '150')), ([], ''))
        self.assertEqual(self.l201('show vlan brief', campos={'voice_vlan': ''}), ([], ''))
        self.assertEqual(self.l201('show vlan brief', campos={'voice_vlan': '1'}), ([], ''))
        self.assertEqual(self.l201('show vlan brief', campos={'switchport_mode': 'trunk'}), ([], ''))   # en un troncal no se usa
        self.assertEqual([x[3].split(',')[0] for x in self.l201('show vlan brief', vlans=('30',))[0]],
                         ['Port Gi1/0/1 in access mode on VLAN 20', 'Port Gi1/0/1 uses voice VLAN 150'])

    def test_lista_a_medias(self):
        """D-130: 'show vlan id 20' no dice que no haya otras. La marca puede faltar: el comando también lo dice."""
        pedida = PARTE + '%s lists only the VLANs that were asked for'
        for marcas in ((), ('vlans_pedidas',)):
            for texto in ('show vlan id 20', 'show vlan name DATOS', 'sh vlan id 20,30'):
                self.assertEqual(self.l201(texto, vlans=('20',), marcas=marcas), ([], pedida % texto))
                for estado in ('source_error', 'empty'):   # rechazado o vacío no es otra lista
                    nada = cmd('show vlan brief', estado, 'parse_vlan_brief')
                    self.assertEqual(self.l201(texto, nada, vlans=('20',), marcas=marcas), ([], pedida % texto))
            # con otra lista sí se evalúa
            otras = {'vlans_cfg': [{'vlan': '20'}]}, {'vlans_rancid': [{'vlan': '20'}]}
            for kw in otras:
                found, cob = self.l201('show vlan id 20', vlans=('20',), marcas=marcas, **kw)
                self.assertEqual((sorted(set(x[0] for x in found)), cob), (['Gi1/0/1', 'Gi1/0/2'], ''), kw)
            for otra in ('show vlan', 'show vlan brief'):
                self.assertEqual(len(self.l201('show vlan id 20', otra, marcas=marcas)[0]), 1)
        rancid = dict(vlans=('20',), fuente='rancid_header', marcas=('vlans_parcial',), vlans_rancid=[{'vlan': '20'}])
        self.assertEqual(self.l201(**rancid), ([], PARTE + 'some VLANs of the RANCID list could not be read'))
        # las dos causas juntas: la lista de RANCID tampoco está entera
        self.assertEqual(self.l201('show vlan id 20', **dict(rancid, marcas=('vlans_parcial', 'vlans_pedidas'))),
                         ([], pedida % 'show vlan id 20'))
        self.assertEqual(len(self.l201(**dict(rancid, marcas=()))[0]), 2)
        self.assertEqual(len(self.l201(**dict(rancid, vlans_cfg=[{'vlan': '20'}]))[0]), 2)
        # si la otra lista está cortada, tampoco
        self.assertEqual(self.l201('show vlan id 20', cmd('show vlan', 'truncated', 'parse_vlan_brief')), ([], PARTE + 'show vlan: cut'))


class TestSinArp(unittest.TestCase):
    """D-137: lo que nunca tiene ARP."""
    SIN = ['Serial0/0/0', 'Serial0/1/0:0', 'Serial0/0/0.100', 'Cellular0/2/0', 'Multilink1', 'Dialer1', 'Tunnel7', 'Virtual-Access2',
           'Virtual-PPP1', 'Virtual-Template1', 'POS0/1', 'BRI0/0', 'Async1', 'vti64', 'tun0', 'tun_wg0', 'vtun0', 'wg0', 'wireguard1',
           'ppp0', 'pppoe0', 'pppoe-out1', 'l2tp-out1', 'gre-tunnel1', 'gif0', 'ipsec1000', 'ovpns1', 'ovpnc2', 'ovpn-out1', 'openvpn1']
    CON = ['GigabitEthernet0/0', 'Vlan10', 'Port-channel1', 'BDI10', 'BVI1', 'ether1', 'bridge1', 'igb0', 'mgmt0', 'eth1.20', 'bond0',
           'l2tpeth0', 'serial', 'Greenfield', 'management', 'Ethernet1/1', '']

    def test_nombres(self):
        self.assertEqual([x for x in self.SIN if not (SIN_ARP_RE.match(x) and SIN_ARP_RE.match(x.lower()))], [])
        self.assertEqual([x for x in self.CON if SIN_ARP_RE.match(x)], [])

    def test_asa_por_el_nombre_real(self):
        d = equipo('fw', [iface('Tunnel1', '10.9.9.1/30', nameif='NUBE'), iface('GigabitEthernet1/1', '10.1.1.1/24', nameif='tunel')],
                   plataforma='cisco_asa')
        self.assertEqual([sin_arp(d, x) for x in ('NUBE', 'nube', 'Tunnel1', 'tunel', 'otra', '')], [True, True, True, False, False, False])


def _ios(host, *pares):
    out = ['%s#show version' % host,
           'Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc2)',
           '%s uptime is 22 weeks, 1 day' % host]
    for comando, salida in pares:
        out += ['%s#%s' % (host, comando)] + salida
    return out + [host + '#']


def _config(host, *cuerpo):
    return ['Current configuration : 2048 bytes', '!', 'version 15.2', '!', 'hostname ' + host, '!'] + list(cuerpo) + ['end', '']


def _tabla(*filas):
    return ['Codes: L - local, C - connected, S - static', '', 'Gateway of last resort is not set', ''] + list(filas) + ['']


class TestCapturas(_Mapas):
    """De la captura al hallazgo."""

    def caso(self, archivos, check, zonas=None):
        run = self.correr(archivos, zonas)
        return [f['object'] for f in run.tables['finding_items'] if f['check'] == check], \
            dict((c['device_id'], c['reason']) for c in run.tables['checks_coverage'] if c['check'] == check)

    def test_rt02(self):
        shut = ['interface GigabitEthernet0/1', ' ip address 10.1.1.1 255.255.255.0', ' shutdown', '!',
                'interface GigabitEthernet0/2', ' ip address 10.1.1.1 255.255.255.0', '!']
        self.assertEqual(self.caso({'a.txt': _ios('lab-r-1', ('show running-config', _config('lab-r-1', *shut)))}, 'RT-02'),
                         ([], {'lab-r-1': 'evaluated'}))
        encendida = [x for x in shut if x != ' shutdown']
        self.assertEqual(len(self.caso({'a.txt': _ios('lab-r-1', ('show running-config', _config('lab-r-1', *encendida)))}, 'RT-02')[0]), 1)
        nx = ['lab-nx-1# show version', 'Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(8)',
              '  Device name: lab-nx-1',
              'lab-nx-1# show interface', 'mgmt0 is up', 'admin state is up,', '  Internet Address is 10.1.1.1/24',
              'Vlan99 is up, line protocol is up, autostate enabled', '  Internet Address is 10.1.1.2/24', 'lab-nx-1# ']
        self.assertEqual(self.caso({'a.txt': nx}, 'RT-02'), ([], {'lab-nx-1': 'evaluated'}))
        xe = ['lab-xe-1#show version', 'Cisco IOS XE Software, Version 16.12.05b', 'lab-xe-1 uptime is 30 weeks, 2 days',
              'lab-xe-1#show interfaces', 'GigabitEthernet0/0 is up, line protocol is up ', '  Internet address is 10.1.1.1/24',
              'Vlan20 is up, line protocol is up ', '  Internet address is 10.1.1.2/24', 'lab-xe-1#']
        self.assertEqual(self.caso({'a.txt': xe}, 'RT-02'), ([], {'lab-xe-1': SIN_VRF + 'GigabitEthernet0/0'}))

    def test_rt01(self):
        def conf(*cuerpo):
            return ('show running-config', _config('lab-r-1', *cuerpo))
        vecinos = ['Protocol  Address          Age (min)  Hardware Addr   Type   Interface',
                   'Internet  10.40.1.1               4   0011.2233.4401  ARPA   Vlan40']
        tabla = ('show ip route', _tabla('C        10.40.1.0/24 is directly connected, Vlan40',
                                         'S        10.50.0.0/16 [1/0] via 10.40.1.9'))
        pedir = {'lab-r-1': 'evaluated'}
        self.assertEqual(self.caso({'a.txt': _ios('lab-r-1', tabla, ('show ip arp', vecinos))}, 'RT-01'), (['10.40.1.9'], pedir))
        otra = conf('interface Vlan40', ' ip address 10.41.1.254 255.255.255.0', ' ip address 10.40.1.254 255.255.255.0 secondary', '!',
                    'ip route 10.50.0.0 255.255.0.0 10.40.1.9')
        self.assertEqual(self.caso({'a.txt': _ios('lab-r-1', otra, ('show ip arp', vecinos))}, 'RT-01'), (['10.40.1.9'], pedir))
        vrf = conf('vrf definition PLANT', ' address-family ipv4', '!', 'interface Vlan40', ' vrf forwarding PLANT',
                   ' ip address 10.40.1.254 255.255.255.0', '!', 'ip route vrf PLANT 10.50.0.0 255.255.0.0 10.40.1.9')
        self.assertEqual(self.caso({'a.txt': _ios('lab-r-1', vrf, ('show ip arp', vecinos))}, 'RT-01'),
                         ([], {'lab-r-1': '1 static route not evaluated: no ARP table for VRF PLANT'}))
        for linea in ('Vlan40 10.40.1.9', '10.40.1.9 global'):   # la ruta de PLANT sale por la global
            fuga = conf('vrf definition PLANT', ' address-family ipv4', '!', 'interface Vlan40', ' ip address 10.40.1.254 255.255.255.0',
                        '!', 'ip route vrf PLANT 10.50.0.0 255.255.0.0 ' + linea)
            self.assertEqual(self.caso({'a.txt': _ios('lab-r-1', fuga, ('show ip arp', vecinos))}, 'RT-01'), (['10.40.1.9'], pedir), linea)
        serial = conf('interface Serial0/0/0', ' ip address 10.40.1.254 255.255.255.0', '!', 'ip route 10.50.0.0 255.255.0.0 10.40.1.9')
        self.assertEqual(self.caso({'a.txt': _ios('lab-r-1', serial, ('show ip arp', vecinos))}, 'RT-01'), ([], pedir))

    def test_l201(self):
        conf = ('show running-config', _config('lab-sw-1', 'interface GigabitEthernet1/0/2', ' switchport access vlan 30',
                                               ' switchport mode access', '!'))
        def vlans(*filas):
            return ['', 'VLAN Name                             Status    Ports',
                    '---- -------------------------------- --------- ' + '-' * 31] + \
                ['%-4d DATOS                            active    Gi1/0/1' % v for v in filas]
        self.assertEqual(self.caso({'a.txt': _ios('lab-sw-1', conf, ('show vlan id 20', vlans(20)))}, 'L2-01'),
                         ([], {'lab-sw-1': PARTE + 'show vlan id 20 lists only the VLANs that were asked for'}))
        rechazado = ('show vlan brief', ["                 ^", "% Invalid input detected at '^' marker.", ''])
        self.assertEqual(self.caso({'a.txt': _ios('lab-sw-1', conf, rechazado, ('show vlan id 20', vlans(20)))}, 'L2-01')[0], [])
        for otras in ([('show vlan brief', vlans(20))], [('show vlan id 20', vlans(20)), ('show vlan', vlans(1, 20))]):
            self.assertEqual(self.caso({'a.txt': _ios('lab-sw-1', conf, *otras)}, 'L2-01'),
                             (['GigabitEthernet1/0/2'], {'lab-sw-1': 'evaluated'}))

    def test_rt03(self):
        def borde(host, vlan, red, salto):
            cuerpo = ['interface Vlan%d' % vlan, ' ip address %s.77 255.255.255.0' % red, '!']
            return _ios(host, ('show running-config', _config(host, *cuerpo)),
                        ('show ip route', _tabla('C        %s.0/24 is directly connected, Vlan%d' % (red, vlan),
                                                 'S        10.200.0.0/16 [1/0] via %s' % salto)))
        nucleo = _ios('lab-nuc-1', ('show running-config', _config(
            'lab-nuc-1', 'interface Vlan40', ' ip address 10.40.1.2 255.255.255.0', '!', 'interface Vlan55',
            ' ip address 10.55.5.2 255.255.255.0', '!', 'interface Vlan200', ' ip address 10.200.0.1 255.255.0.0', '!')),
            ('show ip route', _tabla('C        10.40.1.0/24 is directly connected, Vlan40',
                                     'C        10.55.5.0/24 is directly connected, Vlan55',
                                     'C        10.200.0.0/16 is directly connected, Vlan200')),
            ('show standby brief', ['Interface   Grp  Pri P State   Active          Standby         Virtual IP',
                                    'Vl40        4    110 P Active  local           10.40.1.3       10.40.1.1',
                                    'Vl55        5    110 P Active  local           10.55.5.3       10.55.5.1']))
        zonas = ['*,Vlan40,IT', '*,Vlan55,OT']
        uno, dos = borde('lab-it-1', 40, '10.40.1', '10.40.1.1'), borde('lab-ot-1', 55, '10.55.5', '10.55.5.1')
        self.assertEqual(self.caso({'a.txt': uno, 'b.txt': dos, 'c.txt': nucleo}, 'RT-03', zonas),
                         ([], dict((d, 'evaluated') for d in ('lab-it-1', 'lab-ot-1', 'lab-nuc-1'))))
        self.assertEqual(self.caso({'a.txt': uno, 'b.txt': dos}, 'RT-03', zonas),
                         ([RED, RED], {'lab-it-1': 'evaluated', 'lab-ot-1': 'evaluated'}))
        self.assertEqual(self.caso({'a.txt': uno, 'b.txt': dos, 'c.txt': _asa()}, 'RT-03', zonas[:1]),
                         ([], {'lab-it-1': 'evaluated', 'lab-ot-1': '1 route through an interface with no domain: Vlan55',
                               'lab-fw-80': 'no routes captured'}))


if __name__ == '__main__':
    unittest.main()
