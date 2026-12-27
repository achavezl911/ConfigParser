# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (rc4), correcciones de la revisión a ciegas: un túnel con IKE arriba y sin SA de IPsec (R11-2), FW-12 en un ASA
transparente o con IPv6 (R07-1), el título de SEC-01 (R11-3) y los grupos de un ASA pedidos por secciones (R07-5, R07-8). Solo
muestras sintéticas."""

import sys

from tests.netcap import test_c07
from tests.netcap.test_c06 import VERSION as EDGE
from tests.netcap.test_c07 import CAB, ISA, LOCAL, MAPA, PARES, SI, _Corrida, _St06, asa, caido, entrada, isa, parte, solo_ike, vivo
from tests.netcap.test_v150 import N, ios

PAR = PARES[0]
SESION = ['Crypto session current status', '', 'Interface: GigabitEthernet0/0', 'Session status: %s', 'Peer: %s port 500 ' % PAR,
          '  IKEv1 SA: local %s/500 remote %s/500 Active ' % (LOCAL, PAR), '        Active SAs: 0, origin: crypto map']


class TestIkeSinIpsecEnIos(_St06):
    CFG = MAPA + entrada(10, 'set peer ' + PAR)
    IKE = ('show crypto isakmp sa', ISA + [isa(PAR, LOCAL), ''])

    def test_agregar_una_captura_no_borra_el_hallazgo(self):
        for otra in (('show crypto ipsec sa', CAB + caido(PAR)), ('show crypto ipsec sa', CAB + vivo(PARES[1])),
                     ('show crypto ipsec sa | no-more', CAB + vivo(PARES[1])),
                     ('show crypto session', [x.replace('%s', 'UP-IDLE') for x in SESION]),
                     ('show crypto session', [x.replace('%s', 'DOWN') for x in SESION])):
            for salidas in ((otra,), (otra, self.IKE), (self.IKE, otra)):
                self.assertEqual(self.st06(self.CFG, *salidas), ([PAR], SI), [c for c, _l in salidas])
        self.assertIn('with IKE up but no IPsec SA', self.hallazgos(self.run_, self.did, 'ST-06')[0]['description'])

    def test_sano(self):
        for otra in (('show crypto ipsec sa', CAB + vivo(PAR)), ('show crypto session', [x.replace('%s', 'UP-ACTIVE') for x in SESION])):
            for salidas in ((otra,), (otra, self.IKE), (self.IKE, otra)):
                self.assertEqual(self.st06(self.CFG, *salidas), ([], SI))

    def test_si_no_se_puede_saber_se_dice(self):
        """Solo IKE, o una salida de IPsec que habla de otro par: ni caído ni evaluado."""
        self.assertEqual(self.st06(self.CFG, self.IKE), ([], solo_ike(1)))
        self.assertEqual(self.st06(self.CFG, self.IKE, ('show crypto ipsec sa peer ' + PARES[1], CAB + vivo(PARES[1]))), ([], solo_ike(1)))
        caidos, cob = self.st06(self.CFG, self.IKE, ('show crypto ipsec sa', CAB + vivo(PARES[1]) + [' --More-- ']))
        self.assertEqual((caidos, cob[0]), ([], 'no'))
        dos = ISA + [isa(PAR, LOCAL, 'MM_NO_STATE'), isa(PAR, LOCAL), '']   # un intento viejo junto a la SA de IKE buena
        self.assertEqual(self.st06(self.CFG, ('show crypto isakmp sa', dos)), ([], solo_ike(1)))

    def test_respaldo(self):
        """Con IKE arriba en un par de la entrada no se da por caído al otro; si se prueba que no hay SA, salen los dos."""
        conf = MAPA + entrada(10, 'set peer %s default' % PAR, 'set peer ' + PARES[1])
        self.assertEqual(self.st06(conf, self.IKE), ([], solo_ike(1)))
        dos = ('show crypto isakmp sa', ISA + [isa(PAR, LOCAL), isa(PARES[1], LOCAL), ''])
        self.assertEqual(self.st06(conf, dos), ([], solo_ike(2)))
        self.assertEqual(self.st06(conf, self.IKE, ('show crypto ipsec sa', CAB + caido(PAR))), ([PAR, PARES[1]], SI))


class TestIkeSinIpsecEnAsa(test_c07.TestAsa):
    IKE = ('show crypto ikev1 sa', [x.replace('%s', 'MM_ACTIVE') for x in test_c07.TestAsa.LARGA])
    test_modo_agresivo = test_isakmp_trae_las_dos_versiones = None   # las de la clase de la que hereda

    def test_todas(self):
        nada = ('show crypto ipsec sa', ['', 'There are no ipsec sas'])
        idle = ('show crypto ikev2 sa', [x.replace('UP-ACTIVE', 'UP-IDLE').replace('CHILD count:1', 'CHILD count:0') for x in self.DOS[2:]])
        l2l = ['', 'Session Type: LAN-to-LAN', '', 'Connection   : ' + self.PAR, 'Index        : 7                      IP Addr      : ' + self.PAR,
               'Protocol     : %s', 'Duration     : 1h:02m:03s']
        sesion = [('show vpn-sessiondb l2l', [x.replace('%s', p) for x in l2l]) for p in ('IKEv1', 'IKEv1 IPsec')]
        for i, (salidas, espera) in enumerate((
                ((nada,), ([self.PAR], SI)), ((nada, self.IKE), ([self.PAR], SI)), ((self.IKE, nada), ([self.PAR], SI)),
                ((self.IKE,), ([], solo_ike(1))), ((idle,), ([self.PAR], SI)), ((sesion[0],), ([self.PAR], SI)),
                ((sesion[1],), ([], SI)), ((sesion[1], self.IKE), ([], SI)),
                ((self.IKE, ('show crypto ipsec sa', ['interface: EXT'] + asa(self.PAR))), ([], SI)),
                ((('show crypto ikev2 sa', self.DOS[2:]),), ([], SI)))):
            self.assertEqual(self.corre('t%d' % i, [self.V1], *salidas), espera, (i, [c for c, _l in salidas]))

    def test_con_ike_arriba_no_es_huerfano(self):
        """ST-08: el tunnel-group de un mapa dinámico, sin 'set peer', sigue en uso."""
        cap = ['fw1# show version'] + self.VERSION + ['fw1# show running-config', ': Saved', 'ASA Version 9.14(3)18', 'hostname fw1',
                                                      'tunnel-group %s type ipsec-l2l' % self.PAR, ': end']
        for i, (salida, n) in enumerate(((self.IKE[1], 0), (['There are no IKEv1 SAs'], 1))):
            run = self.corrida({'f.txt': cap + ['fw1# show crypto isakmp sa'] + salida + ['fw1# ']}, 'h%d' % i)
            self.assertEqual(len(self.hallazgos(run, 'fw1', 'ST-08')), n)


class TestIkeSinIpsecEnStrongswan(_Corrida):
    P = '203.0.113.9'
    IKE = ['  local  \'198.51.100.2\' @ 198.51.100.2[500]', '  remote \'%s\' @ %s[500]' % (P, P), '  established 1234s ago, rekeying in 22000s']

    @staticmethod
    def hija(red):
        return ['  hija: #31, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128', '    in  c1a2b3c4,    1200 bytes,    12 packets',
                '    local  10.20.0.0/16', '    remote ' + red]

    def test_pfsense(self):
        p = '[2.7.2-RELEASE][admin@pf1.lab]/root: '
        conns = ['con1: IKEv2, no reauthentication, rekeying every 25920s', '  local:  198.51.100.2', '  remote: ' + self.P]
        for i, (hijas, cob) in enumerate((([], parte('1 peer with IKE up and no IPsec SA seen')), (self.hija('10.21.0.0/16'), SI))):
            run = self.corrida({'p.txt': [p + 'swanctl --list-conns'] + conns + [p + 'swanctl --list-sas'] +
                                ['con1: #4, ESTABLISHED, IKEv2, 0f1e2d3c4b5a6978_i* 8796a5b4c3d2e1f0_r'] + self.IKE + hijas + [p]}, 'p%d' % i)
            did = run.tables['devices'][0]['device_id']
            self.assertEqual((self.hallazgos(run, did, 'ST-06'), self.cobertura(run, did, 'ST-06')), ([], cob))

    def edge(self, sub, sa, *mas, redes=('10.21.0.0/16', '10.23.0.0/16')):
        p = 'ubnt@er1:~$ '
        base = 'set vpn ipsec site-to-site peer %s ' % self.P
        conf = ['set interfaces ethernet eth0 address 198.51.100.2/24', 'set system host-name er1', base + 'local-address 198.51.100.2',
                base + 'tunnel 1 local prefix 10.20.0.0/16', base + 'tunnel 1 remote prefix ' + redes[0],
                base + 'tunnel 2 local prefix 10.22.0.0/16', base + 'tunnel 2 remote prefix ' + redes[1]] + [base + x for x in mas]
        run = self.corrida({'e.txt': [p + 'show version'] + EDGE + [p + 'show configuration commands'] + conf + [p + 'show vpn ipsec sa'] +
                            sa + [p]}, sub)
        did = run.tables['devices'][0]['device_id']
        return [f['description'] for f in self.hallazgos(run, did, 'ST-06')], self.cobertura(run, did, 'ST-06')

    def test_edgeos_2(self):
        cab = ['peer-%s-tunnel-1: #12, ESTABLISHED, IKEv1, 184447c009b51ae7:b22d0a7a7ef0fa4c' % self.P] + self.IKE
        una, dos = self.hija('10.21.0.0/16'), self.hija('10.23.0.0/16')
        self.assertEqual(self.edge('a', cab), ([], parte('1 peer with IKE up and no IPsec SA seen')))
        self.assertEqual(self.edge('b', cab + una), ([], parte('1 configured tunnel with no IPsec SA seen, on a peer that is up')))
        self.assertEqual(self.edge('c', cab + una + dos), ([], SI))
        self.assertEqual(self.edge('d', cab + una, 'tunnel 2 disable'), ([], SI))

        # la configuración puede traer la dirección de un equipo de la red, y la SA, la red
        self.assertEqual(self.edge('e', cab + una + dos, redes=('10.21.0.1/16', '10.23.4.5/16')), ([], SI))

    def test_edgeos_1(self):
        def tabla(*estados):
            return ['Peer ID / IP                            Local ID / IP', '------------                            -------------',
                    self.P + '                             198.51.100.2', '',
                    '    Tunnel  State  Bytes Out/In   Encrypt  Hash    NAT-T  A-Time  L-Time  Proto',
                    '    ------  -----  -------------  -------  ----    -----  ------  ------  -----'] + \
                ['    %d       %s   n/a            n/a      n/a     no     0       3600    all' % x for x in estados] + ['']
        uno = 'IPsec peer %s with tunnel %%s down in the captured output; another tunnel of the same peer is up.' % self.P
        self.assertEqual(self.edge('a', tabla((1, 'up'), (2, 'down'))), ([uno % 2], SI))
        self.assertEqual(self.edge('b', tabla((1, 'down'), (2, 'up'))), ([uno % 1], SI))
        self.assertEqual(self.edge('c', tabla((1, 'up'), (2, 'up'))), ([], SI))
        self.assertEqual(self.edge('d', tabla((1, 'up'), (2, 'down'), (2, 'up'))), ([], SI))   # renovando la SA
        self.assertEqual(self.edge('e', tabla((1, 'down'), (2, 'down'))),
                         (['IPsec peer %s configured with no established SA in the captured output.' % self.P], SI))


VERSION_ASA = ['Cisco Adaptive Security Appliance Software Version 9.16(4)', '', 'fw1 up 40 days 3 hours', '', 'Hardware:   ASA5516, 8192 MB RAM']


class TestFw12(_Corrida):
    """R07-1: una interfaz que pasa tráfico sin IPv4 propia también necesita su ACL."""

    def fw12(self, *lineas):
        self.n = getattr(self, 'n', 0) + 1
        run = self.corrida({'f.txt': ['fw1# show version'] + VERSION_ASA + ['fw1# show running-config', ': Saved', 'ASA Version 9.16(4)'] +
                            list(lineas) + [': end', 'fw1# ']}, 'i%d' % self.n)
        self.assertEqual(self.cobertura(run, 'fw1', 'FW-12'), SI)
        return sorted(f['object'] for f in self.hallazgos(run, 'fw1', 'FW-12'))

    @staticmethod
    def interfaz(nombre, nameif, *mas):
        return ['interface ' + nombre] + ([' nameif ' + nameif, ' security-level 50'] if nameif else []) + [' ' + x for x in mas] + ['!']

    def test_transparente(self):
        ifs = ['firewall transparent', 'hostname fw1'] + self.interfaz('GigabitEthernet1/1', 'outside', 'bridge-group 1') + \
            self.interfaz('GigabitEthernet1/2', 'inside', 'bridge-group 1') + \
            self.interfaz('GigabitEthernet1/3', 'apagada', 'bridge-group 1', 'shutdown') + self.interfaz('GigabitEthernet1/4', 'suelta', 'no ip address') + \
            self.interfaz('Management1/1', 'mgmt', 'management-only', 'ip address 10.99.0.5 255.255.255.0') + \
            self.interfaz('BVI1', '', 'ip address 10.10.0.5 255.255.255.0')
        self.assertEqual(self.fw12(*ifs), ['inside', 'outside'])
        self.assertEqual(self.fw12(*(ifs + ['access-list A extended deny ip any any', 'access-group A in interface outside'])), ['inside'])

    def test_transparente_sin_puentes(self):
        """Hasta la 8.3 no hay 'bridge-group': la dirección del equipo va fuera de las interfaces."""
        ifs = self.interfaz('GigabitEthernet0/0', 'outside') + self.interfaz('GigabitEthernet0/1', 'inside') + ['ip address 10.10.0.5 255.255.255.0']
        self.assertEqual(self.fw12('firewall transparent', 'hostname fw1', *ifs), ['inside', 'outside'])
        self.assertEqual(self.fw12('hostname fw1', *ifs), [])   # enrutado y sin dirección: no pasa tráfico

    def test_ipv6(self):
        for linea, sale in (('ipv6 address 2001:db8:1::2/64', ['outside']), ('ipv6 enable', ['outside']), ('ipv6 nd suppress-ra', []),
                            ('no ip address', [])):
            self.assertEqual(self.fw12('hostname fw1', *self.interfaz('GigabitEthernet1/1', 'outside', 'no ip address', linea)), sale, linea)

    def test_puente_en_un_equipo_enrutado(self):
        """La ACL del BVI vale para las interfaces de su puente, y no para las de otro."""
        ifs = ['hostname fw1'] + self.interfaz('GigabitEthernet1/2', 'inside_1', 'bridge-group 1') + \
            self.interfaz('GigabitEthernet1/3', 'otra', 'bridge-group 2') + self.interfaz('BVI1', 'inside', 'ip address 192.168.1.1 255.255.255.0')
        self.assertEqual(self.fw12(*ifs), ['inside', 'inside_1', 'otra'])
        self.assertEqual(self.fw12(*(ifs + ['access-list A extended deny ip any any', 'access-group A in interface inside'])), ['otra'])


class TestGruposPorSecciones(_Corrida):
    """R07-5 y R07-8: 'show running-config object-group', entero o con 'id X'."""
    RED = ['object-group network GP', ' network-object host 10.30.0.11']
    PUERTO = ['object-group service GS tcp', ' port-object eq 502']

    def grupos(self, sub, *secciones):
        cap = ['fw1# show version'] + VERSION_ASA
        for cmd, lineas in secciones + (('access-list', ['access-list OUT extended permit tcp any object-group GP object-group GS']),
                                        ('access-group', ['access-group OUT in interface outside'])):
            cap += ['fw1# show running-config ' + cmd] + lineas
        run = self.corrida({'f.txt': cap + ['fw1# ']}, sub)
        faltan = [r['command'] for r in N.missing_command_rows(run, run.devices, run.tables) if 'object-group' in r['command']]
        return sorted((o['name'], '|'.join(o['members'])) for o in run.tables['objects']), self.cobertura(run, 'fw1', 'FW-10')[1], faltan

    def test_se_leen(self):
        todos = [('GP', 'network-object host 10.30.0.11'), ('GS', 'port-object eq 502')]
        for i, secciones in enumerate(((('object-group', self.RED + self.PUERTO),),
                                       (('object-group id GP', self.RED), ('object-group id GS', self.PUERTO)),
                                       (('object-group id GS', self.PUERTO), ('object-group id GP', self.RED)))):
            objetos, cob, faltan = self.grupos('g%d' % i, *secciones)
            self.assertEqual((objetos, 'could not be resolved' in cob, faltan), (todos, False, []), i)

    def test_un_grupo_de_ios_no_es_de_un_asa(self):
        cuerpo = ['object-group network GP', ' host 10.30.0.11', ' group-object OTRO', 'object-group service GS', ' tcp eq 502']
        run = self.corrida({'r.txt': ios('lab-sw-1', 'show running-config', cuerpo)})
        self.assertTrue(self.equipo(run, 'lab-sw-1')['platform'].startswith('cisco_ios'))


class TestTituloDeSec01(_Corrida):
    def test_sirve_para_cualquier_guardado(self):
        """R11-3: el mismo hallazgo sale con una clave en claro y con un hash fuerte."""
        hashes = 'enable secret 9 $9$2MJBozw/9R3UsU$2lFhcKvpghcyw8deP25GOfyZaagyUOGBymkryvOdfo6'
        for i, linea in enumerate((hashes, 'enable password 0 Zapato77')):
            run = self.corrida({'r.txt': ios('lab-sw-1', 'show running-config', [linea])}, 't%d' % i)
            self.assertEqual(len(self.hallazgos(run, 'lab-sw-1', 'SEC-01')), 1)
        self.assertEqual(dict(sys.modules['netcap.constantes'].CHECKS)['SEC-01'][0], 'Secrets not removed from the delivered source')
