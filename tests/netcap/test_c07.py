# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-07): qué túnel está arriba. 'show crypto ipsec sa' con pares caídos (D-118), túneles sanos que salían
caídos (D-119), túneles por interfaz (D-120) y ST-05 sin la hora del equipo (D-128). Solo muestras sintéticas."""

import collections
import datetime
import itertools
import sys
import unittest
from unittest import mock

from tests.netcap.test_netcap_parser import P
from tests.netcap.test_v150 import N
from tests.netcap.test_v150 import _Corrida as _Base

AYUDAS = sys.modules['netcap.verificaciones.ayudas']
VPN = sys.modules['netcap.verificaciones.vpn']
LOCAL = '198.51.100.18'
PARES = ('203.0.113.50', '203.0.113.60', '203.0.113.70', '203.0.113.80')
SPI_IOS, SPI_ASA = '0x5A1B2C3D(1511730237)', '05BFE9AD'
IOS = ['Cisco IOS Software, ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.5(3)S5, RELEASE SOFTWARE (fc2)',
       'rtvpn uptime is 5 weeks, 2 days']


def ios(par, salida, entrada=(), ah=(), red='10.33.9.0'):
    """El párrafo de un par en IOS: `salida` es el SPI de salida; `entrada` y `ah`, los SPI de cada lista."""
    def lista(spis):
        return [x for s in spis for x in ('      spi: ' + s, '        transform: esp-256-aes esp-sha256-hmac ,',
                                          '        Status: ACTIVE(ACTIVE)')] + ['']
    return ['   protected vrf: (none)',
            '   local  ident (addr/mask/prot/port): (10.33.1.0/255.255.255.0/0/0)',
            '   remote ident (addr/mask/prot/port): (%s/255.255.255.0/0/0)' % red,
            '   current_peer %s port 500' % par,
            '     PERMIT, flags={origin_is_acl,}',
            '    #pkts encaps: 0, #pkts encrypt: 0, #pkts digest: 0',
            '    #send errors 12, #recv errors 0', '',
            '     local crypto endpt.: %s, remote crypto endpt.: %s' % (LOCAL, par),
            '     plaintext mtu 1500, path mtu 1500, ip mtu 1500, ip mtu idb GigabitEthernet0/0',
            '     current outbound spi: ' + salida,
            '     PFS (Y/N): N, DH group: none', '',
            '     inbound esp sas:'] + lista(entrada) + ['     inbound ah sas:'] + lista(ah) + \
        ['     inbound pcp sas:', '', '     outbound esp sas:'] + lista(entrada and [salida]) + \
        ['     outbound ah sas:', '', '     outbound pcp sas:', '']


CAB = ['', 'interface: GigabitEthernet0/0', '    Crypto map tag: VPNSUC, local addr ' + LOCAL, '']


def vivo(par, **kw):
    return ios(par, SPI_IOS, ('0x7C0011AA(2080379306)',), **kw)


def caido(par, **kw):
    return ios(par, '0x0(0)', **kw)


def asa(par, spi=SPI_ASA):
    return ['    Crypto map tag: OUTMAP, seq num: 20, local addr: ' + LOCAL, '',
            '      access-list VPN-B extended permit ip 10.70.4.0 255.255.255.0 10.71.0.0 255.255.0.0 ',
            '      local ident (addr/mask/prot/port): (10.70.4.0/255.255.255.0/0/0)',
            '      remote ident (addr/mask/prot/port): (10.71.0.0/255.255.0.0/0/0)',
            '      current_peer: ' + par, '',
            '      #pkts encaps: 7, #pkts encrypt: 7, #pkts digest: 7',
            '      local crypto endpt.: %s/500, remote crypto endpt.: %s/500' % (LOCAL, par),
            '      path mtu 1500, ipsec overhead 74(44), media mtu 1500',
            '      current outbound spi: ' + spi, '      current inbound spi : 7C0011AA', '',
            '    inbound esp sas:', '      spi: 0x7C0011AA (2080379306)',
            '         transform: esp-aes-256 esp-sha-256-hmac no compression ', '    outbound esp sas:',
            '      spi: 0x05BFE9AD (96463277)', '']


def estados(lineas, cmd='show crypto ipsec sa'):
    dev = P(N.parse_crypto_ipsec_sa, 'cisco', cmd, *lineas)[0]
    return [(v['peer'], v['state']) for v in dev.vpn]


class _Corrida(_Base):
    def setUp(self):
        super(_Corrida, self).setUp()
        p = mock.patch.object(sys.modules['netcap.pipeline'], 'write_outputs')   # se miran las tablas en memoria
        p.start()
        self.addCleanup(p.stop)


class TestIpsecSa(unittest.TestCase):
    """D-118: un par está arriba solo si se ve su SA."""

    def test_cada_combinacion_de_cuatro_tuneles(self):
        for arriba in itertools.product((True, False), repeat=len(PARES)):
            lineas = CAB + [x for p, a in zip(PARES, arriba) for x in (vivo if a else caido)(p)]
            self.assertEqual(estados(lineas), [(p, 'installed' if a else 'no SA') for p, a in zip(PARES, arriba)])

    def test_cortado_en_cada_letra(self):
        """Un corte nunca da por caído un par sano ni por sano uno caído: o se vio el SPI, o no se sabe."""
        for hacer, bien in ((vivo, 'installed'), (caido, 'no SA'), (asa, 'installed'),
                            (lambda p: asa(p, '00BFE9AD'), 'installed')):
            texto = '\n'.join(hacer(PARES[0]))
            visto = set()
            for i in range(texto.index('current_peer') + len('current_peer: ' + PARES[0]), len(texto) + 1):
                e = estados(texto[:i].split('\n'))
                self.assertEqual(len(e), 1, texto[:i][-40:])
                self.assertIn(e[0][1], ('', bien), texto[:i][-40:])
                visto.add(e[0][1])
            self.assertEqual(visto, {'', bien})

    def test_un_par_no_toma_el_spi_del_siguiente(self):
        """El primero no trae SPI; el siguiente, aunque sea de IPv6 y no se lea, sí."""
        corto = ios(PARES[0], '0x0(0)')[:6]
        seis = [x.replace('10.33.9.0/255.255.255.0', '2001:DB8:9::/64') for x in vivo('2001:DB8::50')]
        for otro in (vivo(PARES[1]), seis, seis[3:], CAB + vivo(PARES[1])):
            self.assertEqual(estados(corto + otro)[0], (PARES[0], ''))

    def test_filtrado(self):
        def filtra(lineas, *palabras):
            return [x for x in lineas if any(p in x for p in palabras)]
        todo = CAB + vivo(PARES[0]) + caido(PARES[1])
        self.assertEqual(estados(filtra(todo, 'current_peer', 'outbound spi'), 'show crypto ipsec sa | include peer|outbound spi'),
                         [(PARES[0], 'installed'), (PARES[1], 'no SA')])
        self.assertEqual(estados(filtra(todo, 'current_peer', '#pkts'), 'show crypto ipsec sa | include peer|pkts'),
                         [(PARES[0], ''), (PARES[1], '')])
        self.assertEqual(estados(filtra(todo, 'current_peer', 'sas:'), 'show crypto ipsec sa | include peer|sas'),
                         [(PARES[0], ''), (PARES[1], '')])

    def test_solo_de_entrada(self):
        """Vale la SA de entrada aunque el SPI de salida sea cero, también en AH; las listas de salida no la prueban."""
        self.assertEqual(estados(ios(PARES[0], '0x0(0)', ('0x7C0011AA(2080379306)',)))[0][1], 'installed')
        self.assertEqual(estados(ios(PARES[0], '0x0(0)', (), ('0x7C0011AA(2080379306)',)))[0][1], 'installed')
        self.assertEqual(estados(['current_peer ' + PARES[0], 'outbound esp sas:', 'spi: 0x7C0011AA(2080379306)'])[0][1], '')

    def test_lo_demas_de_la_fila_no_cambia(self):
        dev = P(N.parse_crypto_ipsec_sa, 'cisco', 'show crypto ipsec sa', *(CAB + vivo(PARES[0]) + caido(PARES[1],
                                                                                                          red='10.33.8.0')))[0]
        self.assertEqual([(v['local_address'], v['interface'], v['remote_networks'], v['kind']) for v in dev.vpn],
                         [(LOCAL, 'GigabitEthernet0/0', '10.33.9.0/24', 'ipsec sa'),
                          (LOCAL, 'GigabitEthernet0/0', '10.33.8.0/24', 'ipsec sa')])


MAPA = ['crypto isakmp policy 10', ' encr aes 256', '!']
ISA = ['IPv4 Crypto ISAKMP SA', 'dst             src             state          conn-id status']
IKE2 = [' IPv4 Crypto IKEv2  SA', '', 'Tunnel-id Local                 Remote                fvrf/ivrf            Status']
BREVE = ['Status: A- Active, U - Up, D - Down, I - Idle, S - Standby, N - Negotiating', '        K - No IKE', 'ivrf = (none)',
         '           Peer      I/F           Username           Group/Phase1_id  Uptime Status']
PERFIL = MAPA + ['crypto ipsec profile PERF', ' set transform-set TS', '!']
FISICA = ['interface GigabitEthernet0/0', ' ip address %s 255.255.255.248' % LOCAL, '!']
MAS = [' --More-- ']


def entrada(num, *lineas):
    return ['crypto map VPNSUC %d ipsec-isakmp' % num] + [' ' + x for x in lineas] + ['!']


def tunel(num, *lineas):
    return ['interface Tunnel%d' % num, ' ip address 172.31.%d.1 255.255.255.252' % num, ''] + [' ' + x for x in lineas] + \
        [' tunnel protection ipsec profile PERF', '!']


def isa(dst, src, estado='QM_IDLE'):
    return '%s    %s   %s           2041 ACTIVE' % (dst, src, estado)


def breve(par, estado):
    return '   %s      Gi0/0                             %s  %s     %s' % (par, par, '' if estado[0] == 'D' else '1d02h', estado)


class _St06(_Corrida):
    HOST = 'rtvpn'

    def sesion(self, conf, *salidas):
        h = self.HOST + '#'
        out = [h + 'show version'] + [x.replace('rtvpn', self.HOST) for x in IOS] + [h + 'show running-config', 'Building configuration...',
              '', 'Current configuration : 2100 bytes', '!', 'version 15.5', '!', 'hostname ' + self.HOST, '!'] + conf + ['!', 'end', '']
        for cmd, lineas in salidas:
            out += [h + cmd] + lineas
        return out + [h]

    def st06(self, conf, *salidas, **kw):
        """(pares con ST-06, cobertura) de un router con esa configuración y esas salidas."""
        self.n = getattr(self, 'n', 0) + 1
        self.run_ = self.corrida({'r.txt': kw['cap'] if 'cap' in kw else self.sesion(conf, *salidas)}, 'c%d' % self.n)
        did = self.run_.tables['devices'][0]['device_id']
        self.did = did
        return sorted(f['object'] for f in self.hallazgos(self.run_, did, 'ST-06')), self.cobertura(self.run_, did, 'ST-06')

    def st09(self):
        return [(f['object'], f['description']) for f in self.hallazgos(self.run_, self.did, 'ST-09')]


SI = ('yes', 'evaluated')


def parte(texto):
    return 'no', 'partly evaluated: ' + texto


def solo_ike(n):
    """La cobertura si de n pares solo se ve la SA de IKE, que no prueba la de IPsec (1.8.0, rc4)."""
    return parte('%d peer%s with IKE up and no IPsec SA seen: capture show crypto ipsec sa' % (n, '' if n == 1 else 's')) if n else SI


class TestSt06(_St06):
    CFG = MAPA + [x for i, p in enumerate(PARES) for x in entrada(10 * i + 10, 'set peer ' + p, 'match address VPN-%d' % i)]

    def test_un_caido_sale_y_no_lo_tapa_otra_salida(self):
        ipsec = ('show crypto ipsec sa', CAB + vivo(PARES[0]) + caido(PARES[1]) + caido(PARES[2]) + vivo(PARES[3]))
        tabla = ('show crypto isakmp sa', ISA + [isa(PARES[1], LOCAL, 'MM_NO_STATE'), isa(PARES[0], LOCAL), ''])
        for salidas in ((ipsec,), (ipsec, tabla), (tabla, ipsec)):
            self.assertEqual(self.st06(self.CFG, *salidas), ([PARES[1], PARES[2]], SI))

    def test_un_par_con_varias_redes_basta_con_una(self):
        lineas = CAB + [x for p in PARES for x in caido(p, red='10.33.7.0') + vivo(p)]
        self.assertEqual(self.st06(self.CFG, ('show crypto ipsec sa', lineas)), ([], SI))

    def test_par_sin_estado_a_la_vista(self):
        """Un corte con el prompt detrás, o un filtro, no dan por caído al par del que no se ve la SA."""
        corte = CAB + vivo(PARES[0]) + caido(PARES[1]) + vivo(PARES[2])[:6]
        self.assertEqual(self.st06(self.CFG, ('show crypto ipsec sa', corte)),
                         ([PARES[1]], parte('2 peers without the state of its SA in the output')))
        # IKE no dice nada del túnel si está la SA de IPsec y no se le ve el SPI; una sesión caída, sí
        conf = MAPA + entrada(10, 'set peer ' + PARES[0])
        uno = ('show crypto ipsec sa', CAB + vivo(PARES[0])[:6])
        self.assertEqual(self.st06(conf, uno, ('show crypto isakmp sa', ISA + [isa(PARES[0], LOCAL, 'MM_NO_STATE'), ''])),
                         ([], parte('1 peer without the state of its SA in the output')))
        self.assertEqual(self.st06(conf, uno, ('show crypto session brief', BREVE + [breve(PARES[0], 'DN')])), ([PARES[0]], SI))

    def test_caido_en_una_salida_cortada(self):
        """Otra SA del mismo par puede estar en lo que falta: ni en IKE ni en IPsec se da por caído."""
        conf = MAPA + entrada(10, 'set peer ' + PARES[0])
        for cmd, lineas in (('show crypto isakmp sa', ISA + [isa(PARES[0], LOCAL, 'MM_NO_STATE')]),
                            ('show crypto ipsec sa', CAB + caido(PARES[0]))):
            self.assertEqual(self.st06(conf, (cmd, lineas + MAS)), ([], parte(cmd + ': cut')))
            self.assertEqual(self.st06(conf, (cmd, lineas + [''])), ([PARES[0]], SI))

    def test_lo_que_falta_en_una_salida_no_se_calla(self):
        """El motivo propio va junto al de la salida cortada, no en su lugar."""
        cob = self.st06(self.CFG + tunel(1, 'tunnel mode gre multipoint'), ('show crypto isakmp sa', ISA + [isa(PARES[0], LOCAL)] + MAS))[1]
        self.assertEqual(cob, parte('show crypto isakmp sa: cut; 1 tunnel without a fixed peer; ' + solo_ike(1)[1][18:]))


class TestQuienEsElPar(_St06):
    """D-119: 'show crypto isakmp sa' de IOS da destino y origen."""
    CFG = MAPA + entrada(10, 'set peer ' + PARES[0]) + entrada(20, 'set peer ' + PARES[1])

    def filas(self):
        return [(r['peer'], r['local_address']) for r in self.run_.tables['vpn_peers']]

    def test_segun_quien_lo_inicio(self):
        dos = ISA + [isa(LOCAL, PARES[0]), isa(PARES[1], LOCAL), '']
        for conf in (self.CFG + FISICA, FISICA + self.CFG):
            self.assertEqual(self.st06(conf, ('show crypto isakmp sa', dos)), ([], solo_ike(2)))
            self.assertEqual(self.filas(), [(PARES[0], LOCAL), (PARES[1], LOCAL)])
        una = ISA + [isa(LOCAL, PARES[0], 'MM_NO_STATE'), isa(PARES[1], LOCAL), '']
        self.assertEqual(self.st06(self.CFG + FISICA, ('show crypto isakmp sa', una)), ([PARES[0]], solo_ike(1)))

    def test_sin_conocer_las_interfaces_valen_las_dos(self):
        for conf in (self.CFG, self.CFG + ['interface GigabitEthernet0/0', ' ip address dhcp', '!']):
            self.assertEqual(self.st06(conf, ('show crypto isakmp sa', ISA + [isa(LOCAL, PARES[0]), isa(PARES[1], LOCAL), ''])),
                             ([], solo_ike(2)))
            self.assertEqual(self.st06(conf, ('show crypto isakmp sa', ISA + [isa(LOCAL, PARES[0], 'MM_NO_STATE'), isa(PARES[1], LOCAL), ''])),
                             ([PARES[0]], solo_ike(1)))

    def test_direccion_secundaria_o_de_otra_salida(self):
        sec = ['interface GigabitEthernet0/0', ' ip address 10.33.1.1 255.255.255.0', ' ip address %s 255.255.255.248 secondary' % LOCAL, '!']
        tabla = ('show crypto isakmp sa', ISA + [isa(LOCAL, PARES[0]), ''])
        self.st06(self.CFG + sec, tabla)
        self.assertEqual(self.filas(), [(PARES[0], LOCAL)])
        self.st06(self.CFG, tabla, ('show crypto ipsec sa', CAB + vivo(PARES[1])))
        self.assertEqual(self.filas(), [(PARES[0], LOCAL), (PARES[1], LOCAL)])


class TestRespaldo(_St06):
    """D-119: el par de respaldo de una entrada de crypto map de IOS."""

    def test_basta_uno_de_la_entrada(self):
        conf = MAPA + entrada(10, 'set peer %s default' % PARES[0], 'set peer ' + PARES[1]) + entrada(20, 'set peer ' + PARES[2])
        for arriba, caidos in (((0, 2), []), ((1, 2), []), ((2,), [0, 1]), ((0,), [2]), ((), [0, 1, 2])):
            tabla = ISA + [isa(PARES[i], LOCAL) for i in arriba] + ['']
            self.assertEqual(self.st06(conf, ('show crypto isakmp sa', tabla)), ([PARES[i] for i in caidos], solo_ike(len(arriba))))

    def test_sin_ver_al_respaldo(self):
        """El primario caído no dice que lo esté la entrada: el respaldo puede estar arriba en lo que falta."""
        conf = MAPA + entrada(10, 'set peer %s default' % PARES[0], 'set peer ' + PARES[1])
        falta = '1 peer with no SA whose backup peer was not seen'
        a, b = breve(PARES[0], 'DN'), breve(PARES[1], 'DN')
        tabla = ISA + [isa(PARES[0], LOCAL, 'MM_NO_STATE')]
        self.assertEqual(self.st06(conf, ('show crypto ipsec sa', CAB + caido(PARES[0]) + vivo(PARES[1])[:6])),
                         ([], parte('1 peer without the state of its SA in the output; ' + falta)))
        for cmd, lineas, por in (('show crypto session brief', BREVE + [a] + MAS, 'cut'),
                                 ('show crypto session brief | include DN', [a], 'captured with a filter'),
                                 ('show crypto isakmp sa | include NO_STATE', tabla[2:], 'captured with a filter')):
            self.assertEqual(self.st06(conf, (cmd, lineas)), ([], parte('%s: %s; %s' % (cmd.split(' |')[0], por, falta))))
        self.assertEqual(self.st06(conf, ('show crypto session brief', BREVE + [b] + MAS)),   # al revés: falta ver al primario
                         ([], parte('show crypto session brief: cut; ' + falta)))
        for cmd, lineas in (('show crypto session brief', BREVE + [a, b]), ('show crypto session brief', BREVE + [a, b] + MAS),
                            ('show crypto isakmp sa', tabla + [''])):   # visto caído, o en una salida entera que no lo trae
            self.assertEqual(self.st06(conf, (cmd, lineas))[0], [PARES[0], PARES[1]])
        solo = conf + entrada(20, 'set peer ' + PARES[0])   # en la otra entrada no tiene respaldo
        self.assertEqual(self.st06(solo, ('show crypto session brief', BREVE + [a] + MAS))[0], [PARES[0]])

    def test_el_mismo_par_en_otra_entrada_se_mira_aparte(self):
        conf = MAPA + entrada(10, 'set peer %s default' % PARES[0], 'set peer ' + PARES[1]) + entrada(20, 'set peer ' + PARES[1])
        self.assertEqual(self.st06(conf, ('show crypto isakmp sa', ISA + [isa(PARES[0], LOCAL), ''])), ([PARES[1]], solo_ike(1)))

    def test_configuracion_filtrada_o_sin_sangria(self):
        conf = MAPA + entrada(10, 'set peer %s default' % PARES[0], 'description SUCURSAL', 'set peer ' + PARES[1])
        tabla = ('show crypto isakmp sa', ISA + [isa(PARES[0], LOCAL), ''])
        self.assertEqual(self.st06([x.strip() for x in conf], tabla), ([], solo_ike(1)))
        h = 'rtvpn#'
        cap = [h + 'show version'] + IOS + [h + 'show running-config | include set peer', ' set peer ' + PARES[0], ' set peer ' + PARES[1],
                                           h + tabla[0]] + tabla[1] + [h]
        self.assertEqual(self.st06(None, cap=cap)[0], [PARES[1]])   # sin el encabezado no se sabe que es de respaldo


class TestEstados(_St06):
    def test_session_brief(self):
        conf = MAPA + entrada(10, 'set peer ' + PARES[0])
        for estado, arriba in (('U', 1), ('UA', 1), ('UI', 0), ('UK', 1), ('D', 0), ('DN', 0), ('DI', 0)):
            caidos, cob = self.st06(conf, ('show crypto session brief', BREVE + [breve(PARES[0], estado)]))
            self.assertEqual((caidos, cob), ([] if arriba else [PARES[0]], SI), estado)
            self.assertEqual([r['state'] for r in self.run_.tables['vpn_peers']], [estado])

    def test_version_de_ike(self):
        """En IOS, la tabla de una versión de IKE no dice nada de los túneles de la otra."""
        v1 = entrada(10, 'set peer ' + PARES[0], 'set transform-set TS')
        v2 = entrada(20, 'set peer ' + PARES[1], 'set transform-set TS', 'set ikev2-profile P2')
        t1, t2 = ('show crypto isakmp sa', ISA + ['']), ('show crypto ikev2 sa', IKE2 + [''])
        pide1, pide2 = ('1 IKEv%d peer: capture show crypto %s sa' % x for x in ((1, 'isakmp'), (2, 'ikev2')))
        self.assertEqual(self.st06(MAPA + v1 + v2, t1), ([PARES[0]], parte(pide2)))
        self.assertEqual(self.st06(MAPA + v1 + v2, t2), ([PARES[1]], parte(pide1)))
        self.assertEqual(self.st06(MAPA + v1 + v2, t1, t2), ([PARES[0], PARES[1]], SI))
        self.assertEqual(self.st06(v1, t2), ([PARES[0]], SI))   # nada dice qué versión usa
        self.assertEqual(self.st06(entrada(10, 'set peer ' + PARES[0], 'set isakmp-profile P1'), t2), ([], parte(pide1)))
        self.assertEqual(self.st06(MAPA + v2, ('show crypto isakmp sa', ISA + [isa(PARES[0], LOCAL), ''])), ([], parte(pide2)))
        perfil = ['crypto ipsec profile PERF', ' set transform-set TS', ' set ikev2-profile P2', '!']
        self.assertEqual(self.st06(MAPA + perfil + tunel(1, 'tunnel destination ' + PARES[2]), t1), ([], parte(pide2)))


    def test_tunel_sin_su_perfil_a_la_vista(self):
        """Si no se sabe la versión de IKE, una sola de las dos tablas no lo da por caído."""
        t1, t2 = ('show crypto isakmp sa', ISA + ['']), ('show crypto ikev2 sa', IKE2 + [''])
        tun = tunel(1, 'tunnel destination ' + PARES[2])
        de_fabrica = [x.replace('PERF', 'default') for x in tun]
        flex = ['crypto ikev2 profile default', ' match identity remote any', '!']
        quiza = ['1 peer that may use IKEv%d: capture show crypto %s sa' % x for x in ((1, 'isakmp'), (2, 'ikev2'))]
        pide = ['1 IKEv%d peer: capture show crypto %s sa' % x for x in ((1, 'isakmp'), (2, 'ikev2'))]
        uno = ['crypto ipsec profile PERF', ' set transform-set TS', '!']
        for conf, con1, con2 in ((MAPA + tun, quiza[1], quiza[0]), (MAPA + de_fabrica, quiza[1], quiza[0]),
                                 (MAPA + flex + de_fabrica, pide[1], ''), (MAPA + uno + tun, '', pide[0]), (uno + tun, '', pide[0])):
            for salida, falta in ((t1, con1), (t2, con2)):
                self.assertEqual(self.st06(conf, salida), ([], parte(falta)) if falta else ([PARES[2]], SI), (conf, salida[0]))
            self.assertEqual(self.st06(conf, t1, t2), ([PARES[2]], SI))
            self.assertEqual(self.st06(conf, ('show crypto ipsec sa', CAB + caido(PARES[2]))), ([PARES[2]], SI))

    def test_perfil_con_filtro(self):
        """'| section' trae el perfil entero; '| include' puede quitarle la línea de IKEv2."""
        h = 'rtvpn#'
        conf = ['crypto ipsec profile PERF', ' set transform-set TS'] + tunel(1, 'tunnel destination ' + PARES[2])
        for filtro, caidos in (('section crypto|interface', [PARES[2]]), ('include crypto|set trans|tunnel|interface', [])):
            cap = [h + 'show version'] + IOS + [h + 'show running-config | ' + filtro] + conf + [h + 'show crypto isakmp sa'] + ISA + ['', h]
            salen, cob = self.st06(None, cap=cap)
            self.assertEqual((salen, 'may use IKEv2' in cob[1]), (caidos, not caidos), (filtro, cob))


class TestTuneles(_St06):
    """D-120: 'tunnel protection ipsec' con 'tunnel destination' es un par configurado."""
    VACIA = ('show crypto isakmp sa', ISA + [''])

    def test_caido_y_arriba(self):
        conf = PERFIL + tunel(1, 'tunnel destination ' + PARES[0]) + tunel(2, 'tunnel destination ' + PARES[1])
        self.assertEqual(self.st06(conf, ('show crypto isakmp sa', ISA + [isa(PARES[0], LOCAL), ''])), ([PARES[1]], solo_ike(1)))
        sin = [x for x in conf if 'protection' not in x]
        self.assertEqual(self.st06(sin, self.VACIA), ([], ('no', 'no configured IPsec peers')))
        self.assertTrue(self.st06(conf)[1][1].startswith('no SA output'))

    def test_apagado(self):
        for otro in ([], tunel(2, 'tunnel destination ' + PARES[1])):
            caidos, cob = self.st06(PERFIL + tunel(1, 'shutdown', 'tunnel destination ' + PARES[0]) + otro, self.VACIA)
            self.assertEqual((caidos, cob), ([PARES[1]], SI) if otro else
                             ([], ('no', 'no IPsec peer to evaluate: administratively disabled (ST-09)')))
            self.assertEqual(self.st09(), [(PARES[0], 'IPsec tunnel Tunnel1 to peer %s administratively disabled (shutdown): not '
                                            'evaluated as "no SA".' % PARES[0])])
        self.st06(PERFIL + tunel(1, 'shutdown', 'tunnel mode gre multipoint'), self.VACIA)
        self.assertEqual([x[0] for x in self.st09()], ['Tunnel1'])

    def test_sin_par_fijo(self):
        casos = (['tunnel destination dynamic'], ['tunnel mode gre multipoint'], [], ['tunnel mode gre multipoint', 'tunnel destination ' + PARES[0]])
        for lineas in casos:
            self.assertEqual(self.st06(PERFIL + tunel(1, *lineas), self.VACIA), ([], parte('1 tunnel without a fixed peer')), lineas)
            self.assertEqual(self.cobertura(self.run_, self.did, 'ST-09'), SI)
        dos = tunel(1, *casos[0]) + tunel(2, *casos[1]) + tunel(3, 'tunnel destination ' + PARES[0])
        self.assertEqual(self.st06(PERFIL + dos, self.VACIA), ([PARES[0]], parte('2 tunnels without a fixed peer')))
        self.assertEqual(self.st06(PERFIL + tunel(1, 'tunnel destination 2001:DB8::50'), self.VACIA),
                         ([], parte('1 tunnel with an IPv6 peer, not read')))


    def test_dos_copias_de_la_configuracion(self):
        """Apagado en una y encendido en la otra: se mira."""
        dev = N.DeviceData()
        for i, mas in enumerate((['shutdown'], [])):
            for orden in (1, -1):
                dev.config_blocks = [{'file': 'a%d' % j, 'lines': list(enumerate(tunel(1, *(m + ['tunnel destination ' + PARES[0]])), 1))}
                                     for j, m in enumerate((mas, []))][::orden]
                t = VPN._config_ipsec(dev)[1]['Tunnel1']
                self.assertEqual((t['shut'], list(t['dst'])), (False, [PARES[0]]))


class TestCombinaciones(_St06):
    """Cada combinación de una, dos o tres salidas de SA, enteras o cortadas, sobre los mismos cuatro túneles; el segundo tiene
    un par de respaldo."""
    PARES = PARES + ('203.0.113.90',)
    CFG = MAPA + ['crypto ipsec profile PERF', ' set transform-set TS', ' set ikev2-profile P2', '!'] + \
        entrada(10, 'set peer ' + PARES[0]) + entrada(20, 'set peer %s default' % PARES[1], 'set peer 203.0.113.90') + \
        entrada(30, 'set peer ' + PARES[2], 'set ikev2-profile P2') + tunel(4, 'tunnel destination ' + PARES[3]) + FISICA

    @classmethod
    def salidas(cls, arriba):
        """{comando: (encabezado, [las líneas de cada par])}; el primer túnel y el tercero los inició el otro extremo."""
        PARES = cls.PARES
        v1 = [[isa(*((LOCAL, PARES[i]) if i == 0 else (PARES[i], LOCAL)))] if arriba[i] else [isa(PARES[i], LOCAL, 'MM_NO_STATE')] if i else []
              for i in (0, 1, 4)]
        v2 = [['%d         %s/500      %s/500     none/none            READY' % (i, LOCAL, PARES[i])] if arriba[i] else [] for i in (2, 3)]
        return collections.OrderedDict([
            ('show crypto isakmp sa', (ISA, v1)), ('show crypto ikev2 sa', (IKE2, v2)),
            ('show crypto session brief', (BREVE, [[breve(p, 'UA' if a else 'DN')] for p, a in zip(PARES, arriba)])),
            ('show crypto ipsec sa', (CAB, [(vivo if a else caido)(p) for p, a in zip(PARES, arriba)]))])

    def test_todas(self):
        archivos, casos = {}, {}
        cuenta = itertools.count()
        for k in (1, 2, 3):
            for cmds in itertools.combinations(self.salidas((1,) * 5), k):
                for cortes in itertools.product(('', 'entre', 'dentro', 'prompt'), repeat=k):
                    i = next(cuenta)
                    arriba = [(i >> b ^ i >> 5 + b) & 1 for b in range(5)]
                    tomas = []
                    for j, (cmd, corte) in enumerate(zip(cmds, cortes)):
                        cab, pares = self.salidas(arriba)[cmd]
                        n = (i + j) % len(pares)   # el par en el que se corta
                        lineas = cab + [x for p in (pares[:n] if corte else pares) for x in p]
                        if corte == 'dentro' or corte == 'prompt' and 'ipsec' in cmd:
                            lineas += pares[n][:4 + (i + j) % 7]   # antes del SPI
                        elif corte == 'prompt':
                            lineas = cab + [x for p in pares for x in p]   # sin marca no se distingue de una entera
                        tomas.append((cmd, lineas + ([''] if corte in ('', 'prompt') else MAS)))
                    self.HOST = 'rt%03d' % i
                    archivos['%s.txt' % self.HOST] = self.sesion(self.CFG, *tomas)
                    casos[self.HOST] = (arriba, cmds, cortes)
        run = self.corrida(archivos)
        self.assertEqual(len(run.tables['devices']), len(casos))
        vistos = set()
        for host, (arriba, cmds, cortes) in casos.items():
            salen = set(f['object'] for f in self.hallazgos(run, host, 'ST-06'))
            cob = self.cobertura(run, host, 'ST-06')
            caidos = set(p for i, p in enumerate(self.PARES) if not (arriba[1] or arriba[4] if i in (1, 4) else arriba[i]))
            self.assertEqual(salen - caidos, set(), (host, arriba, cmds, cortes, cob))
            if salen != caidos:
                self.assertEqual(cob[0], 'no', (host, arriba, cmds, cortes, cob))
            if not any(cortes) and set(cmds) - {'show crypto isakmp sa', 'show crypto ikev2 sa'}:
                self.assertEqual((salen, cob), (caidos, SI), (host, arriba, cmds))
            vistos.add((bool(salen), cob[0]))
        self.assertEqual(len(vistos), 4)   # las muestras dan de todo: con y sin hallazgo, enteras y en parte


class TestRutaTunneled(unittest.TestCase):
    def test_no_hace_externa_a_la_interna(self):
        """C-03: 'route IF 0 0 SALTO tunneled' de ASA llega con table = 'tunneled'."""
        dev = N.DeviceData()
        fila = {'prefix': '0.0.0.0', 'prefix_len': 0, 'next_hop': '10.33.1.9', 'interface': 'INSIDE', 'table': 'tunneled'}
        salida = dict(fila, next_hop='198.51.100.17', interface='OUTSIDE', table='')
        dev.routes = [fila, salida, dict((k, v) for k, v in salida.items() if k != 'table')]
        self.assertEqual(AYUDAS._default_next_hops(dev), [('198.51.100.17', 'OUTSIDE')] * 2)
        rec = dev.iface('GigabitEthernet1/2')
        rec.update(nameif='INSIDE', ipv4='10.33.1.1', prefix_len=24)
        run = mock.Mock()
        with mock.patch.object(AYUDAS, 'iface_domain', return_value=(N.UNKNOWN_DOMAIN, '')):
            self.assertEqual(AYUDAS.is_external_iface(run, dev, 'INSIDE'), (False, ''))
            dev.routes = [dict(fila, table='')]
            self.assertTrue(AYUDAS.is_external_iface(run, dev, 'INSIDE')[0])


class TestAsa(_Corrida):
    PAR = '203.0.113.44'
    VERSION = ['Cisco Adaptive Security Appliance Software Version 9.14(3)18', '', 'fw1 up 21 days 3 hours']

    def corre(self, sub, propuesta, *salidas):
        cap = ['fw1# show version'] + self.VERSION + [
            'fw1# show running-config', ': Saved', 'ASA Version 9.14(3)18', 'hostname fw1',
            'crypto map EXT 5 match address VPNX', 'crypto map EXT 5 set peer ' + self.PAR] + \
            ['crypto map EXT 5 set ' + x for x in propuesta] + ['tunnel-group %s type ipsec-l2l' % self.PAR, ': end']
        for cmd, lineas in salidas:
            cap += ['fw1# ' + cmd] + lineas
        run = self.corrida({'f.txt': cap + ['fw1# ']}, sub)
        return [f['object'] for f in self.hallazgos(run, 'fw1', 'ST-06')], self.cobertura(run, 'fw1', 'ST-06')

    V1, V2 = 'ikev1 transform-set TS', 'ikev2 ipsec-proposal P'
    LARGA = ['IKEv1 SAs:', '', '1   IKE Peer: ' + PAR, '    Type    : L2L             Role    : responder',
             '    Rekey   : no              State   : %s', '']
    SIN2 = ['There are no IKEv2 SAs']
    DOS = ['There are no IKEv1 SAs', '', 'IKEv2 SAs:', '', 'Session-id:12, Status:UP-ACTIVE, IKE count:1, CHILD count:1', '',
           'Tunnel-id Local                  Remote                 Status         Role',
           '912345671 198.51.100.130/500     %s/500       READY    INITIATOR' % PAR]

    def test_modo_agresivo(self):
        for i, (estado, sale) in enumerate((('AM_ACTIVE', []), ('MM_ACTIVE', []), ('AM_WAIT_MSG2', [self.PAR]))):
            larga = [x.replace('%s', estado) for x in self.LARGA] + self.SIN2
            cob = SI if sale else solo_ike(1)
            self.assertEqual(self.corre('a%d' % i, [self.V1], ('show crypto isakmp sa', larga)), (sale, cob), estado)
            tabla = ['IKE Peer      Type  Dir   Rky  State      Encrypt Hash  Auth    Lifetime',
                     '1 %s L2L   Init  No   %s  aes-256 SHA   preshrd 86400' % (self.PAR, estado)]
            self.assertEqual(self.corre('b%d' % i, [self.V1], ('show crypto ikev1 sa detail', tabla)), (sale, cob), estado)

    def test_isakmp_trae_las_dos_versiones(self):
        self.assertEqual(self.corre('a', [self.V2], ('show crypto isakmp sa', self.DOS)), ([], SI))
        nada = ['There are no IKEv1 SAs', ''] + self.SIN2
        self.assertEqual(self.corre('b', [self.V2], ('show crypto isakmp sa', nada)), ([self.PAR], SI))
        self.assertEqual(self.corre('c', [self.V1, self.V2], ('show crypto ikev1 sa', nada[:1])),
                         ([], parte('1 peer that may use IKEv2: capture show crypto ikev2 sa')))
        self.assertEqual(self.corre('d', [self.V1], ('show crypto ikev2 sa', self.SIN2)),
                         ([], parte('1 IKEv1 peer: capture show crypto ikev1 sa')))


PF = '[2.7.2-RELEASE][admin@pfwg1.lab]/root: '
AHORA = datetime.datetime(2026, 12, 1, 15, 20, 11)
CAPTURA = 'capture date to date the last handshake'


class TestSt05(_Corrida):
    """D-128: sin la hora del equipo, el último saludo no se puede fechar."""

    def wg(self, sub, dias, fecha=None, mas=()):
        """La corrida con un par por cada valor de `dias` (None: sin saludo); (cobertura, {interfaz: descripción})."""
        filas = ['wg%d\t%s=\t%d' % (i, 'ABCDEFGHIJ'[i] * 43, 0 if d is None else
                                    (AHORA - datetime.timedelta(days=d) - datetime.datetime(1970, 1, 1)).total_seconds())
                 for i, d in enumerate(dias)]
        run = self.corrida({'p.txt': ([PF + 'date', fecha] if fecha else []) +
                            [PF + 'wg show all latest-handshakes'] + filas + list(mas) + [PF]}, sub)
        did = run.tables['devices'][0]['device_id']
        return self.cobertura(run, did, 'ST-05'), dict((f['object'], f['description'])
                                                       for f in self.hallazgos(run, did, 'ST-05'))

    def test_un_solo_par_sin_hora(self):
        self.assertEqual(self.wg('a', [300]), (('no', 'partly evaluated: ' + CAPTURA), {}))

    def test_con_la_hora(self):
        cob, h = self.wg('a', [300, 0, None], 'Tue Dec  1 15:20:11 UTC 2026')
        self.assertEqual(cob, ('yes', 'evaluated'))
        self.assertEqual(sorted(h), ['wg0', 'wg2'])
        self.assertIn('(300 days before the capture)', h['wg0'])

    def test_la_salida_cortada_tambien_se_dice(self):
        cob = self.wg('a', [300], mas=[' --More-- '])[0]
        self.assertEqual(cob, ('no', 'partly evaluated: wg show all latest-handshakes: cut; ' + CAPTURA))

    def test_sin_haber_visto_el_saludo(self):
        """'endpoints' trae los pares y no dice nada de su saludo."""
        llave = ['ABCD'[i] * 43 + '=' for i in range(3)]
        extremos = [PF + 'wg show all endpoints'] + ['wg0\t%s\t198.51.100.%d:51820' % (k, 40 + i) for i, k in enumerate(llave)]
        fecha, pide = [PF + 'date', 'Tue Dec  1 15:20:11 UTC 2026'], 'capture wg show all latest-handshakes'
        saludos = [PF + 'wg show all latest-handshakes', 'wg0\t%s\t0' % llave[0], 'wg0\t%s\t1738368000' % llave[1]]
        for sub, lineas, cob, salen in (
                ('a', fecha + extremos, parte(pide), []), ('b', extremos, parte(pide), []),
                ('c', fecha + extremos + saludos, parte(pide), ['wg0 198.51.100.40', 'wg0 198.51.100.41']),
                ('d', extremos + saludos, parte(pide + '; ' + CAPTURA), ['wg0 198.51.100.40']),
                ('e', fecha + extremos + saludos + ['wg0\t%s\t0' % llave[2]], SI, ['wg0 198.51.100.4%d' % i for i in range(3)])):
            run = self.corrida({'p.txt': lineas + [PF]}, sub)
            did = run.tables['devices'][0]['device_id']
            self.assertEqual((self.cobertura(run, did, 'ST-05'), sorted(f['object'] for f in self.hallazgos(run, did, 'ST-05'))),
                             (cob, salen), sub)

    def test_zona_desconocida(self):
        cob, h = self.wg('a', [300], 'Tue Dec  1 15:20:11 QQQ 2026')
        self.assertEqual((cob, h), (('no', 'partly evaluated: time zone QQQ not recognized: the last handshake is not dated'),
                                    {}))

    def test_sin_hora_no_se_pierde_lo_que_si_se_sabe(self):
        """El par sin saludo sale, y el que está muy atrás de otro también: su antigüedad es una cota."""
        cob, h = self.wg('a', [300, 290, None])
        self.assertEqual(cob, ('no', 'partly evaluated: ' + CAPTURA))
        self.assertEqual(sorted(h), ['wg0', 'wg2'])
        self.assertIn('(at least 10 days before the capture)', h['wg0'])
        self.assertIn('with no handshake', h['wg2'])

    def test_sin_ningun_saludo_no_hace_falta_la_hora(self):
        cob, h = self.wg('a', [None, None])
        self.assertEqual((cob, sorted(h)), (('yes', 'evaluated'), ['wg0', 'wg1']))


if __name__ == '__main__':
    unittest.main()
