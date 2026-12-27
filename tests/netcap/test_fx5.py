# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0: qué comandos faltan. Se pide lo que hace falta y no se capturó entero, una sola vez, y de una marca sin
lista se dice que no la hay. Solo muestras sintéticas."""

import contextlib
import io
import os
import unittest

from motor import orquestador as O
from tests.netcap.test_fuentes import N, _Corridas
from netcap import comandos_faltantes as CF  # noqa: E402
from netcap import firmas  # noqa: E402

FILTRO = CF.RUNNING_CONFIG_FILTER
IPSEC = ('show crypto isakmp sa', 'show crypto ikev2 sa', 'show crypto ipsec sa')
V1 = 'crypto isakmp policy 10\n encryption aes 256\n'
V2 = 'crypto ikev2 profile P2\n match identity remote any\n'
MAPA = 'crypto map CM 10 ipsec-isakmp \n set peer 198.51.100.7\n match address VPN\n!\n'
NX_FILTRO = CF.RUNNING_CONFIG_FILTER_NXOS


def ios(*pares):
    """Una captura de IOS: show version y cada (comando, salida)."""
    pares = (('show version', 'Cisco IOS Software, C3560 Software, Version 15.0(2)SE, RELEASE SOFTWARE (fc1)\n'
              'lab-r-95 uptime is 5 weeks\ncisco WS-C3560X-24 (PowerPC405) processor with 262144K bytes of memory.\n'),) + pares
    return ''.join('lab-r-95#%s\n%s' % p for p in pares) + 'lab-r-95#\n'


def config(cuerpo=''):
    return ('Building configuration...\n\nCurrent configuration : 900 bytes\n!\nversion 15.0\nhostname lab-r-95\n!\n%s'
            'interface GigabitEthernet0/1\n ip address 10.95.0.1 255.255.255.0\n!\nend\n\n' % cuerpo)


def nexus(*pares, vrf='vrf context PLANTA\n  ip route 0.0.0.0/0 10.21.0.1\n'):
    pares = (('show version', 'Cisco Nexus Operating System (NX-OS) Software\n  NXOS: version 9.3(8)\n  cisco Nexus9000 C93180YC-EX '
              'chassis\n'), (NX_FILTRO, '\n!Command: show running-config\n!Time: Fri Dec  4 10:43:03 2026\n\nversion 9.3(8) '
                             'Bios:version 07.69\nhostname lab-nx-95\n%srouter ospf 1\nline console\n\n' % vrf)) + pares
    return ''.join('lab-nx-95# %s\n%s' % p for p in pares) + 'lab-nx-95# \n'


def nx_rutas(cmd, vrf='default'):
    return cmd, 'IP Route Table for VRF "%s"\n0.0.0.0/0, ubest/mbest: 1/0\n    *via 10.20.0.1, [1/0], 1d00h, static\n' % vrf


DELL = ('lab-de-95#show version\nDell Real Time Operating System Software\nDell Operating System Version:  2.0\nDell Application Software '
        'Version:  9.14(2.10)\nSystem image file is "system://A"\nSystem Type: S4048-ON\nlab-de-95#\n')


class _Faltan(_Corridas):
    def filas(self, *textos):
        run = self.corre(*textos)
        filas = N.missing_command_rows(run, run.devices, run.tables)
        self.assertEqual(len(filas), len(set((r['device_id'], r['command']) for r in filas)))   # cada uno, una vez
        return dict((r['command'], r) for r in filas)

    def ipsec(self, *textos):
        return [c for c in self.filas(*textos) if 'crypto' in c]

    def pantalla(self, run):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            O._cierre(run, None)
        return out.getvalue()


class TestIpsecDeIos(_Faltan):
    def test_segun_la_configuracion(self):
        for cuerpo, espera in ((V1 + MAPA, IPSEC[::2]), (V2 + MAPA, IPSEC[1:]), (V1 + V2 + MAPA, IPSEC), (MAPA, IPSEC), ('', ())):
            self.assertEqual(self.ipsec(ios((FILTRO, config(cuerpo)))), list(espera), cuerpo)

    def test_lo_capturado_no_se_pide(self):
        ike = ('show crypto isakmp sa', 'IPv4 Crypto ISAKMP SA\ndst             src             state          conn-id status\n'
               '198.51.100.7    10.95.0.1       QM_IDLE           1001 ACTIVE\n\n')
        conf = (FILTRO, config(V1 + MAPA))
        self.assertEqual(self.ipsec(ios(conf, ike)), ['show crypto ipsec sa'])
        sesion = ('show crypto session', 'Crypto session current status\n\nInterface: GigabitEthernet0/1\nSession status: UP-ACTIVE\n'
                  'Peer: 198.51.100.7 port 500\n  IPSEC FLOW: permit ip 10.1.0.0/255.255.0.0 10.2.0.0/255.255.0.0\n'
                  '        Active SAs: 2, origin: crypto map\n\n')
        self.assertEqual(self.ipsec(ios(conf, sesion)), [])   # dice el estado de IKE y el de IPsec

    def test_la_salida_de_un_solo_par_no_vale_por_la_entera(self):
        def sa(cmd):
            return cmd, ('\ninterface: GigabitEthernet0/1\n    Crypto map tag: CM, local addr 10.95.0.1\n\n   current_peer 198.51.100.7 port 500\n'
                         '     local crypto endpt.: 10.95.0.1, remote crypto endpt.: 198.51.100.7\n     inbound esp sas:\n'
                         '      spi: 0x1A2B3C4D(439041101)\n        Status: ACTIVE(ACTIVE)\n\n')
        conf, entera, parte = (FILTRO, config(V1 + MAPA)), sa('show crypto ipsec sa'), sa('show crypto ipsec sa peer 198.51.100.7')
        filas = self.filas(ios(conf, parte))
        self.assertIn('; only a part of it was captured', filas['show crypto ipsec sa']['reason'])
        self.assertNotIn('only a part', filas['show crypto isakmp sa']['reason'])
        for salidas in ((entera,), (sa('show crypto ipsec sa detail'),), (parte, entera), (entera, parte)):
            self.assertEqual(self.ipsec(ios(conf, *salidas)), ['show crypto isakmp sa'], salidas)
        sesion = 'Crypto session current status\n\nInterface: GigabitEthernet0/1\nSession status: UP-ACTIVE\nPeer: 198.51.100.7 port 500\n\n'
        self.assertEqual(self.ipsec(ios(conf, ('show crypto session remote 198.51.100.7', sesion))), list(IPSEC[::2]))

    def test_sin_configuracion_con_condicion(self):
        filas = self.filas(ios())
        self.assertEqual(set(filas[c]['condition'] for c in IPSEC), set(['if the device runs IPsec']))

    def test_rechazado_no_sugiere_otro(self):
        no = "                         ^\n% Invalid input detected at '^' marker.\n\n"
        self.assertEqual(self.ipsec(ios((FILTRO, config()), ('show crypto ikev2 sa', no))), [])
        self.assertEqual(self.ipsec(ios((FILTRO, config(MAPA)), ('show crypto ikev2 sa', no))), list(IPSEC[::2]))
        for plat, cmd in (('cisco_ios', 'show crypto ikev2 sa'), ('cisco_ios', 'show crypto ikev1 sa'), ('cisco_asa', 'show crypto ikev1 sa'),
                          ('cisco_asa', 'show crypto isakmp sa')):
            self.assertEqual(CF._suggest_fix(plat, cmd), '', (plat, cmd))

    def test_rechazado_sin_lector(self):
        no = "                         ^\n% Invalid input detected at '^' marker.\n\n"
        for cmd in ('show crypto map', 'show crypto pki certificates', 'show crypto engine connections active', 'show crypto session detail',
                    'sh crypto ikev1 sa', 'sh cry map', 'show cry'):
            self.assertEqual(self.ipsec(ios((FILTRO, config()), (cmd, no))), [], cmd)
            self.assertEqual(CF._suggest_fix('cisco_asa', cmd), '', cmd)


class TestSugerencias(unittest.TestCase):
    def test_otro_comando_no_es_un_error_de_dedo(self):
        for plat, cmds in (('cisco_ios', ('show ip nat translations', 'show ip eigrp neighbors', 'show ip pim neighbor', 'show ip mroute',
                                          'show ip rip database', 'show ip vrf interface', 'show vtp status', 'show ntp statistics')),
                           ('cisco_asa', ('show vpn-sessiondb summary', 'show vpn-sessiondb anyconnect', 'show route-map', 'show xlate detail',
                                          'show bgp neighbors')),
                           ('cisco_nxos', ('show vdc', 'show ip nat')), ('edgeos', ('show ip rip',)),
                           ('routeros', ('/ip service print', '/ip/service/print', '/interface vlan print', '/system health print')),
                           ('pfsense', ('pfctl -s states', 'swanctl --list-certs', 'swanctl --list-pools', 'netstat -rn'))):
            for cmd in cmds:
                self.assertEqual(CF._suggest_fix(plat, cmd), '', (plat, cmd))

    def test_un_error_de_dedo_da_el_del_catalogo_tal_cual(self):
        for plat, cmd, espera in (
                ('cisco_ios', 'show ip bpg summary', 'show ip bgp summary'), ('cisco_ios', 'show clok', 'show clock'),
                ('cisco_ios', 'sh mac addres-tabel', 'show mac address-table'), ('cisco_ios', 'show runing-config', FILTRO),
                ('cisco_ios', 'show interface trunk', 'show interfaces trunk'), ('cisco_nxos', 'show ip rotue vrf all', 'show ip route vrf all'),
                ('cisco_asa', 'show vpn-serssiondb l2l', 'show vpn-sessiondb l2l'), ('pfsense', 'pfctl -s rulse -v', 'pfctl -s rules -v'),
                ('routeros', '/ip/address/print', '/ip address print'), ('cisco_ios', 'show spaning-tree vlan 10', '')):
            self.assertEqual(CF._suggest_fix(plat, cmd), espera, cmd)


class TestTrozoDeConfiguracion(_Faltan):
    def test_un_trozo_no_es_la_entera(self):
        trozo = 'interface GigabitEthernet0/1\n ip address 10.95.0.1 255.255.255.0\n'
        for cmd in ('show running-config | section interface', 'show running-config | include interface|address',
                    'show running-config interface GigabitEthernet0/1'):
            filas = self.filas(ios((cmd, trozo)))
            self.assertIn('only a part of it was captured', filas[FILTRO]['reason'], cmd)
            self.assertEqual(filas['show ip ospf neighbor']['condition'], 'if the device runs OSPF', cmd)

    def test_lo_que_el_trozo_declara_va_sin_condicion(self):
        filas = self.filas(ios(('show running-config | section router', 'router ospf 1\n network 10.95.0.0 0.0.0.255 area 0\n')))
        self.assertEqual((filas['show ip ospf neighbor']['condition'], filas['show ip bgp summary']['condition']),
                         ('', 'if the device runs BGP'))

    def test_la_entera_o_la_que_solo_excluye(self):
        trozo = ('show running-config | section interface', 'interface GigabitEthernet0/1\n')
        for pares in (((FILTRO, config()),), (('show running-config', config()),),
                      (('show running-config linenum', config()),), (trozo, (FILTRO, config()))):
            filas = self.filas(ios(*pares))
            self.assertNotIn(FILTRO, filas)
            self.assertNotIn('show ip ospf neighbor', filas)

    def test_exportacion_de_edgeos(self):
        ps = 'admin@lab-ed-95:~$ '
        ver = ps + 'show version\nVersion:      v2.0.9\nHW model:     EdgeRouter 4\n'
        conf = "set interfaces ethernet eth0 address 10.95.1.1/24\nset system host-name lab-ed-95\nset firewall all-ping enable\n"
        for filtro, espera in ((' | grep firewall', 1), ('', 0)):
            run = self.corre(ver + ps + 'show configuration commands' + filtro + '\n' + conf + ps + '\n')
            self.assertEqual(len(N.export_requests(run.devices)), espera, filtro)

    def test_exportacion_de_pfsense(self):
        ps, xml = '[2.7.2-RELEASE][admin@lab-pf-95.lab.example]/root: ', '<?xml version="1.0"?>\n<pfsense>\n<version>22.9</version>\n</pfsense>\n'
        for cmd, salida, espera in (('grep descr /conf/config.xml', '<descr>LAN</descr>\n<descr>WAN</descr>\n', 1),
                                    ('cat /conf/config.xml', xml, 0)):
            run = self.corre(ps + 'cat /etc/version\n2.7.2-RELEASE\n' + ps + cmd + '\n' + salida + ps + '\n')
            self.assertEqual(len(N.export_requests(run.devices)), espera, cmd)


class TestMarcaSinLista(_Faltan):
    def test_se_dice_y_no_se_da_cero(self):
        run = self.corre(DELL)
        texto = N.missing_commands_text(run, run.devices, run.tables)
        self.assertIn('# - lab-de-95 (dell_os9): ' + CF.NO_LIST, texto)
        salida = self.pantalla(run)
        self.assertIn(O.CIERRE_SIN_LISTA % 1 + '\n  lab-de-95\n', salida)
        self.assertNotIn(O.CIERRE_NO_FALTAN, salida)

    def test_con_otro_equipo_que_si_tiene_lista(self):
        run = self.corre(DELL, ios())
        self.assertEqual([d.device_id for d in N.sin_lista(run.devices)], ['lab-de-95'])
        salida = self.pantalla(run)
        self.assertIn('  lab-r-95: ', salida)
        self.assertIn(O.CIERRE_SIN_LISTA % 1, salida)

    def test_marca_desconocida_que_rechaza_show_version(self):
        for no in ("% Invalid input detected at '^' marker.", '% Unknown command', 'syntax error, expecting <command>.'):
            for otra in ('X1#show clock\n10:43:03.123 UTC Fri Dec 4 2026\n', ''):
                run = self.corre('X1#show version\n%s\n%sX1#\n' % (no, otra))
                self.assertEqual([d.platform for d in run.devices], ['unknown'])
                self.assertIn('(unknown): ' + CF.NO_LIST, N.missing_commands_text(run, run.devices, run.tables))
                salida = self.pantalla(run)
                self.assertIn(O.CIERRE_SIN_LISTA % 1, salida)
                self.assertNotIn(O.CIERRE_NO_FALTAN, salida)
        run = self.corre('X1>show version\n% Invalid input detected\nX1>show clock\n10:43:03.123 UTC Fri Dec 4 2026\nX1>\n')
        self.assertEqual(N.sin_lista(run.devices), [])   # en modo usuario puede tenerlo: se sigue pidiendo
        self.assertEqual([r['command'] for r in N.missing_command_rows(run, run.devices, run.tables)], ['show version'])

    def test_con_lista_no_se_dice(self):
        run = self.corre(ios())
        self.assertNotIn(CF.NO_LIST, N.missing_commands_text(run, run.devices, run.tables))
        self.assertNotIn('without a command list', self.pantalla(run))

    def test_informe_y_excel(self):
        d, sal = os.path.join(self.work, 'in'), os.path.join(self.work, 'sal')
        os.makedirs(d)
        with open(os.path.join(d, 'a.txt'), 'w', encoding='utf-8', newline='') as fh:
            fh.write(DELL)
        N.run_pipeline(N.Options([d], sal, quiet=True, run_time=N.SELFTEST_RUN_TIME))
        textos = dict(N._iter_output_texts(sal))
        informe = next(t for k, t in textos.items() if k.endswith('report.html') and '!' not in k)
        self.assertIn('None for the brands with a command list.', informe)
        self.assertIn('<h3>Devices without a command list</h3>', informe)
        self.assertTrue(any('.xlsx!' in k and CF.NO_LIST in t for k, t in textos.items()))


class TestTablasPorVrf(_Faltan):
    RUTAS = 'show ip route vrf all'

    def test_nexus(self):
        una, otra = nx_rutas('show ip route'), nx_rutas('show ip route vrf PLANTA', 'PLANTA')
        for pares, falta in (((una,), True), ((otra,), True), ((una, otra), False), ((nx_rutas(self.RUTAS),), False)):
            self.assertEqual(self.RUTAS in self.filas(nexus(*pares)), falta, [p[0] for p in pares])

    def test_nexus_sin_vrf(self):
        self.assertNotIn(self.RUTAS, self.filas(nexus(nx_rutas('show ip route'), vrf='')))

    def test_vrf_en_duda_no_es_otra_vrf(self):
        run = self.corre(nexus(vrf=''))
        dev = run.devices[0]
        dev.iface('Vlan30')['vrf'] = 'unknown'
        self.assertEqual(CF._vrfs(dev), set())

    def test_ospf_no_corre_en_la_de_administracion(self):
        vecinos = ('show ip ospf neighbors', ' OSPF Process ID 1 VRF default\n Total number of neighbors: 1\n Neighbor ID     Pri State'
                   '            Up Time  Address         Interface\n 10.95.0.9         1 FULL/DR          1d00h    10.20.0.9       Vlan20\n')
        for vrf, falta in (('management', False), ('PLANTA', True)):
            filas = self.filas(nexus(vecinos, nx_rutas('show ip route'), vrf='vrf context %s\n' % vrf))
            self.assertEqual('show ip ospf neighbors vrf all' in filas, falta, vrf)
            self.assertIn(self.RUTAS, filas)

    def test_ios_con_solo_la_de_una_vrf(self):
        rutas = 'Gateway of last resort is not set\n\n      10.0.0.0/8 is variably subnetted, 1 subnets\nC        10.95.0.0/24 is directly ' \
                'connected, GigabitEthernet0/1\n'
        self.assertIn('show ip route', self.filas(ios(('show ip route vrf CLIENTE', rutas))))
        for cmd in ('show ip route', 'show ip route vrf *'):
            self.assertNotIn('show ip route', self.filas(ios((cmd, rutas))), cmd)


class TestUnaVezCadaUno(_Faltan):
    def test_falta_y_ademas_fallo(self):
        no = "                ^\n% Invalid input detected at '^' marker.\n\n"
        filas = self.filas(ios(('show mac addres-tabel', no), ('show mac adress-table', no)))
        self.assertRegex(filas['show mac address-table']['reason'], r'^MAC table; failed in the source as .*; failed in the source as ')

    def test_sin_repetir_lo_que_solo_fallo(self):
        """Uno que no falta en la lista y falló dos veces también sale una vez."""
        no = "                ^\n% Invalid input detected at '^' marker.\n\n"
        filas = self.filas(ios(('how spanning-tree vlan 10', no), ('how spanning-tree vlan 10', no)))
        self.assertIn('show spanning-tree vlan 10', filas)


class TestLoQuePromete(_Faltan):
    def test_snmp_print_avisa_siempre(self):
        ps = '[admin@lab-mk-95] > '
        base = ps + '/system resource print\n  version: 7.11.2 (stable)\n  board-name: RB5009\n  platform: MikroTik\n'
        for cmd, salida in (('', ''), ('/snmp print', '  enabled: yes\n  contact:\n-- [Q quit|D dump|down]\n'),
                            ('/snmp/print', '  enabled: yes\n  contact:\n-- [Q quit|D dump|down]\n')):
            filas = [r for c, r in self.filas(base + (ps + cmd + '\n' + salida if cmd else '') + ps + '\n').items() if 'snmp' in c]
            self.assertEqual([r['reason'].count(CF.AVISO_SNMP) for r in filas], [1], cmd)
            self.assertEqual('capture is cut' in filas[0]['reason'], bool(cmd))

    def test_la_nota_dice_que_ensena_la_comunidad(self):
        nota = next(w for c, w, _r in CF.COMMAND_CATALOG['routeros'] if c == '/snmp print')
        self.assertIn('trap community', nota)

    def test_el_encabezado_no_promete_de_mas(self):
        from tools import armar_entrega
        self.assertIn('shows secrets, unless its note says so', armar_entrega.COMANDOS_INTRO)


class TestPiezasSinPrueba(unittest.TestCase):
    """Piezas que se podían quitar sin que ninguna prueba lo notara."""

    def test_ya_leido_por_el_lector_de_su_familia(self):
        lector = N.find_parser('clish', 'show version')[0].__name__
        self.assertNotEqual(lector, N.find_parser('cisco', 'show version')[0].__name__)
        self.assertTrue(CF._ya_leido('clish', 'show version', set([('cisco', lector)])))

    def test_nombres_largos_de_interfaz(self):
        for escrito, espera in (('fiftyGigE 1/1', 'FiftyGigE1/1'), ('fourHundredGigE 1/1', 'FourHundredGigE1/1')):
            self.assertEqual(N.expand_iface(escrito), espera)

    def test_grupos_que_solo_escribe_un_asa(self):
        for linea in ('object-group service WEB tcp', 'object-group protocol TCPUDP', 'object-group icmp-type PING'):
            self.assertTrue(firmas.es_config_asa([(1, linea)]), linea)
        for linea in ('object-group network SERVIDORES', 'object-group service WEB'):   # IOS también los escribe así
            self.assertFalse(firmas.es_config_asa([(1, linea)]), linea)


if __name__ == '__main__':
    unittest.main()
