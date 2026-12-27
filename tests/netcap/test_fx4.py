# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0, equipos y VPN: una salida pedida solo de unos túneles o de unas entradas de ARP no prueba lo que no trae;
los pares configurados por nombre; la WAN en la VLAN de un puerto «WAN»; LAG de Dell OS9, show module de Nexus y show switch. Solo
muestras sintéticas."""

from tests.netcap import test_c07
from tests.netcap.test_c06 import VERSION as EDGE
from tests.netcap.test_c07 import CAB, ISA, LOCAL, MAPA, PARES, SI, _Corrida, _St06, entrada, isa, parte, vivo
from tests.netcap.test_rc3 import FW, _Borde
from tests.netcap.test_rc3 import parte as parte_mg

A, B = PARES[:2]


def pedidos(cmd, n=1):
    return parte('%d peer%s not seen: %s lists only the tunnels that were asked for' % (n, '' if n == 1 else 's', cmd))


def sin_dueno(n=1):
    return parte('%d peer%s without a fixed address, not matched to an SA in the output' % (n, '' if n == 1 else 's'))


class TestSalidaDeUnosTuneles(_St06):
    CFG = MAPA + entrada(10, 'set peer ' + A) + entrada(20, 'set peer ' + B)

    def test_ios(self):
        for cmd in ('show crypto ipsec sa peer ' + A, 'show crypto ipsec sa map CMAP', 'show crypto ipsec sa interface GigabitEthernet0/0',
                    'show crypto ipsec sa vrf ROJA detail', 'sh cry ips sa pe ' + A):
            self.assertEqual(self.st06(self.CFG, (cmd, CAB + vivo(A))), ([], pedidos(cmd)), cmd)
        self.assertEqual(self.st06(self.CFG, ('show crypto ipsec sa | include ' + A, CAB + vivo(A)))[0], [])
        cmd = 'show crypto isakmp sa vrf ROJA'
        self.assertEqual(self.st06(self.CFG, (cmd, ISA + [isa(A, LOCAL), '']), ('show crypto ipsec sa peer ' + A, CAB + vivo(A)))[0], [])

    def test_entera(self):
        """La lista entera sí lo prueba, también con 'detail' y aunque haya otra salida de un solo par."""
        for cmd in ('show crypto ipsec sa', 'show crypto ipsec sa detail', 'sh cry ips sa', 'show crypto ipsec sa | no-more'):
            self.assertEqual(self.st06(self.CFG, (cmd, CAB + vivo(A))), ([B], SI), cmd)
        uno = ('show crypto ipsec sa peer ' + A, CAB + vivo(A))
        self.assertEqual(self.st06(self.CFG, uno, ('show crypto ipsec sa', CAB + vivo(A))), ([B], SI))

    def test_sin_salida_nombra_los_comandos_de_ios(self):
        motivo = self.st06(self.CFG)[1][1]
        for cmd in ('show crypto isakmp sa or show crypto ikev2 sa', 'show crypto ipsec sa', 'show vpn-sessiondb l2l', 'show vpn ipsec sa'):
            self.assertIn(cmd, motivo)


class TestParPorNombreEnIos(_St06):
    NOMBRE = 'vpn-b.example.net'
    CFG = MAPA + entrada(10, 'set peer %s dynamic' % NOMBRE) + entrada(20, 'set peer ' + A)

    def test_dynamic(self):
        ike = ('show crypto isakmp sa', ISA + [isa(LOCAL, A), ''])   # lo inició el otro extremo: su dirección va en 'src'
        cmd = 'show crypto ipsec sa'
        self.assertEqual(self.st06(self.CFG, (cmd, CAB + vivo(A))), ([self.NOMBRE], SI))
        self.assertEqual(self.st06(self.CFG, ike, (cmd, CAB + vivo(A))), ([self.NOMBRE], SI))
        self.assertEqual(self.st06(self.CFG, (cmd, CAB + vivo(A) + vivo('203.0.113.77'))), ([], sin_dueno()))
        solo = MAPA + entrada(10, 'set peer %s dynamic' % self.NOMBRE)
        self.assertEqual(self.st06(solo, (cmd, CAB + vivo('203.0.113.77'))), ([], sin_dueno()))
        respaldo = MAPA + entrada(10, 'set peer %s default' % A, 'set peer %s dynamic' % self.NOMBRE)
        self.assertEqual(self.st06(respaldo, (cmd, CAB + vivo(A))), ([], SI))


class TestAsaDeUnosTuneles(_Corrida):

    @staticmethod
    def sesion(nombre, ip):
        return ['', 'Session Type: LAN-to-LAN', '', 'Connection   : ' + nombre, 'Index        : 7                      IP Addr      : ' + ip,
                'Protocol     : IKEv1 IPsec', 'Duration     : 1h:02m:03s']

    def corre(self, cmd, salida):
        cap = ['fw1# show version'] + test_c07.TestAsa.VERSION + ['fw1# show running-config', ': Saved', 'ASA Version 9.14(3)18', 'hostname fw1'] + \
            ['crypto map OM %d set peer %s' % (n, p) for n, p in ((10, A), (20, B))] + \
            ['tunnel-group %s type ipsec-l2l' % p for p in (A, B, 'SITIO-C')] + [': end', 'fw1# ' + cmd] + salida + ['fw1# ']
        self.n = getattr(self, 'n', 0) + 1
        run = self.corrida({'f.txt': cap}, 'a%d' % self.n)
        return [f['object'] for f in self.hallazgos(run, 'fw1', 'ST-06')], self.cobertura(run, 'fw1', 'ST-06'), \
            [f['description'] for f in self.hallazgos(run, 'fw1', 'ST-08')]

    def test_filter(self):
        cmd = 'show vpn-sessiondb detail l2l filter ipaddress ' + A
        caidos, cob, huerfanos = self.corre(cmd, self.sesion(A, A))
        self.assertEqual((caidos, cob), ([], pedidos(cmd[:60])))
        self.assertIn('no SA output to confirm', huerfanos[0])
        caidos, cob, huerfanos = self.corre('show vpn-sessiondb detail l2l', self.sesion(A, A))
        self.assertEqual((caidos, cob, len(huerfanos)), ([B], SI, 1))
        self.assertNotIn('no SA output', huerfanos[0])

    def test_grupo_por_nombre_en_uso(self):
        """ST-08: la sesión de un tunnel-group con nombre trae el nombre en 'Connection' y la IP aparte."""
        self.assertEqual(self.corre('show vpn-sessiondb l2l', self.sesion(A, A) + self.sesion('SITIO-C', '203.0.113.77'))[2], [])


def sa(nombre, ip, red='10.21.0.0/16', estado='ESTABLISHED'):
    return ['%s: #1, %s, IKEv1, 3a5f4b6c00000000_i* 1122334455667788_r' % (nombre, estado), "  local  '198.51.100.2' @ 198.51.100.2[500]",
            "  remote 'x' @ %s[500]" % ip] + \
        (['  hija: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA1_96', '    in  c1234567,   1000 bytes,    10 packets',
          '    local  10.20.0.0/16', '    remote ' + red] if estado == 'ESTABLISHED' else [])


class TestParesPorNombre(_Corrida):

    def edge(self, conf, salida, cmd='show vpn ipsec sa'):
        p = 'ubnt@er1:~$ '
        lineas = ['set interfaces ethernet eth0 address 198.51.100.2/24', 'set system host-name er1']
        lineas += ['set vpn ipsec site-to-site peer ' + x for x in conf]
        return self.sale([p + 'show version'] + EDGE + [p + 'show configuration commands'] + lineas + [p + cmd] + salida + [p])

    def sale(self, cap):
        self.n = getattr(self, 'n', 0) + 1
        run = self.corrida({'e.txt': cap}, 'n%d' % self.n)
        did = run.tables['devices'][0]['device_id']
        return sorted(f['object'] for f in self.hallazgos(run, did, 'ST-06')), self.cobertura(run, did, 'ST-06')

    NOMBRES = ('vpn-b.example.net', '@sitio-b', '0.0.0.0', '2001:db8::9')

    def test_arriba_por_el_nombre_de_la_conexion(self):
        for par in self.NOMBRES:
            conf = [par + ' tunnel 1 remote prefix 10.21.0.0/16']
            self.assertEqual(self.edge(conf, sa('peer-%s-tunnel-1' % par, A)), ([], SI), par)
        self.assertEqual(self.edge(['vpn-b.example.net ike-group I'], sa('peer_vpn-b-example-net_tunnel_1', A)), ([], SI))   # VyOS 1.3
        juntos = ['a.b.example ike-group I', 'a-b.example ike-group I']   # solo cambia un signo: manda el nombre exacto
        self.assertEqual(self.edge(juntos, sa('peer-a.b.example-tunnel-1', A)), (['a-b.example'], SI))

    def test_caido(self):
        """La lista entera nombra cada conexión: si no hay SA, o todas son de otro par, el que falta está caído."""
        for par in self.NOMBRES:
            conf = [par + ' tunnel 1 remote prefix 10.21.0.0/16', A + ' tunnel 1 remote prefix 10.23.0.0/16']
            self.assertEqual(self.edge(conf, sa('peer-%s-tunnel-1' % A, A, '10.23.0.0/16')), ([par], SI), par)
            self.assertEqual(self.edge(conf[:1], sa('peer-%s-tunnel-1' % par, A, estado='CONNECTING')), ([par], SI), par)

    def test_por_sus_redes_o_en_duda(self):
        conf = ['vpn-b.example.net tunnel 1 remote prefix 10.21.0.0/16', '@sitio-c tunnel 1 remote prefix 10.25.0.0/16']
        self.assertEqual(self.edge(conf[:1], sa('otra', A)), ([], SI))
        self.assertEqual(self.edge(conf[:1], sa('otra', A, '10.99.0.0/16')), ([], sin_dueno()))
        self.assertEqual(self.edge(conf, sa('otra', A, '10.99.0.0/16')), ([], sin_dueno(2)))
        mismas = [conf[0], '@sitio-c tunnel 1 remote prefix 10.21.0.0/16']   # dos pares con la misma red: no se sabe de cuál es
        self.assertEqual(self.edge(mismas, sa('otra', A)), ([], sin_dueno(2)))

    def test_sa_ajena(self):
        """Una SA que se sabe de otro (un cliente L2TP, otro par) no pone en duda al que está caído, tampoco si pide sus redes."""
        c = 'vpn-c.example.net'
        conf = ['vpn-b.example.net tunnel 1 remote prefix 10.21.0.0/16', c + ' tunnel 1 remote prefix 10.25.0.0/16']
        arriba = sa('peer-vpn-b.example.net-tunnel-1', A)
        for ajena in ('remote-access', 'peer-203.0.113.4-tunnel-1', 'peer_203-0-113-4_tunnel_vti'):
            for red in ('10.99.0.0/16', '10.25.0.0/16'):
                self.assertEqual(self.edge(conf, arriba + sa(ajena, '203.0.113.4', red)), ([c], SI), (ajena, red))
            self.assertEqual(self.edge(conf[1:], sa(ajena, '203.0.113.4', '10.99.0.0/16')), ([c], SI), ajena)
        self.assertEqual(self.edge(conf, arriba + sa('otra', '203.0.113.4', '10.99.0.0/16')), ([], sin_dueno()))

    def test_vyos_con_direccion_aparte(self):
        conf = ['SITIO-B remote-address %s' % A, "SITIO-C remote-address '%s'" % B]
        self.assertEqual(self.edge(conf, sa('SITIO-B', A)), (['SITIO-C'], SI))
        self.assertEqual(self.edge(conf, sa('otra', A) + sa('mas', '203.0.113.99')), (['SITIO-C'], SI))

    def test_tabla_de_edgeos_1(self):
        def tabla(par, estado):
            return ['Peer ID / IP                            Local ID / IP', '------------                            -------------',
                    '%-40s198.51.100.2' % par, '', '    Tunnel  State  Bytes Out/In   Encrypt  Hash', '    ------  -----  -------------  -------  ----',
                    '    1       %s     1.0K/1.0K      aes256   sha1' % estado, '']
        conf = ['vpn-b.example.net ike-group I']
        self.assertEqual(self.edge(conf, tabla('vpn-b.example.net', 'up')), ([], SI))
        self.assertEqual(self.edge(conf, tabla('vpn-b.example.net', 'down')), (['vpn-b.example.net'], SI))
        self.assertEqual(self.edge(conf, tabla(A, 'up')), ([], sin_dueno()))

    def test_pfsense(self):
        p = '[2.7.2-RELEASE][admin@pf1.lab]/root: '

        def pf(conns, salida, cmd='swanctl --list-sas'):
            lineas = [x for n, r in conns for x in ('%s: IKEv2, no reauthentication, rekeying every 25920s' % n, '  local:  198.51.100.2', '  remote: ' + r)]
            return self.sale([p + 'swanctl --list-conns'] + lineas + [p + cmd] + salida + [p])
        fqdn = ('con1', 'vpn-b.example.net')
        self.assertEqual(pf([fqdn], sa('con1', A)), ([], SI))
        self.assertEqual(pf([fqdn, ('con2', B)], sa('con2', B)), (['vpn-b.example.net'], SI))
        self.assertEqual(pf([('con-mobile', '%any'), ('con2', B)], sa('con2', B)), ([], sin_dueno()))   # nadie ha llamado
        self.assertEqual(pf([('con1', '%any'), ('con-mobile', '%any')], sa('con1', A)), ([], sin_dueno()))
        sin_leer = ['con9: IKEv2, no reauthentication', '  local:  198.51.100.2']   # de esa conexión no se vio el par, pero no es la de con1
        self.assertEqual(self.sale([p + 'swanctl --list-conns', 'con1: IKEv2, no reauthentication', '  remote: vpn-b.example.net'] + sin_leer +
                                   [p + 'swanctl --list-sas'] + sa('con9', B) + [p]), (['vpn-b.example.net'], SI))
        cmd = 'swanctl --list-sas --ike con1'
        self.assertEqual(pf([fqdn, ('con2', B)], sa('con1', A), cmd), ([], pedidos(cmd)))
        self.assertEqual(pf([fqdn, ('con2', B)], sa('con1', A), 'swanctl --list-sas --noblock'), ([B], SI))

    def test_red_mas_chica(self):
        """Al negociar, la SA puede quedar con una parte de la red pedida; si esa parte es de otro túnel, no cuenta."""
        grande = A + ' tunnel 1 remote prefix 10.0.0.0/8'
        una = sa('peer-%s-tunnel-1' % A, A)
        self.assertEqual(self.edge([grande], una), ([], SI))
        falta = parte('1 configured tunnel with no IPsec SA seen, on a peer that is up')
        self.assertEqual(self.edge([grande, A + ' tunnel 2 remote prefix 10.21.0.0/16'], una), ([], falta))


class TestArpDeUnasEntradas(_Corrida):

    def test_rt01(self):
        base = ['r1#show version', 'Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M5, RELEASE SOFTWARE (fc1)',
                'r1#show running-config', 'Building configuration...', '', 'Current configuration : 900 bytes', '!', 'version 15.7', 'hostname r1', '!',
                'interface GigabitEthernet0/0', ' ip address 10.1.0.1 255.255.255.0', '!', 'ip route 10.9.0.0 255.255.0.0 10.1.0.2',
                'ip route 10.8.0.0 255.255.0.0 10.1.0.3', '!', 'end', '']
        fila = 'Internet  10.1.0.2                5   0000.5e00.5302  ARPA   GigabitEthernet0/0'
        cab = 'Protocol  Address          Age (min)  Hardware Addr   Type   Interface'
        duda = parte('1 static route not evaluated: the ARP table was asked for only some entries: 10.1.0.3')
        # lo que una salida en parte sí muestra vale, también si es 'Incomplete'
        falta, otra = 'Internet  10.1.0.3                0   Incomplete      ARPA', (duda[0], duda[1].replace('10.1.0.3', '10.1.0.2'))
        for i, (cmd, sale) in enumerate((('show ip arp', (['10.1.0.3'], SI)), ('show arp', (['10.1.0.3'], SI)), ('show ip arp 10.1.0.2', ([], duda)),
                                         ('show ip arp GigabitEthernet0/0', ([], duda)), ('show ip arp vlan 10', ([], duda)),
                                         ('show ip arp 10.1.0.3', (['10.1.0.3'], otra)), ('show ip arp Gi0/0', (['10.1.0.3'], SI)))):
            filas = {5: [falta], 6: [fila, falta]}.get(i, [fila])
            run = self.corrida({'r.txt': base + ['r1#' + cmd, cab] + filas + ['r1#']}, 'r%d' % i)
            self.assertEqual(([f['object'] for f in self.hallazgos(run, 'r1', 'RT-01')], self.cobertura(run, 'r1', 'RT-01')), sale, cmd)


class TestVlanDePuertoWan(_Borde):
    ETH0 = 'set interfaces ethernet eth0 '
    OTRA_WAN = ['set interfaces ethernet eth2 address 198.51.100.2/24', 'set interfaces ethernet eth2 firewall local name WAN_LOCAL']
    BASE = FW + OTRA_WAN + [ETH0 + "description 'WAN ISP1'", ETH0 + 'vif 100 address 192.168.100.2/24']
    VLAN_FW = ETH0 + 'vif 100 firewall local name ABRE'
    ABRE = [VLAN_FW, 'set firewall name ABRE default-action accept']

    def test_expuesta(self):
        self.assertEqual(self.edge(*self.BASE + self.ABRE)['MG-09'], (['ABRE default-action'], SI))
        self.assertEqual(self.edge(*self.BASE)['MG-09'], (['eth0.100'], SI))

    def test_no_se_sabe(self):
        """Con otra VLAN, un PPPoE en el puerto o una descripción propia, se nombra y no se afirma."""
        duda = ([], parte_mg('eth0.100, on WAN port eth0, may be a WAN'))
        for mas in ([self.ETH0 + 'vif 100 description Gestion'], [self.ETH0 + 'vif 200 address 198.51.100.130/29', self.ETH0 + 'vif 200 firewall local name WAN_LOCAL'],
                    [self.ETH0 + 'vif 35 pppoe 0 default-route auto', self.ETH0 + 'vif 35 pppoe 0 firewall local name WAN_LOCAL']):
            self.assertEqual(self.edge(*self.BASE + self.ABRE + mas)['MG-09'], duda, mas)

    def test_sano(self):
        cerrada = [self.ETH0 + 'vif 100 firewall local name WAN_LOCAL']
        self.assertEqual(self.edge(*self.BASE + cerrada)['MG-09'], ([], SI))
        self.assertEqual(self.edge(*self.BASE + self.ABRE + [self.ETH0 + 'vif 100 disable'])['MG-09'], ([], SI))
        lan = [x.replace('WAN ISP1', 'Troncal') for x in self.BASE + self.ABRE]
        self.assertEqual(self.edge(*lan)['MG-09'], ([], SI))


class TestTablasDeSwitch(_Corrida):

    def tabla(self, nombre, version, cmd, salida):
        self.n = getattr(self, 'n', 0) + 1
        return self.corrida({'s.txt': ['s1#show version'] + version + ['s1#' + cmd] + salida + ['s1#']}, 's%d' % self.n).tables[nombre]

    OS9 = ['Dell Real Time Operating System Software', 'Dell Operating System Version:  2.0', 'Dell Application Software Version:  9.14(2.0)',
           'System Type: S4810 ']
    NX = ['Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(8)', '  cisco Nexus9000 C93180YC-EX chassis ', '  Device name: s1']
    IOS = ['Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 15.2(4)E8, RELEASE SOFTWARE (fc1)']

    def test_lag_con_lacp_de_os9(self):
        out = self.tabla('port_channels', self.OS9, 'show interfaces port-channel brief', [
            'Codes: L - LACP Port-channel', '', '    LAG  Mode  Status       Uptime      Ports          ',
            '    1    L2    up           3d2h11m     Te 0/10    (Up)', 'L   2    L2L3  up           3d2h11m     Te 0/46    (Up)',
            '                                        Te 0/47    (Down)', 'L   3    L2    down         00:00:00    '])
        self.assertEqual([(r['port_channel'], r['protocol'], r['status'], r['members']) for r in out], [
            ('Port-channel1', 'L2', 'up', ['Te0/10(Up)']), ('Port-channel2', 'LACP', 'up', ['Te0/46(Up)', 'Te0/47(Down)']), ('Port-channel3', 'LACP', 'down', [])])

    def test_modelo_de_nexus(self):
        cab = ['Mod Ports             Module-Type                      Model           Status',
               '--- ----- ------------------------------------- --------------------- ---------']
        fila = '%-3s %-5s %-37s %-21s %s'
        out = self.tabla('inventory_components', self.NX, 'show module', cab + [
            fila % (1, 54, '48x10/25G + 6x40/100G Ethernet Module', 'N9K-C93180YC-EX', 'active *'), fila % (27, 0, 'Supervisor Module', 'N9K-SUP-A', 'ha-standby'), '',
            'Mod  MAC-Address(es)                         Serial-Num', '---  --------------------------------------  ----------',
            '1    00-00-5e-00-53-30 to 00-00-5e-00-53-7f  SERIEDEPRUEBA1'])
        self.assertEqual([(r['name'], r['descr'], r['pid'], r['sn']) for r in out if r['name'].startswith('module')], [
            ('module 1', '48x10/25G + 6x40/100G Ethernet Module', 'N9K-C93180YC-EX', 'SERIEDEPRUEBA1'), ('module 27', 'Supervisor Module', 'N9K-SUP-A', '')])

    def test_miembro_sin_version_de_hardware(self):
        out = self.tabla('units', self.IOS, 'show switch', [
            'Switch/Stack Mac Address : 0000.5e00.5301', '                                           H/W   Current',
            'Switch#  Role   Mac Address     Priority Version  State ', '----------------------------------------------------------',
            '*1       Master 0000.5e00.5301     15     4       Ready               ', ' 2       Slave  0000.5e00.5302     1      4       Ready               ',
            ' 3       Member 0000.0000.0000     0              Provisioned         '])
        self.assertEqual([(r['unit'], r['ha_role'], r['ha_state']) for r in out], [
            ('switch 1', 'Master', 'Ready'), ('switch 2', 'Slave', 'Ready'), ('switch 3', 'Member', 'Provisioned')])

    def test_puertos_de_una_vlan_de_os9(self):
        out = self.tabla('vlans', self.OS9, 'show vlan', ['Codes: * - Default VLAN, G - GVRP VLANs', 'Q: U - Untagged, T - Tagged', '',
                                                         '    NUM    Status    Description                     Q Ports',
                                                         '    10     Active    SALA                            T Po1(Te 0/46-47)',
                                                         '                                                     U Te 0/1,Te 0/2'])
        self.assertEqual(out[0]['ports'], ['Po1(Te 0/46-47)', 'Te 0/1', 'Te 0/2'])
