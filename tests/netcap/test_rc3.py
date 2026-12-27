# -*- coding: utf-8 -*-
"""Revisión a ciegas de la 1.8.0, borde: PPPoE en EdgeOS y VyOS, grupos y segunda WAN en pfSense, IPsec de config.xml y marca
desconocida (R09-1, R09-2, R09-9, R10-1 a R10-4), y lo que MG-09 no puede afirmar."""

import unittest

from tests.netcap import test_c06 as c06

SI = ('yes', 'evaluated')
SERVICIOS = ['set service gui https-port 443', 'set service ssh port 22', 'set system ntp server time1.example.net',
             'set system syslog global facility all level notice', 'set system time-zone UTC']
LAN = ['set interfaces ethernet eth1 address 10.60.0.1/24', 'set interfaces ethernet eth1 firewall local name LAN_LOCAL',
       'set firewall name LAN_LOCAL default-action accept']
FW = ['set firewall name WAN_LOCAL default-action drop', 'set firewall name WAN_LOCAL rule 10 action accept',
      'set firewall name WAN_LOCAL rule 10 state established enable']


def parte(texto):
    return 'no', 'partly evaluated: ' + texto


class _Borde(c06._Corridas):

    def edge(self, *lineas, **kw):
        """{verificación: ([objetos], cobertura)} de un EdgeOS con esas líneas; con llaves=True, como 'show configuration'."""
        todas = sorted(list(lineas) + LAN + SERVICIOS + ['set system host-name er-rc3'], key=lambda t: t.split()[1:4])
        cmd = 'show configuration' + ('' if kw.get('llaves') else ' commands')
        self.run_ = self.corrida({'e.txt': c06.captura('er-rc3', cmd, c06.llaves(c06.arbol(todas)) if kw.get('llaves') else todas)})
        return self.salen('er-rc3', 'MG-02', 'MG-08', 'MG-09')

    def salen(self, did, *checks):
        return dict((c, (sorted(f['object'] for f in self.hallazgos(self.run_, did, c)), self.cobertura(self.run_, did, c)))
                    for c in checks)


class TestPppoe(_Borde):

    LIMPIO = {'MG-02': ([], SI), 'MG-08': ([], SI), 'MG-09': ([], SI)}

    def test_edgeos(self):
        """R09-1 y R09-9: la WAN es pppoe0, con su firewall; el cable que la lleva no lo es, diga lo que diga su descripción."""
        for sobre in ('eth0', 'eth0 vif 35'):
            cable = 'set interfaces ethernet ' + sobre
            lineas = FW + [cable + " description 'Internet (PPPoE)'", cable + ' pppoe 0 default-route auto',
                           cable + ' pppoe 0 firewall local name WAN_LOCAL']
            for llaves in (False, True):
                with self.subTest(sobre, llaves=llaves):
                    self.assertEqual(self.edge(*lineas, llaves=llaves), self.LIMPIO)
                    nombres = [r['interface'] for r in self.run_.tables['interfaces']]
                    self.assertEqual(sorted(nombres), sorted([sobre.replace(' vif ', '.'), 'eth1', 'pppoe0']))
            with self.subTest(sobre, modem=True):   # con una dirección privada para entrar al módem tampoco es la WAN
                self.assertEqual(self.edge(cable + ' address 192.168.1.2/24', *lineas)['MG-09'], ([], SI))
            self.assertEqual(self.edge(*lineas[3:-1])['MG-09'], (['pppoe0'], SI))   # sin firewall, la expuesta es ella

    def test_descripcion_sin_pppoe(self):
        eth0 = 'set interfaces ethernet eth0 '
        # un PPPoE viejo y apagado no quita al cable de ser la WAN
        viejo = [eth0 + 'address 192.168.1.2/24', eth0 + 'description WAN', eth0 + 'firewall local name WAN_LOCAL',
                 'set firewall name WAN_LOCAL default-action accept', eth0 + 'pppoe 0 default-route auto']
        self.assertEqual(self.edge(eth0 + 'pppoe 0 disable', *viejo)['MG-09'], (['WAN_LOCAL default-action'], SI))
        self.assertEqual(self.edge(*viejo)['MG-09'][0], ['pppoe0'])
        self.assertEqual(self.edge(eth0 + 'address 192.168.9.2/24', eth0 + 'description WAN')['MG-09'], (['eth0'], SI))
        self.assertEqual(self.edge(eth0 + 'description WAN')['MG-09'], ([], parte('no interface identified as WAN')))

    def test_vyos(self):
        """R09-2: 'interfaces pppoe pppoe0' de VyOS 1.3."""
        ppp = 'set interfaces pppoe pppoe0 '
        base = ["set interfaces ethernet eth0 description 'WAN fisica'", ppp + 'source-interface eth0', ppp + 'default-route auto']
        con = base + [ppp + 'firewall local name WAN_LOCAL']
        self.assertEqual(self.edge(*FW + con), self.LIMPIO)
        self.assertEqual(self.edge('set firewall name WAN_LOCAL default-action accept', *con)['MG-09'], (['WAN_LOCAL default-action'], SI))
        self.assertEqual(self.edge(*base)['MG-09'], (['pppoe0'], SI))
        self.assertEqual(self.edge('set interfaces ethernet eth0 disable', *base)['MG-09'], ([], SI))   # su cable está apagado

    def test_tipo_que_no_se_lee(self):
        """Un tipo de interfaz sin lector se dice, y el firewall que usa no sale como sin uso."""
        out = self.edge('set interfaces wirelessmodem wlm0 firewall local name WAN_LOCAL', 'set interfaces dummy dum0 address 10.9.9.9/32',
                        'set interfaces ethernet eth0 address dhcp', 'set interfaces ethernet eth0 firewall local name WAN_LOCAL', *FW)
        self.assertEqual(out['MG-09'], ([], parte('interface wlm0 (wirelessmodem) not read')))
        self.assertEqual(self.edge('set interfaces wirelessmodem wlm0 firewall local name WAN_LOCAL', *FW)['MG-08'], ([], SI))


class TestRedDeSeguridad(_Borde):

    def test_ipv6_de_la_wan(self):
        eth0 = 'set interfaces ethernet eth0 '
        base = FW + [eth0 + 'address 203.0.113.10/29', eth0 + 'firewall local name WAN_LOCAL']
        for linea, visto in (('address 2001:db8:1::2/64', 0), ('address dhcpv6', 0), ('ipv6 address autoconf', 0), ('dhcpv6-pd pd 0 prefix-length /60', 0),
                             ('address fe80::1/64', 1), ('ipv6 dup-addr-detect-transmits 1', 1), ('mtu 1500', 1)):
            with self.subTest(linea):
                self.assertEqual(self.edge(eth0 + linea, *base)['MG-09'], ([], SI if visto else parte('IPv6 of WAN eth0 not read')))
        # el de una LAN no cuenta, y sin nada que escuche fuera de la LAN no hay nada que exponer
        self.assertEqual(self.edge('set interfaces ethernet eth1 address 2001:db8:2::1/64', *base)['MG-09'], ([], SI))
        solo_lan = ['set service %s listen-address 10.60.0.1' % s for s in ('gui', 'ssh')]
        self.assertEqual(self.edge(*solo_lan)['MG-09'], ([], SI))


PF = c06.PF_XML.replace('</interfaces>', '%(ifs)s\n</interfaces>').replace('</pfsense>', '%(extra)s\n</pfsense>')


def interfaz(ident, fisica, ip='', gateway='', encendida=True):
    return '\n'.join(['<%s>' % ident] + ['<enable></enable>'] * encendida + ['<if>%s</if>' % fisica, '<descr>ENLACE2</descr>'] +
                     ['<ipaddr>%s</ipaddr>' % ip] * bool(ip) + ['<subnet>24</subnet>'] * ip[:1].isdigit() +
                     ['<gateway>%s</gateway>' % gateway] * bool(gateway) + ['</%s>' % ident])


def grupo(nombre, miembros):
    return '\n'.join(['<ifgroups>', '<ifgroupentry>', '<members>%s</members>' % miembros, '<descr></descr>', '<ifname>%s</ifname>' % nombre,
                      '</ifgroupentry>', '</ifgroups>'])


class TestPfsense(_Borde):

    P = '[2.7.2-RELEASE][admin@pf-borde.lab]/root: '

    def pf(self, *reglas, **kw):
        d = dict({'gui': '', 'ssh': '', 'ip': '198.51.100.66', 'descr': 'WAN', 'ifs': '', 'extra': ''}, **kw)
        d['reglas'] = '\n'.join(t for r in reglas for t in c06.regla_xml('r', **r))
        mas = [self.P + 'swanctl --list-sas', ''] if kw.get('sas') else []
        self.run_ = self.corrida({'pf.txt': [self.P + 'cat /conf/config.xml'] + (PF % d).split('\n') + mas + [self.P]})
        return next(iter(self.run_.registry))

    def mg09(self, *reglas, **kw):
        return self.salen(self.pf(*reglas, **kw), 'MG-09')['MG-09']

    def test_grupo_de_interfaces(self):
        """R10-1: una regla sobre un grupo vale en cada miembro."""
        opt = interfaz('opt1', 'em2', '10.20.0.1')
        for miembros, sale in (('wan opt1', (['USER_RULE: r (em0)'], SI)), ('opt1 wan', (['USER_RULE: r (em0)'], SI)),
                               ('lan opt1', ([], SI)), ('lan opt7', ([], parte('interface GRPW of a rule not identified')))):
            with self.subTest(miembros):
                self.assertEqual(self.mg09({'interfaz': 'GRPW'}, ifs=opt, extra=grupo('GRPW', miembros)), sale)
        self.assertEqual(self.mg09({'interfaz': 'FALTA'}), ([], parte('interface FALTA of a rule not identified')))
        self.assertEqual(self.mg09({'interfaz': 'FALTA', 'puerto': '1194'}, {'interfaz': 'openvpn'}, {'interfaz': 'enc0'}), ([], SI))

    def test_segunda_wan(self):
        """R10-2: es WAN la interfaz encendida con puerta de enlace o con dirección del proveedor; un túnel, no."""
        for sale, args in ((1, ('em6', 'dhcp')), (1, ('em6', '192.168.1.2', 'GW2')), (1, ('pppoe0', 'pppoe')), (0, ('em6', '192.168.1.2')),
                           (0, ('em6', '192.168.1.2', 'none')), (0, ('ovpnc1', '10.8.0.2', 'GW2')), (0, ('em6', 'dhcp', '', False))):
            with self.subTest(args):
                self.assertEqual(self.mg09({'interfaz': 'opt3', 'dst': 'opt3ip'}, ifs=interfaz('opt3', *args)),
                                 (['USER_RULE: r (%s)' % args[0]] if sale else [], SI))
                porque = args[0] + ' counts as WAN: it has its own gateway or a dynamic address in config.xml'
                self.assertEqual([porque in f['description'] for f in self.run_.tables['finding_items'] if f['check'] == 'MG-09'], [True] * sale)
        self.mg09({}, ip='198.51.100.66')   # la WAN de siempre no necesita explicación
        self.assertEqual([f['description'].count('counts as WAN') for f in self.run_.tables['finding_items'] if f['check'] == 'MG-09'], [0])

    def test_pfctl(self):
        regla = 'pass in quick on %s inet proto tcp from any to (self) port = https flags S/SA keep state label "USER_RULE: r"'
        def salen(*interfaces):
            self.run_ = self.corrida({'pf.txt': [self.P + 'ifconfig'] + c06.IFCONFIG + [self.P + 'pfctl -sr'] + [regla % x for x in interfaces] + [self.P]})
            return self.salen(next(iter(self.run_.registry)), 'MG-09')['MG-09']
        self.assertEqual(salen('em1 reply-to (em1 192.168.1.254)'), (['USER_RULE: r (em1)'], SI))
        self.assertEqual(salen('ovpnc1 reply-to (ovpnc1 10.8.0.1)', 'em1'), ([], SI))
        self.assertEqual(salen('GRPW'), ([], parte('interface GRPW of a rule not identified')))

    def test_wan_sin_reconocer(self):
        self.assertEqual(self.mg09({}, ip='10.80.0.2', descr='PLANTA'), ([], parte('no interface identified as WAN')))
        self.assertEqual(self.mg09({'puerto': '1194'}, ip='10.80.0.2', descr='PLANTA'), ([], SI))

    def test_ipsec_de_config_xml(self):
        """R10-3: con <phase1> no se dice que no hay pares."""
        fase = '<ipsec>\n<phase1>\n<ikeid>1</ikeid>\n<remote-gateway>198.51.100.20</remote-gateway>\n</phase1>\n</ipsec>'
        pares = 'the IPsec peers of config.xml are not read: capture swanctl --list-conns'
        for kw, st06, st09 in (({'extra': fase}, pares + ' and swanctl --list-sas', 'the IPsec tunnels of config.xml are not read'),
                               ({'extra': fase, 'sas': True}, pares, 'the IPsec tunnels of config.xml are not read'),
                               ({'extra': '<ipsec></ipsec>'}, 'no configured IPsec peers', 'no configured IPsec peers')):
            with self.subTest(sorted(kw)):
                self.assertEqual(self.salen(self.pf({}, **kw), 'ST-06', 'ST-09'), {'ST-06': ([], ('no', st06)), 'ST-09': ([], ('no', st09))})


class TestMarcaDesconocida(_Borde):

    def test_no_afirma_que_falta(self):
        """R10-4: sin saber la marca no se sabe cómo escribe el NTP ni el registro."""
        lineas = ['!Current Configuration:', 'configure', 'hostname SW-RC3', 'sntp server 10.10.10.5', 'interface Gi1/0/1',
                  '   ip address 10.20.0.5 255.255.255.0', '!', 'end']
        def salen(marca):
            self.run_ = self.corrida({'x.txt': ['SW-RC3#show version'] + marca + ['SW-RC3#show running-config'] + lineas + ['SW-RC3#exit']})
            return self.salen('sw-rc3', 'MG-05', 'MG-06')
        nada = ([], ('no', 'the platform could not be identified'))
        self.assertEqual(salen(['Machine Description............... Dell EMC Networking Switch']), {'MG-05': nada, 'MG-06': nada})
        ios = salen(['Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)'])
        self.assertEqual(ios, {'MG-05': ([], SI), 'MG-06': (['logging'], SI)})   # el IOS sí se conoce
        # la de ISE no tiene plataforma, pero se conoce por su última línea: lo que le falta se sigue diciendo
        lineas[1], lineas[-1] = 'service sshd enable', 'icmp echo on'
        self.assertEqual(salen([])['MG-06'], (['logging'], SI))


if __name__ == '__main__':
    unittest.main()
