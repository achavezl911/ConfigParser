# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (COR-4): el estado de cada captura y una cobertura que lo respeta. Una salida cortada, vacía, con error
o que no se entiende nunca prueba que algo no está, y lo que sí se vio no se pierde. Solo muestras sintéticas."""

import contextlib
import io
import os
import re
import unittest
from unittest import mock

from motor import orquestador
from tests.netcap.test_fuentes import F, HERE, IOS, N, RECHAZOS, _Corridas
from netcap.salidas import html as salida_html, reportes  # noqa: E402

VERSION = {
    'nxos': 'Cisco Nexus Operating System (NX-OS) Software\n NXOS: version 9.3(8)\n  cisco Nexus9000 C93180YC-EX chassis',
    'os10': 'Dell SmartFabric OS10 Enterprise\nOS Version: 10.5.3.4\nSystem Type: S4148F-ON',
    'asa': 'Cisco Adaptive Security Appliance Software Version 9.12(4)',
    'ios': 'Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE (fc2)',
}


def cap(equipo, *salidas):
    """Captura de un equipo: (comando, salida) por cada salida, con su prompt, que también queda al final."""
    return ''.join('%s# %s\n%s\n' % (equipo, c, t.strip('\n')) if t else '%s# %s\n' % (equipo, c) for c, t in salidas) + equipo + '#\n'


def config_ios(*lineas):
    return '\n'.join(('Building configuration...', '', 'version 15.2', 'hostname lab-sw-84') + lineas + ('end',))


class _Casos(_Corridas):
    def estado(self, run, cmd):
        return [c['status'] for d in run.devices for c in d.commands if c['command'] == cmd]

    def salen(self, run, check):
        return sorted(o for c, o in self.hallazgos(run) if c == check)

    def parcial(self, run, check, *partes):
        """La verificación no quedó evaluada, y el motivo dice por qué."""
        ev, motivo = self.cobertura(run)[check]
        self.assertEqual(ev, 'no', motivo)
        for p in partes:
            self.assertIn(p, motivo)


class TestEstados(_Casos):
    ARP = ('Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n'
           'Internet  10.94.1.1               -   0011.2233.4455  ARPA   Vlan10\n'
           'Internet  10.94.1.5               3   0011.2233.4466  ARPA   Vlan10')

    def queda(self, salida, fin='lab-sw-84#\n', cmd='show ip arp'):
        run = self.corre('lab-sw-84#%s\n%s\n%s' % (cmd, salida, fin))
        return self.estado(run, cmd)[0], run

    def test_cada_estado(self):
        for salida, fin, estado in (
                (self.ARP, 'lab-sw-84#\n', 'parsed'),
                (self.ARP + '\n --More-- ', 'lab-sw-84#\n', 'truncated'),
                (self.ARP + '\n^C', 'lab-sw-84#\n', 'truncated'),
                (self.ARP, '', 'no_end'),
                ('% Authorization failed.', 'lab-sw-84#\n', 'source_error'),
                ('Permission denied', 'lab-sw-84#\n', 'source_error'),
                ('', 'lab-sw-84#\n', 'empty'),
                ('row=1 ip=10.94.1.5', 'lab-sw-84#\n', 'no_records'),
                (self.ARP.split('\n')[0], 'lab-sw-84#\n', 'parsed')):   # solo el encabezado: el equipo dice que no hay
            self.assertEqual(self.queda(salida, fin)[0], estado, (salida, fin))

    def test_un_lector_que_falla(self):
        with mock.patch('netcap.segmentacion.no_reconocida', side_effect=ValueError):
            estado, run = self.queda('x')
        self.assertEqual(estado, 'parser_error')
        self.assertEqual(F.sin_prueba(run.devices[0], 'arp'), F.PARTE + 'show ip arp: ' + F.INCOMPLETAS['parser_error'])

    def test_la_marca_a_media_salida_no_corta(self):
        lineas = self.ARP.split('\n')
        for marca in (' --More-- ', '<--- More --->', ' --More-- \x08\x08\x08\x08\x08\x08\x08\x08\x08\x08          '):
            self.assertEqual(self.queda('\n'.join(lineas[:2] + [marca] + lineas[2:]))[0], 'parsed', repr(marca))

    def test_una_configuracion_con_su_cierre_esta_entera(self):
        for cola, fin in (('\n --More-- ', 'lab-sw-84#\n'), ('', '')):
            estado, run = self.queda(config_ios('interface Vlan10') + cola, fin, 'show running-config')
            self.assertEqual((estado, run.devices[0].config_scope()), ('parsed', 'completa'), repr(cola))

    def test_un_mensaje_de_consola_no_es_un_error_ni_un_dato(self):
        aviso = '%LINK-3-UPDOWN: Interface GigabitEthernet1/0/9, changed state to down'
        self.assertEqual(self.queda(aviso + '\n' + self.ARP)[0], 'parsed')
        self.assertIn(self.queda(aviso)[0], ('parsed', 'empty'))   # vacía, si la limpieza lo quita

    def test_los_estados_nuevos_no_cambian_el_codigo(self):
        for salida, fin in ((self.ARP, ''), ('row=1 ip=10.94.1.5', 'lab-sw-84#\n')):
            self.assertEqual(self.queda(salida, fin)[1].exit_code, self.queda(self.ARP)[1].exit_code)


class TestCierre(_Casos):
    def test_nxos_y_os10_nunca_afirman_que_falta_una_linea(self):
        for so, cmd, primera in (('nxos', 'show running-config', '!Command: show running-config'),
                                 ('nxos', 'show running-config | exclude password', '!Command: show running-config'),
                                 ('os10', 'show running-configuration', '! Version 10.5.3.4'),
                                 ('os10', 'show running-configuration | except password', '! Version 10.5.3.4')):
            run = self.corre(cap('lab-sw-85', ('show version', VERSION[so]),
                                 (cmd, primera + '\nhostname lab-sw-85\ninterface vlan10\n no shutdown')))
            for check in ('MG-05', 'MG-06'):
                self.assertEqual(self.salen(run, check), [], so)
            self.parcial(run, 'MG-06', 'no end mark on this platform')

    def test_ise(self):
        cuerpo = ('Generating configuration...\n!\nhostname lab-ise-01\n!\nip domain-name lab.example\n!\nservice sshd enable\n!\n'
                  'logging loglevel 6\n!\ncdp timer 60\n')
        for final, evaluada in (('icmp echo on', 'yes'), ('cdp run GigabitEthernet0', 'no')):
            run = self.corre(cap('lab-ise-01/admin', ('show running-config', cuerpo + final)))
            self.assertEqual(self.cobertura(run)['MG-06'][0], evaluada, final)
            self.assertEqual(len(self.salen(run, 'MG-06')), 1 if evaluada == 'yes' else 0, final)

    def test_edgeos_se_juzga_por_el_ultimo_nodo_a_la_vista(self):
        nodos = ['set firewall all-ping enable', 'set interfaces ethernet eth0 address 10.94.0.1/24',
                 'set service gui https-port 443', 'set service ssh port 22', 'set system host-name lab-er-86',
                 'set system offload ipsec enable', 'set system time-zone UTC']
        final = {'MG-05': 'system ntp', 'MG-06': 'system syslog'}
        for n in range(3, len(nodos) + 1):
            run = self.corre('admin@lab-er-86:~$ show configuration commands\n%s\nadmin@lab-er-86:~$ exit\n' % '\n'.join(nodos[:n]))
            visto = ' '.join(nodos[n - 1].split()[1:3])
            for check, nodo in final.items():
                self.assertEqual(bool(self.salen(run, check)), visto > nodo, (check, visto))
                if visto <= nodo:
                    self.parcial(run, check, F.SIN_FINAL)

    def test_mg09_mira_las_interfaces(self):
        """Con las interfaces a la vista sale lo que expone la WAN; hasta que se ve algo tras 'service ssh', queda en parte."""
        nodos = ['set firewall name WAN_LOCAL default-action accept', 'set interfaces ethernet eth0 address 198.51.100.4/29',
                 'set interfaces ethernet eth0 firewall local name WAN_LOCAL', 'set service gui https-port 443', 'set service ssh port 22',
                 'set system time-zone UTC']
        for n in range(2, len(nodos) + 1):
            run = self.corre('admin@lab-er-86:~$ show configuration commands\n%s\nadmin@lab-er-86:~$ exit\n' % '\n'.join(nodos[:n]))
            for check, desde in (('MG-08', 3), ('MG-09', 5)):
                self.assertEqual(self.cobertura(run)[check], ('yes', 'evaluated') if n > desde else ('no', F.SIN_FINAL) if n < 4 else
                                 ('no', F.PARTE + 'show configuration commands: ' + F.SIN_FINAL), (check, n))
            self.assertEqual(self.salen(run, 'MG-09'), ['WAN_LOCAL default-action'] if n > 3 else [], n)
        # en EdgeOS no mira la tabla de rutas: que esté cortada no la deja en parte
        run = self.corre('admin@lab-er-86:~$ show configuration commands\n%s\nadmin@lab-er-86:~$ show ip route\nCodes: K - kernel route\n'
                         'C    *> 10.94.1.0/24 is directly connected, eth1\n--More--\nadmin@lab-er-86:~$ exit\n' % '\n'.join(nodos))
        self.assertEqual((self.estado(run, 'show ip route'), self.cobertura(run)['MG-09'][0]), (['truncated'], 'yes'))

    def test_mg09_sin_ver_los_puertos(self):
        """Cortada antes de 'service': los puertos de fábrica no se suponen; lo que no depende del puerto sale igual."""
        regla = 'set firewall name WAN_LOCAL rule %d '
        nodos = ['set firewall name WAN_LOCAL default-action drop'] + [
            (regla + x) % n for n, puerto in ((10, '22'), (20, '2222'), (30, '443'), (40, '')) for x in
            ('action accept', 'protocol tcp') + (('destination port ' + puerto,) if puerto else ())]
        nodos += ['set interfaces ethernet eth0 address 198.51.100.4/29', 'set interfaces ethernet eth0 firewall local name WAN_LOCAL',
                  'set protocols static route 0.0.0.0/0 next-hop 198.51.100.1']
        for mas, reglas, entera in (([], '40', False), (['gui http-port 80'], '40', False), (['gui https-port 443'], '30 40', False),
                                    (['snmp location LAB'], '30 40', False), (['ssh port 2222'], '20 30 40', False),
                                    (['ssh port 2222', 'system'], '20 30 40', True),
                                    (['ssh protocol-version v2', 'system'], '10 30 40', True)):
            lineas = nodos + ['set service ' + x if x != 'system' else 'set system time-zone UTC' for x in mas]
            run = self.corre('admin@lab-er-86:~$ show configuration commands\n%s\nadmin@lab-er-86:~$ exit\n' % '\n'.join(lineas))
            self.assertEqual(self.salen(run, 'MG-09'), ['WAN_LOCAL rule ' + x for x in reglas.split()], mas)
            self.assertEqual(self.cobertura(run)['MG-09'], ('yes', 'evaluated') if entera else
                             ('no', F.PARTE + 'show configuration commands: ' + F.SIN_FINAL), mas)

    def test_sin_prompt_detras_no_esta_entera(self):
        """Las que no escriben un cierre: si el archivo acaba ahí, no sirven ni para comparar capturas."""
        for antes, cmd, cuerpo in (
                ('lab-sw-85# show version\n%s\nlab-sw-85# ' % VERSION['os10'], 'show running-configuration',
                 '! Version 10.5.3.4\nhostname lab-sw-85\ninterface vlan10\n no shutdown'),
                ('[admin@lab-mt-88] > ', '/export', '# 2026-12-01 10:00:00 by RouterOS 7.11.2\n/system identity\nset name=lab-mt-88\n'
                                                    '/ip address\nadd address=10.94.0.1/24 interface=ether1'),
                ('admin@lab-er-86:~$ ', 'show configuration commands',
                 'set service ssh port 22\nset system host-name lab-er-86\nset system time-zone UTC')):
            for fin, estado, entera in (('\n' + antes.split('\n')[-1] + 'exit\n', 'parsed', True), ('\n', 'no_end', False)):
                run = self.corre(antes + cmd + '\n' + cuerpo + fin)
                self.assertEqual(self.estado(run, cmd), [estado], cmd)
                self.assertEqual([bool(cb['complete']) for d in run.devices
                                  for cb in d.config_blocks + d.export_config_blocks], [entera], (cmd, fin))
            self.assertEqual([o for c, o in self.hallazgos(run) if c in ('MG-05', 'MG-06')], [], cmd)

    def test_un_guion_con_un_solo_comando_reconocido(self):
        """Sin prompts, la última salida siempre es 'no_end': sus registros bastan para que el archivo sea de un equipo."""
        texto = 'show version\n%% Authorization failed.\nshow clock\n%% Authorization failed.\nshow vlan brief\n%s\n' % '\n'.join(
            IOS.split('show vlan brief\n')[1].split('\n')[:4])
        d = os.path.join(self.work, 'guion')
        os.makedirs(d)
        with open(os.path.join(d, 'lab-sw-89.txt'), 'w', encoding='utf-8', newline='') as fh:
            fh.write(texto)
        with mock.patch('netcap.pipeline.write_outputs'):
            run = N.run_pipeline(N.Options([d], os.path.join(d, 'out'), quiet=True, run_time=N.SELFTEST_RUN_TIME))
        self.assertEqual([d.device_id for d in run.devices], ['lab-sw-89'])
        self.assertEqual(self.estado(run, 'show vlan brief'), ['no_end'])

    def test_una_regla_a_medias_de_un_xml_cortado_no_es_any(self):
        regla = ('<rule>\n<type>pass</type>\n<interface>wan</interface>\n<ipprotocol>inet</ipprotocol>\n'
                 '<source><any></any></source>\n<destination><address>10.94.0.10</address></destination>\n'
                 '<descr><![CDATA[%s]]></descr>\n</rule>')
        xml = '\n'.join(['<?xml version="1.0"?>', '<pfsense>', '<version>23.3</version>', '<system><hostname>lab-pf-87</hostname></system>',
                         '<interfaces><wan><if>em0</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan></interfaces>', '<filter>',
                         regla % 'uno', regla % 'dos', '</filter>', '</pfsense>'])
        entero = self.corre('[2.7.2-RELEASE][admin@lab-pf-87.lab.example]/root: cat /cf/conf/config.xml\n%s\n'
                            '[2.7.2-RELEASE][admin@lab-pf-87.lab.example]/root: exit\n' % xml)
        self.assertEqual(entero.devices[0].config_scope(), 'completa')
        lineas = xml.split('\n')
        ini = [i for i, x in enumerate(lineas) if x == '<rule>'][1]
        for corte in range(ini + 1, ini + regla.count('\n') + 1):
            run = self.corre('[2.7.2-RELEASE][admin@lab-pf-87.lab.example]/root: cat /cf/conf/config.xml\n%s\n'
                             '[2.7.2-RELEASE][admin@lab-pf-87.lab.example]/root: exit\n' % '\n'.join(lineas[:corte]))
            self.assertEqual(self.estado(run, 'cat /cf/conf/config.xml'), ['truncated'])
            self.assertEqual(self.hallazgos(run) - self.hallazgos(entero), set(), lineas[corte - 1])

    def test_la_configuracion_corta_no_reemplaza_a_la_larga(self):
        larga = ['!Command: show running-config', 'version 9.3(8)', 'hostname lab-sw-85', 'feature telnet',
                 'interface Vlan10', '  no shutdown', 'line vty', '  exec-timeout 5']
        for orden in (1, -1):
            dos = [('show running-config', '\n'.join(larga)), ('show running-config', '\n'.join(larga[:4]))][::orden]
            run = self.corre(*[cap('lab-sw-85', ('show version', VERSION['nxos']), x) for x in dos])
            self.assertIn('exec-timeout 5', ' '.join(run.devices[0].latest_full_config()['body']), orden)


class TestAusencia(_Casos):
    """Una respuesta entera que dice que no hay registros prueba la ausencia: el hallazgo tiene que salir."""

    # Lector que declara un VACIO -> (plataforma, comando, respuesta sin registros). Uno nuevo sin su muestra falla
    VACIAS = {
        'parse_crypto_isakmp_sa': ('ios', 'show crypto isakmp sa', 'IPv4 Crypto ISAKMP SA\ndst   src   state   conn-id status\n\n'
                                                                   'IPv6 Crypto ISAKMP SA'),
        'parse_crypto_ikev2_sa': ('ios', 'show crypto ikev2 sa', ' IPv4 Crypto IKEv2  SA\n\n IPv6 Crypto IKEv2  SA'),
        'parse_crypto_session': ('ios', 'show crypto session', 'Crypto session current status\n\nInterface: GigabitEthernet0/0\n'
                                                               'Session status: DOWN\nPeer: 198.51.100.10 port 500\n'
                                                               '  IPSEC FLOW: permit ip 10.94.0.0/255.255.0.0 10.95.0.0/255.255.0.0\n'
                                                               '        Active SAs: 0, origin: crypto map'),
        'parse_crypto_ipsec_sa': ('ios', 'show crypto ipsec sa', 'interface: GigabitEthernet0/0\n    Crypto map tag: CM10, local addr '
                                                                 '198.51.100.1'),
        'parse_edgeos_ipsec_sa': ('edgeos', 'show vpn ipsec sa', 'Security Associations (0 up, 0 connecting):\n  none'),
        'parse_ntp': ('ios', 'show ntp associations', 'NTP polling server every 64 seconds\ntime server re-starting 1'),
        'parse_ros_ntp': ('routeros', '/system ntp client print', 'enabled: no\nprimary-ntp: 0.0.0.0\nsecondary-ntp: 0.0.0.0'),
        'parse_aireos_time': ('aireos', 'show time', 'Time............................ Thu Mar  5 10:00:00 2026\n'
                                                  'NTP Polling Interval......................... 3600'),
        'parse_bgp_summary': ('ios', 'show ip bgp summary', 'BGP router identifier 10.94.0.1, local AS number 65001\n'
                                                            'BGP table version is 1, main routing table version 1\n'
                                                            'Neighbor        V    AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd'),
        'parse_ospf_neighbors': ('ios', 'show ip ospf neighbor', 'OSPF Process ID 1 VRF default\nTotal number of neighbors: 0'),
        'parse_asa_access_list': ('asa', 'show access-list', 'access-list cached ACL log flows: total 0, denied 0 (deny-flow-max 4096)\n'
                                                             '            alert-interval 300'),
        'parse_asa_nat_detail': ('asa', 'show nat detail', 'Manual NAT Policies (Section 1)\nAuto NAT Policies (Section 2)'),
        'parse_cisco_routes': ('ios', 'show ip route', 'Default gateway is 10.94.1.254\n\nHost               Gateway           Last Use    '
                                                       'Total Uses  Interface\nICMP redirect cache is empty'),
    }
    # Otras formas del mismo lector
    MAS_VACIAS = [('parse_crypto_session', ('ios', 'show crypto session brief', (
        'Status: A- Active, U - Up, D - Down, I - Idle, S - Standby, N - Negotiating\n        K - No IKE\nivrf = (none)\n'
        '           Peer      I/F          Username            Group/Phase1_id      Uptime    Status')))]

    def corre_vacia(self, so, cmd, texto):
        prompt = {'edgeos': 'admin@lab-er-88:~$ ', 'routeros': '[admin@lab-mt-88] > ', 'aireos': '(Cisco Controller) >'}.get(so, 'lab-sw-88# ')
        antes = '%sshow version\n%s\n' % (prompt, VERSION[so]) if so in VERSION else ''
        run = self.corre('%s%s%s\n%s\n%sexit\n' % (antes, prompt, cmd, texto, prompt))
        return self.estado(run, cmd), [c['parser'] for d in run.devices for c in d.commands if c['command'] == cmd]

    def test_cada_vacio_declarado(self):
        self.assertEqual(set(self.VACIAS), set(F.VACIO))
        for lector, (so, cmd, texto) in sorted(self.VACIAS.items()) + self.MAS_VACIAS:
            self.assertEqual(self.corre_vacia(so, cmd, texto), (['parsed'], [lector]))

    def test_sin_su_declaracion_no_se_reconoceria(self):
        """Que las muestras de arriba dependan de la regla: sin ella, las que traen cifras quedan 'no_records'."""
        with mock.patch.object(F, '_VACIO_RE', {}):
            for lector, (so, cmd, texto) in sorted(self.VACIAS.items()) + self.MAS_VACIAS:
                if any(F.trae_datos('', t) for t in texto.split('\n')):
                    self.assertTrue(F.no_reconocida(lector, cmd, list(enumerate(texto.split('\n')))), lector)

    def test_el_hallazgo_sale(self):
        cripto = config_ios('crypto map CM 10 ipsec-isakmp', ' set peer 198.51.100.10')
        isakmp = self.VACIAS['parse_crypto_isakmp_sa'][1:]
        for lector, (_so, cmd, texto) in sorted(self.VACIAS.items()) + self.MAS_VACIAS:
            if lector in F.FAMILIAS['sa'] and _so == 'ios':
                for otras in ([], [isakmp]):
                    run = self.corre(cap('lab-sw-84', ('show running-config', cripto), (cmd, texto), *otras))
                    self.assertEqual((self.salen(run, 'ST-06'), self.cobertura(run)['ST-06'][0]), (['198.51.100.10'], 'yes'), cmd)
        ruta = config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', 'ip route 10.95.0.0 255.255.0.0 10.94.1.77')
        run = self.corre(cap('lab-sw-84', ('show running-config', ruta), ('show ip arp', TestEstados.ARP)))
        self.assertEqual(len(self.salen(run, 'RT-01')), 1)
        run = self.corre(cap('lab-sw-84', ('show ntp associations', '%NTP is not enabled.')))
        self.assertEqual(len(self.salen(run, 'MG-05')), 1)


    def test_la_tabla_de_un_switch_sin_enrutamiento(self):
        conf = ('show running-config', config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', 'ip default-gateway 10.94.1.254'))
        con = self.corre(cap('lab-sw-84', conf, self.VACIAS['parse_cisco_routes'][1:]))
        self.assertEqual(self.cobertura(con), self.cobertura(self.corre(cap('lab-sw-84', conf))))


class TestNoAdmitido(_Casos):
    """Un comando que el equipo no tiene no es una lectura que falló: la cobertura queda como si no se hubiera pedido."""
    BRIEF = ('Interface              IP-Address      OK? Method Status                Protocol\n'
             'Vlan10                 10.94.1.1       YES NVRAM  up                    up')
    CONF = ('show running-config', config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0'))

    def pide(self, run):
        return [r['command'] for r in N.missing_command_rows(run, run.devices, run.tables)]

    def test_no_cambia_la_cobertura_ni_se_pide_otra_vez(self):
        base = self.corre(cap('lab-sw-84', self.CONF, ('show ip interface brief', self.BRIEF)))
        familias = set(p for v in F.FAMILIAS.values() for p in v) - set(F.CONFIG + ('parse_ip_int_brief',))
        cmds = [c for c, _w, _r in N.COMMAND_CATALOG['cisco_ios'] if N.find_parser('cisco', c)[0].__name__ in familias]
        cmds += ['show crypto ikev1 sa', 'show ip bgp neighbors']   # los demás de IPsec ya están en el catálogo
        self.assertGreater(len(cmds), 9)
        for i, rechazo in enumerate(RECHAZOS):
            uno = [cmds[i % len(cmds)]] if i else cmds   # el primero, con todos a la vez
            run = self.corre(cap('lab-sw-84', self.CONF, ('show ip interface brief', self.BRIEF), *[(c, rechazo) for c in uno]))
            self.assertEqual([self.estado(run, c) for c in uno], [['source_error']] * len(uno), rechazo)
            self.assertEqual(self.cobertura(run), self.cobertura(base), rechazo)
            self.assertEqual(self.pide(run), [c for c in self.pide(base) if c not in uno], rechazo)

    def test_en_modo_usuario_se_sigue_pidiendo(self):
        """'equipo>' rechaza así también los comandos que sí tiene."""
        texto = cap('lab-sw-84', ('show version', VERSION['ios']), ('show ip arp', RECHAZOS[0]))
        pide = self.pide(self.corre(texto))
        self.assertEqual(sorted(set(self.pide(self.corre(texto.replace('#', '>')))) - set(pide)), ['show ip arp'])
        self.assertIn('show ip route', pide)

    def test_se_sigue_pidiendo_lo_que_el_equipo_si_tiene(self):
        """Un rechazo por cómo se tecleó, por falta de privilegio o de una función configurada no dice que no lo tenga."""
        for rechazo in RECHAZOS:
            pide = self.pide(self.corre(cap('lab-sw-84', self.CONF, ('sh i a', rechazo))))
            self.assertEqual('show ip arp' in pide, 'mbiguous' in rechazo or 'ncomplete' in rechazo, rechazo)
        version, conf = ('show version', VERSION['ios']), next(c for c, _w, _r in N.COMMAND_CATALOG['cisco_ios'] if c.startswith('show run'))
        pide = self.pide(self.corre(cap('lab-sw-84', version, (conf, RECHAZOS[0]), ('show ip arp', RECHAZOS[0]))))
        self.assertLessEqual({conf, 'show ip arp'}, set(pide))
        for antes, cuenta in ((('show running-config', config_ios()), False), (('show running-config', config_ios('router bgp 65010')), True),
                              (version, True)):   # sin configuración no se sabe si usa BGP
            run = self.corre(cap('lab-sw-84', antes, ('show ip bgp summary', RECHAZOS[0]), ('show ip ospf neighbor', TestFiltro.OSPF)))
            self.assertEqual('show ip bgp summary' in self.pide(run), cuenta)
            self.assertEqual(self.cobertura(run)['ST-01'], ('no', F.PARTE + 'show ip bgp summary: answered with an error') if cuenta else
                             ('yes', 'evaluated'))
            self.assertEqual(self.salen(run, 'ST-01'), ['10.94.2.8'])

    def test_st03(self):
        brief, estado = ('show ip interface brief', self.BRIEF), 'show interfaces status'
        no_hay = self.cobertura(self.corre(cap('lab-sw-84', self.CONF)))['ST-03']
        self.assertEqual(no_hay, ('no', 'no interface status'))
        for salidas, sale in (((brief, (estado, RECHAZOS[0])), ('yes', 'evaluated')), (((estado, RECHAZOS[0]),), no_hay),
                              ((brief, (estado, '% Authorization failed.')), ('no', F.PARTE + estado + ': answered with an error')),
                              (((estado, '% Authorization failed.'),), no_hay), (((estado, ''),), no_hay)):
            self.assertEqual(self.cobertura(self.corre(cap('lab-sw-84', self.CONF, *salidas)))['ST-03'], sale, salidas)

    def test_solo_una_salida_de_sa_rechazada(self):
        """Sin ninguna otra salida de SA no se sabe nada del par: ni hallazgo ni evaluada."""
        run = self.corre(cap('lab-sw-84', ('show running-config', config_ios('crypto map CM 10 ipsec-isakmp', ' set peer 198.51.100.10')),
                             ('show crypto ikev2 sa', RECHAZOS[0])))
        self.assertEqual(self.salen(run, 'ST-06'), [])
        self.parcial(run, 'ST-06', 'no SA output')


class TestCtrlC(_Casos):
    """Ctrl-C detiene lo que se está escribiendo: en una salida la corta; en el prompt, la anterior ya había terminado."""
    ARP = TestEstados.ARP
    PROMPTS = (('lab-sw-84#', 'show ip arp', ARP), ('lab-sw-84>', 'show ip arp', ARP), ('lab-fw-89/act# ', 'show arp',
                '\tinside 10.94.1.5 0011.2233.4455 12'),
               ('admin@lab-er-86:~$ ', 'show arp', 'Address                  HWtype  HWaddress           Flags Mask            Iface\n'
                                                   '10.94.1.9                ether   00:11:22:33:44:55   C                     eth1'),
               ('[admin@lab-mt-88] > ', '/ip arp print',
                ' #   ADDRESS         MAC-ADDRESS       INTERFACE\n 0 D 10.94.1.9       00:11:22:33:44:55 ether1'),
               ('[2.7.2-RELEASE][admin@lab-pf-82.lab.example]/root: ', 'arp -an',
                '? (10.94.1.9) at 00:11:22:33:44:55 on igb1 expires in 1 seconds [ethernet]'))

    def test_en_el_prompt(self):
        for prompt, cmd, salida in self.PROMPTS:
            antes = '%s%s\n%s\n' % (prompt, cmd, salida)
            base = self.corre(antes + prompt + 'exit\n')
            self.assertEqual(self.estado(base, cmd), ['parsed'], cmd)
            for tecleado in ('^C', '^C^C', '^Z', cmd + '^C', cmd[:-2] + '^C'):
                run = self.corre('%s%s%s\n%sexit\n' % (antes, prompt, tecleado, prompt))
                self.assertEqual((self.estado(run, cmd), run.exit_code), (['parsed'], base.exit_code), (prompt, tecleado))
                self.assertEqual((self.hallazgos(run), self.cobertura(run)), (self.hallazgos(base), self.cobertura(base)), (prompt, tecleado))
                self.assertEqual(self.estado(run, tecleado), ['control'] if tecleado[0] != '^' else [], (prompt, tecleado))
            for corte in ('^C\n', '\n^C\n'):
                run = self.corre('%s%s%sexit\n' % (antes[:-1], corte, prompt))
                self.assertEqual(self.estado(run, cmd), ['truncated'], (prompt, corte))

    def test_al_salir_del_modo_configuracion(self):
        texto = 'lab-sw-84#show ip arp\n%s\n%slab-sw-84#exit\n'
        base = self.corre(texto % (self.ARP, ''))
        run = self.corre(texto % (self.ARP, 'lab-sw-84#conf t\nlab-sw-84(config)#^Z\n'))
        self.assertEqual((self.estado(run, 'show ip arp'), run.exit_code), (['parsed'], base.exit_code))
        # lo que se teclea en ese modo no cambia: el delimitador de un banner no es un Ctrl-C
        run = self.corre(texto % (self.ARP, 'lab-sw-84(config)#banner motd ^C\nsolo personal autorizado\n^C\n'))
        self.assertEqual([c['status'] for d in run.devices for c in d.commands], ['parsed', 'control', 'control'])


class TestFiltro(_Casos):
    """Una salida de operación pedida con filtro no dice lo que quitó: la verificación queda en parte y lo que se ve, se queda."""
    ESTADO = ('Port      Name               Status       Vlan       Duplex  Speed Type\n'
              'Gi0/1     UP                 connected    10         a-full  a-1000 10/100/1000BaseTX\n'
              'Gi0/2     CAM                err-disabled 10           auto   auto 10/100/1000BaseTX')
    OSPF = ('Neighbor ID     Pri   State           Dead Time   Address         Interface\n'
            '10.94.2.9         1   FULL/DR         00:00:35    10.94.2.9       GigabitEthernet0/0\n'
            '10.94.2.8         1   EXSTART/DR      00:00:35    10.94.2.8       GigabitEthernet0/0')
    ACL = ('access-list IN; 2 elements; name hash: 0x1\n'
           'access-list IN line 1 extended permit tcp any host 10.94.1.5 eq https (hitcnt=5) 0x2\n'
           'access-list IN line 2 extended permit ip any any (hitcnt=5) 0x3')

    def test_no_queda_evaluada(self):
        casos = (('ios', 'show interfaces status', self.ESTADO, 'connected', 'err-disabled', ('ST-03',)),
                 ('ios', 'show ip ospf neighbor', self.OSPF, 'FULL', 'EXSTART', ('ST-01',)),
                 ('asa', 'show access-list', self.ACL, 'https', '0x3', ('FW-01', 'FW-02', 'FW-04', 'FW-10')))
        for so, cmd, texto, bueno, malo, checks in casos:
            entera = (cmd, texto)
            base = self.corre(cap('lab-sw-84', ('show version', VERSION[so]), entera))
            esperados = dict((c, self.salen(base, c)) for c in checks)
            self.assertTrue(any(esperados.values()), cmd)

            def con(filtro, *mas):
                lineas = [t for t in texto.split('\n') if (filtro.split()[1] in t) == (filtro[0] == 'i')]
                return self.corre(cap('lab-sw-84', ('show version', VERSION[so]), ('%s | %s' % (cmd, filtro), '\n'.join(lineas)), *mas))
            for filtro, ve in (('include ' + bueno, bueno), ('exclude ' + malo, bueno), ('include ' + malo, malo)):
                run = con(filtro)
                if not run.devices[0].commands[1]['records']:   # sin su encabezado la tabla no se lee: es como no tenerla
                    self.assertEqual([self.cobertura(run)[c][0] for c in checks], ['no'] * len(checks), filtro)
                    continue
                for check in checks:
                    self.assertEqual(self.cobertura(run)[check], ('no', F.PARTE + cmd + ': ' + F.FILTRADA), (check, filtro))
                    if ve == malo:
                        self.assertEqual(self.salen(run, check), esperados[check], (check, filtro))
                self.assertIn('%s: capture it again\n%s\n' % (F.FILTRADA, cmd), N.missing_commands_text(run, run.devices, run.tables))
                completo = con(filtro, entera)
                for check in checks:
                    self.assertEqual((self.cobertura(completo)[check], self.salen(completo, check)),
                                     (self.cobertura(base)[check], esperados[check]), (check, filtro))
            for etapa in N._NEUTRAL_STAGES:   # las que solo evitan el paginador no quitan nada
                run = self.corre(cap('lab-sw-84', ('show version', VERSION[so]), ('%s | %s' % (cmd, etapa), texto)))
                self.assertEqual([self.cobertura(run)[c] for c in checks], [self.cobertura(base)[c] for c in checks], etapa)

    def test_un_filtro_no_dice_que_el_formato_es_otro(self):
        """De unas líneas sueltas no sale ningún registro; con otra salida entera es como no haberlas pedido."""
        errores = ('show interfaces | include errors', '     3 input errors, 2 CRC, 0 frame, 0 overrun, 0 ignored')
        run = self.corre(cap('lab-sw-84', ('show ip interface brief', TestNoAdmitido.BRIEF), errores))
        self.assertEqual((self.estado(run, errores[0]), self.cobertura(run)['ST-03'][0]), (['parsed'], 'yes'))
        self.assertEqual(self.estado(self.corre(cap('lab-sw-84', (errores[0].split(' |')[0], errores[1]))), 'show interfaces'), ['no_records'])

    def test_junto_a_otra_entera_de_su_familia(self):
        """La entera es de otra VRF, otra VLAN u otra versión de IKE: lo que falta en la filtrada no se da por ausente."""
        arp = TestEstados.ARP + '\nInternet  10.94.1.77              3   0011.2233.4477  ARPA   Vlan10'
        vlans = 'VLAN Name                             Status    Ports\n---- -------------------------------- --------- ------\n%s'
        ike = 'IPv4 Crypto ISAKMP SA\ndst             src             state          conn-id status\n%s'
        sa = '198.51.100.%s   198.51.100.2    QM_IDLE           100%s ACTIVE'
        ike2 = (' IPv4 Crypto IKEv2  SA\n\nTunnel-id Local                 Remote                fvrf/ivrf            Status\n'
                '1         198.51.100.2/500      198.51.100.77/500     none/none            READY')
        casos = (
            ('RT-01', ('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', 'ip route 10.99.0.0 255.255.0.0 10.94.1.77'),
             ('show ip arp vrf CAM', arp.replace('10.94.1', '10.95.1')), 'show ip arp', arp, 'show ip arp | include 1.5 '),
            ('ST-06', ('crypto map CM 10 ipsec-isakmp', ' set peer 198.51.100.10', 'crypto map CM 20 ipsec-isakmp', ' set peer 198.51.100.20'),
             ('show crypto ikev2 sa', ike2), 'show crypto isakmp sa', ike % (sa % (10, 1) + '\n' + sa % (20, 2)),
             'show crypto isakmp sa | include 100.10'),
            ('L2-01', ('interface GigabitEthernet0/2', ' switchport mode access', ' switchport access vlan 20'),
             ('show vlan id 10', vlans % '10   CAM                              active    Gi0/1'), 'show vlan brief',
             vlans % '10   CAM                              active    Gi0/1\n20   PLC                              active    Gi0/2',
             'show vlan brief | include CAM'))
        ike = '%d peer%s with IKE up and no IPsec SA seen: capture show crypto ipsec sa'   # 1.8.0 (rc4): IKE solo no prueba el túnel
        for check, conf, otra, cmd, texto, filtrado in casos:
            sola = check == 'ST-06'
            antes = (('show running-config', config_ios(*conf)), otra)
            base = self.corre(cap('lab-sw-84', *antes + ((cmd, texto),)))
            self.assertEqual((self.salen(base, check), self.cobertura(base)[check]),
                             ([], ('no', F.PARTE + ike % (2, 's')) if sola else ('yes', 'evaluated')), check)
            visto = '\n'.join(t for t in texto.split('\n') if filtrado.split('include ')[1].strip() in t)
            run = self.corre(cap('lab-sw-84', *antes + ((filtrado, visto),)))
            self.assertEqual((self.salen(run, check), self.cobertura(run)[check]),
                             ([], ('no', F.PARTE + cmd + ': ' + F.FILTRADA + ('; ' + ike % (1, '') if sola else ''))), check)

    def test_en_routeros_se_filtra_con_where(self):
        _p, cmd, tabla = [x for x in TestCtrlC.PROMPTS if x[0].startswith('[admin@lab-mt')][0]
        for mas, motivo in (('', ''), (' detail', ''), (' where interface=ether1', F.PARTE + cmd + ': ' + F.FILTRADA)):
            run = self.corre('[admin@lab-mt-88] > %s%s\n%s\n[admin@lab-mt-88] > /quit\n' % (cmd, mas, tabla))
            self.assertEqual((self.estado(run, cmd + mas), F.sin_prueba(run.devices[0], 'arp')), (['parsed'], motivo), mas)

    def test_edgeos_con_la_configuracion_filtrada(self):
        """FW-07 y FW-08 leen el NAT de la configuración: la parte que pasó el filtro no dice lo que hay en la otra."""
        nodos = ['set interfaces ethernet eth0 address 198.51.100.4/29', 'set service nat rule 10 destination port 8080',
                 'set service nat rule 10 inbound-interface eth0', 'set service nat rule 10 inside-address address 10.94.0.9',
                 'set service nat rule 10 type destination', 'set service nat rule 5010 outbound-interface eth0',
                 'set service nat rule 5010 type masquerade', 'set service ssh port 22', 'set system time-zone UTC']
        cmd = 'show configuration commands'

        def con(filtro, ve):
            return self.corre('admin@lab-er-86:~$ %s%s\n%s\nadmin@lab-er-86:~$ exit\n' % (cmd, filtro, '\n'.join(n for n in nodos if ve in n)))
        self.assertEqual(self.cobertura(con('', ''))['FW-07'], ('yes', 'evaluated'))
        for filtro in ('5010', 'service'):
            run = con(' | match ' + filtro, filtro)
            for check in ('FW-07', 'FW-08'):
                self.parcial(run, check, F.PARTE + cmd + ': ' + F.FILTRADA)


class TestRegresiones(_Casos):
    """Lo que el prototipo empeoraba (D-121, D-138, D-62)."""
    SESION = ('Crypto session current status\n\nInterface: GigabitEthernet0/0\nSession status: UP-ACTIVE\nPeer: 198.51.100.9 port 500\n'
              '  IKEv1 SA: local 203.0.113.2/500 remote 198.51.100.9/500 Active\n        Active SAs: 2, origin: crypto map\n\n'
              'Interface: GigabitEthernet0/0\nSession status: DOWN\nPeer: 198.51.100.10 port 500\n'
              '        Active SAs: 0, origin: crypto map')
    BREVE = ('Status: A- Active, U - Up, D - Down, I - Idle, S - Standby, N - Negotiating\n        K - No IKE\nivrf = (none)\n'
             '           Peer      I/F           Username           Group/Phase1_id  Uptime Status\n'
             '   198.51.100.9      Gi0/0                              198.51.100.9 00:10:00     UA\n'
             '  198.51.100.10      Gi0/0                                                          D')
    ISAKMP = ('IPv4 Crypto ISAKMP SA\ndst             src             state          conn-id status\n'
              '198.51.100.9    203.0.113.2     QM_IDLE           1001 ACTIVE')

    def test_capturar_de_mas_no_quita_el_par_caido(self):
        conf = ('show running-config', config_ios('crypto map CM 10 ipsec-isakmp', ' set peer 198.51.100.9',
                                                  'crypto map CM 20 ipsec-isakmp', ' set peer 198.51.100.10'))
        isa = ('show crypto isakmp sa', self.ISAKMP)
        for mas in ([], [('show crypto session', self.SESION)], [('show crypto session brief', self.BREVE)],
                    [('show crypto session', '% Authorization failed.')]):   # con error, el aviso; el hallazgo se queda
            for orden in (1, -1):
                run = self.corre(cap('lab-sw-84', conf, *([isa] + mas)[::orden]))
                self.assertEqual(self.salen(run, 'ST-06'), ['198.51.100.10'], (mas, orden))
                self.assertEqual(self.cobertura(run)['ST-06'][0], 'no' if not mas or mas[0][1][0] == '%' else 'yes', (mas, orden))   # solo IKE: en parte
        # un par que una salida muestra caído no depende de lo que le falte a otra
        cortada = (isa[0], self.ISAKMP + '\n --More-- ')
        run = self.corre(cap('lab-sw-84', conf, ('show crypto session', self.SESION), cortada))
        self.assertEqual(self.salen(run, 'ST-06'), ['198.51.100.10'])
        self.parcial(run, 'ST-06', 'show crypto isakmp sa: cut')
        self.assertEqual(self.salen(self.corre(cap('lab-sw-84', conf, cortada)), 'ST-06'), [])
        for cmd, texto in (('show crypto session', self.SESION), ('show crypto session brief', self.BREVE)):
            run = self.corre(cap('lab-sw-84', conf, (cmd, texto)))
            self.assertEqual((self.estado(run, cmd), self.salen(run, 'ST-06')), (['parsed'], ['198.51.100.10']), cmd)

    INTERFACES = ('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', 'interface Vlan20', ' ip address 10.94.2.1 255.255.255.0')
    TABLA = ('Codes: L - local, C - connected, S - static\n\nS*    0.0.0.0/0 [1/0] via 10.94.1.254\n'
             'C        10.94.1.0/24 is directly connected, Vlan10\nC        10.94.2.0/24 is directly connected, Vlan20')
    VECINOS = ('Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n'
               'Internet  10.94.1.254             3   0011.2233.4455  ARPA   Vlan10')

    def rt01(self, conf, *mas):
        return self.salen(self.corre(cap('lab-sw-84', ('show running-config', config_ios(*conf)), ('show ip arp', self.VECINOS), *mas)),
                          'RT-01')

    def test_una_ruta_que_no_esta_en_uso_no_sale(self):
        primaria, tabla = 'ip route 0.0.0.0 0.0.0.0 10.94.1.254', ('show ip route', self.TABLA)
        self.assertEqual(self.rt01(self.INTERFACES + (primaria, 'ip route 0.0.0.0 0.0.0.0 10.94.2.254 250'), tabla), [])
        apagada = self.INTERFACES + (' shutdown', primaria, 'ip route 10.95.0.0 255.255.0.0 10.94.2.250')
        self.assertEqual(self.rt01(apagada, tabla), [])
        # la tabla se ve entera y sin ninguna estática: la de la configuración es de respaldo de una dinámica
        ospf = ('show ip route', self.TABLA.replace('S*    0.0.0.0/0 [1/0]', 'O*E2  0.0.0.0/0 [110/1]'))
        self.assertEqual(self.rt01(self.INTERFACES + ('ip route 0.0.0.0 0.0.0.0 10.94.2.254 250',), ospf), [])
        self.assertEqual(self.rt01(apagada), [])

    def test_solo_suma_las_de_otra_vrf(self):
        conf = self.INTERFACES[:2] + ('interface Vlan20', ' ip vrf forwarding OT', ' ip address 10.94.2.1 255.255.255.0',
                                      'ip route 0.0.0.0 0.0.0.0 10.94.1.254', 'ip route vrf OT 10.95.0.0 255.255.0.0 10.94.2.250')
        vecinos = ('show ip arp vrf OT', self.VECINOS.replace('10.94.1.254 ', '10.94.2.1   ').replace('Vlan10', 'Vlan20'))
        self.assertEqual(self.rt01(conf, ('show ip route', self.TABLA.rsplit('\n', 1)[0]), vecinos), ['10.94.2.250'])

    def test_lo_que_evita_el_paginador_no_es_un_filtro(self):
        nx = {'show ip interface brief': 'IP Interface Status for VRF "default"(1)\nInterface            IP Address      Interface Status\n'
                                         'Vlan99               10.94.1.2       protocol-up/link-up/admin-up',
              'show ip route': '10.95.0.0/16, ubest/mbest: 1/0\n    *via 10.94.1.77, Vlan99, [1/0], 5w2d, static\n'
                               '10.94.1.0/24, ubest/mbest: 1/0, attached\n    *via 10.94.1.2, Vlan99, [0/0], 5w2d, direct',
              'show ip arp': 'IP ARP Table for context default\nTotal number of entries: 1\n'
                             'Address         Age       MAC Address     Interface\n10.94.1.1       00:12:11  0011.2233.4455  Vlan99'}
        vlan = ('Codes: * - Default VLAN\nQ: A - Access (Untagged), T - Tagged\n    NUM    Status    Description                     Q Ports\n'
                '*   1      Active                                    A Eth1/1/1\n    10     Active    USERS                           T Eth1/1/4')
        trunk = ('! Version 10.5.3.4\nhostname lab-sw-85\n!\ninterface ethernet1/1/4\n no shutdown\n switchport mode trunk\n'
                 ' switchport trunk allowed vlan 10,77')
        for etapa in ('',) + tuple(' | ' + x for x in N._NEUTRAL_STAGES):
            run = self.corre(cap('lab-sw-85', ('show version', VERSION['nxos']), *[(c + etapa, t) for c, t in sorted(nx.items())]))
            self.assertEqual((len(self.salen(run, 'RT-01')), self.cobertura(run)['RT-01'][0]), (1, 'yes'), etapa)
            run = self.corre(cap('lab-sw-85', ('show version', VERSION['os10']), ('show running-configuration' + etapa, trunk),
                                 ('show vlan' + etapa, vlan)))
            self.assertEqual((len(self.salen(run, 'L2-01')), self.cobertura(run)['L2-01'][0]), (1, 'yes'), etapa)
        # con un filtro de verdad no se puede saber, y se dice
        run = self.corre(cap('lab-sw-85', ('show version', VERSION['nxos']), ('show ip route', nx['show ip route']),
                             ('show ip interface brief', nx['show ip interface brief']),
                             ('show ip arp | include 0011', nx['show ip arp'])))
        self.assertEqual(self.salen(run, 'RT-01'), [])
        self.parcial(run, 'RT-01', 'show ip arp: ' + F.FILTRADA)

    def test_las_etapas_neutras(self):
        self.assertLessEqual({'no-more', 'cat'}, set(N._NEUTRAL_STAGES))   # las pruebas de abajo recorren esa lista

    def test_edgeos_con_cat(self):
        conf = '\n'.join(('set firewall name SIN_USO default-action drop', 'set interfaces ethernet eth0 address 10.94.0.1/24',
                          'set service ssh port 22', 'set system host-name lab-er-86', 'set system time-zone UTC'))
        base = None
        for etapa in ('',) + tuple(' | ' + x for x in N._NEUTRAL_STAGES):
            run = self.corre('admin@lab-er-86:~$ show configuration commands%s\n%s\nadmin@lab-er-86:~$ exit\n' % (etapa, conf))
            base = base or self.hallazgos(run)
            self.assertIn('MG-08', set(c for c, _o in base))
            self.assertEqual(self.hallazgos(run), base, etapa)
        # un Ctrl-C a media configuración no la deja entera
        for corte in ('\n^C', '^C'):
            run = self.corre('admin@lab-er-86:~$ show configuration commands\n%s%s\nadmin@lab-er-86:~$ exit\n' % (conf, corte))
            self.assertEqual(self.estado(run, 'show configuration commands'), ['truncated'], repr(corte))
            self.parcial(run, 'MG-06', 'show configuration commands: cut')


class TestSalidasIncompletas(_Casos):
    def test_vlan_brief(self):
        """La VLAN que no se ve en una lista cortada puede estar en lo que falta."""
        self.assertEqual(self.salen(self.corre(IOS), 'L2-01'), ['GigabitEthernet1/0/1'])
        run = self.corre(IOS.replace('10   USERS                            active    Gi1/0/8', ' --More-- '))
        self.assertEqual(self.salen(run, 'L2-01'), [])
        self.parcial(run, 'L2-01', 'show vlan brief: cut')

    def test_carp(self):
        """'MASTER on all VIPs' no se dice de una lista de interfaces cortada."""
        with open(os.path.join(HERE, 'fixtures_v12', 'inputs', 'chk_pf_pf4.txt'), encoding='utf-8') as fh:
            texto = fh.read()
        self.assertEqual(len(self.salen(self.corre(texto), 'HA-02')), 1)
        ultima = '\tpfsync: syncdev: igb3 syncpeer: 172.31.250.2 maxupd: 128 defer: off\n'
        run = self.corre(texto.replace(ultima, ultima + ' --More-- \n'))
        self.assertEqual(self.salen(run, 'HA-02'), [])
        self.parcial(run, 'HA-02', 'ifconfig -a: cut')

    def test_failover(self):
        una = '\tThis host: Primary - Active\n\t\tActive time: 100 (sec)'
        otra = '\tOther host: Secondary - Failed'
        for texto, estado in (('Failover On\n' + una + '\n' + otra, 'parsed'), ('Failover On\n' + una, 'truncated'),
                              ('Failover Off', 'parsed'),
                              ('Failover On\n\tThis host:    Primary\n\tGroup 1       State: Active\n\tOther host:   Secondary\n\tGroup 1       State: Standby Ready', 'parsed')):
            run = self.corre(cap('lab-fw-89', ('show version', VERSION['asa']), ('show failover', texto)))
            self.assertEqual(self.estado(run, 'show failover'), [estado], texto)

    def test_la_ultima_regla_de_nat_sin_su_origen(self):
        regla = ('%d (inside) to (outside) source static SRV%d PUB%d\n    translate_hits = 0, untranslate_hits = 0')
        origen = '\n    Source - Origin: 10.94.0.%d/32, Translated: 198.51.100.%d/32'
        entera = 'Manual NAT Policies (Section 1)\n' + regla % (1, 1, 1) + origen % (1, 1) + '\n' + regla % (2, 2, 2)
        for texto, estado, n in ((entera + origen % (2, 2), 'parsed', 2), (entera, 'truncated', 2)):
            run = self.corre(cap('lab-fw-89', ('show version', VERSION['asa']), ('show nat detail', texto)))
            self.assertEqual((self.estado(run, 'show nat detail'), len(run.devices[0].nat)), ([estado], n))
        # con muchas redes el origen ocupa varias líneas: no es un corte mientras se vea su traducción
        redes = '\n    Source - Origin: 10.94.0.0/16, 10.93.0.0/16, 10.92.0.0/16\n                     10.91.0.0/16, 10.90.0.0/16'
        fin = ', Translated: 10.94.0.0/16\n                     10.93.0.0/16'
        for texto, estado, n in ((entera + redes + fin, 'parsed', 2), (entera + redes.replace('10.91', '10.89\n     10.91') + fin, 'parsed', 2),
                                 (entera + redes, 'truncated', 2), (entera + redes.split('\n   ')[0], 'truncated', 2)):
            run = self.corre(cap('lab-fw-89', ('show version', VERSION['asa']), ('show nat detail', texto)))
            self.assertEqual((self.estado(run, 'show nat detail'), len(run.devices[0].nat)), ([estado], n), texto[-60:])
        aviso = '\n%ASA-6-302013: Built inbound TCP connection 4242 for outside:10.94.7.7/443'
        for texto in (entera + redes + fin, entera + redes + fin + '\n    Destination - Origin: 10.95.0.0/16, Translated: 10.95.0.0/16',
                      entera + (redes + fin).replace('\n', aviso + '\n') + aviso):
            regla2 = self.corre(cap('lab-fw-89', ('show version', VERSION['asa']), ('show nat detail', texto))).devices[0].nat[1]
            self.assertEqual((regla2['original'], regla2['translated']),
                             ('10.94.0.0/16, 10.93.0.0/16, 10.92.0.0/16, 10.91.0.0/16, 10.90.0.0/16', '10.94.0.0/16, 10.93.0.0/16'))
        self.assertEqual(self.salen(self.corre(cap('lab-fw-89', ('show version', VERSION['asa']), ('show nat detail', entera + redes + fin))),
                                    'FW-08'), ['manual 1', 'manual 2'])

    def test_un_puerto_caido_con_la_configuracion_cortada(self):
        """ST-03: su 'shutdown' puede estar en lo que falta; el de la sección que se ve entera sí sale."""
        conf = '!Command: show running-config\nversion 9.3(8)\nhostname lab-sw-85\n' + '\n'.join(
            'interface port-channel%d\n  no switchport\n  ip address 10.94.%d.1/24' % (n, n) for n in (1, 2))
        puertos = ('show interface status', '-' * 80 + '\nPort          Name               Status    Vlan      Duplex  Speed   Type\n' + '-' * 80 +
                   '\nPo1           --                 down      routed    auto    auto    --'
                   '\nPo2           --                 down      routed    auto    auto    --')
        for cola, salen, sale in (('\nline vty', ['port-channel1', 'port-channel2'], ('yes', 'evaluated')),
                                  ('\n --More-- ', ['port-channel1'], ('no', F.PARTE + 'show running-config: cut')),
                                  ('\n  shutdown\nline vty', ['port-channel1'], ('yes', 'evaluated'))):
            run = self.corre(cap('lab-sw-85', ('show version', VERSION['nxos']), ('show running-config', conf + cola), puertos))
            self.assertEqual((self.salen(run, 'ST-03'), self.cobertura(run)['ST-03']), (salen, sale), cola)

    def test_mg02_solo_mira_las_rutas_en_asa(self):
        """En IOS solo lee las vty; en ASA, la interfaz externa puede salir de la ruta por defecto."""
        asa = ': Saved\nASA Version 9.12(4)\nhostname lab-fw-89\ninterface GigabitEthernet1/1\n nameif wan\n ip address 10.94.9.1 255.255.255.0\n' \
              'http server enable\nhttp 10.94.0.0 255.255.0.0 wan\n: end'
        ruta = 'O*E2     0.0.0.0 0.0.0.0 [110/1] via 10.94.9.2, 1w0d, wan\n'
        for so, cmd, conf in (('ios', 'show ip route', config_ios('line vty 0 4', ' transport input ssh')), ('asa', 'show route', asa)):
            for tabla in ('% Authorization failed.', 'S        10.95.0.0 255.255.0.0 [1/0] via 10.94.9.7, wan\n<--- More --->'):
                run = self.corre(cap('lab-fw-89', ('show running-config', conf), (cmd, tabla)))
                self.assertEqual(self.cobertura(run)['MG-02'][0], 'yes' if so == 'ios' else 'no', (so, tabla))
        # si la ruta por defecto ya se vio, lo que falte de la tabla no cambia nada
        run = self.corre(cap('lab-fw-89', ('show running-config', asa), ('show route', ruta + '<--- More --->')))
        self.assertEqual((self.cobertura(run)['MG-02'], len(self.salen(run, 'MG-02'))), (('yes', 'evaluated'), 1))

    def test_mg05_con_la_configuracion_entera(self):
        """La configuración ya dice si hay NTP: lo que falte de su salida no deja la verificación en parte."""
        ntp = 'show ntp associations'
        for lineas, hay in ((('ntp server 192.0.2.1',), 0), ((), 1)):
            for salida in ('', '% Authorization failed.',
                           '  address         ref clock       st   when   poll reach  delay  offset   disp\n --More-- '):
                run = self.corre(cap('lab-sw-84', ('show running-config', config_ios(*lineas)), (ntp, salida)))
                self.assertEqual((self.cobertura(run)['MG-05'], len(self.salen(run, 'MG-05'))), (('yes', 'evaluated'), hay), (lineas, salida))
                self.parcial(self.corre(cap('lab-sw-84', (ntp, salida))), 'MG-05', F.PARTE + ntp)

    def test_repositorio_de_ise(self):
        conf = 'Generating configuration...\nhostname lab-ise-01\nservice sshd enable\nrepository LAB\n  url %s://192.0.2.9/cfg\nicmp echo on'
        for esquema, salen in (('ftp', ['repository ftp']), ('sftp', [])):
            run = self.corre(cap('lab-ise-01/admin', ('show running-config', conf % esquema)))
            self.assertEqual((self.salen(run, 'MG-10'), self.cobertura(run)['MG-10'][0]), (salen, 'yes'), esquema)

    def test_donde_no_hace_falta_un_prompt_detras(self):
        """Una configuración pedida con filtro nunca prueba que algo falte, y un respaldo es el archivo entero."""
        nxos = '!Command: show running-config\nversion 9.3(8)\nhostname lab-sw-85\ninterface Vlan10\n  no shutdown\n'
        for texto, estado in (('lab-sw-84#show running-config | include ntp\nntp server 192.0.2.1\n', 'parsed'),
                              ('lab-sw-85#show running-config | exclude password\n' + nxos, 'parsed'),
                              ('lab-sw-85#show running-config\n' + nxos, 'no_end'), (nxos, 'parsed')):
            run = self.corre(texto)
            self.assertEqual([c['status'] for d in run.devices for c in d.commands], [estado], texto[:60])


class TestReglaPropia(_Casos):
    """MG-11, MG-13 y L2-02 no pasan por USA: miran por su cuenta si la salida está entera. Una que acaba sin prompt no lo está."""
    MUESTRAS = {
        'MG-13': (('show running-config', config_ios('logging host 10.99.0.9')),
                  ('show ip route', 'Gateway of last resort is not set\n\nS        10.95.0.0/16 [1/0] via 10.94.1.77\n'
                                    'C        10.94.1.0/24 is directly connected, Vlan10')),
        'L2-02': (('show monitor session all', 'Session 1\n---------\nType                   : Local Session\n'
                                               'Source Ports           :\n    Both               : Gi1/0/9\nDestination Ports      : Gi1/0/24'),
                  ('show interfaces status', 'Port      Name               Status       Vlan       Duplex  Speed Type\n'
                                             'Gi1/0/1                      connected    1          a-full a-1000 10/100/1000BaseTX')),
        'MG-11': (('show version', VERSION['ios']),
                  ('show ntp associations', '  address         ref clock       st   when   poll reach  delay  offset   disp\n'
                                            ' ~192.0.2.1       .INIT.          16      -     64     0  0.000   0.000 15937.')),
    }

    def test_sin_prompt_detras(self):
        casos = sorted(self.MUESTRAS.items())
        casos.append(('L2-02', self.MUESTRAS['L2-02'][::-1]))   # la última sesión de una lista cortada puede seguir
        for check, salidas in casos:
            texto = cap('lab-sw-84', *salidas)
            sin = texto[:texto.rindex('lab-sw-84#')]
            self.assertEqual(len(self.salen(self.corre(texto), check)), 1, check)
            for cortada in (sin, sin + ' --More-- \nlab-sw-84#\n'):
                run = self.corre(cortada)
                self.assertIn(self.estado(run, salidas[1][0]), (['no_end'], ['truncated']))
                self.assertEqual(self.salen(run, check), [], (check, cortada[-20:]))
                self.parcial(run, check)

    def test_una_copia_sin_prompt_no_contradice_a_la_entera(self):
        """MG-13, NX-OS: que el servidor falte en una configuración sin su final no es otra versión de la configuración."""
        conf = '!Command: show running-config\nversion 9.3(8)\nhostname lab-sw-84\n%sinterface Vlan10\n  no shutdown'
        rutas = 'IP Route Table for VRF "default"\n\n10.95.0.0/16, ubest/mbest: 1/0\n    *via 10.94.1.77, Vlan10, [1/0], 1w2d, static'
        entera = cap('lab-sw-84', ('show version', VERSION['nxos']), ('show ip route', rutas), (
            'show running-config', conf % 'logging server 10.99.0.9 5 use-vrf default\n'))
        otra = cap('lab-sw-84', ('show version', VERSION['nxos']), ('show running-config', conf % ''))
        for texto, evaluada in ((otra[:otra.rindex('lab-sw-84#')], 'yes'), (otra, 'no')):
            for orden in ((entera, texto), (texto, entera)):
                run = self.corre(*orden)
                self.assertEqual(self.cobertura(run)['MG-13'][0], evaluada, self.cobertura(run)['MG-13'])
                self.assertEqual(len(self.salen(run, 'MG-13')), int(evaluada == 'yes'))


class TestPresentacion(_Casos):
    """Una fila por salida que falta, no por verificación; y lo cortado se pide otra vez."""

    @staticmethod
    def con_todos_los_estados():
        """Una captura con una salida en cada estado de INCOMPLETAS; el que falla se fuerza al leer."""
        arp = TestEstados.ARP
        return cap('lab-sw-84', ('show ip arp', arp + '\n --More-- '), ('show vlan brief', '% Authorization failed.'),
                   ('show ntp associations', ''), ('show crypto isakmp sa', 'row=1 peer=198.51.100.9'),
                   ('show interfaces trunk', 'x')) .rsplit('\n', 2)[0] + '\nlab-sw-84#show ip route\nS   10.95.0.0/16 [1/0] via 10.94.1.77\n'

    def corre_estados(self):
        real = N.find_parser

        def falla(block, dev, ctx):
            raise ValueError()

        def busca(familia, cmd):
            func, val = real(familia, cmd)
            return (falla, val) if cmd == 'show interfaces trunk' else (func, val)
        falla.__name__ = 'parse_interfaces_trunk'
        with mock.patch('netcap.segmentacion.find_parser', busca):
            return self.corre(self.con_todos_los_estados())

    def test_los_informes_listan_cada_estado(self):
        run = self.corre_estados()
        estados = dict((c['status'], c['command']) for c in run.tables['commands'] if c['status'] in F.INCOMPLETAS)
        self.assertEqual(set(estados), set(F.INCOMPLETAS))
        cobertura = reportes.report_cobertura(run, run.tables, run.devices)
        equipo = reportes.report_device(run, run.devices[0], run.tables)
        for estado, cmd in estados.items():
            fila = re.compile(r'^\| `?%s`? \| `?%s`? \|' % (re.escape(cmd), estado), re.M)
            self.assertRegex(cobertura, fila)
            self.assertRegex(equipo, fila)

    def test_cobertura_por_motivo(self):
        run = self.corre_estados()
        texto = reportes.report_cobertura(run, run.tables, run.devices)
        titulo = '### Partly evaluated - capture again or complete these first'
        self.assertLess(texto.index(titulo), texto.index('### Checks not evaluated'))
        bloque = texto[texto.index(titulo):].split('\n### ')[0]
        motivos = [x.split(' | ')[0].strip('| `') for x in bloque.split('\n') if x.startswith('| ')][1:]
        self.assertEqual(motivos, sorted(set(motivos)))
        self.assertIn('show ip arp: cut', motivos)
        en_parte = set(c['check'] for c in run.tables['checks_coverage'] if c['reason'].startswith(F.PARTE))
        self.assertTrue(en_parte)
        for c in en_parte:
            self.assertIn(c, bloque)
            self.assertNotRegex(texto[texto.index('### Checks not evaluated'):].split('\n### ')[0], r'\| `?%s`? \|' % c)

    def test_lo_cortado_se_pide_otra_vez(self):
        run = self.corre_estados()
        texto = N.missing_commands_text(run, run.devices, run.tables)
        self.assertIn('the capture is cut: capture it again\nshow ip arp\n', texto)
        self.assertIn('%s: capture it again\nshow ip route\n' % F.INCOMPLETAS['no_end'], texto)
        self.assertNotIn('format not recognized: capture it again', texto)
        run = self.corre(cap('lab-sw-84', ('show ntp associations', '')))
        self.assertIn('empty: capture it again\nshow ntp associations\n', N.missing_commands_text(run, run.devices, run.tables))
        # si hay otra captura entera del mismo comando, no
        run = self.corre(cap('lab-sw-84', ('show ip arp', TestEstados.ARP + '\n --More-- '), ('show ip arp', TestEstados.ARP)))
        self.assertNotIn('capture it again', N.missing_commands_text(run, run.devices, run.tables))

    def test_lo_que_se_pide_nunca_muestra_un_secreto(self):
        run = self.corre('lab-sw-84#show running-config\n%s\n --More-- \nlab-sw-84#\n' % config_ios().rsplit('\n', 1)[0])
        filas = [r for r in N.missing_command_rows(run, run.devices, run.tables) if 'capture it again' in r['reason']]
        self.assertEqual([r['command'] for r in filas], [N.RUNNING_CONFIG_FILTER])
        self.assertFalse(N.command_blocked('cisco_ios', N.RUNNING_CONFIG_FILTER))

    def test_html_y_consola(self):
        for texto, hay in ((self.con_todos_los_estados(), True), (IOS, False)):
            run = self.corre(texto)
            n = sum(1 for c in run.tables['checks_coverage'] if c['reason'].startswith(F.PARTE))
            self.assertEqual(bool(n), hay)
            with contextlib.redirect_stdout(io.StringIO()) as consola:
                orquestador._cierre(run, None)
            linea = 'Partly evaluated: %d (see reports/coverage.md)' % n
            self.assertEqual(linea in consola.getvalue(), hay)
            pagina = salida_html.build_html_report(run, run.tables, run.devices, '')
            self.assertIn('Devices partly evaluated', pagina)
            self.assertEqual('partly evaluated</td>' in pagina, hay)

    def test_el_motivo_no_cambia_las_columnas(self):
        self.assertEqual(N.TABLE_COLUMNS['checks_coverage'], ['device_id', 'check', 'evaluated', 'reason'])
        self.assertLessEqual(set(c['evaluated'] for c in self.corre_estados().tables['checks_coverage']), set(('yes', 'no')))


if __name__ == '__main__':
    unittest.main()
