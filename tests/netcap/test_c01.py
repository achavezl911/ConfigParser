# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-01): configuración de IOS, NX-OS y Dell. Solo muestras sintéticas."""

import io
import itertools
import json
import os
import unittest
import zipfile

from tests.netcap.test_netcap_parser import P
from tests.netcap.test_v150 import N, _Corrida

HUELLAS = ('<removed>', '*****', '"<removed>"', '<REDACTED:password>')
CON_HUELLA = tuple(('', h) for h in HUELLAS) + (('!', '<removed>'), ('!', '"<removed>"'))   # comentadas, solo las de RANCID


def cfg(*lineas):
    """El equipo que resulta de una configuración entera con esas líneas."""
    return P(N.parse_cisco_running_config, 'cisco', 'show running-config', 'version 15.4', 'hostname lab-c01', *(lineas + ('end',)))[0]


def valores(dev, clave):
    return [e['value'] for e in dev.cfg[clave]]


def quitadas(dev):
    return [(e['label'], e['storage']) for e in dev.cfg['credenciales_quitadas']]


def rutas(dev):
    return [(r['table'], '%s/%s' % (r['prefix'], r['prefix_len']), r['next_hop'], r['interface'], r['ad']) for r in dev.routes]


class TestSecretosQuitados(_Corrida):
    """D-107: la línea a la que un filtro o RANCID le quitó el secreto prueba que el dato existe."""

    def test_comunidad(self):
        for antes, huella in CON_HUELLA:
            for linea in ('snmp-server community %s RO', 'snmp-server host 10.80.1.5 %s',
                          'snmp-server host 10.80.1.5 vrf GESTION version 2c %s'):
                linea = antes + linea % huella
                with self.subTest(linea=linea):
                    self.assertEqual(valores(cfg(linea), 'snmp_v12'), [linea])

    def test_un_comentario_cualquiera_no_cuenta(self):
        for linea in ('!snmp-server community RO', '! snmp-server community anterior <removed>', '!snmp-server host 10.80.1.5',
                      '!snmp-server host 10.80.1.5 version 3 priv <removed>', '! la comunidad quedó <removed>',
                      '!snmp-server community publica RO', '! password <removed>', '!username operador privilege 15',
                      '!enable secret 9 valor', '! enable password: ver ***', '!neighbor 10.80.1.1 password 7 <removed>',
                      '!snmp-server community *** RO', '!snmp-server community <REDACTED:community> RO', '!enable secret 5 *****',
                      '!snmp-server host 10.80.1.5 version 2c <REDACTED:community>', '!username ana password 7 <REDACTED:password>'):
            with self.subTest(linea=linea):
                dev = cfg(linea)
                self.assertEqual((valores(dev, 'snmp_v12'), quitadas(dev)), ([], []))

    def test_contrasena(self):
        casos = (('enable password 7 %s', 'enable', 'type_7'), ('enable secret 5 %s', 'enable', 'type_5'),
                 ('enable secret level 5 9 %s', 'enable', 'type_9'), ('enable password %s', 'enable', 'unknown'),
                 ('username operador password 7 %s', 'user operador', 'type_7'),
                 ('username operador privilege 15 secret 9 %s', 'user operador', 'type_9'),
                 ('username operador secret %s', 'user operador', 'unknown'),
                 ('username operador password 5 %s role network-admin', 'user operador', 'unknown'))   # NX-OS: $1$ o $5$
        for (linea, quien, como), (antes, huella) in itertools.product(casos, CON_HUELLA):
            with self.subTest(linea=antes + linea % huella):
                self.assertEqual(quitadas(cfg(antes + linea % huella)), [(quien, como)])

    def test_contrasena_de_line_no_cierra_la_seccion(self):
        for antes, huella in itertools.product(('! ', ' ', ' !'), HUELLAS):
            with self.subTest(antes=antes, huella=huella):
                dev = cfg('line vty 0 4', antes + 'password 7 ' + huella, ' access-class ADM in', ' transport input ssh')
                cuenta = '!' not in antes or 'removed' in huella
                self.assertEqual(quitadas(dev), [('line vty 0 4', 'type_7')] if cuenta else [])
                linea = dev.cfg['lines'][0]
                self.assertEqual((linea['access_class'], linea['transport']), ('ADM', ['ssh']))
        dev = cfg('interface Vlan7', '! ip ospf message-digest-key 1 md5 <removed>', ' ip address 10.80.7.1 255.255.255.0')
        self.assertEqual(dev.iface('Vlan7')['ipv4'], '10.80.7.1')

    def test_un_adorno_si_cierra_la_seccion(self):
        for linea in ('!', '! *** Puertos ***', '! ***'):
            dev = cfg('interface Vlan7', linea, ' ip address 10.80.7.1 255.255.255.0')
            self.assertEqual(dev.iface('Vlan7')['ipv4'], '', linea)

    def corre(self, lineas, sub, prompt=True):
        captura = ['!', 'version 15.4', 'service timestamps log datetime msec', '!', 'hostname lab-c01', '!', 'interface Vlan1',
                   ' ip address 10.80.9.1 255.255.255.0', '!'] + list(lineas) + ['!', 'end']
        if prompt:
            captura = ['lab-c01#show running-config'] + captura + ['lab-c01#']
        run = self.corrida({'lab-c01-confg.txt': captura}, sub)
        return run, run.registry['lab-c01']

    def sin_clave(self, run):
        """La clave no está en ninguna tabla ni en ningún informe, .zip y .xlsx por dentro. La copia de la configuración
        (configs_sanitized) no se mira: lo que ahí se tapa lo decide la redacción."""
        self.assertNotIn('Secreta1', json.dumps(run.tables, default=str))
        archivos = 0
        for raiz, _dirs, nombres in os.walk(self.work):
            for nombre in nombres if '_out' in raiz else ():
                archivos += 1
                ruta = os.path.join(raiz, nombre)
                with open(ruta, 'rb') as fh:
                    partes = [(nombre, fh.read())]
                if zipfile.is_zipfile(io.BytesIO(partes[0][1])):
                    with zipfile.ZipFile(ruta) as z:
                        partes = [(nombre + '/' + x, z.read(x)) for x in z.namelist()]
                self.assertEqual([x for x, datos in partes if b'Secreta1' in datos and 'configs_sanitized' not in raiz + x], [], ruta)
        self.assertGreater(archivos, 5)

    def test_lo_que_el_operador_comento_no_cuenta(self):
        """Con la redacción de una corrida real: su huella no prueba nada, y la clave no llega a las tablas ni a los informes."""
        lineas = ('!snmp-server community Secreta1 RO', '! snmp-server community Secreta1 RO <-- viejo',
                  '!snmp-server host 10.80.1.9 version 2c Secreta1 <-- NMS viejo', '!snmp-server host 10.80.1.9 Secreta1 *',
                  '!snmp-server host 10.80.1.9 version 2c Secreta1 *** dado de baja ***', '!snmp-server host 10.80.1.9 Secreta1 <removed>',
                  '!snmp-server community Secreta1 RO <removed>', '!enable password Secreta1 <removed>',
                  '!enable secret 5 $1$abcd$abcdefghijklmnopqrstuv', '!username viejo password 7 070C285F4D06',
                  'line vty 0 4', '! password 7 070C285F4D06', ' ! password Secreta1 <x>', ' login')
        for prompt in (True, False):
            run, dev = self.corre(lineas, 'com%d' % prompt, prompt)
            self.assertEqual((valores(dev, 'snmp_v12'), quitadas(dev)), ([], []))
            self.assertEqual(self.hallazgos(run, 'lab-c01', 'MG-04'), [])
            self.sin_clave(run)

    def test_lo_que_sigue_a_la_huella_no_se_guarda(self):
        run, dev = self.corre(['!snmp-server community <removed> RO Secreta1', '!snmp-server host 10.80.1.9 version 2c <removed> Secreta1'], 'cola')
        self.assertEqual(valores(dev, 'snmp_v12'), ['!snmp-server community <removed> RO', '!snmp-server host 10.80.1.9 version 2c <removed>'])
        self.assertEqual(len(self.hallazgos(run, 'lab-c01', 'MG-04')), 1)
        self.sin_clave(run)

    def test_la_que_quita_esta_corrida_no_se_cuenta_dos_veces(self):
        run = self.corrida({'sw.txt': ['lab-c01#show running-config', 'version 15.4', 'hostname lab-c01',
                                       'enable secret 5 $1$abcd$ZZZZZZZZZZZZZZZZZZZZZZ', 'username ana password 7 <removed>',
                                       '!snmp-server community <removed> RO', 'end', 'lab-c01#']})
        dev = run.registry['lab-c01']
        self.assertEqual([c['label'] for c in dev.creds if c['kind'] == 'login'], ['enable'])
        self.assertEqual(quitadas(dev), [('user ana', 'type_7')])
        self.assertEqual(len(self.hallazgos(run, 'lab-c01', 'MG-04')), 1)


class TestServicios(unittest.TestCase):

    def test_host_de_snmp(self):
        """D-108: solo es v1/v2c con 'version 1|2c' o con una comunidad."""
        vrf = ('', 'vrf GESTION ', 'use-vrf management ')
        tipo = ('', 'traps ', 'informs ')
        for v, t in itertools.product(vrf, tipo):
            for resto, es in (('version 1 c0m', True), ('version 2c c0m', True), ('version 2c c0m udp-port 1162', True),
                              ('c0m', True), ('c0m config envmon', True), ('version 3 priv sondeo', False),
                              ('version 3 auth sondeo', False), ('', False), ('udp-port 1162', False)):
                for orden in (v + t, t + v):
                    linea = ('snmp-server host 10.90.1.5 ' + orden + resto).strip()
                    with self.subTest(linea=linea):
                        self.assertEqual(valores(cfg(linea), 'snmp_v12'), [linea] if es else [])
        for resto in ('use-vrf management', 'source-interface mgmt0', 'source-interface Ethernet 1/1', 'filter-vrf CONTROL'):
            self.assertEqual(valores(cfg('snmp-server host 10.90.1.5 ' + resto), 'snmp_v12'), [], resto)

    def test_apagado(self):
        """D-104: 'no logging on' y 'no snmp-server' apagan lo que dicen otras líneas, en cualquier orden."""
        lineas = ('no logging on', 'logging host 10.80.1.7', 'no snmp-server', 'snmp-server community c0m RO',
                  '!snmp-server community <removed> RO')
        for orden in itertools.permutations(lineas):
            dev = cfg(*orden)
            self.assertEqual((valores(dev, 'logging_off'), valores(dev, 'logging_hosts'), valores(dev, 'snmp_v12')),
                             (['no logging on'], ['logging host 10.80.1.7'], []), orden)
        dev = cfg('no logging console', 'no snmp-server ifindex persist', 'snmp-server community c0m RO')
        self.assertEqual((valores(dev, 'logging_off'), len(valores(dev, 'snmp_v12'))), ([], 1))

    def test_servidor_de_syslog(self):
        """D-82: Dell OS9 escribe 'logging NOMBRE'; una palabra de 'logging' no es un servidor."""
        for x, vrf in (('syslog.planta.example', ''), ('srv-log01', ''), ('10.80.1.7', ''), ('2001:db8::7', ''),
                       ('syslog.planta.example udp 1514', ''), ('10.80.1.7 vrf management', 'management'),
                       ('srv-log01 vrf management', 'management'), ('host srv-log01', ''), ('server 10.80.1.7 5 use-vrf G', 'G')):
            with self.subTest(x=x):
                self.assertEqual(valores(cfg('logging ' + x), 'logging_hosts'), ['logging ' + x])
                nombre = next(p for p in x.split() if p not in ('host', 'server'))
                self.assertEqual(N.config_syslog_server('logging ' + x, False), (nombre, vrf))
        for palabra, resto in itertools.product(sorted(N.LOGGING_WORDS), ('', ' informational', ' 5')):
            if palabra in ('host', 'server') and resto:
                continue
            self.assertEqual(valores(cfg('logging ' + palabra + resto), 'logging_hosts'), [], palabra + resto)
        for x in ('64000', 'nueva-palabra 5', 'nueva-palabra informational'):
            self.assertEqual(valores(cfg('logging ' + x), 'logging_hosts'), [], x)


class TestLineas(unittest.TestCase):

    def test_access_class(self):
        """D-101: todas, con su sentido; `access_class` es la primera de entrada."""
        for antes in ('', 'ip '):
            for lineas, todas, una in ((('A in',), [('A', 'in')], 'A'), (('A out',), [('A', 'out')], ''),
                                       (('A out', 'B in', 'C in vrf-also'), [('A', 'out'), ('B', 'in'), ('C', 'in')], 'B'),
                                       (('out in',), [('out', 'in')], 'out'), (('A',), [('A', 'in')], 'A'), ((), [], '')):
                x = cfg(*(['line vty 0 4'] + [' %saccess-class %s' % (antes, a) for a in lineas])).cfg['lines'][0]
                self.assertEqual((x['access_class_all'], x['access_class']), (todas, una), lineas)

    def test_vlan_de_voz(self):
        """D-129."""
        for valor, es in (('150', '150'), ('dot1p', None), ('none', None), ('untagged', None)):
            dev = cfg('interface GigabitEthernet1/0/5', ' switchport access vlan 20', ' switchport voice vlan ' + valor)
            rec = dev.iface('Gi1/0/5')
            self.assertEqual((rec.get('voice_vlan'), 'voice_vlan_ref' in rec, rec['access_vlan']), (es, es is not None, '20'))


class TestInterfaces(unittest.TestCase):
    """D-87: la IP virtual y la VLAN pasan de la configuración a la interfaz."""

    def test_ip_virtual(self):
        for lineas in ((' standby 70 ip 10.80.70.1',), (' standby ip 10.80.70.1',), (' vrrp 70 ip 10.80.70.1',),
                       (' vrrp 70 address-family ipv4', '  address 10.80.70.1 primary'),
                       (' hsrp 70', '  ip 10.80.70.1'), (' vrrp 70', '  address 10.80.70.1')):
            dev = cfg('interface Vlan70', ' ip address 10.80.70.2 255.255.255.0', *(lineas * 2))
            rec = dev.iface('Vlan70')
            self.assertEqual((rec['ipv4'], rec['vip']), ('10.80.70.2', ['10.80.70.1']), lineas)
        dev = cfg('interface Vlan70', ' standby version 2', ' standby 70 ip', ' standby 70 priority 110', ' standby 70 ip 10.80.70.1',
                  ' standby 70 ip 10.80.71.1 secondary', ' ip helper-address 10.80.9.9', ' ip access-group 10 in')
        self.assertEqual(dev.iface('Vlan70')['vip'], ['10.80.70.1', '10.80.71.1'])

    def test_vlan(self):
        for nombre, lineas, vlan in (('Vlan71', (), '71'), ('GigabitEthernet0/0/1.70', (' encapsulation dot1Q 70',), '70'),
                                     ('Ethernet1/1.70', (' encapsulation dot1q 70',), '70'),
                                     ('GigabitEthernet0/0/1.70', (' encapsulation dot1Q 70 native',), '70'),
                                     ('GigabitEthernet0/0/2', (' service instance 5 ethernet', '  encapsulation dot1q 5'), ''),
                                     ('GigabitEthernet0/0/1', (), ''), ('Loopback0', (), '')):
            self.assertEqual(cfg('interface ' + nombre, *lineas).iface(nombre)['vlan'], vlan, (nombre, lineas))


class TestRutas(_Corrida):

    def test_red_y_largo(self):
        """D-141: NX-OS y Dell escriben RED/LARGO; el nombre, la etiqueta y la distancia van detrás."""
        for salto, (cola, ad) in itertools.product(
                (('10.80.60.254', '10.80.60.254', ''), ('Vlan60 10.80.60.254', '10.80.60.254', 'Vlan60'),
                 ('Ethernet1/3 10.80.60.254/32', '10.80.60.254', 'Ethernet1/3'), ('Null0', '', 'Null0')),
                (('', '1'), (' 200', '200'), (' name SITIO', '1'), (' name SITIO tag 5', '1'), (' name SITIO tag 5 200', '200'),
                 (' tag 5 200', '200'), (' name 77 200', '200'), (' track 3 name SITIO 200', '200'))):
            texto, nh, iface = salto
            linea = 'ip route 10.77.0.0/16 ' + texto + cola
            with self.subTest(linea=linea):
                self.assertEqual(rutas(cfg(linea)), [('static_config', '10.77.0.0/16', nh, iface, ad)])
        self.assertEqual(rutas(cfg('ip route vrf OT 10.77.0.0/16 10.80.60.254')), [('OT', '10.77.0.0/16', '10.80.60.254', '', '1')])
        for mala in ('ip route 10.77.0.0/33 10.80.60.254', 'ip route 10.77.0.0/16', 'ip route 10.77.0.0', 'ip route 300.1.1.0/24 10.1.1.1'):
            self.assertEqual(rutas(cfg(mala)), [], mala)

    def test_con_mascara_queda_igual(self):
        for cola, nh, iface, ad in (('10.80.60.254', '10.80.60.254', '', '1'), ('10.80.60.254 200 name B 7', '10.80.60.254', '', '200'),
                                    ('GigabitEthernet0/1 10.80.60.254 5 tag 9', '10.80.60.254', 'GigabitEthernet0/1', '5'),
                                    ('Null0 254', '', 'Null0', '254'), ('10.80.60.254 name 77 200', '10.80.60.254', '', '1'),
                                    ('gateway 10.80.60.254', '10.80.60.254', '', '1')):   # ISE (D-93)
            self.assertEqual(rutas(cfg('ip route 10.77.0.0 255.255.0.0 ' + cola)), [('static_config', '10.77.0.0/16', nh, iface, ad)])

    def test_nombre_con_espacio(self):
        """Dell e ISE: 'TenGigabitEthernet 1/5' es un solo nombre, y su número no es la distancia."""
        for red in ('10.77.0.0/16', '10.77.0.0 255.255.0.0'):
            for cola, nh, iface, ad in (('TenGigabitEthernet 1/5 10.80.60.254', '10.80.60.254', 'TenGigabitEthernet 1/5', '1'),
                                        ('interface vlan 60', '', 'vlan 60', '1'), ('Null 0', '', 'Null 0', '1'),
                                        ('Null 0 200', '', 'Null 0', '200'), ('OTRA 10.80.60.254', '10.80.60.254', 'OTRA', '1')):
                self.assertEqual([r[2:] for r in rutas(cfg('ip route %s %s' % (red, cola)))], [(nh, iface, ad)], cola)

    def test_bajo_vrf_context(self):
        dev = cfg('ip route 10.76.0.0/16 10.80.60.1', 'vrf context CONTROL', '  ip route 10.88.0.0/16 10.80.61.254',
                  'vrf context management', '  ip route 0.0.0.0/0 10.80.99.1', 'interface Vlan60', '  ip address 10.80.60.1/24')
        self.assertEqual([r[:3] for r in rutas(dev)], [('static_config', '10.76.0.0/16', '10.80.60.1'),
                                                       ('CONTROL', '10.88.0.0/16', '10.80.61.254'),
                                                       ('management', '0.0.0.0/0', '10.80.99.1')])


class TestVlanDeRancid(_Corrida):
    """D-74 en el encabezado '!VLAN:' de RANCID."""
    CAB = ('!VLAN: VLAN Name                             Status    Ports',
           '!VLAN: ---- -------------------------------- --------- -------------------------------')

    def test_nombre_con_espacios(self):
        for nombre in ('CONTROL', 'CONTROL DE PLANTA', 'red active 2'):
            for puertos in ('Gi1/0/1, Gi1/0/2', ''):
                dev = cfg(*(self.CAB + (('!VLAN: 20   %-32s active    %s' % (nombre, puertos)).rstrip(),
                                        '!VLAN: 30   OTRA                             act/unsup')))
                self.assertEqual([(v['vlan'], v['name'], v['status'], v['ports']) for v in dev.cfg['vlans_rancid']],
                                 [('20', nombre, 'active', puertos), ('30', 'OTRA', 'act/unsup', '')])
                self.assertNotIn('vlans_parcial', dev.flags)

    def test_una_que_no_se_entiende_no_esconde_las_siguientes(self):
        dev = cfg(*(self.CAB + ('!VLAN: 20   CONTROL   raro', '!VLAN: 30   OTRA   active')))
        self.assertEqual(([v['vlan'] for v in dev.cfg['vlans_rancid']], 'vlans_parcial' in dev.flags), (['30'], True))

    def test_acaba_en_la_seccion_siguiente(self):
        dev = cfg(*(self.CAB + ('!VLAN: 30   OTRA   active', '!VLAN: VLAN Type  SAID       MTU', '!VLAN: 30   enet  100030   1500')))
        self.assertEqual(([v['vlan'] for v in dev.cfg['vlans_rancid']], 'vlans_parcial' in dev.flags), (['30'], False))


class TestSinSangria(_Corrida):
    """D-76: pegada sin sangría no se sabe dónde acaba cada sección."""
    LINEAS = ['version 15.4', 'hostname lab-c01', 'interface GigabitEthernet0/0', ' ip address 10.80.4.1 255.255.255.0', '!',
              'ntp server 10.80.1.6', 'line vty 0 4', ' access-class ADM in', ' transport input telnet', 'end']

    def corre(self, lineas, sub):
        run = self.corrida({'c.txt': ['lab-c01#show running-config'] + lineas + ['lab-c01#']}, sub)
        return run, run.registry['lab-c01']

    def test_no_se_adivina_y_se_avisa(self):
        run, dev = self.corre([x.strip() for x in self.LINEAS], 'plana')
        self.assertIn('sin_sangria', dev.flags)
        self.assertNotIn('config_complete', dev.flags)
        self.assertEqual((dev.cfg['lines'], list(dev.ifaces), len(dev.cfg['ntp_servers'])), ([], [], 1))
        self.assertEqual([(b['complete'], b['closed'], b['truncated']) for b in dev.config_blocks], [(False, False, True)])
        self.assertEqual([c['status'] for c in dev.commands], ['truncated'])
        for check in ('MG-01', 'MG-02', 'MG-06'):
            self.assertEqual((self.cobertura(run, 'lab-c01', check)[0], self.hallazgos(run, 'lab-c01', check)), ('no', []), check)

    def test_la_normal_y_un_filtro_no_son_planas(self):
        _run, dev = self.corre(self.LINEAS, 'normal')
        self.assertNotIn('sin_sangria', dev.flags)
        self.assertEqual((len(dev.cfg['lines']), len(dev.ifaces)), (1, 1))
        for lineas in (('interface GigabitEthernet0/0', 'interface GigabitEthernet0/1'), ('ntp server 10.80.1.6',),
                       ('interface Vlan1', '!', 'line vty 0 4', '!')):
            self.assertNotIn('sin_sangria', cfg(*lineas).flags, lineas)

    def test_rutas_tras_vrf_context(self):
        dev = cfg('ip route 10.76.0.0/16 10.80.60.1', 'vrf context CONTROL', 'ip route 10.88.0.0/16 10.80.61.254', 'interface Vlan60',
                  'no shutdown')
        self.assertEqual([r[1] for r in rutas(dev)], ['10.76.0.0/16'])


class TestNat(_Corrida):
    """D-84: el NAT de IOS, con las claves del NAT del ASA."""
    IFACES = ('interface GigabitEthernet0/0', ' ip address 198.51.100.34 255.255.255.248', ' ip nat outside',
              'interface GigabitEthernet0/1', ' ip address 10.80.60.1 255.255.255.0', ' ip nat inside',
              'interface GigabitEthernet0/2', ' ip address 10.80.61.1 255.255.255.0', ' ip nat inside')

    @staticmethod
    def nat(dev):
        return [(e['section'], e['type'], e['real_if'], e['mapped_if'], e['original'], e['translated'], e['service'])
                for e in dev.cfg['nat_config']]

    def test_cada_forma(self):
        a, b, fuera = 'GigabitEthernet0/1', 'GigabitEthernet0/2', 'GigabitEthernet0/0'
        for resto, fila in (
                ('10.80.60.15 198.51.100.35', (a, fuera, '10.80.60.15', '198.51.100.35', '')),
                ('10.80.61.15 198.51.100.35 extendable', (b, fuera, '10.80.61.15', '198.51.100.35', '')),
                ('10.99.1.1 203.0.113.7', ('', fuera, '10.99.1.1', '203.0.113.7', '')),
                ('tcp 10.80.60.15 502 198.51.100.35 1502 extendable', (a, fuera, '10.80.60.15', '198.51.100.35:1502/tcp', 'tcp 1502 502')),
                ('udp 10.80.60.15 161 interface GigabitEthernet0/0 1161', (a, fuera, '10.80.60.15', 'interface:1161/udp', 'udp 1161 161')),
                ('tcp 10.80.60.15 22 interface Dialer 1 2222', (a, 'Dialer 1', '10.80.60.15', 'interface:2222/tcp', 'tcp 2222 22')),
                ('esp 10.80.60.15 interface GigabitEthernet0/0', (a, fuera, '10.80.60.15', 'interface', 'esp')),
                ('10.80.60.15 interface GigabitEthernet0/0', (a, fuera, '10.80.60.15', 'interface', '')),
                ('10.80.60.15 198.51.100.35 route-map SOLO', (a, fuera, '10.80.60.15', '198.51.100.35', '')),
                ('network 10.80.60.0 198.51.100.32 255.255.255.248', (a, fuera, '10.80.60.0/29', '198.51.100.32/29', '')),
                ('network 10.80.60.0 198.51.100.32 /29', (a, fuera, '10.80.60.0/29', '198.51.100.32/29', '')),
                ('10.80.60.15', (a, fuera, '10.80.60.15', '', ''))):
            linea = 'ip nat inside source static ' + resto
            for lineas in (self.IFACES + (linea,), (linea,) + self.IFACES):
                with self.subTest(linea=linea):
                    self.assertEqual(self.nat(cfg(*lineas)), [('static', 'static') + fila])

    def test_varias_salidas_y_ninguna(self):
        otra = ('interface GigabitEthernet0/3', ' ip address 203.0.113.2 255.255.255.0', ' ip nat outside')
        for publica, salidas in (('198.51.100.35', ['GigabitEthernet0/0']), ('203.0.113.9', ['GigabitEthernet0/3']),
                                 ('192.0.2.7', ['GigabitEthernet0/0', 'GigabitEthernet0/3'])):
            dev = cfg(*(self.IFACES + otra + ('ip nat inside source static 10.80.60.15 ' + publica,)))
            self.assertEqual([f[3] for f in self.nat(dev)], salidas)
        self.assertEqual(self.nat(cfg('ip nat inside source static 10.80.60.15 198.51.100.35')),
                         [('static', 'static', '', '', '10.80.60.15', '198.51.100.35', '')])

    def corre(self, *nat):
        run = self.corrida({'c.txt': ['lab-c01#show running-config', 'version 15.4', 'hostname lab-c01'] + list(self.IFACES) + list(nat) +
                            ['end', 'lab-c01#']}, 'n%d' % len(os.listdir(self.work)))
        return self.cobertura(run, 'lab-c01', 'FW-07'), [f['description'] for f in self.hallazgos(run, 'lab-c01', 'FW-07')]

    def test_forma_que_no_se_interpreta(self):
        """Publica y no se lee: FW-07 no puede decir que evaluó todo el NAT."""
        otras = ('ip nat inside source list 5 interface GigabitEthernet0/0 overload',)
        for linea, forma in (('ip nat inside destination list 10 pool SRV', 'ip nat inside destination'),
                             ('ip nat source static tcp 10.80.60.15 502 198.51.100.35 502 extendable', 'ip nat source static')):
            for antes in (otras, ()):
                with self.subTest(linea=linea, antes=antes):
                    (cubierto, motivo), vistos = self.corre(*(antes + (linea,)))
                    self.assertEqual((cubierto, vistos), ('no', []))
                    self.assertTrue(motivo.startswith('partly evaluated: 1 NAT rule not evaluated: '), motivo)
                    self.assertIn(forma + ' 1', motivo)
        for linea in ('ip nat outside source static 203.0.113.5 10.80.60.99', 'ip nat pool SRV 10.80.60.15 10.80.60.16 prefix-length 28 type rotary',
                      'ip nat translation timeout 300'):   # no publican
            self.assertEqual(self.corre(*(otras + (linea,))), (('yes', 'evaluated'), []), linea)

    def test_fw07(self):
        sin_publicar = ('ip nat inside source list 5 interface GigabitEthernet0/0 overload', 'ip nat inside source route-map RM pool P')
        self.assertEqual(self.corre(*sin_publicar), (('yes', 'evaluated'), []))
        cob, vistos = self.corre(*(sin_publicar + ('ip nat inside source static tcp 10.80.60.15 502 198.51.100.35 502 extendable',)))
        self.assertEqual((cob, len(vistos)), (('yes', 'evaluated'), 1))
        self.assertIn('10.80.60.15', vistos[0])


class TestOspfPasivaNxos(unittest.TestCase):
    """Cada fila de `ospf_passive` es lo que se vio en una captura, sin decidir: ST-04 las junta."""
    PASIVA, ACTIVA, AREA = '  ip ospf passive-interface', '  no ip ospf passive-interface', '  ip router ospf 10 area 0.0.0.0'

    @staticmethod
    def filas(*lineas, **kw):
        dev, _n, ctx, block = P(N.parse_cisco_running_config, 'cisco', kw.get('cmd', 'show running-config'))
        block.lines = list(enumerate((('!Command: show running-config',) if kw.get('nxos', True) else ()) + lineas, 2))
        block.no_end, block.truncated = False, kw.get('cortada', False)
        N.parse_cisco_running_config(block, dev, ctx)
        return [(r['process'], r['iface'], r['vrf'], r['on']) for r in dev.cfg['ospf_passive']]

    def test_dentro_de_la_interfaz(self):
        for lineas, on in (((self.PASIVA,), True), ((self.ACTIVA,), False), ((), None)):
            for orden in itertools.permutations(lineas + (self.AREA, '  vrf member PLANTA')):
                self.assertEqual(self.filas('interface Vlan50', *orden), [('10', 'vlan50', 'PLANTA', on)], orden)
        self.assertEqual(self.filas('interface Vlan50', '  vrf member default', self.AREA), [('10', 'vlan50', '', None)])
        self.assertEqual(self.filas('interface Vlan50', self.PASIVA, 'interface Vlan51', self.AREA, 'interface Vlan52'),
                         [('', 'vlan50', '', True), ('10', 'vlan51', '', None)])

    def test_default_de_cada_vrf(self):
        conf = ('router ospf 10', '  vrf PLANTA', '    passive-interface default', '  vrf OFI', '    no passive-interface default',
                '  passive-interface default', 'router ospf RED-B', '  passive-interface default')
        self.assertEqual(self.filas(*conf), [('10', '*', 'PLANTA', True), ('10', '*', 'OFI', False), ('10', '*', '', True),
                                             ('RED-B', '*', '', True)])
        self.assertEqual(self.filas('router ospf 8 vrf CTRL', ' passive-interface default', ' no passive-interface Vlan50', 'end', nxos=False),   # IOS
                         [('8', '*', 'CTRL', True), ('8', 'vlan50', 'CTRL', False)])

    def test_lo_que_la_captura_pudo_no_mostrar(self):
        """Sin 'vrf member' a la vista no se sabe la VRF si el comando no lo muestra; y un filtro pudo quitar el 'no'."""
        for cola, sin_decir, dicho in (('', '', ''), (' interface Vlan50', '', ''), (' | section "interface"', '', ''), (' | no-more', '', ''),
                                       (' | exclude password', '', ''), (' ospf', None, None), (' ospf | no-more', None, None),
                                       (' | include ospf', 0, None), (' | exclude passive', 0, None)):
            cmd = 'show running-config' + cola
            self.assertEqual(self.filas('interface Vlan50', self.AREA, cmd=cmd), [] if sin_decir == 0 else [('10', 'vlan50', sin_decir, None)], cmd)
            self.assertEqual(self.filas('interface Vlan50', self.AREA, self.ACTIVA, cmd=cmd), [('10', 'vlan50', dicho, False)], cmd)

    def test_cortada(self):
        """De la última sección de una captura cortada solo cuenta lo que se ve; 'default' de NX-OS sigue valiendo."""
        def filas(*lineas, **kw):
            return [x[1:] for x in self.filas(*lineas, cortada=True, **kw)]
        dos = ('interface Vlan50', self.AREA, 'interface Vlan51', self.AREA)
        self.assertEqual(filas(*dos), [('vlan50', '', None)])
        self.assertEqual(filas(*(dos + (self.ACTIVA,))), [('vlan50', '', None), ('vlan51', None, False)])
        self.assertEqual(filas('router ospf 10', '  passive-interface default'), [('*', '', True)])
        self.assertEqual(filas('router ospf 10', ' passive-interface default', nxos=False), [])   # IOS: pudo faltar 'no passive-interface X'


class TestReloj(unittest.TestCase):

    def test_advertencia_antes_de_la_hora(self):
        """D-116."""
        aviso = 'Warning: No NTP peer/server configured. Time may be out of sync.'
        for antes in ((), (aviso,), ('', aviso, ''), ('Load for five secs: 0%/0%; one minute: 1%; five minutes: 1%',)):
            for hora, marcas in (('09:10:11.222 UTC Tue Dec 01 2026', []), ('*09:10:11.222 UTC Tue Dec 1 2026', ['*'])):
                dev = P(N.parse_show_clock, 'cisco', 'show clock', *(antes + (hora, 'Time source is Hardware Calendar')))[0]
                self.assertEqual((dev.facts['clock_info']['tz'], [e['flag'] for e in dev.cfg['clock_flags']]), ('UTC', marcas))
                self.assertEqual(valores(dev, 'clock_warnings'), [aviso] if aviso in antes else [])
        dev = P(N.parse_show_clock, 'cisco', 'show clock', aviso)[0]
        self.assertNotIn('clock_info', dev.facts)


if __name__ == '__main__':
    unittest.main()
