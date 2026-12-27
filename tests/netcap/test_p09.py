# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-09, COR-9): reconocer un ASA por su sintaxis, failover por grupos, show module y uso de las
ACL (FW-11 y FW-12). Solo muestras sintéticas."""

import contextlib
import glob
import itertools
import os
import re
import sys
import unittest
from unittest import mock

from tests.netcap.test_netcap_parser import run_parser
from tests.netcap.test_v150 import HERE, _Corrida, asa, ios

F = sys.modules['netcap.firmas']
E = sys.modules['netcap.parsers.asa_estado']
U = sys.modules['netcap.verificaciones.usos_acl']
V12 = sys.modules['netcap.verificaciones.motor_v12']

# Por cada patrón de LINEAS_SOLO_ASA, en el mismo orden, las líneas que reconoce
SOLO_ASA = [
    [' nameif WAN', 'nameif WAN', ' no nameif'],
    [' security-level 0', 'security-level 100', ' no security-level'],
    ['access-list CORP_in extended permit ip any any', 'access-list 101 extended deny tcp any any eq 23',
     'access-list CORP_in line 3 extended permit ip any4 any4 (hitcnt=9) 0x01020304',
     'access-list SPLIT standard permit 10.1.0.0 255.255.0.0', 'access-list CAPA2 ethertype permit any',
     'access-list PORTAL webtype deny url any', 'access-list CSM_FW_ACL_ advanced trust ip any any rule-id 1'],
    ['access-group CORP_in in interface CORP', 'access-group CORP_in out interface CORP', 'access-group TODO global',
     'access-group CORP_in in interface CORP control-plane'],
    ['nat (CORP,WAN) source dynamic any interface', ' nat (DMZ,WAN) static 198.51.100.6',
     'nat (any,WAN) 1 source static A B',
     'nat (CORP) 1 10.1.0.0 255.255.0.0', 'nat (CORP) 0 access-list SIN_NAT'],
    ['static (DMZ,WAN) 198.51.100.6 10.1.9.6 netmask 255.255.255.255'],
    ['global (WAN) 1 interface'],
    ['ssh 0.0.0.0 0.0.0.0 WAN', 'telnet 10.1.0.0 255.255.0.0 CORP', 'http PROVEEDOR 255.255.255.255 WAN',
     'ssh 2001:db8::/32 WAN'],
    ['route WAN 0.0.0.0 0.0.0.0 198.51.100.1 1', 'route CORP RED-PLANTA 255.255.0.0 10.1.1.2 1'],
    ['object network SRV9', 'object service TCP-502'],
    [' network-object host 10.1.9.6', ' network-object object SRV9', ' network-object 10.1.0.0 255.255.0.0',
     ' network-object RED-PLANTA 255.255.0.0', ' network-object 2001:db8::/32', ' port-object eq 502', ' port-object range 1 9',
     ' service-object tcp destination eq 502', ' protocol-object udp', ' icmp-object echo', 'network-object host 10.1.9.6'],
    ['object-group service WEB tcp', 'object-group service DNS tcp-udp', 'object-group protocol TCPUDP',
     'object-group icmp-type PING'],
]
# Líneas normales de los demás equipos que se parecen a las de un ASA
NO_ASA = {
    'ios': ['version 15.2', 'interface GigabitEthernet0/1', ' ip access-group CORP_in in', ' ip address dhcp',
            'ip access-list extended CORP_in', ' permit ip any any', ' remark nat (CORP,WAN) de prueba',
            'ip nat inside source list 10 interface GigabitEthernet0/1 overload', 'ip route 0.0.0.0 0.0.0.0 10.1.1.1',
            'route-map RM permit 10', ' match access-group name CORP_in', 'ip ssh version 2', 'ip http server',
            'object-group network SRV9', 'object-group service TCP-502', ' host 10.1.9.6', ' 10.1.0.0 255.255.0.0',
            ' group-object OTROS', ' tcp eq 502', ' tcp-udp range 1 9', ' description nameif WAN security-level 0',
            'access-list compiled', 'access-list dynamic-extended', 'line vty 0 4', ' access-class 23 in', 'end'],
    'nxos': ['!Command: show running-config', 'feature telnet', 'ip access-list CORP_in',
             '  10 permit ip any any', '  statistics per-entry', 'object-group ip address SRV9',
             'vrf context management',
             '  ip route 0.0.0.0/0 10.1.1.1', 'ssh key rsa 2048', 'interface mgmt0', '  ip access-group CORP_in in'],
    'dell': ['! Version 10.5.2', 'ip access-list standard GESTION', ' seq 5 permit 10.1.0.0/16',
             'management route 0.0.0.0/0 10.1.1.1',
             'interface ethernet1/1/1', ' ip access-group CORP_in in', 'ip ssh server enable',
             'access-list GESTION permit ip any any'],
    'ise': ['Generating configuration...', 'hostname ise-lab', 'interface GigabitEthernet 0',
            '  ip address 10.1.1.9 255.255.255.0',
            'service sshd enable', 'ip route 0.0.0.0 0.0.0.0 gateway 10.1.1.1', 'logging loglevel 6'],
}


def pares(lineas):
    return list(enumerate(lineas, 1))


class TestFirma(unittest.TestCase):

    def test_una_linea_basta_y_ningun_patron_sobra(self):
        self.assertEqual(len(F.LINEAS_SOLO_ASA), len(SOLO_ASA))
        for i, lineas in enumerate(SOLO_ASA):
            for t in lineas:
                self.assertTrue(F.es_config_asa(pares(['!', t, '!'])), t)
                self.assertEqual([k for k, x in enumerate(F.LINEAS_SOLO_ASA) if re.match(x, t)], [i], t)
        for t in F.ENCABEZADOS_ASA:
            self.assertTrue(F.es_config_asa(pares([t + ' x'])), t)

    def test_otros_equipos(self):
        for nombre, lineas in NO_ASA.items():
            for t in lineas:
                self.assertFalse(F.es_config_asa(pares([t])), '%s: %s' % (nombre, t))
        self.assertFalse(F.es_config_asa([]))

    def test_d61_lista_numerada_de_ios(self):
        """access-list N remark|permit|deny es de IOS, diga lo que diga la nota."""
        resto = ['GESTION', 'extended permit ip any any', 'standard permit 10.0.0.0', 'nameif WAN', 'in interface WAN']
        for n in (1, 10, 23, 99, 100, 101, 199, 1300, 1999, 2000, 2699):
            lineas = ['access-list %d remark %s' % (n, x) for x in resto]
            lineas += ['access-list %d %s %s' % (n, a, x) for a in ('permit', 'deny')
                       for x in ('any', '10.1.1.0 0.0.0.255', 'ip any any', 'tcp any host 10.1.1.5 eq telnet')]
            lineas.append('access-list %d dynamic TEMPORAL permit ip any any' % n)
            for t in lineas:
                self.assertFalse(F.es_config_asa(pares([t])), t)
        self.assertFalse(F.es_config_asa(pares(['access-list CORP_in remark solo una nota'])))

    def test_muestras_del_repositorio(self):
        """Cada muestra de ASA o FTD se reconoce, y ninguna línea de los demás equipos parece de un ASA."""
        vistos = {True: 0, False: 0}
        rutas = glob.glob(os.path.join(HERE, 'samples', 'inputs', '*.txt')) + \
            glob.glob(os.path.join(HERE, 'fixtures_v12', 'inputs', '*.txt'))
        for ruta in sorted(rutas):
            nombre = os.path.basename(ruta)
            with open(ruta, 'rb') as fh:
                crudo = fh.read()
            texto = crudo.decode('utf-16' if crudo[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8', 'replace')
            es_asa = bool(re.search(r'_(?:asa|ftd|rancid_asa|basura_asa)_', nombre))
            lineas = [t for t in re.split(r'[\r\n]+', texto) if t.strip()]
            if es_asa and not re.search(r'^(?:access-list|interface) ', texto, re.M):
                continue   # solo comandos show: no hay configuración
            malas = [t for t in lineas if F.es_config_asa(pares([t]))]
            self.assertEqual(bool(malas), es_asa, '%s: %s' % (nombre, malas[:3]))
            vistos[es_asa] += 1
            if es_asa:
                for cabeza in ('access-group', 'nat', 'ssh', 'route',
                               'object network'):   # show running-config <sección>
                    seccion = [t for t in lineas if re.match(r'%s (?!stricthostkeycheck|key-exchange|timeout|cipher|'
                                                             r'version)' % cabeza, t)]
                    if seccion:
                        self.assertTrue(F.es_config_asa(pares(seccion)), '%s: %s' % (nombre, seccion[:2]))
        self.assertGreaterEqual(vistos[True], 4)
        self.assertGreaterEqual(vistos[False], 10)


ENCABEZADO = ['Failover On ', 'Failover unit Primary', 'Failover LAN Interface: FOLINK GigabitEthernet1/8 (up)',
              'Version: Ours 9.14(3)18, Mate 9.14(3)18', 'Serial Number: Ours JAD0000AA01, Mate JAD0000AA02']
COLA = ['', 'Stateful Failover Logical Update Statistics', '        Link : ESTADO GigabitEthernet1/7 (up)']


def unidad(cual, rol, estado, interfaces=(), ranuras=('slot 0: ASA5516 hw/sw rev (3.1/9.14(3)18) status (Up Sys)',)):
    """Una unidad de show failover; estado es un texto (activo/en espera) o la lista de estados de sus grupos."""
    if isinstance(estado, str):
        out = ['\t%s host: %s - %s ' % (cual, rol, estado), '\t\tActive time: 100 (sec)']
    else:
        out = ['  %s host:    %s' % (cual, rol)]
        for i, e in enumerate(estado, 1):
            out += ['  Group %d       State:          %s' % (i, e), '                Active time:    100 (sec)']
        out.append('')
    return out + ['\t\t' + x for x in ranuras] + ['\t\t  ' + x for x in interfaces]


def contexto(otro, corp='Normal (Monitored)'):
    return ['Failover On ', 'Last Failover at: 14:20:45 UTC Dec 9 2026', '\tThis context: Active',
            '\t\tActive time: 1234 (sec)', '\t\t  Interface CORP (10.1.1.1): Normal (Monitored)',
            '\tPeer context: %s' % otro, '\t\tActive time: 0 (sec)', '\t\t  Interface CORP (10.1.1.2): %s' % corp,
            '', 'Stateful Failover Logical Update Statistics', '\tStatus: Configured.']


def failover(*lineas, cmd='show failover'):
    dev, n, _c, block = run_parser(E.leer_failover, 'cisco', cmd, '\n'.join(lineas))
    return dev, n, dev.facts['failover'], block


class TestFailover(unittest.TestCase):

    def test_activo_en_espera_como_siempre(self):
        dev, n, fo, block = failover(*(ENCABEZADO + unidad('This', 'Primary', 'Active',
                                                           ['Interface CORP (10.1.1.1): Normal (Monitored)'])
                                       + unidad('Other', 'Secondary', 'Standby Ready',
                                                ['Interface CORP (10.1.1.2): Normal (Monitored)'])
                                       + COLA))
        self.assertEqual((n, fo['state'], fo['unit'], fo['serial_ours'], fo['serial_mate']),
                         (3, 'On', 'Primary', 'JAD0000AA01', 'JAD0000AA02'))
        self.assertEqual([(u['unit'], u['model'], u['serial'], u['ha_role'], u['ha_state']) for u in dev.units],
                         [('this_host', 'ASA5516', 'JAD0000AA01', 'Primary', 'Active'),
                          ('other_host', 'ASA5516', 'JAD0000AA02', 'Secondary', 'Standby Ready')])
        self.assertEqual(dict(fo['other']['ifaces']), {'CORP': '10.1.1.2'})
        self.assertEqual((fo['this']['groups'], fo['this']['caidas'], fo['other']['caidas']), ([], [], []))
        self.assertEqual(fo['enlaces'], [('failover', 'FOLINK', 'up'), ('state', 'ESTADO', 'up')])
        self.assertIn('asa_signature', dev.flags)
        self.assertEqual(dev.facts['ha_mode'], 'failover On')
        self.assertFalse(block.truncated)

    def test_activo_activo(self):
        estados = ('Active', 'Standby Ready', 'Failed', 'Cold Standby')
        for a, b in itertools.product(estados, estados):
            dev, n, fo, _b = failover(*(ENCABEZADO + ['Group 1 last failover at: 08:10:11 UTC Dec 2 2026']
                                        + unidad('This', 'Primary', ['Active', 'Active']) + ['']
                                        + unidad('Other', 'Secondary', [a, b]) + COLA))
            self.assertEqual(n, 3)
            self.assertEqual(fo['other']['groups'], [('1', a), ('2', b)])
            self.assertEqual([(u['ha_role'], u['ha_state']) for u in dev.units],
                             [('Primary', 'Group 1 Active; Group 2 Active'),
                              ('Secondary', 'Group 1 %s; Group 2 %s' % (a, b))])

    def test_activo_activo_sin_grupos_no_inventa_estado(self):
        filtrado = ['  This host:    Primary', '  Other host:   Secondary']
        dev, n, fo, block = failover(*filtrado, cmd='show failover | include host')
        self.assertEqual((n, fo['this'], fo['other'], dev.units, block.truncated), (0, None, None, [], False))
        dev, _n, fo, block = failover(*(ENCABEZADO + unidad('This', 'Primary', ['Active']) + filtrado[1:]))
        self.assertEqual((fo['other'], block.truncated), (None, True))

    def test_cortado_antes_de_la_otra_unidad(self):
        for cual in ('This', 'Other'):
            _d, _n, _f, block = failover(*(ENCABEZADO + unidad(cual, 'Primary', 'Active')))
            self.assertTrue(block.truncated)
        _d, _n, _f, block = failover('Failover Off ', 'Failover unit Primary', 'Failover LAN Interface: not Configured')
        self.assertFalse(block.truncated)

    def test_dentro_de_un_contexto(self):
        """'This context' y 'Peer context': dos partes, sin decir qué equipo es cada una."""
        for estado in ('Standby Ready', 'Failed'):
            dev, n, fo, block = failover(*contexto(estado))
            self.assertEqual((n, block.truncated, dev.units), (3, False, []))
            self.assertEqual([(fo[k]['role'], fo[k]['state']) for k in ('this', 'other')],
                             [('This context', 'Active'), ('Peer context', estado)])
            self.assertEqual((dict(fo['other']['ifaces']), fo['other']['estados']['CORP']),
                             ({'CORP': '10.1.1.2'}, 'Normal (Monitored)'))
        self.assertTrue(failover(*contexto('Failed')[:4])[3].truncated)

    def test_interfaces_caidas(self):
        casos = [('Failed (Monitored)', True), ('Failed', True), ('No Link (Waiting)', True), ('No Link', True),
                 ('Normal (Monitored)', False), ('Normal (Waiting)', False), ('Unknown (Monitored)', False),
                 ('Testing (Monitored)', False), ('Link Down (Not-Monitored)', False),
                 ('Normal (Not-Monitored)', False), ('Failed (Not-Monitored)', False),
                 ('No Link (Not-Monitored)', False)]
        dirs = [('10.1.1.1', '10.1.1.1'), ('10.1.1.1/fe80::1', '10.1.1.1'), ('fe80::1', None), ('', None)]
        for (estado, caida), (ip, v4), ctx in itertools.product(casos, dirs, ('', 'ctx1 ')):
            nombre = 'ctx1/DMZ' if ctx else 'DMZ'
            _d, _n, fo, _b = failover(*(ENCABEZADO + unidad('This', 'Primary', 'Active', [
                'Interface CORP (10.1.2.1): Normal (Monitored)', '%sInterface DMZ (%s): %s' % (ctx, ip, estado)])
                + unidad('Other', 'Secondary', 'Standby Ready')))
            h = fo['this']
            self.assertEqual(h['caidas'], [nombre] if caida else [], (estado, ip, ctx))
            self.assertEqual((h['ifaces'].get(nombre), h['estados'][nombre]), (v4, estado))
            self.assertEqual(h['ifaces']['CORP'], '10.1.2.1')

    def test_ranuras(self):
        """El modelo es el de la ranura 0 o, si el equipo no la tiene, el de la primera; nunca el de un módulo."""
        def r(num, modelo):
            return 'slot %d: %s hw/sw rev (1.0/9.14(3)18) status (Up Sys)' % (num, modelo)
        for ranuras, modelo in (([r(0, 'ASA5520'), r(1, 'SSM-IDS-20')], 'ASA5520'),
                                ([r(1, 'SSM-IDS-20'), r(0, 'ASA5520')], 'ASA5520'),
                                ([r(1, 'ASA5516'), r(2, 'SFR5516')], 'ASA5516'),
                                ([r(3, 'ASA5585')], 'ASA5585'), (['slot 1: empty'], '')):
            dev, _n, _f, _b = failover(*(ENCABEZADO + unidad('This', 'Primary', 'Active', (), ranuras)
                                         + unidad('Other', 'Secondary', 'Failed', (), ranuras)))
            self.assertEqual([u['model'] for u in dev.units], [modelo, modelo])

    def test_enlaces(self):
        cab = [x.replace('(up)', '(Failed - No Switchover)') for x in ENCABEZADO]
        _d, _n, fo, _b = failover(*(cab + unidad('This', 'Primary', 'Active') +
                                    unidad('Other', 'Secondary', 'Standby Ready')
                                    + [x.replace('(up)', '(Failed)') for x in COLA]))
        self.assertEqual(fo['enlaces'], [('failover', 'FOLINK', 'Failed - No Switchover'),
                                         ('state', 'ESTADO', 'Failed')])


MODULOS = ['', 'Mod  Card Type                                    Model              Serial No. ',
           '---- -------------------------------------------- ------------------ -----------',
           '   1 ASA 5516-X with FirePOWER services, 8GE, AC, ASA5516            JAD0000AA01',
           ' ips Unknown                                      N/A                JAD0000AA01',
           ' sfr FirePOWER Services Software Module           ASA5516            ',
           '', 'Mod  MAC Address Range                 Hw Version   Fw Version   Sw Version     ',
           '---- --------------------------------- ------------ ------------ ---------------',
           '   1 00a2.ee00.0001 to 00a2.ee00.0009  3.1          1.1.8        9.14(3)18',
           '', 'Mod  Status             Data Plane Status     Compatibility',
           '---- ------------------ --------------------- -------------',
           '   1 Up Sys             Not Applicable        ']


class TestModulos(unittest.TestCase):

    def test_por_columna(self):
        esperado = [('1', 'ASA 5516-X with FirePOWER services, 8GE, AC,', 'ASA5516', 'JAD0000AA01', 4),
                    ('ips', 'Unknown', '', 'JAD0000AA01', 5),
                    ('sfr', 'FirePOWER Services Software Module', 'ASA5516', '', 6)]
        for lineas in (MODULOS, [x.rstrip() for x in MODULOS]):
            self.assertEqual([(m['mod'], m['descr'], m['pid'], m['sn'], m['linea'])
                              for m in E.leer_modulos(pares(lineas))], esperado)

    def test_valor_mas_ancho_que_su_columna(self):
        fila = '   0 ASA 5585-X Security Services Processor-20 with 8GE ASA5585-SSP-20     JAF0000AA01'
        m, = E.leer_modulos(pares(MODULOS[:3] + [fila]))
        self.assertEqual((m['mod'], m['pid'], m['sn']), ('0', 'ASA5585-SSP-20', 'JAF0000AA01'))
        self.assertEqual(m['descr'], 'ASA 5585-X Security Services Processor-20 with 8GE')

    def test_otras_tablas(self):
        self.assertEqual(E.leer_modulos(pares([
            'Mod  Ports             Module-Type                      Model           Status',
            '1    54     48x10/25G + 6x40/100G Ethernet Module  N9K-C93180YC-EX       active *'])), [])
        self.assertEqual(E.leer_modulos([]), [])


class _Dev(object):
    """Lo que usan nombres_y_usos y sin_acl_de_entrada de un equipo."""

    def __init__(self, *lineas, **kw):
        self.platform = kw.get('platform', 'cisco_ios')
        self.config_blocks = [{'family': 'cisco', 'file': 'c.txt', 'lines': pares(lineas)}]
        self.cfg = {}
        self.acl_rows, self.acl_meta, self.ifaces = kw.get('rows', []), kw.get('meta', {}), kw.get('ifaces', {})


def usos(nombre, *lineas):
    """Líneas (número) que usan la ACL, definida en la primera."""
    ini = 'access-list %s extended permit ip any any' % nombre
    defined, refs = U.nombres_y_usos(_Dev(ini, *lineas))
    assert defined[nombre] == 'c.txt:1', defined
    return [int(r.split(':')[1]) - 1 for r in refs.get(nombre, [])]


# Órdenes que usan una ACL (%s): también las que nadie previó en una lista de palabras
USAN = ['access-group %s in interface CORP', 'access-group %s global', ' ip access-group %s in', ' access-class %s in',
        ' match access-group name %s', ' match access-list %s', 'crypto map EXT 5 match address %s',
        'aaa authentication match %s CORP LOCAL', 'aaa accounting match %s CORP RADIUS',
        'wccp web-cache redirect-list %s', 'wccp 61 redirect-list OTRA group-list %s', ' network-acl %s',
        'pim rp-address 172.17.1.250 %s', 'ip pim rp-address 172.17.1.250 %s', ' vpn-filter value %s',
        ' split-tunnel-network-list value %s', '  filter value %s', 'nat (CORP) 0 access-list %s',
        'capture CAP type raw-data access-list %s interface WAN', ' match ip address OTRA %s', ' match ip next-hop %s',
        ' distribute-list %s in', 'ntp access-group peer %s', 'ip http access-class ipv4 %s', 'ip http access-class %s',
        'snmp-server community x RO %s', 'snmp-server community x view V RO %s', 'snmp-server community x %s',
        'snmp-server group G v3 priv access %s', 'ip nat inside source list %s interface Gi0/1 overload',
        ' neighbor 10.1.1.2 distribute-list %s out', 'snmp-server tftp-server-list %s', ' ip multicast boundary %s']
# Usos que solo se conocen por la mención suelta: valen con un nombre propio de la ACL, no con un número
SUELTOS = ['cts role-based permissions from 4 to 5 %s', 'orden-nueva %s',
           'dynamic-filter enable interface WAN clase %s']
# Menciones que no son un uso
NO_USAN = ['interface %s', ' nameif %s', 'object network %s', 'object-group service %s tcp',
           ' network-object object %s',
           ' group-object %s', 'nat (%s,WAN) source dynamic any interface',
           'nat (CORP,%s) source dynamic any interface',
           'static (%s,WAN) 198.51.100.6 10.1.9.6', 'username %s password *****', 'vlan %s',
           ' switchport access vlan %s',
           'group-policy %s attributes', ' default-group-policy %s', 'tunnel-group %s type ipsec-l2l',
           'route-map %s permit 10', 'class-map match-any %s', 'class-map %s', ' class %s', 'policy-map %s',
           'service-policy %s interface CORP', 'crypto map %s interface WAN', ' match ip address prefix-list %s',
           ' address-pools value %s', 'ip local pool %s 10.1.1.1-10.1.1.9', 'hostname %s', 'name 10.1.1.1 %s',
           ' description enlace %s', 'neighbor 10.1.1.2 description enlace %s', ' remark ver %s', 'banner motd ver %s',
           'snmp-server location %s', '! %s', 'no access-group %s in interface CORP', 'mac access-list extended %s',
           'ip as-path access-list %s permit ^$', ' neighbor 10.1.1.2 filter-list %s in']


class TestUsos(unittest.TestCase):

    def test_todo_uso_cuenta(self):
        for nombre, lineas in (('PROPIA', USAN + SUELTOS), ('23', USAN)):
            for t in lineas:
                self.assertEqual(usos(nombre, t % nombre), [1], t % nombre)

    def test_no_es_un_uso(self):
        for nombre, t in itertools.product(('PROPIA', '23'), NO_USAN):
            self.assertEqual(usos(nombre, t % nombre), [], t % nombre)

    def test_cada_palabra_de_las_listas(self):
        self.assertFalse(U.TRAS_ACL & U.TRAS_OTRO)
        for nombre in ('PROPIA', '23'):
            for w in sorted(U.TRAS_OTRO):
                self.assertEqual(usos(nombre, 'orden %s %s' % (w, nombre), '%s x %s' % (w, nombre)), [], w)
            for w in sorted(U.TRAS_ACL):
                self.assertEqual(usos(nombre, 'orden %s %s' % (w, nombre)), [1], w)

    def test_nombre_compartido(self):
        """Con el nombre de una interfaz o de otra cosa, solo vale tras una palabra que remite a una ACL."""
        for t in NO_USAN[:4] + ['class-map match-any %s', 'route-map %s permit 10', 'group-policy %s attributes']:
            defs = t % 'CORP'
            for otra in ('route CORP 10.9.0.0 255.255.0.0 10.1.1.2 1', 'ssh 10.1.0.0 255.255.0.0 CORP',
                         'mtu CORP 1500'):
                self.assertEqual(usos('CORP', defs, otra), [], (defs, otra))
            for uso in USAN:
                self.assertEqual(usos('CORP', defs, uso % 'CORP'), [2], (defs, uso))

    def test_varias_acl_en_una_linea(self):
        _d, refs = U.nombres_y_usos(_Dev('access-list 101 permit ip any any', 'access-list 102 permit ip any any',
                                         'access-list CORP extended permit ip any any', 'interface CORP',
                                         ' match ip address 101 102', 'aaa authentication match 101 CORP LOCAL'))
        self.assertEqual(dict(refs), {'101': ['c.txt:5', 'c.txt:6'], '102': ['c.txt:5']})

    def test_numero_suelto(self):
        for t in (' bandwidth 23', ' ip address 10.1.1.23 255.255.255.0', ' standby 23 ip 10.1.1.1',
                  'logging buffered 23',
                  ' switchport trunk allowed vlan 10,23,30', 'dialer-list 23 protocol ip permit'):
            self.assertEqual(usos('23', t), [], t)

    def test_una_nota_no_da_nombres(self):
        for t in ('description user PROPIA', 'banner motd class PROPIA', 'remark object PROPIA'):
            self.assertEqual(usos('PROPIA', t, 'orden-nueva PROPIA'), [2], t)

    def avisos(self, *lineas, **kw):
        """(líneas que usan PROPIA, motivo de cobertura); la primera línea es la 1."""
        dev = _Dev(*lineas + ('access-list PROPIA permit ip any any',), **kw)
        refs = U.nombres_y_usos(dev)[1]
        return [int(x.split(':')[1]) for x in refs['PROPIA']], dev.cfg['_fw11_parte']

    def test_aviso_de_varias_lineas(self):
        for orden, c in itertools.product(('banner motd', 'banner exec', 'menu M title', 'aaa authentication banner',
                                           'aaa authentication fail-message', 'vacant-message'), ('^C', '\x03')):
            abre = '%s %s' % (orden, c)
            for fin in (c, 'adios ' + c):
                self.assertEqual(self.avisos(abre, 'acceso PROPIA restringido', fin, 'orden-nueva PROPIA'),
                                 ([4], ''), (abre, fin))
            self.assertEqual(self.avisos(abre + ' hola PROPIA ' + c, 'orden-nueva PROPIA'), ([2], ''), abre)

    def test_aviso_sin_cierre(self):
        """No se come lo que sigue, y la cobertura dice qué texto no se sabe dónde termina."""
        casos = [(['banner motd ^C', 'hola', 'orden-nueva PROPIA'], [3], ['motd" (c.txt:1)']),
                 (['banner motd ^C', 'hola', 'orden-nueva PROPIA', 'banner exec ^C', 'ver PROPIA', '^C',
                   'orden-nueva PROPIA'], [3, 7], ['motd" (c.txt:1)']),
                 (['banner motd ^C', 'orden-nueva PROPIA', 'banner exec ^C hola ^C'], [2], ['motd" (c.txt:1)']),
                 (['banner motd ^C', 'orden-nueva PROPIA', 'menu M title ^C', 'orden-nueva PROPIA'], [2, 4],
                  ['motd" (c.txt:1)', 'menu M title" (c.txt:3)']),
                 (['banner motd ', 'hola', '', 'orden-nueva PROPIA'], [4], ['motd" (c.txt:1)']),
                 (['banner motd #', 'hola', '#', 'orden-nueva PROPIA'], [4], ['motd" (c.txt:1)'])]
        for lineas, esperado, textos in casos:
            refs, motivo = self.avisos(*lineas)
            self.assertEqual(refs, esperado, lineas)
            self.assertTrue(motivo.startswith('partly evaluated: '), motivo)
            self.assertEqual(motivo.count('(c.txt:'), len(textos), motivo)
            for x in textos:
                self.assertIn(x, motivo)

    def test_en_un_asa_cada_linea_del_aviso_lleva_su_orden(self):
        for plataforma in ('cisco_asa', 'cisco_ftd'):
            for lineas in (['banner motd ^C', 'orden-nueva PROPIA'],
                           ['banner motd ^C', 'orden-nueva PROPIA', 'banner motd ver PROPIA', 'banner motd ^C']):
                self.assertEqual(self.avisos(*lineas, platform=plataforma), ([2], ''), lineas)

    def test_definiciones(self):
        defined, _r = U.nombres_y_usos(_Dev(
            'access-list alert-interval 300', 'access-list deny-flow-max 4096', 'access-list compiled',
            'access-list hardware capture', 'ip access-list logging interval 10',
            'ip access-list log-update threshold 5',
            'access-list 10 permit any', 'access-list SPLIT standard permit 10.1.0.0 255.255.0.0',
            'ip access-list extended NOMBRADA', 'access-list CORP_in extended permit ip any any'))
        self.assertEqual(list(defined), ['10', 'SPLIT', 'NOMBRADA', 'CORP_in'])
        dev = _Dev('access-list 10 permit any', 'access-list SPLIT standard permit any',
                   'ip access-list extended NOMBRADA')
        U.nombres_y_usos(dev)
        self.assertEqual(dev.cfg['_acl_kinds'], {'10': 'standard', 'SPLIT': 'standard', 'NOMBRADA': 'extended'})

    def test_otra_familia(self):
        dev = _Dev('access-list CORP_in extended permit ip any any')
        dev.config_blocks[0]['family'] = 'edgeos'
        self.assertEqual(dict(U.nombres_y_usos(dev)[0]), {})


def interfaz(nameif, **kw):
    return dict({'interface': nameif + '0', 'nameif': nameif, 'management_only': False, 'ipv4': '10.1.1.1',
                 'refs': []}, **kw)


def sin_acl(ifaces, meta=None, rows=()):
    dev = _Dev(ifaces=dict((x['nameif'], x) for x in ifaces), meta=meta or {}, rows=list(rows))
    return [x['nameif'] for x in U.sin_acl_de_entrada(None, dev)]


class TestSinAcl(unittest.TestCase):

    def test_que_interfaces_cuentan(self):
        self.assertEqual(sin_acl([interfaz('WAN', ipv4='', ip_dynamic='dhcp'),
                                  interfaz('WAN2', ipv4='', ip_dynamic='pppoe'),
                                  interfaz('CORP'), interfaz('GEST', management_only=True), interfaz('SIN_IP', ipv4=''),
                                  interfaz('APAGADA', cfg_shutdown=True), interfaz('')]), ['WAN', 'WAN2', 'CORP'])

    def test_que_aplicaciones_protegen(self):
        dos = [interfaz('WAN'), interfaz('CORP')]
        for meta, faltan in (({'applied': ['in:wan']}, ['CORP']), ({'applied': ['in:WAN', 'in:CORP']}, []),
                             ({'applied': ['out:WAN']}, ['WAN', 'CORP']), ({'applied': ['global']}, []),
                             ({}, ['WAN', 'CORP']),
                             ({'applied': ['in:WAN', 'in:CORP'], 'cp_only': {'in:WAN'}, 'control_plane': True},
                              ['WAN']),
                             ({'applied': ['in:WAN'], 'cp_only': set(), 'control_plane': True}, ['CORP']),
                             ({'applied': ['in:WAN'], 'cp_only': True}, ['WAN', 'CORP']),
                             ({'applied': ['global'], 'cp_only': {'global'}}, ['WAN', 'CORP']),
                             ({'applied': ['in:WAN'], 'control_plane': True}, ['WAN', 'CORP'])):
            self.assertEqual(sin_acl(dos, {'A': meta}), faltan, meta)

    def test_clases_que_no_filtran_ip(self):
        for clase, faltan in (('ethertype', ['WAN']), ('webtype', ['WAN']), ('', []), (None, [])):
            row = {'acl': 'A'} if clase is None else {'acl': 'A', 'acl_kind': clase}
            self.assertEqual(sin_acl([interfaz('WAN')], {'A': {'applied': ['in:WAN']}}, [row]), faltan)


class TestDePuntaAPunta(_Corrida):

    @contextlib.contextmanager
    def enganchado(self):
        """Antes del enganche, FW-11 llama a la función vieja: aquí se cambia por la nueva."""
        if hasattr(V12, '_acl_names_and_refs'):
            with mock.patch.object(V12, '_acl_names_and_refs', U.nombres_y_usos):
                yield
        else:
            yield

    def test_fw11(self):
        cuerpo = ['access-list %s extended permit ip any any' % x for
                  x in ('AUT', 'CACHE', 'DAPNET', 'RPACL', 'MUERTA')]
        cuerpo += ['aaa authentication match AUT outside LOCAL', 'wccp web-cache redirect-list CACHE',
                   'pim rp-address 10.71.0.250 RPACL', 'dynamic-access-policy-record PROV', ' network-acl DAPNET']
        with self.enganchado():
            run = self.corrida({'fw.txt': asa('lab-fw-09', 'show running-config', cuerpo)})
        self.assertEqual([f['object'] for f in self.hallazgos(run, 'lab-fw-09', 'FW-11')], ['MUERTA'])

    def test_d61_un_ios_con_una_nota_en_su_acl(self):
        cuerpo = ['ip http server', 'access-list 23 remark extended permit de gestion',
                  'access-list 23 permit 10.1.1.0 0.0.0.255',
                  'line vty 0 4', ' access-class 23 in', ' transport input telnet']
        with self.enganchado():
            run = self.corrida({'sw.txt': ios('lab-sw-09', 'show running-config', cuerpo)})
        self.assertIn(self.equipo(run, 'lab-sw-09')['platform'], ('cisco_ios', 'cisco_iosxe'))
        self.assertEqual(self.equipo(run, 'lab-sw-09')['config_complete'], 'yes')
        for check in ('MG-01', 'MG-03'):
            self.assertEqual(len(self.hallazgos(run, 'lab-sw-09', check)), 1, check)
        self.assertEqual(self.hallazgos(run, 'lab-sw-09', 'FW-11'), [])


VERSION = ['lab-fw-09# show version', 'Cisco Adaptive Security Appliance Software Version 9.14(3)18', '',
           'lab-fw-09 up 100 days 1 hours', '', 'Hardware:   ASA5516, 8192 MB RAM, CPU Atom C2000 series 2416 MHz', '',
           'Serial Number: JAD0000AA01']


class TestEnganche(_Corrida):
    """Lo que solo se ve cuando los archivos grandes usan estos módulos."""

    def objetos(self, lineas, check, did='lab-fw-09'):
        """Objetos y descripciones de los hallazgos; deja la corrida en self.run_."""
        self.vez = getattr(self, 'vez', 0) + 1
        self.run_ = self.corrida({'fw.txt': lineas}, 'in%d' % self.vez)
        return [(f['object'], f['description']) for f in self.hallazgos(self.run_, did, check)]

    def failover(self, lineas, check, prompt='lab-fw-09# '):
        cap = VERSION + ['lab-fw-09# show failover'] + lineas + ['lab-fw-09# ']
        out = self.objetos([x.replace('lab-fw-09# ', prompt) for x in cap], check)
        self.assertEqual(self.cobertura(self.run_, 'lab-fw-09', 'ST-02'), ('yes', 'evaluated'))
        self.assertEqual([c['status'] for c in self.run_.tables['commands'] if c['status'] != 'parsed'], [])
        return out

    def gravedad(self):
        return [f['severity'] for f in self.hallazgos(self.run_, 'lab-fw-09', 'ST-02')]

    def test_st02_mira_cada_grupo(self):
        sano = unidad('This', 'Primary', ['Active', 'Active'])
        for estados, malo in ((['Standby Ready', 'Standby Ready'], False), (['Active', 'Standby Ready'], False),
                              (['Failed', 'Failed'], True), (['Standby Ready', 'Failed'], True),
                              (['Standby Ready', 'Not Detected'], True)):
            h = self.failover(ENCABEZADO + sano + unidad('Other', 'Secondary', estados) + COLA, 'ST-02')
            texto = 'Degraded failover: Secondary Group 1 %s; Group 2 %s.' % tuple(estados)
            self.assertEqual(h, [('failover', texto)] if malo else [], estados)
            self.assertEqual(self.gravedad(), ['high'] if malo else [], estados)

    def test_st02_un_par_normal_es_high(self):
        for estado in ('Failed', 'Cold Standby', 'Not Detected'):
            h = self.failover(ENCABEZADO + unidad('This', 'Primary', 'Active') + unidad('Other', 'Secondary', estado)
                              + COLA, 'ST-02')
            self.assertEqual(h, [('failover', 'Degraded failover: Secondary %s.' % estado)])
            self.assertEqual(self.gravedad(), ['high'], estado)

    def test_st02_apagado(self):
        """Apagado en un par (con su enlace configurado) nadie toma el relevo; en un equipo solo es lo normal."""
        texto = 'Degraded failover: it is turned off, with the failover link FOLINK configured.'
        for apagado in ('Failover Off ', 'Failover Off (pseudo-Standby)'):
            for lan, malo in (('FOLINK GigabitEthernet0/3 (up)', True), ('FOLINK GigabitEthernet0/3 (Failed - No Switchover)', True),
                              ('not Configured', False)):
                h = self.failover([apagado, 'Failover unit Primary', 'Failover LAN Interface: ' + lan], 'ST-02')
                self.assertEqual(h, [('failover', texto)] if malo else [], (apagado, lan))
                self.assertEqual(self.gravedad(), ['high'] if malo else [], (apagado, lan))

    def test_st02_interfaz_caida(self):
        for estado, malo in (('Failed (Monitored)', True), ('No Link (Waiting)', True), ('Failed', True),
                             ('No Link (Not-Monitored)', False), ('Normal (Monitored)', False)):
            h = self.failover(ENCABEZADO + unidad('This', 'Primary', 'Active')
                              + unidad('Other', 'Secondary', 'Standby Ready',
                                       ['Interface GEST (192.168.1.2): %s' % estado]) + COLA, 'ST-02')
            texto = 'Degraded failover: Secondary interface GEST failed.'
            self.assertEqual(h, [('failover', texto)] if malo else [], estado)
            self.assertEqual(self.gravedad(), ['high'] if malo else [], estado)

    def test_st02_en_un_contexto(self):
        self.assertEqual(self.failover(contexto('Standby Ready'), 'ST-02'), [])
        self.assertEqual(self.failover(contexto('Failed'), 'ST-02'),
                         [('failover', 'Degraded failover: Peer context Failed.')])
        self.assertEqual(self.failover(contexto('Standby Ready', 'Failed (Monitored)'), 'ST-02'),
                         [('failover', 'Degraded failover: Peer context interface CORP failed.')])
        self.assertEqual(self.gravedad(), ['medium'])   # sin muestra real (SUPUESTOS, P09-1)

    def test_ha01_la_secundaria_tiene_todos_los_grupos(self):
        for estados, todos in ((['Active', 'Active'], True), (['Active'], True), ('Active', True),
                               (['Active', 'Standby Ready'], False), (['Standby Ready', 'Standby Ready'], False),
                               ('Standby Ready', False)):
            otro = 'Standby Ready' if isinstance(estados, str) else ['Standby Ready'] * len(estados)
            for a, b in (('This', 'Other'), ('Other', 'This')):
                partes = unidad(a, 'Secondary', estados) + unidad(b, 'Primary', otro)
                h = self.failover(ENCABEZADO + partes + COLA, 'HA-01',
                                  'lab-fw-09/sec/act# ' if a == 'This' else 'lab-fw-09/pri/stby# ')
                self.assertEqual(len(h), int(todos), (estados, a))
                self.assertEqual(self.cobertura(self.run_, 'lab-fw-09', 'HA-01'), ('yes', 'evaluated'))

    def test_ha01_en_un_contexto_sale_del_prompt(self):
        self.assertEqual(len(self.failover(contexto('Standby Ready'), 'HA-01', 'lab-fw-09/sec/act# ')), 1)
        self.assertEqual(self.failover(contexto('Standby Ready'), 'HA-01', 'lab-fw-09/pri/act# '), [])

    def test_fw12_interfaz_con_ip_dinamica(self):
        for ip in ('dhcp setroute', 'pppoe setroute', '198.51.100.2 255.255.255.240'):
            cuerpo = ['interface GigabitEthernet0/1', ' nameif WAN', ' security-level 0', ' ip address ' + ip, '!',
                      'access-list A extended deny ip any any', 'access-group A in interface outside']
            h = self.objetos(asa('lab-fw-09', 'show running-config', cuerpo), 'FW-12')
            self.assertEqual([x[0] for x in h], ['WAN'], ip)

    def test_un_asa_por_secciones(self):
        """Sin show version, la plataforma sale de la sintaxis: en la configuración y en show access-list."""
        p = 'lab-fw-09# '
        secciones = [p + 'show running-config access-list', 'access-list CORP_in extended permit ip any4 any4 ',
                     p + 'show running-config access-group', 'access-group CORP_in in interface CORP',
                     p + 'show running-config ssh', 'ssh 0.0.0.0 0.0.0.0 WAN', 'ssh timeout 5', p]
        contadores = [p + 'show access-list', 'access-list CORP_in; 1 elements; name hash: 0x12345678',
                      'access-list CORP_in line 1 extended permit ip any4 any4 (hitcnt=9) 0x01020304 ', p]
        for lineas, check in ((secciones, 'FW-01'), (secciones, 'MG-02'), (contadores, 'FW-01')):
            self.assertEqual(len(self.objetos(lineas, check)), 1, (check, lineas[0]))
            self.assertEqual(self.equipo(self.run_, 'lab-fw-09')['platform'], 'cisco_asa')

    def test_fw11_con_un_aviso_sin_cierre(self):
        acl = ['access-list MUERTA extended permit ip any any', 'access-list VIVA extended permit ip any any',
               'access-group VIVA in interface outside']
        for aviso in (['banner motd ^C'], ['banner motd ^C', 'banner motd Acceso restringido']):
            h = self.objetos(asa('lab-fw-09', 'show running-config', aviso + acl), 'FW-11')
            self.assertEqual([x[0] for x in h], ['MUERTA'])
            self.assertEqual(self.cobertura(self.run_, 'lab-fw-09', 'FW-11'), ('yes', 'evaluated'))
        cuerpo = ['access-list 23 permit 10.1.1.0 0.0.0.255', 'access-list 24 permit 10.1.1.0 0.0.0.255',
                  'snmp-server community ***** RO 23', 'banner motd ^C', 'Acceso restringido', '^C', '!',
                  'line vty 0 4', ' access-class 23 in']
        for lineas, parte in ((cuerpo, False), (cuerpo[:2] + cuerpo[3:5] + cuerpo[6:], True)):
            h = self.objetos(ios('lab-sw-09', 'show running-config', lineas), 'FW-11', 'lab-sw-09')
            self.assertEqual([x[0] for x in h], ['24'])
            si, motivo = self.cobertura(self.run_, 'lab-sw-09', 'FW-11')
            self.assertEqual((si, motivo.startswith('partly evaluated: ')), ('no' if parte else 'yes', parte), motivo)


if __name__ == '__main__':
    unittest.main()
