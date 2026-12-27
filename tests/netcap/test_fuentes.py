# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (COR-4): motor/netcap/fuentes.py. Que todo parser y toda verificación estén declarados, y cuándo una
salida es un error, trae datos o cierra una configuración. Solo muestras sintéticas."""

import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
MOTOR = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'motor')
if MOTOR not in sys.path:
    sys.path.insert(0, MOTOR)

import netcap_parser as N  # noqa: E402
from netcap import fuentes as F  # noqa: E402


ROUTEROS = '''[admin@lab-mt-94] > /system resource print
  version: 7.11.2 (stable)
  board-name: RB5009
[admin@lab-mt-94] > /snmp print
  enabled: yes
  contact:
[admin@lab-mt-94] > /snmp community print detail
 0 * name="publica" addresses=::/0 security=none read-access=yes
[admin@lab-mt-94] > /quit
'''
# Un par de WireGuard viejo, con la hora del equipo: sin ella, ST-05 queda en parte (D-128)
EDGEOS = '''admin@lab-er-95:~$ show date
Tue Dec  1 15:20:11 UTC 2026
admin@lab-er-95:~$ sudo wg show all endpoints
wg0\tQ1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8L9z0X1c=\t198.51.100.41:51820
admin@lab-er-95:~$ sudo wg show all latest-handshakes
wg0\tQ1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8L9z0X1c=\t1738368000
admin@lab-er-95:~$ exit
'''
MUESTRAS = ('samples/inputs/01_ftd_lab-ftd-01.txt', 'samples/inputs/02_asa_lab-asa-01.txt',
            'samples/inputs/03_iosxe_lab-core-01.txt', 'samples/inputs/04_edgeos_lab-wan-r1.txt',
            'samples/inputs/05_routeros_lab-hub-01.txt', 'samples/inputs/07_pfsense_lab-pf-01.txt',
            'samples/inputs/14_v121_edgeos_lab-er-22.txt', 'samples/inputs/18_v121_pfsense_lab-pf-25.txt',
            'samples/inputs/26_v124_ios_lab-sw-50.txt', 'samples/inputs/29_v125_ios_lab-sw-53.txt',
            'fixtures_v12/inputs/chk_edge_r5.txt', 'fixtures_v12/inputs/chk_ios_rt7.txt',
            'fixtures_v12/inputs/chk_pf_pf4.txt', 'fixtures_v12/inputs/int_asa_fw2.txt',
            'fixtures_v12/inputs/p3_asa_fw3.txt', 'fixtures_v12/inputs/p3_edge_r3.txt',
            'fixtures_v12/inputs/sec_asa_fw1.txt', 'fixtures_v12/inputs/sec_edgeos_er1.txt',
            'fixtures_v12/inputs/sec_ios_sw1.txt', 'fixtures_v12/inputs/chk_rt3_a.txt')
# Lo que esas muestras no traen: un hallazgo que sale de una lista de VLAN, de ARP, de NTP, de SA o de vecinos
IOS = '''lab-sw-81#show running-config
Building configuration...

version 15.2
hostname lab-sw-81
interface GigabitEthernet1/0/1
 switchport mode trunk
 switchport trunk allowed vlan 10,77
interface GigabitEthernet1/0/2
 no switchport
 ip address 10.94.1.1 255.255.255.0
 ip ospf 1 area 0
interface GigabitEthernet1/0/3
 no switchport
 ip address 10.94.2.1 255.255.255.0
crypto map CM 10 ipsec-isakmp
 set peer 198.51.100.10
ntp server 192.0.2.1
ip route 10.95.0.0 255.255.0.0 10.94.1.77
end
lab-sw-81#show vlan brief
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Gi1/0/9
10   USERS                            active    Gi1/0/8
lab-sw-81#show interfaces trunk

Port        Mode             Encapsulation  Status        Native vlan
Gi1/0/1     on               802.1q         trunking      1

Port        Vlans allowed on trunk
Gi1/0/1     10,77
lab-sw-81#show ip interface brief
Interface              IP-Address      OK? Method Status                Protocol
GigabitEthernet1/0/2   10.94.1.1       YES NVRAM  up                    up
GigabitEthernet1/0/3   10.94.2.1       YES NVRAM  up                    down
lab-sw-81#show ip arp
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  10.94.1.1               -   0011.2233.4455  ARPA   GigabitEthernet1/0/2
Internet  10.94.1.5               3   0011.2233.4466  ARPA   GigabitEthernet1/0/2
lab-sw-81#show ip route
Codes: L - local, C - connected, S - static

      10.0.0.0/8 is variably subnetted, 3 subnets, 3 masks
C        10.94.1.0/24 is directly connected, GigabitEthernet1/0/2
L        10.94.1.1/32 is directly connected, GigabitEthernet1/0/2
S        10.95.0.0/16 [1/0] via 10.94.1.77
lab-sw-81#show ntp associations

  address         ref clock       st   when   poll reach  delay  offset   disp
 ~192.0.2.1       .INIT.          16      -   1024     0  0.000   0.000 15937.
 * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured
lab-sw-81#show crypto isakmp sa
IPv4 Crypto ISAKMP SA
dst             src             state          conn-id status
198.51.100.99   198.51.100.1    QM_IDLE           1001 ACTIVE
lab-sw-81#show ip ospf interface
GigabitEthernet1/0/2 is up, line protocol is up
  Internet Address 10.94.1.1/24, Area 0, Attached via Interface Enable
  Process ID 1, Router ID 10.94.1.1, Network Type BROADCAST, Cost: 1
  Transmit Delay is 1 sec, State DR, Priority 1
  Neighbor Count is 0, Adjacent neighbor count is 0
lab-sw-81#show ip ospf neighbor

Neighbor ID     Pri   State           Dead Time   Address         Interface
10.94.2.9         1   FULL/DR         00:00:35    10.94.2.9       GigabitEthernet1/0/3
lab-sw-81#show ip http server status
HTTP server status: Disabled
HTTP server port: 80
HTTP secure server status: Disabled
lab-sw-81#exit
'''
PFSENSE = '''[2.7.2-RELEASE][admin@lab-pf-82.lab.example]/root: swanctl --list-conns
con1: IKEv2, no reauthentication, rekeying every 28800s
  local:  198.51.100.1
  remote: 198.51.100.40
  con1: TUNNEL, rekeying every 3600s
    local:  10.94.0.0/24
    remote: 10.95.0.0/24
[2.7.2-RELEASE][admin@lab-pf-82.lab.example]/root: swanctl --list-sas
con2: #7, ESTABLISHED, IKEv2, 0123456789abcdef_i* fedcba9876543210_r
  local  '198.51.100.1' @ 198.51.100.1[500]
  remote '198.51.100.41' @ 198.51.100.41[500]
[2.7.2-RELEASE][admin@lab-pf-82.lab.example]/root: pfctl -sr
block drop in log inet all label "Default deny rule IPv4"
pass in quick on igb1 inet proto tcp from any to <WEB> port = https flags S/SA keep state label "USER_RULE: Web"
[2.7.2-RELEASE][admin@lab-pf-82.lab.example]/root: pfctl -t WEB -T show
   10.94.0.10
[2.7.2-RELEASE][admin@lab-pf-82.lab.example]/root: exit
'''
ASA = '''lab-fw-83# show running-config
: Saved
ASA Version 9.12(4)
hostname lab-fw-83
tunnel-group 198.51.100.77 type ipsec-l2l
tunnel-group 198.51.100.77 ipsec-attributes
: end
lab-fw-83# show crypto ikev2 sa
There are no IKEv2 SAs
lab-fw-83# exit
'''
# Lo que responde un equipo a un comando que no tiene o que se tecleó mal
RECHAZOS = ("% Invalid input detected at '^' marker.", "ERROR: % Invalid input detected at '^' marker.", '% Incomplete command.',
            "% Invalid command at '^' marker.", '% Ambiguous command:  "sh i"', '% Unrecognized command', 'Error: Unknown command',
            '% Error: Unrecognized command.', 'Invalid command: [show foo]', 'Syntax error: Illegal parameter', '-sh: foo: command not found',
            'bad command name foo (line 1 column 2)', 'expected end of command (line 1 column 9)', '% Type "show ?" for a list of subcommands',
            '% This command is not supported on this platform')
# Pares que ninguna muestra puede dar: en pfSense solo se evalúan FW-01, FW-04, FW-07 a FW-10
SIN_PAR = [(c, 'pf') for c in ('FW-02', 'FW-03', 'FW-05', 'FW-06')] + [('FW-06', 'pf_tables'), ('FW-14', 'pf_tables')]
# Verificaciones cuyo hallazgo dice que algo NO está: con una salida a medias no pueden salir de nuevas
AFIRMAN = ('MG-01', 'MG-02', 'MG-03', 'MG-04', 'MG-05', 'MG-06', 'MG-08', 'MG-09', 'MG-10', 'FW-09', 'FW-11', 'FW-12', 'ST-06',
           'HA-02', 'RT-01', 'RT-04', 'L2-01')


def numeradas(*textos):
    return list(enumerate(textos, 1))


class _Equipo(object):
    """Lo que las reglas de fuentes miran de un equipo."""

    def __init__(self, comandos=(), alcance='', rutas=(), flags=(), bloques=(), plataforma='cisco_ios'):
        self.platform = plataforma
        self.commands = [dict({'parser': p, 'command': c, 'status': e}, **(x[0] if x else {})) for p, c, e, *x in comandos]
        self.routes, self.flags, self.config_blocks, self._alcance = list(rutas), set(flags), list(bloques), alcance

    def config_scope(self):
        return self._alcance


class TestDeclaraciones(unittest.TestCase):
    """Olvidar un parser o una verificación nuevos hace fallar estas pruebas."""

    def test_verificaciones(self):
        self.assertEqual(set(F.USA) | set(F.SIN_FUENTE), set(N.CHECKS))
        self.assertEqual(set(F.USA) & set(F.SIN_FUENTE), set())
        self.assertEqual(set(f for v in F.USA.values() for f in v), set(F.FAMILIAS))

    def test_parsers(self):
        de_familia = set(p for v in F.FAMILIAS.values() for p in v)
        sin_uso = F.SIN_VERIFICACION
        self.assertEqual(len(sin_uso), len(set(sin_uso)))
        self.assertEqual(de_familia & set(sin_uso), set())
        registrados = set(x.__name__ for e in N.PARSER_REGISTRY for x in e if callable(x) and x.__name__.startswith('parse_'))
        self.assertGreater(len(registrados), 100)
        self.assertEqual(de_familia | set(sin_uso), registrados)
        self.assertLessEqual(set(F.VACIO), registrados)

    def test_verificaciones_con_excepcion(self):
        for c in F.SIN_SUPLENTE + F.SOLO_SALIDA:
            self.assertIn(c, F.USA)
        for c in F.TRAS_EDGEOS:
            self.assertIn('config', F.USA[c])
        self.assertEqual(F.TRAS_EDGEOS['MG-09'], F.TRAS_EDGEOS['MG-08'])   # se deciden juntas (_mg08_mg09)
        for c, (familias, plataformas) in F.SOLO_EN.items():
            self.assertLessEqual(set(familias), set(F.USA[c]))
            self.assertLessEqual(set(plataformas), set(N.COMMAND_CATALOG))
        for c, familia in F.CONFIG_RESPONDE.items():
            self.assertIn(familia, F.USA[c])
        self.assertLessEqual(set(F.PRUEBAN), set(F.FAMILIAS))


class TestSalidas(unittest.TestCase):
    def test_estado_de_error(self):
        for t in ('% Authorization failed.', '% Invalid input detected', 'ERROR: % Invalid Hostname', 'Permission denied',
                  'Command authorization failed', '-sh: foo: command not found', 'ssh: connect to host: Connection timed out'):
            self.assertTrue(F.estado_de_error([t], 1), t)
            self.assertTrue(F.estado_de_error(['   ^', t], 2), t)
            self.assertFalse(F.estado_de_error([t], 5), t)
        for t in ('%NTP is not enabled.', '% BGP not active', '% No such process', '%LINK-3-UPDOWN: Interface Gi1/0/1, down',
                  '%SYS-5-CONFIG_I: Configured from console', 'Errors: 0', 'There are no IKEv1 SAs', ''):
            self.assertFalse(F.estado_de_error([t], 1), t)

    def test_no_admitido(self):
        """El equipo no tiene el comando o no se tecleó bien, frente a una lectura que falló."""
        for t in RECHAZOS:
            self.assertTrue(F.no_admitido(['   ^', t]), t)
        for t in ('% Authorization failed.', 'Command authorization failed', 'Permission denied', 'ERROR: % Invalid Hostname',
                  'ssh: connect to host: Connection timed out', 'ERROR: Unable to read', '% No such neighbor', ''):
            self.assertFalse(F.no_admitido([t]), t)

    def test_trae_datos(self):
        for t in ('10.94.0.1  5  0011.2233.4455', 'Peer 10.94.0.1 is up', 'Vlan10 active 0 1'):
            self.assertTrue(F.trae_datos('parse_arp', t), t)
        for t in ('Codes: L - local, 2 - level-2', 'Total entries: 0', 'Address  Age  Hardware', '# 3 comentarios',
                  ' N1 - OSPF NSSA external type 1'):
            self.assertFalse(F.trae_datos('parse_arp', t), t)

    def test_no_reconocida(self):
        datos = numeradas('Peer table', '10.94.0.1 up 5')
        self.assertTrue(F.no_reconocida('parse_arp', 'show arp', datos))
        self.assertFalse(F.no_reconocida('parse_arp', 'show arp', numeradas('There are no entries', '10.94.0.1 up 5')))
        self.assertFalse(F.no_reconocida(F.CONFIG[0], 'show running-config', datos))
        for c in ('show interfaces history', 'sh int link', 'show mac address-table count', 'show ip bgp received-routes'):
            self.assertFalse(F.no_reconocida('parse_interface_detail', c, datos), c)


class TestCierre(unittest.TestCase):
    def test_marcas(self):
        for familia, marca in F.FINALES.items():
            entera = numeradas('hostname LAB', marca, 'Connection closed')
            self.assertTrue(F.config_cerrada(familia, entera), familia)
            self.assertFalse(F.config_cerrada(familia, entera[:1]), familia)
            self.assertTrue(F.trae_cierre(F.CONFIG[0], entera), familia)
            self.assertFalse(F.trae_cierre(F.CONFIG[0], entera[:1]), familia)
            self.assertFalse(F.trae_cierre('parse_arp', entera), familia)

    def test_sin_marca_nunca_cierran(self):
        for familia in ('nxos', 'os10', 'hios', ''):
            self.assertFalse(F.config_cerrada(familia, numeradas('hostname LAB', 'end', ': end')), familia)

    def test_ise(self):
        self.assertTrue(F.config_cerrada('ise', numeradas('hostname LAB', 'icmp echo on')))
        self.assertFalse(F.config_cerrada('ise', numeradas('hostname LAB', 'cdp timer 60')))

    def test_edgeos_en_orden(self):
        nodos = ['set firewall all-ping enable', 'set interfaces ethernet eth0', 'set service ssh port 22',
                 'set system host-name LAB', 'set system time-zone UTC']
        self.assertEqual(F.visto_edgeos(numeradas(*nodos)), 'system time-zone')
        self.assertTrue(F.config_cerrada('edgeos', numeradas(*nodos)))
        self.assertFalse(F.config_cerrada('edgeos', numeradas(*nodos[:4])))
        self.assertEqual(F.visto_edgeos(numeradas(*reversed(nodos))), '')   # sin orden no se sabe qué falta
        self.assertEqual(F.visto_edgeos([]), '')


class TestDependencias(unittest.TestCase):
    ARP, RUN = ('parse_arp', 'show ip arp'), (F.CONFIG[0], 'show running-config')

    def test_incompletas(self):
        for estado, texto in F.INCOMPLETAS.items():
            dev = _Equipo([self.ARP + (estado,)])
            self.assertEqual(F.motivo(F.incompletas(dev, 'RT-01')), 'show ip arp: ' + texto)
            self.assertFalse(F.prueba_ausencia(dev, 'arp'))
            # con una copia entera del mismo comando, no falta nada; con otro comando de la familia, sí
            self.assertEqual(F.incompletas(_Equipo([self.ARP + (estado,), self.ARP + ('parsed',)]), 'RT-01'), [])
            self.assertTrue(F.prueba_ausencia(_Equipo([self.ARP + (estado,), self.ARP + ('parsed',)]), 'arp'))
            otro = _Equipo([self.ARP + (estado,), ('parse_arp', 'show ip arp vrf A', 'parsed')])
            self.assertEqual(len(F.incompletas(otro, 'RT-01')), 1)
            # un comando de más que no trajo nada no contradice a la salida entera
            self.assertEqual(F.prueba_ausencia(otro, 'arp'), estado in F.SIN_CONTENIDO)
            self.assertEqual(F.sin_prueba(dev, 'arp'), F.PARTE + 'show ip arp: ' + texto)
        self.assertTrue(F.prueba_ausencia(_Equipo([self.ARP + ('parsed',)]), 'arp'))
        self.assertEqual(F.sin_prueba(_Equipo([self.ARP + ('parsed',)]), 'arp'), '')
        self.assertFalse(F.prueba_ausencia(_Equipo([]), 'arp'))
        self.assertEqual(F.sin_prueba(_Equipo([]), 'arp'), '')   # sin ninguna salida el motivo es de cada verificación

    def test_filtrada(self):
        dev = _Equipo([('parse_arp', 'show ip arp | include 10', 'parsed', {'filtered': True})])
        self.assertFalse(F.prueba_ausencia(dev, 'arp'))
        self.assertEqual(F.sin_prueba(dev, 'arp'), F.PARTE + 'show ip arp: ' + F.FILTRADA)
        # lo que solo evita el paginador no es un filtro, y es el mismo comando que sin él
        for etapa in N._NEUTRAL_STAGES:
            cmd = 'show ip arp | ' + etapa
            self.assertFalse(N.exclusiones(cmd), cmd)
            sin = ('parse_arp', cmd, 'parsed', {'filtered': False})
            self.assertTrue(F.prueba_ausencia(_Equipo([sin]), 'arp'), cmd)
            self.assertEqual(F.incompletas(_Equipo([self.ARP + ('truncated',), sin]), 'RT-01'), [], cmd)

    def test_por_repetir(self):
        for estado in F.INCOMPLETAS:
            dev = _Equipo([self.ARP + (estado,)] * 2)
            cortada = estado in ('truncated', 'no_end')
            self.assertEqual(len(F.por_repetir(dev)), 1 if cortada else 0, estado)
            # vacía o con error, solo si hace falta; que no se reconozca su formato no se arregla con otra captura
            self.assertEqual(len(F.por_repetir(dev, ['RT-01'])), 1 if cortada or estado in F.SIN_CONTENIDO else 0, estado)
            self.assertEqual(len(F.por_repetir(dev, ['MG-05'])), 1 if cortada else 0, estado)
            self.assertEqual(F.por_repetir(_Equipo([self.ARP + (estado,), self.ARP + ('parsed',)]), ['RT-01']), [])

    def test_partes(self):
        cmds = [('parse_arp', 'show ip arp vrf %s' % c, 'truncated') for c in 'ABCDE']
        dev = _Equipo(cmds)
        texto = F.PARTE + F.motivo(F.incompletas(dev, 'RT-01'))
        self.assertIn('and 2 more', texto)
        self.assertEqual(F.partes(dev, 'RT-01', texto), ['show ip arp vrf %s: cut' % c for c in 'ABCDE'])
        self.assertEqual(F.partes(dev, 'MG-05', F.PARTE + F.SIN_FINAL), [F.SIN_FINAL])

    def test_misma_salida_tecleada_distinto(self):
        dev = _Equipo([('parse_arp', 'sh ip arp', 'truncated', {'ident': 'X'}), self.ARP + ('parsed', {'ident': 'X'})])
        self.assertEqual(F.incompletas(dev, 'RT-01'), [])
        ros = [('parse_arp', '/ip/arp/print', 'source_error'), ('parse_arp', '/ip arp print', 'parsed')]
        self.assertEqual(F.incompletas(_Equipo(ros), 'RT-01'), [])

    def test_configuracion_entera(self):
        acl = ('parse_asa_access_list', 'show access-list', 'truncated')
        for alcance, flags, faltan in (('completa', ('acl_in_config',), 0), ('completa', (), 1), ('parcial', ('acl_in_config',), 1)):
            dev = _Equipo([acl, self.RUN + ('parsed',)], alcance, flags=flags)
            self.assertEqual(len(F.incompletas(dev, 'FW-01')), faltan, (alcance, flags))
            self.assertEqual(len(F.incompletas(dev, 'FW-02')), 1)   # los contadores solo están en la lista

    def test_ruta_por_defecto_a_la_vista(self):
        cmds = [('parse_cisco_routes', 'show ip route', 'truncated')]
        for check, so in (('MG-02', 'cisco_asa'), ('MG-09', 'pfsense')):
            self.assertEqual(len(F.incompletas(_Equipo(cmds, plataforma=so), check)), 1)
            self.assertEqual(F.incompletas(_Equipo(cmds, plataforma=so, rutas=[{'prefix': '0.0.0.0', 'prefix_len': 0}]), check), [])
        self.assertEqual(len(F.incompletas(_Equipo(cmds, rutas=[{'prefix': '0.0.0.0', 'prefix_len': 0}]), 'RT-03')), 1)

    def test_solo_en_su_plataforma(self):
        """Una familia que la verificación solo mira en unas plataformas no la deja en parte en las demás."""
        for check, (familias, plataformas) in F.SOLO_EN.items():
            for familia in F.USA[check]:
                cmds = [(F.FAMILIAS[familia][0], 'show x', 'truncated')]
                for so in N.COMMAND_CATALOG:
                    self.assertEqual(len(F.incompletas(_Equipo(cmds, plataforma=so), check)),
                                     int(so in plataformas or familia not in familias), (check, familia, so))

    def test_un_comando_que_el_equipo_no_admite_no_cuenta(self):
        no = self.ARP + ('source_error', {'rejected': True})
        for dev in (_Equipo([no]), _Equipo([no, ('parse_arp', 'show ip arp vrf A', 'parsed')])):
            self.assertEqual((F.incompletas(dev, 'RT-01'), F.impiden(dev, 'RT-01'), F.por_repetir(dev, ['RT-01'])), ([], [], []))
            self.assertEqual(F.sin_prueba(dev, 'arp'), '')
        self.assertFalse(F.prueba_ausencia(_Equipo([no]), 'arp'))

    def test_rechazado(self):
        def dev(cmd, **mas):
            return _Equipo([('parse_arp', cmd, 'source_error', dict({'rejected': True}, **mas))])
        for cmd in ('show ip arp', 'sh ip arp', 'SHOW IP ARP'):
            self.assertTrue(F.rechazado(dev(cmd), 'show ip arp'), cmd)
        for cmd in ('show arp', 'show ip arp vrf A', 'show ip route'):
            self.assertFalse(F.rechazado(dev(cmd), 'show ip arp'), cmd)
        self.assertFalse(F.rechazado(dev('show ip arp', user_mode=True), 'show ip arp'))
        self.assertFalse(F.rechazado(dev('show ip arp', rejected=False), 'show ip arp'))
        # la configuración la tiene todo equipo, aunque haya otra captura suya
        conf = _Equipo([(F.CONFIG[0], 'show running-config', 'truncated'),
                        (F.CONFIG[0], 'show running-config', 'source_error', {'rejected': True})])
        self.assertFalse(F.rechazado(conf, 'show running-config'))

    def test_rechazado_de_una_funcion_configurada(self):
        """Cuenta como una lectura fallida, y se pide, solo si ninguna otra salida de su familia respondió."""
        lineas = {'ospf': 'router ospf 1', 'bgp': 'router bgp 65010', 'wireguard': 'set interfaces wireguard wg0 mtu 1420',
                  'ipsec': 'crypto map CM 10 ipsec-isakmp', 'failover': 'failover'}
        self.assertEqual(set(lineas), set(F.FUNCIONES))
        for funcion, (_patron, familias) in F.FUNCIONES.items():
            for familia in familias:
                check = next(c for c in sorted(F.USA) if familia in F.USA[c] and c not in F.SOLO_EN)
                no = (F.FAMILIAS[familia][0], 'show uno', 'source_error', {'rejected': True})
                otra = (F.FAMILIAS[familia][-1], 'show dos', 'parsed')
                for conf, cmds, n in ((lineas[funcion], [no], 1), (lineas[funcion], [no, otra], 0), ('hostname lab', [no], 0),
                                      ('', [no], 1), ('', [no, otra], 0)):   # sin configuración no se sabe si la tiene
                    dev = _Equipo(cmds, bloques=[{'lines': numeradas(conf)}] if conf else [])
                    self.assertEqual(len(F.incompletas(dev, check, (familia,))), n, (familia, conf, cmds))
                    self.assertEqual(F.rechazado(dev, 'show uno'), conf == 'hostname lab', (familia, conf))

    def test_impiden(self):
        """Una fila «no hay …» solo nombra la salida a la que le falta una parte; una evaluada, también la vacía y la que falló."""
        for estado in F.INCOMPLETAS:
            dev = _Equipo([self.ARP + (estado,)])
            self.assertEqual(len(F.impiden(dev, 'RT-01')), 1, estado)
            self.assertEqual(len(F.impiden(dev, 'RT-01', False)), int(estado not in F.SIN_CONTENIDO), estado)
        for check, familia in (('MG-05', 'ntp'), ('L2-01', 'vlans')):   # evaluada: la configuración ya respondió
            dev = _Equipo([(F.FAMILIAS[familia][0], 'show x', 'truncated')])
            self.assertEqual((F.impiden(dev, check), len(F.impiden(dev, check, False))), ([], 1), check)

    def test_filtradas(self):
        def cmd(texto, registros=1, estado='parsed', lector='parse_ip_int_brief'):
            return (lector, texto, estado, {'filtered': '|' in texto or ' where ' in texto, 'records': registros})
        brief, status = 'show ip interface brief', 'show interfaces status | include connected'
        for otras, n in (((), 1), ((cmd('show ip interface brief'),), 0), ((cmd('show ip interface brief', estado='truncated'),), 1),
                         ((cmd('show ip interface'),), 0), ((cmd('show ip interface brief vrf A'),), 1), ((cmd('show interfaces'),), 1),
                         ((cmd('show ip interface brief | exclude down'),), 2)):
            dev = _Equipo((cmd(brief + ' | include up'),) + tuple(otras))
            self.assertEqual(len(F.filtradas(dev, 'ST-03')), n, otras)
            self.assertEqual(len(F.impiden(dev, 'ST-03')), n + sum(1 for o in otras if o[2] == 'truncated'), otras)
        dev = _Equipo([cmd(brief + ' vrf A | include up'), cmd(brief)])   # la tabla global no trae la de una VRF
        self.assertEqual(F.motivo(F.filtradas(dev, 'ST-03')), brief + ' vrf A: ' + F.FILTRADA)
        # sin ningún registro, si otra salida entera responde es como no haberla pedido; si no, no se sabe
        for estado in ('parsed', 'empty'):
            nada = cmd(status, 0, estado, 'parse_ios_int_status')
            self.assertEqual(F.impiden(_Equipo([nada, cmd(brief)]), 'ST-03'), [], estado)
            self.assertEqual(F.motivo(F.impiden(_Equipo([nada]), 'ST-03')), 'show interfaces status: ' + F.FILTRADA, estado)
        # la configuración filtrada tiene su propia regla
        self.assertEqual(F.filtradas(_Equipo([cmd('show running-config | include x', lector=F.CONFIG[0])]), 'MG-05'), [])
        # de las familias de las que se afirma una ausencia, otra entera no basta: puede ser de otra VRF, VLAN o protocolo
        for familia in F.PRUEBAN:
            check = next(c for c in sorted(F.USA) if familia in F.USA[c] and c not in F.SOLO_EN)
            entera, otra = cmd('show uno', lector=F.FAMILIAS[familia][0]), cmd('show dos', lector=F.FAMILIAS[familia][-1])
            self.assertEqual((F.prueba_ausencia(_Equipo([entera, otra]), familia), F.impiden(_Equipo([entera, otra]), check)), (True, []))
            for registros, estado in ((1, 'parsed'), (0, 'parsed'), (0, 'empty')):
                dev = _Equipo([entera, cmd('show dos | include x', registros, estado, F.FAMILIAS[familia][-1])])
                self.assertEqual(F.motivo(F.impiden(dev, check)), 'show dos: ' + F.FILTRADA, (familia, estado))
                self.assertEqual((F.prueba_ausencia(dev, familia), F.sin_prueba(dev, familia)),
                                 (False, F.PARTE + 'show dos: ' + F.FILTRADA), (familia, estado))
        dev = _Equipo([cmd('/ip arp print where interface=ether1', lector='parse_arp')])
        self.assertEqual(F.motivo(F.filtradas(dev, 'RT-01')), '/ip arp print: ' + F.FILTRADA)

    def test_una_filtrada_se_pide_entera(self):
        dev = _Equipo([('parse_arp', 'show ip arp | include %s' % x, 'parsed', {'filtered': True, 'records': 1}) for x in 'aab'])
        self.assertEqual([F.sin_filtro(c) for c in F.por_repetir(dev, ['RT-01'])], ['show ip arp'] * 2)
        self.assertEqual(F.por_repetir(dev), [])

    def test_sin_final_edgeos(self):
        entera = {'family': 'edgeos', 'complete': True, 'visto': 'service zz'}
        filtro, cortada = {'family': 'edgeos', 'filtered': True}, {'family': 'edgeos', 'complete': False, 'visto': ''}
        for bloques, check, motivos in (([entera], 'FW-07', []), ([entera], 'MG-05', [F.SIN_FINAL]), ([entera], 'ST-01', []),
                                        ([filtro], 'FW-07', [F.FILTRADA]), ([filtro, entera], 'FW-07', []), ([cortada], 'FW-07', []),
                                        ([dict(filtro, family='cisco')], 'FW-07', [])):
            self.assertEqual([m for _cb, m in F.sin_final_edgeos(_Equipo(bloques=bloques), check)], motivos, (bloques, check))

    def test_motivo(self):
        cmds = [{'command': 'show %s | include x' % c, 'status': 'truncated'} for c in 'edcba'] * 2
        self.assertEqual(F.motivo(cmds), 'show a: cut; show b: cut; show c: cut; and 2 more')


class _Corridas(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_cor4_')
        self.addCleanup(shutil.rmtree, self.work, True)
        self.n = 0

    def corre(self, *textos):
        """El análisis completo de una captura, sin escribir los archivos de salida."""
        self.n += 1
        d = os.path.join(self.work, str(self.n))
        os.makedirs(d)
        for nombre, texto in zip('abc', textos):
            with open(os.path.join(d, nombre + '.txt'), 'w', encoding='utf-8', newline='') as fh:
                fh.write(texto)
        with mock.patch('netcap.pipeline.write_outputs'):
            return N.run_pipeline(N.Options([d], os.path.join(d, 'out'), quiet=True, run_time=N.SELFTEST_RUN_TIME,
                                            zones=os.path.join(HERE, 'fixtures_v12', 'inputs', 'chk_zones.csv')))

    @staticmethod
    def cobertura(run):
        """Con varios equipos, 'yes' solo si todos la evaluaron enteros."""
        return dict((c['check'], (c['evaluated'], c['reason'])) for c in
                    sorted(run.tables['checks_coverage'], key=lambda c: c['evaluated'], reverse=True))

    @staticmethod
    def hallazgos(run):
        return set((f['check'], f['object']) for f in run.tables['finding_items'])


class TestDanos(_Corridas):
    """A cada salida de cada muestra se le hace cada daño: lo que deja de salir se avisa en la cobertura, y nada sale de más."""
    maxDiff = None

    def danos(self, lineas, ini, fin, config):
        """[(estado que debe quedar, texto de la captura)] de la salida que va de la línea ini+1 a la fin."""
        antes, cmd, cuerpo, despues = lineas[:ini], lineas[ini], lineas[ini + 1:fin], lineas[fin:]
        mitad = cuerpo[:(len(cuerpo) + 1) // 2]

        def con(otro):
            return '\n'.join(antes + [cmd] + otro + despues) + '\n'
        yield 'truncated', con(mitad + ['<--- More --->'])
        yield 'source_error', con(['% Authorization failed.'])
        yield 'empty', con([])
        yield 'no_end', '\n'.join(antes + despues + [cmd] + mitad) + '\n'
        if not config:
            yield 'no_records', con(['zz=7 qqq=10.94.0.1'] * 3)
            cmd += self.filtro(cmd)
            yield 'parsed', con(mitad)

    @staticmethod
    def filtro(cmd):
        return ' where x' if re.search(r'\bprint\b', cmd) else ' | include x'

    def test_cada_salida_con_cada_dano(self):
        vistos, fallas = set(), []
        muestras = [('IOS', IOS), ('PFSENSE', PFSENSE), ('ASA', ASA), ('ROUTEROS', ROUTEROS), ('EDGEOS', EDGEOS)]
        for nombre in MUESTRAS:
            with open(os.path.join(HERE, nombre), encoding='utf-8') as fh:
                muestras.append((nombre, fh.read()))
        for nombre, texto in muestras:
            lineas = texto.splitlines()
            base = self.corre('\n'.join(lineas) + '\n')
            cob, hay = self.cobertura(base), self.hallazgos(base)
            cmds = sorted((c for d in base.devices for c in d.commands), key=lambda c: c['line_start'])
            for i, c in enumerate(cmds):
                familias = [f for f, v in F.FAMILIAS.items() if c['parser'] in v]
                if not familias or c['status'] != 'parsed' or c['filtered']:
                    continue
                fin = cmds[i + 1]['line_start'] - 1 if i + 1 < len(cmds) else len(lineas)
                for estado, texto in self.danos(lineas, c['line_start'] - 1, fin, c['parser'] in F.CONFIG):
                    run = self.corre(texto)
                    cmd = c['command'] + (self.filtro(c['command']) if estado == 'parsed' else '')   # entera, pero con filtro
                    quien = '%s, %s, %s' % (os.path.basename(nombre), cmd, estado)
                    quedo = [x['status'] for d in run.devices for x in d.commands if x['command'] == cmd]
                    # si su lector sabe que le falta algo (el cierre de una configuración), 'truncated', que dice más
                    # (también P-08, si el filtro deja títulos y la última regla a medias)
                    if estado not in quedo and not ('truncated' in quedo and (
                            estado in ('no_end', 'empty') or estado == 'parsed' and c['parser'] == 'parse_ftd_acc')):
                        fallas.append('%s: quedó %s' % (quien, quedo))
                        continue
                    ahora, salen = self.cobertura(run), self.hallazgos(run)
                    for check, obj in sorted(hay - salen):
                        if check not in F.SIN_FUENTE and ahora.get(check, ('',))[0] == 'yes':
                            fallas.append('%s: se pierde %s %s sin aviso' % (quien, check, obj))
                    for check, obj in sorted(salen - hay):
                        if check in AFIRMAN:
                            fallas.append('%s: sale de más %s %s' % (quien, check, obj))
                    for check, usa in F.USA.items():
                        vistos |= set((check, f) for f in familias if f in usa and cob.get(check, ('',))[0] == 'yes')
        self.assertEqual(fallas, [])
        self.assertEqual(sorted(set((c, f) for c, v in F.USA.items() for f in v) - vistos), sorted(SIN_PAR))


if __name__ == '__main__':
    unittest.main()
