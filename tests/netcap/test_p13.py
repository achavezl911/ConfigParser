# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-13, COR-13): nombres de puerto con espacio, estados de interfaz, OSPF breve y la tabla de
'show crypto ikev1 sa detail'. Solo muestras sintéticas."""

import itertools
import sys
import unittest
from unittest import mock

from tests.netcap.test_v150 import N, _Corrida

COMUNES = sys.modules['netcap.parsers.comunes']
CISCO = sys.modules['netcap.parsers.cisco']
MODELO = sys.modules['netcap.modelo']
PIPELINE = sys.modules['netcap.pipeline']
ANALISIS = sys.modules['netcap.analisis']

# Las formas de un puerto err-disabled: err o error, junto o separado, cortado o entero
ERR = sorted(set(f(a + b + c) for a in ('err', 'error') for b in ('', '-', ' ') for c in ('disabl', 'disable', 'disabled')
                 for f in (str, str.capitalize, str.upper))) + ['errDisabl', 'errDisable', 'errDisabled']
PREFIJOS = sorted(MODELO.IFACE_ABBREV_MAP)
# Nombres largos, estén o no en el mapa de abreviaturas: el espacio tampoco los distingue
SIN_ABREVIAR = ['fortyGigE', 'twentyFiveGigE', 'hundredGigE', 'ManagementEthernet', 'Virtual-network', 'fibrechannel',
                'Xy', 'Abc-Def-ghi']

IOS = ['Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E5, RELEASE SOFTWARE (fc1)',
       'sw1 uptime is 5 weeks, 2 days']
NXOS = ['Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(9)', '  Device name: sw1']
DELL = ['Dell Real Time Operating System Software', 'Dell Application Software Version:  9.14(2.9)',
        'sw1 uptime is 9 week(s), 1 day(s)']
OS10 = ['Dell EMC Networking OS10 Enterprise', 'OS Version: 10.5.2.3', 'System Type: S4148F-ON', 'Up Time: 5 weeks 2 days']
ASA = ['Cisco Adaptive Security Appliance Software Version 9.14(3)18', '', 'fw1 up 21 days 3 hours']


def captura(version, *salidas, **kw):
    """Una sesión con 'show version' y las salidas: (comando, línea, línea...)."""
    p = kw.get('prompt', 'sw1#')
    out = [p + 'show version'] + version
    for s in salidas:
        out += [p + s[0]] + list(s[1:])
    return out + [p]


class _P13(_Corrida):
    cuantas = 0

    def setUp(self):
        super(_P13, self).setUp()
        p = mock.patch.object(PIPELINE, 'write_outputs')   # se miran las tablas en memoria: sin escribir el paquete
        p.start()
        self.addCleanup(p.stop)

    def equipo(self, *archivos):
        """La corrida de esos archivos, en ese orden; todos son del mismo equipo."""
        _P13.cuantas += 1
        run = self.corrida(dict(('%d.txt' % i, a) for i, a in enumerate(archivos)), 'c%d' % _P13.cuantas)
        self.assertEqual(len(run.tables['devices']), 1)
        return run

    @staticmethod
    def ifaces(run):
        return dict((MODELO.iface_key(r['interface']), r) for r in run.tables['interfaces'])

    @staticmethod
    def check(run, check):
        return [f for f in run.tables['finding_items'] if f['check'] == check]


class Nombres(unittest.TestCase):

    def test_con_y_sin_espacio(self):
        for p, n, sep in itertools.product(PREFIJOS + ['Vlan', 'TenGigabitEthernet', 'Port-channel'],
                                           ('5', '1/5', '1/1/5', '1/1/5:1', '0/0.250'), ('', ' ')):
            name = p + sep + n
            with self.subTest(name):
                self.assertEqual(COMUNES.nombre_iface(('interface ' + name).split()), name)
                for cola in ('', '   PLC nave 4   down', ', 00:01:02'):
                    self.assertEqual(COMUNES.IFACE_NAME_RE.match(name + cola).group(0), name)

    def test_lo_que_sigue_no_es_parte_del_nombre(self):
        for line, name in (('interface Serial0/0.5 point-to-point', 'Serial0/0.5'), ('interface Tunnel7 mode ipsec', 'Tunnel7'),
                           ('interface Virtual-Template1 type tunnel', 'Virtual-Template1'), ('interface WAN', 'WAN'),
                           ('passive-interface default', 'default'), ('interface Vlan 50 extra', 'Vlan 50')):
            self.assertEqual(COMUNES.nombre_iface(line.split()), name)

    def test_lo_que_no_es_un_nombre(self):
        for t in ('Port      Name', '1/5  Uplink', 'Gi1/0/1abc  x', 'mgmt', '', '---'):
            self.assertIsNone(COMUNES.IFACE_NAME_RE.match(t))
        for t in ('interface', 'interface breakout 1/1/25 map 10g-4x', 'interface Breakout 1/1/25'):
            self.assertEqual(COMUNES.nombre_iface(t.split()), '')


class Estados(_P13):

    def test_norm_oper(self):
        for x in ERR:
            self.assertEqual(COMUNES.norm_oper(x), 'err-disabled', x)
            self.assertEqual(COMUNES.norm_oper('Ethernet1/7 is down (BPDUGuard %s)' % x), 'err-disabled', x)
        for x, y in (('Connected', 'connected'), ('notconnect', 'notconnect'), ('disabled', 'disabled'), (' Up ', 'up'),
                     ('', ''), (None, ''), ('error', 'error'), ('sfpAbsent', 'sfpabsent')):
            self.assertEqual(COMUNES.norm_oper(x), y)

    def _detalle(self, version, formato):
        lines = []
        for i, x in enumerate(ERR):
            lines += [formato % (i + 1, x), '  Hardware is Ethernet']
        run = self.equipo(captura(version, ['show interface'] + lines))
        rows = self.ifaces(run)
        self.assertEqual([r['oper_status'] for r in rows.values()], ['err-disabled'] * len(ERR))
        self.assertEqual(len(self.check(run, 'ST-03')), len(ERR))

    def test_err_disabled_en_show_interface(self):
        self._detalle(IOS, 'GigabitEthernet1/0/%d is down, line protocol is down (%s)')
        self._detalle(NXOS, 'Ethernet1/%d is down (BPDUGuard %s)')
        self._detalle(DELL, 'TenGigabitEthernet 1/%d is down, line protocol is down(%s[BPDU Violation])')

    def test_otra_salida_no_borra_el_err_disabled(self):
        det = ['show interface', 'GigabitEthernet1/0/2 is down, line protocol is down (errDisabled)']
        otras = (['show interfaces description', 'Interface                      Status         Protocol Description',
                  'Gi1/0/2                        down           down     PLC'],
                 ['show interface GigabitEthernet1/0/2', 'GigabitEthernet1/0/2 is down, line protocol is down'],
                 ['show ip interface brief', 'Interface              IP-Address      OK? Method Status                Protocol',
                  'GigabitEthernet1/0/2   unassigned      YES unset  down                  down'])
        for otra in otras:
            for orden in ((det, otra), (otra, det)):
                rows = self.ifaces(self.equipo(captura(IOS, *orden)))
                self.assertEqual(rows['gigabitethernet1/0/2']['oper_status'], 'err-disabled', (otra[0], orden[0][0]))

    def test_que_contradice_un_err_disabled(self):
        for oper, apagado, queda in (('down', False, 'err-disabled'), ('notconnect', False, 'err-disabled'),
                                     ('', False, 'err-disabled'), ('monitoring', False, 'err-disabled'), ('up', False, 'up'),
                                     ('connected', False, 'connected'), ('down', True, 'down')):
            rec = {'oper': 'err-disabled', 'status_ref': 'a:1'}
            COMUNES.anotar_oper(rec, oper, 'a:2', apagado=apagado)
            self.assertEqual(rec, {'oper': queda, 'status_ref': 'a:1' if queda == 'err-disabled' else 'a:2'}, (oper, apagado))

    def test_la_ultima_salida_de_la_sesion(self):
        """Un puerto que se recuperó, o que alguien apagó, durante la sesión."""
        det = ['show interface', 'GigabitEthernet1/0/2 is down, line protocol is down (err-disabled)']
        desc = ['show interfaces description', 'Interface                      Status         Protocol Description']
        for otra, oper in ((['show interface GigabitEthernet1/0/2', 'GigabitEthernet1/0/2 is up, line protocol is up'], 'up'),
                           (['show interface GigabitEthernet1/0/2',
                             'GigabitEthernet1/0/2 is administratively down, line protocol is down'], 'down'),
                           (desc + ['Gi1/0/2                        up             up       PLC'], 'up'),
                           (desc + ['Gi1/0/2                        admin down     down     PLC'], 'down')):
            for orden in (1, -1):
                run = self.equipo(captura(IOS, *(det, otra)[::orden]))
                self.assertEqual(self.ifaces(run)['gigabitethernet1/0/2']['oper_status'], oper if orden == 1 else 'err-disabled')
                self.assertEqual(len(self.check(run, 'ST-03')), 0 if orden == 1 else 1)

    def test_nxos_apagado_en_show_interface(self):
        for linea, admin in (('Ethernet1/7 is down (Administratively down)', 'down'),
                             ('Ethernet1/7 is down (Administratively down), line protocol is down', 'down'),
                             ('Ethernet1/7 is down (Channel admin down)', 'up'), ('Ethernet1/7 is down (Link not connected)', 'up')):
            for antes in ([], [['show interface', 'Ethernet1/7 is down (BPDUGuard errDisable)']]):
                run = self.equipo(captura(NXOS, *(antes + [['show interface Ethernet1/7', linea,
                                                            '  Internet Address is 192.168.50.5/24']])))
                r = run.tables['interfaces'][0]
                err = bool(antes) and admin == 'up'
                self.assertEqual((r['admin_status'], r['oper_status']), (admin, 'err-disabled' if err else 'down'), linea)
                self.assertEqual(len(self.check(run, 'ST-03')), 1 if admin == 'up' else 0)

    def test_caida_normal(self):
        run = self.equipo(captura(NXOS, ['show interface', 'Ethernet1/7 is down (Link not connected)',
                                         'admin state is up, Dedicated Interface']))
        self.assertEqual(self.ifaces(run)['ethernet1/7']['oper_status'], 'down')
        self.assertEqual(self.check(run, 'ST-03'), [])

    def test_encabezado_con_espacio(self):
        nombres = [p + ' 1/%d' % (i + 1) for i, p in enumerate(PREFIJOS)]
        lines = []
        for i, name in enumerate(nombres):
            lines += ['%s is up, line protocol is %s' % (name, 'up' if i % 2 else 'down'), 'Description: puerto %d' % i,
                      'Internet address is 192.168.%d.1/24' % i]
        run = self.equipo(captura(DELL, ['show interfaces'] + lines))
        self.assertEqual([(r['interface'], r['ipv4'], r['oper_status'], r['description']) for r in run.tables['interfaces']],
                         [(name, '192.168.%d.1' % i, 'up' if i % 2 else 'down', 'puerto %d' % i)
                          for i, name in enumerate(nombres)])

    def test_asa(self):
        lines = []
        casos = (('up', 'up', 'up', 'up', 'up'), ('down', 'down', 'up', 'down', 'down'),
                 ('admin down', 'down', 'down', 'down', 'administratively down'),
                 ('administratively down', 'down', 'down', 'down', 'administratively down'),
                 ('admin down', 'up', 'down', 'up', 'administratively down'))
        for i, c in enumerate(casos):
            lines += ['Interface Ethernet1/%d "Z%d", is %s, line protocol is %s' % (i, i, c[0], c[1]),
                      '\tIP address 192.168.%d.1, subnet mask 255.255.255.0' % i]
        run = self.equipo(captura(ASA, ['show interface'] + lines, prompt='fw1# '))
        self.assertEqual([(r['admin_status'], r['oper_status']) for r in run.tables['interfaces']], [c[2:4] for c in casos])
        shown = [x for d in run.devices for x in d.cfg['iface_shown']]
        self.assertEqual([x['state'] for x in shown], [c[4] for c in casos])   # MG-13 usa este texto
        self.assertEqual([f['object'] for f in self.check(run, 'ST-03')], ['Ethernet1/1'])   # una apagada no cuenta

    def test_vlan_y_duplex(self):
        lines = []
        casos = (('\tAuto-Duplex(Full-duplex), Auto-Speed(1000 Mbps)', 'full'), ('\tFull-Duplex, 1000 Mbps', 'full'),
                 ('\tAuto-Duplex(Half-duplex), Auto-Speed(100 Mbps)', 'half'), ('  Full Duplex, 1000Mbps, RJ45', 'full'),
                 ('  Half-duplex, 100Mb/s, media type is 10/100BaseTX', 'half'), ('\tAuto-Duplex, Auto-Speed', ''))
        for i, (t, _d) in enumerate(casos):
            lines += ['Interface GigabitEthernet1/%d.%d "Z%d", is up, line protocol is up' % (i, 200 + i, i),
                      '\tVLAN identifier %d' % (200 + i), t]
        run = self.equipo(captura(ASA, ['show interface'] + lines, prompt='fw1# '))
        self.assertEqual([(r['vlan'], r['duplex']) for r in run.tables['interfaces']],
                         [(str(200 + i), d) for i, (_t, d) in enumerate(casos)])


BRIEF = 'Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C'


def breve(*rows):
    """(interfaz, proceso, estado, vecinos) -> show ip ospf interface brief."""
    return ['show ip ospf interface brief', BRIEF] + [
        '%-12s %-5s 0               192.168.%d.2/24    1     %-5s 0/%d' % (n, pid, i, st, nb)
        for i, (n, pid, st, nb) in enumerate(rows)]


def larga(name, pasiva):
    return ['show ip ospf interface', '%s is up, line protocol is up' % name,
            '  Internet Address 192.168.0.2/24, Area 0, Attached via Network Statement',
            '  Process ID 7, Router ID 10.255.0.7, Network Type BROADCAST, Cost: 1',
            '  Transmit Delay is 1 sec, State DR, Priority 1',
            '    No Hellos (Passive interface)' if pasiva else '    Hello due in 00:00:03',
            '  Neighbor Count is 0, Adjacent neighbor count is 0']


class Ospf(_P13):

    def test_estado_y_pasiva_de_la_forma_breve(self):
        sts = ('DR', 'BDR', 'DROTH', 'P2P', 'P2MP', 'WAIT', 'LOOP', 'DOWN')
        run = self.equipo(captura(IOS, breve(*[('Vl%d' % (i + 1), '7', st, 0) for i, st in enumerate(sts)])))
        self.assertEqual([(r['ospf_state'], r['status'], r['passive']) for r in run.tables['ospf_interfaces']],
                         [(st, 'down' if st == 'DOWN' else 'up', '') for st in sts])

    def test_sin_vecinos(self):
        run = self.equipo(captura(IOS, breve(('Lo0', '7', 'LOOP', 0), ('Vl50', '7', 'DR', 0), ('Vl20', '7', 'BDR', 1),
                                             ('Vl60', '7', 'DOWN', 0))))
        self.assertEqual([f['object'] for f in self.check(run, 'ST-04')], ['Vl50'])

    def test_la_forma_larga_no_cambia(self):
        for pasiva in (True, False):
            run = self.equipo(captura(IOS, larga('Vlan50', pasiva)))
            self.assertEqual([r['passive'] for r in run.tables['ospf_interfaces']], ['yes' if pasiva else 'no'])
            self.assertEqual([(f['description'], f['confidence']) for f in self.check(run, 'ST-04')], [] if pasiva else
                             [('Interface Vlan50 with OSPF (area 0, not passive) with no neighbors.', N.CONF_OUTPUT)])


class Ikev1(_P13):
    CONF = ['show running-config', ': Saved', 'ASA Version 9.14(3)18', 'hostname fw1',
            'access-list VPNX extended permit ip 172.17.1.0 255.255.255.0 10.66.0.0 255.255.0.0',
            'crypto map EXT 5 match address VPNX', 'crypto map EXT 5 set peer 203.0.113.44',
            'crypto map EXT interface WAN', 'tunnel-group 203.0.113.44 type ipsec-l2l', ': end']

    def test_tabla(self):
        for tipo, estado, falta in (('L2L', 'MM_ACTIVE', 0), ('User', 'MM_ACTIVE', 0), ('L2L', 'MM_WAIT_MSG2', 1)):
            run = self.equipo(captura(ASA, self.CONF, [
                'show crypto ikev1 sa detail', '', 'IKE Peer      Type  Dir   Rky  State      Encrypt Hash  Auth    Lifetime',
                '1 203.0.113.44 %s   Init  No   %s  aes-256 SHA   preshrd 86400' % (tipo, estado)], prompt='fw1# '))
            self.assertEqual([(r['peer'], r['state']) for r in run.tables['vpn_peers'] if r['kind'] == 'ikev1'],
                             [('203.0.113.44', estado)])
            self.assertEqual(len(self.check(run, 'ST-06')), falta)

    def test_la_forma_larga_no_cambia(self):
        run = self.equipo(captura(ASA, self.CONF, [
            'show crypto ikev1 sa detail', '1   IKE Peer: 203.0.113.44', '    Type    : L2L             Role    : initiator',
            '    Rekey   : no              State   : MM_ACTIVE'], prompt='fw1# '))
        self.assertEqual([(r['peer'], r['state']) for r in run.tables['vpn_peers'] if r['kind'] == 'ikev1'],
                         [('203.0.113.44', 'MM_ACTIVE')])
        self.assertEqual(self.check(run, 'ST-06'), [])


def estado(formato, rows):
    """show interface[s] status de cada plataforma: (puerto, estado)."""
    if formato == 'dell':
        out = ['show interfaces status', '%-20s %-12s %-14s %-12s %-6s %s' % ('Port', 'Description', 'Status', 'Speed', 'Duplex', 'Vlan')]
        return out + ['%-20s %-12s %-14s %-12s %-6s %s' % (p, 'PLC nave 4', st, 'Auto', 'Auto', '50') for p, st in rows]
    out = ['show interface status', '%-20s %-18s %-14s %-10s %-7s %-7s %s' % ('Port', 'Name', 'Status', 'Vlan', 'Duplex', 'Speed', 'Type')]
    return out + ['%-20s %-18s %-14s %-10s %-7s %-7s %s' % (p, 'PLC nave 4', st, '50', 'auto', 'auto', '10Gbase-SR') for p, st in rows]


class Enganchado(_P13):

    def test_err_disabled_en_show_interface_status(self):
        for version, formato in ((IOS, 'ios'), (NXOS, 'nxos'), (DELL, 'dell')):
            run = self.equipo(captura(version, estado(formato, [('Eth1/%d' % (i + 1), x) for i, x in enumerate(ERR)])))
            rows = run.tables['interfaces']
            self.assertEqual([(r['oper_status'], r['vlan'], r['port_status']) for r in rows],
                             [('err-disabled', '50', x) for x in ERR], formato)
            self.assertEqual(len(self.check(run, 'ST-03')), len(ERR))

    def test_cada_prefijo_con_y_sin_espacio(self):
        """La configuración, el estado y la salida larga de un puerto son la misma interfaz."""
        cortos = [p for p in PREFIJOS if len(p) < len(MODELO.IFACE_ABBREV_MAP[p])]   # 'ManagementEthernet' es otro nombre largo (rc6)
        for a, b in (('', ' '), (' ', ''), (' ', ' ')):
            conf, st, name = [], [], []
            for i, p in enumerate(cortos):
                name.append('%s%s1/%d' % (MODELO.IFACE_ABBREV_MAP[p], a, i + 1))
                conf += ['interface ' + name[-1], ' ip address 192.168.%d.5 255.255.255.0' % i, '!']
                st.append(('%s%s1/%d' % (p, b, i + 1), 'Down'))
            for orden in (1, -1):
                run = self.equipo(captura(DELL, *(['show running-config', 'hostname sw1'] + conf + ['end'], estado('dell', st))[::orden]))
                self.assertEqual([(r['interface'], r['ipv4'], r['oper_status']) for r in run.tables['interfaces']],
                                 [(x, '192.168.%d.5' % i, 'notconnect') for i, x in enumerate(name)])
                # C-08: Virtual-Access y Virtual-Template están abajo sin que sea una falla: no dan ST-03
                self.assertEqual(sorted(f['object'] for f in self.check(run, 'ST-03')), sorted(x for x in name if not x.startswith('Virtual-')))

    def test_nombres_que_no_se_abrevian(self):
        pares = [(p + '1/%d' % (i + 1), p + ' 1/%d' % (i + 1)) for i, p in enumerate(SIN_ABREVIAR)]
        pares.append(('mgmt1/1/1', 'Management 1/1/1'))
        for a, b in pares:
            self.assertEqual(MODELO.iface_key(a), MODELO.iface_key(b))
        conf, show = ['show running-configuration', 'hostname sw1', '!'], ['show interface']
        for i, (a, b) in enumerate(pares):
            conf += ['interface ' + a, ' ip address 192.168.%d.5/24' % i, '!']
            show += [b + ' is up, line protocol is up', 'Internet address is 192.168.%d.5/24' % i]
        conf.append('end')
        for archivos in ([(conf, show)], [(show, conf)], [(conf,), (show,)], [(show,), (conf,)]):
            run = self.equipo(*[captura(OS10, *x) for x in archivos])
            self.assertEqual(sorted((MODELO.iface_key(r['interface']), r['ipv4'], r['oper_status']) for r in run.tables['interfaces']),
                             sorted((MODELO.iface_key(a), '192.168.%d.5' % i, 'up') for i, (a, _b) in enumerate(pares)))
            self.assertEqual(self.check(run, 'RT-02'), [])

    def test_mgmt_no_cambia_de_nombre(self):
        self.assertEqual([MODELO.expand_iface(x) for x in ('mgmt0', 'Management0/0', 'Ma0', '', None, 'WAN 2 x')],
                         ['mgmt0', 'Management0/0', 'Management0', '', None, 'WAN 2 x'])

    def test_routeros_el_nombre_es_libre(self):
        exporta = ['# jan/02/2026 10:00:00 by RouterOS 6.49.7', '/interface vlan', 'add interface=ether1 name="vlan 10" vlan-id=10',
                   'add interface=ether1 name=vlan10 vlan-id=110', '/ip address',
                   'add address=192.168.50.1/24 interface="vlan 10" network=192.168.50.0',
                   'add address=192.168.51.1/24 interface=vlan10 network=192.168.51.0', '/system identity', 'set name=sw1']
        for archivos in ([exporta], [exporta, exporta]):
            run = self.equipo(*archivos)
            self.assertEqual(sorted((r['interface'], r['ipv4'], str(r['vlan'])) for r in run.tables['interfaces']),
                             [('vlan 10', '192.168.50.1', '10'), ('vlan10', '192.168.51.1', '110')])
            dev = run.devices[0]
            self.assertEqual([dev.iface_by_nameif(x)['ipv4'] for x in ('vlan 10', 'VLAN 10')], ['192.168.50.1'] * 2)

    def test_os10_breakout_no_es_una_interfaz(self):
        conf = ['show running-configuration', 'hostname sw1', '!', 'interface ethernet1/1/1:1', ' ip address 192.168.50.5/24']
        conf += ['interface breakout 1/1/%d map 10g-4x' % i for i in range(25, 31)] + [' ip address 192.168.51.5/24', 'end']
        run = self.equipo(captura(OS10, conf))
        self.assertEqual([(r['interface'], r['ipv4']) for r in run.tables['interfaces']], [('ethernet1/1/1:1', '192.168.50.5')])

    def test_todos_los_lectores_de_la_configuracion(self):
        """analisis.py y ST-08 leen 'interface X N' con el mismo nombre que la tabla de interfaces."""
        lines = ['interface TenGigabitEthernet 1/5', ' ip vrf forwarding OTVRF', ' nameif A', 'interface breakout 1/1/2 map x',
                 ' ip vrf forwarding NADIE', ' nameif NADIE', 'interface Te1/6', ' nameif B', 'end']
        cb = {'lines': list(enumerate(lines, 1)), 'file': 'a', 'complete': True}
        self.assertEqual(sorted((k, v[0]) for k, v in ANALISIS._config_vrfs(cb).items()),
                         [('tengigabitethernet1/5', 'OTVRF'), ('tengigabitethernet1/6', '')])
        self.assertEqual([(x['iface'], x['nameif']) for x in ANALISIS._config_syslog(cb, True)[1]],
                         [('tengigabitethernet1/5', 'A'), ('tengigabitethernet1/6', 'B')])
        conf = ['show running-config', ': Saved', 'ASA Version 9.14(3)18', 'hostname fw1']
        for i in (1, 2, 3):
            conf += ['interface Tunnel %d' % i, ' nameif VTI%d' % i, ' tunnel destination 203.0.113.%d' % i,
                     ' tunnel protection ipsec profile P', 'tunnel-group 203.0.113.%d type ipsec-l2l' % i]
        run = self.equipo(captura(ASA, conf + ['tunnel-group 203.0.113.9 type ipsec-l2l', ': end'], prompt='fw1# '))
        self.assertEqual([f['object'] for f in self.check(run, 'ST-08')], ['203.0.113.9'])   # el único sin túnel

    def test_vrf_que_dos_capturas_contradicen(self):
        def conf(vrf, ip):
            return captura(DELL, ['show running-config', 'hostname sw1', '!', 'interface TenGigabitEthernet 1/5'] + vrf +
                           [' ip address 192.168.50.%d/24' % ip, '!', 'end'])
        con, sin = conf([' ip vrf forwarding OTVRF'], 1), conf([], 2)
        for archivos in ((con, sin), (sin, con)):
            run = self.equipo(*archivos)
            self.assertEqual([(r['interface'], r['vrf']) for r in run.tables['interfaces']], [('TenGigabitEthernet 1/5', 'unknown')])

    def test_fila_con_sangria(self):
        """Lo que deja el paginador delante de una fila no quita el puerto de la lista (L2-02)."""
        span = ['show monitor session 1', 'Session 1', '---------', 'Type                   : Local Session',
                'Source Ports           :', '    Both               : Gi1/0/7', 'Destination Ports      : Gi1/0/8']
        st = estado('ios', [('Gi1/0/1', 'connected'), ('Gi1/0/7', 'notconnect'), ('Gi1/0/8', 'monitoring')])
        for delante in ('', ' ', '  ', ' --More--         '):
            run = self.equipo(captura(IOS, span, st[:3] + [delante + st[3]] + st[4:]))
            self.assertEqual([f['object'] for f in self.check(run, 'L2-02')], ['monitor session 1'], repr(delante))
            self.assertEqual([r['interface'] for r in run.tables['interfaces']], ['Gi1/0/1', 'Gi1/0/7', 'Gi1/0/8'])

    ERR_DET = {'ios': ['show interfaces', 'Ethernet1/7 is down, line protocol is down (err-disabled)'],
               'nxos': ['show interface', 'Ethernet1/7 is down (BPDUGuard errDisable)'],
               'dell': ['show interfaces', 'Ethernet 1/7 is down, line protocol is down(error-disabled[ARP inspection])']}

    def test_estado_y_detalle_de_la_misma_sesion(self):
        for version, f in ((IOS, 'ios'), (NXOS, 'nxos'), (DELL, 'dell')):
            abajo, arriba = ('Down', 'Up') if f == 'dell' else ('notconnect', 'connected')
            for st, despues in ((abajo, 'err-disabled'), (arriba, 'up')) + (() if f == 'dell' else (('disabled', 'down'),)):
                salidas = (self.ERR_DET[f], estado(f, [('Eth1/7', st)]))
                for orden, oper in ((1, despues), (-1, 'err-disabled')):
                    run = self.equipo(captura(version, *salidas[::orden]))
                    self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], [oper], (f, st, orden))
                    self.assertEqual(len(self.check(run, 'ST-03')), 1 if oper == 'err-disabled' else 0)

    @staticmethod
    def _fecha(st, dia, ip=''):
        """Una captura con el estado de Gi1/0/7 y la fecha de su configuración ('' sin fecha, None sin configuración)."""
        conf = [] if dia is None else [['show running-config', 'Building configuration...', '!', 'version 15.2'] + (
            ['! Last configuration change at 10:00:00 UTC Tue Jun %d 2026' % dia] if dia else []) + [
                'hostname sw1', '!', 'interface GigabitEthernet1/0/7', ' description dia %s' % dia, '!', 'end']]
        return captura(IOS, *(conf + [estado('ios', [('Gi1/0/7', st)])]))

    def _avisos(self, run):
        return [x for x in run.logs if 'which one is newer is not known' in x]

    def test_dos_capturas_se_contradicen(self):
        """Manda la más reciente; si no se sabe cuál es, err-disabled, con aviso. 'notconnect' no lo contradice."""
        fechas = ((2, 6), (6, 2), (2, 2), ('', ''), (2, ''), ('', 6), (None, None), (None, 6), (2, None))
        otras = (('connected', 'up'), ('disabled', 'down'), ('notconnect', ''))
        for (d_err, d_otra), (otra, oper) in itertools.product(fechas, otras):
            se_sabe = bool(d_err and d_otra and d_err != d_otra)
            espera = oper if oper and se_sabe and d_otra > d_err else 'err-disabled'
            aviso = bool(oper) and not se_sabe
            archivos = [self._fecha('err-disabled', d_err), self._fecha(otra, d_otra)]
            for orden in (1, -1):
                with self.subTest(d_err=d_err, d_otra=d_otra, otra=otra, orden=orden):
                    run = self.equipo(*archivos[::orden])
                    self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], [espera])
                    self.assertEqual(len(self.check(run, 'ST-03')), 1 if espera == 'err-disabled' else 0)
                    self.assertEqual(len(self._avisos(run)), 1 if aviso else 0)
                    if aviso:
                        self.assertGreater(run.warnings, 0)   # código 2
                        self.assertRegex(self._avisos(run)[0], r'^WARNING: Device \S+: the captures disagree on the status of '
                                         r'(?:GigabitEthernet|Gi)1/0/7 \(\d.txt:\d+ err-disabled, \d.txt:\d+ \w')

    def test_nxos_la_hora_de_la_configuracion(self):
        def cap(st, hora):
            return captura(NXOS, ['show running-config', '', '!Command: show running-config', '!Time: Tue Jun  2 %s 2026' % hora, '',
                                  'version 9.3(9)', 'hostname sw1', '', 'interface Ethernet1/7', '  description PLC', '',
                                  'line console', 'line vty'], estado('nxos', [('Eth1/7', st)]))
        for h_err, h_otra, oper, avisos in (('09:59:59', '10:00:00', 'up', 0), ('10:00:01', '10:00:00', 'err-disabled', 0),
                                            ('10:00:00', '10:00:00', 'err-disabled', 1)):
            for orden in (1, -1):
                run = self.equipo(*[cap('errDisabl', h_err), cap('connected', h_otra)][::orden])
                self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], [oper])
                self.assertEqual(len(self._avisos(run)), avisos)

    # Lo que una sesión dice de su hora: configuraciones en orden (qué comando, hora), y entre qué horas queda; None: no se sabe
    CONFS = {'sin': ([], None), 'sin hora': ([('running', None)], None), 'jun 2': ([('running', 'UTC Tue Jun 2 2026')], (2, 2)),
             'jun 4': ([('running', 'UTC Thu Jun 4 2026')], (4, 4)), 'jun 6': ([('running', 'UTC Sat Jun 6 2026')], (6, 6)),
             'jun 6 y startup jun 2': ([('running', 'UTC Sat Jun 6 2026'), ('startup', 'UTC Tue Jun 2 2026')], (6, 6)),
             'startup jun 6 y jun 2': ([('startup', 'UTC Sat Jun 6 2026'), ('running', 'UTC Tue Jun 2 2026')], (2, 2)),
             'solo startup jun 6': ([('startup', 'UTC Sat Jun 6 2026')], None),
             'jun 2 y jun 6': ([('running', 'UTC Tue Jun 2 2026'), ('running', 'UTC Sat Jun 6 2026')], (2, 6)),
             'reloj sin poner': ([('running', 'UTC Mon Mar 1 1993')], None)}
    VE = {'err-disabled': ('up', 'err-disabled'), 'connected': ('up', 'up'), 'disabled': ('down', 'down'),
          'notconnect': None, 'monitoring': None, 'apagado en la configuración': ('down', 'down')}

    def _sesion(self, nxos, conf, estados):
        """Una sesión con esas configuraciones y el estado de cada puerto; todos tienen IP, que es lo que ST-03 mira."""
        salidas = []
        for cual, hora in self.CONFS[conf][0]:
            if nxos:
                marca = ['!Command: show %s-config' % cual] + (['!Time: %s 10:00:00 %s' % (hora[4:-5], hora[-4:])] if hora else [])
            else:
                marca = (['Using 900 out of 65536 bytes'] if cual == 'startup' else ['Building configuration...', '']) + ['!'] + (
                    ['! Last configuration change at 10:00:00 ' + hora] if hora else [])
            out = ['show %s-config' % cual] + marca + ['version 15.2', 'hostname sw1', '!']
            for i, st in enumerate(estados):
                out += ['interface Ethernet1/%d' % (i + 1), ' ip address 192.168.%d.5 255.255.255.0' % i]
                out += [' shutdown', '!'] if self.VE[st] == ('down', 'down') else ['!']
            salidas.append(out + ['line con 0', 'end'])
        filas = [('Eth1/%d' % (i + 1), 'errDisabl' if nxos and st == 'err-disabled' else st) for i, st in enumerate(estados)
                 if not st.startswith('apagado')]
        return captura(NXOS if nxos else IOS, *(salidas + [estado('nxos' if nxos else 'ios', filas)]))

    def test_todas_las_parejas_de_capturas(self):
        """Un puerto por cada estado que lo contradice o no, con toda pareja de horas y en los dos órdenes de archivos: admin y
        oper salen de la misma captura, y ante la duda, err-disabled con aviso."""
        estados = list(self.VE)
        parejas = [(False, x) for x in itertools.product(self.CONFS, repeat=2)] + [
            (True, x) for x in itertools.product(('sin', 'sin hora', 'jun 2', 'jun 6 y startup jun 2', 'jun 2 y jun 6'), repeat=2)]
        for nxos, (a, b) in parejas:
            ha, hb = self.CONFS[a][1], self.CONFS[b][1]
            despues, antes = bool(ha and hb) and hb[0] > ha[1], bool(ha and hb) and ha[0] > hb[1]
            espera, contradicen = [], []
            for i, st in enumerate(estados):
                habla = self.VE[st] if self.CONFS[b][0] or not st.startswith('apagado') else None
                contra = habla is not None and st != 'err-disabled'
                espera.append(habla if contra and despues else ('up', 'err-disabled'))
                if contra and not despues and not antes:
                    contradicen.append(i)
            archivos = [self._sesion(nxos, a, ['err-disabled'] * len(estados)), self._sesion(nxos, b, estados)]
            for orden in (1, -1):
                with self.subTest(nxos=nxos, err=a, otra=b, orden=orden):
                    run = self.equipo(*archivos[::orden])
                    rows = self.ifaces(run)
                    rows = [rows['ethernet1/%d' % (i + 1)] for i in range(len(estados))]
                    self.assertEqual([(x['admin_status'], x['oper_status']) for x in rows], espera)
                    self.assertEqual(sorted(f['object'] for f in self.check(run, 'ST-03')),
                                     sorted(x['interface'] for x in rows if x['oper_status'] == 'err-disabled'))
                    self.assertEqual(len(self._avisos(run)), 1 if contradicen else 0)
                    for i, x in enumerate(rows):
                        self.assertEqual(x['interface'] + ' (' in ''.join(self._avisos(run)), i in contradicen)

    def test_horas_que_no_se_pueden_comparar(self):
        """Zonas distintas: solo cuentan más de 26 h. Dos sesiones de un archivo cuyas horas van al revés: no se sabe."""
        def cap(st, hora):
            return captura(IOS, ['show running-config', 'Building configuration...', '', '! Last configuration change at ' + hora,
                                 'version 15.2', 'hostname sw1', '!', 'end'], estado('ios', [('Gi1/0/7', st)]))
        err = cap('err-disabled', '10:00:00 EST Tue Jun 2 2026')
        for hora, oper in (('10:30:00 EST Tue Jun 2 2026', 'up'), ('10:30:00 EDT Tue Jun 2 2026', 'err-disabled'),
                           ('10:30:00 EDT Thu Jun 4 2026', 'up'), ('10:30:00 EST Tue Jun 31 2026', 'err-disabled')):
            for orden in (1, -1):
                run = self.equipo(*[err, cap('connected', hora)][::orden])
                self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], [oper], hora)
                self.assertEqual(len(self._avisos(run)), 0 if oper == 'up' else 1)
        # Una sesión con una configuración cortada, o con otra completa que no dice la suya
        jun6 = self._fecha('connected', 6)
        sin = self._fecha('connected', '')
        for ultima, avisos in ((jun6, 0), ([x for x in jun6 if x != 'end'], 1), (jun6[:-1] + sin, 1)):
            for orden in (1, -1):
                run = self.equipo(*[self._fecha('err-disabled', 2), ultima][::orden])
                self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], ['err-disabled' if avisos else 'up'])
                self.assertEqual(len(self._avisos(run)), avisos)
        # El estado que da un comando show vale aunque la configuración de esa misma captura diga shutdown
        for a, b, oper in ((2, 6, 'up'), (6, 2, 'err-disabled')):
            err, up = [[' shutdown' if x.startswith(' description') else x for x in self._fecha(st, dia)]
                       for st, dia in (('err-disabled', a), ('connected', b))]
            for orden in (1, -1):
                run = self.equipo(*[err, up][::orden])
                self.assertEqual([(r['admin_status'], r['oper_status']) for r in run.tables['interfaces']], [('down', oper)])
        otro = captura(IOS, prompt='sw2#')
        for i, (a, b, oper, avisos) in enumerate(((2, 6, 'up', 0), (6, 2, 'err-disabled', 1))):
            run = self.corrida({'0.txt': self._fecha('err-disabled', a) + otro + self._fecha('connected', b)}, 'h%d' % i)
            self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], [oper])
            self.assertEqual(len(self._avisos(run)), avisos)

    def test_tres_capturas_en_cualquier_orden(self):
        casos = (((('err-disabled', 2), ('connected', 4), ('err-disabled', 6)), 'err-disabled', 0),
                 ((('connected', 2), ('err-disabled', 4), ('connected', 6)), 'up', 0),
                 ((('connected', 2), ('err-disabled', 4), ('notconnect', 6)), 'err-disabled', 0),
                 ((('err-disabled', 2), ('connected', 6), ('err-disabled', '')), 'err-disabled', 1),
                 ((('err-disabled', 2), ('connected', 4), ('notconnect', 6)), 'notconnect', 0),
                 ((('err-disabled', 2), ('connected', 4), ('disabled', 6)), 'down', 0),
                 ((('err-disabled', 4), ('connected', 2), ('connected', None)), 'err-disabled', 1))
        for caps, oper, avisos in casos:
            for orden in itertools.permutations(caps):
                run = self.equipo(*[self._fecha(*x) for x in orden])
                self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], [oper], orden)
                self.assertEqual(len(self._avisos(run)), avisos, orden)

    def test_dos_sesiones_del_mismo_archivo(self):
        """En un archivo, lo que va después es posterior."""
        otro = captura(IOS, prompt='sw2#')
        for a, b, oper in (('err-disabled', 'connected', 'up'), ('connected', 'err-disabled', 'err-disabled')):
            run = self.corrida({'0.txt': self._fecha(a, None) + otro + self._fecha(b, None)}, 'm' + oper)
            self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], [oper])
            self.assertEqual(self._avisos(run), [])
        run = self.corrida({'0.txt': self._fecha('err-disabled', None) + otro + self._fecha('connected', None) +
                            otro + self._fecha('notconnect', None)}, 'm3')
        self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], ['notconnect'])
        ip = ['show ip interface brief', 'Interface              IP-Address      OK? Method Status                Protocol',
              'GigabitEthernet1/0/7   192.168.50.5    YES manual %-21s down']
        una, dos = [captura(IOS, ip[:2] + [ip[2] % x], estado('ios', [('Gi1/0/7', y)])[:0 if y is None else None] or ip[:1])
                    for x, y in (('down', 'err-disabled'), ('administratively down', None))]
        run = self.corrida({'0.txt': una + otro + dos}, 'mip')   # el apagado llega también a admin: sin ST-03
        self.assertEqual([(r['admin_status'], r['oper_status']) for r in run.tables['interfaces']], [('down', 'down')])
        self.assertEqual(self.check(run, 'ST-03'), [])

    def test_nxos_ip_brief_no_borra_el_err_disabled(self):
        st = estado('nxos', [('Eth1/7', 'errDisabl')])
        ip = ['show ip interface brief vrf all', 'IP Interface Status for VRF "default"(1)',
              'Interface            IP Address      Interface Status',
              'Ethernet1/7          192.168.50.5    protocol-down/link-down/admin-up']
        for archivos in ([captura(NXOS, st, ip)], [captura(NXOS, ip, st)], [captura(NXOS, st), captura(NXOS, ip)],
                         [captura(NXOS, ip), captura(NXOS, st)]):
            run = self.equipo(*archivos)
            self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], ['err-disabled'])
            self.assertRegex(' '.join(f['description'] for f in self.check(run, 'ST-03')), r'^Interface \S+ in err-disabled\.$')

    def test_nxos_ip_brief_con_el_puerto_arriba_o_apagado(self):
        st = estado('nxos', [('Eth1/7', 'errDisabl')])
        for estados, oper in (('protocol-up/link-up/admin-up', 'up'), ('protocol-down/link-down/admin-down', 'down')):
            ip = ['show ip interface brief vrf all', 'IP Interface Status for VRF "default"(1)',
                  'Interface            IP Address      Interface Status', 'Ethernet1/7          192.168.50.5    ' + estados]
            for salidas, queda in (((st, ip), oper), ((ip, st), 'err-disabled')):
                run = self.equipo(captura(NXOS, *salidas))
                self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], [queda])
            for archivos in ((captura(NXOS, st), captura(NXOS, ip)), (captura(NXOS, ip), captura(NXOS, st))):
                run = self.equipo(*archivos)
                self.assertEqual([r['oper_status'] for r in run.tables['interfaces']], ['err-disabled'])
                self.assertEqual(len(self._avisos(run)), 1)

    def _st04(self, *salidas, **kw):
        run = self.equipo(*(kw.get('archivos') or [captura(IOS, *salidas)]))
        return [(f['object'], f['description'], f['severity'], f['confidence']) for f in self.check(run, 'ST-04')]

    NO_SE_SABE = ('Vl50', 'Interface Vl50 with OSPF (area 0; the brief output does not say whether it is passive) with no '
                  'neighbors.', 'medium', N.CONF_INFERRED)
    FILAS = (('Lo0', '7', 'LOOP', 0), ('Vl90', '7', 'LOOP', 0), ('Vl50', '7', 'DR', 0), ('Vl20', '7', 'BDR', 1), ('Vl60', '7', 'DOWN', 0))

    @staticmethod
    def conf(*lines):
        return ['show running-config', 'hostname sw1', '!', 'router ospf 7'] + [' ' + x for x in lines] + ['!', 'line vty 0 4', 'end']

    def test_ospf_no_se_sabe_si_es_pasiva(self):
        self.assertEqual(self._st04(breve(*self.FILAS)), [self.NO_SE_SABE])

    def test_ospf_pasiva_por_configuracion(self):
        for lines, pasiva in ((('passive-interface Vlan50',), True), (('passive-interface Vlan 50',), True),
                              (('passive-interface default',), True), (('passive-interface default', 'no passive-interface Vlan50'), False),
                              (('no passive-interface Vlan50', 'passive-interface default'), False),
                              (('passive-interface Vlan51',), False), (('no passive-interface default',), False),
                              (('router-id 10.255.0.7',), False), (('passive-interface',), False)):
            for orden in (1, -1):
                got = self._st04(*(breve(*self.FILAS), self.conf(*lines))[::orden])
                self.assertEqual(got, [] if pasiva else [self.NO_SE_SABE], lines)

    def test_ospf_pasiva_en_otro_proceso(self):
        conf = self.conf('router-id 10.255.0.7')[:-2] + ['router ospf 8', ' passive-interface default', '!', 'end']
        self.assertEqual(self._st04(conf, breve(*self.FILAS)), [self.NO_SE_SABE])

    def test_ospf_default_en_una_seccion_cortada(self):
        """Tras el corte pudo haber un 'no passive-interface Vlan50': 'default' no prueba que sea pasiva; su nombre, sí."""
        for linea, got in (('passive-interface default', [self.NO_SE_SABE]), ('passive-interface Vlan50', [])):
            conf = self.conf(linea)[:-3]
            self.assertEqual(self._st04(breve(*self.FILAS), conf), got)

    def test_ospf_la_forma_larga_decide(self):
        for pasiva in (True, False):
            for orden in (1, -1):
                got = self._st04(*(breve(('Vl50', '7', 'DR', 0)), larga('Vlan50', pasiva))[::orden])
                self.assertEqual([(x[0], x[3]) for x in got], [] if pasiva else [('Vlan50', N.CONF_OUTPUT)])


if __name__ == '__main__':
    unittest.main()
