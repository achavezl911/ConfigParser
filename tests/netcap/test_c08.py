# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-08): VLAN con espacios o marcas de Dell (D-74), lista parcial de VLAN (D-130), descripciones y
encabezados de NX-OS (D-89), y estado de las interfaces y del par (D-73, D-78, D-93, D-122, D-123, D-127 y D-131). Solo
muestras sintéticas."""

import sys
import unittest

from tests.netcap.test_cor4 import VERSION, _Casos, cap, config_ios
from tests.netcap.test_netcap_parser import P
from tests.netcap.test_p09 import COLA, ENCABEZADO, contexto, unidad
from tests.netcap.test_v150 import N

M = sys.modules['netcap.modelo']

CAB = ['VLAN Name                             Status    Ports',
       '---- -------------------------------- --------- -------------------------------']
ESTADOS = ['active', 'suspended', 'act/unsup', 'act/lshut', 'sus/lshut', 'act/ishut']
NOMBRES = ['PLANTA', 'RED DE CAMPO', 'red active norte', 'Active Directory', 'Inactive', 'active', 'SALA 2 static', '20 30',
           'N' * 32, 'A B' * 10 + 'CD']
DELL = ['Codes: * - Default VLAN, M - Management VLAN, R - Remote Port Mirroring VLANs,',
        '       @ - Attached to Virtual Network, P - Primary, C - Community, I - Isolated',
        'Q: A - Access (Untagged), T - Tagged',
        '    NUM    Status    Description                     Q Ports']


def vlan(*lineas, **kw):
    dev, n, _ctx, block = P(N.parse_vlan_brief, kw.get('familia', 'cisco'), kw.get('cmd', 'show vlan brief'), *lineas)
    assert n == len(dev.vlans)
    return [(v['vlan'], v['name'], v['status'], v['ports']) for v in dev.vlans], block.truncated, 'vlans_pedidas' in dev.flags


def fila(num, nombre, estado, puertos=''):
    return '%-4s %-32s %-9s %s' % (num, nombre, estado, puertos)


def fila_dell(marca, num, estado, desc, puertos):
    return '%-4s%-7s%-10s%-32s%s' % (marca, num, estado, desc, puertos)


class TestVlan(unittest.TestCase):

    def test_nombre_y_estado(self):
        """D-74: cualquier nombre, con cada estado; los puertos de la línea de abajo son de esa VLAN."""
        for cab in (CAB, []):
            for nombre in NOMBRES:
                for estado in ESTADOS:
                    lineas = cab + [fila('1', 'default', 'active', 'Gi1/0/9'), fila('37', nombre, estado, 'Gi1/0/4, Gi1/0/5'),
                                    ' ' * 48 + 'Gi1/0/8']
                    self.assertEqual(vlan(*lineas), ([('1', 'default', 'active', ['Gi1/0/9']),
                                                      ('37', nombre, estado, ['Gi1/0/4', 'Gi1/0/5', 'Gi1/0/8'])], False, False), lineas)

    def test_sin_puertos(self):
        self.assertEqual(vlan(*(CAB + [fila('37', 'RED DE CAMPO', 'active').rstrip()]))[0], [('37', 'RED DE CAMPO', 'active', [])])

    def test_fila_que_no_se_entiende(self):
        """No desaparece callada: la salida cuenta como cortada y sus puertos no pasan a la VLAN anterior."""
        for mala in (fila('37', 'RED DE CAMPO', 'raro', 'Gi1/0/4'), '37   RED DE'):
            filas, cortada, _p = vlan(*(CAB + [fila('1', 'default', 'active', 'Gi1/0/9'), mala, ' ' * 48 + 'Gi1/0/8']))
            self.assertEqual((filas, cortada), ([('1', 'default', 'active', ['Gi1/0/9'])], True), mala)

    def test_mensaje_de_consola(self):
        for texto in ('Interface Vlan30 is suspended', 'Interface Vlan30 is down'):
            lineas = [fila('20', 'DATOS', 'active'), '2026 Dec 14 10:11:12 sw1 %ETHPORT-5-IF_DOWN: ' + texto, fila('30', 'VOZ', 'active')]
            self.assertEqual(vlan(*(CAB + lineas)), ([('20', 'DATOS', 'active', []), ('30', 'VOZ', 'active', [])], False, False))

    def test_otras_secciones(self):
        """Lo que sigue a la lista en 'show vlan' no son VLAN ni una lista cortada."""
        cola = ['', 'VLAN Type  SAID       MTU   Parent RingNo BridgeNo Stp  BrdgMode Trans1 Trans2',
                '20   enet  100020     1500  -      -      -        -    -        0      0']
        self.assertEqual(vlan(*(CAB + [fila('20', 'DATOS', 'active')] + cola), cmd='show vlan'), ([('20', 'DATOS', 'active', [])], False, False))

    def test_solo_el_encabezado(self):
        """Todo equipo lista al menos la VLAN 1: sin ninguna fila, la salida está cortada, salvo con filtro o si se pidió una."""
        for cab in (CAB, DELL):
            for cmd, cortada in (('show vlan brief', True), ('show vlan', True), ('show vlan brief | include CONTROL', False),
                                 ('show vlan id 99', False)):
                self.assertEqual(vlan(*cab, cmd=cmd)[:2], ([], cortada), cmd)

    def test_marcas_de_dell(self):
        """D-74: ninguna marca esconde la VLAN, sola o con otra; la descripción no da puertos."""
        for marca in ['', '*', '@', 'M', 'R', 'P', 'C', 'I', 'G', 'O', 'Vx', '*M', '@ P']:
            for estado in ('Active', 'Inactive'):
                for desc in ('', 'PROCESO', 'SALA 2 active', 'zona static 7'):
                    lineas = DELL + [fila_dell(marca, '300', estado, desc, 'T Eth1/1/7,1/1/9'), ' ' * 53 + 'A Eth1/1/12']
                    self.assertEqual(vlan(*lineas), ([('300', '', estado.lower(), ['Eth1/1/7', '1/1/9', 'Eth1/1/12'])], False, False), lineas)

    def test_dell_puertos_y_descripcion(self):
        """D-78: los puertos de OS9 con su espacio. La descripción queda aparte: no es el nombre de la VLAN."""
        for desc in ('', 'SALA 2'):
            dev = P(N.parse_vlan_brief, 'cisco', 'show vlan', *(DELL + [fila_dell('', '45', 'Active', desc, 'T Te 1/2,Po 10'),
                                                                        ' ' * 53 + 'U TenGigabitEthernet 1/7-9']))[0]
            self.assertEqual([(v['name'], v['description'], v['ports']) for v in dev.vlans],
                             [('', desc, ['Te 1/2', 'Po 10', 'TenGigabitEthernet 1/7-9'])])

    def test_dell_sin_encabezado(self):
        for marca, desc in (('@', ''), ('', 'ZONA Active')):
            self.assertEqual(vlan(fila_dell(marca, '300', 'Active', desc, 'T Eth1/1/7'))[0], [('300', '', 'active', ['Eth1/1/7'])])

    def test_hios(self):
        cab = ['VLAN ID VLAN Name                        VLAN Type VLAN Creation Time',
               '------- -------------------------------- --------- --------------------']
        for nombre in ('default', 'PLANTA', 'zona active 2', 'red static'):
            for tipo in ('default', 'static', 'dynamic'):
                self.assertEqual(vlan(*(cab + ['%-7s %-32s %-9s 0 days, 00:00:06' % ('20', nombre, tipo)]), familia='hios'),
                                 ([('20', nombre, tipo, [])], False, False))

    def test_lista_parcial(self):
        """D-130: 'show vlan id N' llena la tabla y deja la marca; las demás formas, no."""
        for cmd, marca in (('show vlan', False), ('show vlan brief', False), ('sh vl b', False), ('show vlan | no-more', False),
                           ('show vlan id 20', True), ('sh vlan id 20,30', True), ('show vlan id 20-40 | no-more', True)):
            self.assertIs(N.find_parser('cisco', cmd)[0], N.parse_vlan_brief, cmd)
            self.assertEqual(vlan(*(CAB + [fila('20', 'DATOS', 'active')]), cmd=cmd), ([('20', 'DATOS', 'active', [])], False, marca), cmd)


RAYA = '-' * 79
DOS = [RAYA, 'Interface                Description', RAYA]
CUATRO = [RAYA, 'Port          Type   Speed   Description', RAYA]
TEXTOS = ['CONTROL', 'ID OSPF', 'TRONCAL HACIA NUCLEO SUR', 'up down 7', '-- reserva']


class TestDescripcionNxos(unittest.TestCase):

    def leer(self, *lineas):
        dev = P(N.parse_interfaces_description, 'cisco', 'show interface description', *lineas)[0]
        return dict((r['interface'], r['description']) for r in dev.ifaces.values())

    def test_texto_entero(self):
        """D-89: cada sección con sus columnas, en cualquier orden."""
        for texto in TEXTOS:
            dos = DOS + ['%-25s%s' % (i, texto) for i in ('mgmt0', 'Po20', 'Vlan31', 'Lo0')] + ['%-25s--' % 'Vlan1', '']
            cuatro = CUATRO + ['%-14s%-7s%-8s%s' % (i, 'eth', v, texto) for i, v in (('Eth1/11', '10G'), ('Eth1/1/2', '1000'))] + \
                ['%-14s%-7s%-8s--' % ('Eth1/12', 'eth', '10G'), '']
            espera = dict.fromkeys(('mgmt0', 'Po20', 'Vlan31', 'Lo0', 'Eth1/11', 'Eth1/1/2'), texto)
            for lineas in (dos + cuatro, cuatro + dos, dos + cuatro + dos):
                self.assertEqual(self.leer(*lineas), espera, lineas)

    def test_otro_texto_no_es_interfaz(self):
        self.assertEqual(self.leer(*(DOS + ['Po20                     TRONCAL', 'Aviso de mantenimiento'])), {'Po20': 'TRONCAL'})

    def test_ios_sigue_igual(self):
        self.assertEqual(self.leer('Interface                      Status         Protocol Description',
                                   'Gi1/0/1                        up             up       ENLACE A PLANTA NORTE'),
                         {'Gi1/0/1': 'ENLACE A PLANTA NORTE'})


class TestTroncalesNxos(unittest.TestCase):

    def test_encabezado_en_dos_lineas(self):
        """D-89: la segunda línea del encabezado no es una interfaz."""
        raya = '-' * 80
        dev = P(N.parse_interfaces_trunk, 'cisco', 'show interface trunk', raya, 'Port          Native  Status        Port',
                '              Vlan                  Channel', raya, 'Eth1/1        1       trunking      --',
                'Po20          1       trunking      --', '', raya, 'Port          Vlans Allowed on Trunk', raya,
                'Eth1/1        31,45', 'Po20          1-4094')[0]
        self.assertEqual(dict((r['interface'], r['vlan']) for r in dev.ifaces.values()),
                         {'Eth1/1': 'trunk (allowed 31,45)', 'Po20': 'trunk (allowed 1-4094)'})


class TestPalabras(unittest.TestCase):

    def test_enteras_y_cortadas(self):
        """D-123: cada palabra se reconoce entera y cortada desde la séptima letra, en mayúsculas o minúsculas."""
        for clase, palabras in M._OPER_WORDS.items():
            for palabra in palabras:
                for corte in [palabra] + [palabra[:i] for i in range(M._OPER_CUT, len(palabra))]:
                    self.assertEqual((M.oper_class(corte), M.oper_class(corte.upper())), (clase, clase), corte)

    def test_lo_que_no_esta_no_se_adivina(self):
        for palabra in ('', None, 'conn', 'sfp', 'not', 'udldErrDi', 'connectedx', 'r-disabled'):
            self.assertEqual(M.oper_class(palabra), '', palabra)

    def test_entre_capturas(self):
        """Un linkFlapE cuenta como err-disabled al elegir entre dos sesiones, en cualquier orden."""
        for orden in (1, -1):
            filas = [((), 'down', 'a.txt:1', 'down', 'up'), ((), 'linkflape', 'b.txt:1', 'linkflape', 'up')][::orden]
            rec = {'oper': filas[0][3], 'admin': 'up'}
            M._choose_oper(rec, filas)
            self.assertEqual(rec['oper'], 'linkflape')


NX = 'lab-nx-08'
IP = '  Internet Address is 10.98.%d.1/24'


class TestEstadoDeInterfaz(_Casos):

    def st03(self, *salidas, version='nxos'):
        run = self.corre(cap(NX, ('show version', VERSION[version]), *salidas))
        self.ifaces = dict((r['interface'], r) for d in run.devices for r in d.ifaces.values())
        self.textos = [f['description'] for f in run.tables['findings'] if f['check'] == 'ST-03']
        return self.salen(run, 'ST-03'), self.cobertura(run)['ST-03']

    def estado_nxos(self, palabra, ip=True):
        conf = 'version 9.3(8)\nhostname %s\ninterface Ethernet1/21\n%s  no shutdown\nline vty\n' % (
            NX, '  no switchport\n  ip address 10.98.21.1/30\n' if ip else '')
        tabla = ['Port          Name               Status    Vlan      Duplex  Speed   Type',
                 'Eth1/21       PLANTA             %-9s routed    auto    auto    --' % palabra]
        return self.st03(('show running-config', conf), ('show interface status', '\n'.join(tabla)))

    def test_cada_palabra_de_nxos(self):
        """D-123: con IP, todo lo caído da ST-03; sin IP, solo err-disabled. Lo que no se reconoce se dice."""
        for palabra, con_ip, sin_ip in (('notconnec', 1, 0), ('sfpAbsent', 1, 0), ('xcvrAbsen', 1, 0), ('noOperMem', 1, 0),
                                        ('suspended', 1, 0), ('linkFlapE', 1, 1), ('errDisabl', 1, 1), ('connected', 0, 0),
                                        ('disabled', 0, 0)):
            for ip, sale in ((True, con_ip), (False, sin_ip)):
                self.assertEqual(self.estado_nxos(palabra, ip), (['Ethernet1/21'] * sale, ('yes', 'evaluated')), (palabra, ip))
        self.assertEqual(self.estado_nxos('raroEstad'),
                         ([], ('no', 'partly evaluated: interface state not recognized: raroestad')))

    def test_el_texto_dice_la_palabra(self):
        self.estado_nxos('linkFlapE')
        self.assertEqual(self.textos, ['Interface Ethernet1/21 in err-disabled (linkflape).'])
        self.estado_nxos('errDisabl')
        self.assertEqual(self.textos, ['Interface Ethernet1/21 in err-disabled.'])

    def test_apagada_en_nxos(self):
        """D-73: apagada a propósito, lo diga la primera línea o la segunda; lo de otra interfaz no la apaga."""
        for cabeza, admin, sale in (('down (Administratively down)', 'down', 0), ('down (Link not connected)', 'up', 1),
                                    ('down (SFP not inserted)', 'down', 0), ('down (SFP not inserted)', 'up', 1),
                                    ('down (Parent Interface Admin down)', 'up', 1), ('down (linkFlapErrDisabled)', 'up', 1),
                                    ('down (Administratively down), line protocol is down', '', 0), ('up', 'up', 0)):
            texto = '\n'.join(['Ethernet1/11 is up', 'admin state is up, Dedicated Interface', IP % 11,
                               'Ethernet1/12 is ' + cabeza] + ['admin state is %s, Dedicated Interface' % admin] * bool(admin) + [IP % 12])
            halla, cob = self.st03(('show interface', texto))
            self.assertEqual((halla, cob), (['Ethernet1/12'] * sale, ('yes', 'evaluated')), (cabeza, admin))
            self.assertEqual(self.ifaces['Ethernet1/12']['admin'], 'up' if sale or cabeza == 'up' else 'down', (cabeza, admin))
            self.assertEqual(self.ifaces['Ethernet1/12']['oper'], 'err-disabled' if 'Err' in cabeza else cabeza.split()[0], cabeza)
            self.assertEqual(self.ifaces['Ethernet1/11']['admin'], 'up')

    def test_motivo_sin_cerrar(self):
        """La salida cortada dentro del paréntesis, en cualquier letra, o la línea partida en dos: la interfaz se abre igual."""
        conf = 'version 9.3(8)\nhostname %s\ninterface Ethernet1/2\n  no switchport\n  ip address 10.98.2.1/24\n  no shutdown\nline vty\n' % NX
        antes = ['Ethernet1/1 is up', 'admin state is up, Dedicated Interface', IP % 1]
        motivo = '(Link not connected'
        for i in range(1, len(motivo) + 1):
            halla, cob = self.st03(('show running-config', conf), ('show interface', '\n'.join(antes + ['Ethernet1/2 is down ' + motivo[:i]])))
            self.assertEqual((halla, cob), (['Ethernet1/2'], ('yes', 'evaluated')), motivo[:i])
        halla, _cob = self.st03(('show interface', '\n'.join(antes + ['Ethernet1/2 is down (suspended by vpc, inconsistent',
                                                                     'peer configuration)', 'admin state is up, Dedicated Interface', IP % 2])))
        self.assertEqual(halla, ['Ethernet1/2'])
        self.assertEqual([self.ifaces['Ethernet1/%d' % i]['ipv4'] for i in (1, 2)], ['10.98.1.1', '10.98.2.1'])
        for motivo, admin, oper in (('(Administratively do', 'down', 'down'), ('(linkFlapErrDis', 'up', 'err-disabled')):
            self.st03(('show interface', 'Ethernet1/2 is down ' + motivo))
            self.assertEqual((self.ifaces['Ethernet1/2']['admin'], self.ifaces['Ethernet1/2']['oper']), (admin, oper), motivo)

    def test_otra_palabra_abre_su_interfaz(self):
        """D-73: 'is reset' y 'is standby mode' son caídas; ninguna deja su IP en la interfaz anterior."""
        for palabra, proto, cob in (('reset', ', line protocol is down', ''), ('standby mode', ', line protocol is down', ''),
                                    ('reset', '', ''), ('testing', ', line protocol is down', ''),
                                    ('testing', '', 'partly evaluated: interface state not recognized: testing')):
            texto = '\n'.join(['GigabitEthernet0/0/0 is up, line protocol is up', '  Internet address is 10.98.1.1/24',
                               'GigabitEthernet0/0/1 is %s%s' % (palabra, proto), '  Internet address is 10.98.2.1/24'])
            self.assertEqual(self.st03(('show interfaces', texto), version='ios'),
                             ([] if cob else ['GigabitEthernet0/0/1'], ('no', cob) if cob else ('yes', 'evaluated')), palabra + proto)
            self.assertEqual([self.ifaces['GigabitEthernet0/0/%d' % i]['ipv4'] for i in (0, 1)], ['10.98.1.1', '10.98.2.1'])

    def test_estado_para_l202(self):
        """L2-02 y L2-03 leen también el nombre con espacio de Dell."""
        dev = P(N.parse_interface_detail, 'cisco', 'show interfaces', 'TenGigabitEthernet 1/5 is up, line protocol is up',
                '  5 minute input rate 2000 bits/sec, 3 packets/sec', 'TenGigabitEthernet 1/6 is down, line protocol is down')[0]
        self.assertEqual(dict((k, v[1]) for k, v in dev.cfg['ports_shown'][0]['ports'].items()),
                         {'tengigabitethernet1/5': 'up', 'tengigabitethernet1/6': 'down'})
        self.assertEqual([(r['iface'], r['in']) for r in dev.cfg['rates_shown']], [('tengigabitethernet1/5', '2000')])

    def test_siempre_abajo(self):
        """D-131: la plantilla de las conexiones remotas, sus copias y la del NAT no dan ST-03."""
        for nombre, sale in (('Virtual-Template1', 0), ('Virtual-Access2', 0), ('NVI0', 0), ('Virtual-Template 1', 0),
                             ('Virtual-Access 2', 0), ('NVI 0', 0), ('GigabitEthernet0/1', 1), ('GigabitEthernet 0/1', 1), ('Tunnel5', 1)):
            texto = '\n'.join(['Interface                  IP-Address      OK? Method Status                Protocol',
                               '%-26s 10.98.7.1       YES NVRAM  down                  down' % nombre])
            self.assertEqual(self.st03(('show ip interface brief', texto), version='ios')[0], [nombre] * sale)

    def test_lo_de_ise(self):
        """D-93: 'lo: flags=' abre su propia interfaz."""
        dev = P(N.parse_interface_detail, 'cisco', 'show interface', 'GigabitEthernet 0', '        flags=4163<UP,BROADCAST,RUNNING>  mtu 1500',
                '        inet 10.98.7.30  netmask 255.255.255.0  broadcast 10.98.7.255', '',
                'lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536', '        inet 127.0.0.1  netmask 255.0.0.0')[0]
        self.assertEqual([(r['interface'], r['ipv4'], r['prefix_len'], r['oper']) for r in dev.ifaces.values()],
                         [('GigabitEthernet 0', '10.98.7.30', 24, 'up'), ('lo', '127.0.0.1', 8, 'up')])


class TestListaDeVlan(_Casos):

    def test_encabezado_y_una_vlan_pedida(self):
        """Un 'show vlan brief' sin filas no hace completa la lista de 'show vlan id 10': L2-01 no inventa."""
        conf = config_ios('interface GigabitEthernet1/0/2', ' switchport mode access', ' switchport access vlan 30')
        una = ('show vlan id 10', '\n'.join(CAB + [fila('10', 'DATOS', 'active')]))
        filas = [fila('1', 'default', 'active'), fila('10', 'DATOS', 'active')]
        for otras, sale in ((filas, ['GigabitEthernet1/0/2']), ([], [])):
            pares = [('show running-config', conf), una, ('show vlan brief', '\n'.join(CAB + otras))]
            for orden in (pares, pares[::-1]):
                run = self.corre(cap('lab-sw-84', ('show version', VERSION['ios']), *orden))
                self.assertEqual(self.salen(run, 'L2-01'), sale)
                if not sale:
                    self.parcial(run, 'L2-01', 'show vlan brief: cut')


class TestPuertosConEspacio(unittest.TestCase):

    def test_arp_y_mac(self):
        """D-78: en ARP y MAC el puerto de Dell OS9 lleva su número."""
        for puerto in ('Te 1/5', 'Po 10', 'fortyGigE 1/49', 'Te1/5', 'Vlan45'):
            dev = P(N.parse_arp, 'cisco', 'show arp',
                    'Internet    10.98.5.9         34   00:80:f4:01:02:03   %-12s  -               CP' % puerto)[0]
            self.assertEqual([(a['ip'], a['interface'], a['age']) for a in dev.arp], [('10.98.5.9', puerto, '34')])
            dev = P(N.parse_mac_table, 'cisco', 'show mac-address-table',
                    ' 45     00:80:f4:01:02:04       Dynamic         %-14s  Active' % puerto)[0]
            self.assertEqual([(m['vlan'], m['port'], m['type']) for m in dev.macs], [('45', puerto, 'dynamic')])

    def test_columna_del_4500(self):
        for puerto in ('GigabitEthernet3/1', 'Switch'):
            dev = P(N.parse_mac_table, 'cisco', 'show mac address-table',
                    ' vlan   mac address     type        protocols               port', '   1    0011.2233.4455   dynamic ip,ipx,assigned,other     ' + puerto)[0]
            self.assertEqual([m['port'] for m in dev.macs], [puerto])


class TestPar(_Casos):

    def st02(self, lineas):
        run = self.corre(cap('lab-fw-08', ('show version', VERSION['asa']), ('show failover', '\n'.join(lineas))))
        self.hechos = [(f['object'], f['severity'], f['description']) for f in run.tables['findings'] if f['check'] == 'ST-02']
        return self.hechos, self.cobertura(run)['ST-02']

    def par(self, lan='up', estado='up', interfaz='Normal (Monitored)', otra='Standby Ready', enlace='ESTADO'):
        cab = [x.replace('(up)', '(%s)' % lan) for x in ENCABEZADO]
        cola = [x.replace('(up)', '(%s)' % estado).replace('ESTADO', enlace) for x in COLA]
        return self.st02(cab + unidad('This', 'Primary', 'Active', ['Interface DMZ (10.98.9.1): %s' % interfaz]) +
                         unidad('Other', 'Secondary', otra, ['Interface DMZ (10.98.9.2): Normal (Monitored)']) + cola)

    def test_enlaces(self):
        """D-122: un hallazgo por enlace caído, con las unidades sanas; el mismo puerto con los dos papeles es uno."""
        texto = 'Degraded failover: %s link %s in state %s.'
        for roto in ('Failed', 'Failed - No Switchover'):
            lan = ('FOLINK', 'high', texto % ('failover', 'FOLINK', roto))
            est = ('ESTADO', 'high', texto % ('state', 'ESTADO', roto))
            self.assertEqual(self.par(lan=roto), ([lan], ('yes', 'evaluated')))
            self.assertEqual(self.par(estado=roto), ([est], ('yes', 'evaluated')))
            self.assertIn('2 occurrences (ESTADO; FOLINK)', self.par(lan=roto, estado=roto)[0][0][2])   # el programa junta los iguales
            self.assertEqual(self.par(lan=roto, estado=roto, enlace='FOLINK')[0],
                             [('FOLINK', 'high', texto % ('failover and state', 'FOLINK', roto))])
        self.assertEqual(self.par(), ([], ('yes', 'evaluated')))

    def test_sin_confirmar(self):
        """D-122: lo que el equipo no confirma no es una caída, y la cobertura lo dice."""
        for estado in ('Unknown (Waiting)', 'Testing (Waiting)', 'Normal (Waiting)', 'Link Down (Monitored)'):
            self.assertEqual(self.par(interfaz=estado), ([], ('no', 'partly evaluated: not confirmed by the device: '
                                                              'Primary interface DMZ: ' + estado)))
        self.assertEqual(self.par(lan='down'), ([], ('no', 'partly evaluated: not confirmed by the device: failover link FOLINK: down')))
        for estado in ('Normal (Not-Monitored)', 'Unknown (Not-Monitored)', 'Link Down (Shutdown)'):
            self.assertEqual(self.par(interfaz=estado), ([], ('yes', 'evaluated')), estado)
        # Con una unidad caída, lo desconocido ya está explicado
        hechos, cob = self.par(interfaz='Unknown (Waiting)', otra='Failed')
        self.assertEqual((len(hechos), cob), (1, ('yes', 'evaluated')))

    def test_tres_motivos_como_maximo(self):
        lineas = ENCABEZADO + unidad('This', 'Primary', 'Active', ['Interface Z%d (10.98.%d.1): Unknown (Waiting)' % (i, i) for i in range(5)]) + \
            unidad('Other', 'Secondary', 'Standby Ready') + COLA
        self.assertTrue(self.st02(lineas)[1][1].endswith('Primary interface Z2: Unknown (Waiting); and 2 more'))

    def test_en_un_contexto(self):
        """Sin muestra real de un contexto: no llega a 'high'."""
        lineas = contexto('Standby Ready')[:-1] + ['\tLink : ESTADO GigabitEthernet1/7 (Failed)']
        self.assertEqual([x[:2] for x in self.st02(lineas)[0]], [('ESTADO', 'medium')])

    def test_vecino_sin_router_id(self):
        """ST-01: un vecino OSPF que nunca respondió se nombra por su IP."""
        neigh = {'protocol': 'ospf', 'neighbor_id': '', 'neighbor_ip': '10.98.1.9', 'state': 'ATTEMPT/DROTHER', 'ref': 'a.txt:1'}
        dev, dichos = N.DeviceData(), []
        dev.platform = 'cisco_ios'
        dev.neighbors.append(neigh)

        class Motor(N.CheckEngine):
            def __init__(self):
                pass

            def cover(self, *a, **k):
                pass

            def add(self, check, sev, did, obj, text, *a, **k):
                dichos.append((check, obj, text))
        Motor().state(dev)
        self.assertEqual(dichos, [('ST-01', '10.98.1.9', 'OSPF neighbor 10.98.1.9 in state ATTEMPT/DROTHER.')])

    def test_pfsync(self):
        """D-127: sin syncpeer, pfsync usa multicast: solo la portadora dice que el par está degradado."""
        for estado in ('active', 'no carrier'):
            for par in ('', 'syncpeer: 172.30.0.2 ', 'syncpeer: 224.0.0.240 '):
                texto = '\n'.join(['igb0: flags=8943<UP,BROADCAST,RUNNING> metric 0 mtu 1500', '\tinet 10.98.3.2 netmask 0xffffff00',
                                   '\tcarp: MASTER vhid 1 advbase 1 advskew 0', '\tstatus: active',
                                   'igb3: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', '\tinet 172.30.0.1 netmask 0xfffffffc',
                                   '\tstatus: ' + estado, 'pfsync0: flags=41<UP,RUNNING> metric 0 mtu 1500',
                                   '\tpfsync: syncdev: igb3 %smaxupd: 128 defer: off' % par])
                p = '[2.7.2-RELEASE][admin@lab-pf-08]/root: '
                run = self.corre('%sifconfig -a\n%s\n%s\n' % (p, texto, p))
                self.assertEqual(self.salen(run, 'HA-02'), ['igb3'] if estado != 'active' else [], (estado, par))
                self.assertEqual(self.cobertura(run)['HA-02'], ('yes', 'evaluated'))
                # sin la interfaz de pfsync en la captura no se miró su portadora
                run = self.corre('%sifconfig -a\n%s\n%s\n' % (p, texto.replace('syncdev: igb3', 'syncdev: lagg0'), p))
                self.assertEqual(self.salen(run, 'HA-02'), [])
                self.assertEqual(self.cobertura(run)['HA-02'],
                                 ('no', 'partly evaluated: the pfsync interface lagg0 is not in the capture'))


if __name__ == '__main__':
    unittest.main()
