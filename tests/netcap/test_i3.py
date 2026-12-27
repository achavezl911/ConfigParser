# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (I-3): lo que solo se puede probar con varias tareas juntas. Solo muestras sintéticas."""

import itertools
import types
import unittest

from tests.netcap import test_c08, test_c14, test_c15, test_c17, test_cor5
from tests.netcap.test_cor5 import config_ios
from netcap.dominios import DomainResolver  # noqa: E402
from netcap.ipv4 import make_net  # noqa: E402
from netcap.modelo import oper_class  # noqa: E402
from netcap.verificaciones.eventos import flow_rows  # noqa: E402

comparacion, comando = test_c17.C, test_c17.comando
DELL_OS9 = ('Dell Real Time Operating System Software\nDell Operating System Version:  2.0\n'
            'Dell Application Software Version:  9.14(2.4)\nSystem Type: S4048-ON')
DELL_OS10 = 'Dell EMC Networking OS10 Enterprise\nOS Version: 10.5.2.4\nSystem Type: S4148F-ON'
REGLA = ('<rule><type>pass</type><interface>wan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol><source><any></any></source>'
         '<destination><address>%s</address><port>23</port></destination></rule>')


class TestComparacionConNombresTapados(unittest.TestCase):
    """C-17 con COR-1b: el número de una marca sale del orden de lectura y no hace distinto a un comando ni a un hallazgo."""
    filas = test_c17.TestHallazgos.filas

    def test_el_comando_con_otro_numero_es_el_mismo(self):
        antes, hoy = [comando('show access-list <REDACTED:candidate%d>' % n) for n in (1, 2)]
        self.assertEqual(self.filas({'commands': [antes]}, {'commands': [hoy]}), [('removed', '')])
        self.assertEqual(self.filas({'commands': [antes]}, {'commands': [dict(hoy, status='truncated')]}),
                         [('not compared', 'no complete output of "show access-list <REDACTED:candidate1>" in this run')])

    def test_dos_hallazgos_del_mismo_nombre_tapado(self):
        viejos = [dict(test_c17.hallazgo(), object='<REDACTED:candidate%d>' % n) for n in (1, 2)]
        queda = dict(viejos[0], object='<REDACTED:candidate5>')
        for cobertura, sale in ((test_c17.cobertura(), 'removed'), (test_c17.cobertura('no', 'no configuration'), 'not compared')):
            previo = {'finding_items': viejos, 'checks_coverage': test_c17.cobertura(), 'commands': [comando('show running-config')]}
            hoy = {'finding_items': [queda], 'devices': [{'device_id': 'r1'}], 'checks_coverage': cobertura,
                   'commands': [comando('show running-config')]}
            self.assertEqual([r['change'] for r in comparacion.diff_rows(previo, hoy)], [sale])


class TestCopiasDeLaConfiguracion(test_cor5._Copias):
    """C-01 y C-12 con COR-5: la access-class de un filtro y la de la guardada, y una copia pegada sin sangría."""
    equipo, CMD = staticmethod(test_cor5.TestElegirConfiguracion.equipo), 'show running-config'

    def test_access_class_repartida_en_dos_capturas(self):
        def entera(acl, clase=' access-class GEST in'):
            return config_ios('ip access-list standard GEST', *acl + ('line vty 0 4', clase, ' transport input ssh'))
        buena, abierta = (' permit 10.94.2.0 0.0.0.255',), (' permit any',)
        for acl, clase, quita, sale in (
                (buena, ' access-class GEST in', 'transport', []), (buena, ' access-class GEST in', 'access-class', []),
                (buena, ' access-class GEST in', 'access-list', []), (buena, ' access-class GEST out', 'transport', ['line vty 0 4']),
                (abierta, ' access-class GEST in', 'transport', ['line vty 0 4']),
                (abierta, ' access-class GEST in', 'access-class', ['line vty 0 4']),
                (buena, ' access-class OTRA in', 'transport', ['line vty 0 4'])):
            texto = entera(acl, clase)
            visto = '\n'.join(x for x in texto.split('\n') if quita not in x)
            for como, run in self.en_cada_orden(self.equipo, (self.CMD + ' | exclude ' + quita, visto),
                                                ('show startup-config', 'Using 900 out of 65536 bytes\n' + texto)):
                self.assertEqual(self.salen(run, 'MG-02'), sale, (acl, clase, quita, como))
                self.assertEqual(run.devices[0].cfg['lines'][-1]['access_class_all'], [tuple(clase.split()[1:])], (quita, como))

    def test_la_copia_con_sangria_vale(self):
        texto = config_ios('interface Vlan44', ' ip address 10.94.2.1 255.255.255.0', 'access-list 9 permit 10.94.2.0 0.0.0.255',
                           'line vty 0 4', ' access-class 9 in', ' transport input ssh')
        plana = '\n'.join(x.strip() for x in texto.split('\n'))
        sola = self.corre(self.equipo((self.CMD, texto)))
        for como, run in self.en_cada_orden(self.equipo, (self.CMD, plana), (self.CMD, texto)):
            self.assertEqual([(r['interface'], r['ipv4']) for r in run.tables['interfaces']], [('Vlan44', '10.94.2.1')], como)
            self.assertEqual((self.hallazgos(run), self.cobertura(run)), (self.hallazgos(sola), self.cobertura(sola)), como)


class TestVlanDeUnaSvi(test_cor5._Copias):
    """C-01 con consolidacion: la SVI y la subinterfaz tienen VLAN, pero no son puertos de ella."""

    def test_puertos_de_la_vlan(self):
        texto = config_ios('vlan 44', ' name CELDA', 'interface GigabitEthernet1/0/5', ' switchport access vlan 44',
                           ' switchport mode access', 'interface Vlan44', ' ip address 10.94.2.1 255.255.255.0',
                           'interface GigabitEthernet1/0/9.44', ' encapsulation dot1Q 44', ' ip address 10.94.3.1 255.255.255.0')
        run = self.corre(test_cor5.TestElegirConfiguracion.equipo(('show running-config', texto)))
        self.assertEqual([(r['name'], r['ports']) for r in run.tables['vlans'] if r['vlan'] == '44'], [('CELDA', 'GigabitEthernet1/0/5')])
        self.assertEqual(sorted((r['interface'], r['vlan']) for r in run.tables['interfaces'] if r['vlan'] == '44'),
                         [('GigabitEthernet1/0/5', '44'), ('GigabitEthernet1/0/9.44', '44'), ('Vlan44', '44')])

    def test_nombre_de_una_vlan_de_dell(self):
        """C-08 con consolidacion: 'show vlan' de Dell no da el nombre, solo la descripción."""
        filas = test_c08.DELL + [test_c08.fila_dell('', n, 'Active', d, 'T Te 1/2') for n, d in (('45', 'SALA 2'), ('46', ''))]
        run = self.corre(test_c14.cap('D9', ('show version', DELL_OS9), ('show vlan', '\n'.join(filas))))
        self.assertEqual([(r['vlan'], r['name']) for r in run.tables['vlans']], [('45', 'SALA 2'), ('46', '')])


class TestSinEnlace(test_c14._Equipos):
    """C-08 con C-14: el estado de un puerto cuando la configuración y las demás salidas vienen en archivos distintos."""
    CONFIG = {'OS9': (DELL_OS9, '! Version 9.14(2.4)\nhostname D9\ninterface TenGigabitEthernet 1/1\n ip address 10.94.1.2/24\n%s!\nend'),
              'OS10': (DELL_OS10, '! Version 10.5.2.4\nhostname D9\ninterface ethernet1/1/1\n%s no switchport\n ip address 10.94.1.2/24\n!\nend')}
    ESTADO = {'OS9': ('show interfaces status', 'Port                 Description  Status Speed        Duplex Vlan\n'
                      'Te 1/1                            %-6s Auto         Auto   --'),
              'OS10': ('show interface status', 'Port            Description     Status   Speed    Duplex   Mode Vlan Tagged-Vlans\n'
                       'Eth 1/1/1                       %-8s 0        full     -')}

    def dell(self, sistema, apagado, estado):
        version, config = self.CONFIG[sistema]
        comando_, tabla = self.ESTADO[sistema]
        return {'A': test_c14.cap('D9', ('show version', version), ('show running-config', config % apagado)),
                'B': test_c14.cap('D9', (comando_, tabla % estado))}

    def test_down_de_dell_y_shutdown(self):
        """Dell escribe 'Down' también de un puerto apagado: no contradice el shutdown. Sin shutdown, sigue siendo una falla."""
        for sistema in ('OS9', 'OS10'):
            for apagado, admin, hay in ((' shutdown\n', 'down', []), (' no shutdown\n', 'up', [sistema])):
                def mira(run):
                    self.assertEqual([sistema for _x in self.salen(run, 'ST-03')], hay)
                    self.assertEqual([i['admin_status'] for i in run.tables['interfaces']], [admin])
                self.en_todos_los_ordenes(self.dell(sistema, apagado, 'Down'), {'d9': ['A', 'B']}, mira)

    def test_estado_recortado(self):
        """NX-OS corta 'notconnect' en la novena letra: es una captura que la vio caída, igual que con la palabra entera."""
        for palabra in ('notconnec', 'notconnect'):
            textos = {'A': test_c14.sw(test_c14.A, test_c14.puerto('connected')), 'B': test_c14.sw('', test_c14.puerto(palabra))}
            for run in self.en_todos_los_ordenes(textos, {'sw1': ['A', 'B']}):
                self.assertEqual([oper_class(i['oper_status']) for i in run.tables['interfaces']], ['notconnect'])


class TestLoQueNoSeEvalua(test_c14._Equipos):

    def cubre(self, texto, check):
        run = self.corre_archivos({'a.txt': texto})
        return self.salen(run, check), [(c['evaluated'], c['reason']) for c in run.tables['checks_coverage'] if c['check'] == check]

    def test_mg09_de_mikrotik(self):
        """Ningún lector lee las reglas de RouterOS: el motivo no pide capturarlas y, si se capturaron, nombra el comando."""
        def ros(*salidas):
            return '\n'.join('[admin@lab-mt] > %s\n%s' % x for x in salidas) + '\n[admin@lab-mt] > \n'
        placa = ('/system routerboard print', '  model: LAB-MT\n  serial-number: LABSN0001')
        reglas = ('/ip firewall filter print', 'Flags: X - disabled, I - invalid, D - dynamic\n 0    chain=input action=accept protocol=tcp dst-port=22')
        motivo = 'this version does not evaluate the firewall rules of MikroTik'
        self.assertEqual(self.cubre(ros(placa), 'MG-09'), ([], [('no', motivo)]))
        self.assertEqual(self.cubre(ros(placa, reglas), 'MG-09'), ([], [('no', motivo + '; captured but not read: ' + reglas[0])]))
        self.assertEqual(self.cubre(test_c14.sw(test_c14.A), 'MG-09'), ([], [('no', 'only EdgeOS, VyOS or pfSense with captured rules')]))

    def test_fw09_con_el_bloqueo_solo_de_ipv6(self):
        """pfSense escribe un bloqueo por familia: el de IPv6 no hace las veces del de IPv4. Sin familia, vale para las dos."""
        v4, v6, sin = ['block drop in log %sall label "Default deny rule"' % x for x in ('inet ', 'inet6 ', '')]
        pasa = 'pass in quick on igb1 inet proto tcp from 172.17.1.0/24 to 192.0.2.17 port = https flags S/SA keep state label "USER_RULE: Web"'
        p = '[2.7.2-RELEASE][admin@lab-pf.example]/root: '
        for reglas, hay in (((v4, v6), 0), ((v6, v4), 0), ((v4,), 0), ((sin,), 0), ((v6,), 1), ((), 1)):
            texto = '\n'.join([p + 'pfctl -s rules'] + list(reglas) + [pasa, p])
            self.assertEqual(self.cubre(texto, 'FW-09'), (['default block'] * hay, [('yes', 'evaluated')]), reglas)


class TestMapasDeZonas(unittest.TestCase):
    """C-15 con COR-5: para elegir entre dos configuraciones que se contradicen, las filas de zones_map ya cuentan."""
    correr = test_c15.TestDePuntaAPunta.correr

    def test_gana_la_configuracion_del_hallazgo_mas_grave(self):
        def captura(destino, *reglas):
            xml = '\n'.join(test_c15.XML) % ('igb1.20', destino)
            filtro = ['<filter>'] + [REGLA % x for x in reglas] + ['</filter>', '<aliases>']
            return '[2.7.2-RELEASE][admin@pf-c15.planta.local]/root: cat /cf/conf/config.xml\n%s\n' % xml.replace('<aliases>', '\n'.join(filtro))
        ot, it = captura('10.120.5.7'), captura('10.110.0.7', '10.110.0.8', '10.110.0.9')
        filas = ['pf-c15.planta.local,PLANTA,OT\n', 'pf-c15.corp.local,PLANTA,IT\n']
        fin = '[2.7.2-RELEASE][admin@pf-c15.planta.local]/root: \n'
        for texto in (ot + it + fin, it + ot + fin):
            for mapa in (filas[:1], filas, filas[::-1]):
                run = self.correr(texto, '*,WAN,EXTERNAL\n' + ''.join(mapa))
                self.assertEqual([f['severity'] for f in run.tables['finding_items'] if f['check'] == 'FW-07'], ['critical'], mapa)
                self.assertEqual([x for x in run.logs if 'was not applied' in x], [], mapa)

    def test_dos_equipos_con_el_mismo_nombre_corto(self):
        """Con una sola captura no se elige entre copias: finalize_device aprende el nombre completo y aplica la fila de ese."""
        for nombre, quiere in (('pf-c15.planta.local', 'critical'), ('pf-c15.corp.local', 'high')):
            p = '[2.7.2-RELEASE][admin@%s]/root: ' % nombre
            xml = '\n'.join(test_c15.XML) % ('igb1.20', '10.120.5.7')
            for filas in itertools.permutations(['pf-c15.planta.local,PLANTA,OT\n', 'pf-c15.corp.local,PLANTA,IT\n']):
                run = self.correr('%scat /cf/conf/config.xml\n%s\n%s\n' % (p, xml, p), '*,WAN,EXTERNAL\n' + ''.join(filas))
                self.assertEqual([f['severity'] for f in run.tables['finding_items'] if f['check'] == 'FW-07'], [quiere], (nombre, filas))
                self.assertEqual([r['domain'] for r in run.tables['interfaces'] if r['interface'] == 'igb1.20'],
                                 ['OT' if quiere == 'critical' else 'IT'], (nombre, filas))

    def test_rt_03_sin_tabla_de_rutas(self):
        """Con mapa de zonas y solo 'show version' en todos los equipos, RT-03 no es 'evaluated'."""
        version = ('%s#show version\nCisco IOS Software, ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.5(3)S5, RELEASE '
                   'SOFTWARE (fc2)\n%s uptime is 5 weeks, 1 day\n%s#\n')
        for equipos in (('r1',), ('r1', 'r2')):
            run = self.correr(''.join(version % (e, e, e) for e in equipos), '*,LAN,OT\n')
            self.assertEqual([(c['device_id'], c['evaluated'], c['reason']) for c in run.tables['checks_coverage'] if c['check'] == 'RT-03'],
                             [(e, 'no', 'no routes captured') for e in equipos])

    def test_una_zona_de_eventos_con_su_fila_en_duda(self):
        """Si la fila de la zona no se pudo aplicar, no vale el dominio de la red: queda UNKNOWN. Sin fila, sí vale."""
        acc = dict(connections=1, initiator_bytes=1, responder_bytes=1, first_seen='', last_seen='', apps=(), ref='a.csv:2')
        clave = ('ftd1', 'CELDA', 'AFUERA', '10.120.5.7', '10.110.0.9', 'tcp', 502, 'Allow', 'r1')
        dudosa = [('ftd1.planta.local', 'celda', 'OT'), ('ftd1.corp.local', 'celda', 'IT')]
        for zonas, quiere in ((dudosa, ('UNKNOWN', 'IT')), ([], ('OT', 'IT')), ([('*', 'celda', 'IT')], ('IT', 'IT'))):
            redes = [(make_net('10.120.0.0/16'), 'OT'), (make_net('10.110.0.0/16'), 'IT')]
            fila, = flow_rows(types.SimpleNamespace(flows={clave: acc}, resolver=DomainResolver(zonas, redes), equipo_de=str))
            self.assertEqual((fila['src_domain'], fila['dst_domain']), quiere, zonas)


if __name__ == '__main__':
    unittest.main()
