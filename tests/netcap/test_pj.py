# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-J, R-07): tabla tunnels y RT-04, túneles sin cifrar entre dominios. Solo muestras sintéticas."""

import sys
import unittest
from unittest import mock

from tests.netcap.test_v150 import N
from tests.netcap.test_v180_dominios import _Mapas

T = sys.modules['netcap.verificaciones.tuneles']
DOMINIOS = sys.modules['netcap.dominios']
UNK = 'UNKNOWN'
EN_CATALOGO = N.CHECKS.get('RT-04')   # None hasta que se aplique el enganche
HOST = 'lab-rt-90'
MIE = '17:42:42 UTC Wed Nov 25 2026'
JUE = '08:00:00 UTC Thu Nov 26 2026'
DEST = '198.51.100.9'
ZONAS = ('*,Tunnel0,OT', '*,GigabitEthernet0/0,EXTERNAL', '*,tun0,OT', '*,eth0,EXTERNAL', '*,outside,EXTERNAL',
         '*,gre-ot,OT', '*,ether1,EXTERNAL')
PROT = ' tunnel protection ipsec profile VPN-PROF'


def _domains_of(self, net, ifaces=()):
    """Sustituto de DomainResolver.domains_of (COR-6), con el mismo contrato: {dominio: fuente}."""
    dom = self.by_ip(net)
    out = {dom: 'networks_map'} if dom else {UNK: ''}
    out.update((d, 'networks_map') for n, d in self.nets if n != net and n.subnet_of(net))
    return out


def cerrar(dev):
    """Lo que COR-4 deja en cada bloque: closed y, en EdgeOS, visto. Con COR-4 integrado no cambia nada."""
    for cb in dev.config_blocks + dev.superseded_config_blocks:
        textos = [t.rstrip() for _, t in cb['lines'] if t.strip()]
        if cb.get('family') == 'edgeos':
            lineas = cb['lines'] if any(t.startswith('set ') for t in textos) else T._edgeos_braces_to_set(cb['lines'])
            visto = max([' '.join(t.split()[1:3]) for _, t in lineas if t.startswith('set ')] or [''])
            cb.setdefault('visto', visto if cb['complete'] else '')
            cb.setdefault('closed', cb['complete'] and visto > 'system syslog')
        else:
            cb.setdefault('closed', bool({'end', ': end'} & set(textos[-10:])))


class Motor(T.Tuneles):
    """La clase Tuneles con el add y el cover de verdad."""
    add = N.CheckEngine.add
    cover = N.CheckEngine.cover

    def __init__(self, run):
        self.run, self.findings, self.coverage = run, [], []


def tunel(*mas, **kw):
    """Las líneas de un interface Tunnel de IOS."""
    n = kw.get('n', 0)
    return ['interface Tunnel%d' % n, ' ip address 10.99.%d.1 255.255.255.252' % n] + \
        ([' tunnel source %s' % kw.get('origen', 'GigabitEthernet0/0')] if kw.get('origen', 1) else []) + \
        ([' tunnel destination %s' % kw.get('destino', DEST)] if kw.get('destino', 1) else []) + list(mas) + ['!']


def ios(*cuerpo, **kw):
    cmd = kw.get('cmd', 'show running-config')
    out = ['%s#%s' % (HOST, cmd), 'Using 2048 out of 65536 bytes' if 'startup' in cmd else 'Current configuration : 2048 bytes', '!']
    if kw.get('cambio'):
        out.append('! Last configuration change at %s by netadmin' % kw['cambio'])
    out += ['version %s' % kw.get('version', '15.7'), '!', 'hostname ' + HOST, '!', 'interface GigabitEthernet0/0',
            ' ip address 203.0.113.2 255.255.255.0'] + list(kw.get('wan', ())) + ['!']
    return out + list(cuerpo) + list(kw.get('fin', ('end', '', HOST + '#')))


def nxos(*cuerpo):
    return [HOST + '# show version', 'Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(8)',
            HOST + '# show running-config', '', '!Command: show running-config', '', 'version 9.3(8) Bios:version',
            'hostname ' + HOST, 'feature tunnel', 'interface Ethernet1/1', '  ip address 203.0.113.2/24'] + \
        ['  ' + x.strip() if x.startswith(' ') else x for x in cuerpo if x != '!'] + ['line vty', '', HOST + '# ']


def asa(*cuerpo):
    return [HOST + '# show running-config', ': Saved', ':', 'ASA Version 9.16(4)', '!', 'hostname ' + HOST, '!',
            'interface GigabitEthernet0/0', ' nameif outside', ' security-level 0', ' ip address 203.0.113.2 255.255.255.0', '!',
            'interface Tunnel0', ' nameif vti0', ' ip address 10.99.0.1 255.255.255.252', ' tunnel source interface outside',
            ' tunnel destination ' + DEST, ' tunnel mode ipsec ipv4'] + list(cuerpo) + ['!', ': end', '', HOST + '# ']


EDGE_TUN = ['interfaces ethernet eth0 address 203.0.113.2/24', 'interfaces tunnel tun0 address 10.99.0.1/30',
            'interfaces tunnel tun0 encapsulation gre', 'interfaces tunnel tun0 local-ip 203.0.113.2',
            'interfaces tunnel tun0 remote-ip ' + DEST]
EDGE_FIN = ['system host-name ' + HOST, 'system syslog global facility all level notice']
EDGE_CIERRE = ['zone-policy zone LAN default-action drop']


def edgeos(*mas, **kw):
    """La configuración de EdgeOS, en líneas set o, con llaves=True, en llaves."""
    nodos = [x.split() for x in list(kw.get('tun', EDGE_TUN)) + EDGE_FIN + list(mas) + list(kw.get('cierre', EDGE_CIERRE))]
    cab = 'admin@%s:~$ show configuration' % HOST
    if not kw.get('llaves'):
        return [cab + ' commands' + kw.get('filtro', '')] + ['set ' + ' '.join(x) for x in nodos] + ['admin@%s:~$ ' % HOST]
    con_valor = ('address', 'encapsulation', 'local-ip', 'remote-ip', 'host-name', 'level', 'default-action', 'prefix', 'mode',
                 'esp-group', 'protocol', 'bind', 'pre-shared-secret', 'key')
    con_nombre = ('ethernet', 'tunnel', 'peer', 'zone', 'facility', 'wireguard', 'openvpn', 'vti')
    out, pila = [cab], []
    for x in nodos:
        corte = next((i for i, w in enumerate(x) if w in con_valor), len(x) - 1)
        rama = []
        for w in x[:corte]:   # 'peer X {' va en un renglón
            if rama and rama[-1] in con_nombre:
                rama[-1] += ' ' + w
            else:
                rama.append(w)
        while pila != rama[:len(pila)]:
            pila.pop()
            out.append('    ' * len(pila) + '}')
        for w in rama[len(pila):]:
            out.append('    ' * len(pila) + w + ' {')
            pila.append(w)
        out.append('    ' * len(pila) + ' '.join(x[corte:]))
    while pila:
        pila.pop()
        out.append('    ' * len(pila) + '}')
    return out + ['admin@%s:~$ ' % HOST]


def tabla(*rutas, **kw):
    """show ip route de IOS: cada ruta es (red/largo, siguiente salto o '', interfaz o '')."""
    out = ['%s#show ip route%s' % (HOST, kw.get('de', '')), 'Codes: L - local, C - connected, S - static, O - OSPF', '',
           'Gateway of last resort is not set', '']
    for red, salto, interfaz in rutas:
        out.append('O        %s [110/1001] via %s%s' % (red, salto, interfaz and ', 1d02h, ' + interfaz) if salto else
                   'S        %s is directly connected, %s' % (red, interfaz))
    return out + list(kw.get('fin', (HOST + '#',)))


def routeros(*tuneles, **kw):
    return ['[admin@%s] > /export' % HOST, '# 2026-11-26 08:00:00 by RouterOS 7.12', '/interface ethernet',
            'set [ find default-name=ether1 ] name=ether1'] + list(tuneles) + \
        ['/ip address', 'add address=203.0.113.2/24 interface=ether1', 'add address=10.99.0.1/30 interface=gre-ot',
         '/system identity', 'set name=' + HOST, '[admin@%s] > ' % HOST]


class _Tuneles(_Mapas):

    def setUp(self):
        super(_Tuneles, self).setUp()
        parches = [mock.patch.dict(N.CHECKS, T.CATALOGO)]
        if not hasattr(DOMINIOS.DomainResolver, 'domains_of'):   # hasta COR-6
            parches.append(mock.patch.object(DOMINIOS.DomainResolver, 'domains_of', _domains_of, create=True))
        for p in parches:
            p.start()
            self.addCleanup(p.stop)

    def evaluar(self, archivos, zonas=ZONAS, redes=None, preparar=cerrar):
        """Corre el programa y evalúa RT-04 en su único equipo: deja filas, hallazgos y cobertura."""
        if isinstance(archivos, list):
            archivos = {'a.txt': archivos}
        run = self.correr(archivos, zonas, redes)
        dev = run.registry[HOST]
        preparar(dev)
        m = Motor(run)
        m.rt04([dev])
        self.dev, self.run_ = dev, run
        self.filas = dict((f['interface'], f) for f in T.filas(run, dev))
        self.hallazgos_ = [(f['object'], f['severity']) for f in m.findings]
        self.detalle = m.findings
        self.assertEqual(len(m.coverage), 1)
        self.cob = (m.coverage[0]['evaluated'], m.coverage[0]['reason'])
        return self.filas

    def protegido(self, archivos, nombre=None, **kw):
        """(protected, protection) del túnel."""
        filas = self.evaluar(archivos, **kw)
        f = filas[nombre] if nombre else list(filas.values())[0]
        self.assertEqual(f['protected'] == 'no' and f['interface'] in ('Tunnel0', 'tun0'), bool(self.hallazgos_))
        return f['protected'], f['protection']

    def no_se_sabe(self, archivos, porque=None, nombre=None, **kw):
        """El túnel queda unknown, sin hallazgo, y la cobertura lo nombra."""
        valor, texto = self.protegido(archivos, nombre, **kw)
        self.assertEqual((valor, self.hallazgos_, self.cob[0]), ('unknown', [], 'no'))
        self.assertTrue(texto)   # protection dice siempre por qué
        self.assertRegex(self.cob[1], r'\d tunnels? whose protection could not be determined: ')
        if porque is not None:
            self.assertEqual(texto, porque)


class TestProtegidoCisco(_Tuneles):

    def test_ios_y_iosxe(self):
        for version in ('15.7', '17.3'):
            with self.subTest(version=version):
                self.assertEqual(self.protegido(ios(*tunel(PROT), version=version)), ('yes', 'ipsec profile VPN-PROF'))
                self.assertEqual(self.cob, ('yes', 'evaluated'))
                self.assertEqual(self.protegido(ios(*tunel(), version=version)), ('no', ''))
                self.assertEqual(self.hallazgos_, [('Tunnel0', 'high')])
                self.assertEqual(self.cob, ('yes', 'evaluated'))

    def test_crypto_map(self):
        mapa = ['crypto map CMAP 10 ipsec-isakmp', ' set peer ' + DEST, ' match address 110', '!']
        self.no_se_sabe(ios(*mapa + tunel(), wan=[' crypto map CMAP']), 'crypto map applied on GigabitEthernet0/0')
        self.no_se_sabe(ios(*mapa + tunel(' crypto map CMAP')), 'crypto map applied on Tunnel0')
        self.assertEqual(self.protegido(ios(*mapa + tunel())), ('no', ''))   # definido y sin aplicar: no cifra nada
        self.assertEqual(self.protegido(ios(*mapa + tunel(PROT), wan=[' crypto map CMAP']))[0], 'yes')

    def test_nxos_no_tiene_cierre(self):
        cuerpo = [x.replace('GigabitEthernet0/0', 'ethernet 1/1') for x in tunel()]
        self.no_se_sabe(nxos(*cuerpo), T.SIN_CIERRE)
        self.assertEqual((self.dev.platform, self.filas['Tunnel0']['mode']), ('cisco_nxos', 'gre ip'))
        self.assertTrue(self.cob[1].startswith(T.SIN_CIERRE + '; '))
        self.assertEqual((self.filas['Tunnel0']['source'], self.filas['Tunnel0']['source_ip']), ('ethernet1/1', '203.0.113.2'))
        self.assertEqual(self.protegido(nxos(*cuerpo[:-1] + [PROT, '!'])), ('yes', 'ipsec profile VPN-PROF'))

    def test_nxos_igual_que_ios_si_se_viera_el_cierre(self):
        def cierre(dev):
            for cb in dev.config_blocks:
                cb['closed'] = True
        cuerpo = [x.replace('GigabitEthernet0/0', 'Ethernet1/1') for x in tunel()]
        self.assertEqual(self.protegido(nxos(*cuerpo), zonas=ZONAS + ('*,Ethernet1/1,EXTERNAL',), preparar=cierre), ('no', ''))

    def test_asa_nunca_se_afirma(self):
        self.assertEqual(self.protegido(asa(PROT)), ('yes', 'ipsec profile VPN-PROF'))
        f = self.filas['Tunnel0']
        self.assertEqual((f['mode'], f['source'], f['source_ip'], f['underlay_domains']),
                         ('ipsec ipv4', 'outside', '203.0.113.2', ['EXTERNAL']))
        self.no_se_sabe(asa(), T.SIN_LINEA)
        self.no_se_sabe([x.replace('ipsec ipv4', 'gre ip') for x in asa()])

    def test_modos(self):
        for modo in ('gre ip', 'gre multipoint', 'ipip', 'ipv6ip', 'mpls traffic-eng'):
            with self.subTest(modo=modo):
                self.assertEqual(self.protegido(ios(*tunel(' tunnel mode ' + modo)))[0], 'no')
                self.assertEqual(self.filas['Tunnel0']['mode'], modo)
        for modo in ('ipsec ipv4', 'sdwan', 'algo-nuevo'):
            with self.subTest(modo=modo):
                self.no_se_sabe(ios(*tunel(' tunnel mode ' + modo)))
        self.evaluar(ios(*tunel()))
        self.assertEqual(self.filas['Tunnel0']['mode'], 'gre ip')   # el modo por defecto no se escribe


VTI = tunel(PROT, n=1, destino='198.51.100.77')
FISICA = ('203.0.113.0/24', '', 'GigabitEthernet0/0')


class TestPorDondeSale(_Tuneles):
    """D92: si algo en el equipo cifra o podría cifrar, 'no' exige una salida conocida y en claro."""

    def test_sale_por_el_que_cifra(self):
        for rutas in ([(DEST + '/32', '', 'Tunnel1')], [(DEST + '/32', '10.99.1.2', 'Tunnel1')],
                      [(DEST + '/32', '10.200.0.1', ''), ('10.200.0.1/32', '', 'Tunnel1')],
                      [('0.0.0.0/0', '10.200.0.1', ''), ('10.200.0.0/16', '10.201.0.1', ''), ('10.201.0.0/16', '', 'Tunnel1')],
                      [(DEST + '/32', '203.0.113.1', 'GigabitEthernet0/0'), (DEST + '/32', '10.99.1.2', 'Tunnel1')]):
            with self.subTest(rutas=rutas):
                self.no_se_sabe(ios(*tunel() + VTI) + tabla(FISICA, *rutas), 'carried over Tunnel1', 'Tunnel0')
        for origen in ('Tunnel1', '10.99.1.1'):
            with self.subTest(origen=origen):
                self.no_se_sabe(ios(*tunel(origen=origen) + VTI) + tabla((DEST + '/32', '', 'GigabitEthernet0/0')),
                                'carried over Tunnel1', 'Tunnel0')

    def test_salida_conocida_y_en_claro(self):
        for rutas in ([(DEST + '/32', '203.0.113.1', 'GigabitEthernet0/0')], [('0.0.0.0/0', '203.0.113.1', ''), FISICA],
                      [('198.51.100.0/24', '', 'Tunnel1'), (DEST + '/32', '', 'GigabitEthernet0/0')]):   # gana la más específica
            with self.subTest(rutas=rutas):
                self.assertEqual(self.protegido(ios(*tunel() + VTI) + tabla(*rutas), 'Tunnel0'), ('no', ''))

    def test_salida_desconocida(self):
        """Sin la tabla en uso y entera no se sabe, aunque la configuración traiga una ruta."""
        por = T.SIN_RUTA % 'Tunnel1'
        ospf = ['router ospf 1', ' network 10.0.0.0 0.255.255.255 area 0', '!']
        fisica = 'ip route %s 255.255.255.255 GigabitEthernet0/0' % DEST
        entera = tabla(FISICA, ('0.0.0.0/0', '203.0.113.1', ''))
        casos = {
            'nada': [], 'ospf': ospf, 'ruta estática': [fisica], 'por defecto': ['ip route 0.0.0.0 0.0.0.0 203.0.113.1'],
            'recursiva': ['ip route %s 255.255.255.255 10.200.0.1' % DEST, 'ip route 10.200.0.1 255.255.255.255 Tunnel1']}
        for nombre, mas in casos.items():
            with self.subTest(caso=nombre):
                self.no_se_sabe(ios(*tunel() + VTI + mas), por, 'Tunnel0')
        for nombre, rutas in {
                'filtrada': tabla(FISICA, ('0.0.0.0/0', '203.0.113.1', ''), de=' | exclude O'),
                'solo unas': tabla(('0.0.0.0/0', '203.0.113.1', ''), FISICA, de=' static'),
                'de otra VRF': tabla(('0.0.0.0/0', '203.0.113.1', ''), FISICA, de=' vrf OTRA'), 'sin el destino': tabla(FISICA),
                'salto sin ruta': tabla((DEST + '/32', '10.200.0.1', '')), 'en círculo': tabla((DEST + '/32', DEST, '')),
                'una de dos sin ruta': tabla((DEST + '/32', '203.0.113.1', 'GigabitEthernet0/0'),
                                             (DEST + '/32', '10.200.0.1', ''))}.items():
            with self.subTest(tabla=nombre):
                self.no_se_sabe(ios(*tunel() + VTI) + rutas, por, 'Tunnel0')
        self.no_se_sabe(ios(*tunel() + VTI + [fisica]) + tabla(FISICA), por, 'Tunnel0')   # la estática no está en uso
        self.no_se_sabe(ios(*tunel(' tunnel vrf WAN') + VTI) + entera, por, 'Tunnel0')
        self.no_se_sabe(ios(*tunel(' tunnel mode gre ipv6', destino='2001:db8:1::9') + VTI) + entera, por, 'Tunnel0')
        self.no_se_sabe(ios(*tunel() + VTI + ['ip local policy route-map SALE']) + entera, por, 'Tunnel0')
        self.no_se_sabe(ios(*tunel(' tunnel route-via GigabitEthernet0/1 mandatory') + VTI) + entera, por, 'Tunnel0')
        self.assertEqual(self.protegido(ios(*tunel() + VTI) + entera, 'Tunnel0'), ('no', ''))

    def test_tabla_cortada(self):
        def sin_final(dev):
            cerrar(dev)
            for c in dev.commands:   # lo que marca COR-4 cuando el archivo termina sin prompt
                if c['parser'] == 'parse_cisco_routes' and c['status'] == 'parsed':
                    c['status'] = 'no_end'
        rutas = (FISICA, ('0.0.0.0/0', '203.0.113.1', ''))
        for fin in ((), (' --More-- ',)):
            with self.subTest(fin=fin):
                self.no_se_sabe(ios(*tunel() + VTI) + tabla(*rutas, fin=fin), T.SIN_RUTA % 'Tunnel1', 'Tunnel0', preparar=sin_final)

    def test_cada_vrf_con_su_tabla(self):
        wan = [HOST + '#show ip route vrf WAN', 'Routing Table: WAN', 'Codes: L - local, C - connected, S - static, O - OSPF', '',
               'Gateway of last resort is not set', '', 'S        %s/32 is directly connected, Tunnel1' % DEST, HOST + '#']
        entera = tabla((DEST + '/32', '', 'GigabitEthernet0/0'))
        self.no_se_sabe(ios(*tunel(' tunnel vrf WAN') + VTI) + entera + wan, 'carried over Tunnel1', 'Tunnel0')
        self.assertEqual(self.protegido(ios(*tunel() + VTI) + entera + wan, 'Tunnel0'), ('no', ''))

    def test_sesion_vpn_con_el_mismo_destino(self):
        def con_sesion(dev):
            cerrar(dev)
            dev.vpn.append({'peer': DEST, 'local_address': '203.0.113.2', 'kind': 'ipsec', 'state': 'UP', 'interface': '',
                            'remote_networks': '', 'uptime': '', 'ref': 'a.txt:1'})
        self.no_se_sabe(ios(*tunel()), 'VPN peer ' + DEST, preparar=con_sesion)

    def test_que_puede_cifrar(self):
        """Lo que cifra sin ser un túnel protegido de la tabla. Nada de esto trae por dónde sale Tunnel0."""
        casos = {
            'Virtual-Template1': ['interface Virtual-Template1 type tunnel', ' ip unnumbered GigabitEthernet0/0', PROT, '!'],
            'Virtual-Template2': ['interface Virtual-Template2', ' ppp encrypt mppe auto', '!'],
            'GigabitEthernet0/1': ['interface GigabitEthernet0/1', ' macsec', '!'],
            'Tunnel7': ['interface Tunnel7', ' tunnel source GigabitEthernet0/0', ' tunnel mode sdwan', '!']}
        for nombre, lineas in casos.items():
            with self.subTest(caso=nombre):
                self.no_se_sabe(ios(*tunel() + lineas), T.SIN_RUTA % nombre, 'Tunnel0')
        brief = [HOST + '#show ip interface brief', 'Interface                  IP-Address      OK? Method Status                Protocol',
                 '%-26s 10.97.0.1       YES unset  up                    up      ', HOST + '#']
        for nombre in ('Virtual-Access1', 'Tunnel9'):   # la configuración no lo trae
            with self.subTest(caso=nombre):
                self.no_se_sabe(ios(*tunel()) + [x % nombre if '%' in x else x for x in brief], T.SIN_RUTA % nombre, 'Tunnel0')
                rutas = tabla(FISICA, (DEST + '/32', '', nombre))
                self.no_se_sabe(ios(*tunel()) + rutas + [x % nombre if '%' in x else x for x in brief], None, 'Tunnel0')

    def test_en_cadena(self):
        cadena = tunel(n=2, origen='Tunnel1') + tunel(origen='Tunnel2') + VTI
        rutas = tabla((DEST + '/32', '', 'GigabitEthernet0/0'))
        self.evaluar(ios(*cadena) + rutas)
        self.assertEqual([f['protected'] for f in self.filas.values()], ['unknown', 'yes', 'unknown'])
        claros = tunel(n=2, origen='Tunnel0') + tunel()
        self.evaluar(ios(*claros))   # nada cifra: no hace falta saber por dónde salen
        self.assertEqual([f['protected'] for f in self.filas.values()], ['no', 'no'])

    def test_apagado_no_lleva_nada(self):
        self.assertEqual(self.protegido(ios(*tunel() + VTI[:-1] + [' shutdown', '!']), 'Tunnel0'), ('no', ''))

    def test_edgeos(self):
        ruta = ['protocols static route %s/32 next-hop 10.97.0.2' % DEST]
        for nombre, lineas in {
                'wg0': ['interfaces wireguard wg0 address 10.98.0.1/30', 'protocols ospf area 0 network 10.0.0.0/8'],
                'vtun0': ['interfaces openvpn vtun0 local-address 10.97.0.1', 'interfaces openvpn vtun0 remote-address 10.97.0.2'] + ruta,
                'vti0': ['interfaces vti vti0 address 10.96.0.1/30']}.items():
            with self.subTest(caso=nombre):
                self.no_se_sabe(edgeos(tun=EDGE_TUN + lineas), T.SIN_RUTA % nombre)
        self.no_se_sabe(edgeos('vpn l2tp remote-access mtu 1400'), T.SIN_RUTA % 'l2tp')


MENSAJES = ('*Nov 26 08:00:01.123: %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.1.1.5)',
            '%LINEPROTO-5-UPDOWN: Line protocol on Interface Tunnel0, changed state to up',
            'Nov 26 08:00:01: %BGP-5-ADJCHANGE: neighbor 10.99.0.2 Up', '*** Message from netadmin on vty0 ***', 'router ospf 1',
            'Building configuration...')


class TestInterrumpida(_Tuneles):
    """Un texto ajeno en medio de una interfaz: lo que falte detrás nunca se afirma. Un mensaje de consola no estorba: el
    programa lo quita antes (COR-3) y todo sale como si no estuviera."""

    def igual_que_sin_el(self, con, sin):
        vistos = []
        for lineas in (con, sin):
            filas = self.evaluar(lineas)
            vistos.append(([dict(f, source_ref='') for f in filas.values()], self.hallazgos_, self.cob))
        self.assertEqual(*vistos)

    def test_mensaje_de_consola(self):
        self.assertEqual([bool(N.SYSLOG_LINE_RE.match(m)) for m in MENSAJES], [True] * 3 + [False] * 3)
        for m in MENSAJES[:3]:
            for detras in (PROT, ' shutdown', ' tunnel key 7'):
                with self.subTest(mensaje=m, detras=detras):
                    self.igual_que_sin_el(ios(*tunel(m, detras)), ios(*tunel(detras)))
            for detras in ([], [' crypto map CMAP']):
                with self.subTest(mensaje=m, wan=detras):
                    self.igual_que_sin_el(ios(*tunel(), wan=[m] + detras), ios(*tunel(), wan=detras))

    def test_en_el_tunel(self):
        for m in MENSAJES[3:]:
            for detras, espera in ((PROT, ('yes', 'unknown')), (' shutdown', ('unknown',)), (' tunnel key 7', ('unknown',))):
                with self.subTest(mensaje=m, detras=detras):
                    self.assertIn(self.protegido(ios(*tunel(m, detras)))[0], espera)
                    if detras != PROT:   # no se sabe si el shutdown es suyo: sigue contando
                        self.assertEqual(self.cob[0], 'no')
        for i in range(1, 5):   # en cualquier renglón del túnel
            lineas = tunel()
            with self.subTest(renglon=i):
                self.no_se_sabe(ios(*lineas[:i] + [MENSAJES[3]] + lineas[i:]), T.AJENA % 'Tunnel0')

    def test_en_la_fisica(self):
        for m in MENSAJES[3:]:
            for detras in ([], [' crypto map CMAP']):
                with self.subTest(mensaje=m, detras=detras):
                    self.no_se_sabe(ios(*tunel(), wan=[m] + detras))

    def test_linea_partida(self):
        """El mensaje parte la línea en dos, y puede que otro lo haya quitado ya."""
        for orden in (PROT, ' crypto map CMAP'):
            for corte in range(2, len(orden) - 1):
                a, b = orden[:corte], orden[corte:]
                for medio in ([a + MENSAJES[0], b], [a, MENSAJES[0], b], [a, b]):
                    if medio == [a, b] and a.startswith(PROT[:len(' tunnel protection ipsec')]):
                        continue   # la protección ya se lee en el primer trozo
                    self.evaluar_partida(orden, medio)

    def evaluar_partida(self, orden, medio):
        for kw in ({'wan': medio}, {}) if 'crypto' in orden else ({},):
            leido = [T._leer_cisco({'file': 'a.txt', 'cmd': 'show running-config', 'family': 'cisco', 'complete': True, 'closed': True,
                                    'lines': list(enumerate(ios(*(tunel() if kw else tunel(*medio)), **kw)[1:-1], 2))}, 'cisco_ios')]
            t = leido[0]['tuneles']['tunnel0']
            with self.subTest(medio=medio, wan=bool(kw)):
                self.assertTrue(t['duda'] or t['proteccion'] or leido[0]['cifra'])

    def test_encabezado_partido(self):
        """Las líneas se quedan sin su interfaz."""
        for lineas in (['interf', MENSAJES[0], 'ace GigabitEthernet0/1', ' crypto map CMAP', '!'], [MENSAJES[0], ' crypto map CMAP', '!'],
                       ['interface Gig' + MENSAJES[0], 'abitEthernet0/1', ' ip address 10.1.1.1 255.255.255.0', '!'],
                       ['ace Tunnel8', PROT, '!'], ['!', ' shutdown', '!']):
            with self.subTest(lineas=lineas):
                self.no_se_sabe(ios(*tunel() + lineas))
        for primera in (['interface Tunnel0' + MENSAJES[0]], ['interface Tun' + MENSAJES[0], 'nel0'], ['interface Tun', 'nel0'],
                        ['interf', 'ace Tunnel0']):   # el túnel no llega a la tabla, y se dice
            with self.subTest(primera=primera):
                self.assertEqual(self.evaluar(ios(*primera + tunel()[1:])), {})
                self.assertEqual((self.hallazgos_, self.cob[0]), ([], 'no'))
                self.assertTrue(self.cob[1].startswith(T.PARTE))

    def test_sin_sangria(self):
        for mas in ((), (PROT,), (' shutdown',)):
            for quita in ((), ('!',)):
                with self.subTest(mas=mas, quita=quita):
                    self.no_se_sabe([x.strip() for x in ios(*tunel(*mas)) if x not in quita])
                    self.assertEqual(self.filas['Tunnel0']['mode'], 'unknown')

    def test_fuera_de_las_interfaces_no_estorba(self):
        self.assertEqual(self.protegido(ios(MENSAJES[0], '!', *tunel() + [MENSAJES[1], '!'])), ('no', ''))

    def test_edgeos(self):
        ajena = 'Broadcast message from root@lab (pts/0):'
        for llaves in (False, True):
            lineas = edgeos(llaves=llaves)
            for i in (2, len(lineas) // 2, len(lineas) - 1):
                with self.subTest(llaves=llaves, i=i):
                    self.no_se_sabe(lineas[:i] + [ajena] + lineas[i:], T.AJENA % 'the configuration')
        partida = edgeos(PAR % DEST + 'tunnel 1 esp-group E')
        i = next(k for k, x in enumerate(partida) if 'peer' in x)
        self.no_se_sabe(partida[:i] + ['set vpn ipsec site-to-site peer %s dis' % DEST, ajena, 'able'] + partida[i:])


class TestSinPrueba(_Tuneles):
    """Una configuración que no se vio entera nunca dice 'no'."""

    def test_filtro_de_la_captura(self):
        for filtro in ('exclude password|secret|key', 'exclude protection', 'section interface', 'include unnel'):
            with self.subTest(filtro=filtro):
                self.no_se_sabe(ios(*tunel(), cmd='show running-config | ' + filtro))
                self.assertFalse(self.cob[1].startswith(T.PARTE))
        self.assertEqual(self.protegido(ios(*tunel(PROT), cmd='show running-config | exclude password'))[0], 'yes')
        self.evaluar(ios(*tunel(), cmd='show running-config | exclude tunnel'))
        self.assertTrue(self.cob[1].startswith('line excluded by the capture filter'))

    def test_cortada_en_cada_linea(self):
        """Un corte en cualquier línea, con el prompt detrás o sin él."""
        entera = ios(*tunel() + ['router ospf 1', '!'])
        fin = entera.index('end')
        for n in range(entera.index('interface Tunnel0') + 1, fin + 1):
            for cola in ([], [HOST + '#']):
                with self.subTest(n=n, cola=cola):
                    self.evaluar(entera[:n] + cola)
                    self.assertEqual([f['protected'] for f in self.filas.values()], ['unknown'])
                    self.assertEqual((self.hallazgos_, self.cob[0]), ([], 'no'))
                    self.assertTrue(self.cob[1].startswith(T.CONFIG_PARCIAL))
        self.assertEqual(self.protegido(entera)[0], 'no')

    def test_solo_una_interfaz_o_solo_la_de_arranque(self):
        self.no_se_sabe(ios(*tunel(), cmd='show running-config interface Tunnel0'))
        self.no_se_sabe(ios(*tunel(), cmd='show startup-config'), T.SOLO_ARRANQUE)

    def test_sin_closed_la_configuracion_esta_abierta(self):
        """Un bloque que no declara su cierre cuenta como abierto (M1)."""
        def abrir(dev):
            for cb in dev.config_blocks:
                cb.pop('closed', None)
        self.no_se_sabe(ios(*tunel()), preparar=abrir)

    def test_linea_retirada_por_un_filtro(self):
        for linea in (' <removed>', ' tunnel <removed>', ' tunnel protection <removed>', '! tunnel protection ipsec profile <removed>',
                      '! tunnel protection ipsec profile VPN-PROF', ' ! <removed>', ' ********', '! <removed>'):
            with self.subTest(linea=linea):
                self.no_se_sabe(ios(*tunel(linea)), T.RETIRADA)
        for linea in (' tunnel key <removed>', '! ip ospf message-digest-key 1 md5 <removed>', ' description *** PLANTA ***',
                      ' ip nhrp authentication <removed>'):
            with self.subTest(linea=linea):   # se sabe qué línea era
                self.assertEqual(self.protegido(ios(*tunel(linea)))[0], 'no')
        self.no_se_sabe(ios(*tunel(), wan=[' <removed>']), T.RETIRADA + ' on GigabitEthernet0/0')   # pudo ser un crypto map
        self.assertEqual(self.protegido(ios(*tunel(' tunnel protection ipsec profile <removed>')))[0], 'yes')


PAR = 'vpn ipsec site-to-site peer %s '


class TestProtegidoEdgeos(_Tuneles):

    def test_las_dos_formas(self):
        casos = (('misma IP', [PAR % DEST + 'tunnel 1 esp-group E'], ('yes', 'ipsec peer ' + DEST)),
                 ('protocolo gre', [PAR % DEST + 'tunnel 1 protocol gre'], ('yes', 'ipsec peer ' + DEST)),
                 ('una red la contiene', [PAR % '192.0.2.7' + 'tunnel 1 remote prefix 198.51.100.0/24'], ('yes', 'ipsec peer 192.0.2.7')),
                 ('sin ipsec', [], ('no', '')),
                 ('otro par', [PAR % '192.0.2.7' + 'tunnel 1 remote prefix 10.0.0.0/8'], ('no', '')))
        for nombre, lineas, espera in casos:
            for llaves in (False, True):
                with self.subTest(caso=nombre, llaves=llaves):
                    self.assertEqual(self.protegido(edgeos(*lineas, llaves=llaves)), espera)
                    f = self.filas['tun0']
                    self.assertEqual((f['mode'], f['source'], f['source_ip'], f['destination']),
                                     ('gre', '203.0.113.2', '203.0.113.2', DEST))
                    self.assertEqual(self.cob, ('yes', 'evaluated'))

    def test_vyos(self):
        tun = ['interfaces ethernet eth0 address 203.0.113.2/24', "interfaces tunnel tun0 address '10.99.0.1/30'",
               "interfaces tunnel tun0 encapsulation 'gre'", "interfaces tunnel tun0 remote '%s'" % DEST,
               "interfaces tunnel tun0 source-address '203.0.113.2'"]
        par = "vpn ipsec site-to-site peer PLANTA remote-address '%s'"
        sel = 'vpn ipsec site-to-site peer PLANTA tunnel 1 '
        self.assertEqual(self.protegido(edgeos(par % DEST, sel + "protocol 'gre'", tun=tun)), ('yes', 'ipsec peer PLANTA'))
        self.assertEqual(self.protegido(edgeos(par % '192.0.2.7', sel + 'esp-group E', tun=tun)), ('no', ''))
        for a, b in ((DEST, '192.0.2.7'), ('192.0.2.7', DEST)):   # cuentan todas las direcciones, en cualquier orden
            dos = [par % a, par % b]
            self.no_se_sabe(edgeos(*dos + [sel + 'esp-group E'], tun=tun))   # no se sabe con cuál está
            self.assertEqual(self.protegido(edgeos(*dos + [sel + 'remote prefix %s/32' % DEST], tun=tun))[0], 'yes')
        self.assertEqual(self.protegido(edgeos(par % '192.0.2.7', par % '192.0.2.8', sel + 'esp-group E', tun=tun)), ('no', ''))

    def test_no_se_sabe(self):
        casos = {
            'par apagado': [PAR % DEST + 'disable', PAR % DEST + 'tunnel 1 esp-group E'],
            'túnel del par apagado': [PAR % DEST + 'tunnel 1 disable', PAR % DEST + 'tunnel 1 esp-group E'],
            'otro par hacia su red': [PAR % '192.0.2.7' + 'tunnel 1 protocol tcp',
                                      PAR % '192.0.2.7' + 'tunnel 1 remote prefix 198.51.100.0/24'],
            'par de una vti': [PAR % DEST + 'vti bind vti0'],
            'par dinámico': [PAR % '0.0.0.0' + 'tunnel 1 remote prefix 10.0.0.0/8'],
            'par por nombre': [PAR % 'vpn.example.net' + 'tunnel 1 remote prefix 10.0.0.0/8'],
            'selectores que no lo cubren': [PAR % DEST + 'tunnel 1 local prefix 10.1.0.0/24',
                                            PAR % DEST + 'tunnel 1 remote prefix 10.2.0.0/24'],
            'otro protocolo': [PAR % DEST + 'tunnel 1 protocol tcp'],
            'otro origen': [PAR % DEST + 'tunnel 1 local prefix 10.1.0.0/24', PAR % DEST + 'tunnel 1 remote prefix 198.51.100.0/24'],
            'un puerto': [PAR % DEST + 'tunnel 1 remote port 443'],
            'otra dirección local': [PAR % DEST + 'local-address 203.0.113.77', PAR % DEST + 'tunnel 1 esp-group E'],
            'sin selectores': [PAR % DEST + 'authentication mode pre-shared-secret'],
            'perfil (DMVPN)': ['vpn ipsec profile NHRP bind tunnel tun0']}
        for nombre, lineas in casos.items():
            with self.subTest(caso=nombre):
                self.no_se_sabe(edgeos(*lineas))
                self.assertTrue(self.filas['tun0']['protection'].startswith('ipsec p'))

    def test_vpn_va_despues_de_lo_que_cierra(self):
        """closed solo prueba hasta 'system syslog': sin ver nada después de 'vpn ipsec', el par pudo quedar fuera."""
        self.no_se_sabe(edgeos(cierre=()), T.SIN_FINAL)
        self.assertTrue(self.cob[1].startswith(T.SIN_FINAL + '; 1 tunnel'))
        self.evaluar(edgeos(tun=EDGE_TUN[:1], cierre=['system time-zone UTC']))   # sin túneles no hace falta ver vpn
        self.assertEqual(self.cob, ('yes', 'evaluated'))
        self.no_se_sabe(edgeos(PAR % '192.0.2.7' + 'tunnel 1 remote prefix 10.0.0.0/8', cierre=()))
        self.assertEqual(self.protegido(edgeos(cierre=['webproxy cache-size 0']))[0], 'no')

    def test_par_cortado(self):
        """Un par solo prueba algo si se ve entero: detrás hay otro nodo, o se ve dónde cierran sus llaves."""
        par = [PAR % DEST + x for x in ('authentication mode pre-shared-secret', 'local-address 203.0.113.2', 'tunnel 1 esp-group E')]
        for n in range(1, 4):
            with self.subTest(n=n):
                self.no_se_sabe(edgeos(*par[:n], cierre=()), 'ipsec peer %s: not whole in the capture' % DEST)
        self.assertEqual(self.protegido(edgeos(*par, cierre=(), llaves=True))[0], 'yes')
        llaves = edgeos(*par, cierre=(), llaves=True)
        for n in range(2, 7):
            with self.subTest(sin_llaves=n):
                self.no_se_sabe(llaves[:-n] + llaves[-1:])
        otro = PAR % '192.0.2.7' + 'tunnel 1 esp-group E'
        self.assertEqual(self.protegido(edgeos(*par + [otro], cierre=()))[0], 'yes')   # el cortado es el otro
        for filtro, espera in ((' | grep -v secret', 'yes'), (' | grep -v disable', 'unknown'), (' | grep -v vti', 'unknown'),
                               (' | match peer', 'unknown')):
            with self.subTest(filtro=filtro):
                self.assertEqual(self.protegido(edgeos(*par, filtro=filtro))[0], espera)

    def test_filtro_y_corte(self):
        self.no_se_sabe(edgeos(filtro=' | grep -v secret'))
        self.no_se_sabe(edgeos('vpn ipsec <removed>')[:-2] + ['set <removed>'] + edgeos()[-2:], T.RETIRADA)


class TestProtegidoRouteros(_Tuneles):

    LINEA = 'add %slocal-address=203.0.113.2 name=gre-ot remote-address=' + DEST

    def test_cada_clase(self):
        for clase in ('gre', 'eoip', 'ipip'):
            with self.subTest(clase=clase):
                con = routeros('/interface ' + clase, self.LINEA % 'ipsec-secret=Clave.Prueba-91 ')
                self.assertEqual(self.protegido(con), ('yes', 'ipsec-secret'))
                f = self.filas['gre-ot']
                self.assertEqual((f['mode'], f['source_ip'], f['destination']), (clase, '203.0.113.2', DEST))
                self.assertEqual(self.cob, ('no', T.SIN_CIERRE))
                self.no_se_sabe(routeros('/interface ' + clase, self.LINEA % ''), T.ROS_NO_DICE)
                self.assertTrue(self.cob[1].startswith(T.ROS_NO_DICE))

    def test_formas_del_export(self):
        partida = ['/interface gre', 'add ipsec-secret=Clave.Prueba-91 local-address=203.0.113.2 \\',
                   '    name=gre-ot remote-address=' + DEST]
        terse = ['/interface gre ' + self.LINEA % 'comment="enlace name=falso" ']
        vacia = ['/interface gre', self.LINEA % 'ipsec-secret="" ']
        for nombre, lineas, espera in (('partida', partida, 'yes'), ('en una línea', terse, 'unknown'), ('vacía', vacia, 'unknown')):
            with self.subTest(forma=nombre):
                self.assertEqual(self.protegido(routeros(*lineas))[0], espera)
                self.assertEqual([(f['interface'], f['destination']) for f in self.filas.values()], [('gre-ot', DEST)])

    def test_apagado(self):
        self.evaluar(routeros('/interface gre', self.LINEA % 'disabled=yes '))
        self.assertEqual((self.filas['gre-ot']['protected'], self.cob), ('unknown', ('no', T.SIN_CIERRE)))
        self.evaluar(routeros())
        self.assertEqual((self.filas, self.cob), ({}, ('no', T.SIN_CIERRE)))


class TestRT04(_Tuneles):

    def test_cada_pareja_de_dominios(self):
        """Todas las parejas: dentro, el dominio de Tunnel<n>; por fuera, el de su Loopback<n>."""
        doms = tuple(N.DOMAINS) + (UNK,)
        cuerpo, zonas, espera = [], [], {}
        for n, (dentro, por) in enumerate((a, b) for a in doms for b in doms):
            cuerpo += ['interface Loopback%d' % n, ' ip address 10.98.%d.1 255.255.255.255' % n, '!']
            cuerpo += tunel(n=n, origen='Loopback%d' % n)
            zonas += ['*,Tunnel%d,%s' % (n, dentro)] * (dentro != UNK) + ['*,Loopback%d,%s' % (n, por)] * (por != UNK)
            if 'OT' in (dentro, por) and dentro != por:
                espera['Tunnel%d' % n] = 'medium' if UNK in (dentro, por) else 'high'
        self.evaluar(ios(*cuerpo), zonas=zonas)
        self.assertEqual(dict(self.hallazgos_), espera)
        self.assertEqual((len(self.filas), len(espera)), (len(doms) ** 2, 2 * (len(doms) - 1)))
        # Sin dominio en un lado y sin OT en el otro no hay hallazgo, pero se cuenta y se nombra
        self.assertEqual(self.cob[0], 'no')
        self.assertRegex(self.cob[1], r'^partly evaluated: 11 tunnels without a domain: (Tunnel\d+, ){7}Tunnel\d+ and 3 more$')
        for f in self.detalle:
            medio = f['severity'] == 'medium'
            self.assertEqual(f['domain_note'], 'UNKNOWN domain: the lower severity was applied' if medio else '')
            self.assertEqual(f['confidence'], 'inferred' if medio else 'confirmed by config')

    def test_texto(self):
        self.evaluar(ios(*tunel()))
        f = self.detalle[0]
        self.assertEqual(f['description'], 'Tunnel Tunnel0 (gre ip) to 198.51.100.9 is not protected on this device: OT traffic '
                         'over EXTERNAL.')
        self.assertEqual((f['check'], f['confidence'], f['evidence_ref']), ('RT-04', 'confirmed by config', 'a.txt:%d' % (
            ios(*tunel()).index('interface Tunnel0') + 1)))

    def test_dominio_inferido_del_nombre(self):
        cuerpo = ['interface Loopback7', ' vrf forwarding SCADA', '!'] + tunel(' vrf forwarding SCADA')
        self.evaluar(ios(*cuerpo), zonas=['*,GigabitEthernet0/0,EXTERNAL'])
        self.assertEqual(self.hallazgos_, [('Tunnel0', 'high')])
        self.assertEqual((self.detalle[0]['domain_note'], self.detalle[0]['confidence']),
                         ('domain INFERRED from the name', 'inferred'))

    def test_apagado(self):
        self.evaluar(ios(*tunel(' shutdown')))
        self.assertEqual((self.filas['Tunnel0']['protected'], self.hallazgos_, self.cob), ('no', [], ('yes', 'evaluated')))
        self.evaluar(edgeos(tun=EDGE_TUN + ['interfaces tunnel tun0 disable']))
        self.assertEqual((self.filas['tun0']['protected'], self.hallazgos_, self.cob), ('no', [], ('yes', 'evaluated')))

    def test_multipunto_y_sin_destino(self):
        self.evaluar(ios(*tunel(' tunnel mode gre multipoint', destino='')))
        self.assertEqual((self.hallazgos_, self.filas['Tunnel0']['underlay_domains']), ([('Tunnel0', 'high')], ['EXTERNAL']))
        self.assertIn(' to multiple destinations is not protected', self.detalle[0]['description'])
        self.evaluar(ios(*tunel(destino='')))
        self.assertEqual((self.hallazgos_, self.cob), ([], ('no', 'partly evaluated: 1 tunnel without a destination: Tunnel0')))

    def test_sin_mapa_de_zonas(self):
        for redes in (None, ['198.51.100.0/24,EXTERNAL']):
            self.evaluar(ios(*tunel()), zonas=None, redes=redes)
            self.assertEqual((len(self.filas), self.hallazgos_), (1, []))
            self.assertEqual(self.cob, ('no', 'requires config/zones_map.csv (defined domains)'))
        self.assertEqual(self.cob[1], dict((c['check'], c['reason']) for c in self.run_.tables['checks_coverage'])['RT-03'])

    def test_sin_tuneles_sin_configuracion_y_sin_lector(self):
        self.evaluar(ios())
        self.assertEqual((self.filas, self.cob), ({}, ('yes', 'evaluated')))
        self.evaluar([HOST + '#show clock', '08:00:00.000 UTC Thu Nov 26 2026', HOST + '#show version',
                      'Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M5, RELEASE SOFTWARE (fc1)', HOST + '#'])
        self.assertEqual((self.filas, self.cob), ({}, ('no', T.SIN_CONFIG)))
        with mock.patch.object(self.dev, 'platform', 'pfsense'):
            m = Motor(self.run_)
            m.rt04([self.dev])
        self.assertEqual(m.coverage[0]['reason'], T.SIN_LECTOR)


class TestDominios(_Tuneles):
    REDES = ['10.20.0.0/16,OT', '10.30.0.0/16,IT', '198.51.100.0/24,EXTERNAL']

    def test_rutas_por_el_tunel(self):
        """Interfaz de salida, siguiente salto y red que abarca varias del mapa; nunca la ruta por defecto."""
        casos = (('ip route 10.20.0.0 255.255.0.0 Tunnel0', ['OT']), ('ip route 10.30.4.0 255.255.255.0 10.99.0.2', ['IT']),
                 ('ip route 10.0.0.0 255.0.0.0 Tunnel0', ['IT', 'OT']), ('ip route 0.0.0.0 0.0.0.0 Tunnel0', [UNK]),
                 ('ip route 10.20.0.0 255.255.0.0 GigabitEthernet0/0', [UNK]), ('ip route 10.77.0.0 255.255.0.0 Tunnel0', [UNK]),
                 ('ip route vrf OTRA 10.20.0.0 255.255.0.0 10.99.0.2', [UNK]))
        for linea, espera in casos:
            with self.subTest(ruta=linea):
                f = self.evaluar(ios(*tunel() + [linea]), zonas=['*,x,IT'], redes=self.REDES)['Tunnel0']
                self.assertEqual((f['overlay_domains'], f['underlay_domains']), (espera, ['EXTERNAL']))

    def test_rutas_de_la_tabla_en_uso(self):
        tabla = [HOST + '#show ip route', 'Codes: L - local, C - connected, S - static, O - OSPF', '',
                 'Gateway of last resort is not set', '', '      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks',
                 'O        10.20.0.0/16 [110/1001] via 10.99.0.2, 1d02h, Tunnel0', 'C        10.99.0.0/30 is directly connected, Tunnel0',
                 HOST + '#']
        f = self.evaluar(ios(*tunel()) + tabla, zonas=['*,x,IT'], redes=self.REDES)['Tunnel0']
        self.assertEqual(f['overlay_domains'], ['OT'])

    def test_vrf(self):
        cuerpo = tunel(' vrf forwarding PLANTA', ' tunnel vrf TRANSPORTE') + ['ip route vrf PLANTA 10.30.0.0 255.255.0.0 10.99.0.2']
        f = self.evaluar(ios(*cuerpo), zonas=['*,vrf:PLANTA,OT'], redes=self.REDES)['Tunnel0']
        self.assertEqual((f['tunnel_vrf'], f['overlay_vrf'], f['overlay_domains']), ('TRANSPORTE', 'PLANTA', ['IT', 'OT']))

    def test_origen(self):
        """La interfaz, su IP o una IP que solo está en el mapa."""
        zonas = ['*,GigabitEthernet0/0,THIRD-PARTY', '*,Tunnel0,OT']
        for origen, ip, espera in (('GigabitEthernet0/0', '203.0.113.2', ['THIRD-PARTY']), ('203.0.113.2', '203.0.113.2', ['THIRD-PARTY']),
                                   ('198.51.100.200', '198.51.100.200', ['EXTERNAL']), ('192.0.2.200', '192.0.2.200', [UNK])):
            with self.subTest(origen=origen):
                f = self.evaluar(ios(*tunel(origen=origen, destino='192.0.2.9')), zonas=zonas, redes=self.REDES)['Tunnel0']
                self.assertEqual((f['source'], f['source_ip'], f['underlay_domains']), (origen, ip, espera))


class TestVariasCapturas(_Tuneles):

    def en_los_dos_ordenes(self, uno, otro):
        """La fila y la cobertura no dependen del orden de los archivos. Las devuelve."""
        out = []
        for a, b in ((uno, otro), (otro, uno)):
            f = dict(self.evaluar({'a.txt': a, 'b.txt': b})['Tunnel0'])
            f.pop('source_ref')
            out.append((f, self.hallazgos_, self.cob))
        self.assertEqual(out[0], out[1])
        return out[0][0], out[0][1]

    def test_repetida(self):
        for lineas, espera in ((tunel(), 'no'), (tunel(PROT), 'yes')):
            f, hallazgos = self.en_los_dos_ordenes(ios(*lineas), ios(*lineas))
            self.assertEqual((f['protected'], hallazgos), (espera, [('Tunnel0', 'high')] if espera == 'no' else []))
        self.evaluar(ios(*tunel()) + ios(*tunel()))   # dos veces en el mismo archivo
        self.assertEqual((len(self.filas), self.hallazgos_), (1, [('Tunnel0', 'high')]))

    def test_entera_y_cortada(self):
        entera = ios(*tunel())
        f, hallazgos = self.en_los_dos_ordenes(entera, entera[:entera.index('interface Tunnel0') + 2])
        self.assertEqual((f['protected'], f['destination'], hallazgos), ('no', DEST, [('Tunnel0', 'high')]))

    def test_se_contradicen(self):
        f, hallazgos = self.en_los_dos_ordenes(ios(*tunel()), ios(*tunel(PROT)))
        self.assertEqual((f['protected'], f['protection'], hallazgos),
                         ('unknown', 'the captures disagree: ipsec profile VPN-PROF', []))
        f, hallazgos = self.en_los_dos_ordenes(ios(*tunel()), ios(*tunel(destino='192.0.2.9')))
        self.assertEqual((f['protected'], f['destination'], hallazgos), ('no', 'unknown', []))
        self.assertEqual(self.cob, ('no', 'partly evaluated: 1 tunnel without a destination: Tunnel0'))

    def test_una_filtrada_no_contradice(self):
        for otra in (ios(*tunel(' <removed>')), ios(*tunel(), cmd='show running-config | exclude protection')):
            f, _ = self.en_los_dos_ordenes(ios(*tunel(PROT)), otra)
            self.assertEqual((f['protected'], f['protection']), ('yes', 'ipsec profile VPN-PROF'))

    def test_solo_lo_trae_una(self):
        f, hallazgos = self.en_los_dos_ordenes(ios(*tunel()), ios('ntp server 192.0.2.1'))
        self.assertEqual((f['protected'], hallazgos), ('no', [('Tunnel0', 'high')]))

    def test_con_hora_vale_la_mas_reciente(self):
        f, hallazgos = self.en_los_dos_ordenes(ios(*tunel(), cambio=MIE), ios(*tunel(PROT), cambio=JUE))
        self.assertEqual((f['protected'], hallazgos), ('yes', []))
        f, hallazgos = self.en_los_dos_ordenes(ios(*tunel(), cambio=JUE), ios(*tunel(PROT), cambio=MIE))
        self.assertEqual((f['protected'], hallazgos), ('no', [('Tunnel0', 'high')]))

    def test_seccion_suelta(self):
        """show running-config interface con la protección que la entera no trae: se contradicen."""
        suelta = ios(*tunel(PROT), cmd='show running-config interface Tunnel0')
        f, _ = self.en_los_dos_ordenes(ios(*tunel()), suelta)
        self.assertEqual(f['protected'], 'unknown')
        f, _ = self.en_los_dos_ordenes(ios(*tunel(PROT)), suelta)
        self.assertEqual(f['protected'], 'yes')

    def test_arranque_y_en_uso(self):
        for uso, arranque in ((JUE, MIE), (None, None)):
            f, hallazgos = self.en_los_dos_ordenes(ios(*tunel(), cambio=uso),
                                                   ios(*tunel(PROT), cmd='show startup-config', cambio=arranque))
            self.assertEqual((f['protected'], hallazgos), ('no', [('Tunnel0', 'high')]))


class TestLlaves(_Tuneles):
    """Ninguna llave llega a la tabla, al hallazgo ni a la cobertura, aunque la redacción fallara."""
    CLAVE = 'Zx7.Prueba-Kq42'

    def casos(self):
        k = self.CLAVE
        yield ios(*['crypto isakmp key %s address %s' % (k, DEST)] + tunel(' tunnel key ' + k, ' ip nhrp authentication ' + k))
        yield asa(PROT, ' tunnel key ' + k)
        for llaves in (False, True):
            yield edgeos(PAR % DEST + 'authentication pre-shared-secret ' + k, PAR % DEST + 'tunnel 1 esp-group E', llaves=llaves,
                         tun=EDGE_TUN + ['interfaces tunnel tun0 parameters ip key ' + k])
        yield routeros('/interface gre', 'add ipsec-secret=%s local-address=203.0.113.2 name=gre-ot remote-address=%s' % (k, DEST))
        yield routeros('/interface gre', 'add comment="ipsec-secret=%s" ipsec-secret="%s x" name=gre-ot remote-address=%s' % (k, k, DEST))

    def test_sin_redactar(self):
        for i, lineas in enumerate(self.casos()):
            with self.subTest(caso=i):
                def crudo(dev, lineas=lineas):
                    cerrar(dev)
                    for cb in dev.config_blocks + dev.export_config_blocks:
                        cb['lines'] = [(n, t) for n, t in enumerate(lineas, 1) if cb['start'] < n <= cb['end']]
                self.evaluar(lineas, preparar=crudo)
                self.assertTrue(any(self.CLAVE in t for cb in self.dev.config_blocks + self.dev.export_config_blocks
                                    for _, t in cb['lines']))
                self.assertEqual(len(self.filas), 1)
                self.assertNotIn('Zx7', repr((self.filas, self.detalle, self.cob)))

    def test_redactado(self):
        """Un secreto tapado sigue contando como protección."""
        espera = ['no', 'yes', 'yes', 'yes', 'yes', 'yes']
        for i, lineas in enumerate(self.casos()):
            with self.subTest(caso=i):
                self.evaluar(lineas)
                self.assertNotIn('Zx7', repr((self.filas, self.detalle, self.cob)))
                self.assertEqual(list(self.filas.values())[0]['protected'], espera[i])


class TestTabla(_Tuneles):

    def test_columnas_y_catalogo(self):
        self.assertEqual(T.COLUMNAS, ['device_id', 'interface', 'mode', 'source', 'source_ip', 'destination', 'tunnel_vrf',
                                      'overlay_vrf', 'protected', 'protection', 'overlay_domains', 'underlay_domains', 'source_ref'])
        self.assertEqual(list(T.CATALOGO), ['RT-04'])
        self.assertEqual(T.CATALOGO['RT-04'][0], 'Unencrypted tunnel carries OT traffic over another domain')
        self.assertIn(EN_CATALOGO, (None, T.CATALOGO['RT-04']))
        for donde, clave, valor in ((N.TABLE_COLUMNS, 'tunnels', T.COLUMNAS), (N.TABLE_DESCRIPTIONS, 'tunnels', T.DESCRIPCION)):
            self.assertEqual(donde.get(clave, valor), valor)   # cuando esté el enganche, dicen lo mismo
        faltan = set(T.COLUMNAS) - set(N.COLUMN_LABELS) - set(T.ETIQUETAS)
        self.assertEqual(faltan, set())

    def test_orden_y_sin_mapas(self):
        cuerpo = tunel(n=10) + tunel(n=2) + tunel(' shutdown', n=1)
        filas = self.evaluar(ios(*cuerpo), zonas=None)
        self.assertEqual(list(filas), ['Tunnel1', 'Tunnel2', 'Tunnel10'])
        for f in filas.values():
            self.assertEqual(list(f), T.COLUMNAS)
            self.assertEqual((f['overlay_domains'], f['underlay_domains']), ([UNK], [UNK]))


@unittest.skipUnless(EN_CATALOGO, 'RT-04 y la tabla tunnels se registran al integrar')
class TestEnganchado(_Tuneles):
    """La corrida completa: la tabla, el hallazgo y la cobertura salen del programa, no solo del módulo."""

    def test_corrida(self):
        for lineas in (ios(*tunel()), ios(*tunel(PROT)), edgeos(), routeros('/interface gre', TestProtegidoRouteros.LINEA % '')):
            filas = self.evaluar(lineas)
            t = self.run_.tables
            self.assertEqual([dict(f) for f in t['tunnels']], list(filas.values()))
            self.assertEqual([(f['object'], f['severity']) for f in t['finding_items'] if f['check'] == 'RT-04'], self.hallazgos_)
            self.assertEqual([(c['evaluated'], c['reason']) for c in t['checks_coverage'] if c['check'] == 'RT-04'], [self.cob])


if __name__ == '__main__':
    unittest.main()
