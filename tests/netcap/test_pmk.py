# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-MK): MikroTik RouterOS. Nombres con espacios, lo apagado, SNMP apagado, rutas de RouterOS 7, VLAN en
dos puertos y /export (D-77, D-80, D-90 y D-104). Solo muestras sintéticas; las de /snmp print y las de detail y terse siguen
el formato que documenta el fabricante."""

import itertools
import unittest
from unittest import mock

from tests.netcap.test_v150 import N, _Corrida
from netcap import pipeline
from netcap.modelo import Block, DeviceData
from netcap.parsers import routeros as R
from netcap.parsers.registro import find_parser

DID = 'lab-mt-90'
SEPARADORES = {'espacio': ' ', 'guion': '-', 'punto': '.'}
SIN_CONFIRMAR = '; capture /snmp print to confirm that SNMP is enabled'


class _Ctx(object):
    def __init__(self):
        self.hostname = ''

    def platform(self, _name):
        pass

    def set_hostname(self, name, _source):
        self.hostname = name


def lee(*comandos, dev=None):
    """(equipo, [registros que cuenta cada lector]) de [(comando, texto)] en un solo equipo."""
    dev, ns, line = dev or DeviceData(), [], 1
    for cmd, texto in comandos:
        b = Block('routeros', cmd, line, 'a.txt')
        b.buffer = True
        for t in texto.splitlines():
            line += 1
            b.add(line, t)
        b.line_end = line
        line += 1
        ns.append(find_parser('routeros', cmd)[0](b, dev, _Ctx()))
    return dev, ns


def tabla(cols, filas, banderas=6):
    """Una tabla de 'print': cols = [(NOMBRE, ancho)], filas = [(banderas, valor, ...)]."""
    out = [' #' + ' ' * banderas + ''.join(c.ljust(w) for c, w in cols).rstrip()]
    for i, f in enumerate(filas):
        out.append((' %d %s' % (i, f[0])).ljust(banderas + 2) + ''.join(v.ljust(w) for v, (_c, w) in zip(f[1:], cols)))
    return '\n'.join(out) + '\n'


def detalle(filas, terse=False):
    """Las mismas filas en clave=valor: con comillas y en dos líneas (detail), o en una y sin ellas (terse)."""
    out = []
    for i, (flags, pares) in enumerate(filas):
        kv = ['%s=%s' % (k, v if terse or k not in ('name', 'interface') else '"%s"' % v) for k, v in pares]
        cab = (' %d %s' % (i, flags)).ljust(8)
        out += [cab + ' '.join(kv)] if terse else [cab + ' '.join(kv[:2]), ' ' * 8 + ' '.join(kv[2:]), '']
    return '\n'.join(out) + '\n'


COLS_IF = [('NAME', 36), ('TYPE', 11), ('ACTUAL-MTU', 11), ('MAC-ADDRESS', 18)]
COLS_IP = [('ADDRESS', 19), ('NETWORK', 16), ('INTERFACE', 30)]
COLS_VLAN = [('NAME', 30), ('MTU', 6), ('ARP', 9), ('VLAN-ID', 9), ('INTERFACE', 20)]
COLS_RUTA = [('DST-ADDRESS', 19), ('PREF-SRC', 16), ('GATEWAY', 38), ('DISTANCE', 9)]


def interfaces(*filas):
    return tabla(COLS_IF, [(f, n, 'ether', '1500', '02:00:00:00:00:0%d' % i) for i, (f, n) in enumerate(filas)])


def direcciones(*filas):
    return tabla(COLS_IP, [(f, ip, ip.split('/')[0].rsplit('.', 1)[0] + '.0', i) for f, ip, i in filas])


def formas(cols, claves, filas):
    """{forma: texto} de las mismas filas en tabla, detail y terse."""
    kv = [(f[0], list(zip(claves, f[1:]))) for f in filas]
    return {'tabla': tabla(cols, filas), 'detail': detalle(kv), 'terse': detalle(kv, terse=True)}


def snmp(enabled):
    return '          enabled: %s\n          contact: \n   trap-community: <REDACTED>\n     trap-version: 1\n' % enabled


COMUNIDAD = (' #    NAME               ADDRESSES           SECURITY   READ-ACCESS WRITE-ACCESS\n'
             ' 0  * <REDACTED>         0.0.0.0/0           none       yes         no\n')


class TestNombres(unittest.TestCase):
    """D-77: el nombre es toda la columna o todo el valor."""

    def test_los_lectores_nuevos_ganan(self):
        for cmd in ('/interface print', '/interface vlan print', '/snmp print'):
            self.assertEqual(find_parser('routeros', cmd)[0].__module__, R.__name__, cmd)

    def test_cada_nombre_en_cada_lector_y_forma(self):
        for clase, sep in SEPARADORES.items():
            a, b = 'ENLACE%sNORTE' % sep, 'ENLACE%sSUR' % sep
            casos = {
                '/interface print': formas(COLS_IF, ('name', 'type', 'actual-mtu', 'mac-address'), [
                    ('', a, 'ether', '1500', '02:00:00:00:00:01'), ('R', b, 'ether', '1500', '02:00:00:00:00:02')]),
                '/ip address print': formas(COLS_IP, ('address', 'network', 'interface'), [
                    ('', '192.0.2.1/30', '192.0.2.0', a), ('', '192.0.2.5/30', '192.0.2.4', b)]),
                '/interface vlan print': formas(COLS_VLAN, ('name', 'mtu', 'arp', 'vlan-id', 'interface'), [
                    ('R', a, '1500', 'enabled', '10', b), ('R', b, '1500', 'enabled', '20', a)]),
            }
            for cmd, textos in casos.items():
                for forma, texto in textos.items():
                    with self.subTest(nombre=clase, comando=cmd, forma=forma):
                        dev, ns = lee((cmd + ('' if forma == 'tabla' else ' ' + forma), texto))
                        self.assertEqual((ns, sorted(x['interface'] for x in dev.ifaces.values())), ([2], [a, b]))
                        if 'vlan' in cmd:
                            self.assertEqual([(v['name'], v['ports']) for v in dev.vlans], [(a, [b]), (b, [a])])
                        elif 'address' in cmd:
                            self.assertEqual([dev.iface(x)['ipv4'] for x in (a, b)], ['192.0.2.1', '192.0.2.5'])
                        else:
                            self.assertEqual([dev.iface(x)['oper'] for x in (a, b)], ['down', 'up'])

    def test_gateway_con_nombre(self):
        for gw, espera in (('ENLACE NORTE', [('', 'ENLACE NORTE')]), ('192.0.2.9%ENLACE NORTE', [('192.0.2.9', 'ENLACE NORTE')]),
                           ('192.0.2.9 192.0.2.10', [('192.0.2.9', ''), ('192.0.2.10', '')]),
                           ('192.0.2.9%ether1 192.0.2.10%ether2', [('192.0.2.9', 'ether1'), ('192.0.2.10', 'ether2')])):
            dev, _ = lee(('/ip route print', tabla(COLS_RUTA, [('A S', '198.51.100.0/24', '', gw, '1')])))
            self.assertEqual([(r['next_hop'], r['interface']) for r in dev.routes], espera, gw)

    def test_gateway_seguido_de_texto_conserva_la_ip(self):
        dev, _ = lee(('/ip route print detail', ' 0 A S  dst-address=198.51.100.0/24 gateway=192.0.2.9 reachable via  ether2 '
                                                'distance=1\n'))
        self.assertEqual([(r['next_hop'], r['ad']) for r in dev.routes], [('192.0.2.9', '1')])

    def test_filas_arp(self):
        """Una entrada con X se cuenta y no sale: con ella, a la ruta le falta su ARP."""
        filas = [('DC', '192.0.2.9', '02:00:00:00:00:09', 'ENLACE NORTE'), ('X', '192.0.2.7', '02:00:00:00:00:0B', 'vlan40'),
                 ('DC', '192.0.2.5', '02:00:00:00:00:0A', 'vlan40')]
        cols = [('ADDRESS', 16), ('MAC-ADDRESS', 18), ('INTERFACE', 20)]
        for forma, texto in formas(cols, ('address', 'mac-address', 'interface'), filas).items():
            b = Block('routeros', '/ip arp print', 1, 'a.txt')
            b.buffer = True
            for i, t in enumerate(texto.splitlines()):
                b.add(i + 2, t)
            rows, n = R.filas_arp(b)
            self.assertEqual([x[1:] for x in rows], [(f[1], f[2].lower(), f[3]) for f in filas if f[0] != 'X'], forma)
            self.assertEqual(n, 3, forma)


def derecha(cols, filas, sep='  '):
    """Una tabla como las de contadores: la primera columna a la izquierda y las cifras a la derecha, bajo el fin de su
    título. cols = [NOMBRE], filas = [(banderas, nombre, cifra, ...)]; el ancho sale del contenido, como en RouterOS 7."""
    anchos = [max(len(x) for x in [c] + [f[i + 1] for f in filas]) for i, c in enumerate(cols)]
    out = ['#     ' + sep.join([cols[0].ljust(anchos[0])] + [c.rjust(w) for c, w in zip(cols[1:], anchos[1:])])]
    for i, f in enumerate(filas):
        out.append(('%d %s' % (i, f[0])).ljust(6) +
                   sep.join([f[1].ljust(anchos[0])] + [v.rjust(w) for v, w in zip(f[2:], anchos[1:])]))
    return '\n'.join(out) + '\n'


class TestColumnas(unittest.TestCase):
    """De qué columna es un valor lo dice el encabezado, no su forma: ninguna cifra, por ancha que sea, es un nombre."""

    TITULOS = ('RX-BYTE', 'TX-BYTE', 'RX-PACKET', 'TX-PACKET', 'FP-RX-BYTE', 'TX-QUEUE-DROP', 'MTU')

    def test_cifras_mas_anchas_que_su_titulo(self):
        for miles in ('', ' '):
            for sep in ('  ', '     '):
                for digitos in range(1, 22):
                    cifra = '{:,}'.format(int('1234567890' * 3) // 10 ** (30 - digitos)).replace(',', miles)
                    filas = [('R', 'ether1') + (cifra,) * len(self.TITULOS), ('', 'ENLACE NORTE') + ('0',) * len(self.TITULOS),
                             ('X', 'sfp1') + ('0', cifra) * 3 + (cifra,)]
                    dev, ns = lee(('/interface print stats', derecha(('NAME',) + self.TITULOS, filas, sep)))
                    self.assertEqual([(x['interface'], x['admin'], x['oper']) for x in dev.ifaces.values()],
                                     [('ether1', 'up', 'up'), ('ENLACE NORTE', 'up', 'down'), ('sfp1', 'disabled', '')], cifra)

    def test_estadisticas_de_routeros_6(self):
        texto = ('Flags: D - dynamic, X - disabled, R - running, S - slave \n'
                 ' #     NAME                                  RX-BYTE           TX-BYTE     RX-PACKET     TX-PACKET\n'
                 ' 0  R  ether1                          1 234 567 890     9 876 543 210     1 234 567     7 654 321\n'
                 ' 1     ether2                         12 234 567 890                 0             0             0\n')
        dev, _ = lee(('/interface print stats', texto))
        self.assertEqual([(x['interface'], x['oper']) for x in dev.ifaces.values()], [('ether1', 'up'), ('ether2', 'down')])

    def test_vlan_con_mtu_de_cinco_cifras(self):
        texto = ('#   NAME          MTU  ARP      VLAN-ID  INTERFACE\n0 R jumbo20     10000  enabled       20  ether3\n'
                 '1 R CENTRO B    65535  enabled     4094  ENLACE NORTE\n')
        dev, _ = lee(('/interface vlan print', texto))
        self.assertEqual([(v['vlan'], v['name'], v['ports']) for v in dev.vlans],
                         [('20', 'jumbo20', ['ether3']), ('4094', 'CENTRO B', ['ENLACE NORTE'])])

    @staticmethod
    def celdas(texto):
        b = Block('routeros', '/interface print', 1, 'a.txt')
        b.buffer = True
        for i, t in enumerate(texto.splitlines()):
            b.add(i + 2, t)
        return [dict((k, v) for k, v in x.items() if k[0] != '_') for x in R._ros_table(b)], b.ros_fuera

    def test_un_solo_espacio_entre_columnas(self):
        """RouterOS 6: la cifra termina bajo su título y la MAC empieza bajo el suyo. Lo suelto es de la columna que la
        alineación de la tabla deja sin duda."""
        cab = ' #     NAME          TYPE       L2MTU  MAX-L2MTU MAC-ADDRESS\n'
        filas, fuera = self.celdas(cab +
                                   ' 0  R  ENLACE NORTE  ether       1598      10218 02:00:00:00:00:01\n'
                                   ' 1     ENLACE CENTRO ether  1 001 598  1 010 218 02:00:00:00:00:02\n')
        self.assertEqual((fuera, [sorted(f.items()) for f in filas]), ([], [
            sorted({'NAME': n, 'TYPE': 'ether', 'L2MTU': a, 'MAX-L2MTU': b, 'MAC-ADDRESS': '02:00:00:00:00:0%d' % i}.items())
            for i, (n, a, b) in enumerate((('ENLACE NORTE', '1598', '10218'), ('ENLACE CENTRO', '1 001 598', '1 010 218')), 1)]))
        filas, fuera = self.celdas(' #     NAME       L2MTU     MTU\n 0  R  ether1      1598 101 500\n 1     ether2      1598       0\n')
        self.assertEqual((fuera, [f.get('MTU') for f in filas], [f['L2MTU'] for f in filas]),
                         ([], ['101 500', '0'], ['1598', '1598']))

    def test_dos_espacios_en_la_ultima_columna(self):
        filas, fuera = self.celdas(' #   ADDRESS            NETWORK         INTERFACE\n 0   192.0.2.1/27       192.0.2.0       ENLACE DOS  B\n')
        self.assertEqual((fuera, R._ros_nombre(filas[0]['INTERFACE'])), ([], 'ENLACE DOS B'))

    def test_fila_corrida_con_todos_sus_valores(self):
        """Una tabla pegada perdió espacios: vale el orden, si hay un valor por título."""
        filas, fuera = self.celdas(' #   ADDRESS            NETWORK         INTERFACE\n 0 X 192.0.2.1/29   192.0.2.0   vlan40\n')
        self.assertEqual((filas, fuera), ([{'ADDRESS': '192.0.2.1/29', 'NETWORK': '192.0.2.0', 'INTERFACE': 'vlan40'}], []))

    def test_la_basura_de_la_captura_no_es_una_fila(self):
        dev, ns = lee(('/ip address print', ' #   ADDRESS            NETWORK         INTERFACE\n% Connection closed by foreign host.\n'
                                            ' 0   192.0.2.1/27       192.0.2.0       ether1\nTrying 192.0.2.250, 2001 ... Open\n'
                                            '#### otra herramienta ####\n-- [Q quit|D dump|down]\n'))
        self.assertEqual((ns, list(dev.ifaces)), ([1], ['ether1']))

    def test_la_fila_que_no_cuadra_se_avisa(self):
        """No se inventa un nombre ni se calla: lo demás se guarda y el lector termina con error."""
        cab = ' #     NAME          RX-BYTE      TX-BYTE\n 0  R  ether1           1 234            0\n'
        for mala in (' 1     ENLACE SUR 1 234 567            0\n',       # ¿hasta dónde llega el nombre?
                     ' 1     a  b           1 234            0\n',       # dos valores bajo NAME
                     ' 1     ether2     x                    0      0\n', ' 1   ether2         5            0\n'):
            dev = DeviceData()
            with self.assertRaises(R.RowOutsideColumns, msg=mala):
                lee(('/interface print stats', cab + mala), dev=dev)
            self.assertIn('ether1', dev.ifaces)
            self.assertLessEqual(set(dev.ifaces), {'ether1', 'ether2'}, mala)
        for cmd, texto in (('/ip address print', ' #   ADDRESS            NETWORK         INTERFACE\n'
                                                 ' 0   192.0.2.1/27       192.0.2.0       ether1\n 1  192.0.2.33/27      192.0.2.32      ether2\n'),
                           ('/ip address print', ' #   ADDRESS            NETWORK         INTERFACE\n'
                                                 ' 0   192.0.2.1          192.0.2.0       ether1\n'),
                           ('/ip route print', ' #      DST-ADDRESS        PREF-SRC        GATEWAY            DISTANCE\n'
                                               ' 0 A S  0.0.0.0/0          192.0.2.3 192.0.2.9 x          1\n')):
            dev = DeviceData()
            with self.assertRaises(R.RowOutsideColumns, msg=cmd):
                lee((cmd, texto), dev=dev)
            self.assertEqual(dev.routes, [])   # una ruta sin saber por dónde sale no se inventa


class TestApagado(unittest.TestCase):
    """D-80: lo deshabilitado no es activo, y se cuenta."""

    def test_direccion(self):
        export = '/ip address\nadd address=192.0.2.1/24 disabled=yes interface=ether5\n'
        for cmd, texto in (('/ip address print', direcciones(('X', '192.0.2.1/24', 'ether5'))),
                           ('/ip address print detail', ' 0 X  address=192.0.2.1/24 network=192.0.2.0 interface=ether5\n'),
                           ('/export', export)):
            dev, ns = lee((cmd, texto))
            rec = dev.iface('ether5')
            self.assertEqual((ns, len(dev.ifaces), len(rec['refs'])), ([1], 1, 1), cmd)
            self.assertEqual((rec['ipv4'], rec['prefix_len'], rec['secondary'], rec['admin'], rec['oper']),
                             ('', '', [], '', ''), cmd)
            self.assertEqual([(a['ip'], a['disabled']) for a in dev.cfg['ros_addresses']], [('192.0.2.1', True)], cmd)

    def test_ruta(self):
        for cmd, texto in (
                ('/ip route print', tabla(COLS_RUTA, [('X S', '198.51.100.0/24', '', '192.0.2.9', '1')])),
                ('/ip route print detail', ' 0 Xs   dst-address=198.51.100.0/24 gateway=192.0.2.9 distance=1\n'),
                ('/export', '/ip route\nadd disabled=yes dst-address=198.51.100.0/24 gateway=192.0.2.9\n')):
            dev, ns = lee((cmd, texto))
            self.assertEqual((dev.routes, ns), ([], [1]), cmd)

    def test_interfaz_del_export(self):
        export = ('/interface ethernet\nset [ find default-name=ether3 ] disabled=yes\n'
                  'set [ find default-name=ether4 ] disabled=yes name="ENLACE NORTE"\n'
                  '/interface vlan\nadd disabled=yes interface=ether1 name=vlan40 vlan-id=40\n')
        uno, dos = ('/export', export), ('/interface print', interfaces(('R', 'ether3'), ('', 'vlan40')))
        dev, _ = lee(uno)
        self.assertEqual([(x, dev.iface(x)['admin']) for x in ('ether3', 'ENLACE NORTE', 'vlan40')],
                         [('ether3', 'disabled'), ('ENLACE NORTE', 'disabled'), ('vlan40', 'disabled')])
        for orden in ((uno, dos), (dos, uno)):
            dev, _ = lee(*orden)
            self.assertEqual([(dev.iface(x)['admin'], dev.iface(x)['oper']) for x in ('ether3', 'vlan40', 'ENLACE NORTE')],
                             [('up', 'up'), ('up', 'down'), ('disabled', '')])


class TestRutas(unittest.TestCase):
    """D-90: las banderas valen lo mismo en tabla, detail y terse, con número o sin él."""

    BANDERAS = {'As': ('static', True), 'A S': ('static', True), 'ADS': ('static', True), 'S': ('static', False),
                'Is': ('static', False), 'IsH': ('static', False), 'AsH+': ('static', True), 'DAc': ('connected', True),
                'ADC': ('connected', True), 'DAo': ('ospf', True), 'D o': ('ospf', False), 'DAb': ('bgp', True),
                'ADb': ('bgp', True), 'DAr': ('rip', True), 'DAv': ('', True), 'D v': ('', False), 'Xs': None, 'X S': None}

    def test_cada_bandera_en_cada_forma(self):
        for flags, espera in self.BANDERAS.items():
            filas = [('As', '0.0.0.0/0', '192.0.2.254', '1'), (flags, '198.51.100.0/24', '192.0.2.9', '1')]
            cols = [('DST-ADDRESS', 19), ('GATEWAY', 16), ('DISTANCE', 9)]
            for forma, texto in formas(cols, ('dst-address', 'gateway', 'distance'), filas).items():
                for numero in (True, False):
                    with self.subTest(banderas=flags, forma=forma, numero=numero):
                        t = texto if numero else texto.replace(' 1 ' + flags, '   ' + flags)
                        dev, ns = lee(('/ip route print', t))
                        self.assertEqual(ns, [2])
                        self.assertEqual([(r['prefix'], r['next_hop'], r['ad'], r['protocol'], r['selected'])
                                          for r in dev.routes][1:],
                                         [('198.51.100.0', '192.0.2.9', '1') + espera] if espera else [])

    def test_lo_que_esta_a_la_derecha_es_continuacion(self):
        texto = ('Flags: D - dynamic; X - disabled, I - inactive, A - active; \nc - connect, s - static, o - ospf; \n'
                 'H - hw-offloaded; + - ecmp \n'
                 ' 0  As   dst-address=0.0.0.0/0 routing-table=main gateway=192.0.2.254 \n'
                 '         none distance=7 scope=30 \n\n'
                 '   DAc   ;;; planta\n         dst-address=192.0.2.0/24 gateway=ether2 \n         distance=0 \n')
        dev, ns = lee(('/ip route print detail', texto))
        self.assertEqual([(r['prefix'], r['ad'], r['protocol']) for r in dev.routes],
                         [('0.0.0.0', '7', 'static'), ('192.0.2.0', '0', 'connected')])


class TestVlan(unittest.TestCase):

    def test_la_misma_vlan_en_dos_puertos(self):
        for flags, estado in (('R', 'active'), ('X', 'active'), (None, 'disabled')):
            filas = [('X' if flags is None else flags, 'CONTROL', '1500', 'enabled', '40', 'ether5'),
                     ('X' if flags is None else 'R', 'CONTROL-B', '1500', 'enabled', '40', 'ether6')]
            for forma, texto in formas(COLS_VLAN, ('name', 'mtu', 'arp', 'vlan-id', 'interface'), filas).items():
                dev, ns = lee(('/interface vlan print', texto), ('/interface vlan print', texto))   # repetida, lo mismo
                self.assertEqual([(v['vlan'], v['name'], v['ports'], v['status']) for v in dev.vlans],
                                 [('40', 'CONTROL;CONTROL-B', ['ether5', 'ether6'], estado)], forma)
                self.assertEqual(ns, [2, 2])

    def test_orden_fijo(self):
        filas = [('R', n, '1500', 'enabled', '40', p) for n, p in (('CONTROL', 'ether6'), ('ADMIN', 'ether7'), ('CONTROL-B', 'ether5'))]
        for orden in itertools.permutations(filas):
            dev, _ = lee(*[('/interface vlan print', tabla(COLS_VLAN, [f])) for f in orden])
            self.assertEqual([(v['name'], v['ports']) for v in dev.vlans],
                             [('ADMIN;CONTROL;CONTROL-B', ['ether7', 'ether6', 'ether5'])])

    def test_no_toca_las_de_otra_plataforma(self):
        dev = DeviceData()
        dev.vlans = [{'vlan': '40', 'name': 'A', 'ports': 'Gi1/0/1'}, {'vlan': '40', 'name': 'B', 'ports': 'Gi1/0/2'}]
        antes = [dict(v) for v in dev.vlans]
        R.cierra_ros(dev)
        self.assertEqual((dev.vlans, dev.flags, dict(dev.ifaces)), (antes, set(), {}))


class TestSnmp(unittest.TestCase):
    """D-104: una comunidad cuenta si SNMP está encendido; si no se sabe, cuenta y se dice."""

    def estado(self, *comandos):
        dev, ns = lee(*comandos)
        return [e['value'] for e in dev.cfg['snmp_v12']], 'snmp_evidence' in dev.flags, ns

    def test_estados(self):
        com, valor = ('/snmp community print', COMUNIDAD), 'SNMP community (security=none)'
        for leido, espera in ((('yes',), ([valor], True)), (('no',), ([], True)), ((), ([valor + SIN_CONFIRMAR], True)),
                              (('ye',), ([valor + SIN_CONFIRMAR], True)), (('no', 'yes'), ([valor], True)),
                              (('no', '???'), ([valor + SIN_CONFIRMAR], True))):
            for orden in set(itertools.permutations([com] + [('/snmp print', snmp(x)) for x in leido])):
                self.assertEqual(self.estado(*orden)[:2], espera, orden)

    def test_sin_las_comunidades(self):
        self.assertEqual(self.estado(('/snmp print', snmp('no'))), ([], True, [1]))
        self.assertEqual(self.estado(('/snmp print', snmp('yes'))), ([], False, [1]))
        self.assertEqual(self.estado(('/snmp print', snmp('?'))), ([], False, [0]))
        self.assertEqual(self.estado(('/snmp print', snmp('no')), ('/snmp print', snmp('yes'))), ([], False, [1, 1]))

    def test_comunidad_apagada(self):
        """Con X no responde a nadie: no cuenta. Una comunidad que se llama 'XX' sí."""
        for cmd, texto in (('/snmp community print', COMUNIDAD.replace(' 0  * ', ' 0 X* ')),
                           ('/snmp community print detail', ' 0 X  name=<REDACTED> addresses=0.0.0.0/0 security=none\n')):
            self.assertEqual(self.estado(('/snmp print', snmp('yes')), (cmd, texto)), ([], True, [1, 1]), cmd)
        fila = ' 0 <REDACTED:snmp_community> name=<REDACTED:snmp_community> addresses=0.0.0.0/0 security=none\n'
        for leyenda, n in (('', 0), ('Flags: X - disabled, * - default\n', 0), ('Flags: D - dynamic, * - default\n', 1)):
            for forma in ('detail', 'terse'):   # la redacción tapa la X como si fuera la comunidad
                leido = self.estado(('/snmp print', snmp('yes')), ('/snmp community print ' + forma, leyenda + fila))
                self.assertEqual((len(leido[0]), leido[2]), (n, [1, 1]), (leyenda, forma))
        nombre = COMUNIDAD.replace(' 0  * <REDACTED>', ' 0    XX        ')
        self.assertEqual(len(self.estado(('/snmp print', snmp('yes')), ('/snmp community print', nombre))[0]), 1)

    def test_v3_y_export(self):
        v3 = COMUNIDAD.replace('none   ', 'private')
        dev, _ = lee(('/snmp community print', v3), ('/export', '/snmp\nset contact=TI enabled=yes\n'))
        self.assertEqual(([e['value'] for e in dev.cfg['snmp_v3']], dev.cfg['snmp_v12']),
                         (['SNMP community (security=private)'], []))
        for valor, n in (('yes', 1), ('no', 0)):
            for export in ('/snmp\nset enabled=%s\n', '/snmp set enabled=%s\n'):
                dev, _ = lee(('/snmp community print', COMUNIDAD), ('/export', export % valor))
                self.assertEqual([e['value'] for e in dev.cfg['snmp_v12']], ['SNMP community (security=none)'] * n)


class TestExport(unittest.TestCase):

    CABEZA = ('# 2026-12-14 09:11:02 by RouterOS 7.12.1\n# software id = LAB0-0000\n#\n# model = LAB-16G-2S+\n'
              '# serial number = LABSN0090\n')
    NORMAL = (CABEZA + '/interface ethernet\nset [ find default-name=ether1 ] comment="Hacia el proveedor"\n'
              '/interface vlan\nadd interface=ether2 name=vlan40 vlan-id=40\n/ip address\n'
              'add address=192.0.2.1/24 comment=no-usar interface=ether1 network=192.0.2.0\n'
              'add address=198.51.100.1/24 comment=OFICINA interface="ENLACE NORTE" \\\n    network=198.51.100.0\n'
              '/ip route\nadd disabled=no dst-address=203.0.113.0/24 gateway=192.0.2.250%ether1\n/snmp\nset enabled=yes\n'
              '/system identity\nset name=lab-mt-90\n')

    @staticmethod
    def terse(texto):
        out, seccion = [], ''
        for t in texto.splitlines():
            if t.startswith('/'):
                seccion = t
            else:
                out.append(t if t.startswith(('#', ' ')) else seccion + ' ' + t)
        return '\n'.join(out) + '\n'

    @staticmethod
    def datos(dev):
        return (dev.facts, [(x['interface'], x['ipv4'], x['description'], x['vlan'], x['admin']) for x in dev.ifaces.values()],
                [(r['prefix'], r['next_hop'], r['interface']) for r in dev.routes],
                [(v['vlan'], v['name'], v['ports']) for v in dev.vlans], [e.get('enabled') for e in dev.cfg['ros_snmp']])

    def test_normal_y_terse_dan_lo_mismo(self):
        (a, na), (b, nb) = lee(('/export', self.NORMAL)), lee(('/export terse', self.terse(self.NORMAL)))
        self.assertEqual((self.datos(a), na), (self.datos(b), nb))
        self.assertEqual(self.datos(a), (
            {'sw_version': '7.12.1', 'model': 'LAB-16G-2S+', 'serial': 'LABSN0090'},
            [('vlan40', '', '', '40', ''), ('ether1', '192.0.2.1', 'Hacia el proveedor', '', ''),
             ('ENLACE NORTE', '198.51.100.1', 'OFICINA', '', '')],
            [('203.0.113.0', '192.0.2.250', 'ether1')], [('40', 'vlan40', ['ether2'])], ['yes']))
        self.assertEqual(na, [6])

    def test_nombre_partido_o_con_escapes(self):
        """Donde la línea se parte en un espacio, /export escribe '\\_'; una comilla, '\\"'; un byte, '\\C3'."""
        for escrito, nombre in (('ENLACE\\\n    \\_NORTE', 'ENLACE NORTE'), ('ENL\\\n    ACE NORTE', 'ENLACE NORTE'),
                                ('BR \\"A\\"', 'BR "A"'), ('A\\\\B \\$C \\?', 'A\\B $C ?'), ('A\\C3\\91O', 'AÑO'), ('A\\D1O', 'AÑO'),
                                ('A\\80O', 'A€O')):
            export = ('/interface ethernet\nset [ find default-name=ether4 ] comment="Hacia la\\\n    \\_planta" disabled=yes name="%s"\n'
                      '/interface vlan\nadd interface="%s" name=vlan40 vlan-id=40\n'
                      '/ip address\nadd address=192.0.2.1/27 interface="%s"\n'
                      '/ip route\nadd dst-address=198.51.100.0/24 gateway="%s"\n') % ((escrito,) * 4)
            dev, _ = lee(('/export', export), ('/ip address print', direcciones(('', '192.0.2.1/27', nombre))))
            self.assertEqual([(x['interface'], x['admin'], x['ipv4'], x['description']) for x in dev.ifaces.values()],
                             [(nombre, 'disabled', '192.0.2.1', 'Hacia la planta'), ('vlan40', '', '', '')], escrito)
            self.assertEqual((dev.vlans[0]['ports'], dev.routes[0]['interface']), ([nombre], nombre))

    def test_una_clave_repetida_en_un_comentario_se_queda_como_estaba(self):
        """La depuración busca el valor como se registró: si el lector lo cambiara, saldría a la vista."""
        dev, _ = lee(('/export', '/interface ethernet\nset [ find default-name=ether4 ] comment="usa a\\$bC9\\"x"\n'
                                 '/ip address\nadd address=192.0.2.1/27 interface=ether4\n'))
        self.assertEqual(dev.iface('ether4')['description'], 'usa a\\$bC9\\"x')

    def test_el_encabezado_no_pisa_a_los_print(self):
        prints = [('/system routerboard print', '  model: LAB-OTRO\n  serial-number: LABSN0091\n'),
                  ('/system resource print', '  version: 7.13 (stable)\n')]
        for orden in itertools.permutations(prints + [('/export', self.CABEZA)]):
            dev, _ = lee(*orden)
            self.assertEqual([dev.facts[k] for k in ('model', 'serial', 'sw_version')], ['LAB-OTRO', 'LABSN0091', '7.13'])

    def test_el_encabezado_solo_va_delante(self):
        dev, _ = lee(('/export', '/system identity\nset name=lab-mt-90\n# model = OTRO\n'))
        self.assertNotIn('model', dev.facts)

    def test_una_lista_de_interfaces_no_es_una_interfaz(self):
        dev, _ = lee(('/export', '/interface list\nadd comment=x disabled=yes name=WAN\n/interface bridge port\n'
                                 'add bridge=b comment=y disabled=yes interface=ether2\n'))
        self.assertEqual(list(dev.ifaces), [])

    def test_el_comentario_no_depende_del_orden(self):
        cmds = [('/export', self.NORMAL), ('/interface print', interfaces(('R', 'ether1'), ('', 'ENLACE NORTE')))]
        for orden in itertools.permutations(cmds):
            dev, _ = lee(*orden)
            self.assertEqual([dev.iface(x)['description'] for x in ('ether1', 'ENLACE NORTE')],
                             ['Hacia el proveedor', 'OFICINA'])

    def test_el_comentario_de_la_interfaz_gana_al_de_su_direccion(self):
        cmds = [('/export', '/ip address\nadd address=192.0.2.1/24 comment=OFICINA interface=ether1\n'),
                ('/export', '/interface ethernet\nset [ find default-name=ether1 ] comment=PROVEEDOR\n')]
        for orden in itertools.permutations(cmds):
            self.assertEqual(lee(*orden)[0].iface('ether1')['description'], 'PROVEEDOR')


class TestOrden(unittest.TestCase):
    """Ni el orden de los comandos ni el de los archivos cambia nada."""

    COMANDOS = [
        ('/ip address print', direcciones(('D', '192.0.2.1/27', 'ether1'), ('', '198.51.100.1/24', 'ether1'),
                                          ('D', '192.0.2.10/27', 'ether2'), ('X', '192.0.2.129/27', 'ether1'))),
        ('/ip address print detail', ' 0   address=192.0.2.10/27 network=192.0.2.0 interface=ether2\n'
                                     ' 1   address=203.0.113.1/24 network=203.0.113.0 interface="ENLACE NORTE"\n'),
        ('/export', '/interface vlan\nadd interface=ether2 name=CONTROL vlan-id=40\n/ip address\n'
                    'add address=198.51.100.129/25 interface="ENLACE NORTE"\nadd address=192.0.2.193/27 interface=ether1\n'
                    'add address=198.51.100.1/24 interface=ether1\n'
                    'add address=192.0.2.129/27 disabled=yes interface=ether1\n'),
        ('/interface print', interfaces(('R', 'ether1'), ('', 'ether2'), ('X', 'ENLACE NORTE'))),
        ('/interface vlan print', tabla(COLS_VLAN, [('R', 'ADMIN', '1500', 'enabled', '40', 'ether9')])),
    ]

    @staticmethod
    def foto(dev):
        campos = ('interface', 'ipv4', 'prefix_len', 'secondary', 'admin', 'oper', 'vlan', 'description')
        return (sorted([x[c] for c in campos] for x in dev.ifaces.values()),
                [(v['vlan'], v['name'], v['ports'], v['status']) for v in dev.vlans])

    def test_direcciones_y_vlan(self):
        espera = ([['ADMIN', '', '', [], '', '', '40', ''], ['CONTROL', '', '', [], '', '', '40', ''],
                   ['ENLACE NORTE', '203.0.113.1', 24, ['198.51.100.129/25'], 'disabled', '', '', ''],
                   ['ether1', '192.0.2.1', 27, ['198.51.100.1/24', '192.0.2.193/27'], 'up', 'up', '', ''],
                   ['ether2', '192.0.2.10', 27, [], 'up', 'down', '', '']],
                  [('40', 'ADMIN;CONTROL', ['ether9', 'ether2'], 'active')])
        for orden in itertools.permutations(self.COMANDOS):
            nombres = [c for c, _t in orden]
            self.assertEqual(self.foto(lee(*orden)[0]), espera, nombres)
            dev = DeviceData()
            for c in orden:
                dev.merge(lee(c)[0])
            self.assertEqual(R.cierra_ros(dev, final=True), [])
            self.assertEqual(self.foto(dev), espera, nombres)
            R.cierra_ros(dev, final=True)
            self.assertEqual(self.foto(dev), espera, 'repetido')

    def test_un_nombre_tapado_en_un_solo_comando(self):
        """La redacción tapa 'NORTE' en una tabla y no en otra: sigue siendo la misma interfaz, con su estado y su IP."""
        estado = ('/interface print', interfaces(('', 'PW *****'), ('R', 'ether1')))
        ip = ('/ip address print', direcciones(('', '192.0.2.1/27', 'PW NORTE'), ('', '192.0.2.33/27', 'PW ORIENTE')))
        export = ('/export', '/interface vlan\nadd interface=ether1 name="PW <REDACTED:password>" vlan-id=40\n'
                             '/ip address\nadd address=192.0.2.1/27 interface="PW <REDACTED:password>"\n')
        for cmds, espera, vlan in (((estado, ip), ['PW NORTE', 'PW ORIENTE', 'ether1'], None),
                                   ((estado, export), ['PW <REDACTED:password>', 'ether1'], 'PW <REDACTED:password>')):
            for orden in itertools.permutations(cmds):
                dev = lee(*orden)[0]
                self.assertEqual(R.cierra_ros(dev, final=True), [])
                self.assertEqual(sorted(x['interface'] for x in dev.ifaces.values()), espera)
                rec = dev.iface(espera[0])
                self.assertEqual((rec['ipv4'], rec['admin'], rec['oper']), ('192.0.2.1', 'up', 'down'))
                self.assertIn('status_ref', rec)
                self.assertEqual([v['name'] for v in dev.vlans], [vlan] if vlan else [])

    def test_no_se_unen_antes_de_ver_todos(self):
        """Con /interface print y /export leídos, 'KEY *****' parece la única que falta; no lo es."""
        cmds = [('/interface print', interfaces(('', 'KEY *****'), ('X', 'KEY SUR'))),
                ('/export', '/interface ethernet\nset [ find default-name=ether1 ] name="KEY <REDACTED:key>"\n'
                            'set [ find default-name=ether2 ] disabled=yes name="KEY <REDACTED:key>"\n'),
                ('/ip address print', direcciones(('', '192.0.2.1/27', 'KEY NORTE')))]
        for orden in itertools.permutations(cmds):
            dev = lee(*orden)[0]
            (aviso,) = R.cierra_ros(dev, final=True)
            self.assertIn('could not be joined: KEY <REDACTED:key>.', aviso)
            self.assertEqual(sorted((x['interface'], x['ipv4'], x['admin'], x['oper']) for x in dev.ifaces.values()),
                             [('KEY <REDACTED:key>', '', '', ''), ('KEY NORTE', '192.0.2.1', 'up', 'down'),
                              ('KEY SUR', '', 'disabled', '')])

    def test_una_lista_en_parte_no_apaga_a_otra(self):
        """La VLAN o la fila filtrada con X puede no ser la de la dirección, aunque el nombre tapado case."""
        ip = ('/ip address print', direcciones(('', '192.0.2.1/27', 'KEY SUDOE')))
        for cmd in (('/interface vlan print', tabla(COLS_VLAN, [('X', 'KEY *****', '1500', 'enabled', '40', 'ether9')])),
                    ('/interface print where disabled=yes', interfaces(('X', 'KEY *****')))):
            for orden in itertools.permutations((cmd, ip)):
                dev = lee(*orden)[0]
                self.assertEqual(len(R.cierra_ros(dev, final=True)), 1)
                self.assertEqual(sorted((x['interface'], x['ipv4'], x['admin']) for x in dev.ifaces.values()),
                                 [('KEY *****', '', 'disabled'), ('KEY SUDOE', '192.0.2.1', '')])
        otra = ('/export', '/interface vlan\nadd disabled=yes interface=ether1 name="KEY <REDACTED:key>" vlan-id=40\n'
                           '/interface 6to4\nadd name="KEY <REDACTED:key>"\n')
        self.revisa_final([ip, otra], [('KEY <REDACTED:key>', '', 'disabled', '', ''), ('KEY SUDOE', '192.0.2.1', '', '', '')], 1)

    EXPORT_DOS = ('/export', '/interface ethernet\nset [ find default-name=ether1 ] comment=b%s name="KEY <REDACTED:key>"\n'
                             'set [ find default-name=ether2 ] comment=a disabled=yes name="KEY <REDACTED:key>"\n')

    def revisa_final(self, cmds, espera, avisos):
        for orden in itertools.permutations(cmds):
            dev = lee(*orden)[0]
            self.assertEqual(len(R.cierra_ros(dev, final=True)), avisos)
            self.assertEqual(sorted((x['interface'], x['ipv4'], x['admin'], x['oper'], x['description'])
                                    for x in dev.ifaces.values()), espera)

    def test_dos_filas_de_un_comando_con_el_mismo_nombre_tapado(self):
        """No se sabe cuál es cuál: se avisa, van los dos comentarios y solo sale apagada si lo están las dos."""
        n = 'KEY <REDACTED:key>'
        for off, admin in (('', ''), (' disabled=yes', 'disabled')):
            self.revisa_final([(self.EXPORT_DOS[0], self.EXPORT_DOS[1] % off)], [(n, '', admin, '', 'a; b')], 1)
        vlan = ('/interface vlan print', tabla(COLS_VLAN, [('X', 'KEY *****', '1500', 'enabled', v, 'ether9') for v in ('40', '50')]))
        uno = ('/export', '/interface vlan\nadd disabled=yes interface=ether9 name="KEY <REDACTED:key>" vlan-id=40\n')
        ip = ('/ip address print', direcciones(('', '192.0.2.1/27', 'KEY NORTE')))
        self.revisa_final([vlan, uno, ip], [('KEY *****', '', 'disabled', '', ''), ('KEY NORTE', '192.0.2.1', 'disabled', '', '')], 1)
        for f, oper in (('X', 'down'), ('R', 'down')):
            dev = DeviceData()
            with self.assertRaises(R.RowOutsideColumns):
                lee(('/interface print', interfaces(('', 'KEY *****'), (f, 'KEY *****'))), dev=dev)
            rec = dev.iface('KEY *****')
            self.assertEqual((rec['admin'], rec['oper'], rec['status_ref']), ('up', oper, 'a.txt:3'))

    def test_un_nombre_tapado_que_puede_ser_de_dos(self):
        """/interface print trae dos de distinto largo y /export, una: no se sabe cuál, ni de cuál es la dirección."""
        self.revisa_final([('/interface print', interfaces(('', 'KEY *****'), ('X', 'KEY ********'))),
                           ('/export', '/interface vlan\nadd interface=ether9 name="KEY <REDACTED:key>" vlan-id=40\n/ip address\n'
                                       'add address=192.0.2.1/27 interface="KEY <REDACTED:key>"\n')],
                          [('KEY *****', '', 'up', 'down', ''), ('KEY ********', '', 'disabled', '', ''),
                           ('KEY <REDACTED:key>', '192.0.2.1', '', '', '')], 1)

    def test_un_nombre_entero_de_otro_largo(self):
        """'KEY *****' y 'KEY ORIENTE2' no son la misma, aunque 'KEY <REDACTED:key>' pueda ser cualquiera de las dos."""
        self.revisa_final([('/interface print', interfaces(('', 'KEY *****'))),
                           ('/export', '/interface vlan\nadd interface=ether9 name="KEY <REDACTED:key>" vlan-id=40\n'),
                           ('/ip address print', direcciones(('', '192.0.2.1/27', 'KEY ORIENTE2')))],
                          [('KEY *****', '', 'up', 'down', ''), ('KEY <REDACTED:key>', '', '', '', ''),
                           ('KEY ORIENTE2', '192.0.2.1', '', '', '')], 1)

    def test_una_direccion_no_queda_en_una_apagada_que_puede_ser_otra(self):
        """La VLAN con X y la interfaz de la dirección llevan el mismo nombre tapado."""
        self.revisa_final([('/interface vlan print', tabla(COLS_VLAN, [('X', 'KEY *****', '1500', 'enabled', '40', 'ether9')])),
                           ('/ip address print', direcciones(('', '192.0.2.1/27', 'KEY *****')))],
                          [('KEY *****', '192.0.2.1', '', '', '')], 1)

    def test_la_misma_direccion_tapada_en_otra_salida(self):
        """La dirección es la misma: no sale una segunda interfaz que se encime con la primera."""
        self.revisa_final([('/ip address print', direcciones(('', '192.0.2.1/27', 'KEY NORTE'))),
                           ('/export', '/ip address\nadd address=192.0.2.1/27 interface="KEY <REDACTED:key>"\n')],
                          [('KEY NORTE', '192.0.2.1', '', '', '')], 0)

    def test_dos_nombres_que_no_se_distinguen(self):
        """Tapados o cortados igual: no se sabe cuál es cuál, y se avisa."""
        for a, b in (('KEY *****', 'KEY *****'), ('ENLACE HACIA NO...', 'ENLACE HACIA NO...')):
            for f in ('', 'R'):
                with self.assertRaises(R.RowOutsideColumns):
                    lee(('/interface print', interfaces(('', a), (f, b))))
        dev, _ = lee(('/interface print', interfaces(('', 'PW *****'))), ('/ip address print', direcciones(
            ('', '192.0.2.1/27', 'PW NORTE'), ('', '192.0.2.33/27', 'PW SUDOE'))))
        self.assertEqual(len(R.cierra_ros(dev, final=True)), 1)
        self.assertEqual([x['oper'] for x in dev.ifaces.values()], ['down', '', ''])   # no se le da a cualquiera

    def test_dos_listas_con_la_misma_posicion(self):
        listas = [('/ip address print', direcciones(('', ip, 'ether1'))) for ip in ('192.0.2.10/24', '192.0.2.9/24', '198.51.100.1/24')]
        for orden in itertools.permutations(listas):
            rec = lee(*orden)[0].iface('ether1')
            self.assertEqual((rec['ipv4'], rec['secondary']), ('192.0.2.9', ['192.0.2.10/24', '198.51.100.1/24']))


class TestTapados(unittest.TestCase):
    """La familia entera: una, dos o tres interfaces con el nombre tapado de distinta manera en cada comando; abajo, arriba o
    apagadas; con todos los comandos o solo algunos, en todos los órdenes, juntos y en archivos separados."""

    NOMBRES = (('KEY NORTE',), ('KEY NORTE', 'KEY SUDOE'), ('KEY NORTE', 'PW ORIENTE'),
               ('KEY NORTE', 'KEY SUDOE', 'KEY PONIENTE'), ('KEY NORTE', 'KEY PONIENTE', 'PW ORIENTE'))

    @staticmethod
    def salidas(filas):
        """[(comando, texto)] de [(nombre, estado, dirección)], como los deja la redacción."""
        largo = [(f, n.split()[0] + ' ' + '*' * len(n.split()[1]), ip) for n, f, ip in filas]
        valor = [(f, '"%s <REDACTED:key>"' % n.split()[0], ip) for n, f, ip in filas]
        off = {'X': ' disabled=yes'}
        return [('/interface print', interfaces(*([x[:2] for x in largo] + [('R', 'ether9')]))),
                ('/interface vlan print', tabla(COLS_VLAN, [(f, n, '1500', 'enabled', str(40 + i), 'ether9')
                                                            for i, (f, n, _ip) in enumerate(largo[:1])])),
                ('/ip address print', direcciones(*[('', ip, n) for n, _f, ip in filas])),
                ('/export', '/interface ethernet\n' + ''.join('set [ find default-name=ether%d ]%s name=%s\n'
                                                              % (i, off.get(f, ''), n) for i, (f, n, _ip) in enumerate(valor)) +
                 '/ip address\n' + ''.join('add address=%s interface=%s\n' % (ip, n) for _f, n, ip in valor))]

    @staticmethod
    def cierra(orden, juntos):
        """(interfaces, avisos), con los comandos en un archivo o en varios."""
        dev, avisos = DeviceData(), []
        for c in orden:
            uno = dev if juntos else DeviceData()
            try:
                lee(c, dev=uno)
            except R.RowOutsideColumns:
                avisos.append(c[0])
            if not juntos:
                dev.merge(uno)
        avisos += R.cierra_ros(dev, final=True)
        return sorted((x['interface'], x['ipv4'], str(x['secondary']), x['admin'], x['oper'], x['description'])
                      for x in dev.ifaces.values()), sorted(avisos)

    def revisa(self, filas, orden, ifaces, avisos):
        estado = dict((n, f) for n, f, _ip in filas)
        cmds = [c for c, _t in orden]
        for name, _ip, _sec, admin, oper, _desc in ifaces:
            if name in estado:
                self.assertFalse(admin == 'disabled' and estado[name] != 'X', 'una activa sale apagada')
                self.assertFalse(oper == 'down' and estado[name], 'una que no está abajo sale abajo')
        for n, f, ip in filas:
            with_ip = [x for x in ifaces if ip.split('/')[0] == x[1] or ip in x[2]]
            if '/ip address print' in cmds:
                self.assertEqual([x[0] for x in with_ip], [n])
            elif '/export' in cmds:
                self.assertEqual(len(with_ip), 1)
                self.assertFalse(f != 'X' and with_ip[0][3] == 'disabled', 'su dirección queda en una apagada')
            if '/interface print' in cmds and with_ip and not avisos:
                self.assertEqual(with_ip[0][3:5], {'': ('up', 'down'), 'R': ('up', 'up'), 'X': ('disabled', '')}[f])

    def test_familia(self):
        for nombres in self.NOMBRES:
            for estados in itertools.product(('', 'R', 'X'), repeat=len(nombres)):
                filas = [(n, f, '192.0.2.%d/27' % (1 + 32 * i)) for i, (n, f) in enumerate(zip(nombres, estados))]
                for k in (2, 3, 4):
                    for cmds in itertools.combinations(self.salidas(filas), k):
                        vistos = [self.cierra(o, j) for o in itertools.permutations(cmds) for j in (True, False)
                                  if k < 4 or j or o[0] == cmds[0]]
                        for v in vistos[1:]:
                            self.assertEqual(v, vistos[0], (filas, [c for c, _t in cmds]))
                        with self.subTest(filas=filas, cmds=[c for c, _t in cmds]):
                            self.revisa(filas, cmds, *vistos[0])


class TestDePuntaAPunta(_Corrida):
    """El mismo resultado en cualquier orden, juntos y en archivos separados. Al unir archivos, cierra_ros la llama la
    consolidación; aquí se pone delante de ella, que con el enganche ya puesto no cambia nada."""

    COMANDOS = {
        '/interface print': interfaces(('', 'ENLACE NORTE'), ('R', 'ENLACE SUR'), ('', 'ether5'), ('X', 'ether6')),
        '/ip address print': direcciones(('X', '192.0.2.129/26', 'ENLACE NORTE'), ('', '192.0.2.1/26', 'ENLACE NORTE'),
                                         ('', '192.0.2.65/26', 'ENLACE SUR'), ('I', '198.51.100.1/24', 'ether5'),
                                         ('X', '192.0.2.2/26', 'ether6')),
        '/snmp print': snmp('no'),
        '/snmp community print': COMUNIDAD,
    }

    def setUp(self):
        super().setUp()
        final = pipeline.finalize_device

        def con_cierre(run, dev):
            for text in R.cierra_ros(dev, final=True):
                run.warn(text)
            return final(run, dev)
        for name, f in (('finalize_device', con_cierre), ('write_outputs', lambda *_a: None)):   # solo se miran las tablas
            p = mock.patch.object(pipeline, name, f)
            p.start()
            self.addCleanup(p.stop)

    def resultado(self, archivos, sub):
        prompt = '[admin@%s] > ' % DID
        run = self.corrida(dict(('c%d.txt' % i, [x for c, t in cmds for x in [prompt + c] + t.rstrip('\n').split('\n')] +
                                 [prompt]) for i, cmds in enumerate(archivos)), sub)
        ifaces = sorted((r['interface'], r['ipv4'], str(r['secondary_ips']), r['admin_status'], r['oper_status'])
                        for r in run.tables['interfaces'])
        return ifaces, [(c, self.cobertura(run, DID, c), [(f['object'], f['description'])
                                                          for f in self.hallazgos(run, DID, c)])
                        for c in ('ST-03', 'RT-02', 'MG-04')]

    def test_cada_orden(self):
        for enabled, mg04 in (('no', []), ('yes', [('snmp', 'SNMP v1/v2c with a configured community (1 line(s)).')])):
            cmds = list(dict(self.COMANDOS, **{'/snmp print': snmp(enabled)}).items())
            vistos = []
            for i, orden in enumerate(itertools.permutations(cmds)):
                vistos.append(self.resultado([orden], '%s_j%d' % (enabled, i)))
                vistos.append(self.resultado([[c] for c in orden], '%s_s%d' % (enabled, i)))
            for v in vistos[1:]:
                self.assertEqual(v, vistos[0])
            ifaces, checks = vistos[0]
            self.assertEqual([(x[0], x[1], x[3], x[4]) for x in ifaces],
                             [('ENLACE NORTE', '192.0.2.1', 'up', 'down'), ('ENLACE SUR', '192.0.2.65', 'up', 'up'),
                              ('ether5', '198.51.100.1', 'up', 'down'), ('ether6', '', 'disabled', '')])
            st03, rt02, mg = checks
            self.assertEqual([o for o, _d in st03[2]], ['ENLACE NORTE', 'ether5'])
            self.assertEqual((rt02[1], rt02[2]), (('yes', 'evaluated'), []))
            self.assertEqual((mg[1], mg[2]), (('yes', 'evaluated'), mg04))

    def test_vlan_y_encabezado_en_archivos_separados(self):
        filas = [('R', n, '1500', 'enabled', '40', p) for n, p in (('CONTROL', 'ether5'), ('CONTROL-B', 'ether6'))]
        partes = [('/interface vlan print', tabla(COLS_VLAN, [f])) for f in filas]
        rb = ('/system routerboard print', '  model: LAB-OTRO\n  serial-number: LABSN0091')
        cabeza = TestExport.CABEZA.replace('LABSN0090', 'LABSN0091')   # 1.8.0 (C-14): con otra serie sería otro equipo
        for i, orden in enumerate(itertools.permutations(partes + [rb, ('/export', cabeza + '/ip address')])):
            prompt = '[admin@%s] > ' % DID
            run = self.corrida(dict(('c%d.txt' % j, [prompt + c] + t.rstrip('\n').split('\n') + [prompt])
                                    for j, (c, t) in enumerate(orden)), 'v%d' % i)
            (v,) = run.tables['vlans']
            self.assertEqual((v['name'], v['ports']), ('CONTROL;CONTROL-B', ['ether5', 'ether6']))
            self.assertTrue(v['source_ref'].startswith('c%d.txt:' % orden.index(partes[0])), v)
            fila = self.equipo(run, DID)
            self.assertEqual((fila['model'], fila['sw_version']), ('LAB-OTRO', '7.12.1'))
            self.assertEqual(fila['serials'], 'LABSN0091')

    def test_estadisticas_y_fila_que_no_cuadra(self):
        """Con la tabla entera, ST-03 sale. Con una fila que no cuadra, también, y la salida queda con error."""
        ip = ('/ip address print', direcciones(('', '192.0.2.1/27', 'ether1'), ('', '192.0.2.33/27', 'ether2')))
        filas = [('R', 'ether1', '1 234 567 890', '9 876 543 210'), ('', 'ether2', '12 234 567 890', '0')]
        texto = derecha(('NAME', 'RX-BYTE', 'TX-BYTE'), filas)
        for mala, estado in (('', 'parsed'), ('2     ENLACE     x      y      z\n', 'parser_error')):
            prompt = '[admin@%s] > ' % DID
            cmds = [('/interface print stats', texto + mala), ip]
            run = self.corrida({'a.txt': [x for c, t in cmds for x in [prompt + c] + t.rstrip('\n').split('\n')] + [prompt]},
                               estado)
            self.assertEqual([f['object'] for f in self.hallazgos(run, DID, 'ST-03')], ['ether2'])
            self.assertEqual([r['interface'] for r in run.tables['interfaces']][:2], ['ether1', 'ether2'])
            self.assertEqual([c['status'] for c in run.tables['commands']], [estado, 'parsed'])
            self.assertEqual(sum('RowOutsideColumns' in x for x in run.logs), bool(mala))
            self.comprueba_cobertura(run, bool(mala))

    def comprueba_cobertura(self, run, falta):
        """Con los estados de cada salida (COR-4), una fila que no cuadra deja ST-03 evaluada en parte."""
        try:
            from netcap import fuentes
        except ImportError:
            return
        self.assertEqual(self.cobertura(run, DID, 'ST-03')[1].startswith(fuentes.PARTE), falta)


if __name__ == '__main__':
    unittest.main()
