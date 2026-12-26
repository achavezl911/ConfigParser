# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-10): lectura de pfSense, EdgeOS y VyOS. Solo muestras sintéticas."""

import ipaddress
import itertools
import os
import random
import re
import shutil
import tempfile
import time
import tracemalloc
import unittest

from tests.netcap.test_v150 import N   # deja motor/ en sys.path
from tests.netcap.test_netcap_parser import make_block

from netcap import comandos_faltantes  # noqa: E402
from netcap.constantes import INDUSTRIAL_PORTS, INSECURE_HTTP, INSECURE_PORTS, PORT_NAMES  # noqa: E402
from netcap.parsers import nat_edgeos, pf_lectura  # noqa: E402
from netcap.politicas import pf_redes, vistas  # noqa: E402

ENGANCHADO = hasattr(vistas, 'Extremos')   # los archivos grandes ya llaman a estos módulos

REGLA = ('pass in quick on igb1 inet proto tcp from %s to %s port = %s flags S/SA keep state label "USER_RULE: %s"')
CONTADOR = ['  [ Evaluations: 900       Packets: %d        Bytes: 9000        States: 0     ]',
            '  [ Inserted: uid 0 pid 62741 State Creations: 0     ]']


def bloque(cmd, lineas):
    return make_block('pfsense', cmd, '\n'.join(lineas))


def regla_xml(origen=('<any></any>',), destino=('<any></any>',), protocolo='tcp', extra=(), nombre='Lectura'):
    """Una regla de config.xml como la escribe pfSense: una etiqueta por línea."""
    return ['<rule>', '<type>pass</type>', '<interface>lan</interface>', '<ipprotocol>inet</ipprotocol>'] + \
        (['<protocol>%s</protocol>' % protocolo] if protocolo else []) + ['<source>'] + list(origen) + ['</source>',
         '<destination>'] + list(destino) + ['</destination>'] + list(extra) + \
        ['<descr><![CDATA[%s]]></descr>' % nombre, '</rule>']


SERVICIOS = ['<syslog>', '<enable></enable>', '<remoteserver>172.17.1.90</remoteserver>', '</syslog>']


def config(reglas=(), nat=(), alias=(), servicios=SERVICIOS, hora='0.pool.example'):
    ifs = []
    for ident, fisica, nombre, ip, largo in (('wan', 'igb0', 'WAN', '198.51.100.20', 28), ('lan', 'igb1', 'CORP', '172.17.1.1', 24),
                                             ('opt1', 'igb2', 'CTRL', '192.168.50.1', 24)):
        ifs += ['<%s>' % ident, '<enable></enable>', '<if>%s</if>' % fisica, '<descr><![CDATA[%s]]></descr>' % nombre,
                '<ipaddr>%s</ipaddr>' % ip, '<subnet>%d</subnet>' % largo, '</%s>' % ident]
    return ['<?xml version="1.0"?>', '<pfsense>', '<version>22.2</version>', '<system>', '<hostname>pf-lab</hostname>',
            '<timeservers>%s</timeservers>' % hora, '</system>', '<interfaces>'] + ifs + ['</interfaces>'] + list(servicios) + \
        ['<nat>'] + list(nat) + ['</nat>', '<filter>'] + list(reglas) + ['</filter>', '<aliases>'] + list(alias) + \
        ['</aliases>', '</pfsense>']


def modelo(*a, **k):
    return pf_lectura.modelo_xml(bloque('cat /cf/conf/config.xml', config(*a, **k)))


def equipo(objetos=(), secundarias=(), vip=()):
    """Cortafuegos de laboratorio: igb0 WAN, igb1 CORP (lan) e igb2 CTRL (opt1)."""
    dev = N.DeviceData()
    for fisica, nombre, ip, largo in (('igb0', 'WAN', '198.51.100.20', 28), ('igb1', 'CORP', '172.17.1.1', 24),
                                      ('igb2', 'CTRL', '192.168.50.1', 24)):
        rec = dev.iface(fisica)
        rec['nameif'], rec['ipv4'], rec['prefix_len'] = nombre, ip, largo
    dev.iface('igb2')['secondary'] = list(secundarias)
    dev.iface('igb2')['vip'] = list(vip)
    dev.facts['pf_ifaces'] = {'wan': 'igb0', 'lan': 'igb1', 'opt1': 'igb2'}
    for kind, name, members in objetos:
        dev.objects.append({'kind': kind.split('*')[0], 'name': name, 'members': list(members), 'ref': 't.txt:1'})
        if kind.endswith('*'):
            dev.objects[-1]['partial'] = True
    return dev


def cubre(nets, ip):
    """True si una dirección está en las redes leídas."""
    return any(n == 'any' or not n.startswith('?') and n != 'self' and ipaddress.ip_address(ip) in ipaddress.ip_network(n)
               for n in nets)


# =============================================================================
# parsers.pf_lectura
# =============================================================================

class TestFormas(unittest.TestCase):

    def formas(self, que):
        for n in range(1, len(que) + 1):
            for v in ('', 'v', 'vv'):
                yield 'pfctl -%ss%s' % (v, que[:n])
                yield 'pfctl -%ss %s' % (v, que[:n])
                yield 'pfctl -s %s%s' % (que[:n], ' -' + v if v else '')
                yield '/sbin/pfctl -%ss "%s"' % (v, que[:n])

    def test_toda_forma_de_pfctl(self):
        for que, otro in (('rules', 'nat'), ('nat', 'rules')):
            for cmd in self.formas(que):
                self.assertTrue(pf_lectura.es_pfctl(que)(cmd.split(), cmd), cmd)
                self.assertTrue(pf_lectura.es_pfctl(que)(cmd.split(), cmd + ' | grep USER'), cmd)
                self.assertFalse(pf_lectura.es_pfctl(otro)(cmd.split(), cmd), cmd)
                self.assertFalse(pf_lectura.es_tabla(cmd.split(), cmd), cmd)

    def test_lo_que_no_es(self):
        for cmd in ('pfctl -s info', 'pfctl -si', 'pfctl -ss', 'pfctl -vvsT', 'pfctl', 'pfctl -s', 'grep -sr x', 'pfctl -e',
                    'pfctl -f /tmp/rules.debug', 'pfctl -t PLC -T show', 'pfctl -t rules -T show', 'cat pfctl -sr'):
            for que in ('rules', 'nat'):
                self.assertFalse(pf_lectura.es_pfctl(que)(cmd.split(), cmd), (que, cmd))

    def test_tablas(self):
        for cmd in ('pfctl -t PLC -T show', 'pfctl -T show -t PLC', 'pfctl -vt PLC -T show', 'pfctl -tPLC -Tshow -v',
                    '/sbin/pfctl -t "PLC" -T s'):
            self.assertTrue(pf_lectura.es_tabla(cmd.split(), cmd), cmd)
            t = pf_lectura.leer_tabla(bloque(cmd, ['   192.168.50.17', '\tCleared:     Tue Apr 28 10:00:00 2026',
                                                   '\tIn/Block:    [ Packets: 0        Bytes: 0        ]', '',
                                                   '  !192.168.50.0/28', '   2001:db8::1']))
            self.assertEqual((t['kind'], t['name'], t['members'], t.get('partial')),
                             ('pf table', 'PLC', ['192.168.50.17', '!192.168.50.0/28', '2001:db8::1'], None))
        for cmd in ('pfctl -t PLC -T flush', 'pfctl -t PLC', 'pfctl -T show', 'pfctl -sr'):
            self.assertIsNone(pf_lectura.leer_tabla(bloque(cmd, ['   192.168.50.17'])), cmd)

    def test_tabla_a_medias(self):
        self.assertTrue(pf_lectura.leer_tabla(bloque('pfctl -t PLC -T show | grep 50', ['   192.168.50.17']))['partial'])
        for marca in ('truncated', 'no_end'):   # cortada en medio de una línea, o al final de una
            b = bloque('pfctl -t PLC -T show', ['   192.168.50.17'])
            setattr(b, marca, True)
            self.assertTrue(pf_lectura.leer_tabla(b)['partial'], marca)

    ERRORES = ('pfctl: Table does not exist.', 'pfctl: /dev/pf: Permission denied', '-sh: pfctl: not found', 'algo raro 1')

    def test_respuesta_que_no_es_la_tabla(self):
        """Un error no es una tabla vacía; con direcciones y algo que no se entiende, puede haber más."""
        cmd = 'pfctl -t PLC -T show'
        for error in self.ERRORES:
            self.assertIsNone(pf_lectura.leer_tabla(bloque(cmd, [error])), error)
            for lineas in ([error, '   192.168.50.17'], ['   192.168.50.17', error]):
                t = pf_lectura.leer_tabla(bloque(cmd, lineas))
                self.assertEqual((t['members'], t.get('partial')), (['192.168.50.17'], True), lineas)
        vacia = pf_lectura.leer_tabla(bloque(cmd, ['']))
        self.assertEqual((vacia['members'], vacia.get('partial')), ([], None))

    def test_respuesta_que_no_es_un_listado(self):
        """Un error no es «no hay reglas»: None. Un listado sin reglas de filtrado ni NAT sí es una lista vacía."""
        for leer, cmd, ajeno in ((pf_lectura.leer_reglas, 'pfctl -vvsr', 'scrub on igb0 inet all fragment reassemble'),
                                 (pf_lectura.leer_nat, 'pfctl -vvsn', '@0 no nat proto carp all')):
            for error in self.ERRORES:
                self.assertIsNone(leer(bloque(cmd, [error])), (cmd, error))
            for lineas in ([''], [ajeno], [self.ERRORES[0], ajeno]):
                self.assertEqual(leer(bloque(cmd, lineas)), [], (cmd, lineas))

    def test_reglas_enteras(self):
        for cmd, si in (('pfctl -sr', True), ('pfctl -vvsr', True), ("pfctl -a '*' -sr", True), ('pfctl -sr | grep USER', False),
                        ('pfctl -a openvpn -sr', False), ('pfctl -a "userrules/x" -s rules', False)):
            self.assertEqual(pf_lectura.reglas_enteras(bloque(cmd, [])), si, cmd)


class TestReglas(unittest.TestCase):

    def test_contadores_y_numero(self):
        """El contador es de la regla que tiene encima, no de la última que se guardó."""
        lineas = []
        for i, (texto, n) in enumerate((('scrub on igb0 inet all fragment reassemble', 7),
                                        ('block drop in log inet all label "Default deny rule IPv4"', 5),
                                        (REGLA % ('172.17.1.0/24', '192.168.50.17', '502', 'Uno'), 0),
                                        ('anchor "openvpn/*" all', 9), (REGLA % ('any', 'any', 'https', 'Dos'), 31))):
            lineas += ['@%d%s %s' % (i, '(1650000%03d)' % i if i % 2 else '', texto), CONTADOR[0] % n, CONTADOR[1]]
        rs = pf_lectura.leer_reglas(bloque('pfctl -vvsr', lineas))
        self.assertEqual([(r['line'], r['category'], r['hits'], r['dst_port']) for r in rs],
                         [(1, 'system', 5, ''), (2, 'user', 0, '502'), (3, 'user', 31, 'https')])
        sin = pf_lectura.leer_reglas(bloque('pfctl -sr', [REGLA % ('any', 'any', '443', 'x')]))
        self.assertNotIn('hits', sin[0])   # sin -v no hay contador: no es lo mismo que cero

    def test_extremos(self):
        for texto, espera in (
                ('from any to any', ('any', '', 'any', '')), ('all', ('any', '', 'any', '')),
                ('from <PLC:3> to ! <CORP:12>', ('<PLC>', '', '!<CORP>', '')),
                ('from (igb1:network:1) to (self:5)', ('(igb1:network)', '', '(self)', '')),
                ('from (igb1:0) to (igb2:*)', ('(igb1:0)', '', '(igb2)', '')),
                ('from { 10.0.0.1, 10.0.0.2 } port = ntp to 10.0.0.1 - 10.0.0.9 port != 443',
                 ('{ 10.0.0.1, 10.0.0.2 }', 'ntp', '10.0.0.1-10.0.0.9', '!= 443')),
                ('from any port 1024:65535 to any port 5000 >< 6000', ('any', '1024:65535', 'any', '5000><6000')),
                ('from any to any port { 80, 443 }', ('any', '', 'any', '{ 80, 443 }'))):
            r = pf_lectura.parse_pf_rule_line('pass in quick on igb1 inet proto tcp %s keep state label "USER_RULE"' % texto)
            self.assertEqual((r['src'], r['src_port'], r['dst'], r['dst_port']), espera, texto)

    def test_cortada_en_cada_posicion_nunca_es_any(self):
        entera = REGLA % ('172.17.1.0/24', '192.168.50.17', '502', 'Lectura')
        for k in range(len('pass '), len(entera)):
            r = pf_lectura.parse_pf_rule_line(entera[:k])
            self.assertNotIn('any', (r['src'], r['dst']), entera[:k])
            self.assertTrue(r['src'] and r['dst'], entera[:k])
            if re.search(r'port( =)? ?$', entera[:k]):
                self.assertEqual(r['dst_port'], '?', entera[:k])

    def test_nat(self):
        filas = pf_lectura.leer_nat(bloque('pfctl -vvsn', [
            '@0 no nat proto carp all', CONTADOR[0] % 4, 'nat-anchor "natrules/*" all',
            '@1 nat on igb0 inet from 172.17.1.0/24 to any -> 198.51.100.20 port 1024:65535', CONTADOR[0] % 8,
            '@2 rdr on igb0 inet proto tcp from any to 198.51.100.20 port = 8443 -> 192.168.50.17 port 443', CONTADOR[0] % 0,
            '@3 rdr pass log on igb0 inet proto tcp from any to 198.51.100.20 port = 90 -> { 192.168.50.17, 192.168.50.18 } '
            'port 80 round-robin', '@4 binat on igb0 inet from 192.168.50.40 to any -> 198.51.100.21',
            '@5 rdr on igb0 inet proto udp from any to (igb0:1) port = 53 -> <DNS:2> round-robin',
            '@6 nat on igb0 inet all -> (igb0:1) port 1024:65535']))
        self.assertEqual([(f['line'], f['type'], f['original'], f['translated'], f['internal_host'], f['untranslate_hits'])
                          for f in filas],
                         [(1, 'dynamic', '172.17.1.0/24', '198.51.100.20', '172.17.1.0/24', 8),
                          (2, 'rdr', '198.51.100.20:8443/tcp', '192.168.50.17:443', '192.168.50.17', 0),
                          (3, 'rdr', '198.51.100.20:90/tcp', '{ 192.168.50.17, 192.168.50.18 }:80',
                           '{ 192.168.50.17, 192.168.50.18 }', ''),
                          (4, 'static', '192.168.50.40', '198.51.100.21', '192.168.50.40', ''),
                          (5, 'rdr', '(igb0):53/udp', '<DNS>', '<DNS>', ''), (6, 'dynamic', 'any', '(igb0)', 'any', '')])


class TestConfigXml(unittest.TestCase):

    RED = ['<address>172.17.0.0/16</address>']
    PLC = ['<address>192.168.50.17</address>', '<port>502</port>']

    def test_extremos(self):
        for campos, espera in ((['<any></any>'], 'any'), (['<any/>'], 'any'), (['<network>lan</network>'], 'lan'), (self.RED, '172.17.0.0/16'),
                               (self.RED + ['<not></not>'], '!172.17.0.0/16'), (['<not></not>'] + self.RED, '!172.17.0.0/16'),
                               (['<network>(self)</network>'], '(self)'), ([], '?'), (['<address></address>'], '?'),
                               (['<not></not>'], '?'), (['<port>502</port>'], '?'), (['<address></address>', '<not></not>'], '?'),
                               (['<any></any>', '<not></not>'], 'any'), (['<not></not>', '<any></any>'], 'any')):
            for lado, regla in (('src', regla_xml(origen=campos)), ('dst', regla_xml(destino=campos))):
                self.assertEqual(modelo([*regla])['rules'][0][lado], espera, (lado, campos))

    def test_flotante(self):
        """Solo una regla flotante dice su sentido y si es quick; las demás son de entrada y quick."""
        flotante = '<floating>yes</floating>'
        for extra, espera in (([], ('in', True)), (['<direction>out</direction>'], ('in', True)), ([flotante], ('', False)),
                              ([flotante, '<direction>any</direction>'], ('', False)),
                              ([flotante, '<direction>in</direction>'], ('in', False)),
                              ([flotante, '<direction>out</direction>'], ('out', False)),
                              ([flotante, '<direction>out</direction>', '<quick>yes</quick>'], ('out', True))):
            r = modelo(regla_xml(extra=extra))['rules'][0]
            self.assertEqual((r['direction'], r['quick']), espera, extra)

    def test_apagada_no_se_carga_y_conserva_el_numero(self):
        reglas = regla_xml(nombre='A') + regla_xml(extra=['<disabled></disabled>'], nombre='B') + regla_xml(nombre='C')
        self.assertEqual([(r['line'], r['label']) for r in modelo(reglas)['rules']], [(1, 'USER_RULE: A'), (3, 'USER_RULE: C')])

    def test_protocolo_doble_se_conserva(self):
        self.assertEqual(modelo(regla_xml(protocolo='tcp/udp'))['rules'][0]['protocol'], 'tcp/udp')
        self.assertEqual(pf_redes.protocolos('tcp/udp'), ['tcp', 'udp'])

    def test_cortado_en_cada_linea(self):
        """Lo que un corte dejó a medias no se carga; lo demás queda igual que en el archivo entero."""
        nat = ['<rule>', '<source>', '<any></any>', '</source>', '<destination>', '<address>198.51.100.20</address>', '<port>8443</port>',
               '</destination>', '<protocol>tcp</protocol>', '<target>192.168.50.17</target>', '<local-port>443</local-port>',
               '<interface>wan</interface>', '</rule>']
        alias = ['<alias>', '<name>PLC</name>', '<type>host</type>', '<address>192.168.50.17 192.168.50.18</address>', '</alias>']
        lineas = config(regla_xml(self.RED, self.PLC, nombre='A') + regla_xml(self.RED, self.PLC, nombre='B'), nat, alias)
        entero = pf_lectura.modelo_xml(bloque('cat config.xml', lineas))
        self.assertEqual([len(entero[k]) for k in ('rules', 'nat', 'objects')], [2, 1, 1])
        for k in range(len(lineas)):
            x = pf_lectura.modelo_xml(bloque('cat config.xml', lineas[:k]))
            for que in ('rules', 'nat', 'objects'):
                self.assertEqual(x[que], entero[que][:len(x[que])], (k, que))

    def test_sin_una_linea_nunca_es_any(self):
        """Falte la línea que falte, un extremo es el suyo o '?': nunca any."""
        regla = regla_xml(self.RED, self.PLC)
        for k in range(1, len(regla)):
            for r in modelo(regla[:k] + regla[k + 1:])['rules']:
                self.assertIn(r['src'], ('172.17.0.0/16', '?'), regla[k])
                self.assertIn(r['dst'], ('192.168.50.17', '?'), regla[k])

    def test_nat(self):
        def pf(*extra):
            return ['<rule>', '<source>', '<any></any>', '</source>', '<destination>', '<address>198.51.100.20</address>',
                    '<port>8443</port>', '</destination>', '<protocol>tcp</protocol>', '<target>192.168.50.17</target>',
                    '<local-port>443</local-port>', '<interface>wan</interface>'] + list(extra) + ['</rule>']

        def uno(*extra):
            return ['<onetoone>', '<external>198.51.100.21</external>', '<interface>wan</interface>', '<source>',
                    '<address>192.168.50.40</address>', '</source>', '<destination>', '<any></any>', '</destination>'] + \
                list(extra) + ['</onetoone>']
        filas = modelo(nat=pf() + pf('<disabled></disabled>') + pf('<nordr></nordr>') + uno() + uno('<disabled></disabled>') +
                       uno('<nobinat></nobinat>'))['nat']
        self.assertEqual([(f['line'], f['type'], f['disabled']) for f in filas],
                         [(1, 'rdr', False), (2, 'rdr', True), (3, 'rdr', True), ('1:1 1', 'static', False), ('1:1 2', 'static', True),
                          ('1:1 3', 'static', True)])
        self.assertEqual([(f['mapped_if'], f['original'], f['translated'], f['internal_host']) for f in (filas[0], filas[3])],
                         [('wan', '198.51.100.20:8443/tcp', '192.168.50.17:443', '192.168.50.17'),
                          ('wan', '192.168.50.40', '198.51.100.21', '192.168.50.40')])

    def test_interfaces_por_identificador(self):
        self.assertEqual([(d['id'], d['if'], d['ipaddr']) for d in modelo()['interfaces']],
                         [('wan', 'igb0', '198.51.100.20'), ('lan', 'igb1', '172.17.1.1'), ('opt1', 'igb2', '192.168.50.1')])


class TestServiciosXml(unittest.TestCase):
    """D-104: apagado, vacío y no capturado son tres cosas."""

    def leer(self, servicios, fin=None, **k):
        lineas = config(servicios=servicios, **k)
        return pf_lectura.servicios_xml(bloque('cat config.xml', lineas[:fin]))

    def test_syslog(self):
        """Encendido con un servidor en cualquiera de las tres etiquetas."""
        for encendido in (True, False):
            for llenas in itertools.product((False, True), repeat=3):
                s = ['<syslog>'] + (['<enable></enable>'] if encendido else []) + [
                    '<%s>%s</%s>' % (t, '172.17.1.9%d' % i if si else '', t)
                    for i, (t, si) in enumerate(zip(pf_lectura.SYSLOG_XML, llenas))] + ['</syslog>']
                x = self.leer(s)['syslog']
                self.assertEqual((len(x['filas']), x['visto'], x['encendido']), (sum(llenas) if encendido else 0, True, encendido),
                                 (encendido, llenas))

    def test_snmp(self):
        comunidad = ['<rocommunity>[REDACTED:snmp]</rocommunity>']
        for cuerpo, filas, encendido in ((['<enable></enable>'] + comunidad, 1, True), (comunidad, 0, False), ([], 0, False),
                                         (['<enable></enable>'], 0, True)):   # encendido, pero sin comunidad que afirmar
            x = self.leer(['<snmpd>'] + cuerpo + ['</snmpd>'])['snmp']
            self.assertEqual((len(x['filas']), x['visto'], x['encendido']), (filas, True, encendido), cuerpo)
        self.assertNotIn('REDACTED', str(self.leer(['<snmpd>', '<enable></enable>'] + comunidad + ['</snmpd>'])['snmp']['filas']))

    def test_ausente_en_el_archivo_entero(self):
        x = self.leer([])
        self.assertEqual([(q, x[q]['filas'], x[q]['visto'], x[q]['encendido']) for q in ('syslog', 'snmp')],
                         [('syslog', [], True, False), ('snmp', [], True, False)])

    def test_no_capturado_no_es_apagado(self):
        """Cortado en cada línea antes del cierre de la sección: no se afirma que esté apagado."""
        s = ['<snmpd>', '<rocommunity>[REDACTED:snmp]</rocommunity>', '<enable></enable>', '</snmpd>'] + SERVICIOS
        lineas = config(servicios=s)
        for que, cierre in (('snmp', '</snmpd>'), ('syslog', '</syslog>')):
            for k in range(lineas.index(cierre) + 1):
                x = pf_lectura.servicios_xml(bloque('cat config.xml', lineas[:k]))[que]
                self.assertFalse(x['visto'], (que, k))
                self.assertIsNot(x['encendido'], False, (que, k))

    def test_grep(self):
        """Un grep deja la etiqueta suelta: cuenta, porque nada prueba que el servicio esté apagado."""
        x = pf_lectura.servicios_xml(bloque('grep -E "rocommunity|remoteserver|timeservers" /cf/conf/config.xml', [
            '\t\t<timeservers>0.pool.example</timeservers>', '\t\t<rocommunity>[REDACTED:snmp]</rocommunity>',
            '\t\t<remoteserver>172.17.1.90</remoteserver>', '\t\t<remoteserver2></remoteserver2>']))
        self.assertEqual([(q, len(x[q]['filas']), x[q]['visto'], x[q]['encendido']) for q in ('ntp', 'syslog', 'snmp')],
                         [('ntp', 1, False, None), ('syslog', 1, False, None), ('snmp', 1, False, None)])

    def test_hora(self):
        self.assertEqual(len(self.leer([])['ntp']['filas']), 1)
        self.assertEqual(self.leer([], hora='')['ntp']['filas'], [])
        self.assertEqual(self.leer(['<ntpd>', '<enable>disabled</enable>', '</ntpd>'])['ntp']['filas'], [])


# =============================================================================
# politicas.pf_redes
# =============================================================================

class TestRedes(unittest.TestCase):

    def test_formas(self):
        dev = equipo(secundarias=['192.168.51.1/24'])
        lan, ctrl = ['172.17.1.0/24'], ['192.168.50.0/24', '192.168.51.0/24']
        for texto, espera in (('any', ['any']), ('0.0.0.0/0', ['any']), ('192.168.50.17', ['192.168.50.17/32']),
                              ('192.168.50.17/24', ctrl[:1]), ('lan', lan), ('LAN', lan), ('CORP', lan), ('igb1', lan),
                              ('(igb1:network)', lan), ('igb1:network', lan), ('(igb1:network:0)', lan), ('opt1', ctrl), ('CTRL', ctrl),
                              ('(igb2:network)', ctrl), ('(self:network)', ctrl + ['198.51.100.16/28'] + lan),
                              ('{ 10.0.0.1, 10.0.0.2 }', ['10.0.0.1/32', '10.0.0.2/32']), ('10.0.0.1-10.0.0.2', ['10.0.0.1/32', '10.0.0.2/32']),
                              ('{ 10.0.0.1, 2001:db8::1 }', ['10.0.0.1/32'])):
            self.assertEqual(sorted(pf_redes.redes(dev, texto)), sorted(espera), texto)

    def test_lo_que_no_se_resuelve_se_nombra(self):
        dev = equipo([('alias host', 'VACIO', []), ('alias host', 'DNS', ['plc.lab.example']), ('alias port', 'P', ['502'])])
        for texto in ('', '?', 'NADIE', '<NADIE>', '!<NADIE>', '(igb9:network)', 'igb9', '(igb0:peer)', 'no-route', '2001:db8::1',
                      'VACIO', '<VACIO>', 'DNS', '!DNS', 'P', '!any', '300.1.1.1', '10.0.0.9-10.0.0.1', '{ }'):
            for t in (texto, '{ %s }' % texto if texto and '{' not in texto else texto):
                got = pf_redes.redes(dev, t)
                self.assertTrue(got and all(n.startswith('?') for n in got), (t, got))

    def test_propio_equipo(self):
        """D-94: el cortafuegos no es ninguna de las redes de sus interfaces."""
        dev = equipo(secundarias=['192.168.51.1/24'], vip=['192.168.50.3'])
        for texto in ('self', '(self)', '(self:0)', '(igb2)', '(igb2:0)', '(igb9)', 'wanip', 'lanip', 'opt1ip', '192.168.50.1',
                      '192.168.51.1', '192.168.50.3', '198.51.100.20', '{ (self), 192.168.50.1 }'):
            self.assertEqual(pf_redes.redes(dev, texto), ['self'], texto)
        fuera = pf_redes.redes(dev, '!(self)')
        self.assertFalse(any(cubre(fuera, ip) for ip in ('192.168.50.1', '192.168.51.1', '192.168.50.3', '172.17.1.1')))
        self.assertTrue(cubre(fuera, '192.168.50.17'))

    def test_alias_anidados_y_ciclos(self):
        for n in (1, 2, 3, 7):   # cada uno contiene al siguiente y el último al primero
            objs = [('alias host', 'A%d' % i, ['10.0.%d.0/24' % i, 'A%d' % ((i + 1) % n)]) for i in range(n)]
            for i in range(n):
                self.assertEqual(sorted(pf_redes.redes(equipo(objs), 'A%d' % i)), ['10.0.%d.0/24' % k for k in range(n)])
            puertos = [('alias port', 'P%d' % i, [str(500 + i), 'P%d' % ((i + 1) % n)]) for i in range(n)]
            self.assertEqual(sorted(pf_redes.puertos(equipo(puertos), 'P0')), [str(500 + k) for k in range(n)])

    def test_tabla_gana_al_alias_y_a_medias_no_basta(self):
        alias, tabla = ('alias host', 'PLC', ['plc.lab.example', '192.168.50.18']), ('pf table', 'PLC', ['192.168.50.17'])
        parcial = ('pf table*', 'PLC', ['192.168.50.17'])
        for objs, espera in (([alias, tabla], ['192.168.50.17/32']), ([alias], ['192.168.50.18/32', '?plc.lab.example']),
                             ([parcial], ['192.168.50.17/32', '?<PLC>']), ([parcial, tabla], ['192.168.50.17/32']),
                             ([alias, parcial], ['192.168.50.17/32', '192.168.50.18/32', '?<PLC>', '?plc.lab.example'])):
            for orden in itertools.permutations(objs):   # el orden de los archivos no cambia nada
                for texto in ('<PLC>', 'PLC'):
                    self.assertEqual(sorted(pf_redes.redes(equipo(orden), texto)), espera, (orden, texto))

    def test_dos_copias_de_una_tabla(self):
        a, b = ('pf table', 'T', ['10.0.0.2', '10.0.0.1']), ('pf table', 'T', ['10.0.0.3', '10.0.0.1'])
        self.assertEqual(pf_redes.redes(equipo([a, b]), '<T>'), pf_redes.redes(equipo([b, a]), '<T>'))
        self.assertEqual(len(pf_redes.redes(equipo([a, b]), '<T>')), 3)

    def test_excepcion_dentro_de_una_tabla(self):
        """'!red' en una tabla: gana la red más específica, como en pf."""
        azar = random.Random(10)
        for _i in range(60):
            miembros = {}
            for _j in range(azar.randint(1, 8)):
                largo = azar.choice((8, 12, 16, 20, 24, 28, 32))   # y a veces, otra máscara de una que ya está
                base = azar.choice(list(miembros)).network_address if miembros and azar.random() < 0.5 else \
                    0x0A000000 | azar.getrandbits(24)
                miembros[ipaddress.ip_network((int(base), largo), strict=False)] = azar.random() < 0.4
            dev = equipo([('pf table', 'T', [('!' if no else '') + str(n) for n, no in miembros.items()])])
            nets = pf_redes.redes(dev, '<T>')
            for net in miembros:
                for ip in (net.network_address, net.broadcast_address, net.network_address + net.num_addresses // 2,
                           ipaddress.ip_address(0x0A000000 | azar.getrandbits(24))):
                    mejores = sorted((n.prefixlen, not no) for n, no in miembros.items() if ip in n)
                    self.assertEqual(cubre(nets, ip), bool(mejores and mejores[-1][1]), (miembros, ip))

    def test_negacion_es_el_complemento(self):
        azar = random.Random(11)
        for _i in range(40):
            nets = [ipaddress.ip_network((azar.getrandbits(32), azar.choice((4, 8, 16, 24, 32))), strict=False) for _j in range(5)]
            fuera = pf_redes.redes(equipo([('alias network', 'X', [str(n) for n in nets])]), '!X')
            for ip in [ipaddress.ip_address(azar.getrandbits(32)) for _j in range(20)] + [n.network_address for n in nets]:
                self.assertEqual(cubre(fuera, ip), not any(ip in n for n in nets), (nets, ip))

    def test_tabla_enorme_negada(self):
        """Más redes de las que se pueden revisar: se dice que no se sabe, sin tardar."""
        dev = equipo([('pf table', 'T', ['10.%d.%d.1' % (i // 250, i % 250) for i in range(10000)])])
        t0 = time.time()
        ext = pf_redes.Extremos(dev)
        for _i in range(50):
            self.assertEqual(ext.redes('!<T>'), ['?!<T>'])
            self.assertEqual(len(ext.redes('<T>')), 10000)
        self.assertLess(time.time() - t0, 5)


class TestPuertos(unittest.TestCase):

    OPERADORES = {'!= %d': lambda p, n: p != n, '< %d': lambda p, n: p < n, '<= %d': lambda p, n: p <= n,
                  '> %d': lambda p, n: p > n, '>= %d': lambda p, n: p >= n, '%d': lambda p, n: p == n, '= %d': lambda p, n: p == n,
                  '%d:2000': lambda p, n: n <= p <= 2000, '%d-2000': lambda p, n: n <= p <= 2000,
                  '%d><2000': lambda p, n: n < p < 2000, '%d<>2000': lambda p, n: p < n or p > 2000}

    def test_operadores(self):
        dev = equipo()
        for forma, regla in self.OPERADORES.items():
            for n in (0, 1, 443, 1024, 1999, 65535):
                got = pf_redes.puertos(dev, forma % n)
                quiere = set(p for p in range(65536) if regla(p, n))
                if not quiere:
                    self.assertTrue(got[0].startswith('?'), (forma, n, got))
                    continue
                tiene = set()
                for x in got:
                    a, _, b = x.partition('-')
                    tiene.update(range(int(a), int(b or a) + 1))
                self.assertEqual(tiene, quiere, (forma, n))

    def test_nombres(self):
        dev = equipo()
        for name, n in pf_redes.PF_SERVICES.items():
            self.assertEqual(name, name.lower())
            self.assertTrue(0 < n < 65536)
            for t in (name, name.upper()):
                self.assertEqual(pf_redes.puertos(dev, t), [str(n)])
        for name, n in (('iso-tsap', 102), ('asa-appl-proto', 502), ('mbap', 502), ('EtherNet-IP-2', 44818), ('EtherNet/IP-1', 2222),
                        ('bacnet', 47808), ('opcua-tcp', 4840), ('iec-104', 2404)):
            self.assertEqual(pf_redes.puertos(dev, name), [str(n)], name)
            self.assertIn(n, [p for _x, p, _n in INDUSTRIAL_PORTS])
        for name, n in (('telnet', 23), ('ftp', 21), ('shell', 514), ('login', 513)):
            self.assertEqual(pf_redes.puertos(dev, name), [str(n)], name)
            self.assertIn(n, [p for _x, p, _n in INSECURE_PORTS])

    # Los nombres que ya resolvía el prototipo
    CONOCIDOS = {
        'iso-tsap': 102, 'asa-appl-proto': 502, 'mbap': 502, 'shell': 514, 'login': 513, 'exec': 512, 'rfb': 5900,
        'vnc-server': 5900, 'EtherNet-IP-1': 2222, 'EtherNet-IP-2': 44818, 'EtherNet/IP-1': 2222, 'EtherNet/IP-2': 44818,
        'opcua-tcp': 4840, 'bacnet': 47808, 'iec-104': 2404, 'ms-sql-s': 1433, 'ms-sql-m': 1434, 'mysql': 3306,
        'postgresql': 5432, 'epmap': 135, 'loc-srv': 135, 'imap': 143, 'imaps': 993, 'pop3s': 995, 'smtps': 465,
        'submission': 587, 'ipsec-nat-t': 4500, 'sae-urn': 4500, 'openvpn': 1194, 'x11': 6000, 'mdns': 5353, 'http-alt': 8080,
        'https-alt': 8443, 'pcsync-https': 8443, 'router': 520, 'printer': 515, 'svrloc': 427, 'l2f': 1701, 'kerberos-sec': 88,
        'squid': 3128, 'fcp-addr-srvr1': 5500, 'wsman': 5985, 'wsmans': 5986}

    def test_no_se_pierde_ningun_nombre(self):
        dev = equipo()
        for name, n in self.CONOCIDOS.items():
            self.assertEqual(pf_redes.puertos(dev, name), [str(n)], name)
        for name, n in PORT_NAMES.items():   # los de Cisco valen, salvo los que FreeBSD da a otro puerto
            self.assertEqual(pf_redes.puertos(dev, name), [str(pf_redes.PF_SERVICES.get(name, n))], name)
            self.assertNotEqual(pf_redes.PF_SERVICES.get(name), n, name + ': ya está en PORT_NAMES')
        self.assertEqual([pf_redes.puertos(dev, t) for t in ('radius', 'radius-acct')], [['1812'], ['1813']])

    def test_cada_puerto_que_se_busca_tiene_nombre(self):
        con_nombre = set(PORT_NAMES.values()) | set(pf_redes.PF_SERVICES.values())
        for proto, n, que in INDUSTRIAL_PORTS + INSECURE_PORTS + [INSECURE_HTTP]:
            self.assertIn(n, con_nombre, (proto, que))

    def test_alias_y_desconocidos(self):
        dev = equipo([('alias port', 'IND', ['502', '8000:8010', 'https']), ('alias host', 'PLC', ['192.168.50.17'])])
        self.assertEqual(pf_redes.puertos(dev, 'IND'), ['502', '8000-8010', '443'])
        self.assertEqual(pf_redes.puertos(dev, '{ 80, IND }'), ['80', '502', '8000-8010', '443'])
        self.assertEqual([pf_redes.puertos(dev, t) for t in ('', 'any')], [[''], ['']])
        for t in ('nadie', '?', '70000', '!= nadie', '22:nadie', 'PLC', '< 0'):
            self.assertTrue(pf_redes.puertos(dev, t)[0].startswith('?'), t)


class TestCombinaciones(unittest.TestCase):
    """D-156."""

    def test_hasta_el_tope_todas(self):
        listas = [['tcp', 'udp'], ['a%d' % i for i in range(8)], ['b%d' % i for i in range(8)], ['', '53'], ['502', '23']]
        filas, tope = pf_redes.combinaciones(*listas)
        self.assertEqual((len(filas), tope), (512, False))
        self.assertEqual(set(filas), set(itertools.product(*listas)))

    def test_pasado_el_tope_cada_valor_una_vez(self):
        for n_src, n_dst, n_port in ((513, 1, 1), (1, 513, 1), (1, 1, 257), (40, 60, 10), (3, 200, 30), (200, 2, 9)):
            listas = [['tcp', 'udp'], ['10.0.%d.%d/32' % divmod(i, 250) for i in range(n_src)] + ['?X', 'any'],
                      ['10.1.%d.%d/32' % divmod(i, 250) for i in range(n_dst)] + ['any'], ['', '53'],
                      [str(500 + i) for i in range(n_port)] + ['']]
            filas, tope = pf_redes.combinaciones(*listas)
            self.assertTrue(tope)
            self.assertLessEqual(len(filas), max(512, max(n_src, n_dst) + 2, 2 * (n_port + 1)))
            for k, lista in enumerate(listas):
                self.assertEqual(set(f[k] for f in filas), set(lista))
            self.assertEqual(set((f[0], f[4]) for f in filas), set(itertools.product(listas[0], listas[4])))
            self.assertEqual(filas[0][1:3] + filas[0][4:], ('any', 'any', ''))   # si es any-any, la primera lo dice

    def test_tamano(self):
        """100 reglas de alias de 40x60x10: menos de 5 s y 200 MB."""
        dev = equipo([('alias host', 'O', ['10.1.0.%d' % i for i in range(40)]), ('alias host', 'D', ['10.2.0.%d' % i for i in range(60)]),
                      ('alias port', 'P', [str(500 + i) for i in range(10)])])
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        t0 = time.time()
        ext = pf_redes.Extremos(dev)
        salidas = [pf_redes.combinaciones(['tcp'], ext.redes('O'), ext.redes('D'), ext.puertos(''), ext.puertos('P'))
                   for _i in range(100)]
        self.assertLess(time.time() - t0, 5)
        self.assertLess(tracemalloc.get_traced_memory()[1], 200 * 1024 * 1024)
        self.assertEqual(set((len(f), t) for f, t in salidas), {(60, True)})


class TestTablasQueFaltan(unittest.TestCase):

    def test_solo_las_de_reglas_de_usuario_sin_miembros(self):
        dev = equipo([('pf table', 'HAY', ['10.0.0.1']), ('pf table*', 'MEDIA', ['10.0.0.1']), ('alias host', 'ESTA', ['10.0.0.1']),
                      ('alias host', 'DNS', ['plc.lab.example']), ('alias host', 'SEIS', ['2001:db8::1'])])
        dev.pf_rules = pf_lectura.leer_reglas(bloque('pfctl -sr', [
            'block drop in quick from <bogons> to any label "block bogon"'] + [REGLA % ('<%s>' % t, '! <FALTA>', '502', t)
                                                                            for t in ('HAY', 'MEDIA', 'ESTA', 'DNS', 'SEIS', 'OTRA')]))
        self.assertEqual(pf_redes.tablas_que_faltan(dev), ['FALTA', 'MEDIA', 'DNS', 'OTRA'])


# =============================================================================
# parsers.nat_edgeos
# =============================================================================

def nat(texto):
    lineas = [re.sub(r"['\"]", '', t).split() for t in texto.strip().split('\n')]
    return nat_edgeos.reglas_nat([(p, 't.txt:%d' % i) for i, p in enumerate(lineas) if nat_edgeos.es_nat(p)])


def corto(f):
    return f['line'], f['type'], f['mapped_if'], f['original'], f['translated'], f['internal_host'], f['disabled']


class TestNatEdgeos(unittest.TestCase):

    PF = """port-forward auto-firewall enable
port-forward lan-interface eth2
port-forward rule 1 description HMI
port-forward rule 1 forward-to address 192.168.50.17
port-forward rule 1 forward-to port 5900
port-forward rule 1 original-port 5901
port-forward rule 1 protocol tcp
port-forward wan-interface eth0"""
    CASOS = (
        (PF, ('port-forward 1', 'rdr', 'eth0', 'eth0:5901/tcp', '192.168.50.17:5900', '192.168.50.17', False)),
        ("""service nat rule 1 destination port 8443
service nat rule 1 inbound-interface eth0
service nat rule 1 inside-address address 192.168.50.17
service nat rule 1 inside-address port 443
service nat rule 1 protocol tcp
service nat rule 1 type destination""", (1, 'rdr', 'eth0', 'eth0:8443/tcp', '192.168.50.17:443', '192.168.50.17', False)),
        ("""service nat rule 5010 outbound-interface eth0
service nat rule 5010 type masquerade""", (5010, 'dynamic', 'eth0', 'any', 'interface', '', False)),
        ("""nat destination rule 10 destination address '198.51.100.41'
nat destination rule 10 destination port '8443'
nat destination rule 10 inbound-interface 'eth0'
nat destination rule 10 protocol 'tcp'
nat destination rule 10 translation address '192.168.50.17'
nat destination rule 10 translation port '443'""",
         (10, 'rdr', 'eth0', '198.51.100.41:8443/tcp', '192.168.50.17:443', '192.168.50.17', False)),
        ("""nat static rule 5 destination address 198.51.100.42
nat static rule 5 inbound-interface eth0
nat static rule 5 translation address 192.168.50.40""",
         (5, 'static', 'eth0', '192.168.50.40', '198.51.100.42', '192.168.50.40', False)),
        ("""nat source rule 100 outbound-interface name 'eth0'
nat source rule 100 source address '192.168.50.0/24'
nat source rule 100 translation address 'masquerade'""", (100, 'dynamic', 'eth0', '192.168.50.0/24', 'masquerade', '', False)))

    def test_cada_clase_en_cualquier_orden(self):
        for texto, espera in self.CASOS:
            lineas = texto.split('\n')
            for orden in (lineas, lineas[::-1], lineas[1:] + lineas[:1]):
                self.assertEqual([corto(f) for f in nat('\n'.join(orden))], [espera], orden)

    def test_apagada_en_cada_clase(self):
        for texto, espera in self.CASOS:
            prefijo = re.search(r'^(.*rule \d+) ', texto, re.M).group(1)
            self.assertEqual([corto(f) for f in nat(prefijo + ' disable\n' + texto)], [espera[:-1] + (True,)])

    def test_sin_una_linea_todo_es_texto(self):
        """Falte la línea que falte, ningún campo es None y nada se convierte en any."""
        for texto, espera in self.CASOS:
            lineas = texto.split('\n')
            for k in range(len(lineas)):
                for f in nat('\n'.join(lineas[:k] + lineas[k + 1:])):
                    self.assertNotIn(None, f.values(), lineas[k])
                    self.assertIn(f['internal_host'], ('', espera[5]))
                    if espera[3] != 'any' and 'source address' not in lineas[k]:
                        self.assertNotEqual(f['original'], 'any', lineas[k])

    def test_grupo_y_exclusion(self):
        g = nat('service nat rule 5000 source group address-group PLANTA\nservice nat rule 5000 type masquerade\n'
                'service nat rule 5000 outbound-interface eth0')
        self.assertEqual(g[0]['original'], 'PLANTA')
        x = nat('nat destination rule 1 exclude\nnat destination rule 1 inbound-interface eth0\n'
                'nat destination rule 1 destination address 198.51.100.41')
        self.assertEqual((x[0]['type'], x[0]['internal_host']), ('exclude', ''))

    def test_lo_que_no_es_nat(self):
        for t in ('nat cgnat rule 1 x', 'service ssh port 22', 'nat', 'nat source', 'firewall name X rule 1 action accept', ''):
            self.assertFalse(nat_edgeos.es_nat(t.split()), t)


# =============================================================================
# DE PUNTA A PUNTA
# =============================================================================

@unittest.skipUnless(ENGANCHADO, 'los archivos grandes aún no llaman a estos módulos (enganche de P-10)')
class TestDePuntaAPunta(unittest.TestCase):

    ZONAS = 'device,interface_or_zone,domain\n*,igb0,EXTERNAL\n*,igb1,IT\n*,igb2,OT\n*,WAN,EXTERNAL\n*,CORP,IT\n*,CTRL,OT\n' \
        '*,wan,EXTERNAL\n*,lan,IT\n*,opt1,OT\n*,eth0,EXTERNAL\n*,eth2,OT\n'
    PS = '[2.6.0-RELEASE][admin@pf-lab.lab.example]/root: '
    IFC = [PS + 'ifconfig -a']
    for _n, _d, _ip in (('igb0', 'WAN', '198.51.100.20'), ('igb1', 'CORP', '172.17.1.1'), ('igb2', 'CTRL', '192.168.50.1')):
        IFC += ['%s: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500' % _n, '\tdescription: ' + _d,
                '\tinet %s netmask 0xffffff00 broadcast %s' % (_ip, _ip.rsplit('.', 1)[0] + '.255'), '\tstatus: active']

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_p10_')
        self.addCleanup(shutil.rmtree, self.work, True)

    def corrida(self, nombre, lineas):
        entrada = os.path.join(self.work, 'in')
        shutil.rmtree(entrada, ignore_errors=True)
        os.makedirs(entrada)
        zonas = os.path.join(self.work, 'zones_map.csv')
        for ruta, texto in ((os.path.join(entrada, nombre), '\n'.join(lineas) + '\n'), (zonas, self.ZONAS)):
            with open(ruta, 'w', encoding='utf-8', newline='') as fh:
                fh.write(texto)
        return N.run_pipeline(N.Options([entrada], os.path.join(self.work, 'out'), zones=zonas, quiet=True, overwrite=True,
                                        run_time=N.SELFTEST_RUN_TIME))

    def xml(self, *a, **k):
        return self.corrida('config-pf-lab.xml', config(*a, **k))

    def pfctl(self, *lineas):
        return self.corrida('pf.txt', self.IFC + list(lineas) + [self.PS])

    def checks(self, run, *cuales):
        return [(f['check'], f['object']) for f in run.tables['finding_items'] if f['check'] in cuales]

    def reglas_con(self, run, check):
        return sorted(o.replace('USER_RULE: ', '') for _c, o in self.checks(run, check))

    def test_config_xml(self):
        """Cada regla, con su nombre, en una sola configuración: cuáles abren Modbus hacia la planta."""
        lan, p502 = ['<network>lan</network>'], ['<port>502</port>']
        plc, planta = ['<address>192.168.50.17</address>'], ['<address>192.168.50.0/24</address>']
        si = [('alias', ['<address>PLC</address>'] + p502, 'tcp', ()), ('puerto', plc + ['<port>IND</port>'], 'tcp', ()),
              ('opt1', ['<network>opt1</network>'] + p502, 'tcp', ()), ('doble', plc + p502, 'tcp/udp', ())]
        no = [('apagada', plc + p502, 'tcp', ['<disabled></disabled>']), ('negada', planta + p502 + ['<not></not>'], 'tcp', ())]
        # D-94: administrar el cortafuegos no es entrar a la planta, aunque tenga una dirección en ella
        no += [('propio %d' % i, [d] + p502, 'tcp', ()) for i, d in enumerate((
            '<network>(self)</network>', '<network>wanip</network>', '<network>opt1ip</network>', '<address>192.168.50.1</address>'))]
        alias = ['<alias>', '<name>PLC</name>', '<type>host</type>', '<address>192.168.50.17</address>', '</alias>', '<alias>',
                 '<name>IND</name>', '<type>port</type>', '<address>502 44818</address>', '</alias>']
        reglas = [x for nombre, destino, proto, extra in si + no for x in regla_xml(lan, destino, proto, extra, nombre)]
        run = self.xml(reglas, alias=alias)
        self.assertEqual(self.reglas_con(run, 'FW-10'), sorted(x[0] for x in si))
        for f in run.tables['finding_items']:
            self.assertFalse('propio' in f['object'] and 'OT' in f['description'], f)

    def test_pfctl(self):
        casos = (('nombre', '192.168.50.17', 'iso-tsap'), ('tabla', '<PLC:1>', '502'), ('interfaz', '(igb2:network:1)', 'asa-appl-proto'))
        lineas = [self.PS + 'pfctl -vvsr']
        for i, (nombre, destino, puerto) in enumerate(casos):
            lineas += ['@%d %s' % (i, REGLA % ('172.17.1.0/24', destino, puerto, nombre)), CONTADOR[0] % 0]
        lineas += ['@9 ' + REGLA % ('172.17.1.0/24', '<FALTA:3>', '502', 'falta'), self.PS + 'pfctl -t PLC -T show', '   192.168.50.17']
        run = self.pfctl(*lineas)
        self.assertEqual(self.reglas_con(run, 'FW-10'), sorted(c[0] for c in casos))
        self.assertEqual([c for c, _p in comandos_faltantes._missing_object_commands(run.registry['pf-lab'])], ['pfctl -t FALTA -T show'])

    def test_any_con_not_sigue_siendo_any(self):
        any_, no = ['<any></any>'], ['<any></any>', '<not></not>']
        run = self.xml(regla_xml(any_, any_, '', (), 'control') + regla_xml(no, any_, '', (), 'origen') +
                       regla_xml(any_, no, '', (), 'destino'))
        self.assertEqual(self.reglas_con(run, 'FW-01'), ['control', 'destino', 'origen'])

    def test_pfctl_que_no_contesta(self):
        """Un error no cuenta como leído: ni tabla vacía ni «sin reglas»; las tablas se vuelven a pedir."""
        pedir = ['pfctl -t T%d -T show' % i for i in range(len(TestFormas.ERRORES))]
        lineas = [self.PS + 'pfctl -sr'] + [REGLA % ('172.17.1.0/24', '<T%d>' % i, '502', 'x') for i in range(len(pedir))]
        for cmd, error in zip(pedir, TestFormas.ERRORES):
            lineas += [self.PS + cmd, error]
        run = self.pfctl(*(lineas + [self.PS + 'pfctl -vvsn', TestFormas.ERRORES[1]]))
        estados = dict((c['command'], c['status']) for c in run.tables['commands'])
        self.assertEqual(estados['pfctl -sr'], 'parsed')
        self.assertEqual(set(estados[c] for c in pedir + ['pfctl -vvsn']), {'no_records'})
        dev = run.registry['pf-lab']
        self.assertEqual([o for o in dev.objects if o['kind'] == 'pf table'], [])
        self.assertEqual([c for c, _p in comandos_faltantes._missing_object_commands(dev)], pedir)
        dev = self.pfctl(self.PS + 'pfctl -sr', TestFormas.ERRORES[1]).registry['pf-lab']
        self.assertFalse(dev.flags & {'pf_rules', 'pf_rules_full'})

    def test_servicios(self):
        """D-104, con MG-04 (SNMP v1/v2c) y MG-06 (sin servidor de registro)."""
        snmp = ['<snmpd>', '<rocommunity>public</rocommunity>', '</snmpd>']
        run = self.xml(servicios=snmp + ['<syslog>', '<enable></enable>', '<remoteserver2>172.17.1.90</remoteserver2>', '</syslog>'])
        self.assertEqual(self.checks(run, 'MG-04', 'MG-06'), [])
        run = self.xml(servicios=snmp[:2] + ['<enable></enable>', '</snmpd>', '<syslog>', '<remoteserver>172.17.1.90</remoteserver>', '</syslog>'])
        self.assertEqual(sorted(c for c, _o in self.checks(run, 'MG-04', 'MG-06')), ['MG-04', 'MG-06'])

    def test_nat_de_edgeos(self):
        run = self.corrida('erx.txt', ['admin@erx-lab:~$ show configuration commands'] + ['set ' + t for t in [
            'interfaces ethernet eth0 address 198.51.100.40/28', 'interfaces ethernet eth2 address 192.168.50.1/24',
            'system host-name erx-lab'] + TestNatEdgeos.PF.split('\n')] + ['admin@erx-lab:~$ '])
        self.assertEqual([o for _c, o in self.checks(run, 'FW-07')], ['edgeos port-forward 1'])


if __name__ == '__main__':
    unittest.main()
