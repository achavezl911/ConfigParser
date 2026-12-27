# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-15, COR-15, R-08): acceso remoto a OT (FW-13 y FL-06) y salida desde OT (FW-14 y FL-07). Solo
muestras sintéticas."""

import collections
import copy
import csv
import io
import itertools
import os
import re
import shutil
import tempfile
import types
import unittest
from ipaddress import IPv4Network as Red, IPv6Network as Red6
from unittest import mock

from tests.acp import test_fase2 as ACP
from tests.netcap.test_v150 import N
from tests.netcap.test_v180_dominios import _Mapas
from netcap import constantes
from netcap.politicas import vistas
from netcap.verificaciones import acceso_ot as A
from netcap.verificaciones import motor
from motor.netcap import constantes as constantes_acp            # tests.acp carga el motor como paquete: son otros módulos
from motor.netcap.verificaciones import acceso_ot as acceso_acp, motor as motor_acp

FW, FTD, PF = 'lab-fw-95', 'lab-ftd-95', 'lab-pf-95'
ZONAS = ('*,INSIDE_IT,IT', '*,OT_NET,OT', '*,outside,EXTERNAL', '*,DMZ_OT,OT-DMZ', '*,PROV,THIRD-PARTY', '*,LAB,MGMT')
REDES = ('10.1.0.0/16,IT', '10.2.0.0/16,OT', '10.3.0.0/16,OT-DMZ', '10.4.0.0/16,THIRD-PARTY', '203.0.113.0/24,EXTERNAL')
IFACES = (('outside', '203.0.113.2'), ('INSIDE_IT', '10.1.0.1'), ('OT_NET', '10.2.0.1'), ('DMZ_OT', '10.3.0.1'),
          ('PROV', '10.4.0.1'))
APLICADAS = ('access-group IT_IN in interface INSIDE_IT', 'access-group OT_IN in interface OT_NET',
             'access-group OUT_IN in interface outside', 'access-group PROV_IN in interface PROV',
             'access-group DMZ_IN in interface DMZ_OT')
IT, OT, PLC = '10.1.0.0 255.255.255.0', '10.2.0.0 255.255.255.0', 'host 10.2.0.10'
SI = ('yes', 'evaluated')
SIN_EVENTOS = ('no', 'no FMC connection events for the device')
CUALQUIERA = 'permits any service from %s to OT, including remote access and industrial ports.'
REMOTOS = {22: 'ssh', 135: 'msrpc', 3389: 'rdp', 5985: 'winrm', 5986: 'winrm-https'}          # los que solo ve FW-13
DE_FW04 = {23: 'telnet', 139: 'netbios-ssn', 445: 'smb', 5900: 'vnc'}
PUERTOS = dict(list(REMOTOS.items()) + list(DE_FW04.items()))

ENGANCHADO = issubclass(motor.CheckEngine, A.AccesoOT)
# Las dos lecturas de una regla llegan con COR-6: hasta entonces, lo ilegible no se distingue y estas pruebas se omiten solas
DOS_LECTURAS = 'wide' in vistas._new_view(types.SimpleNamespace(device_id='', platform=''), '', '', '', '', '')
try:
    from netcap.fuentes import UNA_COPIA   # COR-5: de dos capturas de lo mismo vale una entera
except ImportError:
    UNA_COPIA = ()
con_una_copia = unittest.skipUnless(UNA_COPIA, 'the choice between two captures of the same thing is not in fuentes yet')
con_dos_lecturas = unittest.skipUnless(DOS_LECTURAS, 'the two readings of a rule are not in politicas.vistas yet')


def parcial(*reglas, por=A.SIN_RESOLVER):
    return ('no', 'partly evaluated: %d %s %s: %s' % (len(reglas), 'rule' if len(reglas) == 1 else 'rules', por, ', '.join(reglas)))


def sin_abiertas(cobertura):
    """La cobertura sin la nota de las reglas abiertas (rc2), que se prueba en test_rc2."""
    return cobertura and (cobertura[0], re.split(r'; \d+ rules? permits? every port ', cobertura[1])[0])


def _con_enganche(mod_motor, acceso):
    """CheckEngine como queda con el enganche: las dos llamadas van detrás de firewall y de flows."""
    base = mod_motor.CheckEngine
    if ENGANCHADO:
        return base

    class Motor(base, acceso.AccesoOT):   # si ya trae Eventos (P-12), manda su cover_events

        def firewall(self, dev, views):
            base.firewall(self, dev, views)
            self.ot_access(dev, views)

        def flows(self, did, rows, names, captured, *a, **k):
            base.flows(self, did, rows, names, captured, *a, **k)
            self.flows_ot(did, rows, captured)

    return Motor


Motor = _con_enganche(motor, A)


def con_catalogo(prueba, mod_motor=motor, clase=Motor, catalogo=constantes.CHECKS):
    """Antes del enganche, pone el motor y las cuatro entradas del catálogo mientras dura la prueba."""
    for p in () if ENGANCHADO else (mock.patch.object(mod_motor, 'CheckEngine', clase), mock.patch.dict(catalogo, A.CATALOGO)):
        p.start()
        prueba.addCleanup(p.stop)


# =============================================================================
# LAS CONDICIONES, SOBRE VISTAS Y EVENTOS ARMADOS A MANO
# =============================================================================

def ace(proto=None, dst=vistas.ANY, dport=vistas.FULL_PORTS, sport=vistas.FULL_PORTS, dst_if='', condition=''):
    return types.SimpleNamespace(proto=proto, src=vistas.ANY, dst=dst, sport=sport, dport=dport, src_if='', dst_if=dst_if,
                                 condition=condition, conditional=bool(condition))


def vista(*aces, src=('IT',), dst=('OT',), nombre='R1', **k):
    v = {'object': nombre, 'name': nombre, 'category': 'user', 'is_permit': True, 'any_any_ip': False, 'aces': list(aces),
         'src_domains': set(src), 'dst_domains': set(dst), 'domain_sources': set(), 'src_zones': [], 'dst_zones': ['z'],
         'services': sorted(set((a.proto,) + a.dport for a in aces if a.proto in ('tcp', 'udp') and
                                a.dport not in ('unknown', vistas.FULL_PORTS))), 'acl_rows': [], 'ref': 'a.txt:1'}
    v.update(k)
    return v


def equipo(*ips, plataforma='cisco_asa', **campos):
    ifaces = dict(('if%d' % i, dict({'ipv4': ip, 'standby_ip': '', 'secondary': [], 'vip': []}, **campos))
                  for i, ip in enumerate(ips))
    return types.SimpleNamespace(device_id=FW, platform=plataforma, ifaces=ifaces)


class _Unidad(unittest.TestCase):

    def setUp(self):
        con_catalogo(self)

    def reglas(self, *views, dev=None):
        eng = Motor(types.SimpleNamespace())
        eng.ot_access(dev or equipo(), list(views))
        self.assertEqual([c['check'] for c in eng.coverage], ['FW-13', 'FW-14'])
        self.hallazgos = eng.findings
        return (dict((c['check'], sin_abiertas((c['evaluated'], c['reason']))) for c in eng.coverage),
                [(f['check'], f['severity'], f['description']) for f in eng.findings])

    def eventos(self, *rows, captured=True, perdidas=0):
        eng = Motor(types.SimpleNamespace(fmc_lost_rows=perdidas))
        eng.flows_ot(FTD, list(rows), captured)
        self.hallazgos = eng.findings
        return (dict((c['check'], (c['evaluated'], c['reason'])) for c in eng.coverage),
                [(f['check'], f['severity'], f['object'], f['description']) for f in eng.findings])


class TestCatalogo(unittest.TestCase):

    def test_titulos(self):
        for check, titulo in (('FW-13', 'Remote access permitted directly to OT'),
                              ('FW-14', 'Direct outbound access permitted from OT'),
                              ('FL-06', 'Permitted remote access flow directly to OT'),
                              ('FL-07', 'Permitted outbound flow from OT')):
            for catalogo in ([N.CHECKS] if ENGANCHADO else []) + [getattr(A, 'CATALOGO', N.CHECKS)]:
                self.assertEqual(catalogo[check], (titulo, 'use an intermediate zone (OT-DMZ)', 'presence'))
        self.assertEqual(sorted(x[1] for x in A.REMOTE_ACCESS_PORTS), sorted(list(REMOTOS) + list(DE_FW04)))
        self.assertEqual(set(x[0] for x in A.REMOTE_ACCESS_PORTS), {'tcp'})


class TestCondiciones(_Unidad):

    def test_todos_los_pares_de_dominios(self):
        """Cada par de dominios, con ip y con RDP: solo IT, EXTERNAL y THIRD-PARTY hacia OT, y OT hacia los dos de fuera."""
        for src, dst in itertools.product(N.DOMAINS + (N.UNKNOWN_DOMAIN,), repeat=2):
            entra = src in ('IT', 'EXTERNAL', 'THIRD-PARTY') and dst == 'OT'
            sale = src == 'OT' and dst in ('EXTERNAL', 'THIRD-PARTY')
            esperado = [('FW-13', 'medium' if src == 'IT' else 'high')] if entra else [('FW-14', 'medium')] if sale else []
            for a in (ace(), ace('tcp', dport=(3389, 3389))):
                with self.subTest(src=src, dst=dst, proto=a.proto):
                    cobertura, items = self.reglas(vista(a, src=(src,), dst=(dst,)))
                    self.assertEqual([x[:2] for x in items], esperado)
                    todos = N.DOMAINS + (N.UNKNOWN_DOMAIN,)
                    for check, de, a_ in (('FW-13', ('IT', 'EXTERNAL', 'THIRD-PARTY'), ('OT',)),
                                          ('FW-14', ('OT',), ('EXTERNAL', 'THIRD-PARTY'))):
                        falta = N.UNKNOWN_DOMAIN in (src, dst) and src in de + todos[-1:] and dst in a_ + todos[-1:]
                        self.assertEqual(cobertura[check], parcial('R1', por='without a domain') if falta else SI)

    def test_unknown_junto_a_otro(self):
        """Un UNKNOWN de más no es origen ni destino: no sale en el texto ni baja la severidad o la confianza."""
        cobertura, items = self.reglas(vista(ace(), src=('IT', 'UNKNOWN', 'EXTERNAL'), dst=('OT', 'UNKNOWN')))
        self.assertEqual(items, [('FW-13', 'high', 'Rule "R1" ' + CUALQUIERA % 'EXTERNAL/IT')])
        self.assertEqual((self.hallazgos[0]['domain_note'], self.hallazgos[0]['confidence']), ('', 'confirmed by output'))
        self.assertEqual(cobertura['FW-13'], SI)
        self.assertEqual(cobertura['FW-14'], parcial('R1', por='without a domain'))

    def test_cualquier_servicio(self):
        """ip, TCP o UDP con todos los puertos de destino; con un horario, una aplicación o algo sin leer, no se afirma."""
        desconocido = 'unknown'
        for a, extra, sale in (
                (ace(), {}, 'si'), (ace('tcp'), {}, 'si'), (ace('tcp', sport=(1024, 65535)), {}, 'si'),
                (ace(condition='user or security group'), {}, 'si'),   # dice quién, no qué servicio
                (ace('udp'), {}, 'udp'), (ace('icmp'), {}, 'no'), (ace('gre'), {}, 'no'), (ace('tcp', dport=(443, 443)), {}, 'no'),
                (ace('tcp', dport=(443, 443), sport=desconocido), {}, 'no'), (ace('udp', dport=desconocido), {}, 'duda'),
                (ace(desconocido), {}, 'duda'), (ace('tcp', dport=desconocido), {}, 'duda'), (ace('tcp', sport=desconocido), {}, 'duda'),
                (ace(condition='time range'), {}, 'duda'), (ace('tcp', condition='application or URL'), {}, 'duda'),
                (ace(), {'service_condition': 'application or URL'}, 'duda')):
            with self.subTest(a=vars(a), extra=extra):
                cobertura, items = self.reglas(vista(a, **extra))
                self.assertEqual([x[2] for x in items], ['Rule "R1" ' + CUALQUIERA % 'IT'] if sale == 'si' else [
                    'Rule "R1" permits any UDP service from IT to OT, including industrial ports.'] if sale == 'udp' else [])
                self.assertEqual(cobertura['FW-13'], parcial('R1') if sale == 'duda' else SI)
        # miembro por miembro: lo que se sabe se afirma, en cualquier orden
        for dos in itertools.permutations((ace('tcp'), ace('tcp', dport=desconocido))):
            self.assertEqual(len(self.reglas(vista(*dos))[1]), 1)

    def test_salida_con_un_servicio_sin_leer(self):
        """FW-14 no depende del servicio: si uno no se pudo leer, el texto no da los otros por todos."""
        web = ace('tcp', dport=(443, 443))
        for aces, que in (((web,), 'tcp/443'), ((web, ace('unknown')), 'traffic'), ((web, ace()), 'any service')):
            self.assertEqual([x[2] for x in self.reglas(vista(*aces, src=('OT',), dst=('EXTERNAL',)))[1]],
                             ['Rule "R1" permits %s from OT to EXTERNAL.' % que])

    def test_puerto_a_la_vista_con_condicion(self):
        for condicion in ('time range', 'application or URL'):
            self.assertEqual(self.reglas(vista(ace('tcp', dport=(22, 22), condition=condicion)))[1], [
                ('FW-13', 'medium', 'Rule "R1" permits remote access port tcp/22 (ssh) from IT to OT.')])

    def test_lectura_amplia(self):
        """Lo que solo sale con lo ilegible como cualquier cosa no se evaluó, y la regla se nombra; lo que no sale ni así no se
        cuenta, y el puerto que ya da FW-04 tampoco."""
        def dos(lee, amplia, **k):
            return vista(*lee, wide=vista(*amplia, **dict(k, nombre='R1')), **dict(k, src=('UNKNOWN',), dst=('UNKNOWN',)))
        ip, rdp, web, telnet = ace(), ace('tcp', dport=(3389, 3389)), ace('tcp', dport=(443, 443)), ace('tcp', dport=(23, 23))
        for a, cuenta in ((ip, True), (rdp, True), (web, False), (telnet, False), (ace('unknown'), True)):
            for src, dst, check in ((('IT',), ('OT',), 'FW-13'), (('OT',), ('EXTERNAL',), 'FW-14'), (('OT-DMZ',), ('OT',), '')):
                with self.subTest(a=vars(a), src=src):
                    cobertura, items = self.reglas(dos([a], [a], src=src, dst=dst))
                    self.assertEqual(items, [])
                    esperado = dict.fromkeys(('FW-13', 'FW-14'), SI)
                    if check == 'FW-14' or check and cuenta:   # una salida no depende del servicio
                        esperado[check] = parcial('R1')
                    faltan = [c for c in esperado if cobertura[c] != esperado[c]]
                    self.assertTrue(all(c != check and 'without a domain' in cobertura[c][1] for c in faltan), cobertura)
        # una regla que podría ser any-any no da FW-01 y tampoco se calla
        v = vista(ace(dst='unknown'), dst=('UNKNOWN',))
        v['wide'] = dict(v, aces=[ace()], any_any_ip=True, dst_domains=set(N.DOMAINS))
        self.assertEqual(self.reglas(v)[0]['FW-13'], parcial('R1'))

    def test_nombra_ocho(self):
        views = [vista(ace('unknown'), nombre='R%d' % i) for i in range(1, 11)]
        self.assertEqual(self.reglas(*views)[0]['FW-13'], (
            'no', 'partly evaluated: 10 rules %s: R1, R2, R3, R4, R5, R6, R7, R8 and 2 more' % A.SIN_RESOLVER))

    def test_no_cuentan(self):
        for k in ({'is_permit': False}, {'category': 'system'}, {'category': 'default'}, {'any_any_ip': True}, {'aces': []}):
            for src, dst in ((('IT',), ('OT',)), (('OT',), ('EXTERNAL',))):
                cobertura, items = self.reglas(vista(ace(), **dict({'src': src, 'dst': dst}, **k)))
                self.assertEqual((cobertura, items), ({'FW-13': SI, 'FW-14': SI}, []), k)

    def test_confianza(self):
        for filas, fuentes, esperado in (([], (), ('', 'confirmed by output')), ([{'source': 'config'}], (), ('', 'confirmed by config')),
                                         ([{'source': 'config'}, {}], (), ('', 'confirmed by output')),
                                         ([{'source': 'config'}], ('INFERRED',), ('domain INFERRED from the name', 'inferred'))):
            self.reglas(vista(ace(), acl_rows=filas, domain_sources=set(fuentes)))
            self.assertEqual([(f['domain_note'], f['confidence']) for f in self.hallazgos], [esperado])


class TestHaciaElPropioCortafuegos(_Unidad):
    """D-94: una regla hacia el propio cortafuegos no llega a la planta, aunque una de sus interfaces esté en OT."""

    def test_cada_direccion_propia(self):
        dev = equipo('10.2.0.1', '203.0.113.2', standby_ip='10.2.0.2', secondary=['10.2.9.1/24'], vip=['10.2.0.3'])
        control = [Red('10.2.0.10/32'), Red('10.2.0.0/24'), Red('10.2.0.2/31'), vistas.ANY]
        propias = [Red(x + '/32') for x in ('10.2.0.1', '203.0.113.2', '10.2.0.2', '10.2.9.1', '10.2.0.3')] + ['self']
        with mock.patch.object(A, 'addr_domains', lambda *a: ({'OT'}, set())), \
                mock.patch.object(A, 'iface_domain', lambda *a: ('OT', '')):
            for dst in propias + control:
                for a in (ace(dst=dst), ace('tcp', dst=dst, dport=(22, 22)), ace('unknown', dst=dst)):
                    with self.subTest(dst=str(dst), proto=a.proto):
                        cobertura, items = self.reglas(vista(a), dev=dev)
                        if dst in propias:
                            self.assertEqual((cobertura, items), ({'FW-13': SI, 'FW-14': SI}, []))
                        else:
                            self.assertEqual(bool(items), a.proto != 'unknown')
                            self.assertEqual(cobertura['FW-13'] == SI, a.proto != 'unknown')
            # todas sus direcciones, como las escribe pfctl con (self)
            self.assertEqual(self.reglas(vista(*[ace(dst=x) for x in propias]), dev=dev)[1], [])
            # sus direcciones y además un equipo de la planta: sí llega
            self.assertEqual(len(self.reglas(vista(ace(dst=propias[0]), ace(dst=control[0])), dev=dev)[1]), 1)

    def test_salida(self):
        """La otra dirección de la misma regla: de OT a la IP externa del cortafuegos no es una salida."""
        dev = equipo('10.2.0.1', '203.0.113.2')
        with mock.patch.object(A, 'addr_domains', lambda *a: ({'EXTERNAL'}, set())), \
                mock.patch.object(A, 'iface_domain', lambda *a: ('EXTERNAL', '')):
            for ip, n in (('203.0.113.2', 0), ('203.0.113.9', 1)):
                self.assertEqual(len(self.reglas(vista(ace(dst=Red(ip + '/32')), src=('OT',), dst=('EXTERNAL',)), dev=dev)[1]), n)

    def test_el_dominio_de_la_propia_no_se_suma(self):
        """(self) y un equipo de IT: OT venía solo de la dirección del cortafuegos."""
        dominios = {'10.2.0.1/32': 'OT', '10.1.0.9/32': 'IT'}
        with mock.patch.object(A, 'addr_domains', lambda run, dev, a, i: ({dominios[str(a)]}, set())):
            v = vista(*[ace(dst=Red(x)) for x in dominios], src=('EXTERNAL',), dst=('OT', 'IT'), dst_zones=[])
            self.assertEqual(self.reglas(v, dev=equipo('10.2.0.1'))[1], [])
            self.assertEqual(len(self.reglas(v, dev=equipo('10.2.0.7'))[1]), 1)

    def test_la_propia_y_algo_sin_dominio(self):
        """La vista dice OT por la dirección propia, y el resto no tiene dominio: la regla no se pierde, se nombra."""
        def dominios(run, dev, a, i):
            return ({'OT'} if str(a) == '10.2.0.1/32' else {'UNKNOWN'}), set()
        with mock.patch.object(A, 'addr_domains', dominios), mock.patch.object(A, 'iface_domain', lambda *a: ('UNKNOWN', '')):
            for resto in (Red('10.77.1.5/32'), Red6('2001:db8::5/128'), 'unknown', vistas.ANY):
                for zonas in ([], ['Z']):
                    v = vista(ace(dst=Red('10.2.0.1/32')), ace(dst=resto), dst_zones=zonas)
                    with self.subTest(resto=str(resto), zonas=zonas):
                        self.assertEqual(self.reglas(v, dev=equipo('10.2.0.1'))[0]['FW-13'], parcial('R1', por='without a domain'))

    def test_la_propia_y_una_zona_con_dominio(self):
        """FTD: con la zona se sabe el dominio; el que un mapa dé a la otra dirección no se suma."""
        v = [ace(dst=Red('10.2.0.1/32')), ace(dst=Red('10.2.0.10/32'))]
        with mock.patch.object(A, 'addr_domains', lambda *a: ({'OT'}, set())):
            for dominio, n in (('OT-DMZ', 0), ('OT', 1)):
                with mock.patch.object(A, 'iface_domain', lambda *a: (dominio, '')):
                    cobertura, items = self.reglas(vista(*v, dst=(dominio,), dst_zones=['Z']), dev=equipo('10.2.0.1'))
                    self.assertEqual((cobertura['FW-13'], len(items)), (SI, n))


def fila(src='IT', dst='OT', **k):
    r = {'device': FTD, 'src_zone': 'Z-A', 'dst_zone': 'Z-B', 'src_domain': src, 'dst_domain': dst, 'src_ip': '192.0.2.10',
         'dst_ip': '198.51.100.20', 'protocol': 'tcp', 'dst_port': 3389, 'action': 'Allow', 'rule': 'r1', 'connections': 3,
         'ref': 'ev.csv:2', 'device_id': FTD, 'domain_inferred': False}
    r.update(k)
    return r


class TestEventos(_Unidad):

    def test_accion(self):
        casos = {'allow': ('Allow', 'Trust', 'Fastpath', 'Fast path', 'Permitted', 'Monitor'),
                 'block': ('Block', 'Interactive Block with reset', 'Deny', 'Dropped', 'Reset', 'Reject'),
                 '': ('', None, '-', 'Default Action', 'Would have dropped', 'Not allowed')}
        for esperado, textos in casos.items():
            for t in textos:
                self.assertEqual(A.flow_action(t), esperado, t)
                for r, check in ((fila(action=t), 'FL-06'), (fila('OT', 'EXTERNAL', action=t), 'FL-07')):
                    cobertura, items = self.eventos(r)
                    self.assertEqual([x[0] for x in items], [check] if esperado == 'allow' else [])
                    self.assertEqual(cobertura[check], SI if esperado else (
                        'no', 'partly evaluated: 1 flow not evaluated: action not recognized'))

    def test_todos_los_pares_de_dominios(self):
        de = {'FL-06': ('IT', 'EXTERNAL', 'THIRD-PARTY'), 'FL-07': ('OT',)}
        a = {'FL-06': ('OT',), 'FL-07': ('EXTERNAL', 'THIRD-PARTY')}
        for src, dst in itertools.product(N.DOMAINS + (N.UNKNOWN_DOMAIN,), repeat=2):
            cobertura, items = self.eventos(fila(src, dst))
            faltan = ', '.join(z for z, d in (('Z-A', src), ('Z-B', dst)) if d == N.UNKNOWN_DOMAIN)
            for check in ('FL-06', 'FL-07'):
                with self.subTest(src=src, dst=dst, check=check):
                    podria = src in de[check] + (N.UNKNOWN_DOMAIN,) and dst in a[check] + (N.UNKNOWN_DOMAIN,)
                    self.assertEqual([x[1] for x in items if x[0] == check], [] if faltan or not podria else [
                        'high' if check == 'FL-06' and src != 'IT' else 'medium'])
                    self.assertEqual(cobertura[check], SI if not (faltan and podria) else (
                        'no', 'partly evaluated: 1 flow not evaluated: no domain for ' + faltan))

    def test_puertos(self):
        """Los que da FL-02 no se repiten; sin puerto, solo se cuenta lo que podría ser TCP; sin protocolo, vale el puerto."""
        for port in range(0, 6000):
            for proto in ('tcp', 'udp', ''):
                nombre = PUERTOS.get(port) if port != 23 and proto != 'udp' else None
                if nombre or port % 500 == 0 or port == 23:
                    _c, items = self.eventos(fila(protocol=proto, dst_port=port))
                    self.assertEqual([x[3] for x in items], [
                        'Permitted remote access flow %s from IT to OT: 3 connections (rule "r1").' % (
                            'tcp/%d (%s)' % (port, nombre) if proto else '%d (%s; the event has no protocol)' % (port, nombre))]
                        if nombre else [])
        for proto, cuenta in (('tcp', True), ('', True), ('udp', False), ('icmp', False)):
            cobertura, items = self.eventos(fila(protocol=proto, dst_port=''))
            self.assertEqual((cobertura['FL-06'], items), ((
                'no', 'partly evaluated: 1 flow not evaluated: no destination port') if cuenta else SI, []))
            cobertura, items = self.eventos(fila('OT', 'EXTERNAL', protocol=proto, dst_port=''))   # la salida no depende del puerto
            self.assertEqual((cobertura['FL-07'], len(items)), (SI, 1))
            self.assertIn(' in EXTERNAL: %s; 3 conn' % (proto or 'unknown protocol'), items[0][3])
        self.assertIn(': port 443; ', self.eventos(fila('OT', 'EXTERNAL', protocol='', dst_port=443))[1][0][3])

    def test_cada_evento_cuenta_una_vez(self):
        cobertura, _i = self.eventos(fila(action='', dst_port='', src_domain='UNKNOWN'), fila(dst_port=''), fila(dst_domain='UNKNOWN'),
                                     fila(action='', dst_port=443))
        self.assertEqual(cobertura['FL-06'][1], 'partly evaluated: 3 flows not evaluated: no destination port; action not '
                         'recognized; no domain for Z-A, Z-B')

    def test_filas_perdidas_y_sin_eventos(self):
        for n, texto in ((1, '1 CSV row could not be read'), (4, '4 CSV rows could not be read')):
            cobertura, items = self.eventos(fila(), perdidas=n)
            self.assertEqual((set(cobertura.values()), len(items)), ({('no', 'partly evaluated: ' + texto)}, 1))
            self.assertEqual(set(self.eventos(perdidas=n)[0].values()), {('no', SIN_EVENTOS[1] + '; ' + texto)})
        self.assertEqual(self.eventos(), ({'FL-06': SIN_EVENTOS, 'FL-07': SIN_EVENTOS}, []))
        self.assertEqual(self.eventos(captured=False), ({}, []))

    def test_filas_que_dicen_lo_mismo_se_suman(self):
        """Dos filas de flows.csv que solo cambian en la zona o en la acción: un hallazgo con las conexiones de las dos."""
        for k in ({'src_zone': 'Z-C'}, {'action': 'Trust'}, {'device': FTD.upper()}):
            _c, items = self.eventos(fila(), fila(connections=4, **k))
            self.assertEqual([x[3] for x in items], ['Permitted remote access flow tcp/3389 (rdp) from IT to OT: 7 connections (rule "r1").'])
        self.assertEqual(len(self.eventos(fila(), fila(rule='r2'))[1]), 2)
        self.assertEqual(sorted(x[1] for x in self.eventos(fila(), fila('EXTERNAL'))[1]), ['high', 'medium'])

    def test_nota_de_dominio_inferido(self):
        for a, b in (('IT', 'OT'), ('OT', 'EXTERNAL')):
            for inferido, esperado in ((True, ('domain INFERRED from the name', 'inferred')), (False, ('', 'confirmed by output'))):
                self.eventos(fila(a, b), fila(a, b, dst_ip='198.51.100.20', domain_inferred=inferido))
                self.assertEqual([(f['domain_note'], f['confidence']) for f in self.hallazgos], [esperado])


# =============================================================================
# DE PUNTA A PUNTA
# =============================================================================

def config(*lineas, ifaces=IFACES, aplicadas=APLICADAS):
    """Configuración de un ASA; una línea sin 'access-list' ni 'object' es una ACE: 'IT_IN permit ...'."""
    out = ['%s# show running-config' % FW, ': Saved', ':', 'ASA Version 9.16(4)', '!', 'hostname ' + FW, '!']
    for i, (nombre, ip) in enumerate(ifaces):
        out += ['interface GigabitEthernet0/%d' % i, ' nameif ' + nombre, ' security-level 50',
                ' ip address %s 255.255.255.0' % ip, '!']
    return out + [x if x.startswith(('object', ' ', 'time-range')) else 'access-list %s extended %s' % tuple(x.split(' ', 1))
                  for x in lineas] + list(aplicadas) + [': end', '', FW + '# ']


def lista(*lineas):
    """show access-list con las mismas ACE."""
    n, out = collections.Counter(), ['%s# show access-list' % FW]
    for x in lineas:
        acl, resto = x.split(' ', 1)
        n[acl] += 1
        out.append('access-list %s line %d extended %s (hitcnt=%d) 0x1a2b3c4d' % (acl, n[acl], resto, 7 * n[acl]))
    return out + [FW + '# ']


class _OT(_Mapas):

    def setUp(self):
        super(_OT, self).setUp()
        con_catalogo(self)

    def ver(self, archivo, check, did=FW, zonas=ZONAS, redes=REDES):
        """(cobertura, [(regla, severidad, texto)]) con un solo archivo."""
        self.run_ = self.correr({'a.txt': archivo}, zonas, redes)
        self.items = self.hallazgos(self.run_, did, check)
        return (sin_abiertas(self.cobertura(self.run_, did, check)),
                sorted((f['object'], f['severity'], f['description']) for f in self.items))

    def reglas(self, *lineas, check='FW-13', aplicadas=APLICADAS):
        return self.ver(config(*lineas, aplicadas=aplicadas), check)

    def textos(self, *lineas, check='FW-13', **kw):
        cobertura, items = self.reglas(*lineas, check=check, **kw)
        self.assertEqual(cobertura, SI)
        return [(sev, texto) for _o, sev, texto in items]


class TestFW13(_OT):

    def test_puertos(self):
        """Los cinco que FW-04 no ve dan FW-13; los otros cuatro siguen en FW-04, igual que antes, y no se repiten."""
        for port in sorted(REMOTOS) + sorted(DE_FW04) + [21, 443, 502]:
            linea = 'IT_IN permit tcp %s %s eq %d' % (IT, PLC, port)
            fw13 = [('medium', 'Rule "IT_IN line 1" permits remote access port tcp/%d (%s) from IT to OT.'
                     % (port, REMOTOS[port]))] if port in REMOTOS else []
            with self.subTest(port=port):
                self.assertEqual(self.textos(linea), fw13)
                fw04 = [(f['severity'], f['description']) for f in self.hallazgos(self.run_, FW, 'FW-04')]
                self.assertEqual(fw04, [('high', 'Rule "IT_IN line 1" permits tcp/%d (%s) between IT and OT.'
                                         % (port, 'ftp' if port == 21 else DE_FW04[port]))]
                                 if port in DE_FW04 or port == 21 else [])
        self.assertEqual(self.textos('IT_IN permit udp %s %s eq 3389' % (IT, PLC)), [])

    def test_varios_puertos_y_rango(self):
        self.assertEqual(self.textos('object-group service ADM tcp', ' port-object eq ssh', ' port-object eq telnet',
                                     ' port-object eq 3389', 'IT_IN permit tcp %s %s object-group ADM' % (IT, PLC)),
                         [('medium', 'Rule "IT_IN line 1" permits remote access port tcp/22 (ssh), tcp/3389 (rdp) from IT to OT.')])
        self.assertEqual(self.textos('IT_IN permit tcp %s %s range 1 100' % (IT, PLC)),
                         [('medium', 'Rule "IT_IN line 1" permits remote access port tcp/22 (ssh) from IT to OT.')])

    def test_origenes_y_severidad(self):
        for acl, sev, origen in (('IT_IN', 'medium', 'IT'), ('OUT_IN', 'high', 'EXTERNAL'), ('PROV_IN', 'high', 'THIRD-PARTY'),
                                 ('DMZ_IN', None, ''), ('OT_IN', None, '')):
            with self.subTest(acl=acl):
                self.assertEqual(self.textos('%s permit tcp any %s eq ssh' % (acl, PLC)), [
                    (sev, 'Rule "%s line 1" permits remote access port tcp/22 (ssh) from %s to OT.' % (acl, origen))]
                    if sev else [])
        self.assertEqual(self.textos('IT_IN permit tcp any %s eq ssh' % PLC, aplicadas=['access-group IT_IN global']), [
            ('high', 'Rule "IT_IN line 1" permits remote access port tcp/22 (ssh) from EXTERNAL/IT/THIRD-PARTY to OT.')])

    def test_no_dispara(self):
        lineas = []
        for linea in ('IT_IN deny tcp %s %s eq ssh' % (IT, PLC), 'IT_IN deny ip %s %s' % (IT, OT),
                      'IT_IN permit tcp %s %s eq ssh inactive' % (IT, PLC), 'IT_IN permit ip %s %s inactive' % (IT, OT),
                      'IT_IN permit tcp %s host 10.3.0.10 eq ssh' % IT, 'IT_IN permit ip %s host 10.3.0.10' % IT,   # OT-DMZ
                      'DMZ_IN permit ip any %s' % OT, 'IT_IN permit icmp %s %s' % (IT, OT)):
            lineas.append(linea)
        self.assertEqual(self.textos(*lineas), [])

    def test_cualquier_servicio(self):
        esperado = [('medium', 'Rule "IT_IN line 1" ' + CUALQUIERA % 'IT')]
        for linea in ('IT_IN permit ip %s %s' % (IT, OT), 'IT_IN permit tcp %s %s' % (IT, OT),
                      'IT_IN permit tcp %s %s range 0 65535' % (IT, OT), 'IT_IN permit ip any %s' % OT):
            with self.subTest(linea=linea):
                self.assertEqual(self.textos(linea), esperado)
                self.assertEqual([self.hallazgos(self.run_, FW, c) for c in ('FW-04', 'FW-10')], [[], []])
        # un grupo que incluye tcp entero, junto a otro servicio con puerto
        self.assertEqual(self.textos('object-group service TODO', ' service-object udp destination eq 53', ' service-object tcp',
                                     'IT_IN permit object-group TODO %s %s' % (IT, OT)), esperado)

    @con_dos_lecturas
    def test_servicio_que_no_se_sabe(self):
        """Un objeto sin resolver o un horario no son «cualquier servicio»: la regla queda sin evaluar y se nombra."""
        horario = ['time-range TURNO', ' periodic daily 8:00 to 18:00']
        for lineas in (['IT_IN permit object-group FALTA %s %s' % (IT, OT)],
                       ['IT_IN permit tcp %s %s object-group FALTA' % (IT, OT)],
                       ['IT_IN permit xqz %s %s' % (IT, OT)],
                       ['IT_IN permit tcp object-group FALTA %s eq ssh' % PLC],
                       ['IT_IN permit tcp %s object-group FALTA eq ssh' % IT],
                       horario + ['IT_IN permit ip %s %s time-range TURNO' % (IT, OT)],
                       horario + ['IT_IN permit tcp %s %s time-range TURNO' % (IT, OT)]):
            with self.subTest(linea=lineas[-1]):
                if 'tcp object-group' in lineas[-1]:   # el origen ilegible vale por la interfaz de la ACL
                    self.assertEqual(len(self.textos(*lineas)), 1)
                else:
                    self.assertEqual(self.reglas(*lineas), (parcial('IT_IN line 1'), []))
        self.assertEqual(self.reglas('IT_IN permit object-group FALTA %s %s' % (IT, OT),
                                     'IT_IN permit object-group OTRO %s %s' % (IT, OT))[0], parcial('IT_IN line 1', 'IT_IN line 2'))
        # hacia otro dominio no se cuenta; con el puerto a la vista, el horario no importa
        self.assertEqual(self.textos('IT_IN permit object-group FALTA %s host 10.3.0.10' % IT), [])
        self.assertEqual(len(self.textos(*(horario + ['IT_IN permit tcp %s %s eq ssh time-range TURNO' % (IT, PLC)]))), 1)
        # 'neq 80' son dos rangos: los puertos se saben
        self.assertIn('tcp/22 (ssh), tcp/3389 (rdp)', self.textos('IT_IN permit tcp %s %s neq 135' % (IT, OT))[0][1])

    def test_con_fw01_no_se_repite(self):
        for check in ('FW-13', 'FW-14'):
            self.assertEqual(self.textos('IT_IN permit ip any any', 'OT_IN permit ip any any', check=check), [])
            self.assertEqual(len(self.hallazgos(self.run_, FW, 'FW-01')), 2)

    def test_acl_de_salida(self):
        """Una ACL aplicada a la salida de una interfaz solo deja pasar hacia ella, aunque el destino sea any."""
        for ifname, check, port in (('OT_NET', 'FW-13', 22), ('INSIDE_IT', 'FW-13', 22), ('outside', 'FW-14', 443),
                                    ('INSIDE_IT', 'FW-14', 443)):
            items = self.textos('SALE permit tcp any any eq %d' % port, check=check,
                                aplicadas=['access-group SALE out interface ' + ifname])
            with self.subTest(ifname=ifname, check=check):
                self.assertEqual(len(items), 0 if ifname == 'INSIDE_IT' else 1)
                self.assertFalse('THIRD-PARTY.' in str(items))
        # aplicada también a la entrada de otra: por ahí sale hacia cualquier lado
        self.assertEqual(len(self.textos('SALE permit tcp any any eq 22', aplicadas=[
            'access-group SALE in interface INSIDE_IT', 'access-group SALE out interface INSIDE_IT'])), 1)
        # a la salida de dos: any son esas dos, no OT
        for cualquiera in ('any', 'any6'):
            self.assertEqual(self.textos('SALE permit tcp any %s eq 22' % cualquiera, aplicadas=[
                'access-group SALE out interface INSIDE_IT', 'access-group SALE out interface outside']), [], cualquiera)

    def test_acl_de_salida_por_una_interfaz_sin_dominio(self):
        """La regla nombra la red de destino: la interfaz solo acota un destino any."""
        def sale(linea, nombre, ip, check='FW-13'):
            archivo = config('S ' + linea, ifaces=((nombre, ip),), aplicadas=['access-group S out interface ' + nombre])
            return self.ver(archivo, check, zonas=ZONAS)
        for nombre, ip in (('core', '172.30.0.1'), ('DMZ_OT', '10.3.0.1')):
            # hacia una interfaz sin dominio no se sabe si se llega a OT; hacia OT-DMZ se sabe que no
            nada = parcial('S line 1', por='without a domain') if nombre == 'core' else SI
            with self.subTest(nombre=nombre):
                self.assertEqual(sale('permit tcp %s %s eq 3389' % (IT, PLC), nombre, ip), (SI, [
                    ('S line 1', 'medium', 'Rule "S line 1" permits remote access port tcp/3389 (rdp) from IT to OT.')]))
                self.assertEqual(sale('permit ip %s host 10.4.0.9' % OT, nombre, ip, 'FW-14'), (SI, [
                    ('S line 1', 'medium', 'Rule "S line 1" permits any service from OT to THIRD-PARTY.')]))
                self.assertEqual(sale('permit tcp %s any eq 3389' % IT, nombre, ip), (nada, []))
                self.assertEqual(sale('permit ip %s any' % OT, nombre, ip, 'FW-14'), (nada, []))
        dos = config('S permit tcp %s any eq 3389' % IT, ifaces=(('core', '172.30.0.1'), IFACES[2]), aplicadas=[
            'access-group S out interface ' + n for n in ('core', 'OT_NET')])
        self.assertEqual(len(self.ver(dos, 'FW-13')[1]), 1)

    LEJOS, PUBLICA, GRUPO = 'host 10.77.1.5', 'host 198.51.100.7', 'object-group MIX'
    RDP, WEB = 'permit tcp %s %s eq 3389', 'permit tcp %s %s eq 443'
    ENTRA, SALE, WAN, CORE, DMZ = ('in interface INSIDE_IT', 'out interface OT_NET', 'out interface outside',
                                   'out interface core', 'in interface DMZ_OT')

    def sin_dominio(self, *casos):
        """(verificación, ACE, dónde se aplica la ACL, dominios del hallazgo): sin ellos, la cobertura nombra la regla. Nunca
        `evaluated` sin hallazgo ni regla nombrada."""
        mezcla = ['object-group network MIX', ' network-object host 10.3.0.10', ' network-object ' + self.LEJOS]
        for check, linea, donde, dominios in casos:
            archivo = config(*(mezcla + ['S ' + linea]), ifaces=IFACES + (('core', '172.30.0.1'),),
                             aplicadas=['access-group S ' + x for x in donde])
            with self.subTest(linea=linea, donde=donde):
                cobertura, items = self.ver(archivo, check)
                self.assertEqual((cobertura, len(items)), (SI, 1) if dominios else (parcial('S line 1', por='without a domain'), 0))
                self.assertIn(dominios, items[0][2] if items else '')

    def test_salida_hacia_una_red_sin_dominio(self):
        """Con la ACL solo de salida, la red está detrás de esa interfaz; con varias, solo si todas dan el mismo dominio."""
        self.sin_dominio(('FW-13', self.RDP % (IT, self.LEJOS), [self.SALE], 'IT to OT'),
                         ('FW-13', self.RDP % (IT, self.GRUPO), [self.SALE], 'IT to OT'),
                         ('FW-13', 'permit ip %s 10.77.0.0 255.255.0.0' % IT, [self.SALE], 'IT to OT'),
                         ('FW-14', self.WEB % (OT, self.PUBLICA), [self.WAN], 'OT to EXTERNAL'),
                         ('FW-13', self.RDP % (IT, self.GRUPO), [self.CORE], ''),
                         ('FW-14', self.WEB % (OT, self.PUBLICA), [self.CORE], ''))
        # el dominio de la interfaz salió de su nombre, y el hallazgo lo dice
        self.ver(config('S ' + self.RDP % (IT, self.LEJOS), aplicadas=['access-group S ' + self.SALE]), 'FW-13', zonas=[],
                 redes=REDES[:1])
        self.assertEqual([(f['domain_note'], f['confidence']) for f in self.items], [('domain INFERRED from the name', 'inferred')])

    def test_salida_por_varias_interfaces(self):
        """Con dominios distintos no se sabe detrás de cuál está la red sin mapa; any y las redes con mapa no cambian."""
        self.sin_dominio(('FW-13', self.RDP % (IT, self.LEJOS), [self.SALE, self.CORE], ''),
                         ('FW-13', self.RDP % (IT, self.GRUPO), [self.WAN, self.SALE], ''),
                         ('FW-14', self.WEB % (OT, self.LEJOS), ['out interface INSIDE_IT', self.WAN], ''),
                         ('FW-13', self.RDP % (IT, 'any'), [self.SALE, self.WAN], 'IT to OT'),
                         ('FW-13', self.RDP % (IT, PLC), [self.SALE, self.CORE], 'IT to OT'))
        # dos interfaces del mismo dominio: la red está en él, sea cual sea
        archivo = config('S ' + self.RDP % (IT, self.LEJOS), ifaces=IFACES + (('OT_NET2', '10.2.1.1'),),
                         aplicadas=['access-group S out interface OT_NET', 'access-group S out interface OT_NET2'])
        cobertura, items = self.ver(archivo, 'FW-13', zonas=ZONAS + ('*,OT_NET2,OT',))
        self.assertEqual((cobertura, len(items)), (SI, 1))

    def test_destino_sin_dominio(self):
        """De entrada, de entrada y de salida, y global: no se sabe adónde va."""
        self.sin_dominio(('FW-13', self.RDP % (IT, self.LEJOS), [self.ENTRA], ''),
                         ('FW-13', self.RDP % (IT, self.GRUPO), [self.ENTRA], ''),
                         ('FW-13', self.RDP % (IT, self.LEJOS), [self.ENTRA, self.SALE], ''),
                         ('FW-13', self.RDP % (IT, self.LEJOS), ['global'], ''),
                         ('FW-14', self.WEB % (OT, self.PUBLICA), ['in interface OT_NET', self.WAN], ''),
                         ('FW-14', self.WEB % (OT, self.PUBLICA), ['global'], ''))

    def test_origen_sin_dominio(self):
        """Vale por la interfaz de entrada solo si la ACL no filtra además en otro lado."""
        self.sin_dominio(('FW-13', self.RDP % (self.LEJOS, PLC), [self.ENTRA], 'IT to OT'),
                         ('FW-13', self.RDP % (self.LEJOS, PLC), [self.SALE], ''),
                         ('FW-13', self.RDP % (self.LEJOS, PLC), ['global'], ''),
                         ('FW-13', self.RDP % (self.LEJOS, PLC), [self.DMZ, self.SALE], ''),
                         ('FW-13', self.RDP % (self.GRUPO, PLC), [self.DMZ, 'global'], ''),
                         ('FW-14', self.WEB % (self.LEJOS, 'host 203.0.113.9'), [self.DMZ, self.WAN], ''))

    def test_junto_con_fw10(self):
        self.assertEqual(len(self.textos('object-group service MIX tcp', ' port-object eq 502', ' port-object eq 22',
                                         'IT_IN permit tcp %s %s object-group MIX' % (IT, PLC))), 1)
        self.assertEqual(len(self.hallazgos(self.run_, FW, 'FW-10')), 1)

    def test_sin_dominio(self):
        """UNKNOWN no es origen ni destino: no hay hallazgo, y la regla se nombra."""
        linea = 'IT_IN permit tcp %s %s eq ssh' % (IT, PLC)
        for faltan in (('INSIDE_IT', '10.1.'), ('OT_NET', '10.2.')):
            zonas = [z for z in ZONAS if faltan[0] not in z]
            redes = [r for r in REDES if not r.startswith(faltan[1])]
            ifaces = [('AREA7' if n == faltan[0] else n, ip) for n, ip in IFACES]
            aplicadas = [a.replace(faltan[0], 'AREA7') for a in APLICADAS]
            self.assertEqual(self.ver(config(linea, ifaces=ifaces, aplicadas=aplicadas), 'FW-13', zonas=zonas, redes=redes),
                             (parcial('IT_IN line 1', por='without a domain'), []))

    def test_dominio_inferido(self):
        for check, linea in (('FW-13', 'IT_IN permit ip any %s' % OT), ('FW-14', 'OT_IN permit ip %s any' % OT)):
            self.assertEqual(len(self.ver(config(linea), check, zonas=ZONAS[1:], redes=[])[1]), 1)   # con mapa de OT_NET
            self.ver(config(linea), check, zonas=[], redes=[])
            f, = self.items
            self.assertEqual((f['domain_note'], f['confidence']), ('domain INFERRED from the name', 'inferred'))

    def test_no_evaluada(self):
        sin = config(aplicadas=())
        for check in ('FW-13', 'FW-14'):
            self.assertEqual(self.ver(sin, check), (
                ('no', 'no policy captured (show access-list, show access-control-config or pfctl -s rules)'), []))
            self.assertEqual(self.ver(['lab-sw-95#show running-config', 'Current configuration : 2 bytes', '!', 'version 15.2',
                                       'hostname lab-sw-95', 'end', 'lab-sw-95#'], check, did='lab-sw-95')[0],
                             ('no', 'not applicable: the platform is not a firewall (ASA, FTD or pfSense)'))

    def test_hacia_la_ip_del_cortafuegos(self):
        """D-94 en ASA: su IP escrita no es la planta; el equipo de al lado y la red, sí."""
        for dst, n in (('host 10.2.0.1', 0), ('host 10.2.0.9', 1), (OT, 1)):
            for linea in ('IT_IN permit tcp %s %s eq ssh' % (IT, dst), 'IT_IN permit ip %s %s' % (IT, dst)):
                self.assertEqual(len(self.textos(linea)), n, linea)

    def test_capturas_repetidas(self):
        """La misma política dos veces, o la lista y la configuración: los mismos hallazgos, en cualquier orden."""
        reglas = ('IT_IN permit tcp %s %s eq 3389' % (IT, PLC), 'OT_IN permit ip %s any' % OT)
        for a, b in ((config(*reglas), config(*reglas)), (config(*reglas), lista(*reglas))):
            salidas = []
            for x, y in ((a, b), (b, a)):
                run = self.correr({'a.txt': x, 'b.txt': y}, ZONAS, REDES)
                salidas.append([(self.cobertura(run, FW, c), [(f['object'], f['description'], f['confidence'])
                                                              for f in self.hallazgos(run, FW, c)]) for c in ('FW-13', 'FW-14')])
            self.assertEqual(salidas[0], salidas[1])
            self.assertEqual([(c, len(h)) for c, h in salidas[0]], [(SI, 1), (SI, 1)])


@con_una_copia
class TestListaYConfiguracion(_OT):
    """§4.6 del diseño: la lista y la configuración del mismo equipo, en los dos órdenes."""
    RDP = 'IT_IN permit tcp %s %s eq 3389' % (IT, PLC)
    WEB = 'IT_IN permit tcp %s %s eq 443' % (IT, PLC)

    def las_dos(self, una, otra):
        salidas = []
        for x, y in ((una, otra), (otra, una)):
            run = self.correr({'a.txt': x, 'b.txt': y}, ZONAS, REDES)
            salidas.append((self.cobertura(run, FW, 'FW-13'), [f['object'] for f in self.hallazgos(run, FW, 'FW-13')]))
        self.assertEqual(salidas[0], salidas[1])
        return salidas[0]

    def test_lista_solo_con_sus_remark(self):
        """Vale la configuración: sale el hallazgo."""
        remark = [FW + '# show access-list', 'access-list IT_IN line 1 remark acceso de planta']
        for corta in (remark, remark + [FW + '# ']):
            self.assertEqual(self.las_dos(corta, config(self.WEB, self.RDP)), (SI, ['IT_IN line 2']), corta)

    def test_lista_cortada(self):
        """Vale la configuración, que trae la regla que a la lista le falta."""
        corta = lista(self.WEB, self.RDP)[:-2] + ['<--- More --->']
        self.assertEqual(self.las_dos(corta, config(self.WEB, self.RDP))[1], ['IT_IN line 2'])

    def test_enteras_y_contradictorias(self):
        """Vale la lista (P-5)."""
        self.assertEqual(self.las_dos(lista(self.WEB), config(self.RDP)), (SI, []))
        self.assertEqual(self.las_dos(lista(self.RDP), config(self.WEB)), (SI, ['IT_IN line 1']))


class TestFW14(_OT):

    def test_destinos_y_servicios(self):
        for linea, texto in (
                ('permit ip %s any' % OT, 'any service from OT to EXTERNAL/THIRD-PARTY.'),
                ('permit tcp %s any eq https' % OT, 'tcp/443 from OT to EXTERNAL/THIRD-PARTY.'),
                ('permit tcp %s host 203.0.113.9 eq https' % OT, 'tcp/443 from OT to EXTERNAL.'),
                ('permit udp %s host 10.4.0.9 range 5000 5010' % OT, 'udp/5000-5010 from OT to THIRD-PARTY.'),
                ('permit icmp %s host 10.4.0.9' % OT, 'traffic from OT to THIRD-PARTY.'),
                ('permit object-group FALTA %s host 10.4.0.9' % OT, 'traffic from OT to THIRD-PARTY.')):
            with self.subTest(linea=linea):
                self.assertEqual(self.textos('OT_IN ' + linea, check='FW-14'),
                                 [('medium', 'Rule "OT_IN line 1" permits ' + texto)])
        puertos = ['object-group service MUCHOS tcp'] + [' port-object eq %d' % p for p in range(8001, 8011)]
        self.assertIn('tcp/8008 and 2 more from OT', self.textos(*(puertos + [
            'OT_IN permit tcp %s host 10.4.0.9 object-group MUCHOS' % OT]), check='FW-14')[0][1])

    def test_no_dispara(self):
        lineas = []
        for linea in ('OT_IN deny ip %s any' % OT, 'OT_IN permit ip %s any inactive' % OT, 'OT_IN permit ip %s 10.3.0.0 255.255.255.0' % OT,
                      'OT_IN permit ip %s %s' % (OT, IT), 'IT_IN permit ip %s any' % IT, 'DMZ_IN permit tcp any any eq https'):
            lineas.append(linea)
        self.assertEqual(self.textos(*lineas, check='FW-14'), [])
        self.assertEqual(self.reglas('OT_IN permit ip %s host 198.51.100.7' % OT, check='FW-14'),
                         (parcial('OT_IN line 1', por='without a domain'), []))


def acc(*campos):
    out = ['> show access-control-config', '', '===============[ POL ]===============', 'Description               :',
           'Default Action            : Block', '', '===============[ Rule Set: Mandatory (User) ]================', '',
           '----------[ Rule: R1 ]----------']
    for k, v in campos:
        v = v if isinstance(v, list) else [v]
        out += ['    %-26s: %s' % (k, v[0])] + ['        ' + x for x in v[1:]]
    return out + ['    Rule Hits                 : 5', '', '===============[ Advanced Settings ]================', '', '> ']


class TestFTD(_OT):
    BASE = [('Action', 'Allow'), ('Source Zones', 'INSIDE_IT'), ('Destination Zones', 'OT_NET')]
    RED = ('Destination Networks', '10.2.0.0/24')
    TODO = [('medium', 'Rule "R1" ' + CUALQUIERA % 'IT')]

    def regla(self, *campos, base=None, acl=(), check='FW-13', ifaces=()):
        archivo = ['> show version', '-------------------[ %s ]--------------------' % FTD,
                   'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.0.1 (Build 84)', ''] + \
            acc(*((self.BASE if base is None else base) + list(campos)))
        if acl:
            archivo += ['> show access-list'] + ['access-list CSM_FW_ACL_ line %d %s' % (i, x) for i, x in enumerate(acl, 1)] + ['> ']
        if ifaces:
            archivo += ['> show nameif', 'Interface                Name                     Security'] + [
                'GigabitEthernet0/%d       %-24s 0' % (i, n) for i, n in enumerate(ifaces)] + ['> ']
        run = self.correr({FTD + '.txt': archivo}, ZONAS, REDES)
        did, = [d['device_id'] for d in run.tables['devices']]
        self.run_, self.did = run, did
        return self.cobertura(run, did, check), [(f['severity'], f['description']) for f in self.hallazgos(run, did, check)]

    def test_cualquier_servicio(self):
        self.assertEqual(self.regla(('Source Networks', '10.1.0.0/24')), (SI, self.TODO))
        self.assertEqual(self.regla(self.RED, ('Destination Ports', 'any')), (SI, self.TODO))
        self.assertEqual(self.regla(self.RED, ('Destination Ports', 'TCP (protocol 6)')), (SI, self.TODO))
        self.assertEqual(self.regla(), (SI, []))   # FW-01
        self.assertEqual(len(self.hallazgos(self.run_, self.did, 'FW-01')), 1)
        self.assertEqual(self.regla(self.RED, ('Applications', 'RDP (803)'), ('Destination Ports', 'RDP (protocol 6, port 3389)')),
                         (SI, [('medium', 'Rule "R1" permits remote access port tcp/3389 (rdp) from IT to OT.')]))

    def test_acl_desplegada(self):
        acl = ['remark rule-id 268435500: ACCESS POLICY: POL - Mandatory', 'remark rule-id 268435500: L7 RULE: R1',
               'advanced permit ip ifc INSIDE_IT any ifc OT_NET 10.2.0.0 255.255.255.0 rule-id 268435500 (hitcnt=5) 0x1a2b3c4d']
        self.assertEqual(self.regla(self.RED, acl=acl), (SI, self.TODO))

    def test_un_extremo_sin_dominio(self):
        """Con la zona se sabe el dominio, diga lo que diga la red; con una zona sin dominio y una red sin mapa, se nombra."""
        lejos, nombrada = '10.77.1.0/24', (parcial('R1', por='without a domain'), [])
        for origen, destino, sale in (('INSIDE_IT', 'OT_NET', True), ('INSIDE_IT', 'AREA7', False), ('AREA7', 'OT_NET', False),
                                      ('INSIDE_IT', '', False), ('', 'OT_NET', False)):
            base = [('Action', 'Allow')] + [(k, z) for k, z in (('Source Zones', origen), ('Destination Zones', destino)) if z]
            with self.subTest(origen=origen, destino=destino):
                self.assertEqual(self.regla(('Source Networks', lejos), ('Destination Networks', lejos), base=base),
                                 (SI, self.TODO) if sale else nombrada)

    @con_dos_lecturas
    def test_lo_que_no_se_leyo(self):
        """Un puerto o una red con solo su nombre no es «cualquiera»: la regla se nombra."""
        self.assertEqual(self.regla(self.RED, ('Destination Ports', ['OBJ_RARO (group)', 'OTRO'])), (parcial('R1'), []))
        base = [('Action', 'Allow'), ('Source Zones', 'OT_NET')]
        puerto = ('Destination Ports', 'HTTPS (protocol 6, port 443)')
        self.assertEqual(self.regla(('Destination Networks', '203.0.113.0/24'), puerto, base=base, check='FW-14'),
                         (SI, [('medium', 'Rule "R1" permits tcp/443 from OT to EXTERNAL.')]))
        ifaces = ('outside', 'INSIDE_IT', 'OT_NET')
        self.assertEqual(self.regla(('Destination Networks', 'SOCIO'), puerto, base=base, check='FW-14', ifaces=ifaces),
                         (parcial('R1'), []))
        texto = 'Rule "R1" permits tcp/443 from OT to EXTERNAL.'
        for campos in ([('Destination Networks', 'any')], [('Destination Zones', 'outside'), ('Destination Networks', 'SOCIO')]):
            self.assertEqual(self.regla(puerto, *campos, base=base, check='FW-14', ifaces=ifaces), (SI, [('medium', texto)]))
        origen = [('Action', 'Allow'), ('Destination Zones', 'OT_NET'), ('Source Networks', 'SOCIO')]
        self.assertEqual(self.regla(('Destination Ports', 'SSH (protocol 6, port 22)'), base=origen, ifaces=ifaces),
                         (parcial('R1'), []))


class TestPfSense(_OT):
    PS = '[2.6.0-RELEASE][admin@%s.lab.local]/root: ' % PF
    IFS = (('igb0', 'wan', 'outside', '203.0.113.2'), ('igb1', 'lan', 'INSIDE_IT', '10.1.0.1'), ('igb2', 'opt1', 'OT_NET', '10.2.0.1'))
    ZONAS = ZONAS + ('*,wan,EXTERNAL', '*,lan,IT', '*,opt1,OT', '*,igb0,EXTERNAL', '*,igb1,IT', '*,igb2,OT')

    def pf(self, *reglas, check='FW-13', etiqueta='USER_RULE'):
        archivo = [self.PS + 'ifconfig -a']
        for fisica, _id, descr, ip in self.IFS:
            archivo += ['%s: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500' % fisica, '\tdescription: ' + descr,
                        '\tinet %s netmask 0xffffff00 broadcast 0.0.0.0' % ip, '\tstatus: active']
        archivo += [self.PS + 'pfctl -s rules'] + [
            '%s label "%s: R%d"' % (x, etiqueta, i) for i, x in enumerate(reglas, 1)] + [self.PS]
        return self.ver(archivo, check, did=PF, zonas=self.ZONAS)

    def xml(self, destino, puerto='<port>22</port>', interfaz='wan', extra=()):
        archivo = [self.PS + 'cat /conf/config.xml', '<?xml version="1.0"?>', '<pfsense>', '<system>', '<hostname>%s</hostname>' % PF,
                   '</system>', '<interfaces>']
        for fisica, ident, descr, ip in self.IFS:
            archivo += ['<%s>' % ident, '<enable></enable>', '<if>%s</if>' % fisica, '<descr>%s</descr>' % descr,
                        '<ipaddr>%s</ipaddr>' % ip, '<subnet>24</subnet>', '</%s>' % ident]
        archivo += ['</interfaces>', '<filter>', '<rule>', '<type>pass</type>', '<interface>%s</interface>' % interfaz,
                    '<ipprotocol>inet</ipprotocol>', '<protocol>tcp</protocol>'] + list(extra) + [
            '<source>', '<any></any>', '</source>', '<destination>', destino] + ([puerto] if puerto else []) + [
            '</destination>', '<descr>regla uno</descr>', '</rule>', '</filter>', '</pfsense>', self.PS]
        return self.ver(archivo, 'FW-13', did=PF, zonas=self.ZONAS)

    def test_reglas(self):
        a, b = 'inet from 10.1.0.0/24 to 10.2.0.0/24', 'inet proto tcp from 10.1.0.0/24 to 10.2.0.0/24'
        cobertura, items = self.pf('pass in quick on igb1 %s flags S/SA keep state' % a, 'pass in quick on igb1 %s flags S/SA' % b,
                                   'pass in quick on igb1 %s port = 3389' % b, 'block drop in quick on igb1 %s' % a)
        self.assertEqual(cobertura, SI)
        self.assertEqual([(o[-2:], s) for o, s, _t in items], [('R1', 'medium'), ('R2', 'medium'), ('R3', 'medium')])
        self.assertEqual([CUALQUIERA % 'IT' in t for _o, _s, t in items], [True, True, False])
        cobertura, items = self.pf('pass in quick on igb2 inet proto tcp from 10.2.0.0/24 to 203.0.113.9 port = https', check='FW-14')
        self.assertEqual((cobertura, len(items)), (SI, 1))
        self.assertEqual(self.pf('pass in quick on igb1 %s' % a, etiqueta='anti-lockout')[1], [])   # regla del sistema

    def test_un_extremo_sin_dominio(self):
        """De entrada no se sabe adónde va; de salida, la red está detrás de la interfaz."""
        for regla, objetos in (
                ('pass in quick on igb1 inet proto tcp from 10.1.0.0/24 to 10.77.1.5 port = 3389', 0),
                ('pass out quick on igb2 inet proto tcp from 10.1.0.0/24 to 10.77.1.5 port = 3389', 1),
                ('pass out quick on igb2 inet proto tcp from 10.77.1.5 to 10.2.0.10 port = 3389', 0),
                ('pass in quick on igb1 inet proto tcp from 10.77.1.5 to 10.2.0.10 port = 3389', 1),
                ('pass quick inet proto tcp from 10.77.1.5 to 10.2.0.10 port = 3389', 0)):
            with self.subTest(regla=regla):
                cobertura, items = self.pf(regla)
                self.assertEqual(len(items), objetos)
                self.assertTrue(cobertura == SI if objetos else 'without a domain' in cobertura[1], cobertura)

    def test_d94_pfctl(self):
        """Hacia (self), hacia una de sus interfaces o hacia su IP escrita: es el cortafuegos. Hacia la planta: sí sale."""
        base = 'pass in quick on igb0 reply-to (igb0 203.0.113.1) inet proto tcp from any to %s port = 22 flags S/SA keep state'
        destinos = (('(self)', 0), ('(igb2)', 0), ('(igb0)', 0), ('10.2.0.1', 0), ('10.2.0.10', 1), ('10.2.0.0/24', 1), ('any', 1))
        for quita in ('', ' port = 22'):
            _c, items = self.pf(*[(base % dst).replace(quita, '') for dst, _n in destinos])
            self.assertEqual([(o[-2:], s) for o, s, _t in items],
                             [('R%d' % i, 'high') for i, (_dst, n) in enumerate(destinos, 1) if n])

    def test_d94_config_xml(self):
        flotante = ('<floating>yes</floating>', '<direction>in</direction>', '<quick>yes</quick>')
        for destino, n in (('<network>(self)</network>', 0), ('<network>wanip</network>', 0), ('<network>opt1ip</network>', 0),
                           ('<address>10.2.0.1</address>', 0), ('<address>10.2.0.10</address>', 1),
                           ('<address>10.2.0.0/24</address>', 1), ('<any></any>', 1)):
            for extra, puerto in (((), '<port>22</port>'), (flotante, '')):
                with self.subTest(destino=destino, extra=bool(extra), puerto=puerto):
                    self.assertEqual([s for _o, s, _t in self.xml(destino, puerto, extra=extra)[1]], ['high'] * n)


class TestPoliticaPDF(unittest.TestCase):
    """ACP del FMC: la regla 7 del fixture (IT a OT, cualquier puerto) con otros campos."""

    def setUp(self):
        con_catalogo(self, motor_acp, _con_enganche(motor_acp, acceso_acp), constantes_acp.CHECKS)

    def regla(self, nombre=None, **campos):
        class Cambia(ACP.ManejadorACP):
            def procesar(self, ruta, archivo):
                res = ACP.ManejadorACP.procesar(self, ruta, archivo)
                if res.get('carga') is not None:
                    objetos = res['carga']['rep'].objects
                    objetos.append(copy.copy(objetos[0]))
                    objetos[-1].otype, objetos[-1].name, objetos[-1].values = 'Object Groups', 'GRUPO-VACIO', []
                for r in res['carga']['rep'].rules if res.get('carga') is not None else ():
                    if r.name == 'Historiador-FQDN':
                        r.fields.update((k.replace('_', ' '), v) for k, v in campos.items())
                        r.name = nombre or r.name
                return res
        tmp = tempfile.mkdtemp(prefix='p15_')
        self.addCleanup(shutil.rmtree, tmp, True)
        ACP._correr(ACP.TODO_V2, os.path.join(tmp, 'out'), (), Cambia)
        filas = dict((n, ACP._leer_csv(os.path.join(tmp, 'out', 'export', 'tables', n + '.csv')))
                     for n in ('finding_items', 'checks_coverage'))
        self.otras = [(c['evaluated'], c['reason'].split(':')[0]) for c in filas['checks_coverage']
                      if c['device_id'] == ACP.PLANTA and c['check'] in ('FL-06', 'FL-07')]
        motivo, self.motivo14 = [[c['reason'] for c in filas['checks_coverage'] if (c['device_id'], c['check']) == (
            ACP.PLANTA, check)][0] for check in ('FW-13', 'FW-14')]
        return motivo, [
            (f['check'], f['severity'], f['description'], f['confidence']) for f in filas['finding_items']
            if f['device_id'] == ACP.PLANTA and f['object'] == '7' and f['check'] in ('FW-13', 'FW-14')]

    TODO = [('FW-13', 'medium', 'Rule "Historiador-FQDN" ' + CUALQUIERA % 'IT', 'confirmed by config')]

    def test_cualquier_servicio(self):
        motivo, items = self.regla()
        self.assertEqual(items, self.TODO)
        self.assertIn('evaluated from the PDF', motivo)
        self.assertNotIn('Historiador-FQDN', motivo)
        self.assertEqual(self.otras, [('no', 'not applicable')] * 2)
        self.assertEqual(self.regla(Users=['User:LAB/operador1'])[1], self.TODO)   # quién, no qué servicio
        self.assertEqual(self.regla(Destination_Ports=['TCP (6)'])[1], self.TODO)
        self.assertEqual(self.regla(Source_Ports=['TCP (6):1024-65535'])[1], self.TODO)
        self.assertEqual([x[2] for x in self.regla(Source_Ports=['UDP (17):53'])[1]], [
            'Rule "Historiador-FQDN" permits any UDP service from IT to OT, including industrial ports.'])
        # lo que se sabe se afirma: el otro puerto de origen solo agrega
        self.assertEqual(self.regla(Source_Ports=['TCP (6):1024-65535', 'PUERTO-QUE-FALTA'])[1], self.TODO)
        self.assertEqual([x[:2] for x in self.regla('Historiador (disable)')[1]], [('FW-13', 'informational')])

    def test_no_evaluada_y_puertos(self):
        for campos in ({'Applications': ['SSH']}, {'URLs': ['www.example.com']}, {'Time_Range': ['TURNO']},
                       {'Application_Filters': ['Risk: High']}, {'Destination_Ports': ['PUERTO-QUE-FALTA']},
                       {'Source_Ports': ['PUERTO-QUE-FALTA']}):
            with self.subTest(campos=campos):
                motivo, items = self.regla(**campos)
                self.assertEqual(items, [])
                self.assertRegex(motivo, r'^partly evaluated: 1 rule %s: Historiador-FQDN; .*evaluated from the PDF' % A.SIN_RESOLVER)
        self.assertEqual(self.regla(Applications=['SSH'], Destination_Ports=['TCP (6):22'])[1], [
            ('FW-13', 'medium', 'Rule "Historiador-FQDN" permits remote access port tcp/22 (ssh) from IT to OT.', 'confirmed by config')])
        motivo, items = self.regla(Destination_Ports=['TCP (6):23'])   # FW-04
        self.assertEqual((items, 'Historiador-FQDN' in motivo), ([], False))

    @con_dos_lecturas
    def test_un_lado_any(self):
        """any (o vacío) en zona y red incluye todos los dominios, como en FTD; lo no resuelto se nombra sin evaluar."""
        a_ot, todos = dict(Source_Zones=[], Source_Networks=[]), 'EXTERNAL/IT/THIRD-PARTY'
        rdp, texto = dict(Destination_Ports=['TCP (6):3389']), 'Rule "Historiador-FQDN" permits remote access port tcp/3389 (rdp) from %s to OT.'
        for campos, sev, resto in (
                (dict(a_ot, **rdp), 'high', texto), (dict(rdp, Source_Zones=['any'], Source_Networks=['any']), 'high', texto),
                (a_ot, 'high', 'Rule "Historiador-FQDN" ' + CUALQUIERA), (dict(a_ot, Destination_Ports=['TCP (6):443']), None, ''),
                (dict(rdp, Source_Zones=[], Source_Networks=['10.10.0.0/16']), 'medium', texto),   # manda la red
                (dict(rdp, Source_Zones=[], Source_Networks=['10.20.40.0/24']), None, '')):   # OT-DMZ
            with self.subTest(campos=campos):
                motivo, items = self.regla(**campos)
                items = [x[1:3] for x in items if x[0] == 'FW-13']
                self.assertEqual([x[0] for x in items], [sev] if sev else [])
                if sev:
                    # los mapas del fixture no nombran a ningún tercero
                    self.assertIn(items[0][1], (resto % todos, resto % 'EXTERNAL/IT', resto % 'IT'))
                self.assertNotIn('Historiador-FQDN', motivo)
        for zonas, redes in (([], ['RED-QUE-FALTA']), ([], ['10.20.40.0/24', 'RED-QUE-FALTA'])):
            motivo, items = self.regla(Source_Zones=zonas, Source_Networks=redes, **rdp)
            self.assertEqual(items, [])
            self.assertIn('Historiador-FQDN', motivo)

    def test_salida(self):
        for app in ({}, {'Applications': ['HTTPS']}):   # FW-14 no depende del servicio
            _m, items = self.regla(Source_Zones=['OT_SCADA'], Destination_Zones=['OUTSIDE'], **app)
            texto = 'Rule "Historiador-FQDN" permits %s from OT to EXTERNAL.' % ('traffic' if app else 'any service')
            self.assertEqual([x[:3] for x in items], [('FW-14', 'medium', texto)])


COLUMNAS = ('First Packet', 'Last Packet', 'Action', 'Initiator IP', 'Responder IP', 'Destination Port / ICMP Code', 'Protocol',
            'Ingress Security Zone', 'Egress Security Zone', 'Access Control Rule', 'Device', 'Count')


def eventos(*filas):
    """CSV del FMC: (origen, destino, puerto, zona de entrada, zona de salida[, acción[, cuenta[, regla]]])."""
    out = io.StringIO()
    w = csv.writer(out, lineterminator='\n')
    w.writerow(COLUMNAS)
    for src, dst, port, sz, dz, *mas in filas:
        accion, cuenta, regla = (list(mas) + ['Allow', 1, 'r1'][len(mas):])
        proto = 'tcp (6)' if port != 53 else 'udp (17)'
        w.writerow(['2026-11-29 08:00:11', '2026-11-29 09:00:11', accion, src, dst, port, proto, sz, dz, regla, FTD, cuenta])
    return out.getvalue().splitlines()


class TestFlujos(_OT):

    def flujos(self, check, *filas, zonas=ZONAS, redes=(), cobertura=SI):
        run = self.correr({'ev.csv': eventos(*filas)}, zonas, redes)
        self.assertEqual(self.cobertura(run, FTD, check), cobertura)
        self.run_, self.items = run, self.hallazgos(run, FTD, check)
        return [(f['object'], f['severity'], f['description']) for f in self.items]

    def test_fl06_puertos(self):
        nombres = dict((p, n) for p, n in PUERTOS.items() if p != 23)
        filas = [('10.1.0.5', '10.2.0.10', p, 'INSIDE_IT', 'OT_NET') for p in sorted(nombres) + [23, 443, 502]]
        self.assertEqual(sorted(self.flujos('FL-06', *filas)), sorted(
            ('10.1.0.5 -> 10.2.0.10/%d' % p, 'medium', 'Permitted remote access flow tcp/%d (%s) from IT to OT: 1 connections '
             '(rule "r1").' % (p, n)) for p, n in nombres.items()))
        self.assertEqual([[f['object'][-3:] for f in self.hallazgos(self.run_, FTD, c)] for c in ('FL-02', 'FL-01')],
                         [['/23'], ['502']])

    def test_fl07_agrupa_por_origen(self):
        """3 orígenes por 40 destinos: 3 filas."""
        filas = [('10.2.0.%d' % o, '203.0.113.%d' % d, 443, 'OT_NET', 'outside', 'Allow', 3) for o in (1, 2, 3) for d in range(1, 41)]
        self.assertEqual(self.flujos('FL-07', *filas), [
            ('10.2.0.%d' % o, 'medium', 'Permitted outbound flows from 10.2.0.%d (OT) to 40 destinations in EXTERNAL: tcp/443; '
             '120 connections.' % o) for o in (1, 2, 3)])

    def test_fl07_puertos_y_dominios(self):
        filas = [('10.2.0.1', '203.0.113.1', p, 'OT_NET', 'outside', 'Allow', 2) for p in [53] + list(range(8010, 8000, -1))] + [
            ('10.2.0.1', '10.4.0.9', 8001, 'OT_NET', 'PROV', 'Trust')]
        self.assertEqual(self.flujos('FL-07', *filas), [
            ('10.2.0.1', 'medium', 'Permitted outbound flows from 10.2.0.1 (OT) to 2 destinations in EXTERNAL/THIRD-PARTY: '
             + ', '.join('tcp/%d' % p for p in range(8001, 8009)) + ' and 3 more; 23 connections.')])
        self.assertIn(' to 1 destination in THIRD-PARTY: ', self.flujos('FL-07', filas[-1])[0][2])
        self.assertEqual(self.flujos('FL-07', *[('10.2.0.1', '203.0.113.1', 443, sz, dz, accion) for sz, dz, accion in (
            ('OT_NET', 'DMZ_OT', 'Allow'), ('OT_NET', 'INSIDE_IT', 'Allow'), ('DMZ_OT', 'outside', 'Allow'),
            ('OT_NET', 'outside', 'Block'))]), [])
        self.assertEqual(self.flujos('FL-07', ('10.2.0.1', '203.0.113.1', 443, 'OT_NET', 'AREA7'), cobertura=(
            'no', 'partly evaluated: 1 flow not evaluated: no domain for AREA7')), [])

    def test_dos_archivos_en_los_dos_ordenes(self):
        a = eventos(('10.2.0.1', '203.0.113.1', 443, 'OT_NET', 'outside'), ('10.1.0.5', '10.2.0.10', 22, 'INSIDE_IT', 'OT_NET'))
        b = eventos(('10.2.0.1', '203.0.113.2', 80, 'OT_NET', 'outside', 'Allow', 4),
                    ('10.2.0.1', '203.0.113.1', 443, 'OT_NET', 'outside', 'Allow', 5))
        salidas = []
        for x, y in ((a, b), (b, a)):
            run = self.correr({'a.csv': x, 'b.csv': y}, ZONAS)
            salidas.append([[(f['object'], f['description']) for f in self.hallazgos(run, FTD, c)] for c in ('FL-06', 'FL-07')])
        self.assertEqual(salidas[0], salidas[1])
        self.assertIn('to 2 destinations in EXTERNAL: tcp/80, tcp/443; 10 connections.', salidas[0][1][0][1])

    def test_equipo_sin_eventos(self):
        run = self.correr({'a.txt': config('IT_IN permit ip any any')}, ZONAS)
        self.assertEqual([self.cobertura(run, FW, c) for c in ('FL-06', 'FL-07')], [SIN_EVENTOS] * 2)


class TestMuestras(unittest.TestCase):

    def test_muestras_del_repositorio(self):
        """1 FL-06 (RDP de IT a OT) y ninguno de los otros tres."""
        con_catalogo(self)
        muestras = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'samples')
        mapas = dict((k, os.path.join(muestras, 'maps', n)) for k, n in (('zones', 'zones_map.csv'), ('networks', 'networks_map.csv')))
        tmp = tempfile.mkdtemp(prefix='p15_')
        self.addCleanup(shutil.rmtree, tmp, True)
        run = N.run_pipeline(N.Options([os.path.join(muestras, 'inputs')], os.path.join(tmp, 'out'), quiet=True, run_time=N.SELFTEST_RUN_TIME, **mapas))
        self.assertEqual([(f['check'], f['severity']) for f in run.tables['finding_items'] if f['check'] in ('FW-13', 'FW-14', 'FL-06', 'FL-07')],
                         [('FL-06', 'medium')])


if __name__ == '__main__':
    unittest.main()
