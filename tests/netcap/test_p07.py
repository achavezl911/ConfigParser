# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-07, COR-7): lector de reglas de ASA, FTD e IOS y alias de names. Solo muestras sintéticas."""

import contextlib
import itertools
import os
import re
import sys
import unittest
from unittest import mock

from tests.netcap.test_v150 import N, _Corrida, asa

A = sys.modules['netcap.parsers.acl_cisco']
PORT_NAMES, is_ipv4, make_net = A.PORT_NAMES, A.is_ipv4, A.make_net
CISCO = sys.modules['netcap.parsers.cisco']
RARAS = ('xqz', 'xqz-raro', 'fqdn-group GRUPO7', '"NOMBRE CON ESPACIOS"', 'geolocation MEXICO', 'url-list 12', '(xqz')
OPCIONES = A.OPTION_WORDS + ('object', 'host', 'any', 'eq', 'range', 'permit')

# (texto en la regla, lo que se lee)
DIRECCIONES = [
    ('any', 'any'), ('any4', 'any'), ('any6', 'any6'), ('host 10.1.1.5', '10.1.1.5/32'),
    ('host 10.1.1.5 (srv.lab.example)', '10.1.1.5/32'), ('10.10.0.0 255.255.0.0', '10.10.0.0/16'),
    ('range 10.1.1.5 10.1.1.9', '10.1.1.5-10.1.1.9'), ('object SRV-1', 'object SRV-1'),
    ('object-group REDES', 'object-group REDES'), ('interface CORP', 'interface CORP'),
    ('fqdn srv.lab.example (unresolved)', 'fqdn srv.lab.example'), ('fqdn srv.lab.example', 'fqdn srv.lab.example'),
    ('host 2001:db8::5', '2001:db8::5'), ('2001:db8::/32', '2001:db8::/32'),
    ('HORNOS 255.255.255.0', 'HORNOS 255.255.255.0')]
IDENTIDADES = ['user LAB\\operador7', 'user-group "LAB\\\\Domain Users"', 'security-group tag 40',
               'security-group name PLANTA(tag=12)', 'security-group name Ingenieria Planta(tag=12)',
               'security-group name PLANTA (tag=12)', 'object-group-user OPERADORES', 'object-group-security SGT-1',
               'user LAB\\operador7 security-group tag 40']
PUERTOS = [('', ''), ('eq 502', '502'), ('eq telnet', '23'), ('range 1024 65535', '1024-65535'), ('lt 1024', '0-1023'),
           ('gt 1023', '1024-65535'), ('neq https', 'neq 443'), ('eq puerto-raro', 'puerto-raro')]
IOS = [('any', 'any'), ('host 10.1.1.5', '10.1.1.5/32'), ('10.10.0.0 0.0.255.255', '10.10.0.0/16'),
       ('10.20.5.0 0.0.0.255', '10.20.5.0/24')]
OPC = {'asa': ['', 'log', 'log informational interval 300 (hitcnt=7) 0x5d3f1a22',
               'log disable time-range TURNO inactive',
               'inactive (hitcnt=0) (inactive) 0x5d3f1a22', 'time-range TURNO (hitcnt=7) (inactive) 0x5d3f1a22'],
       'ftd': ['rule-id 268435458 (hitcnt=7) 0x5d3f1a22', 'rule-id 268435458 event-log flow-end (hitcnt=7) 0x5d3f1a22',
               'rule-id 268435458 event-log both time-range TURNO (hitcnt=7) (inactive) 0x5d3f1a22'],
       'ios': ['', 'log', 'log-input', 'time-range TURNO']}


def une(*partes):
    return ' '.join(p for p in partes if p)


def reglas(plataforma):
    """(regla, lo que debe leerse): cada par de direcciones, con puertos y opciones que van rotando."""
    dirs = IOS if plataforma == 'ios' else DIRECCIONES
    opc = OPC[plataforma]
    si, di = ('ifc CORP', 'ifc CTRL') if plataforma == 'ftd' else ('', '')
    for k, ((s, ls), (d, ld)) in enumerate(itertools.product(dirs, dirs)):
        sp, lsp = PUERTOS[k % 3 and k % len(PUERTOS)]
        dp, ldp = PUERTOS[(k // 3 + 1) % len(PUERTOS)]
        ident = IDENTIDADES[k % len(IDENTIDADES)] if plataforma != 'ios' and k % 5 == 0 else ''
        proto, fin = ('tcp', 'udp', '6')[k % 3], opc[k % len(opc)]
        yield (une(('permit', 'deny')[k % 2], proto, si, ident, s, sp, di, d, dp, fin),
               {'src': ls, 'src_port': lsp, 'dst': ld, 'dst_port': ldp, 'protocol': proto,
                'src_if': si[4:], 'dst_if': di[4:]})
        if k % 7 == 0:
            tipo = ('', 'echo', 'unreachable 4', '8', 'object-group ICMP-OK')[k // 7 % 5]
            yield (une('permit icmp', si, s, di, d, tipo, fin),
                   {'src': ls, 'dst': ld, 'dst_port': tipo, 'protocol': 'icmp'})
            yield une('permit ip', si, s, di, d, fin), {'src': ls, 'dst': ld, 'dst_port': '', 'protocol': 'ip'}


def palabras(regla):
    """Las posiciones donde cabe una palabra: entre comillas no hay ninguna."""
    out, junta = [], False
    for w in regla.split(' '):
        if junta:
            out[-1] += ' ' + w
        else:
            out.append(w)
        junta = junta != (w.count('"') % 2 == 1)
    return out


class TestLectura(unittest.TestCase):

    def test_cada_forma_en_cada_lugar(self):
        for plataforma in ('asa', 'ftd', 'ios'):
            for regla, espera in reglas(plataforma):
                ace = A.parse_ace_body(regla)
                self.assertEqual(dict((k, ace[k]) for k in espera), espera, regla)
                self.assertNotIn('unread', ace, regla)
                self.assertEqual('condition' in ace, any(x in regla for x in ('user', 'security')), regla)
                self.assertEqual(ace['log'], ' log' in regla or 'event-log' in regla, regla)
                self.assertEqual(ace['hitcnt'], 0 if 'hitcnt=0' in regla else 7 if 'hitcnt' in regla else None, regla)
                self.assertEqual(ace.get('time_range'), 'TURNO' if 'TURNO' in regla else None, regla)
                self.assertEqual(ace['rule_id'], '268435458' if 'rule-id' in regla else '')
                # '(inactive)' con horario es fuera de horario; la palabra suelta, apagada
                self.assertEqual(ace['inactive'], ' inactive' in regla, regla)

    def test_una_palabra_desconocida_en_cada_posicion(self):
        """La fila queda 'unread' o el dato no cambia; con 'unread', nada parece leído y la regla no se pierde."""
        for plataforma in ('asa', 'ftd', 'ios'):
            total = marcadas = 0
            for k, (regla, _espera) in enumerate(reglas(plataforma)):
                antes, w = A.parse_ace_body(regla), palabras(regla)
                opciones = next((j for j, x in enumerate(w) if x in A.OPTION_WORDS or x.startswith('(hitcnt')), len(w))
                nombre = range(0)   # en el nombre de un grupo de seguridad con su (tag=N), la palabra es del nombre
                if '(tag=' in regla:
                    nombre = range(w.index('name') + 1, next(j for j, x in enumerate(w) if '(tag=' in x) + 1)
                for pos, r in itertools.product(range(len(w) + 1), (0, 3)):   # las palabras van rotando
                    rara = RARAS[(pos + k + r) % len(RARAS)]
                    texto = ' '.join(w[:pos] + [rara] + w[pos:])
                    ace = A.parse_ace_body(texto)
                    total += 1
                    if not ace.get('unread'):
                        self.assertEqual(ace, antes, texto)
                        self.assertTrue(pos > opciones or pos in nombre, texto)
                        continue
                    marcadas += 1
                    self.assertEqual((ace['src'], ace['dst'], ace['src_if'], ace['dst_if']),
                                     ('unknown', 'unknown') + 2 * ('unknown' if 'ifc' in w else '',), texto)
                    self.assertIn(ace['protocol'], (antes['protocol'], 'unknown'), texto)
                    puertos = '' if ace['protocol'] == 'ip' else 'unknown'
                    self.assertEqual((ace['src_port'], ace['dst_port']), (puertos, puertos), texto)
                    for campo in ('action', 'rule_id', 'hitcnt'):
                        self.assertEqual(ace[campo], antes[campo], texto)
                    self.assertFalse(ace['inactive'] and not antes['inactive'], texto)
            self.assertGreater(total, 400, plataforma)
            self.assertGreater(marcadas, total // 2, plataforma)

    def test_las_palabras_del_lector_en_cada_posicion(self):
        """Una palabra que el lector conoce, fuera de lugar: la fila queda 'unread', con su número y su contador, o es
        igual salvo lo que esa palabra dice por sí misma."""
        propias = sorted(A.FIELD_WORDS.union(A.OPTION_WORDS, A.FLOW_EVENTS, ('interval', '5', '(xqz)')))
        dice = {'log': 'log', 'log-input': 'log', 'event-log': 'log', 'inactive': 'inactive'}
        for plataforma in ('asa', 'ftd', 'ios'):
            sin_leer = 0
            for k, (regla, _espera) in enumerate(reglas(plataforma)):
                antes, w = A.parse_ace_body(regla), palabras(regla)
                fin = next((j for j, x in enumerate(w) if x in A.OPTION_WORDS or x.startswith('(hitcnt')), len(w))
                for pos in range(1, len(w) + 1):
                    for p in propias[(k + pos) % 7::7]:     # las palabras van rotando
                        texto = ' '.join(w[:pos] + [p] + w[pos:])
                        ace = A.parse_ace_body(texto)
                        if ace.get('unread'):
                            sin_leer += 1
                            for campo in ('action', 'hitcnt') + ('rule_id',) * (p != 'rule-id'):
                                self.assertEqual(ace[campo], antes[campo], texto)
                            self.assertFalse(ace['inactive'] and not antes['inactive'] and p != 'inactive', texto)
                            continue
                        otros = set(x for x in set(ace).union(antes) if ace.get(x) != antes.get(x)) - set([dice.get(p)])
                        if pos > fin:
                            if not (antes['protocol'] == 'icmp' and p == '5'):
                                self.assertEqual(otros, set(), texto)
                        elif not (p.startswith('any') and 'object-group' in w[pos - 2:pos + 1] or
                                  p in ('log', 'log-input', 'rule-id') and w[pos:pos + 1] in (['4'], ['8']) or
                                  p == 'range' and A.is_ipv4(w[pos]) or
                                  p == 'time-range' and antes['protocol'] == 'icmp' and pos >= fin - 2):
                            # (esas forman otra regla, bien escrita: un horario puede llamarse 'echo')
                            # antes de las opciones, 'object any' o 'echo' sí son un dato: queda escrito con su palabra
                            self.assertTrue(all(p in str(ace[x]) for x in otros), (texto, otros))
            self.assertGreater(sin_leer, 1000, plataforma)

    def test_una_opcion_donde_iria_un_nombre(self):
        """La opción que sigue a una palabra fuera de lugar se lee, no se salta."""
        ftd = ('permit tcp ifc CORP 172.17.0.0 255.255.0.0 ifc CTRL host 192.168.50.17 eq telnet%s rule-id%s 268440001 '
               'event-log both%s time-range TURNO%s (hitcnt=0)%s (inactive) 0x7')
        for p in sorted(A.NAME_AFTER):
            for lugar in range(5):
                texto = ftd % tuple(' ' + p if x == lugar else '' for x in range(5))
                ace = A.parse_ace_body(texto)
                self.assertEqual((ace['unread'], ace['rule_id'], ace['hitcnt'], ace['inactive']),
                                 (True, '268440001', 0, False), texto)
                self.assertTrue(ace['time_range'], texto)
        for ids in ('5 268440001', '268440001 5', 'xqz 268440001', 'log 268440001', 'vlan 10 268440001'):
            ace = A.parse_ace_body('permit ip any any rule-id %s event-log flow-end (hitcnt=3) 0x7' % ids)
            self.assertEqual((ace['unread'], ace['rule_id'], ace['hitcnt']), (True, '268440001', 3), ids)
        # otro número después no cambia el de la regla: es el que va pegado a rule-id
        for palabra, otro, sigue in itertools.product(('xqz', 'vlan', 'host', 'last-hit', 'xqz host', 'eq'),
                                                      ('5', '268440002', '4294967295'),
                                                      (' event-log both', ' time-range TURNO', '')):
            texto = 'permit ip any any rule-id 268440001 %s %s%s (hitcnt=3) 0x7' % (palabra, otro, sigue)
            ace = A.parse_ace_body(texto)
            self.assertEqual((ace['unread'], ace['rule_id'], ace['hitcnt']), (True, '268440001', 3), texto)
        for fin in ('rule-id', 'time-range T time-range U', 'time-range T time-range',
                    'log informational interval rule-id 300', 'log xqz rule-id 5'):
            self.assertTrue(A.parse_ace_body('permit ip any any ' + fin)['unread'], fin)
        # el puerto, detrás de una opción: la regla no queda abierta a todos
        for opcion in ('log', 'inactive', 'event-log', 'time-range TURNO'):
            for puerto in ('eq 23', 'range 1 5', 'object-group PTOS'):
                ace = A.parse_ace_body('permit tcp any any %s %s' % (opcion, puerto))
                self.assertEqual((ace.get('unread'), ace['inactive']), (True, False), (opcion, puerto))

    def test_inactive_entre_parentesis(self):
        """Sin horario, apagada; con horario, fuera de horario; si antes hay algo sin leer, no se sabe: 'unread'."""
        for opciones, apagada, sin_leer in (
                ('(hitcnt=4) (inactive) 0x1a', True, None), ('log (hitcnt=4) (inactive) 0x1a', True, None),
                ('log time-range T (hitcnt=4) (inactive) 0x1a', False, None),
                ('log xqz time-range T (hitcnt=4) (inactive) 0x1a', False, None),
                ('log schedule T (hitcnt=4) (inactive) 0x1a', False, True),
                ('log xqz (hitcnt=4) (inactive) 0x1a', False, True), ('log xqz (inactive)', False, True),
                ('log xqz (hitcnt=4) 0x1a', False, None), ('xqz (hitcnt=4) (inactive) 0x1a', False, True)):
            ace = A.parse_ace_body('permit tcp any any eq 23 ' + opciones)
            self.assertEqual((ace['inactive'], ace.get('unread')), (apagada, sin_leer), opciones)
            self.assertEqual(ace['hitcnt'], 4 if 'hitcnt' in opciones else None)

    def test_una_palabra_que_falta_no_abre_la_regla(self):
        """Una regla cortada en cualquier palabra: lo que falta nunca es 'any'."""
        for plataforma in ('asa', 'ftd', 'ios'):
            for regla, espera in reglas(plataforma):
                w = palabras(regla)
                for pos in range(1, len(w)):
                    ace = A.parse_ace_body(' '.join(w[:pos]))
                    if not ace.get('unread'):
                        self.assertEqual(ace['src'], espera['src'], w[:pos])
                        self.assertTrue(ace['dst'], w[:pos])

    def test_protocolos(self):
        conocidos = list(N.PROTOCOL_NUMBERS) + list(N.PROTOCOL_NUMBERS.values()) + ['ip', 'icmp6', 'igmp'] + \
            [str(x) for x in range(256)]
        for p in conocidos + ['object SVC', 'object-group SVC']:
            ace = A.parse_ace_body('permit %s any4 host 10.1.1.5' % p)
            self.assertEqual((ace['protocol'], ace['src'], ace['dst'], ace.get('unread')),
                             (p, 'any', '10.1.1.5/32', None), p)
        for p in ('xqz', 'inline tcp', '256', '-1', '\u00b2', 'tcp-udp', 'object-group-protocol TCPS',
                  'object-group-service SVC tcp'):
            ace = A.parse_ace_body('permit %s any4 host 10.1.1.5 eq 23' % p)
            self.assertEqual((ace['protocol'], ace['src'], ace['dst'], ace['unread']),
                             ('unknown', 'unknown', 'unknown', True), p)
        ace = A.parse_ace_body('permit tcp xqz any4 host 10.1.1.5 eq 23')
        self.assertEqual((ace['protocol'], ace['unread']), ('tcp', True))   # el protocolo sí se leyó

    def test_un_nombre_no_es_una_opcion(self):
        """'log', 'inactive'… como nombre, o dentro de él, en cada lugar donde va un nombre."""
        lugares = [('object %s', 'any'), ('object-group %s', 'any'), ('any', 'object %s'), ('any', 'object-group %s'),
                   ('host %s', 'any'), ('%s 255.255.0.0', 'any'), ('any', '%s 255.255.0.0'), ('interface %s', 'any'),
                   ('any', 'fqdn %s')]
        for palabra in OPCIONES:
            for nombre in (palabra, palabra + 'istica', 'pcs-' + palabra, palabra + '-mx'):
                for s, d in lugares:
                    if nombre == palabra and ('%s 255' in s + d or 'host' in s and nombre == 'any'):
                        continue
                    regla = 'permit tcp %s %s eq 502' % (s.replace('%s', nombre), d.replace('%s', nombre))
                    ace = A.parse_ace_body(regla)
                    self.assertEqual((ace['log'], ace['inactive'], ace['dst_port']), (False, False, '502'), regla)
                    self.assertFalse('unread' in ace or 'time_range' in ace, regla)
                    self.assertIn(nombre, ace['src'] + ace['dst'], regla)
        self.assertEqual(A.parse_ace_body('permit tcp any any eq login')['dst_port'], '513')

    def test_un_nombre_en_una_fila_sin_leer(self):
        """Con la fila 'unread', un nombre que parece opción no apaga la regla ni le pone horario o registro."""
        for palabra in ('inactive', 'log', 'time-range'):
            for regla in ('permit tcp xqz object %s object-group %s eq 23', 'permit tcp xqz ifc %s any host %s'):
                ace = A.parse_ace_body(regla % (palabra, palabra))
                self.assertEqual((ace['unread'], ace['inactive'], ace['log'], ace.get('time_range')),
                                 (True, False, False, None), regla)
        for regla in ('permit tcp geolocation inactive any eq 23', 'permit tcp any any eq 23 xqz inactive',
                      'permit tcp any any eq 23 log xqz inactive'):
            ace = A.parse_ace_body(regla)
            self.assertEqual((ace['unread'], ace['inactive']), (True, False), regla)
        self.assertTrue(A.parse_ace_body('permit tcp xqz any any log inactive')['inactive'])

    def test_puertos_de_origen_y_grupos(self):
        def lee(regla, redes=()):
            ace = A.parse_ace_body(regla, net_group=redes.__contains__ if redes else None)
            return ace['src'], ace['src_port'], ace['dst'], ace['dst_port'], ace.get('unread')
        for destino, leida in DIRECCIONES:
            if not destino.startswith('object-group'):
                self.assertEqual(lee('permit tcp any object-group PTOS ' + destino),
                                 ('any', 'object-group PTOS', leida, '', None))
        self.assertEqual(lee('permit tcp any object-group REDES object-group PTOS'),
                         ('any', '', 'object-group REDES', 'object-group PTOS', None))
        self.assertEqual(lee('permit tcp any object-group PTOS object-group REDES', ('REDES',)),
                         ('any', 'object-group PTOS', 'object-group REDES', '', None))
        self.assertEqual(lee('permit tcp any object-group P1 object-group REDES object-group P2'),
                         ('any', 'object-group P1', 'object-group REDES', 'object-group P2', None))
        # un grupo de red donde va el puerto: sobra una dirección
        self.assertEqual(lee('permit tcp any any object-group REDES', ('REDES',))[-1], True)
        self.assertEqual(lee('permit tcp any object-group REDES range 1 5', ('REDES',)),
                         ('any', '', 'object-group REDES', '1-5', None))

    def test_accion_desconocida(self):
        ace = A.parse_ace_body('xqz permit tcp any any eq 23')
        self.assertEqual((ace['action'], ace['protocol'], ace['unread']), ('permit', 'unknown', True))
        self.assertEqual(A.parse_ace_body(''), A._new_ace())

    def test_clases(self):
        for clase in ('extended', 'advanced'):
            self.assertEqual(A.clase_acl(clase), '')
            self.assertNotIn('acl_kind', A.leer_ace(clase, 'permit ip any any'))
        for clase, regla in (('ethertype', 'permit any (hitcount=5)'), ('webtype', 'permit url any (hitcnt=5)')):
            ace = A.leer_ace(clase, regla)
            self.assertEqual((ace['acl_kind'], ace['protocol'], ace['action'], ace['hitcnt']),
                             (clase, clase, 'permit', 5))
        for texto, leida in DIRECCIONES + [('10.1.1.5', '10.1.1.5')]:
            ace = A.leer_ace('standard', 'permit %s' % texto)
            self.assertEqual((ace['acl_kind'], ace['protocol'], ace['src'], ace['dst'], ace.get('unread')),
                             ('standard', 'ip', 'any', leida, None))
        ace = A.leer_ace('standard', 'permit xqz 10.1.0.0 255.255.0.0 (hitcnt=3) 0xa1111111')
        self.assertEqual((ace['dst'], ace['unread'], ace['hitcnt']), ('unknown', True, 3))


class _Equipo(object):
    pass


class TestNames(unittest.TestCase):
    TABLA = {'HORNO': '192.168.50.17', 'RED': '172.17.0.0', 'CORP': '172.17.1.66', 'http': '172.17.1.67'}

    def test_tabla(self):
        dev = _Equipo()
        lineas = [(1, 'names'), (2, 'name 192.168.50.17 HORNO'), (3, 'name 172.17.0.0 RED description red de oficinas'),
                  (4, ' name 10.1.1.1 VLAN-1'), (5, 'name no-es-ip X'), (6, 'nameif CORP')]
        self.assertEqual(A.tabla_names(dev, lineas), {'HORNO': '192.168.50.17', 'RED': '172.17.0.0'})
        self.assertEqual(A.tabla_names(dev, ()), {'HORNO': '192.168.50.17', 'RED': '172.17.0.0'})   # otra sección

    def test_donde_va_una_ip(self):
        """{X} es un alias en el lugar de una IP; las demás palabras iguales a un alias (interfaz, puerto…), no."""
        lineas = ['access-list CORP extended permit tcp {RED} 255.255.0.0 eq http host {HORNO} eq http log',
                  'access-list CORP line 3 extended permit tcp host {CORP} range {HORNO} 192.168.50.20 (hitcnt=3) 0x1a',
                  'access-list CORP advanced permit tcp ifc CORP {RED} 255.255.0.0 ifc CORP host {http} rule-id 5',
                  'access-list HORNO standard permit {RED} 255.255.0.0', 'access-list HORNO standard permit host {RED}',
                  'route CORP {RED} 255.255.0.0 {CORP} 1', 'route CORP 0.0.0.0 0.0.0.0 {CORP} 1',
                  'telnet {RED} 255.255.0.0 CORP', 'ssh {RED} 255.255.0.0 CORP', 'http {RED} 255.255.0.0 CORP',
                  ' host {HORNO}', ' subnet {RED} 255.255.0.0', ' range {CORP} {http}', ' network-object host {HORNO}',
                  '  network-object {RED} 255.255.0.0', 'logging host CORP {HORNO}',
                  'snmp-server host CORP {HORNO} community *',
                  'ntp server {HORNO} source CORP', 'aaa-server RED (CORP) host {HORNO}',
                  'nat (CORP) 1 {RED} 255.255.0.0',
                  ' nat (CORP,WAN) static {http}', 'global (CORP) 1 {http}',
                  'static (CORP,WAN) {http} {HORNO} netmask 255.255.255.255',
                  'static (CORP,WAN) tcp {CORP} http {HORNO} http netmask 255.255.255.255',
                  ' ip address {CORP} 255.255.255.0 standby {http}']
        for x in lineas:
            sin, con = x, x
            for k, ip in self.TABLA.items():
                sin, con = sin.replace('{%s}' % k, k), con.replace('{%s}' % k, ip)
            self.assertEqual(A.sin_alias(self.TABLA, sin), con)
            self.assertEqual(A.sin_alias({}, sin), sin)
        self.assertEqual(set(x.split()[0] for x in lineas), set(A.ALIAS_POS))

    def test_donde_no_va(self):
        for x in ('access-list CORP remark host HORNO 255.255.0.0', 'access-list CORP line 2 remark host HORNO',
                  'access-list CORP extended permit tcp object HORNO object-group RED eq http',
                  'access-list CORP extended permit object HORNO interface CORP any range http http',
                  'access-list CORP extended permit tcp any object host host 10.1.1.1',
                  'access-group HORNO in interface CORP', 'interface HORNO', ' nameif CORP', ' description host HORNO',
                  'object network HORNO', ' network-object object HORNO', ' group-object RED', 'http server enable',
                  'nat (CORP,WAN) source static HORNO HORNO destination static RED RED', 'name 192.168.50.17 HORNO',
                  'static (CORP,WAN) 10.1.1.1 access-list HORNO', 'logging trap CORP', 'route CORP', 'ssh', '', '  '):
            self.assertEqual(A.sin_alias(self.TABLA, x), x)


def _lector_161():
    """El parse_ace_body de la 1.6.1, copiado sin cambios salvo el ancho: lo que él leía bien no se puede perder."""
    ADDR_START = ('any', 'any4', 'any6', 'host', 'object', 'object-group', 'interface', 'ifc')
    PORT_OPS = ('eq', 'neq', 'lt', 'gt', 'range')

    def port_number(tok):
        """Nombre o número de puerto -> número (None si desconocido)."""
        if tok is None:
            return None
        t = tok.lower()
        if t.isdigit():
            return int(t)
        return PORT_NAMES.get(t)

    def _take_addr(toks, i):
        """Lee una dirección de una ACE ASA desde toks[i]. Devuelve (texto, i_nuevo)."""
        if i >= len(toks):
            return '', i
        t = toks[i]
        if t in ('any', 'any4', 'any6'):
            return 'any', i + 1
        if t == 'host' and i + 1 < len(toks):
            return toks[i + 1] + '/32' if is_ipv4(toks[i + 1]) else toks[i + 1], i + 2
        if t in ('object', 'object-group', 'interface', 'object-group-network-service', 'fqdn') and i + 1 < len(toks):
            return '%s %s' % (t, toks[i + 1]), i + 2
        if t in ('user', 'user-group', 'object-group-user', 'security-group',
                 'object-group-security') and i + 1 < len(toks):
            return _take_addr(toks, i + 2)
        if is_ipv4(t) and i + 1 < len(toks) and is_ipv4(toks[i + 1]):
            net = make_net(t, toks[i + 1])
            return (str(net) if net is not None else '%s %s' % (t, toks[i + 1])), i + 2
        if '/' in t or ':' in t:
            return t, i + 1
        return t, i + 1

    def _take_port(toks, i):
        """Lee un operador de puerto (eq/range/lt/gt/neq). Devuelve (texto, i_nuevo)."""
        if i >= len(toks):
            return '', i
        op = toks[i]
        if op == 'eq' and i + 1 < len(toks):
            p = port_number(toks[i + 1])
            return (str(p) if p is not None else toks[i + 1]), i + 2
        if op == 'range' and i + 2 < len(toks):
            a, b = port_number(toks[i + 1]), port_number(toks[i + 2])
            return '%s-%s' % (a if a is not None else toks[i + 1], b if b is not None else toks[i + 2]), i + 3
        if op == 'lt' and i + 1 < len(toks):
            p = port_number(toks[i + 1])
            return ('0-%d' % (p - 1) if p else 'lt ' + toks[i + 1]), i + 2
        if op == 'gt' and i + 1 < len(toks):
            p = port_number(toks[i + 1])
            return ('%d-65535' % (p + 1) if p is not None else 'gt ' + toks[i + 1]), i + 2
        if op == 'neq' and i + 1 < len(toks):
            return 'neq ' + toks[i + 1], i + 2
        return '', i

    def parse_ace_body(body, net_group=None):
        """Interpreta el cuerpo de una ACE de ASA/FTD (desde la acción).

        net_group(nombre) -> True si el object-group es de red (se conoce en la configuración); resuelve la
        ambigüedad 'object-group A object-group B' (A puede ser grupo de puertos de origen o red destino).
        """
        ace = {'action': '', 'protocol': '', 'src_if': '', 'src': '', 'src_port': '', 'dst_if': '', 'dst': '',
               'dst_port': '', 'rule_id': '', 'hitcnt': None, 'inactive': False, 'log': False}
        m = re.search(r'\(hitcnt=(\d+)\)', body)
        if m:
            ace['hitcnt'] = int(m.group(1))
        if re.search(r'\binactive\b', body):
            ace['inactive'] = True
        m = re.search(r'\brule-id (\d+)', body)
        if m:
            ace['rule_id'] = m.group(1)
        m = re.search(r'\btime-range (\S+)', body)
        if m:
            ace['time_range'] = m.group(1)   # ACE condicionada: no cubre siempre a las siguientes
        if re.search(r'\b(?:log|event-log)\b', body):
            ace['log'] = True
        core = re.split(r'\s(?:rule-id|log|event-log|time-range|inactive|\(hitcnt=)', ' ' + body, maxsplit=1)[0].split()
        if not core:
            return ace
        i = 0
        ace['action'] = core[i].lower()
        i += 1
        if i < len(core):
            if core[i] in ('object-group', 'object') and i + 1 < len(core):
                ace['protocol'] = '%s %s' % (core[i], core[i + 1])
                i += 2
            else:
                ace['protocol'] = core[i].lower()
                i += 1
        if i + 1 < len(core) and core[i] == 'ifc':
            ace['src_if'] = core[i + 1]
            i += 2
        ace['src'], i = _take_addr(core, i)
        if i < len(core) and core[i] in PORT_OPS:
            ace['src_port'], i = _take_port(core, i)
        elif (i + 2 < len(core) and core[i] == 'object-group' and
              not (net_group is not None and net_group(core[i + 1]))):
            nxt = core[i + 2]
            src_port = False
            if nxt != 'object-group' and (nxt in ADDR_START or is_ipv4(nxt)):
                src_port = True   # 'object-group A host X': A solo puede ser de puertos de origen
            elif nxt == 'object-group' and i + 3 < len(core):
                after = core[i + 4:]
                if (after and (after[0] in PORT_OPS or after[0] == 'object-group')) or \
                        (net_group is not None and net_group(core[i + 3])):
                    src_port = True
            if src_port:
                ace['src_port'] = 'object-group ' + core[i + 1]
                i += 2
        if i + 1 < len(core) and core[i] == 'ifc':
            ace['dst_if'] = core[i + 1]
            i += 2
        ace['dst'], i = _take_addr(core, i)
        if i < len(core) and core[i] in PORT_OPS:
            ace['dst_port'], i = _take_port(core, i)
        elif i + 1 < len(core) and core[i] == 'object-group':
            ace['dst_port'] = 'object-group ' + core[i + 1]
            i += 2
        elif i < len(core) and ace['protocol'] in ('icmp', 'icmp6', '1', '58'):
            ace['dst_port'] = core[i]  # tipo ICMP (echo, unreachable, número...)
            i += 1
        return ace

    return parse_ace_body


class TestContraLa161(unittest.TestCase):
    """Ninguna regla bien escrita queda 'unread' ni cambia, aunque sus números o sus nombres parezcan otra cosa."""

    REDES = [('any', 'any'), ('any4', 'any'), ('any6', 'any6'), ('0.0.0.0 0.0.0.0', '0.0.0.0/0'),
             ('224.0.0.0 240.0.0.0', '224.0.0.0/4'), ('224.0.0.0 255.255.255.0', '224.0.0.0/24'),
             ('192.0.0.0 255.255.255.0', '192.0.0.0/24'), ('128.0.0.0 128.0.0.0', '128.0.0.0/1'),
             ('255.255.255.255 255.255.255.255', '255.255.255.255/32'), ('10.1.0.0 255.255.0.0', '10.1.0.0/16'),
             ('host 0.0.0.0', '0.0.0.0/32'), ('host 255.255.255.255', '255.255.255.255/32'),
             ('host 10.1.1.5', '10.1.1.5/32'), ('host 2001:db8::5', '2001:db8::5'), ('::/0', '::/0'),
             ('2001:db8::/32', '2001:db8::/32'), ('range 0.0.0.0 255.255.255.255', '0.0.0.0-255.255.255.255'),
             ('range 224.0.0.0 240.0.0.0', '224.0.0.0-240.0.0.0'), ('range 10.1.1.5 10.1.1.5', '10.1.1.5-10.1.1.5'),
             ('object SRV', 'object SRV'), ('object any', 'object any'), ('object-group REDES', 'object-group REDES'),
             ('interface WAN', 'interface WAN'), ('fqdn a.lab.example (resolved)', 'fqdn a.lab.example'),
             ('RED-CORP 255.255.0.0', 'RED-CORP 255.255.0.0')]
    PUERTOS = [('', ''), ('eq 23', '23'), ('eq telnet', '23'), ('range 1 65535', '1-65535'), ('range ftp 23', '21-23'),
               ('lt 1024', '0-1023'), ('gt 1023', '1024-65535'), ('neq 443', 'neq 443')]
    TIPOS = [('', ''), ('echo', 'echo'), ('8', '8'), ('unreachable 13', 'unreachable 13'),
             ('ttl-exceeded', 'ttl-exceeded'), ('object-group TIPOS', 'object-group TIPOS')]
    INTERFACES = ('CORP', 'inside', 'host', 'user', 'object', 'range', 'log', 'eq', 'tag', 'name', 'echo', '10', 'ifc',
                  'WAN_2')     # 'any' no: 'ifc any object-group X' tiene dos lecturas
    USUARIOS = ('user LAB\\op7', 'user any', 'user none', 'user LAB\\log', 'user-group "LAB\\\\Domain Users"', 
                'user host', 'object-group-user OPS', 'object-group-security SGT', 'security-group tag 40',
                'security-group name ING(tag=12)')
    HORARIOS = ('NOCHE', 'any-day', 'echo', '24', 'host', 'both')

    def reglas(self, ftd):
        """(regla, la fila que debe dar), con cada par de direcciones y lo demás rotando."""
        k = 0
        for proto in ('ip', 'tcp', 'udp', 'icmp', 'gre', '97', 'object SVC', 'object-group SVC'):
            for (s, ls), (d, ld) in itertools.product(self.REDES, self.REDES):
                k += 1
                ace = dict(A._new_ace(), action=('permit', 'deny')[k % 2], protocol=proto, src=ls, dst=ld)
                sp = dp = si = di = quien = ''
                if proto in ('tcp', 'udp'):
                    sp, ace['src_port'] = self.PUERTOS[k // 3 % 8 if k % 3 == 0 else 0]
                    dp, ace['dst_port'] = self.PUERTOS[k % 8]
                elif proto == 'icmp':
                    dp, ace['dst_port'] = self.TIPOS[k % 6]
                if ftd:
                    ace['src_if'], ace['dst_if'] = self.INTERFACES[k % 14], self.INTERFACES[k // 14 % 14]
                    si, di = 'ifc ' + ace['src_if'], 'ifc ' + ace['dst_if']
                if k % 4 == 0:
                    quien, ace['condition'] = self.USUARIOS[k // 4 % 10], 'user or security group'
                fin = 'rule-id 268440001' if ftd else ''
                ace['rule_id'] = fin[8:]
                ace['log'] = k % 5 < 3
                if ace['log']:
                    fin += ' event-log both' if ftd else (' log', ' log disable', ' log 5 interval 300')[k % 5]
                if k % 6 == 0:
                    ace['time_range'] = self.HORARIOS[k // 6 % 6]
                    fin += ' time-range ' + ace['time_range']
                if k % 7 < 5:
                    ace['hitcnt'] = k % 7
                    ace['inactive'] = k % 11 == 0 and k % 6 != 0
                    fin += ' (hitcnt=%d)%s 0x5d3f1a22' % (k % 7, ' (inactive)' if k % 11 == 0 else '')
                yield une(ace['action'], proto, si, quien, s, sp, di, d, dp, fin.strip()), ace

    def test_combinaciones(self):
        vieja = _lector_161()
        for ftd in (False, True):
            iguales = 0
            for regla, espera in self.reglas(ftd):
                self.assertEqual(A.parse_ace_body(regla), espera, regla)
                espera.pop('condition', None)
                iguales += vieja(regla) == espera
            self.assertGreater(iguales, 1000)     # la 1.6.1 leía bien muchas: la comparación no está vacía

    def test_muestras(self):
        """Las reglas de las muestras se leen igual que en la 1.6.1, campo por campo."""
        vieja, base, vistas = _lector_161(), os.path.dirname(os.path.abspath(__file__)), set()
        for carpeta, _dirs, archivos in os.walk(base):
            for nombre in archivos:
                if nombre.endswith('.txt'):
                    with open(os.path.join(carpeta, nombre), encoding='utf-8', errors='replace') as fh:
                        vistas.update(re.findall(
                            r'access-list \S+ (?:line \d+ )?(?:extended|advanced) ((?!remark).*\S)', fh.read()))
        self.assertGreater(len(vistas), 20)
        for regla in sorted(vistas):
            self.assertEqual(A.parse_ace_body(regla), vieja(regla), regla)


class TestDePuntaAPunta(_Corrida):
    """La configuración de un ASA con el lector puesto en parsers.cisco (después del enganche, es el suyo)."""

    n = 0

    def filas(self, *lineas):
        self.n += 1
        viejo = CISCO._parse_asa_config

        def con_alias(block, dev, ctx):
            tabla = A.tabla_names(dev, block.lines)
            block.lines = [(n, A.sin_alias(tabla, t)) for n, t in block.lines]
            return viejo(block, dev, ctx)
        with contextlib.ExitStack() as st:
            for nombre in ('parse_ace_body', '_take_addr', '_take_port'):
                st.enter_context(mock.patch.object(CISCO, nombre, getattr(A, nombre), create=True))
            st.enter_context(mock.patch.object(CISCO, '_parse_asa_config', con_alias))
            run = self.corrida({'fw.txt': asa('lab-fw-07', 'show running-config', list(lineas) +
                                              ['access-group CORP_in in interface outside'])}, 'in%d' % self.n)
        self.run_ = run
        return [r for r in run.tables['acl_entries'] if r['device_id'] == 'lab-fw-07']

    def test_alias_y_nombres_que_parecen_opciones(self):
        r = self.filas('names', 'name 192.168.50.17 HORNO-3', 'name 172.17.0.0 RED-CORP',
                       'access-list CORP_in extended permit tcp RED-CORP 255.255.0.0 host HORNO-3 eq 502',
                       'access-list CORP_in extended permit tcp object-group logistica-mx object PLC7-inactive eq 502',
                       'telnet RED-CORP 255.255.0.0 outside')
        self.assertEqual([(x['src'], x['dst'], x['dst_port']) for x in r],
                         [('172.17.0.0/16', '192.168.50.17/32', '502'),
                          ('object-group logistica-mx', 'object PLC7-inactive', '502')])
        self.assertTrue([f for f in self.hallazgos(self.run_, 'lab-fw-07', 'MG-01') if '172.17.0.0' in str(f)])

    def test_sombra(self):
        """any6 no tapa a IPv4, ni un código ICMP al tipo entero, ni un puerto que se llama 'login' a otro."""
        https = 'access-list CORP_in extended permit tcp 172.17.1.0 255.255.255.0 host 192.168.50.17 eq https'
        for a, b, tapa in (
                ('access-list CORP_in extended deny ip any6 any6', https, False),
                ('access-list CORP_in extended deny ip any4 any4', https, True),
                (https.replace('https', 'login'), https, False),
                ('access-list CORP_in extended deny icmp any4 any4 unreachable 4',
                 'access-list CORP_in extended permit icmp any4 any4 unreachable', False)):
            self.assertEqual(len(self.filas(a, b)), 2)
            self.assertEqual(bool(self.hallazgos(self.run_, 'lab-fw-07', 'FW-03')), tapa, a)

    @unittest.skipUnless(hasattr(CISCO, 'leer_ace'), 'politicas.vistas changes when this module is connected')
    def test_vistas(self):
        """Las dos líneas de politicas.vistas que cambian al conectar el lector."""
        pre = 'access-list CORP_in extended '
        permit = pre + 'permit icmp 172.17.1.0 255.255.255.0 host 192.168.50.17 %s'

        def sombra(tapa, tipo):
            self.assertEqual(len(self.filas(pre + 'deny icmp any4 any4 ' + tapa, permit % tipo)), 2)
            return (bool(self.hallazgos(self.run_, 'lab-fw-07', 'FW-03')),
                    [c['evaluated'] for c in self.run_.tables['checks_coverage']
                     if (c['check'], c['device_id']) == ('FW-03', 'lab-fw-07')])
        # un tipo sin código cubre a su código; un código, ni a otro ni al tipo entero
        for tapa, tipo, espera in (('unreachable', 'unreachable 4', True), ('unreachable', 'unreachable', True),
                                   ('', 'unreachable 4', True), ('unreachable 4', 'unreachable', False),
                                   ('unreachable 4', 'unreachable 1', False), ('echo', 'unreachable 4', False)):
            self.assertEqual(sombra(tapa, tipo), (espera, ['yes']), (tapa, tipo))
        # un tipo que no se leyó, en cualquiera de las dos, no permite decir que no hay sombra
        for tapa, tipo in (('echo xqz', 'echo'), ('echo', 'echo xqz'), ('echo xqz', 'echo xqz'), ('xqz', 'echo')):
            hay, evaluada = sombra(tapa, tipo)
            self.assertFalse(hay or 'yes' in evaluada or not evaluada, (tapa, tipo))
        # una lista ethertype o webtype no es parte de la política
        for clase, reglas_ in (('ethertype', ('permit ipx', 'permit bpdu', 'deny any')),
                               ('webtype', ('permit url any', 'deny url any'))):
            lineas = ['access-list CORP_in %s %s' % (clase, x) for x in reglas_]
            self.assertEqual(len(self.filas(*lineas)), len(reglas_))
            self.assertEqual([f for f in self.run_.tables['finding_items'] if f['check'].startswith('FW-0')], [], clase)
            self.assertEqual([c for c in self.run_.tables['checks_coverage'] if 'CORP_in' in c['reason']], [], clase)


if __name__ == '__main__':
    unittest.main()
