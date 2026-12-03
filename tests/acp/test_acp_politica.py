# -*- coding: utf-8 -*-
"""Pruebas unitarias de motor/acp_politica.py (ConfigParser 1.1.0, §13 y §5.2 del diseño de la fase 2).

Objetos y reglas construidos a mano (fmc_acp.ObjectRec / fmc_acp.Rule); IPs de documentación o privadas.
"""

import ipaddress
import os
import sys
import unittest
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(os.path.dirname(HERE))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import acp_politica as P  # noqa: E402
from motor import fmc_acp  # noqa: E402


def O(tipo, nombre, valores):
    return fmc_acp.ObjectRec(tipo, nombre, list(valores), 9)


def N(s):
    return ipaddress.IPv4Network(s)


OBJETOS = [
    O('Network', 'NET-A', ['10.1.0.0/24']),
    O('Network', 'HOST-B', ['192.0.2.10']),
    O('Network', 'RANGO-C', ['192.0.2.1-192.0.2.6']),
    O('Network', 'FQDN-D', ['servidor.example.com']),
    O('Network', 'V6-E', ['2001:db8::/32']),
    O('Network', '10.9.9.9_srv', ['10.50.0.5']),
    O('Object Groups', 'GRP-1', ['NET-A', 'GRP-2']),
    O('Object Groups', 'GRP-2', ['HOST-B', '198.51.100.0/25']),
    O('Object Groups', 'CICLO-1', ['CICLO-2']),
    O('Object Groups', 'CICLO-2', ['CICLO-1', 'HOST-B']),
    O('Geolocation', 'GEO-PAIS', ['Pais de prueba']),
    O('Port', 'HTTPS', ['TCP (6)/443']),
    O('Port', 'ALTO', ['TCP (6)/1-65535']),
    O('Port', 'PING', ['ICMP (1)']),
    O('Port', 'ECO', ['ICMP (1):8']),
    O('Port', 'SNMP', ['UDP (17)/161']),
    O('Object Groups', 'GRP-PUERTOS', ['HTTPS', 'SNMP']),
    O('Object Groups', 'ZG-PLANTA', ['ZONA-OT-1', 'ZONA-OT-2']),
    # C6: objetos nombrados como su propio valor
    O('Network', '192.0.2.20', ['192.0.2.20']),
    O('Network', '192.0.2.30-192.0.2.33', ['192.0.2.30-192.0.2.33']),
    O('Object Groups', 'GRP-PROPIO', ['192.0.2.20', '192.0.2.30-192.0.2.33', 'NET-A']),
    O('Object Groups', '198.51.100.7', ['198.51.100.7', 'HOST-B']),
    O('Port', 'TCP (6)/8443', ['TCP (6)/8443']),
    O('Object Groups', 'GRP-PROPIO-P', ['TCP (6)/8443', 'SNMP']),
    O('Object Groups', 'UDP (17)/514', ['UDP (17)/514']),
    O('Object Groups', 'CICLO-P1', ['CICLO-P2']),
    O('Object Groups', 'CICLO-P2', ['CICLO-P1', 'HTTPS']),
    O('Security Zones', 'ZONA-DMZ', ['eth3']),
    O('Object Groups', 'ZONA-DMZ', ['ZONA-DMZ', 'ZONA-IT']),
    O('Object Groups', 'ZG-CICLO-1', ['ZG-CICLO-2']),
    O('Object Groups', 'ZG-CICLO-2', ['ZG-CICLO-1', 'ZONA-OT-3']),
]
# grupos encadenados más profundos que el tope (P0 -> P1 -> ... -> P9 -> HOST-B)
for _i in range(10):
    OBJETOS.append(O('Object Groups', 'P%d' % _i, ['P%d' % (_i + 1)] if _i < 9 else ['HOST-B']))

IDX = P.Indice(OBJETOS)


class TestRedes(unittest.TestCase):
    def r(self, *vals):
        return P.resolver_redes(IDX, list(vals))

    def test_campo_ausente_es_any(self):
        c = P.resolver_redes(IDX, None)
        self.assertTrue(c.es_any())
        self.assertTrue(P.resolver_redes(IDX, []).es_any())

    def test_literal_any(self):
        self.assertTrue(self.r('any').es_any())

    def test_grupos_anidados(self):
        c = self.r('GRP-1')
        self.assertEqual(sorted(c.elementos), sorted([N('10.1.0.0/24'), N('192.0.2.10/32'), N('198.51.100.0/25')]))
        self.assertFalse(c.unknown)

    def test_ciclo(self):
        c = self.r('CICLO-1')
        self.assertIn(N('192.0.2.10/32'), c.elementos)
        self.assertTrue(any('ciclo' in u for u in c.unknown), c.unknown)
        self.assertFalse(c.es_any())

    def test_profundidad(self):
        c = self.r('P0')
        self.assertEqual(c.elementos, [])
        self.assertTrue(any('profundidad' in u for u in c.unknown), c.unknown)

    def test_rango_a_cidr(self):
        c = self.r('RANGO-C')
        self.assertEqual(c.elementos, [N('192.0.2.1/32'), N('192.0.2.2/31'), N('192.0.2.4/31'), N('192.0.2.6/32')])

    def test_rango_literal(self):
        c = self.r('10.0.0.0-10.0.0.255')
        self.assertEqual(c.elementos, [N('10.0.0.0/24')])

    def test_fqdn_es_unknown(self):
        c = self.r('FQDN-D')
        self.assertEqual(c.elementos, [])
        self.assertTrue(any('FQDN' in u for u in c.unknown))
        self.assertFalse(c.es_any())

    def test_geolocalizacion_es_unknown(self):
        c = self.r('GEO-PAIS')
        self.assertTrue(any('geolocalización' in u for u in c.unknown), c.unknown)

    def test_negado_es_unknown(self):
        c = self.r('!NET-A')
        self.assertEqual(c.elementos, [])
        self.assertTrue(any('negado' in u for u in c.unknown))

    def test_nombre_que_empieza_con_ip_es_objeto(self):
        c = self.r('10.9.9.9_srv')
        self.assertEqual(c.elementos, [N('10.50.0.5/32')])

    def test_objeto_desconocido(self):
        c = self.r('NO-EXISTE')
        self.assertTrue(any('desconocido' in u for u in c.unknown))

    def test_ipv6(self):
        c = self.r('V6-E')
        self.assertTrue(any('IPv6' in u for u in c.unknown))
        self.assertTrue(any('IPv6' in u for u in self.r('2001:db8::1').unknown))

    def test_any_con_desconocido_es_any(self):
        # C7: any absorbe a lo no resuelto; lo no resuelto solo nunca es any (D15)
        for vals in (('any', 'FQDN-D'), ('FQDN-D', 'any'), ('any', 'NO-EXISTE', '192.0.2.9')):
            c = self.r(*vals)
            self.assertTrue(c.es_any(), vals)
            self.assertEqual((c.elementos, c.unknown), ([], []), vals)
        self.assertFalse(self.r('FQDN-D').es_any())
        self.assertFalse(self.r('NO-EXISTE').es_any())

    def test_objeto_nombrado_como_su_ip(self):
        # C6: los valores de un objeto simple son siempre literales
        c = self.r('192.0.2.20')
        self.assertEqual((c.elementos, c.unknown), ([N('192.0.2.20/32')], []))

    def test_rango_nombrado_como_su_valor(self):
        c = self.r('192.0.2.30-192.0.2.33')
        self.assertEqual((c.elementos, c.unknown), ([N('192.0.2.30/31'), N('192.0.2.32/31')], []))

    def test_grupo_con_objetos_nombrados_como_su_valor(self):
        c = self.r('GRP-PROPIO')
        self.assertEqual(c.unknown, [])
        self.assertEqual(sorted(c.elementos), sorted([N('192.0.2.20/32'), N('192.0.2.30/31'), N('192.0.2.32/31'),
                                                      N('10.1.0.0/24')]))

    def test_miembro_en_la_pila_literal(self):
        # grupo nombrado como una IP que se contiene a sí mismo: el miembro es literal, no ciclo
        c = self.r('198.51.100.7')
        self.assertEqual(c.unknown, [])
        self.assertEqual(sorted(c.elementos), [N('192.0.2.10/32'), N('198.51.100.7/32')])

    def test_ciclo_real_sigue_sin_resolver(self):
        c = self.r('CICLO-1')
        self.assertEqual(c.unknown, ['ciclo de grupos (CICLO-1)'])

    def test_literales(self):
        self.assertEqual(self.r('192.0.2.0/24').elementos, [N('192.0.2.0/24')])
        self.assertEqual(self.r('192.0.2.9').elementos, [N('192.0.2.9/32')])


class TestPuertos(unittest.TestCase):
    def r(self, *vals):
        return P.resolver_puertos(IDX, list(vals))

    def test_formas(self):
        self.assertEqual(self.r('HTTPS').elementos, [('tcp', 443, 443)])
        self.assertEqual(self.r('ALTO').elementos, [('tcp', 1, 65535)])
        self.assertEqual(self.r('PING').elementos, [('icmp', 0, 65535)])
        self.assertEqual(self.r('ECO').elementos, [('icmp', 8, 8)])
        self.assertEqual(self.r('TCP (6):443').elementos, [('tcp', 443, 443)])
        self.assertEqual(self.r('TCP (6)').elementos, [('tcp', 0, 65535)])
        self.assertEqual(self.r('UDP (17)/1000-2000').elementos, [('udp', 1000, 2000)])

    def test_grupo_de_puertos(self):
        self.assertEqual(self.r('GRP-PUERTOS').elementos, [('tcp', 443, 443), ('udp', 161, 161)])

    def test_ausente_y_any(self):
        self.assertTrue(P.resolver_puertos(IDX, None).es_any())
        self.assertTrue(self.r('any').es_any())

    def test_desconocido(self):
        c = self.r('PUERTO-RARO')
        self.assertFalse(c.es_any())
        self.assertTrue(c.unknown)

    def test_any_con_desconocido_es_any(self):
        c = self.r('PUERTO-RARO', 'any')
        self.assertTrue(c.es_any())
        self.assertEqual(c.unknown, [])

    def test_objetos_nombrados_como_su_valor(self):
        self.assertEqual((self.r('TCP (6)/8443').elementos, self.r('TCP (6)/8443').unknown),
                         ([('tcp', 8443, 8443)], []))
        c = self.r('GRP-PROPIO-P')
        self.assertEqual((c.elementos, c.unknown), ([('tcp', 8443, 8443), ('udp', 161, 161)], []))
        c = self.r('UDP (17)/514')   # grupo que se contiene a sí mismo con nombre de literal
        self.assertEqual((c.elementos, c.unknown), ([('udp', 514, 514)], []))

    def test_ciclo_real(self):
        c = self.r('CICLO-P1')
        self.assertEqual(c.elementos, [('tcp', 443, 443)])
        self.assertEqual(c.unknown, ['ciclo de grupos (CICLO-P1)'])


class TestZonas(unittest.TestCase):
    def test_grupo_de_zonas(self):
        c = P.resolver_zonas(IDX, ['ZG-PLANTA', 'ZONA-IT'])
        self.assertEqual(c.elementos, ['ZONA-OT-1', 'ZONA-OT-2', 'ZONA-IT'])

    def test_ausente(self):
        self.assertTrue(P.resolver_zonas(IDX, None).es_any())

    def test_miembro_en_la_pila_que_es_zona(self):
        c = P.resolver_zonas(IDX, ['ZONA-DMZ'])
        self.assertEqual((c.elementos, c.unknown), (['ZONA-DMZ', 'ZONA-IT'], []))

    def test_ciclo_real(self):
        c = P.resolver_zonas(IDX, ['ZG-CICLO-1'])
        self.assertEqual(c.elementos, ['ZONA-OT-3'])
        self.assertEqual(c.unknown, ['ciclo de grupos (ZG-CICLO-1)'])
        self.assertTrue(P.resolver_zonas(IDX, ['ZG-CICLO-1', 'any']).es_any())


class TestRegla(unittest.TestCase):
    def regla(self, nombre, campos):
        r = fmc_acp.Rule(3, nombre, 'Mandatory', '3:' + nombre, 7)
        r.fields = OrderedDict(campos)
        return r

    def test_campos_ausentes_y_registro(self):
        r = P.convertir_regla(IDX, self.regla('R (disable)', [('Action', ['Allow'])]), 'x.pdf')
        self.assertTrue(r['disable'])
        self.assertEqual(r['tipo_accion'], 'permit')
        for k in ('zonas_origen', 'zonas_destino', 'redes_origen', 'redes_destino', 'puertos_origen',
                  'puertos_destino'):
            self.assertTrue(r[k].es_any(), k)
        self.assertEqual(r['registro'], {'dc': 'No', 'begin': 'No', 'end': 'No'})
        self.assertEqual(r['referencia'], ('x.pdf', 7))
        self.assertEqual(r['capa7'], [])

    def test_capa7_y_acciones(self):
        r = P.convertir_regla(IDX, self.regla('R', [('Action', ['Trust']), ('Users', ['User:lab\\op1']),
                                                    ('Send Events to Defense Center', ['Yes']),
                                                    ('Log at End of Connection', ['Yes'])]), 'x.pdf')
        self.assertEqual(r['capa7'], ['Users'])
        self.assertEqual(r['registro'], {'dc': 'Yes', 'begin': 'No', 'end': 'Yes'})
        self.assertEqual(P.tipo_accion('Monitor'), 'monitor')
        self.assertEqual(P.tipo_accion('Block with reset'), 'deny')
        self.assertEqual(P.tipo_accion('Interactive Block'), 'deny')
        self.assertEqual(P.tipo_accion('Allow'), 'permit')

    def test_marca_disable(self):
        for n in ('Regla(disable)', 'Regla (Disabled)', 'Regla [disable]', 'Regla-disable', 'Regla disabled'):
            self.assertTrue(P.marcada_disable(n), n)
        self.assertFalse(P.marcada_disable('Disable-Telnet'))


class TestFechas(unittest.TestCase):
    def test_formatos(self):
        self.assertEqual(P.fecha_orden('2026-11-30 10:15:00'), (2026, 11, 30, 10, 15, 0))
        self.assertEqual(P.fecha_orden('Nov 30, 2026 10:15:00'), (2026, 11, 30, 10, 15, 0))
        self.assertEqual(P.fecha_orden('Mon Nov 30 10:15:00 2026'), (2026, 11, 30, 10, 15, 0))
        self.assertIsNone(P.fecha_orden('sin fecha'))

    def test_clave_version(self):
        a = {'ultima_modificacion': '2026-11-30 10:15:00', 'archivo': 'a.pdf'}
        b = {'ultima_modificacion': '2026-12-01 08:00:00', 'archivo': 'b.pdf'}
        c = {'ultima_modificacion': '', 'creado': '2026-12-02 00:00:00 (UTC)', 'archivo': 'c.pdf'}
        self.assertLess(P.clave_version(a)[0], P.clave_version(b)[0])
        self.assertEqual(P.clave_version(c)[1], 'fecha de creación del PDF')


if __name__ == '__main__':
    unittest.main()
