# -*- coding: utf-8 -*-
"""Pruebas de COR-14 (1.8.0): celdas partidas entre páginas y grupos de distinto tipo con el mismo nombre.

fixture/acp_partido.pdf es sintético (htmldoc, tablas de generar_fixture.py): sus reglas ocupan más de una página. Lo
demás se construye a mano: elementos ya extraídos del PDF y objetos del reporte.
"""

import collections
import itertools
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(os.path.dirname(HERE))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import acp_politica as P  # noqa: E402
from motor import fmc_acp  # noqa: E402

PDF = os.path.join(HERE, 'fixture', 'acp_partido.pdf')

Trozo = collections.namedtuple('Trozo', 'text x x1 size font fobj')
COL = (50.0, 300.0)
ALTO = 792.0


def linea(texto, col, top, pagina, sombra=0, negrita=False):
    L = fmc_acp.Line(Trozo(texto, COL[col], COL[col] + 40, 8.0, 'Arial-Bold' if negrita else 'Arial', None), top, pagina)
    L.sig = (sombra,)
    return L


def titulo(texto, top, pagina):
    return fmc_acp.Header(linea(texto, 0, top, pagina, negrita=True))


def tablas(items):
    lay = fmc_acp.ReportLayout.__new__(fmc_acp.ReportLayout)
    lay.items = items
    lay.merges = []
    lay.row_pairs = lay.same_shade_pairs = 0
    lay.page_heights = dict((n, ALTO) for n in range(1, 9))
    return [(t.header.text, [[[L.text for L in c.lines] for c in r.cells] for r in t.rows]) for t in lay.tables()]


class PdfPartido(unittest.TestCase):

    def test_se_lee_igual_que_lo_escrito(self):
        rep = fmc_acp.parse_report(PDF)
        self.assertEqual([i.detail for i in rep.issues if i.level == 'ERROR'], [])
        self.assertTrue(rep.merges, 'la muestra debe tener celdas partidas entre páginas')
        self.assertEqual([r.number for r in rep.rules], [1, 2, 3, 4, 5])
        for r in rep.rules:
            i = r.number
            self.assertEqual(r.name, 'Regla %02d' % i)
            self.assertEqual(r.fields['Source Networks'],
                             ['RED-CORP'] + ['172.17.%d.%d' % (i, j) for j in range(1, 9 + i % 7)])
            self.assertEqual(r.fields['Destination Networks'], ['192.168.50.%d' % j for j in range(1, 6 + i % 5)])
            self.assertEqual(r.fields['Destination Ports'], ['MODBUS-PTAR'])
            self.assertEqual(r.fields['Comments'], ['Alta por folio %d' % (400 + i)])


class EncabezadoRepetido(unittest.TestCase):
    """El encabezado repetido está arriba de la página, se escriba antes o después del resto de la celda."""

    def items(self, paginas, resto, despues):
        """Una tabla de tres filas cuya segunda ocupa 'paginas' páginas más, con 'resto' líneas en cada una."""
        out = [titulo('1:R', 700, 1), linea('A', 0, 715, 1), linea('a', 1, 715, 1),
               linea('B', 0, 730, 1, 1), linea('b0', 1, 730, 1, 1)]
        valores = ['b0']
        for p in range(2, 2 + paginas):
            cab = [titulo('1:R', 46, p)]
            # las páginas intermedias llegan hasta abajo
            tops = [60 + 9.5 * k for k in range(resto)]
            if p < 1 + paginas:
                tops = [ALTO - 60 - 9.5 * k for k in range(resto)][::-1]
            cel = [linea('b%d.%d' % (p, k), 1, t, p, 1) for k, t in enumerate(tops)]
            valores += [L.text for L in cel]
            out += cel + cab if despues else cab + cel
        p = 1 + paginas
        out += [linea('C', 0, 400, p), linea('c', 1, 400, p)]
        return out, [('1:R', [[['A'], ['a']], [['B'], valores], [['C'], ['c']]])]

    def test_antes_o_despues_del_resto(self):
        for paginas, resto, despues in itertools.product((1, 2, 3), (1, 2, 5), (False, True)):
            with self.subTest(paginas=paginas, resto=resto, despues=despues):
                items, esperado = self.items(paginas, resto, despues)
                self.assertEqual(tablas(items), esperado)

    def test_otra_tabla_con_el_mismo_titulo(self):
        """Debajo del resto, el mismo título es el de otra tabla: no se juntan."""
        for resto in (1, 2, 5):
            with self.subTest(resto=resto):
                items, esperado = self.items(1, resto, True)
                quitar = [x for x in items if isinstance(x, fmc_acp.Header) and x.page == 2]
                items = [x for x in items if x not in quitar][:-2]
                items += [titulo('1:R', 300, 2), linea('D', 0, 315, 2), linea('d', 1, 315, 2)]
                self.assertEqual(tablas(items), [('1:R', esperado[0][1][:2]), ('1:R', [[['D'], ['d']]])])

    def test_dos_tablas_en_la_misma_pagina(self):
        items = [titulo('T', 100, 1), linea('A', 0, 115, 1), linea('a', 1, 115, 1),
                 titulo('T', 200, 1), linea('B', 0, 215, 1), linea('b', 1, 215, 1)]
        self.assertEqual(tablas(items), [('T', [[['A'], ['a']]]), ('T', [[['B'], ['b']]])])

    def test_el_encabezado_se_repite_una_vez_por_pagina(self):
        """Tras el encabezado repetido, otro igual en la misma página abre otra tabla aunque no haya filas en medio."""
        items = [titulo('T', 700, 1), linea('A', 0, 715, 1), linea('a', 1, 715, 1), titulo('T', 46, 2),
                 titulo('T', 200, 2), linea('B', 0, 215, 2), linea('b', 1, 215, 2)]
        self.assertEqual(tablas(items), [('T', [[['A'], ['a']]]), ('T', [[['B'], ['b']]])])


def O(tipo, nombre, valores):
    return fmc_acp.ObjectRec(tipo, nombre, list(valores), 9)


BASE = [O('Network', 'RED-A', ['10.1.0.0/16']), O('Network', 'HOST-B', ['10.2.0.5']), O('Port', 'WEB', ['TCP (6)/443']),
        O('Port', 'SYSLOG', ['UDP (17)/514']), O('Security Zones', 'Z-IT', ['eth1']), O('Security Zones', 'Z-OT', ['eth2']),
        O('URL', 'SITIO', ['http://www.example.com']), O('VLAN Tag', 'V-100', ['100']), O('Geolocation', 'PAIS', ['Pais']),
        O('Object Groups', 'G-VLAN', ['V-100']),
        # nombres que son de varios tipos a la vez
        O('Network', 'RED-PUERTO', ['10.4.0.0/16']), O('Port', 'RED-PUERTO', ['TCP (6)/8080']),
        O('Network', 'RED-ZONA', ['10.5.0.0/16']), O('Security Zones', 'RED-ZONA', ['eth3']),
        O('Object Groups', 'G-RED', ['RED-A']), O('Object Groups', 'G-PUERTO', ['WEB']), O('Object Groups', 'G-ZONA', ['Z-IT']),
        O('Object Groups', 'G-URL', ['SITIO'])]
# formas de escribir los miembros de un grupo de cada tipo
MIEMBROS = {
    'network': (['RED-A', 'HOST-B'], ['G-RED'], ['10.3.0.0/24'], ['10.3.0.1-10.3.0.9', 'RED-A'], ['2001:db8::/32'],
                ['RED-A', 'SIN-DEFINIR'], ['RED-A', 'srv.example.com'], ['PAIS']),
    'port': (['WEB', 'SYSLOG'], ['G-PUERTO'], ['TCP (6)/502'], ['WEB', 'SIN-DEFINIR']),
    'zone': (['Z-IT', 'Z-OT'], ['G-ZONA'], ['Z-IT', 'SIN-DEFINIR'], ['Z-IT', 'planta.norte']),
    'url': (['SITIO'], ['G-URL'], ['http://portal.example.com/x'], ['portal.example.com/x']),
    'other': (['V-100'], ['G-VLAN']),
}
SIN_TIPO = (['SIN-DEFINIR'], [])
# grupos que pueden ser de varios tipos, o cuyos miembros se contradicen
DUDOSOS = {
    'network': (['RED-PUERTO'], ['RED-ZONA'], ['srv.example.com'], ['RED-A', 'WEB']),
    'port': (['RED-PUERTO'], ['RED-A', 'WEB']),
    'zone': (['RED-ZONA'], ['srv.example.com'], ['100'], ['Z-IT', 'RED-A']),
}
AMBIGUO = (False, [], ['ambiguous object name (COMUN)'])
RESOLVER = {'network': P.resolver_redes, 'port': P.resolver_puertos, 'zone': P.resolver_zonas}


def resolver(campo, objetos, nombre='COMUN'):
    c = RESOLVER[campo](P.Indice(BASE + objetos), [nombre])
    return c.any, c.elementos, c.unknown


class GruposConElMismoNombre(unittest.TestCase):

    def test_cada_campo_usa_el_grupo_de_su_tipo(self):
        """Todos los pares de tipos, en los dos órdenes: sale lo mismo que si el otro grupo no existiera."""
        n = 0
        for campo in RESOLVER:
            for otro in MIEMBROS:
                if otro == campo:
                    continue
                for suyo, ajeno in itertools.product(MIEMBROS[campo], MIEMBROS[otro]):
                    a, b = O('Object Groups', 'COMUN', suyo), O('Object Groups', 'COMUN', ajeno)
                    solo = resolver(campo, [a])
                    for orden in ([a, b], [b, a]):
                        with self.subTest(campo=campo, suyo=suyo, ajeno=ajeno, primero=orden[0].values):
                            self.assertEqual(resolver(campo, orden), solo)
                    n += 1
        self.assertGreater(n, 50)

    def test_un_grupo_sin_tipo_no_gana_al_que_lo_tiene(self):
        for campo in RESOLVER:
            for suyo, ajeno in itertools.product(MIEMBROS[campo], SIN_TIPO):
                a, b = O('Object Groups', 'COMUN', suyo), O('Object Groups', 'COMUN', ajeno)
                with self.subTest(campo=campo, suyo=suyo, ajeno=ajeno):
                    self.assertEqual(resolver(campo, [b, a]), resolver(campo, [a]))

    def test_zona_con_el_nombre_de_otro_grupo(self):
        """La zona suelta se queda como zona aunque un grupo de redes, puertos o URL se llame igual."""
        for otro in ('network', 'port', 'url', 'other'):
            for ajeno in MIEMBROS[otro]:
                with self.subTest(ajeno=ajeno):
                    self.assertEqual(resolver('zone', [O('Object Groups', 'COMUN', ajeno)]), (False, ['COMUN'], []))

    def test_solo_un_grupo_de_otro_tipo(self):
        """Redes y puertos: nunca any ni elementos; queda sin resolver, con el motivo."""
        for campo in ('network', 'port'):
            for otro in MIEMBROS:
                if otro == campo:
                    continue
                for ajeno in MIEMBROS[otro]:
                    with self.subTest(campo=campo, ajeno=ajeno):
                        self.assertEqual(resolver(campo, [O('Object Groups', 'COMUN', ajeno)]),
                                         (False, [], ['object of another type (COMUN)']))

    def test_la_zona_declarada_manda_sobre_cualquier_grupo(self):
        zona = O('Security Zones', 'COMUN', ['eth9'])
        todos = [m for ms in MIEMBROS.values() for m in ms] + [m for ms in DUDOSOS.values() for m in ms] + list(SIN_TIPO)
        for m in todos:
            g = O('Object Groups', 'COMUN', m)
            for orden in ([zona, g], [g, zona]):
                with self.subTest(miembros=m, primero=orden[0].otype):
                    self.assertEqual(resolver('zone', orden), (False, ['COMUN'], []))

    def test_zona_dentro_de_un_grupo_homonimo(self):
        """Solo se expande si el grupo es con seguridad de zonas."""
        zona, red = O('Security Zones', 'COMUN', ['eth9']), O('Network', 'COMUN', ['10.9.0.0/16'])
        self.assertEqual(resolver('zone', [zona, O('Object Groups', 'COMUN', ['COMUN', 'Z-IT'])])[1], ['COMUN', 'Z-IT'])
        self.assertEqual(resolver('zone', [zona, red, O('Object Groups', 'COMUN', ['COMUN', 'RED-ZONA'])])[1], ['COMUN'])

    def test_cadena_larga_de_grupos(self):
        """Más larga que el límite de recursión de Python: queda sin resolver, no falla."""
        cadena = [O('Object Groups', 'C%d' % i, ['C%d' % (i + 1)]) for i in range(3000)]
        for campo in RESOLVER:
            _any, elementos, motivos = resolver(campo, cadena, 'C0')
            self.assertEqual((elementos, motivos), ([], ['group depth greater than 8 (C8)']))

    def test_zona_sin_declarar_y_grupo_dudoso(self):
        """Puede ser la zona o un grupo de zonas: queda sin resolver. Un grupo que no dice nada se expande, porque el
        reporte no siempre declara las zonas; uno vacío, no."""
        for m in DUDOSOS['zone']:
            with self.subTest(miembros=m):
                self.assertEqual(resolver('zone', [O('Object Groups', 'COMUN', m)]), AMBIGUO)
        self.assertEqual(resolver('zone', [O('Object Groups', 'COMUN', ['OT_1', 'OT_2'])]), (False, ['OT_1', 'OT_2'], []))
        self.assertEqual(resolver('zone', [O('Object Groups', 'COMUN', [])]),
                         (False, [], ['object with no values (COMUN)']))

    def test_grupo_dudoso_con_otro_del_mismo_nombre(self):
        """Sin uno seguro no se elige, tampoco por descarte: al reporte le puede faltar la definición de un miembro."""
        for campo in RESOLVER:
            ajenos = [m for t in MIEMBROS if t != campo for m in MIEMBROS[t]] + list(SIN_TIPO) + list(DUDOSOS[campo])
            for suyo, ajeno in itertools.product(DUDOSOS[campo], ajenos):
                if suyo == ajeno:
                    continue
                a, b = O('Object Groups', 'COMUN', suyo), O('Object Groups', 'COMUN', ajeno)
                for orden in ([a, b], [b, a]):
                    with self.subTest(campo=campo, suyo=suyo, ajeno=ajeno, primero=orden[0].values):
                        self.assertEqual(resolver(campo, orden), AMBIGUO)

    def test_dos_grupos_seguros_distintos(self):
        for campo in RESOLVER:
            a, b = [O('Object Groups', 'COMUN', m) for m in MIEMBROS[campo][:2]]
            self.assertEqual(resolver(campo, [a, b]), AMBIGUO)

    def test_grupos_dudosos_iguales(self):
        """Red SERV y puerto SERV con los mismos miembros: da igual cuál es cuál."""
        gs = [O('Object Groups', 'COMUN', ['RED-PUERTO'])] * 2
        self.assertEqual([str(x) for x in resolver('network', gs)[1]], ['10.4.0.0/16'])
        self.assertEqual(resolver('port', gs)[1], [('tcp', 8080, 8080)])

    def test_un_solo_grupo_dudoso(self):
        """Redes y puertos: el campo dice el tipo. Lo que se contradice se lee y se avisa."""
        g = [O('Object Groups', 'COMUN', ['RED-PUERTO'])]
        self.assertEqual([str(x) for x in resolver('network', g)[1]], ['10.4.0.0/16'])
        self.assertEqual(resolver('port', g), (False, [('tcp', 8080, 8080)], []))
        _any, elementos, motivos = resolver('network', [O('Object Groups', 'COMUN', ['RED-A', 'WEB'])])
        self.assertEqual(([str(x) for x in elementos], motivos), (['10.1.0.0/16'], ['object of another type (WEB)']))

    def test_objeto_simple_antes_que_grupo(self):
        for campo, simple in (('network', O('Network', 'COMUN', ['10.9.0.0/16'])), ('port', O('Port', 'COMUN', ['TCP (6)/9']))):
            for m in MIEMBROS[campo] + DUDOSOS[campo]:
                g = O('Object Groups', 'COMUN', m)
                for orden in ([simple, g], [g, simple]):
                    self.assertEqual(resolver(campo, orden), resolver(campo, [simple]))

    def test_geolocalizacion_va_en_un_campo_de_red(self):
        self.assertEqual(resolver('network', [O('Object Groups', 'COMUN', ['PAIS'])]), (False, [], ['geolocation (PAIS)']))

    def test_miembro_con_el_mismo_nombre(self):
        """El grupo homónimo puede ser también miembro de otro grupo."""
        objetos = [O('Object Groups', 'COMUN', ['WEB']), O('Object Groups', 'COMUN', ['RED-A']),
                   O('Object Groups', 'PADRE', ['COMUN', 'HOST-B'])]
        self.assertEqual([str(x) for x in resolver('network', objetos, 'PADRE')[1]], ['10.1.0.0/16', '10.2.0.5/32'])


if __name__ == '__main__':
    unittest.main()
