# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (I-1 e I-2): lo que solo se puede probar con varias tareas juntas. Solo muestras sintéticas."""

import itertools
import re
import unittest

from tests.netcap import test_cor5, test_cor6
from tests.netcap.test_cor4 import _Casos
from tests.netcap.test_fuentes import F, N
from netcap import piezas  # noqa: E402
from netcap.comparacion import diff_rows  # noqa: E402
from netcap.redaccion.contexto import NUMEROS  # noqa: E402

REGLA = 'access-list IN_A line %d extended permit ip any %s (hitcnt=4) 0x%08x'
ILEGIBLE = 'object-group NO_CAPTURADO'
LISTA = ('access-list cached ACL log flows: total 0, denied 0 (deny-flow-max 4096)\n            alert-interval 300\n'
         'access-list IN_A; 2 elements; name hash: 0x1\n') + \
    REGLA % (1, ILEGIBLE, 1) + '\n' + REGLA % (2, 'host 10.94.2.9', 2)
OTRAS = 'interface GigabitEthernet0/0\n nameif A_NET\n security-level 50\n ip address 10.94.1.1 255.255.255.0\n' \
    'access-group IN_A in interface A_NET'


class TestSettle(_Casos):
    """COR-4 con COR-6: una regla que no se pudo leer y una salida cortada en el mismo equipo. La cobertura dice las dos."""

    def corrida(self, lista):
        return self.corre('lab-asa-94# show version\nCisco Adaptive Security Appliance Software Version 9.12(4)\n'
                          'lab-asa-94# show running-config interface\n%s\nlab-asa-94# show access-list\n%s\nlab-asa-94#\n'
                          % (OTRAS, lista))

    def test_regla_sin_leer_y_lista_cortada(self):
        regla = r'1 rule with a condition or object that could not be resolved: '
        entera, cortada = self.corrida(LISTA), self.corrida(LISTA + '\n<--- More --->')
        ev, motivo = self.cobertura(entera)['FW-01']
        self.assertEqual(ev, 'no')
        self.assertRegex(motivo, '^' + F.PARTE + regla)
        ev, motivo = self.cobertura(cortada)['FW-01']
        self.assertEqual(ev, 'no')
        self.assertRegex(motivo, '^' + F.PARTE + 'show access-list: cut; ' + regla)
        self.assertEqual(motivo.count(F.PARTE), 1)
        dev = cortada.devices[0]
        self.assertEqual(F.partes(dev, 'FW-01', motivo)[1:], ['show access-list: cut'])
        self.assertRegex(F.partes(dev, 'FW-01', motivo)[0], '^' + regla)

    def test_no_repite_ni_pierde(self):
        """Lo que la verificación ya dijo no se repite; lo que no dijo se agrega."""
        cortada = self.corrida(LISTA + '\n<--- More --->')
        dev, eng = cortada.devices[0], N.CheckEngine(cortada)
        for antes, despues in (('show access-list: cut', 'show access-list: cut'),
                               ('2 rules x: A, B', 'show access-list: cut; 2 rules x: A, B'),
                               # la misma salida con otras palabras se dice una vez, con el motivo de fuentes
                               ('show access-list: filtered', 'show access-list: cut'),
                               ('show access-list: filtered; 1 rule y: C', 'show access-list: cut; 1 rule y: C'),
                               ('a: cut; b: cut; c: cut; and 2 more', 'a: cut; b: cut; c: cut; and 2 more')):
            eng.coverage = [{'device_id': dev.device_id, 'check': 'FW-01', 'evaluated': 'no', 'reason': F.PARTE + antes}]
            eng.settle([dev])
            self.assertEqual(eng.coverage[0]['reason'], F.PARTE + despues)
            self.assertEqual(eng.coverage[0]['evaluated'], 'no')

    def test_ausencia_no_se_lista_aparte(self):
        self.assertEqual(F.partes(self.corrida(LISTA).devices[0], 'FW-07', F.PARTE + 'show nat detail: cut; no nat rules captured'),
                         ['show nat detail: cut'])


class TestPropioCortafuegos(test_cor6._Reglas):
    """P-10 con COR-6: el propio cortafuegos no tiene dominio porque no es de ninguna red, no porque falte en los mapas."""

    def test_no_cuenta_como_regla_sin_dominio(self):
        pf, modbus = test_cor6.PLATAFORMAS[2], [test_cor6.MODBUS]
        crudo = test_cor6.Crudo
        self.evaluar(pf, [test_cor6.Regla(dst=[crudo(x)], srv=modbus) for x in ('(self)', '10.80.2.1', '(igb2)')])
        self.assertEqual(self.cobertura(self.run_, pf.did, 'FW-10'), ('yes', 'evaluated'))
        self.assertEqual(self.dan('FW-10'), set())
        # una red que no está en los mapas sí se dice
        self.evaluar(pf, [test_cor6.Regla(dst=[crudo(x)], srv=modbus) for x in ('(self)', '10.99.9.0/24')])
        self.assertEqual(self.cobertura(self.run_, pf.did, 'FW-10'),
                         ('no', F.PARTE + '1 rule without a domain: USER_RULE: r1'))


class TestSnmpDeRouteros(_Casos):
    """P-MK con COR-4: sin /snmp print no se sabe si SNMP está encendido, y MG-04 lo dice."""

    def test_mg04_dice_que_comando_falta(self):
        ps = '[admin@lab-mt-94] > '
        base = ps + '/system resource print\n  version: 7.11.2 (stable)\n  board-name: RB5009\n' + ps + \
            '/snmp community print detail\n 0 * name="publica" addresses=::/0 security=none read-access=yes\n'
        fin = ps + '/quit\n'
        faltan = {}
        for enabled, espera in (('', ('no', F.PARTE + 'capture /snmp print to confirm that SNMP is enabled')),
                                ('yes', ('yes', 'evaluated')), ('no', ('yes', 'evaluated'))):
            run = self.corre(base + (ps + '/snmp print\n  enabled: %s\n  contact:\n' % enabled if enabled else '') + fin)
            self.assertEqual(self.cobertura(run)['MG-04'], espera, enabled)
            self.assertEqual('MG-04' in [f['check'] for f in run.tables['finding_items']], enabled != 'no')
            faltan[enabled] = '/snmp print' in [r['command'] for r in N.missing_command_rows(run, run.devices, run.tables)]
        self.assertEqual(faltan, {'': True, 'yes': False, 'no': False})



class TestCopiasConNombresTapados(test_cor5._Copias):
    """COR-5 con COR-1b: la marca lleva un número que sale del orden de lectura. Dos nombres distintos son dos cosas distintas, y qué
    captura vale no depende de ese número."""
    NOMBRES = ('Clave Girasol2031', 'Clave Violeta2032')

    @staticmethod
    def ios(nombre):
        return test_cor5.cap('lab-sw-96', ('show running-config', 'Building configuration...\n\n!\nversion 15.2\nhostname lab-sw-96\n!\n'
                                           'interface GigabitEthernet0/1\n description %s\n ip address 10.96.1.1 255.255.255.0\n!\n'
                                           'line con 0\nend\n' % nombre))

    @staticmethod
    def acp(nombre):
        return test_cor5.ftd(('show access-control-config', (test_cor5.ACP % ('HTTPS', 5)).replace('Rule: Uno', 'Rule: ' + nombre)))

    def test_dos_nombres_distintos_en_cualquier_orden(self):
        for equipo, tabla, campo in ((self.ios, 'interfaces', 'description'), (self.acp, 'policy_rules', 'rule_name')):
            valen = set()
            for orden in (1, -1):
                run = self.corre(*[equipo(n) for n in self.NOMBRES][::orden])
                self.assertEqual(len(self.avisos(run)), 1, (tabla, orden))
                valen.add(self.valor(run.tables[tabla], campo))
                self.assertNotIn('Girasol2031', str(run.tables) + str(run.logs))
            self.assertEqual(len(valen), 1, tabla)

    def test_el_mismo_nombre_no_es_diferencia(self):
        for equipo in (self.ios, self.acp):
            for orden in (1, -1):
                otra = equipo(self.NOMBRES[0]).replace('show version', 'show clock\n10:00:00.000 UTC Sat Jun 6 2026\nlab> show version')
                run = self.corre(*[equipo(self.NOMBRES[0]), otra + '\n'][::orden])
                self.assertEqual([x for x in self.avisos(run) if 'differ' in x or 'replaced' in x], [])

    def test_marca_escrita_en_la_captura(self):
        for n in ('0', '7', '9' * 30):
            self.assertIn('<', piezas.por_valor('remark <REDACTED:candidate%s>' % n))

    @staticmethod
    def valor(filas, campo):
        numero, = set(re.search(r'candidate(\d+)', x[campo]).group(1) for x in filas if 'candidate' in x[campo])
        return next(v for v, n in NUMEROS.items() if str(n) == numero)


class TestNatConElMismoNumero(test_cor5._Copias):
    """COR-5 con P-11: la regla que solo enseñó un show cortado puede tener el número de otra de la configuración."""
    SHOW = ('Manual NAT Policies (Section 1)\n1 (INSIDE) to (OUTSIDE) source static OLD OLD-PUB\n    translate_hits = 0, untranslate_hits = 0\n'
            '    Source - Origin: 10.94.1.7/32, Translated: 198.51.100.7/32\n2 (INSIDE) to (OUTSIDE) source static WEB WEB-PUB\n<--- More --->')

    def test_cada_regla_con_su_nombre(self):
        antes = self.corre(test_cor5.TestNat.equipo(test_cor5.TestNat.RUN))
        for _como, run in self.en_cada_orden(test_cor5.TestNat.equipo, test_cor5.TestNat.RUN, ('show nat detail', self.SHOW)):
            self.assertEqual([(n['line'], n['data_source']) for n in run.tables['nat_rules']], [(1, 'config'), (2, 'config'), ('show 1', 'runtime')])
            self.assertEqual(self.salen(run, 'FW-07'), ['manual 1', 'manual 2', 'manual show 1'])
            self.assertEqual([(c['object'], c['change']) for c in diff_rows({'nat_rules': antes.tables['nat_rules']}, run.tables)
                              if c['category'] == 'nat'], [('manual show 1', 'added')])

    def test_un_filtro_que_quita_la_seccion_no_repite_reglas(self):
        conf, entera = test_cor5.TestNat.RUN, test_cor5.NAT % (5, 9)
        for filtro in ('| exclude Section', '| include source', '| grep INSIDE', '| exclude Section|Origin', '| include source|hits'):
            verbo, _sep, patron = filtro[2:].partition(' ')
            salida = '\n'.join(x for x in entera.split('\n') if bool(re.search(patron, x)) == (verbo != 'exclude'))
            for como, run in self.en_cada_orden(test_cor5.TestNat.equipo, conf, ('show nat detail ' + filtro, salida)):
                self.assertEqual([(n['section'], n['line'], n['data_source'], n['translate_hits']) for n in run.tables['nat_rules']],
                                 [('manual', i, 'config', h if 'hits' in salida else '') for i, h in ((1, 5), (2, 3))], (filtro, como))
                self.assertEqual(self.salen(run, 'FW-07'), ['manual 1', 'manual 2'], (filtro, como))
                self.assertEqual(self.avisos(run, 'shows something'), [], (filtro, como))
                self.parcial(run, 'FW-07', 'show nat detail: ' + F.FILTRADA)


class TestCapturasQueEmpatan(test_cor5._Copias):
    """Dos capturas incompletas con las mismas piezas, líneas y contadores: lo que una enseña y a la otra le falta no detiene la corrida."""

    def test_dos_filtros_de_failover(self):
        lineas, equipo = (test_cor5.FAILOVER % (1, 1, 'Failed')).split('\n'), test_cor5.MUESTRAS['parse_asa_failover'].equipo
        filtros = ('Failover On|This host', 'host', 'This host|Other host', 'Serial|This host', 'unit|This', 'Failover On|Other', 'Other host')
        for a, b in itertools.combinations(filtros, 2):
            salidas = [('show failover | include ' + p, '\n'.join(x for x in lineas if re.search(p, x))) for p in (a, b)]
            corridas = list(self.en_cada_orden(equipo, *salidas))
            for como, run in corridas:
                self.assertEqual(self.salen(run, 'ST-02'), ['failover'] if 'ther' in a + b or 'host' in (a, b) else [], (a, b, como))
                self.assertEqual(self.cobertura(run), self.cobertura(corridas[0][1]), (a, b, como))

    def test_se_pueden_ordenar_datos_de_cualquier_tipo(self):
        datos = [None, '', 'x', 7, [], ['x'], (1, None), {}, {'this': None}, {'this': {'role': 'Primary'}}, {'this': 'x'}, {'this': ['x']}]
        self.assertEqual(len(sorted(datos, key=piezas.en_orden)), len(datos))
        with self.assertRaises(TypeError):
            sorted([{'this': None}, {'this': {'role': 'Primary'}}], key=piezas.limpio)


if __name__ == '__main__':
    unittest.main()
