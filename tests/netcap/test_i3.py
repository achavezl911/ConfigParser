# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (I-3): lo que solo se puede probar con varias tareas juntas. Solo muestras sintéticas."""

import unittest

from tests.netcap import test_c17, test_cor5
from tests.netcap.test_cor5 import config_ios

comparacion, comando = test_c17.C, test_c17.comando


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


if __name__ == '__main__':
    unittest.main()
