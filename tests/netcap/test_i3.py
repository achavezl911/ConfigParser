# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (I-3): lo que solo se puede probar con varias tareas juntas. Solo muestras sintéticas."""

import unittest

from tests.netcap import test_c17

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


if __name__ == '__main__':
    unittest.main()
