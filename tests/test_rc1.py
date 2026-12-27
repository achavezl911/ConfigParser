# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (rc1, R01-3): una línea de config/options.ini que empieza con un espacio no se pierde en silencio."""

import os
import shutil
import tempfile
import unittest

from motor import orquestador as O


class TestOpcionesConSangria(unittest.TestCase):

    def leer(self, texto):
        carpeta = tempfile.mkdtemp(prefix='rc1_')
        self.addCleanup(shutil.rmtree, carpeta, True)
        ruta = os.path.join(carpeta, 'options.ini')
        with open(ruta, 'w', encoding='utf-8') as fh:
            fh.write(texto)
        return O.leer_opciones(ruta)

    def test_linea_con_sangria(self):
        """configparser la toma como parte del valor de arriba: los seudónimos pedidos no se activaban y el código era 0."""
        for texto in ('organization = Hotel Uno\n pseudonymize = yes\n', 'organization =\n\tpseudonymize = yes\n',
                      'organization = Hotel Uno\n; nota\n\n  pseudonymize = yes\n', 'pseudonymize = yes\n project = Red\n'):
            with self.subTest(texto=texto):
                with self.assertRaises(O.ErrorConfig) as cm:
                    self.leer('[general]\n' + texto)
                self.assertEqual(cm.exception.codigo, 'CFG-01')
                self.assertIn('starts with a space', str(cm.exception))

    def test_dice_que_linea_esta_mal(self):
        """El archivo ya es UTF-8: se dice la línea y qué hacer, sin citar su texto."""
        for texto, linea, dice in (('[general]\nproject = X\nproject = Y\n', 3, '"project" is there twice'), ('[general]\n\n[general]\n', 3, 'section'),
                                   ('[general]\nproject = X\nHotel Uno\nHotel Dos\n', 3, 'option = value'), ('; nota\nproject = Hotel Uno\n', 2, 'before [general]'),
                                   ('[general]\nHotel Uno = X\nhotel uno = Y\n', 3, 'an option is there twice')):
            with self.subTest(texto=texto):
                with self.assertRaises(O.ErrorConfig) as cm:
                    self.leer(texto)
                self.assertEqual(cm.exception.codigo, 'CFG-01')
                self.assertIn('line %d: ' % linea, str(cm.exception))
                self.assertIn(dice, str(cm.exception))
                self.assertNotIn('UTF-8', str(cm.exception))
                self.assertNotIn('Hotel', str(cm.exception))

    def test_lo_que_ya_se_leia(self):
        for texto in ('organization = Hotel Uno\npseudonymize = yes\n', ' organization = Hotel Uno\n pseudonymize = yes\n',
                      ' organization = Hotel Uno\npseudonymize = yes\n', 'organization = Hotel Uno\n\n; nota\n\npseudonymize = yes\n\n'):
            with self.subTest(texto=texto):
                self.assertEqual(self.leer('[general]\n' + texto), (['--org-label=Hotel Uno'], True))


if __name__ == '__main__':
    unittest.main()
