# -*- coding: utf-8 -*-
"""EN-P2 (R4): los nombres de la 1.6.0 detienen process y check con CFG-11; diagnose solo los lista.

Los nombres viejos (motor/previa.NOMBRES_VIEJOS): config/opciones.ini, age_destinatarios.txt, equipos_esperados.txt y
ciclo.csv, las carpetas entrada/ y salida/ de la raíz del kit y output/llave_seudonimos.txt. CFG-11 va antes de leer
config/ (un opciones.ini inválido no llega a CFG-01, un age_destinatarios.txt no llega a PRE-06) y su texto nombra cada
nombre viejo encontrado con su nombre nuevo. diagnose no se detiene: una línea por nombre viejo en diagnostic.txt.
Solo datos sintéticos.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import os
import shutil
import tempfile
import unittest

from tests.test_cifrado_salida import _orq  # noqa: E402  (agrega la raíz a sys.path)
from tests.test_diagnostico import _ConKit, _escribir, _leer  # noqa: E402
import diagnose_templates as DP  # noqa: E402
from motor import motivos  # noqa: E402
from motor import orquestador as O  # noqa: E402
from motor import previa as PR  # noqa: E402

MARCA = 'MarcaViejaSintetica7'   # no debe salir en la consola ni en el diagnóstico
TEXTO = {v: t for v, _, t in PR.NOMBRES_VIEJOS}
CONTENIDO = {   # lo que haría fallar la lectura de config/ si CFG-11 no fuera antes
    'config/opciones.ini': '[general\n%s = si\n' % MARCA,
    'config/age_destinatarios.txt': '# %s\nage1noesunallave\n' % MARCA,
    'config/equipos_esperados.txt': '%s\x00\n' % MARCA,
    'config/ciclo.csv': '\xff%s\n' % MARCA,
    'output/llave_seudonimos.txt': MARCA,
}


def crear(raiz, rel):
    """Crea el nombre viejo rel en el kit; las carpetas, con algo adentro como las de una 1.6.0."""
    if rel == 'entrada/':
        _escribir(os.path.join(raiz, 'entrada', 'lab-sw-09.txt'), 'hostname lab-sw-09\n')
    elif rel == 'salida/':
        _escribir(os.path.join(raiz, 'salida', 'llave_seudonimos.txt'), MARCA)
        _escribir(os.path.join(raiz, 'salida', '20261201_090000', 'local_only', 'consola.txt'), MARCA)
    else:
        _escribir(os.path.join(raiz, *rel.split('/')), CONTENIDO[rel])


class TestCatalogo(unittest.TestCase):

    def test_codigo_textos_y_copia(self):
        self.assertIn('CFG-11', motivos.DESCRIPCION)
        self.assertEqual(tuple((v, n) for v, n, _ in PR.NOMBRES_VIEJOS), DP.NOMBRES_VIEJOS)
        self.assertEqual(sorted(TEXTO), sorted(list(CONTENIDO) + ['entrada/', 'salida/']))
        for viejo, nuevo, texto in PR.NOMBRES_VIEJOS:
            with self.subTest(viejo=viejo):
                self.assertTrue(texto.startswith(viejo.replace('/', '\\') + ' is the 1.6.0 name'), texto)
                self.assertIn(nuevo.rstrip('/').split('/')[-1], texto)
        self.assertEqual(TEXTO['config/opciones.ini'], 'config\\opciones.ini is the 1.6.0 name: rename it to '
                                                       'options.ini (and use the English keys).')
        for parte in ('if it has llave_seudonimos.txt, move that key to output\\pseudonym_key.txt',
                      'the rest of salida\\ can be kept in another folder'):
            self.assertIn(parte, TEXTO['salida/'])


class TestProcessYCheck(unittest.TestCase):
    """Árbol mínimo (sin SHA256SUMS.txt) con la captura sintética en input/."""

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='nombres_160_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        _escribir(os.path.join(self.raiz, 'input', PR.CAPTURA_NOMBRE), PR.CAPTURA)

    def assert_cfg11(self, viejos):
        """process y check: código 1, «ERROR [CFG-11]: » con el texto de cada nombre viejo (en el orden del catálogo)
        y nada procesado; ningún contenido de los archivos viejos en la consola."""
        esperado = 'ERROR [CFG-11]: %s\n' % ' '.join([TEXTO[v] for v, _, _ in PR.NOMBRES_VIEJOS if v in viejos]
                                                     + [PR.NOMBRES_VIEJOS_FIN])
        for funcion in (O.main, O.comprobar):
            with self.subTest(viejos=viejos, programa=funcion.__name__):
                codigo, out, err = _orq(funcion, self.raiz)
                self.assertEqual((codigo, err), (1, esperado), out)
                self.assertNotIn(MARCA, out + err)
                self.assertNotIn('Configuration:', out)   # antes de leer config/
                salida = os.path.join(self.raiz, 'output')
                quedan = sorted(os.listdir(salida)) if os.path.isdir(salida) else []
                self.assertEqual([n for n in quedan if n not in ('last_error.txt', 'llave_seudonimos.txt')], [])
                if quedan:   # output/ ya existía: last_error.txt lleva el código y nada más
                    self.assertRegex(_leer('last_error.txt', salida).decode('utf-8'),
                                     r'\Aerror CFG-11 · (process|check) · ConfigParser ')

    def test_cada_nombre_viejo(self):
        for viejo, _, _ in PR.NOMBRES_VIEJOS:
            with self.subTest(viejo=viejo):
                crear(self.raiz, viejo)
                self.assertEqual(PR.nombres_viejos(self.raiz), [v for v in PR.NOMBRES_VIEJOS if v[0] == viejo])
                self.assert_cfg11([viejo])
                ruta = os.path.join(self.raiz, *viejo.rstrip('/').split('/'))
                (shutil.rmtree if viejo.endswith('/') else os.remove)(ruta)
                shutil.rmtree(os.path.join(self.raiz, 'output'), True)

    def test_varios_a_la_vez_y_despues_de_renombrar(self):
        for viejo in ('salida/', 'config/opciones.ini', 'entrada/', 'config/ciclo.csv'):
            crear(self.raiz, viejo)
        self.assert_cfg11(['config/opciones.ini', 'config/ciclo.csv', 'entrada/', 'salida/'])
        # lo que pide el texto: renombrar (con contenido válido) y mover; después check y process corren
        r = lambda rel: os.path.join(self.raiz, *rel.split('/'))   # noqa: E731
        _escribir(r('config/opciones.ini'), '[general]\norganization = Org sintetica\n')
        os.rename(r('config/opciones.ini'), r('config/options.ini'))
        os.remove(r('config/ciclo.csv'))
        os.rename(r('entrada/lab-sw-09.txt'), r('input/lab-sw-09.txt'))
        os.rmdir(r('entrada'))
        os.makedirs(r('output'), exist_ok=True)
        os.rename(r('salida/llave_seudonimos.txt'), r('output/pseudonym_key.txt'))
        shutil.move(r('salida'), self.raiz + '_salida_160')
        self.addCleanup(shutil.rmtree, self.raiz + '_salida_160', True)
        os.remove(r('output/pseudonym_key.txt'))   # la llave sintética no es válida (CFG-08 si se usara)
        self.assertEqual(PR.nombres_viejos(self.raiz), [])
        codigo, out, err = _orq(O.comprobar, self.raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertIn(PR.LISTO, out)
        codigo, out, err = _orq(O.main, self.raiz)
        self.assertIn(codigo, (0, 2), out + err)
        self.assertIn('Configuration: options.ini;', out)

    def test_lo_que_no_es_nombre_viejo(self):
        """Un archivo llamado entrada o salida (no carpeta), otros nombres parecidos y el ejemplo viejo: no cuentan."""
        for rel in ('entrada', 'salida', 'config/opciones.ini.bak', 'config/Ciclo_2025.csv', 'output/salida/x.txt',
                    'config/age_destinatarios.ejemplo.txt'):
            _escribir(os.path.join(self.raiz, *rel.split('/')), '# sintetico\n')
        self.assertEqual(PR.nombres_viejos(self.raiz), [])
        codigo, out, err = _orq(O.comprobar, self.raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertIn('Encryption: no (there is no config/age_recipients.txt)', out)

    def test_age_destinatarios_da_cfg11_y_no_pre06(self):
        crear(self.raiz, 'config/age_destinatarios.txt')
        self.assert_cfg11(['config/age_destinatarios.txt'])
        self.assertIsNone(PR.destinatarios(self.raiz))   # lo que ve diagnose: sin PRE-06 que tape a CFG-11


class TestDiagnose(_ConKit):
    """diagnose no se detiene: lista los nombres viejos en diagnostic.txt y sigue con lo demás."""

    def test_no_se_detiene_y_los_lista(self):
        otros = len([n for n in os.listdir(self.ruta('config')) if n not in DP.CONFIG])   # README.txt y ejemplos
        for viejo, _, _ in PR.NOMBRES_VIEJOS:
            crear(self.raiz, viejo)
        codigo, salida = self.diag()
        self.assertEqual(codigo, 0, salida)
        txt, miembros, _ = self.paquete()
        for viejo, nuevo, _ in PR.NOMBRES_VIEJOS:
            self.assertIn('Configuration: %s is the 1.6.0 name of %s [CFG-11]\r\n' % (viejo, nuevo), txt)
        self.assertIn('Configuration: age_recipients.txt · not present\r\n', txt)
        self.assertIn('Configuration: other files in config/: %d\r\n' % otros, txt)   # los viejos no se cuentan
        self.assertIn('Check run: check · code 1 [CFG-11]\r\n', txt)
        self.assertNotIn('PRE-06', txt)
        for texto in [salida, txt] + list(miembros.values()):
            self.assertNotIn(MARCA, texto)
        self.assert_valido(txt)


if __name__ == '__main__':
    unittest.main()
