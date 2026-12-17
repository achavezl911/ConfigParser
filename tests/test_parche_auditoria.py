# -*- coding: utf-8 -*-
"""Correcciones de la auditoría de la 1.6.1 (EN-A): AUD-01, 02, 03, 04, 08 y 09.

C1 (AUD-01) rutas con el prefijo \\\\?\\ en desde_historial; C2 (AUD-02) reintentos del diario y del cierre; C3
(AUD-03) sin PARCHE_A_MEDIAS_LEAME.txt huérfano; C4 (AUD-09) los dos textos de PAR-11; C5 (AUD-04) el diagnóstico no
saca rutas del cliente de una lista editada; C6 (AUD-08) procesar y comprobar dan PRE-01 sin traza si falta un módulo
de motor/. Todo con kits sintéticos (tests/kit_parche.py).
"""

import glob
import ntpath
import os
import shutil
import unittest
from unittest import mock

from tests import kit_parche as K
from tests.kit_parche import BASE, DESTINO, LEEME
import ap_codigos as C   # noqa: E402  (kit_parche pone parche/aplicador/ en sys.path)
import ap_comun   # noqa: E402
import ap_guardas as G   # noqa: E402
import ap_reintentos as R   # noqa: E402
import ap_secuencia as S   # noqa: E402
from motor import previa   # noqa: E402

P = None
DIARIO = os.path.join('historial_parches', 'EN_CURSO.json')
NUEVO = os.sep + os.path.join('historial_parches', DESTINO, 'nuevo')


def setUpModule():
    global P
    K.exigir_base()
    P = K.Plantilla()


def tearDownModule():
    if P is not None:
        P.borrar()


def _reemplazo_que_falla(fallas):
    """os.replace que falla (PermissionError) en las escrituras del diario cuyo número está en fallas (1: paso 3,
    2: paso 4, 3: paso 5, 4: paso 6...)."""
    real, cuenta = os.replace, [0]

    def falso(a, b, *args, **kw):
        if str(b).endswith(DIARIO):
            cuenta[0] += 1
            if cuenta[0] in fallas:
                raise PermissionError(13, 'simulado')
        return real(a, b, *args, **kw)
    return mock.patch.object(os, 'replace', falso)


def _nuevo_imborrable():
    """shutil.rmtree no borra historial_parches/<destino>/nuevo/ (otro proceso lo tiene tomado)."""
    real = shutil.rmtree

    def falso(ruta, *args, **kw):
        if str(ruta).endswith(NUEVO):
            return None
        return real(ruta, *args, **kw)
    return mock.patch.object(shutil, 'rmtree', falso)


def _no_compila(ruta):
    with open(ruta, 'wb') as fh:
        fh.write(b'def (\n')


class Base(unittest.TestCase):

    def setUp(self):
        self.pausas = []
        self.addCleanup(setattr, R, 'DORMIR', R.DORMIR)
        R.DORMIR = self.pausas.append

    def ok(self, res, arbol, kit):
        self.assertEqual(res[0], 0, res[1])
        self.assertEqual(K.arbol(kit), arbol)
        self.assertIsNone(ap_comun.leer_diario(kit))
        self.assertFalse(os.path.exists(os.path.join(kit, LEEME)))

    def registro_valido(self, kit):
        texto, malas = K.registro(kit, [P.lista_base, P.lista_destino])
        self.assertEqual(malas, [])
        return texto


class TestC1RutaExtendida(unittest.TestCase):
    """AUD-01: desde historial_parches/<destino>/, casa lleva \\\\?\\ y la carpeta calculada desde el kit no."""

    def casos(self, largo):
        kit = 'C:\\' + 'k' * (largo - 3)
        self.assertEqual(len(kit), largo)
        casa = G.extendida(kit + '\\historial_parches\\' + DESTINO, nt=True)
        carpeta = ntpath.join(G.extendida(kit, nt=True), 'historial_parches', DESTINO)
        return casa, carpeta

    def test_kit_de_130_caracteres(self):
        casa, carpeta = self.casos(130)
        self.assertTrue(casa.startswith('\\\\?\\'))
        self.assertFalse(carpeta.startswith('\\\\?\\'))
        self.assertNotEqual(ntpath.normcase(ntpath.realpath(casa)), ntpath.normcase(ntpath.realpath(carpeta)))
        self.assertTrue(S._misma(casa, carpeta, ntpath))   # desde_historial
        self.assertTrue(S._misma(casa.upper(), carpeta, ntpath))
        self.assertFalse(S._misma(casa, ntpath.join(carpeta, '..', '1.6.0'), ntpath))

    def test_kit_de_mas_de_150_caracteres(self):
        casa, carpeta = self.casos(160)
        self.assertTrue(casa.startswith('\\\\?\\') and carpeta.startswith('\\\\?\\'))
        self.assertTrue(S._misma(casa, carpeta, ntpath))
        self.assertTrue(S._misma(casa[4:], carpeta, ntpath))

    def test_sin_prefijo(self):
        self.assertEqual(S._sin_prefijo('\\\\?\\UNC\\servidor\\recurso\\kit'), '\\\\servidor\\recurso\\kit')
        self.assertEqual(S._sin_prefijo('\\\\?\\C:\\kit'), 'C:\\kit')
        self.assertEqual(S._sin_prefijo('C:\\kit'), 'C:\\kit')
        self.assertEqual(S._sin_prefijo('/opt/kit'), '/opt/kit')


class TestC2Reintentos(Base):

    def test_una_falla_del_diario_se_reintenta(self):
        """x1.py: una sola falla de os.replace sobre EN_CURSO.json al empezar el paso 6 (antes, PAR-16)."""
        kit = P.nuevo_kit()
        with _reemplazo_que_falla({4}):
            res = K.aplicar('aplicar', kit)
        self.ok(res, P.arbol_destino, kit)
        self.assertEqual(self.pausas, [R.PAUSA])
        self.assertIn('step 6 · retry', self.registro_valido(kit))

    def test_falla_persistente_del_diario_par20(self):
        kit = P.nuevo_kit()
        with _reemplazo_que_falla(set(range(4, 99))):
            res = K.aplicar('aplicar', kit)
        self.assertEqual(res[0], 1, res[1])
        self.assertIn('ERROR [PAR-20]', res[1])
        self.assertIn('historial_parches/EN_CURSO.json', res[1])
        self.assertEqual(len(self.pausas), R.INTENTOS - 1)
        d = ap_comun.leer_diario(kit)
        self.assertEqual((d['sentido'], d['paso']), ('aplicar', 5))
        self.assertIn('end · terminal state · code 1 [PAR-20]', self.registro_valido(kit))
        self.ok(K.continuar(kit), P.arbol_destino, kit)

    def test_cambio_de_sentido_y_cierre_con_una_falla(self):
        kit = P.nuevo_kit()
        try:
            K.aplicar('aplicar', kit, gancho=K.cortar('aplicar', 'paso6:motor/'))
        except K.Corte:
            pass
        with _reemplazo_que_falla({1, 4}):   # el cambio de sentido y el diario del paso 6
            res = K.revertir(kit)
        self.ok(res, P.arbol_base, kit)
        self.assertEqual(self.pausas, [R.PAUSA, R.PAUSA])

    def test_nuevo_imborrable_cierra_con_codigo_0(self):
        kit = P.nuevo_kit()
        nuevo = os.path.join(K.historial(kit), 'nuevo')
        with _nuevo_imborrable():
            res = K.aplicar('aplicar', kit)
        self.ok(res, P.arbol_destino, kit)
        self.assertTrue(os.path.isdir(nuevo))
        self.assertEqual(len(self.pausas), R.INTENTOS - 1)
        texto = self.registro_valido(kit)
        self.assertIn('step 10 · nuevo/ left undeleted (OSError)', texto)
        self.assertIn('end · applied · code 0', texto)
        # EN-P1: las capturas de la 1.6.0 se mueven a input/, como en la reinstalación
        os.rename(os.path.join(kit, 'entrada'), os.path.join(kit, 'input'))
        self.assertEqual([g for g, c, _ in K.procesar_y_comprobar(kit) if c != 0], [])
        # REVERTIR con nuevo/ sobrante: lo borra en su cierre
        self.ok(K.revertir(kit), P.arbol_base, kit)
        self.assertFalse(os.path.exists(nuevo))
        # APLICAR con un nuevo/ sobrante y dañado: el paso 2 lo rehace antes de usarlo
        shutil.copytree(os.path.join(P.kit_destino, 'motor'), os.path.join(nuevo, 'motor'))
        with open(os.path.join(nuevo, 'motor', 'previa.py'), 'ab') as fh:
            fh.write(b'# sobrante danado (sintetico)\n')
        with open(os.path.join(nuevo, 'sobrante.txt'), 'wb') as fh:
            fh.write(b'sintetico\n')
        self.ok(K.aplicar('aplicar', kit), P.arbol_destino, kit)
        self.assertFalse(os.path.exists(nuevo))


class TestC3SinLeemeHuerfano(Base):

    def test_diario_imposible_sin_leeme(self):
        """x4.py: el diario no se deja escribir nunca; antes quedaba el LEEME con «No se cambió nada»."""
        kit = P.nuevo_kit()
        with _reemplazo_que_falla(set(range(1, 99))):
            res = K.aplicar('aplicar', kit)
        self.assertEqual(res[0], 1, res[1])
        self.assertIn('ERROR [PAR-19]: Cannot change historial_parches/EN_CURSO.json', res[1])
        self.assertIn(C.SIN_CAMBIOS.strip(), res[1])
        self.assertEqual(K.arbol(kit), P.arbol_base)
        self.assertIsNone(ap_comun.leer_diario(kit))
        self.assertFalse(os.path.exists(os.path.join(kit, LEEME)))
        self.assertIn('end · no changes · code 1 [PAR-19]', self.registro_valido(kit))
        codigo, texto = K.aplicar('continuar', kit)
        self.assertEqual(codigo, 1)
        self.assertIn('Warning [PAR-17]', texto)

    def test_par17_borra_el_leeme_huerfano(self):
        kit = P.nuevo_kit()
        with open(os.path.join(kit, LEEME), 'wb') as fh:
            fh.write(b'LEEME huerfano (sintetico)\r\n')
        codigo, texto = K.aplicar('continuar', kit)
        self.assertEqual((codigo, texto.splitlines()[-1]), (1, 'Warning [PAR-17]: ' + C.TEXTOS['PAR-17']))
        self.assertFalse(os.path.exists(os.path.join(kit, LEEME)))
        self.assertEqual(K.arbol(kit), P.arbol_base)


def _temporales(kit):
    return sorted(os.path.relpath(r, kit).replace(os.sep, '/') for r in
                  glob.glob(os.path.join(kit, 'historial_parches', '**', '*' + ap_comun.TMP), recursive=True))


class TestX4TemporalDelDiario(Base):
    """EN-I (guion x4): EN_CURSO.json.parche_tmp, el sobrante de un corte entre la escritura del diario y su
    reemplazo, se borra al empezar (antes de leer el diario) y no queda ninguno al terminar bien."""

    TMP = DIARIO.replace(os.sep, '/') + '.parche_tmp'

    def test_corte_entre_escritura_y_reemplazo(self):
        kit = P.nuevo_kit()
        with _reemplazo_que_falla(set(range(1, 99))):
            self.assertEqual(K.aplicar('aplicar', kit)[0], 1)
        self.assertEqual(_temporales(kit), [self.TMP])   # lo que deja el corte
        leidas = []
        real = ap_comun.leer_diario

        def leer(k):
            leidas.append(_temporales(k))
            return real(k)
        with mock.patch.object(S, 'leer_diario', leer):
            res = K.aplicar('aplicar', kit)
        self.assertEqual(leidas[0], [])   # ya borrado cuando se lee el diario
        self.ok(res, P.arbol_destino, kit)
        self.assertEqual(_temporales(kit), [])

    def test_sobrante_con_diario_valido(self):
        """Un corte a mitad del parche: diario válido y su temporal truncado; CONTINUE termina sin sobrantes."""
        kit = P.nuevo_kit()
        with _reemplazo_que_falla(set(range(4, 99))):
            self.assertEqual(K.aplicar('aplicar', kit)[0], 1)
        with open(os.path.join(kit, DIARIO) + ap_comun.TMP, 'wb') as fh:
            fh.write(b'{"parche": "1.6')
        self.ok(K.continuar(kit), P.arbol_destino, kit)
        self.assertEqual(_temporales(kit), [])

    def test_aplicar_y_revertir_bien_sin_temporales(self):
        kit = P.nuevo_kit()
        self.ok(K.aplicar('aplicar', kit), P.arbol_destino, kit)
        self.assertEqual(_temporales(kit), [])
        self.ok(K.aplicar('revertir', kit), P.arbol_base, kit)
        self.assertEqual(_temporales(kit), [])


class TestC4TextosPar11(Base):

    def test_revertir_dos_veces(self):
        """x7.py: la copia ya está en la base."""
        kit = P.nuevo_kit()
        self.ok(K.aplicar('aplicar', kit), P.arbol_destino, kit)
        self.ok(K.revertir(kit), P.arbol_base, kit)
        codigo, texto = K.revertir(kit)
        self.assertEqual(codigo, 1)
        self.assertTrue(texto.splitlines()[-1].startswith('ERROR [PAR-11]: ' + C.TEXTOS['PAR-11'] % BASE), texto)
        self.assertEqual(K.arbol(kit), P.arbol_base)

    def test_destino_danado_pide_reparar(self):
        """x5.py: la 1.6.1 con motor/traza.py en cuarentena; REVERTIR manda a REPARAR y después se puede revertir."""
        kit = P.nuevo_kit()
        self.ok(K.aplicar('aplicar', kit), P.arbol_destino, kit)
        os.remove(os.path.join(kit, 'motor', 'traza.py'))
        antes = K.arbol(kit)
        codigo, texto = K.revertir(kit)
        self.assertEqual(codigo, 1)
        self.assertIn('ERROR [PAR-11]: ' + C.NO_COINCIDE_11 % DESTINO, texto)
        self.assertEqual(K.arbol(kit), antes)
        self.ok(K.aplicar('aplicar', kit, respuestas={'REPAIR': 'REPAIR'}), P.arbol_destino, kit)
        self.ok(K.revertir(kit), P.arbol_base, kit)

    def test_fila_de_la_guia(self):
        with open(os.path.join(K.RAIZ, 'docs', 'GUIA_CAMPO.md'), encoding='utf-8') as fh:
            fila = [ln for ln in fh if ln.startswith('| PAR-11 |')]
        self.assertEqual(len(fila), 1)
        self.assertIn('`REPAIR`', fila[0])
        self.assertNotIn('latest patch', fila[0])


class TestC5C6Kit(unittest.TestCase):

    def kit(self):
        kit = os.path.join(P.tmp, 'destino_%d' % len(os.listdir(P.tmp)))
        shutil.copytree(P.kit_destino, kit, symlinks=True)
        return kit

    def test_c5_lista_editada_no_saca_entrada(self):
        """AUD-04: una línea de input/ agregada a SHA256SUMS.txt no sale en diagnostico.txt. EN-P1: tampoco una de
        entrada/ o salida/, las carpetas de la 1.6.0 que un parche deja."""
        for carpeta in ('input', 'entrada', 'salida'):
            with self.subTest(carpeta=carpeta):
                kit = self.kit()
                with open(os.path.join(kit, K.SUMAS), 'ab') as fh:
                    fh.write(('%s  %s/lab-sw-09-core.txt\r\n' % ('0' * 64, carpeta)).encode('ascii'))
                codigo, salida = K.correr([os.path.join(kit, 'diagnose.py')])
                carpetas = glob.glob(os.path.join(glob.escape(os.path.join(kit, 'output')), 'diagnostico_*'))
                self.assertEqual(len(carpetas), 1, salida)
                with open(os.path.join(carpetas[0], 'diagnostico.txt'), encoding='utf-8') as fh:
                    texto = fh.read()
                self.assertNotIn(carpeta + '/', texto)
                self.assertNotIn('lab-sw-09', texto)
                self.assertNotIn('lab-sw-09', salida)

    def test_c6_sin_modulo_de_motor_pre01(self):
        """AUD-08: falta motor/traza.py (o no compila): PRE-01, código 1, sin traza ni ruta absoluta."""
        esperado = 'ERROR [PRE-01]: ' + previa.COPIA_DANADA % 'motor'
        for nombre, accion in (('falta', os.remove), ('no compila', _no_compila)):
            kit = self.kit()
            accion(os.path.join(kit, 'motor', 'traza.py'))
            for guion, codigo, salida in K.procesar_y_comprobar(kit):
                with self.subTest(caso=nombre, guion=guion):
                    self.assertEqual(codigo, 1)
                    self.assertEqual(salida.strip(), esperado)
                    self.assertNotIn('Traceback', salida)
                    self.assertNotIn(kit, salida)
            self.assertFalse(glob.glob(os.path.join(glob.escape(kit), '**', '__pycache__'), recursive=True))


if __name__ == '__main__':
    unittest.main()
