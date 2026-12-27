# -*- coding: utf-8 -*-
"""Ensayos del aplicador de parches sobre un kit sintético (1.6.1, 161-E1; DISENO_PARCHES_161.md §6).

EP1, EP2, EP3 (cortes simulados y uno real con SIGKILL), EP4, EP6, EP7 y EP11, más los códigos de falla, D69 y el
contrato con el diagnóstico (§3.4). La base es el producto real de la 1.6.0 (git archive b714045): sin la historia
de git se omiten con su motivo; en ci_local fallan (kit_parche.exigir_base). REPARAR y las guardas de E2 no están.
Ejecutar desde la raíz: python -m unittest tests.test_parche_ensayos
"""

import json
import os
import shutil
import signal
import unittest

from tests import kit_parche as K
from tests.kit_parche import BASE, DANADA, DANADA_160, COMPUERTA, Corte, DESTINO, LEEME, LISTO_160, SUMAS, cortar
import ap_codigos   # noqa: E402  (kit_parche pone parche/aplicador/ en sys.path)
import ap_comun   # noqa: E402
import diagnose
import diagnose_templates as DP

P = None
CAMBIA = 'motor/previa.py'   # cambia de la 1.6.0 a la 1.6.1 (161-B)
CORTES_APLICAR = ('paso2', 'paso3', 'paso4', 'paso5', 'paso5:', 'paso6', 'paso6:', 'paso7', 'paso8', 'paso8:',
                  'entre8y9', 'paso9', 'paso10')
CORTES_REVERTIR = ('paso4', 'paso5:', 'paso6:', 'paso7', 'paso8:', 'entre8y9', 'paso10')


def setUpModule():
    global P
    K.exigir_base()
    P = K.Plantilla()


def tearDownModule():
    if P is not None:
        P.borrar()


def _diario(kit):
    return ap_comun.leer_diario(kit)


class Base(unittest.TestCase):

    def kit(self):
        return P.nuevo_kit()

    def aplicado(self, kit):
        codigo, texto = K.aplicar('aplicar', kit)
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(K.arbol(kit), P.arbol_destino)
        return texto

    def assertSinCambio(self, kit, arbol, texto, codigo):
        self.assertIn('[%s]' % codigo, texto)
        self.assertEqual(K.arbol(kit), arbol)

    def assertCorridas(self, kit, donde):
        """procesar y comprobar: la compuerta (o el aviso de parche a medias) o una corrida correcta; nunca el texto
        de copia dañada ni una traza."""
        vistos = []
        for guion, codigo, salida in K.procesar_y_comprobar(kit):
            with self.subTest(corte=donde, guion=guion):
                self.assertNotIn(DANADA, salida)
                self.assertNotIn(DANADA_160, salida)
                self.assertNotIn('Traceback', salida)
                bien = codigo == 0 and (guion in ('process.py', 'procesar.py') or 'READY' in salida
                                        or LISTO_160 in salida)   # o la base
                compuerta = codigo == 1 and COMPUERTA in salida
                self.assertTrue(bien or compuerta, (codigo, salida[-400:]))
                vistos.append('compuerta' if compuerta else 'correcta')
        return vistos


class TestEP1Aplicar(Base):

    def test_ep1_cliente_identico_y_comprobar_listo(self):
        kit = self.kit()
        antes = K.cliente(kit)
        texto = self.aplicado(kit)
        self.assertEqual(K.cliente(kit), antes)   # antes del paso 11, byte a byte
        self.assertEqual(K.config_nuestro(kit), K.config_nuestro(P.destino))   # EN-G: lo nuestro de config/ (D69)
        self.assertIn('Patch applied: ConfigParser %s.' % DESTINO, texto)
        # EN-P4: con los nombres de la 1.6.0, dice que quedó aplicado y que el CFG-11 que sigue no es una falla
        self.assertIn('Patch applied: ConfigParser %s.\n%s' % (DESTINO, ap_codigos.FALTA_RENOMBRAR), texto)
        self.assertIsNone(_diario(kit))
        self.assertFalse(os.path.exists(os.path.join(kit, LEEME)))
        self.assertEqual(sorted(os.listdir(K.historial(kit))), [
            'CONTINUE.cmd', 'REVERT.cmd', 'applier', 'backup', 'continue.sh', 'lists', 'previous_state.json',
            'revert.sh'])
        codigo, salida = K.correr([os.path.join(kit, 'check.py')])   # EN-P2 (R4): los nombres de la 1.6.0
        self.assertEqual(codigo, 1, salida)
        for viejo in ('config\\opciones.ini', 'config\\equipos_esperados.txt', 'entrada\\', 'salida\\'):
            self.assertIn(viejo + ' is the 1.6.0 name', salida)
        self.assertIn(K.CFG11, salida)
        self.assertEqual(K.cliente(kit), antes)   # CFG-11 va antes de leer config/: no escribe nada
        K.renombrar_160(kit)
        codigo, salida = K.correr([os.path.join(kit, 'check.py')])
        self.assertEqual(codigo, 0, salida)
        self.assertIn('READY', salida)

    def test_ep1_sin_nombres_160_no_avisa(self):
        """EN-P4: renombrado antes de aplicar, no hay aviso de renombrar y el check queda listo."""
        kit = self.kit()
        K.renombrar_160(kit)
        texto = self.aplicado(kit)
        self.assertIn('Patch applied: ConfigParser %s.' % DESTINO, texto)
        self.assertNotIn(ap_codigos.FALTA_RENOMBRAR, texto)
        codigo, salida = K.correr([os.path.join(kit, 'check.py')])
        self.assertEqual(codigo, 0, salida)

    def test_ep1_y_ep2_con_los_sh(self):
        """apply_patch.sh aplica y corre comprobar (paso 11; EN-P2: CFG-11 por los nombres de la 1.6.0);
        revert.sh regresa y corre el comprobar base."""
        kit = self.kit()
        antes = K.cliente(kit)
        codigo, salida = K.correr(['sh', os.path.join(kit, K.PARCHE, 'apply_patch.sh')], cwd=kit)
        self.assertEqual(codigo, 1, salida)
        self.assertIn('Patch applied', salida)
        self.assertIn(K.CFG11, salida)
        self.assertLess(salida.index(ap_codigos.FALTA_RENOMBRAR), salida.index(K.CFG11))   # EN-P4
        self.assertEqual(K.arbol(kit), P.arbol_destino)
        # después del paso 11 solo cambia output/ (lo escribe comprobar); config/ y input/ siguen iguales
        self.assertEqual({r: d for r, d in K.cliente(kit).items() if not r.startswith('output')},
                         {r: d for r, d in antes.items() if not r.startswith('output')})
        codigo, salida = K.correr(['sh', os.path.join(K.historial(kit), 'revert.sh')])
        self.assertEqual(codigo, 0, salida)
        self.assertIn('Patch reverted: ConfigParser %s.' % BASE, salida)
        self.assertIn(LISTO_160, salida)   # check.py de la base 1.6.0
        self.assertEqual(K.arbol(kit), P.arbol_base)


class TestEP2Revertir(Base):

    def test_ep2_igual_a_estado_previo_y_la_base_procesa(self):
        kit = self.kit()
        antes = K.cliente(kit)
        self.aplicado(kit)
        codigo, texto = K.revertir(kit)
        self.assertEqual(codigo, 0, texto)
        with open(os.path.join(K.historial(kit), 'previous_state.json'), encoding='ascii') as fh:
            previo = json.load(fh)
        self.assertEqual(previo['base'], BASE)
        for rel, h in previo['archivos'].items():
            with self.subTest(ruta=rel):
                self.assertEqual(ap_comun.sha256(ap_comun.J(kit, rel)), None if h == 'ausente' else h)
        self.assertEqual(K.arbol(kit), P.arbol_base)
        self.assertEqual(K.cliente(kit), antes)
        self.assertEqual(K.config_nuestro(kit), K.config_nuestro(P.base))   # EN-G: vuelve lo de la base (D69)
        self.assertTrue(os.path.isdir(os.path.join(kit, 'patch_history')))
        procesar, comprobar = K.procesar_y_comprobar(kit)
        self.assertIn(procesar[1], (0, 2), procesar[2])
        self.assertEqual(comprobar[1], 0, comprobar[2])
        self.assertIn(LISTO_160, comprobar[2])   # la base 1.6.0


class TestEP3Cortes(Base):

    def test_cortes_al_aplicar(self):
        vistos = set()
        for punto in CORTES_APLICAR:
            kit = self.kit()
            with self.assertRaises(Corte):
                K.aplicar('aplicar', kit, gancho=cortar('aplicar', punto))
            vistos.update(self.assertCorridas(kit, punto))
            diario = _diario(kit)
            self.assertEqual(diario is not None, punto not in ('paso2', 'paso3'), punto)
            codigo, texto = K.continuar(kit) if diario else K.aplicar('aplicar', kit)
            with self.subTest(corte=punto, despues='CONTINUAR'):
                self.assertEqual(codigo, 0, texto)
                self.assertEqual(K.arbol(kit), P.arbol_destino)
                self.assertIsNone(_diario(kit))
            otro = self.kit()   # el mismo corte, y REVERTIR
            with self.assertRaises(Corte):
                K.aplicar('aplicar', otro, gancho=cortar('aplicar', punto))
            if _diario(otro):
                codigo, texto = K.revertir(otro)
                esperado = 0
            else:   # antes del diario el origen está intacto: REVERTIR se niega sin cambios
                codigo, texto = K.aplicar('revertir', otro)
                esperado = 1
            with self.subTest(corte=punto, despues='REVERTIR'):
                self.assertEqual(codigo, esperado, texto)
                self.assertEqual(K.arbol(otro), P.arbol_base)
                self.assertIsNone(_diario(otro))
                self.assertNotIn(DANADA, texto)
                self.assertNotIn(DANADA_160, texto)
        self.assertEqual(vistos, {'compuerta', 'correcta'})

    def test_cortes_al_revertir(self):
        for i, punto in enumerate(CORTES_REVERTIR):
            kit = self.kit()
            self.aplicado(kit)
            with self.assertRaises(Corte):
                K.revertir(kit, gancho=cortar('revertir', punto))
            self.assertEqual(_diario(kit)['sentido'], 'revertir')
            self.assertCorridas(kit, 'revertir:' + punto)
            codigo, texto = (K.continuar if i % 2 else K.revertir)(kit)
            with self.subTest(corte=punto):
                self.assertEqual(codigo, 0, texto)
                self.assertEqual(K.arbol(kit), P.arbol_base)
                self.assertIsNone(_diario(kit))

    @unittest.skipUnless(hasattr(signal, 'SIGKILL'), 'SIGKILL solo en POSIX')
    def test_corte_real_sigkill(self):
        kit = self.kit()
        casa = os.path.join(kit, K.PARCHE)
        envoltura = os.path.join(P.tmp, 'sigkill_%s.py' % os.path.basename(kit))
        with open(envoltura, 'w', encoding='utf-8') as fh:
            fh.write('''import os, signal, sys
sys.path.insert(0, %r)
import ap_comun, aplicar
def gancho(sentido, punto):
    if punto.startswith('paso6:'):
        os.kill(os.getpid(), signal.SIGKILL)
ap_comun.GANCHO = gancho
sys.exit(aplicar.main(['aplicar', '--kit', %r]))
''' % (os.path.join(casa, 'applier'), kit))
        codigo, salida = K.correr([envoltura])
        self.assertEqual(codigo, -signal.SIGKILL, salida)
        self.assertEqual((_diario(kit)['sentido'], _diario(kit)['paso']), ('aplicar', 6))
        self.assertEqual(self.assertCorridas(kit, 'sigkill'), ['compuerta'] * 4)   # EN-P1: los de la 1.6.1 y la 1.6.0
        codigo, salida = K.correr(['sh', os.path.join(K.historial(kit), 'continue.sh')])
        self.assertEqual(codigo, 1, salida)   # EN-P2 (R4): el check final da CFG-11 (nombres de la 1.6.0)
        self.assertIn(K.CFG11, salida)
        self.assertEqual(K.arbol(kit), P.arbol_destino)

    def test_traza_nunca_en_consola(self):
        """Garantía 5: un error inesperado a media aplicación da PAR-16 sin traza; CONTINUAR termina."""
        kit = self.kit()
        envoltura = os.path.join(P.tmp, 'error_%s.py' % os.path.basename(kit))
        with open(envoltura, 'w', encoding='utf-8') as fh:
            fh.write('''import sys
sys.path.insert(0, %r)
import ap_comun, aplicar
def gancho(sentido, punto):
    if punto.startswith('paso6:'):
        raise ValueError('sembrado')
ap_comun.GANCHO = gancho
sys.exit(aplicar.main(['aplicar', '--kit', %r]))
''' % (os.path.join(kit, K.PARCHE, 'applier'), kit))
        codigo, salida = K.correr([envoltura])
        self.assertEqual(codigo, 1, salida)
        self.assertIn('ERROR [PAR-16]: The patch tool stopped (ValueError). Run patch_history\\%s\\'
                      'CONTINUE.cmd' % K.DESTINO, salida)
        self.assertNotIn('Traceback', salida)
        self.assertNotIn('sembrado', salida)
        self.assertEqual(K.continuar(kit)[0], 0)
        self.assertEqual(K.arbol(kit), P.arbol_destino)


class TestEP4Truncados(Base):

    def test_nuevo_truncado(self):
        kit = self.kit()
        with self.assertRaises(Corte):
            K.aplicar('aplicar', kit, gancho=cortar('aplicar', 'paso5'))
        nuevo = ap_comun.J(K.historial(kit), 'new/' + CAMBIA)
        with open(nuevo, 'r+b') as fh:
            fh.truncate(100)
        antes = K.arbol(kit)
        codigo, texto = K.continuar(kit)   # desde patch_history/: no hay carga para rehacer new/
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, antes, texto, 'PAR-13')
        self.assertIn('previa.py', texto)
        codigo, texto = K.aplicar('aplicar', kit)   # desde la carpeta del parche: rehace new/ con la carga
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(K.arbol(kit), P.arbol_destino)

    def test_respaldo_truncado(self):
        kit = self.kit()
        with self.assertRaises(Corte):
            K.aplicar('aplicar', kit, gancho=cortar('aplicar', 'paso6:'))
        with open(ap_comun.J(K.historial(kit), 'backup/' + CAMBIA), 'r+b') as fh:
            fh.truncate(100)
        antes = K.arbol(kit)
        codigo, texto = K.revertir(kit)
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, antes, texto, 'PAR-12')
        self.assertEqual((_diario(kit)['sentido'], _diario(kit)['paso']), ('aplicar', 6))   # el sentido no cambió
        self.assertEqual(K.continuar(kit)[0], 0)
        self.assertEqual(K.arbol(kit), P.arbol_destino)


class TestEP6EP7(Base):

    def test_ep6_ya_aplicado_solo_integro(self):
        kit = self.kit()
        self.aplicado(kit)
        codigo, texto = K.aplicar('aplicar', kit)
        self.assertEqual(codigo, 0)
        self.assertSinCambio(kit, P.arbol_destino, texto, 'PAR-04')
        with open(ap_comun.J(kit, CAMBIA), 'ab') as fh:
            fh.write(b'# alterado\n')
        antes = K.arbol(kit)
        codigo, texto = K.aplicar('aplicar', kit)
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, antes, texto, 'PAR-08')
        self.assertIn(CAMBIA, texto)
        self.assertIsNone(_diario(kit))

    def test_ep7_ida_vuelta_ida_y_revertir_dos_veces(self):
        kit = self.kit()
        self.aplicado(kit)
        self.assertEqual(K.revertir(kit)[0], 0)
        self.assertEqual(K.arbol(kit), P.arbol_base)
        self.aplicado(kit)
        self.assertEqual(K.revertir(kit)[0], 0)
        codigo, texto = K.revertir(kit)
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, P.arbol_base, texto, 'PAR-11')


class TestEP11ListaDelDisco(Base):

    def _ida_y_vuelta(self, kit):
        original = ap_comun.sha256(os.path.join(kit, SUMAS))
        self.aplicado(kit)   # instala la lista del destino, byte a byte
        self.assertEqual(K.revertir(kit)[0], 0)
        self.assertEqual(ap_comun.sha256(os.path.join(kit, SUMAS)), original)

    def test_sin_lista(self):
        kit = self.kit()
        os.remove(os.path.join(kit, SUMAS))
        self._ida_y_vuelta(kit)

    def test_lista_en_lf(self):
        kit = self.kit()
        with open(os.path.join(kit, SUMAS), 'wb') as fh:
            fh.write(P.lista_base.replace(b'\r\n', b'\n'))
        self._ida_y_vuelta(kit)


class TestFallas(Base):

    def test_python_alterado_par03(self):
        kit = self.kit()
        with open(os.path.join(kit, 'python38', 'python.exe'), 'ab') as fh:
            fh.write(b'x')
        antes = K.arbol(kit)
        codigo, texto = K.aplicar('aplicar', kit)
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, antes, texto, 'PAR-03')
        self.assertFalse(os.path.exists(K.historial(kit)))

    def test_copia_desconocida_par02(self):
        kit = self.kit()
        os.remove(os.path.join(kit, 'motor', 'orquestador.py'))
        antes = K.arbol(kit)
        codigo, texto = K.aplicar('aplicar', kit)
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, antes, texto, 'PAR-02')
        self.assertIn('motor/orquestador.py: missing', texto)

    def test_verificacion_falla_y_revierte_par14(self):
        kit = self.kit()

        def gancho(sentido, punto):
            if (sentido, punto) == ('aplicar', 'paso7'):
                with open(ap_comun.J(kit, CAMBIA), 'wb') as fh:
                    fh.write(b'otro contenido\n')
        codigo, texto = K.aplicar('aplicar', kit, gancho=gancho)
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, P.arbol_base, texto, 'PAR-14')
        self.assertIsNone(_diario(kit))
        with open(ap_comun.J(K.historial(kit), 'set_aside/' + CAMBIA), 'rb') as fh:
            self.assertEqual(fh.read(), b'otro contenido\n')

    def test_diario_de_otro_parche_o_ilegible(self):
        kit = self.kit()
        os.makedirs(os.path.join(kit, 'patch_history'))
        ap_comun.escribir_diario(kit, '1.6.1', '1.7.0', 'aplicar', 6, '0' * 64)
        codigo, texto = K.aplicar('aplicar', kit)
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, P.arbol_base, texto, 'PAR-09')
        self.assertIn('patch_history\\1.7.0\\CONTINUE.cmd', texto)
        with open(os.path.join(kit, 'patch_history', 'IN_PROGRESS.json'), 'wb') as fh:
            fh.write(b'{no es json')
        codigo, texto = K.aplicar('aplicar', kit)
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, P.arbol_base, texto, 'PAR-10')

    def test_continuar_sin_diario_par17(self):
        kit = self.kit()
        codigo, texto = K.aplicar('continuar', kit)
        self.assertEqual(codigo, 1)
        self.assertSinCambio(kit, P.arbol_base, texto, 'PAR-17')

    def test_d69_config_solo_si_esta_intacta(self):
        """D69 y EN-P2: llegan README.txt (cambiado) y los *.example.* del destino; de la 1.6.0 se quitan LEEME.txt y
        los *.ejemplo.* intactos. El cliente editó un ejemplo viejo: ese no se toca. Revertir deja todo como antes."""
        destino = dict(P.destino)
        destino['config/README.txt'] += b'\r\nLinea nueva del destino (sintetica).\r\n'
        destino['config/nuevo.example.txt'] = b'ejemplo nuevo del destino\r\n'
        kit = self.kit()
        shutil.rmtree(os.path.join(kit, K.PARCHE))
        K.armar_parche(kit, {BASE: P.lista_base, DESTINO: K.sumas(destino)}, destino)
        with open(os.path.join(kit, 'config', 'zones_map.ejemplo.csv'), 'ab') as fh:
            fh.write(b'zona_del_cliente,198.51.100.0/24\r\n')
        antes, otros = K.cliente(kit, nuestros=True), K.cliente(kit)
        self.assertIn('config/LEEME.txt', K.config_nuestro(antes))
        codigo, texto = K.aplicar('aplicar', kit)
        self.assertEqual(codigo, 0, texto)
        despues = K.cliente(kit, nuestros=True)
        viejo = 'config/zones_map.ejemplo.csv'
        self.assertEqual(K.config_nuestro(despues), dict(K.config_nuestro(destino), **{viejo: antes[viejo]}))
        self.assertEqual(K.cliente(kit), otros)
        self.assertEqual(K.revertir(kit)[0], 0)
        self.assertEqual(K.cliente(kit, nuestros=True), antes)


class TestContratoDiagnostico(Base):
    """§3.4: el diario y las listas que deja el aplicador los lee diagnose.py; el registro solo tiene líneas de
    PLANTILLAS_REGISTRO, sin rutas absolutas ni archivos del cliente."""

    def test_diario_listas_y_registro(self):
        kit = self.kit()
        with self.assertRaises(Corte):
            K.aplicar('aplicar', kit, gancho=cortar('aplicar', 'paso6:'))
        d = diagnose.leer_diario(kit)
        self.assertEqual({k: d[k] for k in ('parche', 'sentido', 'paso')},
                         {'parche': '%s_to_%s' % (BASE, DESTINO), 'sentido': 'aplicar', 'paso': 6})
        listas, malas = diagnose.listas_aplicador(kit)
        self.assertEqual(([v for v, _ in listas], malas), ([DESTINO, BASE], 0))
        self.assertEqual(K.continuar(kit)[0], 0)
        self.assertEqual(K.revertir(kit)[0], 0)
        self.assertEqual(K.revertir(kit)[0], 1)   # PAR-11: una línea de fin con código
        hist = os.path.join(kit, 'patch_history')
        rutas = set()
        for _, lista in listas:
            rutas.update(r for r in lista if r.split('/')[0] != 'config')
        nuevas = rutas - DP.RUTAS
        DP.RUTAS.update(nuevas)
        self.addCleanup(DP.RUTAS.difference_update, nuevas)
        nombres = sorted(n for n in os.listdir(hist) if n.endswith('.txt'))
        self.assertEqual(nombres[-1], 'log.txt')
        self.assertGreaterEqual(len(nombres), 2)
        for n in nombres:
            with open(os.path.join(hist, n), 'rb') as fh:
                texto = fh.read().decode('utf-8')
            lineas = texto.split('\r\n')[:-1]
            with self.subTest(archivo=n):
                self.assertEqual(DP.validar(lineas, DP.PLANTILLAS_REGISTRO)[1], 0, lineas)
                for prohibido in (kit, os.path.expanduser('~'), 'lab-sw', 'opciones.ini', 'options.ini',
                                  'equipos_esperados', 'output/', 'input/'):
                    self.assertNotIn(prohibido, texto)
        with open(os.path.join(hist, 'log.txt'), encoding='utf-8') as fh:
            fines = [ln.split(' · end · ')[1] for ln in fh.read().splitlines() if ' · end · ' in ln]
        self.assertEqual(fines[-3:], ['applied · code 0', 'reverted · code 0',
                                      'no changes · code 1 [PAR-11]'])


if __name__ == '__main__':
    unittest.main()
