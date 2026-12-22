# -*- coding: utf-8 -*-
"""Ensayos del aplicador de parches, 161-E2 (1.6.1; DISENO_PARCHES_161.md D68 a D72, §3.1 a §3.3 y §6).

EP5, EP6 (con REPARAR), EP8, EP9, EP10, EP13, EP14 (bit de ejecución), EP16, EP17 y EP18 sobre el kit sintético de
kit_parche (la base es la 1.6.0 real: sin la historia de git se omiten con su motivo; en ci_local fallan). En Linux,
«solo lectura» es chmod y «abierto por otro proceso» un gancho que hace fallar la sonda; el error 32, las unidades de
red y las rutas de más de 260 caracteres de Windows se ensayan en EP.
Ejecutar desde la raíz: python -m unittest tests.test_parche_e2
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import kit_parche as K
from tests.kit_parche import BASE, DESTINO, SIGUIENTE, SUMAS, Corte, cortar
import ap_codigos as C   # noqa: E402  (kit_parche pone parche/aplicador/ en sys.path)
import ap_comun   # noqa: E402
import ap_guardas as G   # noqa: E402
import ap_reintentos as R   # noqa: E402

P = None
CAMBIA = 'motor/previa.py'   # cambia de la 1.6.0 a la 1.6.1
SI, SEGUIR = {'REPAIR': ' repair '}, {'CONTINUE': 'CONTINUE'}   # EN-D: antes REPARAR y SEGUIR
RAIZ_USUARIO = hasattr(os, 'geteuid') and os.geteuid() == 0
SIN_CHMOD = os.name == 'nt' or RAIZ_USUARIO
POR_CHMOD = 'chmod no aplica (Windows o usuario root)'


def setUpModule():
    global P
    K.exigir_base()
    P = K.Plantilla()


def tearDownModule():
    if P is not None:
        P.borrar()


def _rutas_largas(base):
    """180-A: si el sistema deja crear una ruta de más de 300 caracteres (Windows, solo con LongPathsEnabled)."""
    tope = os.path.join(base, 'largas')
    ruta = os.path.join(tope, *['k' * 50] * 6)
    try:
        os.makedirs(ruta)
        with open(os.path.join(ruta, 'x'), 'wb'):
            return True
    except OSError:
        return False
    finally:
        shutil.rmtree(tope, ignore_errors=True)


def _alterar(kit, rel=CAMBIA):
    with open(ap_comun.J(kit, rel), 'ab') as fh:
        fh.write(b'# alterado (sintetico)\n')


def _leer(ruta):
    with open(ruta, 'rb') as fh:
        return fh.read()


class Base(unittest.TestCase):

    def setUp(self):
        self.pausas = []
        self.addCleanup(setattr, R, 'DORMIR', R.DORMIR)
        R.DORMIR = self.pausas.append

    def aplicado(self, kit):
        codigo, texto = K.aplicar('aplicar', kit)
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(K.arbol(kit), P.arbol_destino)

    def sin_cambio(self, kit, arbol, res, codigo):
        self.assertEqual(res[0], 1, res[1])
        self.assertIn('[%s]' % codigo, res[1])
        self.assertEqual(K.arbol(kit), arbol)
        self.assertIsNone(ap_comun.leer_diario(kit))

    def registro(self, kit):
        """Todo el registro, validado con las plantillas del diagnóstico (sin rutas absolutas ni del cliente)."""
        texto, omitidas = K.registro(kit, (P.lista_base, P.lista_destino))
        self.assertEqual(omitidas, [])
        self.assertNotIn(kit, texto)
        return texto

    def corridas(self, kit):
        out = K.procesar_y_comprobar(kit)
        for _, _, s in out:
            self.assertNotIn(K.DANADA, s)
            self.assertNotIn(K.DANADA_160, s)
            self.assertNotIn('Traceback', s)
        return ['compuerta' if c == 1 and K.COMPUERTA in s else 'correcta' if c == 0 else 'otra' for _, c, s in out]


class TestEP5Reparar(Base):

    def test_sin_reparar_nada_cambia(self):
        kit = P.nuevo_kit()
        _alterar(kit)
        os.remove(os.path.join(kit, 'motor', 'orquestador.py'))
        antes = K.arbol(kit)
        for respuestas in (None, {'REPAIR': 'si'}, {'REPAIR': 'REPAIR ya'},
                           {'REPAIR': 'REPARAR'}):   # EN-D: solo REPAIR
            res = K.aplicar('aplicar', kit, respuestas=respuestas)
            self.sin_cambio(kit, antes, res, 'PAR-02')
            for esperado in (CAMBIA + ': does not match', 'motor/orquestador.py: missing', 'Type REPAIR', C.OTRA_VEZ):
                self.assertIn(esperado, res[1])
        self.assertFalse(os.path.exists(K.historial(kit)))
        self.assertEqual(self.registro(kit).count('typed confirmation REPAIR · rejected'), 4)

    def test_con_reparar_como_ep1_y_revertir_con_aviso(self):
        kit = P.nuevo_kit()
        _alterar(kit)
        os.remove(os.path.join(kit, 'motor', 'orquestador.py'))
        antes, cliente, alterado = K.arbol(kit), K.cliente(kit), _leer(ap_comun.J(kit, CAMBIA))
        codigo, texto = K.aplicar('aplicar', kit, respuestas=SI)
        self.assertEqual(codigo, 0, texto)
        self.assertIn('Copy repaired: ConfigParser %s.' % DESTINO, texto)
        self.assertEqual((K.arbol(kit), K.cliente(kit)), (P.arbol_destino, cliente))
        self.assertEqual(_leer(ap_comun.J(K.historial(kit), 'backup/' + CAMBIA)), alterado)
        with open(os.path.join(K.historial(kit), 'previous_state.json'), encoding='ascii') as fh:
            previo = json.load(fh)['archivos']
        self.assertEqual((previo[CAMBIA], previo['motor/orquestador.py']), (K.sha(alterado), 'ausente'))
        K.renombrar_160(kit)   # EN-P2 (R4): sin los nombres de la 1.6.0, como EP1
        codigo, salida = K.correr([os.path.join(kit, 'check.py')])
        self.assertEqual(codigo, 0, salida)
        cliente = K.cliente(kit)   # comprobar escribe en output/
        codigo, texto = K.revertir(kit)
        self.assertEqual(codigo, 0, texto)
        self.assertIn('Warning [PAR-24]: The copy is back as it was before the patch, including the files that were '
                      'different before the repair: 2 (version %s).' % BASE, texto)
        # W-11: la última línea, antes del comprobar que corre el lanzador, dice de qué versión es
        self.assertEqual(texto.splitlines()[-1], 'The check below is run by the restored version (%s).' % BASE)
        self.assertEqual((K.arbol(kit), K.cliente(kit)), (antes, cliente))
        registro = self.registro(kit)
        for linea in ('typed confirmation REPAIR · accepted', 'end · repaired · code 0',
                      'end · reverted · code 0 [PAR-24]'):
            self.assertIn(linea, registro)


class TestEP6Reparar(Base):

    def test_destino_danado_con_historial(self):
        kit = P.nuevo_kit()
        self.aplicado(kit)
        previo = _leer(os.path.join(K.historial(kit), 'previous_state.json'))
        _alterar(kit)
        os.remove(os.path.join(kit, 'motor', 'marca.py'))
        antes = K.arbol(kit)
        self.sin_cambio(kit, antes, K.aplicar('aplicar', kit), 'PAR-08')
        codigo, texto = K.aplicar('aplicar', kit, respuestas=SI)
        self.assertEqual(codigo, 0, texto)
        self.assertIn('ConfigParser %s is installed, but some files do not match or are missing (2, ' % DESTINO, texto)
        self.assertEqual(K.arbol(kit), P.arbol_destino)
        self.assertEqual(_leer(os.path.join(K.historial(kit), 'previous_state.json')), previo)   # se conserva
        self.assertIn(b'# alterado', _leer(ap_comun.J(K.historial(kit), 'set_aside/' + CAMBIA)))
        codigo, texto = K.revertir(kit)
        self.assertEqual(codigo, 0, texto)
        self.assertNotIn('PAR-24', texto)
        self.assertEqual(K.arbol(kit), P.arbol_base)   # REVERTIR sigue llevando a la base

    def test_destino_instalado_completo(self):
        kit = P.kit_instalado(P.destino, P.lista_destino)
        _alterar(kit)
        antes = K.arbol(kit)
        codigo, texto = K.aplicar('aplicar', kit, respuestas=SI)
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(K.arbol(kit), P.arbol_destino)
        self.assertIn(b'# alterado', _leer(ap_comun.J(K.historial(kit), 'backup/' + CAMBIA)))
        codigo, texto = K.revertir(kit)
        self.assertEqual(codigo, 0, texto)
        self.assertIn('Warning [PAR-24]', texto)
        self.assertEqual(K.arbol(kit), antes)

    def test_solo_la_lista_y_continuar_no_repara(self):
        kit = P.nuevo_kit()
        self.aplicado(kit)
        os.remove(os.path.join(kit, SUMAS))
        antes = K.arbol(kit)
        res = K.continuar(kit)
        self.sin_cambio(kit, antes, res, 'PAR-08')
        self.assertNotIn('Type ', res[1])
        codigo, texto = K.aplicar('aplicar', kit, respuestas=SI)
        self.assertEqual(codigo, 0, texto)
        self.assertIn(SUMAS + ': missing', texto)
        self.assertEqual(_leer(os.path.join(kit, SUMAS)), P.lista_destino)


class TestEP18Python(Base):

    def test_python_alterado_nunca_repara(self):
        for carpeta, archivo in (('python', 'python.exe'), ('python38', 'Lib/sintetico.py')):
            kit = P.nuevo_kit()
            _alterar(kit)
            _alterar(kit, carpeta + '/' + archivo)
            antes = K.arbol(kit)
            res = K.aplicar('aplicar', kit, respuestas=SI)
            self.sin_cambio(kit, antes, res, 'PAR-03')
            self.assertIn(carpeta + '\\', res[1])
            self.assertNotIn('Type ', res[1])
        kit = P.nuevo_kit()
        self.aplicado(kit)
        _alterar(kit, 'python38/python.exe')
        antes = K.arbol(kit)
        self.sin_cambio(kit, antes, K.revertir(kit), 'PAR-03')
        _alterar(kit)
        self.sin_cambio(kit, K.arbol(kit), K.aplicar('aplicar', kit, respuestas=SI), 'PAR-03')


class TestEP16EP17Versiones(Base):

    def test_ep16_parche_viejo_sobre_version_mas_nueva(self):
        kit = P.kit_instalado(P.siguiente, P.lista_siguiente)
        antes = K.arbol(kit)
        res = K.aplicar('aplicar', kit, respuestas=SI)
        self.sin_cambio(kit, antes, res, 'PAR-18')
        self.assertIn('ConfigParser %s) is newer than this patch (%s): %s' % (SIGUIENTE, DESTINO, C.YA_NO_APLICA),
                      res[1])
        self.assertNotIn('Type ', res[1])

    def test_version_declarada_anterior_no_repara(self):
        kit = P.nuevo_kit()
        ruta = ap_comun.J(kit, 'motor/__init__.py')
        datos = re.sub(rb"(?m)^__version__ = '[^']+'", b"__version__ = '1.5.0'", _leer(ruta))
        with open(ruta, 'wb') as fh:
            fh.write(datos)
        res = K.aplicar('aplicar', kit, respuestas=SI)
        self.sin_cambio(kit, K.arbol(kit), res, 'PAR-02')
        self.assertNotIn('Type ', res[1])

    def test_ep17_revertir_viejo_y_diario_de_otro_parche(self):
        kit = P.nuevo_kit()
        self.aplicado(kit)
        siguiente = P.parche_siguiente(kit)
        codigo, texto = K.aplicar('aplicar', kit, siguiente)
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(G.version_declarada(kit), SIGUIENTE)
        antes = K.arbol(kit)
        res = K.revertir(kit)
        self.sin_cambio(kit, antes, res, 'PAR-18')
        self.assertIn('first use patch_history\\%s\\REVERT.cmd, the one from the latest patch' % SIGUIENTE,
                      res[1])
        self.sin_cambio(kit, antes, K.aplicar('aplicar', kit, respuestas=SI), 'PAR-18')
        hist2 = os.path.join(kit, 'patch_history', SIGUIENTE)
        with self.assertRaises(Corte):
            K.aplicar('revertir', kit, hist2, gancho=cortar('revertir', 'paso6:'))
        medio = K.arbol(kit)
        for res in (K.revertir(kit), K.continuar(kit), K.aplicar('aplicar', kit)):
            self.assertEqual(res[0], 1, res[1])
            self.assertIn('[PAR-09]', res[1])
            self.assertIn('patch_history\\%s\\CONTINUE.cmd' % SIGUIENTE, res[1])
            self.assertEqual(K.arbol(kit), medio)
        self.assertEqual(K.aplicar('continuar', kit, hist2)[0], 0)
        self.assertEqual(K.arbol(kit), P.arbol_destino)
        self.assertEqual(K.revertir(kit)[0], 0)
        self.assertEqual(K.arbol(kit), P.arbol_base)


class TestEP8Bloqueos(Base):

    def _permisos(self, ruta, modo):
        viejo = os.stat(ruta).st_mode
        os.chmod(ruta, modo)
        self.addCleanup(os.chmod, ruta, viejo)

    @unittest.skipIf(SIN_CHMOD, POR_CHMOD)
    def test_paso1_solo_lectura(self):
        for rel, modo, esperado in ((CAMBIA, 0o444, CAMBIA), ('motor', 0o555, 'motor/')):
            kit = P.nuevo_kit()
            self._permisos(ap_comun.J(kit, rel), modo)
            res = K.aplicar('aplicar', kit)
            self.sin_cambio(kit, P.arbol_base, res, 'PAR-19')
            self.assertIn('Cannot change %s: it is read-only' % esperado, res[1])
            self.assertFalse(os.path.exists(K.historial(kit)))

    def test_paso1_abierto_por_otro_proceso(self):
        def gancho(sentido, punto):
            if punto == 'sonda:' + CAMBIA:
                raise PermissionError(13, 'abierto por otro proceso (simulado)')
        kit = P.nuevo_kit()
        res = K.aplicar('aplicar', kit, gancho=gancho)
        self.sin_cambio(kit, P.arbol_base, res, 'PAR-19')
        self.assertIn('%s: it is read-only or open in another program (PermissionError)' % CAMBIA, res[1])
        self.aplicado(kit)
        self.sin_cambio(kit, P.arbol_destino, K.revertir(kit, gancho=gancho), 'PAR-19')

    def test_paso1_huella_de_un_archivo_tomado(self):
        """W-08: en Windows, un archivo abierto por otro programa sin compartir lectura da PermissionError al leerlo
        para la huella: es PAR-19 (en uso), no «missing» con PAR-02 y la oferta de REPAIR. Se simula con open."""
        kit = P.nuevo_kit()
        tomado = ap_comun.J(kit, 'LEEME.txt')
        real = open

        def abrir(ruta, *a, **k):
            if ruta == tomado:
                raise PermissionError(13, 'abierto por otro proceso sin compartir (simulado)')
            return real(ruta, *a, **k)
        with mock.patch('ap_comun.open', side_effect=abrir, create=True):
            res = K.aplicar('aplicar', kit, respuestas=SI)
        self.sin_cambio(kit, P.arbol_base, res, 'PAR-19')
        self.assertIn('Cannot change LEEME.txt: it is read-only or open in another program (PermissionError)', res[1])
        for no in ('missing', 'Type REPAIR', '[PAR-02]'):
            self.assertNotIn(no, res[1])
        self.assertFalse(os.path.exists(K.historial(kit)))
        self.aplicado(kit)   # suelto, aplica
        codigo, texto = K.revertir(kit)
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(texto.splitlines()[-2:], ['Patch reverted: ConfigParser %s.' % BASE,
                                                   'The check below is run by the restored version (%s).' % BASE])

    def test_reintento_pasajero(self):
        veces = []

        def gancho(sentido, punto):
            if punto == 'intento:' + CAMBIA and len(veces) < 2:
                veces.append(punto)
                raise PermissionError(13, 'antivirus (simulado)')
        kit = P.nuevo_kit()
        codigo, texto = K.aplicar('aplicar', kit, gancho=gancho)
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(self.pausas, [R.PAUSA] * 2)
        self.assertEqual(R.PAUSA, 2.0)
        self.assertEqual(self.registro(kit).count('step 6 · retry'), 2)

    def test_bloqueo_persistente_estado_terminal(self):
        # EN-P1: process.py ya tiene la compuerta, check.py no llegó a existir; procesar.py y comprobar.py (la base,
        # intacta hasta el paso 6) corren; desde el paso 6, los cuatro tienen la compuerta
        casos = (('paso5', 'check.py', ['compuerta', 'correcta', 'correcta']), ('paso6', CAMBIA, ['compuerta'] * 4),
                 ('paso8', 'check.py', None), ('paso9', SUMAS, None))
        for paso, rel, corridas in casos:
            with self.subTest(paso=paso):
                del self.pausas[:]
                kit = P.nuevo_kit()
                codigo, texto = K.aplicar('aplicar', kit, gancho=K.bloquear(paso, rel))
                self.assertEqual(codigo, 1, texto)
                self.assertIn('ERROR [PAR-20]: A file was still in use after 5 attempts (%s)' % rel, texto)
                self.assertIn('patch_history\\%s\\CONTINUE.cmd' % DESTINO, texto)
                self.assertEqual(self.pausas, [2.0] * 4)
                self.assertEqual(ap_comun.leer_diario(kit)['paso'], int(paso[4:]))
                self.assertIn('end · terminal state · code 1 [PAR-20]', self.registro(kit))
                vistas = self.corridas(kit)   # 8 y 9: el destino verificado, sin lista; su previa ve el diario
                self.assertEqual(vistas, corridas or vistas)
                self.assertLessEqual(set(vistas), {'compuerta', 'correcta'})
                self.assertEqual(K.continuar(kit)[0], 0)
                self.assertEqual(K.arbol(kit), P.arbol_destino)

    @unittest.skipIf(SIN_CHMOD, POR_CHMOD)
    def test_bloqueo_real_de_una_carpeta(self):
        kit = P.nuevo_kit()
        motor = os.path.join(kit, 'motor')

        def gancho(sentido, punto):
            if punto == 'paso6':
                self._permisos(motor, 0o555)
        codigo, texto = K.aplicar('aplicar', kit, gancho=gancho)
        self.assertEqual(codigo, 1, texto)
        self.assertIn('[PAR-20]', texto)
        os.chmod(motor, 0o755)
        self.assertEqual(K.continuar(kit)[0], 0)
        self.assertEqual(K.arbol(kit), P.arbol_destino)


class TestEP9Corrida(Base):

    def _marca(self, kit, datos=b'ConfigParser 1.6.1\r\nCorrida sintetica\r\n'):
        ruta = os.path.join(kit, 'output', 'IN_USE.txt')   # la marca es de la 1.6.1 (output/), aun en la base
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, 'wb') as fh:
            fh.write(datos)
        return ruta

    @unittest.skipUnless(hasattr(os, 'lockf'), 'os.lockf solo en POSIX')
    def test_sonda_con_candado(self):
        kit = P.nuevo_kit()
        self.aplicado(kit)
        os.makedirs(os.path.join(kit, 'output'))   # EN-P1: la crea la 1.6.1; lo de la 1.6.0 sigue en salida/
        tomar = ('import sys; sys.path.insert(0, sys.argv[1]); from motor import marca; m = marca.tomar(sys.argv[2]); '
                 'print("tomada", flush=True); sys.stdin.read()')
        proc = subprocess.Popen([sys.executable, '-c', tomar, K.RAIZ, os.path.join(kit, 'output')],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            self.assertEqual(proc.stdout.readline().strip(), b'tomada')
            cliente = K.cliente(kit)
            res = K.revertir(kit)
            self.sin_cambio(kit, P.arbol_destino, res, 'PAR-21')
            self.assertEqual(K.cliente(kit), cliente)
        finally:
            proc.stdin.close()
            proc.wait(30)
            proc.stdout.close()
        cliente = K.cliente(kit)   # la marca quedó huérfana: no detiene, y nunca se borra ni se escribe
        self.assertEqual(K.revertir(kit)[0], 0)
        self.assertEqual(K.cliente(kit), cliente)

    def test_sonda_sin_candado_windows(self):
        kit = P.nuevo_kit()
        self._marca(kit)
        cliente, real = K.cliente(kit), os.replace

        def ocupada(a, b):
            if os.path.basename(a) == 'IN_USE.txt':
                raise PermissionError(13, 'error 32 (simulado)')
            return real(a, b)
        with mock.patch.object(G, 'CANDADO', False):
            with mock.patch.object(G.os, 'replace', ocupada):
                self.sin_cambio(kit, P.arbol_base, K.aplicar('aplicar', kit), 'PAR-21')
            self.assertEqual(K.cliente(kit), cliente)
            self.aplicado(kit)   # huérfana: se renombra sobre sí misma y sigue igual
        self.assertEqual(K.cliente(kit), cliente)

    @unittest.skipUnless(hasattr(os, 'lockf'), 'os.lockf solo en POSIX')
    def test_sistema_de_archivos_sin_candados(self):
        kit = P.nuevo_kit()
        self._marca(kit)
        with mock.patch.object(G.os, 'lockf', side_effect=OSError(37, 'sin candados (simulado)')):
            res = K.aplicar('aplicar', kit)
            self.sin_cambio(kit, P.arbol_base, res, 'PAR-22')
            self.assertIn('cannot tell whether that run is still going', res[1])
            self.assertEqual(K.aplicar('aplicar', kit, respuestas=SEGUIR)[0], 0)

    def test_heuristica_de_la_160(self):
        kit = P.nuevo_kit()
        os.makedirs(os.path.join(kit, 'salida', '20261208_100000', 'local_only'))   # la base 1.6.0: salida/
        cliente = K.cliente(kit)
        res = K.aplicar('aplicar', kit, respuestas={'CONTINUE': 'no'})
        self.sin_cambio(kit, P.arbol_base, res, 'PAR-22')
        res = K.aplicar('aplicar', kit, respuestas={'CONTINUE': 'SEGUIR'})   # EN-D: solo CONTINUE
        self.sin_cambio(kit, P.arbol_base, res, 'PAR-22')
        self.assertIn(C.CORRIDA_160, res[1])
        self.assertEqual(K.cliente(kit), cliente)
        codigo, texto = K.aplicar('aplicar', kit, respuestas=SEGUIR)
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(K.cliente(kit), cliente)
        registro = self.registro(kit)
        self.assertIn('typed confirmation run in progress · rejected', registro)
        self.assertIn('typed confirmation run in progress · accepted', registro)
        os.makedirs(os.path.join(kit, 'output', '20261209_100000'))   # el destino toma la marca: sin heurística
        self.assertEqual(K.revertir(kit)[0], 0)

    def test_heuristica_exclusiones(self):
        kit = P.nuevo_kit()
        salida = os.path.join(kit, 'salida')   # la heurística es de la base 1.6.0
        for n in ('comprobacion_20261209_000000', 'diagnostico_20261209_000000', '_acumulado', '_acumulado_red',
                  'inventario_vigente'):
            os.makedirs(os.path.join(salida, n))
        with open(os.path.join(salida, 'zz_suelto.txt'), 'wb') as fh:
            fh.write(b'archivo suelto\r\n')
        self.assertFalse(G.corrida_sin_terminar(kit))
        self.aplicado(kit)
        os.utime(os.path.join(salida, '20261201_090000', 'local_only'))
        os.remove(os.path.join(salida, '20261201_090000', 'local_only', 'consola.txt'))
        self.assertTrue(G.corrida_sin_terminar(kit))


class TestEP10Extraccion(Base):

    def _mover(self, kit, partes):
        destino = os.path.join(kit, *partes)
        shutil.move(os.path.join(kit, K.PARCHE), os.path.join(kit, 'tmp_mover'))
        os.makedirs(os.path.dirname(destino), exist_ok=True)
        shutil.move(os.path.join(kit, 'tmp_mover'), destino)
        return destino

    def test_extraer_aqui_y_extraer_todo(self):
        kit = P.nuevo_kit()
        codigo, texto = K.aplicar(None, kit, argv=['aplicar'])
        self.assertEqual(codigo, 0, texto)
        codigo, texto = K.aplicar(None, kit, K.historial(kit), argv=['revertir'])
        self.assertEqual(codigo, 0, texto)
        self.assertEqual(K.arbol(kit), P.arbol_base)
        kit = P.nuevo_kit()
        casa = self._mover(kit, [K.PARCHE, K.PARCHE])
        codigo, salida = K.correr(['sh', os.path.join(casa, 'apply_patch.sh')])
        self.assertEqual(codigo, 1, salida)   # EN-P2 (R4): aplicado; el check final da CFG-11 (nombres de la 1.6.0)
        self.assertIn('Patch applied', salida)
        self.assertIn(K.CFG11, salida)
        self.assertEqual(K.arbol(kit), P.arbol_destino)

    def test_desde_el_zip_o_demasiado_hondo(self):
        tmp = tempfile.mkdtemp(prefix='parche_zip_')
        self.addCleanup(shutil.rmtree, tmp, True)
        casa = os.path.join(tmp, 'Temp1_%s.zip' % K.PARCHE, K.PARCHE)
        shutil.copytree(os.path.join(P.kit, K.PARCHE), casa)
        antes = sorted(os.walk(tmp))
        codigo, texto = K.aplicar(None, tmp, casa, argv=['aplicar'])
        self.assertEqual((codigo, 'ERROR [PAR-01]: ' + C.TEXTOS['PAR-01']), (1, texto))
        codigo, salida = K.correr(['sh', os.path.join(casa, 'apply_patch.sh')])
        self.assertEqual(codigo, 1, salida)
        self.assertIn('ERROR [PAR-01]: The ConfigParser folder was not found: extract the patch zip inside the kit '
                      'folder', salida)
        self.assertEqual(sorted(os.walk(tmp)), antes)
        kit = P.nuevo_kit()
        casa = self._mover(kit, ['a', 'b', 'c', K.PARCHE])
        self.sin_cambio(kit, K.arbol(kit), K.aplicar(None, kit, casa, argv=['aplicar']), 'PAR-01')


class TestEP13Rutas(Base):

    def test_rutas_largas(self):
        if os.name == 'posix':
            self.assertTrue(_rutas_largas(P.tmp))
        with mock.patch.object(os, 'makedirs', side_effect=FileNotFoundError(2, 'simulado')):   # como Windows (206 o 3)
            self.assertFalse(_rutas_largas(P.tmp))
        self.assertFalse(os.path.exists(os.path.join(P.tmp, 'largas')))

    def test_ruta_dificil_con_los_sh(self):
        if os.name == 'nt' and not _rutas_largas(P.tmp):
            self.skipTest('Windows sin rutas largas (LongPathsEnabled): el kit pasa de 260 caracteres')
        nombre = 'Configuración (sitio) & más ñandú '
        donde = os.path.join(P.tmp, nombre + 'x' * max(1, 205 - len(os.path.join(P.tmp, nombre))))
        self.assertGreater(len(donde), 200)
        kit = P.nuevo_kit(donde)
        codigo, salida = K.correr(['sh', os.path.join(kit, K.PARCHE, 'apply_patch.sh')], cwd=kit)
        self.assertEqual(codigo, 1, salida)   # EN-P2 (R4): aplicado; el check final da CFG-11 (nombres de la 1.6.0)
        self.assertIn('Patch applied', salida)
        self.assertIn(K.CFG11, salida)
        self.assertEqual(K.arbol(kit), P.arbol_destino)
        codigo, salida = K.correr(['sh', os.path.join(K.historial(kit), 'revert.sh')])
        self.assertEqual(codigo, 0, salida)
        self.assertEqual(K.arbol(kit), P.arbol_base)

    @unittest.skipIf(SIN_CHMOD, POR_CHMOD)
    def test_sin_permiso(self):
        kit = P.nuevo_kit()
        os.chmod(kit, 0o555)
        self.addCleanup(os.chmod, kit, 0o755)
        self.sin_cambio(kit, P.arbol_base, K.aplicar('aplicar', kit), 'PAR-05')
        os.chmod(kit, 0o755)
        hist = os.path.join(kit, 'patch_history')
        os.makedirs(hist)
        os.chmod(hist, 0o555)
        self.addCleanup(os.chmod, hist, 0o755)
        self.sin_cambio(kit, P.arbol_base, K.aplicar('aplicar', kit), 'PAR-05')

    def test_ruta_de_red(self):
        kit = P.nuevo_kit()
        casa = os.path.join(kit, K.PARCHE)
        for dada in ('\\\\servidor\\recurso\\ConfigParser', '//servidor/recurso/ConfigParser'):
            res = K.aplicar('aplicar', dada, casa)
            self.assertEqual((res[0], 'ERROR [PAR-23]: ' + C.TEXTOS['PAR-23']), (1, res[1]))
        with mock.patch.object(G, '_real', lambda r: '\\\\servidor\\recurso\\ConfigParser'):
            self.sin_cambio(kit, P.arbol_base, K.aplicar('aplicar', kit), 'PAR-23')
        self.assertFalse(os.path.exists(os.path.join(kit, 'patch_history')))
        self.assertFalse(G.es_red('\\\\?\\C:\\ConfigParser'))
        self.assertTrue(G.es_red('\\\\?\\UNC\\servidor\\recurso'))
        largo = 'C:\\' + 'x' * 200
        self.assertEqual(G.extendida(largo, nt=True), '\\\\?\\' + largo)
        self.assertEqual(G.extendida('C:\\kit', nt=True), 'C:\\kit')
        self.assertEqual(G.extendida(largo, nt=False), largo)

    def test_lanzadores_citan_las_rutas(self):
        def fuera(linea, comillas='"'):
            """Lo que queda fuera de las comillas (dobles, o también simples en el .sh)."""
            for c in comillas:
                linea = ''.join(p for i, p in enumerate(linea.split(c)) if i % 2 == 0)
            return linea
        cmd = _leer(os.path.join(K.RAIZ, 'parche', 'APPLY_PATCH.cmd')).decode('ascii').split('\r\n')
        for ln in cmd:
            if not ln.lower().startswith('rem '):
                for token in ('%CP_DIR%', '%CP_AQUI%', '%CP_KIT%', '%CP_EXE%', '%~dp0', '%%~fk', '%~2'):
                    self.assertNotIn(token, fuera(ln), ln)
        sh = _leer(os.path.join(K.RAIZ, 'parche', 'apply_patch.sh')).decode('ascii').split('\n')
        for ln in sh:
            if not ln.lstrip().startswith('#'):
                for token in ('$aqui', '$kit', '$d', '$py', '$0', '$2'):
                    self.assertNotIn(token, fuera(ln, '"\''), ln)


class TestEP14Ejecutable(Base):

    @unittest.skipIf(os.name == 'nt', 'el bit de ejecución es de Linux')
    def test_sh_ejecutables_al_aplicar_y_revertir(self):
        kit = P.nuevo_kit()
        for rel in P.arbol_base:
            if rel.endswith('.sh'):
                os.chmod(ap_comun.J(kit, rel), 0o644)
        for accion, arbol in (('aplicar', P.arbol_destino), ('revertir', P.arbol_base)):
            codigo, texto = (K.aplicar('aplicar', kit) if accion == 'aplicar' else K.revertir(kit))
            self.assertEqual(codigo, 0, texto)
            shs = [r for r in arbol if r.endswith('.sh')]
            self.assertTrue(shs)
            for rel in shs:
                with self.subTest(accion=accion, sh=rel):
                    self.assertTrue(os.access(ap_comun.J(kit, rel), os.X_OK))


if __name__ == '__main__':
    unittest.main()
