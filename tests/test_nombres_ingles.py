# -*- coding: utf-8 -*-
"""EN-P4b (1.6.1, R1): fija el barrido de rutas. Los nombres de carpetas y archivos que ve el operador en el kit, en el
zip del parche, en patch_history/ y en el zip del diagnóstico se toman de las constantes del código y no deben tener
palabras en español. Quedan fuera motor/ y sus módulos (R2), los nombres que da el cliente a sus capturas y los
nombres de la 1.6.0 que se aceptan por compatibilidad (previa.NOMBRES_VIEJOS, armar_parche.LICENCIAS_160).
"""

import os
import re
import sys
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (RAIZ, os.path.join(RAIZ, 'tools'), os.path.join(RAIZ, 'parche', 'aplicador')):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ap_comun as AC  # noqa: E402
import armar_entrega as AE  # noqa: E402
import armar_parche as AP  # noqa: E402
import buscar_espanol as BE  # noqa: E402
import diagnose  # noqa: E402
from motor import consola, diario_parches, diagnostico_completo as DC, marca, orquestador as O, previa, traza  # noqa

# palabras de los nombres en español que hubo (1.6.0, EN-P1 a EN-P4b), además de BE.PALABRAS;
# «a» por <base>_a_<destino>
VIEJAS = set('''
aparte estado previo listas lista carga corridas corrida parche parches historial registro aplicacion aplicar
continuar revertir respaldo nuevo aplicador medias curso entrada salida opciones destinatarios equipos esperados
ciclo llave seudonimos procesar comprobar diagnostico leeme comandos captura constancia cifrado guia campo licencias
reporte reportes faltantes resumen tablas cambios inventario revision hallazgos cobertura flujos segmentacion ejemplo
diario plantilla zonas redes solo traza ultimo marca uso a
'''.split())


def nombres():
    """(origen, nombre) de cada nombre de carpeta o archivo que el operador ve, tomados de las constantes."""
    parche = AC.PARCHE % ('1.6.0', '1.6.1')
    out = [
        ('patch_history', AC.HISTORIAL), ('patch_history', AC.DIARIO), ('patch_history', AC.PREVIO),
        ('patch_history', AC.LEEME), ('patch_history', AC.REGISTRO), ('patch_history', AC.TMP),
        ('patch_history', AC.NUEVO), ('patch_history', AC.RESPALDO), ('patch_history', AC.APLICADOR),
        ('patch_history', AC.APARTE), ('patch_history', AC.LISTAS), ('diario', parche),
        ('zip del parche', AP.NOMBRE % ('1.6.0', '1.6.1')), ('zip del parche', AP.APLICADOR),
        ('zip del parche', AP.CARGA), ('zip del parche', AP.LISTAS), ('zip del parche', AC.CARGA),
        ('zip del parche', 'PATCH.txt'), ('diagnóstico', diagnose.HISTORIAL), ('diagnóstico', DC.RUNS),
        ('diagnóstico', DC.MARCA), ('diagnóstico', diagnose.PARCHE_EXTRAIDO),
        ('kit', AE.COMANDOS), ('kit', AE.GUIA[0]), ('kit', AE.CONSTANCIA[0]), ('kit', AC.SUMAS),
        ('kit', consola.CONSOLA), ('kit', marca.NOMBRE), ('kit', traza.ARCHIVO), ('kit', traza.ULTIMO),
        ('kit', O.LLAVE), ('kit', O.ESPERADOS), ('kit', previa.DESTINATARIOS), ('kit', '/'.join(diario_parches.DIARIO)),
    ]
    out += [('kit', n) for n in AC.KIT if n not in ('procesar.py',)]   # procesar.py: el de la 1.6.0
    out += [('kit', n) for n, _ in O.CONFIG_ARCHIVOS]
    out += [('kit', nuevo) for _, nuevo, _ in previa.NOMBRES_VIEJOS]
    out += [('parche (lanzadores)', n) for n in os.listdir(os.path.join(RAIZ, 'parche'))
            if n.endswith(('.cmd', '.sh'))]
    return out


def palabras(nombre):
    return [p for p in re.split(r'[^a-z0-9]+', nombre.lower()) if p]


class TestNombresIngles(unittest.TestCase):
    def test_sin_palabras_en_espanol(self):
        prohibidas = VIEJAS | {p for p in BE.PALABRAS if ' ' not in p}
        malos = []
        for origen, nombre in nombres():
            self.assertTrue(nombre, origen)
            if any(c in nombre for c in BE.CARACTERES) or set(palabras(nombre)) & prohibidas:
                malos.append('%s: %s' % (origen, nombre))
        self.assertEqual(malos, [])

    def test_los_renombres_de_en_p4b(self):
        self.assertEqual((AC.APARTE, AC.PREVIO, AC.LISTAS, AC.CARGA), ('set_aside', 'previous_state.json', 'lists',
                                                                       'payload'))
        self.assertEqual((AP.CARGA, AP.LISTAS), (AC.CARGA + '/', AC.LISTAS + '/'))
        self.assertEqual(AC.PARCHE % ('1.6.0', '1.6.1'), '1.6.0_to_1.6.1')
        self.assertEqual(DC.RUNS, 'runs')

    def test_la_lista_detecta_un_nombre_viejo(self):
        """La prueba misma: los nombres de antes sí tienen palabras prohibidas."""
        prohibidas = VIEJAS | set(BE.PALABRAS)
        for viejo in ('aparte', 'estado_previo.json', 'listas', 'carga', '1.6.0_a_1.6.1', 'corridas',
                      'historial_parches', 'EN_CURSO.json'):
            with self.subTest(viejo=viejo):
                self.assertTrue(set(palabras(viejo)) & prohibidas, viejo)


if __name__ == '__main__':
    unittest.main()
