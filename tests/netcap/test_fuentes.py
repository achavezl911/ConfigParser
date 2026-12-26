# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (COR-4): motor/netcap/fuentes.py. Que todo parser y toda verificación estén declarados, y cuándo una
salida es un error, trae datos o cierra una configuración. Solo muestras sintéticas."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MOTOR = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'motor')
if MOTOR not in sys.path:
    sys.path.insert(0, MOTOR)

import netcap_parser as N  # noqa: E402
from netcap import fuentes as F  # noqa: E402


def numeradas(*textos):
    return list(enumerate(textos, 1))


class _Equipo(object):
    """Lo que las reglas de fuentes miran de un equipo."""

    def __init__(self, comandos=(), alcance='', rutas=(), flags=(), bloques=()):
        self.commands = [dict({'parser': p, 'command': c, 'status': e}, **(x[0] if x else {})) for p, c, e, *x in comandos]
        self.routes, self.flags, self.config_blocks, self._alcance = list(rutas), set(flags), list(bloques), alcance

    def config_scope(self):
        return self._alcance


class TestDeclaraciones(unittest.TestCase):
    """Olvidar un parser o una verificación nuevos hace fallar estas pruebas."""

    def test_verificaciones(self):
        self.assertEqual(set(F.USA) | set(F.SIN_FUENTE), set(N.CHECKS))
        self.assertEqual(set(F.USA) & set(F.SIN_FUENTE), set())
        self.assertEqual(set(f for v in F.USA.values() for f in v), set(F.FAMILIAS))

    def test_parsers(self):
        de_familia = set(p for v in F.FAMILIAS.values() for p in v)
        sin_uso = F.SIN_VERIFICACION
        self.assertEqual(len(sin_uso), len(set(sin_uso)))
        self.assertEqual(de_familia & set(sin_uso), set())
        registrados = set(x.__name__ for e in N.PARSER_REGISTRY for x in e if callable(x) and x.__name__.startswith('parse_'))
        self.assertGreater(len(registrados), 100)
        self.assertEqual(de_familia | set(sin_uso), registrados)
        self.assertLessEqual(set(F.VACIO), registrados)

    def test_verificaciones_con_excepcion(self):
        for c in F.SIN_SUPLENTE + F.SOLO_SALIDA:
            self.assertIn(c, F.USA)
        for c in F.TRAS_EDGEOS:
            self.assertIn('config', F.USA[c])


class TestSalidas(unittest.TestCase):
    def test_estado_de_error(self):
        for t in ('% Authorization failed.', '% Invalid input detected', 'ERROR: % Invalid Hostname', 'Permission denied',
                  'Command authorization failed', '-sh: foo: command not found', 'ssh: connect to host: Connection timed out'):
            self.assertTrue(F.estado_de_error([t], 1), t)
            self.assertTrue(F.estado_de_error(['   ^', t], 2), t)
            self.assertFalse(F.estado_de_error([t], 5), t)
        for t in ('%NTP is not enabled.', '% BGP not active', '% No such process', '%LINK-3-UPDOWN: Interface Gi1/0/1, down',
                  '%SYS-5-CONFIG_I: Configured from console', 'Errors: 0', 'There are no IKEv1 SAs', ''):
            self.assertFalse(F.estado_de_error([t], 1), t)

    def test_trae_datos(self):
        for t in ('10.94.0.1  5  0011.2233.4455', 'Peer 10.94.0.1 is up', 'Vlan10 active 0 1'):
            self.assertTrue(F.trae_datos('parse_arp', t), t)
        for t in ('Codes: L - local, 2 - level-2', 'Total entries: 0', 'Address  Age  Hardware', '# 3 comentarios',
                  ' N1 - OSPF NSSA external type 1'):
            self.assertFalse(F.trae_datos('parse_arp', t), t)

    def test_no_reconocida(self):
        datos = numeradas('Peer table', '10.94.0.1 up 5')
        self.assertTrue(F.no_reconocida('parse_arp', 'show arp', datos))
        self.assertFalse(F.no_reconocida('parse_arp', 'show arp', numeradas('There are no entries', '10.94.0.1 up 5')))
        self.assertFalse(F.no_reconocida(F.CONFIG[0], 'show running-config', datos))
        for c in ('show interfaces history', 'sh int link', 'show mac address-table count', 'show ip bgp received-routes'):
            self.assertFalse(F.no_reconocida('parse_interface_detail', c, datos), c)


class TestCierre(unittest.TestCase):
    def test_marcas(self):
        for familia, marca in F.FINALES.items():
            entera = numeradas('hostname LAB', marca, 'Connection closed')
            self.assertTrue(F.config_cerrada(familia, entera), familia)
            self.assertFalse(F.config_cerrada(familia, entera[:1]), familia)
            self.assertTrue(F.cierre_final(F.CONFIG[0], entera[:2]), familia)
            self.assertFalse(F.cierre_final(F.CONFIG[0], entera), familia)
            self.assertFalse(F.cierre_final('parse_arp', entera[:2]), familia)
            self.assertTrue(F.trae_cierre(F.CONFIG[0], entera, False), familia)
            self.assertFalse(F.trae_cierre(F.CONFIG[0], entera[:1], False), familia)
            self.assertTrue(F.trae_cierre(F.CONFIG[0], entera[:1], True), familia)

    def test_sin_marca_nunca_cierran(self):
        for familia in ('nxos', 'os10', 'hios', ''):
            self.assertFalse(F.config_cerrada(familia, numeradas('hostname LAB', 'end', ': end')), familia)

    def test_ise(self):
        self.assertTrue(F.config_cerrada('ise', numeradas('hostname LAB', 'icmp echo on')))
        self.assertFalse(F.config_cerrada('ise', numeradas('hostname LAB', 'cdp timer 60')))

    def test_edgeos_en_orden(self):
        nodos = ['set firewall all-ping enable', 'set interfaces ethernet eth0', 'set service ssh port 22',
                 'set system host-name LAB', 'set system time-zone UTC']
        self.assertEqual(F.visto_edgeos(numeradas(*nodos)), 'system time-zone')
        self.assertTrue(F.config_cerrada('edgeos', numeradas(*nodos)))
        self.assertFalse(F.config_cerrada('edgeos', numeradas(*nodos[:4])))
        self.assertEqual(F.visto_edgeos(numeradas(*reversed(nodos))), '')   # sin orden no se sabe qué falta
        self.assertEqual(F.visto_edgeos([]), '')


class TestDependencias(unittest.TestCase):
    ARP, RUN = ('parse_arp', 'show ip arp'), (F.CONFIG[0], 'show running-config')

    def test_incompletas(self):
        for estado, texto in F.INCOMPLETAS.items():
            dev = _Equipo([self.ARP + (estado,)])
            self.assertEqual(F.motivo(F.incompletas(dev, 'RT-01')), 'show ip arp: ' + texto)
            self.assertFalse(F.prueba_ausencia(dev, 'arp'))
            # con una copia entera del mismo comando, no falta nada; con otro comando de la familia, sí
            self.assertEqual(F.incompletas(_Equipo([self.ARP + (estado,), self.ARP + ('parsed',)]), 'RT-01'), [])
            self.assertTrue(F.prueba_ausencia(_Equipo([self.ARP + (estado,), self.ARP + ('parsed',)]), 'arp'))
            otro = _Equipo([self.ARP + (estado,), ('parse_arp', 'show ip arp vrf A', 'parsed')])
            self.assertEqual(len(F.incompletas(otro, 'RT-01')), 1)
            self.assertFalse(F.prueba_ausencia(otro, 'arp'))
        self.assertTrue(F.prueba_ausencia(_Equipo([self.ARP + ('parsed',)]), 'arp'))
        self.assertFalse(F.prueba_ausencia(_Equipo([]), 'arp'))
        self.assertFalse(F.prueba_ausencia(_Equipo([('parse_arp', 'show ip arp | include 10', 'parsed')]), 'arp'))

    def test_misma_salida_tecleada_distinto(self):
        dev = _Equipo([('parse_arp', 'sh ip arp', 'truncated', {'ident': 'X'}), self.ARP + ('parsed', {'ident': 'X'})])
        self.assertEqual(F.incompletas(dev, 'RT-01'), [])

    def test_configuracion_entera(self):
        acl = ('parse_asa_access_list', 'show access-list', 'truncated')
        for alcance, flags, faltan in (('completa', ('acl_in_config',), 0), ('completa', (), 1), ('parcial', ('acl_in_config',), 1)):
            dev = _Equipo([acl, self.RUN + ('parsed',)], alcance, flags=flags)
            self.assertEqual(len(F.incompletas(dev, 'FW-01')), faltan, (alcance, flags))
            self.assertEqual(len(F.incompletas(dev, 'FW-02')), 1)   # los contadores solo están en la lista

    def test_ruta_por_defecto_a_la_vista(self):
        cmds = [('parse_cisco_routes', 'show ip route', 'truncated')]
        for check in F.SOLO_SALIDA:
            self.assertEqual(len(F.incompletas(_Equipo(cmds), check)), 1)
            self.assertEqual(F.incompletas(_Equipo(cmds, rutas=[{'prefix': '0.0.0.0', 'prefix_len': 0}]), check), [])

    def test_sin_final_edgeos(self):
        bloque = {'family': 'edgeos', 'complete': True, 'visto': 'service zz'}
        self.assertEqual(F.sin_final_edgeos(_Equipo(bloques=[bloque]), 'FW-07'), [])
        self.assertEqual(F.sin_final_edgeos(_Equipo(bloques=[bloque]), 'MG-05'), [bloque])
        self.assertEqual(F.sin_final_edgeos(_Equipo(bloques=[bloque]), 'ST-01'), [])

    def test_motivo(self):
        cmds = [{'command': 'show %s | include x' % c, 'status': 'truncated'} for c in 'edcba'] * 2
        self.assertEqual(F.motivo(cmds), 'show a: cut; show b: cut; show c: cut; and 2 more')


if __name__ == '__main__':
    unittest.main()
