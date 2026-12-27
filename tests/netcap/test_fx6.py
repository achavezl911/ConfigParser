# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0: un nombre que es el principio de otro es otro equipo salvo que siga un dominio, y los eventos y el PDF del FMC
se unen con su FTD aunque lo nombren con dominio. Solo muestras sintéticas."""

import io
import itertools
import os
import types
from unittest import mock

from motor.manejador_acp import ManejadorACP
from motor.netcap import perfil
from motor.netcap.politicas import acp
from tests.netcap import test_c14 as C14
from tests.netcap.test_fx1 import A, B, cap, cdp, ip, version_ios
from tests.netcap.test_v150 import N
from tests.test_modo_script import info_de

MUESTRAS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'samples', 'inputs')
PDF = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'acp', 'fixture', 'v2')
Options = N.Options


def muestra(nombre):
    with io.open(os.path.join(MUESTRAS, nombre), encoding='utf-8', newline='') as fh:
        return fh.read()


FTD, EVENTOS = muestra('01_ftd_lab-ftd-01.txt'), muestra('08_fmc_connection_events_lab-ftd-01.csv')
with io.open(os.path.join(PDF, 'eventos_fmc.csv'), encoding='utf-8', newline='') as _fh:
    EVENTOS_PDF = _fh.read()


def otro_ftd(nombre):
    """El FTD de la muestra con otro nombre, otras series y otro UUID."""
    return FTD.replace('lab-ftd-01', nombre).replace('JMX2401', 'JMX2402').replace('1a2b3c4d', '1a2b3c40')


DOS = (('SW1', 'SW1.2'), ('MTY', 'MTY.SW03'), ('RTR-GDL', 'RTR-GDL.BACKUP'))
DOMINIOS = ('fw-gdl', 'fw-gdl.corp.empresa.com'), ('FW-GDL', 'fw-gdl.lab.acme'), ('ftd1', 'ftd1.planta2.local'), ('ftd1', 'ftd1.lab')
RAROS = 'ftd1.planta.site01', 'ftd1.planta.grupo-ot'   # la última parte del dominio, con cifras o con guion


class TestRegla(C14._Equipos):

    def ips(self, run):
        return sorted((i['device_id'], i['ipv4']) for i in run.tables['interfaces'] if i['ipv4'])

    def test_que_es_un_dominio(self):
        for a, b, mismo in (('sw1', 'sw1.2', False), ('sw1', 'sw1.2.3', False), ('mty', 'mty.sw03', False), ('rtr-gdl', 'rtr-gdl.backup', False),
                             ('gdl.sw', 'gdl.sw.core', False), ('ftd-a', 'ftd-a.lab', True), ('sw1', 'sw1.intranet', True), ('sw1', 'sw1.lab.acme', True),
                             ('sw1', 'sw1.lab.site01', True), ('ftd1', 'ftd1.planta.grupo-ot', True), ('mty', 'mty.piso2.sw03', True), ('sw1', 'sw1.piso2.empresa.com', True),
                            ('ftd1', 'ftd1.planta2.local', True), ('sw1', 'sw1.', False)):
            self.assertEqual((N.same_host(a, b), N.same_host(b, a)), (mismo, mismo), (a, b))
        self.assertEqual(N.longest_names(['sw1', 'sw1.2', 'sw1.lab.acme']),
                         {'sw1': ['sw1.lab.acme'], 'sw1.2': ['sw1.2'], 'sw1.lab.acme': ['sw1.lab.acme']})
        self.assertEqual((N.host_key('core.lab'), N.host_key('core.intranet'), N.host_key('core.backup')), ('core', 'core', 'core.backup'))

    def test_dos_equipos(self):
        """Uno con show version y ARP, y el otro solo con ARP o con todo: nunca uno solo, y sin aviso."""
        for a, b in DOS:
            espera = [(a.lower(), '10.94.1.1'), (b.lower(), '10.94.1.2')]
            for otra in ((ip(2),), (('show version', version_ios(B)), ip(2))):
                uno, dos = cap(a, ('show version', version_ios(A)), ip(1)), cap(b, *otra)
                for archivos in ({'a.txt': uno + dos}, {'a.txt': uno, 'b.txt': dos}, {'a.txt': dos + b + '#exit\n' + uno}):
                    run = self.corre_archivos(archivos)
                    self.assertEqual((self.ips(run), [x for x in self.avisos(run) if 'the platform' not in x]), (espera, []), (a, b))

    def test_tres_nombres(self):
        """'MTY.SW03.empresa.com' es 'MTY.SW03', no 'MTY': al juntar capturas, en un vecino y en lo que nombra el FMC."""
        self.assertEqual(N.longest_names(['sw1', 'sw1.lab', 'sw1.lab.empresa.com']), dict.fromkeys(['sw1', 'sw1.lab', 'sw1.lab.empresa.com'], ['sw1.lab.empresa.com']))
        textos = {'A': cap('MTY', ip(1)), 'B': cap('MTY.SW03', ip(2)), 'C': cap('MTY.SW03.empresa.com', ('show version', version_ios(B)))}
        espera = [('mty', '10.94.1.1'), ('mty.sw03', '10.94.1.2')]
        for orden in itertools.permutations('ABC'):
            run = self.corre_archivos(dict(('%d.txt' % i, textos[k]) for i, k in enumerate(orden)))
            self.assertEqual((self.ips(run), len(run.devices), run.equipo_de('mty.sw03.empresa.com')), (espera, 2, 'mty.sw03'), orden)
        run = self.corre_archivos({'a.txt': textos['A'] + textos['B'] + textos['C']})
        self.assertEqual((self.ips(run), len(run.devices)), (espera, 2))
        run = self.corre_archivos({'a.txt': textos['A'], 'b.txt': textos['B'], 'c.txt': cap('CORE9', cdp('MTY.SW03.empresa.com'))})
        self.assertEqual([(e['a_device'], e['b_device']) for e in run.tables['topology_edges']], [('core9', 'mty.sw03')])
        self.assertEqual(run.equipo_de('mty.sw03.empresa.com'), 'mty.sw03')

    def test_vecino(self):
        for a, b in DOS:
            run = self.corre_archivos({'a.txt': cap('CORE9', cdp(b, a + '.empresa.com')), 'b.txt': cap(a, ip(1))})
            self.assertEqual(sorted((e['a_device'], e['b_device'], e['resolved']) for e in run.tables['topology_edges']),
                             [('core9', 'UNRESOLVED:cdp:' + b.lower(), 'no'), ('core9', a.lower(), 'yes')])

    def test_mismo_principio_y_dos_series(self):
        """'GDL.SW.CORE' puede ser 'GDL' con dominio: con dos series, salen aparte o se avisa; nunca callado."""
        uno, dos = (cap(n, ('show version', version_ios(s)), ip(i)) for i, (n, s) in enumerate((('GDL', A), ('GDL.SW.CORE', B)), 1))
        for archivos in ({'a.txt': uno, 'b.txt': dos}, {'a.txt': dos, 'b.txt': uno}, {'a.txt': uno + 'GDL#exit\n' + dos}):
            run = self.corre_archivos(archivos)
            self.assertEqual(self.ips(run), [('gdl', '10.94.1.1'), ('gdl (2)', '10.94.1.2')])
            self.assertIn('2 devices with the same name and different serial numbers', ' '.join(self.avisos(run)))
        self.assertIn('may be two devices', ' '.join(self.avisos(self.corre_archivos({'a.txt': uno + dos}))))

    def test_dominio_con_cifras(self):
        """host_key deja 'ftd1.planta2': las filas de --zones, la captura de un script y el nombre que da un FTD miran el entero."""
        zonas = 'device,interface_or_zone,domain\n%s,vlan1,OT\n'
        for fila, equipo in (('sw1', 'sw1.planta2.local'), ('sw1.planta2.local', 'sw1'), ('sw1.planta2.local', 'sw1.planta2.local')):
            run = self.corre_archivos({'a.txt': cap(equipo, ip(1))}, zonas % fila)
            self.assertEqual([i['domain'] for i in run.tables['interfaces']], ['OT'], (fila, equipo))
        run = self.corre_archivos({'a.txt': cap('SW1', ip(1))}, zonas % 'sw1.2')
        self.assertNotEqual([i['domain'] for i in run.tables['interfaces']], ['OT'])
        run = self.corre_archivos({'a.txt': cap('sw1', ip(1)), 'b.txt': cap('sw1.planta2.local', ip(1))}, zonas % 'sw1.planta2.local' + 'sw1.planta3.local,vlan1,IT\n')
        self.assertEqual([(i['device_id'], i['domain']) for i in run.tables['interfaces']], [('sw1', 'OT')])
        corto, largo = ('> show version\n-------[ %s ]-------\nModel : Cisco Firepower 2110 Threat Defense (77) Version 7.2.5 (Build 208)\n>\n' % n
                        for n in ('ftd1', 'ftd1.planta2.local'))
        conf = '> show running-config\n: Saved\nNGFW Version 7.2.5\n!\nhostname %s\n!\ninterface Ethernet1/1\n nameif OUTSIDE\n!\n: end\n>\n'
        for texto in (corto + conf % 'ftd1.planta2.local', conf % 'ftd1.planta2.local' + corto, largo + conf % 'ftd1', corto + largo,
                      '> system support diagnostic-cli\nftd1.planta2.local# show clock\n10:43:03.120 UTC Fri Dec 4 2026\nftd1.planta2.local# exit\n> show managers\nNo managers configured.\n' + corto):
            run = self.corre_archivos({'a.txt': texto})
            self.assertEqual((len(run.devices), [f['message'] for f in run.tables['files']]), (1, ['']), texto)
        for otro, espera in (('sw1.planta2.local', 'sw1.planta2.local'), ('sw1.2', None), ('sw1.uno.example\nhostname sw1.dos.example', None)):
            info = info_de(self.work, 's.txt', 'show version\n  Device name: sw1\nshow running-config\nhostname %s\n' % otro)
            self.assertEqual(perfil.script_device_name(info)[0], espera)


class TestEquipoDelFMC(C14._Equipos):

    def corre(self, archivos, zonas=''):
        run = self.corre_archivos(archivos, zonas)
        return run, sorted((f['check'], f['device_id']) for f in run.tables['findings'] if f['check'].startswith('FL-')), dict(
            (f['file'], f['devices']) for f in run.tables['files'])

    @staticmethod
    def politica(run, *destinos):
        """El equipo cuya política de la CLI es la de un PDF con esos destinos."""
        dev = next(d for d in run.registry.values() if d.acc)
        return acp._acp_cli_device(run, {'politica': dev.acc['policy'], 'destinos': list(destinos)})

    def test_con_dominio(self):
        for corto, largo in DOMINIOS:
            did = corto.lower()
            _run, igual, _f = self.corre({'a.txt': FTD.replace('lab-ftd-01', corto), 'e.csv': EVENTOS.replace('lab-ftd-01', corto)})
            run, flujos, archivos = self.corre({'a.txt': FTD.replace('lab-ftd-01', corto), 'e.csv': EVENTOS.replace('lab-ftd-01', largo)})
            self.assertIn(('FL-03', did), flujos)
            self.assertEqual((flujos, archivos, self.avisos(run)), (igual, {'a.txt': did, 'e.csv': did}, []), largo)
            self.assertEqual((self.politica(run, largo), self.politica(run, 'otro.empresa.com')), (did, ''))
        _run, flujos, archivos = self.corre({'a.txt': FTD.replace('lab-ftd-01', 'ftd1'), 'e.csv': EVENTOS.replace('lab-ftd-01', 'ftd1.2')})
        self.assertEqual((archivos['e.csv'], [x for x in flujos if x[1] == 'ftd1']), ('ftd1.2', []))

    def test_dominio_que_termina_en_cifras_o_con_guion(self):
        """Los eventos y el PDF llegan a su FTD y sale FL-03; el mismo equipo con los dos nombres sale una vez y sin aviso."""
        for largo in RAROS:
            ftd = FTD.replace('lab-ftd-01', 'ftd1')
            run, flujos, archivos = self.corre({'a.txt': ftd, 'e.csv': EVENTOS.replace('lab-ftd-01', largo)})
            self.assertIn(('FL-03', 'ftd1'), flujos)
            self.assertEqual((archivos, self.avisos(run), self.politica(run, largo)), ({'a.txt': 'ftd1', 'e.csv': 'ftd1'}, [], 'ftd1'), largo)
            run, flujos, archivos = self.con_pdf('acp_planta_v2.pdf', 'ftd1', largo, largo)
            self.assertIn(('FL-03', 'ftd1'), flujos)
            self.assertEqual(archivos['e.csv'].split(';')[0], 'ftd1', largo)
            _run, _flujos, archivos = self.con_pdf('acp_lab.pdf', 'ftd1', largo, largo)
            self.assertEqual(archivos['p.pdf'], '', largo)   # la misma política por la CLI: vale la del FTD
            ver = ('show version', version_ios(A))
            run = self.corre_archivos({'a.txt': cap('ftd1', ver, ip(1)), 'b.txt': cap(largo, ver, ip(1))})
            self.assertEqual(([x.device_id for x in run.devices], self.avisos(run)), (['ftd1'], []), largo)

    def test_dos_candidatos(self):
        """Dos FTD que pueden ser el de los eventos: quedan aparte, con aviso, y con las filas de --zones de ese nombre."""
        a, b = FTD.replace('lab-ftd-01', 'ftd1.norte.example'), otro_ftd('ftd1.sur.example')
        zonas = 'device,interface_or_zone,domain\nftd1,it_users,OT\nftd1,ot_dmz,IT\n'
        run, flujos, archivos = self.corre({'a.txt': a, 'b.txt': b, 'e.csv': EVENTOS.replace('lab-ftd-01', 'ftd1')}, zonas)
        self.assertEqual((archivos['e.csv'], set(d for _c, d in flujos)), ('ftd1 (3)', {'ftd1 (3)'}))
        self.assertEqual([x for x in self.avisos(run) if 'the FMC' in x],
                         ['Device ftd1: the FMC uses this name and it can be ftd1 or ftd1 (2), and nothing says which one it is; its events and '
                          'policies are reported on their own, as ftd1 (3)'])
        self.assertIn(('OT', 'IT'), set((f['src_domain'], f['dst_domain']) for f in run.tables['flows']))
        self.assertEqual((self.politica(run, 'FTD1'), self.politica(run, 'ftd1.norte.example')), ('', 'ftd1'))
        # con el nombre entero, el suyo; el de otro dominio no es ninguno
        for nombre, espera in (('ftd1.sur.example', 'ftd1 (2)'), ('ftd1.este.example', 'ftd1.este.example')):
            run, _flujos, archivos = self.corre({'a.txt': a, 'b.txt': b, 'e.csv': EVENTOS.replace('lab-ftd-01', nombre)})
            self.assertEqual((archivos['e.csv'], [x for x in self.avisos(run) if 'the FMC' in x]), (espera, []))
        # uno sin dominio y otro con él: el nombre entero es del que lo trae; el corto puede ser de los dos
        a = a.replace('ftd1.norte.example', 'ftd1')
        for nombre, espera, avisos in (('ftd1.sur.example', None, 0), ('ftd1', 'ftd1 (3)', 1)):
            run, _flujos, archivos = self.corre({'a.txt': a, 'b.txt': b, 'e.csv': EVENTOS.replace('lab-ftd-01', nombre)})
            espera = espera or archivos['b.txt']
            self.assertEqual((archivos['e.csv'], len([x for x in self.avisos(run) if 'the FMC' in x])), (espera, avisos))

    def test_nombre_de_la_configuracion(self):
        """El 'hostname' de la configuración solo cuenta si ningún equipo se llama así: el de reserva de un par trae el del activo."""
        a, b = FTD, otro_ftd('lab-ftd-02').replace('hostname lab-ftd-02', 'hostname lab-ftd-01')
        for archivos, espera in (({'b.txt': b}, 'lab-ftd-02'), ({'a.txt': a, 'b.txt': b}, 'lab-ftd-01')):
            run, _flujos, devices = self.corre(dict(archivos, **{'e.csv': EVENTOS}))
            self.assertEqual((devices['e.csv'], [x for x in self.avisos(run) if 'the FMC' in x]), (espera, []))

    def con_pdf(self, pdf, capturado, eventos, destino):
        class Manejador(ManejadorACP):
            def politicas(self, carga):
                return dict(super().politicas(carga), destinos=[destino])
        with mock.patch.object(C14.N, 'Options', lambda *a, **k: Options(*a, external_handlers={'.pdf': Manejador()}, **k)):
            with open(os.path.join(PDF, pdf), 'rb') as fh:
                return self.corre({'a.txt': FTD.replace('lab-ftd-01', capturado), 'p.pdf': fh.read(), 'e.csv': EVENTOS_PDF.replace(
                    'lab-ftd-11', eventos)})

    def test_pdf_y_eventos(self):
        """La misma política por la CLI: vale la CLI. Otra: sus reglas any-any y sus reglas sin uso miran los eventos de ese equipo."""
        for corto, largo in DOMINIOS[:3]:
            did = corto.lower()
            _run, _flujos, archivos = self.con_pdf('acp_lab.pdf', corto, largo, largo)
            self.assertEqual(archivos, {'a.txt': did, 'p.pdf': '', 'e.csv': did + ';lab-ftd-12'})
            for eventos, destino in ((corto, largo), (largo, corto), (largo, largo)):
                (uno, _f, _a), (otro, _f2, _a2) = (self.con_pdf('acp_planta_v2.pdf', corto, *x) for x in ((corto, corto), (eventos, destino)))
                igual, sale = ([(f['check'], f['device_id'], f['object']) for f in r.tables['findings']] for r in (uno, otro))
                self.assertEqual(sale, igual, (eventos, destino))
                self.assertEqual([(c['check'], c['device_id'], c['evaluated'], c['reason']) for c in uno.tables['checks_coverage']],
                                 [(c['check'], c['device_id'], c['evaluated'], c['reason']) for c in otro.tables['checks_coverage']])
                self.assertTrue({('FL-03', did), ('FL-05', 'acp-acp-planta')} <= set(x[:2] for x in sale), sorted(set(x[:2] for x in sale)))

    def test_zonas_del_pdf(self):
        """Las filas de --zones de los destinos de un PDF, con dominio o sin él."""
        run, _flujos, _archivos = self.corre({'a.txt': FTD.replace('lab-ftd-01', 'ftd1'), 'e.csv': EVENTOS.replace('lab-ftd-01', 'FTD1')},
                                             'device,interface_or_zone,domain\nftd1.planta2.local,zona9,OT\nftd2,zona9,IT\n')
        for destino in ('ftd1', 'ftd1.planta2.local'):
            pol = types.SimpleNamespace(device_id='acp-x', acp={'destinos': [destino]})
            self.assertEqual(acp._acp_zone_domains(run, pol, 'zona9'), ({'OT'}, 'zones_map'))
        self.assertEqual(run.equipo_de('ftd1.planta2.local'), 'ftd1')


if __name__ == '__main__':
    import unittest
    unittest.main()
