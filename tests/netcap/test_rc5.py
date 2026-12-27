# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (rc5): lo que falta por capturar. No se pide lo que ya se leyó, se pide lo que sí se puede leer y la
configuración que falta se dice en todas las salidas. Solo muestras sintéticas."""

import contextlib
import io
import os
import re
import unittest

from motor import orquestador
from tests.netcap.test_fuentes import N, _Corridas
from netcap import comandos_faltantes as CF  # noqa: E402

FTD_VERSION = '''-------------------[ lab-ftd-91 ]--------------------
Model                     : Cisco Firepower 1120 Threat Defense (78) Version 7.4.1 (Build 172)
UUID                      : 11111111-2222-3333-4444-555555555555
----------------------------------------------------
'''
CLISH = '> show version\n' + FTD_VERSION + '\n> show clock\n10:43:03.123 UTC Fri Dec 4 2026\n> \n'
ACC = ('> show access-control-config\n===================[ LAB-ACP ]====================\nDefault Action            : Block\n\n'
       '=====[ Rule Set: (User) ]=====\n\n-----------------[ Rule: allow-web ]------------------\n    Action                : Allow\n'
       '    Source Zones          : OUTSIDE\n    Destination Zones     : INSIDE\n    Rule Hits             : 0\n\n'
       '===============[ Advanced Settings ]================\n  General Settings\n    Maximum URL Length : 1024\n\n> \n')
LINA = ('lab-ftd-91# show version\n\n' + FTD_VERSION + '\nCisco Adaptive Security Appliance Software Version 9.20(2)2\n\n'
        'lab-ftd-91 up 20 days 3 hours\n\nHardware:   FPR-1120, 5274 MB RAM\nlab-ftd-91# show clock\n'
        '10:43:03.123 UTC Fri Dec 4 2026\nlab-ftd-91# \n')
ASA = ('lab-asa-91# show version\n\nCisco Adaptive Security Appliance Software Version 9.16(4)\n\nlab-asa-91 up 12 days 4 hours\n\n'
       'Hardware:   ASA5516, 8192 MB RAM\n%slab-asa-91# show running-config access-list\n%s\nlab-asa-91# \n')
ACE = 'access-list OUT extended permit tcp any object-group GP object-group GS \n'
NXOS = ('lab-nx-91# show version\nCisco Nexus Operating System (NX-OS) Software\n  NXOS: version 9.3(8)\n  cisco Nexus9000 C93180YC-EX '
        'chassis\nlab-nx-91# show clock\n10:43:03.123 UTC Fri Dec 04 2026\n%slab-nx-91# \n')
NX_ARP = ('lab-nx-91# show ip arp%s\n\nIP ARP Table for all contexts\nTotal number of entries: 1\nAddress         Age       MAC Address  '
          '   Interface       Flags\n10.70.0.2       00:10:20  0011.2233.4402  Vlan10\n')
PF = '[2.7.2-RELEASE][admin@lab-pf-91.lab.example]/root: %s\n%s\n'
XML = ('<?xml version="1.0"?>\n<pfsense>\n<version>22.9</version>\n<system>\n<hostname>lab-pf-91</hostname>\n</system>\n<ipsec>\n%s'
       '</ipsec>\n</pfsense>')
PHASE1 = '<phase1>\n<ikeid>1</ikeid>\n<remote-gateway>198.51.100.20</remote-gateway>\n</phase1>\n'
MK = ('[admin@lab-mk-91] > /system identity print\n  name: lab-mk-91\n[admin@lab-mk-91] > /system resource print\n'
      '                  version: 7.14.3 (stable)\n               board-name: RB5009UG+S+\n                 platform: MikroTik\n%s'
      '[admin@lab-mk-91] > \n')
EXPORT = ('[admin@lab-mk-91] > %s\n# 2026-12-04 10:43:10 by RouterOS 7.14.3\n# model = RB5009UG+S+\n/ip address\n'
          'add address=10.61.0.1/24 interface=ether2 network=10.61.0.0\n/system identity\nset name=lab-mk-91\n%s')
EVENTOS = ('First Packet,Last Packet,Action,Initiator IP,Responder IP,Ingress Security Zone,Egress Security Zone,Source Port / ICMP '
           'Type,Destination Port / ICMP Code,Access Control Rule,Device,Protocol\n2026-12-04 10:00:00,2026-12-04 10:01:00,Allow,'
           '10.5.0.1,203.0.113.1,inside,outside,51000 / tcp,23 (telnet) / tcp,R1,lab-ftd-92,tcp\n')


class _Faltan(_Corridas):
    def filas(self, *textos):
        run = self.corre(*textos)
        return dict((r['command'], r) for r in N.missing_command_rows(run, run.devices, run.tables))

    def exporta(self, texto):
        """(equipos cuya exportación se pide, pantalla del cierre)."""
        run = self.corre(texto)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            orquestador._cierre(run, None)
        return [d.device_id for d in N.export_requests(run, run.devices)], out.getvalue()

    def salidas(self, **archivos):
        d, sal = os.path.join(self.work, 'in'), os.path.join(self.work, 'sal')
        os.makedirs(d)
        for nombre, texto in archivos.items():
            with open(os.path.join(d, nombre.replace('_', '.')), 'w', encoding='utf-8', newline='') as fh:
                fh.write(texto)
        N.run_pipeline(N.Options([d], sal, quiet=True, run_time=N.SELFTEST_RUN_TIME))
        return N._read_all_outputs(sal), sal


class TestYaLeido(_Faltan):
    """R15-1: lo que ya se leyó no se pide."""

    def test_ftd(self):
        for texto in (CLISH, LINA, CLISH + LINA):
            faltan = self.filas(texto)
            self.assertNotIn('show version', faltan)
            self.assertNotIn('show clock', faltan)
            self.assertIn('show route', faltan)   # sano: lo que no se capturó se sigue pidiendo

    def test_ftd_politica(self):
        """Con el lector genérico, la política de acceso del FTD no se pedía nunca."""
        self.assertIn('show access-control-config', self.filas(CLISH))
        self.assertNotIn('show access-control-config', self.filas(CLISH + ACC))

    def test_todo_el_catalogo(self):
        """Cada comando del catálogo tiene lector en su plataforma, y capturado en cualquiera de sus prompts ya no se pide."""
        for plat, lista in CF.COMMAND_CATALOG.items():
            fam = CF.PLATFORM_FAMILY[plat]
            for cmd, _para, _req in lista:
                with self.subTest(plat=plat, cmd=cmd):
                    self.assertIsNotNone(N.find_parser(fam, cmd)[0])
                    self.assertFalse(CF._ya_leido(fam, cmd, set([(fam, 'parse_otro')])))
                    for f in set((fam, 'cisco' if fam == 'clish' else fam)):
                        lector = N.find_parser(f, cmd)[0]
                        if lector is not None:
                            self.assertTrue(CF._ya_leido(fam, cmd, set([(f, lector.__name__)])))


class TestCatalogo(_Faltan):
    """R15-4: lo que el programa lee y necesita se pide."""

    def test_ftd(self):
        faltan = self.filas(CLISH)
        for cmd in ('show arp', 'show interface ip brief', 'show ospf neighbor', 'show vpn-sessiondb l2l', 'show crypto ikev2 sa'):
            self.assertIn(cmd, faltan)
        self.assertEqual(faltan['show ospf neighbor']['condition'], 'if the device runs OSPF')
        self.assertEqual(faltan['show arp']['condition'], '')

    def test_nexus_arp(self):
        self.assertIn('show ip arp vrf all', self.filas(NXOS % ''))
        for forma in ('', ' vrf all'):
            self.assertNotIn('show ip arp vrf all', self.filas(NXOS % (NX_ARP % forma)))


class TestSwanctl(_Faltan):
    """R10-3: con <phase1> en config.xml se piden las SA de pfSense."""

    def test_phase1(self):
        for ipsec, pide in ((PHASE1, True), (PHASE1 * 2, True), ('', False)):
            with self.subTest(pide):
                faltan = self.filas(PF % ('cat /conf/config.xml', XML % ipsec) + PF % ('date', 'Fri Dec  4 10:43:03 UTC 2026') +
                                    PF % ('', ''))
                self.assertIn('ifconfig -a', faltan)
                for cmd in ('swanctl --list-sas', 'swanctl --list-conns'):
                    self.assertEqual(cmd in faltan, pide)


class TestObjetos(_Faltan):
    """R07-8: los grupos se piden con un comando que se lee, uno para todos."""
    GRUPOS, OBJETOS = 'show running-config object-group', 'show running-config object'

    def test_grupos(self):
        faltan = self.filas(ASA % ('', ACE))
        self.assertEqual(faltan[self.GRUPOS]['reason'], 'members of the object-groups used by the ACLs: GP, GS')
        self.assertFalse([c for c in faltan if ' id ' in c or c == self.OBJETOS])
        self.assertIsNotNone(N.find_parser('cisco', self.GRUPOS)[0])

    def test_objetos(self):
        faltan = self.filas(ASA % ('', 'access-list OUT extended permit tcp any object SRV eq 443 \n'))
        self.assertEqual(faltan[self.OBJETOS]['reason'], 'members of the objects used by the ACLs: SRV')
        self.assertNotIn(self.GRUPOS, faltan)

    def test_muchos_grupos(self):
        aces = ''.join('access-list OUT extended permit ip any object-group G%02d \n' % i for i in range(13))
        self.assertTrue(self.filas(ASA % ('', aces))[self.GRUPOS]['reason'].endswith('G08, G09 and 3 more'))

    def test_ya_capturado_o_sin_grupos(self):
        grupos = ('lab-asa-91# %s\nobject-group network GP\n network-object host 10.30.0.11\nobject-group service GS tcp\n'
                  ' port-object eq 502\n' % self.GRUPOS)
        self.assertNotIn(self.GRUPOS, self.filas(ASA % (grupos, ACE)))
        self.assertNotIn(self.GRUPOS, self.filas(ASA % ('', 'access-list OUT remark use object-group GP \n'
                                                            'access-list OUT extended permit ip any any \n')))

    def test_solo_esas_dos_partes(self):
        """La lista de bloqueo sigue igual para cualquier otra parte de la configuración y cualquier otra plataforma."""
        self.assertEqual(CF._bloqueado('cisco_asa', self.GRUPOS), '')
        for plat, cmd in (('cisco_asa', 'show running-config'), ('cisco_asa', 'show running-config username'),
                          ('cisco_asa', self.GRUPOS + ' id X'), ('cisco_ios', self.GRUPOS)):
            self.assertTrue(CF._bloqueado(plat, cmd), cmd)


class TestExports(_Faltan):
    """R13-2 y R15-3: la exportación que falta sale en la pantalla, el HTML y el Excel; la ya leída no se pide."""

    def test_mikrotik(self):
        equipo = ['lab-mk-91']
        for extra, pide in (('', equipo), (EXPORT % ('/export', ''), []), (EXPORT % ('/export hide-sensitive', ''), []),
                            (EXPORT % ('/export terse', ''), []), (EXPORT % ('/ip address export', ''), equipo),
                            (EXPORT % ('/export file=respaldo', ''), equipo),
                            (EXPORT % ('/export', '-- [Q quit|D dump|down]\n'), equipo)):
            with self.subTest(extra[:60]):
                pedidos, pantalla = self.exporta(MK % extra)
                self.assertEqual(pedidos, pide)
                self.assertEqual((orquestador.CIERRE_EXPORTS % 1 + '\n  lab-mk-91\n') in pantalla, bool(pide))
                self.assertEqual('exports' in pantalla, bool(pide))
        # termina en una línea entera, pero sin prompt: pudo quedar incompleto
        self.assertEqual(self.exporta((MK % (EXPORT % ('/export', ''))).rsplit('[admin@', 1)[0])[0], equipo)

    def test_pfsense(self):
        version = PF % ('cat /etc/version', '2.7.2-RELEASE')
        self.assertEqual(self.exporta(version + PF % ('', ''))[0], ['lab-pf-91'])
        self.assertEqual(self.exporta(version + PF % ('cat /conf/config.xml', XML % '') + PF % ('', ''))[0], [])

    def test_html_y_excel(self):
        datos, _sal = self.salidas(mk_txt=MK % '')
        html = next(v for k, v in datos.items() if k.endswith('report.html') and '!' not in k)
        seccion = html.split('<h3>Missing configuration exports</h3>')[1].split('</table>')[0]
        self.assertIn('lab-mk-91', seccion)
        self.assertIn(CF.EXPORT_REQUEST, seccion)
        self.assertIn('# - lab-mk-91 (routeros): %s\n' % CF.EXPORT_REQUEST,
                      next(v for k, v in datos.items() if k.endswith('missing_commands.txt') and '!' not in k))
        _nombres, hojas = N._xlsx_sheets(datos)
        self.assertIn(CF.EXPORT_REQUEST, str(hojas['Missing commands']))

    def test_sin_exports_no_hay_seccion(self):
        datos, _sal = self.salidas(mk_txt=MK % (EXPORT % ('/export', '')))
        self.assertFalse([k for k, v in datos.items() if 'Missing configuration exports' in v or CF.EXPORT_REQUEST in v])


class TestSoloEventos(_Faltan):
    """R13-1: coverage.md trae los equipos que solo están en los eventos del FMC."""

    def cobertura_md(self, **archivos):
        _datos, sal = self.salidas(**archivos)
        with open(os.path.join(sal, 'export', 'reports', 'coverage.md'), encoding='utf-8') as fh:
            return fh.read()

    def test_no_capturado(self):
        for archivos in ({'ev_csv': EVENTOS}, {'ev_csv': EVENTOS, 'mk_txt': MK % ''}):
            with self.subTest(sorted(archivos)):
                self.work = os.path.join(self.work, 'x')
                texto = self.cobertura_md(**archivos).split('\n## lab-ftd-92 (not captured)\n')
                self.assertEqual(len(texto), 2)
                parte = texto[1].split('\n## ')[0]
                self.assertIn('### Partly evaluated', parte)
                self.assertRegex(parte, r'\| FL-0\d \| .*the policy of this device was not captured')
                self.assertNotIn('partly evaluated: ', parte)

    def test_capturado(self):
        texto = self.cobertura_md(ev_csv=EVENTOS, f_txt=re.sub('lab-ftd-91', 'lab-ftd-92', CLISH))
        self.assertIn('## lab-ftd-92 (cisco_ftd)', texto)
        self.assertNotIn('not captured)', texto)


if __name__ == '__main__':
    unittest.main()
