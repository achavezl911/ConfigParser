# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-14): qué equipo es. La plataforma por la sintaxis de la configuración, y si varias capturas con el mismo
nombre son de un equipo o de dos, sin que importe el orden de los archivos. Solo muestras sintéticas."""

import io
import itertools
import os
import re
import unittest
import zipfile
from unittest import mock

from tests.netcap.test_cor4 import _Casos, cap
from tests.netcap.test_fuentes import N
from netcap import corrida, firmas  # noqa: E402
from netcap.consolidacion import finalize_device  # noqa: E402
from netcap.modelo import DeviceData  # noqa: E402


def pares(texto):
    return list(enumerate(texto.split('\n'), 1))


def version_ios(serie, modelo='WS-C2960X-24TS-L', tabla=()):
    """show version de un Catalyst; `tabla`, los demás miembros de la pila: (número, serie)."""
    t = ['Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE (fc2)',
         'cisco %s (APM86XXX) processor (revision A0) with 524288K bytes of memory.' % modelo, 'Processor board ID %s' % serie,
         'Model number                    : %s' % modelo, 'System serial number            : %s' % serie, '']
    if tabla:
        t += ['Switch Ports Model              SW Version            SW Image', '------ ----- -----              ----------            ----------',
              '*    1 28    %s   15.2(7)E4             C2960X-UNIVERSALK9-M' % modelo]
        t += ['     %d 28    %s   15.2(7)E4             C2960X-UNIVERSALK9-M' % (n, modelo) for n, _s in tabla] + ['']
        for n, s in tabla:
            t += ['Switch %02d' % n, '---------', 'System Serial Number            : %s' % s, '']
    return '\n'.join(t + ['Configuration register is 0xF'])


def version_nxos(serie, modelo='Nexus9000 C93180YC-EX'):
    return '\n'.join(('Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(8)', 'Hardware', '  cisco %s Chassis' % modelo,
                      '  Processor Board ID %s' % serie))


def version_asa(serie, modelo='ASA5516'):
    return '\n'.join(('Cisco Adaptive Security Appliance Software Version 9.12(4)', 'Hardware:   %s, 8192 MB RAM, CPU Atom C2000' % modelo,
                      'Serial Number: %s' % serie, 'Configuration last modified by ops at 10:00:00 UTC Mon Jan 5 2026'))


def inventario(*filas):
    return '\n'.join('NAME: "%s", DESCR: "%s"\nPID: %-18s , VID: V01  , SN: %s\n' % (n, d, p, s) for n, d, p, s in filas)


def config_ios(ip, *lineas, **kw):
    return '\n'.join(('Building configuration...', '', 'Current configuration : 900 bytes', 'version 15.2', 'hostname %s' % kw.get('nombre', 'SW1'),
                      'interface Vlan10', ' ip address %s 255.255.255.0' % ip) + lineas + ('end',))


ENLACE = ('failover', 'failover lan interface FO GigabitEthernet1/8', 'failover interface ip FO 10.94.250.1 255.255.255.252 standby 10.94.250.2')


def config_asa(red, *lineas):
    return '\n'.join((': Saved', 'ASA Version 9.12(4)', 'hostname FW1', 'interface GigabitEthernet1/1', ' nameif OUTSIDE', ' security-level 0',
                      ' ip address %s.1 255.255.255.0 standby %s.2' % (red, red)) + lineas + ('ntp server 192.0.2.1', ': end'))


NTP = ('ntp server 192.0.2.1', 'logging host 192.0.2.2')
A, B, C = 'FOC2101AAAA', 'FOC2102BBBB', 'FOC2103CCCC'


class _Equipos(_Casos):
    def corre_archivos(self, archivos, zonas=''):
        """El análisis de varios archivos, {nombre: contenido}, leídos en el orden de sus nombres."""
        self.n += 1
        d = os.path.join(self.work, str(self.n))
        for nombre, x in archivos.items():
            ruta = os.path.join(d, 'in', nombre)
            os.makedirs(os.path.dirname(ruta), exist_ok=True)
            with open(ruta, 'wb') as fh:
                fh.write(x if isinstance(x, bytes) else x.encode('utf-8'))
        opts = N.Options([os.path.join(d, 'in')], os.path.join(d, 'out'), quiet=True, run_time=N.SELFTEST_RUN_TIME)
        if zonas:
            opts.zones = os.path.join(d, 'zonas.csv')
            with open(opts.zones, 'w', encoding='utf-8') as fh:
                fh.write(zonas)
        with mock.patch('netcap.pipeline.write_outputs'):
            return N.run_pipeline(opts)

    @staticmethod
    def avisos(run):
        return [x[len('WARNING: '):] for x in run.logs if x.startswith('WARNING: ')]

    @staticmethod
    def quien(run, traduce=None):
        """{equipo: los archivos de los que salió}, con el nombre que tenía cada uno antes de ordenarlos."""
        t = traduce or {}
        return dict((d['device_id'], sorted(t.get(f, f) for f in d['source_files'].split(';'))) for d in run.tables['devices'])

    def en_todos_los_ordenes(self, textos, esperado, mira=None, avisa=()):
        """`textos`: {clave: captura}. Con los archivos en cada orden, los mismos equipos hechos de las mismas capturas."""
        claves = sorted(textos)
        corridas = []
        for orden in itertools.permutations(claves):
            nombres = dict(('%d.txt' % i, k) for i, k in enumerate(orden))
            run = self.corre_archivos(dict((n, textos[k]) for n, k in nombres.items()))
            self.assertEqual(self.quien(run, nombres), esperado, orden)
            marca = [x for x in self.avisos(run) if 'the platform could not be identified' in x]
            avisos = ' | '.join(x for x in self.avisos(run) if x not in marca)
            self.assertEqual([re.match(r'Device (.+?): ', x).group(1) for x in marca],   # con salidas que no dicen su marca, y solo esos
                             [d['device_id'] for d in run.tables['devices'] if d['platform'] == 'unknown'], orden)
            for parte in avisa:
                self.assertIn(parte, avisos)
            if not avisa:
                self.assertEqual(avisos, '', orden)
            if mira:
                mira(run)
            corridas.append(run)
        return corridas


# =============================================================================
# PLATAFORMA
# =============================================================================

# Una línea de ejemplo por señal de firmas._SENALES, en el mismo orden
LINEAS = {
    'nxos': ('!Command: show running-config', 'vrf context management', 'vdc LAB id 1', 'boot nxos bootflash:/nxos.9.3.8.bin', 'vpc domain 10',
             'feature vpc', 'feature bgp', 'version 9.3(8) Bios:version 07.69', 'line console', 'line vty', 'interface mgmt0',
             'snmp-server user ops network-admin', 'copp profile strict'),
    'ios': ('boot-start-marker', 'version 15.2', 'platform punt-keepalive disable-kernel-core', 'license boot level network-advantage',
            'service timestamps log datetime msec', 'Current configuration : 4312 bytes', '! Last configuration change at 10:00:00 UTC Mon Jan 5 2026',
            'line con 0', 'line vty 0 4', 'aaa new-model', 'ip forward-protocol nd', 'no ip http server', 'ip cef',
            'spanning-tree extend system-id', 'crypto pki trustpoint TP-self-signed-100', ' standby 1 ip 10.94.1.1', 'Building configuration...'),
    'dell_os10': ('! Version 10.5.3.4', 'system-user linuxadmin password x', 'interface mgmt1/1/1', 'interface ethernet1/1/1',
                  'interface breakout 1/1/1 map 40g-1x', 'username ops password x role sysadmin', 'vlt-domain 1', '! OS10 Enterprise'),
    'dell_os9': ('! Version 9.14(2.4)', 'boot system stack-unit 1 primary system: A:', 'redundancy auto-synchronize full',
                 'stack-unit 1 provision S4048-ON', 'interface ManagementEthernet 1/1', 'feature vrf'),
    '': ('!! IOS XR Configuration 7.3.2', 'interface MgmtEth0/RP0/CPU0/0', '! device: lab-eos (DCS-7050TX, EOS-4.28.3M)',
         '! ADTRAN, Inc. OS version R10.9.0', 'no service ssh', 'interface port1.0.1', 'version 11.4(1)B12P11', 'interface VLAN 1',
         'line telnet 0 4', '!<stackingDB>00</stackingDB>', 'username admin access-level 15', 'frr version 8.1', 'version "10.10.1.0"',
         'feature ssh vrf management', '!version 2.2.0B build 41', 'config-file-header'),
}
# hostname, interfaces y lo que comparten todas: no dice nada
NEUTRAS = ['hostname lab-x', '!', 'interface Ethernet1/1', ' description x', 'ntp server 192.0.2.1', 'ip route 0.0.0.0 0.0.0.0 192.0.2.9',
           'service sshd enable', 'snmp-server location LAB', 'line default', 'end']


def plataforma(*lineas):
    return firmas.plataforma_config(pares('\n'.join(NEUTRAS[:4] + list(lineas) + NEUTRAS[4:])))


class TestSintaxis(unittest.TestCase):
    NOMBRE = {'nxos': 'cisco_nxos', '': ''}

    def senales(self):
        por = {}
        for fam, n, patron in firmas._SENALES:
            por.setdefault(fam, []).append((n, patron))
        return por

    def test_cada_senal(self):
        """Una exclusiva basta; una que no lo es, solo con otra. Las que también escriben los imitadores no bastan juntas. Ninguna línea
        de una familia señala a otra."""
        por = self.senales()
        self.assertEqual(dict((f, len(x)) for f, x in por.items()), dict((f, len(x)) for f, x in LINEAS.items()))
        for fam, senales in por.items():
            for (n, patron), linea in zip(senales, LINEAS[fam]):
                self.assertTrue(patron.match(linea), linea)
                self.assertEqual([f for f, _n, p in firmas._SENALES if p.match(linea)], [fam], linea)
                nombres = {'cisco_ios', 'cisco_iosxe'} if fam == 'ios' else {self.NOMBRE.get(fam, fam)}
                if n == 2:
                    self.assertIn(plataforma(linea), nombres, linea)
                else:
                    self.assertEqual(plataforma(linea), '', linea)
            sueltas, comunes = ([x for (n, _p), x in zip(senales, LINEAS[fam]) if n == k] for k in (1, 0))
            for a, b in list(itertools.combinations(sueltas, 2)) + list(itertools.product(sueltas, comunes)):
                self.assertIn(plataforma(a, b), nombres, (a, b))
            self.assertEqual(plataforma(*comunes), '', fam)
        self.assertEqual(plataforma(), '')
        self.assertEqual(firmas.plataforma_config([]), '')

    def test_mezcla_dudosa(self):
        """Señales de dos equipos en el mismo texto, sea cual sea la fuerza de cada una: no se sabe."""
        por = self.senales()
        for f, g in itertools.combinations(sorted(por), 2):
            for fuerza in (1, 2):
                unas = [x for (n, _p), x in zip(por[f], LINEAS[f]) if n == 2][:1]
                otras = [x for (n, _p), x in zip(por[g], LINEAS[g]) if n == fuerza][:2]
                if len(otras) * fuerza >= 2:
                    self.assertEqual(plataforma(*unas + otras), '', (f, g))
        self.assertEqual(plataforma('vrf context management', ' nameif OUTSIDE'), '')
        self.assertEqual(plataforma('version 15.2', 'version 17.3', 'line con 0'), '')

    def test_una_linea_de_otra_marca_basta_para_dudar(self):
        for linea in LINEAS['']:
            for otras in (('version 15.2', 'boot-start-marker', 'line con 0'), ('vrf context management', 'feature vpc', 'line vty')):
                self.assertIn(plataforma(*otras), ('cisco_ios', 'cisco_nxos'))
                self.assertEqual(plataforma(linea, *otras), '', linea)

    def test_ios_iosxe_9800(self):
        for lineas, esperada in (
                (('version 12.2', 'line con 0'), 'cisco_ios'), (('version 15.7', 'boot-start-marker'), 'cisco_ios'),
                (('version 16.12', 'line con 0'), 'cisco_iosxe'), (('version 17.9', 'aaa new-model'), 'cisco_iosxe'),
                (('version 15.2', 'license boot level ipservices'), 'cisco_ios'),   # un 3750-X
                (('version 15.2', 'platform punt-keepalive disable-kernel-core'), 'cisco_iosxe'),   # un 3850 con 3.x
                (('license boot level network-advantage', 'line con 0'), 'cisco_iosxe'),
                (('Building configuration...', ' standby 1 authentication x'), 'cisco_ios'), (('Building configuration...', 'line con 0'), ''),
                ((' ip address 10.94.1.2 255.255.255.0 standby 10.94.1.3', 'Building configuration...'), ''),   # el standby de un ASA
                (('wireless tag site default-site-tag',), 'cisco_wlc9800'),
                (('version 17.9', 'line con 0', 'wireless tag policy P'), 'cisco_wlc9800'),
                (('ap dot11 5ghz shutdown', 'wireless profile policy P'), 'cisco_wlc9800'),
                (('ap dot11 5ghz shutdown',), ''), (('version 16.3', 'ap dot11 5ghz shutdown', 'line con 0'), 'cisco_iosxe'),
                (('wireless tag site S', 'vrf context management'), '')):
            self.assertEqual(plataforma(*lineas), esperada, lineas)


class TestPlataforma(_Equipos):
    CUERPO = {
        'cisco_nxos': '!Command: show running-config\nversion 9.3(8) Bios:version 07.69\nhostname lab-1\nfeature telnet\nvrf context management\n'
                      'interface mgmt0\n  vrf member management\n  ip address 10.94.1.5/24\nline vty\n',
        'cisco_ios': 'version 15.2\nservice timestamps log datetime msec\nhostname lab-1\ninterface Vlan1\nline con 0\nline vty 0 4\n'
                     ' transport input telnet\nend\n',
        'cisco_iosxe': 'version 17.3\nservice timestamps log datetime msec\nplatform punt-keepalive disable-kernel-core\nhostname lab-1\n'
                       'interface Vlan1\nline con 0\nline vty 0 4\n transport input telnet\nend\n',
        'cisco_wlc9800': 'version 17.9\nservice timestamps log datetime msec\nhostname lab-1\ninterface Vlan1\nwireless tag site default-site-tag\nline con 0\nend\n',
        'dell_os10': '! Version 10.5.3.4\n!\nhostname lab-1\ninterface ethernet1/1/1\n no shutdown\n',
        'dell_os9': '! Version 9.14(2.4)\nhostname lab-1\nredundancy auto-synchronize full\ninterface TenGigabitEthernet 1/1\n no shutdown\n',
        'cisco_asa': 'hostname lab-1\ninterface GigabitEthernet1/1\n nameif OUTSIDE\n security-level 0\n ip address 198.51.100.1 255.255.255.0\n'
                     'access-list OUT_in extended permit tcp any4 host 10.94.1.9 eq telnet\n: end\n'}

    def test_con_prompt_y_sin_prompt(self):
        for esperada, cuerpo in self.CUERPO.items():
            for forma, texto in (('prompt', 'lab-1# show running-config\n%slab-1#\n' % cuerpo), ('eco', 'show running-config\n' + cuerpo),
                                 ('respaldo', cuerpo)):
                run = self.corre_archivos({'lab-1.cfg': texto})
                d = run.tables['devices'][0]
                self.assertEqual((d['platform'], d['platform_source'], len(run.devices)), (esperada, 'signature', 1), forma)
                if 'telnet' in cuerpo and esperada in ('cisco_ios', 'cisco_iosxe'):
                    self.assertTrue(self.salen(run, 'MG-01'), (esperada, forma))

    # Marcas que imitan a IOS o a NX-OS, de memoria; cada una con su administración abierta, para que un hallazgo inventado se vea
    COMUN = 'hostname lab-1\nsnmp-server community public ro\n%sline con 0\n exec-timeout 0 0\nline vty 0 4\n login local\n%send\n'
    OTRAS = {
        'AlliedWare Plus': 'service password-encryption\n!\nno banner motd\n!\nno service ssh\n!\nservice telnet\n!\n' +
                           COMUN % ('aaa authentication enable default local\ninterface port1.0.1-1.0.24\n switchport\ninterface vlan1\n '
                                    'ip address 10.94.1.2/24\n', ''),
        'Ruijie': 'Building configuration...\nCurrent configuration : 4321 bytes\n!\nversion RGOS 10.4(3b19)p3 Release(180357)\n'
                  'service timestamps log datetime\naaa new-model\n' + COMUN % ('interface GigabitEthernet 0/1\ninterface VLAN 1\n ip address 10.94.1.2 '
                                                                              '255.255.255.0\n', ' transport input telnet\n'),
        'ADTRAN': '!\n! ADTRAN, Inc. OS version R10.9.0.E\n! Boot ROM version 14.04.00\n!\nip subnet-zero\nip classless\nip routing\n!\nip http server\n'
                  'hostname lab-1\ninterface eth 0/1\n  ip address 10.94.1.2  255.255.255.0\nline con 0\n  no login\nline telnet 0 4\n  login\nend\n',
        'Edge-Core': '!<stackingDB>00</stackingDB>\n!<stackingMac>01_00-11-22-33-44-00_00</stackingMac>\n!\nusername admin access-level 15\n!\n'
                     'hostname lab-1\nsnmp-server community public ro\ninterface vlan 1\n ip address 10.94.1.2 255.255.255.0\nline console\nline vty\nend\n',
        'FS': '!version 2.2.0B build 41 \nservice timestamps log date\nservice timestamps debug date\n' + COMUN % ('interface VLAN1\n ip address 10.94.1.2 '
                                                                                                                '255.255.255.0\nip http server\n', ''),
        'Lenovo': 'version "10.10.1.0"\nhostname lab-1\nfeature telnet\nvrf context management\ninterface mgmt 0\n ip address 10.94.1.2/24\nline console\nline vty\n'}

    def test_un_imitador_no_es_cisco(self):
        """Con la marca a la vista o sin ella, con prompt y sin él: no se sabe, se avisa y no se evalúa la administración de otro."""
        firma = r'(?m)^(?:!?version|! ADTRAN|!<|(?:no )?service|username \S+ access-level|vrf context|line telnet|interface port|interface VLAN \d).*\n'
        for marca, texto in self.OTRAS.items():
            for cuerpo in (texto, re.sub(firma, '', texto)):
                for forma in (cuerpo, 'lab-1# show running-config\n%slab-1#\n' % cuerpo):
                    run = self.corre_archivos({'lab-1.cfg': forma})
                    self.assertEqual([d['platform'] for d in run.tables['devices']], ['unknown'], (marca, forma))
                    self.assertFalse([f for f in run.tables['findings'] if f['check'] in ('MG-01', 'MG-02', 'MG-03')], (marca, forma))
                    self.assertEqual(self.cobertura(run)['MG-01'][0], 'no', (marca, forma))
                    self.assertIn('platform could not be identified from its configuration (lab-1.cfg)', ' '.join(self.avisos(run)))

    def test_lo_que_dice_una_salida_gana(self):
        """show version manda aunque la configuración pegada debajo parezca de otro."""
        run = self.corre_archivos({'a.txt': cap('lab-1', ('show version', version_ios(A)), ('show running-config', self.CUERPO['cisco_nxos']))})
        d = run.tables['devices'][0]
        self.assertEqual((d['platform'], d['platform_source']), ('cisco_ios', 'content'))

    def test_una_mezcla_sigue_sin_plataforma(self):
        mezcla = self.CUERPO['cisco_ios'].replace('end\n', '') + 'vrf context management\nend\n'
        for texto in (mezcla, 'lab-1# show running-config\n%slab-1#\n' % mezcla):
            run = self.corre_archivos({'lab-1.cfg': texto})
            self.assertEqual(run.tables['devices'][0]['platform'], 'unknown')
            for check in ('MG-01', 'MG-02'):   # la configuración está: no se dice que falta
                self.assertEqual(self.cobertura(run)[check], ('no', 'the platform could not be identified'))

    def sin_marca(self, archivos):
        run = self.corre_archivos(archivos)
        pide = [r['device_id'] for r in N.missing_command_rows(run, run.devices, run.tables) if r['command'] == 'show version']
        return self.avisos(run), pide

    def test_sin_configuracion_tambien_avisa(self):
        """Un equipo con salidas que no dicen su marca, solo o junto a otro que sí la dice: un aviso con sus archivos, y le falta
        show version."""
        nada = {'a.txt': cap('lab-2', brief('10.94.1.2', 'up')), 'b.txt': cap('lab-2', ('show clock', '10:00:00.000 UTC Mon Dec 14 2026'))}
        otro = {'c.txt': cap('lab-1', ('show version', version_ios(A)), brief('10.94.1.3', 'up'))}
        for archivos in (nada, dict(nada, **otro)):
            avisos, pide = self.sin_marca(archivos)
            self.assertEqual(avisos, ['Device lab-2: the platform could not be identified from its captures (a.txt, b.txt), so the checks '
                                      'that need it are not evaluated. Capture show version in the same session'])
            self.assertEqual(pide, ['lab-2'])
        self.assertEqual(self.sin_marca(otro), ([], []))

    def test_con_configuracion_un_solo_aviso(self):
        avisos, pide = self.sin_marca({'a.txt': cap('lab-1', ('show running-config', self.OTRAS['ADTRAN']), brief('10.94.1.2', 'up'))})
        self.assertEqual((len(avisos), pide), (1, ['lab-1']))
        self.assertIn('from its configuration (a.txt)', avisos[0])

    def test_show_version_de_otra_marca(self):
        """Ya se capturó: no se vuelve a pedir."""
        avisos, pide = self.sin_marca({'a.txt': cap('lab-1', ('show version', 'Marca Desconocida OS 7.1\nuptime 3 days'))})
        self.assertEqual((len(avisos), pide), (1, []))
        self.assertTrue(avisos[0].endswith('Its show version was captured, but no known brand could be read from it'), avisos)

    def test_sin_ninguna_salida_no_avisa(self):
        """Captura vacía, un comando rechazado, y un vecino que solo se conoce por otro equipo."""
        cdp = ('Device ID: lab-vecino\nEntry address(es): \n  IP address: 10.94.1.9\nPlatform: cisco X,  Capabilities: Switch IGMP\n'
               'Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet1/0/2')
        for texto in (cap('lab-1', ('show ip arp', '')), 'lab-1#\nlab-1#terminal length 0\nlab-1#\n',
                      cap('lab-1', ('show ip arp', "           ^\n% Invalid input detected at '^' marker.")),
                      cap('lab-1', ('show version', version_ios(A)), ('show cdp neighbors detail', cdp))):
            avisos, pide = self.sin_marca({'a.txt': texto})
            self.assertEqual(([x for x in avisos if 'platform' in x], pide), ([], []), texto)

    def test_con_prompt_basta_la_version(self):
        for v, esperada in (('15.2', 'cisco_ios'), ('16.9', 'cisco_iosxe')):
            run = self.corre_archivos({'a.txt': cap('lab-1', ('show running-config', 'version %s\nhostname lab-1\nend' % v))})
            self.assertEqual(run.tables['devices'][0]['platform'], esperada)


# =============================================================================
# EL MISMO NOMBRE
# =============================================================================

def sw(serie='', *mas, **kw):
    """Captura de SW1: show version si hay serie, y lo demás."""
    return cap(kw.get('prompt', 'SW1'), *(([('show version', version_ios(serie))] if serie else []) + list(mas)))


def rc(ip, *lineas):
    return 'show running-config', config_ios(ip, *lineas)


def brief(ip, estado):
    return 'show ip interface brief', 'Interface              IP-Address      OK? Method Status                Protocol\n' \
        'Vlan1                  %-15s YES NVRAM  %-21s %s' % (ip, estado, estado)


def puerto(estado):
    return 'show interfaces status', 'Port      Name               Status       Vlan       Duplex  Speed Type\n' \
        'Gi1/0/1                      %-12s 1            auto   auto 10/100/1000BaseTX' % estado


def con_hora(dia, estado, serie='', prompt='SW1'):
    config = config_ios('10.94.1.9', *NTP).replace('version 15.2', '! Last configuration change at 10:00:00 UTC Mon Jan %d 2026\nversion 15.2' % dia)
    return sw(serie, ('show running-config', config), brief('10.94.1.2', estado), prompt=prompt)


class TestMismoNombre(_Equipos):
    def test_tres_archivos_en_todos_los_ordenes(self):
        """A y B con distinta serie y S sin serie: tres equipos, y a ninguno le toca una dirección ni un faltante de otro."""
        textos = {'A': sw(A, rc('10.94.1.2', *NTP)), 'B': sw(B, rc('10.94.1.3', *NTP)), 'S': sw('', rc('10.94.1.4'))}

        def mira(run):
            ips = dict((i['device_id'], i['ipv4']) for i in run.tables['interfaces'])
            self.assertEqual(ips, {'sw1': '10.94.1.2', 'sw1 (2)': '10.94.1.3', 'sw1 (3)': '10.94.1.4'})
            self.assertEqual([f['device_id'] for f in run.tables['findings'] if f['check'] == 'MG-05'], ['sw1 (3)'])
            self.assertEqual([d['serials'] for d in run.tables['devices']], [A, B, ''])
            self.assertEqual([d['hostname'] for d in run.tables['devices']], ['SW1'] * 3)
            self.assertEqual(sorted(f['devices'] for f in run.tables['files']), ['sw1', 'sw1 (2)', 'sw1 (3)'])
        corridas = self.en_todos_los_ordenes(textos, {'sw1': ['A'], 'sw1 (2)': ['B'], 'sw1 (3)': ['S']}, mira,
                                             ('same name and different serial numbers', 'sw1 (3): no serial number'))
        for run in corridas:   # el aviso nombra archivos, nunca series
            self.assertFalse([x for x in run.logs if A in x or B in x])

    def test_cuatro_archivos(self):
        """Dos capturas de cada uno, en los 24 órdenes; y con tres series, los números van en orden de serie."""
        ver = [('show clock', '10:00:00.000 UTC Mon Jan 5 2026')]
        self.en_todos_los_ordenes({'A1': sw(A), 'A2': sw(A, *ver), 'B1': sw(B), 'B2': sw(B, *ver)},
                                  {'sw1': ['A1', 'A2'], 'sw1 (2)': ['B1', 'B2']}, None, ('same name',))
        self.en_todos_los_ordenes({'C': sw(A), 'B': sw(B), 'A': sw(C)}, {'sw1': ['C'], 'sw1 (2)': ['B'], 'sw1 (3)': ['A']}, None, ('3 devices',))

    def test_una_serie_o_ninguna_es_un_equipo(self):
        reloj, vecinos = ('show clock', '10:00:00.000 UTC Mon Jan 5 2026'), ('show ntp status', 'Clock is synchronized, stratum 4, reference is 192.0.2.1')
        self.en_todos_los_ordenes({'A': sw(A), 'S': sw('', rc('10.94.1.2', *NTP)), 'T': sw('', reloj)}, {'sw1': ['A', 'S', 'T']})
        self.en_todos_los_ordenes({'S': sw('', rc('10.94.1.2', *NTP)), 'T': sw('', reloj), 'U': sw('', vecinos)}, {'sw1': ['S', 'T', 'U']})

    def test_una_captura_la_vio_caida_y_otra_no(self):
        """Con cualquier nombre: si las horas dicen cuál es posterior, vale esa; si no, la caída, con aviso. En los dos órdenes."""
        def st03(hay, estado):
            def mira(run):
                self.assertEqual(self.salen(run, 'ST-03'), ['Vlan1'] if hay else [])
                self.assertEqual([i['oper_status'] for i in run.tables['interfaces'] if i['interface'] == 'Vlan1'], [estado])
            return mira
        dudas = ('the captures disagree on the status of Vlan1', 'which one is newer is not known: down is used')
        uno = {'sw1': ['A', 'B']}
        self.en_todos_los_ordenes({'A': con_hora(5, 'down'), 'B': con_hora(6, 'up')}, uno, st03(False, 'up'))
        self.en_todos_los_ordenes({'A': con_hora(5, 'up'), 'B': con_hora(6, 'down')}, uno, st03(True, 'down'))
        self.en_todos_los_ordenes({'A': con_hora(5, 'up'), 'B': con_hora(5, 'down')}, uno, st03(True, 'down'), dudas)
        self.en_todos_los_ordenes({'A': con_hora(5, 'up'), 'B': sw('', brief('10.94.1.2', 'down'))}, uno, st03(True, 'down'), dudas)
        self.en_todos_los_ordenes({'A': sw(A, brief('10.94.1.2', 'up')), 'B': sw(A, brief('10.94.1.2', 'down'))}, uno, st03(True, 'down'), dudas)
        self.en_todos_los_ordenes({'A': sw(A, brief('10.94.1.2', 'up')), 'B': sw(A, brief('10.94.1.2', 'down')), 'C': sw('', brief('10.94.1.2', 'up'))},
                                  {'sw1': ['A', 'B', 'C']}, st03(True, 'down'), dudas)
        # las dos dicen lo mismo, o no hay hallazgo que perder: sin aviso
        self.en_todos_los_ordenes({'A': sw(A, brief('10.94.1.2', 'down')), 'B': sw('', brief('10.94.1.2', 'down'))}, uno, st03(True, 'down'))
        self.en_todos_los_ordenes({'A': sw(A, puerto('connected')), 'B': sw('', puerto('notconnect'))}, uno,
                                  lambda run: self.assertEqual([i['oper_status'] for i in run.tables['interfaces']], ['notconnect']))

    def test_apagada_en_una_captura_y_caida_en_otra(self):
        """RouterOS: con la interfaz apagada en una captura y sin enlace en la otra, sin saber cuál es posterior, sale ST-03."""
        def ros(marca):
            return '[admin@lab-mt] > /interface print\nFlags: X - disabled, R - running\n #     NAME      TYPE   ACTUAL-MTU\n 0  %-2s ether1    ether  1500\n' \
                '[admin@lab-mt] > /ip address print\n #   ADDRESS            NETWORK         INTERFACE\n 0   192.0.2.1/27       192.0.2.0       ether1\n[admin@lab-mt] > \n' % marca
        for run in self.en_todos_los_ordenes({'A': ros('X'), 'B': ros('')}, {'lab-mt': ['A', 'B']}, None, ('',)):
            self.assertEqual(self.salen(run, 'ST-03'), ['ether1'])

    def test_pfsense_el_detalle_manda(self):
        """Lo que dice 'status:' vale más que las banderas; entre dos que lo traen, la caída, con su texto."""
        def pf(estado, bandera='UP,BROADCAST,RUNNING'):
            return '[2.7.2-RELEASE][admin@lab-pf.example]/root: ifconfig -a\nigb0: flags=8843<%s> metric 0 mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255\n' \
                '%s[2.7.2-RELEASE][admin@lab-pf.example]/root: \n' % (bandera, '\tstatus: %s\n' % estado if estado else '')
        uno = {'lab-pf': ['A', 'B']}
        for a, b, hay, avisa in ((pf('active'), pf('no carrier'), True, ('down is used',)), (pf(''), pf('no carrier'), True, ()),
                                 (pf('active'), pf('', 'UP,BROADCAST'), False, ())):
            for run in self.en_todos_los_ordenes({'A': a, 'B': b}, uno, None, avisa):
                self.assertEqual(['(no carrier)' in f['description'] for f in run.tables['findings'] if f['check'] == 'ST-03'], [True] if hay else [])

    def test_nombre_de_fabrica(self):
        """Con el nombre de fábrica y una captura sin serie no hay prueba de que sean dos: un equipo, con aviso, y lo que una vio caído
        sale en cualquier orden."""
        def cae(run):
            self.assertEqual(self.salen(run, 'ST-03'), ['Vlan1'])
            vistos.append([(i['ipv4'], i['admin_status'], i['oper_status']) for i in run.tables['interfaces'] if i['interface'] == 'Vlan1'])
        aviso = ('its name is the factory default', 'it cannot be known', 'may be two devices')
        configs = config_ios('10.94.1.9', 'interface Vlan1', ' ip address 10.94.1.2 255.255.255.0', *NTP), \
            config_ios('10.94.1.9', 'interface Vlan1', ' ip address 10.94.1.2 255.255.255.0', ' shutdown', *NTP)
        for prompt in ('Switch', 'Router', 'switch'):
            uno = prompt.lower()
            s = cap(prompt, brief('10.94.1.3', 'down'))
            for a in (sw(A, brief('10.94.1.2', 'up'), prompt=prompt), sw('', brief('10.94.1.2', 'up'), prompt=prompt),
                      sw(A, ('show running-config', configs[0]), brief('10.94.1.2', 'up'), prompt=prompt),
                      sw(A, ('show running-config', configs[1]), prompt=prompt)):
                vistos = []
                self.en_todos_los_ordenes({'A': a, 'S': s}, {uno: ['A', 'S']}, cae, aviso)
                self.assertEqual(vistos[0], vistos[1])
        vistos = []
        self.en_todos_los_ordenes({'A': sw(A, brief('10.94.1.2', 'up'), prompt='Switch'), 'S': s, 'T': cap('Switch', brief('10.94.1.4', 'up'))},
                                  {'switch': ['A', 'S', 'T']}, cae, aviso)
        self.assertEqual(vistos, vistos[:1] * 6)
        vistos = []   # pueden ser dos equipos: que una sea posterior no desmiente a la otra
        self.en_todos_los_ordenes({'A': con_hora(6, 'up', A, 'Switch'), 'S': con_hora(5, 'down', '', 'Switch')}, {'switch': ['A', 'S']}, cae, aviso)
        # err-disabled dice más que notconnect, y un puerto apagado en una no tapa al que otra vio sin enlace
        for run in self.en_todos_los_ordenes({'A': sw(A, puerto('err-disabled'), prompt='Switch'), 'S': cap('Switch', puerto('notconnect'))},
                                             {'switch': ['A', 'S']}, None, aviso):
            self.assertEqual([f['description'] for f in run.tables['findings'] if f['check'] == 'ST-03'], ['Interface Gi1/0/1 in err-disabled.'])
        for run in self.en_todos_los_ordenes({'A': sw(A, prompt='Switch'), 'B': sw(B, prompt='Switch'), 'S': cap('Switch', brief('10.94.1.3', 'down')),
                                              'T': cap('Switch', brief('10.94.1.4', 'up'))},
                                             {'switch': ['A'], 'switch (2)': ['B'], 'switch (3)': ['S', 'T']}, None, ('switch (3): no serial number',)):
            self.assertNotIn('factory default', ' '.join(self.avisos(run)))   # ya se avisa que no se sabe cuál es
        # con la serie en todas no hay duda, y con dos series tampoco: son dos
        self.en_todos_los_ordenes({'A': sw(A, prompt='Switch'), 'B': sw(A, brief('10.94.1.2', 'up'), prompt='Switch')}, {'switch': ['A', 'B']})
        self.en_todos_los_ordenes({'A': sw(A, prompt='Switch'), 'B': sw(B, prompt='Switch')}, {'switch': ['A'], 'switch (2)': ['B']}, None, ('same name',))
        asa = [cap(n, (VER, version_asa('JAD2101AAAA'))) for n in ('ciscoasa', 'firewall')] + \
              [cap(n, ('show running-config', config_asa('10.94.1', 'no failover'))) for n in ('ciscoasa', 'firewall')]
        for i, n in enumerate(('ciscoasa', 'firewall')):
            self.en_todos_los_ordenes({'A': asa[i], 'S': asa[i + 2]}, {n: ['A', 'S']}, None, aviso)
        avisos = self.avisos(self.corre_archivos({'a.txt': sw('', brief('10.94.1.2', 'up'), prompt='Switch')}))
        self.assertEqual((len(avisos), 'the platform could not be identified' in avisos[0]), (1, True))   # solo el de su marca

    def test_la_serie_puede_venir_en_la_configuracion(self):
        """El encabezado de un respaldo RANCID o de un ASA se lee aparte, con la configuración: cuenta igual."""
        rancid = '!RANCID-CONTENT-TYPE: cisco\n!\n!Chassis type: WS-C2960X-24TS-L - a Switch\n!Serial Number: %s\n!\n' \
                 'version 15.2\nhostname SW1\ninterface Vlan10\n ip address %s 255.255.255.0\n' + '\n'.join(NTP) + '\nend\n'
        self.en_todos_los_ordenes({'A': rancid % (A, '10.94.1.2'), 'B': rancid % (B, '10.94.1.3')}, {'sw1': ['A'], 'sw1 (2)': ['B']}, None, ('same name',))
        self.en_todos_los_ordenes({'A': rancid % (A, '10.94.1.2'), 'B': sw(A)}, {'sw1': ['A', 'B']})
        asa = lambda s, red: cap('FW1', ('show running-config', config_asa(red, 'no failover').replace(': Saved', ': Saved\n: \n: Serial Number: ' + s)))
        self.en_todos_los_ordenes({'A': asa('JAD2101AAAA', '10.94.1'), 'B': asa('JAD2101BBBB', '10.94.2')}, {'fw1': ['A'], 'fw1 (2)': ['B']}, None, ('same name',))

    def test_modelo_dominio_y_plataforma(self):
        """Un equipo, pero se avisa de lo que en un equipo no cambia. Con dos dominios en el prompt son dos."""
        self.en_todos_los_ordenes({'A': sw(A, prompt='SW1.uno.example'), 'S': sw('', rc('10.94.1.2', *NTP), prompt='SW1.dos.example')},
                                  {'sw1': ['S'], 'sw1 (2)': ['A']}, None, ('2 devices with that name in different domains',))   # dos, desde la regla de nombres
        self.en_todos_los_ordenes({'S': sw('', rc('10.94.1.2', *(('ip domain name uno.example',) + NTP))), 'T': sw('', ('show running-config | include domain', 'ip domain name dos.example'))},
                                  {'sw1': ['S', 'T']}, None, ('the domain of its name changes',))
        self.en_todos_los_ordenes({'A': sw(A), 'B': sw('', ('show version', version_ios(A, 'WS-C3560CX-8PT-S')))}, {'sw1': ['A', 'B']}, None,
                                  ('the model changes', 'may be two devices'))
        self.en_todos_los_ordenes({'A': sw(A), 'N': sw('', ('show version', version_nxos('')))}, {'sw1': ['A', 'N']}, None, ('the platform changes',))
        self.en_todos_los_ordenes({'A': sw(A, prompt='SW1.uno.example'), 'S': sw('', rc('10.94.1.2', *NTP))}, {'sw1': ['A', 'S']})

    def test_archivos_sin_nombre(self):
        """Dos archivos que se llaman igual y no dicen de quién son: con el UUID se separan, y sin nada que los distinga se avisa."""
        ftd = '> show version\n-------------------[ firepower ]--------------------\nModel : Cisco Firepower 1120 Threat Defense (78) Version 7.2.5 (Build 208)\n' \
              'UUID                      : %s-aaaa-11ee-8000-000000000001\n> \n'
        run = self.corre_archivos({'p1/cap.txt': ftd % '11111111', 'p2/cap.txt': ftd % '22222222'})
        self.assertEqual(len(run.devices), 2)
        run = self.corre_archivos({'p1/cap.txt': ftd % '11111111', 'p2/cap.txt': ftd % '11111111' + '> \n'})
        self.assertEqual((len(run.devices), self.avisos(run)), (1, []))
        sin = '> show time\nUTC - Mon Jan 5 10:00:0%d UTC 2026\n> \n'
        run = self.corre_archivos({'p1/cap.txt': sin % 1, 'p2/cap.txt': sin % 2})
        self.assertEqual(len(run.devices), 1)
        self.assertIn('do not say the name of the device', ' '.join(self.avisos(run)))

    def test_una_sesion_con_dos_series(self):
        """Dos show version seguidos con distinta serie en el mismo archivo: no se puede partir, y se avisa."""
        run = self.corre_archivos({'a.txt': sw(A, ('show version', version_ios(B)))})
        self.assertEqual(len(run.devices), 1)
        self.assertIn('may be two devices', ' '.join(self.avisos(run)))

    def test_sin_serie_en_el_archivo_de_uno(self):
        """La sesión sin serie que viene en el mismo archivo que un equipo, con otro en medio, es de ese equipo."""
        otro = cap('CORE1', ('show version', version_ios(C)))
        self.en_todos_los_ordenes({'A': sw(A) + otro + sw('', rc('10.94.1.2', *NTP)), 'B': sw(B)},
                                  {'core1': ['A'], 'sw1': ['A'], 'sw1 (2)': ['B']}, None, ('2 devices',))
        self.en_todos_los_ordenes({'A': sw(A) + otro + sw(B) + otro + sw('', rc('10.94.1.2', *NTP))},
                                  {'core1': ['A'], 'sw1': ['A'], 'sw1 (2)': ['A'], 'sw1 (3)': ['A']}, None, ('2 devices', 'sw1 (3): no serial'))

    def test_dominios_y_eventos(self):
        """Las filas de --zones del nombre valen para los dos; un CSV del FMC, que solo da el nombre, queda aparte."""
        zonas = 'device,interface_or_zone,domain\nsw1,vlan10,OT\nsw1,vrf:PLANTA,IT\n'
        con_vrf = ('interface Vlan20', ' vrf forwarding PLANTA', ' ip address 10.94.7.1 255.255.255.0') + NTP
        csv = 'Device,Initiator IP,Responder IP,Destination Port / ICMP Code,Action\nSW1,10.94.1.2,10.94.1.9,443 (https) / tcp,Allow\n'
        run = self.corre_archivos({'a.txt': sw(A, rc('10.94.1.2', *con_vrf)), 'b.txt': sw(B, rc('10.94.1.3', *con_vrf)), 'e.csv': csv}, zonas)
        self.assertEqual(sorted((i['device_id'], i['interface'], i['domain']) for i in run.tables['interfaces']),
                         [('sw1', 'Vlan10', 'OT'), ('sw1', 'Vlan20', 'IT'), ('sw1 (2)', 'Vlan10', 'OT'), ('sw1 (2)', 'Vlan20', 'IT')])
        self.assertEqual(dict((f['file'], f['devices']) for f in run.tables['files']), {'a.txt': 'sw1', 'b.txt': 'sw1 (2)', 'e.csv': 'sw1 (3)'})
        self.assertFalse([x for x in run.logs if 'did not match' in x])
        run = self.corre_archivos({'a.txt': sw(A, rc('10.94.1.2', *con_vrf)), 'b.txt': sw(B, rc('10.94.1.3', *NTP))}, zonas)
        self.assertFalse([x for x in run.logs if 'did not match' in x])

    def test_dominios_por_nombre_completo(self):
        """Con C-15: si cada uno dice su nombre completo, cada fila de --zones es del suyo."""
        zonas = 'device,interface_or_zone,domain\nsw1.norte.example,vlan10,OT\nsw1.sur.example,vlan10,IT\n'
        run = self.corre_archivos(dict((f, sw(s, rc(ip, 'ip domain name %s.example' % z)).replace('SW1#', 'SW1.%s.example#' % z))
                                       for f, s, ip, z in (('a.txt', A, '10.94.1.2', 'norte'), ('b.txt', B, '10.94.1.3', 'sur'))), zonas)
        self.assertEqual(sorted((i['device_id'], i['interface'], i['domain']) for i in run.tables['interfaces']),
                         [('sw1', 'Vlan10', 'OT'), ('sw1 (2)', 'Vlan10', 'IT')])


INV = 'show inventory'
VER = 'show version'
N7K = 'Nexus7000 C7010 (10 Slot)'


class TestChasisYTarjetas(_Equipos):
    """Qué serie es del equipo y cuál de algo que se cambia o se comparte."""

    def uno(self, a, b, avisa=()):
        self.en_todos_los_ordenes({'A': cap('SW1', *a), 'B': cap('SW1', *b)}, {'sw1': ['A', 'B']}, None, avisa)

    def dos(self, a, b):
        self.en_todos_los_ordenes({'A': cap('SW1', *a), 'B': cap('SW1', *b)}, {'sw1': ['A'], 'sw1 (2)': ['B']}, None, ('same name',))

    def test_pila(self):
        """Los miembros de una pila son un equipo: cambia el activo, entra uno nuevo, o cada archivo enseña un comando."""
        pila = version_ios(A, tabla=((2, B), (3, C)))
        self.uno([(VER, pila)], [(VER, version_ios(B, tabla=((2, A), (3, C))))])   # otro activo
        self.uno([(VER, pila)], [(VER, version_ios(B, 'WS-C2960X-48TS-L', ((2, A),)))])   # el activo de ahora es de otro modelo
        self.uno([(VER, pila)], [(VER, version_ios(C))])                           # solo el activo de hoy
        self.uno([(VER, pila)], [(VER, version_ios(A, tabla=((2, B), (3, 'FOC2104DDDD'))))])   # un miembro cambiado
        self.uno([(VER, pila)], [(INV, inventario(('1', 'WS-C2960X-24TS-L', 'WS-C2960X-24TS-L', A), ('2', 'WS-C2960X-24TS-L', 'WS-C2960X-24TS-L', B)))])
        dos_filas = lambda *series: (INV, inventario(*((str(n), 'WS-C2960X-24TS-L', 'WS-C2960X-24TS-L', s) for n, s in enumerate(series, 1))))
        self.uno([dos_filas(A, B)], [dos_filas(C, B)])   # se cambió el miembro 1
        self.dos([(VER, version_ios(A, tabla=((2, B),)))], [(VER, version_ios(C, tabla=((2, 'FOC2104DDDD'),)))])
        miembros = inventario(('c93xx Stack', 'c93xx Stack', 'C9300-48P', A), ('Switch 1', 'C9300-48P', 'C9300-48P', A), ('Switch 2', 'C9300-48P', 'C9300-48P', B))
        self.uno([(INV, miembros)], [(VER, version_ios(B, 'C9300-48P'))])

    def test_cambio_de_tarjeta(self):
        """El mismo chasis antes y después de cambiar un módulo, con show version o sin él. Y una tarjeta que pasó de un equipo a otro no los une."""
        def seis(chasis, *tarjetas):
            return inventario(('WS-C6509-E', 'Cisco Systems, Inc. Catalyst 6500 9-slot Chassis System', 'WS-C6509-E', chasis),
                              *((str(n), 'WS-X6748-GE-TX CEF720 48 port 10/100/1000mb Ethernet Rev. 3.4', 'WS-X6748-GE-TX', s) for n, s in enumerate(tarjetas, 1)))
        self.uno([(INV, seis(A, 'SAL1101AAAA', 'SAL1101BBBB'))], [(INV, seis(A, 'SAL1101AAAA', 'SAL1101CCCC'))])
        self.dos([(INV, seis(A, 'SAL1101AAAA'))], [(INV, seis(B, 'SAL1101AAAA'))])
        self.uno([(VER, version_ios(A, 'WS-C6509-E'))], [(INV, seis(A, 'SAL1101AAAA'))])
        self.dos([(VER, version_ios(A, 'WS-C6509-E'))], [(INV, seis(B, 'SAL1101AAAA'))])
        tarjeta = inventario(('module 1', 'WS-X6748-GE-TX', 'WS-X6748-GE-TX', 'SAL1101AAAA'))
        self.uno([(VER, version_ios(A, 'WS-C6509-E'))], [(INV, tarjeta)])
        # una captura que solo enseña una tarjeta es del único que la tiene; si la tienen dos, no se sabe
        a, b = ((VER, version_ios(s, 'WS-C6509-E')) for s in (A, B))
        self.en_todos_los_ordenes({'A': cap('SW1', a, (INV, seis(A, 'SAL1101AAAA'))), 'B': cap('SW1', b), 'T': cap('SW1', (INV, tarjeta))},
                                  {'sw1': ['A', 'T'], 'sw1 (2)': ['B']}, None, ('2 devices',))
        self.en_todos_los_ordenes({'A': cap('SW1', a, (INV, seis(A, 'SAL1101AAAA'))), 'B': cap('SW1', b, (INV, seis(B, 'SAL1101AAAA'))), 'T': cap('SW1', (INV, tarjeta))},
                                  {'sw1': ['A'], 'sw1 (2)': ['B'], 'sw1 (3)': ['T']}, None, ('sw1 (3): no serial',))

    def test_serie_de_la_placa_y_del_sistema(self):
        """Si show version da dos, cualquiera de las dos es él."""
        v = version_ios(A).replace('Processor board ID ' + A, 'Processor board ID ' + C)
        self.uno([(VER, v)], [('show version | include board', 'Processor board ID ' + C)])

    def test_chasis_y_supervisora_de_nexus(self):
        """La serie que da show version en un Nexus de ranuras es la de la supervisora activa: cambia sin cambiar de equipo."""
        def nx(chasis, *tarjetas):
            return inventario(('Chassis', N7K + ' Chassis', 'N7K-C7010', chasis), *(('Slot %d' % n, 'Supervisor Module-1X', 'N7K-SUP1', s) for n, s in enumerate(tarjetas, 5)))
        sup1, sup2 = 'JAF1501AAAA', 'JAF1502BBBB'
        self.uno([(VER, version_nxos(sup1, N7K)), (INV, nx('JAF1400AAAA', sup1, sup2))], [(VER, version_nxos(sup2, N7K))])
        self.uno([(VER, version_nxos(sup1, N7K)), (INV, nx('JAF1400AAAA', sup1))], [(VER, version_nxos(sup2, N7K)), (INV, nx('JAF1400AAAA', sup2))])
        self.uno([(VER, version_nxos(sup1, N7K))], [(VER, version_nxos(sup2, N7K))], ('may be two devices',))   # no se sabe
        self.dos([(VER, version_nxos(sup1, N7K)), (INV, nx('JAF1400AAAA', sup1))], [(VER, version_nxos(sup2, N7K)), (INV, nx('JAF1400BBBB', sup2))])

    def test_nexus_fijo(self):
        """En un Nexus 5000 la del sistema es la de la tarjeta base y no la del chasis; en un 9300 es la misma."""
        n5k = inventario(('Chassis', 'Nexus5548 Chassis', 'N5K-C5548UP', 'SSI1501AAAA'), ('Module 1', 'O2 32X10GE/Modular Universal Platform Supervisor', 'N5K-C5548UP', A))
        self.uno([(VER, version_nxos(A, 'Nexus5548'))], [(INV, n5k)])
        self.dos([(VER, version_nxos(A, 'Nexus5548'))], [(VER, version_nxos(B, 'Nexus5548')), (INV, n5k.replace(A, B))])
        self.dos([(VER, version_nxos('FOC2100AAAA', 'Nexus5548'))], [(INV, n5k)])
        self.dos([(VER, version_nxos(A))], [(VER, version_nxos(B))])
        self.uno([(VER, version_nxos(A))], [(INV, inventario(('Chassis', 'Nexus9000 C93180YC-EX chassis', 'N9K-C93180YC-EX', A), ('Slot 1', '48x10/25G', 'N9K-C93180YC-EX', A)))])

    def test_fex_y_piezas(self):
        """Un FEX conectado a dos Nexus sale en el inventario de los dos, y un transceptor o una fuente pasan de uno a otro: no los unen."""
        def nx(chasis, base):
            return inventario(('Chassis', 'Nexus5548 Chassis', 'N5K-C5548UP', chasis), ('Module 1', 'Supervisor', 'N5K-C5548UP', base),
                              ('Power supply 1', 'AC power supply', 'N55-PAC-750W', 'DCB1500AAAA'), ('Ethernet1/1', 'SFP-10G-SR', 'SFP-10G-SR', 'AVD1500AAAA'),
                              ('FEX 101 CHASSIS', 'N2K-C2248TP-1GE  CHASSIS', 'N2K-C2248TP-1GE', 'SSI1700AAAA'),
                              ('FEX 101 Module 1', 'Fabric Extender Module: 48x1GE, 4x10GE Supervisor', 'N2K-C2248TP-1GE', 'JAF1700AAAA'))
        self.dos([(INV, nx('SSI1501AAAA', A))], [(INV, nx('SSI1501BBBB', B))])
        self.dos([(VER, version_nxos(A, 'Nexus5548')), (INV, nx('SSI1501AAAA', A))], [(VER, version_nxos(B, 'Nexus5548')), (INV, nx('SSI1501BBBB', B))])
        self.uno([(VER, version_ios(A))], [(INV, inventario(('Power Supply 1', 'AC power supply', 'PWR-C1-350WAC', 'DCB1500AAAA')))])
        solo_fex = inventario(('FEX 101 CHASSIS', 'N2K-C2248TP-1GE  CHASSIS', 'N2K-C2248TP-1GE', 'SSI1700AAAA'))
        self.uno([(VER, version_nxos(A, 'Nexus5548'))], [(INV, solo_fex)])
        dos_fex = {'A': cap('SW1', (VER, version_nxos(A))), 'B': cap('SW1', (VER, version_nxos(B))), 'F': cap('SW1', (INV, solo_fex))}
        self.en_todos_los_ordenes(dos_fex, {'sw1': ['A'], 'sw1 (2)': ['B'], 'sw1 (3)': ['F']}, None, ('sw1 (3): no serial',))

    def test_asa_chasis_y_placa(self):
        """show version de un ASA 5500-X da la serie de la placa y show inventory la del chasis: no prueban que sean dos."""
        inv = inventario(('Chassis', 'ASA 5516-X with FirePOWER services, 8GE, AC, DES', 'ASA5516', 'FTX2101AAAA'))
        a, b = cap('FW1', (VER, version_asa('JAD2101AAAA'))), cap('FW1', (INV, inv))
        self.en_todos_los_ordenes({'A': a, 'B': b}, {'fw1': ['A', 'B']}, None, ('cannot be compared', 'may be two devices'))
        c = cap('FW1', (VER, version_asa('JAD2101CCCC')))   # con otra más, no se sabe de cuál es el inventario
        self.en_todos_los_ordenes({'A': a, 'B': b, 'C': c}, {'fw1 (2)': ['A'], 'fw1': ['B'], 'fw1 (3)': ['C']}, None, ('3 devices',))

    def test_modulo_0_de_un_asa(self):
        """show module de un ASA: el módulo 0 es el equipo; los demás, tarjetas."""
        def modulo(s):
            return 'show module', 'Mod  Card Type                                    Model              Serial No. \n' \
                '---- -------------------------------------------- ------------------ -----------\n' \
                '   0 ASA 5516-X with FirePOWER services, 8GE, AC, ASA5516            %s\n sfr FirePOWER Services Software Module           ASA5516            %s' % (s, s)
        a, b = (cap('FW1', modulo(s), ('show running-config', config_asa(red, 'no failover'))) for s, red in (('JAD2101AAAA', '10.94.1'), ('JAD2101BBBB', '10.94.2')))
        self.en_todos_los_ordenes({'A': a, 'B': b}, {'fw1': ['A'], 'fw1 (2)': ['B']}, None, ('same name',))

    def test_firepower_no_es_una_fuente(self):
        inv = inventario(('module 0', 'Firepower 1120 Appliance, Desktop, 8 GE, 1 MGMT', 'FPR-1120', 'JMX2101AAAA'))
        self.en_todos_los_ordenes({'A': cap('FW1', (VER, version_asa('JMX2101AAAA', 'FPR-1120'))), 'B': cap('FW1', (VER, version_asa('JMX2101AAAA', 'FPR-1120')), (INV, inv))}, {'fw1': ['A', 'B']})
        h = firmas.Huella([self.equipo(inv)])
        self.assertEqual(h.fuertes, {'JMX2101AAAA'})

    @staticmethod
    def equipo(inv):
        """Un DeviceData con ese inventario."""
        dev = DeviceData()
        filas = [x.split('"') for x in inv.split('\n') if x.startswith('NAME')]
        series = [x.rsplit('SN: ', 1)[1] for x in inv.split('\n') if x.startswith('PID')]
        dev.inventory = [{'name': f[1], 'descr': f[3], 'pid': '', 'vid': '', 'sn': s, 'ref': 'a.txt:1'} for f, s in zip(filas, series)]
        dev.source_files = {'a.txt'}
        return dev

    def test_series_que_no_lo_son(self):
        for s in ('N/A', 'Unspecified', '0', '00000000', '', None, '<REDACTED>', 'ABC12'[:4]):
            h = firmas.Huella()
            firmas._anotar(h.propias, s)
            self.assertEqual(h.propias, set(), s)
        self.en_todos_los_ordenes({'A': sw(A), 'B': sw('N/A')}, {'sw1': ['A', 'B']})

    def test_numerica_de_un_router_viejo(self):
        """Un 7200 da un número en show version, que no es la serie de su chasis."""
        inv = inventario(('Chassis', 'Cisco 7206VXR, 6-slot chassis', 'CISCO7206VXR', '31410931'), ('NPE400 0', 'Cisco 7200VXR Network Processing Engine', 'NPE-400', '11111111'))
        self.uno([(VER, version_ios('4279256517', 'CISCO7206VXR'))], [(INV, inv)], ('cannot be compared',))

    def test_dell(self):
        """El número de serie y la etiqueta de servicio son del mismo equipo; dos etiquetas, de dos."""
        os10 = 'Dell SmartFabric OS10 Enterprise\nOS Version: 10.5.3.4\nSystem Type: S4148F-ON\n%s'
        tag, serie = ('show version', os10 % 'Service Tag: ABC1D23'), ('show version', os10 % 'Serial Number: CN0ABCDEF1234567')
        self.uno([tag], [serie], ('cannot be compared',))
        self.dos([tag], [('show version', os10 % 'Service Tag: XYZ1D23')])


class TestParDeFailover(_Equipos):
    """Las dos unidades de un par comparten nombre y configuración y tienen cada una su serie: son un equipo."""
    P, S = 'JAD2101AAAA', 'JAD2101BBBB'
    nombre = 'fw1'

    def par(self, a, b, avisa=(), mira=None, **mas):
        textos = dict({'P': a, 'S': b}, **mas)
        return self.en_todos_los_ordenes(textos, {self.nombre: sorted(textos)}, mira, avisa)

    def dos(self, a, b):
        self.en_todos_los_ordenes({'A': a, 'B': b}, {self.nombre: ['A'], self.nombre + ' (2)': ['B']}, None, ('same name',))

    def unidad(self, serie, rol='', red='10.94.1', sufijo='', extra=ENLACE):
        config = [('show running-config', config_asa(red, *extra + (('failover lan unit ' + rol,) if rol else ())))]
        return cap('FW1' + sufijo, *([(VER, version_asa(serie))] if serie else []) + config)

    def series(self, estados):
        def mira(run):
            self.assertEqual([(u['serial'], u['ha_role'], u['ha_state']) for u in run.tables['units']],
                             [(self.P, 'Primary', estados[0]), (self.S, 'Secondary', estados[1])])
            self.assertEqual(self.salen(run, 'HA-01'), ['unit 2'] if estados[1] == 'Active' else [])
        return mira

    def test_con_la_configuracion_de_cada_unidad(self):
        """Sin show failover: show version y configuración de cada una. Un equipo, sus dos series, y ningún HA-01."""
        for run in self.en_todos_los_ordenes({'P': self.unidad(self.P, 'primary'), 'S': self.unidad(self.S, 'secondary')}, {'fw1': ['P', 'S']},
                                             self.series(('', '')), ('',)):
            self.assertFalse([x for x in self.avisos(run) if 'two devices' in x or 'same name' in x])

    def test_por_el_prompt(self):
        for sufijos, estados in ((('/pri', '/sec'), ('', '')), (('/pri/act', '/sec/stby'), ('Active', 'Standby')), (('/act/pri', '/stby/sec'), ('Active', 'Standby')),
                                 (('/pri/stby', '/sec/act'), ('Standby', 'Active')), (('/pri/act', '/sec/act'), ('', ''))):
            self.par(cap('FW1' + sufijos[0], (VER, version_asa(self.P))), cap('FW1' + sufijos[1], (VER, version_asa(self.S))),
                     ('failover pair',), self.series(estados))
        self.par(cap('FW1/act', (VER, version_asa(self.P))), cap('FW1/stby', (VER, version_asa(self.S))), ('failover pair',))

    def test_por_show_failover(self):
        """Con las series de las dos en una de las capturas, la otra coincide; sin ellas, cuenta el rol de cada una."""
        fo = 'Failover On\nFailover unit %s\n%sLast Failover at: 10:00:00 UTC Jan 5 2026\n\tThis host: %s - %s\n\t\tActive time: 1 (sec)\n' \
             '\tOther host: %s - %s\n\t\tActive time: 0 (sec)\n'
        ours = 'Serial Number: Ours %s, Mate %s\n'
        p = cap('FW1', (VER, version_asa(self.P)), ('show failover', fo % ('Primary', ours % (self.P, self.S), 'Primary', 'Active', 'Secondary', 'Standby Ready')))
        self.par(p, cap('FW1', (VER, version_asa(self.S))))
        p, s = (cap('FW1', (VER, version_asa(n)), ('show failover', fo % (r, '', r, e, q, g))) for n, r, e, q, g in (
            (self.P, 'Primary', 'Active', 'Secondary', 'Standby Ready'), (self.S, 'Secondary', 'Standby Ready', 'Primary', 'Active')))
        self.par(p, s, ('failover pair',))
        self.par(cap('FW1', (VER, version_asa(self.P)), ('failover exec mate show version', version_asa(self.S))), cap('FW1', (VER, version_asa(self.S))))
        apagado = 'Failover Off\nFailover unit %s\n\tThis host: %s - Disabled\n\tOther host: %s - Not Detected\n'
        self.dos(*(cap('FW1', (VER, version_asa(n)), ('show failover', apagado % (r, r, q))) for n, r, q in (
            (self.P, 'Primary', 'Secondary'), (self.S, 'Secondary', 'Primary'))))
        # una tercera, con el mismo nombre y otra serie, no es de ese par
        p = cap('FW1', (VER, version_asa(self.P)), ('show failover', fo % ('Primary', ours % (self.P, self.S), 'Primary', 'Active', 'Secondary', 'Standby Ready')))
        self.dos(p, self.unidad('JAD2101CCCC', 'secondary', '10.94.7'))

    def test_repartidas_en_archivos(self):
        """show version y configuración de cada unidad, cada cosa en su archivo: las que traen serie no dicen el rol."""
        v = [cap('FW1', (VER, version_asa(s))) for s in (self.P, self.S)]
        self.par(v[0], v[1], ('failover pair',), p=self.unidad('', 'primary'), s=self.unidad('', 'secondary'))
        self.par(self.unidad(self.P, 'primary'), v[1], ('failover pair',), self.series(('', '')))

    def test_par_de_ftd(self):
        """Un FTD da un UUID y no la serie: el de cada unidad es distinto, y no es una serie."""
        def ftd(uuid, rol, red):
            return '> show version\n-------------------[ firepower ]--------------------\nModel : Cisco Firepower 1120 Threat Defense (78) Version 7.2.5 (Build 208)\n' \
                'UUID                      : %s-aaaa-11ee-8000-000000000001\n\n> show running-config\n%s\n> \n' % (
                    uuid, config_asa(red, *ENLACE + ('failover lan unit ' + rol,)).replace('ASA Version', 'NGFW Version'))

        self.nombre = 'firepower'   # el de fábrica, que es el que escribe show version

        def sin_serie(run):
            self.assertEqual([(u['serial'], u['ha_role']) for u in run.tables['units']], [('', 'Primary'), ('', 'Secondary')])
            self.assertEqual(run.tables['devices'][0]['platform'], 'cisco_ftd')
        self.par(ftd('11111111', 'primary', '10.94.1'), ftd('22222222', 'secondary', '10.94.1'), ('',), sin_serie)
        self.dos(ftd('11111111', 'primary', '10.94.1'), ftd('22222222', 'secondary', '10.94.2'))

    def test_contexto_de_un_par(self):
        """La configuración de un contexto no trae el failover, que está en la del sistema: no quiere decir que esté apagado."""
        def ctx(serie, sufijo, red='10.94.1', cabeza='', *mas):
            config = config_asa(red).replace('9.12(4)', '9.12(4)' + cabeza)
            return cap('FW1/ctxA' + sufijo, (VER, version_asa(serie)), ('show running-config', config), *mas)

        def unidades(run):
            self.assertEqual([(u['serial'], u['ha_role'], u['ha_state']) for u in run.tables['units']],
                             [(self.P, 'Primary', 'Active'), (self.S, 'Secondary', 'Standby')])
        fo = 'Failover On\nLast Failover at: 10:00:00 UTC Jan 5 2026\n\tThis context: %s\n\t\tActive time: 1 (sec)\n' \
             '\tPeer context: %s\n\t\tActive time: 0 (sec)\n'
        act, stby = (('show failover', fo % x) for x in (('Active', 'Standby Ready'), ('Standby Ready', 'Active')))
        self.nombre = 'fw1_ctxa'
        for cabeza in ('', ' <context>'):
            self.par(ctx(self.P, '/pri/act', cabeza=cabeza), ctx(self.S, '/sec/stby', cabeza=cabeza), (), unidades)
        self.par(ctx(self.P, '/pri/act', '10.94.1', '', act), ctx(self.S, '/sec/stby', '10.94.1', '', stby), ('captures of "show failover" differ',))
        self.par(ctx(self.P, '', '10.94.1', '', act), ctx(self.S, '', '10.94.1', '', stby), ('failover pair',))
        self.dos(ctx(self.P, '/pri/act'), ctx(self.S, '/sec/stby', '10.94.2'))
        self.dos(ctx(self.P, ''), ctx(self.S, ''))
        self.dos(ctx(self.P, '/pri/act'), ctx(self.S, '/pri/act'))
        # sin el nombre del contexto en el prompt lo dice el encabezado
        self.nombre = 'fw1'
        sin = [ctx(s, x, cabeza=' <context>').replace('/ctxA', '') for s, x in ((self.P, '/pri/act'), (self.S, '/sec/stby'))]
        self.par(sin[0], sin[1], (), unidades)

    def test_no_es_un_par(self):
        """Dos equipos con el mismo nombre: el mismo rol, otra red, sin failover, otro modelo o un prompt sin sufijo."""
        u, p, s = self.unidad, self.P, self.S
        self.dos(u(p, 'primary'), u(s, 'primary', '10.94.2'))
        self.dos(u(p, 'primary'), u(s, 'secondary', '10.94.2'))   # el mismo enlace de plantilla, y ninguna dirección en común
        self.dos(u(p, 'primary'), u(s, 'secondary', extra=('failover', 'failover interface ip FO 10.94.9.1 255.255.255.252 standby 10.94.9.2')))
        self.dos(u(p, 'primary'), u(s, '', extra=('no failover',)))
        self.dos(u(p, 'primary', extra=('no failover',)), u(s, 'secondary', extra=('no failover',)))   # con failover apagado no hay par
        self.dos(u(p), cap('FW1', (VER, version_asa(s, 'ASA5525'))))
        self.dos(cap('FW1/pri/act', (VER, version_asa(p))), cap('FW1', (VER, version_asa(s))))
        self.dos(cap('FW1/pri/act', (VER, version_asa(p))), cap('FW1/pri/act', (VER, version_asa(s))))
        self.dos(cap('FW1', (VER, version_asa(p))), cap('FW1', (VER, version_asa(s))))
        self.dos(cap('FW1', (VER, version_ios(A))), cap('FW1', (VER, version_ios(B))))

    def test_dos_pares_con_el_mismo_nombre(self):
        """Cada unidad con la suya, en los 24 órdenes; si no hay con qué saber cuál es de cuál, ninguna se junta."""
        u = self.unidad
        self.en_todos_los_ordenes({'P1': u(self.P, 'primary'), 'S1': u(self.S, 'secondary'), 'P2': u('JAD2101CCCC', 'primary', '10.94.2'),
                                   'S2': u('JAD2101DDDD', 'secondary', '10.94.2')}, {'fw1': ['P1', 'S1'], 'fw1 (2)': ['P2', 'S2']}, None, ('2 devices',))
        v = lambda s, x: cap('FW1' + x, (VER, version_asa(s)))
        self.en_todos_los_ordenes({'A': v(self.P, '/pri/act'), 'B': v(self.S, '/sec/stby'), 'C': v('JAD2101CCCC', '/pri/act')},
                                  {'fw1': ['A'], 'fw1 (2)': ['B'], 'fw1 (3)': ['C']}, None, ('3 devices',))
        # el rol escrito en las dos pesa más que una que no dice nada
        self.en_todos_los_ordenes({'P': u(self.P, 'primary'), 'S': u(self.S, 'secondary'), 'X': cap('FW1', (VER, version_asa('JAD2101CCCC')))},
                                  {'fw1': ['P', 'S'], 'fw1 (2)': ['X']}, None, ('2 devices',))


# =============================================================================
# UNIDADES, SERIES Y PREFIJOS
# =============================================================================

class TestUnidades(_Equipos):
    PILA = 'Switch/Stack Mac Address : 0011.2233.4400\n                                           H/W   Current\n' \
           'Switch#  Role   Mac Address     Priority Version  State\n------------------------------------------------------------\n' \
           '*1       %s 0011.2233.4400     15     V01     Ready\n 2       %s 0011.2233.4500     14     V01     Ready\n'

    def test_pila_en_dos_archivos(self):
        """show switch y show version en archivos distintos: una fila por miembro, igual que si vinieran juntos."""
        version, switch = (VER, version_ios(A, tabla=((2, B),))), ('show switch', self.PILA % ('Active', 'Standby'))

        def filas(run):
            return [(u['unit'], u['serial'], u['ha_role'], u['ha_state'], u['model']) for u in run.tables['units']]
        juntos = filas(self.corre_archivos({'a.txt': cap('SW1', version, switch)}))
        self.assertEqual([x[:4] for x in juntos], [('switch 1', A, 'Active', 'Ready'), ('switch 2', B, 'Standby', 'Ready')])
        self.en_todos_los_ordenes({'S': cap('SW1', switch), 'V': cap('SW1', version)}, {'sw1': ['S', 'V']},
                                  lambda run: self.assertEqual(filas(run), juntos))
        # dos capturas que no coinciden en el rol: quedan las dos
        run = self.corre_archivos({'a.txt': cap('SW1', version), 'b.txt': cap('SW1', switch), 'c.txt': cap('SW1', ('show switch', self.PILA % ('Standby', 'Active')))})
        self.assertEqual(sorted(x[2] for x in filas(run)), ['', '', 'Active', 'Active', 'Standby', 'Standby'])

    def test_la_serie_de_una_tarjeta_no_es_la_del_chasis(self):
        """C-10: show module de un Catalyst marca sus filas ('card'). Sin otra serie, la del equipo queda vacía y se dice."""
        def fila(nombre, serie, **mas):
            return dict({'name': nombre, 'descr': '', 'pid': '', 'vid': '', 'sn': serie, 'ref': 'a.txt:1'}, **mas)
        tarjeta, chasis = fila('module 1', 'SAL1101AAAA', card=True), fila('Chassis', A)
        for filas, series in (([tarjeta], []), ([tarjeta, chasis], [A]), ([chasis, tarjeta], [A])):
            dev, run = DeviceData(), N.Run(N.Options([], 'x', quiet=True))
            dev.device_id, dev.inventory, run.resolver = 'sw1', filas, mock.Mock(resolve_iface=lambda *_a: ('', ''))
            finalize_device(run, dev)
            self.assertEqual(dev.serials, series)
            self.assertEqual(bool([x for x in run.logs if 'serial number left empty' in x]), not series)
        h = firmas.Huella([mock.Mock(**dict(vars(DeviceData()), inventory=[tarjeta]))])
        self.assertEqual((h.fuertes, h.tarjetas), (set(), {'SAL1101AAAA'}))

    def test_nameif_que_parece_una_interfaz(self):
        """Un ASA sin configuración: el prefijo sale de la ruta conectada, también con un nameif como CE1 o Eth0."""
        for nameif in ('CE1', 'Eth0', 'gi1', 'INSIDE'):
            breve = 'Interface                  IP-Address      OK? Method Status                Protocol\nGigabitEthernet1/2         10.94.1.1       YES CONFIG up                    up'
            nombres = 'Interface                Name                     Security\nGigabitEthernet1/2       %-24s 100' % nameif
            rutas = 'Codes: L - local, C - connected, S - static\nGateway of last resort is not set\n\n' \
                    'C        10.94.1.0 255.255.255.0 is directly connected, %s' % nameif
            run = self.corre_archivos({'a.txt': cap('FW1', (VER, version_asa('JAD2101AAAA')), ('show nameif', nombres), ('show interface ip brief', breve), ('show route', rutas))})
            self.assertEqual([str(i['prefix_len']) for i in run.tables['interfaces'] if i['ipv4']], ['24'], nameif)


# =============================================================================
# ARCHIVOS
# =============================================================================

W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'


def word(filas):
    """Un .docx con una tabla; una celda es su texto o (texto, propiedades)."""
    def celda(c):
        texto, prop = c if isinstance(c, tuple) else (c, '')
        return '<w:tc><w:tcPr>%s</w:tcPr><w:p><w:r><w:t>%s</w:t></w:r></w:p></w:tc>' % (prop, texto)
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        z.writestr('word/document.xml', '<?xml version="1.0"?><w:document xmlns:w="%s"><w:body><w:tbl>%s</w:tbl></w:body></w:document>'
                   % (W, ''.join('<w:tr>%s</w:tr>' % ''.join(celda(c) for c in f) for f in filas)))
    return b.getvalue()


class TestArchivos(_Equipos):
    def test_la_copia_de_uno_que_no_se_leyo(self):
        """D-72: el .csv se omite y su copia .txt se lee, en cualquier orden. Las copias de uno leído siguen sin leerse dos veces."""
        texto = sw(A, rc('10.94.1.2', *NTP))
        for nombres, estados in ((('a.csv', 'b.txt'), ['skipped_unsupported', 'parsed']), (('a.txt', 'b.csv'), ['parsed', 'skipped_duplicate']),
                                 (('a.csv', 'b.txt', 'c.txt'), ['skipped_unsupported', 'parsed', 'skipped_duplicate']),
                                 (('a.csv', 'b.csv'), ['skipped_unsupported'] * 2)):
            run = self.corre_archivos(dict((n, texto) for n in nombres))
            self.assertEqual([f['status'] for f in run.tables['files']], estados, nombres)
            self.assertEqual(len(run.devices), int('parsed' in estados))
            for f in run.tables['files']:
                if f['status'] == 'skipped_duplicate':
                    self.assertIn('Same content as %s ' % nombres[estados.index('parsed')], f['message'])

    def test_la_copia_de_uno_que_fallo_a_medias(self):
        """Con un equipo ya leído cuando el archivo falló, su copia volvería a sumarlo."""
        original = corrida.FileProcessor.process

        def falla(fp):
            original(fp)
            raise ValueError
        with mock.patch.object(corrida.FileProcessor, 'process', falla):
            run = self.corre_archivos({'a.txt': sw(A), 'b.txt': sw(A)})
        self.assertEqual([f['status'] for f in run.tables['files']], ['error', 'skipped_duplicate'])

    def test_un_guion_repetido_se_lee_una_vez(self):
        """Un archivo que se lee después, en modo script, también cuenta como leído."""
        guion = 'show version\n%s\nshow running-config\n%s\n' % (version_ios(A), config_ios('10.94.1.2', *NTP))
        run = self.corre_archivos({'sw1.txt': guion, 'sw2.txt': guion})
        self.assertEqual([f['status'] for f in run.tables['files']], ['parsed', 'skipped_duplicate'])

    ENCABEZADO = ['Device', 'Initiator IP', 'Responder IP', 'Destination Port / ICMP Code', 'Action']
    FILA = ['lab-ftd-01', '10.94.1.2', '10.94.1.9', '443 (https) / tcp', 'Allow']

    def test_celdas_combinadas_en_word(self):
        """Una fila de eventos con celdas combinadas no se puede leer: se avisa y cuenta como perdida, igual que en un CSV."""
        ancho = [('10.94.1.3', '<w:gridSpan w:val="2"/>')] + self.FILA[2:]
        alto = [('', '<w:vMerge/>')] + self.FILA[1:]
        for malas in ([ancho], [alto], [ancho, alto, ancho]):
            for filas in ([self.ENCABEZADO, self.FILA] + malas, [self.ENCABEZADO] + malas + [self.FILA]):
                run = self.corre_archivos({'eventos.docx': word(filas)})
                self.assertEqual((run.fmc_lost_rows, sum(f['connections'] for f in run.tables['flows'])), (len(malas), 1))
                self.assertIn('%d row(s) of an FMC event table skipped' % len(malas), ' '.join(self.avisos(run)))
                self.assertIn('%d row(s) of the FMC event tables skipped' % len(malas), run.tables['files'][0]['message'])
        run = self.corre_archivos({'eventos.docx': word([self.ENCABEZADO, self.FILA, self.FILA])})
        self.assertEqual((run.fmc_lost_rows, self.avisos(run)), (0, []))


if __name__ == '__main__':
    unittest.main()
