# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (rc1): lo que llega y no se puede leer se dice. Eco de un comando que no cabe en la terminal (R05-1), texto
sin comando y equipos con algo delante del prompt (R05-2, R05-3, R01-2), 'do show running-config' (R05-4), nombres con puntos
(R05-6) y el prompt del modo seguro de MikroTik. Solo muestras sintéticas."""

import contextlib
import io
import os

from tests.netcap.test_c13 import _Equipos
from tests.netcap.test_v150 import N

FILTRO = N.RUNNING_CONFIG_FILTER
PROPIO = 'show running-config | exclude password|passwd|secret|key|community|orangeriver'
VERSION = ('Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)',
           '%s uptime is 5 weeks, 1 day', 'cisco WS-C2960X-48TS-L (APM86XXX) processor with 524288K bytes of memory.',
           'Processor board ID FOC0000X0AA', 'Configuration register is 0xF')
BREVE = ['Interface              IP-Address      OK? Method Status                Protocol',
         'Vlan1                  10.20.1.1       YES NVRAM  up                    up',
         'GigabitEthernet1/0/1   unassigned      YES unset  up                    up']
CORTE = 'the command does not fit in the terminal and part of it is not in the capture; its output (lines %d-%d) was %s.'


def version(host):
    return [x.replace('%s', host) for x in VERSION]


def config(host, extra=()):
    """Una configuración de IOS, ya sin las líneas que quita el filtro."""
    return ['Building configuration...', '', 'Current configuration : 900 bytes', '!', 'version 15.2', 'hostname ' + host, '!',
            'no aaa new-model', '!', 'interface Vlan1', ' ip address 10.20.1.1 255.255.255.0', '!'] + list(extra) + [
                'line vty 0 4', ' transport input telnet', '!', 'end', '']


def eco(prompt, cmd, modo, ancho=80):
    """Como dibuja IOS un comando más largo que la línea: al llegar al margen corre el texto 10 columnas y pone '$' tras el
    prompt. modo 'crudo': el registro guarda los retrocesos; 'pantalla': lo que queda a la vista, y se copia."""
    cabe, ve, corrido, out = ancho - len(prompt) - 2, 0, 0, prompt
    for i, c in enumerate(cmd):
        out, ve = out + c, ve + 1
        if ve >= cabe and i + 1 < len(cmd):
            corrido += 10
            cola = '$' + cmd[corrido + 1:i + 1]
            out += '\x08' * ve + cola + ' ' * (ve - len(cola)) + '\x08' * (ve - len(cola))
            ve = len(cola)
    if modo == 'crudo':
        return out
    en, linea = 0, []
    for c in out:
        if c == '\x08':
            en -= 1
        else:
            linea[en:en + 1] = [c]
            en += 1
    return ''.join(linea).rstrip()


class _Cuenta(object):
    ansi_removed = pager_removed = timestamps_removed = 0


class _Leer(_Equipos):

    def mira(self, lineas, nombre='captura.txt'):
        """(equipos, avisos del archivo, código)"""
        salen, avisos = self.ver(lineas, nombre)
        return salen, self.sin_marca(avisos), self.corrida.exit_code

    def cobertura(self, equipo, regla):
        return next((c['evaluated'], c['reason']) for c in self.filas['checks_coverage']
                    if c['device_id'] == equipo and c['check'] == regla)

    def reglas(self, equipo):
        return sorted(set(f['check'] for f in self.filas['findings'] if f['device_id'] == equipo))


class TestEcoCortado(_Leer):

    def sesion(self, linea, salida, host='sw-a', antes=True):
        p = host + '#'
        return ([p + 'show version'] + version(host) if antes else []) + [linea] + salida + [
            p + 'show ip interface brief'] + BREVE + [p]

    def test_filtro_recomendado(self):
        """Copiado de la pantalla o con retrocesos, tras otro comando, tras un Enter y al principio: igual que el eco entero."""
        for host in ('sw-a', 'MX-PLANTA-CORE-01', 'MX-GDL-PLANTA-NORTE-SW-01'):
            p, key = host + '#', host.lower()
            _s, avisos, codigo = self.mira(self.sesion(p + FILTRO, config(host), host))
            sano = self.reglas(key), self.cobertura(key, 'MG-04'), self.cobertura(key, 'MG-05')
            self.assertEqual((avisos, codigo, sano[1]), ([], 0, ('no', 'line excluded by the capture filter')))
            self.assertIn('MG-06', sano[0])
            for modo in ('crudo', 'pantalla'):
                linea = eco(p, FILTRO, modo)
                self.assertIn('#$', N.clean_line(linea, _Cuenta)[0])
                self.assertNotIn(FILTRO, linea)
                for caso, lineas in (('comando', self.sesion(linea, config(host), host)),
                                     ('primero', self.sesion(linea, config(host), host, antes=False)),
                                     ('enter', [p] + self.sesion(linea, config(host), host, antes=False))):
                    with self.subTest(host=host, modo=modo, caso=caso):
                        salen, avisos, codigo = self.mira(lineas)
                        self.assertIn(FILTRO, salen[key])
                        self.assertEqual((avisos, codigo), ([], 0))
                        self.assertEqual((self.reglas(key), self.cobertura(key, 'MG-04'), self.cobertura(key, 'MG-05')), sano)

    def test_filtro_recomendado_con_ctrl_a(self):
        """Si se vuelve al principio antes de Enter, el '$' queda al final."""
        salen, avisos, _c = self.mira(self.sesion('sw-a#' + FILTRO[:72] + '$', config('sw-a')))
        self.assertEqual((avisos, FILTRO in salen['sw-a'], self.cobertura('sw-a', 'MG-04')),
                         ([], True, ('no', 'line excluded by the capture filter')))

    def test_otras_marcas(self):
        """ASA ('fw# $...'), NX-OS (el filtro de 167 letras) y el CLISH del FTD ('> $...')."""
        asa = [': Saved', '', ':', 'ASA Version 9.12(4)', '!', 'hostname fw-a', '!', 'interface GigabitEthernet1/1', ' nameif outside',
               ' security-level 0', ' ip address 203.0.113.5 255.255.255.0', '!', ': end']
        nxos = ['', '!Command: show running-config', '!Time: Fri Dec  4 10:43:03 2026', '', 'version 9.3(5) Bios:version 07.67',
                'hostname nx-a', 'feature telnet', '', 'interface mgmt0', '  ip address 10.8.0.1/24', 'line vty']
        ftd = [x.replace('ASA Version 9.12(4)', 'NGFW Version 7.0.1').replace('fw-a', 'ftd-a') for x in asa]
        for host, p, cmd, salida in (('fw-a', 'fw-a# ', FILTRO, asa), ('nx-a', 'nx-a# ', N.RUNNING_CONFIG_FILTER_NXOS, nxos),
                                     ('ftd-a', '> ', FILTRO, ftd)):
            for modo in ('crudo', 'pantalla'):
                with self.subTest(host=host, modo=modo):
                    antes = ['> show version', '---[ ftd-a ]---', 'Model : Cisco Firepower 1010 Threat Defense (78) Version 7.0.1'] \
                        if host == 'ftd-a' else [p + 'show clock', '10:43:03.120 UTC Fri Dec 4 2026']
                    salen, avisos, _codigo = self.mira(antes + [eco(p, cmd, modo)] + salida + [p.strip()])
                    self.assertEqual((list(salen), avisos), ([host], []))
                    self.assertIn(cmd, salen[host])

    def test_otro_equipo_sin_exit(self):
        """El eco cortado es de otro equipo: su configuración no se le suma al primero."""
        salen, avisos, _codigo = self.mira(['sw-a#show ip interface brief'] + BREVE + [eco('sw-b#', FILTRO, 'pantalla')] +
                                           config('sw-b') + ['sw-b#'])
        self.assertEqual((salen, avisos), ({'sw-a': ['show ip interface brief'], 'sw-b': [FILTRO]}, []))
        salen, avisos, _codigo = self.mira(['sw-a#show ip interface brief'] + BREVE + [eco('sw-b#', PROPIO, 'pantalla')] +
                                           config('sw-b') + ['sw-b#'])
        self.assertEqual((salen, len(avisos)), ({'sw-a': ['show ip interface brief'],
                                                 'sw-b': ['show running-config | (filter cut on the screen)']}, 1))

    def test_es_el_primer_prompt(self):
        """Un archivo que empieza con un eco cortado tiene prompt: no se separa como los que no lo tienen (D-64)."""
        resto = config('sw-a') + ['show clock', '10:43:03.120 UTC Fri Dec 4 2026']
        self.assertEqual(self.mira([eco('sw-a#', FILTRO, 'pantalla')] + resto), self.mira(['sw-a#' + FILTRO] + resto))

    def test_comando_que_no_se_sabe(self):
        """Un filtro propio: la configuración es una parte, con aviso y qué hacer. La última línea, con Ctrl-A antes de Enter."""
        for linea in (eco('sw-a#', PROPIO, 'pantalla'), eco('sw-a#', PROPIO, 'crudo'), 'sw-a#' + PROPIO[:72] + '$'):
            with self.subTest(linea=linea):
                salen, avisos, codigo = self.mira(self.sesion(linea, config('sw-a')))
                self.assertEqual((len(avisos), codigo), (1, 2))
                self.assertIn('captura.txt: line 7: ' + CORTE % (8, 24, 'read as a part of the configuration'), avisos[0])
                self.assertIn('Run "terminal width 511" first', avisos[0])
                self.assertIn('show running-config | (filter cut on the screen)', salen['sw-a'])
                self.assertIn('MG-01', self.reglas('sw-a'))
                self.assertEqual(self.cobertura('sw-a', 'MG-04')[0], 'no')
                self.assertNotIn('orangeriver', str(self.filas))

    def test_salida_que_no_es_la_configuracion_entera(self):
        """El final es el del filtro recomendado, pero la salida no trae el nombre: era una sección, y no se da por entera."""
        cmd = 'show running-config interface Vlan1 |' + FILTRO.split('|', 1)[1]
        salida = ['Building configuration...', '', 'Current configuration : 90 bytes', '!', 'interface Vlan1', ' no ip address', 'end']
        _s, avisos, codigo = self.mira(self.sesion(eco('sw-a#', cmd, 'pantalla'), salida))
        self.assertEqual((len(avisos), codigo, self.cobertura('sw-a', 'MG-05')[0]), (1, 2, 'no'))
        cmd = 'show interfaces description | include ' + '|'.join('Gi1/0/%d' % i for i in range(1, 13))
        _s, avisos, codigo = self.mira(self.sesion(eco('sw-a#', cmd, 'pantalla'), ['Gi1/0/1   up   up   Servidor']))
        self.assertIn(CORTE % (8, 8, 'not read'), avisos[0])
        self.assertEqual(codigo, 2)

    def test_en_modo_configuracion(self):
        """Un comando de configuración cortado no publica su trozo, que puede ser el de una clave, ni avisa que no se leyó."""
        clave = 'Zx7kQm41pT'
        linea = eco('sw-a(config)#', 'username operador privilege 15 secret 0 %s%s' % (clave * 3, 'zz'), 'pantalla')
        self.assertIn('#$', linea)
        _s, avisos, _c = self.mira(['sw-a#show version'] + version('sw-a') + ['sw-a#configure terminal', linea, 'sw-a(config)#end', 'sw-a#'])
        self.assertEqual(len(avisos), 1)
        self.assertIn('change the device', avisos[0])
        self.assertNotIn(clave, str(self.filas))

    def test_sin_cortar(self):
        """Un '$' que es de un filtro, y una línea corta que solo se parece a un prompt."""
        for cmd in ('show running-config | include ^interface$', 'show running-config | exclude ^!$'):
            salen, avisos, _c = self.mira(self.sesion('sw-a#' + cmd, config('sw-a')))
            self.assertEqual((avisos, cmd in salen['sw-a']), ([], True))
        salen, avisos, _c = self.mira(['sw-a#show ip interface brief'] + BREVE + ['Clave#$ de colores', 'sw-a#'])
        self.assertEqual((salen, avisos), ({'sw-a': ['show ip interface brief']}, []))


class TestTextoSinComando(_Leer):

    SEGUNDO = ['sw-b#show version'] + version('sw-b') + ['sw-b#show ip interface brief'] + BREVE + ['sw-b#']

    def aviso(self, lineas, desde, hasta, texto):
        salen, avisos, codigo = self.mira(lineas)
        self.assertEqual((len(avisos), codigo), (1, 2), avisos)
        self.assertIn('File captura.txt: lines %d-%d not read: %s' % (desde, hasta, texto), avisos[0])
        self.assertIn('Paste each command with the device prompt', self.filas['files'][0]['message'])
        return salen

    def test_segundo_equipo_con_algo_delante(self):
        """Tras el prompt del primero, tras su 'exit' o tras la salida de un comando: nada de eso es del primero."""
        primero = ['sw-a#show ip interface brief'] + BREVE
        for pre in ('[10:43:03] ', '10:43:03 ', '2026-12-04 10:43:03 ', '  ', '\t', '[sw-b] ', 'consola1: '):
            for fin in (['sw-a#'], ['sw-a#exit'], []):
                with self.subTest(pre=pre, fin=fin):
                    n = len(primero + fin)
                    salen = self.aviso(primero + fin + [pre + x for x in self.SEGUNDO], n + 1, n + len(self.SEGUNDO),
                                       'nothing says which command or device')
                    self.assertEqual(salen, {'sw-a': ['show ip interface brief']})
                    self.assertEqual(len([x for x in self.filas['interfaces'] if x['device_id'] == 'sw-a']), 2)

    def test_primer_equipo_con_algo_delante(self):
        self.aviso(['[10:43:03] ' + x for x in self.SEGUNDO] + ['sw-a#show ip interface brief'] + BREVE + ['sw-a#'],
                   1, len(self.SEGUNDO), 'text before the first command')

    def test_tras_un_salto(self):
        self.aviso(['sw-a#show version'] + version('sw-a') + ['sw-a#ssh sw-b'] + ['[10:43:03] ' + x for x in self.SEGUNDO], 8, 18,
                   'nothing says which command or device')

    def test_segundo_equipo_sin_prompts(self):
        for fin in ('sw-a#', 'sw-a#exit'):
            with self.subTest(fin=fin):
                self.aviso(['sw-a#show ip interface brief'] + BREVE + [fin] + version('sw-b') + BREVE, 6, 13, 'nothing says which')

    def test_antes_del_primer_prompt(self):
        """Media configuración, una tabla con o sin su encabezado, y rutas: la terminal ya no guardaba la línea del comando."""
        for antes in (config('sw-a')[-7:], BREVE, BREVE[1:],
                      ['  10    0011.aabb.cc01    DYNAMIC     Gi1/0/1', '  10    0011.aabb.cc02    DYNAMIC     Gi1/0/2'],
                      ['C        10.1.1.0/24 is directly connected, Vlan10', 'L        10.1.1.1/32 is directly connected, Vlan10'],
                      ['10.9.0.1          1   FULL/DR         00:00:35    10.1.1.2        Vlan10',
                       '10.9.0.2          1   FULL/BDR        00:00:31    10.1.1.3        Vlan10'],
                      ['O        10.2.0.0/16 [110/20] via 10.1.1.2, 1d02h, Vlan1', 'O        10.3.0.0/16 [110/20] via 10.1.1.2, 1d02h, Vlan1']):
            with self.subTest(antes=antes):
                self.aviso(antes + ['sw-a#show version'] + version('sw-a') + ['sw-a#'], 1, len(antes), 'text before the first command')

    def test_banner_y_saludo(self):
        """El encabezado de PuTTY, el inicio de sesión, los banners y los mensajes de consola no son la salida de un comando."""
        putty = ['=~=~=~=~=~=~=~= PuTTY log 2026.12.04 10:40:01 =~=~=~=~=~=~=~=', 'login as: admin', "admin@10.1.1.1's password:",
                 'Last login: Fri Dec  4 10:02:11 2026 from 10.1.1.5']
        banner = ['*' * 50, '*  ACCESO RESTRINGIDO. Soporte: Telefono 55 1234 5678 ext 10  *',
                  '   service personnel only; username and password are logged', '*' * 50, '']
        consola = ['*Dec  4 10:43:0%d: %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to up' % i for i in (3, 4)] + [
            'User Access Verification', 'Username: admin', 'Password:']
        pfsense = ['*** Welcome to pfSense 2.7.0-RELEASE (amd64) on fw ***', ' WAN (wan)       -> igb0       -> v4/DHCP4: 192.0.2.5/24',
                   ' LAN (lan)       -> igb1       -> v4: 192.168.1.1/24', ' 0) Logout (SSH only)                  9) pfTop']
        ftd = ['Copyright 2004-2021, Cisco and/or its affiliates. All rights reserved.', 'Cisco Fire Linux OS v7.0.1 (build 42)',
               'Cisco Firepower 1010 Threat Defense v7.0.1 (build 84)']
        for ruido in (putty, banner, putty + banner, consola, pfsense, ftd):
            for sale in ('sw-a#', 'sw-a#exit'):
                with self.subTest(ruido=ruido[0], sale=sale):
                    salen, avisos, codigo = self.mira(ruido + ['sw-a#show version'] + version('sw-a') + [sale] + ruido + self.SEGUNDO)
                    self.assertEqual((sorted(salen), avisos, codigo), (['sw-a', 'sw-b'], [], 0))

    # Un nombre, '>' o '#' y algo que empieza como un comando: es texto de quien configuró el equipo
    TEXTOS = ('SW-CORE->CAT-9300-02', 'GDL>DIR-GENERAL', 'SW1-->SH-PISO2', 'GDL#SYSTEM 3', 'SW-B>CAT 9300', 'GDL>DIR GENERAL')

    def igual(self, cmd, salida, tabla):
        """La salida con cada texto en su línea '@' da lo mismo que con uno sin '>' ni '#', sin aviso."""
        def filas(texto):
            _s, avisos, codigo = self.mira(['sw-a#show version'] + version('sw-a') + ['sw-a#' + cmd] +
                                           [x.replace('@', texto) for x in salida] + ['sw-a#show ip interface brief'] + BREVE + ['sw-a#'])
            self.assertEqual((avisos, codigo), ([], 0))
            return len(self.filas[tabla]), [(c['command'], c['line_end'], c['records']) for c in self.filas['commands']]
        sano = filas('CORE')
        for texto in self.TEXTOS:
            with self.subTest(cmd=cmd, texto=texto):
                self.assertEqual(filas(texto), sano)

    def test_descripciones_y_vecinos_con_un_prompt(self):
        ifaz = []
        for i in (1, 2, 3):
            ifaz += ['GigabitEthernet1/0/%d is up, line protocol is up (connected)' % i,
                     '  Hardware is Gigabit Ethernet, address is 0011.2233.440%d (bia 0011.2233.440%d)' % (i, i), '  Description: @',
                     '  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,', '     5 minute input rate 0 bits/sec, 0 packets/sec']
        self.igual('show interfaces', ifaz, 'interfaces')
        self.igual('show interfaces description', ['Interface                      Status         Protocol Description'] + [
            'Gi1/0/%d                        up             up       @' % i for i in (1, 2, 3)], 'interfaces')
        lldp = []
        for i in (1, 2):
            lldp += ['------------------------------------------------', 'Local Intf: Gi1/0/%d' % i, 'Chassis id: 0011.2233.550%d' % i,
                     'Port id: Gi0/%d' % i, 'Port Description: @', 'System Name: sw-v%d' % i, '', 'System Description: ', '@', '',
                     'Time remaining: 96 seconds', 'System Capabilities: B,R', 'Enabled Capabilities: B', 'Management Addresses:',
                     '    IP: 10.20.1.%d' % i, '']
        self.igual('show lldp neighbors detail', [x if x != '@' else '  @' for x in lldp], 'neighbors')

        self.igual('show interfaces | include Description', ['  Description: @', '  Description: SRV-A', '  Description: SRV-B',
                                                             '  Description: SRV-C'], 'interfaces')

    def test_segundo_equipo_corto(self):
        """Lo de delante no se repite: dentro de una salida se avisa y no se quita nada; fuera, no se lee."""
        reloj, antes = '10:43:03.120 UTC Fri Dec 4 2026', ['sw-a#show ip interface brief'] + BREVE
        for otro in (['[10:43:01] sw-b#show clock'], ['[10:43:01] sw-b#show clock', reloj, '[10:43:03] sw-b#'],
                     ['  sw-b#show clock', reloj, '  sw-b#'], ['sw-b: sw-b#show ip interface brief'] + BREVE + ['sw-b: sw-b#'],
                     ['  sw-b#show running-config'] + config('sw-b') + ['  sw-b#exit'], ['  sw-b#terminal length 0', reloj],
                     ['[10:43:01] [admin@RB] > /export', '/ip address']):
            for fin in ([], ['sw-a#'], ['sw-a#exit']):
                for sigue in ([], ['sw-a#show clock', reloj, 'sw-a#']):
                    with self.subTest(otro=otro[0], fin=fin, sigue=bool(sigue)):
                        salen, avisos, codigo = self.mira(antes + fin + otro + sigue)
                        avisos = [x for x in avisos if 'Truncated block' not in x]   # el archivo termina sin prompt
                        self.assertEqual((len(avisos), codigo, salen['sw-a'][0]), (1, 2, 'show ip interface brief'), avisos)
                        if fin:
                            self.assertIn('lines %d-' % (len(antes + fin) + 1), avisos[0])
                            self.assertIn('not read', avisos[0])
                        else:
                            self.assertIn('line 5: it looks like a device prompt', avisos[0])
                            self.assertIn('lines 5-%d were read as part of the command above' % (4 + len(otro)), avisos[0])
        # Lo mismo si el comando que no se reconoció es del primer equipo
        _s, avisos, codigo = self.mira(['sw-a#show version'] + version('sw-a') + ['  sw-a#show ip interface brief'] + BREVE + ['sw-a#'])
        self.assertEqual((len(avisos), codigo), (1, 2))
        # Una descripción que es un prompt con su comando: avisa, y al equipo no le falta nada
        self.mira(['sw-a#show interfaces'] + ['GigabitEthernet1/0/1 is up, line protocol is up', '  Description: sw-b#show version',
                  '  MTU 1500 bytes', 'GigabitEthernet1/0/2 is up, line protocol is up', '  MTU 1500 bytes', 'sw-a#'])
        self.assertEqual((len(self.filas['interfaces']), self.corrida.exit_code), (2, 2))

    # equipo: (prompt, líneas de su sesión)
    SIN_ALMOHADILLA = {
        'edge-b': ('admin@edge-b:~$', ['show version', 'Version:      v2.0.9', 'HW model:     EdgeRouter 4', 'HW S/N:       AABBCCDDEEFF']),
        'vyos-b': ('vyos@vyos-b:~$', ['show version', 'Version:          VyOS 1.3.2', 'Built on:         Mon 05 Dec 2022 10:20 UTC']),
        'pf-b': ('[2.7.0-RELEASE][admin@pf-b]/root:', ['ifconfig -a', 'igb0: flags=8863<UP,BROADCAST,RUNNING> metric 0 mtu 1500',
                 '\tether 00:11:22:33:44:55', '\tinet 10.20.9.1 netmask 0xffffff00 broadcast 10.20.9.255', '\tstatus: active'])}

    def test_edgeos_vyos_y_pfsense(self):
        """Su prompt no trae '#' ni '>': antes del primer prompt, tras uno vacío, tras 'exit' y en medio de otro equipo."""
        reloj = ['sw-a#show clock', '10:43:03.120 UTC Fri Dec 4 2026', 'sw-a#']
        uno = ['sw-a#show ip interface brief'] + BREVE
        for host, (prompt, salida) in self.SIN_ALMOHADILLA.items():
            sesion = [prompt + ' ' + salida[0]] + salida[1:] + [prompt + ' ']
            for pre in ('[10:43:01] ', '  '):
                for lugar, antes in (('antes', []), ('prompt', uno + ['sw-a#']), ('exit', uno + ['sw-a#exit']), ('en medio', uno)):
                    with self.subTest(host=host, pre=pre, lugar=lugar):
                        salen, avisos, codigo = self.mira(antes + [pre + x for x in sesion] + (uno if lugar == 'antes' else []) + reloj)
                        self.assertEqual((list(salen), len(avisos), codigo), (['sw-a'], 1, 2), avisos)
                        self.assertIn('lines %d-%d not read' % (len(antes) + 1, len(antes + sesion)), avisos[0])
                        self.assertEqual(len(self.filas['interfaces']), 2)

    def test_sellos(self):
        """Los que ponen los programas de captura, con un equipo de cada forma de prompt en medio de otro."""
        for sello in ('2026-12-04T10:43:01.123Z ', '2026-12-04T10:43:01+01:00 ', '2026-12-04 10:43:01,123 ', '20261204 10:43:01 ',
                      '04/12/2026 10:43:01 ', '12/4/2026 9:43:01 PM ', '10:43:01 AM ', '10:43:01am ', 'Dec  4 10:43:01 ', 'Dec 04 10:43:01 ',
                      'Fri Dec  4 10:43:01 ', 'Dec  4 2026 10:43:01 ', '[Fri Dec  4 10:43:01.123 2026] ', '[04/12/2026 10:43:01 AM] '):
            for sesion in (self.SEGUNDO, ['[admin@RB] > /system resource print', '  version: 7.16.1 (stable)', '[admin@RB] > '],
                           ['admin@edge-b:~$ show version', 'Version:      v2.0.9', 'admin@edge-b:~$ ']):
                with self.subTest(sello=sello, prompt=sesion[0]):
                    salen, avisos, codigo = self.mira(['sw-a#show ip interface brief'] + BREVE + [sello + x for x in sesion] + ['sw-a#'])
                    self.assertEqual((list(salen), len(avisos), codigo), (['sw-a'], 1, 2), avisos)
                    self.assertIn('lines 5-%d not read' % (4 + len(sesion)), avisos[0])

    def test_salidas_con_arroba_dos_puntos_y_pesos(self):
        """IPv6, MAC, horas, URL, correos y config.xml: nada de eso es un prompt."""
        raros = ['2001:db8::1', '00:11:22:33:44:55', '10:43:01', 'https://noc@10.1.1.1:8443/$x', 'noc@sede.example: ext. 4410', 'soporte@sede:$5 show',
                 'Dec  4 10:43:01 noc@sede.example']
        lineas = ['sw-a#show version'] + version('sw-a') + ['sw-a#show interfaces']
        for i, x in enumerate(raros):
            lineas += ['GigabitEthernet1/0/%d is up, line protocol is up' % i, '  Description: ' + x, '  ' + x, '  MTU 1500 bytes']
        salen, avisos, codigo = self.mira(lineas + ['Dec  4 10:43:01 %s' % x for x in raros] + ['sw-a#'])
        self.assertEqual((avisos, codigo, len(self.filas['interfaces'])), ([], 0, len(raros)))
        p = '[2.7.0-RELEASE][admin@pf-a]/root: '
        xml = ['<?xml version="1.0"?>', '<pfsense>', '  <system>', '    <hostname>pf-a</hostname>', '    <domain>lab.example</domain>', '  </system>', '  <interfaces>',
               '    <wan>', '      <if>igb0</if>', '      <descr><![CDATA[admin@pf-b: ifconfig]]></descr>', '      <ipaddr>192.0.2.5</ipaddr>', '      <subnet>24</subnet>',
               '      <ipaddrv6>2001:db8::5</ipaddrv6>', '      <spoofmac>00:11:22:33:44:55</spoofmac>', '    </wan>', '  </interfaces>', '</pfsense>']
        salen, avisos, _c = self.mira([p + 'cat /conf/config.xml'] + xml + [p])
        self.assertEqual((list(salen), avisos, len(self.filas['interfaces'])), (['pf-a'], [], 1))

    def test_banner_con_puertos_o_con_un_prompt(self):
        """Antes del primer prompt y tras 'exit': los puertos de un aviso de entrada no son la salida de un comando."""
        for banner in (['*' * 40, '*  Uplink: Gi1/0/48 a CORE            *', '*  Backup: Gi1/0/47   VLAN 10         *', '*' * 40],
                       ['=' * 40, '|  Uplink   Gi1/0/48   CORE   |', '|  Backup   Gi1/0/47   Vlan10 |', '=' * 40],
                       ['Uplink: Gi1/0/48 a CORE', 'Backup: Gi1/0/47 a SW-B', 'Voz en Vlan10 y datos en Vlan20'],
                       ['ip addresses are recorded.', 'logging is enabled on this device.', 'Line vty access only from NOC.'],
                       ['10.20.1.1 is the management address of this switch', '10.20.1.2 is the management address of the backup'],
                       ['Aviso: GDL>DIR-GENERAL', 'NOC: GDL#SYSTEM 3', '   MTY#SH-PISO2', '   Ext. 100']):
            for sale in ('sw-a#', 'sw-a#exit'):
                with self.subTest(banner=banner[1], sale=sale):
                    salen, avisos, codigo = self.mira(banner + ['sw-a#show version'] + version('sw-a') + [sale] + banner + self.SEGUNDO)
                    self.assertEqual((sorted(salen), avisos, codigo), (['sw-a', 'sw-b'], [], 0))

    def test_lo_que_dice_el_paquete(self):
        """00_README_REVIEW.md: el texto sin comando no va en raw_sanitized/."""
        self.poner('captura.txt', BREVE + ['sw-a#show version'] + version('sw-a') + ['sw-a#'])
        salida = os.path.join(self.tmp, 'salida')
        with contextlib.redirect_stdout(io.StringIO()) as consola:
            self.assertEqual(N.main(['--input', self.entrada, '--output', salida]), 2)
        self.assertIn('Warnings: 1. Look for WARNING in local_only/run.log', consola.getvalue())
        with open(os.path.join(salida, 'export', '00_README_REVIEW.md'), encoding='utf-8') as fh:
            texto = fh.read()
        self.assertIn('text without a command is not copied', texto)


class TestNombresConPuntos(_Leer):

    def test_no_es_un_dominio(self):
        for nombre, clave in (('MX.GDL.SW01', 'mx.gdl.sw01'), ('pl1.norte.core-2', 'pl1.norte.core-2'), ('PL1.SW01', 'pl1.sw01'),
                              ('sw1.lab.example', 'sw1'), ('sw1.empresa.com.mx', 'sw1'), ('sw1.local', 'sw1'),
                              ('10.1.1.1', '10.1.1.1'), ('sw1', 'sw1')):
            self.assertEqual(N.host_key(nombre), clave)

    def test_dos_equipos(self):
        lineas = []
        for n in ('MX.GDL.SW01', 'MX.GDL.SW02'):
            lineas += [n + '#show running-config'] + config(n) + [n + '#exit']
        salen, avisos, _c = self.mira(lineas)
        self.assertEqual((sorted(salen), avisos), (['mx.gdl.sw01', 'mx.gdl.sw02'], []))
        self.assertEqual((N.same_host('pl1.sw01', 'pl1.sw02'), N.same_host('ftd-a.lab', 'ftd-a')), (False, True))


class TestDoShow(_Leer):

    def sesion(self, cmd, cuerpo):
        p = 'sw-a(config)#' if cmd.startswith('do ') else 'sw-a#'
        return ['sw-a#show version'] + version('sw-a') + [p + cmd] + cuerpo + [p + 'end', 'sw-a#']

    def test_configuracion_entera(self):
        """'do show running-config' es la misma configuración que sin 'do', también con el filtro recomendado."""
        for cmd in ('show running-config', 'show run', FILTRO):
            self.mira(self.sesion(cmd, config('sw-a')))
            sano = self.reglas('sw-a'), [self.cobertura('sw-a', x) for x in ('MG-02', 'MG-04', 'MG-05', 'MG-06')]
            self.assertIn('MG-06', sano[0])
            _s, avisos, codigo = self.mira(self.sesion('do ' + cmd, config('sw-a')))
            self.assertEqual((avisos, codigo), ([], 0))
            self.assertEqual((self.reglas('sw-a'), [self.cobertura('sw-a', x) for x in ('MG-02', 'MG-04', 'MG-05', 'MG-06')]), sano)

    def test_otro_filtro_sigue_siendo_una_parte(self):
        """El patrón de otro filtro no se conserva: no se sabe qué quitó."""
        salen, _a, _c = self.mira(self.sesion('do show running-config | exclude snmp', config('sw-a')))
        self.assertIn('do show running-config | exclude <filter omitted>', salen['sw-a'])
        self.assertEqual(self.cobertura('sw-a', 'MG-04')[0], 'no')
        self.assertNotIn('MG-06', self.reglas('sw-a'))
        self.mira(self.sesion('do show running-config interface Vlan1', config('sw-a')))
        self.assertEqual(self.cobertura('sw-a', 'MG-04')[0], 'no')


class TestModoSeguro(_Leer):

    CLAVE = 'Zx7kQm41pTq'
    PPP = ['Flags: X - disabled', ' #   NAME       SERVICE CALLER-ID    PASSWORD        PROFILE',
           ' 0   juan       pppoe                Zx7kQm41pTq     default']

    def test_prompt(self):
        antes = ['[admin@RB] > /system resource print', '  version: 7.16.1 (stable)', '  platform: MikroTik']
        for linea, cmd in (('[admin@RB] <SAFE> /ppp secret print', '/ppp secret print'), ('[admin@RB] /ppp secret<SAFE> print', '/ppp secret print'),
                           ('[admin@RB] /ppp/secret<SAFE> print', '/ppp/secret print'), ('[admin@RB] <SAFE> /ppp secret> print', '/ppp secret print'),
                           ('[admin@RB] /ppp secret> print', '/ppp secret print'), ('[admin@RB] > /ppp secret print', '/ppp secret print'),
                           ('[admin@RB] <SAFE> /ppp secret print where limit>1', '/ppp secret print where limit>1')):
            with self.subTest(linea=linea):
                self.poner('captura.txt', antes + [linea] + self.PPP + ['[admin@RB] <SAFE> /ip route print', '[admin@RB] <SAFE>'])
                run = self.correr(True)
                self.assertEqual([c['command'] for c in run.tables['commands']], ['/system resource print', cmd, '/ip route print'])
                self.assertEqual(self.archivos_con(run, self.CLAVE), [])

    def archivos_con(self, run, valor):
        out = []
        for base, _d, nombres in os.walk(os.path.join(run.opts.output, 'export')):
            for n in nombres:
                with open(os.path.join(base, n), 'rb') as fh:
                    if valor.encode() in fh.read():
                        out.append(n)
        return out
