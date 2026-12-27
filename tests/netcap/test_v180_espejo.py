# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (180-H, R-11): origen caído o ausente de una sesión SPAN (L2-02) y destino con mucho menos tráfico que
sus orígenes (L2-03). Solo muestras sintéticas."""

import itertools
import os
import unittest

from tests.netcap.test_v150 import N, _Corrida
from tests.netcap.test_v180_span import puertos, sesion

SW, NX, FW, DELL = 'lab-sw-94', 'lab-nx-94', 'lab-fw-94', 'lab-dell-94'
SI = ('yes', 'evaluated')
LUN, MIE = '10:00:00 UTC Mon Nov 23 2026', '10:00:00 UTC Wed Nov 25 2026'
SIN_SPAN = 'no complete show monitor session output or running configuration in the capture'
PLATAFORMA = 'only IOS, IOS-XE, NX-OS, Dell and Hirschmann'
SESION = 'no complete show monitor session output as recent as the configuration'
CAPTURAS = 'the captures of the device disagree on the mirror session or on the status of its ports'
ORIGENES = 'the sources of the mirror sessions are not ports'
INTERFAZ = 'no interface status in the capture'
PUERTO = 'the interface output does not tell the status of every source port'
ALCANCE = 'only local mirror sessions with ports as sources and no VLAN filter are compared'
TASAS = 'the rates of the ports of the mirror session are missing or not from the same command and interval'
LENTO = ' A destination slower than its sources also explains it.'


def span(*sesiones, cmd='show monitor session all'):
    return ['%s#%s' % (SW, cmd)] + [x for s in sesiones for x in s + ['']]


def una(origen, sentido='Both', destino='Gi1/0/24', num='1', tipo='Local Session'):
    return sesion(*puertos(origen, sentido, destino), num=num, tipo=tipo)


def estado(cmd='show interfaces status', **estados):
    """show interfaces status: Gi1_0_1='connected'."""
    return (['%s#%s' % (SW, cmd), '', 'Port      Name               Status       Vlan       Duplex  Speed Type'] +
            ['%-9s %-18s %-12s 1          a-full a-1000 10/100/1000BaseTX' % (p.replace('_', '/'), '', e)
             for p, e in estados.items()])


def interfaces(cmd='show interfaces', cada='5 minute', **ps):
    """show interfaces: GigabitEthernet1_0_1=(estado, entrada, salida)."""
    out = ['%s#%s' % (SW, cmd)]
    for p, (e, entrada, salida) in ps.items():
        out += ['%s is %s' % (p.replace('_', '/'), e), '  Hardware is Gigabit Ethernet, address is 0011.2233.4455',
                '  %s input rate %s bits/sec, 10 packets/sec' % (cada, entrada),
                '  %s output rate %s bits/sec, 10 packets/sec' % (cada, salida), '     1000 packets input, 1000 bytes']
    return out


def config(*lineas, sello=None, cmd='show running-config', fin=('end',)):
    return (['%s#%s' % (SW, cmd), 'Building configuration...', '', 'Current configuration : 900 bytes', '!'] +
            (['! Last configuration change at %s by admin' % sello] if sello else []) +
            ['version 15.2', '!', 'hostname %s' % SW, '!', 'interface Vlan1', ' ip address 10.94.0.5 255.255.255.0', '!'] +
            list(lineas) + list(fin))


ARRIBA = 'up, line protocol is up (connected)'
G1, G2, G3, G24 = ('GigabitEthernet1_0_%d' % i for i in (1, 2, 3, 24))
MON1 = ('monitor session 1 source interface Gi1/0/1', 'monitor session 1 destination interface Gi1/0/24')


class _Espejo(_Corrida):
    n = 0
    check = ''

    def ver(self, *archivos, did=SW):
        """(cobertura, [(severidad, objeto, texto)]), igual con los archivos en todos los órdenes."""
        out = []
        for orden in itertools.permutations(archivos):
            self.n += 1
            self.run_ = self.corrida(dict(('c%d.txt' % i, x + ['%s#' % did]) for i, x in enumerate(orden)), 'in%d' % self.n)
            self.items = self.hallazgos(self.run_, did, self.check)
            out.append((self.cobertura(self.run_, did, self.check),
                        [(f['severity'], f['object'], f['description']) for f in self.items]))
        for x in out[1:]:
            self.assertEqual(x, out[0])
        return out[0]

    def crudo(self, texto):
        """Cobertura con un solo archivo, sin salto de línea al final."""
        self.n += 1
        d = os.path.join(self.work, 'crudo%d' % self.n)
        os.makedirs(d)
        with open(os.path.join(d, 'a.txt'), 'w', encoding='utf-8', newline='') as fh:
            fh.write(texto)
        run = N.run_pipeline(N.Options([d], d + '_out', quiet=True, run_time=N.SELFTEST_RUN_TIME))
        return self.cobertura(run, SW, self.check)

    def hay(self, severidad, texto, *archivos, did=SW):
        cob, items = self.ver(*archivos, did=did)
        self.assertEqual((cob, [(i[0], i[2]) for i in items]), (SI, [(severidad, texto)]))

    def bien(self, *archivos, did=SW):
        self.assertEqual(self.ver(*archivos, did=did), (SI, []))

    def no_evaluada(self, motivo, *archivos, did=SW):
        self.assertEqual(self.ver(*archivos, did=did), (('no', motivo), []))


class TestOrigen(_Espejo):
    check = 'L2-02'

    def test_no_existe(self):
        self.assertEqual(N.CHECKS['L2-02'][0], 'Mirror session source missing or down')
        self.hay('medium', 'Mirror session 1 has 2 source ports: 1 not in the interface output (Gi1/0/9).',
                 span(una('Gi1/0/1,Gi1/0/9')) + estado(Gi1_0_1='connected'))
        self.assertEqual([(f['object'], f['confidence'], f['evidence_ref']) for f in self.items],
                         [('monitor session 1', 'confirmed by output', 'c0.txt:2;c0.txt:11-14')])
        self.hay('medium', 'Mirror session 1 has 1 source port: 1 not in the interface output (Gi1/0/9); none of its sources '
                 'is up.', span(una('Gi1/0/9')) + interfaces(**{G1: (ARRIBA, 0, 0)}))
        self.hay('medium', 'Mirror session 1 has 1 source port: 1 not in the interface output (Gi1/1/1 [Te1/1/1, in the same '
                 'position, is up]); none of its sources is up.', span(una('Gi1/1/1')) + estado(Te1_1_1='connected'))

    def test_no_existe_solo_con_la_salida_entera(self):
        s = span(una('Gi1/0/1,Gi1/0/9'))
        uno = estado(Gi1_0_1='connected', Gi1_0_2='connected')
        for cmd in ('show interfaces status | include Gi1/0/1', 'show interfaces status | exclude notconnect'):
            self.no_evaluada(PUERTO, s + estado(cmd, Gi1_0_1='connected'))
        self.no_evaluada(PUERTO, s + interfaces('show interfaces GigabitEthernet1/0/1', **{G1: (ARRIBA, 0, 0)}))
        self.no_evaluada(PUERTO, s + uno + [' --More-- '])
        self.no_evaluada(PUERTO, s + uno + [' --More-- ', 'Connection closed by foreign host.'])
        self.no_evaluada(PUERTO, s + uno + ['Connection closed by foreign host.'])
        self.no_evaluada(PUERTO, s + interfaces(**{G1: (ARRIBA, 0, 0)}) + ['Serial0/0/0 is standby mode, line protocol is down'])
        self.no_evaluada(PUERTO, s + interfaces(**{G1: (ARRIBA, 0, 0)}) + [' --More-- '])
        falta = 'Mirror session 1 has 2 source ports: 1 not in the interface output (Gi1/0/9).'
        self.hay('medium', falta, s + uno[:-1] + [' --More-- '] + uno[-1:])
        self.hay('medium', falta, s + uno + uno[2:3] + uno[-1:])   # el encabezado puede repetirse
        self.hay('medium', falta, s + estado('show interface status | no-more', Gi1_0_1='connected'))
        self.hay('medium', falta, s + interfaces(**{G1: (ARRIBA, 0, 0)}) + [' --More-- ', '     0 output errors, 0 collisions'])

    def test_captura_truncada(self):
        s = span(una('Gi1/0/1,Gi1/0/9')) + estado(Gi1_0_1='connected', Gi1_0_2='connected')
        self.assertEqual(self.crudo('\n'.join(s)), ('no', PUERTO))
        self.assertEqual(self.crudo('\n'.join(s + [SW + '#'])), SI)

    def test_salida_interrumpida(self):
        """Una interrupción o una línea que no se entiende: la salida no está entera (validación 1)."""
        s, uno = span(una('Gi1/0/1-2')), estado(Gi1_0_1='connected')
        largo = interfaces(**{G1: (ARRIBA, 0, 0)})
        falta = 'Mirror session 1 has 2 source ports: 1 not in the interface output (Gi1/0/2).'
        self.hay('medium', falta, s + uno)
        self.hay('medium', falta, s + largo)
        fila = 'Gi1/0/3                      '
        for otra in ('^C', '% Interrupted', 'Gi1/0/2   Enlace', fila + 'notc', fila + 'connected', fila + 'connected    1      a-fu',
                     uno[-1] + '^C'):
            self.no_evaluada(PUERTO, s + uno + [otra])
        for otra in ('^C', '% Interrupted', '     1000 packets out^C', 'GigabitEther', 'Connection closed by foreign host.'):
            self.no_evaluada(PUERTO, s + largo + [otra])

    def test_puerto_que_la_salida_no_lista(self):
        """show interfaces status no trae Vlan1 ni sup-eth0: no se dice que no existan."""
        for p in ('Vl1', 'sup-eth0', 'Gi1/0/1.10', 'Xyz1/0/1'):
            self.no_evaluada(PUERTO, span(una(p)) + estado(Gi1_0_1='connected'))

    def test_misma_posicion_otra_velocidad(self):
        s = span(una('Gi1/1/1,Gi1/0/2'))
        self.hay('medium', 'Mirror session 1 has 2 source ports: 1 down (Gi1/1/1 [Te1/1/1, in the same position, is up]).',
                 s + estado(Gi1_1_1='notconnect', Te1_1_1='connected', Gi1_0_2='connected'))
        solo = 'Mirror session 1 has 2 source ports: 1 down (Gi1/1/1).'
        for otro in ('Te1_1_1', 'Te1_1_2', 'Ap1_1_1', 'Po1'):   # caído, otra posición, interno del equipo, port-channel
            self.hay('low', solo, s + estado(Gi1_1_1='notconnect', Gi1_0_2='connected',
                                             **{otro: 'notconnect' if otro == 'Te1_1_1' else 'connected'}))
        self.bien(s + estado(Gi1_1_1='connected', Te1_1_1='connected', Gi1_0_2='connected'))

    def test_todos_caidos(self):
        s = span(una('Gi1/0/1-2'))
        texto = 'Mirror session 1 has 2 source ports: 2 down (Gi1/0/1, Gi1/0/2); none of its sources is up.'
        for a, b in (('notconnect', 'disabled'), ('err-disabled', 'notconnec'), ('sfpAbsent', 'suspended'), ('down', 'xcvrAbsen')):
            self.hay('medium', texto, s + estado(Gi1_0_1=a, Gi1_0_2=b))
        self.hay('medium', texto, s + interfaces(**{G1: ('administratively down, line protocol is down (disabled)', 0, 0),
                                                    G2: ('up, line protocol is down (suspended)', 0, 0)}))
        self.hay('medium', 'Mirror session 1 has 1 source port: 1 down (Gi1/0/1); none of its sources is up.',
                 span(una('Gi1/0/1')) + estado(Gi1_0_1='notconnect'))

    def test_algunos_caidos(self):
        s = span(una('Gi1/0/1-3'))
        self.hay('low', 'Mirror session 1 has 3 source ports: 2 down (Gi1/0/1, Gi1/0/3).',
                 s + estado(Gi1_0_1='notconnect', Gi1_0_2='connected', Gi1_0_3='disabled'))
        self.assertEqual(self.items[0]['evidence_ref'], 'c0.txt:2;c0.txt:14;c0.txt:16')
        self.bien(s + estado(Gi1_0_1='connected', Gi1_0_2='connected', Gi1_0_3='connected'))
        # con un puerto sin evaluar no se afirma que estén todos caídos
        self.hay('low', 'Mirror session 1 has 3 source ports: 2 down (Gi1/0/1, Gi1/0/3), 1 not evaluated.',
                 s + estado(Gi1_0_1='notconnect', Gi1_0_2='monitoring', Gi1_0_3='disabled'))
        self.hay('low', 'Mirror session 1 has 1 source port: 1 down (Gi1/0/1).',
                 span(una('Gi1/0/1,CPU')) + estado(Gi1_0_1='notconnect'))

    def test_destino_de_otra_sesion_no_esta_caido(self):
        s = span(una('Gi1/0/1'))
        self.no_evaluada(PUERTO, s + estado(Gi1_0_1='monitoring'))
        self.no_evaluada(PUERTO, s + interfaces(**{G1: ('up, line protocol is down (monitoring)', 0, 0)}))

    def test_ocho_puertos_en_el_texto(self):
        s = span(una('Gi1/0/1-12'))
        caidos = dict(('Gi1_0_%d' % i, 'notconnect') for i in range(1, 13))
        self.hay('medium', 'Mirror session 1 has 12 source ports: 12 down (%s, ...); none of its sources is up.' %
                 ', '.join('Gi1/0/%d' % i for i in range(1, 9)), s + estado(**caidos))
        ocho = dict((k, v) for k, v in caidos.items() if int(k.split('_')[-1]) < 9)
        self.hay('medium', 'Mirror session 1 has 8 source ports: 8 down (%s); none of its sources is up.' %
                 ', '.join('Gi1/0/%d' % i for i in range(1, 9)), span(una('Gi1/0/1-8')) + estado(**ocho))
        # el de la misma posición también cuenta y sale primero
        self.hay('medium', 'Mirror session 1 has 12 source ports: 12 down (Gi1/0/12 [Te1/0/12, in the same position, is up], '
                 '%s, ...); none of its sources is up.' % ', '.join('Gi1/0/%d' % i for i in range(1, 7)),
                 s + estado(Te1_0_12='connected', **caidos))

    def test_una_ocurrencia_por_sesion(self):
        cob, items = self.ver(span(una('Gi1/0/1-2'), una('Gi1/0/3', num='2'), una('Gi1/0/2', num='3')) +
                              estado(Gi1_0_1='notconnect', Gi1_0_2='notconnect', Gi1_0_3='connected'))
        self.assertEqual((cob, [i[1] for i in items]), (SI, ['monitor session 1', 'monitor session 3']))

    def test_una_sesion_bien_y_otra_sin_evaluar(self):
        self.no_evaluada(PUERTO, span(una('Gi1/0/1'), una('Gi1/0/2', num='2')) +
                         estado(Gi1_0_1='connected', Gi1_0_2='monitoring'))

    def test_origen_vlan(self):
        vlan = sesion('Source VLANs           : ', '    RX Only            : 10,20', 'Destination Ports      : Gi1/0/24')
        nada = estado(Gi1_0_1='notconnect')
        self.no_evaluada(ORIGENES, span(vlan) + nada)
        mixta = sesion('Source Ports           : ', '    Both               : Gi1/0/1', 'Source VLANs           : ',
                       '    RX Only            : 10', 'Destination Ports      : Gi1/0/24')
        self.no_evaluada(ORIGENES, span(mixta) + nada)
        self.no_evaluada(ORIGENES, span(una('CPU')) + nada)
        self.bien(span(vlan, una('Gi1/0/2', num='2')) + estado(Gi1_0_2='connected'))

    def test_rspan_y_erspan_si_se_evaluan(self):
        rspan = sesion('Source Ports           : ', '    Both               : Gi1/0/1', 'Dest RSPAN VLAN        : 900',
                       tipo='Remote Source Session')
        erspan = sesion('Source Ports           : ', '    Both               : Gi1/0/1', 'Destination IP Address : 192.0.2.9',
                        tipo='ERSPAN Source Session')
        for s in (rspan, erspan):
            self.hay('medium', 'Mirror session 1 has 1 source port: 1 down (Gi1/0/1); none of its sources is up.',
                     span(s) + estado(Gi1_0_1='notconnect'))

    def test_sin_sesiones(self):
        ninguna = ['%s#show monitor session all' % SW, 'No SPAN configuration is present in the system.', '']
        for c in (ninguna, ninguna[:1], ninguna[:1] + ['Note: No sessions configured'], config(), config(cmd=N.RUNNING_CONFIG_FILTER)):
            self.bien(c + estado(Gi1_0_1='notconnect'))
            self.bien(c)   # sin sesiones no hacen falta las interfaces
        otro = estado(Gi1_0_1='notconnect')
        for c in ([], config(cmd='show startup-config'), config(cmd='show running-config | include hostname'),
                  config(cmd='show running-config | exclude monitor|password'),
                  ['%s#show monitor' % SW, 'Session  State        Reason', '1        up           The session is up'],
                  ['%s#show monitor session 2' % SW, 'No SPAN configuration is present in the system for session 2.'],
                  span(una('Gi1/0/1'), cmd='show monitor session all | include Session')):
            self.no_evaluada(SIN_SPAN, ['%s#show version' % SW, 'Cisco IOS Software, C2960X Software, Version 15.2(7)E'] +
                             c + otro)
        self.no_evaluada(PLATAFORMA, ['%s# show version' % FW, 'Cisco Adaptive Security Appliance Software Version 9.16(4)'],
                         did=FW)

    def test_sin_interfaces(self):
        self.no_evaluada(INTERFAZ, span(una('Gi1/0/1')))
        self.no_evaluada(INTERFAZ, config(*MON1) + span(una('Gi1/0/1')))

    def test_sesion_en_la_configuracion_sin_su_salida(self):
        self.no_evaluada(SESION, config(*MON1) + estado(Gi1_0_1='notconnect'))

    def test_salida_de_sesiones_cortada(self):
        e = estado(Gi1_0_1='notconnect', Gi1_0_2='connected')
        self.no_evaluada(SESION, e + span(una('Gi1/0/1'))[:5] + [' --More-- '])
        self.no_evaluada(SESION, e + span(una('Gi1/0/1'))[:5] + [' --More-- ', 'Connection closed by foreign host.'])
        for otro in ('^C', '% Interrupted', 'Connection closed by foreign host.', 'client_loop: send disconnect: Broken pipe'):
            for hasta in (2, 4, 7, 8):   # tras el nombre, el rótulo del origen, los orígenes y el destino
                self.no_evaluada(SESION, e + span(una('Gi1/0/1'))[:hasta] + [otro])
        # un mensaje de consola no es de la salida ni la corta: el resultado es el mismo que sin él
        for otro in ('*Nov 25 10:00:00.123: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/2, changed state to down',
                     'Nov 25 10:00:00: %SYS-5-CONFIG_I: Configured from console by admin'):
            for hasta in (2, 4, 7, 8):
                salida = e + span(una('Gi1/0/1'))[:hasta]
                self.assertEqual(self.ver(salida + [otro]), self.ver(salida))
        for hasta in (7, 8):   # al final de la línea de los orígenes o del destino
            cortada = span(una('Gi1/0/1'))[:hasta]
            self.no_evaluada(SESION, e + cortada[:-1] + [cortada[-1] + '^C'])
        # la que se cortó no dice que falten otras sesiones
        self.hay('medium', 'Mirror session 2 has 1 source port: 1 down (Gi1/0/1); none of its sources is up.',
                 e + span(una('Gi1/0/2'))[:7] + ['Connection closed by foreign host.'],
                 span(una('Gi1/0/1', num='2'), cmd='show monitor session 2'))
        entera = span(una('Gi1/0/1'))
        self.hay('medium', 'Mirror session 1 has 1 source port: 1 down (Gi1/0/1); none of its sources is up.',
                 e + entera[:5] + [' --More-- '] + entera[5:])

    def test_salida_de_sesiones_truncada_al_final_del_archivo(self):
        s = estado(Gi1_0_1='notconnect', Gi1_0_2='connected') + span(una('Gi1/0/1'))
        self.assertEqual(self.crudo('\n'.join(s[:-5])), ('no', SESION))   # la línea a medias es la de los orígenes o la que sigue
        self.assertEqual(self.crudo('\n'.join(s[:-4])), ('no', SESION))
        self.assertEqual(self.crudo('\n'.join(s + [SW + '#'])), SI)

    def test_nxos(self):
        def nx(cuatro):
            return ['%s# show monitor session all' % NX, '   session 1', '---------------', 'type              : local',
                    'state             : up', 'source intf       : ', '    rx            : Eth1/1        Eth1/2        Eth1/3',
                    '                    Eth1/4', '    tx            : Eth1/1        Eth1/2        Eth1/3',
                    '                    Eth1/4', '    both          : Eth1/1', 'source VLANs      : ', '    rx            : ',
                    'filter VLANs      : filter not specified', 'destination ports : Eth1/48', '',
                    '%s# show interface status' % NX, '', '-' * 80,
                    'Port          Name               Status    Vlan      Duplex  Speed   Type', '-' * 80] + [
                        'Eth1/%d        --                 %-9s 1         full    10G     10Gbase-SR' % (i, e)
                        for i, e in enumerate(('notconnec', 'sfpAbsent', 'disabled', cuatro), 1)]
        # la lista de orígenes sigue en otra línea: Eth1/4 también cuenta
        self.hay('low', 'Mirror session 1 has 4 source ports: 3 down (Eth1/1, Eth1/2, Eth1/3).', nx('connected'), did=NX)
        self.hay('medium', 'Mirror session 1 has 4 source ports: 4 down (Eth1/1, Eth1/2, Eth1/3, Eth1/4); none of its sources '
                 'is up.', nx('notconnec'), did=NX)
        raro = nx('connected')
        raro[7] = '                    ***'
        self.no_evaluada(SESION, raro, did=NX)
        self.assertEqual(len(self.run_.tables['span_sessions']), 7)   # la tabla queda como en 180-G

    def test_nxos_no_existe(self):
        """show interface de NX-OS trae 'admin state is' sin sangría: la salida está entera."""
        def nx(puerto):
            return ['%s is up' % puerto, 'admin state is up, Dedicated Interface',
                    '  Hardware: 1000/10000 Ethernet, address: 0011.2233.4455 (bia 0011.2233.4455)', '    0 input packets']
        s = ['%s# show monitor session all' % NX, '   session 1', '---------------', 'type              : local',
             'source intf       : ', '    both          : Eth1/1        Eth1/2', 'destination ports : Eth1/48', '']
        self.hay('medium', 'Mirror session 1 has 2 source ports: 1 not in the interface output (Eth1/2).',
                 s + ['%s# show interface' % NX] + nx('Ethernet1/1') + nx('Ethernet1/48'), did=NX)

    # --- Dell OS10 ---
    @staticmethod
    def dell(*lineas):
        return ['%s# show version' % DELL, 'Dell EMC Networking OS10 Enterprise', 'OS Version: 10.5.2.3', ''] + list(lineas)

    @staticmethod
    def dell_span(origen, destino='ethernet1/1/2'):
        return ['%s# show monitor session all' % DELL,
                'S.Id  Source  Destination  Dir  Mode  Source IP  Dest IP  DSCP  TTL  State  Reason'] + [
                    '1  %s  %s  both  N/A  N/A  N/A  N/A  true  Is UP' % (o, destino) for o in origen.split(',')] + ['']

    @staticmethod
    def dell_estado(*filas):
        return ['%s# show interface status' % DELL, '-' * 90,
                'Port            Description     Status   Speed    Duplex   Mode Vlan Tagged-Vlans', '-' * 90] + [
                    '%-31s %s' % f for f in filas]

    @staticmethod
    def dell_config(*lineas, sello='Nov 25 10:00:00 2026'):
        return ['%s# show running-configuration' % DELL, '! Version 10.5.2.3', '! Last configuration change at ' + sello, '!',
                'hostname %s' % DELL, '!', 'interface ethernet1/1/1', ' no shutdown', '!'] + list(lineas) + ['!']

    def test_dell_configuracion_de_otra_captura(self):
        a = self.dell(*self.dell_span('ethernet1/1/1') + self.dell_estado(('ethernet1/1/1', 'down     0        full     A    1')))
        caida = 'Mirror session 1 has 1 source port: 1 down (ethernet1/1/1); none of its sources is up.'
        misma = ('monitor session 1', ' destination interface ethernet1/1/2', ' source interface ethernet1/1/1 both', ' no shut')
        otra = misma[:2] + (' source interface ethernet1/1/9 both',) + misma[3:]
        self.hay('medium', caida, a, did=DELL)
        self.hay('medium', caida, a, self.dell(*self.dell_config(*misma)), did=DELL)
        for lineas in (otra, ()):
            self.no_evaluada(CAPTURAS, a, self.dell(*self.dell_config(*lineas)), did=DELL)
            self.no_evaluada(CAPTURAS, a + self.dell_config(*misma, sello='Nov 23 10:00:00 2026'),
                             self.dell(*self.dell_config(*lineas)), did=DELL)
        # el destino de ERSPAN y la VLAN remota de RSPAN no son puertos que comparar
        for shown, dicho in (('remote-ip', ' destination remote-ip 192.0.2.9'), ('vlan100', ' destination interface vlan100')):
            self.hay('medium', caida, self.dell(*self.dell_span('ethernet1/1/1', shown) + self.dell_estado(
                ('ethernet1/1/1', 'down     0        full     A    1'))),
                     self.dell(*self.dell_config(misma[0], dicho, misma[2])), did=DELL)

    def test_dell_fila_cortada(self):
        s = self.dell(*self.dell_span('ethernet1/1/1,ethernet1/1/3'))
        uno = ('ethernet1/1/1', 'up       10G      full     A    1')
        self.hay('medium', 'Mirror session 1 has 2 source ports: 1 not in the interface output (ethernet1/1/3).',
                 s + self.dell_estado(uno, ('ethernet1/1/2', uno[1])), did=DELL)
        for corte in ('up', 'up       10G', 'up       10G      full', 'up       10G      full     A'):
            self.no_evaluada(PUERTO, s + self.dell_estado(uno, ('ethernet1/1/2', corte)), did=DELL)

    # --- varias capturas ---
    def test_un_archivo_por_comando(self):
        self.hay('medium', 'Mirror session 1 has 1 source port: 1 down (Gi1/0/1); none of its sources is up.',
                 config(*MON1), span(una('Gi1/0/1')), estado(Gi1_0_1='notconnect'))

    def test_vale_la_captura_mas_reciente(self):
        mala, buena = estado(Gi1_0_1='notconnect'), estado(Gi1_0_1='connected')
        s, caida = span(una('Gi1/0/1')), ('medium', 'Mirror session 1 has 1 source port: 1 down (Gi1/0/1); none of its sources is up.')
        self.bien(config(*MON1, sello=LUN) + s + mala, config(*MON1, sello=MIE) + s + buena)
        self.hay(caida[0], caida[1], config(*MON1, sello=LUN) + s + buena, config(*MON1, sello=MIE) + s + mala)
        # el origen cambió entre las dos
        self.bien(config(*MON1, sello=LUN) + s + mala, config(*MON1, sello=MIE) + span(una('Gi1/0/2')) +
                  estado(Gi1_0_1='notconnect', Gi1_0_2='connected'))
        # la salida de la sesión, en un archivo sin hora
        self.bien(config(*MON1, sello=LUN) + mala, config(*MON1, sello=MIE) + buena, s)
        # la sesión ya no está
        self.bien(config(*MON1, sello=LUN) + s + mala, config(sello=MIE))
        # el estado de los puertos es anterior a la sesión; o la configuración más reciente no trae la salida de la sesión
        self.no_evaluada(INTERFAZ, config(*MON1, sello=LUN) + mala, config(*MON1, sello=MIE) + s)
        self.no_evaluada(SESION, config(*MON1, sello=LUN) + s + mala, config(*MON1, sello=MIE) + buena)

    def test_capturas_que_se_contradicen(self):
        mala, buena = estado(Gi1_0_1='notconnect'), estado(Gi1_0_1='connected')
        s = span(una('Gi1/0/1'))
        self.no_evaluada(CAPTURAS, s + mala, s + buena)
        self.no_evaluada(CAPTURAS, s + mala, s + estado(Gi1_0_2='connected'))
        self.no_evaluada(CAPTURAS, s + mala, span(una('Gi1/0/2')) + mala)
        self.no_evaluada(CAPTURAS, s + mala, config())
        self.no_evaluada(CAPTURAS, s + mala, span(una('Gi1/0/2', num='2')) + estado(Gi1_0_2='connected', Gi1_0_1='notconnect'))
        self.hay('medium', 'Mirror session 1 has 1 source port: 1 down (Gi1/0/1); none of its sources is up.',
                 s + mala, span(una('GigabitEthernet1/0/1')[:-1]) + mala, mala)

    def test_la_configuracion_de_otra_captura_dice_otra_cosa(self):
        """La configuración sin la salida de la sesión nombra otros puertos: se contradicen (P-2, validación 1)."""
        a = span(una('Gi1/0/1')) + estado(Gi1_0_1='notconnect')
        origen, destino = MON1
        otras = ((origen.replace('0/1', '0/5'), destino), (origen + ' , Gi1/0/5', destino), (origen + ' - 2', destino),
                 (origen + ' rx', destino), (origen, destino.replace('24', '23')), (destino,),
                 MON1 + ('monitor session 1 filter vlan 5',), MON1 + ('monitor session 1 source vlan 10',))
        for lineas in otras:
            self.no_evaluada(CAPTURAS, a, config(*lineas))
            self.no_evaluada(CAPTURAS, a, config(*lineas, sello=MIE))
        self.no_evaluada(CAPTURAS, config(*MON1) + a, config(*otras[0]))
        # una parcial no dice lo que falta, pero lo que nombra sí cuenta
        parcial = 'show running-config | include monitor'
        self.no_evaluada(CAPTURAS, a, ['%s#%s' % (SW, parcial)] + list(otras[0]))
        caida = 'Mirror session 1 has %s: 1 down (Gi1/0/1); none of its sources is up.' % '1 source port'
        self.hay('medium', caida, a, ['%s#%s' % (SW, parcial), origen])
        # la misma sesión, escrita de otra forma
        self.hay('medium', caida, a, config('monitor session 1 source interface GigabitEthernet1/0/1 both',
                                            'monitor session 1 destination interface Gi1/0/24 encapsulation replicate'))
        lista = sesion(*(puertos('Gi1/0/1-3,Gi1/0/5', 'RX Only') + ['Filter VLANs           : 5,7-9']))
        self.hay('low', 'Mirror session 1 has 4 source ports: 1 down (Gi1/0/1).', span(lista) + estado(
            Gi1_0_1='notconnect', Gi1_0_2='connected', Gi1_0_3='connected', Gi1_0_5='connected'), config(
                'monitor session 1 source interface Gi1/0/1 - 3 , Gi1/0/5 rx', 'monitor session 1 filter vlan 5',
                'monitor session 1 filter vlan 7 - 9',
                'monitor session 1 destination interface Gi2/0/24'))
        self.hay('medium', caida, span(sesion('Source Ports           : ', '    Both               : Gi1/0/1',
                                              'Destination IP Address : 192.0.2.9', tipo='ERSPAN Source Session')) +
                 estado(Gi1_0_1='notconnect'), config('monitor session 1 type erspan-source', ' source interface Gi1/0/1',
                                                      ' destination', '  erspan-id 101', '  ip address 192.0.2.9'))
        # lo que sigue a la sesión no es suyo
        self.hay('medium', caida, a, config(*MON1 + ('ip flow-export profile x', ' source interface Gi1/0/9')))

    def test_en_una_captura_vale_el_ultimo_comando(self):
        s = span(una('Gi1/0/1'))
        self.bien(s + estado(Gi1_0_1='notconnect') + interfaces(**{G1: (ARRIBA, 0, 0)}))
        self.bien(s + span(una('Gi1/0/2', num='2')) + estado(Gi1_0_1='notconnect', Gi1_0_2='connected'))
        self.bien(s + span(una('Gi1/0/2')) + estado(Gi1_0_1='notconnect', Gi1_0_2='connected'))


class TestTrafico(_Espejo):
    check = 'L2-03'

    def texto(self, salida, suma, destino='Gi1/0/24', cada=300):
        return ('Destination %s of mirror session 1 sends %d bps, less than half of the %d bps that its sources add up to in the '
                'mirrored directions (averages over %d s).%s' % (destino, salida, suma, cada, LENTO))

    def test_menos_de_la_mitad(self):
        self.assertEqual(N.CHECKS['L2-03'][0], 'Mirror destination receives much less traffic than its sources')
        s = span(una('Gi1/0/1-2'))

        def con(salida):
            return s + interfaces(**{G1: (ARRIBA, 4000000, 1000000), G2: (ARRIBA, 3000000, 2000000), G24: (ARRIBA, 0, salida)})
        self.hay('informational', self.texto(4999999, 10000000), con(4999999))
        self.assertEqual([(f['object'], f['confidence'], f['evidence_ref']) for f in self.items],
                         [('monitor session 1 destination Gi1/0/24', 'inferred', 'c0.txt:2;c0.txt:11')])
        self.bien(con(5000000))

    def test_suma_minima(self):
        s = span(una('Gi1/0/1'))
        self.bien(s + interfaces(**{G1: (ARRIBA, 1000000, 0), G24: (ARRIBA, 0, 0)}))
        self.hay('informational', self.texto(0, 1000001), s + interfaces(**{G1: (ARRIBA, 1000000, 1), G24: (ARRIBA, 0, 0)}))

    def test_sentido(self):
        i = interfaces(**{G1: (ARRIBA, 9000000, 2000000), G24: (ARRIBA, 7000000, 100)})
        for sentido, suma in (('RX Only', 9000000), ('TX Only', 2000000), ('Both', 11000000)):
            self.hay('informational', self.texto(100, suma), span(una('Gi1/0/1', sentido)) + i)
        # el mismo puerto en rx, tx y both (así lo escribe NX-OS) cuenta una vez
        s = sesion('Source Ports           : ', '    RX Only            : Gi1/0/1', '    TX Only            : Gi1/0/1',
                   '    Both               : Gi1/0/1', 'Destination Ports      : Gi1/0/24')
        self.hay('informational', self.texto(100, 11000000), span(s) + i)
        self.bien(span(s) + interfaces(**{G1: (ARRIBA, 9000000, 2000000), G24: (ARRIBA, 0, 6000000)}))

    def test_cada_destino(self):
        s = span(una('Gi1/0/1', destino='Gi1/0/24,Gi1/0/2-3'))
        ps = {G1: (ARRIBA, 9000000, 0), G24: (ARRIBA, 0, 9000000), G2: (ARRIBA, 0, 1), G3: (ARRIBA, 0, 2)}
        cob, items = self.ver(s + interfaces(**ps))
        self.assertEqual((cob, [i[2] for i in items]), (SI, [self.texto(1, 9000000, 'Gi1/0/2'), self.texto(2, 9000000, 'Gi1/0/3')]))
        self.no_evaluada(TASAS, s + interfaces(**dict((k, v) for k, v in ps.items() if k in (G1, G24))))

    def test_falta_una_tasa(self):
        s = span(una('Gi1/0/1-2'))
        todos = {G1: (ARRIBA, 9000000, 0), G2: (ARRIBA, 9000000, 0), G24: (ARRIBA, 0, 0)}
        for falta in todos:
            self.no_evaluada(TASAS, s + interfaces(**dict((k, v) for k, v in todos.items() if k != falta)))
        self.no_evaluada(TASAS, s + estado(Gi1_0_1='connected'))
        self.no_evaluada(TASAS, s)
        self.no_evaluada(TASAS, s + interfaces(**todos)[:-2])   # sin la salida del destino

    def test_mismo_comando_y_mismo_intervalo(self):
        s = span(una('Gi1/0/1'))
        origen, destino = {G1: (ARRIBA, 9000000, 0)}, {G24: (ARRIBA, 0, 0)}
        self.hay('informational', self.texto(0, 9000000), s + interfaces(**dict(origen, **destino)))
        self.no_evaluada(TASAS, s + interfaces(**origen) + interfaces(**destino))
        self.no_evaluada(TASAS, s + interfaces(**origen), interfaces(**destino))
        self.no_evaluada(TASAS, s + interfaces(**origen) + interfaces(cada='30 second', **destino)[1:])
        self.hay('informational', self.texto(0, 9000000, cada=30), s + interfaces(cada='30 second', **dict(origen, **destino)))

    def test_no_aplica(self):
        i = interfaces(**{G1: (ARRIBA, 9000000, 0), G24: (ARRIBA, 0, 0)})
        ports = ['Source Ports           : ', '    Both               : Gi1/0/1']
        dest = ['Destination Ports      : Gi1/0/24']
        vlan = ['Source VLANs           : ', '    RX Only            : 10']
        for s in (sesion(*(vlan + dest)), sesion(*(ports + vlan + dest)), sesion(*(ports + dest + ['Filter VLANs           : 5'])),
                  sesion(*(ports + dest), tipo='Remote Source Session'), sesion(*(ports + dest), tipo='ERSPAN Source Session'),
                  sesion(*(ports + dest + ['Dest RSPAN VLAN        : 900'])), una('Gi1/0/1,CPU'), una('Gi1/0/1', tipo='-')):
            self.no_evaluada(ALCANCE, span(s) + i)
            self.hay('informational', self.texto(0, 9000000).replace('session 1', 'session 2'), span(s, una('Gi1/0/1', num='2')) + i)

    def test_sin_sesiones_y_sin_salida(self):
        self.bien(config())
        self.no_evaluada(PLATAFORMA, ['%s# show version' % FW, 'Cisco Adaptive Security Appliance Software Version 9.16(4)'],
                         did=FW)
        self.no_evaluada(SESION, config(*MON1) + interfaces(**{G1: (ARRIBA, 9000000, 0), G24: (ARRIBA, 0, 0)}))

    def test_salida_de_sesiones_truncada_al_final_del_archivo(self):
        s = interfaces(**{G1: (ARRIBA, 9000000, 0), G24: (ARRIBA, 0, 0)}) + span(
            sesion(*(puertos('Gi1/0/1', destino='Gi1/0/24') + ['Filter VLANs           : 5'])))
        self.assertEqual(self.crudo('\n'.join(s[:-1])), ('no', SESION))   # la línea a medias es la del filtro
        self.assertEqual(self.crudo('\n'.join(s)), ('no', SESION))   # el archivo acaba sin prompt (COR-4)
        self.assertEqual(self.crudo('\n'.join(s + [SW + '#'])), ('no', ALCANCE))
        self.assertEqual(self.crudo('\n'.join(s[:-2] + [SW + '#'])), SI)

    def test_varias_capturas(self):
        s = span(una('Gi1/0/1'))
        poco = interfaces(**{G1: (ARRIBA, 9000000, 0), G24: (ARRIBA, 0, 0)})
        todo = interfaces(**{G1: (ARRIBA, 9000000, 0), G24: (ARRIBA, 0, 9000000)})
        self.hay('informational', self.texto(0, 9000000), config(*MON1, sello=LUN) + s + todo,
                 config(*MON1, sello=MIE) + s + poco)
        self.bien(config(*MON1, sello=LUN) + s + poco, config(*MON1, sello=MIE) + s + todo)
        self.no_evaluada(TASAS, s + poco, s + todo)
        self.hay('informational', self.texto(0, 9000000), s, poco)
        # las tasas son anteriores a la sesión
        self.no_evaluada(TASAS, config(*MON1, sello=LUN) + poco, config(*MON1, sello=MIE) + s)
        self.no_evaluada(CAPTURAS, s + poco, span(una('Gi1/0/2')) + poco)
        self.no_evaluada(CAPTURAS, s + poco, config(MON1[0].replace('0/1', '0/5'), MON1[1]))
        self.hay('informational', self.texto(0, 9000000), s + poco, config(*MON1))


if __name__ == '__main__':
    unittest.main()
