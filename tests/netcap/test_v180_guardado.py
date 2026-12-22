# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (180-B, R-10): devices.last_config_saved, devices.unsaved_changes y MG-12. Solo muestras
sintéticas."""

import itertools
import re
import unittest

from tests.netcap.test_v150 import N, _Corrida, asa

MOTIVO = 'no saved-configuration time in the capture'
LUN = '09:00:00 UTC Mon Nov 23 2026'
MAR = '10:00:00 UTC Tue Nov 24 2026'
MIE = '17:42:42 UTC Wed Nov 25 2026'
JUE = '08:00:00 UTC Thu Nov 26 2026'
ASA_SIN_CAMBIO = 'Configuration has not been modified since last system restart'
SIN_CAMBIO = '! No configuration change since last restart'


def ios(cambio=None, guardada=None, cuerpo=(), cmd='show running-config', antes=('Current configuration : 2048 bytes',),
        extra=()):
    marcas = list(extra)
    if cambio:
        marcas.append('! Last configuration change at %s by netadmin' % cambio)
    if guardada:
        marcas.append('! NVRAM config last updated at %s by netadmin' % guardada)
    return (['lab-sw-90#' + cmd] + list(antes) + ['!'] + marcas + ['!', 'version 15.2', '!', 'hostname lab-sw-90', '!'] +
            list(cuerpo) + ['interface GigabitEthernet0/1', ' ip address 10.90.1.1 255.255.255.0', '!', 'end', '',
                            'lab-sw-90#'])


def startup(cambio, guardada):
    return ios(cambio, guardada, cmd='show startup-config', antes=('Using 2048 out of 65536 bytes',))


def asa_version(linea, host='lab-fw-90'):
    return ['%s# show version' % host, '', 'Cisco Adaptive Security Appliance Software Version 9.12(4)', '',
            '%s up 10 days 2 hours' % host, linea, '%s# ' % host]


def asa_config(escrita=None, cmd='show running-config'):
    lineas = asa('lab-fw-90', cmd, [])
    if escrita:
        lineas.insert(2, ': Written by enable_15 at %s' % escrita)
    return lineas


def modificada(hora):
    return 'Configuration last modified by enable_15 at %s' % hora


class TestSinGuardar(_Corrida):

    def comprobar(self, archivos, estado, guardada='', cambio=None, did='lab-sw-90'):
        """Corre los archivos y comprueba las dos columnas, la cobertura y el hallazgo MG-12; devuelve el hallazgo."""
        if isinstance(archivos, list):
            archivos = {'a.txt': archivos}
        run = self.corrida(archivos, 'in%d' % getattr(self, 'n', 0))
        self.n = getattr(self, 'n', 0) + 1
        dev = [d for d in run.tables['devices'] if d['device_id'] == did][0]
        self.assertEqual((dev['unsaved_changes'], dev['last_config_saved']), (estado, guardada))
        if cambio is not None:
            self.assertEqual(dev['last_config_change'], cambio)
        self.assertEqual(self.cobertura(run, did, 'MG-12'),
                         ('no', MOTIVO) if estado == 'unknown' else ('yes', 'evaluated'))
        items = [f for f in run.tables['finding_items'] if f['check'] == 'MG-12']
        self.assertEqual(len(items), 1 if estado == 'yes' else 0)
        return items[0] if items else None

    def test_columnas_y_catalogo(self):
        self.assertEqual(N.TABLE_COLUMNS['devices'][-2:], ['last_config_saved', 'unsaved_changes'])
        for c in ('last_config_saved', 'unsaved_changes'):
            self.assertIn(c, N.COLUMN_LABELS)
        self.assertEqual(N.CHECKS['MG-12'][0], 'Running configuration changed after it was last saved')

    def test_sin_guardar(self):
        f = self.comprobar(ios(MIE, MAR), 'yes', MAR + ' by netadmin', '2026-11-25 17:42:42 UTC by netadmin')
        self.assertEqual((f['severity'], f['confidence'], f['object'], f['evidence_ref']),
                         ('medium', 'confirmed by output', 'running-config', 'a.txt:4;a.txt:5'))
        self.assertEqual(f['description'], 'Configuration changed at 2026-11-25 17:42:42 UTC and last saved at '
                         '2026-11-24 10:00:00 UTC: a reload would lose the difference. Entering configuration mode '
                         'without changing anything also updates the first time.')

    def test_iosxe_y_c9800(self):
        for modelo, plataforma in (('C9300-48P', 'cisco_iosxe'), ('C9800-L-F-K9', 'cisco_wlc9800')):
            version = ['lab-sw-90#show version', 'Cisco IOS XE Software, Version 17.03.05',
                       'Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software, Version 17.3.5, RELEASE SOFTWARE',
                       'cisco %s (X86) processor with 1331521K/6147K bytes of memory.' % modelo, '']
            for guardada, estado in ((MAR, 'yes'), (JUE, 'no')):
                lineas = version + ios(MIE, guardada)
                run = self.corrida({'x.txt': lineas}, '%s_%s' % (plataforma, estado))
                self.assertEqual([d['platform'] for d in run.tables['devices']], [plataforma])
                self.comprobar(lineas, estado, guardada + ' by netadmin')

    def test_guardada(self):
        self.comprobar(ios(MIE, JUE), 'no', JUE + ' by netadmin')
        self.comprobar(ios(MIE, MIE), 'no', MIE + ' by netadmin')   # la misma hora no es «sin guardar»

    def test_sin_una_marca(self):
        self.comprobar(ios(MIE), 'unknown')
        self.comprobar(ios(None, MAR), 'unknown', MAR + ' by netadmin')
        self.comprobar(ios(), 'unknown')

    def test_sin_cambios_desde_el_reinicio(self):
        self.comprobar(ios(None, MAR, extra=[SIN_CAMBIO]), 'no', MAR + ' by netadmin', '')
        # la hora vieja de show startup-config no llena last_config_change
        self.comprobar(startup(LUN, MAR) + ios(None, MAR, extra=[SIN_CAMBIO]), 'no', MAR + ' by netadmin', '')

    def test_zonas_distintas(self):
        # 10:30 EST son las 15:30 UTC: por la hora local parecería guardada
        self.comprobar(ios('10:30:00 EST Wed Nov 25 2026', '12:00:00 UTC Wed Nov 25 2026'), 'yes',
                       '12:00:00 UTC Wed Nov 25 2026 by netadmin')
        self.comprobar(ios('12:00:00 UTC Wed Nov 25 2026', '10:30:00 EST Wed Nov 25 2026'), 'no',
                       '10:30:00 EST Wed Nov 25 2026 by netadmin')

    def test_zona_desconocida_y_zona_configurada(self):
        cambio, guardada = '10:30:00 LAB Wed Nov 25 2026', '12:00:00 UTC Wed Nov 25 2026'
        self.comprobar(ios(cambio, guardada), 'unknown', guardada + ' by netadmin')
        self.comprobar(ios(cambio, guardada, ['clock timezone LAB -6 0']), 'yes', guardada + ' by netadmin')

    def test_startup_en_el_mismo_archivo(self):
        for lineas in (ios(MIE, JUE) + startup(LUN, LUN), startup(LUN, LUN) + ios(MIE, JUE)):
            self.comprobar(lineas, 'no', JUE + ' by netadmin', '2026-11-25 17:42:42 UTC by netadmin')
        # la marca de guardado del startup no completa la que le falta a la configuración en uso
        self.comprobar(ios(MIE) + startup(LUN, LUN), 'unknown')
        # solo startup-config, también abreviado: no hay configuración en uso que evaluar
        self.comprobar(startup(MIE, MAR), 'unknown')
        self.comprobar(ios(MIE, MAR, cmd='sh star'), 'unknown')
        # pegado bajo otro comando: lo delata su primera línea
        self.comprobar(ios(MIE, MAR, antes=('Using 2048 out of 65536 bytes',)), 'unknown')

    def test_dos_capturas_antes_y_despues_de_guardar(self):
        # el guardado no cambia la configuración: la segunda captura es la misma huella y merge() la aparta
        antes, despues = ios(MIE, MAR), ios(MIE, JUE)
        self.comprobar({'a.txt': antes, 'b.txt': despues}, 'no', JUE + ' by netadmin')
        self.comprobar({'a.txt': despues, 'b.txt': antes}, 'no', JUE + ' by netadmin')
        self.comprobar(antes + despues, 'no', JUE + ' by netadmin')
        # una captura más vieja, ya guardada, no tapa el cambio nuevo
        vieja = ios(LUN, MAR, ['vlan 10'])
        self.comprobar({'a.txt': antes, 'b.txt': vieja}, 'yes', MAR + ' by netadmin')

    def test_captura_posterior_sin_marcas(self):
        # la configuración en uso más reciente es la segunda y no dice nada: no se usa la primera
        self.comprobar(ios(MIE, MAR) + ios(cmd='show running-config | exclude ^!'), 'unknown')
        # un trozo sin marcas no es la configuración en uso
        self.comprobar(ios(MIE, MAR) + ['lab-sw-90#show running-config interface GigabitEthernet0/1',
                                        'interface GigabitEthernet0/1', 'end', '', 'lab-sw-90#'], 'yes',
                       MAR + ' by netadmin')

    def test_asa(self):
        did = 'lab-fw-90'
        cambio, guardada = '17:45:38.259 UTC Nov 16 2026', '09:00:00.100 UTC Mon Nov 16 2026'
        version = asa_version(modificada(cambio))
        f = self.comprobar(version + asa_config(guardada), 'yes', guardada + ' by enable_15', did=did)
        self.assertEqual(f['evidence_ref'], 'a.txt:6;a.txt:10')
        tarde = '17:45:42.011 UTC Nov 16 2026'
        self.comprobar(version + asa_config(tarde), 'no', tarde + ' by enable_15', did=did)
        self.comprobar(version + asa_config(), 'unknown', did=did)
        self.comprobar(asa_config(guardada), 'unknown', guardada + ' by enable_15', did=did)
        self.comprobar(version + asa_config(guardada, 'show startup-config'), 'unknown', did=did)
        self.comprobar(asa_version(ASA_SIN_CAMBIO), 'no', '', '', did=did)

    def test_asa_en_archivos_distintos(self):
        did = 'lab-fw-90'
        cambio, guardada = '12:00:00 UTC Nov 16 2026', '11:00:00 UTC Mon Nov 16 2026'
        version, texto = asa_version(modificada(cambio)), '2026-11-16 12:00:00 UTC by enable_15'
        for a, b in ((version, asa_config(guardada)), (asa_config(guardada), version)):
            self.comprobar({'a.txt': a, 'b.txt': b}, 'yes', guardada + ' by enable_15', texto, did=did)
        self.comprobar({'a.txt': asa_version(ASA_SIN_CAMBIO), 'b.txt': asa_config()}, 'no', '', '', did=did)
        # dos show version: «sin cambios» no trae hora, así que no se sabe cuál es el último (P-1); la hora se conserva
        self.dos_capturas(version, asa_version(ASA_SIN_CAMBIO), 'unknown', '', texto)
        # con hora en los dos, la mayor, en cualquier orden
        vieja = asa_version(modificada('10:00:00 UTC Nov 16 2026'))
        for a, b in ((version, vieja), (vieja, version)):
            self.comprobar({'a.txt': a, 'b.txt': b, 'c.txt': asa_config(guardada)}, 'yes', guardada + ' by enable_15',
                           texto, did=did)
        # un show version posterior, en otro archivo, cuenta aunque el de la configuración traiga el suyo
        for a, b in ((vieja + asa_config(guardada), version), (version, vieja + asa_config(guardada))):
            self.comprobar({'a.txt': a, 'b.txt': b}, 'yes', guardada + ' by enable_15', texto, did=did)

    def dos_capturas(self, una, otra, *esperado):
        """Las dos capturas en los dos órdenes: el resultado no depende del nombre del archivo."""
        for a, b in ((una, otra), (otra, una)):
            self.comprobar({'a.txt': a, 'b.txt': b}, *esperado, did='lab-fw-90')

    def test_asa_dos_capturas_en_los_dos_ordenes(self):
        texto = '2026-11-16 12:00:00 UTC by enable_15'
        g11, g13 = '11:00:00 UTC Mon Nov 16 2026', '13:00:00 UTC Mon Nov 16 2026'
        v10, v12 = [asa_version(modificada('%d:00:00 UTC Nov 16 2026' % h)) for h in (10, 12)]
        self.dos_capturas(v12 + asa_config(g11), v10 + asa_config(g11), 'yes', g11 + ' by enable_15', texto)
        self.dos_capturas(v12 + asa_config(), v10 + asa_config(), 'unknown', '', texto)
        # la misma configuración, antes y después de guardar
        self.dos_capturas(v12 + asa_config(g11), v12 + asa_config(g13), 'no', g13 + ' by enable_15', texto)
        # la configuración más reciente no dice cuándo se guardó: no se usa la marca de la vieja
        self.dos_capturas(v10 + asa_config(g11), v12 + asa_config(), 'unknown', '', texto)
        # sin show version al lado, la configuración más reciente es la que se guardó después
        self.dos_capturas(v12 + asa_config(g13), asa_config(g11), 'no', g13 + ' by enable_15', texto)
        self.dos_capturas(v12 + asa_config(g11), asa_config(g13), 'no', g13 + ' by enable_15', texto)

    def test_asa_varias_horas_con_zonas_distintas_o_ilegibles(self):
        g = '13:00:00 UTC Mon Nov 16 2026'
        utc, est = [asa_version(modificada(h)) for h in ('12:00:00 UTC Nov 16 2026', '09:00:00 EST Nov 16 2026')]
        # 09:00 EST son las 14:00 UTC: es el cambio más reciente aunque su hora local sea menor
        self.dos_capturas(utc + asa_config(g), est, 'yes', g + ' by enable_15', '2026-11-16 09:00:00 EST by enable_15')
        # una hora que no se entiende podría ser la más reciente: no se afirma «guardada»
        self.dos_capturas(utc + asa_config(g), asa_version(modificada('??')), 'unknown', g + ' by enable_15',
                          '2026-11-16 12:00:00 UTC by enable_15')
        self.comprobar(asa_version(modificada('??')), 'unknown', '', '?? by enable_15', did='lab-fw-90')

    def test_ftd_nxos_y_otros(self):
        ftd = [x.replace('ASA Version 9.12(4)', 'NGFW Version 7.2.5') for x in
               asa_version(modificada(MIE)) + asa_config(MAR)]
        ftd = ['> show version', '-------------------[ lab-fw-90 ]--------------------',
               'Model                     : Cisco Firepower 1140 Threat Defense (78) Version 7.2.5 (Build 208)', ''] + ftd
        run = self.corrida({'f.txt': ftd}, 'ftd')
        dev = [d for d in run.tables['devices'] if d['platform'] == 'cisco_ftd']
        self.assertEqual([(d['unsaved_changes'], d['last_config_saved']) for d in dev], [('unknown', '')])
        nx = ['lab-nx-90# show running-config', '', '!Command: show running-config',
              '!Running configuration last done at: Wed Nov 25 17:00:00 2026', '!Time: Wed Nov 25 18:00:00 2026', '',
              'version 9.3(8) Bios:version 05.45', 'hostname lab-nx-90', '', 'lab-nx-90# ']
        self.comprobar(nx, 'unknown', '', 'Wed Nov 25 17:00:00 2026', did='lab-nx-90')

    def test_no_depende_de_la_hora_de_la_corrida(self):
        # las dos marcas en el futuro de la corrida (1 de diciembre de 2026)
        lejos = [re.sub('2026', '2031', x) for x in (MIE, MAR)]
        self.comprobar(ios(*lejos), 'yes', lejos[1] + ' by netadmin')

    def test_startup_no_llena_el_cambio(self):
        # P-1: con dos show startup-config en dos archivos, la hora mayor y no la del primer archivo
        self.permutar([startup(LUN, LUN), startup(MIE, MIE)], 'unknown', '', '2026-11-25 17:42:42 UTC by netadmin')

    def test_nxos_dos_archivos(self):
        nx = [['lab-nx-90# show running-config', '', '!Command: show running-config',
               '!Running configuration last done at: %s' % h, '', 'version 9.3(8) Bios:version 05.45',
               'hostname lab-nx-90', '', 'lab-nx-90# '] for h in ('Wed Nov 25 17:00:00 2026', 'Wed Oct 28 18:00:00 2026')]
        self.permutar(nx, 'unknown', '', 'Wed Nov 25 17:00:00 2026', did='lab-nx-90')

    def permutar(self, capturas, *esperado, **kw):
        """Todas las permutaciones de los nombres de archivo dan el mismo resultado."""
        textos = set()
        for orden in itertools.permutations(capturas):
            f = self.comprobar(dict(zip(('a.txt', 'b.txt', 'c.txt'), orden)), *esperado, **kw)
            textos.add(f and f['description'])
        self.assertEqual(len(textos), 1)

    def test_todas_las_permutaciones_asa(self):
        def v(h, zona='UTC'):
            return asa_version(modificada('%s %s Nov 16 2026' % (h, zona)))

        def g(h, zona='UTC'):
            return '%s %s Mon Nov 16 2026' % (h, zona)
        g09, g11, g13 = g('09:00:00'), g('11:00:00'), g('13:00:00')
        v10, v12, sin = v('10:00:00'), v('12:00:00'), asa_version(ASA_SIN_CAMBIO)
        c, c09, c11, c13 = asa_config(), asa_config(g09), asa_config(g11), asa_config(g13)
        h10, h12 = '2026-11-16 10:00:00 UTC', '2026-11-16 12:00:00 UTC'
        lab, vieja_lab = v('11:30:00', 'LAB'), asa_version(modificada('11:30:00 LAB Nov 10 2026'))
        casos = (
            # validación 1: show version y configuración en archivos distintos
            ('sin cambios y configuración aparte', [sin, c], 'no', '', ''),
            ('cambio y guardado aparte', [v12, c11], 'yes', g11, h12),
            # validación 2
            ('2a', [v12 + c11, v10 + c11], 'yes', g11, h12),
            ('2b', [v10 + c11, v12], 'yes', g11, h12),
            ('2b en tres archivos', [v10, c11, v12], 'yes', g11, h12),
            ('2c', [v12 + c, v10 + c], 'unknown', '', h12),
            # validación 3
            ('3a', [v12 + c11, sin + c09], 'yes', g11, h12),
            ('3a con una tercera', [v12 + c11, sin + c09, v10 + c09], 'yes', g11, h12),
            ('reinicio después de guardar', [v12 + c11, sin + c13], 'no', g13, h12),
            ('regresión: sin cambios sin hora', [v12 + c11, sin], 'unknown', g11, h12),
            ('sin hora, pero todas dicen lo mismo', [v12 + c13, sin], 'no', g13, h12),
            ('la misma hora de guardado', [v12 + c11, sin + c11], 'unknown', g11, h12),
            ('zona desconocida que puede cambiarlo', [v12 + c13, lab], 'unknown', g13, h12),
            ('zona desconocida, días antes', [v12 + c13, vieja_lab], 'no', g13, h12),
            ('misma zona desconocida, se ordena', [v('11:30:00', 'LAB'), v('12:30:00', 'LAB')], 'unknown', '',
             '2026-11-16 12:30:00 LAB'),
            ('hora ilegible', [v12 + c13, asa_version(modificada('??'))], 'unknown', g13, h12),
            ('pegadas en un archivo, la nueva sin guardado', [v10 + c11 + v12 + c], 'unknown', '', h12),
            ('pegadas en un archivo, la nueva primero', [v12 + c + v10 + c11], 'unknown', '', h12),
            ('empate de cambio, gana el guardado mayor', [v12 + c11, v12 + c09], 'yes', g11, h12),
            ('las dos posibles dicen que no', [sin + c, v10 + c11], 'no', '', h10),
            ('dos guardados en la misma zona desconocida', [asa_config(g('11:30:00', 'LAB')),
                                                            asa_config(g('12:30:00', 'LAB'))], 'unknown',
             g('12:30:00', 'LAB'), ''),
            ('el guardado mayor, sin show version', [v10 + c11, c13], 'no', g13, h10),
        )
        for nombre, capturas, estado, guardada, cambio in casos:
            with self.subTest(caso=nombre):
                self.permutar(capturas, estado, guardada and guardada + ' by enable_15',
                              cambio and cambio + ' by enable_15', did='lab-fw-90')

    def test_todas_las_permutaciones_ios(self):
        mie = '2026-11-25 17:42:42 UTC'
        nueva = ios(MIE, MAR)

        def sin(guardada, cuerpo=()):
            return ios(None, guardada, cuerpo, extra=[SIN_CAMBIO])
        vlan = ['vlan 10']
        lab = ['clock timezone LAB -6 0']
        filtro = 'show running-config | include %s'
        casos = (
            ('antes y después de guardar', [nueva, ios(MIE, JUE)], 'no', JUE, mie),
            ('una vieja ya guardada', [nueva, ios(LUN, MAR, vlan)], 'yes', MAR, mie),
            ('tres capturas', [nueva, ios(LUN, LUN, vlan), sin(LUN)], 'yes', MAR, mie),
            ('3b', [nueva, sin(LUN)], 'yes', MAR, mie),
            ('3b con otra configuración', [nueva, sin(LUN, vlan)], 'yes', MAR, mie),
            ('reinicio después de guardar', [nueva, sin(JUE)], 'no', JUE, mie),
            ('la misma hora de guardado', [nueva, sin(MAR)], 'unknown', MAR, mie),
            ('sin cambios y sin guardado', [nueva, sin(None)], 'unknown', '', mie),
            ('sin hora, pero todas dicen lo mismo', [ios(MIE, JUE), sin(JUE)], 'no', JUE, mie),
            ('una captura sin marcas', [nueva, ios(cmd='show running-config | exclude ^!')], 'unknown', '', mie),
            ('empate de cambio, gana el guardado mayor', [nueva, ios(MIE, LUN)], 'yes', MAR, mie),
            ('startup en otro archivo', [ios(MIE, JUE), startup(LUN, LUN)], 'no', JUE, mie),
            # un filtro '| include' solo aporta la marca que trae
            ('solo la marca de cambio', [nueva, ios(MIE, cmd=filtro % 'Last')], 'yes', MAR, mie),
            ('solo una marca de cambio posterior', [ios(LUN, MAR), ios(MIE, cmd=filtro % 'Last')], 'yes', MAR, mie),
            # clock timezone cuenta aunque merge() aparte ese bloque; si dos se contradicen, la zona no se conoce
            ('zona en una de las dos', [ios('10:30:00 LAB Wed Nov 25 2026', MAR, lab), ios(LUN, LUN)], 'yes', MAR,
             '2026-11-25 10:30:00 LAB'),
            ('zona contradictoria', [ios('10:30:00 LAB Wed Nov 25 2026', MAR, lab),
                                     ios(LUN, LUN, ['clock timezone LAB -5 0'])], 'unknown', MAR,
             '2026-11-25 10:30:00 LAB'),
            ('zona contradictoria al guardar', [ios(None, '11:00:00 LAB Wed Nov 25 2026', lab),
                                                ios(None, '11:30:00 LAB Wed Nov 25 2026', ['clock timezone LAB -5 0'])],
             'unknown', '', ''),
            # las horas se contradicen: el guardado mayor es de una y la hora mayor, de la otra
            ('horas que se contradicen', [ios(MIE, LUN), sin(MAR)], 'unknown', '', mie),
        )
        for nombre, capturas, estado, guardada, cambio in casos:
            with self.subTest(caso=nombre):
                self.permutar(capturas, estado, guardada and guardada + ' by netadmin',
                              cambio and cambio + ' by netadmin')


if __name__ == '__main__':
    unittest.main()
