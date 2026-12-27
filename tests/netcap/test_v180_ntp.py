# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (180-E, R-09): NTP configurado que no sincroniza (MG-11), show ntp status y el estado de NTP en
RouterOS y AireOS. Solo muestras sintéticas."""

import itertools
import unittest

from tests.netcap.test_v150 import MARCA_SIN_REF, N, SIN_REF, _Corrida, asa

DID = 'lab-sw-95'
SOLO_NTP = 'NTP output only: the clock offset is not measured'
DUDOSO = ('NTP output not conclusive: partial output, captures that disagree, or less than 30 minutes after a restart')
SIN_RELOJ = 'no show clock / date'
MALO = ' ~10.95.0.5        .INIT.          16      -     64     0  0.000   0.000 15937.'
OTRO = ' ~10.95.0.6        .INIT.          16      -     64     0  0.000   0.000 15937.'
BUENO = '*~10.95.0.5        10.95.9.9        2     30     64   377  1.000   0.100  0.500'
TEXTO = 'NTP is configured but not synchronized: 1 server, none selected (10.95.0.5 stratum 16, reach 0).'
TEXTO_ESTADO = 'NTP is not synchronized: show ntp status reports unsynchronized, stratum 16.'
MAL_ESTADO = 'Clock is unsynchronized, stratum 16, no reference clock'
BUEN_ESTADO = 'Clock is synchronized, stratum 3, reference is 10.95.0.5'
LEYENDA = ' * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured'
BRIEF = ['%s#show ip interface brief' % DID,
         'Interface              IP-Address      OK? Method Status                Protocol',
         'GigabitEthernet0/0     10.95.1.1       YES NVRAM  up                    up']


def asoc(*filas, cmd='show ntp associations'):
    return ['%s#%s' % (DID, cmd), '',
            '  address         ref clock       st   when   poll reach  delay  offset   disp'] + list(filas) + [LEYENDA]


def estado(linea):
    return ['%s#show ntp status' % DID, linea, 'nominal freq is 250.0000 Hz, actual freq is 250.0000 Hz']


def reloj(marca='', hora='17:50:00.000 UTC Wed Nov 25 2026'):
    return ['%s#show clock' % DID, marca + hora]


def uptime(texto):
    return ['%s#show version' % DID, 'Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E',
            '%s uptime is %s' % (DID, texto)]


class _Ntp(_Corrida):
    n = 0

    def mg11(self, archivos, did=DID, antes=()):
        """(cobertura, [(objeto, texto)]) de MG-11, igual con los archivos en todos los órdenes."""
        if not archivos or isinstance(archivos[0], str):
            archivos = [archivos]
        out = []
        for orden in itertools.permutations(archivos):
            self.n += 1
            self.run_ = self.corrida(dict(('c%d.txt' % i, list(antes) + BRIEF * (did == DID) + x + ['%s#' % did])
                                          for i, x in enumerate(orden)), 'in%d' % self.n)
            self.items = self.hallazgos(self.run_, did, 'MG-11')
            out.append((self.cobertura(self.run_, did, 'MG-11'),
                        [(f['object'], f['description']) for f in self.items]))
        for x in out[1:]:
            self.assertEqual(x, out[0])
        return out[0]


class TestRegla(_Ntp):

    def test_un_solo_hallazgo_con_y_sin_show_clock(self):
        self.assertEqual(self.mg11(asoc(MALO)), (('yes', SOLO_NTP), [('ntp', TEXTO)]))
        f = self.items[0]
        self.assertEqual((f['severity'], f['confidence']), ('medium', 'confirmed by output'))
        self.assertTrue(f['evidence_ref'].startswith('c0.txt:4'), f['evidence_ref'])
        self.assertEqual(self.mg11(asoc(MALO) + reloj()), (('yes', SOLO_NTP), [('ntp', TEXTO)]))
        for marca in '*.':   # show clock ya lo dice
            cob, items = self.mg11(asoc(MALO) + reloj(marca))
            self.assertEqual((cob, [o for o, _t in items]), (('yes', MARCA_SIN_REF), ['show clock']))
        self.assertEqual(self.hallazgos(self.run_, DID, 'MG-05'), [])

    def test_no_dispara(self):
        self.assertEqual(self.mg11(asoc(BUENO, OTRO)), (('yes', SOLO_NTP), []))
        # el servidor elegido va en una línea que la tabla no lee
        self.assertEqual(self.mg11(asoc('*~2001:DB8:95::5', '                   10.95.9.9  2  30  64  377  1.0  0.1  0.5',
                                        MALO)), (('yes', SOLO_NTP), []))
        self.assertEqual(self.mg11(estado(BUEN_ESTADO)), (('yes', SOLO_NTP), []))

    def test_solo_un_servidor_cuenta_como_elegido(self):
        """Ni las leyendas ni los mensajes de consola que empiezan con '*' apagan la regla."""
        for linea in ('*Nov 25 17:42:42.120: %SYS-5-CONFIG_I: Configured from console',
                      '*Nov 25 2026 17:42:42.120: %SYS-5-CONFIG_I: Configured from console',
                      '*17:42:42.120: %SYS-5-CONFIG_I: Configured from console',
                      '* master (synced), # master (unsynced), + selected, - candidate, ~ configured',
                      ' * sys_peer, # selected, + candidate, - outlyer, x falseticker, ~ configured',
                      '* Current time source, + Candidate , x False ticker',
                      '* - selected for sync, + -  peer mode(active),'):
            self.assertEqual(self.mg11(asoc(MALO, linea))[1], [('ntp', TEXTO)], linea)
        for linea in ('*~2001:DB8:95:0:0:0:0:5', '*~ntp-lab   10.95.9.9  2  30  64  377  1.0  0.1  0.5'):
            self.assertEqual(self.mg11(asoc(MALO, linea))[1], [], linea)

    def test_reach_con_refid_en_ceros(self):
        """0.0.0.0 es un refid en IOS y ASA (la columna es la de siempre) y una dirección local en NX-OS."""
        ceros = MALO.replace('.INIT.', '0.0.0.0')
        self.assertEqual(self.mg11(asoc(ceros)), (('yes', SOLO_NTP), [('ntp', TEXTO)]))
        fila = self.run_.tables['ntp_associations'][0]
        self.assertEqual((fila['reference'], fila['stratum'], fila['reach']), ('0.0.0.0', '16', '0'))
        fw = asa('lab-fw-95', 'show running-config', [])[:-1] + [
            'lab-fw-95# show ntp associations',
            '      address         ref clock     st  when  poll reach  delay  offset    disp',
            ' ~10.95.0.5         0.0.0.0           16     -    64    0     0.0    0.00  16000.']
        self.assertEqual(self.mg11(fw, 'lab-fw-95')[1], [('ntp', TEXTO)])
        nx = ['%s# show ntp peer-status' % DID, '    remote       local      st   poll   reach  delay   vrf',
              '=10.95.0.5     0.0.0.0    16   64     0      0.00000 default']
        self.assertEqual(self.mg11(nx)[1], [('ntp', TEXTO)])
        nx[2] = '=10.95.0.5     0.0.0.0    16   64     17     0.00121 default'
        self.assertEqual(self.mg11(nx)[1], [('ntp', TEXTO.replace('reach 0', 'reach 17'))])

    def test_no_evaluada(self):
        self.assertEqual(self.mg11([]), (('no', SIN_RELOJ), []))
        self.assertEqual(self.mg11(reloj()), (('no', SIN_REF), []))
        self.assertEqual(self.mg11(asoc()), (('no', SIN_RELOJ), []))   # sin servidores: es MG-05
        self.assertEqual(len(self.hallazgos(self.run_, DID, 'MG-05')), 1)
        # con filtro, el servidor elegido pudo quedar fuera
        self.assertEqual(self.mg11(asoc(MALO, cmd='show ntp associations | include 0.5')), (('no', DUDOSO), []))

    def test_truncada(self):
        b = N.Block('cisco', 'show ntp associations', 1, 'x.txt')
        b.lines = [(2, MALO)]
        for truncada, quiere in ((False, False), (True, None)):
            b.truncated = truncada
            dev = N.DeviceData()
            N.parse_ntp(b, dev, None)
            self.assertEqual([e['synced'] for e in dev.cfg['ntp_state']], [quiere])

    def test_servidores_en_el_texto(self):
        filas = [' ~10.95.0.%d  .INIT.  16  -  64  0  0.000  0.000  15937.' % i for i in range(1, 7)]
        texto = self.mg11(asoc(*filas))[1][0][1]
        self.assertTrue(texto.startswith('NTP is configured but not synchronized: 6 servers, none selected (10.95.0.1 '))
        self.assertTrue(texto.endswith('10.95.0.4 stratum 16, reach 0; ...).'), texto)

    def test_show_ntp_status(self):
        self.assertEqual(self.mg11(estado(MAL_ESTADO)), (('yes', SOLO_NTP), [('ntp', TEXTO_ESTADO)]))
        self.assertEqual(self.mg11(estado('Clock is synchronized, stratum 16, reference is 10.95.0.5'))[1],
                         [('ntp', 'NTP is not synchronized: show ntp status reports stratum 16.')])
        self.assertEqual(self.mg11(estado('Clock is unsynchronized, stratum 5, reference is 10.95.0.5'))[1],
                         [('ntp', 'NTP is not synchronized: show ntp status reports unsynchronized, stratum 5.')])
        self.assertEqual(self.mg11(asoc(MALO) + estado(MAL_ESTADO))[1], [('ntp', TEXTO)])
        # no dice qué servidores hay: MG-05 no cambia
        self.assertEqual(self.mg11(estado('%NTP is not enabled.')), (('no', SIN_RELOJ), []))
        self.assertEqual(self.hallazgos(self.run_, DID, 'MG-05'), [])
        self.assertEqual([c['parser'] for c in self.run_.tables['commands'] if 'ntp' in c['command']],
                         ['parse_ntp_status'])

    def test_uptime_menor_de_30_minutos(self):
        for texto, items in (('29 minutes', 0), ('30 minutes', 1), ('1 hour, 2 minutes', 1)):
            cob, hay = self.mg11(uptime(texto) + asoc(MALO))
            self.assertEqual((cob, len(hay)), (('yes', SOLO_NTP) if items else ('no', DUDOSO), items), texto)

    def test_formatos_de_uptime(self):
        for texto, quiere in (('2 weeks, 1 day', 21600), ('5 mins 30 secs', 5.5), ('10 days 2 hours', 14520),
                              ('0 day(s), 0 hour(s), 12 minute(s), 0 second(s)', 12), ('1w2d03:04:00', 13144),
                              ('5m30s', 5.5), ('12 min', 12), ('3:45', 225), ('10 days, 3:02', 14582), ('', None),
                              ('unknown', None)):
            self.assertEqual(N.uptime_minutes(texto), quiere, texto)

    def test_hora_de_fxos(self):
        fw = asa('lab-fw-95', 'show running-config', [])[:-1] + [
            'lab-fw-95# show clock detail', '17:50:00.000 UTC Wed Nov 25 2026', 'Time source is %s',
            'lab-fw-95# show ntp associations', MALO]
        for fuente, items in (('FXOS', 0), ('NTP', 1)):
            hay = self.mg11([x % fuente if '%s' in x else x for x in fw], 'lab-fw-95')
            self.assertEqual((hay[0], len(hay[1])), (('yes', SOLO_NTP) if items else ('no', SIN_REF), items))

    def test_desfase_medido(self):
        """Con referencia de hora se conservan el motivo y el hallazgo del desfase, sin negar que hay NTP."""
        ref = ['Captura iniciada 2026-11-25T19:50:00Z']
        cob, items = self.mg11(asoc(MALO) + reloj(), antes=ref)
        self.assertEqual((cob, [o for o, _t in items]), (('yes', 'evaluated'), ['clock offset', 'ntp']))
        self.assertNotIn('no NTP configured', items[0][1])
        self.assertIn('no NTP in the capture', self.mg11(reloj(), antes=ref)[1][0][1])

    def test_zona_desconocida(self):
        ref = ['Captura iniciada 2026-11-25T17:50:00Z']
        hora = '17:50:00.000 XYZ Wed Nov 25 2026'
        self.assertEqual(self.mg11(reloj('', hora), antes=ref),
                         (('no', 'time zone XYZ not recognized: the clock offset is not calculated'), []))
        self.assertEqual(self.mg11(asoc(MALO) + reloj('', hora), antes=ref), (('yes', SOLO_NTP), [('ntp', TEXTO)]))
        self.assertEqual(self.mg11(reloj('.', hora), antes=ref)[0], ('yes', 'evaluated'))


class TestVariasCapturas(_Ntp):

    def test_todas_sin_sincronizar(self):
        self.assertEqual(self.mg11([asoc(MALO), asoc(MALO, OTRO), estado(MAL_ESTADO)])[1],
                         [('ntp', 'NTP is configured but not synchronized: 2 servers, none selected (10.95.0.5 stratum '
                                  '16, reach 0; 10.95.0.6 stratum 16, reach 0).')])

    def test_se_contradicen(self):
        self.assertEqual(self.mg11([asoc(BUENO, OTRO), asoc(OTRO)]), (('no', DUDOSO), []))
        self.assertEqual(self.mg11([estado(BUEN_ESTADO), asoc(MALO)]), (('no', DUDOSO), []))
        # lo que show clock ya decía se conserva
        cob, items = self.mg11([estado(BUEN_ESTADO), asoc(MALO) + reloj('.')])
        self.assertEqual((cob, [o for o, _t in items]), (('yes', MARCA_SIN_REF), ['show clock']))

    def test_la_marca_de_show_clock_contra_ntp(self):
        """Lo que daba la 1.6.1 con la captura marcada primero sale en todos los órdenes (P-1, P-4)."""
        for otra in (asoc(BUENO) + reloj(), estado(BUEN_ESTADO) + reloj(), reloj()):
            for marcada in (reloj('.'), asoc(MALO) + reloj('.')):
                cob, items = self.mg11([marcada, otra])
                self.assertEqual((cob, [o for o, _t in items]), (('yes', MARCA_SIN_REF), ['show clock']))

    def test_la_marca_de_show_clock_en_una_sola(self):
        cob, items = self.mg11([asoc(MALO) + reloj('.'), asoc(MALO) + reloj()])
        self.assertEqual((cob, [o for o, _t in items]), (('yes', MARCA_SIN_REF), ['show clock']))
        self.assertEqual(len(self.mg11([asoc(MALO) + reloj('.'), asoc(MALO) + reloj('*')])[1]), 1)

    def test_el_uptime_es_el_de_su_archivo(self):
        self.assertEqual(self.mg11([uptime('5 minutes') + asoc(MALO), uptime('3 weeks') + asoc(MALO)])[1],
                         [('ntp', TEXTO)])
        # sin uptime en el archivo de NTP cuenta el de los otros
        self.assertEqual(self.mg11([uptime('5 minutes'), asoc(MALO)]), (('no', DUDOSO), []))


class TestOtrasPlataformas(_Ntp):

    def test_routeros(self):
        def ros(*lineas):
            return ['[admin@lab-ros-95] > /system ntp client print', '          enabled: yes',
                    '          servers: 10.95.0.5'] + list(lineas) + ['[admin@lab-ros-95] >']

        def correr(*lineas):
            self.n += 1
            run = self.corrida({'r.txt': ros(*lineas)}, 'in%d' % self.n)
            did = run.tables['devices'][0]['device_id']
            return (N.si_no(run.tables['ntp_associations'][0]['synced']), self.cobertura(run, did, 'MG-11'),
                    [f['description'] for f in self.hallazgos(run, did, 'MG-11')])
        for est in ('unsynchronized', 'waiting'):
            self.assertEqual(correr('           status: ' + est), ('no', ('yes', SOLO_NTP), [
                'NTP is configured but not synchronized: 1 server, none selected (10.95.0.5 status %s).' % est]))
        self.assertEqual(correr('           status: synchronized'), ('yes', ('yes', SOLO_NTP), []))
        self.assertEqual(correr(), ('no', ('no', SIN_RELOJ), []))   # RouterOS 6: no muestra el estado

    def test_aireos(self):
        for est, quiere in (('In Sync', True), ('Synched', True), ('Not Synched', False), ('Unsynchronized', False),
                            ('Not Tried', False), ('Out of Sync', False), ('AUTH DISABLED', None)):
            b = N.Block('hios', 'show time', 1, 'x.txt')
            b.lines = [(2, '       1           0            10.95.0.5      %s         AUTH DISABLED' % est)]
            dev = N.DeviceData()
            self.assertEqual(N.parse_aireos_time(b, dev, None), 1)
            self.assertEqual(dev.ntp_assoc[0]['synced'], bool(quiere), est)
            self.assertEqual([e['synced'] for e in dev.cfg['ntp_state']], [] if quiere is None else [quiere], est)

    def test_ise(self):
        lista = ['Configured NTP Servers:', '  10.95.0.5', '']
        tabla = ['     remote           refid      st t when poll reach   delay   offset  jitter',
                 ' 10.95.0.5       .INIT.          16 u    -   64    0    0.000    0.000   0.000']
        for lineas, quiere in ((lista, []), (lista + ['unsynchronised', '  polling server every 64 s'], [False]),
                               (lista + tabla, [False]),
                               (lista + ['synchronised to NTP server (10.95.0.5) at stratum 3'], [True])):
            b = N.Block('cisco', 'show ntp', 1, 'x.txt')
            b.lines = list(enumerate(lineas, 2))
            dev = N.DeviceData()
            N.parse_ntp(b, dev, None)
            self.assertEqual([e['synced'] for e in dev.cfg['ntp_state']], quiere, lineas)
        # la lista y la tabla nombran el mismo servidor: es uno; la leyenda no es un servidor elegido
        leyenda = ['* Current time source, + Candidate , x False ticker']
        ise = ['%s#show ntp' % DID] + lista + ['unsynchronised', '  polling server every 64 s']
        self.assertEqual(self.mg11(ise + tabla + leyenda)[1], [('ntp', TEXTO)])
        # ISE 3: la tabla de fuentes manda sobre la lista; con el servidor caído hay hallazgo
        self.assertEqual(self.mg11(['%s#show ntp' % DID] + lista +
                                   ['^? 10.95.0.5                     0   6     0     -     +0ns[   +0ns] +/-    0ns'] +
                                   leyenda), (('yes', SOLO_NTP), [(
                                       'ntp', TEXTO.replace('stratum 16', 'stratum 0'))]))
        # y con uno elegido, no; la lista sola sigue sin evaluarse
        self.assertEqual(self.mg11(['%s#show ntp' % DID] + lista +
                                   ['^* 10.95.0.5                     3   6   377    12   +12us[  +15us] +/-   25ms'] +
                                   leyenda), (('yes', SOLO_NTP), []))
        self.assertEqual(self.mg11(['%s#show ntp' % DID] + lista + leyenda), (('no', SIN_RELOJ), []))


class TestCatalogo(unittest.TestCase):

    def test_se_pide_show_ntp_status(self):
        for plat in ('cisco_asa', 'cisco_ios', 'cisco_iosxe'):
            self.assertIn('show ntp status', [c for c, _p, _r in N.COMMAND_CATALOG[plat]])


if __name__ == '__main__':
    unittest.main()
