# -*- coding: utf-8 -*-
"""ConfigParser 1.5.0 / Netcap: configuración filtrada por exclusión (D26), referencia de hora (D27) y CSV
que no es del FMC (D28). Solo muestras sintéticas."""

import contextlib
import csv
import datetime
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
MOTOR = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'motor')
if MOTOR not in sys.path:
    sys.path.insert(0, MOTOR)

import netcap_parser as N  # noqa: E402

MOTIVO = 'line excluded by the capture filter'
STAMP = '10:00:00 UTC Tue Apr 28 2026'


def ios(host, cmd, body, stamp=STAMP):
    """Running-config de IOS con el comando dado (con o sin filtro) y su terminador."""
    return (['%s#%s' % (host, cmd), 'Building configuration...', '', 'Current configuration : 2048 bytes', '!',
             '! Last configuration change at %s by admin' % stamp, '!', 'version 15.2', '!', 'hostname %s' % host,
             '!'] + body + ['!', 'end', ''])


def ntp_ios(host, synced=True):
    """show ntp associations de IOS/ASA: una asociación sincronizada o la salida sin servidores."""
    rows = ['*~10.70.0.51      .GPS.            1     45     64   377  1.234   0.123  0.456'] if synced else []
    return (['%s#show ntp associations' % host, '',
             '  address         ref clock       st   when   poll reach  delay  offset   disp'] + rows +
            [' * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured', '%s#' % host])


def asa(host, cmd, body):
    return (['%s# %s' % (host, cmd), ': Saved', ':', 'ASA Version 9.12(4)', '!', 'hostname %s' % host, '!',
             'interface GigabitEthernet0/0', ' nameif outside', ' security-level 0',
             ' ip address 10.71.0.1 255.255.255.0', '!'] + body + [': end', '%s# ' % host])


IOS_BODY = ['interface GigabitEthernet0/1', ' ip address 10.70.1.1 255.255.255.0', '!',
            'access-list 10 permit 10.70.0.0 0.0.0.255', '!',
            'line vty 0 4', ' access-class 10 in', ' transport input ssh']


class _Corrida(unittest.TestCase):

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_v150_')

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def corrida(self, archivos, sub='in'):
        d = os.path.join(self.work, sub)
        os.makedirs(d)
        for name, lines in archivos.items():
            with open(os.path.join(d, name), 'w', encoding='utf-8', newline='') as fh:
                fh.write('\n'.join(lines) + '\n')
        return N.run_pipeline(N.Options([d], os.path.join(self.work, sub + '_out'), quiet=True,
                                        run_time=N.SELFTEST_RUN_TIME))

    @staticmethod
    def cobertura(run, did, check):
        rows = [(c['evaluated'], c['reason']) for c in run.tables['checks_coverage']
                if c['device_id'] == did and c['check'] == check]
        return rows[0] if rows else None

    @staticmethod
    def hallazgos(run, did, check):
        return [f for f in run.tables['finding_items'] if f['device_id'] == did and f['check'] == check]

    @staticmethod
    def equipo(run, did):
        return next(r for r in run.tables['devices'] if r['device_id'] == did)


class TestConfiguracionFiltrada(_Corrida):
    """Criterios (a) a (i) de D26 (docs/ARQUITECTURA.md §17)."""

    def test_a_ios_filtrado_sin_ntp_con_asociacion_sincronizada(self):
        run = self.corrida({'sw.txt': ios('lab-sw-70', N.RUNNING_CONFIG_FILTER, IOS_BODY) + ntp_ios('lab-sw-70')})
        self.assertEqual(self.cobertura(run, 'lab-sw-70', 'MG-05'), ('yes', 'evaluated'))
        self.assertEqual(self.hallazgos(run, 'lab-sw-70', 'MG-05'), [])
        dev = run.registry['lab-sw-70']
        self.assertEqual(dev.config_scope(), 'filtrada')
        self.assertTrue(dev.config_hides('ntp server 192.0.2.1 key 1'))
        fila = self.equipo(run, 'lab-sw-70')
        self.assertEqual(fila['config_complete'], 'no')
        self.assertEqual(fila['config_filter'], 'password|passwd|secret|key|community|snmp-server|authentication|://')
        # B (D27) agregó clock_ref después de config_filter; la 1.8.0 (180-B), dos columnas más
        self.assertEqual(N.TABLE_COLUMNS['devices'][-4:-2], ['config_filter', 'clock_ref'])
        self.assertIn('config_filter', N.COLUMN_LABELS)

    def test_b_ios_filtrado_sin_ntp_ni_salida_operativa(self):
        run = self.corrida({'sw.txt': ios('lab-sw-71', N.RUNNING_CONFIG_FILTER, IOS_BODY)})
        self.assertEqual(N.MOTIVO_FILTRO, MOTIVO)
        self.assertEqual(self.cobertura(run, 'lab-sw-71', 'MG-05'), ('no', MOTIVO))
        self.assertEqual(self.hallazgos(run, 'lab-sw-71', 'MG-05'), [])
        # comandos_faltantes: pide el comando operativo que resuelve MG-05, no vuelve a pedir la configuración
        rows = [r for r in N.missing_command_rows(run, run.devices, run.tables) if r['device_id'] == 'lab-sw-71']
        ntp = [r for r in rows if r['command'] == 'show ntp associations']
        self.assertEqual(len(ntp), 1)
        self.assertIn('MG-05 not evaluated (%s)' % MOTIVO, ntp[0]['reason'])
        self.assertFalse([r for r in rows if r['command'].startswith('show running-config')])
        # mgmt_plane sigue la misma regla por fila
        mp = dict((r['item'], r['evaluated']) for r in run.tables['mgmt_plane'] if r['device_id'] == 'lab-sw-71'
                  and r['evidence'] == '')
        self.assertEqual((mp['ntp'], mp['snmp'], mp['password_storage'], mp['logging_host']), ('no', 'no', 'no', 'yes'))

    def test_c_mg06_con_y_sin_logging_host(self):
        run = self.corrida({'a.txt': ios('lab-sw-72', N.RUNNING_CONFIG_FILTER, IOS_BODY + ['logging host 10.72.0.50']),
                            'b.txt': ios('lab-sw-73', N.RUNNING_CONFIG_FILTER, IOS_BODY)})
        self.assertEqual(self.cobertura(run, 'lab-sw-72', 'MG-06'), ('yes', 'evaluated'))
        self.assertEqual(self.hallazgos(run, 'lab-sw-72', 'MG-06'), [])
        self.assertEqual(self.cobertura(run, 'lab-sw-73', 'MG-06'), ('yes', 'evaluated'))
        h = self.hallazgos(run, 'lab-sw-73', 'MG-06')
        self.assertEqual(len(h), 1)
        self.assertNotIn('full configuration', h[0]['description'])
        self.assertIn('filter that does not remove those lines', h[0]['description'])
        # MG-01, MG-02 (IOS) y MG-03 se evalúan con el filtro recomendado; MG-04, MG-07 y MG-10 no
        for check in ('MG-01', 'MG-02', 'MG-03', 'FW-11'):
            self.assertEqual(self.cobertura(run, 'lab-sw-73', check), ('yes', 'evaluated'), check)
        for check in ('MG-04', 'MG-07', 'MG-10'):
            self.assertEqual(self.cobertura(run, 'lab-sw-73', check), ('no', MOTIVO), check)

    def test_d_asa_filtrado_con_ntp_vacio(self):
        run = self.corrida({'fw.txt': asa('lab-fw-74', N.RUNNING_CONFIG_FILTER,
                                          ['access-list OUT extended permit ip any any',
                                           'access-group OUT in interface outside']) +
                            ntp_ios('lab-fw-74', synced=False)})
        self.assertEqual(run.registry['lab-fw-74'].config_scope(), 'filtrada')
        self.assertEqual(self.cobertura(run, 'lab-fw-74', 'MG-05'), ('yes', 'evaluated'))
        h = self.hallazgos(run, 'lab-fw-74', 'MG-05')
        self.assertEqual([x['confidence'] for x in h], [N.CONF_OUTPUT])
        for check in ('FW-11', 'FW-12'):
            self.assertEqual(self.cobertura(run, 'lab-fw-74', check), ('yes', 'evaluated'), check)

    def test_e_nxos_exclude_encadenados_y_dell_except(self):
        nx = ['lab-nx-75# ' + N.RUNNING_CONFIG_FILTER_NXOS, '', '!Command: show running-config',
              '!Running configuration last done at: Tue Apr 28 10:00:00 2026', '', 'version 9.3(8) Bios:version 05.45',
              'hostname lab-nx-75', 'feature ssh', '', 'interface Ethernet1/1', '  description enlace', '',
              'lab-nx-75# ']
        dell10 = ['lab-dl-76# show running-configuration | except password | no-more', '! Version 10.5.2.0',
                  'hostname lab-dl-76', 'interface ethernet1/1/1', ' no shutdown', 'lab-dl-76# ']
        dell9 = ['lab-dl-77#show running-config | except secret', 'Current Configuration ...', '! Version 9.14(2.4)',
                 'hostname lab-dl-77', 'interface TenGigabitEthernet 1/1', ' no shutdown', 'end', 'lab-dl-77#']
        run = self.corrida({'nx.txt': nx, 'dl10.txt': dell10, 'dl9.txt': dell9})
        esperado = {'lab-nx-75': 'password;passwd;secret;key;community;snmp-server;authentication;://',
                    'lab-dl-76': 'password', 'lab-dl-77': 'secret'}
        for did, filtro in esperado.items():
            self.assertEqual(run.registry[did].config_scope(), 'filtrada', did)
            self.assertEqual(self.equipo(run, did)['config_filter'], filtro, did)
            self.assertEqual(self.equipo(run, did)['config_complete'], 'no', did)

    def test_f_include_section_begin_siguen_parciales(self):
        class Ctx(object):
            file = 't.txt'

            def set_hostname(self, name, source):
                pass

            def platform(self, name):
                pass

        for cmd in ('show running-config | include ntp', 'show running-config | section line vty',
                    'show running-config | begin line vty', 'show running-config | exclude ntp | include log',
                    'show running-config interface Gi0/1 | exclude description', 'show running-config | exclude end'):
            dev = N.DeviceData()
            block = N.Block('cisco', cmd, 1, 't.txt')
            block.buffer = True
            for i, line in enumerate(['version 15.2', 'hostname lab-sw-78', 'line vty 0 4', 'end'], 2):
                block.add(i, line)
            N.parse_cisco_running_config(block, dev, Ctx())
            self.assertEqual(dev.config_scope(), 'parcial', cmd)
            self.assertIsNone(dev.config_blocks[-1]['exclude'], cmd)
            self.assertFalse(dev.config_blocks[-1]['complete'], cmd)
            self.assertFalse(block.truncated, cmd)

    def test_g_exclude_logging_deja_mg06_sin_evaluar(self):
        run = self.corrida({'sw.txt': ios('lab-sw-79', 'show running-config | exclude logging', IOS_BODY)})
        self.assertEqual(self.cobertura(run, 'lab-sw-79', 'MG-06'), ('no', MOTIVO))
        self.assertEqual(self.hallazgos(run, 'lab-sw-79', 'MG-06'), [])
        # el resto se evalúa: el filtro no quita sus líneas (sin NTP en la configuración -> hallazgo MG-05)
        self.assertEqual(self.cobertura(run, 'lab-sw-79', 'MG-05'), ('yes', 'evaluated'))
        self.assertEqual(len(self.hallazgos(run, 'lab-sw-79', 'MG-05')), 1)
        self.assertEqual(self.cobertura(run, 'lab-sw-79', 'MG-04'), ('yes', 'evaluated'))

    def test_h_configuracion_completa_igual_que_antes(self):
        """Resultados de 1.4.0 para las mismas muestras (capturados con el código de main antes del cambio)."""
        run = self.corrida({'sw.txt': ios('lab-sw-80', 'show running-config', IOS_BODY + ['ip http server']),
                            'fw.txt': asa('lab-fw-81', 'show running-config',
                                          ['access-list OUT extended permit ip any any', 'logging host outside 10.81.0.9',
                                           'telnet 0.0.0.0 0.0.0.0 outside'])})
        checks = ('MG-01', 'MG-02', 'MG-03', 'MG-04', 'MG-05', 'MG-06', 'MG-07', 'MG-10', 'FW-11', 'FW-12')
        obtenido = dict(((c['device_id'], c['check']), (c['evaluated'], c['reason']))
                        for c in run.tables['checks_coverage'] if c['check'] in checks)
        self.assertEqual(obtenido, ANTES_COBERTURA)
        obtenido = sorted((f['device_id'], f['check'], f['description'], f['confidence'])
                          for f in run.tables['finding_items'] if f['check'] in checks)
        self.assertEqual(obtenido, ANTES_HALLAZGOS)
        obtenido = sorted((r['device_id'], r['item'], r['value_sanitized'], r['evaluated'])
                          for r in run.tables['mgmt_plane'])
        self.assertEqual(obtenido, ANTES_MGMT)
        for did in ('lab-sw-80', 'lab-fw-81'):
            self.assertEqual(self.equipo(run, did)['config_filter'], '')
            self.assertEqual(self.equipo(run, did)['config_complete'], 'yes')
            self.assertEqual(run.registry[did].config_scope(), 'completa')

    def test_i_dos_capturas_filtradas_se_evalua_una(self):
        nueva = ios('lab-sw-82', N.RUNNING_CONFIG_FILTER, IOS_BODY + ['logging host 10.82.0.50'],
                    stamp='10:00:00 UTC Tue Apr 28 2026')
        vieja = ios('lab-sw-82', N.RUNNING_CONFIG_FILTER, IOS_BODY, stamp='09:00:00 UTC Mon Apr 27 2026')
        run = self.corrida({'a.txt': nueva, 'b.txt': vieja})
        dev = run.registry['lab-sw-82']
        self.assertEqual([cb['file'] for cb in dev.config_blocks], ['a.txt'])
        self.assertEqual(self.hallazgos(run, 'lab-sw-82', 'MG-06'), [])
        msg = dict((f['file'], f['message']) for f in run.tables['files'])
        self.assertIn('filtered configuration of lab-sw-82 replaced by the one in a.txt', msg['b.txt'])
        # Con la misma marca, la completa sin filtro gana a la filtrada (en cualquier orden de archivos)
        completa = ios('lab-sw-83', 'show running-config', IOS_BODY + ['ntp server 10.83.0.51'])
        filtrada = ios('lab-sw-83', N.RUNNING_CONFIG_FILTER, IOS_BODY)
        for archivos in ({'a.txt': completa, 'b.txt': filtrada}, {'a.txt': filtrada, 'b.txt': completa}):
            run = self.corrida(archivos, sub='in%d' % len(os.listdir(self.work)))
            dev = run.registry['lab-sw-83']
            self.assertEqual(len(dev.config_blocks), 1)
            self.assertTrue(dev.config_blocks[0]['complete'])
            self.assertEqual(dev.config_scope(), 'completa')
            self.assertEqual(self.hallazgos(run, 'lab-sw-83', 'MG-05'), [])


class TestExclusiones(unittest.TestCase):
    """Criterio (j): exclusiones() con tabla de casos."""

    def test_j_tabla_de_casos(self):
        casos = [
            ('show running-config', None),
            (N.RUNNING_CONFIG_FILTER, ['password|passwd|secret|key|community|snmp-server|authentication|://']),
            (N.RUNNING_CONFIG_FILTER_NXOS, ['password', 'passwd', 'secret', 'key', 'community', 'snmp-server',
                                            'authentication', '://']),
            ('show run | ex password', ['password']),
            ('show running-config | except secret | no-more', ['secret']),
            ('show running-config | grep -v key', ['key']),
            ('show running-config | egrep -v key|secret', ['key|secret']),
            ('show running-config | nomore', []),
            ('show running-config | exclude a b ', ['a b']),
            ('show running-config | include ntp', False),
            ('show running-config | section line', False),
            ('show running-config | begin line', False),
            ('show running-config | count ntp', False),
            ('show running-config | exclude password | include ntp', False),
            ('show running-config | grep key', False),
            ('show running-config | exclude', False),
            ('show running-config || exclude x', False),
            ('show running-config | exclude (password', False),
            ('show running-config | exclude [secret', False),
        ]
        for cmd, esperado in casos:
            self.assertEqual(N.exclusiones(cmd), esperado, cmd)

    def test_j_guion_bajo_de_ios(self):
        p = N.patron_exclusion('_10_')
        for linea in ('access-list 10 permit any', ' access-class 10 in', 'x(10)', '10'):
            self.assertTrue(p.search(linea), linea)
        for linea in ('access-list 110 permit any', 'vlan 100'):
            self.assertFalse(p.search(linea), linea)
        self.assertTrue(N.patron_exclusion('[_]').search('a_b'))     # dentro de una clase es literal
        self.assertTrue(N.patron_exclusion(r'a\_b').search('a_b'))   # escapado es literal
        self.assertFalse(N.patron_exclusion('Password').search('password'))   # sensible a mayúsculas


# --- Resultados de 1.4.0 (main, 29547ff) para test_h -----------------------------------------------------------

_SIN_CRED = ('no', 'no access credentials in the captured evidence')
_EV = ('yes', 'evaluated')
ANTES_COBERTURA = {
    ('lab-fw-81', 'FW-11'): _EV, ('lab-fw-81', 'FW-12'): _EV, ('lab-fw-81', 'MG-01'): _EV,
    ('lab-fw-81', 'MG-02'): _EV, ('lab-fw-81', 'MG-03'): ('no', 'only IOS/IOS-XE'), ('lab-fw-81', 'MG-04'): _EV,
    ('lab-fw-81', 'MG-05'): _EV, ('lab-fw-81', 'MG-06'): _EV, ('lab-fw-81', 'MG-07'): _SIN_CRED,
    ('lab-fw-81', 'MG-10'): _EV,
    ('lab-sw-80', 'FW-11'): _EV, ('lab-sw-80', 'FW-12'): ('no', 'only ASA with configuration'),
    ('lab-sw-80', 'MG-01'): _EV, ('lab-sw-80', 'MG-02'): _EV, ('lab-sw-80', 'MG-03'): _EV,
    ('lab-sw-80', 'MG-04'): _EV, ('lab-sw-80', 'MG-05'): _EV, ('lab-sw-80', 'MG-06'): _EV,
    ('lab-sw-80', 'MG-07'): _SIN_CRED, ('lab-sw-80', 'MG-10'): _EV}
_CFG = 'confirmed by config'
ANTES_HALLAZGOS = [
    ('lab-fw-81', 'FW-11', 'ACL "OUT" defined with no access-group or other reference. Contains permit ip any any.', _CFG),
    ('lab-fw-81', 'FW-12', 'Interface outside (GigabitEthernet0/0, security-level 0) without an inbound ACL: '
     'filtering relies on the security levels.', _CFG),
    ('lab-fw-81', 'MG-01', 'Telnet management permitted: "telnet 0.0.0.0 0.0.0.0 outside".', _CFG),
    ('lab-fw-81', 'MG-05', 'No NTP server in the full configuration.', _CFG),
    # C-03 con C-12: el ASA tiene 'logging host' sin 'logging enable': no envía nada
    ('lab-fw-81', 'MG-06', 'Remote logging is configured but logging is off.', _CFG),
    ('lab-sw-80', 'MG-03', 'Unencrypted HTTP server enabled.', _CFG),
    ('lab-sw-80', 'MG-05', 'No NTP server in the full configuration.', _CFG),
    ('lab-sw-80', 'MG-06', 'No remote logging server in the full configuration.', _CFG)]
_NC = '(not configured)'
ANTES_MGMT = sorted(
    [('lab-fw-81', k, _NC, 'yes') for k in ('aaa', 'http_access', 'http_server', 'ntp', 'password_storage', 'snmp',
                                            'ssh_access', 'timezone')] +
    [('lab-fw-81', 'logging_host', 'logging host outside 10.81.0.9', 'yes'),
     ('lab-fw-81', 'telnet_access', 'telnet 0.0.0.0 0.0.0.0 outside', 'yes')] +
    [('lab-sw-80', k, _NC, 'yes') for k in ('aaa', 'http_access', 'logging_host', 'ntp', 'password_storage', 'snmp',
                                            'telnet_access', 'timezone')] +
    [('lab-sw-80', 'http_server', 'ip http server', 'yes'),
     ('lab-sw-80', 'ssh_access', 'line vty 0 4 transport input ssh; access-class 10', 'yes')])


SIN_REF = 'no time reference with an explicit time zone in the capture'
MARCA_SIN_REF = ('show clock flag evaluated; the clock offset was not measured because the capture has no time '
                 'reference with an explicit time zone')


def reloj(host, hora='14:00:00.000 UTC Fri Dec 4 2026', previas=()):
    """Captura de IOS con show clock y show ip interface brief (líneas previas: encabezado del archivo)."""
    return list(previas) + [
        '%s#show clock' % host, hora,
        '%s#show ip interface brief' % host,
        'Interface              IP-Address      OK? Method Status                Protocol',
        'GigabitEthernet0/0     10.80.0.1       YES NVRAM  up                    up', '%s#exit' % host]


class TestReferenciaHora(_Corrida):
    """D27: la referencia del desfase sale de la captura, nunca de la hora de la corrida."""

    @staticmethod
    def equipo(run, did):
        return [d for d in run.tables['devices'] if d['device_id'] == did][0]

    @staticmethod
    def mg11(run, did, obj):
        return [f for f in run.tables['finding_items'] if f['device_id'] == did and f['check'] == 'MG-11' and
                f['object'] == obj]

    def test_a_sello_en_el_encabezado(self):
        run = self.corrida({'lab-r-80.txt': reloj('lab-r-80', previas=[
            'Captura iniciada 2026-12-04T15:43:03Z por el operador'])})
        dev = self.equipo(run, 'lab-r-80')
        self.assertAlmostEqual(int(dev['clock_offset_s']), -6183, delta=60)
        self.assertEqual(dev['clock_ref'], 'lab-r-80.txt:1')
        f = self.mg11(run, 'lab-r-80', 'clock offset')
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]['confidence'], 'inferred')
        self.assertIn('-6183 s', f[0]['description'])
        self.assertIn('file header', f[0]['description'])
        self.assertIn('lab-r-80.txt:1', f[0]['evidence_ref'])
        self.assertEqual(self.cobertura(run, 'lab-r-80', 'MG-11'), ('yes', 'evaluated'))

    def test_b_sin_sello_no_se_mide(self):
        run = self.corrida({
            'lab-r-80.txt': reloj('lab-r-80'),
            # Un sello sin zona nunca es referencia
            'lab-r-85.txt': reloj('lab-r-85', previas=['Captura iniciada 2026-12-04T15:43:03 hora local']),
            # La marca '*' de show clock no depende de la referencia: su hallazgo se conserva
            'lab-r-86.txt': reloj('lab-r-86', hora='*14:00:00.000 UTC Fri Dec 4 2026')})
        for did in ('lab-r-80', 'lab-r-85', 'lab-r-86'):
            dev = self.equipo(run, did)
            self.assertEqual((dev['clock_offset_s'], dev['clock_ref']), ('', ''), did)
            self.assertEqual(self.mg11(run, did, 'clock offset'), [], did)
        for did in ('lab-r-80', 'lab-r-85'):
            self.assertEqual(self.cobertura(run, did, 'MG-11'), ('no', SIN_REF), did)
        # Ajuste en F (D30): con la marca y sin referencia hay hallazgo, así que la cobertura es «si» con motivo fijo
        self.assertEqual(self.cobertura(run, 'lab-r-86', 'MG-11'), ('yes', MARCA_SIN_REF))
        self.assertEqual(self.mg11(run, 'lab-r-80', 'show clock'), [])
        self.assertEqual(len(self.mg11(run, 'lab-r-86', 'show clock')), 1)

    def test_c_sello_en_el_nombre_del_archivo(self):
        run = self.corrida({'lab-r-81_20261204T1543Z.txt': reloj('lab-r-81')})
        dev = self.equipo(run, 'lab-r-81')
        self.assertEqual(dev['clock_ref'], 'lab-r-81_20261204T1543Z.txt')
        self.assertEqual(int(dev['clock_offset_s']), -6180)
        self.assertIn('file name', self.mg11(run, 'lab-r-81', 'clock offset')[0]['description'])

    def test_sello_con_zona_en_el_prefijo_de_show_clock(self):
        run = self.corrida({'lab-r-82.txt': ['[2026-12-04T09:43:03-06:00] lab-r-82#show clock',
                                             '[2026-12-04T09:43:03-06:00] 14:00:00.000 UTC Fri Dec 4 2026',
                                             '[2026-12-04T09:43:04-06:00] lab-r-82#exit'],
                            'lab-r-87.txt': ['[2026-12-04 15:43:03] lab-r-87#show clock',
                                             '[2026-12-04 15:43:03] 14:00:00.000 UTC Fri Dec 4 2026',
                                             '[2026-12-04 15:43:04] lab-r-87#exit']})
        dev = self.equipo(run, 'lab-r-82')
        self.assertEqual((int(dev['clock_offset_s']), dev['clock_ref']), (-6183, 'lab-r-82.txt:1'))
        self.assertEqual(self.equipo(run, 'lab-r-87')['clock_ref'], '')   # el prefijo sin zona no es referencia

    def test_d_hora_de_corrida_distinta_tablas_identicas(self):
        archivos = {'lab-r-80.txt': reloj('lab-r-80', previas=['Captura 2026-12-04T15:43:03Z']),
                    'lab-r-86.txt': reloj('lab-r-86', hora='*14:00:00.000 UTC Fri Dec 4 2026')}
        d = os.path.join(self.work, 'in')
        os.makedirs(d)
        for name, lines in archivos.items():
            with open(os.path.join(d, name), 'w', encoding='utf-8', newline='') as fh:
                fh.write('\n'.join(lines) + '\n')
        tablas = []
        for i, rt in enumerate((datetime.datetime(2026, 12, 4, 15, 45, tzinfo=datetime.timezone.utc),
                                datetime.datetime(2027, 6, 30, 3, 0, tzinfo=datetime.timezone.utc))):
            out = os.path.join(self.work, 'o%d' % i)
            N.run_pipeline(N.Options([d], out, quiet=True, run_time=rt))
            carpeta = os.path.join(out, 'export', 'tables')
            tablas.append({})
            for n in sorted(os.listdir(carpeta)):
                with open(os.path.join(carpeta, n), 'rb') as fh:
                    tablas[-1][n] = fh.read()
        self.assertEqual(sorted(tablas[0]), sorted(tablas[1]))
        for n in tablas[0]:
            self.assertEqual(tablas[0][n], tablas[1][n], n)
        self.assertIn(b'lab-r-80.txt:1', tablas[0]['devices.csv'])

    def test_e_clock_timezone_y_summer_time(self):
        cfg = ['clock timezone EST -5', 'clock summer-time EST recurring']
        run = self.corrida({
            'lab-r-83.txt': reloj('lab-r-83', '10:00:00.000 EST Wed Jul 15 2026', ['Captura 2026-07-15T14:00:00Z'])
            + ios('lab-r-83', 'show running-config', cfg),
            'lab-r-88.txt': reloj('lab-r-88', '10:00:00.000 EST Tue Dec 15 2026', ['Captura 2026-12-15T15:00:00Z'])
            + ios('lab-r-88', 'show running-config', cfg),
            # Con nombres distintos decide la abreviatura de show clock (MXV no está en la tabla)
            'lab-r-89.txt': reloj('lab-r-89', '10:00:00.000 MXV Wed Jul 15 2026', ['Captura 2026-07-15T15:00:00Z'])
            + ios('lab-r-89', 'show running-config', ['clock timezone MX -6 0', 'clock summer-time MXV recurring'])})
        self.assertEqual(self.equipo(run, 'lab-r-83')['clock_offset_s'], 0)   # julio: UTC-4
        self.assertEqual(self.equipo(run, 'lab-r-88')['clock_offset_s'], 0)   # diciembre: UTC-5
        self.assertEqual(self.equipo(run, 'lab-r-89')['clock_offset_s'], 0)   # MXV: UTC-5

    def test_f_la_anotacion_gana_al_sello_del_encabezado(self):
        run = self.corrida({'lab-r-84.txt': [
            '#### HERRAMIENTA [2026-12-04T15:00:00.000Z UTC equipo local] INICIO lab-r-84',
            'lab-r-84#show clock', '14:00:00.000 UTC Fri Dec 4 2026',
            '#### HERRAMIENTA [2026-12-04T14:30:00.000Z UTC equipo local] hora UTC tras show clock',
            'lab-r-84#exit']})
        dev = self.equipo(run, 'lab-r-84')
        self.assertEqual((int(dev['clock_offset_s']), dev['clock_ref']), (-1800, 'lab-r-84.txt:4'))
        f = self.mg11(run, 'lab-r-84', 'clock offset')
        self.assertIn('annotated by the capture tool', f[0]['description'])
        self.assertEqual(f[0]['confidence'], 'inferred')


class TestCsvNoReconocido(unittest.TestCase):
    """Criterios (a), (b) y (c) de D28 (docs/ARQUITECTURA.md §17)."""

    SECRETOS = ('Valor7qZ93kXw', 'Clave8mW42pRt')

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_v150c_')

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def escribir(self, nombre, data):
        d = os.path.join(self.work, 'in')
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, nombre), 'wb') as fh:
            fh.write(data)
        return d

    def main(self, entrada, sub='out'):
        o = os.path.join(self.work, sub)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = N.main(['--input', entrada, '--output', o])
        return code, o, out.getvalue() + err.getvalue()

    @staticmethod
    def tabla(o, nombre):
        with open(os.path.join(o, 'export', 'tables', nombre + '.csv'), encoding='utf-8-sig', newline='') as fh:
            return list(csv.DictReader(fh))

    def test_a_csv_con_secretos_y_prompt_se_omite_sin_procesarlo(self):
        csv_txt = ('equipo_zq,usuario_zq,clave_zq\r\nlab-x#show version,admin,%s\r\nlab-sw-01,oper_zq,%s\r\n'
                   % self.SECRETOS)
        entrada = self.escribir('claves.csv', csv_txt.encode('utf-8'))
        code, o, consola = self.main(entrada)
        self.assertEqual(code, 2)
        self.assertEqual(self.tabla(o, 'devices'), [])
        fila, = self.tabla(o, 'files')
        self.assertEqual((fila['file'], fila['status'], fila['message']),
                         ('claves.csv', 'skipped_unsupported', N.CSV_UNRECOGNIZED_MESSAGE))
        self.assertEqual(int(fila['size_bytes']), len(csv_txt.encode('utf-8')))
        self.assertEqual(len(fila['sha256']), 64)
        self.assertEqual((fila['encoding'], fila['line_endings'], fila['devices'], fila['images_ignored']),
                         ('', '', '', '0'))
        paquete = '\n'.join(N._read_all_outputs(o).values())   # export/, export.zip (y su xlsx) y local_only/
        for v in self.SECRETOS + ('lab-x', 'lab-sw-01', 'usuario_zq', 'oper_zq'):
            self.assertNotIn(v, paquete)
            self.assertNotIn(v, consola)
        self.assertIn('claves.csv: skipped_unsupported', consola)

    def test_a_el_procesador_de_texto_no_lee_el_csv(self):
        entrada = self.escribir('captura.csv', b'lab-x#show version\nCisco IOS Software, Version 15.2(4)E\nlab-x#\n')
        llamadas = []
        original = N._m_corrida.FileProcessor.process

        def espia(fp):
            llamadas.append(fp.info.name)
            return original(fp)
        N._m_corrida.FileProcessor.process = espia
        try:
            run = N.run_pipeline(N.Options([entrada], os.path.join(self.work, 'o'), quiet=True,
                                           run_time=N.SELFTEST_RUN_TIME))
        finally:
            N._m_corrida.FileProcessor.process = original
        self.assertEqual(llamadas, [])
        self.assertEqual((run.files[0].status, run.files[0].message, run.files[0].kind),
                         ('skipped_unsupported', N.CSV_UNRECOGNIZED_MESSAGE, ''))
        self.assertEqual(run.registry, {})
        self.assertEqual(run.exit_code, 2)

    def test_b_csv_de_eventos_del_fmc_igual_que_antes(self):
        csv_txt = ('Device,Source IP,Destination IP,Destination Port / ICMP Code,Protocol,Action,Connections\n'
                   'lab-ftd-09,10.80.0.10,10.80.1.20,443 (https) / tcp,tcp,Allow,5\n'
                   'lab-ftd-09,10.80.0.10,10.80.1.20,443 (https) / tcp,tcp,Allow,2\n'
                   'lab-ftd-09,10.80.0.11,10.80.1.21,22 (ssh) / tcp,tcp,Block,1\n')
        entrada = self.escribir('eventos.csv', csv_txt.encode('utf-8'))
        run = N.run_pipeline(N.Options([entrada], os.path.join(self.work, 'o'), quiet=True,
                                       run_time=N.SELFTEST_RUN_TIME))
        info = run.files[0]
        self.assertEqual((info.status, info.kind, info.rows, info.message, info.encoding, info.line_endings),
                         ('parsed', 'fmc_connection_events', 3, 'fmc_connection_events: 3 rows', 'utf-8', 'LF'))
        self.assertEqual(sorted(int(f['connections']) for f in run.tables['flows']), [1, 7])
        # la muestra del FMC de samples/ conserva su resultado esperado
        samples = os.path.join(HERE, 'samples')
        with open(os.path.join(samples, 'expected', 'expected_results.json'), encoding='utf-8') as fh:
            esperado = json.load(fh)['run']['files']['08_fmc_connection_events_lab-ftd-01.csv']
        run = N.run_pipeline(N.Options([os.path.join(samples, 'inputs', '08_fmc_connection_events_lab-ftd-01.csv')],
                                       os.path.join(self.work, 'o2'), quiet=True, run_time=N.SELFTEST_RUN_TIME))
        info = run.files[0]
        self.assertEqual({'status': info.status, 'kind': info.kind, 'rows': info.rows},
                         dict((k, esperado[k]) for k in ('status', 'kind', 'rows')))

    def test_c_xlsx_se_omite_con_su_mensaje_fijo(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as zf:
            zf.writestr('xl/sharedStrings.xml', '<sst><si><t>lab-x#show version</t></si><si><t>%s</t></si></sst>'
                        % self.SECRETOS[0])
        entrada = self.escribir('hoja.xlsx', buf.getvalue())
        code, o, consola = self.main(entrada)
        self.assertEqual(code, 2)
        fila, = self.tabla(o, 'files')
        self.assertEqual((fila['status'], fila['message']),
                         ('skipped_unsupported', 'Unsupported format. ' + N.UNSUPPORTED_EXTENSIONS['.xlsx']))
        paquete = '\n'.join(N._read_all_outputs(o).values())
        for v in (self.SECRETOS[0], 'lab-x'):
            self.assertNotIn(v, paquete)
            self.assertNotIn(v, consola)


if __name__ == '__main__':
    unittest.main()
