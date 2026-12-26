# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (180-F, R-09): servidor de syslog sin camino (MG-13). Solo muestras sintéticas."""

import itertools
import os
import unittest

from tests.netcap.test_v150 import N, _Corrida

SW, FW, NX = 'lab-sw-97', 'lab-fw-97', 'lab-nx-97'
SIN_SYSLOG = 'no remote logging server in the captured running configuration'
DIRECCION = 'logging server configured by name, IPv6 or a special address'
CAPTURAS = 'the captures of the device disagree on the logging server or its path'
INTERFAZ = 'no interface output for the interface of the logging server'
TABLA = 'no complete routing table with routes for the VRF of the logging server'
VRF_NX = ('logging server without use-vrf: the complete routing tables of VRF default and management are needed and must '
          'give the same result')
SI = ('yes', 'evaluated')
VIEJA, NUEVA = '10:00:00 UTC Mon Nov 23 2026', '10:00:00 UTC Wed Nov 25 2026'
LEJOS = 'S        10.50.0.0/16 [1/0] via 10.97.0.254'
CERCA = 'S        10.99.0.0/16 [1/0] via 10.97.0.254'
DEFECTO = 'S*    0.0.0.0/0 [1/0] via 10.97.0.254'
OTRO_TEXTO = ['Connection closed by foreign host.', 'client_loop: send disconnect: Broken pipe', 'q', '^C',
              'Connection to 10.97.0.5 closed by remote host.',
              '=~=~=~=~=~=~=~=~=~=~=~= PuTTY log 2026.11.25 10:00:00 =~=~=~=~=~=~=~=~=~=~=~=',
              '*Nov 25 10:00:00.123: %LINK-3-UPDOWN: Interface GigabitEthernet0/2, changed state to down']
L2 = ['Default gateway is 10.97.0.1', '', 'Host               Gateway           Last Use    Total Uses  Interface',
      'ICMP redirect cache is empty']


def ios(*lineas, cmd='show running-config', sello=None, fin=('end',)):
    return (['%s#%s' % (SW, cmd), 'Building configuration...', '', 'Current configuration : 1000 bytes', '!'] +
            (['! Last configuration change at %s by admin' % sello] if sello else []) +
            ['version 15.2', '!', 'hostname %s' % SW, '!', 'interface Vlan1', ' ip address 10.97.0.5 255.255.255.0', '!'] +
            list(lineas) + list(fin))


def rutas(*filas, cmd='show ip route', gw='Gateway of last resort is not set'):
    return ['%s#%s' % (SW, cmd), 'Codes: L - local, C - connected, S - static', '', gw, ''] + list(filas) + \
        ['C     10.97.0.0/24 is directly connected, Vlan1']


def asa(*lineas, nameif='management', sello=None):
    return (['%s# show running-config' % FW, ': Saved', ':'] +
            ([': Written by admin at %s' % sello] if sello else []) +
            ['ASA Version 9.16(4)', '!', 'hostname %s' % FW, '!', 'interface GigabitEthernet0/1', ' nameif inside',
             ' security-level 100', ' ip address 10.96.0.1 255.255.255.0', '!', 'interface Management1/1',
             ' management-only', ' nameif %s' % nameif, ' security-level 0', ' ip address 10.97.0.2 255.255.255.0', '!'] +
            list(lineas) + ['!', ': end'])


def detalle(estado='up', proto='down', nameif='management'):
    return ['%s# show interface Management1/1' % FW,
            'Interface Management1/1 "%s", is %s, line protocol is %s' % (nameif, estado, proto),
            '  Hardware is en_vtun rev00, BW 1000 Mbps, DLY 10 usec']


def brief(estado, proto):
    return ['%s# show interface ip brief' % FW,
            'Interface                  IP-Address      OK? Method Status                Protocol',
            'GigabitEthernet0/1         10.96.0.1       YES CONFIG up                    up',
            'Management1/1              10.97.0.2       YES CONFIG %-21s %s' % (estado, proto)]


def nx(*lineas):
    return (['%s# show version' % NX, 'Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(8)',
             '%s# show running-config' % NX, '', '!Command: show running-config',
             '!Running configuration last done at: Wed Nov 25 17:00:00 2026', '', 'version 9.3(8) Bios:version',
             'hostname %s' % NX, 'feature interface-vlan', 'interface Vlan10', '  vrf member PROD',
             '  ip address 10.97.0.2/24'] + list(lineas))


def rutas_nx(cmd, **tablas):
    out = ['%s# %s' % (NX, cmd)]
    for vrf, pref in tablas.items():
        out += ['IP Route Table for VRF "%s"' % vrf, "'*' denotes best ucast next-hop", '',
                '%s, ubest/mbest: 1/0' % pref, '    *via 10.97.0.254, Vlan10, [1/0], 1w2d, static']
    return out


class _Syslog(_Corrida):
    n = 0

    def mg13(self, *archivos, did=SW):
        """(cobertura, [(objeto, texto)]) de MG-13, igual con los archivos en todos los órdenes."""
        out = []
        for orden in itertools.permutations(archivos):
            self.n += 1
            self.run_ = self.corrida(dict(('c%d.txt' % i, x + ['%s#' % did]) for i, x in enumerate(orden)),
                                     'in%d' % self.n)
            self.items = self.hallazgos(self.run_, did, 'MG-13')
            out.append((self.cobertura(self.run_, did, 'MG-13'), [(f['object'], f['description']) for f in self.items]))
        for x in out[1:]:
            self.assertEqual(x, out[0])
        return out[0]

    def crudo(self, texto, did):
        """Cobertura de MG-13 con un solo archivo, escrito tal cual."""
        self.n += 1
        d = os.path.join(self.work, 'crudo%d' % self.n)
        os.makedirs(d)
        with open(os.path.join(d, 'a.txt'), 'w', encoding='utf-8', newline='') as fh:
            fh.write(texto)
        run = N.run_pipeline(N.Options([d], d + '_out', quiet=True, run_time=N.SELFTEST_RUN_TIME))
        return self.cobertura(run, did, 'MG-13')

    def hay(self, *archivos, did=SW, n=1):
        cob, items = self.mg13(*archivos, did=did)
        self.assertEqual((cob, len(items)), (SI, n))
        return items

    def no_evaluada(self, motivo, *archivos, did=SW):
        self.assertEqual(self.mg13(*archivos, did=did), (('no', motivo), []))

    def bien(self, *archivos, did=SW):
        self.assertEqual(self.mg13(*archivos, did=did), (SI, []))


class TestTabla(_Syslog):
    """IOS e IOS-XE: ninguna ruta de la tabla de esa VRF contiene la IP."""

    def test_sin_ruta(self):
        self.assertEqual(self.hay(ios('logging host 10.99.0.9') + rutas(LEJOS)), [
            ('logging host 10.99.0.9', 'No route in the captured routing table contains the remote logging server '
             '10.99.0.9; 0 of 1 configured logging servers with a path.')])
        f = self.items[0]
        self.assertEqual((f['severity'], f['confidence']), ('medium', 'confirmed by output'))
        self.assertEqual(f['evidence_ref'], 'c0.txt:15-21;c0.txt:13')
        self.assertEqual(N.CHECKS['MG-13'][0], 'Remote logging server without a path')
        self.assertEqual(self.hallazgos(self.run_, SW, 'MG-06'), [])
        self.hay(ios('logging 10.99.0.9') + rutas(LEJOS))

    def test_con_ruta(self):
        for fila in (CERCA, DEFECTO):
            self.bien(ios('logging host 10.99.0.9') + rutas(LEJOS, fila))
        # 'ip default-network': hay salida por defecto sin ruta 0.0.0.0/0
        self.bien(ios('logging host 10.99.0.9') + rutas(LEJOS, gw='Gateway of last resort is 10.97.0.254 to network 10.50.0.0'))
        self.bien(ios('logging host 10.97.0.77') + rutas(LEJOS))

    def test_switch_de_capa_2(self):
        self.no_evaluada(TABLA, ios('logging host 10.99.0.9') + ['%s#show ip route' % SW] + L2)

    def test_tabla_parcial_o_truncada(self):
        c = ios('logging host 10.99.0.9')
        self.no_evaluada(TABLA, c)
        for cmd in ('show ip route static', 'show ip route connected', 'show ip route | include 10.',
                    'show ip route vrf CORP'):
            self.no_evaluada(TABLA, c + rutas(LEJOS, cmd=cmd))
        self.no_evaluada(TABLA, c + rutas('      10.0.0.0/8 is variably subnetted, 9 subnets, 2 masks', LEJOS))
        self.no_evaluada(TABLA, c + rutas(LEJOS, 'S ruta-que-no-se-lee 10.99.0.0/16 [1/0] via 10.97.0.254'))
        self.no_evaluada(TABLA, c + rutas('S     10.99.0.0 [1/0] via 10.97.0.254', LEJOS)[:-1] +
                         ['C     10.97.0.0 is directly connected, Vlan1'])   # sin máscara
        # una tabla parcial sí prueba que hay ruta, y una búsqueda también
        self.bien(c + rutas(CERCA, cmd='show ip route static'))
        self.no_evaluada(CAPTURAS, c + rutas(LEJOS) + ['%s#show ip route 10.99.0.9' % SW, 'Routing entry for 10.99.0.0/16',
                                                       '  Known via "static", distance 1, metric 0'])

    def test_tabla_cortada_en_el_paginador(self):
        c = ios('logging host 10.99.0.9')
        tabla = rutas(LEJOS)
        borra = '\x08' * 10 + ' ' * 10 + '\x08' * 10
        for corte in ([' --More-- '], [' --More-- ', ''], [' --More-- ' + borra + SW + '#'],
                      [' --More-- \r' + ' ' * 10 + '\r' + SW + '#'], ['\x1b[7m--More--\x1b[27m']):
            self.no_evaluada(TABLA, c + tabla + corte)
            self.no_evaluada(TABLA, c, tabla + corte)
        self.no_evaluada(TABLA, c + rutas(LEJOS, cmd='show ip route vrf *') + [' --More-- '])
        self.no_evaluada(TABLA, c + tabla + ['--\x1b[7mMore\x1b[27m--'])
        for fin in (' --More-- ', ' --More-- ' + borra):   # la marca al final de la línea de una ruta
            self.no_evaluada(TABLA, c + tabla[:-1] + [tabla[-1] + fin])
        # lo que sigue a la marca no es de la tabla
        for otro in OTRO_TEXTO:
            self.no_evaluada(TABLA, c + tabla + [' --More-- ', otro])
            self.no_evaluada(TABLA, c + tabla + [' --More-- ' + otro])
        # si la tabla sigue después de la marca, está entera
        for sigue in (['C     10.97.0.0/24 is directly connected, Vlan1'], ['S     10.51.0.0/16 [1/0] via 10.97.0.254'],
                      ['O E2     10.51.0.0/16', '           [110/20] via 10.97.0.254, 5d02h, Vlan1'],
                      ['               [1/0] via 10.97.0.253'],
                      ['Routing Table: VACIA', 'Gateway of last resort is not set'],
                      ['D     10.51.0.0/16 is a summary, 1w2d, Null0'],
                      ['S     10.51.0.0 255.255.0.0 [1/0] via 10.97.0.254'],
                      ['      10.0.0.0/24 is subnetted, 1 subnets',
                       'O        10.51.0.0 [110/2] via 10.97.0.254, 5d02h, Vlan1']):
            self.hay(c + tabla + [' --More-- '] + sigue)
            self.hay(c + tabla + [' --More-- ' + borra + sigue[0]] + sigue[1:])
            self.hay(c + tabla + [' --More-- '] + sigue + OTRO_TEXTO[-1:])
            self.no_evaluada(TABLA, c + tabla + [' --More-- '] + sigue + [' --More-- '] + OTRO_TEXTO[:1])
        self.bien(c + rutas(CERCA) + [' --More-- '])
        # --More-- como final del archivo, sin prompt ni salto de línea
        for fin in ('', '\n'):
            self.assertEqual(self.crudo('\n'.join(c + tabla + [' --More-- ']) + fin, SW), ('no', TABLA))

    def test_busqueda_con_prefijo_que_no_se_lee(self):
        # sigue como en la 1.6.1: el comando se lee y deja su fila, aunque el prefijo no sirva
        for prefijo in ('10.98.0.0/255.255.0.0', '10.98.0.0/33'):
            self.hay(ios('logging host 10.99.0.9') + rutas(LEJOS) + [
                '%s#show ip route 10.98.0.9' % SW, 'Routing entry for ' + prefijo,
                '  Known via "static", distance 1, metric 0'])
            self.assertEqual([r['status'] for r in self.run_.tables['commands'] if '10.98.0.9' in r['command']], ['parsed'])
            self.assertEqual(len(self.run_.tables['route_lookups']), 1)

    def test_vrf(self):
        c = ios('logging host 10.99.0.9 vrf CORP transport udp port 514')
        self.assertEqual(self.hay(c + rutas(LEJOS, cmd='show ip route vrf CORP') + rutas(DEFECTO)), [
            ('logging host 10.99.0.9 vrf CORP', 'No route in the captured routing table of VRF CORP contains the remote '
             'logging server 10.99.0.9; 0 of 1 configured logging servers with a path.')])
        self.bien(c + rutas(CERCA, cmd='show ip route vrf CORP') + rutas(LEJOS))
        # ajuste del arquitecto: sin la tabla de esa VRF, no evaluada
        self.no_evaluada(TABLA, c + rutas(LEJOS))
        self.no_evaluada(TABLA, c + rutas(LEJOS, cmd='show ip route vrf OTRA'))
        todas = ['%s#show ip route vrf *' % SW, 'Gateway of last resort is not set', '', DEFECTO, '',
                 'Routing Table: CORP', 'Gateway of last resort is not set', '', LEJOS]
        self.hay(c + todas)
        self.bien(ios('logging host 10.99.0.9') + todas)

    def test_varios_servidores(self):
        c = ios('logging host 10.99.0.9', 'logging host 10.99.0.9 transport tcp port 601', 'logging host 10.50.0.9',
                'logging host 10.98.0.9', 'logging host siem.example.com', 'logging host ipv6 2001:db8::9',
                'logging host ipv6 2001:db8::8')
        items = self.hay(c + rutas(LEJOS), n=2)
        self.assertEqual([o for o, _t in items], ['logging host 10.98.0.9', 'logging host 10.99.0.9'])
        for _o, t in items:
            self.assertTrue(t.endswith('; 1 of 6 configured logging servers with a path, 3 not evaluated.'), t)

    def test_nombre_ipv6_y_sin_servidor(self):
        for linea in ('logging host siem.example.com', 'logging host ipv6 2001:db8::9', 'logging host 2001:db8::9',
                      'logging host 255.255.255.255', 'logging host 239.1.1.9', 'logging host 127.0.0.1'):
            self.no_evaluada(DIRECCION, ios(linea) + rutas(LEJOS))
        self.no_evaluada(SIN_SYSLOG, ios('logging buffered 10000') + rutas(LEJOS))
        self.no_evaluada(SIN_SYSLOG, ['%s#show version' % SW, 'Cisco IOS Software, C2960X Software, Version 15.2(7)E'] +
                         rutas(LEJOS))
        self.no_evaluada(SIN_SYSLOG, ios('logging host 10.99.0.9', cmd='show startup-config') + rutas(LEJOS))


class TestNxos(_Syslog):

    def test_use_vrf(self):
        c = nx('logging server 10.99.0.9 5 use-vrf management')
        self.assertEqual([o for o, _t in self.hay(c + rutas_nx('show ip route vrf management', management='10.50.0.0/16'),
                                                  did=NX)], ['logging host 10.99.0.9 vrf management'])
        self.bien(c + rutas_nx('show ip route vrf all', default='10.50.0.0/16', management='0.0.0.0/0'), did=NX)
        self.no_evaluada(TABLA, c + rutas_nx('show ip route', default='10.50.0.0/16'), did=NX)
        c = nx('logging server 10.99.0.9 5 use-vrf default')
        self.hay(c + rutas_nx('show ip route', default='10.50.0.0/16'), did=NX)
        self.no_evaluada(TABLA, c + rutas_nx('show ip route | include 10', default='10.50.0.0/16'), did=NX)

    def test_configuracion_truncada(self):
        # NX-OS no imprime 'end': cortada a media línea, o tras una línea entera si el archivo acaba ahí sin prompt (COR-4), no
        # dice que falte el servidor. Con el prompt detrás está entera hasta donde se ve, y contradice a la otra
        con = nx('logging server 10.99.0.9 5 use-vrf default') + rutas_nx('show ip route', default='10.50.0.0/16')
        for i, (fin, esperado) in enumerate((('', SI), ('\n', SI), ('\n%s# \n' % NX, ('no', CAPTURAS)))):
            d = os.path.join(self.work, 'corte%d' % i)
            os.makedirs(d)
            for name, texto in (('a.txt', '\n'.join(con + ['%s# ' % NX]) + '\n'), ('b.txt', '\n'.join(nx('logg')) + fin)):
                with open(os.path.join(d, name), 'w', encoding='utf-8', newline='') as fh:
                    fh.write(texto)
            run = N.run_pipeline(N.Options([d], d + '_out', quiet=True, run_time=N.SELFTEST_RUN_TIME))
            self.assertEqual(self.cobertura(run, NX, 'MG-13'), esperado)

    def test_tabla_cortada(self):
        c = nx('logging server 10.99.0.9 5 use-vrf default') + rutas_nx('show ip route', default='10.50.0.0/16')
        self.assertEqual(self.crudo('\n'.join(c + ['%s#' % NX]) + '\n', NX), SI)
        self.assertEqual(self.crudo('\n'.join(c) + '\n', NX), ('no', TABLA))   # el archivo acaba sin prompt (COR-4)
        self.assertEqual(self.crudo('\n'.join(c + ['10.99.0.0/1']), NX), ('no', TABLA))   # a media línea
        self.no_evaluada(TABLA, c + ['--More--'], did=NX)
        for otro in OTRO_TEXTO:
            self.no_evaluada(TABLA, c + ['--More--', otro], did=NX)
        self.hay(c[:-1] + ['--More--', c[-1]], did=NX)
        self.hay(c + ['--More--', 'IP Route Table for VRF "VACIA"'], did=NX)
        self.hay(c + ['--More--', '10.51.0.0/16, ubest/mbest: 1/0', '    *via 10.97.0.254, Vlan10, [1/0], 1w2d, static'],
                 did=NX)

    def test_sin_use_vrf(self):
        c = nx('logging server 10.99.0.9')
        todas = 'show ip route vrf all'
        self.hay(c + rutas_nx(todas, default='10.50.0.0/16', management='10.51.0.0/16'), did=NX)
        self.bien(c + rutas_nx(todas, default='10.99.0.0/16', management='0.0.0.0/0'), did=NX)
        self.no_evaluada(VRF_NX, c + rutas_nx(todas, default='10.50.0.0/16', management='0.0.0.0/0'), did=NX)
        self.no_evaluada(VRF_NX, c + rutas_nx('show ip route', default='10.50.0.0/16'), did=NX)


class TestInterfaz(_Syslog):
    """ASA y FTD: la interfaz que nombra la línea está caída o apagada en la salida de interfaces."""

    C = asa('logging host management 10.8.0.9')

    def test_interfaz_de_administracion_caida(self):
        self.assertEqual(self.hay(self.C + detalle(), did=FW), [
            ('logging host management 10.8.0.9', 'Remote logging server 10.8.0.9 uses interface management '
             '(Management1/1), which is down; 0 of 1 configured logging servers with a path.')])
        f = self.items[0]
        self.assertEqual((f['severity'], f['confidence']), ('medium', 'confirmed by output'))
        self.assertEqual(f['evidence_ref'], 'c0.txt:23;c0.txt:19')
        for salida in (detalle('administratively down'), brief('administratively down', 'down')):
            self.assertIn('which is administratively down;', self.hay(self.C + salida, did=FW)[0][1])
        self.hay(self.C + brief('down', 'down'), did=FW)
        self.hay(self.C + brief('up', 'down'), did=FW)
        self.hay(self.C + detalle(nameif='MANAGEMENT'), did=FW)   # el ASA no distingue mayúsculas en el nameif
        self.hay(asa('logging host MANAGEMENT 10.8.0.9') + detalle(), did=FW)
        self.hay(asa('logging host management 10.8.0.9', nameif='MANAGEMENT') + brief('down', 'down'), did=FW)

    def test_ftd(self):
        c = [x.replace('ASA Version 9.16(4)', 'NGFW Version 7.2.5') for x in self.C]
        self.hay(['> show version', '-----------[ %s ]-----------' % FW,
                  'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.2.5 (Build 208)'] +
                 c + detalle(), did=FW)
        self.assertEqual(self.equipo(self.run_, FW)['platform'], 'cisco_ftd')

    def test_arriba(self):
        self.bien(self.C + detalle(proto='up'), did=FW)
        self.bien(self.C + brief('up', 'up'), did=FW)

    def test_no_evaluada(self):
        self.no_evaluada(INTERFAZ, self.C, did=FW)
        self.no_evaluada(INTERFAZ, asa('logging host otra 10.8.0.9') + detalle(), did=FW)
        # la otra unidad del par no es este equipo
        self.no_evaluada(INTERFAZ, self.C + ['%s# failover exec mate show interface Management1/1' % FW] + detalle()[1:],
                         did=FW)
        self.no_evaluada(DIRECCION, asa('logging host management 2001:db8::9') + detalle(), did=FW)
        self.no_evaluada(SIN_SYSLOG, asa('logging enable') + detalle(), did=FW)

    def test_nameif_de_show_nameif(self):
        c = ['%s# show running-config logging' % FW, 'logging enable', 'logging host management 10.8.0.9']
        nameif = ['%s# show nameif' % FW, 'Interface                Name                     Security',
                  'Management1/1            management                 0']
        version = ['%s# show version' % FW, 'Cisco Adaptive Security Appliance Software Version 9.16(4)']
        self.hay(version + c + nameif + brief('down', 'down'), did=FW)
        self.no_evaluada(INTERFAZ, version + c + brief('down', 'down'), did=FW)

    def test_otra_plataforma(self):
        run = self.corrida({'a.txt': ['admin@lab-er-97:~$ show version', 'Version:      v2.0.9', 'admin@lab-er-97:~$ ']})
        self.assertEqual(self.cobertura(run, 'lab-er-97', 'MG-13'), ('no', 'only ASA, FTD, IOS, IOS-XE and NX-OS'))


class TestVariasCapturas(_Syslog):
    """P-1, P-2 y P-4: _Syslog.mg13 corre los archivos en todos los órdenes."""

    def test_configuracion_y_salida_en_archivos_distintos(self):
        self.hay(ios('logging host 10.99.0.9'), rutas(LEJOS))
        self.bien(ios('logging host 10.99.0.9'), rutas(CERCA))
        self.hay(TestInterfaz.C, detalle(), did=FW)

    def test_tablas_y_estados_que_se_contradicen(self):
        c = ios('logging host 10.99.0.9')
        self.no_evaluada(CAPTURAS, c + rutas(LEJOS), c + rutas(CERCA))
        self.no_evaluada(CAPTURAS, c, rutas(LEJOS), rutas(LEJOS, CERCA))
        self.hay(c + rutas(LEJOS), c + rutas(LEJOS))
        a = TestInterfaz.C
        self.no_evaluada(CAPTURAS, a + detalle(), a + detalle(proto='up'), did=FW)
        self.no_evaluada(CAPTURAS, a + detalle(), asa('logging host management 10.8.0.9', nameif='otra'), did=FW)
        otra = [x.replace('Management1/1', 'Management1/2') for x in a + detalle()]   # el nameif pasó a otra interfaz
        self.no_evaluada(CAPTURAS, a + detalle(), otra, did=FW)
        self.assertIn('is administratively down;', self.hay(a + detalle(), a + brief('administratively down', 'down'),
                                                            did=FW)[0][1])

    def test_vale_la_captura_mas_reciente(self):
        linea = 'logging host 10.99.0.9'
        vieja, nueva = ios(linea, sello=VIEJA), ios(linea, sello=NUEVA)
        self.hay(vieja + rutas(CERCA), nueva + rutas(LEJOS))
        self.bien(vieja + rutas(LEJOS), nueva + rutas(CERCA))
        # la tabla es de antes del cambio: no dice nada del servidor de hoy
        self.no_evaluada(TABLA, ios(sello=VIEJA) + rutas(LEJOS), nueva)
        # en ASA la hora es la de guardado
        linea = 'logging host management 10.8.0.9'
        vieja, nueva = [asa(linea, sello=x) for x in ('10:00:00.000 UTC Mon Nov 23 2026', '10:00:00.000 UTC Wed Nov 25 2026')]
        self.hay(vieja + detalle(proto='up'), nueva + detalle(), did=FW)
        self.bien(vieja + detalle(), nueva + detalle(proto='up'), did=FW)

    def test_servidor_que_solo_esta_en_una(self):
        con, sin = 'logging host 10.99.0.9', 'logging buffered 10000'
        self.no_evaluada(SIN_SYSLOG, ios(con, sello=VIEJA) + rutas(LEJOS), ios(sin, sello=NUEVA) + rutas(LEJOS))
        self.hay(ios(sin, sello=VIEJA) + rutas(LEJOS), ios(con, sello=NUEVA) + rutas(LEJOS))
        self.no_evaluada(CAPTURAS, ios(con) + rutas(LEJOS), ios(sin) + rutas(LEJOS))
        # una truncada, o una con un filtro que quita la línea, no dice que falte
        self.hay(ios(con) + rutas(LEJOS), ios(sin, fin=()) + rutas(LEJOS))
        self.hay(ios(con) + rutas(LEJOS), ios(sin, cmd='show running-config | exclude logging') + rutas(LEJOS))
        self.no_evaluada(CAPTURAS, ios(con) + rutas(LEJOS), ios(sin, cmd='show running-config | exclude snmp') + rutas(LEJOS))


if __name__ == '__main__':
    unittest.main()
