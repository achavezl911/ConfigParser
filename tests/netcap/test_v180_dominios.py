# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (180-D, R-06): dominio THIRD-PARTY, filas vrf:<nombre> de zones_map.csv, 'vrf member' de NX-OS y
RT-03 con dos equipos. Solo muestras sintéticas."""

import itertools
import os
import unittest
from unittest import mock

from tests import test_orquestador as TO
from tests.netcap.test_v150 import N, _Corrida

CABECERA = 'device,interface_or_zone,domain'
MIE = '17:42:42 UTC Wed Nov 25 2026'
JUE = '08:00:00 UTC Thu Nov 26 2026'


def ios(host, ifaces, cambio=None, cmd='show running-config', extra=()):
    """Configuración completa de IOS; ifaces: [(interfaz, línea de VRF o '', IP)]."""
    out = ['%s#%s' % (host, cmd), 'Using 2048 out of 65536 bytes' if 'startup' in cmd else
           'Current configuration : 2048 bytes', '!']
    if cambio:
        out.append('! Last configuration change at %s by netadmin' % cambio)
    out += ['version 17.3', '!', 'hostname ' + host, '!']
    for nombre, vrf, ip in ifaces:
        out += ['interface ' + nombre] + ([' ' + vrf] if vrf else []) + [' ip address %s 255.255.255.0' % ip, '!']
    return out + list(extra) + ['end', '', host + '#']


def nxos(ifaces, cambio=None, extra=()):
    out = ['lab-nx-80# show running-config', '', '!Command: show running-config']
    if cambio:
        out.append('!Running configuration last done at: ' + cambio)
    out += ['', 'version 9.3(8) Bios:version', 'hostname lab-nx-80', 'feature interface-vlan']
    for nombre, vrf, ip in ifaces:
        out += ['interface ' + nombre] + (['  ' + vrf] if vrf else []) + ['  ip address %s/24' % ip]
    return out + ['', 'lab-nx-80# '] + list(extra)


def ruta(host, vrf, salto, interfaz):
    return ['%s#show ip route vrf %s' % (host, vrf), 'Routing Table: ' + vrf, 'Codes: L - local, C - connected, S - static',
            '', 'Gateway of last resort is not set', '', '      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks',
            'S        10.50.0.0/16 [1/0] via ' + salto,
            'C        %s.0/24 is directly connected, %s' % (salto.rsplit('.', 1)[0], interfaz), '', host + '#']


def asa(cuerpo=(), prov=(' nameif PROV', ' vrf forwarding VENDOR'), ip_prov='10.83.0.1'):
    return ['lab-fw-80# show running-config', ': Saved', ':', 'ASA Version 9.16(4)', '!', 'hostname lab-fw-80', '!',
            'interface GigabitEthernet0/0', ' nameif outside', ' security-level 0',
            ' ip address 203.0.113.2 255.255.255.0', '!',
            'interface GigabitEthernet0/2', ' nameif OT_NET', ' security-level 90', ' ip address 10.82.0.1 255.255.255.0',
            '!', 'interface GigabitEthernet0/3'] + list(prov) + [
                ' security-level 40', ' ip address %s 255.255.255.0' % ip_prov, '!'] + list(cuerpo) + [': end', '', 'lab-fw-80# ']


NAT = ['lab-fw-80# show nat detail', 'Manual NAT Policies (Section 1)',
       '1 (OT_NET) to (PROV) source static PLC1 PLC1_PUB', '    translate_hits = 5, untranslate_hits = 7',
       '    Source - Origin: 10.82.0.10/32, Translated: 10.83.0.10/32', '', 'lab-fw-80# ']


class _Mapas(_Corrida):

    def correr(self, archivos, zonas=None, redes=None, **opciones):
        """Corre con las filas dadas de zones_map.csv y networks_map.csv; deja run.log en self.bitacora."""
        self.n = getattr(self, 'n', 0) + 1
        d = os.path.join(self.work, 'in%d' % self.n)
        os.makedirs(d)
        for nombre, lineas in archivos.items():
            with open(os.path.join(d, nombre), 'w', encoding='utf-8', newline='') as fh:
                fh.write('\n'.join(lineas) + '\n')
        mapas = {}
        for clave, cab, filas in (('zones', CABECERA, zonas), ('networks', 'cidr,domain', redes)):
            if filas is not None:
                mapas[clave] = os.path.join(self.work, '%s%d.csv' % (clave, self.n))
                with open(mapas[clave], 'w', encoding='utf-8') as fh:
                    fh.write('\n'.join([cab] + list(filas)) + '\n')
        salida = os.path.join(self.work, 'out%d' % self.n)
        run = N.run_pipeline(N.Options([d], salida, quiet=True, run_time=N.SELFTEST_RUN_TIME, **dict(mapas, **opciones)))
        with open(os.path.join(salida, 'local_only', 'run.log'), encoding='utf-8') as fh:
            self.bitacora = [x for x in fh.read().splitlines() if x.startswith('zones_map.csv: ')]
        return run

    @staticmethod
    def interfaces(run, did):
        return dict((r['interface'], (r['vrf'], r['domain'], r['domain_source'])) for r in run.tables['interfaces']
                    if r['device_id'] == did)

    def en_los_dos_ordenes(self, uno, otro, zonas, did):
        """Los dos archivos con los nombres en los dos órdenes: las interfaces deben salir iguales. Las devuelve."""
        salidas = [self.interfaces(self.correr({'a.txt': x, 'b.txt': y}, zonas), did) for x, y in ((uno, otro), (otro, uno))]
        self.assertEqual(salidas[0], salidas[1])
        return salidas[0]


class TestMapa(_Mapas):

    def resolver(self, *filas, redes=()):
        ruta_z, ruta_n = os.path.join(self.work, 'z.csv'), os.path.join(self.work, 'n.csv')
        for r, lineas in ((ruta_z, [CABECERA] + list(filas)), (ruta_n, ['cidr,domain'] + list(redes))):
            with open(r, 'w', encoding='utf-8') as fh:
                fh.write('\n'.join(lineas) + '\n')
        return N.DomainResolver(N.DomainResolver.load_zones(ruta_z), N.DomainResolver.load_networks(ruta_n))

    @staticmethod
    def interfaz(vrf='PLANT', nombre='Vlan10', nameif=''):
        return {'interface': nombre, 'nameif': nameif, 'vrf': vrf, 'ipv4': '10.80.1.1', 'prefix_len': 24}

    def test_third_party_en_los_dos_mapas(self):
        r = self.resolver('*,PROV,third-party', redes=['198.51.100.0/24,THIRD-PARTY'])
        self.assertEqual(r.resolve_zone('sw', 'prov'), ('THIRD-PARTY', 'zones_map'))
        self.assertEqual(r.by_ip('198.51.100.7'), 'THIRD-PARTY')
        with self.assertRaises(N.FatalError):
            self.resolver('*,PROV,PARTNER')

    def test_third_party_nunca_se_infiere(self):
        for nombre in ('THIRD-PARTY', 'THIRD_PARTY', 'VENDOR', 'PARTNER', 'PROVIDER'):
            self.assertIsNone(N.domain_heuristic(nombre))

    def test_orden_nombre_vrf_red_inferido(self):
        red = ['10.80.0.0/16,MGMT']
        filas = ['*,Vlan10,EXTERNAL', 'sw,vrf:PLANT,OT']
        self.assertEqual(self.resolver(*filas, redes=red).resolve_iface('sw', self.interfaz()), ('EXTERNAL', 'zones_map'))
        self.assertEqual(self.resolver(filas[1], redes=red).resolve_iface('sw', self.interfaz()), ('OT', 'zones_map_vrf'))
        self.assertEqual(self.resolver(redes=red).resolve_iface('sw', self.interfaz('OT_1')), ('MGMT', 'networks_map'))
        self.assertEqual(self.resolver().resolve_iface('sw', self.interfaz('OT_1')), ('OT', 'INFERRED'))

    def test_la_fila_del_equipo_gana_a_la_de_todos(self):
        filas = ['*,vrf:PLANT,IT', 'SW,vrf:PLANT,OT']
        for orden in (filas, filas[::-1]):
            r = self.resolver(*orden)
            self.assertEqual(r.resolve_iface('sw', self.interfaz()), ('OT', 'zones_map_vrf'))
            self.assertEqual(r.resolve_iface('otro', self.interfaz()), ('IT', 'zones_map_vrf'))

    def test_vrf_sin_distinguir_mayusculas_y_no_es_un_nombre(self):
        r = self.resolver('*,VRF: Plant,OT')
        self.assertEqual(r.resolve_iface('sw', self.interfaz('pLANT'))[0], 'OT')
        self.assertEqual(r.resolve_iface('sw', self.interfaz('PLANT2')), ('UNKNOWN', ''))
        self.assertEqual(r.resolve_iface('sw', self.interfaz('')), ('UNKNOWN', ''))      # sin VRF nunca coincide
        self.assertEqual(r.resolve_iface('sw', self.interfaz('', 'PLANT')), ('UNKNOWN', ''))
        self.assertEqual(r.resolve_zone('sw', 'plant'), ('UNKNOWN', ''))                 # una zona no tiene VRF

    def test_fila_sin_coincidencia_en_run_log(self):
        sw = ios('lab-sw-80', [('Vlan10', 'vrf forwarding PLANT', '10.80.1.1')])
        self.correr({'a.txt': sw}, ['*,vrf:plant,OT', '*,vrf:Vendor,THIRD-PARTY', 'lab-sw-99,vrf:PLANT,IT', '*,Vlan99,IT'])
        self.assertEqual(self.bitacora, ['zones_map.csv: vrf:Vendor did not match any interface',
                                         'zones_map.csv: vrf:PLANT did not match any interface'])
        self.correr({'a.txt': sw}, ['*,vrf:PLANT,OT', 'lab-sw-80,vrf:PLANT,IT', '*,Vlan10,IT'])
        self.assertEqual(self.bitacora, [])


class TestVrfSinNombre(TO.Base):

    def test_cfg_07(self):
        for fila in ('*,vrf:,OT', '*,VRF:  ,OT'):
            self.poner(*TO.LIMPIAS)
            self.config('zones_map.csv', CABECERA + '\n' + fila + '\n')
            code, _out, err = self.correr()
            self.assertEqual(code, 1)
            self.assertIn('ERROR [CFG-07]: Invalid row in config/zones_map.csv: vrf: without a name (use vrf:<name>).', err)


class TestVrfDeLaConfiguracion(_Mapas):

    def test_vrf_member_de_nxos(self):
        cap = nxos([('Vlan10', 'vrf member PLANT', '10.80.1.2'), ('Vlan20', 'vrf member default', '10.80.2.2'),
                    ('Vlan30', '', '10.80.3.2')])
        run = self.correr({'a.txt': cap}, ['*,vrf:PLANT,OT', '*,vrf:default,IT'])
        self.assertEqual(self.interfaces(run, 'lab-nx-80'), {
            'Vlan10': ('PLANT', 'OT', 'zones_map_vrf'), 'Vlan20': ('', 'UNKNOWN', ''), 'Vlan30': ('', 'UNKNOWN', '')})
        self.assertEqual(self.bitacora, ['zones_map.csv: vrf:default did not match any interface'])
        self.assertEqual(run.tables['vrfs'], [])   # la tabla vrfs no cambia: solo interfaces.vrf

    def test_la_lee_el_parser(self):
        cap = nxos([('Vlan10', 'vrf member PLANT', '10.80.1.2')])
        with mock.patch.dict(N.run_pipeline.__globals__, interface_vrfs=mock.Mock()):   # sin la revisión entre capturas
            run = self.correr({'a.txt': cap})
        self.assertEqual(self.interfaces(run, 'lab-nx-80')['Vlan10'][0], 'PLANT')

    def test_las_formas_de_ios(self):
        cap = ios('lab-sw-80', [('Vlan10', 'vrf forwarding PLANT', '10.80.1.1'), ('Vlan20', 'ip vrf forwarding CORP', '10.80.2.1')])
        run = self.correr({'a.txt': cap}, ['*,vrf:PLANT,OT', '*,vrf:CORP,IT'])
        self.assertEqual(self.interfaces(run, 'lab-sw-80'), {
            'Vlan10': ('PLANT', 'OT', 'zones_map_vrf'), 'Vlan20': ('CORP', 'IT', 'zones_map_vrf')})
        self.assertEqual([r['vrf'] for r in run.tables['vrfs']], ['CORP', 'PLANT'])


class TestVariasCapturas(_Mapas):
    ZONAS = ['*,vrf:PLANT,OT', '*,vrf:FIELD,OT', '*,vrf:CORP,IT']

    @staticmethod
    def sw(vrf, cambio=None, **kw):
        return ios('lab-sw-80', [('Vlan10', vrf and 'vrf forwarding ' + vrf, '10.80.1.1')], cambio, **kw)

    def test_vale_la_mas_reciente(self):
        self.assertEqual(self.en_los_dos_ordenes(self.sw('PLANT', MIE), self.sw('CORP', JUE), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('CORP', 'IT', 'zones_map_vrf')})
        self.assertEqual(self.en_los_dos_ordenes(self.sw('PLANT', MIE), self.sw('', JUE), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('', 'UNKNOWN', '')})

    def test_nxos_vale_la_mas_reciente(self):
        def nx(vrf, cambio):
            return nxos([('Vlan10', 'vrf member ' + vrf, '10.80.1.2')], cambio)
        self.assertEqual(self.en_los_dos_ordenes(nx('PLANT', 'Mon Nov 23 09:00:00 2026'), nx('CORP', 'Thu Nov 26 09:00:00 2026'),
                                                 self.ZONAS, 'lab-nx-80'), {'Vlan10': ('CORP', 'IT', 'zones_map_vrf')})
        self.assertEqual(self.en_los_dos_ordenes(nx('PLANT', None), nx('CORP', None), self.ZONAS, 'lab-nx-80'),
                         {'Vlan10': ('unknown', 'UNKNOWN', '')})

    def test_asa_con_la_hora_en_show_version(self):
        def fw(vrf, hora):
            return ['lab-fw-80# show version', '', 'Cisco Adaptive Security Appliance Software Version 9.16(4)', '',
                    'Configuration last modified by enable_15 at %s' % hora, 'lab-fw-80# '] + asa(
                        prov=(' nameif PROV', ' vrf forwarding ' + vrf))
        ifaces = self.en_los_dos_ordenes(fw('PLANT', '17:45:38.259 UTC Nov 16 2026'), fw('CORP', '17:45:38.259 UTC Nov 26 2026'),
                                         self.ZONAS, 'lab-fw-80')
        self.assertEqual(ifaces['GigabitEthernet0/3'], ('CORP', 'IT', 'zones_map_vrf'))

    def test_sin_hora_y_contradictorias(self):
        for otra in ('CORP', ''):
            self.assertEqual(self.en_los_dos_ordenes(self.sw('PLANT'), self.sw(otra), self.ZONAS, 'lab-sw-80'),
                             {'Vlan10': ('unknown', 'UNKNOWN', '')})
        self.assertEqual(self.bitacora, ['zones_map.csv: vrf:FIELD did not match any interface',
                                         'zones_map.csv: vrf:CORP did not match any interface'])

    def test_contradictorias_con_el_mismo_dominio(self):
        self.assertEqual(self.en_los_dos_ordenes(self.sw('PLANT'), self.sw('FIELD'), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('unknown', 'OT', 'zones_map_vrf')})
        # la fila de la interfaz gana al VRF: la contradicción no la toca
        self.assertEqual(self.en_los_dos_ordenes(self.sw('PLANT'), self.sw('CORP'), self.ZONAS + ['*,Vlan10,MGMT'], 'lab-sw-80'),
                         {'Vlan10': ('unknown', 'MGMT', 'zones_map')})
        # un dominio inferido en parte es inferido
        self.assertEqual(self.en_los_dos_ordenes(self.sw('PLANT'), self.sw('OT_1'), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('unknown', 'OT', 'INFERRED')})

    @staticmethod
    def show_vrf(vrf):
        return ['lab-sw-80#show vrf', '  Name                             Default RD            Protocols   Interfaces',
                '  %-32s <not set>             ipv4        Vl10' % vrf, '', 'lab-sw-80#']

    def test_comando_show_en_otro_archivo(self):
        config = self.sw('PLANT', JUE)
        self.assertEqual(self.en_los_dos_ordenes(config, self.show_vrf('PLANT'), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('PLANT', 'OT', 'zones_map_vrf')})
        self.assertEqual(self.en_los_dos_ordenes(config, self.show_vrf('CORP'), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('unknown', 'UNKNOWN', '')})
        # el show que viene con una configuración anterior es tan viejo como ella
        self.assertEqual(self.en_los_dos_ordenes(config, self.sw('CORP', MIE) + self.show_vrf('CORP'), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('PLANT', 'OT', 'zones_map_vrf')})

    def test_ip_brief_de_nxos(self):
        def brief(vrf):
            return ['lab-nx-80# show ip interface brief vrf all', 'IP Interface Status for VRF "%s"(3)' % vrf,
                    'Interface            IP Address      Interface Status',
                    'Vlan10               10.80.1.2       protocol-up/link-up/admin-up', 'lab-nx-80# ']
        config = nxos([('Vlan10', 'vrf member PLANT', '10.80.1.2')])
        self.assertEqual(self.en_los_dos_ordenes(config, brief('PLANT'), self.ZONAS, 'lab-nx-80'),
                         {'Vlan10': ('PLANT', 'OT', 'zones_map_vrf')})
        for otra in ('CORP', 'default'):
            self.assertEqual(self.en_los_dos_ordenes(config, brief(otra), self.ZONAS, 'lab-nx-80'),
                             {'Vlan10': ('unknown', 'UNKNOWN', '')})
        self.assertEqual(self.en_los_dos_ordenes(nxos([('Vlan10', '', '10.80.1.2')]), brief('default'), self.ZONAS, 'lab-nx-80'),
                         {'Vlan10': ('', 'UNKNOWN', '')})
        run = self.correr({'a.txt': brief('PLANT') + brief('PLANT')})
        dev = run.registry['lab-nx-80']
        dev.vrf_shown += dev.vrf_shown   # una fila repetida no se conserva
        dev.dedupe_lists()
        self.assertEqual(len(dev.vrf_shown), 2)

    @staticmethod
    def parcial(vrf):
        return ['lab-sw-80#show running-config interface Vlan10', 'Building configuration...', '',
                'Current configuration : 90 bytes', '!', 'interface Vlan10'] + (
                    [' vrf forwarding ' + vrf] if vrf else []) + [' ip address 10.80.1.1 255.255.255.0', 'end', '',
                                                                  'lab-sw-80#']

    def test_configuracion_parcial(self):
        config = self.sw('PLANT', JUE)
        # sin VRF no dice nada: el filtro la pudo quitar
        self.assertEqual(self.en_los_dos_ordenes(config, self.parcial(''), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('PLANT', 'OT', 'zones_map_vrf')})
        self.assertEqual(self.en_los_dos_ordenes(config, self.parcial('CORP'), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('unknown', 'UNKNOWN', '')})
        filtrada = ['lab-sw-80#show running-config | include interface|ip address', 'interface Vlan10',
                    ' ip address 10.80.1.1 255.255.255.0', 'interface Vlan20', ' ip address 10.80.2.1 255.255.255.0', 'lab-sw-80#']
        self.assertEqual(self.en_los_dos_ordenes(config, filtrada, self.ZONAS, 'lab-sw-80')['Vlan10'],
                         ('PLANT', 'OT', 'zones_map_vrf'))
        # la que viene con una configuración anterior es tan vieja como ella
        self.assertEqual(self.en_los_dos_ordenes(config, self.sw('CORP', MIE) + self.parcial('CORP'), self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('PLANT', 'OT', 'zones_map_vrf')})

    def test_en_el_mismo_archivo(self):
        for orden in ((self.sw('CORP', MIE), self.sw('PLANT', JUE)), (self.sw('PLANT', JUE), self.sw('CORP', MIE))):
            run = self.correr({'a.txt': orden[0] + orden[1]}, self.ZONAS)
            self.assertEqual(self.interfaces(run, 'lab-sw-80'), {'Vlan10': ('PLANT', 'OT', 'zones_map_vrf')})
        # la VRF que se nombra gana a la que falta
        run = self.correr({'a.txt': self.sw('') + self.show_vrf('PLANT')}, self.ZONAS)
        self.assertEqual(self.interfaces(run, 'lab-sw-80'), {'Vlan10': ('PLANT', 'OT', 'zones_map_vrf')})

    def test_startup_config_no_es_la_configuracion_en_uso(self):
        vieja = self.sw('CORP', MIE, cmd='show startup-config')
        self.assertEqual(self.en_los_dos_ordenes(self.sw('PLANT', JUE), vieja, self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('PLANT', 'OT', 'zones_map_vrf')})
        run = self.correr({'a.txt': self.sw('PLANT', JUE) + vieja}, self.ZONAS)   # en el mismo archivo, después
        self.assertEqual(self.interfaces(run, 'lab-sw-80'), {'Vlan10': ('PLANT', 'OT', 'zones_map_vrf')})
        run = self.correr({'a.txt': vieja}, self.ZONAS)
        self.assertEqual(self.interfaces(run, 'lab-sw-80'), {'Vlan10': ('CORP', 'IT', 'zones_map_vrf')})
        otra = self.sw('PLANT', cmd='show startup-config')
        self.assertEqual(self.en_los_dos_ordenes(self.sw('CORP', cmd='show startup-config'), otra, self.ZONAS, 'lab-sw-80'),
                         {'Vlan10': ('unknown', 'UNKNOWN', '')})


class TestTruncadas(_Mapas):
    """P-3: el bloque de interfaz cortado, en IOS, NX-OS y ASA y con los archivos en todos los órdenes."""
    ZONAS = TestVariasCapturas.ZONAS
    PLANT, CORP = ('PLANT', 'OT', 'zones_map_vrf'), ('CORP', 'IT', 'zones_map_vrf')
    DUDOSA, SIN = ('unknown', 'UNKNOWN', ''), ('', 'UNKNOWN', '')
    EQUIPOS = {'ios': ('lab-sw-80', 'Vlan10'), 'nxos': ('lab-nx-80', 'Vlan10'), 'asa': ('lab-fw-80', 'GigabitEthernet0/3')}

    @staticmethod
    def completa(plat, vrf='', dia=None, prov=' nameif PROV', extra=()):
        """Una captura completa; dia: el 20, 25 o 30 de noviembre de 2026 (NX-OS no trae la zona horaria: a
        menos de 26 h no hay orden), o None si no trae la hora."""
        semana = dia and {20: 'Fri', 25: 'Wed', 30: 'Mon'}[dia]
        if plat == 'nxos':
            return nxos([('Vlan10', vrf and 'vrf member ' + vrf, '10.80.1.2')], dia and '%s Nov %d 09:00:00 2026' % (semana, dia))
        if plat == 'ios':
            return ios('lab-sw-80', [('Vlan10', vrf and 'vrf forwarding ' + vrf, '10.80.1.1')],
                       dia and '08:00:00 UTC %s Nov %d 2026' % (semana, dia))
        cap = asa(extra, prov=[prov] + ([' vrf forwarding ' + vrf] if vrf else []))
        return cap[:2] + ([': Written by enable_15 at 08:00:00.000 UTC %s Nov %d 2026' % (semana, dia)] if dia else []) + cap[2:]

    def cortada(self, plat, vrf='', dia=None, lineas=(), **kw):
        """La misma captura cortada en la interfaz; en NX-OS, sin nada detrás."""
        cap = self.completa(plat, vrf, dia, **kw)
        corte = cap.index('interface ' + self.EQUIPOS[plat][1]) + (plat == 'asa') + bool(vrf) + 1
        return cap[:corte] + list(lineas) + ([] if plat == 'nxos' else [cap[-1]])

    def en_todos_los_ordenes(self, plat, capturas, zonas=None, redes=None):
        did, nombre = self.EQUIPOS[plat]
        salidas = [self.interfaces(self.correr(dict(('%d.txt' % i, c) for i, c in enumerate(orden)), zonas, redes), did)[nombre]
                   for orden in itertools.permutations(capturas)]
        self.assertEqual(len(set(salidas)), 1, salidas)
        return salidas[0]

    def test_vrf_de_la_interfaz(self):
        c, x = self.completa, self.cortada
        casos = [
            # la más vieja que la completa más reciente no cuenta
            ([(c, 'PLANT', 25), (x, 'CORP', 20)], self.PLANT), ([(c, 'PLANT', 25), (x, '', 20)], self.PLANT),
            ([(c, 'PLANT', 20), (c, 'CORP', 30), (x, 'PLANT', 25)], self.CORP),
            # si no lo es: la misma VRF, otra o ninguna
            ([(c, 'PLANT', 20), (x, 'PLANT', 25)], self.PLANT), ([(c, 'PLANT', None), (x, 'PLANT', None)], self.PLANT),
            ([(c, 'PLANT', 20), (x, 'CORP', 25)], self.DUDOSA), ([(c, 'PLANT', None), (x, 'CORP', None)], self.DUDOSA),
            ([(c, 'PLANT', 20), (x, 'PLA', 25)], self.DUDOSA), ([(c, 'PLANT', 20), (x, 'FIELD', 25)], self.DUDOSA),
            ([(c, 'PLANT', 20), (x, '', 25)], self.DUDOSA), ([(c, '', 20), (x, '', 25)], self.DUDOSA),
            ([(c, '', 20), (x, 'CORP', 25)], self.DUDOSA),
            ([(c, 'PLANT', 20), (x, 'CORP', 25), (x, 'CORP', 30)], self.DUDOSA),
            # todas cortadas: sin mirar la hora
            ([(x, 'PLANT', 20), (x, 'PLANT', 25)], self.PLANT), ([(x, 'PLANT', 20), (x, 'CORP', 25)], self.DUDOSA),
            ([(x, 'PLANT', 20), (x, 'FIELD', 25)], self.DUDOSA),   # las dos de OT, pero cortadas
            ([(x, 'PLANT', 20), (x, 'PLANT', 25), (x, '', 30)], self.DUDOSA), ([(x, '', 20), (x, '', 25)], self.DUDOSA),
            # una sola: lo leído
            ([(x, 'PLANT', 20)], self.PLANT), ([(x, '', 20)], self.SIN)]
        for plat in self.EQUIPOS:
            for capturas, espera in casos:
                with self.subTest(plat=plat, capturas=[(f is x, v, d) for f, v, d in capturas]):
                    self.assertEqual(self.en_todos_los_ordenes(plat, [f(plat, v, d) for f, v, d in capturas], self.ZONAS), espera)

    def test_no_se_mira_en_que_linea_se_corto(self):
        for plat in self.EQUIPOS:
            for linea in (' description uplink address 10', ' vrf', ' ip address 10.80.1.1 255.255.255.0'):
                with self.subTest(plat=plat, linea=linea):
                    capturas = [self.completa(plat, 'PLANT', 20), self.cortada(plat, '', 25, [linea])]
                    self.assertEqual(self.en_todos_los_ordenes(plat, capturas, self.ZONAS), self.DUDOSA)

    def test_dominio_con_la_vrf_dudosa(self):
        for plat, (did, nombre) in self.EQUIPOS.items():
            # con su IP: en NX-OS, la que falta en la configuración vigente no sale en interfaces
            ip = ['  ip address 10.80.1.2/24'] if plat == 'nxos' else []
            capturas = [self.completa(plat, 'PLANT', 20), self.cortada(plat, 'CORP', 25, ip)]
            red = ['10.80.0.0/14,OT']
            for zonas, redes, espera in (
                    (None, red, ('OT', 'networks_map')), (['otro,vrf:PLANT,IT', '*,Vlan99,IT'], red, ('OT', 'networks_map')),
                    (['*,vrf:OTRA,IT'], red, ('UNKNOWN', '')), ([did + ',vrf:PLANT,OT'], red, ('UNKNOWN', '')),
                    (['*,vrf:PLANT,OT', '*,%s,MGMT' % nombre], red, ('MGMT', 'zones_map')), (None, None, ('UNKNOWN', ''))):
                with self.subTest(plat=plat, zonas=zonas, redes=redes):
                    self.assertEqual(self.en_todos_los_ordenes(plat, capturas, zonas, redes), ('unknown',) + espera)

            # sin filas vrf: se infiere del nombre, como en la 1.6.1: el de la completa y, si no lo tiene, el leído
            c, x = self.completa, self.cortada
            for capturas, dominio in (([c(plat, 'OT_1', 20), x(plat, '', 25, ip)], 'OT'),
                                      ([c(plat, 'OT_1', 20), x(plat, 'IT_1', 25, ip)], 'OT'),
                                      ([c(plat, '', 20), x(plat, 'OT_1', 25, ip)], 'OT'),
                                      ([x(plat, 'OT_1', 20, ip), x(plat, '', 25, ip)], 'OT')):
                self.assertEqual(self.en_todos_los_ordenes(plat, capturas), ('unknown', dominio, 'INFERRED'))
                self.assertEqual(self.en_todos_los_ordenes(plat, capturas, ['*,vrf:CORP,IT']), self.DUDOSA)

    def test_el_bloque_que_no_esta_cortado(self):
        """Detrás del bloque hay otra línea de configuración o, en NX-OS, el indicador: se leyó entero."""
        vieja = self.completa('ios', 'PLANT', 20)
        for detras in ('!', 'interface Vlan20'):
            nueva = self.cortada('ios', '', 25, [detras])
            self.assertEqual(self.en_todos_los_ordenes('ios', [vieja, nueva], self.ZONAS), self.SIN)
        nueva = self.completa('ios', '', 25)
        for fin in (nueva.index('interface Vlan10'), nueva.index('version 17.3')):   # no llegó a la interfaz
            self.assertEqual(self.en_todos_los_ordenes('ios', [vieja, nueva[:fin] + nueva[-1:]], self.ZONAS), self.PLANT)
        vieja = self.completa('nxos', 'PLANT', 20)
        for vrf, espera in (('', self.SIN), ('CORP', self.CORP)):
            nueva = self.cortada('nxos', vrf, 25)
            self.assertEqual(self.en_todos_los_ordenes('nxos', [vieja, nueva + ['lab-nx-80# ']], self.ZONAS), espera)
            self.assertEqual(self.en_todos_los_ordenes('nxos', [vieja, nueva + ['lab-nx-80# show clock']], self.ZONAS), espera)
            self.assertEqual(self.en_todos_los_ordenes('nxos', [vieja, nueva], self.ZONAS), self.DUDOSA)

    @staticmethod
    def con_aviso(cap, aviso):
        """La captura cortada, sin su indicador final y con el aviso detrás."""
        return [x for x in cap if x not in ('lab-sw-80#', 'lab-fw-80# ')] + list(aviso)

    def avisos(self, plat):
        did = self.EQUIPOS[plat][0]
        return [['Connection to 192.0.2.5 closed by remote host.'], ['', 'client_loop: send disconnect: Broken pipe'],
                ['=~=~=~=~=~=~=~=~=~=~=~= PuTTY log 2026.11.25 10:00:00 =~=~=~=~=~=~=~=~=~=~=~=', did + '# show clock', did + '# '],
                ['lab-sw-99#'], ['lab-sw-99#show clock', 'lab-sw-99#'], ['ops@lab-jump:~$ ls', 'notas.txt', 'ops@lab-jump:~$ ']]

    def test_aviso_detras_del_corte(self):
        """Validación 4: lo que no es configuración ni el indicador del equipo no cierra el bloque."""
        for plat in self.EQUIPOS:
            vieja = self.completa(plat, 'PLANT', 20)
            for aviso in self.avisos(plat):
                for vrf in ('', 'COR'):
                    with self.subTest(plat=plat, aviso=aviso[0], vrf=vrf):
                        nueva = self.con_aviso(self.cortada(plat, vrf, 25), aviso)
                        self.assertEqual(self.en_todos_los_ordenes(plat, [vieja, nueva], self.ZONAS), self.DUDOSA)
                with self.subTest(plat=plat, aviso=aviso[0]):   # el aviso llega después de cerrarse el bloque
                    detras = ['line console'] if plat == 'nxos' else ['!']
                    nueva = self.con_aviso(self.cortada(plat, '', 25, detras), aviso)
                    self.assertEqual(self.en_todos_los_ordenes(plat, [vieja, nueva], self.ZONAS), self.SIN)

    def test_aviso_en_una_captura_completa(self):
        nueva = self.completa('ios', '', 25)
        nueva.insert(nueva.index(' ip address 10.80.1.1 255.255.255.0') + 1, '%SYS-5-CONFIG_I: Configured from console')
        self.assertEqual(self.en_todos_los_ordenes('ios', [self.completa('ios', 'PLANT', 20), nueva], self.ZONAS), self.SIN)

    def test_fw_10_con_la_vrf_cortada(self):
        """Validación 4: ni se afirma con un aviso detrás, ni se pierde el que salía del nombre de la VRF."""
        def acl(nameif, origen, destino):
            return ['access-list A_IN extended permit tcp %s 255.255.255.0 host %s eq 502 log' % (origen, destino),
                    'access-group A_IN in interface ' + nameif]

        def casos(vrf, nameif, reglas, zonas, dominio, n):
            for aviso in [['lab-fw-80# ']] + self.avisos('asa'):
                capturas = [self.completa('asa', vrf, 20, prov=' nameif ' + nameif, extra=reglas),
                            self.con_aviso(self.cortada('asa', '', 25, prov=' nameif ' + nameif), aviso)]
                for x, y in (capturas, capturas[::-1]):
                    with self.subTest(vrf=vrf, aviso=aviso[0]):
                        run = self.correr({'a.txt': x, 'b.txt': y}, zonas)
                        self.assertEqual(self.interfaces(run, 'lab-fw-80')['GigabitEthernet0/3'], ('unknown',) + dominio)
                        self.assertEqual([h['severity'] for h in self.hallazgos(run, 'lab-fw-80', 'FW-10')], ['high'] * n)
        casos('PLANT', 'INSIDE_IT', acl('INSIDE_IT', '10.83.0.0', '10.82.0.15'), ['*,vrf:PLANT,OT', '*,OT_NET,OT'], ('UNKNOWN', ''), 0)
        casos('IT_1', 'CELDA', acl('CELDA', '10.83.0.0', '10.82.0.15'), None, ('IT', 'INFERRED'), 1)
        casos('OT_1', 'CELDA', acl('OT_NET', '10.82.0.0', '10.83.0.15'), ['*,OT_NET,IT'], ('OT', 'INFERRED'), 1)

    def test_parcial_sin_nada_detras(self):
        """Un filtro tampoco deja ver el final: el nombre de la última interfaz puede estar a medias."""
        parcial = ['lab-sw-80#show running-config | section interface', 'interface Vlan10', ' vrf forwarding PLA']
        vieja = self.completa('ios', 'PLANT')
        self.assertEqual(self.en_todos_los_ordenes('ios', [vieja, parcial], self.ZONAS), self.DUDOSA)
        parcial[-1] = ' ip address 10.80.1.1 255.255.255.0'   # con el indicador detrás está entera, y no dice nada
        self.assertEqual(self.en_todos_los_ordenes('ios', [vieja, parcial + ['lab-sw-80#']], self.ZONAS), self.PLANT)

    def test_un_show_de_la_misma_captura(self):
        nueva = self.cortada('ios', 'COR', 25) + TestVariasCapturas.show_vrf('CORP')
        self.assertEqual(self.en_todos_los_ordenes('ios', [self.completa('ios', 'PLANT', 20), nueva], self.ZONAS), self.CORP)

    def test_sin_filas_vrf_no_se_pierde_fw_10(self):
        """Validación 3: sin filas vrf:, el dominio sale como en la 1.6.1."""
        acl = ['access-list INSIDE_IN extended permit tcp 10.83.0.0 255.255.255.0 host 10.82.0.15 eq 502 log',
               'access-group INSIDE_IN in interface INSIDE_IT']
        for vrf in ('PLANTA', 'VENDOR', ''):
            for linea in ((), [' description address']):
                capturas = [self.completa('asa', 'VENDOR', 20, prov=' nameif INSIDE_IT', extra=acl),
                            self.cortada('asa', vrf, 25, linea, prov=' nameif INSIDE_IT', extra=acl)]
                for x, y in (capturas, capturas[::-1]):
                    run = self.correr({'a.txt': x, 'b.txt': y})
                    self.assertEqual(self.interfaces(run, 'lab-fw-80')['GigabitEthernet0/3'],
                                     ('VENDOR' if vrf == 'VENDOR' else 'unknown', 'IT', 'INFERRED'))
                    self.assertEqual([h['severity'] for h in self.hallazgos(run, 'lab-fw-80', 'FW-10')], ['high'])

    def test_asa_no_pierde_fw_10(self):
        acl = ['access-list PROV_IN extended permit tcp 10.83.0.0 255.255.255.0 host 10.82.0.15 eq 502 log',
               'access-group PROV_IN in interface PROV']

        def fw(vrf, hora):
            cap = asa(acl, prov=(' nameif PROV', ' vrf forwarding ' + vrf))
            return cap[:2] + [': Written by enable_15 at %s' % hora] + cap[2:]
        nueva = fw('VENDOR', '08:00:00.000 UTC Thu Nov 26 2026')
        vieja = [x for x in fw('CORP', '08:00:00.000 UTC Wed Nov 25 2026') if x != ': end']
        for x, y in ((nueva, vieja), (vieja, nueva)):
            run = self.correr({'a.txt': x, 'b.txt': y}, ['*,OT_NET,OT', '*,vrf:VENDOR,THIRD-PARTY'])
            self.assertEqual(len(self.hallazgos(run, 'lab-fw-80', 'FW-10')), 1)
        # la nueva se corta en la línea de una VRF de OT: no se sabe, así que no se afirma el tercero
        nueva = fw('PLANT', '08:00:00.000 UTC Fri Nov 27 2026')
        nueva = nueva[:nueva.index(' vrf forwarding PLANT') + 1] + ['lab-fw-80# ']
        completa = fw('VENDOR', '08:00:00.000 UTC Thu Nov 26 2026')
        for x, y in ((nueva, completa), (completa, nueva)):
            run = self.correr({'a.txt': x, 'b.txt': y}, ['*,OT_NET,OT', '*,vrf:VENDOR,THIRD-PARTY', '*,vrf:PLANT,OT'])
            self.assertEqual(self.interfaces(run, 'lab-fw-80')['GigabitEthernet0/3'], self.DUDOSA)
            self.assertEqual(self.hallazgos(run, 'lab-fw-80', 'FW-10'), [])

    def test_show_antes_de_la_configuracion(self):
        vieja = TestVariasCapturas.show_vrf('CORP') + TestVariasCapturas.sw('CORP', MIE)
        self.assertEqual(self.en_los_dos_ordenes(TestVariasCapturas.sw('PLANT', JUE), vieja, self.ZONAS, 'lab-sw-80')['Vlan10'],
                         self.PLANT)

    def test_dos_sesiones_en_un_archivo(self):
        vieja, nueva = (TestVariasCapturas.sw(v, h) + TestVariasCapturas.show_vrf(v) for v, h in (('CORP', MIE), ('PLANT', JUE)))
        for x, y in ((vieja, nueva), (nueva, vieja)):   # cada show es de la configuración que lo precede
            run = self.correr({'a.txt': x + y}, self.ZONAS)
            self.assertEqual(self.interfaces(run, 'lab-sw-80')['Vlan10'], self.PLANT)

    def test_startup_por_hora(self):
        x, y = (TestVariasCapturas.sw(v, h, cmd='show startup-config') for v, h in (('CORP', MIE), ('PLANT', JUE)))
        self.assertEqual(self.en_los_dos_ordenes(x, y, self.ZONAS, 'lab-sw-80')['Vlan10'], self.PLANT)


class TestRT02(_Mapas):
    """Correcciones 1, hallazgo 1: 'unknown' no es una VRF."""
    DUDOSA = ('no', 'the captures of the device disagree on the VRF of an interface')

    @staticmethod
    def sw(*vrfs, cambio=None):
        return ios('lab-sw-80', [('Vlan%d0' % i, v and 'vrf forwarding ' + v, '10.9.1.1') for i, v in enumerate(vrfs, 1)], cambio)

    def caso(self, uno, otro, n, cobertura):
        for x, y in ((uno, otro), (otro, uno)):
            run = self.correr({'a.txt': x, 'b.txt': y})
            self.assertEqual(len(self.hallazgos(run, 'lab-sw-80', 'RT-02')), n)
            self.assertEqual(self.cobertura(run, 'lab-sw-80', 'RT-02'), cobertura)

    def test_vrf_dudosa(self):
        si = ('yes', 'evaluated')
        self.caso(self.sw('PLANT', 'CORP'), self.sw('CORP', 'PLANT'), 0, self.DUDOSA)
        self.caso(self.sw('PLANT', 'CORP'), self.sw('PLANT', 'PLANT'), 0, self.DUDOSA)   # una sola dudosa
        self.caso(self.sw('PLANT', 'CORP'), self.sw('FIELD', 'VENDOR'), 0, si)           # en ningún caso es la misma
        self.caso(self.sw('PLANT', 'PLANT'), self.sw('PLANT', 'PLANT', 'CORP'), 1, si)   # la dudosa no quita el seguro
        self.caso(self.sw('PLANT', 'CORP', cambio=MIE), self.sw('CORP', 'CORP', cambio=JUE), 1, si)
        self.caso(self.sw('PLANT', 'PLANT', 'CORP'), self.sw('PLANT', 'PLANT', 'PLANT'), 1, si)

    def test_aviso_detras_del_corte(self):
        """Validación 4: con el aviso, lo mismo que sin él."""
        for otra, n, cobertura in (('', 0, self.DUDOSA), ('A', 1, ('yes', 'evaluated'))):
            vieja, nueva = (ios('lab-sw-80', [('Vlan20', otra and 'vrf forwarding ' + otra, '10.80.1.2'),
                                              ('Vlan10', 'vrf forwarding A', '10.80.1.1')], hora) for hora in (MIE, JUE))
            nueva = nueva[:nueva.index('interface Vlan10') + 1]
            for fin in ('lab-sw-80#', 'Connection to 192.0.2.5 closed by remote host.', 'lab-sw-99#'):
                self.caso(vieja, nueva + [fin], n, cobertura)

    def test_bloque_cortado(self):
        for hora in (JUE, None):
            for leido in ('CORP', 'COR', ''):
                nueva = self.sw('PLANT', leido or 'X', cambio=hora)
                corte = nueva.index(' vrf forwarding ' + (leido or 'X'))
                nueva = nueva[:corte] + [' vrf forwarding ' + leido, 'lab-sw-80#']
                self.caso(self.sw('PLANT', 'PLANT', cambio=MIE), nueva, *((0, self.DUDOSA) if leido else (1, ('yes', 'evaluated'))))
        # la VRF de un bloque cortado puede ser cualquiera: también la de Vlan10 (COR puede ser CORP)
        nueva = self.sw('CORP', 'COR', cambio=JUE)
        nueva = nueva[:nueva.index(' vrf forwarding COR') + 1] + ['lab-sw-80#']
        self.caso(self.sw('CORP', 'PLANT', cambio=MIE), nueva, 0, self.DUDOSA)
        self.caso(self.sw('CORP', 'PLANT', cambio=MIE), nueva[:-2] + nueva[-1:], 0, self.DUDOSA)
        # sin otra VRF a la vista no se pierde el hallazgo de la 1.6.1
        self.caso(self.sw('', '', cambio=MIE), nueva[:nueva.index('interface Vlan10') + 1] + nueva[-1:], 1, ('yes', 'evaluated'))


class TestIpDeGestion(_Mapas):
    """Correcciones 1, hallazgo 3: management_ip sale de la VRF ya resuelta."""

    def gestion(self, uno, otro):
        out = []
        for x, y in ((uno, otro), (otro, uno)):
            run = self.correr({'a.txt': x, 'b.txt': y})
            out.append((self.equipo(run, 'lab-nx-80')['management_ip'],
                        [r['ip'] for r in run.tables['ip_inventory'] if r['role'] == 'management']))
        self.assertEqual(out[0], out[1])
        return out[0]

    def test_nxos_en_los_dos_ordenes(self):
        def nx(vrf, cambio=None, nombre='Vlan5', ip='10.9.5.1'):
            return nxos([(nombre, 'vrf member ' + vrf, ip)], cambio)
        lun, jue = 'Mon Nov 23 09:00:00 2026', 'Thu Nov 26 09:00:00 2026'
        self.assertEqual(self.gestion(nx('management', lun), nx('PLANT', jue)), ('', []))
        self.assertEqual(self.gestion(nx('PLANT', lun), nx('management', jue)), ('10.9.5.1/24', ['10.9.5.1']))
        self.assertEqual(self.gestion(nx('PLANT'), nx('management')), ('', []))   # no se sabe

    def test_nxos_mgmt0_primero(self):
        def nx(*nombres):
            return nxos([(n, 'vrf member management', ip) for n, ip in nombres])
        vlan, mgmt = ('Ethernet1/1', '10.9.5.1'), ('mgmt0', '10.9.6.1')
        self.assertEqual(self.gestion(nx(vlan, mgmt), nx(mgmt, vlan))[0], '10.9.6.1/24')


class TestIgualQueExternal(_Mapas):
    ZONAS = ('*,OT_NET,OT', '*,outside,EXTERNAL')

    def fw(self, dominio, cuerpo=(), extra=(), **kw):
        return self.correr({'a.txt': asa(cuerpo, **kw) + list(extra)}, self.ZONAS + ('*,vrf:VENDOR,' + dominio,))

    def test_fw_01_y_fw_10(self):
        acl = ['access-list PROV_IN extended permit ip any any log',
               'access-list PROV_IN extended permit tcp 10.83.0.0 255.255.255.0 host 10.82.0.15 eq 502 log',
               'access-group PROV_IN in interface PROV']
        for dominio, severidad, fw10 in (('THIRD-PARTY', 'critical', 1), ('OT-DMZ', 'high', 0)):
            run = self.fw(dominio, acl)
            self.assertEqual([f['severity'] for f in self.hallazgos(run, 'lab-fw-80', 'FW-01')], [severidad])
            self.assertEqual(len(self.hallazgos(run, 'lab-fw-80', 'FW-10')), fw10)
        run = self.fw('THIRD-PARTY')   # sin política
        self.assertEqual([self.cobertura(run, 'lab-fw-80', c)[0] for c in ('FW-01', 'FW-10')], ['no', 'no'])

    def test_fw_07(self):
        run = self.fw('THIRD-PARTY', extra=NAT)
        self.assertEqual([(f['severity'], f['description']) for f in self.hallazgos(run, 'lab-fw-80', 'FW-07')],
                         [('critical', 'NAT static exposes 10.82.0.10/32 (OT) to THIRD-PARTY as 10.83.0.10/32.')])
        self.assertEqual(self.hallazgos(self.fw('IT', extra=NAT), 'lab-fw-80', 'FW-07'), [])
        # entre EXTERNAL y THIRD-PARTY no se expone un equipo interno
        for par in ('(outside) to (PROV)', '(PROV) to (outside)'):
            fuera = [x.replace('(OT_NET) to (PROV)', par) for x in NAT]
            self.assertEqual(self.hallazgos(self.fw('THIRD-PARTY', extra=fuera), 'lab-fw-80', 'FW-07'), [])
        self.assertEqual(self.cobertura(self.fw('THIRD-PARTY'), 'lab-fw-80', 'FW-07')[0], 'no')

    def test_fw_07_nat_de_destino(self):
        nat = ['lab-fw-80# show nat detail', 'Manual NAT Policies (Section 1)',
               '1 (PROV) to (OT_NET) source static any any destination static PLC1_PUB PLC1',
               '    translate_hits = 5, untranslate_hits = 7',
               '    Source - Origin: 0.0.0.0/0, Translated: 0.0.0.0/0',
               '    Destination - Origin: 10.83.0.10/32, Translated: 10.82.0.10/32', '', 'lab-fw-80# ']
        self.assertEqual([f['description'] for f in self.hallazgos(self.fw('THIRD-PARTY', extra=nat), 'lab-fw-80', 'FW-07')],
                         ['Destination NAT exposes 10.82.0.10/32 (OT) to THIRD-PARTY as 10.83.0.10/32.'])
        self.assertEqual(self.hallazgos(self.fw('IT', extra=nat), 'lab-fw-80', 'FW-07'), [])
        for par in ('(PROV) to (outside)', '(outside) to (PROV)'):
            fuera = [x.replace('(PROV) to (OT_NET)', par) for x in nat]
            self.assertEqual(self.hallazgos(self.fw('THIRD-PARTY', extra=fuera), 'lab-fw-80', 'FW-07'), [])

    def test_mg_02(self):
        ssh = ['ssh 10.83.0.0 255.255.255.0 PROV']
        self.assertEqual([f['description'] for f in self.hallazgos(self.fw('THIRD-PARTY', ssh), 'lab-fw-80', 'MG-02')],
                         ['SSH management through a THIRD-PARTY interface (THIRD-PARTY domain): "ssh 10.83.0.0 255.255.255.0 PROV".'])
        self.assertEqual([f['description'] for f in self.hallazgos(self.fw('EXTERNAL', ssh), 'lab-fw-80', 'MG-02')],
                         ['SSH management through an EXTERNAL interface (EXTERNAL domain): "ssh 10.83.0.0 255.255.255.0 PROV".'])
        # el dominio por VRF es del mapa del usuario: gana a la IP pública
        self.assertEqual(self.hallazgos(self.fw('IT', ssh, ip_prov='198.51.100.1'), 'lab-fw-80', 'MG-02'), [])
        sin_vrf = self.fw('IT', ssh, ip_prov='198.51.100.1', prov=(' nameif PROV',))
        self.assertEqual(len(self.hallazgos(sin_vrf, 'lab-fw-80', 'MG-02')), 1)

    def test_fl_01(self):
        eventos = ['"First Packet","Last Packet","Action","Reason","Initiator IP","Responder IP","Source Port / ICMP Type",'
                   '"Destination Port / ICMP Code","Protocol","Application Protocol","Ingress Security Zone",'
                   '"Egress Security Zone","Ingress Interface","Egress Interface","Access Control Policy",'
                   '"Access Control Rule","Device","Initiator Bytes","Responder Bytes","Count"',
                   '"2026-11-29 08:00:11","2026-11-30 08:00:59","Allow","","10.83.0.5","10.82.0.10","51544","502 / tcp",'
                   '"tcp (6)","X","PROV","OT_NET","E1","E2","P","r1","lab-fw-80","1","1","10"']
        for dominio, n in (('THIRD-PARTY', 1), ('OT-DMZ', 0)):
            run = self.correr({'a.txt': asa(), 'e.csv': eventos}, self.ZONAS + ('*,PROV,' + dominio,))
            self.assertEqual(len(self.hallazgos(run, 'lab-fw-80', 'FL-01')), n)
            self.assertEqual(self.cobertura(run, 'lab-fw-80', 'FL-01'), ('yes', 'evaluated'))

    def test_titulos(self):
        self.assertEqual([N.CHECKS[c][0] for c in ('FW-07', 'FW-10', 'FL-01', 'MG-02')],
                         ['Static NAT or rdr exposing an internal host to EXTERNAL or THIRD-PARTY',
                          'Industrial port permitted from IT, EXTERNAL or THIRD-PARTY to OT',
                          'Permitted flow to an industrial port from IT, EXTERNAL or THIRD-PARTY to OT',
                          'Management from any source or through an EXTERNAL or THIRD-PARTY interface'])


class TestRT03(_Mapas):
    ZONAS = ['*,vrf:PLANT,OT', '*,vrf:CORP,IT']

    @staticmethod
    def core(host, red, vrfs):
        ifaces, rutas = [], []
        for i, vrf in enumerate(vrfs):
            vlan, base = 'Vlan%d0' % (i + 1), '10.%d.%d' % (red, i)
            ifaces.append((vlan, 'vrf forwarding ' + vrf, base + '.1'))
            rutas += ruta(host, vrf, base + '.254', vlan)
        return ios(host, ifaces) + rutas

    def test_dos_vrf_en_un_equipo_no(self):
        run = self.correr({'a.txt': self.core('lab-sw-81', 81, ['PLANT', 'CORP'])}, self.ZONAS)
        self.assertEqual(len([r for r in run.tables['routes'] if r['prefix'] == '10.50.0.0']), 2)
        self.assertEqual(self.hallazgos(run, 'lab-sw-81', 'RT-03'), [])
        self.assertEqual(self.cobertura(run, 'lab-sw-81', 'RT-03'), ('yes', 'evaluated'))

    def test_dos_equipos_si(self):
        archivos = {'a.txt': self.core('lab-sw-81', 81, ['PLANT']), 'b.txt': self.core('lab-sw-82', 82, ['CORP'])}
        run = self.correr(archivos, self.ZONAS)
        for did in ('lab-sw-81', 'lab-sw-82'):
            self.assertEqual([f['description'] for f in self.hallazgos(run, did, 'RT-03')],
                             ['Prefix 10.50.0.0/16 is routed to different domains: IT on lab-sw-82; OT on lab-sw-81.'])

    def test_sin_mapa_no_evaluada(self):
        run = self.correr({'a.txt': self.core('lab-sw-81', 81, ['PLANT'])})
        self.assertEqual(self.cobertura(run, 'lab-sw-81', 'RT-03')[0], 'no')


if __name__ == '__main__':
    unittest.main()
