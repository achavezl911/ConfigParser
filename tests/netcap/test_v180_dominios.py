# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (180-D, R-06): dominio THIRD-PARTY, filas vrf:<nombre> de zones_map.csv, 'vrf member' de NX-OS y
RT-03 con dos equipos. Solo muestras sintéticas."""

import os
import unittest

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
        self.assertEqual(len(run.registry['lab-nx-80'].vrf_shown), 1)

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
