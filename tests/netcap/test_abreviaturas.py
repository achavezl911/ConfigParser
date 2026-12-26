# -*- coding: utf-8 -*-
"""ConfigParser 1.5.0 / Netcap 1.8.0 (D30): comandos abreviados coherentes en todo el registro.

Una sola forma de comparar palabras (comandos.casa_palabra) para los patrones y los comparadores por función; el
mínimo de cada palabra es el menor prefijo no ambiguo en su posición y familia, y la primera (el verbo) pide al menos
dos letras. Solo muestras sintéticas (equipos lab-*, direcciones de rangos privados y de documentación).
"""

import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MOTOR = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'motor')
if MOTOR not in sys.path:
    sys.path.insert(0, MOTOR)

import netcap_parser as N  # noqa: E402
from netcap import comandos as C  # noqa: E402
from netcap.parsers import registro as R  # noqa: E402

SAMPLES = os.path.join(HERE, 'samples', 'inputs')


def corrida(work, archivos, sub='in'):
    """Corre el pipeline sobre {nombre: líneas} o {nombre: ruta de una muestra} en work/sub."""
    d = os.path.join(work, sub)
    os.makedirs(d)
    for name, lines in archivos.items():
        with open(os.path.join(d, name), 'w', encoding='utf-8', errors='surrogateescape', newline='') as fh:
            fh.write('\n'.join(lines) + '\n')
    return N.run_pipeline(N.Options([d], os.path.join(work, sub + '_out'), quiet=True,
                                    run_time=N.SELFTEST_RUN_TIME))


# =============================================================================
# 1. TABLA DE CASOS (familia Cisco, salida vacía, parser asignado)
# =============================================================================

CASOS = [
    ('sh ver', 'parse_cisco_show_version'),
    ('sh run', 'parse_cisco_running_config'),
    ('sh run int Gi1/0/1', 'parse_cisco_running_config'),   # configuración parcial
    ('sh ip int br', 'parse_ip_int_brief'),
    ('sh ip int b', 'parse_ip_int_brief'),
    ('sh vlan br', 'parse_vlan_brief'),
    ('sh vlan b', 'parse_vlan_brief'),
    ('sh vl b', 'parse_vlan_brief'),                         # vl es vlan; vlt pide sus tres letras
    ('show vlt brief', 'parse_vlt'),
    ('sh int status', 'parse_ios_int_status'),
    ('sh int des', 'parse_interfaces_description'),
    ('sh int tru', 'parse_interfaces_trunk'),
    ('sh int trans', 'parse_transceivers'),
    ('sh cdp nei det', 'parse_cdp_detail'),
    ('sh lldp nei', 'parse_lldp_brief_dell'),
    ('sh mac add', 'parse_mac_table'),
    ('sh ip ro', 'parse_cisco_routes'),
    ('sh ip arp', 'parse_arp'),
    ('sh ip os ne', 'parse_ospf_neighbors'),
    ('sh ip bgp su', 'parse_bgp_summary'),
    ('sh ether summ', 'parse_port_channel'),
    ('sh span', 'parse_stp'),
    ('sh mon sess all', 'parse_span'),
    ('sh ntp as', 'parse_ntp'),
    ('sh clo', 'parse_show_clock'),
    ('sh inv', 'parse_inventory'),
    ('sh stand br', 'parse_hsrp_brief'),
    ('sh ip ospf database router', 'parse_ospf_lsdb'),
    ('sh ip os data ro', 'parse_ospf_lsdb'),
    ('sh ip ospf da ext', 'parse_ospf_lsdb'),
    ('sh ospf database network', 'parse_ospf_lsdb_ns'),     # ASA
    ('SH IP INT BR', 'parse_ip_int_brief'),
    ('sh  ip   int  br', 'parse_ip_int_brief'),             # espacios repetidos
    ('fa ex mate sh ver', 'parse_mate_show_version'),
    # El verbo pide al menos dos letras: los equipos rechazan 's ver' por ambiguo
    ('s ver', ''),
    ('s ip int b', ''),
    ('f exec mate show version', ''),
]


class TestTablaDeCasos(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix='netcap_v150f_')
        host = 'lab-sw-90'
        lines = ['%s#%s' % (host, cmd) for cmd, _ in CASOS] + ['%s#exit' % host]
        cls.res = corrida(cls.work, {'lab-sw-90.txt': lines})
        cls.cmds = [c for c in cls.res.tables['commands'] if c['command'] != 'exit']

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def test_parser_asignado(self):
        self.assertEqual([c['parser'] for c in self.cmds], [p for _, p in CASOS])

    def test_el_texto_del_comando_es_el_tecleado(self):
        self.assertEqual([c['command'] for c in self.cmds], [cmd for cmd, _ in CASOS])

    def test_configuracion_parcial_no_es_truncada(self):
        st = dict((c['command'], c['status']) for c in self.cmds)
        self.assertEqual(st['sh run int Gi1/0/1'], 'empty')
        self.assertEqual(st['sh run'], 'truncated')   # la completa sin 'end' sí lo es

    def test_comparador_unico(self):
        self.assertTrue(C.casa_palabra('DES', 'description:3'))
        self.assertFalse(C.casa_palabra('de', 'description:3'))
        self.assertFalse(C.casa_palabra('descriptions', 'description:3'))
        self.assertTrue(C.casa_palabra('system:running-config', 'system:running-config'))   # literal con ':'
        self.assertEqual(C.resto_tras(['sh', 'o', '1', 'd', 'r'], 'show:2 ip:2? ospf:1'), ['1', 'd', 'r'])
        self.assertIsNone(C.resto_tras(['sh', 'i', 'o'], 'show:2 ip:2? ospf:1'))
        self.assertIsNone(C.resto_tras(['s', 'o'], 'show:2 ip:2? ospf:1'))


# =============================================================================
# 2. COHERENCIA DEL REGISTRO
# =============================================================================

ARG = 'Gi1/0/1'

# Comparadores por función: cada uno con sus formas mínimas (cada palabra a su mínimo, el verbo con dos letras) y sus
# familias
FUNCIONES = [
    (('cisco', 'edgeos', 'hios'), ['sh ip o', 'sh o', 'sh o 1'], 'parse_ospf_process'),
    (('cisco', 'edgeos', 'hios'), ['sh o d r', 'sh ip o 1 d e', 'sh o vrf OT_A d r'], 'parse_ospf_lsdb'),
    (('cisco', 'edgeos'), ['sh o d n', 'sh ip o d s', 'sh ip o 1 d a'], 'parse_ospf_lsdb_ns'),
    (('cisco', 'edgeos'), ['sh ip r 192.0.2.1', 'sh ip r vrf OT_A 192.0.2.0/24'], 'parse_route_lookup'),
    (('cisco', 'edgeos'), ['sh ip b', 'sh ip b 192.0.2.0/24'], 'parse_bgp_rib'),
    (('cisco',), ['sh int', 'sh int ' + ARG, 'sh int det'], 'parse_interface_detail'),
    (('pfsense',), ['pfctl -s r', 'pfctl -sr', 'pfctl -vvsr', 'pfctl -sr -vv', 'pfctl -vvs rules'], 'parse_pf_rules'),
    (('pfsense',), ['pfctl -s n', 'pfctl -sn', 'pfctl -vvsn', 'pfctl -sn -vv', 'pfctl -vvs nat'], 'parse_pf_nat'),
    (('pfsense',), ['pfctl -t X -T s', 'pfctl -T show -t X', 'pfctl -vt X -T show'], 'parse_pf_table'),
]

# Excepciones que ya existían: (familia, parser que resuelve, otro parser que también casa) -> motivo
EXCEPCIONES = {
    ('cisco', 'parse_ip_int_brief', 'parse_nxos_ip_brief'):
        "'show ip interface brief vrf all': el <REST> del patrón de IOS lo recoge primero; parse_ip_int_brief "
        "reconoce la salida de NX-OS y se la pasa a parse_nxos_ip_brief",
    ('cisco', 'parse_ios_vrf', 'parse_vrf_other'):
        "'show vrf': parse_ios_vrf reconoce la salida de NX-OS/FTD y se la pasa a parse_vrf_other",
}


def abreviatura_minima(spec):
    """Cada palabra a su mínimo; '<ARG>' es una interfaz; '<REST>' no agrega nada; de 'a|b' se toma a."""
    out = []
    for s in spec.split():
        core = s[:-1] if s.endswith('?') else s
        if core == '<REST>':
            break
        if core == '<ARG>':
            out.append(ARG)
        elif ':' in core and core.rsplit(':', 1)[1].isdigit():
            word, n = core.rsplit(':', 1)
            out.append(word[:int(n)])
        else:
            out.append(core.split('|')[0])
    return ' '.join(out)


def parsers_que_casan(family, cmd):
    """Parsers distintos registrados para la familia que casan con el comando, en el orden del registro (sin el
    respaldo de CLISH a lina: solo se consulta si ningún parser de CLISH casa)."""
    tokens = R.command_tokens(family, cmd)
    out = []
    for fams, spec, func, _validated in R.PARSER_REGISTRY:
        if family not in fams:
            continue
        ok = spec(tokens, cmd) if callable(spec) else C.command_matches(tokens, spec)
        if ok and func.__name__ not in out:
            out.append(func.__name__)
    return out


def formas_minimas():
    """[(familia, comando abreviado, parser esperado)] de todo el registro y de los comparadores por función."""
    out = []
    for fams, spec, func, _validated in R.PARSER_REGISTRY:
        if callable(spec):
            continue
        for fam in fams:
            out.append((fam, abreviatura_minima(spec), func.__name__))
    for fams, cmds, name in FUNCIONES:
        for fam in fams:
            out.extend((fam, cmd, name) for cmd in cmds)
    return out


class TestCoherenciaDelRegistro(unittest.TestCase):

    def test_hay_comparadores_por_funcion_cubiertos(self):
        funcs = set(f.__name__ for _fams, spec, f, _v in R.PARSER_REGISTRY if callable(spec))
        self.assertEqual(funcs - set(n for _f, _c, n in FUNCIONES), {'parse_pf_config_xml'})

    def test_la_forma_minima_resuelve_a_su_parser(self):
        malas = []
        for fam, cmd, name in formas_minimas():
            func = R.find_parser(fam, cmd)[0]
            got = func.__name__ if func else None
            if got != name and (fam, got, name) not in EXCEPCIONES:
                malas.append((fam, cmd, name, got))
        self.assertEqual(malas, [])

    def test_ninguna_forma_minima_casa_con_dos_parsers(self):
        dobles = []
        for fam, cmd, _name in formas_minimas():
            found = parsers_que_casan(fam, cmd)
            for other in found[1:]:
                if (fam, found[0], other) not in EXCEPCIONES:
                    dobles.append((fam, cmd, found))
        self.assertEqual(dobles, [])

    def test_el_verbo_pide_dos_letras(self):
        # Todo patrón cuyo verbo admite abreviatura pide al menos dos letras, y ninguna forma mínima con el verbo
        # reducido a una letra tiene parser
        cortos = []
        for _fams, spec, func, _v in R.PARSER_REGISTRY:
            verbo = spec.split()[0] if not callable(spec) else ''
            if ':' in verbo and verbo.rsplit(':', 1)[1].isdigit() and int(verbo.rsplit(':', 1)[1]) < 2:
                cortos.append((spec, func.__name__))
        self.assertEqual(cortos, [])
        con_parser = []
        for fam, cmd, _name in formas_minimas():
            uno = ' '.join([cmd.split()[0][:1]] + cmd.split()[1:])
            if uno != cmd and R.find_parser(fam, uno)[0] is not None:
                con_parser.append((fam, uno))
        self.assertEqual(con_parser, [])

    def test_las_excepciones_siguen_existiendo(self):
        vistas = set()
        for fam, cmd, _name in formas_minimas():
            found = parsers_que_casan(fam, cmd)
            vistas.update((fam, found[0], o) for o in found[1:])
        self.assertEqual(set(EXCEPCIONES) - vistas, set())


# =============================================================================
# 3. LA MISMA CAPTURA CON COMANDOS COMPLETOS Y ABREVIADOS
# =============================================================================

MUESTRAS = ['02_asa_lab-asa-01.txt', '03_iosxe_lab-core-01.txt', '19_v121_ios_lab-rt-27.txt',
            '26_v124_ios_lab-sw-50.txt', '29_v125_ios_lab-sw-53.txt']

ABREVIADOS = {
    'show clock': 'sh cl', 'show version': 'sh ve', 'show inventory': 'sh inv', 'show vrf': 'sh vr',
    'show ip interface brief': 'sh ip i b', 'show interfaces status': 'sh int st', 'show ip route': 'sh ip r',
    'show ip route vrf OT_A': 'sh ip r vrf OT_A', 'show ip ospf neighbor': 'sh ip o n',
    'show cdp neighbors detail': 'sh cdp n d', 'show lldp neighbors detail': 'sh l n d', 'show running-config': 'sh ru',
    'failover exec mate show version': 'fa e mate s v', 'show failover': 'sh f', 'show nameif': 'sh nam',
    'show interface ip brief': 'sh int i b', 'show route': 'sh ro', 'show route management-only': 'sh ro m',
    'show bgp summary': 'sh b s', 'show access-list': 'sh ac', 'show cdp neighbors': 'sh cdp n',
    'show standby brief': 'sh stan b', 'show ip route 192.0.2.1': 'sh ip r 192.0.2.1', 'show ip bgp': 'sh ip b',
    # captura sintética de abajo
    'failover exec mate show inventory': 'fa e mate s i', 'show ntp peer-status': 'sh ntp peer-',
    'show ip ospf': 'sh ip o', 'show ip ospf 1 database router': 'sh ip o 1 d r',
    'show ip ospf database network': 'sh ip o d n', 'show ip ospf database external': 'sh ip o d e',
    'show interfaces GigabitEthernet0/1': 'sh int GigabitEthernet0/1', 'show vlan brief': 'sh vl b',
    'show interfaces description': 'sh int des', 'show ntp associations': 'sh nt as',
}


def _lsa_router(rid, links):
    out = ['  LS age: 120', '  Options: (No TOS-capability, DC)', '  LS Type: Router Links',
           '  Link State ID: %s' % rid, '  Advertising Router: %s' % rid, '  LS Seq Number: 80000011',
           '  Checksum: 0x1A2B', '  Length: 48', '  Number of Links: %d' % len(links)]
    for title, a, lid, b, ldata in links:
        out += ['', '    Link connected to: %s' % title, '     (Link ID) %s: %s' % (a, lid),
                '     (Link Data) %s: %s' % (b, ldata), '      Number of MTID metrics: 0', '       TOS 0 Metrics: 10']
    return out + ['']


def sinteticas():
    """Capturas con los comandos que leen palabras del comando dentro del parser (inventario de la otra unidad,
    peer-status de NX-OS, proceso de la LSDB) y algunos de la tabla de casos, con salida."""
    asa = ['lab-fw-91# show inventory',
           'Name: "Chassis", DESCR: "ASA 5516-X with FirePOWER services, 8GE, AC, DC"',
           'PID: ASA5516           , VID: V05     , SN: LAB0000A091', '',
           'lab-fw-91# failover exec mate show inventory',
           'Name: "Chassis", DESCR: "ASA 5516-X with FirePOWER services, 8GE, AC, DC"',
           'PID: ASA5516           , VID: V05     , SN: LAB0000B091', '', 'lab-fw-91# exit']
    col = '%-41s %-40s %-4s %-6s %-5s %-7s %s'
    nx = ['lab-nx-92# show ntp peer-status', 'Total peers : 2',
          '* - selected for sync, + -  peer mode(active),', '- - peer mode(passive), = - polled in client mode',
          col % ('    remote', 'local', 'st', 'poll', 'reach', 'delay', 'vrf'), '-' * 100,
          col % ('*10.70.0.51', '10.70.9.2', '2', '64', '377', '0.00117', 'management'),
          col % ('=10.70.0.52', '10.70.9.2', '3', '64', '177', '0.00121', 'management'),
          'lab-nx-92# exit']
    hdr = ['', '            OSPF Router with ID (10.255.9.1) (Process ID 1)', '']
    ext = ['  LS age: 300', '  LS Type: AS External Link', '  Link State ID: 172.16.0.0 (External Network Number )',
           '  Advertising Router: 10.255.9.2', '  LS Seq Number: 80000031', '  Network Mask: /16',
           '        Metric Type: 2 (Larger than any link state path)', '        Metric: 20',
           '        Forward Address: 0.0.0.0', '        External Route Tag: 0', '']
    # Sin 'Process ID' en el encabezado: el proceso sale del comando ('sh ip o 1 d r')
    ospf = (['lab-ospf-93#show ip ospf', ' Routing Process "ospf 1" with ID 10.255.9.1',
             'lab-ospf-93#show ip ospf 1 database router', '', '            OSPF Router with ID (10.255.9.1)', '',
             '                Router Link States (Area 0)', ''] +
            _lsa_router('10.255.9.1', [('another Router (point-to-point)', 'Neighboring Router ID', '10.255.9.2',
                                        'Router Interface address', '10.20.9.1'),
                                       ('a Stub Network', 'Network/subnet number', '10.20.9.0', 'Network Mask',
                                        '255.255.255.252')]) +
            _lsa_router('10.255.9.2', [('another Router (point-to-point)', 'Neighboring Router ID', '10.255.9.1',
                                        'Router Interface address', '10.20.9.2')]) +
            ['lab-ospf-93#show ip ospf database network'] + hdr + ['                Net Link States (Area 0)', ''] +
            ['lab-ospf-93#show ip ospf database external'] + hdr +
            ['                Type-5 AS External Link States', ''] + ext + ['lab-ospf-93#exit'])
    sw = ['lab-sw-94#show interfaces GigabitEthernet0/1',
          'GigabitEthernet0/1 is up, line protocol is up ',
          '  Hardware is iGbE, address is 0050.56a0.0001 (bia 0050.56a0.0001)',
          '  Description: enlace a lab-sw-95', '  Internet address is 10.70.1.1/24',
          '  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,',
          'lab-sw-94#show vlan brief', '',
          'VLAN Name                             Status    Ports',
          '---- -------------------------------- --------- -------------------------------',
          '1    default                          active    Gi1/0/3, Gi1/0/4',
          '10   datos                            active    Gi1/0/1', '',
          'lab-sw-94#show interfaces description',
          'Interface                      Status         Protocol Description',
          'Gi1/0/1                        up             up       enlace a lab-sw-95',
          # Servidor NTP configurado y sin asociaciones: MG-05 cita el bloque de NTP aunque el comando sea 'sh nt as'
          'lab-sw-94#show running-config', 'Building configuration...', '', 'Current configuration : 512 bytes', '!',
          'version 15.2', '!', 'hostname lab-sw-94', '!', 'ntp server 10.70.0.51', '!', 'end', '',
          'lab-sw-94#show ntp associations', '',
          '  address         ref clock       st   when   poll reach  delay  offset   disp',
          ' * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured',
          'lab-sw-94#exit']
    return {'lab-fw-91.txt': asa, 'lab-nx-92.txt': nx, 'lab-ospf-93.txt': ospf, 'lab-sw-94.txt': sw}


def abreviar(lines):
    out = []
    for ln in lines:
        cr = '\r' if ln.endswith('\r') else ''
        body = ln[:-1] if cr else ln
        for full, short in ABREVIADOS.items():
            m = re.search(r'([#>] ?)' + re.escape(full) + r'$', body)
            if m:
                body = body[:m.start()] + m.group(1) + short
                break
        out.append(body + cr)
    return out


def filas(rows):
    """Filas comparables: diccionarios o registros con __slots__."""
    out = []
    for r in rows:
        if not isinstance(r, dict):
            r = dict((k, getattr(r, k, None)) for k in getattr(r, '__slots__', ()))
        out.append(dict((k, repr(v)) for k, v in r.items()))
    return out


class TestCompletosYAbreviados(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix='netcap_v150f_')
        archivos = sinteticas()
        for name in MUESTRAS:
            with open(os.path.join(SAMPLES, name), encoding='utf-8', errors='surrogateescape', newline='') as fh:
                archivos[name] = fh.read().split('\n')
        cls.full = corrida(cls.work, archivos, 'completos')
        cls.short = corrida(cls.work, dict((k, abreviar(v)) for k, v in archivos.items()), 'abreviados')

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def test_todos_los_comandos_se_abreviaron(self):
        full = [c['command'] for c in self.full.tables['commands']]
        short = [c['command'] for c in self.short.tables['commands']]
        cambiados = set(a for a, b in zip(full, short) if a != b)
        self.assertEqual(cambiados, set(ABREVIADOS))

    def test_mismas_tablas(self):
        # Solo cambian el texto del comando (es el que se tecleó) y la huella y el tamaño del archivo
        ignorar = {'commands': ('command',), 'files': ('sha256', 'size_bytes')}
        self.assertEqual(sorted(self.full.tables), sorted(self.short.tables))
        for name in sorted(self.full.tables):
            a, b = self.full.tables[name], self.short.tables[name]
            if not isinstance(a, list):
                continue
            a, b = filas(a), filas(b)
            for r in a + b:
                for col in ignorar.get(name, ()):
                    r.pop(col, None)
            self.assertEqual(a, b, name)

    def test_las_tablas_no_estan_vacias(self):
        t = self.short.tables
        inv = [r for r in t['inventory_components'] if r['device_id'] == 'lab-fw-91']
        self.assertEqual([r['sn'] for r in inv], ['LAB0000A091'])      # no el de la otra unidad
        self.assertEqual(sorted(r['reach'] for r in t['ntp_associations'] if r['device_id'] == 'lab-nx-92'),
                         ['177', '377'])
        self.assertTrue([r for r in t['routes'] if r['device_id'] == 'lab-asa-01' and r['table'] == 'management-only'])
        self.assertTrue([e for e in t['topology_edges'] if e.get('via') == 'lsdb'])
        self.assertEqual(set(r['process'] for r in t['ospf_lsdb_router'] if r['device_id'] == 'lab-ospf-93'), {'1'})
        mg05 = [f for f in t['finding_items'] if f['device_id'] == 'lab-sw-94' and f['check'] == 'MG-05']
        self.assertEqual(len(mg05), 1)
        self.assertTrue(mg05[0]['evidence_ref'])


if __name__ == '__main__':
    unittest.main()
