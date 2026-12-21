# -*- coding: utf-8 -*-
"""ConfigParser 1.5.0 / Netcap 1.8.0 (D29): LSDB de OSPF sin duplicados, aristas via=lsdb y un DOT por área.

Muestras sintéticas (RID 10.255.1.x, redes de rangos privados y de documentación, equipos lab-*).
"""

import contextlib
import datetime
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
MOTOR = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'motor')
if MOTOR not in sys.path:
    sys.path.insert(0, MOTOR)

import netcap_parser as N  # noqa: E402

RUN_TIME = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
NET = 'network 10.10.0.0/24'


# --- Muestra del criterio: un área, 4 routers, una red de tránsito, dos punto a punto, un stub, tres externas -------

def _router_lsa(rid, seq, age, links, flags=()):
    out = ['  LS age: %d' % age, '  Options: (No TOS-capability, DC)', '  LS Type: Router Links',
           '  Link State ID: %s' % rid, '  Advertising Router: %s' % rid, '  LS Seq Number: %s' % seq,
           '  Checksum: 0x1A2B', '  Length: 60']
    out += ['  ' + f for f in flags]
    out.append('  Number of Links: %d' % len(links))
    names = {'transit': ('a Transit Network', 'Designated Router address', 'Router Interface address'),
             'p2p': ('another Router (point-to-point)', 'Neighboring Router ID', 'Router Interface address'),
             'stub': ('a Stub Network', 'Network/subnet number', 'Network Mask')}
    for kind, lid, ldata, metric in links:
        title, a, b = names[kind]
        out += ['', '    Link connected to: %s' % title, '     (Link ID) %s: %s' % (a, lid),
                '     (Link Data) %s: %s' % (b, ldata), '      Number of MTID metrics: 0',
                '       TOS 0 Metrics: %d' % metric]
    return out + ['']


def _external_lsa(prefix, plen, adv, seq, age, mtype, metric, tag):
    return ['  LS age: %d' % age, '  Options: (No TOS-capability, DC, Upward)', '  LS Type: AS External Link',
            '  Link State ID: %s (External Network Number )' % prefix, '  Advertising Router: %s' % adv,
            '  LS Seq Number: %s' % seq, '  Checksum: 0x5E6F', '  Length: 36', '  Network Mask: /%d' % plen,
            '        Metric Type: %d (Larger than any link state path)' % mtype, '        MTID: 0',
            '        Metric: %d' % metric, '        Forward Address: 0.0.0.0', '        External Route Tag: %s' % tag,
            '']


def ios_lsdb(host, rid, age=300, refresh=False, extra_ext=()):
    """La LSDB del área 0 tal como la muestra un IOS con 'show ip ospf database router|network|external'.
    refresh: la captura es posterior a que 10.255.1.4 refrescara sus LSA (router 0x80000015 con un enlace punto a punto
    más hacia 10.255.1.1; externa 192.0.2.0/24 0x80000034 con etiqueta de BGP). extra_ext: externas adicionales."""
    hdr = ['', '            OSPF Router with ID (%s) (Process ID 1)' % rid, '']
    lines = ['%s#show ip ospf database router' % host] + hdr + ['                Router Link States (Area 0)', '']
    lines += _router_lsa('10.255.1.1', '80000011', age + 1, [('transit', '10.10.0.1', '10.10.0.1', 1)])
    lines += _router_lsa('10.255.1.2', '80000012', age + 2, [('transit', '10.10.0.1', '10.10.0.2', 1),
                                                              ('p2p', '10.255.1.4', '10.20.0.5', 10)])
    lines += _router_lsa('10.255.1.3', '80000013', age + 3, [('transit', '10.10.0.1', '10.10.0.3', 1),
                                                              ('p2p', '10.255.1.4', '10.20.0.1', 10)],
                         flags=('AS Boundary Router',))
    r4 = [('p2p', '10.255.1.3', '10.20.0.2', 10), ('p2p', '10.255.1.2', '10.20.0.6', 10),
          ('stub', '10.255.1.4', '255.255.255.255', 1)]
    lines += _router_lsa('10.255.1.4', '80000015' if refresh else '80000014', (5 if refresh else age + 4),
                         r4 + ([('p2p', '10.255.1.1', '10.20.0.9', 5)] if refresh else []),
                         flags=('AS Boundary Router',))
    lines += ['%s#show ip ospf database network' % host] + hdr + ['                Net Link States (Area 0)', '',
                                                                  '  LS age: %d' % (age + 5),
                                                                  '  Options: (No TOS-capability, DC)',
                                                                  '  LS Type: Network Links',
                                                                  '  Link State ID: 10.10.0.1 (address of Designated Router)',
                                                                  '  Advertising Router: 10.255.1.1',
                                                                  '  LS Seq Number: 80000021', '  Checksum: 0x3C4D',
                                                                  '  Length: 36', '  Network Mask: /24',
                                                                  '        Attached Router: 10.255.1.1',
                                                                  '        Attached Router: 10.255.1.2',
                                                                  '        Attached Router: 10.255.1.3', '']
    lines += ['%s#show ip ospf database external' % host] + hdr + ['                Type-5 AS External Link States', '']
    lines += _external_lsa('172.16.0.0', 16, '10.255.1.3', '80000031', age + 6, 2, 20, '3489725928')  # 0xD000FDE8
    lines += _external_lsa('172.17.0.0', 16, '10.255.1.3', '80000032', age + 7, 2, 20, '0')
    if refresh:
        lines += _external_lsa('192.0.2.0', 24, '10.255.1.4', '80000034', 6, 1, 30, '3489725928')
    else:
        lines += _external_lsa('192.0.2.0', 24, '10.255.1.4', '80000033', age + 8, 1, 30, '0')
    for args in extra_ext:
        lines += _external_lsa(*args)
    return lines + ['%s#exit' % host, '']


def r2_process():
    return ['lab-ospf-r2#show ip ospf', ' Routing Process "ospf 1" with ID 10.255.1.2', 'lab-ospf-r2#exit', '']


def run_inputs(files, **kw):
    """Corre el pipeline sobre {nombre: líneas}; devuelve (run, {ruta: texto} de export/)."""
    work = tempfile.mkdtemp(prefix='netcap_lsdb_')
    try:
        inp = os.path.join(work, 'in')
        os.makedirs(inp)
        for name, lines in files.items():
            with open(os.path.join(inp, name), 'w', encoding='utf-8') as fh:
                fh.write('\n'.join(lines))
        return run_dir(inp, os.path.join(work, 'out'), **kw)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run_dir(inp, out, **kw):
    with contextlib.redirect_stdout(io.StringIO()):
        run = N.run_pipeline(N.Options([inp], out, quiet=True, run_time=RUN_TIME, **kw))
    texts = dict((k, v) for k, v in N._iter_output_texts(out) if k.startswith('export/'))
    return run, texts


def lsdb_edges(run):
    return [(e['a_device'], e['b_device'], e['resolved']) for e in run.tables['topology_edges'] if e['via'] == 'lsdb']


def router_counts(run):
    return sorted((r['router_id'], r['areas'], r['abr'], r['asbr'], r['links'], r['externals'], r['external_tags'])
                  for r in run.tables['ospf_routers'])


def dots(texts):
    return dict((k, v) for k, v in texts.items() if k.startswith('export/diagrams/ospf_'))


EXPECTED_EDGES = [('lab-ospf-r1', NET, 'yes'), ('lab-ospf-r2', NET, 'yes'),
                  ('10.255.1.3', '10.255.1.4', 'no'), ('10.255.1.3', NET, 'no'), ('10.255.1.4', 'lab-ospf-r2', 'no')]
EXPECTED_ROUTERS = [('10.255.1.1', '0', 'no', 'no', 1, 0, ''), ('10.255.1.2', '0', 'no', 'no', 2, 0, ''),
                    ('10.255.1.3', '0', 'no', 'yes', 2, 2, 'BGP AS 65000=1'), ('10.255.1.4', '0', 'no', 'yes', 3, 1, '')]


class TestLsdbCriterio(unittest.TestCase):
    """Criterio del apartado 6: la LSDB vista por un equipo y la misma vista por dos."""

    @classmethod
    def setUpClass(cls):
        cls.one = run_inputs({'lab-ospf-r1.txt': ios_lsdb('lab-ospf-r1', '10.255.1.1'),
                              'lab-ospf-r2.txt': r2_process()})
        cls.two = run_inputs({'lab-ospf-r1.txt': ios_lsdb('lab-ospf-r1', '10.255.1.1'),
                              'lab-ospf-r2.txt': r2_process() + ios_lsdb('lab-ospf-r2', '10.255.1.2', age=900)})

    def test_lsdb_un_equipo_tablas(self):
        run, _texts = self.one
        t = run.tables
        rows = t['ospf_lsdb_router']
        self.assertEqual(len(rows), 8)
        self.assertEqual(set(r['device_id'] for r in rows), {'lab-ospf-r1'})
        self.assertEqual(N.TABLE_COLUMNS['ospf_lsdb_router'][-3:], ['process', 'age', 'seq'])
        self.assertEqual(N.TABLE_COLUMNS['ospf_lsdb_external'][-2:], ['tag_decoded', 'seq'])
        self.assertEqual(sorted(r['link_type'] for r in rows),
                         ['point-to-point'] * 4 + ['stub'] + ['transit'] * 3)
        r4 = [r for r in rows if r['adv_router'] == '10.255.1.4']
        self.assertEqual(set((r['process'], r['age'], r['seq']) for r in r4), {('1', 304, '0x80000014')})
        ext = t['ospf_lsdb_external']
        self.assertEqual([(e['prefix'], e['adv_router'], e['tag'], e['tag_decoded'], e['seq']) for e in ext],
                         [('172.16.0.0', '10.255.1.3', '3489725928', 'BGP AS 65000', '0x80000031'),
                          ('172.17.0.0', '10.255.1.3', '0', '0', '0x80000032'),
                          ('192.0.2.0', '10.255.1.4', '0', '0', '0x80000033')])
        self.assertEqual(N.decode_ospf_tag('0xD000FDE8'), 'BGP AS 65000')
        net = t['ospf_lsdb_network']
        self.assertEqual([(n['area'], n['lsa_id'], n['mask_len'], n['attached_routers']) for n in net],
                         [('0', '10.10.0.1', 24, '10.255.1.1;10.255.1.2;10.255.1.3')])
        self.assertEqual(router_counts(run), EXPECTED_ROUTERS)

    def test_lsdb_un_equipo_aristas(self):
        run, texts = self.one
        self.assertEqual(lsdb_edges(run), EXPECTED_EDGES)
        lsdb = [e for e in run.tables['topology_edges'] if e['via'] == 'lsdb']
        self.assertEqual(set((e['a_interface'], e['b_interface']) for e in lsdb), {('', '')})
        # las aristas de la LSDB van después de las actuales y el diagrama de topología no las usa
        self.assertNotIn('export/diagrams/topology.dot', texts)

    def test_lsdb_un_equipo_dot_por_area(self):
        _run, texts = self.one
        d = dots(texts)
        self.assertEqual(sorted(d), ['export/diagrams/ospf_area_0.dot', 'export/diagrams/ospf_graph.dot'])
        area = d['export/diagrams/ospf_area_0.dot']
        for line in ('"10.255.1.3" [label="10.255.1.3 (ASBR)"];',
                     '"network 10.10.0.0/24" [shape=ellipse, label="transit\\n10.10.0.0/24"];',
                     '"10.255.1.1" -- "network 10.10.0.0/24" [label="1"];',
                     '"10.255.1.2" -- "10.255.1.4" [label="10"];', '"10.255.1.3" -- "10.255.1.4" [label="10"];'):
            self.assertIn(line, area)
        self.assertEqual(area.count(' -- '), 5)

    def test_lsdb_dos_equipos_sin_duplicados(self):
        one, one_texts = self.one
        two, two_texts = self.two
        # las tablas ospf_lsdb_* siguen siendo por equipo que reporta
        self.assertEqual(len(two.tables['ospf_lsdb_router']), 16)
        self.assertEqual(len(two.tables['ospf_lsdb_external']), 6)
        self.assertEqual(len(two.tables['ospf_lsdb_network']), 2)
        # lo derivado cuenta cada LSA una vez
        self.assertEqual(lsdb_edges(two), lsdb_edges(one))
        self.assertEqual(router_counts(two), router_counts(one))
        self.assertEqual(dots(two_texts), dots(one_texts))
        self.assertEqual(set(r['seen_by'] for r in two.tables['ospf_routers']), {'lab-ospf-r1;lab-ospf-r2'})

    def test_lsdb_mismo_equipo_dos_capturas(self):
        """El mismo comando dos veces en un equipo (otra edad del LSA): una fila por enlace, como antes."""
        run, _texts = run_inputs({'a.txt': ios_lsdb('lab-ospf-r1', '10.255.1.1'),
                                  'b.txt': ios_lsdb('lab-ospf-r1', '10.255.1.1', age=700)})
        self.assertEqual(len(run.tables['ospf_lsdb_router']), 8)
        self.assertEqual(router_counts(run), EXPECTED_ROUTERS)


# --- Un LSA refrescado entre las capturas de dos equipos cuenta una vez (corrección de D29) -------------------------

def chosen(devices):
    """Lo que lsdb_unique elige, sin depender del orden: (tipo, equipo, anunciante, secuencia, enlace o prefijo)."""
    links, exts, nets = N.lsdb_unique(devices)
    return sorted([('router', d, r['adv_router'], r['seq'], r['link_type'], r['link_id']) for d, r in links] +
                  [('external', d, r['adv_router'], r['seq'], r['prefix'], str(r['prefix_len'])) for d, r in exts] +
                  [('network', d, r['adv_router'], '', r['lsa_id'], '') for d, r in nets])


class TestLsdbRefresco(unittest.TestCase):
    """La misma LSDB por dos equipos; en uno, 10.255.1.4 ya refrescó su LSA de router (un enlace más) y una externa."""

    @classmethod
    def setUpClass(cls):
        new_only = {'lab-ospf-r1.txt': ios_lsdb('lab-ospf-r1', '10.255.1.1', refresh=True),
                    'lab-ospf-r2.txt': r2_process()}
        cls.new = run_inputs(new_only)
        cls.r2_new = run_inputs({'lab-ospf-r1.txt': ios_lsdb('lab-ospf-r1', '10.255.1.1'),
                                 'lab-ospf-r2.txt': r2_process() + ios_lsdb('lab-ospf-r2', '10.255.1.2', age=900,
                                                                            refresh=True)})
        cls.r1_new = run_inputs({'lab-ospf-r1.txt': ios_lsdb('lab-ospf-r1', '10.255.1.1', refresh=True),
                                 'lab-ospf-r2.txt': r2_process() + ios_lsdb('lab-ospf-r2', '10.255.1.2', age=900)})

    def test_secuencia_con_signo(self):
        seqs = ['0x7fffffff', '0x80000001', '0x00000005', '80000002', '0x80000014', '']
        self.assertEqual(sorted(seqs, key=N.lsa_seq_rank),
                         ['', '0x80000001', '80000002', '0x80000014', '0x00000005', '0x7fffffff'])
        self.assertEqual(N.lsa_seq_rank('80000015'), N.lsa_seq_rank('0x80000015'))

    def test_version_nueva_cuenta_una_vez(self):
        run, texts = self.r2_new
        # las tablas ospf_lsdb_* siguen por equipo que reporta, con su secuencia
        self.assertEqual(len(run.tables['ospf_lsdb_router']), 8 + 9)
        self.assertEqual(sorted((r['device_id'], r['seq']) for r in run.tables['ospf_lsdb_external']
                                if r['prefix'] == '192.0.2.0'),
                         [('lab-ospf-r1', '0x80000033'), ('lab-ospf-r2', '0x80000034')])
        # enlaces y externas: la versión nueva, una vez
        r4 = [r for r in router_counts(run) if r[0] == '10.255.1.4']
        self.assertEqual(r4, [('10.255.1.4', '0', 'no', 'yes', 4, 1, 'BGP AS 65000=1')])
        self.assertEqual(router_counts(run), router_counts(self.new[0]))
        self.assertEqual(sum(r['links'] for r in run.tables['ospf_routers']), 9)
        self.assertEqual(sum(r['externals'] for r in run.tables['ospf_routers']), 3)
        # aristas y DOT según la versión nueva
        self.assertEqual(lsdb_edges(run), sorted(EXPECTED_EDGES + [('10.255.1.4', 'lab-ospf-r1', 'no')],
                                                 key=lambda e: (e[2] != 'yes', e[0], e[1])))
        self.assertEqual(lsdb_edges(run), lsdb_edges(self.new[0]))
        area = dots(texts)['export/diagrams/ospf_area_0.dot']
        self.assertIn('"10.255.1.1" -- "10.255.1.4" [label="5"];', area)
        self.assertEqual(area.count(' -- '), 6)
        self.assertEqual(dots(texts), dots(self.new[1]))
        # todos los enlaces del LSA de 10.255.1.4 salen de una sola versión
        picked = [c for c in chosen(run.devices) if c[0] == 'router' and c[2] == '10.255.1.4']
        self.assertEqual(set(c[1:4] for c in picked), {('lab-ospf-r2', '10.255.1.4', '0x80000015')})
        self.assertEqual(len(picked), 4)

    def test_orden_no_cambia_el_resultado(self):
        (a, a_texts), (b, b_texts) = self.r2_new, self.r1_new
        self.assertEqual(router_counts(a), router_counts(b))
        self.assertEqual(lsdb_edges(a), lsdb_edges(b))
        self.assertEqual(dots(a_texts), dots(b_texts))
        def versions(devices):          # la versión elegida, sin el equipo que la aporta
            return sorted(c[:1] + c[2:] for c in chosen(devices))
        for run in (a, b):
            self.assertEqual(versions(run.devices), versions(list(reversed(run.devices))))
        self.assertEqual(versions(a.devices), versions(b.devices))
        # igual secuencia: la del primero que lo reporta
        self.assertEqual(set(c[1] for c in chosen(a.devices) if c[2] != '10.255.1.4'), {'lab-ospf-r1'})
        self.assertEqual(set(c[1] for c in chosen(list(reversed(a.devices))) if c[2] != '10.255.1.4'),
                         {'lab-ospf-r2'})

    def test_externas_misma_red_distinta_longitud(self):
        extra = (('172.16.0.0', 24, '10.255.1.3', '80000035', 310, 2, 20, '0'),)
        run, _texts = run_inputs({'lab-ospf-r1.txt': ios_lsdb('lab-ospf-r1', '10.255.1.1'),
                                  'lab-ospf-r2.txt': r2_process() + ios_lsdb('lab-ospf-r2', '10.255.1.2', age=900,
                                                                             extra_ext=extra)})
        r3 = [r for r in router_counts(run) if r[0] == '10.255.1.3']
        self.assertEqual(r3, [('10.255.1.3', '0', 'no', 'yes', 2, 3, 'BGP AS 65000=1')])
        self.assertEqual(sorted(c[4:] for c in chosen(run.devices) if c[0] == 'external'),
                         [('172.16.0.0', '16'), ('172.16.0.0', '24'), ('172.17.0.0', '16'), ('192.0.2.0', '24')])


# --- ASA/FTD y NX-OS ---------------------------------------------------------------------------------------------

def parse(func, family, cmd, lines):
    dev = N.DeviceData()
    block = N.Block(family, cmd, 1, 't.txt')
    block.buffer = True
    for i, line in enumerate(lines, 2):
        block.add(i, line)
    n = func(block, dev, None)
    return dev, n


ASA_ROUTER = ['', '            OSPF Router with ID (10.255.2.1) (Process ID 1)', '',
              '                Router Link States (Area 0)', '',
              '  LS age: 1176', '  Options: (No TOS-capability, DC)', '  LS Type: Router Links',
              '  Link State ID: 10.255.2.1', '  Advertising Router: 10.255.2.1', '  LS Seq Number: 80000006',
              '  Checksum: 0x5bc6', '  Length: 48', '  Area Border Router', '  AS Boundary Router',
              '  Number of Links: 2', '',
              '    Link connected to: a Transit Network',
              '     (Link ID) Designated Router address: 10.30.0.2',
              '     (Link Data) Router Interface address: 10.30.0.1',
              '      Number of TOS metrics: 0', '       TOS 0 Metrics: 10', '',
              '    Link connected to: another Router (point-to-point)',
              '     (Link ID) Neighboring Router ID: 10.255.2.2',
              '     (Link Data) Router Interface address: 10.30.1.1',
              '      Number of TOS metrics: 0', '       TOS 0 Metrics: 10']
ASA_EXTERNAL = ['', '            OSPF Router with ID (10.255.2.1) (Process ID 1)', '',
                '                Type-5 AS External Link States', '',
                '  LS age: 1123', '  Options: (No TOS-capability, DC)', '  LS Type: AS External Link',
                '  Link State ID: 172.18.0.0 (External Network Number )', '  Advertising Router: 10.255.2.1',
                '  LS Seq Number: 80000002', '  Checksum: 0x1b2c', '  Length: 36', '  Network Mask: /16',
                '        Metric Type: 2 (Larger than any link state path)', '        TOS: 0',
                '        Metric: 20', '        Forward Address: 0.0.0.0', '        External Route Tag: 3489725928']
ASA_NETWORK = ['', '            OSPF Router with ID (10.255.2.1) (Process ID 1)', '',
               '                Net Link States (Area 0)', '',
               '  Routing Bit Set on this LSA', '  LS age: 1290', '  Options: (No TOS-capability, DC)',
               '  LS Type: Network Links', '  Link State ID: 10.30.0.2 (address of Designated Router)',
               '  Advertising Router: 10.255.2.2', '  LS Seq Number: 80000002', '  Checksum: 0x5d39',
               '  Length: 32', '  Network Mask: /24',
               '        Attached Router: 10.255.2.2', '        Attached Router: 10.255.2.1']

NXOS_ROUTER = ['        OSPF Router with ID (10.255.3.1) (Process ID 1 VRF default)', '',
               '                Router Link States (Area 0.0.0.0)', '',
               '   LS age: 1180', '   Options: 0x2 (No TOS-capability, No DC)', '   LS Type: Router Links',
               '   Link State ID: 10.255.3.1 ', '   Advertising Router: 10.255.3.1',
               '   LS Seq Number: 0x80000006', '   Checksum: 0x8a53', '   Length: 48',
               '    Area border router', '    AS border router', '    Number of links: 2', '',
               '     Link connected to: a Transit Network',
               '      (Link ID) Designated Router address: 10.40.0.2',
               '      (Link Data) Router Interface address: 10.40.0.1',
               '       Number of TOS metrics: 0', '         TOS   0 Metric: 40', '',
               '     Link connected to: a Stub Network',
               '      (Link ID) Network/Subnet Number: 10.255.3.1',
               '      (Link Data) Network Mask: 255.255.255.255',
               '       Number of TOS metrics: 0', '         TOS   0 Metric: 1']
NXOS_EXTERNAL = ['        OSPF Router with ID (10.255.3.1) (Process ID 1 VRF default)', '',
                 '                Type-5 AS External Link States', '',
                 '   LS age: 1201', '   Options: 0x2 (No TOS-capability, No DC)', '   LS Type: Type-5 AS-External',
                 '   Link State ID: 172.19.0.0 (Network address)', '   Advertising Router: 10.255.3.1',
                 '   LS Seq Number: 0x80000001', '   Checksum: 0x4c6c', '   Length: 36', '   Network Mask: /16',
                 '         Metric Type: 2 (Larger than any link state path)', '         TOS: 0',
                 '         Metric: 20', '         Forward Address: 0.0.0.0', '         External Route Tag: 3489725928']
NXOS_NETWORK = ['        OSPF Router with ID (10.255.3.1) (Process ID 1 VRF default)', '',
                '                Network Link States (Area 0.0.0.0)', '',
                '   LS age: 1300', '   Options: 0x2 (No TOS-capability, No DC)', '   LS Type: Network Links',
                '   Link State ID: 10.40.0.2 (Designated Router address)', '   Advertising Router: 10.255.3.2',
                '   LS Seq Number: 0x80000002', '   Checksum: 0x2a0b', '   Length: 32', '   Network Mask: /24',
                '         Attached Router: 10.255.3.2', '         Attached Router: 10.255.3.1']


class TestLsdbPlataformas(unittest.TestCase):
    """show ospf database … (ASA/FTD) y show ip ospf database … detail (NX-OS)."""

    def test_lsdb_asa_ftd_comandos(self):
        for family, cmd, func in (('cisco', 'show ospf database router', N.parse_ospf_lsdb),
                                  ('cisco', 'show ospf 1 database external', N.parse_ospf_lsdb),
                                  ('cisco', 'show ospf database network', N.parse_ospf_lsdb_ns),
                                  ('clish', 'show ospf database router', N.parse_ospf_lsdb)):
            self.assertIs(N.find_parser(family, cmd)[0], func, cmd)
        dev, n = parse(N.parse_ospf_lsdb, 'cisco', 'show ospf database router', ASA_ROUTER)
        self.assertEqual(n, 2)
        self.assertEqual([(r['area'], r['link_type'], r['link_id'], r['metric'], r['process'], r['age'], r['seq'])
                          for r in dev.lsdb_router],
                         [('0', 'transit', '10.30.0.2', 10, '1', 1176, '0x80000006'),
                          ('0', 'point-to-point', '10.255.2.2', 10, '1', 1176, '0x80000006')])
        # las banderas van después del Link State ID en ASA/IOS/NX-OS
        self.assertEqual(dev.facts['ospf_flags'], {'10.255.2.1': {'ABR', 'ASBR'}})
        self.assertEqual(dev.facts['ospf_lsdb_rids'], {'10.255.2.1'})
        dev, n = parse(N.parse_ospf_lsdb, 'cisco', 'show ospf database external', ASA_EXTERNAL)
        self.assertEqual([(e['prefix'], e['prefix_len'], e['metric_type'], e['tag'], e['seq']) for e in dev.lsdb_external],
                         [('172.18.0.0', 16, 'E2', '3489725928', '0x80000002')])
        dev, n = parse(N.parse_ospf_lsdb_ns, 'cisco', 'show ospf database network', ASA_NETWORK)
        self.assertEqual([(r['area'], r['lsa_id'], r['mask_len'], r['attached_routers']) for r in dev.lsdb_network],
                         [('0', '10.30.0.2', 24, '10.255.2.2;10.255.2.1')])

    def test_lsdb_nxos_comandos(self):
        for cmd, func in (('show ip ospf database router detail', N.parse_ospf_lsdb),
                          ('show ip ospf database external detail', N.parse_ospf_lsdb),
                          ('show ip ospf database network detail', N.parse_ospf_lsdb_ns),
                          ('show ip ospf database router detail vrf all', N.parse_ospf_lsdb)):
            self.assertIs(N.find_parser('cisco', cmd)[0], func, cmd)
        dev, n = parse(N.parse_ospf_lsdb, 'cisco', 'show ip ospf database router detail', NXOS_ROUTER)
        self.assertEqual([(r['area'], r['lsa_id'], r['link_type'], r['link_id'], r['metric'], r['process'], r['seq'])
                          for r in dev.lsdb_router],
                         [('0.0.0.0', '10.255.3.1', 'transit', '10.40.0.2', 40, '1', '0x80000006'),
                          ('0.0.0.0', '10.255.3.1', 'stub', '10.255.3.1', 1, '1', '0x80000006')])
        self.assertEqual(dev.facts['ospf_flags'], {'10.255.3.1': {'ABR', 'ASBR'}})
        dev, n = parse(N.parse_ospf_lsdb, 'cisco', 'show ip ospf database external detail', NXOS_EXTERNAL)
        self.assertEqual([(e['prefix'], e['adv_router'], e['tag'], e['seq']) for e in dev.lsdb_external],
                         [('172.19.0.0', '10.255.3.1', '3489725928', '0x80000001')])
        dev, n = parse(N.parse_ospf_lsdb_ns, 'cisco', 'show ip ospf database network detail', NXOS_NETWORK)
        self.assertEqual([(r['area'], r['lsa_id'], r['mask_len'], r['attached_routers']) for r in dev.lsdb_network],
                         [('0.0.0.0', '10.40.0.2', 24, '10.255.3.2;10.255.3.1')])

    def test_lsdb_misma_area_en_dos_formas(self):
        """'Area 0' (IOS) y 'Area 0.0.0.0' (NX-OS) son la misma área: el LSA cuenta una vez."""
        self.assertEqual(N.ospf_area_key('0'), '0.0.0.0')
        self.assertEqual(N.ospf_area_key('0.0.0.5 [Stub]'), '0.0.0.5')
        self.assertEqual(N.lsdb_seq('80000005'), N.lsdb_seq('0x80000005'))


# --- Entrada sin LSDB ------------------------------------------------------------------------------------------------

class TestLsdbSinLsdb(unittest.TestCase):

    def test_entrada_sin_lsdb_sin_cambios(self):
        """Sin LSDB, lo nuevo de D29 no agrega filas ni archivos: la salida es idéntica a la de una corrida con las
        aristas de la LSDB y los DOT por área desactivados (solo cambian los encabezados de las dos tablas LSDB)."""
        inp = os.path.join(HERE, 'fixtures_v130', 'inputs')
        work = tempfile.mkdtemp(prefix='netcap_sinlsdb_')
        try:
            run, texts = run_dir(inp, os.path.join(work, 'a'))
            with mock.patch('netcap.analisis.lsdb_edges', return_value=[]), \
                    mock.patch('netcap.pipeline.diagram_ospf_areas', return_value=[]):
                _run0, texts0 = run_dir(inp, os.path.join(work, 'b'))
        finally:
            shutil.rmtree(work, ignore_errors=True)
        self.assertTrue(run.tables['topology_edges'])
        self.assertFalse([e for e in run.tables['topology_edges'] if e['via'] == 'lsdb'])
        self.assertFalse([k for k in texts if 'ospf_' in k.rsplit('/', 1)[-1] and k.endswith('.dot')])
        for name in ('ospf_lsdb_router', 'ospf_lsdb_external', 'ospf_lsdb_network', 'ospf_routers'):
            self.assertEqual(run.tables[name], [], name)
        self.assertIn('export/diagrams/topology.dot', texts)
        diff = sorted(k for k in set(texts) | set(texts0) if texts.get(k) != texts0.get(k)
                      and not k.endswith('manifest.json'))
        self.assertEqual(diff, [])


if __name__ == '__main__':
    unittest.main()
