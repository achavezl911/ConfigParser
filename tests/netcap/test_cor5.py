# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (COR-5): qué captura vale cuando el mismo comando de un equipo aparece varias veces. Las reglas generales
se prueban con las listas del código (UNA_COPIA, el registro de parsers), en un archivo y en varios y en cualquier orden.
Solo muestras sintéticas."""

import itertools
import re
import unittest

from tests.netcap.test_cor4 import VERSION, _Casos, cap
from tests.netcap.test_fuentes import F
from netcap import copias  # noqa: E402
from netcap.comandos import desabreviar, exclusiones, filtro_normal  # noqa: E402
from netcap.modelo import DeviceData  # noqa: E402
from netcap.parsers import registro as R  # noqa: E402

PF = '[2.7.2-RELEASE][admin@lab-pf-85.lab.example]/root: '


def pf(*salidas):
    return ''.join('%s%s\n%s\n' % (PF, c, t.strip('\n')) for c, t in salidas) + PF + 'exit\n'


def acl(nombre, *aces, **kw):
    """show access-list de una lista: cada ACE con su contador; `declara`, cuántas dice que tiene."""
    lineas = ['access-list %s; %d elements; name hash: 0x1a2b3c4d' % (nombre, kw.get('declara', len(aces)))]
    for i, (texto, hits) in enumerate(aces, 1):
        lineas.append('access-list %s line %d extended %s (hitcnt=%d) 0x%08x ' % (nombre, i, texto, hits, i))
    return '\n'.join(lineas)


CACHE = 'access-list cached ACL log flows: total 0, denied 0 (deny-flow-max 4096)\n            alert-interval 300\n'
TELNET = 'permit tcp any4 host 10.94.1.9 eq telnet'
WEB = 'permit tcp any4 host 10.94.1.8 eq https'
TODO = 'permit ip any4 any4'


def config_asa(*lineas, **kw):
    return '\n'.join((': Saved', kw.get('escrita', ': '), 'ASA Version 9.12(4)', 'hostname lab-fw-85',
                      'interface GigabitEthernet0/0', ' nameif OUTSIDE', ' security-level 0', ' ip address 198.51.100.1 255.255.255.0',
                      'interface GigabitEthernet0/1', ' nameif INSIDE', ' security-level 100', ' ip address 10.94.1.1 255.255.255.0')
                     + lineas + ('access-group OUT_in in interface OUTSIDE', 'ntp server 192.0.2.1', ': end'))


def config_ios(*lineas, **kw):
    """Configuración de IOS sin nada que señalar en MG-01, MG-03, MG-04, MG-05 y MG-06, más `lineas`."""
    marca = ('! Last configuration change at %s UTC Mon Jan 5 2026 by ops' % kw['hora'],) if 'hora' in kw else ()
    fin = kw.get('fin', ('ntp server 192.0.2.1', 'logging host 192.0.2.2', 'end'))
    return '\n'.join(('Building configuration...', '', 'Current configuration : %d bytes' % (900 + len(lineas))) + marca +
                     ('version 15.2', 'hostname lab-sw-85') + lineas + fin)


FAILOVER = '''Failover On
Failover unit Primary
Failover LAN Interface: FO GigabitEthernet0/3 (up)
Version: Ours 9.12(4), Mate 9.12(4)
Serial Number: Ours FCH000000A1, Mate FCH000000A2
Last Failover at: 10:00:0%d UTC Jan 5 2026
\tThis host: Primary - Active
\t\tActive time: 100%d (sec)
\t\tslot 0: FPR-2110 hw/sw rev (49.46/9.12(4)) status (Up Sys)
\t\t  Interface INSIDE (10.94.1.1): Normal (Monitored)
\tOther host: Secondary - %s
\t\tActive time: 0 (sec)
\t\t  Interface INSIDE (10.94.1.2): Normal (Monitored)
'''
NAT = '''Manual NAT Policies (Section 1)
1 (INSIDE) to (OUTSIDE) source static SRV SRV-PUB
    translate_hits = %d, untranslate_hits = 7
    Source - Origin: 10.94.1.%d/32, Translated: 198.51.100.9/32
2 (INSIDE) to (OUTSIDE) source static WEB WEB-PUB
    translate_hits = 3, untranslate_hits = 4
    Source - Origin: 10.94.1.8/32, Translated: 198.51.100.8/32
'''
ACP = '''==================[ Lab-Policy ]==================
Default Action        : Block
Logging Configuration
    DC                : Enabled
    Beginning         : Enabled
    End               : Enabled
Rule Hits             : 5

===============[ Rule Set: (User) ]================

----------------[ Rule: Uno ]-----------------
    Action            : Allow
    Source Zones      : IN
    Destination Zones : OUT
    Destination Ports : %s (protocol 6, port 443)
    Logging Configuration
        DC                : Disabled
    Rule Hits         : %d
    Variable Set      : Default-Set
----------------[ Rule: Dos ]-----------------
    Action            : Block
    Source Zones      : OUT
    Logging Configuration
        DC                : Disabled
    Rule Hits         : 0
    Variable Set      : Default-Set

=============[ Advanced Settings ]==============
'''
PF_RULES = '''block drop in log inet all label "Default deny rule IPv4"
pass in quick on igb1 inet proto tcp from any to 10.94.1.9 port = %s flags S/SA keep state label "USER_RULE: Uno"
pass in quick on igb1 inet from any to any flags S/SA keep state label "USER_RULE: Dos"
'''
PF_NAT = '''nat on igb0 inet from 10.94.1.0/24 to any -> 198.51.100.%s port 1024:65535
rdr on igb0 inet proto tcp from any to 198.51.100.1 port = https -> 10.94.1.9
'''


class Muestra(object):
    """Una salida de UNA_COPIA: cómo se pide, entera, con otros contadores (None si no tiene) y con otro contenido."""

    def __init__(self, cmd, entera, mas, otra, equipo=None, tabla='', renglones=3):
        self.cmd, self.entera, self.mas, self.otra, self.tabla, self.renglones = cmd, entera, mas, otra, tabla, renglones
        self.equipo = equipo or (lambda *s: cap('lab-fw-85', ('show version', VERSION['asa']), *s))

    def cortada(self):
        """Hasta la mitad, donde la dejó el paginador."""
        lineas = self.entera.strip('\n').split('\n')
        return '\n'.join(lineas[:-self.renglones] + ['<--- More --->'])


def ftd(*salidas):
    return '> show version\n---[ lab-ftd-85 ]---\nModel : Cisco Firepower 2110 Threat Defense (77) Version 7.0.1 (Build 84)\n' + \
        ''.join('> %s\n%s\n' % (c, t.strip('\n')) for c, t in salidas) + '> exit\n'


MUESTRAS = {
    'parse_asa_access_list': Muestra('show access-list', CACHE + acl('OUT_in', (WEB, 5), (TELNET, 0), (TODO, 9)),
                                     CACHE + acl('OUT_in', (WEB, 6), (TELNET, 0), (TODO, 9)),
                                     CACHE + acl('OUT_in', (WEB, 5), (TODO, 9), (TELNET, 0)), tabla='policy_rules', renglones=2),
    'parse_asa_nat_detail': Muestra('show nat detail', NAT % (5, 9), NAT % (6, 9), NAT % (5, 7), tabla='nat_rules'),
    'parse_asa_failover': Muestra('show failover', FAILOVER % (1, 1, 'Failed'), None, FAILOVER % (1, 1, 'Standby Ready'),
                                  tabla='units'),
    'parse_ftd_acc': Muestra('show access-control-config', ACP % ('HTTPS', 5), ACP % ('HTTPS', 6), ACP % ('Web', 5), ftd,
                             'policy_rules', 10),
    'parse_pf_rules': Muestra('pfctl -s rules', PF_RULES % 'https', None, PF_RULES % 'ssh', pf, 'policy_rules', 1),
    'parse_pf_nat': Muestra('pfctl -s nat', PF_NAT % '2', None, PF_NAT % '3', pf, 'nat_rules', 1),
}


def sin_linea(texto):
    return re.sub(r'(\(untitled rule), line \d+', r'\1', texto) if isinstance(texto, str) else texto


def sin_refs(filas):
    """Las filas de una tabla sin de qué archivo y línea salieron. El nombre de una regla de FTD sin título dice su línea."""
    return [dict((k, sin_linea(v)) for k, v in f.items() if k not in ('evidence', 'ref', 'refs', 'source_ref', 'acc_ref')) for f in filas]


class _Copias(_Casos):
    def en_cada_orden(self, equipo, *salidas):
        """[(cómo, corrida)] con las mismas salidas en un archivo y en varios, en cualquier orden."""
        for orden in itertools.permutations(salidas):
            yield 'un archivo', self.corre(equipo(*orden))
            yield 'varios', self.corre(*[equipo(s) for s in orden])

    @staticmethod
    def codigo(run):
        """El de salida, sin lo que decide el autochequeo de los archivos escritos (aquí no se escriben)."""
        return 2 if run.warnings or any(c['status'] in ('unparsed', 'truncated', 'parser_error') for c in run.tables['commands']) else 0

    def avisos(self, run, texto=''):
        return [x for x in run.logs if x.startswith('WARNING: ') and texto in x]


class TestIdentidad(unittest.TestCase):
    ABREVIADO = re.compile(r'^(.+):(\d+)$')

    def formas(self, spec):
        """(entero, abreviado al mínimo) de una firma del registro."""
        entero, corto = [], []
        for w in spec.split():
            m = self.ABREVIADO.match(w.rstrip('?'))
            if w == '<REST>':
                continue
            entero.append('X1' if w == '<ARG>' else m.group(1) if m else w.rstrip('?').split('|')[0])
            corto.append(entero[-1][:int(m.group(2))] if m else entero[-1])
        return entero, corto

    def test_cada_comando_del_registro_abreviado_es_el_mismo(self):
        vistos = 0
        for familias, spec, _func, _val in R.PARSER_REGISTRY:
            if callable(spec):
                continue
            entero, corto = self.formas(spec)
            self.assertIsNotNone(desabreviar(corto, spec), spec)
            self.assertEqual(desabreviar(corto, spec), desabreviar(entero, spec), spec)
            for familia in familias:
                a, b = ' '.join(entero), ' '.join(corto)
                # una abreviatura puede servir para dos ('mac-' es mac-address-table y mac-addr-table): el equipo toma la primera
                primera = next(s for f, s, _p, _v in R.PARSER_REGISTRY if familia in f and not callable(s) and
                               desabreviar(R.command_tokens(familia, b), s) is not None)
                if familia != 'pfsense' and primera == spec:
                    self.assertEqual(R.identidad(familia, a), R.identidad(familia, b), (familia, a, b))
                    for x, y in itertools.permutations((a, b)):   # y sin filtro abarca a la que lo lleva
                        self.assertTrue(F._abarca(self.fila(familia, x), self.fila(familia, y + ' | include x')), (familia, x, y))
                    vistos += 1
        self.assertGreater(vistos, 60)

    def test_otras_formas_de_pedir_lo_mismo(self):
        for familia, formas in (
                ('cisco', ('show access-list', 'sh access-l', 'SHOW ACCESS-LIST', 'show access-list | no-more')),
                ('cisco', ('show access-list | include deny', 'sh access-list | i deny', 'show access-list |  inc   deny')),
                ('cisco', ('show running-config', 'sh run', 'write terminal', 'wr t', 'more system:running-config',
                           'show running-configuration')),
                ('cisco', ('show running-configuration | except pass', 'show running-config | exclude pass')),
                ('pfsense', ('pfctl -s rules', 'pfctl -sr', 'pfctl -sr -vv', 'pfctl -s r')),
                ('routeros', ('/ip/arp/print', '/ip arp print', '/ip arp print without-paging'))):
            self.assertEqual(len(set(R.identidad(familia, f) for f in formas)), 1, [R.identidad(familia, f) for f in formas])

    # Lo que se teclea de otra forma en un mismo equipo: (familia, entera, filtradas que abarca)
    FORMAS = (('cisco', ('show arp', 'sh arp', 'show ip arp', 'sh ip arp', 'SH IP AR')),
              ('cisco', ('show vlan', 'show vlan brief', 'sh vl', 'sh vlan br')),
              ('cisco', ('show ip interface brief', 'sh ip int br', 'show interface ip brief', 'sh int ip bri')),
              ('cisco', ('show interfaces', 'sh int', 'show interface')),
              ('cisco', ('show ip bgp summary', 'sh ip bgp sum', 'show bgp ipv4 unicast summary', 'show bgp summary')),
              ('cisco', ('show ip ospf neighbor', 'show ospf neighbor', 'show ip ospf neighbors', 'sh ip ospf nei')),
              ('cisco', ('show ip route', 'show route', 'sh ip ro')),
              ('cisco', ('show ip eigrp neighbors', 'sh eigrp nei')), ('cisco', ('show vpc', 'sh vpc brief')),
              ('cisco', ('show mac address-table', 'show mac-address-table', 'show mac-addr-table', 'sh mac add')),
              ('cisco', ('show running-config', 'sh run', 'write terminal', 'more system:running-config')),
              ('cisco', ('show running-configuration',)), ('edgeos', ('wg show all endpoints', 'sudo wg show all endpoints')),
              ('edgeos', ('show ip arp', 'show arp', 'sh arp')), ('hios', ('show arp', 'sh arp')),
              ('hios', ('show port all', 'sh port all')),
              ('pfsense', ('pfctl -sr', 'pfctl -s rules', 'pfctl -sr -vv')), ('pfsense', ('arp -an', 'arp -a')),
              ('pfsense', ('pfctl -sn', 'pfctl -s nat')), ('pfsense', ('ifconfig', 'ifconfig -a')),
              ('pfsense', ('netstat -rn', 'netstat -nr')),
              ('routeros', ('/ip/arp/print', '/ip arp print', 'ip arp print without-paging')))

    @staticmethod
    def fila(familia, cmd):
        return {'command': cmd, 'parser': R.find_parser(familia, cmd)[0].__name__, 'ident': R.identidad(familia, cmd),
                'filtered': '|' in cmd or ' where ' in cmd, 'status': 'parsed'}

    def test_la_entera_abarca_a_la_filtrada_como_se_tecleen(self):
        for familia, formas in self.FORMAS:
            for entera, otra in itertools.product(formas, formas):
                filtro = ' where interface=ether1' if familia == 'routeros' else ' | grep x' if familia == 'pfsense' else ' | include x'
                a, b = self.fila(familia, entera), self.fila(familia, otra + filtro)
                self.assertTrue(F._abarca(a, b), (familia, entera, otra))
                self.assertEqual(a['ident'], self.fila(familia, otra)['ident'], (familia, entera, otra))

    def test_cada_sinonimo_es_de_un_comando_del_registro(self):
        """Ningún comando se queda con el nombre que se cambia, y FORMAS prueba cada cambio."""
        nombres = set(R.identidad(f, ' '.join(self.formas(s)[0]))[0] for fams, s, _p, _v in R.PARSER_REGISTRY if not callable(s) for f in fams)
        usados, cambia = set(), R.MISMO_COMANDO

        class Mira(dict):
            def __getitem__(self, k):
                usados.add(k)
                return dict.__getitem__(self, k)
        R.MISMO_COMANDO = Mira(cambia)
        try:
            for familia, formas in self.FORMAS:
                for forma in formas:
                    R.identidad(familia, forma)
        finally:
            R.MISMO_COMANDO = cambia
        for otro in cambia:
            self.assertEqual([n for n in nombres if n[:len(otro)] == otro], [], otro)
            self.assertIn(otro, usados)

    def test_lo_que_ensena_otra_tabla_no_se_abarca(self):
        for familia, entera, otra in (
                ('cisco', 'show arp', 'show ip arp vrf A | include x'), ('cisco', 'sh ip ro', 'show ip route vrf A | include x'),
                ('cisco', 'show route', 'show route management-only | include x'), ('cisco', 'show vlan id 10', 'show vlan brief | include x'),
                ('cisco', 'show ip arp vrf A', 'show arp | include x'), ('cisco', 'show ip arp vrf A', 'show ip arp vrf B | include x'),
                ('cisco', 'show interfaces Gi0/1', 'sh int | include x'), ('cisco', 'show crypto isakmp sa', 'show crypto ikev1 sa | include x'),
                ('pfsense', 'pfctl -sn', 'pfctl -s rules | grep x')):
            self.assertFalse(F._abarca(self.fila(familia, entera), self.fila(familia, otra)), (entera, otra))
        self.assertTrue(F._abarca(self.fila('cisco', 'sh int'), self.fila('cisco', 'show interfaces Gi0/1 | include x')))

    def test_lo_que_no_es_lo_mismo(self):
        formas = ('show access-list', 'show access-list OUT_in', 'show access-list out_in', 'show access-list | include deny',
                  'show access-list | exclude deny', 'show access-list | include Deny', 'show running-config',
                  'show startup-config', 'show running-config interface Vlan10', 'show running-config all')
        self.assertEqual(len(set(R.identidad('cisco', f) for f in formas)), len(formas))
        self.assertNotEqual(R.identidad('pfsense', 'pfctl -a x -sr'), R.identidad('pfsense', 'pfctl -sr'))

    def test_filtro_normal(self):
        self.assertEqual([filtro_normal('show x' + f) for f in ('', ' | no-more', ' | e a|b | no-more', ' | b Vlan | i up')],
                         ['', '', 'exclude a|b', 'begin Vlan | include up'])
        self.assertIsNone(exclusiones('show x'))


class TestTapado(_Copias):
    def test_un_comando_con_una_palabra_tapada_solo_es_igual_a_si_mismo(self):
        cmd = 'curl http://ops:Synthetic-1@10.94.1.1/x'
        run = self.corre(cap('lab-sw-85', (cmd, 'x'), (cmd, 'x')))
        cmds = [c for c in run.devices[0].commands if '<REDACTED' in c['command']]
        self.assertEqual(len(cmds), 2)
        self.assertEqual(len(set(c['ident'] for c in cmds)), 2)


    def test_el_eco_que_perdio_letras(self):
        m = MUESTRAS['parse_asa_access_list']
        for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.entera), ('ow access-list', m.cortada())):
            self.assertEqual(self.cobertura(run)['FW-01'], ('yes', 'evaluated'), como)


class TestUnaCopia(_Copias):
    def test_hay_muestra_de_cada_una(self):
        self.assertEqual(set(MUESTRAS), set(F.UNA_COPIA))
        self.assertTrue(set(F.UNA_COPIA) <= set(p for f in ('acl', 'acp', 'pf', 'nat', 'failover') for p in F.FAMILIAS[f]))

    def test_la_entera_vale_y_la_cortada_no_deja_nada(self):
        for parser, m in sorted(MUESTRAS.items()):
            sola = self.corre(m.equipo((m.cmd, m.entera)))
            filas = sin_refs(sola.tables[m.tabla])
            self.assertTrue(filas, parser)
            for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.entera), (m.cmd, m.cortada())):
                self.assertEqual(sin_refs(run.tables[m.tabla]), filas, (parser, como))
                self.assertEqual(self.hallazgos(run), self.hallazgos(sola), (parser, como))
                self.assertEqual(self.cobertura(run), self.cobertura(sola), (parser, como))
                self.assertEqual((self.codigo(run), len(self.avisos(run, 'Truncated block'))), (2, 1), (parser, como))
                self.assertEqual(self.avisos(run, 'differ'), [])

    def test_la_que_acaba_sin_prompt_tambien_avisa(self):
        for parser, m in sorted(MUESTRAS.items()):
            corte = '\n'.join(m.cortada().split('\n')[:-1])
            entera = m.equipo((m.cmd, m.entera))
            sin_prompt = m.equipo((m.cmd, corte)).rpartition(corte)[0] + corte + '\n'
            filas = sin_refs(self.corre(entera).tables[m.tabla])
            for orden in ((entera, sin_prompt), (sin_prompt, entera)):
                run = self.corre(*orden)
                self.assertEqual(sin_refs(run.tables[m.tabla]), filas, parser)
                self.assertEqual((self.codigo(run), len(self.avisos(run, 'Truncated block'))), (2, 1), parser)

    def test_dos_cortadas_vale_la_que_trae_mas(self):
        for parser, m in sorted(MUESTRAS.items()):
            corta = '\n'.join(m.cortada().split('\n')[:-2] + ['<--- More --->'])
            sola = sin_refs(self.corre(m.equipo((m.cmd, m.cortada()))).tables[m.tabla])
            for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.cortada()), (m.cmd, corta)):
                self.assertEqual(sin_refs(run.tables[m.tabla]), sola, (parser, como))

    def test_los_contadores_mas_altos_sin_aviso(self):
        con = [p for p, m in MUESTRAS.items() if m.mas]
        self.assertGreater(len(con), 2)
        for parser in sorted(con):
            m = MUESTRAS[parser]
            filas = sin_refs(self.corre(m.equipo((m.cmd, m.mas))).tables[m.tabla])
            self.assertNotEqual(filas, sin_refs(self.corre(m.equipo((m.cmd, m.entera))).tables[m.tabla]))
            for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.entera), (m.cmd, m.mas)):
                self.assertEqual(sin_refs(run.tables[m.tabla]), filas, (parser, como))
                self.assertEqual((self.codigo(run), self.avisos(run)), (0, []), (parser, como))

    def test_dos_enteras_que_se_contradicen(self):
        for parser, m in sorted(MUESTRAS.items()):
            solas = [sin_refs(self.corre(m.equipo((m.cmd, x))).tables[m.tabla]) for x in (m.entera, m.otra)]
            self.assertNotEqual(*solas)
            salen = []
            for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.entera), (m.cmd, m.otra)):
                salen.append(sin_refs(run.tables[m.tabla]))
                aviso, = self.avisos(run)
                self.assertRegex(aviso, r'^WARNING: Device \S+: 2 complete captures of "%s" differ \(a\.txt:\d+, [ab]\.txt:\d+\); '
                                        r'the one at [ab]\.txt:\d+ is used$' % re.escape(m.cmd), (parser, como))
                self.assertEqual(self.codigo(run), 2)
            self.assertIn(salen[0], solas, parser)
            self.assertEqual([s for s in salen if s != salen[0]], [], parser)

    def test_mas_registros_antes_que_mas_lineas(self):
        m = MUESTRAS['parse_asa_nat_detail']
        una = m.entera.split('2 (INSIDE)')[0] + ''.join('    Destination - Origin: 10.94.3.%d/32, Translated: 10.94.3.%d/32\n' % (i, i)
                                                         for i in range(9))
        for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.entera), (m.cmd, una)):
            self.assertEqual(len(run.devices[0].nat), 2, como)

    def test_abreviado_es_la_misma_copia(self):
        m = MUESTRAS['parse_asa_access_list']
        for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.entera), ('sh access-l', m.cortada())):
            self.assertEqual(self.cobertura(run)['FW-01'], ('yes', 'evaluated'), como)

    def test_una_filtrada_cede_ante_la_entera(self):
        for parser, m in sorted(MUESTRAS.items()):
            if m.equipo is ftd:
                continue
            sola = sin_refs(self.corre(m.equipo((m.cmd, m.entera))).tables[m.tabla])
            parte = '\n'.join(m.otra.strip('\n').split('\n')[-m.renglones:])
            for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.entera), (m.cmd + ' | include x', parte)):
                self.assertEqual(sin_refs(run.tables[m.tabla]), sola, (parser, como))


class TestListas(_Copias):
    """De cada lista de acceso vale una captura, entre 'show access-list' y 'show access-list NOMBRE'."""
    equipo = staticmethod(MUESTRAS['parse_asa_access_list'].equipo)
    RUN = ('show running-config', config_asa('access-list OUT_in extended %s ' % WEB, 'access-list OUT_in extended %s ' % TODO))

    def reglas(self, run):
        return [(r['acl'], r['line'], r['dst'], r['hitcnt'], r.get('source') or 'show') for r in run.devices[0].acl_rows]

    def test_la_lista_entera_y_la_de_un_nombre(self):
        todas = ('show access-list', acl('OUT_in', (WEB, 5), (TODO, 9)) + '\n' + acl('B_in', (TODO, 1)))
        una = ('show access-list OUT_in', acl('OUT_in', (WEB, 5), (TODO, 12)))
        for como, run in self.en_cada_orden(self.equipo, todas, una):
            self.assertEqual(sorted(self.reglas(run)), [('B_in', 1, 'any', 1, 'show'), ('OUT_in', 1, '10.94.1.8/32', 5, 'show'),
                                                        ('OUT_in', 2, 'any', 12, 'show')], como)
            self.assertEqual(self.avisos(run), [])

    def test_de_una_cortada_valen_las_listas_que_estan_enteras(self):
        cortada = ('show access-list', acl('OUT_in', (WEB, 5), (TODO, 9)) + '\n' + acl('B_in', (TODO, 1), declara=3))
        una = ('show access-list B_in', acl('B_in', (TODO, 1), (WEB, 0), (TELNET, 0)))
        for como, run in self.en_cada_orden(self.equipo, cortada, una):
            self.assertEqual(sorted(x[:2] for x in self.reglas(run)), [('B_in', 1), ('B_in', 2), ('B_in', 3), ('OUT_in', 1),
                                                                       ('OUT_in', 2)], como)

    def test_de_una_cortada_la_configuracion_solo_suple_a_la_que_no_esta_entera(self):
        """Está entera la que trae las líneas que declara o, si no lo declara, la que tiene otra detrás."""
        conf = ('show running-config', config_asa(*['access-list %s extended %s ' % (n, t) for n in ('OUT_in', 'B_in') for t in (WEB, TODO)]))
        lista = acl('OUT_in', (WEB, 5), (TODO, 9)) + '\n' + acl('B_in', (WEB, 1), declara=2) + '\n<--- More --->'
        sin_total = '\n'.join(x for x in lista.split('\n') if 'elements' not in x)
        for salida in (lista, sin_total):
            for como, run in self.en_cada_orden(self.equipo, conf, ('show access-list', salida)):
                self.assertEqual(sorted((x[0], x[1], x[4]) for x in self.reglas(run)), [
                    ('B_in', 1, 'config'), ('B_in', 2, 'config'), ('OUT_in', 1, 'show'), ('OUT_in', 2, 'show')], como)
        # la única lista, con todas sus líneas, aunque la salida se corte detrás
        sola = acl('OUT_in', (WEB, 5), (TODO, 9)) + '\n<--- More --->'
        for como, run in self.en_cada_orden(self.equipo, self.RUN, ('show access-list', sola)):
            self.assertEqual([x[4] for x in self.reglas(run)], ['show', 'show'], como)

    def test_la_salida_entera_tapa_a_la_cortada_de_un_nombre(self):
        todas = ('show access-list', acl('OUT_in', (WEB, 5), (TODO, 9)))
        corte = acl('OUT_in', (WEB, 5), declara=2)
        # cortada en el paginador; el archivo acaba sin prompt; y, además, sin decir cuántas líneas tiene
        for corte, cola in ((corte, '\n<--- More --->'), (corte, None), (corte.split('\n')[1], None)):
            una = self.equipo(('show access-list OUT_in', corte + (cola or '')))
            una = una if cola else una.rpartition(corte)[0] + corte + '\n'
            for orden in ((self.equipo(todas), una), (una, self.equipo(todas))):
                run = self.corre(*orden)
                self.assertEqual(self.cobertura(run)['FW-01'], ('yes', 'evaluated'), cola)
                self.assertEqual([x[3] for x in self.reglas(run)], [5, 9], cola)
                self.assertEqual((self.codigo(run), len(self.avisos(run, 'Truncated block'))), (2, 1), cola)

    def test_una_lista_no_tapa_a_otra_de_distinto_nombre(self):
        una = ('show access-list OUT_in', acl('OUT_in', (TODO, 5)))
        otra = ('show access-list B_in', '')
        for como, run in self.en_cada_orden(self.equipo, una, otra):
            self.parcial(run, 'FW-01', 'show access-list B_in: empty')

    def test_ninguna_entera_se_suma_lo_que_trae_el_filtro(self):
        cortada = ('show access-list', acl('OUT_in', (WEB, 5), declara=3))
        filtrada = ('show access-list | include any4 any4', 'access-list OUT_in line 3 extended %s (hitcnt=7) 0x00000003 ' % TODO)
        for como, run in self.en_cada_orden(self.equipo, cortada, filtrada):
            self.assertEqual([x[1] for x in self.reglas(run)], [1, 3], como)
            self.assertTrue(self.salen(run, 'FW-01'), como)

    def test_la_configuracion_entera_suple_a_la_cortada(self):
        for estado, salida in (('truncated', acl('OUT_in', (WEB, 5), declara=2)), ('empty', ''),
                               ('source_error', 'ERROR: Command authorization failed')):
            for como, run in self.en_cada_orden(self.equipo, self.RUN, ('show access-list', salida)):
                self.assertEqual(self.estado(run, 'show access-list'), [estado])
                self.assertEqual([x[3:] for x in self.reglas(run)], [(5 if estado == 'truncated' else None, 'config'),
                                                                     (None, 'config')], (estado, como))
                self.assertEqual(self.salen(run, 'FW-01'), ['OUT_in line 2'], (estado, como))
                self.assertEqual(self.cobertura(run)['FW-01'], ('yes', 'evaluated'), (estado, como))
                if estado != 'truncated':   # nadie tiene los contadores, y ya se dice así
                    self.assertEqual(self.cobertura(run)['FW-02'], ('no', 'no hit counters'))
                else:
                    self.parcial(run, 'FW-02', 'show access-list: ' + F.INCOMPLETAS[estado])

    def test_con_la_configuracion_entera_un_corte_no_quita_nada(self):
        """Toda verificación que mira las listas da lo mismo que con la configuración sola, se corte la lista donde se corte."""
        checks = [c for c, f in F.USA.items() if 'acl' in f and c not in F.SIN_SUPLENTE]
        reglas = (WEB, TELNET, 'permit tcp any4 host 10.94.1.7 eq 502', TODO, 'deny tcp any4 host 10.94.1.7 eq ssh')
        conf = ('show running-config', config_asa(*['access-list OUT_in extended ' + r for r in reglas]))
        sola = self.corre(self.equipo(conf))
        esperado = set(x for x in self.hallazgos(sola) if x[0] in checks)
        self.assertGreater(len(set(c for c, _o in esperado)), 1)
        lista = acl('OUT_in', *[(r, 5) for r in reglas])
        cortes = [i for i, x in enumerate(lista) if x == '\n'] + [lista.index('any4', i) for i, x in enumerate(lista) if x == '\n']
        for corte in cortes:
            corta = self.equipo(('show access-list', lista[:corte] + '\n<--- More --->'))
            for orden in ((self.equipo(conf), corta), (corta, self.equipo(conf))):
                run = self.corre(*orden)
                self.assertEqual(set(x for x in self.hallazgos(run) if x[0] in checks), esperado, lista[:corte][-40:])
                self.assertEqual(dict((c, self.cobertura(run)[c]) for c in checks), dict((c, self.cobertura(sola)[c]) for c in checks))

    def test_los_contadores_que_un_filtro_deja_ver_se_conservan(self):
        ceros = ('show access-list | include hitcnt=0', 'access-list OUT_in line 1 extended %s (hitcnt=0) 0x00000001 ' % WEB)
        for como, run in self.en_cada_orden(self.equipo, self.RUN, ceros):
            self.assertEqual(self.salen(run, 'FW-02'), ['OUT_in line 1'], como)
            self.assertEqual(self.salen(run, 'FW-01'), ['OUT_in line 2'], como)

    def test_si_las_dos_estan_enteras_vale_la_lista(self):
        for _como, run in self.en_cada_orden(self.equipo, self.RUN, ('show access-list', acl('OUT_in', (WEB, 5)))):
            self.assertEqual([x[3:] for x in self.reglas(run)], [(5, 'show')])

    def test_una_configuracion_cortada_suma_y_queda_parcial(self):
        cortada = (self.RUN[0], self.RUN[1].split('access-group')[0].rstrip() + '\n<--- More --->')
        for como, run in self.en_cada_orden(self.equipo, cortada, ('show access-list', acl('OUT_in', (WEB, 5), declara=2))):
            self.assertEqual([x[3:] for x in self.reglas(run)], [(5, 'config'), (None, 'config')], como)
            self.assertEqual(self.salen(run, 'FW-01'), ['OUT_in line 2'], como)
            self.parcial(run, 'FW-01', 'show running-config: cut')

    def test_una_lista_de_la_que_solo_se_ven_los_comentarios(self):
        for _como, run in self.en_cada_orden(self.equipo, self.RUN, ('show access-list OUT_in | include remark',
                                                                    'access-list OUT_in line 1 remark servicios')):
            self.assertEqual(self.salen(run, 'FW-01'), ['OUT_in line 2'])

    def test_sin_access_group_a_la_vista_cuentan_todas(self):
        cortada = (self.RUN[0], self.RUN[1].split('interface')[0].rstrip() + '\n<--- More --->')
        for _como, run in self.en_cada_orden(self.equipo, cortada, ('show access-list', acl('OUT_in', (TODO, 5)))):
            self.assertEqual(self.salen(run, 'FW-01'), ['OUT_in line 1'])
        # que nada coincida no dice que sobre: puede no estar aplicada
        for como, run in self.en_cada_orden(self.equipo, cortada, ('show access-list', acl('OUT_in', (WEB, 0)))):
            self.assertEqual(self.salen(run, 'FW-02'), [], como)
            self.assertEqual(self.cobertura(run)['FW-02'], (
                'no', 'partly evaluated: show running-config: cut; access-group not fully captured for OUT_in'), como)
        suelta = config_asa().replace('access-group OUT_in in interface OUTSIDE\n', '')   # entera: no está aplicada
        for _como, run in self.en_cada_orden(self.equipo, (self.RUN[0], suelta), ('show access-list', acl('OUT_in', (TODO, 5)))):
            self.assertEqual(self.salen(run, 'FW-01'), [])


class TestNat(_Copias):
    equipo = staticmethod(MUESTRAS['parse_asa_nat_detail'].equipo)
    RUN = ('show running-config', config_asa(
        'object network SRV', ' host 10.94.1.9', 'object network SRV-PUB', ' host 198.51.100.9', 'object network WEB',
        ' host 10.94.1.8', 'object network WEB-PUB', ' host 198.51.100.8',
        'nat (INSIDE,OUTSIDE) source static SRV SRV-PUB', 'nat (INSIDE,OUTSIDE) source static WEB WEB-PUB'))

    def test_las_reglas_que_faltan_salen_de_la_configuracion(self):
        lineas = (NAT % (0, 9)).replace('untranslate_hits = 7', 'untranslate_hits = 0').strip('\n').split('\n')
        for cmd, salida in (('show nat detail', lineas[:4] + ['<--- More --->']), ('show nat detail | begin Section', lineas[:4])):
            for como, run in self.en_cada_orden(self.equipo, self.RUN, (cmd, '\n'.join(salida))):
                self.assertEqual([(n['line'], n['data_source'], n['translate_hits']) for n in run.devices[0].nat],
                                 [(1, 'config', 0), (2, 'config', '')], (cmd, como))
                self.assertEqual(self.salen(run, 'FW-08'), ['manual 1'], (cmd, como))   # el contador que sí se vio

    def test_con_la_salida_entera_no(self):
        for _como, run in self.en_cada_orden(self.equipo, self.RUN, ('show nat detail', NAT % (5, 9))):
            self.assertEqual([n['data_source'] for n in run.devices[0].nat], ['runtime'] * 2)


class TestConfiguraciones(_Copias):
    """De una configuración vale una captura, y de las demás no queda nada."""
    # (líneas de más o de menos en la que no vale, verificación que no debe cambiar)
    MALAS = (('MG-01', ('line vty 0 4', ' transport input telnet')), ('MG-03', ('ip http server',)),
             ('MG-04', ('snmp-server community public RO',)), ('MG-07', ('username ops password 0 Synthetic-1',)))
    CMD = 'show running-config'

    @staticmethod
    def equipo(*salidas):
        return cap('lab-sw-85', ('show version', VERSION['ios']), *salidas)

    def igual_que_sola(self, buena, mala, mensaje, cmd=CMD):
        sola = self.corre(self.equipo((self.CMD, buena)))
        for como, run in self.en_cada_orden(self.equipo, (self.CMD, buena), (cmd, mala)):
            # SEC-01 cuenta los secretos de lo que se entregó, valga o no
            self.assertEqual(set(x for x in self.hallazgos(run) if x[0] != 'SEC-01'),
                             set(x for x in self.hallazgos(sola) if x[0] != 'SEC-01'), (mensaje, como))
            self.assertEqual(self.cobertura(run), self.cobertura(sola), (mensaje, como))
            for tabla in ('interfaces', 'mgmt_plane', 'policy_rules'):
                self.assertEqual(sin_refs(run.tables[tabla]), sin_refs(sola.tables[tabla]), (mensaje, como, tabla))
            yield run

    def test_la_del_ultimo_cambio(self):
        buena = config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', hora='11:00:00')
        for check, lineas in self.MALAS:
            mala = config_ios('interface Vlan20', ' description vieja', ' ip address 10.94.2.1 255.255.255.0', *lineas, hora='09:00:00')
            self.assertTrue(self.salen(self.corre(self.equipo((self.CMD, mala))), check), check)
            for run in self.igual_que_sola(buena, mala, check):
                aviso, = self.avisos(run)
                self.assertIn('replaced by the one in', aviso)
                self.assertIn('newer according to Last configuration change', aviso)
                self.assertEqual(self.codigo(run), 2)

    def test_la_cortada_no_vale_aunque_sea_posterior(self):
        buena = config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', 'line vty 0 4', ' access-class 9 in',
                           ' transport input ssh', hora='09:00:00')
        cortada = config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', 'line vty 0 4', hora='11:00:00', fin=())
        for mala in (cortada, cortada + '\n --More-- ', cortada + ' \n^C'):
            for run in self.igual_que_sola(buena, mala, mala[-10:]):
                self.assertEqual((self.codigo(run), len(self.avisos(run, 'Truncated block'))), (2, 1))

    def test_un_corte_a_fin_de_linea_siempre_avisa(self):
        """También donde la configuración no tiene un cierre que falte: sin prompt detrás."""
        texto = "set interfaces ethernet eth0 address 10.94.1.1/24\nset service ssh port 22\nset system host-name lab-er-85\n" \
                "set system ntp server 192.0.2.1\nset system syslog host 192.0.2.2 facility all level notice\n" \
                "set system time-zone UTC\n"
        entera = 'ops@lab-er-85:~$ show configuration commands\n%sops@lab-er-85:~$ exit\n' % texto
        cortada = 'ops@lab-er-85:~$ show configuration commands\n%s' % '\n'.join(texto.split('\n')[:3]) + '\n'
        for orden in ((entera, cortada), (cortada, entera)):
            run = self.corre(*orden)
            self.assertEqual((self.codigo(run), len(self.avisos(run, 'Truncated block'))), (2, 1))
            self.assertEqual(self.salen(run, 'MG-05'), [])
        self.assertEqual(self.avisos(self.corre(entera, entera + '\n')), [])   # la misma no es un corte

    def test_de_dos_cortadas_la_mas_larga(self):
        larga = config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', 'interface Vlan20', fin=()) + '\n --More-- '
        corta = config_ios('interface Vlan30', fin=()) + '\n --More-- '
        for _como, run in self.en_cada_orden(self.equipo, (self.CMD, larga), (self.CMD, corta)):
            self.assertEqual([r['interface'] for r in run.tables['interfaces']], ['Vlan10', 'Vlan20'])

    def test_la_que_solo_tiene_las_primeras_lineas_de_la_otra_no_vale(self):
        """NX-OS no escribe un cierre: con prompt detrás, la corta no se distingue de una entera."""
        larga = '!Command: show running-config\nversion 9.3(8)\nhostname lab-nx-85\ninterface Vlan10\n  ip address 10.94.1.1/24\n' \
                'interface Vlan20\n  ip address 10.94.2.1/24'
        for corta in (larga.split('interface Vlan20')[0], larga[:-20]):   # a fin de línea y a media línea
            for _como, run in self.en_cada_orden(lambda *s: cap('lab-nx-85', ('show version', VERSION['nxos']), *s),
                                                 (self.CMD, larga), (self.CMD, corta)):
                self.assertEqual([r['interface'] for r in run.tables['interfaces']], ['Vlan10', 'Vlan20'])
                self.assertIn('the other one only has its first lines', self.avisos(run)[0])

    def test_de_la_que_no_vale_solo_queda_que_equipo_es(self):
        nueva = config_asa(escrita=': Written by ops at 11:00:00.000 UTC Mon Jan 5 2026')
        vieja = config_asa(escrita=': Serial Number: JAD000000A1\n: Written by ops at 09:00:00.000 UTC Mon Jan 5 2026')
        for _como, run in self.en_cada_orden(lambda *s: cap('lab-fw-85', *s), (self.CMD, nueva), (self.CMD, vieja)):
            self.assertEqual(run.devices[0].facts.get('serial'), 'JAD000000A1')

    def test_con_la_misma_hora_la_que_no_tiene_filtro(self):
        entera = config_ios('interface Vlan10', ' description a', hora='09:00:00')
        filtrada = entera.replace(' description a\n', '')
        for _como, run in self.en_cada_orden(self.equipo, (self.CMD, entera), (self.CMD + ' | exclude description', filtrada)):
            self.assertEqual(run.devices[0].config_scope(), 'completa')
            self.assertEqual([r['description'] for r in run.tables['interfaces']], ['a'])

    def test_sin_hora_la_que_da_mas_hallazgos_y_se_dice(self):
        """El orden de los archivos no decide: ni el de lectura ni el de sus nombres."""
        for check, lineas in self.MALAS:
            sana, mala = config_ios('interface Vlan10', ' description a', ' shutdown'), config_ios('interface Vlan20', *lineas)
            for como, run in self.en_cada_orden(self.equipo, (self.CMD, sana), (self.CMD, mala)):
                self.assertTrue(self.salen(run, check), (check, como))
                self.assertEqual([r['interface'] for r in run.tables['interfaces']], ['Vlan20'], (check, como))
                aviso, = self.avisos(run)
                self.assertIn('(%s): not evaluated' % copias.SIN_HORA, aviso)
                self.assertNotIn('newer', aviso)
        iguales = [(self.CMD, config_ios('interface Vlan%d' % n)) for n in (10, 20, 30)]   # dan lo mismo: siempre la misma
        self.assertEqual(len(set(run.tables['interfaces'][0]['interface'] for _c, run in self.en_cada_orden(self.equipo, *iguales))), 1)

    def test_la_misma_configuracion_no_se_contradice(self):
        """Ni con otra marca de hora, ni con lo que escribe la terminal, ni con el secreto tapado de otra forma, ni con 'all'."""
        a = config_ios('snmp-server community public RO', 'username ops password 0 Synthetic-1')
        otras = (a.replace('Building', 'Load for five secs: 5%/0%; one minute: 6%; five minutes: 6%\nBuilding'),
                 a.replace('version 15.2', '! NVRAM config last updated at 10:00:00 UTC Mon Jan 5 2026 by ops\nversion 15.2'),
                 a.replace('public', '<removed>').replace('Synthetic-1', '<removed>'))   # así los escribe show tech-support
        for b in otras:
            for como, run in self.en_cada_orden(self.equipo, (self.CMD, a), (self.CMD, b)):
                self.assertEqual((self.avisos(run), self.codigo(run)), ([], 0), como)
                self.assertTrue(self.salen(run, 'MG-07'), como)   # el secreto que las dos traen no se va con la que no vale
                self.assertTrue(self.salen(run, 'MG-04'), como)
        for como, run in self.en_cada_orden(self.equipo, (self.CMD, a),
                                            (self.CMD + ' all', a.replace('end', 'ip tcp synwait-time 30\nend'))):
            self.assertEqual(self.avisos(run), [], como)

    def test_la_guardada_cuenta_solo_si_no_hay_otra(self):
        limpia = config_ios(hora='09:00:00')
        for check, lineas in self.MALAS:
            for cmd, mala in (('show startup-config', 'Using 900 out of 65536 bytes\n' + config_ios(*lineas, hora='11:00:00')),
                              ('show startup-config | section x', '\n'.join(lineas))):
                for run in self.igual_que_sola(limpia, mala, check, cmd):
                    self.assertEqual((self.avisos(run), self.codigo(run)), ([], 0))   # guardar otra cosa no es una contradicción
                    self.assertTrue([x for x in run.logs if 'is not evaluated: the running configuration is used' in x])
                    self.assertEqual([b['why'] for b in run.devices[0].superseded_config_blocks], ['the running configuration is used'])

    def test_la_guardada_no_tapa_lo_que_falta(self):
        for check, falta in (('MG-05', 'ntp server 192.0.2.1'), ('MG-06', 'logging host 192.0.2.2')):
            en_uso = config_ios().replace(falta + '\n', '')
            for como, run in self.en_cada_orden(self.equipo, (self.CMD, en_uso), ('show startup-config', config_ios())):
                self.assertEqual(len(self.salen(run, check)), 1, (check, como))

    def test_sola_la_guardada_se_evalua_y_se_dice(self):
        mala = config_ios('ip http server')
        for salidas in ((), ((self.CMD, ''),)):
            for _como, run in self.en_cada_orden(self.equipo, ('show startup-config', mala), *salidas):
                self.assertTrue(self.salen(run, 'MG-03'))
                self.assertIn(F.DE_GUARDADA, self.cobertura(run)['MG-03'][1])
                self.assertNotIn(F.DE_GUARDADA, self.cobertura(run)['ST-01'][1])

    def test_una_seccion_suelta_se_suma(self):
        for _como, run in self.en_cada_orden(self.equipo, (self.CMD + ' interface Vlan10', 'interface Vlan10\n ip address 10.94.1.1 '
                                                           '255.255.255.0\nend'), (self.CMD + ' | section snmp', 'snmp-server community public RO')):
            self.assertEqual([r['interface'] for r in run.tables['interfaces']], ['Vlan10'])
            self.assertTrue(self.salen(run, 'MG-04'))

    def test_la_hora_de_cada_sistema(self):
        for texto, sello in (('! Last configuration change at 10:20:30 UTC Mon Jan 5 2026 by ops', (2026, 1, 5, 10, 20, 30)),
                             (': Written by enable_15 at 10:20:30.123 UTC Mon Jan 5 2026', (2026, 1, 5, 10, 20, 30)),
                             ('!Running configuration last done at: Mon Jan  5 10:20:30 2026', (2026, 1, 5, 10, 20, 30))):
            self.assertEqual(copias._cuerpo({'lines': [(1, texto), (2, 'hostname x')]}), (['hostname x'], sello))
        xml = ['<pfsense>', '<time>1700000001</time>', '<revision>', '<time>1700000000</time>', '</revision>', '</pfsense>']
        self.assertEqual(copias._cuerpo({'lines': list(enumerate(xml))})[1], (1700000000,))

    def test_edgeos_en_llaves_y_en_lineas(self):
        llaves = {'family': 'edgeos', 'lines': list(enumerate(['system {', '    host-name lab-er-85', '    ntp {',
                                                               '        server 192.0.2.1 {', '        }', '    }', '}']))}
        lineas = {'family': 'edgeos', 'lines': list(enumerate(["set system host-name 'lab-er-85'", 'set system ntp server 192.0.2.1']))}
        self.assertEqual(copias._cuerpo(llaves), copias._cuerpo(lineas))


class TestSuma(_Copias):
    """Elegir una captura nunca tira lo que solo enseña otra."""

    @staticmethod
    def partes(m):
        """Tres capturas incompletas de la muestra: su principio, su final y otra más corta que la primera."""
        lineas = m.entera.strip('\n').split('\n')
        medio, filtro = max(2, len(lineas) // 2), 'grep' if m.equipo is pf else 'begin'
        return ((m.cmd, '\n'.join(lineas[:medio] + ['<--- More --->'])), ('%s | %s x' % (m.cmd, filtro), '\n'.join(lineas[medio:])),
                (m.cmd, '\n'.join(lineas[:medio - 1]) + ' \n^C\n'))

    def test_ninguna_entera_se_suman_en_cualquier_orden(self):
        for nombre in F.UNA_COPIA:
            m = MUESTRAS[nombre]
            partes = self.partes(m)
            solas = [self.corre(m.equipo(p)) for p in partes]
            corridas = list(self.en_cada_orden(m.equipo, *partes))
            for como, run in corridas:
                for sola in solas[:2]:
                    for f in sin_refs(sola.tables[m.tabla]):
                        clave = dict((k, v) for k, v in f.items() if k in ('rule_name', 'label', 'state', 'real_ip', 'original'))
                        self.assertTrue([x for x in run.tables[m.tabla] if all(sin_linea(x[k]) == v for k, v in clave.items())],
                                        (nombre, como, clave))
                self.assertEqual(sin_refs(run.tables[m.tabla]), sin_refs(corridas[0][1].tables[m.tabla]), (nombre, como))
                self.assertEqual(*[dict((c, (x[0], sin_linea(x[1]))) for c, x in self.cobertura(r).items()) for r in (run, corridas[0][1])],
                                 msg=(nombre, como))
                self.assertEqual(*[set((c, sin_linea(x)) for c, x in self.hallazgos(r)) for r in (run, corridas[0][1])], msg=(nombre, como))
                for check, familias in F.USA.items():
                    if check in self.cobertura(run) and any(nombre in F.FAMILIAS[f] for f in familias):
                        self.assertEqual(self.cobertura(run)[check][0], 'no', (nombre, como, check))

    def test_failover_con_dos_filtros(self):
        host = ('show failover | include host', '\tThis host: Primary - Active\n\tOther host: Secondary - Failed')
        m = MUESTRAS['parse_asa_failover']
        for otra in (('show failover | include Last', 'Last Failover at: 10:00:01 UTC Jan 5 2026'), ('show failover', ''),
                     (m.cmd, 'Failover On\nFailover unit Primary\n<--- More --->')):
            for como, run in self.en_cada_orden(m.equipo, host, otra):
                self.assertTrue(self.salen(run, 'ST-02'), (otra, como))
                self.parcial(run, 'ST-02', 'show failover: ' + F.FILTRADA)

    def test_dos_filtros_que_ensenan_partes_de_la_misma_regla(self):
        """Se juntan sus campos; y si no dicen lo mismo de una regla, queda la que deja pasar, con aviso."""
        cmd, politica = 'show access-control-config', ACP % ('HTTPS', 5)

        def con(*palabras):
            return '%s | include %s' % (cmd, '|'.join(palabras)), '\n'.join(x for x in politica.split('\n') if any(p in x for p in palabras))
        for como, run in self.en_cada_orden(ftd, con('Rule:', 'Action  '), con('Rule:', 'Ports'), con('Rule:', 'Zones')):
            uno, = [r for r in run.tables['policy_rules'] if r['rule_name'] == 'Uno']
            self.assertEqual((uno['action'].lower(), 'HTTPS' in str(uno), 'OUT' in str(uno)), ('allow', True, True), (como, uno))
            self.assertEqual(self.avisos(run, 'do not agree'), [], como)
        abre = con('Rule:', 'Action  ')
        cierra = (abre[0] + '|x', abre[1].replace('Allow', 'Block'))
        for como, run in self.en_cada_orden(ftd, abre, cierra):
            uno, = [r for r in run.tables['policy_rules'] if r['rule_name'] == 'Uno']
            self.assertEqual((uno['action'].lower(), len(self.avisos(run, 'do not agree'))), ('allow', 1), como)

    def test_un_dato_a_medias_no_contradice_al_entero(self):
        cmd, politica = 'show access-control-config', ACP % ('HTTPS', 5)
        sola = self.corre(ftd((cmd, politica)))
        inicio, fin = politica.index('HTTPS'), politica.index('\n----------------[ Rule: Dos')
        mas = (cmd, politica[:fin].rstrip() + '\n^C')
        for corte in (inicio + 2, inicio + 5, politica.index('Allow') + 3):
            for como, run in self.en_cada_orden(ftd, (cmd, politica), (cmd, politica[:corte] + '^C')):
                self.assertEqual((self.cobertura(run), self.avisos(run, 'shows something')), (self.cobertura(sola), []), (como, corte))
            for como, run in self.en_cada_orden(ftd, mas, (cmd, politica[:corte] + '^C')):
                self.assertEqual(self.avisos(run, 'do not agree'), [], (como, corte))
                uno, = [r for r in run.tables['policy_rules'] if r['rule_name'] == 'Uno']
                self.assertEqual((uno['action'].lower(), 'HTTPS' in str(uno)), ('allow', True), (como, corte))

        m = MUESTRAS['parse_asa_failover']
        sola = self.corre(m.equipo((m.cmd, m.entera)))
        for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.entera), (m.cmd, m.entera[:m.entera.index('Failed') + 3] + '^C')):
            self.assertEqual((self.cobertura(run), self.avisos(run, 'shows something')), (self.cobertura(sola), []), como)

    def test_dos_failover_cortados_que_no_dicen_lo_mismo(self):
        m = MUESTRAS['parse_asa_failover']
        for como, run in self.en_cada_orden(m.equipo, *[(m.cmd, t.strip('\n') + '\n<--- More --->') for t in (m.entera, m.otra)]):
            self.assertTrue(self.salen(run, 'ST-02'), como)
            self.assertEqual((len(self.avisos(run, 'do not agree')), self.codigo(run)), (1, 2), como)

    def test_la_lista_cortada_ensena_una_regla_que_la_configuracion_no_trae(self):
        lista = ('show access-list', acl('OUT_in', (WEB, 5), (TODO, 9), ('permit tcp any4 host 10.94.1.7 eq telnet', 0), declara=9))
        for como, run in self.en_cada_orden(TestListas.equipo, TestListas.RUN, lista):
            self.assertIn('OUT_in line 3', self.salen(run, 'FW-04'), como)
            self.assertEqual(self.cobertura(run)['FW-04'][0], 'no', como)
            self.assertEqual(len(self.avisos(run, 'it is kept')), 1, como)

    def test_el_desglose_que_solo_ensena_la_lista(self):
        """La regla es la de la configuración; a qué tráfico toca lo dice ella o, si no resuelve su objeto, lo que se vio de la lista."""
        servicios = (('object-group TNT', ('object-group service TNT tcp', ' port-object eq telnet')),
                     ('object SRV', ('object service SRV', ' service tcp destination eq telnet')))
        for equipo, lista, tipo, regla in ((TestListas.equipo, 'OUT_in', 'extended', ''), (ftd, 'CSM_FW_ACL_', 'advanced', ' rule-id 268435457')):
            for (cond, define), resuelve in itertools.product(servicios, (True, False)):
                ace, hija = [tipo + ' permit tcp any host 10.94.1.9 ' + x + regla for x in (cond, 'eq telnet')]
                conf = ('show running-config', config_asa(*(define if resuelve else ()) + (
                    'access-list %s %s' % (lista, ace), 'access-list %s %s deny ip any any' % (lista, tipo))).replace('OUT_in in', lista + ' in'))
                lineas = ['access-list %s; 2 elements; name hash: 0x1a2b3c4d' % lista, 'access-list %s line 1 %s (hitcnt=4) 0x1' % (lista, ace),
                          '  access-list %s line 1 %s (hitcnt=4) 0x2' % (lista, hija), 'access-list %s line 2 %s deny ip any any (hitcnt=1) 0x3' % (lista, tipo),
                          'access-list %s line 3 %s deny ip any any (hitcnt=1) 0x4' % (lista, tipo)]
                esperado = self.salen(self.corre(equipo(conf, ('show access-list', '\n'.join(lineas[:4])))), 'FW-04')
                self.assertEqual(len(esperado), 1, (lista, cond))
                corte = '\n<--- More --->'
                for cmd, texto, sale, entera in (
                        ('show access-list', '\n'.join(lineas[:4]) + corte, True, True), ('show access-list', '\n'.join(lineas[:3]) + corte, True, False),
                        ('show access-list | include line 1', '\n'.join(lineas[1:3]), True, False),
                        ('show access-list | include eq telnet', lineas[2], True, False),
                        ('show access-list', '\n'.join(lineas[:2]) + corte, False, False), ('show access-list', lineas[0] + corte, False, False),
                        ('show access-list', '', False, False)):
                    for como, run in self.en_cada_orden(equipo, conf, (cmd, texto)):
                        que = (lista, cond, resuelve, cmd, texto[-60:], como)
                        self.assertEqual(self.salen(run, 'FW-04'), esperado if sale or resuelve else [], que)
                        cubre = self.cobertura(run)['FW-04']
                        self.assertEqual(cubre[0], 'yes' if entera or resuelve else 'no', que + cubre)
                        if cubre[0] == 'no':   # la regla que ya da el hallazgo no se nombra (§21.7)
                            self.assertTrue(cubre[1].startswith(F.PARTE + 'show access-list: '), que + cubre)
                            self.assertEqual('; 1 rule with a condition or object that could not be resolved: %s' % (regla[-9:] or lista + ' line 1') in cubre[1], not sale, que + cubre)

    def test_la_politica_dice_lo_que_la_configuracion_no_resuelve(self):
        """FTD: la lista no se vio, y el puerto está en show access-control-config."""
        n = 'access-list CSM_FW_ACL_ '
        conf = ('show running-config', config_asa(
            n + 'remark rule-id 268435457: ACCESS POLICY: Lab-Policy - Mandatory', n + 'remark rule-id 268435457: L7 RULE: Uno',
            n + 'advanced permit tcp any host 10.94.1.9 object-group TNT rule-id 268435457').replace('OUT_in in', 'CSM_FW_ACL_ in'))
        acp = ('show access-control-config', (ACP % ('TELNET', 5)).replace('port 443', 'port 23'))
        for como, run in self.en_cada_orden(ftd, conf, ('show access-list', n[:-1] + '; 3 elements; name hash: 0x1\n<--- More --->'), acp):
            self.assertEqual(len(self.salen(run, 'FW-04')), 1, como)
            self.parcial(run, 'FW-04', 'show access-list: cut')

    def test_el_desglose_que_trae_mas_que_la_configuracion(self):
        """La configuración resuelve el grupo, y la lista enseñó un miembro que no está en él: cuentan los dos."""
        conf = ('show running-config', config_asa('object-group service TNT tcp', ' port-object eq telnet',
                                                  'access-list OUT_in extended permit tcp any host 10.94.1.9 object-group TNT'))
        regla = 'access-list OUT_in line 1 extended permit tcp any host 10.94.1.9 '
        lista = ('show access-list | include line 1', regla + 'object-group TNT (hitcnt=4) 0x1\n  ' + regla + 'eq ftp (hitcnt=4) 0x2')
        for como, run in self.en_cada_orden(TestListas.equipo, conf, lista):
            dice = ' '.join(f['description'] for f in run.tables['findings'] if f['check'] == 'FW-04').lower()
            self.assertEqual(('telnet' in dice, 'ftp' in dice), (True, True), (como, dice))

    def test_una_filtrada_no_reemplaza_a_la_entera(self):
        """Ni aunque parezca completa: 'show access-control-config | include Rule' trae el título de todas las reglas."""
        for nombre in F.UNA_COPIA:
            m = MUESTRAS[nombre]
            sola = self.corre(m.equipo((m.cmd, m.entera)))
            lineas = m.entera.strip('\n').split('\n')
            palabra = 'Rule' if nombre == 'parse_ftd_acc' else lineas[-1].split()[0]
            filtros = ('grep', 'grep -v') if m.equipo is pf else ('include', 'exclude', 'begin', 'section')
            for filtro in filtros:
                quedan = [x for x in lineas if (palabra in x) != (filtro in ('exclude', 'grep -v'))]
                quedan = lineas[lineas.index(quedan[0]):] if filtro == 'begin' else quedan
                filtrada = ('%s | %s %s' % (m.cmd, filtro, palabra), '\n'.join(quedan))
                for como, run in self.en_cada_orden(m.equipo, (m.cmd, m.entera), filtrada):
                    self.assertEqual(sin_refs(run.tables[m.tabla]), sin_refs(sola.tables[m.tabla]), (filtrada[0], como))
                    self.assertEqual(self.hallazgos(run), self.hallazgos(sola), (filtrada[0], como))
                    self.assertEqual(self.cobertura(run), self.cobertura(sola), (filtrada[0], como))

    def test_include_rule_del_ftd(self):
        politica = ACP.replace('    Source Zones      : IN\n    Destination Zones : OUT\n    Destination Ports : %s (protocol 6, port 443)\n', '') % 5
        titulos = ('show access-control-config | include Rule', '\n'.join(x for x in politica.split('\n') if 'Rule' in x))
        for como, run in self.en_cada_orden(ftd, ('show access-control-config', politica), titulos):
            self.assertEqual(self.salen(run, 'FW-01'), ['Uno'], como)
            self.assertEqual(self.cobertura(run)['FW-01'], ('yes', 'evaluated'), como)
        sola = self.corre(ftd(titulos))
        # de un título no se sabe qué deja pasar; sus contadores ('Rule Hits') sí se ven
        self.assertEqual([x for x in self.hallazgos(sola) if x[0].startswith('FW-')], [('FW-02', 'Dos')])
        self.parcial(sola, 'FW-02', 'show access-control-config: ' + F.FILTRADA)
        self.parcial(sola, 'FW-01', 'show access-control-config: ' + F.FILTRADA)

    def test_el_motivo_no_depende_del_orden(self):
        """De lo que no añade nada no se habla, y siempre se habla de lo mismo."""
        for nombre in F.UNA_COPIA:
            m = MUESTRAS[nombre]
            lineas = m.entera.strip('\n').split('\n')
            corta = (m.cmd, '\n'.join(lineas[:-m.renglones]))
            motivos = set()
            for orden in itertools.permutations((m.equipo((m.cmd, m.cortada())), m.equipo((m.cmd, '')),
                                                 m.equipo(corta).rpartition(corta[1][-20:])[0] + corta[1][-20:] + '\n')):
                motivos.add(tuple(sorted(self.cobertura(self.corre(*orden)).items())))
            self.assertEqual(len(motivos), 1, nombre)

    def test_entre_dos_enteras_falta_una_lista(self):
        una, dos = acl('OUT_in', (WEB, 5)), acl('OLD_in', (TODO, 3))
        for como, run in self.en_cada_orden(TestListas.equipo, ('show access-list', CACHE + una), ('show access-list', CACHE + una + '\n' + dos)):
            aviso, = self.avisos(run)
            self.assertIn('2 complete captures of "show access-list" differ', aviso)
            self.assertEqual((self.codigo(run), self.salen(run, 'FW-01')), (2, ['OLD_in line 1']), como)

    def test_la_marca_de_ctrl_c_no_es_parte_de_la_linea(self):
        """Ni en una configuración ni en una salida; y corta aunque detrás haya un renglón en blanco."""
        larga = config_ios('line vty 0 4', ' transport input telnet ssh', fin=())
        corta = larga[:larga.index(' ssh')]
        for resto, filtro in itertools.product(('^C', '^C\n'), ('', ' | exclude snmp')):
            for como, run in self.en_cada_orden(TestConfiguraciones.equipo, ('show running-config' + filtro, corta + resto),
                                                ('show running-config', larga + '\n --More-- ')):
                hallazgo, = [f for f in run.tables['findings'] if f['check'] == 'MG-01']
                self.assertNotIn('^C', str(hallazgo), como)
                self.assertEqual([c['status'] for c in run.devices[0].commands if c['parser'] in F.CONFIG], ['truncated'] * 2, como)
                self.assertEqual(self.codigo(run), 2)
        lineas = (PF_RULES % 'https').strip('\n').split('\n')
        for resto in ('^C', '^C\n'):
            for como, run in self.en_cada_orden(pf, ('pfctl -s rules', '\n'.join(lineas[:2]) + '\n' + lineas[2][:44] + resto),
                                                ('pfctl -s rules | grep pass', '\n'.join(lineas[1:]))):
                self.assertEqual(len(run.tables['policy_rules']), len(lineas), (como, run.tables['policy_rules']))
            sola = self.corre(pf(('pfctl -s rules', '\n'.join(lineas))))
            for como, run in self.en_cada_orden(pf, ('pfctl -s rules', '\n'.join(lineas)), ('pfctl -s rules', '\n'.join(lineas[:2]) + '\n' + lineas[2][:44] + resto)):
                self.assertEqual((self.cobertura(run), self.avisos(run, 'shows something')), (self.cobertura(sola), []), como)

    def test_dos_versiones_de_la_configuracion_con_el_mismo_filtro(self):
        """No se suman: la de antes no dice cómo está el equipo."""
        cmd = 'show running-config | exclude snmp'
        for hora, sale in (('09:00:00', False), ('12:00:00', True)):
            for como, run in self.en_cada_orden(TestConfiguraciones.equipo, (cmd, config_ios('ip http server', hora=hora)), (cmd, config_ios('ip ssh version 2', hora='11:00:00'))):
                self.assertEqual(bool(self.salen(run, 'MG-03')), sale, como)
                self.assertEqual(len(self.avisos(run, 'replaced by')), 1, como)

    def test_la_ultima_linea_de_una_cortada_no_prueba_nada(self):
        """Con Ctrl-C en cualquier carácter de la última regla, también con un renglón en blanco detrás."""
        lista = CACHE + acl('OUT_in', (WEB, 5), (TODO, 7))
        inicio = lista.rindex('access-list OUT_in line 2')
        sola = self.corre(TestListas.equipo(TestListas.RUN))
        for corte in range(inicio, len(lista) + 1, 4):
            for resto in ('^C', '^C\n'):
                run = self.corre(TestListas.equipo(TestListas.RUN, ('show access-list', lista[:corte] + resto + '\n')))
                self.assertEqual(self.salen(run, 'FW-01'), ['OUT_in line 2'], lista[inicio:corte])
                self.assertEqual(self.cobertura(run)['FW-01'], self.cobertura(sola)['FW-01'], lista[inicio:corte])
                self.assertTrue(self.avisos(run, 'Truncated block'), lista[inicio:corte])

    def test_la_regla_que_la_configuracion_no_trae(self):
        """Se conserva, se avisa con las dos capturas y la verificación queda en parte."""
        conf = (TestListas.RUN[0], TestListas.RUN[1].replace(TODO, 'deny ip any4 any4'))
        ver = 'access-list OUT_in line 2 extended %s (hitcnt=9) 0x00000002 ' % TODO
        for salida in (('show access-list | include permit ip', ver), ('show access-list', acl('OUT_in', (WEB, 5), declara=3) + '\n' + ver +
                                                                 '\n<--- More --->')):
            for como, run in self.en_cada_orden(TestListas.equipo, conf, salida):
                self.assertEqual([(x[1], x[4]) for x in TestListas.reglas(self, run)],
                                 [(1, 'config'), (2, 'show'), (3, 'config')], (salida[0], como))
                self.assertEqual(self.salen(run, 'FW-01'), ['OUT_in line 2'], (salida[0], como))
                aviso, = self.avisos(run, 'shows something')
                self.assertEqual(aviso.count('.txt'), 2, aviso)
                self.parcial(run, 'FW-01', 'show access-list: ')
                self.assertEqual(self.codigo(run), 2)

    def test_el_nat_que_la_configuracion_no_trae(self):
        vieja = '3 (OLD) to (OUTSIDE) source static OLD OLD-PUB'
        for como, run in self.en_cada_orden(TestNat.equipo, TestNat.RUN, ('show nat detail | include static', vieja)):
            self.assertEqual([(n['real_if'], n['data_source']) for n in run.devices[0].nat],
                             [('INSIDE', 'config')] * 2 + [('OLD', 'runtime')], como)
            aviso, = self.avisos(run, 'shows something')
            self.assertEqual(aviso.count('.txt'), 2, aviso)
            self.parcial(run, 'FW-07', 'show nat detail: ' + F.FILTRADA)


class TestElegirConfiguracion(_Copias):
    """La cortada, la filtrada, la que no enseña su cierre y la guardada."""
    CMD = 'show running-config'
    equipo = staticmethod(TestConfiguraciones.equipo)
    EDGE = ("set interfaces ethernet eth0 address 10.94.1.1/24", "set service ssh port 22", "%sset system host-name lab-er-85",
            "set system ntp server 192.0.2.1", "set system syslog host 192.0.2.2 facility all level notice")

    def test_la_que_no_ensena_su_cierre_avisa(self):
        """Está entera hasta donde se ve: que la otra enseñe su cierre no basta para callarla."""
        def edge(telnet, fin):
            return 'ops@lab-er-85:~$ show configuration commands\n%s\n%sops@lab-er-85:~$ exit\n' % ('\n'.join(self.EDGE) % telnet, fin)
        cerrada, otra = edge('', 'set system time-zone UTC\n'), edge('set service telnet port 23\n', '')
        for orden in ((cerrada, otra), (otra, cerrada)):
            run = self.corre(*orden)
            aviso, = self.avisos(run, 'replaced by the one in')
            self.assertEqual(aviso.count('.txt'), 1)
            self.assertEqual((self.codigo(run), len(self.salen(run, 'MG-01'))), (2, 1))

    def test_dos_cortadas_se_suman(self):
        """Lo que solo enseña la corta no se tira, y lo que enseñan las dos no sale dos veces."""
        comun = ('ip route 10.94.9.0 255.255.255.0 10.94.1.2', 'username ops password 0 Synthetic-1', 'vlan 10', ' name PLC')
        larga = config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', *comun, fin=('interface Vlan20',) * 3) + '\n --More-- '
        corta = config_ios('ip http server', *comun, fin=()) + '\n --More-- '
        sola = self.corre(self.equipo((self.CMD, larga)))
        for como, run in self.en_cada_orden(self.equipo, (self.CMD, larga), (self.CMD, corta)):
            self.assertTrue(self.salen(run, 'MG-03'), como)
            self.assertEqual([r['interface'] for r in run.tables['interfaces']], ['Vlan10', 'Vlan20'], como)
            for tabla in ('routes', 'vlans'):
                self.assertEqual(len(run.tables[tabla]), len(sola.tables[tabla]), (tabla, como))
            self.assertEqual(self.salen(run, 'MG-07'), self.salen(sola, 'MG-07'), como)
            self.parcial(run, 'MG-03', 'show running-config: cut')

    def test_la_guardada_por_lo_que_la_cortada_no_alcanza(self):
        """D1: lo que se ve en la cortada manda; lo demás sale de la guardada, y se dice de dónde."""
        cola = ('line vty 0 4', ' transport input telnet')
        cortada = config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0', fin=()) + '\n --More-- '
        for guardar in ('show startup-config', 'more nvram:startup-config'):
            saved = (guardar, 'Using 900 out of 65536 bytes\n' + config_ios(
                'ip http server', 'interface Vlan10', ' ip address 10.94.7.7 255.255.255.0', *cola))
            if not self.salen(self.corre(self.equipo(saved)), 'MG-01'):
                continue   # una forma que no se reconoce
            for como, run in self.en_cada_orden(self.equipo, (self.CMD, cortada), saved):
                hallazgo, = [f for f in run.tables['findings'] if f['check'] == 'MG-01']
                self.assertIn(F.EN_GUARDADA.strip(), hallazgo['description'], como)
                self.assertEqual(self.salen(run, 'MG-03'), [], como)   # lo que va antes del corte ya no está
                self.assertEqual([r['ipv4'] for r in run.tables['interfaces']], ['10.94.1.1'], como)
                motivo = self.cobertura(run)['MG-01']
                self.assertEqual((motivo[0], motivo[1].endswith(F.RESTO_GUARDADA)), ('no', True), (como, motivo))
                aviso, = self.avisos(run, 'is taken from show startup-config')
                self.assertEqual((aviso.count('.txt'), self.codigo(run)), (2, 2), como)

    def test_la_guardada_por_lo_que_quita_el_filtro(self):
        """En uso con un filtro que excluye y guardada entera: de la guardada sale solo lo que el filtro pudo quitar."""
        cola = ('interface Vlan20', ' ip address 10.94.2.1 255.255.255.0', 'line vty 0 4', ' transport input %s')
        fin = ('logging host 192.0.2.2', 'end')
        saved = ('show startup-config', 'Using 900 out of 65536 bytes\n' + config_ios('ip http server', *cola, fin=fin) % 'telnet')
        for filtro in ('transport|ntp', 'line|transport|ntp'):
            quita = re.compile(filtro)
            visto = '\n'.join(x for x in (config_ios(*cola, fin=fin) % 'telnet').split('\n') if not quita.search(x))
            for como, run in self.en_cada_orden(self.equipo, (self.CMD + ' | exclude ' + filtro, visto), saved):
                hallazgo, = [f for f in run.tables['findings'] if f['check'] == 'MG-01']
                self.assertIn(F.EN_GUARDADA.strip(), hallazgo['description'], como)
                self.assertNotIn('occurrences', hallazgo['description'], como)   # la misma línea, vista en las dos
                self.assertTrue(self.salen(run, 'MG-05'), como)       # no hay ntp en ninguna de las dos
                self.assertEqual(self.salen(run, 'MG-03'), [], como)   # el filtro lo habría enseñado: ya no está
                self.assertEqual([r['ipv4'] for r in run.tables['interfaces']], ['10.94.2.1'], como)
                for check in ('MG-01', 'MG-05'):
                    self.parcial(run, check, self.CMD + ': ' + F.FILTRADA + F.RESTO_GUARDADA)
                aviso, = self.avisos(run, 'is captured with a filter; what it does not show is taken from show startup-config')
                self.assertEqual((aviso.count('.txt'), self.codigo(run)), (2, 2), como)

    def test_una_line_vty_vista_en_dos_configuraciones(self):
        """Lo que el filtro le quitó a una lo enseña la otra; y si no dicen lo mismo, vale la posterior."""
        def vty(modo, **kw):
            return config_ios('access-list 9 permit 10.94.2.0 0.0.0.255', 'line vty 0 4', ' access-class 9 in',
                              ' transport input ' + modo, **kw)
        for modo, sale in (('ssh', 0), ('telnet', 1)):
            visto = '\n'.join(x for x in vty(modo).split('\n') if 'transport' not in x)
            for como, run in self.en_cada_orden(self.equipo, (self.CMD + ' | exclude transport', visto),
                                                ('show startup-config', 'Using 900 out of 65536 bytes\n' + vty(modo))):
                self.assertEqual((len(self.salen(run, 'MG-01')), self.salen(run, 'MG-02')), (sale, []), (modo, como))
        for antes, luego, sale in (('telnet', 'ssh', 0), ('ssh', 'telnet', 1)):
            for como, run in self.en_cada_orden(self.equipo, (self.CMD, vty(antes, hora='09:00:00')),
                                                (self.CMD + ' | exclude snmp', vty(luego, hora='11:00:00'))):
                self.assertEqual(len(self.salen(run, 'MG-01')), sale, (antes, luego, como))

    def test_la_regla_que_quita_el_filtro_vuelve_a_su_sitio(self):
        reglas = ['access-list OUT_in extended ' + x for x in (WEB, TELNET, TODO)]
        entera = config_asa(*reglas)
        sola = [(r['acl'], r['line'], r['dst_port']) for r in self.corre(TestListas.equipo((self.CMD, entera))).devices[0].acl_rows]
        self.assertEqual(len(sola), 3)
        for quita in ('https', 'telnet', 'any4 any4'):
            visto = '\n'.join(x for x in entera.split('\n') if quita not in x)
            for como, run in self.en_cada_orden(TestListas.equipo, (self.CMD + ' | exclude ' + quita, visto), ('show startup-config', entera)):
                self.assertEqual([(r['acl'], r['line'], r['dst_port']) for r in run.devices[0].acl_rows], sola, (como, quita))

    @staticmethod
    def filtrado(texto, quita):
        """El texto como lo enseña el equipo con `| exclude quita` ('_' es también el propio '_')."""
        return '\n'.join(x for x in texto.split('\n') if not re.search(quita, x))

    def test_el_filtro_que_quita_el_titulo_en_ios(self):
        """Sin su título, las líneas de una sección quedan debajo de otra: la sección sale entera de la guardada."""
        def equipo(modo):
            return config_ios('interface Vlan20', ' description A', ' ip address 10.94.2.1 255.255.255.0', 'interface Vlan30',
                              ' description B', ' ip address 10.94.3.1 255.255.255.0', ' shutdown', 'line con 0', ' logging synchronous',
                              'line vty 0 4', ' access-class 9 in', ' transport input ' + modo, 'access-list 9 permit 10.94.2.0 0.0.0.255')
        for modo, sale in (('ssh', 0), ('telnet', 1)):
            entera = equipo(modo)
            for quita in ('line', 'vty', '^line', 'line vty', 'interface', 'Vlan30', '^ ', 'end|transport', 'end|line'):
                for como, run in self.en_cada_orden(self.equipo, (self.CMD + ' | exclude ' + quita, self.filtrado(entera, quita)),
                                                    ('show startup-config', 'Using 900 out of 65536 bytes\n' + entera)):
                    self.assertEqual((len(self.salen(run, 'MG-01')), self.salen(run, 'MG-02')), (sale, []), (modo, quita, como))
                    self.assertEqual(sorted((r['interface'], r['ipv4'], r['description']) for r in run.tables['interfaces']),
                                     [('Vlan20', '10.94.2.1', 'A'), ('Vlan30', '10.94.3.1', 'B')], (quita, como))
                    self.parcial(run, 'MG-01', F.RESTO_GUARDADA)
                    self.assertTrue(self.avisos(run, 'what it does not show is taken from show startup-config'), (quita, como))
                    cb, = [cb for cb in run.devices[0].config_blocks if not cb['startup']]   # se guarda entera, como se capturó
                    self.assertEqual(any('access-class' in t for _ln, t in cb['lines']), quita != '^ ', (quita, como))

    def test_la_filtrada_posterior_sin_un_titulo(self):
        """Junto a una entera anterior se conserva lo que enseña de más, y nada pasa a la sección de arriba."""
        cola = ('interface Vlan20', ' ip address 10.94.2.1 255.255.255.0', 'interface Vlan30', ' ip address 10.94.3.1 255.255.255.0',
                ' shutdown', 'line vty 0 4', ' access-class 9 in', ' transport input ssh')
        nueva = config_ios('ip http server', *cola, hora='11:00:00')
        for quita in ('Vlan30', 'interface', 'line'):
            for como, run in self.en_cada_orden(self.equipo, (self.CMD, config_ios(*cola, hora='09:00:00')),
                                                (self.CMD + ' | exclude ' + quita, self.filtrado(nueva, quita))):
                self.assertEqual((len(self.salen(run, 'MG-03')), self.salen(run, 'MG-01')), (1, []), (quita, como))
                self.assertEqual(sorted((r['interface'], r['ipv4'], r['admin_status']) for r in run.tables['interfaces']),
                                 [('Vlan20', '10.94.2.1', ''), ('Vlan30', '10.94.3.1', 'down')], (quita, como))

    def test_el_puerto_sin_titulo_no_deja_su_vlan_en_otro(self):
        """Y con un filtro que casa con todo, lo que sí se ve no sale otra vez de la guardada."""
        entera = config_ios('interface Vlan20', ' ip address 10.94.2.1 255.255.255.0', 'interface GigabitEthernet0/1',
                            ' switchport access vlan 10', 'interface GigabitEthernet0/2', ' switchport access vlan 30', 'ip http server')
        saved = ('show startup-config', 'Using 900 out of 65536 bytes\n' + entera)
        for quita in ('Ethernet0/2', 'interface', '^ '):
            for como, run in self.en_cada_orden(self.equipo, (self.CMD + ' | exclude ' + quita, self.filtrado(entera, quita)), saved):
                self.assertEqual(sorted((r['interface'], r['vlan']) for r in run.tables['interfaces'] if r['vlan']),
                                 [('GigabitEthernet0/1', '10'), ('GigabitEthernet0/2', '30'), ('Vlan20', '20')], (quita, como))
                hallazgo, = [f for f in run.tables['findings'] if f['check'] == 'MG-03']
                self.assertNotIn(F.EN_GUARDADA.strip(), hallazgo['description'], (quita, como))
                self.assertEqual(str(hallazgo['occurrences']), '1', (quita, como))

    def test_que_lineas_de_una_filtrada_se_pueden_ubicar(self):
        class Falsa(object):
            leidas, ifaces = None, {}

            def __init__(self, cmd, *lines):
                self.cb, self.block = {'lines': list(enumerate(lines, 1))}, type('B', (), {'cmd': cmd})

            def leer(self, _dev):
                return self

        def quita(base, *vistas):
            c = Falsa('show running-config | exclude line', *vistas)
            copias._ubicar(c, Falsa('show startup-config', *base))
            return [] if c.leidas is None else [t for _n, t in c.cb['lines'] if t not in [x for _n, x in c.leidas]]
        vty = ('line con 0', ' logging synchronous', 'line vty 0 4', ' access-class 9 in', ' transport input ssh')
        base = ('interface Vlan20', ' mtu 1500', '!') + vty
        self.assertEqual(quita(base, 'interface Vlan20', ' mtu 1500', '!', ' transport input telnet'), [' transport input telnet'])
        self.assertEqual(quita(base, 'router ospf 9', ' access-class 9 in', '  otra', 'interface Vlan30', ' mtu 9000'),
                         [' access-class 9 in', '  otra'])
        # sin separador, lo que no trae la entera debajo de una interfaz puede ser de la line que falta
        base = ('interface Vlan20', ' mtu 1500') + vty
        self.assertEqual(quita(base, 'interface Vlan20', ' mtu 1500', ' transport input telnet', 'router ospf 9', ' passive-interface default'),
                         [' transport input telnet'])
        self.assertEqual(quita(('interface Vlan20', ' mtu 1500'), 'interface Vlan20', ' mtu 9000'), [])   # no quitó ningún título

    def test_el_filtro_que_quita_el_titulo_en_asa(self):
        """`exclude object` deja sueltos los `host` y los `nat`: ni se pierden ni pasan a la interfaz de arriba."""
        entera = config_asa('object network SRV_A', ' host 10.94.1.8', 'object network SRV_B', ' host 10.94.1.9',
                            'access-list OUT_in extended permit tcp any4 object SRV_A eq https',
                            'access-list OUT_in extended permit tcp any4 object SRV_B eq telnet',
                            'object network SRV_A', ' nat (INSIDE,OUTSIDE) static 198.51.100.8')

        def visto(run):
            return (sorted((f['check'], f['object']) for f in run.tables['findings'] if f['check'].startswith(('FW-', 'NAT'))),
                    [(r['acl'], r['line'], r['dst'], r['dst_port']) for r in run.devices[0].acl_rows],
                    len(run.tables['nat_rules']), sorted((r['interface'], r['nameif'], r['ipv4']) for r in run.devices[0].ifaces.values()))
        sola = visto(self.corre(TestListas.equipo((self.CMD, entera))))
        self.assertEqual((len(sola[1]), sola[2]), (2, 1))
        for quita in ('object', 'object network', 'SRV_B', 'interface', 'Ethernet0/1', 'nameif', '^ '):
            for como, run in self.en_cada_orden(TestListas.equipo, (self.CMD + ' | exclude ' + quita, self.filtrado(entera, quita)),
                                                ('show startup-config', entera)):
                self.assertEqual(visto(run), sola, (quita, como))
                self.assertEqual(self.codigo(run), 2, (quita, como))

    def test_el_guion_bajo_de_un_filtro(self):
        """'_' también es el propio carácter: `exclude OUT_in` quita la lista OUT_in, y sus reglas salen de la guardada."""
        reglas = ['access-list OUT_in extended ' + x for x in (WEB, TELNET, TODO)]
        entera = config_asa(*reglas)
        sola = self.corre(TestListas.equipo((self.CMD, entera)))
        esperado = sorted((f['check'], f['object']) for f in sola.tables['findings'] if f['check'].startswith('FW-'))
        self.assertIn('FW-01', [c for c, _a in esperado])
        for quita in ('OUT_in', 'access-list OUT_in', 'OUT_in extended', 'OUT_in extended permit tcp', '_in'):
            for como, run in self.en_cada_orden(TestListas.equipo, (self.CMD + ' | exclude ' + quita, self.filtrado(entera, quita)),
                                                ('show startup-config', entera)):
                self.assertEqual(sorted((f['check'], f['object']) for f in run.tables['findings'] if f['check'].startswith('FW-')),
                                 esperado, (quita, como))
                self.assertEqual(len(run.devices[0].acl_rows), 3, (quita, como))
                self.parcial(run, 'FW-01', F.RESTO_GUARDADA)

    def test_la_filtrada_no_reemplaza_a_la_entera(self):
        """Tampoco si es posterior: lo que enseña de más se conserva, y se avisa con las dos."""
        entera = config_ios('snmp-server community public RO', hora='09:00:00')
        filtrada = config_ios('ip http server', hora='11:00:00')
        for como, run in self.en_cada_orden(self.equipo, (self.CMD, entera), (self.CMD + ' | exclude snmp', filtrada)):
            self.assertTrue(self.salen(run, 'MG-04'), como)
            aviso, = self.avisos(run)
            self.assertIn('shows something that the complete one', aviso)
            self.assertEqual(aviso.count('.txt'), 2)
            self.assertEqual((len(self.salen(run, 'MG-03')), self.cobertura(run)['MG-03'][0]), (1, 'no'), como)

    ASA = config_asa('access-list OUT_in extended ' + WEB, 'access-list OUT_in extended ' + TODO, 'access-list IN_in extended ' + TODO,
                     'route OUTSIDE 0.0.0.0 0.0.0.0 198.51.100.2 1').replace(
                         'interface OUTSIDE\n', 'interface OUTSIDE\naccess-group IN_in in interface INSIDE\n')

    def filtro(self, verbo, palabra):
        return '%s | %s %s' % (self.CMD, verbo, palabra), '\n'.join(
            x for x in self.ASA.split('\n') if (palabra in x) != (verbo == 'exclude'))

    def test_dos_filtradas_se_suman(self):
        """Lo que quita un filtro lo enseña la otra: solo no se sabe de lo que quitan las dos."""
        una, otra = self.filtro('exclude', 'route'), self.filtro('exclude', 'any4 any4')
        for como, run in self.en_cada_orden(TestListas.equipo, una, otra):
            self.assertEqual(self.salen(run, 'FW-01'), ['IN_in line 1', 'OUT_in line 2'], como)
            self.assertEqual(self.avisos(run), [], como)
        sin_puertas = self.ASA.replace('access-group IN_in in interface INSIDE\n', '')
        una, otra = [('%s | exclude %s' % (self.CMD, w), '\n'.join(x for x in sin_puertas.split('\n') if w not in x))
                     for w in ('route', 'interface')]
        for como, run in self.en_cada_orden(TestListas.equipo, una, otra):
            self.assertEqual((self.salen(run, 'FW-11'), self.salen(run, 'FW-12')), (['IN_in'], ['INSIDE']), como)

    def test_de_una_lista_no_se_sabe_si_esta_aplicada(self):
        """Mientras ninguna captura enseñe dónde estaría su access-group, cuenta."""
        cortada = self.CMD, self.ASA.split('access-group')[0] + '<--- More --->'
        entre = self.CMD, self.ASA.split('access-group IN_in')[0] + 'access-group IN\n<--- More --->'
        for otras, falta in (((cortada, self.filtro('include', 'OUTSIDE')), ()), ((cortada, self.filtro('exclude', 'INSIDE')), ()),
                             ((entre,), ()), ((cortada, self.filtro('include', 'access-group')), ()),
                             ((cortada, (self.CMD + ' | include access-group', 'access-group OUT_in in interface OUTSIDE')), ('IN_in line 1',))):
            for como, run in self.en_cada_orden(TestListas.equipo, *otras):
                self.assertEqual(self.salen(run, 'FW-01'), [x for x in ('IN_in line 1', 'OUT_in line 2') if x not in falta],
                                 (como, [c for c, _t in otras]))
                self.assertEqual((self.salen(run, 'FW-11'), self.salen(run, 'FW-12')), ([], []), como)

    def test_las_reglas_de_varios_trozos_se_ponen_en_su_sitio(self):
        cortada = self.CMD, self.ASA.split('access-list IN_in')[0] + '<--- More --->'
        for como, run in self.en_cada_orden(TestListas.equipo, cortada, self.filtro('exclude', '10.94.1.8')):
            self.assertEqual([x[:3] for x in TestListas.reglas(self, run)],
                             [('OUT_in', 1, '10.94.1.8/32'), ('OUT_in', 2, 'any'), ('IN_in', 1, 'any')], como)

    def test_el_nombre_de_zona_de_la_configuracion(self):
        """pfSense: la descripción de ifconfig no pisa el nombre que da config.xml, se lea lo que se lea antes."""
        xml = """<?xml version="1.0"?>
<pfsense>
\t<version>22.9</version>
\t<system>
\t\t<hostname>lab-pf-85</hostname>
\t\t<domain>lab.example</domain>
\t</system>
\t<interfaces>
\t\t<lan>
\t\t\t<enable></enable>
\t\t\t<if>igb1</if>
\t\t\t<descr><![CDATA[PLANTA]]></descr>
\t\t\t<ipaddr>10.94.1.1</ipaddr>
\t\t\t<subnet>24</subnet>
\t\t</lan>
\t</interfaces>
</pfsense>
"""
        ifc = pf(('ifconfig -a', 'igb1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tdescription: PLANTA\n'
                  '\tinet 10.94.1.1 netmask 0xffffff00 broadcast 10.94.1.255\n\tstatus: active'))
        for orden in ((xml,), (xml, ifc), (ifc, xml)):
            rec, = self.corre(*orden).devices[0].ifaces.values()
            self.assertEqual((rec['nameif'], rec['interface']), ('lan', 'igb1'))


class TestOrdenConocido(_Copias):
    """D2: entre dos enteras que se contradicen gana la que se sabe posterior; si no se sabe, la degradada. Nunca el nombre."""
    m = MUESTRAS['parse_asa_failover']

    @staticmethod
    def reloj(hora):
        return 'show clock', '%s.123 UTC Mon Jan 5 2026' % hora

    def corridas(self, hora_mala, hora_sana, entre=()):
        mala, sana = [self.m.equipo(*(([self.reloj(h)] if h else []) + list(entre) + [(self.m.cmd, t)]))
                      for h, t in ((hora_mala, self.m.entera), (hora_sana, self.m.otra))]
        return [self.corre(mala, sana), self.corre(sana, mala)]

    def test_sin_orden_conocido_gana_el_estado_degradado(self):
        for horas in ((None, None), ('10:00:00', None), ('10:00:00', '10:00:00')):
            for run in self.corridas(*horas):
                self.assertTrue(self.salen(run, 'ST-02'), horas)
                self.assertEqual(self.avisos(run)[0].count('.txt'), 3)
                self.assertEqual(self.codigo(run), 2)

    def test_con_la_hora_de_la_captura_gana_la_posterior(self):
        for mala, sana, sale in (('10:00:00', '12:00:00', 0), ('12:00:00', '10:00:00', 1)):
            for run in self.corridas(mala, sana):
                self.assertEqual(len(self.salen(run, 'ST-02')), sale, (mala, sana))
                self.assertEqual((len(self.avisos(run)), self.codigo(run)), (1, 2))

    def test_una_incompleta_anterior_es_lo_que_habia(self):
        """Lo que enseña de más se avisa siempre; la verificación solo queda en parte si no se sabe que la entera es posterior."""
        casos = (('FW-01', 'show access-list', acl('OUT_in', (WEB, 5), (TODO, 9)), ' | include telnet',
                  'access-list OUT_in line 2 extended %s (hitcnt=0) 0x00000002' % TELNET),
                 ('ST-02', self.m.cmd, self.m.otra, ' | exclude Serial', re.sub('Serial.*\n', '', self.m.entera)),
                 ('MG-01', 'show running-config', '', ' | exclude snmp', ''))
        for check, cmd, entera, filtro, visto in casos:
            for hora, queda, cuenta in (('08:00:00', 'the complete one, which is newer, is used', True),
                                        ('12:00:00', 'the complete one is used' if entera else 'it is kept', False), (None, 'the complete one is used', False)):
                if entera:
                    def captura(h, *salida):
                        return self.m.equipo(*([self.reloj(h)] if h else []) + [salida])
                    a, b = captura('10:00:00', cmd, entera), captura(hora, cmd + filtro, visto)
                else:
                    kw = {'hora': hora} if hora else {}
                    a = TestConfiguraciones.equipo((cmd, config_ios(hora='10:00:00')))
                    b = TestConfiguraciones.equipo((cmd + filtro, config_ios('ip http server', **kw)))
                sola = self.cobertura(self.corre(a))[check]
                self.assertEqual(sola[0], 'yes', check)
                for orden in ((a, b), (b, a)):
                    run = self.corre(*orden)
                    aviso, = self.avisos(run, 'shows something that the complete one')
                    self.assertTrue(aviso.endswith('does not have; ' + queda), (check, hora, aviso))
                    self.assertEqual((self.cobertura(run)[check] == sola, self.codigo(run)), (cuenta, 2), (check, hora))

    def test_la_hora_no_sale_de_la_guardada(self):
        def con(cmd, hora):
            return cmd, config_asa(escrita=': Written by ops at %s.000 UTC Mon Jan 5 2026' % hora)
        for cmd, sale in (('show startup-config', 1), ('show running-config', 0)):
            orden = [self.m.equipo(con(cmd, '09:00:00'), (self.m.cmd, self.m.entera)), self.m.equipo(con(cmd, '11:00:00'), (self.m.cmd, self.m.otra))]
            for run in (self.corre(*orden), self.corre(*orden[::-1])):
                self.assertEqual(len(self.salen(run, 'ST-02')), sale, cmd)


class TestOtraForma(_Copias):
    """Una salida entera, tecleada como sea, vale por la que se pidió con filtro y por la cortada: lo que falta en ella falta."""
    ARP = {'cisco': ('Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n'
                     'Internet  10.94.1.5               3   0011.2233.4455  ARPA   Vlan10'),
           'asa': '\tINSIDE 10.94.1.5 0011.2233.4455 12'}
    VLAN = ('VLAN Name                             Status    Ports\n---- -------------------------------- --------- ------\n'
            '10   CAM                              active    Gi0/1')

    def comprobar(self, equipo, check, enteras, filtrada, antes=()):
        for cmd, texto in enteras:
            sola = self.corre(equipo(*antes + ((cmd, texto),)))
            self.assertTrue(self.salen(sola, check), (check, cmd))
            self.assertEqual(self.cobertura(sola)[check][0], 'yes', (check, cmd))
            for como, run in self.en_cada_orden(lambda *s: equipo(*antes + s), (cmd, texto), filtrada):
                self.assertEqual((self.salen(run, check), self.cobertura(run)[check]), (self.salen(sola, check), self.cobertura(sola)[check]),
                                 (como, check, cmd, filtrada[0]))
            pedida = re.split(r'\s*\|', filtrada[0])[0]
            corta = equipo((pedida, texto[:-4])).rstrip('\n').rsplit('\n', 1)[0]   # termina a media línea y sin prompt
            for orden in itertools.permutations((equipo(*antes + ((cmd, texto),)), corta)):
                run = self.corre(*orden)
                self.assertEqual(sorted(c['status'] for c in run.devices[0].commands if c['command'] in (cmd, pedida)), ['parsed', 'truncated'])
                self.assertEqual((self.salen(run, check), self.cobertura(run)[check]), (self.salen(sola, check), self.cobertura(sola)[check]),
                                 (check, cmd, pedida, 'cortada', orden[0] is corta))

    def test_arp(self):
        conf = ('show running-config', config_ios('interface Vlan10', ' ip address 10.94.1.1 255.255.255.0',
                                                  'ip route 10.99.0.0 255.255.0.0 10.94.1.77'))
        visto = self.ARP['cisco'].split('\n')[1]
        for filtrada in ('show ip arp | include 1.5', 'sh arp | i 1.5'):
            self.comprobar(TestConfiguraciones.equipo, 'RT-01', [(c, self.ARP['cisco']) for c in ('sh ip arp', 'show arp', 'show ip arp')],
                           (filtrada, visto), (conf,))
        conf = 'show running-config', config_asa('route INSIDE 10.99.0.0 255.255.0.0 10.94.1.77 1')
        self.comprobar(TestListas.equipo, 'RT-01', [(c, self.ARP['asa']) for c in ('sh arp', 'show arp')],
                       ('show arp | include 1.5', self.ARP['asa']), (conf,))

    def test_vlan(self):
        conf = 'show running-config', config_ios('interface GigabitEthernet0/2', ' switchport mode access', ' switchport access vlan 20')
        self.comprobar(TestConfiguraciones.equipo, 'L2-01', [(c, self.VLAN) for c in ('show vlan brief', 'sh vlan br', 'show vlan', 'sh vl')],
                       ('show vlan | include CAM', self.VLAN.split('\n')[2]), (conf,))

    def test_reglas_de_pfsense(self):
        reglas = PF_RULES.split('\n', 1)[1] % 'https'   # sin el bloqueo por omisión
        for filtrada in ('pfctl -s rules | grep Uno', 'pfctl -sr | grep Uno'):
            self.comprobar(pf, 'FW-09', [(c, reglas) for c in ('pfctl -sr', 'pfctl -s rules')],
                           (filtrada, reglas.split('\n')[0]))


class TestSueltos(_Copias):
    """Lo que no es una copia se une, y no depende de qué archivo se leyó antes."""

    def test_el_nombre_largo(self):
        for x, y in itertools.permutations(('Gi1/0/2', 'GigabitEthernet1/0/2')):
            a, b = DeviceData(), DeviceData()
            a.iface(x)
            b.iface(y)
            a.merge(b)
            rec, = a.ifaces.values()
            self.assertEqual(rec['interface'], 'GigabitEthernet1/0/2')

    def test_se_cita_la_primera_captura_que_nombra_la_interfaz(self):
        """La configuración se lee al final, pero las referencias siguen en el orden de las capturas."""
        brief = ('show interface ip brief', 'Interface                  IP-Address      OK? Method Status                Protocol\n'
                 'GigabitEthernet0/1         10.94.1.1       YES CONFIG up                    up')
        for como, run in self.en_cada_orden(TestListas.equipo, ('show running-config', config_asa()), brief):
            def lugar(r):
                return r.split(':')[0], int(r.split(':')[1].split('-')[0])
            refs = run.devices[0].iface('GigabitEthernet0/1')['refs']
            self.assertGreater(len(refs), 1)
            self.assertEqual(refs, sorted(refs, key=lugar), como)
            filas = [lugar(r['refs'][0]) for r in run.devices[0].ifaces.values()]
            self.assertEqual((len(filas), filas), (2, sorted(filas)), como)

    def test_las_vlan_de_un_troncal_no_se_pierden(self):
        trunk = ('show interfaces trunk', 'Port        Mode             Encapsulation  Status        Native vlan\n'
                 'Gi1/0/2     on               802.1q         trunking      1\n\n'
                 'Port        Vlans allowed on trunk\nGi1/0/2     10,20')
        conf = ('show running-config', config_ios('interface GigabitEthernet1/0/2', ' switchport mode trunk'))
        for como, run in self.en_cada_orden(TestConfiguraciones.equipo, conf, trunk):
            self.assertEqual(run.devices[0].iface('GigabitEthernet1/0/2')['vlan'], 'trunk (allowed 10,20)', como)

    def test_la_misma_direccion_no_es_secundaria(self):
        ifc = 'igb1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n' \
              '\tinet 10.94.1.1 netmask 0xffffff00 broadcast 10.94.1.255\n\tinet 10.94.2.1 netmask 0xffffff00 broadcast 10.94.2.255\n' \
              '\tmedia: Ethernet autoselect (none)\n\tstatus: no carrier'
        cortada = ifc.split('\tmedia')[0]
        for como, run in self.en_cada_orden(pf, ('ifconfig -a', ifc), ('ifconfig -a', cortada)):
            fila, = run.tables['interfaces']
            self.assertEqual((fila['secondary_ips'], fila['oper_status']), (['10.94.2.1/24'], 'down'), como)


if __name__ == '__main__':
    unittest.main()
