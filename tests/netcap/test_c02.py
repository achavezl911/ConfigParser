# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-02, docs/ARQUITECTURA.md §21.7): vistas de reglas de FTD, ASA y de la política del PDF. Qué regla de
show access-control-config es la de cada rule-id, qué reglas no deciden (Monitor, condiciones, prefiltro), dónde está aplicada
una ACL de ASA, y FW-03 con miles de reglas. Solo muestras sintéticas."""

import ipaddress
import itertools
import random
import sys
import types
import unittest
from unittest import mock

from tests.netcap import test_cor6 as C, test_p08 as F, test_p10 as X, test_p15 as P
from tests.netcap.test_cor6 import HTTPS, IT, MODBUS, N, OT, TELNET, Regla

V, M = C.V, C.M
A = sys.modules[N.build_acp_views.__module__]
from netcap.parsers import config_asa  # noqa: E402
from netcap.politicas import acc  # noqa: E402

FTD = 'lab-ftd-02'
VERSION = ['> show version', F.titulo(FTD), 'Model                     : Cisco Firepower 1140 Threat Defense (78) Version 7.0.5 '
           '(Build 72)', '-' * 52, '']
ZONAS = ['*,Z-IT,IT', '*,Z-OT,OT', '*,Z-DMZ,OT-DMZ']
# la misma regla en la política y en la ACL: campos, y la ACE sin su acción
A_PLC = dict(source_zones='Z-IT', destination_zones='Z-OT', source_networks=F.RED_A, destination_networks=F.PLC,
             destination_ports=F.TEL)
A_DMZ = dict(source_zones='Z-IT', destination_zones='Z-DMZ', source_networks=F.RED_A,
             destination_networks='SRV (172.31.9.4)', destination_ports=F.HTTPS)
ACE_PLC = 'tcp ifc Z-IT 172.17.0.0 255.255.0.0 ifc Z-OT host 192.168.50.17 eq telnet'
ACE_DMZ = 'tcp ifc Z-IT 172.17.0.0 255.255.0.0 ifc Z-DMZ host 172.31.9.4 eq https'
POLITICA, PREFILTRO = 'ACCESS POLICY: LAB - Mandatory', 'PREFILTER POLICY: PF-LAB'
TUNEL = (9998, PREFILTRO, 'DEFAULT TUNNEL ACTION RULE', ['permit gre any any'])


def lina(*reglas):
    """show access-list de un FTD; reglas: (rule-id, política, nombre, [ACE con su acción])."""
    out, n = [], 0
    for rid, politica, nombre, aces in reglas:
        for texto in (politica, ('L7 RULE: ' if politica == POLITICA else 'RULE: ') + nombre):
            n += 1
            out.append('access-list CSM_FW_ACL_ line %d remark rule-id %d: %s' % (n, rid, texto))
        for ace in aces:
            n += 1
            out.append('access-list CSM_FW_ACL_ line %d advanced %s rule-id %d (hitcnt=4) 0x%08x ' % (n, ace, rid, n))
    total = sum(len(r[3]) for r in reglas)
    return ['> show access-list', 'access-list CSM_FW_ACL_; %d elements; name hash: 0x4a69e3f3' % total] + out


class _Ftd(C._Reglas):

    def ftd(self, acp=None, acl=(), otras=()):
        """Corre un FTD con esas reglas; devuelve sus vistas (sin las del sistema)."""
        lineas = VERSION + (['> show access-control-config'] + F.salida(*acp) if acp is not None else [])
        lineas += (lina(*acl) if acl else []) + list(otras) + ['> ']
        self.p = types.SimpleNamespace(did=FTD)
        self.run_ = self.rapido({'ftd.txt': lineas}, ZONAS, [])
        return [v for v in self.run_.rule_views[FTD] if v['category'] == 'user']

    def objetos(self, check):
        return sorted(h['object'] for h in self.hallazgos(self.run_, FTD, check))


class TestNombresRepetidos(_Ftd):
    """D-33: dos reglas de una política pueden llamarse igual."""

    PERMITE, BLOQUEA = ('Acceso', 'Allow', A_PLC, ACE_PLC), ('Acceso', 'Block', A_DMZ, ACE_DMZ)

    def casos(self):
        """Toda lista de una a tres reglas iguales de nombre, con toda parte de ellas que la ACL pueda traer."""
        for n in (1, 2, 3):
            for reglas in itertools.product((self.PERMITE, self.BLOQUEA), repeat=n):
                for k in range(n + 1):
                    for quedan in itertools.combinations(range(n), k):
                        yield reglas, quedan

    def test_cada_regla_tiene_su_vista(self):
        for reglas, quedan in self.casos():
            acp = [F.regla(nombre, accion, **campos) for nombre, accion, campos, _ace in reglas]
            acl = [(268440000 + i, POLITICA, reglas[i][0], ['%s %s' % ('permit' if reglas[i][1] == 'Allow' else 'deny',
                                                                       reglas[i][3])]) for i in quedan]
            with self.subTest([x[1] for x in reglas], acl=quedan):
                vistas = self.ftd(acp, acl)
                self.assertEqual(sorted(v['action'] for v in vistas), sorted(x[1] for x in reglas))
                self.assertEqual(len(set(v['object'] for v in vistas)), len(reglas))
                self.assertEqual([v['rule_id'] for v in vistas if v['rule_id']], [str(268440000 + i) for i in quedan])
                for v in vistas:   # la acción, las redes y la ACE son de la misma regla
                    _n, _a, campos, _ace = self.PERMITE if v['action'] == 'Allow' else self.BLOQUEA
                    self.assertEqual((v['dst_networks'], v['dst_zones']),
                                     ([campos['destination_networks']], [campos['destination_zones']]))
                    self.assertEqual([str(a.dst) for a in v['aces']],
                                     ['192.168.50.17/32' if v['is_permit'] else '172.31.9.4/32'])
                self.assertEqual(len(self.objetos('FW-04')), sum(x[1] == 'Allow' for x in reglas))

    def test_la_politica_solo_trae_una(self):
        """La otra se queda con lo que dice la ACL."""
        for regla, accion in ((self.PERMITE, ['Allow', 'deny']), (self.BLOQUEA, ['permit', 'Block'])):
            vistas = self.ftd([F.regla(*regla[:2], **regla[2])], [(268440001, POLITICA, 'Acceso', ['permit ' + ACE_PLC]),
                                                                  (268440002, POLITICA, 'Acceso', ['deny ' + ACE_DMZ])])
            self.assertEqual([v['action'] for v in vistas], accion)
            self.assertEqual(self.objetos('FW-04'), ['268440001'])

    def test_bloqueo_que_la_acl_deja_pasar(self):
        """Con una condición o con reset, el bloqueo lo aplica Snort y la ACL dice permit."""
        for accion, extra, orden in (('Block', (), [1, 0]), ('Block with reset', (), [0, 1]),
                                     ('Block', ['    URLs                  : Juegos'], [0, 1])):
            reglas = [F.regla('Acceso', accion, extra=extra, **A_DMZ), F.regla('Acceso', **A_PLC)]
            v = types.SimpleNamespace(rules=F.leer(F.salida(*reglas))[0]['rules'])
            acl = [dict(category='user', section='Mandatory', name='Acceso', acl_action='permit') for _ in range(2)]
            self.assertEqual(V._pair_rules(acl, v.rules), dict(enumerate(orden)))

    def test_prefiltro_con_el_nombre_de_una_de_acceso(self):
        for accion in ('permit', 'trust', 'deny'):
            vistas = self.ftd([F.regla('Acceso', **A_PLC)], [
                TUNEL, (268430001, PREFILTRO, 'Acceso', [accion + ' ip any any']),
                (268440001, POLITICA, 'Acceso', ['permit ' + ACE_PLC])])
            self.assertEqual([(v['rule_id'], v['action'], v['dst_networks']) for v in vistas], [
                ('268430001', accion, []), ('268440001', 'Allow', [F.PLC])])

    def test_regla_que_perdio_su_titulo(self):
        """Es la única sin pareja entre sus vecinas; si puede ser otra, sale aparte."""
        uno, dos, tres = F.regla('Uno', **A_DMZ), F.regla('Dos', **A_PLC)[1:], F.regla('Tres', **A_DMZ)
        acl = [(268440001, POLITICA, 'Uno', ['permit ' + ACE_DMZ]), (268440002, POLITICA, 'Dos', ['permit ' + ACE_PLC]),
               (268440003, POLITICA, 'Tres', ['permit ' + ACE_DMZ])]
        vistas = self.ftd([uno, dos, tres], acl)
        self.assertEqual([(v['object'], v['name'], v['action']) for v in vistas], [
            ('268440001', 'Uno', 'Allow'), ('268440002', 'Dos', 'Allow'), ('268440003', 'Tres', 'Allow')])
        self.assertEqual(self.objetos('FW-04'), ['268440002'])
        otra = (268440004, POLITICA, 'Otra', ['permit ' + ACE_PLC])
        contraria = (268440002, POLITICA, 'Dos', ['deny ' + ACE_PLC])
        for lista in (acl[:2] + [otra] + acl[2:], [acl[0], acl[2]], [acl[0], contraria, acl[2]]):
            self.assertEqual(len(self.ftd([uno, dos, tres], lista)), len(lista) + 1)

    def test_regla_cortada(self):
        """La última, a medias: con la ACL se sabe qué deja pasar, no si tiene política de intrusión ni si registra."""
        for corte, accion in ((2, 'Allow'), (1, 'permit')):   # tras la acción y tras el título
            lineas = VERSION + ['> show access-control-config'] + F.INICIO + F.regla('Uno', **A_DMZ) + \
                F.regla('Uno', **A_PLC)[:corte]
            acl = lina((268440001, POLITICA, 'Uno', ['permit ' + ACE_DMZ]),
                       (268440002, POLITICA, 'Uno', ['permit ' + ACE_PLC]))
            self.p = types.SimpleNamespace(did=FTD)
            self.run_ = self.rapido({'a.txt': lineas, 'b.txt': VERSION + acl + ['> ']}, ZONAS, [])
            vistas = self.run_.rule_views[FTD]
            self.assertEqual([(v['object'], v['action']) for v in vistas], [('268440001', 'Allow'), ('268440002', accion)])
            self.assertEqual((self.objetos('FW-04'), self.objetos('FW-06'), self.objetos('FW-05')), (['268440002'], [], []))
            self.assertIn('Uno', self.nombradas('FW-06'))

    def test_registro_a_medias(self):
        rule = dict(name='Uno', ref='c.txt:1', fields={'action': ['Allow']}, cut=True)
        for logging, espera in (({'dc': 'Disabled'}, None), ({'dc': 'Enabled'}, {'dc': 'Enabled'}),
                                ({'dc': 'Disabled', 'end': 'Disabled'}, {'dc': 'Disabled', 'end': 'Disabled'})):
            v = V._new_view(types.SimpleNamespace(device_id='x', platform='cisco_ftd'), 'Uno', 'Uno', 'user', '', '')
            V._apply_acc_rule(v, dict(rule, logging=logging))
            self.assertEqual(v['logging'], espera)


class TestNoDeciden(_Ftd):
    """D-14: Monitor y las reglas con una condición."""

    SERVICIO = [['    Applications          : Webex (2776)'], ['    URLs                  : intranet.lab.example'],
                ['    URLs', '      Category            : Gambling'], ['    URLs', '      Reputation          : Risk Level 1-5']]
    IDENTIDAD = [['    Users', '      LAB\\ana'], ['    Users                 : LAB\\ana'], ['    VLAN Tags             : 30'],
                 ['    Source ISE Metadata   : Planta (10)'], ['    Source SGT            : Planta (10)'],
                 ['    Destination Dynamic Attributes : nube'], ['    Security Group Tags', '      Planta (10)'],
                 ['    Source Tunnel Zones   : T1']]
    HORARIO = [['    Time Range            : TURNO']]
    NINGUNA = [[], ['    Users                 : any'], ['    VLAN Tags             : '], ['    Comments              : revisar'],
               ['    File Policy           : Bloquea']]
    WEB = (268440002, POLITICA, 'Web', ['permit ' + ACE_DMZ])

    def par(self, extra=(), accion='Allow', con_acl=True, **campos):
        """Una regla ancha y, detrás, otra que cabe en ella."""
        acl = [(268440001, POLITICA, 'Ancha', ['permit ip any any']), self.WEB] if con_acl else ()
        return self.ftd([F.regla('Ancha', accion, extra=extra, **campos), F.regla('Web', **A_DMZ)], acl)

    def test_condiciones(self):
        for con_acl in (True, False):
            for limita, lista in ((True, self.SERVICIO + self.IDENTIDAD + self.HORARIO), (False, self.NINGUNA)):
                for extra in lista:
                    with self.subTest(extra, acl=con_acl):
                        vistas = self.par(extra, con_acl=con_acl)
                        self.assertEqual(len(self.objetos('FW-01')), 0 if limita else 1)
                        self.assertEqual(self.nombradas('FW-01'), {'Ancha'} if limita else set())
                        self.assertEqual(self.objetos('FW-03'), [] if limita or not con_acl else ['268440002'])
                        self.assertEqual([bool(a.condition) and a.conditional for a in vistas[0]['aces']], [limita])
                        servicio = {'Ancha'} if extra in self.SERVICIO else set()   # puede ir por cualquier puerto
                        self.assertEqual((self.nombradas('FW-04'), self.nombradas('FW-10')), (servicio, servicio))

    def test_la_mas_fuerte(self):
        """La de servicio y el horario impiden afirmar «cualquier servicio»; la de identidad no."""
        juntas = [('application or URL', self.SERVICIO[0] + self.IDENTIDAD[2] + self.HORARIO[0], 'permit ip any any'),
                  ('time range', self.IDENTIDAD[2], 'permit ip any any time-range TURNO'),
                  ('application or URL', self.SERVICIO[0], 'permit ip any any time-range TURNO'),
                  (V.IDENTITY, self.IDENTIDAD[2], 'permit ip any any'), ('time range', [], 'permit ip any any time-range TURNO')]
        for espera, extra, ace in juntas:
            vistas = self.ftd([F.regla('Ancha', extra=extra)], [(268440001, POLITICA, 'Ancha', [ace])])
            self.assertEqual([a.condition for a in vistas[0]['aces']], [espera])
        for extra in self.SERVICIO:
            self.assertEqual(acc.condicion(F.una('Uno', extra=extra)), V.BY_SERVICE)

    def test_aplicacion_con_puerto_o_sin_el(self):
        for puertos, duda in ((None, True), ('TODO (protocol 6)', True), ('UDP (protocol 17)', True), (F.HTTPS, False),
                              ('GRE (protocol 47)', False), ('ICMP (protocol 1)', False)):
            campos = dict(A_PLC, destination_ports=puertos) if puertos else {k: A_PLC[k] for k in A_PLC if 'ports' not in k}
            with self.subTest(puertos):
                self.ftd([F.regla('Uno', extra=self.SERVICIO[0], **campos)])
                self.assertEqual((self.nombradas('FW-10'), self.objetos('FW-10')), ({'Uno'} if duda else set(), []))

    def test_monitor(self):
        for con_acl in (True, False):
            vistas = self.par(accion='Monitor', con_acl=con_acl)
            self.assertEqual([(v['action'], v['is_permit'], len(v['aces'])) for v in vistas],
                             [('Monitor', False, 0), ('Allow', True, 1)])
            for check in ('FW-01', 'FW-03'):
                self.assertEqual((self.objetos(check), self.nombradas(check)), ([], set()))
            fila = next(r for r in self.run_.tables['policy_rules'] if r['rule_name'] == 'Ancha')
            self.assertEqual((fila['src_networks'], fila['dst_networks']), (['any'], ['any']))

    def test_accion_desconocida_se_nombra(self):
        for accion, nombradas in (('Inspect', {'Ancha'}), ('Monitor', set()), ('Block with reset', set()),
                                  ('Interactive Block', set())):
            self.par(accion=accion)
            self.assertEqual((self.nombradas('FW-01', V.UNKNOWN_ACTION), self.objetos('FW-01')), (nombradas, []))

    def test_prefiltro_que_pasa_el_trafico(self):
        """Analyze (permit en la ACL) no decide: después se evalúan las reglas de acceso. Fastpath (trust) y Block, sí."""
        for accion, tapa in (('permit', False), ('trust', True), ('deny', True)):
            for prefiltro in ((9998, PREFILTRO, 'DEFAULT TUNNEL ACTION RULE', [accion + ' tcp any any']),
                              (268430001, PREFILTRO, 'Todo', [accion + ' ip any any'])):
                self.ftd([F.regla('Web', **A_DMZ)], [prefiltro, self.WEB])
                self.assertEqual(self.objetos('FW-03'), ['268440002'] if tapa else [])
        self.ftd(None, [(268430001, PREFILTRO, 'Todo', ['permit ip any any']),
                        (268430002, PREFILTRO, 'Parte', ['permit ' + ACE_DMZ])])
        self.assertEqual(self.objetos('FW-03'), ['268430002'])   # dentro del prefiltro, la primera que casa gana

    def test_objetos_de_la_configuracion(self):
        """D-34: en show running-config, la ACL de un FTD trae los objetos por su nombre."""
        conf = ['> show running-config', ': Saved', '', ':', 'NGFW Version 7.0.5', '!', 'hostname ' + FTD, '!',
                'object network RED-A', ' subnet 172.17.0.0 255.255.0.0', 'object-group network PLCS',
                ' network-object host 192.168.50.17', 'object-group service S tcp', ' port-object eq telnet',
                ' port-object eq 502',
                'access-list CSM_FW_ACL_ remark rule-id 268440001: ' + POLITICA,
                'access-list CSM_FW_ACL_ remark rule-id 268440001: L7 RULE: Uno',
                'access-list CSM_FW_ACL_ advanced permit tcp ifc Z-IT object RED-A ifc Z-OT object-group PLCS object-group S '
                'rule-id 268440001', ': end']
        for acp in (None, [F.regla('Uno', **{k: A_PLC[k] for k in A_PLC if 'zones' in k})]):
            vistas = self.ftd(acp, otras=conf)
            self.assertEqual([(str(a.src), str(a.dst), a.dport) for a in vistas[0]['aces']], [
                ('172.17.0.0/16', '192.168.50.17/32', (23, 23)), ('172.17.0.0/16', '192.168.50.17/32', (502, 502))])
            self.assertEqual((self.objetos('FW-04'), self.objetos('FW-10')), (['268440001'], ['268440001']))


class TestPdf(C._Reglas):
    """Lo mismo en la política del PDF (D-14)."""

    ANCHA = dict(src=['any'], dst=['any'], srv=['any'])

    def test_condiciones(self):
        pdf = C.PLATAFORMAS[3]
        for campo in C.acp_politica.CAMPOS_CAPA7:
            servicio = campo in ('Applications', 'Application Filters', 'URLs')
            self.evaluar(pdf, [Regla(campos={campo: ['x']}, **self.ANCHA), Regla([IT], [OT], [HTTPS]),
                               Regla([IT], [OT], ['any'], campos={campo: ['x']}),
                               Regla([IT], [OT], [HTTPS], campos={campo: ['x']})])
            with self.subTest(campo):
                self.comprobar('FW-01', ['nombra', 'nada', 'nada', 'nada'])
                self.comprobar('FW-03', ['nada', 'nada', 'nada', 'da'])   # la condición no evita que la tape otra
                duda = 'nombra' if servicio else 'nada'
                self.comprobar('FW-10', [duda, 'nada', duda, 'nada'])
                self.comprobar('FW-04', [duda, 'nada', duda, 'nada'])

    def test_servicios_de_la_lectura_amplia(self):
        def puertos(*elementos, **k):
            return types.SimpleNamespace(any=not elementos and not k, unknown=['x'] if k else [], elementos=elementos)
        tcp, udp, web = ('tcp',) + V.FULL_PORTS, ('udp',) + V.FULL_PORTS, ('tcp', 443, 443)
        for app in (True, False):
            for destino, origen, con, sin in (
                    (puertos(), puertos(), [tcp, udp], []), (puertos(web), puertos(), [web], [web]),
                    (puertos(tcp), puertos(), [tcp], []), (puertos(('gre', 0, 65535)), puertos(), [], []),
                    (puertos(), puertos(('udp', 123, 123)), [udp], []), (puertos(), puertos(raro=1), [tcp, udp], []),
                    (puertos(web, raro=1), puertos(), [tcp, web, udp], [tcp, web, udp])):
                r = dict(capa7=['URLs'] if app else ['Users'], puertos_destino=destino, puertos_origen=origen)
                self.assertEqual(A._acp_wide_services(r, [web] if web in destino.elementos else []), con if app else sin)

    def test_monitor_y_accion_desconocida(self):
        pdf = C.PLATAFORMAS[3]
        for accion, espera in (('Monitor', ['nada', 'nada']), ('Inspect', ['nombra', 'nada']), ('Block', ['nada', 'nada'])):
            self.evaluar(pdf, [Regla(campos={'Action': [accion]}, **self.ANCHA), Regla([IT], [OT], [HTTPS])])
            self.comprobar('FW-01', espera, V.UNKNOWN_ACTION)
            self.comprobar('FW-03', [espera[0], 'da' if accion == 'Block' else 'nada'], V.UNKNOWN_ACTION)
            vista = self.run_.rule_views[pdf.did][0]
            self.assertEqual(bool(vista['aces']), accion != 'Monitor')


class TestAplicacionAsa(C._Reglas):
    """D-28 y D-12: dónde está aplicada una ACL de ASA."""

    asa = C.PLATAFORMAS[0]

    def test_que_aplicaciones_filtran_transito(self):
        a, b = 'in:A_NET', 'in:B_NET'
        for meta, espera in (
                ({'applied': [a, b]}, [a, b]), ({'applied': []}, []), ({}, []), ({'applied': [a], 'control_plane': True}, None),
                ({'applied': [a, b], 'control_plane': True, 'cp_only': {b}}, [a]), ({'applied': [a, b], 'cp_only': [a]}, [b]),
                ({'applied': [a, b], 'cp_only': {a, b}}, None), ({'applied': [a, b], 'cp_only': True}, None),
                ({'applied': [a], 'control_plane': True, 'cp_only': set()}, [a]),
                ({'applied': [a], 'control_plane': True, 'cp_only': False}, [a]),
                ({'applied': ['global'], 'cp_only': {'global'}}, None)):
            self.assertEqual(V._transit(meta), espera, meta)

    def con_control(self, control, *aplicadas):
        """Corre una ACL aplicada a esas interfaces; control: cp_only, que escribe el lector de access-group."""
        original = M.build_rule_views

        def vistas(run, dev):
            dev.acl_meta['IN_A']['cp_only'] = control
            return original(run, dev)

        with mock.patch.object(M, 'build_rule_views', vistas):
            self.evaluar(self.asa, [Regla(['any'], [OT], [MODBUS]), Regla(['any'], ['any'], ['any'])],
                         aplicada='\n'.join(aplicadas))
        return self.run_.rule_views[self.asa.did]

    def test_control_plane(self):
        a, b = ['access-group IN_A in interface %s' % x for x in ('A_NET', 'B_NET')]
        for control, aplicadas, dominios in (
                ({'in:B_NET'}, (a, b + ' control-plane'), {'IT'}), ({'in:B_NET'}, (b + ' control-plane', a), {'IT'}),
                ({'in:A_NET'}, (a + ' control-plane', b), {'OT'}), (set(), (a, a + ' control-plane'), {'IT'}),
                (set(), (a, b), {'IT', 'OT'}), (set(), (b, a), {'IT', 'OT'}), ({'in:A_NET'}, (a + ' control-plane',), None)):
            with self.subTest(aplicadas):
                vistas = self.con_control(control, *aplicadas)
                self.assertEqual([v['src_domains'] for v in vistas], [dominios] * 2 if dominios else [])
                self.assertEqual(self.dan('FW-01'), {'IN_A line 2'} if dominios else set())
                self.assertEqual(self.dan('FW-10'), {'IN_A line 1'} if 'IT' in (dominios or ()) else set())

    def test_red_sin_mapa_con_la_acl_en_mas_sitios(self):
        """Con la ACL también global o de salida, esa red puede venir de otra interfaz: vale por la suya y por UNKNOWN."""
        for otras, dominios, severidad in (([], {'OT'}, []), (['global'], {'OT', 'UNKNOWN'}, ['medium']),
                                           (['out interface A_NET'], {'OT', 'UNKNOWN'}, ['medium']),
                                           (['in interface A_NET'], {'IT', 'OT'}, ['high']),
                                           (['in interface A_NET', 'global'], {'IT', 'OT', 'UNKNOWN'}, ['high'])):
            with self.subTest(otras):
                self.evaluar(self.asa, [Regla(['10.99.1.1/32'], [OT], [TELNET])], aplicada='\n'.join(
                    'access-group IN_A ' + x for x in ['in interface B_NET'] + otras))
                self.assertEqual(self.run_.rule_views[self.asa.did][0]['src_domains'], dominios)
                self.assertEqual([h['severity'] for h in self.hallazgos(self.run_, self.asa.did, 'FW-04')], severidad)

    LISTA = ['lab-fw-6# show access-list', 'access-list IN_A; 1 elements; name hash: 0x1',
             'access-list IN_A line 1 extended permit ip any4 any4 (hitcnt=9) 0x01020304 ']
    SSH = ['lab-fw-6# show running-config ssh', 'ssh stricthostkeycheck', 'ssh 10.80.1.0 255.255.255.0 A_NET', 'ssh timeout 5']
    GRUPO = ['lab-fw-6# show running-config access-group', 'access-group %s in interface A_NET']

    def configuracion(self, filtro='', fin=True, aplicada=''):
        lineas = self.asa.captura([Regla(['any'], ['any'], ['any'])], aplicada=aplicada)[0]['fw.txt']
        lineas = [lineas[0] + filtro] + [x for x in lineas[1:] if x]
        return lineas if fin else lineas[:-2]   # sin ': end' ni el prompt

    def test_configuracion_en_parte(self):
        """Solo la configuración que probaría que la ACL no está aplicada la descarta."""
        grupo = [self.GRUPO[0], self.GRUPO[1] % 'IN_A']
        otra = [self.GRUPO[0], self.GRUPO[1] % 'OTRA']
        fin = ['lab-fw-6# ']
        for caso, lineas, evalua, sin_aplicar in (
                ('sin configuración', self.LISTA + fin, True, False), ('por secciones', self.LISTA + self.SSH + fin, True, True),
                ('con su access-group', self.LISTA + self.SSH + grupo + fin, True, False),
                ('con todos, y es de otra', self.LISTA + self.SSH + otra + fin, False, False),
                ('con todos, a medias', self.LISTA + self.SSH + otra, True, True),
                ('entera', self.LISTA + self.configuracion(), False, False),
                ('cortada', self.LISTA + self.configuracion(fin=False), True, True),
                ('un filtro la quitó', self.LISTA + self.configuracion(' | exclude access-group'), True, True),
                ('otro filtro', self.LISTA + self.configuracion(' | exclude crypto'), False, False),
                ('otro filtro, cortada', self.LISTA + self.configuracion(' | exclude crypto', fin=False), True, True)):
            with self.subTest(caso):
                version = ['lab-fw-6# show version', 'Cisco Adaptive Security Appliance Software Version 9.16(4)',
                           'Hardware:   ASA5516, 8192 MB RAM']
                run = self.rapido({'fw.txt': version + lineas}, C.ZONAS, C.REDES)
                self.assertEqual(len(self.hallazgos(run, self.asa.did, 'FW-01')), int(evalua))
                self.assertEqual([v['unapplied'] for v in run.rule_views[self.asa.did]], [sin_aplicar] * evalua)

    def con_fw13(self):
        """FW-13 y FW-14 en el motor. Cuando evaluate_checks ya llama a ot_access, tiene que llamar detrás a unapplied_acls."""
        P.con_catalogo(self)
        if not P.ENGANCHADO:
            antes = P.Motor.firewall

            def firewall(eng, dev, views):
                antes(eng, dev, views)
                eng.unapplied_acls(dev, views)

            parche = mock.patch.object(P.Motor, 'firewall', firewall)
            parche.start()
            self.addCleanup(parche.stop)

    DOS = ['access-list IN_A extended permit tcp any4 any4 eq 502', 'access-list IN_A extended permit tcp any4 any4 eq 3389',
           'access-list IN_B extended permit tcp any4 any4 eq 443', 'access-list VPN extended permit ip any4 any4',
           'access-group IN_A in interface A_NET', 'access-group IN_B in interface B_NET']

    def test_filtro_que_esconde_un_access_group(self):
        """Ver el access-group de una ACL no prueba que se vean todos: la que no se vio se evalúa y se nombra, y con ella
        quedan en parte todas las verificaciones que miran las reglas."""
        self.con_fw13()
        p, todas = 'lab-fw-6# ', {'IN_A', 'IN_B', 'VPN'}
        entera = self.asa.captura([], aplicada='')[0]['fw.txt']
        fin = next(i for i, x in enumerate(entera) if x.startswith(': end'))
        conf = [x for x in entera[1:fin] if x] + self.DOS + [': end']
        lista = [p + 'show access-list'] + [
            '%s line %d %s (hitcnt=3) 0x0000000%d ' % (' '.join(x.split()[:2]), n, ' '.join(x.split()[2:]), n)
            for n, x in ((1, self.DOS[0]), (2, self.DOS[1]), (1, self.DOS[2]), (1, self.DOS[3]))]
        run, grupo = p + 'show running-config', [x for x in self.DOS if x.startswith('access-group')]
        for cmd, lineas, sin_ver in (
                (run, conf, set()), (run + ' | exclude crypto', conf, set()), (run + ' access-group', grupo, set()),
                (run + ' | include access-group', grupo, set()),
                (run + ' | include access-group', grupo + ['<--- More --->'], todas),
                (run + ' interface | include nameif|access-group', [x for x in conf if 'nameif' in x], todas),
                (run + ' | include B_NET', [x for x in conf if 'B_NET' in x], todas),
                (run + ' | include access-group IN.B', grupo[1:], {'IN_A', 'VPN'}),
                (run + ' | exclude IN.A', [x for x in conf if 'IN_A' not in x], {'IN_A'}),
                (run + ' | exclude A.NET', [x for x in conf if 'A_NET' not in x], todas),
                (run + ' | begin access-group IN.B', conf[conf.index(grupo[1]):], todas),
                (run + ' access-group IN_B', grupo[1:], todas), (run, conf[:conf.index(grupo[1])], todas)):
            with self.subTest(cmd, lineas=len(lineas)):
                version = [p + 'show version', 'Cisco Adaptive Security Appliance Software Version 9.16(4)',
                           'Hardware:   ASA5516, 8192 MB RAM']
                run_ = self.rapido({'fw.txt': version + lista + [cmd] + lineas + [p]}, C.ZONAS, C.REDES)
                vistas = run_.rule_views[self.asa.did]
                self.assertEqual(set(v['acl'] for v in vistas if v['unapplied']), sin_ver)
                self.assertEqual('VPN' in [v['acl'] for v in vistas], 'VPN' in sin_ver)
                for check, objeto in (('FW-10', 'IN_A line 1'), ('FW-13', 'IN_A line 2')):
                    self.assertIn(objeto, [h['object'] for h in self.hallazgos(run_, self.asa.did, check)])
                texto = 'access-group not fully captured for ' + ', '.join(sorted(sin_ver))
                for check in ('FW-01', 'FW-02', 'FW-03', 'FW-04', 'FW-10', 'FW-13', 'FW-14'):   # FW-05 y FW-06 son de FTD
                    evaluada, motivo = self.cobertura(run_, self.asa.did, check)
                    if sin_ver:
                        self.assertEqual((evaluada, motivo.count(texto)), ('no', 1), (check, motivo))
                        self.assertTrue(motivo.startswith('partly evaluated: '), motivo)
                    else:
                        self.assertEqual((evaluada, motivo), ('yes', 'evaluated'), check)

    def test_control_plane_en_dos_capturas(self):
        """Dos capturas unidas, en los dos órdenes, dicen lo mismo que una con todas sus líneas."""
        lineas = ['access-group X in interface %s%s' % (n, c) for n in ('A_NET', 'B_NET') for c in ('', ' control-plane')]
        partes = [x for n in range(4) for x in itertools.combinations(lineas, n)]

        def lee(*capturas):
            devs = []
            for captura in capturas:
                devs.append(N.DeviceData())
                devs[-1].acl_meta['X'] = {'applied': []}   # la que deja show access-list
                for linea in captura:
                    config_asa._aplicar_acl(devs[-1], linea.split())
            for otro in devs[1:]:
                devs[0].merge(otro)
            meta = devs[0].acl_meta['X']
            return set(meta['applied']), set(meta.get('cp_only', ())), bool(meta.get('control_plane')), V._transit(meta) and set(
                V._transit(meta))

        for a, b in itertools.product(partes, repeat=2):
            self.assertEqual(lee(a, b), lee(a + b), (a, b))
        for orden in ((lineas[0], lineas[3]), (lineas[3], lineas[0])):   # de paso en IT; solo de control en OT
            archivos = {}
            for nombre, aplicada in zip('ab', orden):
                archivos[nombre + '.txt'] = self.asa.captura(
                    [Regla(['any'], [OT], [MODBUS])], aplicada=aplicada.replace(' X ', ' IN_A '))[0]['fw.txt']
            run = self.rapido(archivos, C.ZONAS, C.REDES)
            self.assertEqual([v['src_domains'] for v in run.rule_views[self.asa.did]], [{'IT'}], orden)
            self.assertEqual([h['object'] for h in self.hallazgos(run, self.asa.did, 'FW-10')], ['IN_A line 1'])


class TestSombra(C._Reglas):
    """D-46 y D-155: qué compara FW-03 y que lo haga igual de bien con miles de reglas."""

    def test_puerto_de_origen(self):
        """Escrito en la regla o en un objeto de servicio, con todo protocolo que tiene puertos."""
        asa = C.PLATAFORMAS[0]
        for proto in ('tcp', 'udp', 'sctp'):
            for origen, tapa in (('eq 2905', True), ('eq 2906', False), ('', False)):
                sueltas = ['access-list IN_A extended permit %s any4 %s any4 eq 502' % (proto, x) for x in ('eq 2905', origen)]
                objetos = [x for k, o in enumerate(('eq 2905', origen)) for x in (
                    'object service S%d' % k, ' service %s %sdestination eq 502' % (proto, 'source %s ' % o if o else ''))]
                for extra in (sueltas, objetos + ['access-list IN_A extended permit object S%d any4 any4' % k for k in (0, 1)]):
                    with self.subTest(extra):
                        archivos = asa.captura([])[0]
                        i = archivos['fw.txt'].index('access-group IN_A in interface A_NET')
                        archivos['fw.txt'][i:i] = extra
                        run = self.rapido(archivos, C.ZONAS, C.REDES)
                        self.assertEqual([h['object'] for h in self.hallazgos(run, asa.did, 'FW-03')], ['IN_A line 2'] * tapa)

    @staticmethod
    def de_una_en_una(views):
        """La definición: cada ACE contra todas las anteriores, sin descartar nada por sus números."""
        aces = sorted(((a.index, k, a, v) for k, v in enumerate(views) for a in v['aces']), key=lambda x: x[:2])

        def tapan(v, duda):
            out = []
            for a in v['aces']:
                out.append(next((bv for i, _k, b, bv in aces if i < a.index and bv is not v and bv['acl'] == v['acl'] and
                                 V.ace_covers(b, a, duda)), None))
            return [] if None in out else out

        espera = {}
        for v in views:
            seguras = v['category'] == 'user' and v['aces'] and not v['capped'] and tapan(v, False) or []
            posibles = v['category'] == 'user' and not v['capped'] and not seguras and tapan(v, True) or []
            espera[v['object']] = (sorted(set(b['object'] for b in seguras)),
                                   any(b['is_permit'] != v['is_permit'] for b in seguras), posibles)
        dudosas = set()
        for v in views:
            if espera[v['object']][2]:
                culpables = [x['object'] for x in espera[v['object']][2] + [v]
                             if x['category'] == 'user' and any(a.unread() for a in x['aces'])]
                dudosas.update(culpables or [v['object']])
        return dict((k, x[:2] + (k in dudosas,)) for k, x in espera.items())

    def test_igual_que_de_una_en_una(self):
        azar = random.Random(180)
        redes = [ipaddress.ip_network(x) for x in ('10.0.0.0/8', '10.1.0.0/16', '10.1.1.0/24', '10.1.1.7/32', '192.168.5.0/24',
                                                   '2001:db8::/32', '2001:db8:1::9/128')]
        dirs = redes * 2 + [V.ANY] * 5 + [V.ANY6, V.UNREAD, V.PROPIO, V.SOMEWHERE]
        puertos = [V.FULL_PORTS] * 4 + [(23, 23), (20, 30), (502, 502), V.UNREAD]
        base = V.NAce(types.SimpleNamespace(objects=[]), {'action': 'permit'}, 'x', 0)
        vistos = [0, 0, 0]
        for vuelta in range(700):
            strict, n, views = azar.random() < .3, 0, []
            for k in range(azar.randint(2, 14)):
                aces = []
                for _ in range(azar.choice((0, 1, 1, 1, 2, 3))):
                    n += azar.randint(0, 1)
                    proto = azar.choice((None, None, 'tcp', 'tcp', 'udp', 'sctp', 'icmp', 'gre', V.UNREAD))
                    con = proto in V.PORTED or azar.random() < .2   # a ip no se le miran
                    aces.append(base.but(
                        index=n, src=azar.choice(dirs), dst=azar.choice(dirs), proto=proto, strict=strict,
                        sport=azar.choice(puertos) if con else V.FULL_PORTS, dport=azar.choice(puertos) if con else V.FULL_PORTS,
                        icmp_type=azar.choice(('', 'echo', 'unreachable', 'unreachable 4')) if proto == 'icmp' else '',
                        src_if=azar.choice(('', '', 'a', 'b', V.UNREAD)), conditional=azar.random() < .08))
                n += 1
                views.append(dict(object='r%d' % k, acl=azar.choice('AAB'), aces=aces,
                                  category=azar.choice(('user',) * 6 + ('default',)), capped=azar.random() < .05,
                                  is_permit=azar.random() < .6, shadowed_by=[], shadow_kind='', shadow_doubt=False,
                                  platform='cisco_asa', section='', action='permit'))
            azar.shuffle(views)
            espera = self.de_una_en_una(views)
            A.compute_shadowing(views)
            for v in views:
                tapada = sorted(v['shadowed_by'])
                self.assertEqual((tapada, v['shadow_kind'] == 'conflicting', v['shadow_doubt']), espera[v['object']],
                                 (vuelta, v['object']))
                self.assertEqual(bool(v['shadow_kind']), bool(tapada))
                vistos = [x + y for x, y in zip(vistos, (bool(tapada), v['shadow_kind'] == 'conflicting', v['shadow_doubt']))]
        self.assertGreater(min(vistos), 20)

    def test_solo_se_comparan_las_que_caben(self):
        """1500 reglas de un equipo a otro: antes, un millón de comparaciones caras."""
        views, dev = [], types.SimpleNamespace(objects=[], device_id='x', platform='cisco_asa')
        for i in range(1500):
            v = V._new_view(dev, 'r%d' % i, '', 'user', 'permit', '')
            fila = {'action': 'permit', 'protocol': 'tcp', 'src': '10.110.%d.%d' % (i // 250, 1 + i % 250),
                    'dst': '10.120.%d.%d' % (i % 7, 1 + i % 200), 'dst_port': str(1000 + i % 900)}
            v['aces'] = [V.NAce(dev, fila, v['object'], i)]
            views.append(v)
        views.append(dict(views[7], object='r7 otra vez', aces=[views[7]['aces'][0].but(index=2000)], shadowed_by=[]))
        with mock.patch.object(A, 'ace_covers', side_effect=V.ace_covers) as caras:
            A.compute_shadowing(views)
        self.assertEqual([(v['object'], v['shadowed_by']) for v in views if v['shadowed_by']], [('r7 otra vez', ['r7'])])
        self.assertLess(caras.call_count, 10)

    def test_tablas_grandes_de_pf(self):
        """Una tabla en varias reglas: cada dirección se lee una vez, y las ACE son las mismas que leyendo cada fila."""
        redes = ['10.80.%d.%d' % (i // 200, 1 + i % 200) for i in range(600)] + ['10.80.9.0/24', 'sin.leer.example']
        dev = X.equipo([('pf table', 'LISTA', redes)])
        dev.device_id, dev.platform = 'x', 'pfsense'
        dev.pf_rules = [
            dict(label='r%d' % i, line=i, category='user', action='pass', direction=d, interface=z, protocol=p, src='<LISTA>',
                 dst='any', src_port='', dst_port=x, ref='') for i, (d, z, p, x) in enumerate((
                     ('in', 'igb1', 'tcp', '23'), ('in', 'igb1 igb2', 'tcp/udp', '1:50'), ('out', 'igb2', 'icmp', 'echoreq'),
                     ('', '', '', '')))]
        with mock.patch.object(V, '_finish_view_domains'), \
                mock.patch.object(V, 'norm_addr', side_effect=V.norm_addr) as leidas:
            views = V.build_pf_views(None, dev)
        self.assertLess(leidas.call_count, len(redes) + 30)
        ext = V.Extremos(dev)
        for v, r in zip(views, dev.pf_rules):
            zonas, entra = r['interface'].split() or [''], r['direction'] != 'out'
            filas, _tope = V.combinaciones(V.protocolos(r['protocol']), ext.redes(r['src']), ext.redes(r['dst']), ext.puertos(''),
                                           ext.puertos(r['dst_port']), V.TOPE_COMBINACIONES // len(zonas))
            esperadas = [V.NAce(dev, {'protocol': p, 'src': o, 'dst': d, 'src_port': sp, 'dst_port': dp, 'action': 'pass',
                                      'src_if': z if entra else '', 'dst_if': '' if entra else z}, v['object'], r['line'])
                         for z in zonas for p, o, d, sp, dp in filas]
            self.assertGreater(len(filas), 600)
            self.assertEqual(*[[[getattr(x, k) for k in x.__slots__] for x in aces] for aces in (v['aces'], esperadas)])


class TestTope(C._Reglas):
    """D-156: 100 reglas de 40 × 60 × 10, 2.4 millones de combinaciones, en toda plataforma."""

    PUERTOS = [502, 23, 443, 102, 44818, 2222, 20000, 80, 22, 8443]

    def medir(self, did, da):
        vistas = [v for v in self.run_.rule_views[did] if v['category'] == 'user']
        self.assertEqual((len(vistas), len(self.hallazgos(self.run_, did, 'FW-10'))), (100, da))
        for v in vistas:
            self.assertTrue(v['capped'])
            self.assertLessEqual(len(v['aces']), V.ACE_EXPANSION_CAP)
            self.assertEqual([len(set(getattr(a, k) for a in v['aces'])) for k in ('src', 'dst', 'dport')], [40, 60, 10])

    def test_asa_ftd_y_pdf(self):
        a, b = [[red.replace('0/24', '%d/32' % (i + 1)) for i in range(n)] for red, n in ((IT, 40), (OT, 60))]
        for p in C.PLATAFORMAS:
            if p.varios:
                with self.subTest(p.did):
                    self.evaluar(p, [Regla(a, b, [('tcp', x) for x in self.PUERTOS])] * 100)
                    if p.did == 'acp-lab-acp':   # ahí los valores se cuentan sobre las listas de la regla
                        self.assertLessEqual(max(len(v['aces']) for v in self.run_.rule_views[p.did]), V.ACE_EXPANSION_CAP)
                        self.assertEqual(len(self.dan('FW-10')), 100)
                    else:
                        self.medir(p.did, 100)

    def test_acl_de_ftd_con_objetos(self):
        objetos = ['object-group network GA'] + [' network-object host 10.80.1.%d' % (i + 1) for i in range(40)] + \
            ['object-group network GB'] + [' network-object host 10.80.2.%d' % (i + 1) for i in range(60)] + \
            ['object-group service GP tcp'] + [' port-object eq %d' % x for x in self.PUERTOS]
        acl = ['access-list CSM_FW_ACL_ advanced permit tcp ifc Z-IT object-group GA ifc Z-OT object-group GB object-group GP '
               'rule-id %d' % (268440000 + i) for i in range(100)]
        self.run_ = self.rapido({'ftd.txt': VERSION + ['> show running-config', ': Saved', 'NGFW Version 7.0.5', '!',
                                                       'hostname ' + FTD, '!'] + objetos + acl + [': end', '> ']}, ZONAS, [])
        self.medir(FTD, 100)

    def test_alias_de_pf(self):
        listas = (('GA', 'host', ['10.80.1.%d' % (i + 1) for i in range(40)]),
                  ('GB', 'host', ['10.80.2.%d' % (i + 1) for i in range(60)]), ('GP', 'port', map(str, self.PUERTOS)))
        alias = [x for nombre, tipo, valores in listas for x in (
            '<alias>', '<name>%s</name>' % nombre, '<type>%s</type>' % tipo, '<address>%s</address>' % ' '.join(valores),
            '</alias>')]
        reglas = [x for i in range(100) for x in X.regla_xml(
            ('<address>GA</address>',), ('<address>GB</address>', '<port>GP</port>'), nombre='r%d' % i)]
        self.run_ = self.rapido({'config-pf-lab.xml': X.config(reglas, alias=alias)}, ['*,CORP,IT', '*,CTRL,OT'], C.REDES)
        did = next(iter(self.run_.rule_views))
        self.medir(did, 100)


if __name__ == '__main__':
    unittest.main()
