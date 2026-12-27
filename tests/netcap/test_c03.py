# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-03): contadores, registro e IPS por regla del cortafuegos, y configuración de ASA. Solo muestras
sintéticas."""

import itertools
import os
import sys
import unittest
from unittest import mock

from tests.netcap import test_p08 as P8
from tests.netcap.test_v180_dominios import N, _Mapas

from netcap.fuentes import PARTE  # noqa: E402

FW, FTD, PF = 'lab-fw-3', P8.DID, 'lab-pf-3'
ZONAS = ['*,WAN,EXTERNAL', '*,CORP,IT', '*,CTRL,OT'] + P8.ZONAS[1:]
REDES = ['172.17.0.0/16,IT', '192.168.50.0/24,OT']
TELNET = 'access-list %s extended permit tcp 172.17.1.0 255.255.255.0 host 192.168.50.17 eq telnet'
CAMPOS = dict(source_zones='Z-IT', destination_zones='Z-OT', source_networks=P8.RED_A, destination_networks=P8.RED_B)


def sin_salidas(run, opts, *_args):
    open(os.path.join(opts.output, 'local_only', 'run.log'), 'w').close()
    run.secret_scan = {'result': 'ok'}


class _Base(_Mapas):

    def correr(self, archivos, zonas=ZONAS, redes=REDES, **opciones):
        with mock.patch.object(sys.modules[N.run_pipeline.__module__], 'write_outputs', sin_salidas):
            return super().correr(archivos, zonas, redes, **opciones)

    def objetos(self, run, did, check):
        return sorted(f['object'] for f in self.hallazgos(run, did, check))


# ---------------------------------------------------------------- ASA
def config(*lineas, cmd='show running-config', cierre=True):
    out = ['%s# %s' % (FW, cmd), ': Saved', ':', 'ASA Version 9.16(4)', '!', 'hostname ' + FW, '!']
    for i, (nombre, ip) in enumerate((('WAN', '198.51.100.2'), ('CORP', '172.17.1.1'), ('CTRL', '192.168.50.1'))):
        out += ['interface GigabitEthernet1/%d' % (i + 1), ' nameif ' + nombre, ' security-level 50',
                ' ip address %s 255.255.255.0' % ip, '!']
    return out + list(lineas) + ([': end', ''] if cierre else []) + [FW + '# ']


def lista(acl, *filas):
    """show access-list de una ACL; filas: (línea de la configuración, contador)."""
    out = ['%s# show access-list %s' % (FW, acl), 'access-list %s; %d elements; name hash: 0x1' % (acl, len(filas))]
    for i, (f, n) in enumerate(filas):
        out.append('%s (hitcnt=%d) 0x%08x' % (f.replace(' extended', ' line %d extended' % (i + 1)), n, i + 1))
    return out + [FW + '# ']


class TestAplicaciones(_Base):
    """D-28: 'control-plane' es de cada aplicación, no de la ACL."""

    def meta(self, *lineas):
        run = self.correr({'a.txt': config(TELNET % 'COMUN', *lineas)})
        return run, run.registry[FW].acl_meta['COMUN']

    def test_en_cualquier_orden(self):
        paso, control = 'access-group COMUN in interface CORP', 'access-group COMUN in interface CORP control-plane'
        otra = 'access-group COMUN in interface CTRL control-plane'
        for lineas, solo, todas in (((paso,), set(), False), ((control,), {'in:CORP'}, True), ((paso, control), set(), False),
                                    ((control, paso), set(), False), ((control, otra), {'in:CORP', 'in:CTRL'}, True),
                                    ((paso, otra), {'in:CTRL'}, False), ((otra, control, paso), {'in:CTRL'}, False),
                                    (('access-group COMUN global', otra), {'in:CTRL'}, False),
                                    ((paso + ' per-user-override', control), set(), False)):
            run, meta = self.meta(*lineas)
            self.assertEqual((meta['cp_only'], meta['control_plane']), (solo, todas), lineas)
            # A1-7: la que también filtra el paso se evalúa; la que solo filtra lo que va al equipo, no
            self.assertEqual(self.objetos(run, FW, 'FW-04'), [] if todas else ['COMUN line 1'], lineas)


class TestSnmp(_Base):
    """D-47: host y host-group, con las mismas formas. D-104: 'no snmp-server enable' las apaga."""

    def test_host_y_grupo(self):
        for que, modo, (fin, version) in itertools.product(
                ('host CORP 172.17.1.9', 'host-group CORP NMS'), ('', ' trap', ' poll'),
                ((' community *****', 'v1'), (' community ***** version 2c', 'v1'), (' community ***** version 1 udp-port 162', 'v1'),
                 (' version 3 lector', 'v3'), ('', None))):
            linea = 'snmp-server ' + que + modo + fin
            run = self.correr({'a.txt': config(linea)})
            cfg = run.registry[FW].cfg
            self.assertEqual((len(cfg['snmp_v12']), len(cfg['snmp_v3'])), (int(version == 'v1'), int(version == 'v3')), linea)
            self.assertEqual(len(self.hallazgos(run, FW, 'MG-04')), int(version == 'v1'), linea)

    def test_una_interfaz_con_nombre_de_palabra_clave(self):
        cfg = self.correr({'a.txt': config('snmp-server host version 172.17.1.9 community ***** version 2c')}).registry[FW].cfg
        self.assertEqual((len(cfg['snmp_v12']), len(cfg['snmp_v3'])), (1, 0))

    def test_apagado(self):
        lineas = ['snmp-server host CORP 172.17.1.9 community ***** version 2c', 'snmp-server community *****']
        for i in range(3):
            run = self.correr({'a.txt': config(*(lineas[:i] + ['no snmp-server enable'] + lineas[i:]))})
            self.assertEqual(self.hallazgos(run, FW, 'MG-04'), [])
        # solo apaga las de su propia configuración, en cualquier orden
        otra, esta = config(lineas[0], cmd='show startup-config')[:-1], config(lineas[1], 'no snmp-server enable')[:-1]
        for texto in (otra + esta, esta + otra):
            cfg = self.correr({'a.txt': texto + [FW + '# ']}).registry[FW].cfg
            self.assertEqual([x['value'].split()[1] for x in cfg['snmp_v12']], ['host'])
        for otra in ('snmp-server enable', 'no snmp-server enable traps', 'no snmp-server contact'):
            self.assertEqual(len(self.hallazgos(self.correr({'a.txt': config(otra, *lineas)}), FW, 'MG-04')), 1, otra)


class TestRegistroApagado(_Base):
    """D-104: 'logging host' no envía nada sin 'logging enable' o, en un ASA, sin 'logging trap'."""
    HOST, ON, TRAP = 'logging host CORP 172.17.1.8', 'logging enable', 'logging trap informational'

    def cfg(self, *lineas, ngfw=False, **k):
        texto = [x.replace('ASA Version', 'NGFW Version') if ngfw else x for x in config(*lineas, **k)]
        cfg = self.correr({'a.txt': texto}).registry[FW].cfg
        self.assertEqual(len(cfg['logging_hosts']), lineas.count(self.HOST))   # se conservan
        return [x['value'] for x in cfg['logging_off']], len(cfg['logging_unseen'])

    def test_falta_una_de_las_dos(self):
        for n in range(4):
            for lineas in itertools.permutations((self.HOST, self.ON, self.TRAP), n):
                apagado = self.HOST in lineas and n < 3
                self.assertEqual(self.cfg(*lineas), ([self.HOST] if apagado else [], 0), lineas)

    def test_que_enciende_el_envio(self):
        for linea, si in (('logging trap 6', True), ('logging trap LISTA', True), ('logging class vpn trap errors', True),
                          ('logging class auth buffered debugging trap 3', True), ('logging class vpn buffered errors', False),
                          ('logging buffered informational', False), ('logging trap', False), ('no logging trap', False)):
            self.assertEqual(self.cfg(self.HOST, self.ON, linea), ([] if si else [self.HOST], 0), linea)

    def test_un_ftd_no_necesita_trap(self):
        self.assertEqual(self.cfg(self.HOST, self.ON, ngfw=True), ([], 0))
        self.assertEqual(self.cfg(self.HOST, self.TRAP, ngfw=True), ([self.HOST], 0))
        self.assertEqual(self.cfg(self.HOST, self.ON, 'access-group CSM_FW_ACL_ global'), ([], 0))

    def test_apagado_escrito(self):
        for lineas in ((self.HOST, 'no logging enable'), ('no logging enable', self.HOST)):
            for cierre in (True, False):
                self.assertEqual(self.cfg(*lineas, cierre=cierre), (['no logging enable'], 0))

    def test_no_se_afirma_si_no_se_ve_entera(self):
        """Con un filtro que pudo quitar la línea que falta, queda en duda (logging_unseen)."""
        for falta, quitan in ((self.ON, ('enable',)), (self.TRAP, ('trap', 'debugging', 'class', 'vpn', 'logging trap'))):
            lineas = [self.HOST] + [x for x in (self.ON, self.TRAP) if x != falta]
            self.assertEqual(self.cfg(*lineas, cierre=False), ([], 0))
            for cmd in ('show running-config logging', 'show startup-config'):
                self.assertEqual(self.cfg(*lineas, cmd=cmd), ([], 0), cmd)
            for cmd in ['| include logging host'] + ['| exclude ' + x for x in quitan]:
                self.assertEqual(self.cfg(*lineas, cmd='show running-config ' + cmd), ([], 1), cmd)
            for cmd in ('| no-more', '| exclude password', '| exclude ' + N.RUNNING_CONFIG_FILTER.split('exclude ')[-1]):
                self.assertEqual(self.cfg(*lineas, cmd='show running-config ' + cmd), ([self.HOST], 0), cmd)
        self.assertEqual(self.cfg(self.HOST, self.ON, self.TRAP, cmd='show running-config | exclude trap'), ([], 0))


class TestRutas(_Base):
    """D-55: las formas de 'route'."""

    def test_cada_forma(self):
        red = '10.9.0.0 255.255.0.0'
        for linea, espera in (
                ('route CORP %s 172.17.1.66' % red, ('static_config', '172.17.1.66', 'CORP', '1')),
                ('route CORP %s 172.17.1.66 20 track 1' % red, ('static_config', '172.17.1.66', 'CORP', '20')),
                ('route Null0 %s' % red, ('static_config', '', 'Null0', '1')),
                ('route null0 %s 250' % red, ('static_config', '', 'null0', '250')),
                ('route CORP %s Null0' % red, ('static_config', '', 'Null0', '1')),
                ('route CORP %s Null0 250' % red, ('static_config', '', 'Null0', '250')),
                ('route CORP 0.0.0.0 0.0.0.0 172.17.1.67 tunneled', ('tunneled', '172.17.1.67', 'CORP', '255')),
                ('route CORP 0.0.0.0 0.0.0.0 172.17.1.67 1 tunneled', ('tunneled', '172.17.1.67', 'CORP', '1'))):
            run = self.correr({'a.txt': config(linea)})
            self.assertEqual([(r['table'], r['next_hop'], r['interface'], r['ad']) for r in run.tables['routes']], [espera], linea)

    def test_una_tunneled_sin_arp(self):
        """RT-01 mira el siguiente salto de una ruta 'tunneled': está en la tabla global, no en una VRF de ese nombre."""
        ruta = config('route CORP 0.0.0.0 0.0.0.0 172.17.1.67 tunneled')
        for ip, espera in (('172.17.1.99', ['172.17.1.67']), ('172.17.1.67', [])):
            arp = [FW + '# show arp', '\tCORP %s 0011.2233.4455 21' % ip, FW + '# ']
            for archivos in ({'a.txt': ruta[:-1] + arp}, {'a.txt': ruta, 'b.txt': arp}, {'a.txt': arp, 'b.txt': ruta}):
                run = self.correr(archivos)
                self.assertEqual((self.objetos(run, FW, 'RT-01'), self.cobertura(run, FW, 'RT-01')), (espera, ('yes', 'evaluated')))


class TestContadoresAsa(_Base):
    """D-52: FW-02 dice de qué ACL no hay contadores."""
    APLICADAS = ['access-group %s in interface %s' % x for x in (('CORP_in', 'CORP'), ('CTRL_in', 'CTRL'))]

    def test_una_de_varias(self):
        cfg = config(TELNET % 'CORP_in', TELNET % 'CTRL_in', *self.APLICADAS)
        una, otra = lista('CORP_in', (TELNET % 'CORP_in', 0)), lista('CTRL_in', (TELNET % 'CTRL_in', 7))
        for archivos, espera in (((cfg,), ('no', 'no hit counters')), ((cfg, una, otra), ('yes', 'evaluated')),
                                 ((cfg, una), ('no', PARTE + 'no hit counters for CTRL_in')),
                                 ((cfg, otra), ('no', PARTE + 'no hit counters for CORP_in'))):
            for orden in (archivos, archivos[::-1]):
                run = self.correr(dict(zip(('a.txt', 'b.txt', 'c.txt'), orden)))
                self.assertEqual(self.cobertura(run, FW, 'FW-02'), espera)
                self.assertEqual(self.objetos(run, FW, 'FW-02'), ['CORP_in line 1'] if una in archivos else [])

    def test_aplicada_sin_ninguna_regla_a_la_vista(self):
        grupos = [FW + '# show running-config access-group'] + self.APLICADAS + ['access-group AL_EQUIPO in interface WAN control-plane']
        run = self.correr({'a.txt': grupos + lista('CORP_in', (TELNET % 'CORP_in', 3))})
        self.assertIn('no hit counters for CTRL_in', self.cobertura(run, FW, 'FW-02')[1])
        self.assertNotIn('AL_EQUIPO', self.cobertura(run, FW, 'FW-02')[1])

    def test_una_regla_inactiva_no_cuenta(self):
        run = self.correr({'a.txt': config(TELNET % 'CORP_in', *self.APLICADAS[:1]),
                           'b.txt': lista('CORP_in', (TELNET % 'CORP_in' + ' inactive', 0), (TELNET % 'CORP_in', 2))})
        self.assertEqual((self.objetos(run, FW, 'FW-02'), self.cobertura(run, FW, 'FW-02')), ([], ('yes', 'evaluated')))


class TestSinDominio(_Base):
    """D-135: FW-04 cuenta, como FW-10, la regla que solo cruza por un lado sin dominio, y conserva su hallazgo."""

    def test_mapa_ausente_o_incompleto(self):
        lineas = config(TELNET % 'ENTRA', 'access-group ENTRA in interface CORP')
        archivos = {'a.txt': [x.replace('CORP', 'A_NET').replace('CTRL', 'B_NET') for x in lineas]}   # nombres que no dicen nada
        nombrada = ('no', PARTE + '1 rule without a domain: ENTRA line 1')
        for zonas, redes, sev, espera in (
                (None, REDES, ['high'], ('yes', 'evaluated')), (['*,A_NET,IT', '*,B_NET,OT'], None, ['high'], ('yes', 'evaluated')),
                (None, None, [], nombrada), (['*,A_NET,IT'], None, ['medium'], nombrada), (['*,B_NET,OT'], None, ['medium'], nombrada)):
            run = self.correr(archivos, zonas, redes)
            self.assertEqual([f['severity'] for f in self.hallazgos(run, FW, 'FW-04')], sev, zonas)
            self.assertEqual(self.cobertura(run, FW, 'FW-04'), espera, zonas)


# ---------------------------------------------------------------- FTD
def ftd(*reglas, antes=()):
    return ['> show version', P8.titulo(FTD), 'Model                     : Cisco Firepower 1140 Threat Defense (78) Version 7.0.5 (Build 72)',
            ''] + list(antes) + ['> show access-control-config'] + P8.salida(*reglas) + ['> ']


def cambia(regla, *cambios):
    """La regla con esas líneas cambiadas: (principio, línea nueva o None para quitarla)."""
    out = []
    for ln in regla:
        nueva = next((n for p, n in cambios if ln.strip().startswith(p)), ln)
        out += [] if nueva is None else [nueva]
    return out


def acl_ftd(*reglas):
    """show access-list de un FTD; reglas: (rule-id, nombre, acción, contador)."""
    out = ['> show access-list', 'access-list CSM_FW_ACL_; %d elements; name hash: 0x4a69e3f3' % len(reglas)]
    for rid, nombre, accion, n in reglas:
        politica = 'PREFILTER POLICY: PF-LAB' if accion == 'trust' else 'ACCESS POLICY: ACP-LAB - Mandatory'
        tipo = 'RULE: ' if accion == 'trust' else 'L7 RULE: '
        out += ['access-list CSM_FW_ACL_ line 1 remark rule-id %d: %s' % (rid, politica),
                'access-list CSM_FW_ACL_ line 2 remark rule-id %d: %s%s' % (rid, tipo, nombre),
                'access-list CSM_FW_ACL_ line 3 advanced %s tcp 172.17.0.0 255.255.0.0 192.168.50.0 255.255.255.0 eq 23 '
                'rule-id %d (hitcnt=%d) 0x%08x' % (accion, rid, n, rid)]
    return out


class TestFtd(_Base):
    TELE = P8.regla('Tele', destination_ports=P8.TEL, **CAMPOS)
    APAGA = (('DC ', '      DC                  : Disabled'), ('End ', '      End                 : Disabled'))

    def cob(self, run, check):
        return self.cobertura(run, FTD, check)

    def test_rule_hits(self):
        """R0-16: sin ACL vale 'Rule Hits'; la que no lo trae se nombra."""
        cero = cambia(self.TELE, ('Rule Hits', '    Rule Hits             : 0'))
        run = self.correr({'a.txt': ftd(cero, P8.regla('Web', destination_ports=P8.HTTPS, **CAMPOS))})
        self.assertEqual((self.objetos(run, FTD, 'FW-02'), self.cob(run, 'FW-02')), (['Tele'], ('yes', 'evaluated')))
        run = self.correr({'a.txt': ftd(cambia(self.TELE, ('Rule Hits', None)), P8.regla('Web', **CAMPOS))})
        self.assertEqual((self.objetos(run, FTD, 'FW-02'), self.cob(run, 'FW-02')),
                         ([], ('no', PARTE + 'no hit counters for Tele')))

    def test_los_dos_contadores(self):
        """Con ACL y política, sin uso es que las dos digan cero."""
        for acl, politica in itertools.product((0, 4), repeat=2):
            tele = cambia(self.TELE, ('Rule Hits', '    Rule Hits             : %d' % politica))
            run = self.correr({'a.txt': ftd(tele, antes=acl_ftd((268440001, 'Tele', 'permit', acl)))})
            self.assertEqual(len(self.hallazgos(run, FTD, 'FW-02')), int(not acl and not politica), (acl, politica))

    def test_registro_e_ips(self):
        sin = cambia(self.TELE, ('Intrusion', None), *self.APAGA)
        run = self.correr({'a.txt': ftd(sin, P8.regla('Web', destination_ports=P8.HTTPS, **CAMPOS))})
        for check in ('FW-05', 'FW-06'):
            self.assertEqual((self.objetos(run, FTD, check), self.cob(run, check)), (['Tele'], ('yes', 'evaluated')), check)

    def test_sin_la_pantalla_no_se_evaluan(self):
        run = self.correr({'a.txt': ftd()[:4] + acl_ftd((268440001, 'Tele', 'permit', 3)) + ['> ']})
        for check in ('FW-05', 'FW-06'):
            self.assertEqual((self.objetos(run, FTD, check), self.cob(run, check)),
                             ([], ('no', 'no show access-control-config captured')), check)
        run = self.correr({'a.txt': ftd()})
        for check in ('FW-05', 'FW-06'):
            self.assertEqual(self.cob(run, check), ('no', 'no rules in the captured show access-control-config'))

    def test_regla_que_solo_esta_en_la_acl(self):
        """R0-2: no se sabe su registro ni su política de intrusión. 'trust' (prefiltro) nunca tiene política."""
        run = self.correr({'a.txt': ftd(self.TELE, antes=acl_ftd(
            (268440001, 'Tele', 'permit', 3), (268440002, 'Otra', 'permit', 3), (268440003, 'Directo', 'trust', 3),
            (268440004, 'Cierra', 'deny', 3)))})
        self.assertEqual((self.objetos(run, FTD, 'FW-05'), self.cob(run, 'FW-05')), ([], ('no', PARTE + (
            '2 rules whose action or logging is not in show access-control-config: Otra, Directo'))))
        self.assertEqual((self.objetos(run, FTD, 'FW-06'), self.cob(run, 'FW-06')), (['268440003'], ('no', PARTE + (
            '1 rule whose intrusion policy is not in show access-control-config: Otra'))))

    def test_registro_a_medias(self):
        """Una regla sin sus líneas de registro no está sin registro; una cortada, solo si se ven las tres."""
        for quita, nombra in ((('Logging', 'DC ', 'Beginning', 'End ', 'Files'), True), ((), False)):
            run = self.correr({'a.txt': ftd(cambia(self.TELE, *[(q, None) for q in quita]), P8.regla('Web', **CAMPOS))})
            self.assertEqual(self.objetos(run, FTD, 'FW-05'), [])
            self.assertEqual('Tele' in self.cob(run, 'FW-05')[1], nombra)
        for hasta, da in (('End ', False), ('Files', True)):
            tele = cambia(self.TELE, *self.APAGA)
            tele = tele[:next(i for i, x in enumerate(tele) if x.strip().startswith(hasta))]
            run = self.correr({'a.txt': ftd(tele, P8.regla('Web', **CAMPOS))})
            self.assertEqual(self.objetos(run, FTD, 'FW-05'), ['Tele'] if da else [], hasta)
            self.assertEqual(self.cob(run, 'FW-05')[0], 'no')
            self.assertEqual('Tele' in self.cob(run, 'FW-05')[1], not da, self.cob(run, 'FW-05'))

    def test_regla_sin_su_accion(self):
        """P-08: la regla que perdió su línea 'Action' (código 2) pudo permitir. Cada FW queda en parte y la nombra si, permitida,
        daría su hallazgo; también si otra captura entera del mismo comando evita que la salida cuente como cortada."""
        todo = cambia(P8.regla('Tele', source_zones='Z-IT', destination_zones='Z-OT', source_networks='any',
                               destination_networks='any'), ('Action', None), ('Intrusion', None), *self.APAGA)
        for regla, checks in ((cambia(self.TELE, ('Action', None), ('Intrusion', None), *self.APAGA), ('FW-04', 'FW-05', 'FW-06')),
                              (todo, ('FW-01', 'FW-04', 'FW-05', 'FW-06', 'FW-10'))):
            run = self.correr({'a.txt': ftd(regla, P8.regla('Web', destination_ports=P8.HTTPS, **CAMPOS))})
            self.assertEqual([c['status'] for c in run.tables['commands']][1:], ['truncated'])
            for check in ('FW-01', 'FW-02', 'FW-04', 'FW-05', 'FW-06', 'FW-09', 'FW-10'):
                ev, motivo = self.cob(run, check)
                self.assertEqual((ev, motivo[:len(PARTE)]), ('no', PARTE), (check, motivo))
                self.assertIn('show access-control-config: cut', motivo)
                if check != 'FW-02' and check != 'FW-09':
                    self.assertEqual('Tele' in motivo, check in checks, (check, motivo))
            self.assertEqual([self.objetos(run, FTD, c) for c in checks], [[]] * len(checks))

    def test_sin_accion_ni_nada_mas(self):
        """De la ACL solo se ve el remark de la regla: pudo permitirlo todo."""
        lineas = ftd()[:4] + [ln for ln in acl_ftd((268440001, 'Tele', 'permit', 3), (268440002, 'Web', 'permit', 3))
                              if 'advanced' not in ln or '268440002' in ln] + ['> ']
        run = self.correr({'a.txt': lineas})
        for check in ('FW-01', 'FW-03', 'FW-04', 'FW-10'):
            self.assertIn('could not be resolved: Tele', self.cob(run, check)[1], check)


# ---------------------------------------------------------------- pfSense
class TestContadoresPf(_Base):
    """D-52: los contadores de 'pfctl -vvsr'."""

    def pf(self, *reglas):
        host = '[2.7.2-RELEASE][admin@%s.lab.example]/root: ' % PF
        out = [host + 'pfctl -vvsr']
        for i, (nombre, puerto, n) in enumerate(reglas):
            out.append('@%d pass in quick on igb1 inet proto tcp from 172.17.1.0/24 to 192.168.50.17 port = %d flags S/SA '
                       'keep state label "USER_RULE%s"' % (i, puerto, nombre and ': ' + nombre))
            if n is not None:
                out += ['  [ Evaluations: 90        Packets: %-9d Bytes: 0           States: 0     ]' % n,
                        '  [ Inserted: uid 0 pid 0 State Creations: 0     ]']
        run = self.correr({'pf.txt': out + [host]})
        return self.objetos(run, PF, 'FW-02'), self.cobertura(run, PF, 'FW-02')

    def test_contadores(self):
        self.assertEqual(self.pf(('Uno', 502, 0), ('Dos', 443, 8)), (['USER_RULE: Uno'], ('yes', 'evaluated')))
        self.assertEqual(self.pf(('Uno', 502, 0), ('Dos', 443, None)),
                         (['USER_RULE: Uno'], ('no', PARTE + 'no hit counters for USER_RULE: Dos')))
        self.assertEqual(self.pf(('Uno', 502, None)), ([], ('no', 'no hit counters')))

    def test_una_regla_en_varias_lineas(self):
        """La pantalla de pfSense escribe una regla en varias líneas seguidas: sin uso es que ninguna tenga paquetes."""
        self.assertEqual(self.pf(('Uno', 502, 0), ('Uno', 102, 8)), ([], ('yes', 'evaluated')))
        self.assertEqual(self.pf(('Uno', 502, 0), ('Uno', 102, 0))[0], ['USER_RULE: Uno'])
        self.assertEqual(self.pf(('Uno', 502, 0), ('Dos', 443, 8), ('Uno', 102, 8))[0], ['USER_RULE: Uno'])
        self.assertEqual(self.pf(('', 502, 0), ('', 102, 8))[0], ['USER_RULE'])   # sin descripción no se sabe si son la misma


if __name__ == '__main__':
    unittest.main()
