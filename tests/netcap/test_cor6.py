# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (COR-6, docs/ARQUITECTURA.md §21.7): lo que no se pudo leer de una regla de firewall cuenta y se dice,
y qué dominios vale any. Las reglas se generan por plataforma, posición y tipo de miembro. Solo muestras sintéticas."""

import ipaddress
import itertools
import os
import re
import sys
import unittest
from unittest import mock

from motor import acp_politica, fmc_acp
from motor.manejador_acp import ManejadorACP
from tests.netcap import test_v180_dominios as D

N = D.N
# los del mismo paquete que la fachada
K, V, M, P = [sys.modules[x.__module__] for x in (N.FatalError, N.NAce, N.CheckEngine, N.Extremos)]
IT, OT, DMZ = '10.80.1.0/24', '10.80.2.0/24', '10.80.3.0/24'
REDES = [IT + ',IT', OT + ',OT', DMZ + ',OT-DMZ']
ZONAS = ['*,A_NET,IT', '*,B_NET,OT', '*,C_NET,EXTERNAL', '*,igb1,IT', '*,igb2,OT', '*,igb0,EXTERNAL', '*,Z-A,IT', '*,Z-B,OT']
MODBUS, TELNET, HTTPS = ('tcp', 502), ('tcp', 23), ('tcp', 443)
ILEGIBLE = 'could not be resolved'


class Regla(object):
    """src, dst: redes en CIDR, 'any' o Crudo; srv: (protocolo, puerto), 'any' o Crudo."""

    def __init__(self, src=(IT,), dst=(OT,), srv=(MODBUS, TELNET), permite=True, **extra):
        self.src, self.dst, self.srv, self.permite, self.extra = list(src), list(dst), list(srv), permite, extra


class Crudo(str):
    """Un miembro escrito tal cual en la sintaxis de la plataforma: el que no se puede leer."""


def con_mascara(red):
    n = ipaddress.ip_network(red)
    return 'host %s' % n.network_address if n.prefixlen == 32 else '%s %s' % (n.network_address, n.netmask)


class Asa(object):
    did, varios, interfaz = 'lab-fw-6', True, True
    ilegibles = {
        'src': ['network-object object FQDN', 'network-object object NO_CAPTURADO', 'group-object NO_CAPTURADO',
                'network-object 2001:db8:6::/48', 'network-object host palabra'],
        'srv': ['service-object object NO_CAPTURADO', 'group-object NO_CAPTURADO', 'service-object tcp destination eq palabra',
                'service-object protocolo-raro']}
    ifaces = [('A_NET', '10.80.1.1', ''), ('B_NET', '10.80.2.1', ''), ('C_NET', '203.0.113.2', '')]

    @staticmethod
    def nombre(i):
        return 'IN_A line %d' % (i + 1)

    def captura(self, reglas, ifaces=None, aplicada='access-group IN_A in interface A_NET'):
        objetos, acl = ['object network FQDN', ' fqdn v4 plc.lab.example'], []
        for i, r in enumerate(reglas):
            ref = []
            for lado, valores in (('S', r.src), ('D', r.dst)):
                if valores == ['any'] or valores[0].startswith('object'):   # escrito en la propia regla
                    ref.append(valores[0])
                    continue
                objetos.append('object-group network %s%d' % (lado, i))
                objetos += [' ' + (x if isinstance(x, Crudo) else 'network-object ' + con_mascara(x)) for x in valores]
                ref.append('object-group %s%d' % (lado, i))
            srv = 'ip'
            if str(r.srv[0]).startswith('object'):
                srv = r.srv[0]
            elif r.srv != ['any']:
                srv = 'object-group P%d' % i
                objetos.append('object-group service P%d' % i)
                objetos += [' ' + (x if isinstance(x, Crudo) else 'service-object %s destination eq %d' % x) for x in r.srv]
            acl.append('access-list IN_A extended %s %s %s%s' % ('permit' if r.permite else 'deny', srv, ' '.join(ref),
                                                                r.extra.get('fin', '')))
        out = ['lab-fw-6# show running-config', ': Saved', ':', 'ASA Version 9.16(4)', '!', 'hostname lab-fw-6', '!']
        for k, (nombre, ip, mas) in enumerate(ifaces or self.ifaces):
            out += ['interface GigabitEthernet0/%d' % k] + ([' ' + mas] if mas else []) + [
                ' nameif ' + nombre, ' security-level 50', ' ip address %s 255.255.255.0' % ip, '!']
        out += ['time-range TURNO', ' periodic weekdays 8:00 to 17:00', '!'] + objetos + acl
        return {'fw.txt': out + aplicada.split('\n') + [': end', '', 'lab-fw-6# ']}, {}


class Ftd(object):
    did, varios, interfaz = 'lab-ftd-6', True, False
    ilegibles = {'src': ['plc.lab.example', 'Pais de prueba', '2001:db8:6::/48', 'FUERA (srv.lab.example)'],
                 'srv': ['PUERTO-X', 'RARO (protocol 6, port palabra)', 'OTRO (protocol raro)']}

    @staticmethod
    def nombre(i):
        return 'r%d' % i

    @staticmethod
    def titulo(texto, signo='-'):
        return ('[ %s ]' % texto).center(52, signo)

    def captura(self, reglas):
        out = ['> show version', self.titulo('lab-ftd-6'),
               'Model                     : Cisco Firepower 1140 Threat Defense (78) Version 7.0.5 (Build 72)', '-' * 52, '',
               '> show access-control-config', '', self.titulo('LAB-ACP', '='), 'Default Action            : Block', '',
               self.titulo('Rule Set: admin_category (Built-in)', '=')]
        for i, r in enumerate(reglas):
            out += [self.titulo('Rule: r%d' % i), '    Action                : ' + ('Allow' if r.permite else 'Block'),
                    '    Intrusion Policy      : ' + r.extra.get('ips', 'Balanced')]
            zonas = r.extra.get('zonas', ((), ()))
            campos = [('Source Zones', zonas[0]), ('Destination Zones', zonas[1]),
                      ('Source Networks', ['N%d (%s)' % (k, x) if x != 'any' and not isinstance(x, Crudo) else x
                                           for k, x in enumerate(r.src)]),
                      ('Destination Networks', ['N%d (%s)' % (k, x) if x != 'any' and not isinstance(x, Crudo) else x
                                                for k, x in enumerate(r.dst)]),
                      ('Destination Ports', ['P%d (protocol %d, port %d)' % (k, {'tcp': 6, 'udp': 17}[x[0]], x[1])
                                             if isinstance(x, tuple) else x for k, x in enumerate(r.srv)])]
            for campo, valores in campos:
                for k, x in enumerate(valores):
                    out.append('    %-22s%s %s' % ('' if k else campo, ' ' if k else ':', x))
            out += ['    Logging Configuration', '      DC                  : Enabled', '      End                 : Enabled',
                    '    Rule Hits             : 5', '']
        out += [self.titulo('Rule Set: root_category (Built-in)', '='), '', self.titulo('Advanced Settings', '='), '', '> ']
        return {'ftd.txt': out}, {}


class Pf(object):
    did, varios, interfaz = 'lab-pf-6', False, True
    ilegibles = {'src': ['<TABLA>', '! <TABLA>', '2001:db8:6::/48', 'palabra'], 'srv': ['port = palabra', 'port 20:palabra']}

    @staticmethod
    def nombre(i):
        return 'USER_RULE: r%d' % i

    def captura(self, reglas):
        host = '[2.7.2-RELEASE][admin@lab-pf-6.lab.example]/root: '
        out = [host + 'ifconfig -a']
        for k, (nombre, ip) in enumerate((('WAN', '203.0.113.6'), ('LAN', '10.80.1.1'), ('OPT1', '10.80.2.1'))):
            out += ['igb%d: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500' % k, '\tdescription: ' + nombre,
                    '\tinet %s netmask 0xffffff00 broadcast %s.255' % (ip, ip.rsplit('.', 1)[0]), '\tstatus: active']
        out.append(host + 'pfctl -sr')
        for i, r in enumerate(reglas):
            for proto, puerto in [(None, x) if isinstance(x, (Crudo, str)) else x for x in r.srv]:
                puerto = '' if puerto == 'any' else puerto if isinstance(puerto, Crudo) else 'port = %s' % puerto
                out.append('%s in quick %sinet %sfrom %s to %s %skeep state label "USER_RULE: r%d"' % (
                    'pass' if r.permite else 'block drop', r.extra.get('on', 'on igb1 '),
                    'proto %s ' % (proto or 'tcp') if puerto else '', r.src[0], r.dst[0], puerto + ' ' if puerto else '', i))
        return {'pf.txt': out + [host]}, {}


class Pdf(object):
    """La política del PDF, ya leída: solo cambia de dónde salen las reglas."""
    did, varios, interfaz = 'acp-lab-acp', True, False
    ilegibles = {'src': ['NO-DEFINIDO', 'FQDN', 'GEO', 'V6', 'plc.lab.example'], 'srv': ['NO-DEFINIDO', 'RARO']}

    @staticmethod
    def nombre(i):
        return 'r%d' % i

    def captura(self, reglas):
        rep = fmc_acp.ParsedReport.__new__(fmc_acp.ParsedReport)
        rep.policy, rep.created, rep.devices, rep.config, rep.rules = {'Name': 'LAB-ACP'}, '', ['lab-ftd-7'], [], []
        rep.objects = [fmc_acp.ObjectRec(t, n, [v], 9) for t, n, v in (
            ('Network', 'FQDN', 'plc.lab.example'), ('Network', 'V6', '2001:db8:6::/48'), ('Geolocation', 'GEO', 'Pais'),
            ('Port', 'RARO', 'palabra'))]
        for i, r in enumerate(reglas):
            regla = fmc_acp.Rule(i + 1, 'r%d' % i, 'Mandatory', '%d:r%d' % (i + 1, i), 7)
            regla.fields = {'Action': ['Allow' if r.permite else 'Block'], 'Intrusion Policy': ['Balanced'],
                            'Log at End of Connection': ['Yes'], 'Source Networks': r.src, 'Destination Networks': r.dst,
                            'Destination Ports': ['%s (%d)/%d' % (x[0].upper(), {'tcp': 6, 'udp': 17}[x[0]], x[1])
                                                  if isinstance(x, tuple) else x for x in r.srv]}
            for lado, zonas in zip(('Source Zones', 'Destination Zones'), r.extra.get('zonas', ((), ()))):
                regla.fields[lado] = list(zonas)
            regla.fields.update(r.extra.get('campos', {}))
            rep.rules.append(regla)

        class Manejador(ManejadorACP):

            def procesar(self, ruta, nombre):
                return {'status': 'parsed', 'message': '', 'advertencias': [], 'kind': 'acp',
                        'carga': {'nombre': nombre, 'rep': rep, 'estado': 'OK'}}

            def escribir(self, carga, transformar):
                return []

            def politicas(self, carga):
                return acp_politica.politica(rep, carga['nombre'])

            def describir(self, carga):
                return []

        return {'acp.pdf': ['%PDF-1.4']}, {'external_handlers': {'.pdf': Manejador()}}


PLATAFORMAS = [Asa(), Ftd(), Pf(), Pdf()]


def sin_salidas(run, opts, *_args):
    """En lugar de escribir el paquete, que es casi todo el tiempo de una corrida."""
    open(os.path.join(opts.output, 'local_only', 'run.log'), 'w').close()
    run.secret_scan = {'result': 'ok'}


class _Reglas(D._Mapas):

    def rapido(self, *args, **opciones):
        with mock.patch.object(sys.modules[N.run_pipeline.__module__], 'write_outputs', sin_salidas):
            return self.correr(*args, **opciones)

    def evaluar(self, p, reglas, zonas=ZONAS, redes=REDES, **captura):
        """Corre una captura con esas reglas y deja en self.run la corrida."""
        archivos, opciones = p.captura(reglas, **captura)
        with mock.patch.object(M, 'NAMED_RULES', 10 ** 6):   # el motivo nombra todas
            self.run_ = self.rapido(archivos, zonas, redes, **opciones)
        self.p = p
        return self.run_

    def dan(self, check):
        """Nombres de las reglas con ese hallazgo."""
        return set(m.group(1) for h in self.hallazgos(self.run_, self.p.did, check)
                   for m in [re.match(r'Rule "([^"]+)"', h['description'])] if m)

    def nombradas(self, check, porque=ILEGIBLE):
        """Nombres de las reglas que la cobertura cuenta como no evaluadas por ese motivo."""
        evaluada, motivo = self.cobertura(self.run_, self.p.did, check)
        m = re.search(r'(\d+) rules? [^:;]*%s[^:;]*: ((?:USER_RULE: )?[^;]+)' % re.escape(porque), motivo)
        if not m:
            return set()
        self.assertEqual(evaluada, 'no')
        self.assertTrue(motivo.startswith(M.PARTLY), motivo)
        nombres = m.group(2).split(', ')
        self.assertEqual(len(nombres), int(m.group(1)), motivo)
        return set(nombres)

    def comprobar(self, check, espera, porque=ILEGIBLE):
        """espera: por cada regla, 'da' (hallazgo), 'nombra' (en la cobertura) o 'nada'."""
        todas = [(self.p.nombre(i), e) for i, e in enumerate(espera)]
        for que, hay in (('da', self.dan(check)), ('nombra', self.nombradas(check, porque))):
            self.assertEqual(sorted(hay), sorted(n for n, e in todas if e == que), (self.p.did, check, que))


class TestIlegibles(_Reglas):
    """Cada tipo de miembro que no se puede leer, en cada posición, en las cuatro plataformas."""

    @staticmethod
    def solo(p, lado, check):
        """Qué da una regla con ese lado entero sin leer: el origen vale por la interfaz de la regla, si la tiene, y un
        extremo UNKNOWN ya cruza para FW-04, con severidad menor."""
        return 'da' if lado != 'srv' and check == 'FW-04' or lado == 'src' and p.interfaz else 'nombra'

    def test_se_cuenta_y_se_nombra_solo_si_podria_dar_el_hallazgo(self):
        for p in PLATAFORMAS:
            reglas, espera = [], {'FW-04': [], 'FW-10': []}
            for lado in ('src', 'dst', 'srv'):
                buenos = {'src': [IT], 'dst': [OT], 'srv': [MODBUS, TELNET]}[lado]
                neutros = {'src': [OT], 'dst': [IT], 'srv': [HTTPS]}[lado]
                for crudo in p.ilegibles['srv' if lado == 'srv' else 'src']:
                    casos = [([Crudo(crudo)], None)]
                    if p.varios:
                        casos += [(x, y) for m, y in ((buenos, 'da'), (neutros, 'nombra'))
                                  for x in (m + [Crudo(crudo)], [Crudo(crudo)] + m)]
                    for valores, e in casos:
                        # además, la misma regla si bloquea o si permite un servicio que no da ningún hallazgo
                        variantes = [(e, {}), ('nada', {'permite': False}), ('nada', {'srv': [HTTPS]})]
                        for y, cambio in variantes[:2 if lado == 'srv' else 3]:
                            reglas.append(Regla(**dict({lado: valores}, **cambio)))
                            for check in espera:
                                espera[check].append(y or self.solo(p, lado, check))
            self.evaluar(p, reglas)
            for check in espera:
                with self.subTest((p.did, check)):
                    self.comprobar(check, espera[check])

    def test_objeto_escrito_en_la_regla_de_asa(self):
        asa, falta = PLATAFORMAS[0], [Crudo(x) for x in ('object NO_CAPTURADO', 'object-group NO_CAPTURADO')]
        self.evaluar(asa, [Regla(**{lado: [x]}) for lado in ('src', 'dst', 'srv') for x in falta + [Crudo('object FQDN')]])
        for check in ('FW-04', 'FW-10'):
            self.comprobar(check, [self.solo(asa, lado, check) for lado in ('src', 'dst', 'srv') for _x in range(3)])
        self.evaluar(asa, [Regla(['any'], [x], ['any']) for x in falta] + [Regla([x], ['any'], ['any']) for x in falta])
        self.comprobar('FW-01', ['nombra'] * 4)

    def test_cada_puerto_de_las_listas(self):
        for p in PLATAFORMAS:
            crudo = Crudo(p.ilegibles['src'][0])
            for check, lista in (('FW-04', K.INSECURE_PORTS), ('FW-10', K.INDUSTRIAL_PORTS)):
                puertos = [(x[0], x[1]) for x in lista]
                destinos = [([OT], 'da'), ([crudo], self.solo(p, 'dst', check))] + ([([IT, crudo], 'nombra')] if p.varios else [])
                with self.subTest((p.did, check)):
                    self.evaluar(p, [Regla(dst=dst, srv=[x]) for dst, _e in destinos for x in puertos])
                    self.comprobar(check, [e for _dst, e in destinos for _x in puertos])

    def test_any_any_con_algo_sin_leer(self):
        for p in PLATAFORMAS:
            with self.subTest(p.did):
                seis, redes = [[Crudo(x) for x in p.ilegibles['src'] if ('2001:' in x or x == 'V6') == es] for es in (True, False)]
                puertos = [Crudo(x) for x in p.ilegibles['srv']]
                self.evaluar(p, [Regla(['any'], ['any'], ['any'])] + [Regla([x], ['any'], ['any']) for x in redes] +
                             [Regla(['any'], [x], ['any']) for x in redes] + [Regla([x], [IT], ['any']) for x in redes])
                self.comprobar('FW-01', ['da'] + ['nombra'] * (2 * len(redes)) + ['nada'] * len(redes))
                self.evaluar(p, [Regla([x], ['any'], ['any']) for x in seis] + [Regla(['any'], [x], ['any']) for x in seis])
                # una IPv6 no es any ni en la lectura máxima; del PDF solo se sabe que no se resolvió
                self.comprobar('FW-01', ['nombra' if p.did == 'acp-lab-acp' else 'nada'] * (2 * len(seis)))
                if p.varios:   # en pf, un puerto que no se lee sigue siendo de tcp
                    self.evaluar(p, [Regla(['any'], ['any'], [x]) for x in puertos])
                    self.assertEqual(self.dan('FW-01'), set())
                    self.assertTrue(self.nombradas('FW-01'))

    def test_horario_impide_fw01_y_no_los_demas(self):
        self.evaluar(PLATAFORMAS[0], [Regla(['any'], ['any'], ['any'], fin=' time-range TURNO'), Regla(fin=' time-range TURNO')])
        self.comprobar('FW-01', ['nombra', 'nada'])
        self.assertIn('IN_A line 2', self.dan('FW-10') & self.dan('FW-04'))

    def test_condicion_del_pdf(self):
        campos = [{f: ['Algo']} for f in acp_politica.CAMPOS_CAPA7]
        self.evaluar(PLATAFORMAS[3], [Regla(['any'], ['any'], ['any'], campos=c) for c in campos])
        self.comprobar('FW-01', ['nombra'] * len(campos))

    def test_sombra_dudosa(self):
        for p in (PLATAFORMAS[0], PLATAFORMAS[3]):   # FW-03 solo mira ACL y el PDF
            with self.subTest(p.did):
                crudo = Crudo(p.ilegibles['src'][0])
                self.evaluar(p, [Regla([crudo], srv=[MODBUS]), Regla(srv=[MODBUS]), Regla(dst=[DMZ], srv=[HTTPS])])
                self.assertEqual(self.dan('FW-03'), set())
                self.assertEqual(self.nombradas('FW-03') & {p.nombre(2)}, set())
                self.assertTrue(self.nombradas('FW-03'))

    def test_texto_exacto(self):
        crudo = Crudo('group-object NO_CAPTURADO')
        for n, fin in ((1, ''), (2, ''), (8, ''), (9, ' and 1 more'), (11, ' and 3 more')):
            archivos, _o = PLATAFORMAS[0].captura([Regla(dst=[crudo], srv=[MODBUS])] * n)
            run = (self.correr if n == 1 else self.rapido)(archivos, ZONAS, REDES)
            self.assertEqual(run.exit_code, 0)
            nombres = ', '.join('IN_A line %d' % (i + 1) for i in range(min(n, 8)))
            self.assertEqual(self.cobertura(run, 'lab-fw-6', 'FW-10'), (
                'no', 'partly evaluated: %d rule%s with a condition or object that could not be resolved: %s%s'
                % (n, '' if n == 1 else 's', nombres, fin)))

    def test_pdf_conserva_su_motivo(self):
        self.evaluar(PLATAFORMAS[3], [Regla([Crudo('NO-DEFINIDO')]), Regla()])
        self.assertEqual(self.cobertura(self.run_, 'acp-lab-acp', 'FW-10'), (
            'no', 'partly evaluated: 1 rule with a condition or object that could not be resolved: r0; '
            'evaluated from the PDF (2 rules)'))

    def test_regla_cortada_a_la_mitad(self):
        """COR-8 marca la regla cortada (ar['cut']): ni lo que falta ni el último campo son any."""
        campos = {'action': ['Allow'], 'source networks': ['N (%s)' % IT], 'destination networks': ['N (%s)' % OT]}
        for cortada in (False, True):
            filas = V.filas({'fields': campos, 'cut': cortada}, 'permit')
            self.assertEqual(set(f['protocol'] for f in filas), {'object ?' if cortada else 'ip'})
            self.assertEqual(set(f['src'] for f in filas), {IT})
            self.assertEqual(set(f['dst'] for f in filas), {OT, V.UNREAD} if cortada else {OT})

    def test_regla_cortada_sin_su_politica_de_intrusion(self):
        """FW-06: si la regla se cortó, que no aparezca su política de intrusión no dice que no la tenga."""
        ftd, original = PLATAFORMAS[1], M.build_rule_views
        for cortada, espera in ((False, ['nada', 'da']), (True, ['nada', 'nombra'])):

            def vistas(run, dev):
                for ar in dev.acc['rules']:
                    ar['cut'] = cortada
                return original(run, dev)

            with self.subTest(cortada), mock.patch.object(M, 'build_rule_views', vistas):
                self.evaluar(ftd, [Regla(ips=x) for x in ('Balanced', '')])
                self.comprobar('FW-06', espera)


class TestNombresDePf(_Reglas):

    def test_cada_nombre_de_freebsd(self):
        """pf escribe el nombre del puerto: vale lo mismo que su número."""
        for check, lista in (('FW-04', K.INSECURE_PORTS), ('FW-10', K.INDUSTRIAL_PORTS)):
            casos = [((proto, nombre), 'da') for nombre, n in P.PF_SERVICES.items() for proto, puerto, _t in lista if puerto == n]
            casos += [((proto, puerto), 'da') for proto, puerto, _t in lista]
            self.assertTrue(casos)
            self.evaluar(PLATAFORMAS[2], [Regla(srv=[x]) for x, _e in casos])
            self.comprobar(check, [e for _x, e in casos])

    def test_los_nombres_son_puertos(self):
        conocidos = {'iso-tsap': 102, 'asa-appl-proto': 502, 'opcua-tcp': 4840, 'bacnet': 47808, 'shell': 514, 'rfb': 5900}
        self.assertEqual(dict((x, P.PF_SERVICES[x]) for x in conocidos), conocidos)
        dev = N.DeviceData()
        for nombre, n in P.PF_SERVICES.items():
            self.assertEqual(P.puertos(dev, nombre), [str(n)])
            self.assertEqual(P.puertos(dev, '!= ' + nombre), ['0-%d' % (n - 1), '%d-65535' % (n + 1)])


class TestPuertos(_Reglas):
    """Cada forma de escribir un puerto, con cada puerto de las listas."""

    def test_formas(self):
        formas = {
            'lab-fw-6': ['service-object %(p)s destination eq %(n)d', 'service-object %(p)s destination range %(a)d %(b)d',
                         'service-object %(p)s destination gt %(a)d', 'service-object %(p)s destination lt %(b)d',
                         'service-object %(p)s destination neq 443', 'service-object tcp-udp destination eq %(n)d',
                         'service-object %(p)s source eq 40000 destination eq %(n)d'],
            'lab-pf-6': ['port = %(n)d', 'port %(a)d:%(b)d', 'port %(a)d >< %(b)d', 'port > %(a)d', 'port < %(b)d',
                         'port != 443']}
        nada = {'lab-fw-6': ['service-object tcp destination eq 443', 'service-object tcp source eq 502',
                             'service-object icmp echo', 'service-object udp destination eq 53'],
                'lab-pf-6': ['port = 443', 'port 440:443']}
        for p in (PLATAFORMAS[0], PLATAFORMAS[2]):
            for check, lista in (('FW-04', K.INSECURE_PORTS), ('FW-10', K.INDUSTRIAL_PORTS)):
                puertos = [(q, Crudo(f % {'p': q, 'n': n, 'a': n - 1, 'b': n + 1}))
                           for q, n, _t in lista for f in formas[p.did]]
                buenos = [x if p.did == 'lab-pf-6' else x[1] for x in puertos]
                malos = [('tcp', Crudo(x)) if p.did == 'lab-pf-6' else Crudo(x) for x in nada[p.did]]
                with self.subTest((p.did, check)):
                    self.evaluar(p, [Regla(srv=[x]) for x in buenos + malos])
                    self.comprobar(check, ['da'] * len(buenos) + ['nada'] * len(malos))

    def test_otro_puerto_no_tapa(self):
        """FW-03 compara los puertos de todo protocolo que los tiene."""
        asa = PLATAFORMAS[0]
        for proto in sorted(set(V.PORTED) - {V.UNREAD}):
            for lado in ('source', 'destination'):
                srv = [Crudo('service-object %s %s eq %d' % (proto, lado, n)) for n in (2905, 3868, 2905)]
                with self.subTest((proto, lado)):
                    self.evaluar(asa, [Regla(srv=[x]) for x in srv])
                    self.comprobar('FW-03', ['nada', 'nada', 'da'])


class TestNat(_Reglas):
    """FW-07 con una fila 0.0.0.0/0 en el mapa: la dirección real, privada, no es externa por eso."""

    def test_publicado_con_la_ruta_por_defecto_en_el_mapa(self):
        pf = PLATAFORMAS[2].captura([Regla()])[0]['pf.txt']
        pf += [pf[-1] + 'pfctl -sn', 'rdr on igb0 inet proto tcp from any to 203.0.113.6 port = 5900 -> 10.80.2.17', pf[-1]]
        edge = ['admin@lab-er-6:~$ show configuration commands'] + ['set ' + x for x in (
            'interfaces ethernet eth0 address 203.0.113.7/24', 'interfaces ethernet eth2 address 10.80.2.1/24',
            'service nat rule 1 destination address 203.0.113.7', 'service nat rule 1 destination port 8443',
            'service nat rule 1 inbound-interface eth0', 'service nat rule 1 inside-address address 10.80.2.17',
            'service nat rule 1 inside-address port 443', 'service nat rule 1 protocol tcp',
            'service nat rule 1 type destination', 'system host-name lab-er-6')] + ['admin@lab-er-6:~$ ']
        for did, lineas in (('lab-pf-6', pf), ('lab-er-6', edge)):
            for redes, dominio, severidad in ((REDES, 'OT', 'critical'), ([IT + ',IT'], K.UNKNOWN_DOMAIN, 'high')):
                with self.subTest((did, dominio)):
                    run = self.rapido({'a.txt': lineas}, ['*,igb0,EXTERNAL', '*,eth0,EXTERNAL'],
                                      redes + ['0.0.0.0/0,EXTERNAL'])
                    h, = self.hallazgos(run, did, 'FW-07')
                    self.assertEqual(h['severity'], severidad)
                    self.assertIn('10.80.2.17 (%s)' % dominio, h['description'])


class TestTope(_Reglas):
    """D-156: ninguna regla abre más de 512 combinaciones, y se dice."""

    def test_combine(self):
        for tam in ((20, 40, 5), (1, 513, 1), (600, 2, 1), (9, 9, 9)):
            for pos in range(3):
                listas = [['%d.%d' % (i, k) for k in range(n)] for i, n in enumerate(tam)]
                listas[pos][-1] = V.ANY
                combos, pasa = V.combine(*listas)
                self.assertTrue(pasa)
                self.assertLessEqual(len(combos), max(tam))
                self.assertEqual([sorted(set(c[i] for c in combos)) for i in range(3)], [sorted(x) for x in listas])
                self.assertEqual(combos[0][pos], V.ANY)
        self.assertEqual([len(V.combine(range(a), range(b))[0]) for a, b in ((8, 64), (1, 1), (0, 5))], [512, 1, 0])

    def grande(self, n, m):
        """n orígenes de IT y m destinos de OT, todos distintos."""
        a, b = [[str(x) + '/32' for x in list(ipaddress.ip_network(r).hosts())] for r in ('10.80.4.0/22', '10.80.8.0/22')]
        return a[:n], b[:m]

    def test_se_nombra_y_solo_fw03_queda_sin_evaluar(self):
        redes = REDES + ['10.80.4.0/22,IT', '10.80.8.0/22,OT']
        for p in PLATAFORMAS:
            if not p.varios:
                continue
            a, b = self.grande(20, 40)
            srv = [MODBUS, TELNET, HTTPS, ('tcp', 8443), ('udp', 53)]
            vistas = []
            original = M.build_rule_views
            with self.subTest(p.did), mock.patch.object(
                    M, 'build_rule_views', lambda run, dev: vistas.extend(original(run, dev)) or vistas):
                self.evaluar(p, [Regla(a, b, srv), Regla(), Regla(['0.0.0.0/0'] + a, b + ['0.0.0.0/0'], ['any'])], redes=redes)
                for v in vistas:
                    self.assertLessEqual(len(v['aces']), V.ACE_EXPANSION_CAP)
                pasan = [True, False, p.did != 'acp-lab-acp']   # en el PDF, any ya absorbió a las demás
                self.assertEqual([v['capped'] for v in vistas[:3]], pasan)
                if p.did != 'lab-ftd-6':   # FW-03 solo mira ACL y el PDF
                    self.assertEqual(self.nombradas('FW-03', 'with more than 512 combinations'),
                                     set(p.nombre(i) for i, x in enumerate(pasan) if x))
                for check in ('FW-04', 'FW-10'):
                    self.assertLessEqual({p.nombre(0), p.nombre(1)}, self.dan(check))
                    self.assertEqual(self.nombradas(check), set())
                self.assertIn(p.nombre(2), self.dan('FW-01'))

    def test_lo_que_paso_del_tope_no_se_declara_tapado(self):
        """Las combinaciones que se tomaron están todas cubiertas, pero no son todas las de la regla."""
        for p in (PLATAFORMAS[0], PLATAFORMAS[3]):   # FW-03 solo mira ACL y el PDF
            for n, completa, e in ((30, False, 'nada'), (5, False, 'nada'), (5, True, 'da')):
                a, b = self.grande(n, n)
                sueltas = [Regla([x], [y], [HTTPS]) for x, y in (itertools.product(a, b) if completa else zip(a, b))]
                with self.subTest((p.did, n, completa)):
                    self.evaluar(p, sueltas + [Regla(a, b, [HTTPS])])
                    self.comprobar('FW-03', ['nada'] * len(sueltas) + [e])
                    self.assertEqual(self.nombradas('FW-03', 'with more than 512 combinations'),
                                     {p.nombre(n)} if n == 30 else set())

    def test_alias_de_pf(self):
        """Las listas de una regla de pf pasan por el mismo tope."""
        dev = mock.Mock(device_id='lab-pf-6', platform='pfsense')
        v = V._new_view(dev, 'r', 'r', 'user', 'pass', '')
        a, b = [[ipaddress.ip_network(x) for x in lista] for lista in self.grande(20, 40)]
        puertos = [('tcp', V.FULL_PORTS, (n, n), '') for n in (502, 23, 443, 80, 22)]
        V._add_aces(v, V.NAce(dev, {'action': 'pass'}, 'r', 1), puertos, a, b)
        self.assertTrue(v['capped'])
        self.assertLessEqual(len(v['aces']), V.ACE_EXPANSION_CAP)
        self.assertEqual([set(x.src for x in v['aces']), set(x.dst for x in v['aces']), set(x.dport for x in v['aces'])],
                         [set(a), set(b), set(x[2] for x in puertos)])

    def test_rangos_de_asa(self):
        """Un rango vale varias redes: también cuentan para el tope."""
        rango = [Crudo('network-object object R%d' % i) for i in range(20)]
        archivos, _o = PLATAFORMAS[0].captura([Regla(rango, rango)])
        lineas = archivos['fw.txt']
        i = lineas.index('object network FQDN')
        lineas[i:i] = [x for k in range(20) for x in (
            'object network R%d' % k, ' range 10.80.1.%d 10.80.1.%d' % (10 * k + 1, 10 * k + 9))]
        run = self.rapido(archivos, ZONAS, REDES)
        self.assertEqual(self.cobertura(run, 'lab-fw-6', 'FW-03'), (
            'no', 'partly evaluated: 1 rule with more than 512 combinations: IN_A line 1'))


class TestDominios(_Reglas):

    def resolver(self, *redes):
        return N.DomainResolver([], [(ipaddress.ip_network(r), d) for r, d in (x.split(',') for x in redes)])

    def test_privada_nunca_es_externa_por_la_ruta_por_defecto(self):
        r = self.resolver('0.0.0.0/0,EXTERNAL', OT + ',OT')
        for red in sys.modules[N.make_net.__module__].PRIVATE_NETS:
            for x in (red, list(red.subnets(new_prefix=min(32, red.prefixlen + 8)))[-1]):
                if not x.overlaps(ipaddress.ip_network(OT)):
                    self.assertEqual(set(r.domains_of(x)), {K.UNKNOWN_DOMAIN}, x)
        self.assertEqual(set(r.domains_of(ipaddress.ip_network('203.0.113.0/24'))), {'EXTERNAL'})
        self.assertEqual(set(r.domains_of(ipaddress.ip_network('10.80.2.7/32'))), {'OT'})
        self.assertEqual(set(self.resolver('10.0.0.0/8,IT').domains_of(ipaddress.ip_network(OT))), {'IT'})

    def test_red_grande_vale_por_las_que_contiene(self):
        """Sin importar el orden de las filas del mapa."""
        for filas in (REDES, REDES[::-1]):
            self.assertEqual(set(self.resolver(*filas).domains_of(ipaddress.ip_network('10.80.0.0/16'))),
                             {'IT', 'OT', 'OT-DMZ', K.UNKNOWN_DOMAIN})

    def test_d135_oficina_fuera_del_mapa(self):
        """El origen 10.0.0.0/8 contiene redes conocidas y otras que no: FW-04 no se calla y FW-10 se nombra."""
        asa = PLATAFORMAS[0]
        for redes in (None, [OT + ',OT']):
            for mgmt in (False, True):
                ifaces = [('A_NET', '10.99.1.1', ''), ('B_NET', '10.80.2.1', '')]
                ifaces += [('M_NET', '10.99.9.1', 'management-only')] if mgmt else []
                self.evaluar(asa, [Regla(['10.0.0.0/8'], srv=[TELNET]), Regla(['10.0.0.0/8'], srv=[MODBUS])],
                             ['*,B_NET,OT', '*,M_NET,MGMT'], redes, ifaces=ifaces)
                h = self.hallazgos(self.run_, asa.did, 'FW-04')
                self.assertEqual([(x['object'], x['severity']) for x in h], [('IN_A line 1', 'medium')], (redes, mgmt))
                self.assertNotIn('MGMT', h[0]['description'])
                self.assertIn(K.UNKNOWN_DOMAIN, h[0]['description'])
                self.assertEqual(self.dan('FW-10') | self.nombradas('FW-10', M.NO_DOMAIN), {'IN_A line 2'})

    def test_any_vale_por_la_interfaz_de_la_regla(self):
        """El any de origen de una ACL aplicada en IT es IT, no OT; sin interfaz (pf flotante) vale por todas."""
        asa, pf = PLATAFORMAS[0], PLATAFORMAS[2]
        for nombre, e in (('A_NET', 'da'), ('B_NET', 'nada'), ('C_NET', 'da')):
            self.evaluar(asa, [Regla(['any'])], aplicada='access-group IN_A in interface ' + nombre)
            self.comprobar('FW-10', [e])
        for on, e in (('on igb1 ', 'da'), ('on igb2 ', 'nada'), ('', 'da')):
            self.evaluar(pf, [Regla(['any'], on=on)])
            self.comprobar('FW-10', [e])

    def test_cada_forma_de_aplicar_una_acl(self):
        """Dominio del origen y fila de la matriz con la ACL en una o varias interfaces, global y de salida: las de entrada
        valen por la red que no está en el mapa y salen en la matriz; any vale por ellas si la ACL no se aplica en más sitios."""
        asa, zonas = PLATAFORMAS[0], {'A_NET': 'IT', 'B_NET': 'OT', 'C_NET': 'EXTERNAL'}
        reglas = [Regla([x], [OT], [MODBUS]) for x in ('any', '10.99.1.1/32')]
        for n, otras in itertools.product(range(4), ([], ['global'], ['out interface B_NET'], ['out interface C_NET', 'global'])):
            for entrada in itertools.combinations(sorted(zonas), n):
                if not entrada and not otras:
                    continue
                donde = ['in interface ' + x for x in entrada] + otras
                with self.subTest(donde):
                    self.evaluar(asa, reglas, aplicada='\n'.join('access-group IN_A ' + x for x in donde))
                    suyas = set(zonas[x] for x in entrada)
                    otra = {K.UNKNOWN_DOMAIN} if otras or not suyas else set()   # C-02: la red puede venir de otra interfaz
                    doms = [set(zonas.values()) if otras else suyas, suyas | otra]
                    self.assertEqual([set(r['src_domains']) for r in self.run_.tables['policy_rules']], doms)
                    self.assertEqual([r['src'] for r in self.matriz()], [x.lower() for x in entrada] or ['any'])
                    self.comprobar('FW-10', ['da' if d & {'IT', 'EXTERNAL'} else 'nombra' if K.UNKNOWN_DOMAIN in d else 'nada'
                                              for d in doms],
                                   M.NO_DOMAIN)

    def matriz(self):
        """Las filas de zonas de las reglas en segmentation_matrix."""
        return [r for r in self.run_.tables['segmentation_matrix'] if (r['level'], r['basis']) == ('zone', 'policy')]

    def test_aciertos_en_la_matriz(self):
        """Los aciertos de una ACL de ASA van a su interfaz de entrada; si está en varias, no se pueden repartir."""
        for ifs, aciertos in ((['A_NET'], [12]), (['A_NET', 'C_NET'], [0, 0])):
            archivos, _o = PLATAFORMAS[0].captura([Regla(['any'], ['any'], ['any'])] * 2, aplicada='\n'.join(
                'access-group IN_A in interface ' + x for x in ifs))
            archivos['fw.txt'] += ['lab-fw-6# show access-list', 'access-list IN_A; 2 elements; name hash: 0x1a2b3c4d'] + [
                'access-list IN_A line %d extended permit ip any any (hitcnt=%d) 0x1a2b3c4%d' % (i, n, i)
                for i, n in ((1, 5), (2, 7))] + ['lab-fw-6# ']
            self.run_ = self.rapido(archivos, ZONAS, REDES)
            filas = self.matriz()
            self.assertEqual([(r['src'], r['dst'], int(r['hits_or_connections'])) for r in filas],
                             [(x.lower(), 'any', n) for x, n in zip(ifs, aciertos)])
            for r in filas:
                self.assertEqual(r['rules'], 'lab-fw-6:IN_A line 1 (hits=5);lab-fw-6:IN_A line 2 (hits=7)')

    def test_any_del_pdf_vale_por_los_mapas(self):
        for r in (Regla(['any']), Regla([IT], ['any']), Regla(['0.0.0.0/0'], ['0.0.0.0/0'])):
            self.evaluar(PLATAFORMAS[3], [r])
            self.comprobar('FW-10', ['da'])
        self.evaluar(PLATAFORMAS[3], [Regla(['any'])], [], None)
        self.assertEqual(self.dan('FW-10'), set())
        self.assertEqual(self.nombradas('FW-10', M.NO_DOMAIN), {'r0'})

    def test_zona_sin_dominio_vale_por_su_red(self):
        for p in (PLATAFORMAS[1], PLATAFORMAS[3]):
            for zonas, dst, e in ((('Z-A', 'Z-X'), OT, 'da'), (('Z-X', 'Z-B'), OT, 'da'), (('Z-X', 'Z-X'), OT, 'da'),
                                  (('Z-A', 'Z-X'), IT, 'nada'), (('Z-A', 'Z-B'), IT, 'da')):
                with self.subTest((p.did, zonas, dst)):
                    self.evaluar(p, [Regla(dst=[dst], zonas=([zonas[0]], [zonas[1]]))])
                    self.comprobar('FW-10', [e])

    def test_any_detras_de_una_zona_sin_dominio_no_se_sabe(self):
        """No vale por todos los dominios: la regla se nombra, no da el hallazgo."""
        for p in (PLATAFORMAS[1], PLATAFORMAS[3]):
            pares = list(itertools.product(('Z-A', 'Z-B', 'Z-X'), repeat=2))
            with self.subTest(p.did):
                self.evaluar(p, [Regla(['any'], ['any'], [MODBUS], zonas=([a], [b])) for a, b in pares])
                self.comprobar('FW-10', ['nombra' if a != 'Z-B' and b != 'Z-A' and 'Z-X' in (a, b) else
                                         'da' if (a, b) == ('Z-A', 'Z-B') else 'nada' for a, b in pares], M.NO_DOMAIN)

    def test_sin_dominio_se_nombra(self):
        for p in PLATAFORMAS:
            with self.subTest(p.did):
                self.evaluar(p, [Regla(srv=[MODBUS]), Regla(srv=[HTTPS])], [], [IT + ',IT'])
                self.assertEqual(self.dan('FW-10') | self.nombradas('FW-10', M.NO_DOMAIN), {p.nombre(0)})
                self.assertEqual(self.dan('FW-10'), set())

    def test_la_severidad_baja_solo_si_depende_de_lo_desconocido(self):
        ftd = PLATAFORMAS[1]
        for src, severidad, nota in (([IT, '10.99.0.0/16'], 'high', False), (['10.99.0.0/16'], 'medium', True)):
            self.evaluar(ftd, [Regla(src, srv=[TELNET])])
            h, = self.hallazgos(self.run_, ftd.did, 'FW-04')
            self.assertEqual((h['severity'], 'UNKNOWN' in h['domain_note']), (severidad, nota))


if __name__ == '__main__':
    unittest.main()
