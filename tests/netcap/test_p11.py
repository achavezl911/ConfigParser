# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-11, COR-11): lectura del NAT del ASA y FW-07 / FW-08. Solo muestras sintéticas."""

import collections
import sys
import time
import types
import unittest
from unittest import mock

from tests.netcap.test_v150 import N, _Corrida

ASA = sys.modules['netcap.parsers.nat_cisco']
VER = sys.modules['netcap.verificaciones.nat']
CISCO = sys.modules['netcap.parsers.cisco']
CONS = sys.modules['netcap.consolidacion']
MOTOR = sys.modules['netcap.verificaciones.motor']
DOMINIOS = sys.modules['netcap.dominios']

ZONAS = (('*', 'wan', 'EXTERNAL'), ('*', 'corp', 'IT'), ('*', 'ctrl', 'OT'), ('*', 'dmz', 'OT-DMZ'))
REDES = (('172.17.0.0/16', 'IT'), ('192.168.50.0/24', 'OT'), ('172.31.9.0/24', 'OT-DMZ'))
INTERFACES = (('WAN', '10.90.0.2', 30), ('CORP', '172.17.1.1', 24), ('CTRL', '192.168.50.1', 24), ('DMZ', '172.31.9.1', 24))
OPCIONES = ('inactive', 'unidirectional', 'description', 'destination', 'service', 'interface', 'after-auto', 'source')


def _domains_of(self, net, ifaces=()):
    """Hasta COR-6: DomainResolver.domains_of(red, interfaces) -> {dominio: fuente}, con UNKNOWN por el resto de la red."""
    dom = self.by_ip(net)
    out = {dom: 'networks_map'} if dom else {}
    out.update((d, 'networks_map') for n, d in self.nets if n != net and n.subnet_of(net))
    entera = bool(dom)
    for rec in ifaces:
        n = N.iface_net(rec)
        if n is None or rec['domain'] in ('UNKNOWN', ''):
            continue
        dentro = not dom and net.subnet_of(n)
        entera = entera or dentro
        if dentro or n != net and n.subnet_of(net):
            out.setdefault(rec['domain'], rec['domain_source'])
    if not entera:
        out['UNKNOWN'] = ''
    return out


def _config_nat_rules(dev):
    """La de consolidacion o, hasta el enganche, lo que hará: resolver las reglas de la configuración y reunirlas."""
    if hasattr(CONS, 'reunir_nat'):
        CONS._config_nat_rules(dev)
        return
    for n in dev.nat:
        n.setdefault('data_source', 'runtime')
    if not ASA.usar_config(dev):
        return
    reglas, orden, textos = [], collections.Counter(), {}
    for e in dev.cfg['nat_config']:
        orden[e['section']] += 1
        n = dict(e, line=orden[e['section']], spec=e['value'], data_source='config', translate_hits='', untranslate_hits='')
        for k in ASA.LADOS:
            if e[k] not in textos:
                textos[e[k]] = CONS._resolve_nat_text(dev, e[k])
            n[k] = textos[e[k]]
        reglas.append(n)
    ASA.reunir_nat(dev, reglas)


class Motor(VER.Nat):
    """La clase Nat con el add y el cover de verdad."""
    add = N.CheckEngine.add
    cover = N.CheckEngine.cover

    def __init__(self, run):
        self.run, self.findings, self.coverage = run, [], []


def objeto(nombre, *miembros, **kw):
    return {'kind': kw.get('kind', 'object network'), 'name': nombre, 'members': list(miembros), 'ref': ''}


def grupo(nombre, *redes):
    return objeto(nombre, *['network-object %s' % r for r in redes], kind='object-group network')


OBJETOS = (objeto('PLC', 'host 192.168.50.17'), objeto('HIST', 'host 172.31.9.40'), objeto('PUB', 'host 198.51.100.7'))


class _Nat(unittest.TestCase):

    def setUp(self):
        if not hasattr(DOMINIOS.DomainResolver, 'domains_of'):   # hasta COR-6
            p = mock.patch.object(DOMINIOS.DomainResolver, 'domains_of', _domains_of, create=True)
            p.start()
            self.addCleanup(p.stop)

    def equipo(self, zonas=ZONAS, redes=REDES, interfaces=INTERFACES, plataforma='cisco_asa', objetos=OBJETOS):
        dev = N.DeviceData()
        dev.device_id = 'fw-lab'
        self.run_ = types.SimpleNamespace(resolver=N.DomainResolver(list(zonas), [(N.make_net(c), d) for c, d in redes]))
        for i, (nombre, ip, largo) in enumerate(interfaces):
            rec = dev.iface('GigabitEthernet0/%d' % i)
            rec.update(nameif=nombre, ipv4=ip, prefix_len=largo)
            rec['domain'], rec['domain_source'] = self.run_.resolver.resolve_iface(dev.device_id, rec)
        dev.objects.extend(dict(o) for o in objetos)
        p = mock.patch.object(N.DeviceData, 'platform', plataforma, create=True)
        p.start()
        self.addCleanup(p.stop)
        return dev

    def configurar(self, dev, *lineas):
        """Lee las líneas como la configuración: 'OBJETO: nat ...' es el NAT de ese objeto."""
        for x in lineas:
            nombre, _, nat = x.rpartition(': ')
            toks = nat.split()
            if toks[0] == 'static':
                ASA.config_static(dev, nat, toks, 'c.txt:1')
            else:
                ASA.config_nat(dev, nat, toks, 'c.txt:1', nombre or None)
        _config_nat_rules(dev)
        return dev

    def detalle(self, dev, *lineas):
        b = N.Block('cisco', 'show nat detail', 1, 'd.txt')
        b.lines = list(enumerate(lineas, 2))
        self.leidas = ASA.leer_nat_detail(b, dev, None)
        return dev

    def evaluar(self, dev):
        """(hallazgos de FW-07, hallazgos de FW-08, cobertura {check: (sí/no, motivo)})."""
        m = Motor(self.run_)
        m.nat(dev)
        por = dict((c, [(f['severity'], f['description']) for f in m.findings if f['check'] == c])
                   for c in ('FW-07', 'FW-08'))
        return por['FW-07'], por['FW-08'], dict((c['check'], (c['evaluated'], c['reason'])) for c in m.coverage)

    def de_config(self, *lineas, **kw):
        return self.evaluar(self.configurar(self.equipo(**kw), *lineas))

    def falta(self, cob, texto, check='FW-07'):
        self.assertEqual(cob[check], ('no', 'partly evaluated: ' + texto))


EXPONE = 'NAT static exposes 192.168.50.17/32 (PLC) (OT) to EXTERNAL as 198.51.100.7/32 (PUB).'


class TestMarcas(_Nat):

    def test_apagada_o_de_salida(self):
        for opcion, clave in (('inactive', 'disabled'), ('unidirectional', 'one_way')):
            for resto in ('', ' no-proxy-arp', ' service S1 S2', ' destination static HIST HIST'):
                with self.subTest(opcion=opcion, resto=resto):
                    base = 'nat (CTRL,WAN) source static PLC PUB' + resto
                    self.assertEqual(self.de_config(base)[0], [('critical', EXPONE)])
                    dev = self.configurar(self.equipo(), base + ' ' + opcion)
                    self.assertTrue(dev.nat[0][clave])
                    hallazgos, _sin_uso, cob = self.evaluar(dev)
                    self.assertEqual((hallazgos, cob['FW-07']), ([], ('yes', 'evaluated')))

    def test_un_nombre_no_es_opcion(self):
        """Un objeto o una descripción con la palabra de una opción no apagan la regla, en ninguna posición."""
        for palabra in OPCIONES[:2]:
            for regla in ('source static %s PUB', 'source static PLC %s', 'source static PLC PUB service %s S2',
                          'source static PLC PUB service S1 %s', 'source static PLC PUB destination static %s HIST',
                          'source static PLC PUB destination static HIST %s', 'source static PLC PUB description ya %s',
                          'source dynamic PLC pat-pool %s', 'source static PLC interface ipv6 service %s S2'):
                with self.subTest(regla=regla % palabra):
                    n = {}
                    ASA.marcas(n, (regla % palabra).split()[2:])
                    self.assertEqual(n, {'disabled': False, 'one_way': False})
                    dev = self.detalle(self.equipo(), 'Manual NAT Policies (Section 1)',
                                       '1 (CTRL) to (WAN) ' + regla % palabra)
                    self.assertFalse(dev.nat[0]['disabled'] or dev.nat[0]['one_way'])

    def test_partes_por_posicion(self):
        dev = self.configurar(self.equipo(), 'nat (CTRL,WAN) after-auto 3 source static PLC PUB destination static '
                              'interface service service tcp-1 tcp-2 route-lookup inactive description x y',
                              'PLC: nat (CTRL,WAN) static PUB service tcp 502 1502 no-proxy-arp',
                              'nat (CTRL,WAN) source static after-auto PUB')
        a, b, c = dev.cfg['nat_config']
        self.assertEqual([a[k] for k in ('section', 'type', 'original', 'translated', 'dst_original', 'dst_translated',
                                         'service', 'disabled')],
                         ['manual-after-auto', 'static', 'PLC', 'PUB', 'interface', 'service', 'tcp-1 tcp-2', True])
        self.assertEqual([b[k] for k in ('section', 'type', 'original', 'translated', 'service', 'disabled')],
                         ['auto', 'static', 'PLC', 'PUB', 'tcp 502 1502', False])
        self.assertEqual(c['section'], 'manual')
        ASA.config_nat(dev, '', 'nat (WAN,CTRL) source static any interface ipv6 destination static interface ipv6 PLC'.split(),
                       '', None)
        self.assertEqual([dev.cfg['nat_config'][-1][k] for k in ('translated', 'dst_original', 'dst_translated')],
                         ['interface', 'interface', 'PLC'])

    def test_cortada_en_cualquier_palabra(self):
        """Una regla cortada en cualquier palabra se guarda sin detener la lectura, y no se da por evaluada."""
        toks = 'nat (CTRL,WAN) source static PLC PUB'.split()
        for k in range(4, len(toks)):
            with self.subTest(k=k):
                hallazgos, _x, cob = self.de_config(' '.join(toks[:k]))
                self.assertEqual(hallazgos, [])
                self.falta(cob, '1 NAT rule not evaluated: address of manual 1')

    def test_destino_unidireccional(self):
        """'unidirectional' no impide entrar por 'destination static' desde la interfaz externa."""
        regla = 'nat (WAN,CTRL) source static any any destination static PUB PLC'
        for fin, n in (('', 1), (' unidirectional', 1), (' inactive', 0)):
            with self.subTest(fin=fin):
                h = self.de_config(regla + fin)[0]
                self.assertEqual([s for s, _d in h], ['critical'] * n)
                self.assertTrue(all(d == 'Destination NAT exposes 192.168.50.17/32 (PLC) (OT) to EXTERNAL as 198.51.100.7/32 (PUB).'
                                    for _s, d in h))


class TestStatic(_Nat):
    """static (dentro,fuera) del ASA 8.2."""

    def test_formas(self):
        for linea, texto in (
                ('198.51.100.7 192.168.50.17 netmask 255.255.255.255', '192.168.50.17 (OT) to EXTERNAL as 198.51.100.7.'),
                ('198.51.100.7 192.168.50.17', '192.168.50.17 (OT) to EXTERNAL as 198.51.100.7.'),
                ('interface 192.168.50.17', '192.168.50.17 (OT) to EXTERNAL as interface.'),
                ('198.51.100.0 192.168.50.0 netmask 255.255.255.0 0 0',
                 '192.168.50.0/24 (OT) to EXTERNAL as 198.51.100.0/24.'),
                ('tcp interface 8443 192.168.50.17 https netmask 255.255.255.255',
                 '192.168.50.17 (OT) to EXTERNAL as interface:8443/tcp.'),
                ('udp 198.51.100.7 snmp 192.168.50.17 snmp', '192.168.50.17 (OT) to EXTERNAL as 198.51.100.7:snmp/udp.')):
            with self.subTest(linea=linea):
                h, _x, cob = self.de_config('static (CTRL,WAN) ' + linea)
                self.assertEqual(h, [('critical', 'NAT static exposes ' + texto)])
                self.assertEqual(cob['FW-07'], ('yes', 'evaluated'))

    def test_identidad(self):
        h, _x, cob = self.de_config('static (CORP,WAN) 172.17.0.0 172.17.0.0 netmask 255.255.0.0')
        self.assertEqual((h, cob['FW-07']), ([], ('yes', 'evaluated')))

    def test_incompleta(self):
        completa = 'static (CTRL,WAN) tcp 198.51.100.7 8443'.split()
        malas = [' '.join(completa[:k]) for k in range(2, len(completa) + 1)]
        for linea in malas + ['static (CTRL,WAN) 198.51.100.7 access-list PUBLICA',
                              'static (CTRL,WAN) 198.51.100.7 192.168.50.999',
                              'static (CTRL,WAN) 198.51.100.0 192.168.50.0 netmask 255.0.255.0']:
            with self.subTest(linea=linea):
                h, _x, cob = self.de_config(linea)
                self.assertEqual(h, [])
                self.falta(cob, '1 NAT rule not evaluated: address of static 1')


class TestDetalle(_Nat):

    CABEZA = ('Manual NAT Policies (Section 1)', '1 (CTRL) to (WAN) source static LOCALES PUBLICAS',
              '    translate_hits = 7, untranslate_hits = 9')

    def test_lista_partida(self):
        """La lista de direcciones partida en cualquier punto se lee igual que en un solo renglón (D-37)."""
        origen = ['192.168.50.%d/32' % i for i in range(1, 6)]
        salida = ['198.51.100.%d/32' % i for i in range(1, 6)]
        entera = self.detalle(self.equipo(), *(self.CABEZA + (
            '    Source - Origin: %s, Translated: %s' % (', '.join(origen), ', '.join(salida)),))).nat[0]
        self.assertEqual((entera['original'], entera['translated']), (', '.join(origen), ', '.join(salida)))
        palabras = [x + ',' for x in origen] + ['Translated: ' + salida[0] + ','] + [x + ',' for x in salida[1:]]
        palabras[-1] = palabras[-1].rstrip(',')
        for i in range(1, len(palabras)):
            for j in range(i, len(palabras)):
                for coma in (True, False):   # el equipo puede escribir o no la coma al final del renglón
                    trozos = [' '.join(x) for x in (palabras[:i], palabras[i:j], palabras[j:]) if x]
                    trozos = [x if coma else x.rstrip(',') for x in trozos]
                    with self.subTest(trozos=trozos):
                        dev = self.detalle(self.equipo(), *(self.CABEZA + (
                            '    Source - Origin: ' + trozos[0],) + tuple('             ' + x for x in trozos[1:]) + (
                            '    Destination - Origin: 10.66.0.0/16, Translated: 10.66.0.0/16',
                            '    Service - Protocol: tcp Real: 502 Mapped: 502',
                            '2 (DMZ) to (WAN) source static H P')))
                        self.assertEqual((dev.nat[0]['original'], dev.nat[0]['translated']),
                                         (entera['original'], entera['translated']))
                        self.assertEqual((dev.nat[0]['dst_original'], dev.nat[0]['dst_translated']), ('10.66.0.0/16',) * 2)
                        self.assertEqual((self.leidas, dev.nat[1]['original']), (2, ''))

    def test_renglon_sin_sangria(self):
        """Solo la sangría dice que la lista sigue: un renglón al margen no se pega a las direcciones."""
        dev = self.detalle(self.equipo(), *(self.CABEZA + (
            '    Source - Origin: 192.168.50.17/32, Translated: 198.51.100.7/32', 'texto ajeno, 10.0.0.1',)))
        self.assertEqual((dev.nat[0]['original'], dev.nat[0]['translated']), ('192.168.50.17/32', '198.51.100.7/32'))

    def test_sin_direccion(self):
        """Cortada antes de las direcciones: no hay hallazgo y se nombra."""
        for corte in ((), ('    Source - Origin: 192.168.50.17/32,',), ('    Source - Origin:',)):
            with self.subTest(corte=corte):
                h, _x, cob = self.evaluar(self.detalle(self.equipo(), *(self.CABEZA + corte)))
                self.assertEqual(h, [])
                self.falta(cob, '1 NAT rule not evaluated: address of manual 1')

    def test_sin_destino(self):
        """Si la regla traduce el destino y su renglón no llegó, tampoco se da por evaluada."""
        lineas = ('Manual NAT Policies (Section 1)', '1 (WAN) to (CTRL) source static any any destination static PUB PLC',
                  '    translate_hits = 7, untranslate_hits = 9', '    Source - Origin: 0.0.0.0/0, Translated: 0.0.0.0/0')
        h, _x, cob = self.evaluar(self.detalle(self.equipo(), *lineas))
        self.assertEqual(h, [])
        self.falta(cob, '1 NAT rule not evaluated: address of manual 1')
        h, _x, cob = self.evaluar(self.detalle(self.equipo(), *(lineas + (
            '    Destination - Origin: 198.51.100.7/32, Translated: 192.168.50.17/32',))))
        self.assertEqual(h, [('critical', 'Destination NAT exposes 192.168.50.17/32 (OT) to EXTERNAL as 198.51.100.7/32.')])
        self.assertEqual(cob['FW-07'], ('yes', 'evaluated'))

    def test_sin_uso(self):
        for opcion, n in (('', 1), ('  inactive', 0), ('  unidirectional', 0)):
            for hits in ((0, 0), (0, 4), (4, 0)):
                with self.subTest(opcion=opcion, hits=hits):
                    dev = self.detalle(self.equipo(), 'Auto NAT Policies (Section 2)',
                                       '1 (DMZ) to (WAN) source static HIST PUB' + opcion,
                                       '    translate_hits = %d, untranslate_hits = %d' % hits,
                                       '    Source - Origin: 172.31.9.40/32, Translated: 198.51.100.7/32')
                    _h, sin_uso, cob = self.evaluar(dev)
                    self.assertEqual(len(sin_uso), n if hits == (0, 0) else 0)
                    self.assertEqual(cob['FW-08'], ('yes', 'evaluated'))

    def test_sin_contadores(self):
        dev = self.detalle(self.equipo(), *(self.CABEZA + ('2 (DMZ) to (WAN) source dynamic HIST interface',)))
        self.falta(self.evaluar(dev)[2], '1 NAT rule not evaluated: no counters for manual 2', 'FW-08')


class TestLadoExterno(_Nat):

    def lado(self, nombre, otra='', **kw):
        dev = self.equipo(**kw)
        return VER.lado_externo(self.run_, dev, nombre, otra)

    def test_por_mapa(self):
        self.assertEqual([self.lado(x) for x in ('WAN', 'wan', 'CTRL', 'ENL2', '')],
                         [(True, 'EXTERNAL'), (True, 'EXTERNAL'), (False, 'OT'), (None, 'ENL2'), (None, '')])
        for dom in N.DOMAINS:
            with self.subTest(dom=dom):
                self.assertEqual(self.lado('X9', zonas=(('*', 'x9', dom),)), (dom in N.EXTERNAL_LIKE, dom))

    def test_sin_mapa(self):
        """IP pública o ruta por defecto: externa. Una privada sin ruta: no se sabe."""
        kw = {'zonas': (), 'redes': ()}
        self.assertEqual(self.lado('ENLACE', interfaces=(('ENLACE', '198.51.100.2', 28),), **kw), (True, 'EXTERNAL'))
        self.assertEqual(self.lado('ENLACE', interfaces=(('ENLACE', '10.90.0.2', 30),), **kw), (None, 'ENLACE'))
        dev = self.equipo(interfaces=(('ENLACE', '10.90.0.2', 30),), **kw)
        dev.routes.append({'prefix': '0.0.0.0', 'prefix_len': 0, 'next_hop': '10.90.0.1', 'interface': ''})
        self.assertEqual(VER.lado_externo(self.run_, dev, 'ENLACE'), (True, 'EXTERNAL'))

    def test_any(self):
        """'any' son todas menos la real: externa si alguna lo es; si falta el dominio de otra, no se sabe."""
        self.assertEqual(self.lado('any', 'CTRL'), (True, 'EXTERNAL'))
        self.assertEqual(self.lado('any', 'any'), (True, 'EXTERNAL'))
        self.assertEqual(self.lado('any', 'wan'), (False, ''))
        self.assertEqual(self.lado('any', 'CTRL', interfaces=INTERFACES[1:]), (False, ''))
        self.assertEqual(self.lado('any', 'CTRL', interfaces=INTERFACES[1:] + (('ENL2', '10.91.0.2', 30),)), (None, 'ENL2'))
        self.assertEqual(self.lado('any', 'CTRL', interfaces=()), (True, 'EXTERNAL'))
        self.assertEqual(self.lado('any', 'CTRL', interfaces=(), zonas=()), (None, 'any'))

    def test_any_sin_gestion(self):
        """Por una interfaz management-only no pasa tráfico: ni publica ni deja la regla en duda."""
        for nombre, ip in (('WAN', '198.51.100.2'), ('ENL2', '10.91.0.2')):
            for gestion, espera in ((False, True if nombre == 'WAN' else None), (True, False)):
                with self.subTest(nombre=nombre, gestion=gestion):
                    dev = self.equipo(interfaces=INTERFACES[1:] + ((nombre, ip, 28),))
                    dev.iface_by_nameif(nombre)['management_only'] = gestion
                    self.assertIs(VER.lado_externo(self.run_, dev, 'any', 'CTRL')[0], espera)

    def test_destino_ya_externo(self):
        """Traducir un destino que está en la red externa no publica nada, se sepa o no de dónde viene."""
        for origen in ('WAN', 'ENL2', 'CORP', 'any'):
            with self.subTest(origen=origen):
                h, _x, cob = self.de_config('nat (%s,WAN) source dynamic any interface destination static PUB OTRA' % origen,
                                            objetos=OBJETOS + (objeto('OTRA', 'host 203.0.113.9'),))
                self.assertEqual((h, cob['FW-07']), ([], ('yes', 'evaluated')))

    def test_hallazgo_o_motivo(self):
        for regla in ('nat (CTRL,any) source static PLC PUB', 'nat (any,WAN) source static PLC PUB',
                      'nat (any,any) source static PLC PUB', 'PLC: nat (CTRL,any) static PUB'):
            with self.subTest(regla=regla):
                h, _x, cob = self.de_config(regla)
                self.assertEqual((h, cob['FW-07']), ([('critical', EXPONE)], ('yes', 'evaluated')))
        h, _x, cob = self.de_config('nat (CTRL,ENL2) source static PLC PUB')
        self.assertEqual(h, [])
        self.falta(cob, '1 NAT rule not evaluated: no domain for ENL2')
        h, _x, cob = self.de_config('nat (ENL2,CTRL) source static any any destination static PUB PLC')
        self.assertEqual(h, [])
        self.falta(cob, '1 NAT rule not evaluated: no domain for ENL2')

    def test_motivos_juntos(self):
        """Una regla sin dato no tapa a las demás; se nombran hasta ocho motivos y cuántos faltan."""
        h, _x, cob = self.de_config('nat (CTRL,ENL2) source static PLC PUB', 'nat (CTRL,WAN) source static PLC PUB',
                                    'nat (CTRL,ENL2) source static PLC PUB inactive', 'static (CTRL,WAN) 198.51.100.9')
        self.assertEqual(h, [('critical', EXPONE)])
        self.falta(cob, '2 NAT rules not evaluated: address of static 1, no domain for ENL2')
        cob = self.de_config(*['nat (CTRL,X%d) source static PLC PUB' % i for i in range(11)])[2]
        self.assertTrue(cob['FW-07'][1].startswith('partly evaluated: 11 NAT rules not evaluated: no domain for X0, '))
        self.assertTrue(cob['FW-07'][1].endswith(' and 3 more'))


class TestLadoReal(_Nat):

    def test_varias_redes(self):
        """Vale el dominio de cada red: la de OT manda en cualquier posición, aunque el texto solo enseñe cuatro."""
        ajenas = ['172.17.%d.0 255.255.255.0' % i for i in range(1, 6)]
        for i in range(len(ajenas) + 1):
            redes = ajenas[:i] + ['192.168.50.0 255.255.255.0'] + ajenas[i:]
            for interfaz in ('CORP', 'any'):
                with self.subTest(i=i, interfaz=interfaz):
                    h = self.de_config('nat (%s,WAN) source static G PUB' % interfaz,
                                       objetos=OBJETOS + (grupo('G', *redes),))[0]
                    self.assertEqual([s for s, _d in h], ['critical'])
                    self.assertIn('(G) (OT) to EXTERNAL', h[0][1])

    def test_dominio_por_la_interfaz_de_la_red(self):
        """Sin mapa de redes, detrás de 'any' vale el dominio de la interfaz en cuya red está la dirección."""
        h = self.de_config('nat (any,WAN) source static PLC PUB', redes=())[0]
        self.assertEqual(h, [('critical', EXPONE)])

    def test_separadores(self):
        dev = self.equipo()
        lados = VER.Lados(self.run_, dev)
        for texto in ('172.17.1.0/24;192.168.50.17/32', '172.17.1.0/24, 192.168.50.17', '{ 172.17.1.0/24, 192.168.50.17 }',
                      '172.17.1.0/24 192.168.50.17:443', '172.17.1.0/24,192.168.50.17-192.168.50.17'):
            with self.subTest(texto=texto):
                redes, otros, ilegibles = lados.direcciones(texto)
                self.assertEqual(([str(r) for r in redes], otros, ilegibles),
                                 (['172.17.1.0/24', '192.168.50.17/32'], [], []))

    def test_red_que_abarca_varios(self):
        """Una red mayor vale por lo que hay en su interfaz; sin interfaz, por el más sensible, y nunca por EXTERNAL."""
        redes = REDES + (('192.168.99.0/24', 'EXTERNAL'), ('192.168.98.0/24', 'IT'))
        objetos = OBJETOS + (objeto('TODO', 'subnet 192.168.0.0 255.255.0.0'),
                             objeto('MIX', 'subnet 192.168.98.0 255.255.254.0'))
        for regla, dom in (('nat (CTRL,WAN) source static TODO PUB', 'OT'), ('nat (CORP,WAN) source static TODO PUB', 'IT'),
                           ('nat (any,WAN) source static TODO PUB', 'OT'), ('nat (any,WAN) source static MIX PUB', 'IT')):
            with self.subTest(regla=regla):
                h = self.de_config(regla, redes=redes, objetos=objetos)[0]
                self.assertEqual(len(h), 1)
                self.assertIn('(%s) to EXTERNAL' % dom, h[0][1])

    def test_ilegible(self):
        """Una dirección que no se puede leer deja la regla contada, no detiene la corrida ni tapa a las legibles."""
        for mala in ('192.168.50.999', '10.0.0.0/99', '1.2.3', '192.168.50.20-192.168.50.10', '192.168.50.1-10.0.0.999'):
            for texto, n in ((mala, 0), ('192.168.50.17/32, ' + mala, 1), (mala + ', 192.168.50.17/32', 1)):
                with self.subTest(texto=texto):
                    dev = self.detalle(self.equipo(), *(TestDetalle.CABEZA + (
                        '    Source - Origin: %s, Translated: 198.51.100.7/32' % texto,)))
                    h, _x, cob = self.evaluar(dev)
                    self.assertEqual([s for s, _d in h], ['critical'] * n)
                    self.falta(cob, '1 NAT rule not evaluated: address of manual 1')

    def test_destino_ilegible(self):
        for mala in ('192.168.50.999', '10.0.0.0/99', '{', ';', '{ 192.168.50.999'):
            for texto, n in ((mala, 0), ('192.168.50.17/32, ' + mala, 1)):
                if texto.endswith(';'):
                    n = 0 if texto == ';' else None   # una coma o un punto y coma de más no esconden nada
                with self.subTest(texto=texto):
                    dev = self.detalle(self.equipo(), 'Manual NAT Policies (Section 1)',
                                       '1 (WAN) to (CTRL) source static any any destination static PUB PLC',
                                       '    translate_hits = 7, untranslate_hits = 9',
                                       '    Source - Origin: 0.0.0.0/0, Translated: 0.0.0.0/0',
                                       '    Destination - Origin: 198.51.100.7/32, Translated: ' + texto)
                    h, _x, cob = self.evaluar(dev)
                    if n is None:
                        self.assertEqual((len(h), cob['FW-07']), (1, ('yes', 'evaluated')))
                        continue
                    self.assertEqual([s for s, _d in h], ['critical'] * n)
                    self.falta(cob, '1 NAT rule not evaluated: address of manual 1')

    def test_lado_sin_palabras(self):
        """Un lado del que solo llegó puntuación no se leyó: se cuenta, en cualquiera de los lados y formatos."""
        for nada in ('{', '}', '{ }', ';', '-', '!'):
            for regla in ('nat (CTRL,WAN) source static %s PUB', 'nat (CTRL,WAN) source static PLC %s',
                          'nat (CTRL,WAN) source static %s %s', 'static (CTRL,WAN) %s 192.168.50.17',
                          'static (CTRL,WAN) 198.51.100.7 %s', 'nat (WAN,CTRL) source static any any destination static PUB %s',
                          'nat (WAN,CTRL) source static any any destination static %s PLC'):
                with self.subTest(nada=nada, regla=regla):
                    h, _x, cob = self.de_config(regla.replace('%s', nada.replace(' ', '')))
                    self.assertEqual((h, cob['FW-07'][0]), ([], 'no'))
                    self.assertIn('1 NAT rule not evaluated: address of ', cob['FW-07'][1])

    def test_objeto_sin_resolver(self):
        """El nombre que no se resuelve conserva el dominio de su interfaz: el hallazgo es cierto."""
        h, _x, cob = self.de_config('nat (CTRL,WAN) source static NO-CAPTURADO PUB')
        self.assertEqual(h, [('critical', 'NAT static exposes NO-CAPTURADO (OT) to EXTERNAL as 198.51.100.7/32 (PUB).')])
        self.assertEqual(cob['FW-07'], ('yes', 'evaluated'))

    def test_dominio_desconocido_descartado(self):
        """COR-6 puede devolver UNKNOWN junto a otro dominio (D-135): no cuenta."""
        with mock.patch.object(DOMINIOS.DomainResolver, 'domains_of', lambda *a: {'UNKNOWN': '', 'OT': 'networks_map'}, create=True):
            self.assertEqual(self.de_config('nat (any,WAN) source static PLC PUB')[0], [('critical', EXPONE)])
        with mock.patch.object(DOMINIOS.DomainResolver, 'domains_of', lambda *a: {'UNKNOWN': ''}, create=True):
            self.assertIn('(UNKNOWN) to EXTERNAL', self.de_config('nat (any,WAN) source static PLC PUB')[0][0][1])
            self.assertIn('(IT) to EXTERNAL', self.de_config('nat (CORP,WAN) source static PLC PUB')[0][0][1])

    def test_la_interfaz_decide(self):
        """Una IP pública detrás de la DMZ no es externa aunque el mapa la dé por EXTERNAL; 'any' no dice qué hay detrás."""
        dev = self.equipo(redes=REDES + (('0.0.0.0/0', 'EXTERNAL'),))
        for texto, interfaz, dom in (('203.0.113.9', 'DMZ', 'OT-DMZ'), ('203.0.113.9', '', 'EXTERNAL'), ('any', 'DMZ', 'OT-DMZ'),
                                     ('any', 'ENL2', 'UNKNOWN'), ('any', 'any', 'UNKNOWN'), ('192.168.50.17', 'CORP', 'OT'),
                                     ('192.168.50.17', 'WAN', 'EXTERNAL')):
            with self.subTest(texto=texto, interfaz=interfaz):
                self.assertEqual(VER.Lados(self.run_, dev).dominio(texto, interfaz), dom)


class TestIdentidad(_Nat):

    def test_formas(self):
        """La identidad se reconoce con o sin /32 y con o sin el nombre del objeto."""
        iguales = ('198.51.100.7', '198.51.100.7/32', '198.51.100.7/32 (PUB)', 'PUB')
        iguales_ = VER.Lados(None, self.equipo()).iguales
        for a in iguales:
            for b in iguales:
                with self.subTest(a=a, b=b):
                    self.assertTrue(iguales_(a, b))
            for c in ('198.51.100.8', '198.51.100.0/24', 'interface', '', 'OTRO'):
                self.assertFalse(iguales_(a, c), (a, c))
        for vacio in ('', '{', '; ,'):   # dos lados sin leer no son iguales
            self.assertFalse(iguales_(vacio, vacio))
        self.assertTrue(iguales_('any', 'any4'))
        self.assertEqual(self.de_config('PUB: nat (DMZ,WAN) static 198.51.100.7')[0], [])

    def test_grupos_que_empiezan_igual(self):
        """Dos grupos con las mismas cuatro primeras redes no son identidad: el texto las recorta."""
        cuatro = ['172.17.%d.0 255.255.255.0' % i for i in range(1, 5)]
        objetos = (grupo('A', *(cuatro + ['192.168.50.0 255.255.255.0'])),
                   grupo('B', *(cuatro + ['198.51.100.0 255.255.255.0'])))
        self.assertEqual(len(self.de_config('nat (CTRL,WAN) source static A B', objetos=objetos)[0]), 1)
        self.assertEqual(self.de_config('nat (CTRL,WAN) source static A A', objetos=objetos)[0], [])


class TestPf(_Nat):

    def pf(self, plataforma='pfsense', **kw):
        dev = self.equipo(plataforma=plataforma, zonas=kw.pop('zonas', ZONAS))
        n = {'section': 'pf', 'line': 1, 'type': 'rdr', 'pf_kind': 'rdr', 'real_if': '', 'mapped_if': 'WAN',
             'original': '198.51.100.20:8443/tcp', 'translated': '192.168.50.17:443', 'translate_hits': '',
             'untranslate_hits': '', 'internal_host': '192.168.50.17', 'ref': 'p.txt:1'}
        n.update(kw)
        dev.nat.append(n)
        return self.evaluar(dev)

    def test_texto(self):
        espera = 'NAT rdr exposes 192.168.50.17 (OT) to EXTERNAL as 198.51.100.20:8443/tcp.'
        for seccion, plataforma in (('pf', 'pfsense'), ('edgeos', 'edgeos')):
            with self.subTest(seccion=seccion):
                self.assertEqual(self.pf(plataforma, section=seccion)[0], [('critical', espera)])
                self.assertEqual(self.pf(plataforma, section=seccion, disabled=True)[0], [])
                h, _x, cob = self.pf(plataforma, section=seccion, mapped_if='igb9')
                self.assertEqual(h, [])
                self.falta(cob, '1 NAT rule not evaluated: no domain for igb9')

    def test_varios_equipos(self):
        h = self.pf(internal_host='{ 172.17.1.5, 192.168.50.17 }', translated='{ 172.17.1.5, 192.168.50.17 }:443')[0]
        self.assertEqual(h, [('critical', 'NAT rdr exposes 172.17.1.5, 192.168.50.17 (OT) to EXTERNAL as '
                                          '198.51.100.20:8443/tcp.')])

    def test_binat(self):
        h = self.pf(type='static', pf_kind='binat', original='192.168.50.40', translated='198.51.100.21',
                    internal_host='192.168.50.40')[0]
        self.assertEqual(h, [('critical', 'NAT static exposes 192.168.50.40 (OT) to EXTERNAL as 198.51.100.21.')])

    def test_falta_un_dato(self):
        """Sin dirección pública vale para la interfaz; sin equipo interno no hay hallazgo; sin interfaz no se sabe."""
        self.assertEqual(self.pf(original='')[0], [('critical', 'NAT rdr exposes 192.168.50.17 (OT) to EXTERNAL as WAN.')])
        self.assertEqual(self.pf(original=None, internal_host=None)[0][0][0], 'critical')
        h, _x, cob = self.pf(internal_host='', translated='')
        self.assertEqual(h, [])
        self.falta(cob, '1 NAT rule not evaluated: address of pf 1')
        h, _x, cob = self.pf(mapped_if='')
        self.assertEqual(h, [])
        self.falta(cob, '1 NAT rule not evaluated: no domain for pf 1')

    def test_conjunto_a_medias(self):
        """El conjunto que no cierra: lo que se leyó da su hallazgo y la regla se cuenta."""
        for texto, n in (('{', 0), ('{ 172.17.1.9,', 1), ('{ 172.17.1.9, 192.168.50.17', 1)):
            with self.subTest(texto=texto):
                h, _x, cob = self.pf(internal_host=texto, translated=texto)
                self.assertEqual(len(h), n)
                self.falta(cob, '1 NAT rule not evaluated: address of pf 1')

    def test_lista_larga(self):
        muchos = ', '.join('192.168.50.%d' % i for i in range(1, 13))
        texto = self.pf(internal_host='{ %s }' % muchos)[0][0][1]
        self.assertIn('192.168.50.8 and 4 more (OT)', texto)
        self.assertNotIn('192.168.50.9', texto)


class TestDosFuentes(_Nat):
    """show nat detail y la configuración: ninguna quita lo que la otra sí muestra, salvo la configuración completa."""

    OBJETOS = tuple(objeto('H%d' % i, 'host 192.168.50.%d' % i) for i in range(1, 5))
    CORTES = (('truncated', 'show nat detail', 'cut'), ('parsed', 'show nat detail | begin H', 'filtered'))

    @staticmethod
    def regla(i, config):
        """La regla i, manual o de objeto, como sale en cada fuente: [renglones]."""
        if config:
            return ['nat (CTRL,WAN) source static H%d 198.51.100.%d' % (i, i) if i % 2 else
                    'H%d: nat (CTRL,WAN) static 198.51.100.%d' % (i, i)]
        return ['Manual NAT Policies (Section 1)' if i % 2 else 'Auto NAT Policies (Section 2)',
                '%d (CTRL) to (WAN) source static H%d 198.51.100.%d' % (i, i, i), '    translate_hits = 0, untranslate_hits = 0',
                '    Source - Origin: 192.168.50.%d/32, Translated: 198.51.100.%d/32' % (i, i)]

    def juntar(self, del_show, de_config, completa=False, estado='parsed', comando='show nat detail', faltan=0):
        dev = self.equipo(objetos=self.OBJETOS)
        lineas = [x for i in del_show for x in self.regla(i, False)]
        if lineas:
            self.detalle(dev, *lineas[:len(lineas) - faltan])
            dev.commands.append({'parser': 'parse_asa_nat_detail', 'status': estado, 'command': comando})
        if completa:
            dev.flags.add('config_complete')
        self.configurar(dev, *[x for i in de_config for x in self.regla(i, True)])
        return dev

    def publicadas(self, dev):
        h, sin_uso, cob = self.evaluar(dev)
        return sorted(int(d.split('192.168.50.')[1].split('/')[0]) for _s, d in h), len(sin_uso), cob

    def test_ninguna_quita_a_la_otra(self):
        """Con una configuración parcial salen las reglas de las dos, en cualquier reparto, y se dice que falta."""
        partes = [[i for i in range(1, 5) if k >> (i - 1) & 1] for k in range(16)]
        for estado, comando, motivo in self.CORTES:
            for a in partes[1:]:
                for b in partes:
                    with self.subTest(motivo=motivo, del_show=a, de_config=b):
                        dev = self.juntar(a, b, False, estado, comando)
                        vistas, sin_uso, cob = self.publicadas(dev)
                        self.assertEqual((vistas, sin_uso), (sorted(set(a) | set(b)), len(a)))
                        for c in ('FW-07', 'FW-08'):
                            self.falta(cob, 'show nat detail: ' + motivo, c)
                        self.assertEqual(len(set((n['section'], n['line']) for n in dev.nat)), len(dev.nat))

    def test_configuracion_completa(self):
        """La completa manda sobre un show cortado: quita la que ya no tiene y conserva los contadores de las demás."""
        for estado, comando, motivo in self.CORTES:
            with self.subTest(motivo=motivo):
                vistas, sin_uso, cob = self.publicadas(self.juntar([1, 2, 4], [1, 2, 3], True, estado, comando))
                self.assertEqual((vistas, sin_uso), ([1, 2, 3], 2))
                self.falta(cob, 'show nat detail: ' + motivo)

    def test_show_entero(self):
        for completa in (False, True):
            with self.subTest(completa=completa):
                vistas, sin_uso, cob = self.publicadas(self.juntar([1, 2], [1, 3], completa))
                self.assertEqual((vistas, sin_uso, cob['FW-07']), ([1, 2], 2, ('yes', 'evaluated')))

    def test_solo_configuracion(self):
        for completa in (False, True):
            dev = self.juntar([], [1, 2], completa)
            self.assertEqual((self.publicadas(dev)[0], [n['line'] for n in dev.nat]), ([1, 2], [1, 1]))

    def test_regla_a_medias(self):
        """A la última regla le faltan renglones, aunque el comando parezca entero: los pone la configuración."""
        for faltan in (1, 2):
            for completa in (False, True):
                with self.subTest(faltan=faltan, completa=completa):
                    vistas, _n, cob = self.publicadas(self.juntar([1, 2], [2], completa, faltan=faltan))
                    self.assertEqual(vistas, [2] if completa else [1, 2])
                    self.assertTrue(cob['FW-07'][1].startswith('partly evaluated: show nat detail: cut'))
        vistas, _n, cob = self.publicadas(self.juntar([1, 2], [3], faltan=1))
        self.assertEqual(vistas, [1, 3])
        self.falta(cob, 'show nat detail: cut; 1 NAT rule not evaluated: address of auto 2')

    def test_no_se_mezcla_con_pf(self):
        dev = self.equipo()
        dev.nat.append({'section': 'pf', 'line': 1, 'type': 'rdr', 'translate_hits': '', 'original': '', 'translated': ''})
        self.assertEqual((ASA.nat_incompleto(dev), ASA.usar_config(dev), dev.flags), ('', False, set()))


class TestCosto(_Nat):
    """El trabajo crece con las reglas más las redes, no con su producto."""

    def grande(self, reglas, redes):
        g = grupo('G', *['192.168.%d.%d 255.255.255.255' % (50 + i // 250, 1 + i % 250) for i in range(redes)])
        suyos = tuple(objeto('M%d' % i, 'host 198.51.100.%d' % (1 + i % 250)) for i in range(reglas))
        formas = ('source static G M%d', 'source dynamic G M%d', 'source static G M%d inactive',
                  'source static G G destination static M%d M%d')
        dev = self.equipo(objetos=(g,) + suyos)
        self.configurar(dev, *['nat (%s) %s' % (('CTRL,WAN', 'any,any')[i // 4 % 2], formas[i % 4].replace('%d', str(i)))
                               for i in range(reglas)])
        return dev

    def test_cada_red_una_vez(self):
        """Un grupo compartido se resuelve una vez y el dominio de cada red se pide una vez, sean cuantas sean las reglas."""
        veces = collections.Counter()
        real = DOMINIOS.DomainResolver.domains_of
        with mock.patch.object(DOMINIOS.DomainResolver, 'domains_of', lambda self, net, ifaces=():
                               veces.update([net]) or real(self, net, ifaces)):
            h = self.evaluar(self.grande(80, 40))[0]
        self.assertEqual(len(h), 20)
        self.assertGreaterEqual(len(veces), 40)
        self.assertEqual(set(veces.values()), {1})
        with mock.patch.object(VER.Lados, '_calcular', autospec=True, side_effect=VER.Lados._calcular) as m:
            self.evaluar(self.grande(80, 40))
        pedidos = [(tuple(c[0][1]), c[0][2]) for c in m.call_args_list]
        self.assertLess(sum(len(redes) for redes, _i in pedidos if len(redes) > 1), 40 * 4)   # una vez por interfaz

    def test_tiempo(self):
        """1000 reglas con un grupo de 500 redes: antes, más de un minuto. El límite es holgado para una máquina cargada."""
        t = time.perf_counter()
        self.evaluar(self.grande(1000, 500))
        self.assertLess(time.perf_counter() - t, 20)

    def test_any_sin_interfaces(self):
        """Sin interfaces capturadas, 'any' se arma una vez con las reglas, no una vez por regla."""
        dev = self.equipo(interfaces=())
        self.detalle(dev, 'Manual NAT Policies (Section 1)', *['%d (CTRL) to (any) source static H M%d' % (i, i) for i in range(50)])
        lados = VER.Lados(self.run_, dev)
        self.assertEqual(lados.externo('any', 'CTRL'), (True, 'EXTERNAL'))
        self.assertIs(lados.interfaces(), lados.interfaces())


class TestSinNat(_Nat):

    def test_motivos(self):
        cob = self.evaluar(self.equipo())[2]
        self.assertEqual(cob, {'FW-07': ('no', 'no NAT rules captured (show nat detail / pfctl -s nat)'),
                               'FW-08': ('no', 'no NAT rules captured')})
        cob = self.evaluar(self.equipo(plataforma=N.ACP_PLATFORM))[2]
        self.assertEqual(set(cob.values()), {('no', 'not applicable: the Access Control Policy PDF has no NAT rules')})
        self.assertEqual(self.de_config('nat (CTRL,WAN) source static PLC PUB')[2]['FW-08'], ('no', 'no NAT counters'))


class TestCorrida(_Corrida):
    """De la captura al hallazgo. Hasta el enganche, las funciones nuevas se ponen en los módulos que las usan."""

    def poner(self, donde, nombre, valor):
        p = mock.patch.object(donde, nombre, valor, create=True)
        p.start()
        self.addCleanup(p.stop)

    def enganchar(self):
        if not hasattr(DOMINIOS.DomainResolver, 'domains_of'):
            self.poner(DOMINIOS.DomainResolver, 'domains_of', _domains_of)
        if not issubclass(MOTOR.CheckEngine, VER.Nat):
            self.poner(CISCO, '_config_nat', ASA.config_nat)
            self.poner(CONS, '_config_nat_rules', _config_nat_rules)
            for k, f in vars(VER.Nat).items():
                if not k.startswith('__'):
                    self.poner(MOTOR.CheckEngine, k, f)

    def test_asa(self):
        captura = ['fw-lab# show running-config', ': Saved', ':', 'ASA Version 9.14(3)18', '!', 'hostname fw-lab', '!',
                   'interface GigabitEthernet1/1', ' nameif ENLACE', ' ip address 198.51.100.2 255.255.255.240', '!',
                   'interface GigabitEthernet1/2', ' nameif OT_PLC', ' ip address 192.168.50.1 255.255.255.0', '!',
                   'object network PLC', ' host 192.168.50.17', 'object network PUB', ' host 198.51.100.7',
                   'nat (OT_PLC,%s) source static PLC PUB%s', ': end', 'fw-lab# ']
        self.enganchar()
        for i, (interfaz, fin, n, motivo) in enumerate((
                ('ENLACE', '', 1, 'evaluated'), ('any', '', 1, 'evaluated'), ('ENLACE', ' inactive', 0, 'evaluated'),
                ('ENLACE', ' description no inactive', 1, 'evaluated'),
                ('TERCERO', '', 0, 'partly evaluated: 1 NAT rule not evaluated: no domain for TERCERO'))):
            with self.subTest(interfaz=interfaz, fin=fin):
                texto = [x % (interfaz, fin) if '%s' in x else x for x in captura]
                run = self.corrida({'c.txt': texto}, 'in%d' % i)
                did = run.tables['devices'][0]['device_id']
                h = [f for f in run.tables['findings'] if f['check'] == 'FW-07']
                self.assertEqual([(f['severity'], f['description']) for f in h], [('critical', EXPONE)] * n)
                self.assertEqual(self.cobertura(run, did, 'FW-07'), ('yes' if motivo == 'evaluated' else 'no', motivo))


if __name__ == '__main__':
    unittest.main()
