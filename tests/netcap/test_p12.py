# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-12, COR-12): eventos de conexión del FMC, FL-01 a FL-05. Solo muestras sintéticas."""

import collections
import csv
import io
import itertools
import os
import random
import time
import types
import unittest
from unittest import mock

from tests.netcap.test_v150 import N, _Corrida
from netcap import corrida, pipeline
from netcap.parsers.fmc_csv import filas_csv
from netcap.verificaciones import eventos as E
from netcap.verificaciones import motor

FW = 'lab-ftd-12'
SI = ('yes', 'evaluated')
ENGANCHADO = issubclass(motor.CheckEngine, E.Eventos)
DOMINIOS = ('IT', 'OT', 'OT-DMZ', 'MGMT') + N.EXTERNAL_LIKE
CAMPOS = ('device', 'src_zone', 'dst_zone', 'src_ip', 'dst_ip', 'protocol', 'dst_port', 'action', 'rule')


class Motor(*([motor.CheckEngine] if ENGANCHADO else [E.Eventos, motor.CheckEngine])):
    """CheckEngine con las verificaciones de este módulo, también antes del enganche."""


def fila(src='IT', dst='OT', **k):
    r = {'device': FW, 'src_zone': 'Z-A', 'dst_zone': 'Z-B', 'src_domain': src, 'dst_domain': dst,
         'src_ip': '192.0.2.10', 'dst_ip': '198.51.100.20', 'protocol': 'tcp', 'dst_port': 502, 'action': 'Allow',
         'rule': 'Todo abierto', 'connections': 3, 'first_seen': '', 'last_seen': '', 'ref': 'ev.csv:2', 'device_id': FW,
         'domain_inferred': False}
    r.update(k)
    return r


def flujos(rows, fw01=('Todo abierto',), captured=True, perdidas=0,
           known_rules=('Todo abierto', 'Otra', 'Medir'), **k):
    """(hallazgos por verificación, cobertura por verificación)."""
    k['known_rules'] = known_rules
    eng = Motor(types.SimpleNamespace(fmc_lost_rows=perdidas))
    eng.flows(FW, rows, fw01 if fw01 is None else set(fw01), captured, **k)
    out = collections.defaultdict(list)
    for f in eng.findings:
        out[f['check']].append(f)
    return out, dict((c['check'], (c['evaluated'], c['reason'])) for c in eng.coverage)


class TestAccionYRegla(unittest.TestCase):

    def test_accion(self):
        casos = {'allow': ('Allow', 'Trust', 'Fastpath', 'Fast path', 'Permit', 'Permitted', 'Monitor', 'Inspect'),
                 'block': ('Block', 'Block with reset', 'Interactive Block', 'Interactive Block with reset', 'Deny',
                           'Denied', 'Dropped', 'Reset', 'Reject'),
                 '': ('', None, ' ', '-', 'N/A', 'Default Action', 'Would have dropped', 'Would block', 'Not allowed',
                      'Do not trust', 'Untrusted')}
        for esperado, textos in casos.items():
            for t in textos:
                for forma in (t, t and t.upper(), t and '  %s ' % t.replace(' ', '   ')):
                    self.assertEqual(E.flow_action(forma), esperado, forma)

    def test_regla_mayusculas_espacios_y_lista(self):
        nombres = ['Todo  abierto', 'Web, correo y DNS', 'A,B', 'Ñandú OT']
        conocidas = set(E.norm_rule(x) for x in nombres)
        for x in nombres:
            n = E.norm_rule(x)
            for t in (x, x.upper(), x.lower(), ' %s ' % x.replace(' ', '   '), x.replace(' ', '\u00a0')):
                self.assertEqual(E.event_rules(t, conocidas), [n], t)
                for lista in (t + ', Medir', 'Medir,' + t, 'M1, %s ,M2' % t):
                    self.assertEqual(E.event_rules(lista, conocidas), [n], lista)
        for a, b in itertools.permutations(nombres, 2):
            self.assertEqual(E.event_rules('%s, %s' % (a, b), conocidas), [E.norm_rule(a), E.norm_rule(b)])
        for t in ('', None, ' , ', 'Todo', 'abierto', 'Todo abierto 2'):
            self.assertEqual(E.event_rules(t, conocidas | {''}), [], t)

    def test_un_nombre_conocido_con_comas_no_se_parte(self):
        rows = [fila(rule='Todo abierto, solo DNS')]
        self.assertEqual(len(flujos(rows)[0]['FL-03']), 1)
        self.assertEqual(flujos(rows, known_rules=['Todo abierto', 'Todo abierto, solo DNS'])[0]['FL-03'], [])


    def test_lo_que_no_es_de_la_politica(self):
        """Lo que se puede afirmar de un evento depende de que todo lo que nombra sea de la política."""
        r = E.ReglasConocidas(['Todo abierto', 'Web, correo y DNS', 'Medir', ''])
        for t in ('Todo abierto', 'medir,TODO  abierto', 'Medir, web, correo y dns', 'Default Action', 'Medir, default  action',
                  '', None, ','):
            self.assertFalse(r.lee(t)[1], t)
        for t in ('Todo abierto v2', 'Todo abi', 'Web', 'Web, correo', 'Medir, Otra', 'Otra, Todo abierto', '268440002'):
            self.assertTrue(r.lee(t)[1], t)
        self.assertEqual(r.lee('Otra, Todo abierto, Medir, Todo abierto'), (['todo abierto', 'medir'], True))

    def test_tiempo_proporcional(self):
        """Una celda con muchísimas comas no detiene la corrida (el ciclo anterior crecía con el cubo)."""
        conocidas = ['Todo abierto', 'a,b,c,d', 'a,b', 'x' * 50] + ['a,b,c%d' % i for i in range(50)]
        for tramo in ('R,', 'a,', 'a,b,', ',', 'Allow,192.0.2.7,Todo abierto,3\n'):
            t = tramo * (200000 // len(tramo))
            t0 = time.process_time()
            E.event_rules(t, conocidas)
            self.assertLess(time.process_time() - t0, 30, tramo)   # tarda décimas


class TestLoQueFalta(unittest.TestCase):
    """Un dato que falta en el evento nunca quita un hallazgo con la verificación en `yes`."""

    OCULTA = {'sin accion': {'action': ''}, 'accion rara': {'action': 'Default Action'}, 'sin puerto': {'dst_port': ''},
              'sin protocolo': {'protocol': ''}, 'sin regla': {'rule': ''},
              'otra regla': {'rule': 'Todo abierto v2'}, 'regla cortada': {'rule': 'Todo abi'},
              'sin origen': {'src_domain': N.UNKNOWN_DOMAIN}, 'sin destino': {'dst_domain': N.UNKNOWN_DOMAIN}}

    TABLA = [(p, q) for p, q, _n in N.INDUSTRIAL_PORTS + N.CLEAR_ADMIN_PORTS]

    def eventos(self, puertos):
        for (p, q), src, dst, a in itertools.product(puertos + [('tcp', 443), ('icmp', 8)], DOMINIOS, DOMINIOS,
                                                     ('Allow', 'Trust', 'Block')):
            yield fila(src, dst, protocol=p, dst_port=q, action=a)

    def test_completo_queda_evaluado(self):
        dan = collections.Counter()
        for r in self.eventos(self.TABLA):
            hall, cob = flujos([r])
            self.assertEqual(cob, dict((c, SI) for c in E.EVENT_CHECKS), r)
            for c in hall:
                dan[c] += len(hall[c])
        # todo puerto de la tabla, desde IT y lo externo hacia OT, con las dos acciones que permiten
        self.assertEqual(dan['FL-01'], len(set(N.INDUSTRIAL_PORTS)) * 3 * 2)
        self.assertEqual(dan['FL-02'], len(N.CLEAR_ADMIN_PORTS) * len(DOMINIOS) ** 2 * 2)
        self.assertTrue(dan['FL-03'] and dan['FL-04'])

    def test_ocultar_datos(self):
        ocultas = [dict(kv for n in combo for kv in self.OCULTA[n].items())
                   for k in (1, 2) for combo in itertools.combinations(sorted(self.OCULTA), k)]
        vistos = set()
        for r in self.eventos([('udp', 47808), ('tcp', 23)]):
            antes = set(c for c, v in flujos([r])[0].items() if v)
            for o in ocultas:
                hall, cob = flujos([dict(r, **o)])
                for c in antes:
                    if not hall[c]:
                        self.assertEqual(cob[c][0], 'no', (c, o, r))
                        self.assertTrue(cob[c][1].startswith('partly evaluated: 1 flow not evaluated: '), cob[c])
                        vistos.add(c)
        self.assertEqual(vistos, set(E.EVENT_CHECKS))

    def test_lo_que_no_podria_dar_no_se_cuenta(self):
        casos = [('FL-01', fila(N.UNKNOWN_DOMAIN, 'OT', dst_port=443)), ('FL-01', fila(N.UNKNOWN_DOMAIN, 'IT')),
                 ('FL-01', fila('IT', 'OT', dst_port='', protocol='icmp')), ('FL-01', fila('MGMT', 'OT', dst_port='')),
                 ('FL-01', fila(action='Block', dst_port='')), ('FL-02', fila(action='', dst_port=443)),
                 ('FL-02', fila(dst_port='', protocol='icmp')), ('FL-03', fila(action='Block', rule='')),
                 ('FL-03', fila(action='', rule='Otra')), ('FL-04', fila(N.UNKNOWN_DOMAIN, 'OT')),
                 ('FL-04', fila('IT', 'MGMT', action=''))]
        for c, r in casos:
            hall, cob = flujos([r])
            self.assertEqual((hall[c], cob[c]), ([], SI), (c, r))

    def test_textos(self):
        U = N.UNKNOWN_DOMAIN
        p = 'partly evaluated: '
        casos = [
            ('FL-01', [fila(dst_port='', src_ip='192.0.2.%d' % i) for i in range(3)],
             '3 flows not evaluated: no destination port'),
            ('FL-02', [fila(dst_port='')], '1 flow not evaluated: no destination port'),
            ('FL-01', [fila(U)], '1 flow not evaluated: no domain for Z-A'),
            ('FL-01', [fila(U, U, src_zone='', dst_zone='')],
             '1 flow not evaluated: no domain for 192.0.2.10, 198.51.100.20'),
            ('FL-01', [fila(U, src_zone='Z%02d' % i) for i in range(10)], '10 flows not evaluated: no domain for ' +
             ', '.join('Z%02d' % i for i in range(8)) + ' and 2 more'),
            ('FL-04', [fila('IT', U, action='Block')], '1 flow not evaluated: no domain for Z-B'),
            ('FL-04', [fila(action='')], '1 flow not evaluated: action not recognized'),
            ('FL-03', [fila(rule=' ')], '1 flow not evaluated: no Access Control Rule in the event'),
            ('FL-01', [fila(U, dst_port=''), fila(U), fila(action='?')],
             '3 flows not evaluated: action not recognized; no destination port; no domain for Z-A')]
        for c, rows, texto in casos:
            for orden in (rows, rows[::-1]):
                self.assertEqual(flujos(orden)[1][c], ('no', p + texto))

    def test_sin_politica(self):
        texto = 'partly evaluated: 1 flow not evaluated: the policy of this device was not captured'
        for captured in (True, False):
            hall, cob = flujos([fila(), fila(action='Block')], fw01=None, captured=captured)
            self.assertEqual((hall['FL-03'], cob['FL-03']), ([], ('no', texto)))
            self.assertEqual((len(hall['FL-01']), cob['FL-01']), (1, SI))
        self.assertEqual(flujos([fila()], fw01=())[1]['FL-03'], SI)   # política capturada, sin reglas any-any

    def test_regla_que_no_es_de_la_politica(self):
        texto = ('no', 'partly evaluated: 1 flow not evaluated: the rule name is not in the captured policy')
        for regla in ('Todo abierto v2', 'Todo abi', 'Otra, Nueva', 'Nueva,Otra'):
            for resto in ([], [fila(rule='Otra')], [fila()]):   # y las que sí se conocen se siguen evaluando
                hall, cob = flujos([fila(rule=regla)] + resto)
                self.assertEqual(cob['FL-03'], texto, regla)
                self.assertEqual(len(hall['FL-03']), sum(r['rule'] == 'Todo abierto' for r in resto))
                self.assertEqual(cob['FL-01'], SI)
        # sin los nombres de la política (una ACL sin remark) no se conoce ninguna
        self.assertEqual(flujos([fila()], fw01=(), known_rules=())[1]['FL-03'], texto)
        # la acción por defecto no es una regla, y a una bloqueada no la permitió nadie
        for r in (fila(rule='Default Action'), fila(rule='Nueva', action='Block')):
            self.assertEqual(flujos([r])[1]['FL-03'], SI)
        # con la regla any-any en la lista hay hallazgo, y no queda nada por saber
        hall, cob = flujos([fila(rule='Todo abierto, Nueva')])
        self.assertEqual((len(hall['FL-03']), cob['FL-03']), (1, SI))

    def test_regla_ilegible(self):
        otra = 'with a condition or object that could not be resolved: '
        for dudosas, texto in ((['Rara'], '1 rule ' + otra + 'Rara'), (['Rara', 'Otra rara'], '2 rules ' + otra +
                                                                      'Otra rara, Rara')):
            hall, cob = flujos([fila(), fila(rule='Rara', dst_port=443)], fw01_dudosas=dudosas)
            self.assertEqual(len(hall['FL-03']), 1)   # el de la regla que sí se leyó se queda
            self.assertEqual(cob['FL-03'], ('no', 'partly evaluated: ' + texto))
            self.assertEqual([cob[c] for c in ('FL-01', 'FL-02', 'FL-04')], [SI] * 3)

    def test_filas_perdidas(self):
        for n, texto in ((1, '1 CSV row could not be read'), (2, '2 CSV rows could not be read')):
            hall, cob = flujos([fila()], perdidas=n)
            self.assertEqual(len(hall['FL-01']), 1)
            self.assertEqual(set(cob.values()), {('no', 'partly evaluated: ' + texto)})
            self.assertEqual(set(flujos([], perdidas=n)[1].values()),
                             {('no', 'no FMC connection events for the device; ' + texto)})
        self.assertEqual(set(flujos([])[1].values()), {('no', 'no FMC connection events for the device')})
        self.assertEqual(flujos([], captured=False)[1], {})


class TestHallazgos(unittest.TestCase):

    def test_accion_y_nota(self):
        for accion, cola in (('Allow', ''), ('ALLOW', ''), ('Trust', ', Trust'), ('Fastpath', ', Fastpath')):
            f, = flujos([fila(action=accion)])[0]['FL-01']
            self.assertEqual(f['description'], 'Permitted flow tcp/502 (Modbus/TCP) from IT to OT: 3 connections (rule '
                             '"Todo abierto"%s).' % cola)
            self.assertEqual((f['domain_note'], f['confidence']), ('', N.CONF_OUTPUT))
        f, = flujos([fila(domain_inferred=True)])[0]['FL-01']
        self.assertEqual((f['domain_note'], f['confidence']), (N.NOTE_INFERRED_DOMAIN, N.CONF_INFERRED))

    def test_sin_protocolo(self):
        hall = flujos([fila(protocol=''), fila(protocol='', dst_port=23)])[0]
        self.assertIn('Permitted flow 502 (Modbus/TCP; the event has no protocol) from IT', hall['FL-01'][0]['description'])
        self.assertIn('flow 23 (telnet; the event has no protocol): 3', hall['FL-02'][0]['description'])

    def test_fl03_nombra_la_regla_de_la_politica(self):
        for t in ('TODO  ABIERTO', 'Todo abierto, Medir', 'Medir,todo abierto'):
            f, = flujos([fila(rule=t)])[0]['FL-03']
            self.assertIn('by the any-any rule "Todo abierto" (FW-01): 3 connections.', f['description'])

    def test_dos_flujos_iguales_no_se_funden(self):
        """Dos filas de flows.csv que solo difieren en un dato, con el mismo conteo, dan dos hallazgos."""
        otro = {'device': FW.upper(), 'src_zone': 'Z-C', 'dst_zone': '', 'src_ip': '192.0.2.11', 'dst_ip': '198.51.100.21',
                'action': 'Trust', 'rule': 'todo ABIERTO'}
        self.assertEqual(set(otro) | {'protocol', 'dst_port'}, set(CAMPOS))
        self.assertLessEqual(set(x for x, _t in E.DISTINGUE), set(CAMPOS))
        for campo, valor in otro.items():
            for check, port in (('FL-01', 502), ('FL-02', 23), ('FL-03', 443)):
                a = fila(dst_port=port)
                self.assertEqual(len(flujos([a, dict(a, **{campo: valor})])[0][check]), 2, (campo, check))
        self.assertEqual(len(flujos([fila(dst_port=53), fila(dst_port=53, protocol='udp')])[0]['FL-03']), 2)
        f = flujos([fila(dst_port=23), fila(dst_port=23, action='Trust')])[0]['FL-02']
        self.assertEqual(sorted(x['description'].split(': ')[1] for x in f),
                         ['3 connections (action Allow).', '3 connections (action Trust).'])

    def test_fl04_agrupa_por_dominio_si_falta_la_zona(self):
        def pares(rows):
            hall, cob = flujos(rows)
            self.assertEqual(cob['FL-04'], SI)
            return [(f['object'], f['description']) for f in hall['FL-04']]
        b = dict(action='Block', dst_zone='')
        self.assertEqual(pares([fila(connections=3, **b), fila('IT', 'OT-DMZ', connections=11, **b),
                                fila(connections=4, dst_ip='198.51.100.9', **b)]),
                         [('Z-A -> OT', 'Blocked flows Z-A (IT) -> OT (OT): 7 connections.'),
                          ('Z-A -> OT-DMZ', 'Blocked flows Z-A (IT) -> OT-DMZ (OT-DMZ): 11 connections.')])
        # la misma zona con dos dominios (los dio la IP) son dos pares, y no se pierde ninguna conexión
        self.assertEqual([d.split(': ')[1] for _o, d in pares([
            fila(connections=3, action='Block'), fila('IT', 'OT-DMZ', connections=11, action='Block')])],
            ['3 connections.', '11 connections.'])


class TestFL05(unittest.TestCase):

    def corre(self, rows, nombres=('Todo  abierto', 'Web'), perdidas=0):
        eng = Motor(types.SimpleNamespace(fmc_lost_rows=perdidas))
        log = {'dc': 'Yes', 'begin': 'No', 'end': 'Yes'}
        views = [{'name': n, 'object': str(i), 'category': 'user', 'logging': log, 'ref': 'a.pdf:p%d' % i}
                 for i, n in enumerate(nombres, 1)]
        dev = types.SimpleNamespace(device_id='acp-lab', acp={'destinos': [FW]})
        eng.acp_unused(dev, views, rows)
        return [f['object'] for f in eng.findings], (eng.coverage[0]['evaluated'], eng.coverage[0]['reason'])

    BASE = ' (2 rules with logging enabled; 0 without logging enabled cannot be evaluated; events from %s)' % FW

    def test_nombres(self):
        for t in ('Todo abierto', 'TODO   abierto', 'todo abierto, Medir'):
            hall, cob = self.corre([fila(rule=t)])
            self.assertEqual((hall, cob[0]), (['2'], 'no' if 'Medir' in t else 'yes'))   # `Medir` no es de esta política
        self.assertEqual(self.corre([fila(rule='todo abierto, web')])[0], [])

    def test_sin_regla_o_con_otra(self):
        # si de ningún evento se sabe la regla, no se afirma que ninguna esté sin uso
        for regla, texto in (('', 'no Access Control Rule in the event'),
                             ('Todo abierto v2', 'the rule name is not in the captured policy')):
            self.assertEqual(self.corre([fila(rule=regla)]),
                             ([], ('no', 'partly evaluated: 1 flow not evaluated: ' + texto + self.BASE)))
        self.assertEqual(self.corre([fila(rule='Web'), fila(rule='Todo abi')]),
                         (['1'], ('no', 'partly evaluated: 1 flow not evaluated: the rule name is not in the captured '
                                        'policy' + self.BASE)))
        self.assertEqual(self.corre([fila(rule='Default Action')]), (['1', '2'], ('yes', 'evaluated' + self.BASE)))
        self.assertEqual(self.corre([fila(rule=''), fila(rule='Web'), fila(rule='')]),
                         (['1'], ('no', 'partly evaluated: 2 flows not evaluated: no Access Control Rule in the event' +
                                  self.BASE)))

    def test_filas_perdidas(self):
        self.assertEqual(self.corre([fila(rule='Web')], perdidas=1),
                         (['1'], ('no', 'partly evaluated: 1 CSV row could not be read' + self.BASE)))
        self.assertEqual(self.corre([], perdidas=1)[1], ('no', 'no FMC connection events from the target devices (%s); 1 '
                                                               'CSV row could not be read' % FW))


def texto_csv(filas, delim=',', fin='\n'):
    s = io.StringIO()
    csv.writer(s, delimiter=delim, lineterminator=fin).writerows(filas)
    return s.getvalue()


def lee(texto, delim=','):
    return list(filas_csv(io.StringIO(texto, newline=''), delim))


class TestFilasCsv(unittest.TestCase):

    ENC = ['Action', 'Initiator IP', 'Responder IP', 'Destination Port / ICMP Code', 'Access Control Rule', 'Count']

    def filas(self, n=12):
        """Con y sin comillas: cada tercera fila trae una regla con coma."""
        return [self.ENC] + [['Allow', '192.0.2.%d' % i, '198.51.100.7', '502 / tcp',
                              'Todo, Medir' if i % 3 == 0 else 'Todo', str(i)] for i in range(1, n + 1)]

    def test_bien_escrito_no_cambia(self):
        celdas = ['x', '', 'a,b', 'di "hola"', 'una\ndos', 'una\r\ndos,tres\n\ncuatro', '"', '\n', 'a;b\tc']
        filas = [self.ENC] + [self.ENC[:i] + [c] + self.ENC[i + 1:] for i in range(6) for c in celdas]
        for delim, fin in itertools.product(',;\t', ('\n', '\r\n')):
            t = texto_csv(filas + [[], ['corta'], ['a', 'b']] + filas, delim, fin)
            lector = csv.reader(io.StringIO(t, newline=''), delimiter=delim)
            self.assertEqual(lee(t, delim), [(lector.line_num, f) for f in lector])
        self.assertEqual(lee(''), [])

    def test_comilla_sin_cerrar_en_cada_celda(self):
        filas = self.filas()
        for delim, fin in itertools.product(',;', ('\n', '\r\n')):
            lineas = texto_csv(filas, delim, fin).splitlines(True)
            for i, col in itertools.product(range(1, len(filas)), range(len(self.ENC))):
                if filas[i][4] != 'Todo':
                    continue   # la línea sin otras comillas
                partes = lineas[i].split(delim)
                partes[col] = '"' + partes[col]
                got = lee(''.join(lineas[:i] + [delim.join(partes)] + lineas[i + 1:]), delim)
                self.assertEqual([n for n, _f in got], list(range(1, len(filas) + 1)))
                self.assertEqual([f for n, f in got if n != i + 1], filas[:i] + filas[i + 1:], (i, col))

    def test_varias_comillas(self):
        for malas in itertools.combinations((2, 4, 5, 8, 11), 3):
            filas = self.filas()
            lineas = texto_csv(filas).splitlines(True)
            for i in malas:
                lineas[i] = lineas[i].replace('Todo', '"Todo', 1)
            got = lee(''.join(lineas))
            self.assertEqual([f for n, f in got if n - 1 not in malas],
                             [f for i, f in enumerate(filas) if i not in malas], malas)
            self.assertEqual(sum(len(f) != len(self.ENC) for _n, f in got), 3)

    def test_dos_comillas_sueltas_en_la_misma_columna(self):
        """La fila pegada queda bien escrita y con las columnas correctas: nada sale en silencio."""
        for col, (i, j) in itertools.product(range(len(self.ENC)), itertools.combinations((1, 2, 3, 5, 8, 12), 2)):
            filas = [[x.replace('Todo, Medir', 'Todo') for x in f] for f in self.filas()]
            sucias = [list(f) for f in filas]
            lineas = texto_csv(sucias).splitlines(True)
            for k, forma in ((i, '"%s'), (j, '%s"')):
                partes = lineas[k].rstrip('\n').split(',')
                partes[col] = forma % partes[col]
                lineas[k] = ','.join(partes) + '\n'
            got = lee(''.join(lineas))
            self.assertEqual([n for n, _f in got], list(range(1, len(filas) + 1)), (col, i, j))
            self.assertEqual([f for n, f in got if n - 1 not in (i, j)],
                             [f for k, f in enumerate(filas) if k not in (i, j)], (col, i, j))

    def test_comillas_al_azar(self):
        """Con dos o tres comillas de más o de menos en cualquier lugar, no falta ninguna fila."""
        azar, base = random.Random(12), texto_csv(self.filas(20))
        inicio = base.index('\n') + 1
        for _x in range(600):
            t = base
            for _y in range(azar.choice((2, 3))):
                q = [k for k, c in enumerate(t) if c == '"' and k > inicio]
                p = azar.choice(q) if q and azar.random() < .5 else None
                if p is None:
                    p = azar.randrange(inicio, len(t))
                    t = t[:p] + '"' + t[p:]
                else:
                    t = t[:p] + t[p + 1:]
            self.assertEqual([n for n, _f in lee(t)], list(range(1, 22)), t)

    def test_fila_bien_escrita_con_otras_columnas(self):
        """Las dos comillas en columnas distintas: la fila pegada queda bien escrita y con otro número de columnas."""
        filas = [[x.replace('Todo, Medir', 'Todo') for x in f] for f in self.filas()]
        for a, b in itertools.permutations(range(len(self.ENC)), 2):
            lineas = texto_csv(filas).splitlines(True)
            for k, col, forma in ((3, a, '"%s'), (4, b, '%s"')):
                partes = lineas[k].rstrip('\n').split(',')
                partes[col] = forma % partes[col]
                lineas[k] = ','.join(partes) + '\n'
            self.assertEqual([n for n, _f in lee(''.join(lineas))], list(range(1, len(filas) + 1)), (a, b))

    def test_fila_cortada_dentro_de_una_comilla(self):
        """La primera línea es una fila corta que deja su comilla abierta; otra, más abajo, la cierra."""
        filas = [[x.replace('Todo, Medir', 'Todo') for x in f] for f in self.filas()]
        for a, b, j in itertools.product(range(1, len(self.ENC) - 1), range(len(self.ENC)), (4, 6)):
            if a == b and j == 4:
                continue   # sin filas en medio no se distingue de una celda con un salto de línea
            lineas = texto_csv(filas).splitlines(True)
            lineas[3] = ','.join(filas[3][:a] + ['"' + filas[3][a]]) + '\n'
            lineas[j] = ','.join(filas[j][:b] + [filas[j][b] + '"'] + filas[j][b + 1:]) + '\n'
            self.assertEqual([n for n, _f in lee(''.join(lineas))], list(range(1, len(filas) + 1)), (a, b, j))

    def test_encabezado_con_salto_de_linea(self):
        enc = self.ENC[:3] + ['Destination Port /\nICMP Code'] + self.ENC[4:]
        for titulo in ([], [['Reporte', '2026']], [['Reporte']]):
            filas = titulo + [enc] + self.filas()[1:]
            self.assertEqual([f for _n, f in lee(texto_csv(filas))], filas)

    def test_celda_con_saltos_despues_de_la_mala(self):
        filas = self.filas(4)
        filas[3][4] = 'una\ndos'
        t = texto_csv(filas).replace('192.0.2.1', '"192.0.2.1', 1)
        self.assertEqual([f for _n, f in lee(t)][2:], filas[2:])

    def test_si_las_lineas_sueltas_no_son_filas_no_se_parte(self):
        mala = 'Allow,"uno\ndos "tres" cuatro",x,y,z,1\n'
        got = lee(texto_csv(self.filas(1)) + mala + texto_csv(self.filas(2)[2:]))
        self.assertEqual(got[2:], [(4, next(csv.reader(io.StringIO(mala)))), (5, self.filas(2)[2])])

    def test_lineal(self):
        """Muchas comillas sin cerrar no releen el resto del archivo cada vez."""
        lineas = texto_csv(self.filas(3)[:3] * 700).splitlines(True)
        malas = [x.replace('Todo', '"Todo') for x in lineas]
        leidas = []

        def cuenta(real):
            return lambda filas, **k: real((leidas.append(1) or x for x in filas), **k)
        with mock.patch('netcap.parsers.fmc_csv.csv.reader', cuenta(csv.reader)):
            self.assertEqual(len(lee(''.join(malas))), len(malas))
        self.assertLess(len(leidas), 12 * len(malas))


class _LectorCsv(object):
    """csv.reader de corrida.py, con filas_csv (hasta el enganche)."""

    def __init__(self, lineas, delimiter):
        self.filas, self.line_num = filas_csv(lineas, delimiter), 0

    def __iter__(self):
        for self.line_num, f in self.filas:
            yield f


class TestDePuntaAPunta(_Corrida):

    CLI = ['> show version', '--------------------[ %s ]--------------------' % FW,
           'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.0.1 (Build 84)']
    COLS = ['Action', 'Initiator IP', 'Responder IP', 'Ingress Security Zone', 'Egress Security Zone',
            'Destination Port / ICMP Code', 'Access Control Rule', 'Device', 'Count']

    def setUp(self):
        super().setUp()
        self.parches = [
            mock.patch.object(motor, 'CheckEngine', Motor), mock.patch.object(pipeline, 'flow_rows', E.flow_rows),
            mock.patch.object(corrida, 'csv', types.SimpleNamespace(reader=_LectorCsv,
                                                                    field_size_limit=csv.field_size_limit))]
        for p in self.parches:
            p.start()
            self.addCleanup(p.stop)

    def eventos(self, *filas):
        return texto_csv([self.COLS] + [list(f) for f in filas]).splitlines()

    def ev(self, i=1, zi='IT_LAN', ze='OT_PLC', regla='Todo', a='Allow', p='502 / tcp', dev=FW):
        return [a, '192.0.2.%d' % i, '198.51.100.7', zi, ze, p, regla, dev, '1']

    def test_dominio_inferido(self):
        run = self.corrida({'ev.csv': self.eventos(self.ev())})
        f, = self.hallazgos(run, FW, 'FL-01')
        self.assertEqual((f['confidence'], f['domain_note']), (N.CONF_INFERRED, N.NOTE_INFERRED_DOMAIN))
        self.assertEqual(self.cobertura(run, FW, 'FL-01'), SI)

    def test_dominio_inferido_de_cada_extremo(self):
        """`domain_inferred` mira los dos extremos, y un dominio dado por la IP o por el mapa no es inferido."""
        def corre(zi, ze):
            redes = os.path.join(self.work, 'redes.csv')
            zonas = os.path.join(self.work, 'zonas.csv')
            with open(redes, 'w', encoding='utf-8') as fh:
                fh.write('cidr,domain\n192.0.2.0/24,IT\n198.51.100.0/24,OT\n')
            with open(zonas, 'w', encoding='utf-8') as fh:
                fh.write('device,interface_or_zone,domain\n*,Z-IT,IT\n*,Z-OT,OT\n')
            run = types.SimpleNamespace(resolver=N.DomainResolver(N.DomainResolver.load_zones(zonas),
                                                                  N.DomainResolver.load_networks(redes)), flows={})
            run.flows[(FW, zi, ze, '192.0.2.1', '198.51.100.7', 'tcp', 502, 'Allow', 'Todo')] = {
                'connections': 1, 'initiator_bytes': 0, 'responder_bytes': 0, 'first_seen': None, 'last_seen': None,
                'apps': set(), 'ref': 'ev.csv:2'}
            r, = E.flow_rows(run)
            self.assertEqual((r['src_domain'], r['dst_domain']), ('IT', 'OT'), (zi, ze))
            return r['domain_inferred']
        origen, destino = {'IT_LAN': True, 'Z-IT': False, 'Piso-1': False, '': False}, {
            'OT_PLC': True, 'Z-OT': False, 'Celda-2': False, '': False}
        for zi, ze in itertools.product(origen, destino):
            self.assertEqual(corre(zi, ze), origen[zi] or destino[ze], (zi, ze))

    def test_zona_sin_dominio(self):
        run = self.corrida({'ev.csv': self.eventos(self.ev(ze='Celda-2'))})
        self.assertEqual(self.hallazgos(run, FW, 'FL-01'), [])
        self.assertEqual(self.cobertura(run, FW, 'FL-01'),
                         ('no', 'partly evaluated: 1 flow not evaluated: no domain for Celda-2'))

    def test_comilla_sin_cerrar(self):
        lineas = self.eventos(*[self.ev(i) for i in range(1, 101)])
        lineas[4] = lineas[4].replace('Todo', '"Todo')
        run = self.corrida({'ev.csv': lineas})
        self.assertEqual((len(run.tables['flows']), run.exit_code), (99, 2))
        self.assertEqual(len(self.hallazgos(run, FW, 'FL-01')), 99)
        self.assertEqual(sorted(int(r['ref'].split(':')[1]) for r in E.flow_rows(run)),
                         [n for n in range(2, 102) if n != 5])
        if ENGANCHADO:
            self.assertEqual(self.cobertura(run, FW, 'FL-01'), ('no', 'partly evaluated: 1 CSV row could not be read'))

    ACC = ['> show access-control-config', '', '====================[ Lab ]====================',
           'Default Action            : Block', '', '---------------[ Rule: Otra ]---------------',
           '    Action                : Block', '    Rule Hits             : 0', '    Variable Set          : Default-Set', '',
           '---------------[ Rule: Todo ]---------------', '    Action                : Allow',
           '    Rule Hits             : 5', '    Variable Set          : Default-Set', '',
           '===============[ Advanced Settings ]================', '>']

    @unittest.skipUnless(ENGANCHADO, 'evaluate_checks entrega las reglas de la política con el enganche')
    def test_politica_cortada_en_cualquier_linea(self):
        """Sin el FL-03 de la regla any-any, la cobertura lo dice; con la política entera, sale."""
        ajena = ('no', 'partly evaluated: 1 flow not evaluated: the rule name is not in the captured policy')
        for n in (len(self.ACC), 11, 10, 9):
            run = self.corrida({'c.txt': self.CLI + self.ACC[:n], 'ev.csv': self.eventos(self.ev())}, 'in%d' % n)
            obtenido = len(self.hallazgos(run, FW, 'FL-03')), self.cobertura(run, FW, 'FL-03')
            self.assertEqual(obtenido, (1, SI) if n == len(self.ACC) else (0, ajena), n)

    def test_el_equipo_sin_politica(self):
        run = self.corrida({'ev.csv': self.eventos(self.ev())})
        motivo = 'the policy of this device was not captured' if ENGANCHADO else \
            'the rule name is not in the captured policy'   # antes del enganche, flows no sabe que no hay política
        self.assertEqual(self.cobertura(run, FW, 'FL-03'), ('no', 'partly evaluated: 1 flow not evaluated: ' + motivo))


if __name__ == '__main__':
    unittest.main()
