# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (P-08): lectura de show access-control-config (FTD) y campos de sus reglas. Solo muestras sintéticas."""

import itertools
import types
import unittest
from unittest import mock

from tests.netcap.test_v150 import N, _Corrida   # deja motor/ en sys.path

from netcap.parsers import reglas_ftd  # noqa: E402
from netcap.politicas import acc  # noqa: E402

DID = 'lab-ftd-08'
RED_A, RED_B, PLC = 'RED-A (172.17.0.0/16)', 'RED-B (192.168.50.0/24)', 'PLC7 (192.168.50.17)'
TEL, HTTPS = 'TELNET (protocol 6, port 23)', 'HTTPS (protocol 6, port 443)'
SEIS = ['LAN6 (2001:db8:50::/48)', '2001:db8:50::17', 'fd00:50::/64', 'BUCLE6 (::1)']
CAMPOS = ['Source Zones', 'Destination Zones', 'Source Networks', 'Destination Networks', 'Source Ports',
          'Destination Ports']
ZONAS = ['device,interface_or_zone,domain', '*,Z-IT,IT', '*,Z-OT,OT', '*,Z-WAN,EXTERNAL', '*,Z-DMZ,OT-DMZ']


def titulo(texto, signo='-', ancho=52):
    return '[ %s ]' % texto if len(texto) + 4 >= ancho else ('[ %s ]' % texto).center(ancho, signo)


def lista(campo, valores):
    valores = [valores] if isinstance(valores, str) else list(valores)
    return ['    %-22s: %s' % (campo, valores[0])] + ['    %-22s  %s' % ('', v) for v in valores[1:]]


def regla(nombre, accion='Allow', extra=(), **campos):
    """Líneas de una regla; campos: source_networks=[...]."""
    out = [titulo('Rule: ' + nombre), '    Action                : ' + accion, '    Intrusion Policy      : Balanced',
           '    ISE Metadata          : ', '']
    for c in CAMPOS:
        if c.lower().replace(' ', '_') in campos:
            out += lista(c, campos[c.lower().replace(' ', '_')])
    return out + list(extra) + [
        '    Logging Configuration', '      DC                  : Enabled', '      Beginning           : Disabled',
        '      End                 : Enabled', '      Files               : Disabled', '    Safe Search           : No',
        '    Rule Hits             : 5', '    Variable Set          : Default-Set', '']


INICIO = ['', titulo('ACP-LAB', '='), 'Description               : ', 'Default Action            : Block',
          'Default Policy            : Balanced', 'Logging Configuration', '    DC                    : Disabled',
          '    Beginning             : Disabled', '    End                   : Disabled', 'Rule Hits                 : 7',
          'Variable Set              : Default-Set', '', titulo('Security Intelligence - Network Whitelist', '='),
          '    Name                  : Global-Whitelist (List)', '',
          titulo('Rule Set: admin_category (Built-in)', '='), '']
FINAL = [titulo('Rule Set: root_category (Built-in)', '='), '', titulo('Advanced Settings', '='), 'General Settings',
         '  Maximum URL Length                  : 1024']


def salida(*reglas):
    return INICIO + [ln for r in reglas for ln in r] + FINAL


def leer(lineas, dev=None, filtro=''):
    """(acc, bloque, registros) de una salida."""
    block = N.Block('clish', 'show access-control-config' + filtro, 1, 'c.txt')
    block.buffer = True
    for i, ln in enumerate(lineas):
        block.add(i + 2, ln)
    dev = dev or types.SimpleNamespace(acc=None)
    n = reglas_ftd.leer_acc(block, dev, types.SimpleNamespace(platform=lambda name: None))
    return dev.acc, block, n


def una(*args, **campos):
    """La regla leída de una salida con esa sola regla."""
    datos = leer(salida(regla(*args, **campos)))[0]
    assert len(datos['rules']) == 1 and 'cut_rule' not in datos, datos
    return datos['rules'][0]


def valores(rule, *claves):
    return set(tuple(f[k] for k in claves) for f in acc.filas(rule, 'permit'))


class TestLector(unittest.TestCase):

    def test_salida_entera(self):
        datos, block, n = leer(salida(regla('Uno', source_zones='Z-IT', source_networks=[RED_A, PLC]), regla('Dos', 'Block')))
        self.assertEqual((datos['policy'], datos['default_action'], datos['default_ips'], datos['default_hits']),
                         ('ACP-LAB', 'Block', 'Balanced', 7))
        self.assertEqual(datos['default_logging']['dc'], 'Disabled')
        self.assertEqual([(r['name'], r['section'], r['order']) for r in datos['rules']],
                         [('Uno', 'admin_category', 1), ('Dos', 'admin_category', 2)])
        uno = datos['rules'][0]
        self.assertEqual(uno['fields']['source networks'], [RED_A, PLC])
        self.assertEqual((uno['fields']['action'], uno['fields']['rule hits']), (['Allow'], ['5']))
        self.assertEqual((uno['logging']['dc'], uno['logging']['end']), ('Enabled', 'Enabled'))
        self.assertEqual((block.truncated, 'cut_rule' in datos, n), (False, False, 3))

    def test_titulo_con_cualquier_relleno(self):
        """D-32: los guiones del título son opcionales a cada lado; también los '=' de las secciones."""
        nombre = 'Mantenimiento remoto a tableros electricos de la planta 7'
        for a, b in itertools.product(range(3), repeat=2):
            lineas = salida(regla('Uno', source_networks=RED_A), regla(nombre, source_networks=RED_B))
            lineas = ['-' * a + '[ Rule: %s ]' % nombre + '-' * b if nombre in x else x for x in lineas]
            lineas = ['=' * a + x.strip('=') + '=' * b if x.startswith('=') else x for x in lineas]
            datos, block, _n = leer(lineas)
            self.assertEqual([r['name'] for r in datos['rules']], ['Uno', nombre], (a, b))
            self.assertEqual([r['fields']['source networks'] for r in datos['rules']], [[RED_A], [RED_B]])
            self.assertEqual((datos['policy'], datos['rules'][1]['section'], block.truncated),
                             ('ACP-LAB', 'admin_category', False), (a, b))

    def test_lo_que_esta_a_la_derecha_sigue_la_lista(self):
        """D-36: en cada campo y cada posición, un miembro con ':' o con forma de título es un miembro."""
        for campo, raro, pos in itertools.product(CAMPOS, SEIS + ['web.lab.example: 8080', 'Users', '[ X ]'], range(1, 4)):
            valores_ = ['A', 'B', 'C']
            valores_.insert(pos, raro)
            r = una('R', **{campo.lower().replace(' ', '_'): valores_})
            self.assertEqual(r['fields'][campo.lower()], valores_, (campo, raro, pos))
            self.assertEqual([k for k in r['fields'] if k not in ('action', 'intrusion policy', 'ise metadata')],
                             [campo.lower(), 'safe search', 'rule hits', 'variable set'])

    def test_encabezado_sin_dos_puntos(self):
        """D-36: tras cada campo, un encabezado a la altura de los campos no es un miembro más."""
        for campo, titulo_ in itertools.product(CAMPOS, ['Users', 'URLs', 'Applications', 'VLAN Tags']):
            r = una('R', extra=['    ' + titulo_, '      uno.lab.example', '      Dos'],
                    **{campo.lower().replace(' ', '_'): ['A', 'B']})
            self.assertEqual(r['fields'][campo.lower()], ['A', 'B'], (campo, titulo_))
            self.assertEqual(r['fields'][titulo_.lower()], ['uno.lab.example', 'Dos'], (campo, titulo_))
            self.assertEqual(r['logging']['dc'], 'Enabled')

    def test_encabezado_despues_del_registro(self):
        lineas = salida(regla('R'))
        corte = next(i for i, ln in enumerate(lineas) if 'Safe Search' in ln)
        r = leer(lineas[:corte] + ['    Applications', '      Webex (2776)'] + lineas[corte:])[0]['rules'][0]
        self.assertEqual((r['fields']['applications'], r['logging']['dc']), (['Webex (2776)'], 'Enabled'))

    TRES = [('Uno', 'Block', dict(source_zones='Z-IT', source_networks=RED_A, destination_ports=HTTPS)),
            ('Dos', 'Allow', dict(source_zones='Z-OT', source_networks=[RED_B, PLC], destination_networks=RED_A,
                                  destination_ports=TEL)),
            ('Tres', 'Allow', dict(destination_networks=PLC))]

    LLENA = dict(source_zones='Z-IT', destination_zones='Z-OT', source_networks=[RED_A, PLC], destination_networks=RED_B,
                 destination_ports=[TEL, HTTPS])

    def tres(self):
        return [regla(n, a, **k) for n, a, k in self.TRES]

    def test_titulo_en_cualquier_columna(self):
        """Un título es un título aunque esté más a la derecha que los ':' de los campos."""
        enteras = leer(salida(*self.tres()))[0]['rules']
        for i, sangria, guiones, previo in itertools.product(range(3), (1, 14, 26, 30, 60), (True, False), ('', '# ')):
            r = self.tres()
            r[i][0] = ' ' * sangria + previo + (r[i][0] if guiones else r[i][0].strip('-'))
            datos, block, _n = leer(salida(*r))
            self.assertEqual([(x['name'], x['fields']) for x in datos['rules']], [(x['name'], x['fields']) for x in enteras])
            self.assertFalse(block.truncated)

    def test_regla_sin_titulo(self):
        """Sin su título (perdido o irreconocible) una regla sale aparte, con sus campos y la salida en duda: nunca se funde."""
        enteras = leer(salida(*self.tres()))[0]['rules']
        danos = [[], ['-----[ Rle: Dos ]-----'], ['----- Rule: Dos ]-----'], ['basura']]
        for i, dano in itertools.product(range(3), danos):
            r = self.tres()
            r[i][0:1] = dano
            datos, block, n = leer(salida(*r))
            self.assertEqual([dict(x['fields'], **{'variable set': ''}) for x in datos['rules']],
                             [dict(x['fields'], **{'variable set': ''}) for x in enteras], (i, dano))
            self.assertEqual([x['name'] == e['name'] for x, e in zip(datos['rules'], enteras)], [k != i for k in range(3)])
            self.assertRegex(datos['rules'][i]['name'], r'^\(untitled rule, line \d+\)$')
            self.assertEqual((datos['rules'][i]['section'], block.truncated, n), ('admin_category', True, 4))

    def test_lineas_perdidas_entre_dos_reglas(self):
        """Falta el título y además el final de una regla o el principio de la otra: ninguna toma lo que es de la otra."""
        def campos(lineas):
            return {ln.split(':')[0].strip() for ln in lineas if ':' in ln and ln[4:5].strip()}
        uno, dos = self.tres()[:2]
        for a, b in itertools.product(range(3, len(uno)), range(1, len(dos) - 2)):
            if not campos(uno[1:a]) & campos(dos[b:]):
                continue   # sin un campo repetido no hay cómo saberlo
            datos, block, _n = leer(salida(uno[:a] + dos[b:]))
            self.assertTrue(block.truncated, (a, b))
            primera = datos['rules'][0]
            self.assertEqual((primera['name'], primera['fields']['action']), ('Uno', ['Block']), (a, b))
            self.assertGreater(len(datos['rules']), 1, (a, b))
            self.assertLessEqual(set(datos['rules'][-1]['fields'].get('source networks', [])), {RED_B, PLC}, (a, b))
            for r in datos['rules']:
                if 'action' not in r['fields'] or 'rule hits' not in r['fields'] and 'variable set' not in r['fields']:
                    self.assertTrue(r['cut'], (a, b))

    def test_regla_a_medias_con_titulo_detras(self):
        """Con líneas perdidas y otro título detrás, tampoco es any: no trae sus últimos campos o no trae su acción."""
        for desde, hasta in ((2, None), (5, None), (1, 2)):
            uno, dos, tres = self.tres()
            datos, block, _n = leer(salida(uno, dos[:desde] + (dos[hasta:] if hasta else []), tres))
            self.assertEqual([(r['name'], r.get('cut')) for r in datos['rules']], [('Uno', None), ('Dos', True), ('Tres', None)])
            self.assertTrue(block.truncated)
            self.assertNotIn(('any',), valores(datos['rules'][1], 'src'))
            self.assertNotIn(('ip',), valores(datos['rules'][1], 'protocol'))

    def test_campos_sin_espacio_o_en_otra_columna(self):
        """Un campo de regla es un campo con espacio tras los ':' o sin él, y también dentro de la columna de la lista."""
        entera = leer(salida(*self.tres()))[0]
        pegada = [ln.split(':')[0].rstrip() + ':' + ln.split(':', 1)[1].strip() if ':' in ln and '[' not in ln else ln
                  for ln in salida(*self.tres())]
        datos, block, _n = leer(pegada)
        self.assertEqual([(r['fields'], r['logging']) for r in datos['rules']],
                         [(r['fields'], r['logging']) for r in entera['rules']])
        self.assertEqual((datos['default_action'], datos['default_logging'], block.truncated),
                         (entera['default_action'], entera['default_logging'], False))
        lineas = salida(*self.tres())
        for i, ln in enumerate(lineas):
            if i > len(INICIO) and ln.split(':')[0].strip() in CAMPOS + [
                    'Action', 'Intrusion Policy', 'ISE Metadata', 'Logging Configuration', 'Safe Search', 'Rule Hits', 'Variable Set']:
                for previo in (' ' * 30, '    # ', '# '):
                    datos = leer(lineas[:i] + [previo + ln.strip()] + lineas[i + 1:])[0]
                    self.assertEqual([(r['fields'], r['logging']) for r in datos['rules']],
                                     [(r['fields'], r['logging']) for r in entera['rules']], previo + ln)

    def test_ultimos_campos(self):
        """Basta uno de los dos últimos campos para que la regla esté entera."""
        for quitar in ('Rule Hits', 'Variable Set'):
            datos, block, _n = leer([ln for ln in salida(*self.tres()) if not ln.startswith('    ' + quitar)])
            self.assertEqual([r.get('cut') for r in datos['rules']], [None] * 3)
            self.assertFalse(block.truncated)

    def test_cortada_en_el_encabezado(self):
        self.assertTrue(leer(INICIO[:6])[1].truncated)

    def test_titulo_sin_cierre(self):
        r = self.tres()
        r[1][0] = '[ Rule: Un nombre muy largo que no cupo'
        datos, block, _n = leer(salida(*r))
        self.assertEqual([x['name'] for x in datos['rules']], ['Uno', 'Un nombre muy largo que no cupo', 'Tres'])
        self.assertFalse(block.truncated)

    def test_campo_despues_de_los_ultimos(self):
        """Tras los últimos campos de una regla, un campo del cuerpo ya es de otra aunque no se repita."""
        dos = self.tres()[1]
        for campo in ('Source Zones', 'Destination Networks', 'Destination Ports'):
            corte = next(i for i, ln in enumerate(dos) if campo in ln)
            datos, block, _n = leer(salida(*([dos] + [regla('Uno', 'Block'), dos[corte:corte + 1]])))
            self.assertEqual([sorted(set(x['fields']) & {c.lower() for c in CAMPOS}) for x in datos['rules'][1:]], [[], [campo.lower()]])
            self.assertEqual((datos['rules'][2]['cut'], block.truncated), (True, True))

    def test_encabezado_despues_de_los_ultimos(self):
        """También con Users o Logging, si las otras reglas los traen antes."""
        usuarios = ['    Users', '      LAB' + chr(92) + 'operador']
        dos = regla('Dos', extra=usuarios)
        registro = next(i for i, ln in enumerate(dos) if 'Logging' in ln)
        for resto, lleva in ((usuarios, ['LAB' + chr(92) + 'operador']), (dos[registro:], None)):
            datos, block, _n = leer(salida(dos, regla('Uno', 'Block'), resto))
            self.assertEqual([x['name'] for x in datos['rules'][:2]] + [x.get('untitled') for x in datos['rules']],
                             ['Dos', 'Uno', None, None, True])
            self.assertNotIn('users', datos['rules'][1]['fields'])
            self.assertEqual((datos['rules'][2]['fields'].get('users'), block.truncated), (lleva, True))

    def test_otro_orden_de_campos(self):
        """Si la salida entera pone el cuerpo después de 'Rule Hits', cada campo sigue siendo de su regla."""
        reglas = [regla(n, 'Allow', **self.LLENA) for n in ('Uno', 'Dos', 'Tres')]
        enteras = [(x['name'], dict(x['fields']), x['logging']) for x in leer(salida(*reglas))[0]['rules']]

        def mover(lineas, destino):
            fin = next(i for i, ln in enumerate(lineas) if 'Rule Hits' in ln)
            pos = next(i for i, ln in enumerate(lineas) if ln.startswith('    ' + destino))
            return lineas[:pos] + lineas[fin:fin + 1] + lineas[pos:fin] + lineas[fin + 1:]
        for destino in ('Action', 'ISE Metadata', 'Destination Networks', 'Logging Configuration', 'Safe Search'):
            datos, block, _n = leer(salida(*[mover(x, destino) for x in reglas]))
            self.assertEqual([(x['name'], dict(x['fields']), x['logging']) for x in datos['rules']], enteras, destino)
            self.assertEqual(([x.get('cut') for x in datos['rules']], block.truncated), ([None] * 3, False))
            # con una sola regla no se sabe si ese es el orden o si falta un título: se lee igual, y queda en duda
            datos, block, _n = leer(salida(mover(reglas[0], destino)))
            self.assertEqual([(x['name'], dict(x['fields']), x['logging']) for x in datos['rules']], enteras[:1], destino)
            self.assertEqual(block.truncated, destino not in ('Action', 'Safe Search'), destino)
        # un miembro que se llama 'Users' no dice nada del orden de los encabezados
        for miembro in ('RED-X', 'Users'):
            dos = [regla(n, source_zones=['Z-IT', miembro], extra=['    Users', '      LAB-A']) for n in ('Uno', 'Dos')]
            datos = leer(salida(*[mover(x, 'Users') for x in dos]))[0]
            self.assertEqual([(x['name'], x['fields']['users'], x['logging']['dc']) for x in datos['rules']],
                             [('Uno', ['LAB-A'], 'Enabled'), ('Dos', ['LAB-A'], 'Enabled')])
        # y con un título perdido, la regla empieza en su acción
        r = [mover(x, 'ISE Metadata') for x in reglas]
        datos = leer(salida(r[0], r[1][1:], r[2]))[0]
        self.assertEqual([dict(x['fields']) for x in datos['rules']], [x[1] for x in enteras])

    def test_sin_titulo_ni_accion_entre_dos(self):
        """Los últimos campos se repiten: lo que va entre unos y otros es de otra regla, aunque ninguna más traiga esos campos."""
        dos = regla('Dos', **self.LLENA)
        for campo in ('Source Zones', 'Destination Zones', 'Logging Configuration'):
            corte = next(i for i, ln in enumerate(dos) if campo in ln)
            datos, block, _n = leer(salida(regla('Uno', 'Block')[:5] + regla('Uno')[-3:], dos[corte:]))
            self.assertEqual([x['name'] for x in datos['rules']][:1] + [x.get('untitled') for x in datos['rules']], ['Uno', None, True])
            self.assertFalse(set(datos['rules'][0]['fields']) & {c.lower() for c in CAMPOS})
            self.assertTrue(block.truncated)

    def test_sangria_de_los_campos(self):
        """La columna de los campos es la que más se repite en la salida, sea cual sea."""
        reglas = [regla(n, extra=['    Users', '      LAB-A', '    Time Range:NOCHE'], **self.LLENA) for n in ('Uno', 'Dos')]
        enteras = [(x['fields'], x['logging']) for x in leer(salida(*reglas))[0]['rules']]
        self.assertEqual((enteras[0][0]['users'], enteras[0][0]['time range']), (['LAB-A'], ['NOCHE']))
        for sangria in (0, 2, 9):
            corridas = [[r[0]] + [' ' * sangria + ln[4:] for ln in r[1:]] for r in reglas]
            self.assertEqual([(x['fields'], x['logging']) for x in leer(salida(*corridas))[0]['rules']], enteras, sangria)

    def test_miembros_sin_sangria(self):
        """Pegada sin la sangría, los miembros de una lista no son encabezados: ninguno se pierde ni se lleva a los de abajo."""
        zonas, redes_ = ['Z-IT', 'Z-CORP', 'inside'], [RED_A, 'GRUPO (group)', PLC, 'SRV-HMI', '10.9.0.0/16']
        puertos = [HTTPS, 'PING (protocol 1)', 'X:y (protocol 17, port 53)', 'tcp/443', 'GRUPO (group)', TEL]
        apps = ['HTTP', 'Webex (2776)', 'Modbus TCP']
        listas = dict(source_zones=zonas, destination_zones=zonas[::-1], source_networks=redes_, destination_networks=redes_[::-1],
                      source_ports=puertos, destination_ports=puertos[::-1])
        reglas = [regla(n, extra=['    Applications'] + ['      ' + a for a in apps], **listas) for n in ('Uno', 'Dos')]
        esperado = dict({c.lower(): list(listas[c.lower().replace(' ', '_')]) for c in CAMPOS}, applications=apps)

        def sin(lineas):
            return [ln.strip() for ln in lineas]

        def solo_listas(lineas):   # los miembros pegados al margen, los campos en su lugar
            return [ln.strip() if ln.startswith(' ' * 20) else ln for ln in lineas]
        mezclas = {'con': reglas, 'sin': [sin(r) for r in reglas], 'una sin': [reglas[0], sin(reglas[1])],
                   'otra sin': [sin(reglas[0]), reglas[1]], 'listas': [solo_listas(r) for r in reglas],
                   'media': [r[:9] + sin(r[9:]) for r in map(list, reglas)]}
        for nombre, lineas in mezclas.items():
            datos, block, _n = leer(salida(*lineas))
            self.assertEqual([x['name'] for x in datos['rules']], ['Uno', 'Dos'], nombre)
            for x in datos['rules']:
                self.assertEqual({k: x['fields'].get(k) for k in esperado}, esperado, nombre)
            self.assertFalse(block.truncated, nombre)
        # cada regla con su sangría, también para lo que no es una lista
        reglas = [regla(n, extra=['    Users', '      LAB-A', '    Time Range:NOCHE'], **self.LLENA) for n in ('Uno', 'Dos', 'Tres')]
        enteras = [x['fields'] for x in leer(salida(*reglas))[0]['rules']]
        for i in range(3):
            datos = leer(salida(*[sin(x) if k == i else x for k, x in enumerate(reglas)]))[0]
            self.assertEqual([{k: v for k, v in x['fields'].items() if k in enteras[0]} for x in datos['rules']], enteras, i)
            datos = leer(salida(*[x if k == i else sin(x) for k, x in enumerate(reglas)]))[0]
            self.assertEqual([{k: v for k, v in x['fields'].items() if k in enteras[0]} for x in datos['rules']], enteras, i)
            self.assertEqual(datos['rules'][i]['logging']['dc'], 'Enabled')
        # y sin espacio tras los ':', los encabezados conocidos siguen siendo campos
        r = leer(salida(sin(regla('Uno', extra=['Applications:Webex (2776)', 'HTTP'], **listas))))[0]['rules'][0]
        self.assertEqual((r['fields']['applications'], r['fields']['destination ports']), (['Webex (2776)', 'HTTP'], puertos[::-1]))

    def test_encabezados_y_sangria(self):
        def campos(extra, pasar=lambda lineas: lineas):
            datos = leer(salida(regla('Otra', **self.LLENA), pasar(regla('Uno', extra=extra, source_zones='Z-IT'))))[0]
            return [(k, v) for k, v in datos['rules'][1]['fields'].items() if k in ('source zones', 'users', 'applications', 'time range')]
        dos = ['    Applications', '      HTTP', '      Users', '    Users', '      LAB-A']
        zona = ('source zones', ['Z-IT'])
        # bajo un encabezado, el que está más adentro es un miembro
        self.assertEqual(campos(dos), [zona, ('applications', ['HTTP', 'Users']), ('users', ['LAB-A'])])
        # sin sangría, un encabezado conocido cierra al anterior
        self.assertEqual(campos(dos[:2] + dos[3:], lambda r: [ln.strip() for ln in r]),
                         [zona, ('applications', ['HTTP']), ('users', ['LAB-A'])])
        # los campos al margen y el encabezado no
        self.assertEqual(campos(dos[3:], lambda r: [ln.strip() if ':' in ln else ln for ln in r]), [zona, ('users', ['LAB-A'])])
        # un campo que termina en '(…)' sigue siendo un campo: con su sangría, o al margen y con espacio tras los ':'
        self.assertEqual(campos(['    Time Range:NOCHE (lab)']), [zona, ('time range', ['NOCHE (lab)'])])
        self.assertEqual(campos(['    Time Range : NOCHE (lab)'], lambda r: [ln.strip() for ln in r]),
                         [zona, ('time range', ['NOCHE (lab)'])])
        # con tan pocos campos que empatan, vale la columna del resto de la salida
        uno = ['# Action                : Allow', '  Source Zones          : Z-IT', '  Time Range:NOCHE', '  Rule Hits             : 5']
        otra = [ln[2:] if ln.startswith('    ') else ln for ln in regla('Otra', **self.LLENA)]
        datos = leer(salida(otra, [titulo('Rule: Uno')] + uno))[0]
        self.assertEqual(datos['rules'][1]['fields'].get('time range'), ['NOCHE'])

    def test_miembro_que_parece_encabezado(self):
        """Al margen, un objeto 'Users' o 'Celda 4: sur' se toma por encabezado o campo: la salida queda en duda, nunca callada."""
        def dudosa(extra=(), pasar=lambda ln: ln.strip(), **campos):
            campos = dict(dict(source_zones='Z-IT', destination_ports=TEL), **campos)
            return leer(salida(self.tres()[0], [pasar(ln) for ln in regla('Dos', extra=extra, **campos)], self.tres()[2]))[1].truncated

        def solo_listas(ln):
            return ln.strip() if ln.startswith(' ' * 20) else ln
        encabezados = ['    Users', '      LAB-A', '    URLs', '      ejemplo.lab', '    Applications', '      HTTP']
        for miembro in ('Users', 'USERS', 'URLs', 'Applications', 'Celda 4: sur (192.168.50.17)'):
            for campo in ('destination_zones', 'source_networks', 'destination_networks', 'source_ports'):
                lista_ = {campo: ['UNO', miembro, 'TRES']}
                self.assertTrue(dudosa(**lista_), (miembro, campo))
                self.assertTrue(dudosa(pasar=solo_listas, **lista_), (miembro, campo))
                self.assertFalse(dudosa(pasar=lambda ln: ln, **lista_), (miembro, campo))   # con su sangría se lee bien
        for miembro in ('Users', 'URLs', 'Applications'):   # en la última lista, lo dice el encabezado que se repite
            self.assertTrue(dudosa(encabezados, destination_ports=[TEL, miembro, HTTPS]), miembro)
        self.assertFalse(dudosa(encabezados))   # y los encabezados de verdad no dan aviso
        self.assertFalse(dudosa(encabezados, pasar=lambda ln: ln))
        # con otro orden de campos tampoco: encabezados con su sangría, o el del registro al margen, delante de los propios
        r = regla('Dos', source_zones='Z-IT')
        i = r.index('    Logging Configuration')
        self.assertFalse(leer(salida(self.tres()[0], r[:1] + encabezados + r[1:], self.tres()[2]))[1].truncated)
        otro = r[:1] + [r[i].strip()] + r[i + 1:i + 5] + r[1:i] + r[i + 5:]
        self.assertFalse(leer(salida(self.tres()[0], otro, self.tres()[2]))[1].truncated)

    def test_campo_ajeno_repetido(self):
        """Repetir un campo que no es de los propios no parte la regla: sus valores se juntan."""
        antes = regla('Uno', source_networks=RED_A)
        nota = antes[:-1] + ['    Comments              : uno', '    Comments              : dos', '']
        datos, block, _n = leer(salida(nota))   # también después de los últimos, y sin dudas
        self.assertEqual((len(datos['rules']), datos['rules'][0]['fields']['comments'], block.truncated), (1, ['uno', 'dos'], False))
        extra = ['    Comments              : uno', '    Comments              : dos', '    Users                 : LAB-A',
                 '    Users                 : LAB-B']
        datos, block, _n = leer(salida(regla('Uno', extra=extra, source_networks=RED_A), *self.tres()[1:]))
        self.assertEqual([x['name'] for x in datos['rules']], ['Uno', 'Dos', 'Tres'])
        campos = datos['rules'][0]['fields']
        self.assertEqual((campos['comments'], campos['users'], block.truncated), (['uno', 'dos'], ['LAB-A', 'LAB-B'], False))

    def test_dos_registros(self):
        """Se perdió lo que va del registro de una regla al de la siguiente: no se sabe de cuál es cada parte."""
        uno, dos = self.tres()[:2]
        a, b = [next(i for i, ln in enumerate(x) if 'Safe Search' in ln or n and 'Logging' in ln) for n, x in enumerate((uno, dos))]
        datos, block, _n = leer(salida(uno[:a] + dos[b:]))
        self.assertEqual(([x.get('cut') for x in datos['rules']], block.truncated), ([True], True))

    def test_primera_regla_sin_titulo_ni_accion(self):
        """Fuera de una regla, 'Source …' o 'Destination …' también la abren; lo que no es propio de las reglas, no."""
        for campo in CAMPOS[:4]:
            dos = regla('Dos', **self.LLENA)
            corte = next(i for i, ln in enumerate(dos) if campo in ln)
            datos, block, _n = leer(salida(dos[corte:], self.tres()[2]))
            self.assertEqual([x.get('untitled') for x in datos['rules']], [True, None], campo)
            self.assertEqual((datos['rules'][0]['cut'], campo.lower() in datos['rules'][0]['fields']), (True, True))
            self.assertTrue(block.truncated)
        datos, block, _n = leer(salida(['    Rule Hits             : 5', '    Variable Set          : Default-Set'], self.tres()[2]))
        self.assertEqual(([x['name'] for x in datos['rules']], block.truncated), (['Tres'], False))

    def test_politica_de_intrusion_al_final(self):
        uno = self.tres()[0]
        datos, block, _n = leer(salida([ln for ln in uno if 'Intrusion' not in ln] + ['    Intrusion Policy          : IPS-OT']))
        self.assertEqual([x['fields']['intrusion policy'] for x in datos['rules']], [['IPS-OT']])
        self.assertFalse(block.truncated)

    def test_titulos_que_no_son_la_politica(self):
        datos = leer(['-----[ Otra cosa ]-----'] + salida(*self.tres()))[0]
        self.assertEqual(datos['policy'], leer(salida(*self.tres()))[0]['policy'])
        datos = leer(INICIO + self.tres()[0] + [' ' * 40 + '=====[ Advanced Settings ]====='])[0]
        self.assertEqual(len(datos['rules']), 1)
        self.assertNotIn('Advanced', str(datos['rules']))

    def test_columna_de_los_campos(self):
        """Ahí, un campo desconocido va sin espacio y una IPv6 no es un campo; la columna no la fija un campo corrido."""
        uno = self.tres()[0]
        entera = leer(salida(uno))[0]['rules'][0]['fields']
        i = next(i for i, ln in enumerate(uno) if 'Source Networks' in ln)
        f = leer(salida(uno[:i] + ['    Time Range:NOCHE'] + uno[i:]))[0]['rules'][0]['fields']
        self.assertEqual((f['time range'], f['source networks']), (['NOCHE'], entera['source networks']))
        f = leer(salida(uno[:i + 1] + ['    fe::1', '    abcd:ef::'] + uno[i + 1:]))[0]['rules'][0]['fields']
        self.assertEqual(f['source networks'], entera['source networks'] + ['fe::1', 'abcd:ef::'])
        f = leer(salida(uno[:1] + [' ' * 30 + uno[1].strip()] + uno[2:i] + ['    Time Range:NOCHE'] + uno[i:]))[0]['rules'][0]['fields']
        self.assertEqual(f.get('time range'), ['NOCHE'])

    def test_ultimo_campo_de_una_cortada(self):
        """El que quedó a medias es el último que se leyó, aunque ya hubiera salido antes."""
        uno = self.tres()[0]
        datos = leer(INICIO + uno[:4] + ['    URLs', '      Category            : A', '      Reputation          : B',
                                         '      Category            : C'])[0]
        self.assertEqual(list(datos['cut_rule']['fields'])[-1], 'category')

    def test_varias_categorias_no_son_otra_regla(self):
        r = una('R', extra=['    URLs', '      Category            : Gambling', '      Reputation          : Risk Level 1',
                            '      Category            : Adult', '      Reputation          : Risk Level 2'])
        self.assertEqual(r['fields']['category'], ['Gambling', 'Adult'])

    def test_corte_en_cada_linea(self):
        """Una regla a medias nunca es any: ni en la regla ni en los miembros que faltan, y siempre se nombra."""
        entera = salida(regla('Uno', source_zones='Z-IT', source_networks=[RED_A, 'X (172.18.0.0/16)'],
                              destination_networks=[PLC, RED_B], destination_ports=[TEL, HTTPS]),
                        regla('Dos', 'Block', source_networks=RED_B, destination_networks=RED_A, source_ports=HTTPS,
                              destination_ports=TEL))
        reglas = dict((r['name'], r) for r in leer(entera)[0]['rules'])
        inicios = [i for i, ln in enumerate(entera) if '[ Rule: ' in ln]
        cortadas = 0
        for k in range(1, len(entera)):
            datos, block, _n = leer(entera[:k])
            if datos is None:
                continue
            cut = datos.get('cut_rule')
            leidas = datos['rules'] + [cut] * bool(cut)
            self.assertEqual([r['name'] for r in leidas], ['Uno', 'Dos'][:sum(i < k for i in inicios)], k)
            if inicios[0] < k and not any('Rule Set: root' in ln for ln in entera[:k]):
                self.assertTrue(block.truncated, k)   # quedó una regla sin otro título detrás
                self.assertEqual(bool(cut), not any('Rule Hits' in ln for ln in entera[inicios[len(leidas) - 1]:k]), k)
            for r in leidas:
                for clave in ('src', 'dst', 'protocol', 'src_port', 'dst_port'):
                    antes = set(x for x, in valores(reglas[r['name']], clave))
                    ahora = set(x for x, in valores(r, clave))
                    if r is cut:
                        cortadas += 1
                        self.assertFalse(ahora & {'any', '0.0.0.0/0', 'ip'}, (k, clave, ahora))
                        if clave != 'src_port' and clave != 'dst_port':
                            self.assertLessEqual(ahora, antes | {'unknown', 'object ?'}, (k, clave))
                    else:
                        self.assertEqual(ahora, antes, (k, clave))
        self.assertGreater(cortadas, 50)

    def test_lista_cortada_a_la_mitad(self):
        lineas = regla('Uno', source_networks=[RED_A, RED_B], destination_networks=PLC)
        corte = next(i for i, ln in enumerate(lineas) if RED_A in ln) + 1
        cut = leer(INICIO + lineas[:corte])[0]['cut_rule']
        self.assertEqual(valores(cut, 'src'), {('172.17.0.0/16',), ('unknown',)})

    def test_solo_una_regla_cortada(self):
        """La salida que se cortó en su primera regla se conserva aunque no traiga ninguna entera."""
        datos, _block, n = leer([titulo('Rule: Uno'), '    Action                : Allow'])
        self.assertEqual((datos['rules'], datos['cut_rule']['name'], n), ([], 'Uno', 1))

    def test_trozo_sin_titulos_no_llega(self):
        """Lo que deja '| include' no trae títulos: ni borra a la copia buena ni ocupa su lugar. Un solo título basta."""
        entera = salida(*self.tres())
        for patron in ('192.168.50.17', 'Action', 'Networks', 'Allow|Source', ':'):
            trozo = [ln for ln in entera if '[' not in ln and any(p in ln for p in patron.split('|'))]
            dev = types.SimpleNamespace(acc=None)
            self.assertIsNone(leer(trozo, dev)[0], patron)
            buena = leer(entera, dev)[0]
            for filtro in ('', ' | include ' + patron):   # sin filtro, es una salida cortada por los dos lados
                datos, block, _n = leer(trozo, dev, filtro)
                self.assertIs(datos, buena, patron)
                self.assertEqual(block.truncated, not filtro)
        for cabeza in (titulo('Rule: Uno'), titulo('Rule Set: admin_category (Built-in)', '='), titulo('ACP-LAB', '=')):
            self.assertEqual(len(leer([cabeza] + self.tres()[0][1:] + FINAL)[0]['rules']), 1, cabeza)

    def test_copia_sin_datos_no_borra_a_la_buena(self):
        dev = types.SimpleNamespace(acc=None)
        buena = leer(salida(regla('Uno')), dev)[0]
        for mala in ([], [''], ['                 ^', "% Invalid input detected at '^' marker."], ['Error: unable to run']):
            datos, _block, n = leer(mala, dev)
            self.assertIs(datos, buena, mala)
            self.assertEqual(n, 0)
        self.assertEqual(leer(salida(regla('Dos')), dev)[0]['rules'][0]['name'], 'Dos')


class TestCampos(unittest.TestCase):

    def test_redes(self):
        for entrada, espera in (
                ([], []), (None, []), (['any'], []), (['', ' ANY '], []), (['any', RED_A], []),
                ([RED_A], ['172.17.0.0/16']), (['172.31.9.4'], ['172.31.9.4/32']),
                (['SRV (172.31.9.4), plc.lab.example'], ['172.31.9.4/32', 'unknown']),
                (['A (10.1.0.0/16, 10.2.0.0/16)', 'B (10.3.0.0/16)'], ['10.1.0.0/16', '10.2.0.0/16', '10.3.0.0/16']),
                (['SRV-10.9.9.9 (172.31.9.4)'], ['172.31.9.4/32']),   # la dirección del nombre no cuenta
                (['X (10.0.0.0/255.0.0.0)', '10.1.0.0 255.255.0.0'], ['10.0.0.0/8', '10.1.0.0/16']),
                (['G (192.168.50.30-192.168.50.33)'], ['192.168.50.30/31', '192.168.50.32/31']),
                (['G (192.168.50.33-192.168.50.30)', 'X (10.1.1.300)'], ['unknown', 'unknown']),
                (['geo-Mexico', 'nube.lab.example', RED_A], ['unknown', 'unknown', '172.17.0.0/16']),
                (['SRV (fqdn)', '10.1.1.1'], ['10.1.1.1/32']), (['SRV (fqdn)'], ['unknown']),
                (['PLC7 192.168.50.17'], ['192.168.50.17/32', 'unknown']), (['PLC7 (host 192.168.50.17)'], ['192.168.50.17/32']),
                (['192.168.50.17 192.168.50.18'], ['192.168.50.17/32', '192.168.50.18/32']),
                (['X (10.1.1.1 y 10.2.0.0 255.255.0.0)'], ['10.1.1.1/32', '10.2.0.0/16', 'unknown']),
                (['192.168.50.17 (PLC7)', 'A (10.1.1.1) (Celda 4)'], ['192.168.50.17/32', 'unknown', '10.1.1.1/32', 'unknown']),
                (['R 10.1.1.4 - 10.1.1.5'], ['10.1.1.4/31', 'unknown']), (['LAN 2001:db8:50::/48'], ['2001:db8:50::/48', 'unknown']),
                (['A (10.1.1.1', '7)'], ['unknown', 'unknown']), (['A (10.9.9.9 10.1.1.1', '7)'], ['10.9.9.9/32', 'unknown', 'unknown']),
                (['0.1.1.7) 10.1.1.8'], ['10.1.1.8/32', 'unknown']),   # partido en dos líneas: la de ese extremo no se sabe
                (['PLC (Celda 4) 10.1.1.1 viejo)', '(10.1.1.1, 10.1.1.2) *'],
                 ['10.1.1.1/32', 'unknown', '10.1.1.1/32', '10.1.1.2/32', 'unknown']),
                (['X (10.1.0.0 255.255.0.0 10.2.0.0 255.255.0.0)'], ['10.1.0.0/16', '10.2.0.0/16']),
                (['PLC7:10.1.1.1', 'A=10.2.0.0/16', '10.1.1.1.', 'PLC 255.255.0.0', 'V 1.2.3'],
                 ['10.1.1.1/32', 'unknown', '10.2.0.0/16', 'unknown', '10.1.1.1/32', 'unknown', 'unknown']),
                # un paréntesis sin pareja en el nombre: lo que está cerrado al final está entero
                (['PLC (Celda 4 (192.168.50.17)', 'PLC Celda 4) (10.1.1.1)', 'A ((10.2.0.0/16)', 'B ) ( (10.1.1.4-10.1.1.5)'],
                 ['192.168.50.17/32', '10.1.1.1/32', '10.2.0.0/16', '10.1.1.4/31']),
                (['any-ipv4 (0.0.0.0/0)'], ['0.0.0.0/0']), (['any-ipv4'], ['0.0.0.0/0']), (['any-ipv6 (::/0)'], ['any6']),
                (['LAN6 (2001:db8:50::/48)', RED_A], ['2001:db8:50::/48', '172.17.0.0/16']),
                (['GRUPO (group)', RED_A], ['172.17.0.0/16']), (['GRUPO (group)'], ['unknown']),
                ([RED_A, 'GRUPO (group)'], ['172.17.0.0/16', 'unknown'])):
            self.assertEqual(acc.redes(entrada), espera, entrada)

    def test_servicios(self):
        for entrada, espera in (
                ([], []), (['any'], []), ([TEL], [('tcp', 23, 23)]), (['tcp/443', 'UDP / 53-54'], [('tcp', 443, 443), ('udp', 53, 54)]),
                (['protocol 6, port 443'], [('tcp', 443, 443)]), (['TODO-TCP (protocol 6)'], [('tcp', 0, 65535)]),
                (['ALTOS (protocol 17, port 1024-65535)'], [('udp', 1024, 65535)]), (['GRE (protocol 47)'], [('gre', 0, 65535)]),
                (['ECO (protocol 1, type 8)'], [('icmp', 8, 8)]), (['PING (protocol 1)'], [('icmp', 0, 65535)]),
                (['T (protocol 6, port telnet)', 'tcp/telnet', 'T (protocol tcp, port 23)', 'protocol 6 port 23'],
                 [('tcp', 23, 23)] * 4),
                (['GRUPO-PUERTOS'], ['unknown']),
                (['W (protocol 6, port 80, port 443), OTRO', TEL], [('tcp', 80, 80), ('tcp', 443, 443), 'unknown', ('tcp', 23, 23)]),
                (['X (protocol 6, port 70000)', 'Y (protocol 17, port 20-10)', 'Z (protocol 999)', 'tcp/raro', 'P (protocol raro, port 23)'],
                 [('tcp', 'unknown', 'unknown'), ('udp', 'unknown', 'unknown'), 'unknown', ('tcp', 'unknown', 'unknown'), 'unknown']),
                (['ECO (protocol 1, type 8, code 0)', 'E (protocol 58, type 3 code 4)', 'icmp/echo'],
                 [('icmp', '8/0', '8/0'), ('icmp6', '3/4', '3/4'), ('icmp', 'echo', 'echo')]),
                (['G (protocol 47, key 5)', 'G (protocol 47, port 5)'], [('gre', 'unknown', 'unknown')] * 2),
                (['X (protocol 0)', 'X (protocol ip)'], [('ip', 0, 65535)] * 2),
                # el servicio entre otras palabras, o partido en dos líneas
                (['TELNET protocol 6, port 23', 'TELNET (protocol 6, port 23) *', 'X:tcp/23'], [('tcp', 23, 23), 'unknown'] * 3),
                (['H (tcp/44'], [('tcp', 'unknown', 'unknown')]), (['H tcp/23 (x'], [('tcp', 23, 23), 'unknown']), (['X protocol 999'], ['unknown']),
                (['tcp/443, 80'], [('tcp', 443, 443), 'unknown']), (['tcp/udp 53'], ['unknown']),
                (['A (protocol 6, port 23'], [('tcp', 'unknown', 'unknown')]), (['A (protocol 1'], ['unknown']),
                (['GRUPO (group)', TEL], [('tcp', 23, 23)]), (['GRUPO (group)'], ['unknown'])):
            self.assertEqual(acc.servicios(entrada), espera, entrada)

    def test_un_miembro_ilegible_en_cada_posicion(self):
        """D-22: por cada miembro que no se lee, un 'unknown'; los demás se conservan, en líneas o con comas."""
        for leer_, buenos, malos in ((acc.redes, [RED_A, PLC, '10.1.1.1'], ['plc.lab.example', 'geo-Mexico', 'X (?)', '10.1']),
                                     (acc.servicios, [TEL, HTTPS, 'udp/53'], ['HTTP', 'X (?)', '80', 'GRUPO-80'])):
            for malo, pos, junto in itertools.product(malos, range(4), (False, True)):
                vals = buenos[:pos] + [malo] + buenos[pos:]
                bien = leer_(buenos)
                self.assertEqual(leer_([', '.join(vals)] if junto else vals), bien[:pos] + ['unknown'] + bien[pos:],
                                 (malo, pos, junto))

    def test_condicion(self):
        app = 'application or URL'
        for extra, espera in (
                ([], ''), (['    Users', '    URLs'], ''), (['    Applications          : any'], ''),
                (['    Applications          : Webex (2776)'], app), (['    Applications', '      Webex (2776)'], app),
                (['    URLs', '      Category            : Gambling'], app), (['    URLs', '      juegos.lab.example'], app),
                (['    URLs', '      Reputation          : Risk Level 1-5'], app),
                (['    Application Filters   : Riesgo alto'], app), (['    Time Range            : TURNO-1'], 'time range'),
                (['    Time Range            : TURNO-1', '    URLs', '      Category            : Gambling'], app)):
            r = una('R', extra=extra, destination_networks=PLC)
            self.assertEqual(acc.condicion(r), espera, extra)
            self.assertEqual(valores(r, 'condition', 'dst'), {(espera, '192.168.50.17/32')})


class TestFilas(unittest.TestCase):

    def servicio(self, **campos):
        return valores(una('R', **campos), 'protocol', 'src_port', 'dst_port')

    def test_servicio_de_la_regla(self):
        ntp, dns = 'NTP (protocol 17, port 123)', 'DNS (protocol 17, port 53)'
        self.assertEqual(self.servicio(), {('ip', '', '')})
        self.assertEqual(self.servicio(source_ports=ntp), {('udp', '123', '')})   # no es «cualquier servicio»
        self.assertEqual(self.servicio(destination_ports=[TEL, 'P (protocol 6, port 10-20)']), {('tcp', '', '23'), ('tcp', '', '10-20')})
        self.assertEqual(self.servicio(source_ports=ntp, destination_ports=dns), {('udp', '123', '53')})
        self.assertEqual(self.servicio(source_ports='GRUPO'), {('object ?', '', '')})
        self.assertEqual(self.servicio(source_ports='GRUPO', destination_ports=dns), {('udp', 'unknown', '53')})
        self.assertEqual(self.servicio(source_ports=ntp, destination_ports='GRUPO'), {('udp', '123', 'unknown')})
        self.assertEqual(self.servicio(source_ports=ntp, destination_ports=TEL), {('tcp', 'unknown', '23')})
        self.assertEqual(self.servicio(destination_ports='ECO (protocol 1, type 8)'), {('icmp', '', '8')})
        self.assertEqual(self.servicio(destination_ports='ECO (protocol 1, type 8, code 0)'), {('icmp', '', '8/0')})
        self.assertEqual(self.servicio(destination_ports='X (protocol 6, port raro)'), {('tcp', '', 'unknown')})
        self.assertEqual(self.servicio(source_ports=['GRUPO', ntp], destination_ports=dns), {('udp', 'unknown', '53'), ('udp', '123', '53')})

    def test_lo_ilegible_no_es_any_para_la_ace(self):
        """Las filas las entiende NAce: lo ilegible queda 'unknown' y no cubre a nadie; una IPv6 no vale por una IPv4."""
        dev = types.SimpleNamespace(objects=[])
        buena = N.NAce(dev, acc.filas(una('B', source_networks=RED_A, destination_networks=PLC, destination_ports=TEL), 'permit')[0], 'B', 2)
        for raro, campo in itertools.product(['nube.lab.example'] + SEIS, ['source_networks', 'destination_networks']):
            r = una('R', **{campo: raro})
            for f in acc.filas(r, 'permit'):
                a = N.NAce(dev, f, 'R', 1)
                self.assertNotEqual(a.src if campo.startswith('s') else a.dst, N.ANY, raro)
                self.assertFalse(N.ace_covers(a, buena), raro)
        todo = N.NAce(dev, acc.filas(una('T'), 'permit')[0], 'T', 1)
        self.assertTrue(N.ace_covers(todo, buena))

    def test_todas_las_combinaciones_hasta_el_tope(self):
        def redes_(n, pref):
            return ['%s%d (10.%d.%d.0/24)' % (pref, i, len(pref), i) for i in range(n)]
        r = una('R', source_networks=redes_(16, 'A'), destination_networks=redes_(16, 'BB'), destination_ports=[TEL, HTTPS])
        filas = acc.filas(r, 'deny')
        self.assertEqual(len(filas), acc.ACE_EXPANSION_CAP)
        self.assertEqual(len(valores(r, 'src', 'dst', 'dst_port')), acc.ACE_EXPANSION_CAP)
        self.assertEqual(set(f['action'] for f in filas), {'deny'})
        self.assertFalse(any(f.get('capped') for f in filas))

    def test_pasado_el_tope_cada_valor_una_vez_y_any_primero(self):
        """§1.6: la primera fila es any-any solo si las listas lo son, esté donde esté el any."""
        srcs = ['A%d (10.1.%d.0/24)' % (i, i) for i in range(30)]
        dsts = ['B%d (10.2.%d.0/24)' % (i, i) for i in range(20)]
        for pos, raro in itertools.product((0, 11, 19), ('any-ipv4 (0.0.0.0/0)', 'nube.lab.example')):
            r = una('R', source_networks=srcs[:pos] + [raro] + srcs[pos:], destination_networks=dsts[:pos] + [raro] + dsts[pos:])
            filas = acc.filas(r, 'permit')
            espera = '0.0.0.0/0' if 'any' in raro else 'unknown'
            self.assertEqual((filas[0]['src'], filas[0]['dst'], filas[0]['protocol']), (espera, espera, 'ip'))
            self.assertEqual(len(filas), 31)
            self.assertTrue(all(f['capped'] for f in filas))
            self.assertEqual(set(f['src'] for f in filas), {'10.1.%d.0/24' % i for i in range(30)} | {espera})
            self.assertEqual(set(f['dst'] for f in filas), {'10.2.%d.0/24' % i for i in range(20)} | {espera})


class TestPuntaAPunta(_Corrida):
    """La corrida entera con este lector (find_parser lo entrega para show access-control-config)."""

    def ftd(self, *reglas, cortar=None, trozo=None):
        original = N.find_parser

        def buscar(family, cmd):
            return (reglas_ftd.leer_acc, True) if 'access-control-config' in cmd else original(family, cmd)

        texto = salida(*reglas)
        if cortar is not None:
            texto = texto[:next(i for i, ln in enumerate(texto) if cortar in ln)]
        with mock.patch('netcap.segmentacion.find_parser', buscar):
            version = ['> show version', '-------------------[ %s ]--------------------' % DID,
                       'Model                     : Cisco Firepower 1140 Threat Defense (78) Version 7.0.5 (Build 72)', '']
            partes = [['> show access-control-config'] + texto]
            if trozo is None:
                return self.corrida({'zones_map.csv': ZONAS, 'c.txt': version + partes[0] + ['> ']})
            patron, primero, archivos = trozo
            partes.insert(0 if primero else 1, ['> show access-control-config | include ' + patron] + [ln for ln in texto if patron in ln])
            entrada = {'c.txt': version + partes[0] + partes[1] + ['> ']} if archivos == 1 else {
                n: version + parte + ['> '] for n, parte in zip(('a.txt', 'b.txt'), partes)}
            return self.corrida(dict(entrada, **{'zones_map.csv': ZONAS}), 'in_%d%d' % (primero, archivos))

    def fila(self, run, nombre):
        return [r for r in run.tables['policy_rules'] if r['rule_name'] == nombre]

    def test_nombre_largo(self):
        """A2-2: el título sin guiones no se pierde ni le pasa sus campos a la regla anterior."""
        largo = 'Mantenimiento remoto a tableros electricos PTAR'
        run = self.ftd(regla('Bloqueo SMB', 'Block', source_zones='Z-IT', destination_zones='Z-OT', source_networks=RED_A,
                             destination_networks=RED_B, destination_ports='SMB (protocol 6, port 445)'),
                       regla(largo, source_zones='Z-IT', destination_zones='Z-OT', source_networks=RED_A,
                             destination_networks=RED_B, destination_ports=TEL))
        self.assertEqual(self.fila(run, 'Bloqueo SMB')[0]['action'], 'Block')
        self.assertEqual([f['object'] for f in self.hallazgos(run, DID, 'FW-04')], [largo])

    def test_encabezados_vacios(self):
        """R0-15 y B1-22: Users y URLs sin nada debajo no son zonas."""
        run = self.ftd(regla('Portal', source_zones='Z-IT', destination_zones='Z-WAN', extra=['    Users', '    URLs']),
                       regla('Interna', source_zones='Z-IT', destination_zones='Z-IT', extra=['    Users', '    URLs']))
        self.assertEqual((self.fila(run, 'Portal')[0]['dst_zones'], self.fila(run, 'Portal')[0]['dst_domains']),
                         (['Z-WAN'], ['EXTERNAL']))
        self.assertEqual([f for f in self.hallazgos(run, DID, 'FW-04') if f['object'] == 'Interna'], [])

    def test_salida_filtrada_en_los_dos_ordenes(self):
        """'| include' antes o después de la salida entera, en un archivo o en dos: las reglas y los hallazgos son los mismos."""
        uno = regla('Tele', source_zones='Z-IT', destination_zones='Z-OT', source_networks=RED_A, destination_networks=PLC,
                    destination_ports=TEL)

        def ver(run):
            self.assertNotIn('truncated', [c['status'] for c in run.tables['commands']])
            return ([(x['rule_name'], x['action']) for x in run.tables['policy_rules']],
                    [(c, len(self.hallazgos(run, DID, c))) for c in ('FW-01', 'FW-04', 'FW-05', 'FW-06', 'FW-10')])
        buena = ver(self.ftd(uno))
        self.assertIn(('FW-04', 1), buena[1])
        for primero, archivos in itertools.product((0, 1), (1, 2)):
            self.assertEqual(ver(self.ftd(uno, trozo=('192.168.50.17', primero, archivos))), buena, (primero, archivos))

    def test_titulo_perdido(self):
        """La regla sin título conserva sus hallazgos, la anterior conserva su acción y la salida queda en duda."""
        campos = dict(source_zones='Z-IT', destination_zones='Z-OT', source_networks=RED_A, destination_networks=RED_B)
        run = self.ftd(regla('Bloqueo SMB', 'Block', destination_ports='SMB (protocol 6, port 445)', **campos),
                       regla('Tele', destination_ports=TEL, **campos)[1:])
        self.assertEqual(self.fila(run, 'Bloqueo SMB')[0]['action'], 'Block')
        self.assertEqual([f['object'][:15] for f in self.hallazgos(run, DID, 'FW-04')], ['(untitled rule,'])
        self.assertEqual([c['status'] for c in run.tables['commands'] if 'access-control' in c['command']], ['truncated'])

    def test_regla_cortada(self):
        """C1-amplia-B1-5: una regla cortada antes de sus zonas no es any-any."""
        run = self.ftd(regla('Web', source_zones='Z-IT', destination_zones='Z-DMZ', source_networks=RED_A,
                             destination_networks='SRV (172.31.9.4)', destination_ports=HTTPS), cortar='Source Zones')
        self.assertEqual(self.hallazgos(run, DID, 'FW-01'), [])
        self.assertEqual([c['status'] for c in run.tables['commands'] if 'access-control' in c['command']], ['truncated'])


if __name__ == '__main__':
    unittest.main()
