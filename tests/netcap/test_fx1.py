# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0: qué nombres son del mismo equipo, dos equipos con el mismo nombre en un archivo, el eco de un comando partido
en varios renglones, texto de 8 bits en un archivo UTF-16, un prompt en un banner y un archivo abierto en otro programa. Solo muestras
sintéticas."""

import re
from unittest import mock

from tests.netcap import test_c14 as C14
from tests.netcap import test_rc1 as RC1
from tests.netcap.test_v150 import N

A, B = C14.A, C14.B
cap, sw, version_ios = C14.cap, C14.sw, C14.version_ios
BREVE, FILTRO, FILTRO_NXOS = RC1.BREVE, N.RUNNING_CONFIG_FILTER, N.RUNNING_CONFIG_FILTER_NXOS


def ip(n):
    return ('show ip interface brief', '\n'.join([BREVE[0], 'Vlan1                  10.94.1.%d       YES NVRAM  up                    up' % n]))


def cdp(*vecinos):
    return ('show cdp neighbors detail', '\n'.join(
        '-------------------------\nDevice ID: %s\nEntry address(es): \n  IP address: 10.94.9.%d\nPlatform: cisco WS-C2960X-24TS-L,  Capabilities: '
        'Switch IGMP \nInterface: GigabitEthernet1/0/%d,  Port ID (outgoing port): GigabitEthernet1/0/24\n' % (v, i, i)
        for i, v in enumerate(vecinos, 1)))


class TestNombres(C14._Equipos):

    def test_regla(self):
        for nombre, clave in (('GDL.SW.CORE', 'gdl.sw.core'), ('GDL.SW.CORE.empresa.com', 'gdl.sw.core.empresa.com'), ('core.empresa.com', 'core'),
                              ('MX.GDL.SW02.empresa.com', 'mx.gdl.sw02'), ('sw1.oficina.hotel', 'sw1'), ('sw1.empresa.com.', 'sw1'),
                              ('core.oficina.hotel', 'core.oficina.hotel'), ('fw1.empresa.com/act', 'fw1'), ('0011.aabb.cc01', '0011.aabb.cc01')):
            self.assertEqual(N.host_key(nombre), clave)
        for a, b, mismo in (('sw1', 'sw1.empresa.com', True), ('sw1', 'sw1', True), ('sw1', 'sw10', False), ('sw1', 'sw1-b.empresa.com', False),
                            ('gdl.sw.core', 'gdl.sw.acceso', False), ('sw1.uno.example', 'sw1.dos.example', False)):
            self.assertEqual((N.same_host(a, b), N.same_host(b, a)), (mismo, mismo), (a, b))

    def test_dos_equipos(self):
        """En un archivo, con 'exit' o sin él, y en dos."""
        for a, b in (('GDL.SW.CORE', 'GDL.SW.ACCESO'), ('GDL.SW.CORE.empresa.com', 'GDL.SW.ACCESO.empresa.com'), ('PL1.SW01.empresa.com', 'PL1.SW02.empresa.com')):
            ids = [N.host_key(a), N.host_key(b)]
            self.assertEqual(len(set(ids)), 2)
            for fin in ('', a + '#exit\n'):
                run = self.corre_archivos({'x.txt': cap(a, ip(1)) + fin + cap(b, ip(2))})
                self.assertEqual(dict((i['device_id'], i['ipv4']) for i in run.tables['interfaces']), {ids[0]: '10.94.1.1', ids[1]: '10.94.1.2'})
            self.en_todos_los_ordenes({'A': cap(a, ip(1), ('show version', version_ios(A))), 'B': cap(b, ip(2), ('show version', version_ios(B)))},
                                      {ids[0]: ['A'], ids[1]: ['B']})

    def test_con_dominio_y_sin_el(self):
        """El mismo equipo: en dos archivos, en cualquier orden, y en uno."""
        ver = ('show version', version_ios(A))
        for corto, largo in (('core', 'core.oficina.hotel'), ('SW1', 'sw1.empresa.com'), ('SW1', 'SW1.piso2.empresa.com'), ('GDL.SW.CORE', 'gdl.sw.core.empresa.com')):
            with self.subTest(largo=largo):
                self.en_todos_los_ordenes({'A': cap(corto, ver), 'B': cap(largo, ip(1), ver)}, {corto.lower(): ['A', 'B']})
                for a, b in ((corto, largo), (largo, corto)):
                    run = self.corre_archivos({'x.txt': cap(a, ver) + cap(b, ip(1))})
                    self.assertEqual(([d.device_id for d in run.devices], self.avisos(run)), ([corto.lower()], []))
                    self.assertEqual([f['devices'] for f in run.tables['files']], [corto.lower()])

    def test_el_prompt_con_dominio_termina_la_salida(self):
        """También con un comando que no se conoce: es el mismo equipo."""
        run = self.corre_archivos({'x.txt': cap('core', ip(1)).rstrip('core#\n') + '\ncore.oficina.hotel#zeta uno\ncore#\n'})
        self.assertIn('zeta uno', [c['command'] for c in run.tables['commands']])

    def test_puede_ser_de_varios(self):
        """'core' con dos 'core' de otro dominio: lo dice la serie o queda aparte, con aviso."""
        n, s = cap('core.norte.hotel', ('show version', version_ios(A))), cap('core.sur.hotel', ('show version', version_ios(B)))
        self.en_todos_los_ordenes({'A': cap('core', ip(1)), 'N': n, 'S': s}, {'core': ['A'], 'core.norte.hotel': ['N'], 'core.sur.hotel': ['S']},
                                  None, ('Device core: this name can be core.norte.hotel or core.sur.hotel',))
        for run in self.en_todos_los_ordenes({'A': cap('core', ip(1), ('show version', version_ios(B))), 'N': n, 'S': s},
                                             {'core': ['A', 'S'], 'core.norte.hotel': ['N']}):
            self.assertEqual([i['device_id'] for i in run.tables['interfaces']], ['core'])

    def test_mismo_nombre_en_dos_dominios(self):
        a, b = 'SW1.uno.example', 'SW1.dos.example'
        self.en_todos_los_ordenes({'A': cap(a, ip(1), ('show version', version_ios(A))), 'B': cap(b, ip(2), ('show version', version_ios(B)))},
                                  {'sw1': ['B'], 'sw1 (2)': ['A']}, None, ('2 devices with that name in different domains', 'sw1 (2) is sw1.uno.example'))
        run = self.corre_archivos({'x.txt': cap(a, ip(1)) + cap(b, ip(2))})
        self.assertEqual((len(run.devices), 'different domains' in ' '.join(self.avisos(run))), (2, True))
        self.en_todos_los_ordenes({'A': cap(a, ('show version', version_ios(A))), 'B': cap(b, ('show version', version_ios(A)))},
                                  {'sw1': ['A', 'B']}, None, ('the domain of its name changes',))

    def test_vecinos(self):
        """Resuelto, sin capturar y dudoso."""
        ver = ('show version', version_ios(A))
        def enlaces(archivos):
            run = self.corre_archivos(archivos)
            return sorted((r['a_device'], r['b_device']) for r in run.tables['topology_edges']), self.avisos(run)
        uno = cap('MX.GDL.SW01', ver, cdp('MX.GDL.SW02.empresa.com', 'MX.GDL.SW03.empresa.com', 'GDL.SW.CORE', 'GDL.SW.ACCESO', 'sw9.empresa.com'))
        self.assertEqual(enlaces({'a.txt': uno, 'b.txt': cap('MX.GDL.SW02', ('show version', version_ios(B)))})[0],
                         [('mx.gdl.sw01', 'UNRESOLVED:cdp:gdl.sw.acceso'), ('mx.gdl.sw01', 'UNRESOLVED:cdp:gdl.sw.core'),
                          ('mx.gdl.sw01', 'UNRESOLVED:cdp:mx.gdl.sw03'), ('mx.gdl.sw01', 'UNRESOLVED:cdp:sw9'), ('mx.gdl.sw01', 'mx.gdl.sw02')])
        otros = {'b.txt': cap('core.norte.hotel', ('show version', version_ios(B))), 'c.txt': cap('core.sur.hotel', ('show version', version_ios(C14.C)))}
        salen, avisos = enlaces(dict(otros, **{'a.txt': cap('SW1', ver, cdp('CORE'))}))
        self.assertEqual(salen, [('sw1', 'UNRESOLVED:cdp:core')])
        self.assertIn('Neighbor core: this name can be core.norte.hotel or core.sur.hotel', ' '.join(avisos))
        salen, avisos = enlaces(dict(otros, **{'a.txt': cap('SW1', ver, cdp('core.sur.hotel'))}))
        self.assertEqual((salen, avisos), ([('core.sur.hotel', 'sw1')], []))
        # un equipo capturado sin dominio no puede ser los dos vecinos; con el suyo a la vista, es el de su dominio
        for prompts, resuelto in ((('CORE',), []), (('CORE', 'core.sur.hotel'), ['core'])):
            uno = {'a.txt': cap('SW1', ver, cdp('core.norte.hotel', 'core.sur.hotel')),
                   'b.txt': ''.join(cap(p, ('show version', version_ios(B))) for p in prompts)}
            salen, avisos = enlaces(uno)
            self.assertEqual(sorted(x for x in salen if 'UNRES' in x[1]), [('sw1', 'UNRESOLVED:cdp:core.' + d) for d in ('norte.hotel', 'sur.hotel')
                                                                          if not resuelto or d == 'norte.hotel'])
            self.assertEqual([a for a, b in salen if b == 'sw1'], resuelto)
            self.assertEqual(any('Neighbor core.sur.hotel: this name can be core,' in x for x in avisos), not resuelto)
        # el mismo vecino con dominio y sin él es uno; en dos dominios son dos
        self.assertEqual([b for _a, b in enlaces({'a.txt': cap('SW1', ver, cdp('sw9', 'sw9.empresa.com'))})[0]],
                         ['UNRESOLVED:cdp:sw9'])
        self.assertEqual([b for _a, b in enlaces({'a.txt': cap('SW1', ver, cdp('sw9.uno.example', 'sw9.dos.example'))})[0]],
                         ['UNRESOLVED:cdp:sw9.dos.example', 'UNRESOLVED:cdp:sw9.uno.example'])

    def test_se_ve_a_si_mismo(self):
        """'show ubnt discover' lista al propio equipo, con dominio o sin él; otro con la misma primera parte es un vecino."""
        for propio, visto, quedan in (('edge-1', 'edge-1.empresa.com', 0), ('edge-1.empresa.com', 'edge-1', 0), ('GDL.SW.CORE', 'GDL.SW.ACCESO', 1)):
            dev = mock.Mock(device_id=N.host_key(propio), hostname=propio, hostnames=[('prompt', propio)], ifaces={},
                            neighbors=[{'protocol': 'ubnt', 'remote_name': visto, 'neighbor_ip': '10.94.9.1'}])
            N._drop_self_discovery(dev)
            self.assertEqual(len(dev.neighbors), quedan, visto)

    def test_filas_de_los_mapas(self):
        zonas = 'device,interface_or_zone,domain\n%s,vlan1,OT\n'
        for fila, equipo in (('core.oficina.hotel', 'core'), ('core', 'core.oficina.hotel'), ('sw1.piso2.empresa.com', 'sw1'), ('gdl.sw.core', 'GDL.SW.CORE')):
            run = self.corre_archivos({'a.txt': cap(equipo, ip(1))}, zonas % fila)
            self.assertEqual([i['domain'] for i in run.tables['interfaces']], ['OT'], (fila, equipo))
        run = self.corre_archivos({'a.txt': cap('GDL.SW.ACCESO', ip(1))}, zonas % 'gdl.sw.core')
        self.assertNotEqual([i['domain'] for i in run.tables['interfaces']], ['OT'])

    def test_inventario_de_rancid(self):
        run = self.corre_archivos({'router.db': 'GDL.SW.CORE;cisco;up\nGDL.SW.ACCESO;cisco;up\nsw1.empresa.com;cisco;up\n',
                                   'a.txt': cap('GDL.SW.CORE', ip(1)) + cap('SW1', ip(2))})
        self.assertEqual([(r['host'], r['device_id']) for r in run.tables['rancid_inventory']],
                         [('GDL.SW.CORE', 'gdl.sw.core'), ('GDL.SW.ACCESO', ''), ('sw1.empresa.com', 'sw1')])


class TestMismoNombreEnUnArchivo(C14._Equipos):

    def ips(self, run):
        return dict((i['device_id'], i['ipv4']) for i in run.tables['interfaces'] if i['ipv4'])

    def test_dos_series(self):
        uno, dos = (cap('SW1', ('show version', version_ios(s)), ip(i)) for i, s in enumerate((A, B), 1))
        for fin in ('SW1#exit\n', 'SW1#\nexit\n', 'SW1#logout\n'):
            for orden, espera in ((uno + fin + dos, {'sw1': '10.94.1.1', 'sw1 (2)': '10.94.1.2'}), (dos + fin + uno, {'sw1': '10.94.1.1', 'sw1 (2)': '10.94.1.2'})):
                run = self.corre_archivos({'x.txt': orden})
                self.assertEqual(self.ips(run), espera, fin)
                self.assertIn('2 devices with the same name', ' '.join(self.avisos(run)))

    def test_sin_exit(self):
        """No se sabe dónde empieza el otro: se avisa, también si la serie solo la da 'Processor board ID'."""
        ios = lambda s: '\n'.join(RC1.version('SW1')).replace('FOC0000X0AA', s)
        for ver in (version_ios, ios, C14.version_nxos):
            run = self.corre_archivos({'x.txt': cap('SW1', ('show version', ver(A)), ip(1), ('show version', ver(B)))})
            self.assertEqual(len(run.devices), 1)
            self.assertIn('may be two devices', ' '.join(self.avisos(run)))

    def test_sigue_siendo_uno(self):
        pila = version_ios(A, tabla=((2, B),))
        conf = 'SW1#configure terminal\nSW1(config)#interface Vlan1\nSW1(config-if)#exit\nSW1(config)#exit\n'
        for texto in (cap('SW1', ('show version', pila)) + 'SW1#exit\n' + cap('SW1', ip(1), ('show version', pila)),
                      cap('SW1', ('show version', version_ios(A)), ('show version', version_ios(A))) + 'SW1#exit\n' + cap('SW1', ip(1))):
            run = self.corre_archivos({'x.txt': texto})
            self.assertEqual((self.ips(run), self.avisos(run)), ({'sw1': '10.94.1.1'}, []))
        # el 'exit' del modo configuración no cierra la sesión: lo que sigue es del mismo
        run = self.corre_archivos({'x.txt': cap('SW1', ('show version', version_ios(A))) + conf + cap('SW1', ip(1)) + 'SW1#exit\n' +
                                   cap('SW1', ('show version', version_ios(B)), ip(2))})
        self.assertEqual(self.ips(run), {'sw1': '10.94.1.1', 'sw1 (2)': '10.94.1.2'})


class TestEcoPartido(RC1._Leer):

    @staticmethod
    def partir(texto, ancho):
        return [texto[i:i + ancho].rstrip() for i in range(0, len(texto), ancho)]

    def lineas(self, texto):
        fp = N.FileProcessor.__new__(N.FileProcessor)
        fp.info = mock.Mock(docx_lines=texto)
        return list(fp._whole_echoes())

    def mide(self, host, eco, salida):
        salen, avisos, codigo = self.mira([host + '#show version'] + RC1.version(host) + eco + salida + [host + '#show ip interface brief'] + BREVE + [host + '#'])
        return ([c for c in salen[host.lower()] if 'running' in c], avisos, codigo, self.reglas(host.lower()),
                [self.cobertura(host.lower(), x) for x in ('MG-04', 'MG-05', 'MG-10')])

    def test_filtro_recomendado(self):
        for filtro in (FILTRO, FILTRO_NXOS, 'do ' + FILTRO):
            for host in ('sw-a', 'MX-PLANTA-CORE-01', 'sw-b1234'):
                p = host + ('(config)#' if filtro.startswith('do') else '#')
                sano = self.mide(host, [p + filtro], RC1.config(host))
                self.assertEqual((sano[1], sano[2], len(sano[0])), ([], 0, 1))
                for ancho in (80, 100, 60):
                    with self.subTest(filtro=filtro, host=host, ancho=ancho):
                        eco = self.partir(p + filtro, ancho)
                        self.assertGreater(len(eco), 1)
                        self.assertEqual(self.mide(host, eco, RC1.config(host)), sano)

    def test_otro_filtro(self):
        mio = 'show running-config | exclude password|passwd|secret|key|community|orangeriver|blueriver|://'
        sano = self.mide('sw-a', ['sw-a#' + mio], RC1.config('sw-a'))
        self.assertEqual(self.mide('sw-a', self.partir('sw-a#' + mio, 80), RC1.config('sw-a')), sano)

    def test_no_es_un_eco(self):
        """Un filtro corto es el principio del recomendado, y uno de 80 columnas justas cabe entero: su salida no es parte de él."""
        justo = 'sw-a#show running-config | exclude password|passwd|secret|key|community|' + 'x' * 8
        self.assertEqual(len(justo), 80)
        for eco in ('sw-a#show running-config | exclude password', justo):
            for salida in (RC1.config('sw-a'), RC1.config('sw-a')[2:]):
                comandos, avisos, codigo, reglas, _c = self.mide('sw-a', [eco], salida)
                self.assertEqual((len(comandos), avisos, codigo, 'MG-06' in reglas), (1, [], 0, True), eco)
                self.assertEqual([x[1] for x in self.lineas([eco] + salida)], [eco] + salida)
        # al final del archivo no se pierde la línea
        corte = ['sw-a#show version'] + RC1.version('sw-a') + ['sw-a#show running-config | exclude password']
        self.assertEqual([x[0] for x in self.lineas(corte)], list(range(1, len(corte) + 1)))


class TestOchoBitsEnUtf16(C14._Equipos):

    def test_avisa_y_no_lo_copia(self):
        clave = 'Zx7kQm41pTq'
        otro = cap('SW2', ip(2)) + 'SW2#show running-config\nusername noc password 0 %s\n' % clave
        for codec, bom in (('utf-16-le', b'\xff\xfe'), ('utf-16-be', b'\xfe\xff'), ('utf-16-le', b'')):
            for uno in (cap('SW1', ('show version', version_ios(A)), ip(1)), cap('SW1', ('show version', version_ios(A)), ip(1)).rstrip('\n')):
                for resto in (otro, otro + 'x', cap('SW2')):
                    with self.subTest(codec=codec, bom=bom, resto=len(resto)):
                        if len(resto) < 24:
                            continue
                        run = self.corre_archivos({'x.txt': bom + uno.encode(codec) + resto.encode('ascii')})
                        self.assertEqual((sorted(d.device_id for d in run.devices), run.warnings), (['sw1'], 1))
                        self.assertIn('text in another encoding', ' '.join(self.avisos(run)))
                        self.assertEqual([i['ipv4'] for i in run.tables['interfaces']], ['10.94.1.1'])

    def test_un_texto_en_chino_se_lee(self):
        texto = cap('SW1', ('show version', version_ios(A)), ('show running-config', C14.config_ios(
            '10.94.1.2', 'interface Vlan20', ' description 北京数据中心核心交换机上行链路至上海备用机房', *C14.NTP)))
        run = self.corre_archivos({'x.txt': b'\xff\xfe' + texto.encode('utf-16-le')})
        self.assertEqual((self.avisos(run), sorted(i['interface'] for i in run.tables['interfaces'])), ([], ['Vlan10', 'Vlan20']))


class TestPromptEnUnBanner(RC1._Leer):

    def test_avisa_y_no_corta(self):
        texto = ['  AUTHORIZED ACCESS ONLY. READ ONLY USERS:', '  sw-a>show version', '  sw-a>show interfaces', '  CALL THE NOC, EXT 1234', '  THANK YOU']
        vlan = ['interface Vlan20', ' ip address 10.5.2.1 255.255.255.0', '!']
        self.mira(['sw-a#show running-config'] + RC1.config('sw-a', vlan) + ['sw-a#'])
        sano = self.reglas('sw-a')
        for abre, cierra in (('banner motd ^C', '^C'), ('banner login #', '#'), ('banner exec ^CAVISO', 'FIN ^C')):
            with self.subTest(abre=abre):
                _s, avisos, codigo = self.mira(['sw-a#show running-config'] + RC1.config('sw-a', [abre] + texto + [cierra, '!'] + vlan) + ['sw-a#'])
                self.assertEqual((len(avisos), codigo, self.reglas('sw-a')), (1, 2, sano), avisos)
                self.assertIn('it looks like a device prompt', avisos[0])
                self.assertIn('Vlan20', [i['interface'] for i in self.filas['interfaces']])
        # si no se cierra, la captura se cortó dentro del banner y lo que sigue sí puede ser de otro equipo
        otro = ['  sw-b#show ip interface brief'] + ['  ' + x for x in BREVE] + ['  sw-b#']
        _s, avisos, _c = self.mira(['sw-a#show running-config'] + RC1.config('sw-a', ['banner motd ^C'])[:13] + otro + ['sw-a#'])
        self.assertIn('not read', ' '.join(avisos))


class TestSellosDeCaptura(RC1._Leer):

    def test_marcas(self):
        reloj = '10:43:03.120 UTC Fri Dec 4 2026'
        for marca in ('(10:43:01) ', '<10:43:01> ', '10:43:01 | ', '(sesion 1) ', '2026-12-04 10:43:01 | ', 'Dec  1 10:00:00 ', '12/01/2026 10:00:00 '):
            for host, sesion in (('sw-b', ['sw-b#show ip interface brief'] + BREVE + ['sw-b#']), ('RB', ['[admin@RB] > /system resource print', '  version: 7.16.1', '[admin@RB] > '])):
                with self.subTest(marca=marca, host=host):
                    salen, avisos, codigo = self.mira(['sw-a#show ip interface brief'] + BREVE + [marca + x for x in sesion] + ['sw-a#show clock', reloj, 'sw-a#'])
                    self.assertEqual((list(salen), len(avisos), codigo), (['sw-a'], 1, 2), avisos)
                    self.assertIn('lines 5-%d not read' % (4 + len(sesion)), avisos[0])

    def test_prompt_con_parentesis(self):
        """'(Cisco Controller) >' es un prompt, no una marca."""
        self.assertIsNone(N.PREFIX_RE.match('(Cisco Controller) >show sysinfo'))


class TestArchivoAbierto(C14._Equipos):

    def test_dice_que_se_cierre(self):
        import netcap.corrida as corrida
        real = corrida.sha256_file

        def lee(ruta):
            if ruta.endswith('b.txt'):
                raise PermissionError(13, 'Permission denied', ruta)
            return real(ruta)
        with mock.patch.object(corrida, 'sha256_file', lee):
            run = self.corre_archivos({'a.txt': cap('SW1', ('show version', version_ios(A))), 'b.txt': cap('SW2', ip(2))})
        self.assertEqual([(f['file'], f['status']) for f in run.tables['files']], [('a.txt', 'parsed'), ('b.txt', 'error')])
        self.assertIn('close the program that has it open', run.tables['files'][1]['message'])
        self.assertFalse(re.search(r'b\.txt', run.tables['files'][1]['message']))
