# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0: limpieza de capturas sin perder datos (docs/ARQUITECTURA.md §16.2, fila de entradas). Los casos se
generan: marcas x formas de borrarlas x sangrías, sellos x plataformas y cada posición de una configuración."""

import itertools
import os
import unittest

from tests.netcap.test_v150 import N, _Corrida

B, E = '\x08', '\x1b'
MARCAS = (' --More-- ', '--More--', '<--- More --->', '--More-- or (q)uit', '-- More --', 'Press any key to continue (Q to quit)',
          '-- [Q quit|D dump|down]')
# Cómo borra su marca un equipo que sí deja los caracteres de control en la captura
BORRADOS = {
    'retrocesos': lambda m: m + B * len(m) + ' ' * len(m) + B * len(m),
    'retorno': lambda m: m + '\r' + ' ' * len(m) + '\r',
    'retorno y K': lambda m: m + '\r' + E + '[K',
    '2K y retorno': lambda m: m + E + '[2K\r',
    'inversa': lambda m: E + '[7m' + m + E + '[27m\r' + E + '[K',
    'retrocesos y K': lambda m: m + B * len(m) + E + '[K',
    'cursor y K': lambda m: m + E + '[%dD' % len(m) + E + '[K\r',
}
CONFIG = ['interface GigabitEthernet1/0/1', ' description enlace', ' switchport access vlan 50', '!', 'router bgp 65001',
          ' address-family ipv4', '  neighbor 192.0.2.1 activate', '  neighbor 192.0.2.2 activate', ' exit-address-family', '!',
          'line vty 0 4', ' login local', ' transport input telnet', '!', 'end']
INTERFACES = ['GigabitEthernet1/0/1 is up, line protocol is up'] + ['  linea %d de la interfaz' % i for i in range(12)] + \
    ['     0 input errors', '     0 output errors']


# Salidas con sangrías de 8 espacios o más
ANCHAS = (
    ['Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID', 'lab-sw-02.lab.example',
     '                 Gig 1/0/24        150              S I   WS-C2960X Gig 1/0/24',
     'lab-sw-03        Gig 1/0/23        150              S I   WS-C2960X Gig 1/0/1'],
    ['O        10.1.0.0/24', '           [110/2] via 10.0.0.9, 00:10:00, Vlan10',
     '                    [110/2] via 10.0.0.10, 00:10:00, Vlan10', 'O        10.2.0.0/24 [110/2] via 10.0.0.9, 00:10:00, Vlan10',
     '                     [110/2] via 10.0.0.10, 00:10:00, Vlan10', 'C        10.0.0.0/24 is directly connected, Vlan10'],
    ['1    default                          active    Gi1/0/1, Gi1/0/2, Gi1/0/3',
     '                                                Gi1/0/4, Gi1/0/5, Gi1/0/6',
     '                                                Gi1/0/7', '50   CONTROL                          active    Gi1/0/10'])
SELLOS_ISO = ('[2026-12-04 10:43:03.123] ', '[2026-12-04T10:43:03Z] ', '[2026-12-04T10:43:03+01:00] ')


class _Info(object):
    ansi_removed = pager_removed = timestamps_removed = 0
    pager_widths = None


def limpia(lineas):
    """Las líneas como las deja FileProcessor: el ancho de la marca se mide en el archivo."""
    info = _Info()
    info.pager_widths = N.ancho_paginador([(i, t, True) for i, t in enumerate(lineas, 1)])
    return [N.clean_line(t, info)[0] for t in lineas], info


class TestMarcaDelPaginador(unittest.TestCase):

    def test_la_linea_queda_como_era(self):
        for m, (forma, borra), ln in itertools.product(MARCAS, BORRADOS.items(), CONFIG + INTERFACES):
            info = _Info()
            self.assertEqual(N.clean_line(borra(m) + ln, info)[0], ln, (m, forma))

    def test_sin_los_caracteres_de_control(self):
        """La captura perdió los retrocesos y los retornos: quedan los espacios, y los de más son sangría."""
        for m in MARCAS:
            anchos = [9, 11] if m == ' --More-- ' else [len(m.strip())]
            if m == '--More--':
                anchos += [9, 11]   # perdió también su espacio de delante: solo se mide si se repite
            for ancho, texto, paso in itertools.product(anchos, (CONFIG, INTERFACES), (1, 2, 3, 4)):
                if ancho > len(m.strip()) and m == '--More--' and paso > 1:
                    continue
                for desde in range(paso):
                    sucio = [m.rstrip() + ' ' * ancho + t if i % paso == desde else t for i, t in enumerate(texto)]
                    limpio, info = limpia(sucio)
                    self.assertEqual(limpio, texto, (m, ancho, paso, desde))
                    self.assertEqual(info.pager_removed, sum(1 for i in range(len(texto)) if i % paso == desde))

    def test_sin_espacios_encima_la_sangria_no_se_toca(self):
        for m, ln in itertools.product(MARCAS, CONFIG):
            propio = m if m[0] == ' ' else m + ' ' if m == '--More-- or (q)uit' else m
            self.assertEqual(limpia([propio + '!', propio + ln])[0], ['!', ln], m)

    def test_la_sangria_ancha_no_es_de_la_marca(self):
        """Una sola marca o todas, delante de tablas con 8 o más espacios de sangría: se quedan donde estaban."""
        for m, tabla in itertools.product(MARCAS, ANCHAS):
            propio = m if m[0] == ' ' else m + ' ' if m == '--More-- or (q)uit' else m
            for donde in [[i] for i in range(len(tabla))] + [range(len(tabla))]:
                sucio = [propio + t if i in donde else t for i, t in enumerate(tabla)]
                solo = propio + tabla[donde[0]] if len(donde) == 1 else ''
                if solo.startswith(m.strip() + ' ' * len(m.strip()) + 'G'):
                    continue   # justo los espacios de escribir encima: no hay con qué distinguirlos
                self.assertEqual(limpia(sucio)[0], tabla, (m, donde))

    def test_una_marca_sin_escribir_encima_decide_por_todas(self):
        ancha = ' ' * 9 + 'texto'
        for otra, queda in ((' --More-- x', ' ' * 8 + 'texto'), (' --More--' + ' ' * 9 + 'x', 'texto')):
            self.assertEqual(limpia([otra, 'y', ' --More--' + ancha, 'z'])[0], ['x', 'y', queda, 'z'])

    def test_una_sola_marca_al_salir_de_una_seccion(self):
        """Entre líneas con sangría, la que abre otra sección no se queda dentro de la anterior."""
        conf = ['object network A', ' host 192.0.2.1', 'object network B', ' host 192.0.2.2', 'policy-map P', ' class C', '  inspect dns',
                ' class D', '  inspect ftp', 'router bgp 65001', '  address-family ipv4', '    neighbor 192.0.2.1 activate',
                '  address-family ipv6', '    neighbor 192.0.2.2 activate']
        for m, i in itertools.product(MARCAS, range(2, len(conf))):
            if len(conf[i]) - len(conf[i].lstrip()) < len(conf[i - 1]) - len(conf[i - 1].lstrip()):
                encima = m.rstrip() + ' ' * (9 if m[0] == ' ' else len(m))
                self.assertEqual(limpia(conf[:i] + [encima + conf[i]] + conf[i + 1:])[0], conf, (m, conf[i]))

    def test_una_sola_marca(self):
        for i, ln in enumerate(CONFIG):
            self.assertEqual(limpia(CONFIG[:i] + [' --More--' + ' ' * 9 + ln] + CONFIG[i + 1:])[0], CONFIG, ln)

    def test_con_sello_en_cada_linea(self):
        """El sello lo pone el programa que graba: con él, el resultado es el mismo que sin él."""
        for sello, m, texto in itertools.product(SELLOS_ISO, MARCAS, (CONFIG, ANCHAS[0])):
            encima = m.rstrip() + ' ' * (9 if m[0] == ' ' else len(m))
            for pone in [lambda t: m + t, lambda t: encima + t] + [lambda t, b=b: b(m) + t for b in BORRADOS.values()]:
                for paso in (1, 4):
                    sucio = [pone(t) if i % paso == 0 else t for i, t in enumerate(texto)]
                    limpio, info = limpia([sello + t for t in sucio])
                    self.assertEqual(limpio, limpia(sucio)[0], (sello, m, paso))
                    self.assertEqual(info.timestamps_removed, len(texto))
                for t in ('', 'lab-sw-01#', '!'):
                    self.assertEqual(N.pager_mark(sello + pone(t)), N.pager_mark(pone(t)), (sello, m, t))
            for t in ('!', ' login local'):   # la marca se quedó de la línea anterior
                for antes in ('', '   ', '[2025-01-01 00:00:00] '):
                    self.assertEqual(N.clean_line(m + antes + sello + t, _Info()), (t, sello[1:].rstrip('] ')) if antes[:1] != '['
                                     else (sello + t, antes[1:-2]))
                self.assertEqual(N.clean_line(sello + m + '   ' + sello + t, _Info()), (t, sello[1:].rstrip('] ')))

    def test_prompt_detras_de_la_marca(self):
        for prompt in ('lab-sw-01#', 'lab-sw-01#show version', 'lab-fw-01/pri/act# show route', '> show network'):
            for ancho in (9, 11):
                self.assertEqual(limpia(INTERFACES + [' --More--' + ' ' * ancho + prompt])[0][-1], prompt)

    def test_la_tecla_con_que_se_sale(self):
        for m, tecla in itertools.product(MARCAS, ('q', 'Q', '^C')):
            self.assertEqual(N.clean_line(m + tecla, _Info())[0], '', m)
        for ln in ('q', '^C', ' q'):   # sin marca no se toca
            self.assertEqual(N.clean_line(ln, _Info())[0], ln)

    def test_los_dos_puntos_no_son_de_la_marca(self):
        for ln in (': Saved', ': end', ':put hola', ':set contador 5', ':set system x', '::1 localhost'):
            self.assertEqual(N.clean_line(ln, _Info())[0], ln)

    def test_que_siguio_a_la_marca(self):
        for m, (forma, borra) in itertools.product(MARCAS, BORRADOS.items()):
            x = borra(m)
            self.assertEqual(N.pager_mark(x), '', (m, forma))   # borrada: la salida siguió en otra línea
            for sigue in ('lab-sw-01#', ' transport input telnet', '!'):
                self.assertEqual(N.pager_mark(x + sigue), 'same', (m, forma))
                self.assertEqual(N.pager_mark(m + sigue), 'same', m)
            for tecla in ('q', 'Q', '^C'):
                self.assertEqual(N.pager_mark(m + tecla), 'next', m)
            # con texto delante, la marca no estaba en su línea
            self.assertEqual(N.pager_mark('Gi1/0/1   connected' + x), 'next', (m, forma))
        for m in MARCAS:
            for sin_borrar in ('', '\r', ' ', E + '[K', E + '[27m'):
                self.assertEqual(N.pager_mark(m + sin_borrar), 'next', (m, sin_borrar))
            self.assertEqual(N.pager_mark(m + ' ' * len(m)), '', m)
        for ln in CONFIG + ['More information', '']:
            self.assertEqual(N.pager_mark(ln), '')


HORA = '10:20:30'
SELLOS = ['', '*Dec  7 %s.123: ' % HORA, 'Dec  7 %s: ' % HORA, '.Dec 17 %s.123 CST: ' % HORA, '000123: ', '000123: *Dec  7 %s.123: ' % HORA,
          '00:00:10: ', '1w2d: ', '45: 1w2d: ', 'Dec 07 2026 %s: ' % HORA, 'Dec 07 2026 %s lab-fw-01 : ' % HORA,
          '2026 Dec  7 %s lab-nx-01 ' % HORA, '2026 Dec  7 %s.123 lab-nx-01 ' % HORA, '2026-12-07T%sZ: ' % HORA, '<189>', '<189>123: ',
          '<166>Dec 07 2026 %s: ' % HORA, '*emWeb: Dec 07 %s.123: ' % HORA, 'lab-sw-01: *Dec  7 %s.123: ' % HORA,
          'Dec  7 %s: %%STKUNIT0-M:CP ' % HORA, '2026 Dec  7 %s lab-nx-01 %%$ VDC-1 %%$ ' % HORA]
MENSAJES = ['%SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.0.2.33)', '%LINK-3-UPDOWN: Interface Gi1/0/9, changed state to down',
            '%ASA-6-302013: Built inbound TCP connection 8812', '%FTD-4-411002: Line protocol on Interface Ethernet1/9, changed state to down',
            '%ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/9 is down', '%HA_EM-6-LOG: aviso', '%PKT_INFRA-LINK-3-UPDOWN : Interface Gi0/1']
SW, FW = 'lab-sw-01', 'lab-fw-01'
IOS = ['version 15.2', '!', 'hostname ' + SW, '!', 'interface Vlan1', ' no ip address', '!',
       'line vty 0 4', ' login local', ' transport input telnet', '!', 'end']


def captura(*bloques, host=SW):
    out = []
    for cmd, lineas in bloques:
        out += ['%s#%s' % (host, cmd)] + list(lineas)
    return out + [host + '#']


TABLAS = ('finding_items', 'checks_coverage', 'mgmt_plane', 'interfaces', 'commands')
CAMPOS = ('check', 'object', 'ipv4', 'mode', 'severity', 'evaluated', 'reason', 'item', 'value_sanitized', 'interface', 'status', 'records')


class TestMensajesDeConsola(_Corrida):

    def test_formas(self):
        for sello, msg in itertools.product(SELLOS, MENSAJES):
            self.assertTrue(N.SYSLOG_LINE_RE.match(sello + msg), sello + msg)

    def test_no_son_mensajes(self):
        for msg in MENSAJES:
            for antes in (' description ', 'event syslog pattern "', 'banner motd ', ' remark ', 'Last message was ', 'Gi1/0/1  ',
                          ' description aviso: ', 'pattern: '):
                self.assertFalse(N.SYSLOG_LINE_RE.match(antes + msg), antes)
        for ln in CONFIG + ["% Invalid input detected at '^' marker.", '%NTP is not enabled.', 'ERROR: % Invalid Hostname',
                            'CPU utilization for five seconds: 5%/0%', '%Error opening tftp://192.0.2.1/x (Timed out)']:
            self.assertFalse(N.SYSLOG_LINE_RE.match(ln), ln)

    def por_equipo(self, casos, con_prompt=True):
        """{caso: lo que se supo de su equipo}, con cada caso en su archivo y con su propio nombre de equipo."""
        nombres = dict((c, 'lab-sw-%d' % (100 + i)) for i, c in enumerate(casos))
        archivos = {}
        for c, lineas in casos.items():
            suyas = [x.replace(SW, nombres[c]) for x in lineas]
            archivos[nombres[c] + '.txt'] = captura(('show running-config', suyas), host=nombres[c]) if con_prompt else suyas
        run = self.corrida(archivos, 'con' if con_prompt else 'sin')
        filas = dict((c, [(t, sorted((k, str(v).replace(nombres[c], SW)) for k, v in f.items() if k in CAMPOS)) for t in TABLAS for f in run.tables[t]
                          if f['device_id'] == nombres[c]]) for c in casos)
        return filas, dict((c, next(f for f in run.files if f.name == nombres[c] + '.txt')) for c in casos)

    def test_en_cada_posicion_de_una_configuracion(self):
        casos = {'limpia': IOS}
        for i in range(len(IOS) + 1):
            casos[i] = IOS[:i] + [SELLOS[i % len(SELLOS)] + MENSAJES[i % len(MENSAJES)]] + IOS[i:]
        filas, archivos = self.por_equipo(casos)
        self.assertIn('MG-01', str(filas['limpia']))
        for c in casos:
            self.assertEqual(filas[c], filas['limpia'], casos[c])
            self.assertEqual(archivos[c].annotations_removed, int(c != 'limpia'))
            self.assertEqual('1 console message line(s) inside a command output ignored' in archivos[c].message, c != 'limpia')
        filas, _archivos = self.por_equipo(dict((c, x) for c, x in casos.items() if c != 0), con_prompt=False)
        for c in filas:
            self.assertEqual(filas[c], filas['limpia'], casos[c])

    def test_en_una_interfaz_y_en_las_lineas(self):
        """Cada forma del mensaje dentro de 'interface' y de 'line vty': ni la IP, ni la protección, ni el acceso cambian."""
        conf = ['version 15.2', 'hostname ' + SW, 'interface GigabitEthernet1/0/1', ' switchport mode access', ' switchport port-security',
                ' spanning-tree bpduguard enable', 'interface Vlan10', ' ip address 10.0.10.2 255.255.255.0', ' no shutdown', 'line vty 0 4',
                ' access-class 10 in', ' exec-timeout 5 0', ' transport input ssh', 'end']
        casos = {'limpia': conf}
        for (i, sello), donde in itertools.product(enumerate(SELLOS), ((3, 4), (7,), (10, 11, 12))):
            n = donde[i % len(donde)]
            casos[i, n] = conf[:n] + [sello + MENSAJES[i % len(MENSAJES)]] + conf[n:]
        for con_prompt in (True, False):
            filas, _archivos = self.por_equipo(casos, con_prompt=con_prompt)
            self.assertIn('10.0.10.2', str(filas['limpia']))
            for c in casos:
                self.assertEqual(filas[c], filas['limpia'], casos[c])

    def test_lo_que_es_de_la_configuracion_se_queda(self):
        """Un banner que cita un mensaje, y la descripción: siguen en configs_sanitized/. Tras el banner, el mensaje sí se quita."""
        for i, (d, con_prompt) in enumerate(itertools.product(('^C', '#', '$'), (True, False))):
            cita, ajeno = SELLOS[i] + '%SYS-5-CITADO: texto', SELLOS[i] + '%SYS-5-AJENO: texto'
            desc = ' description %LINK-3-UPDOWN: citado'
            conf = IOS[:4] + ['banner motd ' + d, 'aviso', cita, d, 'interface Vlan5', desc, ajeno, ' ip address 10.0.5.1 255.255.255.0'] + IOS[4:]
            run = self.corrida({SW + '.txt': captura(('show running-config', conf)) if con_prompt else conf}, 'b%d' % i)
            self.assertEqual(run.files[0].annotations_removed, 1)
            textos = ''
            for carpeta, _d, nombres in os.walk(os.path.join(self.work, 'b%d_out' % i)):
                for nombre in nombres:
                    if 'configs_sanitized' in carpeta:
                        with open(os.path.join(carpeta, nombre), encoding='utf-8') as fh:
                            textos += fh.read()
            self.assertIn('SYS-5-CITADO', textos)
            self.assertIn('LINK-3-UPDOWN: citado', textos)
            self.assertNotIn('AJENO', textos)

    def test_banner_que_no_retiene_mensajes(self):
        """Banners de ASA (sin delimitador), vacíos, de una línea y sin cerrar: el mensaje en la interfaz se quita."""
        asa = ['ASA Version 9.16(4)', 'hostname ' + SW, None, 'interface GigabitEthernet0/0', ' nameif outside', ' security-level 0',
               ' ip address 192.0.2.1 255.255.255.0', 'telnet 0.0.0.0 0.0.0.0 outside', 'access-list X-# remark termina en !']
        ios = ['version 15.2', 'hostname ' + SW, None, 'interface Vlan5', ' description enlace', ' ip address 10.0.5.1 255.255.255.0',
               'line vty 0 4', ' transport input ssh', 'end']
        nxos = ['version 9.3(8)', 'hostname ' + SW, None, 'interface Vlan5', '  no shutdown', '  ip address 10.0.5.1/24', 'line vty', '  exec-timeout 5']
        textos = ('Acceso', '\u00a1Acceso restringido!', '(solo personal)', '- Aviso', '%AVISO legal', '"Aviso"', '# Aviso', '*** Aviso ***', '^ x')
        banners = [(asa, ['banner %s %s' % (tipo, t)]) for tipo, t in itertools.product(('motd', 'login'), textos)]
        banners += [(asa, ['banner motd ' + t, 'banner motd ', 'banner motd ' + t]) for t in textos]
        for conf, d in itertools.product((ios, nxos), ('^C', '#', '$', '@', '~', '"')):
            banners += [(conf, ['banner motd ' + d + d]), (conf, ['banner motd %sAviso%s' % (d, d)]), (conf, ['banner motd ' + d, d]),
                        (conf, ['banner motd ' + d, 'Aviso', d]), (conf, ['banner motd %sAviso' % d, 'texto' + d]),
                        (conf, ['banner motd %s Aviso' % d])]   # el último, sin cerrar
        casos = {}
        for n, (conf, banner) in enumerate(banners):
            casos['limpia', n] = [y for x in conf for y in (banner if x is None else [x])]
            casos['sucia', n] = [y for i, x in enumerate(conf) for y in (banner if x is None else [x] if i != 5 else [MENSAJES[2], x])]
        for con_prompt in (True, False):
            filas, archivos = self.por_equipo(casos, con_prompt=con_prompt)
            for n, (_conf, banner) in enumerate(banners):
                self.assertEqual(archivos['sucia', n].annotations_removed, 1, banner)
                self.assertEqual(filas['sucia', n], filas['limpia', n], banner)

    def test_banner_de_hios(self):
        """Su configuración no tiene parser: el mensaje no estorba y se conserva, haya el banner que haya."""
        lineas = ['set system pre-login-banner text "# Aviso"', 'interface 1/1', MENSAJES[1], 'exit']
        host = '(lab-hios-01) #'
        run = self.corrida({'a.txt': [host + 'show running-config'] + lineas + [host + 'show version', 'x', host]})
        self.assertEqual(run.files[0].annotations_removed, 0)
        self.assertEqual([r['command'] for r in run.tables['commands']], ['show running-config', 'show version'])

    def test_la_bitacora_es_la_salida(self):
        lineas = [s + m for s, m in zip(SELLOS, itertools.cycle(MENSAJES))]
        cmds = ('show logging', 'sh logg', 'show logging | include SYS', 'show archive log config all', 'more flash:mensajes.txt')
        archivos = dict(('%d.txt' % i, captura((cmd, lineas))) for i, cmd in enumerate(cmds))
        # el filtro no es el comando
        archivos['f.txt'] = captura(('show running-config | exclude logging', IOS[:9] + lineas[:1] + IOS[9:]))
        run = self.corrida(archivos)
        self.assertEqual([f.annotations_removed for f in sorted(run.files, key=lambda f: f.name)], [0] * len(cmds) + [1])


class TestClaves(_Corrida):
    CLAVE = 'Kw9planta7'
    LINEAS = ('snmp-server community %s RO', 'username admin password 0 %s', 'enable password %s', 'tacacs-server key %s',
              'snmp-server host 10.0.0.5 version 2c %s', ' password %s', 'crypto isakmp key %s address 192.0.2.9',
              ' neighbor 192.0.2.1 password %s')

    def test_ninguna_a_la_vista(self):
        """Sello por línea, marcas y claves: la corrida termina y la clave no está en ningún archivo de la salida."""
        archivos = {}
        for sello, m in itertools.product(('',) + SELLOS_ISO[:2], MARCAS[:4]):
            n = len(m.strip())
            for pone in (m, m.rstrip(), m.rstrip() + ' ' * n, m.rstrip() + ' ' * (n + 1), m.rstrip() + ' ' * 11, BORRADOS['retorno'](m)):
                sw = 'lab-sw-%d' % (100 + len(archivos))
                lineas = IOS[:-1] + [pone + x % self.CLAVE for x in self.LINEAS] + ['end']
                lineas = captura(('show running-config', [x.replace(SW, sw) for x in lineas]), host=sw)
                archivos[sw + '.txt'] = [sello + x for x in lineas]
        run = self.corrida(archivos)
        self.assertIn(run.exit_code, (0, 2))
        vistas = []
        for carpeta, _d, nombres in os.walk(os.path.join(self.work, 'in_out')):
            for nombre in nombres:
                with open(os.path.join(carpeta, nombre), 'rb') as fh:
                    if self.CLAVE.encode() in fh.read():
                        vistas.append(nombre)
        self.assertEqual(vistas, [])


class TestDondeSigueLaSalida(_Corrida):
    """block.paged > última línea con texto = la salida no siguió tras la última marca (lo usa el estado de la fuente)."""

    def test_cortada_o_no(self):
        p, corta, casos = [SW + '#'], IOS[:6], []   # casos: (líneas, si está cortada)
        for m, borra in itertools.product((' --More-- ', '--More--', '<--- More --->'), BORRADOS.values()):
            casos += [(corta + [borra(m) + IOS[6]] + IOS[7:] + p, False), (IOS + [borra(m)] + p, False), (corta + [borra(m) + p[0]], True)]
        for m in (' --More-- ', '<--- More --->'):
            casos.append((corta + [m] + IOS[6:] + p, False))
            for cola in ([m], [m, ''], [m, '', ''], [m + 'q'], [m + '^C'], [m + 'q', ''], [m, MENSAJES[0]], [m, '', MENSAJES[1], ''],
                         [m, '#### HERRAMIENTA [2026-12-03T00:23:57.720Z UTC equipo local] FIN']):
                casos.append((corta + cola + p, True))
            casos.append((corta + [m + p[0]], True))
        vistos, original = {}, N.FileProcessor._close_block

        def cierra(proc, *a, **k):
            if proc.block is not None and proc.block.cmd:
                vistos.setdefault(proc.info.name, proc.block.paged > proc.block.line_end)
            return original(proc, *a, **k)
        N.FileProcessor._close_block = cierra
        try:
            self.corrida(dict(('%d.txt' % i, [SW + '#show running-config'] + c[0]) for i, c in enumerate(casos)))
        finally:
            N.FileProcessor._close_block = original
        for i, (lineas, cortada) in enumerate(casos):
            self.assertEqual(vistos['%d.txt' % i], cortada, lineas[-4:])

    def test_less_en_edgeos(self):
        host = 'admin@lab-er-01:~$ '
        rutas = ['S    *> 10.20.0.0/16 [1/0] via 10.10.0.254, eth0', 'C    *> 10.10.0.0/24 is directly connected, eth0']
        run = self.corrida({'a.txt': [host + 'show ip route', ':' + rutas[0], ':', rutas[1], host]})
        self.assertEqual(sorted(r['prefix'] for r in run.tables['routes']), ['10.10.0.0', '10.20.0.0'])
        self.assertEqual(run.files[0].pager_removed, 2)

    def test_less_sin_prompt(self):
        """':' es de less entre líneas de configuración de EdgeOS; en un script de RouterOS es parte del comando."""
        edge = ["set system host-name 'lab-er-01'", "set interfaces ethernet eth0 address '10.10.0.1/24'",
                "set service ssh port '22'", "set system ntp server 192.0.2.5", "set service telnet port '23'"]
        ros = [':local a 1', ':set contador 5', ':set system 6', ':set service 7', ':set clave Kw9planta7',
               '/ip address add address=10.0.0.1/24 interface=ether1']
        casos = {'limpia': edge, 'ros': ros, 'otra': edge + [':put hola']}
        for i in range(1, len(edge)):
            casos[str(i)] = edge[:i] + [':' + edge[i]] + edge[i + 1:]
        run = self.corrida(dict((n + '.txt', x) for n, x in casos.items()))
        self.assertIn(run.exit_code, (0, 2))
        for f in run.files:
            self.assertEqual(f.pager_removed, int(f.name not in ('limpia.txt', 'ros.txt', 'otra.txt')), f.name)
        self.assertEqual([len(f.devices) for f in run.files if f.name == 'ros.txt'], [0])
        filas = dict((d['source_files'], d['platform']) for d in run.tables['devices'] if 'source_files' in d)
        self.assertNotIn('ros.txt', filas)


class TestPromptSinNombre(_Corrida):
    FTD = ['> show network', '===============[ System Information ]===============', 'Hostname                  : lab-ftd-01', '>']
    WLC = ['(Cisco Controller) >show sysinfo', '', "Manufacturer's Name.............................. Cisco Systems Inc.",
           'Product Name..................................... Cisco Controller',
           'Product Version.................................. 8.5.171.0',
           'System Name...................................... lab-wlc-01', '(Cisco Controller) >show time', '(Cisco Controller) >']
    OTROS = {
        SW: captura(('show running-config', IOS)),
        FW: captura(('show version', ['Cisco Adaptive Security Appliance Software Version 9.16(4)']), host=FW),
        'lab-er-01': ['admin@lab-er-01:~$ show version', 'Version:      v2.0.9', 'admin@lab-er-01:~$'],
        'lab-ros-01': ['[admin@lab-ros-01] > /system identity print', '  name: lab-ros-01', '[admin@lab-ros-01] >'],
        'lab-hios-01': ['(lab-hios-01) >show version', 'x', '(lab-hios-01) >'],
    }

    ACP = ['> show access-control-config', '==================[ ACP-1 ]===================', 'Default Action            : Block',
           '---------------[ Rule: r1 ]---------------', '    Action                : Allow', '    Source Networks       : any', '    Rule Hits             : 0',
           '===============[ Advanced Settings ]===============', 'General Settings', '>']
    MANAGERS = ['> show managers', 'Type                      : Manager', 'Host                      : 10.0.0.5', '>']
    LINA = ['firepower# show running-config', ': Saved', 'NGFW Version 7.2.5', '!', 'hostname firepower', '!',
            'interface Ethernet1/1', ' nameif outside', ' ip address 192.0.2.1 255.255.255.0', '!', ': end', 'firepower#']
    LINA_VERSION = ['firepower# show version', '-------------------[ firepower ]--------------------',
                    'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.2.5 (Build 208)', 'firepower#']

    def revisa(self, casos):
        """casos: [(líneas, {equipo: sus comandos})]; 'sin nombre' es el equipo que ningún prompt ni salida nombra."""
        run = self.corrida(dict(('%03d.txt' % i, c[0]) for i, c in enumerate(casos)))
        vistos = {}
        for r in run.tables['commands']:
            nombre = 'sin nombre' if r['device_id'].startswith('unknown-') else r['device_id']
            vistos.setdefault(int(r['source_ref'][:3] if 'source_ref' in r else r['file'][:3]), {}).setdefault(nombre, []).append(r['command'])
        for i, (lineas, equipos) in enumerate(casos):
            self.assertEqual(vistos.get(i), equipos, lineas)
        return run

    @staticmethod
    def ftd(nombre):
        return [x.replace('lab-ftd-01', nombre) for x in TestPromptSinNombre.FTD]

    def test_abre_equipo_nuevo(self):
        red, info = ['show network'], ['show sysinfo', 'show time']
        casos = [(self.FTD + self.WLC, {'lab-ftd-01': red, 'lab-wlc-01': info}), (self.WLC + self.FTD, {'lab-ftd-01': red, 'lab-wlc-01': info})]
        suyos = {SW: 'show running-config', FW: 'show version', 'lab-er-01': 'show version', 'lab-ros-01': '/system identity print',
                 'lab-hios-01': 'show version'}
        for (nombre, otro), (nuevo, lineas, cmds) in itertools.product(
                self.OTROS.items(), (('lab-ftd-01', self.FTD, red), ('lab-wlc-01', self.WLC, info))):
            # antes, con y sin el prompt vacío del final, y después
            casos += [(x, {nombre: [suyos[nombre]], nuevo: cmds}) for x in (otro + lineas, otro[:-1] + lineas, lineas + otro)]
        self.revisa(casos)

    # Un equipo de cada plataforma, con su configuración o su tabla y una dirección que no tiene nadie más
    EQUIPOS = {
        'lab-ios': ['lab-ios#show running-config', 'version 15.2', 'hostname lab-ios', 'interface Vlan1', ' ip address 10.0.1.1 255.255.255.0',
                    'line vty 0 4', ' transport input telnet', 'end'],
        'lab-ios-rutas': ['lab-ios-rutas#show ip route', 'Codes: C - connected, S - static', '',
                          'C        10.0.2.0/24 is directly connected, Vlan2'],
        'lab-ios-ip': ['lab-ios-ip#show ip interface brief', 'Interface              IP-Address      OK? Method Status                Protocol',
                       'Vlan3                  10.0.3.1        YES NVRAM  up                    up'],
        'lab-nx': ['lab-nx# show running-config', 'version 9.3(8)', 'hostname lab-nx', 'interface Vlan4', '  ip address 10.0.4.1/24'],
        'lab-asa': ['lab-asa# show running-config', ': Saved', 'ASA Version 9.16(4)', 'hostname lab-asa', 'interface GigabitEthernet0/0',
                    ' nameif dentro', ' security-level 100', ' ip address 10.0.5.1 255.255.255.0'],
        'lab-er': ['admin@lab-er:~$ show configuration commands', "set system host-name 'lab-er'", "set interfaces ethernet eth0 address '10.0.6.1/24'"],
        'lab-ros': ['[admin@lab-ros] > /ip address print', ' #   ADDRESS            NETWORK         INTERFACE',
                    ' 0   10.0.7.1/24        10.0.7.0        ether1'],
        'lab-pf': ['[2.7.0-RELEASE][admin@lab-pf]/root: ifconfig em0', 'em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500',
                   '\tinet 10.0.8.1 netmask 0xffffff00 broadcast 10.0.8.255'],
        'lab-hios': ['(lab-hios) #show version', 'x'],
        'lab-ftd': ['> show running-config', ': Saved', 'NGFW Version 7.2.5', 'hostname lab-ftd', 'interface Ethernet1/1', ' nameif outside',
                    ' security-level 0', ' ip address 10.0.9.1 255.255.255.0', '>'],
        'ftd rutas': ['> show route', 'C        10.0.10.0 255.255.255.0 is directly connected, outside', '>'],
        'ftd ip': ['> show interface ip brief', 'Interface                  IP-Address      OK? Method Status                Protocol',
                   'Ethernet1/1                10.0.11.1       YES unset  up                    up', '>'],
        'ftd failover': ['> show failover', 'Failover On', 'Failover unit Primary', '>'],
    }

    def test_todos_los_pares(self):
        """Cada plataforma pegada tras cada otra, en los dos órdenes, con el prompt vacío en medio y sin él."""
        def prompt(nombre):
            return self.EQUIPOS[nombre][0].split('show')[0].split('/ip')[0].split('ifconfig')[0].rstrip()
        casos, quien, solos = [], [], {}
        for a, b in itertools.permutations(self.EQUIPOS, 2):
            if a.startswith(('ftd', 'lab-ftd')) and b.startswith(('ftd', 'lab-ftd')):
                continue   # con el mismo prompt sin nombre y sin decirlo, no se distinguen
            for medio in ([], [prompt(a)]):
                casos.append(self.EQUIPOS[a] + medio + self.EQUIPOS[b])
                quien.append((a, b))
        solos = list(self.EQUIPOS)
        # cada caso con sus propios nombres: las tablas unen lo que dicen varios archivos de un mismo equipo
        run = self.corrida(dict(('%03d.txt' % i, [y.replace('lab-', 'c%d-' % i) for y in x]) for i, x in enumerate(casos)), 'pares')
        uno = self.corrida(dict(('%s.txt' % n.replace(' ', '_'), self.EQUIPOS[n]) for n in solos), 'solos')

        def datos(corrida, archivo, propio='lab-'):
            """{equipo: qué se supo de él por ese archivo}, sin el archivo ni la línea"""
            out = {}
            for t in ('interfaces', 'routes', 'commands'):
                for r in corrida.tables[t]:
                    ref = r.get('source_ref') or r.get('file') or ''
                    if ref.startswith(archivo):
                        nombre = '' if r['device_id'].startswith('unknown-') else r['device_id'].replace(propio, 'lab-')
                        out.setdefault(nombre, set()).add((t,) + tuple(str(r.get(k)) for k in ('interface', 'ipv4', 'prefix', 'command', 'records')))
            return out
        for i, (a, b) in enumerate(quien):
            esperado = datos(uno, a.replace(' ', '_') + '.txt')
            for nombre, filas in datos(uno, b.replace(' ', '_') + '.txt').items():
                esperado.setdefault(nombre, set()).update(filas)
            visto = datos(run, '%03d.txt' % i, 'c%d-' % i)
            for filas in visto.values():
                filas -= set(f for f in filas if f[0] == 'commands' and f[4] == '')
            self.assertEqual(visto, esperado, casos[i])

    def test_guion_sin_prompt_es_un_solo_equipo(self):
        """El nombre del archivo o de la configuración ya está fijado: ni otro nombre en una salida ni 'exit' lo parten."""
        sin = lambda *bloques: [x[2:] if x.startswith('> ') else x for b in bloques for x in b if x != '>']
        version = ['> show version', '-------------------[ otro-nombre ]--------------------',
                   'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.2.5 (Build 208)', 'UUID                      : 1']
        archivos = {'lab-ftd-51.txt': sin(version, self.FTD, self.ACP), 'lab-ftd-52.txt': sin(version, self.FTD, ['exit'], self.ACP),
                    'lab-ftd-53.txt': sin(self.FTD, version, self.EQUIPOS['lab-ftd'][:3] + self.EQUIPOS['lab-ftd'][4:])}
        run = self.corrida(archivos)
        for f in run.files:
            self.assertEqual((f.status, f.devices), ('parsed', {f.name[:-4]}), f.message)

    VERSION = ['> show version', '-------------------[ lab-ftd-01 ]--------------------',
               'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.2.5 (Build 208)', 'UUID                      : 1', '>']

    def configuracion(self, nombre):
        return [x.replace('lab-ftd', nombre) if 'hostname' in x else x for x in self.EQUIPOS['lab-ftd'][:-1]] + [': end', '>']

    def test_hostname_de_la_configuracion_en_un_par_ha(self):
        """El FTD de reserva puede traer el 'hostname' del activo: es un equipo, con el nombre del CLISH, y se avisa. En todos los
        órdenes; con el archivo del activo en la misma corrida, a él no se le carga nada."""
        bloques = {'V': self.VERSION, 'N': self.FTD, 'C': self.configuracion('lab-ftd-09'), 'A': self.ACP}
        cmds = {'V': 'show version', 'N': 'show network', 'C': 'show running-config', 'A': 'show access-control-config'}
        for n, orden in enumerate(''.join(o) for k in (2, 3, 4) for o in itertools.permutations('VNCA', k)
                                  if 'C' in o and ('V' in o or 'N' in o)):
            espera = [x for b in orden for x in bloques[b]]
            activo = [x.replace('lab-ftd-01', 'lab-ftd-09') for x in espera]
            run = self.corrida({'a.txt': activo, 'b.txt': espera}, 'ha%d' % n)
            for f, nombre in zip(sorted(run.files, key=lambda f: f.name), ('lab-ftd-09', 'lab-ftd-01')):
                self.assertEqual(f.devices, {nombre}, orden)
                self.assertEqual([r['command'] for r in run.tables['commands'] if r['device_id'] == nombre], [cmds[b] for b in orden])
                self.assertEqual('hostname lab-ftd-09 and the device calls itself lab-ftd-01' in f.message, f.name == 'b.txt', orden)
            self.assertEqual(run.exit_code, 2, orden)
            self.assertEqual([d['hostname'] for d in run.tables['devices']], ['lab-ftd-01', 'lab-ftd-09'], orden)

    def test_dos_ftd_de_verdad(self):
        """Dos nombres del CLISH, un 'exit', un inicio de sesión u otro prompt en medio sí los separan."""
        uno, otro = self.VERSION + self.configuracion('lab-ftd-01'), self.configuracion('lab-ftd-02') + self.ftd('lab-ftd-02')
        rc = 'show running-config'
        dos = {'lab-ftd-01': ['show version', rc], 'lab-ftd-02': [rc, 'show network']}
        ingreso = ['login as: admin', "admin@192.0.2.7's password:", 'Copyright 2004-2022, Cisco and/or its affiliates. All rights reserved.', '']
        medio = [([x], dos) for x in ingreso[:3]] + [(ingreso, dos), (['> exit'], {'lab-ftd-01': ['show version', rc, 'exit'],
                                                                                'lab-ftd-02': [rc, 'show network']}),
                                                     (self.OTROS[SW], dict(dos, **{SW: [rc]}))]
        casos = [(uno + m + otro, d) for m, d in medio]
        casos.append((uno + self.ftd('lab-ftd-02') + self.configuracion('lab-ftd-02'), {'lab-ftd-01': ['show version', rc], 'lab-ftd-02': ['show network', rc]}))
        # la configuración antes que el nombre, con el ingreso o el 'exit' en medio
        casos += [(self.configuracion('lab-ftd-01') + ingreso + self.ftd('lab-ftd-02'), {'lab-ftd-01': [rc], 'lab-ftd-02': ['show network']}),
                  (self.configuracion('lab-ftd-01') + ['> exit'] + self.ftd('lab-ftd-02'), {'lab-ftd-01': [rc, 'exit'], 'lab-ftd-02': ['show network']}),
                  # sin ningún nombre del CLISH, dos configuraciones distintas son dos equipos
                  (self.configuracion('lab-ftd-01') + self.configuracion('lab-ftd-02'), {'lab-ftd-01': [rc], 'lab-ftd-02': [rc]})]
        self.revisa(casos)
        # pegados sin nada en medio: la configuración del segundo queda en el primero, y se avisa con los dos nombres
        f = self.corrida({'a.txt': uno + otro}, 'pegados').files[0]
        self.assertEqual(f.devices, {'lab-ftd-01', 'lab-ftd-02'})
        self.assertIn('changed from lab-ftd-01 to lab-ftd-02', f.message)

    def test_aviso_si_el_nombre_cambia(self):
        """Lo que un segundo FTD respondió antes de decir su nombre queda en el primero: se avisa con los dos nombres."""
        otro = self.ftd('lab-ftd-02')
        for i, (lineas, avisa) in enumerate([(self.FTD + self.ACP + otro, True), (self.FTD + self.ACP + self.configuracion('lab-ftd-02') + otro, True), (self.FTD + otro, False),
                                             (self.FTD + self.ACP + ['> exit'] + otro, False), (self.FTD + self.ACP + self.FTD, False)]):
            run = self.corrida({'a.txt': lineas}, 'n%d' % i)
            f = run.files[0]
            self.assertEqual(run.exit_code, 2 if avisa else 0, lineas)
            self.assertEqual(any('changed from' in x for x in run.logs), avisa, lineas)
            self.assertEqual('changed from lab-ftd-01 to lab-ftd-02' in f.message, avisa, lineas)
            self.assertEqual(f.devices, {'lab-ftd-01'} | ({'lab-ftd-02'} if i < 4 else set()))

    def test_sin_nombre_entre_dos_equipos(self):
        """No se lleva nada del siguiente ni le pone su plataforma, tenga o no el mismo nombre que el anterior."""
        otro_sw = [x.replace(SW, 'lab-sw-02') for x in self.OTROS[SW]]
        wlc = self.WLC[-2:]
        casos = []
        for lineas, cmd in ((self.ACP, 'show access-control-config'), (self.MANAGERS, 'show managers'), (wlc, 'show time')):
            for fin in ([],) if lineas is wlc else ([], ['> exit']):
                suyos = [cmd] + [x[2:] for x in fin]
                casos.append((self.OTROS[SW] + lineas + fin + otro_sw,
                              {SW: ['show running-config'], 'sin nombre': suyos, 'lab-sw-02': ['show running-config']}))
                casos.append((self.OTROS[SW] + lineas + fin + self.OTROS[SW], {SW: ['show running-config'] * 2, 'sin nombre': suyos}))
                casos.append((lineas + fin + otro_sw, {'sin nombre': suyos, 'lab-sw-02': ['show running-config']}))
        casos.append((wlc + self.OTROS['lab-hios-01'], {'sin nombre': ['show time'], 'lab-hios-01': ['show version']}))
        run = self.revisa(casos)
        for d in run.tables['devices']:
            if d['device_id'] in (SW, 'lab-sw-02'):
                self.assertIn('ios', str(d))
                self.assertNotIn('cisco_ftd', str(d))

    def test_el_mismo_ftd_por_lina(self):
        """Del CLISH a lina o al shell, y de vuelta: un solo equipo, con el nombre del prompt que sí lo trae."""
        rc, acp, lina = 'show running-config', 'show access-control-config', 'system support diagnostic-cli'
        casos = [(self.ACP[:-1] + ['> ' + lina] + self.LINA[:-1] + ['firepower# exit'] + self.MANAGERS,
                  {'firepower': [acp, lina, rc, 'exit', 'show managers']}),
                 (self.ACP[:-1] + ['> expert', 'admin@firepower:~$ exit', 'logout'] + self.MANAGERS, {'firepower': [acp, 'expert', 'exit', 'show managers']})]
        for antes, cmd in ((self.LINA, rc), (self.LINA_VERSION, 'show version')):
            casos.append((antes + ['> show interface', 'x', '>'], {'firepower': [cmd, 'show interface']}))
            for sigue, otro in ((self.ACP, acp), (self.MANAGERS, 'show managers'), (self.ftd('firepower'), 'show network'),
                                (self.FTD, 'show network')):   # 'firepower' es el nombre de fábrica: no contradice al otro
                casos += [(antes + sigue, {'firepower': [cmd, otro]}), (antes[:-1] + sigue, {'firepower': [cmd, otro]}),
                          (antes[:-1] + ['firepower# exit'] + sigue, {'firepower': [cmd, 'exit', otro]})]
        self.revisa(casos)

    def test_dos_seguidos(self):
        """Dos equipos con el mismo prompt sin nombre: los separa el nombre que cada uno da, o el 'exit' del primero."""
        version = ['> show version', '-------------------[ lab-ftd-02 ]--------------------', 'UUID                      : 1', '>']
        wlc2 = [x.replace('lab-wlc-01', 'lab-wlc-02') for x in self.WLC]
        red, acp = 'show network', 'show access-control-config'
        casos = [(self.FTD + self.ftd('lab-ftd-02') + self.ACP, {'lab-ftd-01': [red], 'lab-ftd-02': [red, acp]}),
                 (self.FTD + version, {'lab-ftd-01': [red], 'lab-ftd-02': ['show version']}),
                 (self.FTD + self.ftd('lab-ftd-02') + self.FTD, {'lab-ftd-01': [red, red], 'lab-ftd-02': [red]}),
                 (self.FTD + ['> exit'] + self.ACP + self.ftd('lab-ftd-02'), {'lab-ftd-01': [red, 'exit'], 'lab-ftd-02': [acp, red]}),
                 (self.FTD + ['> exit'] + self.ACP, {'lab-ftd-01': [red, 'exit'], 'sin nombre': [acp]}),
                 (self.FTD + self.ftd('lab-ftd-01.planta.local') + self.ACP, {'lab-ftd-01': [red, red, acp]}),   # es el mismo
                 (self.WLC + wlc2, {'lab-wlc-01': ['show sysinfo', 'show time'], 'lab-wlc-02': ['show sysinfo', 'show time']})]
        self.revisa(casos)

    def test_comandos_de_arranque(self):
        """Cada uno, solo, abre el equipo: sin nada detrás que lo abriera por él."""
        casos = []
        for spec in N.CLISH_START:
            partes = [w.split(':') for w in spec.split()]
            for cmd in (' '.join(w for w, _n in partes), ' '.join(w[:int(n)] for w, n in partes)):
                casos.append((self.OTROS[SW] + ['> ' + cmd, 'x', '>'], {SW: ['show running-config'], 'sin nombre': [cmd]}))
        self.assertEqual(len(casos), 8)
        self.revisa(casos)

    def test_lo_que_no_lo_abre(self):
        version = ['Cisco IOS Software', 'otra']
        casos = [(captura(('show version', version[:1] + [ln] + version[1:])), {SW: ['show version']})
                 for ln in ('>', '> texto de un aviso', '> show algo sin lector', '> system support x', '>show')]
        # tras 'exit' la sesión ya se cerró: basta un comando conocido, pero no un texto cualquiera
        cerrada = self.OTROS[SW][:-1] + [SW + '#exit']
        casos += [(cerrada + ['> show algo', 'x'], {SW: ['show running-config', 'exit'], 'sin nombre': ['show algo']}),
                  (cerrada + ['> texto de un aviso', 'x'], {SW: ['show running-config', 'exit']})]
        self.revisa(casos)


if __name__ == '__main__':
    unittest.main()
