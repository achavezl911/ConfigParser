# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-05): tipo de cada credencial (D-26, D-106), fórmulas en los CSV (D-150), nombres seguros,
sin repetir y con seudónimo (D-151, D-152), y paquete que nunca queda a medias (D-153). Solo muestras sintéticas.

El cifrado no se ejecuta: lo sustituye una función que deja un archivo o se interrumpe."""

import contextlib
import io
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

from tests.netcap.test_v150 import N, _Corrida
from motor import marca as MA
from motor import orquestador as O
from motor import previa as PR

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REGLAS = sys.modules['netcap.redaccion.reglas']
CONTEXTO = sys.modules['netcap.redaccion.contexto']
CRUDO = sys.modules['netcap.redaccion.crudo']
EVENTOS = sys.modules['netcap.verificaciones.eventos']
EXPORTADOR = sys.modules['netcap.salidas.exportador']
PIPELINE = sys.modules['netcap.pipeline']
CLI = sys.modules['netcap.cli']
COMPARACION = sys.modules['netcap.comparacion']
CONSTANTES = sys.modules['netcap.constantes']
SEUDO = sys.modules['netcap.seudonimizacion']
UTIL = sys.modules['netcap.util']

NXOS = ['Cisco Nexus Operating System (NX-OS) Software', '  NXOS: version 9.3(9)', '  cisco Nexus9000 C93180YC-EX chassis',
        '  Device name: sw1']
IOS = ['Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E5, RELEASE SOFTWARE (fc1)', '',
       'sw1 uptime is 5 weeks, 2 days']


def captura(version, config, host='sw1'):
    p = host + '#'
    return ([p + 'show version'] + [ln.replace('sw1', host) for ln in version] + [p + 'show running-config', ''] +
            ['hostname ' + host] + config + ['end', p])


def nxos(*usuarios):
    return captura(NXOS, ['version 9.3(9) Bios:version 05.45'] + list(usuarios) + ['line vty', ''])


# =============================================================================
# D-26 y D-106: qué hash es, y qué no es un hash
# =============================================================================

class TestTipoDeHash(unittest.TestCase):

    def test_el_prefijo_manda_sobre_el_5(self):
        """'password 5' va delante de cualquier hash (NX-OS): solo $1$, o lo que no se reconoce, es MD5."""
        for prefijo in REGLAS.HASH_PREFIXES:
            valor = prefijo + 'abc$defghijk'
            with self.subTest(prefijo=prefijo):
                self.assertEqual(REGLAS.storage_type('5', valor, 'x'), REGLAS.storage_type(None, valor, 'x'))
                self.assertNotIn(REGLAS.storage_type('5', valor, 'x'), CONSTANTES.WEAK_CREDENTIAL_STORAGE)
        self.assertEqual(REGLAS.storage_type('5', '$5$ab$cd', 'x'), 'sha256')
        self.assertEqual(REGLAS.storage_type('5', '$8$ab$cd', 'x'), 'type_8')
        self.assertEqual(REGLAS.storage_type('5', '$9$ab$cd', 'x'), 'type_9')
        self.assertEqual(REGLAS.storage_type('5', '$1$ab$cd', 'x'), 'type_5')
        self.assertEqual(REGLAS.storage_type('5', 'abcdef', 'x'), 'type_5')

    def test_con_otro_tipo_manda_el_numero(self):
        """En 'password 0 $5$x' el texto es la contraseña, aunque empiece como un hash."""
        for t, prefijo in itertools.product('046789', REGLAS.HASH_PREFIXES):
            self.assertEqual(REGLAS.storage_type(t, prefijo + 'abc', 'x'), 'type_' + t)


class TestUsuarioSinContrasena(_Corrida):

    REGLA = next(r for r in REGLAS.REDACTION_RULES if r.rtype == 'user_password')
    SIGUE = REGLAS._STOP_USER.split('|')   # lo que puede ir tras la contraseña en la misma línea

    def test_el_signo_suelto_no_es_un_valor(self):
        for signo, sigue in itertools.product('!*', [''] + ['  %s x' % s for s in self.SIGUE]):
            linea = 'username poller password 5 %s%s' % (signo, sigue)
            self.assertIsNone(self.REGLA.regex.search(linea), linea)

    def test_todo_lo_demas_si(self):
        for signo in '!*':
            for linea, valor in (('password 5 %sab role x', signo + 'ab'), ('password 5 %s ab', signo + ' ab'),
                                 ('password 0 %s', signo), ('password 7 %s', signo), ('password %s', signo),
                                 ('secret %s', signo)):
                linea = 'username poller ' + linea % signo
                m = self.REGLA.regex.search(linea)
                self.assertTrue(m, linea)
                self.assertEqual(m.group('v'), valor, linea)

    def test_mg07(self):
        sha = 'username admin password 5 $5$KLMNOP$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO  role network-admin'
        md5 = 'username viejo password 5 $1$KLMN$abcdefghijklmnopqrstuv  role network-admin'
        for i, (usuarios, dice, secretos) in enumerate((
                ([sha, 'username poller password 5 !  role network-operator'], None, 1),
                ([sha, 'username poller password 5 *  role network-operator'], None, 1),
                ([md5, 'username poller password 5 !  role network-operator'], 'type_5=1 (user viejo)', 1),
                (['username poller password 5 !  role network-operator'], None, 0),
                ([sha], None, 1), ([md5], 'type_5=1 (user viejo)', 1))):
            with self.subTest(usuarios=usuarios):
                run = self.corrida({'a.txt': nxos(*usuarios)}, 'c%d' % i)
                textos = [f['description'] for f in run.findings if f['check'] == 'MG-07']
                self.assertEqual(len(textos), 1 if dice else 0, textos)
                self.assertTrue(not dice or dice in textos[0], textos)
                sec = [f['description'] for f in run.tables['finding_items'] if f['check'] == 'SEC-01']
                self.assertEqual([t.split(' ')[0] for t in sec], ['%d' % secretos] if secretos else [], sec)


# =============================================================================
# D-150: una celda no es una fórmula
# =============================================================================

NUMEROS = ('-5', '+5', '-5.25', '+.5', '-1e3', '-12.')
FORMULAS = [s + t for s in '=+-@' for t in ('', 'A1', 'HYPERLINK("http://192.0.2.9/x","ver")', 'LIBRE', '5 dBm', '5-3',
                                          ' uno', '1.2.3')]


class TestCeldas(_Corrida):

    def test_formula_y_numero(self):
        for celda in FORMULAS:
            self.assertEqual(EXPORTADOR.csv_protect(celda), "'" + celda)
        for celda in NUMEROS + ('', 'uplink', 'a=b', '10.0.0.1', "'", "'hola", '5-3'):
            self.assertEqual(EXPORTADOR.csv_protect(celda), celda)

    def test_ida_y_vuelta(self):
        """Lo leído es siempre lo escrito, también con apóstrofos propios; lo de un paquete anterior queda igual."""
        for pref, celda in itertools.product(('', "'", "''", ' '), FORMULAS + list(NUMEROS) + ['', 'uplink']):
            self.assertEqual(EXPORTADOR.csv_restore(EXPORTADOR.csv_protect(pref + celda)), pref + celda)
        for celda in FORMULAS + list(NUMEROS):
            self.assertEqual(EXPORTADOR.csv_restore(celda), celda)

    def test_paquete_y_comparacion(self):
        """De punta a punta: ninguna celda del CSV es fórmula, y --diff contra el propio paquete no ve cambios."""
        config = []
        for i, d in enumerate(FORMULAS[1:], 1):
            config += ['interface GigabitEthernet1/0/%d' % i, ' description ' + d]
        run = self.corrida({'a.txt': captura(IOS, config)})
        salida = run.opts.output
        crudas = COMPARACION._read_previous_tables(salida)
        for tabla, filas in crudas.items():
            for celda in itertools.chain.from_iterable(f.values() for f in filas):
                self.assertFalse(celda[:1] in tuple('=+-@') and not re.match(r'[+-]?[0-9.]+\Z', celda), (tabla, celda))
        leidas = [r['description'] for r in EXPORTADOR.Exporter.read_back(crudas)['interfaces'] if r['description']]
        self.assertEqual(sorted(leidas), sorted(r['description'] for r in run.tables['interfaces'] if r['description']))
        self.assertGreater(len(leidas), 20)
        for anterior in (salida, os.path.join(salida, 'export.zip')):
            otra = N.run_pipeline(N.Options(run.opts.inputs, tempfile.mkdtemp(dir=self.work), quiet=True, diff=anterior,
                                            run_time=N.SELFTEST_RUN_TIME))
            self.assertEqual([r['category'] for r in otra.tables['changes']], ['scope'])   # solo lo que no se compara (C-17)


# =============================================================================
# D-151 y D-152: nombres
# =============================================================================

IP = '10.110.0.77'
SECRETO = 'Clave9Secreta'
SEPARADAS = [IP.replace('.', s) for s in '._- '] + ['010.110.000.077']
ALREDEDOR = ('%s', '%s.txt', '%s.log.txt', 'sesion_%s.txt', 'sw-%s-2026.txt', '%s.2026.log', '%s.1.txt', '%s/a.txt',
             'planta sur/%s.txt', '2026-12-26_%s.txt', 'x%sy')


class TestNombres(unittest.TestCase):

    def setUp(self):
        self.pseudo = SEUDO.Pseudonymizer(b'k' * 32)
        self.token = self.pseudo.token(IP)

    def test_ninguna_ip(self):
        nombres = EXPORTADOR.SafeNames(self.pseudo)
        for ip, forma in itertools.product(SEPARADAS, ALREDEDOR):
            nombre = nombres.clean(forma % ip)
            self.assertNotRegex(nombre, r'0*10[._-]110[._-]0+[._-]0*77')
            self.assertIn(self.token, nombre, forma % ip)   # el mismo seudónimo que el contenido
            self.assertEqual(nombre, UTIL.safe_name(nombre))   # sigue siendo un nombre seguro
        self.assertEqual(nombres.clean('sw-10-110-0-77.bin'), 'sw-%s.bin' % self.token)
        publica = self.pseudo.token('203.0.113.9')
        self.assertEqual(nombres.clean('sw-203-0-113-9.bin'), 'sw-%s.bin' % publica)   # en el contenido sería una imagen

    def test_igual_que_el_contenido(self):
        for texto in ('planta/%s.txt' % IP, '255.255.255.0.txt', '0.0.0.0', 'sw1.txt', '2026-12-26.txt'):
            self.assertEqual(EXPORTADOR.SafeNames(self.pseudo).clean(texto), UTIL.safe_name(self.pseudo.apply(texto)))

    def test_sin_seudonimos_no_cambia(self):
        for ip, forma in itertools.product(SEPARADAS, ALREDEDOR):
            self.assertEqual(EXPORTADOR.SafeNames().clean(forma % ip), UTIL.safe_name(forma % ip))

    def test_secreto_antes_que_seudonimo(self):
        """Un secreto que contiene una IPv4 se tapa entero: con el seudónimo antes, dejaría de coincidir."""
        secreto = 'Clave%sfin' % IP
        nombres = EXPORTADOR.SafeNames(self.pseudo, lambda t, xml: t.replace(secreto, '<REDACTED:x>'))
        self.assertEqual(nombres.clean('sw_%s.txt' % secreto), UTIL.safe_name('sw_<REDACTED:x>.txt'))

    def test_no_se_repiten(self):
        """Todos los nombres que dan el mismo, y los que ya se llaman como el segundo; el orden de llegada no cuenta."""
        origen = ['Nave%s4%s' % (s, f) for s in ' _/#' for f in ('', '_2', '_3')] + ['nave 4', 'NAVE_4', 'Nave_4.']
        fijo = EXPORTADOR.SafeNames().assign('devices', origen)
        self.assertEqual(len(set(n.lower().rstrip('.') for n in fijo.values())), len(origen))
        for semilla in range(20):
            random.Random(semilla).shuffle(origen)
            self.assertEqual(EXPORTADOR.SafeNames().assign('devices', origen), fijo)
        self.assertEqual(dict(EXPORTADOR.SafeNames().assign('d', ['Nave_4', 'Nave 4'])),
                         {'Nave 4': 'Nave_4', 'Nave_4': 'Nave_4_2'})

    def test_tapados_iguales_no_se_pisan(self):
        nombres = EXPORTADOR.SafeNames(None, lambda t, xml: re.sub('clave[0-9]', '<REDACTED:x>', t))
        self.assertEqual(len(set(nombres.assign('d', ['a clave1.txt', 'a clave2.txt']).values())), 2)

    def test_cada_carpeta_por_su_lado(self):
        nombres = EXPORTADOR.SafeNames()
        self.assertEqual([nombres.unique(c, 'a b') for c in ('x', 'y', 'x')], ['a_b', 'a_b', 'a_b_2'])


class TestSeudonimo(unittest.TestCase):
    """La regla del contenido, que es la misma de los nombres."""

    PUBLICA = '203.0.113.9'
    VERSIONES = ('8.10.185.0', '10.5.4.3')
    # Lo que no es una dirección y hoy sale bien
    QUEDA = ('2026-12-26', '2026-12-26-10-30-15', '2026_12_26_10_30_15', '2026-12-26-10-30', '2026.12.26.10.30.15', '17.9.4',
             '15.2(7)E5', '16.09.04', '15.02.07.03.1', '1.3.6.1.4.1.9.1.2427', '1.3.6.1.4.1.9.9.10.1.1.4',
             '1.2.840.113549.1.1.11', '2.16.840.1.101.3.4.2.1', '00-1b-10-20-30-40', '00-11-22-33-44-55', '68-3456-01',
             '1a2b3c4d-0000-4111-8222-333344445555', 'fxos-k8-fp2k-npu.2.10.1.217.SPA', 'asa9-16-4-19-smp-k8.bin',
             '255-255-255-0', '0.0.0.0', '10-20', '1-2-3', 'v2.0.8-hotfix.1.5278088.200305.1641')

    def setUp(self):
        self.pseudo = SEUDO.Pseudonymizer(b'k' * 32)

    def visible(self, ip, texto):
        """La dirección, con cualquier separador y con ceros, a la vista en el texto."""
        a = ip.split('.')
        return re.search(r'(?<![0-9])0*%s([^0-9A-Za-z])0*%s(?:\1)0*%s(?:\1)0*%s(?![0-9])' % tuple(a), texto)

    def test_cada_separador_y_cada_vecino(self):
        """Pegada a otros números con el mismo separador, antes y después: se tapa y lleva su seudónimo de siempre."""
        for ip in (IP, '192.168.7.1', '172.20.1.2', self.PUBLICA, '198.51.100.250'):
            token = self.pseudo.token(ip)
            for sep, antes, despues, ceros in itertools.product(
                    '._-', ('', '4', '2026', '2026/12/26', '99/7', 'sw', '300'), ('', '5', '2026', '24', '443', '7/99'),
                    (False, True)):
                octetos = ['%03d' % int(o) if ceros else o for o in ip.split('.')]
                partes = [x for x in antes.split('/') if x] + octetos + [x for x in despues.split('/') if x]
                texto = 'a %s b' % sep.join(partes)
                fuera = self.pseudo.apply(texto)
                self.assertIn(token, fuera, texto)
                self.assertIsNone(self.visible(ip, fuera), (texto, fuera))

    def test_dos_juntas(self):
        for sep in '._-':
            texto = sep.join((IP + '.' + self.PUBLICA).split('.'))
            self.assertEqual(self.pseudo.apply(texto), sep.join((self.pseudo.token(IP), self.pseudo.token(self.PUBLICA))))
        self.assertEqual(self.pseudo.apply(IP + '-' + self.PUBLICA.replace('.', '-')),
                         self.pseudo.token(IP) + '-' + self.pseudo.token(self.PUBLICA))

    def test_lo_que_no_es_direccion_queda(self):
        for texto in self.QUEDA:
            for forma in ('%s', 'x %s y', 'Version....: %s', '%s,'):
                self.assertEqual(self.pseudo.apply(forma % texto), forma % texto)

    def test_forma_normal_sin_cambio(self):
        """Lo que ya se tapaba, igual que antes: una vez por dirección, con su seudónimo."""
        for ip in (IP, self.PUBLICA, '8.10.185.0', '239.1.1.1', '0.0.0.5'):
            for forma in ('%s', '%s/24', '(%s)', 'x%s', '%s:443', '%s.', 'host %s mask 255.255.255.0'):
                self.assertEqual(self.pseudo.apply(forma % ip), forma % self.pseudo.token(ip))

    def test_lo_que_la_captura_ya_dice(self):
        """Una dirección del inventario se tapa también dentro de un OID, una MAC o una fecha; una versión del equipo no
        es una dirección, salvo que también esté en el inventario."""
        tablas = {'ip_inventory': [{'ip': self.PUBLICA}, {'ip': '10.12.0.5'}],
                  'devices': [{'sw_version': v} for v in self.VERSIONES + (self.PUBLICA, '', None)]}
        self.pseudo.learn(tablas)
        t = self.pseudo.token
        for texto, sale in (('1.3.6.1.2.1.4.20.1.1.' + self.PUBLICA, '1.3.6.1.2.1.4.20.1.1.' + t(self.PUBLICA)),
                            ('2026-10-12-0-5', '2026-' + t('10.12.0.5')),
                            ('4-203-0-113-9', '4-' + t(self.PUBLICA)),   # sin saberlo, van las dos lecturas
                            (self.PUBLICA, t(self.PUBLICA)), ('10.5.4.3.120', '10.5.4.3.120'),
                            ('10.5.4.4', t('10.5.4.4'))) + tuple((v, v) for v in self.VERSIONES):
            self.assertEqual(self.pseudo.apply(texto), sale)

    def test_nombre_con_espacios_en_el_contenido(self):
        nombre = 'visita 10 110 0 77.txt'
        self.pseudo.learn({}, [nombre, 'sw1'])
        self.assertEqual(self.pseudo.apply('File %s: 10 110 0 77' % nombre),
                         'File visita %s.txt: 10 110 0 77' % self.pseudo.token(IP))   # suelto son cuatro columnas

    def test_imagen_solo_en_el_contenido(self):
        texto = 'sw-203-0-113-9.bin'
        self.assertEqual(self.pseudo.apply(texto), texto)   # como asa9-16-4-19-smp-k8.bin
        tapado = 'sw-%s.bin' % self.pseudo.token(self.PUBLICA)
        self.assertEqual(self.pseudo.name(texto), tapado)
        self.pseudo.learn({}, [texto])   # el nombre de una captura, también donde el contenido lo cita
        self.assertEqual(self.pseudo.apply('File: ' + texto), 'File: ' + tapado)

    def test_serie_muy_larga(self):
        texto = '.'.join([IP, '2026'] * 3000)
        self.assertEqual(self.pseudo.apply(texto), '.'.join([self.pseudo.token(IP), '2026'] * 3000))

    def test_dos_veces_da_lo_mismo(self):
        """Un nombre con seudónimo se vuelve a pasar dentro del contenido: no cambia."""
        azar = random.Random(5)
        for _ in range(3000):
            texto = ''.join(azar.choice(('10', '192', '168', '1', '0', '77', '203', '2026', 'N', 'ab', ' ')) +
                            azar.choice('._-') for _ in range(azar.randint(4, 12)))
            una = self.pseudo.apply(texto)
            self.assertEqual(self.pseudo.apply(una), una, texto)


class TestClaveConCampos(unittest.TestCase):
    """'comment=clave de wifi bomba=V type=ether': V es parte de la contraseña; lo que sigue son los campos del equipo."""

    VALORES = ('Tz8mPw4kRa', 'norte', 'NORTE', 'Colmena2031', '48213975')
    TEXTOS = ('clave de wifi bomba=%s', 'clave bomba=%s', 'password bomba=%s', 'la llave a=1 bomba=%s', 'PSK de planta x=%s y=2',
              'Contraseña nueva: bomba=%s', 'clave=1 bomba=%s')
    LINEAS = ((' 0  R ', 'comment', ('name=ether5', 'default-name=ether5', 'type=ether', 'mtu=1500', 'disabled=no',
                                     'address=10.9.9.1/24')),
              ('date=2026-12-04 ', 'msg', ('srcip=10.9.9.8', 'dstport=502', 'action=accept')))

    def modos(self, linea):
        cuenta = mock.Mock(seen={}, raw_candidates_redacted=0)
        tabla = linea
        for a, b, _t in sorted(CONTEXTO.valores(linea, False, libre='table'), reverse=True):
            tabla = tabla[:a] + '*' * (b - a) + tabla[b:]
        return {'cruda': N.raw_candidate_redact(cuenta, linea), 'con lector': N.tapar_con_lector(linea)[0], 'tabla': tabla,
                'configuracion': CONTEXTO.tapar(linea, True)[0]}

    def test_se_tapa_y_los_campos_quedan(self):
        """Al principio, en medio y al final, con y sin comillas, con la clave fuerte y con la débil."""
        for (antes, campo, otros), texto, v, cita in itertools.product(self.LINEAS, self.TEXTOS, self.VALORES, ('', '"')):
            for i in (0, 2, len(otros)):
                linea = antes + ' '.join(otros[:i] + ('%s=%s%s%s' % (campo, cita, texto % v, cita),) + otros[i:])
                for modo, sale in self.modos(linea).items():
                    self.assertNotIn(v, sale, (modo, linea))
                    for otro in otros if (modo, campo) != ('configuracion', 'msg') else ():   # una bitácora no lo es
                        self.assertIn(' ' + otro, sale, (modo, linea))

    def test_sin_palabra_que_lo_anuncie_no_se_toca(self):
        for linea in (' 0  R comment=enlace WAN bomba=Tz8mPw4kRa type=ether', ' 0 comment="la llave" bomba=norte type=ether',
                      ' 0 comment=llave del rack type=ether bomba=norte', ' 0 authentication-types=wpa2-psk bomba=norte',
                      ' 0 comment=clave de wifi peer=10.9.9.7 bomba=norte', ' 0 comment=clave de wifi type=ether a=12'):
            for modo, sale in self.modos(linea).items():
                for x in ('type=ether', 'bomba=Tz8mPw4kRa', 'bomba=norte', 'a=12'):
                    if x in linea:
                        self.assertIn(x, sale, (modo, linea))

    def test_los_campos_de_las_muestras_estan_en_la_lista(self):
        """Un campo que falte se taparía tras una palabra como 'llave' en un comentario."""
        carpeta = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'samples', 'inputs')
        vistos = set()
        for nombre in os.listdir(carpeta):
            if 'routeros' in nombre:
                with open(os.path.join(carpeta, nombre), encoding='utf-8', errors='replace') as fh:
                    for linea in fh:
                        vistos.update(m.group('c') for m in CONTEXTO.CAMPO_RE.finditer(linea) if m.group('c'))
        self.assertGreater(len(vistos), 30)
        self.assertEqual(sorted(x for x in vistos if x not in CONTEXTO.CAMPOS_CONOCIDOS and not CONTEXTO.es_clave(x)), [])


class TestOrdenComentada(unittest.TestCase):
    """'!snmp-server host 10.0.0.5 version 2c X' se tapa como la misma línea sin comentar."""

    ORDENES = {   # (familia, encabezado): órdenes que sin comentar se tapan
        ('cisco', ''): (
            'snmp-server host 10.0.0.5 version 2c {v}', 'snmp-server host 10.0.0.5 {v}', 'snmp-server host 10.0.0.5 vrf M traps {v} bgp',
            'snmp-server host inside 10.0.0.5 community {v}', 'snmp-server community {v} RO', 'username u privilege 15 secret {v}',
            'username u password 0 {v}', 'enable secret {v}', 'enable password level 15 {v}', 'tacacs-server host 10.0.0.6 key {v}',
            'radius-server host 10.0.0.7 auth-port 1812 key {v}', 'radius-common-pw {v}', 'key-string {v}', 'passwd {v}',
            'neighbor 10.0.0.9 password {v}', 'standby 1 authentication {v}', 'ip nhrp authentication {v}',
            'ldap-login-password {v}', 'set psksecret {v}', 'set password {v}', 'set snmp community {v} authorization read-only',
            'set system radius-server 10.0.0.7 secret {v}'),
        ('cisco', 'tacacs server T'): (' key {v}',),
        ('cisco', 'line vty 0 4'): (' password {v}',),
        ('cisco', 'interface Vlan5'): (' authentication text {v}', '    authentication {v}'),
        ('cisco', 'hsrp 5'): ('  authentication {v}',),
        ('edgeos', ''): ('set service snmp community {v}', 'set interfaces wireguard wg0 private-key {v}'),
        ('routeros', ''): ('/snmp community add name={v} addresses=10.0.0.0/8', '/ppp secret add name=u password={v}'),
        ('hios', ''): ('snmp community ro {v}', 'users password admin {v}', 'config mgmtuser add juan {v} read-write')}
    MARCAS = ('!', '! ', '#', '# ', '//', '// ', '!!', '!no ', ' ! ', '!--- ', '! OLD: ', '! ! ', '; ', ';', '!* ', '/* ', '-- ',
              'rem ', '! quitar en junio: ', '! sw1(config)#')

    def salida(self, familia, lineas):
        red = N.Redactor()
        red.start_block(familia, '/export' if familia == 'routeros' else 'show running-config')
        return [red.process(x, n) for n, x in enumerate(lineas, 1)][-1], red

    def test_como_sin_comentar(self):
        """Cada marca, con lo que lleve detrás; bajo una sección abierta y bajo una que también está comentada."""
        for (familia, arriba), ordenes in self.ORDENES.items():
            for orden, v, cola in itertools.product(ordenes, ('Tz8mPw4kRa', 'CLAVE', 'norteq'), ('', ' <-- nota', ' *** viejo ***')):
                orden = orden.replace('{v}', v) + cola
                if not cola:
                    self.assertNotIn(v, self.salida(familia, [arriba, orden])[0], orden)
                for marca in self.MARCAS:
                    for antes in ([arriba], [marca.replace('no ', '') + arriba]) if arriba and marca[-1] in ' !#/;' else ([],):
                        if arriba and marca not in self.MARCAS[:9]:   # con una frase delante no hay sección ni sangría
                            continue
                        sale = self.salida(familia, antes + [marca + orden])[0]
                        self.assertTrue(sale.startswith(marca) and v not in sale, (antes, marca + orden, sale))

    def test_no_cuenta_ni_cambia_el_contexto(self):
        for orden in self.ORDENES['cisco', ''][:3]:
            red = self.salida('cisco', ['interface Vlan5', '!' + orden.replace('{v}', 'CLAVE')])[1]
            self.assertEqual({e[5] for e in red.events}, {REGLAS.CLASS_CANDIDATE})
            self.assertEqual((red.top_line, red.hash_line, red.values), ('interface Vlan5', None, []))
        red = self.salida('cisco', ['!username u password 0 CLAVE'])[1]   # lo que ya contaba, igual y una vez
        self.assertEqual([e[5] for e in red.events], [REGLAS.CLASS_SECRET])
        una = self.salida('cisco', ['! clave Zx7kQm41pT del radio'])[1]
        dos = self.salida('cisco', ['! snmp-server host 10.0.0.5 version 2c norteq ! clave Zx7kQm41pT del radio'])[1]
        self.assertEqual((una.values, len(una.events) + 1), (dos.values, len(dos.events)))   # y norteq, una vez
        red = self.salida('cisco', ['! -u root:norteq https://x ! snmp-server host 10.0.0.5 version 2c CLAVE'])[1]
        self.assertEqual([e[5] for e in red.events if e[5] == REGLAS.CLASS_SECRET], [REGLAS.CLASS_SECRET])

    def test_la_orden_dentro_de_una_frase(self):
        for orden in ('snmp-server host 10.0.0.5 version 2c {v}', 'ip nhrp authentication {v}', 'key 7 {v}', 'standby 1 authentication {v}'):
            for frase in ('! viejo {o}', '! 2026-01-02 {o}', '/* {o} */', '! el {o} (quitar)'):
                x = frase.replace('{o}', orden)
                sale = self.salida('cisco', [x.replace('{v}', 'norteq')])[0]
                self.assertNotIn('norteq', sale)
                self.assertTrue(sale.startswith(x.split('{v}')[0]), sale)

    LLAVE = ['-----BEGIN RSA PRIVATE KEY-----', 'Proc-Type: 4,ENCRYPTED', '', 'MIIEowIBAAKCAQEAu7Yq9wTz8mPw4kRaLq2ZxVbN3mQwErTy', '+/abZx',
             '-----END RSA PRIVATE KEY-----']

    def test_una_llave_privada_comentada_sale_entera(self):
        for marca in ('!', '! ', '#', '# ', '//', '; ', '!--- '):
            red = N.Redactor()
            red.start_block('cisco', 'show running-config')
            salen = [red.process(x, n) for n, x in enumerate([marca + x for x in self.LLAVE] + ['hostname sw1', '! fin'], 1)]
            self.assertEqual(salen, [marca + '<REDACTED:private_key>'] + [None] * 5 + ['hostname sw1', '! fin'], marca)
        publica = ['! ' + x.replace('RSA PRIVATE KEY', 'CERTIFICATE') for x in self.LLAVE]
        red.start_block('cisco', 'show running-config')
        self.assertEqual([red.process(x, n) for n, x in enumerate(publica, 1)], publica)

    PARTIDOS = [('cisco', 'snmp-server community', '{v} RO'), ('cisco', 'username u password 0', '{v}'),
                ('cisco', 'enable secret 9 $9$abcdEFGH12345$abcdefghijKLM', 'NOPQ789xyzABCDEFGHijkl'),
                ('routeros', '/ppp secret add name=u secret=\\', '    {v}')]

    def test_un_valor_partido_en_dos_lineas(self):
        for (familia, uno, resto), v in itertools.product(self.PARTIDOS, ('Qa9wSx2eDc', 'norteq')):
            otro = resto.replace('{v}', v)
            v = v if v in otro else otro
            self.assertNotIn(v, self.salida(familia, [uno, otro])[0])
            for marca in ('!', '! ', '#', '!--- '):
                self.assertNotIn(v, self.salida(familia, [marca + uno, marca + otro])[0], (marca, uno, otro))
            if v != 'norteq' or familia == 'routeros':   # el terminal partió la línea comentada
                self.assertNotIn(v, self.salida(familia, ['!' + uno, otro])[0], (uno, otro))
        self.assertNotIn('norteq', self.salida('cisco', ['!hostname x', '! tacacs server T', '!  key', '!  norteq'])[0])
        self.assertNotIn('Ef12gh', self.salida('cisco', ['!snmp-server host 10.0.0.5 version 2c AbCd12-', 'Ef12gh'])[0])
        for seguida in ('interface Vlan5', 'vlan 5', 'end', '!'):
            self.assertEqual(self.salida('cisco', ['!snmp-server community', seguida])[0], seguida)

    def test_la_continuacion_de_un_script_no_es_un_comentario(self):
        red = self.salida('routeros', ['/system script add name=s source=":log info x\\', '    \\n:local clave \\"norteq\\"\\r\\'])
        self.assertEqual(red[0], '    <REDACTED:script>\\')

    def test_el_numero_de_una_marca_no_salta(self):
        """Una línea comentada se mira varias veces: solo cuenta lo que sale."""
        CONTEXTO.NUMEROS.clear()
        self.salida('cisco', ['!snmp-server host 10.0.0.5 Norte2030 ! standby 1 authentication Sur2030'])
        for n, (x, y) in enumerate((('! nota: Clave Girasol2031', 'Girasol2031'), ('! old: token Girasol2032', 'Girasol2032'),
                                    ('! snmp-server host 10.0.0.5 version 2c Norte2031 ! clave Admin1234', 'Admin1234')), 1):
            self.assertIn('<REDACTED:candidate%d>' % n, self.salida('cisco', [x])[0])
            self.assertEqual(CONTEXTO.NUMEROS.get(y), n)
        self.assertEqual(len(CONTEXTO.NUMEROS), 3)

    def test_un_comentario_comun_queda(self):
        for linea in ('! Last configuration change at 10:01:02 UTC Tue Dec 1 2026 by admin', '!', '!!', '# software id = ABCD-1234',
                      '!Chassis type: C9300', '! enable this interface in June', '#   NAME        TYPE     MTU'):
            self.assertEqual(self.salida('cisco', ['interface Vlan5', linea])[0], linea)

    def test_tecleada(self):
        red = N.Redactor()
        red.start_block('cisco', '')
        for marca in ('!', '! ', '!no ', 'no '):
            sale = red.redact_command(marca + 'snmp-server host 10.0.0.5 version 2c CLAVE', 1, '(config)')
            self.assertTrue(sale.startswith(marca) and 'CLAVE' not in sale, sale)


class TestDondeTerminaElValor(unittest.TestCase):
    """Entre comillas, en la que lo cierra: ni en un espacio ni en '\\\\"'."""

    LINEAS = [('routeros', '/ppp secret add name=u password={v} service=pppoe'), ('edgeos', 'set service snmp community {v} authorization ro'),
              ('cisco', 'snmp-server host 10.0.0.5 version 2c {v} udp-port 162'), ('cisco', 'snmp-server host 10.0.0.5 {v}'),
              ('cisco', 'ip nhrp authentication {v}'), ('cisco', 'snmp-server user u g v3 auth sha {v} priv aes 128 {v}'),
              ('hios', 'users password admin {v}'), ('hios', 'snmp community ro {v}'), ('hios', 'mgmtuser add juan {v} read-write'),
              ('cisco', 'set psksecret {v}')]

    def sale(self, familia, linea):
        red = N.Redactor()
        red.start_block(familia, '/export' if familia == 'routeros' else 'show running-config')
        return red.process(linea, 1)

    def test_entre_comillas(self):
        for familia, linea in self.LINEAS:
            for v in ('"norteq sitioq"', '"q\\"norteq;sitioq"', '"q\\" norteq sitioq"', '"norteq"'):
                for marca in ('', '! '):
                    sale = self.sale(familia, marca + linea.replace('{v}', v))
                    self.assertFalse('norteq' in sale or 'sitioq' in sale, sale)
                    self.assertTrue(sale.endswith(linea.split('{v}')[-1]), sale)

    def test_un_nodo_no_es_una_clave(self):
        """EdgeOS y VyOS: 'authentication {' abre un nodo; las claves de adentro se tapan."""
        bloque = ['interfaces {', '    ethernet eth0 {', '        ip {', '            ospf {', '                authentication {',
                  '                    md5 {', '                        key-id 1 {', '                            md5-key {v}',
                  '                        }', '                    }', '                    plaintext-password {v}',
                  '                }', '        pppoe 0 {', '            password {v}', '            authentication {v}']
        for familia, marca, v in itertools.product(('edgeos', 'cisco', None), ('', '! ', '#'), ('norteq', 'Tz8mPw4kRa', '{Tz8mPw4kRa', '"norteq sitioq"')):
            red = N.Redactor()
            red.start_block(familia, 'show configuration')
            salen = [red.process(marca + x.replace('{v}', v), n) for n, x in enumerate(bloque, 1)]
            for x, sale in zip(bloque, salen):
                if '{v}' in x:
                    self.assertFalse('norteq' in sale or 'sitioq' in sale or 'Tz8mPw4kRa' in sale, (familia, sale))
                else:
                    self.assertEqual(sale, marca + x)
            if not marca:
                self.assertEqual(sorted({e[0] for e in red.events}), [8, 11, 14, 15])

    def test_junos(self):
        for familia in ('cisco', 'edgeos', 'hios', 'routeros', None):
            for v in ('CLAVE', 'norteq', '48151', '"norteq sitioq"', 'Tz8mPw4kRa'):
                for cola in ('', ';', '; ## SECRET-DATA', ' ## nota', ' ! quitar en junio', ' *** viejo ***'):
                    for antes in ('set security ike policy P pre-shared-key ascii-text ', '    pre-shared-key ascii-text ', '! pre-shared-key ascii-text '):
                        sale = self.sale(familia, antes + v + cola)
                        self.assertFalse(any(x in sale for x in v.strip('"').split()), (familia, sale))


class TestNombresConSeparador(unittest.TestCase):
    """'Clave SAT, Xk29fj3' es el nombre de una regla: se tapa igual que sin la coma."""

    FORMAS = ['Clave SAT%s{v}' % x for x in (', ', '; ', ': ', ' - ', ' / ', ',', ';', ':', '-', '/', '_')] + [
        'Clave SAT ({v})', 'Clave ({v})', 'Clave, {v}', 'Clave-{v}', 'Clave/{v}', '(Clave) {v}', 'Clave {v}']

    def test_en_un_evento(self):
        for politica in ((), ('Monitor',), ('Clave Bancaria',)):
            conocidas = EVENTOS.ReglasConocidas(politica)
            for forma in self.FORMAS:
                nombre = forma.replace('{v}', 'Xk29fj3')
                self.assertNotIn('Xk29fj3', conocidas.tapa(nombre), nombre)
                self.assertNotIn('Xk29fj3', conocidas.tapa('Monitor, ' + nombre), nombre)

    def test_no_junta_dos_reglas_y_reconoce_la_suya(self):
        for forma in self.FORMAS:
            uno, otro = (CRUDO.tapar_nombre(forma.replace('{v}', v)) for v in ('Xk29fj3', 'Zz38gk4'))
            self.assertNotEqual(uno, otro)
            conocidas = EVENTOS.ReglasConocidas([uno, otro, 'SW01-mon'])
            sale = conocidas.tapa(forma.replace('{v}', 'Xk29fj3') + ', SW01-mon')
            self.assertEqual(sale, uno + ', SW01-mon')
            self.assertEqual(conocidas.lee(sale), ([EVENTOS.norm_rule(uno), 'sw01-mon'], False), forma)

    def test_toda_clave_lleva_numero(self):
        """Con cifras, hexadecimal o en base64 sin ninguna cifra."""
        for v in ('Tz8mPw4kRa', 'a1b2c3d4e5f60718293a4b5c6d7e8f90', 'CanaryPrivKey' + 'B' * 30 + '='):
            CONTEXTO.NUMEROS.clear()
            self.assertEqual([CRUDO.tapar_nombre('Clave ' + x) for x in (v, 'Xk29fj3', v)],
                             ['Clave <REDACTED:candidate%d>' % n for n in (1, 2, 1)])

    def test_un_campo_en_el_nombre_no_es_una_clave(self):
        self.assertEqual([CRUDO.tapar_nombre(x) for x in ('Clave Sur sitio=planta', 'KEY-VPN2')], ['Clave Sur sitio=planta', 'KEY-VPN2'])


class TestNombreDeEntrada(unittest.TestCase):

    def test_la_clave_se_tapa(self):
        for nombre, sale in (('community=Hj7kWm2pXc sw.log', 'community=REDACTED sw.log'), ('clave Hj5kWm9pXc.txt', 'clave REDACTED.txt'),
                             ('clave_Hj5kWm9pXc_sw1core.log', 'clave_REDACTED_sw1core.log'), ('password=norteq.txt', 'password=REDACTED.txt'),
                             ('sitio/clave 48151/sw1.txt', 'sitio/clave REDACTED/sw1.txt'), ('Clave Norte9sur.txt', 'Clave REDACTED.txt')):
            self.assertEqual(CONTEXTO.tapar_archivo(nombre), sale)

    def test_lo_demas_queda(self):
        for nombre in ('key chain sw1.log', 'password policy 2026-12-01.txt', 'keys_backup_sw1.txt', 'clave 10.0.0.1.txt', 'sw1core_2026.log'):
            self.assertEqual(CONTEXTO.tapar_archivo(nombre), nombre)


class TestSalidasExternas(_Corrida):

    def test_dos_con_el_mismo_nombre_y_la_ip(self):
        """write_external: las dos salidas quedan, con su extensión, y su nombre lleva el seudónimo."""
        class Manejador(object):
            def escribir(self, carga, transformar):
                return [(carga, b'x')]
        run = mock.Mock(external=[{'info': mock.Mock(kind='acp'), 'handler': Manejador(), 'carga': c, 'outputs': []}
                                  for c in ('piso 1.xlsx', 'piso_1.xlsx', '10-110-0-77.xlsx')])
        pseudo = SEUDO.Pseudonymizer(b'k' * 32)
        ex = EXPORTADOR.Exporter(self.work, pseudo)
        PIPELINE.write_external(run, ex, pseudo)
        self.assertEqual([e['outputs'] for e in run.external],
                         [['acp/piso_1.xlsx'], ['acp/piso_1_2.xlsx'], ['acp/%s.xlsx' % pseudo.token(IP)]])
        self.assertEqual(sorted(os.listdir(os.path.join(self.work, 'export', 'acp'))),
                         sorted(e['outputs'][0][4:] for e in run.external))
        run.warn.assert_not_called()


class TestPaquete(_Corrida):
    """De punta a punta, con write_outputs."""

    def correr(self, archivos, **opciones):
        entrada = os.path.join(self.work, 'in')
        for nombre, lineas in archivos.items():
            ruta = os.path.join(entrada, *nombre.split('/'))
            os.makedirs(os.path.dirname(ruta), exist_ok=True)
            with open(ruta, 'w', encoding='utf-8', newline='') as fh:
                fh.write('\n'.join(lineas) + '\n')
        run = N.run_pipeline(N.Options([entrada], os.path.join(self.work, 'out'), quiet=True, include_raw=True,
                                       run_time=N.SELFTEST_RUN_TIME, **opciones))
        with zipfile.ZipFile(run.zip_path) as zf:
            return run, dict((n, zf.read(n).decode('utf-8', 'replace')) for n in zf.namelist())

    def test_orden_comentada(self):
        texto = captura(IOS, ['!snmp-server host 10.0.0.5 version 2c CLAVESITIO <-- NMS viejo', '#snmp-server host 10.0.0.5 Tz8mPw4kRa',
                              'interface Vlan7', ' ip address 10.0.0.1 255.255.255.0'], 'nodo')
        run, dentro = self.correr({'a.txt': texto})
        self.assertIn(run.exit_code, (0, 2))
        with zipfile.ZipFile(run.zip_path) as zf:
            for nombre in [n for n in dentro if n.endswith('.xlsx')]:
                with zipfile.ZipFile(io.BytesIO(zf.read(nombre))) as libro:
                    dentro.update((nombre + '!' + n, libro.read(n).decode('utf-8')) for n in libro.namelist())
        for nombre, contenido in dentro.items():
            for v in ('CLAVESITIO', 'Tz8mPw4kRa'):
                self.assertNotIn(v, contenido, nombre)

    def test_clave_en_el_nombre_del_archivo(self):
        run, dentro = self.correr({'community=Hj7kWm2pXc sw.log': captura(IOS, ['vlan 5'], 'nodo'), 'clave Hj5kWm9pXc.txt': ['nada']})
        todo = '\n'.join(list(dentro) + list(dentro.values()) + run.logs)
        self.assertFalse('Hj7kWm2pXc' in todo or 'Hj5kWm9pXc' in todo)
        self.assertEqual(sorted(f.name for f in run.files), ['clave REDACTED.txt', 'community=REDACTED sw.log'])

    def test_ninguna_ip_ni_secreto_en_los_nombres(self):
        """La IP y el secreto en el nombre del archivo, de la carpeta y del equipo; la IP, también en la configuración."""
        archivos = {}
        for i, (ip, forma) in enumerate(itertools.product(SEPARADAS[:3], ALREDEDOR)):
            host = 'sw%d' % i if i else IP.replace('.', '-')
            archivos['c%d/' % i + forma % ip] = captura(IOS, ['enable password ' + SECRETO], host)
        archivos['copia %s.txt' % SECRETO] = captura(IOS, ['enable password ' + SECRETO], 'swz')
        archivos['visita 10 110 0 77 .txt'] = captura(IOS, [
            'object network H_10_110_0_77', 'interface Vlan7', ' description enlace a 4-10-110-0-77 y 10.110.0.77.2026',
            ' ip address 10.110.0.77 255.255.255.0'], 'nodo')
        run, dentro = self.correr(archivos, pseudonymize=True)
        self.assertEqual(run.secret_scan['result'], 'ok')
        self.assertGreater(len(dentro), 100)
        with zipfile.ZipFile(run.zip_path) as zf:
            for nombre in [n for n in dentro if n.endswith('.xlsx')]:
                with zipfile.ZipFile(io.BytesIO(zf.read(nombre))) as libro:
                    dentro.update((nombre + '!' + n, libro.read(n).decode('utf-8')) for n in libro.namelist())
        for nombre, texto in dentro.items():
            for donde in (nombre, texto):   # ni en los nombres ni en el contenido
                self.assertNotRegex(donde, r'10([._ -])110(?:\1)0(?:\1)77|010([._ -])110(?:\2)000(?:\2)077')
                self.assertNotIn(SECRETO, donde)
        for salida in json.loads(dentro['export/manifest.json'])['outputs']:   # el índice cita los nombres de verdad
            self.assertIn('export/' + salida['path'], dentro)

    def test_un_archivo_por_equipo_y_por_captura(self):
        mk = lambda host, ip: (  # noqa: E731
            ['[admin@%s] > /system resource print' % host, '                  version: 6.49.10 (long-term)',
             '               board-name: RB3011UiAS', '                 platform: MikroTik',
             '[admin@%s] > /ip address print' % host, 'Flags: X - disabled, I - invalid, D - dynamic ',
             ' #   ADDRESS            NETWORK         INTERFACE', ' 0   %s/24       10.4.4.0     ether1' % ip,
             '[admin@%s] > ' % host])
        archivos = {'1.txt': mk('Nave 4', '10.4.4.1'), '2.txt': mk('Nave_4', '10.4.4.2')}
        for i, nombre in enumerate(('piso 1.txt', 'piso_1.txt', 'piso/1.txt')):   # tres visitas, no tres copias
            archivos[nombre] = captura(IOS[:2] + ['sw1 uptime is %d weeks, 2 days' % i], ['interface Vlan1'])
        run, dentro = self.correr(archivos)
        for d in run.tables['devices']:
            propio = [t for n, t in dentro.items() if n.startswith('export/devices/')
                      and t.splitlines()[0].split(' ', 1)[1].startswith(d['device_id'])]
            self.assertTrue(propio, d['device_id'])
        self.assertEqual(len([n for n in dentro if n.startswith('export/devices/')]), 3)
        crudos = [t.splitlines()[0] for n, t in dentro.items() if n.startswith('export/raw_sanitized/sw1/')]
        for nombre in ('piso 1.txt', 'piso_1.txt', 'piso/1.txt'):
            self.assertTrue([t for t in crudos if ' - %s, lines' % nombre in t], (nombre, crudos))
        html = dentro['export/report.html']
        ids = re.findall(r'<section class="device" id="([^"]+)"', html)
        self.assertEqual(len(set(ids)), 3, ids)
        self.assertLessEqual(set(re.findall(r'href="#(dev-[^"]+)"', html)), set(ids))
        for n, t in dentro.items():
            if n.startswith('export/configs_sanitized/') and n.endswith('.meta.json'):
                for rel in re.findall(r'"sanitized_file": "([^"]+)"', t):
                    self.assertIn('export/' + rel, dentro)


# =============================================================================
# D-153: el paquete no queda a medias
# =============================================================================

class TestReglasConClaveFuerte(_Corrida):
    """Dos reglas de FTD cuyo nombre solo cambia en una clave fuerte: siguen siendo dos, con los mismos hallazgos que con nombres
    neutros, y ninguna clave a la vista."""

    CLAVES = ('Tz8mPw4kRa', 'Hj5kWm9pXc', 'Zx7kQm41pT', 'Gt5kWm9pXc', 'Mn4bVc7xZa')
    REGLAS = ('IT-to-OT-DMZ-HTTPS', 'IT-to-OT-SCADA-ANY', 'Legacy-Telnet-OT', 'OT-DMZ-to-SCADA-Modbus', 'Block-OT-to-Internet')

    def correr(self, nombres, al_reves=False, mas=None, **opciones):
        """La captura de FTD y sus eventos con esos nombres de regla ({de la muestra: nuevo}) y otros archivos."""
        muestras = os.path.join(RAIZ, 'tests', 'netcap', 'samples', 'inputs')
        textos = dict(mas or {})
        for f in ('01_ftd_lab-ftd-01.txt', '08_fmc_connection_events_lab-ftd-01.csv'):
            with open(os.path.join(muestras, f), encoding='utf-8', newline='') as fh:
                textos[f] = re.sub('|'.join(nombres), lambda m: nombres[m.group()], fh.read())
        d = tempfile.mkdtemp(dir=self.work)
        os.mkdir(os.path.join(d, 'in'))
        for n, f in enumerate(sorted(textos, reverse=al_reves)):
            with open(os.path.join(d, 'in', '%02d_%s' % (n, f)), 'w', encoding='utf-8', newline='') as fh:
                fh.write(textos[f])
        run = N.run_pipeline(N.Options([os.path.join(d, 'in')], os.path.join(d, 'out'), quiet=True, include_raw=True,
                                       run_time=N.SELFTEST_RUN_TIME, **opciones))
        todo = '\n'.join(N._read_all_outputs(os.path.join(d, 'out')).values())
        self.assertEqual([v for v in self.CLAVES if v in todo], [])
        return run

    @staticmethod
    def forma(run):
        """Las tablas que salen de las reglas y de los eventos, sin los nombres ni el orden que dan."""
        def celda(v):
            v = re.sub(r'(?i)clave planta (?:bomba=)?<redacted:candidate\d*>|regla (?:uno|dos)', '@', str(v))
            return ';'.join(sorted(re.split(r'\s*[;,]\s*', v)))
        return dict((t, sorted(sorted((k, celda(v)) for k, v in r.items() if k not in ('finding_id', 'item_id', 'occurrence_id',
                                                                                      'related_findings'))
                               for r in run.tables[t]))
                    for t in ('findings', 'finding_items', 'checks_coverage', 'policy_rules', 'flows', 'segmentation_matrix'))

    def test_mismos_hallazgos_que_con_nombres_neutros(self):
        for n, (uno, otro) in enumerate(zip(self.REGLAS, self.REGLAS[1:])):
            molde = ('Clave Planta bomba=%s', 'Clave Planta %s')[n % 2]
            neutra = self.correr({uno: 'Regla Uno', otro: 'Regla Dos'})
            run = self.correr({uno: molde % self.CLAVES[0], otro: molde % self.CLAVES[1]})
            self.assertEqual(run.exit_code, neutra.exit_code)
            self.assertEqual(self.forma(run), self.forma(neutra), (uno, otro, molde))
            self.assertEqual(len({r['rule_name'] for r in run.tables['policy_rules']}),
                             len({r['rule_name'] for r in neutra.tables['policy_rules']}))

    def test_un_evento_con_dos_reglas_de_la_politica(self):
        """Cada una sale como en la política: la segunda no se tapa porque la primera diga 'Clave'."""
        ruta = os.path.join(RAIZ, 'tests', 'netcap', 'samples', 'inputs', '08_fmc_connection_events_lab-ftd-01.csv')
        with open(ruta, encoding='utf-8', newline='') as fh:
            eventos = fh.read().replace('"IT-to-OT-DMZ-HTTPS"', '"IT-to-OT-SCADA-ANY,Legacy-Telnet-OT"')
        run = self.correr({'IT-to-OT-SCADA-ANY': 'Clave ' + self.CLAVES[0], 'Legacy-Telnet-OT': 'SW01mon'}, mas={'09.csv': re.sub(
            'IT-to-OT-SCADA-ANY', 'Clave ' + self.CLAVES[0], eventos).replace('Legacy-Telnet-OT', 'SW01mon')})
        self.assertIn('Clave <REDACTED:candidate1>,SW01mon', {r['rule'] for r in run.tables['flows']})

    def test_comparar_con_los_archivos_en_otro_orden(self):
        """El número de cada marca cambia con el orden de lectura, y --diff no inventa cambios."""
        def equipos(*claves):
            return dict(('%s.txt' % h, '\n'.join(captura(IOS, [
                'interface Vlan%d' % n, ' description Clave %s' % claves[n - 5], ' ip address 10.9.%d.1 255.255.255.0' % n], h)) + '\n')
                for n, h in ((5, 'aa1'), (6, 'zz1')))
        nombres = dict((r, 'Clave Planta bomba=' + v) for r, v in zip(self.REGLAS, self.CLAVES))
        mas = equipos(self.CLAVES[3], self.CLAVES[1])
        antes = self.correr(nombres, mas=mas)
        reglas = [r['rule_name'] for r in antes.tables['policy_rules']]
        previo = os.path.join(antes.opts.output, 'export')
        otra = self.correr(nombres, True, mas, diff=previo)
        self.assertNotEqual([r['rule_name'] for r in otra.tables['policy_rules']], reglas)
        self.assertEqual([r['category'] for r in otra.tables['changes']], ['scope'])   # solo lo que no se compara (C-17)
        # y un cambio de verdad sí sale
        sin = self.correr(nombres, True, {'aa1.txt': mas['aa1.txt']}, diff=previo)
        self.assertIn('zz1', {c['device_id'] for c in sin.tables['changes']})


class TestZip(unittest.TestCase):

    ARCHIVOS = 5

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='c05_zip_')
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.src = os.path.join(self.dir, 'export')
        for i in range(self.ARCHIVOS):
            os.makedirs(os.path.join(self.src, 'd%d' % i))
            with open(os.path.join(self.src, 'd%d' % i, 'f.txt'), 'w') as fh:
                fh.write('contenido %d\n' % i * 50)
        self.zip = os.path.join(self.dir, 'export.zip')

    def quedan(self):
        return sorted(n for n in os.listdir(self.dir) if n != 'export')

    def test_entero(self):
        EXPORTADOR.write_zip(self.src, self.zip)
        self.assertEqual(self.quedan(), ['export.zip'])
        with zipfile.ZipFile(self.zip) as zf:
            self.assertEqual(zf.namelist(), ['export/d%d/f.txt' % i for i in range(self.ARCHIVOS)])
        with open(self.zip, 'rb') as fh:
            uno = fh.read()
        EXPORTADOR.write_zip(self.src, self.zip)   # el mismo, byte por byte, y sobre el anterior
        with open(self.zip, 'rb') as fh:
            self.assertEqual(fh.read(), uno)

    def test_interrumpido_en_cada_archivo(self):
        real = zipfile.ZipFile.writestr
        for corte, exc in itertools.product(range(self.ARCHIVOS), (KeyboardInterrupt, OSError)):
            cuenta = itertools.count()

            def corta(zf, *a, **k):
                self.assertEqual(self.quedan(), ['export.zip.tmp'])   # el nombre bueno no existe mientras se escribe
                if next(cuenta) == corte:
                    raise exc()
                return real(zf, *a, **k)
            with mock.patch.object(zipfile.ZipFile, 'writestr', corta), self.assertRaises(exc):
                EXPORTADOR.write_zip(self.src, self.zip)
            self.assertEqual(self.quedan(), [])

    def test_lo_escrito_no_se_lee_igual(self):
        """El disco devuelve otra cosa (cortado, un byte cambiado, vacío): error de escritura, sin paquete."""
        def cortar(datos):
            return datos[:len(datos) // 2]

        def cambiar(datos):
            return datos[:60] + bytes([datos[60] ^ 255]) + datos[61:]
        for dano in (cortar, cambiar, lambda datos: b''):
            def fsync(_fd, dano=dano):
                with open(self.zip + '.tmp', 'rb') as fh:
                    datos = fh.read()
                with open(self.zip + '.tmp', 'wb') as fh:
                    fh.write(dano(datos))
            with mock.patch.object(EXPORTADOR.os, 'fsync', fsync), self.assertRaises(OSError):
                EXPORTADOR.write_zip(self.src, self.zip)
            self.assertEqual(self.quedan(), [])

    def test_overwrite_quita_el_temporal(self):
        for nombre in ('export.zip', 'export.zip.sha256', 'export.zip.tmp'):
            with open(os.path.join(self.dir, nombre), 'w') as fh:
                fh.write('x')
        EXPORTADOR.prepare_output(self.dir, True)
        self.assertEqual(self.quedan(), ['local_only'])

    def test_limpieza_de_emergencia(self):
        """Si write_zip no pudo borrar su temporal, lo borra la limpieza de la corrida."""
        for nombre in ('export.zip', 'export.zip.sha256', 'export.zip.tmp'):
            with open(os.path.join(self.dir, nombre), 'w') as fh:
                fh.write('x')
        self.assertTrue(CLI._emergency_cleanup(mock.Mock(output=self.dir, output_prepared=True)))
        self.assertEqual(os.listdir(self.dir), [])


MATAR = '''import os, sys, zipfile
sys.path.insert(0, sys.argv[1])
from motor import orquestador as O
def morir(*a, **k):
    os._exit(9)   # como cerrar la ventana: Python no se entera
%s
sys.exit(O.main(sys.argv[2]))
'''
CORTES = {   # dónde muere: al escribir el paquete, al darle nombre, con el paquete listo, al cifrarlo y ya cifrado
    'escribir': 'zipfile.ZipFile.testzip = morir',
    'renombrar': 'O.netcap.write_zip.__globals__["os"] = type("os", (), dict(vars(os), replace=staticmethod(morir)))',
    'listo': 'O.netcap.print_console_summary = morir',
    'cifrar': '''O.previa.destinatarios = lambda raiz: (['llave'], ())
def cifrar(origen, destino, llaves):
    open(destino, 'wb').write(b'a medias')
    os._exit(9)
O.cifrado.cifrar_archivo = cifrar''',
    'cierre': '''O.previa.destinatarios = lambda raiz: (['llave'], ())
O.cifrado.cifrar_archivo = lambda origen, destino, llaves: open(destino, 'wb').write(b'sustituto')
O.cifrado.verificar_archivo = lambda *a: None
O._cierre = morir''',
}


class TestCorridaCortada(unittest.TestCase):

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='c05_kit_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        self.salida = os.path.join(self.raiz, 'output')
        PR.escribir_captura(os.path.join(self.raiz, 'input'))

    def poner(self, nombre, *rels):
        for rel in rels:
            ruta = os.path.join(self.salida, nombre, *rel.split('/'))
            os.makedirs(os.path.dirname(ruta), exist_ok=True)
            with open(ruta, 'w', encoding='ascii') as fh:
                fh.write('x')

    def quedan(self, nombre):
        return sorted(os.listdir(os.path.join(self.salida, nombre)))

    def corridas(self):
        return sorted(n for n in os.listdir(self.salida) if O.CORRIDA.match(n))

    def main(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            codigo = O.main(self.raiz)
        return codigo, out.getvalue()

    def test_muere_en_cualquier_punto(self):
        """Procesos reales. La corrida siguiente avisa y de la cortada solo queda local_only/."""
        for donde, codigo in CORTES.items():
            with self.subTest(donde=donde):
                shutil.rmtree(self.salida, True)
                p = subprocess.run([sys.executable, '-c', MATAR % codigo, RAIZ, self.raiz], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
                self.assertEqual(p.returncode, 9, p.stdout)
                cortada, = self.corridas()
                self.assertEqual('export.zip' in self.quedan(cortada), donde in ('listo', 'cifrar', 'cierre'))
                self.assertTrue(os.path.isfile(os.path.join(self.salida, MA.NOMBRE)))
                habia = [n for n in self.quedan(cortada) if n not in ('export', 'local_only')]
                self.assertTrue(habia)
                codigo, consola = self.main()
                self.assertEqual(codigo, 0, consola)
                self.assertEqual(self.quedan(cortada), ['local_only'])
                avisos = [ln for ln in consola.splitlines() if 'PRE-12' in ln]
                rel = os.path.join('output', cortada)
                self.assertEqual(avisos, [
                    O.CORTADA % os.path.join(rel, 'export'),
                    O.SIN_PAQUETE % ', '.join(os.path.join(rel, n) for n in O.PAQUETE if n in habia)])
                nueva = [n for n in self.corridas() if n != cortada][0]
                with open(os.path.join(self.salida, nueva, 'local_only', 'run.log'), encoding='utf-8') as fh:
                    self.assertEqual(fh.read().splitlines()[-2:], avisos)

    def test_la_que_termino_no_se_toca(self):
        """console.txt se escribe al final: con él, nada se borra, aunque el cliente haya quitado export.zip."""
        todos = ['export/a.txt', 'local_only/trace.txt', 'local_only/console.txt']
        for i, extra in enumerate(([], ['export.zip'], ['export.zip', 'export.zip.age'], ['export.zip.age.tmp'])):
            nombre = '20261201_12000%d' % i
            self.poner(nombre, *(todos + extra))
            self.assertEqual(O.corrida_cortada(self.salida), [])
            self.assertEqual(self.quedan(nombre), sorted(['export', 'local_only'] + extra))

    def test_cada_resto_se_quita(self):
        """Cualquier combinación de restos del paquete en una corrida sin terminar."""
        for n in range(len(O.PAQUETE) + 1):
            for restos in itertools.combinations(O.PAQUETE, n):
                shutil.rmtree(self.salida, True)
                self.poner('20261201_120000', 'local_only/trace.txt', *restos)
                lineas = O.corrida_cortada(self.salida)
                self.assertEqual(len(lineas), 1 if restos else 0)
                self.assertTrue(all(r in lineas[0] for r in restos))
                self.assertEqual(self.quedan('20261201_120000'), ['local_only'])

    def test_no_se_pudo_borrar(self):
        self.poner('20261201_120000', 'local_only/trace.txt', 'export.zip', 'export.zip.age.tmp')
        real = os.remove

        def remove(ruta):
            if ruta.endswith('export.zip'):
                raise PermissionError('tomado')
            real(ruta)
        with mock.patch.object(O.os, 'remove', remove):
            lineas = O.corrida_cortada(self.salida)
        rel = os.path.join('output', '20261201_120000')
        self.assertEqual(lineas, [O.SIN_PAQUETE % os.path.join(rel, 'export.zip.age.tmp'),
                                  O.SIN_PAQUETE_QUEDA % os.path.join(rel, 'export.zip')])

    def test_interrumpida_al_cifrar(self):
        """Ctrl+C durante el cifrado (con un sustituto): el paquete en claro no queda."""
        def cifrar(_origen, destino, _llaves):
            with open(destino, 'wb') as fh:
                fh.write(b'a medias')
            raise KeyboardInterrupt
        with mock.patch.object(O.previa, 'destinatarios', lambda raiz: (['llave'], ())), \
                mock.patch.object(O.cifrado, 'cifrar_archivo', cifrar):
            codigo, consola = self.main()
        self.assertEqual(codigo, 1, consola)
        self.assertIn('Interrupted.', consola)
        self.assertEqual(self.quedan(self.corridas()[0]), ['local_only'])


if __name__ == '__main__':
    unittest.main()
