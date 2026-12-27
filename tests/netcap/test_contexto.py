# -*- coding: utf-8 -*-
"""Secretos por contexto (1.6.1, ARQUITECTURA §20.10): las dos caras de la misma regla.

Una clave se tapa por su lugar, y un nombre propio escrito como una clave no se tapa. Cada cambio de las listas de
motor/netcap/redaccion/ corre las dos caras; con una sola, el arreglo de una rompe la otra.

Las tablas no son listas de ejemplos: se arman con las palabras de los dos reconocedores (contexto.RAICES,
contexto._CAND_KEYWORDS, contexto._CAND_SUFFIXES), con los lugares de fixtures_cor1/ (nombres.txt: donde va un nombre;
claves.txt: donde va un secreto; casos.txt: capturas de punta a punta) y con las formas de VALORES. Todo es sintético.

La prueba diferencial compara con lo que hacía el programa antes de esta regla (el commit ae8f58a), guardado en
fixtures_cor1/referencia.json. Para rehacerlo, con esa versión en una carpeta:
    python -m tests.netcap.test_contexto referencia <carpeta>
"""

import collections
import contextlib
import io
import itertools
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
MOTOR = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'motor')
FIXTURES = os.path.join(HERE, 'fixtures_cor1')
SAMPLES = os.path.join(HERE, 'samples', 'inputs')
REFERENCIA = os.path.join(FIXTURES, 'referencia.json')
if MOTOR not in sys.path:
    sys.path.insert(0, MOTOR)

import netcap_parser as N  # noqa: E402
from netcap import comparacion  # noqa: E402
from netcap.redaccion import candidatos as D  # noqa: E402
from netcap.redaccion import contexto as C  # noqa: E402
from netcap.redaccion import crudo as K  # noqa: E402
from netcap.redaccion import redactor as R  # noqa: E402

FUERTE, NOMBRE, PALABRA = 'Zx7kQm41pT', 'Planta2026', 'bombeonorte'
# Las formas de un valor. 'raras': las que se confunden con otra cosa (base64, interfaz, símbolos, cifras, corta)
VALORES = collections.OrderedDict([
    ('fuerte', FUERTE), ('nombre', NOMBRE), ('palabra', PALABRA), ('mayusculas', 'CORPNORTE'), ('guion', 'Norte-2024'),
    ('simbolos', 'S0l!d4rio'), ('corta', 'Nv7q'), ('cifras', '48151623'), ('base64', 'Q2xhdmVQbGFudGEyMDI2='),
    ('base64_2', 'UGxhbnRhMjAyNg=='), ('llave_wg', 'mGk7Zq2LxP0vRt9YbNc4WsEd1UhJf6TaKo3XiQ5Dl8A='), ('vlan', 'Vlan2026'),
    ('po', 'Po12345678')])


# -----------------------------------------------------------------------------
# Una línea por cada camino del programa: configuración, comando tecleado, salida de un comando y salida cruda
# -----------------------------------------------------------------------------

def conf(n, line, familia='cisco', cmd='show running-config'):
    r = n.Redactor()
    cmd, _, previa = cmd.partition(' | ')
    r.start_block(familia, cmd)
    if previa:
        r.process(previa, 0)
    return r.process(line, 1) or ''


def tecleada(n, line, familia='cisco', cmd=''):
    r = n.Redactor()
    r.start_block(familia, line.strip())
    return r.redact_command(line.strip(), 1, '(config-if)' if line[:1] == ' ' else '(config)')


class _Cuenta(object):
    raw_candidates_redacted = 0


def cruda(n, line, familia='cisco', cmd='show logging'):
    r = n.Redactor()
    r.start_block(familia, cmd if not R.es_config(cmd) else 'show logging')
    return n.raw_candidate_redact(_Cuenta(), r.process(line, 1) or '')


@contextlib.contextmanager
def sin(modulo, nombre, valor):
    """Una lista o una expresión cambiada mientras dura el bloque, sin lo que ya se recordaba de ella."""
    try:
        with mock.patch.object(modulo, nombre, valor):
            olvidar()
            yield
    finally:
        olvidar()


def olvidar():
    C.olvidar()
    D._vistos.cache_clear()


MODOS = collections.OrderedDict([('conf', conf), ('tec', tecleada), ('crudo', cruda)])


def leer(nombre):
    """[(familia, comando, [líneas])] de un archivo de fixtures_cor1/. El comando puede traer ' | ' y la línea de la que
    dependen las demás."""
    out = []
    with open(os.path.join(FIXTURES, nombre), encoding='utf-8') as fh:
        for ln in fh.read().split('\n'):
            if ln.startswith('## '):
                familia, _, cmd = ln[3:].partition(' | ')
                out.append((familia, cmd, []))
            elif ln and out:
                out[-1][2].append(ln)
    return out


# -----------------------------------------------------------------------------
# Tablas
# -----------------------------------------------------------------------------

def palabras():
    """Toda palabra que alguno de los dos reconocedores toma por clave."""
    out = set(C.RAICES | C._CAND_KEYWORDS | {'sha1', 'sha256', 'hmac-md5'})
    for i, s in enumerate(sorted(C._CAND_SUFFIXES)):
        out.add(('ssh', 'host', 'public', 'match', 'vpn')[i % 5] + s)
    return sorted(out)


def formas(w):
    """Las maneras de escribir un nombre propio con esa palabra."""
    return (w, w.upper(), w.capitalize(), 'SRV-' + w.upper(), 'srv_' + w, w + '_in', w + '1', 'vpn-' + w)


def tabla_nombres():
    """[(modo, familia, comando, lugar, nombre)]: cada palabra en cada lugar; la forma de escribirla va rotando."""
    out, i = [], 0
    for familia, cmd, lugares in leer('nombres.txt'):
        for lugar in lugares:
            for w in palabras():
                i += 1
                f = formas(w)
                n = f[(i + i // len(f)) % len(f)]
                if R.es_config(cmd):
                    out.append(('conf', familia, cmd, lugar, n))
                    if familia == 'cisco' and i % 3 == 0:
                        out.append(('tec', familia, cmd, lugar, n))
                elif i % 3 == 0:
                    out.append(('crudo', familia, cmd, lugar, n))
    return out


def tapadas_nombres(n, paso=1):
    """{'modo|lugar|nombre'} de los nombres que se tapan."""
    out = set()
    for modo, familia, cmd, lugar, nombre in tabla_nombres()[::paso]:
        x = lugar.replace('{n}', nombre)
        if '<REDACTED' in MODOS[modo](n, x, familia, cmd):
            out.add('%s|%s|%s' % (modo, lugar, nombre))
    return out


def tabla_claves():
    """[(modo, familia, comando, lugar)]. Un lugar que depende de otra línea solo existe en la configuración."""
    return [(modo, familia, cmd, lugar) for familia, cmd, lugares in leer('claves.txt') for lugar in lugares
            for modo in MODOS if modo == 'conf' or ' | ' not in cmd and (modo != 'tec' or familia == 'cisco')]


def estado_claves(n, paso=1):
    """{'modo|lugar': un carácter por valor de VALORES}: 't' tapado, 'v' a la vista, 's' a la vista pero la corrida se
    detenía (candidato fuerte de la versión anterior)."""
    out = {}
    for modo, familia, cmd, lugar in tabla_claves()[::paso]:
        r = ''
        for v in VALORES.values():
            x = lugar.replace('{v}', v)
            if v not in MODOS[modo](n, x, familia, cmd):
                r += 't'
                continue
            cands = [c.strip('"\'') for _t, c in n.secret_candidates(x)]
            r += 's' if v in cands and not n._weak_secret_shape(v) else 'v'
        out['%s|%s' % (modo, lugar)] = r
    return out


def referencia():
    with open(REFERENCIA, encoding='utf-8') as fh:
        return json.load(fh)


class TestTablas(unittest.TestCase):
    """Las dos caras, línea por línea."""

    # Lo que en una salida cruda precede a otra palabra dentro de un texto libre: ahí se tapa de más (§20.10, límites)
    TEXTO_DE_SALIDA = re.compile(r'Description:|^Gi\d\S+\s.*\{n\} \S|IPACCESSLOGP: list|USER_RULE|^ *Name: |Rule: |\{n\}  ')
    # Claves que siguen a la vista, igual que antes: 'ntp server X key 1' es el número de la llave, y una clave de SNMPv3
    # tecleada solo con cifras no se distingue de otro argumento (lo tecleado en configuración se publica solo con su verbo)
    A_LA_VISTA = {('ntp server 10.1.1.1 key {v}', 'cifras'),
                  ('snmp-server user user1 network-operator auth md5 {v} priv {v} localizedkey', 'cifras')}

    def test_un_nombre_propio_no_se_tapa(self):
        """Nada de más frente a la versión anterior, en configuración ni en comandos tecleados."""
        self.assertGreater(len(palabras()), 40)
        antes = {'%s|%s' % (k, n) for k, v in referencia()['nombres'].items() for n in v.split()}
        demas = sorted(tapadas_nombres(N) - antes)
        self.assertEqual([x for x in demas if not x.startswith('crudo|')], [])
        self.assertEqual([x for x in demas if not self.TEXTO_DE_SALIDA.search(x.split('|')[1])], [])
        self.assertLess(len(demas), 60)

    def test_ninguna_clave_queda_mas_visible(self):
        antes, ahora = referencia()['claves'], estado_claves(N)
        self.assertEqual(sorted(antes), sorted(ahora), 'claves.txt cambió: rehaga la referencia')
        formas_v = list(VALORES)
        self.assertEqual([(k, formas_v[i]) for k in sorted(ahora) for i, c in enumerate(ahora[k])
                          if c != 't' and antes[k][i] != 'v'], [])
        self.assertEqual({(k.split('|')[1], formas_v[i]) for k in ahora for i, c in enumerate(ahora[k]) if c != 't'},
                         self.A_LA_VISTA)

    def test_las_dos_caras_fallan_sin_su_regla(self):
        """Sin los lugares de nombre se tapan los nombres; sin el contexto, las claves quedan a la vista."""
        with sin(C, 'NOMBRA', frozenset()):
            self.assertGreater(len(tapadas_nombres(N, 23)), 50)
        with mock.patch.object(R.contexto, 'valores', lambda *_a, **_k: []), mock.patch.object(R, 'vistos', lambda *_a: []), \
                mock.patch.object(K, 'valores', lambda *_a, **_k: []), mock.patch.object(K, 'vistos', lambda *_a: []):
            self.assertGreater(sum(len(x) - x.count('t') for x in estado_claves(N, 23).values()), 100)


# Cada excepción, en el orden de contexto.EXCEPCIONES: la línea y lo que ahí es un nombre, una opción o un número
EXCEPCIONES = (
    ('ip community-list expanded secret {n} 65010:1', 'permit'), (' set community {n}', 'no-export'),
    ('set policy route-map community {n} 10 action permit', 'rule'), ('ip bgp-community {n}', 'new-format'),
    (' neighbor 10.1.1.1 send-community {n}', 'large'), ('feature password {n} aes', 'encryption'),
    ('ntp trusted-key {n}', '10-4000'), ('ntp server 10.1.1.1 key {n}', '1234'), ('crypto key param {n} 2048', 'dh'),
    ('ip ssh server authenticate user password {n}', 'keyboard'),
    ('snmp-server host 10.1.1.1 version 3 auth {n}', 'operador'), (' collect flow key {n}', 'LISTA1'),
    ('wlan KEY 1 {n}', 'VISITAS'), ('aaa authentication ssh console KEY {n}', 'LOCAL'))


class TestListasCerradas(unittest.TestCase):
    """Cada entrada de una lista cerrada tiene su muestra, y la muestra falla si la entrada se quita."""

    def test_cada_excepcion_en_los_dos_sentidos(self):
        self.assertEqual(len(EXCEPCIONES), len(C.EXCEPCIONES))
        for i, (lugar, nombre) in enumerate(EXCEPCIONES):
            x = lugar.replace('{n}', nombre)
            self.assertEqual((conf(N, x), cruda(N, x)), (x, x))
            self.assertNotIn(FUERTE, conf(N, lugar.replace('{n}', FUERTE)))   # no protege lo que no puede ser un nombre
            esta = C.EXCEPCIONES[i][1].pattern
            with sin(C, 'EXCEPCIONES', C.EXCEPCIONES[:i] + C.EXCEPCIONES[i + 1:]):
                self.assertIn('<REDACTED', conf(N, x) + cruda(N, x), 'sobra: ' + esta)

    def test_cada_forma_sin_palabra_clave_tiene_su_caso(self):
        """contexto.PROPIAS: cada una tapa un lugar de casos.txt o de claves.txt (TestCasos los corre de punta a punta)."""
        lugares = [x.replace(' !C', '').replace('{v}', FUERTE) for a in ('casos.txt', 'claves.txt') for _f, _c, xs in leer(a)
                   for x in xs if '{v}' in x]
        for pista, rx in C.PROPIAS:
            suyos = [x for x in lugares if rx.search(x)]
            self.assertTrue([x for x in suyos if FUERTE in rx.search(x).group('v')], rx.pattern)
            for x in suyos:
                self.assertTrue(any(p in x.lower() for p in C.PISTAS), 'el prefiltro la descarta: ' + x)
                self.assertIn(pista, x.lower())

    def test_el_segundo_reconocedor_no_depende_del_primero(self):
        """Clave y valor separados por un signo: los ve cada uno por su cuenta."""
        for w in sorted(C.FUERTES | {'psk', 'key', 'community', 'token', 'llave', 'comunidad'}):
            for signo in (': ', '=', ' = ', ' -> ', ' => ', '.......... ', ' is ', ' changed to ', ' value '):
                x = '%s%s%s' % (w, signo, FUERTE)
                self.assertIn(FUERTE, [v for _t, v in N.vistos(x)], x)
                self.assertNotIn(FUERTE, C.tapar(x, False)[0], x)


class TestFormas(unittest.TestCase):
    """Lo que se decide por la forma de la línea."""

    def test_una_politica_no_es_una_clave(self):
        for orden in ('userpassphrase', 'password-attributes', 'switchconfig strong-pwd', 'security password', 'username u9 passphrase'):
            for opcion in ('min-length', 'max-length', 'max-retry', 'case-check', 'lockout-period', 'min-length mgmtuser', 'lifetime',
                           'username-check', 'digit-check', 'history', 'special-char'):
                for valor in ('8', '365', 'enabled', 'disabled', '3 lockout-period 5', '30 warntime 7 gracetime 3'):
                    x = '%s %s %s' % (orden, opcion, valor)
                    self.assertEqual((conf(N, x), tecleada(N, x), cruda(N, x)), (x, x, x))
        for v in VALORES.values():   # una clave que se parece a una opción sí se tapa
            self.assertNotIn(v, conf(N, ' password ' + v))

    def test_una_lista_de_palabras_no_trae_claves(self):
        x = 'add name=jefe policy=read,write,%s,web,!sniff'
        for w in ('password', '!password', 'secret', 'key'):
            self.assertEqual(conf(N, x % w, 'routeros', '/export'), x % w)
        self.assertNotIn(FUERTE, cruda(N, 'u9,password,%s,x' % FUERTE))

    def test_la_excepcion_de_aaa_calla_solo_sus_palabras(self):
        for x in ('aaa authentication login PASSWORD local', 'aaa authentication login default group TOKEN password LOCAL',
                  'aaa authorization network KEY group SECRET', 'aaa accounting exec KEY start-stop group TACACS_KEY'):
            self.assertEqual(conf(N, x), x)
        for v in VALORES.values():
            x = ' aaa authorization group psk list KEY9 password %s'
            self.assertEqual(conf(N, x % v), x % '<REDACTED:password>')
            self.assertNotIn(v, cruda(N, x % v))

    def test_nombre_entre_parentesis_y_antes_de_una_direccion(self):
        nunca = re.compile('(?!)')
        for lista, xs in (('ENTRE_RE', ('nat (KEY,outside) source static PLANTA9 SRV9', 'nat (SECRET,WAN) 1 PLANTA9')),
                          ('DIRECCION6_RE', ('ipv6 route 2001:db8:9::/48 KEY 2001:db8::1', 'name-server PSK 2001:db8::9'))):
            for x in xs:
                self.assertEqual((conf(N, x), cruda(N, x)), (x, x))
            with sin(C, lista, nunca):
                self.assertTrue([x for x in xs if (conf(N, x), cruda(N, x)) != (x, x)], 'sobra: ' + lista)

    def test_un_marcador_no_es_una_clave(self):
        for m in ('<none>', '<hidden>', '<not set>', '<removed>', '<PASSWORD>', '<empty>', '<your password>'):
            for x in ('username u9 password 0 ' + m, 'enable secret ' + m, 'snmp-server community ' + m):
                r = N.Redactor()
                r.start_block('cisco', 'show running-config')
                self.assertEqual((r.process(x, 1), r.values, r.events), (x, [], []))

    def test_lo_tapado_no_se_lleva_el_delimitador(self):
        """En una salida: la comilla, el paréntesis, la coma o el ';' que cierra o separa sigue ahí para el lector."""
        malas = []
        for x in (' 0  name="KEY {v}" type="ether" mtu=1500', " 0  name='KEY {v}' type='ether'", 'Vl9 (KEY {v}) up', 'Vl9 [KEY {v}] up',
                  'Vl9 {KEY {v}} up', 'Vl9 KEY {v}, up', 'Vl9 KEY {v}; up', 'a="KEY {v}"; b="x"', 'a=("KEY {v}"), b', '"a KEY {v}"',
                  '{"psk": "{v}", "x": 1}', 'Token "{v}", up', 'Token ({v}) up'):
            for v in ('NORTE', PALABRA, FUERTE):
                r = N.Redactor()
                r.start_block('routeros', '/interface print detail')
                linea = r.process(x.replace('{v}', v), 1)
                tabla = linea
                for a, b, _t in C.valores(linea, False, libre='table'):
                    tabla = tabla[:a] + '*' * (b - a) + tabla[b:]
                for y in (N.raw_candidate_redact(_Cuenta(), linea), tabla):
                    if re.sub(r'<REDACTED:[\w-]+>|\*+', '{v}', y).replace(v, '{v}') != x:
                        malas.append((x, y))
        self.assertEqual(malas, [])
        self.assertNotIn(')', conf(N, ' password Zx7kQm41pT)'))   # nadie lo abrió: es de la contraseña

    # Formatos de campos: (familia, comando, principio de la línea, separador, campo del texto, los demás campos)
    CAMPOS = {
        'terse': ('routeros', '/interface print terse', ' 0  R ', ' ', 'comment=%s',
                  ('name=ether5', 'default-name=ether5', 'type=ether', 'mtu=1500', 'mac-address=00:11:22:33:44:55')),
        'nombre': ('routeros', '/interface print terse', ' 0  R ', ' ', 'name=%s', ('default-name=ether5', 'type=ether', 'mtu=1500')),
        'detail': ('routeros', '/interface print detail', ' 0  R ', ' ', 'comment=%s',
                   ('name="ether5"', 'default-name="ether5"', 'type="ether"', 'mtu=1500')),
        'export': ('routeros', '/export', 'add ', ' ', 'comment=%s', ('address=10.1.1.1/24', 'interface=ether5', 'network=10.1.1.0')),
        'fortigate': ('cisco', 'show logging', 'date=2026-12-07 time=10:00:03 ', ' ', 'msg=%s',
                      ('devname="lab-fg"', 'srcip=10.1.1.1', 'dstport=502', 'action="accept"')),
        'ftd': ('cisco', 'show logging', '%FTD-6-430003: ', ', ', 'Message: %s',
                ('SrcIP: 10.1.1.1', 'DstPort: 502', 'ACPolicy: Acceso', 'Protocol: tcp')),
    }

    def test_lo_tapado_termina_donde_empieza_el_campo_siguiente(self):
        """En cada formato, con el texto en el primer campo, en medio y al final, con y sin comillas."""
        malas = []
        textos = ['llave del rack', 'clave wifi X', 'clave wifi Planta', 'Contraseña en sobre', 'CLAVE NORTE', 'la llave', 'password',
                  'password vault', 'key del rack', 'PSK Planta norte', 'user / Finanzas', 'Token: SRV-WEB', 'clave de wifi ' + FUERTE]
        for formato, (familia, cmd, antes, sep, campo, otros) in self.CAMPOS.items():
            for i in (0, 2, len(otros)):
                for texto in textos:
                    for cita in ('', '"'):
                        if formato == 'export' and not cita and ' ' in texto:
                            continue   # /export siempre cita lo que lleva espacios
                        x = antes + sep.join(otros[:i] + (campo % (cita + texto + cita),) + otros[i:])
                        ini, fin = x.index(texto), x.index(texto) + len(texto)
                        r = N.Redactor()
                        r.start_block(familia, cmd)
                        y = r.process(x, 1)
                        tabla = y
                        for a, b, _t in C.valores(y, False, libre='table'):
                            tabla = tabla[:a] + '*' * (b - a) + tabla[b:]
                        for modo, z in (('leida', y), ('tabla', tabla), ('con lector', K.tapar_con_lector(y)[0]),
                                        ('cruda', N.raw_candidate_redact(_Cuenta(), y))):
                            if not (z.startswith(x[:ini]) and z.endswith(x[fin:])) or FUERTE in z and modo != 'leida':
                                malas.append((formato, modo, x, z))
        self.assertEqual(malas[:12], [], len(malas))
        # cada campo se mira aparte: la clave de uno posterior también se tapa
        x = ' 0  comment=llave del rack name=ether5 note=clave de ' + FUERTE
        self.assertNotIn(FUERTE, cruda(N, x))
        self.assertIn(' name=ether5 ', cruda(N, x))
        # y un '=' dentro de la clave no es otro campo
        for texto, v in (('clave de wifi Zx7=kQm41', 'kQm41'), ('clave wifi=Norte9', 'Norte9')):
            y = cruda(N, ' 0  comment=%s name=ether5 type=ether' % texto)
            self.assertNotIn(v, y)
            self.assertTrue(y.endswith(' name=ether5 type=ether'), y)

    def test_clave_de_hsrp_tecleada_en_nxos(self):
        """'authentication V' es una clave solo dentro del grupo HSRP: en (config-if-hsrp), o con su sangría."""
        def en(modo, x):
            r = N.Redactor()
            r.start_block('cisco', '')
            return r.redact_command(x, 1, modo)

        for v in VALORES.values():
            if ' ' not in v:
                self.assertEqual(en('(config-if-hsrp)', 'authentication ' + v), 'authentication <REDACTED:password>')
        for x in ('authentication md5', 'authentication text', 'authentication open'):
            self.assertEqual(en('(config-if-hsrp)', x), x)
        self.assertEqual(en('(config-if)', 'authentication periodic'), 'authentication periodic')
        self.assertEqual(en('(config-if)', 'authentication Norte'), 'authentication Norte')

    def test_lo_tecleado_se_mira_como_se_escribio(self):
        """Al completar las abreviaturas puede aparecer una palabra clave que nadie escribió."""
        for x in ('logging message 106023 level 4', 'logging message Planta2026 x'):
            self.assertIn('message-digest-key', R.expand_typed_keywords(x))
            self.assertNotIn('<REDACTED', tecleada(N, x))
        self.assertNotIn(PALABRA, tecleada(N, 'usern u9 priv 15 sec ' + PALABRA))

    def test_el_tiempo_crece_con_el_tamano(self):
        """Una línea ocho veces más larga no tarda cincuenta veces más, con cada forma de repetir una clave."""
        formas_l = ('password Zx%dkQm ', 'key=Valor%dx ', 'auth md5 ', 'key', 'key-', '"key v%d" ', '"psk":"Va%dlor",', 'clave x ',
                    '<password>v%dKq</password>', 'logged command:username u password 0 Zk%dRw;', 'encrypted 7 ', 'key: ', 'psk=')
        for f in formas_l:
            t = []
            for largo in (5000, 40000):
                x = 'crypto key ' + ''.join(f % i if '%' in f else f for i in range(largo // len(f)))
                mejor = []
                for _ in range(2):
                    olvidar()
                    a = time.process_time()
                    conf(N, x)
                    cruda(N, x)
                    mejor.append(time.process_time() - a)
                t.append(min(mejor))
            self.assertLess(t[1], max(50 * t[0], 1.5), (f, t))


class TestTextoLibre(unittest.TestCase):
    """Descripciones, notas y banners: es clave la palabra escrita como sintaxis o la que precede a un valor que no puede
    ser un nombre."""

    LUGARES = (' description {k} {v}', ' description AP sitio1 {k} {v}', ' description {k}: {v}',
               'snmp-server location X {k} {v}', 'access-list LAN_in remark {k} {v}',
               'banner motd ^C acceso {k} {v} ^C', '<descr><![CDATA[{k} {v}]]></descr>')
    ESCRITA = ('{w}', '{W}', '{Cw}', 'WPA2-{W}', 'wifi_{w}', 'VPN_{W}', 'Radius{Cw}', 'wifi-{w}', 'wifi.{w}', '{w}1')

    def test_un_valor_que_no_puede_ser_un_nombre_se_tapa(self):
        malas = []
        for w in sorted(C.RAICES - {'pw', 'pwd', 'pmk', 'idtoken'}) + ['pre-shared-key']:
            for e in self.ESCRITA:
                k = e.replace('{w}', w).replace('{W}', w.upper()).replace('{Cw}', w.capitalize())
                for lugar in self.LUGARES:
                    x = lugar.replace('{k}', k).replace('{v}', FUERTE)
                    fam = ('pfsense', 'config.xml') if x[0] == '<' else ('cisco', 'show running-config')
                    if FUERTE in conf(N, x, *fam):
                        malas.append(x)
        self.assertEqual(malas, [])

    def test_en_una_tabla_se_tapa_del_mismo_largo(self):
        """Los lectores de 'show interfaces description' y 'status' cortan por columna."""
        x = 'Gi1/0/9    up    up     AP WPA2-PSK %s   ' % FUERTE
        self.assertEqual([x[a:b] for a, b, _t in C.valores(x, False, libre='table')], [FUERTE])

    # Todo lugar donde una persona escribe un texto: (familia, comando, línea)
    IOS, ROS, EDGE, PF = (('cisco', 'show running-config'), ('routeros', '/export'),
                          ('edgeos', 'show configuration commands'), ('pfsense', 'config.xml'))
    ESCRITOS = [(f, x) for f, xs in (
        (IOS, (' description {t}', ' neighbor 10.1.1.1 description {t}', 'access-list X remark {t}', 'snmp-server location {t}',
               'snmp-server contact "{t}"', 'banner motd ^C {t} ^C', ' message-of-the-day value {t}', ' ap location {t}',
               ' full-name {t}', ' label {t}', ' alias "{t}"', ' port-name {t}', ' action 1.0 syslog msg "{t}"',
               ' action 1.0 puts "{t}"', ' wlan-name {t}', ' ssid {t}', ' name {t}')),
        (('hios', 'show running-config'), ('system location "{t}"', 'snmp location "{t}"', 'name "{t}"', 'port-name "{t}"')),
        (('aireos', 'show run-config commands'), (' ap location "{t}" AP9', ' netuser description u9 "{t}"',
                                                  ' wlan apgroup description X "{t}"', ' snmp syscontact "{t}"')),
        (EDGE, ("set firewall name X rule 10 description '{t}'", "set system login banner pre-login '{t}'",
                "set system login user u9 full-name '{t}'", "set service snmp location '{t}'", '/* {t} */')),
        (ROS, ('add address=10.1.1.1 comment="{t}" list=L1', 'set [ find ] comment="{t}" disabled=no', 'set note="{t}"',
               'set contact="{t}" location="{t}"', ';;; {t}', 'add log=yes log-prefix="{t}"')),
        (PF, ('<descr>{t}</descr>', '<descr><![CDATA[{t}]]></descr>', '<description>{t}</description>', '<syscontact>{t}</syscontact>',
              '<syslocation>{t}</syslocation>', '<label>{t}</label>', '<detail>{t}</detail>')),
    ) for x in xs]
    TEXTOS = ('Token {v}', 'clave {v}', 'Llave: {v}', 'password {v}', 'Community: {v}', 'PIN {v}', 'secret {v}', 'key {v}')

    def test_un_texto_no_es_una_orden(self):
        """Ningún texto cuenta en SEC-01 ni se registra; lo que podría ser un nombre se tapa ahí y no en el resto del paquete."""
        malas = []
        for (familia, cmd), lugar in self.ESCRITOS:
            for texto in self.TEXTOS:
                for v in ('SRV-WEB', 'LAN_in', 'Planta4', FUERTE):
                    r = N.Redactor()
                    r.start_block(familia, cmd)
                    x = lugar.replace('{t}', texto.replace('{v}', v))
                    y = r.process(x, 1)
                    if [e for e in r.events if e[5] == 'secret'] or {(a, b) for a, b, _n in r.values} != (
                            {(v, 'candidate')} if v == FUERTE and v not in y else set()) or v == FUERTE and v in y:
                        malas.append((x, y))
        self.assertEqual(malas, [])

    def test_solo_una_orden_cuenta_en_sec01(self):
        for x, orden in ((' password {v}', True), (' key 7 {v}', True), (' pre-shared-key {v}', True), (' foo-psk {v}', False),
                         (' CLAVE_WIFI {v}', False), (' pin {v}', False), (' clave {v}', False)):
            r = N.Redactor()
            r.start_block('cisco', 'show running-config')
            self.assertNotIn(FUERTE, r.process(x.replace('{v}', FUERTE), 1))
            self.assertEqual([e[5] for e in r.events], ['secret' if orden else 'candidate'], x)
            self.assertIn(FUERTE, [v for v, _t, _n in r.values], x)   # no puede ser un nombre: se busca en todo el paquete


# -----------------------------------------------------------------------------
# Capturas de punta a punta
# -----------------------------------------------------------------------------

# Encabezado con que se reconoce cada equipo, su prompt y el comando de su configuración
EQUIPOS = collections.OrderedDict([
    ('ios', ('lab-ios#', 'show running-config', '''lab-ios#show version
Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E5, RELEASE SOFTWARE (fc1)
lab-ios uptime is 5 weeks, 2 days, 1 hour, 3 minutes
cisco WS-C2960X-24TS-L (APM86XXX) processor (revision V02) with 524288K bytes of memory.
Processor board ID FOC0000L0AB
''', 'version 15.2\nhostname lab-ios\n')),
    ('nxos', ('lab-nx# ', 'show running-config', '''lab-nx# show version
Cisco Nexus Operating System (NX-OS) Software
Software
  BIOS: version 07.68
  NXOS: version 9.3(9)
Hardware
  cisco Nexus9000 C93180YC-EX chassis
  Device name: lab-nx
''', '!Command: show running-config\nversion 9.3(9) Bios:version 07.68\nhostname lab-nx\n')),
    ('asa', ('lab-asa# ', 'show running-config', '''lab-asa# show version

Cisco Adaptive Security Appliance Software Version 9.14(3)18
lab-asa up 12 days 4 hours
Hardware:   ASA5516, 8192 MB RAM, CPU Atom C2000 series 2416 MHz, 1 CPU (8 cores)
Serial Number: JAD00000000
''', ': Saved\n:\nASA Version 9.14(3)18\n!\nhostname lab-asa\n')),
    ('edgeos', ('admin@lab-edge:~$ ', 'show configuration commands', '''admin@lab-edge:~$ show version
Version:      v2.0.9-hotfix.6
Build ID:     5574651
HW model:     EdgeRouter X 5-Port
''', 'set system host-name lab-edge\n')),
    ('routeros', ('[admin@lab-ros] > ', '/export', '''[admin@lab-ros] > /system identity print
  name: lab-ros
''', '# dec/08/2026 09:00:00 by RouterOS 6.49.10\n')),
    ('hios', ('(LAB-HIOS) #', 'show running-config', '''(LAB-HIOS) #show system info

System Description.........................Hirschmann Modular Industrial Switch HiOS-3A-09.0.04
System name................................LAB-HIOS
''', '')),
    ('aireos', ('(Cisco Controller) >', 'show run-config commands', '''(Cisco Controller) >show sysinfo

Manufacturer's Name.............................. Cisco Systems Inc.
Product Name..................................... Cisco Controller
Product Version.................................. 8.10.185.0
System Name...................................... lab-wlc
''', '')),
    ('ise', ('lab-ise/admin# ', 'show running-config', '''lab-ise/admin# show version

Cisco Application Deployment Engine OS Release: 3.2
ADE-OS Build Version: 3.2.0.401
Hostname: lab-ise
''', 'hostname lab-ise\n')),
    ('os10', ('lab-os10# ', 'show running-configuration', '''lab-os10# show version
Dell EMC Networking OS10 Enterprise
OS Version: 10.5.4.3
Build Version: 10.5.4.3.120
System Type: S4148F-ON
''', '! Version 10.5.4.3\nhostname lab-os10\n')),
    ('ftd', ('> ', '', '''> show version
-------------------[ lab-ftd ]--------------------
Model                     : Cisco Firepower 1140 Threat Defense (78) Version 7.0.5 (Build 72)
UUID                      : 00000000-0000-0000-0000-000000000000
----------------------------------------------------

''', '')),
])
XML_PF = '<?xml version="1.0"?>\n<pfsense>\n<version>21.7</version>\n' \
    '<system><hostname>lab-pf</hostname></system>\n%s\n</pfsense>\n'
# Una clave de cada forma, distinta en cada lugar
FORMAS_VALOR = collections.OrderedDict([
    ('fuerte', lambda i: 'Zx%03dkQm%02dpT' % (i, i % 89)),
    ('nombre', lambda i: 'Planta%04d' % (2001 + i)),
    ('palabra', lambda i: 'bombeo%s%snorte' % (chr(97 + i // 26), chr(97 + i % 26))),
    ('interfaz', lambda i: 'Vlan%04d' % (2001 + i)),
    ('base64', lambda i: 'Q2xhdmVQbG%sFudGE%02dMDI2=' % (chr(65 + i // 26) + chr(97 + i % 26), i % 97))])


def capturas(forma):
    """({archivo: texto}, [(valor, lugar)], [líneas que deben seguir]) de casos.txt con las claves de esa forma."""
    textos, valores, iguales, i = collections.OrderedDict(), [], [], 0
    for equipo, cmd, lugares in leer('casos.txt'):
        cuerpo = []
        for lugar in lugares:
            igual, comun = lugar.startswith('= '), lugar.endswith(' !C')
            x = lugar[2:] if igual else lugar[:-3] if comun else lugar
            while '{v}' in x:
                i += 1
                v = FORMAS_VALOR[forma](i)
                x = x.replace('{v}', v, 1)
                if not (comun and forma in ('palabra', 'interfaz')):
                    valores.append((v, '%s: %s' % (equipo, lugar)))
            if igual:
                iguales.append(x)
            cuerpo.append(x)
        if equipo == 'pfsense':
            textos['config-lab-pf.xml'] = XML_PF % '\n'.join(cuerpo)
            continue
        prompt, config, cabeza, inicio = EQUIPOS[equipo]
        t = textos.get(equipo + '.txt', cabeza)
        if cmd == 'tecleado (config)':
            modo = prompt.rstrip('#> ') + '(config)#'
            t += '%sconfigure terminal\n%s%send\n' % (prompt, ''.join('%s%s\n' % (modo, x) for x in cuerpo), modo)
        elif cmd == 'tecleado':
            t += ''.join('%s%s\n' % (prompt, x) for x in cuerpo)
        else:
            es_conf = cmd == 'config'
            t += '%s%s\n%s%s\n' % (prompt, config if es_conf else cmd, inicio if es_conf else '', '\n'.join(cuerpo))
        textos[equipo + '.txt'] = t + ('end\n' if cmd == 'config' and equipo in ('ios', 'ise') else '')
    for equipo, (prompt, _c, _t, _i) in EQUIPOS.items():
        if equipo + '.txt' in textos:
            textos[equipo + '.txt'] += prompt + '\n'
    return textos, valores, iguales


class Base(unittest.TestCase):

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='ctx_')
        self.addCleanup(shutil.rmtree, N.fs_path(self.work), True)

    def correr(self, textos, **opciones):
        """La corrida de {archivo: texto} y {archivo de salida: texto}, con el interior de los .zip y .xlsx."""
        d = tempfile.mkdtemp(dir=self.work)
        os.makedirs(os.path.join(d, 'in'))
        for nombre, t in textos.items():
            with open(os.path.join(d, 'in', nombre), 'w', encoding='utf-8', newline='') as fh:
                fh.write(t)
        with contextlib.redirect_stdout(io.StringIO()):
            run = N.run_pipeline(N.Options([os.path.join(d, 'in')], os.path.join(d, 'out'), include_raw=True, quiet=True,
                                           run_time=N.SELFTEST_RUN_TIME, **opciones))
        return run, N._read_all_outputs(os.path.join(d, 'out'))


class TestCasos(Base):
    """Los casos del dictamen de secretos, juntos en una captura por plataforma, con cada forma de clave."""

    def test_ninguna_clave_a_la_vista(self):
        for forma in FORMAS_VALOR:
            with self.subTest(forma):
                textos, valores, iguales = capturas(forma)
                self.assertGreater(len(valores), 150)
                run, salidas = self.correr(textos)
                self.assertIn(run.exit_code, (0, 2), (forma, run.secret_scan))
                todo = '\n'.join(salidas.values())
                self.assertEqual([x for v, x in valores if v in todo], [], forma)
                self.assertEqual([x for x in iguales if x.strip() not in todo], [], forma)
                self.assertEqual(len(run.tables['devices']), len(textos), [d['device_id'] for d in run.tables['devices']])
                lineas = {(f, k) for f, t in textos.items() for k, x in enumerate(t.split('\n'), 1)
                          if x.endswith(tuple(iguales))}
                self.assertGreaterEqual(len(lineas), len(iguales))
                self.assertEqual([r for r in run.tables['redactions'] if (r['file'], int(r['line'])) in lineas], [], forma)



class TestNombresDePuntaAPunta(Base):
    """Un equipo cuya lista, objeto o interfaz se llama como una clave da lo mismo que con otro nombre."""

    ASA = """{h}# show version

Cisco Adaptive Security Appliance Software Version 9.14(3)18
{h} up 12 days 4 hours
Hardware:   ASA5516, 8192 MB RAM, CPU Atom C2000 series 2416 MHz, 1 CPU (8 cores)
Serial Number: JAD00000000
{h}# show running-config
: Saved
:
ASA Version 9.14(3)18
!
hostname {h}
interface GigabitEthernet1/1
 nameif WAN
 security-level 0
 ip address 198.51.100.2 255.255.255.240
!
interface GigabitEthernet1/2
{d} nameif {i}
 security-level 100
 ip address 172.17.1.1 255.255.255.0
!
interface GigabitEthernet1/3
 nameif CTRL
 security-level 70
 ip address 192.168.50.1 255.255.255.0
!
object network {o}
 host 172.17.1.7
object network WEB
 host 192.168.50.20
object-group network G_{o}
 network-object object {o}
access-list {a} extended permit tcp object {o} 192.168.50.0 255.255.255.0 eq 502
access-list {a} extended permit tcp object-group G_{o} 192.168.50.0 255.255.255.0 eq telnet
access-list {a} extended permit ip any any
access-list CTRL_in extended deny ip any4 any4 log
nat ({i},WAN) source static {o} {o} destination static WEB WEB
nat (CTRL,WAN) source dynamic any interface
object network WEB
 nat (CTRL,WAN) static interface service tcp 443 443
access-group {a} in interface {i}
access-group CTRL_in in interface CTRL
route WAN 0.0.0.0 0.0.0.0 198.51.100.1 1
: end
{h}#
"""
    ZONAS = 'device,interface_or_zone,domain\n*,WAN,EXTERNAL\n*,CTRL,OT\n'
    TABLAS = ('acl_entries', 'nat_rules', 'objects', 'interfaces', 'routes')

    def equipos(self, nombres, descripcion=''):
        zonas = os.path.join(self.work, 'zonas.csv')
        with open(zonas, 'w', encoding='utf-8') as fh:
            fh.write(self.ZONAS + ''.join('*,%s,IT\n' % n for t in nombres for n in t[2:]))
        textos = collections.OrderedDict()
        for k, (a, o, i) in enumerate(nombres):
            h = 'lab-asa-%03d' % k
            textos[h + '.txt'] = self.ASA.replace('{h}', h).replace('{a}', a).replace('{o}', o).replace('{i}', i).replace(
                '{d}', descripcion and ' description %s\n' % descripcion)
        return self.correr(textos, zones=zonas)[0]

    def resumen(self, run, equipo):
        """Los hallazgos por verificación, las filas por tabla y los secretos de un equipo."""
        de = [f for f in run.tables['findings'] if f['device_id'] == equipo and f['check'][:3] in ('FW-', 'SEC')]
        return (collections.Counter(f['check'] for f in de),
                {t: sum(1 for r in run.tables.get(t, []) if r['device_id'] == equipo) for t in self.TABLAS},
                [r['type'] for r in run.tables['redactions'] if r['device_id'] == equipo],
                sorted((c['check'], c['evaluated'], c['reason']) for c in run.tables['checks_coverage']
                       if c['device_id'] == equipo and c['check'][:3] == 'FW-'))

    def test_mismos_hallazgos_y_filas(self):
        ws = [formas(w)[k % 8] for k, w in enumerate(palabras()) if w.isascii()]
        n = len(ws)
        nombres = [('LAN_in', 'SRV_WEB', 'LAN')] + [(ws[k], ws[(k + 7) % n], ws[(k + 19) % n]) for k in range(n)]
        run = self.equipos(nombres)
        self.assertEqual(len(run.tables['devices']), n + 1)
        base = self.resumen(run, 'lab-asa-000')
        self.assertTrue({'FW-01', 'FW-04', 'FW-10'} <= set(base[0]), base[0])
        self.assertEqual(base[1]['acl_entries'], 4)
        distintos = [(t, r) for k, t in enumerate(nombres) for r in [self.resumen(run, 'lab-asa-%03d' % k)] if r != base]
        # Dos nombres iguales a la palabra exacta de una regla con nombre se siguen tapando, como antes, con su SEC-01
        self.assertEqual([x for x in distintos if not {'secret', 'pre-shared-key'}.intersection(y.lower() for y in x[0])], [])
        self.assertLessEqual(len(distintos), 6)

    def test_una_descripcion_no_borra_un_nombre(self):
        for d in ('Token LAN_in', 'enlace clave SRV_WEB', 'LLAVE LAN'):
            run = self.equipos([('LAN_in', 'SRV_WEB', 'LAN')], d)
            t = run.tables
            self.assertEqual({r['acl'] for r in t['acl_entries']}, {'LAN_in', 'CTRL_in'}, d)
            self.assertNotIn('<REDACTED', json.dumps([t['findings'], t['objects'], t['acl_entries']]), d)
            self.assertEqual([f for f in t['findings'] if f['check'] == 'SEC-01'], [], d)


class TestTextoDePuntaAPunta(Base):
    """El comentario de una regla o una descripción no dejan la corrida sin paquete ni borran un nombre."""

    TEXTOS = ('Key servers: SRV01', 'PIN: Bomba7', 'Token: SRV-OTP', 'Community: VLAN10', 'Password: Colmena2031',
              'Clave: acceso VPN', 'Llave VPN: Planta Norte', 'user/pass: admin/Colmena77', 'Password: ' + FUERTE)

    def test_el_comentario_de_una_regla(self):
        asa = EQUIPOS['asa'][2] + 'lab-asa# show access-list\naccess-list CTRL_in; 9 elements; name hash: 0x1\n' + ''.join(
            'access-list CTRL_in line %d remark %s\naccess-list CTRL_in line %d extended permit tcp any host 10.1.1.%d eq 443 '
            '(hitcnt=0) 0x%08x\n' % (2 * i + 1, x, 2 * i + 2, i + 1, i) for i, x in enumerate(self.TEXTOS)) + 'lab-asa# \n'
        pf = '[2.7.2-RELEASE][admin@lab-pf.example]/root: pfctl -sr\n' + ''.join(
            'pass in quick on em%d inet proto tcp from any to 10.1.1.%d port = https flags S/SA keep state label "USER_RULE: %s"\n'
            % (i % 3, i + 1, x) for i, x in enumerate(self.TEXTOS)) + '[2.7.2-RELEASE][admin@lab-pf.example]/root: \n'
        for nombre, t in (('asa.txt', asa), ('pf.txt', pf)):
            run, salidas = self.correr({nombre: t})
            self.assertIn(run.exit_code, (0, 2), (nombre, run.secret_scan))
            todo = '\n'.join(salidas.values())
            self.assertEqual([v for v in ('SRV01', 'Bomba7', 'SRV-OTP', 'Colmena2031', 'Colmena77', FUERTE) if v in todo], [], nombre)
            self.assertIn('<REDACTED:candidate>', todo)
            self.assertEqual([f for f in run.tables['findings'] if f['check'] == 'SEC-01'], [])

    ROS = '''# dec/08/2026 09:00:00 by RouterOS 6.49.10
/interface ethernet
set [ find default-name=ether1 ] comment="llave {v}" name=WAN
/ip firewall address-list
add address=10.54.7.7 comment="clave {v}" list={v}
/ip firewall filter
add action=accept chain=forward comment="PIN {v}" dst-address-list={v} dst-port=502 protocol=tcp
/ip address
add address=10.54.0.1/24 interface=WAN network=10.54.0.0
/system identity
set name=lab-ros9
'''

    def test_interfaz_con_nombre_de_clave_en_print_detail(self):
        """El lector ve la misma interfaz, apagada y con IP: ST-03 sale igual que con otro nombre."""
        P = '[admin@lab-ros-9] > '
        for forma in ('detail', 'terse'):
            for nombre in ('ENLACE NORTE', 'KEY NORTE', 'PSK SUR', 'TOKEN Planta2026'):
                n = '"%s"' % nombre if forma == 'detail' or ' ' in nombre else nombre
                run, _salidas = self.correr({'a.txt': '\n'.join([
                    P + '/system identity print', '  name: lab-ros-9', P + '/interface print ' + forma,
                    'Flags: D - dynamic, X - disabled, R - running, S - slave ',
                    ' 0     name=%s type="ether" mtu=1500 actual-mtu=1500' % n,
                    ' 1  R  name="ether2" type="ether" mtu=1500 actual-mtu=1500',
                    P + '/ip address print', 'Flags: X - disabled, I - invalid, D - dynamic ',
                    ' #   ADDRESS            NETWORK         INTERFACE',
                    ' 0   10.54.0.1/24       10.54.0.0       %s' % nombre, P]) + '\n'})
                self.assertIn(run.exit_code, (0, 2))
                self.assertEqual(len([f for f in run.tables['findings'] if f['check'] == 'ST-03']), 1, (forma, nombre))
                self.assertEqual([r['interface'] for r in run.tables['interfaces'] if 'type=' in r['interface']], [])

    def test_un_comentario_no_borra_los_campos_que_siguen(self):
        """RouterOS 'print terse' y 'detail': con cualquier comentario o nombre salen la misma interfaz, la misma IP y ST-03."""
        P = '[admin@lab-ros-9] > '

        def tablas(texto, nombre, forma):
            uno = {'terse': ' 0    comment=%s name=%s default-name=ether5 type=ether mtu=1500' % (texto, nombre),
                   'detail': ' 0     ;;; %s\n       name="%s" default-name="ether5" type="ether" mtu=1500' % (texto, nombre)}[forma]
            run, salidas = self.correr({'a.txt': '\n'.join([
                P + '/system identity print', '  name: lab-ros-9', P + '/interface print ' + forma, uno,
                ' 1  R comment=enlace WAN name=ether2 default-name=ether2 type=ether mtu=1500', P + '/ip address print terse',
                ' 0   comment=%s address=10.54.0.1/24 network=10.54.0.0 interface=%s' % (texto, nombre),
                ' 1   address=10.54.1.1/24 network=10.54.1.0 interface=ether2', P]) + '\n'})
            self.assertIn(run.exit_code, (0, 2))
            return (sorted((r['interface'].split()[0], r['ipv4'], r['oper_status']) for r in run.tables['interfaces']),   # sin orden: P-MK une los tapados al final
                    [f['check'] for f in run.tables['findings']]), '\n'.join(salidas.values())

        for forma in ('terse', 'detail'):
            bien, _todo = tablas('enlace del rack', 'ether5', forma)
            self.assertIn('ST-03', bien[1])
            for texto in ('llave del rack', 'clave wifi X', 'clave de wifi ' + FUERTE, 'password'):
                hay, todo = tablas(texto, 'ether5', forma)
                self.assertEqual(hay, bien, (forma, texto))
                self.assertNotIn(FUERTE, todo)
            self.assertEqual(tablas('enlace', 'CLAVE NORTE', forma)[0], (
                sorted(('CLAVE',) + x[1:] if x[0] == 'ether5' else x for x in bien[0]), bien[1]), forma)

    def test_un_comentario_no_borra_el_nombre_de_una_lista(self):
        """Tampoco si el nombre tiene la forma de una clave."""
        for v in ('SRV-WEB', 'CORP_LAN', 'Planta2026', FUERTE):
            run, salidas = self.correr({'lab-ros9.rsc': self.ROS.replace('{v}', v)})
            self.assertIn(run.exit_code, (0, 2), (v, run.secret_scan))
            todo = '\n'.join(t for a, t in salidas.items() if 'configs_sanitized' in a)
            self.assertIn(' list=%s' % v, todo)
            self.assertIn('dst-address-list=%s ' % v, todo)
            self.assertNotIn('llave ' + v, todo)
            self.assertEqual([f for f in run.tables['findings'] if f['check'] == 'SEC-01'], [], v)

    def test_lo_que_no_puede_ser_un_nombre_se_busca_en_todo_el_paquete(self):
        """Reconocido por parecido y repetido en una descripción, sin palabra clave al lado."""
        for v in (FUERTE, 'a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b9'):
            for x in (' foo x-psk ' + v, ' description clave ' + v):
                t = 'lab-sw-7#show running-config\nBuilding configuration...\n\nversion 15.2\nhostname lab-sw-7\ninterface Vlan8\n%s\n' \
                    'interface Vlan9\n description enlace %s respaldo\nend\n\nlab-sw-7#\n' % (x, v)
                if v != FUERTE and 'description' in x:
                    continue   # en un texto, 32 cifras hexadecimales pueden ser un identificador
                run, salidas = self.correr({'a.txt': t})
                self.assertIn(run.exit_code, (0, 2), x)
                self.assertEqual([a for a, s in salidas.items() if v in s], [], x)
                self.assertEqual([f for f in run.tables['findings'] if f['check'] == 'SEC-01'], [], x)

    def test_una_palabra_con_cifras_se_busca_en_todo_el_paquete_salvo_que_sea_un_nombre(self):
        """'Colmena2031' anunciada como clave y repetida sin anuncio, y la misma palabra cuando nombra algo del equipo."""
        repite = 'interface Vlan9\n description enlace {v} respaldo\nip access-list extended ACL9\n remark paso {v}\n permit ip any any\n'
        nombra = ('ip access-list extended {v}\n permit ip any any\n', 'vlan 7\n name {v}\n', 'username {v} privilege 15\n',
                  'route-map {v} permit 10\n')
        for v in ('Colmena2031', 'bombeo99', 'PLANTANORTE12'):
            for anuncio in ('interface Vlan8\n description clave {v}\n', 'interface Vlan8\n foo x-psk {v}\n',
                            'banner motd ^C\nPassword: {v}\n^C\n'):
                orden = 'banner' in anuncio   # 'Password: X' en un banner es una regla con nombre, como en la 1.6.0
                for nombre in ('',) if orden else ('',) + nombra:
                    t = 'lab-sw-7#show running-config\nBuilding configuration...\n\nversion 15.2\nhostname lab-sw-7\n' \
                        '%s%s%send\n\nlab-sw-7#\n' % (anuncio, repite, nombre)
                    run, salidas = self.correr({'a.txt': t.replace('{v}', v)})
                    self.assertIn(run.exit_code, (0, 2), (anuncio, nombre))
                    if not orden:
                        self.assertEqual([f for f in run.tables['findings'] if f['check'] == 'SEC-01'], [])
                    hay = [a for a, s in salidas.items() if v in s]
                    if nombre:   # sigue en su sitio
                        limpia = [s for a, s in salidas.items() if 'configs_sanitized' in a and a.endswith('.txt')]
                        self.assertIn(nombre.replace('{v}', v).split('\n')[0 if 'vlan' not in nombre else 1], limpia[0])
                    else:
                        self.assertEqual(hay, [], anuncio)
        for v in ('Vlan2026', 'Gi1/0/12', 'ab12', 'SRV01', 'switch1', 'abcdefgh', '12345678'):
            self.assertFalse(C.depurable(v), v)

    def test_sin_configuracion_un_candidato_no_prueba_que_se_reviso(self):
        run, salidas = self.correr({'a.txt': EQUIPOS['ios'][2] + 'lab-ios#show interfaces description\n'
                                    'Interface                      Status         Protocol Description\n'
                                    'Vl9                            up             up       Token SRV-WEB\nlab-ios#\n'})
        self.assertNotIn('SRV-WEB', '\n'.join(salidas.values()))
        self.assertEqual({r['class'] if 'class' in r else r['classification'] for r in run.tables['redactions']}, {'candidate'})
        self.assertEqual([c['evaluated'] for c in run.tables['checks_coverage'] if c['check'] == 'SEC-01'], ['no'])


class TestNombresPropios(Base):
    """El nombre de una regla, una política, una zona, un objeto o un grupo se escribe igual en todas las salidas del equipo: tras
    una palabra clave se tapa lo que tiene forma de clave y, con un número, la palabra con cifras; sin ellas queda a la vista."""

    CLAVES = ('Clave', 'clave', 'CLAVE', 'Llave', 'Contraseña', 'Password', 'Token')
    NOMBRES = [f.replace('{k}', k) for k in CLAVES for f in ('{k} Bancaria', '{k} WiFi', '{k}: WiFi', 'Portal {k} Azul',
                                                           'cambio de {k} AD', '{k}', '{k}-WiFi', '{k} red 10.1.1.1')]
    SEGURAS = (FUERTE, 'CANARYwgPrivKey' + 'B' * 28 + '=', 'a1b2c3d4e5f60718293a4b5c6d7e8f90', 'A1B2C3D4E5F60718293A4B5C6D7E8F90')
    DUDOSAS = ('Girasol2031', 'Girasol2032', 'Admin123', 'Xk29fj3', 'WiFi2', '48213377', '2026')
    CON_CLAVE = [(f.replace('{k}', k), v) for k, f, v in itertools.product(
        CLAVES, ('{k} {v}', '{k}: {v}', 'Portal {k} {v} Azul'), SEGURAS + DUDOSAS)]
    # remark, encabezado y desglose
    LUGARES = {
        'ftd': ('access-list CSM_FW_ACL_ remark rule-id 268435457: L7 RULE: {n}',
                'access-list CSM_FW_ACL_ line 9 remark rule-id 268435457: L4 RULE: {n}',
                'access-list CSM_FW_ACL_ line 8 remark rule-id 268435457: ACCESS POLICY: {n} - Mandatory',
                '-----------------[ Rule: {n} ]------------------', '[ Rule: {n}]-', '[ Rule: {n}',
                '====================[ {n} ]====================',
                '    Source Zones          : {n}', '    Destination Networks  : {n} (10.1.1.0/24)'),
        'fortigate': ('    edit "{n}"', '        set name "{n}"', '        set srcintf "{n}"', '        set dstaddr "{n}" "SRV-WEB"',
                      '        set member "SRV-WEB" "{n}"'),
    }

    @staticmethod
    def vistas(x):
        """La línea en la salida cruda y en la de un comando con lector."""
        return cruda(N, x), K.tapar_con_lector(x)[0]

    def test_un_nombre_se_escribe_igual_en_todas_partes(self):
        malas = []
        C.NUMEROS.clear()
        marcas = dict([(v, '<REDACTED:candidate>') for v in self.SEGURAS] +
                      [(v, '<REDACTED:candidate%d>' % i) for i, v in enumerate(self.DUDOSAS, 1)])   # el orden en que aparecen
        for equipo, lugares in self.LUGARES.items():
            for lugar in lugares:
                for n, v in [(n, '') for n in self.NOMBRES] + self.CON_CLAVE:
                    x, y = (lugar.replace('{n}', n.replace('{v}', z)) for z in (v, marcas.get(v, '')))
                    malas += [(equipo, x, z) for z in self.vistas(x) + self.vistas(y) if z != y]   # y lo ya tapado no cambia
        self.assertEqual(malas, [])

    def test_la_marca_con_numero_se_reconoce_como_marca(self):
        """Quien busca una marca trata '<REDACTED:candidate2>' como a '<REDACTED:candidate>'."""
        def ve(lugar, n):
            x = lugar.replace('{n}', n)
            ys = [y for c in (False, True) for y in (C.tapar(x, c), D.vistos(x, c))] + [conf(N, x)] + list(self.vistas(x))
            return [re.sub('candidate2?>', '@', str(y)) for y in ys]
        malas = []
        for lugar in [x for xs in self.LUGARES.values() for x in xs] + [
                x.replace('{t}', '{n}') for _f, x in TestTextoLibre.ESCRITOS] + [' password {n}', 'snmp-server community {n} RO']:
            for k in ('Clave ', 'Password: ', 'token ', 'key ', ''):
                x = lugar.replace('{n}', k + '{n}')
                if ve(x, '<REDACTED:candidate2>') != ve(x, '<REDACTED:candidate>'):
                    malas.append((x, ve(x, '<REDACTED:candidate2>')))
        self.assertEqual(malas, [])

    def test_el_comentario_de_una_regla_se_escribe_igual_en_sus_dos_salidas(self):
        """ASA y pfSense: el comentario es un texto libre; lo que se tapa en una salida se tapa en la otra."""
        malas = []
        for uno, otro in (('access-list X remark {n}', 'access-list X line 1 remark {n}'),
                          ('<descr>{n}', '@5 pass in quick on em1 label "USER_RULE: {n}" label "id:17"')):
            for n, v in [(n, '-') for n in self.NOMBRES] + [x for x in self.CON_CLAVE if x[1] != '2026']:
                n = n.replace('{v}', v)
                a, b = ([z[len(p.split('{n}')[0]):].split('"')[0] for z in self.vistas(p.replace('{n}', n))] for p in (uno, otro))
                if a != b or v != '-' and v in ''.join(a):
                    malas.append((n, a, b))
        self.assertEqual(malas, [])

    def test_una_regla_de_ftd_sale_una_sola_vez(self):
        """El desglose y la lista de acceso se unen por el nombre: con otro nombre, los mismos hallazgos y las mismas filas."""
        with open(os.path.join(SAMPLES, '01_ftd_lab-ftd-01.txt'), encoding='utf-8') as fh:
            texto = fh.read()

        def resumen(cambios, valores=()):
            t = texto
            for viejo, n in cambios:
                self.assertIn(viejo, t)
                t = t.replace(viejo, n)
            run, salidas = self.correr({'a.txt': t})
            todo = '\n'.join(salidas.values())
            self.assertEqual([v for v in valores if v in todo], [])
            reglas = run.tables['policy_rules']
            return (run.exit_code, sorted(f['check'] for f in run.tables['findings']), len(reglas),
                    len({r['rule_name'] for r in reglas}), sorted((c['check'], c['evaluated']) for c in run.tables['checks_coverage']))
        # dos reglas a la vez, la política, la zona y la red del desglose
        for lugar in (('IT-to-OT-SCADA-ANY', 'Legacy-Telnet-OT'), ('LAB-ACP',), (': IT_USERS',), (': NG_IT_USERS',)):
            def nombres(*vs):
                return [(x, x[:2] * (x[0] == ':') + v) for x, v in zip(lugar, vs)]
            igual = resumen(nombres('Zona Norte', 'Zona Sur'))
            for uno, otro in (('Clave Bancaria', 'Clave: WiFi'), ('Clave Sucursal2025', 'Clave Sucursal2026'),
                              ('Clave Xk29fj3', 'Clave ' + FUERTE), ('Clave ' + self.SEGURAS[1], 'Clave: ' + self.SEGURAS[2])):
                tapados = [x.split()[1] for x in (uno, otro) if x != 'Clave: WiFi' and x != 'Clave Bancaria']
                self.assertEqual(resumen(nombres(uno, otro), tapados), igual, (lugar, uno, otro))


    def test_los_eventos_del_fmc_nombran_la_misma_regla(self):
        """El CSV trae el nombre sin tapar y la política lo trae tapado: FL-03 sale igual que con otro nombre."""
        textos = {}
        for f in ('01_ftd_lab-ftd-01.txt', '08_fmc_connection_events_lab-ftd-01.csv'):
            with open(os.path.join(SAMPLES, f), encoding='utf-8', newline='') as fh:
                textos[f] = fh.read()

        def eventos(uno, otro):
            run, salidas = self.correr({f: t.replace('IT-to-OT-SCADA-ANY', uno).replace('Legacy-Telnet-OT', otro)
                                        for f, t in textos.items()})
            return collections.Counter(x['check'] for x in run.tables['finding_items']), '\n'.join(salidas.values())
        igual = eventos('Zona Norte', 'Zona Sur')[0]
        self.assertTrue(igual['FL-03'])
        for uno, otro in (('Sucursal2025', 'Sucursal2026'), (FUERTE, 'Admin123'), ('Xk29fj3', '48213377')):
            items, todo = eventos('Clave ' + uno, 'Clave ' + otro)
            self.assertEqual((items, [x for x in (uno, otro) if x in todo]), (igual, []))


class TestComparacion(Base):
    """--diff: el número de una marca sale del orden de lectura y no es un cambio."""

    ROS = """[admin@lab-ros] > /export
# 2026-06-01 10:00:00 by RouterOS 7.11.2
/interface ethernet
set [ find default-name=ether1 ] {nota}disabled=no
/interface gre
add name="{a}" remote-address=198.51.100.9 local-address=203.0.113.1
add name="{b}" remote-address=198.51.100.10 local-address=203.0.113.1
/ip address
add address=10.54.7.1/30 interface="{a}"
add address=10.54.8.1/30 interface="{b}"
/system identity
set name=lab-ros
[admin@lab-ros] > /interface print detail
Flags: D - dynamic, X - disabled, R - running, S - slave
 0  R  name="{a}" type="gre-tunnel" mtu=1476
 1     name="{b}" type="gre-tunnel" mtu=1476
[admin@lab-ros] > /ip address print
Flags: X - disabled, I - invalid, D - dynamic
 #   ADDRESS            NETWORK         INTERFACE
 0   10.54.7.1/30       10.54.7.0       {a}
 1   10.54.8.1/30       10.54.8.0       {b}
[admin@lab-ros] >
"""

    def test_una_linea_antes_no_cambia_los_nombres(self):
        for a, b in (('PSK ORIENTE7', 'PSK PONIENTE8'), ('Clave Norte2031', 'Clave Norte2032')):
            t = self.ROS.replace('{a}', a).replace('{b}', b)
            uno, _s = self.correr({'a.txt': t.replace('{nota}', '')})
            self.assertIn('10.54.8.1', [i['ipv4'] for i in uno.tables['interfaces']])
            for nota in ('', 'comment="Clave Nuevo2050" '):
                dos, _s = self.correr({'a.txt': t.replace('{nota}', nota)}, diff=os.path.join(uno.opts.output, 'export'))
                self.assertEqual([c for c in dos.tables['changes'] if c['category'] != 'scope'], [], (a, nota))

    def test_dos_filas_iguales_sin_el_numero(self):
        """No se pierde ninguna ni se inventa un cambio, en cualquier orden y con cualquier número."""
        def fila(n, estado, marca='<REDACTED:candidate%s>'):
            return {'device_id': 'd', 'interface': 'PSK ' + marca % n, 'oper_status': estado}

        def cambia(antes, despues):
            return [(c['change'], c['object'], c['before'], c['after'])
                    for c in comparacion.diff_rows({'interfaces': antes}, {'interfaces': despues})]
        nombre, sube = 'PSK <REDACTED:candidate>', ('oper_status=down', 'oper_status=up')
        filas = [fila(1, 'up'), fila(2, 'down'), fila(3, 'down')]
        for orden in itertools.permutations(range(3)):
            for numeros in ((1, 2, 3), (3, 1, 2), (7, 8, 9), ('', '', '')):   # '': un paquete anterior, sin números
                otras = [fila(n, filas[i]['oper_status']) for n, i in zip(numeros, orden)]
                self.assertEqual((cambia(filas, otras), cambia(otras, filas)), ([], []))
                self.assertEqual(cambia(otras, filas + [fila(4, 'up')]), [('added', nombre, '', '')])
                self.assertEqual(cambia(filas + [fila(4, 'up')], otras), [('removed', nombre, '', '')])
                self.assertEqual(cambia(otras, [fila(5, 'up'), fila(6, 'up'), fila(4, 'down')]), [('modified', nombre) + sube])
        # sin marca, dos filas con la misma clave son la misma: cuenta la última
        self.assertEqual(cambia([fila('', 'up', 'ether1%s')], [fila('', 'down', 'ether1%s'), fila('', 'up', 'ether1%s')]), [])


class TestEntradas(Base):
    """Lo que llega distinto de como lo escribe el equipo."""

    def ios(self, cuerpo, host='lab-sw-70'):
        return ('%s#show running-config\nBuilding configuration...\n\nversion 15.2\n!\nhostname %s\n!\n%s\n!\nend\n\n%s#\n'
                % (host, host, cuerpo, host))

    def test_comandos_abreviados(self):
        for a in ('sh', 'sho', 'show'):
            for largo in range(2, len('running-config') + 1):
                for x in (a + ' ' + 'running-config'[:largo], 'do %s %s | section vty' % (a, 'running-config'[:largo])):
                    self.assertTrue(R.es_config(x), x)
            for x in ('version', 'interfaces', 'route', 'startup-time'[:2], 'rtr'):
                self.assertFalse(R.es_config(a + ' ' + x), x)
        self.assertTrue(R.es_config('wr t'))
        self.assertFalse(R.es_config('write memory'))

    def test_valor_en_la_linea_siguiente(self):
        for x in ('snmp-server community', 'enable secret 0', 'username user1 privilege 15 password', ' password',
                  ' key-string 7', 'tacacs-server host 10.1.1.1 key', ' neighbor 10.1.1.1 password',
                  'radius-server key 0', ' pre-shared-key'):
            r = N.Redactor()
            r.start_block('cisco', 'show running-config')
            for v in (FUERTE, PALABRA):
                self.assertTrue(C.ESPERA_RE.match(x), x)
                self.assertNotIn(v, r.process(x, 1) + r.process(v, 2), x)
            self.assertEqual(r.process(x, 3) and r.process(' login local', 4), ' login local')

    def test_una_descripcion_con_script_no_borra_el_bloque(self):
        _run, salidas = self.correr({'a.txt': self.ios('interface Vlan10\n description Script de respaldo') +
                                     'lab-sw-70#show description\nprescripcion 1\nlab-sw-70#\n'})
        self.assertIn('description Script de respaldo', '\n'.join(salidas.values()))
        self.assertFalse(N.raw_block_secret_reason('show interfaces description'))
        self.assertTrue(N.raw_block_secret_reason('/system script print'))

    def test_nombre_del_archivo_con_la_clave(self):
        _run, salidas = self.correr({'respaldo-%s.txt' % FUERTE: self.ios('enable secret 0 ' + FUERTE) +
                                     'lab-sw-70#show clock\n10:00:00 UTC\nlab-sw-70#\n'})
        self.assertTrue([x for x in salidas if 'raw_sanitized/' in x])
        self.assertEqual([x for x, t in salidas.items() if FUERTE in x or FUERTE in t], [])

    def test_la_comprobacion_final_mira_los_nombres_de_archivo(self):
        class Corrida(object):
            secret_candidates = {}
            secret_values = {FUERTE: {'type': 'password', 'refs': []}}
        d = os.path.join(self.work, 'raw_sanitized')
        os.makedirs(d)
        with open(os.path.join(d, 'lab_%s_1.txt' % FUERTE), 'w') as fh:
            fh.write('nada\n')
        hits = N.SecretValueCheck(Corrida()).scan(self.work)
        self.assertEqual([(h[0], h[2]) for h in hits], [('raw_sanitized/(file name)', 'password')])
        self.assertEqual(N.SecretValueCheck(Corrida(), equipos=['lab_%s_1' % FUERTE]).scan(self.work), [])

    def test_direcciones_imposibles_no_detienen_la_corrida(self):
        """Una de cada tres direcciones de cada muestra deja de existir; hay paquete, y se avisa."""
        textos = {}
        for f in sorted(os.listdir(SAMPLES)):
            with open(os.path.join(SAMPLES, f), 'rb') as fh:
                raw = fh.read()
            if not f.endswith(('.txt', '.rsc')) or raw[:2] in (b'\xff\xfe', b'\xfe\xff'):
                continue
            k = [0]

            def otra(m):
                k[0] += 1
                return m.group(0) if k[0] % 3 else '372.' + m.group(1)
            textos[f] = re.sub(r'\b(?:10|172|192|198|203)\.(\d+\.\d+\.\d+)\b', otra, raw.decode('utf-8', 'replace'))
        self.assertGreater(len(textos), 20)
        run, salidas = self.correr(textos)
        self.assertEqual(run.exit_code, 2)
        self.assertTrue([w for w in run.logs if 'cannot exist' in w])
        self.assertIn('that cannot exist were left empty', salidas['export/reports/coverage.md'])
        malas = [r['ipv4'] for r in run.tables['interfaces'] if r['ipv4'].startswith('372.')]
        self.assertEqual(malas, [])

    def test_direccion_imposible_del_equipo_de_respaldo(self):
        with open(os.path.join(SAMPLES, '01_ftd_lab-ftd-01.txt'), encoding='utf-8') as fh:
            t = re.sub(r'(ip address \S+ \S+) standby \S+', r'\1', fh.read())
        i = t.index('Other host:')
        t = t[:i] + re.sub(r'\((?:10|203)\.(\d+\.\d+\.3)\)', r'(372.\1)', t[i:], count=1)
        self.assertIn('(372.', t)
        run, _salidas = self.correr({'a.txt': t})
        ips = [r['standby_ip'] for r in run.tables['interfaces'] if r['standby_ip']]
        self.assertTrue(ips)
        self.assertEqual([x for x in ips if x.startswith('372.')], [])

    def test_columna_de_claves_de_una_tabla_pegada(self):
        for sep in K.SEPARADORES:
            for titulo in ('Password', 'CONTRASEÑA', 'clave', 'psk', 'pwd'):
                t = [sep.join(x) for x in (('Equipo', 'IP', titulo, 'Sitio'), ('sw1', '10.1.1.1', PALABRA, 'norte'),
                                           ('sw2', '10.1.1.2', 'cisco', 'sur'))] + ['', sep.join(('a', 'b', 'cisco', 'd'))]
                out = [x for _n, x in K.tapar_columnas(list(enumerate(t)))]
                self.assertEqual(out[1:3], [sep.join(('sw1', '10.1.1.1', '<REDACTED:password>', 'norte')),
                                            sep.join(('sw2', '10.1.1.2', '<REDACTED:password>', 'sur'))])
                self.assertEqual((out[0], out[3:]), (t[0], t[3:]))

    def test_config_xml_por_seccion(self):
        """Una sección que no está en XML_PUBLICAS se tapa aunque sus nombres no digan nada."""
        linea = '\t<%s><item><magia>' + PALABRA + '</magia><enable>on</enable><puerto>443</puerto></item></%s>'
        for seccion in sorted(R.XML_PUBLICAS) + ['installedpackages', 'notifications', 'widgets', 'inventada']:
            r = N.Redactor()
            r.start_block('pfsense', 'config.xml')
            r.process('<pfsense>', 1)
            x = r.process(linea % (seccion, seccion), 2)
            self.assertEqual(PALABRA in x, seccion in R.XML_PUBLICAS, x)
            self.assertIn('<enable>on</enable><puerto>443</puerto>', x)
            self.assertEqual([e[5] for e in r.events], [] if seccion in R.XML_PUBLICAS else ['unlisted_section'])

    def test_comandos_cuyo_resultado_es_un_secreto(self):
        for x in ('wg showconf wg0', 'wg show wg0 dump', 'wg show all private-key', 'ip xfrm state', 'setkey -D', 'ps aux',
                  'ps -ef', 'crypto ca export TP pkcs12 x', 'crypto key export rsa K pem terminal 3des x',
                  'show key chain', 'show snmp'):
            self.assertTrue(N.raw_block_secret_reason(x), x)
        for x in ('show interfaces', 'show ip route', 'wg show', 'show processes', 'pfctl -s rules'):
            self.assertFalse(N.raw_block_secret_reason(x), x)


def rehacer_referencia(carpeta):
    """Guarda lo que hacía la versión anterior (en 'carpeta') sobre las mismas tablas."""
    for m in [m for m in sys.modules if m.split('.')[0] in ('netcap', 'netcap_parser')]:
        del sys.modules[m]
    sys.path.insert(0, os.path.join(carpeta, 'motor'))
    import netcap_parser as viejo
    por_lugar = collections.defaultdict(list)
    for x in sorted(tapadas_nombres(viejo)):
        lugar, _, nombre = x.rpartition('|')
        por_lugar[lugar].append(nombre)
    dato = {'version': viejo.__version__, 'nombres': {k: ' '.join(v) for k, v in por_lugar.items()},
            'claves': estado_claves(viejo)}
    with open(REFERENCIA, 'w', encoding='utf-8', newline='\n') as fh:
        json.dump(dato, fh, ensure_ascii=False, indent=0, sort_keys=True)
        fh.write('\n')


if __name__ == '__main__':
    if sys.argv[1:2] == ['referencia']:
        rehacer_referencia(sys.argv[2])
    else:
        unittest.main()
