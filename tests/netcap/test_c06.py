# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-06): EdgeOS en llaves (D-79), rutas estáticas de EdgeOS (D-80, D-92), administración expuesta a Internet en
pfSense y EdgeOS (D-103, D-111), firewall local entre equipos del mismo rol (D-117) y sintaxis de VyOS que no se lee (D-112). Solo
muestras sintéticas."""

import collections
import ipaddress
import os
import re
import types
import unittest

from tests.netcap.test_v150 import N, _Corrida
from netcap import copias  # noqa: E402
from netcap.redaccion import contexto  # noqa: E402

AQUI = os.path.dirname(os.path.abspath(__file__))
MUESTRAS = ('samples/inputs/04_edgeos_lab-wan-r1.txt', 'samples/inputs/14_v121_edgeos_lab-er-22.txt',
            'fixtures_v12/inputs/chk_edge_r5.txt', 'fixtures_v12/inputs/chk_edge_r6.txt',
            'fixtures_v12/inputs/sec_edgeos_er1.txt')

# Lo que las muestras no traen: valores con espacios, comillas y llaves dentro, un tag con espacios, nodos vacíos y datos tapados
RAROS = r'''set firewall group address-group SOPORTE address 203.0.113.10-203.0.113.40
set firewall group address-group SOPORTE description 'Mesa de ayuda'
set firewall group address-group VACIO
set firewall name WAN_LOCAL default-action drop
set firewall name WAN_LOCAL rule 20 action accept
set firewall name WAN_LOCAL rule 20 description 'abre { SSH } a "nadie" /* de prueba */'
set firewall name WAN_LOCAL rule 20 destination port 22
set firewall name WAN_LOCAL rule 20 protocol tcp_udp
set firewall name WAN_LOCAL rule 20 source group address-group SOPORTE
set firewall name WAN_LOCAL rule 30 action drop
set firewall name WAN_LOCAL rule 30 description }
set firewall name WAN_LOCAL rule 30 source address '!172.16.0.0/12'
set interfaces ethernet eth0 address dhcp
set interfaces ethernet eth0 description 'WAN del ISP {'
set interfaces ethernet eth0 firewall local name WAN_LOCAL
set interfaces ethernet eth0 vif 20 address 198.51.100.21/30
set interfaces ethernet eth0 vif 20 disable
set interfaces ethernet eth1 address 10.71.1.1/24
set interfaces ethernet eth1 address 10.71.2.1/24
set interfaces ethernet eth1 description "Juan's LAN"
set interfaces loopback lo
set policy route PBR rule 10 set table 10
set policy route-map SALIDA rule 10 action permit
set policy route-map SALIDA rule 10 set local-preference 200
set policy route-map SALIDA rule 10 set metric 20
set protocols static route 10.99.0.0/16 next-hop 10.71.1.9 description 'hacia planta'
set protocols static route 10.99.0.0/16 next-hop 10.71.1.9 distance 200
set protocols static route 0.0.0.0/0 next-hop 198.51.100.22
set service dhcp-server shared-network-name 'LAN 1' subnet 10.71.1.0/24 default-router 10.71.1.1
set service gui https-port 443
set service snmp community <REDACTED:snmp_community> authorization ro
set service ssh port 22
set service telnet
set system config-management commit-archive location 'ftp://10.71.1.50/edge respaldo'
set system host-name er-raro
set system login banner pre-login ''
set system login user ubnt authentication encrypted-password ****************
set system ntp server 10.71.1.8
set system syslog host 10.71.1.9 facility all level info
set system task-scheduler task limpia crontab-spec '*/5 * * * *'
set vpn ipsec site-to-site peer 203.0.113.130 local-address 198.51.100.21'''.split('\n')

SIN_VALOR = ('disable', 'telnet', 'lo', 'VACIO')   # nodos sin nada debajo: un 'disable' va solo; los demás, con sus llaves
ETIQUETAS = ('ethernet', 'loopback', 'wireguard', 'vti', 'vif', 'name', 'rule', 'address-group', 'port-group', 'route', 'next-hop',
             'user', 'community', 'host', 'facility', 'server', 'peer', 'area', 'bgp', 'neighbor', 'key-id', 'task',
             'shared-network-name', 'subnet', 'route-map', 'zone')
COMENTARIOS = ('/* Warning: Do not remove the following line. */', '/* nota { sin cerrar */', '/* primera línea',
               'set por admin', 'set system x', '   segunda { línea */', '// Release version: 1.4', '')


def palabras(linea):
    """Las palabras de una línea 'set', leídas aquí aparte: lo que va entre comillas es una sola."""
    out = []
    for a, b, c in re.findall(r"""'([^']*)'|"([^"]*)"|(\S+)""", linea):
        out.append(a or b or c)
    return out


def configuracion(ruta):
    with open(os.path.join(AQUI, *ruta.split('/')), encoding='utf-8') as fh:
        return [t.rstrip('\n') for t in fh if t.startswith('set ')]


def arbol(lineas):
    """Las líneas 'set' como árbol, en el orden en que aparece cada nodo."""
    raiz = collections.OrderedDict()
    for t in lineas:
        nodo = raiz
        for p in palabras(t)[1:]:
            nodo = nodo.setdefault(p, collections.OrderedDict())
    return raiz


def hojas(nodo, ruta=()):
    """Los caminos completos del árbol: lo que 'show configuration commands' da, una línea por cada uno."""
    if not nodo:
        return [ruta]
    return [h for k, hijo in nodo.items() for h in hojas(hijo, ruta + (k,))]


def en_lineas(nodo):
    """El árbol como lo escribe 'show configuration commands'."""
    return ['set ' + ' '.join(p if re.match(r'^[^\s"\']+$', p) else '"%s"' % p if "'" in p else "'%s'" % p for p in h) for h in hojas(nodo)]


def escrito(p):
    """Un valor como lo escribe la forma en llaves: entre comillas dobles si hace falta."""
    return p if re.match(r'^[^\s"\'{}]+$', p) else '"%s"' % p.replace('"', r'\"')


def llaves(nodo, nivel=0, extra=()):
    """El árbol en llaves, como lo escribe 'show configuration'. `extra` son líneas que se ponen entre un nodo y otro."""
    s, out = '    ' * nivel, []
    for k, hijo in nodo.items():
        out += [s + x for x in extra]
        if not hijo:
            out += [s + k] if k == 'disable' else [s + escrito(k) + ' {', s + '}']
        elif k in ETIQUETAS and nivel:
            for v, nieto in hijo.items():
                if nieto or v in SIN_VALOR or k in ('next-hop', 'server'):
                    out += [s + '%s %s {' % (k, escrito(v))] + llaves(nieto, nivel + 1, extra) + [s + '}']
                else:
                    out.append(s + '%s %s' % (k, escrito(v)))
        elif nivel and not any(hijo.values()) and not set(hijo) & set(SIN_VALOR):
            out += [s + '%s %s' % (k, escrito(v)) for v in hijo]
        else:
            out += [s + escrito(k) + ' {'] + llaves(hijo, nivel + 1, extra) + [s + '}']
    return out


def convierte(texto, desde=1):
    return N.llaves_a_set(list(enumerate(texto, desde)))


CONFIGURACIONES = dict([(r, configuracion(r)) for r in MUESTRAS] + [('raros', RAROS)])


class TestLlavesASet(unittest.TestCase):
    """D-79: las dos formas de la misma configuración dicen lo mismo."""

    def test_las_dos_formas_dan_lo_mismo(self):
        for nombre, lineas in CONFIGURACIONES.items():
            a = arbol(lineas)
            self.assertGreater(len(lineas), 5, nombre)
            for extra in ((), COMENTARIOS):
                with self.subTest(nombre, comentarios=bool(extra)):
                    out = convierte(llaves(a, extra=extra))
                    self.assertEqual([tuple(palabras(t)[1:]) for _, t in out], hojas(a))
                    self.assertEqual(sorted(tuple(palabras(t)) for _, t in out), sorted(set(tuple(palabras(t)) for t in lineas)))

    def test_cada_linea_lleva_el_numero_de_la_original(self):
        for nombre, lineas in CONFIGURACIONES.items():
            texto = llaves(arbol(lineas), extra=COMENTARIOS)
            for ln, t in convierte(texto, desde=40):
                original = texto[ln - 40]
                with self.subTest(nombre, linea=t):
                    self.assertIn(escrito(palabras(t)[-1]), original)
                    self.assertNotEqual(original.strip(), '}')

    def test_las_comillas_se_escriben_como_en_commands(self):
        out = [t for _, t in convierte(llaves(arbol(RAROS)))]
        for t in ("set interfaces ethernet eth0 description 'WAN del ISP {'", 'set interfaces ethernet eth1 description "Juan\'s LAN"',
                  "set service dhcp-server shared-network-name 'LAN 1' subnet 10.71.1.0/24 default-router 10.71.1.1",
                  "set system login banner pre-login ''", 'set interfaces ethernet eth1 address 10.71.1.1/24',
                  "set system task-scheduler task limpia crontab-spec '*/5 * * * *'"):
            self.assertIn(t, out)

    def test_cualquier_valor_se_lee_igual_que_se_escribio(self):
        """Ida y vuelta de un valor con comillas, espacios, llaves y diagonales: `_split_quoted` lo devuelve entero."""
        for v in ("Juan's", 'la "LAN"', """Juan's "LAN\"""", "' '", 'C:\\', 'a { b }', "''", '/* x */'):
            out = convierte(['a {', '    b ' + escrito(v), '    c 1', '}'])
            self.assertEqual([N._split_quoted(x) for _, x in out], [['set', 'a', 'b', v], ['set', 'a', 'c', '1']])

    def test_lo_tapado_sigue_tapado(self):
        out = [t for _, t in convierte(llaves(arbol(RAROS)))]
        self.assertIn('set service snmp community <REDACTED:snmp_community> authorization ro', out)
        self.assertIn('set system login user ubnt authentication encrypted-password ****************', out)

    def test_un_corte_no_pierde_lo_que_se_vio(self):
        """Cortada en cualquier línea, sale todo lo que ya estaba completo, y nada que la entera no diga."""
        for nombre, lineas in CONFIGURACIONES.items():
            texto = llaves(arbol(lineas))
            entera = convierte(texto)
            caminos = set(tuple(palabras(t)[:n]) for _, t in entera for n in range(1, len(palabras(t)) + 1))
            for k in range(1, len(texto)):
                out = convierte(texto[:k])
                self.assertEqual([x for x in entera if x[0] <= k and x not in out], [], (nombre, k))
                self.assertEqual([t for _, t in out if tuple(palabras(t)) not in caminos], [], (nombre, k))

    def test_comentario_sin_cerrar_no_se_lleva_la_configuracion(self):
        out = convierte(['system {', '    /* nota cortada', '    host-name er1', '    task-scheduler {', '        task limpia {',
                         '            crontab-spec "*/5 * * * *"', '        }', '    }', '    /* otra */', '    time-zone UTC', '}'])
        self.assertEqual([t for _, t in out], ['set system host-name er1', "set system task-scheduler task limpia crontab-spec '*/5 * * * *'",
                                               'set system time-zone UTC'])

    def test_la_llave_que_el_redactor_tapo(self):
        """Cualquier nodo de un nombre cuya llave quede tapada se abre igual: nada cambia de sitio."""
        for nombre, lineas in CONFIGURACIONES.items():
            texto = llaves(arbol(lineas))
            entera = convierte(texto)
            for i, t in enumerate(texto):
                if re.match(r'^\s*[a-z-]+ \{$', t) and texto[i + 1].strip() != '}':
                    tapada = texto[:i] + [t[:-1] + '<REDACTED:password>'] + texto[i + 1:]
                    self.assertEqual(convierte(tapada), entera, (nombre, t))

    def test_texto_ajeno_queda_como_llego(self):
        """Un mensaje metido en cualquier renglón no se vuelve configuración ni cambia de sitio lo demás, igual que en la otra forma."""
        ajena = 'Broadcast message from root@lab (pts/0):'
        for nombre, lineas in CONFIGURACIONES.items():
            texto = llaves(arbol(lineas))
            entera = [t for _, t in convierte(texto)]
            for i in range(len(texto) + 1):
                out = [t for _, t in convierte(texto[:i] + [ajena] + texto[i:])]
                self.assertEqual(([t for t in out if t != ajena], out.count(ajena)), (entera, 1), (nombre, i))

    def test_en_orden(self):
        """`_convertir` dice si las llaves están completas: falla con cualquier renglón de menos que lleve una llave."""
        for nombre, lineas in CONFIGURACIONES.items():
            texto = llaves(arbol(lineas), extra=COMENTARIOS[:1])
            self.assertTrue(N._convertir(list(enumerate(texto)))[1], nombre)
            self.assertTrue(N._convertir(list(enumerate(x.strip() for x in texto)))[1], nombre)   # sin sangría, las llaves bastan
            for sangria in ('  ', '\t'):
                self.assertTrue(N._convertir(list(enumerate(x.replace('    ', sangria) for x in texto)))[1], (nombre, sangria))
            for i, t in enumerate(texto):
                if t.strip() == '}' or t.endswith(' {'):
                    menos = texto[:i] + texto[i + 1:]
                    for x in (menos, [y.strip() for y in menos]):
                        self.assertFalse(N._convertir(list(enumerate(x)))[1], (nombre, i, t))

    def test_un_nodo_sin_su_cierre_no_se_lleva_los_que_siguen(self):
        for nombre, lineas in CONFIGURACIONES.items():
            texto = llaves(arbol(lineas))
            entera = [t for _, t in convierte(texto)]
            primeros = [i for i, t in enumerate(texto) if t[0] not in ' }']
            for a, b in zip(primeros, primeros[1:]):   # se pierde el cierre de un nodo de primer nivel, o los tres últimos renglones
                for n in (1, 3):
                    out = [t for _, t in convierte(texto[:b - n] + texto[b:])]
                    raiz = 'set %s ' % texto[a].split()[0]
                    self.assertEqual([t for t in out if not t.startswith(raiz)], [t for t in entera if not t.startswith(raiz)], (nombre, a))

    def test_la_forma(self):
        """Una sola función decide la forma: ni un nodo 'set {', ni un comentario, ni un texto ajeno, ni un margen la cambian."""
        ajenas = (['set aside the old cable'], ['Broadcast message from root@lab {'], ['/* set', 'set a b', 'x { */'])
        for nombre, lineas in CONFIGURACIONES.items():
            for espera, texto in (('set', lineas), ('llaves', llaves(arbol(lineas))), ('llaves', llaves(arbol(lineas), extra=COMENTARIOS))):
                for margen in ('', '  ', '\t'):
                    for ajena in ([],) + ajenas:
                        for x in (ajena + texto, texto + ajena):
                            self.assertEqual(N.forma_edgeos(list(enumerate(margen + y for y in x))), espera, (nombre, ajena))
        for texto, espera in (([], ''), (['Invalid command: [configuration]'], ''), (['/* set a b */', '', '// x {'], ''), (['set a b'], 'set'),
                              (['policy {', '    route-map X {', '        set {'], 'llaves'), (['            set {', '                metric 20'], 'llaves')):
            self.assertEqual(N.forma_edgeos(list(enumerate(texto))), espera, texto)

    def test_con_margen_se_lee_igual(self):
        for nombre, lineas in CONFIGURACIONES.items():
            texto = llaves(arbol(lineas), extra=COMENTARIOS)
            for margen in ('  ', '\t'):
                con, ajena = [margen + x for x in texto], 'Broadcast message from root@lab (pts/0):'
                self.assertEqual(N._convertir(list(enumerate(con))), N._convertir(list(enumerate(texto))), nombre)
                self.assertEqual(N._convertir(list(enumerate(con[:9] + [ajena] + con[9:]))),
                                 N._convertir(list(enumerate(texto[:9] + [ajena] + texto[9:]))), nombre)

    def test_las_copias_se_comparan_igual_en_las_dos_formas(self):
        for nombre, lineas in CONFIGURACIONES.items():
            uno, dos = [{'family': 'edgeos', 'lines': list(enumerate(x))} for x in (en_lineas(arbol(lineas)), llaves(arbol(lineas)))]
            self.assertEqual(copias._cuerpo(uno), copias._cuerpo(dos), nombre)

    def test_un_valor_tapado_no_abre_un_nodo(self):
        texto = ['service {', '    snmp {', '        trap-target <REDACTED:x>', '        contact <REDACTED:y>', '    }', '}']
        self.assertEqual(N._convertir(list(enumerate(texto))), ([(2, 'set service snmp trap-target <REDACTED:x>'),
                                                                 (3, 'set service snmp contact <REDACTED:y>')], True))

    def test_formas_sueltas(self):
        for texto, espera in (
                (['service {', '    telnet { }', '}'], ['set service telnet']),
                (['service{', '    ssh{', '        port 22', '    }', '}'], ['set service ssh port 22']),
                (['a {', '    b "sin cerrar', '    c 1', '}'], ["set a b 'sin cerrar'", 'set a c 1']),
                (['a {', r'    ruta "C:\"', '    c 1', '}'], ["set a ruta 'C:\\'", 'set a c 1']),
                (['}', 'a {', '    b 1', '}', '}'], ['set a b 1']),
                (['a {', '    b "{"', '    c "}"', '    d 1', '}'], ["set a b '{'", "set a c '}'", 'set a d 1']),
                ([], [])):
            with self.subTest(texto):
                self.assertEqual([t for _, t in convierte(texto)], espera)


BASE = '''set firewall group address-group ADM address 10.75.0.5
set firewall group address-group PROV address 203.0.113.9
set firewall group address-group VACIO
set firewall group network-group REDES network 10.0.0.0/8
set firewall group port-group ADMINPORT port 22
set firewall group port-group OTROS port 8000-8010
set firewall name WAN_LOCAL default-action drop
set firewall name WAN_LOCAL rule 10 action accept
set firewall name WAN_LOCAL rule 10 state established enable
set firewall name WAN_LOCAL rule 10 state related enable
set interfaces ethernet eth0 address 203.0.113.90/29
set interfaces ethernet eth0 firewall local name WAN_LOCAL
set interfaces ethernet eth1 address 10.75.1.1/24
set service gui https-port 443
set service ssh port 22'''
REGLA = 'set firewall name WAN_LOCAL rule 30 '


def equipo(*lineas, **kw):
    """Un equipo con esas líneas de configuración, para `edgeos_model`; `visto` es el último nodo que se ve."""
    texto = '\n'.join(lineas).split('\n')
    return types.SimpleNamespace(config_blocks=[{'family': 'edgeos', 'file': 'e.txt', 'lines': list(enumerate(texto, 1)),
                                                 'visto': kw.get('visto', 'system time-zone')}])


def modelo(*lineas):
    return N.edgeos_model(equipo(BASE, *lineas))


def expuesta(*lineas, **kw):
    """(servicios, motivos) de la regla 30, que acepta tcp/22 salvo que `quita` lo cambie."""
    base = ['action accept', 'destination port 22', 'protocol tcp']
    m = modelo(*[x if x.startswith('set ') else REGLA + x for x in [b for b in base if b not in kw.get('quita', ())] + list(lineas)])
    servicios, _puertos, _origen, motivos = N.regla_expuesta(m, m['firewalls']['WAN_LOCAL']['rules']['30'],
                                                             N.servicios_admin(m, equipo(''), 161))
    return servicios, motivos


class TestOrigen(unittest.TestCase):
    """D-111: un origen que admite direcciones públicas es público, se escriba como se escriba."""

    def test_redes_alrededor_de_cada_red_no_publica(self):
        """De la lista del código: la red, una dirección suya y un rango suyo no son públicos; su negación, la red que la
        contiene y un rango que se sale de ella, sí."""
        for red in N.NON_PUBLIC_NETS:
            a, b = red.network_address, red.broadcast_address
            afuera = b + 1 if N.is_public_ipv4(b + 1) else a - 1
            with self.subTest(red):
                for x in (red, '%s-%s' % (a, b), b, '%s/%s' % (a, red.netmask)):
                    self.assertIs(N._sources_public(str(x)), False, x)
                    self.assertIs(N._sources_public('!%s' % x), True, x)
                rango = '%s-%s' % tuple(sorted((b, afuera)))
                for x in (red.supernet(new_prefix=0), rango, afuera, '%s,%s' % (red, afuera)):
                    self.assertIs(N._sources_public(str(x)), True, x)

    def test_igual_que_direccion_por_direccion(self):
        for red in N.NON_PUBLIC_NETS:   # rangos que cruzan los dos bordes de cada red, o que se quedan dentro
            for borde in (red.network_address, red.broadcast_address):
                for antes, n in ((0, 1), (2, 2), (1, 2), (0, 5), (5, 12)):
                    if antes <= int(borde) and int(borde) - antes + n <= 2 ** 32:
                        a = borde - antes
                        self.assertIs(N._sources_public('%s-%s' % (a, a + n - 1)), any(N.is_public_ipv4(a + i) for i in range(n)), (a, n))

    def test_lo_que_no_se_entiende_no_es_privado(self):
        for x in ('10.75.0', 'soporte.example.com', '10.75.0.0/33', '10.75.0.9-10.75.0.1', '10.0.0.0/8,?', '2001:db8::/32'):
            self.assertIs(N._sources_public(x), None, x)
        self.assertIs(N._sources_public('?,203.0.113.9'), True)
        self.assertIs(N._sources_public('!0.0.0.0/0'), False)
        self.assertIs(N._sources_public(''), True)

    def test_en_la_regla(self):
        si, no = (['SSH'], []), ([], [])
        for lineas, espera in (
                ((), si), (('source address 0.0.0.0/0',), si), (("source address '!192.168.0.0/16'",), si),
                (('source address 203.0.113.10-203.0.113.40',), si), (('source address 10.75.0.0/16',), no),
                (('source group address-group PROV',), si), (('source group address-group ADM',), no),
                (('source group network-group REDES',), no), (('source group address-group VACIO',), no),
                (("source group address-group '!ADM'",), si), (("source group address-group '!AUSENTE'",), si),
                (('set firewall group address-group ADM address 203.0.113.10-203.0.113.40', 'source group address-group ADM'), si),
                (('set firewall group network-group REDES network 0.0.0.0/0', 'source group network-group REDES'), si),
                (('source group address-group AUSENTE',), ([], ['group AUSENTE not captured'])),
                (('source group address-group AUSENTE', 'source group address-group PROV'), si),
                (('source group domain-group NUBE',), ([], ['group NUBE not read'])),
                (('source address soporte.example.com',), ([], ['source soporte.example.com not read'])),
                (('set firewall group address-group ADM address ?', 'source group address-group ADM'),
                 ([], ['members of group ADM not read'])),
                (('source group address-group AUSENTE', 'disable'), no),
                (('source group address-group AUSENTE', 'state established enable'), no)):
            with self.subTest(lineas):
                self.assertEqual(expuesta(*lineas), espera)

    def test_un_grupo_ausente_solo_importa_si_la_regla_abre_administracion(self):
        self.assertEqual(expuesta('destination port 8080', 'source group address-group AUSENTE', quita=['destination port 22']), ([], []))


class TestPuertos(unittest.TestCase):

    def test_listas_rangos_nombres_y_negacion(self):
        todos = set(range(1, 65536))
        for texto, espera in (('22', {22}), ('ssh,https', {22, 443}), ('20-23,443', {20, 21, 22, 23, 443}), ('', set()),
                              ('!22', todos - {22}), ('!ssh,8000-8010', todos - {22} - set(range(8000, 8011))), ('zzz', set())):
            self.assertEqual(N._port_list(texto), espera, texto)

    def test_en_la_regla(self):
        sin = ['destination port 22']
        for lineas, espera in (
                (('destination port 1-1024',), (['GUI', 'SSH'], [])), (("destination port '!443'",), (['SSH'], [])),
                (("destination port '!22,443'",), ([], [])), (('destination group port-group ADMINPORT',), (['SSH'], [])),
                (('destination group port-group OTROS',), ([], [])), (("destination group port-group '!OTROS'",), (['GUI', 'SSH'], [])),
                (('destination group port-group AUSENTE',), ([], ['group AUSENTE not captured'])),
                (('destination port zzz',), ([], ['port zzz not read'])),
                (('destination port 22,zzz',), (['SSH'], ['port zzz not read'])),
                (('destination port 30-20',), ([], ['port 30-20 not read'])),
                (('destination port 1-70000',), ([], ['port 1-70000 not read'])),
                (('source address 10.0.0.0/8', 'destination group port-group AUSENTE'), ([], []))):
            with self.subTest(lineas):
                self.assertEqual(expuesta(*lineas, quita=sin), espera)

    def test_cada_servicio_con_su_protocolo(self):
        """SSH, GUI y Telnet van por TCP y SNMP por UDP: con el protocolo contrario, el mismo puerto no abre nada."""
        tcp, udp = {'GUI', 'SSH', 'Telnet'}, {'SNMP'}
        activos = ['set service telnet', 'set service snmp location planta']
        for proto, abre in (('', tcp | udp), ('all', tcp | udp), ('tcp_udp', tcp | udp), ('!icmp', tcp | udp), ('0', tcp | udp),
                            ('tcp', tcp), ('TCP', tcp), ('6', tcp), ('!udp', tcp), ('!17', tcp), ('udp', udp), ('17', udp), ('!tcp', udp),
                            ('icmp', set()), ('esp', set()), ('gre', set()), ('!all', set()), ('!tcp_udp', set())):
            lineas = activos + (["protocol '%s'" % proto] if proto else [])
            for puerto in ('', '22,23,161,443', '1-1024'):
                with self.subTest(proto, puerto=puerto):
                    self.assertEqual(expuesta(*(lineas + (['destination port ' + puerto] if puerto else [])),
                                              quita=['destination port 22', 'protocol tcp']), (sorted(abre), []))
        self.assertEqual(expuesta('protocol udp', 'destination port 443', quita=['destination port 22', 'protocol tcp']), ([], []))
        # lo que no se pudo leer solo cuenta si el protocolo lleva algún servicio
        self.assertEqual(expuesta('protocol esp', 'source group address-group AUSENTE', quita=['destination port 22', 'protocol tcp']), ([], []))

    def test_puerto_de_fabrica_sin_ver_su_servicio(self):
        """COR-4: si la configuración se corta antes de decir en qué puerto escucha, una regla con ese puerto no prueba nada."""
        m = N.edgeos_model(equipo(BASE.replace('set service ssh port 22', '')))
        for visto, espera in (('interfaces z', [False, True, False]), ('service gui', [False, True, False]), ('service ssh', [False, True, False]),
                              ('service telnet', [True, True, False]), ('service unms', [True, True, True])):
            m['telnet_port'] = 23
            with self.subTest(visto):
                servicios = N.servicios_admin(m, equipo('', visto=visto), 161)
                self.assertEqual([s.visto for n in ('SSH', 'GUI', 'Telnet') for s in servicios if s.nombre == n], espera)
                regla = dict(m['firewalls']['WAN_LOCAL']['rules']['10'], states=set(), proto='tcp', dport='22,23,443')
                self.assertEqual(N.regla_expuesta(m, regla, servicios)[0], [n for n, v in zip(('GUI', 'SSH', 'Telnet'), (True, espera[0], espera[2])) if v])


class TestWanYServicios(unittest.TestCase):
    """D-111: ni una WAN apagada ni un servicio que solo escucha en la LAN están expuestos."""

    def test_wan_apagada(self):
        def wan(*lineas):
            m = modelo(*lineas)
            return [n for n, e in m['ifaces'].items() if N._edge_is_wan(n, e, None)]
        vlan = 'set interfaces ethernet eth3 vif 20 address 198.51.100.2/30'
        ppp = 'set interfaces ethernet eth3 vif 20 pppoe 0 mtu 1492'
        self.assertEqual(wan(), ['eth0'])
        self.assertEqual(wan('set interfaces ethernet eth0 disable'), [])
        self.assertEqual(wan('set interfaces ethernet eth0 disable-link-detect'), ['eth0'])
        self.assertEqual(wan(vlan, ppp), ['eth0', 'eth3.20', 'pppoe0'])
        self.assertEqual(wan(ppp, vlan, 'set interfaces ethernet eth3 disable'), ['eth0'])
        self.assertEqual(wan(ppp, 'set interfaces ethernet eth3 address 10.1.1.1/24', vlan + '', 'set interfaces ethernet eth3 vif 20 disable'),
                         ['eth0'])
        self.assertEqual(wan(vlan, 'set interfaces ethernet eth3 pppoe 1 disable'), ['eth0', 'eth3.20'])
        # una interfaz que cuelga de sí misma (captura dañada) no traba la lectura
        self.assertEqual(wan('set interfaces ethernet pppoe0 pppoe 0 mtu 1492'), ['eth0', 'pppoe0'])

    def servicios(self, *lineas):
        return dict((s.puerto, s.nombre) for s in N.servicios_admin(modelo(*lineas), equipo(''), 161))

    def test_puertos_de_cada_servicio(self):
        self.assertEqual(self.servicios(), {22: 'SSH', 443: 'GUI'})
        self.assertEqual(self.servicios('set service telnet'), {22: 'SSH', 443: 'GUI', 23: 'Telnet'})
        self.assertEqual(self.servicios('set service telnet port 2323', 'set service ssh port 2222', 'set service gui http-port 8080',
                                        'set service snmp community <REDACTED:snmp_community>'),
                         {2222: 'SSH', 443: 'GUI', 8080: 'GUI', 2323: 'Telnet', 161: 'SNMP'})

    def test_listen_address_de_cada_servicio(self):
        """Cada servicio desaparece si solo escucha en la LAN, y se queda con cualquier otra dirección."""
        activos = ('set service telnet port 23', 'set service snmp location planta')
        todos = self.servicios(*activos)
        dinamica = ('set interfaces ethernet eth4 address dhcp',)
        for svc, nombre in (('ssh', 'SSH'), ('gui', 'GUI'), ('telnet', 'Telnet'), ('snmp', 'SNMP')):
            def con(*ips, **kw):
                return self.servicios(*(activos + kw.get('mas', ()) + tuple('set service %s listen-address %s' % (svc, a) for a in ips)))
            resto = dict((p, s) for p, s in todos.items() if s != nombre)
            with self.subTest(svc):
                self.assertEqual(con('10.75.1.1'), resto)
                self.assertEqual(con('10.75.1.1', '127.0.0.1'), resto)
                self.assertEqual(con('10.75.1.1', mas=dinamica), resto)
                self.assertEqual(con('10.75.9.9'), resto)
                for ips in (('0.0.0.0',), ('203.0.113.90',), ('203.0.113.200',), ('10.75.1.1', '203.0.113.90'), ('::',), ('?',)):
                    self.assertEqual(con(*ips), todos, ips)
                # no es de ninguna interfaz, y hay una WAN que recibe la suya por DHCP: podría ser esa
                self.assertEqual(con('10.75.9.9', mas=dinamica), todos)

    def test_wan_con_direccion_privada(self):
        wan = ('set interfaces ethernet eth5 address 10.80.0.2/30', 'set interfaces ethernet eth5 description Internet')
        self.assertEqual(self.servicios(*(wan + ('set service ssh listen-address 10.80.0.2',))), {22: 'SSH', 443: 'GUI'})

    def test_sin_servicios_no_hay_regla_expuesta(self):
        m = modelo(REGLA + 'action accept')
        self.assertEqual(N.regla_expuesta(m, m['firewalls']['WAN_LOCAL']['rules']['30'], []), ([], '', '', []))


class TestMismoRol(unittest.TestCase):
    """D-117: se comparan las reglas del firewall local, no su nombre."""

    REGLAS = [REGLA + x for x in ('action accept', 'destination port 22', 'protocol tcp', 'source address 10.95.0.0/16',
                                  'source group network-group REDES')]

    def dif(self, a, b):
        a, b = N.edgeos_model(equipo(*a)), N.edgeos_model(equipo(*b))
        return N.diferencias_local(a, b), N.diferencias_local(b, a)

    def setUp(self):
        self.base = BASE.split('\n') + self.REGLAS

    def test_iguales(self):
        self.assertEqual(self.dif(self.base, self.base), ([], []))

    def test_cualquier_dato_de_una_regla_que_cambie_se_ve(self):
        """Quitar o cambiar cada línea del firewall o de sus grupos da una diferencia que nombra la regla."""
        for i, t in enumerate(self.base):
            if not (t.startswith('set firewall name WAN_LOCAL rule') or 'network-group' in t):
                continue
            regla = re.search(r' rule (\d+) ', t).group(1) if ' rule ' in t else '30'
            otro = t.replace(t.split()[-1], {'accept': 'drop', 'enable': 'disable'}.get(t.split()[-1], '99'))
            for b in (self.base[:i] + self.base[i + 1:], self.base[:i] + [otro] + self.base[i + 1:]):
                with self.subTest(t):
                    self.assertEqual(self.dif(self.base, b), (['eth0=WAN_LOCAL (rule %s)' % regla],) * 2)

    def test_una_regla_de_mas_la_dice_solo_quien_la_tiene(self):
        for x in ('action accept', 'action drop', 'source mac-address 02:00:00:00:00:01'):
            self.assertEqual(self.dif(self.base + [REGLA.replace('30', '40') + x], self.base), (['eth0=WAN_LOCAL (rule 40)'], []))

    def test_lo_que_no_filtra_no_cuenta(self):
        renombrado = [t.replace('WAN_LOCAL', 'ENTRADA').replace('REDES', 'INTERNAS').replace('rule 30', 'rule 35') for t in self.base]
        for b in (renombrado, self.base[::-1], self.base + [REGLA + 'description prueba', REGLA + 'log enable'],
                  self.base + [REGLA + 'state invalid disable'], self.base + ['set firewall name WAN_LOCAL description borde'],
                  self.base + [REGLA.replace('30', '40') + x for x in ('action accept', 'disable')]):
            self.assertEqual(self.dif(self.base, b), ([], []))
        otra = self.base + [REGLA.replace('30', '40') + 'action accept']
        self.assertEqual(self.dif(otra, otra + [REGLA.replace('30', '40') + 'protocol all']), ([], []))

    def test_accion_por_defecto_orden_y_firewall_ausente(self):
        abierto = [t.replace('default-action drop', 'default-action accept') for t in self.base]
        self.assertEqual(self.dif(self.base, abierto), (['eth0=WAN_LOCAL (default-action drop)'], ['eth0=WAN_LOCAL (default-action accept)']))
        self.assertEqual(self.dif(self.base, [t for t in self.base if 'default-action' not in t]), ([], []))
        self.assertEqual(self.dif(self.base, [t for t in self.base if 'local name' not in t]), (['eth0=WAN_LOCAL'], []))
        self.assertEqual(self.dif(self.base, [t for t in self.base if 'name WAN_LOCAL rule' not in t and 'default' not in t]),
                         (['eth0=WAN_LOCAL'],) * 2)
        niega = [REGLA.replace('30', n) + x for n, x in (('20', 'action drop'), ('20', 'protocol tcp'))]
        despues = [t.replace('rule 20', 'rule 40') for t in niega]
        self.assertEqual(self.dif(self.base + niega, self.base + despues), (['eth0=WAN_LOCAL (rule order)'],) * 2)
        acepta, mueve = [t.replace('drop', 'accept') for t in niega], [t.replace('drop', 'accept') for t in despues]
        self.assertEqual(self.dif(self.base + acepta, self.base + mueve), ([], []))

    def test_muchas_reglas(self):
        mas = ['set firewall name WAN_LOCAL rule %d destination port %d' % (100 + i, 100 + i) for i in range(11)]
        self.assertEqual(self.dif(self.base + mas, self.base)[0],
                         ['eth0=WAN_LOCAL (rule 100, 101, 102, 103, 104, 105, 106, 107 and 3 more)'])


# --- de punta a punta ---
VERSION = ['Version:      v2.0.9-hotfix.7', 'HW model:     EdgeRouter 6-Port', 'HW S/N:       F09FC2000001', 'Uptime:       10:11:12 up 60 days']
SA = ['Peer ID / IP                            Local ID / IP', '------------                            -------------',
      '203.0.113.200                           198.51.100.58', '', '    Description: OTRO', '',
      '    Tunnel  State  Bytes Out/In   Encrypt  Hash    NAT-T  A-Time  L-Time  Proto',
      '    ------  -----  -------------  -------  ----    -----  ------  ------  -----',
      '    1       up     1.2M/3.4M      aes256   sha1    no     1021    3600    all', '']


def captura(host, comando, lineas):
    p = 'ubnt@%s:~$ ' % host
    return [p + 'show version'] + VERSION + [p + comando] + list(lineas) + [p + 'show vpn ipsec sa'] + SA + [p]


def en_set(host, *lineas):
    """La configuración entera, con los nodos en el orden en que los escribe el equipo."""
    todas = '\n'.join(lineas + ('set system host-name ' + host, 'set system time-zone UTC')).split('\n')
    return captura(host, 'show configuration commands', sorted(todas, key=lambda t: t.split()[1:3]))


class _Corridas(_Corrida):
    """Varias corridas en una prueba, cada una en su carpeta."""

    def corrida(self, archivos, sub=None):
        self.n = getattr(self, 'n', 0) + 1
        return super(_Corridas, self).corrida(archivos, sub or 'c%d' % self.n)


class TestWanApagadaEnLaSalida(_Corrida):

    def test_mg09(self):
        abre = [REGLA + x for x in ('action accept', 'destination port 22', 'protocol tcp')]
        run = self.corrida({'a.txt': en_set('er-on', BASE, *abre), 'b.txt': en_set('er-off', BASE, 'set interfaces ethernet eth0 disable', *abre)})
        self.assertEqual([f['object'] for f in self.hallazgos(run, 'er-on', 'MG-09')], ['WAN_LOCAL rule 30'])
        self.assertEqual(self.hallazgos(run, 'er-off', 'MG-09'), [])


# El redactor toma por contraseña la llave de 'authentication {' dentro de 'interfaces {' (cor/enganche_c06.patch): sin su arreglo,
# en llaves hay un secreto de más
REDACTOR_LISTO = not contexto.tapar('            authentication {', True, 'interfaces {')[1]
NUMERO = re.compile(r'\.txt:\d+(?:-\d+)?')
# El nombre de un usuario local lo pone el redactor, línea por línea: en llaves no ve el 'user X {' de arriba y pone el tipo
USUARIO = re.compile(r'\b(?:user \w+|password_hash|plaintext_password)\b')


class TestDosFormasEnLaSalida(_Corrida):
    """La prueba de D-79: hallazgos, cobertura y tablas iguales con `show configuration` y con `show configuration commands`."""

    CAMBIAN = ('line', 'line_start', 'line_end', 'command', 'sha256', 'size_bytes', 'lines')   # dependen del texto del archivo

    def tablas(self, run):
        def fila(f):
            campos = f.items() if isinstance(f, dict) else ((k, f[k]) for k in type(f).__slots__)
            return dict((k, USUARIO.sub('user', NUMERO.sub('.txt:N', str(v)))) for k, v in campos if k not in self.CAMBIAN)
        return dict((t, [fila(f) for f in filas]) for t, filas in run.tables.items() if isinstance(filas, list))

    def test_mismos_hallazgos_cobertura_y_tablas(self):
        for i, (nombre, lineas) in enumerate(CONFIGURACIONES.items()):
            lineas = [t for t in lineas if REDACTOR_LISTO or ' ospf authentication ' not in t]
            host = next(palabras(t)[-1] for t in lineas if t.startswith('set system host-name'))
            a = arbol(lineas)
            # las dos en el orden del árbol, que es el del equipo
            uno = en_lineas(a)
            r1 = self.corrida({'e.txt': captura(host, 'show configuration commands', uno)}, 'set%d' % i)
            r2 = self.corrida({'e.txt': captura(host, 'show configuration', llaves(a, extra=COMENTARIOS))}, 'llaves%d' % i)
            t1, t2 = self.tablas(r1), self.tablas(r2)
            self.assertTrue(t1['finding_items'], nombre)
            for t in sorted(set(t1) | set(t2)):
                with self.subTest(nombre, tabla=t):
                    self.assertEqual(t1.get(t), t2.get(t))

    def test_el_bloque_guarda_las_dos(self):
        texto = llaves(arbol(RAROS))
        run = self.corrida({'e.txt': captura('er-raro', 'show configuration', texto)})
        cb = run.registry['er-raro'].config_blocks[0]
        self.assertEqual([t for _, t in cb['source_lines']][:len(texto)], texto)
        self.assertTrue(cb['closed'])
        run = self.corrida({'e.txt': captura('er-raro', 'show configuration', texto[:-1])}, 'cortada')
        self.assertFalse(run.registry['er-raro'].config_blocks[0]['closed'])   # se ve que no cierra
        self.assertTrue(all(t.startswith('set ') for _, t in cb['lines']))


    def test_un_margen_no_cambia_nada(self):
        """Pegada con dos espacios delante, en cualquiera de las dos formas, da lo mismo que sin ellos."""
        abre = [REGLA + x for x in ('action accept', 'destination port 22', 'protocol tcp')]
        lineas = sorted((BASE + '\nset system host-name er-margen\nset system time-zone UTC').split('\n')
                        + abre, key=lambda t: t.split()[1:3])
        salidas = []
        for i, (cmd, texto) in enumerate((('show configuration commands', lineas), ('show configuration', llaves(arbol(lineas))))):
            for margen in ('', '  '):
                run = self.corrida({'e.txt': captura('er-margen', cmd, [margen + t for t in texto])}, 'm%d%d' % (i, len(margen)))
                salidas.append([(c, [f['object'] for f in self.hallazgos(run, 'er-margen', c)], self.cobertura(run, 'er-margen', c))
                                for c in ('MG-01', 'MG-02', 'MG-05', 'MG-08', 'MG-09')])
        self.assertEqual(salidas[0][3:], [('MG-08', ['eth1'], ('yes', 'evaluated')), ('MG-09', ['WAN_LOCAL rule 30'], ('yes', 'evaluated'))])
        self.assertEqual(salidas[1:], salidas[:1] * 3)


ZONAS = '''set firewall name DE_WAN default-action drop
set firewall name DE_WAN rule 10 action accept
set firewall name DE_WAN rule 10 destination port 22
set firewall name DE_WAN rule 10 protocol tcp
set firewall name DE_LAN default-action drop
set interfaces ethernet eth0 address 198.51.100.22/30
set interfaces ethernet eth0 description WAN
set interfaces ethernet eth1 address 10.75.1.1/24
set interfaces ethernet eth2 address 10.75.2.1/24
set interfaces ethernet eth2 firewall local name PROPIO
set firewall name PROPIO default-action drop
set service gui https-port 443
set service ssh port 22
set system time-zone UTC
set zone-policy zone LAN interface eth1
set zone-policy zone LOCAL default-action drop
set zone-policy zone LOCAL from LAN firewall name DE_LAN
set zone-policy zone LOCAL from WAN firewall name DE_WAN
set zone-policy zone LOCAL local-zone
set zone-policy zone WAN interface eth0'''.split('\n')


class TestMg02ConZonas(_Corridas):
    """MG-02 dice «without a local firewall»: con firewall por zonas lo hay si la zona local tiene uno desde otra zona."""

    FALTA = [('service gui', 'high'), ('service ssh', 'high')]
    SI = ('yes', 'evaluated')

    def comprueba(self, casos, cmd='show configuration commands'):
        """{equipo: (líneas, hallazgos de MG-02, cobertura)}, en una sola corrida."""
        run = self.corrida(dict((h + '.txt', captura(h, cmd, lineas)) for h, (lineas, _f, _c) in casos.items()))
        for h, (_lineas, hallazgos, cob) in casos.items():
            with self.subTest(h):
                self.assertEqual(sorted((f['object'], f['severity']) for f in self.hallazgos(run, h, 'MG-02')), hallazgos)
                self.assertEqual([(c['evaluated'], c['reason']) for c in run.coverage if (c['device_id'], c['check']) == (h, 'MG-02')], [cob])

    def test_zonas_y_por_interfaz(self):
        base = [t for t in ZONAS if 'firewall local' not in t]
        def sin(*textos):
            return [t for t in base if not any(x in t for x in textos)]
        lan = ['set service %s listen-address 10.75.1.1' % s for s in ('gui', 'ssh')]
        local = ('no', 'partly evaluated: local zone LOCAL without a firewall name from another zone')
        suelta = ('no', 'partly evaluated: zone LOCAL without its interfaces or local-zone in the capture')
        casos = {'er-zonas': (base, [], self.SI),
                 'er-una': (sin('from LAN'), [], self.SI),
                 'er-interfaz': ([t for t in ZONAS if 'zone-policy' not in t], [], self.SI),
                 'er-nada': (sin('zone-policy'), self.FALTA, self.SI),
                 'er-sinlocal': (sin('zone LOCAL'), self.FALTA, self.SI),
                 'er-entre': (sin('zone LOCAL') + ['set zone-policy zone WAN from LAN firewall name DE_LAN'], self.FALTA, self.SI),
                 'er-vacia': (sin('from'), [], local),
                 'er-ipv6': (sin('from') + ['set zone-policy zone LOCAL from WAN firewall ipv6-name DE_WAN6'], [], local),
                 'er-suelta': (sin('LOCAL local-zone'), [], suelta),
                 'er-escucha': (sin('from') + lan, [], self.SI)}
        for forma in ('commands', 'llaves'):
            todos = dict((h, (sorted(x + ['set system host-name ' + h], key=lambda t: t.split()[1:4]), f, c)) for h, (x, f, c) in casos.items())
            if forma == 'llaves':
                todos = dict((h, (llaves(arbol(x)), f, c)) for h, (x, f, c) in todos.items())
            self.comprueba(todos, 'show configuration' + (' commands' if forma == 'commands' else ''))

    def test_llaves_sin_cerrar(self):
        texto = llaves(arbol([t for t in ZONAS if 'firewall local' not in t] + ['set system host-name er-corte']))
        n = next(i for i, t in enumerate(texto) if 'time-zone' in t) + 1
        self.comprueba({'er-corte': (texto[:n], [], ('no', TestLlavesSinCerrar.MOTIVO))}, 'show configuration')


class TestLlavesSinCerrar(_Corridas):
    """El firewall por zonas va al final: si las llaves no cierran, que una interfaz no tenga firewall local no se afirma."""

    MOTIVO = 'partly evaluated: the braces of the configuration do not close, zone-policy may be missing'

    def salida(self, run, host):
        return [([(f['object'], f['severity']) for f in self.hallazgos(run, host, c)], self.cobertura(run, host, c)) for c in ('MG-08', 'MG-09')]

    def texto(self, host, *mas):
        return llaves(arbol(sorted(ZONAS + ['set system host-name ' + host] + list(mas), key=lambda t: t.split()[1:3])))

    def test_cortada_en_cualquier_renglon(self):
        entera = self.texto('er-zona')
        si = ('yes', 'evaluated')
        run = self.corrida({'z.txt': captura('er-zona', 'show configuration', entera)})
        self.assertEqual(self.salida(run, 'er-zona'), [([], si), ([('DE_WAN rule 10', 'high')], si)])
        desde = next(i for i, t in enumerate(entera) if 'time-zone' in t) + 1
        # justo detrás de la llave que cierra 'system' no se distingue de un equipo sin zonas
        cortes = [n for n in range(desde, len(entera)) if entera[n][0] in ' }']
        nombres = dict((n, 'er-corte-%s%s' % (chr(97 + n // 26), chr(97 + n % 26))) for n in cortes)   # cada uno, su propio rol
        run = self.corrida(dict((h + '.txt', captura(h, 'show configuration', self.texto(h)[:n])) for n, h in nombres.items()))
        for n, h in nombres.items():
            with self.subTest(n=n, ultima=entera[n - 1]):
                (mg08, cob08), (mg09, cob09) = self.salida(run, h)
                self.assertEqual((mg08, cob08, cob09), ([], ('no', self.MOTIVO), ('no', self.MOTIVO)))
                self.assertIn(mg09, ([], [('DE_WAN rule 10', 'high')]))
        self.assertEqual(mg09, [('DE_WAN rule 10', 'high')])   # sin la última llave, la zona ya se vio: la regla sigue contando

    def test_lo_que_abre_a_la_vista_sigue_saliendo(self):
        mas = ['set interfaces ethernet eth3 address 203.0.113.18/30', 'set interfaces ethernet eth3 firewall local name DE_WAN']
        texto = self.texto('er-abre', *mas)
        run = self.corrida({'z.txt': captura('er-abre', 'show configuration', texto[:next(i for i, t in enumerate(texto) if 'time-zone' in t) + 1])})
        self.assertEqual(self.salida(run, 'er-abre'), [([], ('no', self.MOTIVO)), ([('DE_WAN rule 10', 'high')], ('no', self.MOTIVO))])

    def test_no_se_compara_con_los_de_su_rol(self):
        a, b = self.texto('erzon1'), self.texto('erzon2')
        run = self.corrida({'a.txt': captura('erzon1', 'show configuration', a),
                            'b.txt': captura('erzon2', 'show configuration', b[:next(i for i, t in enumerate(b) if t.startswith('zone-policy'))][:-1])})
        self.assertEqual(self.salida(run, 'erzon1')[0], ([], ('yes', 'evaluated')))
        self.assertEqual(self.salida(run, 'erzon2')[0], ([], ('no', self.MOTIVO)))

    def test_basta_una_configuracion_entera(self):
        def ve(*cbs):
            return N.zonas_sin_ver(types.SimpleNamespace(config_blocks=[dict({'family': 'edgeos'}, **cb) for cb in cbs]))
        cortada, entera = {'sin_cerrar': True, 'closed': False}, {'closed': True}
        self.assertEqual([ve(cortada), ve(cortada, entera), ve(entera), ve({'closed': False}), ve()], [True, False, False, False, False])

    def test_un_texto_ajeno_no_es_un_corte(self):
        texto = self.texto('er-ajeno')
        run = self.corrida({'z.txt': captura('er-ajeno', 'show configuration', texto[:20] + ['Broadcast message from root@lab (pts/0):'] + texto[20:])})
        self.assertEqual(self.salida(run, 'er-ajeno'), [([], ('yes', 'evaluated')), ([('DE_WAN rule 10', 'high')], ('yes', 'evaluated'))])


class TestBordeEnLaSalida(_Corrida):

    def test_mg09(self):
        abre = [REGLA + x for x in ('action accept', 'destination port 22', 'protocol tcp')]
        lan = ['set service %s listen-address 10.75.1.1' % s for s in ('ssh', 'gui')]
        casos = {'er-cero': (abre + [REGLA + 'source address 0.0.0.0/0'], 1, ('yes', 'evaluated')),
                 'er-falta': (abre + [REGLA + 'source group address-group AUSENTE'], 0, ('no', 'partly evaluated: group AUSENTE not captured')),
                 'er-udp': (abre + [REGLA + 'protocol udp'], 0, ('yes', 'evaluated')),
                 'er-lan': (abre + lan, 0, ('yes', 'evaluated')),
                 'er-sinfw': (lan + ['set interfaces ethernet eth7 address 198.51.100.9/30'], 0, ('yes', 'evaluated')),
                 'er-sinfw-ssh': (lan[1:] + ['set interfaces ethernet eth7 address 198.51.100.9/30'], 1, ('yes', 'evaluated'))}
        run = self.corrida(dict((h + '.txt', en_set(h, BASE, *c[0])) for h, c in casos.items()))
        for host, (_lineas, n, cob) in casos.items():
            with self.subTest(host):
                self.assertEqual(len(self.hallazgos(run, host, 'MG-09')), n)
                self.assertEqual(self.cobertura(run, host, 'MG-09'), cob)

    def test_mg08_mismo_rol(self):
        mas = [REGLA + x for x in ('action accept', 'destination port 8291', 'protocol tcp')]
        run = self.corrida({'a.txt': en_set('ersuc11', BASE), 'b.txt': en_set('ersuc12', BASE, *mas), 'c.txt': en_set('erpta21', BASE),
                            'd.txt': en_set('erpta22', BASE.replace('WAN_LOCAL', 'ENTRADA'))})
        rol = dict((h, [f['description'] for f in self.hallazgos(run, h, 'MG-08') if f['object'].startswith('role')])
                   for h in ('ersuc11', 'ersuc12', 'erpta21', 'erpta22'))
        self.assertEqual(rol, {'ersuc11': [], 'erpta21': [], 'erpta22': [], 'ersuc12': [
            'Local firewall different from the one on ersuc11 (same role): eth0=WAN_LOCAL (rule 30).']})


class TestRutas(_Corridas):
    """D-80 y D-92: una ruta por siguiente salto, venga en las líneas que venga; apagada, ninguna."""

    ATRIBUTOS = (("description 'RESPALDO MPLS'",), ('distance 200',), ('disable',), ('description disable',), ('description distance',))

    def rutas(self, *lineas):
        run = self.corrida({'e.txt': en_set('er-rutas', BASE, *['set protocols static ' + x for x in lineas])})
        return sorted((r['prefix'], r['next_hop'], r['interface'], str(r['ad'])) for r in run.tables['routes'])

    def test_cualquier_combinacion_en_cualquier_orden(self):
        saltos, esperadas, lineas = [], [], []
        for n in range(1, 2 ** len(self.ATRIBUTOS)):   # cada subconjunto de atributos, en una red distinta y en los dos sentidos
            suyos = [a[0] for i, a in enumerate(self.ATRIBUTOS) if n >> i & 1]
            red, salto = '172.31.%d.0' % n, '10.75.1.%d' % n
            saltos.append(salto)
            lineas += ['route %s/24 next-hop %s %s' % (red, salto, a) for a in (suyos if n % 2 else suyos[::-1])]
            lineas += ['interface-route 172.30.%d.0/24 next-hop-interface eth1 %s' % (n, a) for a in suyos]
            if 'disable' not in suyos:
                ad = '200' if 'distance 200' in suyos else '1'
                esperadas += [(red, salto, '', ad), ('172.30.%d.0' % n, '', 'eth1', ad)]
        self.assertGreater(len(esperadas), 20)
        self.assertEqual(self.rutas(*lineas), sorted(esperadas))

    def test_dos_saltos_de_la_misma_red(self):
        self.assertEqual(self.rutas('route 0.0.0.0/0 next-hop 203.0.113.89', 'route 0.0.0.0/0 next-hop 203.0.113.94 distance 5',
                                    'route 0.0.0.0/0 next-hop 10.75.1.9 disable', 'route 10.99.0.0/16 blackhole distance 9'),
                         [('0.0.0.0', '203.0.113.89', '', '1'), ('0.0.0.0', '203.0.113.94', '', '5')])

    def test_interfaz_apagada(self):
        run = self.corrida({'e.txt': en_set('er-rutas', BASE, 'set interfaces ethernet eth0 disable')})
        self.assertEqual(dict((r['interface'], r['admin_status']) for r in run.tables['interfaces']), {'eth0': 'down', 'eth1': ''})


# --- pfSense (D-103) ---
PF_XML = '''<?xml version="1.0"?>
<pfsense>
<system>
<hostname>pf-borde</hostname>
<webgui>
<protocol>https</protocol>
%(gui)s
</webgui>
<ssh>
<enable>enabled</enable>
%(ssh)s
</ssh>
</system>
<interfaces>
<wan>
<enable></enable>
<if>em0</if>
<descr>%(descr)s</descr>
<ipaddr>%(ip)s</ipaddr>
<subnet>29</subnet>
</wan>
<lan>
<enable></enable>
<if>em1</if>
<descr>LAN</descr>
<ipaddr>10.76.1.1</ipaddr>
<subnet>24</subnet>
</lan>
</interfaces>
<filter>
%(reglas)s
</filter>
<aliases>
<alias>
<name>PROV</name>
<type>host</type>
<address>203.0.113.9 10.76.9.9</address>
</alias>
<alias>
<name>PRIV</name>
<type>network</type>
<address>10.0.0.0/8</address>
</alias>
<alias>
<name>GESTION</name>
<type>port</type>
<address>22 443</address>
</alias>
<alias>
<name>NUBE</name>
<type>host</type>
<address>soporte.example.com</address>
</alias>
</aliases>
</pfsense>'''
IFCONFIG = [x for n, d, ip in (('em0', 'WAN', '198.51.100.66'), ('em1', 'LAN', '10.76.1.1')) for x in (
    '%s: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500' % n, '\tdescription: ' + d,
    '\tinet %s netmask 0xfffffff8 broadcast 198.51.100.71' % ip, '\tstatus: active')]


def extremo(texto):
    negado, texto = texto.startswith('!'), texto.lstrip('!')
    out = ['<any></any>'] if texto == 'any' else ['<network>%s</network>' % texto if re.match(r'^(?:\(self\)|wan|lan|wanip|lanip)$', texto) else
                                                   '<address>%s</address>' % texto]
    return out + ['<not></not>'] * negado


def regla_xml(nombre, interfaz='wan', src='any', dst='(self)', puerto='443', proto='tcp', mas=()):
    return ['<rule>', '<type>pass</type>', '<interface>%s</interface>' % interfaz, '<ipprotocol>inet</ipprotocol>'] + (
        ['<protocol>%s</protocol>' % proto] if proto else []) + ['<source>'] + extremo(src) + ['</source>', '<destination>'] + extremo(dst) + (
        ['<port>%s</port>' % puerto] if puerto else []) + ['</destination>'] + list(mas) + ['<descr>%s</descr>' % nombre, '</rule>']


FLOTANTE = ('<floating>yes</floating>', '<quick>yes</quick>')


class TestPfsense(_Corridas):

    def xml(self, reglas, **kw):
        """Lo que sale con esas reglas, [(nombre, {datos de regla_xml})]: ({nombre: descripción}, cobertura de MG-09)."""
        d = dict({'gui': '', 'ssh': '', 'ip': '198.51.100.66', 'descr': 'WAN'}, **kw)
        d['reglas'] = '\n'.join(t for n, r in reglas for t in regla_xml(n, **r))
        run = self.corrida({'config-pf-borde.xml': (PF_XML % d).split('\n')})
        return self.salida(run)

    def pfctl(self, reglas, ifconfig=IFCONFIG, mas=()):
        p = '[2.7.2-RELEASE][admin@pf-borde.lab]/root: '
        texto = [p + 'ifconfig'] + ifconfig if ifconfig else []
        run = self.corrida({'pf.txt': texto + [p + 'pfctl -sr'] + ['%s flags S/SA keep state label "USER_RULE: %s"' % (r, n) for n, r in reglas] +
                            [x for c, lineas in mas for x in [p + c] + lineas] + [p]})
        return self.salida(run)

    def salida(self, run):
        did = next(iter(run.registry))
        hallazgos = self.hallazgos(run, did, 'MG-09')
        return dict((re.sub(r'^USER_RULE: | \(\w+\)$', '', f['object']), f['description']) for f in hallazgos), \
            self.cobertura(run, did, 'MG-09')

    def comprueba(self, salida, reglas, cobertura=('yes', 'evaluated')):
        self.assertEqual(sorted(salida[0]), sorted(n for n, _r in reglas if n.startswith('abre')))
        self.assertEqual(salida[1], cobertura)

    def test_config_xml(self):
        """Cada forma de escribir el destino, la interfaz, el origen, el puerto y el protocolo, sobre una regla que abre la GUI."""
        reglas = [('abre base', {})]
        for campo, abren, no_abren in (
                ('dst', ('any', 'wanip', '198.51.100.66', 'wan', '198.51.100.64/29', '!lan'), ('10.76.1.50', 'lan', '198.51.100.67', '!wan')),
                ('interfaz', ('WAN', 'em0', 'wan,lan', 'lan,wan'), ('lan', 'em1', 'openvpn')),
                ('src', ('203.0.113.9', '203.0.113.0/24', 'PROV', '!PRIV', '!10.0.0.0/8', '0.0.0.0/0', 'wan'),
                 ('10.1.1.1', 'PRIV', 'lan', '192.168.0.0/16')),
                ('puerto', ('80', '22', '22-443', '22:443', 'GESTION', ''), ('1194', '8443', '1000-2000', '23-79')),
                ('proto', ('', 'tcp/udp'), ('udp', 'icmp', 'esp', 'carp'))):
            reglas += [('abre %s %d' % (campo, i), {campo: v}) for i, v in enumerate(abren)]
            reglas += [('no %s %d' % (campo, i), {campo: v}) for i, v in enumerate(no_abren)]
        reglas += [('abre snmp', {'puerto': '161', 'proto': 'udp'}), ('no snmp', {'puerto': '161', 'proto': 'tcp'}),
                   ('abre flotante', {'interfaz': '', 'mas': FLOTANTE}), ('abre flotante in', {'mas': FLOTANTE + ('<direction>in</direction>',)}),
                   ('no flotante out', {'mas': FLOTANTE + ('<direction>out</direction>',)}),
                   ('no flotante lan', {'interfaz': 'lan', 'mas': FLOTANTE}), ('no apagada', {'mas': ('<disabled></disabled>',)})]
        self.comprueba(self.xml(reglas), reglas)

    def test_texto_del_hallazgo(self):
        out, _cob = self.xml([('abre a', {'puerto': '22-443'}), ('abre b', {'puerto': '', 'proto': ''}), ('abre c', {'puerto': '', 'proto': 'udp'})])
        self.assertEqual(sorted(out.values()), [
            'Rule on WAN em0 permits SNMP (port any) to the firewall itself from any.',
            'Rule on WAN em0 permits SSH/GUI (port 22-443) to the firewall itself from any.',
            'Rule on WAN em0 permits SSH/GUI/SNMP (port any) to the firewall itself from any.'])

    def test_puertos_propios(self):
        """La GUI y SSH en el puerto que dice config.xml; el 80 redirige a la GUI salvo que se apague."""
        for kw, espera in (({}, [22, 80, 443]), ({'gui': '<port></port>'}, [22, 80, 443]), ({'gui': '<port>10443</port>'}, [22, 80, 10443]),
                           ({'ssh': '<port>2222</port>'}, [80, 443, 2222]),
                           ({'gui': '<port>10443</port>\n<disablehttpredirect></disablehttpredirect>'}, [22, 10443])):
            texto = PF_XML % dict({'gui': '', 'ssh': '', 'ip': 'dhcp', 'descr': 'WAN', 'reglas': ''}, **kw)
            dev = types.SimpleNamespace(config_blocks=[{'family': 'pfsense', 'lines': list(enumerate(texto.split('\n'), 1))}])
            with self.subTest(kw):
                self.assertEqual(sorted(s.puerto for s in N._servicios_pf(dev) if s.nombre != 'SNMP'), espera)
        reglas = [('no 443', {}), ('abre', {'puerto': '10443'})]
        self.comprueba(self.xml(reglas, gui='<port>10443</port>'), reglas)

    def test_wan_sin_direccion_o_con_otro_nombre(self):
        """La interfaz 'wan' es la WAN aunque reciba su dirección por DHCP y se llame de otra forma; con una dirección privada y otro nombre, no."""
        reglas = [('abre', {'dst': 'wanip'})]
        for ip, descr, abre in (('dhcp', 'PROVEEDOR', 1), ('pppoe', 'PROVEEDOR', 1), ('10.80.0.2', 'WAN', 1), ('10.80.0.2', 'PLANTA', 0)):
            with self.subTest(ip, descr=descr):
                self.assertEqual(len(self.xml(reglas, ip=ip, descr=descr)[0]), abre)

    def test_lo_que_no_se_lee_se_nombra(self):
        reglas = [('duda', r) for r in ({'src': 'NUBE'}, {'src': 'FALTA'}, {'dst': 'FALTA'}, {'puerto': 'FALTA'}, {'dst': 'FALTA'})]
        self.comprueba(self.xml(reglas), [], ('no', 'partly evaluated: source soporte.example.com not read; source FALTA not read; '
                                                    'destination FALTA not read; port FALTA not read'))
        # y no importa si la regla no abre nada de todos modos
        self.comprueba(self.xml([('no 1', {'src': 'FALTA', 'puerto': '1194'}), ('no 2', {'dst': 'FALTA', 'src': '10.1.1.1'}),
                                 ('no 3', {'puerto': 'FALTA', 'interfaz': 'lan'}), ('no 4', {'src': 'FALTA', 'proto': 'esp', 'puerto': ''})]), [])

    def test_pfctl(self):
        r = 'pass in quick on em0 inet proto tcp from any to (self) port = https'
        reglas = [('abre self', r), ('abre ip', r.replace('(self)', '198.51.100.66')), ('abre interfaz', r.replace('(self)', '(em0)')),
                  ('abre ssh', r.replace('https', 'ssh')), ('abre rango', r.replace('= https', '22:443')), ('abre no 23', r.replace('= https', '!= 23')),
                  ('abre flotante', r.replace('on em0 ', '')), ('abre menos', r.replace('on em0', 'on ! em1')),
                  ('abre negado', r.replace('from any', 'from ! 10.0.0.0/8')), ('abre negada', r.replace('from any', 'from ! <FALTA>')),
                  ('no menos', r.replace('on em0', 'on ! em0').replace('(self)', '198.51.100.66')), ('no lan', r.replace('em0', 'em1')),
                  ('no udp', r.replace('tcp', 'udp')), ('no nat', r.replace('(self)', '10.76.1.50')), ('no sale', r.replace('pass in', 'pass out')),
                  ('no privado', r.replace('from any', 'from 10.76.9.0/24')), ('no bloquea', r.replace('pass in', 'block drop in')),
                  ('no tabla', r.replace('from any', 'from <INTERNA>')), ('abre tabla', r.replace('from any', 'from <EXTERNA>')),
                  ('abre <T>', r.replace('from any', 'from <AUSENTE>')), ('abre admin remota', r.replace('https', '2211'))]
        out = self.pfctl(reglas, mas=[('pfctl -t INTERNA -T show', ['   10.76.8.0/24']), ('pfctl -t EXTERNA -T show', ['   203.0.113.9'])])
        self.comprueba(out, reglas)
        self.assertIn('members of table <AUSENTE> not captured', out[0]['abre <T>'])
        self.assertIn('sources from table <EXTERNA>', out[0]['abre tabla'])
        self.assertIn('permits management (port 2211)', out[0]['abre admin remota'])

    def test_pfctl_sin_saber_que_es_el_destino(self):
        r = 'pass in quick on em0 reply-to (em0 198.51.100.65) inet proto tcp from any to %s port = https'
        self.comprueba(self.pfctl([('duda', r % '<WEB>')]), [], ('no', 'partly evaluated: members of table <WEB> not captured'))
        self.comprueba(self.pfctl([('duda', r % '198.51.100.66')], ifconfig=[]), [],
                       ('no', 'partly evaluated: address of em0 not captured (destination 198.51.100.66)'))
        self.comprueba(self.pfctl([('no', r % '10.76.1.50')], ifconfig=[]), [])

    def test_sin_saber_cual_es_la_wan(self):
        """Solo `pfctl -sr`: una regla que abriría la administración si su interfaz fuera la WAN no se calla."""
        r = 'pass in quick on em0 inet proto tcp from any to (self) port = https'
        for regla in (r, r.replace('on em0 ', '')):
            self.comprueba(self.pfctl([('duda', regla)], ifconfig=[]), [], ('no', 'partly evaluated: no interface identified as WAN'))
        self.comprueba(self.pfctl([('no', r.replace('from any', 'from 10.76.1.0/24')), ('no 2', r.replace('https', '1194'))], ifconfig=[]), [])

    def test_las_dos_fuentes_nombran_igual_la_interfaz(self):
        """'wan' de config.xml y 'em0' de pfctl: la regla sale con el mismo objeto."""
        objetos = []
        p = '[2.7.2-RELEASE][admin@pf-borde.lab]/root: '
        d = {'gui': '', 'ssh': '', 'ip': '198.51.100.66', 'descr': 'WAN', 'reglas': '\n'.join(regla_xml('gui'))}
        for archivos in ({'config-pf-borde.xml': (PF_XML % d).split('\n')},
                         {'pf.txt': [p + 'ifconfig'] + IFCONFIG + [p + 'pfctl -sr', 'pass in quick on em0 inet proto tcp from any to (self) port = https '
                                                                  'flags S/SA keep state label "USER_RULE: gui"', p]}):
            run = self.corrida(archivos)
            objetos.append([(f['object'], f['confidence']) for f in self.hallazgos(run, next(iter(run.registry)), 'MG-09')])
        self.assertEqual(objetos, [[('USER_RULE: gui (em0)', 'confirmed by config')], [('USER_RULE: gui (em0)', 'confirmed by output')]])


class TestVyosNuevo(_Corridas):
    """D-112: la sintaxis de VyOS 1.4 no se lee; se dice, y no se inventa ningún hallazgo."""

    CINCO = ('MG-05', 'MG-06', 'MG-08', 'MG-09', 'ST-06')
    PARES = ('set vpn ipsec site-to-site peer SITIO-B remote-address 203.0.113.140', 'set vpn ipsec site-to-site peer SITIO-B vti bind vti0')

    def test_cualquiera_de_sus_lineas(self):
        for i, (linea, fw) in enumerate((("set firewall ipv4 input filter rule 20 action 'accept'", 1), ('set firewall ipv4 input filter default-action drop', 1),
                                         ('set firewall zone LAN interface eth1', 1), ('set service ntp server 10.75.1.9', 0),
                                         ("set system syslog remote 10.75.1.8 facility all level 'info'", 0))):
            sin_fw = [t for t in BASE.split('\n') if 'firewall' not in t]
            run = self.corrida({'v.txt': en_set('vy-nuevo', *(sin_fw + [linea] + list(self.PARES)))}, 'v%d' % i)
            with self.subTest(linea):
                for c in self.CINCO + (('MG-02',) if fw else ()):
                    self.assertEqual(self.hallazgos(run, 'vy-nuevo', c), [], c)
                    self.assertEqual(self.cobertura(run, 'vy-nuevo', c), ('no', 'not evaluated: VyOS 1.4 or later syntax is not read'), c)
                self.assertEqual(bool(self.hallazgos(run, 'vy-nuevo', 'MG-02')), not fw)

    def test_la_de_antes_se_sigue_leyendo(self):
        run = self.corrida({'v.txt': en_set('vy-viejo', BASE, 'set system ntp server 10.75.1.9', 'set system syslog host 10.75.1.8 facility all level info',
                                            'set zone-policy zone LAN interface eth1')})
        self.assertEqual([self.cobertura(run, 'vy-viejo', c) for c in ('MG-05', 'MG-06', 'MG-08', 'MG-09')], [('yes', 'evaluated')] * 4)

    def test_otro_equipo_del_mismo_rol_no_se_compara_con_el(self):
        run = self.corrida({'a.txt': en_set('vyrol1', BASE, 'set service ntp server 10.75.1.9'), 'b.txt': en_set('vyrol2', BASE.replace('drop', 'accept'))})
        self.assertEqual([f['object'] for f in self.hallazgos(run, 'vyrol2', 'MG-08') if f['object'].startswith('role')], [])
        self.assertEqual(self.cobertura(run, 'vyrol2', 'MG-08'), ('yes', 'evaluated'))


if __name__ == '__main__':
    unittest.main()
