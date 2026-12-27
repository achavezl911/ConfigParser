# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (rc7): secretos que la revisión a ciegas encontró en el paquete (R03-1, R03-2, R03-3, R03-9, R04-1, R04-2,
R04-3, R04-5, R04-6). Secretos inventados: V no debe salir; lo demás de cada línea, sí."""

import importlib
import os
import re
import sys
import unittest
from unittest import mock
import zipfile

from tests.netcap.test_v150 import N, _Corrida

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CRUDO = sys.modules['netcap.redaccion.crudo']
V = 'Zx7kQm41pT'
LARGA = 'KpWqZrTnLm7Ys3Vb9Hd2'
ACP = importlib.import_module('motor.manejador_acp')
TAPADOR = ACP._Tapador
MARCA = re.compile(r'<REDACTED:[^>]*>')


def tapar(familia, comando, lineas):
    r = N.Redactor()
    r.start_block(familia, comando)
    return [r.process(x, i) for i, x in enumerate(lineas, 1)]


def config(*lineas):
    return tapar('cisco', 'show running-config', lineas)


def ros(*lineas):
    return tapar('routeros', '/export', lineas)


class TestScriptDeRouterOS(unittest.TestCase):
    """R04-1: el script empieza en el renglón siguiente ('on-event=\\')."""

    def test_el_valor_empieza_en_el_renglon_siguiente(self):
        for campo in ('on-event', 'source', 'down-script', 'on-up'):
            out = ros('/system scheduler', 'add name=aviso %s=\\' % campo,
                      '    "/tool fetch url=\\"https://example.com/%s/x\\"" host=192.0.2.1' % V, 'add name=otro')
            self.assertEqual(out[1:], ['add name=aviso %s=\\' % campo, '    "<REDACTED:script>" host=192.0.2.1', 'add name=otro'])

    def test_varios_renglones_y_uno_vacio(self):
        out = ros('/system script', 'add name=r policy=\\', '    ftp,read source=\\', '', '    ":local a \\"%s\\"\\r\\' % V,
                  '    \\n:local b \\"%s\\"" comment=hola' % LARGA, 'add name=otro')
        self.assertEqual(out[3:], ['', '    "<REDACTED:script>\\', '    <REDACTED:script>" comment=hola', 'add name=otro'])

    def test_sin_comillas(self):
        out = ros('/ppp profile', 'add name=x on-up=\\', '    %s local-address=10.1.1.1' % V, 'add name=y on-up=%s\\' % V,
                  '    -%s local-address=10.1.1.2' % LARGA)
        self.assertEqual(out[1:], ['add name=x on-up=\\', '    <REDACTED:script> local-address=10.1.1.1',
                                   'add name=y on-up=<REDACTED:script>\\', '    <REDACTED:script> local-address=10.1.1.2'])

    def test_clave_entre_comillas_con_espacios(self):
        """La misma causa en una contraseña: el resto de la frase quedaba a la vista."""
        for lineas in (['add name=ana password=\\', '    "casa azul %s" service=l2tp' % V],
                       ['add name=ana password="casa az\\', '    ul %s" service=l2tp' % V]):
            out = '\n'.join(ros('/ppp secret', *lineas))
            for x in ('casa', 'azul', 'ul ', V):
                self.assertNotIn(x, out)
            self.assertIn('service=l2tp', out)

    def test_lo_sano_no_cambia(self):
        sanas = ['/system scheduler', 'add name=vacio on-event=\\', '    "" interval=5m', 'add name=puente comment=\\',
                 '    "enlace a planta" interval=5m', 'add name=z on-event="" interval=1d']
        self.assertEqual(ros(*sanas), sanas)
        self.assertEqual(ros('add name=a on-event="/x %s" interval=5m' % V), ['add name=a on-event="<REDACTED:script>" interval=5m'])


class TestTextoLibre(unittest.TestCase):
    """R03-1 y R03-2: la palabra que sigue a 'Password' no siempre es la clave."""

    FRASES = ('Pass del modem %s', 'PSK sucursal Norte: %s', 'password WiFi invitados: %s', 'credenciales admin %s',
              'Password de acceso %s', 'pass modem: %s', 'Password del router: %s', 'PSK del tunel: %s', 'Community RO: %s',
              'comunidad de lectura: %s', 'Password de respaldo = %s', 'PSK sucursal Norte2024: %s')

    def test_descripcion_y_banner(self):
        for frase in self.FRASES:
            for v in (V, 'Girasol2031'):
                texto = frase % v
                self.assertNotIn(v, config('interface Vlan10', ' description ' + texto)[1], texto)
                self.assertNotIn(v, config('banner motd #', texto, '#')[1], texto)
                self.assertNotIn(v, config('interface Vlan10', ' description ' + texto + ' vence en mayo')[1], texto)

    def test_salida_y_tabla(self):
        crudo = CRUDO.cubrir('  Description: Pass del modem ' + V, CRUDO.tramos('  Description: Pass del modem ' + V))
        self.assertNotIn(V, crudo)
        ctx = sys.modules['netcap.redaccion.contexto']
        fila = 'Gi1/0/1   Pass del modem %s   Planta2026   up' % V
        self.assertEqual([fila[a:b] for a, b, _t in ctx.valores(fila, False, libre='table', lejos=True)], [V])   # no la otra columna

    def test_banner_como_descripcion(self):
        """Lo que un signo separa de su palabra se tapa en un banner igual que en una descripción, aunque no tenga cifras."""
        self.assertNotIn('Elefante', config('banner motd #', 'Password del router: Elefante', '#')[1])

    def test_lo_util_se_queda(self):
        for texto in ('uplink Planta2026 Gi1/0/1', 'usuarios sin password en SW-Planta2 puerto Te1/0/1', 'enlace a SRV-KEY hacia Sw1Core9300X',
                      'key 5 de TenGigabitEthernet1/0/48', 'Password ver 10.20.30.40/24', 'Equipo RB4011iGS+ de Planta2026'):
            self.assertEqual(config('interface Vlan10', ' description ' + texto)[1], ' description ' + texto)
        aviso = 'Unauthorized access is prohibited. Disconnect now. Shared Resources of Acme'
        self.assertEqual(config('banner motd #', aviso, '#')[1], aviso)


class TestCorteDeLaTerminal(unittest.TestCase):
    """R04-3: la terminal corta la línea a su ancho y el resto de la clave pasa a la línea siguiente."""

    VYOS = "set vpn ipsec site-to-site peer %s authentication pre-shared-secret '%s'"

    def cortar(self, familia, linea, ancho, sigue='interface Vlan10'):
        comando = 'show configuration commands' if familia == 'edgeos' else 'show running-config'
        out = tapar(familia, comando, [linea[:ancho], linea[ancho:], sigue])
        self.assertEqual(out[2], sigue)
        return out[:2]

    def assertTapada(self, clave, out):
        texto = MARCA.sub('', '\n'.join(out))
        for i in range(len(clave) - 3):
            self.assertNotIn(clave[i:i + 4], texto, out)

    def test_comilla_de_cierre(self):
        for equipo in ('192.0.2.9', 'sucursal.norte.example.com'):
            linea = self.VYOS % (equipo, LARGA)
            for ancho in range(linea.index(LARGA) - 1, linea.index(LARGA) + len(LARGA)):   # desde antes de la que abre
                out = self.cortar('edgeos', linea, ancho)
                self.assertTapada(LARGA, out)
                self.assertTrue(out[1].endswith("'"))

    def test_comilla_de_apertura(self):
        """La orden queda arriba, con la comilla o sin ella, y la clave empieza el renglón."""
        frase = 'Casa Linda 2024 Zorro Azul'
        wifi = "set interfaces wireless wlan0 ssid OficinaNorteDelTercerPiso security wpa passphrase '%s'" % frase
        dell = 'tacacs-server host tacacs-principal.example.com port 49 timeout 5 single key 7 "%s"' % LARGA
        for familia, linea, clave, marca in (('edgeos', wifi, frase, "<REDACTED:password>'"), ('cisco', dell, LARGA, None)):
            abre = linea.index(clave)
            for ancho in (abre - 1, abre):
                out = self.cortar(familia, linea, ancho)
                self.assertTapada(clave, out)
                self.assertTrue(linea.startswith(out[0][:60]), out)
                self.assertIn(marca or '<REDACTED:', out[1])
            self.assertTapada(clave, tapar(familia, 'show running-config', [linea[:abre - 1].rstrip(), linea[abre - 1:]]))

    def test_lo_que_sigue_a_una_clave_en_el_borde(self):
        """El menú de RouterOS y 'pbkdf2' no son el resto de la clave de la línea anterior."""
        smb = 'add name=usuario-de-respaldos-nocturnos read-only=no comment=x password=' + LARGA
        for menu in ('/ipv6 address', '/ipv6 firewall filter', '/ip address', '/ipv6'):
            self.assertEqual(ros('/ip smb users', smb, menu)[1:], [smb.replace(LARGA, '<REDACTED:secret>'), menu])
        hash_ = '$sha512$5000$KpWqZrTnLm7Ys3Vb9Hd2aa==$Qx7Lm2KpWqZrTnLm7YZx9w=='
        for sigue in (' pbkdf2 privilege 15', ' pbkdf2'):
            self.assertEqual(config('username administrador.redes password ' + hash_, sigue)[1], sigue)

    def test_clave_con_espacios_o_de_varias_lineas(self):
        frase = 'Casa Linda 2024 Zorro Azul'
        linea = "set interfaces wireless wlan0 ssid OficinaNorte security wpa passphrase '%s'" % frase
        self.assertTapada(frase, self.cortar('edgeos', linea, 84))
        llave = 'aB3dE5' * 40
        linea = self.VYOS % ('192.0.2.9', llave)
        out = tapar('edgeos', 'show configuration commands', [linea[i:i + 80] for i in range(0, len(linea), 80)])
        self.assertTapada(llave, out)

    def test_palabra_clave_partida(self):
        linea = 'set vpn l2tp remote-access authentication local-users username usuario.largo.x password ' + LARGA
        for ancho in (linea.index('assword'), linea.index('word '), linea.index(LARGA) - 1, linea.index(LARGA)):
            out = self.cortar('edgeos', linea, ancho)
            self.assertTapada(LARGA, out)
            self.assertEqual(MARCA.sub('', ''.join(out)), linea.replace(LARGA, ''))

    def test_clave_larga_y_texto_que_sigue(self):
        larga = 'aB3' * 21 + 'z'   # la marca acorta la línea
        self.assertTapada(larga, self.cortar('cisco', ' neighbor sucursal.example.com password 7 ' + larga, 80))
        hash_ = '$sha512$5000$abcDEFghiJKLmnoPQRstu==$' + LARGA
        out = self.cortar('cisco', 'username administrador.de.redes.x password %s pbkdf2 privilege 15' % hash_, 80)
        self.assertTapada(LARGA, out)
        self.assertTrue(out[1].endswith('> pbkdf2 privilege 15'), out)

    def test_lo_sano_no_cambia(self):
        texto = 'interface GigabitEthernet1/0/1\n description ' + 'enlace hacia la planta norte ' * 3 + 'pasillo\n shutdown\nend'
        self.assertEqual(config(*texto.split('\n')), texto.split('\n'))
        out = config('tacacs-server host tacacs-principal.example.com timeout 10 single-connection key ' + LARGA, 'interface Vlan10',
                     ' ip address 10.1.1.1 255.255.255.0', 'end')
        self.assertEqual(out[1:], ['interface Vlan10', ' ip address 10.1.1.1 255.255.255.0', 'end'])
        nota = ' description ' + 'enlace hacia la planta norte ' * 3 + 'ver wifi-password-norte'
        self.assertEqual(config(nota, 'interface Vlan10')[1], 'interface Vlan10')
        for linea in ("set system login banner pre-login 'Solo personal", "autorizado'"):
            self.assertEqual(tapar('edgeos', 'show configuration commands', [linea]), [linea])


class TestTablasSinPalabraClave(_Corrida):
    """R04-2 y R03-9: la palabra clave está en el título, no en la fila."""

    def test_comandos_que_no_se_copian(self):
        for c in ('/radius/print', '/radius pr', '/radius print', '/user-manager user print', '/user-manager/router/print',
                  '/ip smb users print', '/ip/smb/users/print', '/container/envs/print', '/container envs print',
                  '/ip/ipsec/identity/print', 'show event manager environment', 'sh event man env all'):
            self.assertTrue(N.raw_block_secret_reason(c), c)
        for c in ('/ip/address/print', '/interface/print', '/ip/smb/print', '/container/print', 'show event manager policy registered',
                  'show radius statistics', 'show environment all', 'show interfaces gi1/0/1'):
            self.assertEqual(N.raw_block_secret_reason(c), '', c)

    def test_paquete(self):
        prompt, entrada = '[admin@RB-DOS] > ', os.path.join(self.work, 'in')
        os.makedirs(entrada)
        with open(os.path.join(entrada, 'rb.log'), 'w', encoding='utf-8') as h:
            h.write('\n'.join([
                prompt + '/system resource print', ' version: 7.16.1 (stable)', ' board-name: RB4011iGS+', ' platform: MikroTik',
                prompt + '/radius/print', '#    SERVICE  ADDRESS   SECRET', '0    ppp      10.1.1.5  ' + V, prompt, '']))
        N.run_pipeline(N.Options([entrada], os.path.join(self.work, 'out'), quiet=True, include_raw=True,
                                 run_time=N.SELFTEST_RUN_TIME))
        publicado = _publicado(os.path.join(self.work, 'out'))
        self.assertIn('board-name: RB4011iGS+', publicado)
        self.assertIn('/radius/print', publicado)
        self.assertNotIn(V, publicado)


class TestUnNombreNoSePierde(_Corrida):
    """Lo que tiene forma de clave lejos de la palabra ('PW 100 hacia BODEGA01') se tapa en su línea y no se busca en el resto."""

    CDP = ['-------------------------', 'Device ID: Queretaro2020', 'Entry address(es): ', '  IP address: 10.20.0.2',
           'Platform: cisco C9300-24T,  Capabilities: Switch IGMP ',
           'Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet1/0/24', 'Holdtime : 155 sec', '']

    def test_paquete(self):
        sw = 'SW-UNO#'
        todo = self.correr({'BODEGA01_sw.txt': [
            sw + 'show running-config', 'version 17.9', 'hostname SW-UNO', '!', 'interface GigabitEthernet1/0/1',
            ' description PW 100 hacia Queretaro2020 MPLS', 'interface GigabitEthernet1/0/2', ' description PW 100 hacia BODEGA01 piso 2',
            'end', sw + 'show interfaces description', 'Interface                      Status         Protocol Description',
            'Gi1/0/1                        up             up       PW 100 hacia Queretaro2020 MPLS',
            'Gi1/0/2                        up             up       PW 100 hacia BODEGA01 piso 2',
            'Gi1/0/3                        up             up       PSK %s de RB4011iGS+' % V,
            sw + 'show cdp neighbors detail'] + self.CDP + [sw],
            'rb.txt': ['[admin@RB-UNO] > /system resource print', ' version: 7.16.1 (stable)', ' board-name: RB4011iGS+',
                       ' platform: MikroTik', '[admin@RB-UNO] > /export', '# model = RB4011iGS+', '/interface bridge',
                       'add name=bridge comment="key del gabinete RB4011iGS+ planta baja"', 'add name=otro comment="PSK Norte: %s"' % V,
                       '/system identity', 'set name=RB-UNO', '[admin@RB-UNO] > ']})
        for queda in ('BODEGA01_sw.txt', 'Device ID: Queretaro2020', 'board-name: RB4011iGS+', '# model = RB4011iGS+'):
            self.assertIn(queda, todo)
        for tabla, nombre in (('neighbors.csv', 'Queretaro2020'), ('devices.csv', 'RB4011iGS+'), ('devices.csv', 'BODEGA01_sw.txt')):
            self.assertIn(nombre, _publicado(os.path.join(self.work, 'out'), tabla))
        for tapado in (V, 'hacia Queretaro2020', 'hacia BODEGA01', 'gabinete RB4011iGS+'):
            self.assertNotIn(tapado, todo)

    def correr(self, textos, **opciones):
        entrada, sale = os.path.join(self.work, 'in'), os.path.join(self.work, 'out')
        os.makedirs(entrada)
        for nombre, lineas in textos.items():
            with open(os.path.join(entrada, nombre), 'w', encoding='utf-8') as h:
                h.write('\n'.join(lineas))
        N.run_pipeline(N.Options([entrada], sale, quiet=True, include_raw=True, run_time=N.SELFTEST_RUN_TIME, **opciones))
        return _publicado(sale)

    def test_la_clave_se_busca_en_todo_el_paquete(self):
        """Lo que una orden, un banner, un par 'usuario / clave' o un log dicen que es una clave se tapa también en otro equipo."""
        claves = (V, 'Qn8vLk52wR', 'Hd3mTz96bK', 'Wc5tRj83xN')
        uno, dos = 'SW-UNO#', 'SW-DOS#'
        todo = self.correr({
            'a.txt': [uno + 'show running-config', 'version 17.9', 'hostname SW-UNO', '!', 'interface Vlan5',
                      ' description Password modem Norte admin / ' + claves[2], 'banner motd ^C', 'Acceso restringido',
                      'password modem ' + claves[0], 'passwd root ' + claves[1], '^C', 'end', uno + 'show logging', 'Syslog logging: enabled',
                      'Dec 12 10:00:00: %%LINK-3-UPDOWN: Interface Vlan5 (password modem %s), changed state to up' % claves[3], uno],
            'z.txt': [dos + 'show running-config', 'version 17.9', 'hostname SW-DOS', '!'] + [
                x for i, v in enumerate(claves) for x in ('interface Vlan%d' % (i + 5), ' description respaldo %s fin' % v)] + ['end', dos]})
        self.assertIn('description respaldo <REDACTED:', todo)
        self.assertEqual([v for v in claves if v in todo], [])

    def test_dos_palabras_clave_seguidas(self):
        """'secret key: X': la clave se registra y se tapa también en otro equipo, donde nada la anuncia."""
        textos = (('secret key: ', V), ('wifi key password: ', 'Qn8vLk52wR'), ('token key: ', 'Girasol2031'), ('PSK pin para root es ', 'Hd3mTz96bK'))
        uno, dos = 'SW-UNO#', 'SW-DOS#'
        todo = self.correr({
            'a.txt': [uno + 'show running-config', 'version 17.9', 'hostname SW-UNO', '!'] + [
                x for i, (t, v) in enumerate(textos[:3]) for x in ('interface Vlan%d' % (i + 5), ' description ' + t + v)] + ['end', uno],
            'rb.txt': ['[admin@RB-UNO] > /export', '# model = RB4011iGS+', '/interface bridge', 'add name=b comment="%s%s"' % textos[3],
                       '/system identity', 'set name=RB-UNO', '[admin@RB-UNO] > '],
            'z.txt': [dos + 'show running-config', 'version 17.9', 'hostname SW-DOS', '!'] + [
                x for i, (_t, v) in enumerate(textos) for x in ('interface Vlan%d' % (i + 5), ' description respaldo %s fin' % v)] + ['end', dos]})
        self.assertIn('description respaldo <REDACTED:', todo)
        self.assertEqual([v for _t, v in textos if v in todo], [])

    def test_clave_cortada_antes_del_espacio(self):
        er, frase = 'ubnt@ER-UNO:~$ ', 'Casa Verde 2031 Lobo'
        orden = 'set system login user administrador.de.redes authentication plaintext-password'
        todo = self.correr({'er.txt': [er + 'show version', 'Version:      v2.0.9-hotfix.7', 'HW model:     EdgeRouter 4',
                                       er + 'show configuration commands', 'set system host-name ER-UNO', orden, " '%s'" % frase, er + 'exit']})
        self.assertIn(orden, todo)
        self.assertNotIn(frase, todo)
        self.assertNotIn('Lobo', todo)

    def test_solo_en_su_linea(self):
        for texto, busca, queda in (('PW 100 hacia BODEGA01', [], False), ('PSK del sitio BODEGA01: ' + V, [], False),
                                    ('PSK %s hacia BODEGA01' % V, [V], True)):   # la clave ya está junto a la palabra
            r = N.Redactor()
            r.start_block('cisco', 'show running-config')
            out = r.process(' description ' + texto, 1)
            self.assertEqual([v for v, t, _n in r.values if t != 'nearby'], busca)
            self.assertEqual('BODEGA01' in out, queda, out)
            self.assertNotIn(V, out)


class TestRenglonQueSigue(_Corrida):
    """Lo que sigue a una palabra clave o a una clave en el renglón siguiente."""

    correr = TestUnNombreNoSePierde.correr

    def test_no_inventa_una_clave(self):
        """Un banner o una descripción larga que termina en 'clave': la palabra que sigue no es una contraseña del equipo."""
        aviso = 'Para entrar a este equipo use solamente su usuario personal del dominio y su propia clave'
        nota = ' description ' + 'enlace hacia la planta norte ' * 2 + 'ver la nota de la clave'
        todo = self.correr({'a.txt': ['SW-UNO#show running-config', 'version 17.9', 'hostname SW-UNO', '!', 'interface Vlan5',
                                      ' description ZORRILLO-NOC', '!', 'interface Vlan6', nota, ' ipv6 address 2001:db8:5::1/64', '!',
                                      'banner motd ^C', aviso, 'ZORRILLO', '^C', 'end', 'SW-UNO#']})
        self.assertGreaterEqual(min(len(aviso), len(nota)), 78)
        self.assertIn('description ZORRILLO-NOC', todo)
        self.assertIn(' ipv6 address 2001:db8:5::1/64', todo)
        self.assertNotIn('SEC-01', _publicado(os.path.join(self.work, 'out'), 'findings.csv'))

    def test_la_firma_bajo_una_pregunta(self):
        """Bajo '...password:' puede ir la firma del banner: no es un hallazgo ni se borra del paquete."""
        for firma in ('ZORRILLO', 'MesaDeAyuda', 'soporte@example.com'):
            with self.subTest(firma):
                self.tearDown()
                self.setUp()
                todo = self.correr({'a.txt': [
                    'SW-UNO#show running-config', 'version 17.9', 'hostname SW-UNO', '!', 'interface Vlan5',
                    ' description %s-NOC' % firma, '!', 'snmp-server contact ' + firma, 'banner motd ^C',
                    'Para entrar use su usuario del dominio y su propio password:', firma, '^C', 'end', 'SW-UNO#']})
                self.assertIn('description %s-NOC' % firma, todo)
                self.assertIn('snmp-server contact ' + firma, todo)
                self.assertNotIn('SEC-01', _publicado(os.path.join(self.work, 'out'), 'findings.csv'))

    def test_la_clave_sola_bajo_su_pregunta(self):
        for pregunta in ('La clave es:', 'Contrasena:', 'Password is:', 'Usuario visita, password ='):
            out = config('banner motd ^C', pregunta, V, '^C', 'interface Vlan5')
            self.assertEqual(MARCA.sub('is:', out[1]), pregunta)
            self.assertRegex(out[2], '^<REDACTED:[^>]+>$')
            self.assertEqual(out[3:], ['^C', 'interface Vlan5'])
        for lineas in (('Horario:', 'Lunes2024'), ('Password:', 'Solicitar a soporte'), ('Password:', '^C')):
            self.assertEqual(config('banner motd ^C', *lineas)[1:], list(lineas))

    def test_corte_a_80_columnas(self):
        for corte in range(1, len(LARGA) - 1):   # de una sola letra no se sabe
            for cola in ('', ' piso 5'):
                for orden in ('password: ', 'password '):
                    antes = ' description enlace ' + 'x' * (80 - corte - 21 - len(orden)) + ' ' + orden
                    linea = antes + LARGA + cola
                    out = config(linea[:80], linea[80:], ' shutdown')
                    self.assertEqual(MARCA.sub('', out[1]), cola, (corte, out))
                    self.assertEqual(out[2], ' shutdown')

    def test_corte_en_snmpv3(self):
        dos = ':'.join('%02x' % (7 * i % 256) for i in range(16)), ':'.join('%02x' % (11 * i % 256) for i in range(16))
        for largo in range(1, 60):
            linea = 'snmp-server user %s grupo v3 encrypted auth md5 %s priv aes 128 %s' % (('u' * largo,) + dos)
            out = '\n'.join(tapar('cisco', 'show running-config', [linea[i:i + 80] for i in range(0, len(linea), 80)]))
            for v in dos:
                self.assertFalse([v[i:i + 9] for i in range(len(v) - 8) if v[i:i + 9] in out], (largo, out))

    def test_corte_en_una_tabla(self):
        fila = 'Gi1/0/%d                        up             up       '
        una = fila % 4 + 'enlace password: Hk5#cortaCuatro'
        otra = fila % 5 + 'password: ' + V
        una = una.replace('enlace', 'enlace' + ' x' * 40, 1)
        n = len(fila % 4)
        una = una[:n] + una[-(80 - n + len('rtaCuatro')):]
        otra = otra[:n] + 'x' * (80 - len(otra)) + otra[n:]
        self.assertEqual((una[80:], len(otra)), ('rtaCuatro', 80))
        todo = self.correr({'a.txt': ['SW-UNO#show interfaces description', 'Interface                      Status         Protocol Description',
                                      una[:80], una[80:], otra, fila % 6 + 'libre', 'SW-UNO#']})
        self.assertNotIn('rtaCuatro', todo)
        self.assertNotIn(V, todo)
        self.assertIn('Gi1/0/6  ', todo)   # la fila que sigue no es el resto de la clave

    def test_clave_con_espacios_en_un_texto(self):
        for texto, queda in (("key = 'Urano 08 largo' sitio", " sitio"), ('Password: P@ss w0rd#406', ''), ("Password: '%s' x" % V, ' x')):
            out = config('interface Vlan5', ' description ' + texto)[1]
            self.assertEqual(re.sub(r'[ \']+', ' ', out.rsplit('>', 1)[1]).rstrip(), queda.rstrip(), out)
            self.assertNotIn('w0rd', out)
            self.assertNotIn('Urano', out)


class TestTapadoSoloEnSuLinea(_Corrida):
    """Lo que se tapó lejos de la palabra clave: si es una clave se tapa en todo el paquete; si no, y sigue a la vista, se avisa."""

    correr = TestUnNombreNoSePierde.correr

    def dos(self, valor):
        a, b = 'SW-UNO#', 'SW-DOS#'
        return self.correr({
            'a.txt': [a + 'show running-config', 'version 17.9', 'hostname SW-UNO', '!', 'interface Vlan5',
                      ' description PSK sucursal Norte: ' + valor, 'end', a],
            'b.txt': [b + 'show running-config', 'version 17.9', 'hostname SW-DOS', '!', 'interface Vlan5',
                      ' description hacia Norte %s fibra' % valor, 'end', b]})

    def test_una_clave(self):
        todo = self.dos(V)
        self.assertNotIn(V, todo)
        self.assertNotIn('Secret check by value: REVIEW', todo)

    def test_pudo_ser_un_nombre(self):
        todo = self.dos('Torre2Norte')
        self.assertIn('hacia Norte Torre2Norte fibra', todo)
        self.assertIn('Secret check by value: REVIEW', todo)
        self.assertRegex(todo, r'WARNING: Secret check: 1 word\(s\) hidden in a line with a keyword')

    def test_un_nombre_no_da_aviso(self):
        """Con la forma de un nombre no hay aviso: saldría en casi toda captura sana."""
        for valor in ('BODEGA01', 'ZORRILLO2024', 'SRVPERA2019', 'Girasol2031'):
            with self.subTest(valor):
                self.tearDown()
                self.setUp()
                todo = self.dos(valor)
                self.assertIn('hacia Norte %s fibra' % valor, todo)
                self.assertIn('Secret check by value: OK', todo)
                self.assertNotIn('hidden in a line with a keyword', todo)

    def test_el_modelo_de_un_equipo(self):
        todo = self.correr({'rb.txt': ['[admin@RB-UNO] > /system resource print', ' version: 7.16.1 (stable)', ' board-name: RB4011iGS+',
                                       ' platform: MikroTik', '[admin@RB-UNO] > /export', '# model = RB4011iGS+', '/interface bridge',
                                       'add name=bridge comment="key del gabinete RB4011iGS+ planta baja"', '[admin@RB-UNO] > ']})
        self.assertIn('RB4011iGS+', _publicado(os.path.join(self.work, 'out'), 'devices.csv'))
        self.assertNotIn('gabinete RB4011iGS+', todo)


class TestReportePdf(unittest.TestCase):
    """El reporte del FMC, tapado como una captura (manejador_acp._Tapador)."""

    def test_token_en_un_objeto(self):
        for url in ('https://hooks.slack.com/services/T000/B000/%s', 'https://api.telegram.org/bot778899001:AAHk-%s/getMe'):
            t = TAPADOR()
            out = t.nombre(url % V)
            self.assertNotIn(V, out)
            self.assertTrue(out.startswith(url[:20]), out)
            self.assertTrue(any(V in x for x in t.claves))
        for sano in ('URL-1', 'https://example.com/bot/estado', 'Clave Bancaria'):
            self.assertEqual(TAPADOR().nombre(sano), sano)

    def test_campo_de_varias_palabras(self):
        self.assertRegex(TAPADOR().campo('Password', 'Fmcc 520 x'), '^<REDACTED:[^>]+>$')
        self.assertEqual(TAPADOR().campo('Description', 'planta 520 x'), 'planta 520 x')

    def test_tamano_de_una_llave(self):
        linea = 'Minimum expected Diffie Hellman key size : 2048 bits'
        self.assertEqual(CRUDO.cubrir(linea, CRUDO.tramos(linea)), linea)


class TestPoliticaDePuntaAPunta(_Corrida):
    """Los nombres de la política y los de las capturas no se borran aunque un texto los cite junto a una palabra clave."""

    SRV, GRUPO, ZONA, REGLA, SW = 'mxQro02Srv1', 'gpMty07Web3', 'znGdl05Dmz2', 'rlPue08Vpn4', 'mxQro02Sw1'

    def setUp(self):
        super(TestPoliticaDePuntaAPunta, self).setUp()
        F = ACP.fmc_acp
        rep = F.ParsedReport()
        rep.cover, rep.npages = ['Access Control Policy Report', 'ACP-Prueba'], 9
        rep.policy.update({'Name': 'ACP-Prueba'})
        r = F.Rule(1, self.REGLA, 'Mandatory', 'Rule 1: ' + self.REGLA, 3)
        citas = [y + x for y in ('portal password reset en ', 'reset password: ')
                 for x in (self.SRV, self.GRUPO, self.ZONA, self.REGLA, self.SW, V)]
        r.fields.update({'Action': ['Allow'], 'Source Zones': [self.ZONA], 'Destination Networks': [self.GRUPO], 'Comments': citas})
        rep.rules.append(r)
        rep.objects += [F.ObjectRec('Network', self.SRV, ['10.1.1.9'], 5), F.ObjectRec('Network Group', self.GRUPO, [self.SRV], 5)]
        self.rep, rep.by_name = rep, {}
        for o in rep.objects:
            rep.by_name.setdefault(o.name, []).append(o)
        cambio = mock.patch.object(F, 'parse_report', lambda ruta: rep)
        cambio.start()
        self.addCleanup(cambio.stop)

    def test_paquete(self):
        nota = [' description cambio de key TACACS en ' + x for x in (self.SRV, self.GRUPO, self.ZONA, self.REGLA)]
        lineas = [y for i, x in enumerate(nota) for y in ('interface Vlan%d' % (i + 5), x, '!')]
        todo = TestUnNombreNoSePierde.correr(self, {'politica.pdf': ['%PDF-1.4'], 'a.txt': [
            self.SW + '#show running-config', 'version 17.9', 'hostname ' + self.SW, '!'] + lineas + [
                'interface Vlan9', ' description hacia Norte %s fibra' % V, 'end', self.SW + '#']},
            external_handlers={'.pdf': ACP.ManejadorACP()})
        sale = os.path.join(self.work, 'out')
        for x, tabla in ((self.SRV, 'objects.csv'), (self.GRUPO, 'objects.csv'), (self.ZONA, 'policy_rules.csv'),
                         (self.REGLA, 'policy_rules.csv'), (self.GRUPO, 'policy_rules.csv'), (self.SW, 'devices.csv')):
            self.assertIn(x, _publicado(sale, tabla), tabla)
        self.assertIn('description hacia Norte <REDACTED:candidate', todo)
        self.assertNotIn(V, todo)
        self.assertNotIn('password reset en ' + self.SRV, todo)
        self.assertNotIn('reset password: ' + self.SRV, todo)

    def test_clave_de_una_captura_en_el_nombre_de_una_regla(self):
        """Una captura la anuncia como clave: se tapa en todo el paquete aunque el nombre de una regla la traiga."""
        clave = 'Ba5jRz48aKd5'
        r = ACP.fmc_acp.Rule(2, 'Acceso temporal ' + clave, 'Mandatory', 'Rule 2: Acceso temporal ' + clave, 3)
        r.fields.update({'Action': ['Allow'], 'Source Zones': [self.ZONA]})
        self.rep.rules.append(r)
        todo = TestUnNombreNoSePierde.correr(self, {'politica.pdf': ['%PDF-1.4'], 'a.txt': [
            self.SW + '#show running-config', 'version 17.9', 'hostname ' + self.SW, '!', 'interface Vlan5',
            ' description password ' + clave, '!', 'interface Vlan6', ' description respaldo %s fin' % clave, 'end', self.SW + '#']},
            external_handlers={'.pdf': ACP.ManejadorACP()})
        self.assertNotIn(clave, todo)
        self.assertIn('Acceso temporal <REDACTED:candidate', todo)
        self.assertIn(self.SRV, _publicado(os.path.join(self.work, 'out'), 'objects.csv'))


class TestOrdenesTecleadas(unittest.TestCase):

    @staticmethod
    def orden(texto):
        r = N.Redactor()
        r.start_block('cisco', texto)
        return r.redact_command(texto, 1)

    def test_aaa_de_nxos(self):
        """R03-3: 'test aaa server <tipo> <equipo> [vrf X] <usuario> <clave>'."""
        for antes in ('test aaa server radius 10.1.1.9 vrf management jperez ', 'test aaa server tacacs+ 10.1.1.9 jperez ',
                      'test aaa group ISE vrf management jperez ', 'test aaa group ISE jperez ',
                      'test aaa group tacacs+ server 10.1.1.9 jperez '):
            for v in (V, 'elefante'):
                self.assertEqual(self.orden(antes + v), antes + '<REDACTED:password>')

    def test_token_en_una_url(self):
        """R04-5: el token es parte de la dirección."""
        for url, queda in (('https://api.telegram.org/bot778899001:%s/getMe', 'api.telegram.org'),
                           ('https://hooks.slack.com/services/T000/B000/%s', 'hooks.slack.com'),
                           ('https://discord.com/api/webhooks/7788/%s', 'discord.com')):
            out = self.orden('/tool fetch url="%s"' % (url % ('AAHk-' + V)))
            self.assertNotIn(V, out)
            self.assertIn(queda, out)
        for sana in ('/tool fetch url="https://example.com/bot/estado"', 'ping api.telegram.org', 'curl http://bot12:8080/x', 'show webhook status'):
            self.assertEqual(self.orden(sana), sana)


def _publicado(carpeta, solo=''):
    """Todo lo que se escribió, junto, o solo los archivos con ese nombre."""
    out = []
    for r, _d, fs in os.walk(carpeta):
        for f in (x for x in fs if not solo or x == solo):
            ruta = os.path.join(r, f)
            if zipfile.is_zipfile(ruta):   # el Excel y el paquete
                with zipfile.ZipFile(ruta) as z:
                    out += [z.read(x).decode('utf-8', 'replace') for x in z.namelist()]
                continue
            with open(ruta, 'rb') as h:
                out.append(h.read().decode('utf-8', 'replace'))
    return '\n'.join(out)


class TestSeudonimos(unittest.TestCase):

    def test_el_texto_dice_lo_que_no_cambia(self):
        """R04-6: README.txt prometía cambiar cada IPv4; una escrita de otra manera se queda."""
        with open(os.path.join(RAIZ, 'README.txt'), encoding='utf-8') as h:
            texto = ' '.join(h.read().split())
        self.assertIn('each IPv4 address written as four numbers (10.1.2.3) is replaced', texto)
        self.assertIn('An address written in another way stays as it is', texto)
        p = N.Pseudonymizer(b'0' * 32)
        for v in ('option 43 hex f104.0a4d.3e8e', 'usuarios 10.77.33.x', 'LAN_10.77.33'):
            self.assertEqual(p.apply(v), v)
        self.assertNotIn('10.77.62.142', p.apply('ip address 10.77.62.142'))


if __name__ == '__main__':
    unittest.main()
