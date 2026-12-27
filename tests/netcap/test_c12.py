# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (C-12): plano de administración. Solo muestras sintéticas."""

import collections
import itertools
import unittest

from tests.netcap.test_cor4 import VERSION as _VERSION, cap
from tests.netcap.test_v150 import N, _Corrida
from netcap.parsers import config_ios
from netcap.verificaciones import administracion as A

VERSION = dict(
    _VERSION, iosxe='Cisco IOS XE Software, Version 16.12.05b\nCisco IOS Software [Gibraltar], Catalyst L3 Switch Software '
    '(CAT9K_IOSXE), Version 16.12.5b, RELEASE SOFTWARE (fc3)\ncisco C9300-48P (X86) processor with 1343703K/6147K bytes of memory.',
    os9='Dell Real Time Operating System Software\nDell Operating System Version:  2.0\nDell Application Software Version:  '
    '9.14(2.4)\nSystem Type: S4048-ON',
    ftd='-------------------[ lab-ftd ]--------------------\nModel                     : Cisco Firepower 2130 Threat Defense (77) '
    'Version 7.0.5 (Build 72)\nUUID                      : 11111111-2222-3333-4444-555555555555')
SI = ('yes', 'evaluated')
PARTE = 'partly evaluated: '
C01 = 'espera a C-01 (lector de config_ios)'


def conf(so, host, *lineas, **k):
    """La configuración entera de un equipo, como la escribe su sistema."""
    cuerpo = '\n'.join(lineas)
    if so in ('asa', 'ftd'):
        return ': Saved\n:\n%s \n!\nhostname %s\n%s\n: end' % (k.get('marca') or {
            'asa': 'ASA Version 9.12(4)', 'ftd': 'NGFW Version 7.0.5'}[so], host, cuerpo)
    if so == 'nxos':
        return '!Command: show running-config\n!Time: Tue Dec  1 09:00:10 2026\n\nversion 9.3(8)\nhostname %s\n%s' % (host, cuerpo)
    if so == 'os10':
        return '! Version 10.5.3.4\n!\nhostname %s\n%s\n!' % (host, cuerpo)
    if so == 'os9':
        return 'Current Configuration ...\n! Version 9.14(2.4)\n!\nhostname %s\n%s\n!\nend' % (host, cuerpo)
    return 'Building configuration...\n\nCurrent configuration : 2048 bytes\n!\nversion %s\nhostname %s\n!\n%s\n!\nend' % (
        '16.12' if so == 'iosxe' else '15.2', host, cuerpo)


def vty(*lineas):
    return ('line con 0', 'line vty 0 4') + lineas


Equipo = collections.namedtuple('Equipo', 'so salidas')


def entera(so, *lineas, **k):
    """Un equipo con su configuración entera y, en `mas`, otras salidas."""
    cmd = 'show running-configuration' if so == 'os10' else 'show running-config'
    return Equipo(so, lambda h: [(cmd + k.get('filtro', ''), conf(so, h, *lineas, **k))] + list(k.get('mas', ())))


def a_mano(plataforma, *marcas):
    """Un equipo sin capturas, para poner a mano lo que dejan otros módulos."""
    dev = N.DeviceData()
    dev.device_id, dev.platform, dev.flags = 'x', plataforma, set(marcas)
    return dev


def evaluar(dev, check):
    """([(severidad, descripción, ref)], cobertura) de una verificación del plano de administración."""
    eng = N.CheckEngine(None)
    eng.mgmt(dev)
    return ([(f['severity'], f['description'], f['evidence_ref']) for f in eng.findings if f['check'] == check],
            next((c['evaluated'], c['reason']) for c in eng.coverage if c['check'] == check))


def suelto(so, *salidas):
    return Equipo(so, lambda h: list(salidas))


class _Casos(_Corrida):
    cuenta = itertools.count()

    def correr(self, equipos, *checks):
        """{nombre: ([(verificación, severidad, objeto, descripción)], {verificación: cobertura})}, todos en una corrida."""
        archivos, ids = {}, {}
        for i, (nombre, e) in enumerate(equipos.items()):
            h = ids[nombre] = 'lab-c12-%03d' % i
            signo = '> ' if e.so == 'ftd' else '# '
            texto = cap(h, *([('show version', VERSION[e.so])] if e.so in VERSION else []) + e.salidas(h))
            if e.so == 'ftd':
                texto = '\n'.join(t.replace(h + '# ', signo) if t.startswith(h + '# ') else t for t in texto.split('\n')[:-2]) + '\n> '
                texto = texto.replace('lab-ftd', h)
            archivos[h + '.txt'] = texto.split('\n')
        self.run_ = self.corrida(archivos, 'c%d' % next(self.cuenta))
        out = {}
        for nombre, h in ids.items():
            fs = [f for f in self.run_.tables['finding_items'] if f['device_id'] == h and f['check'] in checks]
            out[nombre] = (sorted((f['check'], f['severity'], f['object'], f['description']) for f in fs),
                           dict((c, self.cobertura(self.run_, h, c)) for c in checks))
        return out

    def descripciones(self, equipos, check):
        return dict((k, ([f[3] for f in fs], cob[check])) for k, (fs, cob) in self.correr(equipos, check).items())


class TestAccessClass(_Casos):
    """D-101: una access-class restringe solo si es de entrada y su ACL existe y no deja entrar a cualquiera."""

    ABRE = ['line vty 0 4: access-class X permits any source.']

    def acl(self, *aces, **k):
        return entera('ios', *(tuple(k.get('antes', ())) + ('ip access-list %s X' % k.get('clase', 'extended'),) +
                               tuple(' ' + a for a in aces) + ('!',) +
                               vty(' access-class X in', ' transport input %s' % k.get('transporte', 'ssh'))))

    def test_cualquier_origen(self):
        casos = {}
        for proto, origen, destino in itertools.product(('ip', 'tcp'), ('any', '0.0.0.0 255.255.255.255', 'any gt 1023'),
                                                        ('any', 'host 10.70.9.1')):
            if proto == 'ip' and 'gt' in origen:
                continue
            for puerto in ('',) if proto == 'ip' else ('', ' eq 22', ' eq 80 22', ' range 20 30', ' gt 21', ' lt 23', ' neq 23'):
                ace = 'permit %s %s %s%s' % (proto, origen, destino, puerto)
                casos[ace] = self.acl(ace, antes=('interface Vlan9', ' ip address 10.70.9.1 255.255.255.0'))
        for ace in ('10 permit ip any any', 'permit ip any any log'):
            casos[ace] = self.acl('remark operadores', 'deny ip host 192.0.2.9 any', ace)
        casos['estándar'] = self.acl('permit any', clase='standard')
        casos['telnet'] = self.acl('permit tcp any any eq telnet', transporte='telnet ssh')
        casos['deny de otro puerto'] = self.acl('deny tcp any any eq 23', 'permit ip any any')
        for nombre, (hay, cob) in self.descripciones(casos, 'MG-02').items():
            with self.subTest(nombre):
                self.assertEqual((hay, cob), (self.ABRE, SI))

    def test_restringe(self):
        casos = {
            'red': self.acl('permit tcp 10.70.0.0 0.0.255.255 any eq 22'),
            'comodín salteado': self.acl('permit ip 0.10.0.0 255.0.255.255 any'),
            'otro puerto': self.acl('permit tcp any any eq 443', 'permit tcp 10.70.0.0 0.0.255.255 any'),
            'otro protocolo': self.acl('permit icmp any any', 'permit udp any any', 'permit 47 any any'),
            'solo respuestas': self.acl('permit tcp any any established'),
            'puerto que la vty no usa': self.acl('permit tcp any any eq telnet'),
            'deny antes': self.acl('deny ip any any log', 'permit ip any any'),
            'deny del puerto antes': self.acl('deny tcp any any eq 22', 'permit ip any any'),
            'estándar': self.acl('permit 10.70.0.0 0.0.255.255', 'permit host 10.71.0.1', 'permit 10.71.0.2', clase='standard'),
            'solo deny': self.acl('deny ip any any')}
        for nombre, (hay, cob) in self.descripciones(casos, 'MG-02').items():
            with self.subTest(nombre):
                self.assertEqual((hay, cob), ([], SI))

    def test_lo_que_no_se_entiende_se_dice(self):
        casos = {
            self.acl('permit tcp cualquiera any eq 22'): 'ACL X has an entry that was not read (',
            self.acl('evaluate TRAFICO'): 'ACL X has an entry that was not read (',
            self.acl('permit object-group SERVICIOS any any'): 'ACL X has an entry that was not read (',
            self.acl('permit tcp any any eq raro'): 'ACL X has an entry that was not read (',
            self.acl('permit tcp object-group G any eq 22'): 'object-group G of ACL X not captured',
            self.acl('permit tcp any host 10.70.9.9 eq 22'): 'ACL X permits any source to 10.70.9.9/32, not seen as an address of '
                                                              'the device'}
        textos = dict(enumerate(casos.values()))
        for i, (hay, cob) in self.descripciones(dict(enumerate(casos)), 'MG-02').items():
            with self.subTest(textos[i]):
                self.assertEqual((hay, cob[0]), ([], 'no'))
                self.assertTrue(cob[1].startswith(PARTE + textos[i]), cob[1])

    def test_grupos_de_direcciones(self):
        def con(*grupo):
            return self.acl('permit tcp object-group G any eq 22', antes=grupo + ('!',))
        casos = {
            'any': con('object-group network G', ' any'),
            'máscara': con('object-group network G', ' 0.0.0.0 0.0.0.0'),
            'anidado': con('object-group network H', ' 0.0.0.0 0.0.0.0', 'object-group network G', ' host 10.70.0.1', ' group-object H'),
            'redes': con('object-group network G', ' 10.70.0.0 255.255.0.0', ' group-object G')}
        vistos = self.descripciones(casos, 'MG-02')
        self.assertEqual(vistos.pop('redes'), ([], SI))
        for nombre, (hay, cob) in vistos.items():
            with self.subTest(nombre):
                self.assertEqual((hay, cob), (self.ABRE, SI))

    def test_numerada_que_no_existe_vacia_y_de_salida(self):
        red = 'access-list 23 permit 10.70.0.0 0.0.0.255'
        ssh = ' transport input ssh'
        casos = {
            'numerada': (entera('ios', 'access-list 23 permit any', *vty(' access-class 23 in', ssh)),
                         ['line vty 0 4: access-class 23 permits any source.']),
            'extendida': (entera('ios', 'access-list 123 permit tcp any any eq 22', *vty(' access-class 123 in', ssh)),
                          ['line vty 0 4: access-class 123 permits any source.']),
            'no existe': (entera('ios', *vty(' access-class 77 in', ssh)), ['line vty 0 4: access-class 77 does not exist.']),
            'vacía': (entera('ios', 'ip access-list standard X', ' remark nada', '!', *vty(' access-class X in', ssh)),
                      ['line vty 0 4: access-class X has no entries.']),
            'de salida': (entera('ios', red, *vty(' access-class 23 out', ssh)),
                          ['line vty 0 4 without access-class in (access-class 23 is out).']),
            'las dos': (entera('ios', red, *vty(' access-class 77 out', ' access-class 23 in vrf-also', ssh)), []),
            'ninguna': (entera('ios', *vty(ssh)), ['line vty 0 4 without access-class.']),
            'nadie entra': (entera('ios', *vty(' transport input none')), [])}
        vistos = self.descripciones(dict((k, e) for k, (e, _d) in casos.items()), 'MG-02')
        for nombre, (_e, espera) in casos.items():
            with self.subTest(nombre):
                self.assertEqual(vistos[nombre], (espera, SI))

    def test_access_class_all_manda(self):
        """El dato de C-01: todas las access-class de la sección, con su sentido."""
        linea = {'name': 'line vty 0 4', 'ref': 'x:1', 'access_class': 'A'}
        dev = N.DeviceData()
        self.assertEqual(A._clases_de_acceso(dev, linea), [('A', 'in')])
        self.assertEqual(A._clases_de_acceso(dev, dict(linea, access_class_all=[('B', 'out')])), [('B', 'out')])

    def test_acl_que_no_se_capturo(self):
        ssh = ' transport input ssh'
        x = 'line vty 0 4\n access-class X in\n' + ssh
        acl = 'ip access-list standard X\n'
        casos = {
            'solo la sección': (suelto('ios', ('show running-config | section line vty', x)), 'ACL X not captured'),
            'NX-OS, sin marca de final': (entera('nxos', 'line vty', '  access-class X in', 'line console'), 'ACL X not captured'),
            'NX-OS, cortada': (entera('nxos', 'line vty', '  access-class X in', 'ip access-list X', '  10 permit tcp 10.0.0.0/8 any'),
                               'ACL X is cut'),
            'líneas sueltas': (suelto('ios', ('show running-config | include access-list|vty|class', acl + x)),
                               'ACL X was captured with a filter'),
            'sin sus entradas': (entera('ios', 'ip access-list standard X', '!', *vty(' access-class X in', ssh),
                                        filtro=' | exclude permit'), 'ACL X was captured with a filter'),
            'sin su nombre': (entera('ios', ' permit 10.0.0.0 0.0.0.255', '!', *vty(' access-class X in', ssh),
                                     filtro=' | exclude access-list'), 'ACL X not captured')}
        vistos = self.descripciones(dict((k, e) for k, (e, _t) in casos.items()), 'MG-02')
        for nombre, (_e, texto) in casos.items():
            with self.subTest(nombre):
                self.assertEqual(vistos[nombre], ([], ('no', PARTE + texto)))

    def test_la_acl_de_otra_captura(self):
        """La sección y la ACL en dos salidas. Si las capturas no coinciden, se dice, sin importar el orden."""
        seccion = ('show running-config | section line vty', 'line vty 0 4\n access-class X in\n transport input ssh')
        abierta = ('show running-config | section access-list', 'ip access-list standard X\n permit any')
        cerrada = ('show running-config | section access-list standard', 'ip access-list standard X\n permit 10.0.0.0 0.0.0.255\nend')
        vistos = self.descripciones({
            'abierta': suelto('ios', seccion, abierta), 'ab': suelto('ios', seccion, abierta, cerrada),
            'ba': suelto('ios', cerrada, abierta, seccion)}, 'MG-02')
        self.assertEqual(vistos['abierta'][0], self.ABRE)
        self.assertTrue(vistos['abierta'][1][1].startswith(PARTE + 'no full configuration'))
        for k in ('ab', 'ba'):
            self.assertEqual(vistos[k], ([], ('no', PARTE + 'the captures of the device disagree on ACL X')))

    def test_lineas_vacias(self):
        """Una captura a doble espacio, o una línea vacía en medio, no cierra la ACL ni esconde sus entradas."""
        def config(so, *aces):
            titulo = 'ip access-list %sX' % {'ios': 'extended ', 'os9': 'extended '}.get(so, '')
            linea = {'ios': ['line vty 0 4', ' access-class X in', ' transport input ssh'], 'nxos': ['line vty', '  access-class X in'],
                     'os9': ['line vty 0', ' access-class X'], 'os10': ['line vty', ' ip access-class X']}[so]
            seq = {'ios': '%d ', 'nxos': '%d ', 'os9': 'seq %d ', 'os10': 'seq %d '}[so]
            return [titulo] + [' ' + seq % (10 * i + 10) + a for i, a in enumerate(aces)] + ['!'] + linea + ['!', 'ntp server 10.70.0.1']
        red = 'permit tcp 10.70.0.0/16 any eq 22'
        casos, espera = {}, {}
        for so in ('ios', 'nxos', 'os9', 'os10'):
            for abre in (False, True):
                lineas = config(so, red.replace('/16', ' 0.0.255.255') if so == 'ios' else red, *['permit tcp any any'] * abre)
                for vacias in ((), (1,), (2,), (3,), range(1, len(lineas))):
                    con = [x for i, t in enumerate(lineas) for x in ([''] if i in vacias else []) + [t]]
                    k = so, abre, tuple(vacias)
                    casos[k], espera[k] = entera(so, *con), abre
        for k, (hay, cob) in self.descripciones(casos, 'MG-02').items():
            with self.subTest(k):
                self.assertEqual(([h.split(': ', 1)[1] for h in hay], cob), (['access-class X permits any source.'] * espera[k], SI))

    def test_vacias_en_una_acl_cortada(self):
        corta = ('ip access-list X', '', '  10 permit tcp 10.0.0.0/8 any', '')
        vty_ = ('line vty', '', '  access-class X in', '')
        vistos = self.descripciones({'con entrada': entera('nxos', *(vty_ + corta)), 'solo título': entera('nxos', *(vty_ + corta[:2]))},
                                    'MG-02')
        self.assertEqual(vistos, dict.fromkeys(vistos, ([], ('no', PARTE + 'ACL X is cut'))))

    def test_donde_termina_una_acl_sin_sangria(self):
        """Pegada sin sangría, la última entrada es la que dice si la ACL se ve entera."""
        lineas = list(enumerate(('ip access-list standard X', '', 'permit 10.0.0.0 0.0.0.255', 'permit 10.1.0.0 0.0.0.255', 'line vty 0 4'), 1))
        acls, _grupos = A._acls({'file': 'a', 'lines': lineas})
        self.assertEqual((acls['X']['fin'], [n for n, _t in acls['X']['aces']]), ('a:4', [3, 4]))

    def test_filtro_que_quita_la_access_class(self):
        """Sin la línea a la vista por el filtro, no se dice que falte."""
        casos = dict(((so, f), entera(so, 'ntp server 10.70.0.1', '!', 'line vty' + ' 0 4' * (so == 'ios'), ' exec-timeout 5', '!',
                                      'snmp-server location x', filtro=' | exclude ' + f))
                     for so in ('ios', 'nxos', 'os9', 'os10') for f in ('access-class', 'class', 'ip access-class')
                     if f[:2] != 'ip' or so in ('nxos', 'os10'))
        vistos = self.descripciones(casos, 'MG-02')
        self.assertEqual(vistos, dict.fromkeys(casos, ([], ('no', 'line excluded by the capture filter'))))

    def test_sin_acl_solo_es_hallazgo_en_ios(self):
        """Qué hace el equipo con una ACL que no existe o está vacía solo consta en IOS."""
        no_consta = ('no', PARTE + 'ACL X %s: not known whether that restricts access on this platform')
        falta, vacia = 'does not exist', 'has no entries'
        ssh = ' transport input ssh'
        casos = {
            'ios falta': (entera('ios', *vty(' access-class X in', ssh)), falta),
            'iosxe falta': (entera('iosxe', *vty(' access-class X in', ssh)), falta),
            'iosxe vacía': (entera('iosxe', 'ip access-list extended X', '!', *vty(' access-class X in', ssh)), vacia),
            'nxos vacía': (entera('nxos', 'ip access-list X', 'line vty', '  access-class X in', 'line console'), vacia),
            'os10 vacía': (entera('os10', 'ip access-list X', '!', 'line vty', ' ip access-class X', '!', 'ntp server 10.70.0.1'), vacia),
            'os9 vacía': (entera('os9', 'ip access-list standard X', '!', 'line vty 0', ' access-class X'), vacia),
            'os9 falta': (entera('os9', 'line vty 0', ' access-class X'), falta)}
        vistos = self.descripciones(dict((k, e) for k, (e, _t) in casos.items()), 'MG-02')
        for nombre, (_e, que) in casos.items():
            with self.subTest(nombre):
                self.assertEqual(vistos[nombre], (['line vty 0 4: access-class X %s.' % que], SI) if nombre[:3] == 'ios' else
                                 ([], (no_consta[0], no_consta[1] % que)))

    def test_nxos_y_dell(self):
        abre = 'access-class X permits any source.'
        casos = {
            'nxos': (entera('nxos', 'ip access-list X', '  statistics per-entry', '  10 permit tcp any any eq 22', 'line vty',
                            '  ip access-class X in'), ['line vty: ' + abre]),
            'nxos bien': (entera('nxos', 'ip access-list X', '  10 permit tcp 10.0.0.0/8 any eq 22', 'line vty',
                                 '  access-class X in', 'line console'), []),
            'nxos grupo': (entera('nxos', 'object-group ip address G', '  10 0.0.0.0/0', 'ip access-list X',
                                  '  10 permit tcp addrgroup G any', 'line vty', '  access-class X in'), ['line vty: ' + abre]),
            'os10': (entera('os10', 'ip access-list X', ' seq 10 permit ip any any', '!', 'line vty', ' ip access-class X', '!'),
                     ['line vty: ' + abre]),
            'os10 bien': (entera('os10', 'ip access-list X', ' seq 10 permit ip 10.70.0.0/16 any', '!', 'line vty',
                                 ' ip access-class X', '!', 'ntp server 10.70.0.1'), []),
            'os9': (entera('os9', 'ip access-list standard X', ' seq 5 permit any', '!', 'line vty 0', ' access-class X', 'line vty 1'),
                    ['line vty 0: ' + abre, 'line vty 1 without access-class.'])}
        vistos = self.descripciones(dict((k, e) for k, (e, _d) in casos.items()), 'MG-02')
        for nombre, (_e, espera) in casos.items():
            with self.subTest(nombre):
                self.assertEqual(vistos[nombre], (espera, SI))


class TestVty(_Casos):

    def test_sin_transport_input(self):
        """D-102: también en IOS-XE se avisa, como inferido."""
        vistos = self.correr({so: entera(so, *vty(' login local')) for so in ('ios', 'iosxe')}, 'MG-01')
        for so, nombre in (('ios', 'classic IOS'), ('iosxe', 'IOS-XE')):
            self.assertEqual(vistos[so], ([('MG-01', 'medium', 'line vty 0 4', 'Lines line vty 0 4 without transport input: on %s '
                                            'the default value may accept Telnet (verify with show line).' % nombre)], {'MG-01': SI}))
        self.assertEqual(set(f['confidence'] for f in self.run_.tables['finding_items'] if f['check'] == 'MG-01'), {'inferred'})

    def test_un_trozo_de_la_seccion_no_dice_que_falta_algo(self):
        """Lo que una copia cortada o un '| include' no enseñan de la sección está en la configuración entera."""
        lineas = ('access-list 23 permit 10.70.0.0 0.0.0.255', '!') + vty(' access-class 23 in', ' transport input ssh')
        for so in ('ios', 'iosxe'):
            cortada = conf(so, 'x', *lineas).split(' access-class')[0]
            vistos = self.correr({
                'include': entera(so, *lineas, mas=[('show running-config | include vty', 'line vty 0 4')]),
                'include antes': suelto(so, ('show running-config | include vty', 'line vty 0 4'),
                                        ('show running-config', conf(so, 'lab-c12-001', *lineas)))}, 'MG-01', 'MG-02')
            for nombre, (hay, cob) in vistos.items():
                with self.subTest(so=so, caso=nombre):
                    self.assertEqual((hay, cob), ([], {'MG-01': SI, 'MG-02': SI}))
            run = self.corrida({'a.txt': cap('lab-c12-sw', ('show version', VERSION[so]), (
                'show running-config', conf(so, 'lab-c12-sw', *lineas))).split('\n'),
                'b.txt': ('lab-c12-sw# show running-config\n' + cortada.replace('hostname x', 'hostname lab-c12-sw')).split('\n')}, so)
            self.assertEqual([f['check'] for f in run.tables['finding_items'] if f['check'] in ('MG-01', 'MG-02')], [])

    def test_mensaje_de_consola_dentro_de_la_seccion(self):
        lineas = ('access-list 23 permit 10.70.0.0 0.0.0.255', '!', 'line con 0', 'line vty 0 4')
        cuerpo = (' access-class 23 in', ' transport input ssh')
        casos = {}
        for i, m in enumerate(('*Dec  1 09:00:00.123: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.70.0.9)',
                               '000123: Dec  1 09:00:00.123: %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi1/0/5, changed state to down',
                               '%LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to down')):
            for corte in range(3):
                casos[i, corte] = entera('ios', *(lineas + cuerpo[:corte] + (m,) + cuerpo[corte:]))
        for caso, (hay, cob) in self.correr(casos, 'MG-01', 'MG-02').items():
            with self.subTest(caso):
                self.assertEqual((hay, cob), ([], {'MG-01': SI, 'MG-02': SI}))

    def test_telnet_en_dell(self):
        sin_final = ('no', 'the configuration has no end mark on this platform: a missing line cannot be told from a cut capture')
        hay = [('MG-01', 'high', 'ip telnet server enable', 'Telnet management permitted: "ip telnet server enable".')]
        vistos = self.correr({
            'os10': entera('os10', 'ip telnet server enable'), 'os9': entera('os9', 'ip telnet server enable'),
            'os10 nada': entera('os10', 'ntp server 10.70.0.1'), 'os9 no': entera('os9', 'no ip telnet server enable'),
            'os9 nada': entera('os9', 'ntp server 10.70.0.1')}, 'MG-01')
        self.assertEqual(vistos, {
            'os10': (hay, {'MG-01': SI}), 'os9': (hay, {'MG-01': SI}), 'os10 nada': ([], {'MG-01': sin_final}),
            'os9 no': ([], {'MG-01': SI}),
            'os9 nada': ([], {'MG-01': ('no', PARTE + 'the configuration does not say whether the Telnet server is on')})})

    def test_la_marca_sin_sangria(self):
        """La marca de C-01, puesta a mano: sin las secciones, el motivo es la falta de sangría."""
        def cobertura(plataforma, marcas=(), telnet=()):
            dev = a_mano(plataforma, 'config', *marcas)
            dev.cfg['telnet_access'].extend({'value': v, 'ref': 'a:1'} for v in telnet)
            dev.config_blocks.append({'file': 'a', 'start': 1, 'end': 3, 'cmd': 'show running-config', 'family': 'cisco',
                                      'lines': [(1, 'feature telnet'), (2, 'line vty'), (3, 'access-class X in')], 'complete': False,
                                      'closed': False, 'exclude': None})
            return [evaluar(dev, c)[1][1] for c in ('MG-01', 'MG-02')]
        for plataforma in ('cisco_ios', 'cisco_iosxe', 'cisco_nxos', 'dell_os9', 'dell_os10'):
            with self.subTest(plataforma):
                self.assertEqual(cobertura(plataforma, ('sin_sangria',)), [A.SIN_SANGRIA] * 2)
                self.assertNotIn(A.SIN_SANGRIA, cobertura(plataforma))
        self.assertEqual(cobertura('cisco_nxos', ('sin_sangria',), ['feature telnet']), [PARTE + A.SIN_SANGRIA, A.SIN_SANGRIA])

    @unittest.skipUnless(hasattr(config_ios, '_sin_sangria'), C01)
    def test_pegada_sin_sangria(self):
        lineas = ('ip access-list standard X', ' permit any', '!', 'interface Vlan1', ' ip address 10.70.1.1 255.255.255.0', '!') + \
            vty(' access-class X in', ' transport input ssh')
        plana = '\n'.join(t.strip() for t in conf('ios', 'lab-c12-000', *lineas).split('\n'))
        for con_buena in (False, True):
            salidas = [('show running-config', plana)] + [('show running-config', conf('ios', 'lab-c12-000', *lineas))] * con_buena
            hay, cob = self.correr(dict([('a', suelto('ios', *salidas))] + [('b', entera('ios'))] * con_buena), 'MG-01', 'MG-02')['a']
            if con_buena:
                self.assertEqual([f[3] for f in hay], TestAccessClass.ABRE)
            else:
                self.assertEqual((hay, [A.SIN_SANGRIA in cob[c][1] for c in sorted(cob)]), ([], [True, True]))


class TestTrozosDelFirewall(_Casos):

    def test_mg02_exige_la_configuracion_entera(self):
        """D-109: con un trozo no se evalúa, y los hallazgos que haya se quedan."""
        ssh = 'ssh 0.0.0.0 0.0.0.0 outside'
        falta = 'no full configuration (show running-config without a filter and with its end marker)'
        casos = {}
        for so in ('asa', 'ftd'):
            casos[so, 'interface'] = suelto(so, ('show running-config interface', 'interface Ethernet1/1\n nameif outside\n security-level 0'))
            casos[so, 'include'] = suelto(so, ('show running-config | include logging', 'logging enable'))
            casos[so, 'http'] = suelto(so, ('show running-config | include http', 'http 0.0.0.0 0.0.0.0 outside'))
            casos[so, 'ssh'] = suelto(so, ('show running-config | include ssh', ssh))
            casos[so, 'entera'] = entera(so, ssh)
            for x in ('ssh', 'http', 'server'):
                casos[so, 'filtro ' + x] = entera(so, 'names', filtro=' | exclude ' + x)
        for (so, caso), (hay, cob) in self.descripciones(casos, 'MG-02').items():
            with self.subTest(so=so, caso=caso):
                self.assertEqual(hay, ['SSH management from any source: "%s".' % ssh] if caso in ('ssh', 'entera') else [])
                self.assertEqual(cob, SI if caso == 'entera' else ('no', 'line excluded by the capture filter') if 'filtro' in caso else
                                 ('no', (PARTE if caso == 'ssh' else '') + falta))


class TestHora(_Casos):
    """D-105: «no hay NTP» no se afirma si la hora va en otro lado."""

    def test_firewalls(self):
        reloj = ('show clock detail', '09:14:10.120 UTC Tue Dec 1 2026\nTime source is FXOS')
        falta = 'No NTP server in the full configuration.'
        casos = {
            'ftd': (entera('ftd', 'names'), [], ('no', A.NTP_FTD)),
            'ftd, lina vacío': (entera('ftd', 'names', mas=[('show ntp associations', '')]), [], ('no', A.NTP_FTD)),
            'ftd, otra forma': (entera('ftd', 'names', mas=[('show ntp', 'Upstream  127.0.0.2  in use')]), [],
                                ('no', PARTE + 'show ntp: format not recognized')),
            'ftd, sus fichas (C-10)': (entera('ftd', 'names', mas=[('show ntp', 'NTP Server : 127.0.0.2\nStatus : Being Used')]), [], SI),
            'ftd con ntp': (entera('ftd', 'ntp server 10.70.0.1'), [], SI),
            'fxos': (entera('asa', 'names', mas=[reloj]), [], ('no', A.NTP_FXOS)),
            'fxos con ntp': (entera('asa', 'ntp server 10.70.0.1', mas=[reloj]), [], SI),
            'contexto': (entera('asa', 'names', marca='ASA Version 9.12(4) <context>'), [], ('no', A.NTP_CONTEXTO)),
            'sistema': (entera('asa', 'names', marca='ASA Version 9.12(4) <system>'), [falta], SI),
            'asa': (entera('asa', 'names'), [falta], SI)}
        vistos = self.descripciones(dict((k, e) for k, (e, _d, _c) in casos.items()), 'MG-05')
        for nombre, (_e, hay, cob) in casos.items():
            with self.subTest(nombre):
                self.assertEqual(vistos[nombre], (hay, cob))

    def test_ios(self):
        falta = ['No NTP server in the full configuration.']
        casos = dict((x, []) for x in ('sntp server 10.70.0.1', ' ntp broadcast client', ' ntp multicast client 224.0.1.1',
                                      ' sntp broadcast client'))
        casos.update({' description sntp server 10.70.0.1': falta, 'ntp master 3': falta, 'no sntp server 10.70.0.1': falta,
                      'banner motd ^C\nsntp server 10.70.0.1\n^C': falta})
        vistos = self.descripciones(dict((x, entera('ios', 'interface Vlan10', x)) for x in casos), 'MG-05')
        self.assertEqual(vistos, dict((x, (hay, SI)) for x, hay in casos.items()))


class TestRegistroYSnmp(_Casos):

    def test_registro_apagado(self):
        """D-104, con el dato que dejan C-01 y C-03."""
        for host, apagado in itertools.product((False, True), repeat=2):
            dev = a_mano('cisco_ios', 'config', 'config_complete')
            dev.cfg['logging_hosts'].extend([{'value': 'logging host 10.70.0.1', 'ref': 'a:2'}] * host)
            dev.cfg['logging_off'].extend([{'value': 'no logging on', 'ref': 'a:1'}] * apagado)
            with self.subTest(host=host, apagado=apagado):
                self.assertEqual(evaluar(dev, 'MG-06')[0], [('medium', 'Remote logging is configured but logging is off.', 'a:1;a:2')] if host and apagado
                                 else [] if host else [('medium', 'No remote logging server in the full configuration.', '')])

    def test_filtro_que_esconde_el_encendido(self):
        """C-03 deja en 'logging_unseen' los servidores de un ASA cuya línea de encendido pudo quitar el filtro."""
        host = {'value': 'logging host inside 10.70.0.1', 'ref': 'a:2'}
        for oculto, apagado in itertools.product((False, True), repeat=2):
            dev = a_mano('cisco_asa', 'config')
            dev.config_blocks.append({'file': 'a', 'family': 'cisco', 'cmd': '',
                                      'lines': [(1, 'logging trap errors'), (3, 'logging enable')]})
            dev.cfg['logging_hosts'].append(host)
            dev.cfg['logging_unseen'].extend([dict(host)] * oculto)
            dev.cfg['logging_off'].extend([{'value': 'no logging enable', 'ref': 'a:1'}] * apagado)
            with self.subTest(oculto=oculto, apagado=apagado):
                hay, cob = evaluar(dev, 'MG-06')
                self.assertEqual([f[1] for f in hay], ['Remote logging is configured but logging is off.'] * apagado)
                self.assertEqual(cob, ('no', PARTE + 'the capture filter may hide "logging enable" or "logging trap"')
                                 if oculto and not apagado else SI)

    def test_asa_sin_logging_trap_a_la_vista(self):
        """Un ASA solo manda lo que diga 'logging trap'. Si no se ve, y no se puede decir que falte, queda en parte."""
        host = ('logging enable', 'logging host inside 10.70.0.1')
        duda = ('no', PARTE + 'no "logging trap" line in the captured configuration')
        log = ('show running-config logging', '\n'.join(host))
        casos = {
            'sin ASA Version': (entera('asa', *host, marca='names'), duda), 'solo logging': (suelto('asa', log), duda),
            'con trap': (entera('asa', 'logging trap informational', *host, marca='names'), SI),
            'con clase': (entera('asa', 'logging class ha console errors trap debugging', *host, marca='names'), SI),
            'clase sin trap': (entera('asa', 'logging class ha console errors', *host, marca='names'), duda),
            'cortada': (suelto('asa', ('show running-config', 'ASA Version 9.12(4)\nnames\n' + log[1])),
                        ('no', duda[1].replace(PARTE, PARTE + 'show running-config: cut; '))),
            'ftd': (entera('ftd', *host, marca='names'), SI), 'ios': (entera('ios', 'logging host 10.70.0.1'), SI)}
        vistos = self.descripciones(dict((k, e) for k, (e, _c) in casos.items()), 'MG-06')
        self.assertEqual(vistos, dict((k, ([], cob)) for k, (_e, cob) in casos.items()))

    def test_asa_sin_logging_enable_a_la_vista(self):
        """Con solo las líneas de 'logging' no se sabe si el registro está encendido: 'logging enable' que no se ve no es 'evaluated'."""
        host, trap, encendido = 'logging host inside 10.70.0.1', 'logging trap informational', 'logging enable'
        def duda(x):
            return 'no', PARTE + 'no %s line in the captured configuration' % x
        def de(so, comando, *lineas):
            return suelto(so, (comando, '\n'.join(lineas)))
        casos = {'ios': (de('ios', 'show running-config | include logging', 'logging host 10.70.0.1'), SI)}
        for cmd in ('show running-config logging', 'show running-config | include logging'):
            casos[cmd, 'encendido'] = de('asa', cmd, encendido, host, trap), SI
            casos[cmd, 'sin enable'] = de('asa', cmd, host, trap), duda('"logging enable"')
            casos[cmd, 'solo host'] = de('asa', cmd, host), duda('"logging enable" or "logging trap"')
        vistos = self.descripciones(dict((k, e) for k, (e, _c) in casos.items()), 'MG-06')
        self.assertEqual(vistos, dict((k, ([], cob)) for k, (_e, cob) in casos.items()))

    def test_snmpv3_no_prueba_que_falte_la_comunidad(self):
        v3 = 'snmp-server group NMS v3 priv'
        vistos = self.descripciones({
            'filtro': entera('ios', v3, filtro=' | exclude community'), 'entera': entera('ios', v3),
            'trozo': suelto('ios', ('show running-config | include v3', v3))}, 'MG-04')
        self.assertEqual(vistos, {'filtro': ([], ('no', 'line excluded by the capture filter')), 'entera': ([], SI),
                                  'trozo': ([], ('no', A.PARTIAL_NO_EVIDENCE))})


class TestCredenciales(_Casos):

    def test_sin_contrasena(self):
        """D-115: `nopassword`, antes o después de `privilege`."""
        casos = {
            'username ana nopassword': 'ana', 'username ana privilege 15 nopassword': 'ana', 'username ana nopassword privilege 1': 'ana',
            'username nopassword privilege 1': '', ' description username ana nopassword': '',
            'banner motd ^C\nusername ana nopassword\nsolo personal\n^C': ''}
        vistos = self.correr(dict(((so, x), entera(so, 'interface Ethernet1', x)) for so in ('ios', 'asa') for x in casos
                                  if so == 'ios' or not x.startswith('banner')), 'MG-07')
        for (so, x), (hay, cob) in vistos.items():
            with self.subTest(so=so, linea=x):
                self.assertEqual(hay, [('MG-07', 'high', 'user ana', 'User ana has no password.')] if casos[x] else [])
                self.assertEqual(cob['MG-07'], SI if casos[x] else ('no', 'no access credentials in the captured evidence'))

    def test_valor_enmascarado_del_asa(self):
        vistos = self.descripciones({
            'debil': entera('asa', 'username ana password ***** encrypted privilege 15', 'enable password ***** encrypted'),
            'fuerte': entera('asa', 'username ana password ***** pbkdf2')}, 'MG-07')
        self.assertEqual(vistos, {'fuerte': ([], SI), 'debil': (['Credentials in cleartext, reversible or weakly hashed (MD5 or type '
                                                                 '4): md5=2 (enable, user ana).'], SI)})

    def test_credenciales_quitadas(self):
        """D-107, con el dato que deja C-01. 'unknown' no es débil ni fuerte: se dice."""
        def quitadas(*tipos):
            dev = a_mano('cisco_ios', 'config')
            dev.cfg['credenciales_quitadas'].extend(
                {'kind': 'login', 'storage': t, 'label': 'user u%d' % i, 'ref': 'a:%d' % i} for i, t in enumerate(tipos))
            hay, cob = evaluar(dev, 'MG-07')
            return [f[1] for f in hay], cob
        debil = ['Credentials in cleartext, reversible or weakly hashed (MD5 or type 4): type_7=1 (user u0).']
        duda = 'the storage type is not shown for: '
        self.assertEqual(quitadas('type_7', 'type_9'), (debil, SI))
        self.assertEqual(quitadas('type_9'), ([], SI))
        self.assertEqual(quitadas('type_7', 'unknown'), (debil, ('no', PARTE + duda + 'user u1')))
        self.assertEqual(quitadas('unknown', 'type_9', 'unknown'), ([], ('no', PARTE + duda + 'user u0, user u2')))

    @unittest.skipUnless(hasattr(config_ios, '_removed_login'), C01)
    def test_quitadas_por_rancid(self):
        hay, cob = self.descripciones({'a': entera('ios', 'enable password 7 <removed>')}, 'MG-07')['a']
        self.assertEqual((len(hay), cob), (1, SI))


class TestHttp(_Casos):
    """D-114: MG-03 usa lo que ya está en la captura."""

    def test_cisco(self):
        def estado(x):
            return ('show ip http server status', 'HTTP server status: %s\nHTTP server port: 80\nHTTP secure server status: Enabled' % x)
        casos = {
            'config': (entera('ios', 'ip http server'), ['ip http server']),
            'estado': (suelto('ios', estado('Enabled')), ['ip http server']),
            'los dos': (entera('ios', 'ip http server', mas=[estado('Enabled')]), ['ip http server']),
            'apagado': (suelto('ios', estado('Disabled')), []),
            'nxapi': (entera('nxos', 'feature nxapi', 'nxapi http port 80'), ['nxapi http port 80']),
            'nxapi cifrado': (entera('nxos', 'feature nxapi', 'nxapi https port 443'), None),
            'nxapi sin feature': (entera('nxos', 'nxapi http port 80'), None),
            'http-server': (entera('nxos', 'feature http-server'), ['feature http-server'])}
        vistos = self.correr(dict((k, e) for k, (e, _o) in casos.items()), 'MG-03')
        for nombre, (_e, objetos) in casos.items():
            with self.subTest(nombre):
                hay, cob = vistos[nombre]
                self.assertEqual([(f[1], f[2]) for f in hay], [('medium', o) for o in objetos or ()])
                self.assertEqual(cob['MG-03'][0], 'no' if objetos is None else 'yes')

    def test_pfsense(self):
        def xml(webgui, otro=''):
            return ['<?xml version="1.0"?>', '<pfsense>', '\t<version>22.9</version>', '\t<system>', '\t\t<hostname>%s</hostname>',
                    '\t\t<webgui>'] + ['\t\t\t' + x for x in webgui] + ['\t\t</webgui>', '\t</system>'] + otro.split('\n') + ['</pfsense>']
        casos = {'claro': (['<protocol>http</protocol>'], ''), 'cifrado': (['<protocol>https</protocol>'], ''),
                 'cdata': (['<protocol><![CDATA[http]]></protocol>'], ''), 'nada': (['<port>8443</port>'], '\t<x>\n\t\t<protocol>http</protocol>\n\t</x>')}
        run = self.corrida(dict(('config-%s.xml' % k, [x.replace('%s', 'lab-pf-' + k) for x in xml(*v)]) for k, v in casos.items()))
        for k in casos:
            with self.subTest(k):
                hay = self.hallazgos(run, 'lab-pf-' + k, 'MG-03')
                self.assertEqual([(f['severity'], f['object'], f['description']) for f in hay],
                                 [('medium', 'webgui', 'Web administration over unencrypted HTTP.')] if k in ('claro', 'cdata') else [])
                self.assertEqual(self.cobertura(run, 'lab-pf-' + k, 'MG-03')[0], 'no' if k == 'nada' else 'yes')


class TestRespaldos(_Casos):
    """D-113: es un respaldo si la configuración sale del equipo hacia una dirección sin cifrar."""

    URL = '%s://10.70.0.20/x'

    def test_sentido_y_origen(self):
        eem = ('event manager applet A', ' event none', ' action 1.0 cli command "%s"')
        kron = ('kron policy-list A', ' cli %s')
        si = ['show running-config | redirect %s', 'sh run | redirect %s', 'show running-config | tee /append %s', 'show startup-config | append %s',
              'copy running-config %s', 'copy run %s', 'copy /noconfirm startup-config %s', 'copy system:running-config %s',
              'copy flash:sw-confg %s', 'copy running-config all %s']
        no = ['copy %s flash:', 'copy %s running-config', 'show version | redirect %s', 'copy flash:c2960x-universalk9-mz.152-7.E9.bin %s',
              'copy flash:packages.conf %s', 'copy flash:crashinfo %s', 'copy bootflash:vlan.dat %s']
        casos = {}
        for (forma, cuerpo), orden, proto in itertools.product((('eem', eem), ('kron', kron)), si + no, ('tftp', 'ftp', 'http')):
            if forma == 'eem' and orden.startswith('sh '):
                continue   # la redacción tapa esa orden: test_orden_tapada
            casos[forma, orden, proto] = entera('ios', *(cuerpo[:-1] + (cuerpo[-1] % (orden % (self.URL % proto)),)))
        for (forma, orden, proto), (hay, cob) in self.descripciones(casos, 'MG-10').items():
            with self.subTest(forma=forma, orden=orden, proto=proto):
                como = 'copy' if orden.startswith('copy') else 'redirect'
                self.assertEqual((hay, cob), (['Configuration backup over unencrypted %s (EEM/kron/scheduler (%s)).' % (
                    proto.upper(), como)] if orden in si else [], SI))

    def test_otros(self):
        url = self.URL % 'tftp'
        duda = 'it is not known whether "%s" is the configuration ('
        casos = {
            'dos pasos': (entera('ios', 'event manager applet A', ' action 1 cli command "show run | redirect flash:s.txt"',
                                 ' action 2 cli command "copy flash:s.txt %s"' % url), 1, ''),
            'no se sabe': (entera('ios', 'kron policy-list A', ' cli copy flash:s.txt ' + url), 0, duda % 'flash:s.txt'),
            'variable': (entera('ios', 'event manager applet A', ' action 2 cli command "copy $origen %s"' % url), 0, duda % '$origen'),
            'descripción': (entera('ios', 'interface Vlan1', ' description copy running-config ' + url), 0, ''),
            'cifrado': (entera('ios', 'kron policy-list A', ' cli copy running-config ' + self.URL % 'sftp'), 0, ''),
            'archive': (entera('ios', 'archive', ' path ' + url), 1, ''),
            'comillas dentro': (entera('ios', 'event manager applet A', ' action 1 cli command "copy run \\"%s\\""' % url), 1, ''),
            'varios en una línea': (entera('ios', 'scheduler job name A', '  copy run start ; copy start %s vrf management' % url), 1, ''),
            'orden tapada': (entera('ios', 'event manager applet A', ' action 1 cli command "tclsh flash:x.tcl"'), 0,
                             '1 EEM command hidden by the redaction (')}
        vistos = self.descripciones(dict((k, e) for k, (e, _n, _t) in casos.items()), 'MG-10')
        for nombre, (_e, n, texto) in casos.items():
            with self.subTest(nombre):
                hay, cob = vistos[nombre]
                self.assertEqual((len(hay), cob[0]), (n, 'no' if texto else 'yes'))
                self.assertTrue(cob[1].startswith(PARTE + texto) if texto else cob == SI, cob)


    ALTA = 'Configuration backup over unencrypted TFTP (EEM/kron/scheduler (copy)).'

    def test_ordenes_unidas(self):
        """Los comandos de una línea se separan en ';' con o sin espacios, menos dentro de unas comillas."""
        url = self.URL % 'tftp'
        casos = {}
        for sep in (';', ' ;', '; ', ' ; '):
            for i, cmds in enumerate((('copy running-config startup-config', 'copy running-config %s vrf management' % url),
                                      ('cli var name t $(TIMESTAMP)', 'copy running-config bootflash:/$(SWITCHNAME)-x.$(t)',
                                       'copy bootflash:/$(SWITCHNAME)-x.$(t) %s vrf management' % url),
                                      ('show running-config > bootflash:hoy', 'copy bootflash:hoy ' + url),
                                      ('copy running-config "%s;1"' % url, 'show clock'))):
                casos['scheduler', sep, i] = entera('nxos', 'scheduler job name A', sep.join(cmds), '', 'end-job')
            casos['eem', sep, 0] = entera('nxos', 'event manager applet A', '  action 1.0 cli copy r s%scopy s %s' % (sep, url))
        for k, (hay, cob) in self.descripciones(casos, 'MG-10').items():
            with self.subTest(k):
                self.assertEqual((hay, cob[1].startswith(PARTE)), ([self.ALTA], False))

    def test_interfaz_del_asa(self):
        url = self.URL % 'tftp'
        eem = ('event manager applet A', ' event none', ' action 1 cli command "copy /noconfirm %s"', ' output none')
        ordenes = {'running-config ' + url: 1, 'inside running-config ' + url: 1, 'mgmt-1 startup-config ' + url: 1,
                   'inside disk0:/asa.cfg ' + url: 1, 'inside disk0:/asa9.bin ' + url: 0, 'inside %s running-config' % url: 0,
                   url + ' running-config': 0}
        vistos = self.descripciones(dict((x, entera('asa', *[t % x if '%' in t else t for t in eem])) for x in ordenes), 'MG-10')
        self.assertEqual(vistos, dict((x, ([self.ALTA] * n, SI)) for x, n in ordenes.items()))

    def test_ninguna_copia_se_calla(self):
        """Con una dirección sin cifrar, lo que no se entiende queda en parte; un texto o un aviso no es una copia."""
        url = self.URL % 'ftp'
        kron = ('kron policy-list A', ' cli %s')
        duda = PARTE + 'a copy with an unencrypted address was not understood ('
        casos = {}
        for x in ('copy inside running-config ' + url, 'copy ' + url, 'copy a b c ' + url, 'show running-config | format ' + url):
            casos[x] = entera('ios', kron[0], kron[1] % x), duda
        for x in ('syslog msg "copy running-config %s"' % url, 'puts "listo; copy running-config %s"' % url):
            casos[x] = entera('ios', 'event manager applet A', ' action 1 ' + x), ''
        casos['aviso'] = entera('ios', 'banner motd ^C', 'copy running-config ' + url, 'solo personal', '^C'), ''
        casos['archive'] = entera('ios', 'archive', ' path ftp://ana:<REDACTED:password>@10.70.0.20/x'), None
        vistos = self.descripciones(dict((k, e) for k, (e, _t) in casos.items()), 'MG-10')
        for k, (_e, texto) in casos.items():
            with self.subTest(k):
                hay, cob = vistos[k]
                self.assertEqual(len(hay), int(texto is None))
                self.assertTrue(cob[0] == 'no' and cob[1].startswith(texto) if texto else cob == SI, cob)

    def test_redirecciones_abreviadas(self):
        url = self.URL % 'http'
        casos = dict((x, entera('ios', 'kron policy-list A', ' cli show run | %s %s' % (x, url))) for x in ('redirect', 'redir', 'r', 'te', 'app'))
        for k, (hay, cob) in self.descripciones(casos, 'MG-10').items():
            with self.subTest(k):
                self.assertEqual((len(hay), cob), (1, SI))


class TestCapturadosSinLector(_Casos):
    """D-114 y D-132: el nombre del comando que trae el dato y nadie leyó."""

    def test_comandos(self):
        algo = 'algo que no es una tabla conocida'
        casos = {
            ('ios', 'show interfaces status err-disabled'): ('ST-03',), ('ios', 'sh int statu err'): ('ST-03',),
            ('ios', 'show bgp vpnv6 unicast all summary'): ('ST-01',), ('asa', 'show ospf neighbor detail'): ('ST-01', 'ST-04'),
            ('asa', 'show ospf interface'): ('ST-04',), ('ios', 'show access-lists'): ('MG-02',), ('ios', 'show ip access-lists X'): ('MG-02',),
            ('nxos', 'show feature'): ('MG-01', 'MG-03'), ('nxos', 'show nxapi'): ('MG-03',), ('ios', 'show line vty 0 4'): ('MG-01', 'MG-02'),
            ('ios', 'show snmp community'): ('MG-04',), ('ios', 'show logging'): ('MG-06',), ('ios', 'show logging last 10'): (),
            ('ios', 'show interfaces te1/1 switchport'): (), ('ios', 'show users'): (), ('ios', 'show snmp location'): ()}
        run = self.corrida(dict(('%02d.txt' % i, cap('lab-c12-%02d' % i, ('show version', VERSION[so]), (cmd, algo)).split('\n'))
                                for i, (so, cmd) in enumerate(casos)))
        for i, ((_so, cmd), checks) in enumerate(casos.items()):
            dev = run.registry['lab-c12-%02d' % i]
            with self.subTest(cmd):
                self.assertEqual([c for c in sorted(A.SIN_LECTOR) if A.capturados_sin_lector(dev, c) == [cmd]], list(checks))
                self.assertEqual([c for c in N.CHECKS if A.capturados_sin_lector(dev, c) not in ([], [cmd])], [])

    def test_orden_repetidos_y_leidos(self):
        dev = a_mano('cisco_ios')
        dev.commands = [{'command': c, 'status': s, 'parser': p} for c, s, p in (
            ('show line', 'unparsed', ''), ('show  feature', 'unparsed', ''), ('show feature', 'truncated', ''), ('show telnet server', 'empty', ''),
            ('show line vty 0', 'source_error', ''), ('show line con 0', 'parsed', 'parse_x'))]
        self.assertEqual(A.capturados_sin_lector(dev, 'MG-01'), ['show feature', 'show line'])
        self.assertEqual(A.capturados_sin_lector(dev, 'FW-01'), [])

    def test_otras_plataformas(self):
        dev = a_mano('routeros')
        dev.commands = [{'command': c, 'status': 'unparsed', 'parser': ''} for c in ('/ip service print', '/ip/service/print detail')]
        self.assertEqual(A.capturados_sin_lector(dev, 'MG-01'), ['/ip service print', '/ip/service/print detail'])
        dev = a_mano('pfsense')
        dev.commands = [{'command': 'wg show', 'status': 'unparsed', 'parser': ''}]
        self.assertEqual(A.capturados_sin_lector(dev, 'ST-05'), ['wg show'])


class TestComandoQueFalta(_Casos):

    def test_ftd_pide_show_ntp(self):
        """Lo que MG-05 pide en el motivo está en comandos_faltantes.txt."""
        self.correr({'ftd': entera('ftd', 'names'), 'asa': entera('asa', 'names')}, 'MG-05')
        filas = [(r['platform'], r['command']) for r in N.missing_command_rows(self.run_, self.run_.devices, self.run_.tables)
                 if ' ntp' in r['command']]
        self.assertIn(('cisco_ftd', 'show ntp'), filas)
        self.assertNotIn(('cisco_asa', 'show ntp'), filas)


if __name__ == '__main__':
    unittest.main()
