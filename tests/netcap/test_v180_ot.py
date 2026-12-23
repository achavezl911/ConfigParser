# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (180-I, R-08): acceso remoto a OT (FW-13 y FL-06) y salida desde OT (FW-14 y FL-07). Solo muestras
sintéticas."""

import copy
import csv
import io
import itertools
import os
import shutil
import tempfile
import unittest
from unittest import mock

from tests.acp import test_fase2 as ACP
from tests.netcap.test_v150 import N
from tests.netcap.test_v180_dominios import _Mapas

FW, FTD, PF = 'lab-fw-95', 'lab-ftd-95', 'lab-pf-95'
ZONAS = ('*,INSIDE_IT,IT', '*,OT_NET,OT', '*,outside,EXTERNAL', '*,DMZ_OT,OT-DMZ', '*,PROV,THIRD-PARTY', '*,LAB,MGMT')
REDES = ('10.1.0.0/16,IT', '10.2.0.0/16,OT', '10.3.0.0/16,OT-DMZ', '10.4.0.0/16,THIRD-PARTY', '203.0.113.0/24,EXTERNAL')
IFACES = (('outside', '203.0.113.2'), ('INSIDE_IT', '10.1.0.1'), ('OT_NET', '10.2.0.1'), ('DMZ_OT', '10.3.0.1'),
          ('PROV', '10.4.0.1'))
APLICADAS = ('access-group IT_IN in interface INSIDE_IT', 'access-group OT_IN in interface OT_NET',
             'access-group OUT_IN in interface outside', 'access-group PROV_IN in interface PROV',
             'access-group DMZ_IN in interface DMZ_OT')
IT, OT, PLC = '10.1.0.0 255.255.255.0', '10.2.0.0 255.255.255.0', 'host 10.2.0.10'
SI = ('yes', 'evaluated')
DUDA = 'the captures of the device disagree on the firewall rules'
CORTADA = ('no', 'a truncated show access-list hides the rules of the configuration')
SIN_SERVICIO = ('evaluated; %d %s not evaluated: application, URL or time condition, or an object that could not be resolved')
CUALQUIERA = 'permits any service from %s to OT, including remote access and industrial ports.'
UNA = ('yes', SIN_SERVICIO % (1, 'rule'))


def config(*lineas, ifaces=IFACES, aplicadas=APLICADAS, sello=None, cmd='show running-config'):
    """Configuración de un ASA; una línea sin 'access-list' ni 'object' es una ACE: 'IT_IN permit ...'."""
    out = ['%s# %s' % (FW, cmd), ': Saved'] + (
        [': Written by admin at %s' % sello] if sello else []) + [':', 'ASA Version 9.16(4)', '!', 'hostname ' + FW, '!']
    for i, (nombre, ip) in enumerate(ifaces):
        out += ['interface GigabitEthernet0/%d' % i, ' nameif ' + nombre, ' security-level 50',
                ' ip address %s 255.255.255.0' % ip, '!']
    return out + [ace(x) for x in lineas] + list(aplicadas) + [': end', '', FW + '# ']


def ace(x, n=None):
    if x.startswith(('object', ' ', 'time-range')):
        return x
    acl, resto = x.split(' ', 1)
    return 'access-list %s %sextended %s' % (acl, 'line %d ' % n if n else '', resto)


ASA = [FW + '# show version', 'Cisco Adaptive Security Appliance Software Version 9.16(4)', FW + '# ']


def mostrada(*lineas, cmd='show access-list'):
    """show access-list con las mismas ACE."""
    n, out = {}, ['%s# %s' % (FW, cmd)]
    for x in lineas:
        acl = x.split(' ', 1)[0]
        n[acl] = n.get(acl, 0) + 1
        out.append('%s (hitcnt=%d) 0x1a2b3c4d' % (ace(x, n[acl]), 7 * n[acl]))
    return out + [FW + '# ']


class _OT(_Mapas):

    def ver(self, archivo, check, did=FW, zonas=ZONAS, redes=REDES):
        """(cobertura, [(regla, severidad, texto)]) con un solo archivo."""
        self.run_ = self.correr({'a.txt': archivo}, zonas, redes)
        self.items = self.hallazgos(self.run_, did, check)
        return self.cobertura(self.run_, did, check), sorted((f['object'], f['severity'], f['description']) for f in self.items)

    def reglas(self, *lineas, check='FW-13', aplicadas=APLICADAS):
        return self.ver(config(*lineas, aplicadas=aplicadas), check)

    def textos(self, *lineas, check='FW-13', **kw):
        cobertura, items = self.reglas(*lineas, check=check, **kw)
        self.assertEqual(cobertura, SI)
        return [(sev, texto) for _o, sev, texto in items]


class TestFW13(_OT):

    def test_titulo_y_recomendacion(self):
        for check, titulo in (('FW-13', 'Remote access permitted directly to OT'),
                              ('FW-14', 'Direct outbound access permitted from OT'),
                              ('FL-06', 'Permitted remote access flow directly to OT'),
                              ('FL-07', 'Permitted outbound flow from OT')):
            self.assertEqual(N.CHECKS[check][:2], (titulo, 'use an intermediate zone (OT-DMZ)'))

    def test_puertos(self):
        """Los cinco que FW-04 no ve dan FW-13; los otros cuatro siguen en FW-04, igual que antes, y no se repiten."""
        nuevos = {22: 'ssh', 135: 'msrpc', 3389: 'rdp', 5985: 'winrm', 5986: 'winrm-https'}
        de_fw04 = {23: 'telnet', 139: 'netbios-ssn', 445: 'smb', 5900: 'vnc'}
        for port in sorted(nuevos) + sorted(de_fw04) + [21, 443, 502]:
            linea = 'IT_IN permit tcp %s %s eq %d' % (IT, PLC, port)
            fw13 = [('medium', 'Rule "IT_IN line 1" permits remote access port tcp/%d (%s) from IT to OT.'
                     % (port, nuevos[port]))] if port in nuevos else []
            with self.subTest(port=port):
                self.assertEqual(self.textos(linea), fw13)
                fw04 = [(f['severity'], f['description']) for f in self.hallazgos(self.run_, FW, 'FW-04')]
                self.assertEqual(fw04, [('high', 'Rule "IT_IN line 1" permits tcp/%d (%s) between IT and OT.'
                                         % (port, 'ftp' if port == 21 else de_fw04[port]))]
                                 if port in de_fw04 or port == 21 else [])
        self.assertEqual(self.textos('IT_IN permit udp %s %s eq 3389' % (IT, PLC)), [])

    def test_varios_puertos_y_rango(self):
        self.assertEqual(self.textos('object-group service ADM tcp', ' port-object eq ssh', ' port-object eq telnet',
                                     ' port-object eq 3389', 'IT_IN permit tcp %s %s object-group ADM' % (IT, PLC)),
                         [('medium', 'Rule "IT_IN line 1" permits remote access port tcp/22 (ssh), tcp/3389 (rdp) from IT to OT.')])
        self.assertEqual(self.textos('IT_IN permit tcp %s %s range 1 100' % (IT, PLC)),
                         [('medium', 'Rule "IT_IN line 1" permits remote access port tcp/22 (ssh) from IT to OT.')])

    def test_origenes_y_severidad(self):
        for acl, sev, origen in (('IT_IN', 'medium', 'IT'), ('OUT_IN', 'high', 'EXTERNAL'), ('PROV_IN', 'high', 'THIRD-PARTY'),
                                 ('DMZ_IN', None, ''), ('OT_IN', None, '')):
            with self.subTest(acl=acl):
                self.assertEqual(self.textos('%s permit tcp any %s eq ssh' % (acl, PLC)), [
                    (sev, 'Rule "%s line 1" permits remote access port tcp/22 (ssh) from %s to OT.' % (acl, origen))]
                    if sev else [])
        run = self.correr({'a.txt': config('IT_IN permit tcp any %s eq ssh' % PLC, aplicadas=['access-group IT_IN global'])},
                          ZONAS, REDES)
        self.assertEqual([(f['severity'], f['description'].split(' port ')[1]) for f in self.hallazgos(run, FW, 'FW-13')],
                         [('high', 'tcp/22 (ssh) from EXTERNAL/IT/THIRD-PARTY to OT.')])

    def test_no_dispara(self):
        for linea in ('IT_IN deny tcp %s %s eq ssh' % (IT, PLC), 'IT_IN deny ip %s %s' % (IT, OT),
                      'IT_IN permit tcp %s %s eq ssh inactive' % (IT, PLC), 'IT_IN permit ip %s %s inactive' % (IT, OT),
                      'IT_IN permit tcp %s host 10.3.0.10 eq ssh' % IT, 'IT_IN permit ip %s host 10.3.0.10' % IT,   # OT-DMZ
                      'DMZ_IN permit ip any %s' % OT, 'IT_IN permit icmp %s %s' % (IT, OT), 'IT_IN permit udp %s %s' % (IT, OT)):
            with self.subTest(linea=linea):
                self.assertEqual(self.textos(linea), [])

    def test_cualquier_servicio(self):
        esperado = [('medium', 'Rule "IT_IN line 1" ' + CUALQUIERA % 'IT')]
        for linea in ('IT_IN permit ip %s %s' % (IT, OT), 'IT_IN permit tcp %s %s' % (IT, OT),
                      'IT_IN permit tcp %s %s range 0 65535' % (IT, OT), 'IT_IN permit ip any %s' % OT):
            with self.subTest(linea=linea):
                self.assertEqual(self.textos(linea), esperado)
                self.assertEqual([self.hallazgos(self.run_, FW, c) for c in ('FW-04', 'FW-10')], [[], []])
        # un grupo que incluye tcp entero, junto a otro servicio con puerto
        self.assertEqual(self.textos('object-group service TODO', ' service-object udp destination eq 53', ' service-object tcp',
                                     'IT_IN permit object-group TODO %s %s' % (IT, OT)), esperado)

    def test_servicio_que_no_se_sabe(self):
        """Un objeto sin resolver o un horario no son «cualquier servicio»: la regla queda no evaluada y se dice."""
        horario = ['time-range TURNO', ' periodic daily 8:00 to 18:00']
        for lineas in (['IT_IN permit object-group FALTA %s %s' % (IT, OT)],
                       ['IT_IN permit tcp %s %s object-group FALTA' % (IT, OT)],
                       ['IT_IN permit tcp %s %s neq 80' % (IT, OT)],
                       horario + ['IT_IN permit ip %s %s time-range TURNO' % (IT, OT)],
                       horario + ['IT_IN permit tcp %s %s time-range TURNO' % (IT, OT)]):
            with self.subTest(linea=lineas[-1]):
                self.assertEqual(self.reglas(*lineas), (UNA, []))
        self.assertEqual(self.reglas('IT_IN permit object-group FALTA %s %s' % (IT, OT),
                                     'IT_IN permit object-group OTRO %s %s' % (IT, OT))[0], ('yes', SIN_SERVICIO % (2, 'rules')))
        # hacia otro dominio no se cuenta; con el puerto a la vista, el horario no importa
        self.assertEqual(self.textos('IT_IN permit object-group FALTA %s host 10.3.0.10' % IT), [])
        self.assertEqual(len(self.textos(*(horario + ['IT_IN permit tcp %s %s eq ssh time-range TURNO' % (IT, PLC)]))), 1)
        # el orden dentro de la regla no importa: lo que se sabe se afirma
        for miembros in ((' service-object tcp', ' service-object tcp destination eq raro'),
                         (' service-object tcp destination eq raro', ' service-object tcp')):
            self.assertEqual(len(self.textos('object-group service TODO', *(miembros + (
                'IT_IN permit object-group TODO %s %s' % (IT, OT),)))), 1)

    def test_con_fw01_no_se_repite(self):
        for check in ('FW-13', 'FW-14'):
            self.assertEqual(self.textos('IT_IN permit ip any any', 'OT_IN permit ip any any', check=check), [])
            self.assertEqual(len(self.hallazgos(self.run_, FW, 'FW-01')), 2)

    def test_acl_de_salida(self):
        """Una ACL aplicada a la salida de una interfaz solo deja pasar hacia ella, aunque el destino sea any."""
        for ifname, check, port in (('OT_NET', 'FW-13', 22), ('INSIDE_IT', 'FW-13', 22), ('outside', 'FW-14', 443),
                                    ('INSIDE_IT', 'FW-14', 443)):
            items = self.textos('SALE permit tcp any any eq %d' % port, check=check,
                                aplicadas=['access-group SALE out interface ' + ifname])
            with self.subTest(ifname=ifname, check=check):
                self.assertEqual(len(items), 0 if ifname == 'INSIDE_IT' else 1)
                self.assertFalse('THIRD-PARTY.' in str(items))
        # aplicada también a la entrada de otra: por ahí sale hacia cualquier lado
        self.assertEqual(len(self.textos('SALE permit tcp any any eq 22', aplicadas=[
            'access-group SALE in interface INSIDE_IT', 'access-group SALE out interface INSIDE_IT'])), 1)

    def test_acl_de_salida_por_una_interfaz_sin_dominio(self):
        """La regla nombra la red de destino: la interfaz solo acota un destino any."""
        def sale(linea, nombre, ip, check='FW-13'):
            archivo = config('S ' + linea, ifaces=((nombre, ip),), aplicadas=['access-group S out interface ' + nombre])
            return self.ver(archivo, check, zonas=ZONAS)
        for nombre, ip in (('core', '172.30.0.1'), ('DMZ_OT', '10.3.0.1')):
            with self.subTest(nombre=nombre):
                self.assertEqual(sale('permit tcp %s %s eq 3389' % (IT, PLC), nombre, ip), (SI, [
                    ('S line 1', 'medium', 'Rule "S line 1" permits remote access port tcp/3389 (rdp) from IT to OT.')]))
                self.assertEqual(sale('permit ip %s host 10.4.0.9' % OT, nombre, ip, 'FW-14'), (SI, [
                    ('S line 1', 'medium', 'Rule "S line 1" permits any service from OT to THIRD-PARTY.')]))
                self.assertEqual(sale('permit tcp %s any eq 3389' % IT, nombre, ip), (SI, []))
                self.assertEqual(sale('permit ip %s any' % OT, nombre, ip, 'FW-14'), (SI, []))
        dos = config('S permit tcp %s any eq 3389' % IT, ifaces=(('core', '172.30.0.1'), IFACES[2]), aplicadas=[
            'access-group S out interface ' + n for n in ('core', 'OT_NET')])
        self.assertEqual(len(self.ver(dos, 'FW-13')[1]), 1)

    def test_junto_con_fw10(self):
        self.assertEqual(len(self.textos('object-group service MIX tcp', ' port-object eq 502', ' port-object eq 22',
                                         'IT_IN permit tcp %s %s object-group MIX' % (IT, PLC))), 1)
        self.assertEqual(len(self.hallazgos(self.run_, FW, 'FW-10')), 1)

    def test_unknown_no_cuenta(self):
        linea = 'IT_IN permit tcp %s %s eq ssh' % (IT, PLC)
        for faltan in (('INSIDE_IT', '10.1.'), ('OT_NET', '10.2.')):
            zonas = [z for z in ZONAS if faltan[0] not in z]
            redes = [r for r in REDES if not r.startswith(faltan[1])]
            ifaces = [('AREA7' if n == faltan[0] else n, ip) for n, ip in IFACES]
            aplicadas = [a.replace(faltan[0], 'AREA7') for a in APLICADAS]
            self.assertEqual(self.ver(config(linea, ifaces=ifaces, aplicadas=aplicadas), 'FW-13', zonas=zonas, redes=redes), (SI, []))
        # con otro dominio conocido a su lado, no baja la severidad ni la confianza
        ifaces = IFACES + (('AREA7', '10.9.0.1'),)
        run = self.correr({'a.txt': config('IT_IN permit tcp any %s eq ssh' % PLC, ifaces=ifaces,
                                           aplicadas=['access-group IT_IN global'])}, ZONAS, REDES)
        f, = self.hallazgos(run, FW, 'FW-13')
        self.assertEqual((f['severity'], f['domain_note'], f['confidence']), ('high', '', 'confirmed by config'))
        self.assertIn('from EXTERNAL/IT/THIRD-PARTY to OT.', f['description'])

    def test_dominio_inferido(self):
        for check, linea in (('FW-13', 'IT_IN permit ip any %s' % OT), ('FW-14', 'OT_IN permit ip %s any' % OT)):
            self.assertEqual(len(self.ver(config(linea), check, zonas=ZONAS[1:], redes=[])[1]), 1)   # con mapa de OT_NET
            self.ver(config(linea), check, zonas=[], redes=[])
            f, = self.items
            self.assertEqual((f['domain_note'], f['confidence']), ('domain INFERRED from the name', 'inferred'))

    def test_no_evaluada(self):
        sin = config(aplicadas=())
        for check in ('FW-13', 'FW-14'):
            self.assertEqual(self.ver(sin, check), (
                ('no', 'no policy captured (show access-list, show access-control-config or pfctl -s rules)'), []))
            self.assertEqual(self.ver(['lab-sw-95#show running-config', 'Current configuration : 2 bytes', '!', 'version 15.2',
                                       'hostname lab-sw-95', 'end', 'lab-sw-95#'], check, did='lab-sw-95')[0],
                             ('no', 'not applicable: the platform is not a firewall (ASA, FTD or pfSense)'))


class TestFW14(_OT):

    def test_destinos_y_servicios(self):
        for linea, texto in (
                ('permit ip %s any' % OT, 'any service from OT to EXTERNAL/THIRD-PARTY.'),
                ('permit tcp %s any eq https' % OT, 'tcp/443 from OT to EXTERNAL/THIRD-PARTY.'),
                ('permit tcp %s host 203.0.113.9 eq https' % OT, 'tcp/443 from OT to EXTERNAL.'),
                ('permit udp %s host 10.4.0.9 range 5000 5010' % OT, 'udp/5000-5010 from OT to THIRD-PARTY.'),
                ('permit icmp %s host 10.4.0.9' % OT, 'traffic from OT to THIRD-PARTY.'),
                ('permit object-group FALTA %s host 10.4.0.9' % OT, 'traffic from OT to THIRD-PARTY.')):
            with self.subTest(linea=linea):
                self.assertEqual(self.textos('OT_IN ' + linea, check='FW-14'),
                                 [('medium', 'Rule "OT_IN line 1" permits ' + texto)])
        puertos = ['object-group service MUCHOS tcp'] + [' port-object eq %d' % p for p in range(8001, 8011)]
        self.assertIn('tcp/8008 and 2 more from OT', self.textos(*(puertos + [
            'OT_IN permit tcp %s host 10.4.0.9 object-group MUCHOS' % OT]), check='FW-14')[0][1])

    def test_no_dispara(self):
        for linea in ('OT_IN deny ip %s any' % OT, 'OT_IN permit ip %s any inactive' % OT, 'OT_IN permit ip %s 10.3.0.0 255.255.255.0' % OT,
                      'OT_IN permit ip %s %s' % (OT, IT), 'IT_IN permit ip %s any' % IT, 'DMZ_IN permit tcp any any eq https',
                      'OT_IN permit ip %s host 198.51.100.7' % OT):   # el último: dominio UNKNOWN
            with self.subTest(linea=linea):
                self.assertEqual(self.textos(linea, check='FW-14'), [])


class TestVariasCapturas(_OT):
    """P-1 y P-2: igual con los archivos en todos los órdenes; lo que se contradice no se afirma."""
    RDP = 'IT_IN permit tcp %s %s eq 3389' % (IT, PLC)
    SSH = 'IT_IN permit tcp %s %s eq 22' % (IT, PLC)
    WEB = 'IT_IN permit tcp %s %s eq 443' % (IT, PLC)
    CIERRA = 'IT_IN deny tcp %s %s eq 3389' % (IT, PLC)
    LUN, MIE = '10:00:00.123 UTC Mon Nov 23 2026', '10:00:00.123 UTC Wed Nov 25 2026'

    def todos(self, *archivos, check='FW-13'):
        salidas = []
        for orden in itertools.permutations(archivos):
            run = self.correr(dict(('c%d.txt' % i, x) for i, x in enumerate(orden)), ZONAS, REDES)
            salidas.append((self.cobertura(run, FW, check), [
                (f['object'], f['severity'], f['description'], f['domain_note'], f['confidence'])
                for f in self.hallazgos(run, FW, check)]))
        for s in salidas[1:]:
            self.assertEqual(s, salidas[0])
        return salidas[0][0], [x[2].split(' port ')[-1].split(' (')[0] for x in salidas[0][1]]

    def test_iguales(self):
        a = config(self.RDP)
        self.assertEqual(self.todos(a, a + ['show clock']), (SI, ['tcp/3389']))
        self.assertEqual(self.todos(config(self.RDP), mostrada(self.RDP)), (SI, ['tcp/3389']))

    def test_se_contradicen(self):
        for otro in (config(self.CIERRA), config(self.WEB), config(), mostrada(self.CIERRA), mostrada(self.WEB),
                     config(self.RDP, aplicadas=APLICADAS[1:])):   # la última: la ACL ya no está aplicada
            self.assertEqual(self.todos(config(self.RDP), otro), (('no', DUDA), []))
        self.assertEqual(self.todos(ASA + mostrada(self.RDP), mostrada(self.WEB)), (('no', DUDA), []))
        # la misma ACL en otra interfaz: el origen es otro
        uno, otro = (config('IT_IN permit tcp any %s eq 3389' % PLC, aplicadas=['access-group IT_IN in interface ' + n])
                     for n in ('INSIDE_IT', 'DMZ_OT'))
        self.assertEqual(self.todos(uno, otro), (('no', DUDA), []))
        # la misma interfaz con otro nombre y otra red
        uno, otro = (config('IT_IN permit tcp any any eq 3389', aplicadas=['access-group IT_IN in interface INSIDE_IT'],
                            ifaces=IFACES[:2] + ((n, ip),)) for n, ip in (('OT_NET', '10.2.0.1'), ('DMZ_OT', '10.3.0.1')))
        self.assertEqual(self.todos(uno, otro), (('no', DUDA), []))

    def test_lo_que_sale_con_todas_se_afirma(self):
        self.assertEqual(self.todos(config(self.SSH, self.RDP), config(self.SSH, self.WEB)),
                         (('yes', 'evaluated; ' + DUDA), ['tcp/22']))
        self.assertEqual(self.todos(config(self.SSH, self.RDP), config(self.SSH, self.WEB), config(self.SSH)),
                         (('yes', 'evaluated; ' + DUDA), ['tcp/22']))
        # un cambio que no toca lo que se evalúa no quita nada
        self.assertEqual(self.todos(config(self.RDP), config(self.RDP, 'IT_IN permit tcp %s %s eq 443' % (IT, PLC))),
                         (SI, ['tcp/3389']))

    def test_vale_la_mas_reciente(self):
        self.assertEqual(self.todos(config(self.RDP, sello=self.MIE), config(self.WEB, sello=self.LUN)), (SI, ['tcp/3389']))
        self.assertEqual(self.todos(config(self.RDP, sello=self.LUN), config(self.WEB, sello=self.MIE)), (SI, []))
        # la hora de una no basta, ni una más reciente que no trae la configuración entera
        self.assertEqual(self.todos(config(self.RDP, sello=self.MIE), config(self.WEB)), (('no', DUDA), []))
        parcial = config(self.WEB, sello=self.MIE, cmd='show running-config access-list')
        self.assertEqual(self.todos(config(self.RDP, sello=self.LUN), parcial), (('no', DUDA), []))

    def test_se_completan(self):
        """Partes distintas de la misma política, en archivos distintos."""
        def cortada(*lineas, **kw):
            return [x for x in config(*lineas, **kw) if x != ': end']
        objetos = cortada('object-group service ADM tcp', ' port-object eq 3389', aplicadas=())
        reglas = cortada('IT_IN permit tcp any %s object-group ADM' % PLC, aplicadas=(), ifaces=())
        sueltas = cortada(aplicadas=APLICADAS, ifaces=())
        nombres = [FW + '# show nameif', 'Interface                Name                     Security'] + [
            'GigabitEthernet0/%d       %-24s 50' % (i, n) for i, (n, _ip) in enumerate(IFACES)] + [FW + '# ']
        self.assertEqual(self.todos(reglas, objetos, sueltas, nombres), (SI, ['tcp/3389']))
        # otra captura solo con interfaces iguales, o sin nada de la política, no estorba
        version = [FW + '# show clock', '10:00:00.123 UTC Wed Nov 25 2026', FW + '# ']
        self.assertEqual(self.todos(config(self.RDP), nombres, version), (SI, ['tcp/3389']))
        self.assertEqual(self.todos(config(self.RDP, sello=self.LUN), config(self.WEB, sello=self.MIE), version), (SI, []))
        self.assertEqual(self.todos(mostrada(self.RDP), config()), (('no', DUDA), []))   # la configuración entera no la trae

    def test_una_de_tres_no_coincide(self):
        """Cortadas, para que ninguna diga todo: la que no coincide se nota sea cual sea su lugar."""
        regla = 'IT_IN permit tcp any any eq 3389'
        for raro in range(3):
            aplicada = [[x for x in config(regla, 'IT_IN permit tcp any any eq %d' % (8000 + i), ifaces=IFACES[:3], aplicadas=[
                'access-group IT_IN in interface ' + ('OT_NET' if i == raro else 'INSIDE_IT')]) if x != ': end'] for i in range(3)]
            nombre = [[x for x in config(regla, 'IT_IN permit tcp any any eq %d' % (8000 + i), aplicadas=APLICADAS[:1], ifaces=(
                IFACES[:2] + (IFACES[3 if i == raro else 2],))) if x != ': end'] for i in range(3)]
            with self.subTest(raro=raro):
                self.assertEqual(self.todos(*aplicada), (('no', DUDA), []))
                self.assertEqual(self.todos(*nombre), (('no', DUDA), []))

    def test_objetos_que_cambian(self):
        def con(port):
            return config('object-group service ADM tcp', ' port-object eq %s' % port,
                          'IT_IN permit tcp %s %s object-group ADM' % (IT, PLC))
        self.assertEqual(self.todos(con('3389'), con('443')), (('no', DUDA), []))
        # también si las configuraciones están cortadas o si el NAT ya resolvió el grupo de la otra
        cortadas = [[x for x in con(port) if x != ': end'] for port in ('3389', '443')]
        self.assertEqual(self.todos(*cortadas), (('no', DUDA), []))
        uno, otro = (config('object network PLCS', ' subnet ' + red, 'IT_IN permit tcp %s object PLCS eq 3389' % IT, aplicadas=(
            'nat (OT_NET,outside) source static PLCS PLCS',) + APLICADAS) for red in (OT, '10.3.0.0 255.255.255.0'))
        self.assertEqual(self.todos(uno, otro), (('no', DUDA), []))

    def test_control_plane_y_salida_vacia(self):
        cp = [APLICADAS[0], 'access-group OUT_IN in interface outside control-plane']
        ssh = 'OUT_IN permit tcp any any eq 22'
        self.assertEqual(self.todos(config(ssh, self.WEB, aplicadas=cp), config(ssh, self.WEB, self.WEB, aplicadas=cp)), (SI, []))
        self.assertEqual(self.todos(config(ssh), config(ssh, self.WEB)), (SI, ['tcp/22']))
        vacia = [FW + '# show access-list', 'access-list cached ACL log flows: total 0, denied 0 (deny-flow-max 4096)', FW + '# ']
        self.assertEqual(self.todos(config(self.RDP), vacia), (SI, ['tcp/3389']))

    def test_igual_contenido_y_una_tercera(self):
        """Dos capturas que solo difieren en los remark o en si la lista es entera no se funden según el orden."""
        remark = [FW + '# show access-list', 'access-list %s line 1 remark hola', FW + '# ']
        cortada = [x % 'IT_IN' if '%s' in x else x for x in remark]
        self.assertEqual(self.todos(ASA, cortada, config(self.RDP)), (CORTADA, []))
        con_nombre = [FW + '# show access-list IT_IN'] + cortada[1:]
        self.assertEqual(self.todos(ASA, con_nombre, config(self.RDP)), (CORTADA, []))
        ajena = [x % 'MGMT_IN' if '%s' in x else x for x in remark]
        self.assertEqual(self.todos(ASA, ajena, config(self.RDP)), (('no', DUDA), []))
        otra = 'PROV_IN permit tcp 10.4.0.0 255.255.255.0 %s eq 22' % PLC
        self.assertEqual(self.todos(mostrada(self.RDP, cmd='show access-list IT_IN'), mostrada(self.RDP), config(self.RDP, otra)),
                         (('yes', 'evaluated; ' + DUDA), ['tcp/3389']))
        # la misma regla por un comando show y por la configuración: la confianza tampoco depende del orden
        suelta, resto = ([x for x in c if x != ': end'] for c in (config(self.RDP, ifaces=(), aplicadas=()), config()))
        self.assertEqual(self.todos(mostrada(self.RDP, cmd='show access-list IT_IN'), suelta, resto), (SI, ['tcp/3389']))

    def test_lista_cortada_que_oculta_la_acl(self):
        """En los remark no hay reglas: no se dice «evaluated» aunque haya otra ACL a la vista."""
        cortada = [FW + '# show access-list', 'access-list IT_IN line 1 remark hola', FW + '# ']
        otra = 'PROV_IN permit tcp 10.4.0.0 255.255.255.0 %s eq 22' % PLC
        for reglas in ((self.RDP, 'PROV_IN deny ip any any'), (self.RDP, otra), (self.WEB, otra)):
            for check in ('FW-13', 'FW-14'):
                self.assertEqual(self.todos(cortada, config(*reglas), check=check), (CORTADA, []))
                for archivo in (cortada + config(*reglas), config(*reglas) + cortada):
                    self.assertEqual(self.todos(archivo, check=check), (CORTADA, []))
        # la lista trae entera otra ACL y se corta en la de la regla
        larga = mostrada(otra)[:-1] + cortada[1:]
        for archivos in ((larga, config(self.RDP, otra)), (larga + config(self.RDP, otra),), (config(self.RDP, otra) + larga,)):
            self.assertEqual(self.todos(*archivos), (CORTADA, []))
        # con otro archivo que no trae reglas; y si vale otra configuración más reciente, la oculta ya no cuenta
        self.assertEqual(self.todos(config(self.RDP, otra) + cortada, ASA), (CORTADA, []))
        self.assertEqual(self.todos(config(self.RDP, sello=self.LUN) + cortada, config(self.CIERRA, otra, sello=self.MIE)),
                         (SI, ['tcp/22']))
        # la configuración tampoco tiene reglas en esa ACL: no se oculta nada
        vacia = [x.replace('extended permit tcp any any eq 9', 'remark hola') for x in config('IT_IN permit tcp any any eq 9', otra)]
        self.assertEqual(self.todos(vacia + cortada), (SI, ['tcp/22']))
        # una ACL sin aplicar, o de control-plane, no filtra el tránsito
        self.assertEqual(self.todos(config(self.WEB, otra, aplicadas=APLICADAS[1:]) + cortada), (SI, ['tcp/22']))
        cp = ('access-group IT_IN in interface INSIDE_IT control-plane',) + APLICADAS[1:]
        self.assertEqual(self.todos(config(self.WEB, otra, aplicadas=cp) + cortada), (SI, ['tcp/22']))
        # FW-04 no cambia: evalúa lo que ve
        self.ver(config('IT_IN permit tcp %s %s eq 23' % (IT, PLC), 'PROV_IN deny ip any any') + cortada, 'FW-04')
        self.assertEqual((self.cobertura(self.run_, FW, 'FW-04'), self.items), (SI, []))

    def test_acl_que_ya_no_esta(self):
        otra = 'PROV_IN permit tcp 10.4.0.0 255.255.255.0 %s eq 22' % PLC
        self.assertEqual(self.todos(ASA + mostrada(self.WEB), mostrada(self.WEB, otra)), (('no', DUDA), []))
        # con el nombre de la ACL en el comando, solo habla de esa
        self.assertEqual(self.todos(mostrada(self.WEB, cmd='show access-list IT_IN'), config(self.WEB, otra)), (SI, ['tcp/22']))

    def test_fw14(self):
        sale, no = 'OT_IN permit ip %s any' % OT, 'OT_IN deny ip %s any' % OT
        self.assertEqual(self.todos(config(sale), config(no), check='FW-14'), (('no', DUDA), []))
        self.assertEqual(self.todos(config(sale), config(sale, self.WEB), check='FW-14')[0], SI)
        self.assertEqual(self.todos(config(sale, self.RDP), config(sale, self.WEB), check='FW-14')[0], SI)   # solo dudan de FW-13


class _SinContexto(object):
    def platform(self, nombre):
        pass

    def set_hostname(self, nombre, fuente):
        pass


class TestVariasEnUnArchivo(_OT):
    """Varias capturas en el mismo archivo dan lo mismo que en archivos separados."""
    V = TestVariasCapturas
    RDP, WEB, CIERRA, LUN, MIE = V.RDP, V.WEB, V.CIERRA, V.LUN, V.MIE

    def uno(self, *capturas, check='FW-13'):
        """Lo que sale con las capturas en un archivo, en todos los órdenes, y con cada una en el suyo."""
        esperado = TestVariasCapturas.todos(self, *capturas, check=check)
        for orden in itertools.permutations(capturas):
            cobertura, items = self.ver([x for c in orden for x in c], check)
            self.assertEqual((cobertura, [x[2].split(' port ')[-1].split(' (')[0] for x in items]), esperado)
        return esperado

    def test_con_hora_vale_la_mas_reciente(self):
        self.assertEqual(self.uno(config(self.RDP, sello=self.LUN), config(self.CIERRA, sello=self.MIE)), (SI, []))
        self.assertEqual(self.uno(config(self.CIERRA, sello=self.LUN), config(self.RDP, sello=self.MIE)), (SI, ['tcp/3389']))
        cobertura, items = self.uno(config(self.RDP, sello=self.LUN), config(aplicadas=(), sello=self.MIE))   # sin la ACL
        self.assertEqual((cobertura[1][:18], items), ('no policy captured', []))
        cobertura, items = self.uno(config(self.RDP, sello=self.LUN), config(self.RDP, aplicadas=APLICADAS[1:], sello=self.MIE))
        self.assertEqual((cobertura[1][:18], items), ('no policy captured', []))

    def test_sin_hora_no_se_afirma(self):
        arranque = config(self.RDP, cmd='show startup-config')
        inactiva = config(self.RDP + ' inactive')
        for otra in (config(self.CIERRA), config(), config(self.RDP, aplicadas=APLICADAS[1:]), inactiva, mostrada(self.CIERRA)):
            self.assertEqual(self.uno(config(self.RDP), otra), (('no', DUDA), []))
        self.assertEqual(self.uno(arranque, config(self.CIERRA)), (('no', DUDA), []))
        self.assertEqual(self.uno(ASA + mostrada(self.RDP), mostrada(self.CIERRA)), (('no', DUDA), []))
        self.assertEqual(self.uno(ASA + mostrada(self.WEB), mostrada(self.WEB, 'PROV_IN permit tcp 10.4.0.0 255.255.255.0 %s eq 22' % PLC)),
                         (('no', DUDA), []))
        self.assertEqual(self.uno(config('OT_IN permit ip %s any' % OT), config('OT_IN deny ip %s any' % OT), check='FW-14'),
                         (('no', DUDA), []))
        # cambia lo que hay detrás de un nombre: el grupo o la interfaz
        uno, otro = (config('object-group service ADM tcp', ' port-object eq ' + p,
                            'IT_IN permit tcp %s %s object-group ADM' % (IT, PLC)) for p in ('3389', '443'))
        self.assertEqual(self.uno(uno, otro), (('no', DUDA), []))
        uno, otro = (config('IT_IN permit tcp any any eq 3389', aplicadas=APLICADAS[:1], ifaces=IFACES[:2] + ((n, ip),))
                     for n, ip in (('OT_NET', '10.2.0.1'), ('DMZ_OT', '10.3.0.1')))
        self.assertEqual(self.uno(uno, otro), (('no', DUDA), []))

    def test_tres_y_mezcladas(self):
        self.assertEqual(self.uno(config(self.RDP, sello=self.LUN), config(self.WEB, sello='10:00:00.123 UTC Tue Nov 24 2026'),
                                  config(self.CIERRA, sello=self.MIE)), (SI, []))
        lunes = config(self.RDP, sello=self.LUN) + mostrada(self.RDP)
        miercoles = config(self.CIERRA, sello=self.MIE) + mostrada(self.CIERRA)
        self.assertEqual(self.ver(lunes + miercoles, 'FW-13'), (SI, []))
        self.assertEqual(self.ver(miercoles + lunes, 'FW-13'), (SI, []))

    def test_la_hora_del_show_version(self):
        """La hora del cambio va con la captura que le sigue, no con la anterior."""
        def con(regla, cambio):
            return ASA[:-1] + ['Configuration last modified by admin at ' + cambio] + config(
                regla, sello='10:00:00.123 UTC Sun Nov 22 2026')
        self.assertEqual(self.uno(con(self.RDP, self.LUN), con(self.CIERRA, self.MIE)), (SI, []))
        self.assertEqual(self.uno(con(self.CIERRA, self.LUN), con(self.RDP, self.MIE)), (SI, ['tcp/3389']))
        # entre dos configuraciones no se sabe de cuál es: no se afirma, aunque la hora de guardado parezca ordenarlas
        for a, b in ((self.RDP, self.CIERRA), (self.CIERRA, self.RDP)):
            self.assertEqual(self.ver(config(a, sello=self.LUN) + con(b, self.MIE), 'FW-13'), (('no', DUDA), []))
            self.assertEqual(self.ver(config(a, sello=self.LUN) + con(b, self.MIE) + config(self.WEB, sello=self.MIE), 'FW-13'),
                             (('no', DUDA), []))
        version = con(self.RDP, self.LUN)[:len(ASA)] + [FW + '# ']
        self.assertEqual(self.ver(con(self.RDP, self.MIE) + config(self.CIERRA, sello=self.LUN), 'FW-13')[1][0][0], 'IT_IN line 1')
        self.assertEqual(self.ver(config(self.RDP) + version + config(self.CIERRA), 'FW-13'), (('no', DUDA), []))
        # con otro show version después, la hora sí es de la primera
        self.assertEqual(self.ver(config(self.RDP, sello=self.LUN) + version + con(self.CIERRA, self.MIE), 'FW-13'), (SI, []))

    def test_objeto_con_el_mismo_nombre_en_dos_bloques(self):
        """Cada configuración tiene su objeto, aunque Python dé al segundo bloque la dirección del primero."""
        dev, b = N.DeviceData(), N.Block('cisco', 'show running-config', 1, 'a.txt')
        for inicio, port in ((1, '3389'), (50, '443')):
            b.line_start = inicio
            b.lines = [(inicio + i, x) for i, x in enumerate((': Saved', 'object-group service ADM tcp', ' port-object eq ' + port,
                                                              ': end'), 1)]
            N.parse_cisco_running_config(b, dev, _SinContexto())
        self.assertEqual([o['members'] for o in dev.objects], [['port-object eq 3389'], ['port-object eq 443']])

    def estados(self):
        return [c['status'] for c in self.run_.tables['commands'] if 'config' in c['command']]

    def test_un_primer_bloque_sin_datos(self):
        """Un bloque que no deja datos de la política no impide leer las configuraciones que siguen."""
        def remark(acl):
            return [FW + '# show access-list', 'access-list %s line 1 remark hola' % acl, FW + '# ']
        lunes, miercoles = config(self.RDP, sello=self.LUN), config(self.CIERRA, sello=self.MIE)
        for acl in ('MGMT_IN', 'CSM_FW_ACL_'):
            for archivo in (remark(acl) + lunes + miercoles, lunes + remark(acl) + miercoles, miercoles + remark(acl) + lunes):
                self.assertEqual(self.ver(archivo, 'FW-13'), (SI, []))
                self.assertEqual(self.estados(), ['parsed'] * 2)
            # cortado en los remark: no contradice a la configuración
            for archivo in (remark(acl) + config(self.RDP), config(self.RDP) + remark(acl)):
                cobertura, items = self.ver(archivo, 'FW-13')
                self.assertEqual((cobertura, len(items), self.estados()), (SI, 1, ['parsed']))

    def test_una_configuracion_entera_y_vacia(self):
        """También es una captura: dice que no hay reglas."""
        def vacia(**kw):
            return config(ifaces=(), aplicadas=(), **kw)
        self.assertEqual(self.uno(vacia(), config(self.RDP)), (('no', DUDA), []))
        self.assertEqual(self.estados(), ['parsed'] * 2)
        self.assertEqual(self.uno(vacia(sello=self.MIE), config(self.RDP, sello=self.LUN))[1], [])
        self.assertEqual(self.uno(vacia(sello=self.LUN), config(self.RDP, sello=self.MIE)), (SI, ['tcp/3389']))

    def test_otras_plataformas_no_se_separan(self):
        """La configuración de un switch o router se lee como antes, aunque la primera no traiga ninguna IP."""
        def ios(*lineas, cmd='show running-config'):
            return ['lab-sw-95#' + cmd, 'version 15.2', 'hostname lab-sw-95', '!'] + list(lineas) + ['!', 'end', '', 'lab-sw-95#']
        ip = ('interface Vlan10', ' ip address 10.1.0.2 255.255.255.0')
        for primera in ('show running-config', 'show startup-config'):
            for a, b in (((), ip), (ip, ()), (ip, ('interface Vlan10', ' ip address 10.1.0.3 255.255.255.0'))):
                cortes = []
                with mock.patch.object(N.PolicySession, '_cut', lambda *x: cortes.append(x)):
                    self.ver(ios(*a, cmd=primera) + ios(*b), 'FW-13', did='lab-sw-95')
                self.assertEqual((self.estados(), cortes), (['parsed'] * 2, []))

    def test_una_captura_sigue_siendo_una(self):
        """Los comandos de la misma captura, o repetidos sin cambios, no se separan."""
        completa = config('object-group service ADM tcp', ' port-object eq 3389',
                          'IT_IN permit tcp %s %s object-group ADM' % (IT, PLC))
        grupo = 'IT_IN permit tcp %s %s object-group ADM' % (IT, PLC)
        desplegada = mostrada(grupo)
        desplegada.insert(2, '  ' + ace(self.RDP, 1) + ' (hitcnt=0) 0x5e6f7a8b')
        parcial = [FW + '# show running-config access-list', ace(grupo), FW + '# ']
        for extra in ([], desplegada, parcial, completa, desplegada + parcial, desplegada * 2):
            self.assertEqual(self.ver(completa + extra, 'FW-13')[0], SI)
            self.assertEqual([x[0] for x in self.ver(completa + extra, 'FW-13')[1]], ['IT_IN line 1'])
            self.assertNotIn(FW, self.run_.policy_versions)


def acc(*reglas):
    out = ['> show access-control-config', '', '===============[ POL ]===============', 'Description               :',
           'Default Action            : Block', '', '===============[ Rule Set: Mandatory (User) ]================']
    for nombre, campos in reglas:
        out += ['', '----------[ Rule: %s ]----------' % nombre]
        for k, v in campos:
            v = v if isinstance(v, list) else [v]
            out += ['    %-26s: %s' % (k, v[0])] + ['        ' + x for x in v[1:]]
    return out + ['', '> ']


class TestFTD(_OT):
    BASE = [('Action', 'Allow'), ('Source Zones', 'INSIDE_IT'), ('Destination Zones', 'OT_NET')]

    def regla(self, *campos, base=None, acl=(), check='FW-13', ifaces=()):
        archivo = ['> show version', '-------------------[ %s ]--------------------' % FTD,
                   'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.0.1 (Build 84)', ''] + \
            acc(('R1', (self.BASE if base is None else base) + list(campos)))
        if acl:
            archivo += ['> show access-list'] + ['access-list CSM_FW_ACL_ line %d %s' % (i, x) for i, x in enumerate(acl, 1)] + ['> ']
        if ifaces:
            archivo += ['> show nameif', 'Interface                Name                     Security'] + [
                'GigabitEthernet0/%d       %-24s 0' % (i, n) for i, n in enumerate(ifaces)] + ['> ']
        run = self.correr({FTD + '.txt': archivo}, ZONAS, REDES)
        did, = [d['device_id'] for d in run.tables['devices']]
        self.run_, self.did = run, did
        return self.cobertura(run, did, check), [(f['severity'], f['description']) for f in self.hallazgos(run, did, check)]

    TODO = [('medium', 'Rule "R1" ' + CUALQUIERA % 'IT')]

    def test_cualquier_servicio(self):
        self.assertEqual(self.regla(('Source Networks', '10.1.0.0/24')), (SI, self.TODO))
        self.assertEqual(self.regla(('Destination Networks', '10.2.0.0/24'), ('Destination Ports', 'any')), (SI, self.TODO))
        self.assertEqual(self.regla(('Destination Networks', '10.2.0.0/24'), ('Destination Ports', 'TCP (protocol 6)')), (SI, self.TODO))
        self.assertEqual(self.regla(), (SI, []))   # FW-01
        self.assertEqual(len(self.hallazgos(self.run_, self.did, 'FW-01')), 1)

    def test_condiciones(self):
        """Con aplicación, URL u horario, o un puerto que no se pudo leer, no se dice «cualquier servicio»."""
        red = ('Destination Networks', '10.2.0.0/24')
        for campo in (('Applications', 'SSH (846)'), ('URLs', 'www.example.com'), ('Category', 'Gambling'), ('Reputation', 'High'),
                      ('Time Range', 'TURNO'), ('Destination Ports', ['OBJ_RARO (group)', 'OTRO'])):
            with self.subTest(campo=campo):
                self.assertEqual(self.regla(red, campo), (UNA, []))
        self.assertEqual(self.regla(red, ('Applications', 'any')), (SI, self.TODO))
        puerto = ('Destination Ports', 'RDP (protocol 6, port 3389)')
        self.assertEqual(self.regla(red, ('Applications', 'RDP (803)'), puerto),
                         (SI, [('medium', 'Rule "R1" permits remote access port tcp/3389 (rdp) from IT to OT.')]))

    def test_acl_desplegada(self):
        acl = ['remark rule-id 268435500: ACCESS POLICY: POL - Mandatory', 'remark rule-id 268435500: L7 RULE: R1',
               'advanced permit ip ifc INSIDE_IT any ifc OT_NET 10.2.0.0 255.255.255.0 rule-id 268435500 (hitcnt=5) 0x1a2b3c4d']
        self.assertEqual(self.regla(('Destination Networks', '10.2.0.0/24'), acl=acl), (SI, self.TODO))
        self.assertEqual(self.regla(('Destination Networks', '10.2.0.0/24'), ('Applications', 'SSH (846)'), acl=acl), (UNA, []))

    def test_varias_capturas(self):
        """La ACL en un archivo y access-control-config en otro se completan; si dos no dicen lo mismo, no se afirma."""
        version = ['> show version', '-------------------[ %s ]--------------------' % FTD,
                   'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.0.1 (Build 84)', '']
        hits = ('Rule Hits', '9')
        red = ('Destination Networks', '10.2.0.0/24')
        lista = ['> show access-list', 'access-list CSM_FW_ACL_ line 1 remark rule-id 268435500: L7 RULE: R1', 'access-list '
                 'CSM_FW_ACL_ line 2 advanced permit ip ifc INSIDE_IT any ifc OT_NET 10.2.0.0 255.255.255.0 rule-id 268435500 '
                 '(hitcnt=5) 0x1a2b3c4d', '> ']
        todo, app = acc(('R1', self.BASE + [red, hits])), acc(('R1', self.BASE + [red, ('Applications', 'SSH (846)')]))
        bloquea = acc(('R1', [('Action', 'Block')] + self.BASE[1:] + [red]))
        for archivos, esperado in (((lista, todo), (SI, self.TODO)), ((lista, app), (UNA, [])), ((todo, bloquea), (('no', DUDA), [])),
                                   ((lista, todo, app), (('no', DUDA), []))):
            for orden in itertools.permutations(archivos):
                run = self.correr(dict(('%s_%d.txt' % (FTD, i), version + x) for i, x in enumerate(orden)), ZONAS, REDES)
                did, = [d['device_id'] for d in run.tables['devices']]
                self.assertEqual((self.cobertura(run, did, 'FW-13'), [(f['severity'], f['description'])
                                                                      for f in self.hallazgos(run, did, 'FW-13')]), esperado)
                # en un solo archivo, lo mismo
                run1 = self.correr({FTD + '.txt': version + [y for x in orden for y in x]}, ZONAS, REDES)
                self.assertEqual((self.cobertura(run1, did, 'FW-13'), [(f['severity'], f['description'])
                                                                       for f in self.hallazgos(run1, did, 'FW-13')]), esperado)
                if archivos == (lista, todo):   # comparar capturas no repite las notas de contadores
                    self.assertEqual(run.counter_notes, [(did, '268435500', 'Rule Hits=9, ACL=5')])

    def test_lista_cortada_en_los_remark(self):
        """C: la lista de CSM_FW_ACL_ empieza por los remark; si se corta ahí, oculta la regla de la configuración."""
        inicio = ['> show version', '-------------------[ %s ]--------------------' % FTD,
                  'Model                     : Cisco Firepower 2110 Threat Defense (77) Version 7.0.1 (Build 84)', '']
        remarks = ['remark rule-id 268435500: ACCESS POLICY: POL - Mandatory', 'remark rule-id 268435500: L7 RULE: R1']
        ace_ = 'advanced permit tcp ifc INSIDE_IT any ifc OT_NET host 10.2.0.9 eq 3389 rule-id 268435500'
        lista = ['> show access-list'] + ['access-list CSM_FW_ACL_ line %d %s' % x for x in enumerate(remarks, 1)] + ['> ']
        conf = ['> show running-config', ': Saved', 'NGFW Version 7.0.1', 'hostname ' + FTD] + [
            'access-list CSM_FW_ACL_ ' + x for x in remarks + [ace_]] + ['access-group CSM_FW_ACL_ global', ': end', '> ']
        politica = acc(('R1', self.BASE + [('Destination Ports', 'RDP (protocol 6, port 3389)')]))

        def salen(*archivos):
            out = []
            for orden in itertools.permutations(archivos):
                run = self.correr(dict(('%s_%d.txt' % (FTD, i), x) for i, x in enumerate(orden)), ZONAS, REDES)
                did, = [d['device_id'] for d in run.tables['devices']]
                out.append([(self.cobertura(run, did, c), [f['severity'] for f in self.hallazgos(run, did, c)])
                            for c in ('FW-13', 'FW-14')])
            self.assertEqual(out, out[:1] * len(out))
            return out[0]
        self.assertEqual(salen(inicio + conf), [(SI, ['medium']), (SI, [])])
        self.assertEqual(salen(inicio + politica), [(SI, ['medium']), (SI, [])])
        for otra in (conf, politica):
            self.assertEqual(salen(inicio, inicio + lista, inicio + otra), [(CORTADA, [])] * 2)
            self.assertEqual(salen(inicio + lista + otra), [(CORTADA, [])] * 2)
            self.assertEqual(salen(inicio + otra + lista), [(CORTADA, [])] * 2)
        # sin otra fuente no hay nada oculto; y si el nombre de la regla cambió, no depende del orden
        sola = lista[:-1] + ['access-list CSM_FW_ACL_ line 3 %s (hitcnt=5) 0x1a2b3c4d' % ace_]
        self.assertEqual(salen(inicio + sola + ['access-list CSM_FW_ACL_ line 4 remark rule-id 268435501: L7 RULE: R2', '> ']),
                         [(SI, ['medium']), (SI, [])])
        otro_nombre = [x.replace('RULE: R1', 'RULE: R9') for x in sola]
        self.assertEqual(salen(inicio + sola + ['> '], inicio + otro_nombre + ['> '])[0], (('no', DUDA), []))

    def test_redes_que_no_se_leyeron(self):
        """Sin zonas, una red con solo su nombre no es «cualquier red»."""
        base = [('Action', 'Allow'), ('Source Zones', 'OT_NET')]
        puerto = ('Destination Ports', 'HTTPS (protocol 6, port 443)')
        self.assertEqual(self.regla(('Destination Networks', '203.0.113.0/24'), puerto, base=base, check='FW-14'),
                         (SI, [('medium', 'Rule "R1" permits tcp/443 from OT to EXTERNAL.')]))
        ifaces = ('outside', 'INSIDE_IT', 'OT_NET')
        self.assertEqual(self.regla(('Destination Networks', 'SOCIO'), puerto, base=base, check='FW-14', ifaces=ifaces), (UNA, []))
        texto = 'Rule "R1" permits tcp/443 from OT to EXTERNAL.'
        for campos in ([('Destination Networks', 'any')], [('Destination Zones', 'outside'), ('Destination Networks', 'SOCIO')]):
            self.assertEqual(self.regla(puerto, *campos, base=base, check='FW-14', ifaces=ifaces), (SI, [('medium', texto)]))
        origen = [('Action', 'Allow'), ('Destination Zones', 'OT_NET'), ('Source Networks', 'SOCIO')]
        self.assertEqual(self.regla(('Destination Ports', 'SSH (protocol 6, port 22)'), base=origen, ifaces=ifaces), (UNA, []))


class TestPfSense(_OT):

    def pf(self, *reglas, check='FW-13', etiqueta='USER_RULE'):
        nombre = '[2.6.0-RELEASE][admin@%s.lab.local]/root: ' % PF
        archivo = []
        for ifname, descr, ip in (('igb0', 'WAN', '203.0.113.2'), ('igb1', 'INSIDE_IT', '10.1.0.1'), ('igb2', 'OT_NET', '10.2.0.1')):
            archivo += ['%s: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500' % ifname, '\tdescription: ' + descr,
                        '\tinet %s netmask 0xffffff00 broadcast 0.0.0.0' % ip, '\tstatus: active']
        self.archivo = [nombre + 'ifconfig -a'] + archivo + [nombre + 'pfctl -s rules'] + [
            '%s label "%s: R%d"' % (x, etiqueta, i) for i, x in enumerate(reglas, 1)] + [nombre]
        return self.ver(self.archivo, check, did=PF)

    def test_reglas(self):
        a, b = 'inet from 10.1.0.0/24 to 10.2.0.0/24', 'inet proto tcp from 10.1.0.0/24 to 10.2.0.0/24'
        cobertura, items = self.pf('pass in quick on igb1 %s flags S/SA keep state' % a, 'pass in quick on igb1 %s flags S/SA' % b,
                                   'pass in quick on igb1 %s port = rdp' % b, 'block drop in quick on igb1 %s' % a,
                                   'pass in quick on igb1 %s port != 80' % b)
        self.assertEqual(cobertura, UNA)
        self.assertEqual([(o[-2:], s) for o, s, _t in items], [('R1', 'medium'), ('R2', 'medium'), ('R3', 'medium')])
        self.assertEqual([CUALQUIERA % 'IT' in t for _o, _s, t in items], [True, True, False])
        cobertura, items = self.pf('pass in quick on igb2 inet proto tcp from 10.2.0.0/24 to 203.0.113.9 port = https', check='FW-14')
        self.assertEqual((cobertura, len(items)), (SI, 1))
        self.assertEqual(self.pf('pass in quick on igb1 %s' % a, etiqueta='anti-lockout')[1], [])   # regla del sistema

    def test_varias_capturas(self):
        base = 'pass in quick on igb1 inet proto tcp from 10.1.0.0/24 to 10.2.0.0/24 port = '
        self.pf(base + 'rdp')
        uno = self.archivo
        self.pf(base + 'https')
        for x, y in ((uno, self.archivo), (self.archivo, uno)):
            run = self.correr({'a.txt': x, 'b.txt': y}, ZONAS, REDES)
            self.assertEqual((self.cobertura(run, PF, 'FW-13'), self.hallazgos(run, PF, 'FW-13')), (('no', DUDA), []))
            self.assertEqual(self.ver(x + y, 'FW-13', did=PF), (('no', DUDA), []))
            self.assertEqual(len(self.ver(x + x, 'FW-13', did=PF)[1]), len(self.ver(x, 'FW-13', did=PF)[1]))

    def test_config_xml(self):
        """Dos config.xml en un archivo: el comando se lee igual que antes y las reglas que cambian no se afirman."""
        prompt = '[2.6.0-RELEASE][admin@%s.lab.local]/root: ' % PF

        def xml(port):
            return [prompt + 'cat /conf/config.xml', '<?xml version="1.0"?>', '<pfsense>', '<system>', '<hostname>%s</hostname>' % PF,
                    '</system>', '<interfaces>', '<lan>', '<if>igb1</if>', '<descr>INSIDE_IT</descr>', '<ipaddr>10.1.0.1</ipaddr>',
                    '<subnet>24</subnet>', '</lan>', '</interfaces>', '<filter>', '<rule>', '<type>pass</type>',
                    '<interface>lan</interface>', '<protocol>tcp</protocol>', '<source>', '<address>10.1.0.0/24</address>', '</source>',
                    '<destination>', '<address>10.2.0.0/24</address>', '<port>%d</port>' % port, '</destination>',
                    '<descr>regla uno</descr>', '</rule>', '</filter>', '</pfsense>', prompt]
        solo = self.ver(xml(3389), 'FW-13', did=PF)
        self.assertEqual((solo[0], len(solo[1])), (SI, 1))
        self.assertEqual(set(c['status'] for c in self.run_.tables['commands'] if 'config.xml' in c['command']), {'parsed'})
        for a, b in ((3389, 443), (443, 3389)):
            self.assertEqual(self.ver(xml(a) + xml(b), 'FW-13', did=PF), (('no', DUDA), []))
        filtrado = [prompt + 'grep descr /cf/conf/config.xml', '<descr>regla uno</descr>', prompt]
        self.assertEqual(len(self.ver(xml(3389) + filtrado, 'FW-13', did=PF)[1]), 1)
        self.assertEqual(set(c['status'] for c in self.run_.tables['commands'] if 'config.xml' in c['command']), {'parsed'})
        # config.xml y pfctl de la misma captura no se escriben igual: no son dos capturas
        self.pf('pass in quick on igb1 inet proto tcp from 10.1.0.0/24 to 10.2.0.0/24 port = rdp')
        self.assertEqual(self.ver(self.archivo + xml(3389), 'FW-13', did=PF)[0], SI)
        self.assertNotIn(PF, self.run_.policy_versions)


class TestPoliticaPDF(unittest.TestCase):
    """ACP del FMC: la regla 7 del fixture (IT a OT, cualquier puerto) con otros campos."""

    def regla(self, nombre=None, **campos):
        class Cambia(ACP.ManejadorACP):
            def procesar(self, ruta, archivo):
                res = ACP.ManejadorACP.procesar(self, ruta, archivo)
                if res.get('carga') is not None:
                    objetos = res['carga']['rep'].objects
                    objetos.append(copy.copy(objetos[0]))
                    objetos[-1].otype, objetos[-1].name, objetos[-1].values = 'Object Groups', 'GRUPO-VACIO', []
                for r in res['carga']['rep'].rules if res.get('carga') is not None else ():
                    if r.name == 'Historiador-FQDN':
                        r.fields.update((k.replace('_', ' '), v) for k, v in campos.items())
                        r.name = nombre or r.name
                return res
        tmp = tempfile.mkdtemp(prefix='v180i_')
        self.addCleanup(shutil.rmtree, tmp, True)
        ACP._correr(ACP.TODO_V2, os.path.join(tmp, 'out'), (), Cambia)
        filas = dict((n, ACP._leer_csv(os.path.join(tmp, 'out', 'export', 'tables', n + '.csv')))
                     for n in ('finding_items', 'checks_coverage'))
        self.otras = [(c['evaluated'], c['reason'].split(':')[0]) for c in filas['checks_coverage']
                      if c['device_id'] == ACP.PLANTA and c['check'] in ('FL-06', 'FL-07')]
        motivo, self.motivo14 = [[c['reason'] for c in filas['checks_coverage'] if (c['device_id'], c['check']) == (
            ACP.PLANTA, check)][0] for check in ('FW-13', 'FW-14')]
        return motivo, [
            (f['check'], f['severity'], f['description'], f['confidence']) for f in filas['finding_items']
            if f['device_id'] == ACP.PLANTA and f['object'] == '7' and f['check'] in ('FW-13', 'FW-14')]

    def test_cualquier_servicio(self):
        todo = [('FW-13', 'medium', 'Rule "Historiador-FQDN" ' + CUALQUIERA % 'IT', 'confirmed by config')]
        motivo, items = self.regla()
        self.assertEqual(items, todo)
        self.assertIn('evaluated from the PDF', motivo)
        self.assertNotIn('not evaluated', motivo)
        self.assertEqual(self.otras, [('no', 'not applicable')] * 2)
        self.assertEqual(self.regla(Users=['User:LAB/operador1'])[1], todo)   # quién, no qué servicio
        self.assertEqual(self.regla(Destination_Ports=['TCP (6)'])[1], todo)
        self.assertEqual(self.regla(Source_Ports=['TCP (6):1024-65535'])[1], todo)
        self.assertEqual(self.regla(Source_Ports=['UDP (17):53'])[1], [])
        self.assertEqual([x[:2] for x in self.regla('Historiador (disable)')[1]], [('FW-13', 'informational')])

    def test_no_evaluada_y_puertos(self):
        for campos in ({'Applications': ['SSH']}, {'URLs': ['www.example.com']}, {'Time_Range': ['TURNO']},
                       {'Application_Filters': ['Risk: High']}, {'Destination_Ports': ['PUERTO-QUE-FALTA']}):
            with self.subTest(campos=campos):
                motivo, items = self.regla(**campos)
                self.assertEqual(items, [])
                self.assertTrue(motivo.endswith('; ' + SIN_SERVICIO.split('; ')[1] % (1, 'rule')), motivo)
        self.assertEqual(self.regla(Applications=['SSH'], Destination_Ports=['TCP (6):22'])[1], [
            ('FW-13', 'medium', 'Rule "Historiador-FQDN" permits remote access port tcp/22 (ssh) from IT to OT.', 'confirmed by config')])
        self.assertEqual(self.regla(Destination_Ports=['TCP (6):23'])[1], [])   # FW-04
        self.assertEqual(self.regla(Source_Ports=['TCP (6):1024-65535', 'PUERTO-QUE-FALTA'])[1], [])

    def test_un_lado_any(self):
        """any (o vacío) en zona y red incluye todos los dominios, como en FTD; lo no resuelto se cuenta sin evaluar."""
        a_ot, todos = dict(Source_Zones=[], Source_Networks=[]), 'EXTERNAL/IT/THIRD-PARTY'
        rdp, texto = dict(Destination_Ports=['TCP (6):3389']), 'Rule "Historiador-FQDN" permits remote access port tcp/3389 (rdp) from %s to OT.'
        sale = ('FW-14', 'medium', 'Rule "Historiador-FQDN" permits tcp/%d from OT to EXTERNAL/THIRD-PARTY.')
        for campos, esperado in (
                (dict(a_ot, **rdp), [('FW-13', 'high', texto % todos)]),
                (dict(rdp, Source_Zones=['any'], Source_Networks=['any']), [('FW-13', 'high', texto % todos)]),
                (a_ot, [('FW-13', 'high', 'Rule "Historiador-FQDN" ' + CUALQUIERA % todos)]),
                (dict(a_ot, Destination_Ports=['TCP (6):443']), []),
                (dict(rdp, Source_Zones=[], Source_Networks=['10.10.0.0/16']), [('FW-13', 'medium', texto % 'IT')]),   # manda la red
                (dict(rdp, Source_Zones=[], Source_Networks=['10.20.40.0/24']), []),   # OT-DMZ
                (dict(Source_Zones=['OT_SCADA'], Destination_Zones=[], Destination_Networks=[], Destination_Ports=['TCP (6):443']),
                 [sale[:2] + (sale[2] % 443,)]),
                (dict(a_ot, Destination_Zones=[], Destination_Networks=[], **rdp),
                 [('FW-13', 'high', texto % todos), sale[:2] + (sale[2] % 3389,)])):
            with self.subTest(campos=campos):
                motivo, items = self.regla(**campos)
                self.assertEqual([x[:3] for x in items], esperado)
                self.assertNotIn('not evaluated', motivo + self.motivo14)
        for zonas, redes in (([], ['RED-QUE-FALTA']), ([], ['10.20.40.0/24', 'RED-QUE-FALTA']), (['GRUPO-VACIO'], [])):
            motivo, items = self.regla(Source_Zones=zonas, Source_Networks=redes, **rdp)
            self.assertEqual(items, [])
            self.assertTrue(motivo.endswith('; ' + SIN_SERVICIO.split('; ')[1] % (1, 'rule')), motivo)

    def test_salida(self):
        for app in ({}, {'Applications': ['HTTPS']}):   # FW-14 no depende del servicio
            _m, items = self.regla(Source_Zones=['OT_SCADA'], Destination_Zones=['OUTSIDE'], **app)
            texto = 'Rule "Historiador-FQDN" permits %s from OT to EXTERNAL.' % ('traffic' if app else 'any service')
            self.assertEqual([x[:3] for x in items], [('FW-14', 'medium', texto)])


COLUMNAS = ('First Packet', 'Last Packet', 'Action', 'Initiator IP', 'Responder IP', 'Destination Port / ICMP Code', 'Protocol',
            'Ingress Security Zone', 'Egress Security Zone', 'Access Control Rule', 'Device', 'Count')


def eventos(*filas):
    """CSV del FMC: (origen, destino, puerto, zona de entrada, zona de salida[, acción[, cuenta[, regla]]])."""
    out = io.StringIO()
    w = csv.writer(out, lineterminator='\n')
    w.writerow(COLUMNAS)
    for src, dst, port, sz, dz, *mas in filas:
        accion, cuenta, regla = (list(mas) + ['Allow', 1, 'r1'][len(mas):])
        proto = 'tcp (6)' if port != 53 else 'udp (17)'
        w.writerow(['2026-11-29 08:00:11', '2026-11-29 09:00:11', accion, src, dst, port, proto, sz, dz, regla, FTD, cuenta])
    return out.getvalue().splitlines()


class TestFlujos(_OT):

    def flujos(self, check, *filas, zonas=ZONAS, redes=()):
        run = self.correr({'ev.csv': eventos(*filas)}, zonas, redes)
        self.assertEqual(self.cobertura(run, FTD, check), SI)
        self.run_, self.items = run, self.hallazgos(run, FTD, check)
        return [(f['object'], f['severity'], f['description']) for f in self.items]

    def test_fl06_puertos(self):
        nombres = {22: 'ssh', 135: 'msrpc', 139: 'netbios-ssn', 445: 'smb', 3389: 'rdp', 5900: 'vnc', 5985: 'winrm',
                   5986: 'winrm-https'}
        filas = [('10.1.0.5', '10.2.0.10', p, 'INSIDE_IT', 'OT_NET') for p in sorted(nombres) + [23, 443, 502]]
        self.assertEqual(sorted(self.flujos('FL-06', *filas)), sorted(
            ('10.1.0.5 -> 10.2.0.10/%d' % p, 'medium', 'Permitted remote access flow tcp/%d (%s) from IT to OT: 1 connections '
             '(rule "r1").' % (p, n)) for p, n in nombres.items()))
        self.assertEqual([[f['object'][-3:] for f in self.hallazgos(self.run_, FTD, c)] for c in ('FL-02', 'FL-01')],
                         [['/23'], ['502']])

    def test_fl06_dominios(self):
        def uno(sz, dz, accion='Allow'):
            return [(s, d.split(' from ')[1].split(' to ')[0]) for _o, s, d in self.flujos(
                'FL-06', ('192.0.2.5', '192.0.2.9', 22, sz, dz, accion))]
        self.assertEqual([uno(z, 'OT_NET') for z in ('INSIDE_IT', 'outside', 'PROV')],
                         [[('medium', 'IT')], [('high', 'EXTERNAL')], [('high', 'THIRD-PARTY')]])
        self.assertEqual([uno(*x) for x in (('DMZ_OT', 'OT_NET'), ('INSIDE_IT', 'DMZ_OT'), ('AREA7', 'OT_NET'), ('OT_NET', 'OT_NET'),
                                            ('INSIDE_IT', 'OT_NET', 'Block'))], [[]] * 5)

    def test_fl07_agrupa_por_origen(self):
        """3 orígenes por 40 destinos: 3 filas."""
        filas = [('10.2.0.%d' % o, '203.0.113.%d' % d, 443, 'OT_NET', 'outside', 'Allow', 3) for o in (1, 2, 3) for d in range(1, 41)]
        self.assertEqual(self.flujos('FL-07', *filas), [
            ('10.2.0.%d' % o, 'medium', 'Permitted outbound flows from 10.2.0.%d (OT) to 40 destinations in EXTERNAL: tcp/443; '
             '120 connections.' % o) for o in (1, 2, 3)])

    def test_fl07_puertos_y_dominios(self):
        filas = [('10.2.0.1', '203.0.113.1', p, 'OT_NET', 'outside', 'Allow', 2) for p in [53] + list(range(8010, 8000, -1))] + [
            ('10.2.0.1', '10.4.0.9', 8001, 'OT_NET', 'PROV', 'Trust')]
        self.assertEqual(self.flujos('FL-07', *filas), [
            ('10.2.0.1', 'medium', 'Permitted outbound flows from 10.2.0.1 (OT) to 2 destinations in EXTERNAL/THIRD-PARTY: '
             + ', '.join('tcp/%d' % p for p in range(8001, 8009)) + ' and 3 more; 23 connections.')])
        self.assertIn(' to 1 destination in THIRD-PARTY: ', self.flujos('FL-07', filas[-1])[0][2])
        self.assertEqual(self.flujos('FL-07', *[('10.2.0.1', '203.0.113.1', 443, sz, dz, accion) for sz, dz, accion in (
            ('OT_NET', 'DMZ_OT', 'Allow'), ('OT_NET', 'INSIDE_IT', 'Allow'), ('OT_NET', 'AREA7', 'Allow'),
            ('DMZ_OT', 'outside', 'Allow'), ('OT_NET', 'outside', 'Block'))]), [])

    def test_dominio_inferido(self):
        filas = (('10.1.0.5', '10.2.0.10', 22, 'INSIDE_IT', 'OT_NET'), ('10.2.0.1', '203.0.113.1', 443, 'OT_NET', 'outside'))
        for zonas, redes, esperado in (((), (), ('domain INFERRED from the name', 'inferred')), (ZONAS, (), ('', 'confirmed by output')),
                                       (ZONAS[1:], (), None)):
            for check in ('FL-06', 'FL-07'):
                self.assertEqual(len(self.flujos(check, *filas, zonas=zonas, redes=redes)), 1)
                if esperado:
                    self.assertEqual((self.items[0]['domain_note'], self.items[0]['confidence']), esperado)
        sin_zona = [x[:3] + ('', '') for x in filas]
        self.flujos('FL-07', *sin_zona, zonas=(), redes=REDES)
        self.assertEqual([f['domain_note'] for f in self.items], [''])   # por la red, no por el nombre

    def test_dos_archivos_en_los_dos_ordenes(self):
        a = eventos(('10.2.0.1', '203.0.113.1', 443, 'OT_NET', 'outside'), ('10.1.0.5', '10.2.0.10', 22, 'INSIDE_IT', 'OT_NET'))
        b = eventos(('10.2.0.1', '203.0.113.2', 80, 'OT_NET', 'outside', 'Allow', 4),
                    ('10.2.0.1', '203.0.113.1', 443, 'OT_NET', 'outside', 'Allow', 5))
        salidas = []
        for x, y in ((a, b), (b, a)):
            run = self.correr({'a.csv': x, 'b.csv': y}, ZONAS)
            salidas.append([[(f['object'], f['description']) for f in self.hallazgos(run, FTD, c)] for c in ('FL-06', 'FL-07')])
        self.assertEqual(salidas[0], salidas[1])
        self.assertIn('to 2 destinations in EXTERNAL: tcp/80, tcp/443; 10 connections.', salidas[0][1][0][1])

    def test_no_evaluada(self):
        run = self.correr({'a.txt': config('IT_IN permit ip any any')}, ZONAS)
        self.assertEqual([self.cobertura(run, FW, c) for c in ('FL-06', 'FL-07')],
                         [('no', 'no FMC connection events for the device')] * 2)


if __name__ == '__main__':
    unittest.main()
