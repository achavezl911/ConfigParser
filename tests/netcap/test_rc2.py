# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (rc2): reglas abiertas sin puerto, acciones que no se conocen, condiciones que no se conocen y textos libres
del PDF del FMC. Solo muestras sintéticas."""

import io
import os
import shutil
import tempfile
import unittest
import zipfile
from unittest import mock

from tests.acp import test_fase2 as ACP
from tests.netcap.test_v180_dominios import _Mapas
from motor import acp_politica, fmc_acp, manejador_acp
from motor.netcap.politicas import acp as politicas_acp

ZONAS = ('*,outside,EXTERNAL', '*,inside,IT', '*,planta,OT', '*,dmz,OT-DMZ', '*,lab,MGMT')
REDES = ('10.10.0.0/16,IT', '10.20.0.0/16,OT', '192.0.2.0/24,OT-DMZ', '203.0.113.0/24,EXTERNAL')
IFACES = (('outside', '203.0.113.2'), ('inside', '10.10.0.1'), ('planta', '10.20.0.1'), ('dmz', '192.0.2.1'))
OT, IT = '10.20.8.0 255.255.255.0', '10.10.1.0 255.255.255.0'
SI = ('yes', 'evaluated')
SIN_RESOLVER = 'with a condition or object that could not be resolved'
SIN_ACCION = 'whose action is not recognized'
ABIERTAS = ' every port (ip, tcp or udp) between domains without a %s finding: %s (see the Segmentation and Policies sheets)'
UDP = 'permits any UDP service from %s to OT, including industrial ports.'


def abiertas(check, *reglas):
    return ('1 rule permits' if len(reglas) == 1 else '%d rules permit' % len(reglas)) + ABIERTAS % (check, ', '.join(reglas))


def parcial(por, *reglas):
    return 'partly evaluated: %d %s %s: %s' % (len(reglas), 'rule' if len(reglas) == 1 else 'rules', por, ', '.join(reglas))


# =============================================================================
# ASA Y FTD
# =============================================================================

FW = 'lab-fw-rc2'


def asa(*lineas, acl='FUERA', interfaz='outside', antes=()):
    out = ['%s# show running-config' % FW, ': Saved', ':', 'ASA Version 9.16(4)', '!', 'hostname ' + FW, '!']
    for i, (nombre, ip) in enumerate(IFACES):
        out += ['interface GigabitEthernet0/%d' % i, ' nameif ' + nombre, ' security-level 50',
                ' ip address %s 255.255.255.0' % ip, '!']
    out += list(antes) + ['access-list %s extended %s' % (acl, x) for x in lineas]
    return out + ['access-group %s in interface %s' % (acl, interfaz), ': end', '', FW + '# ']


def acl(*reglas):
    """show access-list de la política: (nombre, acción, protocolo y puerto); sin ellos, solo sus remark."""
    out = ['> show access-list']
    for i, (nombre, accion, dst) in enumerate(reglas):
        rid = 268434432 + i
        out += ['access-list CSM_FW_ACL_ line %d remark rule-id %d: ACCESS POLICY: ACP-Lab - Mandatory' % (3 * i + 1, rid),
                'access-list CSM_FW_ACL_ line %d remark rule-id %d: L7 RULE: %s' % (3 * i + 2, rid, nombre),
                'access-list CSM_FW_ACL_ line %d advanced %s %s rule-id %d (hitcnt=7) 0x0000b99%d ' % (3 * i + 3, accion, dst, rid, i)
                ][:3 if dst else 2]
    return out + ['', '> ']


HACIA_OT = 'ip ifc inside any ifc planta any'
RDP_OT = 'tcp ifc inside any ifc planta any eq 3389'


def regla(nombre, accion, src='inside', dst='planta', puertos='', registro='Disabled', campos=()):
    out = ['---------------[ Rule: %s ]---------------' % nombre, '    Action                : ' + accion,
           '    Source Zones          : ' + src, '    Destination Zones     : ' + dst]
    out += ['    Destination Ports     : ' + puertos] if puertos else []
    out += ['    %-22s: %s' % c for c in campos]
    return out + ['    Logging Configuration', '      DC                  : ' + registro, '      Beginning           : ' + registro,
                  '      End                 : ' + registro, '    Safe Search           : No', '    Rule Hits             : 7',
                  '    Variable Set          : Default-Set', '']


def ftd(*reglas, defecto='Block'):
    out = ['> show running-config', ': Saved', '', ': Hardware:   FPR-2110, 6588 MB RAM, CPU MIPS 1200 MHz, 1 CPU (6 cores)', ':',
           'NGFW Version 7.2.5 ', '!', 'hostname ' + FW]
    for i, (nombre, ip) in enumerate(IFACES):
        out += ['interface Ethernet1/%d' % (i + 1), ' nameif ' + nombre, ' ip address %s 255.255.255.0 ' % ip, '!']
    out += ['access-group CSM_FW_ACL_ global', ': end', '', '> show access-control-config', '', '===================[ ACP-Lab ]===================',
            'Default Action            : ' + defecto, 'Rule Hits                 : 5', '',
            '=====[ Rule Set: standard_category (Built-in) ]=====', '']
    for r in reglas:
        out += r
    return out + ['=======[ Rule Set: root_category (Built-in) ]=======', '', '> ']


RDP = 'RDP (protocol 6, port 3389)'


class _Rc2(_Mapas):

    def ver(self, archivo):
        self.run_ = self.correr({'a.txt': archivo}, ZONAS, REDES)
        return self.run_

    def items(self, *checks):
        return sorted((f['check'], f['object'], f['severity']) for f in self.run_.tables['finding_items'] if f['check'] in checks)

    def textos(self, check):
        return [f['description'] for f in self.hallazgos(self.run_, FW, check)]

    def cob(self, check):
        return self.cobertura(self.run_, FW, check)


class TestReglasAbiertas(_Rc2):
    """R12-2: ip, tcp o udp sin puerto."""

    def test_udp_hacia_ot(self):
        for acl, interfaz, origen, sev in (('FUERA', 'outside', 'EXTERNAL', 'high'), ('DENTRO', 'inside', 'IT', 'medium')):
            for linea in ('permit udp any ' + OT, 'permit udp any %s range 0 65535' % OT, 'permit udp any gt 1023 ' + OT):
                with self.subTest(interfaz=interfaz, linea=linea):
                    self.ver(asa(linea, acl=acl, interfaz=interfaz))
                    self.assertEqual(self.items('FW-13'), [('FW-13', acl + ' line 1', sev)])
                    self.assertEqual(self.textos('FW-13'), ['Rule "%s line 1" ' % acl + UDP % origen])
                    self.assertEqual(self.cob('FW-13'), SI)
                    for check in ('FW-01', 'FW-04', 'FW-10'):
                        self.assertEqual(self.cob(check), ('yes', 'evaluated; ' + abiertas(check, acl + ' line 1')))

    def test_udp_entero_con_un_puerto_de_tcp(self):
        """El puerto de acceso remoto que ya se nombraba sigue en el texto."""
        self.ver(asa('permit object-group MIXTO any ' + OT, antes=[
            'object-group service MIXTO', ' service-object udp', ' service-object tcp destination eq 3389']))
        self.assertEqual(self.textos('FW-13'), ['Rule "FUERA line 1" permits any UDP service and remote access port tcp/3389 '
                                                '(rdp) from EXTERNAL to OT, including industrial ports.'])

    def test_salida_por_udp(self):
        self.ver(asa('permit udp any any', acl='PLANTA', interfaz='planta'))
        self.assertEqual(self.textos('FW-14'), ['Rule "PLANTA line 1" permits any UDP service from OT to EXTERNAL.'])

    def test_hacia_otro_dominio(self):
        """Internet o DMZ hacia IT: ninguna verificación de puertos da hallazgo y la cobertura nombra la regla en las cuatro."""
        for interfaz, acl, dst in (('outside', 'FUERA', IT), ('dmz', 'DMZ', IT), ('dmz', 'DMZ', OT)):
            for proto in ('ip', 'tcp', 'udp'):
                with self.subTest(interfaz=interfaz, proto=proto, dst=dst):
                    self.ver(asa('permit %s any %s' % (proto, dst), acl=acl, interfaz=interfaz))
                    self.assertEqual(self.items('FW-01', 'FW-04', 'FW-10', 'FW-13'), [])
                    for check in ('FW-01', 'FW-04', 'FW-10', 'FW-13'):
                        self.assertEqual(self.cob(check), ('yes', 'evaluated; ' + abiertas(check, acl + ' line 1')))

    def test_no_se_nombran(self):
        """Con puertos, de IT hacia Internet, dentro del mismo dominio, un deny o una regla que ya da el hallazgo."""
        for linea, interfaz in (('permit tcp any %s eq 443' % IT, 'outside'), ('permit udp any %s eq 53' % IT, 'outside'),
                                ('permit icmp any ' + IT, 'outside'), ('permit ip any host 203.0.113.9', 'inside'),
                                ('permit ip any ' + IT, 'inside'), ('deny ip any ' + OT, 'outside'),
                                ('permit ip any any', 'outside')):
            with self.subTest(linea=linea, interfaz=interfaz):
                self.ver(asa(linea, interfaz=interfaz))
                self.assertEqual([self.cob(c) for c in ('FW-01', 'FW-04', 'FW-10', 'FW-13')], [SI] * 4)

    def test_varias_reglas(self):
        """Solo las que no dan ese hallazgo, y el motivo de lo que quedó en parte se conserva."""
        self.ver(asa('permit tcp any %s range 1 65535' % IT, 'permit ip any ' + IT, 'permit udp any ' + IT,
                     'permit object-group FALTA any ' + OT))
        self.assertEqual(self.items('FW-04'), [('FW-04', 'FUERA line 1', 'high')])
        self.assertEqual(self.cob('FW-04'), ('no', parcial(SIN_RESOLVER, 'FUERA line 4') + '; ' +
                                             abiertas('FW-04', 'FUERA line 2', 'FUERA line 3')))

    def test_configuracion_parcial(self):
        """No se sabe si la ACL está aplicada (D-12): la nota de las reglas abiertas no se pierde al quedar en parte."""
        lineas = asa('permit ip host 203.0.113.9 host 10.10.1.5')
        lineas[0] += ' | exclude access-group'
        self.ver([x for x in lineas if not x.startswith('access-group')])
        for check in ('FW-01', 'FW-04', 'FW-10', 'FW-13'):
            self.assertEqual(self.cob(check), ('no', 'partly evaluated: access-group not fully captured for FUERA; ' +
                                               abiertas(check, 'FUERA line 1')))


class TestAcciones(_Rc2):
    """R12-1: Fast-path es Trust; una acción que no se conoce se dice."""

    REGLAS = ('FW-05', 'FW-06', 'FW-09', 'FW-13', 'FW-14')

    def politica(self, accion, defecto='Block'):
        return ftd(regla('Todo-OT', accion, campos=[('Destination Networks', '10.20.8.0/24')]), regla('RDP-OT', accion, puertos=RDP),
                   regla('Sale-OT', accion, 'planta', 'outside', 'HTTPS (protocol 6, port 443)'), defecto=defecto)

    def test_fast_path_es_trust(self):
        salidas = []
        for accion in ('Trust', 'Fast-path', 'Fastpath', 'fast-path'):
            self.ver(self.politica(accion, accion))
            salidas.append((self.items(*self.REGLAS), [self.cob(c) for c in self.REGLAS + ('FW-01', 'FW-03', 'FW-04', 'FW-10')]))
            self.assertEqual(salidas[-1], salidas[0], accion)
        self.assertEqual(len(salidas[0][0]), 10)
        self.assertEqual([self.cob(c) for c in self.REGLAS], [SI] * 5)
        self.assertEqual(self.cob('FW-04'), ('yes', 'evaluated; ' + abiertas('FW-04', 'Todo-OT')))

    def test_accion_que_no_se_conoce(self):
        self.ver(self.politica('Desviar', 'Heredar'))
        self.assertEqual(self.items(*self.REGLAS), [])
        for check, reglas in (('FW-05', ('Todo-OT', 'RDP-OT', 'Sale-OT')), ('FW-06', ('Todo-OT', 'RDP-OT', 'Sale-OT')),
                              ('FW-13', ('Todo-OT', 'RDP-OT')), ('FW-14', ('Sale-OT',))):
            self.assertEqual(self.cob(check), ('no', parcial(SIN_ACCION, *reglas)), check)
        self.assertEqual(self.cob('FW-09'), ('no', 'the default action "Heredar" is not recognized'))

    def test_any_any_con_accion_que_no_se_conoce(self):
        self.ver(ftd(regla('Rara', 'Desviar', 'any', 'any')))
        for check in ('FW-01', 'FW-13'):
            self.assertEqual(self.cob(check), ('no', parcial(SIN_ACCION, 'Rara')), check)

    def test_dos_capturas_que_se_contradicen(self):
        """Gana la que deja pasar, también con Fast-path, aunque la otra captura traiga más reglas y en cualquier orden."""
        def captura(accion, mas):
            lineas = ftd(*[regla('RDP-OT', accion, puertos=RDP)] + [regla('Larga-%d' % i, 'Block', src='dmz') for i in range(mas)])
            return lineas[:next(i for i, x in enumerate(lineas) if 'Rule Set: root' in x)]
        for accion in ('Fast-path', 'Trust'):
            for a, b in (('a.txt', 'b.txt'), ('b.txt', 'a.txt')):
                self.run_ = self.correr({a: captura('Block', 4), b: captura(accion, 1)}, ZONAS, REDES)
                self.assertEqual([x[0] for x in self.items('FW-13')], ['FW-13'], (accion, a))

    def test_no_tapa_a_otra(self):
        """De una regla cuya acción no se conoce no se afirma que tape a la de abajo."""
        for accion, en_acl, tapa in (('Desviar', 'permit', False), ('Fast-path', 'trust', True), ('Allow', 'permit', True)):
            with self.subTest(accion=accion):
                self.ver(ftd(regla('Arriba', accion), regla('Abajo', 'Allow', puertos=RDP, registro='Enabled')) +
                         acl(('Arriba', en_acl, HACIA_OT), ('Abajo', 'permit', RDP_OT)))
                self.assertEqual(len(self.items('FW-03')), int(tapa))
                self.assertEqual(self.cob('FW-03'), SI if tapa else ('no', parcial(SIN_ACCION, 'Arriba')))

    def test_regla_que_solo_esta_en_la_politica(self):
        """De la ACL se vio solo el remark: sus ACE salen de show access-control-config y también son un permiso."""
        for accion, permite in (('Trust', True), ('Fast-path', True), ('Block', False)):
            self.ver(ftd(regla('Sola', accion)) + acl(('Sola', 'trust', '')))
            self.assertEqual([a.permit for v in self.run_.rule_views[FW] for a in v['aces']], [permite], accion)

    def test_las_que_bloquean_siguen_igual(self):
        for accion in ('Block', 'Block with reset', 'Interactive Block', 'Block (something)'):
            self.ver(self.politica(accion, accion))
            self.assertEqual(self.items(*self.REGLAS), [], accion)
            self.assertEqual([self.cob(c) for c in self.REGLAS + ('FW-01', 'FW-04', 'FW-10')], [SI] * 8, accion)


class TestCondicionesFTD(_Rc2):
    """R08-2 en la CLI: un campo que no se conoce no deja la regla como any."""

    def condicionada(self, *campos):
        """Las verificaciones que dan hallazgo."""
        self.ver(ftd(regla('Condicionada', 'Allow', 'any', 'any', campos=campos),
                     regla('Abajo', 'Allow', puertos=RDP, registro='Enabled')) +
                 acl(('Condicionada', 'permit', 'ip any any'), ('Abajo', 'permit', RDP_OT)))
        return [x[0] for x in self.items('FW-01', 'FW-03')]

    def test_sin_condicion(self):
        for campos in ((), (('Atributo-Nuevo', 'any'),), (('Atributo-Nuevo', 'No'),), (('Intrusion Policy', 'Balanced'),)):
            self.assertEqual(self.condicionada(*campos), ['FW-01', 'FW-03'], campos)

    def test_cliente_original(self):
        self.assertEqual(self.condicionada(('Original Client Networks', '10.10.5.0/24')), [])
        self.assertEqual(self.cob('FW-01'), ('no', parcial(SIN_RESOLVER, 'Condicionada')))
        # dice quién pasa, no qué servicio
        self.assertEqual((self.cob('FW-03'), self.cob('FW-13')), (SI, SI))
        self.assertIn(('FW-13', '268434432', 'high'), self.items('FW-13'))

    def test_campo_que_no_se_conoce(self):
        for campo in ('Atributo-Nuevo', 'Source Postura'):
            with self.subTest(campo=campo):
                self.assertEqual(self.condicionada((campo, 'Solo-Laptop-Autorizada')), [])
                self.assertEqual(self.cob('FW-01')[0], 'no')
                self.assertIn('Condicionada', self.cob('FW-01')[1])
        self.condicionada(('Atributo-Nuevo', 'Solo-Laptop-Autorizada'))
        self.assertEqual(self.cob('FW-03'), ('no', parcial(SIN_RESOLVER, 'Condicionada')))
        self.assertEqual(self.cob('FW-13')[0], 'no')


# =============================================================================
# EL PDF DEL FMC
# =============================================================================

class _Pdf(unittest.TestCase):
    """El reporte de muestra, con sus reglas y objetos cambiados antes de analizarlo."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='rc2_')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.n = 0

    def correr(self, reglas, objetos=(), defecto='Access Control: Block All Traffic', otras=(), cambia=None):
        """reglas: (nombre, {campo: [valores]}); objetos: (tipo, nombre, [valores])."""
        leer = fmc_acp.parse_report

        def parse_report(ruta):
            rep = leer(ruta)
            rep.rules[:] = []
            for i, (nombre, campos) in enumerate(reglas, 1):
                r = fmc_acp.Rule(i, nombre, 'Mandatory', '%d:%s' % (i, nombre), 5)
                r.fields.update(campos)
                rep.rules.append(r)
            rep.objects.extend(fmc_acp.ObjectRec(t, n, list(v), 6) for t, n, v in objetos)
            rep.config = [c[:4] + (defecto,) + c[5:] if c[3] == 'Default Action' else c for c in rep.config]
            if cambia:
                cambia(rep)
            return rep
        self.n += 1
        self.out = os.path.join(self.tmp, 'out%d' % self.n)
        with mock.patch.object(manejador_acp.fmc_acp, 'parse_report', parse_report):
            self.run_, self.code, self.consola = ACP._correr(ACP._v2('acp_planta_v2.pdf') + list(otras), self.out)
        return self.run_

    def items(self, *checks):
        return sorted((f['check'], f['object'], f['severity']) for f in self.run_.tables['finding_items'] if f['check'] in checks)

    def cob(self, check):
        return next((c['evaluated'], c['reason']) for c in self.run_.tables['checks_coverage']
                    if c['device_id'].startswith('acp-') and c['check'] == check)

    def donde(self, texto):
        """Archivos del paquete que lo traen."""
        def esta(data):
            if data[:2] == b'PK':
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    return any(esta(z.read(n)) for n in z.namelist())
            return texto.encode('utf-8') in data
        out = []
        for base, _d, archivos in os.walk(self.out):
            for n in archivos:
                with open(os.path.join(base, n), 'rb') as fh:
                    if esta(fh.read()):
                        out.append(n)
        return sorted(out)


def permiso(src='IT_USERS', dst='OT_SCADA', accion='Allow', **k):
    campos = {'Action': [accion], 'Source Zones': [src], 'Destination Zones': [dst], 'Destination Networks': ['10.20.30.0/24'],
              'Log at End of Connection': ['Enabled']}
    campos.update((f.replace('_', ' '), v) for f, v in k.items())
    return dict((f, v) for f, v in campos.items() if v != ['any'])


class TestPdf(_Pdf):

    def test_reglas_abiertas(self):
        """R08-3: UDP sin puerto da FW-13; las demás, en la cobertura."""
        self.correr([('Udp', permiso(Destination_Ports=['UDP (17)'])), ('Todo', permiso(
            'OUTSIDE', 'IT_USERS', Destination_Networks=['10.10.10.0/24']))])
        self.assertEqual(self.items('FW-13'), [('FW-13', '1', 'medium')])
        for check, reglas in (('FW-04', ('Udp', 'Todo')), ('FW-10', ('Udp', 'Todo')), ('FW-13', ('Todo',))):
            cob = self.cob(check)
            self.assertEqual(cob[0], 'yes')
            self.assertTrue(cob[1].endswith('; ' + abiertas(check, *reglas)), cob)

    def test_accion_por_defecto(self):
        """R08-4: heredada no es un bloqueo."""
        for defecto, evaluada, n in (('Inherit from base policy', 'no', 0), ('Access Control: Block All Traffic', 'yes', 0),
                                     ('Block', 'yes', 0), ('Access Control: Trust All Traffic', 'yes', 1), ('Fast-path', 'yes', 1),
                                     ('Intrusion Prevention: Balanced', 'yes', 1)):
            with self.subTest(defecto=defecto):
                self.correr([('Una', permiso())], defecto=defecto)
                self.assertEqual((self.cob('FW-09')[0], len(self.items('FW-09'))), (evaluada, n))
        self.correr([('Una', permiso())], defecto='Inherit from base policy')
        self.assertEqual(self.cob('FW-09')[1], 'the default action "Inherit from base policy" is not recognized')

    def test_accion_de_la_regla(self):
        self.correr([('Una', permiso(accion='Fast-path'))])
        self.assertEqual(self.items('FW-06', 'FW-13'), [('FW-06', '1', 'medium'), ('FW-13', '1', 'medium')])
        self.correr([('Una', permiso(accion='Desviar', Log_at_End_of_Connection=['any']))])
        self.assertEqual(self.items('FW-05', 'FW-06', 'FW-13'), [])
        for check in ('FW-03', 'FW-05', 'FW-06', 'FW-13'):
            self.assertEqual(self.cob(check)[0], 'no', check)
            self.assertTrue(self.cob(check)[1].startswith(parcial(SIN_ACCION, 'Una')), self.cob(check))

    def test_condiciones(self):
        """R08-2: con una condición que no se conoce la regla no es any ni tapa a la de abajo."""
        abajo = ('Abajo', permiso(Destination_Ports=['TCP (6):502']))
        for campo, valor, limpia in (('Safe Search', 'Enabled', True), ('Nuevo Atributo', 'any', True), ('Log Destino', 'x', True),
                                     ('Original Client Networks', '10.10.5.0/24', False), ('Nuevo Atributo', 'Solo-OT', False),
                                     ('Source Postura', 'Laptop', False)):
            with self.subTest(campo=campo, valor=valor):
                self.correr([('Ancha', dict(permiso(Source_Zones=['any'], Destination_Zones=['any'],
                                                    Destination_Networks=['any']), **{campo: [valor]})), abajo])
                self.assertEqual([x[:2] for x in self.items('FW-01', 'FW-03')], [('FW-01', '1'), ('FW-03', '2')] if limpia else [])
                self.assertEqual(self.cob('FW-01')[0], 'yes' if limpia else 'no')
                if campo in ('Nuevo Atributo', 'Source Postura'):
                    self.assertEqual(self.cob('FW-03')[0], 'yes' if limpia else 'no')
                if not limpia:
                    self.assertIn('Ancha', self.cob('FW-01')[1])


CLAVE, OTRA, TERCERA = 'Zx9Verano!71', 'Kq4Invierno!83', 'Wm7-Otono-55'
DE_URL, DE_CAMPO, DE_AVISO = 'Qp5-Primavera-19', 'Jt8-Marzo-27', 'Lb3-Abril-46'


class TestTextosLibres(_Pdf):
    """R08-1: descripciones, comentarios y nombres pasan por el lector de textos libres de las capturas."""

    def test_comentario(self):
        for texto in ('Alta temporal, password %s', 'usuario: respaldo password: %s', 'community %s para el monitoreo',
                      'ver https://admin:%s@10.10.1.5/panel', 'primera linea\npassword %s\nultima linea', 'la password\n%s'):
            with self.subTest(texto=texto):
                self.correr([('Una', permiso(Comments=(texto % CLAVE).split('\n')))])
                self.assertEqual(self.code, 0, self.consola)
                self.assertEqual(self.donde(CLAVE), [])

    def test_descripcion_de_la_politica_y_objetos(self):
        def cambia(rep):
            rep.policy['Description'] = 'Alta de planta, password ' + CLAVE
            rep.config.append(('Policy Settings', 'General', '', 'Description', 'community ' + TERCERA, 7))
            rep.config.append(('Policy Settings', 'General', '', 'Password hint', DE_CAMPO, 7))
            rep.issue('ADVERTENCIA', fmc_acp.CHECK_UNASSIGNED, 'Text without a table: password ' + DE_AVISO, 7)
        self.correr([('Una', permiso(Destination_Networks=['srv-password ' + OTRA], URLs=['Portal']))],
                    [('Network', 'srv-password ' + OTRA, ['10.20.30.9']),
                     ('URL', 'Portal', ['https://admin:%s@10.10.1.5/panel' % DE_URL])], cambia=cambia)
        for clave in (CLAVE, OTRA, TERCERA, DE_URL, DE_CAMPO, DE_AVISO):
            self.assertEqual(self.donde(clave), [], clave)
        # la regla sigue unida a su objeto, aunque los dos nombres cambiaron
        red = [v['acp']['redes_destino'] for vistas in self.run_.rule_views.values() for v in vistas if v['name'] == 'Una'][0]
        self.assertEqual(([str(x) for x in red.elementos], red.unknown), (['10.20.30.9/32'], []))

    def test_clave_de_una_palabra(self):
        """El valor de un objeto, con y sin atributos, y un campo que no se conoce se leen como un texto; un miembro, por su nombre."""
        palabras = ('relampago', 'cascada', 'tortuga', 'aguacate', 'orquidea', 'pelicano', 'rinoceronte', 'mandarina', 'durazno')
        valores = ('Password: %s', 'Key: %s', 'Shared Secret: %s', 'Community: %s', 'username admin password %s privilege 15',
                   'snmp-server community %s RO', 'enable password %s', 'Community String: %s')

        def cambia(rep):
            o = fmc_acp.ObjectRec('SNMP', 'Sonda', ['Community String: ' + CLAVE, 'Community: ' + OTRA], 6)
            o.attrs = [('Community String', CLAVE), ('Community', OTRA)]
            rep.objects.append(o)
        self.correr([('Una', permiso(Destination_Networks=['Grupo'], Campo_Raro=['password durazno']))],
                    [('Network', 'Objeto-%d' % i, [v % p]) for i, (v, p) in enumerate(zip(valores, palabras))] +
                    [('Network', 'password del SCADA', ['10.20.30.9']), ('Object Groups', 'Grupo', ['password del SCADA']),
                     ('URL', 'Portal', ['https://portal.example.com/password/reset'])], cambia=cambia)
        for clave in palabras + (CLAVE, OTRA):
            self.assertEqual(self.donde(clave), [], clave)
        self.assertTrue(self.donde('https://portal.example.com/password/reset'))
        red = [v['acp']['redes_destino'] for vistas in self.run_.rule_views.values() for v in vistas if v['name'] == 'Una'][0]
        self.assertEqual(([str(x) for x in red.elementos], red.unknown), (['10.20.30.9/32'], []))
        self.assertEqual(manejador_acp.tapar_con_lector(' description Community String: mandarina hacia CORE')[0],
                         ' description Community String: <REDACTED:candidate> hacia CORE')

    def test_tambien_en_el_resto_del_paquete(self):
        """La clave del comentario, suelta en otro archivo de la misma corrida, tampoco sale."""
        otro = os.path.join(self.tmp, 'sw.txt')
        with open(otro, 'w', encoding='utf-8') as fh:
            fh.write('lab-sw-9# show running-config\nversion 15.2\nhostname lab-sw-9\n!\ninterface Vlan10\n description enlace %s\n!\nend\n' % CLAVE)
        self.correr([('Una', permiso(Comments=['password ' + CLAVE]))], otras=[otro])
        self.assertEqual(self.donde(CLAVE), [])
        self.assertEqual(self.code, 0, self.consola)

    def test_lo_que_no_es_clave_no_cambia(self):
        textos = ('Alta por folio 4021', 'Password-Reset-Portal', 'acceso de la clave Bancaria al SRV-KEY-01', 'Revisar con Redes')
        self.correr([('Portal-Password-Reset', permiso(Comments=list(textos)))],
                    [('Network', 'SRV-KEY-01', ['10.20.8.9']), ('URL', 'Portal', ['https://portal.example.com/password/reset'])])
        libro = self.donde('Alta por folio 4021')
        self.assertTrue(libro)
        for x in ('Portal-Password-Reset', 'SRV-KEY-01', 'https://portal.example.com/password/reset', 'Revisar con Redes'):
            self.assertIn('acp_planta_v2.xlsx', self.donde(x), x)


class TestConversion(unittest.TestCase):

    def test_condicion_que_no_se_conoce(self):
        r = fmc_acp.Rule(1, 'Una', 'Mandatory', '1:Una', 5)
        r.fields.update({'Action': ['Allow'], 'Source Zones': ['any'], 'Log at Beginning of Connection': ['Enabled'],
                         'Send Events to': ['FMC'], 'Comments': ['x'], 'Nuevo': ['x'], 'Vacio': [''], 'Source Postura': ['y'],
                         'Original Client Networks': ['10.0.0.0/8']})
        self.assertEqual(acp_politica._capa7(r.fields), ['Original Client Networks', 'Nuevo', 'Source Postura'])
        self.assertEqual(acp_politica._desconocidos(r.fields), ['Nuevo', 'Source Postura'])
        self.assertTrue(politicas_acp.acp_unknown_service({'desconocidos': ['Nuevo']}))
        self.assertFalse(politicas_acp.acp_unknown_service({'desconocidos': ['Source Postura']}))

    def test_tipo_de_accion(self):
        for accion, tipo in (('Fast-path', 'permit'), ('Fastpath', 'permit'), ('Trust', 'permit'), ('Allow', 'permit'),
                             ('Block', 'deny'), ('Monitor', 'monitor')):
            self.assertEqual(acp_politica.tipo_accion(accion), tipo, accion)
        self.assertNotIn(acp_politica.tipo_accion('Desviar'), ('permit', 'deny', 'monitor'))


if __name__ == '__main__':
    unittest.main()
