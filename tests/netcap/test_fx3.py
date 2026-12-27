# -*- coding: utf-8 -*-
"""ConfigParser 1.8.0 (fx3): prefiltro Analyze, la acción por defecto en la ACL y los campos que no limitan una regla de FTD. Solo
muestras sintéticas."""

import types
import unittest
from unittest import mock

from motor.netcap import piezas
from motor.netcap.politicas import acp
from tests.netcap import test_rc2 as R
from tests.netcap.test_rc2 import FW, HACIA_OT, RDP, RDP_OT, SI, SIN_RESOLVER, parcial, permiso, regla

TODO = 'ip any any'
SISTEMA = 'DEFAULT ACTION RULE'
PREFILTRO, OBLIGATORIA, DEFECTO = 'PREFILTER POLICY: Pre-Lab', 'ACCESS POLICY: ACP-Lab - Mandatory', 'ACCESS POLICY: ACP-Lab - Default'
VERSION = ['> show version', '-------------------[ %s ]--------------------' % FW,
           'Model                     : Cisco Firepower 1120 Threat Defense (78) Version 7.2.5 (Build 208)',
           'UUID                      : 11111111-2222-3333-4444-555555555555', '-' * 52, '> show nameif',
           'Interface                Name                     Security']
VERSION += ['Ethernet1/%d              %-24s 0' % (i + 1, n) for i, (n, _ip) in enumerate(R.IFACES)]


def lineas(reglas, conf=False):
    """Las de la ACL; reglas: (sección, nombre, acción, tráfico)."""
    out = []
    for i, (seccion, nombre, accion, trafico) in enumerate(reglas):
        rid = 268434432 + i
        out += ['remark rule-id %d: %s' % (rid, seccion), 'remark rule-id %d: %s%s' % (
            rid, 'RULE: ' if seccion == PREFILTRO else 'L7 RULE: ', nombre)]
        out += ['advanced %s %s rule-id %d%s' % (accion, trafico, rid, '' if conf else ' (hitcnt=7) 0x0000b99%d ' % i)] if accion else []
    return ['access-list CSM_FW_ACL_ %s%s' % ('' if conf else 'line %d ' % n, x) for n, x in enumerate(out, 1)]


def lista(*reglas):
    return ['> show access-list', 'access-list CSM_FW_ACL_; %d elements; name hash: 0x4a69e3f3' % sum(bool(r[2]) for r in reglas)] + \
        lineas(reglas) + ['> ']


def config(*reglas):
    out = R.ftd()
    out[out.index('access-group CSM_FW_ACL_ global'):] = lineas(reglas, True) + ['access-group CSM_FW_ACL_ global', ': end', '', '> ']
    return out


NIEGA = (DEFECTO, SISTEMA, 'deny', TODO)
PERMITE = (DEFECTO, SISTEMA, 'permit', TODO)


class TestPrefiltroAnalyze(R._Rc2):
    ABIERTAS = ('FW-01', 'FW-04', 'FW-05', 'FW-06', 'FW-10', 'FW-13', 'FW-14')

    def test_no_es_un_permiso(self):
        for trafico in (TODO, HACIA_OT, RDP_OT, 'tcp any ifc planta any eq 502', 'ip ifc planta any ifc outside any'):
            for forma in (lista, config):
                for politica in ([], R.ftd(regla('Sana', 'Block'))):
                    self.ver(VERSION + forma((PREFILTRO, 'Pre', 'permit', trafico), NIEGA) + politica)
                    self.assertEqual(self.items(*self.ABIERTAS), [], (trafico, forma))
                    for check in ('FW-01', 'FW-04', 'FW-10', 'FW-13', 'FW-14'):
                        self.assertEqual(self.cob(check), SI, (check, trafico))
                    self.assertNotIn('Allow', [r['action'] for r in self.run_.tables['segmentation_matrix']])
        self.assertIn('Pre', [r['rule_name'] for r in self.run_.tables['policy_rules']])

    def test_las_que_deciden_no_cambian(self):
        for seccion, accion in ((PREFILTRO, 'trust'), (OBLIGATORIA, 'permit'), (OBLIGATORIA, 'trust')):
            self.ver(VERSION + lista((seccion, 'Pre', accion, TODO), NIEGA))
            self.assertEqual(self.items('FW-01'), [('FW-01', '268434432', 'critical')], (seccion, accion))
            self.ver(VERSION + lista((seccion, 'Pre', accion, RDP_OT), NIEGA))
            self.assertEqual(self.items('FW-13'), [('FW-13', '268434432', 'medium')], (seccion, accion))

    def test_tapada_en_el_prefiltro(self):
        for arriba, tipo in (('deny', 'conflicting'), ('trust', 'conflicting'), ('permit', 'redundant')):
            self.ver(VERSION + lista((PREFILTRO, 'Una', arriba, TODO), (PREFILTRO, 'Dos', 'permit', RDP_OT), NIEGA))
            self.assertEqual(self.textos('FW-03'), ['Rule "Dos" shadowed (%s) by: 268434432.' % tipo])


class TestAccionPorDefecto(R._Rc2):
    SANA = (OBLIGATORIA, 'Sana', 'permit', 'tcp ifc inside any ifc outside any eq https')

    def fw09(self, *archivo):
        self.ver(VERSION + [x for parte in archivo for x in parte])
        return self.textos('FW-09'), self.cob('FW-09')

    def test_de_la_acl(self):
        solo_config = lambda *reglas: [x for x in config(*reglas) if not x.startswith('Default Action')]   # noqa: E731
        for forma in (lista, solo_config):
            for accion in ('permit', 'trust'):
                self.assertEqual(self.fw09(forma(self.SANA, (DEFECTO, SISTEMA, accion, TODO))),
                                 (['Default action of policy "ACP-Lab": %s.' % accion], SI), forma)
            self.assertEqual(self.items('FW-01', 'FW-09'), [('FW-09', 'default action', 'critical')])
            self.assertEqual(self.fw09(forma(self.SANA, NIEGA)), ([], SI))

    def test_manda_show_access_control_config(self):
        self.assertEqual(self.fw09(lista(self.SANA, PERMITE), R.ftd(defecto='Intrusion Prevention: Balanced')),
                         (['Default action of policy "ACP-Lab": Intrusion Prevention: Balanced.'], SI))
        self.assertEqual(self.fw09(lista(self.SANA, NIEGA), R.ftd(defecto='Heredar')), ([], SI))   # la ACL sí dice qué hace

    def test_no_se_confunde_con_una_regla(self):
        nada = ([], ('no', 'no default action captured'))
        for r in ((OBLIGATORIA, SISTEMA, 'permit', TODO), (DEFECTO, 'Default Action Rule', 'permit', TODO),
                  (DEFECTO, SISTEMA, 'permit', HACIA_OT), (DEFECTO, SISTEMA, 'permit', 'tcp any any eq https'),
                  (PREFILTRO, SISTEMA, 'trust', TODO), (PREFILTRO, 'DEFAULT TUNNEL ACTION RULE', 'permit', 'gre any any'),
                  (DEFECTO, SISTEMA, '', '')):
            self.assertEqual(self.fw09(lista(self.SANA, r)), nada, r)
        self.assertEqual(self.fw09(lista(PERMITE, self.SANA)), nada)   # hay otra después: no es la última de la política
        # una del usuario con ese nombre y, al final, la del sistema
        self.assertEqual(self.fw09(lista((DEFECTO, SISTEMA, 'permit', TODO), NIEGA)), ([], SI))
        self.assertEqual(self.items('FW-01'), [('FW-01', '268434432', 'critical')])


class TestCamposQueNoLimitan(R._Rc2):
    # 'Safe Search', 'Rule Hits' y 'Variable Set' ya los trae toda regla de la muestra
    LLANOS = (('Syslog', 'Enabled'), ('Syslog Server', 'Central'), ('SNMP', 'Enabled'), ('Files', 'Malware-Lab'),
              ('ISE Metadata', 'N/A'), ('ISE Metadata', ''), ('Comments', 'pedida por planta'),
              ('Description', 'temporal'), ('Rule ID', '7'), ('Log Files', 'Yes'), ('Send Events to', 'FMC'), ('VLAN Tags', 'Disabled'))
    LIMITAN = (('Atributo-Nuevo', 'Laptop'), ('ISE Metadata', 'Planta (10)'), ('VLAN Tags', '20'), ('Logged Users', 'ana'))

    def test_ftd(self):
        for campos, limpia in [([c], True) for c in self.LLANOS] + [(self.LLANOS[:3], True)] + [([c], False) for c in self.LIMITAN]:
            for con_acl in (R.acl(('Ancha', 'permit', TODO)), []):
                with self.subTest(campos=campos, acl=bool(con_acl)):
                    self.ver(R.ftd(regla('Ancha', 'Allow', 'any', 'any', campos=campos),
                                   regla('Abajo', 'Allow', puertos=RDP, registro='Enabled')) + con_acl)
                    self.assertEqual([x[0] for x in self.items('FW-01')], ['FW-01'] * limpia)
                    self.assertEqual(self.cob('FW-01'), SI if limpia else ('no', parcial(SIN_RESOLVER, 'Ancha')))


class TestPdf(R._Pdf):

    def test_campos(self):
        for campo, valor, limpia in (('Syslog', 'Enabled', True), ('SNMP', 'Enabled', True), ('Files', 'Malware-Lab', True),
                                     ('Rule Hits', '7', True), ('Description', 'temporal', True), ('Source Zone', 'Z-1', False),
                                     ('Source ISE Metadata', 'Planta', False)):
            with self.subTest(campo=campo):
                self.correr([('Ancha', dict(permiso(Source_Zones=['any'], Destination_Zones=['any'],
                                                    Destination_Networks=['any']), **{campo: [valor]}))])
                self.assertEqual((len(self.items('FW-01')), self.cob('FW-01')[0]), (1, 'yes') if limpia else (0, 'no'))

    def test_tapada_con_accion_desconocida(self):
        """No se sabe si contradice a la que la tapa: no se dice «conflicting»."""
        ancha = permiso(Source_Zones=['any'], Destination_Zones=['any'], Destination_Networks=['any'])
        for accion, tipo in (('Desviar', 'action not recognized'), ('Block', 'conflicting'), ('Allow', 'redundant')):
            self.correr([('Ancha', ancha), ('Abajo', permiso(accion=accion))])
            self.assertEqual([f['description'] for f in self.run_.tables['finding_items'] if f['check'] == 'FW-03'],
                             ['Rule "Abajo" shadowed (%s) by: 1 "Ancha".' % tipo])


class TestPiezas(unittest.TestCase):

    def test_acciones_que_permiten(self):
        """Entre dos capturas cortadas que se contradicen queda la que permite, la escriba como la escriba."""
        for accion, permite in (('Allow', True), ('Fast path', True), ('Fast-path', True), ('Permit', True), ('Block', False), ('', False)):
            self.assertEqual(piezas._permite({'fields': {'action': [accion]}}), permite, accion)
        self.assertFalse(piezas._permite({'fields': {}}))


class TestDosPdfDeLaMismaFecha(unittest.TestCase):

    def aviso(self, uno, otro, base):
        info = [types.SimpleNamespace(name=n, devices=set()) for n in ('a.pdf', 'b.pdf')]
        cargas = [{'politica': 'P', 'dominio': '', 'clave_version': (f, i.name), 'base_version': base, 'archivo': i.name}
                  for f, i in zip((uno, otro), info)]
        lector, dichos = types.SimpleNamespace(politicas=lambda pol: pol), []
        run = types.SimpleNamespace(external=[{'handler': lector, 'carga': p, 'info': i} for p, i in zip(cargas, info)], registry={})
        with mock.patch.object(acp, '_acp_note', lambda i, t: dichos.append(t)), mock.patch.object(acp, '_acp_cli_device', lambda *a: 'fw'):
            acp.register_acp_policies(run)
        return dichos[0]

    def test_dice_por_que(self):
        antes = 'policy not evaluated: replaced by b.pdf (%s)'
        self.assertEqual(self.aviso((2026, 1, 1), (2026, 1, 1), 'PDF creation date'),
                         antes % 'same PDF creation date; the last file name is used')
        self.assertEqual(self.aviso((2026, 1, 1), (2026, 1, 2), 'Last Modified'), antes % 'newer according to Last Modified')
        self.assertEqual(self.aviso((), (), 'file name'), antes % 'newer according to file name')


if __name__ == '__main__':
    unittest.main()
