# -*- coding: utf-8 -*-
"""VLAN y puertos espejo: L2-01, L2-02 y L2-03"""

import re

from .. import fuentes
from ..constantes import CONF_CONFIG, CONF_INFERRED, CONF_OUTPUT
from ..parsers.comunes import expand_vlan_list
from ..util import _unique
from .ayudas import MOTIVOS_SPAN, MOTIVO_SIN_SPAN


# 1.8.0 (R-11): con menos tráfico en los orígenes, L2-03 no compara
MIRROR_MIN_BPS = 1000000
_VLAN_PEDIDA_RE = re.compile(r'\svlan\s+(?:id|name)\s', re.I)   # solo lista las VLAN que se pidieron


class Capa2(object):
    """Métodos de CheckEngine: VLAN y puertos espejo: L2-01, L2-02 y L2-03."""

    # --- RT-01 / RT-02 ---
    def _l201(self, dev):
        """L2-01 (C-13): VLAN referenciada en un puerto (acceso o troncal) que no existe en la base de VLAN."""
        did = dev.device_id
        base_sources = bool(dev.cfg.get('vlans_rancid') or dev.cfg.get('vlans_cfg') or
                            any('show_vlan' in (v.get('data_source') or '') for v in dev.vlans))
        if not base_sources or not dev.config_blocks:
            self.cover(did, 'L2-01', False, 'no VLAN database (RANCID !VLAN:, vlan N or show vlan) and configuration')
            return
        why = self._vlans_a_medias(dev)
        if why:
            self.cover(did, 'L2-01', False, why)
            return
        why = '' if dev.cfg.get('vlans_rancid') or dev.cfg.get('vlans_cfg') else fuentes.sin_prueba(dev, 'vlans')
        self.cover(did, 'L2-01', not why, why or 'evaluated')
        if why:
            return   # la VLAN que no se ve puede estar en lo que falta
        base = set(str(v['vlan']) for v in dev.vlans) | {'1', '1002', '1003', '1004', '1005'}
        for rec in dev.ifaces.values():
            mode = rec.get('switchport_mode')
            trunk = mode == 'trunk' or rec.get('vlan') == 'trunk' or (bool(rec.get('trunk_allowed')) and mode != 'access')
            acc = rec.get('access_vlan')
            if acc and not trunk and acc not in base:
                self.add('L2-01', 'medium', did, rec['interface'], 'Port %s in access mode on VLAN %s, which does not '
                         'exist in the VLAN database: the port does not forward.' % (rec['interface'], acc),
                         rec.get('vlan_ref') or (rec['refs'] or [''])[0], conf=CONF_CONFIG)
            voice = rec.get('voice_vlan')
            if voice and not trunk and voice not in base:   # 1.8.0 (D-129)
                self.add('L2-01', 'medium', did, rec['interface'], 'Port %s uses voice VLAN %s, which does not exist in the '
                         'VLAN database.' % (rec['interface'], voice),
                         rec.get('voice_vlan_ref') or (rec['refs'] or [''])[0], conf=CONF_CONFIG)
            ta = rec.get('trunk_allowed') if mode != 'access' else None   # sobrante en un puerto de acceso
            if ta and ta not in ('all', 'none', 'except', 'remove'):
                allowed = expand_vlan_list(ta)
                if len(allowed) > 100:
                    continue  # rango amplio (equivale a 'todas'): no se evalúa VLAN por VLAN
                miss = [v for v in allowed if v not in base]
                if miss:
                    self.add('L2-01', 'low', did, rec['interface'], 'Trunk %s allows VLAN(s) %s, which do not '
                             'exist in the VLAN database.' % (rec['interface'], ', '.join(miss)),
                             rec.get('trunk_ref') or (rec['refs'] or [''])[0], conf=CONF_CONFIG)

    @staticmethod
    def _vlans_a_medias(dev):
        """1.8.0 (D-130): el motivo si de las VLAN solo se vio una parte y no hay otra lista: las de la configuración, un show vlan sin
        número o la de RANCID. 'vlans_parcial': una línea de RANCID que no se entendió."""
        cmds = [c for c in dev.commands if c.get('parser') == 'parse_vlan_brief' and not c.get('superseded') and
                c['status'] not in fuentes.SIN_CONTENIDO]   # uno rechazado o vacío no es otra lista
        pedidas = [c for c in cmds if _VLAN_PEDIDA_RE.search(c['command'] + ' ')]
        if dev.cfg.get('vlans_cfg') or len(cmds) > len(pedidas) or not (pedidas or 'vlans_parcial' in dev.flags):
            return ''
        if pedidas:
            return '' if dev.cfg.get('vlans_rancid') and 'vlans_parcial' not in dev.flags else \
                fuentes.PARTE + '%s lists only the VLANs that were asked for' % fuentes.sin_filtro(pedidas[0])[:60]
        return fuentes.PARTE + 'some VLANs of the RANCID list could not be read'

    def _l202_l203(self, dev):
        """1.8.0 (R-11). L2-02: un puerto de origen de una sesión SPAN no está en la salida de interfaces o está caído.
        L2-03: el destino envía menos de la mitad de la suma de sus orígenes. Los datos, de analisis.mirror_sessions."""
        did = dev.device_id
        sessions = dev.facts.get('mirror_sessions')
        if not sessions:   # [] es que no hay sesiones: evaluada y sin hallazgo
            why = 'evaluated' if sessions is not None else MOTIVO_SIN_SPAN if 'mirror_sessions' in dev.facts else \
                MOTIVOS_SPAN['platform']
            self.cover(did, 'L2-02', sessions is not None, why)
            self.cover(did, 'L2-03', sessions is not None, why)
            return
        for check, one in (('L2-02', self._mirror_sources), ('L2-03', self._mirror_traffic)):
            said = [one(did, s) if not s['why'] else s['why'] for s in sessions]   # 'found', '' (sin hallazgo) o el motivo
            doubts = set(said) - {'found', '', 'sources', 'scope'}
            ok = 'found' in said or '' in said and not doubts   # las que no aplican no cuentan si hay otra evaluada
            self.cover(did, check, ok, 'evaluated' if ok else '; '.join(sorted(MOTIVOS_SPAN[w] for w in doubts or set(said))))

    def _mirror_sources(self, did, s):
        ports = s['ports']
        if 'vlan' in s['source_kinds'] or not ports:
            return 'sources'
        if not s['interfaces']:
            return 'interfaces'
        missing = [p for p in ports if p['state'] == 'missing']
        down = sorted((p for p in ports if p['state'] == 'down'), key=lambda p: not p['twin'])
        unknown = len(ports) - len(missing) - len(down) - sum(1 for p in ports if p['state'] == 'up')
        if not missing and not down:
            return ('captures' if any(p['state'] is None for p in ports) else 'port') if unknown else ''
        none_up = len(missing) + len(down) == len(ports) and s['source_kinds'] == {'interface'}
        room, parts, refs = 8, [], [s['ref']]   # 8 puertos como máximo en el texto, con los de la misma posición
        for group, label in ((missing, 'not in the interface output'), (down, 'down')):
            names = []
            for p in group:
                room -= 2 if p['twin'] else 1
                if room < 0:
                    names.append('...')
                    break
                names.append(p['name'] + (' [%s, in the same position, is up]' % p['twin'] if p['twin'] else ''))
                refs.append(p['ref'])
            if group:
                parts.append('%d %s (%s)' % (len(group), label, ', '.join(names)))
        if unknown:
            parts.append('%d not evaluated' % unknown)
        severe = missing or none_up or any(p['twin'] for p in down)
        self.add('L2-02', 'medium' if severe else 'low', did, 'monitor session %s' % s['session'],
                 'Mirror session %s has %d source port%s: %s%s.' % (
                     s['session'], len(ports), '' if len(ports) == 1 else 's', ', '.join(parts),
                     '; none of its sources is up' if none_up else ''),
                 ';'.join(_unique(refs)), conf=CONF_OUTPUT)
        return 'found'

    def _mirror_traffic(self, did, s):
        if s['kinds'] != {'local'} or s['filter'] or s['source_kinds'] != {'interface'}:
            return 'scope'
        found = False
        for r in s['rates']:
            if r and r['total'] > MIRROR_MIN_BPS and 2 * r['out'] < r['total']:
                found = True
                self.add('L2-03', 'informational', did, 'monitor session %s destination %s' % (s['session'], r['dest']),
                         'Destination %s of mirror session %s sends %d bps, less than half of the %d bps that its sources '
                         'add up to in the mirrored directions (averages over %s s). A destination slower than its sources '
                         'also explains it.' % (r['dest'], s['session'], r['out'], r['total'], r['interval']),
                         '%s;%s' % (s['ref'], r['ref']), conf=CONF_INFERRED)
        return 'found' if found else '' if s['rates'] and all(s['rates']) else 'rates'
