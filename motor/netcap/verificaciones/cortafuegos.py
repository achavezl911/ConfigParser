# -*- coding: utf-8 -*-
"""Reglas del cortafuegos: FW-01 a FW-06, FW-09 y FW-10"""

import re

from .. import fuentes
from ..constantes import (CONF_CONFIG, CONF_INFERRED, CONF_OUTPUT, EXTERNAL_LIKE, FIREWALL_PLATFORMS,
                          INDUSTRIAL_PORTS, INSECURE_HTTP, INSECURE_HTTP_TARGET_DOMAINS, INSECURE_PORTS,
                          UNKNOWN_DOMAIN)
from ..politicas.acp import ACP_PLATFORM, acp_check_reason, acp_ref, compute_shadowing
from ..politicas.vistas import ACE_EXPANSION_CAP
from .ayudas import INFERRED_NOTE_RE, _domain_note, _lower_severity, _pairs_cross


UNRESOLVED = 'with a condition or object that could not be resolved'


TOO_MANY = 'with more than %d combinations' % ACE_EXPANSION_CAP


def insecure_services(v):
    """Servicios inseguros (FW-04) que permite una vista."""
    ports = INSECURE_PORTS + ([INSECURE_HTTP] if v['dst_domains'] & set(INSECURE_HTTP_TARGET_DOMAINS) else [])
    return _named_ports(v, ports)


def _named_ports(v, ports):
    return sorted(set('%s/%d (%s)' % (p, port, name) for proto, lo, hi in v['services'] for p, port, name in ports
                      if p == proto and lo <= port <= hi))


def _fires_fw04(v):
    unknown_pair = (v['src_domains'] == {UNKNOWN_DOMAIN} and v['dst_domains'] == {UNKNOWN_DOMAIN} and
                    v['src_zones'] and v['dst_zones'] and set(v['src_zones']) != set(v['dst_zones']))
    return bool(v['is_permit'] and (_pairs_cross(v['src_domains'], v['dst_domains']) or unknown_pair) and
                insecure_services(v))


def _fires_fw06(v):
    return bool(v['is_permit'] and _pairs_cross(v['src_domains'], v['dst_domains']) and not v['ips_policy'] and
                not v['ips_unread'])


def _fires_fw10(v):
    return bool(v['is_permit'] and v['src_domains'] & {'IT', *EXTERNAL_LIKE} and 'OT' in v['dst_domains'] and
                _named_ports(v, INDUSTRIAL_PORTS))


# Cuándo da su hallazgo una regla; cover_rules hace la misma pregunta a la lectura máxima
RULE_FIRES = {'FW-01': lambda v: v['is_permit'] and v['any_any_ip'], 'FW-04': _fires_fw04, 'FW-06': _fires_fw06,
              'FW-10': _fires_fw10}


def _with_domains(v, change):
    return dict(v, src_domains=change(v['src_domains']), dst_domains=change(v['dst_domains']))


def _known_domains(v, check):
    """La vista sin los extremos UNKNOWN, si la regla da el hallazgo sin ellos: entonces no bajan la severidad ni la
    confianza."""
    known = _with_domains(v, lambda doms: doms - {UNKNOWN_DOMAIN})
    return known if RULE_FIRES[check](known) else v


class Cortafuegos(object):
    """Métodos de CheckEngine: Reglas del cortafuegos: FW-01 a FW-06, FW-09 y FW-10."""

    # --- firewall ---
    def firewall(self, dev, views):
        did = dev.device_id
        is_fw = dev.platform in FIREWALL_PLATFORMS
        has_policy = bool(views)
        user_views = [v for v in views if v['category'] == 'user']
        noapl = 'not applicable: the platform is not a firewall (ASA, FTD or pfSense)'
        nopol = 'no policy captured (show access-list, show access-control-config or pfctl -s rules)'
        def vconf(v):
            note = _domain_note(v)
            if note and INFERRED_NOTE_RE.search(note):
                return CONF_INFERRED
            rows = v.get('acl_rows') or []
            return CONF_CONFIG if rows and all(r.get('source') == 'config' for r in rows) else CONF_OUTPUT
        # FW-01
        acp = dev.platform == ACP_PLATFORM
        if is_fw and has_policy:
            self.cover_rules(did, 'FW-01', views, acp_check_reason(dev, views, 'FW-01') if acp else 'evaluated')
            for v in user_views:
                if v['is_permit'] and v['any_any_ip']:
                    crit = (v['src_domains'] & {'IT', *EXTERNAL_LIKE}) and ('OT' in v['dst_domains'])
                    sev = 'critical' if crit else 'high'
                    pfr = v.get('pf')
                    if pfr:
                        # C-18: la regla sale de pfctl -sr; sin mapa de zonas, la interfaz en lugar de UNKNOWN
                        src = '/'.join(sorted(v['src_domains'] - {UNKNOWN_DOMAIN})) or \
                            ('interface %s' % pfr['interface'] if pfr['interface'] else 'any interface')
                        dst = '/'.join(sorted(v['dst_domains'] - {UNKNOWN_DOMAIN})) or 'any'
                        note = 'no zone map for the interface: the pfctl -sr interface is shown' \
                            if UNKNOWN_DOMAIN in v['src_domains'] else ''
                        self.add('FW-01', sev, did, v['object'], 'Rule "%s" permits source any, destination any and '
                                 'protocol ip/any (%s -> %s).' % (v['name'] or v['object'], src, dst), v['ref'],
                                 note, conf=CONF_OUTPUT)
                        continue
                    self.add('FW-01', sev, did, v['object'],
                             'Rule "%s" permits source any, destination any and protocol ip/any (%s -> %s).'
                             % (v['name'] or v['object'], '/'.join(sorted(v['src_domains'])),
                                '/'.join(sorted(v['dst_domains']))), v['ref'], _domain_note(v), conf=vconf(v))
        else:
            self.cover(did, 'FW-01', False, noapl if not is_fw else nopol)
        # FW-02
        counters = [v for v in user_views if v['has_counters'] and not (
            v.get('acl_rows') and all(r.get('inactive') for r in v['acl_rows'] if r.get('row_type') == 'ace'))]
        if dev.platform == ACP_PLATFORM:
            self.cover(did, 'FW-02', False, 'cannot be evaluated from the ACP PDF (it has no hit counters); '
                       'see FL-05')
        elif is_fw and counters:
            # 1.8.0: sin saber si la lista está aplicada (vistas.build_asa_views), que nada coincida no dice que la regla sobre
            known = [v for v in counters if not v.get('acl') or v['applied'] or 'config' not in dev.flags]
            self.cover(did, 'FW-02', len(known) == len(counters), 'evaluated' if len(known) == len(counters) else
                       'no access-group in the captured configuration')
            for v in known:
                if v['hits_acl'] == 0 and (v['hits_policy'] in (None, 0)):
                    self.add('FW-02', 'low', did, v['object'], 'User rule "%s" with zero hits.'
                             % (v['name'] or v['object']), v['ref'])
        else:
            self.cover(did, 'FW-02', False, noapl if not is_fw else ('no hit counters' if has_policy
                                                                      else nopol))
        # FW-03
        def cover_shadowing(base='evaluated'):
            self.cover_partly(did, 'FW-03', base, ([v for v in user_views if v['shadow_doubt'] and not v['capped']], UNRESOLVED),
                              ([v for v in user_views if v['capped'] and (acp or v['acl_rows'])], TOO_MANY))
        if acp and has_policy:
            # 1.4.0: ACE del PDF (las reglas "(disable)" no tienen ACE)
            compute_shadowing([v for v in views if v['aces']])
            cover_shadowing(acp_check_reason(dev, views, 'FW-03'))
            names = dict((v['object'], v['name']) for v in views)
            for v in user_views:
                if v['shadowed_by']:
                    self.add('FW-03', 'medium', did, v['object'],
                             'Rule "%s" shadowed (%s) by: %s.' % (v['name'] or v['object'], v['shadow_kind'],
                                                                ', '.join('%s "%s"' % (o, names.get(o, ''))
                                                                             for o in v['shadowed_by'])), v['ref'])
        elif dev.platform in ('cisco_asa', 'cisco_ftd') and has_policy and any(v['acl_rows'] for v in views):
            compute_shadowing([v for v in views if v['acl_rows']])
            cover_shadowing()
            for v in user_views:
                if v['shadowed_by']:
                    self.add('FW-03', 'medium', did, v['object'],
                             'Rule "%s" shadowed (%s) by: %s.' % (v['name'] or v['object'], v['shadow_kind'],
                                                                ', '.join(v['shadowed_by'])), v['ref'])
        else:
            self.cover(did, 'FW-03', False, 'only evaluated on ASA/FTD ACLs' if is_fw or not has_policy else noapl)
        # FW-04 y FW-10
        if is_fw and has_policy:
            self.cover_rules(did, 'FW-04', views, acp_check_reason(dev, views, 'FW-04') if acp else 'evaluated')
            self.cover_rules(did, 'FW-10', views, acp_check_reason(dev, views, 'FW-10') if acp else 'evaluated')
            for v in user_views:
                if _fires_fw04(v):
                    known = _known_domains(v, 'FW-04')
                    self.add('FW-04', _lower_severity('high') if known is v and UNKNOWN_DOMAIN in v['src_domains'] | v['dst_domains']
                             else 'high', did, v['object'], 'Rule "%s" permits %s between %s and %s.'
                             % (v['name'] or v['object'], ', '.join(insecure_services(v)),
                                '/'.join(sorted(v['src_domains'])), '/'.join(sorted(v['dst_domains']))),
                             v['ref'], _domain_note(known))
                if _fires_fw10(v):
                    self.add('FW-10', 'high', did, v['object'], 'Rule "%s" permits industrial port %s to OT.'
                             % (v['name'] or v['object'], ', '.join(_named_ports(v, INDUSTRIAL_PORTS))), v['ref'],
                             _domain_note(_known_domains(v, 'FW-10')))
        else:
            self.cover(did, 'FW-04', False, noapl if not is_fw else nopol)
            self.cover(did, 'FW-10', False, noapl if not is_fw else nopol)
        # FW-05 y FW-06 (FTD)
        logged = [v for v in user_views if v['logging'] is not None]
        if dev.platform in ('cisco_ftd', ACP_PLATFORM) and logged:
            self.cover(did, 'FW-05', True, acp_check_reason(dev, views, 'FW-05') if acp else 'evaluated')
            for v in logged:
                lg = dict((k, (val or '').lower()) for k, val in v['logging'].items())
                on = any(lg.get(k, '').startswith(('enabled', 'yes', 'true', 'on')) for k in ('dc', 'begin', 'end'))
                if v['is_permit'] and not on:
                    self.add('FW-05', 'medium', did, v['object'], 'Permit rule "%s" without logging (DC, Beginning '
                             'and End disabled).' % (v['name'] or v['object']), v.get('acc_ref', v['ref']))
        else:
            self.cover(did, 'FW-05', False, 'only FTD with show access-control-config' if is_fw else noapl)
        if (dev.platform == 'cisco_ftd' and dev.acc) or (acp and has_policy):
            self.cover_rules(did, 'FW-06', views, acp_check_reason(dev, views, 'FW-06') if acp else 'evaluated')
            for v in user_views:
                if _fires_fw06(v):
                    self.add('FW-06', 'medium', did, v['object'], 'Rule "%s" permits traffic between domains (%s -> %s) '
                             'without an intrusion policy.' % (v['name'] or v['object'],
                                                             '/'.join(sorted(v['src_domains'])),
                                                             '/'.join(sorted(v['dst_domains']))),
                             v.get('acc_ref', v['ref']), _domain_note(_known_domains(v, 'FW-06')))
        else:
            self.cover(did, 'FW-06', False, 'only FTD with show access-control-config' if is_fw else noapl)
        # FW-09
        if dev.platform == 'cisco_ftd' and dev.acc and dev.acc.get('default_action'):
            self.cover(did, 'FW-09', True, 'evaluated')
            da = dev.acc['default_action']
            if re.search(r'allow|trust|monitor|intrusion prevention|network discovery', da, re.I):
                self.add('FW-09', 'critical', did, 'default action', 'Default action of policy "%s": %s.'
                         % (dev.acc.get('policy', ''), da), dev.acc.get('default_action_ref') or dev.acc['ref'])
        elif acp and dev.acp.get('accion_por_defecto'):
            self.cover(did, 'FW-09', True, 'evaluated from the PDF (Default Action)')
            da = dev.acp['accion_por_defecto']
            if re.search(r'allow|trust|monitor|intrusion prevention|network discovery', da, re.I):
                self.add('FW-09', 'critical', did, 'default action', 'Default action of policy "%s": %s.'
                         % (dev.acp['politica'], da), acp_ref(dev.acp['referencia_defecto']))
        elif dev.platform == 'pfsense' and dev.pf_rules and 'pf_rules_full' not in dev.flags:
            self.cover(did, 'FW-09', False, 'rules captured with a filter (pfctl -s rules | ...): the default block rule '
                       'cannot be asserted as missing')
        elif dev.platform == 'pfsense' and dev.pf_rules:
            self.cover(did, 'FW-09', True, 'evaluated')
            has_default = any(r['action'] == 'block' and not r['quick'] and r['src'] == 'any' and r['dst'] == 'any'
                              and not r['interface'] and r['direction'] in ('in', '') for r in dev.pf_rules)
            if not has_default and fuentes.prueba_ausencia(dev, 'pf'):   # en una lista cortada puede ir en lo que falta
                self.add('FW-09', 'critical', did, 'default block', 'There is no inbound default block rule.',
                         dev.pf_rules[0]['ref'])
        else:
            self.cover(did, 'FW-09', False, noapl if not is_fw else 'no default action captured')
