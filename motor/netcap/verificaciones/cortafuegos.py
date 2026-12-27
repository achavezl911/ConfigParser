# -*- coding: utf-8 -*-
"""Reglas del cortafuegos: FW-01 a FW-06, FW-09 y FW-10"""

import re

from .. import fuentes
from ..constantes import (CONF_CONFIG, CONF_INFERRED, CONF_OUTPUT, DOMAINS, EXTERNAL_LIKE, FIREWALL_PLATFORMS,
                          INDUSTRIAL_PORTS, INSECURE_HTTP, INSECURE_HTTP_TARGET_DOMAINS, INSECURE_PORTS,
                          UNKNOWN_DOMAIN)
from ..politicas.acp import ACP_PLATFORM, acp_check_reason, acp_ref, compute_shadowing
from ..politicas.vistas import ACE_EXPANSION_CAP, UNKNOWN_ACTION
from .ayudas import INFERRED_NOTE_RE, _domain_note, _lower_severity, _pairs_cross


UNRESOLVED = 'with a condition or object that could not be resolved'


TOO_MANY = 'with more than %d combinations' % ACE_EXPANSION_CAP


# 1.8.0: FW-05 y FW-06 en FTD solo se leen de show access-control-config
NO_ACC = 'no show access-control-config captured'
NO_ACC_RULES = 'no rules in the captured show access-control-config'
NO_LOGGING = 'whose action or logging is not in show access-control-config'
NO_IPS = 'whose intrusion policy is not in show access-control-config'
LOG_KEYS = ('dc', 'begin', 'end')
NO_COUNTERS = 'no hit counters'
NAMED = 8   # cuántas ACL o reglas nombra un motivo
# FW-09: la acción por defecto deja pasar, o bloquea; otra (la que se hereda de otra política) no se sabe qué hace
DEFAULT_PERMITS_RE = re.compile(r'allow|trust|fast[ -]?path|permit|monitor|intrusion prevention|network discovery', re.I)
DEFAULT_BLOCKS_RE = re.compile(r'\W*(?:access control\s*:\s*)?(?:(?:interactive )?block|deny|drop|reject)', re.I)


def _known_default(action):
    """True si se sabe qué hace esa acción por defecto."""
    return bool(DEFAULT_PERMITS_RE.search(action) or DEFAULT_BLOCKS_RE.match(action))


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


def _fires_fw04_known(v):
    """FW-04 sin contar lo UNKNOWN: una regla que solo cruza porque un lado no tiene dominio da su hallazgo, pero no se evaluó."""
    return _fires_fw04(_with_domains(v, _without_unknown))


def _fires_fw06(v):
    return bool(v['is_permit'] and _pairs_cross(v['src_domains'], v['dst_domains']) and not v['ips_policy'] and
                not v['ips_unread'])


def _fires_fw10(v):
    return bool(v['is_permit'] and v['src_domains'] & {'IT', *EXTERNAL_LIKE} and 'OT' in v['dst_domains'] and
                _named_ports(v, INDUSTRIAL_PORTS))


# Cuándo da su hallazgo una regla; cover_rules hace la misma pregunta a la lectura máxima
# Las que miran las reglas de una ACL: en parte si no se vio dónde está aplicada (unapplied_acls)
RULE_CHECKS = ('FW-01', 'FW-02', 'FW-03', 'FW-04', 'FW-05', 'FW-06', 'FW-10', 'FW-13', 'FW-14')
NAMED_ACLS = 8
RULE_FIRES = {'FW-01': lambda v: v['is_permit'] and v['any_any_ip'], 'FW-04': _fires_fw04_known, 'FW-06': _fires_fw06,
              'FW-10': _fires_fw10}


def _with_domains(v, change):
    return dict(v, src_domains=change(v['src_domains']), dst_domains=change(v['dst_domains']))


def _without_unknown(doms):
    return doms - {UNKNOWN_DOMAIN}


def _known_domains(v, check):
    """La vista sin los extremos UNKNOWN, si la regla da el hallazgo sin ellos: entonces no bajan la severidad ni la
    confianza."""
    known = _with_domains(v, _without_unknown)
    return known if RULE_FIRES[check](known) else v


def _unseen_action(v):
    """La vista para la cobertura: una regla cortada sin su acción pudo permitir. Si tampoco se vio nada más de ella, pudo
    permitirlo todo."""
    if v['action'] or v['category'] != 'user':
        return v
    wide = dict(v['wide'] or v, is_permit=True)
    if not v['aces']:
        wide.update(any_any_ip=True, src_domains=set(DOMAINS), dst_domains=set(DOMAINS),
                    services=[('tcp', 0, 65535), ('udp', 0, 65535)])
    return dict(v, wide=wide)


def _inactive(v):
    aces = [r for r in v['acl_rows'] if r.get('row_type') == 'ace']
    return bool(aces) and all(r.get('inactive') for r in aces)


def _counters(v):
    """Los contadores de una regla: los de su ACL, el 'Rule Hits' de show access-control-config y los de pfctl -v."""
    hits = (v['hits_acl'] if v['has_counters'] else None, v['hits_policy'], (v.get('pf') or {}).get('hits'))
    return [n for n in hits if n is not None]


def _same_rule(views):
    """Las vistas de cada regla: pfSense escribe una de su pantalla en varias líneas seguidas, con la misma etiqueta. 'USER_RULE'
    a secas es una regla sin descripción: no dice cuál."""
    out = []
    for v in views:
        if v.get('pf') and v['name'].strip(': ') not in ('', 'USER_RULE') and out and out[-1][0]['name'] == v['name']:
            out[-1].append(v)
        else:
            out.append([v])
    return out


def _without_counters(dev, rules):
    """Lo que no trae contadores: en ASA, sus ACL, también la aplicada de la que no se capturó ninguna regla; en los demás, las
    reglas."""
    out = [v.get('acl') or str(v['name'] or v['object']) for r in rules for v in r if not _counters(v)]
    if dev.platform == 'cisco_asa':
        seen = set(r['acl'] for r in dev.acl_rows)
        out += [acl for acl, meta in dev.acl_meta.items() if meta.get('applied') and not meta.get('control_plane') and
                acl not in seen]
        out.sort()
    return list(dict.fromkeys(out))


class Cortafuegos(object):
    """Métodos de CheckEngine: Reglas del cortafuegos: FW-01 a FW-06, FW-09 y FW-10."""

    # --- firewall ---
    def firewall(self, dev, views):
        did = dev.device_id
        is_fw = dev.platform in FIREWALL_PLATFORMS
        has_policy = bool(views)
        user_views = [v for v in views if v['category'] == 'user']
        to_cover = [_unseen_action(v) for v in views]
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
            self.cover_actions(did, 'FW-01', to_cover, acp_check_reason(dev, views, 'FW-01') if acp else 'evaluated')
            for v in user_views:
                if v['is_permit'] and v['any_any_ip']:
                    crit = (v['src_domains'] & {'IT', *EXTERNAL_LIKE}) and ('OT' in v['dst_domains'])
                    sev = 'critical' if crit else 'high'
                    pfr = v.get('pf')
                    if pfr:
                        # la regla sale de pfctl -sr; sin mapa de zonas, la interfaz en lugar de UNKNOWN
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
        rules = _same_rule(v for v in user_views if not _inactive(v))
        counters = [r for r in rules if any(_counters(v) for v in r)]
        if dev.platform == ACP_PLATFORM:
            self.cover(did, 'FW-02', False, 'cannot be evaluated from the ACP PDF (it has no hit counters); '
                       'see FL-05')
        elif is_fw and counters:
            # Si no se vio dónde está aplicada la lista, que nada coincida no dice que la regla sobre (y queda en parte: unapplied_acls)
            known = [r for r in counters if not any(v.get('acl') and not v['applied'] and 'config' in dev.flags for v in r)]
            missing = _without_counters(dev, rules)
            more = ' and %d more' % (len(missing) - NAMED) if len(missing) > NAMED else ''
            self.cover(did, 'FW-02', not missing, '%s%s for %s%s' % (
                fuentes.PARTE, NO_COUNTERS, ', '.join(missing[:NAMED]), more) if missing else 'evaluated')
            for r in known:
                v = r[0]
                if all(_counters(x) and not any(_counters(x)) for x in r):
                    self.add('FW-02', 'low', did, v['object'], 'User rule "%s" with zero hits.'
                             % (v['name'] or v['object']), v['ref'])
        else:
            self.cover(did, 'FW-02', False, noapl if not is_fw else (NO_COUNTERS if has_policy else nopol))
        # FW-03
        def cover_shadowing(base='evaluated'):
            self.cover_partly(did, 'FW-03', base, ([v for v in user_views if (v['shadow_doubt'] or not v['action']) and
                                                    not v['capped']], UNRESOLVED),
                              ([v for v in user_views if v['capped'] and (acp or v['acl_rows'])], TOO_MANY),
                              ([v for v in user_views if v['strange']], UNKNOWN_ACTION))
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
            # la que ya da su hallazgo con UNKNOWN es una regla sin dominio, también si es por algo que no se pudo leer
            self.cover_actions(did, 'FW-04', [dict(v, wide=None) if _fires_fw04(v) else v for v in to_cover],
                               acp_check_reason(dev, views, 'FW-04') if acp else 'evaluated')
            self.cover_actions(did, 'FW-10', to_cover, acp_check_reason(dev, views, 'FW-10') if acp else 'evaluated')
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
        acc = dev.acc if dev.platform == 'cisco_ftd' else None
        no_acc = 'only FTD with show access-control-config' if is_fw else noapl
        if dev.platform == 'cisco_ftd':
            no_acc = NO_ACC_RULES if acc else NO_ACC
            acc = acc if user_views else None
        logged = [v for v in user_views if v['logging'] is not None]
        if acc or acp and logged:
            cut = set(r['ref'] for r in list(acc['rules']) + [acc.get('cut_rule') or {}] if r.get('cut')) if acc else ()
            off, unseen, strange = [], [], []
            for v in user_views:
                lg = dict((k, (val or '').lower()) for k, val in (v['logging'] or {}).items())
                if any(lg.get(k, '').startswith(('enabled', 'yes', 'true', 'on')) for k in LOG_KEYS) or \
                        v['action'] and not v['is_permit'] and not v['strange']:
                    continue
                if v['strange']:
                    strange.append(v)
                    continue
                whole = v['logging'] is not None and (v.get('acc_ref') not in cut or all(k in lg for k in LOG_KEYS))
                (off if whole and v['action'] else unseen).append(v)
            if acp:
                self.cover_partly(did, 'FW-05', acp_check_reason(dev, views, 'FW-05'), (strange, UNKNOWN_ACTION))
            else:
                self.cover_partly(did, 'FW-05', 'evaluated', (unseen, NO_LOGGING), (strange, UNKNOWN_ACTION))
            for v in off:
                self.add('FW-05', 'medium', did, v['object'], 'Permit rule "%s" without logging (DC, Beginning '
                         'and End disabled).' % (v['name'] or v['object']), v.get('acc_ref', v['ref']))
        else:
            self.cover(did, 'FW-05', False, no_acc)
        if acc or acp and has_policy:
            # sin su regla de access-control-config no se sabe si tiene política; 'trust' (también el prefiltro) nunca la tiene
            unseen = [v for v in user_views if acc and not v.get('acc_ref') and v['acl_action'] != 'trust']
            out = set(id(v) for v in unseen)
            seen = [c for v, c in zip(views, to_cover) if id(v) not in out]
            self.cover_actions(did, 'FW-06', seen, acp_check_reason(dev, views, 'FW-06') if acp else 'evaluated',
                               ([v for v in unseen if v['is_permit'] or not v['action']], NO_IPS))
            for v in seen:
                if v['category'] == 'user' and _fires_fw06(v):
                    self.add('FW-06', 'medium', did, v['object'], 'Rule "%s" permits traffic between domains (%s -> %s) '
                             'without an intrusion policy.' % (v['name'] or v['object'],
                                                             '/'.join(sorted(v['src_domains'])),
                                                             '/'.join(sorted(v['dst_domains']))),
                             v.get('acc_ref', v['ref']), _domain_note(_known_domains(v, 'FW-06')))
        else:
            self.cover(did, 'FW-06', False, no_acc)
        # FW-09
        defaults = self._default_actions(dev, views, vconf)
        if defaults:
            da, policy, where, base, conf = next((x for x in defaults if _known_default(x[0])), defaults[0])
            known = _known_default(da)
            self.cover(did, 'FW-09', known, base if known else 'the default action "%s" is not recognized' % da)
            if DEFAULT_PERMITS_RE.search(da):
                self.add('FW-09', 'critical', did, 'default action', 'Default action of policy "%s": %s.' % (policy, da), where, conf=conf)
        elif dev.platform == 'pfsense' and dev.pf_rules and 'pf_rules_full' not in dev.flags:
            self.cover(did, 'FW-09', False, 'rules captured with a filter (pfctl -s rules | ...): the default block rule '
                       'cannot be asserted as missing')
        elif dev.platform == 'pfsense' and dev.pf_rules:
            self.cover(did, 'FW-09', True, 'evaluated')
            has_default = any(r['action'] == 'block' and not r['quick'] and r['src'] == 'any' and r['dst'] == 'any'
                              and not r['interface'] and r['direction'] in ('in', '')
                              and r.get('af') != 'inet6' for r in dev.pf_rules)   # el de IPv6 no bloquea nada de IPv4
            if not has_default and fuentes.prueba_ausencia(dev, 'pf'):   # en una lista cortada puede ir en lo que falta
                self.add('FW-09', 'critical', did, 'default block', 'There is no inbound default block rule.',
                         dev.pf_rules[0]['ref'])
        else:
            self.cover(did, 'FW-09', False, noapl if not is_fw else 'no default action captured')
        self.unapplied_acls(dev, views)

    @staticmethod
    def _default_actions(dev, views, confidence):
        """[(acción por defecto, política, evidencia, motivo si se evalúa, confianza)] de lo capturado: la del PDF; o la de show
        access-control-config y después la última regla de la ACL, si es la del sistema (vistas._default_rule)."""
        if dev.platform == ACP_PLATFORM:
            acp = dev.acp
            return [(acp['accion_por_defecto'], acp['politica'], acp_ref(acp['referencia_defecto']),
                     'evaluated from the PDF (Default Action)', None)] if acp.get('accion_por_defecto') else []
        if dev.platform != 'cisco_ftd':
            return []
        acc = dev.acc or {}
        out = [(acc['default_action'], acc.get('policy', ''), acc.get('default_action_ref') or acc['ref'], 'evaluated',
                None)] if acc.get('default_action') else []
        return out + [(v['acl_action'], v['policy'], v['ref'], 'evaluated', confidence(v))
                      for v in [v for v in views if v['acl_action']][-1:] if v['category'] == 'default']

    def cover_actions(self, did, check, views, base, *groups):
        """cover_rules; y las reglas con una acción que no se conoce, si darían el hallazgo siendo un permiso, con ese motivo."""
        strange = [v for v in views if v['strange'] and any(self.rules_in_doubt(check, [v]))]
        self.cover_rules(did, check, [v for v in views if not v['strange']], base, *(groups + ((strange, UNKNOWN_ACTION),)))

    def unapplied_acls(self, dev, views):
        """1.8.0: con una configuración parcial no se sabe si esas ACL están aplicadas, o si solo donde se vio: lo que se
        miró regla por regla queda en parte. Va después de cada método que mira las reglas; no repite el aviso."""
        acls = sorted(set(v['acl'] for v in views if v['unapplied']))
        why = 'access-group not fully captured for %s%s' % (
            ', '.join(acls[:NAMED_ACLS]), ' and %d more' % (len(acls) - NAMED_ACLS) if len(acls) > NAMED_ACLS else '')
        for c in self.coverage if acls else ():
            partly = c['reason'].startswith(fuentes.PARTE)
            if c['device_id'] == dev.device_id and c['check'] in RULE_CHECKS and (c['evaluated'] == 'yes' or partly) and \
                    why not in c['reason']:
                before = c['reason'][len(fuentes.PARTE):] + '; ' if partly else ''
                after = c['reason'][len('evaluated'):] if c['reason'].startswith('evaluated; ') else ''   # lo que sumó acceso_ot
                c['evaluated'], c['reason'] = 'no', fuentes.PARTE + before + why + after
