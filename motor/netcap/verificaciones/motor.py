# -*- coding: utf-8 -*-
"""CheckEngine, flow_rows, evaluate_checks y group_findings"""

import collections
import re

from ..constantes import (CHECKS, CLEAR_ADMIN_PORTS, CONF_CONFIG, CONF_INFERRED, CONF_OUTPUT, DOMAINS, EXTERNAL_LIKE,
                          FIREWALL_PLATFORMS, INDUSTRIAL_PORTS, INSECURE_HTTP, INSECURE_HTTP_TARGET_DOMAINS, INSECURE_PORTS,
                          SEC01_EXCLUDED_TYPES, SEVERITIES, UNKNOWN_DOMAIN, WEAK_CREDENTIAL_STORAGE)
from ..util import _unique, host_key, ref, si_no
from .. import fuentes
from ..ipv4 import is_ipv4
from ..redaccion.reglas import CLASS_SECRET
from ..modelo import iface_key
from ..dominios import iface_domain
from ..politicas.acp import (ACP_DISABLED_NOTE, ACP_NA_FLOWS, ACP_NA_REASON, ACP_PLATFORM, acp_check_reason, acp_ref,
                             build_rule_views, compute_shadowing)
from ..politicas.vistas import ACE_EXPANSION_CAP
from .ayudas import (INFERRED_NOTE_RE, MOTIVO_SIN_GUARDADO, MOTIVO_SIN_SYSLOG, MOTIVOS_SYSLOG,
                     NOTE_UNKNOWN_DOMAIN, _domain_note, _lower_severity, _pairs_cross, afirma_ausencia,
                     is_external_iface, motivo_sin_afirmar, seccion_entera, sin_cierre)
from .motor_v12 import CheckEngineV12

# Motivo de no evaluada de una verificación de ausencia con configuración parcial o filtrada
PARTIAL_NO_EVIDENCE = 'partial or filtered configuration: no evidence in the capture (absence is not asserted)'

# 1.8.0 (docs/ARQUITECTURA.md §21.7): una regla que solo da el hallazgo con lo desconocido como cualquier cosa no se evaluó
PARTLY = fuentes.PARTE
UNRESOLVED = 'with a condition or object that could not be resolved'
TOO_MANY = 'with more than %d combinations' % ACE_EXPANSION_CAP
NO_DOMAIN = 'without a domain'
NAMED_RULES = 8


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


class CheckEngine(CheckEngineV12):
    """Evalúa el catálogo de verificaciones y produce hallazgos y cobertura."""

    def __init__(self, run):
        self.run = run
        self.findings = []
        self.coverage = []

    def add(self, check, severity, device_id, obj, desc, evidence, note='', conf=None):
        if conf is None:
            conf = CONF_CONFIG if check.startswith(('MG-', 'SEC-')) else CONF_OUTPUT
            if note and INFERRED_NOTE_RE.search(note):
                conf = CONF_INFERRED
        acp = self.__dict__.get('_acp', {}).get(device_id)
        if acp is not None:
            # 1.4.0, único lugar para el equipo virtual de una política del PDF: confianza (D16) y reglas
            # marcadas "(disable)" (D14)
            inferred = check == 'FL-05' or bool(note and INFERRED_NOTE_RE.search(note))
            conf = CONF_INFERRED if inferred else CONF_CONFIG
            if str(obj) in acp['disabled']:
                severity = 'informational'
                note = '; '.join(x for x in (note, ACP_DISABLED_NOTE) if x)
        key = (check, device_id, str(obj), desc, severity)
        seen = self.__dict__.setdefault('_finding_keys', set())
        if key in seen:
            return
        seen.add(key)
        self.findings.append({'check': check, 'severity': severity, 'device_id': device_id, 'object': str(obj),
                              'description': desc, 'evidence_ref': evidence,
                              'recommendation_category': CHECKS[check][1], 'domain_note': note,
                              'confidence': conf})

    def cover(self, device_id, check, evaluated, reason):
        self.coverage.append({'device_id': device_id, 'check': check, 'evaluated': si_no(evaluated),
                              'reason': reason})

    def settle(self, devices):
        """1.8.0 (M3): una verificación solo queda evaluada si las salidas que mira están enteras. Los hallazgos se quedan. Una
        que no se evaluó porque «no hay» algo, o que ya quedó en parte por una regla o un registro sin leer, nombra también la
        salida a la que le falta una parte (fuentes.impiden)."""
        by = dict((d.device_id, d) for d in devices)
        for c in self.coverage:
            dev = by.get(c['device_id'])
            en_parte = c['reason'].startswith(fuentes.PARTE)
            si = c['evaluated'] == 'yes' or en_parte
            if dev is None or not si and not c['reason'].startswith('no '):
                continue
            motivo = c['reason'][len(fuentes.PARTE):] if en_parte else c['reason']
            dichos = motivo.split('; ') if en_parte else []
            if any(re.match(r'and \d+ more$', x) for x in dichos):
                continue   # ya nombra tres salidas y cuántas faltan
            malas = [x for x in fuentes.impiden(dev, c['check'], si) if fuentes.motivos([x])[0] not in dichos]
            if en_parte and malas:   # si la verificación ya nombró esa salida con otras palabras (NAT), vale el motivo de fuentes
                nombradas = set(fuentes.sin_filtro(x)[:60] for x in malas)
                dichos = [x for x in dichos if x.rsplit(': ', 1)[0] not in nombradas]
                motivo = '; '.join(dichos)
            otros = ['%s: %s' % (cb['cmd'].split('|')[0].strip(), m) for cb, m in
                     fuentes.sin_final_edgeos(dev, c['check'], fuentes.PARTE_EDGEOS)]
            otros = [x for x in otros if x not in dichos]
            if malas or otros:
                resto = motivo[len('evaluated'):] if motivo.startswith('evaluated') else motivo and '; ' + motivo
                c['evaluated'], c['reason'] = 'no', fuentes.PARTE + fuentes.motivo(malas, otros) + resto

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
            self.cover(did, 'FW-02', True, 'evaluated')
            for v in counters:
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

    def cover_rules(self, device_id, check, views, base='evaluated'):
        """Cobertura de una verificación que mira regla por regla: cuenta y nombra las que no se pudieron evaluar."""
        fires = RULE_FIRES[check]
        unresolved, no_domain = [], []
        for v in views:
            if v['category'] != 'user' or fires(v):
                continue
            wide = v['wide'] or v
            if fires(wide):
                unresolved.append(v)
            elif fires(dict(wide, **dict((k, set(DOMAINS)) for k in ('src_domains', 'dst_domains')
                                         if UNKNOWN_DOMAIN in wide[k] and k not in wide['own']))):
                no_domain.append(v)
        self.cover_partly(device_id, check, base, (unresolved, UNRESOLVED), (no_domain, NO_DOMAIN))

    def cover_partly(self, device_id, check, base, *groups):
        """Evaluada, o evaluada en parte si algún grupo (reglas, por qué) no está vacío."""
        parts = []
        for rules, why in groups:
            names = [str(v['name'] or v['object']) for v in rules]
            more = len(names) - NAMED_RULES
            if names:
                parts.append('%d %s %s: %s%s' % (len(names), 'rule' if len(names) == 1 else 'rules', why,
                                                 ', '.join(names[:NAMED_RULES]), ' and %d more' % more if more > 0 else ''))
        if parts and base != 'evaluated':
            parts.append(base)
        self.cover(device_id, check, not parts, PARTLY + '; '.join(parts) if parts else base)

    def nat(self, dev):
        did = dev.device_id
        run = self.run
        if dev.platform == ACP_PLATFORM:
            for c in ('FW-07', 'FW-08'):
                self.cover(did, c, False, 'not applicable: the Access Control Policy PDF has no NAT rules')
            return
        if dev.nat:
            self.cover(did, 'FW-07', True, 'evaluated')
            for n in dev.nat:
                static = n['type'] in ('static', 'rdr')
                mapped_dom = iface_domain(run, dev, n['mapped_if'])[0] if n['mapped_if'] else UNKNOWN_DOMAIN
                if n.get('section') == 'pf' or n['type'] == 'rdr':   # en un rdr, 'original' es la dirección publicada
                    host = n.get('internal_host', '').split(':')[0]
                    real_dom = run.resolver.by_ip(host) if is_ipv4(host.split('/')[0]) else None
                    real_dom = real_dom or UNKNOWN_DOMAIN
                else:
                    real_dom = iface_domain(run, dev, n['real_if'])[0] if n['real_if'] else UNKNOWN_DOMAIN
                    if real_dom == UNKNOWN_DOMAIN and n.get('original'):
                        real_dom = run.resolver.by_ip(n['original'].split()[0]) or UNKNOWN_DOMAIN
                n['real_domain'] = real_dom
                identity = n.get('original') and n.get('original') == n.get('translated')
                dt = (n.get('dst_translated') or '').strip()
                if dt and dt != (n.get('dst_original') or '').strip() and real_dom in EXTERNAL_LIKE and \
                        mapped_dom not in EXTERNAL_LIKE:
                    # 'destination static' escrito desde la interfaz externa: el destino traducido queda expuesto
                    host_dom = run.resolver.by_ip(dt.split('/')[0]) if is_ipv4(dt.split('/')[0]) else None
                    host_dom = host_dom or mapped_dom
                    sev = 'critical' if host_dom == 'OT' else 'high'
                    note = NOTE_UNKNOWN_DOMAIN if host_dom == UNKNOWN_DOMAIN else ''
                    self.add('FW-07', sev, did, '%s %s' % (n['section'], n['line']),
                             'Destination NAT exposes %s (%s) to %s as %s.'
                             % (dt, host_dom, real_dom, n.get('dst_original') or ''), n['ref'], note)
                    continue
                if static and not identity and mapped_dom in EXTERNAL_LIKE and real_dom not in EXTERNAL_LIKE:
                    sev = 'critical' if real_dom == 'OT' else 'high'
                    note = NOTE_UNKNOWN_DOMAIN if real_dom == UNKNOWN_DOMAIN else ''
                    self.add('FW-07', sev, did, '%s %s' % (n['section'], n['line']),
                             'NAT %s exposes %s (%s) to %s as %s.'
                             % (n['type'], n.get('internal_host') or n['original'], real_dom, mapped_dom,
                                n['translated'] if n.get('section') != 'pf' else n['original']),
                             n['ref'], note)
        else:
            self.cover(did, 'FW-07', False, 'no NAT rules captured (show nat detail / pfctl -s nat)')
        counted = [n for n in dev.nat if n.get('translate_hits') != '' and n.get('untranslate_hits') != '']
        if counted:
            self.cover(did, 'FW-08', True, 'evaluated')
            for n in counted:
                if n['translate_hits'] == 0 and n['untranslate_hits'] == 0:
                    self.add('FW-08', 'low', did, '%s %s' % (n['section'], n['line']),
                             'NAT rule %s %s with no translations in either direction.' % (n['section'], n['line']),
                             n['ref'])
        else:
            self.cover(did, 'FW-08', False, 'no NAT counters' if dev.nat else 'no NAT rules captured')

    # --- flujos ---
    def flows(self, did, rows, fw01_names, captured):
        if not rows:
            for c in ('FL-01', 'FL-02', 'FL-03', 'FL-04'):
                if captured:
                    self.cover(did, c, False, 'no FMC connection events for the device')
            return
        for c in ('FL-01', 'FL-02', 'FL-03', 'FL-04'):
            self.cover(did, c, True, 'evaluated')
        blocked_pairs = collections.OrderedDict()
        for r in rows:
            allowed = r['action'] and not re.search(r'block|deny|drop|reset|reject', r['action'], re.I)
            obj = '%s -> %s/%s' % (r['src_ip'], r['dst_ip'], r['dst_port'])
            svc = (r['protocol'], r['dst_port'])
            if allowed:
                if r['src_domain'] in ('IT',) + EXTERNAL_LIKE and r['dst_domain'] == 'OT':
                    for p, port, name in INDUSTRIAL_PORTS:
                        if svc == (p, port):
                            self.add('FL-01', 'critical', did, obj, 'Permitted flow %s/%s (%s) from %s to OT: %s '
                                     'connections (rule "%s").' % (p, port, name, r['src_domain'], r['connections'],
                                                                   r['rule']),
                                     r['ref'])
                for p, port, name in CLEAR_ADMIN_PORTS:
                    if svc == (p, port):
                        self.add('FL-02', 'high', did, obj, 'Permitted cleartext management flow %s/%s (%s): %s '
                                 'connections.' % (p, port, name, r['connections']), r['ref'])
                if r['rule'] in fw01_names:
                    self.add('FL-03', 'high', did, obj, 'Flow permitted by the any-any rule "%s" (FW-01): %s '
                             'connections.' % (r['rule'], r['connections']), r['ref'])
            else:
                doms = (r['src_domain'], r['dst_domain'])
                if r['src_domain'] != r['dst_domain'] and any(d in ('OT', 'OT-DMZ') for d in doms):
                    k = (r['src_zone'], r['dst_zone'])
                    bp = blocked_pairs.setdefault(k, {'connections': 0, 'ref': r['ref'], 'doms': doms})
                    bp['connections'] += r['connections']
        for (sz, dz), bp in blocked_pairs.items():
            self.add('FL-04', 'informational', did, '%s -> %s' % (sz, dz), 'Blocked flows %s (%s) -> %s (%s): %s '
                     'connections.' % (sz, bp['doms'][0], dz, bp['doms'][1], bp['connections']), bp['ref'])

    def acp_unused(self, dev, views, flows):
        """FL-05 (1.4.0, D17): regla de la política del PDF sin conexiones en los eventos exportados del FMC de sus
        equipos destino. Solo reglas con registro activo (Beginning o End = Yes y Defense Center = Yes)."""
        did = dev.device_id
        dests = sorted(set(host_key(d) for d in dev.acp['destinos'] if d))
        rows = [r for r in flows if r['device_id'] in dests]
        if not rows:
            self.cover(did, 'FL-05', False, 'no FMC connection events from the target devices (%s)'
                       % (', '.join(dests) or 'the PDF has no target devices'))
            return
        total = sum(r['connections'] or 0 for r in rows)
        first = min([r['first_seen'] for r in rows if r['first_seen']] or [''])
        last = max([r['last_seen'] for r in rows if r['last_seen']] or [''])
        seen = set(r['device_id'] for r in rows)
        by_rule = collections.Counter()
        for r in rows:
            by_rule[r['rule']] += r['connections'] or 0
        user = [v for v in views if v['category'] == 'user']
        logged = [v for v in user if (v['logging'] or {}).get('dc') == 'Yes' and
                  'Yes' in ((v['logging'] or {}).get('begin'), (v['logging'] or {}).get('end'))]
        self.cover(did, 'FL-05', True, 'evaluated (%d %s with logging enabled; %d without logging enabled cannot '
                   'be evaluated; events from %s)' % (len(logged), 'rule' if len(logged) == 1 else 'rules',
                                                     len(user) - len(logged), ', '.join(sorted(seen))))
        period = '%s – %s' % (first or '?', last or '?')
        for v in logged:
            if by_rule.get(v['name'], 0) == 0:
                self.add('FL-05', 'low', did, v['object'],
                         'Rule "%s" with no connections in the exported FMC events (%d events from %s; period %s).'
                         % (v['name'] or v['object'], total, ', '.join(sorted(seen)), period), v['ref'])

    # --- plano de gestión ---
    def mgmt(self, dev):
        did = dev.device_id
        plat = dev.platform
        cfg = dev.cfg
        has_cfg = 'config' in dev.flags
        full = 'config_complete' in dev.flags
        cisco_fw = plat in ('cisco_asa', 'cisco_ftd')
        ios = plat in ('cisco_ios', 'cisco_iosxe', 'cisco_nxos', 'cisco_wlc9800')
        edge = plat == 'edgeos'
        nocfg = 'no configuration captured (show running-config / show configuration commands)'
        nofull = 'no full configuration (show running-config without a filter and with its end marker)'
        noplat = 'not applicable or no parser for the platform'
        partial = PARTIAL_NO_EVIDENCE

        def no_ev(clave, otro):
            """Motivo de no evaluada: el fijo si el filtro (D26) o la falta de cierre pudo esconder las líneas."""
            return motivo_sin_afirmar(dev, clave, otro)

        # MG-01
        if has_cfg and (cisco_fw or ios or edge):
            absent = afirma_ausencia(dev, 'MG-01')
            n0 = len(self.findings)
            for e in cfg['telnet_access']:
                self.add('MG-01', 'high', did, e['value'], 'Telnet management permitted: "%s".' % e['value'], e['ref'])
            for ln in cfg['lines']:
                if ln['vty'] and ln['transport'] and any(x in ('telnet', 'all') for x in ln['transport']):
                    self.add('MG-01', 'high', did, ln['name'], '%s accepts Telnet (transport input %s).'
                             % (ln['name'], ' '.join(ln['transport'])), ln['ref'])
            for e in cfg['edgeos_services']:
                if e['svc'] == 'telnet':
                    self.add('MG-01', 'high', did, 'service telnet', 'Telnet service enabled.', e['ref'])
                    break
            if absent and plat == 'cisco_ios':
                # CHK-15: IOS clásico sin 'transport input' en las vty: el valor por defecto depende de la versión
                for ln in cfg['lines']:
                    if ln['vty'] and not ln['transport'] and not cfg['telnet_access']:
                        self.add('MG-01', 'medium', did, ln['name'], 'Lines %s without transport input: on classic IOS '
                                 'the default value may accept Telnet (verify with show line).' % ln['name'],
                                 ln['ref'], conf=CONF_INFERRED)
            ok = absent or len(self.findings) > n0
            self.cover(did, 'MG-01', ok, 'evaluated' if ok else no_ev('MG-01', partial))
        else:
            self.cover(did, 'MG-01', False, nocfg if (cisco_fw or ios or edge or plat == 'unknown') else noplat)
        # MG-02
        if cisco_fw and has_cfg:
            self.cover(did, 'MG-02', True, 'evaluated')
            http_on = bool(cfg['http_server'])
            for kind in ('ssh', 'http'):
                for e in cfg[kind + '_access']:
                    if kind == 'http' and not http_on:
                        continue
                    anyorig = (e['net'] == '0.0.0.0' and e['mask'] == '0.0.0.0') or e['net'] in ('::/0', '0::0/0')
                    # v1.2.0: EXTERNAL por dominio, por IP pública o por contener el next-hop de la ruta por defecto
                    ext, ext_why = is_external_iface(self.run, dev, e['if'])
                    if anyorig or ext:
                        why = 'from any source' if anyorig else 'through %s interface (%s)' % (
                            'a THIRD-PARTY' if ext_why.startswith('THIRD-PARTY') else 'an EXTERNAL', ext_why)
                        self.add('MG-02', 'high', did, e['value'], '%s management %s: "%s".'
                                 % (kind.upper(), why, e['value']), e['ref'])
        elif ios and (afirma_ausencia(dev, 'MG-02') or sin_cierre(dev) and any(
                ln['vty'] and seccion_entera(dev, ln['ref']) for ln in cfg['lines'])):
            self.cover(did, 'MG-02', True, 'evaluated')
            for ln in cfg['lines']:   # sin cierre, solo las que se ven enteras
                if ln['vty'] and (not sin_cierre(dev) or seccion_entera(dev, ln['ref'])) and \
                        not ln['access_class'] and not (ln['transport'] == ['none']):
                    self.add('MG-02', 'high', did, ln['name'], '%s without access-class.' % ln['name'], ln['ref'])
        elif edge and afirma_ausencia(dev, 'MG-02'):
            self.cover(did, 'MG-02', True, 'evaluated')
            local_fw = bool(cfg['edgeos_fw_local'])
            for svc in ('ssh', 'gui'):
                entries = [e for e in cfg['edgeos_services'] if e['svc'] == svc]
                if entries and not any(e['path'][:1] == ['listen-address'] for e in entries) and not local_fw:
                    self.add('MG-02', 'high', did, 'service %s' % svc, 'Service %s without listen-address and without a '
                             'local firewall: reachable from any source.' % svc, entries[0]['ref'])
        else:
            self.cover(did, 'MG-02', False, (no_ev('MG-02', nofull) if (ios or edge) else nocfg)
                       if (cisco_fw or ios or edge or plat == 'unknown') else noplat)
        # MG-03
        if ios and has_cfg:
            for e in cfg['ios_http_server']:
                self.add('MG-03', 'medium', did, 'ip http server', 'Unencrypted HTTP server enabled.', e['ref'])
            ok = afirma_ausencia(dev, 'MG-03') or bool(cfg['ios_http_server'])
            self.cover(did, 'MG-03', ok, 'evaluated' if ok else no_ev('MG-03', partial))
        else:
            self.cover(did, 'MG-03', False, nocfg if ios else 'only IOS/IOS-XE')
        # MG-04
        if has_cfg or 'snmp_evidence' in dev.flags:
            if cfg['snmp_v12']:
                e = cfg['snmp_v12'][0]
                self.add('MG-04', 'medium', did, 'snmp', 'SNMP v1/v2c with a configured community (%d line(s)).'
                         % len(cfg['snmp_v12']), e['ref'])
            ok = afirma_ausencia(dev, 'MG-04') or 'snmp_evidence' in dev.flags or \
                bool(cfg['snmp_v12'] or cfg['snmp_v3'])
            self.cover(did, 'MG-04', ok, 'evaluated' if ok else no_ev('MG-04', partial))
        else:
            self.cover(did, 'MG-04', False, nocfg)
        # MG-05
        fxos_time = (dev.facts.get('time_source') or {}).get('value', '').upper() == 'FXOS'
        filtered = dev.config_scope() == 'filtrada'
        absent = afirma_ausencia(dev, 'MG-05')
        if not full and 'ntp_assoc' in dev.flags and not dev.ntp_assoc and fxos_time:
            # ASA en un chasis Firepower: la hora y el NTP se configuran en FXOS; la salida vacía es lo esperado
            self.cover(did, 'MG-05', False, 'the time comes from FXOS (show clock detail): NTP is configured on the '
                       'chassis; capture show ntp on FXOS')
        elif absent or 'ntp_assoc' in dev.flags or cfg['ntp_servers']:
            why = '' if absent or cfg['ntp_servers'] or dev.ntp_assoc else fuentes.sin_prueba(dev, 'ntp')
            self.cover(did, 'MG-05', not why, why or 'evaluated')
            if absent and not cfg['ntp_servers']:
                self.add('MG-05', 'medium', did, 'ntp', 'No NTP server in the full configuration.' if not filtered else
                         'No NTP server in the configuration (captured with a filter that does not remove those lines).',
                         self._cfg_ref(dev))
            elif 'ntp_assoc' in dev.flags and not dev.ntp_assoc and fuentes.prueba_ausencia(dev, 'ntp'):
                # D30: también con el comando abreviado ('sh nt as'), por el parser que lo leyó
                ref_ = next((ref(c['file'], c['line_start'], c['line_end']) for c in dev.commands
                             if c.get('parser') in ('parse_ntp', 'parse_ros_ntp', 'parse_aireos_time') or
                             re.search(r'\bntp\b|ntp client|show time', c['command'], re.I)), '')
                self.add('MG-05', 'medium', did, 'ntp', 'No NTP associations (the NTP output shows no servers).',
                         ref_, conf=CONF_OUTPUT)
        else:
            self.cover(did, 'MG-05', False, fuentes.sin_prueba(dev, 'ntp') or no_ev('MG-05', nofull))
        # MG-06
        absent = afirma_ausencia(dev, 'MG-06')
        if absent or cfg['logging_hosts']:
            self.cover(did, 'MG-06', True, 'evaluated')
            if absent and not cfg['logging_hosts']:
                self.add('MG-06', 'medium', did, 'logging', 'No remote logging server in the full configuration.'
                         if not filtered else 'No remote logging server in the configuration (captured with a filter that '
                         'does not remove those lines).', self._cfg_ref(dev))
        else:
            self.cover(did, 'MG-06', False, no_ev('MG-06', nofull))
        # MG-07
        logins = [c for c in dev.creds if c['kind'] == 'login']
        if logins:
            self.cover(did, 'MG-07', True, 'evaluated')
            weak = [c for c in logins if c['storage'] in WEAK_CREDENTIAL_STORAGE]
            if weak:
                cnt = collections.Counter(c['storage'] for c in weak)
                det = ', '.join('%s=%d' % (k, cnt[k]) for k in sorted(cnt))
                labels = ', '.join(sorted(set(c['label'] for c in weak)))
                self.add('MG-07', 'medium', did, 'credentials', 'Credentials in cleartext, reversible or MD5: %s '
                         '(%s).' % (det, labels), weak[0]['ref'])
        else:
            self.cover(did, 'MG-07', False, no_ev('MG-07', 'no access credentials in the captured evidence'))

    # --- v1.2.0: secretos en la fuente y respaldos sin cifrar ---
    def secrets(self, dev):
        """SEC-01: una ocurrencia por tipo de secreto presente en la fuente (conteo y referencias, nunca el valor)."""
        did = dev.device_id
        by_type = collections.OrderedDict()
        for file_name, line, rtype, klass in dev.redactions:
            # C-05: el digest MD5 de VTP es derivado (no un secreto en claro): se redacta pero no cuenta en SEC-01
            if klass == CLASS_SECRET and rtype not in SEC01_EXCLUDED_TYPES:
                by_type.setdefault(rtype, []).append(ref(file_name, line))
        if not dev.redactions and not dev.config_blocks:
            self.cover(did, 'SEC-01', False, 'no configuration or secrets in the captured evidence')
            return
        self.cover(did, 'SEC-01', True, 'evaluated')
        storage = collections.defaultdict(set)
        for c in dev.creds:
            storage[c['type']].add(c['storage'])
        for rtype in sorted(by_type):
            refs = by_type[rtype]
            st = ', '.join(sorted(storage.get(rtype, []))) or 'redacted value'
            self.add('SEC-01', 'high', did, rtype, '%d secret value(s) of type %s in the delivered source '
                     '(storage: %s); they were redacted in this package.' % (len(refs), rtype, st),
                     ';'.join(refs[:10]) + (';...' if len(refs) > 10 else ''), conf=CONF_CONFIG)

    BACKUP_URL_RE = re.compile(r'(?<![a-z])(ftp|tftp|http)://', re.I)

    def backups(self, dev):
        """MG-10: respaldo de configuración por FTP, TFTP o HTTP (EEM, archive, kron, scheduler, commit-archive)."""
        did = dev.device_id
        if not dev.config_blocks:
            self.cover(did, 'MG-10', False, 'no configuration captured')
            return
        n0 = len(self.findings)
        self._mg10_scan(dev)
        ok = afirma_ausencia(dev, 'MG-10') or len(self.findings) > n0
        self.cover(did, 'MG-10', ok, 'evaluated' if ok else
                   motivo_sin_afirmar(dev, 'MG-10', PARTIAL_NO_EVIDENCE))

    def _mg10_scan(self, dev):
        did = dev.device_id
        for cb in dev.config_blocks:
            top = ''
            for ln, text in cb['lines']:
                st = text.strip()
                if text and not text[0].isspace():
                    top = st
                m = self.BACKUP_URL_RE.search(text)
                if not m:
                    continue
                ctx = None
                if re.search(r'\bcopy\b', st, re.I):
                    ctx = 'EEM/kron/scheduler (copy)' if re.match(r'^(?:action\s|cli\s|copy\s)', st) else 'copy'
                elif top.startswith('archive') and st.startswith('path '):
                    ctx = 'archive path'
                elif 'commit-archive' in st:
                    ctx = 'commit-archive'
                elif top.startswith('repository ') and st.startswith('url '):   # ISE
                    ctx = 'repository'
                if ctx:
                    self.add('MG-10', 'high', did, '%s %s' % (ctx, m.group(1).lower()),
                             'Configuration backup over unencrypted %s (%s).' % (m.group(1).upper(), ctx),
                             ref(cb['file'], ln), conf=CONF_CONFIG)

    def unsaved(self, dev):
        """MG-12 (1.8.0, R-10): la configuración en uso cambió después de la última vez que se guardó. Las marcas las
        compara analisis.config_saves; con 'unknown' no se evalúa."""
        did = dev.device_id
        state = dev.facts.get('unsaved_changes', 'unknown')
        if state == 'unknown':
            self.cover(did, 'MG-12', False, MOTIVO_SIN_GUARDADO)
            return
        self.cover(did, 'MG-12', True, 'evaluated')
        if state == 'yes':
            m = dev.facts['config_save_marks']
            self.add('MG-12', 'medium', did, 'running-config', 'Configuration changed at %s and last saved at %s: a '
                     'reload would lose the difference. Entering configuration mode without changing anything also '
                     'updates the first time.' % (m['changed'], m['saved']), m['ref'], conf=CONF_OUTPUT)

    def syslog_path(self, dev):
        """MG-13 (1.8.0, R-09): un servidor de syslog configurado al que no se llega: su interfaz está caída (ASA y FTD) o
        ninguna ruta lo contiene (IOS, IOS-XE y NX-OS). Lo decide analisis.syslog_paths."""
        did = dev.device_id
        servers = dev.facts.get('syslog_paths')
        if servers is None:
            self.cover(did, 'MG-13', False, 'only ASA, FTD, IOS, IOS-XE and NX-OS')
            return
        lost = [s for s in servers if s['path'] is False]
        reached = sum(1 for s in servers if s['path'])
        doubts = sorted(set(MOTIVOS_SYSLOG[s['why']] for s in servers if s['path'] is None))
        self.cover(did, 'MG-13', bool(lost or servers and not doubts),
                   'evaluated' if lost else '; '.join(doubts) or ('evaluated' if servers else MOTIVO_SIN_SYSLOG))
        unknown = len(servers) - len(lost) - reached
        tail = '%d of %d configured logging servers with a path%s.' % (
            reached, len(servers), ', %d not evaluated' % unknown if unknown else '')
        for s in lost:
            if 'iface' in s:
                obj = 'logging host %s %s' % (s['place'], s['server'])
                desc = 'Remote logging server %s uses interface %s (%s), which is %s' % (
                    s['server'], s['place'], s['iface'], s['state'])
            else:
                obj = 'logging host %s%s' % (s['server'], ' vrf ' + s['place'] if s['place'] else '')
                desc = 'No route in the captured routing table%s contains the remote logging server %s' % (
                    ' of VRF ' + s['place'] if s['place'] else '', s['server'])
            self.add('MG-13', 'medium', did, obj, '%s; %s' % (desc, tail), '%s;%s' % (s['ref'], s['line_ref']),
                     conf=CONF_OUTPUT)

    def _cfg_ref(self, dev):
        for cb in dev.config_blocks:
            if cb['complete']:
                return ref(cb['file'], cb['start'], cb['end'])
        for cb in dev.config_blocks:
            if cb.get('exclude') is not None:
                return ref(cb['file'], cb['start'], cb['end'])
        return ''

    # --- estado ---
    def state(self, dev):
        did = dev.device_id
        routing = [n for n in dev.neighbors if n['protocol'] in ('ospf', 'bgp')]
        if routing:
            self.cover(did, 'ST-01', True, 'evaluated')
            for n in routing:
                if n['protocol'] == 'ospf':
                    full = n['state'].upper().replace('-', '')
                    st = full.split('/')[0]
                    role = full.split('/')[1] if '/' in full else ''
                    if st not in ('FULL', '2WAY') or (st == '2WAY' and role in ('DR', 'BDR')):
                        self.add('ST-01', 'medium', did, n['neighbor_id'] or n['neighbor_ip'],
                                 'OSPF neighbor %s in state %s.' % (n['neighbor_id'], n['state']), n['ref'])
                else:
                    st = re.sub(r'\s+', '', n['state'] or '').lower()
                    if not n['established'] and st not in ('idle(admin)',):
                        self.add('ST-01', 'medium', did, n['neighbor_ip'], 'BGP neighbor %s (AS %s) with no prefixes: %s.'
                                 % (n['neighbor_ip'], n['remote_as'], n['state']), n['ref'])
        else:
            self.cover(did, 'ST-01', False, 'no OSPF/BGP neighbors captured')
        fo = dev.facts.get('failover')
        if fo and (fo.get('state') or fo.get('this') or fo.get('other')):
            self.cover(did, 'ST-02', True, 'evaluated')
            if fo['state'] in ('On', ''):
                hosts = [h for h in (fo.get('this'), fo.get('other')) if h]
                bad = [h for h in hosts if re.search(r'Failed|Cold Standby|Disabled', h['state'], re.I)]
                other = fo.get('other')
                estados = [g[1] for g in other['groups']] or [other['state']] if other else []
                if any(x not in ('Standby Ready', 'Active') for x in estados) and other not in bad:
                    bad.append(other)
                # Dentro de un contexto el texto no tiene muestra real (SUPUESTOS, P09-1): no llega a 'high'
                sev = 'medium' if any(h['role'].endswith(' context') for h in hosts) else 'high'
                if bad:
                    self.add('ST-02', sev, did, 'failover', 'Degraded failover: %s.'
                             % ', '.join('%s %s' % (h['role'], h['state']) for h in bad), fo['ref'])
                caidas = ['%s interface %s failed' % (h['role'], x) for h in hosts for x in h['caidas']]
                if caidas and not bad:
                    self.add('ST-02', sev, did, 'failover', 'Degraded failover: %s.' % ', '.join(caidas),
                             fo['ref'])
        else:
            self.cover(did, 'ST-02', False, 'no show failover')
        with_state = [r for r in dev.ifaces.values() if r['oper']]
        ha_sync = pfsync_degraded_iface(dev)
        if with_state:
            # 1.8.0: con la configuración cortada, un puerto caído puede tener ahí su 'shutdown' o su IP
            cortada = fuentes.incompletas(dev, 'ST-03', ('config',))
            dudas = [r['interface'] for r in dev.ifaces.values() if cortada and r['oper'] in ('down', 'notconnect') and
                     not r['admin'] and not any(seccion_entera(dev, x) for x in r['refs'])]
            self.cover(did, 'ST-03', not dudas, fuentes.PARTE + fuentes.motivo(cortada) if dudas else 'evaluated')
            for r in dev.ifaces.values():
                if r['interface'] in dudas:
                    continue
                if ha_sync and iface_key(r['interface']) == iface_key(ha_sync):
                    continue  # se reporta como HA-02 (alta disponibilidad degradada)
                ref_ = r.get('status_ref') or (r['refs'][0] if r['refs'] else '')
                if r['oper'] == 'err-disabled':
                    self.add('ST-03', 'low', did, r['interface'], 'Interface %s in err-disabled.' % r['interface'], ref_)
                elif (r['ipv4'] or r['nameif']) and r['admin'] not in ('down', 'disabled') and \
                        r['oper'] in ('down', 'notconnect'):
                    self.add('ST-03', 'low', did, r['interface'], 'Interface %s enabled, with an IP or nameif, with no '
                             'link (%s).' % (r['interface'], r.get('oper_detail') or r['oper']), ref_)
        else:
            self.cover(did, 'ST-03', False, 'no interface status')


def pfsync_degraded_iface(dev):
    """Interfaz de pfsync sin portadora con CARP en MASTER en todas las VIP (HA-02), o ''."""
    carp = dev.cfg.get('carp', [])
    pf = dev.facts.get('pfsync') or {}
    if dev.platform != 'pfsense' or not carp or not pf.get('syncdev'):
        return ''
    if not all(c['state'].upper() == 'MASTER' for c in carp):
        return ''
    rec = dev.ifaces.get(iface_key(pf['syncdev']))
    return pf['syncdev'] if rec is not None and rec['oper'] == 'down' else ''


def flow_rows(run):
    """Filas de flows.csv con dominios resueltos por zona (o por IP)."""
    out = []
    for key, acc in run.flows.items():
        device, sz, dz, sip, dip, proto, port, action, rule = key
        did = host_key(device)

        def dom(zone, ip):
            if zone:
                d, _s = run.resolver.resolve_zone(did, zone)
                if d != UNKNOWN_DOMAIN:
                    return d
            return run.resolver.by_ip(ip) if is_ipv4(ip) else UNKNOWN_DOMAIN

        out.append({'device': device, 'src_zone': sz, 'dst_zone': dz, 'src_domain': dom(sz, sip) or UNKNOWN_DOMAIN,
                    'dst_domain': dom(dz, dip) or UNKNOWN_DOMAIN, 'src_ip': sip, 'dst_ip': dip, 'protocol': proto,
                    'dst_port': port, 'app': ';'.join(sorted(acc['apps'])), 'action': action, 'rule': rule,
                    'connections': acc['connections'], 'initiator_bytes': acc['initiator_bytes'],
                    'responder_bytes': acc['responder_bytes'], 'first_seen': acc['first_seen'] or '',
                    'last_seen': acc['last_seen'] or '', 'ref': acc['ref'], 'device_id': did})
    out.sort(key=lambda r: (r['device'], r['src_zone'], r['dst_zone'], r['src_ip'], r['dst_ip'], r['protocol'],
                            str(r['dst_port']), r['action'], r['rule']))
    return out


def evaluate_checks(run, devices, flows):
    """Ejecuta todas las verificaciones; devuelve (hallazgos ordenados, cobertura)."""
    eng = CheckEngine(run)
    # 1.4.0: los equipos virtuales de las políticas ACP (PDF) solo llevan las verificaciones de firewall y FL-05
    acp_devs = [d for d in devices if d.platform == ACP_PLATFORM]
    devices_real = [d for d in devices if d.platform != ACP_PLATFORM]
    eng._acp = dict((d.device_id, {'disabled': set(str(r['numero']) if r['numero'] is not None else r['nombre']
                                                   for r in d.acp['reglas'] if r['disable'])}) for d in acp_devs)
    fw01_by_dev = collections.defaultdict(set)
    for dev in devices:
        views = build_rule_views(run, dev)
        run.rule_views[dev.device_id] = views
        eng.firewall(dev, views)
        eng.nat(dev)
        # D18: las reglas FW-01 del PDF cuentan para FL-03 en cada equipo destino de la política
        targets = [dev.device_id] + ([host_key(d) for d in dev.acp['destinos'] if d]
                                     if dev.platform == ACP_PLATFORM else [])
        for f in eng.findings:
            if f['check'] == 'FW-01' and f['device_id'] == dev.device_id:
                for v in views:
                    if v['object'] == f['object'] and v['name']:
                        for t in targets:
                            fw01_by_dev[t].add(v['name'])
    flows_by_dev = collections.defaultdict(list)
    for r in flows:
        flows_by_dev[r['device_id']].append(r)
    captured = set(d.device_id for d in devices)
    for dev in devices_real:
        eng.flows(dev.device_id, flows_by_dev.get(dev.device_id, []), fw01_by_dev[dev.device_id], True)
    for did in sorted(set(flows_by_dev) - captured):
        eng.flows(did, flows_by_dev[did], fw01_by_dev.get(did, set()), False)
    for dev in acp_devs:
        eng.acp_unused(dev, run.rule_views[dev.device_id], flows)
    for dev in devices_real:
        eng.mgmt(dev)
        eng.state(dev)
    for dev in devices_real:
        eng.secrets(dev)
        eng.backups(dev)
        eng.unsaved(dev)
        eng.syslog_path(dev)
        eng.clock(dev)
        eng.v12_checks(dev, devices_real)
    eng.cross_device(devices_real)
    eng.settle(devices_real)
    for dev in acp_devs:
        done = set(c['check'] for c in eng.coverage if c['device_id'] == dev.device_id)
        for c in CHECKS:
            if c not in done:
                eng.cover(dev.device_id, c, False, ACP_NA_FLOWS if c.startswith('FL-') else ACP_NA_REASON)
    check_idx = dict((c, i) for i, c in enumerate(CHECKS))
    grouped, items = group_findings(eng.findings)
    eng.coverage.sort(key=lambda c: (c['device_id'], check_idx[c['check']]))
    return grouped, items, eng.coverage


def group_findings(occurrences):
    """Un hallazgo por (equipo, verificación); cada ocurrencia va a finding_items con su evidencia."""
    sev_idx = dict((s, i) for i, s in enumerate(SEVERITIES))
    check_idx = dict((c, i) for i, c in enumerate(CHECKS))
    occurrences.sort(key=lambda f: (sev_idx[f['severity']], f['device_id'], check_idx[f['check']], f['object'],
                                    f['evidence_ref']))
    groups = collections.OrderedDict()
    for f in occurrences:
        groups.setdefault((f['device_id'], f['check']), []).append(f)
    keys = sorted(groups, key=lambda k: (min(sev_idx[f['severity']] for f in groups[k]), k[0], check_idx[k[1]]))
    grouped = []
    items = []
    for i, k in enumerate(keys, 1):
        occ = groups[k]
        fid = 'F-%04d' % i
        sev = min((f['severity'] for f in occ), key=lambda x: sev_idx[x])
        confs = _unique(f['confidence'] for f in occ)
        notes = _unique(f['domain_note'] for f in occ if f['domain_note'])
        refs = _unique(f['evidence_ref'] for f in occ if f['evidence_ref'])
        if len(occ) == 1:
            obj, desc = occ[0]['object'], occ[0]['description']
        else:
            objs = _unique(f['object'] for f in occ)
            obj = '%d occurrences' % len(occ)
            desc = '%s: %d occurrences (%s%s). Details in the occurrences table.' % (
                CHECKS[k[1]][0], len(occ), '; '.join(objs[:8]), '; ...' if len(objs) > 8 else '')
        grouped.append({'finding_id': fid, 'check': k[1], 'severity': sev, 'device_id': k[0], 'object': obj,
                        'description': desc, 'evidence_ref': ';'.join(refs[:12]) + (';...' if len(refs) > 12 else ''),
                        'recommendation_category': CHECKS[k[1]][1], 'domain_note': '; '.join(notes),
                        'condition': CHECKS[k[1]][0], 'confidence': occ[0]['confidence'] if occ else confs[0],
                        'occurrences': len(occ)})
        for j, f in enumerate(occ, 1):
            ev = f['evidence_ref'].split(';')[0] if f['evidence_ref'] else ''
            fname, _sep, line = ev.rpartition(':') if ':' in ev else (ev, '', '')
            item = dict(f)
            item.update({'item_id': '%s-%02d' % (fid, j), 'finding_id': fid, 'file': fname, 'line': line})
            items.append(item)
    return grouped, items
