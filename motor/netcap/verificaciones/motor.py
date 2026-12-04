# -*- coding: utf-8 -*-
"""CheckEngine, flow_rows, evaluate_checks y group_findings"""

import collections
import re

from ..constantes import (CHECKS, CLEAR_ADMIN_PORTS, CONF_CONFIG, CONF_INFERRED, CONF_OUTPUT, FIREWALL_PLATFORMS,
                          INDUSTRIAL_PORTS, INSECURE_HTTP, INSECURE_HTTP_TARGET_DOMAINS, INSECURE_PORTS,
                          SEC01_EXCLUDED_TYPES, SEVERITIES, UNKNOWN_DOMAIN, WEAK_CREDENTIAL_STORAGE)
from ..util import _unique, host_key, ref, si_no
from ..ipv4 import is_ipv4
from ..redaccion.reglas import CLASS_SECRET
from ..modelo import iface_key
from ..dominios import iface_domain
from ..politicas.acp import (ACP_DISABLED_NOTE, ACP_NA_FLOWS, ACP_NA_REASON, ACP_PLATFORM, acp_check_reason, acp_ref,
                             build_rule_views, compute_shadowing)
from .ayudas import (MOTIVO_FILTRO, _domain_note, _lower_severity, _pairs_cross, _unknown_involved,
                     afirma_ausencia, excluida_por_filtro, is_external_iface)
from .motor_v12 import CheckEngineV12


class CheckEngine(CheckEngineV12):
    """Evalúa el catálogo de verificaciones y produce hallazgos y cobertura."""

    def __init__(self, run):
        self.run = run
        self.findings = []
        self.coverage = []

    def add(self, check, severity, device_id, obj, desc, evidence, note='', conf=None):
        if conf is None:
            conf = CONF_CONFIG if check.startswith(('MG-', 'SEC-')) else CONF_OUTPUT
            if note and re.search(r'DESCONOCIDO|INFERIDO', note):
                conf = CONF_INFERRED
        acp = self.__dict__.get('_acp', {}).get(device_id)
        if acp is not None:
            # 1.4.0, único lugar para el equipo virtual de una política del PDF: confianza (D16) y reglas
            # marcadas "(disable)" (D14)
            inferred = check == 'FL-05' or bool(note and re.search(r'DESCONOCIDO|INFERIDO', note))
            conf = CONF_INFERRED if inferred else CONF_CONFIG
            if str(obj) in acp['disabled']:
                severity = 'informativa'
                note = '; '.join(x for x in (note, ACP_DISABLED_NOTE) if x)
        key = (check, device_id, str(obj), desc, severity)
        seen = self.__dict__.setdefault('_finding_keys', set())
        if key in seen:
            return
        seen.add(key)
        self.findings.append({'check': check, 'severity': severity, 'device_id': device_id, 'object': str(obj),
                              'description': desc, 'evidence_ref': evidence,
                              'recommendation_category': CHECKS[check][1], 'domain_note': note,
                              'confianza': conf})

    def cover(self, device_id, check, evaluated, reason):
        self.coverage.append({'device_id': device_id, 'check': check, 'evaluated': si_no(evaluated),
                              'reason': reason})

    # --- firewall ---
    def firewall(self, dev, views):
        did = dev.device_id
        is_fw = dev.platform in FIREWALL_PLATFORMS
        has_policy = bool(views)
        user_views = [v for v in views if v['category'] == 'user']
        noapl = 'no aplica: la plataforma no es firewall (ASA, FTD o pfSense)'
        nopol = 'sin política capturada (show access-list, show access-control-config o pfctl -s rules)'
        def vconf(v):
            note = _domain_note(v)
            if note and re.search(r'DESCONOCIDO|INFERIDO', note):
                return CONF_INFERRED
            rows = v.get('acl_rows') or []
            return CONF_CONFIG if rows and all(r.get('source') == 'config' for r in rows) else CONF_OUTPUT
        # FW-01
        acp = dev.platform == ACP_PLATFORM
        if is_fw and has_policy:
            self.cover(did, 'FW-01', True, acp_check_reason(dev, views, 'FW-01') if acp else 'evaluada')
            for v in user_views:
                if v['is_permit'] and v['any_any_ip']:
                    crit = (v['src_domains'] & {'IT', 'EXTERNAL'}) and ('OT' in v['dst_domains'])
                    sev = 'critica' if crit else 'alta'
                    pfr = v.get('pf')
                    if pfr:
                        # C-18: la regla sale de pfctl -sr; sin mapa de zonas, la interfaz en lugar de DESCONOCIDO
                        src = '/'.join(sorted(v['src_domains'] - {UNKNOWN_DOMAIN})) or \
                            ('interfaz %s' % pfr['interface'] if pfr['interface'] else 'cualquier interfaz')
                        dst = '/'.join(sorted(v['dst_domains'] - {UNKNOWN_DOMAIN})) or 'any'
                        note = 'sin mapa de zonas para la interfaz: se indica la interfaz de pfctl -sr' \
                            if UNKNOWN_DOMAIN in v['src_domains'] else ''
                        self.add('FW-01', sev, did, v['object'], 'Regla "%s" permite origen any, destino any y '
                                 'protocolo ip/any (%s -> %s).' % (v['name'] or v['object'], src, dst), v['ref'],
                                 note, conf=CONF_OUTPUT)
                        continue
                    self.add('FW-01', sev, did, v['object'],
                             'Regla "%s" permite origen any, destino any y protocolo ip/any (%s -> %s).'
                             % (v['name'] or v['object'], '/'.join(sorted(v['src_domains'])),
                                '/'.join(sorted(v['dst_domains']))), v['ref'], _domain_note(v), conf=vconf(v))
        else:
            self.cover(did, 'FW-01', False, noapl if not is_fw else nopol)
        # FW-02
        counters = [v for v in user_views if v['has_counters'] and not (
            v.get('acl_rows') and all(r.get('inactive') for r in v['acl_rows'] if r.get('row_type') == 'ace'))]
        if dev.platform == ACP_PLATFORM:
            self.cover(did, 'FW-02', False, 'no evaluable desde el PDF de la ACP (no trae contadores de aciertos); '
                       'ver FL-05')
        elif is_fw and counters:
            self.cover(did, 'FW-02', True, 'evaluada')
            for v in counters:
                if v['hits_acl'] == 0 and (v['hits_policy'] in (None, 0)):
                    self.add('FW-02', 'baja', did, v['object'], 'Regla de usuario "%s" con cero aciertos.'
                             % (v['name'] or v['object']), v['ref'])
        else:
            self.cover(did, 'FW-02', False, noapl if not is_fw else ('sin contadores de aciertos' if has_policy
                                                                      else nopol))
        # FW-03
        if acp and has_policy:
            # 1.4.0: ACE del PDF (las reglas "(disable)" y las que superan el tope no tienen ACE)
            self.cover(did, 'FW-03', True, acp_check_reason(dev, views, 'FW-03'))
            compute_shadowing([v for v in views if v['aces']])
            names = dict((v['object'], v['name']) for v in views)
            for v in user_views:
                if v['shadowed_by']:
                    self.add('FW-03', 'media', did, v['object'],
                             'Regla "%s" sombreada (%s) por: %s.' % (v['name'] or v['object'], v['shadow_kind'],
                                                                   ', '.join('%s "%s"' % (o, names.get(o, ''))
                                                                             for o in v['shadowed_by'])), v['ref'])
        elif dev.platform in ('cisco_asa', 'cisco_ftd') and has_policy and any(v['acl_rows'] for v in views):
            self.cover(did, 'FW-03', True, 'evaluada')
            compute_shadowing([v for v in views if v['acl_rows']])
            for v in user_views:
                if v['shadowed_by']:
                    self.add('FW-03', 'media', did, v['object'],
                             'Regla "%s" sombreada (%s) por: %s.' % (v['name'] or v['object'], v['shadow_kind'],
                                                                   ', '.join(v['shadowed_by'])), v['ref'])
        else:
            self.cover(did, 'FW-03', False, 'solo se evalúa en ACL de ASA/FTD' if is_fw or not has_policy else noapl)
        # FW-04 y FW-10
        if is_fw and has_policy:
            self.cover(did, 'FW-04', True, acp_check_reason(dev, views, 'FW-04') if acp else 'evaluada')
            self.cover(did, 'FW-10', True, acp_check_reason(dev, views, 'FW-10') if acp else 'evaluada')
            for v in user_views:
                unknown_pair = (v['src_domains'] == {UNKNOWN_DOMAIN} and v['dst_domains'] == {UNKNOWN_DOMAIN} and
                                v.get('src_zones') and v.get('dst_zones') and
                                set(v['src_zones']) != set(v['dst_zones']))
                if not v['is_permit'] or not (_pairs_cross(v['src_domains'], v['dst_domains']) or unknown_pair):
                    continue
                bad = []
                for proto, lo, hi in v['services']:
                    for p, port, name in INSECURE_PORTS:
                        if p == proto and lo <= port <= hi:
                            bad.append('%s/%d (%s)' % (p, port, name))
                    p, port, name = INSECURE_HTTP
                    if p == proto and lo <= port <= hi and (v['dst_domains'] & set(INSECURE_HTTP_TARGET_DOMAINS)):
                        bad.append('%s/%d (%s)' % (p, port, name))
                if bad:
                    sev = 'alta'
                    note = _domain_note(v)
                    if _unknown_involved(v['src_domains'], v['dst_domains']):
                        sev = _lower_severity(sev)
                    self.add('FW-04', sev, did, v['object'], 'Regla "%s" permite %s entre %s y %s.'
                             % (v['name'] or v['object'], ', '.join(sorted(set(bad))),
                                '/'.join(sorted(v['src_domains'])), '/'.join(sorted(v['dst_domains']))),
                             v['ref'], note)
                if (v['src_domains'] & {'IT', 'EXTERNAL'}) and 'OT' in v['dst_domains']:
                    ind = []
                    for proto, lo, hi in v['services']:
                        for p, port, name in INDUSTRIAL_PORTS:
                            if p == proto and lo <= port <= hi:
                                ind.append('%s/%d (%s)' % (p, port, name))
                    if ind:
                        self.add('FW-10', 'alta', did, v['object'], 'Regla "%s" permite puerto industrial %s hacia OT.'
                                 % (v['name'] or v['object'], ', '.join(sorted(set(ind)))), v['ref'], _domain_note(v))
        else:
            self.cover(did, 'FW-04', False, noapl if not is_fw else nopol)
            self.cover(did, 'FW-10', False, noapl if not is_fw else nopol)
        # FW-05 y FW-06 (FTD)
        logged = [v for v in user_views if v['logging'] is not None]
        if dev.platform in ('cisco_ftd', ACP_PLATFORM) and logged:
            self.cover(did, 'FW-05', True, acp_check_reason(dev, views, 'FW-05') if acp else 'evaluada')
            for v in logged:
                lg = dict((k, (val or '').lower()) for k, val in v['logging'].items())
                on = any(lg.get(k, '').startswith(('enabled', 'yes', 'true', 'on')) for k in ('dc', 'begin', 'end'))
                if v['is_permit'] and not on:
                    self.add('FW-05', 'media', did, v['object'], 'Regla de permiso "%s" sin registro (DC, Beginning '
                             'y End deshabilitados).' % (v['name'] or v['object']), v.get('acc_ref', v['ref']))
        else:
            self.cover(did, 'FW-05', False, 'solo FTD con show access-control-config' if is_fw else noapl)
        if (dev.platform == 'cisco_ftd' and dev.acc) or (acp and has_policy):
            self.cover(did, 'FW-06', True, acp_check_reason(dev, views, 'FW-06') if acp else 'evaluada')
            for v in user_views:
                if v['is_permit'] and _pairs_cross(v['src_domains'], v['dst_domains']) and not v['ips_policy']:
                    self.add('FW-06', 'media', did, v['object'], 'Regla "%s" permite tráfico entre dominios (%s -> %s) '
                             'sin política de intrusión.' % (v['name'] or v['object'],
                                                             '/'.join(sorted(v['src_domains'])),
                                                             '/'.join(sorted(v['dst_domains']))),
                             v.get('acc_ref', v['ref']), _domain_note(v))
        else:
            self.cover(did, 'FW-06', False, 'solo FTD con show access-control-config' if is_fw else noapl)
        # FW-09
        if dev.platform == 'cisco_ftd' and dev.acc and dev.acc.get('default_action'):
            self.cover(did, 'FW-09', True, 'evaluada')
            da = dev.acc['default_action']
            if re.search(r'allow|trust|monitor|intrusion prevention|network discovery', da, re.I):
                self.add('FW-09', 'critica', did, 'default action', 'Acción por defecto de la política "%s": %s.'
                         % (dev.acc.get('policy', ''), da), dev.acc.get('default_action_ref') or dev.acc['ref'])
        elif acp and dev.acp.get('accion_por_defecto'):
            self.cover(did, 'FW-09', True, 'evaluada desde el PDF (Default Action)')
            da = dev.acp['accion_por_defecto']
            if re.search(r'allow|trust|monitor|intrusion prevention|network discovery', da, re.I):
                self.add('FW-09', 'critica', did, 'default action', 'Acción por defecto de la política "%s": %s.'
                         % (dev.acp['politica'], da), acp_ref(dev.acp['referencia_defecto']))
        elif dev.platform == 'pfsense' and dev.pf_rules and 'pf_rules_full' not in dev.flags:
            self.cover(did, 'FW-09', False, 'reglas capturadas con filtro (pfctl -s rules | ...): no se puede afirmar '
                       'que falta la regla de bloqueo por defecto')
        elif dev.platform == 'pfsense' and dev.pf_rules:
            self.cover(did, 'FW-09', True, 'evaluada')
            has_default = any(r['action'] == 'block' and not r['quick'] and r['src'] == 'any' and r['dst'] == 'any'
                              and not r['interface'] and r['direction'] in ('in', '') for r in dev.pf_rules)
            if not has_default:
                self.add('FW-09', 'critica', did, 'default block', 'No hay regla de bloqueo por defecto de entrada.',
                         dev.pf_rules[0]['ref'])
        else:
            self.cover(did, 'FW-09', False, noapl if not is_fw else 'sin acción por defecto capturada')

    def nat(self, dev):
        did = dev.device_id
        run = self.run
        if dev.platform == ACP_PLATFORM:
            for c in ('FW-07', 'FW-08'):
                self.cover(did, c, False, 'no aplica: el PDF de la Access Control Policy no trae reglas NAT')
            return
        if dev.nat:
            self.cover(did, 'FW-07', True, 'evaluada')
            for n in dev.nat:
                static = n['type'] in ('static', 'rdr')
                mapped_dom = iface_domain(run, dev, n['mapped_if'])[0] if n['mapped_if'] else UNKNOWN_DOMAIN
                if n.get('section') == 'pf':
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
                if dt and dt != (n.get('dst_original') or '').strip() and real_dom == 'EXTERNAL' and \
                        mapped_dom != 'EXTERNAL':
                    # 'destination static' escrito desde la interfaz externa: el destino traducido queda expuesto
                    host_dom = run.resolver.by_ip(dt.split('/')[0]) if is_ipv4(dt.split('/')[0]) else None
                    host_dom = host_dom or mapped_dom
                    sev = 'critica' if host_dom == 'OT' else 'alta'
                    note = 'dominio DESCONOCIDO: se aplicó la severidad menor' if host_dom == UNKNOWN_DOMAIN else ''
                    self.add('FW-07', sev, did, '%s %s' % (n['section'], n['line']),
                             'NAT de destino expone %s (%s) hacia EXTERNAL como %s.'
                             % (dt, host_dom, n.get('dst_original') or ''), n['ref'], note)
                    continue
                if static and not identity and mapped_dom == 'EXTERNAL' and real_dom != 'EXTERNAL':
                    sev = 'critica' if real_dom == 'OT' else 'alta'
                    note = 'dominio DESCONOCIDO: se aplicó la severidad menor' if real_dom == UNKNOWN_DOMAIN else ''
                    self.add('FW-07', sev, did, '%s %s' % (n['section'], n['line']),
                             'NAT %s expone %s (%s) hacia EXTERNAL como %s.' % (n['type'], n.get('internal_host') or
                                                                              n['original'], real_dom, n['translated']
                                                                              if n.get('section') != 'pf'
                                                                              else n['original']),
                             n['ref'], note)
        else:
            self.cover(did, 'FW-07', False, 'sin reglas NAT capturadas (show nat detail / pfctl -s nat)')
        counted = [n for n in dev.nat if n.get('translate_hits') != '' and n.get('untranslate_hits') != '']
        if counted:
            self.cover(did, 'FW-08', True, 'evaluada')
            for n in counted:
                if n['translate_hits'] == 0 and n['untranslate_hits'] == 0:
                    self.add('FW-08', 'baja', did, '%s %s' % (n['section'], n['line']),
                             'Regla NAT %s %s sin traducciones en ningún sentido.' % (n['section'], n['line']), n['ref'])
        else:
            self.cover(did, 'FW-08', False, 'sin contadores de NAT' if dev.nat else 'sin reglas NAT capturadas')

    # --- flujos ---
    def flows(self, did, rows, fw01_names, captured):
        if not rows:
            for c in ('FL-01', 'FL-02', 'FL-03', 'FL-04'):
                if captured:
                    self.cover(did, c, False, 'sin eventos de conexión del FMC para el equipo')
            return
        for c in ('FL-01', 'FL-02', 'FL-03', 'FL-04'):
            self.cover(did, c, True, 'evaluada')
        blocked_pairs = collections.OrderedDict()
        for r in rows:
            allowed = r['action'] and not re.search(r'block|deny|drop|reset|reject', r['action'], re.I)
            obj = '%s -> %s/%s' % (r['src_ip'], r['dst_ip'], r['dst_port'])
            svc = (r['protocol'], r['dst_port'])
            if allowed:
                if r['src_domain'] in ('IT', 'EXTERNAL') and r['dst_domain'] == 'OT':
                    for p, port, name in INDUSTRIAL_PORTS:
                        if svc == (p, port):
                            self.add('FL-01', 'critica', did, obj, 'Flujo permitido %s/%s (%s) de %s a OT: %s conexiones '
                                     '(regla "%s").' % (p, port, name, r['src_domain'], r['connections'], r['rule']),
                                     r['ref'])
                for p, port, name in CLEAR_ADMIN_PORTS:
                    if svc == (p, port):
                        self.add('FL-02', 'alta', did, obj, 'Flujo permitido de administración en claro %s/%s (%s): %s '
                                 'conexiones.' % (p, port, name, r['connections']), r['ref'])
                if r['rule'] in fw01_names:
                    self.add('FL-03', 'alta', did, obj, 'Flujo permitido por la regla any-any "%s" (FW-01): %s '
                             'conexiones.' % (r['rule'], r['connections']), r['ref'])
            else:
                doms = (r['src_domain'], r['dst_domain'])
                if r['src_domain'] != r['dst_domain'] and any(d in ('OT', 'OT-DMZ') for d in doms):
                    k = (r['src_zone'], r['dst_zone'])
                    bp = blocked_pairs.setdefault(k, {'connections': 0, 'ref': r['ref'], 'doms': doms})
                    bp['connections'] += r['connections']
        for (sz, dz), bp in blocked_pairs.items():
            self.add('FL-04', 'informativa', did, '%s -> %s' % (sz, dz), 'Flujos bloqueados %s (%s) -> %s (%s): %s '
                     'conexiones.' % (sz, bp['doms'][0], dz, bp['doms'][1], bp['connections']), bp['ref'])

    def acp_unused(self, dev, views, flows):
        """FL-05 (1.4.0, D17): regla de la política del PDF sin conexiones en los eventos exportados del FMC de sus
        equipos destino. Solo reglas con registro activo (Beginning o End = Yes y Defense Center = Yes)."""
        did = dev.device_id
        dests = sorted(set(host_key(d) for d in dev.acp['destinos'] if d))
        rows = [r for r in flows if r['device_id'] in dests]
        if not rows:
            self.cover(did, 'FL-05', False, 'sin eventos de conexión del FMC de los equipos destino (%s)'
                       % (', '.join(dests) or 'el PDF no trae equipos destino'))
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
        self.cover(did, 'FL-05', True, 'evaluada (%d reglas con registro activo; %d sin registro activo no '
                   'evaluables; eventos de %s)' % (len(logged), len(user) - len(logged), ', '.join(sorted(seen))))
        period = '%s – %s' % (first or '?', last or '?')
        for v in logged:
            if by_rule.get(v['name'], 0) == 0:
                self.add('FL-05', 'baja', did, v['object'],
                         'Regla "%s" sin conexiones en los eventos exportados del FMC (%d eventos de %s; periodo %s).'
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
        nocfg = 'sin configuración capturada (show running-config / show configuration commands)'
        nofull = 'sin configuración completa (show running-config sin filtro y con su terminador)'
        noplat = 'no aplica o sin parser para la plataforma'
        partial = 'configuración parcial o filtrada: sin evidencia en lo capturado (no se afirma ausencia)'

        def no_ev(clave, otro):
            """Motivo de no evaluada: el fijo si el filtro de la captura pudo quitar las líneas (D26)."""
            return MOTIVO_FILTRO if excluida_por_filtro(dev, clave) else otro

        # MG-01
        if has_cfg and (cisco_fw or ios or edge):
            absent = afirma_ausencia(dev, 'MG-01')
            n0 = len(self.findings)
            for e in cfg['telnet_access']:
                self.add('MG-01', 'alta', did, e['value'], 'Telnet de administración permitido: "%s".' % e['value'], e['ref'])
            for ln in cfg['lines']:
                if ln['vty'] and ln['transport'] and any(x in ('telnet', 'all') for x in ln['transport']):
                    self.add('MG-01', 'alta', did, ln['name'], 'Líneas %s aceptan telnet (transport input %s).'
                             % (ln['name'], ' '.join(ln['transport'])), ln['ref'])
            for e in cfg['edgeos_services']:
                if e['svc'] == 'telnet':
                    self.add('MG-01', 'alta', did, 'service telnet', 'Servicio telnet habilitado.', e['ref'])
                    break
            if absent and plat == 'cisco_ios':
                # CHK-15: IOS clásico sin 'transport input' en las vty: el valor por defecto depende de la versión
                for ln in cfg['lines']:
                    if ln['vty'] and not ln['transport'] and not cfg['telnet_access']:
                        self.add('MG-01', 'media', did, ln['name'], 'Líneas %s sin transport input: en IOS clásico el '
                                 'valor por defecto puede aceptar telnet (verifique con show line).' % ln['name'],
                                 ln['ref'], conf=CONF_INFERRED)
            ok = absent or len(self.findings) > n0
            self.cover(did, 'MG-01', ok, 'evaluada' if ok else no_ev('MG-01', partial))
        else:
            self.cover(did, 'MG-01', False, nocfg if (cisco_fw or ios or edge or plat == 'unknown') else noplat)
        # MG-02
        if cisco_fw and has_cfg:
            self.cover(did, 'MG-02', True, 'evaluada')
            http_on = bool(cfg['http_server'])
            for kind in ('ssh', 'http'):
                for e in cfg[kind + '_access']:
                    if kind == 'http' and not http_on:
                        continue
                    anyorig = (e['net'] == '0.0.0.0' and e['mask'] == '0.0.0.0') or e['net'] in ('::/0', '0::0/0')
                    # v1.2.0: EXTERNAL por dominio, por IP pública o por contener el next-hop de la ruta por defecto
                    ext, ext_why = is_external_iface(self.run, dev, e['if'])
                    if anyorig or ext:
                        why = 'desde cualquier origen' if anyorig else 'por una interfaz EXTERNAL (%s)' % ext_why
                        self.add('MG-02', 'alta', did, e['value'], 'Administración %s %s: "%s".'
                                 % (kind.upper(), why, e['value']), e['ref'])
        elif ios and afirma_ausencia(dev, 'MG-02'):
            self.cover(did, 'MG-02', True, 'evaluada')
            for ln in cfg['lines']:
                if ln['vty'] and not ln['access_class'] and not (ln['transport'] == ['none']):
                    self.add('MG-02', 'alta', did, ln['name'], 'Líneas %s sin access-class.' % ln['name'], ln['ref'])
        elif edge and full:
            self.cover(did, 'MG-02', True, 'evaluada')
            local_fw = bool(cfg['edgeos_fw_local'])
            for svc in ('ssh', 'gui'):
                entries = [e for e in cfg['edgeos_services'] if e['svc'] == svc]
                if entries and not any(e['path'][:1] == ['listen-address'] for e in entries) and not local_fw:
                    self.add('MG-02', 'alta', did, 'service %s' % svc, 'Servicio %s sin listen-address y sin firewall '
                             'local: accesible desde cualquier origen.' % svc, entries[0]['ref'])
        else:
            self.cover(did, 'MG-02', False, (no_ev('MG-02', nofull) if (ios or edge) else nocfg)
                       if (cisco_fw or ios or edge or plat == 'unknown') else noplat)
        # MG-03
        if ios and has_cfg:
            for e in cfg['ios_http_server']:
                self.add('MG-03', 'media', did, 'ip http server', 'Servidor HTTP sin cifrar habilitado.', e['ref'])
            ok = afirma_ausencia(dev, 'MG-03') or bool(cfg['ios_http_server'])
            self.cover(did, 'MG-03', ok, 'evaluada' if ok else no_ev('MG-03', partial))
        else:
            self.cover(did, 'MG-03', False, nocfg if ios else 'solo IOS/IOS-XE')
        # MG-04
        if has_cfg or 'snmp_evidence' in dev.flags:
            if cfg['snmp_v12']:
                e = cfg['snmp_v12'][0]
                self.add('MG-04', 'media', did, 'snmp', 'SNMP v1/v2c con comunidad configurada (%d línea(s)).'
                         % len(cfg['snmp_v12']), e['ref'])
            ok = afirma_ausencia(dev, 'MG-04') or 'snmp_evidence' in dev.flags or \
                bool(cfg['snmp_v12'] or cfg['snmp_v3'])
            self.cover(did, 'MG-04', ok, 'evaluada' if ok else no_ev('MG-04', partial))
        else:
            self.cover(did, 'MG-04', False, nocfg)
        # MG-05
        fxos_time = (dev.facts.get('time_source') or {}).get('value', '').upper() == 'FXOS'
        filtered = dev.config_scope() == 'filtrada'
        absent = afirma_ausencia(dev, 'MG-05')
        if not full and 'ntp_assoc' in dev.flags and not dev.ntp_assoc and fxos_time:
            # ASA en un chasis Firepower: la hora y el NTP se configuran en FXOS; la salida vacía es lo esperado
            self.cover(did, 'MG-05', False, 'la hora viene de FXOS (show clock detail): el NTP se configura en el '
                       'chasis; capture show ntp en FXOS')
        elif absent or 'ntp_assoc' in dev.flags or (filtered and cfg['ntp_servers']):
            self.cover(did, 'MG-05', True, 'evaluada')
            if absent and not cfg['ntp_servers']:
                self.add('MG-05', 'media', did, 'ntp', 'Sin servidor NTP en la configuración completa.' if full else
                         'Sin servidor NTP en la configuración (capturada con un filtro que no quita esas líneas).',
                         self._cfg_ref(dev))
            elif 'ntp_assoc' in dev.flags and not dev.ntp_assoc:
                # D30: también con el comando abreviado ('sh nt as'), por el parser que lo leyó
                ref_ = next((ref(c['file'], c['line_start'], c['line_end']) for c in dev.commands
                             if c.get('parser') in ('parse_ntp', 'parse_ros_ntp', 'parse_aireos_time') or
                             re.search(r'\bntp\b|ntp client|show time', c['command'], re.I)), '')
                self.add('MG-05', 'media', did, 'ntp', 'Sin asociaciones NTP (la salida de NTP no muestra servidores).',
                         ref_, conf=CONF_OUTPUT)
        else:
            self.cover(did, 'MG-05', False, no_ev('MG-05', nofull))
        # MG-06
        absent = afirma_ausencia(dev, 'MG-06')
        if absent or (filtered and cfg['logging_hosts']):
            self.cover(did, 'MG-06', True, 'evaluada')
            if absent and not cfg['logging_hosts']:
                self.add('MG-06', 'media', did, 'logging', 'Sin servidor de registro remoto en la configuración completa.'
                         if full else 'Sin servidor de registro remoto en la configuración (capturada con un filtro '
                         'que no quita esas líneas).', self._cfg_ref(dev))
        else:
            self.cover(did, 'MG-06', False, no_ev('MG-06', nofull))
        # MG-07
        logins = [c for c in dev.creds if c['kind'] == 'login']
        if logins:
            self.cover(did, 'MG-07', True, 'evaluada')
            weak = [c for c in logins if c['storage'] in WEAK_CREDENTIAL_STORAGE]
            if weak:
                cnt = collections.Counter(c['storage'] for c in weak)
                det = ', '.join('%s=%d' % (k, cnt[k]) for k in sorted(cnt))
                labels = ', '.join(sorted(set(c['label'] for c in weak)))
                self.add('MG-07', 'media', did, 'credenciales', 'Credenciales en texto claro, reversibles o MD5: %s '
                         '(%s).' % (det, labels), weak[0]['ref'])
        else:
            self.cover(did, 'MG-07', False, no_ev('MG-07', 'sin credenciales de acceso en la evidencia capturada'))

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
            self.cover(did, 'SEC-01', False, 'sin configuración ni secretos en la evidencia capturada')
            return
        self.cover(did, 'SEC-01', True, 'evaluada')
        storage = collections.defaultdict(set)
        for c in dev.creds:
            storage[c['type']].add(c['storage'])
        for rtype in sorted(by_type):
            refs = by_type[rtype]
            st = ', '.join(sorted(storage.get(rtype, []))) or 'valor redactado'
            self.add('SEC-01', 'alta', did, rtype, '%d valor(es) secreto(s) de tipo %s en la fuente entregada '
                     '(almacenamiento: %s); se redactaron en este paquete.' % (len(refs), rtype, st),
                     ';'.join(refs[:10]) + (';...' if len(refs) > 10 else ''), conf=CONF_CONFIG)

    BACKUP_URL_RE = re.compile(r'(?<![a-z])(ftp|tftp|http)://', re.I)

    def backups(self, dev):
        """MG-10: respaldo de configuración por FTP, TFTP o HTTP (EEM, archive, kron, scheduler, commit-archive)."""
        did = dev.device_id
        if not dev.config_blocks:
            self.cover(did, 'MG-10', False, 'sin configuración capturada')
            return
        n0 = len(self.findings)
        self._mg10_scan(dev)
        ok = afirma_ausencia(dev, 'MG-10') or len(self.findings) > n0
        self.cover(did, 'MG-10', ok, 'evaluada' if ok else
                   MOTIVO_FILTRO if excluida_por_filtro(dev, 'MG-10') else
                   'configuración parcial o filtrada: sin evidencia en lo capturado (no se afirma ausencia)')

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
                if ctx:
                    self.add('MG-10', 'alta', did, '%s %s' % (ctx, m.group(1).lower()),
                             'Respaldo de configuración por %s sin cifrar (%s).' % (m.group(1).upper(), ctx),
                             ref(cb['file'], ln), conf=CONF_CONFIG)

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
            self.cover(did, 'ST-01', True, 'evaluada')
            for n in routing:
                if n['protocol'] == 'ospf':
                    full = n['state'].upper().replace('-', '')
                    st = full.split('/')[0]
                    role = full.split('/')[1] if '/' in full else ''
                    if st not in ('FULL', '2WAY') or (st == '2WAY' and role in ('DR', 'BDR')):
                        self.add('ST-01', 'media', did, n['neighbor_id'] or n['neighbor_ip'],
                                 'Vecino OSPF %s en estado %s.' % (n['neighbor_id'], n['state']), n['ref'])
                else:
                    st = re.sub(r'\s+', '', n['state'] or '').lower()
                    if not n['established'] and st not in ('idle(admin)',):
                        self.add('ST-01', 'media', did, n['neighbor_ip'], 'Vecino BGP %s (AS %s) sin prefijos: %s.'
                                 % (n['neighbor_ip'], n['remote_as'], n['state']), n['ref'])
        else:
            self.cover(did, 'ST-01', False, 'sin vecinos OSPF/BGP capturados')
        fo = dev.facts.get('failover')
        if fo and (fo.get('state') or fo.get('this') or fo.get('other')):
            self.cover(did, 'ST-02', True, 'evaluada')
            if fo['state'] in ('On', ''):
                hosts = [h for h in (fo.get('this'), fo.get('other')) if h]
                bad = [h for h in hosts if re.search(r'Failed|Cold Standby|Disabled', h['state'], re.I)]
                other = fo.get('other')
                if other and other['state'] not in ('Standby Ready', 'Active') and other not in bad:
                    bad.append(other)
                if bad:
                    self.add('ST-02', 'alta', did, 'failover', 'Failover degradado: %s.'
                             % ', '.join('%s %s' % (h['role'], h['state']) for h in bad), fo['ref'])
        else:
            self.cover(did, 'ST-02', False, 'sin show failover')
        with_state = [r for r in dev.ifaces.values() if r['oper']]
        ha_sync = pfsync_degraded_iface(dev)
        if with_state:
            self.cover(did, 'ST-03', True, 'evaluada')
            for r in dev.ifaces.values():
                if ha_sync and iface_key(r['interface']) == iface_key(ha_sync):
                    continue  # se reporta como HA-02 (alta disponibilidad degradada)
                ref_ = r.get('status_ref') or (r['refs'][0] if r['refs'] else '')
                if r['oper'] == 'err-disabled':
                    self.add('ST-03', 'baja', did, r['interface'], 'Interfaz %s en err-disabled.' % r['interface'], ref_)
                elif (r['ipv4'] or r['nameif']) and r['admin'] not in ('down', 'disabled') and \
                        r['oper'] in ('down', 'notconnect'):
                    self.add('ST-03', 'baja', did, r['interface'], 'Interfaz %s habilitada, con IP o nameif, sin '
                             'enlace (%s).' % (r['interface'], r.get('oper_detail') or r['oper']), ref_)
        else:
            self.cover(did, 'ST-03', False, 'sin estado de interfaces')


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
        eng.clock(dev)
        eng.v12_checks(dev, devices_real)
    eng.cross_device(devices_real)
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
        confs = _unique(f['confianza'] for f in occ)
        notes = _unique(f['domain_note'] for f in occ if f['domain_note'])
        refs = _unique(f['evidence_ref'] for f in occ if f['evidence_ref'])
        if len(occ) == 1:
            obj, desc = occ[0]['object'], occ[0]['description']
        else:
            objs = _unique(f['object'] for f in occ)
            obj = '%d ocurrencias' % len(occ)
            desc = '%s: %d ocurrencias (%s%s). Detalle en Ocurrencias.' % (
                CHECKS[k[1]][0], len(occ), '; '.join(objs[:8]), '; ...' if len(objs) > 8 else '')
        grouped.append({'finding_id': fid, 'check': k[1], 'severity': sev, 'device_id': k[0], 'object': obj,
                        'description': desc, 'evidence_ref': ';'.join(refs[:12]) + (';...' if len(refs) > 12 else ''),
                        'recommendation_category': CHECKS[k[1]][1], 'domain_note': '; '.join(notes),
                        'condicion': CHECKS[k[1]][0], 'confianza': occ[0]['confianza'] if occ else confs[0],
                        'ocurrencias': len(occ)})
        for j, f in enumerate(occ, 1):
            ev = f['evidence_ref'].split(';')[0] if f['evidence_ref'] else ''
            fname, _sep, line = ev.rpartition(':') if ':' in ev else (ev, '', '')
            item = dict(f)
            item.update({'item_id': '%s-%02d' % (fid, j), 'finding_id': fid, 'file': fname, 'line': line})
            items.append(item)
    return grouped, items
