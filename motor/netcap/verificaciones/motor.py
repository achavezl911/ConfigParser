# -*- coding: utf-8 -*-
"""CheckEngine, evaluate_checks y group_findings"""

import collections
import re

from .. import fuentes, resguardo
from ..constantes import (CHECKS, CONF_CONFIG, CONF_INFERRED, CONF_OUTPUT, DOMAINS, SEC01_EXCLUDED_TYPES, SEVERITIES,
                          TECH_SECTION_RE, UNKNOWN_DOMAIN, is_show_tech)
from ..entradas import FileInfo, clean_line, iter_file_lines
from ..modelo import _ref_inside, determine_platform
from ..politicas.acp import ACP_DISABLED_NOTE, ACP_NA_FLOWS, ACP_NA_REASON, ACP_PLATFORM, build_rule_views
from ..redaccion.reglas import CLASS_CANDIDATE, CLASS_SECRET
from ..resguardo import arrastrar, enteros, entre_equipos, por_equipo, revisar, sin_apoyo
from ..util import _unique, host_key, ref, si_no
from .acceso_ot import AccesoOT
from .administracion import Administracion, capturados_sin_lector
from .ayudas import INFERRED_NOTE_RE, MOTIVO_FILTRO
from .cortafuegos import Cortafuegos, RULE_FIRES, UNRESOLVED
from .eventos import Eventos
from .motor_v12 import CheckEngineV12
from .nat import Nat
from .tuneles import Tuneles

# 1.8.0 (docs/ARQUITECTURA.md §21.7): una regla que solo da el hallazgo con lo desconocido como cualquier cosa no se evaluó
PARTLY = fuentes.PARTE
NO_DOMAIN = 'without a domain'
NAMED_RULES = 8


class CheckEngine(Administracion, Cortafuegos, AccesoOT, Nat, Eventos, Tuneles, CheckEngineV12):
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

    def say_saved(self, devices):
        """1.8.0 (M2): sin una configuración en uso se evalúa la guardada; si está cortada, por lo que no alcanza a mostrar. Lo dicen
        las verificaciones que la miran y los hallazgos que salen de ella."""
        for dev in devices:
            dice = [t for k, t in (('config_saved', fuentes.DE_GUARDADA), ('config_saved_rest', fuentes.RESTO_GUARDADA)) if k in dev.flags]
            for c in self.coverage if dice else ():
                if c['device_id'] == dev.device_id and 'config' in fuentes.USA.get(c['check'], ()) and (
                        c['evaluated'] == 'yes' or dice == [fuentes.RESTO_GUARDADA] and c['reason'].startswith(fuentes.PARTE)):
                    c['reason'] += dice[0]
            guardadas = [(cb['file'], cb['start'], cb['end']) for cb in dev.config_blocks if cb.get('startup')]
            for f in self.findings if dice else ():
                if f['device_id'] == dev.device_id and any(_ref_inside(f['evidence_ref'], *donde) for donde in guardadas):
                    f['description'] += fuentes.EN_GUARDADA

    def say_unread(self, devices):
        """1.8.0 (D-66, D-114, D-132): una verificación sin evaluar nombra los comandos que se capturaron con su dato y que ningún
        lector leyó: sin eso, el motivo diría que faltan. Un show tech-support que no se pudo separar los trae todos. Si el motivo es
        el filtro de la configuración, no dice que falte un comando, y con él se pide su salida (comandos_faltantes)."""
        by = dict((d.device_id, d) for d in devices)
        tech = dict((k, sorted(set(c['command'] for c in tech_sin_leer(self.run, d)))) for k, d in by.items())
        for did, cmds in tech.items():
            for cmd in cmds:
                self.run.warn('Device %s: "%s" has fewer than two sections that could be read; capture its commands one by one'
                              % (did, cmd))
        for c in self.coverage:
            if c['evaluated'] == 'yes' or c['device_id'] not in by or c['reason'] == MOTIVO_FILTRO:
                continue
            otra = c['reason'].startswith(('only ', 'not applicable', 'requires '))   # no se evalúa por otra cosa
            enteros = tech[c['device_id']] if c['check'] in fuentes.USA and not otra else []
            faltan = [x for x in _unique(capturados_sin_lector(by[c['device_id']], c['check']) + enteros)
                      if x + ': ' not in c['reason']]
            if faltan:
                c['reason'] += '; captured but not read: ' + ', '.join(faltan)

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

    @staticmethod
    def rules_in_doubt(check, views):
        """Las reglas que no se pudieron evaluar: (con algo sin resolver, sin dominio)."""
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
        return unresolved, no_domain

    def cover_rules(self, device_id, check, views, base='evaluated', *groups):
        """Cobertura de una verificación que mira regla por regla: cuenta y nombra las que no se pudieron evaluar, después de
        otros grupos (reglas, por qué)."""
        unresolved, no_domain = self.rules_in_doubt(check, views)
        self.cover_partly(device_id, check, base, *(groups + ((unresolved, UNRESOLVED), (no_domain, NO_DOMAIN))))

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

    # --- v1.2.0: secretos en la fuente y respaldos sin cifrar ---
    def secrets(self, dev):
        """SEC-01: una ocurrencia por tipo de secreto presente en la fuente (conteo y referencias, nunca el valor)."""
        did = dev.device_id
        by_type = collections.OrderedDict()
        for file_name, line, rtype, klass in dev.redactions:
            # C-05: el digest MD5 de VTP es derivado (no un secreto en claro): se redacta pero no cuenta en SEC-01
            if klass == CLASS_SECRET and rtype not in SEC01_EXCLUDED_TYPES:
                by_type.setdefault(rtype, []).append(ref(file_name, line))
        # 1.6.1: lo que podría ser un nombre no es un secreto hallado ni prueba de que se revisó una configuración
        if all(r[3] == CLASS_CANDIDATE for r in dev.redactions) and not dev.config_blocks:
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


def _any_any_dudosa(v):
    """True si la regla solo es any-any en su lectura más amplia: algo de ella no se pudo leer."""
    w = v.get('wide')
    return bool(w) and v['category'] == 'user' and w['is_permit'] and w['any_any_ip'] and not v['any_any_ip']


def tech_sin_leer(run, dev):
    """1.8.0 (D-66): los show tech-support cuyo texto no se pudo separar. Con los guiones de siempre, el formato se conoce; con los
    acentos graves de NX-OS [supuesto] hacen falta dos secciones con lector; sin ningún encabezado, no se leyó nada."""
    out = []
    tech = [c for c in dev.commands if c['status'] == 'control' and is_show_tech(c['command']) and not re.search(r'[|>]', c['command'])]
    for c in tech:
        info = next((f for f in run.files if f.name == c['file']), None)
        hasta = min([x['line_start'] for x in tech if x['file'] == c['file'] and x['line_start'] > c['line_start']] or [float('inf')])
        suyos = dict((x['line_start'], x) for x in dev.commands if x['file'] == c['file'] and c['line_start'] < x['line_start'] < hasta)
        sin_contar = FileInfo(c['file'], '')
        titulos = [(m, suyos[n]) for n, t, _ in (iter_file_lines(info) if info is not None and suyos else ()) if n in suyos
                   for m in [TECH_SECTION_RE.match(clean_line(t, sin_contar)[0].rstrip())] if m]
        propias = (c['line_end'] or c['line_start']) - c['line_start']
        if all(m.group('nx') for m, _ in titulos) and sum(1 for _, x in titulos if x['parser']) < 2 and (titulos or propias > 3):
            out.append(c)
    return out


def hallazgos_de(run, dev, parte):
    """1.8.0 (M2): cuántos hallazgos da por sí sola una captura, por gravedad, para elegir entre dos que se contradicen cuando no se
    sabe cuál es posterior. `parte` es un equipo que solo la leyó a ella; lo demás sale del equipo."""
    parte.device_id = dev.device_id
    if parte.config_blocks:
        parte.acl_rows = parte.cfg.get('acl_config_rows', [])
    else:
        parte.ifaces = dict((k, dict(rec)) for k, rec in dev.ifaces.items())
        parte.flags = parte.flags | dev.flags
        parte.config_blocks, parte.objects = dev.config_blocks, dev.objects
    parte.prompt_families, parte.platform_hits = dev.prompt_families, dev.platform_hits | parte.platform_hits
    parte.platform = determine_platform(parte)
    dev.platform = parte.platform   # C-15: con esto se leen sus filas de zones_map; finalize_device repite las dos cosas
    run.resolver.learn(dev)
    for rec in parte.ifaces.values():
        rec['domain'], rec['domain_source'] = run.resolver.resolve_iface(dev.device_id, rec)
    eng, notas = CheckEngine(run), list(run.counter_notes)
    views = build_rule_views(run, parte)
    eng.firewall(parte, views)
    eng.ot_access(parte, views)
    eng.nat(parte)
    eng.state(parte)
    if parte.config_blocks is not dev.config_blocks:
        eng.mgmt(parte)
        eng._fw11_fw12(parte)
    run.counter_notes[:] = notas
    return tuple(sum(f['severity'] == s for f in eng.findings) for s in SEVERITIES)


def evaluate_checks(run, devices, flows):
    """Ejecuta todas las verificaciones; devuelve (hallazgos ordenados, cobertura)."""
    eng = CheckEngine(run)
    # 1.4.0: los equipos virtuales de las políticas ACP (PDF) solo llevan las verificaciones de firewall y FL-05
    acp_devs = [d for d in devices if d.platform == ACP_PLATFORM]
    devices_real = [d for d in devices if d.platform != ACP_PLATFORM]
    eng._acp = dict((d.device_id, {'disabled': set(str(r['numero']) if r['numero'] is not None else r['nombre']
                                                   for r in d.acp['reglas'] if r['disable'])}) for d in acp_devs)
    fw01_by_dev, dudosas, nombres = (collections.defaultdict(set) for _x in range(3))
    with_policy = set()   # equipos con política capturada: la suya o la de un PDF que los nombra

    def nombrar(dev, views, targets):
        """Lo que FL-03 necesita saber de la política en cada equipo de `targets`."""
        if views:
            with_policy.update(targets)
        for t in targets:
            nombres[t].update(v['name'] for v in views if v['name'] and v['action'])   # sin acción, la regla está cortada
            dudosas[t].update(str(v['name'] or v['object']) for v in views if _any_any_dudosa(v))
        for f in eng.findings:
            if f['check'] == 'FW-01' and f['device_id'] == dev.device_id:
                for v in views:
                    if v['object'] == f['object'] and v['name']:
                        for t in targets:
                            fw01_by_dev[t].add(v['name'])
    # 1.8.0 (C-18): cada grupo de cada equipo, con resguardo: si uno falla, lo suyo no queda evaluado y los demás siguen
    con_eventos = set(r['device_id'] for r in flows)
    for dev in devices:
        did = dev.device_id
        run.rule_views[did] = []
        bien, views = por_equipo(run, resguardo.VISTAS, did, build_rule_views, run, dev)
        if bien:
            run.rule_views[did] = views
        # D18: las reglas FW-01 del PDF cuentan para FL-03 en cada equipo destino de la política
        targets = [did] + ([host_key(d) for d in dev.acp['destinos'] if d] if dev.platform == ACP_PLATFORM else [])
        bien = revisar(run, eng, resguardo.G_REGLAS, did, eng.firewall, dev, run.rule_views[did]) and bien
        revisar(run, eng, resguardo.G_REGLAS_OT, did, eng.ot_access, dev, run.rule_views[did])
        # D-12: FW-13 y FW-14 también miran regla por regla
        revisar(run, eng, resguardo.G_SIN_APLICAR, did, eng.unapplied_acls, dev, run.rule_views[did])
        revisar(run, eng, resguardo.G_NAT, did, eng.nat, dev)
        bien = por_equipo(run, resguardo.G_NOMBRES, did, nombrar, dev, run.rule_views[did], targets)[0] and bien
        if not bien or not enteros(run, [dev]):   # sin sus reglas any-any, los eventos de esos equipos no se comparan con ellas
            arrastrar(run, resguardo.G_NOMBRES, con_eventos & set(targets), ((resguardo.FALTA, ('FL-03',)),))
    flows_by_dev = collections.defaultdict(list)
    for r in flows:
        flows_by_dev[r['device_id']].append(r)
    captured = [d.device_id for d in devices_real]
    for did in captured + sorted(set(flows_by_dev) - set(d.device_id for d in devices)):
        revisar(run, eng, resguardo.G_EVENTOS, did, eng.flows, did, flows_by_dev.get(did, []),
                fw01_by_dev[did] if did in with_policy else None, did in captured, dudosas[did], nombres[did])
        revisar(run, eng, resguardo.G_EVENTOS_OT, did, eng.flows_ot, did, flows_by_dev.get(did, []), did in captured)
    for dev in acp_devs:
        revisar(run, eng, resguardo.G_SIN_USO, dev.device_id, eng.acp_unused, dev, run.rule_views[dev.device_id], flows)
    for dev in devices_real:
        revisar(run, eng, resguardo.G_ADMIN, dev.device_id, eng.mgmt, dev)
        revisar(run, eng, resguardo.G_ESTADO, dev.device_id, eng.state, dev)
    for dev in devices_real:
        for paso, grupo in ((resguardo.G_SECRETOS, eng.secrets), (resguardo.G_RESPALDOS, eng.backups),
                            (resguardo.G_GUARDADO, eng.unsaved), (resguardo.G_SYSLOG, eng.syslog_path),
                            (resguardo.G_RELOJ, eng.clock)):
            revisar(run, eng, paso, dev.device_id, grupo, dev)
        revisar(run, eng, resguardo.G_V12, dev.device_id, eng.v12_checks, dev, devices_real)
    por_equipo(run, resguardo.CRUCE, None, eng.cross_device, enteros(run, devices_real, resguardo.REVISIONES))
    for dev in devices_real:   # RT-04 no compara equipos
        revisar(run, eng, resguardo.G_TUNELES, dev.device_id, eng.rt04, [dev])
    for dev in devices_real:
        por_equipo(run, resguardo.GUARDADA, dev.device_id, eng.say_saved, [dev])
    entre_equipos(run, resguardo.COBERTURA, eng.settle, devices_real)
    lineas = len(run.logs)
    entre_equipos(run, resguardo.COBERTURA, eng.say_unread, devices_real, antes=lambda: run.logs.__delitem__(slice(lineas, None)))
    for dev in acp_devs:
        done = set(c['check'] for c in eng.coverage if c['device_id'] == dev.device_id)
        for c in CHECKS:
            if c not in done:
                eng.cover(dev.device_id, c, False, ACP_NA_FLOWS if c.startswith('FL-') else ACP_NA_REASON)
    check_idx = dict((c, i) for i, c in enumerate(CHECKS))
    grouped, items = group_findings(sin_apoyo(run, eng.findings))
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
