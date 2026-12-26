# -*- coding: utf-8 -*-
"""Plano de administración: MG-01 a MG-07, MG-10, MG-12 y MG-13"""

import collections
import re

from .. import fuentes
from ..constantes import CONF_CONFIG, CONF_INFERRED, CONF_OUTPUT, WEAK_CREDENTIAL_STORAGE
from ..util import ref
from .ayudas import (MOTIVOS_SYSLOG, MOTIVO_SIN_GUARDADO, MOTIVO_SIN_SYSLOG, afirma_ausencia, is_external_iface,
                     motivo_sin_afirmar, seccion_entera, sin_cierre)


# Motivo de no evaluada de una verificación de ausencia con configuración parcial o filtrada
PARTIAL_NO_EVIDENCE = 'partial or filtered configuration: no evidence in the capture (absence is not asserted)'


class Administracion(object):
    """Métodos de CheckEngine: Plano de administración: MG-01 a MG-07, MG-10, MG-12 y MG-13."""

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
            local_fw, duda = (True, '') if cfg['edgeos_fw_local'] else self._zona_local(dev)
            abiertos = []
            for svc in ('ssh', 'gui'):
                entries = [e for e in cfg['edgeos_services'] if e['svc'] == svc]
                if entries and not any(e['path'][:1] == ['listen-address'] for e in entries) and not local_fw:
                    abiertos.append((svc, entries[0]['ref']))
            duda = abiertos and duda   # solo cuenta si cambia lo que se dice
            self.cover(did, 'MG-02', not duda, fuentes.PARTE + duda if duda else 'evaluated')
            for svc, r in () if duda else abiertos:
                self.add('MG-02', 'high', did, 'service %s' % svc, 'Service %s without listen-address and without a '
                         'local firewall: reachable from any source.' % svc, r)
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
            if ok and cfg['snmp_v12'] and cfg['ros_snmp'] and not any(e.get('enabled') for e in cfg['ros_snmp']):
                self.cover(did, 'MG-04', False, fuentes.PARTE + 'capture /snmp print to confirm that SNMP is enabled')
            else:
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
