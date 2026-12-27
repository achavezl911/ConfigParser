# -*- coding: utf-8 -*-
"""CheckEngineV12: verificaciones añadidas en la 1.2.0"""

import collections
import re

from ..constantes import CONF_CONFIG, CONF_INFERRED, CONF_NOT_CONCLUSIVE, CONF_OUTPUT
from ..util import human_seconds
from .ayudas import (MOTIVO_MARCA_SIN_REFERENCIA, MOTIVO_NTP_DUDOSO, MOTIVO_SIN_REFERENCIA, MOTIVO_SOLO_NTP, _opt,
                     afirma_ausencia, motivo_sin_afirmar, rancid_without_snmp_community)
from .borde import Borde
from .capa2 import Capa2
from .estado import Estado
from .rutas import Rutas
from .usos_acl import nombres_y_usos, sin_acl_de_entrada
from .vpn import Vpn

# 1.5.0 (D27): de dónde salió la referencia de hora del desfase (MG-11), en el texto del hallazgo
CLOCK_REF_SOURCES = {'anotacion': 'the UTC time annotated by the capture tool after show clock',
                     'prefijo': 'the timestamp with time zone on the show clock line',
                     'encabezado': 'the timestamp with time zone in the file header',
                     'nombre': 'the timestamp in the file name'}


# 1.8.0 (R-09): un equipo recién reiniciado tarda varios minutos en elegir servidor
NTP_SETTLE_MINUTES = 30
_UPTIME_UNITS = (('y', 525600), ('w', 10080), ('d', 1440), ('h', 60), ('m', 1), ('s', 1 / 60.0))


def uptime_minutes(text):
    """Minutos de un uptime como lo escribe cada equipo ('1 week, 2 days', '5 mins 30 secs', '0 day(s), 3 hour(s)',
    '1w2d03:04:05', '3:45'), o None si no se entiende."""
    text = (text or '').lower()
    out = [int(n) * next((k for p, k in _UPTIME_UNITS if u.startswith(p)), 0)
           for n, u in re.findall(r'(\d+)\s*([ywdhms][a-z]*)', text)]
    m = re.search(r'(\d+):(\d\d)(?::(\d\d))?', text)
    if m:
        out.append(int(m.group(1)) * 60 + int(m.group(2)) + int(m.group(3) or 0) / 60.0)
    return sum(out) if out else None


def _ntp_sync(dev):
    """Lo que dicen juntas todas las salidas de NTP del equipo: (estado, texto del hallazgo, evidencia). Estados:
    'synced', 'unsynced', 'doubtful' (se contradicen, parcial o recién reiniciado: P-2) o '' (sin salida, o la hora
    viene de FXOS). No depende del orden de los archivos."""
    states = dev.cfg['ntp_state']
    if not states or any(e['value'] == 'FXOS' for e in dev.cfg['time_sources']):
        return '', '', ''

    def restarted(e):
        ups = [u for u in dev.cfg['uptimes'] if u['file'] == e['file']] or dev.cfg['uptimes']
        return any(m is not None and m < NTP_SETTLE_MINUTES for m in (uptime_minutes(u['value']) for u in ups))
    synced = any(e['synced'] for e in states)
    unsynced = [e for e in states if e['synced'] is False]
    if synced:
        return 'doubtful' if unsynced else 'synced', '', ''
    unsynced = [e for e in unsynced if not restarted(e)]
    if not unsynced:
        return 'doubtful', '', ''
    # La salida con más servidores; entre iguales decide su contenido, no el archivo
    e = min(unsynced, key=lambda x: (-len(x['servers']), x['servers'], x['text'], x['ref']))
    if not e['servers']:
        return 'unsynced', 'NTP is not synchronized: show ntp status reports %s.' % e['text'], e['ref']
    rows = collections.OrderedDict()
    for r in e['servers']:   # ISE nombra cada servidor dos veces: en su lista y en la tabla
        if r[0] not in rows or r[1]:
            rows[r[0]] = r
    shown = ['%s stratum %s, reach %s' % r[:3] if r[1] else ('%s status %s' % (r[0], r[3]) if r[3] else r[0])
             for r in list(rows.values())[:4]]
    return 'unsynced', 'NTP is configured but not synchronized: %d server%s, none selected (%s%s).' % (
        len(rows), '' if len(rows) == 1 else 's', '; '.join(shown), '; ...' if len(rows) > 4 else ''), e['ref']


class CheckEngineV12(Estado, Borde, Vpn, Capa2, Rutas):
    """Mezcla de métodos de verificación v1.2.0 (se agregan a CheckEngine)."""

    def clock(self, dev):
        """MG-11: show clock con '*' o '.' (hora no autoritativa o sin sincronizar), NTP que no sincroniza (1.8.0, R-09) y
        desfase contra la referencia de hora de la captura. 1.5.0 (D27): nunca contra la hora de la corrida; sin
        referencia no se mide el desfase."""
        did = dev.device_id
        c = dev.facts.get('clock_info') or {}
        cr = dev.facts.get('clock_ref')
        utc = dev.facts.get('clock_dt_utc')
        ntp, ntp_text, ntp_ref = _ntp_sync(dev)
        # Cuenta la marca de cualquier captura, no solo la de clock_info: así el orden de los archivos no decide (P-1) y
        # no se pierde el hallazgo que ya daba la 1.6.1 (P-4)
        flags = dev.cfg['clock_flags']
        flag = min(flags, key=lambda e: (e['flag'], e['ref'] != c.get('ref'), e['ref'])) if flags else None
        # D-116: NX-OS no marca la hora; avisa en una línea antes. Una salida de NTP dice más
        warn = min(dev.cfg['clock_warnings'], key=lambda e: (e['value'], e['ref'])) \
            if dev.cfg['clock_warnings'] and not ntp and not flag else None
        if not c:
            ok, why = False, 'no show clock / date'
        elif cr is None:
            # Sin referencia no se mide el desfase; la marca '*' o '.' sí se evalúa (hay hallazgo, como en MG-01)
            ok, why = bool(flag or warn), MOTIVO_MARCA_SIN_REFERENCIA if flag or warn else MOTIVO_SIN_REFERENCIA
        elif not flag and not warn and utc is None:
            ok, why = False, 'time zone %s not recognized: the clock offset is not calculated' % c.get('tz', '')
        else:
            ok, why = True, 'evaluated'
        ntp_ok = bool(dev.cfg['ntp_servers']) or any(a.get('synced') in (True, 'yes') for a in dev.ntp_assoc)
        if flag:
            # No depende de la referencia de hora: lo dice la salida del equipo
            self.add('MG-11', 'medium', did, 'show clock', 'show clock flags the time as %s: the device is not '
                     'synchronized via NTP.' % ('not authoritative (*)' if flag['flag'] == '*' else
                                                'authoritative but not synchronized (.)'), flag['ref'],
                     conf=CONF_OUTPUT)
        elif ntp == 'unsynced':
            self.add('MG-11', 'medium', did, 'ntp', ntp_text, ntp_ref, conf=CONF_OUTPUT)
        elif warn:
            self.add('MG-11', 'medium', did, 'show clock', 'show clock warns that the time does not come from NTP: "%s"'
                     % warn['value'], warn['ref'], conf=CONF_OUTPUT)
        off = dev.facts.get('clock_offset_s')
        limit = _opt(self.run.opts, 'clock_skew', 300)
        skewed = cr is not None and off is not None and abs(off) > limit
        if skewed:
            # La referencia la declara el operador o su herramienta de captura: inferido
            fxos = (dev.facts.get('time_source') or {}).get('value', '').upper() == 'FXOS'
            tail = ('; the time comes from FXOS: check the chassis NTP' if fxos else
                    ('' if ntp_ok or dev.ntp_assoc else '; no NTP in the capture'))
            self.add('MG-11', 'low' if ntp_ok else 'medium', did, 'clock offset', 'Clock offset %+d s (%s) relative '
                     'to %s (threshold %d s)%s.' % (off, human_seconds(off), CLOCK_REF_SOURCES[cr['source']], limit, tail),
                     '%s;%s' % (c.get('ref', ''), cr['ref']), conf=CONF_INFERRED)
        if ntp == 'doubtful' and not flag and not skewed:
            ok, why = False, MOTIVO_NTP_DUDOSO
        elif ntp in ('synced', 'unsynced') and not ok:
            ok, why = True, MOTIVO_SOLO_NTP
        self.cover(did, 'MG-11', ok, why)

    def v12_checks(self, dev, devices):
        did = dev.device_id
        self._oper_conflicts(dev)
        self._mg08_mg09(dev)
        self._fw11_fw12(dev)
        self._st04(dev)
        self._st05(dev)
        self._st06(dev)
        self._st07(dev)
        self._ha(dev)
        self._rt01(dev)
        self._rt02(dev)
        self._l201(dev)
        self._l202_l203(dev)
        return did

    def _oper_conflicts(self, dev):
        """Aviso (código 2) de las interfaces que una captura da por err-disabled y otra no, sin saber cuál es posterior."""
        rows = sorted('%s (%s)' % (rec['interface'], ', '.join('%s %s' % (x[2], x[1]) for x in rec['oper_conflict']))
                      for rec in dev.ifaces.values() if rec.get('oper_conflict'))
        if rows:
            self.run.warn('Device %s: the captures disagree on the status of %s%s, and which one is newer is not known: '
                          'err-disabled is used' % (dev.device_id, '; '.join(rows[:8]),
                                                    ' and %d more' % (len(rows) - 8) if len(rows) > 8 else ''))

    # --- FW-11 / FW-12 ---
    def _fw11_fw12(self, dev):
        did = dev.device_id
        if dev.platform in ('cisco_asa', 'cisco_ftd', 'cisco_ios', 'cisco_iosxe') and dev.config_blocks and \
                not afirma_ausencia(dev, 'FW-11'):
            self.cover(did, 'FW-11', False, motivo_sin_afirmar(
                dev, 'FW-11', 'partial or filtered configuration: an ACL cannot be asserted to have no references'))
        elif dev.platform in ('cisco_asa', 'cisco_ftd', 'cisco_ios', 'cisco_iosxe') and dev.config_blocks:
            defined, refs = nombres_y_usos(dev)
            self.cover(did, 'FW-11', not dev.cfg.get('_fw11_parte'), dev.cfg.get('_fw11_parte') or 'evaluated')
            anyany = set()
            for r in dev.acl_rows:
                if r.get('row_type') == 'ace' and r.get('action') == 'permit' and \
                        r.get('src') in ('any', 'any4', '0.0.0.0/0') and r.get('dst') in ('any', 'any4', '0.0.0.0/0') \
                        and r.get('protocol') in ('ip', ''):
                    anyany.add(r['acl'])
            rancid_nosnmp = dev.platform in ('cisco_ios', 'cisco_iosxe') and (
                rancid_without_snmp_community(dev) or dev.config_hides('snmp-server community x RO 10'))
            kinds = dev.cfg.get('_acl_kinds') or {}
            for name, r in defined.items():
                if refs.get(name) or dev.config_hides(*dev.puertas(name)):   # 1.8.0: o el filtro la quitó
                    continue
                if rancid_nosnmp and kinds.get(name) == 'standard':
                    # C-06: RANCID quita 'snmp-server community'; la referencia pudo estar en una línea eliminada
                    self.add('FW-11', 'informational', did, name, 'Standard ACL "%s" with no reference in a '
                             'configuration without snmp-server lines (RANCID export or secret filter): inconclusive '
                             '(the reference may have been in a removed line).' % name, r, conf=CONF_NOT_CONCLUSIVE)
                    continue
                note = ' Contains permit ip any any.' if name in anyany else ''
                self.add('FW-11', 'medium', did, name, 'ACL "%s" defined with no access-group or other reference.%s'
                         % (name, note), r, conf=CONF_CONFIG)
        else:
            self.cover(did, 'FW-11', False, 'no ASA/FTD/IOS configuration')
        if dev.platform == 'cisco_asa' and any(cb.get('family') in ('cisco', None) for cb in dev.config_blocks) and \
                not afirma_ausencia(dev, 'FW-12'):
            self.cover(did, 'FW-12', False, motivo_sin_afirmar(
                dev, 'FW-12', 'partial configuration: a missing inbound ACL cannot be asserted'))
        elif dev.platform == 'cisco_asa' and any(cb.get('family') in ('cisco', None) for cb in dev.config_blocks):
            self.cover(did, 'FW-12', True, 'evaluated')
            for rec in sin_acl_de_entrada(self.run, dev):
                if dev.config_hides('access-group x in interface ' + rec['nameif']):
                    continue   # 1.8.0: el filtro de la captura quitaría esa línea
                self.add('FW-12', 'medium', did, rec['nameif'], 'Interface %s (%s, security-level %s) without '
                         'an inbound ACL: filtering relies on the security levels.'
                         % (rec['nameif'], rec['interface'], rec['security_level'] or '?'),
                         rec['refs'][0] if rec['refs'] else '', conf=CONF_CONFIG)
        else:
            self.cover(did, 'FW-12', False, 'only ASA with configuration')

    # --- entre equipos ---
    def cross_device(self, devices):
        self._mg08_roles(devices)
        self._rt03(devices)
