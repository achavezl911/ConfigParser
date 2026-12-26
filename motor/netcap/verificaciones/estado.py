# -*- coding: utf-8 -*-
"""Estado operativo: ST-01 a ST-04 y HA"""

import re

from .. import fuentes
from ..constantes import CONF_INFERRED, CONF_OUTPUT
from ..modelo import iface_key
from .ayudas import _first_ref, seccion_entera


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


def _ospf_passive_cfg(dev, oi):
    """True si la configuración declara pasiva esa interfaz en su proceso; lo que dice de ella gana a 'default'."""
    rows = [x for x in dev.cfg['ospf_passive'] if x['process'] == oi.get('process')]
    said = set(x['on'] for x in rows if x['iface'] == iface_key(oi['interface'])) or \
        set(x['on'] for x in rows if x['iface'] == '*')
    return said == {True}


class Estado(object):
    """Métodos de CheckEngine: Estado operativo: ST-01 a ST-04 y HA."""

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

    # --- ST-04 ---
    def _st04(self, dev):
        did = dev.device_id
        if not dev.ospf_interfaces:
            self.cover(did, 'ST-04', False, 'no show ip ospf interface')
            return
        self.cover(did, 'ST-04', True, 'evaluated')
        with_nbr = set(iface_key(n['local_interface']) for n in dev.neighbors
                       if n['protocol'] == 'ospf' and n.get('local_interface'))
        known = set(iface_key(oi['interface']) for oi in dev.ospf_interfaces if oi['passive'])
        for oi in dev.ospf_interfaces:
            if oi['enabled'] != 'yes' or oi['passive'] == 'yes' or oi['network_type'].upper() == 'LOOPBACK' or \
                    not oi['status'].startswith('up') or oi['interface'].lower().startswith('lo') or \
                    oi['ospf_state'].upper() == 'LOOP':
                continue
            if oi['neighbors'] != 0 or iface_key(oi['interface']) in with_nbr:
                continue
            if oi['passive']:
                self.add('ST-04', 'medium', did, oi['interface'], 'Interface %s with OSPF (area %s, not passive) with no '
                         'neighbors.' % (oi['interface'], oi['area']), oi['ref'])
            elif iface_key(oi['interface']) not in known and not _ospf_passive_cfg(dev, oi):
                # La forma breve no lo dice, ni la forma larga (known) ni la configuración
                self.add('ST-04', 'medium', did, oi['interface'], 'Interface %s with OSPF (area %s; the brief output does '
                         'not say whether it is passive) with no neighbors.' % (oi['interface'], oi['area']), oi['ref'],
                         conf=CONF_INFERRED)

    # --- HA-01 / HA-02 ---
    def _ha(self, dev):
        did = dev.device_id
        if dev.platform in ('cisco_asa', 'cisco_ftd'):
            units = [u for u in dev.units if u.get('ha_role') or u.get('ha_state')]
            if units or dev.failover_events:
                self.cover(did, 'HA-01', True, 'evaluated')
                for u in units:
                    # En activo/activo ('Group 1 Active; Group 2 Active') cuenta si tiene todos los grupos
                    estados = re.sub(r'group [0-9]+ ', '', (u.get('ha_state') or '').lower()).split('; ')
                    if (u.get('ha_role') or '').lower().startswith('secondary') and set(estados) == {'active'}:
                        ev = _first_ref(u.get('ref', '')) or dev.facts.get('ha_prompt_ref', '')
                        if 'prompt' in (u.get('ha_source') or '') and dev.facts.get('ha_prompt_ref'):
                            ev = dev.facts['ha_prompt_ref']
                        self.add('HA-01', 'low', did, u.get('unit') or 'unit', 'The secondary unit is active '
                                 '(%s).' % (u.get('ha_source') or u.get('source') or 'output'), ev,
                                 conf=CONF_OUTPUT)
                        break
                manual = [e for e in dev.failover_events if re.search(r'Set by the config command|failover active',
                                                                      e['reason'], re.I)]
                if manual:
                    e = manual[-1]
                    self.add('HA-01', 'low', did, 'manual failover', 'Last manual failover on %s: %s -> %s (%s).'
                             % (e['time'] or '(no date)', e['from_state'], e['to_state'], e['reason']), e['ref'])
            else:
                self.cover(did, 'HA-01', False, 'no high-availability data')
        else:
            self.cover(did, 'HA-01', False, 'only ASA/FTD')
        carp = dev.cfg.get('carp', [])
        if dev.platform == 'pfsense' and carp:
            self.cover(did, 'HA-02', True, 'evaluated')
            pf = dev.facts.get('pfsync') or {}
            sync = dev.ifaces.get(iface_key(pf.get('syncdev', ''))) if pf.get('syncdev') else None
            all_master = all(c['state'].upper() == 'MASTER' for c in carp)
            down = sync is not None and sync['oper'] == 'down'
            nopeer = bool(pf) and not pf.get('syncpeer')
            if all_master and (down or nopeer) and not fuentes.impiden(dev, 'HA-02'):   # 'on all VIPs'
                why = 'pfsync interface %s without carrier' % pf['syncdev'] if down else 'pfsync without a peer'
                self.add('HA-02', 'medium', did, pf.get('syncdev') or 'pfsync', 'CARP in MASTER on all VIPs '
                         '(%d) with %s: degraded high availability.' % (len(carp), why), pf.get('ref') or
                         carp[0]['ref'])
        else:
            self.cover(did, 'HA-02', False, 'only pfSense with CARP')
