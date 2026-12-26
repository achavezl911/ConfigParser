# -*- coding: utf-8 -*-
"""FTD en CLISH"""

import collections
import re

from ..ipv4 import is_ipv4, mask_to_len
from .registro import register
from .comunes import KV_COLON_RE
from .reglas_ftd import leer_acc


# =============================================================================
# PARSERS FTD CLISH (prioridad 1)
# =============================================================================

def ftd_model_from_text(text):
    """'Cisco Firepower 1140 Threat Defense' -> 'FPR-1140' (supuesto documentado para Secure Firewall)."""
    m = re.search(r'Cisco (?:Firepower|Secure Firewall)\s+(\d{4})\b[^\n]*?Threat Defense', text)
    if m:
        return 'FPR-%s' % m.group(1)
    if re.search(r'Threat Defense (?:for|Virtual)|FTDv', text):
        return 'FTDv'
    return ''


@register(('clish',), 'show:2 version:2')
def parse_ftd_clish_version(block, dev, ctx):
    """show version (CLISH): hostname del encabezado, modelo, versión, UUID, VDB."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^-+\[\s*(\S+)\s*\]-+\s*$', t.strip())
        if m:
            ctx.set_hostname(m.group(1), 'show version')
            n += 1
            continue
        m = KV_COLON_RE.match(t)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), m.group(2).strip()
        if k == 'model':
            if 'Threat Defense' in v:
                ctx.platform('cisco_ftd')
            model = ftd_model_from_text(v)
            if model:
                dev.set_fact('model', model)
            else:
                dev.set_fact('model_raw', v)
            mv = re.search(r'Version\s+(\S+(?:\s+\(Build\s+\d+\))?)', v)
            if mv:
                dev.set_fact('ftd_version', mv.group(1))
            n += 1
        elif k == 'uuid':
            dev.set_fact('uuid', v)
            n += 1
        elif k == 'vdb version':
            dev.set_fact('vdb', v)
            n += 1
        elif k == 'lsp version':
            dev.set_fact('lsp', v)
    return n


@register(('clish',), 'show:2 managers:3')
def parse_ftd_managers(block, dev, ctx):
    """show managers: FMC, versión y estado de registro."""
    recs = []
    cur = {}
    for ln, t in block.lines:
        if not t.strip():
            if cur:
                recs.append(cur)
                cur = {}
            continue
        m = KV_COLON_RE.match(t)
        if not m:
            continue
        k = m.group(1).strip().lower()
        if k == 'type' and cur:
            recs.append(cur)
            cur = {}
        cur[k] = m.group(2).strip()
        cur.setdefault('ref', block.ref(ln))
    if cur:
        recs.append(cur)
    for r in recs:
        if r.get('host'):
            dev.set_fact('manager', {'host': r.get('host', ''), 'version': r.get('version', ''),
                                     'registration': r.get('registration', ''), 'ref': r.get('ref', '')})
            break
    return len(recs)


@register(('clish',), 'show:2 network:2')
def parse_ftd_network(block, dev, ctx):
    """show network: hostname, management0 (IP/máscara), gateway y DNS."""
    section = 'system'
    sub = ''
    mgmt = collections.OrderedDict()
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^=+\[\s*(.+?)\s*\]=+$', s)
        if m:
            name = m.group(1)
            section = 'system' if name.lower().startswith('system information') else name
            sub = ''
            if section != 'system':
                mgmt.setdefault(section, {'ref': block.ref(ln)})
            continue
        m = re.match(r'^-+\[\s*(.+?)\s*\]-+$', s)
        if m:
            sub = m.group(1).lower()
            continue
        if s.lower().startswith('ipv4 default route'):
            sub = 'defroute4'
            continue
        if s.lower().startswith('ipv6 default route'):
            sub = 'defroute6'
            continue
        m = KV_COLON_RE.match(t)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), m.group(2).strip()
        if section == 'system':
            if k == 'hostname':
                ctx.set_hostname(v, 'show network')
                n += 1
            elif k == 'dns servers':
                dev.set_fact('dns_servers', v)
            elif k == 'gateway' and sub == 'defroute4':
                dev.set_fact('mgmt_gateway', v)
        else:
            d = mgmt[section]
            if sub == 'ipv4':
                d[{'address': 'ip', 'netmask': 'mask', 'gateway': 'gw'}.get(k, k)] = v
            elif sub == '':
                d[k] = v
    for name, d in mgmt.items():
        rec = dev.iface(name)
        rec['refs'].append(d.get('ref', ''))
        rec['management_only'] = True
        ip = d.get('ip', '')
        if is_ipv4(ip):
            rec['ipv4'] = ip
            plen = mask_to_len(d.get('mask'))
            rec['prefix_len'] = plen if plen is not None else ''
            if 'management_ip' not in dev.facts:
                dev.set_fact('management_ip', '%s/%s' % (ip, rec['prefix_len']) if rec['prefix_len'] != '' else ip)
        adm = d.get('admin state', d.get('state', '')).lower()
        if adm:
            rec['admin'] = 'up' if adm.startswith('enabled') else 'down'
        link = d.get('link', '').lower()
        if link:
            rec['oper'] = 'up' if link == 'up' else 'down'
        n += 1
    return n


@register(('clish',), 'show:2 access-control-config:2')
def parse_ftd_acc(block, dev, ctx):
    """show access-control-config: política, acción por defecto y reglas."""
    return leer_acc(block, dev, ctx)
