# -*- coding: utf-8 -*-
"""Configuración de Cisco: lo que comparten ASA e IOS (filas de ACL y comentarios)"""

import re

from .acl_cisco import clase_acl, leer_ace


def _snmp_host_version(toks):
    """Versión SNMP de una línea snmp-server host (ASA usa v1 por defecto si hay comunidad)."""
    if 'version' in toks:
        i = toks.index('version')
        return toks[i + 1] if i + 1 < len(toks) else ''
    return '1' if ('community' in toks or not any(x in toks for x in ('v3',))) else ''


def _new_acl_row(acl, line_no, ref_):
    return {'acl': acl, 'line': line_no, 'row_type': 'ace', 'rule_id': '', 'rule_name': '', 'action': '',
            'protocol': '', 'src_if': '', 'src': '', 'src_port': '', 'dst_if': '', 'dst': '', 'dst_port': '',
            'hitcnt': None, 'inactive': False, 'children': 0, 'parent': None, 'ref': ref_, 'remark': ''}


def _acl_remark_info(body):
    """remark de FTD: (rule_id, nombre, (política, sección)) o Nones."""
    mr = re.match(r'^rule-id (\d+):\s*(.*)$', body)
    if not mr:
        return None, None, None
    rid, text = mr.group(1), mr.group(2)
    name = section = None
    mm = re.match(r'^(?:L7 RULE|L4 RULE|RULE):\s*(.+?)\s*$', text)
    if mm:
        name = mm.group(1)
    mm = re.match(r'^ACCESS POLICY:\s*(.+?)\s*-\s*(Mandatory|Default)\s*$', text)
    if mm:
        section = (mm.group(1), mm.group(2))
    mm = re.match(r'^PREFILTER POLICY:\s*(.+?)\s*$', text)
    if mm:
        section = (mm.group(1), 'prefilter')
    return rid, name, section


def _config_acl_row(dev, toks, line, ref_, block_id):
    """Una línea 'access-list NOMBRE extended|remark|standard ...' de la configuración ASA/FTD.

    Las líneas se numeran por ACL en el orden de la configuración (igual que 'show access-list') y no
    traen contadores. Se usan solo si la ACL no se capturó con 'show access-list'.
    """
    acl = toks[1]
    rest = toks[2:]
    if rest and rest[0] == 'line' and len(rest) > 1 and rest[1].isdigit():
        rest = rest[2:]
    if not rest or rest[0] not in ('extended', 'remark', 'standard', 'advanced', 'webtype', 'ethertype'):
        return None
    counter = dev.__dict__.setdefault('_acl_line_counter', {})
    key = (block_id, acl)
    counter[key] = counter.get(key, 0) + 1
    row = _new_acl_row(acl, counter[key], ref_)
    row['source'] = 'config'
    row['cfg_block'] = block_id
    body = line.split(None, 2)[2] if len(line.split(None, 2)) > 2 else ''
    body = re.sub(r'^line \d+ ', '', body)
    kind, _, body = body.partition(' ')
    if kind == 'remark':
        row['row_type'] = 'remark'
        row['remark'] = body
        rid, name, section = _acl_remark_info(body)
        if rid:
            row['rule_id'] = rid
            meta = dev.acl_meta.setdefault(acl, {'applied': []})
            if name:
                meta.setdefault('cfg_rule_names', {}).setdefault(rid, name)
            if section:
                meta.setdefault('cfg_rule_sections', {})[rid] = section
        return row
    if clase_acl(kind):
        row.update(leer_ace(kind, body))
        return row
    net_groups = set(o['name'] for o in dev.objects if o['kind'] == 'object-group network')
    row.update(leer_ace(kind, body, net_group=net_groups.__contains__))
    return row
