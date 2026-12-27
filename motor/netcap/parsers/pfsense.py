# -*- coding: utf-8 -*-
"""pfSense"""

import re

from ..util import to_int
from ..ipv4 import is_ipv4, make_net, mask_to_len
from ..fuentes import config_cerrada
from ..modelo import RouteRec
from .registro import register
from .pf_lectura import (CIERRE, es_pfctl, es_tabla, leer_nat, leer_reglas, leer_tabla, modelo_xml, recorrer_xml,
                         reglas_enteras, servicios_xml)


# =============================================================================
# PARSERS pfSense (prioridad 1)
# =============================================================================

@register(('pfsense',), 'cat /etc/version')
def parse_pf_version(block, dev, ctx):
    for ln, t in block.lines:
        s = t.strip()
        if s:
            dev.set_fact('sw_version', s)
            if '-RELEASE' in s or re.match(r'^\d+\.\d+', s):
                ctx.platform('pfsense')
            return 1
    return 0


@register(('pfsense',), 'hostname')
def parse_pf_hostname(block, dev, ctx):
    for ln, t in block.lines:
        s = t.strip()
        if s:
            ctx.set_hostname(s, 'hostname')
            dev.set_fact('config_hostname', s)
            return 1
    return 0


@register(('pfsense',), ['ifconfig -a', 'ifconfig'])
def parse_pf_ifconfig(block, dev, ctx):
    """ifconfig -a: máscara hexadecimal, VIP CARP (vhid), 'status: no carrier', banderas UP/RUNNING."""
    cur = None
    n = 0
    for ln, t in block.lines:
        if not t.strip():
            continue
        m = re.match(r'^([A-Za-z][\w.]*):\s+flags=\w+<([^>]*)>', t)
        if m:
            cur = dev.iface(m.group(1))
            cur['refs'].append(block.ref(ln))
            flags = m.group(2).split(',')
            cur['admin'] = 'up' if 'UP' in flags else 'down'
            cur['_running'] = 'RUNNING' in flags
            cur['_status'] = ''
            n += 1
            continue
        if cur is None or not t[:1].isspace():
            continue
        s = t.strip()
        m = re.match(r'^inet (\d+\.\d+\.\d+\.\d+)(?: --> \S+)? netmask (0x[0-9a-fA-F]+)(?:.*?\bvhid (\d+))?', s)
        if m:
            plen = mask_to_len(m.group(2))
            if m.group(3):
                cur['vip'].append('%s/%s vhid %s' % (m.group(1), plen, m.group(3)))
            elif not cur['ipv4']:
                cur['ipv4'], cur['prefix_len'] = m.group(1), plen
            else:
                cur['secondary'].append('%s/%s' % (m.group(1), plen))
            continue
        m = re.match(r'^description:\s*(.+)$', s)
        if m:
            cur['description'] = m.group(1).strip()
            cur['nameif'] = cur['nameif'] or m.group(1).strip()
            continue
        m = re.match(r'^status:\s*(.+)$', s)
        if m:
            cur['_status'] = m.group(1).strip().lower()
            continue
        m = re.match(r'^carp:\s*(\w+)\s+vhid\s+(\d+)', s)
        if m:
            dev.cfg['carp'].append({'iface': cur['interface'], 'state': m.group(1), 'vhid': m.group(2),
                                    'ref': block.ref(ln)})
            continue
        m = re.match(r'^pfsync:\s*syncdev:\s*(\S+)(?:\s+syncpeer:\s*(\S+))?', s)
        if m:
            dev.facts['pfsync'] = {'syncdev': m.group(1), 'syncpeer': m.group(2) or '', 'ref': block.ref(ln)}
            continue
        m = re.match(r'^vlan:\s*(\d+)\b.*?parent interface:\s*(\S+)', s)
        if m:
            cur['vlan'] = m.group(1)
            continue
        m = re.match(r'^laggproto\s+(\S+)', s)
        if m:
            pcs = dev.__dict__.setdefault('_pf_lagg', {})
            pcs[cur['interface']] = {'port_channel': cur['interface'], 'protocol': m.group(1), 'status': '',
                                     'members': [], 'ref': block.ref(ln)}
            dev.port_channels.append(pcs[cur['interface']])
            continue
        m = re.match(r'^laggport:\s*(\S+)', s)
        if m and cur['interface'] in dev.__dict__.get('_pf_lagg', {}):
            dev._pf_lagg[cur['interface']]['members'].append(m.group(1))
    for rec in dev.ifaces.values():
        if '_running' not in rec:
            continue
        st = rec.pop('_status', '')
        running = rec.pop('_running', False)
        if st:
            rec['oper'] = 'up' if st == 'active' else 'down'
            rec['oper_detail'] = st
        elif not rec.get('oper_detail'):   # 1.8.0: una copia cortada antes de 'status:' no cambia lo que dijo la entera
            rec['oper'] = 'up' if running else 'down'
    ctx.platform('pfsense')
    return n


@register(('pfsense',), ['netstat -rn <REST>', 'netstat -nr <REST>'])
def parse_pf_netstat(block, dev, ctx):
    """netstat -rn -f inet: destino (default, red/len, host), gateway, banderas, interfaz."""
    in_inet = True
    started = False
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        if s.startswith('Internet6'):
            in_inet = False
            continue
        if s.startswith('Internet:'):
            in_inet = True
            continue
        if s.startswith('Destination'):
            started = True
            continue
        if not started or not in_inet:
            continue
        p = s.split()
        if len(p) < 4:
            continue
        dest, gw, flags, netif = p[0], p[1], p[2], p[3]
        if dest == 'default':
            net = make_net('0.0.0.0/0')
        elif '/' in dest:
            net = make_net(dest)
        elif is_ipv4(dest):
            net = make_net(dest + '/32')
        else:
            net = None
        if net is None:
            continue
        if gw.startswith('link#') and 'H' in flags and netif.startswith('lo'):
            proto = 'local'   # dirección propia del firewall (UHS link# lo0)
        else:
            proto = 'static' if 'S' in flags else ('connected' if gw.startswith('link#') else 'other')
        dev.routes.append(RouteRec(**{'table': 'global', 'code': flags, 'protocol': proto,
                                      'prefix': str(net.network_address), 'prefix_len': net.prefixlen,
                                      'next_hop': gw if is_ipv4(gw) else '', 'interface': netif, 'ad': '',
                                      'metric': '', 'age': '', 'selected': True, 'ecmp_index': 0,
                                      'ref': block.ref(ln)}))
        n += 1
    return n


@register(('pfsense',), es_pfctl('rules'))
def parse_pf_rules(block, dev, ctx):
    """pfctl -s rules: las reglas de filtrado, con sus contadores si se pidió con -v."""
    reglas = leer_reglas(block)
    if reglas is None:
        return None
    if reglas_enteras(block):
        dev.flags.add('pf_rules_full')   # sin '| grep' ni '-a ancla': se puede afirmar ausencia (FW-09)
    dev.pf_rules.extend(reglas)
    dev.flags.add('pf_rules')
    ctx.platform('pfsense')
    return len(reglas)


@register(('pfsense',), es_tabla)
def parse_pf_table(block, dev, ctx):
    """pfctl -t X -T show: las direcciones de un alias."""
    tabla = leer_tabla(block)
    if tabla is None:
        return None
    dev.objects.append(tabla)
    return len(tabla['members'])


@register(('pfsense',), es_pfctl('nat'))
def parse_pf_nat(block, dev, ctx):
    """pfctl -s nat: 'nat', 'rdr' y 'binat'; 'no nat' no cuenta."""
    filas = leer_nat(block)
    if filas is None:
        return None
    dev.nat.extend(filas)
    return len(filas)


def _is_config_xml_cmd(tokens, cmd):
    return bool(tokens) and tokens[0] in ('cat', 'grep', 'egrep', 'more', 'less', 'head', 'tail') and \
        ('config.xml' in cmd or cmd.strip().endswith('.xml'))


def _vlans_xml(block):
    """{interfaz: etiqueta} de la sección <vlans> de config.xml."""
    out, cur = {}, {}
    for _ln, path, v in recorrer_xml(block.lines):
        if path[1:3] != ('vlans', 'vlan'):
            continue
        if len(path) == 3 and v is None:
            cur = {}
        elif len(path) == 3 and v is CIERRE and cur.get('vlanif'):
            out[cur['vlanif']] = cur.get('tag', '')
        elif len(path) == 4 and v is not None and v is not CIERRE:
            cur[path[3]] = v.strip()
    return out


def _host_interno(texto, objetos):
    """El destino interno de un NAT que es un alias de la misma config.xml: 'dirección (ALIAS)', como los objetos del ASA. Abre
    los alias que contiene; un nombre de DNS se queda como está. Sin alias, el mismo texto."""
    grupos = dict((o['name'], o['members']) for o in objetos if 'port' not in o['kind'])
    out, vistos, faltan = [], {texto}, [texto]
    while faltan:
        for m in grupos.get(faltan.pop(0), ()):
            if m not in grupos:
                out.append(m)
            elif m not in vistos:
                vistos.add(m)
                faltan.append(m)
    return '%s (%s)' % (';'.join(out), texto) if out else texto


def _pf_xml_model(block, dev, ctx):
    """config.xml de pfSense: hostname, interfaces, SSH, NAT, reglas y alias. De cada interfaz, nameif es el nombre interno
    (opt1), con el que la nombran las reglas, y alias, el visible (PLANTA): zones_map acepta los dos."""
    x = modelo_xml(block)
    if x['hostname']:
        dev.set_fact('config_hostname', x['hostname'][0])
        ctx.set_hostname(x['hostname'][0], 'config')
    for r in x['ssh']:
        dev.cfg['ssh_access'].append({'value': 'SSH enabled (config.xml)', 'ref': r, 'net': '', 'mask': '', 'if': ''})
    vlans = _vlans_xml(block)
    for d in x['interfaces']:
        dev.facts.setdefault('pf_ifaces', {})[d['id']] = d['if']   # las reglas nombran la interfaz por su identificador
        rec = dev.iface(d['if'])
        rec['refs'].append(d['ref'])
        rec['nameif'] = rec['nameif'] or d['id']
        rec['alias'] = d.get('descr') or d['id'].upper()
        rec['description'] = rec['description'] or rec['alias']
        sub = re.search(r'\.(\d+)$', d['if'])   # igb1.250
        rec['vlan'] = rec['vlan'] or vlans.get(d['if']) or (sub.group(1) if sub else '')
        if is_ipv4(d.get('ipaddr', '')) and not rec['ipv4']:
            rec['ipv4'], rec['prefix_len'] = d['ipaddr'], to_int(d.get('subnet'), '')
    for n in x['nat']:
        n['internal_host'] = _host_interno(n['internal_host'], x['objects'])
    dev.nat.extend(x['nat'])
    dev.pf_rules.extend(x['rules'])
    dev.objects.extend(x['objects'])
    return bool(x['hostname']) + sum(len(x[k]) for k in ('interfaces', 'nat', 'rules', 'objects'))


@register(('pfsense',), _is_config_xml_cmd)
def parse_pf_config_xml(block, dev, ctx):
    """config.xml de pfSense (ya redactado): identidad, interfaces, gestión, NAT, reglas, alias y SNMP."""
    n = 0
    full = block.cmd.split()[0] == 'cat' and not block.has_filter()
    if full and not config_cerrada('pfsense', block.lines):
        full, block.truncated = False, True
    if any('<pfsense>' in t for _, t in block.lines[:40]):
        ctx.platform('pfsense')
        n += _pf_xml_model(block, dev, ctx)
    for ln, t in block.lines:
        m = re.match(r'^<([\w-]+)>(.*)</\1>$', t.strip())
        if m:
            n += 1
            if m.group(1) == 'timezone':
                dev.cfg['timezone'].append({'value': m.group(2), 'ref': block.ref(ln)})
    servicios = servicios_xml(block)
    for que, donde in (('ntp', 'ntp_servers'), ('syslog', 'logging_hosts'), ('snmp', 'snmp_v12')):
        dev.cfg[donde].extend(servicios[que]['filas'])
    dev.flags.add('config')
    if servicios['snmp']['visto'] or servicios['snmp']['filas']:
        dev.flags.add('snmp_evidence')
    if full:
        dev.flags.add('config_complete')
    dev.config_blocks.append({'file': block.file, 'start': block.line_start, 'end': block.line_end,
                              'cmd': block.cmd, 'omitted': list(block.omitted), 'family': block.family, 'lines': list(block.lines), 'complete': full,
                              'closed': full})
    return n
