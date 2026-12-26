# -*- coding: utf-8 -*-
"""pfSense"""

import re

from ..util import to_int
from ..ipv4 import is_ipv4, make_net, mask_to_len
from ..fuentes import config_cerrada
from ..modelo import RouteRec
from .registro import register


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


def _pf_tokens(line):
    """Tokens de una regla pf: respeta comillas, paréntesis y llaves."""
    toks = []
    i = 0
    L = len(line)
    while i < L:
        c = line[i]
        if c.isspace():
            i += 1
            continue
        if c == '"':
            j = line.find('"', i + 1)
            j = L if j < 0 else j
            toks.append(line[i:j + 1])
            i = j + 1
            continue
        if c in '({':
            close = ')' if c == '(' else '}'
            j = line.find(close, i + 1)
            j = L - 1 if j < 0 else j
            toks.append(line[i:j + 1])
            i = j + 1
            continue
        j = i
        while j < L and not line[j].isspace():
            j += 1
        toks.append(line[i:j])
        i = j
    return toks


def _pf_addr_port(toks, i):
    """Lee 'any|addr [port spec]' desde toks[i] (después de from/to)."""
    addr = ''
    port = ''
    if i < len(toks):
        if toks[i] == '!' and i + 1 < len(toks):
            addr = '!' + toks[i + 1]
            i += 2
        else:
            addr = toks[i]
            i += 1
    if i < len(toks) and toks[i] == 'port':
        i += 1
        if i < len(toks) and toks[i] in ('=', '!=', '<', '>', '<=', '>='):
            op = toks[i]
            i += 1
            port = (op + ' ' if op != '=' else '') + (toks[i] if i < len(toks) else '')
            i += 1
        elif i < len(toks):
            port = toks[i]
            i += 1
            if i + 1 < len(toks) and toks[i] in ('><', '<>', ':'):
                port = '%s%s%s' % (port, toks[i], toks[i + 1])
                i += 2
    return addr, port.strip(), i


def parse_pf_rule_line(line):
    """Interpreta una regla de 'pfctl -s rules'. Devuelve dict o None (scrub/anchor)."""
    line = re.sub(r'^\s*@\d+(?:\(\d+\))?\s+', '', line)   # 'pfctl -sr -vv': número de regla '@N'
    toks = _pf_tokens(line.strip())
    if not toks or toks[0] not in ('pass', 'block', 'match'):
        return None
    r = {'action': toks[0], 'direction': '', 'quick': False, 'log': False, 'interface': '', 'af': '',
         'protocol': '', 'src': '', 'src_port': '', 'dst': '', 'dst_port': '', 'label': '', 'all': False}
    mr = re.search(r'\breply-to\s+\((\S+)\s+(\d+\.\d+\.\d+\.\d+)\)', line)
    r['reply_to_gw'] = mr.group(2) if mr else ''
    i = 1
    while i < len(toks):
        t = toks[i]
        if t in ('drop', 'return', 'return-rst', 'return-icmp'):
            i += 1
        elif t in ('in', 'out'):
            r['direction'] = t
            i += 1
        elif t == 'log' or t.startswith('log('):
            r['log'] = True
            i += 1
            if i < len(toks) and toks[i].startswith('('):
                i += 1
        elif t == 'quick':
            r['quick'] = True
            i += 1
        elif t == 'on' and i + 1 < len(toks):
            r['interface'] = toks[i + 1]
            i += 2
        elif t in ('reply-to', 'route-to', 'dup-to') and i + 1 < len(toks):
            i += 2
        elif t in ('inet', 'inet6'):
            r['af'] = t
            i += 1
        elif t == 'proto' and i + 1 < len(toks):
            r['protocol'] = toks[i + 1].strip('{}').strip()
            i += 2
        elif t == 'all':
            r['all'] = True
            r['src'] = r['dst'] = 'any'
            i += 1
        elif t == 'from':
            r['src'], r['src_port'], i = _pf_addr_port(toks, i + 1)
        elif t == 'to':
            r['dst'], r['dst_port'], i = _pf_addr_port(toks, i + 1)
        elif t == 'label' and i + 1 < len(toks):
            lbl = toks[i + 1].strip('"')
            # Varias 'label': gana la que identifica la regla de usuario ('USER_RULE: ...')
            if not r['label'] or (lbl.startswith('USER_RULE') and not r['label'].startswith('USER_RULE')):
                r['label'] = lbl
            i += 2
        else:
            i += 1
    if not r['src']:
        r['src'] = 'any'
    if not r['dst']:
        r['dst'] = 'any'
    return r


@register(('pfsense',), ['pfctl -s rules <REST>', 'pfctl -sr <REST>'])
def parse_pf_rules(block, dev, ctx):
    """pfctl -s rules: USER_RULE = usuario, el resto sistema; scrub y anchor no son reglas de filtrado."""
    if not block.has_filter():
        dev.flags.add('pf_rules_full')   # sin '| grep': se puede afirmar ausencia (FW-09)
    n = 0
    for ln, t in block.lines:
        r = parse_pf_rule_line(t)
        if r is None:
            continue
        n += 1
        r['line'] = n
        r['category'] = 'user' if r['label'].startswith('USER_RULE') else 'system'
        r['ref'] = block.ref(ln)
        dev.pf_rules.append(r)
    dev.flags.add('pf_rules')
    ctx.platform('pfsense')
    return n


@register(('pfsense',), ['pfctl -s nat <REST>', 'pfctl -sn <REST>'])
def parse_pf_nat(block, dev, ctx):
    """pfctl -s nat: 'nat' y 'rdr' (y binat); 'no nat' no cuenta."""
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^(nat|rdr|binat)\s+(?:pass\s+)?(?:log\s+)?on\s+(\S+)\s+(.*?)\s+->\s+(\S+)(?:\s+port\s+(\S+))?', s)
        if not m:
            continue
        kind, iface, spec, target, tport = m.groups()
        toks = _pf_tokens(spec)
        src = dst = sport = dport = proto = ''
        i = 0
        while i < len(toks):
            if toks[i] == 'proto' and i + 1 < len(toks):
                proto = toks[i + 1]
                i += 2
            elif toks[i] == 'from':
                src, sport, i = _pf_addr_port(toks, i + 1)
            elif toks[i] == 'to':
                dst, dport, i = _pf_addr_port(toks, i + 1)
            else:
                i += 1
        n += 1
        if not src and 'all' in toks:
            src = 'any'   # 'nat on igb0 inet all -> ...'
        if kind == 'nat':
            original, translated = src, target
            real_if = ''
            ntype = 'dynamic'
        elif kind == 'rdr':
            original = dst + ((':' + dport) if dport else '') + (('/' + proto) if proto else '')
            translated = target + ((':' + tport) if tport else '')
            real_if = ''
            ntype = 'rdr'
        else:
            original, translated = src, target
            real_if = ''
            ntype = 'static'
        dev.nat.append({'section': 'pf', 'line': n, 'type': ntype, 'pf_kind': kind, 'real_if': real_if,
                        'mapped_if': iface, 'original': original, 'translated': translated, 'translate_hits': '',
                        'untranslate_hits': '', 'internal_host': target if kind == 'rdr' else src,
                        'ref': block.ref(ln)})
    return n


def _is_config_xml_cmd(tokens, cmd):
    return bool(tokens) and tokens[0] in ('cat', 'grep', 'egrep', 'more', 'less', 'head', 'tail') and \
        ('config.xml' in cmd or cmd.strip().endswith('.xml'))


def _pf_xml_walk(lines):
    """[(línea, ruta, valor)] de config.xml (redactado, una etiqueta por línea); valor None = apertura de nodo."""
    stack = []
    out = []
    for ln, t in lines:
        s = t.strip()
        if not s or s.startswith(('<?', '<!--')):
            continue
        m = re.match(r'^<([\w.:-]+)(?:\s[^<>]*)?>(.*?)</\1>$', s)
        if m:
            v = m.group(2)
            if v.startswith('<![CDATA[') and v.endswith(']]>'):
                v = v[9:-3]
            out.append((ln, tuple(stack + [m.group(1)]), v))
            continue
        m = re.match(r'^<([\w.:-]+)(?:\s[^<>]*)?/>$', s)
        if m:
            out.append((ln, tuple(stack + [m.group(1)]), ''))
            continue
        m = re.match(r'^</([\w.:-]+)>$', s)
        if m:
            if m.group(1) in stack:
                while stack and stack.pop() != m.group(1):
                    pass
            continue
        m = re.match(r'^<([\w.:-]+)(?:\s[^<>]*)?>$', s)
        if m:
            stack.append(m.group(1))
            out.append((ln, tuple(stack), None))
    return out


def _pf_xml_model(block, dev, ctx):
    """config.xml de pfSense: hostname, interfaces, NTP, syslog, SSH, NAT de puertos, reglas y alias."""
    n = 0
    objs = []
    cur = None
    ifs = {}
    for ln, path, v in _pf_xml_walk(block.lines):
        if path[:1] != ('pfsense',):
            continue
        p = path[1:]
        r = block.ref(ln)
        if v is None:
            if p in (('nat', 'rule'), ('filter', 'rule'), ('aliases', 'alias')):
                cur = {'_kind': p[0], '_ref': r, '_ln': ln}
                objs.append(cur)
            elif len(p) == 2 and p[0] == 'interfaces':
                ifs.setdefault(p[1], {'_ref': r})
            continue
        if cur is not None and p[:2] == {'nat': ('nat', 'rule'), 'filter': ('filter', 'rule'),
                                         'aliases': ('aliases', 'alias')}[cur['_kind']]:
            cur['/'.join(p[2:])] = v
        if p == ('system', 'hostname'):
            dev.set_fact('config_hostname', v)
            ctx.set_hostname(v, 'config')
            n += 1
        elif p == ('system', 'ssh', 'enable') and v:
            dev.cfg['ssh_access'].append({'value': 'SSH enabled (config.xml)', 'ref': r, 'net': '', 'mask': '',
                                          'if': ''})
        elif len(p) == 3 and p[0] == 'interfaces':
            ifs.setdefault(p[1], {'_ref': r})[p[2]] = v
    if block.truncated and objs and not any(ln > objs[-1]['_ln'] and t.strip() in ('</rule>', '</alias>') for ln, t in block.lines):
        objs.pop()   # 1.8.0: el corte la dejó a medias, y lo que no se ve no es 'any'
    for name, d in ifs.items():
        phys = d.get('if')
        if not phys:
            continue
        rec = dev.iface(phys)
        rec['refs'].append(d['_ref'])
        rec['nameif'] = rec['nameif'] or name
        rec['description'] = rec['description'] or d.get('descr') or name.upper()
        if is_ipv4(d.get('ipaddr', '')) and not rec['ipv4']:
            rec['ipv4'], rec['prefix_len'] = d['ipaddr'], to_int(d.get('subnet'), '')
        n += 1
    nat_i = rule_i = 0
    for o in objs:
        if o['_kind'] == 'nat':
            nat_i += 1
            dst = o.get('destination/network') or o.get('destination/address') or 'any'
            port = o.get('destination/port', '')
            target = o.get('target', '')
            lport = o.get('local-port', '')
            dev.nat.append({'section': 'pf', 'line': nat_i, 'type': 'rdr', 'pf_kind': 'rdr', 'real_if': '',
                            'mapped_if': o.get('interface', ''), 'original': dst + (':' + port if port else '') +
                            ('/' + o['protocol'] if o.get('protocol') else ''),
                            'translated': target + (':' + lport if lport else ''), 'translate_hits': '',
                            'untranslate_hits': '', 'internal_host': target, 'ref': o['_ref'], 'data_source': 'config'})
            n += 1
        elif o['_kind'] == 'filter':
            rule_i += 1

            def addr(side):
                if (side + '/any') in o:
                    return 'any'
                return o.get(side + '/network') or o.get(side + '/address') or 'any'
            descr = o.get('descr', '')
            dev.pf_rules.append({'action': o.get('type', 'pass'), 'direction': 'in', 'quick': True, 'log':
                                 'log' in o, 'interface': o.get('interface', ''), 'af': o.get('ipprotocol', ''),
                                 'protocol': o.get('protocol', ''), 'src': addr('source'),
                                 'src_port': o.get('source/port', ''), 'dst': addr('destination'),
                                 'dst_port': o.get('destination/port', ''),
                                 'label': ('USER_RULE: ' + descr) if descr else 'USER_RULE', 'all': False,
                                 'reply_to_gw': '', 'line': rule_i, 'category': 'user', 'ref': o['_ref']})
            n += 1
        elif o['_kind'] == 'aliases' and o.get('name'):
            dev.objects.append({'kind': 'alias %s' % o.get('type', ''), 'name': o['name'],
                                'members': (o.get('address') or '').split(), 'ref': o['_ref']})
            n += 1
    return n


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
        s = t.strip()
        m = re.match(r'^<([\w-]+)>(.*)</\1>$', s)
        if not m:
            continue
        n += 1
        tag = m.group(1)
        r = block.ref(ln)
        if tag in ('rocommunity', 'rwcommunity'):
            dev.cfg['snmp_v12'].append({'value': '<%s>' % tag, 'ref': r})
        elif tag == 'timeservers':
            dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
        elif tag == 'remoteserver':
            dev.cfg['logging_hosts'].append({'value': s, 'ref': r})
        elif tag == 'timezone':
            dev.cfg['timezone'].append({'value': m.group(2), 'ref': r})
    dev.flags.add('config')
    dev.flags.add('snmp_evidence')
    if full:
        dev.flags.add('config_complete')
    dev.config_blocks.append({'file': block.file, 'start': block.line_start, 'end': block.line_end,
                              'cmd': block.cmd, 'omitted': list(block.omitted), 'family': block.family, 'lines': list(block.lines), 'complete': full,
                              'closed': full})
    return n
