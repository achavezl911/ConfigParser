# -*- coding: utf-8 -*-
"""Prioridad 2: VPN (crypto, swanctl, WireGuard, IPsec)"""

import datetime
import re

from ..util import to_int
from ..ipv4 import IPV4_FULL_RE, is_ipv4, make_net
from .registro import _p2
from .routeros import _ros_rows, ros_cuadra
from .enrutamiento import _vpn


@_p2(('cisco',), ['show:2 vpn-sessiondb:3 l2l <REST>', 'show:2 vpn-sessiondb:3 detail:1 l2l <REST>'])
def parse_vpn_sessiondb_l2l(block, dev, ctx):
    """show vpn-sessiondb [detail] l2l (ASA/FTD): túneles LAN-to-LAN conectados."""
    n = 0
    cur = None
    for ln, t in block.lines:
        m = re.match(r'^Connection\s*:\s*(\S+)', t.strip())
        if m:
            cur = {'peer': m.group(1), 'ln': ln, 'proto': '', 'dur': ''}
            n += 1
            _vpn(dev, block, ln, m.group(1), 'l2l', 'connected', iface='' if is_ipv4(m.group(1)) else m.group(1))
            continue
        if cur is None:
            continue
        m = re.search(r'IP Addr\s*:\s*(\d+\.\d+\.\d+\.\d+)', t)
        if m:
            dev.vpn[-1]['peer'] = m.group(1)
        m = re.match(r'^\s*Protocol\s*:\s*(.+?)\s*$', t)
        if m:
            dev.vpn[-1]['kind'] = 'l2l %s' % m.group(1)
        m = re.match(r'^\s*Duration\s*:\s*(.+?)\s*$', t)
        if m:
            dev.vpn[-1]['uptime'] = m.group(1)
    return n


@_p2(('cisco',), ['show:2 crypto:2 ikev2 sa <REST>'])
def parse_crypto_ikev2_sa(block, dev, ctx):
    """show crypto ikev2 sa (IOS, ASA/FTD): par remoto y estado de cada SA de IKEv2."""
    status = ''
    n = 0
    for ln, t in block.lines:
        m = re.search(r'Status:\s*([\w-]+)', t)
        if m and 'Session-id' in t:
            status = m.group(1)
            continue
        m = re.match(r'^\s*(\d+)\s+(\d+\.\d+\.\d+\.\d+)/\d+\s+(\d+\.\d+\.\d+\.\d+)/\d+\s+(?:\S+/\S+\s+)?([A-Z][\w-]*)', t)
        if m:
            _vpn(dev, block, ln, m.group(3), 'ikev2', status or m.group(4), local=m.group(2))
            status = ''
            n += 1
    return n


@_p2(('cisco',), ['show:2 crypto:2 isakmp:2 sa:1 <REST>', 'show:2 crypto:2 ikev1 sa <REST>'])
def parse_crypto_isakmp_sa(block, dev, ctx):
    """show crypto isakmp sa (IOS tabla; ASA 'IKE Peer:', o la tabla de 'show crypto ikev1 sa detail'). En ASA trae también las
    SA de IKEv2. La tabla de IOS da destino y origen, no quién es el par: lo decide verificaciones.vpn con las interfaces."""
    n = 0
    asa = None
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^\d+\s+IKE Peer:\s*(\S+)', s)
        if m:
            _vpn(dev, block, ln, m.group(1), 'ikev1', '')
            asa = dev.vpn[-1]
            n += 1
            continue
        m = re.match(r'^\d+\s+(\d+\.\d+\.\d+\.\d+)\s+(?:L2L|User)\s+\S+\s+\S+\s+(\S+)', s)
        if m:   # N, par, tipo, sentido, rekey y estado
            _vpn(dev, block, ln, m.group(1), 'ikev1', m.group(2))
            asa = None
            n += 1
            continue
        m = re.search(r'State\s*:\s*(\S+)', s)
        if m and asa is not None:
            asa['state'] = m.group(1)
            continue
        m = re.match(r'^(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+\d+\s+(\S+)', s)
        if m:
            _vpn(dev, block, ln, m.group(1), 'ikev1', '%s %s' % (m.group(3), m.group(4)), local=m.group(2))
            n += 1
    return n + parse_crypto_ikev2_sa(block, dev, ctx)


@_p2(('cisco',), ['show:2 crypto:2 session:1 brief:1 <REST>', 'show:2 crypto:2 session:1'])
def parse_crypto_session(block, dev, ctx):
    """show crypto session [brief] (IOS): par, interfaz, tiempo y estado. Sin 'brief', un párrafo por sesión."""
    n = 0
    iface = status = ''
    for ln, t in block.lines:
        toks = t.split()
        m = re.match(r'^(Interface|Session status|Peer): *(\S+)', t)
        if m and m.group(1) == 'Interface':
            iface, status = m.group(2), ''
        elif m and m.group(1) == 'Session status':
            status = m.group(2)
        elif m and status and is_ipv4(m.group(2)):
            _vpn(dev, block, ln, m.group(2), 'crypto session', status, iface=iface)
            n += 1
        elif len(toks) >= 3 and IPV4_FULL_RE.match(toks[0]) and \
                re.match(r'^([UD][AIKNS]{0,2}$|UP\S*|ANS|ACTIVE|DOWN)', toks[-1]):
            _vpn(dev, block, ln, toks[0], 'crypto session', toks[-1], iface=toks[1],
                 uptime=toks[-2] if len(toks) >= 4 else '')
            n += 1
    return n


# Un SPI en cero: '0x0(0)' en IOS, ocho ceros en ASA. Un '0' suelto puede ser un SPI cortado: no dice nada
_SPI_CERO_RE = re.compile(r'^(?:0x0|0{8})')
_SPI_RE = re.compile(r'^(?:0x)?0*[1-9A-Fa-f]')


@_p2(('cisco',), ['show:2 crypto:2 ipsec:2 sa:1 <REST>'])
def parse_crypto_ipsec_sa(block, dev, ctx):
    """show crypto ipsec sa [| include ...] (IOS, ASA/FTD): par, interfaz y redes remotas protegidas. IOS lista también los
    pares caídos: 'installed' solo si se ve el SPI de una SA, 'no SA' si el de salida es cero, y vacío (no se sabe) si la
    salida no llega hasta ahí."""
    cur = None        # el par del que hablan las líneas siguientes
    entrada = False   # dentro de 'inbound esp sas:' o 'inbound ah sas:'
    iface = ''
    remote = ''
    local = ''
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if re.match(r'^(?:interface:|protected vrf:|local\s+ident |remote\s+ident |current_peer)', s):
            cur, entrada = None, False   # empieza otro par, aunque no se lea (IPv6)
        m = re.match(r'^(current outbound )?spi\s*:\s*(\S+)', s)
        if m and cur is not None:
            if _SPI_RE.match(m.group(2)) and (m.group(1) or entrada):
                cur['state'] = 'installed'
            elif m.group(1) and _SPI_CERO_RE.match(m.group(2)):
                cur['state'] = 'no SA'
            continue
        if re.match(r'^(?:in|out)bound\s+\w+\s+sas:', s):
            entrada = bool(re.match(r'^inbound\s+(?:esp|ah)\b', s))
            continue
        m = re.match(r'^interface:\s*(\S+)', s)
        if m:
            iface = m.group(1)
            continue
        m = re.search(r'local addr:?\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            local = m.group(1)
        m = re.match(r'^remote\s+ident \(addr/mask/prot/port\):\s*\((\d+\.\d+\.\d+\.\d+)/(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            net = make_net(m.group(1), m.group(2))
            remote = str(net) if net else m.group(1)
            continue
        m = re.match(r'^current_peer:?\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            _vpn(dev, block, ln, m.group(1), 'ipsec sa', '', local=local, iface=iface, remote=remote)
            cur = dev.vpn[-1]
            remote = ''
            n += 1
    return n


def _swanctl_sas(block, dev):
    """Formato strongSwan (swanctl --list-sas, 'show vpn ipsec sa' de EdgeOS 2.x)."""
    n = 0
    cur = None
    for ln, t in block.lines:
        m = re.match(r'^(\S+?):\s+#\d+,\s+([A-Z_]+),\s+(IKEv\d)', t)
        if m:
            cur = {'name': m.group(1), 'state': m.group(2), 'kind': m.group(3), 'ln': ln, 'local': '', 'remote': '',
                   'nets': []}
            _vpn(dev, block, ln, '', m.group(3).lower(), m.group(2).lower(), iface=m.group(1))
            cur['rec'] = dev.vpn[-1]
            n += 1
            continue
        if cur is None:
            continue
        m = re.match(r'^\s+(local|remote)\s+.*@\s*(\d+\.\d+\.\d+\.\d+)', t)
        if m:
            cur['rec']['peer' if m.group(1) == 'remote' else 'local_address'] = m.group(2)
            continue
        m = re.match(r'^\s+remote\s+(\d+\.\d+\.\d+\.\d+/\d+(?:\|\S*)?)', t)
        if m:
            net = m.group(1).split('|')[0]
            if net not in cur['nets']:
                cur['nets'].append(net)
                cur['rec']['remote_networks'] = ';'.join(cur['nets'])
    return n


@_p2(('pfsense',), ['swanctl --list-sas <REST>'])
def parse_swanctl_sas(block, dev, ctx):
    """swanctl --list-sas (pfSense / strongSwan): SA de IKE y redes remotas."""
    return _swanctl_sas(block, dev)


@_p2(('pfsense',), ['swanctl --list-conns <REST>'])
def parse_swanctl_conns(block, dev, ctx):
    """swanctl --list-conns: túneles configurados (par remoto)."""
    n = 0
    cur = None
    for ln, t in block.lines:
        m = re.match(r'^(\S+?):\s+(IKEv\d)', t)
        if m:
            _vpn(dev, block, ln, '', m.group(2).lower(), 'configured', iface=m.group(1))
            cur = dev.vpn[-1]
            n += 1
            continue
        m = re.match(r'^\s+remote:\s*(\S+)', t)
        if m and cur is not None and not cur['peer']:
            cur['peer'] = m.group(1)
    return n


@_p2(('edgeos',), ['show:2 vpn:2 ipsec:1 sa:1 <REST>'])
def parse_edgeos_ipsec_sa(block, dev, ctx):
    """show vpn ipsec sa (EdgeOS): formato strongSwan (2.x) o tabla clásica 'Peer ID / IP' (1.x)."""
    if any(re.match(r'^\S+?:\s+#\d+,', t) for _, t in block.lines):
        return _swanctl_sas(block, dev)
    n = 0
    peer = None
    for ln, t in block.lines:
        m = re.match(r'^([\w@][\w@.:-]*)\s+(\d+\.\d+\.\d+\.\d+)\s*$', t.strip())   # el par sale con su IP o con su nombre
        if m:
            _vpn(dev, block, ln, m.group(1), 'ipsec', '', local=m.group(2))
            peer = dev.vpn[-1]
            n += 1
            continue
        m = re.match(r'^\s*(\S+)\s+(up|down)\s+\S+', t)
        if m and peer is not None:
            peer['state'] = (peer['state'] + ';' if peer['state'] else '') + 'tunnel %s %s' % (m.group(1), m.group(2))
    return n


@_p2(('edgeos', 'pfsense'), ['sudo wg show all endpoints', 'wg show all endpoints', 'sudo wg show all latest-handshakes',
                             'wg show all latest-handshakes'])
def parse_wireguard(block, dev, ctx):
    """wg show all endpoints | latest-handshakes: pares WireGuard (sin llaves en la salida)."""
    endpoints = 'endpoints' in block.cmd
    n = 0
    pending = dev.__dict__.setdefault('_wg_peers', {})
    for ln, t in block.lines:
        toks = t.split()
        if len(toks) != 3 or not toks[1].endswith('='):
            continue
        key = (toks[0], toks[1])  # la llave pública solo se usa para unir ambas salidas; no se escribe
        rec = pending.get(key)
        if rec is None:
            _vpn(dev, block, ln, '', 'wireguard', '', iface=toks[0])
            rec = pending[key] = dev.vpn[-1]
        n += 1
        if endpoints:
            rec['peer'] = toks[2].rsplit(':', 1)[0].strip('[]') if toks[2] != '(none)' else ''   # [IPv6]:puerto
        else:
            ts = to_int(toks[2], 0)
            rec['state'] = 'no handshake' if not ts else 'last handshake %s UTC' % \
                (datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=ts)).strftime('%Y-%m-%d %H:%M:%S')
    return n


@_p2(('routeros',), ['ip ipsec active-peers print <REST>', 'ip ipsec policy print <REST>'])
def parse_ros_ipsec(block, dev, ctx):
    """/ip ipsec active-peers print | policy print (RouterOS), en tabla o clave=valor."""
    n = 0
    for rec in _ros_rows(block):
        peer = rec.get('remote-address') or rec.get('sa-dst-address') or rec.get('peer', '')
        if not peer:
            continue
        state = rec.get('state') or rec.get('ph2-state', '')
        _vpn(dev, block, rec['_ln'], peer, 'ipsec', state, local=rec.get('local-address') or rec.get('sa-src-address', ''),
             remote=rec.get('dst-address', ''), uptime=rec.get('uptime', ''))
        n += 1
    ros_cuadra(block)
    return n


# --- NTP ------------------------------------------------------------------------

def _ntp(dev, block, ln, server, ref_, stratum, reach, status, synced):
    dev.ntp_assoc.append({'server': server, 'reference': ref_, 'stratum': stratum, 'reach': reach,
                          'status': status, 'synced': synced, 'ref': block.ref(ln)})
