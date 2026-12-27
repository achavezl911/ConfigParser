# -*- coding: utf-8 -*-
"""
Pruebas de netcap_parser.py con unittest (sin dependencias externas).

Ejecutar desde la raíz del repositorio (el motor está en motor/ y las muestras en tests/netcap/samples/):
    python -m unittest tests/netcap/test_netcap_parser.py

La variable de entorno NETCAP_SAMPLES permite indicar otra ruta de samples/.
"""

import ast
import contextlib
import hashlib
import io
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
MOTOR = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'motor')
if MOTOR not in sys.path:
    sys.path.insert(0, MOTOR)

import netcap_parser as N  # noqa: E402

SAMPLES = os.environ.get('NETCAP_SAMPLES', os.path.join(HERE, 'samples'))
SCRIPT = os.path.join(MOTOR, 'netcap_parser.py')


# -----------------------------------------------------------------------------
# Utilidades de prueba
# -----------------------------------------------------------------------------

@contextlib.contextmanager
def sin_reconocedores():
    """1.6.1: apaga los dos reconocedores que tapan por contexto; queda la comprobación final, que es lo que se prueba."""
    def igual(_self, line, *_a, **_k):
        return line
    with mock.patch.object(N.Redactor, '_contexto', igual), mock.patch.object(N.Redactor, '_segundo', igual):
        yield


class FakeCtx(object):
    """Contexto mínimo para llamar a un parser de forma aislada."""

    def __init__(self, dev):
        self.dev = dev
        self.hostnames = []
        self.file = 't.txt'

    def set_hostname(self, name, source):
        self.hostnames.append(name)

    def platform(self, name):
        self.dev.platform_hits.add(name)


def make_block(family, cmd, text, start=1):
    b = N.Block(family, cmd, start, 't.txt')
    b.buffer = True
    for i, line in enumerate(text.split('\n'), start + 1):
        b.add(i, line)
    return b


def run_parser(func, family, cmd, text):
    dev = N.DeviceData()
    ctx = FakeCtx(dev)
    block = make_block(family, cmd, text)
    n = func(block, dev, ctx)
    return dev, n, ctx, block


class Stats(object):
    ansi_removed = 0
    pager_removed = 0
    timestamps_removed = 0


def redact_lines(family, cmd, lines):
    red = N.Redactor()
    red.start_block(family, cmd)
    out = [red.process(line, i + 1) for i, line in enumerate(lines)]
    return out, red


def sha_tree(root):
    res = {}
    froot = N.fs_path(root)
    for base, _d, files in os.walk(froot):
        for f in files:
            p = os.path.join(base, f)
            with open(p, 'rb') as fh:
                res[os.path.relpath(p, froot)] = hashlib.sha256(fh.read()).hexdigest()
    return res


# -----------------------------------------------------------------------------
# Limpieza y decodificación
# -----------------------------------------------------------------------------

class TestCleaning(unittest.TestCase):

    def test_ansi_osc_and_csi(self):
        line, _ = N.clean_line('\x1b]0;lab-asa-01\x07\x1b[?2004hlab-asa-01/sec/act# terminal pager 24', Stats())
        self.assertEqual(line, 'lab-asa-01/sec/act# terminal pager 24')

    def test_asa_pager_with_carriage_returns(self):
        line, _ = N.clean_line('<--- More --->\r              \rEncryption-3DES-AES : Disabled', Stats())
        self.assertEqual(line, 'Encryption-3DES-AES : Disabled')
        line, _ = N.clean_line('<--- More --->\r              \r!', Stats())
        self.assertEqual(line, '!')

    def test_ios_pager_with_backspaces(self):
        raw = ' --More-- ' + '\x08' * 9 + ' ' * 9 + '\x08' * 9 + 'License Level: lanbase'
        line, _ = N.clean_line(raw, Stats())
        self.assertEqual(line, 'License Level: lanbase')

    def test_timestamp_prefix(self):
        line, ts = N.clean_line('[2026-11-30 15:10:00] \x1b[?2004hLAB-ACC-01#show version', Stats())
        self.assertEqual(line, 'LAB-ACC-01#show version')
        self.assertEqual(ts, '2026-11-30 15:10:00')

    def test_backspace(self):
        self.assertEqual(N._apply_backspaces('abc\x08\x08d'), 'ad')

    def test_utf16_detection(self):
        info = N.FileInfo('09', os.path.join(SAMPLES, 'inputs', '09_mixed_dirty_utf16_lab-acc-01.txt'))
        self.assertTrue(N.sniff_text_file(info))
        self.assertEqual(info.encoding, 'utf-16-le')
        self.assertEqual(info.line_endings, 'CRLF')
        self.assertFalse(info.ends_with_newline)

    def test_cp1252_fallback(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, 'x.txt')
            with open(p, 'wb') as fh:
                fh.write('descripción\n'.encode('cp1252'))
            info = N.FileInfo('x.txt', p)
            self.assertTrue(N.sniff_text_file(info))
            self.assertEqual(info.encoding, 'cp1252')
            self.assertEqual([t for _, t, _ in N.iter_file_lines(info)], ['descripción'])
        finally:
            shutil.rmtree(d)

    def test_corrupted_detection(self):
        info = N.FileInfo('12', os.path.join(SAMPLES, 'inputs', '12_corrupted_upload.xml'))
        self.assertFalse(N.sniff_text_file(info))

    def test_docx_extraction_with_tab(self):
        info = N.FileInfo('11', os.path.join(SAMPLES, 'inputs', '11_plain_word_lab-ftd-02.docx'))
        N.extract_docx(info)
        self.assertIn('Interface\tName\tSecurity', info.docx_lines)
        self.assertEqual(info.docx_lines[0], '> show version')


# -----------------------------------------------------------------------------
# Redacción
# -----------------------------------------------------------------------------

class TestRedaction(unittest.TestCase):

    def assertRedacted(self, family, cmd, line, rtype, contains=None):
        out, red = redact_lines(family, cmd, [line])
        self.assertNotIn('CANARY', out[0])
        self.assertIn('<REDACTED:%s>' % rtype, out[0])
        if contains:
            self.assertIn(contains, out[0])
        return red

    def assertIntact(self, family, cmd, line, context=None):
        lines = (context or []) + [line]
        out, red = redact_lines(family, cmd, lines)
        self.assertEqual(out[-1], line)

    def test_cisco_contexts(self):
        rc = 'show running-config'
        red = self.assertRedacted('cisco', rc, 'enable secret 9 $9$CANARYx$abc', 'enable_secret', 'enable secret 9 ')
        self.assertEqual(red.events[0][2], 'type_9')
        self.assertRedacted('cisco', rc, 'username netadmin privilege 15 secret 9 $9$CANARYy$z', 'user_password')
        red = self.assertRedacted('cisco', rc, '  key-string 7 CANARY0822455D0A16', 'key_string')
        self.assertEqual(red.events[0][2], 'type_7')
        self.assertRedacted('cisco', rc, 'snmp-server community CANARY-ro RO 99', 'snmp_community', ' RO 99')
        self.assertRedacted('cisco', rc, 'crypto isakmp key CANARY-k address 198.51.100.9', 'isakmp_key',
                            ' address 198.51.100.9')
        self.assertRedacted('cisco', rc, 'snmp-server host OT 10.1.1.1 community CANARY-s version 2c',
                            'snmp_community', ' version 2c')
        self.assertRedacted('cisco', rc, 'failover key CANARY-fk', 'failover_key')
        self.assertRedacted('cisco', rc, 'ntp authentication-key 1 md5 CANARY-n', 'ntp_key')
        self.assertRedacted('cisco', rc, ' ikev2 local-authentication pre-shared-key CANARY-p', 'pre_shared_key')
        red = self.assertRedacted('cisco', rc, '  neighbor 10.20.40.9 password 0 CANARY-b', 'bgp_password')
        self.assertEqual(len(red.events), 1)

    def test_contextual_keys(self):
        out, red = redact_lines('cisco', 'show running-config',
                                ['tacacs server ISE1', ' address ipv4 10.10.10.40', ' key 7 CANARY121A'])
        self.assertEqual(out[2], ' key 7 <REDACTED:aaa_server_key>')
        out, red = redact_lines('cisco', 'show running-config', ['line vty 0 4', ' password 7 CANARY07'])
        self.assertEqual(out[1], ' password 7 <REDACTED:line_password>')
        self.assertEqual(len(red.events), 1)
        out, red = redact_lines('cisco', 'show running-config',
                                ['aaa-server ISE_LAB (IT_USERS) host 10.10.10.40', ' key CANARY-r'])
        self.assertEqual(out[1], ' key <REDACTED:aaa_server_key>')

    def test_decoys_not_redacted(self):
        rc = 'show running-config'
        for line in (' description DECOY-password-reset-portal-users', 'object network DECOY-KEY-SERVER',
                     'ssh key-exchange group dh-group14-sha256', 'ntp trusted-key 1', 'ntp server 10.50.1.123 key 1',
                     'aaa authentication ssh console LOCAL', 'snmp-server enable traps config', 'ssh stricthostkeycheck',
                     ' ip ospf authentication key-chain OSPF-KC', 'crypto key generate rsa modulus 2048',
                     ' neighbor 10.1.1.1 send-community', 'no service password-encryption'):
            self.assertIntact('cisco', rc, line)
        self.assertIntact('cisco', rc, ' key 1', context=['key chain OSPF-KC'])
        self.assertIntact('cisco', 'show version', 'Key Version         : A')

    def test_edgeos(self):
        cfg = 'show configuration commands'
        self.assertRedacted('edgeos', cfg, 'set interfaces wireguard wg0 private-key CANARYwgPrivKeyBBBB=', 'private_key')
        self.assertRedacted('edgeos', cfg, 'set service snmp community CANARY-e authorization ro', 'snmp_community',
                            ' authorization ro')
        red = self.assertRedacted('edgeos', cfg, "set system login user ubnt authentication encrypted-password "
                                                 "'$6$CANARYs$Zx9'", 'password_hash')
        self.assertEqual(red.events[0][2], 'sha512')
        self.assertRedacted('edgeos', cfg, 'set vpn ipsec site-to-site peer 203.0.113.4 authentication pre-shared-secret '
                                           'CANARY-psk', 'pre_shared_secret')
        for line in ('set vpn ipsec site-to-site peer 198.51.100.20 authentication mode pre-shared-secret',
                     'set interfaces wireguard wg0 peer DECOYpubKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= allowed-ips '
                     '10.99.0.2/32', "set interfaces ethernet eth1 description 'DECOY secret-garden uplink'"):
            self.assertIntact('edgeos', cfg, line)

    def test_routeros(self):
        out, red = redact_lines('routeros', '/ip ipsec identity print',
                                [' 0    peer=peer-siteB auth-method=pre-shared-key secret="CANARY-mt" generate-policy=no'])
        self.assertIn('secret="<REDACTED:secret>"', out[0])
        self.assertIn('auth-method=pre-shared-key', out[0])
        out, red = redact_lines('routeros', '/snmp community print detail',
                                [' 0 * name="CANARY-c" addresses=0.0.0.0/0 security=none',
                                 '     authentication-protocol=MD5 encryption-protocol=DES'])
        self.assertIn('name="<REDACTED:snmp_community>"', out[0])
        self.assertEqual(out[1], '     authentication-protocol=MD5 encryption-protocol=DES')
        self.assertEqual(len(red.events), 1)
        out, red = redact_lines('routeros', '/snmp community print', [
            'Flags: * - default', ' #   NAME          ADDRESSES       SECURITY   READ-ACCESS',
            ' 0 * CANARY-pub    0.0.0.0/0       none       yes', ' 1   CANARY-two    10.0.0.0/8      none       yes'])
        self.assertEqual(out[2], ' 0 * <REDACTED:snmp_community>    0.0.0.0/0       none       yes')
        self.assertEqual(out[3], ' 1   <REDACTED:snmp_community>    10.0.0.0/8      none       yes')
        self.assertEqual(out[1], ' #   NAME          ADDRESSES       SECURITY   READ-ACCESS')
        out, red = redact_lines('cisco', 'show snmp community', ['Community name: CANARY-x', 'Community Index: c1'])
        self.assertEqual(out, ['Community name: <REDACTED:snmp_community>', 'Community Index: c1'])

    def test_pfsense_xml(self):
        out, red = redact_lines('pfsense', 'grep x /cf/conf/config.xml', [
            '\t\t\t<bcrypt-hash>$2y$10$CANARYpfBcrypt</bcrypt-hash>', '\t\t<rocommunity>CANARY-s</rocommunity>',
            '\t\t\t<descr>DECOY password policy portal</descr>'])
        self.assertEqual(out[0], '\t\t\t<bcrypt-hash><REDACTED:password_hash></bcrypt-hash>')
        self.assertEqual(out[1], '\t\t<rocommunity><REDACTED:snmp_community></rocommunity>')
        self.assertEqual(out[2], '\t\t\t<descr>DECOY password policy portal</descr>')
        self.assertEqual(red.events[0][2], 'bcrypt')

    def test_certificate_blocks(self):
        out, red = redact_lines('cisco', 'show running-config', [
            'crypto ca certificate chain FMC_CA', ' certificate ca 0a1b2c3d', '    308201f2 30820159',
            '    0f310d30 0b060355', '  quit', 'ssh stricthostkeycheck'])
        # 1.2.5: el certificado es público y se conserva completo (cabecera y cuerpo hexadecimal); se cuenta igual
        self.assertEqual(out, ['crypto ca certificate chain FMC_CA', ' certificate ca 0a1b2c3d', '    308201f2 30820159',
                               '    0f310d30 0b060355', '  quit', 'ssh stricthostkeycheck'])
        self.assertEqual(len(red.cert_events), 1)
        out, red = redact_lines('cisco', 'show crypto ca certificates', [
            '-----BEGIN CERTIFICATE-----', 'MIIB', '-----END CERTIFICATE-----', 'after'])
        self.assertEqual(out, ['-----BEGIN CERTIFICATE-----', 'MIIB', '-----END CERTIFICATE-----', 'after'])
        # La llave privada PEM sigue omitida y cuenta como secreto
        out, red = redact_lines('cisco', 'show running-config', [
            '-----BEGIN RSA PRIVATE KEY-----', 'MIIEValor1x', '-----END RSA PRIVATE KEY-----', 'after'])
        self.assertEqual(out, ['<REDACTED:private_key>', None, None, 'after'])
        self.assertEqual([(e[1], e[5]) for e in red.events], [('private_key', N.CLASS_SECRET)])

    def test_truncated_certificate_blocks_do_not_skip_rules(self):
        # Un certificado o un PEM cortado (sin quit/END) termina en la primera línea que no es parte de él: esa
        # línea pasa por las reglas (antes se omitía todo lo que seguía).
        out, _ = redact_lines('cisco', 'show running-config', [
            'crypto pki certificate chain TP', ' certificate ca 01', '  3082022B 30820194',
            'enable secret 0 Valor1x', '-----BEGIN CERTIFICATE-----', 'MIIBxx', 'username u password 0 Valor2x',
            '-----BEGIN OPENSSH PRIVATE KEY-----', 'b3BlValor3x', 'ip domain name lab.example'])
        self.assertEqual(out[2], '  3082022B 30820194')
        self.assertEqual(out[3], 'enable secret 0 <REDACTED:enable_secret>')
        self.assertNotIn('Valor2x', out[6])
        self.assertEqual(out[7:], ['<REDACTED:private_key>', None, 'ip domain name lab.example'])


# -----------------------------------------------------------------------------
# Parsers (fragmentos de las muestras)
# -----------------------------------------------------------------------------

class TestParsersFTD(unittest.TestCase):

    def test_clish_version(self):
        dev, n, ctx, _ = run_parser(N.parse_ftd_clish_version, 'clish', 'show version', '\n'.join([
            '---------------------[ lab-ftd-01 ]---------------------',
            'Model                     : Cisco Firepower 1140 Threat Defense (78) Version 7.2.5 (Build 208)',
            'UUID                      : 1a2b3c4d-0000-4111-8222-333344445555',
            'VDB version               : 376']))
        self.assertEqual(ctx.hostnames, ['lab-ftd-01'])
        self.assertEqual(dev.facts['model'], 'FPR-1140')
        self.assertEqual(dev.facts['ftd_version'], '7.2.5 (Build 208)')
        self.assertEqual(dev.facts['vdb'], '376')

    def test_show_network(self):
        dev, n, ctx, _ = run_parser(N.parse_ftd_network, 'clish', 'show network', '\n'.join([
            '===============[ System Information ]===============', 'Hostname                  : lab-ftd-01',
            'IPv4 Default route', '  Gateway                 : 10.50.1.1', '',
            '======================[ management0 ]=======================', 'Admin State               : enabled',
            'Link                      : Up', '----------------------[ IPv4 ]----------------------',
            'Address                   : 10.50.1.21', 'Netmask                   : 255.255.255.0']))
        self.assertEqual(dev.facts['management_ip'], '10.50.1.21/24')
        self.assertEqual(dev.facts['mgmt_gateway'], '10.50.1.1')
        rec = dev.iface('management0')
        self.assertEqual((rec['ipv4'], rec['prefix_len'], rec['oper']), ('10.50.1.21', 24, 'up'))

    def test_access_control_config_multiline(self):
        dev, n, ctx, _ = run_parser(N.parse_ftd_acc, 'clish', 'show access-control-config', '\n'.join([
            '===================[ LAB-ACP ]====================', 'Default Action            : Block',
            'Logging Configuration', '    DC                    : Enabled', 'Rule Hits                 : 5512', '',
            '=========[ Rule Set: Mandatory (Mandatory) ]==========',
            '-----------------[ Rule: IT-to-OT-DMZ-HTTPS ]------------------',
            '    Action                    : Allow', '    Source Zones              : IT_USERS',
            '    Source Networks           : NG_IT_USERS (group)', '        10.10.10.0/24', '        10.10.11.0/24',
            '    Destination Ports         : HTTPS (protocol 6, port 443)', '    Logging Configuration',
            '        DC                    : Enabled', '        End                   : Enabled',
            '    Rule Hits                 : 48211',
            '    Intrusion Policy          : Balanced Security and Connectivity']))
        acc = dev.acc
        self.assertEqual((acc['policy'], acc['default_action'], acc['default_hits']), ('LAB-ACP', 'Block', 5512))
        r = acc['rules'][0]
        self.assertEqual(r['section'], 'Mandatory')
        self.assertEqual(r['fields']['source networks'], ['NG_IT_USERS (group)', '10.10.10.0/24', '10.10.11.0/24'])
        self.assertEqual(r['logging'], {'dc': 'Enabled', 'end': 'Enabled'})
        self.assertEqual(N.servicios(r['fields']['destination ports']), [('tcp', 443, 443)])


class TestParsersCisco(unittest.TestCase):

    def test_asa_version_and_mate(self):
        text = '\n'.join(['Cisco Adaptive Security Appliance Software Version 9.20(2)10',
                          'lab-asa-01 up 339 days 4 hours', 'failover cluster up 339 days 4 hours',
                          'Hardware:   FPR-3105, 29384 MB RAM, CPU Xeon D-1700 series 2400 MHz, 1 CPU (8 cores)',
                          'Serial Number: FLM2750ABCD',
                          'Configuration last modified by enable_15 at 17:45:38.259 UTC Nov 16 2026'])
        dev, n, ctx, _ = run_parser(N.parse_cisco_show_version, 'cisco', 'show version', text)
        self.assertEqual(dev.facts['lina_version'], '9.20(2)10')
        self.assertEqual(dev.facts['hw_model'], 'FPR-3105')
        self.assertEqual(dev.facts['uptime'], '339 days 4 hours')
        self.assertEqual(dev.facts['last_config_change'], '2026-11-16 17:45:38 UTC by enable_15')

    def test_iosxe_stack_serials(self):
        text = '\n'.join(['Cisco IOS XE Software, Version 17.15.03', 'Last reload reason: Reload Command',
                          'cisco C9300-48P (X86) processor with 1331521K/6147K bytes of memory.',
                          'Motherboard Serial Number          : FOC24010YYY',
                          'System Serial Number               : FOC2401X0AA', '',
                          'Switch Ports Model              SW Version        SW Image              Mode',
                          '------ ----- -----              ----------        ----------            ----',
                          '*    1 65    C9300-48P          17.15.03          CAT9K_IOSXE           INSTALL',
                          '     2 65    C9300-48P          17.15.03          CAT9K_IOSXE           INSTALL', '', '',
                          'Switch 02', '---------', 'Motherboard Serial Number          : FOC24010ZZZ',
                          'System Serial Number               : FOC2401X0AB'])
        dev, n, ctx, _ = run_parser(N.parse_cisco_show_version, 'cisco', 'show version', text)
        self.assertEqual(dev.facts['sw_version'], '17.15.3')
        self.assertEqual([(u['unit'], u['serial']) for u in dev.units],
                         [('switch 1', 'FOC2401X0AA'), ('switch 2', 'FOC2401X0AB')])
        self.assertIn('cisco_iosxe', dev.platform_hits)

    def test_failover_tabs(self):
        text = '\n'.join(['Failover On', 'Failover unit Secondary',
                          'Serial Number: Ours FLM2750ABCD, Mate FLM2750ABCE', '\tThis host: Secondary - Active',
                          '\t\t  Interface TENANT_A (10.70.1.1): Normal (Monitored)',
                          '\tOther host: Primary - Standby Ready',
                          '\t\t  Interface TENANT_A (10.70.1.4): Normal (Monitored)'])
        dev, n, ctx, _ = run_parser(N.parse_asa_failover, 'cisco', 'show failover', text)
        self.assertEqual([(u['serial'], u['ha_role'], u['ha_state']) for u in dev.units],
                         [('FLM2750ABCD', 'Secondary', 'Active'), ('FLM2750ABCE', 'Primary', 'Standby Ready')])
        self.assertEqual(dev.facts['failover']['other']['ifaces']['TENANT_A'], '10.70.1.4')

    def test_routes_asa_multipath_and_dotted_masks(self):
        text = '\n'.join([
            'S*       0.0.0.0 0.0.0.0 [1/0] via 203.0.113.1, OUTSIDE',
            'C        10.10.10.0 255.255.255.0 is directly connected, IT_USERS',
            'O        10.30.0.0 255.255.0.0 [110/20] via 10.10.10.2, 5d02h, IT_USERS',
            '                               [110/20] via 10.10.10.3, 5d02h, IT_USERS',
            'B        172.16.50.0 255.255.255.0 [20/0] via 10.20.40.9, 3w1d'])
        dev, n, ctx, block = run_parser(N.parse_cisco_routes, 'cisco', 'show route', text)
        self.assertEqual(n, 5)
        ospf = [r for r in dev.routes if r['prefix'] == '10.30.0.0']
        self.assertEqual([(r['prefix_len'], r['next_hop'], r['ecmp_index']) for r in ospf],
                         [(16, '10.10.10.2', 0), (16, '10.10.10.3', 1)])
        bgp = [r for r in dev.routes if r['protocol'] == 'bgp'][0]
        self.assertEqual((bgp['next_hop'], bgp['age'], bgp['interface']), ('10.20.40.9', '3w1d', ''))
        self.assertFalse(block.truncated)

    def test_routes_ios_vrf_and_subnet_count(self):
        text = '\n'.join(['Routing Table: OT_A', '      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks',
                          'C        10.30.0.0/16 is directly connected, Vlan30',
                          'L        10.30.0.1/32 is directly connected, Vlan30'])
        dev, n, ctx, block = run_parser(N.parse_cisco_routes, 'cisco', 'show ip route vrf OT_A', text)
        self.assertEqual(set(r['table'] for r in dev.routes), {'OT_A'})
        self.assertFalse(block.truncated)
        dev, n, ctx, block = run_parser(N.parse_cisco_routes, 'cisco', 'show ip route', text.rsplit('\n', 1)[0])
        self.assertTrue(block.truncated)  # declara 2 subredes y solo llega 1

    def test_ospf_bgp_neighbors(self):
        dev, n, ctx, _ = run_parser(N.parse_ospf_neighbors, 'cisco', 'show ospf neighbor', '\n'.join([
            'Neighbor ID     Pri   State           Dead Time   Address         Interface',
            '10.255.0.2        1   FULL/DR         0:00:35     10.10.10.2      IT_USERS']))
        self.assertEqual((dev.neighbors[0]['neighbor_id'], dev.neighbors[0]['state']), ('10.255.0.2', 'FULL/DR'))
        dev, n, ctx, _ = run_parser(N.parse_bgp_summary, 'cisco', 'show bgp summary', '\n'.join([
            'BGP router identifier 10.20.40.1, local AS number 65010',
            'Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd',
            '10.20.40.9      4        65020   30211   30190       12    0    0 3w1d            1',
            '10.20.40.10     4        65021       0       0        1    0    0 never    Idle',
            '10.20.40.11     4        65022       0       0        1    0    0 never    Idle (Admin)']))
        self.assertEqual(dev.facts['bgp_local_as'], '65010')
        self.assertEqual([(r['state'], r['prefixes_received']) for r in dev.neighbors],
                         [('Established', 1), ('Idle', ''), ('Idle (Admin)', '')])

    def test_nat_detail(self):
        dev, n, ctx, _ = run_parser(N.parse_asa_nat_detail, 'cisco', 'show nat detail', '\n'.join([
            'Manual NAT Policies (Section 1)',
            '2 (OT_SCADA) to (OUTSIDE) source static HOST_HMI_01 PUB_HMI_01',
            '    translate_hits = 0, untranslate_hits = 0',
            '    Source - Origin: 10.20.30.15/32, Translated: 203.0.113.5/32', '',
            'Auto NAT Policies (Section 2)', '1 (OT_DMZ) to (OUTSIDE) source static OBJ_JUMP_HOST 203.0.113.6',
            '    translate_hits = 22, untranslate_hits = 488',
            '    Source - Origin: 10.20.40.15/32, Translated: 203.0.113.6/32']))
        self.assertEqual([(x['section'], x['line'], x['type'], x['translate_hits']) for x in dev.nat],
                         [('manual', 2, 'static', 0), ('auto', 1, 'static', 22)])

    def test_access_list_object_group_expansion(self):
        text = '\n'.join([
            'access-list CSM_FW_ACL_; 3 elements; name hash: 0x4a69e3f3',
            'access-list CSM_FW_ACL_ line 7 remark rule-id 268435457: L7 RULE: IT-to-OT-DMZ-HTTPS',
            'access-list CSM_FW_ACL_ line 8 advanced permit tcp ifc IT_USERS object-group NG_IT_USERS ifc OT_DMZ '
            'object-group NG_OT_DMZ eq https rule-id 268435457 (hitcnt=48211) 0x9b9f2b60',
            '  access-list CSM_FW_ACL_ line 8 advanced permit tcp ifc IT_USERS 10.10.10.0 255.255.255.0 ifc OT_DMZ '
            '10.20.40.0 255.255.255.0 eq https rule-id 268435457 (hitcnt=46000) 0x1a2b3c4d',
            '  access-list CSM_FW_ACL_ line 8 advanced permit tcp ifc IT_USERS 10.10.11.0 255.255.255.0 ifc OT_DMZ '
            '10.20.40.0 255.255.255.0 eq https rule-id 268435457 (hitcnt=2211) 0x2b3c4d5e',
            'access-list CSM_FW_ACL_ line 19 advanced deny ip any any rule-id 268434432 event-log flow-start '
            '(hitcnt=5512) 0x97aa021a'])
        dev, n, ctx, block = run_parser(N.parse_asa_access_list, 'cisco', 'show access-list', text)
        types = [r['row_type'] for r in dev.acl_rows]
        self.assertEqual(types, ['remark', 'object_group_parent', 'ace', 'ace', 'ace'])
        kids = [r for r in dev.acl_rows if r['parent'] is not None]
        self.assertEqual(sum(r['hitcnt'] for r in kids), 48211)
        self.assertEqual((kids[0]['src'], kids[0]['dst'], kids[0]['dst_port'], kids[0]['rule_name']),
                         ('10.10.10.0/24', '10.20.40.0/24', '443', 'IT-to-OT-DMZ-HTTPS'))
        self.assertFalse(block.truncated)
        self.assertEqual(dev.acl_meta['CSM_FW_ACL_']['declared'], 3)

    def test_interfaces_status_and_vrf(self):
        dev, n, ctx, _ = run_parser(N.parse_ios_int_status, 'cisco', 'show interfaces status', '\n'.join([
            'Port         Name               Status       Vlan       Duplex  Speed Type',
            'Gi1/0/12     OLD-PLC            err-disabled 30           auto   auto 10/100/1000BaseTX',
            'Gi1/0/47     TO-LAB-ACC-01      connected    trunk      a-full a-1000 10/100/1000BaseTX',
            'Gi2/0/1                         notconnect   1            auto   auto 10/100/1000BaseTX']))
        self.assertEqual(n, 3)
        self.assertEqual(dev.iface('GigabitEthernet1/0/12')['oper'], 'err-disabled')
        self.assertEqual(dev.iface('Gi1/0/47')['vlan'], 'trunk')
        dev, n, ctx, _ = run_parser(N.parse_ios_vrf, 'cisco', 'show vrf', '\n'.join([
            '  Name                             Default RD            Protocols   Interfaces',
            '  Mgmt-vrf                         <not set>             ipv4,ipv6   Gi0/0',
            '  OT_A                             65000:30              ipv4        Vl30']))
        self.assertEqual(dev.vrfs['OT_A']['rd'], '65000:30')
        self.assertEqual(dev.vrfs['OT_A']['interfaces'], ['Vlan30'])

    def test_cdp_lldp(self):
        dev, n, ctx, _ = run_parser(N.parse_cdp_detail, 'cisco', 'show cdp neighbors detail', '\n'.join([
            '-------------------------', 'Device ID: LAB-ACC-01.lab.local', 'Entry address(es):',
            '  IP address: 10.10.99.11', 'Platform: cisco WS-C3750X-48P,  Capabilities: Switch IGMP',
            'Interface: GigabitEthernet1/0/47,  Port ID (outgoing port): GigabitEthernet1/1/1']))
        nb = dev.neighbors[0]
        self.assertEqual((nb['remote_name'], nb['neighbor_ip'], nb['remote_platform'], nb['remote_interface']),
                         ('LAB-ACC-01.lab.local', '10.10.99.11', 'cisco WS-C3750X-48P', 'GigabitEthernet1/1/1'))
        dev, n, ctx, _ = run_parser(N.parse_lldp_detail, 'cisco', 'show lldp neighbors detail', '\n'.join([
            '------------------------------------------------', 'Local Intf: Gi1/0/46', 'Port id: eth1',
            'System Name: lab-wan-r1', 'Management Addresses:', '    IP: 10.10.98.1']))
        self.assertEqual((dev.neighbors[0]['remote_name'], dev.neighbors[0]['neighbor_ip']), ('lab-wan-r1', '10.10.98.1'))

    def test_running_config_asa(self):
        text = '\n'.join([': Saved', 'ASA Version 9.20(2)10', 'hostname lab-asa-01', 'interface Management1/1',
                          ' management-only', ' nameif management',
                          ' ip address 10.70.50.60 255.255.255.0 standby 10.70.50.61', 'access-group ANY-2-ANY global',
                          'http server enable', 'http 0.0.0.0 0.0.0.0 management', 'telnet timeout 5',
                          'snmp-server host management 10.70.50.200 community <REDACTED:snmp_community> version 2c',
                          ': end'])
        dev, n, ctx, block = run_parser(N.parse_cisco_running_config, 'cisco', 'show running-config', text)
        self.assertIn('config_complete', dev.flags)
        rec = dev.iface('Management1/1')
        self.assertEqual((rec['nameif'], rec['standby_ip'], rec['management_only']), ('management', '10.70.50.61', True))
        self.assertEqual(dev.acl_meta['ANY-2-ANY']['applied'], ['global'])
        self.assertEqual(len(dev.cfg['http_access']), 1)
        self.assertEqual(len(dev.cfg['telnet_access']), 0)
        self.assertEqual(len(dev.cfg['snmp_v12']), 1)
        dev, n, ctx, block = run_parser(N.parse_cisco_running_config, 'cisco', 'show running-config',
                                        text.rsplit('\n', 1)[0])
        self.assertTrue(block.truncated)
        self.assertNotIn('config_complete', dev.flags)

    def test_running_config_ios_filtered_is_incomplete(self):
        dev, n, ctx, block = run_parser(N.parse_cisco_running_config, 'cisco',
                                        'show running-config | exclude password|secret', 'hostname X\nline vty 0 4\nend')
        self.assertIn('config', dev.flags)
        self.assertNotIn('config_complete', dev.flags)

    def test_command_abbreviations(self):
        self.assertEqual(N.find_parser('cisco', 'sh run')[0], N.parse_cisco_running_config)
        self.assertEqual(N.find_parser('cisco', 'sh ip int br')[0], N.parse_ip_int_brief)
        self.assertEqual(N.find_parser('cisco', 'show ip route vrf OT_A')[0], N.parse_cisco_routes)
        self.assertEqual(N.find_parser('routeros', '/routing/ospf/neighbor/print')[0], N.parse_ros_ospf_neighbors)
        self.assertIsNone(N.find_parser('cisco', 'show logging')[0])


class TestParsersOthers(unittest.TestCase):

    def test_edgeos_interfaces_continuation(self):
        dev, n, ctx, _ = run_parser(N.parse_edgeos_interfaces, 'edgeos', 'show interfaces', '\n'.join([
            'Interface    IP Address                        S/L  Description',
            '---------    ----------                        ---  -----------',
            'eth3         -                                 A/D', 'lo           127.0.0.1/8                       u/u',
            '             ::1/128']))
        self.assertEqual(dev.iface('lo')['secondary'], ['::1/128'])
        self.assertEqual(dev.iface('eth3')['admin'], 'down')

    def test_edgeos_routes_selected(self):
        dev, n, ctx, _ = run_parser(N.parse_edgeos_routes, 'edgeos', 'show ip route', '\n'.join([
            'S    *> 0.0.0.0/0 [1/0] via 198.51.100.33, eth0',
            'O       10.10.98.0/24 [110/10] is directly connected, eth1, 5d02h',
            'O E2 *> 10.40.0.0/16 [110/20] via 10.10.98.2, eth1, 5d02h']))
        self.assertEqual([(r['code'], r['selected']) for r in dev.routes], [('S', True), ('O', False), ('O E2', True)])

    def test_routeros_records_and_addresses(self):
        dev, n, ctx, _ = run_parser(N.parse_ros_ospf_neighbors, 'routeros', '/routing ospf neighbor print', '\n'.join([
            ' 0 instance=default router-id=10.255.0.10 address=10.10.97.1 interface=ether2 priority=1',
            '   dr-address=10.10.97.2 state="Full" state-changes=6 adjacency=5d2h']))
        nb = dev.neighbors[0]
        self.assertEqual((nb['neighbor_id'], nb['state'], nb['local_interface']), ('10.255.0.10', 'Full', 'ether2'))
        dev, n, ctx, _ = run_parser(N.parse_ros_ip_address, 'routeros', '/ip address print', '\n'.join([
            'Flags: X - disabled, I - invalid, D - dynamic', ' #   ADDRESS            NETWORK         INTERFACE',
            ' 0   10.10.97.2/24      10.10.97.0      ether2', ' 2 X 10.10.95.1/24      10.10.95.0      ether5']))
        self.assertEqual([(a['ip'], a['disabled']) for a in dev.cfg['ros_addresses']],
                         [('10.10.97.2', False), ('10.10.95.1', True)])

    def test_pfsense_ifconfig(self):
        dev, n, ctx, _ = run_parser(N.parse_pf_ifconfig, 'pfsense', 'ifconfig -a', '\n'.join([
            'igb0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500',
            '\tinet 203.0.113.18 netmask 0xfffffff8 broadcast 203.0.113.23',
            '\tinet 203.0.113.20 netmask 0xffffffff broadcast 203.0.113.20 vhid 1', '\tstatus: active',
            'igb3: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500',
            '\tinet 172.31.255.1 netmask 0xfffffffc broadcast 172.31.255.3', '\tstatus: no carrier']))
        self.assertEqual((dev.iface('igb0')['prefix_len'], dev.iface('igb0')['vip']), (29, ['203.0.113.20/32 vhid 1']))
        self.assertEqual((dev.iface('igb3')['admin'], dev.iface('igb3')['oper']), ('up', 'down'))

    def test_pfsense_rules_and_nat(self):
        r = N.parse_pf_rule_line('pass in quick on igb0 reply-to (igb0 203.0.113.17) inet proto tcp from any to '
                                 '10.10.80.60 port = 23 flags S/SA keep state label "USER_RULE: Legacy telnet"')
        self.assertEqual((r['interface'], r['protocol'], r['dst'], r['dst_port'], r['label']),
                         ('igb0', 'tcp', '10.10.80.60', '23', 'USER_RULE: Legacy telnet'))
        self.assertIsNone(N.parse_pf_rule_line('scrub on igb0 all fragment reassemble'))
        self.assertIsNone(N.parse_pf_rule_line('anchor "relayd/*" all'))
        dev, n, ctx, _ = run_parser(N.parse_pf_nat, 'pfsense', 'pfctl -s nat', '\n'.join([
            'no nat proto carp all', 'nat on igb0 inet from 10.10.80.0/24 to any -> 203.0.113.20 port 1024:65535',
            'rdr on igb0 inet proto tcp from any to 203.0.113.20 port = 8443 -> 10.10.80.50 port 443']))
        self.assertEqual([x['pf_kind'] for x in dev.nat], ['nat', 'rdr'])
        self.assertEqual(dev.nat[1]['internal_host'], '10.10.80.50')

    def test_hios(self):
        dev, n, ctx, _ = run_parser(N.parse_hios_system_info, 'hios', 'show system info', '\n'.join([
            'System Description.........................Hirschmann Modular Industrial Switch HiOS-3A-09.0.04',
            'System name................................LAB-RFO-83',
            'Device type................................MSP30-16040SCZ9HHE3A',
            'Software release (RAM).....................09.0.04']))
        self.assertEqual((dev.facts['model'], dev.facts['sw_version'], ctx.hostnames),
                         ('MSP30-16040SCZ9HHE3A', '09.0.04', ['LAB-RFO-83']))
        self.assertIn('hios', dev.platform_hits)
        dev, n, ctx, _ = run_parser(N.parse_hios_ospf_neighbors, 'hios', 'show ip ospf neighbor brief',
                                    '10.255.83.82    1        10.83.2.2          1/2               2-way        33')
        self.assertEqual(dev.neighbors[0]['state'], '2-way')

    def test_fmc_parsing(self):
        self.assertEqual(N.parse_fmc_port('443 (https) / tcp'), (443, 'tcp'))
        self.assertEqual(N.parse_fmc_port('502 / tcp'), (502, 'tcp'))
        self.assertEqual(N.parse_fmc_protocol('udp (17)'), 'udp')
        self.assertEqual(N.to_int('2,400,000'), 2400000)


class TestLogic(unittest.TestCase):

    def test_ace_coverage(self):
        dev = N.DeviceData()
        b = N.NAce(dev, {'protocol': 'ip', 'src_if': 'IT', 'src': 'any', 'dst_if': 'OT', 'dst': 'any',
                         'action': 'permit'}, 'r1', 1)
        a = N.NAce(dev, {'protocol': 'tcp', 'src_if': 'IT', 'src': '10.10.10.0/24', 'dst_if': 'OT',
                         'dst': '10.20.30.0/24', 'dst_port': '23', 'action': 'permit'}, 'r2', 2)
        c = N.NAce(dev, {'protocol': 'tcp', 'src_if': 'DMZ', 'src': '10.20.40.20/32', 'dst_if': 'OT',
                         'dst': '10.20.30.0/24', 'dst_port': '502', 'action': 'permit'}, 'r3', 3)
        self.assertTrue(N.ace_covers(b, a))
        self.assertFalse(N.ace_covers(a, b))
        self.assertFalse(N.ace_covers(b, c))

    def test_domain_heuristic(self):
        self.assertEqual(N.domain_heuristic('OUTSIDE'), 'EXTERNAL')
        self.assertEqual(N.domain_heuristic('OT_DMZ'), 'OT-DMZ')
        self.assertEqual(N.domain_heuristic('OT_SCADA'), 'OT')
        self.assertEqual(N.domain_heuristic('IT_USERS'), 'IT')
        self.assertEqual(N.domain_heuristic('diagnostic'), 'MGMT')
        self.assertIsNone(N.domain_heuristic('TENANT_A'))
        self.assertIsNone(N.domain_heuristic('BOTTOM'))

    def test_pseudonymizer(self):
        p = N.Pseudonymizer(b'k' * 32)
        out = p.apply('10.10.10.21 10.10.10.55 255.255.255.0 0.0.0.255 0.0.0.0 127.0.0.1 10.20.30.15/32')
        toks = out.split()
        self.assertEqual(toks[0].split('.')[0], toks[1].split('.')[0])
        self.assertTrue(toks[0].endswith('.21'))
        self.assertEqual(toks[2:6], ['255.255.255.0', '0.0.0.255', '0.0.0.0', '127.0.0.1'])
        self.assertTrue(toks[6].startswith('N') and toks[6].endswith('.15/32'))
        self.assertEqual(N.find_ipv4(out), ['255.255.255.0', '0.0.0.255', '0.0.0.0', '127.0.0.1'])

    def test_host_key_and_versions(self):
        self.assertEqual(N.host_key('lab-asa-01/sec/act'), 'lab-asa-01')
        self.assertEqual(N.host_key('LAB-ACC-01.lab.local'), 'lab-acc-01')
        self.assertEqual(N.strip_version_zeros('17.15.03'), '17.15.3')
        self.assertEqual(N.ftd_model_from_text('Cisco Firepower 1140 Threat Defense (78)'), 'FPR-1140')


# -----------------------------------------------------------------------------
# Extremo a extremo (las mismas aserciones que --selftest)
# -----------------------------------------------------------------------------

class TestEndToEnd(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix='netcap_test_')
        cls.inputs_before = sha_tree(os.path.join(SAMPLES, 'inputs'))
        cls.results = N.selftest_assertions(SAMPLES, cls.work)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def _check(self, prefixes):
        sel = [r for r in self.results if r[0].startswith(prefixes)]
        self.assertTrue(sel, 'sin aserciones para %r' % (prefixes,))
        for name, ok, detail in sel:
            with self.subTest(assertion=name):
                self.assertTrue(ok, '%s %s' % (name, detail))

    def test_run_and_files(self):
        self._check(('run.', 'files.', 'package.'))

    def test_secrets(self):
        self._check(('secrets.',))

    def test_devices(self):
        self._check(('devices.', 'outputs.'))

    def test_flows(self):
        self._check(('flows.',))

    def test_topology(self):
        self._check(('topology.',))

    def test_findings(self):
        self._check(('findings.',))

    def test_determinism(self):
        self._check(('determinism.',))

    def test_pseudonymization(self):
        self._check(('pseudonymize.',))

    def test_v121_blocklist_c01(self):
        self._check(('v121.C-01.', 'v121.C-02.', 'v121.C-03.'))

    def test_v121_false_positives_s2(self):
        self._check(tuple('v121.C-%02d.' % n for n in range(5, 10)))

    def test_v121_false_negatives_s3(self):
        self._check(tuple('v121.C-%02d.' % n for n in range(10, 14)))

    def test_v121_data_s4(self):
        self._check(tuple('v121.C-%02d.' % n for n in range(14, 19)) + ('v121.columna_al_final.',))

    def test_v121_html_xlsx(self):
        self._check(('v121.html.', 'v121.xlsx.', 'v121.C-25.'))

    def test_v122_garbage(self):
        self._check(('v122.',))

    def test_v123_rtf_duplicates_modifying(self):
        self._check(('v123.',))

    def test_all_assertions(self):
        failed = [r for r in self.results if not r[1]]
        self.assertEqual(failed, [])

    def test_inputs_not_modified(self):
        self.assertEqual(sha_tree(os.path.join(SAMPLES, 'inputs')), self.inputs_before)

    def test_no_canary_anywhere_including_local_only(self):
        for base, _d, files in os.walk(self.work):
            for f in files:
                with open(os.path.join(base, f), 'rb') as fh:
                    data = fh.read()
                self.assertNotIn(b'CANARY', data, f)
                self.assertNotIn('CANARY'.encode('utf-16-le'), data, f)


class TestCLI(unittest.TestCase):

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_cli_')

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def _main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = N.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_version(self):
        code, out, _ = self._main(['--version'])
        self.assertEqual(code, 0)
        self.assertIn(N.__version__, out)

    def test_output_not_empty_requires_overwrite(self):
        outdir = os.path.join(self.work, 'o')
        os.makedirs(outdir)
        with open(os.path.join(outdir, 'x.txt'), 'w') as fh:
            fh.write('x')
        code, _, err = self._main(['--input', os.path.join(SAMPLES, 'inputs', '06_hios_lab-rfo-83.txt'),
                                   '--output', outdir])
        self.assertEqual(code, 1)
        code, out, _ = self._main(['--input', os.path.join(SAMPLES, 'inputs', '06_hios_lab-rfo-83.txt'),
                                   '--output', outdir, '--overwrite'])
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(os.path.join(outdir, 'x.txt')))
        self.assertIn('Read export/00_README_REVIEW.md before sending', out)
        self.assertIn('SHA-256', out)

    def test_bad_arguments_exit_1(self):
        self.assertEqual(self._main(['--input', os.path.join(self.work, 'no-existe'), '--output',
                                     os.path.join(self.work, 'o')])[0], 1)
        self.assertEqual(self._main(['--no-such-flag'])[0], 1)

    def test_console_has_counts_not_content(self):
        code, out, _ = self._main(['--input', os.path.join(SAMPLES, 'inputs'), '--output',
                                   os.path.join(self.work, 'o'), '--zones',
                                   os.path.join(SAMPLES, 'maps', 'zones_map.csv'), '--networks',
                                   os.path.join(SAMPLES, 'maps', 'networks_map.csv')])
        self.assertEqual(code, 2)
        self.assertNotIn('CANARY', out)
        self.assertNotIn('$sha512$', out)

    def test_pseudo_key_file_reuse(self):
        inp = os.path.join(SAMPLES, 'inputs', '04_edgeos_lab-wan-r1.txt')
        o1, o2 = os.path.join(self.work, 'p1'), os.path.join(self.work, 'p2')
        self._main(['--input', inp, '--output', o1, '--pseudonymize'])
        key = os.path.join(o1, 'local_only', 'pseudonym_key.txt')
        self._main(['--input', inp, '--output', o2, '--pseudonymize', '--pseudo-key-file', key])
        a = sha_tree(os.path.join(o1, 'export'))
        b = sha_tree(os.path.join(o2, 'export'))
        # v1.2.0: el libro, el informe, el LÉAME y devices.csv llevan la fecha de corrida; se comparan
        # las tablas y las configuraciones (lo que depende de la llave de seudonimización).
        keep = lambda d: dict((k, v) for k, v in d.items() if (k.startswith(('tables/', 'configs_sanitized/'))
                                                                and k != 'tables/devices.csv'))
        self.assertEqual(keep(a), keep(b))

    def test_include_raw(self):
        o = os.path.join(self.work, 'raw')
        code, _, _ = self._main(['--input', os.path.join(SAMPLES, 'inputs', '05_routeros_lab-hub-01.txt'),
                                 '--output', o, '--include-raw'])
        raw = os.path.join(o, 'export', 'raw_sanitized', 'lab-hub-01')
        texts = []
        for f in os.listdir(raw):
            with open(os.path.join(raw, f), encoding='utf-8') as fh:
                texts.append(fh.read())
        # 1.2.5: se copian todos los comandos con salida, también los que tienen parser
        self.assertGreater(len(texts), 1)
        ident = [t for t in texts if '/ip ipsec identity print' in t.split('\n')[0]]
        self.assertEqual(len(ident), 1)
        # 1.2.4 (S-08): un bloque cuyo comando muestra secretos no se copia; queda solo el encabezado y el motivo
        self.assertIn('<block omitted: the command may show secrets>', ident[0])
        self.assertEqual(len(ident[0].strip().split('\n')), 2)
        for t in texts:
            self.assertNotIn('CANARY', t)

    def test_secret_scan_failure_deletes_export(self):
        inp = os.path.join(self.work, 'in')
        os.makedirs(inp)
        with open(os.path.join(inp, 'sw.txt'), 'w', encoding='utf-8') as fh:
            fh.write('SW1#show running-config\nhostname SW1\ninterface Vlan1\n description $1$abcdefgh$xyz\nend\n'
                     'SW1#exit\n')
        o = os.path.join(self.work, 'scan')
        code, out, _ = self._main(['--input', inp, '--output', o])
        self.assertEqual(code, 3)  # v1.2.0: fuga de secreto = código 3
        self.assertFalse(os.path.exists(os.path.join(o, 'export')))
        self.assertFalse(os.path.exists(os.path.join(o, 'export.zip')))
        self.assertNotIn('$1$abcdefgh', out)

    def test_docx_nbsp_prompt_and_fmc_table(self):
        import zipfile

        def p(text):
            return '<w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>' % text

        def row(cells):
            return '<w:tr>%s</w:tr>' % ''.join('<w:tc>%s</w:tc>' % p(c) for c in cells)

        hdr = ['Initiator IP', 'Responder IP', 'Destination Port / ICMP Code', 'Protocol', 'Action',
               'Access Control Rule', 'Ingress Security Zone', 'Egress Security Zone', 'Device', 'Count']
        body = (p('&gt; show version') + p('---------------------[ lab-ftd-09 ]---------------------') +
                p('Model : Cisco Firepower 2130 Threat Defense (77) Version 7.0.1 (Build 84)') +
                '<w:tbl>' + row(hdr) +
                row(['10.10.10.5', '10.20.30.7', '502 / tcp', 'tcp (6)', 'Allow', 'R1', 'IT_USERS', 'OT_SCADA',
                     'lab-ftd-09', '1,000']) +
                row(['10.10.10.5', '10.20.30.7', '502 / tcp', 'tcp (6)', 'Allow', 'R1', 'IT_USERS', 'OT_SCADA',
                     'lab-ftd-09', '5']) + '</w:tbl>')
        doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.'
               'openxmlformats.org/wordprocessingml/2006/main"><w:body>%s</w:body></w:document>' % body)
        inp = os.path.join(self.work, 'docx')
        os.makedirs(inp)
        with zipfile.ZipFile(os.path.join(inp, 'reporte.docx'), 'w') as zf:
            zf.writestr('[Content_Types].xml', '<Types/>')
            zf.writestr('word/document.xml', doc.encode('utf-8'))
            zf.writestr('word/media/image1.png', b'\x89PNG')
        o = os.path.join(self.work, 'docx_out')
        run = N.run_pipeline(N.Options([inp], o, zones=os.path.join(SAMPLES, 'maps', 'zones_map.csv'),
                                       networks=os.path.join(SAMPLES, 'maps', 'networks_map.csv')))
        files = run.tables['files']
        self.assertEqual(files[0]['status'], 'parsed')
        self.assertEqual(files[0]['images_ignored'], 1)
        self.assertEqual([d['device_id'] for d in run.tables['devices']], ['lab-ftd-09'])
        self.assertEqual(run.tables['devices'][0]['model'], 'FPR-2130')
        self.assertEqual(len(run.tables['flows']), 1)
        self.assertEqual(run.tables['flows'][0]['connections'], 1005)
        self.assertEqual([f['check'] for f in run.tables['finding_items'] if f['check'].startswith('FL')], ['FL-01'])

    def test_unsupported_and_hidden_files(self):
        inp = os.path.join(self.work, 'in2')
        os.makedirs(inp)
        for name, data in (('report.pdf', b'%PDF-1.4'), ('.hidden.txt', b'x'), ('~$doc.docx', b'x'),
                           ('events.csv', b'a,b,c\n1,2,3\n')):
            with open(os.path.join(inp, name), 'wb') as fh:
                fh.write(data)
        o = os.path.join(self.work, 'unsup')
        code, out, _ = self._main(['--input', inp, '--output', o])
        self.assertEqual(code, 2)
        with open(os.path.join(o, 'export', 'tables', 'files.csv'), encoding='utf-8-sig') as fh:
            txt = fh.read()
        self.assertIn('report.pdf', txt)
        self.assertIn('events.csv', txt)
        # 1.2.4 (ROB-01): el mensaje nunca cita celdas de la entrada; 1.5.0 (D28): tampoco las cuenta
        self.assertIn(N.CSV_UNRECOGNIZED_MESSAGE, txt)
        self.assertNotIn('columna(s)', txt)
        self.assertNotIn('a, b, c', txt)
        self.assertIn('.hidden.txt', txt)   # 1.8.0 (D-70): omitido, y se dice
        self.assertNotIn('~$doc.docx', txt)
        self.assertEqual(txt.count('skipped_unsupported'), 3)

    def test_parser_exception_marks_block_unparsed(self):
        original = N.parse_hios_system_info

        def boom(block, dev, ctx):
            raise ValueError('contenido que no debe salir: CANARY')

        try:
            for i, entry in enumerate(N.PARSER_REGISTRY):
                if entry[2] is original:
                    N.PARSER_REGISTRY[i] = (entry[0], entry[1], boom, entry[3])
            o = os.path.join(self.work, 'exc')
            code, out, err = self._main(['--input', os.path.join(SAMPLES, 'inputs', '06_hios_lab-rfo-83.txt'),
                                         '--output', o])
        finally:
            for i, entry in enumerate(N.PARSER_REGISTRY):
                if entry[2] is boom:
                    N.PARSER_REGISTRY[i] = (entry[0], entry[1], original, entry[3])
        self.assertEqual(code, 2)
        with open(os.path.join(o, 'export', 'tables', 'commands.csv'), encoding='utf-8-sig') as fh:
            self.assertIn('show system info,parser_error', fh.read())  # v1.2.0 §2.13
        for base, _d, files in os.walk(o):
            for f in files:
                with open(os.path.join(base, f), 'rb') as fh:
                    self.assertNotIn(b'CANARY', fh.read())


# -----------------------------------------------------------------------------
# Respaldos RANCID, capturas sin prompt y archivos que no son capturas (datos sintéticos)
# -----------------------------------------------------------------------------

RANCID_ASA = '\r\n'.join([
    '!RANCID-CONTENT-TYPE: cisco', '!', '!Chassis type: FPR-1140 - a PIX', '!Serial Number: JADTEST0001',
    '!Image: Compiled: on Fri 23-Jan-26 04:16 GMT by builders', '!', 'config-register 0x1', '', ': ',
    ': Serial Number: JADTEST0001', ': Hardware:   FPR-1140, 14065 MB RAM, CPU Atom C3000 series', '!',
    'ASA Version 9.22(2)32 ', '!', 'hostname fw-test-01', '!enable password <removed>', '!',
    'interface Ethernet1/1', ' nameif OUTSIDE', ' security-level 0', ' ip address 203.0.113.10 255.255.255.0', '!',
    'interface Ethernet1/2', ' nameif IT_USERS', ' security-level 100', ' ip address 10.10.10.1 255.255.255.0', '!',
    'object network SRV_OT', ' host 10.20.30.5',
    'object-group network NG_SCADA', ' network-object object SRV_OT', ' network-object 10.20.31.0 255.255.255.0',
    'object-group service SVC_INSEGURO tcp', ' port-object eq telnet', ' port-object eq ftp',
    'access-list IT_IN remark acceso de usuarios', 'access-list IT_IN extended permit icmp any4 any4 echo',
    'access-list IT_IN extended permit icmp any4 any4 unreachable',
    'access-list IT_IN extended permit tcp any4 object-group NG_SCADA object-group SVC_INSEGURO',
    'access-list IT_IN extended permit tcp any4 host 10.20.30.5 eq telnet',
    'access-list CP extended deny ip host 198.51.100.66 any', 'access-list CP extended permit ip any any',
    'access-group IT_IN in interface IT_USERS', 'access-group CP in interface OUTSIDE control-plane',
    'snmp-server user U1 G1 v3 engineID 80000009fe encrypted auth sha aa:bb:cc:dd:ee:ff:00:11 priv aes 128 '
    '11:22:33:44:55:66:77:88',
    'webvpn', ' storage-key s3cr3tstorage', 'ntp server 10.50.1.123', 'logging host IT_USERS 10.10.10.200',
    ': end'])  # sin salto de línea final, como los respaldos reales


class TestBackupsAndPromptless(unittest.TestCase):

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_bak_')
        self.inp = os.path.join(self.work, 'in')
        os.makedirs(self.inp)

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def _write(self, name, text):
        with open(os.path.join(self.inp, name), 'w', encoding='utf-8', newline='') as fh:
            fh.write(text)

    def _run(self, zones=True):
        z = os.path.join(SAMPLES, 'maps', 'zones_map.csv') if zones else None
        n = os.path.join(SAMPLES, 'maps', 'networks_map.csv') if zones else None
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            return N.run_pipeline(N.Options([self.inp], os.path.join(self.work, 'out'), zones=z, networks=n))

    def test_rancid_asa_backup(self):
        self._write('fw-test-01.txt', RANCID_ASA)
        run = self._run()
        t = run.tables
        self.assertEqual(t['files'][0]['status'], 'parsed')
        self.assertIn('RANCID', t['files'][0]['message'])
        d = t['devices'][0]
        self.assertEqual((d['device_id'], d['platform'], d['model'], d['sw_version'], d['serials'], d['config_complete']),
                         ('fw-test-01', 'cisco_asa', 'FPR-1140', '9.22(2)32', 'JADTEST0001', 'yes'))
        self.assertEqual([c['status'] for c in t['commands']], ['parsed'])
        # Secretos que RANCID no quita: llaves SNMPv3 y storage-key
        types = sorted(r['type'] for r in t['redactions'])
        self.assertEqual(types, ['snmp_user_auth', 'snmp_user_priv', 'storage_key'])
        with open(os.path.join(self.work, 'out', 'export', 'configs_sanitized', 'fw-test-01.txt'), encoding='utf-8') as fh:
            cfg = fh.read()
        for secret in ('aa:bb:cc', '11:22:33', 's3cr3tstorage'):
            self.assertNotIn(secret, cfg)
        self.assertIn(': end', cfg)
        # ACL de configuración con object-groups expandidos
        acl = [r for r in t['acl_entries'] if r['acl'] == 'IT_IN']
        self.assertEqual([r['row_type'] for r in acl], ['remark', 'ace', 'ace', 'ace', 'ace'])
        fnd = [(f['check'], f['object'], f['severity']) for f in t['finding_items'] if f['check'].startswith('FW')]
        # telnet/ftp de IT hacia OT (por grupos de objetos) -> FW-04; la línea 5 queda sombreada por la 4
        self.assertIn(('FW-04', 'IT_IN line 4', 'high'), fnd)
        self.assertIn(('FW-03', 'IT_IN line 5', 'medium'), fnd)
        # echo no cubre unreachable; la ACL de control-plane no se evalúa como política de tránsito
        self.assertNotIn(('FW-03', 'IT_IN line 3', 'medium'), fnd)
        self.assertFalse([f for f in fnd if f[1].startswith('CP ')])
        cp = [r for r in t['acl_entries'] if r['acl'] == 'CP']
        self.assertTrue(cp and cp[0]['applied_as'].endswith('(control-plane)'))
        # 1.8.0: 'logging host' sin 'logging enable' no envía nada (C-03 con C-12)
        self.assertEqual(sorted(f['check'] for f in t['finding_items'] if f['check'] in N.V1_CHECKS and f['check'].startswith('MG')), ['MG-06'])

    def test_rancid_ios_header(self):
        text = '\n'.join(['!RANCID-CONTENT-TYPE: cisco', '!', '!Chassis type: C9300-24T', '!Serial Number: FJCTEST01',
                          '!Serial Number: FJCTEST02', '!Image: Software: CAT9K_IOSXE, 17.9.4a, RELEASE SOFTWARE (fc3)',
                          '!Slot 1: type C9300-24T             FJCTEST01  a410.b632.7c80, 41 ports',
                          '!Slot 2: type C9300-24T             FJCTEST02  a410.b633.6d80, 41 ports',
                          '!NAME: "Switch 1",              DESCR: "C9300-24T"', '!PID: C9300-24T', '!VID: V05',
                          '!SN: FJCTEST01', '!', 'version 17.9', 'hostname SW-TEST-01', '!', 'interface Vlan10',
                          ' ip address 10.10.10.5 255.255.255.0', '!', 'line vty 0 4', ' transport input ssh', '!',
                          'end'])
        self._write('sw.txt', text)
        t = self._run().tables
        d = t['devices'][0]
        self.assertEqual((d['device_id'], d['platform'], d['sw_version'], d['serials'], d['ha_mode']),
                         ('sw-test-01', 'cisco_iosxe', '17.9.4a', 'FJCTEST01;FJCTEST02', 'stack (2)'))
        self.assertEqual(t['inventory_components'][0]['sn'], 'FJCTEST01')
        mg = sorted(f['check'] for f in t['finding_items'] if f['check'] in N.V1_CHECKS)
        self.assertEqual(mg, ['MG-02', 'MG-05', 'MG-06'])

    def test_edgeos_backup_without_final_newline(self):
        self._write('r1.txt', '# r1:~$ show configuration commands | no-more\n'
                              'set service ssh port 22\nset system host-name edge-r1\n'
                              'set system ntp server 10.50.1.123\nset system syslog host 10.1.1.1 facility all level err\n'
                              'set system time-zone UTC')   # 1.8.0: un nodo posterior a todo lo que se busca la cierra
        t = self._run().tables
        self.assertEqual(t['commands'][0]['status'], 'parsed')
        self.assertEqual(t['devices'][0]['config_complete'], 'yes')
        with open(os.path.join(self.work, 'out', 'export', 'configs_sanitized', 'edge-r1.txt'), encoding='utf-8') as fh:
            cfg = fh.read()
        self.assertIn('set system syslog host 10.1.1.1 facility all level err', cfg)
        self.assertIn('set system time-zone UTC', cfg)

    def test_pfsense_bare_commands(self):
        self._write('Section E pf-test-01.txt', '\n'.join([
            'Date', 'Mon Nov 30 18:11:12 EST 2026', 'cat /etc/version', '2.4.5-RELEASE', 'ifconfig -a',
            'igb0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500',
            '\tinet 203.0.113.18 netmask 0xfffffff8 broadcast 203.0.113.23', '\tstatus: active',
            'pfctl -s rules', 'block drop in log inet all label "Default deny rule IPv4"',
            'pass in quick on igb0 inet proto tcp from any to any port = 23 flags S/SA keep state label "USER_RULE: t"',
            '']))
        t = self._run().tables
        d = t['devices'][0]
        self.assertEqual((d['device_id'], d['hostname'], d['platform'], d['sw_version']),
                         ('pf-test-01', 'pf-test-01', 'pfsense', '2.4.5-RELEASE'))  # v1.2.0 §2.6: etiqueta
        self.assertEqual([(c['command'], c['status']) for c in t['commands']],
                         [('Date', 'parsed'), ('cat /etc/version', 'parsed'), ('ifconfig -a', 'parsed'),
                          ('pfctl -s rules', 'no_end')])   # 1.8.0: nada detrás de la última dice que esté entera
        self.assertEqual(len(t['policy_rules']), 2)

    def test_routerdb_and_banner(self):
        self._write('router.db', '10.0.0.1;cisco;up\n10.0.0.2;vyos;down\n10.0.0.3;cisco;up\n')
        self._write('r9.txt', '\n****\n* THIS IS A SECURE SYSTEM *\n****\nWelcome to EdgeOS\n'
                              'admin@r9:~$ show version\nVersion:      v2.0.8\nHW model:     EdgeRouter Pro 8-Port\n'
                              'admin@r9:~$ exit\n')
        t = self._run().tables
        files = dict((f['file'], f) for f in t['files'])
        # v1.2.0 (§2.12): el router.db se carga como inventario y se cruza con los equipos capturados.
        self.assertEqual(files['router.db']['status'], 'parsed')
        self.assertIn('RANCID router.db', files['router.db']['message'])
        inv = [r for r in t['rancid_inventory'] if r['host']]
        self.assertEqual([r['host'] for r in inv], ['10.0.0.1', '10.0.0.2', '10.0.0.3'])
        self.assertEqual([r['state'] for r in inv], ['up', 'down', 'up'])
        self.assertTrue(all(r['captured'] == 'no' for r in inv))
        out = [r['device_id'] for r in t['rancid_inventory'] if r['cross_check'] == 'outside_inventory']
        self.assertEqual(out, ['r9'])
        self.assertEqual(files['r9.txt']['devices'], 'r9')
        self.assertEqual([c['command'] for c in t['commands']], ['show version', 'exit'])

    def test_bgp_community_entries_is_not_a_secret(self):
        self._write('r8.txt', 'admin@r8:~$ show ip bgp summary\n2 BGP community entries using 48 bytes of memory\n'
                              'admin@r8:~$ exit\n')
        o = os.path.join(self.work, 'raw')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            run = N.run_pipeline(N.Options([self.inp], o, include_raw=True))
        self.assertEqual(run.secret_scan.get('result'), 'ok')


# -----------------------------------------------------------------------------
# Fase 2: fixtures propios (formatos de la documentación pública; datos ficticios)
# -----------------------------------------------------------------------------

def P(func, family, cmd, *lines):
    return run_parser(func, family, cmd, '\n'.join(lines))


class TestPhase2Parsers(unittest.TestCase):
    """Cada fixture reproduce el formato documentado por el fabricante con datos ficticios (validado=no)."""

    def test_vlan_brief_ios_nxos_dell(self):
        dev, n, _c, _b = P(N.parse_vlan_brief, 'cisco', 'show vlan brief',
                           'VLAN Name                             Status    Ports',
                           '---- -------------------------------- --------- -------------------------------',
                           '1    default                          active    Gi1/0/2, Gi1/0/3, Gi1/0/4',
                           '                                                Gi1/0/5',
                           '30   OT_SCADA                         active    Gi1/0/1, Gi1/0/12',
                           '1002 fddi-default                     act/unsup')
        self.assertEqual([(v['vlan'], v['name'], v['status']) for v in dev.vlans],
                         [('1', 'default', 'active'), ('30', 'OT_SCADA', 'active'), ('1002', 'fddi-default', 'act/unsup')])
        self.assertEqual(dev.vlans[0]['ports'], ['Gi1/0/2', 'Gi1/0/3', 'Gi1/0/4', 'Gi1/0/5'])
        dev, n, _c, _b = P(N.parse_vlan_brief, 'cisco', 'show vlan',
                           '    NUM    Status    Description                     Q Ports',
                           '*   1      Active                                    U Te 0/0-47')
        self.assertEqual((dev.vlans[0]['vlan'], dev.vlans[0]['status']), ('1', 'active'))

    def test_trunk_and_description(self):
        dev, n, _c, _b = P(N.parse_interfaces_trunk, 'cisco', 'show interfaces trunk',
                           'Port        Mode             Encapsulation  Status        Native vlan',
                           'Gi1/0/47    on               802.1q         trunking      1', '',
                           'Port        Vlans allowed on trunk', 'Gi1/0/47    10,30,98-99', '',
                           'Port        Vlans allowed and active in management domain', 'Gi1/0/47    10,30')
        self.assertEqual(dev.iface('GigabitEthernet1/0/47')['vlan'], 'trunk (allowed 10,30,98-99)')
        dev, n, _c, _b = P(N.parse_interfaces_description, 'cisco', 'show interfaces description',
                           'Interface                      Status         Protocol Description',
                           'Gi1/0/1                        up             up       SCADA-HMI-01',
                           'Gi1/0/2                        admin down     down     RESERVA')
        self.assertEqual((dev.iface('Gi1/0/1')['description'], dev.iface('Gi1/0/2')['admin']), ('SCADA-HMI-01', 'down'))

    def test_interface_detail_ios_asa_ise(self):
        dev, n, _c, _b = P(N.parse_interface_detail, 'cisco', 'show interfaces Vlan10',
                           'Vlan10 is up, line protocol is up ', '  Hardware is Ethernet SVI, address is 00aa.bbcc.0001',
                           '  Description: USUARIOS', '  Internet address is 10.10.10.2/24')
        rec = dev.iface('Vlan10')
        self.assertEqual((rec['ipv4'], rec['prefix_len'], rec['description'], rec['oper']), ('10.10.10.2', 24, 'USUARIOS', 'up'))
        dev, n, _c, _b = P(N.parse_interface_detail, 'cisco', 'show interface detail',
                           'Interface Ethernet1/2 "IT_USERS", is up, line protocol is up',
                           '        IP address 10.10.10.1, subnet mask 255.255.255.0')
        rec = dev.iface('Ethernet1/2')
        self.assertEqual((rec['nameif'], rec['ipv4'], rec['prefix_len']), ('IT_USERS', '10.10.10.1', 24))
        dev, n, _c, _b = P(N.parse_interface_detail, 'cisco', 'show interface', 'GigabitEthernet 0',
                           '        flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500',
                           '        inet 10.50.1.40  netmask 255.255.255.0  broadcast 10.50.1.255')
        rec = dev.iface('GigabitEthernet 0')
        self.assertEqual((rec['ipv4'], rec['prefix_len'], rec['oper']), ('10.50.1.40', 24, 'up'))
        self.assertFalse(N._is_iface_detail_cmd(['show', 'interfaces', 'status'], ''))
        self.assertTrue(N._is_iface_detail_cmd(['show', 'interface', 'Ethernet1/1'], ''))

    def test_port_channels(self):
        dev, n, _c, _b = P(N.parse_port_channel, 'cisco', 'show etherchannel summary',
                           'Group  Port-channel  Protocol    Ports',
                           '------+-------------+-----------+-----------------------------------------------',
                           '1      Po1(SU)         LACP      Gi1/0/1(P)  Gi1/0/2(P)',
                           '                                 Gi2/0/1(P)')
        self.assertEqual(dev.port_channels[0]['members'], ['Gi1/0/1(P)', 'Gi1/0/2(P)', 'Gi2/0/1(P)'])
        dev, n, _c, _b = P(N.parse_port_channel, 'cisco', 'show port-channel summary',
                           '1     Po10(SU)    Eth      LACP      Eth1/49(P)   Eth1/50(P)')
        self.assertEqual((dev.port_channels[0]['port_channel'], dev.port_channels[0]['protocol']), ('Po10', 'LACP'))

    def test_mac_table_variants(self):
        dev, n, _c, _b = P(N.parse_mac_table, 'cisco', 'show mac address-table dynamic',
                           '          Mac Address Table', 'Vlan    Mac Address       Type        Ports',
                           '  30    0050.56aa.bbcc    DYNAMIC     Gi1/0/1',
                           '*   10     0050.56aa.bbcd   dynamic  0         F      F    Eth1/1',
                           '1        00:80:63:11:22:33  1/1        1        learned',
                           'Total Mac Addresses for this criterion: 3')
        self.assertEqual([(m['vlan'], m['port'], m['type']) for m in dev.macs],
                         [('30', 'Gi1/0/1', 'dynamic'), ('10', 'Eth1/1', 'dynamic'), ('1', '1/1', 'learned')])

    def test_arp_variants(self):
        dev, n, _c, _b = P(N.parse_arp, 'cisco', 'show ip arp',
                           'Protocol  Address          Age (min)  Hardware Addr   Type   Interface',
                           'Internet  10.10.10.1              5   0050.56aa.bbcc  ARPA   Vlan10',
                           '\tinside 10.10.10.40 0050.56aa.bbce 120')
        self.assertEqual([(a['ip'], a['interface'], a['age']) for a in dev.arp],
                         [('10.10.10.1', 'Vlan10', '5'), ('10.10.10.40', 'inside', '120')])  # 1.2.4 (CIS-25): edad del ASA
        dev, n, _c, _b = P(N.parse_arp, 'pfsense', 'arp -an',
                           '? (10.10.80.254) at 0c:c4:7a:00:00:01 on igb1 permanent [ethernet]',
                           '? (10.10.80.9) at (incomplete) on igb1 expired [ethernet]')
        self.assertEqual([(a['mac'], a['interface']) for a in dev.arp], [('0c:c4:7a:00:00:01', 'igb1'), ('(incomplete)', 'igb1')])
        dev, n, _c, _b = P(N.parse_arp, 'edgeos', 'show arp',
                           'Address                  HWtype  HWaddress           Flags Mask            Iface',
                           '10.10.98.2               ether   00:aa:bb:cc:00:01   C                     eth1')
        self.assertEqual(dev.arp[0]['interface'], 'eth1')

    def test_span_ios_nxos(self):
        dev, n, _c, _b = P(N.parse_span, 'cisco', 'show monitor session all', 'Session 1', '---------',
                           'Type                     : Local Session', 'Source Ports             :',
                           '    Both                 : Gi1/0/1', 'Destination Ports        : Gi1/0/48',
                           '    Encapsulation        : Native', '          Ingress        : Disabled')
        self.assertEqual([(s['source'], s['direction'], s['destination']) for s in dev.span],
                         [('Gi1/0/1', 'both', 'Gi1/0/48')])
        dev, n, _c, _b = P(N.parse_span, 'cisco', 'show monitor session all', 'session 2', '---------------',
                           'type              : local', 'state             : up', 'source intf       :',
                           '    rx            : Eth1/1', '    tx            : Eth1/2',
                           'destination ports : Eth1/48')
        self.assertEqual([(s['source'], s['direction'], s['state']) for s in dev.span],
                         [('Eth1/1', 'rx', 'up'), ('Eth1/2', 'tx', 'up')])

    def test_hsrp_vrrp_eigrp(self):
        dev, n, _c, _b = P(N.parse_hsrp_brief, 'cisco', 'show standby brief',
                           'Interface   Grp  Pri P State   Active          Standby         Virtual IP',
                           'Vl10        10   110 P Active  local           10.10.10.3      10.10.10.1')
        nb = dev.neighbors[0]
        self.assertEqual((nb['protocol'], nb['neighbor_ip'], nb['state'], nb['established']),
                         ('hsrp', '10.10.10.1', 'Active', True))
        dev, n, _c, _b = P(N.parse_vrrp, 'cisco', 'show vrrp brief',
                           'Interface          Grp Pri Time  Own Pre State   Master addr     Group addr',
                           'Gi1/0/1            1   110 3570       Y  Master  10.20.30.2      10.20.30.1')
        self.assertEqual((dev.neighbors[0]['state'], dev.neighbors[0]['neighbor_ip']), ('Master', '10.20.30.1'))
        dev, n, _c, _b = P(N.parse_eigrp_neighbors, 'cisco', 'show ip eigrp neighbors',
                           'EIGRP-IPv4 Neighbors for AS(10)',
                           'H   Address                 Interface              Hold Uptime   SRTT   RTO  Q  Seq',
                           '0   10.30.0.2               Vl30                     13 1d02h       1   100  0  5')
        self.assertEqual((dev.neighbors[0]['neighbor_ip'], dev.neighbors[0]['remote_as']), ('10.30.0.2', '10'))

    def test_vpc_vlt(self):
        dev, n, _c, _b = P(N.parse_vpc, 'cisco', 'show vpc', 'vPC domain id                     : 10',
                           'Peer status                       : peer adjacency formed ok',
                           'vPC keep-alive status             : peer is alive', 'vPC role                          : primary')
        self.assertEqual((dev.neighbors[0]['protocol'], dev.neighbors[0]['established'], dev.facts['ha_mode']),
                         ('vpc', True, 'vPC primary'))
        dev, n, _c, _b = P(N.parse_vlt, 'cisco', 'show vlt brief', ' Domain ID:                 1',
                           ' Role:                      Primary', ' ICL Link Status:           Up',
                           ' VLT Peer Status:           Up')
        self.assertEqual((dev.neighbors[0]['protocol'], dev.neighbors[0]['state']), ('vlt', 'Up'))

    def test_ospf_process_and_lsdb(self):
        dev, n, _c, _b = P(N.parse_ospf_process, 'cisco', 'show ip ospf',
                           ' Routing Process "ospf 1" with ID 10.255.0.2')
        self.assertEqual(dev.cfg['ospf_router_id'][0]['value'], '10.255.0.2')
        dev, n, _c, _b = P(N.parse_ospf_lsdb, 'cisco', 'show ip ospf database router',
                           '            OSPF Router with ID (10.255.0.2) (Process ID 1)', '',
                           '                Router Link States (Area 0)', '', '  LS age: 1234',
                           '  LS Type: Router Links', '  Link State ID: 10.255.0.2',
                           '  Advertising Router: 10.255.0.2', '  Number of Links: 2', '',
                           '    Link connected to: a Transit Network',
                           '     (Link ID) Designated Router address: 10.10.10.1',
                           '     (Link Data) Router Interface address: 10.10.10.2', '      Number of MTID metrics: 0',
                           '       TOS 0 Metrics: 1', '', '    Link connected to: a Stub Network',
                           '     (Link ID) Network/subnet number: 10.255.0.2',
                           '     (Link Data) Network Mask: 255.255.255.255', '       TOS 0 Metrics: 1')
        self.assertEqual([(l['area'], l['link_type'], l['link_id'], l['link_data'], l['metric']) for l in dev.lsdb_router],
                         [('0', 'transit', '10.10.10.1', '10.10.10.2', 1), ('0', 'stub', '10.255.0.2', '255.255.255.255', 1)])
        dev, n, _c, _b = P(N.parse_ospf_lsdb, 'cisco', 'show ip ospf database external',
                           '                Type-5 AS External Link States', '', '  LS age: 1123',
                           '  LS Type: AS External Link', '  Link State ID: 10.40.0.0 (External Network Number )',
                           '  Advertising Router: 10.255.0.10', '  Network Mask: /16',
                           '        Metric Type: 2 (Larger than any link state path)', '        Metric: 20',
                           '        Forward Address: 0.0.0.0', '        External Route Tag: 0')
        e = dev.lsdb_external[0]
        self.assertEqual((e['prefix'], e['prefix_len'], e['metric_type'], e['metric'], e['adv_router']),
                         ('10.40.0.0', 16, 'E2', 20, '10.255.0.10'))
        self.assertTrue(N._is_lsdb_cmd(['show', 'ip', 'ospf', '1', 'database', 'router', 'self-originate'], ''))
        self.assertFalse(N._is_lsdb_cmd(['show', 'ip', 'ospf', 'database', 'network'], ''))

    def test_bgp_neighbors_detail_and_dedupe(self):
        dev, n, _c, _b = P(N.parse_bgp_neighbors_detail, 'edgeos', 'show ip bgp neighbors',
                           'BGP neighbor is 198.51.100.1, remote AS 64500, local AS 65010, external link',
                           '  BGP version 4, remote router ID 198.51.100.1',
                           '  BGP state = Established, up for 2d14h37m', '  12 accepted prefixes')
        nb = dev.neighbors[0]
        self.assertEqual((nb['neighbor_ip'], nb['remote_as'], nb['state'], nb['prefixes_received'], nb['established']),
                         ('198.51.100.1', '64500', 'Established', 12, True))
        dev.neighbors.insert(0, N._new_neighbor('bgp', N.Block('cisco', 'x', 1, 't'), 1, neighbor_ip='198.51.100.1',
                                                remote_as='64500', state='Established', established=True))
        N._dedupe_bgp_neighbors(dev)
        self.assertEqual(len(dev.neighbors), 1)
        self.assertEqual(dev.neighbors[0]['neighbor_id'], '198.51.100.1')

    def test_vpn_asa_ios_strongswan_wireguard(self):
        dev, n, _c, _b = P(N.parse_vpn_sessiondb_l2l, 'cisco', 'show vpn-sessiondb l2l', 'Session Type: LAN-to-LAN', '',
                           'Connection   : 198.51.100.9', 'Index        : 12        IP Addr      : 198.51.100.9',
                           'Protocol     : IKEv2 IPsec', 'Duration     : 2d 14h:07m:17s')
        self.assertEqual((dev.vpn[0]['peer'], dev.vpn[0]['kind'], dev.vpn[0]['uptime']),
                         ('198.51.100.9', 'l2l IKEv2 IPsec', '2d 14h:07m:17s'))
        dev, n, _c, _b = P(N.parse_crypto_ikev2_sa, 'cisco', 'show crypto ikev2 sa', 'IKEv2 SAs:', '',
                           'Session-id:7, Status:UP-ACTIVE, IKE count:1, CHILD count:1', '',
                           'Tunnel-id Local                 Remote                fvrf/ivrf  Status     Role',
                           '123456    203.0.113.1/500       198.51.100.9/500      Global/Global  READY  INITIATOR')
        self.assertEqual((dev.vpn[0]['peer'], dev.vpn[0]['state']), ('198.51.100.9', 'UP-ACTIVE'))
        dev, n, _c, _b = P(N.parse_crypto_ipsec_sa, 'cisco', 'show crypto ipsec sa', 'interface: outside',
                           '    Crypto map tag: CM, seq num: 10, local addr: 203.0.113.1',
                           '      local ident (addr/mask/prot/port): (10.10.0.0/255.255.0.0/0/0)',
                           '      remote ident (addr/mask/prot/port): (10.99.0.0/255.255.255.0/0/0)',
                           '      current_peer: 198.51.100.9')
        self.assertEqual((dev.vpn[0]['interface'], dev.vpn[0]['remote_networks']), ('outside', '10.99.0.0/24'))
        dev, n, _c, _b = P(N.parse_swanctl_sas, 'pfsense', 'swanctl --list-sas',
                           'con1000: #12, ESTABLISHED, IKEv2, 1111_i* 2222_r',
                           "  local  '203.0.113.20' @ 203.0.113.20[500]", "  remote '198.51.100.30' @ 198.51.100.30[500]",
                           '  con1000{5}:  INSTALLED, TUNNEL, reqid 1, ESP:AES_GCM_16-256',
                           '    local  10.10.80.0/24|/0', '    remote 10.98.0.0/24|/0')
        v = dev.vpn[0]
        self.assertEqual((v['peer'], v['state'], v['remote_networks']), ('198.51.100.30', 'established', '10.98.0.0/24'))
        dev = N.DeviceData()
        ctx = FakeCtx(dev)
        N.parse_wireguard(make_block('edgeos', 'sudo wg show all endpoints',
                                     'wg0\tPUBKEYPEERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t198.51.100.40:51820'), dev, ctx)
        N.parse_wireguard(make_block('edgeos', 'sudo wg show all latest-handshakes',
                                     'wg0\tPUBKEYPEERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t1796052696'), dev, ctx)
        self.assertEqual(len(dev.vpn), 1)
        self.assertEqual(dev.vpn[0]['peer'], '198.51.100.40')
        self.assertTrue(dev.vpn[0]['state'].startswith('last handshake 2026-'))
        self.assertNotIn('PUBKEY', str(dev.vpn[0]))

    def test_ntp_variants(self):
        dev, n, _c, _b = P(N.parse_ntp, 'cisco', 'show ntp associations',
                           '  address         ref clock       st   when   poll reach  delay  offset   disp',
                           '*~10.50.1.123     .GPS.            1     12     64   377  1.234  0.123  0.456',
                           ' ~10.50.1.124     10.50.1.123      2     40     64   377  1.111  0.100  0.400',
                           ' * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured')
        self.assertEqual([(a['server'], a['stratum'], a['reach'], a['synced']) for a in dev.ntp_assoc],
                         [('10.50.1.123', '1', '377', True), ('10.50.1.124', '2', '377', False)])
        dev, n, _c, _b = P(N.parse_ntp, 'edgeos', 'show ntp',
                           '     remote           refid      st t when poll reach   delay   offset  jitter',
                           '==============================================================================',
                           '*time.example.net .GPS.           1 u   12   64  377    1.234    0.123   0.045')
        self.assertEqual((dev.ntp_assoc[0]['server'], dev.ntp_assoc[0]['synced']), ('time.example.net', True))
        dev, n, _c, _b = P(N.parse_ntp, 'edgeos', 'show ntp', 'NTP daemon disabled')
        self.assertEqual(dev.ntp_assoc, [])
        self.assertIn('ntp_assoc', dev.flags)

    def test_identity_and_ha(self):
        dev, n, _c, _b = P(N.parse_show_switch, 'cisco', 'show switch',
                           'Switch#   Role    Mac Address     Priority Version  State',
                           '*1       Active   00aa.bbcc.0001     15     V05     Ready',
                           ' 2       Standby  00aa.bbcc.0002     14     V05     Ready')
        self.assertEqual([(u['unit'], u['ha_role'], u['ha_state']) for u in dev.units],
                         [('switch 1', 'Active', 'Ready'), ('switch 2', 'Standby', 'Ready')])
        dev, n, _c, _b = P(N.parse_show_module, 'cisco', 'show module',
                           'Mod  Ports             Module-Type                      Model           Status',
                           '1    54     48x10/25G + 6x40/100G Ethernet Module  N9K-C93180YC-EX       active *',
                           'Mod  MAC-Address(es)                         Serial-Num',
                           '1    00-2c-c8-aa-bb-cc to 00-2c-c8-aa-bb-ff  FDO12345678')
        self.assertEqual((dev.inventory[0]['pid'], dev.inventory[0]['sn']), ('N9K-C93180YC-EX', 'FDO12345678'))
        dev, n, ctx, _b = P(N.parse_aireos_sysinfo, 'hios', 'show sysinfo',
                            'Product Name..................................... Cisco Controller',
                            'Product Version.................................. 8.10.151.0',
                            'System Name...................................... lab-wlc-01')
        self.assertEqual((dev.facts['sw_version'], ctx.hostnames), ('8.10.151.0', ['lab-wlc-01']))
        self.assertIn('cisco_aireos', dev.platform_hits)
        dev, n, ctx, _b = P(N.parse_cisco_show_version, 'cisco', 'show version',
                            'Dell EMC Networking OS10 Enterprise', 'OS Version: 10.5.2.3', 'System Type: S4148F-ON')
        self.assertEqual((dev.facts['sw_version'], dev.facts['model']), ('10.5.2.3', 'S4148F-ON'))
        self.assertIn('dell_os10', dev.platform_hits)

    def test_nxos_routes_and_ip_brief(self):
        dev, n, _c, _b = P(N.parse_cisco_routes, 'cisco', 'show ip route vrf all',
                           'IP Route Table for VRF "default"', "'*' denotes best ucast next-hop",
                           '10.10.10.0/24, ubest/mbest: 1/0, attached',
                           '    *via 10.10.10.1, Vlan10, [0/0], 3w2d, direct',
                           '10.40.0.0/16, ubest/mbest: 2/0',
                           '    *via 10.10.98.1, Eth1/1, [110/20], 5d02h, ospf-1, type-2',
                           '    *via 10.10.97.1, Eth1/2, [110/20], 5d02h, ospf-1, type-2')
        self.assertEqual([(r['prefix'], r['protocol'], r['next_hop'], r['ecmp_index']) for r in dev.routes],
                         [('10.10.10.0', 'connected', '10.10.10.1', 0), ('10.40.0.0', 'ospf', '10.10.98.1', 0),
                          ('10.40.0.0', 'ospf', '10.10.97.1', 1)])
        dev, n, _c, _b = P(N.parse_ip_int_brief, 'cisco', 'show ip interface brief vrf all',
                           'IP Interface Status for VRF "default"(1)',
                           'Interface            IP Address      Interface Status',
                           'Vlan10               10.10.10.1      protocol-up/link-up/admin-up')
        self.assertEqual((dev.iface('Vlan10')['ipv4'], dev.iface('Vlan10')['oper']), ('10.10.10.1', 'up'))

    def test_edgeos_discovery_and_lldpd(self):
        dev, n, _c, _b = P(N.parse_ubnt_discover, 'edgeos', 'show ubnt discover',
                           'Local  Hardware Address   IP address            Name',
                           "eth1   74:83:C2:AA:00:02  10.10.98.7            ERPro-8 'lab-edge-02'")
        self.assertEqual((dev.neighbors[0]['remote_name'], dev.neighbors[0]['remote_platform']), ('lab-edge-02', 'ERPro-8'))
        dev, n, _c, _b = P(N.parse_lldpd_neighbors, 'edgeos', 'show lldp neighbors',
                           'Interface:    eth1, via: LLDP, RID: 1, Time: 0 day, 00:10:12', '  Chassis:',
                           '    ChassisID:    mac 00:aa:bb:cc:00:00', '    SysName:      lab-core-01',
                           '    MgmtIP:       10.10.98.2', '  Port:', '    PortID:       ifname Gi1/0/46')
        nb = dev.neighbors[0]
        self.assertEqual((nb['remote_name'], nb['neighbor_ip'], nb['remote_interface']), ('lab-core-01', '10.10.98.2', 'Gi1/0/46'))

    def test_routeros_phase2(self):
        dev, n, _c, _b = P(N.parse_ros_neighbors, 'routeros', '/ip neighbor print',
                           ' #   INTERFACE  ADDRESS         MAC-ADDRESS        IDENTITY     VERSION   BOARD',
                           ' 0   ether2     10.10.97.1      74:83:C2:AA:00:01  lab-wan-r1   2.0.8     ER-8')
        self.assertEqual((dev.neighbors[0]['protocol'], dev.neighbors[0]['remote_name']), ('mndp', 'lab-wan-r1'))
        dev, n, _c, _b = P(N.parse_ros_ntp, 'routeros', '/system ntp client print', '          enabled: yes',
                           '      primary-ntp: 10.50.1.123', '    secondary-ntp: 0.0.0.0', '           status: synchronized')
        self.assertEqual([(a['server'], a['synced']) for a in dev.ntp_assoc], [('10.50.1.123', True)])
        self.assertEqual(len(dev.cfg['ntp_servers']), 1)
        dev, n, _c, _b = P(N.parse_ros_bgp_peers, 'routeros', '/routing bgp peer print status',
                           ' 0 E name="peer1" instance=default remote-address=10.10.97.1 remote-as=65020',
                           '     state=established prefix-count=12 uptime=1d2h')
        nb = dev.neighbors[0]
        self.assertEqual((nb['neighbor_ip'], nb['state'], nb['prefixes_received'], nb['established']),
                         ('10.10.97.1', 'Established', 12, True))

    def test_aireos_prompt_and_ftd_static_routes(self):
        d = tempfile.mkdtemp(prefix='netcap_wlc_')
        try:
            with open(os.path.join(d, 'wlc.txt'), 'w', encoding='utf-8') as fh:
                fh.write('(Cisco Controller) >show sysinfo\n'
                         'Product Name..................................... Cisco Controller\n'
                         'Product Version.................................. 8.10.151.0\n'
                         'System Name...................................... lab-wlc-01\n'
                         '(Cisco Controller) >show time\n'
                         '     Index     NTP Key Index      NTP Server       Status       NTP Msg Auth Status\n'
                         '       1           0            10.50.1.123      In Sync         AUTH DISABLED\n'
                         '(Cisco Controller) >logout\n')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                run = N.run_pipeline(N.Options([d], os.path.join(d, 'out')))
            dv = run.tables['devices'][0]
            self.assertEqual((dv['device_id'], dv['platform'], dv['sw_version']), ('lab-wlc-01', 'cisco_aireos', '8.10.151.0'))
            self.assertEqual(N._cell(run.tables['ntp_associations'][0]['synced']), 'yes')
        finally:
            shutil.rmtree(d, ignore_errors=True)
        dev, n, _c, _b = P(N.parse_ftd_static_routes, 'clish', 'show network-static-routes',
                           '---------------[ IPv4 Static Routes ]---------------', 'Interface                 : management0',
                           'Network                   : 10.20.0.0', 'Netmask                   : 255.255.0.0',
                           'Gateway                   : 10.50.1.1')
        r = dev.routes[0]
        self.assertEqual((r['table'], r['prefix'], r['prefix_len'], r['next_hop']), ('management', '10.20.0.0', 16, '10.50.1.1'))

    def test_phase2_parsers_marked_not_validated(self):
        p2 = [f for fams, spec, f, val in N.PARSER_REGISTRY if not val]
        self.assertTrue(len(set(f.__name__ for f in p2)) >= 40)
        self.assertIn(N.parse_ospf_lsdb, p2)
        self.assertNotIn(N.parse_cisco_running_config, p2)

    def test_mg05_with_empty_ntp_associations(self):
        d = tempfile.mkdtemp(prefix='netcap_ntp_')
        try:
            with open(os.path.join(d, 'sw.txt'), 'w', encoding='utf-8') as fh:
                fh.write('SW9#show ntp associations\n\n  address  ref clock  st  when  poll reach  delay  offset  disp\n'
                         ' * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured\nSW9#exit\n')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                run = N.run_pipeline(N.Options([d], os.path.join(d, 'out')))
            self.assertEqual([f['check'] for f in run.tables['finding_items'] if f['check'] in N.V1_CHECKS], ['MG-05'])
        finally:
            shutil.rmtree(d, ignore_errors=True)


# -----------------------------------------------------------------------------
# Análisis estático del propio script (sección 3)
# -----------------------------------------------------------------------------

# -----------------------------------------------------------------------------
# v1.2.0: fixtures sintéticos con salida esperada en JSON (fixtures_v12/)
# -----------------------------------------------------------------------------

FIXTURES = os.environ.get('NETCAP_FIXTURES', os.path.join(HERE, 'fixtures_v12'))


def _match(row, exp):
    """La fila cumple todas las llaves esperadas; 'campo~' compara por subcadena."""
    for k, v in exp.items():
        if k.endswith('~'):
            if str(v) not in N._cell(row.get(k[:-1])):
                return False
        elif N._cell(row.get(k)) != (N._cell(v) if not isinstance(v, str) else v):
            return False
    return True


def run_fixture(test, spec_name):
    """Corre una fixture de fixtures_v12/expected/<spec_name>.json y verifica cada expectativa."""
    import json
    with open(N.fs_path(os.path.join(FIXTURES, 'expected', spec_name + '.json')), encoding='utf-8') as fh:
        spec = json.load(fh)
    work = tempfile.mkdtemp(prefix='netcap_fx_')
    try:
        inp = os.path.join(work, 'in')
        os.makedirs(N.fs_path(inp))
        for name in spec['inputs']:
            shutil.copy(N.fs_path(os.path.join(FIXTURES, 'inputs', name)), N.fs_path(os.path.join(inp, name)))
        kw = {}
        for k, v in spec.get('options', {}).items():
            if k == 'run_time':
                import datetime
                v = datetime.datetime.strptime(v, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc)
            kw[k] = os.path.join(FIXTURES, 'inputs', v) if k in ('zones', 'networks', 'lifecycle') else v
        out = os.path.join(work, 'out')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run = N.run_pipeline(N.Options([inp], out, quiet=True, **kw))
        t = run.tables
        if 'exit_code' in spec:
            test.assertEqual(run.exit_code, spec['exit_code'], 'código de salida')
        if 'secret_scan' in spec:
            test.assertEqual(run.secret_scan.get('result'), spec['secret_scan'], run.secret_scan.get('hits'))
        texts = dict(N._iter_output_texts(out)) if os.path.isdir(out) else {}
        for sub in spec.get('absent_substrings', []):
            found = [k for k, v in texts.items() if sub in v]
            test.assertEqual(found, [], 'subcadena prohibida en salidas')
        for did, lines in spec.get('lines_survive', {}).items():
            have = set(texts.get('export/configs_sanitized/%s.txt' % did, '').split('\n'))
            for line in lines:
                test.assertIn(line, have, '%s: línea que debía sobrevivir' % did)
        if spec.get('aligned_configs'):
            _check_alignment(test, texts, inp)
        for table, rows in spec.get('rows', {}).items():
            for exp in rows:
                test.assertTrue(any(_match(r, exp) for r in t[table]), '%s sin fila %r' % (table, exp))
        for table, rows in spec.get('no_rows', {}).items():
            for exp in rows:
                test.assertFalse(any(_match(r, exp) for r in t[table]), '%s con fila prohibida %r' % (table, exp))
        for c in spec.get('counts', []):
            n = sum(1 for r in t[c['table']] if _match(r, c.get('where', {})))
            test.assertEqual(n, c['count'], 'conteo %r' % c)
        for exp in spec.get('findings', []):
            test.assertTrue(any(_match(r, exp) for r in t['findings']), 'falta hallazgo %r' % exp)
        for exp in spec.get('no_findings', []):
            test.assertFalse(any(_match(r, exp) for r in t['findings']), 'hallazgo que no debía dispararse %r' % exp)
        for exp in spec.get('finding_items', []):
            test.assertTrue(any(_match(r, exp) for r in t['finding_items']), 'falta ocurrencia %r' % exp)
        for exp in spec.get('commands', []):
            test.assertTrue(any(_match(r, exp) for r in t['commands']), 'falta comando %r' % exp)
        for exp in spec.get('devices', []):
            test.assertTrue(any(_match(r, exp) for r in t['devices']), 'falta equipo %r' % exp)
        for rel in spec.get('files_present', []):
            test.assertIn(rel, texts, 'falta archivo %s' % rel)
        for rel in spec.get('files_absent', []):
            test.assertNotIn(rel, texts, 'archivo que no debía generarse: %s' % rel)
        return run, texts
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _check_alignment(test, texts, inp):
    """Línea N de configs_sanitized = línea N de la fuente, salvo valores redactados, marcadores y líneas fuera."""
    import json
    for rel, txt in texts.items():
        if not (rel.startswith('export/configs_sanitized/') and rel.endswith('.meta.json')):
            continue
        meta = json.loads(txt)
        for f in meta['files']:
            san = texts['export/' + f['sanitized_file']].split('\n')
            src = N._decoded_input_lines(os.path.join(inp, f['source_file']))
            for i, line in enumerate(san[:-1], 1):
                if line == '' or line.startswith(('! <', '# <')) or '<REDACTED' in line:
                    continue
                test.assertEqual(line.rstrip(), src[i - 1].rstrip(), '%s línea %d desalineada' % (rel, i))


class TestV12Fixtures(unittest.TestCase):
    """Una prueba por archivo fixtures_v12/expected/*.json (se generan al cargar el módulo)."""


def _add_fixture_tests():
    d = os.path.join(FIXTURES, 'expected')
    if not os.path.isdir(d):
        return
    for f in sorted(os.listdir(d)):
        if f.endswith('.json'):
            name = f[:-5]

            def _t(self, _name=name):
                run_fixture(self, _name)
            setattr(TestV12Fixtures, 'test_fixture_' + name.replace('-', '_'), _t)


_add_fixture_tests()


class TestV12SecretSelfCheck(unittest.TestCase):
    """Sección 1.3: prueba negativa y regla faltante."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_v12_')

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def _inputs(self, names):
        inp = os.path.join(self.work, 'in')
        os.makedirs(inp, exist_ok=True)
        for n in names:
            shutil.copy(os.path.join(FIXTURES, 'inputs', n), os.path.join(inp, n))
        return inp

    def test_injected_value_fails_with_code_3_and_no_package(self):
        inp = self._inputs(['sec_asa_fw1.txt'])
        out = os.path.join(self.work, 'out')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run = N.run_pipeline(N.Options([inp], out, quiet=True, inject_secret_for_test=True))
            N.print_console_summary(run)
        self.assertEqual(run.exit_code, 3)
        self.assertEqual(run.secret_scan['result'], 'fallo')
        self.assertFalse(os.path.exists(os.path.join(out, 'export')))
        self.assertFalse(os.path.exists(os.path.join(out, 'export.zip')))
        self.assertNotIn('Zq7', buf.getvalue())
        self.assertIn('reports/summary.md', buf.getvalue())
        with open(os.path.join(out, 'local_only', 'run.log'), encoding='utf-8') as fh:
            self.assertNotIn('Zq7', fh.read())

    def test_missing_rule_is_caught_by_value_check(self):
        """1.6.1: si falta una regla, el contexto tapa el valor; si tampoco actúa, el candidato detiene el paquete."""
        inp = self._inputs(['sec_asa_fw1.txt'])
        saved = list(N.REDACTION_RULES)
        try:
            N.REDACTION_RULES[:] = [r for r in saved if r.rtype != 'radius_key']
            run = N.run_pipeline(N.Options([inp], os.path.join(self.work, 'con'), quiet=True))
            self.assertNotEqual(run.exit_code, 3)
            with sin_reconocedores():
                run = N.run_pipeline(N.Options([inp], os.path.join(self.work, 'out'), quiet=True))
        finally:
            N.REDACTION_RULES[:] = saved
        self.assertEqual(run.exit_code, 3)
        self.assertTrue(any('fw1.txt:23 (type password, ' in h for h in run.secret_scan['hits']), run.secret_scan['hits'])

    def test_manifest_secret_scan_fields(self):
        import json
        inp = self._inputs(['sec_ios_sw1.txt'])
        out = os.path.join(self.work, 'out')
        N.run_pipeline(N.Options([inp], out, quiet=True))
        with open(os.path.join(out, 'export', 'manifest.json'), encoding='utf-8') as fh:
            ss = json.load(fh)['secret_scan']
        self.assertEqual(ss['result'], 'ok')
        for k in ('values_checked', 'files_scanned', 'types'):
            self.assertIn(k, ss)
        self.assertGreater(ss['values_checked'], 10)


class TestV12Products(unittest.TestCase):
    """Secciones 5, 6 y 7: CSV en una línea, libro Excel, informe HTML, diff, comandos faltantes, determinismo."""

    RUN_TIME = None

    @classmethod
    def setUpClass(cls):
        import datetime
        cls.RUN_TIME = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
        cls.work = tempfile.mkdtemp(prefix='netcap_prod_')
        cls.inp = os.path.join(cls.work, 'in')
        os.makedirs(cls.inp)
        for n in ('int_asa_fw2.txt', 'int_ios_sw2.txt', 'int_edge_r2.txt', 'p3_edge_r3.txt', 'chk_pf_pf4.txt',
                  'sec_ios_sw1.txt'):
            shutil.copy(os.path.join(FIXTURES, 'inputs', n), os.path.join(cls.inp, n))
        cls.out = os.path.join(cls.work, 'out')
        cls.result = N.run_pipeline(N.Options([cls.inp], cls.out, quiet=True, run_time=cls.RUN_TIME,
                                           org_label='Org de prueba', project_label='Proyecto de prueba'))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def _export(self, *parts):
        return os.path.join(self.out, 'export', *parts)

    def test_csv_bom_and_single_line(self):
        import csv as _csv
        tdir = self._export('tables')
        for name in os.listdir(tdir):
            with open(os.path.join(tdir, name), 'rb') as fh:
                self.assertTrue(fh.read(3) == b'\xef\xbb\xbf', name)
            with open(os.path.join(tdir, name), encoding='utf-8-sig', newline='') as fh:
                for row in _csv.reader(fh):
                    for cell in row:
                        self.assertNotIn('\n', cell, name)
                        self.assertNotIn('\r', cell, name)

    def test_one_line_helper(self):
        self.assertEqual(N._one_line('a\nb   c\r\n'), 'a b c')

    def test_xlsx_valid(self):
        import zipfile as _zf
        import xml.etree.ElementTree as _ET
        names = [n for n in os.listdir(self._export()) if n.endswith('.xlsx')]
        self.assertEqual(names, ['netcap_20261201-120000.xlsx'])
        with open(self._export(names[0]), 'rb') as fh:
            data = fh.read()
        self.assertEqual(N.validate_xlsx(data, self.result.tables), [])
        with _zf.ZipFile(io.BytesIO(data)) as zf:
            for n in zf.namelist():
                if n.endswith(('.xml', '.rels')):
                    _ET.fromstring(zf.read(n))
            core = zf.read('docProps/core.xml').decode('utf-8')
            self.assertIn('<dc:creator>netcap_parser</dc:creator>', core)
            wb = zf.read('xl/workbook.xml').decode('utf-8')
            for sheet in ('Cover', 'Summary', 'Findings', 'Devices', 'Coverage', 'Missing commands',
                          'Redactions', 'Interfaces', 'Routes', 'ACL', 'Objects', 'Neighbors', 'VPN', 'NAT', 'VLAN',
                          'STP', 'Transceivers', 'Data dictionary'):
                self.assertIn('name="%s"' % sheet, wb)
            styles = zf.read('xl/styles.xml').decode('utf-8')
            for color in ('FF4D5359', 'FFC8501A', 'FFF6D2BF', 'FFF3F4F5', 'FFD9DCDF'):
                self.assertIn(color, styles)
            s3 = zf.read('xl/worksheets/sheet3.xml').decode('utf-8')  # Findings
            self.assertIn('state="frozen"', s3)
            self.assertIn('<autoFilter ref=', s3)
            self.assertIn('<hyperlink ', s3)

    def test_xlsx_opens_with_soffice_if_present(self):
        exe = shutil.which('soffice') or shutil.which('libreoffice')
        if not exe:
            self.skipTest('soffice no está instalado (prueba opcional)')
        import subprocess
        names = [n for n in os.listdir(self._export()) if n.endswith('.xlsx')]
        tmp = os.path.join(self.work, 'lo')
        subprocess.run([exe, '--headless', '--convert-to', 'csv', '--outdir', tmp, self._export(names[0])],
                       check=True, timeout=180)
        self.assertTrue(os.listdir(tmp))

    def test_html_valid_and_printable(self):
        with open(self._export('report.html'), encoding='utf-8') as fh:
            text = fh.read()
        self.assertEqual(N.validate_html(text), [])
        self.assertNotRegex(text, r'(?:src|href)\s*=\s*"(?:https?:)?//')
        for needle in ('@page{size:letter;margin:0.8in}', 'thead{display:table-header-group}', 'break-inside:avoid',
                       'break-after:avoid', 'Confidential document – Restricted use · Org de prueba',
                       'Proyecto de prueba', 'Document control', 'Executive summary', '<svg class="chart"',
                       'Annexes', 'Glossary', 'README - Review before sending', '"IBM Plex Sans","Segoe UI"',
                       '<html lang="en">', '<a href="#coverage">'):
            self.assertIn(needle, text)
        self.assertNotIn('<script', text.lower())

    def test_html_nesting_error_is_detected(self):
        self.assertTrue(N.validate_html('<html><body><div><p>x</div></p></body></html>'))
        self.assertTrue(N.validate_html('<html><body><img src="https://example.invalid/x.png"/></body></html>'))

    def test_logo_is_embedded(self):
        png = os.path.join(self.work, 'logo.png')
        with open(png, 'wb') as fh:
            fh.write(b'\x89PNG\r\n\x1a\n' + b'\x00' * 32)
        out = os.path.join(self.work, 'logo_out')
        N.run_pipeline(N.Options([os.path.join(self.inp, 'int_edge_r2.txt')], out, quiet=True, logo=png))
        with open(os.path.join(out, 'export', 'report.html'), encoding='utf-8') as fh:
            self.assertIn('data:image/png;base64,', fh.read())

    def test_missing_commands_are_read_only(self):
        import re as _re
        with open(self._export('missing_commands.txt'), encoding='utf-8') as fh:
            raw = fh.read().split('\n')
        lines = [ln for ln in raw if ln.strip() and not ln.startswith(('#', '!'))]
        self.assertTrue(lines)
        for ln in lines:
            self.assertEqual(N.command_blocked('cisco_ios', ln) if ln.startswith('show running') else '',
                             '', ln)
            self.assertIsNone(_re.search(r'\b(?:clear|debug|reload|configure|write|copy|delete|erase)\b',
                                         ln.split('|')[0]), ln)
            self.assertNotIn('\t', ln)
            self.assertNotRegex(ln, r'\s[#!]')  # C-03: ninguna nota en la línea del comando

    def test_suggestions_for_source_errors(self):
        self.assertEqual(N._suggest_fix('edgeos', 'show ip route 192.0.2.0 255.255.252.0 longer-prefixes'),
                         'show ip route 192.0.2.0/22')  # v1.2.1 (C-03): EdgeOS exige prefijo/len exacto
        self.assertEqual(N._suggest_fix('cisco_asa', 'show vpn-serssiondb l2l'), 'show vpn-sessiondb l2l')
        self.assertEqual(N._suggest_fix('cisco_ios', 'how spanning-tree vlan 10'), 'show spanning-tree vlan 10')

    def test_no_empty_diagrams(self):
        self.assertFalse(os.path.exists(self._export('diagrams', 'flows.dot')))

    def test_manifest_has_output_hashes_and_config_meta(self):
        import json
        with open(self._export('manifest.json'), encoding='utf-8') as fh:
            m = json.load(fh)
        paths = set(o['path'] for o in m['outputs'])
        self.assertIn('report.html', paths)
        self.assertIn('netcap_20261201-120000.xlsx', paths)
        self.assertTrue(all(len(o['sha256']) == 64 for o in m['outputs']))
        self.assertTrue(any(x['device_id'] == 'fw2' for x in m['configs_sanitized']))

    def test_determinism_same_input_same_hashes(self):
        out2 = os.path.join(self.work, 'out2')
        N.run_pipeline(N.Options([self.inp], out2, quiet=True, run_time=self.RUN_TIME,
                                 org_label='Org de prueba', project_label='Proyecto de prueba'))
        a = sha_tree(os.path.join(self.out, 'export'))
        b = sha_tree(os.path.join(out2, 'export'))
        a.pop('manifest.json')
        b.pop('manifest.json')
        self.assertEqual(a, b)

    def test_diff_against_previous_run(self):
        work = os.path.join(self.work, 'diff')
        a_in, b_in = os.path.join(work, 'a'), os.path.join(work, 'b')
        os.makedirs(a_in)
        os.makedirs(b_in)
        src = os.path.join(FIXTURES, 'inputs', 'int_edge_r2.txt')
        shutil.copy(src, a_in)
        with open(src, encoding='utf-8') as fh:
            text = fh.read()
        text = text.replace('10.40.0.1/24 ', '10.40.0.2/24 ')
        text = '\n'.join(ln for ln in text.split('\n') if "'r3'" not in ln)
        with open(os.path.join(b_in, 'int_edge_r2.txt'), 'w', encoding='utf-8') as fh:
            fh.write(text)
        oa, ob = os.path.join(work, 'oa'), os.path.join(work, 'ob')
        N.run_pipeline(N.Options([a_in], oa, quiet=True))
        run = N.run_pipeline(N.Options([b_in], ob, quiet=True, diff=os.path.join(oa, 'export.zip')))
        ch = run.tables['changes']
        self.assertTrue(any(r['category'] == 'interfaces' and r['change'] == 'modified' and
                            'ipv4=10.40.0.1' in r['before'] and 'ipv4=10.40.0.2' in r['after'] for r in ch), ch)
        self.assertTrue(any(r['category'] == 'neighbors' and r['change'] == 'removed' for r in ch), ch)
        with open(os.path.join(ob, 'export', 'report.html'), encoding='utf-8') as fh:
            self.assertIn('Changes since the previous run', fh.read())
        with self.assertRaises(N.FatalError):
            N.run_pipeline(N.Options([b_in], os.path.join(work, 'oc'), quiet=True, diff=os.path.join(work, 'no')))

    def test_diff_paquete_con_nombres_viejos(self):
        """EN-P3: --diff lee un paquete con los nombres de la 1.6.0 (tables/inventario_ip.csv, tables/cambios.csv,
        reports/resumen.md, reporte.html, 00_LEEME_REVISION.md…), como carpeta y como export.zip."""
        import zipfile
        from motor.netcap.comparacion import _read_previous_tables
        work = os.path.join(self.work, 'diff_viejos')
        a_in = os.path.join(work, 'a')
        os.makedirs(a_in)
        shutil.copy(os.path.join(FIXTURES, 'inputs', 'int_edge_r2.txt'), a_in)
        oa = os.path.join(work, 'oa')
        N.run_pipeline(N.Options([a_in], oa, quiet=True))
        viejos = {'00_README_REVIEW.md': '00_LEEME_REVISION.md', 'report.html': 'reporte.html',
                  'reports/summary.md': 'reports/resumen.md', 'reports/findings.md': 'reports/hallazgos.md',
                  'reports/coverage.md': 'reports/cobertura.md', 'reports/flows.md': 'reports/flujos.md',
                  'reports/segmentation.md': 'reports/segmentacion.md', 'tables/changes.csv': 'tables/cambios.csv',
                  'tables/ip_inventory.csv': 'tables/inventario_ip.csv'}
        exp = os.path.join(oa, 'export')
        for nuevo, viejo in viejos.items():
            if os.path.exists(os.path.join(exp, nuevo)):
                os.rename(os.path.join(exp, nuevo), os.path.join(exp, viejo))
        with open(os.path.join(exp, 'tables', 'cambios.csv'), 'w', encoding='utf-8') as fh:
            fh.write('categoria,device_id,objeto,cambio,antes,despues\n')
        zpath = os.path.join(work, 'viejo.zip')
        with zipfile.ZipFile(zpath, 'w') as zf:
            for raiz, _d, archivos in os.walk(exp):
                for f in archivos:
                    full = os.path.join(raiz, f)
                    zf.write(full, 'export/' + os.path.relpath(full, exp).replace(os.sep, '/'))
        for fuente in (exp, oa, zpath):
            tablas = _read_previous_tables(fuente)
            self.assertIn('ip_inventory', tablas, fuente)
            self.assertIn('changes', tablas, fuente)
            self.assertFalse(set(['inventario_ip', 'cambios']) & set(tablas), fuente)
            self.assertTrue(tablas['ip_inventory'], fuente)
        ob = os.path.join(work, 'ob')
        run = N.run_pipeline(N.Options([a_in], ob, quiet=True, diff=zpath))
        self.assertEqual([(r['category'], r['change']) for r in run.tables['changes']],
                         [('scope', 'not compared')])   # 1.8.0 (C-17): solo la fila de lo que no se compara
        self.assertTrue(os.path.isfile(os.path.join(ob, 'export', 'tables', 'changes.csv')))
        self.assertFalse(os.path.exists(os.path.join(ob, 'export', 'tables', 'cambios.csv')))

    def test_diff_valores_previos_en_espanol(self):
        """EN-F1: una exportación previa con los valores en español (1.6.0) no da cambios por la sola traducción."""
        from motor.netcap.comparacion import diff_rows
        nuevo = {'finding_items': [{'device_id': 'sw1', 'check': 'MG-11', 'object': 'clock offset', 'severity': 'low'},
                                   {'device_id': 'sw1', 'check': 'MG-08', 'object': 'role r', 'severity': 'medium'}],
                 'vpn_peers': [{'device_id': 'r1', 'peer': '192.0.2.1', 'kind': 'wireguard', 'interface': 'wg0',
                                'state': 'last handshake 2026-12-01 10:00:00 UTC'}]}
        previo = {'finding_items': [{'device_id': 'sw1', 'check': 'MG-11', 'object': 'desfase', 'severity': 'baja'},
                                    {'device_id': 'sw1', 'check': 'MG-08', 'object': 'rol r', 'severity': 'media'}],
                  'vpn_peers': [{'device_id': 'r1', 'peer': '192.0.2.1', 'kind': 'wireguard', 'interface': 'wg0',
                                 'state': 'último handshake 2026-12-01 10:00:00 UTC'}]}
        self.assertEqual(diff_rows(previo, nuevo), [])
        previo['finding_items'][0]['severity'] = 'alta'
        self.assertEqual([(r['change'], r['before'], r['after']) for r in diff_rows(previo, nuevo)],
                         [('modified', 'severity=high', 'severity=low')])

    def test_diff_valores_previos_en_espanol_f3(self):
        """EN-F3: tabla de ruteo, origen, NAT de EdgeOS y grupos HSRP/VRRP de una exportación 1.6.0 sin cambios falsos;
        las categorías de changes.csv salen en inglés."""
        from motor.netcap.comparacion import diff_rows
        nuevo = {'routes': [{'device_id': 'r1', 'table': 'static_config', 'prefix': '10.9.0.0', 'prefix_len': '16',
                             'next_hop': '10.0.0.1', 'data_source': 'runtime'}],
                 'nat_rules': [{'device_id': 'r1', 'section': 'source', 'line': '10', 'type': 'masquerade',
                                'original': 'any', 'translated': 'interface', 'data_source': 'config'}],
                 'neighbors': [{'device_id': 'sw1', 'protocol': 'hsrp', 'neighbor_ip': '10.1.1.1',
                                'neighbor_id': 'group 10', 'remote_name': 'active=10.1.1.2; standby=10.1.1.3',
                                'state': 'Active'}]}
        previo = {'routes': [{'device_id': 'r1', 'table': 'config_estatica', 'prefix': '10.9.0.0', 'prefix_len': '16',
                              'next_hop': '10.0.0.1', 'fuente': 'ejecucion'}],
                  'nat_rules': [{'device_id': 'r1', 'section': 'source', 'line': '10', 'type': 'masquerade',
                                 'original': 'any', 'translated': 'interfaz', 'fuente': 'config'}],
                  'neighbors': [{'device_id': 'sw1', 'protocol': 'hsrp', 'neighbor_ip': '10.1.1.1',
                                 'neighbor_id': 'grupo 10', 'remote_name': 'activo=10.1.1.2; standby=10.1.1.3',
                                 'state': 'Active'}]}
        self.assertEqual(diff_rows(previo, nuevo), [])
        previo['neighbors'][0]['state'] = 'Standby'
        self.assertEqual([(r['category'], r['object'], r['before']) for r in diff_rows(previo, nuevo)],
                         [('neighbors', 'hsrp 10.1.1.1 group 10 active=10.1.1.2; standby=10.1.1.3', 'state=Standby')])

    def test_version(self):
        self.assertEqual(N.__version__, '1.10.0')

    def test_huella_del_programa_en_manifiesto_y_portada(self):
        """script_sha256 del manifiesto y la celda «Script SHA-256» de la portada son program_sha256()."""
        import json
        import zipfile
        huella = N.program_sha256()
        with open(self._export('manifest.json'), encoding='utf-8') as fh:
            self.assertEqual(json.load(fh)['script_sha256'], huella)
        with zipfile.ZipFile(self._export('netcap_20261201-120000.xlsx')) as zf:
            xml = ''.join(zf.read(n).decode('utf-8') for n in zf.namelist() if n.endswith('.xml'))
        m = re.search(r'Script SHA-256</t>(?:(?!</row>).)*?<t[^>]*>([0-9a-f]{64})</t>', xml, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), huella)


def _huella_esperada(base, rutas):
    """SHA-256 de las líneas «<sha256>  <ruta>\\n» (formato de sha256sum) de 'rutas', en el orden dado."""
    texto = ''
    for rel in rutas:
        with open(os.path.join(base, *rel.split('/')), 'rb') as fh:
            texto += '%s  %s\n' % (hashlib.sha256(fh.read()).hexdigest(), rel)
    return hashlib.sha256(texto.encode('utf-8')).hexdigest()


class TestProgramSha256(unittest.TestCase):
    """util.program_sha256: huella de la fachada y de todos los .py del paquete netcap/."""

    ESPERADAS = ['netcap/__init__.py', 'netcap/a.py', 'netcap/sub/b.py', 'netcap_parser.py']
    RUIDO = ['netcap/__pycache__/a.cpython-313.pyc', 'netcap/notas.txt', 'otro.py']

    def setUp(self):
        self.base = tempfile.mkdtemp(prefix='netcap_huella_')
        self.addCleanup(shutil.rmtree, self.base, True)
        for rel, data in (('netcap_parser.py', b'# fachada\n'), ('netcap/__init__.py', b''),
                          ('netcap/a.py', b'A = 1\n'), ('netcap/sub/b.py', b'B = 2\n'),
                          (self.RUIDO[0], b'\x00pyc'), (self.RUIDO[1], b'notas\n'), (self.RUIDO[2], b'OTRO = 3\n')):
            self._escribir(rel, data)

    def _escribir(self, rel, data):
        path = os.path.join(self.base, *rel.split('/'))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as fh:
            fh.write(data)

    def test_arbol_inventado(self):
        self.assertEqual(N.program_sha256(self.base), _huella_esperada(self.base, self.ESPERADAS))

    def test_el_ruido_no_cuenta(self):
        antes = N.program_sha256(self.base)
        for rel in self.RUIDO:
            self._escribir(rel, b'ruido distinto\n')
        self.assertEqual(N.program_sha256(self.base), antes)

    def test_cambia_con_un_byte(self):
        antes = N.program_sha256(self.base)
        self._escribir('netcap/sub/b.py', b'B = 3\n')
        despues = N.program_sha256(self.base)
        self.assertNotEqual(despues, antes)
        self.assertEqual(despues, _huella_esperada(self.base, self.ESPERADAS))

    def test_sin_fachada_oserror(self):
        os.remove(os.path.join(self.base, 'netcap_parser.py'))
        with self.assertRaises(OSError):
            N.program_sha256(self.base)

    def test_arbol_real(self):
        huella = N.program_sha256()
        self.assertRegex(huella, r'^[0-9a-f]{64}$')
        rutas = ['netcap_parser.py']
        for raiz, _dirs, nombres in os.walk(os.path.join(MOTOR, 'netcap')):
            if '__pycache__' not in raiz.split(os.sep):
                rutas += [os.path.relpath(os.path.join(raiz, n), MOTOR).replace(os.sep, '/')
                          for n in nombres if n.endswith('.py')]
        self.assertIn('netcap/parsers/cisco.py', rutas)
        self.assertEqual(huella, _huella_esperada(MOTOR, sorted(rutas)))


# zlib (1.6.0, D41): biblioteca estándar; motor/fmc_acp.py ya la usa y la escritura del zip ya depende de ella.
ALLOWED_MODULES = {'argparse', 'base64', 'html', 'codecs', 'difflib', 'collections', 'csv', 'datetime', 'hashlib', 'hmac', 'io', 'ipaddress',
                   'json', 'os', 're', 'shutil', 'stat', 'sys', 'tempfile', 'zipfile', 'zlib', 'xml'}
FORBIDDEN_MODULES = {'socket', 'urllib', 'http', 'ssl', 'subprocess', 'ctypes', 'pickle', 'importlib', 'ftplib',
                     'smtplib', 'telnetlib', 'requests', 'asyncio', 'multiprocessing', 'marshal', 'shelve',
                     'xmlrpc', 'socketserver', 'webbrowser', 'pty', 'cffi'}
FORBIDDEN_CALLS = {'eval', 'exec', 'compile', '__import__', 'getattr_import'}


class TestV121(unittest.TestCase):
    """v1.2.1: lista de bloqueo (C-01) y prueba negativa de fuga con canario sobre los casos nuevos."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_v121_')

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def test_blocklist_table(self):
        import json
        with open(os.path.join(SAMPLES, 'expected', 'expected_results.json'), encoding='utf-8') as fh:
            cases = json.load(fh)['v121']['command_blocklist']
        self.assertGreaterEqual(len(cases), 20)
        for plat, cmd, blocked in cases:
            with self.subTest(cmd=cmd):
                self.assertEqual(bool(N.command_blocked(plat, cmd)), blocked)

    def test_blocklist_never_lets_secret_commands_through(self):
        for plat in ('cisco_ios', 'cisco_asa', 'cisco_nxos', 'edgeos', 'pfsense', 'routeros', 'dell_os10'):
            for cmd in ('show running-config', 'show run', 'show startup-config', 'show tech-support',
                        'show snmp community', 'show crypto key mypubkey rsa', 'show configuration',
                        'show running-config | include key', '/export', 'cat /conf/config.xml',
                        'sudo wg showconf wg0', 'more system:running-config', 'show vtp password'):
                with self.subTest(plat=plat, cmd=cmd):
                    self.assertTrue(N.command_blocked(plat, cmd))

    def test_catalog_commands_are_allowed(self):
        for plat, cat in N.COMMAND_CATALOG.items():
            for cmd, _why, _req in cat:
                with self.subTest(plat=plat, cmd=cmd):
                    self.assertEqual(N.command_blocked(plat, cmd), '')

    def _copy_samples(self, names):
        inp = os.path.join(self.work, 'in')
        os.makedirs(N.fs_path(inp), exist_ok=True)
        for n in names:
            shutil.copy(N.fs_path(os.path.join(SAMPLES, 'inputs', n)), N.fs_path(os.path.join(inp, n)))
        return inp

    def test_canary_negative_url_password_rule_missing(self):
        """Prueba negativa: sin la regla url_password, el canario del archive ftp:// detiene el paquete (código 3)."""
        inp = self._copy_samples(['13_v121_rancid_ios_lab-sw-21.txt'])
        out = os.path.join(self.work, 'out')
        saved = list(N.REDACTION_RULES)
        buf = io.StringIO()
        try:
            N.REDACTION_RULES[:] = [r for r in saved if r.rtype != 'url_password']
            with contextlib.redirect_stdout(buf), sin_reconocedores():
                run = N.run_pipeline(N.Options([inp], out, quiet=True))
                N.print_console_summary(run)
        finally:
            N.REDACTION_RULES[:] = saved
        self.assertEqual(run.exit_code, 3)
        self.assertFalse(os.path.exists(os.path.join(out, 'export.zip')))
        self.assertNotIn('CANARY', buf.getvalue())
        for base, _d, files in os.walk(out):
            for f in files:
                with open(os.path.join(base, f), 'rb') as fh:
                    self.assertNotIn(b'CANARY', fh.read(), f)

    def test_canary_positive_new_samples(self):
        """Con las reglas completas, los casos nuevos no dejan el canario en ninguna salida."""
        names = sorted(n for n in os.listdir(os.path.join(SAMPLES, 'inputs')) if n[:2] in
                       ('13', '14', '15', '16', '17', '18', '19'))
        self.assertEqual(len(names), 7)
        inp = self._copy_samples(names)
        out = os.path.join(self.work, 'out')
        run = N.run_pipeline(N.Options([inp], out, quiet=True))
        self.assertEqual(run.secret_scan['result'], 'ok')
        outputs = N._read_all_outputs(out)
        self.assertTrue(any(k.startswith('export.zip!') for k in outputs))
        for k, v in outputs.items():
            self.assertNotIn('CANARY', v, k)

    def test_missing_rows_cached_once_per_run(self):
        inp = self._copy_samples(['19_v121_ios_lab-rt-27.txt'])
        run = N.run_pipeline(N.Options([inp], os.path.join(self.work, 'out'), quiet=True))
        n = sum(1 for x in run.logs if 'command blocked' in x)
        self.assertEqual(n, 1)
        self.assertIs(N.missing_command_rows(run, run.devices, run.tables),
                      N.missing_command_rows(run, run.devices, run.tables))


class TestV122Garbage(unittest.TestCase):
    """v1.2.2: la basura de una captura se ignora y el resto se procesa igual."""

    TEXT_SAMPLES = ('01_', '02_', '03_', '04_', '05_', '06_', '07_', '13_', '14_', '15_', '16_', '17_', '18_', '19_',
                    '20_', '21_')
    JUNK = [
        '',
        '\x07\x07\x1b[2J\x1b[H',
        '~~~~ ~~~~ ~~~~ \x1b[0m',
        '@@@@ ÿÿÿ ¤¤ basura sin forma',
        '% Connection closed by foreign host.',
        'Trying 192.0.2.250, 2001 ... Open',
        '***ATTENTION*** Authorized access only ***ATTENTION***',
        'xx\x08\x08\x08',
        '\r\r\r',
        '=' * 700,
        '#### otra herramienta sin fecha ####',
    ]

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_v122_')

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def _write(self, name, lines, sub='in'):
        d = os.path.join(self.work, sub)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name), 'w', encoding='utf-8', newline='') as fh:
            fh.write('\r\n'.join(lines) + '\r\n')
        return d

    def _run(self, d, out='out'):
        return N.run_pipeline(N.Options([d], os.path.join(self.work, out), quiet=True,
                                        run_time=N.SELFTEST_RUN_TIME))

    @staticmethod
    def _ann(i):
        # Sin 'Z' ni 'UTC': no sirve de referencia de hora (ver test_annotation_after_show_clock_is_time_reference)
        return '#### HERRAMIENTA [2026-12-03T00:%02d:%02d.000 hora local] anotación %d' % (i // 60 % 60, i % 60, i)

    def test_annotation_after_show_clock_is_time_reference(self):
        """La hora UTC anotada justo después de 'show clock' es la referencia del desfase (no la hora de la corrida)."""
        d = self._write('clk.txt', [
            'lab-r-54#show clock', '*10:00:00.000 UTC Thu Dec 3 2026', 'lab-r-54#',
            '#### HERRAMIENTA [2026-12-03T10:30:00.000Z UTC equipo local] hora UTC tras show clock',
            'show ip interface brief',
            'Interface              IP-Address      OK? Method Status                Protocol',
            'GigabitEthernet0/0     10.54.0.1       YES NVRAM  up                    up', 'lab-r-54#exit'])
        run = self._run(d)
        dev = run.tables['devices'][0]
        self.assertEqual(int(dev['clock_offset_s']), -1800)
        mg11 = [f for f in run.tables['finding_items'] if f['check'] == 'MG-11' and f['object'] == 'clock offset']
        self.assertEqual(len(mg11), 1)
        self.assertIn('-1800 s (30 min)', mg11[0]['description'])
        self.assertIn('annotated by the capture tool', mg11[0]['description'])
        # Una anotación sin hora UTC no cambia la referencia
        d2 = self._write('clk.txt', [
            'lab-r-55#show clock', '*10:00:00.000 UTC Thu Dec 3 2026', 'lab-r-55#',
            '#### HERRAMIENTA [2026-12-03T10:30:00.000 hora local] sin UTC', 'lab-r-55#exit'], sub='in2')
        run2 = self._run(d2, 'out2')
        self.assertFalse([f for f in run2.tables['finding_items'] if f['object'] == 'clock offset'])

    def test_annotation_regex(self):
        rx = N.CAPTURE_ANNOTATION_RE
        for t in ('#### HERRAMIENTA [2026-12-03T00:23:57.720Z UTC equipo local] INICIO', '## tool [2026-01-01 10:00:00] x',
                  '### X-1 [2026-01-01T10:00:00Z]'):
            self.assertTrue(rx.match(t), t)
        for t in ('####################', '# comentario', '## Sección [x]', '#show version', 'lab#show clock',
                  '#### sin fecha [x]', ' #### HERRAMIENTA [2026-12-03T00:23:57Z] con sangría'):
            self.assertFalse(rx.match(t), t)

    def test_detached_command_is_rejoined(self):
        d = self._write('cap.txt', [
            'lab-r-50#', self._ann(1), '', 'show version',
            'Cisco IOS XE Software, Version 17.03.02',
            'Cisco IOS Software [Amsterdam], ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.3.2, '
            'RELEASE SOFTWARE (fc3)',
            'lab-r-50 uptime is 1 week, 2 days',
            'cisco ISR4331/K9 (1RU) processor with 1795999K/6147K bytes of memory.',
            'lab-r-50#', self._ann(2), 'show ip interface brief',
            'Interface              IP-Address      OK? Method Status                Protocol',
            'GigabitEthernet0/0/0   10.50.0.1       YES NVRAM  up                    up',
            'lab-r-50#exit'])
        run = self._run(d)
        dev = run.tables['devices'][0]
        self.assertEqual((dev['platform'], dev['model'], dev['sw_version']), ('cisco_iosxe', 'ISR4331/K9', '17.3.2'))
        st = dict((c['command'], c['status']) for c in run.tables['commands'])
        self.assertEqual(st.get('show version'), 'parsed')
        self.assertEqual(st.get('show ip interface brief'), 'parsed')
        self.assertIn('2 command(s) split from their prompt', run.tables['files'][0]['message'])
        self.assertEqual(len(run.tables['interfaces']), 1)

    def test_output_after_bare_prompt_is_not_a_command(self):
        """Tras un prompt sin comando, una línea que no tiene forma de comando sigue siendo salida."""
        d = self._write('cap.txt', ['lab-r-51#show clock', '*10:00:00.000 UTC Thu Dec 3 2026', 'lab-r-51#',
                                    self._ann(1), '*Dec  3 10:00:01: %LINK-3-UPDOWN: Interface Gi0/1, changed state',
                                    'lab-r-51#exit'])
        run = self._run(d)
        cmds = [c['command'] for c in run.tables['commands']]
        self.assertNotIn('*Dec  3 10:00:01: %LINK-3-UPDOWN: Interface Gi0/1, changed state', cmds)
        self.assertNotIn('rejoined', run.tables['files'][0]['message'])

    def test_first_command_after_hop(self):
        d = self._write('hop.txt', [
            'lab-cs-52#telnet 192.0.2.1 2001', 'Trying 192.0.2.1, 2001 ... Open', '', 'Banner de acceso',
            'lab-r-52#', self._ann(1), '', 'show version', 'Cisco IOS XE Software, Version 17.03.02',
            'Cisco IOS Software [Amsterdam], ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.3.2, '
            'RELEASE SOFTWARE (fc3)', 'cisco ISR4331/K9 (1RU) processor with 1795999K/6147K bytes of memory.',
            'lab-r-52#exit'])
        run = self._run(d)
        devs = dict((x['device_id'], x) for x in run.tables['devices'])
        self.assertEqual(devs['lab-r-52']['platform'], 'cisco_iosxe')
        hop = [c for c in run.tables['commands'] if c['command'].startswith('telnet')]
        self.assertEqual([(c['device_id'], c['status']) for c in hop], [('lab-cs-52', 'control')])

    def test_subnetted_header_prefix_len(self):
        """'X/len is subnetted': X es la red con clase y /len el largo de cada subred (no X/len)."""
        d = self._write('rt.txt', [
            'lab-r-53#show ip route', 'Gateway of last resort is not set', '',
            '      192.168.215.0/29 is subnetted, 3 subnets',
            'B        192.168.215.0 [20/0] via 10.53.0.9, 7w0d', 'B        192.168.215.8 [20/0] via 10.53.0.9, 7w0d',
            'B        192.168.215.16 [20/0] via 10.53.0.9, 7w0d',
            '      172.16.0.0/27 is subnetted, 2 subnets',
            'S        172.16.4.32 [1/0] via 10.53.0.10', 'S        172.16.9.64 [1/0] via 10.53.0.10',
            '      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks',
            'C        10.53.0.0/24 is directly connected, GigabitEthernet0/0',
            'L        10.53.0.1/32 is directly connected, GigabitEthernet0/0', 'lab-r-53#exit'])
        run = self._run(d)
        got = sorted((r['prefix'], r['prefix_len']) for r in run.tables['routes'])
        self.assertEqual(got, [('10.53.0.0', 24), ('10.53.0.1', 32), ('172.16.4.32', 27), ('172.16.9.64', 27),
                               ('192.168.215.0', 29), ('192.168.215.16', 29), ('192.168.215.8', 29)])
        self.assertEqual([c['status'] for c in run.tables['commands'] if c['command'] == 'show ip route'], ['parsed'])

    @classmethod
    def _sample_lines(cls):
        base = os.path.join(SAMPLES, 'inputs')
        for name in sorted(os.listdir(base)):
            if name.startswith(cls.TEXT_SAMPLES) and name.endswith('.txt'):
                with open(os.path.join(base, name), 'rb') as fh:
                    raw = fh.read()
                yield name, raw.decode('utf-8').splitlines()

    @staticmethod
    def _is_prompt_line(line):
        for _kind, rx in N.PROMPT_PATTERNS:
            m = rx.match(line)
            if m and (m.groupdict().get('cmd') or '').strip():
                return True
        return False

    @staticmethod
    def _summary(run):
        t = run.tables
        return {
            'devices': sorted((d['device_id'], d['platform'], d['model'], d['sw_version']) for d in t['devices']),
            'counts': dict((n, len(t[n])) for n in ('interfaces', 'routes', 'neighbors', 'acl_entries', 'nat_rules',
                                                    'vpn_peers', 'units', 'vlans', 'arp', 'mgmt_plane')),
            'findings': sorted((f['device_id'], f['check'], f['severity'], f['object']) for f in t['finding_items']),
            'status': sorted((c['device_id'], c['command'], c['status']) for c in t['commands']),
            'redactions': sorted((r['device_id'], r['type'], r['classification']) for r in t['redactions']),
        }

    def test_annotations_anywhere_change_nothing(self):
        """Anotaciones de la herramienta intercaladas en cualquier línea de las muestras: mismo resultado."""
        clean = os.path.join(self.work, 'clean')
        dirty = os.path.join(self.work, 'dirty')
        os.makedirs(clean)
        os.makedirs(dirty)
        k = 0
        for name, lines in self._sample_lines():
            with open(os.path.join(clean, name), 'w', encoding='utf-8', newline='') as fh:
                fh.write('\n'.join(lines) + '\n')
            out = []
            for i, ln in enumerate(lines):
                if i % 7 == 3 and not ln.startswith('!RANCID') and i > 0:
                    out.append(self._ann(k))
                    k += 1
                out.append(ln)
            with open(os.path.join(dirty, name), 'w', encoding='utf-8', newline='') as fh:
                fh.write('\n'.join(out) + '\n')
        self.assertGreater(k, 100)
        a = self._run(clean, 'o_clean')
        b = self._run(dirty, 'o_dirty')
        self.assertEqual(self._summary(a), self._summary(b))
        self.assertEqual(b.secret_scan['result'], 'ok')
        # las muestras 20 y 21 ya traen anotaciones propias
        self.assertEqual(sum(f.annotations_removed for f in b.files) - sum(f.annotations_removed for f in a.files), k)

    def test_junk_between_commands_does_not_break_the_run(self):
        """Basura variada antes de cada prompt: la corrida termina, el autochequeo da ok, sin errores de parser y
        con los mismos equipos y plataformas."""
        clean = os.path.join(self.work, 'clean')
        dirty = os.path.join(self.work, 'dirty')
        os.makedirs(clean)
        os.makedirs(dirty)
        k = 0
        for name, lines in self._sample_lines():
            with open(os.path.join(clean, name), 'w', encoding='utf-8', newline='') as fh:
                fh.write('\n'.join(lines) + '\n')
            out = []
            for ln in lines:
                if self._is_prompt_line(ln):
                    out.append(self.JUNK[k % len(self.JUNK)])
                    out.append(self._ann(k))
                    k += 1
                out.append(ln)
            with open(os.path.join(dirty, name), 'w', encoding='utf-8', newline='') as fh:
                fh.write('\n'.join(out) + '\n')
        self.assertGreater(k, 80)
        a = self._run(clean, 'o_clean')
        b = self._run(dirty, 'o_dirty')
        self.assertIn(b.exit_code, (0, 2))
        self.assertEqual(b.secret_scan['result'], 'ok')
        self.assertEqual(self._summary(a)['devices'], self._summary(b)['devices'])
        self.assertFalse([c for c in b.tables['commands'] if c['status'] == 'parser_error'])
        self.assertEqual(self._summary(a)['redactions'], self._summary(b)['redactions'])
        outputs = N._read_all_outputs(os.path.join(self.work, 'o_dirty'))
        for key, val in outputs.items():
            self.assertNotIn('CANARY', val, key)
            self.assertNotIn('HERRAMIENTA [', val, key)


class TestV123(unittest.TestCase):
    """v1.2.3: RTF, secretos en comandos de configuración, abreviaturas, eco, duplicados y varias capturas."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_v123_')

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def test_rtf_to_lines(self):
        data = (b'{\\rtf1\\ansi\\ansicpg1252{\\fonttbl{\\f0 Consolas;}}{\\colortbl ;\\red1\\green2\\blue3;}'
                b'{\\*\\generator Riched20;}\\pard\\f0 l\\u237?nea \\\'e1rbol\\par \\cf1 R1#show ver\\cf0 \\par '
                b'a\\tab b \\{x\\} \\\\y\\par }\x00')
        self.assertEqual(N.rtf_to_lines(data), ['línea árbol', 'R1#show ver', 'a\tb {x} \\y'])

    def test_snmp_host_user_is_community_only_for_v1_v2c(self):
        r = N.Redactor()
        r.start_block('cisco', 'show snmp host')
        self.assertEqual(r.process('user: Valor123x\tsecurity model: v2c', 1),
                         'user: <REDACTED:snmp_community>\tsecurity model: v2c')
        self.assertEqual(r.process('user: admin3  security model: v3 priv', 2), 'user: admin3  security model: v3 priv')
        self.assertEqual(N.secret_candidates('user: Valor123x  security model: v1'), [('snmp_host_user', 'Valor123x')])

    def test_no_command_is_redacted(self):
        r = N.Redactor()
        r.start_block('cisco', 'x')
        self.assertEqual(r.redact_command('no snmp-server host 192.0.2.9 version 2c Valor123x', 1),
                         'no snmp-server host 192.0.2.9 version 2c <REDACTED:snmp_community>')

    def test_join_key_is_not_a_secret_candidate(self):
        self.assertEqual(N.secret_candidates('  join-key sgt_dst_sgacl_name_key'), [])
        self.assertTrue(N.secret_candidates(' authentication-key Valor123x'))

    def test_modifying_commands(self):
        for c in ('wr', 'write memory', 'wr mem', 'copy running-config startup-config', 'reload', 'clear counters',
                  'configure terminal', 'debug ip packet'):
            self.assertTrue(N.MODIFYING_COMMAND_RE.match(c), c)
        for c in ('write terminal', 'show running-config', 'show clock', 'terminal length 0', 'dir flash:'):
            self.assertFalse(N.MODIFYING_COMMAND_RE.match(c), c)

    def test_ios_abbreviations(self):
        for c, name in (('show cdp ne de', 'parse_cdp_detail'), ('show lldp ne de', 'parse_lldp_detail'),
                        ('show mac add', 'parse_mac_table'), ('show sw', 'parse_show_switch'),
                        ('show cdp ne', 'parse_cdp_neighbors_brief'), ('show lldp ne', 'parse_lldp_neighbors_brief')):
            f, _v = N.find_parser('cisco', c)
            self.assertIsNotNone(f, c)

    def _write(self, d, name, lines):
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name), 'w', encoding='utf-8', newline='') as fh:
            fh.write('\n'.join(lines) + '\n')

    def _cfg(self, host, stamp, extra):
        return ['%s#show run' % host, 'Building configuration...', '', 'Current configuration : 100 bytes', '!',
                '! Last configuration change at %s by admin' % stamp, '!', 'version 17.3', 'hostname %s' % host,
                '!'] + extra + ['!', 'end', '']

    def test_newest_config_wins_regardless_of_file_order(self):
        """El archivo que se procesa primero trae la configuración más reciente: igual gana."""
        d = os.path.join(self.work, 'in')
        self._write(d, 'a.txt', self._cfg('lab-sw-60', '10:00:00 UTC Tue Apr 28 2026', ['logging host 10.60.0.50',
                                                                                          'ntp server 10.60.0.51']))
        self._write(d, 'b.txt', self._cfg('lab-sw-60', '09:00:00 UTC Mon Apr 27 2026', ['ntp server 10.60.0.51']))
        run = N.run_pipeline(N.Options([d], os.path.join(self.work, 'out'), quiet=True))
        checks = [f['check'] for f in run.tables['finding_items'] if f['device_id'] == 'lab-sw-60']
        self.assertNotIn('MG-06', checks)
        msg = dict((f['file'], f['message']) for f in run.tables['files'])
        self.assertIn('replaced by the one in a.txt', msg['b.txt'])
        # Al revés: si el más reciente es b, gana b y MG-06 aparece
        d2 = os.path.join(self.work, 'in2')
        self._write(d2, 'a.txt', self._cfg('lab-sw-61', '09:00:00 UTC Mon Apr 27 2026', ['logging host 10.61.0.50',
                                                                                           'ntp server 10.61.0.51']))
        self._write(d2, 'b.txt', self._cfg('lab-sw-61', '10:00:00 UTC Tue Apr 28 2026', ['ntp server 10.61.0.51']))
        run2 = N.run_pipeline(N.Options([d2], os.path.join(self.work, 'out2'), quiet=True))
        self.assertIn('MG-06', [f['check'] for f in run2.tables['finding_items'] if f['device_id'] == 'lab-sw-61'])

    def test_identical_files_are_processed_once(self):
        d = os.path.join(self.work, 'in')
        lines = self._cfg('lab-sw-62', '10:00:00 UTC Tue Apr 28 2026', ['ntp server 10.62.0.51'])
        self._write(d, 'a.txt', lines)
        self._write(d, 'b.txt', lines)
        run = N.run_pipeline(N.Options([d], os.path.join(self.work, 'out'), quiet=True))
        st = dict((f['file'], f['status']) for f in run.tables['files'])
        self.assertEqual(st, {'a.txt': 'parsed', 'b.txt': 'skipped_duplicate'})

    def test_dedupe_rows(self):
        a = N.MacRec(vlan='1', mac='0050.5601.0001', type='DYNAMIC', port='Gi1/0/1', ref='a.txt:5')
        b = N.MacRec(vlan='1', mac='0050.5601.0001', type='DYNAMIC', port='Gi1/0/1', ref='b.txt:9')
        c = N.MacRec(vlan='1', mac='0050.5601.0001', type='DYNAMIC', port='Gi1/0/2', ref='b.txt:10')
        out = N.dedupe_rows([a, b, c])
        self.assertEqual([x['ref'] for x in out], ['a.txt:5', 'b.txt:10'])


class TestV124(unittest.TestCase):
    """v1.2.4: correcciones de la auditoría independiente (fugas, autochequeo, parsers, verificaciones, robustez)."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_v124_')

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def _write(self, name, text, data=None):
        d = os.path.join(self.work, 'in')
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name), 'wb') as fh:
            fh.write(data if data is not None else text.encode('utf-8'))
        return d

    def _run(self, d, out='out', **kw):
        return N.run_pipeline(N.Options([d], os.path.join(self.work, out), quiet=True, run_time=N.SELFTEST_RUN_TIME,
                                        **kw))

    @staticmethod
    def _ios(host, body):
        return ('%s#show running-config\nBuilding configuration...\n\nCurrent configuration : 2048 bytes\n!\n'
                'version 15.2\n!\nhostname %s\n!\n%s\n!\nend\n\n%s#\n' % (host, host, body, host))

    def _outputs_text(self, out):
        return '\n'.join(N._read_all_outputs(os.path.join(self.work, out)).values())

    def _red(self, family, cmd, lines):
        r = N.Redactor()
        r.start_block(family, cmd)
        return [r.process(x, i) for i, x in enumerate(lines, 1)]

    # --- redacción (S-01 a S-04, S-09, S-11, ROB-03, B-01, B-03) ---
    def test_fhrp_nhrp_ospfv3_redaction(self):
        out = self._red('cisco', 'show running-config', [
            ' standby 1 authentication Valor1x', ' standby 1 authentication md5 key-string 7 0822455D',
            ' vrrp 1 authentication text Valor2x', ' glbp 1 authentication text Valor3x',
            ' ip nhrp authentication Valor4x', ' ipv6 ospf authentication ipsec spi 256 sha1 DEADBEEF01',
            '    authentication text Valor5x', ' standby 1 authentication md5 key-chain LAB-KC'])
        for line in out[:7]:
            self.assertIn('<REDACTED:', line)
            self.assertNotRegex(line, r'Valor\dx|DEADBEEF|0822455D')
        self.assertEqual(out[7], ' standby 1 authentication md5 key-chain LAB-KC')

    def test_snmp_host_forms(self):
        out = self._red('cisco', 'show running-config', [
            'snmp-server host lab-nms.lab.example version 2c Valor1x', 'snmp-server host 2001:db8::20 version 2c Valor2x',
            'snmp-server host 192.0.2.20 inform version 2c Valor3x', 'snmp-server host 192.0.2.20 use-vrf management',
            'snmp-server host 192.0.2.20 source-interface mgmt0', 'snmp-server host inside 192.0.2.20'])
        for line in out[:3]:
            self.assertTrue(line.endswith('<REDACTED:snmp_community>'), line)
        self.assertEqual(out[3:], ['snmp-server host 192.0.2.20 use-vrf management',
                                   'snmp-server host 192.0.2.20 source-interface mgmt0',
                                   'snmp-server host inside 192.0.2.20'])

    def test_multiword_and_uppercase_and_asa_forms(self):
        out = self._red('cisco', 'show running-config', [
            'username u1 password 0 Valor1x Valor2x', 'tacacs-server key Valor3x Valor4x',
            'snmp-server community "Valor5x Valor6x" RO', 'ENABLE SECRET 0 Valor7x',
            'username u2 password HashX01 encrypted privilege 15', 'passwd HashX02 encrypted',
            'key config-key password-encryption Valor8x', 'Password: Valor9x',
            'snmp-server user u3 network-admin auth md5 0xAA01 priv 0xAA02 localizedkey'])
        text = '\n'.join(out)
        self.assertNotRegex(text, r'Valor\dx|HashX0|0xAA0')
        self.assertIn('encrypted privilege 15', out[4])
        self.assertIn('localizedkey', out[8])

    def test_xml_cdata_attributes_multiline_and_tls(self):
        out = self._red('pfsense', 'cat /cf/conf/config.xml', [
            '<password><![CDATA[Valor1x]]></password>', '<password type="plain">Valor2x</password>',
            '<tls>IwojValor3x</tls>', '<password>', 'Valor4x', '</password>', '<rocommunity>Valor5x</rocommun',
            '<publickey>PublicoQueSeQueda=</publickey>'])
        self.assertNotRegex('\n'.join(out), r'Valor\dx')
        self.assertEqual(out[7], '<publickey>PublicoQueSeQueda=</publickey>')

    def test_hash_split_by_terminal_width(self):
        out = self._red('cisco', 'show running-config', [
            'username u1 privilege 15 secret 9 $9$HashParte1$abcdefghijklmnop', 'HashParte2qrstuvwxyz0123456789',
            'ip domain name lab.example'])
        self.assertEqual(out[1], '<REDACTED:password_hash>')
        self.assertEqual(out[2], 'ip domain name lab.example')

    def test_typed_commands_publish_only_the_verb(self):
        d = self._write('lab-t1.txt', '\n'.join([
            'lab-t1#show clock', '10:00:00.000 UTC Wed Dec 2 2026', 'lab-t1#configure terminal',
            'lab-t1(config)#snmp-s comm Valor1x RO', 'lab-t1(config-line)#password Valor2x',
            'lab-t1(config)#do show running-config | include Valor3x', 'lab-t1(config)#end', 'lab-t1#']) + '\n')
        run = self._run(d)
        self.assertEqual(run.secret_scan['result'], 'ok')
        text = self._outputs_text('out')
        self.assertNotRegex(text, r'Valor\dx')
        cmds = [c['command'] for c in run.tables['commands']]
        self.assertIn('snmp-server <configuration command omitted>', cmds)
        self.assertIn('do show running-config | include <filter omitted>', cmds)
        msg = run.tables['files'][0]['message']
        self.assertIn('on line(s)', msg)

    # --- autochequeo (S-05, S-07, S-10, B-02, B-04) ---
    def test_secret_at_its_position_blocks_even_if_repeated_elsewhere(self):
        d = self._write('lab-l3.txt', self._ios('lab-l3', 'lab-vendor-secret Valor1xQ9\ninterface Vlan10\n '
                                                          'description enlace Valor1xQ9 respaldo'))
        run = self._run(d)   # 1.6.1: sin una regla con nombre, el contexto lo tapa y no queda en la descripción
        self.assertEqual((run.exit_code == 3, run.secret_scan['result']), (False, 'ok'))
        self.assertNotIn('Valor1xQ9', self._outputs_text('out'))
        shutil.rmtree(N.fs_path(os.path.join(self.work, 'out')))
        with sin_reconocedores():
            run = self._run(d)
        self.assertEqual(run.exit_code, 3)
        self.assertFalse(os.path.exists(os.path.join(self.work, 'out', 'export.zip')))

    def test_known_secret_reused_elsewhere_is_scrubbed(self):
        d = self._write('lab-l4.txt', self._ios('lab-l4', 'enable secret 0 Valor1xQ9\ninterface Vlan10\n '
                                                          'description enlace Valor1xQ9 reusada'))
        run = self._run(d)
        self.assertEqual(run.secret_scan['result'], 'ok')
        self.assertNotIn('Valor1xQ9', self._outputs_text('out'))
        self.assertGreaterEqual(run.secret_scan['values_scrubbed'], 1)

    def test_failure_log_has_no_secret(self):
        d = self._write('lab-b6.txt', '\n'.join([
            'lab-b6#show clock', '10:00:00.000 UTC Wed Dec 2 2026', 'lab-b6#configure terminal',
            'lab-b6(config)#lab-vendor-secret Valor1xQ9', 'lab-b6(config)#end', 'lab-b6#show running-config',
            'hostname lab-b6', 'lab-vendor-secret Valor1xQ9', 'end', 'lab-b6#']) + '\n')
        with sin_reconocedores():
            run = self._run(d)
        self.assertEqual(run.exit_code, 3)
        with open(os.path.join(self.work, 'out', 'local_only', 'run.log'), encoding='utf-8') as fh:
            self.assertNotIn('Valor1xQ9', fh.read())

    def test_registry_overflow_fails_closed(self):
        d = self._write('lab-ov.txt', '\n'.join(['lab-ov#show logging'] + ['%d key Kq%06dz' % (i, i) for i in range(30)]
                                                + ['lab-ov#']) + '\n')
        saved = N.Run.SECRET_REGISTRY_CAP
        N.Run.SECRET_REGISTRY_CAP = 10
        try:
            run = self._run(d)
        finally:
            N.Run.SECRET_REGISTRY_CAP = saved
        self.assertEqual(run.exit_code, 3)
        self.assertGreater(run.secret_scan['registry_overflow'], 0)

    def test_no_false_blocks(self):
        body = ('no password strength-check\ncrypto key export\ninterface Gi0/1\n description password reset - secret '
                'santa - community hall\nsnmp-server location community center key room\nsnmp-server enable traps '
                'snmp authentication linkdown linkup')
        d = self._write('lab-fp.txt', self._ios('lab-fp', body))
        self._write('lab-fw-x.txt', 'lab-fw-x# show running-config\n: Saved\nASA Version 9.12(4)\nhostname lab-fw-x\n'
                    'enable password ***** pbkdf2\nfailover key *****\n: end\nlab-fw-x# \n')
        run = self._run(d)
        self.assertEqual(run.secret_scan['result'], 'ok')
        self.assertNotEqual(run.exit_code, 3)

    def test_secret_matcher_is_linear_and_exact(self):
        # 1.4.0 (C5): 8 caracteres o más, subcadena pura; menos de 8, frontera alfanumérica ASCII; forma débil,
        # frontera de siempre (letra, dígito, _ . -)
        m = N.SecretMatcher(['Valor-1x', '$9$ab$cd', 'p@ss!', 'Kq7_z', 'public'])
        text = ('a Valor-1x b Valor-1xy $9$ab$cd x p@ss! Valor-1x. p@ss!. xp@ss! Kq7_z- Kq7_zz (Kq7_z) '
                'public public. public_')
        found = sorted((text[s:e], v) for s, e, v in m.find(text))
        self.assertEqual(found, [('$9$ab$cd', '$9$ab$cd'), ('Kq7_z', 'Kq7_z'), ('Kq7_z', 'Kq7_z'),
                                 ('Valor-1x', 'Valor-1x'), ('Valor-1x', 'Valor-1x'), ('Valor-1x', 'Valor-1x'),
                                 ('p@ss!', 'p@ss!'), ('p@ss!', 'p@ss!'), ('public', 'public')])

    # --- salidas y archivos (S-08, ROB-01, ROB-07, C-01, C-05) ---
    def test_raw_block_that_shows_secrets_is_omitted(self):
        d = self._write('lab-e4.txt', 'lab-e4# show snmp community\nCommunity  Group\nValor1xQ9  network-operator\n'
                        'lab-e4# \n')
        run = self._run(d, include_raw=True)
        self.assertNotIn('Valor1xQ9', self._outputs_text('out'))

    def test_non_fmc_csv_cells_are_not_quoted(self):
        d = self._write('claves.csv', 'admin,Valor1xQ9,lab-sw-01\n')
        run = self._run(d)
        self.assertNotIn('Valor1xQ9', self._outputs_text('out'))
        self.assertEqual(run.tables['files'][0]['message'], N.CSV_UNRECOGNIZED_MESSAGE)   # 1.5.0 (D28): texto fijo

    def test_rtf_surrogate_pair_does_not_crash(self):
        lines = N.rtf_to_lines(b'{\\rtf1\\ansi\\uc1 a\\u-10179?\\u-8704?b\\par \\u-10179?c\\par \\bin3 xyzd\\par}')
        self.assertEqual(lines[0], 'a\U0001f600b')
        self.assertEqual(lines[1], '�c')
        self.assertEqual(lines[2], 'd')

    def test_missing_zones_file_is_a_clean_error(self):
        d = self._write('a.txt', 'lab-a#show clock\n10:00:00.000 UTC Wed Dec 2 2026\nlab-a#\n')
        with self.assertRaises(N.FatalError):
            N.run_pipeline(N.Options([d], os.path.join(self.work, 'o'), zones=os.path.join(self.work, 'no.csv')))

    def test_unexpected_error_prints_no_traceback(self):
        d = self._write('a.txt', 'lab-a#show clock\n10:00:00.000 UTC Wed Dec 2 2026\nlab-a#\n')
        saved = N.build_tables
        sys.modules['netcap.pipeline'].build_tables = lambda *a, **k: {}['Valor1xQ9']
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = N.main(['--input', d, '--output', os.path.join(self.work, 'o')])
        finally:
            sys.modules['netcap.pipeline'].build_tables = saved
        self.assertEqual(code, 1)
        self.assertIn('Internal ERROR: KeyError', err.getvalue())
        self.assertNotIn('Valor1xQ9', err.getvalue())
        self.assertNotIn('Traceback', err.getvalue())

    def test_reserved_windows_names(self):
        self.assertEqual(N.safe_name('CON'), '_CON')
        self.assertEqual(N.safe_name('nul.txt'), '_nul.txt')
        self.assertEqual(N.safe_name('con-sw'), 'con-sw')

    # --- parsers (CIS-1, CIS-3, CIS-4, CIS-7, OTR-1, OTR-3, OTR-9) ---
    def test_bgp_rib_status_glued_to_prefix(self):
        d = self._write('m1.txt', 'lab-rt-m1#show ip bgp\n   Network          Next Hop            Metric LocPrf Weight '
                        'Path\n*> 10.10.0.0/16     0.0.0.0                  0         32768 i\n*>i10.40.0.0/16     '
                        '10.255.0.2               0    100      0 65001 i\n* i                 10.255.0.3               '
                        '0    100      0 65001 i\nlab-rt-m1#\n')
        rows = sorted((r['prefix'], r['next_hop'], r['status']) for r in self._run(d).tables['bgp_rib'])
        self.assertEqual(rows, [('10.10.0.0/16', '0.0.0.0', '*>'), ('10.40.0.0/16', '10.255.0.2', '*>i'),
                                ('10.40.0.0/16', '10.255.0.3', '* i')])

    def test_asa_standard_acl_and_two_groups(self):
        ace = N.parse_ace_body('permit tcp any object-group NG_WEB object-group PG_WEB (hitcnt=10)')
        self.assertEqual((ace['src_port'], ace['dst'], ace['dst_port']), ('', 'object-group NG_WEB',
                                                                         'object-group PG_WEB'))
        d = self._write('m3.txt', 'lab-fw-m3# show access-list\naccess-list SPLIT; 1 elements; name hash: 0x3\n'
                        'access-list SPLIT line 1 standard permit 10.70.0.0 255.255.0.0 (hitcnt=0) 0xa1\nlab-fw-m3# \n')
        row = [r for r in self._run(d).tables['acl_entries'] if r['acl'] == 'SPLIT'][0]
        self.assertEqual((row['protocol'], row['src'], row['dst']), ('ip', 'any', '10.70.0.0/16'))

    def test_asa_multicontext_and_domain_names(self):
        self.assertEqual(N.host_key('lab-fw/CLIENTE-A'), 'lab-fw_cliente-a')
        self.assertEqual(N.host_key('lab-fw/pri/act'), 'lab-fw')
        self.assertEqual(N.host_key('sw1.lab.example'), 'sw1')
        self.assertEqual(N.host_key('lab.con'), 'lab.con')

    def test_routeros_tables(self):
        d = self._write('r.txt', '[admin@lab-mt-91] > /ip route print\n #      DST-ADDRESS        PREF-SRC        '
                        'GATEWAY            DISTANCE\n 0 A S  0.0.0.0/0                          203.0.113.1        '
                        '       1\n 1 ADo  10.20.0.0/16                       10.10.1.2               110\n           '
                        '                                10.10.1.6\n[admin@lab-mt-91] > /interface print\n #     '
                        'NAME                                TYPE       ACTUAL-MTU L2MTU\n 0     SRV-FARM          '
                        '                  vlan             1500  1594\n[admin@lab-mt-91] > \n')
        run = self._run(d)
        routes = sorted((r['prefix'], r['next_hop'], r['protocol']) for r in run.tables['routes'])
        self.assertEqual(routes, [('0.0.0.0', '203.0.113.1', 'static'), ('10.20.0.0', '10.10.1.2', 'ospf'),
                                  ('10.20.0.0', '10.10.1.6', 'ospf')])
        self.assertIn('SRV-FARM', [i['interface'] for i in run.tables['interfaces']])

    def test_vyos_frr_routes(self):
        d = self._write('v.txt', 'vyos@lab-vy-99:~$ show ip route\nO>* 10.1.0.0/24 [110/20] via 10.0.0.2, eth1, '
                        'weight 1, 00:50:00\n  *                      via 10.0.0.3, eth1, weight 1, 00:50:00\n'
                        'vyos@lab-vy-99:~$ \n')
        rows = sorted((r['next_hop'], r['interface']) for r in self._run(d).tables['routes'])
        self.assertEqual(rows, [('10.0.0.2', 'eth1'), ('10.0.0.3', 'eth1')])

    # --- verificaciones (CHK-1, CHK-5, CHK-6, CHK-8) ---
    def test_partial_config_does_not_assert_absence(self):
        d = self._write('p.txt', 'lab-fw-01# show running-config access-list\naccess-list IN_ACL extended permit tcp '
                        'any any eq 22\nlab-fw-01# \n')
        run = self._run(d)
        self.assertNotIn('FW-11', [f['check'] for f in run.tables['finding_items']])

    def test_acl_reference_needs_a_reference_keyword(self):
        d = self._write('c.txt', self._ios('lab-sw-c', 'access-list 20 permit 10.9.0.0 0.0.0.255\ninterface Gi0/5\n '
                                                       'switchport access vlan 20'))
        run = self._run(d)
        objs = [f['object'] for f in run.tables['finding_items'] if f['check'] == 'FW-11']
        self.assertIn('20', objs)

    def test_ha01_other_host_secondary_active(self):
        d = self._write('f.txt', 'lab-fw-h# show failover\nFailover On\nThis host: Primary - Standby Ready\n'
                        'Other host: Secondary - Active\nlab-fw-h# show version\nCisco Adaptive Security Appliance '
                        'Software Version 9.12(4)\nlab-fw-h# \n')
        run = self._run(d)
        self.assertIn('HA-01', [f['check'] for f in run.tables['finding_items']])

    def test_rt01_incomplete_arp_is_not_arp(self):
        d = self._write('r.txt', self._ios('lab-rt-i', 'interface Gi0/1\n ip address 10.60.0.1 255.255.255.0\nip route '
                                                       '10.200.0.0 255.255.0.0 10.60.0.99').replace(
            'lab-rt-i#\n', 'lab-rt-i#show ip arp\nProtocol  Address          Age (min)  Hardware Addr   Type   Interface\n'
            'Internet  10.60.0.99               0   Incomplete      ARPA\nlab-rt-i#\n'))
        run = self._run(d)
        self.assertIn('RT-01', [f['check'] for f in run.tables['finding_items']])


class TestV125(unittest.TestCase):
    """v1.2.5: sin pérdida de información (salida cruda completa, columnas nuevas, texto sin prompt)."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix='netcap_v125_')

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def _write(self, name, text, sub='in'):
        d = os.path.join(self.work, sub)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(text)
        return d

    def _main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = N.main(args)
        return code, out.getvalue(), err.getvalue()

    def _raw(self, out):
        base = os.path.join(self.work, out, 'export', 'raw_sanitized')
        res = {}
        for root, _ds, fs in os.walk(base):
            for f in fs:
                with open(os.path.join(root, f), encoding='utf-8') as fh:
                    res[os.path.relpath(os.path.join(root, f), base).replace(os.sep, '/')] = fh.read()
        return res

    CAP = ('lab-sw-60#show interfaces status\n\n'
           'Port         Name               Status       Vlan       Duplex  Speed Type\n'
           'Gi1/0/1      key Server01x      connected    10         a-full a-1000 10/100/1000BaseTX\n'
           'Gi1/0/2                         err-disabled 20           auto   auto 10/100/1000BaseTX\n'
           'lab-sw-60#show ip interface brief\n'
           'Interface              IP-Address      OK? Method Status                Protocol\n'
           'Vlan10                 10.60.0.1       YES manual up                    up\n'
           'lab-sw-60#show license summary\nLicense Usage:\n  network-essentials   1 IN USE\n'
           'lab-sw-60#show users\n    Line       User       Host(s)      key Server02x\n'
           'lab-sw-60#exit\n')

    def test_cli_raw_default_and_no_raw(self):
        d = self._write('sw.txt', self.CAP)
        code, _, _ = self._main(['--input', d, '--output', os.path.join(self.work, 'o1')])
        self.assertIn(code, (0, 2))
        raw = self._raw('o1')
        # con parser (interfaces status, ip brief) y sin parser (license summary, users): todos van a raw_sanitized
        self.assertEqual(len([k for k in raw if k.startswith('lab-sw-60/')]), 4)
        self.assertTrue(any('10/100/1000BaseTX' in v for v in raw.values()))
        code, _, _ = self._main(['--input', d, '--output', os.path.join(self.work, 'o2'), '--no-raw'])
        self.assertIn(code, (0, 2))
        self.assertFalse(os.path.exists(os.path.join(self.work, 'o2', 'export', 'raw_sanitized')))
        code, _, err = self._main(['--input', d, '--output', os.path.join(self.work, 'o3'), '--no-raw',
                                   '--include-raw'])
        self.assertEqual(code, 1)

    def test_free_text_status_and_raw_candidate(self):
        # 'key Server01x' en la columna Name de show interfaces status es una descripción (texto libre, como
        # 'description' en la configuración). Desde la 1.6.1 el valor que sigue a una clave escrita como sintaxis se
        # cambia por asteriscos del mismo largo, también en las tablas (§20.10), y la corrida genera el paquete (en la
        # 1.2.4 terminaba con código 3). 'key Server02x' en un comando sin parser se redacta en la salida cruda.
        d = self._write('sw.txt', self.CAP)
        run = N.run_pipeline(N.Options([d], os.path.join(self.work, 'o'), include_raw=True, quiet=True,
                                       run_time=N.SELFTEST_RUN_TIME))
        self.assertNotEqual(run.exit_code, 3)
        self.assertEqual(run.secret_scan.get('result'), 'ok')
        raw = self._raw('o')
        st = [v for k, v in raw.items() if 'show interfaces status' in v.split('\n')[0]][0]
        self.assertIn('Gi1/0/1      key *********      connected    10', st)
        self.assertIn('key *********', [r['description'] for r in run.tables['interfaces']])
        users = [v for k, v in raw.items() if 'show users' in v.split('\n')[0]][0]
        self.assertIn('key <REDACTED:candidate1>', users)
        self.assertNotIn('Server02x', '\n'.join(raw.values()))
        self.assertEqual(run.raw_candidates_redacted, 1)

    def test_new_interface_columns(self):
        d = self._write('sw.txt', self.CAP)
        run = N.run_pipeline(N.Options([d], os.path.join(self.work, 'o'), quiet=True, run_time=N.SELFTEST_RUN_TIME))
        rows = dict((N.iface_key(r['interface']), r) for r in run.tables['interfaces'])
        g2 = rows['gigabitethernet1/0/2']
        self.assertEqual((g2['port_status'], g2['oper_status'], g2['duplex'], g2['speed'], g2['media_type']),
                         ('err-disabled', 'err-disabled', 'auto', 'auto', '10/100/1000BaseTX'))
        self.assertEqual(rows['vlan10']['ip_method'], 'manual')

    def test_text_without_prompt_is_not_copied(self):
        # Texto antes del primer prompt y archivos sin prompts (una lista 'usuario,clave' no tiene palabra clave que
        # permita redactarla): no se copian; files.csv lo informa.
        d = self._write('sw.txt', 'login as: operador\nusuario admin Valor1x\n'
                                  'lab-sw-61#show clock\n*10:00:00.000 UTC Mon Jan 1 2024\nlab-sw-61#exit\n')
        self._write('claves.csv', 'admin,Valor2x,lab-sw-01\n')
        run = N.run_pipeline(N.Options([d], os.path.join(self.work, 'o'), include_raw=True, quiet=True,
                                       run_time=N.SELFTEST_RUN_TIME))
        st = dict((f.name, f.status) for f in run.files)
        self.assertEqual(st['claves.csv'], 'skipped_unsupported')
        text = '\n'.join(N._read_all_outputs(os.path.join(self.work, 'o')).values())
        for v in ('Valor1x', 'Valor2x', 'login as'):
            self.assertNotIn(v, text)
        self.assertTrue(any('show clock' in v.split('\n')[0] for v in self._raw('o').values()))

    def test_note_between_commands_redacted_in_raw(self):
        text = ('lab-sw-62#show clock\n*10:00:00.000 UTC Mon Jan 1 2024\nlab-sw-62#\n'
                'Contraseña: Valor1x Valor2x\nclave enable Valor3x\nPassword = Valor4x\n'
                'lab-sw-62#show version\nCisco IOS Software, Version 15.2(7)E4\n'
                '  #### lab-sw-62 [2024-01-01 10:00:00] anotacion-de-la-herramienta\n'
                'lab-sw-62#exit\n')
        d = self._write('sw.txt', text)
        run = N.run_pipeline(N.Options([d], os.path.join(self.work, 'o'), include_raw=True, quiet=True,
                                       run_time=N.SELFTEST_RUN_TIME))
        self.assertNotEqual(run.exit_code, 3)
        text = '\n'.join(N._read_all_outputs(os.path.join(self.work, 'o')).values())
        for v in ('Valor1x', 'Valor2x', 'Valor3x', 'Valor4x', 'anotacion-de-la-herramienta'):
            self.assertNotIn(v, text)
        self.assertEqual(run.files[0].annotations_removed, 1)

    def test_raw_omission_list(self):
        omit = ['show snmp community', 'show key chain', 'show crypto isakmp key', 'show standby',
                '/ppp secret print', '/system script print', 'show tech-support', 'show vtp password',
                '/interface wireguard print', '/ip ipsec installed-sa print', 'more system:running-config',
                '/system scheduler print']
        keep = ['show license summary', 'show crypto ipsec sa', 'show users', 'show standby brief',
                'show startup-config', 'dir flash:', 'show aaa servers', 'show cdp neighbors detail',
                'show crypto pki certificates', 'show running-config', '/user print', 'show version']
        for c in omit:
            self.assertTrue(N.raw_block_secret_reason(c), c)
        for c in keep:
            self.assertEqual(N.raw_block_secret_reason(c), '', c)

    def test_routeros_script_body_redacted(self):
        r = N.Redactor()
        r.start_block('routeros', '/export')
        lines = ['/system script',
                 'add name=s1 owner=admin source="/tool fetch user=lab \\',
                 '    password=Valor1x mode=https\\r\\',
                 '    \\n:local clave \\"Valor2x\\"\\r\\',
                 '    \\n:log info \\$clave"',
                 '/system scheduler',
                 'add interval=1d name=r on-event="/system backup save password=Valor3x" start-time=03:00:00',
                 '/tool netwatch',
                 'add host=10.63.0.1 up-script=Valor4x']
        out = [r.process(x, i) for i, x in enumerate(lines, 1)]
        joined = '\n'.join(out)
        for v in ('Valor1x', 'Valor2x', 'Valor3x', 'Valor4x', 'fetch'):
            self.assertNotIn(v, joined)
        self.assertEqual(out[1], 'add name=s1 owner=admin source="<REDACTED:script>\\')
        self.assertEqual(out[4], '    <REDACTED:script>"')
        self.assertIn('start-time=03:00:00', out[6])

    def test_promptless_routeros_export_is_routeros_and_in_configs(self):
        text = ('# 2024-05-01 10:00:00 by RouterOS 7.12.1\n# software id = LAB0-0000\n/system identity\n'
                'set name=lab-mt-64\n/interface ethernet\nset [ find default-name=ether1 ] comment=wan\n'
                '/ip address\nadd address=10.64.0.1/24 interface=ether2\n/ppp secret\n'
                'add name=u password=Valor1x\n/tool e-mail\nset address=10.64.0.25 password=Valor2x\n')
        d = self._write('respaldo.rsc', text)
        run = N.run_pipeline(N.Options([d], os.path.join(self.work, 'o'), quiet=True, run_time=N.SELFTEST_RUN_TIME))
        dev = [r for r in run.tables['devices'] if r['device_id'] == 'lab-mt-64'][0]
        self.assertEqual(dev['platform'], 'routeros')
        cfg = os.path.join(self.work, 'o', 'export', 'configs_sanitized', 'lab-mt-64.txt')
        with open(cfg, encoding='utf-8') as fh:
            txt = fh.read()
        self.assertEqual(len(txt.split('\n')) - 1, len(text.split('\n')) - 1)   # alineado con la fuente
        self.assertIn('add address=10.64.0.1/24 interface=ether2', txt)
        self.assertNotIn('Valor1x', txt)
        self.assertNotIn('Valor2x', txt)

    def test_cdp_brief_literal_and_topology_normalized(self):
        # La tabla de vecinos conserva el texto de la captura; la topología une 'Ten 1/1/1' (tabla breve) con
        # 'TenGigabitEthernet1/1/1' (detalle) y no repite el enlace.
        text = ('Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\n'
                'lab-dist-01      Ten 1/1/1         150             R S I  C9500-24Y Twe 1/0/9\n'
                'lab-ap-01        Gig 1/0/8         128              R T   C9136I-RO Gig 0\n')
        dev = run_parser(N.parse_cdp_kv_ise, 'cisco', 'show cdp neighbors', text)[0]
        got = [(n['local_interface'], n['remote_interface'], n['capabilities']) for n in dev.neighbors]
        self.assertEqual(got, [('Ten1/1/1', 'Twe 1/0/9', 'R S I'), ('Gig1/0/8', 'Gig 0', 'R T')])
        self.assertEqual(N.expand_iface('Ten1/1/1'), 'TenGigabitEthernet1/1/1')
        self.assertEqual(N._topo_ifname(None, 'Twe 1/0/9'), 'TwentyFiveGigE1/0/9')
        self.assertEqual(N._topo_ifname(None, 'Gig 0'), 'GigabitEthernet0')
        self.assertEqual(N._topo_ifname(None, 'c81f.eabe.0918'), 'c81f.eabe.0918')

    def test_routeros_cut_value_same_line(self):
        r = N.Redactor()
        r.start_block('routeros', '/export')
        out = r.process('add peer=p secret=Valor1x\\n    Valor2x generate-policy=no', 1)
        self.assertNotIn('Valor1x', out)
        self.assertNotIn('Valor2x', out)
        self.assertTrue(out.endswith('secret=<REDACTED:secret> generate-policy=no'), out)
        out = [r.process(x, i) for i, x in enumerate(['add peer=p secret=Valor3x\\', '    Valor4x x=1'], 2)]
        self.assertNotIn('Valor3x', ''.join(out))
        self.assertNotIn('Valor4x', ''.join(out))

    def test_show_version_extras(self):
        text = ('Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE\n'
                'ROM: Bootstrap program is C2960X boot loader\n'
                'BOOTLDR: C2960X Boot Loader (C2960X-HBOOT-M) Version 15.2(3r)E1, RELEASE SOFTWARE (fc1)\n'
                'System image file is "flash:c2960x-universalk9-mz.152-7.E4.bin"\n'
                'cisco WS-C2960X-48FPD-L (APM86XXX) processor with 524288K bytes of memory.\n'
                'Processor board ID LABSN0065\n'
                'Configuration register is 0x2102 (will be 0x2142 at next reload)\n')
        dev = run_parser(N.parse_cisco_show_version, 'cisco', 'show version', text)[0]
        self.assertEqual(dev.facts['rom_version'], '15.2(3r)E1')
        self.assertEqual(dev.facts['image_file'], 'flash:c2960x-universalk9-mz.152-7.E4.bin')
        self.assertEqual(dev.facts['config_register'], '0x2102 (will be 0x2142 at next reload)')

    def test_docx_same_as_text_and_nobreak_hyphen(self):
        import zipfile
        lines = ['lab-sw-66#show inventory', 'NAME: "1", DESCR: "C9200L-48P-4X"',
                 'PID: C9200L-48P-4X     , VID: V01  , SN: LABSN0066', 'lab-sw-66#exit']
        ns = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
        paras = []
        for x in lines:
            if 'C9200L' in x and x.startswith('PID'):
                a, b = x.split('C9200L', 1)
                paras.append('<w:p><w:r><w:t xml:space="preserve">%sC9200L</w:t><w:noBreakHyphen/>'
                             '<w:t xml:space="preserve">%s</w:t></w:r></w:p>' % (a, b[1:]))
            else:
                paras.append('<w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>'
                             % x.replace('&', '&amp;').replace('<', '&lt;').replace('"', '&quot;'))
        doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="%s"><w:body>%s'
               '</w:body></w:document>' % (ns, ''.join(paras)))
        p = os.path.join(self.work, 'c.docx')
        with zipfile.ZipFile(p, 'w') as z:
            z.writestr('[Content_Types].xml', '<Types/>')
            z.writestr('word/document.xml', doc)
        info = N.FileInfo('c.docx', p)
        N.extract_docx(info)
        self.assertEqual(info.docx_lines, lines)


# --- Prueba estática: la fachada (netcap_parser.py) y todos los archivos de motor/netcap/**/*.py ---------------------
# Rutas relativas a motor/ con '/'. Las listas ALLOWED_MODULES, FORBIDDEN_MODULES y FORBIDDEN_CALLS son las de arriba.

FACADE = 'netcap_parser.py'
FACADE_BEGIN = '# --- fachada: inicio ---'
FACADE_END = '# --- fachada: fin ---'
FACADE_MODULE_RE = re.compile(r'^netcap(\.[A-Za-z_][A-Za-z0-9_]*)?$')


def static_files():
    """{ruta relativa a motor/: texto} de la fachada y de cada .py de motor/netcap/ (descubiertos al correr)."""
    out = {}
    with open(SCRIPT, 'r', encoding='utf-8') as fh:
        out[FACADE] = fh.read()
    for root, dirs, files in os.walk(os.path.join(MOTOR, 'netcap')):
        dirs[:] = sorted(d for d in dirs if d != '__pycache__')
        for f in sorted(files):
            if f.endswith('.py'):
                path = os.path.join(root, f)
                with open(path, 'r', encoding='utf-8') as fh:
                    out[os.path.relpath(path, MOTOR).replace(os.sep, '/')] = fh.read()
    return out


def _stdlib_problem(name, rel, node):
    top = name.split('.')[0]
    if top in FORBIDDEN_MODULES or top not in ALLOWED_MODULES:
        return '%s:%d: importación no permitida: %s' % (rel, node.lineno, name)
    return None


def _facade_block(source, rel):
    """(inicio, fin) del bloque de fachada (líneas 1-based), None si no hay, o un texto de error."""
    lines = source.split('\n')
    ini = [i + 1 for i, ln in enumerate(lines) if ln.strip() == FACADE_BEGIN]
    fin = [i + 1 for i, ln in enumerate(lines) if ln.strip() == FACADE_END]
    if not ini and not fin:
        return None
    if len(ini) != 1 or len(fin) != 1 or fin[0] < ini[0]:
        return '%s: marcadores de fachada mal puestos (inicio %d, fin %d)' % (rel, len(ini), len(fin))
    return ini[0], fin[0]


def static_import_problems(source, rel):
    """Importaciones no permitidas en un archivo (texto y ruta relativa a motor/). Lista vacía si está bien.

    Paquete (netcap/...): biblioteca estándar permitida con nivel 0, o relativas que no salgan de motor/netcap/.
    Fachada: biblioteca estándar permitida con nivel 0 y, solo dentro del bloque de fachada,
    'from .netcap[.sub] import <módulo> as _m_<sub>_<módulo>' (nivel 1) y la misma sin el punto (nivel 0), donde
    <módulo> es un archivo de motor/netcap/ y el alias es '_m_' + el módulo con '.' -> '_' (sin el 'netcap.')."""
    probs = []
    tree = ast.parse(source)
    if rel == FACADE:
        block = _facade_block(source, rel)
        if isinstance(block, str):
            probs.append(block)
            block = None
        pkg = None
    else:
        parts = rel.split('/')
        if parts[0] != 'netcap' or len(parts) < 2:
            return ['%s: no es la fachada ni un archivo de netcap/' % rel]
        pkg = parts[:-1]   # paquete del archivo, desde 'netcap'
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                probs.append(_stdlib_problem(a.name, rel, node))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ''
            if pkg is not None:
                if node.level == 0:
                    probs.append(_stdlib_problem(mod, rel, node))
                elif node.level > len(pkg):
                    probs.append('%s:%d: la importación relativa sale de motor/netcap/ (nivel %d)' % (
                        rel, node.lineno, node.level))
            elif node.level == 0 and not FACADE_MODULE_RE.match(mod):
                probs.append(_stdlib_problem(mod, rel, node))
            elif node.level not in (0, 1) or not FACADE_MODULE_RE.match(mod):
                probs.append('%s:%d: importación relativa no permitida en la fachada: %s%s' % (
                    rel, node.lineno, '.' * node.level, mod))
            elif not block or not block[0] < node.lineno < block[1]:
                probs.append('%s:%d: importación del paquete fuera del bloque de fachada: %s%s' % (
                    rel, node.lineno, '.' * node.level, mod))
            else:
                for a in node.names:
                    alias = '_m_' + '_'.join(mod.split('.')[1:] + [a.name])
                    if a.asname != alias or not os.path.isfile(
                            os.path.join(MOTOR, *(mod.split('.') + [a.name + '.py']))):
                        probs.append('%s:%d: la fachada solo importa módulos del paquete como %s: %s as %s' % (
                            rel, node.lineno, alias, a.name, a.asname))
    return [p for p in probs if p]


def static_call_problems(source, rel):
    """Llamadas prohibidas (FORBIDDEN_CALLS, os.system y familia) y uso de socket.socket / os.system."""
    probs = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id in FORBIDDEN_CALLS:
                probs.append('%s:%d: llamada prohibida: %s' % (rel, node.lineno, f.id))
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == 'os' and \
                    f.attr in ('system', 'popen', 'spawnl', 'spawnv', 'execv', 'execl', 'startfile'):
                probs.append('%s:%d: llamada prohibida: os.%s' % (rel, node.lineno, f.attr))
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and \
                (node.value.id, node.attr) in {('socket', 'socket'), ('os', 'system')}:
            probs.append('%s:%d: uso prohibido: %s.%s' % (rel, node.lineno, node.value.id, node.attr))
    return probs


class TestStatic(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.files = static_files()

    def test_discovers_facade_and_package(self):
        self.assertIn(FACADE, self.files)
        self.assertIn('netcap/__init__.py', self.files)

    def test_python38_syntax(self):
        for rel, source in self.files.items():
            with self.subTest(archivo=rel):
                ast.parse(source, feature_version=(3, 8))

    def test_imports_are_stdlib_and_not_network(self):
        for rel, source in self.files.items():
            with self.subTest(archivo=rel):
                self.assertEqual(static_import_problems(source, rel), [])

    def test_no_dynamic_code_or_os_system(self):
        for rel, source in self.files.items():
            with self.subTest(archivo=rel):
                self.assertEqual(static_call_problems(source, rel), [])

    def test_static_check_bites(self):
        """El refuerzo muerde: módulos inventados (solo en memoria) con importaciones o llamadas prohibidas."""
        malos_import = [
            ('netcap/inventado.py', 'import socket\n'),
            ('netcap/inventado.py', 'import importlib\n'),
            ('netcap/inventado.py', 'from .. import orquestador\n'),
            ('netcap/parsers/inventado.py', 'from ... import orquestador\n'),
            ('netcap/inventado.py', 'from netcap import util\n'),
            ('netcap/inventado.py', 'from socket import socket\n'),
            (FACADE, 'import importlib\n'),
            (FACADE, 'from .netcap import constantes as _m_constantes\n'),          # fuera del bloque de fachada
            (FACADE, 'from netcap import constantes as _m_constantes\n'),
            (FACADE, '%s\nfrom .orquestador import run as _m_run\n%s\n' % (FACADE_BEGIN, FACADE_END)),
            (FACADE, '%s\nfrom .netcap import constantes\n%s\n' % (FACADE_BEGIN, FACADE_END)),
            (FACADE, '%s\nfrom .netcap import no_existe as _m_no_existe\n%s\n' % (FACADE_BEGIN, FACADE_END)),
            (FACADE, '%s\nfrom ..netcap import constantes as _m_constantes\n%s\n' % (FACADE_BEGIN, FACADE_END)),
            (FACADE, '%s\nfrom .netcap import constantes as _m01\n%s\n' % (FACADE_BEGIN, FACADE_END)),
            (FACADE, '%s\nfrom .netcap.parsers import cisco as _m_cisco\n%s\n' % (FACADE_BEGIN, FACADE_END)),
            (FACADE, '%s\nfrom netcap.parsers import cisco as _m_parsers_hios\n%s\n' % (FACADE_BEGIN, FACADE_END)),
        ]
        for rel, source in malos_import:
            with self.subTest(archivo=rel, texto=source):
                self.assertNotEqual(static_import_problems(source, rel), [])
        for source in ['x = eval("1")\n', 'import os\nos.system("x")\n', 'import socket\ns = socket.socket()\n']:
            with self.subTest(texto=source):
                self.assertNotEqual(static_call_problems(source, 'netcap/inventado.py'), [])
        bueno = 'import re\nimport xml.etree.ElementTree as ET\nfrom ..util import fs_path\nfrom .registro import _p2\n'
        self.assertEqual(static_import_problems(bueno, 'netcap/parsers/inventado.py'), [])
        for linea in ('from .netcap import constantes as _m_constantes',
                      'from netcap.parsers import cisco as _m_parsers_cisco'):
            fachada = 'import sys\n%s\n%s\n%s\n' % (FACADE_BEGIN, linea, FACADE_END)
            self.assertEqual(static_import_problems(fachada, FACADE), [])

    def test_has_version_and_registry(self):
        self.assertTrue(N.__version__)
        self.assertTrue(len(N.PARSER_REGISTRY) > 30)


if __name__ == '__main__':
    unittest.main()
