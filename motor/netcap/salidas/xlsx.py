# -*- coding: utf-8 -*-
"""Libro Excel"""

import collections
import html
import html.parser
import io
import re
import zipfile
import xml.etree.ElementTree as ET
import xml.parsers.expat

from ..constantes import (CONFIDENTIAL, IP_PSEUDONYMIZED, IP_REAL, REPORT_TITLE, SEVERITIES, SEVERITY_LABEL,
                          SHEET_COVER, SHEET_COVERAGE, SHEET_DICTIONARY, SHEET_FINDINGS, SHEET_MISSING,
                          SHEET_OCCURRENCES, SHEET_SUMMARY, __version__)
from ..esquema import TABLE_COLUMNS
from ..util import _cell, program_sha256
from ..redaccion.depuracion import scrub_text
from ..consolidacion import _one_line
from ..comandos_faltantes import export_rows, missing_command_rows
from ..inventario_ip import inventario_linea


# =============================================================================
# v1.2.0: LIBRO EXCEL (sección 5.1). SpreadsheetML con zipfile y XML escrito a mano, sin dependencias.
# =============================================================================

# Diccionario de columnas (C-23): clave técnica (CSV) -> (etiqueta del libro Excel, descripción).
COLUMN_LABELS = {
    'file': ('File', 'Input file'), 'sha256': ('SHA-256', 'SHA-256 of the file'),
    'size_bytes': ('Size (bytes)', 'File size in bytes'), 'encoding': ('Encoding', 'Detected encoding'),
    'line_endings': ('Line endings', 'Line ending type (LF, CRLF, CR)'), 'status': ('Status', 'Status of the file, the command or the entity'),
    'devices': ('Devices', 'Devices found in the file'), 'images_ignored': ('Images ignored', 'Word images that are not processed'),
    'message': ('Message', 'Message or reason'),
    'profile': ('Profile', 'Structure profile of a text file without device prompts (closed list)'),
    'profile_counts': ('Profile counts', 'Structure profile counts: integers and the longest line range'),
    'device_id': ('Device', 'Device identifier'),
    'hostname': ('Name', 'Device hostname'), 'platform': ('Platform', 'Detected platform'),
    'model': ('Model', 'Hardware model'), 'sw_version': ('Version', 'Software version'),
    'lina_version': ('LINA version', 'LINA engine version (FTD)'), 'serials': ('Serials', 'Serial numbers'),
    'uptime': ('Uptime', 'Time since the last boot'), 'last_config_change': ('Last configuration change', 'Date of the last configuration change'),
    'last_reload_reason': ('Last reload reason', 'Reason for the last reload'), 'ha_mode': ('HA mode', 'High availability mode'),
    'management_ip': ('Management IP', 'Management address'), 'manager': ('Manager', 'Central manager (FMC)'),
    'config_complete': ('Complete configuration', 'Whether the captured configuration is complete'), 'source_files': ('Source files', 'Files the data comes from'),
    'hostname_source': ('Hostname source', 'Where the hostname comes from (prompt, config, show version, label or PDF ACP (Name))'),
    'platform_source': ('Platform source', 'content, prompt, signature or PDF ACP; empty if not determined'), 'platform_validated': ('Platform validated', 'Whether the platform was determined with validated evidence'),
    'clock': ('Clock', 'Time shown by the device'), 'clock_offset_s': ('Clock offset (s)', 'Device time in UTC minus the capture time reference (clock_ref), in seconds; empty without a reference with an explicit time zone (never measured against the run time)'),
    'lifecycle': ('Lifecycle', 'End of sale and end of support dates given in config/lifecycle.csv'),
    'unit': ('Unit', 'Physical or logical unit'), 'serial': ('Serial', 'Serial number'), 'ha_role': ('HA role', 'High availability role'),
    'ha_state': ('HA state', 'High availability state'), 'ha_source': ('HA source', 'Where the HA role and state come from'),
    'source_ref': ('Reference', 'Source file and line'), 'name': ('Name', 'Name'), 'descr': ('Description', 'Component description'),
    'pid': ('PID', 'Product identifier'), 'vid': ('VID', 'Hardware version'), 'sn': ('Serial', 'Component serial number'),
    'line_start': ('First line', 'First line of the block'), 'line_end': ('Last line', 'Last line of the block'),
    'command': ('Command', 'Captured or suggested command'), 'parser': ('Parser', 'Function that parsed the command'),
    'records': ('Records', 'Records extracted'), 'validated': ('Validated', 'Parser validated with a real sample (yes/no)'),
    'interface': ('Interface', 'Interface; in ip_inventory, the device interface associated with the address'), 'nameif_or_zone': ('Nameif or zone', 'Logical name of the interface or zone'),
    'domain': ('Domain', 'Security domain (IT, OT, OT-DMZ, MGMT, EXTERNAL, THIRD-PARTY or UNKNOWN). In ip_inventory: domain of the '
               'interface; if it has none, the domain networks_map gives for the IP; UNKNOWN if it cannot be resolved'),
    'domain_source': ('Domain source', 'zones_map, zones_map_vrf, networks_map, heuristic (INFERRED) or empty'),
    'vrf': ('VRF', 'Virtual routing table'), 'ipv4': ('IPv4', 'IPv4 address'), 'prefix_len': ('Prefix length', 'Mask bits'),
    'standby_ip': ('Standby IP', 'Address of the standby unit'), 'secondary_ips': ('Secondary IPs', 'Secondary addresses'),
    'vip': ('VIP', 'Virtual addresses (CARP, HSRP, VRRP)'), 'admin_status': ('Admin status', 'Configured status'),
    'oper_status': ('Oper status', 'Link status'), 'vlan': ('VLAN', 'VLAN identifier'),
    'security_level': ('Security level', 'ASA security level'), 'management_only': ('Management only', 'management-only interface'),
    'description': ('Description', 'Description'), 'rd': ('RD', 'Route distinguisher'), 'interfaces': ('Interfaces', 'Interfaces'),
    'table': ('Table', 'Routing table (global, VRF or static_config); tunneled is the default route that an ASA only uses for traffic '
              'that comes out of its tunnels'),
    'code': ('Code', 'Route code'),
    'protocol': ('Protocol', 'Protocol'), 'prefix': ('Prefix', 'Destination network'), 'next_hop': ('Next hop', 'Next-hop'),
    'ad': ('Distance', 'Administrative distance'), 'metric': ('Metric', 'Metric'), 'age': ('Age', 'Age of the route or of the LSA (LS age, seconds)'),
    'selected': ('Selected', 'Selected route'), 'ecmp_index': ('ECMP index', 'Position among equal-cost routes'),
    'data_source': ('Source', 'Where the data comes from (runtime, config or rancid_header; several are joined with ";")'), 'artifact': ('Artifact', 'Route 0.0.0.0/len of an interface without an address (yes/no)'),
    'neighbor_id': ('Neighbor ID', 'Router-id or name of the neighbor'), 'neighbor_ip': ('Neighbor IP', 'Neighbor address'),
    'local_interface': ('Local interface', 'Local interface'), 'remote_interface': ('Remote interface', 'Neighbor interface'),
    'remote_name': ('Remote name', 'Neighbor name'), 'remote_platform': ('Remote platform', 'Neighbor platform'),
    'remote_version': ('Remote software', 'Version or system description advertised by the neighbor (CDP/LLDP)'),
    'capabilities': ('Capabilities', 'Capabilities advertised by the neighbor (CDP/LLDP)'),
    'native_vlan': ('Native VLAN', 'Native VLAN advertised by the neighbor (CDP) or LLDP VLAN'),
    'duplex': ('Duplex', 'Port duplex (show interfaces status) or advertised by the neighbor (CDP)'),
    'port_status': ('Port status', 'Status as shown by show interfaces status (connected, notconnect, '
                    'disabled, err-disabled...)'),
    'speed': ('Speed', 'Port speed (show interfaces status)'),
    'media_type': ('Media type', 'Port or transceiver type (show interfaces status)'),
    'ip_method': ('IP method', 'Source of the IP (show ip interface brief: NVRAM, manual, DHCP, unset...)'),
    'rom_version': ('ROM / bootloader', 'ROMMON or bootloader version (show version)'),
    'image_file': ('Image', 'Boot image file (show version)'),
    'config_register': ('Configuration register', 'Configuration register (show version)'),
    'license': ('License', 'License package and Smart Licensing status (show version)'),
    'config_filter': ('Configuration filter', 'Exclusion patterns of the filter the configuration was captured with '
                      '(| exclude, | except, | grep -v), separated by ";"; empty if it has no filter'),
    'clock_ref': ('Time reference', 'Source of the UTC time the offset is measured against: file:line of the '
                  'annotation after show clock, of the stamp with a time zone on its line or of the header, or the name '
                  'of the file with a stamp; empty if the capture has no reference'),
    'last_config_saved': ('Last configuration save', 'Date the running configuration was last saved, as the device '
                          'writes it; empty if the capture does not show it'),
    'unsaved_changes': ('Unsaved changes', 'Whether the running configuration changed after it was last saved: yes, no '
                        'or unknown'),
    'in_rate_bps': ('Input rate (bps)', 'Average input rate of the interface, in bits per second (show interfaces); '
                    'unknown if the captures disagree and their times do not tell which one is newer'),
    'out_rate_bps': ('Output rate (bps)', 'Average output rate of the interface, in bits per second (show interfaces); '
                     'unknown if the captures disagree and their times do not tell which one is newer'),
    'rate_interval': ('Rate interval (s)', 'Seconds over which the device averages the input and output rates'),
    'span_kind': ('SPAN kind', 'local, rspan or erspan; empty if the output does not tell'),
    'source_kind': ('Source kind', 'What the source of the session is: interface or vlan; empty if the output does not tell'),
    'vlan_filter': ('VLAN filter', 'VLANs the session is limited to; empty if it has no filter'),
    'state': ('State', 'State'), 'remote_as': ('Remote AS', 'Autonomous system of the neighbor'), 'prefixes_received': ('Prefixes received', 'Prefixes received from the neighbor'),
    'established': ('Established', 'Adjacency established'), 'drops': ('Connections dropped', 'BGP connections dropped'),
    'last_reset': ('Last reset', 'Last reset of the BGP session'), 'notification': ('Notification', 'Notification Error Message of the last reset'),
    'acl': ('ACL', 'Access control list'), 'line': ('Line', 'Line number'), 'row_type': ('Row type', 'ace, remark or object_group_parent'),
    'rule_id': ('Rule ID', 'Rule identifier'), 'rule_name': ('Rule name', 'Rule name'), 'action': ('Action', 'Action'),
    'src_if': ('Source interface', 'Source interface'), 'src': ('Source', 'Source'), 'src_port': ('Source port', 'Source port'),
    'dst_if': ('Destination interface', 'Destination interface'), 'dst': ('Destination', 'Destination'), 'dst_port': ('Destination port', 'Destination port'),
    'hitcnt': ('Hits', 'Hit counter'), 'inactive': ('Inactive', 'Inactive entry'), 'applied_as': ('Applied as', 'Where the ACL is applied'),
    'policy': ('Policy', 'Policy'), 'section': ('Section', 'Section'), 'order': ('Order', 'Evaluation order'), 'category': ('Category', 'Category of the rule; in changes, category of the change (devices, routes, neighbors, findings)'),
    'src_zones': ('Source zones', 'Source zones'), 'dst_zones': ('Destination zones', 'Destination zones'),
    'src_domains': ('Source domains', 'Source domains'), 'dst_domains': ('Destination domains', 'Destination domains'),
    'src_networks': ('Source networks', 'Source networks'), 'dst_networks': ('Destination networks', 'Destination networks'),
    'dst_ports': ('Destination ports', 'Destination ports'), 'log_dc': ('DC logging', 'Logging to the Defense Center'),
    'log_begin': ('Log at beginning', 'Logging at the beginning of the connection'), 'log_end': ('Log at end', 'Logging at the end of the connection'),
    'ips_policy': ('IPS policy', 'Intrusion policy'), 'hits_acl': ('ACL hits', 'Hits in the ACL'), 'hits_policy': ('Policy hits', 'Hits in the policy'),
    'shadowed_by': ('Shadowed by', 'Earlier rules that cover it'), 'type': ('Type', 'Type; in ip_inventory, host (one address) or network (network address and length)'), 'real_if': ('Real interface', 'Real interface (NAT)'),
    'mapped_if': ('Mapped interface', 'Mapped interface (NAT)'), 'original': ('Original', 'Original address'), 'translated': ('Translated', 'Translated address'),
    'translate_hits': ('Translate hits', 'Translation hits'), 'untranslate_hits': ('Untranslate hits', 'Untranslation hits'),
    'real_domain': ('Real domain', 'Domain of the real address'), 'kind': ('Kind', 'Object class or type'), 'members': ('Members', 'Members'),
    'item': ('Item', 'Management plane item'), 'value_sanitized': ('Value (redacted)', 'Value without secrets'),
    'evaluated': ('Evaluated', 'Whether it was evaluated'), 'evidence': ('Evidence', 'File and line of the evidence'), 'ports': ('Ports', 'Ports'),
    'port_channel': ('Port-channel', 'Link aggregate'), 'ip': ('IP', 'IP address'), 'mac': ('MAC', 'MAC address'),
    'vendor': ('Vendor', 'Vendor of the network card, by MAC prefix (config/manuf.txt); not always the vendor of the device. Empty without that file and for multicast or locally administered addresses'),
    'port': ('Port', 'Port'),
    # 1.8.0 (R-07): tunnels
    'mode': ('Mode', 'Tunnel encapsulation; unknown if the capture does not show it'),
    'source_ip': ('Source address', 'Address of the source interface of the tunnel'),
    'tunnel_vrf': ('Tunnel VRF', 'VRF that carries the encapsulated traffic; empty if it is the global table'),
    'overlay_vrf': ('Overlay VRF', 'VRF of the traffic inside the tunnel; empty if it is the global table'),
    'protected': ('Protected', 'Whether this device encrypts the tunnel: yes, no or unknown'),
    'protection': ('Protection', 'What encrypts the tunnel or, if unknown, what prevents telling; never a key'),
    'overlay_domains': ('Overlay domains', 'Domains of the traffic inside the tunnel: its interface and the routes through it'),
    'underlay_domains': ('Underlay domains', 'Domains that carry the tunnel: its source interface and its destination'),
    'session': ('Session', 'SPAN session'), 'source': ('Source', 'Source'), 'direction': ('Direction', 'Traffic direction'), 'destination': ('Destination', 'Destination'),
    'peer': ('Peer', 'VPN peer'), 'local_address': ('Local address', 'Local address'), 'remote_networks': ('Remote networks', 'Remote networks'),
    'server': ('Server', 'NTP server'), 'reference': ('NTP reference', 'Reference of the NTP server'), 'stratum': ('Stratum', 'NTP stratum'),
    'reach': ('Reach', 'NTP reach register'), 'synced': ('Synchronized', 'Whether the device is synchronized'), 'area': ('Area', 'OSPF area'),
    'lsa_id': ('LSA ID', 'Link State ID'), 'adv_router': ('Advertising router', 'Advertising Router'), 'link_type': ('Link type', 'OSPF link type'),
    'link_id': ('Link ID', 'Link ID'), 'link_data': ('Link data', 'Link Data'), 'metric_type': ('Metric type', 'E1 or E2'),
    'forward_address': ('Forward address', 'Forwarding address'), 'tag': ('Tag', 'Route tag'),
    'tag_decoded': ('Decoded tag', 'Decoded route tag ("BGP AS n" if it is the automatic BGP tag)'),
    'process': ('Process', 'OSPF process of the LSDB'), 'seq': ('Sequence', 'LSA sequence number (hexadecimal)'),
    'time': ('Time', 'Event time'),
    'from_state': ('Previous state', 'Previous state'), 'to_state': ('New state', 'New state'), 'reason': ('Reason', 'Reason'),
    'networks': ('Networks', 'Networks'), 'subnets': ('Subnets', 'Subnets'), 'replicates': ('Replicates', 'Replicates'), 'overhead': ('Overhead', 'Overhead (bytes)'),
    'memory_bytes': ('Memory (bytes)', 'Memory used'), 'routes_csv': ('Routes in the table', 'Routes from the same source in the Routes sheet'),
    'matches': ('Matches', 'Whether the summary matches the routing table'), 'in_use': ('In use', 'Translations in use'), 'most_used': ('Most used', 'Peak number of translations in use'),
    'query': ('Query', 'Queried address or prefix'), 'result': ('Result', 'Result of the query'),
    'temperature_c': ('Temperature (°C)', 'Transceiver temperature'), 'voltage_v': ('Voltage (V)', 'Voltage'), 'current_ma': ('Current (mA)', 'Current'),
    'tx_dbm': ('Tx (dBm)', 'Transmitted power'), 'rx_dbm': ('Rx (dBm)', 'Received power'), 'alarms': ('Alarms', 'Transceiver alarms'),
    'align_err': ('Alignment errors', 'Align-Err'), 'fcs_err': ('FCS errors', 'FCS-Err'), 'xmit_err': ('Transmit errors', 'Xmit-Err'),
    'rcv_err': ('Receive errors', 'Rcv-Err'), 'undersize': ('Undersize frames', 'UnderSize'), 'out_discards': ('Output discards', 'OutDiscards'),
    'single_col': ('Single collisions', 'Single-Col'), 'multi_col': ('Multiple collisions', 'Multi-Col'), 'late_col': ('Late collisions', 'Late-Col'),
    'excess_col': ('Excessive collisions', 'Excess-Col'), 'carri_sen': ('Carrier sense lost', 'Carri-Sen'), 'runts': ('Runts', 'Runt frames'),
    'giants': ('Giants', 'Giant frames'), 'root_priority': ('Root priority', 'Root bridge priority'), 'root_address': ('Root MAC', 'Root bridge address'),
    'root_cost': ('Root cost', 'Cost to the root'), 'root_port': ('Root port', 'Port towards the root'), 'bridge_priority': ('Bridge priority', 'Local priority'),
    'bridge_address': ('Bridge MAC', 'Local bridge address'), 'is_root': ('Is root', 'Whether the device is the root'),
    'role': ('Role', 'In stp: role of the port. In ip_inventory: role of the address: interface, secondary, standby, vip, '
             'connected_network, management, arp, neighbor, next_hop, routed_network, vpn_peer, vpn_local, '
             'vpn_remote_network, ntp, management_service, nat_original, nat_translated, object, acp_object, '
             'flow_source or flow_destination'),
    'cost': ('Cost', 'Cost'), 'prio_nbr': ('Priority.Number', 'Port priority and number'), 'enabled': ('Enabled', 'Whether it is enabled'),
    'address': ('Address', 'Address'), 'area_type': ('Area type', 'Stub, NSSA or normal'), 'network_type': ('Network type', 'OSPF network type'),
    'ospf_state': ('OSPF state', 'State of the OSPF interface'), 'passive': ('Passive', 'Passive interface'), 'neighbors': ('Neighbors', 'Neighbors'),
    'adjacent': ('Adjacent', 'Adjacent neighbors'), 'router_id': ('Router-id', 'Router identifier'), 'auth': ('Authentication', 'Authentication'),
    'route_type': ('Route type', 'Intra or inter area'), 'via': ('Via', 'Next hop'), 'mask_len': ('Mask length', 'Mask bits'),
    'attached_routers': ('Attached routers', 'Routers on the transit network'), 'locprf': ('Local pref.', 'Local preference'), 'weight': ('Weight', 'BGP weight'),
    'as_path': ('AS path', 'AS path'), 'origin': ('BGP origin', 'i, e or ?'), 'best': ('Best', 'Best route'), 'neighbor': ('Neighbor', 'Neighbor'),
    'total': ('Total', 'Total value'), 'rate': ('Rate (/s)', 'Rate per second'), 'ipv6': ('IPv6', 'Value for IPv6'), 'areas': ('Areas', 'OSPF areas'),
    'abr': ('ABR', 'Area border router'), 'asbr': ('ASBR', 'Autonomous system boundary router'), 'links': ('Links', 'Links in the LSDB'),
    'externals': ('Externals', 'External LSAs advertised'), 'external_tags': ('External tags', 'Tags of the externals (BGP AS n)'),
    'seen_by': ('Seen by', 'Devices whose LSDB shows it'), 'stub_areas': ('Stub areas', 'Stub areas of the router'),
    'change': ('Change', 'added, removed or modified'), 'before': ('Before', 'Previous value'), 'after': ('After', 'New value'),
    'device': ('Device', 'Device (FMC)'), 'src_zone': ('Source zone', 'Source zone'), 'dst_zone': ('Destination zone', 'Destination zone'),
    'src_domain': ('Source domain', 'Source domain'), 'dst_domain': ('Destination domain', 'Destination domain'), 'src_ip': ('Source IP', 'Source IP'),
    'dst_ip': ('Destination IP', 'Destination IP'), 'app': ('Application', 'Application'), 'rule': ('Rule', 'Rule'), 'connections': ('Connections', 'Connections'),
    'initiator_bytes': ('Initiator bytes', 'Bytes sent by the initiator'), 'responder_bytes': ('Responder bytes', 'Bytes sent by the responder'),
    'first_seen': ('First seen', 'First connection'), 'last_seen': ('Last seen', 'Last connection'), 'level': ('Level', 'zone or domain'),
    'basis': ('Basis', 'policy or observed'), 'rules': ('Rules', 'Rules'), 'services': ('Services', 'Services'), 'hits_or_connections': ('Hits or connections', 'Hits or connections'),
    'a_device': ('Device A', 'End A'), 'a_interface': ('Interface A', 'Interface of end A'), 'b_device': ('Device B', 'End B'),
    'b_interface': ('Interface B', 'Interface of end B'), 'resolved': ('Resolved', 'Whether end B is a captured device'),
    'finding_id': ('ID', 'Finding identifier'), 'check': ('Check', 'Check code'), 'severity': ('Severity', 'critical, high, medium, low or informational'),
    'object': ('Object', 'Affected object; in changes, the object that changed'), 'evidence_ref': ('Evidence', 'File and line of the evidence'), 'recommendation_category': ('Recommendation', 'Recommendation category'),
    'domain_note': ('Domain note', 'Note about domains or assumptions'), 'confidence': ('Confidence', 'confirmed by output, confirmed by config, inferred or inconclusive'),
    'occurrences': ('Occurrences', 'Grouped occurrences'), 'item_id': ('Occurrence ID', 'Occurrence identifier'),
    'classification': ('Classification', 'secret, candidate, file_reference, fixed_value, public_block or unlisted_section'), 'host': ('Host', 'Inventory device'),
    'comment': ('Comment', 'Inventory comment'), 'format': ('Format', 'rancid2 or rancid3'), 'captured': ('Captured', 'Whether there is a capture of the device'),
    'cross_check': ('Cross-check', 'captured, not_captured or outside_inventory'), 'condition': ('Condition', 'Evaluated condition; in missing_commands, condition for requesting the command'),
    # 1.5.0: inventario_ip (type, role, interface y domain, arriba: la descripción dice qué son en cada tabla)
    'network': ('Network', 'For a host: the connected network of the same device that contains it; for a network: its own CIDR'),
    'detail': ('Detail', 'Context: protocol and neighbor, object, NAT section and line, management item or '
                'aggregated connections ("N connections in M flows")'),
    'source_table': ('Source table', 'Table the address was taken from'),
}


def column_label(key):
    return COLUMN_LABELS.get(key, (key, ''))[0]


XLSX_MAX_ROWS = 1048575          # filas de datos por hoja (más el encabezado = límite de Excel)
XLSX_MAX_CELL = 32767            # 1.8.0 (D-149): letras por celda; con más, Excel pide reparar el libro y vacía la celda
XLSX_CUT = ' … [cut: %d characters; see the CSV]'
XLSX_CUT_BACK = 1000             # hasta dónde se retrocede para no partir un elemento
XLSX_WIDTH_SAMPLE = 2000         # filas que se miden para calcular anchos
XLSX_WRAP_COLS = ('description', 'members', 'reason', 'value_sanitized', 'evidence_ref', 'evidence', 'message',
                  'domain_note', 'rules', 'services', 'src_networks', 'dst_networks', 'dst_ports', 'ports',
                  'interfaces', 'condition', 'attached_routers', 'remote_networks', 'shadowed_by', 'source_files',
                  'source_ref', 'spec', 'comment', 'detail')
_XML_BAD = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]')
_NUM_RE = re.compile(r'^-?(?:0|[1-9]\d{0,13})(?:\.\d{1,8})?$')
_INT_RE = re.compile(r'^-?(?:0|[1-9]\d{0,14})$')
# Columnas con decimales que son medidas (no identificadores como versiones o prioridad.número)
XLSX_FLOAT_COLS = ('temperature_c', 'voltage_v', 'current_ma', 'tx_dbm', 'rx_dbm', 'rate', 'total', 'ipv6', 'metric',
                   'cost', 'initiator_bytes', 'responder_bytes', 'memory_bytes', 'clock_offset_s')

# (nombre de hoja, tabla) en orden de lectura; las tablas sin hoja propia van al final.
XLSX_SHEETS = [
    (SHEET_FINDINGS, 'findings'), (SHEET_OCCURRENCES, 'finding_items'), ('Devices', 'devices'),
    (SHEET_COVERAGE, 'checks_coverage'), ('Commands', 'commands'), ('Redactions', 'redactions'),
    ('Units', 'units'), ('Inventory', 'inventory_components'), ('Interfaces', 'interfaces'),
    ('IP inventory', 'ip_inventory'), ('VRF', 'vrfs'), ('Routes', 'routes'), ('Route lookups', 'route_lookups'), ('Route summary', 'route_summary'),
    ('Neighbors', 'neighbors'), ('ACL', 'acl_entries'), ('Policies', 'policy_rules'), ('NAT', 'nat_rules'),
    ('NAT statistics', 'nat_stats'), ('Objects', 'objects'), ('VPN', 'vpn_peers'), ('Tunnels', 'tunnels'), ('VLAN', 'vlans'),
    ('Port-channels', 'port_channels'), ('STP', 'stp'), ('Transceivers', 'transceivers'),
    ('Interface errors', 'interface_errors'), ('ARP', 'arp'), ('MAC', 'mac_table'), ('SPAN', 'span_sessions'),
    ('NTP', 'ntp_associations'), ('Management plane', 'mgmt_plane'), ('OSPF interfaces', 'ospf_interfaces'),
    ('OSPF ABR-ASBR', 'ospf_border_routers'), ('LSDB router', 'ospf_lsdb_router'), ('LSDB network', 'ospf_lsdb_network'),
    ('LSDB summary', 'ospf_lsdb_summary'), ('LSDB external', 'ospf_lsdb_external'), ('BGP RIB', 'bgp_rib'),
    ('BGP advertised', 'bgp_advertised'), ('Failover', 'failover_events'), ('pf states', 'pf_state_stats'),
    ('OSPF routers', 'ospf_routers'),
    ('Flows', 'flows'), ('Segmentation', 'segmentation_matrix'), ('Topology', 'topology_edges'),
    ('RANCID inventory', 'rancid_inventory'), ('Files', 'files'), ('Changes', 'changes'),
]
# 1.6.1 (EN-F2): hoja de cada tabla; los vínculos internos ('Hoja'!A1) usan estos nombres
SHEET_OF = dict((t, n) for n, t in XLSX_SHEETS)
DICTIONARY_HEADERS = ['Technical key (CSV)', 'Label', 'Description', 'Tables (CSV)']


_XML_NEEDS = re.compile('[&<>"\'\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]')


def _x(s):
    """Texto seguro para un atributo XML (sin caracteres de control no válidos)."""
    return html.escape(_XML_BAD.sub('', s), quote=True)


def _xt(s):
    """Texto seguro para un nodo de texto XML (camino rápido para celdas)."""
    if not s.isprintable():
        s = _XML_BAD.sub('', s)
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _fit_cell(text):
    """El mismo texto si cabe en una celda; si no, lo que cabe y XLSX_CUT con las letras que faltan (D-149).

    Excel cuenta unidades UTF-16. El corte cae entre dos elementos de la lista: media dirección parecería otra."""
    if len(text) * 2 <= XLSX_MAX_CELL:
        return text
    units = text.encode('utf-16-le', 'surrogatepass')
    if len(units) <= XLSX_MAX_CELL * 2:
        return text
    room = XLSX_MAX_CELL - len(XLSX_CUT % len(text))
    kept = units[:room * 2].decode('utf-16-le', 'ignore')
    for sep in ';, ':
        k = text.rfind(sep, len(kept) - XLSX_CUT_BACK, len(kept) + 1)
        if k > 0:
            kept = text[:k]
            break
    return kept + XLSX_CUT % (len(text) - len(kept))


def _col_letter(i):
    s = ''
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


class XlsxStyles(object):
    """Índices de estilo (cellXfs) del libro."""
    DEFAULT, HEADER, CELL, CELL_ALT, WRAP, WRAP_ALT, SEV_ALTA, SEV_MEDIA, SEV_BAJA, SEV_CRITICA, LINK, LINK_ALT, \
        TITLE, LABEL = range(14)

    XML = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
           '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
           '<fonts count="6">'
           '<font><sz val="10"/><color rgb="FF2B2F33"/><name val="Segoe UI"/><family val="2"/></font>'
           '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Segoe UI"/><family val="2"/></font>'
           '<font><sz val="10"/><color rgb="FFFFFFFF"/><name val="Segoe UI"/><family val="2"/></font>'
           '<font><u/><sz val="10"/><color rgb="FFC8501A"/><name val="Segoe UI"/><family val="2"/></font>'
           '<font><b/><sz val="16"/><color rgb="FF2B2F33"/><name val="Segoe UI"/><family val="2"/></font>'
           '<font><b/><sz val="10"/><color rgb="FF4D5359"/><name val="Segoe UI"/><family val="2"/></font>'
           '</fonts>'
           '<fills count="7">'
           '<fill><patternFill patternType="none"/></fill>'
           '<fill><patternFill patternType="gray125"/></fill>'
           '<fill><patternFill patternType="solid"><fgColor rgb="FF4D5359"/><bgColor indexed="64"/></patternFill></fill>'
           '<fill><patternFill patternType="solid"><fgColor rgb="FFF3F4F5"/><bgColor indexed="64"/></patternFill></fill>'
           '<fill><patternFill patternType="solid"><fgColor rgb="FFC8501A"/><bgColor indexed="64"/></patternFill></fill>'
           '<fill><patternFill patternType="solid"><fgColor rgb="FFF6D2BF"/><bgColor indexed="64"/></patternFill></fill>'
           '<fill><patternFill patternType="solid"><fgColor rgb="FF8F2C0B"/><bgColor indexed="64"/></patternFill></fill>'
           '</fills>'
           '<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>'
           '<border><left style="thin"><color rgb="FFD9DCDF"/></left><right style="thin"><color rgb="FFD9DCDF"/></right>'
           '<top style="thin"><color rgb="FFD9DCDF"/></top><bottom style="thin"><color rgb="FFD9DCDF"/></bottom>'
           '<diagonal/></border></borders>'
           '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
           '<cellXfs count="14">'
           '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
           '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" '
           'applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>'
           '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">'
           '<alignment vertical="top"/></xf>'
           '<xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFill="1" applyBorder="1" '
           'applyAlignment="1"><alignment vertical="top"/></xf>'
           '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">'
           '<alignment vertical="top" wrapText="1"/></xf>'
           '<xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFill="1" applyBorder="1" '
           'applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
           '<xf numFmtId="0" fontId="2" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" '
           'applyAlignment="1"><alignment vertical="top"/></xf>'
           '<xf numFmtId="0" fontId="0" fillId="5" borderId="1" xfId="0" applyFill="1" applyBorder="1" '
           'applyAlignment="1"><alignment vertical="top"/></xf>'
           '<xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFill="1" applyBorder="1" '
           'applyAlignment="1"><alignment vertical="top"/></xf>'
           '<xf numFmtId="0" fontId="1" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" '
           'applyAlignment="1"><alignment vertical="top"/></xf>'
           '<xf numFmtId="0" fontId="3" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" '
           'applyAlignment="1"><alignment vertical="top"/></xf>'
           '<xf numFmtId="0" fontId="3" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" '
           'applyAlignment="1"><alignment vertical="top"/></xf>'
           '<xf numFmtId="0" fontId="4" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
           '<xf numFmtId="0" fontId="5" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
           '</cellXfs>'
           '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
           '</styleSheet>')


SEV_STYLE = {'high': XlsxStyles.SEV_ALTA, 'medium': XlsxStyles.SEV_MEDIA, 'low': XlsxStyles.SEV_BAJA,
             'critical': XlsxStyles.SEV_CRITICA}


def _xlsx_value(v, allow_float=False):
    """(tipo, texto): 'n' para números (int/float, texto entero o decimal en columnas de medida), 's' para texto."""
    t = type(v)
    if t is str:
        if not v:
            return 's', ''
        if '\n' in v or '\r' in v:
            v = _one_line(v)
        c = v[0]
        if (c.isdigit() or c == '-') and len(v) < 16 and (_INT_RE.match(v) or (allow_float and _NUM_RE.match(v))):
            return 'n', v
        return 's', v
    if t is bool:
        return 's', 'yes' if v else 'no'
    if t is int:
        return 'n', str(v)
    if t is float:
        return 'n', repr(v)
    if v is None:
        return 's', ''
    text = _one_line(_cell(v))
    if text and _NUM_RE.match(text) and len(text) < 16:
        return 'n', text
    return 's', text


class XlsxWriter(object):
    """Escribe el libro hoja por hoja dentro de un ZipFile (en flujo: no arma el XML completo en memoria)."""

    def __init__(self, pseudo=None, scrub=None, scrub_cell=None):
        self.buf = io.BytesIO()
        self.zf = zipfile.ZipFile(self.buf, 'w', zipfile.ZIP_DEFLATED, compresslevel=1)
        self.sheets = []      # (nombre, id, filas_de_datos, columnas, autofiltro)
        self.pseudo = pseudo
        self.scrub = scrub    # callable(xml) -> xml con los valores secretos conocidos redactados (segunda barrera)
        # 1.3.0: callable(texto) -> texto redactado, por celda y ANTES del seudónimo: si el seudónimo se aplica
        # primero, un secreto que contiene una IPv4 deja de coincidir y queda visible el resto del valor.
        self.scrub_cell = scrub_cell
        self.cut = collections.Counter()   # 1.8.0 (D-149): hoja -> celdas cortadas

    def _sx(self, s):
        return self.scrub(s) if self.scrub is not None else s

    def _member(self, name, data):
        zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o644 << 16
        if isinstance(data, str):
            data = self._sx(data).encode('utf-8')
        self.zf.writestr(zi, data)

    def _text(self, v):
        if self.scrub_cell is not None and v:
            v = self.scrub_cell(v)
        if self.pseudo is not None and v:
            v = self.pseudo.apply(v)
        return _fit_cell(v) if v else v

    def sheet(self, name, columns, rows, links=None, title_rows=None, headers=None, no_wrap=()):
        """Hoja con encabezado, filas alternas, autofiltro y primera fila inmovilizada.

        links: {(índice_fila, columna): 'Hoja'!A1}. title_rows: filas de portada (sin encabezado ni filtro).
        no_wrap: columnas de XLSX_WRAP_COLS que en esta hoja van sin ajuste de línea.
        """
        idx = len(self.sheets) + 1
        path = 'xl/worksheets/sheet%d.xml' % idx
        links = links or {}
        if title_rows is not None:
            out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="http://schemas.openxml'
                   'formats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/'
                   '2006/relationships"><sheetViews><sheetView workbookViewId="0" showGridLines="0"/></sheetViews>'
                   '<cols><col min="1" max="1" width="34" customWidth="1"/><col min="2" max="2" width="90" '
                   'customWidth="1"/></cols><sheetData>']
            for i, (a, b, style) in enumerate(title_rows, 1):
                cells = ''
                if a != '':
                    cells += '<c r="A%d" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (
                        i, style if style is not None else XlsxStyles.LABEL, _x(self._text(a)))
                if isinstance(b, (int, float)) and not isinstance(b, bool):
                    cells += '<c r="B%d" s="%d"><v>%s</v></c>' % (i, XlsxStyles.DEFAULT, b)
                elif b != '':
                    cells += '<c r="B%d" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (
                        i, XlsxStyles.DEFAULT, _x(self._text(b)))
                out.append('<row r="%d">%s</row>' % (i, cells))
            out.append('</sheetData><pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" '
                       'footer="0.3"/></worksheet>')
            self._member(path, ''.join(out))
            self.sheets.append((name, idx, len(title_rows), 2, False))
            return
        rows = list(rows) if not isinstance(rows, list) else rows
        widths = [min(max(len(h) + 2, 8), 60) for h in (headers or [column_label(c) for c in columns])]
        for r in rows[:XLSX_WIDTH_SAMPLE]:
            for j, c in enumerate(columns):
                v = r.get(c) if hasattr(r, 'get') else None
                n = len(_cell(v)) if v not in (None, '') else 0
                if n + 2 > widths[j]:
                    widths[j] = min(n + 2, 60)
        last_col = _col_letter(len(columns) - 1)
        nrows = len(rows) + 1
        zi = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o644 << 16
        with self.zf.open(zi, 'w') as fh:
            def w(s):
                fh.write(self._sx(s).encode('utf-8'))
            w('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="http://schemas.openxml'
              'formats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/'
              'relationships">')
            w('<dimension ref="A1:%s%d"/>' % (last_col, nrows))
            w('<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" '
              'state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews>')
            w('<sheetFormatPr defaultRowHeight="15"/><cols>')
            for j, wd in enumerate(widths, 1):
                w('<col min="%d" max="%d" width="%d" customWidth="1"/>' % (j, j, wd))
            w('</cols><sheetData>')
            heads = headers or [column_label(c) for c in columns]
            w('<row r="1">' + ''.join('<c r="%s1" s="%d" t="inlineStr"><is><t>%s</t></is></c>'
                                      % (_col_letter(j), XlsxStyles.HEADER, _x(h)) for j, h in enumerate(heads))
              + '</row>\n')
            sev_col = columns.index('severity') if 'severity' in columns else -1
            letters = [_col_letter(j) for j in range(len(columns))]
            base = [((XlsxStyles.WRAP, XlsxStyles.WRAP_ALT) if c in XLSX_WRAP_COLS and c not in no_wrap else
                     (XlsxStyles.CELL, XlsxStyles.CELL_ALT)) for c in columns]
            pseudo = self.pseudo
            scrub_cell = self.scrub_cell
            batch = []
            cols = list(enumerate(columns))
            floats = [c in XLSX_FLOAT_COLS for c in columns]
            for i, r in enumerate(rows):
                alt = i & 1
                rn = i + 2
                cells = []
                get = r.get
                for j, c in cols:
                    kind, text = _xlsx_value(get(c), floats[j])
                    if text == '':
                        cells.append('<c r="%s%d" s="%d"/>' % (letters[j], rn, base[j][alt]))
                        continue
                    if j == sev_col and text in SEV_STYLE:
                        style = SEV_STYLE[text]
                    elif links and (i, c) in links:
                        style = XlsxStyles.LINK_ALT if alt else XlsxStyles.LINK
                    else:
                        style = base[j][alt]
                    if kind == 'n':
                        cells.append('<c r="%s%d" s="%d"><v>%s</v></c>' % (letters[j], rn, style, text))
                    else:
                        if scrub_cell is not None:
                            text = scrub_cell(text)
                        if pseudo is not None:
                            text = pseudo.apply(text)
                        fits = _fit_cell(text)   # al final: ni un secreto ni una IP quedan a medias
                        if fits is not text:
                            self.cut[name] += 1
                            text = fits
                        cells.append('<c r="%s%d" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>'
                                     % (letters[j], rn, style, _xt(text)))
                batch.append('<row r="%d">%s</row>\n' % (rn, ''.join(cells)))
                if len(batch) >= 500:
                    w(''.join(batch))
                    batch = []
            if batch:
                w(''.join(batch))
            w('</sheetData>')
            w('<autoFilter ref="A1:%s%d"/>' % (last_col, nrows))
            if links:
                w('<hyperlinks>')
                for (ri, c), loc in sorted(links.items()):
                    w('<hyperlink ref="%s%d" location="%s" display="%s"/>'
                      % (_col_letter(columns.index(c)), ri + 2, _x(loc), _x(self._text(_cell(rows[ri].get(c))))))
                w('</hyperlinks>')
            w('<pageMargins left="0.5" right="0.5" top="0.6" bottom="0.6" header="0.3" footer="0.3"/>'
              '<pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/></worksheet>')
        self.sheets.append((name, idx, len(rows), len(columns), True))

    def close(self, title, created_iso):
        sheets_xml = ''.join('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (_x(n), i, i)
                             for n, i, _r, _c, _f in self.sheets)
        names = ''.join('<definedName name="_xlnm._FilterDatabase" localSheetId="%d" hidden="1">\'%s\'!$A$1:$%s$%d'
                        '</definedName>' % (i - 1, _x(n.replace("'", "''")), _col_letter(c - 1), r + 1)
                        for n, i, r, c, f in self.sheets if f)
        self._member('xl/workbook.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook xmlns="'
                     'http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxml'
                     'formats.org/officeDocument/2006/relationships"><bookViews><workbookView/></bookViews><sheets>'
                     '%s</sheets>%s</workbook>' % (sheets_xml, '<definedNames>%s</definedNames>' % names if names
                                                   else ''))
        rels = ''.join('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                       'relationships/worksheet" Target="worksheets/sheet%d.xml"/>' % (i, i)
                       for _n, i, _r, _c, _f in self.sheets)
        n = len(self.sheets)
        rels += '<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/' \
                'styles" Target="styles.xml"/>' % (n + 1)
        self._member('xl/_rels/workbook.xml.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                     '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">%s'
                     '</Relationships>' % rels)
        self._member('xl/styles.xml', XlsxStyles.XML)
        overrides = ''.join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxml'
                            'formats-officedocument.spreadsheetml.worksheet+xml"/>' % i
                            for _n, i, _r, _c, _f in self.sheets)
        self._member('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns='
                     '"http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" '
                     'ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" '
                     'ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/'
                     'vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>%s<Override PartName="/xl/'
                     'styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                     '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.'
                     'core-properties+xml"/><Override PartName="/docProps/app.xml" ContentType="application/vnd.'
                     'openxmlformats-officedocument.extended-properties+xml"/></Types>' % overrides)
        self._member('_rels/.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="'
                     'http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="'
                     'http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/'
                     'workbook.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/'
                     'relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" '
                     'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" '
                     'Target="docProps/app.xml"/></Relationships>')
        self._member('docProps/core.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<cp:coreProperties '
                     'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="'
                     'http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://'
                     'www.w3.org/2001/XMLSchema-instance"><dc:title>%s</dc:title><dc:creator>netcap_parser</dc:creator>'
                     '<cp:lastModifiedBy>netcap_parser</cp:lastModifiedBy><dcterms:created xsi:type="dcterms:W3CDTF">'
                     '%s</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">%s</dcterms:modified>'
                     '</cp:coreProperties>' % (_x(title), created_iso, created_iso))
        titles = ''.join('<vt:lpstr>%s</vt:lpstr>' % _x(n) for n, _i, _r, _c, _f in self.sheets)
        self._member('docProps/app.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Properties xmlns="'
                     'http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://'
                     'schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><Application>netcap_parser'
                     '</Application><HeadingPairs><vt:vector size="2" baseType="variant"><vt:variant><vt:lpstr>Worksheets'
                     '</vt:lpstr></vt:variant><vt:variant><vt:i4>%d</vt:i4></vt:variant></vt:vector></HeadingPairs>'
                     '<TitlesOfParts><vt:vector size="%d" baseType="lpstr">%s</vt:vector></TitlesOfParts></Properties>'
                     % (n, n, titles))
        self.zf.close()
        return self.buf.getvalue()


def _script_sha256():
    try:
        return program_sha256()
    except (OSError, NameError):
        return ''


def build_xlsx(run, tables, devices, pseudo, scrub=None):
    """Libro netcap_<fecha>.xlsx: portada, resumen y una hoja por tabla (las grandes se dividen)."""
    opts = run.opts
    xw = XlsxWriter(pseudo, scrub=scrub, scrub_cell=lambda t: scrub_text(run, t, False))
    title = REPORT_TITLE
    sev = collections.Counter(f['severity'] for f in tables['findings'])
    cmds = collections.Counter(c['status'] for c in tables['commands'])
    portada = [(title, '', XlsxStyles.TITLE), ('', '', None),
               ('Client / organization', opts.org_label or '(not set)', None),
               ('Project', opts.project_label or '(not set)', None),
               ('Run date (UTC)', run.started_iso, None),
               ('Generated by', 'netcap_parser %s' % __version__, None),
               ('Script SHA-256', _script_sha256(), None),
               ('Classification', CONFIDENTIAL, None),
               ('IP addresses', IP_PSEUDONYMIZED if pseudo is not None else IP_REAL, None),
               ('', '', None),
               ('Contents', 'Summary, findings (grouped and occurrences), devices, coverage, missing commands, '
                'redactions (without values) and one sheet per table.', None)]
    xw.sheet(SHEET_COVER, [], [], title_rows=portada)
    resumen = [(SHEET_SUMMARY, '', XlsxStyles.TITLE), ('', '', None),
               ('Devices', len(tables['devices']), None),
               ('Input files', len(tables['files']), None)]
    for s in SEVERITIES:
        resumen.append(('Findings %s' % SEVERITY_LABEL[s].lower(), sev.get(s, 0), None))
    resumen.append(('Occurrences (sheet %s = finding_items.csv)' % SHEET_OF['finding_items'],
                    len(tables['finding_items']), None))
    resumen.append(('IP inventory (sheet %s)' % SHEET_OF['ip_inventory'],
                    inventario_linea(tables).split(': ', 1)[1], None))
    resumen.append(('', '', None))
    for k in sorted(cmds):
        resumen.append(('Commands %s' % k, cmds[k], None))
    xw.sheet(SHEET_SUMMARY, [], [], title_rows=resumen)
    # Vínculos: hallazgo -> equipo; equipo -> su primera fila de comandos (evidencia)
    dev_row = dict((r['device_id'], i) for i, r in enumerate(tables['devices']))
    cmd_row = {}
    for i, r in enumerate(tables['commands']):
        cmd_row.setdefault(r['device_id'], i)
    names = dict(XLSX_SHEETS)
    for sheet_name, table in XLSX_SHEETS:
        if table not in tables:
            continue
        cols = TABLE_COLUMNS.get(table) or (list(tables[table][0].keys()) if tables[table] else [])
        if not cols:
            continue
        rows = tables[table]
        links = {}
        if table in ('findings', 'finding_items'):
            for i, r in enumerate(rows[:XLSX_MAX_ROWS]):
                if r['device_id'] in dev_row:
                    links[(i, 'device_id')] = "'%s'!A%d" % (SHEET_OF['devices'], dev_row[r['device_id']] + 2)
        elif table == 'devices':
            for i, r in enumerate(rows):
                if r['device_id'] in cmd_row:
                    links[(i, 'device_id')] = "'%s'!A%d" % (SHEET_OF['commands'], cmd_row[r['device_id']] + 2)
        if len(rows) <= XLSX_MAX_ROWS:
            xw.sheet(sheet_name, cols, rows, links)
        else:
            for k in range(0, len(rows), XLSX_MAX_ROWS):
                xw.sheet('%s %d' % (sheet_name[:26], k // XLSX_MAX_ROWS + 1), cols, rows[k:k + XLSX_MAX_ROWS],
                         links if k == 0 else None)
        if table == 'checks_coverage':
            miss = missing_command_rows(run, devices, tables) + export_rows(run, devices)
            xw.sheet(SHEET_MISSING, ['device_id', 'platform', 'condition', 'reason', 'command'], miss,
                     no_wrap=('condition',))   # EN-Q1: el ajuste de línea de 'condition' es para findings
    for table in TABLE_COLUMNS:
        if table not in names.values() and tables.get(table):
            xw.sheet(table[:31], TABLE_COLUMNS[table], tables[table])
    # C-23: diccionario clave técnica -> etiqueta -> descripción (y tablas donde aparece)
    where = collections.OrderedDict()
    for table, cols in TABLE_COLUMNS.items():
        for c in cols:
            where.setdefault(c, []).append(table)
    for c in ('condition',):
        where.setdefault(c, []).append('missing_commands')
    dic = [{'k': c, 'l': COLUMN_LABELS.get(c, (c, ''))[0], 'd': COLUMN_LABELS.get(c, ('', ''))[1],
            't': ', '.join(ts)} for c, ts in where.items()]
    xw.sheet(SHEET_DICTIONARY, ['k', 'l', 'd', 't'], dic, headers=DICTIONARY_HEADERS)
    if xw.cut:
        run.warn('Excel workbook: %d cell(s) over the Excel limit of 32,767 characters were cut (sheets: %s); the full '
                 'text is in the CSV files of tables/' % (sum(xw.cut.values()),
                                                          ', '.join('%s %d' % (n, xw.cut[n]) for n in xw.cut)))
    return xw.close(title, run.started_iso)


def validate_xlsx(data, tables):
    """Prueba del .xlsx: cada XML se lee con xml.etree y las filas por hoja coinciden con las tablas."""
    errors = []
    row_tag = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}row'
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        wb = ET.fromstring(zf.read('xl/workbook.xml'))
        ns = {'m': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'}
        sheet_names = [s.get('name') for s in wb.findall('m:sheets/m:sheet', ns)]
        counts = collections.Counter()
        for name in zf.namelist():
            if not name.endswith(('.xml', '.rels')):
                continue
            m = re.match(r'^xl/worksheets/sheet(\d+)\.xml$', name)
            try:
                if m is None:
                    ET.fromstring(zf.read(name))
                    continue
                # Hojas: XML bien formado (expat sin callbacks, en flujo) y conteo de filas
                rows = 0
                px = xml.parsers.expat.ParserCreate()
                tail = b''
                with zf.open(name) as fh:
                    while True:
                        b = fh.read(4 * 1024 * 1024)
                        px.Parse(b, not b)
                        if not b:
                            break
                        rows += (tail + b).count(b'<row ') - tail.count(b'<row ')
                        tail = b[-8:]
                idx = int(m.group(1))
                if idx <= len(sheet_names):
                    counts[re.sub(r' \d+$', '', sheet_names[idx - 1])] += rows - 1
            except (ET.ParseError, xml.parsers.expat.ExpatError) as exc:
                errors.append('%s: %s' % (name, exc))
    names = dict(XLSX_SHEETS)
    for sheet_name, table in XLSX_SHEETS:
        if table in tables and (TABLE_COLUMNS.get(table) or tables[table]):
            got = counts.get(sheet_name[:26] if len(tables[table]) > XLSX_MAX_ROWS else sheet_name, None)
            if got is not None and got != len(tables[table]):
                errors.append('sheet %s: %d rows, table %d' % (sheet_name, got, len(tables[table])))
    del names
    return errors
