# -*- coding: utf-8 -*-
"""Datos fijos editables: puertos, dominios, catálogo de verificaciones, patrones de control, mensajes, FatalError y __version__"""

import collections
import re


__version__ = '1.10.0'

# =============================================================================
# CONSTANTES EDITABLES
# =============================================================================

# Puertos industriales (FW-10, FL-01): (protocolo, puerto, nombre)
INDUSTRIAL_PORTS = [
    ('tcp', 502, 'Modbus/TCP'),
    ('tcp', 20000, 'DNP3'),
    ('udp', 20000, 'DNP3'),
    ('tcp', 44818, 'EtherNet/IP'),
    ('udp', 2222, 'EtherNet/IP I/O'),
    ('tcp', 102, 'S7 / ISO-TSAP'),
    ('udp', 47808, 'BACnet/IP'),
    ('tcp', 4840, 'OPC UA'),
    ('tcp', 2404, 'IEC 60870-5-104'),
]

# Protocolos inseguros (FW-04). tcp/80 solo cuenta hacia OT o MGMT.
INSECURE_PORTS = [
    ('tcp', 23, 'telnet'),
    ('tcp', 21, 'ftp'),
    ('udp', 69, 'tftp'),
    ('tcp', 513, 'rlogin'),
    ('tcp', 514, 'rsh'),
    ('tcp', 5900, 'vnc'),
    ('tcp', 139, 'netbios-ssn'),
    ('tcp', 445, 'smb'),
]
INSECURE_HTTP = ('tcp', 80, 'http')
INSECURE_HTTP_TARGET_DOMAINS = ('OT', 'MGMT')

# Administración en claro (FL-02)
CLEAR_ADMIN_PORTS = [
    ('tcp', 23, 'telnet'),
    ('tcp', 21, 'ftp'),
    ('udp', 69, 'tftp'),
    ('tcp', 513, 'rlogin'),
    ('tcp', 514, 'rsh'),
]

# Acceso remoto a OT (FW-13, FL-06). Los puertos que ya reporta FW-04 o FL-02 no se repiten.
REMOTE_ACCESS_PORTS = [
    ('tcp', 22, 'ssh'),
    ('tcp', 23, 'telnet'),
    ('tcp', 135, 'msrpc'),
    ('tcp', 139, 'netbios-ssn'),
    ('tcp', 445, 'smb'),
    ('tcp', 3389, 'rdp'),
    ('tcp', 5900, 'vnc'),
    ('tcp', 5985, 'winrm'),
    ('tcp', 5986, 'winrm-https'),
]

# Tipos de almacenamiento de credenciales que MG-07 considera débiles. 1.8.0 (D-115): el 4 es SHA-256 sin sal, que Cisco
# retiró; el 6 es reversible (AES con la llave maestra del equipo).
WEAK_CREDENTIAL_STORAGE = ('type_0', 'type_7', 'cleartext', 'type_5', 'md5', 'type_4', 'type_6')

# Dominios válidos y heurística por nombre (sección 8). Las palabras cortas se
# comparan como palabra completa; las largas como subcadena.
DOMAINS = ('IT', 'OT', 'OT-DMZ', 'MGMT', 'EXTERNAL', 'THIRD-PARTY')
EXTERNAL_LIKE = ('EXTERNAL', 'THIRD-PARTY')   # 1.8.0 (R-06): un tercero se trata como EXTERNAL; nunca se infiere
UNKNOWN_DOMAIN = 'UNKNOWN'
INFERRED_SOURCE = 'INFERRED'   # fuente del dominio tomado por la heurística de nombre
VRF_SOURCE = 'zones_map_vrf'   # 1.8.0 (R-06): fuente del dominio dado por una fila vrf:<nombre> de zones_map.csv
MAP_SOURCES = ('zones_map', VRF_SOURCE, 'networks_map')   # dominio definido en un mapa del usuario
DOMAIN_HEURISTICS = [
    ('EXTERNAL', ('OUTSIDE', 'INTERNET'), ('WAN', 'ISP')),
    ('MGMT', ('MGMT', 'MANAGEMENT', 'DIAGNOSTIC'), ('OOB',)),
    ('OT-DMZ', None, None),  # contiene OT y DMZ (caso especial)
    ('OT', ('SCADA',), ('OT', 'ICS', 'PLC')),
    ('IT', ('USER', 'CORP'), ('IT',)),
]

# Patrones de alta confianza para la verificación final de secretos (sección 6).
SECRET_SCAN_PATTERNS = [
    ('hash_md5_crypt', re.compile(r'\$1\$[A-Za-z0-9./]{1,}')),
    ('hash_sha256_crypt', re.compile(r'\$5\$[A-Za-z0-9./]{1,}')),
    ('hash_sha512_crypt', re.compile(r'\$6\$[A-Za-z0-9./]{1,}')),
    ('hash_cisco_type8', re.compile(r'\$8\$[A-Za-z0-9./]{1,}')),
    ('hash_cisco_type9', re.compile(r'\$9\$[A-Za-z0-9./]{1,}')),
    ('hash_asa_sha512', re.compile(r'\$sha512\$\d+\$')),
    ('hash_bcrypt', re.compile(r'\$2[aby]\$\d\d\$')),
    ('wireguard_private_key', re.compile(r'(?<![\w-])private-key[\s=]+["\']?(?!<REDACTED)[A-Za-z0-9+/]{42,43}=')),
    # La comunidad SNMP y el resto de los secretos los cubre el autochequeo por valor (SecretValueCheck).
]

# Firmas de plataforma por prioridad (sección 5.5). Las detectan los parsers de
# show version / configuración / prompt, nunca un texto cualquiera.
PLATFORM_PRIORITY = [
    'cisco_ftd', 'cisco_asa', 'cisco_wlc9800', 'cisco_iosxe', 'cisco_ios', 'cisco_nxos',
    'edgeos', 'routeros', 'pfsense', 'hios', 'dell_os9', 'dell_os10', 'cisco_ise',
    'cisco_aireos',
]

# Severidades
SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational']
SEVERITY_LABEL = {
    'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low',
    'informational': 'Informational',
}

# Catálogo de verificaciones: código -> (título, categoría de recomendación, tipo)
CHECKS = collections.OrderedDict([
    ('FW-01', ('Permit with source any, destination any and protocol ip/any', 'restrict source and destination', 'presence')),
    ('FW-02', ('User rule with zero hits', 'review and remove the unused rule', 'presence')),
    ('FW-03', ('Rule shadowed by earlier rules', 'reorder or remove the redundant rule', 'presence')),
    ('FW-04', ('Insecure protocol permitted between different domains', 'disable the protocol', 'presence')),
    ('FW-05', ('Permit rule without logging', 'enable logging', 'presence')),
    ('FW-06', ('Permit between different domains without an intrusion policy', 'enable intrusion inspection', 'presence')),
    ('FW-07', ('Static NAT or rdr exposing an internal host to EXTERNAL or THIRD-PARTY', 'restrict external exposure', 'presence')),
    ('FW-08', ('NAT rule with no translations in either direction', 'review and remove the unused rule', 'presence')),
    ('FW-09', ('Permissive default action or no default block', 'set a default block', 'presence')),
    ('FW-10', ('Industrial port permitted from IT, EXTERNAL or THIRD-PARTY to OT', 'restrict the source', 'presence')),
    ('FL-01', ('Permitted flow to an industrial port from IT, EXTERNAL or THIRD-PARTY to OT', 'restrict the source',
               'presence')),
    ('FL-02', ('Permitted cleartext management flow', 'disable the protocol', 'presence')),
    ('FL-03', ('Flow permitted by an any-any rule (FW-01)', 'restrict the rule', 'presence')),
    ('FL-04', ('Blocked flows between domains involving OT or OT-DMZ', 'validate the source of the blocked attempts', 'presence')),
    ('FL-05', ('Rule with no connections in the exported FMC events', 'confirm usage and remove the rule if it is '
               'not needed', 'presence')),
    ('MG-01', ('Telnet enabled for management', 'disable the protocol', 'presence')),
    ('MG-02', ('Management from any source or through an EXTERNAL or THIRD-PARTY interface',
               'restrict the management source', 'presence/absence')),
    ('MG-03', ('Unencrypted HTTP server enabled', 'disable the service', 'presence')),
    ('MG-04', ('SNMP v1/v2c with a configured community', 'migrate to a secure protocol (SNMPv3)', 'presence')),
    ('MG-05', ('No NTP server', 'configure time synchronization', 'absence')),
    ('MG-06', ('No remote logging server', 'enable remote logging', 'absence')),
    ('MG-07', ('Credentials in cleartext, reversible or weakly hashed (MD5 or type 4)', 'use strong credential storage', 'presence')),
    ('ST-01', ('Routing neighbor not established', 'review the adjacency', 'presence')),
    ('ST-02', ('Degraded failover', 'review high availability', 'presence')),
    ('ST-03', ('Interface err-disabled or enabled with no link', 'review the interface status', 'presence')),
    # --- v1.2.0 (los IDs FW-04, FW-05 y MG-07 del prompt de corrección ya existían: ver CHANGELOG) ---
    ('SEC-01', ('Secrets not removed from the delivered source', 'fix the filter of the configuration repository '
                'and rotate the credentials', 'presence')),
    ('MG-08', ('EdgeOS/VyOS: interface without a local firewall, unused firewall or difference between devices '
               'with the same role', 'apply and standardize the local firewall', 'presence')),
    ('MG-09', ('Management (SSH, GUI or SNMP) permitted from public sources on WAN interfaces',
               'restrict the management source', 'presence')),
    ('MG-10', ('Configuration backup over an unencrypted protocol (FTP, TFTP, HTTP)',
               'use an encrypted protocol (SCP, SFTP or HTTPS)', 'presence')),
    ('FW-11', ('ACL defined but unused (no access-group or other reference)', 'review and remove the unused ACL',
               'presence')),
    ('FW-12', ('ASA data interface without an inbound ACL', 'apply an inbound ACL per interface', 'presence')),
    ('ST-04', ('OSPF-enabled interface with no neighbor', 'review the adjacency or make the interface passive',
               'presence')),
    ('ST-05', ('WireGuard: peer with no handshake or with an old last handshake', 'review the tunnel', 'presence')),
    ('ST-06', ('IPsec: configured peer with no established SA', 'review the tunnel', 'presence')),
    ('ST-07', ('Unstable BGP: dropped connections above the threshold or reset due to a message error',
               'review the stability of the link and the peer', 'presence')),
    ('HA-01', ('Firewall pair with the secondary unit active or whose last failover was manual',
               'validate the expected state of the pair', 'presence')),
    ('HA-02', ('CARP in MASTER on all VIPs with the pfsync interface without carrier',
               'restore the high-availability pair', 'presence')),
    ('RT-01', ('Static route whose next-hop has no ARP entry on the same device', 'review the next-hop', 'presence')),
    ('RT-02', ('Overlapping connected prefixes on different interfaces of the same device', 'fix the addressing',
               'presence')),
    ('RT-03', ('The same prefix is routed to different domains depending on the device',
               'review the addressing between domains', 'presence')),
    ('RT-04', ('Unencrypted tunnel carries OT traffic over another domain', 'encrypt the tunnel (IPsec)', 'presence')),
    ('MG-11', ('Device clock off or not synchronized via NTP', 'synchronize the time with NTP', 'presence')),
    # --- v1.2.1 (IDs libres: ver CHANGELOG) ---
    ('ST-08', ('Orphan IPsec configuration: L2L tunnel-group with no crypto map', 'remove or complete the configuration',
               'presence')),
    ('ST-09', ('IPsec tunnel administratively disabled', 'confirm that the tunnel should be disabled',
               'presence')),
    ('L2-01', ('VLAN referenced on a port but missing from the VLAN database', 'create the VLAN or remove it from the port',
               'presence')),
    # --- 1.8.0 ---
    ('MG-12', ('Running configuration changed after it was last saved', 'save the running configuration', 'presence')),
    ('MG-13', ('Remote logging server without a path', 'restore the path to the logging server', 'presence')),
    ('L2-02', ('Mirror session source missing or down', 'review the source ports of the mirror session', 'presence')),
    ('L2-03', ('Mirror destination receives much less traffic than its sources', 'review the mirror session and the speed of '
               'its destination', 'presence')),
    ('FW-13', ('Remote access permitted directly to OT', 'use an intermediate zone (OT-DMZ)', 'presence')),
    ('FW-14', ('Direct outbound access permitted from OT', 'use an intermediate zone (OT-DMZ)', 'presence')),
    ('FL-06', ('Permitted remote access flow directly to OT', 'use an intermediate zone (OT-DMZ)', 'presence')),
    ('FL-07', ('Permitted outbound flow from OT', 'use an intermediate zone (OT-DMZ)', 'presence')),
])

# Verificaciones del catálogo v1.0 (expected_results.json de samples/ se compara solo contra estas).
V1_CHECKS = ('FW-01', 'FW-02', 'FW-03', 'FW-04', 'FW-05', 'FW-06', 'FW-07', 'FW-08', 'FW-09', 'FW-10', 'FL-01',
             'FL-02', 'FL-03', 'FL-04', 'MG-01', 'MG-02', 'MG-03', 'MG-04', 'MG-05', 'MG-06', 'MG-07', 'ST-01',
             'ST-02', 'ST-03')

SEC01_EXCLUDED_TYPES = ('vtp_md5_digest',)
CONF_NOT_CONCLUSIVE = 'inconclusive'
CONF_OUTPUT = 'confirmed by output'
CONF_CONFIG = 'confirmed by config'
CONF_INFERRED = 'inferred'

FIREWALL_PLATFORMS = ('cisco_asa', 'cisco_ftd', 'pfsense', 'cisco_fmc_acp')

# Comandos que no producen datos (se registran como control).
CONTROL_COMMAND_RE = re.compile(
    r'^(?:terminal\s+(?:length|len|pager|width|no\s+monitor|monitor)\b|term\s+(?:len|length|pager|width)\b|'
    r'enable$|ena$|en$|disable$|exit$|logout$|quit$|/quit$|end$|disconnect$|'
    r'system\s+support\s+diagnostic-cli$|expert$|pager\s+lines\b|screen-length\b|no\s+page$|'
    r'set\s+cli\s+pager\b|configure\s+terminal$|conf\s+t$|cli\s+session\b)', re.I)
SESSION_END_RE = re.compile(r'^(?:exit|logout|quit|/quit|disconnect)$', re.I)
# Anotación que una herramienta de captura intercala en la salida, con marca de tiempo ISO entre corchetes:
#   #### HERRAMIENTA [2026-12-03T00:23:57.720Z UTC equipo local] INICIO ...
# No es salida del equipo: se ignora (cuenta en files.csv) y nunca se interpreta como comando ni como configuración.
CAPTURE_ANNOTATION_RE = re.compile(r'^#{2,}\s?[A-Za-z][\w.-]*\s+\[\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?Z?[^\]]*\]')
# Hora UTC de la anotación (entre corchetes, con Z o 'UTC'): referencia del desfase si sigue a 'show clock'.
CAPTURE_ANNOTATION_UTC_RE = re.compile(r'\[(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[^\]]*\bUTC\b)')
# Comandos que modifican el equipo o su estado. No deberían estar en una captura de solo lectura: se tratan como
# control (no se interpretan) y se informan en files.csv y en las advertencias. 'write terminal' es de lectura.
MODIFYING_COMMAND_RE = re.compile(
    r'^(?:wr|wri|writ|write)(?:\s+(?:mem\w*|erase|net\w*))?\s*$|^copy\s+\S+\s+(?:start\w*|run\w*|nvram:|flash:|tftp:|'
    r'ftp:|scp:|usbflash\d*:|bootflash:)|^reload\b|^clear\s+\S+|^conf(?:i(?:g(?:u(?:r(?:e)?)?)?)?)?\s+t\w*\s*$|'
    r'^delete\s|^erase\s|^format\s|^(?:un)?debug\s|^no\s+debug\b|^shut(?:down)?\s*$', re.I)
# Eco del comando al que le faltan las primeras letras ('ow mac add' por 'show mac add').
ECHO_LOSS_PREFIXES = {'ow': 'show', 'how': 'show'}
# Salto desde un console server o equipo intermedio: es control de sesión, no un comando de lectura.
SESSION_HOP_RE = re.compile(r'^(?:telnet|ssh|connect)\s+\S+', re.I)

# Errores de comando (sección 5.4).
COMMAND_ERROR_RE = re.compile(
    r'% Invalid input|ERROR: %|% Incomplete command|% Ambiguous command|Invalid command|'
    r'bad command name|syntax error|Unknown command|command not found|Command authorization failed|'
    r'^% No such neighbor|^% Unrecognized command|^% Type "show \?" for a list|^ERROR: .+ does not exist|'
    r'^ERROR: Unable to|^ERROR: Command not|^expected end of command|^input does not match any value|'
    r'^no such item|^bad command name|^expected command name', re.I)

# Verbos de comando conocidos: permiten aceptar un prompt de otro hostname.
KNOWN_COMMAND_RE = re.compile(
    r'^(?:show|sh|sho|terminal|term|enable|exit|logout|display|dis|cat|ifconfig|netstat|pfctl|hostname|'
    r'date|uptime|arp|sockstat|swanctl|grep|sudo|more|dir|failover|system|/[a-z]\S*)\b', re.I)

# 1.6.0 (D22): show tech-support de Cisco. Dentro de su salida, cada encabezado de sección
#   ------------------ show interfaces status ------------------
# abre un bloque nuevo del mismo equipo, como si se hubiera tecleado 'equipo#show interfaces status'. Columna 0, seis
# guiones o más, un espacio y el comando; los guiones finales pueden venir recortados o faltar. Las reglas de tabla
# ('------ ----- -----') y los guiones sin un comando con esos verbos no son encabezados.
# 1.8.0 (D-66): NX-OS escribe el comando entre acentos graves, `show version` [supuesto]. Si no se leen al menos dos secciones, se
# avisa (fuentes.tech_sin_leer).
TECH_SECTION_RE = re.compile(r'^(?:(?P<nx>`)|-{6,} )(?P<cmd>(?:show|sh|dir|more|remote command) +\S.*?)(?(nx)`|(?: +-+)?)\s*$', re.I)
# Secciones que nunca usan parser aunque su comando case con uno: 'remote command all show ...' es la salida de
# cada miembro del stack, una tras otra con su encabezado 'Switch :N :'. Las demás secciones que casan por prefijo
# ('show interfaces history', 'show mac-address-table count', 'show cdp neighbor', 'show lldp neighbors') se
# probaron con salidas realistas y su parser no genera filas basura (tests/netcap/test_show_tech.py).
TECH_NO_PARSER_RE = re.compile(r'^remote\s+command\b', re.I)
# 1.6.0 (D24): líneas sueltas de control permitidas antes de un 'show tech' sin prompt: 'term le 0', 'terminal
# length 0', 'term width 512' y lo que queda de ellas tras la basura de terminal ('term le0' con retrocesos puede
# quedar 'term l 0'): 'term' o 'terminal' y hasta tres palabras.
TECH_PRELUDE_RE = re.compile(r'^term(?:i|in|ina|inal)?(?:\s+\S+){0,3}\s*$', re.I)


def is_show_tech(cmd):
    """True si el comando es 'show tech-support' en cualquier abreviatura o caja ('sh tech', 'SH TECH')."""
    toks = (cmd or '').split('|')[0].lower().split()
    return (len(toks) >= 2 and len(toks[0]) >= 2 and 'show'.startswith(toks[0]) and len(toks[1]) >= 4 and
            'tech-support'.startswith(toks[1]))


# Tipos de archivo
TEXT_EXTENSIONS = ('', '.txt', '.log', '.cfg', '.conf', '.config', '.out', '.xml', '.text', '.cap')
UNSUPPORTED_EXTENSIONS = {
    '.pdf': 'Export the report as CSV (events) or copy the output as text (.txt).',
    '.xlsx': 'Export the sheet as CSV (UTF-8) or the output as text (.txt).',
    '.xls': 'Export the sheet as CSV (UTF-8) or the output as text (.txt).',
    '.xlsm': 'Export the sheet as CSV (UTF-8) or the output as text (.txt).',
    '.pptx': 'Copy the command output to a text file (.txt).',
    '.png': 'A screenshot is not processed: capture the command output as text (.txt).',
    '.jpg': 'A screenshot is not processed: capture the command output as text (.txt).',
    '.jpeg': 'A screenshot is not processed: capture the command output as text (.txt).',
    '.gif': 'A screenshot is not processed: capture the command output as text (.txt).',
    '.bmp': 'A screenshot is not processed: capture the command output as text (.txt).',
    '.tif': 'A screenshot is not processed: capture the command output as text (.txt).',
    '.tiff': 'A screenshot is not processed: capture the command output as text (.txt).',
    '.zip': 'Extract the archive and run the script again on its contents.',
    '.7z': 'Extract the archive and run the script again on its contents.',
    '.rar': 'Extract the archive and run the script again on its contents.',
    '.gz': 'Extract the archive and run the script again on its contents.',
    '.pcap': 'Packet captures are out of scope; export FMC connection events as CSV.',
    '.pcapng': 'Packet captures are out of scope; export FMC connection events as CSV.',
    '.exe': 'Executable file: not processed.',
    '.dll': 'Binary file: not processed.',
    '.msg': 'Save the email content as text (.txt).',
    '.doc': 'Open the document in Word and save it as Plain Text (.txt), UTF-8.',
}
OLE_SIGNATURE = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
PROTECTED_MESSAGE = ('Protected document (Azure RMS / Purview) or old Office format. '
                     'Open it in Word with the authorized account > Save As > Plain Text (.txt), '
                     'UTF-8 encoding, on this same computer, and run the script again.')
CORRUPTED_MESSAGE = ('More than 1 % invalid characters (U+FFFD or NUL): typically a binary file saved '
                     'or uploaded as text. Export the original output again as text.')
DOCX_MAX_MEMBER_BYTES = 200 * 1024 * 1024
# 1.6.0 (D41): .docx o .rtf que no se puede leer (antes «error (BadZipFile)», sin instrucción)
DAMAGED_DOCUMENT_MESSAGE = ('The document is damaged or is not a valid Word/RTF file: open it in Word and save it as '
                            'text (.txt), or export the output again.')
# 1.6.0 (D25): motivos fijos de un archivo no procesado (files.csv y consola). Nunca citan contenido de la entrada.
TEXT_WITHOUT_PROMPTS_MESSAGE = ('No device prompts or recognizable configuration. Each command must have the device '
                                'prompt (device# command); the full show tech-support output or the full '
                                'configuration backup is also accepted.')
# 1.5.0 (D28): un .csv que ningún manejador reconoce se omite sin pasar por el procesador de texto. Texto fijo: no
# cita ni cuenta nada del archivo.
CSV_UNRECOGNIZED_MESSAGE = ('CSV that is not FMC connection events (the required columns src_ip, dst_ip, dst_port '
                            'and action are missing): not processed. A capture with device prompts must be sent '
                            'as text (.txt).')
FILE_STATUS_REASONS = {
    'skipped_unsupported': 'Format or content not recognized: it is not a capture with device prompts, a '
                           'configuration or another supported format.',
    'skipped_corrupted': CORRUPTED_MESSAGE,
    'skipped_protected': PROTECTED_MESSAGE,
    'skipped_duplicate': 'Same content as another input file (same SHA-256): not processed twice.',
    'error': 'Error while processing the file.',
}
FILE_STATUS_REASON_DEFAULT = 'File not processed.'
WARNING_PREFIX = 'WARNING: '   # advertencias de run.log (run.warn y el aviso de pipeline)
# 1.6.0 (D40): fallas de escritura. Textos fijos: tipo de excepción y errno, nunca str(exc) (puede citar una ruta).
WRITE_FATAL_TEXT = ('Could not write to the output folder (%s, errno %s). Check the free space and the '
                    'permissions of output\\ and run again.')
NOT_WRITTEN_ACTION = ('The rest of the package is complete. To write them, check the free space and the permissions '
                      'of output\\ and run again.')
NOT_WRITTEN_MESSAGE = 'output not written: %s (%s)'   # message de files.csv y del Excel: ruta y tipo

# 1.6.1 (EN-F2): textos de presentación que comparten el HTML, el Excel, los .md y el manifiesto
REPORT_TITLE = 'Network configuration and state analysis'
REPORT_SUBTITLE = 'Inventory, checks and findings'
CONFIDENTIAL = 'Confidential document – Restricted use'
IP_PSEUDONYMIZED, IP_REAL = 'pseudonymized', 'real'   # también ip_addresses de manifest.json
# Hojas del libro Excel que citan otros textos (los vínculos internos 'Hoja'!A1 se arman con XLSX_SHEETS)
SHEET_COVER, SHEET_SUMMARY, SHEET_MISSING, SHEET_DICTIONARY = 'Cover', 'Summary', 'Missing commands', 'Data dictionary'
SHEET_FINDINGS, SHEET_OCCURRENCES, SHEET_COVERAGE = 'Findings', 'Occurrences', 'Coverage'

# 1.6.0 (D46): código 3 en sitio. Archivos de entrada implicados (sobre todas las coincidencias) y qué hacer; con una
# coincidencia sin archivo atribuible (o con el desbordamiento de candidatos) solo el aviso, nunca «Qué hacer».
SECRET_FILES_HEAD = 'Input files involved (%d):'
SECRET_NOTIFY = ('Do not deliver anything. Tell the project team; they will ask you to read out the lines of '
                 'local_only\\run.log they need. Do not send the file.')
SECRET_UNATTRIBUTED = 'Matches with no attributable input file: %d. ' + SECRET_NOTIFY
SECRET_WHAT_TO_DO = ('What to do: 1) move those files out of input\\ (all of them); 2) run again: the package '
                     'will be created without them; 3) capture those commands again with the secret filter '
                     '(README.txt) and run again.')

# Nombres de puerto conocidos (ASA/IOS/pfSense) -> número
PORT_NAMES = {
    'aol': 5190, 'bgp': 179, 'chargen': 19, 'cifs': 3020, 'citrix-ica': 1494, 'cmd': 514, 'ctiqbe': 2748,
    'daytime': 13, 'discard': 9, 'domain': 53, 'dnsix': 195, 'echo': 7, 'exec': 512, 'finger': 79,
    'ftp': 21, 'ftp-data': 20, 'gopher': 70, 'h323': 1720, 'hostname': 101, 'http': 80, 'https': 443,
    'ident': 113, 'imap4': 143, 'irc': 194, 'isakmp': 500, 'kerberos': 750, 'klogin': 543, 'kshell': 544,
    'ldap': 389, 'ldaps': 636, 'login': 513, 'lotusnotes': 1352, 'lpd': 515, 'mobile-ip': 434,
    'nameserver': 42, 'netbios-dgm': 138, 'netbios-ns': 137, 'netbios-ssn': 139, 'nfs': 2049, 'nntp': 119,
    'ntp': 123, 'pcanywhere-data': 5631, 'pcanywhere-status': 5632, 'pim-auto-rp': 496, 'pop2': 109,
    'pop3': 110, 'pptp': 1723, 'radius': 1645, 'radius-acct': 1646, 'rip': 520, 'rsh': 514, 'rtsp': 554,
    'secureid-udp': 5510, 'sip': 5060, 'smtp': 25, 'snmp': 161, 'snmptrap': 162, 'sqlnet': 1521, 'ssh': 22,
    'sunrpc': 111, 'syslog': 514, 'tacacs': 49, 'talk': 517, 'telnet': 23, 'tftp': 69, 'time': 37,
    'uucp': 540, 'vxlan': 4789, 'who': 513, 'whois': 43, 'www': 80, 'xdmcp': 177, 'microsoft-ds': 445,
    'ms-wbt-server': 3389, 'rdp': 3389, 'modbus': 502, 'dnp': 20000, 'dnp3': 20000, 'bootps': 67,
    'bootpc': 68, 'domain-s': 853, 'lpr': 515,
}
PROTOCOL_NUMBERS = {'1': 'icmp', '6': 'tcp', '17': 'udp', '47': 'gre', '50': 'esp', '51': 'ah', '89': 'ospf',
                    '4': 'ipinip', '41': 'ipv6', '58': 'icmp6', '88': 'eigrp', '103': 'pim', '112': 'vrrp',
                    '132': 'sctp'}

# Abreviaturas de interfaces Cisco (para unir "Gi1/0/1" con "GigabitEthernet1/0/1")
IFACE_ABBREVIATIONS = [
    ('hundredgige', 'HundredGigE'), ('hu', 'HundredGigE'), ('hun', 'HundredGigE'),
    ('fortygigabitethernet', 'FortyGigabitEthernet'), ('fo', 'FortyGigabitEthernet'), ('for', 'FortyGigabitEthernet'),
    # 1.8.0 (R06-1): 'fortyGigE' y 'Tf' son de Dell OS9; 'Fi' de OS9 (50 Gb) se queda fuera: en un Catalyst es FiveGigabit
    ('fortygige', 'FortyGigabitEthernet'), ('fiftygige', 'FiftyGigE'), ('fif', 'FiftyGigE'),
    ('fourhundredgige', 'FourHundredGigE'), ('fou', 'FourHundredGigE'),
    ('twentyfivegige', 'TwentyFiveGigE'), ('twe', 'TwentyFiveGigE'), ('tf', 'TwentyFiveGigE'),
    ('tengigabitethernet', 'TenGigabitEthernet'), ('te', 'TenGigabitEthernet'), ('ten', 'TenGigabitEthernet'),
    ('twogigabitethernet', 'TwoGigabitEthernet'), ('tw', 'TwoGigabitEthernet'), ('two', 'TwoGigabitEthernet'),
    ('fivegigabitethernet', 'FiveGigabitEthernet'), ('fi', 'FiveGigabitEthernet'), ('fiv', 'FiveGigabitEthernet'),
    ('appgigabitethernet', 'AppGigabitEthernet'), ('ap', 'AppGigabitEthernet'), ('app', 'AppGigabitEthernet'),
    ('gigabitethernet', 'GigabitEthernet'), ('gi', 'GigabitEthernet'), ('gig', 'GigabitEthernet'),
    ('fastethernet', 'FastEthernet'), ('fa', 'FastEthernet'), ('fas', 'FastEthernet'),
    ('ethernet', 'Ethernet'), ('eth', 'Ethernet'), ('et', 'Ethernet'),
    ('port-channel', 'Port-channel'), ('po', 'Port-channel'), ('por', 'Port-channel'),
    ('vlan', 'Vlan'), ('vl', 'Vlan'),
    ('loopback', 'Loopback'), ('lo', 'Loopback'),
    ('tunnel', 'Tunnel'), ('tu', 'Tunnel'),
    ('management', 'Management'), ('mgmt', 'mgmt'), ('ma', 'Management'), ('managementethernet', 'Management'),
    # 1.8.0 (D-75): las de WAN y las lógicas, con dos letras (show interfaces description) y con tres (CDP). Sin ellas la IP
    # queda en una interfaz y el estado en otra.
    ('serial', 'Serial'), ('se', 'Serial'), ('ser', 'Serial'),
    ('dialer', 'Dialer'), ('di', 'Dialer'), ('dia', 'Dialer'),
    ('bdi', 'BDI'), ('bd', 'BDI'),
    ('bvi', 'BVI'), ('bv', 'BVI'),
    ('multilink', 'Multilink'), ('mu', 'Multilink'), ('mul', 'Multilink'),
    ('atm', 'ATM'), ('at', 'ATM'),
    ('cellular', 'Cellular'), ('ce', 'Cellular'), ('cel', 'Cellular'),
    ('virtual-access', 'Virtual-Access'), ('vi', 'Virtual-Access'), ('virtual-template', 'Virtual-Template'), ('vt', 'Virtual-Template'),
]


class FatalError(Exception):
    """Error fatal: argumentos, permisos o --output inválido (código de salida 1)."""
