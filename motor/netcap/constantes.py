# -*- coding: utf-8 -*-
"""Datos fijos editables: puertos, dominios, catálogo de verificaciones, patrones de control, mensajes, FatalError y __version__"""

import collections
import re


__version__ = '1.8.0'

# =============================================================================
# CONSTANTES EDITABLES
# =============================================================================

# Puertos industriales (FW-10, FL-01): (protocolo, puerto, nombre)
INDUSTRIAL_PORTS = [
    ('tcp', 502, 'Modbus/TCP'),
    ('tcp', 20000, 'DNP3'),
    ('udp', 20000, 'DNP3'),
    ('tcp', 44818, 'EtherNet/IP'),
    ('udp', 2222, 'EtherNet/IP E/S'),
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

# Tipos de almacenamiento de credenciales que MG-07 considera débiles.
WEAK_CREDENTIAL_STORAGE = ('tipo_0', 'tipo_7', 'texto_claro', 'tipo_5', 'md5')

# Dominios válidos y heurística por nombre (sección 8). Las palabras cortas se
# comparan como palabra completa; las largas como subcadena.
DOMAINS = ('IT', 'OT', 'OT-DMZ', 'MGMT', 'EXTERNAL')
UNKNOWN_DOMAIN = 'DESCONOCIDO'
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
SEVERITIES = ['critica', 'alta', 'media', 'baja', 'informativa']
SEVERITY_LABEL = {
    'critica': 'Crítica', 'alta': 'Alta', 'media': 'Media', 'baja': 'Baja',
    'informativa': 'Informativa',
}

# Catálogo de verificaciones: código -> (título, categoría de recomendación, tipo)
CHECKS = collections.OrderedDict([
    ('FW-01', ('Permiso con origen any, destino any y protocolo ip/any', 'restringir origen y destino', 'presencia')),
    ('FW-02', ('Regla de usuario con cero aciertos', 'revisar y retirar regla sin uso', 'presencia')),
    ('FW-03', ('Regla sombreada por reglas anteriores', 'reordenar o retirar regla redundante', 'presencia')),
    ('FW-04', ('Protocolo inseguro permitido entre dominios distintos', 'deshabilitar protocolo', 'presencia')),
    ('FW-05', ('Regla de permiso sin registro', 'habilitar registro', 'presencia')),
    ('FW-06', ('Permiso entre dominios distintos sin política de intrusión', 'habilitar inspección de intrusiones', 'presencia')),
    ('FW-07', ('NAT estático o rdr que expone un equipo interno hacia EXTERNAL', 'restringir exposición externa', 'presencia')),
    ('FW-08', ('Regla NAT sin traducciones en ningún sentido', 'revisar y retirar regla sin uso', 'presencia')),
    ('FW-09', ('Acción por defecto permisiva o sin bloqueo por defecto', 'establecer bloqueo por defecto', 'presencia')),
    ('FW-10', ('Puerto industrial permitido desde IT o EXTERNAL hacia OT', 'restringir origen', 'presencia')),
    ('FL-01', ('Flujo permitido a puerto industrial desde IT o EXTERNAL hacia OT', 'restringir origen', 'presencia')),
    ('FL-02', ('Flujo permitido de administración en claro', 'deshabilitar protocolo', 'presencia')),
    ('FL-03', ('Flujo permitido por una regla any-any (FW-01)', 'restringir regla', 'presencia')),
    ('FL-04', ('Flujos bloqueados entre dominios con OT u OT-DMZ', 'validar origen de los intentos bloqueados', 'presencia')),
    ('FL-05', ('Regla sin conexiones en los eventos exportados del FMC', 'confirmar el uso y retirar la regla si no se '
               'necesita', 'presencia')),
    ('MG-01', ('Telnet habilitado para administración', 'deshabilitar protocolo', 'presencia')),
    ('MG-02', ('Administración desde cualquier origen o por interfaz EXTERNAL', 'restringir origen de administración', 'presencia/ausencia')),
    ('MG-03', ('Servidor HTTP sin cifrar habilitado (ip http server)', 'deshabilitar servicio', 'presencia')),
    ('MG-04', ('SNMP v1/v2c con comunidad configurada', 'migrar a protocolo seguro (SNMPv3)', 'presencia')),
    ('MG-05', ('Sin servidor NTP', 'configurar sincronización de hora', 'ausencia')),
    ('MG-06', ('Sin servidor de registro remoto', 'habilitar registro remoto', 'ausencia')),
    ('MG-07', ('Credenciales en texto claro, reversibles o con hash MD5', 'usar almacenamiento robusto de credenciales', 'presencia')),
    ('ST-01', ('Vecino de ruteo no establecido', 'revisar adyacencia', 'presencia')),
    ('ST-02', ('Failover degradado', 'revisar alta disponibilidad', 'presencia')),
    ('ST-03', ('Interfaz err-disabled o habilitada sin enlace', 'revisar estado de interfaz', 'presencia')),
    # --- v1.2.0 (los IDs FW-04, FW-05 y MG-07 del prompt de corrección ya existían: ver CHANGELOG) ---
    ('SEC-01', ('Secretos en claro en la fuente entregada', 'corregir el filtro del repositorio de configuraciones '
                'y rotar las credenciales', 'presencia')),
    ('MG-08', ('EdgeOS/VyOS: interfaz sin firewall local, firewall sin uso o diferencia entre equipos del mismo rol',
               'aplicar y homologar el firewall local', 'presencia')),
    ('MG-09', ('Administración (SSH, GUI o SNMP) permitida desde orígenes públicos en interfaces WAN',
               'restringir origen de administración', 'presencia')),
    ('MG-10', ('Respaldo de configuración por protocolo sin cifrar (FTP, TFTP, HTTP)',
               'usar un protocolo cifrado (SCP, SFTP o HTTPS)', 'presencia')),
    ('FW-11', ('ACL definida sin uso (sin access-group ni otra referencia)', 'revisar y retirar ACL sin uso',
               'presencia')),
    ('FW-12', ('Interfaz de datos del ASA sin ACL de entrada', 'aplicar ACL de entrada por interfaz', 'presencia')),
    ('ST-04', ('Interfaz con OSPF habilitado y sin vecino', 'revisar adyacencia o declarar la interfaz pasiva',
               'presencia')),
    ('ST-05', ('WireGuard: par sin handshake o con el último handshake antiguo', 'revisar el túnel', 'presencia')),
    ('ST-06', ('IPsec: par configurado sin SA establecida', 'revisar el túnel', 'presencia')),
    ('ST-07', ('BGP inestable: conexiones caídas sobre el umbral o reinicio por error de mensaje',
               'revisar estabilidad del enlace y del par', 'presencia')),
    ('HA-01', ('Par de firewall con la secundaria activa o último failover manual', 'validar el estado esperado del par',
               'presencia')),
    ('HA-02', ('CARP en MASTER en todas las VIP con pfsync sin portadora o sin par',
               'restablecer el par de alta disponibilidad', 'presencia')),
    ('RT-01', ('Ruta estática con next-hop sin entrada ARP en el mismo equipo', 'revisar next-hop', 'presencia')),
    ('RT-02', ('Prefijos conectados traslapados en interfaces distintas del mismo equipo', 'corregir direccionamiento',
               'presencia')),
    ('RT-03', ('El mismo prefijo se enruta hacia dominios distintos según el equipo',
               'revisar direccionamiento entre dominios', 'presencia')),
    ('MG-11', ('Reloj del equipo desfasado o sin sincronización NTP', 'sincronizar la hora con NTP', 'presencia')),
    # --- v1.2.1 (IDs libres: ver CHANGELOG) ---
    ('ST-08', ('Configuración IPsec huérfana: tunnel-group L2L sin crypto map', 'retirar o completar la configuración',
               'presencia')),
    ('ST-09', ('Túnel IPsec deshabilitado administrativamente', 'confirmar que el túnel debe estar deshabilitado',
               'presencia')),
    ('L2-01', ('VLAN referenciada en un puerto que no existe en la base de VLAN', 'crear la VLAN o retirarla del puerto',
               'presencia')),
])

# Verificaciones del catálogo v1.0 (expected_results.json de samples/ se compara solo contra estas).
V1_CHECKS = ('FW-01', 'FW-02', 'FW-03', 'FW-04', 'FW-05', 'FW-06', 'FW-07', 'FW-08', 'FW-09', 'FW-10', 'FL-01',
             'FL-02', 'FL-03', 'FL-04', 'MG-01', 'MG-02', 'MG-03', 'MG-04', 'MG-05', 'MG-06', 'MG-07', 'ST-01',
             'ST-02', 'ST-03')

SEC01_EXCLUDED_TYPES = ('vtp_md5_digest',)
CONF_NOT_CONCLUSIVE = 'no concluyente'
CONF_OUTPUT = 'confirmado por salida'
CONF_CONFIG = 'confirmado por config'
CONF_INFERRED = 'inferido'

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
TECH_SECTION_RE = re.compile(r'^-{6,} (?P<cmd>(?:show|sh|dir|more|remote command) +\S.*?)(?: +-+)?\s*$', re.I)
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
    '.pdf': 'Exporte el reporte como CSV (eventos) o copie la salida como texto (.txt).',
    '.xlsx': 'Exporte la hoja como CSV (UTF-8) o la salida como texto (.txt).',
    '.xls': 'Exporte la hoja como CSV (UTF-8) o la salida como texto (.txt).',
    '.xlsm': 'Exporte la hoja como CSV (UTF-8) o la salida como texto (.txt).',
    '.pptx': 'Copie la salida de comandos a un archivo de texto (.txt).',
    '.png': 'Una captura de pantalla no se procesa: capture la salida del comando como texto (.txt).',
    '.jpg': 'Una captura de pantalla no se procesa: capture la salida del comando como texto (.txt).',
    '.jpeg': 'Una captura de pantalla no se procesa: capture la salida del comando como texto (.txt).',
    '.gif': 'Una captura de pantalla no se procesa: capture la salida del comando como texto (.txt).',
    '.bmp': 'Una captura de pantalla no se procesa: capture la salida del comando como texto (.txt).',
    '.tif': 'Una captura de pantalla no se procesa: capture la salida del comando como texto (.txt).',
    '.tiff': 'Una captura de pantalla no se procesa: capture la salida del comando como texto (.txt).',
    '.zip': 'Descomprima el archivo y vuelva a correr el script sobre su contenido.',
    '.7z': 'Descomprima el archivo y vuelva a correr el script sobre su contenido.',
    '.rar': 'Descomprima el archivo y vuelva a correr el script sobre su contenido.',
    '.gz': 'Descomprima el archivo y vuelva a correr el script sobre su contenido.',
    '.pcap': 'Las capturas de paquetes están fuera de alcance; exporte eventos de conexión del FMC en CSV.',
    '.pcapng': 'Las capturas de paquetes están fuera de alcance; exporte eventos de conexión del FMC en CSV.',
    '.exe': 'Archivo ejecutable: no se procesa.',
    '.dll': 'Archivo binario: no se procesa.',
    '.msg': 'Guarde el contenido del correo como texto (.txt).',
    '.doc': 'Abra el documento en Word y guárdelo como Texto sin formato (.txt), UTF-8.',
}
OLE_SIGNATURE = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
PROTECTED_MESSAGE = ('Documento protegido (Azure RMS / Purview) o formato antiguo de Office. '
                     'Abrir en Word con la cuenta autorizada > Guardar como > Texto sin formato (.txt), '
                     'codificación UTF-8, en este mismo equipo, y volver a correr el script.')
CORRUPTED_MESSAGE = ('Más del 1 % de caracteres inválidos (U+FFFD o NUL): típicamente un binario guardado '
                     'o subido como texto. Vuelva a exportar la salida original como texto.')
DOCX_MAX_MEMBER_BYTES = 200 * 1024 * 1024
# 1.6.0 (D41): .docx o .rtf que no se puede leer (antes «error (BadZipFile)», sin instrucción)
DAMAGED_DOCUMENT_MESSAGE = ('El documento está dañado o no es un Word/RTF válido: ábralo en Word y guárdelo como '
                            'texto (.txt), o vuelva a exportar la salida.')
# 1.6.0 (D25): motivos fijos de un archivo no procesado (files.csv y consola). Nunca citan contenido de la entrada.
TEXT_WITHOUT_PROMPTS_MESSAGE = ('Sin prompts de equipo ni configuración reconocible. Cada comando debe ir con el prompt '
                                'del equipo (equipo# comando); también se acepta la salida completa de show '
                                'tech-support o el respaldo completo de la configuración.')
# 1.5.0 (D28): un .csv que ningún manejador reconoce se omite sin pasar por el procesador de texto. Texto fijo: no
# cita ni cuenta nada del archivo.
CSV_UNRECOGNIZED_MESSAGE = ('CSV que no es de eventos de conexión del FMC (faltan las columnas obligatorias src_ip, '
                            'dst_ip, dst_port y action): no se procesa. Una captura con prompts de equipo debe ir '
                            'como texto (.txt).')
FILE_STATUS_REASONS = {
    'skipped_unsupported': 'Formato o contenido no reconocido: no es una captura con prompts de equipo, una '
                           'configuración ni otro formato soportado.',
    'skipped_corrupted': CORRUPTED_MESSAGE,
    'skipped_protected': PROTECTED_MESSAGE,
    'skipped_duplicate': 'Contenido idéntico a otro archivo de la entrada (mismo SHA-256): no se procesa dos veces.',
    'error': 'Error al procesar el archivo.',
}
FILE_STATUS_REASON_DEFAULT = 'Archivo no procesado.'
# 1.6.0 (D40): fallas de escritura. Textos fijos: tipo de excepción y errno, nunca str(exc) (puede citar una ruta).
WRITE_FATAL_TEXT = ('No se pudo escribir en la carpeta de salida (%s, errno %s). Revise el espacio libre y los '
                    'permisos de salida\\ y vuelva a ejecutar.')
NOT_WRITTEN_ACTION = ('El resto del paquete está completo. Para completarlas, revise el espacio libre y los permisos '
                      'de salida\\ y vuelva a ejecutar.')
NOT_WRITTEN_MESSAGE = 'salida no escrita: %s (%s)'   # message de files.csv y del Excel: ruta y tipo

# 1.6.0 (D46): código 3 en sitio. Archivos de entrada implicados (sobre todas las coincidencias) y qué hacer; con una
# coincidencia sin archivo atribuible (o con el desbordamiento de candidatos) solo el aviso, nunca «Qué hacer».
SECRET_FILES_HEAD = 'Archivos de entrada implicados (%d):'
SECRET_NOTIFY = 'No entregue nada y avise al equipo del proyecto con local_only\\run.log.'
SECRET_UNATTRIBUTED = 'Coincidencias sin archivo de entrada atribuible: %d. ' + SECRET_NOTIFY
SECRET_WHAT_TO_DO = ('Qué hacer: 1) mueva esos archivos fuera de entrada\\ (todos); 2) vuelva a ejecutar: el paquete '
                     'saldrá sin ellos; 3) recapture esos comandos con el filtro de secretos (LEEME.txt) y ejecute de '
                     'nuevo.')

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
    ('twentyfivegige', 'TwentyFiveGigE'), ('twe', 'TwentyFiveGigE'),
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
    ('management', 'Management'), ('mgmt', 'mgmt'), ('ma', 'Management'),
]


class FatalError(Exception):
    """Error fatal: argumentos, permisos o --output inválido (código de salida 1)."""
