#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
netcap_parser.py - Procesa salidas de comandos de solo lectura de equipos de red y
seguridad y exports CSV de eventos de conexión del Cisco FMC.

Plataformas: Cisco IOS / IOS-XE / NX-OS, ASA, Firepower Threat Defense (CLISH y
diagnostic CLI), FMC (CSV de eventos de conexión), Ubiquiti EdgeOS, MikroTik
RouterOS, pfSense y Hirschmann HiOS.

Qué hace, en este orden:
  1. Lee archivos de texto, .docx y CSV. Nunca se conecta a ningún equipo ni
     ejecuta comandos; no usa red (ni DNS).
  2. Quita todo secreto (contraseñas, llaves privadas, comunidades) antes de
     cualquier análisis o escritura. Los certificados son públicos y se conservan.
  3. Normaliza la información en tablas CSV.
  4. Evalúa un catálogo fijo de verificaciones (FW, FL, MG, ST, SEC, HA, RT, L2).
  5. Produce un paquete export/ legible (CSV, libro Excel, informe HTML) para que
     el área de seguridad del cliente lo revise y lo apruebe antes de enviarlo.
  6. Antes de empaquetar, busca cada valor secreto en todo lo escrito; si aparece
     alguno, no hay paquete (código de salida 3).

Requisitos: solo la biblioteca estándar de Python 3.8 a 3.13 (Windows o Linux).

Uso:
  python netcap_parser.py --input RUTA [RUTA ...] --output DIR [opciones]
  python netcap_parser.py --selftest --samples DIR_SAMPLES
  python netcap_parser.py --version

Versión 1.6.0 (ConfigParser 1.3.0): la salida de show tech-support se parte en secciones (cada encabezado
'------ show ... ------' es un bloque del mismo equipo; las secciones sin parser quedan con el estado tech_section y
solo se copian a raw_sanitized/ si están en TECH_RAW_SAFE_RES); una captura que empieza con 'sh tech' sin prompt se
acepta; la consola dice por qué se omitió cada archivo. 1.5.0 (ConfigParser 1.2.0): tabla inventario_ip, que
consolida las IPv4 de las demás tablas (una fila por dirección, equipo, rol y contexto) y aviso de IP reales o
seudonimizadas para el revisor.
1.4.0 (ConfigParser 1.1.0): las políticas del PDF "Access Control Policy Report" del FMC se evalúan como
equipos virtuales (cisco_fmc_acp) con las verificaciones FW y la nueva FL-05. 1.3.0: punto de extensión por
extensión de archivo (external_handlers) e interrupciones (Ctrl+C) con limpieza de emergencia. Ver CHANGELOG.md y
docs/netcap/.
Los parsers de prioridad 1 están validados contra samples/ (validado=si).
Los parsers marcados validado=no se escribieron a partir de documentación pública
del fabricante y NO están validados con salida real.
"""

import argparse
import base64
import codecs
import collections
import csv
import datetime
import difflib
import hashlib
import hmac
import html
import html.parser
import io
import ipaddress
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import zipfile
import xml.etree.ElementTree as ET
import xml.parsers.expat

__version__ = '1.6.0'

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
# 1.6.0 (D25): motivos fijos de un archivo no procesado (files.csv y consola). Nunca citan contenido de la entrada.
TEXT_WITHOUT_PROMPTS_MESSAGE = ('Sin prompts de equipo ni configuración reconocible. Cada comando debe ir con el prompt '
                                'del equipo (equipo# comando); también se acepta la salida completa de show '
                                'tech-support o el respaldo completo de la configuración.')
FILE_STATUS_REASONS = {
    'skipped_unsupported': 'Formato o contenido no reconocido: no es una captura con prompts de equipo, una '
                           'configuración ni otro formato soportado.',
    'skipped_corrupted': CORRUPTED_MESSAGE,
    'skipped_protected': PROTECTED_MESSAGE,
    'skipped_duplicate': 'Contenido idéntico a otro archivo de la entrada (mismo SHA-256): no se procesa dos veces.',
    'error': 'Error al procesar el archivo.',
}
FILE_STATUS_REASON_DEFAULT = 'Archivo no procesado.'

# Columnas de las tablas (sección 10). Toda fila con origen en una captura lleva source_ref (archivo:línea).
TABLE_COLUMNS = collections.OrderedDict([
    ('files', ['file', 'sha256', 'size_bytes', 'encoding', 'line_endings', 'status', 'devices',
               'images_ignored', 'message']),
    ('devices', ['device_id', 'hostname', 'platform', 'model', 'sw_version', 'lina_version', 'serials',
                 'uptime', 'last_config_change', 'last_reload_reason', 'ha_mode', 'management_ip',
                 'manager', 'config_complete', 'source_files', 'fuente_hostname', 'fuente_plataforma',
                 'plataforma_validada', 'clock', 'clock_offset_s', 'lifecycle', 'rom_version', 'image_file',
                 'config_register', 'license']),
    ('units', ['device_id', 'unit', 'model', 'serial', 'ha_role', 'ha_state', 'fuente_ha', 'source_ref']),
    ('inventory_components', ['device_id', 'name', 'descr', 'pid', 'vid', 'sn', 'source_ref']),
    ('commands', ['device_id', 'file', 'line_start', 'line_end', 'command', 'status', 'parser', 'records',
                  'validated']),
    ('interfaces', ['device_id', 'interface', 'nameif_or_zone', 'domain', 'domain_source', 'vrf', 'ipv4',
                    'prefix_len', 'standby_ip', 'secondary_ips', 'vip', 'admin_status', 'oper_status', 'vlan',
                    'security_level', 'management_only', 'description', 'port_status', 'duplex', 'speed',
                    'media_type', 'ip_method', 'source_ref']),
    ('vrfs', ['device_id', 'vrf', 'rd', 'interfaces', 'source_ref']),
    ('routes', ['device_id', 'table', 'code', 'protocol', 'prefix', 'prefix_len', 'next_hop', 'interface', 'ad',
                'metric', 'age', 'selected', 'ecmp_index', 'fuente', 'artefacto', 'source_ref']),
    ('neighbors', ['device_id', 'protocol', 'neighbor_id', 'neighbor_ip', 'local_interface', 'remote_interface',
                   'remote_name', 'remote_platform', 'remote_version', 'capabilities', 'native_vlan', 'duplex',
                   'state', 'uptime', 'remote_as', 'prefixes_received', 'established', 'drops', 'last_reset',
                   'source_ref', 'notification']),
    ('acl_entries', ['device_id', 'acl', 'line', 'row_type', 'rule_id', 'rule_name', 'action', 'protocol',
                     'src_if', 'src', 'src_port', 'dst_if', 'dst', 'dst_port', 'hitcnt', 'inactive',
                     'applied_as', 'source_ref']),
    ('policy_rules', ['device_id', 'policy', 'section', 'order', 'rule_id', 'rule_name', 'category', 'action',
                      'src_zones', 'dst_zones', 'src_domains', 'dst_domains', 'src_networks', 'dst_networks',
                      'dst_ports', 'log_dc', 'log_begin', 'log_end', 'ips_policy', 'hits_acl', 'hits_policy',
                      'shadowed_by', 'source_ref']),
    ('nat_rules', ['device_id', 'section', 'line', 'type', 'real_if', 'mapped_if', 'original', 'translated',
                   'translate_hits', 'untranslate_hits', 'real_domain', 'fuente', 'source_ref']),
    ('objects', ['device_id', 'kind', 'name', 'members', 'source_ref']),
    ('mgmt_plane', ['device_id', 'item', 'value_sanitized', 'evaluated', 'evidence']),
    # --- Fase 2 (prioridad 2, parsers validado=no) ---
    ('vlans', ['device_id', 'vlan', 'name', 'status', 'ports', 'fuente', 'source_ref']),
    ('port_channels', ['device_id', 'port_channel', 'protocol', 'status', 'members', 'fuente', 'source_ref']),
    ('arp', ['device_id', 'vrf', 'ip', 'mac', 'interface', 'age', 'type', 'source_ref']),
    ('mac_table', ['device_id', 'vlan', 'mac', 'type', 'port', 'source_ref']),
    ('span_sessions', ['device_id', 'session', 'type', 'state', 'source', 'direction', 'destination',
                       'source_ref']),
    ('vpn_peers', ['device_id', 'peer', 'local_address', 'kind', 'state', 'interface', 'remote_networks',
                   'uptime', 'source_ref']),
    ('ntp_associations', ['device_id', 'server', 'reference', 'stratum', 'reach', 'status', 'synced',
                          'source_ref']),
    ('ospf_lsdb_router', ['device_id', 'area', 'lsa_id', 'adv_router', 'link_type', 'link_id', 'link_data',
                          'metric', 'source_ref']),
    ('ospf_lsdb_external', ['device_id', 'prefix', 'prefix_len', 'adv_router', 'metric_type', 'metric',
                            'forward_address', 'tag', 'source_ref']),
    # --- v1.2.0 (sección 3, validado=no) ---
    ('failover_events', ['device_id', 'time', 'from_state', 'to_state', 'reason', 'unit', 'source_ref']),
    ('route_summary', ['device_id', 'source', 'networks', 'subnets', 'replicates', 'overhead', 'memory_bytes',
                       'routes_csv', 'coincide', 'source_ref']),
    ('nat_stats', ['device_id', 'in_use', 'most_used', 'source_ref']),
    ('route_lookups', ['device_id', 'query', 'vrf', 'prefix', 'prefix_len', 'protocol', 'ad', 'metric', 'next_hop',
                       'interface', 'result', 'source_ref']),
    ('transceivers', ['device_id', 'port', 'temperature_c', 'voltage_v', 'current_ma', 'tx_dbm', 'rx_dbm', 'alarms',
                      'source_ref']),
    ('interface_errors', ['device_id', 'port', 'align_err', 'fcs_err', 'xmit_err', 'rcv_err', 'undersize',
                          'out_discards', 'single_col', 'multi_col', 'late_col', 'excess_col', 'carri_sen', 'runts',
                          'giants', 'source_ref']),
    ('stp', ['device_id', 'vlan', 'protocol', 'root_priority', 'root_address', 'root_cost', 'root_port',
             'bridge_priority', 'bridge_address', 'is_root', 'interface', 'role', 'state', 'cost', 'prio_nbr', 'type',
             'source_ref']),
    ('ospf_interfaces', ['device_id', 'interface', 'status', 'enabled', 'address', 'area', 'area_type', 'network_type',
                         'cost', 'ospf_state', 'passive', 'neighbors', 'adjacent', 'router_id', 'auth', 'source_ref']),
    ('ospf_border_routers', ['device_id', 'router_id', 'route_type', 'cost', 'via', 'interface', 'kind', 'area',
                             'source_ref']),
    ('ospf_lsdb_network', ['device_id', 'area', 'lsa_id', 'adv_router', 'mask_len', 'attached_routers',
                           'source_ref']),
    ('ospf_lsdb_summary', ['device_id', 'area', 'kind', 'lsa_id', 'mask_len', 'adv_router', 'metric', 'source_ref']),
    ('bgp_rib', ['device_id', 'query', 'prefix', 'next_hop', 'metric', 'locprf', 'weight', 'as_path', 'origin',
                 'status', 'best', 'source_ref']),
    ('bgp_advertised', ['device_id', 'neighbor', 'prefix', 'next_hop', 'metric', 'locprf', 'weight', 'as_path',
                        'origin', 'status', 'best', 'source_ref']),
    ('pf_state_stats', ['device_id', 'section', 'name', 'total', 'rate', 'source_ref', 'ipv6']),
    ('ospf_routers', ['router_id', 'areas', 'abr', 'asbr', 'links', 'externals', 'external_tags', 'seen_by',
                      'source_ref', 'stub_areas']),
    ('cambios', ['categoria', 'device_id', 'objeto', 'cambio', 'antes', 'despues']),
    ('flows', ['device', 'src_zone', 'dst_zone', 'src_domain', 'dst_domain', 'src_ip', 'dst_ip', 'protocol',
               'dst_port', 'app', 'action', 'rule', 'connections', 'initiator_bytes', 'responder_bytes',
               'first_seen', 'last_seen', 'source_ref']),
    ('segmentation_matrix', ['level', 'src', 'dst', 'basis', 'action', 'rules', 'services',
                             'hits_or_connections']),
    ('topology_edges', ['a_device', 'a_interface', 'b_device', 'b_interface', 'via', 'resolved', 'source_ref']),
    ('findings', ['finding_id', 'check', 'severity', 'device_id', 'object', 'description', 'evidence_ref',
                  'recommendation_category', 'domain_note', 'condicion', 'confianza', 'ocurrencias']),
    ('finding_items', ['item_id', 'finding_id', 'check', 'severity', 'device_id', 'object', 'description', 'file',
                       'line', 'evidence_ref', 'recommendation_category', 'domain_note', 'confianza']),
    ('checks_coverage', ['device_id', 'check', 'evaluated', 'reason']),
    ('redactions', ['file', 'line', 'device_id', 'type', 'clasificacion']),
    ('rancid_inventory', ['host', 'type', 'state', 'comment', 'format', 'captured', 'device_id', 'cruce',
                          'source_ref']),
    # --- 1.5.0 (ConfigParser 1.2.0): consolida las IPv4 de las tablas anteriores ---
    ('inventario_ip', ['ip', 'prefix_len', 'tipo', 'rol', 'device_id', 'interfaz', 'vrf', 'mac', 'red', 'dominio',
                       'detalle', 'tabla_origen', 'source_ref']),
])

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


# =============================================================================
# UTILIDADES GENERALES
# =============================================================================

def fs_path(path):
    """Devuelve una ruta utilizable en Windows aunque supere 260 caracteres.

    En Windows siempre usa la forma extendida (\\\\?\\): una carpeta corta puede contener archivos
    cuya ruta completa sí pasa del límite (por ejemplo, carpetas sincronizadas con OneDrive).
    """
    if os.name == 'nt':
        if path.startswith('\\\\?\\'):
            return path
        ap = os.path.abspath(path)
        if ap.startswith('\\\\'):
            return '\\\\?\\UNC\\' + ap[2:]
        return '\\\\?\\' + ap
    return path


def sha256_file(path):
    """SHA-256 de un archivo, leído en bloques."""
    h = hashlib.sha256()
    with open(fs_path(path), 'rb') as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def norm_space(text):
    """Colapsa espacios en blanco."""
    return ' '.join(text.split())


def si_no(value):
    """Convierte un booleano en 'si'/'no' ('' si es None)."""
    if value is None:
        return ''
    return 'si' if value else 'no'


def to_int(value, default=None):
    """Convierte a entero quitando separadores de miles; default si no se puede."""
    if value is None:
        return default
    s = str(value).strip().replace(',', '').replace('_', '')
    if not s:
        return default
    try:
        return int(s)
    except ValueError:
        try:
            return int(float(s))
        except (ValueError, OverflowError):
            return default


FAILOVER_PROMPT_SEGMENTS = ('pri', 'sec', 'act', 'stby', 'primary', 'secondary', 'active', 'standby')
DOMAIN_SUFFIXES = ('local', 'lan', 'com', 'net', 'org', 'corp', 'int', 'internal', 'intra', 'home', 'mx', 'edu',
                   'gov', 'gob', 'io', 'co', 'us', 'es', 'ar', 'cl', 'br', 'pe', 'example', 'test', 'localdomain')


def host_key(name):
    """device_id: hostname en minúsculas, sin dominio ni sufijo de failover. El contexto de un ASA multicontexto
    ('fw/CLIENTE-A') es parte del equipo: cada contexto es un firewall distinto ('fw_cliente-a')."""
    if not name:
        return ''
    n = name.strip().strip('"\'')
    parts = n.split('/')
    n = parts[0]
    ctx = [p for p in parts[1:] if p and p.lower() not in FAILOVER_PROMPT_SEGMENTS]
    if not re.match(r'^\d+\.\d+\.\d+\.\d+$', n) and '.' in n:
        head, _, dom = n.partition('.')
        # Se quita el dominio solo si lo que sigue tiene forma de dominio ('sw1.lab.example', 'sw1.local')
        if '.' in dom or dom.lower() in DOMAIN_SUFFIXES:
            n = head
    key = n.lower()
    if ctx:
        key += '_' + ctx[0].lower()
    return key


def ref(file_name, line_start, line_end=None):
    """Referencia de evidencia archivo:línea o archivo:inicio-fin."""
    if line_end is None or line_end == line_start:
        return '%s:%s' % (file_name, line_start)
    return '%s:%s-%s' % (file_name, line_start, line_end)


def strip_version_zeros(version):
    """17.15.03 -> 17.15.3 (sin ceros a la izquierda por componente)."""
    parts = version.split('.')
    out = []
    for p in parts:
        out.append(re.sub(r'^0+(\d)', r'\1', p))
    return '.'.join(out)


MONTHS = {'jan': 1, 'feb': 2, 'mar': 3, 'apr': 4, 'may': 5, 'jun': 6, 'jul': 7, 'aug': 8, 'sep': 9,
          'oct': 10, 'nov': 11, 'dec': 12}


def normalize_cisco_timestamp(text):
    """'09:12:44.120 UTC Nov 20 2026' o '17:42:42 EST Wed Nov 25 2026' -> '2026-11-20 09:12:44 UTC'."""
    m = re.search(r'(\d{1,2}):(\d{2}):(\d{2})(?:\.\d+)?\s+(\S+)\s+(?:[A-Za-z]{3}\s+)?([A-Za-z]{3})\s+(\d{1,2})\s+(\d{4})',
                  text)
    if not m:
        return text.strip()
    hh, mi, ss, tz, mon, day, year = m.groups()
    mon_n = MONTHS.get(mon.lower()[:3])
    if not mon_n:
        return text.strip()
    return '%s-%02d-%02d %02d:%s:%s %s' % (year, mon_n, int(day), int(hh), mi, ss, tz)


# =============================================================================
# UTILIDADES IPv4
# =============================================================================

IPV4_RE = re.compile(
    r'(?<![\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?!\d|\.\d)')
IPV4_FULL_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')


def find_ipv4(text):
    """Lista de IPv4 que aparecen en un texto (mismo criterio que la seudonimización)."""
    return IPV4_RE.findall(text)


def ip_to_int(ip):
    """IPv4 punteada -> entero (None si no es válida)."""
    try:
        return int(ipaddress.IPv4Address(ip))
    except (ipaddress.AddressValueError, ValueError):
        return None


def is_contiguous_mask(ip):
    """True si es una máscara de unos contiguos (incluye 0.0.0.0 y 255.255.255.255)."""
    v = ip_to_int(ip)
    if v is None:
        return False
    inv = (~v) & 0xFFFFFFFF
    return (inv & (inv + 1)) == 0


def is_contiguous_wildcard(ip):
    """True si es una wildcard de ceros contiguos (0.0.0.255, 0.0.0.3, ...)."""
    v = ip_to_int(ip)
    if v is None:
        return False
    return (v & (v + 1)) == 0


def mask_to_len(mask):
    """Máscara punteada o hexadecimal (0xffffff00) -> longitud de prefijo."""
    if mask is None:
        return None
    m = str(mask).strip()
    if m.lower().startswith('0x'):
        try:
            v = int(m, 16)
        except ValueError:
            return None
    else:
        v = ip_to_int(m)
        if v is None:
            return None
    inv = (~v) & 0xFFFFFFFF
    if (inv & (inv + 1)) != 0:
        return None
    return bin(v).count('1')


def len_to_mask(length):
    """Longitud de prefijo -> máscara punteada."""
    v = (0xFFFFFFFF << (32 - int(length))) & 0xFFFFFFFF if int(length) > 0 else 0
    return str(ipaddress.IPv4Address(v))


def classful_len(addr):
    """Largo de la red con clase (A /8, B /16, C /24; 32 para D/E): así resume IOS las subredes en 'show ip route'."""
    try:
        first = int(addr.split('.')[0])
    except (ValueError, AttributeError):
        return 32
    return 8 if first < 128 else (16 if first < 192 else (24 if first < 224 else 32))


def make_net(addr, mask_or_len=None):
    """Construye un IPv4Network tolerante (None si no se puede)."""
    try:
        if mask_or_len is None:
            if '/' in addr:
                return ipaddress.IPv4Network(addr, strict=False)
            return ipaddress.IPv4Network(addr + '/32', strict=False)
        if isinstance(mask_or_len, int) or str(mask_or_len).isdigit():
            return ipaddress.IPv4Network('%s/%s' % (addr, mask_or_len), strict=False)
        plen = mask_to_len(mask_or_len)
        if plen is None:
            # Wildcard (IOS): 0.0.0.255
            if is_contiguous_wildcard(mask_or_len):
                plen = 32 - bin(ip_to_int(mask_or_len)).count('1')
            else:
                return None
        return ipaddress.IPv4Network('%s/%s' % (addr, plen), strict=False)
    except (ValueError, ipaddress.AddressValueError, ipaddress.NetmaskValueError):
        return None


def is_ipv4(text):
    """True si el texto es una IPv4 válida."""
    return bool(text) and bool(IPV4_FULL_RE.match(text)) and ip_to_int(text) is not None


# =============================================================================
# COMPARACIÓN DE COMANDOS CON ABREVIATURAS
# =============================================================================

def _tokenize_cmd(cmd):
    """Separa el comando base del filtro '|' y lo divide en palabras."""
    base, _, filt = cmd.partition('|')
    return base.strip().split(), filt.strip()


def _spec_word_match(token, spec):
    """Compara una palabra del comando contra 'palabra:n' (abreviable a n letras) o literal."""
    t = token.lower()
    if spec == '<ARG>':
        return True
    if ':' in spec:
        word, n = spec.rsplit(':', 1)
        n = int(n)
        return len(t) >= n and word.startswith(t)
    if '|' in spec:
        return t in spec.split('|')
    return t == spec


def command_matches(cmd_tokens, spec):
    """True si las palabras del comando cumplen la especificación.

    La especificación es una cadena de palabras: 'show:2 ip:2 route:2 vrf:1 <ARG>'.
    'palabra:n' acepta abreviaturas de al menos n letras; '<ARG>' es un argumento
    cualquiera; '<REST>' acepta cero o más palabras restantes; '?' al final de una
    palabra la vuelve opcional.
    """
    specs = spec.split()

    def rec(i, j):
        if j == len(specs):
            return i == len(cmd_tokens)
        s = specs[j]
        if s == '<REST>':
            return True
        optional = s.endswith('?')
        core = s[:-1] if optional else s
        if i < len(cmd_tokens) and _spec_word_match(cmd_tokens[i], core):
            if rec(i + 1, j + 1):
                return True
        if optional:
            return rec(i, j + 1)
        return False

    return rec(0, 0)

# =============================================================================
# ENTRADAS: DESCUBRIMIENTO, CLASIFICACIÓN Y DECODIFICACIÓN (sección 5.1, 5.2)
# =============================================================================

class FileInfo(object):
    """Metadatos de un archivo de entrada (una fila de files.csv)."""

    def __init__(self, name, path):
        self.name = name
        self.path = path
        self.size = 0
        self.sha256 = ''
        self.encoding = ''
        self.codec = None
        self.line_endings = ''
        self.ends_with_newline = True
        self.message_cites_input = False   # 1.6.0 (D25): el mensaje cita la entrada (no va a la consola)
        self.status = ''
        self.devices = set()
        self.images_ignored = 0
        self.message = ''
        self.kind = ''          # text, docx, fmc_csv, ...
        self.rows = 0
        self.ansi_removed = 0
        self.pager_removed = 0
        self.timestamps_removed = 0
        self.annotations_removed = 0   # líneas de anotación de la herramienta de captura (#### X [fecha] ...)
        self.commands_rejoined = 0     # comandos separados de su prompt que se reunieron con él
        self.commands_rebuilt = []     # (eco incompleto, comando reconstruido, línea)
        self.modifying_commands = []   # (comando, línea): la captura incluyó comandos que modifican el equipo
        self.docx_lines = None
        self.docx_tables = []


def _is_hidden(path, name):
    """Archivos ocultos: nombre con punto inicial, temporales de Office (~$) o atributo oculto."""
    if name.startswith('.') or name.startswith('~$'):
        return True
    try:
        st = os.stat(fs_path(path))
        attrs = getattr(st, 'st_file_attributes', 0)
        if attrs & getattr(stat, 'FILE_ATTRIBUTE_HIDDEN', 2):
            return True
    except OSError:
        return False
    return False


def _is_within(path, parent):
    """True si path está dentro de parent (o es el mismo)."""
    if not parent:
        return False
    p = os.path.normcase(os.path.abspath(path))
    q = os.path.normcase(os.path.abspath(parent))
    return p == q or p.startswith(q.rstrip('\\/') + os.sep)


def discover_inputs(paths, output_dir):
    """Recorre archivos y directorios (recursivo, sin ocultos). Devuelve [(nombre, ruta)] ordenado."""
    found = []
    for p in paths:
        ap = os.path.abspath(p)
        if os.path.isdir(fs_path(ap)):
            if _is_within(output_dir, ap) and os.path.normcase(ap) == os.path.normcase(os.path.abspath(output_dir)):
                raise FatalError('El directorio de entrada no puede ser el mismo que --output.')
            if _is_within(ap, output_dir) and os.path.normcase(ap) != os.path.normcase(os.path.abspath(output_dir)):
                raise FatalError('Un directorio de entrada está dentro de --output; use otro directorio de salida.')
            for root, dirs, files in os.walk(fs_path(ap)):
                kept = []
                for d in sorted(dirs):
                    full = os.path.join(root, d)
                    if _is_hidden(full, d) or _is_within(full.replace('\\\\?\\', ''), output_dir):
                        continue
                    if _is_link_or_junction(full.replace('\\\\?\\', '')):
                        continue   # no se siguen enlaces ni uniones (bucles, salidas a otras carpetas)
                    kept.append(d)
                dirs[:] = kept
                for f in sorted(files):
                    full = os.path.join(root, f)
                    if _is_hidden(full, f):
                        continue
                    plain = full[4:] if full.startswith('\\\\?\\') else full
                    rel = os.path.relpath(plain, ap).replace(os.sep, '/')
                    found.append((rel, plain))
        elif os.path.isfile(fs_path(ap)):
            if _is_within(ap, output_dir):
                raise FatalError('Un archivo de entrada está dentro de --output; use otro directorio de salida.')
            found.append((os.path.basename(ap), ap))
        else:
            raise FatalError('No existe la entrada indicada (%s).' % os.path.basename(ap))
    found.sort(key=lambda x: (x[0].lower(), x[0]))
    seen = {}
    result = []
    for name, path in found:
        name = name.replace(';', '_')   # ';' separa referencias archivo:línea en las tablas
        key = name.lower()
        if key in seen:
            seen[key] += 1
            base, ext = os.path.splitext(name)
            name = '%s__%d%s' % (base, seen[key], ext)
        else:
            seen[key] = 1
        result.append((name, path))
    return result


def _detect_bom(head):
    """Devuelve (codec, nombre) según BOM, o (None, None)."""
    if head.startswith(b'\xff\xfe\x00\x00'):
        return 'utf-32', 'utf-32-le'
    if head.startswith(b'\x00\x00\xfe\xff'):
        return 'utf-32', 'utf-32-be'
    if head.startswith(b'\xef\xbb\xbf'):
        return 'utf-8-sig', 'utf-8-bom'
    if head.startswith(b'\xff\xfe'):
        return 'utf-16', 'utf-16-le'
    if head.startswith(b'\xfe\xff'):
        return 'utf-16', 'utf-16-be'
    return None, None


def _guess_utf16_without_bom(sample):
    """Heurística: muchos NUL en posiciones alternas indican UTF-16 sin BOM."""
    if len(sample) < 16:
        return None
    even = sample[0::2]
    odd = sample[1::2]
    z_even = even.count(0) / float(len(even))
    z_odd = odd.count(0) / float(len(odd))
    if z_odd > 0.4 and z_even < 0.05:
        return 'utf-16-le'
    if z_even > 0.4 and z_odd < 0.05:
        return 'utf-16-be'
    return None


def _decode_stats(path, codec, errors):
    """Decodifica en flujo y cuenta caracteres inválidos y finales de línea.

    Devuelve dict con total, bad, crlf, lf, cr y ends_with_newline. Lanza
    UnicodeDecodeError si errors='strict' y el contenido no es válido.
    """
    dec = codecs.getincrementaldecoder(codec)(errors=errors)
    total = bad = crlf = lf = cr = 0
    pending_cr = False
    last_char = ''
    with open(fs_path(path), 'rb') as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            final = not chunk
            text = dec.decode(chunk, final=final)
            if pending_cr:
                text = '\r' + text
                pending_cr = False
            if text.endswith('\r') and not final:
                text = text[:-1]
                pending_cr = True
            if text:
                total += len(text)
                bad += text.count('�') + text.count('\x00')
                n_crlf = text.count('\r\n')
                crlf += n_crlf
                lf += text.count('\n') - n_crlf
                cr += text.count('\r') - n_crlf
                last_char = text[-1]
            if final:
                break
    if pending_cr:
        cr += 1
        last_char = '\r'
    return {'total': total, 'bad': bad, 'crlf': crlf, 'lf': lf, 'cr': cr,
            'ends_with_newline': last_char in ('\n', '\r') or total == 0}


def sniff_text_file(info):
    """Primera pasada sobre un archivo de texto/CSV: codificación, finales de línea, corrupción."""
    with open(fs_path(info.path), 'rb') as fh:
        head = fh.read(4096)
    codec, name = _detect_bom(head)
    if codec is None:
        guess = _guess_utf16_without_bom(head)
        if guess:
            codec, name = ('utf-16-le' if guess == 'utf-16-le' else 'utf-16-be'), guess
    stats = None
    if codec is None:
        try:
            stats = _decode_stats(info.path, 'utf-8', 'strict')
            codec, name = 'utf-8', 'utf-8'
        except UnicodeDecodeError:
            codec, name = 'cp1252', 'cp1252'
    if stats is None:
        stats = _decode_stats(info.path, codec, 'replace')
    info.codec = codec
    info.encoding = name
    if stats['cr'] > stats['lf'] + stats['crlf'] and stats['lf'] + stats['crlf'] <= 2:
        info.line_endings = 'CR'   # CR solo como fin de línea (aunque el archivo termine con un LF)
    elif stats['crlf'] and not stats['lf']:
        info.line_endings = 'CRLF'
    elif stats['lf'] and not stats['crlf']:
        info.line_endings = 'LF'
    elif stats['lf'] and stats['crlf']:
        info.line_endings = 'mixed'
    elif stats['cr']:
        info.line_endings = 'CR'
    else:
        info.line_endings = 'none'
    info.ends_with_newline = stats['ends_with_newline']
    if stats['total'] and stats['bad'] / float(stats['total']) > 0.01:
        return False
    return True


def iter_file_lines(info):
    """Itera (número_de_línea, texto, terminó_en_salto) en flujo, normalizando finales a \\n."""
    if info.docx_lines is not None:
        n = len(info.docx_lines)
        for i, line in enumerate(info.docx_lines, 1):
            yield i, line, i < n or True
        return
    newline = '\r' if info.line_endings == 'CR' else '\n'
    with open(fs_path(info.path), 'rb') as fb:
        tw = io.TextIOWrapper(fb, encoding=info.codec, errors='replace', newline=newline)
        n = 0
        for line in tw:
            n += 1
            ended = line.endswith(newline)
            if ended:
                line = line[:-1]
            if newline == '\n' and line.endswith('\r'):
                line = line[:-1]
            yield n, line, ended


W_NS = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'


def _docx_paragraph_text(p, skip_textboxes=False):
    """Texto de un párrafo w:p: w:t, w:tab -> tabulador, w:br/w:cr -> salto de línea."""
    parts = []
    inner = set()
    if skip_textboxes:
        for tb in p.iter(W_NS + 'txbxContent'):
            inner.update(id(x) for x in tb.iter())
    for el in p.iter():
        if id(el) in inner:
            continue
        tag = el.tag
        if tag == W_NS + 't':
            parts.append(el.text or '')
        elif tag == W_NS + 'tab':
            parts.append('\t')
        elif tag in (W_NS + 'br', W_NS + 'cr'):
            parts.append('\n')
        elif tag == W_NS + 'noBreakHyphen':
            parts.append('-')   # 1.2.5: guion no separable de Word ('C9200L-48P' no pierde el guion)
    return ''.join(parts)


def _docx_body_lines(element, out, tables):
    """Recorre el cuerpo en orden: párrafos y tablas (una línea por fila, celdas separadas por tabulador)."""
    for child in list(element):
        if child.tag == W_NS + 'p':
            boxes = list(child.iter(W_NS + 'txbxContent'))
            if boxes:
                # Captura pegada en un cuadro de texto: una línea por párrafo del cuadro (no se colapsa)
                own = _docx_paragraph_text(child, skip_textboxes=True)
                if own.strip():
                    out.extend(own.split('\n'))
                for tb in boxes[:1]:
                    _docx_body_lines(tb, out, tables)
                continue
            out.extend(_docx_paragraph_text(child).split('\n'))
        elif child.tag == W_NS + 'tbl':
            start = len(out)
            rows = []
            for tr in child.iter(W_NS + 'tr'):
                cells = []
                tcs = tr.findall(W_NS + 'tc')
                if len(tcs) == 1:
                    # Captura pegada en una tabla de una columna: una línea por párrafo (no se colapsa)
                    for p in tcs[0].findall(W_NS + 'p'):
                        out.extend(_docx_paragraph_text(p).split('\n'))
                    continue
                for tc in tcs:
                    texts = [_docx_paragraph_text(p) for p in tc.findall(W_NS + 'p')]
                    cells.append(' '.join(t for t in texts if t).replace('\n', ' '))
                out.append('\t'.join(cells))
                rows.append(cells)
            tables.append((start, rows))
        elif child.tag in (W_NS + 'sdt', W_NS + 'sdtContent', W_NS + 'customXml', W_NS + 'smartTag'):
            _docx_body_lines(child, out, tables)


RTF_SKIP_DESTINATIONS = frozenset((
    'fonttbl', 'colortbl', 'stylesheet', 'info', 'pict', 'header', 'footer', 'headerl', 'headerr', 'headerf',
    'footerl', 'footerr', 'footerf', 'listtable', 'listoverridetable', 'rsidtbl', 'generator', 'xmlnstbl',
    'themedata', 'colorschememapping', 'datastore', 'latentstyles', 'object', 'fldinst', 'filetbl', 'revtbl',
    'operator', 'author', 'title', 'company', 'pgdsctbl', 'mmathPr'))
RTF_SPECIAL = {'bullet': '\u2022', 'emdash': '\u2014', 'endash': '\u2013', 'lquote': '\u2018', 'rquote': '\u2019',
               'ldblquote': '\u201c', 'rdblquote': '\u201d', 'emspace': ' ', 'enspace': ' ', 'qmspace': ' '}
RTF_MAX_BYTES = 64 * 1024 * 1024


def rtf_to_lines(data):
    """Texto plano de un RTF (Word, WordPad, MobaXterm, SecureCRT...), solo con la biblioteca estándar.

    Respeta \\par/\\line (salto de línea), \\tab, \\'hh (página de códigos del documento), \\uN con su
    carácter alternativo, y descarta tablas de fuentes y colores, imágenes y destinos ignorables (\\*)."""
    text = data.decode('latin-1')
    out = []
    n = len(text)
    i = 0
    skip = False          # grupo descartado (tabla de fuentes, imagen, destino \\*)
    uc = 1                # caracteres alternativos tras \\uN
    pending_skip = 0      # alternativos que faltan por saltar
    codec = 'cp1252'
    stack = []
    while i < n:
        ch = text[i]
        if ch == '{':
            stack.append((skip, uc))
            i += 1
            continue
        if ch == '}':
            if stack:
                skip, uc = stack.pop()
            pending_skip = 0
            i += 1
            continue
        if ch == '\\':
            nxt = text[i + 1] if i + 1 < n else ''
            if nxt in '{}\\':
                i += 2
                if pending_skip:
                    pending_skip -= 1
                elif not skip:
                    out.append(nxt)
                continue
            if nxt == "'":
                hx = text[i + 2:i + 4]
                i += 4
                if pending_skip:
                    pending_skip -= 1
                    continue
                if not skip:
                    try:
                        out.append(bytes([int(hx, 16)]).decode(codec, 'replace'))
                    except ValueError:
                        pass
                continue
            if nxt == '*':
                skip = True
                i += 2
                continue
            if nxt in '\r\n':
                i += 2
                if not skip:
                    out.append('\n')
                continue
            if nxt == '~':
                i += 2
                if not skip:
                    out.append(' ')
                continue
            if nxt in '-_|:':
                i += 2
                if not skip and nxt == '_':
                    out.append('-')
                continue
            j = i + 1
            while j < n and text[j].isalpha() and j - i <= 32:
                j += 1
            word = text[i + 1:j]
            k = j
            if k < n and text[k] == '-':
                k += 1
            while k < n and text[k].isdigit() and k - j <= 10:
                k += 1
            param = text[j:k]
            if k < n and text[k] == ' ':
                k += 1  # el espacio que delimita la palabra de control no es texto
            i = k
            if not word:
                i = j + 1 if j == i + 1 else j
                continue
            if word == 'bin':
                try:
                    i = k + max(0, int(param or 0))   # datos binarios: se saltan N bytes
                except ValueError:
                    pass
                continue
            if word in RTF_SKIP_DESTINATIONS:
                skip = True
                continue
            if skip:
                continue
            if word in ('par', 'line', 'row', 'sect', 'page'):
                out.append('\n')
            elif word in ('tab', 'cell'):
                out.append('\t')
            elif word == 'u' and param:
                try:
                    v = int(param)
                except ValueError:
                    continue
                v = v + 65536 if v < 0 else v
                out.append(chr(v) if 0 < v <= 0x10FFFF else '?')
                pending_skip = uc
            elif word == 'uc' and param:
                try:
                    uc = int(param)
                except ValueError:
                    pass
            elif word == 'ansicpg' and param:
                cand = 'cp' + param.lstrip('-')
                try:
                    codecs.lookup(cand)
                    codec = cand
                except LookupError:
                    pass
            elif word in RTF_SPECIAL:
                out.append(RTF_SPECIAL[word])
            continue
        i += 1
        if ch in '\r\n':
            continue
        if pending_skip:
            pending_skip -= 1
            continue
        if not skip and ch != '\x00':
            out.append(ch)
    joined = ''.join(out)
    # Caracteres fuera del plano básico (emoji): Word los escribe como dos \uN (par sustituto). Se combinan, y un
    # sustituto suelto se reemplaza (UTF-8 no puede escribirlo).
    joined = joined.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'replace')
    lines = joined.split('\n')
    while lines and not lines[-1].strip():
        lines.pop()
    return [x.rstrip() for x in lines]


def extract_rtf(info):
    """Extrae el texto de un RTF (cualquier extensión: .rtf, .doc guardado como RTF, exportes de terminal)."""
    with open(fs_path(info.path), 'rb') as fh:
        data = fh.read(RTF_MAX_BYTES + 1)
    if len(data) > RTF_MAX_BYTES:
        raise ValueError('RTF demasiado grande')
    info.docx_lines = rtf_to_lines(data)
    info.docx_tables = []
    info.encoding = 'rtf'


def extract_docx(info):
    """Extrae el texto de un .docx con zipfile + xml.etree. Cuenta imágenes ignoradas."""
    with zipfile.ZipFile(fs_path(info.path)) as zf:
        names = zf.namelist()
        info.images_ignored = sum(1 for n in names if n.startswith('word/media/') and not n.endswith('/'))
        if 'word/document.xml' not in names:
            raise ValueError('docx sin word/document.xml')
        zi = zf.getinfo('word/document.xml')
        if zi.file_size > DOCX_MAX_MEMBER_BYTES:
            raise ValueError('docx demasiado grande')
        data = zf.read('word/document.xml')
    root = ET.fromstring(data)
    body = root.find(W_NS + 'body')
    lines = []
    tables = []
    if body is not None:
        _docx_body_lines(body, lines, tables)
    info.docx_lines = lines
    info.docx_tables = tables
    info.encoding = 'utf-8 (docx)'
    info.line_endings = 'docx'
    info.ends_with_newline = True


# =============================================================================
# LIMPIEZA DE LÍNEAS (sección 5.3)
# =============================================================================

ANSI_OSC_RE = re.compile(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?')
ANSI_CSI_RE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
# ESC ( B (juego de caracteres), ESC > / ESC = (teclado de 'less'), CSI cortada al final de la línea, ESC suelto
ANSI_OTHER_RE = re.compile(r'\x1b(?:[()*+\-./][A-Za-z0-9@<=>]|\[[0-?]*[ -/]*$|[@-Z\\-_=>])?')
CONTROL_CHARS_RE = re.compile(r'[\x00-\x07\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]')
PAGER_ERASE_RE = re.compile(r' ?(?:--More--|-- More --|<--- More --->)(?: or \(q\)uit)? ?\x08+ *\x08*')
PAGER_RE = re.compile(
    r'<--- More --->|\s?--More--(?: or \(q\)uit)?\s?|-- More --|Press any key to continue'
    r'(?:\s*\(Q to quit\)|,? or q to quit)?|\(?\b[Qq] to quit\)?')
TIMESTAMP_PREFIX_RE = re.compile(r'^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] ')


def _apply_backspaces(line):
    """Aplica retrocesos: cada \\b borra el carácter anterior."""
    out = []
    for ch in line:
        if ch == '\x08':
            if out:
                out.pop()
        else:
            out.append(ch)
    return ''.join(out)


def clean_line(line, stats):
    """Limpia una línea: ANSI, retrocesos, \\r intermedios, paginadores y marca de tiempo.

    Devuelve (texto_limpio, marca_de_tiempo_o_None). stats es un FileInfo para contar.
    """
    if '﻿' in line:
        line = line.replace('﻿', '')   # BOM de una segunda captura concatenada en el mismo archivo
    if ' ' in line or ' ' in line or ' ' in line:
        # Espacios duros que Word inserta al pegar salidas: se tratan como espacios normales
        line = line.replace(' ', ' ').replace(' ', ' ').replace(' ', ' ')
    if '\x1b' in line:
        new = ANSI_OSC_RE.sub('', line)
        new = ANSI_CSI_RE.sub('', new)
        new = ANSI_OTHER_RE.sub('', new)
        if new != line:
            stats.ansi_removed += 1
        line = new
    if '\x08' in line:
        if 'More' in line:
            line, k = PAGER_ERASE_RE.subn('', line)
            stats.pager_removed += k
        line = _apply_backspaces(line)
    if CONTROL_CHARS_RE.search(line):
        line = CONTROL_CHARS_RE.sub('', line)   # NUL, BEL y otros caracteres de control de la terminal
    if '\r' in line:
        chosen = ''
        for seg in reversed(line.split('\r')):
            if seg.strip():
                chosen = seg
                break
        line = chosen
    if 'More' in line or 'Press any key' in line or 'to quit' in line:
        new, k = PAGER_RE.subn('', line)
        if k:
            stats.pager_removed += k
            line = new.rstrip() if not new.strip() else new
    ts = None
    if line.startswith('['):
        m = TIMESTAMP_PREFIX_RE.match(line)
        if m:
            ts = m.group(1)
            line = line[m.end():]
            stats.timestamps_removed += 1
    return line, ts


# =============================================================================
# REDACCIÓN DE SECRETOS (sección 6)
# =============================================================================

_V = r'(?P<v>(?!<REDACTED)(?!\d+\s+<REDACTED)[^\s]+)'
_VQ = r'(?P<v>(?![\'"]?<REDACTED)(?:\'[^\']*\'|"[^"]*"|[^\s]+))'
_T = r'(?:(?P<t>\d)\s+)?'


def _VR(stops=''):
    """Valor hasta el fin de línea (IOS toma el resto de la línea como contraseña o llave), entre comillas o no,
    que se detiene antes de las palabras clave finales indicadas (ASA: '... encrypted privilege 15')."""
    if stops:
        tail = r'(?:[ \t]+(?!(?:%s)\b)\S+)*' % stops
        end = r'(?=[ \t]*$|[ \t]+(?:%s)\b)' % stops
    else:
        tail = r'(?:[ \t]+\S+)*'
        end = r'(?=[ \t]*$)'
    return (r'(?P<v>(?![\'"]?<REDACTED)(?!\d+\s+<REDACTED)(?:"[^"]*"(?=[ \t]|$)|\'[^\']*\'(?=[ \t]|$)|\S+'
            + tail + r'))' + end)


def storage_type(t, value, line):
    """Clasifica el almacenamiento de una credencial antes de redactarla (para MG-07)."""
    if t is not None:
        return 'tipo_%s' % t
    v = (value or '').strip('\'"')
    if v.startswith('$1$'):
        return 'tipo_5'
    if v.startswith('$5$'):
        return 'sha256'
    if v.startswith('$6$'):
        return 'sha512'
    if v.startswith('$8$'):
        return 'tipo_8'
    if v.startswith('$9$'):
        return 'tipo_9'
    if v.startswith('$sha512$'):
        return 'pbkdf2' if re.search(r'\bpbkdf2\b', line) else 'sha512'
    if v.startswith(('$2y$', '$2a$', '$2b$')):
        return 'bcrypt'
    if re.search(r'\bpbkdf2\b', line):
        return 'pbkdf2'
    if re.search(r'\s(?:encrypted|nt-encrypted)\b', line):
        return 'md5'
    return 'texto_claro'


class RedactionRule(object):
    """Regla de redacción: reemplaza solo el grupo 'v' por <REDACTED:tipo>.

    'shape' clasifica el valor antes de redactar: devuelve 'secreto' (se redacta) u otra clasificación
    ('referencia_archivo', 'valor_fijo'), en cuyo caso la línea queda igual y solo se registra la clasificación.
    """

    def __init__(self, rtype, pattern, families, context=None, cred=None, flags=0, storage_fixed=None, shape=None):
        self.rtype = rtype
        self.regex = re.compile(pattern, flags)
        self.families = families
        self.context = context
        self.cred = cred
        self.storage_fixed = storage_fixed
        self.shape = shape


# Clasificaciones de redactions.csv (sección 1.2 de la v1.2.0)
CLASS_SECRET = 'secreto'
CLASS_FILE_REF = 'referencia_archivo'
CLASS_FIXED = 'valor_fijo'
CLASS_PUBLIC_BLOCK = 'bloque_publico'

WG_KEY_RE = re.compile(r'^[A-Za-z0-9+/]{43}=$')
FIXED_SECRET_VALUES = ('none', 'disable', 'disabled', 'enable', 'enabled', 'default')


def _shape_key_or_path(value):
    """Llave privada (WireGuard u otra): secreto solo si tiene forma de llave; una ruta es referencia a archivo."""
    v = value.strip('\'"')
    if v.startswith('/') or re.match(r'^[A-Za-z]:[\\/]', v) or re.search(r'\.(?:key|pem|priv|der)$', v, re.I):
        return CLASS_FILE_REF
    if v.lower() in FIXED_SECRET_VALUES:
        return CLASS_FIXED
    return CLASS_SECRET


def _shape_fixed(value):
    """Palabras fijas ('storage-key none') no son secretos."""
    return CLASS_FIXED if value.strip('\'"').lower() in FIXED_SECRET_VALUES else CLASS_SECRET


def _ctx_aaa_server(red):
    top = red.top_line
    return bool(re.match(r'^(?:aaa-server\s+\S+.*\bhost\b|tacacs\s+server\b|radius\s+server\b|'
                         r'tacacs-server\s+host\b|radius-server\s+host\b)', top))


def _ctx_line(red):
    return red.top_line.startswith('line ')


def _ctx_config_generic(red):
    if not red.in_config:
        return False
    s = red.current_line.strip().lower()
    for prefix in ('description', 'remark', 'alias', 'banner', 'name ', 'names', 'object', 'network-object',
                   'group-object', 'aaa ', 'no ', 'service ', 'password encryption', 'password-policy',
                   'password-management', 'security passwords', 'snmp-server enable', 'ip ospf authentication key-chain',
                   'access-list', 'crypto key', 'ssh ', 'authentication ', 'username', 'enable '):
        if s.startswith(prefix):
            return False
    if re.match(r'^\S+\s+remark\b', s) or ' description ' in s:
        return False
    return True


def _ctx_not_asa(red):
    """La forma 'snmp-server host <host> <comunidad>' no existe en el ASA (allí siempre va 'community')."""
    return not red.asa


def _ctx_not_descr(red):
    """Las reglas sin ancla no actúan sobre descripciones, comentarios ni banners."""
    s = red.current_line.lstrip().lower()
    return not (s.startswith(('description', 'remark', 'banner', 'alias', '!', 'name ')) or ' description ' in s or
                re.match(r'^\S+\s+remark\b', s))


def _ctx_routeros_snmp(red):
    return 'snmp community' in red.cmd_lower or 'snmp/community' in red.cmd_lower or \
        red.ros_section.startswith('/snmp community') or red.ros_section.startswith('/snmp/community')


def _ctx_edgeos_config(red):
    line = red.current_line
    s = line.lstrip()
    if ' description ' in s or s.startswith('description '):
        return False
    if red.family == 'edgeos':
        return line.startswith('set ') or red.in_config
    return line.startswith('set ')


CISCO = ('cisco', 'clish', None)
_I = re.I
# Palabras clave que pueden seguir a una contraseña o llave en la misma línea (ASA, NX-OS): el valor termina antes.
_STOP_USER = r'encrypted|nt-encrypted|pbkdf2|privilege|role|mschap|expire|view|attributes'
_STOP_AAA = (r'authentication|accounting|timeout|retransmit|port|auth-port|acct-port|single-connection|test|'
             r'directed-request|key-wrap|ignore-acct-port|ignore-auth-port')
# Valor de autenticación FHRP: hasta el fin de línea, sin tomar 'md5'/'text'/'key-chain' como valor.
_VFHRP = (r'(?P<v>(?![\'"]?<REDACTED)(?!\d+\s+<REDACTED)(?!(?:md5|text|key-chain|key-string)(?:\s|$))'
          r'\S+(?:[ \t]+(?!(?:timeout|compatibility)\b)\S+)*)(?=[ \t]*$|[ \t]+(?:timeout|compatibility)\b)')
REDACTION_RULES = [
    # --- Cisco IOS / IOS-XE / NX-OS / ASA / FTD (sin distinguir mayúsculas: plantillas y comandos tecleados) ---
    RedactionRule('enable_secret', r'^\s*enable\s+(?:algorithm-type\s+\S+\s+)?(?:secret|password)\s+'
                  r'(?:level\s+\d+\s+)?' + _T + _VR(r'encrypted|pbkdf2|level'), CISCO, cred='login', flags=_I),
    RedactionRule('user_password', r'^\s*username\s+\S+(?:\s+\S+)*?\s+(?:secret|password)\s+'
                  r'(?:(?:hash|plain|encrypted)\s+)?' + _T + _VR(_STOP_USER), CISCO, cred='login', flags=_I),
    # ASA 8.x-9.6: contraseña de acceso por telnet/ssh ('passwd <hash> encrypted')
    RedactionRule('line_password', r'^\s*passwd\s+' + _V, CISCO, cred='login', flags=_I),
    RedactionRule('key_string', r'(?<![\w-])key-string\s+' + _T +
                  r'(?P<v>(?!<REDACTED)(?!\d+\s+<REDACTED)\S.*?)\s*$', CISCO, context=_ctx_not_descr, cred='key',
                  flags=_I),
    RedactionRule('aaa_server_key', r'^\s+key\s+' + _T + _VR(_STOP_AAA), CISCO, context=_ctx_aaa_server, cred='key',
                  flags=_I),
    RedactionRule('aaa_server_key', r'^\s*(?:tacacs-server|radius-server)\s+(?:host\s+\S+\s+(?:\S+\s+)*?)?key\s+'
                  + _T + _VR(_STOP_AAA), CISCO, cred='key', flags=_I),
    RedactionRule('aaa_server_key', r'^\s*aaa-server\s+\S+\s+(?:\(\S+\)\s+)?host\s+\S+\s+key\s+' + _VR(_STOP_AAA),
                  CISCO, cred='key', flags=_I),
    # ASA: clave RADIUS común por servidor (aaa-server ... host -> radius-common-pw)
    RedactionRule('radius_key', r'^\s*radius-common-pw\s+' + _T + _VR(), CISCO, cred='key', flags=_I),
    # IOS: aaa group server -> server-private <ip> [...] key [tipo] <valor>
    RedactionRule('aaa_server_key', r'^\s*server-private\s+\S+\s+(?:\S+\s+)*?key\s+' + _T + _VR(_STOP_AAA), CISCO,
                  cred='key', flags=_I),
    # IOS: contraseñas de cliente FTP/HTTP/SCP/TFTP/rcmd
    RedactionRule('client_password', r'^\s*ip\s+(?:ftp|tftp|scp|rcmd|http\s+client)\s+(?:\S+\s+)*?password\s+'
                  + _T + _V, CISCO, cred='key', flags=_I),
    # RANCID: '!VTP: MD5 digest : 0x..' (digest derivado de la contraseña VTP)
    RedactionRule('vtp_md5_digest', r'^!VTP:\s*MD5 digest\s*:\s*(?P<v>(?!<REDACTED)0x[0-9A-Fa-f]{2}(?:\s+0x[0-9A-Fa-f]{2})*)',
                  CISCO, cred='key'),
    RedactionRule('snmp_community', r'^\s*snmp-server\s+community\s+' + _T + _VQ, CISCO, cred='snmp', flags=_I),
    RedactionRule('snmp_community', r'^\s*snmp-server\s+host\s+.*?\scommunity\s+' + _T + _VQ, CISCO, cred='snmp',
                  flags=_I),
    # snmp-server host <IPv4|IPv6|nombre> [vrf X] [traps|informs] [version 1|2c] <comunidad> (IOS / NX-OS). No aplica
    # al ASA ('snmp-server host <interfaz> <ip|objeto> ... community X', que cubre la regla anterior).
    RedactionRule('snmp_community', r'^\s*snmp-server\s+host\s+\S+\s+(?!.*\bversion\s+3\b)(?!.*\scommunity\s)'
                  r'(?:(?:vrf|use-vrf)\s+\S+\s+)?(?:(?:traps?|informs?)\s+)?(?:version\s+(?:1|2c)\s+)?'
                  r'(?P<v>(?!<REDACTED)(?!(?:use-vrf|source-interface|filter-vrf|udp-port|vrf|version|traps?|informs?|'
                  r'poll|community)(?:\s|$))(?!\d+\.\d+\.\d+\.\d+(?:\s|$))(?![0-9A-Fa-f]*:[0-9A-Fa-f:]*(?:\s|$))\S+)',
                  CISCO, context=_ctx_not_asa, cred='snmp', flags=_I),
    RedactionRule('snmp_user_auth', r'^\s*snmp-server\s+user\s+.*?\sauth\s+(?:md5|sha\S*)\s+(?:encrypted\s+)?' + _V,
                  CISCO, cred='key', flags=_I),
    RedactionRule('snmp_user_priv', r'^\s*snmp-server\s+user\s+.*?\spriv\s+(?:(?:des|3des|aes(?:[- ]?\d+)?)\s+)?'
                  r'(?P<v>(?!<REDACTED)(?!\d+\s+<REDACTED)(?!localizedkey\b)[^\s]+)', CISCO, cred='key', flags=_I),
    RedactionRule('isakmp_key', r'^\s*crypto\s+isakmp\s+key\s+' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('pre_shared_key', r'(?<![<\w-])pre-shared-key\s+(?:(?:local|remote|hex)\s+)?'
                  r'(?:address\s+\S+(?:\s+\d+\.\d+\.\d+\.\d+)?\s+key\s+)?' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('ospf_key', r'\bmessage-digest-key\s+\d+\s+md5\s+' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('ospf_key', r'\bospf\s+authentication-key\s+' + _T + _V, CISCO, cred='key', flags=_I),
    # OSPFv3 con IPsec: 'authentication ipsec spi N sha1 <llave>' y 'encryption ipsec spi N esp <cifrado> <llave> sha1 <llave>'
    RedactionRule('ospf_key', r'\bencryption\s+ipsec\s+spi\s+\d+\s+esp\s+(?:des|3des|aes-cbc(?:\s+\d+)?)\s+' + _T + _V,
                  CISCO, cred='key', flags=_I),
    RedactionRule('ospf_key', r'\b(?:authentication|encryption)\s+ipsec\s+spi\s+\d+\s+.*?\b(?:md5|sha1)\s+' + _T + _V,
                  CISCO, cred='key', flags=_I),
    # Autenticación de primer salto (HSRP, VRRP, GLBP) y NHRP
    RedactionRule('fhrp_auth', r'\b(?:standby|vrrp|glbp)\s+(?:\d+\s+)?authentication\s+(?:text\s+|md5\s+key-string\s+)?'
                  + _T + _VFHRP, CISCO, context=_ctx_not_descr, cred='key', flags=_I),
    RedactionRule('fhrp_auth', r'^\s+authentication\s+(?:text|md5\s+key-string)\s+' + _T + _VFHRP, CISCO, cred='key',
                  flags=_I),
    RedactionRule('nhrp_auth', r'\bip\s+nhrp\s+authentication\s+' + _V, CISCO, context=_ctx_not_descr, cred='key',
                  flags=_I),
    RedactionRule('bgp_password', r'^\s*neighbor\s+\S+\s+password\s+' + _T + _VR(), CISCO, cred='key', flags=_I),
    RedactionRule('line_password', r'^\s+password\s+' + _T + _VR(r'encrypted'), CISCO, context=_ctx_line,
                  cred='login', flags=_I),
    RedactionRule('ppp_password', r'\bppp\s+(?:chap|pap)\s+(?:\S+\s+)*?password\s+' + _T + _V, CISCO, cred='key',
                  flags=_I),
    RedactionRule('wpa_psk', r'\bwpa-psk\s+(?:ascii|hex)\s+' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('failover_key', r'^\s*failover\s+key\s+(?:hex\s+)?' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('ldap_password', r'^\s*ldap-login-password\s+' + _T + _V, CISCO, cred='key', flags=_I),
    RedactionRule('ntp_key', r'^\s*ntp\s+authentication-key\s+\d+\s+(?:md5|sha\d*|cmac\S*)\s+' + _T + _V, CISCO,
                  cred='key', flags=_I),
    # IOS 'password-encrypt' / ASA 'password-encryption <nueva> [<anterior>]'
    RedactionRule('config_key', r'^\s*key\s+config-key\s+password-encrypt(?:ion)?\s+' + _VR(), CISCO, cred='key',
                  flags=_I),
    RedactionRule('storage_key', r'^\s*storage-key\s+' + _V, CISCO, cred='key', shape=_shape_fixed, flags=_I),
    RedactionRule('eigrp_key', r'^\s*authentication\s+key\s+eigrp\s+\d+\s+' + _T + _V, CISCO, cred='key', flags=_I),
    # 'test aaa' en EXEC: la contraseña es un argumento posicional
    RedactionRule('password', r'^\s*test\s+aaa\s+group\s+\S+\s+(?:server\s+\S+\s+)?\S+\s+' + _V, CISCO, cred='key',
                  flags=_I),
    RedactionRule('password', r'^\s*test\s+aaa-server\s+.*?\bpassword\s+' + _V, CISCO, cred='key', flags=_I),
    # authentication-key genérico (OSPF de interfaz, IS-IS, NTP sin algoritmo, etc.)
    RedactionRule('authentication_key', r'(?<![\w-])authentication-key\s+(?:\d+\s+(?=\S+\s+\S))?'
                  r'(?:(?:md5|sha\d*|cmac\S*|hmac\S*)\s+)?' + _T +
                  r'(?P<v>(?!<REDACTED)(?!(?:md5|sha\d*|cmac\S*|hmac\S*)(?:\s|$))(?!\d+\s+<REDACTED)[^\s]+)',
                  CISCO, cred='key', flags=_I),
    RedactionRule('password', r'(?<![\w-])(?:password|secret)\s+' + _T + _V, CISCO, context=_ctx_config_generic,
                  cred='key', flags=_I),
    # --- EdgeOS / VyOS ---
    RedactionRule('private_key', r'(?<![\w-])private-key\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='key', shape=_shape_key_or_path),
    RedactionRule('md5_key', r'(?<![\w-])md5-key\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='key'),
    RedactionRule('pre_shared_secret', r'(?<![\w-])(?<!mode )pre-shared-secret\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='key'),
    # WireGuard: PSK del par; SNMPv3: llaves de autenticación y privacidad
    RedactionRule('pre_shared_key', r'(?<![\w-])(?:preshared-key|plaintext-key|encrypted-key)\s+' + _VQ,
                  ('edgeos', None), context=_ctx_edgeos_config, cred='key'),
    RedactionRule('radius_key', r'(?<![\w-])radius-server\s+\S+\s+key\s+' + _VQ, ('edgeos', None),
                  context=_ctx_edgeos_config, cred='key'),
    RedactionRule('password_hash', r'(?<![\w-])encrypted-password\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='login'),
    RedactionRule('plaintext_password', r'(?<![\w-])plaintext-password\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='login', storage_fixed='texto_claro'),
    RedactionRule('snmp_community', r'(?<![\w-])community\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='snmp'),
    RedactionRule('secret', r'(?<![\w-])(?:secret|password)\s+' + _VQ, ('edgeos', 'cisco', None),
                  context=_ctx_edgeos_config, cred='key'),
    # --- RouterOS ---
    RedactionRule('secret', r'(?<![\w-])(?:secret|password|authentication-password|encryption-password|private-key|'
                  r'passphrase|wpa-pre-shared-key|wpa2-pre-shared-key|pre-shared-key|preshared-key|ipsec-secret|'
                  r'authentication-key|trap-community|tcp-md5-key|mschapv2-password|static-key-\d|auth-key|enc-key|psk)='
                  # 1.2.5: un valor cortado ('valor\' o 'valor\n' y el resto tras espacios, sin '=') es un solo valor
                  r'(?P<v>(?!"?<REDACTED)"[^"]*"|[^\s]*\\n?\s+[^\s=]+(?=\s|$)|[^\s]+)', ('routeros',), cred='key'),
    RedactionRule('snmp_community', r'^\s*trap-community:\s*' + _V, ('routeros',), cred='snmp'),
    RedactionRule('snmp_community', r'(?<![\w-])name=(?P<v>(?!"?<REDACTED)"[^"]*"|[^\s]+)', ('routeros',),
                  context=_ctx_routeros_snmp, cred='snmp'),
    # /snmp community print sin 'detail': la comunidad es la segunda columna de la tabla
    RedactionRule('snmp_community', r'^\s*\d+\s+(?:[*XI]{1,3}\s+)?(?P<v>(?!"?<REDACTED)(?![\w-]+=)[^\s]+)',
                  ('routeros',), context=_ctx_routeros_snmp, cred='snmp'),
    # show snmp community (IOS / NX-OS)
    RedactionRule('snmp_community', r'^\s*Community name:\s*' + _V, CISCO, cred='snmp'),
    # show snmp host (IOS): con v1/v2c el campo 'user' es la comunidad; con v3 es un usuario y no se redacta
    RedactionRule('snmp_community', r'^\s*user:\s*' + _V + r'(?=\s+security model:\s*v(?:1|2c)\b)', CISCO,
                  cred='snmp'),
    # --- Hirschmann HiOS y Cisco AireOS (prompt entre paréntesis) ---
    RedactionRule('snmp_community', r'^\s*snmp\s+community\s+(?:ro|rw)\s+' + _V, ('hios',), cred='snmp', flags=_I),
    RedactionRule('snmp_community', r'(?<![\w-])community\s+(?!(?:ro|rw|create|delete|accessmode|ipaddr|mode)(?:\s|$))'
                  + _V, ('hios',), cred='snmp', flags=_I),
    RedactionRule('user_password', r'^\s*users\s+password\s+\S+\s+' + _V, ('hios',), cred='login', flags=_I),
    RedactionRule('aaa_server_key', r'^\s*radius\s+server\s+.*?\bsecret\s+' + _V, ('hios',), cred='key', flags=_I),
    RedactionRule('snmp_community', r'^\s*config\s+snmp\s+community\s+(?:create|delete|accessmode\s+\S+|ipaddr\s+\S+'
                  r'\s+\S+|mode\s+\S+)\s+' + _V, ('hios',), cred='snmp', flags=_I),
    RedactionRule('aaa_server_key', r'^\s*config\s+(?:radius|tacacs)\s+\S+\s+add\s+.*?\b(?:ascii|hex)\s+' + _V,
                  ('hios',), cred='key', flags=_I),
    RedactionRule('user_password', r'^\s*config\s+mgmtuser\s+(?:add|password)\s+\S+\s+' + _V, ('hios',),
                  cred='login', flags=_I),
    # --- Cualquier plataforma ---
    # PSK de WLAN (Catalyst 9800 'security wpa psk set-key ascii 0 X'; AireOS '... psk set-key ascii X')
    RedactionRule('wpa_psk', r'(?<![\w-])set-key\s+(?:ascii|hex)\s+' + _T + _V, None, context=_ctx_not_descr,
                  cred='key', flags=_I),
    # wg showconf (WireGuard)
    RedactionRule('private_key', r'^\s*(?:PrivateKey|PresharedKey)\s*=\s*' + _V, None, cred='key'),
    # Contraseña con eco tras el aviso del equipo o del sistema ('Password: X', '[sudo] password for u: X')
    RedactionRule('password', r'^\s*(?:\[sudo\]\s+)?(?:enter\s+|new\s+|old\s+|retype\s+|re-enter\s+|confirm\s+)?'
                  r'(?:password|passphrase|passwd)(?:\s+for\s+\S+)?\s*:\s*(?P<v>(?!<REDACTED)\S+)\s*$', None, cred='key',
                  shape=_shape_fixed, flags=_I),
    # Contraseña en URL (EEM, archive path, kron, scheduler, copy)
    RedactionRule('url_password', r'(?i)\b(?:ftp|sftp|scp|tftp|https?|smb)://[^:/\s@"\']+:'
                  r'(?P<v>(?!<REDACTED)[^\s"\']+)@(?=[^\s@"\']+)', None, cred='key'),
]


# Palabras clave de comandos con secretos: un comando tecleado con abreviaturas se expande antes de redactar.
TYPED_KEYWORDS = ('snmp-server', 'community', 'host', 'user', 'username', 'password', 'secret', 'privilege',
                  'enable', 'tacacs-server', 'radius-server', 'key', 'key-string', 'crypto', 'isakmp', 'standby',
                  'authentication', 'neighbor', 'server-private', 'ntp', 'authentication-key', 'message-digest-key',
                  'pre-shared-key', 'version', 'traps', 'informs', 'algorithm-type', 'failover', 'passwd',
                  'ldap-login-password', 'radius-common-pw', 'vrrp', 'glbp', 'nhrp', 'level')


def expand_typed_keywords(cmd):
    """Expande las abreviaturas no ambiguas de las primeras palabras ('usern x priv 15 sec Y' ->
    'username x privilege 15 secret Y'). Solo se usa para redactar."""
    toks = cmd.split(' ')
    out = []
    for i, t in enumerate(toks):
        low = t.lower()
        if i < 8 and len(low) >= 2 and low not in TYPED_KEYWORDS and re.match(r'^[a-z][a-z-]*$', low):
            cands = [k for k in TYPED_KEYWORDS if k.startswith(low)]
            if len(cands) == 1:
                t = cands[0]
        out.append(t)
    return ' '.join(out)


# Tipos PEM públicos: se conservan (1.2.5). Todo otro tipo se omite como llave privada.
PEM_PUBLIC_KINDS = frozenset(('CERTIFICATE', 'TRUSTED CERTIFICATE', 'X509 CERTIFICATE', 'PUBLIC KEY',
                              'RSA PUBLIC KEY', 'CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST', 'X509 CRL',
                              'PKCS7', 'DH PARAMETERS', 'EC PARAMETERS'))
_PEM_BODY_RE = re.compile(r'^(?:[A-Za-z0-9+/=]+|[A-Za-z][\w-]*:\s.*)$')   # base64 o encabezado (Proc-Type:)
_CERT_HEX_RE = re.compile(r'^[0-9A-Fa-f]+(?:\s+[0-9A-Fa-f]+)*$')
_ROS_SCRIPT_RE = re.compile(r'(?<![\w-])(?:source|on-event|on-up|on-down|on-login|on-logout|lease-script|'
                            r'up-script|down-script|test-script|script)=')
ROS_EXPORT_HEADER_RE = re.compile(r'^#.*\bby RouterOS\b')


def _ros_quote_end(s, i):
    """Índice de la comilla de cierre no escapada desde i, o -1 si el valor sigue en la línea siguiente."""
    n = len(s)
    while i < n:
        c = s[i]
        if c == '\\':
            i += 2
            continue
        if c == '"':
            return i
        i += 1
    return -1


class Redactor(object):
    """Redacta secretos línea por línea, con contexto de comando y de configuración."""

    def __init__(self):
        self.family = None
        self.cmd_lower = ''
        self.in_config = False
        self.top_line = ''
        self.current_line = ''
        self.ros_section = ''
        self.in_chain = False
        self.in_cert = False
        self.in_pem = False
        self.asa = False         # la sesión es de un ASA (': Saved', 'ASA Version', 'nameif')
        self.xml_open = None     # etiqueta XML secreta abierta cuyo valor sigue en las líneas siguientes
        self.cont_secret = False  # RouterOS: el valor secreto continúa en la línea siguiente ('\' al final)
        self.hash_line = None    # línea donde terminó un hash redactado (puede continuar en la siguiente)
        self.events = []      # (line, type, storage, cred_kind, label, clasificacion)
        self.cert_events = []  # line
        self.values = []      # (valor, tipo, línea): solo en memoria, para el autochequeo por valor
        self.ros_script = False  # RouterOS: el cuerpo de un script entre comillas sigue en la línea siguiente

    def _ros_script(self, line, lineno):
        """RouterOS (1.2.5): el cuerpo de un script (source=, on-event=, up-script=...) se redacta entero, también
        sus líneas continuadas ('\\' al final): un script puede llevar contraseñas en cualquier forma."""
        marker = '<REDACTED:script>'
        out = line
        pos = 0
        if self.ros_script:
            ind = len(out) - len(out.lstrip())
            end = _ros_quote_end(out, ind)
            self.events.append((lineno, 'script', '', None, '', CLASS_SECRET))
            if end < 0:
                cont = '\\' if out.rstrip().endswith('\\') else ''
                self.ros_script = bool(cont)
                return out[:ind] + marker + cont
            self.ros_script = False
            out = out[:ind] + marker + out[end:]
            pos = ind + len(marker) + 1
        while True:
            m = _ROS_SCRIPT_RE.search(out, pos)
            if not m:
                return out
            st = m.end()
            if out.startswith('"', st):
                end = _ros_quote_end(out, st + 1)
                if end == st + 1:
                    pos = end + 1   # script vacío
                    continue
                self.events.append((lineno, 'script', '', None, '', CLASS_SECRET))
                if end < 0:
                    cont = '\\' if out.rstrip().endswith('\\') else ''
                    self.ros_script = bool(cont)
                    return out[:st + 1] + marker + cont
                out = out[:st + 1] + marker + out[end:]
                pos = st + 1 + len(marker) + 1
            else:
                mm = re.match(r'\S+', out[st:])
                if not mm:
                    return out
                if '<REDACTED' in mm.group(0):
                    pos = st + mm.end()
                    continue
                self.events.append((lineno, 'script', '', None, '', CLASS_SECRET))
                out = out[:st] + marker + out[st + mm.end():]
                pos = st + len(marker)

    def start_block(self, family, cmd):
        """Reinicia el contexto al comenzar un bloque de comando."""
        self.family = family
        self.cmd_lower = (cmd or '').lower()
        base = self.cmd_lower.split('|')[0]
        self.in_config = bool(re.search(r'running-config|startup-config|running-configuration|show\s+conf|'
                                        r'configuration\s+commands|/export|config\.xml|show\s+run|more\s+system:running',
                                        base))
        self.top_line = ''
        self.ros_section = ''
        self.ros_script = False
        self.in_chain = self.in_cert = self.in_pem = False
        self.xml_open = None
        self.cont_secret = False
        self.hash_line = None

    def redact_command(self, cmd, lineno, mode=None):
        """Redacta el texto de un comando (línea de prompt). mode es el modo del prompt ('(config-line)'):
        en un submodo el comando se evalúa como una línea indentada de la configuración, con su contexto."""
        saved = (self.in_config, self.top_line)
        m_mode = (mode or '').strip('()').lower()
        sub = bool(m_mode) and m_mode not in ('config', 'cfg')
        self.in_config = bool(m_mode)
        if m_mode.startswith('config-line'):
            self.top_line = 'line vty 0 4'
        elif re.match(r'config-aaa-server-host', m_mode):
            self.top_line = 'aaa-server x host y'
        elif re.match(r'config-(?:radius|tacacs)-server|config-server-(?:radius|tacacs)|config-sg-', m_mode):
            self.top_line = 'radius server x'
        else:
            self.top_line = ''
        # 'no snmp-server host ... <comunidad>' tecleado en modo configuración: las reglas se aplican a lo que sigue
        m = re.match(r'^(\s*no\s+)(\S.*)$', cmd, re.I)
        head, body = (m.group(1), m.group(2)) if m else ('', cmd)
        if m_mode:
            body = expand_typed_keywords(body)   # IOS acepta abreviaturas al teclear ('snmp-s comm X RO')
        if sub:
            self.current_line = ' ' + body
            body = self._apply_rules(' ' + body, lineno)[1:]
        else:
            self.current_line = body
            body = self._apply_rules(body, lineno)
        self.in_config, self.top_line = saved
        return head + body

    def process(self, line, lineno):
        """Devuelve el texto redactado, o None si la línea forma parte de una llave privada PEM omitida."""
        s = line.strip()
        # Bloques PEM: los públicos (certificados, llaves públicas, solicitudes, CRL) se conservan desde la 1.2.5;
        # cualquier otro tipo (llaves privadas, llaves de OpenVPN, tipos desconocidos) se omite.
        if self.in_pem:
            if re.search(r'-----END [^-]+-----', line):
                kind, self.in_pem = self.in_pem, False
                return line if kind == 'public' else None
            if not s or _PEM_BODY_RE.match(s):
                return line if self.in_pem == 'public' else None
            # Bloque cortado (sin END): esta línea ya no es parte de él y pasa por las reglas
            self.in_pem = False
        if '-----BEGIN ' in line:
            m = re.search(r'-----BEGIN ([^-]+)-----', line)
            if m:
                closed = bool(re.search(r'-----END [^-]+-----', line[m.end():]))
                if ' '.join(m.group(1).split()).upper() in PEM_PUBLIC_KINDS:
                    self.cert_events.append(lineno)   # bloque público: se cuenta y se conserva
                    if not closed:
                        self.in_pem = 'public'
                    return line
                self.events.append((lineno, 'private_key', '', None, '', CLASS_SECRET))
                if not closed:
                    self.in_pem = 'private'
                indent = line[:len(line) - len(line.lstrip())]
                return indent + '<REDACTED:private_key>'
        # Cadena de certificados Cisco: certificados públicos, se conservan (1.2.5)
        if self.in_cert:
            if re.match(r'^\s*quit\s*$', line):
                self.in_cert = False
                return line
            if not s or _CERT_HEX_RE.match(s):
                return line
            # Certificado cortado (sin quit): esta línea ya no es parte de él y pasa por las reglas
            self.in_cert = False
        if self.in_chain:
            if line and not line[0].isspace():
                self.in_chain = False
            elif re.match(r'^\s+certificate\b', line):
                # C-17: la línea ' certificate ca 01' y (desde la 1.2.5) el cuerpo hexadecimal son públicos
                self.in_cert = True
                self.cert_events.append(lineno)
                return line
        if re.match(r'^\s*crypto\s+(?:ca|pki)\s+certificate\s+chain\b', line):
            self.in_chain = True
        # Contexto de configuración
        if line and not line[0].isspace() and s and not s.startswith('!'):
            self.top_line = s
        if self.family == 'routeros' and s.startswith('/'):
            self.ros_section = s.lower()
        if not self.asa and (s.startswith((': Saved', 'ASA Version', 'PIX Version', 'FWSM Version', 'NGFW Version',
                                           ': Hardware:')) or s.startswith('nameif ')):
            self.asa = True
        self.current_line = line
        # Valor XML secreto que sigue en líneas propias ('<password>' en una línea, el valor en la siguiente)
        if self.xml_open is not None:
            return self._xml_continuation(line, lineno)
        # RouterOS parte las líneas largas con '\' y continúa con 4 espacios, también a mitad de un valor
        if self.cont_secret:
            self.cont_secret = False
            mc = re.match(r'^(\s+)(\S+)', line)
            if mc and '<REDACTED' not in mc.group(2):
                value = mc.group(2)
                self.cont_secret = value.endswith('\\')
                self._register(value, 'secret', lineno, 'key', 'texto_claro', 'secret')
                line = mc.group(1) + '<REDACTED:secret>' + line[mc.end(2):]
                self.current_line = line
        # Cuerpo de un script de RouterOS: se redacta entero (también sus líneas continuadas)
        if self.family == 'routeros' and (self.ros_script or _ROS_SCRIPT_RE.search(line)):
            line = self._ros_script(line, lineno)
            self.current_line = line
        # Hash partido por el ancho de la terminal: la línea siguiente es solo la continuación del hash
        if self.hash_line is not None:
            (prev, cut_kind, cut_type), self.hash_line = self.hash_line, None
            if lineno == prev + 1 and (
                    (cut_kind == 'hash' and re.match(r'^[A-Za-z0-9./$=+]{6,}$', s) and re.search(r'[0-9A-Z./$]', s)) or
                    (cut_kind == 'cut' and re.match(r'^[A-Za-z0-9./$=+_!@#%&*-]{2,}$', s) and
                     re.search(r'[0-9A-Z]', s))):
                rt = 'password_hash' if cut_kind == 'hash' else cut_type
                self._register(s, rt, lineno, 'login' if cut_kind == 'hash' else 'key', 'hash' if cut_kind == 'hash'
                               else 'texto_claro', rt)
                return line[:len(line) - len(line.lstrip())] + '<REDACTED:%s>' % rt
        if not s:
            return line
        if not _redact_trigger(line) and not (self.family == 'routeros' and _ctx_routeros_snmp(self)):
            return line
        return self._apply_rules(line, lineno)

    def _register(self, value, rtype, lineno, cred, storage, label):
        self.values.append((value, rtype, lineno))
        self.events.append((lineno, rtype, storage, cred, label, CLASS_SECRET))

    def _xml_continuation(self, line, lineno):
        """Línea dentro de un valor XML secreto que abrió en una línea anterior."""
        tag = self.xml_open
        end = line.find('</')
        inner = line if end < 0 else line[:end]
        if end >= 0:
            self.xml_open = None
        st = inner.strip()
        if st.startswith('<![CDATA['):
            st = st[9:]
        if st.endswith(']]>'):
            st = st[:-3]
        st = st.strip()
        if not st or '<REDACTED' in st:
            return line
        rtype, cred, label = _xml_tag_type(tag)
        for v in set([st, html.unescape(st)]):
            self.values.append((v, rtype, lineno))
        self.events.append((lineno, rtype, label or storage_type(None, st, line), cred, '<%s>' % tag, CLASS_SECRET))
        indent = line[:len(line) - len(line.lstrip())]
        return indent + '<REDACTED:%s>' % rtype + (line[end:] if end >= 0 else '')

    def _xml_line(self, out, lineno):
        """Valores de etiquetas XML secretas: con atributos, en CDATA, truncados o que siguen en otra línea."""
        pos = 0
        while True:
            m = _XML_OPEN_RE.search(out, pos)
            if not m:
                return out
            tag = m.group('tag')
            if tag.startswith('REDACTED') or not _xml_secret_tag(tag):
                pos = m.end()
                continue
            vs = m.end()
            cdata = out.startswith('<![CDATA[', vs)
            if cdata:
                vs += 9
                e = out.find(']]>', vs)
            else:
                e = out.find('<', vs)
            ve = e if e >= 0 else len(out.rstrip())
            raw = out[vs:ve]
            value = raw.strip()
            if not value:
                if e < 0:
                    self.xml_open = tag   # el valor sigue en las líneas siguientes
                pos = vs
                continue
            if '<REDACTED' in value or set(value) <= set('*'):
                pos = ve
                continue
            vs2 = vs + (len(raw) - len(raw.lstrip()))
            ve2 = vs2 + len(value)
            rtype, cred, label = _xml_tag_type(tag)
            klass = _shape_fixed(value) if tag.lower() not in ('password', 'passwd') else CLASS_SECRET
            if klass != CLASS_SECRET:
                self.events.append((lineno, rtype, '', None, '', klass))
                pos = ve
                continue
            for v in set([value, html.unescape(value)]):
                self.values.append((v, rtype, lineno))
            storage = label or storage_type(None, value, out)
            marker = '<REDACTED:%s>' % rtype
            out = out[:vs2] + marker + out[ve2:]
            self.events.append((lineno, rtype, storage, cred, '<%s>' % tag, CLASS_SECRET))
            if e < 0 and not cdata:
                self.xml_open = tag   # sin cierre en la línea: el valor puede seguir en la siguiente
            pos = vs2 + len(marker)

    def _apply_rules(self, line, lineno):
        """Aplica todas las reglas compatibles con la familia y el contexto."""
        out = line
        line_ctx = None
        if '<' in out and '>' in out:
            out = self._xml_line(out, lineno)
        for rule in REDACTION_RULES:
            if rule.families is not None and self.family not in rule.families:
                continue
            if rule.context is not None and not rule.context(self):
                continue
            if rule.rtype in ('password', 'secret', 'authentication_key') and rule.families != ('routeros',) and \
                    '<REDACTED' in out:
                continue  # las reglas genéricas no actúan sobre una línea ya redactada por una regla específica
            pos = 0
            hits = 0
            while True:
                hits += 1
                if hits > 20000:
                    break   # línea patológica: el resto lo vigila el autochequeo por valor (falla cerrado)
                m = rule.regex.search(out, pos)
                if not m:
                    break
                value = m.group('v')
                if not value or set(value.strip('\'"')) <= set('*') or value.strip('\'"') == '<removed>' or \
                        '<REDACTED' in value:
                    pos = m.end()
                    continue
                t = m.groupdict().get('t')
                rtype = rule.rtype
                cred = rule.cred
                label = ''
                if label:
                    storage = label
                elif rule.storage_fixed:
                    storage = rule.storage_fixed
                else:
                    if line_ctx is None:
                        line_ctx = out[:4096]   # las marcas pbkdf2/encrypted van junto al valor
                    storage = storage_type(t, value, line_ctx if len(out) > 4096 else out)
                inner_start, inner_end = m.start('v'), m.end('v')
                if value[:1] in ('"', "'") and value[-1:] == value[:1] and len(value) >= 2:
                    inner_start += 1
                    inner_end -= 1
                klass = rule.shape(value) if rule.shape is not None else CLASS_SECRET
                if klass != CLASS_SECRET:
                    # No es secreto (ruta de archivo, palabra fija): la línea queda igual; solo se clasifica.
                    self.events.append((lineno, rtype, '', None, '', klass))
                    pos = m.end()
                    continue
                self.values.append((out[inner_start:inner_end], rtype, lineno))
                marker = '<REDACTED:%s>' % rtype
                rest = out[inner_end:]
                out = out[:inner_start] + marker + rest
                cred_label = self._cred_label(rule, out)
                self.events.append((lineno, rtype, storage, cred, cred_label, CLASS_SECRET))
                pos = inner_start + len(marker)
                if not rest.strip():
                    if value.endswith('\\') and self.family == 'routeros':
                        self.cont_secret = True
                    if value.startswith('$') or storage in ('tipo_5', 'tipo_8', 'tipo_9', 'sha256', 'sha512',
                                                            'pbkdf2', 'bcrypt'):
                        self.hash_line = (lineno, 'hash', rtype)
                    elif value[-1:] in '-_.' or len(out.rstrip()) >= 78:
                        # el valor parece cortado (termina en separador o la línea llenó la terminal)
                        self.hash_line = (lineno, 'cut', rtype)
        return out

    def _cred_label(self, rule, line):
        """Etiqueta legible de la credencial (sin valor): enable, usuario X, línea vty..."""
        s = line[:512].strip()
        m = re.match(r'^username\s+(\S+)', s)
        if m:
            return 'usuario %s' % m.group(1)
        if s.startswith('enable'):
            return 'enable'
        if rule.rtype == 'line_password':
            return self.top_line
        m = re.search(r'login user (\S+)', s)
        if m:
            return 'usuario %s' % m.group(1)
        return rule.rtype


_REDACT_TRIGGER_KEYS = ('password', 'secret', 'key', 'community', 'psk', 'pre-shared', 'private', 'passphrase',
                        '<prv>', 'wpa', 'bcrypt', 'md5-hash', 'sha512-hash', 'name=', 'snmp-server', 'common-pw',
                        '://', 'md5 digest', 'bindpw', '_pw>', 'pass>', 'security model', 'passwd', 'authentication',
                        '<tls', 'test aaa', '_pass', 'radmac', 'snmp ')


def _redact_trigger(line):
    """Prefiltro barato: la línea menciona alguna palabra de secreto (las reglas deciden)."""
    low = line.lower()
    for k in _REDACT_TRIGGER_KEYS:
        if k in low:
            return True
    return False


_REDACT_TRIGGER_RE = re.compile(
    r'password|secret|key|community|psk|pre-shared|private|passphrase|<prv>|wpa|bcrypt|md5-hash|sha512-hash|'
    r'name=|snmp-server\s+user|common-pw|://|MD5 digest|bindpw|_pw>|pass>|security model|passwd|authentication|'
    r'<tls|test aaa|_pass|radmac', re.I)

# Etiquetas XML cuyo valor es secreto (pfSense config.xml y cualquier XML)
_XML_OPEN_RE = re.compile(r'<(?P<tag>[A-Za-z][\w.:-]*)(?:\s[^<>]*)?>')
_XML_TAG_EXACT = frozenset("""
password passwd passwordenc bcrypt-hash md5-hash sha512-hash pre-shared-key presharedkey rocommunity rwcommunity
community secret privatekey private_key prv ldap_bindpw bind_pw psk ipsecpsk authkey auth_pass shared_key static_key
tls tlsauth encryption_password radius_secret radius_secret2 radiussecret radiuskey radiuskey2 radiuskey3 radiuskey4
radmac_secret apikey api_key stats_password proxy_passwd proxypass
""".split())
_XML_TAG_SUFFIX_RE = re.compile(r'(?:password|passwd|secret|bindpw|_pw|psk|privatekey|private_key|presharedkey|_pass)$',
                                re.I)
_XML_TAG_NOT_RE = re.compile(r'pub|authorized|keyid|keylen|keytype|_type$|algorithm|^type$|_enable$|expires', re.I)


def _xml_secret_tag(tag):
    t = tag.lower()
    if _XML_TAG_NOT_RE.search(t):
        return False
    return t in _XML_TAG_EXACT or bool(_XML_TAG_SUFFIX_RE.search(t))


def _xml_tag_type(tag):
    """(tipo de redacción, tipo de credencial, almacenamiento fijo o '') de una etiqueta XML secreta."""
    t = tag.lower()
    if t in ('bcrypt-hash', 'md5-hash', 'sha512-hash'):
        return 'password_hash', 'login', {'bcrypt-hash': 'bcrypt', 'md5-hash': 'md5', 'sha512-hash': 'sha512'}[t]
    if t in ('rocommunity', 'rwcommunity', 'community'):
        return 'snmp_community', 'snmp', ''
    if t in ('pre-shared-key', 'presharedkey', 'psk', 'ipsecpsk'):
        return 'pre_shared_key', 'key', ''
    if t in ('prv', 'privatekey', 'private_key', 'tls', 'tlsauth', 'static_key'):
        return 'private_key', 'key', ''
    return 'password', 'key', ''


# =============================================================================
# CANDIDATOS A SECRETO EN LA FUENTE CRUDA (autochequeo por valor, sección 1.3 de la v1.2.0)
# =============================================================================

_CAND_TRIGGER_RE = re.compile(r'key|passw|secret|community|pw\b|pw>|psk|shared|auth|priv|prv|md5|sha|hash|://',
                              re.I)
_CAND_XML_RE = re.compile(r'<([A-Za-z0-9_:.-]*(?:pw|pass|secret|key|psk|community|prv|hash|tls)[A-Za-z0-9_.-]*)'
                          r'(?:\s[^<>]*)?>(?:<!\[CDATA\[)?([^<\s\]][^<\]]*)(?:\]\]>)?</\1>', re.I)
# Etiquetas que contienen esas palabras sin guardar un secreto (llaves públicas, identificadores, tipos)
_CAND_XML_NOT_RE = re.compile(r'pub|authorized|keyid|keylen|keytype|_type$|algorithm|^type$|hash_alg|keyonly|'
                              r'_enable$|lifetime|expires', re.I)
_CAND_KEYWORDS = frozenset(['key', 'password', 'passwd', 'secret', 'community', 'pw', 'psk', 'pre-shared-key',
                            'auth', 'priv', 'md5', 'sha', 'shared', 'key-string'])
# Autenticación de primer salto (HSRP/VRRP/GLBP): el valor sigue a 'authentication [text]'
_CAND_FHRP_RE = re.compile(r'\b(?:standby|vrrp|glbp|hsrp)\s+(?:\d+\s+)?authentication\s+(?:text\s+)?'
                           r'(?!md5\b|text\b|key-chain\b)(\S+)\s*$|^\s+authentication\s+text\s+(\S+)\s*$')
# Líneas cuyo texto es libre (descripciones, banners, ubicación): no se toman candidatos
_CAND_FREE_TEXT_RE = re.compile(r'^\s*(?:description|remark|banner|alias|title|motd|snmp-server\s+(?:location|contact|enable)|'
                                r'snmp\s+(?:location|contact)|location|contact|name\s+\S+\s+\S+\s+description)\b|'
                                r'^\s*\S+\s+remark\b|\sdescription\s|^\s*(?:set\s+)?\S.*\sdescription\s', re.I)
_CAND_SUFFIXES = ('-key', '-password', '-passwd', '-secret', '-pw', '-psk', '-community')
# 1.2.5: salidas de estado cuyas columnas de texto son descripciones o nombres (texto libre, como 'description' en la
# configuración). Sin esto, una descripción 'key Server01' terminaba en las tablas y la corrida, sin paquete (código 3).
FREE_TEXT_PARSERS = frozenset((
    'parse_ios_int_status', 'parse_interfaces_description', 'parse_ip_int_brief', 'parse_nxos_ip_brief',
    'parse_interface_detail', 'parse_interfaces_trunk', 'parse_port_channel', 'parse_transceivers',
    'parse_interface_errors', 'parse_cdp_detail', 'parse_cdp_kv_ise', 'parse_lldp_detail', 'parse_lldp_brief_dell',
    'parse_lldpd_neighbors', 'parse_hios_lldp', 'parse_hios_ports', 'parse_vlan_brief', 'parse_mac_table', 'parse_arp',
    'parse_stp', 'parse_inventory', 'parse_show_switch', 'parse_show_module', 'parse_ros_interfaces', 'parse_ros_vlans',
    'parse_ros_neighbors', 'parse_edgeos_interfaces', 'parse_aireos_interfaces', 'parse_ubnt_discover'))
# Palabras con esas terminaciones que no anteceden un secreto (telemetry transform: 'join-key <campo>')
_CAND_NOT_KEYWORDS = frozenset(['join-key', 'primary-key', 'sort-key', 'hash-key', 'lookup-key', 'match-key'])
_CAND_SKIP_TOKENS = frozenset(['0', '5', '6', '7', '8', '9', 'md5', 'sha', 'sha1', 'sha-1', 'sha256', 'sha384',
                               'sha512', 'aes', 'aes128', 'aes192', 'aes256', '128', '192', '256', 'des', '3des',
                               'hash', 'plain', 'encrypted', 'ascii', 'hex', 'unencrypted', 'cleartext', 'level',
                               'cipher', 'local', 'remote', 'string', 'hmac-sha1', 'hmac-md5', 'aes-128', 'aes-192',
                               'aes-256', 'text', 'key-string', 'set-key'])
# Palabras que siguen a esas claves en salidas y configuraciones sin ser secretos.
_CAND_STOP = frozenset("""
none chain generate exchange config-key password-encryption group digest entries sent received list string
connection connections network networks
config-register encryption authentication policy management recovery reset prompt encrypt enable disable
enabled disabled default lifetime timeout type mode required optional local remote rsa ec label usage
signature server client version source interface port host trap traps inform informs view read write
access-class access-list key-chain key-string key-id keyring keychain id name level all any vrf info
information database authentication-key message-digest message-digest-key accept-lifetime send-lifetime
cryptographic-algorithm md5 sha sha1 sha256 sha512 aes des 3des hmac-sha1 hmac-md5 hmac-sha-256 hash
integrity prf group-object network-object object-group object auth-type priv-type authpriv authnopriv
noauth noauthnopriv auth priv private public shared non-shared unshared yes no true false on off
address strength-check export import restriction zeroize decrypt rotation length minimum-length history lockout
expiry expire reuse-interval aging localizedkey ssh-rsa ssh-ed25519 ecdsa-sha2-nistp256 login exec dot1x mac-move
open key-management key-exchange public-keys public-key modulus usage-keys general-keys storage linkdown linkup
coldstart warmstart failure success retries order priority periodic host-mode port-control violation event fallback
""".split())


def _candidate_shape(v):
    """Un candidato debe parecer un valor secreto: no palabra clave, IP, número corto, ruta ni asteriscos."""
    if len(v) < 4 or v.lower() in _CAND_STOP or v.startswith(('<', '/', '[', '(', '{', '$(')):
        return False
    if set(v) <= set('*'):
        return False   # así muestra el ASA las llaves en 'show running-config' (no es un valor)
    if re.match(r'^[\d.:/]+$', v) or re.match(r'^\d+\.\d+\.\d+\.\d+', v):
        return False
    if re.match(r'^(?:0x)?[0-9a-f]{1,3}$', v, re.I):
        return False
    return True


_CAND_KEYS = ('key', 'passw', 'secret', 'community', 'pw', 'psk', 'shared', 'auth', 'priv', 'prv', 'md5', 'sha',
              'hash', '://')


_CAND_SNMP_HOST_RE = re.compile(r'^\s*user:\s*(\S+)\s+security model:\s*v(?:1|2c)\b', re.I)


def secret_candidates(line):
    """Candidatos amplios a secreto en una línea cruda: [(tipo, valor)]. Nunca se escriben en disco."""
    m = _CAND_SNMP_HOST_RE.match(line)
    if m and not m.group(1).startswith('<REDACTED'):
        return [('snmp_host_user', m.group(1))]
    low = line.lower()
    for k in _CAND_KEYS:
        if k in low:
            break
    else:
        return []
    if not _CAND_TRIGGER_RE.search(line):
        return []
    out = []
    for m in _CAND_XML_RE.finditer(line):
        v = m.group(2).strip()
        if len(v) >= 4 and not v.startswith('<REDACTED') and v.lower() not in _CAND_STOP and \
                not _CAND_XML_NOT_RE.search(m.group(1)) and not set(v) <= set('*'):
            out.append(('xml:' + m.group(1).lower(), v))
    for m in re.finditer(r'(?i)\b(?:ftp|sftp|scp|tftp|https?|smb)://[^:/\s@"\']+:([^\s"\']+)@(?=[^\s@"\']+)', line):
        out.append(('url_password', m.group(1)))
    if _CAND_FREE_TEXT_RE.search(line):
        return out   # texto libre: solo cuentan las formas explícitas (XML, URL)
    if 'comment=' in line:
        line = re.sub(r'comment=(?:"[^"]*"|\S+)', '', line)
    mf = _CAND_FHRP_RE.search(line)
    if mf:
        fv = mf.group(1) or mf.group(2)
        if not fv.startswith('<REDACTED'):
            out.append(('fhrp_auth', fv))
    toks = line.replace('=', ' ').split()
    n = len(toks)
    consumed = set()
    pub_at = next((i for i, x in enumerate(toks) if x.lower() in ('public-keys', 'public-key', 'pubkey',
                                                                  'authorized-keys')), n)
    for i, tok in enumerate(toks):
        if i in consumed:
            continue  # un valor ya tomado no actúa como palabra clave
        raw = tok.strip('"\'')
        if raw.endswith(':') and len(raw) > 1:
            raw = raw[:-1]   # 'Password: X'
        t = raw.lower()
        # Las palabras clave de configuración van en minúsculas (o todo en mayúsculas en una plantilla); 'Valor-psk' o
        # 'Shared License : Disabled' (texto de una salida) no son palabras clave.
        if raw != t and raw != raw.upper():
            continue
        if t not in _CAND_KEYWORDS and not (raw == t and t.endswith(_CAND_SUFFIXES)):
            continue
        if t in _CAND_NOT_KEYWORDS:
            continue
        if t == 'key' and pub_at < i:
            continue   # llave pública SSH ('authentication public-keys <id> key <llave>')
        j = i + 1
        while j < n and toks[j].strip('"\'').lower() in _CAND_SKIP_TOKENS:
            j += 1
        if j >= n:
            continue
        v = toks[j].strip('"\'')
        if _candidate_shape(v) and v.lower() not in _CAND_KEYWORDS and                 not (v == v.lower() and v.endswith(_CAND_SUFFIXES)):
            out.append((t, v))
            consumed.add(j)
    return out


# =============================================================================
# MODELO DE DATOS POR EQUIPO
# =============================================================================

def _build_abbrev_map():
    m = {}
    for prefix, canon in IFACE_ABBREVIATIONS:
        m.setdefault(prefix, canon)
    return m


IFACE_ABBREV_MAP = _build_abbrev_map()


def expand_iface(name):
    """Expande abreviaturas Cisco: Gi1/0/1 -> GigabitEthernet1/0/1, Vl30 -> Vlan30."""
    m = re.match(r'^([A-Za-z][A-Za-z-]*?)(\d.*)$', name or '')
    if not m:
        return name
    prefix, rest = m.group(1), m.group(2)
    canon = IFACE_ABBREV_MAP.get(prefix.lower())
    if canon is None:
        for full in set(IFACE_ABBREV_MAP.values()):
            if full.lower() == prefix.lower():
                canon = full
                break
    return (canon + rest) if canon else name


def iface_key(name):
    """Llave de interfaz para unir fuentes con abreviaturas distintas."""
    return expand_iface(name).lower()


class DeviceData(object):
    """Todo lo extraído de un equipo, consolidado entre bloques, sesiones y archivos."""

    LIST_ATTRS = ('units', 'inventory', 'commands', 'routes', 'neighbors', 'acl_rows', 'nat', 'objects',
                  'pf_rules', 'redactions', 'creds', 'config_blocks', 'raw_blocks', 'notes', 'hostnames',
                  # fase 2
                  'vlans', 'port_channels', 'arp', 'macs', 'span', 'vpn', 'ntp_assoc', 'lsdb_router',
                  'lsdb_external',
                  # v1.2.0
                  'failover_events', 'route_summary', 'nat_stats', 'route_lookups', 'transceivers',
                  'interface_errors', 'stp', 'ospf_interfaces', 'ospf_border_routers', 'lsdb_network',
                  'lsdb_summary', 'bgp_rib', 'bgp_advertised', 'pf_state_stats',
                  # v1.2.5: configuraciones que solo se escriben en configs_sanitized (no alimentan verificaciones)
                  'export_config_blocks')

    def __init__(self):
        self.device_id = ''
        self.platform_hits = set()
        self.prompt_families = set()
        self.facts = {}
        self.ifaces = collections.OrderedDict()
        self.vrfs = collections.OrderedDict()
        self.acl_meta = collections.OrderedDict()
        self.acc = None
        self.cfg = collections.defaultdict(list)
        self.flags = set()
        self.source_files = set()
        for a in self.LIST_ATTRS:
            setattr(self, a, [])
        self.superseded_config_blocks = []   # configuraciones completas reemplazadas por una más reciente
        self.config_conflicts = []           # [{usada, reemplazada, criterio}]

    # --- hechos simples ---
    def set_fact(self, key, value, override=False):
        """Guarda un dato si aún no existe (o si override)."""
        if value is None or value == '':
            return
        if override or key not in self.facts:
            self.facts[key] = value

    # --- interfaces ---
    def iface(self, name):
        """Devuelve (creando si hace falta) la interfaz con ese nombre."""
        k = iface_key(name)
        rec = self.ifaces.get(k)
        if rec is None:
            rec = {'interface': name, 'nameif': '', 'vrf': '', 'ipv4': '', 'prefix_len': '', 'standby_ip': '',
                   'secondary': [], 'vip': [], 'admin': '', 'oper': '', 'vlan': '', 'security_level': '',
                   'management_only': None, 'description': '', 'refs': []}
            self.ifaces[k] = rec
        elif len(expand_iface(name)) > len(rec['interface']) and expand_iface(name) == name:
            rec['interface'] = name
        return rec

    def iface_by_nameif(self, nameif):
        """Busca una interfaz por su nameif/zona (sin distinguir mayúsculas)."""
        n = (nameif or '').lower()
        for rec in self.ifaces.values():
            if rec['nameif'] and rec['nameif'].lower() == n:
                return rec
        return None

    def latest_full_config(self):
        """Última configuración completa del equipo: bloque, marca 'Last configuration change' y huella."""
        blocks = [cb for cb in self.config_blocks if cb.get('complete')]
        if not blocks:
            return None
        cb = blocks[-1]
        stamp = None
        body = []
        for _ln, t in cb['lines']:
            st = t.strip()
            m = LAST_CONFIG_CHANGE_RE.match(st)
            if m and stamp is None:
                stamp = (int(m.group(6)), MONTHS.get(m.group(4).lower()[:3], 0), int(m.group(5)), int(m.group(1)),
                         int(m.group(2)), int(m.group(3)))
            if st and not CONFIG_VOLATILE_RE.match(st):
                body.append(st)
        return {'block': cb, 'stamp': stamp, 'sig': hashlib.sha256('\n'.join(body).encode('utf-8', 'replace')).hexdigest()}

    def drop_config(self, cb):
        """Quita lo que salió de una configuración reemplazada por otra más reciente del mismo equipo. El bloque
        queda en superseded_config_blocks (sigue en configs_sanitized, marcado como reemplazado)."""
        f, a, b = cb['file'], cb['start'], cb['end']
        self.config_blocks = [x for x in self.config_blocks if x is not cb]
        self.superseded_config_blocks.append(cb)
        for k in list(self.cfg):
            v = self.cfg[k]
            if isinstance(v, list):
                self.cfg[k] = [e for e in v if not (isinstance(e, dict) and _ref_inside(e.get('ref', ''), f, a, b))]
        for attr in DEDUP_LIST_ATTRS:
            setattr(self, attr, [r for r in getattr(self, attr) if not _ref_inside(_row_ref(r), f, a, b)])
        for key, rec in list(self.ifaces.items()):
            kept = [x for x in rec['refs'] if not _ref_inside(x, f, a, b)]
            if rec['refs'] and not kept:
                del self.ifaces[key]   # la interfaz solo existía en la configuración reemplazada
                continue
            if len(kept) != len(rec['refs']):
                # También salió de la configuración reemplazada: sus campos de configuración (descripción, IP,
                # shutdown, VLAN...) no deben sobrevivir; los vuelve a llenar la configuración vigente.
                for fld in list(rec):
                    if fld in ('interface', 'refs', 'oper', 'oper_detail', 'status_ref', 'management_only',
                               'port_status', 'duplex', 'speed', 'media_type', 'ip_method'):
                        continue
                    v = rec[fld]
                    rec[fld] = [] if isinstance(v, list) else ('' if isinstance(v, str) else None)
            rec['refs'] = kept
        for k in [k for k, v in self.acl_meta.items() if _ref_inside(v.get('ref', ''), f, a, b)]:
            del self.acl_meta[k]
        if not any(x.get('complete') for x in self.config_blocks):
            self.flags.discard('config_complete')

    def merge(self, other):
        """Une los datos de otra sesión del mismo equipo. Si las dos traen una configuración completa distinta,
        se evalúa la más reciente ('Last configuration change'; sin esa marca, la del archivo procesado después) y
        la otra queda solo en configs_sanitized, marcada como reemplazada."""
        mine, theirs = self.latest_full_config(), other.latest_full_config()
        other_newer = False
        if mine and theirs and mine['sig'] != theirs['sig']:
            if mine['stamp'] and theirs['stamp'] and theirs['stamp'] != mine['stamp']:
                other_newer = theirs['stamp'] > mine['stamp']
                basis = 'Last configuration change'
            else:
                other_newer = True
                basis = 'orden de los archivos (sin Last configuration change comparable)'
            old, new = (mine, theirs) if other_newer else (theirs, mine)
            (self if other_newer else other).drop_config(old['block'])
            self.config_conflicts.append({'used': new['block']['file'], 'superseded': old['block']['file'],
                                          'basis': basis})
            if other_newer and other.facts.get('last_config_change'):
                self.facts['last_config_change'] = other.facts['last_config_change']
        elif mine and theirs:
            # Misma configuración en dos capturas: se evalúa una sola vez; la copia queda en configs_sanitized
            other.drop_config(theirs['block'])
            other.superseded_config_blocks[-1] = dict(theirs['block'], duplicate=True)
        self.superseded_config_blocks.extend(other.superseded_config_blocks)
        self.config_conflicts.extend(other.config_conflicts)
        self.platform_hits |= other.platform_hits
        self.prompt_families |= other.prompt_families
        for k, v in other.facts.items():
            self.facts.setdefault(k, v)
        for k, rec in other.ifaces.items():
            mine = self.ifaces.get(k)
            if mine is None:
                self.ifaces[k] = rec
                continue
            for field, val in rec.items():
                if field in ('secondary', 'vip', 'refs'):
                    for x in val:
                        if x not in mine[field]:
                            mine[field].append(x)
                elif field == 'management_only':
                    if mine[field] is None:
                        mine[field] = val
                elif val and (other_newer or not mine.get(field)):
                    mine[field] = val
        for k, v in other.vrfs.items():
            self.vrfs.setdefault(k, v)
        for k, v in other.acl_meta.items():
            if k in self.acl_meta:
                self.acl_meta[k].setdefault('applied', [])
                for a in v.get('applied', []):
                    if a not in self.acl_meta[k]['applied']:
                        self.acl_meta[k]['applied'].append(a)
                for kk, vv in v.items():
                    self.acl_meta[k].setdefault(kk, vv)
            else:
                self.acl_meta[k] = v
        if self.acc is None:
            self.acc = other.acc
        for k, v in other.cfg.items():
            self.cfg[k].extend(v)
            if isinstance(self.cfg[k], list) and all(isinstance(e, dict) for e in self.cfg[k]):
                self.cfg[k] = dedupe_rows(self.cfg[k])
        self.flags |= other.flags
        self.source_files |= other.source_files
        for a in self.LIST_ATTRS:
            getattr(self, a).extend(getattr(other, a))
        self.dedupe_lists()

    def dedupe_lists(self):
        """Quita los registros repetidos (el mismo comando dos veces, 'show ip route' + 'show ip route static')."""
        for k in list(self.cfg):
            if isinstance(self.cfg[k], list) and self.cfg[k] and all(isinstance(e, dict) for e in self.cfg[k]):
                self.cfg[k] = dedupe_rows(self.cfg[k])
        for a in DEDUP_LIST_ATTRS:
            setattr(self, a, dedupe_rows(getattr(self, a)))


class Record(object):
    """Registro compacto (con __slots__) que se usa como un dict: r['campo'], r.get(), r.update()."""
    __slots__ = ()
    INTERN = ()

    def __init__(self, **kw):
        for k in self.__slots__:
            v = kw.get(k, '')
            if k in self.INTERN and isinstance(v, str):
                v = sys.intern(v)
            setattr(self, k, v)

    def __getitem__(self, k):
        try:
            return getattr(self, k)
        except AttributeError:
            raise KeyError(k)

    def __setitem__(self, k, v):
        setattr(self, k, v)

    def __contains__(self, k):
        return k in self.__slots__

    def get(self, k, default=None):
        if k == 'source_ref' and 'ref' in self.__slots__:
            return self.ref
        return getattr(self, k, default)

    def update(self, d):
        for k, v in d.items():
            setattr(self, k, v)

    def copy(self):
        return type(self)(**dict((k, getattr(self, k)) for k in self.__slots__))


# Líneas que cambian entre dos capturas de la misma configuración sin que cambie la configuración
CONFIG_VOLATILE_RE = re.compile(r'^(?:!\s*Last configuration change|!\s*NVRAM config last updated|'
                                r'!\s*No configuration change since|Current configuration\s*:|Building configuration|'
                                r'ntp clock-period\b|: Written by|: Saved\b)')
LAST_CONFIG_CHANGE_RE = re.compile(r'^!\s*Last configuration change at (\d{1,2}):(\d\d):(\d\d)(?:\.\d+)?\s+\S+\s+'
                                   r'\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d{4})')
# Listas del equipo que vienen de la evidencia y pueden repetirse si el equipo aparece en varias capturas
DEDUP_LIST_ATTRS = ('units', 'inventory', 'routes', 'neighbors', 'acl_rows', 'nat', 'objects', 'pf_rules', 'creds',
                    'vlans', 'port_channels', 'arp', 'macs', 'span', 'vpn', 'ntp_assoc', 'lsdb_router',
                    'lsdb_external', 'failover_events', 'route_summary', 'nat_stats', 'route_lookups', 'transceivers',
                    'interface_errors', 'stp', 'ospf_interfaces', 'ospf_border_routers', 'lsdb_network',
                    'lsdb_summary', 'bgp_rib', 'bgp_advertised', 'pf_state_stats')
_REF_KEYS = ('ref', 'refs', 'source_ref')


def _row_key(r):
    """Contenido de un registro sin sus referencias de evidencia (para detectar repetidos)."""
    slots = getattr(type(r), '__slots__', None)
    if slots:
        return tuple((k, str(getattr(r, k, ''))) for k in slots if k not in _REF_KEYS)
    if isinstance(r, dict):
        return tuple(sorted((k, repr(v)) for k, v in r.items() if k not in _REF_KEYS))
    return ('#', repr(r))


def _row_ref(r):
    try:
        return r['ref'] if not isinstance(r, str) else ''
    except (KeyError, TypeError, IndexError):
        return ''


def _ref_inside(refstr, fname, start, end):
    """True si alguna referencia 'archivo:línea[-fin]' cae dentro del bloque [start, end] de fname."""
    for part in str(refstr or '').split(';'):
        f, sep, ln = part.rpartition(':')
        if not sep or f != fname:
            continue
        a = ln.split('-')[0]
        if a.isdigit() and start <= int(a) <= (end or start):
            return True
    return False


def dedupe_rows(rows):
    """Quita registros repetidos (mismo contenido, otra referencia), conservando el primero y el orden."""
    seen = set()
    out = []
    for r in rows:
        k = _row_key(r)
        if k in seen:
            continue
        seen.add(k)
        out.append(r)
    return out


class RouteRec(Record):
    """Una entrada de tabla de ruteo (una fila de routes.csv)."""
    __slots__ = ('device_id', 'table', 'code', 'protocol', 'prefix', 'prefix_len', 'next_hop', 'interface', 'ad',
                 'metric', 'age', 'selected', 'ecmp_index', 'ref', 'fuente', 'artefacto')
    INTERN = ('table', 'code', 'protocol', 'next_hop', 'interface', 'age', 'ad', 'metric', 'fuente', 'artefacto')


class MacRec(Record):
    """Una entrada de la tabla MAC (fase 2)."""
    __slots__ = ('vlan', 'mac', 'type', 'port', 'ref')
    INTERN = ('vlan', 'type', 'port')


class ArpRec(Record):
    """Una entrada de la tabla ARP (fase 2)."""
    __slots__ = ('vrf', 'ip', 'mac', 'interface', 'age', 'type', 'ref')
    INTERN = ('vrf', 'interface', 'type', 'age')


class Block(object):
    """Un bloque de comando: desde su prompt hasta el siguiente prompt."""

    def __init__(self, family, cmd, line_start, file_name):
        self.family = family
        self.cmd = cmd
        self.line_start = line_start
        self.line_end = line_start
        self.file = file_name
        self.lines = []
        self.head = []
        self.nonblank = 0
        self.parser = None
        self.parser_name = ''
        self.validated = ''
        self.buffer = False
        self.truncated = False
        self.status = ''
        self.records = 0
        self.control = False
        self.last_text = ''
        self.backup = False  # respaldo de configuración (RANCID o archivo sin prompt): no hay sesión interactiva
        self.omitted = []    # líneas omitidas (interior de certificados), para alinear configs_sanitized
        self.tech = False    # 1.6.0 (D22): sección de un show tech-support
        self.tech_raw_reason = ''   # 1.6.0 (D23): motivo por el que la sección no va a raw_sanitized/

    def add(self, lineno, text):
        """Agrega una línea de salida (ya limpia y redactada)."""
        self.line_end = lineno
        self.last_text = text
        if text.strip():
            self.nonblank += 1
            if len(self.head) < 6:
                self.head.append(text)
        if self.buffer:
            self.lines.append((lineno, text))

    def ref(self, lineno=None):
        """Referencia archivo:línea de una línea del bloque o del bloque entero."""
        if lineno is None:
            return ref(self.file, self.line_start, self.line_end)
        return ref(self.file, lineno)

    def base_cmd(self):
        """Comando sin filtro '|'."""
        return self.cmd.split('|')[0].strip()

    def has_filter(self):
        return '|' in self.cmd


# =============================================================================
# REGISTRO DE PARSERS: (familia de prompt, patrón de comando) -> función
# =============================================================================

PARSER_REGISTRY = []


def register(families, spec, validated=True):
    """Decorador: registra un parser para (familias, especificación de comando).

    spec es una cadena para command_matches o una función (tokens, cmd) -> bool.
    validated=True significa que el parser se validó contra una muestra (prioridad 1).
    """
    def deco(func):
        specs = spec if isinstance(spec, (list, tuple)) else [spec]
        for s in specs:
            PARSER_REGISTRY.append((families, s, func, validated))
        return func
    return deco


def command_tokens(family, cmd):
    """Palabras del comando sin filtro; RouterOS 7 (/ip/route/print) se normaliza a palabras."""
    base = cmd.split('|')[0].strip()
    if family == 'routeros':
        head, _, tail = base.partition(' ')
        if head.startswith('/'):
            head = ' '.join(x for x in head.strip('/').split('/') if x)
        base = (head + ' ' + tail).strip()
    return base.split()


def find_parser(family, cmd):
    """Devuelve (función, validado) para un comando, o (None, None)."""
    tokens = command_tokens(family, cmd)
    if not tokens:
        return None, None
    for fams, spec, func, validated in PARSER_REGISTRY:
        if family not in fams:
            continue
        if callable(spec):
            if spec(tokens, cmd):
                return func, validated
        elif command_matches(tokens, spec):
            return func, validated
    if family == 'clish':
        return find_parser('cisco', cmd)   # el FTD acepta en CLISH comandos de lina (show route, show failover...)
    return None, None


# =============================================================================
# SEGMENTACIÓN EN EQUIPOS Y COMANDOS (sección 5.4)
# =============================================================================

PROMPT_PATTERNS = [
    ('pfsense', re.compile(r'^\[(?P<ver>[^\]\s]+)\]\[(?P<user>[^@\]\s]+)@(?P<host>[^\]\s]+)\](?P<path>[^:\s]*): ?(?P<cmd>.*)$')),
    ('routeros', re.compile(r'^\[(?P<user>[^@\]\s]+)@(?P<host>[^\]]+?)\] ?(?:<SAFE> ?)?(?P<path>/[^>]*?)?\s?> ?'
                            r'(?P<cmd>.*)$')),
    ('hios', re.compile(r'^[!*]?\((?P<host>[A-Za-z0-9][\w .\-]*?)\) ?(?:\([^)]*\))? ?[#>] ?(?P<cmd>.*)$')),
    ('edgeos', re.compile(r'^(?P<user>[\w.\-]+)@(?P<host>[A-Za-z0-9][\w.\-]*):(?P<path>[^\s$#]*)[$#] ?(?P<cmd>.*)$')),
    ('clish', re.compile(r'^>(?: ?(?P<cmd>[a-z].*))?\s*$')),
    ('cisco', re.compile(r'^(?P<host>[A-Za-z0-9][\w.\-]*(?:/[\w.\-]+)*)(?P<mode>\((?:config|cfg)[^)]*\))?[#>] ?(?P<cmd>.*)$')),
]

CONFIG_SNIFF_RE = re.compile(r'^(?:: Saved|ASA Version|NGFW Version|Building configuration|Current configuration|'
                             r'hostname\s+\S+|version\s+\d+\.\d+)')

GENERIC_PROMPT_HOSTS = ('cisco controller',)

# Respaldos de RANCID: la primera línea declara el tipo de contenido.
RANCID_HEADER_RE = re.compile(r'^!RANCID-CONTENT-TYPE:\s*(\S+)')
RANCID_FAMILIES = {
    'cisco': ('cisco', 'show running-config'), 'cisco-nx': ('cisco', 'show running-config'),
    'cisco-xr': ('cisco', 'show running-config'), 'ios': ('cisco', 'show running-config'),
    'asa': ('cisco', 'show running-config'), 'pix': ('cisco', 'show running-config'),
    'vyos': ('edgeos', 'show configuration commands'), 'edgemax': ('edgeos', 'show configuration commands'),
    'ubnt': ('edgeos', 'show configuration commands'), 'edgerouter': ('edgeos', 'show configuration commands'),
}

# Comandos de shell (pfSense/FreeBSD) pegados sin prompt: solo se aceptan si el archivo aún no tiene prompts.
BARE_COMMAND_RE = re.compile(
    r'^(?:date|uptime|hostname|cat /etc/version|ifconfig(?: -a| [a-z]+\d+)?|netstat -[a-z]+(?: -f inet6?)?|'
    r'arp -an|sockstat(?: -[0-9a-z]+)*|pfctl -s ?[A-Za-z]+(?: -v+)?|pfctl -t \S+ -T show|'
    r'swanctl --list-(?:sas|conns)|(?:cat|grep .*) \S*config\.xml)\s*$', re.I)

# router.db de RANCID: "equipo;tipo;estado"
ROUTER_DB_RE = re.compile(r'^(?:[\w.:-]+;[\w-]+;[A-Za-z][\w-]*\s*(?:;|$)|[\w.-]+:[\w-]+:[A-Za-z][\w-]*\s*(?::|$))')


def hostname_from_filename(name):
    """Hostname probable a partir del nombre del archivo ('Captura fw-pf01.txt' -> 'fw-pf01').

    Solo se usa cuando la captura no trae hostname (fuente=INFERIDO). Exige una palabra con guion y dígitos.
    """
    stem = os.path.splitext(os.path.basename(name))[0]
    cands = [t for t in re.findall(r'[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+', stem) if re.search(r'\d', t)]
    return cands[-1].lower() if cands else None


class Session(object):
    """Una sesión de un equipo dentro de un archivo (prompts del mismo hostname)."""

    def __init__(self, family):
        self.family = family
        self.host = None
        self.host_display = ''
        self.dev = DeviceData()
        self.is_ftd = family == 'clish'


class ParseContext(object):
    """Contexto que reciben los parsers: archivo, sesión y opciones."""

    def __init__(self, processor, block):
        self.processor = processor
        self.block = block
        self.file = block.file

    def set_hostname(self, name, source):
        """Asocia el hostname a la sesión si aún no se conoce."""
        self.processor.bind_host(name, source)

    def set_hostname_if_unknown(self, name, source):
        """1.6.0 (D24): nombre del equipo solo si la sesión todavía no lo tiene (show tech-support sin prompt). Con
        prompt, el nombre ya se conoce y no se registra nada."""
        s = self.processor.session
        if s is not None and s.host is None:
            self.processor.bind_host(name, source)

    def platform(self, name):
        self.processor.session.dev.platform_hits.add(name)


BANNER_START_RE = re.compile(r'^\s*banner\s+(?:motd|login|exec|incoming|prompt-timeout|slip-ppp|config-save)\s+'
                             r'(\^C|\^c|\S)')


def publish_config_command(cmd):
    """Texto publicable de un comando tecleado en modo configuración (S-06): solo el verbo. IOS acepta
    abreviaturas y argumentos posicionales, así que el resto del comando puede llevar un secreto que ninguna regla
    reconoce. 'do <comando>' conserva el comando, sin el patrón de sus filtros."""
    c = cmd.strip()
    if not c or re.match(r'^(?:end|exit|quit|\^Z|\x1a)$', c, re.I):
        return c
    m = re.match(r'^do\s+(.*)$', c, re.I)
    if m:
        parts = m.group(1).split('|')
        out = 'do ' + parts[0].strip()
        for p in parts[1:]:
            w = p.split()
            out += ' | ' + (w[0] + ' <filtro omitido>' if w else '')
        return out
    toks = c.split()
    n = 2 if toks[0].lower() == 'no' and len(toks) > 1 else 1
    if len(toks) <= n:
        return c
    return ' '.join(toks[:n]) + ' <comando de configuración omitido>'


class FileProcessor(object):
    """Procesa un archivo de texto/docx: limpieza, segmentación, redacción y parseo en flujo."""

    def __init__(self, info, run):
        self.info = info
        self.run = run
        self.session = None
        self.block = None
        self.redactor = Redactor()
        self.last_cmd_ended = False
        self.unknown_counter = 0
        self.rancid = None          # tipo de contenido RANCID si el archivo es un respaldo
        self.bare_ok = True         # se aceptan comandos sin prompt mientras no aparezca un prompt real
        self.nonblank_lines = 0
        self.routerdb_lines = 0
        self.preamble_dropped = 0
        self.last_prompt = None     # (familia, host) del último prompt aceptado
        self.bare_block = None      # bloque abierto por un prompt sin comando ('equipo#' solo)
        self.rejected_bare = None   # (familia, host) de un prompt sin comando de otro equipo, aún no aceptado
        self._just_rejected = False
        self.last_clock_block = None  # último 'show clock' que fijó la hora del equipo (espera su anotación UTC)
        self.config_mode = False      # el último prompt estaba en modo configuración ('equipo(config)#')
        self.session_redactor_dev = None
        self.prompt_mode = None       # texto del modo del último prompt ('(config-line)')
        self.banner_delim = None      # delimitador de un banner multilínea abierto (texto libre)
        self.tech = None              # 1.6.0 (D22): familia del show tech-support abierto (sus secciones son bloques)
        self.pre_tech = True          # 1.6.0 (D24): aún se acepta un 'show tech' sin prompt al inicio del archivo

    # --- ciclo principal ---
    def process(self):
        info = self.info
        last_ended = True
        for lineno, raw, ended in iter_file_lines(info):
            last_ended = ended
            text, _ts = clean_line(raw, info)
            if text.lstrip().startswith('#') and CAPTURE_ANNOTATION_RE.match(text.lstrip()):
                info.annotations_removed += 1   # basura de la herramienta de captura: no es salida del equipo
                self._annotation_time(text, lineno)
                continue
            if text.strip() and not text.lstrip().startswith('#'):
                self.nonblank_lines += 1
                if ROUTER_DB_RE.match(text):
                    self.routerdb_lines += 1
            if lineno == 1:
                m = RANCID_HEADER_RE.match(text)
                if m:
                    self._start_rancid(m.group(1).lower(), lineno)
            if self.rancid is None:
                if self.tech is not None:
                    mt = TECH_SECTION_RE.match(text)
                    if mt:
                        self._on_prompt(self.tech, None, mt.group('cmd').strip(), lineno, tech_section=True)
                        continue
                elif self.pre_tech and text.strip() and self._tech_without_prompt(text, lineno):
                    continue
                pm = self._match_prompt(text)
                if pm is not None:
                    kind, host, cmd = pm
                    self.tech = None   # el show tech-support termina con el siguiente prompt real del equipo
                    self._on_prompt(kind, host, cmd, lineno)
                    continue
                if self._just_rejected:
                    self._just_rejected = False   # el prompt rechazado queda como salida del bloque actual
                elif self.tech is not None:
                    pass   # dentro de un show tech-support no se reúnen comandos sueltos con un prompt
                else:
                    det = self._detached_command(text)
                    if det is not None:
                        info.commands_rejoined += 1
                        self._on_prompt(det[0], det[1], text.strip(), lineno)
                        continue
            self._on_output(text, lineno)
        self._close_block(at_eof=True, eof_ended=last_ended)
        self._close_session()
        notes = []
        if info.annotations_removed or info.commands_rejoined:
            notes.append('%d línea(s) de anotación de la herramienta de captura ignoradas; %d comando(s) separados de '
                         'su prompt reunidos con él' % (info.annotations_removed, info.commands_rejoined))
        if info.commands_rebuilt:
            info.message_cites_input = True   # cita comandos de la captura: la consola no muestra este mensaje
            notes.append('%d comando(s) con eco incompleto reconstruidos (%s)' % (
                len(info.commands_rebuilt), ', '.join('línea %d: "%s" -> "%s"' % (ln, a, b_)
                                                      for a, b_, ln in info.commands_rebuilt[:5])))
        for note in notes:
            info.message = (info.message + '; ' if info.message else '') + note
            self.run.log('Archivo %s: %s' % (info.name, note))
        if info.modifying_commands:
            # Solo conteo y números de línea: el texto de un comando tecleado puede llevar un secreto (S-07)
            lines = [ln for _c, ln in info.modifying_commands]
            note = ('la captura incluye %d comando(s) que modifican el equipo (no son de solo lectura), en la(s) '
                    'línea(s) %s%s' % (len(lines), ', '.join(str(x) for x in lines[:10]),
                                       ' y otras' if len(lines) > 10 else ''))
            info.message = (info.message + '; ' if info.message else '') + note
            self.run.warn('Archivo %s: %s' % (info.name, note))

    def _annotation_time(self, text, lineno):
        """Si la anotación sigue a 'show clock' (antes del siguiente comando), su hora UTC es la referencia con la
        que se mide el desfase del reloj de ese equipo, en lugar de la hora de la corrida."""
        m = CAPTURE_ANNOTATION_UTC_RE.search(text)
        if not m or self.session is None:
            return
        try:
            utc = datetime.datetime.strptime(m.group(1) + ' ' + m.group(2), '%Y-%m-%d %H:%M:%S')
        except ValueError:
            return
        b = self.block
        if b is not None and b.parser_name == 'parse_show_clock' and not b.control:
            b.clock_ref_utc = (utc, ref(self.info.name, lineno))   # se asigna al cerrar el bloque
            return
        cb = self.last_clock_block
        if cb is not None and b is not None and b is self.bare_block and cb[0] is self.session.dev:
            cb[0].facts.setdefault('clock_ref_utc', {'utc': utc, 'ref': ref(self.info.name, lineno)})
            self.last_clock_block = None

    def _tech_without_prompt(self, text, lineno):
        """1.6.0 (D24): captura que empieza con un 'show tech' suelto, sin prompt ('sh tech', 'SH TECH'). Antes solo
        se permiten líneas sueltas de control ('term len 0'). Abre una sesión cisco sin nombre de equipo y el bloque
        show tech-support (D22); el nombre se fija después con show version, la configuración o el prompt final.

        Devuelve True si la línea abrió el show tech-support. Cualquier otra línea con contenido cierra la
        posibilidad: un texto sin prompt que no empieza con show tech sigue como antes."""
        t = text.strip()
        if text[0] not in ' \t' and is_show_tech(t):
            self.pre_tech = False
            self.bare_ok = False   # dentro del show tech no hay comandos de shell sin prompt
            self._on_prompt('cisco', None, t, lineno)
            return True
        if not (TECH_PRELUDE_RE.match(t) or CONTROL_COMMAND_RE.match(t)):
            self.pre_tech = False
        return False

    def _detached_command(self, text):
        """Comando que quedó en su propia línea, separado de un prompt sin comando por basura (anotaciones de la
        herramienta de captura, líneas vacías). Devuelve (familia, host) del prompt o None.

        Solo se reúne si el bloque abierto es el de un prompt sin comando y todavía no tiene salida, y si la línea
        tiene forma de comando (verbo conocido, comando de control o comando con parser)."""
        t = text.strip()
        if not t:
            return None
        # Primer prompt de otro equipo (tras telnet/ssh) sin comando: solo se acepta si la siguiente línea con
        # contenido es un comando. Cualquier otra línea con contenido cierra esa posibilidad.
        rb, self.rejected_bare = self.rejected_bare, None
        if text[0] in ' \t':
            return None
        if rb is not None and self._looks_like_command(rb[0], t):
            return rb
        b = self.block
        if b is None or b is not self.bare_block or b.nonblank or self.last_prompt is None:
            return None
        kind, host = self.last_prompt
        return (kind, host) if self._looks_like_command(kind, t) else None

    @staticmethod
    def _looks_like_command(kind, t):
        return bool(CONTROL_COMMAND_RE.match(t) or SESSION_HOP_RE.match(t) or KNOWN_COMMAND_RE.match(t) or
                    find_parser(kind, t)[0] is not None)

    def _start_rancid(self, ctype, lineno):
        """Respaldo de RANCID: todo el archivo es una configuración (con encabezado de comentarios)."""
        self.rancid = ctype
        family, cmd = RANCID_FAMILIES.get(ctype, (None, '(respaldo RANCID: %s)' % ctype))
        self.session = Session(family)
        self.redactor.start_block(family, cmd)
        self._start_block(family, cmd, lineno)
        self.block.backup = True
        self.block.buffer = True
        self.info.message = 'respaldo RANCID (tipo %s)' % ctype

    def is_routerdb(self):
        """True si el archivo es un router.db de RANCID (lista de equipos, no una captura)."""
        return self.nonblank_lines > 0 and self.routerdb_lines >= 0.8 * self.nonblank_lines

    def _match_prompt(self, text):
        if not text or text[0] in ' \t':
            return None
        for kind, rx in PROMPT_PATTERNS:
            m = rx.match(text)
            if not m:
                continue
            gd = m.groupdict()
            host = gd.get('host')
            cmd = (gd.get('cmd') or '').strip()
            if kind == 'routeros' and gd.get('path') and cmd and not cmd.startswith(('/', ':')):
                cmd = gd['path'].strip() + ' ' + cmd   # prompt dentro de un menú: '/ip address> print'
            if self._accept(kind, host, cmd):
                self.bare_ok = False
                self.rejected_bare = None
                self.config_mode = bool(gd.get('mode'))
                self.prompt_mode = gd.get('mode')
                return kind, host, cmd
            if not cmd and host:
                self.rejected_bare = (kind, host)   # se decide con la siguiente línea (ver _detached_command)
                self._just_rejected = True
            return None
        if self.bare_ok and BARE_COMMAND_RE.match(text):
            return 'pfsense', None, text.strip()
        return None

    def _accept(self, kind, host, cmd):
        s = self.session
        if self.tech is not None:
            # 1.6.0 (D22/D24): dentro de un show tech-support solo el prompt real del mismo equipo termina el modo.
            # Con el nombre aún desconocido (captura sin prompt inicial), solo un prompt sin comando o con un comando
            # conocido ('lab-sw-01#', 'lab-sw-01#exit'); el resto es salida de la sección.
            if kind != self.tech:
                return False
            if s is not None and s.host is not None:
                if host_key(host) != s.host:
                    return False
            elif cmd and not (KNOWN_COMMAND_RE.match(cmd) or CONTROL_COMMAND_RE.match(cmd)):
                return False
        if kind == 'clish':
            if s is None or s.family is None or s.host is None:
                return bool(cmd) or (s is not None and s.is_ftd)
            return s.is_ftd
        if host and host.strip().lower() in GENERIC_PROMPT_HOSTS:
            return True
        hk = host_key(host)
        # Un texto con forma de prompt cuyo «comando» no tiene forma de comando no es un prompt: rutas de FRR
        # ('K>* 0.0.0.0/0 via ...'), encabezados de tabla con el hostname de fábrica ('Switch#   Role  Mac Address').
        if cmd and (not (cmd[0].isalpha() or cmd[0] in '/?!') or
                    (cmd[0].isupper() and not KNOWN_COMMAND_RE.match(cmd) and find_parser(kind, cmd.lower())[0] is None
                     and not CONTROL_COMMAND_RE.match(cmd.lower()))):
            return False
        if s is None or s.host is None:
            return True
        if hk == s.host:
            return True
        return self.last_cmd_ended or bool(KNOWN_COMMAND_RE.match(cmd))

    # --- eventos ---
    def _on_prompt(self, kind, host, cmd, lineno, tech_section=False):
        """Prompt con su comando: cierra el bloque anterior y abre uno nuevo. 1.6.0 (D22): una sección de un show
        tech-support entra por aquí con tech_section=True (mismo equipo, host=None) y el mismo flujo."""
        self._close_block()
        self.pre_tech = False
        if host and host.strip().lower() in GENERIC_PROMPT_HOSTS:
            host = None  # prompt genérico (AireOS '(Cisco Controller) >'): el hostname sale de show sysinfo
        hk = host_key(host) if host else None
        s = self.session
        if s is None:
            s = self.session = Session(kind)
        elif hk and s.host and hk != s.host:
            self._close_session()
            s = self.session = Session(kind)
        elif kind != 'clish' and s.host is None and s.family not in (None, 'clish', kind) and hk:
            self._close_session()
            s = self.session = Session(kind)
        if s.family is None:
            s.family = kind
        if kind == 'clish' or re.match(r'^system\s+support\s+diagnostic-cli', cmd, re.I):
            s.is_ftd = True
        s.dev.prompt_families.add(kind)
        if host and '/' in host and 'ha_prompt_ref' not in s.dev.facts and                 any(p.lower() in FAILOVER_PROMPT_SEGMENTS for p in host.split('/')[1:]):
            s.dev.facts['ha_prompt_ref'] = ref(self.info.name, lineno)
        if hk:
            self.bind_host(host, 'prompt')
        if s.dev is not None and self.session_redactor_dev is not s.dev:
            self.session_redactor_dev = s.dev
            self.redactor.asa = False   # el contexto ASA es por equipo
        self.banner_delim = None
        self._scan_candidates(cmd, lineno)
        self.redactor.start_block(kind, cmd)
        mode = self.prompt_mode if self.config_mode else None
        cmd_red = self.redactor.redact_command(cmd, lineno, mode)
        self._drain_redactions()
        self.last_cmd_ended = False
        if self.config_mode:
            cmd_red = publish_config_command(cmd_red)
        self._start_block(kind, cmd_red, lineno, tech=tech_section)
        if tech_section:
            return
        self.last_prompt = (kind, host)
        self.bare_block = self.block if not cmd else None
        if kind == 'cisco' and not self.config_mode and is_show_tech(cmd_red):
            # 1.6.0 (D22): el show tech-support es el contenedor (estado control); cada encabezado de sección de su
            # salida abre un bloque nuevo del mismo equipo hasta el siguiente prompt real.
            self.block.control = True
            self.block.buffer = False
            self.block.parser, self.block.parser_name, self.block.validated = None, '', ''
            self.tech = kind

    def _on_output(self, text, lineno):
        if self.block is None:
            if self.session is None:
                self.session = Session(None)
            self.redactor.start_block(self.session.family, '')
            self._start_block(self.session.family, '', lineno, preamble=True)
            self.block.line_start = lineno
        if lineno <= 6 and self.block.cmd == '' and self.redactor.family != 'routeros' and \
                ROS_EXPORT_HEADER_RE.match(text):
            # /export de RouterOS sin prompt (respaldo): sus reglas (clave=valor, scripts) deben actuar desde aquí
            self.redactor.start_block('routeros', '/export')
        self._scan_candidates(text, lineno)
        red = self.redactor.process(text, lineno)
        if self.redactor.events or self.redactor.cert_events or self.redactor.values:
            self._drain_redactions()
        if red is None:
            self.block.omitted.append(lineno)
        if red is None:
            return
        self.block.add(lineno, red)

    def _drain_redactions(self):
        dev = self.session.dev if self.session else None
        if dev is None:
            self.session = Session(None)
            dev = self.session.dev
        for lineno, rtype, storage, cred, label, klass in self.redactor.events:
            dev.redactions.append((self.info.name, lineno, rtype, klass))
            if klass != CLASS_SECRET:
                continue
            if cred in ('login', 'key', 'xml'):
                dev.creds.append({'kind': cred, 'storage': storage, 'label': label, 'type': rtype,
                                  'ref': ref(self.info.name, lineno)})
            elif cred == 'snmp':
                dev.cfg['snmp_redacted'].append(ref(self.info.name, lineno))
        for lineno in self.redactor.cert_events:
            dev.redactions.append((self.info.name, lineno, 'certificate_block', CLASS_PUBLIC_BLOCK))
        for value, rtype, lineno in self.redactor.values:
            self.run.note_secret(value, rtype, self.info.name, lineno, strict=True)
        self.redactor.events = []
        self.redactor.cert_events = []
        self.redactor.values = []

    def _scan_candidates(self, text, lineno):
        """Autochequeo: registra en memoria los candidatos amplios a secreto de la línea cruda."""
        # Banner multilínea ('banner motd ^C' ... '^C'): texto libre, no hay candidatos (solo formas XML/URL)
        if self.banner_delim is not None:
            if self.banner_delim in text:
                self.banner_delim = None
            for kind, value in secret_candidates(text):
                if kind.startswith('xml:') or kind == 'url_password':
                    self.run.note_secret(value, kind, self.info.name, lineno, strict=False)
            return
        if self.block is not None and self.block.parser_name in FREE_TEXT_PARSERS:
            # Salida de estado (descripciones, nombres): texto libre; solo cuentan las formas XML y URL
            for kind, value in secret_candidates(text):
                if kind.startswith('xml:') or kind == 'url_password':
                    self.run.note_secret(value, kind, self.info.name, lineno, strict=False)
            return
        mb = BANNER_START_RE.match(text)
        if mb:
            delim = mb.group(1)
            rest = text[mb.end():]
            if delim not in rest:
                self.banner_delim = delim
        for kind, value in secret_candidates(text):
            self.run.note_secret(value, kind, self.info.name, lineno, strict=False)

    def bind_host(self, name, source):
        """Fija el hostname de la sesión (primero que se conoce)."""
        s = self.session
        if s is None or not name:
            return
        hk = host_key(name)
        if not hk:
            return
        s.dev.hostnames.append((source, name.strip()))
        if s.host is None:
            s.host = hk
            parts = name.strip().split('/')
            s.host_display = '/'.join([parts[0]] + [p for p in parts[1:] if p.lower() not in FAILOVER_PROMPT_SEGMENTS])

    # --- bloques ---
    def _start_block(self, family, cmd, lineno, preamble=False, tech=False):
        b = Block(family, cmd, lineno, self.info.name)
        b.tech = tech
        if preamble:
            b.cmd = ''
            b.buffer = True
        else:
            c = cmd.strip()
            in_cfg = self.config_mode and c and not CONTROL_COMMAND_RE.match(c) and not re.match(r'^do\s', c, re.I)
            if in_cfg or (MODIFYING_COMMAND_RE.match(c) and not re.match(r'^conf(?:igure)?\s+t', c, re.I)):
                self.info.modifying_commands.append((c, lineno))   # cmd ya viene redactado
            if self.config_mode and re.match(r'^do\s', c, re.I):
                cmd = c[3:].strip()
                c = cmd
            if in_cfg or MODIFYING_COMMAND_RE.match(c) or CONTROL_COMMAND_RE.match(c) or SESSION_HOP_RE.match(c):
                b.control = True
            else:
                # 1.6.0 (D22): algunas secciones de show tech-support nunca usan parser (TECH_NO_PARSER_RE)
                func, validated = (None, None) if tech and TECH_NO_PARSER_RE.match(c) else find_parser(family, cmd)
                if func is None and not tech:
                    toks = c.split(None, 1)
                    full = ECHO_LOSS_PREFIXES.get(toks[0].lower()) if toks else None
                    if full and len(toks) > 1:
                        rebuilt = full + ' ' + toks[1]
                        func, validated = find_parser(family, rebuilt)
                        if func is not None:
                            # Si el equipo respondió con la salida del comando completo, el eco perdió las primeras
                            # letras. Se confirma al cerrar el bloque: si respondió con error, era un error de tipeo.
                            b.rebuilt = (c, rebuilt, lineno)
                if func is not None:
                    b.parser = func
                    b.parser_name = func.__name__
                    b.validated = 'si' if validated else 'no'
                    b.buffer = True
                elif tech:
                    # 1.6.0 (D23): sección sin parser. Se redacta y se registra igual línea por línea, pero su salida
                    # solo se guarda (para raw_sanitized/) si el comando está en la lista de permitidos.
                    if tech_raw_safe(c):
                        b.buffer = bool(self.run.include_raw)
                    else:
                        b.tech_raw_reason = TECH_RAW_REASON
                elif self.run.include_raw:
                    b.buffer = True
        self.block = b

    def _sniff_preamble(self, b):
        """Bloque sin prompt: si parece una configuración (respaldo), se trata como tal."""
        first = [t for _, t in b.lines if t.strip() and not t.lstrip().startswith(('!', '#'))][:40]
        if not first:
            return
        if any(ROS_EXPORT_HEADER_RE.match(t) for _, t in b.lines[:6]):
            # 1.2.5: antes que EdgeOS; un /export de RouterOS también tiene líneas 'set ...'
            b.family = 'routeros'
            b.cmd = '/export'
        elif any(t.startswith('set ') for t in first[:5]) and sum(1 for t in first if t.startswith('set ')) >= 3:
            b.family = 'edgeos'
            b.cmd = 'show configuration commands'
        elif any(CONFIG_SNIFF_RE.match(t) for t in first) and any(t.startswith('interface ') for _, t in b.lines):
            b.family = 'cisco'
            b.cmd = 'show running-config'
        elif any('<pfsense>' in t for t in first):
            b.family = 'pfsense'
            b.cmd = 'cat config.xml'
        elif any(re.match(r'^#.*\bby RouterOS\b', t) for _, t in b.lines[:6]):
            b.family = 'routeros'
            b.cmd = '/export'
        else:
            return
        b.backup = True
        func, validated = find_parser(b.family, b.cmd)
        if func:
            b.parser, b.parser_name, b.validated = func, func.__name__, ('si' if validated else 'no')

    def _close_block(self, at_eof=False, eof_ended=True):
        b = self.block
        if b is None:
            return
        self.block = None
        s = self.session
        dev = s.dev
        dev.source_files.add(self.info.name)
        preamble = (b.cmd == '' and b.parser is None)
        if preamble:
            if b.nonblank == 0:
                return
            b.cmd = '(sin prompt)'
            self._sniff_preamble(b)
            if b.parser is None:
                # Texto antes del primer prompt (banner, login) o archivo sin nada reconocible:
                # no es un comando; se registra solo el conteo de líneas.
                self.preamble_dropped += b.nonblank
                self.run.log('Archivo %s: %d línea(s) sin prompt ni configuración reconocible (%s)'
                             % (self.info.name, b.nonblank, 'antes del primer prompt' if not at_eof
                                else 'sin prompts en el archivo'))
                # No se copia a raw_sanitized/: sin un comando no hay contexto para redactar, y un archivo sin
                # prompts puede ser una lista de credenciales sin palabra clave ('admin,<clave>').
                return
        # Truncado: último bloque, sin salto de línea final, última línea incompleta. En un respaldo
        # (RANCID o configuración sin prompt) o con el terminador de la configuración, la línea está completa.
        if at_eof and not eof_ended and b.nonblank and b.last_text.strip() and not b.control and \
                not b.backup and b.last_text.strip() not in ('end', ': end'):
            b.truncated = True
            if b.lines and b.lines[-1][1] == b.last_text:
                b.lines.pop()
            b.nonblank -= 1
        status = ''
        records = 0
        if b.control:
            status = 'control'
        elif b.tech and b.parser is None:
            status = 'tech_section'   # 1.6.0 (D22): sección de show tech-support sin parser (no es advertencia)
        elif any(COMMAND_ERROR_RE.search(t) for t in b.head):
            status = 'error_en_fuente'  # el equipo respondió con error (comando mal escrito o no soportado)
        elif b.parser is not None:
            ctx = ParseContext(self, b)
            ncfg = len(dev.config_blocks) + len(dev.export_config_blocks)
            try:
                res = b.parser(b, dev, ctx)
                b.is_config = len(dev.config_blocks) + len(dev.export_config_blocks) > ncfg
                records = int(res or 0)
                if b.truncated:
                    status = 'truncated'
                elif b.nonblank == 0:
                    status = 'empty'
                else:
                    status = 'parsed'
            except Exception as exc:  # el bloque queda sin datos; nunca se registra su contenido
                status = 'error_parser'
                self.run.log('Parser %s falló en %s (tipo de excepción: %s)'
                             % (b.parser_name, b.ref(), type(exc).__name__))
                dev.notes.append(('parser_error', b.ref(), b.parser_name, type(exc).__name__))
                records = 0
        else:
            status = 'truncated' if b.truncated else ('empty' if b.nonblank == 0 else 'unparsed')
        if status == 'empty' and EXPECTED_EMPTY_RE.search(b.cmd):
            status = 'vacio_esperado'
        # 1.2.5: todo bloque con salida va a raw_sanitized/ (ya redactado), también los que tienen parser: las tablas
        # no guardan todas las columnas. Una configuración va a configs_sanitized/ y no se repite aquí.
        if status not in ('control', 'empty', 'vacio_esperado') and not getattr(b, 'is_config', False):
            if self.run.include_raw and b.tech_raw_reason:
                # 1.6.0 (D23): solo el motivo, nunca la salida (las líneas ni siquiera se guardaron)
                dev.raw_blocks.append((b.file, b.line_start, b.line_end, b.cmd, [], b.tech_raw_reason))
            elif self.run.include_raw and b.lines:
                lines = list(b.lines)
                if b.parser_name not in FREE_TEXT_PARSERS and not raw_block_secret_reason(b.cmd):
                    lines = [(ln, raw_candidate_redact(self.run, t)) for ln, t in lines]
                dev.raw_blocks.append((b.file, b.line_start, b.line_end, b.cmd, lines, ''))
        if status == 'truncated':
            self.run.warn('Bloque truncado: %s (%s)' % (b.ref(), b.base_cmd()[:60]))
        b.status = status
        b.records = records
        rb = getattr(b, 'rebuilt', None)
        if rb is not None:
            if status in ('parsed', 'truncated'):
                self.info.commands_rebuilt.append(rb)   # hubo salida válida: el eco perdió letras
            else:
                b.parser, b.parser_name, b.validated = None, '', ''   # error de tipeo o sin salida: no se reconstruye
        self.last_clock_block = None
        if b.parser_name == 'parse_show_clock' and status == 'parsed':
            ci = dev.facts.get('clock_info') or {}
            mine = ci.get('ref', '').rsplit(':', 1)
            if len(mine) == 2 and mine[0] == b.file and mine[1].isdigit() and \
                    b.line_start <= int(mine[1]) <= (b.line_end or b.line_start):
                if getattr(b, 'clock_ref_utc', None):
                    dev.facts.setdefault('clock_ref_utc', {'utc': b.clock_ref_utc[0], 'ref': b.clock_ref_utc[1]})
                else:
                    self.last_clock_block = (dev, b)
        dev.commands.append({'file': b.file, 'line_start': b.line_start, 'line_end': b.line_end,
                             'command': b.cmd, 'status': status, 'parser': b.parser_name if status != 'control' else '',
                             'records': records if (b.parser is not None and status != 'error') else '',
                             'validated': b.validated if b.parser is not None else '',
                             'family': b.family})
        if SESSION_END_RE.match(b.cmd.strip()):
            self.last_cmd_ended = True

    def _close_session(self):
        s = self.session
        if s is None:
            return
        self.session = None
        dev = s.dev
        if not dev.commands:
            return
        if s.host:
            device_id = s.host
        else:
            device_id = hostname_from_filename(self.info.name)
            if device_id and device_id not in self.info.devices:
                dev.facts['device_id_source'] = 'INFERIDO (nombre de archivo)'
            else:
                self.unknown_counter += 1
                stem = re.sub(r'[^A-Za-z0-9_-]+', '_', os.path.splitext(os.path.basename(self.info.name))[0])
                device_id = 'unknown-%s-%d' % (stem.lower(), self.unknown_counter)
        dev.device_id = device_id
        if s.is_ftd:
            dev.platform_hits.add('cisco_ftd')
        self.info.devices.add(device_id)
        self.run.registry_merge(device_id, dev, s.host_display)


# =============================================================================
# PARSERS COMUNES
# =============================================================================

KV_COLON_RE = re.compile(r'^\s*([A-Za-z][A-Za-z0-9 /&()._-]*?)\s*:\s?(.*)$')


def _new_neighbor(protocol, block, lineno, **kw):
    rec = {'protocol': protocol, 'neighbor_id': '', 'neighbor_ip': '', 'local_interface': '',
           'remote_interface': '', 'remote_name': '', 'remote_platform': '', 'state': '', 'uptime': '',
           'remote_as': '', 'prefixes_received': '', 'established': None, 'ref': block.ref(lineno)}
    rec.update(kw)
    return rec


@register(('cisco', 'clish', 'edgeos', 'pfsense'), ['show:2 clock:2 <REST>', 'show:2 date', 'date'])
def parse_show_clock(block, dev, ctx):
    """show clock / show date / date: zona horaria mostrada ('show clock detail': fuente de la hora)."""
    for ln, t in block.lines:
        mt = re.match(r'^\s*Time source is (\S+)', t)
        if mt:
            dev.facts['time_source'] = {'value': mt.group(1), 'ref': block.ref(ln)}
    for ln, t in block.lines:
        s = t.strip().lstrip('*.')
        if not s:
            continue
        m = re.match(r'^\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\s+([A-Za-z][A-Za-z0-9+-]{1,9})\s', s)
        if not m:
            m = re.match(r'^[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2}\s+([A-Za-z][A-Za-z0-9+-]{1,9})\s+\d{4}',
                         s)
        if m:
            dev.cfg['timezone_clock'].append({'value': m.group(1), 'ref': block.ref(ln)})
            ci = parse_device_clock(t.strip())
            if ci:
                ci['ref'] = block.ref(ln)
                dev.facts.setdefault('clock_info', ci)
            return 1
        return 0
    return 0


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


@register(('clish',), 'show:2 version:3')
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


@register(('clish',), 'show:2 managers:4')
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


@register(('clish',), 'show:2 network:4')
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


def _acc_log_key(k):
    k = k.lower()
    if k in ('dc', 'log to fmc', 'fmc'):
        return 'dc'
    if 'begin' in k:
        return 'begin'
    if k.endswith('end') or k == 'end':
        return 'end'
    return k


@register(('clish',), 'show:2 access-control-config:4')
def parse_ftd_acc(block, dev, ctx):
    """show access-control-config: política, acción por defecto y reglas (tolerante a variantes)."""
    acc = {'policy': '', 'default_action': '', 'default_ips': '', 'default_logging': {}, 'default_hits': None,
           'rules': [], 'ref': block.ref()}
    cur = None
    section = ''
    last_key = None
    in_logging = False
    logging_indent = 0
    skip = False
    for ln, t in block.lines:
        if not t.strip():
            continue
        tt = t.expandtabs()
        s = tt.strip()
        m = re.match(r'^=+\[\s*(.+?)\s*\]=+$', s)
        if m:
            title = m.group(1)
            in_logging = False
            last_key = None
            mr = re.match(r'^Rule Set:\s*(.+?)(?:\s*\((.*?)\))?$', title, re.I)
            if mr:
                section = mr.group(1).strip()
                cur = None
                skip = False
            elif not acc['policy'] and not title.lower().startswith(('security intelligence', 'advanced')):
                acc['policy'] = title
                cur = 'policy'
                skip = False
            else:
                cur = None
                skip = True
            continue
        m = re.match(r'^-+\[\s*Rule:\s*(.+?)\s*\]-+$', s, re.I)
        if m:
            cur = {'name': m.group(1), 'section': section, 'order': len(acc['rules']) + 1,
                   'ref': block.ref(ln), 'fields': collections.OrderedDict(), 'logging': {}}
            acc['rules'].append(cur)
            in_logging = False
            last_key = None
            skip = False
            continue
        if skip or cur is None:
            continue
        indent = len(tt) - len(tt.lstrip())
        if s.lower().startswith('logging configuration') and ':' not in s:
            in_logging = True
            logging_indent = indent
            last_key = None
            continue
        m = KV_COLON_RE.match(tt)
        if m:
            k, v = m.group(1).strip().lower(), m.group(2).strip()
            if in_logging and indent > logging_indent:
                target = acc['default_logging'] if cur == 'policy' else cur['logging']
                target[_acc_log_key(k)] = v
                continue
            in_logging = False
            if cur == 'policy':
                if k == 'default action':
                    acc['default_action'] = v
                    acc['default_action_ref'] = block.ref(ln)
                elif k in ('default policy', 'intrusion policy'):
                    acc['default_ips'] = v
                elif k == 'rule hits':
                    acc['default_hits'] = to_int(v)
                last_key = None
            else:
                cur['fields'][k] = [v] if v else []
                last_key = k
            continue
        if cur != 'policy' and last_key is not None and not in_logging:
            cur['fields'][last_key].append(s)
    dev.acc = acc
    ctx.platform('cisco_ftd')
    return len(acc['rules']) + (1 if acc['default_action'] else 0)


# =============================================================================
# PARSERS CISCO IOS / IOS-XE / ASA / FTD diagnostic CLI (prioridad 1)
# =============================================================================

@register(('cisco',), 'show:2 version:3')
def parse_cisco_show_version(block, dev, ctx):
    """show version: distingue ASA/FTD (lina), IOS/IOS-XE y NX-OS por el contenido."""
    joined = '\n'.join(t for _, t in block.lines)
    if 'Adaptive Security Appliance' in joined:
        return _parse_asa_version(block, dev, ctx, mate=False)
    if 'NX-OS' in joined or 'Nexus Operating System' in joined:
        return _parse_nxos_version(block, dev, ctx)
    if re.search(r'Cisco IOS|IOS-XE|IOSXE|IOS \(tm\)|Cisco Internetwork Operating System', joined):
        return _parse_ios_version(block, dev, ctx)
    return _parse_other_version(block, dev, ctx, joined)


@register(('cisco',), 'failover:4 exec:2 mate show:2 version:3')
def parse_mate_show_version(block, dev, ctx):
    """failover exec mate show version: serie y versión de la otra unidad."""
    return _parse_asa_version(block, dev, ctx, mate=True)


def _parse_asa_version(block, dev, ctx, mate):
    n = 0
    prefix = 'mate_' if mate else ''
    for ln, t in block.lines:
        s = t.strip()
        m = re.search(r'Cisco Adaptive Security Appliance Software Version (\S+)', s)
        if m:
            dev.set_fact(prefix + 'lina_version', m.group(1))
            if not mate:
                ctx.platform('cisco_asa')
            n += 1
            continue
        m = re.match(r'^Hardware:\s+([^,]+),', s)
        if m:
            dev.set_fact(prefix + 'hw_model', m.group(1).strip())
            n += 1
            continue
        m = re.match(r'^Serial Number:\s*(\S+)', s)
        if m:
            dev.set_fact(prefix + 'serial', m.group(1))
            n += 1
            continue
        m = re.match(r'^(\S+) up (\d.+?)\s*$', s)
        if m and not mate:
            dev.set_fact('uptime', m.group(2))
            n += 1
            continue
        m = re.match(r'^Configuration last modified by (\S+) at (.+?)\s*$', s)
        if m and not mate:
            dev.set_fact('last_config_change', '%s by %s' % (normalize_cisco_timestamp(m.group(2)), m.group(1)))
            n += 1
    return n


def _parse_ios_version(block, dev, ctx):
    n = 0
    texts = [t for _, t in block.lines]
    joined = '\n'.join(texts)
    xe = bool(re.search(r'IOS XE|IOSXE|IOS-XE', joined))
    ctx.platform('cisco_iosxe' if xe else 'cisco_ios')
    if re.search(r'\bC9800\b|C9800-', joined):
        ctx.platform('cisco_wlc9800')
    version = None
    current_switch = None
    first_serial = None
    serial_by_switch = {}
    stack_rows = []
    in_table = False
    lic = []
    lic_state = 0   # 1: dentro de 'Technology Package License Information'; 2: ya hubo filas
    for ln, t in block.lines:
        s = t.rstrip()
        m = re.match(r'^Cisco IOS XE Software, Version (\S+)', s)
        if m:
            version = strip_version_zeros(m.group(1).rstrip(','))
            n += 1
            continue
        m = re.match(r'^(?:Cisco IOS Software|IOS \(tm\)).*?Version ([^,\s]+)', s)
        if m:
            if version is None:
                version = strip_version_zeros(m.group(1)) if xe else m.group(1)
            n += 1
            continue
        m = re.match(r'^cisco (\S+) \(.+?\) (?:processor|with \d+K)', s, re.I)
        if m:
            dev.set_fact('model', m.group(1))
            n += 1
            continue
        m = re.match(r'^\s*Model [Nn]umber\s*:\s*(\S+)', s)
        if m:
            dev.set_fact('model_number', m.group(1))
            continue
        m = re.match(r'^(\S+) uptime is (.+)$', s)
        if m:
            dev.set_fact('uptime', m.group(2).strip())
            hint = getattr(ctx, 'set_hostname_if_unknown', None)   # 1.6.0 (D24): show tech sin prompt
            if hint is not None:
                hint(m.group(1), 'show version')
            continue
        m = re.match(r'^Last reload reason:\s*(.+)$', s)
        if m:
            dev.set_fact('last_reload_reason', m.group(1).strip(), override=True)
            continue
        m = re.match(r'^Last reset from (.+)$', s)
        if m:
            dev.set_fact('last_reload_reason', m.group(1).strip())
            continue
        m = re.match(r'^System returned to ROM by (.+?)(?:\s+at\s+.*)?$', s)
        if m:
            dev.set_fact('rom_return', m.group(1).strip())
            continue
        m = re.match(r'^Processor board ID (\S+)', s)
        if m:
            dev.set_fact('board_id', m.group(1))
            continue
        m = re.match(r'^(BOOTLDR|ROM):\s*(.+)$', s)
        if m:
            mv = re.search(r'Version\s+([^,\s]+)', m.group(2))
            val = mv.group(1) if mv else m.group(2).strip()
            if m.group(1) == 'BOOTLDR' or mv or 'rom_version' not in dev.facts:
                dev.set_fact('rom_version', val, override=True)
            continue
        m = re.match(r'^System image file is "?([^"]+)"?', s)
        if m:
            dev.set_fact('image_file', m.group(1).strip())
            continue
        m = re.match(r'^Configuration register is (.+)$', s)
        if m:
            dev.set_fact('config_register', m.group(1).strip())
            continue
        m = re.match(r'^(?:License (?:Level|Type)|Smart Licensing Status):\s*(.+)$', s)
        if m:
            lic.append(' '.join(s.split()))
            continue
        if re.match(r'^Technology Package License Information', s):
            lic_state = 1
            continue
        if lic_state:
            st = s.strip()
            if not st or re.match(r'^-{5,}$', st):
                if lic_state == 2:
                    lic_state = 0
                continue
            if re.match(r'^(?:Technology|Current|Module)\b', st, re.I):
                continue
            lic.append(' '.join(st.split()))
            lic_state = 2
            continue
        m = re.match(r'^Switch\s+0*(\d+)\s*$', s)
        if m:
            current_switch = int(m.group(1))
            in_table = False
            continue
        m = re.match(r'^\s*System [Ss]erial [Nn]umber\s*:\s*(\S+)', s)
        if m:
            if current_switch is None:
                first_serial = m.group(1)
            else:
                serial_by_switch[current_switch] = m.group(1)
            n += 1
            continue
        if re.match(r'^Switch\s+Ports\s+Model', s):
            in_table = True
            continue
        if in_table:
            m = re.match(r'^\s*(\*)?\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)', s)
            if m:
                stack_rows.append((int(m.group(2)), m.group(4), m.group(5), bool(m.group(1))))
            elif s.strip() and not s.strip().startswith('-'):
                in_table = False
    if version:
        dev.set_fact('sw_version', version)
    if 'last_reload_reason' not in dev.facts and dev.facts.get('rom_return'):
        dev.set_fact('last_reload_reason', dev.facts['rom_return'])
    star = None
    for num, model, _ver, is_star in stack_rows:
        if is_star:
            star = num
    if first_serial:
        serial_by_switch.setdefault(star if star is not None else 1, first_serial)
    if stack_rows:
        for num, model, _ver, is_star in sorted(stack_rows):
            dev.units.append({'unit': 'switch %d' % num, 'model': model, 'serial': serial_by_switch.get(num, ''),
                              'ha_role': '', 'ha_state': '',
                              'source': 'show version', 'ref': block.ref()})
        if len(stack_rows) > 1:
            dev.set_fact('ha_mode', 'stack (%d)' % len(stack_rows))
    elif first_serial or dev.facts.get('board_id'):
        dev.units.append({'unit': 'chassis', 'model': dev.facts.get('model', ''),
                          'serial': first_serial or dev.facts.get('board_id', ''), 'ha_role': '', 'ha_state': '',
                          'source': 'show version', 'ref': block.ref()})
    if lic:
        dev.set_fact('license', '; '.join(_unique(lic)))
    return n


def _parse_nxos_version(block, dev, ctx):
    """NX-OS show version (prioridad 2, validado=no)."""
    ctx.platform('cisco_nxos')
    n = 0
    after_reset = False
    for ln, t in block.lines:
        s = t.strip()
        if after_reset:
            after_reset = False
            mr = re.match(r'^Reason:\s*(.+)$', s)
            if mr:
                dev.set_fact('last_reload_reason', mr.group(1).strip())
                continue
        if re.match(r'^Last reset\b', s) and 'Reason:' not in s:
            after_reset = True
        m = re.match(r'^(?:NXOS|system):\s+version\s+(\S+)', s)
        if m:
            dev.set_fact('sw_version', m.group(1))
            n += 1
        m = re.match(r'^cisco (Nexus\s?\S+.*?) [Cc]hassis', s)
        if m:
            dev.set_fact('model', m.group(1))
        m = re.match(r'^Processor Board ID (\S+)', s)
        if m:
            dev.set_fact('board_id', m.group(1))
        m = re.match(r'^Device name:\s*(\S+)', s)
        if m:
            ctx.set_hostname(m.group(1), 'show version')
        m = re.match(r'^Kernel uptime is (.+)$', s)
        if m:
            dev.set_fact('uptime', m.group(1))
        m = re.match(r'^Last reset.*Reason:\s*(.+)$', s)
        if m:
            dev.set_fact('last_reload_reason', m.group(1))
    if dev.facts.get('board_id') and not any(u.get('unit') == 'chassis' for u in dev.units):
        dev.units.append({'unit': 'chassis', 'model': dev.facts.get('model', ''), 'serial': dev.facts['board_id'],
                          'ha_role': '', 'ha_state': '', 'source': 'show version', 'ref': block.ref()})
    return n


def _parse_other_version(block, dev, ctx, joined):
    """Firmas de otras plataformas en show version (prioridad 2, solo identificación)."""
    if re.search(r'Dell (?:EMC )?Networking OS10|OS10 Enterprise', joined):
        ctx.platform('dell_os10')
        return _dell_kv_identity(block, dev, ctx)
    if re.search(r'Dell (?:EMC )?Networking OS|Dell Force10|FTOS|Dell Application Software', joined):
        ctx.platform('dell_os9')
        return _dell_kv_identity(block, dev, ctx)
    if 'Cisco Identity Services Engine' in joined:
        ctx.platform('cisco_ise')
        m = re.search(r'Cisco Identity Services Engine\s*\n-*\s*\n?\s*Version\s*:\s*(\S+)', joined)
        if m:
            dev.set_fact('sw_version', m.group(1))
            return 1
    m = re.search(r'(?:Version|version)\s*:?\s*(\d+\.\d+\S*)', joined)
    if m:
        dev.set_fact('sw_version', m.group(1))
    return 0


@register(('cisco',), ['show:2 inventory:3 <REST>', 'failover:4 exec:2 mate show:2 inventory:3 <REST>'])
def parse_inventory(block, dev, ctx):
    """show inventory: NAME/DESCR/PID/VID/SN (sin distinguir mayúsculas)."""
    if block.cmd.lower().startswith('failover'):
        return 0
    cur = None
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*NAME:\s*"([^"]*)"\s*,\s*DESCR:\s*"([^"]*)"', t, re.I)
        if m:
            cur = {'name': m.group(1), 'descr': m.group(2), 'pid': '', 'vid': '', 'sn': '', 'ref': block.ref(ln)}
            dev.inventory.append(cur)
            n += 1
            continue
        m = re.match(r'^\s*PID:\s*(.*?)\s*,\s*VID:\s*(.*?)\s*,\s*SN:\s*(.*?)\s*$', t, re.I)
        if m and cur is not None:
            cur['pid'], cur['vid'], cur['sn'] = m.group(1), m.group(2), m.group(3)
    if n == 0:
        return _dell_kv_identity(block, dev, ctx)  # Dell OS9/OS10 'Clave : valor' (validado=no)
    return n


@register(('cisco',), 'show:2 failover:4')
def parse_asa_failover(block, dev, ctx):
    """show failover: estado, rol y estado de cada unidad, series Ours/Mate, IPs por unidad."""
    fo = {'state': '', 'unit': '', 'this': None, 'other': None, 'serial_ours': '', 'serial_mate': '',
          'ref': block.ref()}
    host = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^Failover (On|Off)\b', s)
        if m:
            fo['state'] = m.group(1)
            n += 1
            continue
        m = re.match(r'^Failover unit (\S+)', s)
        if m:
            fo['unit'] = m.group(1)
            continue
        m = re.match(r'^Serial Number:\s*Ours\s+(\S+?),\s*Mate\s+(\S+)', s)
        if m:
            fo['serial_ours'], fo['serial_mate'] = m.group(1), m.group(2)
            continue
        m = re.match(r'^(This|Other) host:\s*(\S+)\s*-\s*(.+?)\s*$', s)
        if m:
            host = 'this' if m.group(1) == 'This' else 'other'
            fo[host] = {'role': m.group(2), 'state': m.group(3), 'model': '', 'ifaces': collections.OrderedDict(),
                        'ref': block.ref(ln)}
            n += 1
            continue
        if s.startswith('Stateful Failover'):
            host = None
            continue
        if host:
            m = re.match(r'^slot 0:\s*(\S+)\s+hw/sw', s)
            if m:
                fo[host]['model'] = m.group(1)
                continue
            m = re.match(r'^Interface (\S+) \((\d+\.\d+\.\d+\.\d+)\)', s)
            if m:
                fo[host]['ifaces'][m.group(1)] = m.group(2)
    dev.facts['failover'] = fo
    if n:
        dev.flags.add('asa_signature')  # 'show failover' solo existe en ASA/FTD (también con '| include')
    if fo['state']:
        dev.set_fact('ha_mode', 'failover %s' % fo['state'], override=True)
    # Con filtro ('show failover | include This host|Other host') no sale 'Failover On', pero las dos unidades sí
    if fo['state'] == 'On' or (not fo['state'] and fo['this'] and fo['other']):
        for which, serial, unit in (('this', fo['serial_ours'], 'this_host'), ('other', fo['serial_mate'], 'other_host')):
            h = fo[which]
            if h:
                dev.units.append({'unit': unit, 'model': h['model'], 'serial': serial, 'ha_role': h['role'],
                                  'ha_state': h['state'], 'source': 'show failover', 'ref': h['ref']})
    return n


@register(('cisco',), 'show:2 nameif:3')
def parse_asa_nameif(block, dev, ctx):
    """show nameif: interfaz, nameif y nivel de seguridad."""
    n = 0
    for ln, t in block.lines:
        parts = t.expandtabs().split()
        if len(parts) < 3 or parts[0].lower() == 'interface':
            continue
        if parts[-1].isdigit():
            rec = dev.iface(parts[0])
            rec['nameif'] = parts[1]
            rec['security_level'] = parts[-1]
            rec['refs'].append(block.ref(ln))
            n += 1
    return n


IP_BRIEF_RE = re.compile(r'^(?P<if>\S+)\s+(?P<ip>\S+)\s+(?P<ok>YES|NO|\?)\s+(?P<method>\S+)\s+'
                         r'(?P<status>administratively down|up|down|deleted|reset)\s+(?P<proto>up|down)\b', re.I)


@register(('cisco',), ['show:2 interface:3 ip:2 brief:2', 'show:2 ip:2 interface:3 brief:2 <REST>'])
def parse_ip_int_brief(block, dev, ctx):
    """show interface ip brief / show ip interface brief (NX-OS 'vrf all' se delega, validado=no)."""
    if any('IP Interface Status for VRF' in t or re.search(r'protocol-\w+/link-\w+/admin-\w+', t)
           for _, t in block.lines[:50]):
        return parse_nxos_ip_brief(block, dev, ctx)
    n = 0
    for ln, t in block.lines:
        m = IP_BRIEF_RE.match(t.expandtabs())
        if not m:
            continue
        rec = dev.iface(m.group('if'))
        ip = m.group('ip')
        if is_ipv4(ip) and not rec['ipv4']:
            rec['ipv4'] = ip
        st = m.group('status').lower()
        if st.startswith('admin'):
            rec['admin'] = 'down'
            rec['oper'] = 'down'
        else:
            rec['admin'] = 'up'
            if rec['oper'] != 'err-disabled':
                rec['oper'] = 'up' if m.group('proto').lower() == 'up' else 'down'
        rec['ip_method'] = m.group('method')
        rec['refs'].append(block.ref(ln))
        rec['status_ref'] = block.ref(ln)   # evidencia de ST-03: la línea del estado, no la configuración
        n += 1
    return n


@register(('cisco',), 'show:2 interfaces:3 status:4')
def parse_ios_int_status(block, dev, ctx):
    """show interfaces status: nombre truncado, connected/notconnect/err-disabled, VLAN/trunk."""
    header = None
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs()
        if header is None:
            if re.match(r'^Port\s+Name\s+Status\s+Vlan', tt):
                header = {'name': tt.index('Name'), 'status': tt.index('Status'), 'vlan': tt.index('Vlan')}
            elif re.match(r'^Port\s+Description\s+Status\b', tt) and 'Vlan' in tt:
                # Dell OS9/OS10 (validado=no): Port Description Status Speed Duplex [Mode] Vlan
                header = {'name': tt.index('Description'), 'status': tt.index('Status'), 'vlan': tt.index('Vlan'),
                          'dell': True}
            continue
        if not tt.strip() or re.match(r'^\s*-{5,}\s*$', tt):
            continue
        port = tt.split()[0]
        name_start = max(header['name'], len(port) + 1)
        name = tt[name_start:header['status']].strip() if len(tt) > name_start else ''
        if name == '--':
            name = ''   # NX-OS: sin descripción
        rest = tt[header['status']:].split()
        if not rest:
            continue
        status = rest[0].lower()
        vlan = rest[1] if len(rest) > 1 else ''
        if header.get('dell'):
            extra = {'port_status': rest[0]}
        else:
            extra = {'port_status': rest[0], 'duplex': rest[2] if len(rest) > 2 else '',
                     'speed': rest[3] if len(rest) > 3 else '', 'media_type': ' '.join(rest[4:])}
        if header.get('dell'):
            vlan = tt[header['vlan']:].split()[0] if len(tt) > header['vlan'] and tt[header['vlan']:].split() else ''
            status = {'up': 'connected', 'down': 'notconnect'}.get(status, status)
        rec = dev.iface(port)
        rec.update((k, v) for k, v in extra.items() if v)
        if name and not rec['description']:
            rec['description_short'] = name
        if status == 'connected':
            rec['oper'] = 'up'
            rec['admin'] = rec['admin'] or 'up'
        elif status == 'disabled':
            rec['admin'] = 'down'
            rec['oper'] = 'down'
        else:
            rec['oper'] = status
            if status in ('notconnect', 'err-disabled'):
                rec['admin'] = rec['admin'] or 'up'
        if vlan:
            rec['vlan'] = vlan
        rec['refs'].append(block.ref(ln))
        rec['status_ref'] = block.ref(ln)
        n += 1
    return n


@register(('cisco',), 'show:2 vrf:2')
def parse_ios_vrf(block, dev, ctx):
    """show vrf (IOS-XE): nombre, RD e interfaces (con líneas de continuación)."""
    if any(re.match(r'^\s*VRF-Name\s+VRF-ID\b|^\s*Name\s+VRF ID\b', t) for _, t in block.lines[:10]):
        return parse_vrf_other(block, dev, ctx)   # NX-OS / FTD
    header = None
    cur = None
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs()
        if header is None:
            if re.search(r'Name\s+Default RD\s+Protocols\s+Interfaces', tt):
                header = {'rd': tt.index('Default RD'), 'proto': tt.index('Protocols'), 'ifs': tt.index('Interfaces')}
            continue
        if not tt.strip():
            continue
        name = tt[:header['rd']].strip()
        ifs = tt[header['ifs']:].split() if len(tt) > header['ifs'] else []
        if name:
            rd = tt[header['rd']:header['proto']].strip()
            cur = dev.vrfs.setdefault(name, {'rd': '', 'interfaces': [], 'ref': block.ref(ln)})
            if rd and rd != '<not set>':
                cur['rd'] = rd
            n += 1
        if cur is not None:
            for i in ifs:
                full = expand_iface(i)
                if full not in cur['interfaces']:
                    cur['interfaces'].append(full)
                dev.iface(full)['vrf'] = name if name else dev.iface(full)['vrf']
    for vname, v in dev.vrfs.items():
        for i in v['interfaces']:
            dev.iface(i)['vrf'] = vname
    return n


ROUTE_CODE_RE = re.compile(r'^[A-Za-z*+%&][A-Za-z0-9*+%& ]{0,7}$')
ROUTE_AGE_RE = re.compile(r'^(?:\d+[ywdhms](?:\d+[ywdhms]){0,3}|\d{1,2}:\d{2}:\d{2}|never)$')
ROUTE_PROTOCOLS = {'L': 'local', 'C': 'connected', 'S': 'static', 'R': 'rip', 'M': 'mobile', 'B': 'bgp',
                   'D': 'eigrp', 'EX': 'eigrp', 'O': 'ospf', 'i': 'isis', 'U': 'static', 'o': 'odr',
                   'P': 'periodic', 'H': 'nhrp', 'l': 'lisp', 'a': 'application', 'm': 'omp', 'V': 'vpn',
                   'K': 'kernel', 'SI': 'static', 'BI': 'bgp', 'E': 'egp', 'n': 'nat', 'Ni': 'nat', 'No': 'nat',
                   'Nd': 'nat', 'I': 'igrp'}


def route_code_norm(code):
    """'S*' -> 'S', 'O*E2' -> 'O E2', 'O IA' -> 'O IA'."""
    return norm_space((code or '').replace('*', ' ').replace('+', ' '))


def route_protocol(code):
    c = route_code_norm(code)
    first = c.split()[0] if c else ''
    return ROUTE_PROTOCOLS.get(first) or ROUTE_PROTOCOLS.get(first[:1], first.lower())


def _parse_route_tail(tail):
    """'[110/20] via 10.1.1.1, 5d02h, Vlan10' -> (ad, metric, next_hop, age, interface)."""
    ad = metric = nh = age = iface = ''
    tail = tail.strip()
    m = re.match(r'^\[(\d+)/(\d+)\]\s*(.*)$', tail)
    if m:
        ad, metric, tail = m.group(1), m.group(2), m.group(3)
    others = []
    if tail.startswith('via '):
        parts = [p.strip() for p in tail[4:].split(',')]
        nh = parts[0].split()[0] if parts and parts[0] else ''
        others = parts[1:]
    elif tail.startswith(('is directly connected', 'is a summary', 'is subnetted', 'connected by VPN')):
        others = [p.strip() for p in tail.split(',')][1:]
    for o in others:
        if not o:
            continue
        if ROUTE_AGE_RE.match(o):
            age = o
        elif ' ' in o or o in ('onlink', 'inactive', 'blackhole'):
            continue   # FRR/VyOS: 'weight 1', 'label ...', 'onlink' no son interfaces
        else:
            iface = o
    return ad, metric, nh, age, iface


@register(('cisco',), ['show:2 route:2', 'show:2 route:2 management-only:4', 'show:2 route:2 vrf <ARG>',
                       'show:2 ip:2 route:2', 'show:2 ip:2 route:2 vrf <ARG>',
                       'show:2 ip:2 route:2 static|connected|ospf|bgp|eigrp',
                       'show:2 ip:2 route:2 vrf <ARG> static|connected|ospf|bgp|eigrp'])
def parse_cisco_routes(block, dev, ctx):
    """show route / show ip route [vrf X]: máscaras punteadas o CIDR, multipath, 'N subnets'.

    Si la salida es de NX-OS ('ubest/mbest') o de ISE ('Destination Gateway'), se delega (validado=no).
    """
    if any('ubest/mbest' in t for _, t in block.lines[:400]):
        return parse_nxos_routes(block, dev, ctx)
    if any(re.match(r'^\s*Destination\s+Gateway\b', t) for _, t in block.lines[:20]):
        return _generic_route_rows(block, dev)
    cmd = block.base_cmd().lower()
    table = 'global'
    mv = re.search(r'\bvrf\s+(\S+)', block.base_cmd(), re.I)
    if 'management-only' in cmd:
        table = 'management-only'
    elif mv:
        table = mv.group(1)
    vrf_wild = table in ('*', 'all')
    if vrf_wild:
        table = 'global'   # IOS imprime primero la tabla global, sin encabezado 'Routing Table:'
    headers = []
    last = None
    pending = None
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        if not tt.strip():
            continue
        s = tt.strip()
        mt = re.match(r'^Routing Table:\s*(\S+)', s)
        if mt:
            if vrf_wild:
                table = mt.group(1)
            continue
        if s.startswith(('Codes:', 'Gateway of last resort')) or re.match(r'^[A-Za-z0-9*+%&]{1,3} - ', s):
            continue
        mh = re.match(r'^(\d+\.\d+\.\d+\.\d+)(?:/(\d+))?\s+is\s+(variably\s+)?subnetted,\s+(\d+)\s+subnets', s)
        if mh and tt[0] == ' ':
            hl = int(mh.group(2)) if mh.group(2) else None
            cl = classful_len(mh.group(1))
            if mh.group(3):
                # 'X/len is variably subnetted': X/len es la red mayor
                net = make_net(mh.group(1), hl if hl is not None else cl)
            else:
                # 'X/len is subnetted, N subnets': X es la red mayor con clase y /len es el largo de cada subred
                # (192.168.215.0/29 is subnetted -> subredes /29 dentro de 192.168.215.0/24)
                net = make_net(mh.group(1), cl if hl is None or hl >= cl else hl)
            headers.append({'net': net, 'declared': int(mh.group(4)), 'seen': set(),
                            'len': None if mh.group(3) else hl})
            continue
        if tt[0] == ' ':
            mc = re.match(r'^\[(\d+)/(\d+)\]\s+via\s+(.*)$', s)
            if mc and pending is not None:
                ad, metric, nh, age, iface = _parse_route_tail(s)
                pending.update({'ad': ad, 'metric': metric, 'next_hop': nh, 'age': age, 'interface': iface})
                dev.routes.append(pending)
                last = pending
                pending = None
                n += 1
            elif mc and last is not None:
                ad, metric, nh, age, iface = _parse_route_tail(s)
                new = last.copy()
                new.update({'ad': ad, 'metric': metric, 'next_hop': nh, 'age': age, 'interface': iface,
                            'ecmp_index': last['ecmp_index'] + 1, 'ref': block.ref(ln)})
                dev.routes.append(new)
                last = new
                n += 1
            elif pending is not None and s.startswith('is directly connected'):
                ad, metric, nh, age, iface = _parse_route_tail(s)
                pending.update({'interface': iface, 'age': age})
                dev.routes.append(pending)
                last = pending
                pending = None
                n += 1
            elif last is not None and s.startswith('is directly connected'):
                ad, metric, nh, age, iface = _parse_route_tail(s)   # ECMP de estática por interfaz
                new = last.copy()
                new.update({'next_hop': '', 'interface': iface, 'age': age or last['age'],
                            'ecmp_index': last['ecmp_index'] + 1, 'ref': block.ref(ln)})
                dev.routes.append(new)
                last = new
                n += 1
            continue
        mip = re.search(r'\d+\.\d+\.\d+\.\d+', tt)
        if not mip:
            continue
        code = tt[:mip.start()].strip()
        if not code or not ROUTE_CODE_RE.match(code):
            continue
        rest = tt[mip.start():]
        mp = re.match(r'^(\d+\.\d+\.\d+\.\d+)(?:/(\d+)|\s+(\d+\.\d+\.\d+\.\d+)(?=\s|$))?\s*(.*)$', rest)
        if not mp:
            continue
        ip, plen, mask, tail = mp.group(1), mp.group(2), mp.group(3), mp.group(4)
        if plen is None and mask:
            plen = mask_to_len(mask)
        if plen is None:
            for h in reversed(headers):
                if h['len'] is not None and h['net'] is not None and ipaddress.IPv4Address(ip) in h['net']:
                    plen = h['len']
                    break
        if plen is None:
            plen = 32
        net = make_net(ip, int(plen))
        if net is None:
            continue
        route = RouteRec(**{'table': table, 'code': code, 'protocol': route_protocol(code), 'prefix': str(net.network_address),
                 'prefix_len': net.prefixlen, 'next_hop': '', 'interface': '', 'ad': '', 'metric': '', 'age': '',
                 'selected': True, 'ecmp_index': 0, 'ref': block.ref(ln)})
        for h in reversed(headers):
            if h['net'] is not None and net.subnet_of(h['net']):
                h['seen'].add((route['prefix'], route['prefix_len']))
                break
        if not tail:
            pending = route
            continue
        ad, metric, nh, age, iface = _parse_route_tail(tail)
        route.update({'ad': ad, 'metric': metric, 'next_hop': nh, 'age': age, 'interface': iface})
        dev.routes.append(route)
        last = route
        pending = None
        n += 1
    # El encabezado 'N subnets' cuenta TODAS las subredes de la red mayor: con filtro de protocolo o '|' la salida
    # lista solo una parte y no es un truncamiento.
    filtered = block.has_filter() or bool(re.search(r'\b(?:static|connected|ospf|bgp|eigrp|rip|isis|odr|local|'
                                                     r'summary|longer-prefixes)\b', block.base_cmd().lower()))
    for h in headers:
        if h['declared'] > len(h['seen']) and not filtered:
            block.truncated = True
    return n


def ospf_established(state):
    """Adyacencia OSPF completa (FULL)."""
    return (state or '').upper().replace('-', '').split('/')[0] == 'FULL'


OSPF_NBR_RE = re.compile(r'^\s*(?P<id>\d+\.\d+\.\d+\.\d+)\s+(?P<pri>\d+)\s+(?P<state>[A-Za-z0-9-]+(?:/\s*[A-Za-z-]+)?)\s+'
                         r'(?P<t>\S+)\s+(?P<addr>\d+\.\d+\.\d+\.\d+)\s+(?P<if>\S+)')


@register(('cisco', 'edgeos'), ['show:2 ospf:2 neighbor:2', 'show:2 ip:2 ospf:2 neighbor:2'])
def parse_ospf_neighbors(block, dev, ctx):
    """show [ip] ospf neighbor (IOS, ASA/FTD, EdgeOS)."""
    n = 0
    uptime_col = False
    for ln, t in block.lines:
        if 'Neighbor ID' in t and 'State' in t:
            uptime_col = 'Up Time' in t
            continue
        m = OSPF_NBR_RE.match(t.expandtabs())
        if not m:
            continue
        state = re.sub(r'\s+', '', m.group('state'))
        rec = _new_neighbor('ospf', block, ln, neighbor_id=m.group('id'), neighbor_ip=m.group('addr'),
                            local_interface=m.group('if'), state=state,
                            uptime=m.group('t') if uptime_col else '', established=ospf_established(state))
        dev.neighbors.append(rec)
        n += 1
    return n


BGP_ROW_RE = re.compile(r'^\*?(?P<nbr>\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+:[0-9a-fA-F:]*)\s+(?P<v>\d)\s+(?P<as>[\d.]+)\s+'
                        r'(?P<rcvd>\d+)\s+(?P<sent>\d+)\s+(?P<tbl>\d+)\s+(?P<inq>\d+)\s+(?P<outq>\d+)\s+'
                        r'(?P<updown>\S+)\s+(?P<state>.+?)\s*$')


@register(('cisco',), ['show:2 bgp:2 summary:2', 'show:2 ip:2 bgp:2 summary:2', 'show:2 bgp:2 ipv4 unicast:3 summary:2',
                       'show:2 ip:2 bgp:2 ipv4 unicast:3 summary:2', 'show:2 bgp:2 all summary:2',
                       'show:2 bgp:2 vrf <ARG> summary:2'])
def parse_bgp_summary(block, dev, ctx):
    """show [ip] bgp summary: router-id, AS local y estado o prefijos por vecino."""
    n = 0
    in_table = False
    carry = None
    for ln, t in block.lines:
        s = t.strip()
        m = re.search(r'BGP router identifier (\S+?), local AS number (\S+)', s)
        if m:
            dev.set_fact('bgp_router_id', m.group(1))
            dev.set_fact('bgp_local_as', m.group(2))
            continue
        if s.startswith('Neighbor') and 'State/PfxRcd' in s:
            in_table = True
            continue
        if not in_table or not s:
            continue
        if carry is not None:
            s = carry + ' ' + s
            carry = None
        elif re.match(r'^\S+$', s):
            carry = s
            continue
        m = BGP_ROW_RE.match(s)
        if not m:
            continue
        st = m.group('state')
        established = st.isdigit()
        rec = _new_neighbor('bgp', block, ln, neighbor_ip=m.group('nbr'), remote_as=m.group('as'),
                            uptime=m.group('updown'), state='Established' if established else st,
                            prefixes_received=int(st) if established else '', established=established)
        dev.neighbors.append(rec)
        n += 1
    return n


@register(('cisco',), 'show:2 nat:3 detail:3')
def parse_asa_nat_detail(block, dev, ctx):
    """show nat detail: sección manual/auto, línea, tipo, interfaces, original/traducido, contadores."""
    section = ''
    cur = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^(Manual|Auto) NAT Policies \(Section (\d+)\)', s)
        if m:
            if m.group(1) == 'Auto':
                section = 'auto'
            else:
                section = 'manual' if m.group(2) == '1' else 'manual-after-auto'
            cur = None
            continue
        m = re.match(r'^(\d+)\s+\((\S+?)\)\s+to\s+\((\S+?)\)\s+(?:after-auto\s+)?(source|destination)\s+(static|dynamic)\b(.*)$',
                     s)
        if m and not t[:1].isspace():
            cur = {'section': section, 'line': int(m.group(1)), 'type': m.group(5), 'real_if': m.group(2),
                   'mapped_if': m.group(3), 'original': '', 'translated': '', 'translate_hits': '',
                   'untranslate_hits': '', 'spec': m.group(6).strip(), 'ref': block.ref(ln), 'dst_original': '',
                   'dst_translated': '', 'service': ''}
            dev.nat.append(cur)
            n += 1
            continue
        if cur is None:
            continue
        m = re.search(r'translate_hits\s*=\s*(\d+),\s*untranslate_hits\s*=\s*(\d+)', s)
        if m:
            cur['translate_hits'], cur['untranslate_hits'] = int(m.group(1)), int(m.group(2))
            continue
        m = re.match(r'^Source - Origin:\s*(.+?),\s*Translated(?: \(PAT\))?:\s*(.+?)\s*$', s)
        if m:
            cur['original'], cur['translated'] = m.group(1).strip(), m.group(2).strip()
            continue
        m = re.match(r'^Destination - Origin:\s*(.+?),\s*Translated(?: \(PAT\))?:\s*(.+?)\s*$', s)
        if m:
            cur['dst_original'], cur['dst_translated'] = m.group(1).strip(), m.group(2).strip()
            continue
        m = re.match(r'^Service - (.+)$', s)
        if m:
            cur['service'] = m.group(1).strip()
    return n


ADDR_START = ('any', 'any4', 'any6', 'host', 'object', 'object-group', 'interface', 'ifc')
PORT_OPS = ('eq', 'neq', 'lt', 'gt', 'range')


def port_number(tok):
    """Nombre o número de puerto -> número (None si desconocido)."""
    if tok is None:
        return None
    t = tok.lower()
    if t.isdigit():
        return int(t)
    return PORT_NAMES.get(t)


def _take_addr(toks, i):
    """Lee una dirección de una ACE ASA desde toks[i]. Devuelve (texto, i_nuevo)."""
    if i >= len(toks):
        return '', i
    t = toks[i]
    if t in ('any', 'any4', 'any6'):
        return 'any', i + 1
    if t == 'host' and i + 1 < len(toks):
        return toks[i + 1] + '/32' if is_ipv4(toks[i + 1]) else toks[i + 1], i + 2
    if t in ('object', 'object-group', 'interface', 'object-group-network-service', 'fqdn') and i + 1 < len(toks):
        return '%s %s' % (t, toks[i + 1]), i + 2
    if t in ('user', 'user-group', 'object-group-user', 'security-group', 'object-group-security') and i + 1 < len(toks):
        return _take_addr(toks, i + 2)
    if is_ipv4(t) and i + 1 < len(toks) and is_ipv4(toks[i + 1]):
        net = make_net(t, toks[i + 1])
        return (str(net) if net is not None else '%s %s' % (t, toks[i + 1])), i + 2
    if '/' in t or ':' in t:
        return t, i + 1
    return t, i + 1


def _take_port(toks, i):
    """Lee un operador de puerto (eq/range/lt/gt/neq). Devuelve (texto, i_nuevo)."""
    if i >= len(toks):
        return '', i
    op = toks[i]
    if op == 'eq' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return (str(p) if p is not None else toks[i + 1]), i + 2
    if op == 'range' and i + 2 < len(toks):
        a, b = port_number(toks[i + 1]), port_number(toks[i + 2])
        return '%s-%s' % (a if a is not None else toks[i + 1], b if b is not None else toks[i + 2]), i + 3
    if op == 'lt' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return ('0-%d' % (p - 1) if p else 'lt ' + toks[i + 1]), i + 2
    if op == 'gt' and i + 1 < len(toks):
        p = port_number(toks[i + 1])
        return ('%d-65535' % (p + 1) if p is not None else 'gt ' + toks[i + 1]), i + 2
    if op == 'neq' and i + 1 < len(toks):
        return 'neq ' + toks[i + 1], i + 2
    return '', i


def parse_ace_body(body, net_group=None):
    """Interpreta el cuerpo de una ACE de ASA/FTD (desde la acción).

    net_group(nombre) -> True si el object-group es de red (se conoce en la configuración); resuelve la
    ambigüedad 'object-group A object-group B' (A puede ser grupo de puertos de origen o red destino).
    """
    ace = {'action': '', 'protocol': '', 'src_if': '', 'src': '', 'src_port': '', 'dst_if': '', 'dst': '',
           'dst_port': '', 'rule_id': '', 'hitcnt': None, 'inactive': False, 'log': False}
    m = re.search(r'\(hitcnt=(\d+)\)', body)
    if m:
        ace['hitcnt'] = int(m.group(1))
    if re.search(r'\binactive\b', body):
        ace['inactive'] = True
    m = re.search(r'\brule-id (\d+)', body)
    if m:
        ace['rule_id'] = m.group(1)
    m = re.search(r'\btime-range (\S+)', body)
    if m:
        ace['time_range'] = m.group(1)   # ACE condicionada: no cubre siempre a las siguientes
    if re.search(r'\b(?:log|event-log)\b', body):
        ace['log'] = True
    core = re.split(r'\s(?:rule-id|log|event-log|time-range|inactive|\(hitcnt=)', ' ' + body, maxsplit=1)[0].split()
    if not core:
        return ace
    i = 0
    ace['action'] = core[i].lower()
    i += 1
    if i < len(core):
        if core[i] in ('object-group', 'object') and i + 1 < len(core):
            ace['protocol'] = '%s %s' % (core[i], core[i + 1])
            i += 2
        else:
            ace['protocol'] = core[i].lower()
            i += 1
    if i + 1 < len(core) and core[i] == 'ifc':
        ace['src_if'] = core[i + 1]
        i += 2
    ace['src'], i = _take_addr(core, i)
    if i < len(core) and core[i] in PORT_OPS:
        ace['src_port'], i = _take_port(core, i)
    elif (i + 2 < len(core) and core[i] == 'object-group' and
          not (net_group is not None and net_group(core[i + 1]))):
        nxt = core[i + 2]
        src_port = False
        if nxt != 'object-group' and (nxt in ADDR_START or is_ipv4(nxt)):
            src_port = True   # 'object-group A host X': A solo puede ser de puertos de origen
        elif nxt == 'object-group' and i + 3 < len(core):
            # 'object-group A object-group B': lo habitual es destino A + puertos destino B; A es de puertos de origen
            # solo si después de B sigue la especificación de puertos destino, o si B es un grupo de red conocido.
            after = core[i + 4:]
            if (after and (after[0] in PORT_OPS or after[0] == 'object-group')) or \
                    (net_group is not None and net_group(core[i + 3])):
                src_port = True
        if src_port:
            ace['src_port'] = 'object-group ' + core[i + 1]
            i += 2
    if i + 1 < len(core) and core[i] == 'ifc':
        ace['dst_if'] = core[i + 1]
        i += 2
    ace['dst'], i = _take_addr(core, i)
    if i < len(core) and core[i] in PORT_OPS:
        ace['dst_port'], i = _take_port(core, i)
    elif i + 1 < len(core) and core[i] == 'object-group':
        ace['dst_port'] = 'object-group ' + core[i + 1]
        i += 2
    elif i < len(core) and ace['protocol'] in ('icmp', 'icmp6', '1', '58'):
        ace['dst_port'] = core[i]  # tipo ICMP (echo, unreachable, número...)
        i += 1
    return ace


@register(('cisco',), ['show:2 access-list:3', 'show:2 access-list:3 <ARG>'])
def parse_asa_access_list(block, dev, ctx):
    """show access-list (ASA/FTD): ACE efectivas, padres de object-group, rule-id, hitcnt, remarks."""
    rows = []
    last_top = None
    net_groups = None
    names = {}
    sections = {}
    declared = {}
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^access-list (\S+); (\d+) elements', s)
        if m:
            declared[m.group(1)] = int(m.group(2))
            continue
        m = re.match(r'^access-list (\S+) line (\d+) (remark|extended|advanced|standard|webtype|ethertype)\s+(.*)$', s)
        if not m:
            continue
        acl, line_no, kind, body = m.group(1), int(m.group(2)), m.group(3), m.group(4)
        indented = t[:1].isspace()
        base = {'acl': acl, 'line': line_no, 'row_type': 'ace', 'rule_id': '', 'rule_name': '', 'action': '',
                'protocol': '', 'src_if': '', 'src': '', 'src_port': '', 'dst_if': '', 'dst': '', 'dst_port': '',
                'hitcnt': None, 'inactive': False, 'children': 0, 'parent': None, 'ref': block.ref(ln), 'remark': ''}
        if kind == 'remark':
            base['row_type'] = 'remark'
            base['remark'] = body
            mr = re.match(r'^rule-id (\d+):\s*(.*)$', body)
            if mr:
                rid, text = mr.group(1), mr.group(2)
                base['rule_id'] = rid
                mm = re.match(r'^(?:L7 RULE|L4 RULE|RULE):\s*(.+?)\s*$', text)
                if mm:
                    names.setdefault(rid, mm.group(1))
                mm = re.match(r'^ACCESS POLICY:\s*(.+?)\s*-\s*(Mandatory|Default)\s*$', text)
                if mm:
                    sections[rid] = (mm.group(1), mm.group(2))
                mm = re.match(r'^PREFILTER POLICY:\s*(.+?)\s*$', text)
                if mm:
                    sections[rid] = (mm.group(1), 'prefilter')
            rows.append(base)
            n += 1
            continue
        if kind == 'standard':
            # ACL estándar (split tunnel, route-map): la dirección es el destino
            base['acl_kind'] = 'standard'
            parts = re.split(r'\s(?:\(hitcnt=|0x[0-9a-f]+\b)', ' ' + body, maxsplit=1)[0].split()
            ace = parse_ace_body(body)
            ace['action'] = parts[0].lower() if parts else ''
            ace['protocol'] = 'ip'
            ace['src'] = 'any'
            ace['src_port'] = ace['dst_port'] = ''
            ace['dst'] = _take_addr(parts, 1)[0] if len(parts) > 1 else 'any'
        else:
            if net_groups is None:
                net_groups = set(o['name'] for o in dev.objects if o['kind'] == 'object-group network')
            ace = parse_ace_body(body, net_group=net_groups.__contains__ if net_groups else None)
        base.update(ace)
        if indented and last_top is not None and last_top['line'] == line_no and last_top['acl'] == acl:
            base['parent'] = last_top
            last_top['children'] += 1
        else:
            last_top = base
        rows.append(base)
        n += 1
    effective = collections.Counter()
    for r in rows:
        if r['row_type'] == 'ace' and r['children']:
            r['row_type'] = 'object_group_parent'
    for r in rows:
        if r['row_type'] == 'ace':
            effective[r['acl']] += 1
        if r['rule_id'] and r['rule_id'] in names:
            r['rule_name'] = names[r['rule_id']]
    for acl, cnt in declared.items():
        meta = dev.acl_meta.setdefault(acl, {'applied': []})
        meta['declared'] = cnt
        meta['effective'] = effective.get(acl, 0)
        if cnt > effective.get(acl, 0) and not block.has_filter():
            block.truncated = True
    for acl in set(r['acl'] for r in rows):
        meta = dev.acl_meta.setdefault(acl, {'applied': []})
        meta.setdefault('rule_sections', {}).update(sections)
        meta.setdefault('rule_names', {}).update(names)
        meta['ref'] = block.ref()
    dev.acl_rows.extend(rows)
    return n


@register(('cisco',), 'show:2 conn:4 count:3')
def parse_conn_count(block, dev, ctx):
    """show conn count: conexiones en uso y máximo."""
    for ln, t in block.lines:
        m = re.match(r'^\s*(\d+) in use, (\d+) most used', t)
        if m:
            dev.set_fact('conn_count', {'in_use': int(m.group(1)), 'most_used': int(m.group(2)), 'ref': block.ref(ln)})
            return 1
    return 0


@register(('cisco',), ['show:2 running-config:3 <REST>', 'show:2 startup-config:3 <REST>',
                       'more:2 system:running-config', 'write:2 terminal:1'])
def parse_cisco_running_config(block, dev, ctx):
    """show running-config (ASA/FTD o IOS/IOS-XE, se distingue por el contenido)."""
    lines = block.lines
    is_asa = any(t.startswith(('ASA Version', 'NGFW Version', ': Saved', ': Written by', ': Serial Number',
                               ': Hardware:', ' nameif ')) for _, t in lines)
    if lines and RANCID_HEADER_RE.match(lines[0][1]):
        _parse_rancid_cisco_header(block, dev, ctx, is_asa)
    tokens = command_tokens('cisco', block.cmd)
    extra = [x for x in tokens[2:] if x.lower() not in ('all',)]
    partial = block.has_filter() or bool(extra)
    nonblank = [t for _, t in lines if t.strip()]
    # El terminador puede ir seguido de basura de la captura (aviso de desconexión, anotaciones): se busca en las
    # últimas líneas con contenido, no solo en la última.
    marker = ': end' if is_asa else 'end'
    terminated = any(t.rstrip() == marker for t in nonblank[-10:])
    nxos = any(t.startswith('!Command: show running-config') for t in nonblank[:10])
    if nxos and not terminated:
        terminated = True   # NX-OS no imprime 'end': la configuración empieza con '!Command: show running-config'
    if not terminated and not partial:
        block.truncated = True
    complete = terminated and not partial
    dev.flags.add('config')
    if complete:
        dev.flags.add('config_complete')
    norm_cmd = ' '.join(block.cmd.split())
    if norm_cmd in (RUNNING_CONFIG_FILTER, ' '.join(RUNNING_CONFIG_FILTER_NXOS.split())) and terminated:
        dev.flags.add('config_secret_filtered')   # completa salvo las líneas con palabras de secreto
    dev.config_blocks.append({'file': block.file, 'start': block.line_start, 'end': block.line_end,
                              'cmd': block.cmd, 'omitted': list(block.omitted), 'family': block.family, 'lines': list(lines), 'complete': complete})
    if is_asa:
        return _parse_asa_config(block, dev, ctx)
    for _ln, t in lines[:40]:
        mv = re.match(r'^version (\d+)\.(\d+)\s*$', t)
        if mv:
            dev.flags.add('ios_signature')
            dev.facts.setdefault('config_version_major', int(mv.group(1)))
            break
    return _parse_ios_config(block, dev, ctx)


def _parse_rancid_cisco_header(block, dev, ctx, is_asa):
    """Encabezado de comentarios de un respaldo RANCID de Cisco: modelo, series, versión e inventario.

    Formato tomado de respaldos reales de RANCID (IOS-XE y ASA en Firepower); otras variantes, validado=no.
    """
    serials = []
    slots = []
    ha = {}
    inv = None
    n = 0
    for ln, t in block.lines:
        if not t.strip():
            continue
        if not t.startswith('!'):
            break  # el encabezado termina con la primera línea de configuración
        s = t[1:].strip()
        m = re.match(r'^Chassis type:\s*(\S+)(.*)$', s)
        if m:
            dev.set_fact('model_rancid', m.group(1))
            if re.search(r'\bPIX\b|\bASA\b', m.group(2)):
                ctx.platform('cisco_asa')
            n += 1
            continue
        m = re.match(r'^Serial Number:\s*(\S+)\s*$', s)
        if m:
            if m.group(1) not in serials:
                serials.append(m.group(1))
            continue
        m = re.match(r'^Image: Software:\s*([^,]+),\s*([^,]+),', s)
        if m:
            image, version = m.group(1).strip(), m.group(2).strip()
            xe = bool(re.search(r'IOSXE|IOS-XE|CAT9K', image))
            ctx.platform('cisco_iosxe' if xe else 'cisco_ios')
            dev.set_fact('sw_version', strip_version_zeros(version) if xe else version)
            n += 1
            continue
        m = re.match(r'^Slot (\d+): type (\S+)\s+(\S+)', s)
        if m:
            slots.append((int(m.group(1)), m.group(2), m.group(3)))
            continue
        m = re.match(r'^(Active|Standby):PID:(\S+?),SN:(\S+)', s)
        if m:
            ha[m.group(3)] = m.group(1).lower()
            continue
        m = re.match(r'^NAME:\s*"([^"]*)"\s*,\s*DESCR:\s*"([^"]*)"', s)
        if m:
            inv = {'name': m.group(1), 'descr': m.group(2), 'pid': '', 'vid': '', 'sn': '', 'ref': block.ref(ln)}
            dev.inventory.append(inv)
            continue
        m = re.match(r'^(PID|VID|SN):\s*(.*?)\s*$', s)
        if m and inv is not None:
            inv[m.group(1).lower()] = m.group(2)
    model = dev.facts.get('model_rancid', '')
    if slots:
        for num, smodel, sn in sorted(set(slots)):
            dev.units.append({'unit': 'switch %d' % num, 'model': smodel, 'serial': sn, 'ha_role': ha.get(sn, ''),
                              'ha_state': '', 'source': 'RANCID', 'ref': block.ref(block.line_start)})
        if len(slots) > 1:
            dev.set_fact('ha_mode', 'stack (%d)' % len(set(slots)))
    elif serials:
        for i, sn in enumerate(serials, 1):
            dev.units.append({'unit': 'chassis' if len(serials) == 1 else 'unit %d' % i, 'model': model, 'serial': sn,
                              'ha_role': ha.get(sn, ''), 'ha_state': '', 'source': 'RANCID',
                              'ref': block.ref(block.line_start)})
    if is_asa and serials:
        dev.set_fact('serial', serials[0])
    return n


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
    if kind == 'standard':
        parts = body.split()
        row['acl_kind'] = 'standard'
        row['action'] = parts[0].lower() if parts else ''
        row['protocol'] = 'ip'
        row['src'] = 'any'
        row['dst'], _i = _take_addr(parts, 1) if len(parts) > 1 else ('any', 0)
        return row
    net_groups = set(o['name'] for o in dev.objects if o['kind'] == 'object-group network')
    row.update(parse_ace_body(body, net_group=net_groups.__contains__))
    return row


def _parse_asa_config(block, dev, ctx):
    n = 0
    ctxl = None
    cur_if = None
    obj = None
    for ln, t in block.lines:
        if not t.strip():
            continue
        r = block.ref(ln)
        if t.startswith('!'):
            ctxl = None
            continue
        if not t[0].isspace():
            s = t.strip()
            toks = s.split()
            ctxl = None
            k = toks[0]
            if k in ('ASA', 'NGFW') and len(toks) >= 3 and toks[1] == 'Version':
                dev.set_fact('ngfw_version' if k == 'NGFW' else 'asa_config_version', toks[2])
                ctx.platform('cisco_ftd' if k == 'NGFW' else 'cisco_asa')
            elif k == 'hostname' and len(toks) > 1:
                dev.set_fact('config_hostname', toks[1])
                ctx.set_hostname(toks[1], 'config')
            elif k == 'interface' and len(toks) > 1:
                ctxl = 'interface'
                cur_if = dev.iface(toks[1])
                if cur_if['management_only'] is None:
                    cur_if['management_only'] = False
                cur_if['refs'].append(r)
                cur_if['in_config'] = True
                n += 1
            elif k in ('object', 'object-group') and len(toks) >= 3:
                ctxl = 'object'
                kind = '%s %s' % (k, toks[1])
                # 'object network X' aparece dos veces en la configuración del ASA (definición y bloque 'nat'):
                # es el mismo objeto de este bloque de configuración
                oidx = dev.__dict__.setdefault('_obj_index', {})
                obj = oidx.get((id(block), kind, toks[2]))
                if obj is None:
                    obj = {'kind': kind, 'name': toks[2], 'members': [], 'ref': r,
                           'proto': toks[3] if len(toks) > 3 else ''}
                    oidx[(id(block), kind, toks[2])] = obj
                    dev.objects.append(obj)
                n += 1
            elif k == ':' and s.startswith(': Hardware:'):
                hw = s.split(':', 2)[2].split(',')[0].strip()
                if hw:
                    dev.set_fact('hw_model', hw)
            elif k == ':' and s.startswith(': Serial Number:'):
                dev.set_fact('serial', s.split(':', 2)[2].strip())
            elif k == 'access-list' and len(toks) >= 3:
                for i, tok in enumerate(toks[:-1]):
                    if tok in ('object-group', 'object'):
                        dev.cfg['acl_object_refs'].append(toks[i + 1])
                row = _config_acl_row(dev, toks, s, r, '%s:%s' % (block.file, block.line_start))
                if row is not None:
                    dev.cfg['acl_config_rows'].append(row)
            elif k == 'access-group' and len(toks) >= 3:
                # access-group NOMBRE global | in|out interface IF [control-plane]
                cp = toks[-1] == 'control-plane'
                ifname = toks[4] if len(toks) > 4 and toks[3] == 'interface' else toks[-1]
                applied = 'global' if toks[2] == 'global' else '%s:%s' % (toks[2], ifname)
                meta = dev.acl_meta.setdefault(toks[1], {'applied': []})
                meta.setdefault('applied', [])
                if applied not in meta['applied']:
                    meta['applied'].append(applied)
                if cp:
                    meta['control_plane'] = True
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'ospf':
                ctxl = 'ospf'
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'bgp':
                ctxl = 'bgp'
                dev.set_fact('bgp_local_as_cfg', toks[2])
            elif k == 'logging' and len(toks) >= 4 and toks[1] == 'host':
                dev.cfg['logging_hosts'].append({'value': s, 'ref': r})
            elif k == 'ntp' and len(toks) >= 3 and toks[1] in ('server', 'peer'):
                dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
            elif k == 'snmp-server' and len(toks) >= 2:
                if toks[1] == 'community':
                    dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
                elif toks[1] == 'host':
                    ver = _snmp_host_version(toks)
                    if ver in ('1', '2c') and 'community' in toks:
                        dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
                    elif ver == '3':
                        dev.cfg['snmp_v3'].append({'value': s, 'ref': r})
                elif toks[1] in ('user', 'group') and 'v3' in toks:
                    dev.cfg['snmp_v3'].append({'value': s, 'ref': r})
            elif k in ('ssh', 'http', 'telnet') and len(toks) >= 4 and is_ipv4(toks[1]) and is_ipv4(toks[2]):
                dev.cfg[k + '_access'].append({'net': toks[1], 'mask': toks[2], 'if': toks[3], 'value': s, 'ref': r})
            elif k in ('ssh', 'http', 'telnet') and len(toks) >= 3 and '/' in toks[1] and ':' in toks[1]:
                dev.cfg[k + '_access'].append({'net': toks[1], 'mask': '', 'if': toks[2], 'value': s, 'ref': r,
                                               'v6': True})
            elif s.startswith('http server enable'):
                dev.cfg['http_server'].append({'value': s, 'ref': r})
            elif k in ('aaa', 'aaa-server'):
                dev.cfg['aaa'].append({'value': s, 'ref': r})
            elif k == 'clock' and len(toks) >= 3 and toks[1] == 'timezone':
                dev.cfg['timezone'].append({'value': ' '.join(toks[2:]), 'ref': r})
            elif k == 'tunnel-group' and len(toks) >= 4 and toks[2] == 'type':
                dev.cfg['vpn_peers'].append({'value': toks[1], 'type': toks[3], 'ref': r})
            elif k == 'route' and len(toks) >= 5:
                dev.cfg['static_routes'].append({'value': s, 'ref': r})
                _config_route(dev, toks[1], toks[2], toks[3], toks[4], toks[5] if len(toks) > 5 and
                              toks[5].isdigit() else '1', r, 'config_estatica')
            elif k == 'nat' and len(toks) >= 4 and toks[1].startswith('('):
                _config_nat(dev, s, toks, r, None)
            elif toks[:3] == ['failover', 'lan', 'unit'] and len(toks) > 3:
                dev.set_fact('failover_lan_unit', toks[3].capitalize())
                dev.set_fact('failover_lan_unit_ref', r)
            elif s == 'failover':
                dev.set_fact('failover_configured', True)
            continue
        s = t.strip()
        toks = s.split()
        if ctxl == 'object' and obj is not None and toks[0] == 'nat' and len(toks) >= 3 and \
                toks[1].startswith('(') and obj['kind'] == 'object network':
            _config_nat(dev, s, toks, r, obj['name'])
        if ctxl == 'interface' and cur_if is not None:
            if toks[0] == 'nameif' and len(toks) > 1:
                cur_if['nameif'] = toks[1]
            elif toks[0] == 'security-level' and len(toks) > 1:
                cur_if['security_level'] = toks[1]
            elif toks[:2] == ['ip', 'address'] and len(toks) >= 4 and is_ipv4(toks[2]):
                cur_if['ipv4'] = toks[2]
                plen = mask_to_len(toks[3])
                cur_if['prefix_len'] = plen if plen is not None else ''
                if 'standby' in toks:
                    i = toks.index('standby')
                    if i + 1 < len(toks):
                        cur_if['standby_ip'] = toks[i + 1]
            elif toks[0] == 'description':
                cur_if['description'] = s[len('description'):].strip()
            elif toks[0] == 'shutdown':
                cur_if['admin'] = 'down'
                cur_if['cfg_shutdown'] = True
            elif toks[0] == 'management-only':
                cur_if['management_only'] = True
            elif toks[0] == 'vlan' and len(toks) > 1:
                cur_if['vlan'] = toks[1]
            elif toks[:2] == ['vrf', 'forwarding'] and len(toks) > 2:
                cur_if['vrf'] = toks[2]
        elif ctxl == 'object' and obj is not None and not (toks[0] == 'nat' and obj['kind'] == 'object network'):
            obj['members'].append(s)   # el bloque 'nat' de un object network es una regla NAT, no un miembro
        elif ctxl == 'ospf' and toks[0] == 'router-id' and len(toks) > 1:
            dev.cfg['ospf_router_id'].append({'value': toks[1], 'ref': r})
        elif ctxl == 'bgp' and toks[:2] == ['bgp', 'router-id'] and len(toks) > 2:
            dev.cfg['bgp_router_id'].append({'value': toks[2], 'ref': r})
    return n


def _parse_ios_config(block, dev, ctx):
    n = 0
    ctxl = None
    cur_if = None
    cur_line = None
    cur_vrf = None
    cur_vlans = []
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        r = block.ref(ln)
        if s.startswith('!VLAN:'):
            _rancid_vlan_line(dev, s, r)
            continue
        if s.startswith('!'):
            m = re.match(r'^!\s*Last configuration change at (.+?)(?:\s+by\s+(\S+))?\s*$', s)
            if m:
                val = normalize_cisco_timestamp(m.group(1))
                if m.group(2):
                    val += ' by ' + m.group(2)
                dev.set_fact('last_config_change', val)
            if not t[:1].isspace():
                ctxl = None
            continue
        toks = s.split()
        if not t[0].isspace():
            ctxl = None
            k = toks[0]
            if k == 'hostname' and len(toks) > 1:
                dev.set_fact('config_hostname', toks[1])
                ctx.set_hostname(toks[1], 'config')
            elif k == 'version' and len(toks) > 1:
                dev.set_fact('config_version', toks[1])
            elif k == 'interface' and len(toks) > 1:
                ctxl = 'interface'
                cur_if = dev.iface(toks[1])
                cur_if['refs'].append(r)
                cur_if['in_config'] = True
                n += 1
            elif (toks[:2] == ['vrf', 'definition'] or toks[:2] == ['ip', 'vrf']) and len(toks) > 2:
                ctxl = 'vrf'
                cur_vrf = dev.vrfs.setdefault(toks[2], {'rd': '', 'interfaces': [], 'ref': r})
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'ospf':
                ctxl = 'ospf'
            elif k == 'router' and len(toks) >= 3 and toks[1] == 'bgp':
                ctxl = 'bgp'
                dev.set_fact('bgp_local_as_cfg', toks[2])
            elif s == 'ip http server':
                dev.cfg['ios_http_server'].append({'value': s, 'ref': r})
            elif s == 'feature telnet':
                dev.cfg['telnet_access'].append({'value': s, 'ref': r})   # NX-OS
            elif s.startswith('ip http secure-server'):
                dev.cfg['ios_https_server'].append({'value': s, 'ref': r})
            elif k == 'logging' and len(toks) >= 2 and (toks[1] in ('host', 'server') or
                                                        is_ipv4(toks[1].split(':')[0])):
                dev.cfg['logging_hosts'].append({'value': s, 'ref': r})
            elif k == 'ntp' and len(toks) >= 3 and toks[1] in ('server', 'peer'):
                dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
            elif k == 'snmp-server' and len(toks) >= 2:
                if toks[1] == 'community':
                    dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
                elif toks[1] == 'host' and 'version 3' not in s:
                    dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
                elif toks[1] in ('user', 'group') and 'v3' in toks:
                    dev.cfg['snmp_v3'].append({'value': s, 'ref': r})
            elif k == 'line' and len(toks) >= 2:
                ctxl = 'line'
                cur_line = {'name': s, 'vty': toks[1] == 'vty', 'access_class': '', 'transport': None, 'ref': r}
                dev.cfg['lines'].append(cur_line)
            elif k == 'clock' and len(toks) >= 3 and toks[1] == 'timezone':
                dev.cfg['timezone'].append({'value': ' '.join(toks[2:]), 'ref': r})
            elif k == 'aaa' or (k in ('tacacs', 'radius') and len(toks) > 1 and toks[1] == 'server') or \
                    k in ('tacacs-server', 'radius-server'):
                dev.cfg['aaa'].append({'value': s, 'ref': r})
                if k in ('tacacs', 'radius'):
                    ctxl = 'aaa_server'
            elif s == 'service password-encryption':
                dev.cfg['password_encryption'].append({'value': s, 'ref': r})
            elif k == 'ip' and len(toks) >= 3 and toks[1] == 'route':
                dev.cfg['static_routes'].append({'value': s, 'ref': r})
                _ios_config_route(dev, toks, r)
            elif k == 'vlan' and len(toks) == 2 and re.match(r'^\d[\d,-]*$', toks[1]):
                ctxl = 'vlan'
                cur_vlans = expand_vlan_list(toks[1])
                for v in cur_vlans:
                    dev.cfg['vlans_cfg'].append({'vlan': v, 'name': '', 'ref': r})
            continue
        if ctxl == 'vlan' and toks[0] == 'name' and len(toks) > 1:
            for e in dev.cfg['vlans_cfg']:
                if e['vlan'] in cur_vlans:
                    e['name'] = ' '.join(toks[1:])
            continue
        if ctxl == 'interface' and cur_if is not None:
            if toks[:2] == ['ip', 'address'] and len(toks) >= 3 and re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', toks[2]):
                ip, plen = toks[2].split('/')  # Dell OS10: ip address A/len
                if 'secondary' in toks:
                    cur_if['secondary'].append(toks[2])
                else:
                    cur_if['ipv4'], cur_if['prefix_len'] = ip, int(plen)
            elif toks[:2] == ['ip', 'address'] and len(toks) >= 4 and is_ipv4(toks[2]):
                plen = mask_to_len(toks[3])
                if 'secondary' in toks:
                    cur_if['secondary'].append('%s/%s' % (toks[2], plen))
                else:
                    cur_if['ipv4'] = toks[2]
                    cur_if['prefix_len'] = plen if plen is not None else ''
            elif toks[0] == 'description':
                cur_if['description'] = s[len('description'):].strip()
            elif toks[0] == 'shutdown':
                cur_if['admin'] = 'down'
                cur_if['cfg_shutdown'] = True
            elif (toks[:2] == ['vrf', 'forwarding'] or toks[:3] == ['ip', 'vrf', 'forwarding']) and len(toks) >= 3:
                vname = toks[-1]
                cur_if['vrf'] = vname
                v = dev.vrfs.setdefault(vname, {'rd': '', 'interfaces': [], 'ref': r})
                if cur_if['interface'] not in v['interfaces']:
                    v['interfaces'].append(cur_if['interface'])
            elif toks[:3] == ['switchport', 'access', 'vlan'] and len(toks) > 3:
                cur_if['vlan'] = toks[3]
                cur_if['access_vlan'] = toks[3]
                cur_if.setdefault('vlan_ref', r)
            elif toks[:3] == ['switchport', 'mode', 'trunk']:
                cur_if['vlan'] = 'trunk'
                cur_if['switchport_mode'] = 'trunk'
            elif toks[:3] == ['switchport', 'mode', 'access']:
                cur_if['switchport_mode'] = 'access'
            elif toks[:4] == ['switchport', 'trunk', 'allowed', 'vlan'] and len(toks) > 4:
                lst = toks[5] if toks[4] == 'add' and len(toks) > 5 else toks[4]
                cur_if.setdefault('trunk_ref', r)
                if toks[4] in ('none', 'all', 'except', 'remove'):
                    cur_if['trunk_allowed'] = toks[4]
                else:
                    prev = cur_if.get('trunk_allowed') if toks[4] == 'add' else ''
                    cur_if['trunk_allowed'] = (prev + ',' + lst) if prev and prev not in ('all', 'none') else lst
            elif toks[0] == 'channel-group' and len(toks) >= 2 and toks[1].isdigit():
                mode = toks[3] if len(toks) > 3 and toks[2] == 'mode' else ''
                dev.cfg['channel_groups'].append({'iface': cur_if['interface'], 'group': toks[1], 'mode': mode,
                                                  'ref': r})
        elif ctxl == 'vrf' and cur_vrf is not None and toks[0] == 'rd' and len(toks) > 1:
            cur_vrf['rd'] = toks[1]
        elif ctxl == 'ospf' and toks[0] == 'router-id' and len(toks) > 1:
            dev.cfg['ospf_router_id'].append({'value': toks[1], 'ref': r})
        elif ctxl == 'bgp' and toks[:2] == ['bgp', 'router-id'] and len(toks) > 2:
            dev.cfg['bgp_router_id'].append({'value': toks[2], 'ref': r})
        elif ctxl == 'line' and cur_line is not None:
            if toks[0] == 'access-class' and len(toks) > 1:
                cur_line['access_class'] = toks[1]
            elif toks[:2] == ['transport', 'input']:
                cur_line['transport'] = [x.lower() for x in toks[2:]]
    return n


def _split_detail_blocks(block):
    """Divide una salida 'detail' en registros separados por líneas de guiones."""
    recs = []
    cur = []
    for ln, t in block.lines:
        if re.match(r'^\s*-{5,}\s*$', t):
            if cur:
                recs.append(cur)
            cur = []
            continue
        cur.append((ln, t))
    if cur:
        recs.append(cur)
    return recs


@register(('cisco',), 'show:2 cdp:2 neighbors:2 detail:2')
def parse_cdp_detail(block, dev, ctx):
    """show cdp neighbors detail (1.2.5: también versión, capacidades, VLAN nativa y dúplex que anuncia el vecino)."""
    n = 0
    ver_end = re.compile(r'^(?:advertisement version|VTP Management Domain|Native VLAN|Duplex|Management address|'
                         r'Power |Unidirectional|Peer Source_IP|Device ID)', re.I)
    for rec in _split_detail_blocks(block):
        d = {}
        first_ln = rec[0][0]
        ver = None
        for ln, t in rec:
            s = t.strip()
            if ver is not None:
                if s and not ver_end.match(s) and len(ver) < 8:
                    ver.append(s)
                    continue
                if not s and not ver:
                    continue
                d['version'] = ver
                ver = None
                if not s:
                    continue
            m = re.match(r'^Device ID:\s*(\S+)', s)
            if m:
                d['name'] = re.sub(r'\(.*\)$', '', m.group(1))
                first_ln = ln
                continue
            m = re.match(r'^(?:IP address|IPv4 Address):\s*(\d+\.\d+\.\d+\.\d+)', s)
            if m and 'ip' not in d:
                d['ip'] = m.group(1)
                continue
            m = re.match(r'^Platform:\s*(.+?)\s*,\s*Capabilities:?\s*(.*)$', s)
            if m:
                d['platform'] = m.group(1)
                d['caps'] = ' '.join(m.group(2).split())
                continue
            m = re.match(r'^Interface:\s*(\S+?)\s*,\s*Port ID \(outgoing port\):\s*(\S+(?: \d+)?)\s*$', s)
            if m:
                d['local'], d['remote'] = m.group(1), m.group(2)
                continue
            if re.match(r'^Version\s*:\s*$', s):
                ver = []
                continue
            m = re.match(r'^Native VLAN:\s*(\S+)', s)
            if m:
                d['native_vlan'] = m.group(1)
                continue
            m = re.match(r'^Duplex:\s*(\S+)', s)
            if m:
                d['duplex'] = m.group(1)
        if ver:
            d['version'] = ver
        if d.get('name'):
            dev.neighbors.append(_new_neighbor('cdp', block, first_ln, neighbor_id=d['name'],
                                               neighbor_ip=d.get('ip', ''), local_interface=d.get('local', ''),
                                               remote_interface=d.get('remote', ''), remote_name=d['name'],
                                               remote_platform=d.get('platform', ''),
                                               remote_version=' | '.join(d.get('version', [])),
                                               capabilities=d.get('caps', ''), native_vlan=d.get('native_vlan', ''),
                                               duplex=d.get('duplex', ''), established=True))
            n += 1
    return n


def _split_lldp_records(block):
    """Registros de 'show lldp neighbors detail': separados por guiones (IOS) o por cada 'Chassis id:' (NX-OS)."""
    out = []
    for rec in _split_detail_blocks(block):
        cur = []
        for ln, t in rec:
            if re.match(r'^\s*Chassis id:', t, re.I) and any(re.match(r'^\s*Chassis id:', x, re.I) for _, x in cur):
                out.append(cur)
                cur = []
            cur.append((ln, t))
        if cur:
            out.append(cur)
    return out


@register(('cisco',), 'show:2 lldp:2 neighbors:2 detail:2')
def parse_lldp_detail(block, dev, ctx):
    """show lldp neighbors detail (IOS/IOS-XE y NX-OS; 1.2.5: descripción completa, capacidades y VLAN)."""
    n = 0
    desc_end = re.compile(r'^(?:Time remaining|System Capabilities|Enabled Capabilities|Management Addresses|'
                          r'Auto Negotiation|Physical media|Media Attachment|Vlan ID|Port Description|System Name|'
                          r'Chassis id|Port id|Local (?:Intf|Port id))\b', re.I)
    for rec in _split_lldp_records(block):
        d = {}
        first_ln = rec[0][0]
        want_desc = False
        desc = None
        for ln, t in rec:
            s = t.strip()
            if want_desc:
                if s:
                    d['sysdesc'] = s
                    desc = [s]
                    want_desc = False
                continue
            if desc is not None:
                if s and not desc_end.match(s) and len(desc) < 8:
                    desc.append(s)
                    continue
                d['desc_full'] = desc
                desc = None
                if not s:
                    continue
            m = re.match(r'^(?:Local Intf|Local Port id):\s*(\S+)', s, re.I)
            if m:
                d['local'] = m.group(1)
                first_ln = ln
                continue
            m = re.match(r'^Management Address:\s*(\d+\.\d+\.\d+\.\d+)', s, re.I)
            if m and 'ip' not in d:
                d['ip'] = m.group(1)
                continue
            m = re.match(r'^Port id:\s*(\S+)', s, re.I)
            if m:
                d['remote'] = m.group(1)
                continue
            m = re.match(r'^System Name:\s*(.*)$', s, re.I)
            if m:
                d['name'] = m.group(1).strip().strip('"')
                continue
            m = re.match(r'^Chassis id:\s*(\S+)', s, re.I)
            if m:
                d['chassis'] = m.group(1)
                continue
            if re.match(r'^System Description:\s*$', s, re.I):
                want_desc = True
                continue
            m = re.match(r'^System Description:\s*(\S.*)$', s, re.I)
            if m:
                d['sysdesc'] = m.group(1).strip()   # NX-OS: en la misma línea
                desc = [d['sysdesc']]
                continue
            m = re.match(r'^System Capabilities:\s*(.*)$', s, re.I)
            if m:
                d['sys_caps'] = m.group(1).strip()
                continue
            m = re.match(r'^Enabled Capabilities:\s*(.*)$', s, re.I)
            if m:
                d['en_caps'] = m.group(1).strip()
                continue
            m = re.match(r'^Vlan ID:\s*(\d+)', s, re.I)
            if m:
                d['vlan'] = m.group(1)
                continue
            m = re.match(r'^IP(?:v4)?:\s*(\d+\.\d+\.\d+\.\d+)', s)
            if m and 'ip' not in d:
                d['ip'] = m.group(1)
        if desc:
            d['desc_full'] = desc
        if d.get('local') and (d.get('name') or d.get('chassis')):
            name = d.get('name') or d.get('chassis')
            caps = d.get('sys_caps', '')
            if d.get('en_caps') and d['en_caps'] != caps:
                caps = ('%s (habilitadas: %s)' % (caps, d['en_caps'])) if caps else d['en_caps']
            dev.neighbors.append(_new_neighbor('lldp', block, first_ln, neighbor_id=name, neighbor_ip=d.get('ip', ''),
                                               local_interface=d.get('local', ''),
                                               remote_interface=d.get('remote', ''), remote_name=d.get('name', ''),
                                               remote_platform=d.get('sysdesc', ''),
                                               remote_version=' | '.join(d.get('desc_full', [])),
                                               capabilities=caps, native_vlan=d.get('vlan', ''), established=True))
            n += 1
    return n


# =============================================================================
# PARSERS EdgeOS (prioridad 1)
# =============================================================================

def _split_quoted(s):
    """Divide respetando comillas simples o dobles (sin quitar el contenido)."""
    return [a or b or c for a, b, c in re.findall(r"'([^']*)'|\"([^\"]*)\"|(\S+)", s)]


@register(('edgeos',), 'show:2 version:3')
def parse_edgeos_version(block, dev, ctx):
    """show version (EdgeOS): versión, modelo, serie y uptime."""
    n = 0
    for ln, t in block.lines:
        m = KV_COLON_RE.match(t)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), m.group(2).strip()
        if k == 'version':
            dev.set_fact('sw_version', v)
            n += 1
        elif k == 'hw model':
            dev.set_fact('model', v)
            if 'EdgeRouter' in v or 'EdgeSwitch' in v:
                ctx.platform('edgeos')
            n += 1
        elif k == 'hw s/n':
            dev.set_fact('serial', v)
            n += 1
        elif k == 'uptime':
            mu = re.search(r'\bup\s+(.+?),\s+\d+\s+users?', v)
            dev.set_fact('uptime', norm_space(mu.group(1)) if mu else v)
    ctx.platform('edgeos')
    return n


@register(('edgeos',), 'show:2 interfaces:3')
def parse_edgeos_interfaces(block, dev, ctx):
    """show interfaces (EdgeOS): una línea sin nombre agrega otra dirección a la interfaz anterior."""
    started = False
    last = None
    n = 0
    for ln, t in block.lines:
        if re.match(r'^-{5,}', t.strip()):
            started = True
            continue
        if not started or not t.strip():
            continue
        if t[0].isspace():
            extra = t.strip().split()[0]
            if last is not None and extra != '-':
                if extra not in last['secondary']:
                    last['secondary'].append(extra)
            continue
        parts = t.split()
        name = parts[0]
        ip = parts[1] if len(parts) > 1 else ''
        k = next((i for i, x in enumerate(parts[2:], 2) if re.match(r'^[uDA]/[uD]$', x)), None)
        sl = parts[k] if k is not None else (parts[2] if len(parts) > 2 else '')
        desc = ' '.join(parts[k + 1:]) if k is not None else ''
        if not re.match(r'^[A-Za-z][\w.@:-]*$', name) or not re.match(r'^[uDA]/[uD]$', sl):
            last = None   # basura o línea que no es de la tabla (banner, aviso): no es una interfaz
            continue
        rec = dev.iface(name)
        rec['refs'].append(block.ref(ln))
        if desc and not rec['description']:
            rec['description'] = desc
        if ip and ip != '-':
            addr = ip.split('/')[0]
            if is_ipv4(addr) and '/' in ip and not rec['ipv4']:
                rec['ipv4'] = addr
                rec['prefix_len'] = int(ip.split('/')[1])
            elif ip not in rec['secondary']:
                rec['secondary'].append(ip)
        if '/' in sl:
            st, lk = sl.split('/', 1)
            rec['admin'] = 'down' if st.upper() == 'A' else 'up'
            rec['oper'] = 'up' if lk.lower() == 'u' else 'down'
        last = rec
        n += 1
    return n


EDGE_ROUTE_RE = re.compile(r'^(?P<code>[A-Za-z][A-Za-z0-9]*(?:\s[A-Z][A-Z0-9])?)\s*(?P<flags>[*>pqrbto=]{0,4})\s*'
                           r'(?P<prefix>\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s*(?P<rest>.*)$')


@register(('edgeos',), ['show:2 ip:2 route:2', 'show:2 ip:2 route:2 static|connected|ospf|bgp'])
def parse_edgeos_routes(block, dev, ctx):
    """show ip route (EdgeOS): '>' marca la ruta seleccionada."""
    n = 0
    last = None
    for ln, t in block.lines:
        if not t.strip() or t.startswith(('Codes:', 'IP Route Table')) or re.match(r'^\s+\S+ - ', t):
            continue
        m = EDGE_ROUTE_RE.match(t)
        if m:
            ad, metric, nh, age, iface = _parse_route_tail(m.group('rest'))
            code = m.group('code')
            rec = RouteRec(**{'table': 'global', 'code': code, 'protocol': route_protocol(code), 'prefix': '', 'prefix_len': '',
                   'next_hop': nh, 'interface': iface, 'ad': ad, 'metric': metric, 'age': age,
                   'selected': '>' in m.group('flags'), 'ecmp_index': 0, 'ref': block.ref(ln)})
            net = make_net(m.group('prefix'))
            if net is None:
                continue
            rec['prefix'], rec['prefix_len'] = str(net.network_address), net.prefixlen
            dev.routes.append(rec)
            last = rec
            n += 1
            continue
        if t[:1].isalpha():
            last = None   # línea de ruta no reconocida: sus continuaciones no se cuelgan de la ruta anterior
            continue
        mc = re.match(r'^\s+(?P<flags>[*>]{0,3})\s+(?P<admet>\[\d+/\d+\]\s+)?via\s+(?P<rest>.*)$', t)
        if mc and last is not None:
            ad, metric, nh, age, iface = _parse_route_tail((mc.group('admet') or '') + 'via ' + mc.group('rest'))
            new = last.copy()
            new.update({'next_hop': nh, 'interface': iface, 'age': age or last['age'],
                        'selected': '>' in mc.group('flags'), 'ecmp_index': last['ecmp_index'] + 1,
                        'ref': block.ref(ln)})
            dev.routes.append(new)
            last = new
            n += 1
    return n


def _edgeos_braces_to_set(lines):
    """'show configuration' de EdgeOS/VyOS en formato de llaves -> líneas 'set ...' con su número de línea."""
    out = []
    stack = []   # [tokens del nodo, tuvo_hijos]
    for ln, t in lines:
        s = t.strip()
        if not s or s.startswith(('/*', '//', '#')):
            continue
        if s == '}':
            if stack:
                toks, had = stack.pop()
                if not had:
                    out.append((ln, 'set ' + ' '.join([x for nd in stack for x in nd[0]] + toks)))
            continue
        if stack:
            stack[-1][1] = True
        if s.endswith('{'):
            stack.append([_split_quoted(s[:-1].strip()), False])
            continue
        out.append((ln, 'set ' + ' '.join([x for nd in stack for x in nd[0]] + [s])))
    return out


@register(('edgeos',), ['show:2 configuration:4 commands:4 <REST>', 'show:2 configuration:4'])
def parse_edgeos_config(block, dev, ctx):
    """show configuration [commands] (EdgeOS/VyOS): router-id, servicios, ntp, syslog, firewall, interfaces."""
    complete = not block.has_filter() and not block.truncated and \
        len(command_tokens('edgeos', block.cmd)) <= 3
    lines = list(block.lines)
    head = [t for _, t in lines[:300] if t.strip()]
    if not any(t.lstrip().startswith('set ') for t in head) and any(t.rstrip().endswith('{') for t in head):
        lines = _edgeos_braces_to_set(lines)   # formato de llaves (OTR-7)
    if not any(t.lstrip().startswith('set ') for _, t in lines):
        complete = False   # sin ninguna línea de configuración reconocible no se afirma nada por ausencia
    dev.flags.add('config')
    if complete:
        dev.flags.add('config_complete')
    dev.config_blocks.append({'file': block.file, 'start': block.line_start, 'end': block.line_end,
                              'cmd': block.cmd, 'omitted': list(block.omitted), 'family': block.family, 'lines': list(block.lines), 'complete': complete})
    ctx.platform('edgeos')
    n = 0
    edge_nat = collections.OrderedDict()
    for ln, t in lines:
        s = t.strip()
        if not s.startswith('set '):
            continue
        r = block.ref(ln)
        p = _split_quoted(s)[1:]
        n += 1
        if p[:2] == ['system', 'host-name'] and len(p) > 2:
            dev.set_fact('config_hostname', p[2])
            ctx.set_hostname(p[2], 'config')
        elif p[:4] == ['protocols', 'ospf', 'parameters', 'router-id'] and len(p) > 4:
            dev.cfg['ospf_router_id'].append({'value': p[4], 'ref': r})
        elif p[:1] == ['service'] and len(p) > 1 and p[1] != 'nat':
            dev.cfg['edgeos_services'].append({'svc': p[1], 'path': p[2:], 'value': s, 'ref': r})
            if p[1] == 'snmp' and len(p) > 2 and p[2] == 'community':
                dev.cfg['snmp_v12'].append({'value': s, 'ref': r})
        elif p[:3] == ['protocols', 'static', 'route'] and len(p) >= 6 and p[4] == 'next-hop':
            net = make_net(p[3])
            if net is not None:
                dist = p[p.index('distance') + 1] if 'distance' in p[5:] and p.index('distance') + 1 < len(p) else '1'
                dev.cfg['static_routes'].append({'value': s, 'ref': r})
                dev.routes.append(RouteRec(table='config_estatica', code='S', protocol='static',
                                           prefix=str(net.network_address), prefix_len=net.prefixlen, next_hop=p[5],
                                           interface='', ad=dist, metric='', age='', selected='', ecmp_index='',
                                           ref=r, fuente='config', artefacto=''))
        elif p[:3] == ['protocols', 'static', 'interface-route'] and len(p) >= 6 and p[4] == 'next-hop-interface':
            net = make_net(p[3])
            if net is not None:
                dev.routes.append(RouteRec(table='config_estatica', code='S', protocol='static',
                                           prefix=str(net.network_address), prefix_len=net.prefixlen, next_hop='',
                                           interface=p[5], ad='1', metric='', age='', selected='', ecmp_index='',
                                           ref=r, fuente='config', artefacto=''))
        elif p[:3] in (['service', 'nat', 'rule'], ['nat', 'source', 'rule'], ['nat', 'destination', 'rule']) and \
                len(p) > 4:
            key = (p[1] if p[0] == 'nat' else '', p[3])
            nr = edge_nat.setdefault(key, {'ref': r, 'kind': p[1] if p[0] == 'nat' else ''})
            nr[' '.join(p[4:-1]) if len(p) > 5 else p[4]] = p[-1]
        elif p[:3] == ['system', 'ntp', 'server'] and len(p) > 3:
            dev.cfg['ntp_servers'].append({'value': s, 'ref': r})
        elif p[:3] == ['system', 'syslog', 'host'] and len(p) > 3:
            dev.cfg['logging_hosts'].append({'value': s, 'ref': r})
        elif p[:2] == ['system', 'time-zone'] and len(p) > 2:
            dev.cfg['timezone'].append({'value': p[2], 'ref': r})
        elif p[:1] == ['interfaces'] and len(p) > 2:
            name = p[2]
            rest = p[3:]
            if rest[:1] == ['vif'] and len(rest) > 1:
                name = '%s.%s' % (name, rest[1])
                rest = rest[2:]
            if rest[:1] == ['peer']:
                continue
            rec = dev.iface(name)
            rec['refs'].append(r)
            if rest[:1] == ['address'] and len(rest) > 1:
                ip = rest[1]
                addr = ip.split('/')[0]
                if is_ipv4(addr) and '/' in ip:
                    if not rec['ipv4']:
                        rec['ipv4'], rec['prefix_len'] = addr, int(ip.split('/')[1])
                    elif addr != rec['ipv4'] and ip not in rec['secondary']:
                        rec['secondary'].append(ip)
            elif rest[:1] == ['description'] and len(rest) > 1:
                rec['description'] = rest[1]
            elif rest[:1] == ['disable']:
                rec['admin'] = 'down'
            elif rest[:2] == ['firewall', 'local']:
                dev.cfg['edgeos_fw_local'].append({'value': s, 'ref': r})
        elif p[:1] == ['firewall']:
            dev.cfg['edgeos_firewall'].append({'value': s, 'ref': r})
        elif p[:4] == ['vpn', 'ipsec', 'site-to-site', 'peer'] and len(p) > 4:
            if not any(v['value'] == p[4] for v in dev.cfg['vpn_peers']):
                dev.cfg['vpn_peers'].append({'value': p[4], 'type': 'ipsec', 'ref': r})
        elif p[:3] == ['protocols', 'static', 'route']:
            dev.cfg['static_routes'].append({'value': s, 'ref': r})
    for (kind, num), nr in edge_nat.items():
        # NAT de EdgeOS ('service nat rule N ...') o VyOS ('nat source|destination rule N ...')
        typ = nr.get('type') or ('masquerade' if nr.get('translation address') == 'masquerade' else kind or '')
        dest = typ == 'destination' or kind == 'destination'
        dev.nat.append({'section': 'edgeos', 'line': to_int(num, num), 'type': 'rdr' if dest else
                        ('dynamic' if typ in ('masquerade', 'source') else typ), 'real_if': '',
                        'mapped_if': nr.get('inbound-interface') or nr.get('outbound-interface') or
                        nr.get('outbound-interface name') or nr.get('inbound-interface name') or '',
                        'original': nr.get('destination address') if dest else (nr.get('source address') or 'any'),
                        'translated': nr.get('inside-address address') if dest else
                        (nr.get('outside-address address') or nr.get('translation address') or
                         ('interfaz' if typ == 'masquerade' else '')),
                        'translate_hits': '', 'untranslate_hits': '', 'internal_host': nr.get('inside-address address', ''),
                        'ref': nr['ref'], 'fuente': 'config'})
    return n


# =============================================================================
# PARSERS MikroTik RouterOS (prioridad 1)
# =============================================================================

def _ros_kv(block):
    """Salida 'clave: valor' de los print de /system."""
    d = {}
    for ln, t in block.lines:
        m = re.match(r'^\s*([\w-]+):\s?(.*)$', t)
        if m:
            d.setdefault(m.group(1).lower(), (m.group(2).strip(), ln))
    return d


def _ros_records(block):
    """Registros 'N flags clave=valor ...' con continuación en varias líneas."""
    recs = []
    cur = None
    cur_indent = 0
    for ln, t in block.lines:
        if not t.strip():
            continue
        s = t.strip()
        if re.match(r'^(?:Flags|Columns):', s) or s.startswith(';;;') or re.match(r'^#\s', s):
            continue
        indent = len(t) - len(t.lstrip())
        m = re.match(r'^\s*(\d+)\s+(?:([A-Z*]{1,4}(?:\s[A-Z*]{1,4})*)\s+)?(.*)$', t)
        if m and (cur is None or indent <= cur_indent):
            cur = {'_ln': ln, '_flags': (m.group(2) or '').replace(' ', ''), '_text': m.group(3)}
            cur_indent = indent
            recs.append(cur)
        elif cur is not None:
            cur['_text'] += ' ' + s
    for rec in recs:
        prefix = ''
        for k, v in re.findall(r'(?<![^\s])(\.?[\w-]+(?:\.[\w-]+)*)=("(?:[^"\\]|\\.)*"|\S*)', rec['_text']):
            if k.startswith('.'):
                k = prefix + k   # RouterOS 7: '.as' hereda el prefijo de 'remote.address'
            elif '.' in k:
                prefix = k.split('.', 1)[0]
            rec.setdefault(k, v.strip('"'))
    return recs


def _ros_rows(block):
    """Registros de un 'print' de RouterOS en tabla (claves de columna en minúsculas) o en clave=valor."""
    table = _ros_table(block)
    if table is None:
        return _ros_records(block)
    out = []
    for r in table:
        rec = {'_ln': r['_ln'], '_flags': r['_flags']}
        for k, v in r.items():
            if not k.startswith('_'):
                rec[k.lower()] = v
        out.append(rec)
    return out


_ROS_HEADER_RE = re.compile(r'^\s*#\s+[A-Z][A-Z0-9-]*(?:\s+[A-Z][A-Z0-9-]*)*\s*$')


def _ros_table(block):
    """Tabla de un 'print' de RouterOS 6 y 7, leída por las columnas del encabezado.

    Las banderas van entre el número de fila y la primera columna (separadas o juntas: 'A S', 'ADC', 'As'; RouterOS 7
    omite el número en las filas dinámicas). Una fila con comentario (';;;') lleva sus datos en la línea siguiente.
    Una línea sin número ni banderas y sin valor en la primera columna continúa la fila anterior (ECMP).
    Devuelve [{'_ln', '_flags', '_comment', COLUMNA: valor, '_extra': {COLUMNA: [valores]}}] o None sin encabezado.
    """
    hdr = None
    recs = []
    pending = None
    for ln, t in block.lines:
        if not t.strip():
            continue
        tt = t.expandtabs()
        s = tt.strip()
        if hdr is None:
            if _ROS_HEADER_RE.match(tt):
                hdr = [(mm.start(), mm.group(0)) for mm in re.finditer(r'[A-Z][A-Z0-9-]*', tt)]
            continue
        if re.match(r'^(?:Flags|Columns):', s) or _ROS_HEADER_RE.match(tt):
            continue
        first = hdr[0][0]
        if ';;;' in tt:
            idx = tt.index(';;;')
            mh = re.match(r'^\s*(\d+)?\s*([A-Za-z*+ ]*?)\s*$', tt[:idx])
            if mh:
                pending = (ln, (mh.group(2) or '').replace(' ', ''), tt[idx + 3:].strip(), mh.group(1))
            continue
        head, body = tt[:first], tt[first:]
        mh = re.match(r'^\s*(\d+)?\s*([A-Za-z*+ ]*?)\s*$', head)
        if not mh:
            continue
        num, flags = mh.group(1), (mh.group(2) or '').replace(' ', '')
        vals = {}
        for mm in re.finditer(r'\S+', body):
            pos = mm.start() + first
            ci = 0
            for i, (cpos, _name) in enumerate(hdr):
                if cpos <= pos + 1:
                    ci = i
            name = hdr[ci][1]
            vals[name] = (vals[name] + ' ' + mm.group(0)) if name in vals else mm.group(0)
        if not vals:
            continue
        if num is None and not flags and pending is None and hdr[0][1] not in vals and recs:
            ex = recs[-1]['_extra']
            for k, v in vals.items():
                ex.setdefault(k, []).append(v)
            continue
        rec = {'_ln': ln, '_flags': flags, '_comment': '', '_extra': {}, '_num': num}
        if pending is not None:
            rec['_flags'], rec['_comment'] = pending[1] or flags, pending[2]   # evidencia: la línea de los datos
            rec['_num'] = pending[3]
            pending = None
        rec.update(vals)
        recs.append(rec)
    return recs if hdr is not None else None


def _ros_export_lines(block):
    """(línea, sección, comando) de un export de RouterOS, con las líneas continuadas ('\\') unidas."""
    section = ''
    out = []
    buf = None
    for ln, t in block.lines:
        s = t.strip()
        if buf is not None:
            buf = (buf[0], buf[1] + s)
            if not s.endswith('\\'):
                out.append((buf[0], section, buf[1]))
                buf = None
            else:
                buf = (buf[0], buf[1][:-1])
            continue
        if not s or s.startswith('#'):
            continue
        if s.startswith('/'):
            section = s.lower()
            continue
        if s.endswith('\\'):
            buf = (ln, s[:-1])
            continue
        out.append((ln, section, s))
    return out


@register(('routeros',), 'export <REST>')
def parse_ros_export(block, dev, ctx):
    """/export (RouterOS): identidad, direcciones, rutas estáticas y VLAN. Desde la 1.2.5 va a configs_sanitized
    (redactado; los cuerpos de scripts se redactan enteros), sin alimentar las verificaciones de configuración."""
    n = 0
    ctx.platform('routeros')
    for ln, section, s in _ros_export_lines(block):
        kv = dict((k, v.strip('"')) for k, v in re.findall(r'([\w.-]+)=("(?:[^"\\]|\\.)*"|\S*)', s))
        r = block.ref(ln)
        if section == '/system identity' and kv.get('name'):
            ctx.set_hostname(kv['name'], 'config')
            n += 1
        elif section == '/ip address' and s.startswith('add') and kv.get('address') and kv.get('interface'):
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)/(\d+)$', kv['address'])
            if m:
                rec = dev.iface(kv['interface'])
                rec['refs'].append(r)
                if not rec['ipv4']:
                    rec['ipv4'], rec['prefix_len'] = m.group(1), int(m.group(2))
                else:
                    rec['secondary'].append(kv['address'])
                if kv.get('disabled') == 'yes':
                    rec['admin'] = 'disabled'
                n += 1
        elif section == '/ip route' and s.startswith('add'):
            net = make_net(kv.get('dst-address', '0.0.0.0/0'))
            if net is not None:
                for i, gw in enumerate([g for g in kv.get('gateway', '').split(',') if g] or ['']):
                    dev.routes.append(RouteRec(table=kv.get('routing-table') or kv.get('routing-mark') or
                                               'config_estatica', code='S', protocol='static',
                                               prefix=str(net.network_address), prefix_len=net.prefixlen,
                                               next_hop=gw if is_ipv4(gw) else '', interface='' if is_ipv4(gw) else gw,
                                               ad=kv.get('distance', '1'), metric='', age='', selected='',
                                               ecmp_index=i, ref=r, fuente='config', artefacto=''))
                n += 1
        elif section == '/interface vlan' and s.startswith('add') and kv.get('vlan-id') and kv.get('name'):
            dev.vlans.append({'vlan': kv['vlan-id'], 'name': kv['name'], 'status': 'deshabilitada' if
                              kv.get('disabled') == 'yes' else 'activa', 'ports': [kv.get('interface', '')], 'ref': r})
            dev.iface(kv['name'])['vlan'] = kv['vlan-id']
            n += 1
        elif section.startswith(('/interface ethernet', '/interface bridge', '/interface wireguard')) and \
                s.startswith('add') and kv.get('name'):
            dev.iface(kv['name'])['refs'].append(r)
    base = ' '.join(block.cmd.split()).lower()
    full = bool(re.match(r'^/?export(?:\s+(?:verbose|compact|terse|hide-sensitive|show-sensitive))*$', base)) and \
        not block.has_filter() and not block.truncated
    dev.export_config_blocks.append({'file': block.file, 'start': block.line_start, 'end': block.line_end,
                                     'cmd': block.cmd, 'omitted': list(block.omitted), 'family': 'routeros',
                                     'lines': list(block.lines), 'complete': full})
    return n


@register(('routeros',), 'system identity print')
def parse_ros_identity(block, dev, ctx):
    d = _ros_kv(block)
    if 'name' in d:
        ctx.set_hostname(d['name'][0], '/system identity')
        dev.set_fact('config_hostname', d['name'][0])
        ctx.platform('routeros')
        return 1
    return 0


@register(('routeros',), 'system resource print')
def parse_ros_resource(block, dev, ctx):
    d = _ros_kv(block)
    if 'version' in d:
        dev.set_fact('sw_version', re.sub(r'\s*\(.*\)\s*$', '', d['version'][0]))
    if 'board-name' in d:
        dev.set_fact('model', d['board-name'][0])
        ctx.platform('routeros')
    if 'uptime' in d:
        dev.set_fact('uptime', d['uptime'][0])
    if d.get('platform', ('',))[0] == 'MikroTik':
        ctx.platform('routeros')
    return len(d)


@register(('routeros',), 'system routerboard print')
def parse_ros_routerboard(block, dev, ctx):
    d = _ros_kv(block)
    if 'model' in d:
        dev.set_fact('model', d['model'][0])
    if 'serial-number' in d:
        dev.set_fact('serial', d['serial-number'][0])
    if 'current-firmware' in d:
        dev.set_fact('firmware', d['current-firmware'][0])
    return len(d)


@register(('routeros',), 'system clock print')
def parse_ros_clock(block, dev, ctx):
    d = _ros_kv(block)
    if 'time-zone-name' in d:
        dev.cfg['timezone'].append({'value': d['time-zone-name'][0], 'ref': block.ref(d['time-zone-name'][1])})
        return 1
    return 0


@register(('routeros',), 'ip address print <REST>')
def parse_ros_ip_address(block, dev, ctx):
    """/ip address print [detail]: banderas X (deshabilitada), I (inválida), D (dinámica)."""
    n = 0
    items = []
    table = _ros_table(block)
    if table is not None:
        for r in table:
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)/(\d+)$', r.get('ADDRESS', ''))
            if m and r.get('INTERFACE'):
                items.append((r['_ln'], r['_flags'], m.group(1), int(m.group(2)), r['INTERFACE'].split()[0]))
    else:
        for r in _ros_records(block):   # print detail: address=... interface=...
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)/(\d+)$', r.get('address', ''))
            if m and r.get('interface'):
                items.append((r['_ln'], r['_flags'], m.group(1), int(m.group(2)), r['interface']))
    for ln, flags, ip, plen, iface in items:
        rec = dev.iface(iface)
        rec['refs'].append(block.ref(ln))
        entry = {'ip': ip, 'len': plen, 'iface': iface, 'disabled': 'X' in flags, 'invalid': 'I' in flags,
                 'dynamic': 'D' in flags, 'ref': block.ref(ln)}
        dev.cfg['ros_addresses'].append(entry)
        if not rec['ipv4']:
            rec['ipv4'], rec['prefix_len'] = ip, plen
        else:
            rec['secondary'].append('%s/%s' % (ip, plen))
        if 'X' in flags:
            rec['admin'] = 'disabled'
        elif 'I' in flags:
            rec['oper'] = 'invalid'
        n += 1
    return n


@register(('routeros',), 'ip route print <REST>')
def parse_ros_routes(block, dev, ctx):
    """/ip route print [detail] (RouterOS 6 y 7): banderas A (activa), o/S/s/C/c/b/r, distancia, ECMP."""
    items = []
    table = _ros_table(block)
    if table is not None:
        for r in table:
            dst = r.get('DST-ADDRESS', '')
            if not re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', dst):
                continue
            gws = (r.get('GATEWAY', '').split() + [g for x in r['_extra'].get('GATEWAY', []) for g in x.split()])
            items.append((r['_ln'], r['_flags'], dst, gws or [''], r.get('DISTANCE', '').split()[0]
                          if r.get('DISTANCE') else '', r.get('ROUTING-TABLE', '') or r.get('ROUTING-MARK', '')))
    else:
        for r in _ros_records(block):   # print detail: dst-address=... gateway=a,b distance=...
            dst = r.get('dst-address', '')
            if re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', dst):
                items.append((r['_ln'], r['_flags'], dst, [g for g in r.get('gateway', '').split(',') if g] or [''],
                              r.get('distance', ''), r.get('routing-table', '') or r.get('routing-mark', '')))
    n = 0
    for ln, flags, dst, gws, dist, rtable in items:
        proto = 'ospf' if 'o' in flags else 'static' if ('S' in flags or 's' in flags) else \
            'connected' if ('C' in flags or 'c' in flags) else 'bgp' if 'b' in flags else \
            'rip' if 'r' in flags else ''
        net = make_net(dst)
        for i, gw in enumerate(gws):
            iface = ''
            if '%' in gw:
                gw, iface = gw.split('%', 1)   # RouterOS 7: 'ip%interfaz'
            dev.routes.append(RouteRec(**{'table': rtable if rtable and rtable != 'main' else 'global', 'code': flags,
                                          'protocol': proto, 'prefix': str(net.network_address),
                                          'prefix_len': net.prefixlen, 'next_hop': gw if is_ipv4(gw) else '',
                                          'interface': iface or ('' if is_ipv4(gw) else gw), 'ad': dist, 'metric': '',
                                          'age': '', 'selected': 'A' in flags, 'ecmp_index': i,
                                          'ref': block.ref(ln)}))
            n += 1
    return n


@register(('routeros',), 'routing ospf instance print <REST>')
def parse_ros_ospf_instance(block, dev, ctx):
    n = 0
    for rec in _ros_records(block):
        if rec.get('router-id'):
            dev.cfg['ospf_router_id'].append({'value': rec['router-id'], 'ref': block.ref(rec['_ln'])})
            n += 1
    return n


@register(('routeros',), 'routing ospf neighbor print <REST>')
def parse_ros_ospf_neighbors(block, dev, ctx):
    n = 0
    for rec in _ros_records(block):
        if not rec.get('router-id') and not rec.get('address'):
            continue
        dev.neighbors.append(_new_neighbor('ospf', block, rec['_ln'], neighbor_id=rec.get('router-id', ''),
                                           neighbor_ip=rec.get('address', ''), local_interface=rec.get('interface', ''),
                                           state=rec.get('state', ''), uptime=rec.get('adjacency', ''),
                                           established=ospf_established(rec.get('state', ''))))
        n += 1
    return n


@register(('routeros',), 'snmp community print <REST>')
def parse_ros_snmp_community(block, dev, ctx):
    """/snmp community print [detail]: comunidad (redactada) y modelo de seguridad."""
    n = 0
    for rec in _ros_records(block):
        sec = rec.get('security', '')
        if not sec:
            m = re.search(r'\b(none|authorized|private)\b', rec['_text'])
            sec = m.group(1) if m else ''
        r = block.ref(rec['_ln'])
        if sec in ('none', ''):
            dev.cfg['snmp_v12'].append({'value': 'comunidad SNMP (security=%s)' % (sec or '?'), 'ref': r})
        else:
            dev.cfg['snmp_v3'].append({'value': 'comunidad SNMP (security=%s)' % sec, 'ref': r})
        n += 1
    dev.flags.add('snmp_evidence')
    return n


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
        else:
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
            dev.cfg['ssh_access'].append({'value': 'SSH habilitado (config.xml)', 'ref': r, 'net': '', 'mask': '',
                                          'if': ''})
        elif len(p) == 3 and p[0] == 'interfaces':
            ifs.setdefault(p[1], {'_ref': r})[p[2]] = v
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
                            'untranslate_hits': '', 'internal_host': target, 'ref': o['_ref'], 'fuente': 'config'})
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
                              'cmd': block.cmd, 'omitted': list(block.omitted), 'family': block.family, 'lines': list(block.lines), 'complete': full})
    return n


# =============================================================================
# PARSERS Hirschmann HiOS (prioridad 1)
# =============================================================================

def _hios_kv(block):
    d = {}
    for ln, t in block.lines:
        m = re.match(r'^\s*(.+?)\.{2,}(.*)$', t)
        if m:
            d.setdefault(m.group(1).strip().lower(), (m.group(2).strip(), ln))
    return d


@register(('hios',), 'show:2 system:2 info:2')
def parse_hios_system_info(block, dev, ctx):
    """show system info: llaves con puntos de relleno."""
    d = _hios_kv(block)
    desc = d.get('system description', ('', 0))[0]
    if 'Hirschmann' in desc or 'HiOS' in desc:
        ctx.platform('hios')
    if 'system name' in d:
        ctx.set_hostname(d['system name'][0], 'show system info')
        dev.set_fact('config_hostname', d['system name'][0])
    if 'device type' in d:
        dev.set_fact('model', d['device type'][0])
    if 'serial number' in d:
        dev.set_fact('serial', d['serial number'][0])
    if 'software release (ram)' in d:
        dev.set_fact('sw_version', d['software release (ram)'][0])
    if 'system uptime' in d:
        dev.set_fact('uptime', d['system uptime'][0])
    return len(d)


@register(('hios',), 'show:2 lldp:2 remote-data:3 <REST>')
def parse_hios_lldp(block, dev, ctx):
    """show lldp remote-data: un registro por 'Remote data,<puerto local> - #N'."""
    recs = []
    cur = None
    for ln, t in block.lines:
        m = re.match(r'^\s*Remote data,\s*(\S+)\s*-\s*#\d+', t)
        if m:
            cur = {'local': m.group(1), 'ln': ln}
            recs.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r'^\s*(.+?)\.{2,}(.*)$', t)
        if m:
            cur.setdefault(m.group(1).strip().lower(), m.group(2).strip())
    n = 0
    for c in recs:
        name = c.get('system name', '') or c.get('chassis id', '')
        if not name:
            continue
        dev.neighbors.append(_new_neighbor('lldp', block, c['ln'], neighbor_id=name,
                                           neighbor_ip=c.get('ipv4 management address', ''),
                                           local_interface=c['local'], remote_interface=c.get('port id', ''),
                                           remote_name=c.get('system name', ''),
                                           remote_platform=c.get('system description', ''), established=True))
        n += 1
    return n


@register(('hios',), 'show:2 ip:2 ospf:2 neighbor:2 brief:2')
def parse_hios_ospf_neighbors(block, dev, ctx):
    """show ip ospf neighbor brief (HiOS)."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(\S+)', t)
        if not m:
            continue
        dev.neighbors.append(_new_neighbor('ospf', block, ln, neighbor_id=m.group(1), neighbor_ip=m.group(3),
                                           local_interface=m.group(4), state=m.group(5),
                                           established=ospf_established(m.group(5))))
        n += 1
    return n


# =============================================================================
# PARSERS DE PRIORIDAD 2 (sección 9.2): validado=no
#
# Escritos a partir de la documentación pública de cada fabricante y probados con
# fixtures propios (test_netcap_parser.py). NO están validados con salida real de
# samples/: son tolerantes (si una línea no se reconoce, se ignora) y se marcan
# validado=no en commands.csv y cobertura.md.
# =============================================================================

MAC_RE = re.compile(r'(?<![0-9A-Fa-f:.\-])([0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}|'
                    r'[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:.\-])')
IP_IN_TEXT_RE = re.compile(r'(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])')


def _p2(families, spec):
    """Registro de un parser de prioridad 2 (validado=no)."""
    return register(families, spec, validated=False)


def _cmd_vrf(block):
    m = re.search(r'\bvrf\s+(\S+)', block.base_cmd(), re.I)
    return m.group(1) if m and m.group(1).lower() not in ('all', '*') else ''


def _ports_list(text):
    return [p for p in re.split(r'[\s,]+', text or '') if p]


# --- VLAN, troncales, descripciones e interfaces -----------------------------

_VLAN_STATUS = r'(?:active|act/lshut|act/unsup|act/ishut|suspended|sus/lshut|inactive)'


@_p2(('cisco', 'hios'), ['show:2 vlan:2 brief:2', 'show:2 vlan:2', 'show:2 vlan:2 id <ARG>'])
def parse_vlan_brief(block, dev, ctx):
    """show vlan [brief] (IOS, NX-OS, Dell OS9/OS10, HiOS): VLAN, nombre, estado y puertos."""
    n = 0
    last = None
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        if re.match(r'^\s*(?:VLAN\s+Type|Remote SPAN|Primary\s+Secondary)\b', tt):
            break  # secciones posteriores de 'show vlan' (IOS)
        m = re.match(r'^\s*\*?\s*(\d{1,4})\s+(\S+)\s+(' + _VLAN_STATUS + r')\b\s*(.*)$', tt, re.I)
        if not m:
            m2 = re.match(r'^\s*\*?\s*(\d{1,4})\s+(Active|Inactive)\b\s*(.*)$', tt)  # Dell OS10
            m3 = re.match(r'^\s*(\d{1,4})\s+(\S+)\s+(default|static|dynamic)\b', tt)  # HiOS
            if m2:
                rest = m2.group(3).split()
                ports = [x for x in rest if re.search(r'\d', x) and x not in ('A', 'T')]
                rec = {'vlan': m2.group(1), 'name': '', 'status': m2.group(2).lower(), 'ports': ports,
                       'ref': block.ref(ln)}
            elif m3:
                rec = {'vlan': m3.group(1), 'name': m3.group(2), 'status': m3.group(3), 'ports': [],
                       'ref': block.ref(ln)}
            elif last is not None and re.match(r'^\s{20,}\S', tt):
                last['ports'].extend(_ports_list(tt))
                continue
            else:
                continue
        else:
            rec = {'vlan': m.group(1), 'name': m.group(2), 'status': m.group(3).lower(),
                   'ports': _ports_list(m.group(4)), 'ref': block.ref(ln)}
        if not 1 <= int(rec['vlan']) <= 4094:
            continue
        dev.vlans.append(rec)
        last = rec
        n += 1
    return n


@_p2(('cisco',), ['show:2 interfaces:3 trunk:2 <REST>'])
def parse_interfaces_trunk(block, dev, ctx):
    """show interfaces trunk (IOS) / show interface trunk (NX-OS): puertos troncales y VLAN permitidas."""
    section = None
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs()
        low = tt.lower()
        if not tt.strip():
            continue
        if low.lstrip().startswith('port') or low.lstrip().startswith('----'):
            if 'allowed on trunk' in low:
                section = 'allowed'
            elif 'allowed and active' in low or 'spanning tree' in low or 'stp forwarding' in low or \
                    'err-disabled' in low:
                section = 'other'
            elif 'mode' in low or 'native' in low or 'status' in low:
                section = 'status'
            continue
        parts = tt.split()
        if len(parts) < 2 or section is None or section == 'other':
            continue
        rec = dev.iface(parts[0])
        if section == 'status':
            rec['vlan'] = rec['vlan'] if str(rec['vlan']).startswith('trunk') else 'trunk'
            rec['refs'].append(block.ref(ln))
            n += 1
        elif section == 'allowed':
            rec['vlan'] = 'trunk (permitidas %s)' % parts[1]
    return n


@_p2(('cisco',), ['show:2 interfaces:3 description:4 <REST>'])
def parse_interfaces_description(block, dev, ctx):
    """show interfaces description (IOS) / show interface description (NX-OS)."""
    n = 0
    nxos = False
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        if re.match(r'^\s*(?:Port|Interface)\s+Type\s+Speed\s+Description', tt):
            nxos = True
            continue
        m = re.match(r'^(\S+)\s+(admin down|administratively down|up|down|deleted)\s+(up|down)\s*(.*)$', tt)
        if m and not nxos:
            rec = dev.iface(m.group(1))
            if m.group(4).strip() and not rec['description']:
                rec['description'] = m.group(4).strip()
            rec['admin'] = 'down' if m.group(2).startswith('admin') else (rec['admin'] or 'up')
            if rec['oper'] not in ('err-disabled',):
                rec['oper'] = m.group(3)
            rec['refs'].append(block.ref(ln))
            n += 1
            continue
        if nxos:
            m = re.match(r'^(\S+)\s+(\S+)\s+(\S+)\s+(.+)$', tt)
            if m and m.group(4).strip() not in ('--', ''):
                rec = dev.iface(m.group(1))
                rec['description'] = rec['description'] or m.group(4).strip()
                rec['refs'].append(block.ref(ln))
                n += 1
    return n


def _is_iface_detail_cmd(tokens, cmd):
    """show interface[s] [nombre|detail] (no status/description/trunk/counters/...)."""
    toks = [t.lower() for t in tokens]
    if len(toks) < 2 or not (len(toks[0]) >= 2 and 'show'.startswith(toks[0])):
        return False
    if not (len(toks[1]) >= 3 and 'interfaces'.startswith(toks[1])):
        return False
    if len(toks) == 2:
        return True
    for sub in toks[2:]:   # 'show interfaces Te1/1/1 transceiver': el subcomando va después de la interfaz
        for w in ('status', 'description', 'trunk', 'summary', 'counters', 'transceiver', 'switchport',
                  'capabilities', 'stats', 'ip', 'brief', 'mtu', 'flowcontrol', 'etherchannel', 'accounting',
                  'private-vlan', 'port-channel', 'ipv6'):
            if len(sub) >= 2 and w.startswith(sub):
                return False
    return True


@_p2(('cisco',), _is_iface_detail_cmd)
def parse_interface_detail(block, dev, ctx):
    """show interface[s] <if> / show interface detail (IOS, NX-OS, ASA/FTD, ISE): estado, IP y descripción."""
    cur = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        top = not t[:1].isspace()
        m = re.match(r'^Interface (\S+) "([^"]*)", is (administratively down|up|down)\s*,?\s*line protocol is (up|down)',
                     s)
        if m and top:
            cur = dev.iface(m.group(1))
            if m.group(2):
                cur['nameif'] = cur['nameif'] or m.group(2)
            cur['admin'] = 'down' if m.group(3).startswith('admin') else 'up'
            cur['oper'] = m.group(4)
            cur['refs'].append(block.ref(ln))
            n += 1
            continue
        m = re.match(r'^(\S+) is (administratively down|up|down|deleted)\b(?:[^,]*)(?:,\s*line protocol is (up|down))?', s)
        if m and top and m.group(1) not in ('Hardware', 'Encapsulation', 'Description', 'Internet'):
            cur = dev.iface(m.group(1))
            cur['admin'] = 'down' if m.group(2).startswith('admin') else 'up'
            proto = m.group(3) or ('up' if m.group(2) == 'up' else 'down')
            if cur['oper'] != 'err-disabled':
                cur['oper'] = 'err-disabled' if 'err-disabled' in s else proto
            cur['refs'].append(block.ref(ln))
            n += 1
            continue
        if top and re.match(r'^[A-Za-z][\w-]*(?: \d+(?:/\d+)*)?$', s) and ' ' in s:
            cur = dev.iface(s)  # ISE: 'GigabitEthernet 0'
            cur['refs'].append(block.ref(ln))
            n += 1
            continue
        if cur is None:
            continue
        m = re.match(r'^Description:\s*(.*)$', s)
        if m:
            cur['description'] = cur['description'] or m.group(1).strip()
            continue
        m = re.match(r'^Internet [Aa]ddress is (\d+\.\d+\.\d+\.\d+)/(\d+)', s)
        if m:
            cur['ipv4'], cur['prefix_len'] = m.group(1), int(m.group(2))
            continue
        m = re.match(r'^Secondary [Aa]ddress (\d+\.\d+\.\d+\.\d+)/(\d+)', s)
        if m:
            cur['secondary'].append('%s/%s' % (m.group(1), m.group(2)))
            continue
        m = re.match(r'^IP address (\d+\.\d+\.\d+\.\d+), subnet mask (\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['ipv4'], cur['prefix_len'] = m.group(1), mask_to_len(m.group(2))
            continue
        m = re.match(r'^inet (?:addr:)?(\d+\.\d+\.\d+\.\d+)\s+(?:netmask|Mask:)\s*(\S+)', s)
        if m:
            cur['ipv4'], cur['prefix_len'] = m.group(1), mask_to_len(m.group(2))
            continue
        m = re.match(r'^flags=\d+<([^>]*)>', s)
        if m:
            fl = m.group(1).split(',')
            cur['admin'] = 'up' if 'UP' in fl else 'down'
            cur['oper'] = 'up' if 'RUNNING' in fl else 'down'
    return n


def _pc_members(text):
    out = []
    for name, flag in re.findall(r'([A-Za-z]*\s?\d+(?:/\d+)*)\s?\((\w+)\)', text or ''):
        out.append('%s(%s)' % (name.replace(' ', ''), flag))
    return out


@_p2(('cisco',), ['show:2 etherchannel:5 summary:2', 'show:2 port-channel:6 summary:2',
                  'show:2 interfaces:3 port-channel:6 brief:2'])
def parse_port_channel(block, dev, ctx):
    """show etherchannel summary (IOS) / show port-channel summary (NX-OS, Dell OS10) /
    show interfaces port-channel brief (Dell OS9)."""
    last = None
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs()
        m = re.match(r'^\s*(\d+)\s+((?:Po|Port-channel|port-channel)\s?\d+)\s*\(([A-Za-z]+)\)\s+(.*)$', tt)
        m9 = re.match(r'^\s*\*?\s*(\d+)\s+(L2L3|L2|L3)\s+(up|down)\s+\S+\s+(.*)$', tt)
        if m:
            rest = m.group(4).split()
            if rest and rest[0] in ('Eth', 'Ethernet'):
                rest = rest[1:]
            proto = ''
            if rest and '(' not in rest[0]:
                proto = rest[0]
                rest = rest[1:]
            rec = {'port_channel': m.group(2).replace(' ', ''), 'protocol': proto, 'status': m.group(3),
                   'members': _pc_members(' '.join(rest)), 'ref': block.ref(ln)}
        elif m9:
            rec = {'port_channel': 'Port-channel%s' % m9.group(1), 'protocol': m9.group(2), 'status': m9.group(3),
                   'members': _pc_members(m9.group(4)), 'ref': block.ref(ln)}
        else:
            if last is not None and tt[:1].isspace() and re.search(r'\S\s?\(\w+\)', tt):
                last['members'].extend(_pc_members(tt))
            continue
        dev.port_channels.append(rec)
        last = rec
        n += 1
    return n


# --- MAC, ARP y SPAN ------------------------------------------------------------

_MAC_TYPES = ('dynamic', 'static', 'secure', 'learned', 'self', 'permanent', 'igmp', 'system', 'mgmt', 'local',
              'routed', 'sticky', 'management')
_NOT_PORT = ('yes', 'no', '-', 'f', 't', 'n/a', 'na', 'active', 'inactive', 'arpa', 'ether', 'c', 'd', '*', 'r',
             'permanent', 'incomplete', '(incomplete)')


@_p2(('cisco', 'hios', 'edgeos'), ['show:2 mac:3 address-table:3 <REST>', 'show:2 mac-address-table:5 <REST>',
                                   'show:2 mac-addr-table:5 <REST>'])
def parse_mac_table(block, dev, ctx):
    """Tabla MAC (IOS, NX-OS, Dell, HiOS): VLAN, MAC, tipo y puerto."""
    n = 0
    port_col = None
    for ln, t in block.lines:
        mh = re.match(r'(?i)^\s*vlan\s+mac\s+address\s+type\b.*\bprotocols\b.*?\b(ports?)\b', t)
        if mh:
            port_col = mh.start(1)   # Catalyst 4500: columna 'protocols' antes del puerto
            continue
        m = MAC_RE.search(t)
        if not m:
            continue
        if port_col is not None:
            cand = [(mm.start(), mm.group(0)) for mm in re.finditer(r'\S+', t) if mm.end() > port_col - 1]
            if cand and cand[0][0] >= m.end():
                before = t[:m.start()].split()
                vlan = before[-1].lstrip('*+') if before else ''
                typ = next((x for x in t[m.end():cand[0][0]].split() if x.lower() in _MAC_TYPES), '')
                dev.macs.append(MacRec(vlan=vlan if vlan.isdigit() else '', mac=m.group(1).lower(), type=typ.lower(),
                                       port=cand[0][1], ref=block.ref(ln)))
                n += 1
                continue
        before = t[:m.start()].split()
        after = t[m.end():].split()
        vlan = before[-1].lstrip('*+') if before else ''
        if vlan and not (vlan.isdigit() or vlan.lower() == 'all'):
            vlan = ''
        typ = next((x for x in after if x.lower() in _MAC_TYPES), '')
        port = ''
        for x in after:
            xl = x.lower()
            if xl in _MAC_TYPES or xl in _NOT_PORT or x.isdigit() or len(x) == 1:
                continue
            port = x
            break
        if not port and not vlan:
            continue
        dev.macs.append(MacRec(vlan=vlan, mac=m.group(1).lower(), type=typ.lower(), port=port, ref=block.ref(ln)))
        n += 1
    return n


@_p2(('cisco', 'edgeos', 'pfsense', 'routeros', 'hios'),
     ['show:2 ip:2 arp:2 <REST>', 'show:2 arp:2 <REST>', 'arp -an', 'arp -a', 'ip arp print <REST>'])
def parse_arp(block, dev, ctx):
    """Tabla ARP (IOS, NX-OS, ASA, EdgeOS, pfSense, RouterOS): IP, MAC e interfaz."""
    vrf = _cmd_vrf(block)
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        mip = IP_IN_TEXT_RE.search(s)
        if not mip:
            continue
        mm = MAC_RE.search(s)
        incomplete = 'incomplete' in s.lower()
        if not mm and not incomplete:
            continue
        toks = s.replace('(', ' ').replace(')', ' ').split()
        ip = mip.group(1)
        mac = mm.group(1).lower() if mm else '(incompleta)'
        iface = ''
        if ' on ' in s:
            iface = s.split(' on ', 1)[1].split()[0]
        elif toks and not IPV4_FULL_RE.match(toks[0]) and toks[0] not in ('Internet', '?') and \
                not toks[0].isdigit() and re.match(r'^[A-Za-z][\w./-]*$', toks[0]) and len(toks) <= 5:
            iface = toks[0]  # ASA: nameif primero
        else:
            after = s[mm.end():].split() if mm else toks[toks.index(ip) + 1:] if ip in toks else []
            for x in after:
                xl = x.lower()
                if xl in _NOT_PORT or xl in _MAC_TYPES or x.isdigit() or len(x) <= 1 or IPV4_FULL_RE.match(x) or \
                        re.match(r'^0x', x) or re.match(r'^\d+:\d+', x) or xl.startswith('['):
                    continue
                iface = x
                break
        age = ''
        if toks and toks[0] == 'Internet' and len(toks) > 2:
            age = toks[2]
        elif incomplete and not mm:
            between = s[mip.end():].split()
            if between and re.match(r'^\d+:\d+:\d+$', between[0]):
                age = between[0]   # NX-OS: entrada INCOMPLETE con edad
        elif mm:
            between = s[mip.end():mm.start()].split()
            after_mac = s[mm.end():].split()
            if between and re.match(r'^(?:\d+:\d+:\d+|\d+|-)$', between[0]):
                age = between[0]   # NX-OS: IP, edad (hh:mm:ss), MAC, interfaz
            elif after_mac and after_mac[-1].isdigit() and iface and toks[0] == iface:
                age = after_mac[-1]   # ASA: nameif, IP, MAC, edad en segundos
        typ = 'permanente' if 'permanent' in s else ('incompleta' if incomplete else '')
        if toks and toks[-1] == 'ARPA' or ' ARPA ' in s:
            typ = 'ARPA'
        dev.arp.append(ArpRec(vrf=vrf, ip=ip, mac=mac, interface=iface, age=age, type=typ, ref=block.ref(ln)))
        n += 1
    return n


@_p2(('cisco', 'hios'), ['show:2 monitor:3 session:3 <REST>', 'show:2 monitor:3'])
def parse_span(block, dev, ctx):
    """show monitor session (IOS, NX-OS, Dell, HiOS): sesión, fuente, dirección y destino."""
    sessions = []
    cur = None
    key = None
    for ln, t in block.lines:
        s = t.strip()
        if not s or re.match(r'^-{3,}$', s):
            continue
        m = re.match(r'^[Ss]ession(?:\s+Number)?[\s.:]*(\d+)\s*$', s)
        if m:
            cur = {'session': m.group(1), 'type': '', 'state': '', 'sources': [], 'dest': [], 'ref': block.ref(ln)}
            sessions.append(cur)
            key = None
            continue
        md = re.match(r'^(\d+)\s+(\S+)\s+(\S+)\s+(rx|tx|both)\b.*?\b(true|false)\b', s, re.I)  # Dell OS10
        if md:
            sessions.append({'session': md.group(1), 'type': 'local', 'state': 'up' if md.group(5).lower() == 'true'
                             else 'down', 'sources': [(md.group(2), md.group(4).lower())], 'dest': [md.group(3)],
                             'ref': block.ref(ln)})
            continue
        if cur is None:
            continue
        m = re.match(r'^(.+?)(?:\s*:\s*|\.{2,}\s*)(.*)$', s)
        if not m:
            continue
        k = re.sub(r'\s+', ' ', m.group(1).strip().lower())
        v = m.group(2).strip()
        k = {'rx only': 'rx', 'tx only': 'tx', 'ingress': 'rx', 'egress': 'tx'}.get(k, k)
        if k == 'type':
            cur['type'] = v
        elif k in ('state', 'status', 'admin state', 'admin mode', 'operational status'):
            cur['state'] = v
        elif k.startswith('source') or k.startswith('src'):
            key = 'src'
            dm = re.search(r'\b(rx|tx|both)\b', k)
            if v:
                for p in _ports_list(v.replace('Direction', ' ')):
                    if p.lower() not in ('rx', 'tx', 'both', 'none'):
                        cur['sources'].append((p, dm.group(1) if dm else 'both'))
        elif k.startswith('destination') or k.startswith('dest') or k.startswith('probe port'):
            key = 'dst'
            if v and v.lower() not in ('none', ''):
                cur['dest'].extend(_ports_list(v))
        elif k in ('rx', 'tx', 'both') and key == 'src' and v:
            for p in _ports_list(v):
                cur['sources'].append((p, k))
    n = 0
    for c in sessions:
        srcs = c['sources'] or [('', '')]
        for src, direction in srcs:
            dev.span.append({'session': c['session'], 'type': c['type'], 'state': c['state'], 'source': src,
                             'direction': direction, 'destination': ';'.join(c['dest']), 'ref': c['ref']})
            n += 1
    return n


# --- Vecinos: HSRP, VRRP, EIGRP, vPC, VLT, descubrimiento -------------------------

@_p2(('cisco',), ['show:2 standby:3 brief:2', 'show:2 hsrp:2 brief:2'])
def parse_hsrp_brief(block, dev, ctx):
    """show standby brief (IOS) / show hsrp brief (NX-OS)."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\S+)\s+(\d+)\s+(\d+)\s+(?:P\s+)?(Active|Standby|Listen|Speak|Init|Learn|Initial)\s+(\S+)\s+'
                     r'(\S+)\s+(\d+\.\d+\.\d+\.\d+)', t, re.I)
        if not m:
            continue
        state = m.group(4).capitalize()
        dev.neighbors.append(_new_neighbor('hsrp', block, ln, neighbor_id='grupo %s' % m.group(2),
                                           neighbor_ip=m.group(7), local_interface=m.group(1), state=state,
                                           remote_name='activo=%s; standby=%s' % (m.group(5), m.group(6)),
                                           established=state in ('Active', 'Standby')))
        n += 1
    return n


@_p2(('cisco', 'edgeos'), ['show:2 vrrp:2 brief:2', 'show:2 vrrp:2', 'show:2 vrrp:2 <REST>'])
def parse_vrrp(block, dev, ctx):
    """show vrrp brief (IOS) / show vrrp (NX-OS, EdgeOS)."""
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(?:(Y)\s+)?(?:(Y)\s+)?(Master|Backup|Init)\s+(\S+)\s+'
                     r'(\d+\.\d+\.\d+\.\d+)', s, re.I)  # IOS
        if m:
            iface, grp, state, vip = m.group(1), m.group(2), m.group(7), m.group(9)
        else:
            m = re.match(r'^(\S+)\s+(\d+)\s+IPV4\s+\d+\s+.*?\b(Master|Backup|Init)\s+(\d+\.\d+\.\d+\.\d+)', s, re.I)
            if m:  # NX-OS
                iface, grp, state, vip = m.group(1), m.group(2), m.group(3), m.group(4)
            else:
                m = re.match(r'^(\S+)\s+(\d+)\s+(MASTER|BACKUP|FAULT|INIT)\b', s)  # EdgeOS
                if not m:
                    continue
                iface, grp, state, vip = m.group(1), m.group(2), m.group(3), ''
        state = state.capitalize()
        dev.neighbors.append(_new_neighbor('vrrp', block, ln, neighbor_id='grupo %s' % grp, neighbor_ip=vip,
                                           local_interface=iface, state=state,
                                           established=state in ('Master', 'Backup')))
        n += 1
    return n


@_p2(('cisco',), ['show:2 ip:2 eigrp:2 neighbors:2 <REST>', 'show:2 eigrp:2 neighbors:2 <REST>'])
def parse_eigrp_neighbors(block, dev, ctx):
    """show ip eigrp neighbors (IOS, NX-OS) / show eigrp neighbors (ASA)."""
    asn = ''
    n = 0
    for ln, t in block.lines:
        m = re.search(r'for AS\((\d+)\)', t)
        if m:
            asn = m.group(1)
            continue
        m = re.match(r'^\s*(\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)', t)
        if not m:
            continue
        dev.neighbors.append(_new_neighbor('eigrp', block, ln, neighbor_ip=m.group(2), local_interface=m.group(3),
                                           uptime=m.group(5), remote_as=asn, state='up', established=True))
        n += 1
    return n


def _kv_dict(block, sep=r'\s*:\s*'):
    d = collections.OrderedDict()
    for ln, t in block.lines:
        m = re.match(r'^\s*([^:=]+?)' + sep + r'(.*)$', t)
        if m:
            d.setdefault(m.group(1).strip().lower(), (m.group(2).strip(), ln))
    return d


@_p2(('cisco',), ['show:2 vpc:3', 'show:2 vpc:3 brief:2', 'show:2 vpc:3 role:2'])
def parse_vpc(block, dev, ctx):
    """show vpc / show vpc role (NX-OS): dominio, estado del par y rol."""
    d = _kv_dict(block)
    n = 0
    if 'vpc role' in d:
        dev.set_fact('ha_mode', 'vPC %s' % d['vpc role'][0])
    if 'vpc domain id' in d:
        st = d.get('peer status', ('', 0))[0]
        ka = d.get('vpc keep-alive status', ('', 0))[0]
        dev.neighbors.append(_new_neighbor('vpc', block, d['vpc domain id'][1],
                                           neighbor_id='dominio %s' % d['vpc domain id'][0], state=st,
                                           remote_name='keep-alive: %s' % ka if ka else '',
                                           established='formed ok' in st.lower()))
        n += 1
    return n


@_p2(('cisco',), ['show:2 vlt:2 brief:2', 'show:2 vlt:2 <ARG>'])
def parse_vlt(block, dev, ctx):
    """show vlt brief (Dell OS9) / show vlt <id> (Dell OS10): dominio, rol y estado del par."""
    d = _kv_dict(block)
    dom = d.get('domain id', ('', 0))
    if not dom[0]:
        return 0
    st = d.get('vlt peer status', d.get('peer status', ('', 0)))[0]
    if not st:
        for ln, t in block.lines:
            m = re.match(r'^\s*\d+\s+[0-9a-f:.]{11,}\s+(up|down)\b', t, re.I)
            if m:
                st = m.group(1)
    role = d.get('role', ('', 0))[0]
    if role:
        dev.set_fact('ha_mode', 'VLT %s' % role)
    dev.neighbors.append(_new_neighbor('vlt', block, dom[1], neighbor_id='dominio %s' % dom[0], state=st,
                                       remote_name='ICL: %s' % d.get('icl link status', ('', 0))[0]
                                       if 'icl link status' in d else '', established=st.lower() == 'up'))
    return 1


@_p2(('edgeos',), ['show:2 ubnt:2 discover:2 <REST>'])
def parse_ubnt_discover(block, dev, ctx):
    """show ubnt discover (EdgeOS): vecinos de descubrimiento de Ubiquiti."""
    n = 0
    for ln, t in block.lines:
        mm = MAC_RE.search(t)
        mi = IP_IN_TEXT_RE.search(t)
        if not mm or not mi:
            continue
        local = t[:mm.start()].split()
        rest = t[mi.end():].strip()
        mh = re.search(r"'([^']+)'", rest)
        model = rest.split()[0] if rest and not rest.startswith("'") else ''
        dev.neighbors.append(_new_neighbor('ubnt', block, ln, neighbor_id=mh.group(1) if mh else mm.group(1).lower(),
                                           neighbor_ip=mi.group(1), local_interface=local[0] if local else '',
                                           remote_name=mh.group(1) if mh else '', remote_platform=model,
                                           established=True))
        n += 1
    return n


@_p2(('edgeos',), ['show:2 lldp:2 neighbors:3 <REST>'])
def parse_lldpd_neighbors(block, dev, ctx):
    """show lldp neighbors (EdgeOS: formato lldpd o tabla 'Device ID  Local  Proto')."""
    hdr = None
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        if hdr is None and re.match(r'^Device ID\s+Local\s+Proto\b', tt):
            hdr = {k: tt.index(k) for k in ('Local', 'Proto', 'Cap', 'Platform', 'Port ID') if k in tt}
            continue
    if hdr is not None:
        n = 0
        started = False
        for ln, t in block.lines:
            tt = t.expandtabs().rstrip()
            if re.match(r'^Device ID\s+Local', tt):
                started = True
                continue
            if not started or not tt.strip() or re.match(r'^[-\s]+$', tt):
                continue
            name = tt[:hdr['Local']].strip()
            local = tt[hdr['Local']:hdr.get('Proto', len(tt))].strip()
            port = tt[hdr['Port ID']:].strip() if 'Port ID' in hdr and len(tt) > hdr['Port ID'] else ''
            plat = tt[hdr['Platform']:hdr.get('Port ID', len(tt))].strip() if 'Platform' in hdr else ''
            if not name or not local:
                continue
            dev.neighbors.append(_new_neighbor('lldp', block, ln, neighbor_id=name, local_interface=local,
                                               remote_interface=port, remote_name=name, remote_platform=plat,
                                               established=True))
            n += 1
        return n
    recs = []
    cur = None
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^Interface:\s*([^,]+),', s)
        if m:
            cur = {'local': m.group(1).strip(), 'ln': ln}
            recs.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r'^(SysName|MgmtIP|PortID|SysDescr|ChassisID):\s*(.*)$', s)
        if m:
            v = m.group(2).strip()
            if m.group(1) == 'PortID':
                v = v.split(None, 1)[-1]
            if m.group(1) == 'ChassisID':
                v = v.split(None, 1)[-1]
            cur.setdefault(m.group(1), v)
    for c in recs:
        name = c.get('SysName') or c.get('ChassisID', '')
        dev.neighbors.append(_new_neighbor('lldp', block, c['ln'], neighbor_id=name, neighbor_ip=c.get('MgmtIP', ''),
                                           local_interface=c['local'], remote_interface=c.get('PortID', ''),
                                           remote_name=c.get('SysName', ''), remote_platform=c.get('SysDescr', ''),
                                           established=True))
    return len(recs)


def _ios_neighbor_table(block, dev, proto):
    """show cdp neighbors / show lldp neighbors de IOS (tabla por columnas; el Device ID largo va en su línea)."""
    hdr = None
    n = 0
    pending = None
    for ln, t in block.lines:
        tt = t.expandtabs().rstrip()
        if hdr is None:
            if re.match(r'^Device ID\s+Local Intr?f', tt):
                cols = {}
                for name in ('Local Intrfce', 'Local Intf', 'Holdtme', 'Hold-time', 'Capability', 'Platform',
                             'Port ID'):
                    if name in tt:
                        cols[name] = tt.index(name)
                hdr = cols
            continue
        if not tt.strip() or re.match(r'^(?:Total|Capability Codes)', tt.strip()):
            continue
        loc = hdr.get('Local Intrfce', hdr.get('Local Intf'))
        hold = hdr.get('Holdtme', hdr.get('Hold-time'))
        if loc is None or hold is None:
            break
        if len(tt.split()) == 1 and tt[:1].strip():
            pending = (ln, tt.strip())   # Device ID largo: los datos van en la línea siguiente
            continue
        dev_id = tt[:loc].strip() or (pending[1] if pending else '')
        first_ln = pending[0] if (pending and not tt[:loc].strip()) else ln
        pending = None
        local = ' '.join(tt[loc:hold].split())
        port_col = hdr.get('Port ID')
        rport = ' '.join(tt[port_col:].split()) if port_col is not None and len(tt) > port_col else ''
        plat_col = hdr.get('Platform')
        plat = ' '.join(tt[plat_col:port_col].split()) if plat_col is not None and port_col else ''
        if not dev_id or not local:
            continue
        cap_col = hdr.get('Capability')
        cap_end = plat_col if plat_col is not None else port_col
        caps = ' '.join(tt[cap_col:cap_end].split()) if cap_col is not None and cap_end and len(tt) > cap_col else ''
        dev.neighbors.append(_new_neighbor(proto, block, first_ln, neighbor_id=dev_id, local_interface=local.replace(
            ' ', ''), remote_interface=rport, remote_name=dev_id, remote_platform=plat, capabilities=caps,
            established=True))
        n += 1
    return n


@_p2(('cisco',), ['show:2 lldp:2 neighbors:2'])
def parse_lldp_brief_dell(block, dev, ctx):
    """show lldp neighbors (Dell OS9/OS10, tabla con 'Rem Host Name'; IOS 'Device ID  Local Intf')."""
    if any(re.match(r'^Device ID\s+Local Intf', t) for _, t in block.lines[:15]):
        return _ios_neighbor_table(block, dev, 'lldp')
    pos = None
    n = 0
    for ln, t in block.lines:
        tt = t.expandtabs()
        if pos is None:
            if 'Loc PortID' in tt and 'Rem Host Name' in tt:
                pos = (tt.index('Rem Host Name'), tt.index('Rem Port Id') if 'Rem Port Id' in tt else None)
            continue
        if not tt.strip() or tt.strip().startswith('-'):
            continue
        local = tt.split()[0]
        host = tt[pos[0]:pos[1]].strip() if pos[1] else tt[pos[0]:].split()[0]
        rport = tt[pos[1]:].split()[0] if pos[1] and len(tt) > pos[1] and tt[pos[1]:].split() else ''
        if not host:
            continue
        dev.neighbors.append(_new_neighbor('lldp', block, ln, neighbor_id=host, local_interface=local,
                                           remote_interface=rport, remote_name=host, established=True))
        n += 1
    return n


@_p2(('cisco',), ['show:2 cdp:2 neighbors:2'])
def parse_cdp_kv_ise(block, dev, ctx):
    """show cdp neighbors (ISE: registros 'CDP Neighbor : X'; IOS: tabla 'Device ID  Local Intrfce')."""
    if any(re.match(r'^Device ID\s+Local Intrfce', t) for _, t in block.lines[:15]):
        return _ios_neighbor_table(block, dev, 'cdp')
    recs = []
    cur = None
    for ln, t in block.lines:
        m = re.match(r'^\s*CDP Neighbor\s*:\s*(\S+)', t)
        if m:
            cur = {'name': m.group(1), 'ln': ln}
            recs.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r'^\s*(Local Interface|Device Type|Port|Address)\s*:\s*(.*)$', t)
        if m:
            cur[m.group(1)] = m.group(2).strip()
    for c in recs:
        dev.neighbors.append(_new_neighbor('cdp', block, c['ln'], neighbor_id=c['name'], neighbor_ip=c.get('Address', ''),
                                           local_interface=c.get('Local Interface', ''),
                                           remote_interface=c.get('Port', ''), remote_name=c['name'],
                                           remote_platform=c.get('Device Type', ''), established=True))
    return len(recs)


# --- OSPF: proceso y LSDB ------------------------------------------------------

def _is_ospf_process_cmd(tokens, cmd):
    toks = [t.lower() for t in tokens]
    if toks[:3] == ['show', 'ip', 'ospf'] and (len(toks) == 3 or (len(toks) == 4 and toks[3].isdigit())):
        return True
    return toks[:2] == ['show', 'ospf'] and (len(toks) == 2 or (len(toks) == 3 and toks[2].isdigit()))


@_p2(('cisco', 'edgeos', 'hios'), _is_ospf_process_cmd)
def parse_ospf_process(block, dev, ctx):
    """show ip ospf / show ospf: router-id del proceso."""
    n = 0
    for ln, t in block.lines:
        m = re.search(r'Routing Process "?(?:ospf )?([^"\s]+)"? with ID (\d+\.\d+\.\d+\.\d+)', t) or \
            re.search(r'OSPF Routing Process, Router ID:\s*(\d+\.\d+\.\d+\.\d+)', t) or \
            re.search(r'^\s*Router ID[ .:]+(\d+\.\d+\.\d+\.\d+)', t)
        if m:
            rid = m.groups()[-1]
            if not any(e['value'] == rid for e in dev.cfg['ospf_router_id']):
                dev.cfg['ospf_router_id'].append({'value': rid, 'ref': block.ref(ln)})
            n += 1
    return n


def _is_lsdb_cmd(tokens, cmd):
    toks = [t.lower() for t in tokens]
    if toks[:2] == ['show', 'ip']:
        toks = toks[2:]
    elif toks[:1] == ['show']:
        toks = toks[1:]
    else:
        return False
    if not toks or toks[0] != 'ospf':
        return False
    toks = toks[1:]
    if toks and toks[0].isdigit():
        toks = toks[1:]
    if toks[:1] == ['vrf'] and len(toks) > 1:
        toks = toks[2:]
    return len(toks) >= 2 and toks[0] == 'database' and toks[1] in ('router', 'external')


@_p2(('cisco', 'edgeos', 'hios'), _is_lsdb_cmd)
def parse_ospf_lsdb(block, dev, ctx):
    """show [ip] ospf database router|external: LSA de router (enlaces) y LSA externas (IOS, ASA, EdgeOS)."""
    area = ''
    kind = None
    lsa = None
    link = None
    ext = None
    n = 0

    def flush_ext():
        if ext and ext.get('prefix'):
            dev.lsdb_external.append(ext)
            return 1
        return 0

    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.search(r'Router Link States \(Area ([^)]+)\)', s)
        if m:
            n += flush_ext()
            ext = None
            area, kind = m.group(1).strip(), 'router'
            continue
        if re.search(r'(?:Type-5 )?AS External Link States', s):
            n += flush_ext()
            ext = None
            kind = 'external'
            continue
        if s.startswith('LS age:'):
            n += flush_ext()
            lsa = {'area': area, 'lsa_id': '', 'adv_router': '', 'ref': block.ref(ln)}
            ext = {'prefix': '', 'prefix_len': '', 'adv_router': '', 'metric_type': '', 'metric': '',
                   'forward_address': '', 'tag': '', 'ref': block.ref(ln)} if kind == 'external' else None
            link = None
            continue
        if lsa is None:
            continue
        # Banderas del LSA de router (v1.2.0): ABR/ASBR para la tabla ospf_routers
        if kind == 'router' and (re.match(r'^Flags:.*\b(ABR|ASBR)\b', s) or
                                 s in ('Area Border Router', 'AS Boundary Router')):
            fl = lsa.setdefault('flags', set())
            if 'ABR' in s or 'Area Border' in s:
                fl.add('ABR')
            if 'ASBR' in s or 'AS Boundary' in s:
                fl.add('ASBR')
            continue
        m = re.match(r'^Link State ID:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            lsa['lsa_id'] = m.group(1)
            if lsa.get('flags'):
                dev.facts.setdefault('ospf_flags', {}).setdefault(m.group(1), set()).update(lsa['flags'])
            if ext is not None:
                ext['prefix'] = m.group(1)
            continue
        m = re.match(r'^Advertising Router:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            lsa['adv_router'] = m.group(1)
            if ext is not None:
                ext['adv_router'] = m.group(1)
            continue
        if kind == 'router':
            m = re.match(r'^Link connected to:\s*(.+)$', s)
            if m:
                lt = m.group(1).lower()
                ltype = 'transit' if 'transit' in lt else 'stub' if 'stub' in lt else \
                    'point-to-point' if 'point-to-point' in lt or 'another router' in lt else \
                    'virtual' if 'virtual' in lt else lt
                link = {'area': lsa['area'], 'lsa_id': lsa['lsa_id'], 'adv_router': lsa['adv_router'],
                        'link_type': ltype, 'link_id': '', 'link_data': '', 'metric': '', 'ref': block.ref(ln)}
                continue
            if link is None:
                continue
            m = re.match(r'^\(Link ID\)[^:]*:\s*(\S+)', s)
            if m:
                link['link_id'] = m.group(1)
                continue
            m = re.match(r'^\(Link Data\)[^:]*:\s*(\S+)', s)
            if m:
                link['link_data'] = m.group(1)
                continue
            m = re.match(r'^TOS 0 Metrics?:\s*(\d+)', s)
            if m:
                link['metric'] = int(m.group(1))
                dev.lsdb_router.append(link)
                link = None
                n += 1
        elif kind == 'external' and ext is not None:
            m = re.match(r'^Network Mask:\s*/?(\S+)', s)
            if m:
                v = m.group(1)
                ext['prefix_len'] = int(v) if v.isdigit() else mask_to_len(v)
                continue
            m = re.match(r'^Metric Type:\s*(\d+)', s)
            if m:
                ext['metric_type'] = 'E%s' % m.group(1)
                continue
            m = re.match(r'^Metric:\s*(\d+)', s)
            if m:
                ext['metric'] = int(m.group(1))
                continue
            m = re.match(r'^Forward Address:\s*(\S+)', s)
            if m:
                ext['forward_address'] = m.group(1)
                continue
            m = re.match(r'^External Route Tag:\s*(\S+)', s)
            if m:
                ext['tag'] = m.group(1)
    n += flush_ext()
    return n


@_p2(('cisco',), ['show:2 ip:2 protocols:4 <REST>'])
def parse_ip_protocols(block, dev, ctx):
    """show ip protocols (IOS): router-id de OSPF."""
    proto = ''
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*Routing Protocol is "(\S+)', t)
        if m:
            proto = m.group(1).lower()
            continue
        m = re.search(r'Router ID (\d+\.\d+\.\d+\.\d+)', t)
        if m and proto == 'ospf':
            if not any(e['value'] == m.group(1) for e in dev.cfg['ospf_router_id']):
                dev.cfg['ospf_router_id'].append({'value': m.group(1), 'ref': block.ref(ln)})
            n += 1
    return n


# --- BGP: resumen de EdgeOS/NX-OS y detalle de vecinos ---------------------------

register(('edgeos',), ['show:2 ip:2 bgp:2 summary:2'], validated=False)(parse_bgp_summary)
register(('cisco',), ['show:2 ip:2 bgp:2 summary:2 vrf <ARG>', 'show:2 ip:2 bgp:2 vpnv4:5 all summary:2',
                      'show:2 bgp:2 ipv4 unicast:3 summary:2 vrf <ARG>'], validated=False)(parse_bgp_summary)


@_p2(('cisco', 'edgeos'), ['show:2 ip:2 bgp:2 neighbors:3', 'show:2 bgp:2 neighbors:3',
                           'show:2 bgp:2 ipv4 unicast:3 neighbors:3', 'show:2 ip:2 bgp:2 neighbors:3 <ARG>',
                           'show:2 bgp:2 neighbors:3 <ARG>'])
def parse_bgp_neighbors_detail(block, dev, ctx):
    """show [ip] bgp neighbors [<ip>] (IOS, ASA/FTD, EdgeOS): estado, AS y router-id de cada vecino."""
    ctoks = [x.lower() for x in command_tokens(block.family, block.cmd)]
    idx = next((i for i, x in enumerate(ctoks) if 'neighbors'.startswith(x) and len(x) >= 3), len(ctoks) - 1)
    rest = ctoks[idx + 1:]
    if rest and not (len(rest) == 1 and IPV4_FULL_RE.match(rest[0])):
        return 0  # 'neighbors X advertised-routes' y similares no son el detalle del vecino
    cur = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^BGP neighbor is (\S+?),(?:.*?)\s+remote AS (\d+)(?:,\s*local AS (\d+))?', s)
        if m and not t[:1].isspace():
            cur = _new_neighbor('bgp', block, ln, neighbor_ip=m.group(1), remote_as=m.group(2), established=False)
            dev.neighbors.append(cur)
            n += 1
            continue
        if cur is None:
            continue
        m = re.search(r'remote router ID (\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['neighbor_id'] = m.group(1)
            continue
        m = re.match(r'^BGP state = (\w+)(?:,\s*up for (\S+))?', s)
        if m:
            cur['state'] = m.group(1)
            cur['uptime'] = m.group(2) or ''
            cur['established'] = m.group(1).lower() == 'established'
            continue
        m = re.match(r'^Connections established (\d+); dropped (\d+)', s)
        if m:
            cur['drops'] = int(m.group(2))
            cur['connections'] = int(m.group(1))
            continue
        m = re.match(r'^Last [Rr]eset:?\s*(.+)$', s)
        if m and not cur.get('last_reset'):
            cur['last_reset'] = m.group(1).strip()
            continue
        m = re.match(r'^Notification Error Message:\s*\(?(.+?)\)?\s*$', s)
        if m and not cur.get('notification'):
            cur['notification'] = m.group(1).strip().rstrip('.')
            continue
        m = re.match(r'^(\d+) accepted prefixes', s) or re.match(r'^Prefixes Current:\s+\d+\s+(\d+)', s)
        if m and cur['prefixes_received'] == '':
            cur['prefixes_received'] = int(m.group(1))
    return n


# --- VPN: pares y estado (nunca llaves) ------------------------------------------

def _vpn(dev, block, ln, peer, kind, state, local='', iface='', remote='', uptime=''):
    dev.vpn.append({'peer': peer, 'local_address': local, 'kind': kind, 'state': state, 'interface': iface,
                    'remote_networks': remote, 'uptime': uptime, 'ref': block.ref(ln)})


@_p2(('cisco',), ['show:2 vpn-sessiondb:3 l2l <REST>', 'show:2 vpn-sessiondb:3 detail:3 l2l <REST>'])
def parse_vpn_sessiondb_l2l(block, dev, ctx):
    """show vpn-sessiondb [detail] l2l (ASA/FTD): túneles LAN-to-LAN conectados."""
    n = 0
    cur = None
    for ln, t in block.lines:
        m = re.match(r'^Connection\s*:\s*(\S+)', t.strip())
        if m:
            cur = {'peer': m.group(1), 'ln': ln, 'proto': '', 'dur': ''}
            n += 1
            _vpn(dev, block, ln, m.group(1), 'l2l', 'conectado')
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


@_p2(('cisco',), ['show:2 crypto:3 ikev2 sa <REST>'])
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


@_p2(('cisco',), ['show:2 crypto:3 isakmp:3 sa:2 <REST>', 'show:2 crypto:3 ikev1 sa <REST>'])
def parse_crypto_isakmp_sa(block, dev, ctx):
    """show crypto isakmp sa (IOS tabla; ASA 'IKE Peer:')."""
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
        m = re.search(r'State\s*:\s*(\S+)', s)
        if m and asa is not None:
            asa['state'] = m.group(1)
            continue
        m = re.match(r'^(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+\d+\s+(\S+)', s)
        if m:
            _vpn(dev, block, ln, m.group(1), 'ikev1', '%s %s' % (m.group(3), m.group(4)), local=m.group(2))
            n += 1
    return n


@_p2(('cisco',), ['show:2 crypto:3 session:3 brief:2 <REST>', 'show:2 crypto:3 session:3'])
def parse_crypto_session(block, dev, ctx):
    """show crypto session brief (IOS): par, interfaz, tiempo y estado."""
    n = 0
    for ln, t in block.lines:
        toks = t.split()
        if len(toks) >= 3 and IPV4_FULL_RE.match(toks[0]) and re.match(r'^(UA|UIA|UN|UP\S*|DN|DA|ANS|ACTIVE|DOWN)', toks[-1]):
            _vpn(dev, block, ln, toks[0], 'crypto session', toks[-1], iface=toks[1],
                 uptime=toks[-2] if len(toks) >= 4 else '')
            n += 1
    return n


@_p2(('cisco',), ['show:2 crypto:3 ipsec:3 sa:2 <REST>'])
def parse_crypto_ipsec_sa(block, dev, ctx):
    """show crypto ipsec sa [| include ...] (IOS, ASA/FTD): par, interfaz y redes remotas protegidas."""
    iface = ''
    remote = ''
    local = ''
    n = 0
    for ln, t in block.lines:
        s = t.strip()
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
            _vpn(dev, block, ln, m.group(1), 'ipsec sa', 'instalada', local=local, iface=iface, remote=remote)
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
            _vpn(dev, block, ln, '', m.group(2).lower(), 'configurado', iface=m.group(1))
            cur = dev.vpn[-1]
            n += 1
            continue
        m = re.match(r'^\s+remote:\s*(\S+)', t)
        if m and cur is not None and not cur['peer']:
            cur['peer'] = m.group(1)
    return n


@_p2(('edgeos',), ['show:2 vpn:2 ipsec:3 sa:2 <REST>'])
def parse_edgeos_ipsec_sa(block, dev, ctx):
    """show vpn ipsec sa (EdgeOS): formato strongSwan (2.x) o tabla clásica 'Peer ID / IP' (1.x)."""
    if any(re.match(r'^\S+?:\s+#\d+,', t) for _, t in block.lines):
        return _swanctl_sas(block, dev)
    n = 0
    peer = None
    for ln, t in block.lines:
        m = re.match(r'^(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s*$', t.strip())
        if m:
            _vpn(dev, block, ln, m.group(1), 'ipsec', '', local=m.group(2))
            peer = dev.vpn[-1]
            n += 1
            continue
        m = re.match(r'^\s*(\S+)\s+(up|down)\s+\S+', t)
        if m and peer is not None:
            peer['state'] = (peer['state'] + ';' if peer['state'] else '') + 'túnel %s %s' % (m.group(1), m.group(2))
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
            rec['state'] = 'sin handshake' if not ts else 'último handshake %s UTC' % \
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
    return n


# --- NTP ------------------------------------------------------------------------

def _ntp(dev, block, ln, server, ref_, stratum, reach, status, synced):
    dev.ntp_assoc.append({'server': server, 'reference': ref_, 'stratum': stratum, 'reach': reach,
                          'status': status, 'synced': synced, 'ref': block.ref(ln)})


@_p2(('cisco', 'edgeos'), ['show:2 ntp:2 associations:2 <REST>', 'show:2 ntp:2 peer-status:6', 'show:2 ntp:2',
                           'show:2 ntp:2 peers:4'])
def parse_ntp(block, dev, ctx):
    """show ntp associations (IOS/ASA), show ntp peer-status (NX-OS), show ntp (EdgeOS ntpq -p; ISE)."""
    dev.flags.add('ntp_assoc')
    n = 0
    ise_sync = ''
    in_ise = False
    for ln, t in block.lines:
        s = t.rstrip()
        m = re.search(r'synchroni[sz]ed to (?:NTP server|local)\s*\(?(\d+\.\d+\.\d+\.\d+)?', s)
        if m:
            ise_sync = m.group(1) or ''
            continue
        if s.strip().startswith('Configured NTP Servers'):
            in_ise = True
            continue
        if in_ise:
            mi = re.match(r'^\s+(\d+\.\d+\.\d+\.\d+|[\w.-]+\.\w+)\s*$', s)
            if mi:
                _ntp(dev, block, ln, mi.group(1), '', '', '', '', None)
                n += 1
                continue
            if s.strip():
                in_ise = False
        m = re.match(r'^\s*([*#+\-x~o.=! ]{0,3})\s*(\d+\.\d+\.\d+\.\d+|[A-Za-z][\w.-]*\.[A-Za-z][\w.-]*)\s+(\S+)\s+(\d+)\s+'
                     r'(?:[a-z]\s+)?(\S+)\s+(\d+)\s+(\d+)', s)
        if m and m.group(3) not in ('refid', 'ref'):
            mark = m.group(1).strip()
            # ntpq/IOS: when poll reach | NX-OS: local st poll reach
            nx = IPV4_FULL_RE.match(m.group(3)) is not None and m.group(3) in ('0.0.0.0',) or 'peer-status' in block.cmd
            reach = m.group(7) if not nx else m.group(6)
            _ntp(dev, block, ln, m.group(2), '' if nx else m.group(3), m.group(4), reach, mark,
                 '*' in mark)
            n += 1
    if ise_sync:
        for r in dev.ntp_assoc:
            if r['server'] == ise_sync and r['synced'] is None:
                r['synced'] = True
    for r in dev.ntp_assoc:
        if r['synced'] is None:
            r['synced'] = False
    return n


@_p2(('routeros',), ['system ntp client print <REST>'])
def parse_ros_ntp(block, dev, ctx):
    """/system ntp client print (RouterOS): servidores configurados y estado."""
    d = _ros_kv(block)
    dev.flags.add('ntp_assoc')
    servers = []
    for k in ('primary-ntp', 'secondary-ntp', 'servers', 'server-dns-names'):
        if k in d and d[k][0] and d[k][0] != '0.0.0.0':
            servers.extend((x, d[k][1]) for x in d[k][0].split(','))
    status = d.get('status', ('', 0))[0]
    enabled = d.get('enabled', ('yes', 0))[0]
    for srv, ln in servers:
        _ntp(dev, block, ln, srv.strip(), '', '', '', status or ('habilitado' if enabled == 'yes' else 'deshabilitado'),
             'synchronized' in status)
    for srv, ln in servers:
        if enabled == 'yes':
            dev.cfg['ntp_servers'].append({'value': 'ntp client %s' % srv.strip(), 'ref': block.ref(ln)})
    return len(servers)


@_p2(('hios',), ['show:2 time:2'])
def parse_aireos_time(block, dev, ctx):
    """show time (AireOS): tabla de servidores NTP y su estado."""
    dev.flags.add('ntp_assoc')
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\d+)\s+(\d+)\s+(\d+\.\d+\.\d+\.\d+|\S+\.\S+)\s+(.+?)\s{2,}', t)
        if m:
            st = m.group(4).strip()
            _ntp(dev, block, ln, m.group(3), '', '', '', st, 'sync' in st.lower())
            n += 1
    return n


# --- Identidad, inventario y alta disponibilidad --------------------------------

@_p2(('cisco',), ['show:2 hostname:4'])
def parse_show_hostname(block, dev, ctx):
    """show hostname (NX-OS)."""
    for ln, t in block.lines:
        if t.strip():
            ctx.set_hostname(t.strip(), 'show hostname')
            dev.set_fact('config_hostname', t.strip())
            return 1
    return 0


@_p2(('cisco',), ['show:2 module:3'])
def parse_show_module(block, dev, ctx):
    """show module (NX-OS): módulos y series como componentes de inventario."""
    mods = collections.OrderedDict()
    for ln, t in block.lines:
        m = re.match(r'^\s*(\d+)\s+(\d+)\s+(.+?)\s{2,}(\S+)\s+(active|ok|standby|ha-standby|powered-dn|testing|'
                     r'\S+)\s*\*?\s*$', t)
        if m and not re.match(r'^\s*\d+\s+\d+\.\d+', t):
            mods[m.group(1)] = {'name': 'module %s' % m.group(1), 'descr': m.group(3).strip(), 'pid': m.group(4),
                                'vid': '', 'sn': '', 'ref': block.ref(ln)}
            continue
        m = re.match(r'^\s*(\d+)\s+\S+\s+to\s+\S+\s+(\S+)\s*$', t)
        if m and m.group(1) in mods:
            mods[m.group(1)]['sn'] = m.group(2)
    dev.inventory.extend(mods.values())
    return len(mods)


@_p2(('cisco',), ['show:2 switch:2', 'show:2 switch:2 detail:2', 'show:2 chassis:3', 'show:2 chassis:3 detail:3'])
def parse_show_switch(block, dev, ctx):
    """show switch [detail] (stack IOS-XE) / show chassis (WLC 9800): rol y estado por miembro."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\*)?\s*(\d+)\s+(Active|Standby|Member|Master|Provisioned|Removed)\s+([0-9a-f]{4}\.[0-9a-f]{4}\.'
                     r'[0-9a-f]{4})\s+(\d+)\s+(\S+)\s+(\S+)', t, re.I)
        if not m:
            continue
        unit = 'switch %s' % m.group(2)
        found = [u for u in dev.units if u['unit'] == unit]
        if found:
            found[0]['ha_role'], found[0]['ha_state'] = m.group(3), m.group(7)
        else:
            dev.units.append({'unit': unit, 'model': '', 'serial': '', 'ha_role': m.group(3), 'ha_state': m.group(7),
                              'source': 'show switch', 'ref': block.ref(ln)})
        n += 1
    if n > 1:
        dev.set_fact('ha_mode', 'stack (%d)' % n)
    return n


@_p2(('cisco',), ['show:2 redundancy:3 <REST>'])
def parse_show_redundancy(block, dev, ctx):
    """show redundancy (IOS-XE / WLC 9800): estado del procesador activo y del par."""
    side = None
    n = 0
    states = {}
    for ln, t in block.lines:
        s = t.strip()
        if s.startswith('Current Processor Information'):
            side = 'actual'
        elif s.startswith('Peer Processor Information'):
            side = 'par'
        m = re.match(r'^Redundancy Mode \(Operational\)\s*=\s*(.+)$', s)
        if m:
            dev.set_fact('ha_mode', 'redundancia %s' % m.group(1).strip())
        m = re.match(r'^Current Software state\s*=\s*(.+)$', s)
        if m and side:
            states[side] = (m.group(1).strip(), ln)
    for side, (st, ln) in states.items():
        dev.units.append({'unit': 'procesador %s' % side, 'model': '', 'serial': '', 'ha_role': side,
                          'ha_state': st, 'source': 'show redundancy', 'ref': block.ref(ln)})
        n += 1
    return n


@_p2(('hios',), ['show:2 redundancy:3 summary:2'])
def parse_aireos_redundancy(block, dev, ctx):
    """show redundancy summary (AireOS)."""
    d = _kv_dict(block, sep=r'\s*=\s*')
    n = 0
    if 'redundancy mode' in d:
        dev.set_fact('ha_mode', d['redundancy mode'][0])
    for key, unit in (('local state', 'unidad local'), ('peer state', 'unidad par')):
        if key in d:
            dev.units.append({'unit': unit, 'model': '', 'serial': '', 'ha_role': d.get('unit', ('', 0))[0]
                              if key == 'local state' else '', 'ha_state': d[key][0], 'source': 'show redundancy',
                              'ref': block.ref(d[key][1])})
            n += 1
    return n


@_p2(('hios',), ['show:2 sysinfo:3'])
def parse_aireos_sysinfo(block, dev, ctx):
    """show sysinfo (AireOS): producto, versión, nombre e IP."""
    d = _hios_kv(block)
    if 'product name' in d and 'Controller' in d['product name'][0]:
        ctx.platform('cisco_aireos')
    if 'product version' in d:
        dev.set_fact('sw_version', d['product version'][0])
    if 'system name' in d:
        ctx.set_hostname(d['system name'][0], 'show sysinfo')
        dev.set_fact('config_hostname', d['system name'][0])
    if 'ip address' in d and is_ipv4(d['ip address'][0]):
        dev.set_fact('management_ip', d['ip address'][0])
    if 'system up time' in d:
        dev.set_fact('uptime', d['system up time'][0])
    return len(d)


register(('hios',), ['show:2 inventory:3 <REST>'], validated=False)(parse_inventory)
register(('hios',), ['show:2 cdp:2 neighbors:3 detail:3'], validated=False)(parse_cdp_detail)


@_p2(('hios',), ['show:2 interface:3 summary:2'])
def parse_aireos_interfaces(block, dev, ctx):
    """show interface summary (AireOS): nombre, puerto, VLAN e IP."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^(\S+)\s+(\S+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)', t)
        if m and not t.startswith('Interface'):
            rec = dev.iface(m.group(1))
            rec['ipv4'] = m.group(4)
            rec['vlan'] = m.group(3)
            rec['nameif'] = m.group(1)
            rec['refs'].append(block.ref(ln))
            n += 1
    return n


@_p2(('cisco',), ['show:2 udi:2'])
def parse_ise_udi(block, dev, ctx):
    """show udi (ISE): modelo y serie del appliance."""
    d = _kv_dict(block)
    if 'spid' in d:
        dev.set_fact('model', d['spid'][0])
    if 'serial' in d:
        dev.set_fact('serial', d['serial'][0])
        dev.set_fact('serial_ref', block.ref(d['serial'][1]))
    return len(d)


@_p2(('cisco',), ['show:2 vrf:2 <REST>'])
def parse_vrf_other(block, dev, ctx):
    """show vrf (NX-OS 'VRF-Name VRF-ID State' / FTD 'Name VRF ID ... Interfaces')."""
    n = 0
    header = None
    for ln, t in block.lines:
        tt = t.expandtabs()
        if header is None:
            if re.search(r'VRF-Name\s+VRF-ID', tt) or re.search(r'Name\s+VRF ID', tt):
                header = 'nx' if 'VRF-Name' in tt else 'ftd'
            continue
        toks = tt.split()
        if len(toks) < 2:
            continue
        v = dev.vrfs.setdefault(toks[0], {'rd': '', 'interfaces': [], 'ref': block.ref(ln)})
        if header == 'ftd' and len(toks) > 2:
            for i in toks[2:]:
                if re.search(r'\d', i) and i not in v['interfaces']:
                    v['interfaces'].append(i)
        n += 1
    return n


# --- NX-OS: ip interface brief vrf all y show ip route ----------------------------

@_p2(('cisco',), ['show:2 ip:2 interface:3 brief:2 vrf all'])
def parse_nxos_ip_brief(block, dev, ctx):
    """show ip interface brief vrf all (NX-OS)."""
    vrf = ''
    n = 0
    for ln, t in block.lines:
        m = re.search(r'IP Interface Status for VRF "([^"]+)"', t)
        if m:
            vrf = m.group(1)
            continue
        m = re.match(r'^(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+protocol-(\w+)/link-(\w+)/admin-(\w+)', t.strip())
        if not m:
            continue
        rec = dev.iface(m.group(1))
        rec['ipv4'] = rec['ipv4'] or m.group(2)
        rec['oper'] = m.group(3)
        rec['admin'] = m.group(5)
        if vrf and vrf != 'default':
            rec['vrf'] = rec['vrf'] or vrf
        rec['refs'].append(block.ref(ln))
        n += 1
    return n


def parse_nxos_routes(block, dev, ctx):
    """show ip route [vrf X|all] (NX-OS, formato 'ubest/mbest' con '*via')."""
    table = _cmd_vrf(block) or 'global'
    cur = None
    idx = 0
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^IP Route Table for VRF "([^"]+)"', s)
        if m:
            table = 'global' if m.group(1) == 'default' else m.group(1)
            continue
        m = re.match(r'^(\d+\.\d+\.\d+\.\d+/\d+), ubest/mbest:', s)
        if m:
            cur = make_net(m.group(1))
            idx = 0
            continue
        m = re.match(r'^\*?via\s+([^,]+),\s*(?:([A-Za-z][^,\[]*),\s*)?\[(\d+)/(\d+)\],\s*([^,]+),\s*([\w-]+)', s)
        if m and cur is not None:
            nh = m.group(1).strip()
            proto = m.group(6).split('-')[0].lower()
            proto = {'direct': 'connected', 'am': 'local', 'hsrp': 'hsrp'}.get(proto, proto)
            dev.routes.append(RouteRec(**{'table': table, 'code': m.group(6), 'protocol': proto,
                                          'prefix': str(cur.network_address), 'prefix_len': cur.prefixlen,
                                          'next_hop': nh if is_ipv4(nh) else '',
                                          'interface': (m.group(2) or '').strip() or ('' if is_ipv4(nh) else nh),
                                          'ad': m.group(3), 'metric': m.group(4), 'age': m.group(5).strip(),
                                          'selected': s.startswith('*'), 'ecmp_index': idx, 'ref': block.ref(ln)}))
            idx += 1
            n += 1
    return n


register(('cisco',), ['show:2 ip:2 route:2 vrf all'], validated=False)(parse_cisco_routes)
register(('cisco',), ['show:2 ip:2 ospf:2 neighbors:2 <REST>', 'show:2 ospf:2 vrf <ARG> neighbor:2'],
         validated=False)(parse_ospf_neighbors)


@_p2(('clish',), ['show:2 network-static-routes:9'])
def parse_ftd_static_routes(block, dev, ctx):
    """show network-static-routes (FTD CLISH): rutas estáticas de la interfaz de gestión."""
    cur = {}
    n = 0

    def flush(ln):
        if cur.get('network') and cur.get('netmask'):
            net = make_net(cur['network'], cur['netmask'])
            if net is not None:
                dev.routes.append(RouteRec(**{'table': 'management', 'code': 'S', 'protocol': 'static',
                                              'prefix': str(net.network_address), 'prefix_len': net.prefixlen,
                                              'next_hop': cur.get('gateway', ''), 'interface': cur.get('interface', ''),
                                              'ad': '', 'metric': '', 'age': '', 'selected': True, 'ecmp_index': 0,
                                              'ref': block.ref(cur.get('ln', ln))}))
                return 1
        return 0

    for ln, t in block.lines:
        m = KV_COLON_RE.match(t)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), m.group(2).strip()
        if k == 'interface' and cur:
            n += flush(ln)
            cur.clear()
        cur.setdefault('ln', ln)
        cur[k] = v
    n += flush(0)
    return n


# --- Tiempos de actividad y rutas genéricas ------------------------------------

@_p2(('edgeos', 'pfsense'), ['show:2 system:3 uptime:3', 'uptime'])
def parse_unix_uptime(block, dev, ctx):
    """uptime / show system uptime (formato Unix)."""
    for ln, t in block.lines:
        m = re.search(r'\bup\s+(.+?),\s+\d+\s+users?', t)
        if m:
            dev.set_fact('uptime', norm_space(m.group(1)))
            return 1
    return 0


def _generic_route_rows(block, dev, table='global'):
    """Rutas en tablas simples: 'red máscara|/len siguiente_salto interfaz' (ISE, HiOS)."""
    n = 0
    for ln, t in block.lines:
        toks = t.split()
        if not toks:
            continue
        net = None
        rest = []
        if toks[0] == 'default':
            net, rest = make_net('0.0.0.0/0'), toks[1:]
        elif re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', toks[0]):
            net, rest = make_net(toks[0]), toks[1:]
        elif len(toks) > 1 and is_ipv4(toks[0]) and is_contiguous_mask(toks[1]) and is_ipv4(toks[1]):
            net, rest = make_net(toks[0], toks[1]), toks[2:]
        if net is None:
            continue
        nh = next((x for x in rest if is_ipv4(x) and not is_contiguous_mask(x)), '')
        if nh == '0.0.0.0':
            nh = ''
        iface = next((x for x in rest if not is_ipv4(x) and re.search(r'\d', x) and not x.isdigit()), '')
        proto = next((x.lower() for x in rest if x.lower() in ('local', 'static', 'ospf', 'connected', 'rip', 'bgp',
                                                               'direct', 'netmgmt')), '')
        dev.routes.append(RouteRec(**{'table': table, 'code': proto, 'protocol': proto or ('connected' if not nh else ''),
                                      'prefix': str(net.network_address), 'prefix_len': net.prefixlen, 'next_hop': nh,
                                      'interface': iface, 'ad': '', 'metric': '', 'age': '', 'selected': True,
                                      'ecmp_index': 0, 'ref': block.ref(ln)}))
        n += 1
    return n


@_p2(('hios',), ['show:2 ip:2 route:2 <REST>'])
def parse_hios_routes(block, dev, ctx):
    """show ip route (HiOS): tabla de red, máscara, siguiente salto e interfaz."""
    return _generic_route_rows(block, dev)


# --- RouterOS ------------------------------------------------------------------

@_p2(('routeros',), ['interface print <REST>'])
def parse_ros_interfaces(block, dev, ctx):
    """/interface print (RouterOS): nombre, tipo y banderas R (running) / X (deshabilitada)."""
    n = 0
    table = _ros_table(block)
    if table is None:
        table = [dict(r, NAME=r.get('name', ''), _extra={}) for r in _ros_records(block)]
    for r in table:
        name = (r.get('NAME') or '').split()
        if not name:
            continue
        rec = dev.iface(name[0])
        flags = r['_flags']
        rec['admin'] = 'disabled' if 'X' in flags else 'up'
        rec['oper'] = 'up' if 'R' in flags else ('down' if 'X' not in flags else '')
        rec['refs'].append(block.ref(r['_ln']))
        n += 1
    return n


@_p2(('routeros',), ['interface vlan print <REST>'])
def parse_ros_vlans(block, dev, ctx):
    """/interface vlan print (RouterOS): VLAN e interfaz padre."""
    n = 0
    table = _ros_table(block)
    if table is None:
        table = [dict(r, NAME=r.get('name', ''), **{'VLAN-ID': r.get('vlan-id', ''), 'INTERFACE': r.get('interface', '')})
                 for r in _ros_records(block)]
    for r in table:
        name = (r.get('NAME') or '').split()
        vid = (r.get('VLAN-ID') or '').split()
        if not name or not vid or not vid[0].isdigit():
            continue
        parent = (r.get('INTERFACE') or '').split()
        dev.vlans.append({'vlan': vid[0], 'name': name[0], 'status': 'deshabilitada' if 'X' in r['_flags']
                          else 'activa', 'ports': parent[:1], 'ref': block.ref(r['_ln'])})
        dev.iface(name[0])['vlan'] = vid[0]
        n += 1
    return n


@_p2(('routeros',), ['ip neighbor print <REST>'])
def parse_ros_neighbors(block, dev, ctx):
    """/ip neighbor print (RouterOS): vecinos de descubrimiento (MNDP/CDP/LLDP)."""
    n = 0
    recs = _ros_records(block)
    if any('identity' in r for r in recs):
        for r in recs:
            dev.neighbors.append(_new_neighbor('mndp', block, r['_ln'], neighbor_id=r.get('identity', ''),
                                               neighbor_ip=r.get('address', ''), local_interface=r.get('interface', ''),
                                               remote_interface=r.get('interface-name', ''),
                                               remote_name=r.get('identity', ''),
                                               remote_platform=(r.get('platform', '') + ' ' + r.get('board', '')).strip(),
                                               established=True))
            n += 1
        return n
    table = _ros_table(block)
    if table is not None and any('IDENTITY' in r for r in table):
        for r in table:
            ident = (r.get('IDENTITY') or '').split()
            if not ident:
                continue
            dev.neighbors.append(_new_neighbor('mndp', block, r['_ln'], neighbor_id=ident[0],
                                               neighbor_ip=(r.get('ADDRESS') or '').split()[0] if r.get('ADDRESS')
                                               else '', local_interface=(r.get('INTERFACE') or '').strip(),
                                               remote_name=ident[0], remote_platform=(r.get('BOARD') or
                                                                                     r.get('PLATFORM') or '').strip(),
                                               established=True))
            n += 1
        return n
    for ln, t in block.lines:
        m = re.match(r'^\s*\d+\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f:]{17})\s+(\S+)(?:\s+(\S+))?(?:\s+(\S+))?', t)
        if m:
            dev.neighbors.append(_new_neighbor('mndp', block, ln, neighbor_id=m.group(4), neighbor_ip=m.group(2),
                                               local_interface=m.group(1), remote_name=m.group(4),
                                               remote_platform=m.group(6) or '', established=True))
            n += 1
    return n


@_p2(('routeros',), ['routing bgp instance print <REST>'])
def parse_ros_bgp_instance(block, dev, ctx):
    n = 0
    for rec in _ros_records(block):
        if rec.get('as'):
            dev.set_fact('bgp_local_as', rec['as'])
        if rec.get('router-id') and rec['router-id'] != '0.0.0.0':
            dev.set_fact('bgp_router_id', rec['router-id'])
        n += 1
    return n


@_p2(('routeros',), ['routing bgp peer print <REST>', 'routing bgp session print <REST>'])
def parse_ros_bgp_peers(block, dev, ctx):
    """/routing bgp peer print [status] (6.x) / /routing/bgp/session/print (7.x), en tabla o clave=valor."""
    n = 0
    for rec in _ros_rows(block):
        ip = rec.get('remote-address') or rec.get('remote.address', '')
        if not ip:
            continue
        state = rec.get('state', '')
        established = state == 'established' or 'E' in rec['_flags']
        if not state:
            state = 'established' if established else ''
        dev.neighbors.append(_new_neighbor('bgp', block, rec['_ln'], neighbor_ip=ip.split('/')[0],
                                           neighbor_id=rec.get('remote-id') or rec.get('remote.id', ''),
                                           remote_as=rec.get('remote-as') or rec.get('remote.as', ''),
                                           state=state.capitalize() if state else '', uptime=rec.get('uptime', ''),
                                           prefixes_received=to_int(rec.get('prefix-count'), '') if
                                           rec.get('prefix-count') else '', established=established))
        n += 1
    return n


# --- Dell OS9 / OS10 ------------------------------------------------------------

def _dell_kv_identity(block, dev, ctx):
    """Datos de identidad en formato 'Clave : valor' (Dell OS9/OS10 show inventory, show version)."""
    d = _kv_dict(block)
    n = 0
    for k, field in (('system type', 'model'), ('product', 'model'), ('product name', 'model')):
        if k in d and d[k][0]:
            dev.set_fact('model', d[k][0].split()[0])
            n += 1
            break
    for k in ('product serial number', 'serial number', 'svc tag', 'service tag', 'chassis service tag'):
        if k in d and d[k][0]:
            dev.set_fact('serial', d[k][0].split()[0])
            dev.set_fact('serial_ref', block.ref(d[k][1]))
            n += 1
            break
    for k in ('os version', 'dell application software version', 'application software version',
              'software version'):
        if k in d and d[k][0]:
            dev.set_fact('sw_version', d[k][0].split()[0])
            n += 1
            break
    if 'up time' in d:
        dev.set_fact('uptime', d['up time'][0])
    return n


@_p2(('cisco',), ['show:2 running-configuration:9 <REST>'])
def parse_running_configuration(block, dev, ctx):
    """show running-configuration (Dell OS10, ISE): sintaxis tipo IOS sin terminador 'end' obligatorio."""
    n = parse_cisco_running_config(block, dev, ctx)
    if block.truncated and not block.has_filter():
        nonblank = [t for _, t in block.lines if t.strip()]
        if nonblank and nonblank[-1].strip() not in ('end',):
            block.truncated = False  # estas plataformas no siempre imprimen 'end'
            dev.flags.add('config_complete')
            if dev.config_blocks:
                dev.config_blocks[-1]['complete'] = True
    return n


@_p2(('hios',), ['show:2 port:2 all:2', 'show:2 port:2 <ARG>'])
def parse_hios_ports(block, dev, ctx):
    """show port all (HiOS): puerto, estado administrativo y enlace."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\d+/\d+)\s+(.*?)\b(enabled|disabled)\b.*?\b(up|down)\b', t, re.I)
        if not m:
            continue
        rec = dev.iface(m.group(1))
        rec['admin'] = 'up' if m.group(3).lower() == 'enabled' else 'down'
        rec['oper'] = m.group(4).lower()
        if m.group(2).strip() and not rec['description']:
            rec['description'] = m.group(2).strip()
        rec['refs'].append(block.ref(ln))
        n += 1
    return n


@_p2(('hios',), ['show:2 ip:2 interface:3 <REST>'])
def parse_hios_ip_interface(block, dev, ctx):
    """show ip interface (HiOS): interfaz de ruteo, IP y máscara."""
    n = 0
    for ln, t in block.lines:
        m = re.match(r'^\s*(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', t)
        if not m or not is_contiguous_mask(m.group(3)):
            continue
        rec = dev.iface(m.group(1))
        rec['ipv4'], rec['prefix_len'] = m.group(2), mask_to_len(m.group(3))
        rec['refs'].append(block.ref(ln))
        n += 1
    return n

# === FIN DE PARSERS DE PRIORIDAD 2 ===


# =============================================================================
# EVENTOS DE CONEXIÓN DEL FMC (CSV, sección 5.6)
# =============================================================================

# =============================================================================
# v1.2.0: PARSERS QUE FALTABAN (sección 3). validado=no: fixtures sintéticos y formato de documentación.
# =============================================================================

_FO_TIME_RE = re.compile(r'^(\d{1,2}:\d{2}:\d{2})\s+(?:(\S+)\s+)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4})\s*$')
_FO_STATES = ('Not Detected', 'Negotiation', 'Cold Standby', 'Sync Config', 'Sync File System', 'Bulk Sync',
              'Standby Ready', 'Just Active', 'Active Drain', 'Active Applying Config', 'Active Config Applied',
              'Active', 'Failed', 'Disabled', 'Standby Failed', 'App Sync', 'Sync Done')


def _split_fo_states(text):
    """'Standby Ready              Just Active                Motivo' -> (de, a, motivo)."""
    parts = [p for p in re.split(r'\s{2,}', text.strip()) if p]
    if len(parts) >= 3:
        return parts[0], parts[1], ' '.join(parts[2:])
    if len(parts) == 2:
        return parts[0], parts[1], ''
    return '', '', text.strip()


@_p2(('cisco',), 'show:2 failover:4 history:4')
def parse_failover_history(block, dev, ctx):
    """show failover history (ASA/FTD): hora, estado anterior, estado nuevo, motivo."""
    n = 0
    when = ''
    cur = None
    for ln, t in block.lines:
        s = t.strip()
        if not s or s.startswith('=') or s.startswith('From State'):
            continue
        m = _FO_TIME_RE.match(s)
        if m:
            mon = MONTHS.get(m.group(3).lower()[:3], 0)
            when = '%s-%02d-%02d %s%s' % (m.group(5), mon, int(m.group(4)), m.group(1),
                                          (' ' + m.group(2)) if m.group(2) else '')
            cur = None
            continue
        if t[:1].isspace() and cur is not None and len(t) - len(t.lstrip()) > 20:
            cur['reason'] = (cur['reason'] + ' ' + s).strip()  # continuación del motivo
            continue
        frm, to, why = _split_fo_states(s)
        if not frm or not to:
            continue
        cur = {'time': when, 'from_state': frm, 'to_state': to, 'reason': why, 'unit': '', 'ref': block.ref(ln)}
        dev.failover_events.append(cur)
        n += 1
    dev.flags.add('asa_signature')
    if dev.failover_events:
        last = dev.failover_events[-1]
        dev.facts['failover_history_state'] = {'state': 'Active' if last['to_state'].startswith(('Active', 'Just Active'))
                                               else last['to_state'], 'ref': last['ref']}
    return n


@_p2(('cisco',), 'show:2 route:2 summary:3')
def parse_route_summary(block, dev, ctx):
    """show route summary (ASA): redes y subredes por origen de ruta."""
    n = 0
    cols = None
    names = (('Networks', 'networks'), ('Subnets', 'subnets'), ('Replicates', 'replicates'),
             ('Overhead', 'overhead'), ('Memory', 'memory_bytes'))
    for ln, t in block.lines:
        if cols is None:
            if t.strip().startswith('Route Source'):
                cols = [(t.index(h), k) for h, k in names if h in t]
            continue
        toks = [(mm.start(), mm.group(0)) for mm in re.finditer(r'\S+', t)]
        if len(toks) < 2 or not re.match(r'^[a-z][\w-]*$', toks[0][1], re.I) or not toks[1][1].isdigit():
            continue
        rec = {'source': toks[0][1].lower(), 'networks': '', 'subnets': '', 'replicates': '', 'overhead': '',
               'memory_bytes': '', 'routes_csv': '', 'coincide': '', 'ref': block.ref(ln)}
        for c, v in toks[1:]:
            k = min(cols, key=lambda x: abs(x[0] - c))[1]
            rec[k] = to_int(v, v)
        dev.route_summary.append(rec)
        n += 1
    return n


@_p2(('cisco',), 'show:2 xlate:2 count:2')
def parse_xlate_count(block, dev, ctx):
    """show xlate count (ASA): traducciones actuales y máximo."""
    for ln, t in block.lines:
        m = re.search(r'(\d+)\s+in use,\s*(\d+)\s+most used', t)
        if m:
            dev.nat_stats.append({'in_use': int(m.group(1)), 'most_used': int(m.group(2)), 'ref': block.ref(ln)})
            dev.flags.add('asa_signature')
            return 1
    return 0


def _is_route_lookup_cmd(tokens, cmd):
    toks = [t.lower() for t in tokens]
    if toks[:3] not in (['show', 'ip', 'route'], ['sh', 'ip', 'route'], ['sho', 'ip', 'route']):
        return False
    rest = toks[3:]
    if rest[:1] == ['vrf'] and len(rest) >= 2:
        rest = rest[2:]
    return len(rest) >= 1 and bool(re.match(r'^\d+\.\d+\.\d+\.\d+(?:/\d+)?$', rest[0])) and \
        'longer-prefixes' not in rest


@_p2(('cisco', 'edgeos'), _is_route_lookup_cmd)
def parse_route_lookup(block, dev, ctx):
    """show ip route <ip>[/len] (IOS, EdgeOS): prefijo resultante, protocolo, AD, métrica, next-hop, interfaz."""
    toks = command_tokens(block.family, block.cmd)
    rest = toks[3:]
    vrf = ''
    if rest[:1] == ['vrf'] and len(rest) >= 2:
        vrf, rest = rest[1], rest[2:]
    query = rest[0] if rest else ''
    cur = None
    rows = []
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^Routing entry for (\d+\.\d+\.\d+\.\d+)/(\d+)', s)
        if m:
            cur = {'query': query, 'vrf': vrf, 'prefix': m.group(1), 'prefix_len': int(m.group(2)), 'protocol': '',
                   'ad': '', 'metric': '', 'next_hop': '', 'interface': '', 'result': 'encontrada',
                   'ref': block.ref(ln)}
            rows.append(cur)
            if block.family == 'cisco':
                dev.flags.add('ios_signature')
            continue
        if re.search(r'% (?:Network|Subnet) not in table|not in table', s):
            rows.append({'query': query, 'vrf': vrf, 'prefix': '', 'prefix_len': '', 'protocol': '', 'ad': '',
                         'metric': '', 'next_hop': '', 'interface': '', 'result': 'no en tabla', 'ref': block.ref(ln)})
            cur = None
            continue
        if cur is None:
            continue
        m = re.match(r'^Known via "([^"]+)", distance (\d+), metric (\d+)', s)
        if m:
            cur['protocol'], cur['ad'], cur['metric'] = m.group(1), int(m.group(2)), int(m.group(3))
            if block.family == 'cisco':
                dev.flags.add('ios_signature')
            continue
        m = re.match(r'^\*?\s*directly connected, via (\S+)', s)
        if m and not cur['interface']:
            cur['next_hop'], cur['interface'] = 'conectada', m.group(1)
            continue
        m = re.match(r'^\*?\s*(\d+\.\d+\.\d+\.\d+)\b', s)
        if m and not cur['next_hop']:
            cur['next_hop'] = m.group(1)
            mv = re.search(r'\bvia (\S+)\s*$', s)
            if mv:
                cur['interface'] = mv.group(1)
            continue
        m = re.search(r'\bvia (\S+)$', s)
        if m and cur['next_hop'] and not cur['interface']:
            cur['interface'] = m.group(1)
    dev.route_lookups.extend(rows)
    return len(rows)


def _num(tok):
    try:
        return float(tok) if '.' in tok else int(tok)
    except ValueError:
        return ''


@_p2(('cisco',), ['show:2 interfaces:3 transceiver:6', 'show:2 interfaces:3 transceiver:6 detail',
                  'show:2 interfaces:3 <ARG> transceiver:6'])
def parse_transceivers(block, dev, ctx):
    """show interfaces transceiver (IOS/IOS-XE): temperatura, voltaje, corriente, Tx/Rx dBm y alarmas."""
    n = 0
    started = False
    for ln, t in block.lines:
        s = t.strip()
        if re.match(r'^-{5,}', s):
            started = True
            continue
        if not started or not s:
            continue
        toks = s.split()
        if not re.match(r'^[A-Za-z]{2,}[\d/.:]+$', toks[0]):
            continue
        vals = []
        alarms = []
        names = ('temperature_c', 'voltage_v', 'current_ma', 'tx_dbm', 'rx_dbm')
        for tok in toks[1:]:
            if tok in ('++', '+', '-', '--') and vals:
                alarms.append('%s %s' % (names[len(vals) - 1] if len(vals) <= len(names) else '?', tok))
            else:
                vals.append(tok)
        rec = {'port': toks[0], 'alarms': '; '.join(alarms), 'ref': block.ref(ln)}
        for i, k in enumerate(names):
            rec[k] = _num(vals[i]) if i < len(vals) and vals[i] not in ('N/A', 'NA') else ''
        dev.transceivers.append(rec)
        n += 1
    return n


_ERR_COLS = {'align-err': 'align_err', 'fcs-err': 'fcs_err', 'xmit-err': 'xmit_err', 'rcv-err': 'rcv_err',
             'undersize': 'undersize', 'outdiscards': 'out_discards', 'single-col': 'single_col',
             'multi-col': 'multi_col', 'late-col': 'late_col', 'excess-col': 'excess_col',
             'carri-sen': 'carri_sen', 'runts': 'runts', 'giants': 'giants'}


@_p2(('cisco',), ['show:2 interfaces:3 counters:5 errors:3', 'show:2 interfaces:3 <ARG> counters:5 errors:3'])
def parse_interface_errors(block, dev, ctx):
    """show interfaces counters errors (IOS/IOS-XE): contadores de error por puerto (las dos tablas)."""
    cols = None
    by_port = collections.OrderedDict()
    for ln, t in block.lines:
        toks = t.split()
        if not toks:
            continue
        if toks[0] == 'Port' and len(toks) > 1:
            cols = [_ERR_COLS.get(x.lower(), re.sub(r'[^a-z0-9]+', '_', x.lower())) for x in toks[1:]]
            continue
        if cols is None or not re.match(r'^[A-Za-z]{2,}[\d/.:]+$', toks[0]):
            continue
        rec = by_port.get(toks[0])
        if rec is None:
            rec = by_port[toks[0]] = {'port': toks[0], 'ref': block.ref(ln)}
        for c, v in zip(cols, toks[1:]):
            rec[c] = to_int(v, '') if v.isdigit() else v
    dev.interface_errors.extend(by_port.values())
    return len(by_port)


@_p2(('cisco',), ['show:2 spanning-tree:5', 'show:2 spanning-tree:5 vlan <REST>',
                  'show:2 spanning-tree:5 detail'])
def parse_stp(block, dev, ctx):
    """show spanning-tree [vlan <lista>] (IOS/IOS-XE): raíz, bridge local y rol/estado/costo por puerto."""
    cur = None
    section = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^(VLAN\d+|MST\d+)$', s)
        if m:
            cur = {'vlan': str(int(re.sub(r'\D', '', m.group(1)))), 'instance': m.group(1), 'protocol': '',
                   'root_priority': '', 'root_address': '', 'root_cost': '', 'root_port': '', 'bridge_priority': '',
                   'bridge_address': '', 'is_root': 'no', 'ref': block.ref(ln)}
            section = None
            continue
        if cur is None:
            continue
        m = re.match(r'^Spanning tree enabled protocol (\S+)', s)
        if m:
            cur['protocol'] = m.group(1)
            continue
        m = re.match(r'^(Root|Bridge) ID\s+Priority\s+(\d+)', s)
        if m:
            section = m.group(1).lower()
            cur['%s_priority' % section] = int(m.group(2))
            continue
        m = re.match(r'^Address\s+([0-9a-f.:]+)', s, re.I)
        if m and section:
            cur['%s_address' % section] = m.group(1)
            continue
        if s.startswith('This bridge is the root'):
            cur['is_root'] = 'si'
            continue
        m = re.match(r'^Cost\s+(\d+)', s)
        if m and section == 'root':
            cur['root_cost'] = int(m.group(1))
            continue
        m = re.match(r'^Port\s+\d+\s+\((\S+)\)', s)
        if m and section == 'root':
            cur['root_port'] = m.group(1)
            continue
        m = re.match(r'^(\S+)\s+(Root|Desg|Altn|Back|Mstr|Disb|Bkup)\s+(\S+)\s+(\d+)\s+(\S+)\s*(.*)$', s)
        if m:
            row = dict(cur)
            row.update({'interface': m.group(1), 'role': m.group(2), 'state': m.group(3), 'cost': int(m.group(4)),
                        'prio_nbr': m.group(5), 'type': m.group(6).strip(), 'ref': block.ref(ln)})
            dev.stp.append(row)
            n += 1
    return n


@_p2(('cisco',), 'show:2 ip:2 http:2 server:3 status:3')
def parse_http_server_status(block, dev, ctx):
    """show ip http server status (IOS/IOS-XE): HTTP/HTTPS, puertos, access-class y autenticación."""
    kv = {}
    for ln, t in block.lines:
        m = re.match(r'^\s*(HTTP[^:]*?|Maximum[^:]*?)\s*:\s*(.*?)\s*$', t)
        if m:
            kv.setdefault(m.group(1).lower(), (m.group(2), block.ref(ln)))
    if not kv:
        return 0

    def g(k):
        return kv.get(k, ('', ''))[0]
    ref_ = block.ref()
    dev.cfg['http_status'].append({
        'http': g('http server status'), 'http_port': g('http server port'),
        'https': g('http secure server status'), 'https_port': g('http secure server port'),
        'access_class': g('http server ipv4 access class') or g('http server access class'),
        'auth': g('http server authentication method'), 'ref': ref_})
    dev.flags.add('http_status')
    return 1


# --- OSPF (EdgeOS / IOS) ---------------------------------------------------------

@_p2(('edgeos', 'cisco'), ['show:2 ip:2 ospf:2 interface:3', 'show:2 ip:2 ospf:2 interface:3 <ARG>'])
def parse_ospf_interfaces(block, dev, ctx):
    """show ip ospf interface [brief] (EdgeOS/Quagga e IOS): área, costo, tipo, estado, vecinos, pasiva."""
    cur = None
    n = 0
    if any(re.match(r'^\s*Interface\s+PID\s+Area\s+IP Address/Mask', t) for _, t in block.lines[:10]):
        for ln, t in block.lines:
            m = re.match(r'^\s*(\S+)\s+(\d+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(\d+)\s+(\S+)\s+(\d+)/(\d+)', t)
            if not m:
                continue
            dev.ospf_interfaces.append({'interface': m.group(1), 'status': '', 'address': m.group(4),
                                        'area': m.group(3), 'area_type': '', 'network_type': '',
                                        'cost': int(m.group(5)), 'ospf_state': m.group(6), 'passive': 'no',
                                        'neighbors': int(m.group(8)), 'adjacent': int(m.group(7)), 'router_id': '',
                                        'auth': '', 'enabled': 'si', 'ref': block.ref(ln)})
            n += 1
        return n
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^(\S+) is (up|down|administratively down), line protocol is (up|down)', t)
        if m:
            cur = {'interface': m.group(1), 'status': '%s/%s' % (m.group(2), m.group(3)), 'address': '',
                   'area': '', 'area_type': '', 'network_type': '', 'cost': '', 'ospf_state': '', 'passive': 'no',
                   'neighbors': '', 'adjacent': '', 'router_id': '', 'auth': '', 'enabled': 'si', 'ref': block.ref(ln)}
            dev.ospf_interfaces.append(cur)
            n += 1
            continue
        if cur is None:
            continue
        if s.startswith('OSPF not enabled'):
            cur['enabled'] = 'no'
            continue
        m = re.match(r'^Internet Address (\S+),(?:\s*Interface ID \d+,)?\s*Area (\S+?)(?:\s+\[(\w+)\])?(?:,|$)', s)
        if m:
            cur['address'], cur['area'], cur['area_type'] = m.group(1), m.group(2), (m.group(3) or '')
            continue
        m = re.search(r'Router ID (\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['router_id'] = m.group(1)
        m = re.search(r'Network Type (\S+?),\s*Cost:?\s*(\d+)', s)
        if m:
            cur['network_type'], cur['cost'] = m.group(1), int(m.group(2))
            continue
        m = re.search(r'\bState (\S+?)(?:,|$)', s)
        if m and s.startswith('Transmit Delay'):
            cur['ospf_state'] = m.group(1)
            continue
        if 'Passive interface' in s or s.startswith('No Hellos'):
            cur['passive'] = 'si'
            continue
        m = re.match(r'^Neighbor Count is (\d+), Adjacent neighbor count is (\d+)', s)
        if m:
            cur['neighbors'], cur['adjacent'] = int(m.group(1)), int(m.group(2))
            continue
        if re.match(r'^(Message-digest|Simple password|Cryptographic) authentication', s, re.I):
            cur['auth'] = s.split(',')[0]
    return n


@_p2(('edgeos', 'cisco'), 'show:2 ip:2 ospf:2 border-routers:3')
def parse_ospf_border_routers(block, dev, ctx):
    """show ip ospf border-routers: ABR/ASBR con costo, next-hop, interfaz y área."""
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.match(r'^([iI])\s+(\d+\.\d+\.\d+\.\d+)\s+\[(\d+)\]\s+via\s+(\S+?),\s*(\S+?),\s*(.+?),\s*Area\s+(\S+)', s)
        if m:
            dev.ospf_border_routers.append({'router_id': m.group(2), 'route_type': 'intra' if m.group(1) == 'i'
                                            else 'inter', 'cost': int(m.group(3)), 'via': m.group(4),
                                            'interface': m.group(5), 'kind': m.group(6).strip(),
                                            'area': m.group(7), 'ref': block.ref(ln)})
            n += 1
            continue
        m = re.match(r'^([iI])\s+(\d+\.\d+\.\d+\.\d+)\s+\[(\d+)\]\s+via\s+(\S+),\s*(\S+),\s*(ABR|ASBR)', s)
        if m:
            dev.ospf_border_routers.append({'router_id': m.group(2), 'route_type': 'intra' if m.group(1) == 'i'
                                            else 'inter', 'cost': int(m.group(3)), 'via': m.group(4).rstrip(','),
                                            'interface': m.group(5), 'kind': m.group(6), 'area': '',
                                            'ref': block.ref(ln)})
            n += 1
    return n


def _is_lsdb_ns_cmd(tokens, cmd):
    toks = [t.lower() for t in tokens]
    if toks[:2] == ['show', 'ip']:
        toks = toks[2:]
    elif toks[:1] == ['show']:
        toks = toks[1:]
    else:
        return False
    if not toks or toks[0] != 'ospf':
        return False
    toks = toks[1:]
    if toks and toks[0].isdigit():
        toks = toks[1:]
    return len(toks) >= 2 and toks[0] == 'database' and toks[1] in ('network', 'summary', 'asbr-summary')


@_p2(('edgeos', 'cisco'), _is_lsdb_ns_cmd)
def parse_ospf_lsdb_ns(block, dev, ctx):
    """show ip ospf database network|summary|asbr-summary: LSA tipo 2, 3 y 4."""
    area = ''
    cur = None
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        m = re.search(r'(Net|Summary ASB|Summary|ASBR-Summary) Link States \(Area (\S+?)(?:\s+\[\w+\])?\)', s)
        if m:
            area = m.group(2)
            cur = None
            continue
        m = re.match(r'^LS Type:\s*(Network|Summary|ASBR-Summary)', s, re.I)
        if m:
            kind = m.group(1).lower()
            if kind == 'summary' and re.search(r'AS Boundary Router', s, re.I):
                kind = 'asbr-summary'   # 'Summary Links(AS Boundary Router)': LSA tipo 4
            cur = {'area': area, 'kind': kind, 'lsa_id': '', 'adv_router': '', 'mask_len': '', 'metric': '',
                   'attached': [], 'ref': block.ref(ln)}
            (dev.lsdb_network if kind == 'network' else dev.lsdb_summary).append(cur)
            n += 1
            continue
        if cur is None:
            continue
        m = re.match(r'^Link State ID:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['lsa_id'] = m.group(1)
            continue
        m = re.match(r'^Advertising Router:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['adv_router'] = m.group(1)
            continue
        m = re.match(r'^Network Mask:\s*/?(\S+)', s)
        if m:
            v = m.group(1)
            cur['mask_len'] = int(v) if v.isdigit() else (mask_to_len(v) if is_ipv4(v) else '')
            continue
        m = re.match(r'^Attached Router:\s*(\d+\.\d+\.\d+\.\d+)', s)
        if m:
            cur['attached'].append(m.group(1))
            continue
        m = re.search(r'Metric:\s*(\d+)', s)
        if m and cur['kind'] != 'network':
            cur['metric'] = int(m.group(1))
    for r in dev.lsdb_network:
        if isinstance(r.get('attached'), list):
            r['attached_routers'] = ';'.join(r['attached'])
    return n


# --- BGP (tablas) ----------------------------------------------------------------

def _bgp_table_rows(block, query=''):
    """Tabla BGP clásica: posiciones de columnas desde el encabezado; las rutas sin red heredan la anterior."""
    hdr = None
    rows = []
    last_net = ''
    pending_status = ''
    total = None
    for ln, t in block.lines:
        if hdr is None:
            if re.match(r'^\s*Network\s+Next Hop\s+Metric', t):
                hdr = {k: t.index(k) for k in ('Network', 'Next Hop', 'Metric', 'LocPrf', 'Weight', 'Path')
                       if k in t}
            continue
        m = re.match(r'^Total number of prefixes (\d+)', t.strip())
        if m:
            total = int(m.group(1))
            continue
        net_col = hdr.get('Network', 4)
        # Códigos de estado en las columnas anteriores a Network (pueden ir pegados a la red: '*>i10.40.0.0/16')
        if not t.strip() or not re.match(r'^[*sdhrSi>=mbfxac ]*$', t[:net_col]):
            continue
        status = t[:net_col].strip()
        body = t[net_col:]
        toks = [(mm.start() + net_col, mm.group(0)) for mm in re.finditer(r'\S+', body)]
        if not toks:
            continue
        net = ''
        if re.match(r'^\d+\.\d+\.\d+\.\d+(?:/\d+)?$', toks[0][1]) and toks[0][0] < hdr.get('Next Hop', 20):
            net = toks[0][1]
            toks = toks[1:]
        if net:
            pending_status = status
        else:
            net = last_net
            if not status:
                status = pending_status   # prefijo largo: el estado quedó en la línea de la red
        last_net = net
        if not toks or not is_ipv4(toks[0][1]):
            continue
        pending_status = ''
        nh = toks[0][1]
        rest = toks[1:]
        path_col = hdr.get('Path', 999)
        nums = [(c, v) for c, v in rest if c < path_col - 1]
        path = [v for c, v in rest if c >= path_col - 1]
        vals = {'metric': '', 'locprf': '', 'weight': ''}
        ends = {'metric': hdr.get('Metric', 0) + len('Metric'), 'locprf': hdr.get('LocPrf', 0) + len('LocPrf'),
                'weight': hdr.get('Weight', 0) + len('Weight')}
        for c, v in nums:
            end = c + len(v)
            k = min(ends, key=lambda x: abs(ends[x] - end))
            vals[k] = to_int(v, v)
        origin = path[-1] if path and path[-1] in ('i', 'e', '?') else ''
        aspath = ' '.join(path[:-1] if origin else path)
        rows.append({'query': query, 'prefix': net, 'next_hop': nh, 'metric': vals['metric'],
                     'locprf': vals['locprf'], 'weight': vals['weight'], 'as_path': aspath, 'origin': origin,
                     'status': status, 'best': si_no('>' in status), 'ref': block.ref(ln)})
    return rows, total


def _is_bgp_rib_cmd(tokens, cmd):
    toks = [t.lower() for t in tokens]
    if toks[:3] != ['show', 'ip', 'bgp']:
        return False
    rest = toks[3:]
    return not rest or (len(rest) == 1 and bool(re.match(r'^\d+\.\d+\.\d+\.\d+(?:/\d+)?$', rest[0])))


@_p2(('edgeos', 'cisco'), _is_bgp_rib_cmd)
def parse_bgp_rib(block, dev, ctx):
    """show ip bgp y show ip bgp <prefijo> (EdgeOS/IOS): RIB de BGP o el detalle de un prefijo."""
    toks = command_tokens(block.family, block.cmd)
    query = toks[3] if len(toks) > 3 else ''
    rows, _total = _bgp_table_rows(block, query)
    if not rows:
        cur = None
        prefix = ''
        pending_path = ''
        for ln, t in block.lines:
            s = t.strip()
            m = re.match(r'^BGP routing table entry for (\S+)', s)
            if m:
                prefix = m.group(1)
                continue
            if re.search(r'Network not in table', s):
                rows.append({'query': query, 'prefix': '', 'next_hop': '', 'metric': '', 'locprf': '', 'weight': '',
                             'as_path': '', 'origin': '', 'status': 'no en tabla', 'best': '', 'ref': block.ref(ln)})
                continue
            if not prefix:
                continue
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+)(?:\s+\(metric \d+\))?\s+from\s+(\S+)', s)
            if m:
                cur = {'query': query, 'prefix': prefix, 'next_hop': m.group(1), 'metric': '', 'locprf': '',
                       'weight': '', 'as_path': pending_path, 'origin': '', 'status': 'from ' + m.group(2),
                       'best': 'no', 'ref': block.ref(ln)}
                rows.append(cur)
                continue
            m = re.match(r'^Origin (\w+)', s)
            if m and cur is not None:
                cur['origin'] = {'igp': 'i', 'egp': 'e', 'incomplete': '?'}.get(m.group(1).rstrip(',').lower(),
                                                                              m.group(1).rstrip(','))
                mm = re.search(r'metric (\d+)', s)
                if mm:
                    cur['metric'] = int(mm.group(1))
                mm = re.search(r'localpref (\d+)', s)
                if mm:
                    cur['locprf'] = int(mm.group(1))
                cur['best'] = si_no(bool(re.search(r'\bbest\b', s)))
                continue
            if re.match(r'^(?:\d+(?:\s+\d+)*|Local)$', s):
                pending_path = '' if s == 'Local' else s
    dev.bgp_rib.extend(rows)
    return len(rows)


@_p2(('edgeos', 'cisco'), ['show:2 ip:2 bgp:2 neighbors:3 <ARG> advertised-routes',
                           'show:2 bgp:2 neighbors:3 <ARG> advertised-routes'])
def parse_bgp_advertised(block, dev, ctx):
    """show ip bgp neighbors <ip> advertised-routes: prefijos anunciados al vecino."""
    toks = command_tokens(block.family, block.cmd)
    nbr = next((x for x in toks if is_ipv4(x)), '')
    rows, total = _bgp_table_rows(block, '')
    for r in rows:
        r['neighbor'] = nbr
        r.pop('query', None)
    dev.bgp_advertised.extend(rows)
    if total is not None:
        dev.facts.setdefault('bgp_advertised_totals', {})[nbr] = total
    return len(rows)


# --- pfSense ---------------------------------------------------------------------

@_p2(('pfsense',), ['pfctl -s info', 'pfctl -si', 'pfctl -s info -v', 'pfctl -sinfo'])
def parse_pf_info(block, dev, ctx):
    """pfctl -s info: estado, estadísticas por interfaz, tabla de estados (entradas, búsquedas) y contadores."""
    section = ''
    sub = ''
    dual = False
    n = 0
    for ln, t in block.lines:
        s = t.strip()
        if not s:
            continue
        m = re.match(r'^Status:\s*(\S+)(?:\s+for\s+(.+?))?\s{2,}', s + '  ')
        if m:
            # C-14: el tiempo activo es un valor propio, no una tasa
            dev.pf_state_stats.append({'section': 'status', 'name': 'status', 'total': m.group(1), 'rate': '',
                                       'ipv6': '', 'ref': block.ref(ln)})
            if m.group(2):
                dev.pf_state_stats.append({'section': 'status', 'name': 'uptime', 'total': m.group(2).strip(),
                                           'rate': '', 'ipv6': '', 'ref': block.ref(ln)})
            n += 1
            continue
        if not t[:1].isspace():
            section = re.sub(r'\s{2,}.*$', '', s).strip().lower().replace(' ', '_')
            dual = bool(re.search(r'\bIPv4\s+IPv6\s*$', s))  # Interface Stats: columnas IPv4 / IPv6
            sub = ''
            continue
        toks = re.split(r'\s{2,}', s)
        if len(toks) == 1:
            sub = toks[0].lower().replace(' ', '_')
            continue
        name = (sub + '.' if sub and t.startswith('    ') else '') + toks[0].lower().replace(' ', '_')
        rate = ''
        ipv6 = ''
        if len(toks) > 2:
            if dual:
                ipv6 = to_int(toks[2], toks[2])
            else:
                mr = re.match(r'^(-?\d+(?:\.\d+)?)(?:/s)?$', toks[2])
                rate = (float(mr.group(1)) if '.' in mr.group(1) else int(mr.group(1))) if mr else ''
        dev.pf_state_stats.append({'section': section, 'name': name, 'total': to_int(toks[1], toks[1]),
                                   'rate': rate, 'ipv6': ipv6, 'ref': block.ref(ln)})
        n += 1
    return n


FMC_ALIASES = collections.OrderedDict([
    ('src_ip', ('initiator ip', 'source ip')),
    ('dst_ip', ('responder ip', 'destination ip')),
    ('dst_port', ('destination port / icmp code', 'destination port')),
    ('protocol', ('protocol',)),
    ('action', ('action',)),
    ('rule', ('access control rule',)),
    ('src_zone', ('ingress security zone',)),
    ('dst_zone', ('egress security zone',)),
    ('device', ('device',)),
    ('connections', ('count', 'connections', 'number of connections')),
    ('initiator_bytes', ('initiator bytes',)),
    ('responder_bytes', ('responder bytes',)),
    ('first_seen', ('first packet',)),
    ('last_seen', ('last packet',)),
    ('app', ('application protocol',)),
])
FMC_REQUIRED = ('src_ip', 'dst_ip', 'dst_port', 'action')


def parse_fmc_port(text):
    """'443 (https) / tcp' -> (443, 'tcp'); '502 / tcp' -> (502, 'tcp')."""
    m = re.match(r'^\s*(\d+)\s*(?:\([^)]*\))?\s*(?:/\s*([A-Za-z0-9-]+))?', text or '')
    if not m:
        return '', ''
    return int(m.group(1)), (m.group(2) or '').lower()


def parse_fmc_protocol(text):
    """'tcp (6)' -> 'tcp'; '6' -> 'tcp'."""
    t = (text or '').strip()
    if not t:
        return ''
    m = re.match(r'^([A-Za-z][\w-]*)', t)
    if m:
        return m.group(1).lower()
    m = re.match(r'^(\d+)', t)
    if m:
        return PROTOCOL_NUMBERS.get(m.group(1), m.group(1))
    return t.lower()


# =============================================================================
# DOMINIOS (sección 8)
# =============================================================================

def domain_heuristic(name):
    """Heurística por nombre (fuente=INFERIDO). Devuelve dominio o None."""
    if not name:
        return None
    up = name.upper()
    tokens = set(t for t in re.split(r'[^A-Z0-9]+|(?<=[A-Z])(?=\d)|(?<=\d)(?=[A-Z])', up) if t)

    def has(longs, shorts):
        return any(x in up for x in (longs or ())) or any(x in tokens for x in (shorts or ()))

    if has(('OUTSIDE', 'INTERNET'), ('WAN', 'ISP')):
        return 'EXTERNAL'
    if has(('MGMT', 'MANAGEMENT', 'DIAGNOSTIC'), ('OOB',)):
        return 'MGMT'
    if 'OT' in tokens and 'DMZ' in up:
        return 'OT-DMZ'
    if has(('SCADA',), ('OT', 'ICS', 'PLC')):
        return 'OT'
    if has(('USER', 'CORP'), ('IT',)):
        return 'IT'
    return None


LOOPBACK_NET = ipaddress.IPv4Network('127.0.0.0/8')


class DomainResolver(object):
    """Resuelve el dominio de una interfaz, zona o IP: --zones, --networks, heurística, DESCONOCIDO."""

    def __init__(self, zones_rows, network_rows):
        self.zones = zones_rows
        self.nets = sorted(network_rows, key=lambda x: -x[0].prefixlen)

    @staticmethod
    def load_zones(path):
        rows = []
        if not path:
            return rows
        if not os.path.isfile(fs_path(path)):
            raise FatalError('No existe --zones.')
        with open(fs_path(path), 'r', encoding='utf-8-sig', newline='') as fh:
            rd = csv.DictReader(fh)
            cols = set((c or '').strip().lower() for c in (rd.fieldnames or []))
            if not {'interface_or_zone', 'domain'} <= cols:
                raise FatalError('--zones debe tener las columnas device,interface_or_zone,domain (faltan: %s).'
                                 % ', '.join(sorted({'interface_or_zone', 'domain'} - cols)))
            for rec in rd:
                rec = dict((k.strip().lower(), (v or '').strip()) for k, v in rec.items() if k)
                dom = rec.get('domain', '').upper()
                if dom not in DOMAINS:
                    raise FatalError('Dominio inválido en --zones: %s' % dom)
                rows.append((rec.get('device', '*').lower() or '*', rec.get('interface_or_zone', '').lower(), dom))
        return rows

    @staticmethod
    def load_networks(path):
        rows = []
        if not path:
            return rows
        if not os.path.isfile(fs_path(path)):
            raise FatalError('No existe --networks.')
        with open(fs_path(path), 'r', encoding='utf-8-sig', newline='') as fh:
            for rec in csv.DictReader(fh):
                rec = dict((k.strip().lower(), (v or '').strip()) for k, v in rec.items() if k)
                dom = rec.get('domain', '').upper()
                net = make_net(rec.get('cidr', ''))
                if net is None or dom not in DOMAINS:
                    raise FatalError('Fila inválida en --networks (cidr o dominio).')
                rows.append((net, dom))
        return rows

    def by_name(self, device, name):
        if not name:
            return None
        n = name.lower()
        d = (device or '').lower()
        for want in (d, '*'):
            for dev, nm, dom in self.zones:
                if dev == want and nm == n:
                    return dom
        return None

    def by_ip(self, addr):
        net = make_net(addr) if isinstance(addr, str) else addr
        if net is None:
            return None
        if net.subnet_of(LOOPBACK_NET):
            return None  # el loopback es interno al equipo: no se clasifica por --networks
        for n, dom in self.nets:
            if net.subnet_of(n):
                return dom
        return None

    def resolve_iface(self, device, rec):
        """Dominio de una interfaz: (dominio, fuente)."""
        for name in (rec.get('nameif'), rec.get('interface')):
            dom = self.by_name(device, name)
            if dom:
                return dom, 'zones_map'
        if rec.get('ipv4') and rec.get('prefix_len') not in ('', None):
            dom = self.by_ip('%s/32' % rec['ipv4'])
            if dom:
                return dom, 'networks_map'
        elif rec.get('ipv4'):
            dom = self.by_ip(rec['ipv4'])
            if dom:
                return dom, 'networks_map'
        for name in (rec.get('nameif'), rec.get('interface'), rec.get('vrf')):
            dom = domain_heuristic(name)
            if dom:
                return dom, 'INFERIDO'
        return UNKNOWN_DOMAIN, ''

    def resolve_zone(self, device, zone):
        """Dominio de una zona o nameif: (dominio, fuente)."""
        dom = self.by_name(device, zone)
        if dom:
            return dom, 'zones_map'
        dom = domain_heuristic(zone)
        if dom:
            return dom, 'INFERIDO'
        return UNKNOWN_DOMAIN, ''


# =============================================================================
# ORQUESTACIÓN DE LA CORRIDA
# =============================================================================

class Run(object):
    """Estado de una corrida: archivos, equipos consolidados, flujos y bitácora."""

    def __init__(self, opts):
        self.opts = opts
        self.include_raw = bool(opts.include_raw)
        self.raw_candidates_redacted = 0   # 1.2.5: candidatos redactados solo en raw_sanitized/
        self.registry = collections.OrderedDict()
        self.seen_sha256 = {}   # SHA-256 -> primer archivo con ese contenido
        self.display_names = {}
        self.files = []
        self.flows = collections.OrderedDict()
        self.flow_rows_in = 0
        self.logs = []
        self.warnings = 0
        self.resolver = None
        self.findings = []
        self.coverage = []
        self.tables = collections.OrderedDict()
        self.rule_views = {}
        self.counter_notes = []
        self.topology = []
        self.secret_scan = {}
        self.exit_code = 0
        self.outputs = []
        self.zip_path = ''
        self.zip_sha256 = ''
        # Autochequeo por valor (solo en memoria, nunca en disco ni en la bitácora)
        self.secret_values = {}      # valor redactado -> {'type', 'refs'}
        self.secret_candidates = {}  # candidato amplio de la fuente cruda -> {'type', 'refs'}
        self.secret_overflow = 0
        self.scrubber = None         # valores redactados que se depuran en todas las salidas
        self.scrubbed = 0
        self.line_maps = {}          # salida alineada con la fuente -> (archivo_fuente, [línea_fuente] o None)
        self.rancid_inventory = []   # filas de router.db de RANCID
        self.config_metas = []       # metadatos de configs_sanitized (manifest.json)
        self.external = []           # 1.3.0: [{'info', 'handler', 'carga', 'outputs'}] de manejadores externos
        self.acp_status = []         # 1.4.0: [(archivo, política, estado de evaluación)] de los PDF ACP
        now = getattr(opts, 'run_time', None) or datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        self.started = now
        self.started_iso = now.strftime('%Y-%m-%dT%H:%M:%SZ')
        self.started_file = now.strftime('%Y%m%d-%H%M%S')

    SECRET_REGISTRY_CAP = 1000000   # candidatos; los valores redactados no tienen tope

    def note_secret(self, value, kind, file_name, lineno, strict):
        """Registra en memoria un valor secreto (redactado o candidato) con su referencia archivo:línea.

        Si se supera el tope de candidatos, la verificación no puede garantizarse y la corrida falla cerrada
        (código 3, sin paquete): nunca se descarta un valor en silencio."""
        v = value if strict else value.strip('\'"')
        if not v or (not strict and not _candidate_shape(v)):
            return
        store = self.secret_values if strict else self.secret_candidates
        e = store.get(v)
        if e is None:
            if not strict and len(store) >= self.SECRET_REGISTRY_CAP:
                self.secret_overflow += 1
                return
            e = store[v] = {'type': kind, 'refs': set()}
        if len(e['refs']) < 256:
            e['refs'].add((file_name, lineno))

    def log(self, msg):
        self.logs.append(msg)

    def warn(self, msg):
        self.logs.append('ADVERTENCIA: ' + msg)
        self.warnings += 1

    def registry_merge(self, device_id, dev, display):
        if device_id in self.registry:
            reg = self.registry[device_id]
            n0 = len(reg.config_conflicts)
            reg.merge(dev)
            for c in reg.config_conflicts[n0:]:
                msg = ('configuración completa de %s reemplazada por la de %s (más reciente según %s): no se evalúa; '
                       'queda en configs_sanitized' % (device_id, c['used'], c['basis']))
                for info in self.files:
                    if info.name == c['superseded']:
                        info.message = (info.message + '; ' if info.message else '') + msg
                self.warn('Equipo %s: %s' % (device_id, msg))
        else:
            dev.device_id = device_id
            dev.dedupe_lists()
            self.registry[device_id] = dev
        if display:
            self.display_names.setdefault(device_id, display)

    # --- archivos ---
    def process_file(self, info):
        try:
            st = os.stat(fs_path(info.path))
            info.size = st.st_size
            info.sha256 = sha256_file(info.path)
            with open(fs_path(info.path), 'rb') as fh:
                head = fh.read(8)
            ext = os.path.splitext(info.name)[1].lower()
            first = self.seen_sha256.get(info.sha256)
            if first is None:
                self.seen_sha256[info.sha256] = info.name
            handler = (getattr(self.opts, 'external_handlers', None) or {}).get(ext)
            if first is not None:
                # Mismo contenido que otro archivo: procesarlo de nuevo duplicaría registros del mismo equipo
                info.status = 'skipped_duplicate'
                info.message = 'Contenido idéntico a %s (mismo SHA-256): no se procesa dos veces.' % first
            elif handler is not None:
                self.process_external(info, handler)
            elif head.startswith(b'{\\rtf'):
                if info.size > self.opts.max_file_mb * 1024 * 1024:
                    info.status, info.message = 'error', 'Supera --max-file-mb.'
                else:
                    extract_rtf(info)
                    info.kind = 'rtf'
                    if not any(t.strip() for t in info.docx_lines):
                        info.status = 'skipped_unsupported'
                        info.message = 'RTF sin texto.'
                    else:
                        FileProcessor(info, self).process()
                        info.status = 'parsed'
                        note = 'texto extraído de RTF: la línea N es la línea N del texto extraído'
                        info.message = note + ('; ' + info.message if info.message else '')
                        if not info.devices:
                            info.status = 'skipped_unsupported'
                            info.message = ('RTF sin prompts de equipo ni configuración reconocible. Pegue cada comando '
                                            'con el prompt del equipo (equipo# comando).')
            elif head.startswith(OLE_SIGNATURE):
                info.status, info.message = 'skipped_protected', PROTECTED_MESSAGE
            elif ext in UNSUPPORTED_EXTENSIONS and ext != '.docx':
                info.status = 'skipped_unsupported'
                info.message = 'Formato no soportado. ' + UNSUPPORTED_EXTENSIONS[ext]
            elif head.startswith(b'PK\x03\x04') and ext in ('.docx', '.docm'):
                if info.size > self.opts.max_file_mb * 1024 * 1024:
                    info.status, info.message = 'error', 'Supera --max-file-mb.'
                else:
                    extract_docx(info)
                    info.kind = 'docx'
                    bad = sum(t.count('�') + t.count('\x00') for t in info.docx_lines)
                    total = sum(len(t) for t in info.docx_lines) or 1
                    if bad / float(total) > 0.01:
                        info.status, info.message = 'skipped_corrupted', CORRUPTED_MESSAGE
                    else:
                        self.process_docx_fmc_tables(info)
                        FileProcessor(info, self).process()
                        info.status = 'parsed'
                        if not info.devices and not info.rows:
                            info.status = 'skipped_unsupported'
                            info.message = ('Sin prompts de equipo, configuración ni tablas de eventos reconocibles. '
                                            'Pegue cada comando con el prompt del equipo (equipo# comando).')
                        if info.images_ignored:
                            info.message = ((info.message + ' ') if info.message else '') + \
                                ('%d imagen(es) ignorada(s): una captura de pantalla no se procesa; '
                                 'pida la salida como texto.' % info.images_ignored)
            elif head.startswith(b'PK\x03\x04'):
                info.status = 'skipped_unsupported'
                info.message = 'Archivo comprimido u Office no soportado. Exporte como CSV o texto (.txt).'
            elif ext == '.csv' and not sniff_text_file(info):
                info.status, info.message = 'skipped_corrupted', CORRUPTED_MESSAGE
            elif ext == '.csv' and self.process_fmc_csv(info):
                pass
            else:
                if info.size > self.opts.max_file_mb * 1024 * 1024:
                    info.status = 'error'
                    info.message = 'Supera --max-file-mb (%s MB); aumente el límite si es una salida legítima.' \
                        % self.opts.max_file_mb
                elif not sniff_text_file(info):
                    info.status, info.message = 'skipped_corrupted', CORRUPTED_MESSAGE
                else:
                    info.kind = 'text'
                    fp = FileProcessor(info, self)
                    fp.process()
                    info.status = 'parsed'
                    if not info.devices:
                        info.status = 'skipped_unsupported'
                        if fp.is_routerdb():
                            n = self.load_router_db(info)
                            info.status = 'parsed'
                            info.kind = 'rancid_router_db'
                            info.rows = n
                            info.message = ('router.db de RANCID: %d equipo(s) del inventario en '
                                            'rancid_inventory.csv (no es una captura).' % n)
                        elif ext == '.xml':
                            info.message = ('XML sin prompts ni configuración de pfSense (por ejemplo, un perfil de '
                                            'AnyConnect): no es una captura de equipo.')
                        elif ext == '.csv':
                            info.message = ('CSV sin las columnas obligatorias de eventos de conexión del FMC (%s); '
                                            'la primera fila tiene %d columna(s) y tampoco es una captura con prompts.'
                                            % (', '.join(FMC_REQUIRED), getattr(info, 'fmc_columns_seen', 0)))
                        else:
                            info.message = TEXT_WITHOUT_PROMPTS_MESSAGE
        except FatalError:
            raise
        except Exception as exc:  # se registra el tipo, nunca el contenido
            info.status = 'error'
            info.message = 'Error al procesar el archivo (tipo de excepción: %s).' % type(exc).__name__
        if info.status != 'parsed':
            if not info.message:   # 1.6.0 (D25): todo archivo no procesado lleva su motivo (texto fijo)
                info.message = FILE_STATUS_REASONS.get(info.status, FILE_STATUS_REASON_DEFAULT)
            self.warn('Archivo %s: %s' % (info.name, info.status))
        info.docx_lines = None
        info.docx_tables = []

    def process_external(self, info, handler):
        """1.3.0: archivo cuya extensión tiene un manejador externo (p. ej. .pdf -> motor ACP).

        El manejador devuelve {'status', 'message', 'advertencias', 'carga', 'kind'}; sus advertencias van a
        run.warn (código 2) y la carga se guarda para write_outputs. Una excepción del manejador la captura
        process_file (se registra solo el tipo)."""
        if info.size > self.opts.max_file_mb * 1024 * 1024:
            info.status = 'error'
            info.message = 'Supera --max-file-mb (%s MB); aumente el límite si es una salida legítima.' \
                % self.opts.max_file_mb
            return
        res = handler.procesar(info.path, info.name) or {}
        status = res.get('status')
        info.status = status if status in ('parsed', 'skipped_unsupported', 'skipped_corrupted', 'error') else 'error'
        info.message = res.get('message') or ''
        info.kind = res.get('kind') or 'externo'
        for w in res.get('advertencias') or []:
            self.warn('Archivo %s: %s' % (info.name, w))
        if info.status == 'parsed' and res.get('carga') is not None:
            self.external.append({'info': info, 'handler': handler, 'carga': res['carga'], 'outputs': []})

    def load_router_db(self, info):
        """router.db de RANCID: 'equipo;tipo;estado[;comentario]' (RANCID 3) o 'equipo:tipo:estado' (RANCID 2)."""
        n = 0
        for lineno, raw, _ended in iter_file_lines(info):
            text = raw.strip().lstrip('﻿')
            if not text or text.startswith('#'):
                continue
            parts = None
            # RANCID 3 separa con ';' y RANCID 2 con ':'; el comentario (cuarto campo) puede contener el otro
            # separador. El estado es cualquier palabra (up, down u otro que RANCID no recolecta).
            for sep in (';', ':'):
                cand = [x.strip() for x in text.split(sep, 3)]
                if len(cand) >= 3 and re.match(r'^[\w.:-]+$', cand[0]) and re.match(r'^[\w-]+$', cand[1]) and \
                        re.match(r'^[A-Za-z][\w-]*$', cand[2]):
                    parts = cand
                    break
            if parts is None:
                continue
            self.rancid_inventory.append({'host': parts[0], 'type': parts[1], 'state': parts[2].lower(),
                                          'comment': parts[3] if len(parts) > 3 else '',
                                          'format': 'rancid3' if sep == ';' else 'rancid2',
                                          'source_ref': ref(info.name, lineno)})
            n += 1
        return n

    def aggregate_fmc_rows(self, info, numbered_rows):
        """Agrega filas de eventos de conexión (CSV o tabla de Word) por la llave de flows.csv.

        numbered_rows produce (línea, lista_de_celdas). El encabezado se busca en las primeras 20
        filas no vacías y se mapea por nombre (sin distinguir mayúsculas, con alias), nunca por posición.
        Devuelve (mapa_de_columnas o None, columnas_encontradas, filas, equipos).
        """
        colmap = None
        first_cols = None
        header_norm = None
        rows = 0
        seen = 0
        devices = set()
        self.fmc_bad_rows = 0
        for line_num, row in numbered_rows:
            if not row or not any(c.strip() for c in row):
                continue
            if colmap is None:
                seen += 1
                norm = [c.strip().lstrip('﻿').strip().lower() for c in row]
                if first_cols is None:
                    first_cols = [c.strip().lstrip('﻿') for c in row]
                cm = {}
                for field, aliases in FMC_ALIASES.items():
                    for a in aliases:
                        if a in norm:
                            cm[field] = norm.index(a)
                            break
                if all(f in cm for f in FMC_REQUIRED):
                    colmap = cm
                    header_norm = norm
                elif seen >= 20:
                    break
                continue
            norm_row = [c.strip().lstrip('﻿').strip().lower() for c in row]
            if norm_row == header_norm:
                continue   # encabezado repetido (exportes concatenados)
            if len(row) != len(header_norm):
                self.fmc_bad_rows += 1   # comilla sin cerrar o fila corta: las columnas quedarían corridas
                continue
            rows += 1

            def get(field):
                idx = colmap.get(field)
                return row[idx].strip() if idx is not None and idx < len(row) else ''

            port, proto_port = parse_fmc_port(get('dst_port'))
            proto = parse_fmc_protocol(get('protocol')) or proto_port
            conns = to_int(get('connections'), 1) if 'connections' in colmap else 1
            device = get('device')
            devices.add(host_key(device))
            key = (device, get('src_zone'), get('dst_zone'), get('src_ip'), get('dst_ip'), proto,
                   port, get('action'), get('rule'))
            acc = self.flows.get(key)
            if acc is None:
                acc = self.flows[key] = {'connections': 0, 'initiator_bytes': 0, 'responder_bytes': 0,
                                         'first_seen': None, 'last_seen': None, 'apps': set(),
                                         'ref': ref(info.name, line_num)}
            acc['connections'] += conns if conns is not None else 1
            acc['initiator_bytes'] += to_int(get('initiator_bytes'), 0) or 0
            acc['responder_bytes'] += to_int(get('responder_bytes'), 0) or 0
            fs, ls = get('first_seen'), get('last_seen')
            if fs and (acc['first_seen'] is None or fs < acc['first_seen']):
                acc['first_seen'] = fs
            if ls and (acc['last_seen'] is None or ls > acc['last_seen']):
                acc['last_seen'] = ls
            if get('app'):
                acc['apps'].add(get('app'))
        return colmap, first_cols, rows, devices

    def process_docx_fmc_tables(self, info):
        """Tablas de Word con encabezado de eventos de conexión del FMC: se agregan como flujos.

        Sus líneas se vacían del texto (conservando la numeración) para no tratarlas como salida de CLI.
        No validado con un reporte real (no hay muestra): ver supuestos.
        """
        total = 0
        for start, rows in getattr(info, 'docx_tables', []):
            numbered = [(start + i + 1, cells) for i, cells in enumerate(rows)]
            probe = [(n, c) for n, c in numbered[:20]]
            colmap, _cols, _r, _d = self.aggregate_fmc_rows_probe(probe)
            if colmap is None:
                continue
            _cm, _fc, n, devices = self.aggregate_fmc_rows(info, numbered)
            total += n
            info.devices |= set(d for d in devices if d)
            for i in range(len(rows)):
                info.docx_lines[start + i] = ''
        if total:
            self.flow_rows_in += total
            info.rows += total
            info.message = (info.message + ' ' if info.message else '') + \
                'tabla(s) de eventos de conexión del FMC: %d filas (validado=no).' % total
        return total

    @staticmethod
    def aggregate_fmc_rows_probe(numbered_rows):
        """Solo detecta si hay un encabezado de eventos de conexión (sin agregar nada)."""
        for _n, row in numbered_rows:
            norm = [c.strip().lower() for c in row]
            cm = {}
            for field, aliases in FMC_ALIASES.items():
                for a in aliases:
                    if a in norm:
                        cm[field] = norm.index(a)
                        break
            if all(f in cm for f in FMC_REQUIRED):
                return cm, None, 0, None
        return None, None, 0, None

    def process_fmc_csv(self, info):
        """CSV del FMC en flujo: agrega por llave sin cargar el archivo completo.

        Devuelve False si el archivo no tiene el encabezado de eventos de conexión (se intenta como captura de
        texto). Los mensajes nunca citan celdas de la entrada (ROB-01)."""
        with open(fs_path(info.path), 'rb') as fb:
            head = fb.read(65536).decode(info.codec, 'replace')
        first = next((x for x in head.splitlines() if x.strip()), '')
        delim = ','
        if first.count(';') > first.count(',') and first.count(';') >= 2:
            delim = ';'
        elif first.count('\t') > first.count(',') and first.count('\t') >= 2:
            delim = '\t'
        csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))   # una celda de más de 128 KB no detiene el archivo
        with open(fs_path(info.path), 'rb') as fb:
            tw = io.TextIOWrapper(fb, encoding=info.codec, errors='replace', newline='')
            reader = csv.reader(tw, delimiter=delim)
            colmap, first_cols, rows, devices = self.aggregate_fmc_rows(
                info, ((reader.line_num, row) for row in reader))
        if colmap is None:
            info.fmc_columns_seen = len(first_cols or [])
            return False
        info.status = 'parsed'
        info.kind = 'fmc_connection_events'
        info.rows = rows
        info.devices |= set(d for d in devices if d)
        self.flow_rows_in += rows
        info.message = 'fmc_connection_events: %d filas' % rows
        if delim != ',':
            info.message += ' (delimitador %s)' % ('punto y coma' if delim == ';' else 'tabulador')
        if self.fmc_bad_rows:
            info.message += ('; %d fila(s) omitida(s) por tener un número de columnas distinto del encabezado '
                             '(comilla sin cerrar o fila incompleta)' % self.fmc_bad_rows)
            self.warn('Archivo %s: %d fila(s) del CSV del FMC omitida(s) por columnas corridas'
                      % (info.name, self.fmc_bad_rows))
        return True


# =============================================================================
# CONSOLIDACIÓN POR EQUIPO
# =============================================================================

# =============================================================================
# v1.2.0: INTEGRIDAD DE DATOS (sección 2)
# =============================================================================

EXPECTED_EMPTY_RE = re.compile(r'\breceived-routes\b', re.I)


def _one_line(v):
    """Ningún campo de CSV lleva saltos de línea: se normaliza a una línea y se recorta."""
    if '\n' in v or '\r' in v:
        return ' '.join(v.split())
    return v


def expand_vlan_list(text, cap=4094):
    """'1-3,5' -> ['1', '2', '3', '5'] (como texto, sin repetir)."""
    out = []
    for part in str(text).split(','):
        part = part.strip()
        m = re.match(r'^(\d+)-(\d+)$', part)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            for v in range(a, min(b, a + cap) + 1):
                out.append(str(v))
        elif part.isdigit():
            out.append(str(int(part)))
    return _unique(out)


def route_is_artifact(r):
    """Ruta conectada 0.0.0.0/len con len != 0 (interfaz WireGuard de EdgeOS sin dirección en esa familia)."""
    connected = r['protocol'] == 'connected' or route_code_norm(r['code'] or '') == 'C'
    return bool(connected and r['prefix'] == '0.0.0.0' and str(r['prefix_len']) not in ('', '0'))


def _config_route(dev, ifname, net, mask, nh, ad, ref_, table):
    plen = mask_to_len(mask) if '.' in str(mask) else to_int(mask)
    dev.routes.append(RouteRec(table=table, code='S', protocol='static', prefix=net,
                               prefix_len=plen if plen is not None else '', next_hop=nh, interface=ifname, ad=ad,
                               metric='', age='', selected='', ecmp_index='', ref=ref_, fuente='config',
                               artefacto=''))


def _ios_config_route(dev, toks, ref_):
    """ip route [vrf X] RED MÁSCARA [interfaz] [next-hop] [AD] [name/tag/track/permanent]."""
    i = 2
    table = 'config_estatica'
    if len(toks) > i + 1 and toks[i] == 'vrf':
        table = toks[i + 1]
        i += 2
    if len(toks) < i + 3 or not is_ipv4(toks[i]) or not is_ipv4(toks[i + 1]):
        return
    net, mask = toks[i], toks[i + 1]
    iface = nh = ad = ''
    for tok in toks[i + 2:]:
        if tok in ('name', 'tag', 'track', 'permanent', 'global', 'dhcp', 'multicast'):
            break
        if is_ipv4(tok) and not nh:
            nh = tok
        elif tok.isdigit() and not ad and (nh or iface):
            ad = tok
        elif not iface and not nh:
            iface = tok
    _config_route(dev, iface, net, mask, nh, ad or '1', ref_, table)


def _config_nat(dev, s, toks, ref_, objname):
    """NAT del ASA en la configuración: manual (antes/después de la automática) o de objeto."""
    pair = toks[1].strip('()').split(',')
    real_if, mapped_if = (pair + ['', ''])[:2]
    e = {'real_if': real_if, 'mapped_if': mapped_if, 'value': s, 'ref': ref_, 'type': '', 'original': '',
         'translated': '', 'dst_original': '', 'dst_translated': '', 'service': ''}
    if objname is not None:
        e['section'] = 'auto'
        if len(toks) > 2:
            e['type'] = toks[2]
        e['original'] = objname
        if len(toks) > 3:
            e['translated'] = toks[3]
        if 'service' in toks:
            e['service'] = ' '.join(toks[toks.index('service') + 1:])
    else:
        e['section'] = 'manual-after-auto' if 'after-auto' in toks else 'manual'
        if 'source' in toks:
            j = toks.index('source')
            e['type'] = toks[j + 1] if len(toks) > j + 1 else ''
            e['original'] = toks[j + 2] if len(toks) > j + 2 else ''
            e['translated'] = toks[j + 3] if len(toks) > j + 3 and toks[j + 3] not in ('destination', 'service') \
                else ''
        if 'destination' in toks:
            j = toks.index('destination')
            e['dst_original'] = toks[j + 2] if len(toks) > j + 2 else ''
            e['dst_translated'] = toks[j + 3] if len(toks) > j + 3 else ''
        if 'service' in toks:
            e['service'] = ' '.join(toks[toks.index('service') + 1:])
    dev.cfg['nat_config'].append(e)


def _rancid_vlan_line(dev, s, ref_):
    """Encabezado '!VLAN:' de RANCID (salida de show vlan): VLAN, nombre, estado y puertos."""
    body = s[len('!VLAN:'):]
    st = dev.cfg.setdefault('_rancid_vlan_state', [False])
    if re.match(r'^\s*VLAN\s+(?:Type|Name)\b', body) or re.match(r'^\s*(?:Remote SPAN|Primary\s+Secondary)', body):
        st[0] = body.strip().startswith('VLAN Name') or ' Name ' in body[:40]
        return
    if re.match(r'^\s*-{3,}', body) or not body.strip():
        return
    m = re.match(r'^\s*(\d+)\s+(\S+)\s+(active|suspended|act/\S+|sus/\S+)\s*(.*)$', body)
    if m and st[0]:
        dev.cfg['vlans_rancid'].append({'vlan': m.group(1), 'name': m.group(2), 'status': m.group(3),
                                        'ports': m.group(4).strip(), 'ref': ref_})
        return
    m = re.match(r'^\s{20,}(\S.*)$', body)
    if m and st[0] and dev.cfg['vlans_rancid']:
        last = dev.cfg['vlans_rancid'][-1]
        last['ports'] = (last['ports'] + ', ' if last['ports'] else '') + m.group(1).strip().rstrip(',')
        return
    st[0] = False


def _vlan_key(v):
    try:
        return (0, int(v), '')
    except (TypeError, ValueError):
        return (1, 0, str(v))


def _merge_vlans(dev):
    """VLAN por fuente (show_vlan > rancid_header > config); la columna fuente lista todas las que la traen."""
    prio = ('show_vlan', 'rancid_header', 'config')
    by = collections.OrderedDict()
    for v in dev.vlans:
        v.setdefault('fuente', 'show_vlan')
        by.setdefault(str(v['vlan']), []).append(v)
    for v in dev.cfg.get('vlans_rancid', []):
        by.setdefault(str(v['vlan']), []).append(dict(v, fuente='rancid_header'))
    cfg_vlans = dev.cfg.get('vlans_cfg', [])
    if cfg_vlans:
        access = collections.defaultdict(list)
        trunk = collections.defaultdict(list)
        for rec in dev.ifaces.values():
            if str(rec.get('vlan', '')).isdigit():
                access[rec['vlan']].append(rec['interface'])
            ta = rec.get('trunk_allowed')
            if ta and ta not in ('all', 'none', 'except', 'remove'):
                for vid in expand_vlan_list(ta):
                    trunk[vid].append(rec['interface'])
        for v in cfg_vlans:
            ports = access.get(v['vlan'], []) + ['%s (trunk)' % x for x in trunk.get(v['vlan'], [])]
            by.setdefault(v['vlan'], []).append({'vlan': v['vlan'], 'name': v['name'], 'status': '',
                                                 'ports': ', '.join(ports), 'ref': v['ref'], 'fuente': 'config'})
    out = []
    for vid in sorted(by, key=_vlan_key):
        recs = sorted(by[vid], key=lambda x: prio.index(x['fuente']) if x['fuente'] in prio else 9)
        row = {'vlan': vid, 'fuente': ';'.join(_unique(r['fuente'] for r in recs)), 'ref': recs[0].get('ref', '')}
        for k in ('name', 'status', 'ports'):
            row[k] = next((r.get(k) for r in recs if r.get(k)), '')
        out.append(row)
    dev.vlans = out


PC_PROTOCOL = {'active': 'LACP', 'passive': 'LACP', 'desirable': 'PAgP', 'auto': 'PAgP', 'on': 'estático'}


def _config_port_channels(dev):
    """Sin show etherchannel summary: miembros y modo desde la configuración (estado desconocido)."""
    for pc in dev.port_channels:
        pc.setdefault('fuente', 'show')
    if dev.port_channels or not dev.cfg.get('channel_groups'):
        return
    groups = collections.OrderedDict()
    for e in dev.cfg['channel_groups']:
        groups.setdefault(e['group'], []).append(e)
    for gid, members in groups.items():
        po = None
        for rec in dev.ifaces.values():
            m = re.match(r'^(?:port-channel|po)(\d+)$', rec['interface'], re.I)
            if m and m.group(1) == gid:
                po = rec
                break
        modes = _unique(e['mode'] for e in members if e['mode'])
        dev.port_channels.append({'port_channel': po['interface'] if po else 'Port-channel%s' % gid,
                                  'protocol': ';'.join(_unique(PC_PROTOCOL.get(m, m) for m in modes)),
                                  'status': 'desconocido', 'members': ';'.join(e['iface'] for e in members),
                                  'ref': (po['refs'][0] if po and po['refs'] else members[0]['ref']),
                                  'fuente': 'config'})


def _resolve_nat_text(dev, name):
    if not name or is_ipv4(name.split('/')[0]) or name in ('interface', 'any', 'any4'):
        return name
    nets = resolve_network_object(dev, name)
    if nets:
        return '%s (%s)' % (';'.join(nets[:4]) + (';...' if len(nets) > 4 else ''), name)
    return name


def _config_nat_rules(dev):
    """NAT de la configuración del ASA cuando no se capturó show nat detail (sin contadores)."""
    for n in dev.nat:
        n.setdefault('fuente', 'ejecucion')
    if dev.nat or not dev.cfg.get('nat_config'):
        return
    order = collections.Counter()
    for e in dev.cfg['nat_config']:
        order[e['section']] += 1
        dev.nat.append({'section': e['section'], 'line': order[e['section']], 'type': e['type'],
                        'real_if': e['real_if'], 'mapped_if': e['mapped_if'],
                        'original': _resolve_nat_text(dev, e['original']),
                        'translated': _resolve_nat_text(dev, e['translated']), 'translate_hits': '',
                        'untranslate_hits': '', 'spec': e['value'], 'ref': e['ref'],
                        'dst_original': e['dst_original'], 'dst_translated': e['dst_translated'],
                        'service': e['service'], 'fuente': 'config'})


HA_SUFFIX_ROLE = {'pri': 'Primary', 'sec': 'Secondary'}
HA_SUFFIX_STATE = {'act': 'Active', 'stby': 'Standby'}


def _derive_ha(dev):
    """Rol y estado HA del ASA/FTD: show failover > sufijo del prompt (/pri/act) > failover lan unit (rol)."""
    for u in dev.units:
        if u.get('ha_role') or u.get('ha_state'):
            u.setdefault('fuente_ha', u.get('source', '') if u.get('source') == 'show failover' else 'salida')
    if dev.platform not in ('cisco_asa', 'cisco_ftd'):
        return
    if any(u.get('ha_role') or u.get('ha_state') for u in dev.units):
        return
    role = state = ''
    role_src = state_src = ''
    for src, name in dev.hostnames:
        parts = name.lower().split('/')[1:]
        if src == 'prompt' and parts:
            role = HA_SUFFIX_ROLE.get(parts[0], '')
            state = HA_SUFFIX_STATE.get(parts[1], '') if len(parts) > 1 else ''
            if role:
                role_src = 'prompt (/%s)' % parts[0]
            if state:
                state_src = 'prompt (/%s)' % parts[1]
            if role or state:
                break
    fo = dev.facts.get('failover_history_state')
    if fo and not state:
        state, state_src = fo['state'], 'show failover history'
    if not role and dev.facts.get('failover_lan_unit'):
        role, role_src = dev.facts['failover_lan_unit'], 'config (failover lan unit)'
    if not role and not state:
        return
    if not dev.units:
        dev.units.append({'unit': 'this_host', 'model': dev.model, 'serial': '', 'ha_role': '', 'ha_state': '',
                          'source': 'HA', 'ref': dev.facts.get('failover_lan_unit_ref', '')})
    u = dev.units[0]
    u['ha_role'], u['ha_state'] = role, state
    u['fuente_ha'] = '; '.join(x for x in ('rol: ' + role_src if role_src else '',
                                            'estado: ' + state_src if state_src else '') if x)
    # C-16: una referencia por campo cuando salen de archivos distintos
    refs = {'serial': u.get('ref', '')}
    prompt_ref = dev.facts.get('ha_prompt_ref', '')
    for fld, src in (('ha_role', role_src), ('ha_state', state_src)):
        if src.startswith('prompt'):
            refs[fld] = prompt_ref
        elif src.startswith('config'):
            refs[fld] = dev.facts.get('failover_lan_unit_ref', '')
        elif src.startswith('show failover history'):
            refs[fld] = (dev.facts.get('failover_history_state') or {}).get('ref', '')
    files = set(r.rsplit(':', 1)[0] for r in refs.values() if r)
    if len(files) > 1:
        u['ref'] = '; '.join('%s=%s' % (k, v) for k, v in refs.items() if v)


def _drop_self_discovery(dev):
    """show ubnt discover lista al propio equipo: se descarta por hostname o por IP de una interfaz local."""
    names = set(host_key(x) for x in [dev.device_id, dev.hostname] + [h for _s, h in dev.hostnames] if x)
    names |= set(n.split('.')[0] for n in list(names))
    ips = set()
    for rec in dev.ifaces.values():
        if rec['ipv4']:
            ips.add(rec['ipv4'])
        for sec in rec['secondary']:
            ips.add(sec.split('/')[0])
    keep = []
    for nb in dev.neighbors:
        if nb['protocol'] == 'ubnt' and (host_key(nb.get('remote_name') or '') in names or
                                         nb.get('neighbor_ip') in ips):
            continue
        keep.append(nb)
    dev.neighbors = keep


ROUTE_SUMMARY_CODES = {'connected': ('C',), 'static': ('S',), 'ospf': ('O',), 'bgp': ('B',), 'eigrp': ('D',),
                       'rip': ('R',), 'isis': ('i',)}


def _route_summary_check(dev):
    """show route summary contra routes.csv (rutas en ejecución, sin locales ni artefactos)."""
    if not dev.route_summary:
        return
    runtime = [r for r in dev.routes if r['fuente'] != 'config' and not route_is_artifact(r)]
    prefixes = collections.defaultdict(set)
    for r in runtime:
        code = route_code_norm(r['code'] or '')
        prefixes[code[:1]].add((r['table'], r['prefix'], str(r['prefix_len'])))
    for rec in dev.route_summary:
        src = rec['source']
        if not runtime:
            rec['routes_csv'], rec['coincide'] = '', 'sin tabla de ruteo'
            continue
        if src == 'total':
            n = len(set().union(*[v for k, v in prefixes.items() if k != 'L'])) if prefixes else 0
            internal = next((x for x in dev.route_summary if x['source'] == 'internal'), None)
            if internal and isinstance(rec['networks'], int):
                rec['routes_csv'] = n
                exp = rec['networks'] + (rec['subnets'] or 0) - (internal['networks'] or 0) - \
                    (internal['subnets'] or 0)
                rec['coincide'] = si_no(exp == n)
                continue
        elif src in ROUTE_SUMMARY_CODES:
            n = len(set().union(*[prefixes.get(c, set()) for c in ROUTE_SUMMARY_CODES[src]]))
        else:
            continue
        expected = (rec['networks'] or 0) + (rec['subnets'] or 0) if isinstance(rec['networks'], int) else None
        rec['routes_csv'] = n
        rec['coincide'] = si_no(expected == n) if expected is not None else ''


def finalize_v12(run, dev):
    """Completa los datos de la v1.2.0: plataforma y hostname con su fuente, HA, VLAN, port-channels, NAT."""
    f = dev.facts
    if dev.platform == 'unknown' and 'asa_signature' in dev.flags and 'cisco' in dev.prompt_families:
        dev.platform = 'cisco_asa'
        f['platform_source'], f['platform_validated'] = 'firma', 'no'
    elif dev.platform == 'unknown' and 'ios_signature' in dev.flags and 'cisco' in dev.prompt_families:
        # 'version 16.x'/'17.x' en la configuración es IOS-XE; 15.x y anteriores, IOS
        dev.platform = 'cisco_iosxe' if (f.get('config_version_major') or 0) >= 16 else 'cisco_ios'
        f['platform_source'], f['platform_validated'] = 'firma', 'no'
    elif 'clish' in dev.prompt_families:
        f['platform_source'], f['platform_validated'] = 'prompt', 'si'
    elif dev.platform in dev.platform_hits:
        f['platform_source'], f['platform_validated'] = 'contenido', 'si'
    elif dev.platform != 'unknown':
        f['platform_source'], f['platform_validated'] = 'prompt', 'si'
    if f.get('device_id_source'):
        dev.hostname = dev.hostname or dev.device_id
        f['hostname_source'] = 'etiqueta'
    elif dev.hostnames:
        f['hostname_source'] = dev.hostnames[0][0]
    _derive_ha(dev)
    unit_role = next((u.get('ha_role') for u in dev.units if u.get('ha_role')), '') or 'esta unidad'
    for ev in dev.failover_events:
        ev['unit'] = ev['unit'] or unit_role
    _route_summary_check(dev)
    _merge_vlans(dev)
    _config_port_channels(dev)
    _config_nat_rules(dev)
    _drop_self_discovery(dev)


def determine_platform(dev):
    """Plataforma por prioridad de firmas de contenido; si no hay, por el estilo de prompt.

    El prompt '(nombre) >' lo comparten HiOS y AireOS: la firma de contenido decide.
    """
    def pick(hits):
        for p in PLATFORM_PRIORITY:
            if p in hits:
                if p == 'cisco_wlc9800' and 'cisco_iosxe' not in hits:
                    continue
                return p
        return None

    if 'clish' in dev.prompt_families:
        return 'cisco_ftd'
    found = pick(set(dev.platform_hits))
    if found:
        return found
    hints = set()
    for fam, plat in (('edgeos', 'edgeos'), ('routeros', 'routeros'), ('pfsense', 'pfsense'), ('hios', 'hios')):
        if fam in dev.prompt_families:
            hints.add(plat)
    return pick(hints) or 'unknown'


def merge_config_acls(dev):
    """Agrega las ACL de la configuración que no se capturaron con 'show access-list' (sin contadores).

    Si la misma ACL aparece en varios bloques de configuración, se usa el primero.
    """
    present = set(r['acl'] for r in dev.acl_rows)
    first_block = {}
    rows = []
    for r in dev.cfg.get('acl_config_rows', []):
        if r['acl'] in present:
            continue
        blk = first_block.setdefault(r['acl'], r['cfg_block'])
        if blk != r['cfg_block']:
            continue
        rows.append(r)
    for r in rows:
        meta = dev.acl_meta.setdefault(r['acl'], {'applied': []})
        meta['source'] = 'config'
        names = meta.get('cfg_rule_names', {})
        sections = meta.get('cfg_rule_sections', {})
        meta.setdefault('rule_names', {}).update(names)
        meta.setdefault('rule_sections', {}).update(sections)
        if r['rule_id'] and r['rule_id'] in names and r['row_type'] != 'remark':
            r['rule_name'] = names[r['rule_id']]
    dev.acl_rows.extend(rows)
    dev.cfg['acl_config_rows'] = []


def finalize_device(run, dev):
    """Calcula los campos de devices.csv/units.csv y completa interfaces."""
    if getattr(dev, 'acp', None) is not None:
        return finalize_acp_device(run, dev)
    f = dev.facts
    dev.platform = determine_platform(dev)
    plat = dev.platform
    dev.hostname = run.display_names.get(dev.device_id) or f.get('config_hostname') or \
        ('' if f.get('device_id_source') else dev.device_id)
    model = f.get('model') or f.get('hw_model') or f.get('model_number') or f.get('model_rancid') or ''
    if plat == 'cisco_asa' and f.get('hw_model'):
        model = f['hw_model']
    dev.model = model
    if plat == 'cisco_ftd':
        dev.sw_version = f.get('ftd_version') or f.get('ngfw_version', '')
        dev.lina_version = f.get('lina_version', '')
    elif plat == 'cisco_asa':
        dev.sw_version = f.get('lina_version') or f.get('asa_config_version', '')
        dev.lina_version = ''
    else:
        dev.sw_version = f.get('sw_version', '')
        dev.lina_version = ''
    # Unidades y series
    if not dev.units:
        serial = f.get('serial') or ''
        if not serial:
            for comp in dev.inventory:
                if comp.get('sn'):
                    serial = comp['sn']
                    break
        if serial:
            dev.units.append({'unit': 'chassis', 'model': model, 'serial': serial, 'ha_role': '', 'ha_state': '',
                              'source': 'show version/inventory', 'ref': f.get('serial_ref', '')})
    # La misma unidad puede venir de show failover, show version y del respaldo RANCID: una por serie
    prio = {'show failover': 0, 'show version': 1, 'show version/inventory': 2, 'RANCID': 3}
    seen_serials = set()
    units = []
    for u in sorted(dev.units, key=lambda x: prio.get(x.get('source'), 9)):
        sn = u.get('serial')
        if sn and sn in seen_serials:
            continue
        seen_serials.add(sn)
        units.append(u)
    dev.units = units
    for u in dev.units:
        if not u.get('model'):
            u['model'] = model
    dev.serials = [u['serial'] for u in dev.units if u.get('serial')]
    merge_config_acls(dev)
    # Interfaces: IPs de standby desde show failover si la configuración no las trae
    fo = f.get('failover')
    if fo and fo.get('state') == 'On':
        for which in ('this', 'other'):
            h = fo.get(which)
            if h and h['state'].lower().startswith('standby'):
                for nameif, ip in h['ifaces'].items():
                    rec = dev.iface_by_nameif(nameif)
                    if rec is not None and not rec['standby_ip']:
                        rec['standby_ip'] = ip
    # Prefijo desde rutas conectadas si falta
    for rec in dev.ifaces.values():
        if rec['ipv4'] and rec['prefix_len'] in ('', None):
            ip = ipaddress.IPv4Address(rec['ipv4'])
            for r in dev.routes:
                if r['protocol'] == 'connected' and r['interface'] and \
                        iface_key(r['interface']) in (iface_key(rec['interface']), (rec['nameif'] or '').lower()):
                    net = make_net(r['prefix'], r['prefix_len'])
                    if net is not None and ip in net and net.prefixlen < 32:
                        rec['prefix_len'] = net.prefixlen
                        break
    # IP de gestión: show network (FTD), interfaces management-only o VRF de gestión
    if not f.get('management_ip'):
        for rec in dev.ifaces.values():
            if rec['ipv4'] and (rec['management_only'] or (rec['vrf'] or '').lower() in ('mgmt-vrf', 'management',
                                                                                         'mgmt')):
                dev.facts['management_ip'] = '%s/%s' % (rec['ipv4'], rec['prefix_len']) \
                    if rec['prefix_len'] not in ('', None) else rec['ipv4']
                break
    for rec in dev.ifaces.values():
        dom, src = run.resolver.resolve_iface(dev.device_id, rec)
        rec['domain'], rec['domain_source'] = dom, src
    dev.config_complete = 'config_complete' in dev.flags
    _dedupe_bgp_neighbors(dev)
    finalize_v12(run, dev)
    if not dev.model:
        pid = next((c.get('pid') for c in dev.inventory if c.get('pid')), '')
        if pid:
            dev.model = pid
            for u in dev.units:
                u['model'] = u.get('model') or pid


def _dedupe_bgp_neighbors(dev):
    """Un vecino BGP puede venir del resumen y del detalle: se une en una fila (gana el resumen)."""
    out = []
    seen = {}
    for nb in dev.neighbors:
        if nb['protocol'] != 'bgp' or not nb['neighbor_ip']:
            out.append(nb)
            continue
        prev = seen.get(nb['neighbor_ip'])
        if prev is None:
            seen[nb['neighbor_ip']] = nb
            out.append(nb)
            continue
        for k, v in nb.items():
            if k in ('ref',):
                continue
            if prev.get(k) in ('', None) and v not in ('', None):
                prev[k] = v
    dev.neighbors = out


def iface_domain(run, dev, name):
    """Dominio de una interfaz por nameif/zona o nombre de interfaz."""
    rec = dev.iface_by_nameif(name)
    if rec is None:
        k = iface_key(name)
        rec = dev.ifaces.get(k)
    if rec is not None:
        return rec['domain'], rec['domain_source']
    return run.resolver.resolve_zone(dev.device_id, name)


def all_domains(run, dev):
    """Dominios de todas las interfaces con nameif (no management-only) o, si no hay, con IP no loopback."""
    doms = set()
    srcs = set()
    named = [r for r in dev.ifaces.values() if r['nameif'] and not r['management_only'] and
             dev.platform in ('cisco_asa', 'cisco_ftd')]
    if named:
        for r in named:
            doms.add(r['domain'])
            srcs.add(r['domain_source'])
    else:
        for r in dev.ifaces.values():
            if r['ipv4'] and not r['ipv4'].startswith('127.') and r['admin'] not in ('disabled',):
                if r['management_only'] and dev.platform in ('cisco_asa', 'cisco_ftd'):
                    continue
                doms.add(r['domain'])
                srcs.add(r['domain_source'])
    if not doms:
        doms.add(UNKNOWN_DOMAIN)
    return doms, srcs


# =============================================================================
# VISTAS DE REGLAS (FTD, ASA, pfSense) Y COBERTURA DE ACE
# =============================================================================

ANY = 'any'
FULL_PORTS = (0, 65535)


def norm_proto(p):
    """Protocolo normalizado: None = cualquiera (ip/any), 'unknown' si es un objeto."""
    p = (p or '').strip().lower()
    if p in ('', 'ip', 'any', '0', 'ipv4', 'all'):
        return None
    if p.startswith('object'):
        return 'unknown'
    return PROTOCOL_NUMBERS.get(p, p)


def norm_addr(dev, a):
    """Dirección normalizada: ANY, IPv4Network o 'unknown'."""
    a = (a or '').strip()
    if a in ('', 'any', 'any4', 'all', '0.0.0.0/0'):
        return ANY
    if a.startswith('object '):
        name = a.split(None, 1)[1]
        for obj in dev.objects:
            if obj['name'] == name and obj['kind'] == 'object network' and len(obj['members']) == 1:
                toks = obj['members'][0].split()
                if toks[0] == 'host' and len(toks) > 1:
                    return make_net(toks[1]) or 'unknown'
                if toks[0] == 'subnet' and len(toks) > 2:
                    return make_net(toks[1], toks[2]) or 'unknown'
        return 'unknown'
    if re.match(r'^\d+\.\d+\.\d+\.\d+(?:/\d+)?$', a):
        return make_net(a) or 'unknown'
    return 'unknown'


def norm_port(p):
    """Rango de puertos (lo, hi) o 'unknown'."""
    p = (p or '').strip()
    if not p:
        return FULL_PORTS
    m = re.match(r'^=?\s*(\d+)$', p)
    if m:
        return (int(m.group(1)), int(m.group(1)))
    m = re.match(r'^(\d+)\s*[-:]\s*(\d+)$', p)
    if m:
        return (int(m.group(1)), int(m.group(2)))
    pn = port_number(p)
    if pn is not None:
        return (pn, pn)
    return 'unknown'


class NAce(object):
    """ACE normalizada para comparar coberturas."""
    __slots__ = ('proto', 'src_if', 'src', 'sport', 'dst_if', 'dst', 'dport', 'rule', 'action', 'index', 'permit',
                 'icmp_type', 'conditional')

    def __init__(self, dev, row, rule, index):
        self.conditional = bool(row.get('time_range'))
        self.proto = norm_proto(row.get('protocol'))
        self.icmp_type = (row.get('dst_port') or '').lower() if self.proto in ('icmp', 'icmp6') else ''
        self.src_if = (row.get('src_if') or '').lower()
        self.dst_if = (row.get('dst_if') or '').lower()
        self.src = norm_addr(dev, row.get('src'))
        self.dst = norm_addr(dev, row.get('dst'))
        self.sport = norm_port(row.get('src_port'))
        self.dport = norm_port(row.get('dst_port'))
        self.rule = rule
        self.action = (row.get('action') or '').lower()
        self.permit = self.action in ('permit', 'trust', 'pass', 'allow')
        self.index = index


def _addr_covers(b, a):
    if b == ANY:
        return True
    if a == ANY or a == 'unknown' or b == 'unknown':
        return False
    return a.subnet_of(b)


def _port_covers(b, a):
    if b == 'unknown' or a == 'unknown':
        return b == FULL_PORTS
    return b[0] <= a[0] and a[1] <= b[1]


def ace_covers(b, a):
    """True si la ACE b cubre por completo a la ACE a (interfaz, protocolo, redes, puertos)."""
    if a.proto == 'unknown' or b.proto == 'unknown' or getattr(b, 'conditional', False):
        return False
    if b.proto is not None and b.proto != a.proto:
        return False
    if b.icmp_type and b.icmp_type != a.icmp_type:
        return False  # ICMP de otro tipo (echo no cubre unreachable)
    if b.src_if and b.src_if != a.src_if:
        return False
    if b.dst_if and b.dst_if != a.dst_if:
        return False
    if not _addr_covers(b.src, a.src) or not _addr_covers(b.dst, a.dst):
        return False
    if b.proto is not None and b.proto in ('tcp', 'udp'):
        if not _port_covers(b.sport, a.sport) or not _port_covers(b.dport, a.dport):
            return False
    return True


def addr_domains(run, dev, addr, ifname, applied_if=None):
    """Dominios de una dirección de regla. Devuelve (dominios, fuentes)."""
    if addr == ANY:
        if ifname:
            d, s = iface_domain(run, dev, ifname)
            return {d}, {s}
        if applied_if:
            d, s = iface_domain(run, dev, applied_if)
            return {d}, {s}
        return all_domains(run, dev)
    if addr != 'unknown':
        dom = run.resolver.by_ip(addr)
        if dom:
            return {dom}, {'networks_map'}
        # Sin --networks: la red conectada de una interfaz con dominio conocido (--zones) que contiene la dirección
        for rec in dev.ifaces.values():
            n = iface_net(rec)
            if n is None or n.prefixlen >= 32 or rec['domain'] in (UNKNOWN_DOMAIN, ''):
                continue
            try:
                inside = addr.subnet_of(n) if hasattr(addr, 'subnet_of') else False
            except (TypeError, AttributeError):
                inside = False
            if inside:
                return {rec['domain']}, {rec['domain_source'] or 'red conectada'}
    if ifname:
        d, s = iface_domain(run, dev, ifname)
        return {d}, {s}
    return {UNKNOWN_DOMAIN}, {''}


def _first(values):
    if isinstance(values, list):
        return values[0] if values else ''
    return values or ''


def _acc_field(ar, *names):
    for n in names:
        if n in ar['fields']:
            return ar['fields'][n]
    return []


def _split_zone_list(values):
    out = []
    for v in values or []:
        for part in re.split(r'\s*,\s*', v):
            part = part.strip()
            if part and part.lower() != 'any':
                out.append(part)
    return out


def _acc_services(values):
    """'HTTPS (protocol 6, port 443)' -> [('tcp', 443, 443)]."""
    svcs = []
    for v in values or []:
        m = re.search(r'protocol\s+(\d+)(?:,\s*port\s+(\d+)(?:\s*-\s*(\d+))?)?', v)
        if m:
            proto = PROTOCOL_NUMBERS.get(m.group(1), m.group(1))
            if m.group(2):
                svcs.append((proto, int(m.group(2)), int(m.group(3) or m.group(2))))
            else:
                svcs.append((proto, 0, 65535))
            continue
        m = re.match(r'^(tcp|udp)\s*/\s*(\d+)(?:\s*-\s*(\d+))?', v.strip(), re.I)
        if m:
            svcs.append((m.group(1).lower(), int(m.group(2)), int(m.group(3) or m.group(2))))
    return svcs


def _acc_networks(values):
    """Valores de redes de access-control-config -> lista de redes literales."""
    nets = []
    for v in values or []:
        for tok in re.findall(r'\d+\.\d+\.\d+\.\d+(?:/\d+)?', v):
            nets.append(tok if '/' in tok else tok + '/32')
    return nets


def _new_view(dev, obj, name, category, action, ref_):
    return {'device_id': dev.device_id, 'platform': dev.platform, 'object': obj, 'name': name,
            'category': category, 'action': action, 'is_permit': False, 'aces': [], 'acl_rows': [], 'parents': [],
            'policy': '', 'section': '', 'order': 0, 'rule_id': '', 'src_zones': [], 'dst_zones': [],
            'src_networks': [], 'dst_networks': [], 'dst_ports': [], 'logging': None, 'ips_policy': '',
            'hits_acl': None, 'hits_policy': None, 'has_counters': False, 'src_domains': set(),
            'dst_domains': set(), 'domain_sources': set(), 'services': [], 'ref': ref_, 'shadowed_by': [],
            'shadow_kind': '', 'any_any_ip': False, 'acl_action': ''}


def _finish_view_domains(run, dev, v, applied_if=None):
    """Calcula dominios y servicios de una vista a partir de zonas o de sus ACE."""
    srcs = set()
    if v['src_zones']:
        for z in v['src_zones']:
            d, s = iface_domain(run, dev, z)
            v['src_domains'].add(d)
            srcs.add(s)
    if v['dst_zones']:
        for z in v['dst_zones']:
            d, s = iface_domain(run, dev, z)
            v['dst_domains'].add(d)
            srcs.add(s)
    for a in v['aces']:
        if not v['src_zones']:
            d, s = addr_domains(run, dev, a.src, a.src_if, applied_if)
            v['src_domains'] |= d
            srcs |= s
        if not v['dst_zones']:
            d, s = addr_domains(run, dev, a.dst, a.dst_if)
            v['dst_domains'] |= d
            srcs |= s
        if a.proto in ('tcp', 'udp') and a.dport not in (FULL_PORTS, 'unknown'):
            v['services'].append((a.proto, a.dport[0], a.dport[1]))
        if a.proto is None and a.src == ANY and a.dst == ANY:
            v['any_any_ip'] = True
    if not v['aces'] and not v['src_domains']:
        v['src_domains'] |= all_domains(run, dev)[0]
    if not v['aces'] and not v['dst_domains']:
        v['dst_domains'] |= all_domains(run, dev)[0]
    v['domain_sources'] = srcs
    v['services'] = sorted(set(v['services']))


def build_ftd_views(run, dev):
    """Une la ACL CSM_FW_ACL_ (rule-id) con show access-control-config (por nombre de regla)."""
    acl_name = None
    for name in dev.acl_meta:
        if name.startswith('CSM_FW_ACL_'):
            acl_name = name
    meta = dev.acl_meta.get(acl_name, {}) if acl_name else {}
    rows = [r for r in dev.acl_rows if r['acl'] == acl_name] if acl_name else []
    sections = meta.get('rule_sections', {})
    names = meta.get('rule_names', {})
    acc = dev.acc or {'rules': []}
    acc_by_name = collections.OrderedDict((r['name'], r) for r in acc.get('rules', []))
    matched = set()
    views = collections.OrderedDict()
    for idx, r in enumerate(rows):
        rid = r['rule_id']
        if not rid:
            continue
        v = views.get(rid)
        if v is None:
            sec = sections.get(rid, ('', ''))
            v = _new_view(dev, rid, names.get(rid, ''), 'user', '', r['ref'])
            v['rule_id'] = rid
            v['policy'], v['section'] = sec
            v['order'] = len(views) + 1
            views[rid] = v
        if r['row_type'] in ('ace', 'object_group_parent') and not v.get('_ref_ace'):
            v['ref'] = r['ref']   # evidencia: la primera ACE de la regla, no su remark
            v['_ref_ace'] = True
        if r['row_type'] == 'ace':
            if not r.get('inactive'):
                v['aces'].append(NAce(dev, r, rid, idx))
            v['acl_rows'].append(r)
        elif r['row_type'] == 'object_group_parent':
            v['parents'].append(r)
        if r['row_type'] != 'remark' and not v['acl_action']:
            v['acl_action'] = r['action']
    for rid, v in views.items():
        up = v['name'].upper()
        if v['section'] == 'prefilter' and (rid == '9998' or 'DEFAULT TUNNEL ACTION RULE' in up):
            v['category'] = 'prefilter_system'
        elif up == 'DEFAULT ACTION RULE':
            v['category'] = 'default'
        hits = [r['hitcnt'] for r in v['acl_rows'] if r.get('hitcnt') is not None]
        if hits:
            v['hits_acl'] = sum(hits)
            v['has_counters'] = True
        ar = acc_by_name.get(v['name'])
        if v['category'] == 'default':
            v['action'] = acc.get('default_action') or ('Block' if v['acl_action'] == 'deny' else v['acl_action'])
            v['logging'] = acc.get('default_logging') or None
            v['hits_policy'] = acc.get('default_hits')
            v['policy'] = v['policy'] or acc.get('policy', '')
        elif ar is not None:
            matched.add(v['name'])
            _apply_acc_rule(v, ar)
        else:
            v['action'] = v['acl_action']
    for name, ar in acc_by_name.items():
        if name in matched:
            continue
        v = _new_view(dev, name, name, 'user', '', ar['ref'])
        v['order'] = len(views) + 1
        _apply_acc_rule(v, ar)
        for sn in _acc_networks(_acc_field(ar, 'source networks')) or ['any']:
            for dn in _acc_networks(_acc_field(ar, 'destination networks')) or ['any']:
                for svc in _acc_services(_acc_field(ar, 'destination ports')) or [(None, 0, 65535)]:
                    row = {'protocol': svc[0] or 'ip', 'src': sn, 'dst': dn, 'action': 'permit' if
                           v['action'].lower() in ('allow', 'trust') else 'deny',
                           'dst_port': '' if svc[0] is None else '%d-%d' % (svc[1], svc[2])}
                    v['aces'].append(NAce(dev, row, name, 10 ** 6 + v['order']))
        views['acc:' + name] = v
    for v in views.values():
        v['policy'] = v['policy'] or acc.get('policy', '')
        v['is_permit'] = v['action'].lower() in ('allow', 'trust', 'permit', 'fastpath')
        _finish_view_domains(run, dev, v)
        if v['hits_policy'] is not None and v['hits_acl'] is not None and v['hits_policy'] != v['hits_acl']:
            run.counter_notes.append((dev.device_id, v['object'], 'Rule Hits=%s, ACL=%s' % (v['hits_policy'], v['hits_acl'])))
        parent_hits = [p['hitcnt'] for p in v['parents'] if p.get('hitcnt') is not None]
        if parent_hits and v['hits_acl'] is not None:
            children = sum(r['hitcnt'] or 0 for r in v['acl_rows'] if r.get('parent') is not None)
            if sum(parent_hits) != children:
                run.counter_notes.append((dev.device_id, v['object'], 'hitcnt padre=%s, suma ACE=%s'
                                          % (sum(parent_hits), children)))
    return list(views.values())


def _apply_acc_rule(v, ar):
    v['action'] = _first(_acc_field(ar, 'action'))
    v['section'] = v['section'] or ar.get('section', '')
    v['src_zones'] = _split_zone_list(_acc_field(ar, 'source zones', 'source zone'))
    v['dst_zones'] = _split_zone_list(_acc_field(ar, 'destination zones', 'destination zone'))
    v['src_networks'] = _acc_field(ar, 'source networks')
    v['dst_networks'] = _acc_field(ar, 'destination networks')
    v['dst_ports'] = _acc_field(ar, 'destination ports')
    v['logging'] = ar['logging'] or None
    v['ips_policy'] = _first(_acc_field(ar, 'intrusion policy'))
    v['hits_policy'] = to_int(_first(_acc_field(ar, 'rule hits')))
    v['acc_ref'] = ar['ref']


ACE_EXPANSION_CAP = 512


def _objects_index(dev):
    idx = dev.__dict__.get('_obj_idx')
    if idx is None:
        idx = {}
        for o in dev.objects:
            idx.setdefault(o['name'], []).append(o)
        dev.__dict__['_obj_idx'] = idx
    return idx


def resolve_network_object(dev, name, depth=0):
    """Redes (CIDR) de un 'object network' u 'object-group network'; None si no se puede resolver."""
    if depth > 8:
        return None
    out = []
    found = False
    for o in _objects_index(dev).get(name, []):
        if o['kind'] not in ('object network', 'object-group network'):
            continue
        found = True
        for m in o['members']:
            t = m.split()
            if not t or t[0] in ('description', 'nat'):
                continue
            if t[0] == 'network-object':
                t = t[1:]
            if not t:
                continue
            if t[0] == 'host' and len(t) > 1 and is_ipv4(t[1]):
                out.append(t[1] + '/32')
            elif t[0] == 'subnet' and len(t) > 2:
                net = make_net(t[1], t[2])
                if net is None:
                    return None
                out.append(str(net))
            elif is_ipv4(t[0]) and len(t) > 1 and is_ipv4(t[1]):
                net = make_net(t[0], t[1])
                if net is None:
                    return None
                out.append(str(net))
            elif t[0] == 'range' and len(t) > 2 and is_ipv4(t[1]) and is_ipv4(t[2]):
                try:
                    out.extend(str(n) for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(t[1]),
                                                                                  ipaddress.IPv4Address(t[2])))
                except ValueError:
                    return None
            elif t[0] in ('object', 'group-object') and len(t) > 1:
                sub = resolve_network_object(dev, t[1], depth + 1)
                if sub is None:
                    return None
                out.extend(sub)
            elif ':' in t[0]:
                continue  # IPv6: fuera de alcance de las verificaciones IPv4
            else:
                return None  # fqdn u otro tipo: no se puede resolver
    return out if found else None


def _service_member(toks, default_proto):
    """'service-object tcp destination eq 23' / 'port-object eq 23' / 'service tcp destination eq 80'."""
    if toks[0] == 'port-object':
        port, _ = _take_port(toks, 1)
        return [(default_proto, port)] if port else None
    proto = toks[1].lower() if len(toks) > 1 else ''
    rest = toks[2:]
    port = ''
    if 'destination' in rest:
        i = rest.index('destination')
        port, _ = _take_port(rest, i + 1)
    elif rest and rest[0] in PORT_OPS:
        port, _ = _take_port(rest, 0)
    return [(proto, port)]


def resolve_service_object(dev, name, depth=0):
    """Servicios [(protocolo, puerto)] de un 'object service' u 'object-group service'; None si no se puede."""
    if depth > 8:
        return None
    out = []
    found = False
    for o in _objects_index(dev).get(name, []):
        if o['kind'] not in ('object service', 'object-group service'):
            continue
        found = True
        default_proto = (o.get('proto') or '').lower()
        for m in o['members']:
            t = m.split()
            if not t or t[0] == 'description':
                continue
            if t[0] in ('group-object',) or (t[0] == 'service-object' and len(t) > 2 and t[1] == 'object'):
                sub = resolve_service_object(dev, t[-1], depth + 1)
                if sub is None:
                    return None
                out.extend(sub)
            elif t[0] in ('port-object', 'service-object', 'service'):
                svc = _service_member(t, default_proto)
                if svc is None:
                    return None
                out.extend(svc)
    if not found:
        return None
    expanded = []
    for proto, port in out:
        for p in (('tcp', 'udp') if proto == 'tcp-udp' else (proto,)):
            expanded.append((p, port))
    return expanded


def expand_ace_row(dev, row, cap=ACE_EXPANSION_CAP):
    """Expande los object/object-group de una ACE de configuración en ACE literales (como show access-list).

    Si algún objeto no se puede resolver o la expansión supera el límite, se devuelve la ACE sin expandir.
    """
    if row.get('source') != 'config' and not any(str(row.get(k) or '').startswith(('object-group ', 'object '))
                                                 for k in ('src', 'dst', 'protocol', 'dst_port')):
        return [row]   # ACE literal (show access-list ya expandido)
    protos = [(row.get('protocol', ''), row.get('dst_port', ''))]
    proto = row.get('protocol', '')
    if proto.startswith(('object-group ', 'object ')):
        svc = resolve_service_object(dev, proto.split(None, 1)[1])
        if svc is None:
            return [row]
        protos = [(p, port or row.get('dst_port', '')) for p, port in svc]
    dport = row.get('dst_port', '')
    if dport.startswith('object-group '):
        ports = resolve_service_object(dev, dport.split(None, 1)[1])
        if ports is None:
            return [row]
        protos = [(p, port) for p, _x in protos for pp, port in ports if pp in ('', p, 'tcp-udp')]

    def addrs(a):
        if a.startswith(('object-group ', 'object ')):
            nets = resolve_network_object(dev, a.split(None, 1)[1])
            return nets if nets else None
        return [a]

    srcs, dsts = addrs(row.get('src', '')), addrs(row.get('dst', ''))
    if srcs is None or dsts is None or not protos:
        return [row]
    if len(protos) * len(srcs) * len(dsts) > cap:
        return [row]
    out = []
    for p, port in protos:
        for s in srcs:
            for d in dsts:
                new = dict(row)
                new.update({'protocol': p, 'dst_port': port, 'src': s, 'dst': d})
                out.append(new)
    return out


def build_asa_views(run, dev):
    """Una vista por línea de ACL aplicada (access-group) en ASA."""
    views = []
    for acl, meta in dev.acl_meta.items():
        if acl.startswith('CSM_FW_ACL_'):
            continue
        applied = meta.get('applied', [])
        if not applied and 'config' in dev.flags:
            continue
        if meta.get('control_plane'):
            continue  # ACL de control-plane: filtra tráfico hacia el equipo, no tráfico de tránsito
        rows = [r for r in dev.acl_rows if r['acl'] == acl]
        if any(r.get('acl_kind') == 'standard' for r in rows):
            continue   # ACL estándar (split tunnel, route-map): no filtra tráfico de tránsito
        by_line = collections.OrderedDict()
        for idx, r in enumerate(rows):
            if r['row_type'] == 'remark':
                continue
            by_line.setdefault(r['line'], []).append((idx, r))
        applied_ifs = [a.split(':', 1)[1] for a in applied if a.startswith('in:')]
        for line, items in by_line.items():
            first = items[0][1]
            v = _new_view(dev, '%s line %s' % (acl, line), '%s line %s' % (acl, line), 'user', first['action'],
                          first['ref'])
            v['acl'] = acl
            v['applied'] = applied
            v['order'] = line
            for idx, r in items:
                v['acl_rows'].append(r)
                if r['row_type'] == 'ace' and not r.get('inactive'):
                    for er in expand_ace_row(dev, r):
                        na = NAce(dev, er, v['object'], idx)
                        if applied_ifs and not na.src_if:
                            na.src_if = applied_ifs[0].lower()
                        v['aces'].append(na)
            parent = [r for _, r in items if r['row_type'] == 'object_group_parent']
            hits = [r['hitcnt'] for _, r in items if r['row_type'] == 'ace' and r.get('hitcnt') is not None]
            if parent and parent[0].get('hitcnt') is not None:
                v['hits_acl'] = parent[0]['hitcnt']
                v['has_counters'] = True
            elif hits:
                v['hits_acl'] = sum(hits)
                v['has_counters'] = True
            v['is_permit'] = first['action'] in ('permit', 'trust')
            _finish_view_domains(run, dev, v, applied_ifs[0] if applied_ifs else None)
            views.append(v)
    return views


def build_pf_views(run, dev):
    """Una vista por regla de filtrado de pfctl -s rules."""
    views = []
    for r in dev.pf_rules:
        obj = r['label'] or 'pf regla %d' % r['line']
        v = _new_view(dev, obj, r['label'], r['category'], r['action'], r['ref'])
        v['order'] = r['line']
        v['is_permit'] = r['action'] == 'pass'
        row = {'protocol': r['protocol'], 'src': r['src'], 'dst': r['dst'], 'src_port': r['src_port'],
               'dst_port': r['dst_port'], 'action': r['action'],
               'src_if': r['interface'] if r['direction'] in ('in', '') else '',
               'dst_if': r['interface'] if r['direction'] == 'out' else ''}
        na = NAce(dev, row, obj, r['line'])
        if r['src'].startswith('<') or r['src'] in ('self',):
            na.src = 'unknown'
        if r['dst'].startswith('<') or r['dst'] in ('self',):
            na.dst = 'unknown'
        v['aces'].append(na)
        v['src_zones'] = [r['interface']] if r['interface'] and r['direction'] in ('in', '') and na.src == ANY else []
        v['pf'] = r
        _finish_view_domains(run, dev, v)
        views.append(v)
    return views


# =============================================================================
# 1.4.0 (ConfigParser 1.1.0): POLÍTICAS ACP DEL FMC (PDF) EN LAS VERIFICACIONES
# =============================================================================
# Cada política que llega en un PDF "Access Control Policy Report" se evalúa una vez, en un equipo virtual
# acp-<política> (plataforma cisco_fmc_acp), con las mismas verificaciones de firewall que show
# access-control-config (docs/ARQUITECTURA.md §13, D11-D19). El manejador externo entrega la política normalizada
# (motor/acp_politica.py) con politicas(carga); sin manejadores con politicas(), nada de esto se ejecuta.

ACP_PLATFORM = 'cisco_fmc_acp'
ACP_PLATFORM_SOURCE = 'PDF ACP'
ACP_DISABLED_NOTE = 'regla marcada como deshabilitada en su nombre'
ACP_NA_REASON = 'no aplica: equipo virtual de una política ACP (PDF); sin datos de plataforma'
ACP_NA_FLOWS = 'no aplica: equipo virtual de una política ACP (PDF); los eventos se evalúan en sus equipos destino'


def acp_ref(par):
    """(archivo, página) -> 'archivo.pdf:p.N' (en las referencias del PDF la "línea" es la página)."""
    archivo, pagina = par
    return '%s:p.%s' % (archivo, pagina) if pagina not in (None, '') else archivo


def _acp_note(info, text):
    if not info.message:
        info.message = text[:1].upper() + text[1:]
    elif info.message.rstrip().endswith('.'):
        info.message = '%s %s%s.' % (info.message.rstrip(), text[:1].upper(), text[1:])
    else:
        info.message = '%s; %s' % (info.message, text)


def _acp_device_id(run, politica, taken):
    """acp-<política> en minúsculas; con seudonimización, la política ya seudonimizada (un nombre de archivo de
    export/ nunca lleva una IPv4 real)."""
    name = politica or 'sin-nombre'
    key = getattr(run, 'pseudo_key', None)
    if key is not None:
        name = Pseudonymizer(key).apply(name)
    base = 'acp-' + (re.sub(r'[^a-z0-9._-]+', '-', name.lower()).strip('-.') or 'sin-nombre')
    did, n = base, 1
    while did in taken:
        n += 1
        did = '%s-%d' % (base, n)
    return did


def _acp_cli_device(run, pol):
    """D13: FTD capturado (cisco_ftd) cuyo hostname coincide con un destino de la política y que trae show
    access-control-config de la misma política. Devuelve su device_id o ''."""
    dests = set(host_key(d) for d in pol['destinos'] if d)
    name = (pol['politica'] or '').strip().lower()
    if not name or not dests:
        return ''
    for did in sorted(run.registry):
        dev = run.registry[did]
        if getattr(dev, 'acp', None) is not None or not dev.acc:
            continue
        if determine_platform(dev) != 'cisco_ftd':
            continue
        if (dev.acc.get('policy') or '').strip().lower() != name:
            continue
        names = set([did, host_key(run.display_names.get(did, '')), host_key(dev.facts.get('config_hostname', ''))])
        if names & dests:
            return did
    return ''


def register_acp_policies(run):
    """D12 y D13 sobre las cargas de los manejadores con politicas(); registra un equipo virtual por política
    evaluada. Se llama después de procesar todos los archivos y antes de finalize_device."""
    run.acp_status = []
    cands = []
    for e in run.external:
        fn = getattr(e['handler'], 'politicas', None)
        if fn is None:
            continue
        pol = fn(e['carga'])
        if pol is None:
            e['evaluacion'] = 'no se evalúa: validación ERROR'
            _acp_note(e['info'], 'política no evaluada (validación ERROR)')
            run.acp_status.append((e['info'].name, '', 'no evaluada: validación ERROR'))
            continue
        cands.append((e, pol))
    groups = collections.OrderedDict()
    for e, pol in sorted(cands, key=lambda x: x[0]['info'].name):
        groups.setdefault(((pol['politica'] or '').lower(), (pol['dominio'] or '').lower()), []).append((e, pol))
    taken = set(run.registry)
    for _k, items in groups.items():
        # clave_version (de acp_politica): Last Modified, si no la fecha de creación del PDF; empate: archivo
        ranked = sorted(items, key=lambda x: x[1]['clave_version'])
        win_e, win = ranked[-1]
        basis = win['base_version']
        for e, pol in ranked[:-1]:
            e['evaluacion'] = 'reemplazada por %s' % win_e['info'].name
            _acp_note(e['info'], 'política no evaluada: reemplazada por %s (más reciente según %s)'
                      % (win_e['info'].name, basis))
            run.acp_status.append((e['info'].name, pol['politica'], 'reemplazada por %s' % win_e['info'].name))
        cli = _acp_cli_device(run, win)
        if cli:
            msg = 'no se evalúa: la CLI de %s trae la misma política (show access-control-config)' % cli
            win_e['evaluacion'] = msg
            _acp_note(win_e['info'], 'política no evaluada: la CLI de %s trae la misma política (show '
                      'access-control-config); gana la CLI' % cli)
            run.acp_status.append((win_e['info'].name, win['politica'], msg))
            continue
        dev = DeviceData()
        dev.device_id = _acp_device_id(run, win['politica'], taken)
        taken.add(dev.device_id)
        dev.acp = win
        dev.source_files.add(win_e['info'].name)
        dev.facts['hostname_source'] = 'PDF ACP (Name)'
        dev.facts['platform_source'] = ACP_PLATFORM_SOURCE
        dev.facts['platform_validated'] = 'si'
        dev.facts['manager'] = {'host': 'FMC', 'version': '', 'registration': ''}
        for o in win['objetos']:
            dev.objects.append({'kind': o['kind'], 'name': o['name'], 'members': o['members'],
                                'ref': acp_ref((win['archivo'], o['pagina']))})
        run.registry[dev.device_id] = dev
        run.display_names[dev.device_id] = win['politica']
        win_e['info'].devices.add(dev.device_id)
        win_e['evaluacion'] = 'evaluada como %s' % dev.device_id
        _acp_note(win_e['info'], 'política evaluada como el equipo virtual %s' % dev.device_id)
        run.acp_status.append((win_e['info'].name, win['politica'], 'evaluada como %s' % dev.device_id))


def finalize_acp_device(run, dev):
    """Campos de devices.csv del equipo virtual de una política ACP."""
    dev.platform = ACP_PLATFORM
    dev.hostname = dev.acp['politica']
    dev.model = ''
    dev.sw_version = ''
    dev.lina_version = ''
    dev.serials = []
    dev.config_complete = False


def _acp_zone_domains(run, dev, zone):
    """Dominio de una zona del PDF: mapa del equipo virtual, de cada destino y '*'; luego heurística (INFERIDO).
    Devuelve (dominios, fuente); dominios vacío si la zona no resuelve."""
    z = zone.lower()
    rows = run.resolver.zones
    for dom_dev, nm, dom in rows:
        if dom_dev == dev.device_id and nm == z:
            return {dom}, 'zones_map'
    dests = [host_key(d) for d in dev.acp['destinos']]
    found = set(dom for dom_dev, nm, dom in rows if dom_dev in dests and nm == z)
    if found:
        return found, 'zones_map'
    for dom_dev, nm, dom in rows:
        if dom_dev == '*' and nm == z:
            return {dom}, 'zones_map'
    dom = domain_heuristic(zone)
    if dom:
        return {dom}, 'INFERIDO'
    return set(), ''


def _acp_net_domains(run, conj):
    """Dominios de un conjunto de redes del PDF por networks_map (any y lo no resuelto: DESCONOCIDO)."""
    doms, srcs = set(), set()
    if conj.any or conj.unknown or not conj.elementos:
        doms.add(UNKNOWN_DOMAIN)
    for n in conj.elementos:
        d = run.resolver.by_ip(n)
        if d:
            doms.add(d)
            srcs.add('networks_map')
        else:
            doms.add(UNKNOWN_DOMAIN)
    return doms, srcs


def _acp_side_domains(run, dev, zonas, redes):
    doms, srcs = set(), set()
    if zonas.elementos and not zonas.any:
        by_net = False
        for z in zonas.elementos:
            d, s = _acp_zone_domains(run, dev, z)
            if d:
                doms |= d
                srcs.add(s)
            else:
                by_net = True
        if zonas.unknown:
            by_net = True
        if by_net:
            d, s = _acp_net_domains(run, redes)
            doms |= d
            srcs |= s
    else:
        doms, srcs = _acp_net_domains(run, redes)
    return doms, srcs


def _acp_services(dports, sports):
    """[(proto, sport, dport, icmp_type)] de los puertos de una regla; 'unknown' si algo no se resolvió."""
    out = []
    if dports.unknown or sports.unknown:
        out.append('unknown')
    d = [] if dports.any else dports.elementos
    s = [] if sports.any else sports.elementos

    def icmp(p):
        return '' if (p[1], p[2]) == FULL_PORTS else str(p[1])

    if dports.any and sports.any:
        out.append((None, FULL_PORTS, FULL_PORTS, ''))
    elif dports.any:
        for p in s:
            out.append((p[0], (p[1], p[2]) if p[0] in ('tcp', 'udp') else FULL_PORTS, FULL_PORTS, ''))
    elif sports.any:
        for p in d:
            if p[0] in ('icmp', 'icmp6'):
                out.append((p[0], FULL_PORTS, FULL_PORTS, icmp(p)))
            else:
                out.append((p[0], FULL_PORTS, (p[1], p[2]) if p[0] in ('tcp', 'udp') else FULL_PORTS, ''))
    else:
        for q in s:
            for p in d:
                if p[0] == q[0]:
                    out.append((p[0], (q[1], q[2]), (p[1], p[2]), ''))
        if not any(x != 'unknown' for x in out):
            out.append('unknown')
    return out


def build_acp_views(run, dev):
    """Vistas de las reglas de una política ACP del PDF (D11-D16), reutilizando _new_view, NAce y los dominios."""
    pol = dev.acp
    views = []
    index = 0
    for r in pol['reglas']:
        num = r['numero']
        obj = str(num) if num is not None else r['nombre']
        v = _new_view(dev, obj, r['nombre'], 'user', r['accion'], acp_ref(r['referencia']))
        v['acp'] = r
        v['rule_id'] = obj
        v['policy'] = pol['politica']
        v['section'] = r['seccion']
        v['order'] = num if num is not None else len(views) + 1
        v['src_zones'] = list(r['zonas_origen'].elementos)
        v['dst_zones'] = list(r['zonas_destino'].elementos)
        v['logging'] = dict(r['registro'])
        v['ips_policy'] = r['politica_intrusion']
        v['is_permit'] = r['tipo_accion'] == 'permit'
        sd, ss = _acp_side_domains(run, dev, r['zonas_origen'], r['redes_origen'])
        dd, ds = _acp_side_domains(run, dev, r['zonas_destino'], r['redes_destino'])
        v['src_domains'], v['dst_domains'], v['domain_sources'] = sd, dd, ss | ds
        svcs = []
        for p in ([] if r['puertos_destino'].any else r['puertos_destino'].elementos):
            if p[0] in ('tcp', 'udp') and (p[1], p[2]) != FULL_PORTS:
                svcs.append((p[0], p[1], p[2]))
        v['services'] = sorted(set(svcs))
        v['any_any_ip'] = (v['is_permit'] and r['redes_origen'].es_any() and r['redes_destino'].es_any() and
                           r['puertos_origen'].es_any() and r['puertos_destino'].es_any() and not r['capa7'])
        v['acp_cap'] = False
        if not r['disable']:
            szs = [z.lower() for z in r['zonas_origen'].elementos] if not r['zonas_origen'].any else ['']
            dzs = [z.lower() for z in r['zonas_destino'].elementos] if not r['zonas_destino'].any else ['']
            if r['zonas_origen'].unknown:
                szs.append('unknown')
            if r['zonas_destino'].unknown:
                dzs.append('unknown')

            def addrs(c):
                out = [ANY] if c.any else list(c.elementos)
                if c.unknown:
                    out.append('unknown')
                return out

            srcs, dsts = addrs(r['redes_origen']), addrs(r['redes_destino'])
            services = _acp_services(r['puertos_destino'], r['puertos_origen'])
            total = len(szs) * len(dzs) * len(srcs) * len(dsts) * len(services)
            if total > ACE_EXPANSION_CAP:
                v['acp_cap'] = True
            else:
                action = {'permit': 'permit', 'deny': 'deny'}.get(r['tipo_accion'], r['tipo_accion'])
                cond = bool(r['capa7']) or r['tipo_accion'] != 'permit' and r['tipo_accion'] != 'deny'
                for sz in szs:
                    for dz in dzs:
                        for sa in srcs:
                            for da in dsts:
                                for svc in services:
                                    index += 1
                                    a = NAce(dev, {}, obj, index)
                                    a.src_if, a.dst_if, a.src, a.dst = sz, dz, sa, da
                                    a.action, a.permit, a.conditional = action, action == 'permit', cond
                                    unknown = 'unknown' in (sz, dz, sa, da) or svc == 'unknown'
                                    if unknown:
                                        a.proto = 'unknown'   # lo no resuelto nunca cubre ni es cubierto (D15)
                                    else:
                                        a.proto, a.sport, a.dport, a.icmp_type = svc
                                    v['aces'].append(a)
        views.append(v)
    return views


def acp_policy_row(v):
    """Fila de policy_rules de una regla del PDF: valores originales unidos con '; ', sin contadores (hits_*
    vacíos) y source_ref = archivo.pdf:p.N."""
    r = v['acp']
    o = r['originales']
    lg = v['logging'] or {}
    return {'device_id': v['device_id'], 'policy': v['policy'], 'section': v['section'], 'order': v['order'],
            'rule_id': v['rule_id'], 'rule_name': v['name'], 'category': v['category'], 'action': v['action'],
            'src_zones': o.get('Source Zones', '') or 'any', 'dst_zones': o.get('Destination Zones', '') or 'any',
            'src_domains': sorted(v['src_domains']), 'dst_domains': sorted(v['dst_domains']),
            'src_networks': o.get('Source Networks', '') or 'any',
            'dst_networks': o.get('Destination Networks', '') or 'any',
            'dst_ports': o.get('Destination Ports', '') or 'any',
            'log_dc': lg.get('dc', ''), 'log_begin': lg.get('begin', ''), 'log_end': lg.get('end', ''),
            'ips_policy': v['ips_policy'], 'hits_acl': None, 'hits_policy': None, 'shadowed_by': v['shadowed_by'],
            'source_ref': v['ref']}


def acp_check_reason(dev, views, check):
    """Motivo de cobertura del equipo virtual (D14: cuántas reglas "(disable)"; el PDF no trae el estado)."""
    n = len(views)
    dis = sum(1 for v in views if v['acp']['disable'])
    base = 'evaluada desde el PDF (%d reglas' % n
    if dis:
        base += '; %d marcada(s) "(disable)" en su nombre, evaluada(s) con severidad informativa: el PDF no ' \
                'indica si la regla está habilitada' % dis
    if check == 'FW-03':
        cap = sum(1 for v in views if v.get('acp_cap'))
        if dis:
            base += '; las marcadas "(disable)" no participan en el sombreado'
        if cap:
            base += '; %d fuera por superar %d combinaciones de zona, red y servicio' % (cap, ACE_EXPANSION_CAP)
    return base + ')'


def build_rule_views(run, dev):
    if dev.platform == ACP_PLATFORM:
        return build_acp_views(run, dev)
    if dev.platform == 'cisco_ftd':
        return build_ftd_views(run, dev)
    if dev.platform == 'cisco_asa':
        return build_asa_views(run, dev)
    if dev.platform == 'pfsense':
        return build_pf_views(run, dev)
    return []


def compute_shadowing(views):
    """FW-03: una regla de usuario cuyas ACE efectivas están todas cubiertas por ACE anteriores de otra regla."""
    all_aces = []
    for v in views:
        for a in v['aces']:
            all_aces.append((a.index, a, v))
    all_aces.sort(key=lambda x: x[0])
    for v in views:
        if v['category'] != 'user' or not v['aces']:
            continue
        coverers = []
        ok = True
        for a in v['aces']:
            found = None
            for idx, b, bv in all_aces:
                if idx >= a.index:
                    break
                if bv is v or bv.get('acl') != v.get('acl'):
                    continue
                if ace_covers(b, a):
                    found = bv
                    break
            if found is None:
                ok = False
                break
            coverers.append(found)
        if ok and coverers:
            names = []
            same = True
            for c in coverers:
                if c['object'] not in names:
                    names.append(c['object'])
                if c['is_permit'] != v['is_permit']:
                    same = False
            v['shadowed_by'] = names
            v['shadow_kind'] = 'redundante' if same else 'conflicto'


# =============================================================================
# VERIFICACIONES (sección 11)
# =============================================================================

def _pairs_cross(src, dst):
    return any(s != d for s in src for d in dst)


def _unknown_involved(*sets):
    return any(UNKNOWN_DOMAIN in s for s in sets)


def _domain_note(v):
    notes = []
    if _unknown_involved(v['src_domains'], v['dst_domains']):
        notes.append('dominio DESCONOCIDO: se aplicó la severidad menor')
    if 'INFERIDO' in v['domain_sources']:
        notes.append('dominio INFERIDO por nombre')
    return '; '.join(notes)


def _lower_severity(sev):
    i = SEVERITIES.index(sev)
    return SEVERITIES[min(i + 1, len(SEVERITIES) - 1)]


# =============================================================================
# v1.2.0: VERIFICACIONES NUEVAS Y AYUDAS (sección 4)
# =============================================================================

NON_PUBLIC_NETS = [ipaddress.IPv4Network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
                                                       '100.64.0.0/10', '169.254.0.0/16', '127.0.0.0/8',
                                                       '0.0.0.0/8')]


def is_public_ipv4(ip):
    """IPv4 pública: fuera de RFC 1918, RFC 6598, enlace local y loopback (las de documentación cuentan como públicas)."""
    try:
        a = ipaddress.IPv4Address(str(ip).split('/')[0])
    except ValueError:
        return False
    if a.is_multicast or a.is_unspecified:
        return False
    return not any(a in n for n in NON_PUBLIC_NETS)


def _default_next_hops(dev):
    out = []
    for r in dev.routes:
        if r['prefix'] == '0.0.0.0' and str(r['prefix_len']) == '0' and is_ipv4(r['next_hop'] or ''):
            out.append((r['next_hop'], r['interface']))
    return out


def iface_net(rec):
    if not rec['ipv4'] or rec['prefix_len'] in ('', None):
        return None
    try:
        return ipaddress.IPv4Network('%s/%s' % (rec['ipv4'], rec['prefix_len']), strict=False)
    except ValueError:
        return None


def is_external_iface(run, dev, name):
    """Interfaz EXTERNAL por dominio (mapas), por dirección pública o porque contiene el next-hop por defecto.

    Devuelve (bool, motivo).
    """
    rec = dev.iface_by_nameif(name) or dev.ifaces.get(iface_key(name))
    dom, src = iface_domain(run, dev, name) if name else (UNKNOWN_DOMAIN, '')
    if dom == 'EXTERNAL':
        return True, 'dominio EXTERNAL'
    if src in ('zones_map', 'networks_map') and dom != UNKNOWN_DOMAIN:
        return False, ''   # el mapa del usuario dice que la interfaz no es EXTERNAL: se respeta
    if rec is None:
        return False, ''
    if rec['ipv4'] and is_public_ipv4(rec['ipv4']):
        return True, 'IP pública %s' % rec['ipv4']
    net = iface_net(rec)
    for nh, via in _default_next_hops(dev):
        if net is not None and ipaddress.IPv4Address(nh) in net:
            return True, 'contiene el next-hop de la ruta por defecto (%s)' % nh
        if via and via.lower() in ((rec['nameif'] or '').lower(), rec['interface'].lower()):
            return True, 'interfaz de la ruta por defecto'
    return False, ''


# --- EdgeOS: interfaces, firewall y servicios desde 'show configuration commands' -----------

EDGE_IF_TYPES = ('ethernet', 'bonding', 'switch', 'wireguard', 'vti', 'openvpn', 'tunnel', 'pseudo-ethernet',
                 'l2tpv3', 'bridge', 'loopback')


def edgeos_model(dev):
    """Interfaces (dirección y firewall in/out/local), firewalls con sus reglas y puertos de servicio."""
    m = {'ifaces': collections.OrderedDict(), 'firewalls': collections.OrderedDict(), 'ssh_port': 22,
         'gui_ports': set([443]), 'snmp': False, 'refs': {},
         'groups': {'address-group': collections.OrderedDict(), 'network-group': collections.OrderedDict(),
                    'port-group': collections.OrderedDict()}}
    for cb in dev.config_blocks:
        if cb.get('family') != 'edgeos':
            continue
        for ln, text in cb['lines']:
            toks = _split_quoted(text.strip()) if text.startswith('set ') else []
            if len(toks) < 3:
                continue
            r = ref(cb['file'], ln)
            if toks[1] == 'interfaces' and len(toks) >= 4 and toks[2] in EDGE_IF_TYPES:
                name = toks[3]
                rest = toks[4:]
                if rest[:1] == ['vif'] and len(rest) >= 2:
                    name, rest = '%s.%s' % (name, rest[1]), rest[2:]
                if rest[:1] == ['pppoe'] and len(rest) >= 2:
                    name, rest = 'pppoe%s' % rest[1], rest[2:]
                e = m['ifaces'].setdefault(name, {'type': toks[2], 'addresses': [], 'fw': {}, 'ref': r,
                                                  'description': ''})
                if rest[:1] == ['address'] and len(rest) > 1:
                    e['addresses'].append(rest[1])
                elif rest[:1] == ['description'] and len(rest) > 1:
                    e['description'] = rest[1]
                elif rest[:1] == ['firewall'] and len(rest) >= 4 and rest[1] in ('in', 'out', 'local') and \
                        rest[2] == 'name':
                    e['fw'][rest[1]] = rest[3]
            elif toks[1] == 'firewall' and len(toks) >= 6 and toks[2] == 'group' and toks[3] in m['groups'] and \
                    toks[5] in ('address', 'network', 'port') and len(toks) > 6:
                m['groups'][toks[3]].setdefault(toks[4], []).append(toks[6])
            elif toks[1] == 'firewall' and len(toks) >= 4 and toks[2] == 'name':
                fw = m['firewalls'].setdefault(toks[3], {'rules': collections.OrderedDict(), 'default': '',
                                                         'ref': r})
                rest = toks[4:]
                if rest[:1] == ['default-action'] and len(rest) > 1:
                    fw['default'] = rest[1]
                elif rest[:1] == ['rule'] and len(rest) >= 3:
                    rule = fw['rules'].setdefault(rest[1], {'action': '', 'dport': '', 'src': '', 'proto': '',
                                                            'disabled': False, 'states': set(), 'ref': r,
                                                            'src_groups': [], 'dport_groups': []})
                    k = rest[2:]
                    if k[:1] == ['action'] and len(k) > 1:
                        rule['action'] = k[1]
                    elif k[:2] == ['destination', 'port'] and len(k) > 2:
                        rule['dport'] = k[2]
                    elif k[:2] == ['source', 'address'] and len(k) > 2:
                        rule['src'] = k[2]
                    elif k[:2] == ['source', 'group'] and len(k) > 3:
                        rule['src_groups'].append((k[2], k[3]))
                    elif k[:2] == ['destination', 'group'] and len(k) > 3 and k[2] == 'port-group':
                        rule['dport_groups'].append(k[3])
                    elif k[:1] == ['protocol'] and len(k) > 1:
                        rule['proto'] = k[1]
                    elif k[:1] == ['disable']:
                        rule['disabled'] = True
                    elif k[:1] == ['state'] and len(k) > 2 and k[2] == 'enable':
                        rule['states'].add(k[1])
            elif toks[1] == 'service' and len(toks) >= 4:
                if toks[2] == 'ssh' and toks[3] == 'port' and len(toks) > 4 and toks[4].isdigit():
                    m['ssh_port'] = int(toks[4])
                elif toks[2] == 'gui' and toks[3] in ('https-port', 'http-port') and len(toks) > 4 and \
                        toks[4].isdigit():
                    m['gui_ports'].add(int(toks[4]))
                elif toks[2] == 'snmp':
                    m['snmp'] = True
            elif toks[1] == 'zone-policy':
                for t in toks:
                    m['refs'][t] = r
                zp = m.setdefault('_zones', {'ifs': collections.defaultdict(list), 'local': set(), 'from': {}})
                if len(toks) >= 6 and toks[2] == 'zone' and toks[4] == 'interface':
                    zp['ifs'][toks[3]].append(toks[5])
                elif len(toks) >= 5 and toks[2] == 'zone' and toks[4] == 'local-zone':
                    zp['local'].add(toks[3])
                elif len(toks) >= 9 and toks[2] == 'zone' and toks[4] == 'from' and toks[6:8] == ['firewall', 'name']:
                    zp['from'][(toks[3], toks[5])] = toks[8]
    zp = m.get('_zones')
    if zp:
        # zone-policy: una zona con política hacia la zona local equivale al firewall local de sus interfaces
        for (to_zone, from_zone), fw in zp['from'].items():
            if to_zone in zp['local']:
                for ifn in zp['ifs'].get(from_zone, []):
                    if ifn in m['ifaces']:
                        m['ifaces'][ifn]['fw'].setdefault('local', fw)
    return m


def _port_list(text):
    out = set()
    for part in str(text or '').split(','):
        part = part.strip()
        mm = re.match(r'^(\d+)-(\d+)$', part)
        if mm:
            a, b = int(mm.group(1)), int(mm.group(2))
            if b - a <= 70000:
                out.update(range(a, b + 1))
        else:
            p = port_number(part) if part else None
            if p is not None:
                out.add(p)
    return out


def _edge_is_lan_or_tunnel(name, e):
    if e['type'] in ('wireguard', 'vti', 'openvpn', 'tunnel', 'l2tpv3'):
        return True
    if e['type'] == 'loopback':
        return False
    addrs = [a for a in e['addresses'] if re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', a)]
    return bool(addrs) and not any(is_public_ipv4(a) for a in addrs)


def _edge_is_wan(name, e, dev):
    """WAN de un EdgeOS: IP pública, PPPoE, DHCP o descripción WAN/Internet/ISP.

    No se usa la ruta por defecto: en un router interno apunta hacia el núcleo, no hacia Internet.
    """
    if name.startswith('pppoe') or any(is_public_ipv4(a) for a in e['addresses'] if '.' in a) or \
            any(a == 'dhcp' for a in e['addresses']):
        return True
    return bool(re.search(r'\b(?:wan|internet|isp|inet)\b', e.get('description') or '', re.I))


def _sources_public(src):
    """Origen de una regla: vacío = cualquiera (público); lista: público si alguno lo es; grupo: no se evalúa."""
    if not src:
        return True
    if src.startswith('grupo') or src.startswith('!'):
        return False
    parts = [x.strip() for x in src.split(',') if x.strip()]
    return any(is_public_ipv4(x.split('/')[0]) for x in parts if re.match(r'^[\d./-]+$', x))


def _role_key(device_id):
    """Rol por nombre: el hostname sin el sufijo numérico final (r232 y r233 -> mismo rol)."""
    return re.sub(r'\d+$', '', device_id)


ADMIN_SNMP_PORT = 161
ESTABLISHED_SA = re.compile(r'^(?:conectado|established|ready|up|up-active|active|qm_idle|mm_active|instalada|'
                            r'installed|connected)$', re.I)
SA_PARSERS = ('parse_vpn_sessiondb_l2l', 'parse_crypto_ikev2_sa', 'parse_crypto_isakmp_sa', 'parse_crypto_session',
              'parse_crypto_ipsec_sa', 'parse_swanctl_sas', 'parse_edgeos_ipsec_sa', 'parse_ros_ipsec')


P2P_IFACE_RE = re.compile(r'^(?:vti|tun|tunnel|wg|ppp|pppoe|gre|l2tp|ipsec|openvpn|ovpn|vtun|dialer|virtual-ppp)',
                          re.I)


def _parse_handshake(state):
    m = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', state or '')
    if not m:
        return None
    try:
        return datetime.datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S')
    except ValueError:
        return None


ACL_REF_KEYWORDS = frozenset(['access-group', 'access-class', 'address', 'list', 'access-list', 'value', 'filter',
                              'distribute-list', 'traffic-filter', 'boundary', 'access', 'ro', 'rw', 'acl',
                              'vpn-filter', 'source-list', 'permit-list', 'deny-list', 'rx'])
_ACL_REF_FREE_RE = re.compile(r'^(?:description|remark|name|names|banner|alias|nameif|hostname|interface)\b', re.I)


def _acl_names_and_refs(dev):
    """Nombres de ACL definidos y líneas de la configuración que los referencian (fuera de su definición)."""
    defined = collections.OrderedDict()
    refs = collections.defaultdict(list)
    kinds = {}
    lines = []
    for cb in dev.config_blocks:
        if cb.get('family') not in ('cisco', None):
            continue
        for ln, text in cb['lines']:
            s = text.strip()
            toks = s.split()
            if len(toks) >= 2 and toks[0] == 'access-list' and toks[1] not in ('alert-interval', 'deny-flow-max'):
                defined.setdefault(toks[1], ref(cb['file'], ln))
                if toks[1].isdigit() and (1 <= int(toks[1]) <= 99 or 1300 <= int(toks[1]) <= 1999):
                    kinds[toks[1]] = 'standard'
                elif len(toks) > 2 and toks[2] == 'standard':
                    kinds[toks[1]] = 'standard'
            elif toks[:2] == ['ip', 'access-list'] and len(toks) >= 4:
                defined.setdefault(toks[3], ref(cb['file'], ln))
                kinds[toks[3]] = toks[2]
            else:
                lines.append((s, ref(cb['file'], ln)))
    names = set(defined)
    for s, r in lines:
        if not s or s.startswith('!') or _ACL_REF_FREE_RE.match(s):
            continue
        toks = re.split(r'[\s,]+', s)
        low = [x.lower() for x in toks]
        for i, tok in enumerate(toks):
            # Una referencia es el nombre justo después de una palabra que remite a una ACL (access-group,
            # access-class, match address, snmp-server community ... RO <acl>, split-tunnel ... value <acl>), o después
            # de otra ACL de la misma lista ('match ip address 101 102'): no un nameif, una descripción ni el número
            # de una VLAN con el mismo texto.
            if tok not in names or i == 0:
                continue
            j = i - 1
            while j > 0 and toks[j] in names:
                j -= 1
            prev = low[j]
            if prev in ACL_REF_KEYWORDS or (prev in ('name', 'peer', 'serve', 'serve-only', 'query-only') and
                                            'access-group' in low[:j]):
                refs[tok].append(r)
    dev.cfg['_acl_kinds'] = kinds
    return defined, refs


def rancid_without_snmp_community(dev):
    """Export RANCID sin líneas snmp-server community (RANCID las quita): referencias SNMP no verificables (C-06)."""
    rancid = False
    community = False
    for cb in dev.config_blocks:
        if cb['lines'] and RANCID_HEADER_RE.match(cb['lines'][0][1]):
            rancid = True
        for _ln, text in cb['lines']:
            if re.match(r'^\s*snmp-server\s+community\b', text):
                community = True
                break
    return rancid and not community


def _opt(opts, name, default):
    """Umbral de la línea de comandos: 0 es un valor válido (no se reemplaza por el valor por defecto)."""
    v = getattr(opts, name, None)
    return default if v is None else v


class CheckEngineV12(object):
    """Mezcla de métodos de verificación v1.2.0 (se agregan a CheckEngine)."""

    def clock(self, dev):
        """MG-11: show clock con '*' (hora no autoritativa) o desfase contra la hora de la corrida."""
        did = dev.device_id
        c = dev.facts.get('clock_info')
        if not c:
            self.cover(did, 'MG-11', False, 'sin show clock / date')
            return
        if not c.get('unsynced') and c.get('utc') is None:
            self.cover(did, 'MG-11', False, 'zona horaria %s no reconocida: no se calcula el desfase' % c.get('tz', ''))
            return
        self.cover(did, 'MG-11', True, 'evaluada')
        ntp_ok = bool(dev.cfg['ntp_servers']) or any(a.get('synced') in (True, 'si') for a in dev.ntp_assoc)
        if c.get('unsynced'):
            self.add('MG-11', 'media', did, 'show clock', 'show clock marca la hora como %s: el equipo no está '
                     'sincronizado por NTP.' % ('no autoritativa (*)' if c.get('flag') == '*' else
                                                'autoritativa pero sin sincronizar (.)'), c.get('ref', ''),
                     conf=CONF_OUTPUT)
        off = dev.facts.get('clock_offset_s')
        limit = _opt(self.run.opts, 'clock_skew', 300)
        cr = dev.facts.get('clock_ref_utc')
        if cr:
            # Referencia anotada por la herramienta de captura justo después de 'show clock': desfase real.
            if off is not None and abs(off) > limit:
                fxos = (dev.facts.get('time_source') or {}).get('value', '').upper() == 'FXOS'
                tail = ('; la hora viene de FXOS: revise el NTP del chasis' if fxos else
                        ('' if ntp_ok else '; sin NTP configurado'))
                self.add('MG-11', 'baja' if ntp_ok else 'media', did, 'desfase', 'Reloj desfasado %+d s (%s) respecto '
                         'de la hora UTC anotada por la herramienta de captura tras show clock (umbral %d s)%s.'
                         % (off, human_seconds(off), limit, tail),
                         '%s;%s' % (c.get('ref', ''), cr['ref']), conf=CONF_OUTPUT)
            return
        # La referencia es la hora de la corrida: solo se evalúa si la captura es reciente (dentro de la ventana);
        # una diferencia mayor es la antigüedad de la captura, no un desfase medible.
        window = max(3600, 4 * limit)
        if off is not None and limit < abs(off) <= window:
            self.add('MG-11', 'baja' if ntp_ok else 'media', did, 'desfase', 'Reloj desfasado %+d s respecto de la '
                     'hora de la corrida (umbral %d s)%s.' % (off, limit, '' if ntp_ok else '; sin NTP configurado'),
                     c.get('ref', ''))

    def v12_checks(self, dev, devices):
        did = dev.device_id
        self._mg08_mg09(dev)
        self._fw11_fw12(dev)
        self._st04(dev)
        self._st05(dev)
        self._st06(dev)
        self._st07(dev)
        self._ha(dev)
        self._rt01(dev)
        self._rt02(dev)
        self._l201(dev)
        return did

    # --- MG-08 / MG-09 ---
    def _mg08_mg09(self, dev):
        did = dev.device_id
        plat = dev.platform
        if plat == 'edgeos' and any(cb.get('family') == 'edgeos' for cb in dev.config_blocks) and \
                'config_complete' not in dev.flags:
            self.cover(did, 'MG-08', False, 'configuración parcial o filtrada (show configuration commands | ...)')
            self.cover(did, 'MG-09', False, 'configuración parcial o filtrada (show configuration commands | ...)')
        elif plat == 'edgeos' and any(cb.get('family') == 'edgeos' for cb in dev.config_blocks):
            m = edgeos_model(dev)
            dev.cfg['_edge_model'] = m
            self.cover(did, 'MG-08', True, 'evaluada')
            used = set()
            for e in m['ifaces'].values():
                used |= set(e['fw'].values())
            for name, e in m['ifaces'].items():
                if _edge_is_lan_or_tunnel(name, e) and 'local' not in e['fw']:
                    self.add('MG-08', 'media', did, name, 'Interfaz %s (%s) sin firewall local.' % (name, e['type']),
                             e['ref'], conf=CONF_CONFIG)
            for fw, d in m['firewalls'].items():
                if fw not in used and fw not in m['refs']:
                    self.add('MG-08', 'media', did, 'firewall name %s' % fw, 'Firewall "%s" definido y sin uso '
                             '(ninguna interfaz ni zona lo referencia).' % fw, d['ref'], conf=CONF_CONFIG)
            # MG-09: reglas del firewall local de interfaces WAN
            self.cover(did, 'MG-09', True, 'evaluada')
            admin = {m['ssh_port']: 'SSH'}
            for p in m['gui_ports']:
                admin[p] = 'GUI'
            if m['snmp']:
                admin[ADMIN_SNMP_PORT] = 'SNMP'
            wan_by_fw = collections.OrderedDict()
            for name, e in m['ifaces'].items():
                if not _edge_is_wan(name, e, dev):
                    continue
                fwname = e['fw'].get('local')
                if not fwname:
                    self.add('MG-09', 'alta', did, name, 'Interfaz WAN %s sin firewall local: %s del equipo '
                             'expuestos a orígenes públicos.' % (name, '/'.join(sorted(set(admin.values())))),
                             e['ref'], conf=CONF_CONFIG)
                    continue
                wan_by_fw.setdefault(fwname, []).append(name)
                fwd = m['firewalls'].get(fwname, {})
                if (fwd.get('default') or '').lower() == 'accept':
                    self.add('MG-09', 'alta', did, '%s default-action' % fwname, 'Firewall local "%s" de la WAN %s con '
                             'default-action accept: %s del equipo expuestos a orígenes públicos salvo lo que bloqueen '
                             'sus reglas.' % (fwname, name, '/'.join(sorted(set(admin.values())))),
                             fwd.get('ref', e['ref']), conf=CONF_CONFIG)
            # C-10: grupos resueltos; una ocurrencia por regla con todas sus interfaces WAN y todos sus orígenes
            for fwname, ifnames in wan_by_fw.items():
                fw = m['firewalls'].get(fwname, {'rules': {}})
                for rid, rule in fw['rules'].items():
                    if rule['disabled'] or rule['action'] != 'accept':
                        continue
                    if rule['states'] and not ({'new', 'invalid'} & rule['states']):
                        continue  # solo established/related: no abre acceso nuevo
                    sources = [x.strip() for x in rule['src'].split(',') if x.strip()] if rule['src'] else []
                    src_desc = []
                    for kind, gname in rule['src_groups']:
                        members = m['groups'].get(kind, {}).get(gname, [])
                        sources += members
                        src_desc.append('%s %s (%s)' % (kind, gname, ', '.join(members) if members else
                                                        'sin miembros en la fuente'))
                    if rule['src']:
                        src_desc.insert(0, ', '.join(x.strip() for x in rule['src'].split(',')))
                    if (rule['src'] or rule['src_groups']) and not any(
                            is_public_ipv4(x.split('/')[0]) for x in sources if re.match(r'^[\d./]+$', x)):
                        continue  # orígenes privados: no es administración desde Internet
                    ports = _port_list(rule['dport'])
                    for g in rule['dport_groups']:
                        ports |= _port_list(','.join(m['groups']['port-group'].get(g, [])))
                    hit = sorted(set(admin[p] for p in ports if p in admin)) if ports else \
                        (sorted(set(admin.values())) if rule['proto'] in ('', 'all', 'tcp', 'udp') else [])
                    if hit:
                        self.add('MG-09', 'alta', did, '%s rule %s' % (fwname, rid), 'Firewall local "%s" (WAN: %s), '
                                 'regla %s: acepta %s (puertos %s) desde %s.'
                                 % (fwname, ', '.join(ifnames), rid, '/'.join(hit),
                                    ', '.join(str(p) for p in sorted(p for p in ports if p in admin)) or 'todos',
                                    '; '.join(src_desc) or 'cualquier origen'), rule['ref'], conf=CONF_CONFIG)
        elif plat == 'pfsense' and dev.pf_rules:
            self.cover(did, 'MG-08', False, 'solo EdgeOS/VyOS')
            self.cover(did, 'MG-09', True, 'evaluada')
            wan = set()
            for rec in dev.ifaces.values():
                if (rec['ipv4'] and is_public_ipv4(rec['ipv4'])) or (rec['description'] or '').upper() == 'WAN':
                    wan.add(rec['interface'])
            for nh, via in _default_next_hops(dev):
                if via:
                    wan.add(via)
            for r in dev.pf_rules:
                if r.get('reply_to_gw') and is_public_ipv4(r['reply_to_gw']):
                    wan.add(r['interface'])  # C-11: regla con reply-to a un gateway público
            admin = {22: 'SSH', 443: 'GUI', 80: 'GUI', ADMIN_SNMP_PORT: 'SNMP'}
            shown = set(c['command'].split()[2] for c in dev.commands
                        if re.match(r'^pfctl -t \S+ -T show$', c['command']))
            for r in dev.pf_rules:
                if r['action'] != 'pass' or r['direction'] not in ('in', '') or r['interface'] not in wan:
                    continue
                label = r.get('label') or ''
                if 'USER_RULE' not in label:
                    continue
                src = r['src'] or 'any'
                table = re.match(r'^<([^<>\s]+)>$', src)
                if src != 'any' and not table and not is_public_ipv4(src.split('/')[0].strip('()<>')):
                    continue
                ports = _port_list(r['dst_port'].replace('=', '').strip()) if r['dst_port'] else set()
                if r['dst_port'] and not ports:
                    continue  # puerto con nombre no reconocido: no se presume administración
                to_self = r['dst'] in ('any', '(self)', 'self') or 'self' in r['dst']
                named = re.search(r'\b(?:ssh|gui|webconfigurator|webgui|management|admin|gestion|gestión)\b', label,
                                  re.I)
                hit = sorted(set(admin[p] for p in ports if p in admin)) if ports else \
                    (['SSH/GUI/SNMP'] if to_self and r['protocol'] in ('', 'tcp', 'udp') else [])
                if not hit and named and ports:
                    hit = ['administración']
                if not (hit and to_self):
                    continue
                note = ''
                if table:
                    note = ('; miembros de la tabla <%s> no capturados' % table.group(1)
                            if table.group(1) not in shown else '; orígenes de la tabla <%s>' % table.group(1))
                self.add('MG-09', 'alta', did, '%s (%s)' % (label or r['interface'], r['interface']),
                         'Regla de la WAN %s permite %s (puerto %s) hacia el propio firewall desde %s%s.'
                         % (r['interface'], '/'.join(hit), r['dst_port'].replace('=', '').strip() or 'cualquiera',
                            src, note), r['ref'], note=note.strip('; '), conf=CONF_OUTPUT)
        else:
            self.cover(did, 'MG-08', False, 'solo EdgeOS/VyOS con show configuration commands')
            self.cover(did, 'MG-09', False, 'solo EdgeOS, pfSense o MikroTik con reglas capturadas')

    # --- FW-11 / FW-12 ---
    def _fw11_fw12(self, dev):
        did = dev.device_id
        full = 'config_complete' in dev.flags
        filtered = 'config_secret_filtered' in dev.flags
        if dev.platform in ('cisco_asa', 'cisco_ftd', 'cisco_ios', 'cisco_iosxe') and dev.config_blocks and \
                not (full or filtered):
            self.cover(did, 'FW-11', False, 'configuración parcial o filtrada: no se puede afirmar que una ACL no '
                       'tiene referencias')
        elif dev.platform in ('cisco_asa', 'cisco_ftd', 'cisco_ios', 'cisco_iosxe') and dev.config_blocks:
            self.cover(did, 'FW-11', True, 'evaluada')
            defined, refs = _acl_names_and_refs(dev)
            anyany = set()
            for r in dev.acl_rows:
                if r.get('row_type') == 'ace' and r.get('action') == 'permit' and \
                        r.get('src') in ('any', 'any4', '0.0.0.0/0') and r.get('dst') in ('any', 'any4', '0.0.0.0/0') \
                        and r.get('protocol') in ('ip', ''):
                    anyany.add(r['acl'])
            rancid_nosnmp = dev.platform in ('cisco_ios', 'cisco_iosxe') and (rancid_without_snmp_community(dev) or
                                                                               (filtered and not full))
            kinds = dev.cfg.get('_acl_kinds') or {}
            for name, r in defined.items():
                if refs.get(name):
                    continue
                if rancid_nosnmp and kinds.get(name) == 'standard':
                    # C-06: RANCID quita 'snmp-server community'; la referencia pudo estar en una línea eliminada
                    self.add('FW-11', 'informativa', did, name, 'ACL estándar "%s" sin referencia en una configuración '
                             'sin líneas snmp-server (export RANCID o filtro de secretos): no concluyente (la '
                             'referencia pudo estar en una línea eliminada).' % name, r, conf=CONF_NOT_CONCLUSIVE)
                    continue
                note = ' Contiene permit ip any any.' if name in anyany else ''
                self.add('FW-11', 'media', did, name, 'ACL "%s" definida sin access-group ni otra referencia.%s'
                         % (name, note), r, conf=CONF_CONFIG)
        else:
            self.cover(did, 'FW-11', False, 'sin configuración de ASA/FTD/IOS')
        if dev.platform == 'cisco_asa' and any(cb.get('family') in ('cisco', None) for cb in dev.config_blocks) and \
                not (full or filtered):
            self.cover(did, 'FW-12', False, 'configuración parcial: no se puede afirmar que falta una ACL de entrada')
        elif dev.platform == 'cisco_asa' and any(cb.get('family') in ('cisco', None) for cb in dev.config_blocks):
            self.cover(did, 'FW-12', True, 'evaluada')
            applied_in = set()
            has_global = False
            for name, meta in dev.acl_meta.items():
                if meta.get('control_plane'):
                    continue
                for a in meta.get('applied', []):
                    if a == 'global':
                        has_global = True
                    elif a.startswith('in:'):
                        applied_in.add(a[3:].lower())
            if not has_global:
                for rec in dev.ifaces.values():
                    if not rec['nameif'] or rec['management_only'] or rec.get('cfg_shutdown') or not rec['ipv4']:
                        continue
                    if rec['nameif'].lower() not in applied_in:
                        self.add('FW-12', 'media', did, rec['nameif'], 'Interfaz %s (%s, security-level %s) sin ACL '
                                 'de entrada: el filtrado queda en los niveles de seguridad.'
                                 % (rec['nameif'], rec['interface'], rec['security_level'] or '?'),
                                 rec['refs'][0] if rec['refs'] else '', conf=CONF_CONFIG)
        else:
            self.cover(did, 'FW-12', False, 'solo ASA con configuración')

    # --- ST-04 ---
    def _st04(self, dev):
        did = dev.device_id
        if not dev.ospf_interfaces:
            self.cover(did, 'ST-04', False, 'sin show ip ospf interface')
            return
        self.cover(did, 'ST-04', True, 'evaluada')
        with_nbr = set(iface_key(n['local_interface']) for n in dev.neighbors
                       if n['protocol'] == 'ospf' and n.get('local_interface'))
        for oi in dev.ospf_interfaces:
            if oi['enabled'] != 'si' or oi['passive'] == 'si' or oi['network_type'].upper() == 'LOOPBACK' or \
                    not oi['status'].startswith('up') or oi['interface'].lower().startswith('lo'):
                continue
            if oi['neighbors'] == 0 and iface_key(oi['interface']) not in with_nbr:
                self.add('ST-04', 'media', did, oi['interface'], 'Interfaz %s con OSPF (área %s, no pasiva) sin '
                         'vecinos.' % (oi['interface'], oi['area']), oi['ref'])

    # --- ST-05 ---
    def _st05(self, dev):
        did = dev.device_id
        wg = [v for v in dev.vpn if v['kind'] == 'wireguard']
        if not wg:
            self.cover(did, 'ST-05', False, 'sin wg show')
            return
        self.cover(did, 'ST-05', True, 'evaluada')
        times = [_parse_handshake(v['state']) for v in wg]
        ref_time = dev.facts.get('clock_dt_utc') or max([x for x in times if x] or [None])
        days = _opt(self.run.opts, 'stale_days', 7)
        for v, ts in zip(wg, times):
            obj = '%s %s' % (v.get('interface', ''), v['peer'] or '')
            if v['state'] == 'sin handshake' or (ts is None and v['state'] == ''):
                self.add('ST-05', 'media', did, obj.strip(), 'Par WireGuard %s sin handshake.' % obj.strip(), v['ref'])
            elif ts is not None and ref_time is not None and (ref_time - ts).days >= days:
                self.add('ST-05', 'media', did, obj.strip(), 'Par WireGuard %s con último handshake %s (%d días antes '
                         'de la captura).' % (obj.strip(), ts.strftime('%Y-%m-%d'), (ref_time - ts).days), v['ref'])

    # --- ST-06 ---
    def _st06(self, dev):
        did = dev.device_id
        sa_captured = any(c.get('parser') in SA_PARSERS for c in dev.commands)
        configured = collections.OrderedDict()
        tunnel_groups = collections.OrderedDict()
        for e in dev.cfg.get('vpn_peers', []):
            if e.get('type') in ('ipsec-l2l', None, ''):
                tunnel_groups.setdefault(e['value'], e['ref'])
        disabled_vti = set()
        peer_vti = {}
        crypto_peers = collections.OrderedDict()
        peer_groups = collections.OrderedDict()
        for cb in dev.config_blocks:
            cur_if = None
            vti = {}
            for ln, text in cb['lines']:
                if text and not text[0].isspace():
                    mi = re.match(r'^interface (\S+)', text)
                    cur_if = mi.group(1) if mi else None
                elif cur_if:
                    md = re.match(r'^\s+tunnel destination (\d+\.\d+\.\d+\.\d+)', text)
                    if md:
                        vti.setdefault(cur_if, {})['dst'] = (md.group(1), ref(cb['file'], ln))
                    if re.match(r'^\s+tunnel protection ipsec\b', text):
                        vti.setdefault(cur_if, {})['prot'] = True
            for e in vti.values():
                if e.get('prot') and e.get('dst'):
                    crypto_peers.setdefault(e['dst'][0], e['dst'][1])   # VTI: el par del túnel usa el tunnel-group
            for ln, text in cb['lines']:
                m = re.match(r'^set vpn ipsec site-to-site peer (\S+)', text)
                if m:
                    configured.setdefault(m.group(1).strip("'"), ref(cb['file'], ln))
                    mv = re.search(r'\svti bind (\S+)', text)
                    if mv:
                        peer_vti[m.group(1).strip("'")] = mv.group(1)
                m = re.match(r'^set interfaces vti (\S+) disable\s*$', text)
                if m:
                    disabled_vti.add(m.group(1))
                m = re.match(r'^\s*set peer (\d+\.\d+\.\d+\.\d+)', text)
                if m:
                    configured.setdefault(m.group(1), ref(cb['file'], ln))
                m = re.match(r'^crypto map (\S+ \d+) set peer (.+)$', text.strip())
                if m:
                    ips = [ip for ip in m.group(2).split() if is_ipv4(ip)]
                    for ip in ips:
                        crypto_peers.setdefault(ip, ref(cb['file'], ln))
                    peer_groups.setdefault(m.group(1), []).extend(ips)   # par primario y de respaldo
        # C-08: en el ASA, ST-06 evalúa los pares de un crypto map; un tunnel-group L2L sin crypto map es huérfano
        if dev.platform in ('cisco_asa', 'cisco_ftd') and (crypto_peers or tunnel_groups):
            for ip, r in crypto_peers.items():
                configured.setdefault(ip, r)
            self._orphans = [(tg, r) for tg, r in tunnel_groups.items() if tg not in crypto_peers]
        else:
            for tg, r in tunnel_groups.items():
                configured.setdefault(tg, r)
            self._orphans = []
        for v in dev.vpn:
            if v['state'] == 'configurado' and v['peer']:
                configured.setdefault(v['peer'], v['ref'])
        # C-09: túnel deshabilitado administrativamente (EdgeOS: vti con 'disable' ligado al par)
        disabled = [(p, peer_vti[p], configured[p]) for p in list(configured) if peer_vti.get(p) in disabled_vti]
        if configured or disabled:
            self.cover(did, 'ST-09', True, 'evaluada')
        else:
            self.cover(did, 'ST-09', False, 'sin pares IPsec configurados')
        for p, vti, r in disabled:
            configured.pop(p, None)
            self.add('ST-09', 'informativa', did, p, 'Par IPsec %s con el túnel %s deshabilitado administrativamente '
                     '(set interfaces vti %s disable): no se evalúa como «sin SA».' % (p, vti, vti), r,
                     conf=CONF_CONFIG)
        up_any = set()
        for v in dev.vpn:
            st = v['state'] or ''
            if st != 'configurado' and (ESTABLISHED_SA.match(st.split()[0] if st else '') or
                                        re.search(r'\b(?:up|established|conectado|instalada|ready|qm_idle|mm_active|'
                                                  r'connected|installed)\b', st, re.I)):
                up_any.add((v['peer'] or '').split(':')[0])
        if dev.platform in ('cisco_asa', 'cisco_ftd') and (crypto_peers or tunnel_groups):
            self.cover(did, 'ST-08', True, 'evaluada')
            for tg, r in self._orphans:
                if tg in up_any:
                    continue  # tiene SA activa (mapa dinámico): no es huérfano
                self.add('ST-08', 'baja', did, tg, 'tunnel-group %s (ipsec-l2l) sin crypto map que lo use%s.'
                         % (tg, '' if sa_captured else '; sin salida de SA para confirmar si está en uso'), r,
                         conf=CONF_CONFIG)
        else:
            self.cover(did, 'ST-08', False, 'solo ASA/FTD con tunnel-group L2L')
        if not configured or not sa_captured:
            self.cover(did, 'ST-06', False, 'sin pares IPsec configurados' if not configured else
                       'sin salida de SA (show vpn-sessiondb l2l, show crypto ikev2 sa, show vpn ipsec sa, '
                       'swanctl --list-sas)')
            return
        self.cover(did, 'ST-06', True, 'evaluada')
        up = set()
        for v in dev.vpn:
            st = v['state'] or ''
            if st != 'configurado' and (ESTABLISHED_SA.match(st.split()[0] if st else '') or
                                        re.search(r'\b(?:up|established|conectado|instalada|ready|qm_idle|mm_active|'
                                                  r'connected|installed)\b', st, re.I)):
                up.add(v['peer'])
                up.add((v['peer'] or '').split(':')[0])
        for peer, r in configured.items():
            if peer in up or peer.split('/')[0] in up:
                continue
            if any(peer in g and any(x in up for x in g) for g in peer_groups.values()):
                continue   # par de respaldo de una entrada cuyo par primario tiene SA
            self.add('ST-06', 'media', did, peer, 'Par IPsec %s configurado sin SA establecida en la salida capturada.'
                     % peer, r)

    # --- ST-07 ---
    def _st07(self, dev):
        did = dev.device_id
        bgp = [n for n in dev.neighbors if n['protocol'] == 'bgp' and (n.get('drops') != '' and
                                                                        n.get('drops') is not None or n.get('last_reset'))]
        if not bgp:
            self.cover(did, 'ST-07', False, 'sin show ip bgp neighbors (detalle)')
            return
        self.cover(did, 'ST-07', True, 'evaluada')
        limit = _opt(self.run.opts, 'bgp_drops', 10)
        for n in bgp:
            drops = n.get('drops')
            why = []
            if isinstance(drops, int) and drops > limit:
                why.append('%d conexiones caídas (umbral %d)' % (drops, limit))
            lr = n.get('last_reset') or ''
            notif = n.get('notification') or ''
            admin = re.search(r'administrative|admin(?:istratively)? (?:reset|shutdown)|cease/admin', lr + ' ' + notif,
                              re.I)
            if (re.search(r'notification|error|hold time expired', lr, re.I) or notif) and not admin:
                direction = ('notificación enviada' if re.search(r'notification sent', lr, re.I) else
                             'notificación recibida' if re.search(r'notification received', lr, re.I) else '')
                part = 'último reinicio %s' % lr
                if notif:
                    part += '; mensaje: %s' % notif
                if direction:
                    part += ' (%s)' % direction
                why.append(part)
            if why:
                self.add('ST-07', 'media', did, n['neighbor_ip'], 'Vecino BGP %s inestable: %s.'
                         % (n['neighbor_ip'], '; '.join(why)), n['ref'])

    # --- HA-01 / HA-02 ---
    def _ha(self, dev):
        did = dev.device_id
        if dev.platform in ('cisco_asa', 'cisco_ftd'):
            units = [u for u in dev.units if u.get('ha_role') or u.get('ha_state')]
            if units or dev.failover_events:
                self.cover(did, 'HA-01', True, 'evaluada')
                for u in units:
                    if (u.get('ha_role') or '').lower().startswith('secondary') and \
                            (u.get('ha_state') or '').lower() == 'active':
                        ev = _first_ref(u.get('ref', '')) or dev.facts.get('ha_prompt_ref', '')
                        if 'prompt' in (u.get('fuente_ha') or '') and dev.facts.get('ha_prompt_ref'):
                            ev = dev.facts['ha_prompt_ref']
                        self.add('HA-01', 'baja', did, u.get('unit') or 'unidad', 'La unidad secundaria está activa '
                                 '(%s).' % (u.get('fuente_ha') or u.get('source') or 'salida'), ev,
                                 conf=CONF_OUTPUT)
                        break
                manual = [e for e in dev.failover_events if re.search(r'Set by the config command|failover active',
                                                                      e['reason'], re.I)]
                if manual:
                    e = manual[-1]
                    self.add('HA-01', 'baja', did, 'failover manual', 'Último failover manual el %s: %s -> %s (%s).'
                             % (e['time'] or '(sin fecha)', e['from_state'], e['to_state'], e['reason']), e['ref'])
            else:
                self.cover(did, 'HA-01', False, 'sin datos de alta disponibilidad')
        else:
            self.cover(did, 'HA-01', False, 'solo ASA/FTD')
        carp = dev.cfg.get('carp', [])
        if dev.platform == 'pfsense' and carp:
            self.cover(did, 'HA-02', True, 'evaluada')
            pf = dev.facts.get('pfsync') or {}
            sync = dev.ifaces.get(iface_key(pf.get('syncdev', ''))) if pf.get('syncdev') else None
            all_master = all(c['state'].upper() == 'MASTER' for c in carp)
            down = sync is not None and sync['oper'] == 'down'
            nopeer = bool(pf) and not pf.get('syncpeer')
            if all_master and (down or nopeer):
                why = 'interfaz de pfsync %s sin portadora' % pf['syncdev'] if down else 'pfsync sin par'
                self.add('HA-02', 'media', did, pf.get('syncdev') or 'pfsync', 'CARP en MASTER en todas las VIP '
                         '(%d) con %s: alta disponibilidad degradada.' % (len(carp), why), pf.get('ref') or
                         carp[0]['ref'])
        else:
            self.cover(did, 'HA-02', False, 'solo pfSense con CARP')

    # --- RT-01 / RT-02 ---
    def _l201(self, dev):
        """L2-01 (C-13): VLAN referenciada en un puerto (acceso o troncal) que no existe en la base de VLAN."""
        did = dev.device_id
        base_sources = bool(dev.cfg.get('vlans_rancid') or dev.cfg.get('vlans_cfg') or
                            any('show_vlan' in (v.get('fuente') or '') for v in dev.vlans))
        if not base_sources or not dev.config_blocks:
            self.cover(did, 'L2-01', False, 'sin base de VLAN (!VLAN: de RANCID, vlan N o show vlan) y configuración')
            return
        self.cover(did, 'L2-01', True, 'evaluada')
        base = set(str(v['vlan']) for v in dev.vlans) | {'1', '1002', '1003', '1004', '1005'}
        for rec in dev.ifaces.values():
            mode = rec.get('switchport_mode')
            trunk = mode == 'trunk' or rec.get('vlan') == 'trunk' or (bool(rec.get('trunk_allowed')) and mode != 'access')
            acc = rec.get('access_vlan')
            if acc and not trunk and acc not in base:
                self.add('L2-01', 'media', did, rec['interface'], 'Puerto %s en acceso a la VLAN %s, que no existe en '
                         'la base de VLAN: el puerto no reenvía.' % (rec['interface'], acc),
                         rec.get('vlan_ref') or (rec['refs'] or [''])[0], conf=CONF_CONFIG)
            ta = rec.get('trunk_allowed') if mode != 'access' else None   # sobrante en un puerto de acceso
            if ta and ta not in ('all', 'none', 'except', 'remove'):
                allowed = expand_vlan_list(ta)
                if len(allowed) > 100:
                    continue  # rango amplio (equivale a 'todas'): no se evalúa VLAN por VLAN
                miss = [v for v in allowed if v not in base]
                if miss:
                    self.add('L2-01', 'baja', did, rec['interface'], 'Troncal %s permite la(s) VLAN %s, que no '
                             'existen en la base de VLAN.' % (rec['interface'], ', '.join(miss)),
                             rec.get('trunk_ref') or (rec['refs'] or [''])[0], conf=CONF_CONFIG)

    def _rt01(self, dev):
        did = dev.device_id
        if not dev.arp:
            self.cover(did, 'RT-01', False, 'sin tabla ARP capturada')
            return
        statics = [r for r in dev.routes if r['protocol'] == 'static' and r['fuente'] != 'config'] or \
            [r for r in dev.routes if r['fuente'] == 'config']
        if not statics:
            self.cover(did, 'RT-01', False, 'sin rutas estáticas')
            return
        self.cover(did, 'RT-01', True, 'evaluada')
        arp_by_vrf = collections.defaultdict(set)
        for a in dev.arp:
            v = (a['vrf'] or '').lower()
            v = '' if v in ('global', 'default') else v
            arp_by_vrf[v]   # la VRF se capturó aunque solo tenga entradas incompletas
            if a['mac'] != '(incompleta)':
                arp_by_vrf[v].add(a['ip'])   # una entrada Incomplete no es ARP resuelto
        nets = [n for n in (iface_net(rec) for rec in dev.ifaces.values()) if n is not None and n.prefixlen < 32]
        seen = set()
        nets_if = [(iface_net(rec), rec) for rec in dev.ifaces.values()]
        nets_if = [(n, rec) for n, rec in nets_if if n is not None and n.prefixlen < 32]
        for r in statics:
            nh = r['next_hop']
            if not is_ipv4(nh or '') or nh in seen:
                continue
            addr = ipaddress.IPv4Address(nh)
            if not any(addr in n for n in nets):
                continue  # next-hop recursivo: no se espera ARP
            via = r['interface'] or next((rec['interface'] for n, rec in nets_if if addr in n), '')
            if P2P_IFACE_RE.match(via or ''):
                continue  # C-07: VTI, túnel, WireGuard o PPP no tienen ARP por diseño
            rv = (r['table'] or '').lower()
            rv = '' if rv in ('global', 'default', 'main', 'config_estatica') else rv
            if rv not in arp_by_vrf:
                continue  # no se capturó el ARP de esa VRF: no se puede afirmar que falta
            seen.add(nh)
            if nh not in arp_by_vrf[rv]:
                self.add('RT-01', 'media', did, nh, 'Ruta estática %s/%s con next-hop %s sin entrada ARP.'
                         % (r['prefix'], r['prefix_len'], nh), r['ref'])

    def _rt02(self, dev):
        did = dev.device_id
        nets = []
        for rec in dev.ifaces.values():
            for cidr in ['%s/%s' % (rec['ipv4'], rec['prefix_len'])] + list(rec['secondary']):
                try:
                    n = ipaddress.IPv4Network(cidr, strict=False)
                except ValueError:
                    continue
                if n.prefixlen >= 32 or n.network_address == ipaddress.IPv4Address('0.0.0.0'):
                    continue
                nets.append((rec['vrf'] or '', n, rec))
        if len(nets) < 2:
            self.cover(did, 'RT-02', False, 'sin interfaces con direccionamiento suficiente')
            return
        self.cover(did, 'RT-02', True, 'evaluada')
        done = set()
        for i in range(len(nets)):
            for j in range(i + 1, len(nets)):
                (va, na, ra), (vb, nb, rb) = nets[i], nets[j]
                if va != vb or ra is rb or not na.overlaps(nb):
                    continue
                k = tuple(sorted((ra['interface'], rb['interface'])))
                if k in done:
                    continue
                done.add(k)
                runtime = [x for rec in (ra, rb) for x in rec['refs']
                           if not any(_ref_inside(x, cb['file'], cb['start'], cb['end']) for cb in dev.config_blocks)]
                self.add('RT-02', 'baja', did, '%s / %s' % k, 'Prefijos conectados traslapados: %s en %s y %s en %s.'
                         % (na, ra['interface'], nb, rb['interface']), (ra['refs'] or [''])[0],
                         conf=CONF_OUTPUT if runtime or not (ra.get('in_config') and rb.get('in_config'))
                         else CONF_CONFIG)

    # --- entre equipos ---
    def cross_device(self, devices):
        self._mg08_roles(devices)
        self._rt03(devices)

    def _mg08_roles(self, devices):
        groups = collections.defaultdict(list)
        for d in devices:
            if d.platform == 'edgeos' and d.cfg.get('_edge_model'):
                groups[_role_key(d.device_id)].append(d)
        for role, devs in groups.items():
            if len(devs) < 2:
                continue
            sigs = {}
            for d in devs:
                m = d.cfg['_edge_model']
                sigs[d.device_id] = set((n, e['fw'].get('local', '')) for n, e in m['ifaces'].items()
                                        if e['fw'].get('local'))
            for d in devs:
                for o in devs:
                    if o is d:
                        continue
                    only = sigs[d.device_id] - sigs[o.device_id]
                    if only:
                        self.add('MG-08', 'media', d.device_id, 'rol %s' % role, 'Firewall local distinto al de %s '
                                 '(mismo rol): %s.' % (o.device_id, ', '.join('%s=%s' % x for x in sorted(only)[:8])),
                                 self._cfg_ref(d), conf=CONF_CONFIG)

    def _rt03(self, devices):
        if not getattr(self.run.opts, 'zones', None):
            for d in devices:
                self.cover(d.device_id, 'RT-03', False, 'requiere --zones (dominios definidos)')
            return
        where = collections.defaultdict(lambda: collections.defaultdict(list))
        owner = {}
        conn = {}
        routed = collections.defaultdict(list)
        for d in devices:
            nets = []
            for rec in d.ifaces.values():
                for ip in [rec['ipv4'], rec.get('standby_ip')] + [x.split('/')[0] for x in rec['secondary']]:
                    if ip:
                        owner.setdefault(ip, d.device_id)
                n = iface_net(rec)
                if n is not None and n.prefixlen < 32:
                    nets.append(n)
            for r in d.routes:
                if r['protocol'] == 'connected':
                    n = make_net('%s/%s' % (r['prefix'], r['prefix_len']))
                    if n is not None and n.prefixlen < 32:
                        nets.append(n)
                elif r['protocol'] != 'local':
                    routed[(d.device_id, '%s/%s' % (r['prefix'], r['prefix_len']))].append(r['next_hop'] or '')
            conn[d.device_id] = nets

        def _in(ip, nets):
            return is_ipv4(ip or '') and any(ipaddress.IPv4Address(ip) in n for n in nets)

        def transit(d, r):
            """Tramo de tránsito: el next-hop es otro equipo capturado (su IP), o está en una red conectada de otro
            equipo que enruta el mismo prefijo hacia afuera (sin volver a las redes de este equipo)."""
            nh = r['next_hop'] or ''
            if not is_ipv4(nh):
                return False
            if owner.get(nh, d.device_id) != d.device_id:
                return True
            pfx = '%s/%s' % (r['prefix'], r['prefix_len'])
            for o, nets in conn.items():
                if o == d.device_id or (o, pfx) not in routed or not _in(nh, nets):
                    continue
                if not any(_in(x, conn[d.device_id]) for x in routed[(o, pfx)]):
                    return True
            return False
        for d in devices:
            nets = [(iface_net(rec), rec) for rec in d.ifaces.values()]
            nets = [(n, rec) for n, rec in nets if n is not None]
            for r in d.routes:
                if r['fuente'] == 'config' or route_is_artifact(r) or r['protocol'] in ('connected', 'local') or \
                        str(r['prefix_len']) == '0':
                    continue
                if transit(d, r):
                    continue   # tramo de tránsito hacia otro equipo capturado: se compara donde termina el prefijo
                name = r['interface']
                if not name and is_ipv4(r['next_hop'] or ''):
                    a = ipaddress.IPv4Address(r['next_hop'])
                    name = next((rec['nameif'] or rec['interface'] for n, rec in nets if a in n), '')
                if not name:
                    continue
                dom = iface_domain(self.run, d, name)[0]
                if dom != UNKNOWN_DOMAIN:
                    where['%s/%s' % (r['prefix'], r['prefix_len'])][dom].append((d.device_id, r['ref']))
        for d in devices:
            self.cover(d.device_id, 'RT-03', True, 'evaluada')
        for prefix, doms in where.items():
            if len(doms) < 2:
                continue
            text = '; '.join('%s en %s' % (dom, ', '.join(sorted(set(x[0] for x in v)))) for dom, v in sorted(doms.items()))
            for dom, v in doms.items():
                for did, r in _unique(v):
                    self.add('RT-03', 'media', did, prefix, 'El prefijo %s se enruta hacia dominios distintos: %s.'
                             % (prefix, text), r)


class CheckEngine(CheckEngineV12):
    """Evalúa el catálogo de verificaciones y produce hallazgos y cobertura."""

    def __init__(self, run):
        self.run = run
        self.findings = []
        self.coverage = []

    def add(self, check, severity, device_id, obj, desc, evidence, note='', conf=None):
        if conf is None:
            conf = CONF_CONFIG if check.startswith(('MG-', 'SEC-')) else CONF_OUTPUT
            if note and re.search(r'DESCONOCIDO|INFERIDO', note):
                conf = CONF_INFERRED
        acp = self.__dict__.get('_acp', {}).get(device_id)
        if acp is not None:
            # 1.4.0, único lugar para el equipo virtual de una política del PDF: confianza (D16) y reglas
            # marcadas "(disable)" (D14)
            inferred = check == 'FL-05' or bool(note and re.search(r'DESCONOCIDO|INFERIDO', note))
            conf = CONF_INFERRED if inferred else CONF_CONFIG
            if str(obj) in acp['disabled']:
                severity = 'informativa'
                note = '; '.join(x for x in (note, ACP_DISABLED_NOTE) if x)
        key = (check, device_id, str(obj), desc, severity)
        seen = self.__dict__.setdefault('_finding_keys', set())
        if key in seen:
            return
        seen.add(key)
        self.findings.append({'check': check, 'severity': severity, 'device_id': device_id, 'object': str(obj),
                              'description': desc, 'evidence_ref': evidence,
                              'recommendation_category': CHECKS[check][1], 'domain_note': note,
                              'confianza': conf})

    def cover(self, device_id, check, evaluated, reason):
        self.coverage.append({'device_id': device_id, 'check': check, 'evaluated': si_no(evaluated),
                              'reason': reason})

    # --- firewall ---
    def firewall(self, dev, views):
        did = dev.device_id
        is_fw = dev.platform in FIREWALL_PLATFORMS
        has_policy = bool(views)
        user_views = [v for v in views if v['category'] == 'user']
        noapl = 'no aplica: la plataforma no es firewall (ASA, FTD o pfSense)'
        nopol = 'sin política capturada (show access-list, show access-control-config o pfctl -s rules)'
        def vconf(v):
            note = _domain_note(v)
            if note and re.search(r'DESCONOCIDO|INFERIDO', note):
                return CONF_INFERRED
            rows = v.get('acl_rows') or []
            return CONF_CONFIG if rows and all(r.get('source') == 'config' for r in rows) else CONF_OUTPUT
        # FW-01
        acp = dev.platform == ACP_PLATFORM
        if is_fw and has_policy:
            self.cover(did, 'FW-01', True, acp_check_reason(dev, views, 'FW-01') if acp else 'evaluada')
            for v in user_views:
                if v['is_permit'] and v['any_any_ip']:
                    crit = (v['src_domains'] & {'IT', 'EXTERNAL'}) and ('OT' in v['dst_domains'])
                    sev = 'critica' if crit else 'alta'
                    pfr = v.get('pf')
                    if pfr:
                        # C-18: la regla sale de pfctl -sr; sin mapa de zonas, la interfaz en lugar de DESCONOCIDO
                        src = '/'.join(sorted(v['src_domains'] - {UNKNOWN_DOMAIN})) or \
                            ('interfaz %s' % pfr['interface'] if pfr['interface'] else 'cualquier interfaz')
                        dst = '/'.join(sorted(v['dst_domains'] - {UNKNOWN_DOMAIN})) or 'any'
                        note = 'sin mapa de zonas para la interfaz: se indica la interfaz de pfctl -sr' \
                            if UNKNOWN_DOMAIN in v['src_domains'] else ''
                        self.add('FW-01', sev, did, v['object'], 'Regla "%s" permite origen any, destino any y '
                                 'protocolo ip/any (%s -> %s).' % (v['name'] or v['object'], src, dst), v['ref'],
                                 note, conf=CONF_OUTPUT)
                        continue
                    self.add('FW-01', sev, did, v['object'],
                             'Regla "%s" permite origen any, destino any y protocolo ip/any (%s -> %s).'
                             % (v['name'] or v['object'], '/'.join(sorted(v['src_domains'])),
                                '/'.join(sorted(v['dst_domains']))), v['ref'], _domain_note(v), conf=vconf(v))
        else:
            self.cover(did, 'FW-01', False, noapl if not is_fw else nopol)
        # FW-02
        counters = [v for v in user_views if v['has_counters'] and not (
            v.get('acl_rows') and all(r.get('inactive') for r in v['acl_rows'] if r.get('row_type') == 'ace'))]
        if dev.platform == ACP_PLATFORM:
            self.cover(did, 'FW-02', False, 'no evaluable desde el PDF de la ACP (no trae contadores de aciertos); '
                       'ver FL-05')
        elif is_fw and counters:
            self.cover(did, 'FW-02', True, 'evaluada')
            for v in counters:
                if v['hits_acl'] == 0 and (v['hits_policy'] in (None, 0)):
                    self.add('FW-02', 'baja', did, v['object'], 'Regla de usuario "%s" con cero aciertos.'
                             % (v['name'] or v['object']), v['ref'])
        else:
            self.cover(did, 'FW-02', False, noapl if not is_fw else ('sin contadores de aciertos' if has_policy
                                                                      else nopol))
        # FW-03
        if acp and has_policy:
            # 1.4.0: ACE del PDF (las reglas "(disable)" y las que superan el tope no tienen ACE)
            self.cover(did, 'FW-03', True, acp_check_reason(dev, views, 'FW-03'))
            compute_shadowing([v for v in views if v['aces']])
            names = dict((v['object'], v['name']) for v in views)
            for v in user_views:
                if v['shadowed_by']:
                    self.add('FW-03', 'media', did, v['object'],
                             'Regla "%s" sombreada (%s) por: %s.' % (v['name'] or v['object'], v['shadow_kind'],
                                                                   ', '.join('%s "%s"' % (o, names.get(o, ''))
                                                                             for o in v['shadowed_by'])), v['ref'])
        elif dev.platform in ('cisco_asa', 'cisco_ftd') and has_policy and any(v['acl_rows'] for v in views):
            self.cover(did, 'FW-03', True, 'evaluada')
            compute_shadowing([v for v in views if v['acl_rows']])
            for v in user_views:
                if v['shadowed_by']:
                    self.add('FW-03', 'media', did, v['object'],
                             'Regla "%s" sombreada (%s) por: %s.' % (v['name'] or v['object'], v['shadow_kind'],
                                                                   ', '.join(v['shadowed_by'])), v['ref'])
        else:
            self.cover(did, 'FW-03', False, 'solo se evalúa en ACL de ASA/FTD' if is_fw or not has_policy else noapl)
        # FW-04 y FW-10
        if is_fw and has_policy:
            self.cover(did, 'FW-04', True, acp_check_reason(dev, views, 'FW-04') if acp else 'evaluada')
            self.cover(did, 'FW-10', True, acp_check_reason(dev, views, 'FW-10') if acp else 'evaluada')
            for v in user_views:
                unknown_pair = (v['src_domains'] == {UNKNOWN_DOMAIN} and v['dst_domains'] == {UNKNOWN_DOMAIN} and
                                v.get('src_zones') and v.get('dst_zones') and
                                set(v['src_zones']) != set(v['dst_zones']))
                if not v['is_permit'] or not (_pairs_cross(v['src_domains'], v['dst_domains']) or unknown_pair):
                    continue
                bad = []
                for proto, lo, hi in v['services']:
                    for p, port, name in INSECURE_PORTS:
                        if p == proto and lo <= port <= hi:
                            bad.append('%s/%d (%s)' % (p, port, name))
                    p, port, name = INSECURE_HTTP
                    if p == proto and lo <= port <= hi and (v['dst_domains'] & set(INSECURE_HTTP_TARGET_DOMAINS)):
                        bad.append('%s/%d (%s)' % (p, port, name))
                if bad:
                    sev = 'alta'
                    note = _domain_note(v)
                    if _unknown_involved(v['src_domains'], v['dst_domains']):
                        sev = _lower_severity(sev)
                    self.add('FW-04', sev, did, v['object'], 'Regla "%s" permite %s entre %s y %s.'
                             % (v['name'] or v['object'], ', '.join(sorted(set(bad))),
                                '/'.join(sorted(v['src_domains'])), '/'.join(sorted(v['dst_domains']))),
                             v['ref'], note)
                if (v['src_domains'] & {'IT', 'EXTERNAL'}) and 'OT' in v['dst_domains']:
                    ind = []
                    for proto, lo, hi in v['services']:
                        for p, port, name in INDUSTRIAL_PORTS:
                            if p == proto and lo <= port <= hi:
                                ind.append('%s/%d (%s)' % (p, port, name))
                    if ind:
                        self.add('FW-10', 'alta', did, v['object'], 'Regla "%s" permite puerto industrial %s hacia OT.'
                                 % (v['name'] or v['object'], ', '.join(sorted(set(ind)))), v['ref'], _domain_note(v))
        else:
            self.cover(did, 'FW-04', False, noapl if not is_fw else nopol)
            self.cover(did, 'FW-10', False, noapl if not is_fw else nopol)
        # FW-05 y FW-06 (FTD)
        logged = [v for v in user_views if v['logging'] is not None]
        if dev.platform in ('cisco_ftd', ACP_PLATFORM) and logged:
            self.cover(did, 'FW-05', True, acp_check_reason(dev, views, 'FW-05') if acp else 'evaluada')
            for v in logged:
                lg = dict((k, (val or '').lower()) for k, val in v['logging'].items())
                on = any(lg.get(k, '').startswith(('enabled', 'yes', 'true', 'on')) for k in ('dc', 'begin', 'end'))
                if v['is_permit'] and not on:
                    self.add('FW-05', 'media', did, v['object'], 'Regla de permiso "%s" sin registro (DC, Beginning '
                             'y End deshabilitados).' % (v['name'] or v['object']), v.get('acc_ref', v['ref']))
        else:
            self.cover(did, 'FW-05', False, 'solo FTD con show access-control-config' if is_fw else noapl)
        if (dev.platform == 'cisco_ftd' and dev.acc) or (acp and has_policy):
            self.cover(did, 'FW-06', True, acp_check_reason(dev, views, 'FW-06') if acp else 'evaluada')
            for v in user_views:
                if v['is_permit'] and _pairs_cross(v['src_domains'], v['dst_domains']) and not v['ips_policy']:
                    self.add('FW-06', 'media', did, v['object'], 'Regla "%s" permite tráfico entre dominios (%s -> %s) '
                             'sin política de intrusión.' % (v['name'] or v['object'],
                                                             '/'.join(sorted(v['src_domains'])),
                                                             '/'.join(sorted(v['dst_domains']))),
                             v.get('acc_ref', v['ref']), _domain_note(v))
        else:
            self.cover(did, 'FW-06', False, 'solo FTD con show access-control-config' if is_fw else noapl)
        # FW-09
        if dev.platform == 'cisco_ftd' and dev.acc and dev.acc.get('default_action'):
            self.cover(did, 'FW-09', True, 'evaluada')
            da = dev.acc['default_action']
            if re.search(r'allow|trust|monitor|intrusion prevention|network discovery', da, re.I):
                self.add('FW-09', 'critica', did, 'default action', 'Acción por defecto de la política "%s": %s.'
                         % (dev.acc.get('policy', ''), da), dev.acc.get('default_action_ref') or dev.acc['ref'])
        elif acp and dev.acp.get('accion_por_defecto'):
            self.cover(did, 'FW-09', True, 'evaluada desde el PDF (Default Action)')
            da = dev.acp['accion_por_defecto']
            if re.search(r'allow|trust|monitor|intrusion prevention|network discovery', da, re.I):
                self.add('FW-09', 'critica', did, 'default action', 'Acción por defecto de la política "%s": %s.'
                         % (dev.acp['politica'], da), acp_ref(dev.acp['referencia_defecto']))
        elif dev.platform == 'pfsense' and dev.pf_rules and 'pf_rules_full' not in dev.flags:
            self.cover(did, 'FW-09', False, 'reglas capturadas con filtro (pfctl -s rules | ...): no se puede afirmar '
                       'que falta la regla de bloqueo por defecto')
        elif dev.platform == 'pfsense' and dev.pf_rules:
            self.cover(did, 'FW-09', True, 'evaluada')
            has_default = any(r['action'] == 'block' and not r['quick'] and r['src'] == 'any' and r['dst'] == 'any'
                              and not r['interface'] and r['direction'] in ('in', '') for r in dev.pf_rules)
            if not has_default:
                self.add('FW-09', 'critica', did, 'default block', 'No hay regla de bloqueo por defecto de entrada.',
                         dev.pf_rules[0]['ref'])
        else:
            self.cover(did, 'FW-09', False, noapl if not is_fw else 'sin acción por defecto capturada')

    def nat(self, dev):
        did = dev.device_id
        run = self.run
        if dev.platform == ACP_PLATFORM:
            for c in ('FW-07', 'FW-08'):
                self.cover(did, c, False, 'no aplica: el PDF de la Access Control Policy no trae reglas NAT')
            return
        if dev.nat:
            self.cover(did, 'FW-07', True, 'evaluada')
            for n in dev.nat:
                static = n['type'] in ('static', 'rdr')
                mapped_dom = iface_domain(run, dev, n['mapped_if'])[0] if n['mapped_if'] else UNKNOWN_DOMAIN
                if n.get('section') == 'pf':
                    host = n.get('internal_host', '').split(':')[0]
                    real_dom = run.resolver.by_ip(host) if is_ipv4(host.split('/')[0]) else None
                    real_dom = real_dom or UNKNOWN_DOMAIN
                else:
                    real_dom = iface_domain(run, dev, n['real_if'])[0] if n['real_if'] else UNKNOWN_DOMAIN
                    if real_dom == UNKNOWN_DOMAIN and n.get('original'):
                        real_dom = run.resolver.by_ip(n['original'].split()[0]) or UNKNOWN_DOMAIN
                n['real_domain'] = real_dom
                identity = n.get('original') and n.get('original') == n.get('translated')
                dt = (n.get('dst_translated') or '').strip()
                if dt and dt != (n.get('dst_original') or '').strip() and real_dom == 'EXTERNAL' and \
                        mapped_dom != 'EXTERNAL':
                    # 'destination static' escrito desde la interfaz externa: el destino traducido queda expuesto
                    host_dom = run.resolver.by_ip(dt.split('/')[0]) if is_ipv4(dt.split('/')[0]) else None
                    host_dom = host_dom or mapped_dom
                    sev = 'critica' if host_dom == 'OT' else 'alta'
                    note = 'dominio DESCONOCIDO: se aplicó la severidad menor' if host_dom == UNKNOWN_DOMAIN else ''
                    self.add('FW-07', sev, did, '%s %s' % (n['section'], n['line']),
                             'NAT de destino expone %s (%s) hacia EXTERNAL como %s.'
                             % (dt, host_dom, n.get('dst_original') or ''), n['ref'], note)
                    continue
                if static and not identity and mapped_dom == 'EXTERNAL' and real_dom != 'EXTERNAL':
                    sev = 'critica' if real_dom == 'OT' else 'alta'
                    note = 'dominio DESCONOCIDO: se aplicó la severidad menor' if real_dom == UNKNOWN_DOMAIN else ''
                    self.add('FW-07', sev, did, '%s %s' % (n['section'], n['line']),
                             'NAT %s expone %s (%s) hacia EXTERNAL como %s.' % (n['type'], n.get('internal_host') or
                                                                              n['original'], real_dom, n['translated']
                                                                              if n.get('section') != 'pf'
                                                                              else n['original']),
                             n['ref'], note)
        else:
            self.cover(did, 'FW-07', False, 'sin reglas NAT capturadas (show nat detail / pfctl -s nat)')
        counted = [n for n in dev.nat if n.get('translate_hits') != '' and n.get('untranslate_hits') != '']
        if counted:
            self.cover(did, 'FW-08', True, 'evaluada')
            for n in counted:
                if n['translate_hits'] == 0 and n['untranslate_hits'] == 0:
                    self.add('FW-08', 'baja', did, '%s %s' % (n['section'], n['line']),
                             'Regla NAT %s %s sin traducciones en ningún sentido.' % (n['section'], n['line']), n['ref'])
        else:
            self.cover(did, 'FW-08', False, 'sin contadores de NAT' if dev.nat else 'sin reglas NAT capturadas')

    # --- flujos ---
    def flows(self, did, rows, fw01_names, captured):
        if not rows:
            for c in ('FL-01', 'FL-02', 'FL-03', 'FL-04'):
                if captured:
                    self.cover(did, c, False, 'sin eventos de conexión del FMC para el equipo')
            return
        for c in ('FL-01', 'FL-02', 'FL-03', 'FL-04'):
            self.cover(did, c, True, 'evaluada')
        blocked_pairs = collections.OrderedDict()
        for r in rows:
            allowed = r['action'] and not re.search(r'block|deny|drop|reset|reject', r['action'], re.I)
            obj = '%s -> %s/%s' % (r['src_ip'], r['dst_ip'], r['dst_port'])
            svc = (r['protocol'], r['dst_port'])
            if allowed:
                if r['src_domain'] in ('IT', 'EXTERNAL') and r['dst_domain'] == 'OT':
                    for p, port, name in INDUSTRIAL_PORTS:
                        if svc == (p, port):
                            self.add('FL-01', 'critica', did, obj, 'Flujo permitido %s/%s (%s) de %s a OT: %s conexiones '
                                     '(regla "%s").' % (p, port, name, r['src_domain'], r['connections'], r['rule']),
                                     r['ref'])
                for p, port, name in CLEAR_ADMIN_PORTS:
                    if svc == (p, port):
                        self.add('FL-02', 'alta', did, obj, 'Flujo permitido de administración en claro %s/%s (%s): %s '
                                 'conexiones.' % (p, port, name, r['connections']), r['ref'])
                if r['rule'] in fw01_names:
                    self.add('FL-03', 'alta', did, obj, 'Flujo permitido por la regla any-any "%s" (FW-01): %s '
                             'conexiones.' % (r['rule'], r['connections']), r['ref'])
            else:
                doms = (r['src_domain'], r['dst_domain'])
                if r['src_domain'] != r['dst_domain'] and any(d in ('OT', 'OT-DMZ') for d in doms):
                    k = (r['src_zone'], r['dst_zone'])
                    bp = blocked_pairs.setdefault(k, {'connections': 0, 'ref': r['ref'], 'doms': doms})
                    bp['connections'] += r['connections']
        for (sz, dz), bp in blocked_pairs.items():
            self.add('FL-04', 'informativa', did, '%s -> %s' % (sz, dz), 'Flujos bloqueados %s (%s) -> %s (%s): %s '
                     'conexiones.' % (sz, bp['doms'][0], dz, bp['doms'][1], bp['connections']), bp['ref'])

    def acp_unused(self, dev, views, flows):
        """FL-05 (1.4.0, D17): regla de la política del PDF sin conexiones en los eventos exportados del FMC de sus
        equipos destino. Solo reglas con registro activo (Beginning o End = Yes y Defense Center = Yes)."""
        did = dev.device_id
        dests = sorted(set(host_key(d) for d in dev.acp['destinos'] if d))
        rows = [r for r in flows if r['device_id'] in dests]
        if not rows:
            self.cover(did, 'FL-05', False, 'sin eventos de conexión del FMC de los equipos destino (%s)'
                       % (', '.join(dests) or 'el PDF no trae equipos destino'))
            return
        total = sum(r['connections'] or 0 for r in rows)
        first = min([r['first_seen'] for r in rows if r['first_seen']] or [''])
        last = max([r['last_seen'] for r in rows if r['last_seen']] or [''])
        seen = set(r['device_id'] for r in rows)
        by_rule = collections.Counter()
        for r in rows:
            by_rule[r['rule']] += r['connections'] or 0
        user = [v for v in views if v['category'] == 'user']
        logged = [v for v in user if (v['logging'] or {}).get('dc') == 'Yes' and
                  'Yes' in ((v['logging'] or {}).get('begin'), (v['logging'] or {}).get('end'))]
        self.cover(did, 'FL-05', True, 'evaluada (%d reglas con registro activo; %d sin registro activo no '
                   'evaluables; eventos de %s)' % (len(logged), len(user) - len(logged), ', '.join(sorted(seen))))
        period = '%s – %s' % (first or '?', last or '?')
        for v in logged:
            if by_rule.get(v['name'], 0) == 0:
                self.add('FL-05', 'baja', did, v['object'],
                         'Regla "%s" sin conexiones en los eventos exportados del FMC (%d eventos de %s; periodo %s).'
                         % (v['name'] or v['object'], total, ', '.join(sorted(seen)), period), v['ref'])

    # --- plano de gestión ---
    def mgmt(self, dev):
        did = dev.device_id
        plat = dev.platform
        cfg = dev.cfg
        has_cfg = 'config' in dev.flags
        full = 'config_complete' in dev.flags
        cisco_fw = plat in ('cisco_asa', 'cisco_ftd')
        ios = plat in ('cisco_ios', 'cisco_iosxe', 'cisco_nxos', 'cisco_wlc9800')
        edge = plat == 'edgeos'
        nocfg = 'sin configuración capturada (show running-config / show configuration commands)'
        nofull = 'sin configuración completa (show running-config sin filtro y con su terminador)'
        noplat = 'no aplica o sin parser para la plataforma'
        partial = 'configuración parcial o filtrada: sin evidencia en lo capturado (no se afirma ausencia)'
        # MG-01
        if has_cfg and (cisco_fw or ios or edge):
            n0 = len(self.findings)
            for e in cfg['telnet_access']:
                self.add('MG-01', 'alta', did, e['value'], 'Telnet de administración permitido: "%s".' % e['value'], e['ref'])
            for ln in cfg['lines']:
                if ln['vty'] and ln['transport'] and any(x in ('telnet', 'all') for x in ln['transport']):
                    self.add('MG-01', 'alta', did, ln['name'], 'Líneas %s aceptan telnet (transport input %s).'
                             % (ln['name'], ' '.join(ln['transport'])), ln['ref'])
            for e in cfg['edgeos_services']:
                if e['svc'] == 'telnet':
                    self.add('MG-01', 'alta', did, 'service telnet', 'Servicio telnet habilitado.', e['ref'])
                    break
            if full and plat == 'cisco_ios':
                # CHK-15: IOS clásico sin 'transport input' en las vty: el valor por defecto depende de la versión
                for ln in cfg['lines']:
                    if ln['vty'] and not ln['transport'] and not cfg['telnet_access']:
                        self.add('MG-01', 'media', did, ln['name'], 'Líneas %s sin transport input: en IOS clásico el '
                                 'valor por defecto puede aceptar telnet (verifique con show line).' % ln['name'],
                                 ln['ref'], conf=CONF_INFERRED)
            self.cover(did, 'MG-01', bool(full or len(self.findings) > n0), 'evaluada' if (full or len(self.findings) > n0)
                       else partial)
        else:
            self.cover(did, 'MG-01', False, nocfg if (cisco_fw or ios or edge or plat == 'unknown') else noplat)
        # MG-02
        if cisco_fw and has_cfg:
            self.cover(did, 'MG-02', True, 'evaluada')
            http_on = bool(cfg['http_server'])
            for kind in ('ssh', 'http'):
                for e in cfg[kind + '_access']:
                    if kind == 'http' and not http_on:
                        continue
                    anyorig = (e['net'] == '0.0.0.0' and e['mask'] == '0.0.0.0') or e['net'] in ('::/0', '0::0/0')
                    # v1.2.0: EXTERNAL por dominio, por IP pública o por contener el next-hop de la ruta por defecto
                    ext, ext_why = is_external_iface(self.run, dev, e['if'])
                    if anyorig or ext:
                        why = 'desde cualquier origen' if anyorig else 'por una interfaz EXTERNAL (%s)' % ext_why
                        self.add('MG-02', 'alta', did, e['value'], 'Administración %s %s: "%s".'
                                 % (kind.upper(), why, e['value']), e['ref'])
        elif ios and full:
            self.cover(did, 'MG-02', True, 'evaluada')
            for ln in cfg['lines']:
                if ln['vty'] and not ln['access_class'] and not (ln['transport'] == ['none']):
                    self.add('MG-02', 'alta', did, ln['name'], 'Líneas %s sin access-class.' % ln['name'], ln['ref'])
        elif edge and full:
            self.cover(did, 'MG-02', True, 'evaluada')
            local_fw = bool(cfg['edgeos_fw_local'])
            for svc in ('ssh', 'gui'):
                entries = [e for e in cfg['edgeos_services'] if e['svc'] == svc]
                if entries and not any(e['path'][:1] == ['listen-address'] for e in entries) and not local_fw:
                    self.add('MG-02', 'alta', did, 'service %s' % svc, 'Servicio %s sin listen-address y sin firewall '
                             'local: accesible desde cualquier origen.' % svc, entries[0]['ref'])
        else:
            self.cover(did, 'MG-02', False, (nofull if (ios or edge) else nocfg) if (cisco_fw or ios or edge or
                                                                                     plat == 'unknown') else noplat)
        # MG-03
        if ios and has_cfg:
            for e in cfg['ios_http_server']:
                self.add('MG-03', 'media', did, 'ip http server', 'Servidor HTTP sin cifrar habilitado.', e['ref'])
            self.cover(did, 'MG-03', bool(full or cfg['ios_http_server']), 'evaluada' if (full or cfg['ios_http_server'])
                       else partial)
        else:
            self.cover(did, 'MG-03', False, nocfg if ios else 'solo IOS/IOS-XE')
        # MG-04
        if has_cfg or 'snmp_evidence' in dev.flags:
            if cfg['snmp_v12']:
                e = cfg['snmp_v12'][0]
                self.add('MG-04', 'media', did, 'snmp', 'SNMP v1/v2c con comunidad configurada (%d línea(s)).'
                         % len(cfg['snmp_v12']), e['ref'])
            ok = full or 'snmp_evidence' in dev.flags or bool(cfg['snmp_v12'] or cfg['snmp_v3'])
            self.cover(did, 'MG-04', ok, 'evaluada' if ok else partial)
        else:
            self.cover(did, 'MG-04', False, nocfg)
        # MG-05
        fxos_time = (dev.facts.get('time_source') or {}).get('value', '').upper() == 'FXOS'
        if not full and 'ntp_assoc' in dev.flags and not dev.ntp_assoc and fxos_time:
            # ASA en un chasis Firepower: la hora y el NTP se configuran en FXOS; la salida vacía es lo esperado
            self.cover(did, 'MG-05', False, 'la hora viene de FXOS (show clock detail): el NTP se configura en el '
                       'chasis; capture show ntp en FXOS')
        elif full or 'ntp_assoc' in dev.flags:
            self.cover(did, 'MG-05', True, 'evaluada')
            if full and not cfg['ntp_servers']:
                self.add('MG-05', 'media', did, 'ntp', 'Sin servidor NTP en la configuración completa.',
                         self._cfg_ref(dev))
            elif 'ntp_assoc' in dev.flags and not dev.ntp_assoc:
                ref_ = next((ref(c['file'], c['line_start'], c['line_end']) for c in dev.commands
                             if re.search(r'\bntp\b|ntp client|show time', c['command'], re.I)), '')
                self.add('MG-05', 'media', did, 'ntp', 'Sin asociaciones NTP (la salida de NTP no muestra servidores).',
                         ref_, conf=CONF_OUTPUT)
        else:
            self.cover(did, 'MG-05', False, nofull)
        # MG-06
        if full:
            self.cover(did, 'MG-06', True, 'evaluada')
            if not cfg['logging_hosts']:
                self.add('MG-06', 'media', did, 'logging', 'Sin servidor de registro remoto en la configuración completa.',
                         self._cfg_ref(dev))
        else:
            self.cover(did, 'MG-06', False, nofull)
        # MG-07
        logins = [c for c in dev.creds if c['kind'] == 'login']
        if logins:
            self.cover(did, 'MG-07', True, 'evaluada')
            weak = [c for c in logins if c['storage'] in WEAK_CREDENTIAL_STORAGE]
            if weak:
                cnt = collections.Counter(c['storage'] for c in weak)
                det = ', '.join('%s=%d' % (k, cnt[k]) for k in sorted(cnt))
                labels = ', '.join(sorted(set(c['label'] for c in weak)))
                self.add('MG-07', 'media', did, 'credenciales', 'Credenciales en texto claro, reversibles o MD5: %s '
                         '(%s).' % (det, labels), weak[0]['ref'])
        else:
            self.cover(did, 'MG-07', False, 'sin credenciales de acceso en la evidencia capturada')

    # --- v1.2.0: secretos en la fuente y respaldos sin cifrar ---
    def secrets(self, dev):
        """SEC-01: una ocurrencia por tipo de secreto presente en la fuente (conteo y referencias, nunca el valor)."""
        did = dev.device_id
        by_type = collections.OrderedDict()
        for file_name, line, rtype, klass in dev.redactions:
            # C-05: el digest MD5 de VTP es derivado (no un secreto en claro): se redacta pero no cuenta en SEC-01
            if klass == CLASS_SECRET and rtype not in SEC01_EXCLUDED_TYPES:
                by_type.setdefault(rtype, []).append(ref(file_name, line))
        if not dev.redactions and not dev.config_blocks:
            self.cover(did, 'SEC-01', False, 'sin configuración ni secretos en la evidencia capturada')
            return
        self.cover(did, 'SEC-01', True, 'evaluada')
        storage = collections.defaultdict(set)
        for c in dev.creds:
            storage[c['type']].add(c['storage'])
        for rtype in sorted(by_type):
            refs = by_type[rtype]
            st = ', '.join(sorted(storage.get(rtype, []))) or 'valor redactado'
            self.add('SEC-01', 'alta', did, rtype, '%d valor(es) secreto(s) de tipo %s en la fuente entregada '
                     '(almacenamiento: %s); se redactaron en este paquete.' % (len(refs), rtype, st),
                     ';'.join(refs[:10]) + (';...' if len(refs) > 10 else ''), conf=CONF_CONFIG)

    BACKUP_URL_RE = re.compile(r'(?<![a-z])(ftp|tftp|http)://', re.I)

    def backups(self, dev):
        """MG-10: respaldo de configuración por FTP, TFTP o HTTP (EEM, archive, kron, scheduler, commit-archive)."""
        did = dev.device_id
        if not dev.config_blocks:
            self.cover(did, 'MG-10', False, 'sin configuración capturada')
            return
        n0 = len(self.findings)
        self._mg10_scan(dev)
        ok = 'config_complete' in dev.flags or len(self.findings) > n0
        self.cover(did, 'MG-10', ok, 'evaluada' if ok else 'configuración parcial o filtrada: sin evidencia en lo '
                   'capturado (no se afirma ausencia)')

    def _mg10_scan(self, dev):
        did = dev.device_id
        for cb in dev.config_blocks:
            top = ''
            for ln, text in cb['lines']:
                st = text.strip()
                if text and not text[0].isspace():
                    top = st
                m = self.BACKUP_URL_RE.search(text)
                if not m:
                    continue
                ctx = None
                if re.search(r'\bcopy\b', st, re.I):
                    ctx = 'EEM/kron/scheduler (copy)' if re.match(r'^(?:action\s|cli\s|copy\s)', st) else 'copy'
                elif top.startswith('archive') and st.startswith('path '):
                    ctx = 'archive path'
                elif 'commit-archive' in st:
                    ctx = 'commit-archive'
                if ctx:
                    self.add('MG-10', 'alta', did, '%s %s' % (ctx, m.group(1).lower()),
                             'Respaldo de configuración por %s sin cifrar (%s).' % (m.group(1).upper(), ctx),
                             ref(cb['file'], ln), conf=CONF_CONFIG)

    def _cfg_ref(self, dev):
        for cb in dev.config_blocks:
            if cb['complete']:
                return ref(cb['file'], cb['start'], cb['end'])
        return ''

    # --- estado ---
    def state(self, dev):
        did = dev.device_id
        routing = [n for n in dev.neighbors if n['protocol'] in ('ospf', 'bgp')]
        if routing:
            self.cover(did, 'ST-01', True, 'evaluada')
            for n in routing:
                if n['protocol'] == 'ospf':
                    full = n['state'].upper().replace('-', '')
                    st = full.split('/')[0]
                    role = full.split('/')[1] if '/' in full else ''
                    if st not in ('FULL', '2WAY') or (st == '2WAY' and role in ('DR', 'BDR')):
                        self.add('ST-01', 'media', did, n['neighbor_id'] or n['neighbor_ip'],
                                 'Vecino OSPF %s en estado %s.' % (n['neighbor_id'], n['state']), n['ref'])
                else:
                    st = re.sub(r'\s+', '', n['state'] or '').lower()
                    if not n['established'] and st not in ('idle(admin)',):
                        self.add('ST-01', 'media', did, n['neighbor_ip'], 'Vecino BGP %s (AS %s) sin prefijos: %s.'
                                 % (n['neighbor_ip'], n['remote_as'], n['state']), n['ref'])
        else:
            self.cover(did, 'ST-01', False, 'sin vecinos OSPF/BGP capturados')
        fo = dev.facts.get('failover')
        if fo and (fo.get('state') or fo.get('this') or fo.get('other')):
            self.cover(did, 'ST-02', True, 'evaluada')
            if fo['state'] in ('On', ''):
                hosts = [h for h in (fo.get('this'), fo.get('other')) if h]
                bad = [h for h in hosts if re.search(r'Failed|Cold Standby|Disabled', h['state'], re.I)]
                other = fo.get('other')
                if other and other['state'] not in ('Standby Ready', 'Active') and other not in bad:
                    bad.append(other)
                if bad:
                    self.add('ST-02', 'alta', did, 'failover', 'Failover degradado: %s.'
                             % ', '.join('%s %s' % (h['role'], h['state']) for h in bad), fo['ref'])
        else:
            self.cover(did, 'ST-02', False, 'sin show failover')
        with_state = [r for r in dev.ifaces.values() if r['oper']]
        ha_sync = pfsync_degraded_iface(dev)
        if with_state:
            self.cover(did, 'ST-03', True, 'evaluada')
            for r in dev.ifaces.values():
                if ha_sync and iface_key(r['interface']) == iface_key(ha_sync):
                    continue  # se reporta como HA-02 (alta disponibilidad degradada)
                ref_ = r.get('status_ref') or (r['refs'][0] if r['refs'] else '')
                if r['oper'] == 'err-disabled':
                    self.add('ST-03', 'baja', did, r['interface'], 'Interfaz %s en err-disabled.' % r['interface'], ref_)
                elif (r['ipv4'] or r['nameif']) and r['admin'] not in ('down', 'disabled') and \
                        r['oper'] in ('down', 'notconnect'):
                    self.add('ST-03', 'baja', did, r['interface'], 'Interfaz %s habilitada, con IP o nameif, sin '
                             'enlace (%s).' % (r['interface'], r.get('oper_detail') or r['oper']), ref_)
        else:
            self.cover(did, 'ST-03', False, 'sin estado de interfaces')


def _first_ref(s):
    """Primera referencia archivo:línea de un texto 'campo=archivo:línea; ...' o 'archivo:línea;...'."""
    for part in re.split(r';\s*', s or ''):
        part = part.split('=', 1)[1] if re.match(r'^[a-z_]+=', part) else part
        if re.match(r'^.+:\d+(?:-\d+)?$', part.strip()):
            return part.strip()
    return ''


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


def flow_rows(run):
    """Filas de flows.csv con dominios resueltos por zona (o por IP)."""
    out = []
    for key, acc in run.flows.items():
        device, sz, dz, sip, dip, proto, port, action, rule = key
        did = host_key(device)

        def dom(zone, ip):
            if zone:
                d, _s = run.resolver.resolve_zone(did, zone)
                if d != UNKNOWN_DOMAIN:
                    return d
            return run.resolver.by_ip(ip) if is_ipv4(ip) else UNKNOWN_DOMAIN

        out.append({'device': device, 'src_zone': sz, 'dst_zone': dz, 'src_domain': dom(sz, sip) or UNKNOWN_DOMAIN,
                    'dst_domain': dom(dz, dip) or UNKNOWN_DOMAIN, 'src_ip': sip, 'dst_ip': dip, 'protocol': proto,
                    'dst_port': port, 'app': ';'.join(sorted(acc['apps'])), 'action': action, 'rule': rule,
                    'connections': acc['connections'], 'initiator_bytes': acc['initiator_bytes'],
                    'responder_bytes': acc['responder_bytes'], 'first_seen': acc['first_seen'] or '',
                    'last_seen': acc['last_seen'] or '', 'ref': acc['ref'], 'device_id': did})
    out.sort(key=lambda r: (r['device'], r['src_zone'], r['dst_zone'], r['src_ip'], r['dst_ip'], r['protocol'],
                            str(r['dst_port']), r['action'], r['rule']))
    return out


def evaluate_checks(run, devices, flows):
    """Ejecuta todas las verificaciones; devuelve (hallazgos ordenados, cobertura)."""
    eng = CheckEngine(run)
    # 1.4.0: los equipos virtuales de las políticas ACP (PDF) solo llevan las verificaciones de firewall y FL-05
    acp_devs = [d for d in devices if d.platform == ACP_PLATFORM]
    devices_real = [d for d in devices if d.platform != ACP_PLATFORM]
    eng._acp = dict((d.device_id, {'disabled': set(str(r['numero']) if r['numero'] is not None else r['nombre']
                                                   for r in d.acp['reglas'] if r['disable'])}) for d in acp_devs)
    fw01_by_dev = collections.defaultdict(set)
    for dev in devices:
        views = build_rule_views(run, dev)
        run.rule_views[dev.device_id] = views
        eng.firewall(dev, views)
        eng.nat(dev)
        # D18: las reglas FW-01 del PDF cuentan para FL-03 en cada equipo destino de la política
        targets = [dev.device_id] + ([host_key(d) for d in dev.acp['destinos'] if d]
                                     if dev.platform == ACP_PLATFORM else [])
        for f in eng.findings:
            if f['check'] == 'FW-01' and f['device_id'] == dev.device_id:
                for v in views:
                    if v['object'] == f['object'] and v['name']:
                        for t in targets:
                            fw01_by_dev[t].add(v['name'])
    flows_by_dev = collections.defaultdict(list)
    for r in flows:
        flows_by_dev[r['device_id']].append(r)
    captured = set(d.device_id for d in devices)
    for dev in devices_real:
        eng.flows(dev.device_id, flows_by_dev.get(dev.device_id, []), fw01_by_dev[dev.device_id], True)
    for did in sorted(set(flows_by_dev) - captured):
        eng.flows(did, flows_by_dev[did], fw01_by_dev.get(did, set()), False)
    for dev in acp_devs:
        eng.acp_unused(dev, run.rule_views[dev.device_id], flows)
    for dev in devices_real:
        eng.mgmt(dev)
        eng.state(dev)
    for dev in devices_real:
        eng.secrets(dev)
        eng.backups(dev)
        eng.clock(dev)
        eng.v12_checks(dev, devices_real)
    eng.cross_device(devices_real)
    for dev in acp_devs:
        done = set(c['check'] for c in eng.coverage if c['device_id'] == dev.device_id)
        for c in CHECKS:
            if c not in done:
                eng.cover(dev.device_id, c, False, ACP_NA_FLOWS if c.startswith('FL-') else ACP_NA_REASON)
    check_idx = dict((c, i) for i, c in enumerate(CHECKS))
    grouped, items = group_findings(eng.findings)
    eng.coverage.sort(key=lambda c: (c['device_id'], check_idx[c['check']]))
    return grouped, items, eng.coverage


def group_findings(occurrences):
    """Un hallazgo por (equipo, verificación); cada ocurrencia va a finding_items con su evidencia."""
    sev_idx = dict((s, i) for i, s in enumerate(SEVERITIES))
    check_idx = dict((c, i) for i, c in enumerate(CHECKS))
    occurrences.sort(key=lambda f: (sev_idx[f['severity']], f['device_id'], check_idx[f['check']], f['object'],
                                    f['evidence_ref']))
    groups = collections.OrderedDict()
    for f in occurrences:
        groups.setdefault((f['device_id'], f['check']), []).append(f)
    keys = sorted(groups, key=lambda k: (min(sev_idx[f['severity']] for f in groups[k]), k[0], check_idx[k[1]]))
    grouped = []
    items = []
    for i, k in enumerate(keys, 1):
        occ = groups[k]
        fid = 'F-%04d' % i
        sev = min((f['severity'] for f in occ), key=lambda x: sev_idx[x])
        confs = _unique(f['confianza'] for f in occ)
        notes = _unique(f['domain_note'] for f in occ if f['domain_note'])
        refs = _unique(f['evidence_ref'] for f in occ if f['evidence_ref'])
        if len(occ) == 1:
            obj, desc = occ[0]['object'], occ[0]['description']
        else:
            objs = _unique(f['object'] for f in occ)
            obj = '%d ocurrencias' % len(occ)
            desc = '%s: %d ocurrencias (%s%s). Detalle en Ocurrencias.' % (
                CHECKS[k[1]][0], len(occ), '; '.join(objs[:8]), '; ...' if len(objs) > 8 else '')
        grouped.append({'finding_id': fid, 'check': k[1], 'severity': sev, 'device_id': k[0], 'object': obj,
                        'description': desc, 'evidence_ref': ';'.join(refs[:12]) + (';...' if len(refs) > 12 else ''),
                        'recommendation_category': CHECKS[k[1]][1], 'domain_note': '; '.join(notes),
                        'condicion': CHECKS[k[1]][0], 'confianza': occ[0]['confianza'] if occ else confs[0],
                        'ocurrencias': len(occ)})
        for j, f in enumerate(occ, 1):
            ev = f['evidence_ref'].split(';')[0] if f['evidence_ref'] else ''
            fname, _sep, line = ev.rpartition(':') if ':' in ev else (ev, '', '')
            item = dict(f)
            item.update({'item_id': '%s-%02d' % (fid, j), 'finding_id': fid, 'file': fname, 'line': line})
            items.append(item)
    return grouped, items


# =============================================================================
# TOPOLOGÍA LÓGICA
# =============================================================================

def _topo_ifname(dev, name):
    """Nombre de interfaz para la topología (1.2.5): el de la interfaz del equipo si se capturó; si no, la abreviatura
    de CDP/LLDP expandida ('Ten 1/1/1', 'Gig 0' -> TenGigabitEthernet1/1/1, GigabitEthernet0). Así un mismo enlace visto
    en la tabla breve y en el detalle no aparece dos veces."""
    if not name:
        return name
    if dev is not None:
        rec = dev.ifaces.get(iface_key(name.replace(' ', '')))
        if rec is not None:
            return rec['interface']
    if re.match(r'^[A-Za-z][A-Za-z-]*\s?\d[\d/.:]*$', name):
        joined = name.replace(' ', '')
        if expand_iface(joined) != joined:
            return expand_iface(joined)
    return name


def build_topology(run, devices):
    """Resuelve vecinos contra equipos capturados (hostname, router-id, IP de interfaz o de gestión)."""
    index = collections.defaultdict(set)
    by_id = dict((d.device_id, d) for d in devices)
    for dev in devices:
        did = dev.device_id
        index[did].add(did)
        for _src, name in dev.hostnames:
            index[host_key(name)].add(did)
        for key in ('ospf_router_id', 'bgp_router_id'):
            for e in dev.cfg.get(key, []):
                index[e['value']].add(did)
        if dev.facts.get('bgp_router_id'):
            index[dev.facts['bgp_router_id']].add(did)
        for rec in dev.ifaces.values():
            if rec['admin'] == 'disabled':
                continue
            for ip in [rec['ipv4'], rec['standby_ip']] + [s.split('/')[0] for s in rec['secondary']]:
                if is_ipv4(ip) and not ip.startswith('127.') and ip != '0.0.0.0':
                    index[ip].add(did)
        mip = str(dev.facts.get('management_ip', '')).split('/')[0]
        if is_ipv4(mip):
            index[mip].add(did)

    def lookup(value):
        s = index.get(value)
        if s and len(s) == 1:
            return next(iter(s))
        return None

    edges = collections.OrderedDict()
    unresolved = collections.OrderedDict()
    for dev in devices:
        did = dev.device_id
        for nb in dev.neighbors:
            proto = nb['protocol']
            if proto in ('hsrp', 'vrrp', 'vpc', 'vlt'):
                continue  # grupos de redundancia y pares de chasis: no son adyacencias resolubles por nombre/IP
            if proto in ('cdp', 'lldp', 'ubnt', 'mndp'):
                cands = [host_key(nb['remote_name'] or nb['neighbor_id']), nb['neighbor_ip']]
                ident = host_key(nb['remote_name'] or nb['neighbor_id']) or nb['neighbor_ip']
            elif proto == 'bgp':
                cands = [nb['neighbor_ip'], nb['neighbor_id']]
                ident = nb['neighbor_ip'] or nb['neighbor_id']
            else:
                cands = [nb['neighbor_id'], nb['neighbor_ip']]
                ident = nb['neighbor_id'] or nb['neighbor_ip']
            target = None
            for c in cands:
                if c:
                    t = lookup(c)
                    if t and t != did:
                        target = t
                        break
            if target:
                pair = tuple(sorted((did, target)))
                e = edges.setdefault(pair, {'via': set(), 'ifaces': collections.defaultdict(set), 'refs': []})
                e['via'].add(proto)
                if nb['local_interface']:
                    # nombre completo de la interfaz local (Gi1/0/46 -> GigabitEthernet1/0/46)
                    e['ifaces'][did].add(_topo_ifname(dev, nb['local_interface']))
                if nb['remote_interface']:
                    e['ifaces'][target].add(_topo_ifname(by_id.get(target), nb['remote_interface']))
                e['refs'].append(nb['ref'])
            else:
                key = 'UNRESOLVED:%s:%s' % (proto, ident)
                u = unresolved.setdefault(key, {'seen_by': set(), 'ifaces': set(), 'remote': set(), 'proto': proto,
                                                'refs': []})
                u['seen_by'].add(did)
                u['refs'].append(nb['ref'])
                if nb['local_interface']:
                    u['ifaces'].add('%s:%s' % (did, _topo_ifname(dev, nb['local_interface'])))
                if nb['remote_interface']:
                    u['remote'].add(_topo_ifname(None, nb['remote_interface']))
    rows = []
    for (a, b), e in edges.items():
        rows.append({'a_device': a, 'a_interface': ';'.join(sorted(e['ifaces'][a])), 'b_device': b,
                     'b_interface': ';'.join(sorted(e['ifaces'][b])), 'via': ';'.join(sorted(e['via'])),
                     'resolved': 'si', 'source_ref': ';'.join(sorted(set(e['refs']))[:6])})
    for key, u in unresolved.items():
        rows.append({'a_device': ';'.join(sorted(u['seen_by'])), 'a_interface': ';'.join(sorted(u['ifaces'])),
                     'b_device': key, 'b_interface': ';'.join(sorted(u['remote'])), 'via': u['proto'],
                     'resolved': 'no', 'source_ref': ';'.join(sorted(set(u['refs']))[:6])})
    rows.sort(key=lambda r: (r['resolved'] != 'si', r['a_device'], r['b_device']))
    return rows


# =============================================================================
# MATRIZ DE SEGMENTACIÓN
# =============================================================================

def _action_label(action):
    a = (action or '').lower()
    if a in ('permit', 'pass', 'allow'):
        return 'Allow'
    if a in ('deny', 'block', 'drop'):
        return 'Block'
    return action or ''


def build_segmentation(run, devices, flows):
    """Matriz zona x zona y dominio x dominio: permitido por política vs. observado."""
    acc = collections.OrderedDict()

    def add(level, src, dst, basis, action, rule, services, amount):
        k = (level, src, dst, basis, action)
        e = acc.setdefault(k, {'rules': set(), 'services': set(), 'amount': 0})
        if rule:
            e['rules'].add(rule)
        e['services'] |= set(services)
        e['amount'] += amount or 0

    for dev in devices:
        for v in run.rule_views.get(dev.device_id, []):
            if v['category'] not in ('user', 'default'):
                continue
            action = _action_label(v['action'])
            svcs = ['%s/%s' % (p, lo if lo == hi else '%d-%d' % (lo, hi)) for p, lo, hi in v['services']] or ['any']
            szones = v['src_zones'] or sorted(set(a.src_if for a in v['aces'] if a.src_if)) or ['any']
            dzones = v['dst_zones'] or sorted(set(a.dst_if for a in v['aces'] if a.dst_if)) or ['any']
            sdoms = sorted(v['src_domains'])
            ddoms = sorted(v['dst_domains'])
            if v['category'] == 'default':
                szones = dzones = sdoms = ddoms = ['any']
            hits = v['hits_acl'] if v['hits_acl'] is not None else v['hits_policy']
            label = '%s:%s' % (dev.device_id, v['name'] or v['object'])
            if hits is not None:
                label += ' (aciertos=%s)' % hits
            # Los aciertos solo se suman cuando la regla corresponde a un único par; si abarca varios
            # pares no se pueden repartir y quedan solo en la columna de reglas.
            zh = (hits or 0) if len(szones) * len(dzones) == 1 else 0
            dh = (hits or 0) if len(sdoms) * len(ddoms) == 1 else 0
            for sz in szones:
                for dz in dzones:
                    add('zone', sz, dz, 'policy', action, label, svcs, zh)
            for sd in sdoms:
                for dd in ddoms:
                    add('domain', sd, dd, 'policy', action, label, svcs, dh)
    for r in flows:
        svc = '%s/%s' % (r['protocol'], r['dst_port'])
        label = '%s:%s' % (r['device_id'], r['rule'])
        add('zone', r['src_zone'] or '(sin zona)', r['dst_zone'] or '(sin zona)', 'observed', r['action'], label, [svc],
            r['connections'])
        add('domain', r['src_domain'], r['dst_domain'], 'observed', r['action'], label, [svc], r['connections'])
    rows = []
    for (level, src, dst, basis, action), e in acc.items():
        rows.append({'level': level, 'src': src, 'dst': dst, 'basis': basis, 'action': action,
                     'rules': ';'.join(sorted(e['rules'])), 'services': ';'.join(sorted(e['services'])),
                     'hits_or_connections': e['amount']})
    rows.sort(key=lambda r: (r['level'] != 'zone', r['basis'], r['src'], r['dst'], r['action']))
    return rows


# =============================================================================
# CONSTRUCCIÓN DE TABLAS
# =============================================================================

def _cell(v):
    """Valor de celda: None -> '', bool -> si/no, listas -> ';'."""
    if v is None:
        return ''
    if isinstance(v, bool):
        return 'si' if v else 'no'
    if isinstance(v, (list, tuple, set)):
        return ';'.join(str(x) for x in v)
    return str(v)


def _unique(seq):
    out = []
    for x in seq:
        if x not in out:
            out.append(x)
    return out


# (tabla, atributo de DeviceData) de las tablas de la fase 2
PHASE2_TABLES = (('vlans', 'vlans'), ('port_channels', 'port_channels'), ('arp', 'arp'), ('mac_table', 'macs'),
                 ('span_sessions', 'span'), ('vpn_peers', 'vpn'), ('ntp_associations', 'ntp_assoc'),
                 ('ospf_lsdb_router', 'lsdb_router'), ('ospf_lsdb_external', 'lsdb_external'),
                 # v1.2.0
                 ('failover_events', 'failover_events'), ('route_summary', 'route_summary'),
                 ('nat_stats', 'nat_stats'), ('route_lookups', 'route_lookups'), ('transceivers', 'transceivers'),
                 ('interface_errors', 'interface_errors'), ('stp', 'stp'), ('ospf_interfaces', 'ospf_interfaces'),
                 ('ospf_border_routers', 'ospf_border_routers'), ('ospf_lsdb_network', 'lsdb_network'),
                 ('ospf_lsdb_summary', 'lsdb_summary'), ('bgp_rib', 'bgp_rib'), ('bgp_advertised', 'bgp_advertised'),
                 ('pf_state_stats', 'pf_state_stats'))


def build_tables(run, devices, flows, findings, coverage, topology, segmentation):
    """Arma todas las tablas (listas de dicts) en orden estable."""
    t = collections.OrderedDict((name, []) for name in TABLE_COLUMNS)
    for info in run.files:
        t['files'].append({'file': info.name, 'sha256': info.sha256, 'size_bytes': info.size,
                           'encoding': info.encoding, 'line_endings': info.line_endings, 'status': info.status,
                           'devices': ';'.join(sorted(info.devices)), 'images_ignored': info.images_ignored,
                           'message': info.message})
    for dev in devices:
        did = dev.device_id
        f = dev.facts
        mgr = f.get('manager')
        t['devices'].append({
            'device_id': did, 'hostname': dev.hostname, 'platform': dev.platform, 'model': dev.model,
            'sw_version': dev.sw_version, 'lina_version': dev.lina_version, 'serials': ';'.join(dev.serials),
            'uptime': f.get('uptime', ''), 'last_config_change': f.get('last_config_change', ''),
            'last_reload_reason': f.get('last_reload_reason', ''), 'ha_mode': f.get('ha_mode', ''),
            'management_ip': f.get('management_ip', ''),
            'manager': ('host=%s; version=%s; registration=%s' % (mgr['host'], mgr['version'], mgr['registration'])
                        if mgr else ''),
            'config_complete': si_no(dev.config_complete), 'source_files': ';'.join(sorted(dev.source_files)),
            'fuente_hostname': f.get('hostname_source', ''), 'fuente_plataforma': f.get('platform_source', ''),
            'plataforma_validada': f.get('platform_validated', ''), 'clock': f.get('clock', ''),
            'clock_offset_s': f.get('clock_offset_s', ''), 'lifecycle': f.get('lifecycle', ''),
            'rom_version': f.get('rom_version', ''), 'image_file': f.get('image_file', ''),
            'config_register': f.get('config_register', ''), 'license': f.get('license', '')})
        for u in dev.units:
            t['units'].append({'device_id': did, 'unit': u['unit'], 'model': u.get('model', ''),
                               'serial': u.get('serial', ''), 'ha_role': u.get('ha_role', ''),
                               'ha_state': u.get('ha_state', ''), 'fuente_ha': u.get('fuente_ha', ''),
                               'source_ref': u.get('ref', '')})
        for c in dev.inventory:
            row = dict((k, c.get(k, '')) for k in ('name', 'descr', 'pid', 'vid', 'sn'))
            row.update({'device_id': did, 'source_ref': c.get('ref', '')})
            t['inventory_components'].append(row)
        for c in sorted(dev.commands, key=lambda x: (x['file'], x['line_start'])):
            row = dict((k, c[k]) for k in TABLE_COLUMNS['commands'] if k in c)
            row['device_id'] = did
            t['commands'].append(row)
        for rec in dev.ifaces.values():
            t['interfaces'].append({
                'device_id': did, 'interface': rec['interface'], 'nameif_or_zone': rec['nameif'],
                'domain': rec['domain'], 'domain_source': rec['domain_source'], 'vrf': rec['vrf'],
                'ipv4': rec['ipv4'], 'prefix_len': rec['prefix_len'], 'standby_ip': rec['standby_ip'],
                'secondary_ips': rec['secondary'], 'vip': rec['vip'], 'admin_status': rec['admin'],
                'oper_status': rec['oper'], 'vlan': rec['vlan'], 'security_level': rec['security_level'],
                'management_only': rec['management_only'],
                'description': rec['description'] or rec.get('description_short', ''),
                'port_status': rec.get('port_status', ''), 'duplex': rec.get('duplex', ''),
                'speed': rec.get('speed', ''), 'media_type': rec.get('media_type', ''),
                'ip_method': rec.get('ip_method', ''),
                'source_ref': ';'.join(_unique([r for r in rec['refs'] if r])[:4])})
        for name in sorted(dev.vrfs):
            v = dev.vrfs[name]
            t['vrfs'].append({'device_id': did, 'vrf': name, 'rd': v['rd'], 'interfaces': v['interfaces'],
                              'source_ref': v.get('ref', '')})
        for r in dev.routes:
            r['device_id'] = did  # se reutiliza el registro (sin copia) para no duplicar memoria
            if not r['fuente']:
                r['fuente'] = 'ejecucion'
            r['artefacto'] = 'si' if route_is_artifact(r) else 'no'
            t['routes'].append(r)
        for n in sorted(dev.neighbors, key=lambda x: ({'ospf': 0, 'bgp': 1, 'eigrp': 2, 'cdp': 3, 'lldp': 4}
                                                         .get(x['protocol'], 9), x['ref'])):
            row = dict((k, n.get(k, '')) for k in TABLE_COLUMNS['neighbors'] if k not in ('device_id', 'source_ref'))
            row['device_id'] = did
            row['source_ref'] = n.get('ref', '')
            t['neighbors'].append(row)
        for r in dev.acl_rows:
            meta = dev.acl_meta.get(r['acl'], {})
            if r['row_type'] == 'remark':
                r['rule_name'] = r['remark']
            r['device_id'] = did  # se reutiliza el registro (sin copia)
            r['applied_as'] = ';'.join(meta.get('applied', [])) + (' (control-plane)' if meta.get('control_plane')
                                                                   else '')
            r['source_ref'] = r.get('ref', '')
            t['acl_entries'].append(r)
        for v in run.rule_views.get(did, []):
            lg = v['logging'] or {}
            pfr = v.get('pf')
            if v.get('acp') is not None:
                t['policy_rules'].append(acp_policy_row(v))
                continue
            t['policy_rules'].append({
                'device_id': did, 'policy': v['policy'] or (v.get('acl', '') if v.get('acl') else
                                                            ('pf' if pfr else '')),
                'section': v['section'] or (('filter' if pfr else '')), 'order': v['order'], 'rule_id': v['rule_id'],
                'rule_name': v['name'], 'category': v['category'], 'action': v['action'],
                'src_zones': v['src_zones'], 'dst_zones': v['dst_zones'], 'src_domains': sorted(v['src_domains']),
                'dst_domains': sorted(v['dst_domains']),
                'src_networks': v['src_networks'] or ([pfr['src']] if pfr else sorted(set(a_src_text(a) for a in v['aces']))),
                'dst_networks': v['dst_networks'] or ([pfr['dst']] if pfr else sorted(set(a_dst_text(a) for a in v['aces']))),
                'dst_ports': v['dst_ports'] or ['%s/%s' % (p, lo if lo == hi else '%d-%d' % (lo, hi))
                                                for p, lo, hi in v['services']],
                'log_dc': lg.get('dc', ''), 'log_begin': lg.get('begin', ''), 'log_end': lg.get('end', ''),
                'ips_policy': v['ips_policy'], 'hits_acl': v['hits_acl'], 'hits_policy': v['hits_policy'],
                'shadowed_by': v['shadowed_by'],
                'source_ref': ';'.join(_unique([x for x in (v['ref'], v.get('acc_ref', '')) if x]))})
        for n in dev.nat:
            t['nat_rules'].append({'device_id': did, 'section': n['section'], 'line': n['line'], 'type': n['type'],
                                   'real_if': n['real_if'], 'mapped_if': n['mapped_if'], 'original': n['original'],
                                   'translated': n['translated'], 'translate_hits': n['translate_hits'],
                                   'untranslate_hits': n['untranslate_hits'], 'real_domain': n.get('real_domain', ''),
                                   'fuente': n.get('fuente', 'ejecucion'), 'source_ref': n.get('ref', '')})
        for o in dev.objects:
            t['objects'].append({'device_id': did, 'kind': o['kind'], 'name': o['name'], 'members': o['members'],
                                 'source_ref': o.get('ref', '')})
        t['mgmt_plane'].extend(mgmt_plane_rows(dev))
        for table, attr in PHASE2_TABLES:
            cols = [k for k in TABLE_COLUMNS[table] if k not in ('device_id', 'source_ref')]
            for rec in getattr(dev, attr):
                row = dict((k, rec.get(k, '')) for k in cols)
                row['device_id'] = did
                row['source_ref'] = rec.get('ref', '')
                t[table].append(row)
    for r in flows:
        row = dict((k, r[k]) for k in TABLE_COLUMNS['flows'][:-1])
        row['source_ref'] = r.get('ref', '')
        t['flows'].append(row)
    t['segmentation_matrix'] = segmentation
    t['topology_edges'] = topology
    t['findings'] = [dict((k, f[k]) for k in TABLE_COLUMNS['findings']) for f in findings]
    t['finding_items'] = [dict((k, f.get(k, '')) for k in TABLE_COLUMNS['finding_items'])
                          for f in getattr(run, 'finding_items', [])]
    t['checks_coverage'] = coverage
    reds = []
    for dev in devices:
        for file_name, line, rtype, klass in dev.redactions:
            reds.append({'file': file_name, 'line': line, 'device_id': dev.device_id, 'type': rtype,
                         'clasificacion': klass})
    reds.sort(key=lambda r: (r['file'], int(r['line']), r['type']))
    t['redactions'] = reds
    t['rancid_inventory'] = rancid_inventory_rows(run, devices)
    t['ospf_routers'] = ospf_router_rows(run, devices)
    t['inventario_ip'] = inventario_ip_rows(run, t)   # 1.5.0: solo lee las tablas anteriores
    if getattr(run, 'prev_tables', None) is not None:
        build_scrubber(run)   # la exportación previa trae los valores reusados ya depurados
        t['cambios'] = diff_rows(run.prev_tables, t, norm=lambda v: scrub_text(run, v))
    return t


def rancid_inventory_rows(run, devices):
    """router.db cruzado con los equipos capturados: por hostname (con o sin dominio) o por IP de una interfaz.

    cruce: 'capturado' (en el inventario y con captura), 'sin_captura' (en el inventario, sin captura) o
    'fuera_del_inventario' (capturado y ausente del router.db). Solo se cruza si hay un router.db.
    """
    if not run.rancid_inventory:
        return []
    idx = {}
    for dev in devices:
        for name in [dev.device_id, dev.hostname] + [h for _s, h in dev.hostnames]:
            if name:
                idx.setdefault(host_key(name), dev.device_id)
                idx.setdefault(host_key(name).split('.')[0], dev.device_id)
        for rec in dev.ifaces.values():
            for ip in [rec['ipv4'], rec['standby_ip']] + [x.split('/')[0] for x in rec['secondary']]:
                if ip:
                    idx.setdefault(ip, dev.device_id)
        mip = (dev.facts.get('management_ip') or '').split('/')[0]
        if mip:
            idx.setdefault(mip, dev.device_id)
    rows = []
    seen = set()
    for r in run.rancid_inventory:
        k = host_key(r['host'])
        did = idx.get(r['host']) or idx.get(k) or idx.get(k.split('.')[0], '')
        row = dict(r)
        row['captured'] = si_no(bool(did))
        row['device_id'] = did
        row['cruce'] = 'capturado' if did else 'sin_captura'
        if did:
            seen.add(did)
        rows.append(row)
    for dev in devices:
        if dev.device_id not in seen:
            rows.append({'host': '', 'type': '', 'state': '', 'comment': '', 'format': '', 'captured': 'si',
                         'device_id': dev.device_id, 'cruce': 'fuera_del_inventario', 'source_ref': ''})
    return rows


def _net_text(a):
    if a == ANY:
        return 'any'
    if a == 'unknown':
        return 'objeto'
    return str(a)


def a_src_text(a):
    return _net_text(a.src)


def a_dst_text(a):
    return _net_text(a.dst)


def mgmt_plane_rows(dev):
    """Filas de mgmt_plane.csv: una por evidencia; si no hay, una fila que dice si se evaluó."""
    cfg = dev.cfg
    has_cfg = 'config' in dev.flags
    full = 'config_complete' in dev.flags
    rows = []
    items = collections.OrderedDict((k, []) for k in ('ssh_access', 'telnet_access', 'http_access', 'http_server',
                                                      'snmp', 'ntp', 'logging_host', 'aaa', 'timezone',
                                                      'password_storage'))
    for e in cfg['ssh_access']:
        items['ssh_access'].append((e['value'], e['ref']))
    for e in cfg['telnet_access']:
        items['telnet_access'].append((e['value'], e['ref']))
    for ln in cfg['lines']:
        if ln['vty']:
            tr = ' '.join(ln['transport'] or ['(por defecto)'])
            val = '%s transport input %s; access-class %s' % (ln['name'], tr, ln['access_class'] or '(ninguno)')
            if ln['transport'] and any(x in ('telnet', 'all') for x in ln['transport']):
                items['telnet_access'].append((val, ln['ref']))
            items['ssh_access'].append((val, ln['ref']))
    for e in cfg['edgeos_services']:
        if e['svc'] in ('ssh', 'telnet', 'gui'):
            key = {'ssh': 'ssh_access', 'telnet': 'telnet_access', 'gui': 'http_server'}[e['svc']]
            items[key].append((e['value'], e['ref']))
    for e in cfg['http_access']:
        items['http_access'].append((e['value'], e['ref']))
    for e in cfg['http_server'] + cfg['ios_http_server'] + cfg['ios_https_server']:
        items['http_server'].append((e['value'], e['ref']))
    for e in cfg['http_status']:
        # show ip http server status (salida en ejecución)
        items['http_server'].append(('show ip http server status: HTTP %s (puerto %s); HTTPS %s (puerto %s); '
                                     'access-class %s; autenticación %s'
                                     % (e['http'] or '?', e['http_port'] or '?', e['https'] or '?',
                                        e['https_port'] or '?', e['access_class'] or '(ninguno)', e['auth'] or '?'),
                                     e['ref']))
    for e in cfg['snmp_v12']:
        items['snmp'].append(('v1/v2c: ' + e['value'], e['ref']))
    for e in cfg['snmp_v3']:
        items['snmp'].append(('v3: ' + e['value'], e['ref']))
    for e in cfg['ntp_servers']:
        items['ntp'].append((e['value'], e['ref']))
    for a in dev.ntp_assoc:
        items['ntp'].append(('asociación %s (sincronizado: %s)' % (a['server'], si_no(a['synced'])), a['ref']))
    for e in cfg['logging_hosts']:
        items['logging_host'].append((e['value'], e['ref']))
    for e in cfg['aaa']:
        items['aaa'].append((e['value'], e['ref']))
    for e in cfg['timezone'] + cfg['timezone_clock']:
        items['timezone'].append((e['value'], e['ref']))
    for c in dev.creds:
        if c['kind'] in ('login', 'key'):
            items['password_storage'].append(('%s (%s): %s' % (c['label'], c['type'], c['storage']), c['ref']))
    for item, entries in items.items():
        if entries:
            for val, r in entries:
                rows.append({'device_id': dev.device_id, 'item': item, 'value_sanitized': val, 'evaluated': 'si',
                             'evidence': r})
        else:
            if item == 'snmp' and 'snmp_evidence' in dev.flags:
                ev = True
            else:
                ev = full if item in ('ntp', 'logging_host') else has_cfg
            rows.append({'device_id': dev.device_id, 'item': item,
                         'value_sanitized': '(no configurado)' if ev else '(sin evidencia)', 'evaluated': si_no(ev),
                         'evidence': ''})
    return rows


# =============================================================================
# 1.5.0: INVENTARIO DE IP (ConfigParser 1.2.0, ARQUITECTURA §14): solo lee las tablas ya construidas
# =============================================================================

# Separadores de un valor de celda; '_', '.', '-', ':' y '/' no separan (un nombre como 10.1.1.1_srv no es una IP).
_INV_SPLIT_RE = re.compile(r'[\s;,()\[\]{}<>"\'=|]+')
_INV_CIDR_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$')
_INV_RANGE_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$')
_INV_PORT_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}(?:/[A-Za-z0-9]+)?$')   # pfSense: ip:puerto[/proto]
_INV_LOOPBACK = ipaddress.IPv4Network('127.0.0.0/8')
INVENTARIO_RANGE_CAP = 64   # CIDR exactos de un rango (un rango absurdo no inunda la tabla)


def _inv_mask_shape(ip):
    return is_contiguous_mask(ip) or is_contiguous_wildcard(ip)


def _inv_net(ip, plen):
    """(tipo, entero, prefijo): un CIDR con bits de host (10.1.1.5/24) es la dirección de ese host."""
    v = ip_to_int(ip)
    if v is None or plen is None or not 0 <= plen <= 32:
        return []
    net = ipaddress.IPv4Network((v, plen), strict=False)
    if plen == 32 or int(net.network_address) != v:
        return [('host', v, 32)]
    return [('red', v, plen)]


def _inv_range(a, b):
    lo, hi = ip_to_int(a), ip_to_int(b)
    if lo is None or hi is None or lo > hi:
        return []
    nets = []
    for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(lo), ipaddress.IPv4Address(hi)):
        nets.append(('host', int(n.network_address), 32) if n.prefixlen == 32
                    else ('red', int(n.network_address), n.prefixlen))
        if len(nets) >= INVENTARIO_RANGE_CAP:
            break
    return nets


def inv_addresses(text):
    """IPv4 de un valor de celda: [(tipo, entero, prefijo)].

    Cuenta un token solo si es exactamente una IPv4, un CIDR, un rango a-b o ip:puerto. Una IPv4 seguida de una
    máscara o wildcard forma una red (0.0.0.0 después de una dirección es la wildcard de host); un valor con forma de
    máscara o wildcard que aparece solo no cuenta. 'range a b' (ASA) es un rango."""
    toks = [t for t in _INV_SPLIT_RE.split(text or '') if t]
    out = []
    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ''
        if t.lower() == 'range' and is_ipv4(nxt) and i + 2 < len(toks) and is_ipv4(toks[i + 2]):
            out += _inv_range(nxt, toks[i + 2])
            i += 3
            continue
        if is_ipv4(t):
            if _inv_mask_shape(t):
                i += 2 if is_ipv4(nxt) and _inv_mask_shape(nxt) else 1   # 0.0.0.0 0.0.0.0 (any): fuera
                continue
            if is_ipv4(nxt) and _inv_mask_shape(nxt):
                if nxt == '0.0.0.0':
                    plen = 32
                elif is_contiguous_mask(nxt):
                    plen = mask_to_len(nxt)
                else:
                    plen = 32 - bin(ip_to_int(nxt)).count('1')
                out += _inv_net(t, plen)
                i += 2
                continue
            out += _inv_net(t, 32)
            i += 1
            continue
        m = _INV_CIDR_RE.match(t)
        if m and is_ipv4(m.group(1)):
            out += _inv_net(m.group(1), int(m.group(2)))
        else:
            m = _INV_RANGE_RE.match(t)
            if m and is_ipv4(m.group(1)) and is_ipv4(m.group(2)):
                out += _inv_range(m.group(1), m.group(2))
            else:
                m = _INV_PORT_RE.match(t)
                if m and is_ipv4(m.group(1)) and not _inv_mask_shape(m.group(1)):
                    out += _inv_net(m.group(1), 32)
        i += 1
    return [x for x in out if _inv_keep(*x)]


def _inv_keep(kind, v, plen):
    """Fuera: 0.0.0.0 (también 0.0.0.0/0), 255.255.255.255 y 127.0.0.0/8."""
    if v == 0 or v == 0xFFFFFFFF:
        return False
    return not ipaddress.IPv4Network((v, plen), strict=False).subnet_of(_INV_LOOPBACK)


def _inv_refs(*values):
    refs = []
    for v in values:
        refs += [x for x in _cell(v).split(';') if x]
    return ';'.join(_unique(refs)[:4])


def inventario_ip_rows(run, tables):
    """Tabla inventario_ip: una fila por (dirección, equipo, rol, contexto) a partir de las demás tablas."""
    def g(r, k):
        return _cell(r.get(k, ''))

    resolver = getattr(run, 'resolver', None)
    platform = dict((g(r, 'device_id'), g(r, 'platform')) for r in tables['devices'])
    connected = {}     # device_id -> [(red, vrf, interfaz)]
    if_domain = {}     # (device_id, interfaz) -> dominio
    for r in tables['interfaces']:
        did, ifname = g(r, 'device_id'), g(r, 'interface')
        if g(r, 'domain') and g(r, 'domain') != UNKNOWN_DOMAIN:
            if_domain[(did, ifname)] = g(r, 'domain')
        cidrs = ['%s/%s' % (g(r, 'ipv4'), g(r, 'prefix_len'))] if g(r, 'prefix_len').isdigit() else []
        cidrs += [x.strip() for x in g(r, 'secondary_ips').split(';') if '/' in x]
        for c in cidrs:
            m = _INV_CIDR_RE.match(c)
            if m and is_ipv4(m.group(1)) and int(m.group(2)) < 32:
                connected.setdefault(did, []).append((ipaddress.IPv4Network(c, strict=False), g(r, 'vrf'), ifname))
    rows = {}

    def add(did, kind, v, plen, rol, tabla, ref, interfaz='', vrf='', mac='', detalle='', domain=None):
        net = ipaddress.IPv4Network((v, plen), strict=False)
        if kind == 'red':
            red = str(net)
        else:
            addr = ipaddress.IPv4Address(v)
            cands = [c for c in connected.get(did, []) if addr in c[0]]
            cands.sort(key=lambda c: (-c[0].prefixlen, c[1] != vrf, c[2]))
            red = str(cands[0][0]) if cands else ''
        if not domain:
            domain = (resolver.by_ip(net) if resolver is not None else None) or \
                if_domain.get((did, interfaz)) or UNKNOWN_DOMAIN
        row = {'ip': str(ipaddress.IPv4Address(v)), 'prefix_len': str(plen), 'tipo': kind, 'rol': rol,
               'device_id': did, 'interfaz': interfaz, 'vrf': vrf, 'mac': mac, 'red': red, 'dominio': domain,
               'detalle': detalle, 'tabla_origen': tabla}
        key = tuple(row[c] for c in TABLE_COLUMNS['inventario_ip'][:-1])
        prev = rows.get(key)
        row['source_ref'] = _inv_refs(prev['source_ref'] if prev else '', ref)
        rows[key] = row

    def add_text(did, text, rol, tabla, ref, **kw):
        for kind, v, plen in inv_addresses(text):
            add(did, kind, v, plen, rol, tabla, ref, **kw)

    for r in tables['interfaces']:
        did, ifname, ref = g(r, 'device_id'), g(r, 'interface'), g(r, 'source_ref')
        kw = {'interfaz': ifname, 'vrf': g(r, 'vrf'), 'domain': g(r, 'domain') or UNKNOWN_DOMAIN}
        add_text(did, g(r, 'ipv4'), 'interfaz', 'interfaces', ref, **kw)
        cidrs = ['%s/%s' % (g(r, 'ipv4'), g(r, 'prefix_len'))] if g(r, 'prefix_len').isdigit() else []
        for sec in [x.strip() for x in g(r, 'secondary_ips').split(';') if x.strip()]:
            add_text(did, sec, 'secundaria', 'interfaces', ref, **kw)
            cidrs.append(sec)
        for c in cidrs:   # red conectada: la de la dirección principal y la de cada secundaria con prefijo
            m = _INV_CIDR_RE.match(c)
            if m and is_ipv4(m.group(1)) and int(m.group(2)) < 32:
                n = ipaddress.IPv4Network(c, strict=False)
                if _inv_keep('red', int(n.network_address), n.prefixlen):
                    add(did, 'red', int(n.network_address), n.prefixlen, 'red_conectada', 'interfaces', ref, **kw)
        add_text(did, g(r, 'standby_ip'), 'standby', 'interfaces', ref, **kw)
        for vip in [x for x in g(r, 'vip').split(';') if x]:
            add_text(did, vip, 'vip', 'interfaces', ref, **kw)
    if_refs = dict(((g(r, 'device_id'), g(r, 'ipv4')), g(r, 'source_ref')) for r in tables['interfaces'])
    for r in tables['devices']:
        did, mip = g(r, 'device_id'), g(r, 'management_ip')
        add_text(did, mip, 'gestion', 'devices', if_refs.get((did, mip.split('/')[0]), ''))
    for r in tables['arp']:
        add_text(g(r, 'device_id'), g(r, 'ip'), 'arp', 'arp', g(r, 'source_ref'), interfaz=g(r, 'interface'),
                 vrf=g(r, 'vrf'), mac=g(r, 'mac'))
    for r in tables['neighbors']:
        did, ref, proto = g(r, 'device_id'), g(r, 'source_ref'), g(r, 'protocol')
        kw = {'interfaz': g(r, 'local_interface'),
              'detalle': ' '.join(x for x in (proto, g(r, 'remote_name')) if x)}
        if proto in ('hsrp', 'vrrp'):
            # IOS no llena standby_ip/vip de interfaces: la IP del grupo es la virtual y 'standby=<ip>' (show standby
            # brief) es el router en espera; 'activo=<ip>' es un vecino.
            add_text(did, g(r, 'neighbor_ip'), 'vip', 'neighbors', ref, **kw)
            for part in g(r, 'remote_name').split(';'):
                k, _s, val = part.strip().partition('=')
                if k in ('standby', 'activo'):
                    add_text(did, val, 'standby' if k == 'standby' else 'vecino', 'neighbors', ref, **kw)
            continue
        add_text(did, g(r, 'neighbor_ip'), 'vecino', 'neighbors', ref, **kw)
    for r in tables['routes']:
        did, ref, kw = g(r, 'device_id'), g(r, 'source_ref'), {'interfaz': g(r, 'interface'), 'vrf': g(r, 'table')}
        if g(r, 'prefix_len').isdigit() and is_ipv4(g(r, 'prefix')) and int(g(r, 'prefix_len')) <= 32:
            n = ipaddress.IPv4Network((ip_to_int(g(r, 'prefix')), int(g(r, 'prefix_len'))), strict=False)
            if _inv_keep('red', int(n.network_address), n.prefixlen):   # fuera 0.0.0.0/0
                add(did, 'red', int(n.network_address), n.prefixlen, 'red_enrutada', 'routes', ref,
                    detalle=g(r, 'protocol'), **kw)
        add_text(did, g(r, 'next_hop'), 'next_hop', 'routes', ref, **kw)
    for r in tables['vpn_peers']:
        did, ref = g(r, 'device_id'), g(r, 'source_ref')
        kw = {'interfaz': g(r, 'interface'), 'detalle': g(r, 'kind')}
        add_text(did, g(r, 'peer'), 'vpn_par', 'vpn_peers', ref, **kw)
        add_text(did, g(r, 'local_address'), 'vpn_local', 'vpn_peers', ref, **kw)
        add_text(did, g(r, 'remote_networks'), 'red_remota_vpn', 'vpn_peers', ref, **kw)
    for r in tables['ntp_associations']:
        add_text(g(r, 'device_id'), g(r, 'server'), 'ntp', 'ntp_associations', g(r, 'source_ref'))
    for r in tables['mgmt_plane']:
        add_text(g(r, 'device_id'), g(r, 'value_sanitized'), 'servicio_gestion', 'mgmt_plane', g(r, 'evidence'),
                 detalle=g(r, 'item'))
    for r in tables['nat_rules']:
        did, ref, det = g(r, 'device_id'), g(r, 'source_ref'), 'sección %s, línea %s' % (g(r, 'section'), g(r, 'line'))
        add_text(did, g(r, 'original'), 'nat_original', 'nat_rules', ref, detalle=det)
        add_text(did, g(r, 'translated'), 'nat_traducida', 'nat_rules', ref, detalle=det)
    for r in tables['objects']:
        rol = 'objeto_acp' if platform.get(g(r, 'device_id')) == ACP_PLATFORM else 'objeto'
        add_text(g(r, 'device_id'), g(r, 'members'), rol, 'objects', g(r, 'source_ref'), detalle=g(r, 'name'))
    agg = collections.OrderedDict()   # flujos: (equipo, rol, ip) -> [conexiones, flujos, refs]
    for r in tables['flows']:
        for col, rol in (('src_ip', 'flujo_origen'), ('dst_ip', 'flujo_destino')):
            for kind, v, _plen in inv_addresses(g(r, col)):
                if kind != 'host':
                    continue
                a = agg.setdefault((g(r, 'device'), rol, v), [0, 0, []])
                a[0] += to_int(g(r, 'connections'), 0) or 0
                a[1] += 1
                a[2].append(g(r, 'source_ref'))
    for (did, rol, v), (conn, nflows, refs) in agg.items():
        add(did, 'host', v, 32, rol, 'flows', _inv_refs(*refs),
            detalle='%d conexiones en %d flujo%s' % (conn, nflows, '' if nflows == 1 else 's'))
    out = list(rows.values())
    out.sort(key=lambda r: (0 if r['tipo'] == 'red' else 1, ip_to_int(r['ip']), int(r['prefix_len']),
                            r['device_id'], r['rol'], r['interfaz'], r['detalle'], r['vrf'], r['mac'], r['red'],
                            r['dominio'], r['tabla_origen'], r['source_ref']))
    return out


def inventario_resumen(tables):
    """(hosts únicos, redes únicas, filas) de inventario_ip."""
    rows = tables.get('inventario_ip', [])
    hosts = set(r['ip'] for r in rows if r['tipo'] == 'host')
    redes = set((r['ip'], r['prefix_len']) for r in rows if r['tipo'] == 'red')
    return len(hosts), len(redes), len(rows)


def inventario_linea(tables):
    return 'Inventario de IP: %d hosts y %d redes únicos (%d filas)' % inventario_resumen(tables)


# =============================================================================
# SEUDONIMIZACIÓN (sección 7)
# =============================================================================

class Pseudonymizer(object):
    """Reemplaza IPv4 por N<6 hex>.<último octeto>; los 6 hex son HMAC-SHA256 de la /24."""

    def __init__(self, key):
        self.key = key
        self.map = {}

    @staticmethod
    def exempt(ip):
        if ip in ('0.0.0.0', '127.0.0.1'):
            return True
        return is_contiguous_mask(ip) or is_contiguous_wildcard(ip)

    def token(self, ip):
        a, b, c, d = ip.split('.')
        h = hmac.new(self.key, ('%s.%s.%s' % (a, b, c)).encode('ascii'), hashlib.sha256).hexdigest()[:6]
        return 'N%s.%s' % (h, d)

    def apply(self, text):
        if not text or '.' not in text:
            return text

        def rep(m):
            ip = m.group(1)
            if self.exempt(ip):
                return ip
            tok = self.map.get(ip)
            if tok is None:
                tok = self.map[ip] = self.token(ip)
            return tok

        return IPV4_RE.sub(rep, text)


# =============================================================================
# REPORTES (Markdown en español) Y DIAGRAMAS
# =============================================================================

def md_escape(s):
    return _cell(s).replace('|', '\\|').replace('\n', ' ')


def md_table(columns, rows, headers=None):
    """Tabla Markdown simple."""
    hdr = headers or columns
    out = ['| ' + ' | '.join(hdr) + ' |', '|' + '|'.join('---' for _ in hdr) + '|']
    for r in rows:
        out.append('| ' + ' | '.join(md_escape(r.get(c, '') if isinstance(r, dict) else r[i])
                                     for i, c in enumerate(columns)) + ' |')
    return '\n'.join(out)


def report_resumen(run, tables, devices):
    sev = collections.Counter(f['severity'] for f in tables['findings'])
    lines = ['# Resumen de la corrida', '',
             'Generado por netcap_parser %s. Este paquete solo contiene información redactada.' % __version__, '',
             '## Equipos (%d)' % len(devices), '',
             md_table(['device_id', 'platform', 'model', 'sw_version', 'serials', 'config_complete'],
                      tables['devices'], ['Equipo', 'Plataforma', 'Modelo', 'Versión', 'Series', 'Config. completa']),
             '', '## Conteos', '']
    for name in ('interfaces', 'routes', 'neighbors', 'acl_entries', 'policy_rules', 'nat_rules', 'flows',
                 'topology_edges', 'findings', 'vlans', 'port_channels', 'arp', 'mac_table', 'span_sessions',
                 'vpn_peers', 'ntp_associations', 'ospf_lsdb_router', 'ospf_lsdb_external'):
        lines.append('- %s: %d filas' % (name, len(tables[name])))
    lines.append('- ' + inventario_linea(tables) + ' (tables/inventario_ip.csv)')
    kl = collections.Counter(r['clasificacion'] for r in tables['redactions'])
    lines.append('- redacciones: %d secretos; %d bloque(s) de certificado conservados (son públicos); no '
                 'redactados por no ser secretos: %d referencia(s) a archivo, %d valor(es) fijo(s)'
                 % (kl.get(CLASS_SECRET, 0), kl.get(CLASS_PUBLIC_BLOCK, 0), kl.get(CLASS_FILE_REF, 0),
                    kl.get(CLASS_FIXED, 0)))
    lines += ['', '## Hallazgos por severidad', '']
    for s in SEVERITIES:
        lines.append('- %s: %d' % (SEVERITY_LABEL[s], sev.get(s, 0)))
    skipped = [f for f in tables['files'] if f['status'] != 'parsed']
    lines += ['', '## Archivos omitidos (%d)' % len(skipped), '']
    if skipped:
        lines.append(md_table(['file', 'status', 'message'], skipped, ['Archivo', 'Estado', 'Acción para recuperarlo']))
    else:
        lines.append('Ninguno.')
    for kind, items in external_rows(run).items():
        lines += ['', '## Reportes %s (%d)' % (kind.upper(), len(items)), '']
        lines.append(md_table(['c%d' % i for i in range(len(items[0]))],
                              [dict(('c%d' % i, v) for i, (_k, v) in enumerate(p)) for p in items],
                              [k for k, _v in items[0]]))
    cmds = collections.Counter(c['status'] for c in tables['commands'])
    lines += ['', '## Comandos', '', ', '.join('%s: %d' % (k, cmds[k]) for k in sorted(cmds)), '']
    return '\n'.join(lines) + '\n'


def report_hallazgos(tables):
    lines = ['# Hallazgos', '',
             'Cada hallazgo cita su evidencia como `archivo:línea` del archivo de entrada. Las recomendaciones son '
             'categorías, no comandos de configuración.', '']
    if any(':p.' in (f['evidence_ref'] or '') for f in tables['findings']):   # 1.4.0
        lines += ['En las reglas del PDF de la Access Control Policy (equipos `acp-<política>`) la evidencia es '
                  '`archivo.pdf:p.N`: N es la página del PDF. Las reglas marcadas "(disable)" en su nombre se '
                  'informan con severidad informativa (el PDF no indica si la regla está habilitada).', '']
    for s in SEVERITIES:
        rows = [f for f in tables['findings'] if f['severity'] == s]
        lines += ['## %s (%d)' % (SEVERITY_LABEL[s], len(rows)), '']
        if rows:
            lines.append(md_table(['finding_id', 'check', 'device_id', 'object', 'description', 'evidence_ref',
                                   'recommendation_category', 'domain_note'], rows,
                                  ['ID', 'Verificación', 'Equipo', 'Objeto', 'Descripción', 'Evidencia',
                                   'Recomendación', 'Nota de dominio']))
        else:
            lines.append('Sin hallazgos.')
        lines.append('')
    lines += ['## Catálogo de verificaciones', '']
    lines.append(md_table(['c', 't', 'r'], [{'c': k, 't': v[0], 'r': v[1]} for k, v in CHECKS.items()],
                          ['Código', 'Qué detecta', 'Categoría de recomendación']))
    return '\n'.join(lines) + '\n'


def report_cobertura(run, tables, devices):
    lines = ['# Cobertura', '',
             'Qué se procesó por equipo, qué quedó sin parser, qué verificaciones no se evaluaron y por qué.', '']
    for dev in devices:
        did = dev.device_id
        cmds = [c for c in tables['commands'] if c['device_id'] == did]
        cnt = collections.Counter(c['status'] for c in cmds)
        lines += ['## %s (%s)' % (did, dev.platform), '',
                  'Comandos: ' + ', '.join('%s=%d' % (k, cnt[k]) for k in sorted(cnt)), '']
        for status, title in (('unparsed', 'Sin parser'), ('error', 'Con error'), ('truncated', 'Truncados')):
            rows = [c for c in cmds if c['status'] == status]
            if rows:
                lines += ['### %s' % title, '', md_table(['command', 'file', 'line_start'], rows,
                                                         ['Comando', 'Archivo', 'Línea']), '']
        nov = [c for c in tables['checks_coverage'] if c['device_id'] == did and c['evaluated'] == 'no']
        if nov:
            lines += ['### Verificaciones no evaluadas', '', md_table(['check', 'reason'], nov, ['Verificación', 'Motivo']),
                      '']
        nv = sorted(set(c['parser'] for c in cmds if c.get('validated') == 'no'))
        if nv:
            lines += ['### Parsers no validados con salida real (validado=no)', '', ', '.join(nv), '']
        notes = [n for n in run.counter_notes if n[0] == did]
        if notes:
            lines += ['### Diferencias de contadores', '']
            for _d, obj, txt in notes:
                lines.append('- %s: %s' % (obj, txt))
            lines.append('')
        else:
            if any(v['has_counters'] for v in run.rule_views.get(did, [])):
                lines += ['Contadores por regla: la suma de ACE efectivas coincide con la fila padre y con Rule Hits.',
                          '']
        for acl, meta in dev.acl_meta.items():
            if 'declared' in meta:
                lines.append('- ACL %s: %s elementos declarados, %s ACE efectivas.' % (acl, meta['declared'],
                                                                                    meta.get('effective', '')))
        errs = [n for n in dev.notes if n[0] == 'parser_error']
        for n in errs:
            lines.append('- Parser %s falló en %s (excepción %s); el bloque quedó como unparsed.' % (n[2], n[1], n[3]))
        lines.append('')
    lines += ['## Parsers registrados', '',
              md_table(['p', 'c', 'v'], [{'p': f.__name__, 'c': '/'.join(fams), 'v': 'si' if val else 'no'}
                                          for fams, _s, f, val in _unique_parsers()],
                       ['Parser', 'Familia de prompt', 'Validado con muestra']), '',
              '## Límites conocidos', '',
              '- Seudonimización: cada /24 recibe un prefijo de token propio; una red /16 no queda relacionada con '
              'sus /24 (sección 7).',
              '- Las verificaciones de ausencia (MG-05, MG-06, MG-02 en IOS y EdgeOS) solo se evalúan con la '
              'configuración completa.',
              '- La salida de cada comando, con o sin parser, se copia ya redactada a raw_sanitized/ (salvo con '
              '--no-raw): las tablas no guardan todas las columnas.', '']
    return '\n'.join(lines) + '\n'


def _unique_parsers():
    seen = set()
    out = []
    for fams, spec, func, val in PARSER_REGISTRY:
        if func.__name__ in seen:
            continue
        seen.add(func.__name__)
        out.append((fams, spec, func, val))
    return out


def report_segmentacion(tables):
    lines = ['# Segmentación', '',
             'Se distinguen siempre dos bases: **policy** (lo que la política permite o bloquea, con aciertos de '
             'regla) y **observed** (lo que se observó en eventos de conexión del FMC).', '',
             'En la base policy, los aciertos de una regla que abarca varios pares no se pueden repartir entre ellos: '
             'se muestran junto al nombre de la regla y no se suman en la columna de aciertos. La acción por defecto '
             'se muestra como any -> any.', '']
    for level, title in (('domain', 'Dominio x dominio'), ('zone', 'Zona x zona')):
        for basis, btitle in (('policy', 'Permitido/bloqueado por política'), ('observed', 'Observado (conexiones)')):
            rows = [r for r in tables['segmentation_matrix'] if r['level'] == level and r['basis'] == basis]
            lines += ['## %s - %s' % (title, btitle), '']
            if rows:
                lines.append(md_table(['src', 'dst', 'action', 'services', 'rules', 'hits_or_connections'], rows,
                                      ['Origen', 'Destino', 'Acción', 'Servicios', 'Reglas',
                                       'Aciertos' if basis == 'policy' else 'Conexiones']))
            else:
                lines.append('Sin datos.')
            lines.append('')
    return '\n'.join(lines) + '\n'


def report_flujos(tables):
    flows = tables['flows']
    lines = ['# Flujos de comunicación', '', 'Fuente: eventos de conexión del FMC (CSV), agregados por equipo, zonas, '
             'IP, protocolo, puerto, acción y regla.', '']
    by_dom = collections.OrderedDict()
    by_svc = collections.OrderedDict()
    for r in flows:
        k = (r['src_domain'], r['dst_domain'], r['action'])
        by_dom[k] = by_dom.get(k, 0) + int(r['connections'])
        s = ('%s/%s' % (r['protocol'], r['dst_port']), r['action'])
        by_svc[s] = by_svc.get(s, 0) + int(r['connections'])
    lines += ['## Top por par de dominios', '']
    rows = [{'a': k[0], 'b': k[1], 'c': k[2], 'n': v} for k, v in sorted(by_dom.items(), key=lambda x: (-x[1], x[0]))]
    lines += [md_table(['a', 'b', 'c', 'n'], rows, ['Origen', 'Destino', 'Acción', 'Conexiones']) if rows else 'Sin datos.',
              '', '## Top por servicio', '']
    rows = [{'s': k[0], 'c': k[1], 'n': v} for k, v in sorted(by_svc.items(), key=lambda x: (-x[1], x[0]))]
    lines += [md_table(['s', 'c', 'n'], rows, ['Servicio', 'Acción', 'Conexiones']) if rows else 'Sin datos.', '',
              '## Top de flujos (por conexiones)', '']
    top = sorted(flows, key=lambda r: (-int(r['connections']), r['src_ip'], r['dst_ip']))[:50]
    lines.append(md_table(['device', 'src_zone', 'dst_zone', 'src_ip', 'dst_ip', 'protocol', 'dst_port', 'action',
                           'rule', 'connections'], top) if top else 'Sin datos.')
    return '\n'.join(lines) + '\n'


def dot_id(s):
    return '"%s"' % _cell(s).replace('"', "'")


def diagram_flows(tables):
    lines = ['digraph flows {', '  rankdir=LR;', '  node [shape=box];']
    agg = collections.OrderedDict()
    for r in tables['flows']:
        k = (r['src_zone'] or r['src_domain'], r['dst_zone'] or r['dst_domain'], r['action'])
        agg[k] = agg.get(k, 0) + int(r['connections'])
    for (s, d, a), n in sorted(agg.items()):
        style = 'solid' if not re.search(r'block|deny', a, re.I) else 'dashed'
        lines.append('  %s -> %s [label=%s, style=%s];' % (dot_id(s), dot_id(d), dot_id('%s %d' % (a, n)), style))
    lines.append('}')
    return '\n'.join(lines) + '\n'


def diagram_topology(tables, devices):
    lines = ['graph topology {', '  node [shape=box];']
    for d in devices:
        lines.append('  %s [label=%s];' % (dot_id(d.device_id), dot_id('%s\\n%s' % (d.device_id, d.platform))))
    for e in tables['topology_edges']:
        if e['resolved'] == 'si':
            lines.append('  %s -- %s [label=%s];' % (dot_id(e['a_device']), dot_id(e['b_device']), dot_id(e['via'])))
        else:
            lines.append('  %s [shape=ellipse, style=dashed];' % dot_id(e['b_device']))
            for a in e['a_device'].split(';'):
                lines.append('  %s -- %s [style=dashed, label=%s];' % (dot_id(a), dot_id(e['b_device']), dot_id(e['via'])))
    lines.append('}')
    return '\n'.join(lines) + '\n'


def report_device(run, dev, tables):
    did = dev.device_id
    f = dev.facts

    def rows(name):
        return [r for r in tables[name] if r.get('device_id') == did]

    lines = ['# %s' % did, '', '## Identidad y alta disponibilidad', '',
             md_table(['k', 'v'], [{'k': k, 'v': v} for k, v in (
                 ('Hostname', dev.hostname), ('Plataforma', dev.platform), ('Modelo', dev.model),
                 ('Versión', dev.sw_version), ('Versión lina', dev.lina_version), ('Series', ';'.join(dev.serials)),
                 ('Uptime', f.get('uptime', '')), ('Último cambio de configuración', f.get('last_config_change', '')),
                 ('Motivo de la última recarga', f.get('last_reload_reason', '')), ('HA', f.get('ha_mode', '')),
                 ('IP de gestión', f.get('management_ip', '')),
                 ('Gestor', tables['devices'][[d['device_id'] for d in tables['devices']].index(did)]['manager']),
                 ('UUID', f.get('uuid', '')), ('VDB', f.get('vdb', '')),
                 ('Router-id OSPF', ';'.join(e['value'] for e in dev.cfg.get('ospf_router_id', []))),
                 ('BGP (AS local / router-id)', ('%s / %s' % (f.get('bgp_local_as', f.get('bgp_local_as_cfg', '')),
                                                              f.get('bgp_router_id', ''))) if
                  (f.get('bgp_local_as') or f.get('bgp_local_as_cfg')) else ''),
                 ('Conexiones (en uso / máximo)', ('%s / %s' % (f['conn_count']['in_use'], f['conn_count']['most_used']))
                  if f.get('conn_count') else ''),
                 ('Configuración completa', si_no(dev.config_complete))) if v], ['Dato', 'Valor']), '']
    u = rows('units')
    if u:
        lines += ['### Unidades', '', md_table(['unit', 'model', 'serial', 'ha_role', 'ha_state'], u), '']
    sections = [
        ('Interfaces', 'interfaces', ['interface', 'nameif_or_zone', 'domain', 'domain_source', 'vrf', 'ipv4',
                                      'prefix_len', 'standby_ip', 'admin_status', 'oper_status', 'vlan',
                                      'description']),
        ('VRF', 'vrfs', ['vrf', 'rd', 'interfaces']),
        ('Vecinos', 'neighbors', ['protocol', 'neighbor_id', 'neighbor_ip', 'local_interface', 'remote_name', 'state',
                                  'remote_as', 'prefixes_received']),
        ('NAT', 'nat_rules', ['section', 'line', 'type', 'real_if', 'mapped_if', 'original', 'translated',
                              'translate_hits', 'untranslate_hits', 'real_domain']),
        ('Política (reglas)', 'policy_rules', ['order', 'rule_id', 'rule_name', 'category', 'action', 'src_zones',
                                               'dst_zones', 'dst_ports', 'log_dc', 'log_begin', 'log_end',
                                               'ips_policy', 'hits_acl', 'hits_policy', 'shadowed_by']),
        ('Plano de gestión', 'mgmt_plane', ['item', 'value_sanitized', 'evaluated', 'evidence']),
        ('VLAN (validado=no)', 'vlans', ['vlan', 'name', 'status', 'ports']),
        ('Port-channels (validado=no)', 'port_channels', ['port_channel', 'protocol', 'status', 'members']),
        ('Pares de VPN (validado=no)', 'vpn_peers', ['peer', 'local_address', 'kind', 'state', 'interface',
                                                     'remote_networks', 'uptime']),
        ('NTP (validado=no)', 'ntp_associations', ['server', 'reference', 'stratum', 'reach', 'status', 'synced']),
        ('Sesiones SPAN (validado=no)', 'span_sessions', ['session', 'type', 'state', 'source', 'direction',
                                                          'destination']),
    ]
    for title, name, cols in sections:
        r = rows(name)
        if not r:
            continue
        lines += ['## %s' % title, '', md_table(cols, r), '']
        if name == 'interfaces':
            routes = rows('routes')
            if routes:
                cnt = collections.Counter((x['table'], x['protocol']) for x in routes)
                defaults = [x for x in routes if x['prefix'] == '0.0.0.0' and str(x['prefix_len']) == '0']
                lines += ['## Resumen de ruteo', '',
                          md_table(['t', 'p', 'n'], [{'t': k[0], 'p': k[1], 'n': v} for k, v in sorted(cnt.items())],
                                   ['Tabla', 'Protocolo', 'Entradas']), '']
                if defaults:
                    lines.append('Ruta por defecto: ' + '; '.join('%s via %s (%s, tabla %s)' % (
                        x['code'], x['next_hop'] or x['interface'], x['protocol'], x['table']) for x in defaults))
                else:
                    lines.append('Ruta por defecto: no capturada.')
                lines.append('')
    if dev.acc:
        lines += ['Acción por defecto de la política %s: %s.' % (dev.acc.get('policy', ''),
                                                               dev.acc.get('default_action', '')), '']
    fnd = rows('findings')
    lines += ['## Hallazgos (%d)' % len(fnd), '']
    lines.append(md_table(['finding_id', 'check', 'severity', 'object', 'evidence_ref'], fnd) if fnd else 'Sin hallazgos.')
    unp = [c for c in rows('commands') if c['status'] in ('unparsed', 'error', 'truncated')]
    lines += ['', '## Comandos sin parser, con error o truncados', '']
    lines.append(md_table(['command', 'status', 'file', 'line_start'], unp) if unp else 'Ninguno.')
    return '\n'.join(lines) + '\n'


def _ranges(nums):
    """[1,2,3,7,9,10] -> '1-3, 7, 9-10'."""
    out = []
    nums = sorted(set(nums))
    i = 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        out.append(str(nums[i]) if i == j else '%d-%d' % (nums[i], nums[j]))
        i = j + 1
    return ', '.join(out)


def config_sanitized_files(dev):
    """Configuraciones redactadas alineadas con la fuente: la línea N del archivo es la línea N de la fuente.

    Sin encabezado. Los valores redactados se reemplazan en su lugar; cada línea omitida (interior de un
    certificado) se sustituye por una línea marcador; las líneas fuera de la configuración quedan vacías y la
    primera de ellas lo indica. Devuelve [(nombre_archivo, texto, meta)]; la meta va a <equipo>.meta.json.
    """
    by_file = collections.OrderedDict()
    for cb in dev.config_blocks + [dict(x, superseded=True) for x in dev.superseded_config_blocks] + \
            list(dev.export_config_blocks):
        by_file.setdefault(cb['file'], []).append(cb)
    order = sorted(by_file, key=lambda f: (not any(cb['complete'] for cb in by_file[f]), list(by_file).index(f)))
    out = []
    for i, fname in enumerate(order):
        blocks = by_file[fname]
        lines = {}
        omitted = set()
        for cb in blocks:
            for ln, t in cb['lines']:
                lines[ln] = t
            omitted.update(cb.get('omitted', []))
        nums = list(lines) + list(omitted)
        if not nums:
            continue
        first, last = min(nums), max(nums)
        fam = blocks[0].get('family')
        cert_marker = '! <omitido: llave privada>' if fam in ('cisco', 'clish', None) else '# <omitido>'
        body = []
        outside = []
        for n in range(1, last + 1):
            if n in lines:
                body.append(lines[n])
            elif n in omitted:
                body.append(cert_marker)
            else:
                body.append('')
                if n < first:
                    outside.append(n)
        if first > 1:
            mark = '!' if cert_marker.startswith('!') else '#'
            body[0] = '%s <líneas 1-%d de la fuente: fuera de la configuración>' % (mark, first - 1)
        name = safe_name(dev.device_id) + ('' if i == 0 else '__%d' % (i + 1))
        meta = {'sanitized_file': 'configs_sanitized/%s.txt' % name, 'source_file': fname,
                'alignment': 'línea N = línea N de la fuente',
                'blocks': [dict({'line_start': cb['start'], 'line_end': cb['end'], 'command': cb['cmd'],
                                 'complete': bool(cb['complete'])},
                                **({'evaluada': 'no (idéntica a otra captura del mismo equipo)'}
                                   if cb.get('duplicate') else
                                   ({'evaluada': 'no (reemplazada por una configuración más reciente)'}
                                    if cb.get('superseded') else {})))
                           for cb in blocks],
                'omitted_lines_certificates': _ranges(omitted),
                'lines_outside_configuration': _ranges(outside),
                'redaction_marker': '<REDACTED:tipo>'}
        out.append((name, '\n'.join(body) + '\n', meta))
    return out


def ip_aviso(opts):
    """1.5.0: (título, texto) del aviso para el revisor sobre las direcciones IP del paquete."""
    producto = (opts.manifest_extra or {}).get('product') == 'ConfigParser'
    if opts.pseudonymize:
        return ('Las direcciones IP de este paquete están seudonimizadas',
                'Las IPv4 se reemplazaron por seudónimos (N<6 hex>.<último octeto>) en todo el paquete, también en '
                'el inventario de IP; el mapa y la llave quedaron fuera del paquete.')
    return ('Aviso: este paquete contiene las direcciones IP reales',
            'Las IPv4 de interfaces, rutas, vecinos, objetos, NAT, flujos y el inventario de IP (tables/'
            'inventario_ip.csv) son las reales. Revise que puedan enviarse; si no, %s.'
            % ('vuelva a correr con seudonimizar = si en config/opciones.ini' if producto
               else 'vuelva a correr con --pseudonymize'))


def leeme_revision(run, tables, outputs_info):
    pseudo = run.opts.pseudonymize
    aviso_t, aviso_x = ip_aviso(run.opts)
    red = collections.Counter(r['type'] for r in tables['redactions'] if r['clasificacion'] == CLASS_SECRET)
    lines = ['# LÉAME - Revisión antes de enviar', '',
             'Este paquete lo generó netcap_parser %s en el equipo del cliente. El proveedor solo recibe la carpeta '
             '`export/` (o `export.zip`) **después** de que el área de seguridad la revise y la apruebe.' % __version__,
             '', '**%s.** %s' % (aviso_t, aviso_x), '',
             '- ' + inventario_linea(tables) + '.',
             '', '## Qué se quitó', '',
             '- Contraseñas, hashes, llaves precompartidas, llaves privadas y comunidades SNMP se reemplazaron por '
             '`<REDACTED:tipo>`. El valor nunca se escribió en ningún archivo.',
             '- Los certificados (públicos) se conservan completos.',
             '- Redacciones por tipo: ' + (', '.join('%s=%d' % (k, red[k]) for k in sorted(red)) or 'ninguna'),
             '- `tables/redactions.csv` lista cada redacción con archivo, línea, equipo y tipo (sin valor).',
             '- Salidas crudas: %s.' % (('incluidas en `raw_sanitized/` (ya redactadas; todos los comandos, también '
                                         'los que tienen parser, y el texto sin prompt; %d candidato(s) a secreto '
                                         'junto a una palabra clave quedaron como `<REDACTED:candidato>`)'
                                         % run.raw_candidates_redacted) if run.opts.include_raw
                                        else 'no incluidas (--no-raw): lo que las tablas no guardan no está en el '
                                        'paquete'), '',
             '## Direcciones IP', '',
             ('- Las IPv4 son **seudónimos** (`N<6 hex>.<último octeto>`); el mapa y la llave quedaron solo en '
              '`local_only/`, que nunca se envía.' if pseudo else
              '- Las IPv4 son **reales**. Para enviar seudónimos vuelva a correr con %s.'
              % ('`seudonimizar = si` en `config/opciones.ini`'
                 if (run.opts.manifest_extra or {}).get('product') == 'ConfigParser' else '`--pseudonymize`')),
             '- Límite conocido: una red /16 no queda relacionada con sus /24 al seudonimizar.', '',
             '## Cómo verificarlo', '',
             '1. Abra los CSV de `tables/` en Excel y busque: `password`, `secret`, `key`, `community`, `$1$`, `$9$`, '
             '`$sha512$`, `BEGIN`. Solo deben aparecer como palabra de la configuración seguida de `<REDACTED:...>`.',
             '2. Revise `configs_sanitized/`: la línea N de cada archivo es la línea N de la fuente; el archivo y las '
             'líneas de origen están en `<equipo>.meta.json`.',
             '3. Compare `manifest.json`: SHA-256 de cada entrada y de cada salida, y el resultado de la verificación '
             'automática de secretos (%s).' % run.secret_scan.get('result', ''),
             '4. Verifique el SHA-256 de `export.zip` contra `export.zip.sha256`.', '',
             '## Cómo leer los hallazgos', '',
             '- **Hallazgos** (`tables/findings.csv`) tiene un renglón por equipo y verificación. Cuando hay varias '
             'ocurrencias, la descripción termina en «Detalle en Ocurrencias».',
             '- **Ocurrencias** es la hoja del libro Excel que corresponde a `tables/finding_items.csv`: una fila por '
             'ocurrencia, con objeto, archivo, línea y evidencia.',
             '- **Confianza**: «confirmado por config», «confirmado por salida», «inferido» o «no concluyente». Por '
             'ejemplo, una ACL estándar sin referencia en un export RANCID que no trae `snmp-server community` es «no '
             'concluyente», porque RANCID quita esas líneas.',
             '- El libro Excel usa encabezados en español; la hoja **Diccionario** da, para cada columna, la clave '
             'técnica que usan los CSV.',
             '- `comandos_faltantes.txt` solo trae comandos de lectura. Cada comando lleva su nota en la línea '
             'anterior (`!` en Cisco, Dell y Hirschmann; `#` en EdgeOS, pfSense y RouterOS). La configuración de '
             'EdgeOS, pfSense y RouterOS se pide como export del repositorio, en la sección «Exports», nunca como '
             'comando.', '',
             '## Contenido', '',
             md_table(['path', 'records', 'desc'], outputs_info, ['Archivo', 'Registros', 'Qué contiene']), '',
             '## Aprobación', '',
             '- [ ] Revisé que no aparezcan contraseñas, llaves privadas ni comunidades.',
             '- [ ] Revisé que las IP %s.' % ('estén seudonimizadas' if pseudo else 'puedan enviarse (son reales)'),
             '- [ ] Revisé que no se incluyan salidas crudas no autorizadas.',
             '- [ ] Apruebo el envío de `export.zip` (SHA-256 en `export.zip.sha256`).', '',
             'Nombre: ______________________  Área: ______________________  Fecha: ____________', '']
    return '\n'.join(lines) + '\n'


TABLE_DESCRIPTIONS = {
    'files': 'archivos de entrada: estado, codificación, SHA-256', 'devices': 'inventario de equipos',
    'units': 'unidades físicas (failover, stack) y series', 'inventory_components': 'componentes de show inventory',
    'commands': 'cada comando capturado y su estado', 'interfaces': 'interfaces, IP, dominio y estado',
    'vrfs': 'VRF', 'routes': 'tablas de ruteo',
    'neighbors': 'vecinos OSPF, BGP, EIGRP, CDP, LLDP, HSRP, VRRP, vPC/VLT y descubrimiento',
    'acl_entries': 'entradas de ACL (ASA/FTD)', 'policy_rules': 'reglas de política (FTD, ASA, pfSense)',
    'nat_rules': 'reglas NAT', 'objects': 'objetos y grupos', 'mgmt_plane': 'plano de gestión',
    'flows': 'flujos agregados (FMC)', 'segmentation_matrix': 'matriz de segmentación',
    'topology_edges': 'topología lógica', 'findings': 'hallazgos', 'checks_coverage': 'verificaciones evaluadas o no',
    'redactions': 'redacciones (sin valores)',
    'vlans': 'VLAN (fase 2, validado=no)', 'port_channels': 'port-channels y miembros (fase 2, validado=no)',
    'arp': 'tabla ARP (fase 2, validado=no)', 'mac_table': 'tabla MAC (fase 2, validado=no)',
    'span_sessions': 'sesiones SPAN (fase 2, validado=no)',
    'vpn_peers': 'pares de VPN y estado, sin llaves (fase 2, validado=no)',
    'ntp_associations': 'asociaciones NTP (fase 2, validado=no)',
    'ospf_lsdb_router': 'LSDB de OSPF: LSA de router por enlace (fase 2, validado=no)',
    'ospf_lsdb_external': 'LSDB de OSPF: LSA externas (fase 2, validado=no)',
    'inventario_ip': 'inventario de IP: cada IPv4 de las demás tablas por equipo, rol y contexto (1.5.0)',
}


# =============================================================================
# ESCRITURA, VERIFICACIÓN DE SECRETOS, MANIFIESTO Y ZIP (secciones 6, 13)
# =============================================================================

# --- Productos v1.2.0 (se completan en sus secciones) ---

def extra_reports(run, tables, devices):
    """Reportes adicionales [(ruta, texto)]."""
    return []


# =============================================================================
# v1.2.0: FUNCIONALIDAD NUEVA (sección 6): diff, comandos faltantes, grafo OSPF, reloj y ciclo de vida
# =============================================================================

TZ_OFFSETS = {'UTC': 0, 'GMT': 0, 'Z': 0, 'EST': -5, 'EDT': -4, 'CST': -6, 'CDT': -5, 'MST': -7, 'MDT': -6,
              'PST': -8, 'PDT': -7, 'CET': 1, 'CEST': 2, 'WET': 0, 'WEST': 1, 'EET': 2, 'EEST': 3}
_CLOCK_RES = [
    re.compile(r'^(?P<flag>[*.]?)(?P<h>\d{1,2}):(?P<m>\d{2}):(?P<s>\d{2})(?:\.\d+)?\s+(?P<tz>[A-Za-z][A-Za-z0-9+-]{0,9})'
               r'\s+[A-Za-z]{3}\s+(?P<mon>[A-Za-z]{3})\s+(?P<d>\d{1,2})\s+(?P<y>\d{4})'),
    re.compile(r'^[A-Za-z]{3}\s+(?P<mon>[A-Za-z]{3})\s+(?P<d>\d{1,2})\s+(?P<h>\d{1,2}):(?P<m>\d{2}):(?P<s>\d{2})\s+'
               r'(?P<tz>[A-Za-z][A-Za-z0-9+-]{0,9})\s+(?P<y>\d{4})'),
]


def parse_device_clock(text):
    """'*10:20:30.123 UTC Mon Mar 2 2026' o 'Mon Mar  2 10:20:30 UTC 2026' -> dict o None."""
    s = text.strip()
    for rx in _CLOCK_RES:
        m = rx.match(s)
        if not m:
            continue
        mon = MONTHS.get(m.group('mon').lower()[:3])
        if not mon:
            return None
        try:
            local = datetime.datetime(int(m.group('y')), mon, int(m.group('d')), int(m.group('h')), int(m.group('m')),
                                      int(m.group('s')))
        except ValueError:
            return None
        tz = m.group('tz').upper()
        off = TZ_OFFSETS.get(tz)
        utc = local - datetime.timedelta(hours=off) if off is not None else None
        flag = m.groupdict().get('flag') or ''
        if not flag and s[:1] in '*.':
            flag = s[:1]
        # IOS: '*' = hora no autoritativa; '.' = autoritativa pero NTP sin sincronizar
        return {'raw': s, 'local': local, 'tz': tz, 'utc': utc, 'unsynced': flag in ('*', '.'), 'flag': flag}
    return None


MG11 = ('MG-11', ('Reloj del equipo desfasado o sin sincronización NTP', 'sincronizar la hora con NTP', 'presencia'))


def human_seconds(sec):
    """-6061 -> '1 h 41 min'; -376763188 -> '4360 días'."""
    a = abs(int(sec))
    if a >= 86400:
        return '%d días' % (a // 86400)
    if a >= 3600:
        return '%d h %d min' % (a // 3600, a % 3600 // 60)
    if a >= 60:
        return '%d min' % (a // 60)
    return '%d s' % a


def clock_offsets(run, devices):
    """Desfase del reloj de cada equipo (devices.csv: clock, clock_offset_s). La referencia es la hora UTC que la
    herramienta de captura anotó justo después de 'show clock'; si no hay, la hora de la corrida."""
    run_time = run.started.replace(tzinfo=None)
    for dev in devices:
        c = dev.facts.get('clock_info')
        if not c:
            continue
        dev.facts['clock'] = c['raw']
        if c['utc'] is not None:
            dev.facts['clock_dt_utc'] = c['utc']
            cr = dev.facts.get('clock_ref_utc')
            ref_time = cr['utc'] if cr else run_time
            dev.facts['clock_offset_ref'] = 'captura' if cr else 'corrida'
            dev.facts['clock_offset_s'] = int((c['utc'] - ref_time).total_seconds())


# --- Ciclo de vida provisto por el usuario -----------------------------------------------

def load_lifecycle(path):
    """CSV del usuario: tipo (modelo|version), valor, fin_venta, fin_soporte[, nota]. Sin fechas en el código."""
    if not path:
        return []
    if not os.path.isfile(fs_path(path)):
        raise FatalError('No existe --lifecycle.')
    rows = []
    with open(fs_path(path), 'r', encoding='utf-8-sig', newline='') as fh:
        for r in csv.DictReader(fh):
            r = dict((k.strip().lower(), (v or '').strip()) for k, v in r.items() if k)
            tipo = r.get('tipo') or r.get('type') or ''
            valor = r.get('valor') or r.get('value') or r.get('match') or ''
            if not valor:
                continue
            rows.append({'tipo': 'version' if tipo.lower().startswith('ver') else 'modelo', 'valor': valor,
                         'fin_venta': r.get('fin_venta') or r.get('end_of_sale') or '',
                         'fin_soporte': r.get('fin_soporte') or r.get('end_of_support') or '',
                         'nota': r.get('nota') or r.get('note') or ''})
    return rows


def annotate_lifecycle(run, devices):
    rows = run.lifecycle
    if not rows:
        return
    today = run.started.date().isoformat()
    for dev in devices:
        notes = []
        for r in rows:
            target = dev.model if r['tipo'] == 'modelo' else dev.sw_version
            if target and (target.lower() == r['valor'].lower() or target.lower().startswith(r['valor'].lower())):
                txt = '%s %s: fin de venta %s, fin de soporte %s' % (r['tipo'], r['valor'], r['fin_venta'] or '?',
                                                                     r['fin_soporte'] or '?')
                if r['fin_soporte'] and r['fin_soporte'] < today:
                    txt += ' (sin soporte a la fecha de la corrida)'
                if r['nota']:
                    txt += ' - ' + r['nota']
                notes.append(txt)
        if notes:
            dev.facts['lifecycle'] = '; '.join(notes)


# --- Grafo OSPF desde la LSDB ------------------------------------------------------------

def decode_ospf_tag(tag):
    """Etiqueta automática de BGP en LSA externas: 0xD0000000 + AS -> 'BGP AS n'."""
    v = to_int(str(tag), None) if not str(tag).lower().startswith('0x') else int(str(tag), 16)
    if v is None:
        return str(tag)
    if 0xD0000000 <= v < 0xE0000000:
        return 'BGP AS %d' % (v - 0xD0000000)
    return str(v)


def ospf_router_rows(run, devices):
    """Routers vistos en la LSDB: áreas, ABR/ASBR, enlaces y externas agrupadas por router anunciante."""
    info = collections.OrderedDict()

    def rec(rid):
        return info.setdefault(rid, {'router_id': rid, 'areas': set(), 'abr': False, 'asbr': False, 'links': 0,
                                     'externals': 0, 'tags': collections.Counter(), 'devices': set(), 'ref': ''})
    for dev in devices:
        for r in dev.lsdb_router:
            x = rec(r['adv_router'] or r['lsa_id'])
            x['areas'].add(r['area'])
            x['links'] += 1
            x['devices'].add(dev.device_id)
            x['ref'] = x['ref'] or r.get('ref', '')
        for r in dev.lsdb_external:
            x = rec(r['adv_router'])
            x['asbr'] = True
            x['externals'] += 1
            x['devices'].add(dev.device_id)
            if r.get('tag') not in ('', None, '0', 0):
                x['tags'][decode_ospf_tag(r['tag'])] += 1
            x['ref'] = x['ref'] or r.get('ref', '')
        for rid, flags in (dev.facts.get('ospf_flags') or {}).items():
            x = rec(rid)
            x['abr'] = x['abr'] or 'ABR' in flags
            x['asbr'] = x['asbr'] or 'ASBR' in flags
        for r in dev.ospf_border_routers:
            x = rec(r['router_id'])
            x['devices'].add(dev.device_id)
            if 'ABR' in r['kind']:
                x['abr'] = True
            if 'ASBR' in r['kind']:
                x['asbr'] = True
            if r.get('area'):
                x['areas'].add(r['area'])
    rows = []
    for rid, x in info.items():
        areas = set()
        stub = set()
        for a in x['areas']:
            if not a:
                continue
            m = re.match(r'^(\S+)(?:\s*\[(\w+)\])?', a)
            areas.add(m.group(1))
            if m.group(2) and m.group(2).lower() in ('stub', 'nssa', 'totally'):
                stub.add(m.group(1))
        x['areas'] = areas
        rows.append({'router_id': rid, 'areas': ';'.join(sorted(areas)), 'stub_areas': ';'.join(sorted(stub)),
                     'abr': si_no(x['abr'] or len(areas) > 1), 'asbr': si_no(x['asbr']),
                     'links': x['links'], 'externals': x['externals'],
                     'external_tags': '; '.join('%s=%d' % (k, v) for k, v in x['tags'].most_common(10)),
                     'seen_by': ';'.join(sorted(x['devices'])), 'source_ref': x['ref']})
    return rows


def diagram_ospf(run, tables):
    """ospf_graph.dot: routers, enlaces punto a punto y redes de tránsito (desde la LSDB)."""
    rows = [r for r in tables.get('ospf_lsdb_router', [])]
    if not rows:
        return ''
    routers = dict((r['router_id'], r) for r in tables.get('ospf_routers', []))
    lines = ['graph ospf {', '  layout=neato; overlap=false; node [shape=box, fontsize=10];']
    seen_nodes = set()
    seen_edges = set()
    for rid, r in sorted(routers.items()):
        tag = ' (ABR)' if r['abr'] == 'si' else ''
        tag += ' (ASBR)' if r['asbr'] == 'si' else ''
        lines.append('  %s [label=%s];' % (dot_id(rid), dot_id(rid + tag)))
        seen_nodes.add(rid)
    for r in rows:
        a = r['adv_router'] or r['lsa_id']
        lt = (r['link_type'] or '').lower()
        if 'point' in lt or 'another router' in lt:
            k = tuple(sorted((a, r['link_id'])))
            if k not in seen_edges:
                seen_edges.add(k)
                lines.append('  %s -- %s [label=%s];' % (dot_id(k[0]), dot_id(k[1]), dot_id(str(r['metric']))))
        elif 'transit' in lt:
            net = 'red ' + r['link_id']
            if net not in seen_nodes:
                seen_nodes.add(net)
                lines.append('  %s [shape=ellipse, label=%s];' % (dot_id(net), dot_id('tránsito\\nDR ' + r['link_id'])))
            k = (a, net)
            if k not in seen_edges:
                seen_edges.add(k)
                lines.append('  %s -- %s [label=%s];' % (dot_id(a), dot_id(net), dot_id(str(r['metric']))))
    lines.append('}')
    return '\n'.join(lines) + '\n'


# --- Comandos faltantes ------------------------------------------------------------------

PLATFORM_FAMILY = {'cisco_asa': 'cisco', 'cisco_ftd': 'cisco', 'cisco_ios': 'cisco', 'cisco_iosxe': 'cisco',
                   'cisco_nxos': 'cisco', 'cisco_wlc9800': 'cisco', 'edgeos': 'edgeos', 'pfsense': 'pfsense',
                   'routeros': 'routeros', 'hios': 'hios', 'dell_os9': 'cisco', 'dell_os10': 'cisco',
                   'unknown': 'cisco'}
# Filtro exacto de la configuración (C-01): nunca se pide la configuración completa sin filtro.
RUNNING_CONFIG_FILTER = 'show running-config | exclude password|passwd|secret|key|community|snmp-server|authentication|://'
RUNNING_CONFIG_FILTER_NXOS = ('show running-config | exclude password | exclude passwd | exclude secret | exclude key | '
                              'exclude community | exclude snmp-server | exclude authentication | exclude ://')
# Plataformas cuya configuración se pide como export del repositorio (RANCID), nunca como comando.
EXPORT_ONLY_PLATFORMS = ('edgeos', 'pfsense', 'routeros')
# (comando, para qué, protocolo requerido o '')
COMMAND_CATALOG = {
    'cisco_asa': [('show version', 'identidad, modelo y versión', ''),
                  (RUNNING_CONFIG_FILTER, 'configuración (filtrada, sin secretos)', ''),
                  ('show failover', 'estado de alta disponibilidad', 'failover'),
                  ('show failover history', 'eventos de HA', 'failover'),
                  ('show route', 'tabla de ruteo', ''), ('show route summary', 'resumen de rutas', ''),
                  ('show access-list', 'contadores de ACL (FW-02, FW-03)', ''),
                  ('show nat detail', 'NAT con contadores', ''), ('show xlate count', 'traducciones', ''),
                  ('show interface ip brief', 'interfaces', ''), ('show nameif', 'nameif y niveles de seguridad', ''),
                  ('show vpn-sessiondb l2l', 'túneles (ST-06)', 'ipsec'),
                  ('show crypto ikev2 sa', 'SA IKEv2 (ST-06)', 'ipsec'), ('show ntp associations', 'NTP', ''),
                  ('show clock', 'reloj (MG-11)', ''), ('show arp', 'ARP (RT-01)', ''),
                  ('show ospf neighbor', 'vecinos OSPF', 'ospf'), ('show bgp summary', 'vecinos BGP', 'bgp')],
    'cisco_ftd': [('show version', 'identidad y versión', ''),
                  (RUNNING_CONFIG_FILTER, 'configuración (filtrada, sin secretos)', ''),
                  ('show access-control-config', 'política de acceso', ''),
                  ('show failover', 'alta disponibilidad', 'failover'), ('show route', 'tabla de ruteo', ''),
                  ('show nat detail', 'NAT con contadores', ''), ('show access-list', 'contadores de ACL', ''),
                  ('show clock', 'reloj (MG-11)', '')],
    'cisco_ios': [('show version', 'identidad y versión', ''), ('show inventory', 'componentes y series', ''),
                  (RUNNING_CONFIG_FILTER, 'configuración (filtrada, sin secretos)', ''),
                  ('show ip interface brief', 'interfaces', ''), ('show interfaces status', 'estado de puertos', ''),
                  ('show ip route', 'tabla de ruteo', ''), ('show ip ospf neighbor', 'vecinos OSPF', 'ospf'),
                  ('show ip ospf interface', 'interfaces OSPF (ST-04)', 'ospf'),
                  ('show ip bgp summary', 'vecinos BGP', 'bgp'), ('show cdp neighbors detail', 'topología CDP', ''),
                  ('show lldp neighbors detail', 'topología LLDP', ''), ('show vlan brief', 'VLAN', ''),
                  ('show etherchannel summary', 'port-channels', ''), ('show interfaces trunk', 'troncales', ''),
                  ('show spanning-tree', 'STP', ''), ('show mac address-table', 'tabla MAC', ''),
                  ('show ip arp', 'ARP (RT-01)', ''), ('show ntp associations', 'NTP', ''),
                  ('show clock', 'reloj (MG-11)', ''), ('show interfaces transceiver', 'ópticos', ''),
                  ('show interfaces counters errors', 'errores', ''),
                  ('show ip http server status', 'servidor HTTP', '')],
    'cisco_nxos': [('show version', 'identidad y versión', ''),
                   (RUNNING_CONFIG_FILTER_NXOS, 'configuración (filtrada, sin secretos)', ''),
                   ('show ip interface brief vrf all', 'interfaces', ''), ('show ip route vrf all', 'ruteo', ''),
                   ('show ip ospf neighbors vrf all', 'vecinos OSPF', 'ospf'),
                   ('show ip bgp summary vrf all', 'vecinos BGP', 'bgp'), ('show vpc', 'vPC', ''),
                   ('show clock', 'reloj (MG-11)', '')],
    'edgeos': [('show version', 'identidad y versión', ''), ('show interfaces', 'interfaces', ''),
               ('show ip route', 'tabla de ruteo', ''), ('show ip ospf neighbor', 'vecinos OSPF', 'ospf'),
               ('show ip ospf interface', 'interfaces OSPF (ST-04)', 'ospf'),
               ('show ip ospf database router', 'LSDB router', 'ospf'),
               ('show ip ospf database external', 'LSDB externa', 'ospf'),
               ('show ip bgp summary', 'vecinos BGP', 'bgp'),
               ('show ip bgp neighbors', 'estabilidad BGP (ST-07)', 'bgp'),
               ('show vpn ipsec sa', 'SA IPsec (ST-06)', 'ipsec'),
               ('sudo wg show all latest-handshakes', 'WireGuard (ST-05)', 'wireguard'),
               ('sudo wg show all endpoints', 'WireGuard (pares)', 'wireguard'), ('show arp', 'ARP (RT-01)', ''),
               ('show ntp', 'NTP', ''), ('show date', 'reloj (MG-11)', ''),
               ('show ubnt discover', 'descubrimiento', ''), ('show lldp neighbors', 'LLDP', '')],
    'pfsense': [('cat /etc/version', 'versión', ''), ('hostname', 'nombre', ''),
                ('ifconfig -a', 'interfaces, CARP y pfsync', ''), ('netstat -rn -f inet', 'tabla de ruteo', ''),
                ('pfctl -s rules -v', 'reglas con contadores', ''), ('pfctl -s nat', 'NAT', ''),
                ('pfctl -s info', 'estado de pf', ''), ('arp -an', 'ARP (RT-01)', ''),
                ('swanctl --list-sas', 'SA IPsec (ST-06)', 'ipsec'),
                ('swanctl --list-conns', 'pares IPsec configurados', 'ipsec'), ('date', 'reloj (MG-11)', '')],
    'routeros': [('/system identity print', 'nombre', ''), ('/system resource print', 'versión y modelo', ''),
                 ('/ip address print', 'direcciones', ''), ('/ip route print', 'tabla de ruteo', ''),
                 ('/routing ospf neighbor print', 'vecinos OSPF', 'ospf'), ('/ip arp print', 'ARP (RT-01)', ''),
                 ('/system ntp client print', 'NTP', ''), ('/system clock print', 'reloj', '')],
}
COMMAND_CATALOG['cisco_iosxe'] = COMMAND_CATALOG['cisco_ios']
PROTOCOL_LABEL = {'ospf': 'OSPF', 'bgp': 'BGP', 'wireguard': 'WireGuard', 'ipsec': 'IPsec', 'failover': 'failover'}
COMMENT_CHAR = {'edgeos': '#', 'pfsense': '#', 'routeros': '#'}  # Cisco, Dell y Hirschmann: '!'
SAFE_COMMAND_RE = re.compile(r'^(?:show |sh |cat /etc/version$|ifconfig|netstat |pfctl -s|pfctl -t \S+ -T show$|'
                             r'arp -an|swanctl --list|/[a-z /-]+ print$|sudo wg show all (?:latest-handshakes|'
                             r'endpoints)$|wg show all (?:latest-handshakes|endpoints)$|hostname$|date$|uptime$)', re.I)
UNSAFE_COMMAND_RE = re.compile(r'\b(?:clear|debug|reload|reboot|configure|conf\s+t|write|copy|delete|erase|format|'
                               r'shutdown|set|commit|undebug|backup|archive)\b', re.I)
BLOCKED_COMMAND_RES = [
    (re.compile(r'^\s*show\s+tech', re.I), 'show tech-support'),
    (re.compile(r'^\s*show\s+startup-config', re.I), 'show startup-config'),
    (re.compile(r'^\s*more\s+system:', re.I), 'more system:'),
    (re.compile(r'^\s*show\s+snmp\b', re.I), 'show snmp'),
    (re.compile(r'^\s*show\s+vtp\s+password', re.I), 'show vtp password'),
    (re.compile(r'^\s*show\s+configuration\b', re.I), 'configuración completa (pedir export del repositorio)'),
    (re.compile(r'\bwg\s+showconf\b', re.I), 'wg showconf'),
    (re.compile(r'config\.xml', re.I), 'config.xml'),
    (re.compile(r'^\s*/export\b|^\s*export\b', re.I), '/export'),
]


# 1.2.5: lista corta. Solo se omiten los comandos cuya salida muestra secretos sin una palabra clave en la línea
# (tablas de comunidades, llaves o usuarios con contraseña) o sin el contexto de configuración que usan las reglas.
# El resto se copia ya redactado línea por línea (las mismas reglas que configs_sanitized) y el autochequeo vigila
# los candidatos de la fuente en su posición.
RAW_BLOCKED_RES = [
    (re.compile(r'^\s*show\s+tech', re.I), 'show tech-support'),
    (re.compile(r'^\s*more\s+system:', re.I), 'more system:'),
    (re.compile(r'^\s*show\s+snmp\b', re.I), 'show snmp'),
    (re.compile(r'^\s*show\s+vtp\s+password', re.I), 'show vtp password'),
    (re.compile(r'\bwg\s+showconf\b', re.I), 'wg showconf'),
]
# 1.6.0 (D23): una sección de show tech-support sin parser no se copia a raw_sanitized/ (volcados de memoria,
# bitácoras con comandos de configuración registrados) salvo que su comando esté en esta lista corta y explícita.
# Editable: un comando por cadena, completo, tal como aparece en el encabezado de la sección.
TECH_RAW_SAFE_RES = [re.compile(r'^%s$' % r'\s+'.join(re.escape(w) for w in c.split()), re.I) for c in (
    'show interfaces switchport', 'show interfaces status err-disabled', 'show vtp status', 'show env all',
    'show environment all', 'show power inline', 'show sdm prefer', 'show spanning-tree summary',
    'show lacp neighbor detail', 'show lacp counters', 'show switch stack-ring speed', 'show version installed',
    'show version running')]
TECH_RAW_REASON = 'sección de show tech-support sin parser'


def tech_raw_safe(cmd):
    """True si la salida cruda de una sección de show tech-support sin parser se puede publicar (D23)."""
    c = ' '.join((cmd or '').split())
    return any(rx.match(c) for rx in TECH_RAW_SAFE_RES)


RAW_SECRET_CMD_RE = re.compile(
    r'\bkeys?\b|key-?chain|keyring|key-string|private-key|community|passw|secret|\bpsk\b|pre-?shared|credential|'
    r'\bsnmp\b|\b(?:standby|vrrp|glbp|hsrp)\b(?!.*\bbrief\b)|wireguard|hotspot|e-mail|\bemail\b|script|scheduler|'
    r'archive|\bcat\b|\bmore\b|\btype\b|\btech(?:-support)?\b|backup|\bwlan\b(?!.*\bsummary\b)|security-profile|'
    r'\bwifi\s+security|\bwireless\s+security|ldap|ipsec\s+(?:identity|peer|installed-sa)|\bradius\s+print',
    re.I)


RAW_EXTRA_SECRET_RE = re.compile(r'(?i)(?<![\w-])(?:password|passwd|pwd|secret|psk|token)\s*[:=]\s*'
                                 r'(?P<v>"[^"]+"|[^\s<]\S*)')
# En español ('clave enable X', 'Contraseña: dos palabras') se redacta el resto de la línea
RAW_EXTRA_ES_RE = re.compile(r'(?i)(?<![\w-])(?:clave|contrase(?:ñ|n)a)s?(?![\w-])\s*[:=]?\s*(?P<v>[^\s<].*?)\s*$')


def raw_candidate_redact(run, text):
    """Salida cruda (1.2.5): un candidato a secreto (el valor junto a key, password, secret, community...) que ninguna
    regla redactó se reemplaza por <REDACTED:candidato> en su línea. La salida cruda no alimenta verificaciones; perder
    una palabra junto a una palabra clave es preferible a una fuga o a una corrida sin paquete (código 3)."""
    cands = [v for _kind, v in secret_candidates(text)]
    # Además (solo en la salida cruda): 'Password: X', 'Contraseña = X', 'clave X' en cualquier caja; una nota pegada
    # entre comandos puede traer una contraseña así, y la salida cruda no alimenta verificaciones.
    cands += [m.group('v') for m in RAW_EXTRA_SECRET_RE.finditer(text)]
    cands += [m.group('v') for m in RAW_EXTRA_ES_RE.finditer(text)]
    for v in cands:
        v = v.strip('"\'')
        if len(v) < 4 or '<REDACTED' in v or v not in text:
            continue
        text = text.replace(v, '<REDACTED:candidato>')
        run.raw_candidates_redacted += 1
    return text


def raw_block_secret_reason(cmd):
    """Motivo por el que un bloque no se copia a raw_sanitized/ (S-08, lista corta desde la 1.2.5), o ''.

    Solo los comandos cuya salida muestra secretos en formas que ninguna regla reconoce de forma segura (tablas de
    comunidades o llaves, valores sin palabra clave en la línea, configuración sin su contexto)."""
    low = ' '.join((cmd or '').split()).lower()
    for rx, why in RAW_BLOCKED_RES:
        if rx.search(low):
            return 'el comando muestra secretos (%s)' % why
    if RAW_SECRET_CMD_RE.search(low.split('|')[0]):
        return 'el comando puede mostrar secretos'
    return ''


def command_blocked(platform, cmd):
    """Lista de bloqueo de comandos_faltantes (C-01). Devuelve el motivo o '' si el comando se puede pedir."""
    c = ' '.join(cmd.split())
    low = c.lower()
    base = low.split('|')[0]
    for rx, why in BLOCKED_COMMAND_RES:
        if rx.search(low):
            return why
    if re.search(r'key|community|password|secret', base):
        return 'palabra de secreto antes del filtro'
    if platform in ('cisco_ios', 'cisco_iosxe', 'cisco_asa', 'cisco_ftd', 'unknown', 'cisco_wlc9800', 'dell_os9',
                    'dell_os10') and re.match(r'^show\s+(?:standby|vrrp)\b', low) and 'brief' not in low:
        return 'show standby / show vrrp sin brief'
    if re.match(r'^(?:show|sh)\s+run', low):
        if platform == 'cisco_nxos':
            return '' if c == RUNNING_CONFIG_FILTER_NXOS else 'running-config sin el filtro exacto'
        if c != RUNNING_CONFIG_FILTER:
            return 'running-config sin el filtro exacto'
        return ''
    if platform in EXPORT_ONLY_PLATFORMS and re.search(r'\bconfiguration\b|(?<![a-z])config\b|\bbackup\b|/export', low):
        return 'configuración de %s: solo como export del repositorio' % platform
    if not SAFE_COMMAND_RE.match(c) or UNSAFE_COMMAND_RE.search(c):
        return 'no es un comando de lectura permitido'
    return ''


_CMD_FIX_EDGE_MASK = re.compile(r'^(show ip route) (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)(?: longer-prefixes)?$')
_CMD_FIX_EDGE_LONGER = re.compile(r'^(show ip route \d+\.\d+\.\d+\.\d+/\d+) longer-prefixes$')


def _suggest_fix(platform, cmd):
    """Sintaxis correcta (solo lectura) para un comando que falló en la fuente, o ''."""
    c = ' '.join(cmd.split())
    if platform == 'edgeos':
        # EdgeOS exige prefijo/len exacto: sin máscara punteada ni longer-prefixes (C-03)
        m = _CMD_FIX_EDGE_MASK.match(c)
        if m:
            plen = mask_to_len(m.group(3))
            if plen is not None:
                return '%s %s/%d' % (m.group(1), m.group(2), plen)
        m = _CMD_FIX_EDGE_LONGER.match(c)
        if m:
            return m.group(1)
    if re.match(r'^show ip bgp neighbors\s+advertised-routes$', c):
        return 'show ip bgp neighbors <ip-del-vecino> advertised-routes'
    if c.startswith('how '):
        c = 's' + c
    if c == 'show cry':
        return 'show crypto ikev2 sa' if platform in ('cisco_asa', 'cisco_ftd') else 'show crypto isakmp sa'
    if c != ' '.join(cmd.split()) and find_parser(PLATFORM_FAMILY.get(platform, 'cisco'), c)[0] is not None:
        return c
    words = c.split()
    cands = [x for x, _p, _r in COMMAND_CATALOG.get(platform, [])]
    if platform == 'routeros' and '/' in c[1:] and ' ' not in c:
        # sintaxis de ruta con barras (/routing/ospf/neighbor/print) -> catálogo con espacios
        c2 = '/' + ' '.join(x for x in c.split('/') if x)
        best = difflib.get_close_matches(c2, cands, n=1, cutoff=0.75)
        if best:
            return best[0]
    best = difflib.get_close_matches(' '.join(words[:3]), [' '.join(x.split()[:3]) for x in cands], n=1, cutoff=0.75)
    if best:
        fixed = best[0] + (' ' + ' '.join(words[3:]) if len(words) > 3 else '')
        return fixed if fixed != c else ''
    if c != ' '.join(cmd.split()):
        return c
    return ''


def device_protocols(dev):
    """Funciones presentes en la configuración del equipo (C-02). None si no hay configuración en la fuente."""
    if not dev.config_blocks:
        return None
    found = set()
    for cb in dev.config_blocks:
        for _ln, text in cb['lines']:
            s = text.strip()
            if re.match(r'^(?:router ospf\b|set protocols ospf\b)', s):
                found.add('ospf')
            elif re.match(r'^(?:router bgp\b|set protocols bgp\b)', s):
                found.add('bgp')
            elif re.match(r'^set interfaces wireguard\b', s):
                found.add('wireguard')
            elif re.match(r'^(?:crypto map\b|tunnel-group \S+ type ipsec-l2l|set vpn ipsec site-to-site|crypto isakmp)',
                          s):
                found.add('ipsec')
            elif re.match(r'^failover\b', s):
                found.add('failover')
    return found


PF_SYSTEM_TABLES = ('bogons', 'bogonsv6', 'snort2c', 'sshguard', 'virusprot', 'webconfiguratorlockout',
                    'negate_networks', 'vpn_networks', 'tonatsubnets')


def _missing_object_commands(dev):
    """Objetos referenciados en reglas sin miembros en la fuente (C-04): [(comando, motivo)]."""
    out = []
    if dev.platform == 'pfsense':
        shown = set(c['command'].split()[2] for c in dev.commands
                    if re.match(r'^pfctl -t \S+ -T show$', c['command']))
        tables = []
        for r in dev.pf_rules:
            if 'USER_RULE' not in (r.get('label') or ''):
                continue  # solo reglas del usuario; las tablas internas de pfSense no se piden
            for f in (r.get('src') or '', r.get('dst') or ''):
                for name in re.findall(r'<([^<>\s]+)>', f):
                    if name not in tables and name.lower() not in PF_SYSTEM_TABLES:
                        tables.append(name)
        for name in tables:
            if name not in shown:
                out.append(('pfctl -t %s -T show' % name, 'miembros de la tabla <%s> que usan las reglas' % name))
    elif dev.platform in ('cisco_asa', 'cisco_ftd'):
        defined = set(o['name'] for o in dev.objects)
        used = []
        for r in dev.cfg.get('acl_object_refs', []):
            if r not in defined and r not in used:
                used.append(r)
        for name in used[:50]:
            out.append(('show object-group id %s' % name, 'miembros del grupo %s que usan las ACL' % name))
    return out


def missing_command_rows(run, devices, tables):
    """Por equipo: comandos de solo lectura que faltan para completar tablas y verificaciones, y los que fallaron
    en la fuente con la sintaxis correcta de la plataforma. Cada comando pasa por la lista de bloqueo (C-01)."""
    cached = getattr(run, '_missing_rows', None)
    if cached is not None:
        return cached
    rows = []
    for dev in devices:
        plat = dev.platform
        catalog = COMMAND_CATALOG.get(plat)
        fam = PLATFORM_FAMILY.get(plat, 'cisco')
        protos = device_protocols(dev)
        seen_protos = set(n['protocol'] for n in dev.neighbors)
        if dev.lsdb_router or dev.lsdb_external or dev.ospf_border_routers or dev.ospf_interfaces:
            seen_protos.add('ospf')
        if dev.bgp_rib or dev.bgp_advertised:
            seen_protos.add('bgp')
        if dev.vpn:
            seen_protos.add('wireguard' if any(v['kind'] == 'wireguard' for v in dev.vpn) else 'ipsec')
        have = set()
        for c in dev.commands:
            if c['status'] in ('parsed', 'empty', 'vacio_esperado', 'truncated') and c.get('parser'):
                have.add(c['parser'])
        if catalog:
            for cmd, why, req in catalog:
                func, _v = find_parser(fam, cmd)
                if func is None or func.__name__ in have:
                    continue
                if func.__name__ in ('parse_cisco_running_config', 'parse_edgeos_config') and dev.config_blocks:
                    continue
                cond = ''
                if req:
                    if protos is not None and req not in protos and req not in seen_protos:
                        continue  # la configuración no tiene esa función (C-02)
                    if protos is None and req not in seen_protos:
                        cond = 'si el equipo corre %s' % PROTOCOL_LABEL.get(req, req)
                rows.append({'device_id': dev.device_id, 'platform': plat, 'command': cmd, 'reason': why,
                             'condition': cond})
        for cmd, why in _missing_object_commands(dev):
            rows.append({'device_id': dev.device_id, 'platform': plat, 'command': cmd, 'reason': why,
                         'condition': ''})
        for c in dev.commands:
            if c['status'] != 'error_en_fuente':
                continue
            fix = _suggest_fix(plat, c['command'])
            if fix and find_parser(fam, fix)[0] is not None and find_parser(fam, fix)[0].__name__ in have:
                fix = ''  # la sintaxis correcta ya está capturada en la misma fuente
            if fix:
                rows.append({'device_id': dev.device_id, 'platform': plat, 'command': fix,
                             'reason': 'falló en la fuente como "%s" (%s:%s)' % (c['command'], c['file'],
                                                                                c['line_start']),
                             'condition': ''})
    out = []
    for r in rows:
        why = command_blocked(r['platform'], r['command'])
        if why:
            run.log('comandos_faltantes: comando bloqueado (%s) para %s: %s' % (why, r['device_id'], r['command']))
            continue
        out.append(r)
    run._missing_rows = out
    return out


def export_requests(run, devices):
    """Equipos cuya configuración se pide como export del repositorio (sección «Exports» de comandos_faltantes)."""
    out = []
    for dev in devices:
        if dev.platform in EXPORT_ONLY_PLATFORMS and not dev.config_blocks:
            out.append(dev)
    return out


def missing_commands_text(run, devices, tables):
    rows = missing_command_rows(run, devices, tables)
    exports = export_requests(run, devices)
    if not rows and not exports:
        return ''
    out = ['# Comandos de solo lectura que faltan (netcap_parser %s)' % __version__,
           '# Cada nota va en su propia línea, antes del comando. Capture cada comando con el prompt del equipo.',
           '# Ningún comando muestra secretos ni modifica la configuración.']
    cur = None
    for r in rows:
        ch = COMMENT_CHAR.get(r['platform'], '!')
        if r['device_id'] != cur:
            cur = r['device_id']
            out.append('')
            out.append('%s ===== %s (%s) =====' % (ch, cur, r['platform']))
        note = r['reason'] + ('; %s' % r['condition'] if r['condition'] else '')
        out.append('%s %s' % (ch, note.replace('\t', ' ')))
        out.append(r['command'])
    if exports:
        out.append('')
        out.append('# ===== Exports =====')
        out.append('# La configuración de estas plataformas se pide como export del repositorio de configuraciones')
        out.append('# (por ejemplo, RANCID), con el filtro de secretos del repositorio activo, no como comando.')
        for dev in exports:
            out.append('# - %s (%s): export de configuración del repositorio' % (dev.device_id, dev.platform))
    text = '\n'.join(out).strip() + '\n'
    return text.replace('\t', ' ')


# --- Diff contra una corrida previa ------------------------------------------------------

DIFF_KEYS = [
    ('equipos', 'devices', ('device_id',), ('platform', 'model', 'sw_version', 'serials', 'ha_mode')),
    ('interfaces', 'interfaces', ('device_id', 'interface'), ('ipv4', 'prefix_len', 'nameif_or_zone', 'admin_status',
                                                               'oper_status', 'vlan', 'description')),
    ('rutas', 'routes', ('device_id', 'table', 'prefix', 'prefix_len', 'next_hop'), ()),
    ('vecinos', 'neighbors', ('device_id', 'protocol', 'neighbor_ip', 'neighbor_id', 'remote_name'), ('state',)),
    ('acl', 'acl_entries', ('device_id', 'acl', 'row_type', 'action', 'protocol', 'src', 'src_port', 'dst',
                            'dst_port'), ()),
    ('nat', 'nat_rules', ('device_id', 'section', 'line'), ('type', 'original', 'translated')),
    ('vpn', 'vpn_peers', ('device_id', 'peer', 'kind', 'interface'), ('state',)),
    ('hallazgos', 'finding_items', ('device_id', 'check', 'object'), ('severity',)),
]
DIFF_CAP = 5000


def _read_previous_tables(path):
    """Tablas CSV de una corrida previa: carpeta export/, carpeta de salida o export.zip."""
    out = {}
    p = path
    if os.path.isdir(fs_path(p)) and os.path.isdir(fs_path(os.path.join(p, 'export'))):
        p = os.path.join(p, 'export')
    if os.path.isdir(fs_path(p)):
        tdir = os.path.join(p, 'tables')
        for name in os.listdir(fs_path(tdir)) if os.path.isdir(fs_path(tdir)) else []:
            if name.endswith('.csv'):
                with open(fs_path(os.path.join(tdir, name)), 'r', encoding='utf-8-sig', newline='') as fh:
                    out[name[:-4]] = list(csv.DictReader(fh))
    elif os.path.isfile(fs_path(p)) and zipfile.is_zipfile(fs_path(p)):
        with zipfile.ZipFile(fs_path(p)) as zf:
            for member in zf.namelist():
                m = re.match(r'^(?:export/)?tables/([^/]+)\.csv$', member)
                if m:
                    text = zf.read(member).decode('utf-8-sig', 'replace')
                    out[m.group(1)] = list(csv.DictReader(io.StringIO(text)))
    else:
        raise FatalError('--diff debe ser la carpeta export/ (o la de salida) o export.zip de una corrida previa.')
    if 'finding_items' not in out and 'findings' in out:
        out['finding_items'] = out['findings']  # corridas 1.1.0: hallazgos sin agrupar
    return out


def diff_rows(prev, tables, norm=None):
    """cambios.csv: agregado / eliminado / modificado por categoría, con antes y después. norm normaliza el valor
    actual como quedó escrito (depurado) para compararlo con el de la exportación previa."""
    rows = []
    norm = norm or (lambda v: v)
    for cat, table, key, fields in DIFF_KEYS:
        old = prev.get(table)
        if old is None:
            continue
        new = tables.get(table, [])
        if table == 'routes':
            new = [r for r in new if r.get('fuente') != 'config']
            old = [r for r in old if r.get('fuente', 'ejecucion') != 'config']

        def k(r):
            return tuple(_cell(r.get(c, '')) for c in key)
        om = collections.OrderedDict((k(r), r) for r in old)
        nm = collections.OrderedDict((k(r), r) for r in new)
        n = 0

        def push(row):
            rows.append(row)
        for kk in nm:
            if kk not in om:
                n += 1
                if n <= DIFF_CAP:
                    push({'categoria': cat, 'device_id': kk[0], 'objeto': ' '.join(x for x in kk[1:] if x),
                          'cambio': 'agregado', 'antes': '', 'despues': ''})
            elif fields:
                diffs = [(f, _cell(om[kk].get(f, '')), norm(_cell(nm[kk].get(f, '')))) for f in fields
                         if f in om[kk] and _cell(om[kk].get(f, '')) != norm(_cell(nm[kk].get(f, '')))]
                if diffs:
                    n += 1
                    if n <= DIFF_CAP:
                        push({'categoria': cat, 'device_id': kk[0], 'objeto': ' '.join(x for x in kk[1:] if x),
                              'cambio': 'modificado', 'antes': '; '.join('%s=%s' % (f, a) for f, a, _b in diffs),
                              'despues': '; '.join('%s=%s' % (f, b) for f, _a, b in diffs)})
        for kk in om:
            if kk not in nm:
                n += 1
                if n <= DIFF_CAP:
                    push({'categoria': cat, 'device_id': kk[0], 'objeto': ' '.join(x for x in kk[1:] if x),
                          'cambio': 'eliminado', 'antes': '', 'despues': ''})
        if n > DIFF_CAP:
            push({'categoria': cat, 'device_id': '', 'objeto': '(%d cambios más no listados)' % (n - DIFF_CAP),
                  'cambio': 'resumen', 'antes': '', 'despues': ''})
    return rows


# =============================================================================
# v1.2.0: LIBRO EXCEL (sección 5.1). SpreadsheetML con zipfile y XML escrito a mano, sin dependencias.
# =============================================================================

# Diccionario de columnas (C-23): clave técnica (CSV) -> (etiqueta del libro Excel, descripción).
COLUMN_LABELS = {
    'file': ('Archivo', 'Archivo de entrada'), 'sha256': ('SHA-256', 'Huella SHA-256 del archivo'),
    'size_bytes': ('Tamaño (bytes)', 'Tamaño del archivo en bytes'), 'encoding': ('Codificación', 'Codificación detectada'),
    'line_endings': ('Fin de línea', 'Tipo de fin de línea (LF, CRLF, CR)'), 'status': ('Estado', 'Estado del archivo, del comando o de la entidad'),
    'devices': ('Equipos', 'Equipos encontrados en el archivo'), 'images_ignored': ('Imágenes ignoradas', 'Imágenes de Word que no se procesan'),
    'message': ('Mensaje', 'Mensaje o motivo'), 'device_id': ('Equipo', 'Identificador del equipo'),
    'hostname': ('Nombre', 'Hostname del equipo'), 'platform': ('Plataforma', 'Plataforma detectada'),
    'model': ('Modelo', 'Modelo de hardware'), 'sw_version': ('Versión', 'Versión de software'),
    'lina_version': ('Versión LINA', 'Versión del motor LINA (FTD)'), 'serials': ('Series', 'Números de serie'),
    'uptime': ('Tiempo activo', 'Tiempo desde el último arranque'), 'last_config_change': ('Último cambio de configuración', 'Fecha del último cambio de configuración'),
    'last_reload_reason': ('Motivo del último reinicio', 'Motivo del último reinicio'), 'ha_mode': ('Modo HA', 'Modo de alta disponibilidad'),
    'management_ip': ('IP de gestión', 'Dirección de gestión'), 'manager': ('Administrador', 'Administrador central (FMC)'),
    'config_complete': ('Configuración completa', 'Si la configuración capturada está completa'), 'source_files': ('Archivos de origen', 'Archivos de donde salen los datos'),
    'fuente_hostname': ('Fuente del nombre', 'De dónde sale el hostname (prompt, config, etiqueta)'),
    'fuente_plataforma': ('Fuente de la plataforma', 'contenido, prompt o firma'), 'plataforma_validada': ('Plataforma validada', 'Si la plataforma se determinó con evidencia validada'),
    'clock': ('Reloj', 'Hora mostrada por el equipo'), 'clock_offset_s': ('Desfase de reloj (s)', 'Diferencia con la hora UTC anotada por la herramienta de captura tras show clock o, si no hay, con la hora de la corrida, en segundos'),
    'lifecycle': ('Ciclo de vida', 'Fechas de fin de venta y de soporte provistas por el usuario'),
    'unit': ('Unidad', 'Unidad física o lógica'), 'serial': ('Serie', 'Número de serie'), 'ha_role': ('Rol HA', 'Rol de alta disponibilidad'),
    'ha_state': ('Estado HA', 'Estado de alta disponibilidad'), 'fuente_ha': ('Fuente HA', 'De dónde sale el rol y el estado HA'),
    'source_ref': ('Referencia', 'Archivo y línea de origen'), 'name': ('Nombre', 'Nombre'), 'descr': ('Descripción', 'Descripción del componente'),
    'pid': ('PID', 'Identificador de producto'), 'vid': ('VID', 'Versión de hardware'), 'sn': ('Serie', 'Número de serie del componente'),
    'line_start': ('Línea inicial', 'Primera línea del bloque'), 'line_end': ('Línea final', 'Última línea del bloque'),
    'command': ('Comando', 'Comando capturado o sugerido'), 'parser': ('Parser', 'Función que interpretó el comando'),
    'records': ('Registros', 'Registros extraídos'), 'validated': ('Validado', 'Parser validado con una muestra real (si/no)'),
    'interface': ('Interfaz', 'Interfaz'), 'nameif_or_zone': ('Nameif o zona', 'Nombre lógico de la interfaz o zona'),
    'domain': ('Dominio', 'Dominio de seguridad (IT, OT, OT-DMZ, MGMT, EXTERNAL)'), 'domain_source': ('Fuente del dominio', 'Mapa, heurística (INFERIDO) o desconocido'),
    'vrf': ('VRF', 'Tabla de ruteo virtual'), 'ipv4': ('IPv4', 'Dirección IPv4'), 'prefix_len': ('Longitud de prefijo', 'Bits de la máscara'),
    'standby_ip': ('IP de standby', 'Dirección de la unidad en espera'), 'secondary_ips': ('IP secundarias', 'Direcciones secundarias'),
    'vip': ('VIP', 'Direcciones virtuales (CARP, HSRP, VRRP)'), 'admin_status': ('Estado administrativo', 'Estado configurado'),
    'oper_status': ('Estado operativo', 'Estado del enlace'), 'vlan': ('VLAN', 'Identificador de VLAN'),
    'security_level': ('Nivel de seguridad', 'Nivel de seguridad del ASA'), 'management_only': ('Solo gestión', 'Interfaz management-only'),
    'description': ('Descripción', 'Descripción'), 'rd': ('RD', 'Route distinguisher'), 'interfaces': ('Interfaces', 'Interfaces'),
    'table': ('Tabla', 'Tabla de ruteo (global, VRF o config_estatica)'), 'code': ('Código', 'Código de la ruta'),
    'protocol': ('Protocolo', 'Protocolo'), 'prefix': ('Prefijo', 'Red de destino'), 'next_hop': ('Siguiente salto', 'Next-hop'),
    'ad': ('Distancia', 'Distancia administrativa'), 'metric': ('Métrica', 'Métrica'), 'age': ('Antigüedad', 'Antigüedad de la ruta'),
    'selected': ('Seleccionada', 'Ruta seleccionada'), 'ecmp_index': ('Índice ECMP', 'Posición entre rutas de igual costo'),
    'fuente': ('Fuente', 'De dónde sale el dato (ejecución, config, encabezado RANCID, show)'), 'artefacto': ('Artefacto', 'Ruta 0.0.0.0/len de interfaz sin dirección (si/no)'),
    'neighbor_id': ('ID del vecino', 'Router-id o nombre del vecino'), 'neighbor_ip': ('IP del vecino', 'Dirección del vecino'),
    'local_interface': ('Interfaz local', 'Interfaz local'), 'remote_interface': ('Interfaz remota', 'Interfaz del vecino'),
    'remote_name': ('Nombre remoto', 'Nombre del vecino'), 'remote_platform': ('Plataforma remota', 'Plataforma del vecino'),
    'remote_version': ('Software remoto', 'Versión o descripción del sistema que anuncia el vecino (CDP/LLDP)'),
    'capabilities': ('Capacidades', 'Capacidades que anuncia el vecino (CDP/LLDP)'),
    'native_vlan': ('VLAN nativa', 'VLAN nativa que anuncia el vecino (CDP) o VLAN de LLDP'),
    'duplex': ('Dúplex', 'Dúplex del puerto (show interfaces status) o que anuncia el vecino (CDP)'),
    'port_status': ('Estado del puerto', 'Estado tal como lo muestra show interfaces status (connected, notconnect, '
                    'disabled, err-disabled...)'),
    'speed': ('Velocidad', 'Velocidad del puerto (show interfaces status)'),
    'media_type': ('Tipo de medio', 'Tipo de puerto o transceptor (show interfaces status)'),
    'ip_method': ('Método IP', 'Origen de la IP (show ip interface brief: NVRAM, manual, DHCP, unset...)'),
    'rom_version': ('ROM / bootloader', 'Versión de ROMMON o del cargador de arranque (show version)'),
    'image_file': ('Imagen', 'Archivo de imagen de arranque (show version)'),
    'config_register': ('Registro de configuración', 'Configuration register (show version)'),
    'license': ('Licencia', 'Paquete de licencia y estado de Smart Licensing (show version)'),
    'state': ('Estado', 'Estado'), 'remote_as': ('AS remoto', 'Sistema autónomo del vecino'), 'prefixes_received': ('Prefijos recibidos', 'Prefijos recibidos del vecino'),
    'established': ('Establecido', 'Adyacencia establecida'), 'drops': ('Conexiones caídas', 'Conexiones BGP caídas'),
    'last_reset': ('Último reinicio', 'Último reinicio de la sesión BGP'), 'notification': ('Notificación', 'Notification Error Message del último reinicio'),
    'acl': ('ACL', 'Lista de control de acceso'), 'line': ('Línea', 'Número de línea'), 'row_type': ('Tipo de fila', 'ace, remark u object_group_parent'),
    'rule_id': ('ID de regla', 'Identificador de la regla'), 'rule_name': ('Nombre de regla', 'Nombre de la regla'), 'action': ('Acción', 'Acción'),
    'src_if': ('Interfaz de origen', 'Interfaz de origen'), 'src': ('Origen', 'Origen'), 'src_port': ('Puerto de origen', 'Puerto de origen'),
    'dst_if': ('Interfaz de destino', 'Interfaz de destino'), 'dst': ('Destino', 'Destino'), 'dst_port': ('Puerto de destino', 'Puerto de destino'),
    'hitcnt': ('Aciertos', 'Contador de aciertos'), 'inactive': ('Inactiva', 'Entrada inactiva'), 'applied_as': ('Aplicada como', 'Dónde se aplica la ACL'),
    'policy': ('Política', 'Política'), 'section': ('Sección', 'Sección'), 'order': ('Orden', 'Orden de evaluación'), 'category': ('Categoría', 'Categoría'),
    'src_zones': ('Zonas de origen', 'Zonas de origen'), 'dst_zones': ('Zonas de destino', 'Zonas de destino'),
    'src_domains': ('Dominios de origen', 'Dominios de origen'), 'dst_domains': ('Dominios de destino', 'Dominios de destino'),
    'src_networks': ('Redes de origen', 'Redes de origen'), 'dst_networks': ('Redes de destino', 'Redes de destino'),
    'dst_ports': ('Puertos de destino', 'Puertos de destino'), 'log_dc': ('Registro DC', 'Registro al Defense Center'),
    'log_begin': ('Registro al inicio', 'Registro al inicio de la conexión'), 'log_end': ('Registro al final', 'Registro al final de la conexión'),
    'ips_policy': ('Política IPS', 'Política de intrusión'), 'hits_acl': ('Aciertos ACL', 'Aciertos en la ACL'), 'hits_policy': ('Aciertos de la política', 'Aciertos en la política'),
    'shadowed_by': ('Sombreada por', 'Reglas anteriores que la cubren'), 'type': ('Tipo', 'Tipo'), 'real_if': ('Interfaz real', 'Interfaz real (NAT)'),
    'mapped_if': ('Interfaz traducida', 'Interfaz traducida (NAT)'), 'original': ('Original', 'Dirección original'), 'translated': ('Traducida', 'Dirección traducida'),
    'translate_hits': ('Traducciones', 'Aciertos de traducción'), 'untranslate_hits': ('Destraducciones', 'Aciertos de destraducción'),
    'real_domain': ('Dominio real', 'Dominio de la dirección real'), 'kind': ('Clase', 'Clase o tipo de objeto'), 'members': ('Miembros', 'Miembros'),
    'item': ('Elemento', 'Elemento del plano de gestión'), 'value_sanitized': ('Valor (redactado)', 'Valor sin secretos'),
    'evaluated': ('Evaluada', 'Si se evaluó'), 'evidence': ('Evidencia', 'Archivo y línea de la evidencia'), 'ports': ('Puertos', 'Puertos'),
    'port_channel': ('Port-channel', 'Agregado de enlaces'), 'ip': ('IP', 'Dirección IP'), 'mac': ('MAC', 'Dirección MAC'), 'port': ('Puerto', 'Puerto'),
    'session': ('Sesión', 'Sesión SPAN'), 'source': ('Origen', 'Origen'), 'direction': ('Dirección', 'Dirección del tráfico'), 'destination': ('Destino', 'Destino'),
    'peer': ('Par', 'Par VPN'), 'local_address': ('Dirección local', 'Dirección local'), 'remote_networks': ('Redes remotas', 'Redes remotas'),
    'server': ('Servidor', 'Servidor NTP'), 'reference': ('Referencia de tiempo', 'Referencia del servidor NTP'), 'stratum': ('Estrato', 'Estrato NTP'),
    'reach': ('Alcance', 'Registro de alcance NTP'), 'synced': ('Sincronizado', 'Si el equipo está sincronizado'), 'area': ('Área', 'Área OSPF'),
    'lsa_id': ('ID de LSA', 'Link State ID'), 'adv_router': ('Router anunciante', 'Advertising Router'), 'link_type': ('Tipo de enlace', 'Tipo de enlace OSPF'),
    'link_id': ('ID de enlace', 'Link ID'), 'link_data': ('Datos del enlace', 'Link Data'), 'metric_type': ('Tipo de métrica', 'E1 o E2'),
    'forward_address': ('Forward address', 'Dirección de reenvío'), 'tag': ('Etiqueta', 'Etiqueta de ruta'), 'time': ('Hora', 'Hora del evento'),
    'from_state': ('Estado anterior', 'Estado anterior'), 'to_state': ('Estado nuevo', 'Estado nuevo'), 'reason': ('Motivo', 'Motivo'),
    'networks': ('Redes', 'Redes'), 'subnets': ('Subredes', 'Subredes'), 'replicates': ('Réplicas', 'Réplicas'), 'overhead': ('Sobrecarga', 'Sobrecarga (bytes)'),
    'memory_bytes': ('Memoria (bytes)', 'Memoria usada'), 'routes_csv': ('Rutas en la tabla', 'Rutas del mismo origen en Rutas'),
    'coincide': ('Coincide', 'Si el resumen coincide con la tabla de rutas'), 'in_use': ('En uso', 'Traducciones en uso'), 'most_used': ('Máximo', 'Máximo de traducciones'),
    'query': ('Consulta', 'Dirección o prefijo consultado'), 'result': ('Resultado', 'Resultado de la consulta'),
    'temperature_c': ('Temperatura (°C)', 'Temperatura del transceptor'), 'voltage_v': ('Voltaje (V)', 'Voltaje'), 'current_ma': ('Corriente (mA)', 'Corriente'),
    'tx_dbm': ('Tx (dBm)', 'Potencia transmitida'), 'rx_dbm': ('Rx (dBm)', 'Potencia recibida'), 'alarms': ('Alarmas', 'Alarmas del transceptor'),
    'align_err': ('Errores de alineación', 'Align-Err'), 'fcs_err': ('Errores FCS', 'FCS-Err'), 'xmit_err': ('Errores de transmisión', 'Xmit-Err'),
    'rcv_err': ('Errores de recepción', 'Rcv-Err'), 'undersize': ('Tramas cortas', 'UnderSize'), 'out_discards': ('Descartes de salida', 'OutDiscards'),
    'single_col': ('Colisiones simples', 'Single-Col'), 'multi_col': ('Colisiones múltiples', 'Multi-Col'), 'late_col': ('Colisiones tardías', 'Late-Col'),
    'excess_col': ('Colisiones excesivas', 'Excess-Col'), 'carri_sen': ('Pérdida de portadora', 'Carri-Sen'), 'runts': ('Runts', 'Tramas runt'),
    'giants': ('Giants', 'Tramas gigantes'), 'root_priority': ('Prioridad de la raíz', 'Prioridad del puente raíz'), 'root_address': ('MAC de la raíz', 'Dirección del puente raíz'),
    'root_cost': ('Costo a la raíz', 'Costo hacia la raíz'), 'root_port': ('Puerto raíz', 'Puerto hacia la raíz'), 'bridge_priority': ('Prioridad del puente', 'Prioridad local'),
    'bridge_address': ('MAC del puente', 'Dirección del puente local'), 'is_root': ('Es raíz', 'Si el equipo es la raíz'), 'role': ('Rol', 'Rol del puerto'),
    'cost': ('Costo', 'Costo'), 'prio_nbr': ('Prioridad.Número', 'Prioridad y número de puerto'), 'enabled': ('Habilitado', 'Si está habilitado'),
    'address': ('Dirección', 'Dirección'), 'area_type': ('Tipo de área', 'Stub, NSSA o normal'), 'network_type': ('Tipo de red', 'Tipo de red OSPF'),
    'ospf_state': ('Estado OSPF', 'Estado de la interfaz OSPF'), 'passive': ('Pasiva', 'Interfaz pasiva'), 'neighbors': ('Vecinos', 'Vecinos'),
    'adjacent': ('Adyacentes', 'Vecinos adyacentes'), 'router_id': ('Router-id', 'Identificador del router'), 'auth': ('Autenticación', 'Autenticación'),
    'route_type': ('Tipo de ruta', 'Intra o inter área'), 'via': ('Vía', 'Siguiente salto'), 'mask_len': ('Longitud de máscara', 'Bits de la máscara'),
    'attached_routers': ('Routers conectados', 'Routers en la red de tránsito'), 'locprf': ('Local pref.', 'Local preference'), 'weight': ('Peso', 'Peso BGP'),
    'as_path': ('Ruta AS', 'AS path'), 'origin': ('Origen BGP', 'i, e o ?'), 'best': ('Mejor', 'Mejor ruta'), 'neighbor': ('Vecino', 'Vecino'),
    'total': ('Total', 'Valor total'), 'rate': ('Tasa (/s)', 'Tasa por segundo'), 'ipv6': ('IPv6', 'Valor para IPv6'), 'areas': ('Áreas', 'Áreas OSPF'),
    'abr': ('ABR', 'Router de borde de área'), 'asbr': ('ASBR', 'Router de borde de sistema autónomo'), 'links': ('Enlaces', 'Enlaces en la LSDB'),
    'externals': ('Externas', 'LSA externas anunciadas'), 'external_tags': ('Etiquetas externas', 'Etiquetas de las externas (BGP AS n)'),
    'seen_by': ('Visto por', 'Equipos cuya LSDB lo muestra'), 'stub_areas': ('Áreas stub', 'Áreas stub del router'), 'categoria': ('Categoría', 'Categoría del cambio'),
    'objeto': ('Objeto', 'Objeto que cambió'), 'cambio': ('Cambio', 'agregado, eliminado o modificado'), 'antes': ('Antes', 'Valor anterior'), 'despues': ('Después', 'Valor nuevo'),
    'device': ('Dispositivo', 'Dispositivo (FMC)'), 'src_zone': ('Zona de origen', 'Zona de origen'), 'dst_zone': ('Zona de destino', 'Zona de destino'),
    'src_domain': ('Dominio de origen', 'Dominio de origen'), 'dst_domain': ('Dominio de destino', 'Dominio de destino'), 'src_ip': ('IP de origen', 'IP de origen'),
    'dst_ip': ('IP de destino', 'IP de destino'), 'app': ('Aplicación', 'Aplicación'), 'rule': ('Regla', 'Regla'), 'connections': ('Conexiones', 'Conexiones'),
    'initiator_bytes': ('Bytes del iniciador', 'Bytes enviados por el iniciador'), 'responder_bytes': ('Bytes del respondedor', 'Bytes enviados por el respondedor'),
    'first_seen': ('Primera vez', 'Primera conexión'), 'last_seen': ('Última vez', 'Última conexión'), 'level': ('Nivel', 'zona o dominio'),
    'basis': ('Base', 'policy u observed'), 'rules': ('Reglas', 'Reglas'), 'services': ('Servicios', 'Servicios'), 'hits_or_connections': ('Aciertos o conexiones', 'Aciertos o conexiones'),
    'a_device': ('Equipo A', 'Extremo A'), 'a_interface': ('Interfaz A', 'Interfaz del extremo A'), 'b_device': ('Equipo B', 'Extremo B'),
    'b_interface': ('Interfaz B', 'Interfaz del extremo B'), 'resolved': ('Resuelta', 'Si el extremo B es un equipo capturado'),
    'finding_id': ('ID', 'Identificador del hallazgo'), 'check': ('Verificación', 'Código de la verificación'), 'severity': ('Severidad', 'critica, alta, media, baja o informativa'),
    'object': ('Objeto', 'Objeto afectado'), 'evidence_ref': ('Evidencia', 'Archivo y línea de la evidencia'), 'recommendation_category': ('Recomendación', 'Categoría de recomendación'),
    'domain_note': ('Nota de dominio', 'Nota sobre dominios o supuestos'), 'condicion': ('Condición', 'Condición evaluada'), 'confianza': ('Confianza', 'confirmado por salida, por config, inferido o no concluyente'),
    'ocurrencias': ('Ocurrencias', 'Ocurrencias agrupadas'), 'item_id': ('ID de ocurrencia', 'Identificador de la ocurrencia'),
    'clasificacion': ('Clasificación', 'secreto, referencia_archivo, valor_fijo o bloque_publico'), 'host': ('Host', 'Equipo del inventario'),
    'comment': ('Comentario', 'Comentario del inventario'), 'format': ('Formato', 'rancid2 o rancid3'), 'captured': ('Capturado', 'Si hay captura del equipo'),
    'cruce': ('Cruce', 'capturado, sin_captura o fuera_del_inventario'), 'condition': ('Condición', 'Condición para pedir el comando'),
    # 1.5.0: inventario_ip
    'tipo': ('Tipo', 'host (una dirección) o red (dirección de red y longitud)'),
    'rol': ('Rol', 'Papel de la dirección: interfaz, secundaria, standby, vip, red_conectada, gestion, arp, vecino, '
            'next_hop, red_enrutada, vpn_par, vpn_local, red_remota_vpn, ntp, servicio_gestion, nat_original, '
            'nat_traducida, objeto, objeto_acp, flujo_origen o flujo_destino'),
    'interfaz': ('Interfaz', 'Interfaz del equipo asociada a la dirección'),
    'red': ('Red', 'Host: red conectada del mismo equipo que lo contiene; red: el mismo CIDR'),
    'dominio': ('Dominio', 'Dominio de la interfaz o, si no, por IP con networks_map; DESCONOCIDO si no se puede'),
    'detalle': ('Detalle', 'Contexto: protocolo y vecino, objeto, sección y línea de NAT, elemento de gestión o '
                'conexiones agregadas'),
    'tabla_origen': ('Tabla de origen', 'Tabla de la que se tomó la dirección'),
}


def column_label(key):
    return COLUMN_LABELS.get(key, (key, ''))[0]


XLSX_MAX_ROWS = 1048575          # filas de datos por hoja (más el encabezado = límite de Excel)
XLSX_WIDTH_SAMPLE = 2000         # filas que se miden para calcular anchos
XLSX_WRAP_COLS = ('description', 'members', 'reason', 'value_sanitized', 'evidence_ref', 'evidence', 'message',
                  'domain_note', 'rules', 'services', 'src_networks', 'dst_networks', 'dst_ports', 'ports',
                  'interfaces', 'condicion', 'attached_routers', 'remote_networks', 'shadowed_by', 'source_files',
                  'source_ref', 'spec', 'comment', 'detalle')
_XML_BAD = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]')
_NUM_RE = re.compile(r'^-?(?:0|[1-9]\d{0,13})(?:\.\d{1,8})?$')
_INT_RE = re.compile(r'^-?(?:0|[1-9]\d{0,14})$')
# Columnas con decimales que son medidas (no identificadores como versiones o prioridad.número)
XLSX_FLOAT_COLS = ('temperature_c', 'voltage_v', 'current_ma', 'tx_dbm', 'rx_dbm', 'rate', 'total', 'ipv6', 'metric',
                   'cost', 'initiator_bytes', 'responder_bytes', 'memory_bytes', 'clock_offset_s')

# (nombre de hoja, tabla) en orden de lectura; las tablas sin hoja propia van al final.
XLSX_SHEETS = [
    ('Hallazgos', 'findings'), ('Ocurrencias', 'finding_items'), ('Equipos', 'devices'),
    ('Cobertura', 'checks_coverage'), ('Comandos', 'commands'), ('Redacciones', 'redactions'),
    ('Unidades', 'units'), ('Inventario', 'inventory_components'), ('Interfaces', 'interfaces'),
    ('Inventario IP', 'inventario_ip'), ('VRF', 'vrfs'), ('Rutas', 'routes'), ('Consultas de ruta', 'route_lookups'), ('Resumen de rutas', 'route_summary'),
    ('Vecinos', 'neighbors'), ('ACL', 'acl_entries'), ('Políticas', 'policy_rules'), ('NAT', 'nat_rules'),
    ('Estadísticas NAT', 'nat_stats'), ('Objetos', 'objects'), ('VPN', 'vpn_peers'), ('VLAN', 'vlans'),
    ('Port-channels', 'port_channels'), ('STP', 'stp'), ('Transceptores', 'transceivers'),
    ('Errores de interfaz', 'interface_errors'), ('ARP', 'arp'), ('MAC', 'mac_table'), ('SPAN', 'span_sessions'),
    ('NTP', 'ntp_associations'), ('Plano de gestión', 'mgmt_plane'), ('OSPF interfaces', 'ospf_interfaces'),
    ('OSPF ABR-ASBR', 'ospf_border_routers'), ('LSDB router', 'ospf_lsdb_router'), ('LSDB network', 'ospf_lsdb_network'),
    ('LSDB summary', 'ospf_lsdb_summary'), ('LSDB external', 'ospf_lsdb_external'), ('BGP RIB', 'bgp_rib'),
    ('BGP anunciadas', 'bgp_advertised'), ('Failover', 'failover_events'), ('pf estados', 'pf_state_stats'),
    ('Routers OSPF', 'ospf_routers'),
    ('Flujos', 'flows'), ('Segmentación', 'segmentation_matrix'), ('Topología', 'topology_edges'),
    ('Inventario RANCID', 'rancid_inventory'), ('Archivos', 'files'), ('Cambios', 'cambios'),
]


_XML_NEEDS = re.compile('[&<>"\'\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]')


def _x(s):
    """Texto seguro para un atributo XML (sin caracteres de control no válidos)."""
    return html.escape(_XML_BAD.sub('', s), quote=True)


def _xt(s):
    """Texto seguro para un nodo de texto XML (camino rápido para celdas)."""
    if not s.isprintable():
        s = _XML_BAD.sub('', s)
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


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


SEV_STYLE = {'alta': XlsxStyles.SEV_ALTA, 'media': XlsxStyles.SEV_MEDIA, 'baja': XlsxStyles.SEV_BAJA,
             'critica': XlsxStyles.SEV_CRITICA}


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
        return 's', 'si' if v else 'no'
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
            return self.pseudo.apply(v)
        return v

    def sheet(self, name, columns, rows, links=None, title_rows=None, headers=None):
        """Hoja con encabezado, filas alternas, autofiltro y primera fila inmovilizada.

        links: {(índice_fila, columna): 'Hoja'!A1}. title_rows: filas de portada (sin encabezado ni filtro).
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
            base = [((XlsxStyles.WRAP, XlsxStyles.WRAP_ALT) if c in XLSX_WRAP_COLS else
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
                      % (_col_letter(columns.index(c)), ri + 2, _x(loc), _x(_cell(rows[ri].get(c)))))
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
                     '</Application><HeadingPairs><vt:vector size="2" baseType="variant"><vt:variant><vt:lpstr>Hojas'
                     '</vt:lpstr></vt:variant><vt:variant><vt:i4>%d</vt:i4></vt:variant></vt:vector></HeadingPairs>'
                     '<TitlesOfParts><vt:vector size="%d" baseType="lpstr">%s</vt:vector></TitlesOfParts></Properties>'
                     % (n, n, titles))
        self.zf.close()
        return self.buf.getvalue()


def _script_sha256():
    try:
        return sha256_file(os.path.abspath(__file__))
    except (OSError, NameError):
        return ''


def build_xlsx(run, tables, devices, pseudo, scrub=None):
    """Libro netcap_<fecha>.xlsx: portada, resumen y una hoja por tabla (las grandes se dividen)."""
    opts = run.opts
    xw = XlsxWriter(pseudo, scrub=scrub, scrub_cell=lambda t: scrub_text(run, t, False))
    title = 'Análisis de configuración y estado de red'
    sev = collections.Counter(f['severity'] for f in tables['findings'])
    cmds = collections.Counter(c['status'] for c in tables['commands'])
    portada = [(title, '', XlsxStyles.TITLE), ('', '', None),
               ('Cliente / organización', opts.org_label or '(sin indicar)', None),
               ('Proyecto', opts.project_label or '(sin indicar)', None),
               ('Fecha de la corrida (UTC)', run.started_iso, None),
               ('Generado por', 'netcap_parser %s' % __version__, None),
               ('SHA-256 del script', _script_sha256(), None),
               ('Clasificación', 'Documento confidencial – Uso restringido', None),
               ('Direcciones IP', 'seudonimizadas' if pseudo is not None else 'reales', None),
               ('', '', None),
               ('Contenido', 'Resumen, hallazgos (agrupados y ocurrencias), equipos, cobertura, comandos faltantes, '
                'redacciones (sin valores) y una hoja por tabla.', None)]
    xw.sheet('Portada', [], [], title_rows=portada)
    resumen = [('Resumen', '', XlsxStyles.TITLE), ('', '', None),
               ('Equipos', len(tables['devices']), None),
               ('Archivos de entrada', len(tables['files']), None)]
    for s in SEVERITIES:
        resumen.append(('Hallazgos %s' % SEVERITY_LABEL[s].lower(), sev.get(s, 0), None))
    resumen.append(('Ocurrencias (hoja Ocurrencias = finding_items.csv)', len(tables['finding_items']), None))
    resumen.append(('Inventario de IP (hoja Inventario IP)', inventario_linea(tables).split(': ', 1)[1], None))
    resumen.append(('', '', None))
    for k in sorted(cmds):
        resumen.append(('Comandos %s' % k, cmds[k], None))
    xw.sheet('Resumen', [], [], title_rows=resumen)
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
                    links[(i, 'device_id')] = "'Equipos'!A%d" % (dev_row[r['device_id']] + 2)
        elif table == 'devices':
            for i, r in enumerate(rows):
                if r['device_id'] in cmd_row:
                    links[(i, 'device_id')] = "'Comandos'!A%d" % (cmd_row[r['device_id']] + 2)
        if len(rows) <= XLSX_MAX_ROWS:
            xw.sheet(sheet_name, cols, rows, links)
        else:
            for k in range(0, len(rows), XLSX_MAX_ROWS):
                xw.sheet('%s %d' % (sheet_name[:26], k // XLSX_MAX_ROWS + 1), cols, rows[k:k + XLSX_MAX_ROWS],
                         links if k == 0 else None)
        if table == 'checks_coverage':
            miss = missing_command_rows(run, devices, tables)
            xw.sheet('Comandos faltantes', ['device_id', 'platform', 'condition', 'reason', 'command'], miss)
    for table in TABLE_COLUMNS:
        if table not in names.values() and tables.get(table):
            xw.sheet(table[:31], TABLE_COLUMNS[table], tables[table])
    # C-23: diccionario clave técnica -> etiqueta -> descripción (y tablas donde aparece)
    where = collections.OrderedDict()
    for table, cols in TABLE_COLUMNS.items():
        for c in cols:
            where.setdefault(c, []).append(table)
    for c in ('condition',):
        where.setdefault(c, []).append('comandos_faltantes')
    dic = [{'k': c, 'l': COLUMN_LABELS.get(c, (c, ''))[0], 'd': COLUMN_LABELS.get(c, ('', ''))[1],
            't': ', '.join(ts)} for c, ts in where.items()]
    xw.sheet('Diccionario', ['k', 'l', 'd', 't'], dic,
             headers=['Clave técnica (CSV)', 'Etiqueta', 'Descripción', 'Tablas (CSV)'])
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
                errors.append('hoja %s: %d filas, tabla %d' % (sheet_name, got, len(tables[table])))
    del names
    return errors


# =============================================================================
# v1.2.0: INFORME HTML IMPRIMIBLE (sección 5.2). Un solo archivo, sin recursos externos ni JavaScript.
# =============================================================================

HTML_CSS = """
:root{--text:#2B2F33;--muted:#4D5359;--accent:#E8672A;--accent-dark:#C8501A;--card:#F3F4F5;--line:#D9DCDF;
--line2:#E6E8EA;--white:#FFFFFF}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--white);color:var(--text);font:10.5pt/1.45 "IBM Plex Sans","Segoe UI",Arial,sans-serif}
main{max-width:8.5in;margin:0 auto;padding:0.4in 0.5in}
code,.mono{font-family:"IBM Plex Mono",Consolas,monospace;font-size:9pt}
h1,h2,h3,h4{break-after:avoid;page-break-after:avoid;color:var(--text);line-height:1.2}
h1{font-size:24pt;margin:0 0 6pt}
h2{font-size:15pt;margin:26pt 0 10pt;padding-bottom:4pt;border-bottom:3px solid var(--accent)}
h2 .num{color:var(--accent-dark);margin-right:8pt}
h3{font-size:12pt;margin:16pt 0 6pt;color:var(--muted)}
p{margin:4pt 0 8pt}
a{color:var(--accent-dark);text-decoration:none}
table{width:100%;border-collapse:collapse;margin:6pt 0 12pt;font-size:9pt}
thead{display:table-header-group}
th{background:var(--muted);color:var(--white);text-align:left;font-weight:600;padding:4pt 6pt;border:1px solid var(--line)}
td{padding:3pt 6pt;border:1px solid var(--line);vertical-align:top;word-break:break-word}
tbody tr:nth-child(even) td{background:var(--card)}
tr,.card{break-inside:avoid;page-break-inside:avoid}
.cover{min-height:8.4in;display:flex;flex-direction:column;justify-content:center;border-left:8px solid var(--accent);
padding-left:24pt;break-after:page;page-break-after:always}
.cover .sub{font-size:13pt;color:var(--muted)}
.cover .meta{margin-top:28pt;color:var(--muted)}
.cover img{max-height:70px;max-width:240px;margin-bottom:24pt}
.aviso{margin-top:18pt;padding:8pt 10pt;border:2px solid var(--accent-dark);background:#FDF0E9}
.aviso.ip-seudo{border-color:var(--muted);background:var(--card)}
.toc ol{padding-left:18pt}.toc li{margin:2pt 0}
.kpis{display:flex;flex-wrap:wrap;gap:8pt;margin:8pt 0}
.kpi{flex:1 1 110px;background:var(--card);border:1px solid var(--line2);border-top:4px solid var(--accent);padding:8pt}
.kpi b{display:block;font-size:18pt}
.card{background:var(--card);border:1px solid var(--line2);border-left:5px solid var(--line);padding:5pt 9pt;margin:0 0 6pt}
.card h4{margin:0 0 2pt;font-size:10pt}
.card p{margin:2pt 0}
.card .meta{color:var(--muted);font-size:8.5pt}
.card .ev{font-size:8pt;color:var(--muted);word-break:break-word;overflow-wrap:anywhere}
.fid{white-space:nowrap;color:var(--muted);font-weight:400}
table.kv2 td:nth-child(odd){width:18%;color:var(--muted);font-weight:600}
div.compact,div.compact table,div.compact p,div.compact li{font-size:8.5pt}
.card dl{display:grid;grid-template-columns:120px 1fr;gap:2pt 8pt;margin:4pt 0 0}
.card dt{color:var(--muted);font-weight:600}.card dd{margin:0}
.sev{display:inline-block;padding:1pt 6pt;border-radius:3px;font-size:8.5pt;font-weight:600}
.sev-critica{background:#8F2C0B;color:#fff}.sev-alta{background:var(--accent-dark);color:#fff}
.sev-media{background:#F6D2BF;color:var(--text)}.sev-baja{background:var(--card);color:var(--text);border:1px solid var(--line)}
.sev-informativa{background:#fff;color:var(--muted);border:1px solid var(--line)}
.card.critica,.card.alta{border-left-color:var(--accent-dark)}.card.media{border-left-color:#F6D2BF}
.muted{color:var(--muted)}
table.kv td:first-child{width:32%;color:var(--muted);font-weight:600}
.card dd{word-break:break-word;overflow-wrap:anywhere}
.chart{margin:6pt 0 14pt}
table.frame{width:100%;border-collapse:collapse;margin:0;font-size:inherit}
table.frame>thead>tr>td,table.frame>tfoot>tr>td,table.frame>tbody>tr>td{border:0;padding:0;background:none}
table.frame>tbody>tr{break-inside:auto;page-break-inside:auto}
table.frame>tfoot{display:table-footer-group}
.runhead,.runfoot{display:none;font-size:8pt;color:var(--muted)}
.runhead{border-bottom:1px solid var(--line2);padding:0 0 3pt;margin-bottom:8pt}
.runfoot{border-top:1px solid var(--line2);padding:3pt 0 0;margin-top:8pt}
table.kv,table.short{break-inside:avoid;page-break-inside:avoid}
.device h3,.device h4{break-after:avoid;page-break-after:avoid}
table.findings td:first-child,table.findings th:first-child{white-space:nowrap;min-width:5.2em}
table.findings th,table.findings td:nth-child(2),table.findings td:nth-child(3){white-space:nowrap}
table.compact th{white-space:nowrap}
table.compact{font-size:8pt}
@page{size:letter;margin:0.8in}
@media print{
 main{max-width:none;padding:0}
 .runhead,.runfoot{display:block}
}
"""

GLOSSARY = [
    ('ACL', 'Lista de control de acceso.'), ('ABR / ASBR', 'Router de borde de área / de sistema autónomo (OSPF).'),
    ('CARP / pfsync', 'Alta disponibilidad de pfSense: direcciones virtuales y sincronización de estados.'),
    ('Dominio', 'IT, OT, OT-DMZ, MGMT o EXTERNAL; DESCONOCIDO si no se pudo resolver.'),
    ('INFERIDO', 'Dato deducido por heurística (nombre de interfaz, de archivo o de etiqueta), no por un mapa.'),
    ('LSDB', 'Base de datos de estado de enlace de OSPF.'), ('NAT', 'Traducción de direcciones.'),
    ('Ocurrencia', 'Cada objeto que dispara una verificación; un hallazgo agrupa las de un equipo.'),
    ('REDACTED', 'Valor secreto quitado del paquete; nunca se escribe.'),
    ('SA', 'Asociación de seguridad IPsec.'), ('validado=no', 'Parser sin muestra real en samples/.'),
]
# 1.4.0: solo se agregan si la corrida evaluó alguna política del PDF de la ACP
ACP_GLOSSARY = [
    ('acp-<política>', 'Equipo virtual (plataforma cisco_fmc_acp) con las reglas de una política del PDF "Access '
                       'Control Policy Report" del FMC; sus destinos son los Device Targets del PDF.'),
    ('archivo.pdf:p.N', 'Referencia a una regla u objeto del PDF de la ACP: N es la página del PDF (en las '
                        'capturas la referencia es archivo:línea).'),
    ('(disable)', 'Marca que los administradores ponen en el nombre de una regla deshabilitada. El PDF no indica '
                  'si la regla está habilitada: sus hallazgos se informan con severidad informativa.'),
]


def _h(v):
    return html.escape(_cell(v) if not isinstance(v, str) else v, quote=True)


def _html_table(columns, rows, headers=None, limit=None, cls=''):
    hdr = headers or columns
    out = ['<table%s><thead><tr>%s</tr></thead><tbody>' % (' class="%s"' % cls if cls else '',
                                                           ''.join('<th>%s</th>' % _h(h) for h in hdr))]
    shown = rows if limit is None else rows[:limit]
    for r in shown:
        out.append('<tr>%s</tr>' % ''.join('<td>%s</td>' % _h(r.get(c, '')) for c in columns))
    out.append('</tbody></table>')
    if limit is not None and len(rows) > limit:
        out.append('<p class="muted">Se muestran %d de %d filas; el detalle completo está en el libro Excel y en '
                   'tables/.</p>' % (limit, len(rows)))
    return ''.join(out)


def _svg_bars(items, color_for=None, width=640, bar_h=18, label_w=150):
    """Gráfica de barras horizontales en SVG en línea: [(etiqueta, valor)]."""
    items = [(str(a), int(b)) for a, b in items]
    vmax = max([b for _a, b in items] + [1])
    h = len(items) * (bar_h + 6) + 6
    out = ['<svg class="chart" width="%d" height="%d" viewBox="0 0 %d %d" '
           'role="img">' % (width, h, width, h)]
    for i, (label, v) in enumerate(items):
        y = 6 + i * (bar_h + 6)
        w = int((width - label_w - 60) * v / float(vmax)) if v else 0
        fill = (color_for or (lambda x: '#E8672A'))(label)
        out.append('<text x="%d" y="%d" font-size="11" text-anchor="end" fill="#2B2F33">%s</text>'
                   % (label_w - 8, y + bar_h - 5, html.escape(label)))
        out.append('<rect x="%d" y="%d" width="%d" height="%d" fill="%s"/>' % (label_w, y, max(w, 1), bar_h, fill))
        out.append('<text x="%d" y="%d" font-size="11" fill="#4D5359">%d</text>' % (label_w + w + 6, y + bar_h - 5, v))
    out.append('</svg>')
    return ''.join(out)


SEV_COLOR = {'Crítica': '#8F2C0B', 'Alta': '#C8501A', 'Media': '#F0A57E', 'Baja': '#B9BEC3', 'Informativa': '#D9DCDF'}


def _md_to_html(md):
    """Markdown simple del LÉAME (títulos, listas, tablas y párrafos) a HTML."""
    out = []
    lines = md.split('\n')
    i = 0
    in_list = False
    while i < len(lines):
        ln = lines[i]
        if ln.startswith('|') and i + 1 < len(lines) and re.match(r'^\|[-| ]+\|$', lines[i + 1]):
            hdr = [c.strip() for c in ln.strip('|').split('|')]
            rows = []
            i += 2
            while i < len(lines) and lines[i].startswith('|'):
                rows.append([c.strip().replace('\\|', '|') for c in lines[i].strip('|').split('|')])
                i += 1
            out.append('<table class="compact"><thead><tr>%s</tr></thead><tbody>%s</tbody></table>' % (
                ''.join('<th>%s</th>' % html.escape(h) for h in hdr),
                ''.join('<tr>%s</tr>' % ''.join('<td>%s</td>' % html.escape(c) for c in r) for r in rows)))
            continue
        if re.match(r'^\s*[-*] ', ln) or re.match(r'^\d+\. ', ln):
            if not in_list:
                out.append('<ul>')
                in_list = True
            txt = re.sub(r'^\s*(?:[-*]|\d+\.) (\[ \] )?', '', ln)
            out.append('<li>%s%s</li>' % ('&#9744; ' if '[ ]' in ln[:8] else '', html.escape(txt)))
            i += 1
            continue
        if in_list:
            out.append('</ul>')
            in_list = False
        m = re.match(r'^(#{1,4}) (.*)$', ln)
        if m:
            lvl = min(len(m.group(1)) + 2, 4)
            out.append('<h%d>%s</h%d>' % (lvl, html.escape(m.group(2)), lvl))
        elif ln.strip():
            out.append('<p>%s</p>' % html.escape(ln))
        i += 1
    if in_list:
        out.append('</ul>')
    return '\n'.join(out)


def build_html_report(run, tables, devices, leeme):
    """reporte.html: portada, control del documento, índice, resumen, hallazgos, equipos, cobertura y anexos."""
    opts = run.opts
    title = 'Análisis de configuración y estado de red'
    short = 'netcap_parser %s' % __version__
    sev = collections.Counter(f['severity'] for f in tables['findings'])
    logo = ''
    if opts.logo:
        try:
            with open(fs_path(opts.logo), 'rb') as fh:
                data = fh.read(2 * 1024 * 1024)
            if data[:8] == b'\x89PNG\r\n\x1a\n':
                logo = '<img alt="logo" src="data:image/png;base64,%s"/>' % base64.b64encode(data).decode('ascii')
            else:
                run.warn('--logo no es un PNG (firma inválida): el informe va sin logo')
        except OSError:
            run.warn('--logo no se pudo leer: el informe va sin logo')
            logo = ''
    sections = []
    n = [0]

    def sec(anchor, name, body, cls=''):
        n[0] += 1
        sections.append((anchor, '%d. %s' % (n[0], name)))
        return '<section id="%s"%s><h2><span class="num">%d</span>%s</h2>%s</section>' % (
            anchor, ' class="%s"' % cls if cls else '', n[0], html.escape(name), body)

    body = []
    # Control del documento
    inputs = ', '.join(f['file'] for f in tables['files'][:12]) + (' y %d más' % (len(tables['files']) - 12)
                                                                   if len(tables['files']) > 12 else '')
    ctrl = _html_table(['k', 'v'], [
        {'k': 'Título', 'v': title}, {'k': 'Versión de la herramienta', 'v': __version__},
        {'k': 'Fecha de la corrida (UTC)', 'v': run.started_iso}, {'k': 'Generado por', 'v': 'netcap_parser'},
        {'k': 'Organización', 'v': opts.org_label or '(sin indicar)'},
        {'k': 'Proyecto', 'v': opts.project_label or '(sin indicar)'},
        {'k': 'Alcance', 'v': '%d equipo(s), %d archivo(s) de entrada' % (len(tables['devices']), len(tables['files']))},
        {'k': 'Insumos', 'v': inputs},
        {'k': 'Direcciones IP', 'v': 'seudonimizadas' if opts.pseudonymize else 'reales'},
        {'k': 'Verificación de secretos', 'v': '%s (%s valores verificados)' % (run.secret_scan.get('result', ''),
                                                                               run.secret_scan.get('values_checked', 0))},
    ], ['Campo', 'Valor'], cls='kv')
    body.append(sec('control', 'Control del documento', ctrl))
    # Resumen ejecutivo
    kpis = '<div class="kpis">' + ''.join('<div class="kpi"><b>%d</b>%s</div>' % (v, html.escape(k)) for k, v in (
        ('Equipos', len(tables['devices'])), ('Hallazgos', len(tables['findings'])),
        ('Ocurrencias', len(tables['finding_items'])),
        ('Alta o crítica', sev.get('alta', 0) + sev.get('critica', 0)),
        ('Comandos procesados', sum(1 for c in tables['commands'] if c['status'] == 'parsed')))) + '</div>'
    by_dev = collections.Counter(f['device_id'] for f in tables['findings'])
    chart_sev = _svg_bars([(SEVERITY_LABEL[s], sev.get(s, 0)) for s in SEVERITIES], lambda l: SEV_COLOR.get(l, '#E8672A'))
    chart_dev = _svg_bars(sorted(by_dev.items(), key=lambda x: (-x[1], x[0]))[:15])
    kpis += '<p>%s.</p>' % _h(inventario_linea(tables))
    body.append(sec('resumen', 'Resumen ejecutivo', kpis + '<h3>Hallazgos por severidad</h3>' + chart_sev +
                    '<h3>Hallazgos por equipo</h3>' + chart_dev))
    # Hallazgos en tarjetas
    cards = []
    for s in SEVERITIES:
        rows = [f for f in tables['findings'] if f['severity'] == s]
        if not rows:
            continue
        cards.append('<h3>%s (%d)</h3>' % (SEVERITY_LABEL[s], len(rows)))
        for f in rows:
            refs = [x for x in (f['evidence_ref'] or '').split(';') if x and x != '...']
            ev = '; '.join(refs[:3]) + (' y %d más (ver Ocurrencias)' % (len(refs) - 3) if len(refs) > 3 else '')
            cards.append('<div class="card %s" id="%s"><h4><span class="sev sev-%s">%s</span> <span class="fid">%s'
                         '</span> %s · %s</h4><p class="meta">Equipo <a href="#dev-%s">%s</a> · %s ocurrencia(s) · '
                         'confianza: %s · recomendación: %s</p><p>%s</p><p class="ev mono">Evidencia: %s</p></div>'
                         % (s, _h(f['finding_id']), s, SEVERITY_LABEL[s], _h(f['finding_id']), _h(f['check']),
                            _h(CHECKS[f['check']][0]), _h(safe_name(f['device_id'])), _h(f['device_id']),
                            _h(f['ocurrencias']), _h(f['confianza']), _h(f['recommendation_category']),
                            _h(f['description']), _h(ev)))
    body.append(sec('hallazgos', 'Hallazgos', ''.join(cards) or '<p>Sin hallazgos.</p>'))
    # Por equipo
    dev_html = []
    for d in tables['devices']:
        did = d['device_id']
        pairs = [(k, d.get(c, '')) for k, c in (
            ('Plataforma', 'platform'), ('Fuente de la plataforma', 'fuente_plataforma'), ('Modelo', 'model'),
            ('Versión', 'sw_version'), ('Series', 'serials'), ('Alta disponibilidad', 'ha_mode'),
            ('IP de gestión', 'management_ip'), ('Configuración completa', 'config_complete'),
            ('Archivos', 'source_files'), ('Ciclo de vida', 'lifecycle'), ('Reloj (desfase s)', 'clock_offset_s'))
            if d.get(c, '') not in ('', None)]
        half = (len(pairs) + 1) // 2
        info_rows = [{'k1': pairs[i][0], 'v1': pairs[i][1], 'k2': pairs[i + half][0] if i + half < len(pairs) else '',
                      'v2': pairs[i + half][1] if i + half < len(pairs) else ''} for i in range(half)]
        info = _html_table(['k1', 'v1', 'k2', 'v2'], info_rows, ['Dato', 'Valor', 'Dato', 'Valor'], cls='kv2 short')
        fnd = [f for f in tables['findings'] if f['device_id'] == did]
        cmd = collections.Counter(c['status'] for c in tables['commands'] if c['device_id'] == did)
        dev_html.append('<section class="device" id="dev-%s"><h3>%s</h3>%s<h4>Hallazgos (%d)</h4>%s<p class="muted">'
                        'Comandos: %s</p></section>' % (_h(safe_name(did)), _h(did), info, len(fnd),
                                                        _html_table(['finding_id', 'check', 'severity', 'description'],
                                                                    fnd, ['ID', 'Verificación', 'Severidad',
                                                                          'Descripción'], cls='findings')
                                                        if fnd else '<p>Sin hallazgos.</p>',
                                                        _h(', '.join('%s=%d' % (k, cmd[k]) for k in sorted(cmd)))))
    body.append(sec('equipos', 'Equipos', ''.join(dev_html)))
    # Cobertura
    st = collections.Counter(c['status'] for c in tables['commands'])
    cov = '<p>Comandos por estado: %s.</p>' % _h(', '.join('%s=%d' % (k, st[k]) for k in sorted(st)))
    # C-22: resumen por verificación; el detalle por equipo está en la hoja Cobertura del libro Excel
    summ = collections.OrderedDict()
    for c in tables['checks_coverage']:
        e = summ.setdefault(c['check'], {'si': 0, 'no': 0})
        e['si' if c['evaluated'] == 'si' else 'no'] += 1
    fcount = collections.Counter(f['check'] for f in tables['finding_items'])
    srows = [{'check': k, 'titulo': CHECKS[k][0] if k in CHECKS else '', 'estado': 'evaluada' if v['si'] else
              'no evaluada', 'ev': v['si'], 'noev': v['no'], 'occ': fcount.get(k, 0)} for k, v in summ.items()]
    cov += _html_table(['check', 'titulo', 'estado', 'ev', 'noev', 'occ'], srows,
                       ['Verificación', 'Condición', 'Estado', 'Equipos evaluados', 'Equipos no evaluados',
                        'Ocurrencias'], cls='compact')
    cov += ('<p class="muted">El detalle por equipo y el motivo de cada verificación no evaluada (%d filas) están en '
            'la hoja Cobertura del libro Excel (checks_coverage.csv).</p>' % len(tables['checks_coverage']))
    body.append(sec('cobertura', 'Cobertura', cov))
    if tables.get('cambios'):
        body.append(sec('cambios', 'Cambios desde la corrida anterior', _html_table(
            TABLE_COLUMNS['cambios'], tables['cambios'], limit=500)))
    # Anexos
    ann = '<h3>Insumos</h3>' + _html_table(['file', 'sha256', 'size_bytes', 'status'], tables['files'],
                                           ['Archivo', 'SHA-256', 'Bytes', 'Estado'])
    for kind, items in external_rows(run).items():
        ann += '<h3>Reportes %s</h3>' % _h(kind.upper()) + _html_table(
            ['c%d' % i for i in range(len(items[0]))],
            [dict(('c%d' % i, v) for i, (_k, v) in enumerate(p)) for p in items], [k for k, _v in items[0]])
    red = collections.Counter((r['type'], r['clasificacion']) for r in tables['redactions'])
    ann += '<h3>Redacciones (sin valores)</h3>' + _html_table(
        ['type', 'clasificacion', 'n'], [{'type': k[0], 'clasificacion': k[1], 'n': v} for k, v in sorted(red.items())],
        ['Tipo', 'Clasificación', 'Cantidad'])
    miss = missing_command_rows(run, devices, tables)
    by_dev = collections.OrderedDict()
    for r in miss:
        by_dev.setdefault(r['device_id'], []).append(r['command'] + (' (%s)' % r['condition'] if r['condition']
                                                                     else ''))
    mrows = [{'d': k, 'n': len(v), 'c': ' · '.join(v)} for k, v in by_dev.items()]
    ann += '<h3>Comandos faltantes (solo lectura)</h3>' + (_html_table(
        ['d', 'n', 'c'], mrows, ['Equipo', 'Cant.', 'Comandos (el motivo de cada uno está en comandos_faltantes.txt '
                                 'y en la hoja Comandos faltantes)'], cls='compact') if miss else '<p>Ninguno.</p>')
    ann += '<h3>Glosario</h3>' + _html_table(['k', 'v'], [{'k': a, 'v': b} for a, b in GLOSSARY + (
        ACP_GLOSSARY if any(x[2].startswith('evaluada') for x in run.acp_status) else [])], ['Término', 'Significado'])
    ann += '<h3>Guía de revisión (00_LEEME_REVISION.md)</h3><div class="compact">' + _md_to_html(leeme) + '</div>'
    body.append(sec('anexos', 'Anexos', ann))
    toc = '<nav class="toc"><h2>Índice</h2><ol>%s</ol></nav>' % ''.join(
        '<li><a href="#%s">%s</a></li>' % (a, html.escape(t.split('. ', 1)[1])) for a, t in sections)
    aviso_t, aviso_x = ip_aviso(opts)
    aviso = '<div class="aviso %s" id="aviso-ip"><b>%s.</b> %s</div>' % (
        'ip-seudo' if opts.pseudonymize else 'ip-reales', html.escape(aviso_t), html.escape(aviso_x))
    cover = ('<div class="cover">%s<h1>%s</h1><div class="sub">%s</div>%s<div class="meta">%s<br/>Fecha (UTC): %s<br/>'
             'Generado por %s<br/>Documento confidencial – Uso restringido</div></div>'
             % (logo, html.escape(title), html.escape(opts.project_label or 'Inventario, verificaciones y hallazgos'),
                aviso, html.escape(opts.org_label or ''), html.escape(run.started_iso), html.escape(short)))
    foot = 'Documento confidencial – Uso restringido' + (' · ' + opts.org_label if opts.org_label else '')
    # C-19: encabezado y pie en thead/tfoot de una tabla marco: Chrome los repite en cada página sin solaparlos
    return ('<!DOCTYPE html>\n<html lang="es"><head><meta charset="utf-8"/><meta name="viewport" '
            'content="width=device-width, initial-scale=1"/><title>%s</title><style>%s</style></head><body>'
            '<table class="frame"><thead><tr><td><div class="runhead">%s · %s</div></td></tr></thead>'
            '<tfoot><tr><td><div class="runfoot">%s</div></td></tr></tfoot>'
            '<tbody><tr><td><main>%s%s%s</main></td></tr></tbody></table></body></html>\n'
            % (html.escape(title), HTML_CSS, html.escape(title), html.escape(short), html.escape(foot), cover, toc,
               ''.join(body)))


class _HtmlCheck(html.parser.HTMLParser):
    """Valida anidación de etiquetas y ausencia de URL externas en atributos y CSS."""
    VOID = set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source',
                'track', 'wbr', 'rect', 'path', 'circle', 'line'])

    def __init__(self):
        html.parser.HTMLParser.__init__(self, convert_charrefs=True)
        self.stack = []
        self.errors = []

    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            if k in ('src', 'href', 'xlink:href', 'action') and v and re.match(r'^(?:https?:)?//', v):
                self.errors.append('URL externa en %s/%s' % (tag, k))
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        for k, v in attrs:
            if k in ('src', 'href') and v and re.match(r'^(?:https?:)?//', v):
                self.errors.append('URL externa en %s/%s' % (tag, k))

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append('cierre </%s> fuera de orden (abierto: %s)' % (tag, self.stack[-1] if self.stack
                                                                               else '-'))
            if tag in self.stack:
                while self.stack and self.stack.pop() != tag:
                    pass
            return
        self.stack.pop()

    def handle_data(self, data):
        if re.search(r'url\(\s*["\']?(?:https?:)?//', data):
            self.errors.append('url() externa en CSS')


def validate_html(text):
    chk = _HtmlCheck()
    chk.feed(text)
    chk.close()
    errs = list(chk.errors)
    if chk.stack:
        errs.append('etiquetas sin cerrar: %s' % ', '.join(chk.stack))
    return errs


class Exporter(object):
    """Escribe solo dentro de --output; aplica la seudonimización a todo lo que va a export/."""

    def __init__(self, outdir, pseudo, scrub=None):
        self.outdir = outdir
        self.export_dir = os.path.join(outdir, 'export')
        self.local_dir = os.path.join(outdir, 'local_only')
        self.pseudo = pseudo
        self.scrub = scrub   # callable(texto, xml) -> texto con los valores secretos conocidos redactados
        self.written = []

    def _write(self, base, rel, data):
        path = os.path.join(base, *rel.split('/'))
        os.makedirs(fs_path(os.path.dirname(path)), exist_ok=True)
        with open(fs_path(path), 'wb') as fh:
            fh.write(data)
        return path

    def text(self, rel, text):
        if self.scrub is not None:
            text = self.scrub(text, rel.endswith(('.html', '.xml')))
        if self.pseudo is not None:
            text = self.pseudo.apply(text)
        self._write(self.export_dir, rel, text.encode('utf-8'))
        self.written.append(rel)

    def csv(self, rel, columns, rows):
        """CSV UTF-8 con BOM, escrito por tramos de filas (sin armar el archivo completo en memoria)."""
        path = os.path.join(self.export_dir, *rel.split('/'))
        os.makedirs(fs_path(os.path.dirname(path)), exist_ok=True)
        with open(fs_path(path), 'w', encoding='utf-8-sig', newline='') as fh:
            buf = io.StringIO()
            w = csv.writer(buf, lineterminator='\r\n')
            w.writerow(columns)
            n = 0
            for r in rows:
                w.writerow([_one_line(_cell(r.get(c))) for c in columns])
                n += 1
                if n >= 2000:
                    fh.write(self._csv_chunk(buf.getvalue()))
                    buf.seek(0)
                    buf.truncate()
                    n = 0
            fh.write(self._csv_chunk(buf.getvalue()))
        self.written.append(rel)

    def _csv_chunk(self, text):
        if self.scrub is not None:
            text = self.scrub(text, False)
        if self.pseudo is not None:
            text = self.pseudo.apply(text)
        return text

    def binary(self, rel, data):
        """Archivo binario ya armado (el .xlsx aplica la seudonimización celda por celda)."""
        if data is None:
            return
        self._write(self.export_dir, rel, data)
        self.written.append(rel)

    def local(self, rel, text, csv_bom=False):
        if self.scrub is not None and rel.endswith('.log'):
            text = self.scrub(text, False)
        data = (('\ufeff' if csv_bom else '') + text).encode('utf-8')
        self._write(self.local_dir, rel, data)


def scan_secrets(paths_root):
    """Busca patrones de secreto de alta confianza en todos los archivos escritos. Devuelve [(archivo, patrón)]."""
    hits = []
    count = 0
    for root, _dirs, files in os.walk(fs_path(paths_root)):
        for f in sorted(files):
            full = os.path.join(root, f)
            if f.endswith('.zip'):
                continue
            count += 1
            with open(fs_path(full), 'rb') as fh:
                text = fh.read().decode('utf-8', 'replace')
            for name, rx in SECRET_SCAN_PATTERNS:
                if rx.search(text):
                    rel = os.path.relpath(full.replace('\\\\?\\', ''), paths_root.replace('\\\\?\\', ''))
                    hits.append((rel.replace(os.sep, '/'), name))
    return hits, count


def _is_boundary_char(c):
    """Carácter que continúa un valor (mismo criterio que SECRET_BOUNDARY): letra, dígito, _ . -"""
    return c.isalnum() and c.isascii() or c in '_.-'


SECRET_SCAN_ANY = re.compile('|'.join('(?:%s)' % rx.pattern for _n, rx in SECRET_SCAN_PATTERNS))
SECRET_MIN_LEN = 4
SECRET_BOUNDARY = r'A-Za-z0-9_.\-'


def _secret_variants(v):
    """Formas en que un valor puede aparecer escrito: tal cual y con escape XML/HTML, CSV, JSON o Markdown."""
    out = set([v, html.escape(v, quote=True), html.escape(v, quote=False), v.replace('"', '""'),
               json.dumps(v)[1:-1], v.replace('|', '\\|'),
               v.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')
               .replace("'", '&apos;')])
    return [x for x in out if x]


def _iter_output_texts(root):
    """(ruta_relativa, texto) de cada archivo escrito; los .zip y .xlsx se descomprimen en memoria."""
    for base, _dirs, files in os.walk(fs_path(root)):
        for f in sorted(files):
            full = os.path.join(base, f)
            rel = os.path.relpath(full, fs_path(root)).replace(os.sep, '/')
            with open(fs_path(full), 'rb') as fh:
                data = fh.read()
            if f.lower().endswith(('.zip', '.xlsx')) and data[:4] == b'PK\x03\x04':
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as zf:
                        for member in zf.namelist():
                            yield '%s!%s' % (rel, member), zf.read(member).decode('utf-8', 'replace')
                except zipfile.BadZipfile:
                    yield rel, data.decode('utf-8', 'replace')
                continue
            yield rel, data.decode('utf-8', 'replace')


SCAN_READ_BYTES = 4 * 1024 * 1024


def _line_chunks(reader):
    """Texto en bloques de líneas completas (un valor secreto nunca cruza un salto de línea): (texto, línea_base)."""
    dec = codecs.getincrementaldecoder('utf-8')('replace')
    carry = ''
    base = 1
    while True:
        b = reader.read(SCAN_READ_BYTES)
        final = not b
        buf = carry + dec.decode(b, final=final)
        if final:
            if buf:
                yield buf, base
            return
        nl = buf.rfind('\n')
        if nl == -1:
            if len(buf) < 2 * SCAN_READ_BYTES:
                carry = buf
                continue
            # Sin saltos de línea (XML en una línea): se corta después de un '>' o de un espacio, donde no
            # puede haber un valor (dentro de XML, '>' va escapado).
            nl = max(buf.rfind('>'), buf.rfind(' '))
            if nl <= 0:
                nl = len(buf) - 1
        out, carry = buf[:nl + 1], buf[nl + 1:]
        yield out, base
        base += out.count('\n')


def _iter_output_chunks(root):
    """(ruta_relativa, bloque, línea_base) de todo lo escrito; .zip y .xlsx se leen miembro por miembro."""
    for base, _dirs, files in os.walk(fs_path(root)):
        for f in sorted(files):
            full = os.path.join(base, f)
            rel = os.path.relpath(full, fs_path(root)).replace(os.sep, '/')
            with open(fs_path(full), 'rb') as fh:
                head = fh.read(4)
                fh.seek(0)
                if f.lower().endswith(('.zip', '.xlsx')) and head == b'PK\x03\x04':
                    try:
                        with zipfile.ZipFile(fh) as zf:
                            for member in zf.namelist():
                                with zf.open(member) as mh:
                                    for chunk, lb in _line_chunks(mh):
                                        yield '%s!%s' % (rel, member), chunk, lb
                        continue
                    except zipfile.BadZipfile:
                        fh.seek(0)
                for chunk, lb in _line_chunks(fh):
                    yield rel, chunk, lb


_TOKEN_RE = re.compile(r'[A-Za-z0-9_.\-]+')


def _weak_secret_shape(v):
    """Valor con forma de palabra común, número o dirección: puede aparecer en las salidas sin ser el secreto
    ('public', 'cisco', '1234'). No se depura en las salidas; si aparece fuera de su posición se informa."""
    return len(v) <= 20 and bool(re.match(r'^(?:[a-z]+(?:-[a-z]+)*|\d+|[\d.:/]+)$', v))


_ALNUM_RE = re.compile(r'[A-Za-z0-9]+')
SECRET_SUBSTRING_LEN = 8   # 1.4.0: un valor con forma de secreto de esta longitud o más se busca como subcadena pura


def _is_ascii_alnum(c):
    return c.isalnum() and c.isascii()


def _trie_pattern(words):
    """Expresión regular en forma de árbol de prefijos para cadenas de la misma longitud: cada intento de
    coincidencia recorre a lo sumo esa longitud, así que la búsqueda es lineal en el texto."""
    root = {}
    for w in words:
        node = root
        for ch in w:
            node = node.setdefault(ch, {})

    def emit(node):
        if not node:
            return ''
        alts = [re.escape(ch) + emit(node[ch]) for ch in sorted(node)]
        return alts[0] if len(alts) == 1 else '(?:%s)' % '|'.join(alts)
    return emit(root)


class SecretMatcher(object):
    """Busca un conjunto de valores (y sus formas con escape) en un texto, en tiempo lineal.

    Desde la 1.4.0 hay tres criterios de frontera según el valor:
      - forma de palabra común, número o dirección (_weak_secret_shape): el de siempre; la aparición cuenta si
        no la continúa un carácter de valor (SECRET_BOUNDARY: letra, dígito, _ . -). Índice: tramo más largo de
        caracteres de valor, que en el texto es una palabra completa;
      - forma de secreto de menos de SECRET_SUBSTRING_LEN caracteres: cuenta si el carácter anterior y el
        siguiente no son alfanuméricos ASCII ('.', '-', '_', comillas o paréntesis ya no la impiden). Índice:
        tramo alfanumérico más largo, que en el texto también es una palabra alfanumérica completa;
      - forma de secreto de SECRET_SUBSTRING_LEN caracteres o más: cuenta cualquier aparición (subcadena pura).
        Índice: sus primeros SECRET_SUBSTRING_LEN caracteres, buscados con un árbol de prefijos.
    En los tres casos se verifica la forma completa solo donde coincide el índice.
    """

    def __init__(self, values):
        self.anchor = {}      # criterio de siempre: tramo -> [(forma, desplazamiento, valor)]
        self.plain = []       # formas sin ningún carácter de valor (solo símbolos): búsqueda literal
        self.anchor_an = {}   # secreto corto: tramo alfanumérico -> [(forma, desplazamiento, valor)]
        self.plain_an = []    # secreto corto sin alfanuméricos: búsqueda literal
        self.grams = {}       # secreto largo: primeros caracteres -> [(forma, valor)]
        for v in values:
            weak = _weak_secret_shape(v)
            long_ = not weak and len(v) >= SECRET_SUBSTRING_LEN
            for var in _secret_variants(v):
                if long_:
                    lst = self.grams.setdefault(var[:SECRET_SUBSTRING_LEN], [])
                    if (var, v) not in lst:
                        lst.append((var, v))
                    continue
                anchor, plain = (self.anchor, self.plain) if weak else (self.anchor_an, self.plain_an)
                runs = [(m.start(), m.group(0)) for m in (_TOKEN_RE if weak else _ALNUM_RE).finditer(var)]
                if not runs:
                    if (var, v) not in plain:
                        plain.append((var, v))
                    continue
                off, tok = max(runs, key=lambda x: (len(x[1]), -x[0]))
                lst = anchor.setdefault(tok, [])
                if (var, off, v) not in lst:
                    lst.append((var, off, v))
        self.keys = frozenset(self.anchor)
        self.keys_an = frozenset(self.anchor_an)
        self.gram_rx = re.compile(_trie_pattern(self.grams)) if self.grams else None

    def __bool__(self):
        return bool(self.keys or self.plain or self.keys_an or self.plain_an or self.grams)

    __nonzero__ = __bool__

    @staticmethod
    def _by_anchor(text, keys, anchor, token_re, cls, is_cont, out):
        for tok in keys.intersection(token_re.findall(text)):
            lst = anchor[tok]
            for m in re.finditer(r'(?<![%s])%s(?![%s])' % (cls, re.escape(tok), cls), text):
                for var, off, v in lst:
                    s = m.start() - off
                    if s < 0 or not text.startswith(var, s):
                        continue
                    e = s + len(var)
                    if (s > 0 and is_cont(text[s - 1])) or (e < len(text) and is_cont(text[e])):
                        continue
                    out.append((s, e, v))

    @staticmethod
    def _literal(text, plain, is_cont, out):
        for var, v in plain:
            pos = text.find(var)
            while pos != -1:
                e = pos + len(var)
                if (pos == 0 or not is_cont(text[pos - 1])) and (e >= len(text) or not is_cont(text[e])):
                    out.append((pos, e, v))
                pos = text.find(var, pos + 1)

    def find(self, text):
        """[(inicio, fin, valor)] de cada aparición según el criterio de frontera de su valor."""
        out = []
        if self.keys:
            self._by_anchor(text, self.keys, self.anchor, _TOKEN_RE, SECRET_BOUNDARY, _is_boundary_char, out)
        self._literal(text, self.plain, _is_boundary_char, out)
        if self.keys_an:
            self._by_anchor(text, self.keys_an, self.anchor_an, _ALNUM_RE, 'A-Za-z0-9', _is_ascii_alnum, out)
        self._literal(text, self.plain_an, _is_ascii_alnum, out)
        if self.gram_rx is not None:
            m = self.gram_rx.search(text)
            while m:
                s = m.start()
                for var, v in self.grams[m.group(0)]:
                    if text.startswith(var, s):
                        out.append((s, s + len(var), v))
                m = self.gram_rx.search(text, s + 1)
        return out

    def replace(self, text, marker_for):
        """Reemplaza cada aparición por marker_for(valor). Devuelve (texto, reemplazos)."""
        found = self.find(text)
        if not found:
            return text, 0
        found.sort(key=lambda x: (x[0], -(x[1] - x[0])))
        out = []
        last = 0
        n = 0
        for s, e, v in found:
            if s < last:   # 1.4.0: apariciones solapadas: se redacta también la parte que sobresale
                last = max(last, e)
                continue
            out.append(text[last:s])
            out.append(marker_for(v))
            last = e
            n += 1
        out.append(text[last:])
        return ''.join(out), n


def build_scrubber(run):
    """Valores redactados con forma de secreto: si aparecen en otra parte de una salida (reúso en una forma que
    ninguna regla cubre, filtro '| include <valor>', descripción) también se redactan ahí."""
    vals = [v for v in run.secret_values if len(v) >= SECRET_MIN_LEN and not _weak_secret_shape(v)]
    run.scrubber = SecretMatcher(vals) if vals else None
    run.scrubbed = 0


def scrub_text(run, text, xml=False):
    m = getattr(run, 'scrubber', None)
    if not m or not text:
        return text
    sv = run.secret_values

    def marker(v):
        t = '<REDACTED:%s>' % sv[v]['type']
        return t.replace('<', '&lt;').replace('>', '&gt;') if xml else t
    out, n = m.replace(text, marker)
    run.scrubbed += n
    return out


class SecretValueCheck(object):
    """Autochequeo por valor (sección 1.3 de la v1.2.0; decisión por posición desde la v1.2.4).

    Busca cada valor redactado y cada candidato amplio de la fuente cruda (y sus formas con escape) en todo lo
    escrito, y decide por acierto:
      - un valor redactado con forma de secreto es fuga siempre;
      - en las salidas alineadas con la fuente (configs_sanitized, raw_sanitized), un acierto en la línea donde se
        registró el valor es fuga siempre (si es un candidato con forma de palabra común, se informa sin detener);
      - un acierto en otra línea, o un valor con forma de palabra común, es ambiguo (texto común): se cuenta;
      - un candidato con forma de secreto hallado en una salida no alineada es fuga, salvo que el mismo valor
        aparezca en la fuente fuera de sus posiciones secretas.
    Nunca se imprime ni se escribe un valor.
    """

    def __init__(self, run, pseudo=None):
        self.run = run
        self.values = {}   # valor -> (tipo, posiciones secretas en la fuente, estricto)
        for v, e in run.secret_candidates.items():
            self.values[v] = (e['type'], set(e['refs']), False)
        for v, e in run.secret_values.items():
            cand = run.secret_candidates.get(v)
            refs = set(e['refs']) | (cand['refs'] if cand else set())
            self.values[v] = (e['type'], refs, True)
        self.short = sum(1 for v in self.values if len(v) < SECRET_MIN_LEN)
        self.checkable = sorted((v for v in self.values if len(v) >= SECRET_MIN_LEN), key=lambda x: (-len(x), x))
        # 1.3.0, red de seguridad: con seudonimización se busca también la forma seudonimizada de cada valor (por si
        # alguna salida seudonimizó antes de redactar); un acierto se decide como el valor original. Se usa una copia
        # del seudonimizador para no agregar al mapa las IP que solo aparecen dentro de secretos.
        self.alias = {}    # forma seudonimizada -> valor original
        if pseudo is not None:
            tmp = Pseudonymizer(pseudo.key)
            for v in self.checkable:
                pv = tmp.apply(v)
                if pv != v and len(pv) >= SECRET_MIN_LEN and pv not in self.values:
                    self.alias[pv] = v
        self.matcher = SecretMatcher(self.checkable + sorted(self.alias))
        self.files_scanned = 0
        self.ambiguous = set()
        self.weak_hits = []
        self._elsewhere = {}
        self.line_maps = getattr(run, 'line_maps', {})

    def scan(self, root, only=None):
        """Devuelve [(archivo, línea, tipo, longitud, valor_interno)] de valores encontrados en root."""
        hits = []
        seen = set()
        for rel, text, lb in _iter_output_chunks(root):
            if only is not None and rel.split('!')[0] not in only:
                continue
            if rel not in seen:
                seen.add(rel)
                self.files_scanned += 1
            for s, _e, v in self.matcher.find(text):
                v = self.alias.get(v, v)
                hits.append((rel, lb + text.count('\n', 0, s), self.values[v][0], len(v), v))
            m = SECRET_SCAN_ANY.search(text) if ('$' in text or 'private-key' in text) else None
            if m:  # una sola pasada; el patrón exacto se identifica solo si hay coincidencia
                for name, rx in SECRET_SCAN_PATTERNS:
                    mm = rx.search(text)
                    if mm:
                        hits.append((rel, lb + text.count('\n', 0, mm.start()), name, len(mm.group(0)), None))
        return hits

    def contains_value(self, text):
        return bool(self.matcher.find(text))

    def _source_pos(self, rel, line):
        """(archivo_fuente, línea) de una línea de salida alineada con la fuente, o None."""
        mp = self.line_maps.get(rel)
        if not mp:
            return None
        src, lst = mp
        if lst is None:
            return (src, line)
        if 0 < line <= len(lst) and lst[line - 1]:
            return (src, lst[line - 1])
        return None

    def _found_elsewhere(self, values):
        """Valores que aparecen en la fuente fuera de sus posiciones secretas (segunda lectura de la fuente)."""
        pending = set(v for v in values if v not in self._elsewhere)
        if pending:
            for v in pending:
                self._elsewhere[v] = False
            matcher = SecretMatcher(pending)
            for info in self.run.files:
                if info.kind not in ('text', 'docx', 'rancid_router_db', 'rtf'):
                    continue
                try:
                    if info.kind == 'docx':
                        extract_docx(info)
                    elif info.kind == 'rtf':
                        extract_rtf(info)
                    for lineno, raw, _ended in iter_file_lines(info):
                        text, _ts = clean_line(raw, _NullStats())
                        if not text:
                            continue
                        for _s, _e, v in matcher.find(text):
                            if (info.name, lineno) not in self.values[v][1]:
                                self._elsewhere[v] = True
                except Exception:   # la segunda lectura no puede ampliar la tolerancia: el valor queda como fuga
                    pass
                finally:
                    info.docx_lines = None
        return set(v for v in values if self._elsewhere.get(v))

    def leaks(self, hits):
        out = []
        pending = {}
        for h in hits:
            rel, line, _t, _n, v = h
            if v is None:
                out.append(h)
                continue
            _typ, refs, strict = self.values[v]
            weak = _weak_secret_shape(v)
            src = self._source_pos(rel, line)
            if src is not None and src in refs:
                if v.lower() in _CAND_KEYWORDS or v.lower() in ('passwd', 'secret', 'password', 'community'):
                    self.ambiguous.add(v)   # el «valor» es la propia palabra clave ('password password ...')
                elif not strict and weak:
                    self.weak_hits.append(h)
                else:
                    out.append(h)
                continue
            if strict and not weak:
                out.append(h)
                continue
            if strict or weak or src is not None:
                self.ambiguous.add(v)
                continue
            pending.setdefault(v, []).append(h)
        if pending:
            amb = self._found_elsewhere(pending)
            for v, hs in sorted(pending.items()):
                if v in amb:
                    self.ambiguous.add(v)
                else:
                    out.extend(hs)
        return out

    def summary(self):
        types = sorted(set(t for t, _r, _s in self.values.values()))
        return {'values_checked': len(self.checkable), 'values_too_short': self.short,
                'values_ambiguous': len(self.ambiguous), 'files_scanned': self.files_scanned,
                'weak_candidate_hits': len(self.weak_hits), 'values_scrubbed': getattr(self.run, 'scrubbed', 0),
                'types': types, 'registry_overflow': self.run.secret_overflow,
                'patterns': [n for n, _ in SECRET_SCAN_PATTERNS]}


class _NullStats(object):
    """Contadores de limpieza descartables (segunda lectura de la fuente)."""

    def __getattr__(self, name):
        return 0

    def __setattr__(self, name, value):
        pass


def write_zip(src_dir, zip_path):
    """ZIP determinista: orden fijo y fecha fija."""
    entries = []
    for root, _dirs, files in os.walk(fs_path(src_dir)):
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, fs_path(src_dir)).replace(os.sep, '/')
            entries.append((rel, full))
    entries.sort()
    with zipfile.ZipFile(fs_path(zip_path), 'w', zipfile.ZIP_DEFLATED) as zf:
        for rel, full in entries:
            zi = zipfile.ZipInfo('export/' + rel, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            with open(fs_path(full), 'rb') as fh:
                zf.writestr(zi, fh.read())


def _is_link_or_junction(p):
    """Enlace simbólico o unión (junction) de Windows."""
    try:
        if os.path.islink(p):
            return True
        isj = getattr(os.path, 'isjunction', None)
        if isj is not None and isj(p):
            return True
        if os.path.isdir(p):
            return os.path.normcase(os.path.realpath(p)) != os.path.normcase(os.path.abspath(p)) and \
                os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(p)))) == \
                os.path.normcase(os.path.dirname(os.path.abspath(p)))
    except OSError:
        return True
    return False


def prepare_output(outdir, overwrite):
    """Valida --output: si existe y no está vacío exige --overwrite; solo borra artefactos propios."""
    if os.path.exists(fs_path(outdir)):
        if not os.path.isdir(fs_path(outdir)):
            raise FatalError('--output existe y no es un directorio.')
        if os.listdir(fs_path(outdir)):
            if not overwrite:
                raise FatalError('El directorio --output existe y no está vacío; use --overwrite para reemplazar '
                                 'export/, local_only/ y export.zip.')
            for name in ('export', 'local_only'):
                p = os.path.join(outdir, name)
                if _is_link_or_junction(p):
                    raise FatalError('--output contiene un enlace o unión en %s/; use otra carpeta de salida.' % name)
                if os.path.isdir(fs_path(p)):
                    shutil.rmtree(fs_path(p))
            for name in ('export.zip', 'export.zip.sha256'):
                p = os.path.join(outdir, name)
                if os.path.isfile(fs_path(p)):
                    os.remove(fs_path(p))
    else:
        try:
            os.makedirs(fs_path(outdir))
        except OSError:
            raise FatalError('No se pudo crear el directorio --output (permisos o ruta inválida).')
    try:
        os.makedirs(fs_path(os.path.join(outdir, 'local_only')), exist_ok=True)
        os.makedirs(fs_path(os.path.join(outdir, 'export')), exist_ok=True)
    except OSError:
        raise FatalError('No se puede escribir en --output (permisos).')


# =============================================================================
# CORRIDA COMPLETA
# =============================================================================

class Options(object):
    """Opciones de una corrida (equivalentes a la línea de comandos)."""

    def __init__(self, inputs, output, zones=None, networks=None, pseudonymize=False, pseudo_key_file=None,
                 include_raw=False, overwrite=False, max_file_mb=500, quiet=False, logo=None, org_label='',
                 project_label='', diff=None, lifecycle=None, stale_days=7, bgp_drops=10, clock_skew=300,
                 inject_secret_for_test=False, run_time=None, external_handlers=None, manifest_extra=None):
        # 1.3.0: {extensión: manejador} (p. ej. {'.pdf': ManejadorACP}); sin manejadores, igual que la 1.2.5
        self.external_handlers = dict(external_handlers or {})
        self.manifest_extra = dict(manifest_extra or {})   # 1.3.0: claves que agrega el producto al manifiesto
        self.run_time = run_time  # solo pruebas: hora de corrida fija (determinismo)
        self.logo = logo
        self.org_label = org_label or ''
        self.project_label = project_label or ''
        self.diff = diff
        self.lifecycle = lifecycle
        self.stale_days = stale_days
        self.bgp_drops = bgp_drops
        self.clock_skew = clock_skew
        self.inject_secret_for_test = inject_secret_for_test  # solo pruebas (no hay opción de línea de comandos)
        self.inputs = list(inputs)
        self.output = output
        self.zones = zones
        self.networks = networks
        self.pseudonymize = pseudonymize
        self.pseudo_key_file = pseudo_key_file
        self.include_raw = include_raw
        self.overwrite = overwrite
        self.max_file_mb = max_file_mb
        self.quiet = quiet


def _load_pseudo_key(opts):
    if not opts.pseudonymize:
        return None
    if opts.pseudo_key_file:
        if not os.path.isfile(fs_path(opts.pseudo_key_file)):
            raise FatalError('No existe --pseudo-key-file.')
        with open(fs_path(opts.pseudo_key_file), 'r', encoding='utf-8') as fh:
            txt = fh.read().strip()
        if not re.match(r'^[0-9a-fA-F]{32,128}$', txt):
            raise FatalError('--pseudo-key-file debe contener la llave en hexadecimal (archivo pseudonym_key.txt).')
        return bytes(bytearray.fromhex(txt))
    return os.urandom(32)


def run_pipeline(opts):
    """Ejecuta la corrida completa y devuelve el objeto Run (con exit_code)."""
    run = Run(opts)
    if not opts.inputs:
        raise FatalError('Falta --input.')
    if not opts.output:
        raise FatalError('Falta --output.')
    if opts.logo and not os.path.isfile(fs_path(opts.logo)):
        raise FatalError('No existe --logo.')
    for name, val, minimum in (('--max-file-mb', opts.max_file_mb, 0), ('--stale-days', opts.stale_days, 0),
                               ('--bgp-drops', opts.bgp_drops, 0), ('--clock-skew', opts.clock_skew, 0)):
        if val is not None and (val < minimum or (name == '--max-file-mb' and val == 0)):
            raise FatalError('%s debe ser %s.' % (name, 'mayor que 0' if name == '--max-file-mb' else
                                                 'mayor o igual que 0'))
    zones = DomainResolver.load_zones(opts.zones)
    nets = DomainResolver.load_networks(opts.networks)
    run.resolver = DomainResolver(zones, nets)
    key = _load_pseudo_key(opts)
    run.pseudo_key = key   # 1.4.0: device_id de los equipos virtuales ACP sin IPv4 reales
    run.lifecycle = load_lifecycle(opts.lifecycle)
    run.prev_tables = _read_previous_tables(opts.diff) if opts.diff else None
    inputs = discover_inputs(opts.inputs, opts.output)
    prepare_output(opts.output, opts.overwrite)
    opts.output_prepared = True
    for name, path in inputs:
        info = FileInfo(name, path)
        run.files.append(info)
        run.process_file(info)
        run.log('Archivo %s: %s, %d equipo(s)' % (info.name, info.status, len(info.devices)))
    register_acp_policies(run)   # 1.4.0: D12, D13 y un equipo virtual por política ACP evaluada
    devices = [run.registry[k] for k in sorted(run.registry)]
    for dev in devices:
        finalize_device(run, dev)
    clock_offsets(run, devices)
    annotate_lifecycle(run, devices)
    flows = flow_rows(run)
    findings, finding_items, coverage = evaluate_checks(run, devices, flows)
    run.finding_items = finding_items
    topology = build_topology(run, devices)
    seg = build_segmentation(run, devices, flows)
    tables = build_tables(run, devices, flows, findings, coverage, topology, seg)
    run.tables = tables
    run.findings = findings
    run.finding_items = finding_items
    run.coverage = coverage
    run.devices = devices
    unparsed = sum(1 for c in tables['commands'] if c['status'] in ('unparsed', 'truncated', 'error_parser'))
    skipped = sum(1 for f in run.files if f.status != 'parsed')
    write_outputs(run, opts, key, devices, tables)
    if run.secret_scan.get('result') != 'ok':
        run.exit_code = 3
    elif skipped or unparsed or run.warnings:
        run.exit_code = 2
    else:
        run.exit_code = 0
    return run


def _output_desc(rel, tables, external=None):
    for e in external or []:
        if rel in e['outputs']:
            return '', 'Excel de %s: %s' % (e['info'].name, '; '.join('%s: %s' % kv for kv in
                                                                      e['handler'].describir(e['carga'])))
    name = rel.split('/')[-1].rsplit('.', 1)[0]
    if rel.startswith('tables/'):
        return len(tables.get(name, [])), TABLE_DESCRIPTIONS.get(name, '')
    if rel.startswith('reports/'):
        return '', 'reporte'
    if rel.startswith('devices/'):
        return '', 'documentación por equipo'
    if rel.startswith('configs_sanitized/'):
        return '', ('metadatos de la configuración redactada' if rel.endswith('.meta.json')
                    else 'configuración redactada (línea N = línea N de la fuente)')
    if rel.startswith('diagrams/'):
        return '', 'diagrama Graphviz'
    if rel.endswith('.xlsx'):
        return '', 'libro Excel con todas las tablas'
    if rel.endswith('.html'):
        return '', 'informe imprimible'
    if rel.endswith('.txt'):
        return '', 'lista de comandos de solo lectura que faltan'
    return '', 'salida cruda redactada'


def _secret_failure(run, ex, leaks, checker, overflow=False):
    """Fuga detectada: no hay paquete; se borra export/ y se informa archivo, línea, tipo y longitud.

    La bitácora se reescribe sin ninguna línea que contenga un valor registrado (S-07)."""
    shown = ['%s:%d (tipo %s, longitud %d)' % (f, ln, t, n) for f, ln, t, n, _v in leaks[:200]]
    if overflow:
        shown = ['más de %d candidatos a secreto en la fuente: la verificación no puede garantizarse'
                 % Run.SECRET_REGISTRY_CAP]
    run.secret_scan = {'result': 'fallo', 'hits': shown}
    run.secret_scan.update(checker.summary())
    shutil.rmtree(fs_path(ex.export_dir), ignore_errors=True)
    for name in ('export.zip', 'export.zip.sha256'):
        p = os.path.join(ex.outdir, name)
        if os.path.isfile(fs_path(p)):
            os.remove(fs_path(p))
    run.log('Verificación de secretos FALLÓ (%d coincidencia(s)); se borró export/ y no se generó el paquete.'
            % (len(leaks) if not overflow else 0))
    for h in shown:
        run.log('  valor secreto en ' + h if not overflow else '  ' + h)
    safe = []
    for line in run.logs:
        safe.append('[línea omitida: contenía un valor secreto]' if checker.contains_value(line) else line)
    ex.local('run.log', '\n'.join(['netcap_parser %s' % __version__] + safe) + '\n')


def write_outputs(run, opts, key, devices, tables):
    pseudo = Pseudonymizer(key) if key is not None else None
    build_scrubber(run)
    ex = Exporter(opts.output, pseudo, scrub=lambda t, xml: scrub_text(run, t, xml))
    write_external(run, ex, pseudo)   # 1.3.0: primero, para que los reportes citen sus archivos de salida
    for name, cols in TABLE_COLUMNS.items():
        ex.csv('tables/%s.csv' % name, cols, tables[name])
    ex.text('reports/resumen.md', report_resumen(run, tables, devices))
    ex.text('reports/hallazgos.md', report_hallazgos(tables))
    ex.text('reports/cobertura.md', report_cobertura(run, tables, devices))
    ex.text('reports/segmentacion.md', report_segmentacion(tables))
    ex.text('reports/flujos.md', report_flujos(tables))
    for rel, text in extra_reports(run, tables, devices):
        ex.text(rel, text)
    if tables['flows']:
        ex.text('diagrams/flows.dot', diagram_flows(tables))
    if tables['topology_edges']:
        ex.text('diagrams/topology.dot', diagram_topology(tables, devices))
    ospf_dot = diagram_ospf(run, tables)
    if ospf_dot:
        ex.text('diagrams/ospf_graph.dot', ospf_dot)
    missing = missing_commands_text(run, devices, tables)
    if missing:
        ex.text('comandos_faltantes.txt', missing)
    for dev in devices:
        ex.text('devices/%s.md' % safe_name(dev.device_id), report_device(run, dev, tables))
        metas = []
        for name, text, meta in config_sanitized_files(dev):
            ex.text('configs_sanitized/%s.txt' % name, text)
            run.line_maps['configs_sanitized/%s.txt' % name] = (meta['source_file'], None)
            metas.append(meta)
        if metas:
            run.config_metas.extend(dict(m, device_id=dev.device_id) for m in metas)
            ex.text('configs_sanitized/%s.meta.json' % safe_name(dev.device_id),
                    json.dumps({'device_id': dev.device_id, 'files': metas}, indent=2, ensure_ascii=False,
                               sort_keys=True) + '\n')
        if opts.include_raw:
            for file_name, start, end, cmd, lines, tech_why in dev.raw_blocks:
                body = ['# %s - %s, líneas %s-%s - comando: %s' % (dev.device_id, file_name, start, end, cmd)]
                rel = 'raw_sanitized/%s/%s_%s.txt' % (safe_name(dev.device_id), safe_name(file_name), start)
                why = tech_why or raw_block_secret_reason(cmd)   # 1.6.0 (D23): motivo fijo de la sección
                if why:
                    # S-08: el comando muestra secretos en formas que ninguna regla reconoce de forma segura
                    body.append('# <bloque omitido: %s>' % why)
                else:
                    body += [t for _, t in lines]   # candidatos ya redactados al cerrar el bloque
                    run.line_maps[rel] = (file_name, [None] + [ln for ln, _ in lines])
                ex.text(rel, '\n'.join(body) + '\n')
    if run.raw_candidates_redacted:
        run.log('Salida cruda: %d candidato(s) a secreto junto a una palabra clave redactados como '
                '<REDACTED:candidato> (solo en raw_sanitized/)' % run.raw_candidates_redacted)
    xlsx_rel = 'netcap_%s.xlsx' % run.started_file
    xdata = build_xlsx(run, tables, devices, pseudo, scrub=lambda t: scrub_text(run, t, True))
    for err in validate_xlsx(xdata, tables):
        run.warn('Validación del libro Excel: %s' % err)
    ex.binary(xlsx_rel, xdata)
    outputs_info = []
    for rel in sorted(ex.written):
        recs, desc = _output_desc(rel, tables, run.external)
        outputs_info.append({'path': rel, 'records': recs, 'desc': desc})
    for rel in ('reporte.html', '00_LEEME_REVISION.md', 'manifest.json'):
        outputs_info.append({'path': rel, 'records': '', 'desc': {
            'reporte.html': 'informe imprimible (carta)', '00_LEEME_REVISION.md': 'guía de revisión',
            'manifest.json': 'versión, SHA-256 y resultado del autochequeo'}[rel]})
    outputs_info.sort(key=lambda x: x['path'])
    run.secret_scan = {'result': 'pendiente'}
    # Bitácora local (solo conteos y nombres de archivo)
    ex.local('run.log', '\n'.join(['netcap_parser %s' % __version__] + run.logs) + '\n')
    if pseudo is not None:
        rows = ['ip,token'] + ['%s,%s' % (ip, tok) for ip, tok in sorted(pseudo.map.items(),
                                                                         key=lambda x: ipaddress.IPv4Address(x[0]))]
        ex.local('pseudonym_map.csv', '\r\n'.join(rows) + '\r\n', csv_bom=True)
        ex.local('pseudonym_key.txt', binascii_hex(key) + '\n')
    if getattr(opts, 'inject_secret_for_test', False) and run.secret_values:
        # Solo para la prueba negativa: se escribe a propósito un valor redactado en una salida.
        v = sorted(run.secret_values)[0]
        with open(fs_path(os.path.join(ex.export_dir, 'reports', 'resumen.md')), 'ab') as fh:
            fh.write(('\n' + v + '\n').encode('utf-8'))
    # Autochequeo por valor sobre todo lo escrito (export/ y local_only/)
    checker = SecretValueCheck(run, pseudo)
    if run.secret_overflow:
        _secret_failure(run, ex, [], checker, overflow=True)
        return
    hits = checker.scan(ex.export_dir)
    hits += [('local_only/' + h[0],) + tuple(h[1:]) for h in checker.scan(ex.local_dir)
             if not h[0].endswith('pseudonym_key.txt')]
    leaks = checker.leaks(hits)
    if leaks:
        _secret_failure(run, ex, leaks, checker)
        return
    if checker.weak_hits:
        where = ['%s:%d (tipo %s, longitud %d)' % (f, ln, t, n) for f, ln, t, n, _v in checker.weak_hits[:20]]
        msg = ('Verificación de secretos: %d valor(es) con forma de palabra común quedaron en una posición donde '
               'podrían ser un secreto; revise antes de enviar: %s' % (len(checker.weak_hits), '; '.join(where)))
        run.warn(msg)
        with open(fs_path(os.path.join(ex.local_dir, 'run.log')), 'ab') as fh:
            fh.write(('ADVERTENCIA: ' + msg + '\n').encode('utf-8'))
    run.secret_scan = {'result': 'ok'}
    run.secret_scan.update(checker.summary())
    leeme = leeme_revision(run, tables, outputs_info)
    ex.text('00_LEEME_REVISION.md', leeme)
    report_html = build_html_report(run, tables, devices, leeme)
    for err in validate_html(report_html):
        run.warn('Validación del informe HTML: %s' % err)
    ex.text('reporte.html', report_html)
    with open(fs_path(os.path.join(ex.local_dir, 'run.log')), 'ab') as fh:
        fh.write(('Verificación de secretos por valor: OK (%d valores, %d archivos)\n'
                  % (run.secret_scan['values_checked'], run.secret_scan['files_scanned'])).encode('utf-8'))
    manifest = build_manifest(run, opts, ex)
    ex.text('manifest.json', json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + '\n')
    late = checker.scan(ex.export_dir, only=set(['00_LEEME_REVISION.md', 'reporte.html', 'manifest.json']))
    leaks = checker.leaks(late)
    if leaks:
        _secret_failure(run, ex, leaks, checker)
        return
    run.zip_path = os.path.join(opts.output, 'export.zip')
    write_zip(ex.export_dir, run.zip_path)
    run.zip_sha256 = sha256_file(run.zip_path)
    with open(fs_path(run.zip_path + '.sha256'), 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('%s  export.zip\n' % run.zip_sha256)


def external_transform(run, pseudo):
    """Texto -> texto con la misma redacción de secretos conocidos y la misma seudonimización (misma instancia) que
    Netcap. Orden: primero la redacción y después el seudónimo (si el seudónimo va primero, un secreto que contiene
    una IPv4 deja de coincidir y queda visible el resto del valor)."""
    def transformar(text):
        text = scrub_text(run, text, False)
        if pseudo is not None and text:
            text = pseudo.apply(text)
        return text
    return transformar


def write_external(run, ex, pseudo):
    """1.3.0: salidas de los manejadores externos en export/<kind>/ (p. ej. export/acp/), antes del autochequeo."""
    transformar = external_transform(run, pseudo)
    for e in run.external:
        kind = safe_name(e['info'].kind or 'externo')
        for rel, data in e['handler'].escribir(e['carga'], transformar):
            rel = '%s/%s' % (kind, safe_name(rel))
            if rel in ex.written:
                run.warn('Salida %s repetida: se omitió la segunda.' % rel)
                continue
            ex.binary(rel, data)
            e['outputs'].append(rel)


def external_rows(run):
    """Filas para los reportes: [(encabezados, [valores])] por tipo de manejador, con el archivo de salida."""
    out = collections.OrderedDict()
    for e in run.external:
        pairs = [('Archivo', e['info'].name)] + list(e['handler'].describir(e['carga'])) + \
            [('Salida', ', '.join(e['outputs']))]
        if 'evaluacion' in e:   # 1.4.0: política evaluada, reemplazada (D12), CLI (D13) o ERROR
            pairs.append(('Evaluación', e['evaluacion']))
        out.setdefault(e['info'].kind, []).append(pairs)
    return out


def binascii_hex(b):
    return ''.join('%02x' % x for x in bytearray(b))


WINDOWS_RESERVED_NAMES = frozenset(['con', 'prn', 'aux', 'nul'] + ['com%d' % i for i in range(1, 10)] +
                                   ['lpt%d' % i for i in range(1, 10)])


def safe_name(s):
    """Nombre de archivo seguro; los nombres reservados de Windows (CON, NUL, COM1...) llevan '_' delante."""
    out = re.sub(r'[^A-Za-z0-9._-]+', '_', s)
    if out.split('.')[0].lower() in WINDOWS_RESERVED_NAMES:
        out = '_' + out
    return out


def build_manifest(run, opts, ex):
    outputs = []
    for rel in sorted(ex.written):
        if rel == 'manifest.json':
            continue
        p = os.path.join(ex.export_dir, *rel.split('/'))
        outputs.append({'path': rel, 'sha256': sha256_file(p), 'size_bytes': os.path.getsize(fs_path(p))})
    try:
        script_sha = sha256_file(os.path.abspath(__file__))
    except (OSError, NameError):
        script_sha = ''
    manifest = {
        'tool': 'netcap_parser', 'version': __version__, 'script_sha256': script_sha,
        'arguments': {'input': [os.path.basename(os.path.normpath(p)) for p in opts.inputs],
                      'zones': os.path.basename(opts.zones) if opts.zones else '',
                      'networks': os.path.basename(opts.networks) if opts.networks else '',
                      'pseudonymize': bool(opts.pseudonymize),
                      'pseudo_key_file': bool(opts.pseudo_key_file), 'include_raw': bool(opts.include_raw),
                      'overwrite': bool(opts.overwrite), 'max_file_mb': opts.max_file_mb},
        'run_utc': run.started_iso,
        'inputs': [{'file': f.name, 'sha256': f.sha256, 'size_bytes': f.size, 'status': f.status} for f in run.files],
        'outputs': outputs,
        'counts': dict((name, len(rows)) for name, rows in run.tables.items()),
        'findings_by_severity': dict(collections.Counter(f['severity'] for f in run.findings)),
        'secret_scan': run.secret_scan,
        'configs_sanitized': getattr(run, 'config_metas', []),
        'ip_addresses': 'seudonimizadas' if opts.pseudonymize else 'reales',
    }
    manifest.update(getattr(opts, 'manifest_extra', None) or {})
    return manifest


# =============================================================================
# LÍNEA DE COMANDOS
# =============================================================================

class _ArgParser(argparse.ArgumentParser):
    def error(self, message):
        raise FatalError('Argumentos inválidos: %s' % message)


def build_arg_parser():
    p = _ArgParser(prog='netcap_parser.py', description='Procesa salidas de equipos de red y seguridad y produce un '
                   'paquete export/ redactado para revisión.')
    p.add_argument('--input', nargs='+', metavar='RUTA', help='archivos o directorios de entrada')
    p.add_argument('--output', metavar='DIR', help='directorio de salida')
    p.add_argument('--zones', metavar='CSV', help='mapa device,interface_or_zone,domain')
    p.add_argument('--networks', metavar='CSV', help='mapa cidr,domain')
    p.add_argument('--pseudonymize', action='store_true', help='seudonimiza las IPv4 en export/')
    p.add_argument('--pseudo-key-file', metavar='ARCHIVO', help='reutiliza la llave de una corrida previa')
    p.add_argument('--include-raw', action='store_true',
                   help='compatibilidad: la salida cruda redactada ya se incluye por defecto')
    p.add_argument('--no-raw', action='store_true',
                   help='no copia la salida cruda redactada (raw_sanitized/): se pierde lo que las tablas no guardan')
    p.add_argument('--overwrite', action='store_true', help='permite un --output existente y no vacío')
    p.add_argument('--max-file-mb', type=float, default=500, metavar='MB', help='tamaño máximo de archivo de texto')
    p.add_argument('--logo', metavar='PNG', help='logo PNG que se incrusta en reporte.html')
    p.add_argument('--org-label', metavar='TEXTO', default='', help='organización/cliente para portada y pie')
    p.add_argument('--project-label', metavar='TEXTO', default='', help='nombre del proyecto para la portada')
    p.add_argument('--diff', metavar='EXPORT_ANTERIOR', help='carpeta export/ (o export.zip) de una corrida previa')
    p.add_argument('--lifecycle', metavar='CSV', help='ciclo de vida: modelo o versión -> fechas (lo provee el usuario)')
    p.add_argument('--stale-days', type=int, default=7, metavar='DÍAS', help='ST-05: handshake WireGuard antiguo')
    p.add_argument('--bgp-drops', type=int, default=10, metavar='N', help='ST-07: umbral de conexiones BGP caídas')
    p.add_argument('--clock-skew', type=int, default=300, metavar='SEG', help='desfase de reloj máximo (segundos)')
    p.add_argument('--selftest', action='store_true', help='corre las pruebas contra samples/')
    p.add_argument('--samples', metavar='DIR', help='directorio samples/ para --selftest')
    p.add_argument('--version', action='store_true', help='muestra la versión')
    return p


def options_from_args(args, **extra):
    """Options a partir de los argumentos ya interpretados por build_arg_parser() (1.3.0: también la usa el
    orquestador de ConfigParser; extra = external_handlers, manifest_extra...)."""
    if args.include_raw and args.no_raw:
        raise FatalError('--include-raw y --no-raw no se pueden usar juntas.')
    return Options(args.input or [], args.output, args.zones, args.networks, args.pseudonymize,
                   args.pseudo_key_file, not args.no_raw, args.overwrite, args.max_file_mb, logo=args.logo,
                   org_label=args.org_label, project_label=args.project_label, diff=args.diff,
                   lifecycle=args.lifecycle, stale_days=args.stale_days, bgp_drops=args.bgp_drops,
                   clock_skew=args.clock_skew, **extra)


def main(argv=None):
    """Punto de entrada. Devuelve 0 (todo procesado), 2 (advertencias) o 1 (error fatal)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors='replace')
        except (AttributeError, ValueError):
            pass
    try:
        args = build_arg_parser().parse_args(argv)
        if args.version:
            print('netcap_parser %s' % __version__)
            return 0
        if args.selftest:
            if not args.samples:
                raise FatalError('--selftest requiere --samples DIR_SAMPLES.')
            return run_selftest(args.samples)
        opts = options_from_args(args)
    except FatalError as exc:
        print('ERROR: %s' % exc, file=sys.stderr)
        return 1
    except Exception as exc:   # nunca una traza: puede citar contenido de la entrada
        return _internal_error(exc, locals().get('opts'))
    run, code = run_guarded(opts)
    if run is not None:
        print_console_summary(run)
    return code


def run_guarded(opts):
    """Corre run_pipeline sin trazas en consola. Devuelve (run, código); run es None si falló o se interrumpió.

    1.3.0: una interrupción (Ctrl+C) o cualquier BaseException que no sea SystemExit también ejecuta la limpieza
    de emergencia: no queda nada sin verificar en export/ ni en export.zip."""
    try:
        run = run_pipeline(opts)
    except FatalError as exc:
        print('ERROR: %s' % exc, file=sys.stderr)
        return None, 1
    except Exception as exc:   # nunca una traza: puede citar contenido de la entrada
        return None, _internal_error(exc, opts)
    except BaseException as exc:
        if isinstance(exc, SystemExit):
            _emergency_cleanup(opts)
            raise
        cleaned = _emergency_cleanup(opts)
        print('Interrumpido (%s). %s' % (type(exc).__name__, 'Se borró export/ y no se generó el paquete.'
                                         if cleaned else 'No se generó el paquete.'), file=sys.stderr)
        return None, 1
    return run, run.exit_code


def _internal_error(exc, opts):
    """Error inesperado: tipo y lugar (nunca el mensaje, que puede citar la entrada), limpieza y código 1."""
    where = ''
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    if tb is not None:
        where = ' en %s (línea %d del script)' % (tb.tb_frame.f_code.co_name, tb.tb_lineno)
    cleaned = _emergency_cleanup(opts)
    print('ERROR interno: %s%s. %s' % (type(exc).__name__, where,
                                       'Se borró export/ y no se generó el paquete.' if cleaned else
                                       'No se generó el paquete.'), file=sys.stderr)
    return 1


def _emergency_cleanup(opts):
    """Tras un error inesperado: nada sin verificar queda en export/ ni en export.zip."""
    if opts is None or not getattr(opts, 'output_prepared', False):
        return False
    out = opts.output
    shutil.rmtree(fs_path(os.path.join(out, 'export')), ignore_errors=True)
    for name in ('export.zip', 'export.zip.sha256'):
        p = os.path.join(out, name)
        try:
            if os.path.isfile(fs_path(p)):
                os.remove(fs_path(p))
        except OSError:
            pass
    return True


def wrap_words(text, width):
    """Parte un texto en líneas de hasta width caracteres por palabras (una palabra más larga va sola)."""
    lines, cur = [], ''
    for w in text.split():
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + ' ' + w) if cur else w
    if cur:
        lines.append(cur)
    return lines


def console_file_reason(info):
    """1.6.0 (D25): motivo de un archivo no procesado para la consola. Los mensajes de los archivos no procesados son
    textos fijos del programa (con nombres de archivo y conteos). La única nota que cita la entrada (comandos con eco
    incompleto reconstruidos) marca info.message_cites_input; con esa marca la consola muestra el motivo fijo del
    estado (regla S-07: la consola nunca muestra contenido de la entrada)."""
    msg = ' '.join((info.message or '').split())
    if not msg or getattr(info, 'message_cites_input', False):
        return FILE_STATUS_REASONS.get(info.status, FILE_STATUS_REASON_DEFAULT)
    return msg


def print_console_summary(run):
    """Consola: solo conteos y nombres de archivo, nunca contenido."""
    t = run.tables
    cmds = collections.Counter(c['status'] for c in t['commands'])
    sev = collections.Counter(f['severity'] for f in t['findings'])
    print('netcap_parser %s' % __version__)
    print('Archivos de entrada: %d (procesados %d, omitidos o con error %d)'
          % (len(run.files), sum(1 for f in run.files if f.status == 'parsed'),
             sum(1 for f in run.files if f.status != 'parsed')))
    skipped = [f for f in run.files if f.status != 'parsed']
    for f in skipped:
        print('  - %s: %s' % (f.name, f.status))
        for line in wrap_words(console_file_reason(f), 104):   # 1.6.0 (D25): el motivo, en texto fijo
            print('      ' + line)
    if skipped and run.secret_scan.get('result') == 'ok':
        print('Detalle por archivo: export/tables/files.csv')
    print('Equipos: %d' % len(t['devices']))
    print('Comandos: %s' % ', '.join('%s=%d' % (k, cmds[k]) for k in sorted(cmds)))
    kl = collections.Counter(r['clasificacion'] for r in t['redactions'])
    print('Redacciones: %d secretos (%d bloques de certificado conservados; %d referencias a archivo y %d '
          'valores fijos '
          'no redactados)' % (kl.get(CLASS_SECRET, 0), kl.get(CLASS_PUBLIC_BLOCK, 0), kl.get(CLASS_FILE_REF, 0),
                              kl.get(CLASS_FIXED, 0)))
    print('Hallazgos: %d (%s)' % (len(t['findings']), ', '.join('%s=%d' % (s, sev.get(s, 0)) for s in SEVERITIES)))
    print(inventario_linea(t))
    handlers = []
    for x in run.external:
        if x['handler'] not in handlers:
            handlers.append(x['handler'])
    for h in handlers:   # 1.3.0: una línea por manejador externo (solo conteos)
        if hasattr(h, 'linea_consola'):
            print(h.linea_consola([x['carga'] for x in run.external if x['handler'] is h]))
    if run.acp_status:   # 1.4.0: solo conteos
        st = [x[2] for x in run.acp_status]
        print('Políticas ACP evaluadas: %d (reemplazadas por una versión más reciente %d, evaluadas desde la CLI %d, '
              'con validación ERROR %d)' % (sum(1 for x in st if x.startswith('evaluada')),
                                            sum(1 for x in st if x.startswith('reemplazada')),
                                            sum(1 for x in st if 'CLI' in x), sum(1 for x in st if 'ERROR' in x)))
    if run.secret_scan.get('result') != 'ok':
        print('Verificación de secretos: FALLÓ; se borró export/ y no hay paquete (código 3). '
              'Valores secretos encontrados en:')
        for h in run.secret_scan.get('hits', []):
            print('  - %s' % h)
        return
    ss = run.secret_scan
    print('Verificación de secretos por valor: OK (%d valores en %d archivos; %d ambiguos)'
          % (ss.get('values_checked', 0), ss.get('files_scanned', 0), ss.get('values_ambiguous', 0)))
    print('Paquete: %s' % os.path.abspath(run.zip_path))
    print('SHA-256: %s' % run.zip_sha256)
    print('Revise export/00_LEEME_REVISION.md antes de enviar')


# =============================================================================
# SELFTEST: aserciones contra samples/expected/expected_results.json
# (test_netcap_parser.py reutiliza exactamente estas aserciones)
# =============================================================================

def _expand_zip(prefix, data, out):
    """Agrega a out el contenido de un zip (y de los .xlsx que contenga) como texto."""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for n in zf.namelist():
            raw = zf.read(n)
            if n.lower().endswith('.xlsx') and raw[:4] == b'PK\x03\x04':
                _expand_zip(prefix + '!' + n, raw, out)
                out[prefix + '!name:' + n] = n
                continue
            out[prefix + '!' + n] = raw.decode('utf-8', 'replace')
            out[prefix + '!name:' + n] = n


def _read_all_outputs(root):
    """Devuelve {ruta_relativa: texto} de todo lo escrito en root, incluido el contenido de los .zip y .xlsx."""
    out = {}
    for base, _dirs, files in os.walk(fs_path(root)):
        for f in files:
            full = os.path.join(base, f)
            rel = os.path.relpath(full, fs_path(root)).replace(os.sep, '/')
            with open(fs_path(full), 'rb') as fh:
                data = fh.read()
            if f.lower().endswith(('.zip', '.xlsx')) and data[:4] == b'PK\x03\x04':
                _expand_zip(rel, data, out)
            else:
                out[rel] = data.decode('utf-8', 'replace')
    return out


SELFTEST_RUN_TIME = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)


def _decoded_input_lines(path):
    """Líneas decodificadas de una entrada de texto (para las aserciones de señuelos)."""
    info = FileInfo(os.path.basename(path), path)
    if not sniff_text_file(info):
        return []
    return [t for _n, t, _e in iter_file_lines(info)]


def _rows(t, name, device=None, key='device_id'):
    return [r for r in t[name] if device is None or r.get(key) == device]


def _route_stats(rows):
    prefixes = set((r['table'], r['prefix'], str(r['prefix_len'])) for r in rows)
    by_proto = collections.Counter()
    seen = set()
    for r in rows:
        k = (r['table'], r['prefix'], str(r['prefix_len']))
        if k in seen:
            continue
        seen.add(k)
        by_proto[route_code_norm(r['code'])] += 1
    return len(prefixes), len(rows), dict(by_proto)


def _assert_device(check, run, t, did, exp):
    """Aserciones de un equipo de expected_results.json."""
    dev = run.registry.get(did)
    drow = [r for r in t['devices'] if r['device_id'] == did]
    check('devices.%s.exists' % did, dev is not None and drow, '')
    if dev is None or not drow:
        return
    drow = drow[0]
    ifs = _rows(t, 'interfaces', did)
    units = _rows(t, 'units', did)
    nbrs = _rows(t, 'neighbors', did)
    # v1.2.0: las rutas estáticas de la configuración (fuente=config) no son parte de la tabla en ejecución.
    routes = [r for r in _rows(t, 'routes', did) if r.get('fuente') != 'config']
    cmds = _rows(t, 'commands', did)

    def iface_lookup(name):
        for r in ifs:
            if r['nameif_or_zone'] == name or r['interface'] == name:
                return r
        return None

    for k, v in exp.items():
        p = 'devices.%s.%s' % (did, k)
        if k in ('platform', 'model', 'sw_version', 'lina_version', 'last_config_change', 'last_reload_reason',
                 'management_ip'):
            check(p, drow[k] == v, 'obtenido=%r esperado=%r' % (drow[k], v))
        elif k == 'units':
            for u in v:
                ok = any(x['serial'] == u['serial'] and x['ha_role'] == u['ha_role'] and x['ha_state'] == u['ha_state']
                         for x in units)
                check('%s.%s' % (p, u['serial']), ok, 'unidad %r' % u)
        elif k == 'stack_units':
            for u in v:
                ok = any(x['unit'] == 'switch %d' % u['switch'] and x['serial'] == u['serial'] for x in units)
                check('%s.switch%d' % (p, u['switch']), ok, '')
        elif k == 'serial':
            check(p, v in drow['serials'].split(';'), 'series=%r' % drow['serials'])
        elif k == 'serials_that_must_not_be_reported_as_system_serial':
            check(p, not any(s in drow['serials'].split(';') for s in v), 'series=%r' % drow['serials'])
        elif k == 'manager':
            check(p, all('%s=%s' % (kk, vv) in drow['manager'] for kk, vv in v.items()), drow['manager'])
        elif k == 'interfaces_with_ipv4':
            n = sum(1 for r in ifs if r['ipv4'])
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'interfaces_ipv4':
            for name, val in v.items():
                r = iface_lookup(name)
                got = '%s/%s' % (r['ipv4'], r['prefix_len']) if r else None
                check('%s.%s' % (p, name), got == val, 'obtenido=%r' % got)
        elif k == 'standby_ips':
            for name, val in v.items():
                r = iface_lookup(name)
                check('%s.%s' % (p, name), r is not None and r['standby_ip'] == val, '')
        elif k == 'interfaces':
            check(p, len(ifs) == v, 'obtenido=%d' % len(ifs))
        elif k == 'lo_addresses':
            r = iface_lookup('lo')
            got = (['%s/%s' % (r['ipv4'], r['prefix_len'])] + [x for x in _cell(r['secondary_ips']).split(';') if x]) if r else []
            check(p, got == v, 'obtenido=%r' % got)
        elif k == 'routes':
            if isinstance(v, int):
                check(p, len(routes) == v, 'obtenido=%d' % len(routes))
            elif 'entries' in v:
                check(p + '.entries', len(routes) == v['entries'], 'obtenido=%d' % len(routes))
                sel = sum(1 for r in routes if r['selected'] in (True, 'si'))
                check(p + '.selected', sel == v['selected'], 'obtenido=%d' % sel)
            elif 'prefixes' in v:
                np_, nh, bp = _route_stats(routes)
                check(p + '.prefixes', np_ == v['prefixes'], 'obtenido=%d' % np_)
                if 'next_hop_entries' in v:
                    check(p + '.next_hop_entries', nh == v['next_hop_entries'], 'obtenido=%d' % nh)
                if 'by_protocol' in v:
                    check(p + '.by_protocol', bp == v['by_protocol'], 'obtenido=%r' % bp)
            else:
                for table, tv in v.items():
                    rr = [r for r in routes if r['table'] == table]
                    np_, nh, bp = _route_stats(rr)
                    check('%s.%s.prefixes' % (p, table), np_ == tv['prefixes'], 'obtenido=%d' % np_)
                    if 'next_hop_entries' in tv:
                        check('%s.%s.next_hop_entries' % (p, table), nh == tv['next_hop_entries'], 'obtenido=%d' % nh)
                    if 'by_protocol' in tv:
                        check('%s.%s.by_protocol' % (p, table), bp == tv['by_protocol'], 'obtenido=%r' % bp)
        elif k == 'routes_parsed':
            check(p, len(routes) == v, 'obtenido=%d' % len(routes))
        elif k == 'ospf_router_id':
            rids = [e['value'] for e in dev.cfg.get('ospf_router_id', [])]
            check(p, v in rids, 'obtenido=%r' % rids)
        elif k == 'ospf_neighbors':
            on = [r for r in nbrs if r['protocol'] == 'ospf']
            if isinstance(v, int):
                check(p, len(on) == v, 'obtenido=%d' % len(on))
            else:
                check(p + '.count', len(on) == len(v), 'obtenido=%d' % len(on))
                for e in v:
                    nid = e.get('neighbor_id') or e.get('router_id')
                    ok = any(r['neighbor_id'] == nid and r['state'] == e['state'] and
                             ('interface' not in e or r['local_interface'] == e['interface']) for r in on)
                    check('%s.%s' % (p, nid), ok, '')
        elif k == 'bgp':
            bn = [r for r in nbrs if r['protocol'] == 'bgp']
            if 'local_as' in v:
                check(p + '.local_as', str(dev.facts.get('bgp_local_as')) == str(v['local_as']), '')
            if 'router_id' in v:
                check(p + '.router_id', dev.facts.get('bgp_router_id') == v['router_id'], '')
            if 'neighbors_total' in v:
                check(p + '.neighbors_total', len(bn) == v['neighbors_total'], 'obtenido=%d' % len(bn))
            if 'neighbors_established' in v:
                ne = sum(1 for r in bn if r['established'] in (True, 'si'))
                check(p + '.neighbors_established', ne == v['neighbors_established'], 'obtenido=%d' % ne)
            for e in v.get('neighbors', []):
                ok = any(r['neighbor_ip'] == e['ip'] and str(r['remote_as']) == str(e['remote_as']) and
                         r['state'] == e['state'] and
                         (r['prefixes_received'] if r['prefixes_received'] != '' else None) == e['prefixes_received']
                         for r in bn)
                check('%s.%s' % (p, e['ip']), ok, '')
        elif k == 'acl':
            rows = [r for r in _rows(t, 'acl_entries', did) if r['acl'] == v['name']]
            meta = dev.acl_meta.get(v['name'], {})
            if 'declared_elements' in v:
                check(p + '.declared_elements', meta.get('declared') == v['declared_elements'], '')
            if 'effective_aces' in v:
                n = sum(1 for r in rows if r['row_type'] == 'ace')
                check(p + '.effective_aces', n == v['effective_aces'], 'obtenido=%d' % n)
            if 'object_group_parent_rows' in v:
                n = sum(1 for r in rows if r['row_type'] == 'object_group_parent')
                check(p + '.object_group_parent_rows', n == v['object_group_parent_rows'], 'obtenido=%d' % n)
            if 'remarks' in v:
                n = sum(1 for r in rows if r['row_type'] == 'remark')
                check(p + '.remarks', n == v['remarks'], 'obtenido=%d' % n)
            if 'applied' in v:
                check(p + '.applied', v['applied'] in meta.get('applied', []), '')
            if 'hitcnt' in v:
                hc = [r['hitcnt'] for r in rows if r['row_type'] == 'ace']
                check(p + '.hitcnt', hc and all(h == v['hitcnt'] for h in hc), '')
        elif k == 'policy_rules':
            pr = _rows(t, 'policy_rules', did)
            if 'total_rows' in v:
                check(p + '.total_rows', len(pr) == v['total_rows'], 'obtenido=%d' % len(pr))
            if 'by_category' in v:
                bc = dict(collections.Counter(r['category'] for r in pr))
                check(p + '.by_category', bc == v['by_category'], 'obtenido=%r' % bc)
            if 'default_action' in v:
                check(p + '.default_action', (dev.acc or {}).get('default_action') == v['default_action'], '')
            for rid, rv in v.get('rules', {}).items():
                rr = [r for r in pr if r['rule_id'] == rid]
                if not rr:
                    check('%s.%s' % (p, rid), False, 'regla no encontrada')
                    continue
                r = rr[0]
                for kk, vv in rv.items():
                    if kk == 'name':
                        ok = r['rule_name'] == vv
                    elif kk in ('action', 'category'):
                        ok = r[kk] == vv
                    elif kk in ('hits_acl', 'hits_policy'):
                        ok = r[kk] == vv
                    elif kk == 'ips_policy':
                        ok = (r['ips_policy'] or None) == vv
                    elif kk == 'logging_end':
                        ok = r['log_end'].lower().startswith('enabled') == vv
                    elif kk == 'logging_any':
                        ok = any(r[x].lower().startswith('enabled') for x in ('log_dc', 'log_begin', 'log_end')) == vv
                    else:
                        ok = False
                    check('%s.%s.%s' % (p, rid, kk), ok, 'obtenido=%r' % r.get(kk, r.get('rule_name')))
        elif k == 'nat_rules':
            nr = _rows(t, 'nat_rules', did)
            if isinstance(v, int):
                check(p, len(nr) == v, 'obtenido=%d' % len(nr))
            else:
                kinds = collections.Counter(n.get('pf_kind', n['type']) for n in dev.nat)
                for kk, vv in v.items():
                    check('%s.%s' % (p, kk), kinds.get(kk, 0) == vv, 'obtenido=%d' % kinds.get(kk, 0))
        elif k == 'nat':
            nr = _rows(t, 'nat_rules', did)
            for e in v:
                rr = [r for r in nr if r['section'] == e['section'] and r['line'] == e['line']]
                ok = bool(rr) and all(rr[0][kk] == vv for kk, vv in e.items())
                check('%s.%s_%s' % (p, e['section'], e['line']), ok, 'obtenido=%r' % (rr[0] if rr else None))
        elif k == 'conn_count':
            cc = dev.facts.get('conn_count', {})
            check(p, cc.get('in_use') == v['in_use'] and cc.get('most_used') == v['most_used'], '')
        elif k == 'commands_with_error':
            n = sum(1 for c in cmds if c['status'] in ('error', 'error_en_fuente'))
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'management_only_interfaces':
            got = sorted(r['nameif_or_zone'] or r['interface'] for r in ifs if r['management_only'] is True)
            check(p, got == sorted(v), 'obtenido=%r' % got)
        elif k in ('pager_artifacts_in_outputs', 'ansi_sequences_in_outputs'):
            pass  # se evalúan sobre todo export/ más abajo
        elif k == 'inventory_components':
            n = len(_rows(t, 'inventory_components', did))
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'vrfs':
            got = sorted(r['vrf'] for r in _rows(t, 'vrfs', did))
            check(p, got == sorted(v), 'obtenido=%r' % got)
        elif k in ('interfaces_ip_brief', 'interfaces_status_rows'):
            want = 'parse_ip_int_brief' if k == 'interfaces_ip_brief' else 'parse_ios_int_status'
            n = sum(int(c['records'] or 0) for c in cmds if c['parser'] == want)
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'err_disabled':
            got = sorted(iface_key(r['interface']) for r in ifs if r['oper_status'] == 'err-disabled')
            check(p, got == sorted(iface_key(x) for x in v), 'obtenido=%r' % got)
        elif k == 'cdp_neighbors':
            cn = [r for r in nbrs if r['protocol'] == 'cdp']
            for e in v:
                ok = any(r['remote_name'] == e['device'] and
                         iface_key(r['local_interface']) == iface_key(e['local_if']) and
                         r['remote_interface'] == e['remote_if'] and r['neighbor_ip'] == e['ip'] and
                         r['remote_platform'] == e['platform'] for r in cn)
                check('%s.%s' % (p, e['device']), ok, '')
        elif k == 'lldp_neighbors':
            ln_ = [r for r in nbrs if r['protocol'] == 'lldp']
            if isinstance(v, int):
                check(p, len(ln_) == v, 'obtenido=%d' % len(ln_))
            else:
                for e in v:
                    ok = any(r['remote_name'] == e['system_name'] and
                             iface_key(r['local_interface']) == iface_key(e['local_if']) and
                             r['remote_interface'] == e['port_id'] and r['neighbor_ip'] == e['ip'] for r in ln_)
                    check('%s.%s' % (p, e['system_name']), ok, '')
        elif k in ('ip_addresses', 'ip_addresses_disabled'):
            addrs = dev.cfg.get('ros_addresses', [])
            n = len(addrs) if k == 'ip_addresses' else sum(1 for a in addrs if a['disabled'])
            check(p, n == v, 'obtenido=%d' % n)
        elif k == 'carp_vips':
            for e in v:
                r = iface_lookup(e['interface'])
                ok = r is not None and ('%s vhid %s' % (e['ip'], e['vhid'])) in _cell(r['vip']).split(';')
                check('%s.%s' % (p, e['ip']), ok, '')
        elif k == 'filter_rules':
            pr = _rows(t, 'policy_rules', did)
            check(p + '.total', len(pr) == v['total'], 'obtenido=%d' % len(pr))
            nu = sum(1 for r in pr if r['category'] == 'user')
            check(p + '.user', nu == v['user'], 'obtenido=%d' % nu)
        elif k == 'truncated_commands':
            got = [c['command'] for c in cmds if c['status'] == 'truncated']
            check(p, sorted(got) == sorted(v), 'obtenido=%r' % got)
        elif k == 'timestamps_prefix_removed':
            files = [f for f in run.files if did in f.devices]
            check(p, any(f.timestamps_removed > 0 for f in files) == v, '')
        elif k == 'failover':
            check(p, drow['ha_mode'].endswith(v), 'obtenido=%r' % drow['ha_mode'])
        elif k == 'source':
            check(p, v in drow['source_files'].split(';'), '')
        else:
            check(p, False, 'clave esperada sin aserción implementada')


def _xlsx_sheets(outputs):
    """{nombre de hoja: XML} del .xlsx de export/ (para las aserciones de C-23..C-25)."""
    pref = [k.split('!')[0] for k in outputs if k.startswith('export/netcap_') and k.endswith('!xl/workbook.xml')]
    if not pref:
        return [], {}
    wb = outputs[pref[0] + '!xl/workbook.xml']
    names = [html.unescape(n) for n in re.findall(r'<sheet name="([^"]*)"', wb)]
    return names, dict((n, outputs.get('%s!xl/worksheets/sheet%d.xml' % (pref[0], i + 1), ''))
                       for i, n in enumerate(names))


def _xlsx_row1(xml):
    m = re.search(r'<row r="1"[^>]*>(.*?)</row>', xml, re.S)
    return [html.unescape(x) for x in re.findall(r'<t[^>]*>([^<]*)</t>', m.group(1))] if m else []


def _assert_v122(check, run, t, outputs, v):
    """Aserciones de la 1.2.2: capturas con basura (sección v122 de expected_results.json)."""
    names, sheets = _xlsx_sheets(outputs)
    if 'version' in v:
        for name in ('export/manifest.json', 'export/00_LEEME_REVISION.md', 'export/reporte.html'):
            check('v122.version.%s' % name.split('/')[-1], v['version'] in outputs.get(name, ''), '')
        check('v122.version.xlsx', v['version'] in sheets.get('Portada', ''), '')
    items = t['finding_items']
    for fp in v.get('findings_present', ()):
        rows = [f for f in items if f['device_id'] == fp['device'] and f['check'] == fp['check'] and
                f['object'] == fp['object']]
        ok = len(rows) == 1 and rows[0]['severity'] == fp.get('severity', rows[0]['severity'])
        check('v122.%s.present.%s.%s.%s' % (fp['id'], fp['device'], fp['check'], fp['object']), ok,
              'obtenido=%d' % len(rows))
    for fa in v.get('findings_absent', ()):
        rows = [f for f in items if f['device_id'] == fa['device'] and f['check'] == fa['check']]
        check('v122.%s.absent.%s.%s' % (fa['id'], fa['device'], fa['check']), not rows, 'disparados=%d' % len(rows))
    for tr in v.get('table_rows', ()):
        rows = [r for r in t[tr['table']] if all(str(r.get(k, '')) == val for k, val in tr['match'].items())]
        ok = len(rows) == 1 and all(str(rows[0].get(k, '')) == val for k, val in tr['expect'].items())
        check('v122.%s.%s.%s' % (tr['id'], tr['table'], ','.join(tr['match'].values())), ok,
              'obtenido=%r' % [dict((k, r.get(k)) for k in tr['expect']) for r in rows])
    for tn in v.get('table_rows_absent', ()):
        rows = [r for r in t[tn['table']] if all(str(r.get(k, '')) == val for k, val in tn['match'].items())]
        check('v122.%s.sin_filas.%s.%s' % (tn['id'], tn['table'], ','.join(tn['match'].values())), not rows,
              'filas=%d' % len(rows))
    for fname, parts in v.get('files_message_contains', {}).items():
        msg = ''.join(r['message'] for r in t['files'] if r['file'] == fname)
        check('v122.files_message.%s' % fname, all(x in msg for x in parts), 'obtenido=%r' % msg[:120])
    for x in v.get('outputs_must_not_contain', ()):
        n = sum(1 for k, val in outputs.items() if x in val)
        check('v122.salidas_sin.%s' % x, n == 0, 'archivos=%d' % n)
    for s_ in v.get('no_status', ()):
        n = sum(1 for c in t['commands'] if c['status'] == s_ and c['device_id'] in v['devices'])
        check('v122.sin_estado.%s' % s_, n == 0, 'comandos=%d' % n)


def _assert_v123(check, run, t, outputs, v):
    """Aserciones de la 1.2.3 (sección v123 de expected_results.json). Reutiliza el evaluador de la v122."""
    sub = []
    _assert_v122(lambda n, c, d='': sub.append((n.replace('v122.', 'v123.', 1), c, d)), run, t, outputs, v)
    for name, ok, detail in sub:
        check(name, ok, detail)
    for tc in v.get('table_counts', ()):
        n = sum(1 for r in t[tc['table']] if all(str(r.get(k, '')) == val for k, val in tc['match'].items()))
        check('v123.%s.cuenta.%s.%s' % (tc['id'], tc['table'], ','.join(tc['match'].values())), n == tc['count'],
              'obtenido=%d' % n)
    for rl in v.get('redaction_lines', ()):
        ok = any(r['file'] == rl['file'] and int(r['line']) == rl['line'] and r['type'] == rl['type']
                 for r in t['redactions'])
        check('v123.%s.redaccion.%s.%d' % (rl['id'], rl['file'], rl['line']), ok, '')
    for cm in v.get('configs_sanitized_meta', ()):
        meta = outputs.get('export/configs_sanitized/%s.meta.json' % cm['device'], '')
        files = json.loads(meta).get('files', []) if meta else []
        rows = [f for f in files if f.get('source_file') == cm['source_file']]
        ok = len(rows) == 1
        if ok and 'evaluada' in cm:
            ok = all(b.get('evaluada') == cm['evaluada'] for b in rows[0]['blocks'])
        if ok and 'contains' in cm:
            ok = cm['contains'] in outputs.get('export/' + rows[0]['sanitized_file'], '')
        check('v123.configs_sanitized.%s.%s' % (cm['device'], cm['source_file']), ok, '')


def _assert_v124(check, run, t, outputs, v):
    """Aserciones de la 1.2.4 (sección v124 de expected_results.json). Reutiliza el evaluador de la v123."""
    sub = []
    _assert_v123(lambda n, c, d='': sub.append((n.replace('v123.', 'v124.', 1), c, d)), run, t, outputs, v)
    for name, ok, detail in sub:
        check(name, ok, detail)


def _assert_v125(check, run, t, outputs, v):
    """Aserciones de la 1.2.5 (sección v125): sin pérdida de información. Reutiliza el evaluador de la v124."""
    sub = []
    _assert_v123(lambda n, c, d='': sub.append((n.replace('v123.', 'v125.', 1), c, d)), run, t, outputs, v)
    for name, ok, detail in sub:
        check(name, ok, detail)
    for tr in v.get('table_rows_contains', ()):
        rows = [r for r in t[tr['table']] if all(str(r.get(k, '')) == val for k, val in tr['match'].items())]
        ok = len(rows) >= 1 and any(all(val in str(r.get(k, '')) for k, val in tr['contains'].items()) for r in rows)
        check('v125.%s.contiene.%s.%s' % (tr['id'], tr['table'], ','.join(tr['match'].values())), ok,
              'filas=%d' % len(rows))
    # Todo comando con salida está en raw_sanitized/ (o es una configuración en configs_sanitized/)
    if v.get('raw_for_every_command'):
        cfg = set()
        for k, val in outputs.items():
            if k.startswith('export/configs_sanitized/') and k.endswith('.meta.json'):
                for f in json.loads(val).get('files', []):
                    for b in f.get('blocks', []):
                        cfg.add((f.get('source_file'), b.get('line_start')))
        missing = 0
        for c in t['commands']:
            if c['status'] in ('control', 'empty', 'vacio_esperado') or c['device_id'] not in v['devices']:
                continue
            if (c['file'], c['line_start']) in cfg:
                continue
            rel = 'export/raw_sanitized/%s/%s_%s.txt' % (safe_name(c['device_id']), safe_name(c['file']),
                                                         c['line_start'])
            if rel not in outputs:
                missing += 1
        check('v125.raw_todos_los_comandos', missing == 0, 'faltan=%d' % missing)
    for rc in v.get('raw_contains', ()):
        txt = outputs.get('export/raw_sanitized/' + rc['path'], None)
        ok = txt is not None and all(x in txt for x in rc.get('contains', ())) and \
            not any(x in txt for x in rc.get('not_contains', ()))
        check('v125.raw.%s.%s' % (rc['id'], rc['path']), ok, 'existe=%s' % (txt is not None))


def _assert_v121(check, run, t, outputs, v):
    """Aserciones de los casos sintéticos de la 1.2.1 (sección v121 de expected_results.json)."""
    names, sheets = _xlsx_sheets(outputs)
    if 'version' in v:
        for name in ('export/manifest.json', 'export/00_LEEME_REVISION.md', 'export/reporte.html'):
            check('v121.version.%s' % name.split('/')[-1], v['version'] in outputs.get(name, ''), '')
        check('v121.version.xlsx', v['version'] in sheets.get('Portada', ''), '')
    items = t['finding_items']
    for fp in v['findings_present']:
        rows = [f for f in items if f['device_id'] == fp['device'] and f['check'] == fp['check'] and
                f['object'] == fp['object']]
        name = 'v121.%s.present.%s.%s.%s' % (fp['id'], fp['device'], fp['check'], fp['object'])
        ok = len(rows) == 1
        if ok and 'severity' in fp:
            ok = rows[0]['severity'] == fp['severity']
        if ok and 'confianza' in fp:
            ok = rows[0]['confianza'] == fp['confianza']
        if ok:
            ok = all(x in rows[0]['description'] for x in fp.get('description_contains', ())) and \
                not any(x in rows[0]['description'] for x in fp.get('description_not_contains', ()))
        check(name, ok, 'obtenido=%r' % [(r['severity'], r['confianza']) for r in rows])
    for fa in v['findings_absent']:
        rows = [f for f in items if f['device_id'] == fa['device'] and f['check'] == fa['check'] and
                f['object'] == fa['object']]
        check('v121.%s.absent.%s.%s.%s' % (fa['id'], fa['device'], fa['check'], fa['object']), not rows,
              'disparados=%d' % len(rows))
    for plat, cmd, blocked in v['command_blocklist']:
        got = bool(command_blocked(plat, cmd))
        check('v121.C-01.blocklist.%s.%s' % (plat, cmd[:60]), got == blocked, 'bloqueado=%r' % got)
    for plat, cmd, want in v['suggest_fix']:
        got = _suggest_fix(plat, cmd)
        check('v121.C-03.suggest.%s.%s' % (plat, cmd), got == want, 'obtenido=%r' % got)
    mc = v['missing_commands']
    txt = outputs.get('export/comandos_faltantes.txt', '')
    lines = txt.split('\n')
    lset = set(lines)
    for x in mc['must_include_lines']:
        check('v121.C-01.comandos.incluye.%s' % x[:60], x in lset, '')
    for x in mc['must_not_include_lines']:
        check('v121.C-01.comandos.excluye.%s' % x[:60], x not in lset, '')
    rows = missing_command_rows(run, run.devices, t)
    for u in mc['unconditional']:
        r = [x for x in rows if x['device_id'] == u['device'] and x['command'] == u['command']]
        check('v121.C-02.incondicional.%s.%s' % (u['device'], u['command']), len(r) == 1 and not r[0]['condition'],
              '')
    for u in mc['conditional']:
        r = [x for x in rows if x['device_id'] == u['device'] and x['command'] == u['command']]
        check('v121.C-02.condicional.%s.%s' % (u['device'], u['command']),
              len(r) == 1 and r[0]['condition'] == u['condition'], '')
    for u in mc['absent_for_device']:
        r = [x for x in rows if x['device_id'] == u['device'] and x['command'] == u['command']]
        check('v121.C-02.ausente.%s.%s' % (u['device'], u['command']), not r, '')
    if mc.get('every_command_preceded_by_comment'):
        bad = 0
        for i, ln in enumerate(lines):
            if ln.strip() and not ln.startswith(('#', '!')):
                prev = lines[i - 1] if i else ''
                if not prev.startswith(('#', '!')):
                    bad += 1
        check('v121.C-01.comandos.nota_en_linea_previa', bad == 0, 'comandos sin nota=%d' % bad)
    if mc.get('no_tabs'):
        check('v121.C-01.comandos.sin_tabuladores', '\t' not in txt, '')
    for bl in v['blocked_log']:
        n = sum(1 for x in run.logs if x == bl['line'])
        check('v121.C-01.log_bloqueo', n == bl['times'], 'apariciones=%d' % n)
    for cl in v['configs_sanitized_lines']:
        cfg = outputs.get('export/configs_sanitized/%s.txt' % cl['device'], '').split('\n')
        got = cfg[cl['line'] - 1] if len(cfg) >= cl['line'] else None
        if 'text' in cl:
            ok = got == cl['text']
        else:
            ok = got is not None and cl['not_contains'] not in got
        check('v121.%s.config.%s.%d' % (cl['id'], cl['device'], cl['line']), ok, '')
    for tr in v['table_rows']:
        rows = [r for r in t[tr['table']] if all(str(r.get(k, '')) == val for k, val in tr['match'].items())]
        ok = len(rows) == 1 and all(str(rows[0].get(k, '')) == val for k, val in tr['expect'].items())
        check('v121.%s.%s.%s' % (tr['id'], tr['table'], ','.join(tr['match'].values())), ok,
              'obtenido=%r' % [dict((k, r.get(k)) for k in tr['expect']) for r in rows])
    for table, col in v['columns_appended_last'].items():
        hdr = outputs.get('export/tables/%s.csv' % table, '').lstrip('\ufeff').split('\n')[0].strip()
        check('v121.columna_al_final.%s.%s' % (table, col), TABLE_COLUMNS[table][-1] == col and
              hdr.split(',')[-1] == col, '')
    leeme = outputs.get('export/00_LEEME_REVISION.md', '')
    for x in v.get('leeme_must_contain', ()):
        check('v121.C-25.leeme.%s' % x, x in leeme, '')
    hv = v['html']
    page = outputs.get('export/reporte.html', '')
    for x in hv['must_contain']:
        check('v121.html.contiene.%s' % x[:50], x in page, '')
    for x in hv['must_not_contain']:
        check('v121.html.no_contiene.%s' % x[:50], x not in page, '')
    xv = v['xlsx']
    for n in xv['sheets_must_include']:
        check('v121.xlsx.hoja.%s' % n, n in sheets, '')
    check('v121.xlsx.ultima_hoja', bool(names) and names[-1] == xv['last_sheet'], '')
    for n, cols in xv['header_must_include'].items():
        row1 = _xlsx_row1(sheets.get(n, ''))
        check('v121.xlsx.encabezados.%s' % n, all(c in row1 for c in cols), '')
    if xv.get('no_technical_headers'):
        tech = set(k for k in COLUMN_LABELS if column_label(k) != k)
        bad = [n for n, xml in sheets.items() if n != 'Diccionario' and any(c in tech for c in _xlsx_row1(xml))]
        check('v121.xlsx.encabezados_en_espanol', not bad, 'hojas=%r' % bad[:5])
    if xv.get('no_integers_as_text'):
        bad = 0
        for n, xml in sheets.items():
            if n == 'Diccionario':
                continue
            for m in re.finditer(r'<c r="[A-Z]+(\d+)"[^>]*t="inlineStr"><is><t[^>]*>([^<]*)</t>', xml):
                if m.group(1) != '1' and _INT_RE.match(m.group(2)):
                    bad += 1
        check('v121.xlsx.sin_enteros_como_texto', bad == 0, 'celdas=%d' % bad)
    allxml = ''.join(sheets.values())
    for x in xv['numeric_values_must_appear']:
        check('v121.xlsx.numero.%s' % x, '<v>%s</v>' % x in allxml, '')
    grouped = [f for f in t['findings'] if int(f['ocurrencias']) > 1]
    check('v121.C-25.descripcion_agrupada', bool(grouped) and all(
        f['description'].endswith(xv['grouped_descriptions_end_with']) and
        xv['grouped_descriptions_must_not_contain'] not in f['description'] for f in grouped), '')


def selftest_assertions(samples_dir, workdir, expected=None):
    """Ejecuta las corridas de prueba y devuelve [(nombre, ok, detalle)]. Nunca imprime contenido sensible."""
    results = []

    def check(name, cond, detail=''):
        results.append((name, bool(cond), detail))

    if expected is None:
        with open(fs_path(os.path.join(samples_dir, 'expected', 'expected_results.json')), 'r', encoding='utf-8') as fh:
            expected = json.load(fh)
    exp = expected
    inputs = os.path.join(samples_dir, 'inputs')
    zones = os.path.join(samples_dir, 'maps', 'zones_map.csv')
    nets = os.path.join(samples_dir, 'maps', 'networks_map.csv')
    out1 = os.path.join(workdir, 'run1')
    # 1.2.5: como la línea de comandos, con la salida cruda (raw_sanitized/) incluida
    run = run_pipeline(Options([inputs], out1, zones, nets, include_raw=True, quiet=True, run_time=SELFTEST_RUN_TIME))
    t = run.tables
    # --- corrida ---
    check('run.input_files', len(t['files']) == exp['run']['input_files'], 'obtenido=%d' % len(t['files']))
    check('run.exit_code', run.exit_code == exp['run']['exit_code'], 'obtenido=%d' % run.exit_code)
    infos = dict((f.name, f) for f in run.files)
    for fname, fe in exp['run']['files'].items():
        rows = [r for r in t['files'] if r['file'] == fname]
        if not rows:
            check('files.%s' % fname, False, 'archivo no listado')
            continue
        r = rows[0]
        check('files.%s.status' % fname, r['status'] == fe['status'], 'obtenido=%r' % r['status'])
        if 'encoding' in fe:
            check('files.%s.encoding' % fname, r['encoding'] == fe['encoding'], 'obtenido=%r' % r['encoding'])
        if 'line_endings' in fe:
            check('files.%s.line_endings' % fname, r['line_endings'] == fe['line_endings'], '')
        if 'devices' in fe:
            got = sorted(x for x in r['devices'].split(';') if x)
            check('files.%s.devices' % fname, got == sorted(fe['devices']), 'obtenido=%r' % got)
        if 'kind' in fe:
            check('files.%s.kind' % fname, infos[fname].kind == fe['kind'], 'obtenido=%r' % infos[fname].kind)
        if 'rows' in fe:
            check('files.%s.rows' % fname, infos[fname].rows == fe['rows'], 'obtenido=%d' % infos[fname].rows)
    check('run.devices_total', len(t['devices']) == exp['run']['devices_total'], 'obtenido=%d' % len(t['devices']))
    # --- secretos ---
    sec = exp['secrets']
    reds = [r for r in t['redactions'] if r['clasificacion'] == CLASS_SECRET]
    certs = [r for r in t['redactions'] if r['type'] == 'certificate_block']
    check('secrets.redactions_total', len(reds) == sec['redactions_total'], 'obtenido=%d' % len(reds))
    check('secrets.certificate_blocks_removed', len(certs) == sec['certificate_blocks_removed'],
          'obtenido=%d' % len(certs))
    marker = sec['canary_marker']
    canary_total = 0
    for fname, n in sec['canary_lines_by_file'].items():
        lines = _decoded_input_lines(os.path.join(inputs, fname))
        nin = sum(1 for x in lines if marker in x)
        canary_total += nin
        nred = len(set(r['line'] for r in reds if r['file'] == fname))
        extra = sec.get('redacted_lines_without_canary_by_file', {}).get(fname, 0)
        scrub = sec.get('canary_lines_scrubbed_by_file', {}).get(fname, 0)   # 1.2.4: reúso depurado, no redacción
        # 1.2.5: líneas cuyo señuelo no lo redacta una regla sino la salida cruda (bloque omitido o candidato)
        scrub += sec.get('canary_lines_raw_only_by_file', {}).get(fname, 0)
        check('secrets.canary_lines.%s' % fname, nin == n and nred == n + extra - scrub,
              'entrada=%d redactadas=%d' % (nin, nred))
    check('secrets.canary_lines_in_inputs', canary_total == sec['canary_lines_in_inputs'], 'obtenido=%d' % canary_total)
    outputs = _read_all_outputs(out1)
    occ = sum(v.count(marker) for v in outputs.values())
    check('secrets.no_canary_in_output_dir', occ == sec['canary_occurrences_allowed_in_any_output'],
          'apariciones=%d' % occ)
    for did, lines in sec['lines_that_must_survive_unchanged_in_configs_sanitized'].items():
        txt = outputs.get('export/configs_sanitized/%s.txt' % did, '')
        have = set(txt.split('\n'))
        have_lstripped = set(x.lstrip('\t ') for x in have)
        for i, line in enumerate(lines):
            # Línea completa idéntica; si el valor esperado no trae sangría (fragmentos XML de pfSense),
            # se acepta la línea con su sangría original, que configs_sanitized conserva.
            ok = line in have or (line == line.lstrip() and line in have_lstripped)
            check('secrets.survive.%s.%d' % (did, i + 1), ok, '')
    for table, values in sec['values_that_must_survive_in_tables'].items():
        txt = outputs.get('export/tables/%s' % table, '')
        for v in values:
            check('secrets.survive_table.%s.%s' % (table, v), v in txt, '')
    decoys = re.compile(r'DECOY|Key Version|authentication mode pre-shared-secret|key-chain OSPF-KC|'
                        r'^ key 1$|ntp server 10\.50\.1\.123 key 1')
    bad = 0
    for fname in sorted(set(r['file'] for r in reds)):
        path = os.path.join(inputs, fname)
        if not os.path.isfile(path) or fname.endswith('.docx'):
            continue
        lines = _decoded_input_lines(path)
        for r in reds:
            if r['file'] == fname and 0 < int(r['line']) <= len(lines) and decoys.search(lines[int(r['line']) - 1]):
                bad += 1
    check('secrets.must_not_be_redacted', bad == 0, 'líneas señuelo redactadas=%d' % bad)
    # --- equipos ---
    for did, dexp in exp['devices'].items():
        _assert_device(check, run, t, did, dexp)
    pager = sum(1 for k, v in outputs.items() if k.startswith('export/') and
                ('<--- More --->' in v or '--More--' in v or '\x08' in v))
    ansi = sum(1 for k, v in outputs.items() if k.startswith('export/') and '\x1b' in v)
    check('outputs.pager_artifacts', pager == 0, 'archivos=%d' % pager)
    check('outputs.ansi_sequences', ansi == 0, 'archivos=%d' % ansi)
    # --- flujos ---
    fl = exp['flows']
    check('flows.input_rows', run.flow_rows_in == fl['input_rows'], 'obtenido=%d' % run.flow_rows_in)
    check('flows.aggregated_rows', len(t['flows']) == fl['aggregated_rows'], 'obtenido=%d' % len(t['flows']))
    tot = sum(int(r['connections']) for r in t['flows'])
    check('flows.connections_total', tot == fl['connections_total'], 'obtenido=%d' % tot)
    for zm in fl['zone_matrix']:
        rows = [r for r in t['segmentation_matrix'] if r['level'] == 'zone' and r['basis'] == 'observed' and
                r['src'] == zm['src_zone'] and r['dst'] == zm['dst_zone'] and r['action'] == zm['action']]
        name = 'flows.zone_matrix.%s>%s.%s' % (zm['src_zone'], zm['dst_zone'], zm['action'])
        check(name, len(rows) == 1 and rows[0]['hits_or_connections'] == zm['connections'],
              'obtenido=%r' % (rows[0]['hits_or_connections'] if rows else None))
        if 'initiator_bytes' in zm:
            ib = sum(r['initiator_bytes'] for r in t['flows'] if r['src_zone'] == zm['src_zone'] and
                     r['dst_zone'] == zm['dst_zone'] and r['action'] == zm['action'])
            check(name + '.initiator_bytes', ib == zm['initiator_bytes'], 'obtenido=%d' % ib)
    for txt, (port, proto) in fl['port_parsing_examples'].items():
        check('flows.port_parsing.%s' % txt, parse_fmc_port(txt) == (port, proto), '')
    for txt, val in fl['number_parsing_examples'].items():
        check('flows.number_parsing.%s' % txt, to_int(txt) == val, '')
    # --- topología ---
    topo = exp['topology']
    got_edges = set((frozenset((r['a_device'], r['b_device'])), r['via']) for r in t['topology_edges']
                    if r['resolved'] == 'si')
    want_edges = set((frozenset((e['a'], e['b'])), ';'.join(sorted(e['via']))) for e in topo['resolved_edges'])
    check('topology.resolved_edges', got_edges == want_edges, 'obtenido=%d aristas' % len(got_edges))
    check('topology.resolved_edges_count', len(got_edges) == topo['resolved_edges_count'], '')
    for u in topo['unresolved_must_include']:
        rows = [r for r in t['topology_edges'] if r['b_device'] == u['key']]
        ok = bool(rows) and set(rows[0]['a_device'].split(';')) == set(u['seen_by'])
        check('topology.unresolved.%s' % u['key'], ok, '')
    # --- hallazgos ---
    fx = exp['findings']
    # v1.2.0: findings.csv agrupa por (equipo, verificación); las ocurrencias (semántica de expected_results.json
    # v1.0) están en finding_items.csv. Se comparan solo las verificaciones del catálogo v1.0.
    v1_items = [f for f in t['finding_items'] if f['check'] in V1_CHECKS]
    check('findings.total', len(v1_items) == fx['total'], 'obtenido=%d' % len(v1_items))
    for did, counts in fx['by_device'].items():
        got = dict(collections.Counter(f['check'] for f in v1_items if f['device_id'] == did))
        check('findings.by_device.%s' % did, got == counts, 'obtenido=%r' % got)
    for sc in fx['severity_checks']:
        rows = [f for f in v1_items if f['device_id'] == sc['device'] and f['check'] == sc['check'] and
                f['object'] == sc['object']]
        name = 'findings.severity.%s.%s.%s' % (sc['device'], sc['check'], sc['object'])
        if 'severity' in sc:
            check(name, len(rows) == 1 and rows[0]['severity'] == sc['severity'],
                  'obtenido=%r' % [r['severity'] for r in rows])
        if 'covered_by' in sc:
            pr = [r for r in t['policy_rules'] if r['device_id'] == sc['device'] and r['rule_id'] == sc['object']]
            check(name + '.covered_by', len(rows) == 1 and pr and sc['covered_by'] in pr[0]['shadowed_by'], '')
    for mn in fx['must_not_fire']:
        rows = [f for f in v1_items if f['device_id'] == mn['device'] and f['check'] == mn['check'] and
                ('object' not in mn or f['object'] == mn['object'])]
        check('findings.must_not_fire.%s.%s.%s' % (mn['device'], mn['check'], mn.get('object', '*')), not rows,
              'disparados=%d' % len(rows))
    for ne in fx['not_evaluated_examples']:
        for c in ne['checks']:
            rows = [r for r in t['checks_coverage'] if r['device_id'] == ne['device'] and r['check'] == c]
            check('findings.not_evaluated.%s.%s' % (ne['device'], c), rows and rows[0]['evaluated'] == 'no', '')
    if 'v121' in exp:
        _assert_v121(check, run, t, outputs, exp['v121'])
    if 'v122' in exp:
        _assert_v122(check, run, t, outputs, exp['v122'])
    if 'v123' in exp:
        _assert_v123(check, run, t, outputs, exp['v123'])
    if 'v124' in exp:
        _assert_v124(check, run, t, outputs, exp['v124'])
    if 'v125' in exp:
        _assert_v125(check, run, t, outputs, exp['v125'])
    check('package.zip_exists', os.path.isfile(fs_path(os.path.join(out1, 'export.zip'))), '')
    check('package.secret_scan_ok', run.secret_scan.get('result') == 'ok', '')
    check('package.leeme', 'export/00_LEEME_REVISION.md' in outputs, '')
    # --- determinismo ---
    out2 = os.path.join(workdir, 'run2')
    run_pipeline(Options([inputs], out2, zones, nets, include_raw=True, quiet=True, run_time=SELFTEST_RUN_TIME))
    a = dict((k, v) for k, v in _read_all_outputs(os.path.join(out1, 'export')).items() if k != 'manifest.json')
    b = dict((k, v) for k, v in _read_all_outputs(os.path.join(out2, 'export')).items() if k != 'manifest.json')
    diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    check('determinism.export_identical', not diff, 'archivos distintos=%d' % len(diff))
    # --- seudonimización ---
    out3 = os.path.join(workdir, 'run3')
    run3 = run_pipeline(Options([inputs], out3, zones, nets, pseudonymize=True, include_raw=True, quiet=True,
                                run_time=SELFTEST_RUN_TIME))
    o3 = _read_all_outputs(out3)
    in_ips = set()
    for fname in os.listdir(inputs):
        p = os.path.join(inputs, fname)
        for line in _decoded_input_lines(p):
            for ip in find_ipv4(line):
                if not Pseudonymizer.exempt(ip):
                    in_ips.add(ip)
    leaked = set()
    for k, v in o3.items():
        if k.startswith('export/') or k.startswith('export.zip!'):
            for ip in find_ipv4(v):
                if ip in in_ips:
                    leaked.add(ip)
    check('pseudonymize.no_input_ipv4_in_export', not leaked, 'IP sin seudonimizar=%d' % len(leaked))
    same_counts = all(len(run3.tables[n]) == len(t[n]) for n in TABLE_COLUMNS)
    check('pseudonymize.counts_unchanged', same_counts, '')
    f1 = collections.Counter((f['device_id'], f['check'], f['severity']) for f in t['finding_items'])
    f3 = collections.Counter((f['device_id'], f['check'], f['severity']) for f in run3.tables['finding_items'])
    check('pseudonymize.findings_unchanged', f1 == f3, '')
    pmap = {}
    for line in o3.get('local_only/pseudonym_map.csv', '').lstrip('﻿').splitlines()[1:]:
        if ',' in line:
            ip, tok = line.split(',', 1)
            pmap[ip] = tok
    for group in exp['pseudonymize_run']['same_slash24_same_token']:
        toks = [pmap.get(ip, '') for ip in group]
        ok = all(toks) and len(set(x.split('.')[0] for x in toks)) == 1
        check('pseudonymize.same_slash24.%s' % group[0], ok, '')
    check('pseudonymize.map_only_local', not any('pseudonym' in k for k in o3 if k.startswith('export')) and
          'local_only/pseudonym_map.csv' in o3 and 'local_only/pseudonym_key.txt' in o3, '')
    return results


def run_selftest(samples_dir):
    """--selftest: imprime PASS/FAIL por aserción; código 0 solo si todo pasa."""
    if not os.path.isdir(fs_path(samples_dir)):
        raise FatalError('No existe el directorio --samples.')
    work = tempfile.mkdtemp(prefix='netcap_selftest_')
    try:
        results = selftest_assertions(samples_dir, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    failed = 0
    for name, ok, detail in results:
        if ok:
            print('PASS %s' % name)
        else:
            failed += 1
            print('FAIL %s%s' % (name, (' - ' + detail) if detail else ''))
    print('')
    print('Resultado: %d aserciones, %d PASS, %d FAIL' % (len(results), len(results) - failed, failed))
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
