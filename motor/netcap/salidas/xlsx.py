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

from ..constantes import SEVERITIES, SEVERITY_LABEL, __version__
from ..esquema import TABLE_COLUMNS
from ..util import _cell, program_sha256
from ..redaccion.depuracion import scrub_text
from ..consolidacion import _one_line
from ..comandos_faltantes import missing_command_rows
from ..inventario_ip import inventario_linea


# =============================================================================
# v1.2.0: LIBRO EXCEL (sección 5.1). SpreadsheetML con zipfile y XML escrito a mano, sin dependencias.
# =============================================================================

# Diccionario de columnas (C-23): clave técnica (CSV) -> (etiqueta del libro Excel, descripción).
COLUMN_LABELS = {
    'file': ('Archivo', 'Archivo de entrada'), 'sha256': ('SHA-256', 'Huella SHA-256 del archivo'),
    'size_bytes': ('Tamaño (bytes)', 'Tamaño del archivo en bytes'), 'encoding': ('Codificación', 'Codificación detectada'),
    'line_endings': ('Fin de línea', 'Tipo de fin de línea (LF, CRLF, CR)'), 'status': ('Estado', 'Estado del archivo, del comando o de la entidad'),
    'devices': ('Equipos', 'Equipos encontrados en el archivo'), 'images_ignored': ('Imágenes ignoradas', 'Imágenes de Word que no se procesan'),
    'message': ('Mensaje', 'Mensaje o motivo'),
    'profile': ('Profile', 'Structure profile of a text file without device prompts (closed list)'),
    'profile_counts': ('Profile counts', 'Structure profile counts: integers and the longest line range'),
    'device_id': ('Equipo', 'Identificador del equipo'),
    'hostname': ('Nombre', 'Hostname del equipo'), 'platform': ('Plataforma', 'Plataforma detectada'),
    'model': ('Modelo', 'Modelo de hardware'), 'sw_version': ('Versión', 'Versión de software'),
    'lina_version': ('Versión LINA', 'Versión del motor LINA (FTD)'), 'serials': ('Series', 'Números de serie'),
    'uptime': ('Tiempo activo', 'Tiempo desde el último arranque'), 'last_config_change': ('Último cambio de configuración', 'Fecha del último cambio de configuración'),
    'last_reload_reason': ('Motivo del último reinicio', 'Motivo del último reinicio'), 'ha_mode': ('Modo HA', 'Modo de alta disponibilidad'),
    'management_ip': ('IP de gestión', 'Dirección de gestión'), 'manager': ('Administrador', 'Administrador central (FMC)'),
    'config_complete': ('Configuración completa', 'Si la configuración capturada está completa'), 'source_files': ('Archivos de origen', 'Archivos de donde salen los datos'),
    'fuente_hostname': ('Fuente del nombre', 'De dónde sale el hostname (prompt, config, etiqueta)'),
    'fuente_plataforma': ('Fuente de la plataforma', 'contenido, prompt o firma'), 'plataforma_validada': ('Plataforma validada', 'Si la plataforma se determinó con evidencia validada'),
    'clock': ('Reloj', 'Hora mostrada por el equipo'), 'clock_offset_s': ('Desfase de reloj (s)', 'Hora del equipo en UTC menos la referencia de hora de la captura (clock_ref), en segundos; vacío sin referencia con zona explícita (nunca se mide contra la hora de la corrida)'),
    'lifecycle': ('Ciclo de vida', 'Fechas de fin de venta y de soporte provistas por el usuario'),
    'unit': ('Unidad', 'Unidad física o lógica'), 'serial': ('Serie', 'Número de serie'), 'ha_role': ('Rol HA', 'Rol de alta disponibilidad'),
    'ha_state': ('Estado HA', 'Estado de alta disponibilidad'), 'fuente_ha': ('Fuente HA', 'De dónde sale el rol y el estado HA'),
    'source_ref': ('Referencia', 'Archivo y línea de origen'), 'name': ('Nombre', 'Nombre'), 'descr': ('Descripción', 'Descripción del componente'),
    'pid': ('PID', 'Identificador de producto'), 'vid': ('VID', 'Versión de hardware'), 'sn': ('Serie', 'Número de serie del componente'),
    'line_start': ('Línea inicial', 'Primera línea del bloque'), 'line_end': ('Línea final', 'Última línea del bloque'),
    'command': ('Comando', 'Comando capturado o sugerido'), 'parser': ('Parser', 'Función que interpretó el comando'),
    'records': ('Registros', 'Registros extraídos'), 'validated': ('Validado', 'Parser validado con una muestra real (si/no)'),
    'interface': ('Interfaz', 'Interfaz'), 'nameif_or_zone': ('Nameif o zona', 'Nombre lógico de la interfaz o zona'),
    'domain': ('Dominio', 'Dominio de seguridad (IT, OT, OT-DMZ, MGMT, EXTERNAL)'), 'domain_source': ('Fuente del dominio', 'Mapa, heurística (INFERRED) o desconocido'),
    'vrf': ('VRF', 'Tabla de ruteo virtual'), 'ipv4': ('IPv4', 'Dirección IPv4'), 'prefix_len': ('Longitud de prefijo', 'Bits de la máscara'),
    'standby_ip': ('IP de standby', 'Dirección de la unidad en espera'), 'secondary_ips': ('IP secundarias', 'Direcciones secundarias'),
    'vip': ('VIP', 'Direcciones virtuales (CARP, HSRP, VRRP)'), 'admin_status': ('Estado administrativo', 'Estado configurado'),
    'oper_status': ('Estado operativo', 'Estado del enlace'), 'vlan': ('VLAN', 'Identificador de VLAN'),
    'security_level': ('Nivel de seguridad', 'Nivel de seguridad del ASA'), 'management_only': ('Solo gestión', 'Interfaz management-only'),
    'description': ('Descripción', 'Descripción'), 'rd': ('RD', 'Route distinguisher'), 'interfaces': ('Interfaces', 'Interfaces'),
    'table': ('Tabla', 'Tabla de ruteo (global, VRF o static_config)'), 'code': ('Código', 'Código de la ruta'),
    'protocol': ('Protocolo', 'Protocolo'), 'prefix': ('Prefijo', 'Red de destino'), 'next_hop': ('Siguiente salto', 'Next-hop'),
    'ad': ('Distancia', 'Distancia administrativa'), 'metric': ('Métrica', 'Métrica'), 'age': ('Antigüedad', 'Antigüedad de la ruta o del LSA (LS age, segundos)'),
    'selected': ('Seleccionada', 'Ruta seleccionada'), 'ecmp_index': ('Índice ECMP', 'Posición entre rutas de igual costo'),
    'fuente': ('Fuente', 'De dónde sale el dato (runtime, config, encabezado RANCID, show)'), 'artefacto': ('Artefacto', 'Ruta 0.0.0.0/len de interfaz sin dirección (si/no)'),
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
    'config_filter': ('Filtro de la configuración', 'Patrones de exclusión del filtro con que se capturó la '
                      'configuración (| exclude, | except, | grep -v), separados por ";"; vacío si no tiene filtro'),
    'clock_ref': ('Referencia de hora', 'Origen de la hora UTC contra la que se mide el desfase: archivo:línea de la '
                  'anotación tras show clock, del sello con zona de su línea o del encabezado, o el nombre del '
                  'archivo con sello; vacío si la captura no tiene referencia'),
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
    'forward_address': ('Forward address', 'Dirección de reenvío'), 'tag': ('Etiqueta', 'Etiqueta de ruta'),
    'tag_decoded': ('Etiqueta decodificada', 'Etiqueta de ruta decodificada («BGP AS n» si es la etiqueta automática de BGP)'),
    'process': ('Proceso', 'Proceso OSPF de la LSDB'), 'seq': ('Secuencia', 'Número de secuencia del LSA (hexadecimal)'),
    'time': ('Hora', 'Hora del evento'),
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
    'objeto': ('Objeto', 'Objeto que cambió'), 'cambio': ('Cambio', 'added, removed o modified'), 'antes': ('Antes', 'Valor anterior'), 'despues': ('Después', 'Valor nuevo'),
    'device': ('Dispositivo', 'Dispositivo (FMC)'), 'src_zone': ('Zona de origen', 'Zona de origen'), 'dst_zone': ('Zona de destino', 'Zona de destino'),
    'src_domain': ('Dominio de origen', 'Dominio de origen'), 'dst_domain': ('Dominio de destino', 'Dominio de destino'), 'src_ip': ('IP de origen', 'IP de origen'),
    'dst_ip': ('IP de destino', 'IP de destino'), 'app': ('Aplicación', 'Aplicación'), 'rule': ('Regla', 'Regla'), 'connections': ('Conexiones', 'Conexiones'),
    'initiator_bytes': ('Bytes del iniciador', 'Bytes enviados por el iniciador'), 'responder_bytes': ('Bytes del respondedor', 'Bytes enviados por el respondedor'),
    'first_seen': ('Primera vez', 'Primera conexión'), 'last_seen': ('Última vez', 'Última conexión'), 'level': ('Nivel', 'zona o dominio'),
    'basis': ('Base', 'policy u observed'), 'rules': ('Reglas', 'Reglas'), 'services': ('Servicios', 'Servicios'), 'hits_or_connections': ('Aciertos o conexiones', 'Aciertos o conexiones'),
    'a_device': ('Equipo A', 'Extremo A'), 'a_interface': ('Interfaz A', 'Interfaz del extremo A'), 'b_device': ('Equipo B', 'Extremo B'),
    'b_interface': ('Interfaz B', 'Interfaz del extremo B'), 'resolved': ('Resuelta', 'Si el extremo B es un equipo capturado'),
    'finding_id': ('ID', 'Identificador del hallazgo'), 'check': ('Verificación', 'Código de la verificación'), 'severity': ('Severidad', 'critical, high, medium, low o informational'),
    'object': ('Objeto', 'Objeto afectado'), 'evidence_ref': ('Evidencia', 'Archivo y línea de la evidencia'), 'recommendation_category': ('Recomendación', 'Categoría de recomendación'),
    'domain_note': ('Nota de dominio', 'Nota sobre dominios o supuestos'), 'condicion': ('Condición', 'Condición evaluada'), 'confianza': ('Confianza', 'confirmed by output, confirmed by config, inferred o inconclusive'),
    'ocurrencias': ('Ocurrencias', 'Ocurrencias agrupadas'), 'item_id': ('ID de ocurrencia', 'Identificador de la ocurrencia'),
    'clasificacion': ('Clasificación', 'secret, file_reference, fixed_value o public_block'), 'host': ('Host', 'Equipo del inventario'),
    'comment': ('Comentario', 'Comentario del inventario'), 'format': ('Formato', 'rancid2 o rancid3'), 'captured': ('Capturado', 'Si hay captura del equipo'),
    'cruce': ('Cruce', 'captured, not_captured o outside_inventory'), 'condition': ('Condición', 'Condición para pedir el comando'),
    # 1.5.0: inventario_ip
    'tipo': ('Tipo', 'host (una dirección) o network (dirección de red y longitud)'),
    'rol': ('Rol', 'Papel de la dirección: interface, secondary, standby, vip, connected_network, management, arp, '
            'neighbor, next_hop, routed_network, vpn_peer, vpn_local, vpn_remote_network, ntp, management_service, '
            'nat_original, nat_translated, object, acp_object, flow_source o flow_destination'),
    'interfaz': ('Interfaz', 'Interfaz del equipo asociada a la dirección'),
    'red': ('Red', 'Host: red conectada del mismo equipo que lo contiene; network: el mismo CIDR'),
    'dominio': ('Dominio', 'Dominio de la interfaz o, si no, por IP con networks_map; UNKNOWN si no se puede'),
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
        return program_sha256()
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
                errors.append('sheet %s: %d rows, table %d' % (sheet_name, got, len(tables[table])))
    del names
    return errors
