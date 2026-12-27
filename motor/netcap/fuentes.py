# -*- coding: utf-8 -*-
"""Fuentes: cuándo una salida está completa, qué cierra una configuración y de qué salidas depende cada verificación"""

import re

# =============================================================================
# ESTADO DE UNA SALIDA (1.8.0). Lo asigna solo segmentacion._close_block; solo 'parsed' prueba que algo no está.
# =============================================================================

# Estados que impiden afirmar una ausencia, con su texto en la cobertura
INCOMPLETAS = {'source_error': 'answered with an error', 'truncated': 'cut', 'empty': 'empty',
               'no_end': 'the file ends without a prompt after it', 'no_records': 'format not recognized',
               'parser_error': 'could not be read'}
SIN_CONTENIDO = ('source_error', 'empty')   # no traen nada que contradiga a otra salida entera de la misma familia
FILTRADA = 'captured with a filter'
PARTE = 'partly evaluated: '   # así empieza el motivo de una verificación evaluada en parte
SIN_FINAL = 'the end of the configuration is not in the capture'
DE_GUARDADA = '; configuration taken from show startup-config (the capture has no running configuration)'
RESTO_GUARDADA = '; what the running configuration does not show is taken from show startup-config'
EN_GUARDADA = ' Seen in the saved configuration (show startup-config).'   # en el hallazgo

# El equipo dice que no tiene eso: es una respuesta completa
SIN_DATOS_RE = re.compile(r'(?<!command )\bnot (?:active|running|enabled|configured|found|present|in table)\b|\bno (?:entries|sessions?|active|such '
                          r'(?:neighbor|process)|\w+ (?:configured|found|exists?))\b|^\s*There (?:are|is) (?:currently |presently )?no\b', re.I)
# Un mensaje de consola ('%LINK-3-UPDOWN: ...') empieza como un error de IOS y no lo es
_ERROR_FORMA_RE = re.compile(r'^\s*(?:%(?![A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)*-[0-7]-)\s*[A-Za-z]|ERROR\b|Error\b|Permission denied|Access denied|'
                             r'Command authorization failed|.*: command not found|.*\b[Cc]onnection (?:timed out|refused|closed))')
_MARCA_RE = re.compile(r'^\s*\^\s*$')   # la línea con '^' bajo la palabra que el equipo no entendió
# El equipo no tiene ese comando, o no se tecleó bien: no llegó a leer nada. No es una lectura fallida; es como no haberlo pedido
_NO_ADMITIDO_RE = re.compile(r'(?:invalid (?:input|command)|(?:un(?:known|recognized)|ambiguous|incomplete|bad) command|syntax error|'
                             r'command not found|\bnot supported\b|% ?Type "show \?"|expected (?:end of command|command name)|'
                             r'input does not match any value)', re.I)
# De esos, los que no dicen nada del equipo: la abreviatura no alcanza o el comando quedó a medias
_MAL_TECLEADO_RE = re.compile(r'\b(?:ambiguous|incomplete) command|expected command name', re.I)


def estado_de_error(head, nonblank):
    """True si la salida es un mensaje de error: cuatro líneas o menos y la primera tiene esa forma."""
    cuerpo = [t for t in head if t.strip() and not _MARCA_RE.match(t)]
    return nonblank <= 4 and bool(cuerpo) and _ERROR_FORMA_RE.match(cuerpo[0]) is not None and not SIN_DATOS_RE.search(cuerpo[0])


def no_admitido(head):
    """True si el equipo no admite el comando ('% Invalid input' y equivalentes), entre las primeras líneas de un error."""
    return any(_NO_ADMITIDO_RE.search(t) for t in head)


def mal_tecleado(head):
    """True si el equipo no admite el comando por cómo se tecleó ('% Ambiguous command'): puede tenerlo."""
    return any(_MAL_TECLEADO_RE.search(t) for t in head)


# Lo que lleva cifras y no es un registro, en la salida de cualquier lector
_LEYENDA_RE = re.compile(r'^\s*(?:Codes?:|Flags?:|Capability|Legend|Load for|Time source|Status codes|Origin codes|RPKI|\S{1,3}\s+-\s+\w)|'
                         r'(?:,|\s)\S{1,3} - \w+.*,|\*\s*(?:sys\.peer|master)|^\s*#|'
                         r'%[A-Z][\w-]*-[0-7]-\w+:')   # el último, un mensaje de consola en medio de la salida
_EN_CERO_RE = re.compile(r'^[^\d]*\b0\b[^\d]*$')

# Lo que escribe cada equipo cuando no hay registros y lleva cifras: encabezados, totales en cero, sesiones caídas. Un lector
# de una familia que prueba una ausencia lo declara aquí; si no, su tabla vacía sale 'no_records' y se pierde el hallazgo.
VACIO = {
    'parse_crypto_isakmp_sa': r'IPv[46] Crypto ISAKMP SA',
    'parse_crypto_ikev2_sa': r'IPv[46] Crypto IKEv2\s+SA',
    'parse_crypto_session': r'Interface: |Peer: |IPSEC FLOW: |Active SAs: 0\b|Profile: |Phase1_id: |Desc: |Peer\s+I/F\s',
    'parse_crypto_ipsec_sa': r'interface: |Crypto map tag: |No SAs found',
    'parse_edgeos_ipsec_sa': r'Security Associations \(0 up',
    'parse_ntp': r'(?:NTP )?polling server every|time server re-starting',
    'parse_ros_ntp': r'(?:primary-ntp|secondary-ntp|active-server): 0\.0\.0\.0|poll-interval:|last-(?:update|adjustment)',
    'parse_aireos_time': r'Time\.\.|Timezone |NTP (?:Version|Polling Interval)\.',
    'parse_bgp_summary': r'BGP (?:router identifier|table version|summary information)|\d+ network entries|\d+ paths? entries|'
                         r'\d+ BGP|BGP (?:attribute|AS path|community)|Neighbor\s+V\s+AS\b',
    'parse_ospf_neighbors': r'OSPF Process ID|Total number of neighbors: 0$',
    'parse_asa_access_list': r'access-list cached ACL log flows|alert-interval \d+$',
    'parse_asa_nat_detail': r'(?:Manual|Auto) NAT Policies',
    'parse_cisco_routes': r'Default gateway is ',   # un switch sin enrutamiento no tiene tabla
}
_VACIO_RE = dict((k, re.compile(r'^\s*(?:%s)' % v)) for k, v in VACIO.items())

# Comandos que un lector acepta por su principio y traen otra cosa: que no lea nada ahí no dice nada (lista cerrada)
OTRA_COSA_RE = re.compile(r'^sh\w*\s+(?:int\w*\s+(?:\S+\s+)*(?:hist\w*|link\w*|breakout\w*|snmp-ifindex)\b|'
                          r'mac(?:-address-table|\s+addr\S*)\s+c\w*|(?:ip\s+)?bgp\s+(?:\S+\s+)*(?:advertised|received)-routes)\b', re.I)


def trae_datos(parser, text):
    """True si la línea parece un dato: tiene cifras y no es una leyenda, un total en cero ni algo que su lector declara en VACIO."""
    return bool(re.search(r'\d', text)) and not (_LEYENDA_RE.search(text) or _EN_CERO_RE.match(text) or
                                                parser in _VACIO_RE and _VACIO_RE[parser].match(text))


def no_reconocida(parser, cmd, lines):
    """True si una salida de la que no salió ningún registro trae datos: el lector no reconoce el formato. False si el
    equipo dice que no hay o la respuesta solo tiene encabezados."""
    textos = [t for _, t in lines if t.strip()]
    return parser not in CONFIG and not OTRA_COSA_RE.match(cmd.strip()) and \
        not any(SIN_DATOS_RE.search(t) for t in textos[:6]) and any(trae_datos(parser, t) for t in textos)


# =============================================================================
# CIERRE DE UNA CONFIGURACIÓN: lo que su equipo escribe después de todo lo que se busca por ausencia
# =============================================================================

CONFIG = ('parse_cisco_running_config', 'parse_running_configuration', 'parse_edgeos_config', 'parse_ros_export',
          'parse_pf_config_xml')
FINALES = {'ios': 'end', 'asa': ': end', 'pfsense': '</pfsense>'}

# EdgeOS y VyOS escriben los nodos en orden alfabético [supuesto]: lo que busca una verificación no está si ya se ve algo que
# va después. MG-08 y MG-09 miran todas las interfaces.
TRAS_EDGEOS = {'MG-01': 'service telnet', 'MG-02': 'service ssh', 'MG-03': 'service gui', 'MG-04': 'service snmp',
               'MG-05': 'system ntp', 'MG-06': 'system syslog', 'MG-07': 'system login', 'MG-08': 'interfaces z',
               'MG-09': 'interfaces z', 'MG-10': 'system config-management', 'FW-07': 'service nat', 'FW-08': 'service nat'}
# Las que se evalúan con lo que se ve y quedan en parte si no se llega a ver algo posterior a este nodo. MG-09: sin 'service' no
# se sabe en qué puertos escucha la administración, y no se suponen los de fábrica
PARTE_EDGEOS = {'FW-07': 'service nat', 'FW-08': 'service nat', 'MG-09': 'service ssh'}
# ISE no escribe 'end': la cierra su última línea [supuesto]. Estas líneas solo las escribe ISE ('cdp timer', también IOS)
ISE_RE = re.compile(r'^(?:Generating configuration|service sshd|repository \S|logging loglevel)')
_ISE_FINAL_RE = re.compile(r'^icmp echo \w+\s*$')


def visto_edgeos(lines):
    """El último nodo a la vista, en dos palabras ('system time-zone'); '' si los nodos no vienen en orden."""
    nodos = [' '.join(t.split()[1:3]) for _, t in lines if t.lstrip().startswith('set ')]
    altos = [n.split(' ')[0] for n in nodos]
    return max(nodos) if nodos and altos == sorted(altos) else ''


def config_cerrada(familia, lines):
    """True si a la vista está el cierre de la configuración: 'ios', 'asa', 'pfsense', 'edgeos' o 'ise'. NX-OS y Dell OS10 no
    tienen ninguno: con ellos, y con cualquier otro nombre, es False y nunca se afirma que algo falta."""
    if familia == 'edgeos':
        return visto_edgeos(lines) > max(TRAS_EDGEOS.values())
    ultimas = [t.rstrip() for _, t in lines if t.strip()][-10:]   # detrás puede haber basura de la captura
    if familia == 'ise':
        return any(_ISE_FINAL_RE.match(t) for t in ultimas[-5:])
    if familia == 'pfsense':
        ultimas = [t.strip() for t in ultimas]
    return familia in FINALES and FINALES[familia] in ultimas


def trae_cierre(parser, lines):
    """True si es una configuración que trae a la vista su propio final: lo que haya detrás (la marca del paginador, el fin del
    archivo) no le quita nada."""
    return parser in CONFIG and any(config_cerrada(f, lines) for f in tuple(FINALES) + ('ise',))


# =============================================================================
# QUÉ LEE CADA PARSER Y QUÉ MIRA CADA VERIFICACIÓN. Todo parser está en FAMILIAS o en SIN_VERIFICACION; toda verificación,
# en USA o en SIN_FUENTE (tests/netcap/test_fuentes.py).
# =============================================================================

FAMILIAS = {
    'config': CONFIG,
    'acl': ('parse_asa_access_list',),
    'acp': ('parse_ftd_acc',),
    'pf': ('parse_pf_rules',),
    'pf_tables': ('parse_pf_table',),   # las direcciones de un alias; no dicen nada de la regla por defecto (FW-09)
    'nat': ('parse_asa_nat_detail', 'parse_pf_nat'),
    # estado del enlace
    'interfaces': ('parse_ip_int_brief', 'parse_ios_int_status', 'parse_interface_detail', 'parse_nxos_ip_brief',
                   'parse_pf_ifconfig', 'parse_edgeos_interfaces', 'parse_hios_ports', 'parse_ros_interfaces',
                   'parse_aireos_interfaces', 'parse_interfaces_description', 'parse_ftd_network'),
    # dirección y nombre de cada interfaz; con la configuración entera no hacen falta
    'addresses': ('parse_ip_int_brief', 'parse_interface_detail', 'parse_nxos_ip_brief', 'parse_pf_ifconfig',
                  'parse_edgeos_interfaces', 'parse_aireos_interfaces', 'parse_hios_ip_interface',
                  'parse_ros_ip_address', 'parse_asa_nameif'),
    'trunks': ('parse_interfaces_trunk',),
    'routes': ('parse_cisco_routes', 'parse_edgeos_routes', 'parse_ros_routes', 'parse_pf_netstat',
               'parse_hios_routes', 'parse_ftd_static_routes'),
    'arp': ('parse_arp',),
    'ospf_neighbors': ('parse_ospf_neighbors', 'parse_ros_ospf_neighbors', 'parse_hios_ospf_neighbors'),
    'bgp_neighbors': ('parse_bgp_summary', 'parse_bgp_neighbors_detail', 'parse_ros_bgp_peers'),
    'bgp_detail': ('parse_bgp_neighbors_detail', 'parse_ros_bgp_peers'),
    'ospf_interfaces': ('parse_ospf_interfaces',),
    'failover': ('parse_asa_failover',),
    'failover_history': ('parse_failover_history',),
    'ntp': ('parse_ntp', 'parse_ros_ntp', 'parse_aireos_time', 'parse_ntp_status'),
    'snmp': ('parse_ros_snmp', 'parse_ros_snmp_community'),
    'sa': ('parse_vpn_sessiondb_l2l', 'parse_crypto_ikev2_sa', 'parse_crypto_isakmp_sa', 'parse_crypto_session',
           'parse_crypto_ipsec_sa', 'parse_swanctl_sas', 'parse_edgeos_ipsec_sa', 'parse_ros_ipsec'),
    'conns': ('parse_swanctl_conns',),
    'wireguard': ('parse_wireguard',),
    'vlans': ('parse_vlan_brief',),
    'http': ('parse_http_server_status',),
}

# Verificación -> familias que mira. Una salida incompleta de cualquiera la deja evaluada en parte.
_FW = ('acl', 'acp', 'pf', 'config')
_FW_DOM = _FW + ('addresses', 'pf_tables')   # comparan dominios, y un dominio sale de las direcciones de las interfaces
USA = {
    'FW-01': _FW + ('pf_tables',), 'FW-02': _FW, 'FW-03': _FW, 'FW-05': _FW, 'FW-09': _FW, 'FW-04': _FW_DOM, 'FW-06': _FW_DOM, 'FW-10': _FW_DOM,
    'FW-07': ('nat', 'config', 'addresses'), 'FW-08': ('nat', 'config'), 'FW-11': ('config',), 'FW-12': ('config',),
    'MG-01': ('config',), 'MG-02': ('config', 'addresses', 'routes'), 'MG-03': ('config', 'http'), 'MG-04': ('config', 'snmp'),
    'MG-05': ('config', 'ntp'), 'MG-06': ('config',), 'MG-07': ('config',), 'MG-08': ('config',),
    'MG-09': ('config', 'pf', 'addresses', 'routes'), 'MG-10': ('config',),
    'ST-01': ('ospf_neighbors', 'bgp_neighbors'), 'ST-02': ('failover',), 'ST-03': ('interfaces', 'addresses'),
    'ST-04': ('ospf_interfaces', 'ospf_neighbors'), 'ST-05': ('wireguard',), 'ST-06': ('sa', 'conns', 'config'),
    'ST-07': ('bgp_detail',), 'ST-08': ('config', 'sa'), 'ST-09': ('config', 'conns'),
    'HA-01': ('failover', 'failover_history'), 'HA-02': ('interfaces',),
    'RT-01': ('arp', 'routes', 'addresses', 'config'), 'RT-02': ('addresses', 'config'), 'RT-03': ('routes', 'addresses'),
    'RT-04': ('config', 'routes', 'addresses'), 'FW-13': _FW_DOM, 'FW-14': _FW_DOM,
    'L2-01': ('config', 'vlans', 'trunks'),
}

# Las que no pasan por USA, con el motivo
SIN_FUENTE = {
    'FL-01': 'FMC events', 'FL-02': 'FMC events', 'FL-03': 'FMC events', 'FL-04': 'FMC events',
    'FL-05': 'FMC events and policy PDF', 'FL-06': 'FMC events', 'FL-07': 'FMC events',
    'SEC-01': 'counts the secrets of whatever was delivered',
    # deciden solas si lo que se ve alcanza: parsers.sistema (MG-11) y analisis (las demás)
    'MG-11': 'own rule', 'MG-12': 'own rule', 'MG-13': 'own rule', 'L2-02': 'own rule', 'L2-03': 'own rule',
}

# Lectores de los que no depende ninguna verificación, o solo las de SIN_FUENTE
SIN_VERIFICACION = (
    # identidad, versión e inventario
    'parse_cisco_show_version', 'parse_mate_show_version', 'parse_ftd_clish_version', 'parse_ftd_managers',
    'parse_edgeos_version', 'parse_pf_version', 'parse_pf_hostname', 'parse_show_hostname', 'parse_unix_uptime',
    'parse_hios_system_info', 'parse_aireos_sysinfo', 'parse_ise_udi', 'parse_inventory', 'parse_show_module',
    'parse_ros_identity', 'parse_ros_resource', 'parse_ros_routerboard', 'parse_transceivers',
    # redundancia que solo va a las tablas
    'parse_aireos_redundancy', 'parse_show_redundancy', 'parse_show_switch', 'parse_hsrp_brief', 'parse_vrrp',
    'parse_vlt', 'parse_vpc',
    # vecinos de topología, sin estado que evaluar
    'parse_cdp_detail', 'parse_cdp_kv_ise', 'parse_lldp_detail', 'parse_lldp_brief_dell', 'parse_lldpd_neighbors',
    'parse_hios_lldp', 'parse_ros_neighbors', 'parse_ubnt_discover', 'parse_eigrp_neighbors',
    # enrutamiento que solo va a las tablas
    'parse_bgp_advertised', 'parse_bgp_rib', 'parse_ip_protocols', 'parse_ospf_border_routers', 'parse_ospf_lsdb',
    'parse_ospf_lsdb_ns', 'parse_ospf_process', 'parse_ros_bgp_instance', 'parse_ros_ospf_instance',
    'parse_route_lookup', 'parse_route_summary',
    # capa 2 y contadores que solo van a las tablas
    'parse_interface_errors', 'parse_mac_table', 'parse_port_channel', 'parse_stp', 'parse_ros_vlans',
    'parse_conn_count', 'parse_xlate_count', 'parse_pf_info',
    # VRF: con una lista cortada el dato queda en duda por su cuenta (analisis.interface_vrfs)
    'parse_ios_vrf', 'parse_vrf_other',
    # hora y puertos espejo: los miran MG-11, L2-02 y L2-03
    'parse_show_clock', 'parse_ros_clock', 'parse_span',
)

# Salidas cuyo total importa (listas de reglas, NAT detallado, failover): de varias copias vale una, no la suma (copias.py)
UNA_COPIA = ('parse_asa_access_list', 'parse_ftd_acc', 'parse_pf_rules', 'parse_asa_nat_detail', 'parse_pf_nat',
             'parse_asa_failover')

# Familias de USA que la verificación solo mira en unas plataformas; en las demás le basta la configuración
SOLO_EN = {'MG-02': (('addresses', 'routes'), ('cisco_asa', 'cisco_ftd')), 'MG-09': (('pf', 'addresses', 'routes'), ('pfsense',))}
SIN_SUPLENTE = ('FW-02',)            # la configuración trae las mismas reglas que la lista, pero no sus contadores
SOLO_SALIDA = ('MG-02', 'MG-09')     # de las rutas solo miran la ruta por defecto
TUNNELED = 'tunneled'                # tabla de la ruta por defecto de ASA para lo que sale de los túneles: no es la del equipo
PRUEBAN = ('ntp', 'sa', 'arp', 'vlans', 'pf')   # de estas se afirma que algo no está (prueba_ausencia)
# Si estas quedaron evaluadas es que la configuración ya respondió, o que esa familia lo prueba: su propia regla lo decidió
CONFIG_RESPONDE = {'MG-05': 'ntp', 'L2-01': 'vlans'}


# Función que declara una configuración -> (sus líneas, las familias que leen su estado). Si la configuración la declara, el
# equipo tiene sus comandos aunque los haya rechazado
FUNCIONES = {
    'ospf': (r'(?:router ospf|set protocols ospf)\b', ('ospf_neighbors', 'ospf_interfaces')),
    'bgp': (r'(?:router bgp|set protocols bgp)\b', ('bgp_neighbors', 'bgp_detail')),
    'wireguard': (r'set interfaces wireguard\b', ('wireguard',)),
    'ipsec': (r'crypto map\b|tunnel-group \S+ type ipsec-l2l|set vpn ipsec site-to-site|crypto isakmp|'
              r'tunnel protection ipsec\b', ('sa', 'conns')),
    'failover': (r'failover\b', ('failover', 'failover_history')),
}
_TUNEL_RE = re.compile(r'interface\s+tunnel|set interfaces tunnel\b|tunnel \S+ \{', re.I)
_FUNCIONES_RE = dict((k, re.compile(v[0])) for k, v in FUNCIONES.items())


def funciones(dev):
    """Las funciones de FUNCIONES que declara la configuración del equipo."""
    out = set()
    for cb in dev.config_blocks:
        if 'funciones' not in cb:   # se lee una vez por configuración
            textos = [t.strip() for _, t in cb.get('lines', ())]
            cb['funciones'] = set(k for k, r in _FUNCIONES_RE.items() if any(r.match(t) for t in textos))
        out |= cb['funciones']
    return out


def _declarado(dev, c):
    """Los lectores de la familia del comando si la configuración declara su función, o si no hay configuración que diga que no la
    tiene; si no, ()."""
    declara = funciones(dev) if dev.config_blocks else FUNCIONES
    return next((FAMILIAS[f] for k in sorted(declara) for f in FUNCIONES[k][1] if c.get('parser') in FAMILIAS[f]), ())


def _filtrada(c):
    """'| no-more' o '| cat' solo evitan el paginador: no son un filtro (comandos.exclusiones)."""
    return c.get('filtered', '|' in c['command'])


def mismo_comando(c):
    """Qué comando es, para saber si otra captura es copia suya. 'ident' (registro.identidad) no depende de cómo se tecleó."""
    texto = c['command'] if _filtrada(c) else c['command'].split('|')[0]
    if texto.startswith('/'):
        texto = texto.replace('/', ' ')   # RouterOS: '/ip/arp/print' (v7) y '/ip arp print' (v6)
    return c.get('parser'), c.get('ident') or ' '.join(texto.lower().split())


def _cuenta(dev, c):
    """False si es una copia que no se usa o un comando que el equipo no admite. Este sí cuenta, como una lectura fallida, si la
    configuración declara su función (_declarado) y ninguna otra salida de su familia la respondió."""
    if c.get('superseded') or not c.get('rejected'):
        return not c.get('superseded')
    lectores = _declarado(dev, c)
    return bool(lectores) and not any(x.get('parser') in lectores and x['status'] == 'parsed' for x in dev.commands)


def _vigentes(dev, parsers):
    """Las salidas de esos lectores que cuentan."""
    return [c for c in dev.commands if c.get('parser') in parsers and _cuenta(dev, c)]


def _solo_filtrada(c):
    """True si a la salida solo le falta lo que quitó su filtro; vacía, es que ninguna línea casó."""
    return _filtrada(c) and c['status'] in ('parsed', 'empty')


def _hay_config_entera(dev):
    return dev.config_scope() == 'completa' and any(c['status'] == 'parsed' for c in _vigentes(dev, CONFIG))


def necesarias(dev, check, familias=None):
    """Las familias que mira la verificación en este equipo (de USA o de `familias`), sin las que la configuración entera hace
    innecesarias."""
    familias = list(USA.get(check, ()) if familias is None else familias)
    solo, plataformas = SOLO_EN.get(check, ((), ()))
    if dev.platform not in plataformas:
        familias = [f for f in familias if f not in solo]
    if _hay_config_entera(dev):
        sobra = {'config', 'addresses', 'trunks', 'http'}
        if check not in SIN_SUPLENTE and 'acl_in_config' in dev.flags:
            sobra.add('acl')
        if check == 'RT-04' and not any(_TUNEL_RE.match(t.strip()) for cb in dev.config_blocks for _, t in cb.get('lines', ())):
            sobra.add('routes')   # sin túneles no hay nada que buscar en las rutas
        familias = [f for f in familias if f not in sobra]
    if check in SOLO_SALIDA and any(r['prefix'] == '0.0.0.0' and str(r['prefix_len']) == '0' and r.get('table') != TUNNELED
                                    for r in dev.routes):
        familias = [f for f in familias if f != 'routes']
    return familias


def incompletas(dev, check, familias=None):
    """Salidas incompletas de las que depende la verificación (o solo las de `familias`), sin las que tienen una copia
    entera."""
    cmds = _vigentes(dev, set(p for f in necesarias(dev, check, familias) for p in FAMILIAS[f]))
    enteras = set(mismo_comando(c) for c in cmds if c['status'] == 'parsed')
    return [c for c in cmds if c['status'] in INCOMPLETAS and not _solo_filtrada(c) and mismo_comando(c) not in enteras]


def aportan(dev, check, familias=None):
    """Salidas incompletas que enseñan algo que la entera no trae (copias): cuentan aunque haya otra entera."""
    familias = USA.get(check, ()) if familias is None else familias
    return [c for c in _vigentes(dev, set(p for f in familias for p in FAMILIAS[f])) if c.get('aporta')]


def sin_filtro(c):
    """El comando de una salida filtrada, sin su filtro ('| include x'; en RouterOS, 'where x')."""
    return re.split(r'\s*\||\swhere\s', c['command'])[0].strip()


OTRA_TABLA = ('vrf', 'management-only')   # con estas palabras, el mismo comando enseña otra tabla


def _abarca(entera, c):
    """True si la salida entera trae todo lo de la filtrada: el mismo comando sin filtro, o sin su argumento. Se compara qué
    comando es (registro.identidad), no cómo se tecleó: 'sh ip arp' y 'show arp' abarcan a 'show ip arp | include x'."""
    a, b = (x['ident'][:2] if x.get('ident') else (tuple(sin_filtro(x).lower().split()), ()) for x in (entera, c))
    return entera['parser'] == c['parser'] and all(y[:len(x)] == x for x, y in zip(a, b)) and \
        not any(w in OTRA_TABLA for x, y in zip(a, b) for w in y[len(x):])


def filtradas(dev, check, familias=None):
    """Salidas de operación de las que depende la verificación, pedidas con un filtro que quita líneas y sin otra entera que
    las abarque: otra entera de la familia puede ser de otra VRF, otra VLAN u otro protocolo. Una de la que no salió nada, si
    hay otra entera, es como no haberla pedido, salvo en las familias de las que se afirma que algo no está (PRUEBAN). Las
    configuraciones filtradas tienen su propia regla (ayudas.afirma_ausencia)."""
    out = []
    for f in necesarias(dev, check, familias):
        cmds = _vigentes(dev, FAMILIAS[f] if f != 'config' else ())
        enteras = [c for c in cmds if c['status'] == 'parsed' and not _filtrada(c)]
        out += [c for c in cmds if _solo_filtrada(c) and not any(_abarca(e, c) for e in enteras) and
                (c.get('records') or f in PRUEBAN or not enteras) and c not in out]
    return out


def impiden(dev, check, evaluada=True):
    """Salidas por las que la verificación no queda como la dejaron sus reglas. Evaluada, las incompletas y las filtradas; si ya
    decía «no hay …», solo las que traen una parte: una vacía o con error no cambia ese motivo. Una filtrada cuenta aunque ya
    respondiera la configuración (CONFIG_RESPONDE): la verificación también la usa."""
    if not evaluada:
        return [c for c in incompletas(dev, check) if c['status'] not in SIN_CONTENIDO]
    familias = [f for f in USA.get(check, ()) if f != CONFIG_RESPONDE.get(check)]
    return incompletas(dev, check, familias) + filtradas(dev, check) + aportan(dev, check)


def prueba_ausencia(dev, familia):
    """True si se puede afirmar que algo no está en lo que lee la familia: hay una salida entera y sin filtro, y ninguna otra
    a la que le falte una parte o le quite líneas un filtro, sin su copia entera. Un comando de más que respondió con error no
    quita lo que ya se sabe."""
    enteras = [c for c in _vigentes(dev, FAMILIAS[familia]) if c['status'] == 'parsed' and not _filtrada(c)]
    return bool(enteras) and all(c['status'] in SIN_CONTENIDO for c in incompletas(dev, '', (familia,))) and \
        not filtradas(dev, '', (familia,)) and not aportan(dev, '', (familia,))


def sin_prueba(dev, familia):
    """'' si la familia prueba una ausencia; si no, el motivo para la cobertura: qué salida está incompleta o filtrada."""
    if prueba_ausencia(dev, familia):
        return ''
    malas = incompletas(dev, '', (familia,)) + aportan(dev, '', (familia,)) or filtradas(dev, '', (familia,))
    return PARTE + motivo(malas) if malas else ''


def por_repetir(dev, checks=()):
    """Salidas que hay que capturar otra vez, sin las que tienen otra captura entera: las cortadas y, si de ellas depende una
    de `checks` (las evaluadas en parte), las vacías, las que respondieron con error y las pedidas con filtro."""
    faltan = [id(c) for x in checks for c in incompletas(dev, x) + filtradas(dev, x)
              if c['status'] in SIN_CONTENIDO or _solo_filtrada(c)]
    cmds = [c for c in dev.commands if c.get('parser') and not c.get('superseded')]
    vistas = set(mismo_comando(c) for c in cmds if c['status'] == 'parsed' and id(c) not in faltan)
    out = []
    for c in cmds:
        if (c['status'] in ('truncated', 'no_end') or id(c) in faltan) and mismo_comando(c) not in vistas:
            vistas.add(mismo_comando(c))
            out.append(c)
    return out


SIN_SALIDA = ('control', 'empty', 'expected_empty', 'source_error')
_VERSION_RE = re.compile(r'sh\w*\s+ver', re.I)


def con_salida(dev):
    """Los comandos del equipo que sí trajeron una salida, la entienda un lector o no. Si falló el lector (parser_error), no es la
    captura la que calla, y ya cuenta para el código 2."""
    return [c for c in dev.commands if c['status'] not in SIN_SALIDA + ('parser_error',)]


def version_capturada(dev):
    """True si se capturó la salida de show version: si aun así no se sabe la marca, volver a pedirla no sirve."""
    return any(c['status'] not in SIN_SALIDA and _VERSION_RE.match(c['command'].strip()) for c in dev.commands)


def rechazado(dev, cmd):
    """True si el equipo ya dijo que no tiene ese comando, tecleado entero o abreviado. No lo dice si lo rechazó por cómo se tecleó,
    en modo usuario ('equipo>') o sin privilegio (rechazó también su configuración), ni si la configuración declara su función."""
    conf = [c for c in dev.commands if c.get('parser') in CONFIG]
    if any(c.get('rejected') for c in conf) and all(c['status'] == 'source_error' for c in conf):
        return False
    palabras = cmd.lower().split()
    return any(c.get('rejected') and not (c.get('mistyped') or c.get('user_mode') or c in conf or _declarado(dev, c)) and
               len(c['command'].split()) == len(palabras) and
               all(a.startswith(b) for a, b in zip(palabras, c['command'].lower().split())) for c in dev.commands)


def visto_tras(dev, nodo):
    """True si en alguna configuración de EdgeOS o VyOS se ve algo posterior a ese nodo."""
    return any(cb.get('family') == 'edgeos' and cb.get('visto', '') > nodo for cb in dev.config_blocks)


def sin_final_edgeos(dev, check, nodos=TRAS_EDGEOS):
    """[(configuración, motivo)] de EdgeOS o VyOS si en ninguna se ve un nodo posterior al que busca la verificación: las
    enteras, a las que no se les ve el final, y las pedidas con filtro. De las cortadas ya avisa `incompletas`."""
    cbs = [cb for cb in dev.config_blocks if cb.get('family') == 'edgeos']
    if check not in nodos or visto_tras(dev, nodos[check]):
        return []
    return [(cb, FILTRADA if cb.get('filtered') else SIN_FINAL) for cb in cbs if cb.get('complete') or cb.get('filtered')]


def por_que(c):
    """Qué le falta a la salida, para la cobertura y para pedirla otra vez."""
    return FILTRADA if _solo_filtrada(c) else INCOMPLETAS.get(c['status'], INCOMPLETAS['truncated'])


def motivos(cmds):
    """Qué salida falta y por qué, sin repetir: ['show access-list: cut', ...]."""
    return sorted(set('%s: %s' % (sin_filtro(c)[:60], por_que(c)) for c in cmds))


def partes(dev, check, texto):
    """Los motivos de una verificación evaluada en parte, uno por salida, con los que `motivo` dejó en 'and N more'. Lo que
    se contó aparte (reglas, eventos o NAT sin leer) va entero, en uno más."""
    textos = tuple(': ' + x for x in list(INCOMPLETAS.values()) + [FILTRADA, SIN_FINAL])
    todos = texto[len(PARTE):].split('; ')
    out = set(x for x in todos if x.endswith(textos))
    if any(re.match(r'and \d+ more$', x) for x in todos):
        out |= set(motivos(incompletas(dev, check) + filtradas(dev, check) + aportan(dev, check)))
    aparte = [x for x in todos if x not in out and not re.match(r'and \d+ more$', x)]
    if aparte and not aparte[0].startswith(('no ', 'not ')):   # «no hay» no es algo que se arregle en el sitio
        out.add('; '.join(aparte))
    return sorted(out) or [texto[len(PARTE):]]


def motivo(cmds, otros=()):
    """El texto de la cobertura: tres motivos como máximo y cuántos faltan."""
    todos = motivos(cmds) + list(otros)
    return '; '.join(todos[:3]) + ('; and %d more' % (len(todos) - 3) if len(todos) > 3 else '')
