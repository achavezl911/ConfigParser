# -*- coding: utf-8 -*-
"""Fixture sintético v2 (ConfigParser 1.1.0): PDF "Access Control Policy Report" para las verificaciones FW/FL.

Todos los datos son inventados: nombres genéricos e IPs de documentación (RFC 5737) o privadas. Las zonas usan los
nombres del mapa de muestra de Netcap (tests/netcap/samples/maps/zones_map.csv: IT_USERS=IT, OT_SCADA=OT,
OT_DMZ=OT-DMZ, OUTSIDE=EXTERNAL) y las redes, las de networks_map.csv.

Uso (requiere htmldoc; las pruebas usan los archivos ya generados):
    python tests/acp/fixture/generar_fixture_v2.py

Produce en tests/acp/fixture/v2/:
    acp_planta_v2.pdf     política ACP-Planta (versión más reciente, la que se evalúa)
    acp_planta_v1.pdf     política ACP-Planta (versión anterior: se reemplaza, D12)
    acp_oficinas.pdf      política ACP-Oficinas (acción por defecto permisiva, FW-09)
    acp_lab.pdf           política LAB-ACP del FTD de muestra lab-ftd-01 (la CLI gana, D13)
    eventos_fmc.csv       eventos de conexión sintéticos de los destinos de ACP-Planta

Los resultados esperados por verificación están en tests/acp/test_fase2.py (ESPERADO).
"""

import csv
import io
import os
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))
if AQUI not in sys.path:
    sys.path.insert(0, AQUI)

import generar_fixture as G  # noqa: E402

DESTINO = os.path.join(AQUI, 'v2')

CAMPOS = ['Action', 'Source Zones', 'Destination Zones', 'Source Networks', 'Destination Networks',
          'VLAN Tags', 'Users', 'Applications', 'Source Ports', 'Destination Ports', 'URLs',
          'Intrusion Policy', 'Variable Set', 'File Policy', 'Comments']
LOG = ['Log at Beginning of Connection', 'Log at End of Connection', 'Log File Events',
       'Send Events to Defense Center', 'Send Events to Syslog', 'Send Events to SNMP Trap']
IPS = 'Balanced Security and Connectivity'

# Registro: None = sin campos de registro (el FMC los omite); 'ED' = End + Defense Center; 'D' = solo Defense
# Center (no evaluable para FL-05); 'BD' = Beginning + Defense Center.
REGLAS_PLANTA = [
    ('Mandatory', 'Web-Usuarios', {
        'Action': ['Allow'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OUTSIDE'],
        'Source Networks': ['NET-USUARIOS'], 'Destination Ports': ['HTTPS'], 'Intrusion Policy': [IPS]}, 'ED'),
    ('Mandatory', 'Modbus-IT-OT', {
        'Action': ['Allow'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OT_SCADA'],
        'Source Networks': ['NET-USUARIOS'], 'Destination Networks': ['NET-PLC'], 'Destination Ports': ['MODBUS'],
        'Intrusion Policy': [IPS]}, 'D'),
    ('Mandatory', 'Telnet-DMZ-Planta', {
        'Action': ['Allow'], 'Source Zones': ['OT_DMZ'], 'Destination Zones': ['OT_SCADA'],
        'Source Networks': ['HOST-SALTO'], 'Destination Networks': ['NET-PLC'], 'Destination Ports': ['TELNET'],
        'Intrusion Policy': [IPS]}, 'D'),
    ('Mandatory', 'Monitor-Planta', {
        'Action': ['Monitor'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OT_SCADA']}, 'D'),
    ('Mandatory', 'AnyAny-IT-OT', {
        'Action': ['Allow'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OT_SCADA'],
        'Source Networks': ['any'], 'Destination Networks': ['any'], 'Intrusion Policy': [IPS]}, 'ED'),
    ('Mandatory', 'AnyAny-Usuarios-Identidad', {
        'Action': ['Allow'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OUTSIDE'],
        'Users': ['User:LAB/operador1'], 'URLs': ['www.example.com'], 'Intrusion Policy': [IPS]}, 'ED'),
    ('Mandatory', 'Historiador-FQDN', {
        'Action': ['Allow'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OT_SCADA'],
        'Destination Networks': ['FQDN-HISTORIADOR'], 'Intrusion Policy': [IPS]}, 'ED'),
    ('Mandatory', 'Sin-Registro-Permiso', {
        'Action': ['Allow'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OUTSIDE'],
        'Source Networks': ['NET-USUARIOS'], 'Destination Networks': ['HOST-EXTERNO'], 'Destination Ports': ['HTTP'],
        'Intrusion Policy': [IPS]}, None),
    ('Mandatory', 'Sin-IPS-DMZ', {
        'Action': ['Allow'], 'Source Zones': ['OT_DMZ'], 'Destination Zones': ['IT_USERS'],
        'Source Networks': ['HOST-SALTO'], 'Destination Networks': ['NET-USUARIOS'], 'Destination Ports': ['SSH']},
     'ED'),
    ('Default', 'Web-Usuarios-Copia', {
        'Action': ['Allow'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OUTSIDE'],
        'Source Networks': ['10.10.10.21'], 'Destination Ports': ['TCP (6):443'], 'Intrusion Policy': [IPS]}, 'D'),
    ('Default', 'Bloqueo-Conflicto', {
        'Action': ['Block'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OUTSIDE'],
        'Source Networks': ['NET-USUARIOS'], 'Destination Networks': ['198.51.100.0/24'],
        'Destination Ports': ['HTTPS']}, None),
    ('Default', 'Web-Otra-Zona', {
        'Action': ['Allow'], 'Source Zones': ['OT_DMZ'], 'Destination Zones': ['OUTSIDE'],
        'Source Networks': ['NET-USUARIOS'], 'Destination Ports': ['HTTPS'], 'Intrusion Policy': [IPS]}, 'D'),
    ('Default', 'Trust-Gestion', {
        'Action': ['Trust'], 'Source Zones': ['OT_SCADA'], 'Destination Zones': ['ZG-PLANTA'],
        'Source Networks': ['NET-PLC'], 'Destination Networks': ['RANGO-PLC'], 'Destination Ports': ['SSH']}, 'BD'),
    ('Default', 'Telnet-Viejo (disable)', {
        'Action': ['Allow'], 'Source Zones': ['OT_DMZ'], 'Destination Zones': ['OT_SCADA'],
        'Destination Networks': ['NET-PLC'], 'Destination Ports': ['TELNET']}, 'D'),
    ('Default', 'Telnet-Posterior', {
        'Action': ['Allow'], 'Source Zones': ['OT_DMZ'], 'Destination Zones': ['OT_SCADA'],
        'Source Networks': ['10.20.40.21'], 'Destination Networks': ['NET-PLC'], 'Destination Ports': ['TELNET'],
        'Intrusion Policy': [IPS]}, 'D'),
]
OBJETOS_PLANTA = [
    ('Network', [('NET-USUARIOS', ['10.10.10.0/24']), ('NET-PLC', ['10.20.30.0/24']),
                 ('HOST-SALTO', ['10.20.40.20']), ('HOST-EXTERNO', ['203.0.113.10']),
                 ('RANGO-PLC', ['10.20.30.10-10.20.30.20']), ('FQDN-HISTORIADOR', ['historiador.example.com'])]),
    ('Port', [('HTTPS', ['TCP (6)/443']), ('HTTP', ['TCP (6)/80']), ('SSH', ['TCP (6)/22']),
              ('TELNET', ['TCP (6)/23']), ('MODBUS', ['TCP (6)/502'])]),
    ('Object Groups', [('ZG-PLANTA', ['OT_SCADA'])]),
]

REGLAS_PLANTA_V1 = [
    ('Mandatory', 'Regla-Antigua-AnyAny', {
        'Action': ['Allow'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OT_SCADA'],
        'Source Networks': ['any'], 'Destination Networks': ['any']}, None),
]
OBJETOS_MIN = [('Network', [('NET-USUARIOS', ['10.10.10.0/24'])])]

REGLAS_OFICINAS = [
    ('Mandatory', 'Bloquear-Externos', {
        'Action': ['Block'], 'Source Zones': ['OUTSIDE'], 'Destination Zones': ['IT_USERS'],
        'Destination Networks': ['NET-USUARIOS']}, None),
]

REGLAS_LAB = [
    ('Mandatory', 'IT-to-OT-SCADA-ANY', {
        'Action': ['Allow'], 'Source Zones': ['IT_USERS'], 'Destination Zones': ['OT_SCADA'],
        'Source Networks': ['any'], 'Destination Networks': ['any']}, None),
]

POLITICAS = [
    ('acp_planta_v2.pdf', [('Name', 'ACP-Planta'), ('Description', 'Politica sintetica de planta'),
                           ('Domain', 'Global'), ('Last Modified', '2026-12-01 09:30:00')],
     [('Device', 'lab-ftd-11'), ('Device', 'lab-ftd-12')], REGLAS_PLANTA, OBJETOS_PLANTA,
     'Access Control: Block All Traffic'),
    ('acp_planta_v1.pdf', [('Name', 'ACP-Planta'), ('Description', 'Politica sintetica de planta'),
                           ('Domain', 'Global'), ('Last Modified', '2026-11-20 16:00:00')],
     [('Device', 'lab-ftd-11'), ('Device', 'lab-ftd-12')], REGLAS_PLANTA_V1, OBJETOS_MIN,
     'Access Control: Block All Traffic'),
    ('acp_oficinas.pdf', [('Name', 'ACP-Oficinas'), ('Description', 'Politica sintetica de oficinas'),
                          ('Domain', 'Global'), ('Last Modified', '2026-11-28 12:00:00')],
     [('Device', 'lab-ftd-13')], REGLAS_OFICINAS, OBJETOS_MIN,
     'Intrusion Prevention: Balanced Security and Connectivity'),
    ('acp_lab.pdf', [('Name', 'LAB-ACP'), ('Description', 'Politica del FTD de muestra'),
                     ('Domain', 'Global'), ('Last Modified', '2026-11-29 08:00:00')],
     [('Device', 'lab-ftd-01')], REGLAS_LAB, OBJETOS_MIN, 'Access Control: Block All Traffic'),
]

LOGS = {'ED': (LOG[1], LOG[3]), 'D': (LOG[3],), 'BD': (LOG[0], LOG[3])}

CSV_COLS = ['First Packet', 'Last Packet', 'Action', 'Reason', 'Initiator IP', 'Responder IP',
            'Source Port / ICMP Type', 'Destination Port / ICMP Code', 'Protocol', 'Application Protocol',
            'Ingress Security Zone', 'Egress Security Zone', 'Ingress Interface', 'Egress Interface',
            'Access Control Policy', 'Access Control Rule', 'Device', 'Initiator Bytes', 'Responder Bytes', 'Count']
# (primero, último, acción, origen, destino, puerto/proto, zona in, zona out, regla, equipo, conexiones)
EVENTOS = [
    ('2026-11-28 08:00:00', '2026-11-28 18:00:00', 'Allow', '10.10.10.21', '203.0.113.80', '443 (https) / tcp',
     'IT_USERS', 'OUTSIDE', 'Web-Usuarios', 'lab-ftd-11', 120),
    ('2026-11-28 09:00:00', '2026-11-29 09:00:00', 'Allow', '10.10.10.40', '10.20.30.50', '8080 / tcp',
     'IT_USERS', 'OT_SCADA', 'AnyAny-IT-OT', 'lab-ftd-11', 35),
    ('2026-11-29 10:00:00', '2026-11-29 11:00:00', 'Allow', '10.10.10.41', '10.20.30.60', '443 (https) / tcp',
     'IT_USERS', 'OT_SCADA', 'Historiador-FQDN', 'lab-ftd-12', 8),
    ('2026-11-29 12:00:00', '2026-11-30 07:00:00', 'Allow', '10.20.40.20', '10.10.10.21', '22 (ssh) / tcp',
     'OT_DMZ', 'IT_USERS', 'Sin-IPS-DMZ', 'lab-ftd-11', 4),
    ('2026-11-30 06:00:00', '2026-11-30 18:30:00', 'Trust', '10.20.30.10', '10.20.30.11', '22 (ssh) / tcp',
     'OT_SCADA', 'OT_SCADA', 'Trust-Gestion', 'lab-ftd-12', 2),
]


def cuerpo(politica, equipos, reglas, objetos, defecto):
    h = ['<h1>Policy Information</h1>', G.tabla_kv(politica), '<h1>Device Targets</h1>', G.tabla_kv(equipos),
         '<h1>Rules</h1>']
    cat = None
    for num, (categoria, nombre, campos, log) in enumerate(reglas, 1):
        if categoria != cat:
            h.append('<h2>%s</h2>' % G.e(categoria))
            cat = categoria
        filas = [(c, campos.get(c, [])) for c in CAMPOS]
        if log:
            for c in LOG:
                filas.append((c, ['Yes' if c in LOGS[log] else 'No']))
        h.append(G.tabla_kv(filas, titulo='%d:%s' % (num, nombre)))
    h += ['<h1>Default Action</h1>', G.tabla_kv([('Default Action', defecto)]), '<h1>Referenced Objects</h1>']
    for tipo, objs in objetos:
        h.append('<h2>%s</h2>' % G.e(tipo))
        h.append(G.tabla_kv(objs))
    return '\n'.join(h)


def eventos_csv():
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator='\r\n')
    w.writerow(CSV_COLS)
    for fs, ls, acc, src, dst, port, zi, zo, regla, equipo, n in EVENTOS:
        w.writerow([fs, ls, acc, '', src, dst, '50000', port, 'tcp (6)', '', zi, zo, 'Ethernet1/1', 'Ethernet1/2',
                    'ACP-Planta', regla, equipo, '1000', '2000', str(n)])
    return '﻿' + buf.getvalue()


def main():
    import shutil
    if not shutil.which('htmldoc'):
        sys.exit('htmldoc no está instalado.')
    os.makedirs(DESTINO, exist_ok=True)
    for archivo, pol, equipos, reglas, objetos, defecto in POLITICAS:
        G.generar('Access Control Policy Report', cuerpo(pol, equipos, reglas, objetos, defecto),
                  os.path.join(DESTINO, archivo))
    with open(os.path.join(DESTINO, 'eventos_fmc.csv'), 'w', encoding='utf-8', newline='') as fh:
        fh.write(eventos_csv())
    print('Fixture v2 generado en %s' % DESTINO)


if __name__ == '__main__':
    main()
