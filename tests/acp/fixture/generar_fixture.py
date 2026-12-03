# -*- coding: utf-8 -*-
"""Genera los PDF sintéticos de prueba del motor ACP con htmldoc (el generador de reportes del FMC).

Todos los datos son inventados: nombres de laboratorio e IPs de documentación (RFC 5737) o privadas.

Uso (requiere htmldoc; solo para regenerar los fixtures, las pruebas usan los PDF ya generados):
    python tests/acp/fixture/generar_fixture.py

Produce, junto a este script:
    acp_sintetico.pdf   "Access Control Policy Report" que el motor lee con validación CORRECTO
    nat_sintetico.pdf   "NAT Policy Report" (el motor lo rechaza)
"""

import html
import os
import shutil
import subprocess
import sys
import tempfile

AQUI = os.path.dirname(os.path.abspath(__file__))

POLITICA = [('Name', 'ACP-Laboratorio'),
            ('Description', 'Politica sintetica de pruebas'),
            ('Last Modified', '2026-11-30 10:15:00'),
            ('Inherited From', '')]
EQUIPOS = [('Device', 'lab-ftd-01'), ('Device', 'lab-ftd-02')]
CAMPOS = ['Action', 'Source Zones', 'Destination Zones', 'Source Networks', 'Destination Networks',
          'VLAN Tags', 'Users', 'Applications', 'Source Ports', 'Destination Ports', 'URLs',
          'Intrusion Policy', 'Variable Set', 'File Policy', 'Comments']
LOG = ['Log at Beginning of Connection', 'Log at End of Connection', 'Log File Events',
       'Send Events to Defense Center', 'Send Events to Syslog', 'Send Events to SNMP Trap']
REGLAS = [
    ('Mandatory', 'Permitir-Web', {
        'Action': ['Allow'], 'Source Zones': ['inside'], 'Destination Zones': ['outside'],
        'Source Networks': ['NET-LAB-USUARIOS', '10.10.10.21'], 'Destination Networks': ['any'],
        'Destination Ports': ['HTTPS', 'HTTP'], 'Intrusion Policy': ['Balanced Security and Connectivity'],
        'Variable Set': ['Default-Set']}, True),
    ('Mandatory', 'Servidores-DMZ', {
        'Action': ['Allow'], 'Source Zones': ['outside'], 'Destination Zones': ['dmz'],
        'Source Networks': ['any'], 'Destination Networks': ['HOST-WEB-DMZ', 'RANGO-DMZ'],
        'Destination Ports': ['HTTPS'], 'Comments': ['Publicacion del servidor web de laboratorio']}, True),
    ('Mandatory', 'Bloquear-Externos', {
        'Action': ['Block'], 'Source Zones': ['outside'], 'Destination Zones': ['inside'],
        'Source Networks': ['GRP-EXTERNOS'], 'Destination Networks': ['any']}, False),
    ('Default', 'Gestion-SSH', {
        'Action': ['Trust'], 'Source Zones': ['inside'], 'Destination Zones': ['inside'],
        'Source Networks': ['NET-GESTION'], 'Destination Networks': ['192.0.2.10-192.0.2.20'],
        'Destination Ports': ['SSH']}, True),
]
OBJETOS = [
    ('Network', [('NET-LAB-USUARIOS', ['10.10.10.0/24']), ('NET-GESTION', ['198.51.100.0/24']),
                 ('HOST-WEB-DMZ', ['203.0.113.10']), ('RANGO-DMZ', ['203.0.113.20-203.0.113.30']),
                 ('HOST-EXTERNO-1', ['192.0.2.50']), ('HOST-EXTERNO-2', ['192.0.2.51'])]),
    ('Port', [('HTTPS', ['TCP (6):443']), ('HTTP', ['TCP (6):80']), ('SSH', ['TCP (6):22'])]),
    ('Object Groups', [('GRP-EXTERNOS', ['HOST-EXTERNO-1', 'HOST-EXTERNO-2'])]),
]
VARIABLES = [('Default-Set', [('HOME_NET (Network)', '10.10.10.0/24,198.51.100.0/24'),
                              ('EXTERNAL_NET (Network)', '!${HOME_NET}')])]
DEFAULT = [('Default Action', 'Access Control: Block All Traffic')]

SOMBRA = '#E8E8E8'


def e(s):
    return html.escape(s, quote=True)


class Filas(object):
    """Filas con sombreado alterno (como el reporte del FMC)."""

    def __init__(self):
        self.n = 0

    def __call__(self, celdas):
        self.n += 1
        bg = ' bgcolor="%s"' % SOMBRA if self.n % 2 else ''
        return '<tr%s>%s</tr>' % (bg, ''.join('<td valign="top">%s</td>' % c for c in celdas))


def tabla_kv(filas, titulo=None):
    f = Filas()
    out = ['<table width="100%" border="0" cellpadding="2" cellspacing="0">']
    if titulo:
        out.append('<tr><th colspan="2" align="left">%s</th></tr>' % e(titulo))
    for k, v in filas:
        vals = v if isinstance(v, list) else [v]
        out.append(f([e(k), '<br>'.join(e(x) for x in vals)]))
    out.append('</table>')
    return '\n'.join(out)


def cuerpo_acp():
    h = []
    h.append('<h1>Policy Information</h1>')
    h.append(tabla_kv(POLITICA))
    h.append('<h1>Device Targets</h1>')
    h.append(tabla_kv(EQUIPOS))
    h.append('<h1>Rules</h1>')
    num = 0
    cat = None
    for categoria, nombre, campos, log in REGLAS:
        if categoria != cat:
            h.append('<h2>%s</h2>' % e(categoria))
            cat = categoria
        num += 1
        filas = []
        for c in CAMPOS:
            filas.append((c, campos.get(c, [])))
        if log:
            for c in LOG:
                filas.append((c, ['Yes' if c in (LOG[1], LOG[3]) else 'No']))
        h.append(tabla_kv(filas, titulo='%d:%s' % (num, nombre)))
    h.append('<h1>Default Action</h1>')
    h.append(tabla_kv(DEFAULT))
    h.append('<h1>Referenced Objects</h1>')
    for tipo, objs in OBJETOS:
        h.append('<h2>%s</h2>' % e(tipo))
        h.append(tabla_kv(objs))
    h.append('<h2>Variable Sets</h2>')
    f = Filas()
    t = ['<table width="100%" border="0" cellpadding="2" cellspacing="0">']
    for vset, vs in VARIABLES:
        for i, (var, val) in enumerate(vs):
            t.append(f([e(vset) if i == 0 else '', e(var), e(val)]))
    t.append('</table>')
    h.append('\n'.join(t))
    return '\n'.join(h)


def cuerpo_nat():
    return '\n'.join(['<h1>Policy Information</h1>', tabla_kv([('Name', 'NAT-Laboratorio')]),
                      '<h1>Rules</h1>', tabla_kv([('Original Source', '10.10.10.0/24'),
                                                  ('Translated Source', '203.0.113.5')], titulo='1:NAT-Salida')])


def generar(titulo, cuerpo, destino):
    tmp = tempfile.mkdtemp(prefix='fixture_acp_')
    try:
        portada = os.path.join(tmp, 'portada.html')
        body = os.path.join(tmp, 'cuerpo.html')
        with open(portada, 'w', encoding='utf-8') as fh:
            fh.write('<html><body><h1>%s</h1></body></html>' % e(titulo))
        with open(body, 'w', encoding='utf-8') as fh:
            fh.write('<html><head><meta charset="utf-8"><title>%s</title></head><body>%s</body></html>'
                     % (e(titulo), cuerpo))
        # rutas relativas (cwd=tmp): htmldoc escribe el nombre del HTML de entrada en el PDF
        cmd = ['htmldoc', '--book', '--titlefile', 'portada.html', '--toclevels', '3', '--toctitle', 'Table of Contents',
               '--header', '...', '--footer', '..1', '--tocheader', '...', '--tocfooter', '..i',
               '--no-numbered', '--fontsize', '8', '--headingfont', 'helvetica', '--bodyfont', 'helvetica',
               '--charset', 'iso-8859-1', '-f', os.path.abspath(destino), 'cuerpo.html']
        subprocess.run(cmd, check=True, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    if not shutil.which('htmldoc'):
        sys.exit('htmldoc no está instalado.')
    generar('Access Control Policy Report', cuerpo_acp(), os.path.join(AQUI, 'acp_sintetico.pdf'))
    generar('NAT Policy Report', cuerpo_nat(), os.path.join(AQUI, 'nat_sintetico.pdf'))
    print('Fixtures generados en %s' % AQUI)


if __name__ == '__main__':
    main()
