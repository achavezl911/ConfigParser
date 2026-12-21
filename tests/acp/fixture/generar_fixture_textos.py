# -*- coding: utf-8 -*-
"""Fixture sintético de los textos poco frecuentes del Excel de la ACP (1.6.1, EN-Q2): un "Access Control Policy
Report" con un nombre de objeto que htmldoc parte en dos líneas (en una regla y en un grupo), un valor partido que no
es un objeto, un objeto sin subsección, una regla fuera de la sección "Rules", nombres de regla que no son objetos y un
grupo cuyo tipo no se puede saber.

Todos los datos son inventados: nombres genéricos e IPs de documentación (RFC 5737).

Uso (requiere htmldoc; las pruebas usan el PDF ya generado):
    python tests/acp/fixture/generar_fixture_textos.py
"""

import os
import sys

AQUI = os.path.dirname(os.path.abspath(__file__))
if AQUI not in sys.path:
    sys.path.insert(0, AQUI)

import generar_fixture as G  # noqa: E402

DESTINO = os.path.join(AQUI, 'acp_textos.pdf')
LARGO = 'NET ' + ' '.join('LAB-SEGMENT-%02d' % i for i in range(1, 9))   # no cabe en una línea
PARTIDO = 'LAB ' + ' '.join('fragment-%02d' % i for i in range(1, 13))   # tampoco cabe, y no es un objeto


def cuerpo():
    regla = [('Action', 'Allow'), ('Source Zones', 'inside'), ('Destination Zones', 'outside'),
             ('Source Networks', [LARGO, 'NET-UNLISTED']), ('Destination Networks', 'any')]
    return '\n'.join([
        '<h1>Policy Information</h1>', G.tabla_kv([('Name', 'ACP-Texts'), ('Last Modified', '2026-11-30 10:15:00')]),
        '<h1>Device Targets</h1>', G.tabla_kv([('Device', 'lab-ftd-01')]),
        '<h1>Rules</h1>', '<h2>Mandatory</h2>', G.tabla_kv(regla, titulo='1:Wrapped-Name'),
        '<h1>Default Action</h1>', G.tabla_kv(G.DEFAULT),
        '<h1>Extra Section</h1>', G.tabla_kv([('Action', 'Block'), ('Source Networks', 'any')], titulo='2:Outside-Rules'),
        '<h1>Referenced Objects</h1>', G.tabla_kv([('LOOSE-OBJECT', '192.0.2.99')]),
        '<h2>Network</h2>', G.tabla_kv([(LARGO, '192.0.2.0/24'), ('NET-A', '198.51.100.0/24')]),
        '<h2>Security Zones</h2>', G.tabla_kv([('ZONE-LAB', PARTIDO)]),
        '<h2>Object Groups</h2>', G.tabla_kv([('GRP-WRAPPED', [LARGO, 'NET-A']), ('GRP-UNKNOWN', 'MEMBER-UNLISTED')])])


if __name__ == '__main__':
    G.generar('Access Control Policy Report', cuerpo(), DESTINO)
