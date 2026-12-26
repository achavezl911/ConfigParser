# -*- coding: utf-8 -*-
"""Español visible (1.6.1, EN-C; DISENO_161_INGLES.md §3, riesgo 2), en modo informe.

Arma la entrega (tools/armar_entrega.py) en un directorio temporal y corre sus copias en ESCENARIOS: procesar,
comprobar y diagnostico en una corrida correcta y un caso de cada código de salida 1 a 4 (PRE-01 con un archivo
del producto alterado, CFG-01 con options.ini inválido, todos los fixtures de muestra, la fuga simulada de
tests/test_codigo3.py y la falla del cifrado simulada como en tests/test_cifrado_salida.py; los dos últimos, en
proceso, porque hace falta un parche). Con tools/buscar_espanol.py revisa las áreas de AREAS, escribe el detalle en
DETALLE (W-16: en una carpeta temporal propia) e imprime la tabla de conteos por área.

EN-D: el área aplicador, con el kit sintético de tests/kit_parche.py (necesita la base 1.6.0 de la historia de git;
sin ella el área se omite y el informe lo dice): la consola de un parche aplicado bien, de un error PAR (REVERTIR sin
nada que revertir, PAR-11), de la oferta de REPAIR rechazada y del uso sin argumentos; PATCH_INCOMPLETE_README.txt (lo
que el aplicador escribe para el operador) y las constantes de texto de ap_codigos (TEXTOS sigue en motivos). El
registro (patch_history/log.txt y apply_<fecha>.txt) se mide en diagnóstico: sus plantillas son las de
diagnose_templates.PLANTILLAS_REGISTRO (ap_plantillas.py, EN-G).

EN-F1: los textos fijos que el programa escribe dentro de una columna excluida (COLUMNAS_ENTRADA) no se ven al revisar
la salida; se cuentan aparte en el área reporte, tomados del código (tablas.TEXTOS_VALOR, los de value_sanitized de
mgmt_plane), con el origen «tablas.TEXTOS_VALOR/<clave>».

EN-F3: la lista cerrada VALORES_F3 (con CRUDO_F3 y META_F3) de los valores de enumeración en español del código de
fa13f23 se busca celda por celda en tables/*.csv y línea por línea en raw_sanitized/ y en los .meta.json, aunque esas
rutas estén en EXCLUIDAS; cuenta en el área reporte con el origen «valores_f3/...» y aparte en el informe.

EN-I: obligatoria. MAXIMO = 0: falla con cualquier coincidencia y con cualquier salida sin clasificar. En diagnóstico,
los huecos de identificador del producto (HUECOS_IDENTIFICADOR: ruta y función de la pila, ruta de un archivo) no se
revisan en las líneas que casan con una plantilla (sin_identificadores).

EN-Q3: lo que la lista corta del detector no ve. (1) Lista cerrada de nombres: cada tabla, columna, clave de los JSON
del paquete y estado de commands.csv y files.csv, partido por «_», usa solo palabras de PALABRAS_APROBADAS. (2) Textos
del código: ningún literal de motor/ ni de los guiones de la raíz trae una palabra de tools/palabras_160.txt, salvo en
las definiciones de EXCEPCIONES_CODIGO.

Qué no se revisa, por ruta o por columna y nunca por contenido: EXCLUIDAS (rutas de output/) y COLUMNAS_ENTRADA
(columnas del Excel y de las tablas de los .md con valores de la entrada). Un fixture cuyo nombre trae una marca
entra con otro nombre (RENOMBRAR): su nombre es un valor de la entrada que sale en la bitácora y en el reporte.

Ejecutar desde la raíz del repositorio:  python -m unittest tests.test_sin_espanol
"""

import ast
import collections
import contextlib
import csv
import glob
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
for _p in (RAIZ, os.path.join(RAIZ, 'tools'), os.path.join(RAIZ, 'parche', 'aplicador')):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ap_codigos  # noqa: E402
import armar_entrega as E  # noqa: E402
import buscar_espanol as B  # noqa: E402
import diagnose_templates as DP  # noqa: E402
from motor import cifrado as C  # noqa: E402
from motor import motivos  # noqa: E402
from motor import orquestador as O  # noqa: E402
from motor import traza as TR  # noqa: E402
from motor.netcap import segmentacion  # noqa: E402
from motor.netcap import tablas as TB  # noqa: E402
from motor.netcap.esquema import TABLE_COLUMNS  # noqa: E402
from motor.netcap.salidas import xlsx as X  # noqa: E402
from tests.test_cifrado import generar  # noqa: E402
from tests.test_codigo3 import VALOR, captura, deja_pasar  # noqa: E402
from tests import kit_parche as K  # noqa: E402

MAXIMO = 0   # EN-I: cualquier coincidencia falla
DETALLE = 'espanol_visible.txt'   # W-16: en una carpeta temporal propia de cada corrida (se borra si la prueba pasa)
AREAS = ('consola', 'motivos', 'lanzadores', 'aplicador', 'netcap', 'reporte', 'diagnóstico', 'configuración',
         'documentos')
MUESTRAS = os.path.join(HERE, 'netcap', 'samples', 'inputs')
LIMPIAS = ('01_ftd_lab-ftd-01.txt', '08_fmc_connection_events_lab-ftd-01.csv')
# EN-E: dos versiones de la misma política ACP (una reemplazada y otra evaluada): consola y files.csv de ACP
ACP_PDF = tuple(os.path.join(HERE, 'acp', 'fixture', 'v2', n) for n in ('acp_planta_v1.pdf', 'acp_planta_v2.pdf'))
RENOMBRAR = {'25_v123_lab-sw-42_copia.txt': '25_v123_lab-sw-42_dup.txt'}

LANZADORES = ('process.cmd', 'process.sh', 'check.cmd', 'check.sh', 'diagnose.cmd', 'diagnose.sh',
              'parche/APPLY_PATCH.cmd', 'parche/apply_patch.sh')
DOCUMENTOS = ('README.txt', 'docs/GUIA_CAMPO.md', 'docs/CIFRADO.md', 'docs/CONSTANCIA_CIFRADO.txt',
              'parche/PARCHE.plantilla.txt', 'README.md')
DOCUMENTOS_KIT = ('CAPTURE_COMMANDS.txt',)   # generado al armar la entrega (de COMMAND_CATALOG)

# Salidas de output/ que se revisan: (patrón de la ruta relativa al kit, área, lector)
REVISADAS = (
    (r'(^|/)export/tables/files\.csv$', 'netcap', 'files'),
    (r'(^|/)local_only/run\.log$', 'netcap', 'texto'),
    (r'(^|/)export/missing_commands\.txt$', 'netcap', 'texto'),
    (r'(^|/)export/report\.html$', 'reporte', 'html'),
    (r'(^|/)export/(.+/)?[^/]+\.md$', 'reporte', 'md'),
    (r'(^|/)export/[^/]+\.xlsx$', 'reporte', 'xlsx'),
    (r'(^|/)export/acp/[^/]+\.xlsx$', 'reporte', 'xlsx'),   # EN-I: Excel de ACP por política
    (r'(^|/)local_only/trace\.txt$', 'diagnóstico', 'texto'),
    (r'^output/last_error\.txt$', 'diagnóstico', 'texto'),
    (r'^output/diagnose_[^/]+/diagnostic\.txt$', 'diagnóstico', 'texto'),
)
EXCLUIDAS = (   # (patrón, motivo): lo que no se revisa de output/
    (r'(^|/)export/(configs_sanitized|raw_sanitized)/', 'copia saneada de la entrada'),
    (r'(^|/)export/tables/[^/]+\.csv$', 'tablas CSV salvo files.csv (los mismos datos que las hojas del Excel)'),
    (r'(^|/)export/diagrams/', 'diagramas DOT (fuera del encargo)'),
    (r'(^|/)export/manifest\.json$', 'manifiesto (para máquinas)'),
    (r'(^|/)export\.zip(\.age)?(\.sha256)?$', 'zip de export/ (mismo contenido) y su huella'),
    (r'(^|/)local_only/console\.txt$', 'copia de la consola (ya contada en consola)'),
    (r'(^|/)local_only/(pseudonym_map\.csv|file_map\.txt)$', 'correspondencia con valores de la entrada'),
    (r'^output/pseudonym_key\.txt$', 'llave de seudónimos'),
    (r'^output/diagnose_[^/]+/diagnostic\.zip(\.age)?$', 'zip del diagnóstico (mismo diagnostic.txt)'),
    (r'^output/check_[^/]+/synthetic_input/', 'captura sintética de comprobar (es su entrada)'),
)
# Columnas (clave CSV) con valores de la entrada: no se revisan sus celdas (el encabezado sí). '*' = en toda tabla.
COLUMNAS_ENTRADA = {
    '*': ('device_id', 'hostname', 'file', 'devices', 'evidence', 'evidence_ref', 'value_sanitized', 'line'),
    'devices': ('last_reload_reason', 'rom_version'),   # EN-I: rom_version, tal como la da el equipo
    'commands': ('command',),   # EN-I: el comando tal como se tecleó (abreviado incluido)
    'interfaces': ('nameif_or_zone', 'description'),
    'inventory_components': ('name', 'descr'),
    'neighbors': ('remote_name',),
    'acl_entries': ('rule_name',),
    'policy_rules': ('rule_name',),
    'objects': ('name',),
    'vlans': ('name',),
    'pf_state_stats': ('name',),
    'failover_events': ('reason',),
    'rancid_inventory': ('host', 'comment'),
}
# En los .md no se sabe la tabla: las mismas claves por su nombre, salvo reason (en los .md es texto nuestro)
COLUMNAS_MD = frozenset(k for v in COLUMNAS_ENTRADA.values() for k in v) - {'reason'}
# EN-F3: lista cerrada de los valores de enumeración en español que el código de fa13f23 escribía como valor en las
# tablas (CSV, y con ellas el Excel y los .md), en raw_sanitized/ y en los .meta.json. buscar_espanol no los marca
# (snake_case, palabras sueltas); se cuentan aparte, celda por celda o línea por línea, con el origen
# «valores_f3/<tabla>.<columna>», «valores_f3/raw_sanitized» o «valores_f3/meta.json». Una cadena es valor exacto;
# un re.Pattern se busca dentro de la celda o de la línea.
_P = re.compile
VALORES_F3 = {
    ('ip_inventory', 'type'): ('red',),
    ('ip_inventory', 'role'): ('interfaz', 'secundaria', 'red_conectada', 'gestion', 'vecino', 'red_enrutada', 'vpn_par',
                               'red_remota_vpn', 'servicio_gestion', 'nat_traducida', 'objeto', 'objeto_acp',
                               'flujo_origen', 'flujo_destino'),
    ('ip_inventory', 'detail'): (_P(r'^\d+ conexiones en \d+ flujos?$'),),
    ('ip_inventory', 'vrf'): ('config_estatica',),
    ('routes', 'table'): ('config_estatica',),
    ('routes', 'data_source'): ('ejecucion',),
    ('nat_rules', 'data_source'): ('ejecucion',),
    ('nat_rules', 'translated'): ('interfaz',),
    ('redactions', 'classification'): ('secreto', 'referencia_archivo', 'valor_fijo', 'bloque_publico'),
    ('commands', 'status'): ('error_en_fuente', 'vacio_esperado'),
    ('commands', 'command'): ('(sin prompt)',),
    ('route_lookups', 'result'): ('encontrada', 'no en tabla'),
    ('route_lookups', 'next_hop'): ('conectada',),
    ('bgp_rib', 'status'): ('no en tabla',),
    ('units', 'unit'): ('procesador actual', 'procesador par', 'unidad local', 'unidad par'),
    ('units', 'ha_role'): ('actual', 'par'),
    ('units', 'ha_source'): ('salida', _P(r'(^|; )(rol|estado): ')),
    ('changes', 'category'): ('equipos', 'rutas', 'vecinos', 'hallazgos'),
    ('neighbors', 'capabilities'): (_P(r'\(habilitadas: '),),
    ('neighbors', 'neighbor_id'): (_P(r'^grupo \S+$'),),
    ('neighbors', 'remote_name'): (_P(r'^activo='),),
    ('ntp_associations', 'status'): ('habilitado', 'deshabilitado'),
    ('segmentation_matrix', 'src'): ('(sin zona)',),
    ('segmentation_matrix', 'dst'): ('(sin zona)',),
    ('segmentation_matrix', 'rules'): (_P(r'\(aciertos='),),
    ('policy_rules', 'src_networks'): (_P(r'(^|;)objeto(;|$)'),),
    ('policy_rules', 'dst_networks'): (_P(r'(^|;)objeto(;|$)'),),
    ('mgmt_plane', 'value_sanitized'): (_P(r'\b(texto_claro|tipo_\d+)\b'), 'SSH habilitado (config.xml)'),
    ('findings', 'description'): (_P(r'\(storage: [^)]*\b(texto_claro|tipo_\d+)\b'),),
    ('finding_items', 'description'): (_P(r'\(storage: [^)]*\b(texto_claro|tipo_\d+)\b'),),
    ('devices', 'lifecycle'): (_P(r'(^|; )modelo '),),
}
CRUDO_F3 = (_P(r'^# .*, líneas \d+-\d+ - comando: '), _P(r'^# <bloque omitido: '), _P(r'el comando (muestra|puede mostrar) secretos'),
            _P(r'sección de show tech-support sin parser'), _P(r'<REDACTED:candidato>'))
META_F3 = (_P(r'<REDACTED:tipo>'),)


# EN-Q3: las palabras de los nombres que ve quien lee el paquete (tablas, columnas, claves de los JSON y estados). Único
# lugar. Una palabra nueva se agrega solo si es inglés, una sigla o una abreviatura del campo.
PALABRAS_APROBADAS = frozenset("""
    a abr acl acp action ad address addresses adjacent admin adv advertised after age alarms align alignment
    ambiguous app applied area areas arguments arp artifact as asbr associations attached auth b basis before
    begin best bgp blocks border bps bridge by bytes c candidate capabilities captured carri category certificates
    change changes channel channels check checked checks classification clock code col command commands comment
    complete components condition confidence config configs configuration connections control corrupted cost
    counts coverage critical cross csv current data dbm dc decoded descr description destination detail device
    devices direction discards domain domains drops dst duplex duplicate ecmp edges empty enabled encoding end
    endings engine entries err errno error errors established evaluated events evidence excess expected external
    externals failover fcs file files filter finding findings first flows fmc format forward from giants ha high
    hitcnt hits hop host hostname id if ignored image images in inactive include index informational initiator
    input inputs interface interfaces interval inventory ip ips ipv4 ipv6 is item items key kind last late len level
    license lifecycle lina line lines link links local locprf log lookups low lsa lsdb ma mac management manager
    manuf mapped marker mask matches matrix max mb media medium members memory message method metric mgmt mode model
    most multi name nameif nat native nbr neighbor neighbors netcap network networks next no note notification ntp
    object objects occurrences offset omitted only oper or order origin original ospf out outputs outside
    overflow overhead overwrite parsed parser passive path patterns peer peers pf pid plane platform policy port
    ports prefix prefixes prio priority process product profile protected protocol pseudo pseudonymize query
    rancid rate raw rcv rd reach real reason received recommendation records redaction redactions ref reference
    register registry reload remote replicates reset resolved responder result rib role rom root route router
    routers routes row rule rules run runts rx s sanitized saved scan scanned script scrubbed secondary secret section
    security seen segmentation selected sen seq serial serials server services session sessions severity sha256
    shadowed short single size skipped sn source span speed src standby start state stats status stp stratum
    stub subnets summary sw synced table tag tags tech temperature time to too tool topology total transceivers
    translate translated truncated tx type types undersize unit units unparsed unsaved unsupported untranslate uptime
    use used utc v validated value values vendor version versions via vid vip vlan vlans voltage vpn vrf vrfs weak
    weight xmit zone zones
    tunnel tunnels overlay underlay protection
""".split())
AYUDA_NOMBRES = ('Palabras que no están aprobadas. Si son inglés (o una sigla), agréguelas a PALABRAS_APROBADAS en '
                 'tests/test_sin_espanol.py; si son español, cambie el nombre: ')
AYUDA_CODIGO = ('Textos del código con palabras de la 1.6.0 en español. Tradúzcalos; si el texto ya es inglés, borre la '
                'palabra de tools/palabras_160.txt: ')
ESTADOS_ARCHIVO = {'parsed', 'error', 'skipped_duplicate', 'skipped_unsupported', 'skipped_protected', 'skipped_corrupted'}
ESTADOS_COMANDO = {'parsed', 'unparsed', 'truncated', 'empty', 'expected_empty', 'control', 'tech_section',
                   'source_error', 'parser_error'}
# Literales que se quedan en español (15 definiciones): {archivo: (definiciones de primer nivel o None = todo, motivo)}
EXCEPCIONES_CODIGO = {
    'motor/fmc_acp.py': ((
        'RuleDiff', '_diff_rule_pair', 'compare_reports', 'build_compare_workbook', 'run_compare', '_HOW_NORM',
        '_KIND_STYLE', 'process', 'run', 'main', 'gui_mode', 'path_warning'),
        'comparación de dos reportes, línea de comandos y ventanas de fmc_acp.py: uso de desarrollo'),
    'motor/netcap/cli.py': (('build_arg_parser',), 'netcap_parser.py --help: uso de desarrollo'),
    'motor/netcap/selftest.py': (None, '--selftest: uso de desarrollo'),
    'motor/netcap/comparacion.py': (('LEGACY_PATTERNS',), 'valores de la 1.6.0 que --diff traduce al leer'),
    'motor/netcap/redaccion/contexto.py': (('RAICES', 'DEBILES', 'TEXTO_PAR_RE', 'PROPIAS', '_PISTAS'),
                                           'palabras que anuncian una clave en una nota en español: se leen, no se escriben'),
    'motor/netcap/redaccion/candidatos.py': (('SEPARADO_RE',), 'lo mismo, para el segundo reconocedor'),
}
# Los textos que EN-Q2 corrigió (DISENO_161_COLUMNAS.md §1.2 y §7), como salían antes
TEXTOS_VIEJOS = (
    'EtherNet/IP E/S',   # 180-A
    'evaluada', 'Grupo de %s (inferido)', 'Grupo (tipo no determinado)', 'regla %s, %s: "%s"', 'objeto %s: "%s"', 'objeto ',
    '%s (reglas %s)', 'Objeto', '(sección no identificada)', 'Sí', 'xref no clásica en %d', 'no hay "startxref"',
    'xref corrupta', 'entrada xref inválida', 'xref sin avance', 'trailer inválido', 'error_parser',
    '(respaldo RANCID: %s)', 'pf regla %d', 'show ip bgp neighbors <ip-del-vecino> advertised-routes', 'usuario %s',
    'red %s', 'red DR %s', 'trunk (permitidas %s)', 'comunidad SNMP (security=%s)', '(incompleta)', 'incompleta',
    'permanente', 'activa', 'deshabilitada', 'dominio %s', 'redundancia %s', 'hitcnt padre=%s, suma ACE=%s',
    '<dc:title>Extracción de Access Control Policy (FMC)</dc:title>', '<div class="aviso %s" id="aviso-ip">',
)


def sin_aprobar(nombres):
    """Los nombres con alguna palabra fuera de PALABRAS_APROBADAS: ['nombre (palabra, ...)']."""
    out = []
    for n in sorted(set(nombres)):
        malas = [p for p in n.lower().split('_') if p and p not in PALABRAS_APROBADAS]
        if malas:
            out.append('%s (%s)' % (n, ', '.join(malas)))
    return out


def claves_json(dato):
    """Todas las claves de un JSON, a cualquier profundidad, sin las que son nombres de tabla (counts del manifiesto) ni
    rutas del programa (product_files_sha256)."""
    if isinstance(dato, dict):
        out = set(k for k in dato if k not in TABLE_COLUMNS and not k.endswith('.py'))
        return out.union(*[claves_json(v) for v in dato.values()])
    if isinstance(dato, list):
        return set().union(*[claves_json(v) for v in dato])
    return set()


def modulos():
    """Rutas (con /) de los módulos de motor/ y de los guiones de la raíz."""
    rutas = glob.glob(os.path.join(RAIZ, 'motor', '**', '*.py'), recursive=True) + glob.glob(os.path.join(RAIZ, '*.py'))
    return sorted(os.path.relpath(r, RAIZ).replace(os.sep, '/') for r in rutas)


def estados_del_codigo():
    """Los estados que el código de motor/ puede asignar: los literales de cada asignación a «x.status» (también en una
    tupla), a la variable «status» de segmentacion.py (commands.csv) y el 'status' que devuelve ManejadorACP."""
    out = set()

    def textos(nodo):
        out.update(n.value for n in ast.walk(nodo) if isinstance(n, ast.Constant) and isinstance(n.value, str))
    for rel in modulos():
        for n in ast.walk(ast.parse(_leer(os.path.join(RAIZ, rel)))):
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    pares = [(t, n.value)]
                    if isinstance(t, ast.Tuple) and isinstance(n.value, ast.Tuple):
                        pares = zip(t.elts, n.value.elts)
                    for destino, valor in pares:
                        if getattr(destino, 'attr', '') == 'status' or (
                                getattr(destino, 'id', '') == 'status' and rel.endswith('/segmentacion.py')):
                            textos(valor)
            elif isinstance(n, ast.Dict) and rel == 'motor/manejador_acp.py':
                for k, v in zip(n.keys, n.values):
                    if getattr(k, 'value', '') == 'status':
                        textos(v)
    return out - {''}


def _coincide(valor, especificaciones):
    return any(valor == e if isinstance(e, str) else e.search(valor) for e in especificaciones)


def valores_f3(rel, texto, origen):
    """Coincidencias de VALORES_F3, CRUDO_F3 y META_F3 en un archivo de export/ (rel: ruta relativa)."""
    out = []
    m = re.search(r'(?:^|/)export/tables/([^/]+)\.csv$', rel)
    if m:
        cols = dict((c, v) for (t, c), v in VALORES_F3.items() if t == m.group(1))
        for n, fila in enumerate(csv.DictReader(io.StringIO(texto)), 2):
            for c, esp in cols.items():
                if _coincide(fila.get(c) or '', esp):
                    out.append(B.Coincidencia('reporte', 'valores_f3/%s.%s · %s' % (m.group(1), c, origen), n,
                                              fila[c][:40]))
        return out
    if re.search(r'(?:^|/)export/raw_sanitized/', rel):
        esp, cual = CRUDO_F3, 'raw_sanitized'
    elif re.search(r'(?:^|/)export/configs_sanitized/[^/]+\.meta\.json$', rel):
        esp, cual = META_F3, 'meta.json'
    else:
        return out
    for n, linea in enumerate(texto.split('\n'), 1):
        if _coincide(linea, esp) and (cual == 'meta.json' or linea.startswith('# ') or 'REDACTED' in linea):
            out.append(B.Coincidencia('reporte', 'valores_f3/%s · %s' % (cual, origen), n, linea[:40]))
    return out


_HOJAS = {}
for _hoja, _tabla in X.XLSX_SHEETS:
    _HOJAS[_hoja] = _HOJAS[_hoja[:26]] = _tabla
for _tabla in TABLE_COLUMNS:
    _HOJAS.setdefault(_tabla[:31], _tabla)
_ETIQUETAS = collections.defaultdict(set)
for _cols in TABLE_COLUMNS.values():
    for _c in _cols:
        _ETIQUETAS[X.column_label(_c)].add(_c)


def columnas_excluidas(hoja, encabezados):
    """Índices de las columnas de una hoja del Excel cuyas celdas no se revisan (COLUMNAS_ENTRADA)."""
    tabla = _HOJAS.get(hoja) or _HOJAS.get(re.sub(r' \d+$', '', hoja))
    excl = set(COLUMNAS_ENTRADA['*']) | set(COLUMNAS_ENTRADA.get(tabla, ()))
    if tabla in TABLE_COLUMNS:
        return [j for j, k in enumerate(TABLE_COLUMNS[tabla]) if k in excl]
    return [j for j, h in enumerate(encabezados) if _ETIQUETAS.get(h, set()) & set(COLUMNAS_ENTRADA['*'])]


def _sin_huecos(texto):
    return re.sub(r'\{[a-z_]+\}|%[sd]', ' ', texto)


# EN-I: en las líneas de diagnóstico que casan con una plantilla (traza, último error, paquete y registro del
# aplicador), los huecos de identificador del producto (la ruta y la función de un marco de la pila, la ruta de un
# archivo del producto) no se revisan: se excluyen por el tipo del hueco, nunca por su contenido.
HUECOS_IDENTIFICADOR = ('ruta', 'funcion')
_PLANTILLAS_DIAG = tuple((p, TR.HUECOS) for _n, p in TR.PLANTILLAS + TR.PLANTILLAS_ULTIMO) + \
    tuple((p, DP.HUECOS) for _n, p in DP.PLANTILLAS + DP.PLANTILLAS_REGISTRO)
_RX_DIAG = []
for _p, _h in _PLANTILLAS_DIAG:
    _partes = re.split(r'\{([a-z_0-9]+)\}', _p)
    if set(_partes[1::2]) & set(HUECOS_IDENTIFICADOR):
        _RX_DIAG.append((re.compile(''.join(re.escape(x) if i % 2 == 0 else '(%s)' % _h[x]
                                            for i, x in enumerate(_partes)) + r'\Z'), _partes[1::2]))


def sin_identificadores(pares, contador=None):
    """[(línea, texto)] con los huecos de HUECOS_IDENTIFICADOR en blanco donde la línea casa con una plantilla."""
    out = []
    for n, texto in pares:
        for rx, huecos in _RX_DIAG:
            m = rx.match(texto)
            if m:
                tramos = [m.span(i) for i, h in enumerate(huecos, 1) if h in HUECOS_IDENTIFICADOR]
                for a, b in reversed(tramos):
                    texto = texto[:a] + ' ' + texto[b:]
                if contador is not None:
                    contador[0] += len(tramos)
                break
        out.append((n, texto))
    return out


def _leer(ruta):
    return B.leer(ruta)


class Medicion(object):
    """Arma la entrega, corre los escenarios y junta las coincidencias."""

    def __init__(self, base):
        self.base = base
        self.detalle = os.path.join(base, DETALLE)   # test_informe lo cambia a su carpeta propia
        zpath = E.armar(os.path.join(base, 'dist'))[0]
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(os.path.join(base, 'limpio'))
        self.nombre = os.path.splitext(os.path.basename(zpath))[0]
        self.limpio = os.path.join(base, 'limpio', self.nombre)
        self.todas = []
        self.codigos = []
        self.kits = []
        self.sin_clasificar = set()
        self.excluidas = collections.Counter()
        self.sin_aplicador = None
        self.claves = set()    # EN-Q3: claves de los JSON del paquete
        self.estados = set()   # EN-Q3: estados de commands.csv y files.csv
        self.f3 = []   # EN-F3: coincidencias de VALORES_F3, CRUDO_F3 y META_F3
        self.identificadores = [0]   # EN-I: huecos de identificador en blanco (sin_identificadores)

    def agregar(self, pares, area, origen):
        self.todas.extend(B.buscar(pares, area, origen))

    # --- escenarios -------------------------------------------------------------------------------------------

    def kit(self, escenario, entrada=()):
        raiz = os.path.join(self.base, escenario, self.nombre)
        shutil.copytree(self.limpio, raiz)
        os.makedirs(os.path.join(raiz, 'input'), exist_ok=True)
        for n in entrada:
            shutil.copy(os.path.join(MUESTRAS, n), os.path.join(raiz, 'input', RENOMBRAR.get(n, n)))
        self.kits.append((escenario, raiz))
        return raiz

    def correr(self, escenario, raiz, comando):
        env = dict(os.environ, PYTHONIOENCODING='utf-8')
        r = subprocess.run([sys.executable, '-I', '-B', os.path.join(raiz, comando + '.py')], cwd=self.base,
                           env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=600)
        return self.consola(escenario, comando, r.returncode, r.stdout.decode('utf-8', 'replace'),
                            r.stderr.decode('utf-8', 'replace'))

    def en_proceso(self, escenario, raiz, *parches):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as pila:
            for p in parches:
                pila.enter_context(p)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                codigo = O.main(raiz)
        return self.consola(escenario, 'process', codigo, out.getvalue(), err.getvalue())

    def consola(self, escenario, comando, codigo, out, err):
        self.codigos.append((escenario, comando, codigo))
        for flujo, texto in (('stdout', out), ('stderr', err)):
            self.agregar(B.textos_lineas(texto), 'consola', '%s/%s:%s' % (escenario, comando, flujo))
        return codigo

    def escenarios(self):
        raiz = self.kit('correcta', LIMPIAS)
        yield 'correcta', [self.correr('correcta', raiz, c) for c in ('process', 'check', 'diagnose')], \
            [0, 0, 0]
        raiz = self.kit('pre')
        with open(os.path.join(raiz, 'motor', 'marca.py'), 'a', encoding='utf-8') as fh:
            fh.write('# alterado\n')
        yield 'pre', [self.correr('pre', raiz, c) for c in ('process', 'check', 'diagnose')], [1, 1, 0]
        raiz = self.kit('cfg', LIMPIAS)
        with open(os.path.join(raiz, 'config', 'options.ini'), 'w', encoding='utf-8') as fh:
            fh.write('[general\nx = 1\n')
        yield 'cfg', [self.correr('cfg', raiz, c) for c in ('process', 'check')], [1, 1]
        raiz = self.kit('codigo2', sorted(os.listdir(MUESTRAS)))
        yield 'codigo2', [self.correr('codigo2', raiz, c) for c in ('process', 'diagnose')], [2, 0]
        raiz = self.kit('acp', LIMPIAS)
        for pdf in ACP_PDF:
            shutil.copy(pdf, os.path.join(raiz, 'input'))
        yield 'acp', [self.correr('acp', raiz, 'process')], [0]
        raiz = self.kit('codigo3', LIMPIAS[:1])
        with open(os.path.join(raiz, 'input', 'c3_lab-c3-a.txt'), 'w', encoding='utf-8') as fh:
            fh.write(captura('lab-c3-a', VALOR))
        yield 'codigo3', [self.en_proceso('codigo3', raiz, mock.patch.object(
            segmentacion, 'raw_candidate_redact', deja_pasar))], [3]
        raiz = self.kit('codigo4', LIMPIAS)
        with open(os.path.join(raiz, 'config', 'age_recipients.txt'), 'w', encoding='utf-8') as fh:
            fh.write('# destinatarios sintéticos\n\n' + ''.join(generar()[1] + '\n' for _ in range(2)))
        real = C.verificar_archivo

        def alterar_y_verificar(ruta, llave, sha):   # el disco devuelve un byte distinto (código 4)
            with open(ruta, 'r+b') as fh:
                fh.seek(-20, os.SEEK_END)
                b = fh.read(1)
                fh.seek(-20, os.SEEK_END)
                fh.write(bytes((b[0] ^ 1,)))
            return real(ruta, llave, sha)
        yield 'codigo4', [self.en_proceso('codigo4', raiz, mock.patch(
            'motor.cifrado.verificar_archivo', side_effect=alterar_y_verificar))], [4]

    # --- aplicador (EN-D) ---------------------------------------------------------------------------------------

    def aplicador(self):
        """Corre el aplicador sobre copias del kit sintético de kit_parche y mide su consola, el LEEME y el registro.
        Devuelve [(escenario, código, esperado)]."""
        self.sin_aplicador = K.sin_historia()
        if self.sin_aplicador:
            return []
        plantilla = K.Plantilla()
        try:
            return self._aplicador(plantilla)
        finally:
            plantilla.borrar()

    def _aplicador(self, plantilla):
        resultados = []
        leeme = []

        def guardar_leeme(sentido, punto):   # el LEEME existe desde el final del paso 3 hasta el cierre
            if punto == 'paso4' and not leeme:
                leeme.append(_leer(os.path.join(kit, K.LEEME)))
        kit = plantilla.nuevo_kit()
        resultados.append(self._parche('aplicado', kit, 0, gancho=guardar_leeme))
        self.agregar(B.textos_lineas(leeme[0] if leeme else ''), 'aplicador', 'aplicado/' + K.LEEME)
        kit = plantilla.nuevo_kit()
        resultados.append(self._parche('par11', kit, 1, accion='revertir'))
        kit = plantilla.nuevo_kit()
        with open(os.path.join(kit, 'motor', 'previa.py'), 'ab') as fh:
            fh.write(b'# alterado\n')
        resultados.append(self._parche('repair_rechazado', kit, 1, respuestas={'REPAIR': 'no'}))
        resultados.append(self._parche('uso', kit, 1, registro=False, argv=['ninguna']))
        for nombre, valor in sorted(vars(ap_codigos).items()):
            if nombre in ('CATALOGO', 'DESCRIPCION', 'TEXTOS', 'AVISOS') or nombre.startswith('_'):
                continue
            if isinstance(valor, str):
                self.agregar([(1, _sin_huecos(valor))], 'aplicador', 'ap_codigos.' + nombre)
            elif isinstance(valor, dict):
                for clave, texto in sorted(valor.items()):
                    self.agregar([(1, _sin_huecos(texto))], 'aplicador', 'ap_codigos.%s/%s' % (nombre, clave))
        return resultados

    def _parche(self, escenario, kit, esperado, accion='aplicar', registro=True, **kw):
        codigo, texto = K.aplicar(accion, kit, **kw)
        self.codigos.append(('aplicador', escenario, codigo))
        self.agregar(B.textos_lineas(texto), 'aplicador', 'aplicador/%s:consola' % escenario)
        hist = os.path.join(kit, 'patch_history')
        for n in sorted(os.listdir(hist)) if registro and os.path.isdir(hist) else []:
            if n.endswith('.txt'):
                origen = 'aplicador/%s:patch_history/%s' % (escenario, re.sub(r'\d{8}_\d{6}', '<fecha>', n))
                self.agregar(sin_identificadores(B.textos_lineas(_leer(os.path.join(hist, n))), self.identificadores),
                             'diagnóstico', origen)
        return escenario, codigo, esperado

    # --- salidas ----------------------------------------------------------------------------------------------

    def salidas(self, escenario, raiz):
        base = os.path.join(raiz, 'output')
        for d, _subdirs, archivos in os.walk(base):
            for a in archivos:
                ruta = os.path.join(d, a)
                rel = os.path.relpath(ruta, raiz).replace(os.sep, '/')
                origen = '%s/%s' % (escenario, re.sub(r'\d{8}[_-]\d{6}', '<fecha>', rel))
                if re.search(r'(^|/)export/(tables/[^/]+\.csv$|raw_sanitized/|configs_sanitized/[^/]+\.meta\.json$)', rel):
                    f3 = valores_f3(rel, _leer(ruta), origen)   # EN-F3: lista cerrada, también en rutas excluidas
                    self.f3 += f3
                    self.todas += f3
                if re.search(r'(^|/)export/(manifest\.json|configs_sanitized/[^/]+\.meta\.json)$', rel):
                    self.claves |= claves_json(json.loads(_leer(ruta)))
                elif re.search(r'(^|/)export/tables/(commands|files)\.csv$', rel):
                    self.estados |= set(f['status'] for f in csv.DictReader(io.StringIO(_leer(ruta))))
                regla = next((r for r in REVISADAS if re.search(r[0], rel)), None)
                if regla is None:
                    motivo = next((m for p, m in EXCLUIDAS if re.search(p, rel)), None)
                    if motivo:
                        self.excluidas[motivo] += 1
                    else:
                        self.sin_clasificar.add(re.sub(r'\d{8}[_-]\d{6}', '<fecha>', rel))
                    continue
                _patron, area, lector = regla
                if lector == 'xlsx':
                    with open(ruta, 'rb') as fh:
                        for hoja, pares in B.textos_xlsx(fh.read(), columnas_excluidas).items():
                            self.agregar(pares, area, '%s!%s' % (origen, hoja))
                    continue
                texto = _leer(ruta)
                pares = {'files': lambda t: B.textos_csv(t, ('message',)), 'html': B.textos_html,
                         'md': lambda t: B.textos_markdown(t, COLUMNAS_MD), 'texto': B.textos_lineas}[lector](texto)
                if area == 'diagnóstico':
                    pares = sin_identificadores(pares, self.identificadores)
                self.agregar(pares, area, origen)

    def fijos(self):
        for codigo, texto in motivos.CATALOGO:
            self.agregar([(1, _sin_huecos(texto))], 'motivos', 'motivos.CATALOGO/%s' % codigo)
        for codigo, texto in sorted(ap_codigos.TEXTOS.items()):
            self.agregar([(1, _sin_huecos(texto))], 'motivos', 'ap_codigos.TEXTOS/%s' % codigo)
        for clave, texto in sorted(TB.TEXTOS_VALOR.items()):   # EN-F1: textos fijos en columnas excluidas
            self.agregar([(1, _sin_huecos(texto))], 'reporte', 'tablas.TEXTOS_VALOR/%s' % clave)
        for rel in LANZADORES:
            self.agregar(B.textos_lanzador(_leer(os.path.join(RAIZ, rel))), 'lanzadores', rel)
        for nombre, plantillas in (('diagnose_templates.PLANTILLAS', DP.PLANTILLAS),
                                   ('diagnose_templates.PLANTILLAS_REGISTRO', DP.PLANTILLAS_REGISTRO),
                                   ('traza.PLANTILLAS', TR.PLANTILLAS)):
            for clave, texto in plantillas:
                self.agregar(B.textos_lineas(_sin_huecos(texto)), 'diagnóstico', '%s/%s' % (nombre, clave))
        cfg = os.path.join(self.limpio, 'config')
        for a in sorted(os.listdir(cfg)):
            self.agregar(B.textos_lineas(_leer(os.path.join(cfg, a))), 'configuración', 'config/' + a)
        for rel in DOCUMENTOS:
            self.agregar(B.textos_lineas(_leer(os.path.join(RAIZ, rel))), 'documentos', rel)
        for rel in DOCUMENTOS_KIT:
            self.agregar(B.textos_lineas(_leer(os.path.join(self.limpio, rel))), 'documentos', rel)

    def informe(self):
        lineas = ['Español visible (1.6.1, EN-C) · tests/test_sin_espanol.py', '', B.tabla(self.todas, AREAS), '',
                  'Códigos: ' + ', '.join('%s/%s %d' % c for c in self.codigos), '',
                  'Orígenes con más coincidencias:']
        top = collections.Counter('%s · %s' % (c.area, c.origen) for c in self.todas).most_common(10)
        lineas += ['  %6d  %s' % (n, o) for o, n in top]
        lineas += ['', 'Excluido de output/ (archivos):'] + ['  %5d  %s' % (n, m) for m, n in
                                                            sorted(self.excluidas.items())]
        lineas += ['Excluido por columna: ' + '; '.join('%s: %s' % (t, ', '.join(c))
                                                        for t, c in sorted(COLUMNAS_ENTRADA.items()))]
        lineas += ['Sin clasificar: ' + (', '.join(sorted(self.sin_clasificar)) or 'ninguna')]
        lineas += ['Valores EN-F3 (lista cerrada): %d' % len(self.f3)]
        lineas += ['Huecos de identificador sin revisar (%s): %d' % ('/'.join(HUECOS_IDENTIFICADOR),
                                                                    self.identificadores[0])]
        lineas += ['Aplicador: ' + ('omitido (%s)' % self.sin_aplicador if self.sin_aplicador else 'medido'), '']
        lineas += [B.formato(c) for c in self.todas]
        with open(self.detalle, 'w', encoding='utf-8') as fh:
            fh.write('\n'.join(lineas) + '\n')


class TestHerramienta(unittest.TestCase):

    def test_texto_en_espanol(self):
        c = B.buscar('Revise la carpeta de salida: no se generó el archivo.\n¡Verificación!', 'x', 'prueba')
        self.assertEqual([m.marca for m in c],
                         ['revise', 'la', 'carpeta', 'de', 'salida', 'no se', 'ó', 'el', 'archivo', '¡',
                          'verificación'])
        self.assertEqual(B.formato(c[0]), 'x · prueba:1 · revise')
        self.assertEqual(c[-1].linea, 2)

    def test_siglas(self):
        """180-A: «EtherNet/IP E/S» llegó a la 1.6.1 porque ninguna marca era una sigla."""
        for sigla in B.SIGLAS:
            with self.subTest(sigla=sigla):
                self.assertIn(sigla, B.marcas('udp/2222 (x %s) y' % sigla))
                self.assertIn(sigla, B.restos('x ' + sigla, frozenset()))
        for texto in ('EtherNet/IP I/O', 'N/A', 'ASA/FTD', 'motor/E/S.py', 'TIME/S', 'e/s', 'CORE/SW'):
            with self.subTest(texto=texto):
                self.assertEqual((B.marcas(texto), B.restos(texto, frozenset())), ([], []))

    def test_ingles_con_rutas_da_cero(self):
        texto = ('Copy the captures to input\\ and run process.cmd.\n'
                 'Open output\\20261211_101500\\export\\report.html; the package is export.zip.age.\n'
                 'Check config/expected_devices.txt, config\\options.ini and README.txt.\n'
                 'If a patch stops halfway, run patch_history\\1.6.0_to_1.6.1\\CONTINUE.cmd.\n'
                 'SHA-256 73106ac5571ebecca40202af966de7b7f2a10bc6 · ERROR [PRE-01] · Warning [PRE-09]\n')
        self.assertEqual(B.buscar(texto, 'x', 'prueba'), [])

    def test_nombres_viejos(self):
        """EN-P5: sin excepciones generales de nombres; un nombre viejo es marca en una ruta y suelto."""
        self.assertEqual(B.marcas('see config/equipos_esperados.txt'), ['equipos', 'esperados'])
        self.assertEqual(B.marcas('Check config\\opciones.ini, LEEME.txt and historial_parches\\'),
                         ['opciones', 'leeme', 'historial', 'parches'])
        self.assertEqual(B.marcas('run procesar.cmd, then APLICAR_PARCHE.cmd'), ['procesar', 'aplicar_parche'])
        self.assertEqual(B.marcas('output\\<corrida>\\export'), ['corrida'])

    def test_compatibilidad(self):
        """EN-P5: el nombre viejo de un par solo se acepta en la línea que trae su nombre nuevo."""
        self.assertEqual(B.marcas('config\\opciones.ini is the 1.6.0 name: rename it to options.ini.'), [])
        self.assertEqual(B.marcas('| `salida\\llave_seudonimos.txt` | `output\\pseudonym_key.txt` |'), [])
        self.assertEqual(B.marcas('entrada\\ is the 1.6.0 name.'), ['entrada'])
        self.assertEqual(B.marcas('config\\opciones.ini is now config\\expected_devices.txt'), ['opciones'])
        self.assertEqual(B.marcas('LEEME.txt is now README.txt'), ['leeme'])   # no es un par de compatibilidad

    def test_compatibilidad_sale_del_codigo(self):
        """Cada par de COMPATIBILIDAD es uno de los nombres que el código todavía acepta, y dice por qué."""
        from motor import previa
        from motor.netcap import comparacion
        import ap_comun
        def base(r):
            return r.rstrip('/').rsplit('/', 1)[-1]
        por = collections.defaultdict(set)
        for viejo, nuevo, motivo in B.COMPATIBILIDAD:
            self.assertTrue(motivo)
            self.assertNotEqual(B.marcas(viejo), [], viejo)   # sin su nombre nuevo es marca
            por[motivo].add((viejo, nuevo))
        self.assertEqual(por['CFG-11'], set((base(v), base(n)) for v, n, _t in previa.NOMBRES_VIEJOS))
        self.assertEqual(por['--diff con un paquete 1.6.0'], set(comparacion.LEGACY_TABLES.items()))
        import ap_guardas
        self.assertEqual(set(v for v, _n in por['aplicador sobre una base 1.6.0']),
                         set(p[:-3] for p in ap_comun.PUNTOS if p[:-3] not in ('process', 'check', 'inventario')) |
                         set([ap_guardas.CONSOLA[-1]]))
        self.assertIn("'destinatarios'", _leer(os.path.join(RAIZ, 'motor', 'previa.py')))   # PRE-06 (_parecido)
        self.assertEqual(len(B.COMPATIBILIDAD), 13)

    def test_rutas_del_repositorio(self):
        """EN-P5: en una ruta del repositorio (nombres internos, fuentes de docs/) los nombres viejos no cuentan; las
        palabras sí."""
        self.assertEqual(B.marcas('docs/GUIA_CAMPO.md, tests/test_cifrado_salida.py, motor/diagnostico_completo.py'),
                         [])
        self.assertEqual(B.marcas('motor/netcap/corrida.py'), ['corrida'])
        self.assertEqual(B.marcas('GUIA_CAMPO.txt'), ['guia_campo'])

    def test_lectores(self):
        self.assertEqual(B.textos_lanzador('@echo off\r\nset X=1\r\n>&2 echo No se pudo.\r\n'), [(3, ' No se pudo.')])
        self.assertEqual(B.textos_csv('file,status,message\nx_de.txt,parsed,ok\n', ('message',)),
                         [(1, 'file status message'), (2, 'ok')])
        self.assertEqual(B.textos_markdown('| a | description |\n|---|---|\n| uno | de la |\n', ('description',)),
                         [(1, '| a | description |'), (2, '|---|---|'), (3, 'uno')])
        html = '<html><style>.de{}</style><p title="Aviso">Hola</p><script>var de;</script></html>'
        self.assertEqual(B.textos_html(html), [(1, 'Aviso'), (1, 'Hola')])

    def test_sin_identificadores(self):
        """EN-I: solo el hueco tipado se blanquea; el texto fijo y las líneas sin plantilla se revisan igual."""
        pila = TR.PILA.format(ruta='motor/cifrado.py', funcion='verificar_archivo', linea=265)
        reg = DP.PLANTILLAS_REGISTRO[[n for n, _p in DP.PLANTILLAS_REGISTRO].index('archivo')][1]
        reg = reg.replace('{fecha}', '2026-12-12 10:00:00').replace('{sentido}', 'apply').replace(
            '{parche}', '1.6.0_to_1.6.1').replace('{paso}', '5').replace('{ruta}', 'motor/netcap/corrida.py').replace(
            '{accion}', 'replaced')
        cuenta = [0]
        pares = sin_identificadores([(1, pila), (2, reg), (3, 'motor/netcap/corrida.py de la corrida')], cuenta)
        self.assertEqual([B.marcas(t) for _n, t in pares], [[], [], ['corrida', 'de', 'la', 'corrida']])
        self.assertEqual(cuenta, [3])
        self.assertIn('replaced', pares[1][1])


class TestNombres(unittest.TestCase):
    """EN-Q3: lista cerrada de palabras (las claves de los JSON, en TestEspanolVisible, que ya corre las muestras)."""

    def test_tablas_y_columnas(self):
        nombres = list(TABLE_COLUMNS) + [c for cols in TABLE_COLUMNS.values() for c in cols]
        self.assertEqual(sin_aprobar(nombres), [], AYUDA_NOMBRES)

    def test_estados(self):
        estados = estados_del_codigo()
        self.assertLessEqual(ESTADOS_ARCHIVO | ESTADOS_COMANDO, estados)   # la lectura del código los halla todos
        self.assertEqual(sin_aprobar(estados), [], AYUDA_NOMBRES)

    def test_reconoce_los_nombres_viejos(self):
        """Los que se escaparon en la 1.6.1 (EN-Q1) y las palabras que siguen válidas por dentro."""
        viejos = ('fuente_hostname plataforma_validada fuente_ha fuente artefacto coincide categoria objeto cambio antes '
                  'despues condicion confianza ocurrencias clasificacion cruce tipo rol interfaz red dominio detalle '
                  'tabla_origen fuente_plataforma estado evaluada inventario_ip').split()
        self.assertEqual([v for v in viejos if not sin_aprobar([v])], [])
        self.assertEqual(sin_aprobar(['source_estado']), ['source_estado (estado)'])
        self.assertEqual(claves_json({'a': [{'b': {'c': 1}}], 'counts': {'routes': 1}}), {'a', 'b', 'c', 'counts'})


class TestTextosDelCodigo(unittest.TestCase):
    """EN-Q3: ningún literal del producto trae palabras que solo salían en los textos en español de la 1.6.0."""

    @classmethod
    def setUpClass(cls):
        cls.lista = B.lista_160()
        cls.textos = [(rel, d, n, t) for rel in modulos()
                      for d, n, t in B.textos_codigo(_leer(os.path.join(RAIZ, rel)))]

    @staticmethod
    def exenta(rel, definicion):
        nombres, _motivo = EXCEPCIONES_CODIGO.get(rel, ((), ''))
        return nombres is None or definicion in nombres

    def test_ningun_texto_en_espanol(self):
        malos = ['%s:%d: %s' % (rel, n, ', '.join(B.restos(t, self.lista))) for rel, d, n, t in self.textos
                 if not self.exenta(rel, d) and B.restos(t, self.lista)]
        self.assertEqual(malos, [], AYUDA_CODIGO)

    def test_cada_texto_corregido_da_marca(self):
        self.assertEqual([t for t in TEXTOS_VIEJOS if not B.restos(t, self.lista)], [])

    def test_las_excepciones_hacen_falta(self):
        """Una excepción que ya no tapa nada (o cuya definición ya no existe) se quita."""
        usadas = set((rel, d) for rel, d, _n, t in self.textos if self.exenta(rel, d) and B.restos(t, self.lista))
        for rel, (nombres, motivo) in EXCEPCIONES_CODIGO.items():
            self.assertTrue(motivo)
            for nombre in nombres or ():
                self.assertIn((rel, nombre), usadas)
            self.assertIn(rel, set(r for r, _d in usadas))

    def test_lista(self):
        self.assertGreater(len(self.lista), 1000)
        self.assertEqual(self.lista & PALABRAS_APROBADAS, frozenset())
        for p in ('usuario', 'permitidas', 'comunidad', 'red', 'objeto', 'error_parser'):
            self.assertIn(p, self.lista)

    def test_lectura_del_codigo(self):
        fuente = ('"""docstring"""\nX = {"tipo": "red uno", "dos palabras": 1}\n'
                  'def f(r):\n    "otro"\n    return r["rol"], r.get("zona", "sin zona"), f"{r} usuario"\n')
        self.assertEqual(sorted(B.textos_codigo(fuente)),
                         [('X', 2, 'dos palabras'), ('X', 2, 'red uno'), ('f', 5, ' usuario'), ('f', 5, 'sin zona')])
        self.assertEqual(B.palabras(r'\bpf {tipo} %(rol)s error_parser 12'), {'pf', 'error_parser', 'error', 'parser'})
        self.assertEqual(B.palabras('CABECERA_INCOMPLETA'), {'cabecera_incompleta'})


class TestEspanolVisible(unittest.TestCase):

    def test_informe(self):
        base = tempfile.mkdtemp(prefix='en_c_')
        self.addCleanup(shutil.rmtree, base, True)
        m = Medicion(base)
        carpeta = tempfile.mkdtemp(prefix='espanol_visible_')
        m.detalle = os.path.join(carpeta, DETALLE)
        for escenario, codigos, esperados in m.escenarios():
            self.assertEqual(codigos, esperados, escenario)
        for escenario, raiz in m.kits:
            m.salidas(escenario, raiz)
        for escenario, codigo, esperado in m.aplicador():
            self.assertEqual(codigo, esperado, escenario)
        m.fijos()
        m.informe()
        print('\n' + B.tabla(m.todas, AREAS) + '\nValores EN-F3 (lista cerrada): %d' % len(m.f3) +
              '\n(detalle en %s)' % m.detalle)
        if m.sin_aplicador and os.environ.get('CONFIGPARSER_CI_LOCAL'):
            K.exigir_base()   # en ci_local el área aplicador no se omite
        if MAXIMO is not None:
            self.assertLessEqual(len(m.todas), MAXIMO, m.detalle)
            self.assertEqual(m.sin_clasificar, set(), m.detalle)
        # EN-Q3: las claves de los JSON y los estados que salieron en las corridas
        self.assertLessEqual({'evaluated', 'secret_scan', 'line_start', 'product'}, m.claves)
        self.assertEqual(sin_aprobar(m.claves), [], AYUDA_NOMBRES)
        self.assertLessEqual({'parsed', 'unparsed', 'skipped_corrupted'}, m.estados)
        self.assertEqual(m.estados - ESTADOS_ARCHIVO - ESTADOS_COMANDO, set())
        shutil.rmtree(carpeta, True)   # W-16: con la prueba en verde no queda nada en la carpeta temporal


if __name__ == '__main__':
    unittest.main()
