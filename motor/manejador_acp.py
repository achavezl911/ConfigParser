# -*- coding: utf-8 -*-
"""Adaptador entre el punto de extensión de Netcap (archivos .pdf) y el motor ACP (fmc_acp.py).

Netcap sigue siendo dueño del descubrimiento, el SHA-256, la deduplicación, files.csv, el manifiesto, la
seudonimización, el autochequeo de secretos y el paquete. Este manejador solo convierte cada PDF "Access Control
Policy Report" del FMC en un .xlsx que Netcap escribe en export/acp/.

Una instancia por corrida: lleva los nombres de salida ya usados (sufijos _2, _3 deterministas).
"""

import os

from . import __version__
from . import acp_politica
from . import fmc_acp
from .netcap_parser import safe_name

ESTADOS = (('OK', 'CORRECTO'), ('ADVERTENCIA', 'ADVERTENCIA'), ('ERROR', 'ERROR'))
# EN-E: cómo se muestra cada estado en la consola y en files.csv (el valor interno y el del reporte no cambian)
ESTADOS_TEXTO = {'CORRECTO': 'OK', 'ADVERTENCIA': 'WARNING', 'ERROR': 'ERROR'}
TITULO_ACP = 'access control policy report'
LINEAS_PORTADA = 3   # primeras líneas de la portada donde se busca el título
# Mensaje fijo para todo PDF rechazado: nunca cita nada del PDF (ni su título).
NO_ES_ACP = ('The PDF is not an FMC "Access Control Policy Report"; only that report is processed. Export it from '
             'the FMC without opening it or saving it again with another program.')
HERRAMIENTA = 'ConfigParser %s (motor ACP %s)' % (__version__, fmc_acp.__version__)   # hoja Resumen


class ManejadorACP(object):
    """Manejador de Netcap para .pdf: procesar(), escribir(), politicas(), describir() y linea_consola()."""

    def __init__(self):
        self._usados = set()

    def procesar(self, ruta, nombre):
        """Lee y valida el PDF. Nunca propaga una excepción ni copia contenido del PDF en el mensaje."""
        try:
            rep = fmc_acp.parse_report(ruta)
            if not es_acp(rep):
                return {'status': 'skipped_unsupported', 'message': NO_ES_ACP, 'kind': 'acp'}
            fmc_acp.analyze(rep)
            # La ruta absoluta del equipo del cliente nunca va a las salidas (hoja Resumen: "Ruta del PDF").
            rep.source = nombre
            # Arma el libro una vez (sin escribirlo) para que el estado incluya las celdas que se truncarían.
            fmc_acp.build_workbook(rep, herramienta=HERRAMIENTA)
        except fmc_acp.NoEsACP:
            # Otro reporte del FMC (p. ej. "NAT Policy Report"): mensaje fijo, sin el título del PDF.
            return {'status': 'skipped_unsupported', 'message': NO_ES_ACP, 'kind': 'acp'}
        except fmc_acp.PdfError:
            return {'status': 'skipped_corrupted', 'kind': 'acp',
                    'message': 'The PDF could not be read as an FMC report (damaged or not exported by the FMC). '
                               'Export the Access Control Policy Report from the FMC again.'}
        except Exception as exc:   # se registra el tipo, nunca el contenido
            return {'status': 'error', 'kind': 'acp',
                    'message': 'ACP engine error while reading the PDF (exception type: %s).' % type(exc).__name__}
        carga = {'nombre': nombre, 'rep': rep, 'estado': _estado(rep)}
        msg = ('Access Control Policy Report: %d rules, %d objects, %d variables; validation %s (see the validation '
               'sheet of the Excel file in acp/).' % (len(rep.rules), len(rep.objects), len(rep.variables),
                                                ESTADOS_TEXTO[carga['estado']]))
        adv = []
        if carga['estado'] == 'ERROR':
            adv.append('ACP report with ERROR validation; check the validation sheet of its Excel file before '
                       'using the data.')
        return {'status': 'parsed', 'message': msg, 'advertencias': adv, 'carga': carga, 'kind': 'acp'}

    def escribir(self, carga, transformar):
        """[(nombre_xlsx, bytes)]; transformar = seudonimización y redacción de Netcap (también en el nombre)."""
        stem = os.path.splitext(carga['nombre'])[0]
        stem = safe_name(transformar(stem)) if transformar is not None else safe_name(stem)
        nombre, n = stem + '.xlsx', 1
        while nombre.lower() in self._usados:
            n += 1
            nombre = '%s_%d.xlsx' % (stem, n)
        self._usados.add(nombre.lower())
        data, _book = fmc_acp.build_workbook_bytes(carga['rep'], transformar, HERRAMIENTA)
        return [(nombre, data)]

    def politicas(self, carga):
        """Política normalizada para las verificaciones de Netcap (1.1.0, §13). Un reporte con validación ERROR genera
        su Excel pero no se evalúa: devuelve None."""
        if carga['estado'] == 'ERROR':
            return None
        return acp_politica.politica(carga['rep'], carga['nombre'])

    def describir(self, carga):
        """Pares (encabezado, valor) para resumen.md, reporte.html y 00_LEEME_REVISION.md (pasan por Netcap)."""
        rep = carga['rep']
        return [('Política', rep.policy.get('Name', '') or '(sin nombre)'), ('Reglas', len(rep.rules)),
                ('Objetos', len(rep.objects)), ('Variables', len(rep.variables)), ('Validación', carga['estado'])]

    def linea_consola(self, cargas):
        """Solo conteos (la consola nunca muestra contenido)."""
        n = dict((e, sum(1 for c in cargas if c['estado'] == e)) for _k, e in ESTADOS)
        return 'ACP reports: %d (%s)' % (len(cargas), ', '.join('%s %d' % (ESTADOS_TEXTO[e], n[e])
                                                                for _k, e in ESTADOS))


def es_acp(rep):
    """Solo se acepta el PDF si una de las primeras líneas de la portada es exactamente el título del reporte."""
    return any(fmc_acp.norm(x).lower() == TITULO_ACP for x in (rep.cover or [])[:LINEAS_PORTADA])


def _estado(rep):
    return dict(ESTADOS)[fmc_acp.status_of(rep)[0]]
