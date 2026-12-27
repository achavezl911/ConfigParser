# -*- coding: utf-8 -*-
"""Adaptador entre el punto de extensión de Netcap (archivos .pdf) y el motor ACP (fmc_acp.py).

Netcap sigue siendo dueño del descubrimiento, el SHA-256, la deduplicación, files.csv, el manifiesto, la
seudonimización, el autochequeo de secretos y el paquete. Este manejador solo convierte cada PDF "Access Control
Policy Report" del FMC en un .xlsx que Netcap escribe en export/acp/.

Una instancia por corrida: lleva los nombres de salida ya usados (sufijos _2, _3 deterministas).
"""

import os
import re

from . import __version__
from . import acp_politica
from . import fmc_acp
from .netcap_parser import es_clave, partes_depurables, safe_name, tapar_con_lector, tapar_nombre, ver

# Estado de validación de fmc_acp.status_of -> carga['estado'] (EN-F1: el valor interno es el mismo que se muestra
# en la consola, files.csv y el reporte)
ESTADOS = (('OK', 'OK'), ('ADVERTENCIA', 'WARNING'), ('ERROR', 'ERROR'))
TITULO_ACP = 'access control policy report'
LINEAS_PORTADA = 3   # primeras líneas de la portada donde se busca el título
# Mensaje fijo para todo PDF rechazado: nunca cita nada del PDF (ni su título).
NO_ES_ACP = ('The PDF is not an FMC "Access Control Policy Report"; only that report is processed. Export it from '
             'the FMC without opening it or saving it again with another program.')
HERRAMIENTA = 'ConfigParser %s (ACP engine %s)' % (__version__, fmc_acp.__version__)   # hoja Resumen


TEXTO = 'description '   # así empieza un texto libre en una captura
TITULO = '[ Rule: '       # y así, el nombre de una regla (redaccion.crudo.tapar_nombre)
URL_CON_CLAVE_RE = re.compile(r'://[^/\s:@]*:[^/\s@]+@')
CAMPOS_NOMBRE = ('name', 'domain')   # de la configuración del reporte; lo demás es texto libre


class _Tapador(object):
    """1.8.0: los textos de un reporte ya analizado, tapados antes de usarlos por el mismo lector que las capturas. Un texto
    libre (descripción, comentario) se lee como una descripción; un nombre (regla, objeto, zona), como el nombre de una regla:
    igual en todos los lugares donde sale, porque las salidas se unen por él."""

    def __init__(self):
        self.claves = {}    # valor con forma de clave -> primera página
        self.lejanas = {}   # igual, lo que se tapó lejos de la palabra clave: pudo ser un nombre
        self.cambios = {}   # texto -> cómo quedó, para los avisos del lector que lo citan

    def _anota(self, linea, pagina):
        uno, otro = ver(linea)
        for t, v in [(t, linea[a:b]) for a, b, t in uno] + otro:
            for x in partes_depurables(v):
                (self.lejanas if t == 'nearby' else self.claves).setdefault(x, pagina or 0)
        for v in [linea[a:b] for a, b, t in uno if t == 'secret']:   # un token se reconoce por su lugar: entero
            self.claves.setdefault(v, pagina or 0)

    def _cambia(self, texto, tapado, linea, pagina):
        if tapado != texto:
            self._anota(linea, pagina)
            self.cambios[texto] = tapado
        return tapado

    def nombre(self, texto, pagina=None):
        if URL_CON_CLAVE_RE.search(texto) or any(t == 'secret' for _a, _b, t in ver(TEXTO + texto)[0]):   # y un token en una URL
            return self.libre(texto, pagina)
        return self._cambia(texto, tapar_nombre(texto), TITULO + texto, pagina)

    def nombres(self, textos, pagina=None):
        return [self.nombre(x, pagina) for x in textos]

    def _texto(self, texto, cabeza, pagina):
        linea = cabeza + texto
        tapado = tapar_con_lector(linea)[0]
        if tapado.startswith(cabeza):
            tapado = tapado[len(cabeza):]
        else:   # lo tapado empieza en el nombre del campo, que se queda como está
            tapado = texto if tapado.endswith(texto) else '<REDACTED' + tapado.rsplit('<REDACTED', 1)[-1]
        return self._cambia(texto, tapado, linea, pagina)

    def libre(self, texto, pagina=None, campo=''):
        """Un texto libre, renglón por renglón; cada uno también con el anterior, porque el PDF pudo pasar la clave al renglón
        siguiente al de su palabra."""
        cabeza = TEXTO + (campo + ': ' if campo else '')
        lineas, out = texto.split('\n'), []
        for i, x in enumerate(lineas):
            antes = lineas[i - 1] + '\n' if i else ''
            par = self._texto(antes + x, cabeza, pagina)
            nueva = self._texto(par[len(antes):] if par.startswith(antes) else x, cabeza, pagina)
            out.append(nueva)
            if nueva != x:
                self.cambios[x] = nueva
        return '\n'.join(out)

    def campo(self, nombre, valor, pagina=None):
        """El valor de un campo de la configuración del reporte."""
        if fmc_acp.norm(nombre).lower() in CAMPOS_NOMBRE:
            return '\n'.join(self.nombres(valor.split('\n'), pagina))
        tapado = self.libre(valor, pagina, nombre)
        if es_clave(nombre.split()[-1] if nombre.split() else '') and tapado.startswith('<REDACTED'):   # dos palabras o más
            tapado = tapado[:tapado.index('>') + 1]
        return self._cambia(valor, tapado, TEXTO + nombre + ': ' + valor, pagina)

    def aviso(self, i):
        """El detalle de un aviso del lector, que cita textos del PDF."""
        texto = i.detail
        for x in sorted(self.cambios, key=lambda x: (-len(x), x)):
            texto = texto.replace(x, self.cambios[x])
        return self.libre(texto, i.page) if i.check in (fmc_acp.CHECK_UNASSIGNED, 'Page breaks') else self.nombre(texto, i.page)

    def reporte(self, rep):
        for r in rep.rules:
            r.name, r.header_text, r.category = self.nombres((r.name, r.header_text, r.category), r.page)
            raros = acp_politica._desconocidos(r.fields)
            for f, vals in r.fields.items():
                r.fields[f] = [self.libre(v, r.page) for v in vals] if f == 'Comments' or f in raros else self.nombres(vals, r.page)
        nombres = set(o.name for o in rep.objects)
        for o in rep.objects:
            o.name, o.otype, o.subtype = self.nombres((o.name, o.otype, o.subtype), o.page)
            # un valor puede traer su campo ('Community: X'); un miembro de un grupo se queda como el nombre de su objeto
            o.values = [self.nombre(v if v in nombres or ' ' not in v else self.libre(v, o.page), o.page) for v in o.values]
            o.groups, o.var_refs = self.nombres(o.groups, o.page), self.nombres(o.var_refs, o.page)
        rep.by_name = {}
        for o in rep.objects:
            rep.by_name.setdefault(o.name, []).append(o)
        rep.variables = [tuple(self.nombres(v[:4], v[4])) + v[4:] for v in rep.variables]
        rep.config = [tuple(self.nombres(c[:4], c[5])) + (self.campo(c[3], c[4], c[5]), c[5]) for c in rep.config]
        for f in rep.policy:
            rep.policy[f] = self.campo(f, rep.policy[f])
        rep.devices = ['\n'.join(self.nombres(x.split('\n'))) for x in rep.devices]
        rep.cover = self.nombres(rep.cover)
        for i in rep.issues:
            i.detail = self.aviso(i)


class ManejadorACP(object):
    """Manejador de Netcap para .pdf: procesar(), escribir(), politicas(), claves(), lejanas(), nombrados(), describir() y
    linea_consola()."""

    def __init__(self):
        self._usados = set()

    def procesar(self, ruta, nombre):
        """Lee y valida el PDF. Nunca propaga una excepción ni copia contenido del PDF en el mensaje."""
        try:
            rep = fmc_acp.parse_report(ruta)
            if not es_acp(rep):
                return {'status': 'skipped_unsupported', 'message': NO_ES_ACP, 'kind': 'acp'}
            fmc_acp.analyze(rep)
            tapador = _Tapador()
            tapador.reporte(rep)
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
        carga = {'nombre': nombre, 'rep': rep, 'estado': _estado(rep), 'claves': sorted(tapador.claves.items()),
                 'lejanas': sorted(tapador.lejanas.items())}
        msg = ('Access Control Policy Report: %d rules, %d objects, %d variables; validation %s (see the %s '
               'sheet of the Excel file in acp/).' % (len(rep.rules), len(rep.objects), len(rep.variables),
                                                carga['estado'], fmc_acp.SHEET_VALIDATION))
        adv = []
        if carga['estado'] == 'ERROR':
            adv.append('ACP report with ERROR validation; check the %s sheet of its Excel file before '
                       'using the data.' % fmc_acp.SHEET_VALIDATION)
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

    def claves(self, carga):
        """[(valor, página)] de lo tapado que no puede ser un nombre: Netcap lo tapa en todo el paquete y lo busca al final.
        Solo en memoria."""
        return carga.get('claves', ())

    def lejanas(self, carga):
        """[(valor, página)] de lo tapado que pudo ser un nombre: decide pipeline.hide_candidates."""
        return carga.get('lejanas', ())

    def nombrados(self, carga):
        """Los nombres de la política, ya tapados: reglas, categorías, objetos, grupos y lo que una regla usa por su nombre."""
        rep = carga['rep']
        out = [x for r in rep.rules for x in (r.name, r.category)] + [x for o in rep.objects for x in [o.name] + o.groups]
        for r in rep.rules:
            raros = acp_politica._desconocidos(r.fields)
            out += [v for f, vals in r.fields.items() if f != 'Comments' and f not in raros for v in vals if '://' not in v]
        return out

    def describir(self, carga):
        """Pares (encabezado, valor) para summary.md, report.html y 00_README_REVIEW.md (pasan por Netcap)."""
        rep = carga['rep']
        return [('Policy', rep.policy.get('Name', '') or '(no name)'), ('Rules', len(rep.rules)),
                ('Objects', len(rep.objects)), ('Variables', len(rep.variables)), ('Validation', carga['estado'])]

    def linea_consola(self, cargas):
        """Solo conteos (la consola nunca muestra contenido)."""
        n = dict((e, sum(1 for c in cargas if c['estado'] == e)) for _k, e in ESTADOS)
        return 'ACP reports: %d (%s)' % (len(cargas), ', '.join('%s %d' % (e, n[e]) for _k, e in ESTADOS))


def es_acp(rep):
    """Solo se acepta el PDF si una de las primeras líneas de la portada es exactamente el título del reporte."""
    return any(fmc_acp.norm(x).lower() == TITULO_ACP for x in (rep.cover or [])[:LINEAS_PORTADA])


def _estado(rep):
    return dict(ESTADOS)[fmc_acp.status_of(rep)[0]]
