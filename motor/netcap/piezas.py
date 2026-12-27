# -*- coding: utf-8 -*-
"""Piezas: qué enseña cada salida de la que vale una copia, qué enseña de más que otra y cómo se suman (docs/ARQUITECTURA.md §21.5)"""

import hashlib
import re

from .parsers.asa_estado import anotar_failover, unidades_degradadas
from .parsers.reglas_ftd import PERMITS
from .redaccion.contexto import NUMEROS

# =============================================================================
# Una pieza es (identidad, datos, registro): una regla, una unidad del failover o el encabezado de la política. La identidad
# no cambia con el filtro con que se pidió la salida; los datos son lo que se alcanzó a ver de ella.
# =============================================================================

# Cambian entre dos capturas de lo mismo, o dicen dónde se vio
_CONTADORES = ('hitcnt', 'translate_hits', 'untranslate_hits', 'default_hits', 'rule hits')
_AJENOS = _CONTADORES + ('ref', 'default_action_ref', 'parent', 'children')


_NUMERADA_RE = re.compile(r'<REDACTED:candidate(\d+)>')


def por_valor(texto):
    """Una línea para comparar capturas: el número de una marca sale del orden de lectura, y aquí vale el nombre que tapa. Es una
    huella que solo sirve en memoria: no se escribe en ninguna salida."""
    if '<REDACTED:candidate' not in texto:
        return texto
    nombres = dict((str(n), v) for v, n in NUMEROS.items())
    return _NUMERADA_RE.sub(lambda m: '<%s>' % hashlib.sha256(nombres.get(m.group(1), m.group(1)).encode('utf-8')).hexdigest(), texto)


def limpio(x):
    """Los datos sin contadores ni referencias, para saber si dos capturas dicen lo mismo."""
    if isinstance(x, dict):
        return tuple(sorted((k, limpio(v)) for k, v in x.items() if k not in _AJENOS))
    if isinstance(x, (list, tuple)):
        return tuple(limpio(v) for v in x)
    return por_valor(str(x))


def en_orden(x):
    """Lo mismo, para escoger siempre una entre varias. Es texto: en `limpio`, lo que una captura no enseña es 'None' y lo que otra
    sí, una tupla, y Python no los ordena."""
    return str(limpio(x))


def _cuentas(x):
    """Sus contadores, en el orden en que están."""
    if isinstance(x, dict):
        return [n for k, v in sorted(x.items()) if k != 'parent' for n in ([_numero(v)] if k in _CONTADORES else _cuentas(v))]
    return [n for v in x for n in _cuentas(v)] if isinstance(x, (list, tuple)) else []


def _numero(v):
    v = v[0] if isinstance(v, list) and v else v
    return int(v) if str(v).isdecimal() else 0


def contadores(x):
    """(su suma, uno por uno): entre dos capturas que dicen lo mismo, la mayor es la posterior."""
    cuentas = _cuentas(x)
    return sum(cuentas), cuentas


def contenido(dev):
    """Todo lo que una de estas salidas deja en el equipo, menos las listas de acceso, que van por nombre."""
    return [dev.nat, dev.pf_rules, dev.acc or {}, dev.facts.get('failover') or {}]


def id_ace(r):
    """La regla como se escribe, para reconocerla en otra captura y en la configuración."""
    return tuple(r[k] for k in ('acl', 'action', 'protocol', 'src', 'src_port', 'dst', 'dst_port', 'inactive')) + (
        r['remark'] if r['row_type'] == 'remark' else '',)


def _id_nat(n):
    return (n['pf_kind'], n['mapped_if'], n['original'], n['translated']) if n['section'] == 'pf' else \
        (n['type'], n['real_if'], n['mapped_if'], n['spec'])


def _con_valor(rec, campos):
    return dict((k, rec[k]) for k in campos if rec.get(k))


def _de_regla(r):
    datos = _con_valor(r, ('section',))
    for parte in ('fields', 'logging'):
        datos.update(((parte, k), v) for k, v in r[parte].items() if v and k not in _CONTADORES)
    return datos


def _de_unidad(h):
    datos = _con_valor(h, ('role', 'state'))
    datos.update((('failed', x), True) for x in h['caidas'])
    return datos


def piezas(dev):
    """Las de una sola salida, leída sobre un equipo vacío, en el orden en que las escribe."""
    out = [(_id_nat(n), {} if n['section'] == 'pf' else _con_valor(
        n, ('section', 'original', 'translated', 'dst_original', 'dst_translated', 'service')), n) for n in dev.nat]
    out += [(limpio(dict(r, line='')), {}, r) for r in dev.pf_rules]
    if dev.acc:
        datos = _con_valor(dev.acc, ('policy', 'default_action', 'default_ips'))
        datos.update((('logging', k), v) for k, v in dev.acc['default_logging'].items())
        out += [('policy', datos, dev.acc)] if datos else []
        out += [(('rule', r['name']), _de_regla(r), r) for r in dev.acc['rules'] + ([dev.acc['cut_rule']] if dev.acc.get('cut_rule') else [])]
    fo = dev.facts.get('failover')
    if fo:
        datos = _con_valor(fo, ('state', 'unit', 'serial_ours', 'serial_mate'))
        out += [('failover', datos, fo)] if datos else []
        out += [(k, _de_unidad(fo[k]), fo[k]) for k in ('this', 'other') if fo[k]]
    return out


def _empieza(corto, largo):
    """True si `corto` puede ser `largo` a medias. De una lista de líneas, la última puede ser además el principio de otro campo."""
    if not isinstance(corto, list):
        return str(largo).startswith(str(corto))
    return corto[:-1] == largo[:len(corto) - 1] and (len(corto) > 1 or largo[:1] and largo[0].startswith(corto[0]))


def _contradice(datos, otros, ultima):
    """True si enseña un dato que los otros no traen igual. En la última pieza de una salida cortada puede estar a medias."""
    return any(otros.get(k) != v and not (ultima and k in otros and _empieza(v, otros[k])) for k, v in datos.items())


def _chocan(a, media_a, b, media_b):
    """True si las dos enseñan el mismo dato y no es igual, ni es el mismo a medias."""
    return any(k in b and v != b[k] and not (media_a and _empieza(v, b[k]) or media_b and _empieza(b[k], v)) for k, v in a.items())


def _repite(copia, rec, otras):
    """True si el registro sale de la última línea de una captura cortada, y es el principio de una de las otras: no prueba nada."""
    return rec['ref'] == copia.corte[0] and any(t.startswith(copia.corte[1]) for o in otras for t in o.lineas)


def de_mas(copia, suyas, otra, tiene):
    """El lugar de las piezas que enseña `copia` y `otra` no trae, o trae distintas. Si todas sus líneas están en la otra, ninguna:
    un filtro que quita los títulos deja los datos de una regla debajo de otra."""
    if copia.lineas <= otra.lineas:
        return []
    datos_de = {}
    for ident, datos, _rec in tiene:
        datos_de.setdefault(ident, []).append(datos)
    out = []
    for i, (ident, datos, rec) in enumerate(suyas):
        ultima = copia.corte is not None and i == len(suyas) - 1
        if all(_contradice(datos, d, ultima) for d in datos_de[ident]) if ident in datos_de else \
                not (ultima and _repite(copia, rec, (otra,))):
            out.append(i)
    return out


# =============================================================================
# LA SUMA: ninguna captura está entera, y cada una enseña una parte. Llegan en un orden que no depende del de los archivos:
# primero las pedidas sin filtro y, de esas, la que más trae.
# =============================================================================

def _completar(rec, otro):
    """Llena lo que `rec` no trae con lo que enseña `otro`. Una regla solo queda cortada ('cut') si lo está en las dos."""
    if not otro.get('cut'):
        rec.pop('cut', None)
    for k, v in otro.items():
        if k == 'cut':
            continue
        if isinstance(rec.get(k), dict) and isinstance(v, dict):
            _completar(rec[k], v)
        elif rec.get(k) in (None, '', []) and v not in (None, '', []):
            rec[k] = v


def _unidos(manda, otros):
    out = dict(otros)
    out.update(manda)
    return out


def _permite(r):
    return any(x.strip().lower() in PERMITS for x in r.get('fields', {}).get('action', [])[:1])


def _sumar_reglas(partes):
    """(registros, chocan) de las reglas de todas las partes [(captura, piezas)], cada una una vez y en el orden en que las
    escribe el equipo hasta donde se puede saber: lo que no está en una cortada va detrás de ella; lo demás, junto a su vecina.
    `chocan`: dos capturas no dicen lo mismo de una regla con nombre, y queda la que deja pasar."""
    out, cabeza, chocan = [], 0, False   # out: [identidad, datos, registro, a medias]
    for copia, suyas in partes:
        lugar = 0
        for i, (ident, datos, rec) in enumerate(suyas):
            media = copia.corte is not None and i == len(suyas) - 1
            iguales = [n for n, x in enumerate(out) if x[0] == ident]
            j = next((n for n in iguales if not _chocan(datos, media, out[n][1], out[n][3])), None)
            if j is None and iguales and 'fields' in rec:
                j, chocan = iguales[0], True
                if _permite(rec) and not _permite(out[j][2]):
                    out[j][1:] = [datos, rec, media]
            elif j is None:
                if media and _repite(copia, rec, [c for c, _p in partes if c is not copia]):
                    continue
                detras = [p[0] for p in suyas[i + 1:]]
                j = max(lugar or next((n for n, x in enumerate(out) if x[0] in detras), len(out)), cabeza)
                out.insert(j, [ident, datos, rec, media])
            elif out[j][3] and not media:
                _completar(rec, out[j][2])
                out[j][1:] = [_unidos(datos, out[j][1]), rec, False]
            else:
                _completar(out[j][2], rec)
                out[j][1] = _unidos(out[j][1], datos)
            lugar = j + 1
        cabeza = cabeza or (len(out) if copia.sin_filtro else 0)
    return [x[2] for x in out], chocan


def _sumar_failover(dev, vistos):
    """Une lo que enseña cada show failover [(captura, datos)]. Devuelve True si no dicen lo mismo de una unidad: queda el estado
    degradado."""
    fo, chocan = vistos[0][1], False
    for k in ('this', 'other'):
        suyas = [(x[k], x['ref'], c.corte and c.corte[0] == x[k]['ref']) for c, x in vistos if x[k]]
        suyas = [x for x in suyas if not x[2]] or suyas   # la última línea de una cortada puede estar a medias
        malas = [x for x in suyas if unidades_degradadas({k: x[0]})]
        chocan = chocan or len(set((h['role'], h['state']) for h, _r, _m in suyas)) > 1
        for h, donde, _m in (malas or suyas)[:1]:
            fo[k] = h
            fo['ref'] = donde if malas else fo['ref']
        for h, _r, _m in suyas:
            if (h['role'], h['state']) == (fo[k]['role'], fo[k]['state']):
                _completar(fo[k], h)
                fo[k]['caidas'] += [i for i in h['caidas'] if i not in fo[k]['caidas']]
    for _c, x in vistos[1:]:
        for k in ('state', 'unit', 'serial_ours', 'serial_mate'):
            fo[k] = fo[k] or x[k]
        fo['enlaces'] = fo['enlaces'] or x['enlaces']
    anotar_failover(dev, fo)
    return chocan


def sumar(dev, partes):
    """Deja en el equipo la suma de lo que enseñan [(captura, equipo que solo la leyó a ella)]. Devuelve True si dos no dicen lo
    mismo."""
    for _c, p in partes:
        dev.platform_hits |= p.platform_hits
        dev.flags |= p.flags
    vistas = [(c, p, piezas(p)) for c, p in partes]
    chocan = False
    dev.nat += _sumar_reglas([(c, v) for c, p, v in vistas if p.nat])[0]
    reglas = _sumar_reglas([(c, v) for c, p, v in vistas if p.pf_rules])[0]
    for i, r in enumerate(reglas, 1):
        r['line'] = i
    dev.pf_rules += reglas
    accs = [p.acc for _c, p in partes if p.acc]
    if accs:
        reglas, chocan = _sumar_reglas([(c, [x for x in v if x[0] != 'policy']) for c, p, v in vistas if p.acc])
        for i, r in enumerate(reglas, 1):
            r['order'] = i
        dev.acc = dict(accs[0], rules=[], cut_rule=None)
        for otra in accs[1:]:
            _completar(dev.acc, dict(otra, rules=[], cut_rule=None))
        # la que ninguna enseñó entera sigue aparte, como en una sola salida (reglas_ftd.leer_acc)
        cortada = next((r for r in reglas if r.get('cut') and any(r is a.get('cut_rule') for a in accs)), None)
        dev.acc['rules'] = [r for r in reglas if r is not cortada]
        dev.acc['cut_rule'] = cortada
    vistos = [(c, p.facts['failover']) for c, p in partes if p.facts.get('failover')]
    return bool(vistos and _sumar_failover(dev, vistos)) or chocan
