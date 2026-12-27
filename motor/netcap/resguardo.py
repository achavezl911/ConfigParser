# -*- coding: utf-8 -*-
"""Resguardo: un error interno en un equipo no detiene el reporte de los demás (docs/ARQUITECTURA.md §21.17)"""

import collections

from .constantes import CHECKS, SEVERITIES, FatalError
from .fuentes import CONFIG, FAMILIAS, PARTE, SIN_FUENTE, SIN_VERIFICACION, USA
from .util import observe

# =============================================================================
# Después de leer los archivos, cada paso por equipo se llama con por_equipo, y cada paso que compara equipos, con
# entre_equipos. Si fallan, se avisa (código 2) y asentar deja sin evaluar, o en parte si ya hubo hallazgos, las verificaciones
# que dependen de ese paso: nunca 'evaluated'; tampoco en otro equipo que se compara con el que falló. No pasa por aquí nada de
# lo que tapa claves (hide_candidates, seudónimos, la revisión de secretos) ni lo que escribe la entrega (write_outputs, el
# paquete y su hash): si eso falla, no hay entrega.
# =============================================================================

ERROR_INTERNO = 'internal error in the program'   # texto fijo: con él se cuentan en los avisos y en la cobertura
MOTIVO_INTERNO = ERROR_INTERNO + ' (see run.log)'
NO_APLICA = 'not applicable: virtual device'   # el de una política en PDF no la tiene: es cierto aunque algo falle
DETIENEN = (FatalError, MemoryError)   # y todo lo que no es Exception


class UnreadIdentity(Exception):
    """No se pudo leer la salida que dice qué equipo es. Su nombre se ve en el aviso."""


# Cómo depende una verificación de un paso
FALTA = 0    # lee lo que el paso da: su motivo y sus hallazgos pueden ser falsos; quedan el del error y ninguno (sin_apoyo)
PROPIA = 1   # es la que falló: el motivo que alcanzó a dar es cierto y se queda detrás del error
MITAD = 2    # leyó lo que el paso alcanzó a dar: queda en parte, y su motivo, si no se evaluó, se queda detrás del error
MEDIA = 3    # el paso solo la completa: queda en parte, y la que no se evalúa por otra cosa no cambia

# depende: ((cómo, verificaciones), ...). ajenas: las de otro equipo que se comparan con lo que este paso da del que falló.
# previo: en qué comparaciones entre equipos no entra el que falló (NINGUNA, REVISIONES o TODAS)
Paso = collections.namedtuple('Paso', 'nombre depende queda previo ajenas')
NINGUNA, REVISIONES, TODAS = range(3)
Falla = collections.namedtuple('Falla', 'paso equipos depende')         # equipos: None si son todos

DEPENDEN = 'the checks that depend on it are partly evaluated or not evaluated'
_FUERA = '; its tables may be incomplete, and it is left out of the comparisons between devices'
_COMPARAN = ('MG-08', 'RT-03')   # las que miran varios equipos a la vez (verificaciones.motor_v12.cross_device)
CIERTAS = ('SEC-01', 'MG-10')    # solo leen líneas de la captura: un paso previo que falla no las hace falsas
_REGLAS = ('FW-01', 'FW-02', 'FW-03', 'FW-04', 'FW-05', 'FW-06', 'FW-09', 'FW-10')
_REGLAS_OT = ('FW-13', 'FW-14')
_DOMINIOS = _REGLAS + _REGLAS_OT + ('FW-07', 'FW-08', 'FW-11', 'FW-12', 'MG-02', 'MG-08', 'MG-09', 'RT-04')
_EVENTOS = ('FL-01', 'FL-02', 'FL-03', 'FL-04')
_EVENTOS_OT = ('FL-06', 'FL-07')
SIN_USO = 'FL-05'   # solo la tiene el equipo virtual de una política en PDF


def _paso(nombre, *depende, **otros):
    return Paso(nombre, depende, otros.get('queda', DEPENDEN), otros.get('previo', NINGUNA), otros.get('ajenas', ()))


# Pasos previos: de ellos leen las verificaciones
_PREVIO = {'queda': DEPENDEN + _FUERA, 'previo': TODAS, 'ajenas': _COMPARAN}
EQUIPOS = _paso('telling apart the devices with one name', (FALTA, ('L2-01',)), (MEDIA, tuple(CHECKS)), previo=TODAS,
                ajenas=_COMPARAN, queda='each capture with that name is reported as its own device; ' + DEPENDEN + _FUERA)
COPIAS = _paso('choosing the captures', (FALTA, tuple(CHECKS)), **_PREVIO)
CONTAR = _paso('comparing the captures', (MEDIA, tuple(CHECKS)))
LECTURA = _paso('second reading of an output', queda='the checks that use that output are partly evaluated or not evaluated')
CONSOLIDAR = _paso('consolidation', (FALTA, tuple(CHECKS)), **_PREVIO)
POLITICAS = _paso('policy PDF', (MEDIA, ('FL-03',)), queda='the policy is not evaluated')
RELOJ = _paso('clock', (FALTA, ('MG-11',)), (MEDIA, ('ST-05',)))
GUARDADO = _paso('unsaved changes', (FALTA, ('MG-12',)))
VRF = _paso('VRF of the interfaces', (FALTA, ('RT-02', 'RT-03')), (MEDIA, _DOMINIOS), previo=REVISIONES, ajenas=('RT-03',))
SYSLOG = _paso('path to the logging servers', (FALTA, ('MG-13',)))
TASAS = _paso('interface rates', (MEDIA, ('L2-03',)))
ESPEJO = _paso('mirror sessions', (FALTA, ('L2-02', 'L2-03')))
CICLO = _paso('lifecycle', queda='its lifecycle in devices.csv is empty')
FLUJOS = _paso('FMC events', (FALTA, _EVENTOS + _EVENTOS_OT + (SIN_USO,)))
VISTAS = _paso('reading the rules', (FALTA, _REGLAS + _REGLAS_OT + (SIN_USO,)))
# Grupos de verificaciones (verificaciones.motor.evaluate_checks). Cada una de CHECKS está en un grupo
G_REGLAS = _paso('firewall checks', (PROPIA, _REGLAS))
G_REGLAS_OT = _paso('OT access checks', (PROPIA, _REGLAS_OT))
G_SIN_APLICAR = _paso('unapplied access lists', (MEDIA, _REGLAS + _REGLAS_OT))
G_NAT = _paso('NAT checks', (PROPIA, ('FW-07', 'FW-08')))
G_NOMBRES = _paso('rule names for the events')   # FL-03, con arrastrar
G_EVENTOS = _paso('event checks', (PROPIA, _EVENTOS))
G_EVENTOS_OT = _paso('OT event checks', (PROPIA, _EVENTOS_OT))
G_SIN_USO = _paso('unused rule check', (PROPIA, (SIN_USO,)))
G_ADMIN = _paso('management checks', (PROPIA, ('MG-01', 'MG-02', 'MG-03', 'MG-04', 'MG-05', 'MG-06', 'MG-07')))
G_ESTADO = _paso('state checks', (PROPIA, ('ST-01', 'ST-02', 'ST-03')))
G_SECRETOS = _paso('secret check', (PROPIA, ('SEC-01',)))
G_RESPALDOS = _paso('backup check', (PROPIA, ('MG-10',)))
G_GUARDADO = _paso('unsaved changes check', (PROPIA, ('MG-12',)))
G_SYSLOG = _paso('logging path check', (PROPIA, ('MG-13',)))
G_RELOJ = _paso('clock check', (PROPIA, ('MG-11',)))
G_TUNELES = _paso('tunnel check', (PROPIA, ('RT-04',)))   # mira las interfaces de su equipo y los mapas: no compara equipos
G_V12 = _paso('device checks', (PROPIA, (
    'MG-08', 'MG-09', 'FW-11', 'FW-12', 'ST-04', 'ST-05', 'ST-06', 'ST-07', 'ST-08', 'ST-09', 'HA-01', 'HA-02', 'RT-01',
    'RT-02', 'L2-01', 'L2-02', 'L2-03')), ajenas=('MG-08',))
GRUPOS = (G_REGLAS, G_REGLAS_OT, G_NAT, G_EVENTOS, G_EVENTOS_OT, G_SIN_USO, G_ADMIN, G_ESTADO, G_SECRETOS, G_RESPALDOS,
          G_GUARDADO, G_SYSLOG, G_RELOJ, G_TUNELES, G_V12)
# Entre equipos
CRUCE = _paso('comparison between devices', (MEDIA, _COMPARAN))
TOPOLOGIA = _paso('topology', queda='topology_edges.csv is not complete')
SEGMENTACION = _paso('segmentation matrix', queda='segmentation_matrix.csv is not complete')
# La cobertura misma: lo que haya quedado como evaluado no está probado
GUARDADA = _paso('coverage of the saved configuration', (MEDIA, tuple(CHECKS)))
COBERTURA = _paso('coverage of the captures', (MEDIA, tuple(CHECKS)))
TABLAS = _paso('tables', queda='the tables only have its identification, commands, redactions, findings and coverage')
# De un equipo donde falló uno de estos, sus tablas pueden no traer lo que sí se capturó: --diff no lo da por eliminado
SIN_DATOS = frozenset(p.nombre for p in (EQUIPOS, COPIAS, CONTAR, LECTURA, CONSOLIDAR, TABLAS))
SIN_CAMBIO = 'not compared'   # changes.csv, columna change


# =============================================================================
# Llamar a un paso
# =============================================================================

def anotar(run, paso, equipos, exc, quien=None):
    """El paso falló: aviso (código 2) con el equipo, el paso y el tipo de excepción; nunca su mensaje, que puede citar la
    captura. La pila, solo al observador. `equipos`: un nombre, varios, o None si son todos."""
    quien = quien or ('Device %s' % equipos if isinstance(equipos, str) else 'All devices')
    texto = '%s: %s, step "%s" (exception type: %s): %s' % (quien, ERROR_INTERNO, paso.nombre, type(exc).__name__, paso.queda)
    if texto not in run.__dict__.setdefault('avisos_internos', set()):
        run.avisos_internos.add(texto)
        run.warn(texto)
        run.__dict__.setdefault('failed_steps', []).append(
            {'where': quien, 'step': paso.nombre, 'type': type(exc).__name__, 'left': paso.queda})
        observe(getattr(run, 'opts', None), 'error_comando', numero=len(getattr(run, 'files', ())), excepcion=exc)
    arrastrar(run, paso, equipos, paso.depende)


def arrastrar(run, paso, equipos, depende):
    """Lo que en esos equipos depende del paso que falló. `depende`: ((cómo, verificaciones), ...)."""
    equipos = (equipos,) if isinstance(equipos, str) else equipos
    run.__dict__.setdefault('fallas', []).append(Falla(paso, equipos if equipos is None else tuple(equipos), depende))


def por_equipo(run, paso, equipos, funcion, *args):
    """(True, lo que da la función) o, si falla, (False, None) con su aviso."""
    try:
        return True, funcion(*args)
    except DETIENEN:
        raise
    except Exception as exc:
        anotar(run, paso, equipos, exc)
        return False, None


def segunda_lectura(run, device_id, parser, lugar, exc):
    """copias.Copia.leer: el lector falló al leer otra vez una salida que la primera vez sí leyó. Lo que la mira queda en parte.
    No se sostiene lo que compara una parte de lo leído con otra (L2-01, MG-08) ni con otros equipos (RT-03)."""
    familias = set(f for f in FAMILIAS if parser in FAMILIAS[f])
    usan = set(c for c in CHECKS if familias & set(USA.get(c, ())))
    if parser in CONFIG:
        usan.update(_COMPARAN + ('SEC-01',))
    if parser in CONFIG or parser in SIN_VERIFICACION:   # las que deciden solas si lo que se ve alcanza
        usan.update(c for c, por in SIN_FUENTE.items() if por == 'own rule')
    comparan = tuple(c for c in _COMPARAN if c in usan)
    if comparan:   # no entra en ninguna de las dos
        comparan = _COMPARAN
        usan.update(comparan)
    juntan = tuple(c for c in ('L2-01',) + _COMPARAN if c in usan)
    paso = LECTURA._replace(depende=((FALTA, juntan), (MITAD, tuple(c for c in CHECKS if c in usan)),
                                     (MEDIA, ('FL-03',) if familias & set(USA['FW-01']) else ())),
                            ajenas=comparan, previo=REVISIONES if comparan else NINGUNA)
    anotar(run, paso, device_id, exc, 'Device %s, output at %s' % (device_id, lugar))


def repartir(funcion, elementos, antes=None):
    """(lo que da la función sin los elementos que la hacen fallar, [(elemento, excepción)], None). Si no hay uno a quien
    culpar, o sin ellos también falla: (None, [...], excepción). Solo repite cuando algo falló; `antes` deshace lo que quedó
    a medias."""
    try:
        return funcion(elementos), [], None
    except DETIENEN:
        raise
    except Exception as exc:
        primera, malos = exc, []
    deshacer = antes or (lambda: None)
    for x in elementos:
        deshacer()
        try:
            funcion([x])
        except DETIENEN:
            raise
        except Exception as exc:
            malos.append((x, exc))
    deshacer()
    if malos:
        try:
            return funcion([x for x in elementos if not any(x is m for m, _exc in malos)]), malos, None
        except DETIENEN:
            raise
        except Exception:
            deshacer()
    return None, malos, primera


def entre_equipos(run, paso, funcion, devices, vacio=None, antes=None):
    """Un paso que recibe todos los equipos. El que lo hace fallar queda fuera, con su aviso, y los demás conservan su
    resultado; si no es por uno, `vacio` y el aviso es de todos."""
    res, malos, primera = repartir(funcion, devices, antes)
    if primera is not None:
        anotar(run, paso, None, primera)
        return vacio
    for dev, exc in malos:
        anotar(run, paso, dev.device_id, exc)
    return res


def enteros(run, devices, comparacion=TODAS):
    """Los equipos que entran en una comparación entre equipos (REVISIONES o TODAS): los que no fallaron en un paso previo."""
    malos = set(d for f in getattr(run, 'fallas', ()) if f.paso.previo >= comparacion for d in f.equipos or ())
    return [dev for dev in devices if dev.device_id not in malos]


def contar(run, hallazgos, dev, parte):
    """Los hallazgos de una captura, para elegir entre copias. Si falla, cero: se elige por lo demás, y con aviso."""
    notas = list(run.counter_notes)
    bien, cuantos = por_equipo(run, CONTAR, dev.device_id, hallazgos, run, dev, parte)
    if bien:
        return cuantos
    run.counter_notes[:] = notas
    return (0,) * len(SEVERITIES)


# =============================================================================
# Cobertura
# =============================================================================

def revisar(run, eng, paso, device_id, funcion, *args):
    """Un grupo de verificaciones de un equipo. Si falla, los hallazgos que dio se quedan y ninguna se queda sin renglón."""
    bien, _res = por_equipo(run, paso, device_id, funcion, *args)
    if not bien:
        ya = set(c['check'] for c in eng.coverage if c['device_id'] == device_id)
        for _como, checks in paso.depende:
            for check in checks:
                if check in CHECKS and check not in ya:
                    eng.cover(device_id, check, False, MOTIVO_INTERNO)
    return bien


def sin_apoyo(run, hallazgos):
    """Los hallazgos, sin los de una verificación que lee lo que un paso no alcanzó a dar: sobre datos a medias no se afirma nada,
    ni una ausencia (L2-01 sin la base de VLAN). Sin fallas, la misma lista."""
    caen = set((did, check) for f in getattr(run, 'fallas', ()) if f.depende is f.paso.depende
               for did in f.equipos or () for como, checks in f.depende if como == FALTA
               for check in checks if check not in CIERTAS)
    return [h for h in hallazgos if (h['device_id'], h['check']) not in caen] if caen else hallazgos


def _motivo(fila, como, con_hallazgos):
    """Motivo nuevo de un renglón de la cobertura, o None si no cambia."""
    motivo = fila['reason']
    en_parte = motivo.startswith(PARTE)
    if motivo.startswith(NO_APLICA) or como == MITAD and motivo.startswith(('not applicable', 'requires ')):
        return None
    if ERROR_INTERNO in motivo:
        return PARTE + motivo if con_hallazgos and not en_parte else None
    if como in (MITAD, MEDIA):
        se_evaluo = fila['evaluated'] == 'yes' or en_parte
        if como == MEDIA and not se_evaluo:
            return None
        con_hallazgos = con_hallazgos or se_evaluo   # le falta lo que da este paso
    return (PARTE if con_hallazgos else '') + MOTIVO_INTERNO + ('' if como == FALTA else _resto(fila))


def _resto(fila):
    """Lo que la cobertura ya decía de una verificación, para ponerlo detrás del motivo nuevo."""
    motivo = fila['reason']
    if fila['evaluated'] == 'yes':
        return motivo[len('evaluated'):] if motivo.startswith('evaluated') else ''   # 'evaluated on …': de qué configuración
    return '; ' + (motivo[len(PARTE):] if motivo.startswith(PARTE) else motivo)


def _nombres(equipos):
    equipos = sorted(equipos)
    return ', '.join(equipos[:5]) + (' and %d more' % (len(equipos) - 5) if len(equipos) > 5 else '')


def _sin_comparar(fallas, filas, se_comparan):
    """Lo que se evaluó en un equipo sin poder compararlo con otro que falló: en parte, y dice con cuál. Sus hallazgos se
    quedan."""
    con = {}
    for falla in fallas:
        for did, check in filas if falla.paso.ajenas and falla.equipos else ():
            if check in falla.paso.ajenas and did not in falla.equipos:
                con.setdefault((did, check), set()).update(
                    x for x in falla.equipos if se_comparan is None or se_comparan(check, did, x))
    for clave, equipos in con.items():
        fila = filas[clave]
        if equipos and (fila['evaluated'] == 'yes' or fila['reason'].startswith(PARTE)):
            fila.update(evaluated='no', reason='%s%s: not compared with %s%s' % (
                PARTE, MOTIVO_INTERNO, _nombres(equipos), _resto(fila)))


def asentar(run, devices, hallazgos, cobertura, se_comparan=None):
    """La cobertura con lo que falló: ninguna verificación que dependa de un paso que falló queda evaluada, tampoco la de otro
    equipo que se compara con el que falló (se_comparan(verificación, equipo, otro)), y ningún equipo se queda sin su renglón.
    Sin fallas, la misma lista."""
    fallas = getattr(run, 'fallas', None)
    if not fallas:
        return cobertura
    filas = dict(((c['device_id'], c['check']), c) for c in cobertura)
    todos = dict((dev.device_id, dev) for dev in devices)
    como = {}
    for falla in fallas:
        for did in sorted(set(todos) | set(c['device_id'] for c in cobertura)) if falla.equipos is None else falla.equipos:
            for modo, checks in falla.depende:
                for check in checks:
                    # un equipo del que solo hay eventos no tiene las demás, ni uno real la de la política en PDF
                    suya = did in todos if check != SIN_USO else getattr(todos.get(did), 'acp', None) is not None
                    if check in CHECKS and ((did, check) in filas or suya or falla.equipos is not None and check != SIN_USO):
                        como[did, check] = min(modo, como.get((did, check), modo))
    con_hallazgos = set((h['device_id'], h['check']) for h in hallazgos)
    for clave, modo in como.items():
        if clave not in filas:
            filas[clave] = {'device_id': clave[0], 'check': clave[1], 'evaluated': 'no', 'reason': MOTIVO_INTERNO}
            cobertura.append(filas[clave])
        motivo = _motivo(filas[clave], modo, clave in con_hallazgos)
        if motivo is not None:
            filas[clave].update(evaluated='no', reason=motivo)
    _sin_comparar(fallas, filas, se_comparan)
    orden = dict((c, i) for i, c in enumerate(CHECKS))
    cobertura.sort(key=lambda c: (c['device_id'], orden[c['check']]))
    return cobertura


# =============================================================================
# Lo que se entrega
# =============================================================================

def cambios(run, tables, limpio, politicas=()):
    """changes.csv: lo que no está, o cambió, porque un paso falló no es un cambio del equipo; dice 'not compared' y el motivo.
    `limpio`: cómo quedan escritos los nombres. `politicas`: los equipos virtuales de la exportación anterior. Avisa cuántos son:
    la cuenta que da la comparación los incluye."""
    fallas = getattr(run, 'fallas', ())
    sin_datos = set(limpio(did) for f in fallas if f.paso.nombre in SIN_DATOS for did in f.equipos or ())
    perdidas = set()
    if any(f.paso.nombre == POLITICAS.nombre for f in fallas):
        perdidas = set(politicas) - set(limpio(did) for did in run.registry)
    motivos = dict(((limpio(c['device_id']), c['check']), c['reason']) for c in tables['checks_coverage']
                   if fallas and ERROR_INTERNO in c['reason'])
    cuantos = 0
    for fila in tables['changes']:
        did = fila['device_id']
        if fila['category'] == 'findings':
            motivo = motivos.get((did, fila['object'].split(' ')[0]))
        else:
            motivo = MOTIVO_INTERNO if did in sin_datos else None
        motivo = MOTIVO_INTERNO if did in perdidas else motivo
        if motivo and fila['change'] in ('removed', 'modified'):
            fila.update(change=SIN_CAMBIO, after=motivo)
            cuantos += 1
    if cuantos:
        run.warn('changes.csv: %d row(s) say "%s" because a step of the program failed; they are not changes in the devices'
                 % (cuantos, SIN_CAMBIO))


def errores(run, *pasos):
    """Los errores internos de esos pasos, o todos: [{'where', 'step', 'type', 'left'}]. Los citan los reportes, que viajan en el
    paquete; run.log no."""
    nombres = set(p.nombre for p in pasos)
    return [e for e in getattr(run, 'failed_steps', ()) if not pasos or e['step'] in nombres]


def quienes(run):
    """Los equipos con un error interno, o 'All devices' o 'File X' si el paso no es de uno. Sin el lugar de la salida que falló."""
    donde = set(e['where'].partition(', output at ')[0] for e in errores(run))
    return sorted(q[len('Device '):] if q.startswith('Device ') else q for q in donde)


INCOMPLETO = 'Not complete. %s: %s, step "%s". What is missing here is not evidence that it does not exist.'


def con_nota(run, texto, *pasos):
    """El reporte, con una nota bajo su título si falló un paso del que salen sus datos."""
    notas = [INCOMPLETO % (e['where'], ERROR_INTERNO, e['step']) for e in errores(run, *pasos)]
    titulo, _sep, resto = texto.partition('\n')
    return '\n'.join([titulo, ''] + notas + [resto]) if notas else texto
