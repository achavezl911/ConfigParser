# -*- coding: utf-8 -*-
"""Códigos PAR-nn del aplicador de parches (1.6.1, 161-E1; DISENO_PARCHES_161.md D70 y §3).

Catálogo propio: el aplicador no importa motor/, que reemplaza mientras corre. El mismo catálogo va al final de
motor/motivos.py (CATALOGO), porque el validador del diagnóstico usa un catálogo cerrado; una prueba fija que los dos
son iguales. Un código nunca cambia de motivo: los nuevos se agregan al final y uno retirado no se reutiliza.

Consola: «ERROR [PAR-nn]: <texto>» o, para los AVISOS, «Aviso [PAR-nn]: <texto>». Salida 0 si queda aplicado,
revertido o «ya aplicado»; 1 si no hubo cambios o si quedó la compuerta.
"""

CATALOGO = (
    ('PAR-01', 'Parche: no se encontró la carpeta del kit de ConfigParser (el parche va dentro del kit, o --kit).'),
    ('PAR-02', 'Parche: la copia no coincide con ninguna versión que acepta el parche; sin cambios.'),
    ('PAR-03', 'Parche: el Python del kit (python/ o python38/) está alterado o incompleto; sin cambios.'),
    ('PAR-04', 'Parche (aviso): la versión destino ya estaba aplicada e íntegra; sin cambios.'),
    ('PAR-05', 'Parche: no se puede escribir en la carpeta del kit; sin cambios.'),
    ('PAR-06', 'Parche: espacio libre insuficiente en la unidad del kit; sin cambios.'),
    ('PAR-07', 'Parche: la carpeta del parche está incompleta o dañada (aplicador, listas o carga); sin cambios.'),
    ('PAR-08', 'Parche: la versión destino está instalada con archivos que no coinciden; sin cambios.'),
    ('PAR-09', 'Parche: hay un parche a medias de otra versión; se termina con el CONTINUAR de ese parche.'),
    ('PAR-10', 'Parche: el diario historial_parches/EN_CURSO.json no se puede leer o no corresponde al parche.'),
    ('PAR-11', 'Parche: REVERTIR sin parche a medias y la versión instalada no es la destino de ese parche.'),
    ('PAR-12', 'Parche: respaldo/ o estado_previo.json falta o no coincide con su huella; no se puede revertir.'),
    ('PAR-13', 'Parche: nuevo/ falta o no coincide con su huella; no se puede avanzar (REVERTIR sí).'),
    ('PAR-14', 'Parche: la verificación del producto falló al aplicar; se regresó al estado previo.'),
    ('PAR-15', 'Parche: estado terminal; un archivo no deja avanzar ni regresar y queda la compuerta.'),
    ('PAR-16', 'Parche: interrupción o error interno del aplicador; el diario dice cómo seguir.'),
    ('PAR-17', 'Parche (aviso): CONTINUAR sin un parche a medias; no se hizo nada.'),
    # 161-E2
    ('PAR-18', 'Parche: la versión instalada es más nueva que la destino de este parche; sin cambios.'),
    ('PAR-19', 'Parche: un archivo a cambiar es de solo lectura o está abierto por otro proceso; sin cambios.'),
    ('PAR-20', 'Parche: un archivo siguió bloqueado después de los reintentos; el parche quedó a medias.'),
    ('PAR-21', 'Parche: hay una corrida de ConfigParser en curso en esta copia; sin cambios.'),
    ('PAR-22', 'Parche: puede haber una corrida en curso y no se confirmó por escrito que no la hay; sin cambios.'),
    ('PAR-23', 'Parche: la carpeta del kit está en una ruta de red; sin cambios.'),
    ('PAR-24', 'Parche (aviso): se revirtió una copia reparada; vuelven los archivos que no coincidían con la base.'),
)
DESCRIPCION = dict(CATALOGO)
AVISOS = ('PAR-04', 'PAR-17', 'PAR-24')

CONTINUAR = 'historial_parches\\%s\\CONTINUAR.cmd'
REVERTIR = 'historial_parches\\%s\\REVERTIR.cmd'
ENVIAR = ' Si no se resuelve, envíe historial_parches\\%s o dicte este código.'
TEXTOS = {
    'PAR-01': 'No se encontró la carpeta de ConfigParser: extraiga el zip del parche dentro de la carpeta del kit (o '
              'indíquela con --kit <carpeta>). No se cambió nada.',
    'PAR-02': 'La copia no coincide con ninguna versión que acepta este parche (la más cercana es la %s; no coinciden: '
              '%s). No se cambió nada.',
    'PAR-03': 'El Python del kit (%s) está alterado o incompleto: hace falta el kit completo (guía, "Reinstalar sin '
              'perder datos"). No se cambió nada.',
    'PAR-04': 'ConfigParser %s ya estaba aplicado y la copia está íntegra. No se cambió nada.',
    'PAR-05': 'No se puede escribir en la carpeta de ConfigParser (%s). No se cambió nada.',
    'PAR-06': 'Espacio libre insuficiente: hay %d MB y el parche necesita %d MB. No se cambió nada.',
    'PAR-07': 'La carpeta del parche está incompleta o dañada (%s). Vuelva a extraer el zip del parche. No se cambió '
              'nada.',
    'PAR-08': 'ConfigParser %s está instalado, pero no coinciden: %s. No se cambió nada.',
    'PAR-09': 'Hay un parche a medias de otra versión (%s). Ejecute ' + CONTINUAR + '. No se cambió nada.',
    'PAR-10': 'El diario del parche (historial_parches\\EN_CURSO.json) no se puede leer o no corresponde a este '
              'parche. No copie nada encima ni borre la carpeta.',
    'PAR-11': 'La copia ya está en la %s: no hay nada que revertir. No se cambió nada.',
    'PAR-12': 'No se puede revertir: el respaldo del parche falta o está dañado (%s). No se cambió nada en esta '
              'ejecución.',
    'PAR-13': 'No se puede terminar de aplicar: los archivos nuevos del parche faltan o están dañados (%s). Ejecute '
              + REVERTIR + ' o el APLICAR_PARCHE.cmd del zip del parche.',
    'PAR-14': 'La verificación de los archivos nuevos falló (%s): la copia regresó a ConfigParser %s, como estaba '
              'antes del parche.',
    'PAR-15': 'El parche no pudo avanzar ni regresar (%s). Queda la compuerta: no copie nada encima ni borre la '
              'carpeta.',
    'PAR-16': 'El aplicador se detuvo (%s).',
    'PAR-17': 'No hay un parche a medias: no se hizo nada.',
    'PAR-18': 'La versión instalada (ConfigParser %s) es más nueva que la de este parche (%s): %s No se cambió nada.',
    'PAR-19': 'No se puede cambiar %s: es de solo lectura o está abierto por otro programa (%s). Cierre ConfigParser y '
              'los programas que lo usen (editor, antivirus) y vuelva a ejecutar.',
    'PAR-20': 'Un archivo siguió bloqueado después de %d intentos (%s): el parche quedó a medias. Cierre los programas '
              'que lo usen (o espere al antivirus) y ejecute ' + CONTINUAR + ' o ' + REVERTIR + '. No copie nada '
              'encima ni borre la carpeta.',
    'PAR-21': 'Hay una corrida de ConfigParser en curso en esta carpeta (salida\\EN_USO.txt). Espere a que termine o '
              'cierre su ventana y vuelva a ejecutar el parche. No se cambió nada.',
    'PAR-22': 'No se confirmó que no haya una corrida en curso. Cuando no haya ninguna ventana de ConfigParser '
              'abierta, vuelva a ejecutar el parche y escriba SEGUIR. No se cambió nada.',
    'PAR-23': 'La carpeta de ConfigParser está en una ruta de red (\\\\...): copie el kit a un disco local y '
              'aplique el parche allí. No se cambió nada.',
    'PAR-24': 'La copia queda como estaba antes del parche, incluidos %d archivos que ya no coincidían con la %s.',
}
NO_COINCIDE_11 = ('La copia no coincide con la %s: ejecute APLICAR_PARCHE.cmd del zip y escriba REPARAR; después puede '
                  'revertir. No se cambió nada.')   # AUD-09: PAR-11 sin ninguna versión que coincida
SEGUIR = ' Ejecute ' + CONTINUAR + '. No copie nada encima ni borre la carpeta.'
SIN_CAMBIOS = ' No se cambió nada.'
OTRA_VEZ = ' Para repararla, vuelva a ejecutar el parche y escriba REPARAR.'
YA_NO_APLICA = 'este parche ya no aplica.'
ULTIMO = 'para regresar, use primero ' + REVERTIR + ', el del último parche.'
ULTIMO_SIN_CARPETA = 'para regresar, use el REVERTIR del último parche (historial_parches).'

# Textos de consola de las confirmaciones escritas (§3.1 y §3.2); la respuesta la pide ap_guardas.confirmar.
OFRECE_BASE = ('La copia no coincide del todo con ConfigParser %s: %d archivos del producto no coinciden o faltan '
               '(arriba). Se puede reparar: el parche deja la copia en ConfigParser %s y guarda los archivos distintos '
               'en historial_parches\\%s\\respaldo (REVERTIR los repone).')
OFRECE_DESTINO = ('ConfigParser %s está instalado, pero %d archivos no coinciden o faltan (arriba). Se puede reparar '
                  'sin reinstalar: el parche los repone desde su zip y guarda los distintos en historial_parches\\%s.')
CORRIDA_160 = ('La corrida más reciente de salida\\ no terminó (no tiene local_only\\consola.txt): puede haber una '
               'corrida de ConfigParser en curso. Si no hay ninguna ventana de ConfigParser abierta, confírmelo.')
CORRIDA_SIN_CANDADO = ('Hay una marca de corrida (salida\\EN_USO.txt) y este sistema de archivos no permite saber si '
                       'sigue en curso. Si no hay ninguna ventana de ConfigParser abierta, confírmelo.')
ESCRIBA = 'Escriba %s y presione Enter (otra respuesta cancela sin cambios): '


def linea(codigo, texto):
    """La línea de consola: «ERROR [PAR-nn]: …» o «Aviso [PAR-nn]: …»."""
    return '%s [%s]: %s' % ('Aviso' if codigo in AVISOS else 'ERROR', codigo, texto)
