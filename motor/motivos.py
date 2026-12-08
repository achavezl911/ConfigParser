# -*- coding: utf-8 -*-
"""Códigos de motivo estables (1.6.1, 161-B; DISENO_DIAGNOSTICO_161.md §1.2).

Cada ErrorConfig lleva un código de este catálogo y la consola lo muestra como «ERROR [PRE-02]: <texto>». El
código se puede dictar por teléfono y el diagnóstico (161-D) lo informa sin el texto. Un código nunca cambia de
motivo: los nuevos se agregan al final de su grupo y uno retirado no se reutiliza.

PRE-nn: verificación previa (previa.py, marca.py). CFG-nn: configuración, entrada/ y llave de seudónimos
(orquestador.py). CFG-07 es el genérico de los FatalError de Netcap que muestra el orquestador.

1.6.1 (161-C): los avisos de la previa (AVISOS, «Aviso [PRE-09]: <texto>»; no cambian el código de salida) y el grupo
COR-nn, fallas después de la previa (CORRIDA): COR-01 con «ERROR [COR-01]: <texto>»; COR-02 y COR-03 van a la traza
y a salida/ultimo_error.txt (traza.py), y la consola de COR-03 lleva la referencia legible.

161-E1: el grupo PAR-nn, del aplicador de parches (parche/aplicador/), que no importa motor/: su catálogo propio es
el mismo que el de aquí (PARCHE); está aquí porque el validador del diagnóstico usa un catálogo cerrado.
"""

CATALOGO = (
    ('PRE-01', 'Copia incompleta o dañada: un archivo del producto falta o no coincide con SHA256SUMS.txt, o la '
               'lista no se puede leer.'),
    ('PRE-02', 'No se puede escribir en salida/ (prueba de escritura, medición del espacio, marca de corrida o '
               'captura sintética de comprobar).'),
    ('PRE-03', 'Espacio libre insuficiente en la unidad de salida/.'),
    ('PRE-04', 'Falló la autoprueba del cifrado (copia dañada).'),
    ('PRE-05', 'config/age_destinatarios.txt no se pudo leer o no es válido.'),
    ('PRE-06', 'Hay un archivo de destinatarios con otro nombre en config/.'),
    ('PRE-07', 'Hay un parche a medio aplicar o a medio revertir (historial_parches/EN_CURSO.json).'),
    ('PRE-08', 'Hay otra corrida en curso en esta carpeta (salida/EN_USO.txt tomada).'),
    ('CFG-01', 'config/opciones.ini no se puede leer o no es un INI válido.'),
    ('CFG-02', 'config/opciones.ini tiene una sección desconocida.'),
    ('CFG-03', 'config/opciones.ini tiene una clave desconocida.'),
    ('CFG-04', 'config/opciones.ini: seudonimizar no es «si» ni «no».'),
    ('CFG-05', 'config/equipos_esperados.txt no se pudo leer (ilegible, bytes NUL o no es UTF-8).'),
    ('CFG-06', 'Un mapa de config/ (zones_map.csv, networks_map.csv o ciclo.csv) no se pudo leer.'),
    ('CFG-07', 'Netcap rechazó un archivo de config/ o una opción (FatalError; código genérico).'),
    ('CFG-08', 'salida/llave_seudonimos.txt no es una llave válida.'),
    ('CFG-09', 'No hay archivos en entrada/.'),
    ('CFG-10', 'No se pudo crear la carpeta entrada/.'),
    ('PRE-09', 'Aviso: la carpeta de ConfigParser parece sincronizada (OneDrive, Google Drive, Dropbox, iCloud) o de '
               'red.'),
    ('PRE-10', 'Aviso: no hay SHA256SUMS.txt; la integridad de la copia no se verificó.'),
    ('PRE-11', 'Aviso: config/age_destinatarios.txt tiene un solo destinatario.'),
    ('COR-01', 'No se pudo cifrar la salida: export.zip quedó en claro (código 4).'),
    ('COR-02', 'Netcap terminó con un FatalError durante la corrida (código 1).'),
    ('COR-03', 'Excepción inesperada (código 1); la consola lleva la referencia legible.'),
    # 161-E1: aplicador de parches (parche/aplicador/ap_codigos.py, el mismo catálogo; una prueba fija que son iguales)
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
AVISOS = ('PRE-09', 'PRE-10', 'PRE-11')   # avisos de la previa: no son ErrorConfig
CORRIDA = ('COR-01', 'COR-02', 'COR-03')
PARCHE = tuple(c for c, _ in CATALOGO if c.startswith('PAR-'))   # 161-E1: los escribe el aplicador, no el motor
