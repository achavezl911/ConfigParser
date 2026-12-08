# -*- coding: utf-8 -*-
"""Códigos de motivo estables (1.6.1, 161-B; DISENO_DIAGNOSTICO_161.md §1.2).

Cada ErrorConfig lleva un código de este catálogo y la consola lo muestra como «ERROR [PRE-02]: <texto>». El
código se puede dictar por teléfono y el diagnóstico (161-D) lo informa sin el texto. Un código nunca cambia de
motivo: los nuevos se agregan al final de su grupo y uno retirado no se reutiliza.

PRE-nn: verificación previa (previa.py, marca.py). CFG-nn: configuración, entrada/ y llave de seudónimos
(orquestador.py). CFG-07 es el genérico de los FatalError de Netcap que muestra el orquestador.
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
)

DESCRIPCION = dict(CATALOGO)
