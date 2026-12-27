#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
netcap_parser.py - Procesa salidas de comandos de solo lectura de equipos de red y
seguridad y exports CSV de eventos de conexión del Cisco FMC.

Plataformas: Cisco IOS / IOS-XE / NX-OS, ASA, Firepower Threat Defense (CLISH y
diagnostic CLI), FMC (CSV de eventos de conexión), Ubiquiti EdgeOS, MikroTik
RouterOS, pfSense y Hirschmann HiOS.

Qué hace, en este orden:
  1. Lee archivos de texto, .docx y CSV. Nunca se conecta a ningún equipo ni
     ejecuta comandos; no usa red (ni DNS).
  2. Quita todo secreto (contraseñas, llaves privadas, comunidades) antes de
     cualquier análisis o escritura. Los certificados son públicos y se conservan.
  3. Normaliza la información en tablas CSV.
  4. Evalúa un catálogo fijo de verificaciones (FW, FL, MG, ST, SEC, HA, RT, L2).
  5. Produce un paquete export/ legible (CSV, libro Excel, informe HTML) para que
     el área de seguridad del cliente lo revise y lo apruebe antes de enviarlo.
  6. Antes de empaquetar, busca cada valor secreto en todo lo escrito; si aparece
     alguno, no hay paquete (código de salida 3).

Requisitos: solo la biblioteca estándar de Python 3.8 o posterior (probado con 3.8, 3.13 y 3.15; Windows o Linux).

Uso:
  python netcap_parser.py --input RUTA [RUTA ...] --output DIR [opciones]
  python netcap_parser.py --selftest --samples DIR_SAMPLES
  python netcap_parser.py --version

Versión 1.10.0 (ConfigParser 1.8.0): una verificación solo dice «evaluated» con su fuente entera a la vista; secretos por
contexto; 53 verificaciones y tabla tunnels. Detalle: docs/ARQUITECTURA.md §21.
1.9.1 (ConfigParser 1.6.1, primer parche): observador opcional de la corrida (Options.observer,
util.OBSERVER_EVENTS) para la traza técnica, con el evento error_comando cuando falla un parser; «ERROR interno» lleva
la referencia legible [ref …]. Sin observador, las tablas, los reportes y el paquete no cambian.
1.9.0 (ConfigParser 1.6.0, «listo para sitio»): nombres derivados de más de 120 caracteres acotados (D39);
una falla de escritura de una salida derivada no tumba el paquete (D40); docx y rtf dañados quedan skipped_corrupted
con instrucción (D41); la fachada encuentra su paquete con el Python portátil (D42); el código 3 lista los archivos
de entrada implicados y qué hacer (D46); avance «Procesando archivo i de N» cada 5 s (D47).
1.8.0 (ConfigParser 1.5.0): configuración filtrada por exclusión (D26); el desfase del reloj se mide contra
una referencia de hora con zona de la captura, nunca contra la hora de la corrida (D27); un CSV no reconocido se
omite sin procesarlo como texto (D28); LSDB de OSPF sin duplicados, aristas lsdb y un DOT por área (D29); comandos
abreviados con una sola regla en todo el registro (D30).
1.7.0 (ConfigParser 1.4.0): sin cambios de comportamiento. El código vive en el paquete netcap/ (51 módulos
ordenados por capas) y este archivo es la fachada que lo carga y reexporta. script_sha256 pasa a ser la huella de la
fachada y de todos los módulos del paquete, y product_files_sha256 los lista.
1.6.0 (ConfigParser 1.3.0): la salida de show tech-support se parte en secciones (cada encabezado
'------ show ... ------' es un bloque del mismo equipo; las secciones sin parser quedan con el estado tech_section y
solo se copian a raw_sanitized/ si están en TECH_RAW_SAFE_RES); una captura que empieza con 'sh tech' sin prompt se
acepta; la consola dice por qué se omitió cada archivo. 1.5.0 (ConfigParser 1.2.0): tabla inventario_ip, que
consolida las IPv4 de las demás tablas (una fila por dirección, equipo, rol y contexto) y aviso de IP reales o
seudonimizadas para el revisor.
1.4.0 (ConfigParser 1.1.0): las políticas del PDF "Access Control Policy Report" del FMC se evalúan como
equipos virtuales (cisco_fmc_acp) con las verificaciones FW y la nueva FL-05. 1.3.0: punto de extensión por
extensión de archivo (external_handlers) e interrupciones (Ctrl+C) con limpieza de emergencia. Ver CHANGELOG.md y
docs/netcap/.
Los parsers de prioridad 1 están validados contra samples/ (validado=si).
Los parsers marcados validado=no se escribieron a partir de documentación pública
del fabricante y NO están validados con salida real.
"""

import os
import sys

# Como guion (python motor/netcap_parser.py), el Python portátil de Windows (archivo ._pth) y el modo aislado (-I)
# no agregan la carpeta del guion a sys.path: se agrega aquí, igual que en process.py, para que la rama sin paquete
# de la fachada encuentre netcap/. Importado como paquete (motor.netcap_parser) no cambia nada.
if not __package__ and os.path.dirname(os.path.abspath(__file__)) not in sys.path:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


# --- fachada: inicio ---
def _reexportar(*modulos):
    """Reexporta los nombres de los módulos del paquete (también los privados)."""
    for mod in modulos:
        globals().update((k, v) for k, v in vars(mod).items() if not k.startswith('__') or k == '__version__')


if __package__:
    from .netcap import constantes as _m_constantes
    from .netcap import esquema as _m_esquema
    from .netcap import util as _m_util
    from .netcap import ipv4 as _m_ipv4
    from .netcap import fabricantes as _m_fabricantes
    from .netcap import comandos as _m_comandos
    from .netcap import firmas as _m_firmas
    from .netcap import entradas as _m_entradas
    from .netcap import seudonimizacion as _m_seudonimizacion
    from .netcap.redaccion import contexto as _m_redaccion_contexto
    from .netcap.redaccion import reglas as _m_redaccion_reglas
    from .netcap.redaccion import candidatos as _m_redaccion_candidatos
    from .netcap.redaccion import redactor as _m_redaccion_redactor
    from .netcap.redaccion import crudo as _m_redaccion_crudo
    from .netcap.redaccion import depuracion as _m_redaccion_depuracion
    from .netcap.redaccion import autochequeo as _m_redaccion_autochequeo
    from .netcap import fuentes as _m_fuentes
    from .netcap import modelo as _m_modelo
    from .netcap import dominios as _m_dominios
    from .netcap.parsers import registro as _m_parsers_registro
    from .netcap.parsers import comunes as _m_parsers_comunes
    from .netcap.parsers import acl_cisco as _m_parsers_acl_cisco
    from .netcap.parsers import nat_cisco as _m_parsers_nat_cisco
    from .netcap.parsers import asa_estado as _m_parsers_asa_estado
    from .netcap.parsers import reglas_ftd as _m_parsers_reglas_ftd
    from .netcap.parsers import pf_lectura as _m_parsers_pf_lectura
    from .netcap.parsers import nat_edgeos as _m_parsers_nat_edgeos
    from .netcap.parsers import config_cisco as _m_parsers_config_cisco
    from .netcap.parsers import config_asa as _m_parsers_config_asa
    from .netcap.parsers import config_ios as _m_parsers_config_ios
    from .netcap.parsers import clish as _m_parsers_clish
    from .netcap.parsers import cisco as _m_parsers_cisco
    from .netcap.parsers import edgeos as _m_parsers_edgeos
    from .netcap.parsers import routeros as _m_parsers_routeros
    from .netcap.parsers import pfsense as _m_parsers_pfsense
    from .netcap.parsers import hios as _m_parsers_hios
    from .netcap.parsers import conmutacion as _m_parsers_conmutacion
    from .netcap.parsers import redundancia_vecinos as _m_parsers_redundancia_vecinos
    from .netcap.parsers import enrutamiento as _m_parsers_enrutamiento
    from .netcap.parsers import vpn as _m_parsers_vpn
    from .netcap.parsers import sistema as _m_parsers_sistema
    from .netcap.parsers import variantes as _m_parsers_variantes
    from .netcap.parsers import complementarios as _m_parsers_complementarios
    from .netcap.parsers import fmc_csv as _m_parsers_fmc_csv
    from .netcap import piezas as _m_piezas
    from .netcap import resguardo as _m_resguardo
    from .netcap import copias as _m_copias
    from .netcap import segmentacion as _m_segmentacion
    from .netcap import corrida as _m_corrida
    from .netcap.politicas import pf_redes as _m_politicas_pf_redes
    from .netcap.politicas import acc as _m_politicas_acc
    from .netcap.politicas import vistas as _m_politicas_vistas
    from .netcap.politicas import acp as _m_politicas_acp
    from .netcap import consolidacion as _m_consolidacion
    from .netcap.verificaciones import edgeos_modelo as _m_verificaciones_edgeos_modelo
    from .netcap.verificaciones import ayudas as _m_verificaciones_ayudas
    from .netcap.verificaciones import usos_acl as _m_verificaciones_usos_acl
    from .netcap.verificaciones import nat as _m_verificaciones_nat
    from .netcap.verificaciones import eventos as _m_verificaciones_eventos
    from .netcap.verificaciones import acceso_ot as _m_verificaciones_acceso_ot
    from .netcap.verificaciones import tuneles as _m_verificaciones_tuneles
    from .netcap.verificaciones import administracion as _m_verificaciones_administracion
    from .netcap.verificaciones import cortafuegos as _m_verificaciones_cortafuegos
    from .netcap.verificaciones import estado as _m_verificaciones_estado
    from .netcap.verificaciones import borde as _m_verificaciones_borde
    from .netcap.verificaciones import vpn as _m_verificaciones_vpn
    from .netcap.verificaciones import capa2 as _m_verificaciones_capa2
    from .netcap.verificaciones import rutas as _m_verificaciones_rutas
    from .netcap.verificaciones import motor_v12 as _m_verificaciones_motor_v12
    from .netcap.verificaciones import motor as _m_verificaciones_motor
    from .netcap import analisis as _m_analisis
    from .netcap import comandos_faltantes as _m_comandos_faltantes
    from .netcap import perfil as _m_perfil
    from .netcap import comparacion as _m_comparacion
    from .netcap import inventario_ip as _m_inventario_ip
    from .netcap import tablas as _m_tablas
    from .netcap.salidas import exportador as _m_salidas_exportador
    from .netcap.salidas import reportes as _m_salidas_reportes
    from .netcap.salidas import xlsx as _m_salidas_xlsx
    from .netcap.salidas import html as _m_salidas_html
    from .netcap import pipeline as _m_pipeline
    from .netcap import selftest as _m_selftest
    from .netcap import cli as _m_cli
else:
    from netcap import constantes as _m_constantes
    from netcap import esquema as _m_esquema
    from netcap import util as _m_util
    from netcap import ipv4 as _m_ipv4
    from netcap import fabricantes as _m_fabricantes
    from netcap import comandos as _m_comandos
    from netcap import firmas as _m_firmas
    from netcap import entradas as _m_entradas
    from netcap import seudonimizacion as _m_seudonimizacion
    from netcap.redaccion import contexto as _m_redaccion_contexto
    from netcap.redaccion import reglas as _m_redaccion_reglas
    from netcap.redaccion import candidatos as _m_redaccion_candidatos
    from netcap.redaccion import redactor as _m_redaccion_redactor
    from netcap.redaccion import crudo as _m_redaccion_crudo
    from netcap.redaccion import depuracion as _m_redaccion_depuracion
    from netcap.redaccion import autochequeo as _m_redaccion_autochequeo
    from netcap import fuentes as _m_fuentes
    from netcap import modelo as _m_modelo
    from netcap import dominios as _m_dominios
    from netcap.parsers import registro as _m_parsers_registro
    from netcap.parsers import comunes as _m_parsers_comunes
    from netcap.parsers import acl_cisco as _m_parsers_acl_cisco
    from netcap.parsers import nat_cisco as _m_parsers_nat_cisco
    from netcap.parsers import asa_estado as _m_parsers_asa_estado
    from netcap.parsers import reglas_ftd as _m_parsers_reglas_ftd
    from netcap.parsers import pf_lectura as _m_parsers_pf_lectura
    from netcap.parsers import nat_edgeos as _m_parsers_nat_edgeos
    from netcap.parsers import config_cisco as _m_parsers_config_cisco
    from netcap.parsers import config_asa as _m_parsers_config_asa
    from netcap.parsers import config_ios as _m_parsers_config_ios
    from netcap.parsers import clish as _m_parsers_clish
    from netcap.parsers import cisco as _m_parsers_cisco
    from netcap.parsers import edgeos as _m_parsers_edgeos
    from netcap.parsers import routeros as _m_parsers_routeros
    from netcap.parsers import pfsense as _m_parsers_pfsense
    from netcap.parsers import hios as _m_parsers_hios
    from netcap.parsers import conmutacion as _m_parsers_conmutacion
    from netcap.parsers import redundancia_vecinos as _m_parsers_redundancia_vecinos
    from netcap.parsers import enrutamiento as _m_parsers_enrutamiento
    from netcap.parsers import vpn as _m_parsers_vpn
    from netcap.parsers import sistema as _m_parsers_sistema
    from netcap.parsers import variantes as _m_parsers_variantes
    from netcap.parsers import complementarios as _m_parsers_complementarios
    from netcap.parsers import fmc_csv as _m_parsers_fmc_csv
    from netcap import piezas as _m_piezas
    from netcap import resguardo as _m_resguardo
    from netcap import copias as _m_copias
    from netcap import segmentacion as _m_segmentacion
    from netcap import corrida as _m_corrida
    from netcap.politicas import pf_redes as _m_politicas_pf_redes
    from netcap.politicas import acc as _m_politicas_acc
    from netcap.politicas import vistas as _m_politicas_vistas
    from netcap.politicas import acp as _m_politicas_acp
    from netcap import consolidacion as _m_consolidacion
    from netcap.verificaciones import edgeos_modelo as _m_verificaciones_edgeos_modelo
    from netcap.verificaciones import ayudas as _m_verificaciones_ayudas
    from netcap.verificaciones import usos_acl as _m_verificaciones_usos_acl
    from netcap.verificaciones import nat as _m_verificaciones_nat
    from netcap.verificaciones import eventos as _m_verificaciones_eventos
    from netcap.verificaciones import acceso_ot as _m_verificaciones_acceso_ot
    from netcap.verificaciones import tuneles as _m_verificaciones_tuneles
    from netcap.verificaciones import administracion as _m_verificaciones_administracion
    from netcap.verificaciones import cortafuegos as _m_verificaciones_cortafuegos
    from netcap.verificaciones import estado as _m_verificaciones_estado
    from netcap.verificaciones import borde as _m_verificaciones_borde
    from netcap.verificaciones import vpn as _m_verificaciones_vpn
    from netcap.verificaciones import capa2 as _m_verificaciones_capa2
    from netcap.verificaciones import rutas as _m_verificaciones_rutas
    from netcap.verificaciones import motor_v12 as _m_verificaciones_motor_v12
    from netcap.verificaciones import motor as _m_verificaciones_motor
    from netcap import analisis as _m_analisis
    from netcap import comandos_faltantes as _m_comandos_faltantes
    from netcap import perfil as _m_perfil
    from netcap import comparacion as _m_comparacion
    from netcap import inventario_ip as _m_inventario_ip
    from netcap import tablas as _m_tablas
    from netcap.salidas import exportador as _m_salidas_exportador
    from netcap.salidas import reportes as _m_salidas_reportes
    from netcap.salidas import xlsx as _m_salidas_xlsx
    from netcap.salidas import html as _m_salidas_html
    from netcap import pipeline as _m_pipeline
    from netcap import selftest as _m_selftest
    from netcap import cli as _m_cli
_reexportar(_m_constantes, _m_esquema, _m_util, _m_ipv4, _m_fabricantes, _m_comandos, _m_firmas, _m_entradas,
            _m_seudonimizacion, _m_redaccion_contexto, _m_redaccion_reglas, _m_redaccion_candidatos,
            _m_redaccion_redactor, _m_redaccion_crudo, _m_redaccion_depuracion, _m_redaccion_autochequeo, _m_fuentes,
            _m_modelo, _m_dominios, _m_parsers_registro, _m_parsers_comunes, _m_parsers_acl_cisco,
            _m_parsers_nat_cisco, _m_parsers_asa_estado, _m_parsers_reglas_ftd, _m_parsers_pf_lectura,
            _m_parsers_nat_edgeos, _m_parsers_config_cisco, _m_parsers_config_asa, _m_parsers_config_ios,
            _m_parsers_clish, _m_parsers_cisco, _m_parsers_edgeos, _m_parsers_routeros, _m_parsers_pfsense,
            _m_parsers_hios, _m_parsers_conmutacion, _m_parsers_redundancia_vecinos, _m_parsers_enrutamiento,
            _m_parsers_vpn, _m_parsers_sistema, _m_parsers_variantes, _m_parsers_complementarios, _m_parsers_fmc_csv,
            _m_piezas, _m_resguardo, _m_copias, _m_segmentacion, _m_corrida, _m_politicas_pf_redes, _m_politicas_acc,
            _m_politicas_vistas, _m_politicas_acp, _m_consolidacion, _m_verificaciones_edgeos_modelo,
            _m_verificaciones_ayudas, _m_verificaciones_usos_acl, _m_verificaciones_nat, _m_verificaciones_eventos,
            _m_verificaciones_acceso_ot, _m_verificaciones_tuneles, _m_verificaciones_administracion,
            _m_verificaciones_cortafuegos, _m_verificaciones_estado, _m_verificaciones_borde, _m_verificaciones_vpn,
            _m_verificaciones_capa2, _m_verificaciones_rutas, _m_verificaciones_motor_v12, _m_verificaciones_motor,
            _m_analisis, _m_comandos_faltantes, _m_perfil, _m_comparacion, _m_inventario_ip, _m_tablas,
            _m_salidas_exportador, _m_salidas_reportes, _m_salidas_xlsx, _m_salidas_html, _m_pipeline, _m_selftest,
            _m_cli)
# --- fachada: fin ---


if __name__ == '__main__':
    sys.exit(main())
