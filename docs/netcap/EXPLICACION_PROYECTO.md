# netcap_parser: qué es y qué hace

> **Nota (ConfigParser 1.0.0).** Este documento describe el motor Netcap tal como se entregaba por separado. En ConfigParser el cliente no usa banderas: copia sus archivos en `entrada/` y ejecuta `python procesar.py` (ver `LEEME.txt` y `README.md` en la raíz del repositorio). El motor está en `motor/netcap_parser.py` (versión 1.3.0) y su línea de comandos se conserva para desarrollo y pruebas. La huella SHA-256 vigente de cada archivo está en el `SHA256SUMS.txt` de cada entrega.


Versión 1.2.5 (3 de diciembre de 2026).

## Para qué sirve

`netcap_parser.py` es un script de Python que se entrega al cliente para obtener la información de su red que necesita el proyecto, sin recibir sus secretos.

1. El cliente captura en sus equipos comandos de solo lectura (`show running-config`, `show version`, `show ip interface brief`, vecinos CDP/LLDP, rutas, ACL, NAT, VPN, etc.). Puede entregarlos como texto, Word, RTF o el CSV de eventos del FMC.
2. Corre el script en **su propio equipo**. El script no se conecta a nada, no usa la red y no modifica sus archivos.
3. El script quita contraseñas, llaves privadas, comunidades SNMP y hashes; arma tablas, reportes y hallazgos; y deja todo en `export/` y `export.zip`.
4. El área de seguridad del cliente revisa el paquete (`export/00_LEEME_REVISION.md` dice cómo) y nos lo envía.

## Qué procesa

- **Plataformas:**
  - **validadas con muestras:** Cisco IOS, IOS-XE, ASA y Firepower/FTD; Ubiquiti EdgeOS/VyOS; MikroTik RouterOS; pfSense; Hirschmann HiOS;
  - **solo identificación y parsers básicos (validado = no):** NX-OS, Dell OS9/OS10, Catalyst 9800/AireOS y Cisco ISE.
- **Formatos:** texto de terminal (también con basura de la sesión: códigos ANSI, `--More--`, retrocesos, anotaciones de la herramienta de captura), Word `.docx` (párrafos, tablas, cuadros de texto), RTF (MobaXterm, SecureCRT, Word), CSV de eventos de conexión del FMC, respaldos de RANCID y `router.db`.
- **Reconocimiento:** cada equipo por su prompt (`equipo#`, `[admin@equipo] >`, etc.) y cada comando por su texto, aunque esté abreviado (`sh ip int br`). Varias capturas del mismo equipo se unen; si hay dos configuraciones completas distintas, se evalúa la más reciente.

## Cómo funciona, en orden

1. **Lectura y limpieza.** Decodifica el archivo (UTF-8, UTF-16, cp1252, RTF, docx) y quita la basura de la terminal sin tocar las líneas reales.
2. **Segmentación.** Divide cada captura en sesiones (equipos) y bloques (comandos).
3. **Redacción.** Línea por línea y con el contexto del comando, reemplaza cada secreto por `<REDACTED:tipo>`: contraseñas, hashes, llaves precompartidas, comunidades, llaves de RADIUS/TACACS, autenticación de OSPF/BGP/HSRP, llaves privadas PEM, scripts de RouterOS. Los certificados son públicos y se conservan.
4. **Parsers.** Convierten cada comando en registros: interfaces, rutas, vecinos, ACL, NAT, VPN, VLAN, MAC, ARP, OSPF, BGP, STP, inventario, etc.
5. **Verificaciones.** Un catálogo fijo de 43 verificaciones:
   - `FW-01` a `FW-12`: política de firewall;
   - `FL-01` a `FL-04`: flujos;
   - `MG-01` a `MG-11`: plano de gestión;
   - `ST-01` a `ST-09`: estado;
   - `SEC-01`: secretos en claro;
   - `HA-01` y `HA-02`: alta disponibilidad;
   - `RT-01` a `RT-03`: enrutamiento;
   - `L2-01`: capa 2.

   Cada hallazgo trae severidad, confianza y la referencia `archivo:línea` de su evidencia.
6. **Productos.** Tablas CSV, libro Excel, informe HTML imprimible, reportes Markdown, fichas por equipo, diagramas y la lista de comandos que faltan.
7. **Autochequeo.** Antes de empaquetar busca cada valor secreto conocido en todo lo escrito. Si encuentra uno, borra `export/` y termina con código 3, sin paquete.

## Qué entrega

| Carpeta o archivo | Contenido |
|---|---|
| `export/tables/*.csv` | Equipos, interfaces, rutas, vecinos, ACL, políticas, NAT, VPN, VLAN, MAC, ARP, OSPF, BGP, STP, hallazgos, cobertura, redacciones y más |
| `export/netcap_<fecha>.xlsx` | Todas las tablas con formato y un diccionario de columnas |
| `export/reporte.html` | Informe imprimible (carta) |
| `export/reports/*.md` | Resumen, hallazgos, cobertura, segmentación y flujos |
| `export/devices/*.md` | Ficha por equipo |
| `export/configs_sanitized/` | Configuración redactada, alineada con la fuente (la línea N es la línea N de la captura) |
| `export/raw_sanitized/` | Salida redactada de cada comando, también de los que tienen parser, para que no se pierda lo que las tablas no guardan |
| `export/diagrams/*.dot` | Topología, flujos y OSPF |
| `export/comandos_faltantes.txt` | Comandos de solo lectura que conviene pedir |
| `export/00_LEEME_REVISION.md`, `manifest.json` | Guía de revisión; versión, huellas SHA-256 y resultado del autochequeo |
| `export.zip`, `export.zip.sha256` | El paquete que se envía |
| `local_only/` | Bitácora y, con `--pseudonymize`, el mapa de seudónimos. **No se envía** |

## Uso básico

```
python netcap_parser.py --input C:\capturas --output C:\salida
```

Opciones frecuentes:
- `--zones` / `--networks`: mapas de dominios (IT, OT, OT-DMZ, MGMT, EXTERNAL);
- `--pseudonymize`: reemplaza las IPv4 por seudónimos;
- `--no-raw`: no copia la salida cruda;
- `--diff`: compara contra una corrida anterior;
- `--lifecycle`: agrega fechas de fin de soporte;
- `--org-label`, `--project-label` y `--logo`: datos de la portada.

`python netcap_parser.py --selftest --samples samples` corre las pruebas incluidas.

Códigos de salida:
- **0:** todo procesado;
- **2:** terminó con advertencias (archivos omitidos, comandos sin parser, comandos que modifican el equipo en la captura);
- **1:** error de argumentos o interno;
- **3:** el autochequeo encontró un secreto; no hay paquete.

La guía completa para el operador está en `LEEME_USO.md`, y la especificación vigente en `ESPECIFICACION_v1.2.5.md`.

## Requisitos y garantías

- **Requisitos:**
  - Python 3.8 o posterior. Se probó con 3.13; la sintaxis es compatible con 3.8.
  - Solo la biblioteca estándar: no hay que instalar nada.
- **Garantías:**
  - Sin red ni DNS.
  - Sin `subprocess`, `eval`, `exec`, `pickle`, `ctypes` ni imports dinámicos.
  - No modifica, mueve ni borra las entradas.
  - Escribe solo dentro de `--output`.
  - Ningún secreto aparece en consola, bitácora, mensajes ni salidas.
  - Dos corridas sobre la misma entrada dan el mismo paquete, salvo las fechas.

## Qué no se envía, a propósito

- Los secretos y las llaves privadas.
- La salida de los comandos que muestran secretos sin una palabra clave que permita redactarlos: `show snmp ...`, `show tech`, `show key chain`, `show crypto isakmp key`, `show standby` (salvo `brief`), `/ppp secret`, scripts y similares.
- El texto antes del primer prompt y los archivos sin prompts: banners, login o listas que no son capturas.
- Las imágenes pegadas en Word: se cuentan en `files.csv` y conviene pedir esa salida como texto.

## Contenido de este zip

| Archivo | Para qué |
|---|---|
| `netcap_parser.py` | El script (lo único que necesitaba el cliente; desde Netcap 1.7.0 va con la carpeta `netcap/`, el paquete con el código) |
| `EXPLICACION_PROYECTO.md` | Este documento |
| `ULTIMOS_CAMBIOS.md` | Resumen de las versiones 1.2.4 y 1.2.5 |
| `LEEME_USO.md` | Guía para el operador |
| `ESPECIFICACION_v1.2.5.md`, `SUPUESTOS.md` | Especificación vigente y decisiones de interpretación |
| `CHANGELOG.md` | Historia completa de cambios |
| `INFORME_PRUEBAS_v1.2.5.md`, `INFORME_CORRECCIONES_v1.2.4.md`, `INFORME_PRUEBAS_v1.2.1.md` | Pruebas y correcciones |
| `test_netcap_parser.py`, `samples/`, `fixtures_v12/`, `selftest_output.txt`, `DETERMINISMO_samples_v1.2.1.md` | Pruebas automáticas, muestras sintéticas y resultados |
