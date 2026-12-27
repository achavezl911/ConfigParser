# netcap_parser 1.2.5: especificación vigente

> **Nota (ConfigParser 1.0.0).** Este documento describe el motor Netcap tal como se entregaba por separado. En ConfigParser el cliente no usa banderas: copia sus archivos en `entrada/` y ejecuta `python procesar.py` (ver `LEEME.txt` y `README.md` en la raíz del repositorio). El motor está en `motor/netcap_parser.py` (versión 1.4.0 desde ConfigParser 1.1.0) y su línea de comandos se conserva para desarrollo y pruebas. La huella SHA-256 vigente de cada archivo está en el `SHA256SUMS.txt` de cada entrega.
> Los cambios de la 1.3.0 (punto de extensión `external_handlers` e interrupciones) están en `docs/ARQUITECTURA.md` §7.1 y en `CHANGELOG.md` de la raíz. Los de la 1.4.0 (políticas del PDF de la ACP como equipos virtuales `cisco_fmc_acp`, FL-05 y referencias por página) están en la sección 12 de este documento y en `docs/ARQUITECTURA.md` §13.


Este documento consolida la especificación original (`PROMPT.md` del kit v1.0) con las correcciones de las versiones 1.2.0, 1.2.1, 1.2.2, 1.2.3, 1.2.4 y 1.2.5. Todo lo de v1.0 sigue vigente salvo lo que aquí se cambia. El detalle de cada cambio está en `CHANGELOG.md` y los supuestos de interpretación, en `SUPUESTOS.md`.

## 1. Reglas que no cambian

- Python 3.8 a 3.13, solo biblioteca estándar.
- Procesamiento local, sin red ni DNS. La herramienta nunca se conecta a equipos ni ejecuta procesos externos (sin `subprocess`, `eval`, `exec`, `pickle`, `ctypes` ni imports dinámicos).
- Nunca modifica las entradas y solo escribe dentro de `--output`.
- Ningún secreto en ninguna salida, bitácora, consola ni excepción.
- Textos del producto en español; nombres de comandos y de campos del fabricante tal cual.
- CSV en UTF-8 con BOM.
- Ningún dato real de clientes en el código, las fixtures ni los mensajes.

## 2. Línea de comandos

```
python netcap_parser.py --input RUTA [RUTA ...] --output DIR [opciones]
python netcap_parser.py --selftest --samples DIR_SAMPLES
python netcap_parser.py --version
```

| Opción | Uso |
|---|---|
| `--zones CSV`, `--networks CSV` | Mapas de dominio (`device,interface_or_zone,domain` y `cidr,domain`) |
| `--pseudonymize`, `--pseudo-key-file` | Seudonimización de IPv4 (HMAC por /24) |
| `--no-raw` | Desde la 1.2.5 la salida cruda ya redactada (`raw_sanitized/`) se copia por defecto; `--no-raw` la omite (lo que las tablas no guardan no queda en el paquete). `--include-raw` se acepta por compatibilidad y no se puede usar junto con `--no-raw` |
| `--overwrite`, `--max-file-mb` | Reúso de `--output` y límite por archivo |
| `--logo PNG`, `--org-label`, `--project-label` | Portada, encabezado y pie de `reporte.html` |
| `--diff EXPORT_ANTERIOR` | Comparación contra una corrida previa (`cambios.csv`) |
| `--lifecycle CSV` | Fechas de fin de venta y de soporte provistas por el usuario |
| `--stale-days N` (7), `--bgp-drops N` (10), `--clock-skew S` (300) | Umbrales de ST-05, ST-07 y MG-11 (desde la 1.2.4, 0 es un valor válido; un valor negativo es error) |

Códigos de salida:

| Código | Significado |
|---|---|
| `0` | Todo procesado |
| `2` | Terminó con advertencias: archivos omitidos, comandos `unparsed`, `truncated` o `error_parser`, o un candidato con forma de palabra común en una posición donde podría ser un secreto (las secciones `tech_section` de un `show tech-support`, 1.6.0, no cuentan) |
| `1` | Error fatal: argumentos, mapas, permisos o `--output`; también un error interno inesperado (sin traza; se borra `export/` si ya se había escrito) |
| `3` | El autochequeo encontró un valor secreto en las salidas, o hay más candidatos de los que puede vigilar: no hay paquete |

## 3. Redacción y autochequeo

1. **Reglas por plataforma y contexto.** Cada valor se clasifica antes de redactarlo:
   - `secreto`: se reemplaza por `<REDACTED:tipo>`;
   - `referencia_archivo`: por ejemplo, una ruta en `private-key /config/auth/x.key`;
   - `valor_fijo`: por ejemplo, `storage-key none`;
   - `bloque_publico`: certificados. Se cuentan y, desde la 1.2.5, se conservan completos.

   `redactions.csv` lista archivo, línea, equipo, tipo y clasificación, nunca el valor.
2. **Registro en memoria.** Durante la lectura se guardan en memoria, con su posición archivo:línea, los valores redactados y los candidatos amplios de la fuente cruda:
   - el token que sigue a `key|password|passwd|secret|community|pw|psk|pre-shared-key|auth|priv|md5|sha|shared|key-string` (en minúsculas, o todo en mayúsculas en una plantilla);
   - el valor de autenticación de HSRP/VRRP/GLBP;
   - la contraseña de toda URL `esquema://usuario:contraseña@`;
   - los campos XML de secreto (sin llaves públicas).

   Se descartan las palabras de configuración, los asteriscos (`*****`), los valores de menos de 4 caracteres y las líneas de texto libre (descripciones, banners, ubicación, contacto). Los valores redactados no tienen tope; los candidatos, 1 000 000: si se supera, la corrida falla cerrada (código 3).
3. **Depuración de valores conocidos (1.2.4).** Antes de escribir cada salida (también el XML interno del `.xlsx` y `run.log`), un valor redactado con forma de secreto que reaparece fuera de su posición (reúso, `| include <valor>`, descripción) se reemplaza por `<REDACTED:tipo>`. `secret_scan.values_scrubbed` lo cuenta. Los valores con forma de palabra común, número o dirección (`public`, `1234`) no se depuran. Frontera (1.4.0): un valor de 4 a 7 caracteres cuenta si el carácter anterior y el siguiente no son alfanuméricos ASCII (`clave Zq9vL.` o `(Zq9vL)` sí; `xZq9vL` no); uno de 8 caracteres o más cuenta en cualquier aparición, aunque esté pegado a letras o dígitos.
4. **Búsqueda en las salidas.** Antes de empaquetar, cada valor, y sus formas con escape XML, HTML, CSV, JSON y Markdown, se busca en todo lo escrito, incluido el interior del `.xlsx` y `local_only/`. Se usa la misma frontera que en el punto 3; los valores con forma de palabra común conservan la de siempre (ni antes ni después letra, dígito, `_`, `.` o `-`). La búsqueda es lineal: índice por el tramo más largo de caracteres de valor (forma común), por el tramo alfanumérico más largo (secretos de 4 a 7 caracteres) o por los primeros 8 caracteres en un árbol de prefijos (secretos de 8 o más).
5. **Resultado: se decide por acierto (1.2.4).**
   - En las salidas alineadas con la fuente (`configs_sanitized`, `raw_sanitized`), un acierto en la línea donde se registró el valor es fuga siempre. Si el valor es un candidato con forma de palabra común, se informa como advertencia (código 2) con archivo y línea.
   - Un valor redactado por regla con forma de secreto es fuga en cualquier salida.
   - Es ambiguo (se cuenta en `manifest.json` y no detiene la corrida) un acierto en otra línea de una salida alineada, un valor con forma de palabra común, o un candidato que aparece en una salida no alineada y también en la fuente fuera de sus posiciones secretas.
   - Toda fuga borra `export/`, no genera el paquete y termina con código 3, con archivo, línea, tipo y longitud. `run.log` se reescribe sin ninguna línea que contenga un valor registrado.
6. **Comandos tecleados (1.2.4).** Un comando tecleado en modo configuración se redacta con el contexto de su submodo y con las abreviaturas expandidas, y se publica solo su verbo (`snmp-server <comando de configuración omitido>`); `do <comando> | <filtro> <patrón>` se publica sin el patrón. Los avisos de comandos que modifican el equipo traen solo el conteo y los números de línea.
7. **Salida cruda (1.2.5).** Se copia por defecto la salida de todos los comandos, con o sin parser (una configuración va a `configs_sanitized/` y no se repite). Solo se omiten, con el encabezado y el motivo, los comandos cuya salida muestra secretos sin palabra clave o sin el contexto de configuración (sección 11). En la salida cruda, un candidato a secreto que ninguna regla redactó queda como `<REDACTED:candidato>`.
8. **SEC-01.** Informa, por equipo y tipo, los secretos que venían en claro en la fuente. Desde la 1.2.1 el digest MD5 de VTP (`vtp_md5_digest`) se sigue redactando, pero no genera SEC-01: es un valor derivado, no un secreto almacenado (C-05).

## 4. Productos en `export/`

| Producto | Contenido |
|---|---|
| `tables/*.csv` | Ver la sección 6 |
| `reports/*.md` | Resumen, hallazgos, cobertura, segmentación y flujos |
| `devices/*.md` | Documentación por equipo |
| `configs_sanitized/<equipo>.txt` | Línea N = línea N de la fuente, más `<equipo>.meta.json` |
| `diagrams/topology.dot`, `flows.dot`, `ospf_graph.dot` | Solo si tienen datos |
| `netcap_<AAAAMMDD-HHMMSS>.xlsx` | Libro con todas las tablas y formato. Encabezados en español; la última hoja, «Diccionario», da clave técnica (la de los CSV), etiqueta, descripción y tablas de cada columna. Los números van como número (C-23, C-24) |
| `reporte.html` | Informe imprimible en carta: el cuerpo va dentro de una tabla cuyo `thead`/`tfoot` repiten encabezado y pie en cada página sin solaparse; sin salto forzado por equipo; cobertura resumida por verificación (C-19 a C-22) |
| `comandos_faltantes.txt` | Solo comandos de lectura que pasan la lista de bloqueo (sección 7) |
| `00_LEEME_REVISION.md` | Guía de revisión |
| `manifest.json` | Versión, huella del programa (`script_sha256`: la fachada `netcap_parser.py` y el paquete `netcap/`), SHA-256 de cada entrada y de cada salida, conteos, `secret_scan` y metadatos de `configs_sanitized` |

`export.zip` se arma con orden y fechas fijas. Dos corridas sobre la misma entrada producen los mismos hashes, salvo los campos que dependen de la fecha de corrida.

## 5. Verificaciones

`findings.csv` tiene un hallazgo por (equipo, verificación), con su severidad máxima, condición, confianza y número de ocurrencias. Cuando hay varias ocurrencias, la descripción termina en «Detalle en Ocurrencias.»: la hoja Ocurrencias del libro es `finding_items.csv` (C-25). `finding_items.csv` tiene cada ocurrencia con archivo, línea, objeto, evidencia y confianza. `checks_coverage.csv` dice, por equipo, si cada verificación se evaluó y por qué no.

Valores de `confianza`: `confirmado por config`, `confirmado por salida`, `inferido` y, desde la 1.2.1, `no concluyente` (FW-11 de una ACL estándar en un export RANCID IOS/IOS-XE sin líneas `snmp-server community`, o en una configuración con el filtro de secretos de `comandos_faltantes.txt`: severidad informativa, C-06). Desde la 1.2.4 la confianza sale de la fuente de la evidencia (configuración o salida) y un hallazgo agrupado lleva la de su ocurrencia más severa (no existe el valor `mixta`).

Desde la 1.2.4, una verificación que afirma una ausencia (FW-09, FW-11, FW-12, MG-01, MG-03, MG-04, MG-08, MG-09, MG-10) exige la configuración o las reglas completas y sin filtro; con una captura parcial, si no hay evidencia, queda «no evaluada» con el motivo.

## 6. Tablas y catálogo de verificaciones

| Tabla | Columnas |
|---|---|
| `files.csv` | `file`, `sha256`, `size_bytes`, `encoding`, `line_endings`, `status`, `devices`, `images_ignored`, `message` |
| `devices.csv` | `device_id`, `hostname`, `platform`, `model`, `sw_version`, `lina_version`, `serials`, `uptime`, `last_config_change`, `last_reload_reason`, `ha_mode`, `management_ip`, `manager`, `config_complete`, `source_files`, `fuente_hostname`, `fuente_plataforma`, `plataforma_validada`, `clock`, `clock_offset_s`, `lifecycle`, `rom_version`, `image_file`, `config_register`, `license` (1.2.5) |
| `units.csv` | `device_id`, `unit`, `model`, `serial`, `ha_role`, `ha_state`, `fuente_ha`, `source_ref` (si los campos salen de archivos distintos: `serial=archivo:línea; ha_role=...; ha_state=...`, C-16) |
| `inventory_components.csv` | `device_id`, `name`, `descr`, `pid`, `vid`, `sn`, `source_ref` |
| `commands.csv` | `device_id`, `file`, `line_start`, `line_end`, `command`, `status`, `parser`, `records`, `validated` |
| `interfaces.csv` | `device_id`, `interface`, `nameif_or_zone`, `domain`, `domain_source`, `vrf`, `ipv4`, `prefix_len`, `standby_ip`, `secondary_ips`, `vip`, `admin_status`, `oper_status`, `vlan`, `security_level`, `management_only`, `description`, `port_status`, `duplex`, `speed`, `media_type`, `ip_method` (1.2.5), `source_ref` |
| `vrfs.csv` | `device_id`, `vrf`, `rd`, `interfaces`, `source_ref` |
| `routes.csv` | `device_id`, `table`, `code`, `protocol`, `prefix`, `prefix_len`, `next_hop`, `interface`, `ad`, `metric`, `age`, `selected`, `ecmp_index`, `fuente`, `artefacto`, `source_ref` |
| `neighbors.csv` | `device_id`, `protocol`, `neighbor_id`, `neighbor_ip`, `local_interface`, `remote_interface`, `remote_name`, `remote_platform`, `remote_version`, `capabilities`, `native_vlan`, `duplex` (1.2.5), `state`, `uptime`, `remote_as`, `prefixes_received`, `established`, `drops`, `last_reset`, `source_ref`, `notification` (1.2.1, C-12) |
| `acl_entries.csv` | `device_id`, `acl`, `line`, `row_type`, `rule_id`, `rule_name`, `action`, `protocol`, `src_if`, `src`, `src_port`, `dst_if`, `dst`, `dst_port`, `hitcnt`, `inactive`, `applied_as`, `source_ref` |
| `policy_rules.csv` | `device_id`, `policy`, `section`, `order`, `rule_id`, `rule_name`, `category`, `action`, `src_zones`, `dst_zones`, `src_domains`, `dst_domains`, `src_networks`, `dst_networks`, `dst_ports`, `log_dc`, `log_begin`, `log_end`, `ips_policy`, `hits_acl`, `hits_policy`, `shadowed_by`, `source_ref` |
| `nat_rules.csv` | `device_id`, `section`, `line`, `type`, `real_if`, `mapped_if`, `original`, `translated`, `translate_hits`, `untranslate_hits`, `real_domain`, `fuente`, `source_ref` |
| `objects.csv` | `device_id`, `kind`, `name`, `members`, `source_ref` |
| `mgmt_plane.csv` | `device_id`, `item`, `value_sanitized`, `evaluated`, `evidence` |
| `vlans.csv` | `device_id`, `vlan`, `name`, `status`, `ports`, `fuente`, `source_ref` |
| `port_channels.csv` | `device_id`, `port_channel`, `protocol`, `status`, `members`, `fuente`, `source_ref` |
| `arp.csv` | `device_id`, `vrf`, `ip`, `mac`, `interface`, `age`, `type`, `source_ref` |
| `mac_table.csv` | `device_id`, `vlan`, `mac`, `type`, `port`, `source_ref` |
| `span_sessions.csv` | `device_id`, `session`, `type`, `state`, `source`, `direction`, `destination`, `source_ref` |
| `vpn_peers.csv` | `device_id`, `peer`, `local_address`, `kind`, `state`, `interface`, `remote_networks`, `uptime`, `source_ref` |
| `ntp_associations.csv` | `device_id`, `server`, `reference`, `stratum`, `reach`, `status`, `synced`, `source_ref` |
| `ospf_lsdb_router.csv` | `device_id`, `area`, `lsa_id`, `adv_router`, `link_type`, `link_id`, `link_data`, `metric`, `source_ref` |
| `ospf_lsdb_external.csv` | `device_id`, `prefix`, `prefix_len`, `adv_router`, `metric_type`, `metric`, `forward_address`, `tag`, `source_ref` |
| `failover_events.csv` | `device_id`, `time`, `from_state`, `to_state`, `reason`, `unit`, `source_ref` |
| `route_summary.csv` | `device_id`, `source`, `networks`, `subnets`, `replicates`, `overhead`, `memory_bytes`, `routes_csv`, `coincide`, `source_ref` |
| `nat_stats.csv` | `device_id`, `in_use`, `most_used`, `source_ref` |
| `route_lookups.csv` | `device_id`, `query`, `vrf`, `prefix`, `prefix_len`, `protocol`, `ad`, `metric`, `next_hop`, `interface`, `result`, `source_ref` |
| `transceivers.csv` | `device_id`, `port`, `temperature_c`, `voltage_v`, `current_ma`, `tx_dbm`, `rx_dbm`, `alarms`, `source_ref` |
| `interface_errors.csv` | `device_id`, `port`, `align_err`, `fcs_err`, `xmit_err`, `rcv_err`, `undersize`, `out_discards`, `single_col`, `multi_col`, `late_col`, `excess_col`, `carri_sen`, `runts`, `giants`, `source_ref` |
| `stp.csv` | `device_id`, `vlan`, `protocol`, `root_priority`, `root_address`, `root_cost`, `root_port`, `bridge_priority`, `bridge_address`, `is_root`, `interface`, `role`, `state`, `cost`, `prio_nbr`, `type`, `source_ref` |
| `ospf_interfaces.csv` | `device_id`, `interface`, `status`, `enabled`, `address`, `area`, `area_type`, `network_type`, `cost`, `ospf_state`, `passive`, `neighbors`, `adjacent`, `router_id`, `auth`, `source_ref` |
| `ospf_border_routers.csv` | `device_id`, `router_id`, `route_type`, `cost`, `via`, `interface`, `kind`, `area`, `source_ref` |
| `ospf_lsdb_network.csv` | `device_id`, `area`, `lsa_id`, `adv_router`, `mask_len`, `attached_routers`, `source_ref` |
| `ospf_lsdb_summary.csv` | `device_id`, `area`, `kind`, `lsa_id`, `mask_len`, `adv_router`, `metric`, `source_ref` |
| `bgp_rib.csv` | `device_id`, `query`, `prefix`, `next_hop`, `metric`, `locprf`, `weight`, `as_path`, `origin`, `status`, `best`, `source_ref` |
| `bgp_advertised.csv` | `device_id`, `neighbor`, `prefix`, `next_hop`, `metric`, `locprf`, `weight`, `as_path`, `origin`, `status`, `best`, `source_ref` |
| `pf_state_stats.csv` | `device_id`, `section`, `name`, `total`, `rate` (solo numérico o vacío), `source_ref`, `ipv6` (1.2.1, C-14) |
| `ospf_routers.csv` | `router_id`, `areas` (sin duplicados ni `[Stub]`), `abr`, `asbr`, `links`, `externals`, `external_tags`, `seen_by`, `source_ref`, `stub_areas` (1.2.1, C-15) |
| `cambios.csv` | `categoria`, `device_id`, `objeto`, `cambio`, `antes`, `despues` |
| `flows.csv` | `device`, `src_zone`, `dst_zone`, `src_domain`, `dst_domain`, `src_ip`, `dst_ip`, `protocol`, `dst_port`, `app`, `action`, `rule`, `connections`, `initiator_bytes`, `responder_bytes`, `first_seen`, `last_seen`, `source_ref` |
| `segmentation_matrix.csv` | `level`, `src`, `dst`, `basis`, `action`, `rules`, `services`, `hits_or_connections` |
| `topology_edges.csv` | `a_device`, `a_interface`, `b_device`, `b_interface`, `via`, `resolved`, `source_ref` |
| `findings.csv` | `finding_id`, `check`, `severity`, `device_id`, `object`, `description`, `evidence_ref`, `recommendation_category`, `domain_note`, `condicion`, `confianza`, `ocurrencias` |
| `finding_items.csv` | `item_id`, `finding_id`, `check`, `severity`, `device_id`, `object`, `description`, `file`, `line`, `evidence_ref`, `recommendation_category`, `domain_note`, `confianza` |
| `checks_coverage.csv` | `device_id`, `check`, `evaluated`, `reason` |
| `redactions.csv` | `file`, `line`, `device_id`, `type`, `clasificacion` |
| `rancid_inventory.csv` | `host`, `type`, `state`, `comment`, `format`, `captured`, `device_id`, `cruce`, `source_ref` |
| `inventario_ip.csv` | `ip`, `prefix_len`, `tipo`, `rol`, `device_id`, `interfaz`, `vrf`, `mac`, `red`, `dominio`, `detalle`, `tabla_origen`, `source_ref` (1.5.0: consolida las IPv4 de las demás tablas; reglas en `docs/ARQUITECTURA.md` §14) |

| ID | Verificación | Recomendación |
|---|---|---|
| FW-01 | Permiso con origen any, destino any y protocolo ip/any | restringir origen y destino |
| FW-02 | Regla de usuario con cero aciertos | revisar y retirar regla sin uso |
| FW-03 | Regla sombreada por reglas anteriores | reordenar o retirar regla redundante |
| FW-04 | Protocolo inseguro permitido entre dominios distintos | deshabilitar protocolo |
| FW-05 | Regla de permiso sin registro | habilitar registro |
| FW-06 | Permiso entre dominios distintos sin política de intrusión | habilitar inspección de intrusiones |
| FW-07 | NAT estático o rdr que expone un equipo interno hacia EXTERNAL | restringir exposición externa |
| FW-08 | Regla NAT sin traducciones en ningún sentido | revisar y retirar regla sin uso |
| FW-09 | Acción por defecto permisiva o sin bloqueo por defecto | establecer bloqueo por defecto |
| FW-10 | Puerto industrial permitido desde IT o EXTERNAL hacia OT | restringir origen |
| FL-01 | Flujo permitido a puerto industrial desde IT o EXTERNAL hacia OT | restringir origen |
| FL-02 | Flujo permitido de administración en claro | deshabilitar protocolo |
| FL-03 | Flujo permitido por una regla any-any (FW-01) | restringir regla |
| FL-04 | Flujos bloqueados entre dominios con OT u OT-DMZ | validar origen de los intentos bloqueados |
| FL-05 | Regla sin conexiones en los eventos exportados del FMC (1.4.0; solo políticas evaluadas desde el PDF de la ACP, sección 12) | confirmar el uso y retirar la regla si no se necesita |
| MG-01 | Telnet habilitado para administración | deshabilitar protocolo |
| MG-02 | Administración desde cualquier origen o por interfaz EXTERNAL | restringir origen de administración |
| MG-03 | Servidor HTTP sin cifrar habilitado (ip http server) | deshabilitar servicio |
| MG-04 | SNMP v1/v2c con comunidad configurada | migrar a protocolo seguro (SNMPv3) |
| MG-05 | Sin servidor NTP | configurar sincronización de hora |
| MG-06 | Sin servidor de registro remoto | habilitar registro remoto |
| MG-07 | Credenciales en texto claro, reversibles o con hash MD5 | usar almacenamiento robusto de credenciales |
| ST-01 | Vecino de ruteo no establecido | revisar adyacencia |
| ST-02 | Failover degradado | revisar alta disponibilidad |
| ST-03 | Interfaz err-disabled o habilitada sin enlace | revisar estado de interfaz |
| SEC-01 | Secretos en claro en la fuente entregada | corregir el filtro del repositorio de configuraciones y rotar las credenciales |
| MG-08 | EdgeOS/VyOS: interfaz sin firewall local, firewall sin uso o diferencia entre equipos del mismo rol | aplicar y homologar el firewall local |
| MG-09 | Administración (SSH, GUI o SNMP) permitida desde orígenes públicos en interfaces WAN | restringir origen de administración |
| MG-10 | Respaldo de configuración por protocolo sin cifrar (FTP, TFTP, HTTP) | usar un protocolo cifrado (SCP, SFTP o HTTPS) |
| FW-11 | ACL definida sin uso (sin access-group ni otra referencia) | revisar y retirar ACL sin uso |
| FW-12 | Interfaz de datos del ASA sin ACL de entrada | aplicar ACL de entrada por interfaz |
| ST-04 | Interfaz con OSPF habilitado y sin vecino | revisar adyacencia o declarar la interfaz pasiva |
| ST-05 | WireGuard: par sin handshake o con el último handshake antiguo | revisar el túnel |
| ST-06 | IPsec: par configurado sin SA establecida (en ASA, solo pares de un crypto map; sin pares con el túnel deshabilitado) | revisar el túnel |
| ST-07 | BGP inestable: conexiones caídas sobre el umbral o reinicio por error de mensaje | revisar estabilidad del enlace y del par |
| HA-01 | Par de firewall con la secundaria activa o último failover manual | validar el estado esperado del par |
| HA-02 | CARP en MASTER en todas las VIP con pfsync sin portadora o sin par | restablecer el par de alta disponibilidad |
| RT-01 | Ruta estática con next-hop sin entrada ARP en el mismo equipo (no aplica a next-hop por VTI, túnel, WireGuard, PPP, GRE u OpenVPN) | revisar next-hop |
| RT-02 | Prefijos conectados traslapados en interfaces distintas del mismo equipo | corregir direccionamiento |
| RT-03 | El mismo prefijo se enruta hacia dominios distintos según el equipo | revisar direccionamiento entre dominios |
| MG-11 | Reloj del equipo desfasado o sin sincronización NTP | sincronizar la hora con NTP |
| ST-08 | IPsec: tunnel-group L2L sin crypto map que lo use (configuración huérfana), severidad baja | retirar la configuración huérfana o asociarla a un crypto map |
| ST-09 | IPsec: par con el túnel deshabilitado administrativamente, informativa | confirmar que el túnel deshabilitado es intencional |
| L2-01 | VLAN referenciada en un puerto que no existe en la base de VLAN: media en acceso, baja en troncal | crear la VLAN o retirarla del puerto |

Los parsers de la versión 1.2.0 están registrados con `validated=False`: aparecen como `validated=no` en `commands.csv` hasta que haya una muestra real en `samples/`.

## 7. `comandos_faltantes.txt` (1.2.1)

- **Lista de bloqueo (C-01).** Antes de escribir el archivo, cada comando pasa por `command_blocked()`. El que falla no se escribe y queda en `local_only/run.log` («comandos_faltantes: comando bloqueado (motivo) para equipo: comando»). Se bloquean:
  - `show running-config` sin este filtro exacto: `show running-config | exclude password|passwd|secret|key|community|snmp-server|authentication|://` (en NX-OS, el mismo conjunto como `exclude` encadenados);
  - `show configuration`, `show configuration commands`, `wg showconf`, `config.xml`, `/export` y comandos de respaldo en EdgeOS, pfSense y RouterOS;
  - en cualquier plataforma: `show tech-support`, `show startup-config`, `more system:`, `show snmp ...`, `show vtp password`, `show standby`/`show vrrp` sin `brief`, y todo comando con `key`, `community`, `password` o `secret` antes del `|`;
  - lo que no sea un comando de lectura conocido (`show`, `pfctl -s`, `print` de RouterOS, etc.) o contenga `clear`, `debug`, `reload`, `configure`, `write`, `copy`, `delete`, `set`, `commit`...
- **Funciones presentes (C-02).** No se piden comandos de OSPF, BGP, IPsec, WireGuard o failover a un equipo cuya configuración no tiene esa función. Si la configuración no está en la fuente, se piden como condicionales («si el equipo corre X»), salvo que la fuente ya muestre la función (vecinos, LSDB, RIB, SA).
- **Formato (C-03).** La nota va en su propia línea, antes del comando: `!` en Cisco, Dell y Hirschmann; `#` en EdgeOS, pfSense y RouterOS. Sin tabuladores. En EdgeOS, `show ip route <prefijo>/<len>` sin `longer-prefixes` ni máscara punteada.
- **Objetos sin miembros (C-04).** Tabla pf de una regla de usuario: `pfctl -t <tabla> -T show` (sin las tablas de sistema de pfSense). `object-group` referenciado en una ACL del ASA sin definición: `show object-group id <nombre>`.
- **Exports.** La configuración de EdgeOS, pfSense y RouterOS se pide al final, en la sección «Exports», como export del repositorio de configuraciones (por ejemplo, RANCID) con su filtro de secretos activo.

## 8. Capturas con basura (1.2.2)

Una captura puede traer líneas que no son salida del equipo. El script las ignora y procesa el resto:

- **Anotaciones de la herramienta de captura** con marca de tiempo ISO entre corchetes (`#### HERRAMIENTA [2026-12-03T00:23:57.720Z ...] texto`). Se descartan antes de buscar prompts. No llegan a ninguna salida, tampoco a `configs_sanitized/`, donde su línea queda vacía. Se cuentan en `files.csv` → `message`.
- **Comando separado de su prompt**: `equipo#` solo, luego basura o líneas vacías, y luego `show version` en su propia línea. El comando se reúne con ese prompt si la línea tiene forma de comando: verbo conocido, comando de control o comando con parser. Lo mismo vale para el primer prompt de un equipo nuevo tras un salto `telnet`/`ssh` desde un console server. Una línea que no tiene forma de comando sigue siendo salida. El número de comandos reunidos va en `files.csv`.
- **Saltos de sesión** (`telnet`, `ssh`, `connect` hacia otro equipo): son comandos de control. Los banners, avisos y `Username:`/`Password:` del salto quedan en ese bloque y no se interpretan.
- **Secuencias ANSI, retrocesos, retornos de carro intermedios y paginadores**: se limpian como hasta ahora.
- **Basura al final de una configuración** (aviso de desconexión, anotaciones): `end` o `: end` se busca en las últimas 10 líneas con contenido. La configuración no queda como truncada por lo que venga después.
- **Tablas de salida**: una línea que no tiene forma de fila (por ejemplo, un banner dentro de `show interfaces` de EdgeOS) no se toma como interfaz.

Otros cambios de la 1.2.2:

- `show ip route` de IOS: en `X/len is subnetted, N subnets`, X es la red con clase (A /8, B /16, C /24) y /len es el largo de cada subred. Antes se tomaba X/len como la red mayor, y las subredes distintas de la primera quedaban con /32 y el bloque como truncado.
- `show failover` del ASA, también con `| include This host|Other host`, es firma de plataforma ASA (`fuente_plataforma=firma`). Las dos unidades van a `units.csv` aunque el filtro oculte `Failover On`.
- MG-05 no se evalúa en un ASA cuya hora viene de FXOS (`show clock detail` → `Time source is FXOS`): en un chasis Firepower el NTP se configura en FXOS.
- `clock_offset_s` y MG-11 se miden contra la hora UTC que la herramienta de captura anota justo después de `show clock`, cuando existe. Sin esa anotación, la referencia sigue siendo la hora de la corrida. **Desde Netcap 1.8.0 (D27)** la hora de la corrida nunca es referencia: sirven la anotación, un sello ISO 8601 con zona en el prefijo de la línea o en el encabezado, o el nombre del archivo con hora UTC (`docs/ARQUITECTURA.md` §17.5); sin referencia, el desfase queda vacío.

## 9. Entradas variadas y el mismo equipo en varias capturas (1.2.3)

- **RTF** (Word, WordPad o el exporte de terminal de MobaXterm, SecureCRT y otros), con cualquier extensión (`.rtf`, `.doc` guardado como RTF): se reconoce por su contenido (`{\rtf`) y se extrae el texto con la biblioteca estándar.
  - `files.csv` → `encoding=rtf`; `message` dice que la línea N es la línea N del texto extraído.
  - Un RTF sin texto queda `skipped_unsupported` («RTF sin texto»).
- **Archivos idénticos** (mismo SHA-256): el segundo queda `skipped_duplicate`, con el nombre del primero, y no se procesa.
- **Comandos que modifican el equipo** dentro de una captura: `wr`, `write memory`, `copy ... startup-config`, `reload`, `clear ...`, `debug ...`, y todo lo tecleado en modo configuración (`equipo(config)#`). Quedan con estado `control`, no se interpretan, y `files.csv` → `message` los lista, ya redactados, con su línea. `write terminal` es de lectura.
- **Secretos tecleados como comando**: la redacción de comandos también cubre la forma `no <comando>` (por ejemplo, `no snmp-server host ... <comunidad>`).
- **`show snmp host`**: con v1/v2c el campo `user:` es la comunidad y se redacta; con v3 es un usuario y queda igual.
- **Abreviaturas de IOS** aceptadas por el parser (un comando ambiguo vuelve con error y nunca llega al parser): `show cdp ne [de]`, `show lldp ne [de]`, `show mac add`, `show sw`.
- **Eco incompleto**: si el eco perdió las primeras letras (`ow mac add`) y el equipo respondió con la salida del comando completo, se interpreta como `show mac add`. Si respondió con error, era un error de tipeo y queda `error_en_fuente`, como antes.
- **El mismo equipo en varias capturas.**
  - Si dos capturas traen configuraciones completas distintas, se evalúa la más reciente según `! Last configuration change`. Sin esa marca comparable, se evalúa la del archivo procesado después.
  - La otra configuración queda en `configs_sanitized`, con `"evaluada": "no (reemplazada por una configuración más reciente)"` en `.meta.json`, y `files.csv` dice qué archivo la reemplazó.
  - Una configuración idéntica en dos capturas se evalúa una sola vez (`"evaluada": "no (idéntica a otra captura del mismo equipo)"`).
  - Los registros repetidos entre capturas (MAC, vecinos, inventario, rutas, unidades, etc.) se cuentan una vez y conservan la referencia de la primera captura.
  - Un hallazgo idéntico (equipo, verificación, objeto, descripción y severidad) aparece una sola vez.
- **Plataforma desde la configuración**: sin `show version`, un `show running-config` de IOS con `version 16.x`/`17.x` da `cisco_iosxe` (con 15.x o menos, `cisco_ios`), con `fuente_plataforma=firma`.
- **`join-key`** (telemetry transform) no es un secreto: el autochequeo ya no lo toma como candidato.

## 10. Correcciones de la auditoría independiente (1.2.4)

- **Identificación de equipos.** Un ASA multicontexto (`fw/CONTEXTO#`) da un equipo por contexto (`fw_contexto`); los sufijos de failover (`/pri/act`) se quitan. El dominio se quita del hostname solo si lo que sigue tiene forma de dominio (`sw1.lab.example`, `sw1.local`), no en `lab.con`. Un `;` en el nombre de un archivo se reemplaza por `_`.
- **Prompts.** Un texto con forma de prompt cuyo «comando» no tiene forma de comando (empieza con un símbolo, o con mayúscula sin ser un comando conocido) no abre un bloque. HiOS acepta `!` inicial; RouterOS, `<SAFE>` y el prompt dentro de un menú (`[u@x] /ip address> print` = `/ip address print`). El FTD acepta en CLISH los comandos de lina con parser.
- **Varias capturas del mismo equipo.** De la configuración reemplazada no sobrevive ninguna interfaz que solo estaba en ella ni los campos de configuración de las que comparte con la vigente. Los registros repetidos dentro de una misma captura se cuentan una vez.
- **RouterOS.** Los `print` en tabla se leen por las columnas del encabezado (banderas, comentario `;;;`, continuación, filas sin número) y los `detail` como clave=valor (claves con punto de RouterOS 7). `/export` se interpreta (identidad, direcciones, rutas, VLAN); desde la 1.2.5 se escribe en `configs_sanitized` (sección 11).
- **pfSense `config.xml`.** Se leen hostname, interfaces, NTP, syslog, SSH, NAT de puertos, reglas (categoría `user`) y alias. Sus reglas no evalúan FW-09 (la regla de bloqueo por defecto es implícita y no está en el archivo).
- **EdgeOS/VyOS.** `show configuration` en formato de llaves se convierte a líneas `set`; las rutas estáticas y el NAT de la configuración van a `routes.csv` (`fuente=config`) y `nat_rules.csv`.
- **Word.** Una tabla de una columna o un cuadro de texto dan una línea por párrafo.
- **CSV del FMC.** Delimitador `;` o tabulador; se omiten (y se cuentan en el mensaje) las filas con un número de columnas distinto del encabezado y los encabezados repetidos. Un CSV sin encabezado del FMC se intenta como captura de texto; el mensaje nunca cita celdas.
- **Nombres de archivo de salida.** Los nombres reservados de Windows llevan `_` delante.
- **Rutas.** Un tramo de ruta hacia otro equipo capturado (el next-hop es una IP de ese equipo, o está en una de sus redes conectadas y ese equipo enruta el prefijo hacia afuera) no se compara en RT-03.

## 11. Sin pérdida de información (1.2.5)

El paquete debe traer todo lo que el cliente capturó, salvo los secretos.

- **Salida cruda por defecto.** `raw_sanitized/<equipo>/<archivo>_<línea>.txt` trae, ya redactada, la salida de cada comando con salida, también de los que tienen parser: las tablas no guardan todas las columnas (por ejemplo, el texto completo de `show version` o de `show cdp neighbors detail`). La primera línea indica equipo, archivo, líneas y comando. `--no-raw` la omite.
- **Comandos omitidos de la salida cruda.** `show tech-support`, `more system:`, `show snmp ...`, `show vtp password`, `wg showconf`, y los comandos con `key`, `keyring`, `key-chain`, `private-key`, `community`, `passw`, `secret`, `psk`, `pre-shared`, `credential`, `standby`/`vrrp`/`glbp`/`hsrp` (salvo `brief`), `wireguard`, `hotspot`, `e-mail`, `script`, `scheduler`, `archive`, `cat`, `more`, `type`, `tech`, `backup`, `wlan` (salvo `summary`), `security-profile`, `ldap`, `ipsec identity|peer|installed-sa` o `radius print`. Antes (1.2.4) también se omitían `show license`, `show crypto ipsec sa`, `show users`, `dir`, `show aaa`, `show startup-config` y otros sin secretos.
- **Candidatos en la salida cruda.** Un valor junto a una palabra clave de secreto que ninguna regla redactó se reemplaza por `<REDACTED:candidato>`. También `Password: X`, `secret = X`, `psk: X` en cualquier caja, y en español `clave ...` o `contraseña: ...` (el resto de la línea). `local_only/run.log` y `00_LEEME_REVISION.md` dan el conteo.
- **Salidas de estado como texto libre.** En la salida de `show interfaces status|description`, `show ip interface brief`, CDP/LLDP, VLAN, MAC, ARP, STP, inventario, `show switch`, `show module` y equivalentes de otras plataformas, las descripciones y nombres son texto libre (como `description` en la configuración): no son candidatos a secreto. Antes, una descripción `key Server01` llegaba a las tablas y la corrida terminaba sin paquete (código 3).
- **Texto sin prompt.** El texto antes del primer prompt (banner, inicio de sesión) y los archivos sin prompts no se copian: sin un comando no hay contexto para redactar, y una lista `usuario,clave` no tiene palabra clave. `files.csv` y `run.log` lo informan; desde la 1.8.0, con aviso y código 2 si el texto es la salida de un equipo.
- **`/export` de RouterOS.** Va a `configs_sanitized` (alineado con la fuente). Los cuerpos de scripts (`source=`, `on-event=`, `up-script=`, `down-script=`, `on-up=`, `on-down=`, `lease-script=`...) se redactan enteros, también sus líneas continuadas, como `<REDACTED:script>`. Un valor secreto cortado en la misma línea (`valor\n    resto`) se redacta completo. No alimenta las verificaciones de configuración. Un `/export` sin prompt (respaldo) se reconoce por el encabezado `# ... by RouterOS` antes que como EdgeOS, y desde la primera línea se le aplican las reglas de RouterOS.
- **Columnas nuevas.** `interfaces.csv`: `port_status` (estado tal como lo muestra `show interfaces status`: connected, notconnect, disabled, err-disabled, sfpAbsent...), `duplex`, `speed`, `media_type`, `ip_method` (`show ip interface brief`). `devices.csv`: `rom_version` (BOOTLDR o ROM), `image_file`, `config_register`, `license` (paquetes de licencia y estado de Smart Licensing). `neighbors.csv`: `remote_version` (bloque `Version` de CDP o `System Description` completo de LLDP), `capabilities`, `native_vlan`, `duplex`.
- **Topología.** El enlace visto en la tabla breve de CDP/LLDP y en el detalle aparece una sola vez: la interfaz se normaliza (`Ten 1/1/1`, `Gig 0` -> `TenGigabitEthernet1/1/1`, `GigabitEthernet0`, o el nombre de la interfaz del equipo si se capturó). `neighbors.csv` conserva el texto de la captura.
- **Word.** El guion no separable de Word (`w:noBreakHyphen`) se lee como `-`.
- **`--diff`.** Compara el valor actual ya depurado con el de la exportación previa (antes, un secreto reusado en una descripción daba siempre «modificado»).
- **Certificados.** Son públicos y se conservan completos: el volcado hexadecimal de `crypto pki|ca certificate chain` y los bloques PEM `CERTIFICATE`, `TRUSTED CERTIFICATE`, `PUBLIC KEY`, `RSA PUBLIC KEY`, `CERTIFICATE REQUEST`, `X509 CRL`, `PKCS7`, `DH|EC PARAMETERS`. Cualquier otro bloque PEM (llaves privadas, llaves de OpenVPN, tipos desconocidos) se reemplaza por `<REDACTED:private_key>`, cuenta como secreto y sus líneas se omiten (en `configs_sanitized`, `! <omitido: llave privada>`). Un certificado o un bloque PEM cortado (sin `quit` o sin `END`) termina en la primera línea que no es hexadecimal o base64; esa línea pasa por las reglas (antes se omitía todo lo que seguía).
- **Lo que sigue sin copiarse, a propósito.** Los secretos y las llaves privadas; los bloques omitidos de la lista anterior; el texto sin prompt; las imágenes de Word.

## 12. Políticas del PDF de la ACP (1.4.0, ConfigParser 1.1.0)

Solo con un manejador externo que exponga `politicas(carga)` (en ConfigParser, el de los PDF "Access Control Policy
Report" del FMC). Sin manejadores, nada de esta sección se ejecuta y las tablas de las muestras son las de la 1.3.0.
Diseño completo y decisiones D11-D19 en `docs/ARQUITECTURA.md` §13.

- **Plataforma `cisco_fmc_acp`.** Cada política evaluada es un equipo virtual `acp-<política>` (en minúsculas; con
  seudonimización, derivado del nombre ya seudonimizado). `devices.csv`: `hostname` = nombre de la política,
  `platform` = `cisco_fmc_acp`, `manager` = `host=FMC`, `fuente_hostname` = `PDF ACP (Name)`, `fuente_plataforma` =
  `PDF ACP`, `source_files` = el PDF. Sus destinos son los Device Targets del PDF.
- **Qué PDF se evalúa.** Varias versiones de la misma política (mismo `Name` y `Domain`): solo la de `Last Modified`
  más reciente (si no se puede leer: fecha de creación del PDF; empate: el último nombre de archivo en orden
  alfabético); las demás quedan "reemplazada por <archivo>" en `files.csv` y en los reportes. Si un FTD capturado
  (`cisco_ftd`) con el hostname de un destino trae `show access-control-config` de la misma política, gana la CLI
  y el PDF no se evalúa. Un PDF con validación ERROR genera su Excel pero no se evalúa.
- **Verificaciones del equipo virtual.** FW-01, FW-03, FW-04, FW-05, FW-06, FW-09 y FW-10 con las mismas reglas que
  `show access-control-config`; FW-02 no es evaluable (el PDF no trae contadores; ver FL-05); FW-07 y FW-08 no
  aplican (el PDF no trae NAT); el resto (MG, ST, RT, HA, SEC, L2, FW-11, FW-12, FL-01 a FL-04) queda "no aplica".
- **Resolución de campos.** Solo un campo ausente o el literal `any` son "cualquiera". FQDN, geolocalización, objeto
  desconocido, valor negado (`!`), IPv6 o grupos de más de 8 niveles (o en ciclo) quedan sin resolver: dominio
  DESCONOCIDO, nunca disparan FW-01 y nunca cubren ni son cubiertos en FW-03. Los rangos IPv4 se convierten en los
  CIDR exactos. Un campo con el literal `any` es any aunque además tenga algo sin resolver. Un valor del campo o un
  miembro de un grupo se busca primero como objeto (coincidencia exacta) y después como literal; los valores de un
  objeto simple son siempre literales, y un miembro que ya está en la pila de expansión es literal si lo es (si no,
  ciclo). Así un host nombrado como su IP o un rango nombrado como su valor se resuelven.
- **Dominios.** Por zona con `--zones` (fila del equipo virtual, de cada destino o `*`) o la heurística por nombre
  (INFERIDO); si la zona no resuelve, por red con `--networks`.
- **FW-01**: permiso (Allow o Trust) con redes y puertos de origen y destino `any` y sin criterios de capa 7 o
  identidad (Applications, Application Filters, Users, URLs, VLAN Tags, ISE, Security Group Tag, Time Range,
  Source Tunnels). Monitor no es permiso.
- **FW-03** con las ACE del PDF (zona × red × servicio, tope de 512 por regla). Una regla con capa 7/identidad o
  Monitor no puede cubrir; una que supera el tope queda fuera (la cobertura lo cuenta).
- **Reglas "(disable)".** La marca en el nombre (`(disable)`, `(disabled)`, `[disable]`, `-disable`, ` disabled`)
  es una convención de los administradores: el PDF no indica si la regla está habilitada. Sus hallazgos se informan
  con severidad `informativa` y la nota "regla marcada como deshabilitada en su nombre"; no participan en FW-03.
- **Confianza.** `confirmado por config`, salvo dominio DESCONOCIDO o INFERIDO (`inferido`). FL-05 siempre `inferido`.
- **FL-05** (baja): regla con registro activo (`Log at Beginning` o `Log at End` = Yes y `Send Events to Defense
  Center` = Yes; un campo ausente es No) sin conexiones con su nombre en los eventos del CSV del FMC de sus
  destinos. Solo si el CSV trae eventos de al menos un destino; la descripción da el número de eventos y el periodo.
  La cobertura cuenta las reglas sin registro activo (no evaluables).
- **FL-03** también reconoce las reglas FW-01 del PDF en los flujos de cada destino.
- **Referencias por página.** En las filas del PDF (`policy_rules`, `objects`, hallazgos) la evidencia es
  `archivo.pdf:p.N`: la "línea" es la página del PDF (en `finding_items.csv`, `line` = `p.N`). `policy_rules.csv`
  trae los valores originales del PDF unidos con `; ` y `hits_acl`/`hits_policy` vacíos.
