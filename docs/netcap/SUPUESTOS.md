# Supuestos de formato e interpretación (versiones 1.0 a 1.2.5)

Entregables de la 1.2.5: los de la 1.2.4, con `ESPECIFICACION_v1.2.5.md` en lugar de `ESPECIFICACION_v1.2.4.md` y el informe `INFORME_PRUEBAS_v1.2.5.md`. Las decisiones de la 1.2.5 están en «Sin pérdida de información (1.2.5)».

Entregables de la 1.2.4: los de la 1.2.3, con `ESPECIFICACION_v1.2.4.md` en lugar de `ESPECIFICACION_v1.2.3.md` y el informe `INFORME_CORRECCIONES_v1.2.4.md`. Las decisiones de la 1.2.3 están en «Versión 1.2.3: entradas variadas y varias capturas del mismo equipo»; las de la 1.2.4, en «Correcciones de la auditoría independiente (1.2.4)».

Entregables de la 1.2.2: los de la 1.2.1, con `ESPECIFICACION_v1.2.2.md` en lugar de `ESPECIFICACION_v1.2.1.md`. Las decisiones de la 1.2.2 están en la sección «Versión 1.2.2: capturas con basura».

Entregables de la 1.2.1: los mismos archivos que en la 1.2.0, con `ESPECIFICACION_v1.2.1.md` en lugar de `ESPECIFICACION_v1.2.0.md`, más `INFORME_PRUEBAS_v1.2.1.md` (suite, prueba negativa de fuga, lista de bloqueo, casos nuevos, impresión y determinismo). Las decisiones de la 1.2.1 están en la sección «Versión 1.2.1: decisiones y supuestos».

Entregables de la 1.2.0:

- `netcap_parser.py` 1.2.0;
- `test_netcap_parser.py` y `fixtures_v12/`;
- `CHANGELOG.md` y `ESPECIFICACION_v1.2.0.md`;
- `LEEME_USO.md`, `selftest_output.txt` y este documento;
- la corrida sobre `samples/` en `salida_samples/`.

## Criterios de aceptación de la 1.2.0 (sección 8 del prompt de corrección)

| # | Criterio | Estado |
|---|---|---|
| 1 | Cero valores secretos en cualquier salida | **Cumplido**. Lo comprueban el autochequeo por valor, que corre en cada corrida, y la prueba de fuga (`fixtures_v12/expected/sec_all.json`: 47 valores falsos únicos, uno por tipo de 1.1). La prueba negativa termina con código 3 y sin paquete. Con las 17 capturas reales de la revisión, las dos fugas de la 1.1.0 (`radius-common-pw` y contraseña en URL) ya no aparecen |
| 2 | Sin falsos positivos de la sección 1.2 | **Cumplido**. `private-key /ruta` → `referencia_archivo`; `storage-key none` → `valor_fijo`; `ssh key-exchange`, `key config-key password-encryption`, `key chain`, `crypto key generate` quedan intactos; los certificados son `bloque_publico` |
| 3 | `routes`, `nat_rules`, `vlans`, `port_channels`, `units` (HA) y `rancid_inventory` se llenan cuando la fuente trae los datos | **Cumplido**. Fixture `int_all.json` y corrida con las capturas reales |
| 4 | Ningún comando del catálogo de la sección 3 queda `unparsed` si su salida está en la fuente | **Cumplido**. Fixture `p3_parsers.json`. Con las capturas reales: 0 `unparsed` (antes 39) |
| 5 | MG-02 detecta interfaces externas con cualquier `nameif` | **Cumplido**. Regresión `nameif INET` con `http 203.0.113.7 255.255.255.255 INET` en `chk_all.json` |
| 6 | Las verificaciones de la sección 4.2 tienen fixture positivo y negativo | **Cumplido**. `chk_all.json`, `chk_rt03.json`, `chk_rt03_sin_zonas.json`, `sec_all.json` y `p6_funcionalidad.json` |
| 7 | El `.xlsx` abre sin reparación y el `.html` imprime en carta sin cortes | **Cumplido** en lo verificable aquí. El libro abre en Excel 365 sin «[Reparado]» y lo lee `openpyxl`; la prueba automática valida cada XML y las filas por hoja. El HTML pasa la validación de anidación y de URL externas y usa `@page { size: letter; margin: 0.8in }`, `thead { display: table-header-group }` y `break-inside: avoid`. La vista de impresión no se revisó página por página en un navegador |
| 8 | `CHANGELOG.md` y `--version` = 1.2.0 | **Cumplido** |

Pruebas: 118 en verde con Python 3.13 (1 opcional omitida: `soffice` no está instalado). `--selftest`: 319 aserciones, 0 FAIL. Python 3.8 y 3.12 siguen pendientes de correr en un equipo que los tenga; la gramática de 3.8 se verifica por AST.

Rendimiento con archivos sintéticos:

| Entrada | Tiempo | Memoria pico |
|---|---|---|
| 302 MB y 1,5 millones de registros (900 000 rutas, 400 000 MAC y 200 000 ARP) | 88 s | 1,07 GB |
| 60 MB y 1,05 millones de registros | 54 s | 770 MB |

El libro Excel y el autochequeo se leen en flujo. La memoria crece con los registros extraídos, no con el tamaño del texto.

## Versión 1.2.0: decisiones y supuestos

- **V-01. IDs de verificación.** El prompt de corrección asigna FW-04, FW-05 y MG-07 a verificaciones nuevas, pero esos IDs ya existen en el catálogo v1.0, con otro significado, y `expected_results.json` los usa. Para no romper la comparación entre corridas ni los valores esperados, las nuevas son:
  - FW-11: ACL sin uso;
  - FW-12: interfaz del ASA sin ACL de entrada;
  - MG-10: respaldo sin cifrar.

  MG-11 (reloj) es nueva.
- **V-02. Agrupación y valores esperados.** `findings.csv` agrupa por (equipo, verificación); la severidad es la mayor de sus ocurrencias. Los valores de `expected_results.json` son por ocurrencia y no cambiaron: la autoprueba los compara contra `finding_items.csv`, filtrado al catálogo v1.0.
- **V-03. Autochequeo por valor.**
  - Se verifican los valores de 4 caracteres o más; los más cortos se cuentan como `values_too_short`.
  - Frontera de una aparición (1.4.0; la depuración del punto 3 de la sección 3.5 usa la misma regla):
    - valor con forma de palabra común, número o dirección (`public`, `1234`, `10.0.0.1`): solo como token completo; ni antes ni después puede haber letra, dígito, `_`, `.` o `-`;
    - valor con forma de secreto de 4 a 7 caracteres: cuenta si el carácter anterior y el siguiente no son alfanuméricos ASCII (`.`, `-`, `_`, espacios, comillas o paréntesis no la impiden);
    - valor con forma de secreto de 8 caracteres o más: cuenta cualquier aparición, aunque esté pegada a letras o dígitos.
    Lo mismo para sus formas con escape. Hasta la 1.3.0 todos los valores usaban la primera regla, así que `clave Zq9vLx7Kp3.` no se reconocía (defecto corregido en la 1.4.0).
  - Desde la 1.2.4 se decide por acierto (sección 3.5 de la especificación): en las salidas alineadas con la fuente, un acierto en la línea donde se registró el valor es fuga siempre; un valor redactado por regla con forma de secreto es fuga en cualquier salida. Solo es ambiguo un acierto en otra línea, un valor con forma de palabra común o un candidato que aparece además en la fuente fuera de sus posiciones secretas.
  - Los patrones de hash de alta confianza (`$1$`, `$9$`, `$sha512$`…) se conservan como segunda red.
- **V-04. Fuente de la plataforma.** Los valores de `fuente_plataforma` son:
  - `contenido`: show version, configuración o encabezado RANCID;
  - `prompt`: solo el estilo de prompt;
  - `firma`: salidas con firma de IOS o ASA, sin show version (`plataforma_validada=no`).
- **V-05. HA del ASA.** El orden de las fuentes es: `show failover` > sufijo del prompt (`/pri|sec/act|stby`) > estado final de `show failover history` > `failover lan unit` (solo el rol). Sin series, se crea la unidad `this_host`. HA-01 informa la secundaria activa y el último failover manual («Set by the config command»).
- **V-06. MG-02 y MG-09: qué es externo.**
  - En MG-02 (firewalls), una interfaz es EXTERNAL por el mapa, por IP pública (fuera de RFC 1918, RFC 6598, enlace local y loopback; las redes de documentación cuentan como públicas) o por contener el next-hop de la ruta por defecto.
  - En MG-09 (EdgeOS), WAN es una interfaz con IP pública, PPPoE, DHCP o descripción WAN/Internet/ISP. No se usa la ruta por defecto, porque en un router interno apunta hacia el núcleo.
  - Las reglas que solo aceptan `established`/`related` y los orígenes privados o de grupo no cuentan. En pfSense, un alias `<tabla>` no se evalúa.
- **V-07. MG-08.**
  - LAN o túnel significa: IP privada, o tipo vti, wireguard, openvpn, tunnel o l2tpv3.
  - Un «firewall sin uso» es un `firewall name` que ninguna interfaz ni `zone-policy` referencia.
  - El rol de un equipo es el hostname sin el número final (`r232` y `r233` comparten rol). Equipos del mismo rol con firewall local distinto generan una ocurrencia en cada equipo.
- **V-08. ST-05.** La referencia es el reloj del equipo (`show date`) si se capturó; si no, el handshake más reciente del mismo equipo, y la verificación queda en parte (1.8.0).
- **V-09. MG-11 (reloj).** `show clock` con `*` indica hora no autoritativa y siempre se reporta. Netcap 1.8.0 (D27): el desfase se mide contra una referencia con zona explícita de la captura (anotación tras `show clock`, sello ISO 8601 en el prefijo de su línea, en el encabezado o en el nombre del archivo), nunca contra la hora de la corrida, que mide la antigüedad de la captura; sin referencia no se mide (MG-11 no evaluada). El hallazgo de desfase es `inferido`. La fecha de modificación de los archivos tampoco sirve como referencia: al descargarlos o descomprimirlos cambia.
- **V-10. RT-01, RT-02 y RT-03.**
  - RT-01 solo evalúa los next-hop dentro de una red conectada del equipo (de los recursivos no se espera ARP). Un salto fuera de las redes conectadas solo es recursivo si se conocen todas y otra ruta de su VRF lo alcanza; si no, la ruta se cuenta (1.8.0).
  - RT-02 compara redes de interfaces distintas dentro de la misma VRF, sin las interfaces apagadas.
  - RT-03 requiere `--zones`; usa las rutas en ejecución, sin conectadas, por defecto ni artefactos.
- **V-11. ST-06.** Cuentan como configurados los `tunnel-group ... type ipsec-l2l` del ASA, `set vpn ipsec site-to-site peer`, `set peer` de IOS y `swanctl --list-conns`. Solo se evalúa si se capturó una salida de SA. Desde la 1.8.0 cuenta también `tunnel destination` de una interfaz con IPsec, y `current_peer` solo no prueba una SA.
- **V-12. `configs_sanitized`.**
  - Si un equipo tiene configuración en varios archivos, el principal (el de la configuración completa) es `<equipo>.txt` y los demás son `<equipo>__2.txt`, etc.
  - Las líneas fuera de la configuración quedan vacías; la primera de ellas lo indica.
- **V-13. Comandos faltantes.**
  - El catálogo por plataforma solo tiene comandos de lectura.
  - La sintaxis corregida de un comando que falló sale de reglas puntuales (máscara a /len en EdgeOS, «how» → «show») o del comando más parecido del catálogo.
  - Un filtro final descarta cualquier sugerencia con `clear`, `debug`, `reload`, `configure`, `write`, `copy`, `delete`, `erase` o `set`.
- **V-14. Ciclo de vida.** Coincide si el modelo o la versión son iguales al valor del CSV o empiezan con él (sin distinguir mayúsculas). «Sin soporte» se marca si `fin_soporte` es anterior a la fecha de la corrida.
- **V-15. Grafo OSPF.**
  - ABR: router con banderas ABR en su LSA, con más de un área o reportado como ABR por `border-routers`.
  - ASBR: router con banderas ASBR o que anuncia LSA externas.
  - La etiqueta `0xD0000000 + AS` se decodifica como «BGP AS n».
- **V-16. Sin `dot`.** El script no ejecuta procesos externos, así que no genera SVG con Graphviz. El informe HTML trae sus gráficas en SVG en línea, generadas sin dependencias.

## Versión 1.2.3: entradas variadas y varias capturas del mismo equipo

- **Y-01. RTF.** Se reconoce por el contenido (`{\rtf`), no por la extensión: los exportes de MobaXterm se guardan como `.rtf.doc`. El conversor descarta las tablas de fuentes y colores, las imágenes y los destinos `\*`, y respeta `\par`, `\line`, `\tab`, `\'hh` (con la página de códigos `\ansicpg`) y `\uN`. Desde la 1.8.0 lee también los cuadros de texto y las celdas de varias líneas, cada una en su línea, y avisa con código 2 si el cuerpo trae imágenes o archivos incrustados. Los números de línea son los del texto extraído, como en `.docx`. Los banners, las cajas de dibujo y los avisos de la terminal («Remote side unexpectedly closed», «Session stopped») quedan como líneas sin prompt y no se interpretan.
- **Y-02. Archivos idénticos.** El mismo SHA-256 que un archivo anterior da `skipped_duplicate`. El orden es el del descubrimiento de entradas, alfabético por ruta.
- **Y-03. Comandos que modifican.** `wr`, `write mem|erase|net`, `copy <origen> <destino>` hacia startup, running, flash o un servidor, `reload`, `clear <algo>`, `debug`/`undebug`, `delete`, `erase`, `format`, `shutdown`, y todo lo tecleado en modo configuración salvo `do ...` y los comandos de control (`end`, `exit`). `configure terminal` solo no cuenta: lo que cuenta es lo que se teclea después. El texto que se lista ya está redactado.
- **Y-04. Configuraciones distintas del mismo equipo.**
  - Se compara la huella del contenido sin las líneas que cambian solas (`! Last configuration change`, `! NVRAM config last updated`, `Current configuration :`, `Building configuration`, `ntp clock-period`).
  - Si las huellas difieren, gana la que tiene el `Last configuration change` más reciente. La zona horaria no se convierte: es el mismo equipo. Sin marca comparable, gana la del archivo procesado después.
  - De la configuración reemplazada se quitan:
    - las entradas de `cfg` y los registros cuya referencia cae dentro de ese bloque;
    - las referencias de interfaz de ese bloque;
    - las ACL definidas ahí.
  - Los campos de interfaz de la configuración vigente prevalecen.
  - Las salidas `show ...` de las dos capturas se conservan, sin duplicados.
  - Solo se compara la última configuración completa de cada captura. Los `show running-config | ...` parciales se conservan.
- **Y-05. Registros repetidos.** Dos registros con el mismo contenido y distinta referencia son el mismo dato visto dos veces: queda el primero, con su referencia. Si el contenido difiere (por ejemplo, una MAC que cambió de puerto entre capturas), quedan los dos.
- **Y-06. Eco incompleto.** Solo se reconstruyen los prefijos `ow` y `how` → `show`, y solo cuando el equipo respondió sin error y con salida que el parser acepta. Si no, el bloque queda como antes (`error_en_fuente` o `unparsed`).
- **Y-07. Abreviaturas.** Bajar el mínimo de letras es seguro porque IOS rechaza un comando ambiguo con `% Ambiguous command`, y ese bloque queda `error_en_fuente` antes de llegar al parser.
- **Y-08. Firma de IOS desde la configuración.** `version N.M` en las primeras 40 líneas de un `show running-config` que no es de ASA. Con N ≥ 16 es IOS-XE.

## Versión 1.2.2: capturas con basura

- **X-01. Qué es una anotación.** Una línea que empieza con dos o más `#`, un nombre, y una marca de tiempo ISO entre corchetes: `#### NOMBRE [AAAA-MM-DDThh:mm:ss(.fff)Z ...]`. Ninguna plataforma soportada imprime líneas así. No cuentan como anotación ni los comentarios de configuración (`# ...`, `!`) ni los banners de `#####`.
- **X-02. Cuándo se reúne un comando con su prompt.** Solo si se cumplen tres condiciones:
  - el prompt vino sin comando;
  - entre el prompt y la línea no hay más que líneas vacías o anotaciones;
  - la línea empieza sin sangría y tiene forma de comando: verbo conocido (`show`, `terminal`, `enable`, `exit`, `display`, `pfctl`, `/... print`...), comando de control, salto `telnet`/`ssh`/`connect` o comando con parser.

  Un mensaje de syslog o cualquier otra línea queda como salida. Para el primer prompt de un equipo nuevo (tras un salto) vale la misma regla. Si la siguiente línea con contenido no es un comando, el prompt queda como salida del salto, como antes.
- **X-03. Saltos.** `telnet`, `ssh` y `connect` seguidos de un destino son control de sesión: estado `control` en `commands.csv`. El console server aparece como un equipo más, con los comandos que se le enviaron (`show users`, `show line`...). Si no hay `show version`, su plataforma queda `unknown`.
- **X-04. Fin de configuración.** `end`/`: end` en las últimas 10 líneas con contenido del bloque cuenta como terminador.
- **X-05. `X/len is subnetted`.** IOS resume las subredes de una red con clase. X/len solo es la red mayor en `is variably subnetted`. Con `is subnetted`, la red mayor es la red con clase de X y /len es el largo de cada subred.
- **X-06. ASA sin `show version`.** `show failover` (con o sin filtro) solo existe en ASA/FTD y se usa como firma (`plataforma_validada=no`). Con el filtro `| include This host|Other host` no sale `Failover On`; las dos unidades listadas bastan para registrar el par.
- **X-07. MG-05 y FXOS.** En un ASA sobre chasis Firepower, `show clock detail` dice `Time source is FXOS`. El NTP se configura en el chasis, así que un `show ntp associations` vacío en el ASA no es un hallazgo: MG-05 queda «no evaluada», con el motivo y la indicación de capturar NTP en FXOS. Con la configuración completa del ASA, MG-05 se evalúa igual que antes.
- **X-09. Hora de referencia del reloj.** Si la herramienta de captura anota una hora UTC justo después de `show clock`, antes del siguiente comando, esa hora es la referencia del desfase. Así el desfase es el real y no la antigüedad de la captura, y no se aplica la ventana de una hora de la 1.2.0. La anotación debe traer `Z` o `UTC` en los corchetes; una hora sin zona no se usa. Si un equipo tiene varios `show clock`, cuenta el primero, como hasta ahora.
- **X-08. Muestras.** Los archivos 20 y 21 de `samples/inputs/` son sintéticos y reproducen la basura de una herramienta de captura por console server. Sus valores esperados están en la sección `v122` de `expected_results.json`. La prueba `TestV122Garbage` inyecta anotaciones en todas las muestras de texto y exige el mismo resultado. También inyecta basura variada antes de cada prompt y exige los mismos equipos, plataformas, hallazgos y redacciones, sin errores de parser y con el autochequeo en `ok`.

## Versión 1.2.1: decisiones y supuestos

- **W-01. IDs nuevos.** Antes de numerar comparé contra la tabla vigente (FW-01..12, FL-01..04, MG-01..11, ST-01..07, SEC-01, HA-01..02, RT-01..03). Quedan libres y se asignan: **ST-08** (tunnel-group L2L huérfano), **ST-09** (túnel deshabilitado) y **L2-01** (VLAN referenciada inexistente; familia nueva L2, capa 2). No se reutiliza ningún ID.
- **W-02. C-05.** De las dos opciones del prompt elegí excluir `vtp_md5_digest` de SEC-01. El digest se sigue redactando y aparece en `redactions.csv` como `secreto`, así que los tipos y clases de redacción no cambian (§8).
- **W-03. C-06.** Aplica solo a ACL **estándar**, en IOS o IOS-XE, con encabezado `!RANCID-CONTENT-TYPE` y sin ninguna línea `snmp-server community`. El resultado es FW-11 con severidad `informativa` y confianza `no concluyente`, así que no cuenta en FW-11 media. Las ACL extendidas y las de otras plataformas no cambian: los FW-11 que §8 pide conservar quedan igual.
- **W-04. C-07.** Se considera punto a punto la interfaz cuyo nombre empieza con `vti`, `tun`, `tunnel`, `wg`, `ppp`, `pppoe`, `gre`, `l2tp`, `ipsec`, `openvpn`, `ovpn`, `vtun`, `dialer` o `virtual-ppp`. La interfaz sale de la ruta o, si no viene, de la red conectada que contiene al next-hop.
- **W-05. C-08.** En ASA y FTD, ST-06 evalúa solo los pares de un `crypto map ... set peer`. Un `tunnel-group <ip> type ipsec-l2l` sin crypto map va a ST-08 (baja). No se reporta como huérfano el tunnel-group con SA activa en la salida (puede usarlo un crypto map dinámico). En las demás plataformas la regla de ST-06 no cambia.
- **W-06. C-09.** Implementado para EdgeOS y VyOS: `set interfaces vti vtiN disable` con el par ligado por `set vpn ipsec site-to-site peer P vti bind vtiN`. El par sale de ST-06 y queda en ST-09 (informativa). Desde la 1.8.0, también `shutdown` en la interfaz del túnel de IOS y de ASA.
- **W-07. C-10.** Se resuelven `address-group`, `network-group` y `port-group` de EdgeOS. La ocurrencia es una por (firewall local, regla), con todas las interfaces WAN donde se aplica ese firewall y todos los orígenes. Las reglas que solo aceptan `established`/`related` no cuentan.
- **W-08. C-11.** Una interfaz de pfSense es WAN si cumple alguna de estas condiciones:
  - tiene IPv4 pública;
  - su descripción es «WAN»;
  - por ella sale la ruta por defecto;
  - una regla sobre ella trae `reply-to`, salvo en un túnel con gateway privado;
  - en `config.xml` está encendida, no es un túnel y tiene puerta de enlace propia o dirección por DHCP, PPPoE u otro enlace del
    proveedor.

  Una regla de usuario (`USER_RULE`) `pass in ... to (self)` en una WAN es administración desde Internet cuando cumple dos condiciones:
  - su origen es `any`, una red pública o una tabla `<...>`;
  - el puerto es de administración (22, 80, 443 o SNMP), o la regla trae un puerto explícito y su etiqueta dice ssh, gui, webconfigurator, management, admin o gestión (como el SSH en 2211). Cuando la tabla no tiene miembros en la fuente, la confianza es «confirmado por salida», la nota dice «miembros de la tabla <X> no capturados» y `comandos_faltantes.txt` pide `pfctl -t X -T show`.
- **W-09. C-12.** El mensaje `Notification Error Message` va en la columna nueva `neighbors.notification` y en el texto de ST-07, junto con la dirección («notificación enviada» o «recibida»), que sale de la razón del último reinicio.
- **W-10. C-13.** La base de VLAN se toma de los encabezados `!VLAN:` de RANCID, de las líneas `vlan N` y de `show vlan`, más las VLAN predeterminadas 1 y 1002–1005. Solo se evalúa con configuración en la fuente. Una lista permitida de más de 100 VLAN se trata como «todas» y no se evalúa VLAN por VLAN. Cada miembro de un port-channel con su propia línea `allowed vlan` cuenta por separado.
- **W-11. C-14.** El uptime de `Status: Enabled for ...` va en su propia fila (`section=status`, `name=uptime`). `rate` queda numérico, sin el sufijo `/s`, o vacío. En las secciones con dos columnas (IPv4 e IPv6), la segunda va en la columna nueva `ipv6`.
- **W-12. C-15.** `areas` se deduplica y se quita la marca `[Stub]`. Las áreas marcadas stub en la LSDB van en la columna nueva `stub_areas`.
- **W-13. C-16.** La forma `campo=archivo:línea` se usa solo cuando serie, rol y estado salen de archivos distintos. Si todo sale del mismo archivo, `source_ref` conserva la forma de la 1.2.0.
- **W-14. C-17.** La línea de encabezado (` certificate ca 01`, ` certificate self-signed 01`, ` certificate <serie>`) se copia tal cual. El cuerpo hexadecimal y `quit` se reemplazan por el marcador de siempre, línea por línea, y `certificate_block` sigue contándose igual.
- **W-15. C-18.** Todo FW-01 que sale de `pfctl -sr` lleva la confianza «confirmado por salida». Si el origen o el destino no tienen mapa de zonas, se usa el nombre de la interfaz (origen) o `any` (destino) en lugar de DESCONOCIDO, con la nota correspondiente. Por esta regla también cambia la confianza del FW-01 de `lab-pf-01` en `samples`, de «inferido» a «confirmado por salida». La severidad no cambia.
- **W-16. C-02, evidencia en la fuente.** Si la fuente ya muestra una función (vecinos, LSDB o border-routers OSPF, RIB BGP, SA IPsec o WireGuard), sus comandos se piden sin condición aunque no haya configuración.
- **W-17. C-01, ajustes encontrados por las pruebas nuevas.**
  - La regla «configuración solo como export» bloqueaba `ifconfig -a` de pfSense por contener «config». Ahora exige palabra completa.
  - La sintaxis de RouterOS v7 con barras (`/routing/ospf/neighbor/print`) se corrige a la forma del catálogo.
  - No se vuelve a pedir un comando cuya sintaxis correcta ya está capturada en la misma fuente.
  - `missing_command_rows` se calcula una vez por corrida: cada comando bloqueado aparece una sola vez en el log, no una vez por producto.
- **W-18. C-24.** Toda celda que sea un entero (`-?(0|[1-9]\d{0,14})`) se escribe como número, incluidos los ID numéricos de regla. Los decimales solo se escriben como número en las columnas de medida (`rate`, `total`, `ipv6`, `metric`, `cost`, bytes, temperatura, voltaje, corriente, dBm, `clock_offset_s`). Así, versiones como `9.18` o prioridades como `100.1` siguen como texto. Los valores con ceros a la izquierda quedan como texto.
- **W-19. C-25.** El texto común a CSV y XLSX es «Detalle en Ocurrencias.». `00_LEEME_REVISION.md` explica que Ocurrencias = `finding_items.csv`.
- **W-20. Muestras de la 1.2.1.** Son los archivos 13 a 19 de `samples/inputs/`, sintéticos, con direcciones RFC 5737/1918 y nombres `lab-*`. Cada corrección de §1 a §4 tiene ahí su caso positivo y, cuando aplica, el negativo. Los valores esperados están en la sección `v121` de `expected_results.json`.

## Supuestos sobre las muestras y los valores esperados

- **S-01 (pfSense, sangría XML).** En la entrada, la línea `<descr>DECOY password policy portal</descr>` trae tabuladores de sangría; en `lines_that_must_survive_unchanged_in_configs_sanitized` aparece sin ellos. `configs_sanitized` conserva el texto original, como pide la sección 5.3 paso 5. Por eso la aserción acepta la línea con su sangría original cuando el valor esperado no la trae. No cambié el valor esperado.
- **S-02 (conteo de redacciones).** Los 30 de `redactions_total` son secretos, uno por línea `CANARY`. El bloque de certificado también aparece en `redactions.csv`, con `type=certificate_block`, pero se cuenta aparte, así que el archivo tiene 31 filas.
- **S-03 (MG-07).** `lab-ftd-01` tiene `neighbor ... password 0 <texto claro>` y la muestra exige que **no** genere MG-07. Por eso MG-07 solo considera las **credenciales de acceso**: `enable`, usuarios locales, `password` de `line`, usuarios de EdgeOS y hashes de usuario de pfSense. Las llaves de protocolo (BGP, failover, RADIUS/TACACS, PSK, NTP, SNMP) se registran con su tipo de almacenamiento en `mgmt_plane.csv` (`password_storage`), pero no disparan MG-07. En pfSense, `<password>` no se cuenta porque su contexto es ambiguo (en la muestra es el bind de LDAP).
- **S-04 (`established`).** Para OSPF solo `FULL` cuenta como adyacencia establecida. `2WAY` no genera ST-01, pero aparece con `established=no`.
- No encontré ningún valor de `expected_results.json` que considere incorrecto. Recalculé a mano, entre otros, los 47 hallazgos por equipo, las 14 rutas y 15 next-hops de `lab-ftd-01` y las 13 988 conexiones.

## Entradas y limpieza

- **Extensiones.** `.cfg`, `.conf`, `.xml`, `.out` y cualquier extensión no listada se tratan como texto, con la verificación de corrupción. `.pdf`, `.xlsx`, imágenes, `.zip` y similares quedan `skipped_unsupported`, con el formato a pedir.
- **Codificación.** Sin BOM, se usa una heurística para UTF-16 (NUL en posiciones alternas) antes de probar UTF-8 estricto y cp1252. Los nombres que se reportan son `utf-8`, `utf-8-bom`, `utf-16-le/be`, `utf-32-le/be` y `cp1252`.
- **Finales de línea (1.8.0).** Además de `\n` y `\r\n`, terminan una línea VT, FF, NEL, U+2028 y U+2029, y un `\r` suelto si lo que sigue no se escribe encima. Se escribe encima, y entonces solo queda el último tramo, detrás de la marca del paginador, si el equipo borró la línea (con espacios que la cubren o con una secuencia) o si repite el mismo prompt con su comando más completo. En la duda son dos líneas. Cada una lleva su número: tras un `\r` suelto, las referencias `archivo:línea` cuentan una más que en la 1.6.1, y `files.csv` dice `mixed`.
- **Paginador IOS con retrocesos.** Se quita completo, incluido el espacio inicial de ` --More-- `, antes de aplicar los retrocesos. Así la línea siguiente no hereda un espacio extra. El resultado es el mismo que aplicar primero los retrocesos y luego quitar el paginador.
- **Paginador sin caracteres de control (1.8.0).** Si la captura perdió los retrocesos, detrás de la marca quedan los espacios con que el equipo la borró. Cuántos son se mide con todas las marcas iguales del archivo: 8, 9 u 11 en `--More--`, lo que mide la marca en las demás. Si alguna trae menos, ese equipo no escribe encima. Solo se quitan si la línea queda con una sangría como la de sus vecinas; **ante la duda, los espacios son sangría y se conservan**. Queda un caso que no se puede distinguir: una sola marca en el archivo, sin borrar, delante de una línea cuya sangría mide justo lo mismo que el borrado. Los anchos 8 y 11 no tienen muestra real.
- **Marca de `less` (1.8.0).** En EdgeOS y VyOS, un `:` al principio de una línea de salida es el paginador. En un archivo sin prompt, solo delante de un `set` de su configuración (`set system …`, `set interfaces …`) y después de otra línea igual. En RouterOS los comandos y los scripts empiezan con `:`; ahí nunca es una marca. No hay muestra real.
- **Mensajes de consola (1.8.0).** Una línea que empieza con `%XXX-n-YYY:`, con su sello de hora o sin él, no es parte de la salida en la que aparece: se quita y suma en `annotations_removed`. Se conserva en las bitácoras (`show logging`) y en la salida de los comandos sin parser. No se reconocen los mensajes sin esa forma (el kernel de EdgeOS y pfSense, RouterOS) ni los que se escribieron a media línea. El texto de un `banner` con delimitador se conserva aunque cite un mensaje; en ASA y FTD no hay delimitador (cada línea repite `banner`), y uno que no se cierra no retiene mensajes. La forma de NX-OS con VDC (`… %$ VDC-1 %$ %ETHPORT-5-…:`) también se reconoce: **no hay muestra real** de ella.
- **Espacios duros de Word** (U+00A0, U+202F, U+2007): se convierten en espacios normales. Sin esto, un prompt `> show ...` pegado en Word no se reconocería.
- **Truncado regla 1.** Si el archivo no termina en salto de línea y la última línea del último bloque no está vacía, esa línea se descarta y el bloque queda `truncated`.

## Segmentación

- **Nombre recortado a 20 letras (1.8.0) [supuesto].** En modo configuración, IOS deja 20 letras del nombre en el prompt. Uno de 20 letras justas se completa si el nombre entero ya se vio, o lo da su propia configuración, y ningún otro nombre del archivo empieza así; en la duda son dos equipos. La excepción es el equipo que acaba de recibir `configure terminal`: el prompt que sigue es suyo. Uno más corto no se completa: `SW-1(config)#` no es `SW-10`. **No hay muestra real.**
- **Bloqueo por hostname.** Un prompt con **otro** hostname se acepta como equipo nuevo solo después de `exit`/`logout`/`quit`, o si el comando empieza con un verbo conocido (`show`, `terminal`, `display`, `cat`, `/...`, etc.). Esto permite varios equipos pegados en un mismo Word sin confundir texto de salida con prompts.
- **CLISH de FTD.** El prompt `>` se acepta en una sesión de FTD o sin hostname. Desde la 1.8.0 también **abre sesión nueva** tras otro equipo, si el comando es de arranque de CLISH (`show version`, `show network`, `show managers`, `show access-control-config`) o cualquier otro que se sepa leer de un FTD (`show running-config`, `show route`, `show interface ip brief`…), o si la sesión anterior ya se cerró con `exit` y el comando es conocido. El hostname sale del encabezado de `show version` (`---[ host ]---`) o de `show network`. **Un FTD sin nombre es un equipo aparte** (`unknown-…`): solo toma el nombre del prompt siguiente si se llegó a él con `system support diagnostic-cli` o `expert`. Si el equipo abierto ya se mostró como FTD desde lina (`NGFW Version`, o `Threat Defense` en `show version`), el `>` que sigue es suyo. Dos FTD seguidos se separan si la salida da otro nombre, o tras un `exit` en el CLISH; `firepower`, el nombre de fábrica de lina, no cuenta como otro nombre. Si el nombre cambia sin `exit` y hubo comandos en medio, no se puede saber de cuál son: quedan en el primero y un aviso nombra a los dos. El `hostname` de `show running-config` no basta para abrir otro equipo si el CLISH da su nombre antes o después, sin `exit`, inicio de sesión ni otro prompt en medio: en un par HA, el de reserva puede traer el del activo (**sin muestra real**). Es un solo equipo, con el nombre del CLISH, y un aviso nombra a los dos. Un FTD capturado en dos conexiones, la segunda sin `show version` ni `show network`, sale en dos equipos.
- **AireOS.** El prompt de fábrica `(Cisco Controller) >` no trae el nombre: desde la 1.8.0 abre sesión nueva tras cualquier otro equipo, y no toma el nombre del siguiente. Dos controladores seguidos se separan cuando `show sysinfo` da otro `System Name`; sin él se leen como uno.
- **Abreviaturas.** Se reconocen las abreviaturas habituales de Cisco (`sh run`, `sh ip int br`) y la sintaxis de RouterOS 7 (`/ip/route/print`).
- **Errores de comando.** Los textos de error se buscan solo en las primeras 6 líneas no vacías de la salida, para no confundir un `syntax error` dentro de un log con un error del comando.
- **Texto antes del primer prompt.** Si parece una configuración (`hostname`, `ASA Version`, líneas `set ...` o `<pfsense>`), se procesa como tal. Si no, es ruido de la sesión (banner, login): no se cuenta como comando y se registra el número de líneas en `local_only/run.log`. Desde la 1.8.0, si trae líneas de salida de un equipo, también se avisa (código 2).
- **Equipos sin hostname.** Si nunca se conoce el hostname, se intenta tomarlo del nombre del archivo (ver «Formatos agregados»). Si tampoco se puede, el `device_id` es `unknown-<archivo>-<n>`.

## Redacción

- Además de los contextos mínimos de la sección 6, en los bloques de configuración Cisco hay una regla **genérica** `password|secret <valor>` como red de seguridad. Excluye descripciones, remarks, nombres de objetos, `aaa ...`, `no ...` y `service password-encryption`, y nunca actúa sobre una línea que otra regla ya redactó.
- Las reglas de EdgeOS solo actúan sobre líneas `set ...` o dentro de `show configuration`, para no tocar `set community` de los route-map de IOS. Las descripciones nunca se redactan.
- RouterOS: además de `name=` en `/snmp community print detail`, se redacta la columna de comunidad de `/snmp community print` (sin `detail`). Cisco: `Community name:` de `show snmp community`. Estos formatos no tienen muestra.
- Los valores ya enmascarados (`*****`, `<removed>`) no se redactan ni se cuentan.
- **Certificados.** Se conserva la línea `crypto ca|pki certificate chain` y el `quit` de cada certificado. La línea `certificate ...` se reemplaza por `<REDACTED:certificate_block>` y el volcado hexadecimal se omite. Los bloques PEM `-----BEGIN ... -----END` se reemplazan por una sola línea. Desde la 1.2.0, `configs_sanitized` no tiene encabezado: cada línea omitida se sustituye por un marcador y el detalle va a `<equipo>.meta.json` (supuesto V-12). *Cambia en la 1.2.5: los certificados se conservan completos (Y-07).*
- **Verificación final.** Desde la 1.2.0, la verificación es por valor (supuesto V-03). Se conservan solo los patrones de hash de alta confianza, como el del ASA, que se busca como `$sha512$<n>$` para que la mención del patrón en el LÉAME del revisor no dé falso positivo. El patrón de comunidad SNMP de la 1.1.0 se retiró: el autochequeo por valor lo reemplaza.

## Identificación y normalización

- **Modelo FTD.** «Cisco Firepower NNNN Threat Defense» → `FPR-NNNN` (con muestra). «Cisco Secure Firewall NNNN Threat Defense» → `FPR-NNNN` (sin muestra). Las variantes virtuales → `FTDv`.
- **Unidades de stack IOS-XE.** El primer bloque de datos de `show version` se asigna al switch marcado con `*` en la tabla de switches. No se asigna `ha_role` a los miembros del stack.
- **`last_config_change`** se normaliza a `AAAA-MM-DD hh:mm:ss TZ by usuario`, sin convertir la zona horaria.
- **`management_ip`.** Se toma de `show network` (FTD). Si no existe, de una interfaz `management-only` (ASA) o de una VRF llamada `Mgmt-vrf`/`management`/`mgmt`.
- **Plataforma.** Las firmas solo se toman de `show version`, de la configuración y del estilo de prompt. Nunca de un texto cualquiera (por ejemplo, la versión de IOS que trae un vecino CDP). Las firmas de contenido tienen prioridad sobre el estilo de prompt: `(nombre) >` lo comparten HiOS y AireOS.
- **Rama NX-OS de `show version`.** Solo identifica la plataforma; no tiene muestra.

## Dominios y verificaciones

- **Loopback.** Las direcciones 127.0.0.0/8 no se clasifican con `--networks`: la fila 0.0.0.0/0 las haría EXTERNAL.
- **«Todos los dominios de las interfaces».** En ASA/FTD son las interfaces con nameif que no son management-only. En pfSense y otras plataformas, las interfaces con IP que no son loopback.
- **Heurística por nombre.** Las palabras cortas (`IT`, `OT`, `WAN`, `ISP`, `OOB`, `ICS`, `PLC`) se comparan como palabra completa; las largas, como subcadena. Así `TENANT` o `BOTTOM` no se clasifican por accidente.
- **FTD.** La ACL `CSM_FW_ACL_` se une con `show access-control-config` por el nombre de la regla. La categoría `prefilter_system` es la sección `PREFILTER POLICY` con rule-id 9998 o nombre `DEFAULT TUNNEL ACTION RULE`. Los «Rule Hits» del encabezado de la política se asignan a la regla por defecto.
- **FW-01.** «Origen any y destino any» se evalúa sobre las direcciones de la ACE, aunque la regla esté limitada por zona o `ifc`. La muestra lo exige para la regla 268435458. `0.0.0.0/0` y `any-ipv4` son any. Una condición (aplicación, URL, usuario, horario) o un extremo ilegible impide afirmarlo: la regla se nombra en la cobertura.
- **FW-03.** Cobertura ACE por ACE contra **una** ACE anterior de otra regla; no se evalúa la unión de varias ACE. Solo se analizan reglas de usuario.
- **FW-04 y FW-10.** «Permiso explícito» significa que la regla nombra el puerto; `ip` o `any` no cuentan. En FW-13 sí cuentan (1.8.0).
- **FW-05 y FW-06.** Solo FTD con `show access-control-config`. `Trust` cuenta como permiso.
- **FW-07.** Cuentan los NAT estáticos, `rdr`, `binat`, 1:1 y port-forward cuyo lado traducido está en una interfaz EXTERNAL o THIRD-PARTY, según el mapa o, sin él, por su IP pública o por la ruta por defecto. No cuentan la identidad (con o sin `/32`), las reglas apagadas ni las `unidirectional` escritas desde dentro. `destination static` desde la interfaz externa sí cuenta aunque sea `unidirectional`: esa opción solo impide que el destino inicie la conexión, y se sigue pudiendo entrar. Si no se sabe si la interfaz es externa, la regla no se evalúa y se cuenta.
- **FW-09.** Se consideran permisivas las acciones por defecto `Allow`, `Trust`, `Fast-path`, `Monitor`, «Intrusion Prevention» y «Network Discovery». En pfSense se busca una regla `block` sin `quick`, de any a any y sin interfaz.
- **FL.** «Permitido» es toda acción que no contenga block/deny/drop/reset/reject. FL-04 exige dominios distintos.
- **Fechas de flujos.** `first_seen` y `last_seen` toman el mínimo y el máximo lexicográfico del texto tal como viene, sin convertir zona horaria.
- **Topología.** Una IP o router-id que aparece en dos equipos no se usa para resolver vecinos; tampoco las direcciones de loopback.
- **Matriz de segmentación (base `policy`).** Los aciertos de una regla que abarca varios pares no se reparten entre ellos: se muestran junto al nombre de la regla. La acción por defecto se muestra como `any -> any`.

## Paquete

- **`manifest.json`.** Registra los argumentos solo con el nombre base de las rutas, para no filtrar rutas locales del cliente. `run_utc` es el único campo que cambia entre corridas.
- **`export.zip`.** Es determinista: orden fijo, fecha fija 1980-01-01 y prefijo `export/` en cada entrada.
- **Rutas largas.** En Windows todo acceso a disco usa la forma extendida `\\?\` (ver «Formatos agregados»).
- **Código de salida 2.** Se devuelve con archivos omitidos, comandos `unparsed` o bloques `truncated`. Un comando con `status=error` no basta, porque es un error del equipo y no una falla de parseo.

## Formatos agregados tras la primera corrida con capturas reales

Estos formatos no están en `samples/`. Se agregaron porque aparecieron en las primeras capturas reales; se probaron con esas capturas y con pruebas sintéticas.

- **Respaldos de RANCID.** Se reconocen por la primera línea `!RANCID-CONTENT-TYPE: <tipo>`, y todo el archivo se trata como una configuración: `cisco` va al parser de `show running-config` y `vyos`/`edgemax` al de `show configuration commands`. Del encabezado de comentarios se toman `!Chassis type` (modelo; «a PIX» indica ASA), `!Serial Number` (series), `!Image: Software` (versión de IOS/IOS-XE), `!Slot N` (miembros del stack) y `!NAME/!PID/!VID/!SN` (inventario). RANCID ya reemplaza varias contraseñas por `<removed>`; esas líneas se conservan tal cual.
- **Respaldos sin salto de línea final.** En un respaldo (RANCID o una configuración sin prompt), o cuando la última línea es el terminador (`end`, `: end`), esa línea se considera completa y no se marca como truncada.
- **Configuración sin prompt.** Para reconocer el tipo de archivo, se saltan las líneas de comentario (`!`, `#`) iniciales.
- **Comandos de shell sin prompt** (pfSense pegado como «comando, salida, comando»). Mientras el archivo no tenga ningún prompt, se reconocen como comandos las líneas que son exactamente `date`, `cat /etc/version`, `ifconfig -a`, `netstat -rn …`, `pfctl -s …`, `arp -an`, `swanctl --list-…`, etc. (lista en `BARE_COMMAND_RE`).
- **Equipo sin hostname en la captura.** Si el nombre del archivo contiene una palabra con guion y dígitos (por ejemplo, `Captura fw-pf01.txt`), se usa como `device_id`, con `fuente=INFERIDO (nombre de archivo)` y la columna `hostname` vacía.
- **Archivos que no son capturas.** Desde la 1.2.0, el `router.db` de RANCID (`equipo;tipo;estado` o `equipo:tipo:estado`) se carga en `rancid_inventory.csv` y se cruza con los equipos por hostname o IP de interfaz. Los archivos sin prompts ni configuración reconocible quedan `skipped_unsupported`, con su motivo; ya no generan un equipo `unknown-…`. El texto anterior al primer prompt (banner, login) no se cuenta como comando.
- **ACL de la configuración ASA/FTD.** Las líneas `access-list … extended|remark|standard` se usan cuando la ACL no se capturó con `show access-list`, numeradas como lo haría el equipo (sin contadores: FW-02 no se evalúa).
  - Los `object`/`object-group` de red, servicio y protocolo se expanden en ACE literales, con un tope de 512 por ACE. Con más, se toman en diagonal (cada valor una vez), con los `any` de cada lista primero: FW-01 se decide como sobre las listas y solo FW-03 queda sin evaluar. Si un miembro no se puede resolver (por ejemplo, un `fqdn`), se conservan los demás y la ACE queda marcada.
  - La ambigüedad `object-group A object-group B` se resuelve con el tipo de objeto conocido en la configuración.
- **ICMP.** El tipo ICMP (`echo`, `unreachable`…) se guarda en `dst_port`. En FW-03 un ICMP de un tipo no cubre otro tipo.
- **ACL de control-plane** (`access-group … in interface X control-plane`). Filtra el tráfico dirigido al equipo, no el de tránsito: se lista en `acl_entries.csv` con `applied_as … (control-plane)`, pero no entra en FW-01…FW-10.
- **Redacción.** Se agregaron reglas para `storage-key` (webvpn) y `authentication key eigrp`. Además, `snmp-server user` dispara siempre la redacción, para que no se escape la llave de `auth`/`priv` de SNMPv3 en formato `encrypted` (hexadecimal con `:`).
- **Comunidad SNMP en la verificación final (1.1.0).** Solo se buscaba en contexto SNMP. En la 1.2.0 la cubre el autochequeo por valor: «N BGP community entries» de `show ip bgp summary` sigue sin ser secreto, porque «entries» es una palabra de la lista de exclusión.
- **Rutas largas en Windows.** Todo acceso a disco usa la forma extendida `\\?\`. Una carpeta corta puede tener archivos cuya ruta completa pase de 260 caracteres (es común con OneDrive).

## Fase 2: parsers de prioridad 2 (sección 9.2), validado=no

Todos los parsers de esta sección se registraron con `validated=False`: aparecen con `validated=no` en `commands.csv` y como no validados en `cobertura.md`. Se escribieron a partir de la documentación pública de cada fabricante y se probaron con fixtures propios, con datos ficticios (clase `TestPhase2Parsers`, 20 pruebas).

Los formatos de EdgeOS 2.0, ASA 9.22 y pfSense 2.4 se ejercitaron además con las capturas reales del cliente, sin incorporar esos datos a las pruebas: LSDB de OSPF, `show ip bgp summary`/`neighbors`, `show ubnt discover`, `show arp`, `show vpn ipsec sa`, `wg show`, `show ntp`, `show vpn-sessiondb l2l`, `show crypto ikev2 sa`, `arp -an`, `swanctl --list-sas` y la tabla MAC de IOS-XE. Aun así siguen marcados `validated=no`, porque no tienen muestra en `samples/`.

### Tablas nuevas

| Tabla | Columnas |
|---|---|
| `vlans.csv` | `device_id`, `vlan`, `name`, `status`, `ports`, `source_ref` |
| `port_channels.csv` | `device_id`, `port_channel`, `protocol`, `status`, `members`, `source_ref` |
| `arp.csv` | `device_id`, `vrf`, `ip`, `mac`, `interface`, `age`, `type`, `source_ref` |
| `mac_table.csv` | `device_id`, `vlan`, `mac`, `type`, `port`, `source_ref` |
| `span_sessions.csv` | `device_id`, `session`, `type`, `state`, `source`, `direction`, `destination`, `source_ref` |
| `vpn_peers.csv` | `device_id`, `peer`, `local_address`, `kind`, `state`, `interface`, `remote_networks`, `uptime`, `source_ref` |
| `ntp_associations.csv` | `device_id`, `server`, `reference`, `stratum`, `reach`, `status`, `synced`, `source_ref` |
| `ospf_lsdb_router.csv` | `device_id`, `area`, `lsa_id`, `adv_router`, `link_type`, `link_id`, `link_data`, `metric`, `source_ref` |
| `ospf_lsdb_external.csv` | `device_id`, `prefix`, `prefix_len`, `adv_router`, `metric_type`, `metric`, `forward_address`, `tag`, `source_ref` |

En `neighbors.csv` se agregan los protocolos `eigrp`, `hsrp`, `vrrp`, `vpc`, `vlt`, `ubnt` (descubrimiento de Ubiquiti) y `mndp` (`/ip neighbor` de RouterOS).

### Cobertura por categoría mínima

| Categoría | Comandos con parser |
|---|---|
| Inventario e identidad | `show module`, `show hostname` (NX-OS); `show switch [detail]`, `show chassis` (stack IOS-XE, WLC 9800); `show redundancy` (IOS-XE/WLC); `show sysinfo`, `show inventory`, `show redundancy summary` (AireOS); `show udi`, `show version` (ISE); `show version`/`show inventory` en formato `Clave : valor` (Dell OS9/OS10); `uptime`, `show system uptime` |
| Interfaces y VLAN | `show vlan [brief]` (IOS, NX-OS, Dell, HiOS); `show interfaces trunk`; `show interfaces description`; `show interface[s] <if>` y `show interface detail` (IOS, NX-OS, ASA/FTD, ISE); `show etherchannel summary`, `show port-channel summary`, `show interfaces port-channel brief`; `show interface status` (Dell); `show ip interface brief vrf all` (NX-OS); `show interface summary` (AireOS); `/interface print`, `/interface vlan print` (RouterOS); `show port all`, `show ip interface` (HiOS) |
| Vecinos | `show standby brief`, `show hsrp brief`; `show vrrp [brief]` (IOS, NX-OS, EdgeOS); `show ip eigrp neighbors`, `show eigrp neighbors`; `show vpc`, `show vpc role`; `show vlt brief`/`show vlt <id>`; `show ip ospf neighbors vrf all` (NX-OS); `show [ip] bgp neighbors` (detalle); `show ip bgp summary` de EdgeOS y NX-OS (`vrf all`); CDP y LLDP de NX-OS (por el mismo parser de IOS); `show lldp neighbors` (lldpd de EdgeOS, tabla de Dell); `show cdp neighbors` (ISE); `show ubnt discover`; `/ip neighbor print`, `/routing bgp peer|session print`, `/routing bgp instance print` (RouterOS) |
| Ruteo | `show ip route [vrf all]` en formato NX-OS (`ubest/mbest`) e ISE (`Destination Gateway`); `show network-static-routes` (FTD CLISH); `show ip route` (HiOS) |
| ARP y MAC | `show ip arp [vrf]`, `show arp` (IOS, NX-OS, ASA, EdgeOS); `arp -an` (pfSense); `/ip arp print` (RouterOS); `show mac address-table`, `show mac-address-table`, `show mac-addr-table` |
| SPAN | `show monitor session [all]` (IOS, NX-OS, Dell OS10 en tabla, HiOS en formato `Clave....valor`) |
| NTP | `show ntp associations` (IOS/ASA), `show ntp peer-status` (NX-OS), `show ntp` (EdgeOS en formato ntpq; ISE), `/system ntp client print` (RouterOS), `show time` (AireOS) |
| VPN (pares y estado, nunca llaves) | `show vpn-sessiondb [detail] l2l`, `show crypto ikev2 sa`, `show crypto isakmp sa`, `show crypto session brief`, `show crypto ipsec sa`; `show vpn ipsec sa` (EdgeOS: strongSwan o tabla clásica); `swanctl --list-sas|--list-conns`; `wg show all endpoints|latest-handshakes`; `/ip ipsec active-peers|policy print` |
| LSDB de OSPF | `show [ip] ospf [pid] database router|external [self-originate]` (IOS, ASA/FTD, EdgeOS): LSA de router por enlace (tipo, link ID, link data, métrica) y LSA externas (prefijo, máscara, router anunciante, tipo de métrica, métrica, forward address, tag); `show ip ospf` y `show ip protocols` para el router-id |
| Configuración | `show running-configuration` (Dell OS10, ISE), con sintaxis tipo IOS, `ip address A/len` y sin `end` obligatorio. Solo cierra una configuración lo que el equipo escribe después de lo que se busca. ISE se da por completa si se ve su última línea, `icmp echo …` **[sin muestra real]**; el prompt no la cierra. EdgeOS y VyOS escriben los nodos en orden alfabético **[supuesto: lo cumplen las 5 muestras del repositorio]**: algo no está si ya se ve un nodo posterior. NX-OS y Dell OS10 no tienen marca de cierre y nunca prueban una ausencia |

### Supuestos de la fase 2

- **WireGuard.** La llave pública del par solo se usa en memoria para unir las salidas `endpoints` y `latest-handshakes`; nunca se escribe. El estado es «último handshake AAAA-MM-DD hh:mm:ss UTC», calculado a partir del epoch, o «sin handshake».
- **VPN.** Una sesión listada por `show vpn-sessiondb l2l` se reporta como `conectado`. En strongSwan, el estado es el de la SA de IKE (`established`, `connecting`) y las redes remotas salen de las SA hijas.
- **NTP y MG-05.** La spec acepta `show ntp associations` como evidencia alternativa: MG-05 se evalúa si hay configuración completa o una salida de NTP. Dispara si la configuración completa no tiene servidor, o si la salida de NTP no muestra asociaciones (por ejemplo, «NTP daemon disabled»). En RouterOS, los servidores de `/system ntp client print` también cuentan como servidores configurados.
- **BGP.** Si un vecino aparece en el resumen y en el detalle, se une en una sola fila. El resumen tiene prioridad y el detalle completa los datos que falten (router-id, uptime).
- **Topología.** Los grupos HSRP/VRRP y los pares vPC/VLT no se resuelven como aristas. Los vecinos de `ubnt discover` y de `/ip neighbor` sí, por hostname o IP.
- **Plataforma por contenido.** AireOS (`Product Name… Cisco Controller`), ISE (`Cisco Identity Services Engine`), Dell OS9 (`Dell Application Software`) y OS10 (`OS10 Enterprise`). El prompt genérico `(Cisco Controller) >` no se usa como hostname: el nombre sale de `System Name` de `show sysinfo`.
- **Modelo.** Si ninguna salida da el modelo, se usa el PID del primer componente de inventario.
- **Tablas MAC y ARP.** Se leen por línea: la MAC es el ancla, la VLAN es el número anterior y el puerto es el primer token posterior con aspecto de interfaz. En ARP, la interfaz sale de `on X` (pfSense), del primer campo (ASA) o del primer token posterior a la MAC.
- **Comandos sin parser.** La 1.2.0 agregó parser para `show spanning-tree`, `show interfaces transceiver`, `show interfaces counters errors`, `show ip route <ip>`, `show ip bgp` (tabla y prefijo), `show ip bgp neighbors <ip> advertised-routes`, `show ip ospf interface|border-routers|database network|summary`, `show failover history`, `show route summary`, `show xlate count` y `pfctl -s info`. Siguen sin parser `show failover state`, `pfctl -s Tables`, `sockstat`, `show license…`, voz, SD-WAN y la mayoría de los `show wireless …`/`show ap …`. Quedan `unparsed` sin pérdida y se listan en `cobertura.md`.

## Correcciones de la auditoría independiente (1.2.4)

- **Z-01. Forma de palabra común.** Un valor con forma de palabra común (`public`, `cisco`, `1234`, `10.1.1.1`) se tapa siempre **en su posición**. Fuera de ella puede aparecer sin ser el secreto: no se depura y es ambiguo (código 2, no fuga).
- **Z-02. Depuración.** Un valor redactado con forma de secreto se reemplaza en todas las salidas antes de escribirlas. Puede cambiar un dato legítimo que coincida exactamente con un secreto (por ejemplo, una ACL con el mismo nombre que la comunidad): se acepta, porque ese texto es el secreto.
- **Z-03. Tope de candidatos.** 1 000 000 de candidatos distintos; si se supera, la corrida falla cerrada. Los valores redactados no tienen tope.
- **Z-04. Línea patológica.** Una regla redacta como máximo 20 000 valores por línea; lo que quede lo vigila el autochequeo (falla cerrado). Una línea de 108 000 caracteres con 12 000 «password» tarda unos 4 s.
- **Z-05. Valor en la línea siguiente.** Se sigue tapando la continuación de un hash o de una línea llena. Además, si la línea termina justo en la palabra que pide un valor (`snmp-server community`, `username X password 0`…), la primera palabra de la siguiente es el valor, salvo que sea sintaxis conocida.
- **Z-06. Comandos tecleados.** En modo configuración se publica solo el verbo. Las abreviaturas se expanden solo para redactar, con una lista de palabras clave de comandos con secretos; una abreviatura ambigua queda igual.
- **Z-07. Salida cruda.** La lista de comandos que muestran secretos es amplia a propósito: un bloque de diagnóstico que no muestra secretos puede quedar omitido de `raw_sanitized/`. *Reemplazado en la 1.2.5 por Y-02.*
- **Z-08. `/export` de RouterOS.** Se interpreta para identidad, direcciones, rutas y VLAN, pero no se escribe en `configs_sanitized`: los scripts y las líneas continuadas pueden llevar secretos que las reglas no cubren por completo. *Reemplazado en la 1.2.5 por Y-05.*
- **Z-09. Ausencias.** Una verificación que afirma una ausencia exige la evidencia completa y sin filtro. Con el filtro de secretos que recomienda `comandos_faltantes.txt` (completa salvo las líneas con palabras de secreto), FW-11 se evalúa, pero una ACL estándar sin referencia es «no concluyente» (la referencia pudo estar en una línea `snmp-server community` filtrada).
- **Z-10. Referencias de ACL (FW-11).** Una referencia es el nombre justo después de `access-group`, `access-class`, `address`, `list`, `access-list`, `value`, `filter`, `distribute-list`, `traffic-filter`, `boundary`, `access`, `RO|RW`, `acl`, `vpn-filter`, `source-list`, `rx`, o después de otra ACL de la misma lista. Una referencia en otro contexto no listado se pierde (FW-11 media de más, no de menos).
- **Z-11. RT-03.** Un tramo hacia otro equipo capturado, también por su IP virtual, no se compara; si dos equipos tienen la dirección, se cuenta. Si las IP de las interfaces del otro equipo no se capturaron, se usa su red conectada y que ese equipo enrute el prefijo hacia afuera (sin volver a las redes del primero).
- **Z-12. MG-01 en IOS clásico.** Sin `transport input` en las vty, el valor por defecto depende de la versión: se informa como «inferido», severidad media, solo con la configuración completa.
- **Z-13. Estado administrativo.** Una interfaz de la configuración sin `shutdown` no se marca `up` por inferencia; el estado sale de las salidas de ejecución.
- **Z-14. router.db.** El estado puede ser cualquier palabra (RANCID solo recolecta `up`); una línea con tres campos con forma de host, tipo y estado se acepta.
- **Z-15. Fin de línea.** Se divide por CR solo si los CR sueltos superan a los LF y CRLF y hay a lo sumo dos LF; un CR suelto dentro de un archivo LF sigue siendo sobrescritura de la terminal (se conserva el último tramo).
- **Z-16. Nombres de archivo.** `;` en el nombre de un archivo de entrada se reemplaza por `_` en las tablas (es el separador de referencias).

## Sin pérdida de información (1.2.5)

- **Y-01. Salida cruda por defecto.** Todo bloque de comando con salida va a `raw_sanitized/` ya redactado, con o sin parser; la configuración va a `configs_sanitized/` y no se repite. Las tablas son una vista estructurada, no la única copia de los datos.
- **Y-02. Lista corta de omisiones.** Solo se omite un bloque cuyo comando muestra secretos en formas que ninguna regla reconoce (tablas de comunidades o llaves, valores sin palabra clave) o sin el contexto de configuración (`show tech`, `more system:`). Un comando con la palabra `key`, `secret`, `passw`, `community`, `psk`, `snmp`, `script`... se omite aunque su salida no lleve secretos (por ejemplo `show crypto key mypubkey rsa`): se prefiere perder ese bloque.
- **Y-03. Candidatos en la salida cruda.** La salida cruda no alimenta verificaciones; un candidato que ninguna regla redactó se reemplaza por `<REDACTED:candidato>` en vez de detener la corrida. En español, `clave` o `contraseña` redactan el resto de la línea.
- **Y-04. Texto libre.** En descripciones, banners y notas se tapa lo que sigue a cualquiera de las palabras clave de la configuración escrita como la escriben los equipos (`password`, `key`, `psk`, `community`, `clave`, `llave`, `secreto`…), a `usuario X /`, `user/pass: X /` y `Credencial:`; y, tras una palabra compuesta (`WPA2-PSK`, `CLAVE_WIFI`), lo que lleve un signo en medio o un valor que no puede ser un nombre (letras y cifras alternadas). Lo que se tapa ahí es un candidato: no cuenta en SEC-01 ni detiene la corrida, y solo se busca en el resto del paquete si no puede ser un nombre, o si es una palabra con dos o más cifras al final (`Colmena2031`), y la fuente no lo usa de nombre. Una contraseña suelta, sin decir que lo es, no se detecta: el README del paquete pide leerlas antes de enviar.
- **Y-05. `/export` de RouterOS en configs_sanitized.** Los cuerpos de scripts se redactan enteros aunque no lleven secretos; el resto de la exportación se conserva alineado con la fuente. No alimenta las verificaciones de configuración (como en la 1.2.4).
- **Y-06. Texto sin prompt.** No se copia. Sin comando no hay contexto, y un archivo sin prompts puede ser una lista de credenciales sin palabra clave.
- **Y-07. Certificados.** Se conservan completos (decisión del usuario en la 1.2.5; antes la especificación 1.2.0, sección 1.2, pedía omitir el volcado). Un certificado no es secreto: el equipo lo entrega en cada conexión TLS. Las llaves privadas PEM y todo tipo PEM que no esté en la lista de públicos se siguen omitiendo. Los casos A101 y A104 del arnés de secretos del auditor tratan el contenido de un certificado como secreto y ahora dan «FUGA» por diseño; la llave privada de A104 no aparece.
- **Y-08. Nombres de interfaz.** `neighbors.csv` conserva el texto de la captura (`Ten1/1/1`, `Twe 1/0/6`); la topología los normaliza para unir la tabla breve con el detalle.
- **Y-09. Columnas nuevas.** `port_status` es el texto de `show interfaces status` tal cual; `oper_status` sigue normalizado (`up`/`down`/`err-disabled`). `license` junta las filas de la tabla de licencias y el estado de Smart Licensing con `; `.

## Formatos sin muestra real (1.8.0)

- **P09-1. `show failover` dentro de un contexto.** Se espera `This context: Active` y `Peer context: Standby Ready`, cada una con sus interfaces, según la documentación del fabricante. No hay muestra real: por eso ST-02 sale ahí con severidad `medium`, no `high`.
- **P09-2. `No Link (Not-Monitored)` en `show failover`.** Una interfaz sin vigilar no se reporta como caída (ST-02), sea cual sea su estado. No hay muestra real con `(Not-Monitored)` y `No Link` o `Failed` juntos.
- **P09-3. Avisos de IOS (FW-11).** Se supone que `^C` abre y cierra el texto. Si el cierre no aparece, o el delimitador es otro, no se sabe dónde termina: el texto se lee como configuración, y la cobertura de FW-11 lo dice.

## pfSense, EdgeOS y VyOS (ConfigParser 1.8.0)

De memoria, sin una captura real que lo confirme:

- **PF-01. `any` con `not`.** En `config.xml`, un extremo con `<any>` y `<not>` se lee como any: pfSense ignora `not` cuando no hay una red que negar. Si no fuera así, la regla no casaría con nada y sobraría un FW-01.
- **PF-02. Nombres de puerto.** `pfctl` escribe los puertos con los nombres de `/etc/services` de FreeBSD (`PF_SERVICES`). `radius` y `radius-acct` son 1812 y 1813, no los 1645 y 1646 de Cisco. `http-alt` se toma por 8080, aunque el mismo nombre puede valer para 591 y 8008. Un nombre que no está en la lista deja la regla sin resolver, y se dice.
- **PF-03. Reloj apagado.** pfSense escribe `<ntpd><enable>disabled</enable>` solo cuando el servicio de hora se apaga; sin esa marca, está encendido.
- **PF-04. Salida con `-v`.** Las cuentas de `<PLC:3>`, `(igb1:network:1)` y `(self:*)` no son parte del nombre. En `pfctl -t X -T show -v`, `Cleared:` y `In/Block:` son contadores; cualquier otra línea que no sea una dirección deja la tabla incompleta.
- **PF-05. Reglas flotantes.** Solo una regla con `<floating>yes` dice su sentido (`direction`) y si es `quick`. Una flotante de salida no cuenta como acceso al propio cortafuegos (MG-09); hasta la 1.6.1 se tomaba por una de entrada.

## `show tech-support` de NX-OS y mensajes pegados (1.8.0)

- **C04-1. Títulos de sección.** NX-OS escribe el comando entre acentos graves, solo en su línea: `` `show version` ``. No hay muestra real. Por eso el formato se da por conocido si al menos dos de sus secciones tienen lector; con menos, `run.log` avisa (código 2) y las verificaciones sin evaluar dicen `captured but not read: show tech-support`. Lo que sí se leyó cuenta igual.
- **C04-2. Un mensaje de consola con una línea de la configuración pegada detrás.** El programa quita el mensaje entero. Si lo que lleva detrás pudo proteger o apagar un túnel, su `protected` queda `unknown`. No se conoce un equipo que escriba así.

## Estado de un puerto entre capturas (1.8.0)

- **P13-1. `errDisabl` en NX-OS.** Se toma por `err-disabled`: `show interface status` recorta la columna. No hay muestra real.
- **P13-2. Dos capturas que no coinciden.** `down` y `notconnect` no contradicen a `err-disabled`; un puerto arriba o apagado, sí. Entonces vale la captura más reciente, con su estado administrativo y operativo. Ante cualquier duda sobre cuál es, queda `err-disabled` y `run.log` lo avisa (código 2).
- **P13-3. Qué fechas ordenan capturas.** `Last configuration change` y, en NX-OS, `!Time:`. La fecha de Dell OS9 y `NVRAM config last updated` no se usan: el puerto sale `err-disabled`, con aviso.
- **P13-4. Estados recortados de NX-OS.** El equipo corta la palabra en la novena letra (`notconnec`, `xcvrAbsen`, `linkFlapE`). `modelo.oper_class` reconoce una palabra de su tabla entera o cortada desde la séptima; con otra, ST-03 queda `partly evaluated: interface state not recognized`.
- **C08-1. Marcas de VLAN de Dell.** Solo se vio `*` en una muestra; `@`, `M`, `R`, `P`, `C`, `I`, `G`, `O` y `Vx` salen de la leyenda.
- **C08-2. pfsync sin `syncpeer`** usa multicast, el valor de fábrica: HA-02 solo mira la portadora de su interfaz.
- **C08-3. `Virtual-Template`, `Virtual-Access` y `NVI`** están abajo sin que sea una falla: no dan ST-03.
- **C08-4. Failover del ASA.** Un enlace `Failed` da ST-02. Cualquier otro estado que no sea `up`, y una interfaz vigilada que no esté `Normal`, `Failed` ni `No Link`, deja ST-02 en parte. `Failover Off` da ST-02 si la salida trae el enlace de failover configurado: es un par en el que nadie toma el relevo. Sin enlace es un equipo solo.

## Plano de administración (1.8.0)

De la documentación de los fabricantes, sin una captura real que lo confirme:

- **MG-A1. ACL de una `access-class` que no existe o está vacía.** En IOS e IOS-XE se supone que no restringe a nadie (MG-02, `high`), y solo se dice con la configuración completa. En NX-OS y Dell no consta qué hace el equipo: MG-02 queda en parte, con ese motivo y sin hallazgo.
- **MG-A2. `transport input` ausente en IOS-XE.** Se avisa igual que en IOS clásico, como «inferido» y `medium`. Amplía Z-12.
- **MG-A3. Telnet en Dell.** En OS10 el servidor está apagado si no sale `ip telnet server enable`. En OS9 no se sabe cuál es el valor por defecto: sin la orden ni su `no`, MG-01 queda en parte.
- **MG-A4. Hora de un ASA sobre FXOS y de un contexto.** MG-05 no se evalúa aunque la configuración esté completa, salvo que haya un servidor NTP a la vista. Reemplaza la última oración de X-07. El contexto se reconoce por `<context>` en la línea `ASA Version`.
- **MG-A5. Hora de un FTD.** La configuración nunca prueba que falte el NTP: se fija en la plataforma. Solo cuenta la salida de `show ntp`; un `show ntp associations` vacío no.
- **MG-A6. HTTP en NX-OS.** `feature http-server` y `nxapi http port N` (con `feature nxapi`) sirven sin cifrar. Que falte el puerto de NX-API no dice nada, porque el valor por defecto depende de la versión.
- **MG-A7. Valores enmascarados del ASA.** `password ***** encrypted` es el hash MD5 de siempre, y `pbkdf2`, uno fuerte.
- **MG-A8. Qué archivo es la configuración (MG-10).** Lo dice el nombre: `conf`, `cfg`, `running`, `startup` o `backup`. Con otro nombre no se afirma nada.

## Reglas del cortafuegos y ASA (1.8.0)

- **C03-1. Rutas `tunneled` de ASA.** Si la configuración no escribe la distancia, se anota 255, la que muestra `show route`. Las formas `route Null0 …` y `route IF … Null0` se leen igual.
- **C03-2. Registro remoto de ASA.** Sin `logging enable`, los `logging host` no envían nada. En un ASA tampoco sin `logging trap`, salvo que haya `logging class X trap NIVEL`; en un FTD no se exige, porque los eventos de sus reglas salen por otro camino.
- **C03-3. Reglas de pfSense en varias líneas.** Para FW-02, las líneas seguidas de `pfctl -vvsr` con la misma etiqueta `USER_RULE: …` son una sola regla. Dos reglas distintas, seguidas y con la misma descripción, se juntan: solo sale el hallazgo si ninguna tiene paquetes.
- **C03-4. Prefiltro de FTD.** Una regla `trust` de la ACL no pasa por el IPS, esté o no en `show access-control-config`.

## Reglas de FTD (1.8.0)

De la documentación del fabricante o de memoria, sin una captura real que lo confirme:

- **C02-1. Qué acción escribe la ACL.** `Block` sin condiciones sale como `deny` en `CSM_FW_ACL_`; con una aplicación, una URL o un usuario, y `Block with reset`, sale como `permit`, porque lo aplica Snort. Solo decide entre dos reglas que se llaman igual.
- **C02-2. Prefiltro.** `Analyze` sale como `permit` y deja el tráfico a las reglas de acceso; `Fastpath` sale como `trust` y `Block` como `deny`, y ahí termina. Por eso una regla `permit` del prefiltro, también la 9998 del sistema, no tapa a una de acceso (FW-03). Tampoco es un permiso abierto (FW-01, FW-13…).
- **C02-3. Orden.** `show access-control-config` lista las reglas en el orden de la ACL y no trae las de prefiltro.
- **C02-4. Condiciones de identidad.** Limitan a una regla `Users`, `VLAN Tags`, `ISE Metadata`, `Security Group Tags`, `Device Type`, los túneles y todo campo `Source …` o `Destination …` que no sea zona, red ni puerto. `ISE Metadata` vacío, `N/A` o `Disabled` no limita. Otro campo con un nombre que no se conoce no cambia la regla.

## Qué equipo es (1.8.0)

De memoria o de la documentación del fabricante, sin una captura real que lo confirme:

- **C14-1. Señales de la sintaxis.** Que cada línea de `firmas._SENALES` solo la escriba su familia. Dell OS9 y OS10 y el WLC 9800 son los que menos muestras tienen.
- **C14-2. Marcas que imitan a Cisco.** Las líneas de AlliedWare Plus, Ruijie, ADTRAN, Edge-Core, Lenovo, OcNOS y BDCOM son de memoria. Una marca que no esté en la tabla, sin una línea propia de Cisco, queda sin plataforma, con aviso.
- **C14-3. HSRP.** Se supone que `standby N ip|priority|authentication…` dentro de una interfaz solo lo escriben IOS e IOS-XE (NX-OS usa `hsrp`). Si otra marca también lo escribe, haría falta su línea propia en la tabla.
- **C14-4. Nombres de fábrica.** La lista (`firmas.DE_FABRICA`) es de memoria. Un nombre que falte se trata como puesto por el usuario: sin aviso si una captura no trae serie.
- **C14-5. Series de un Nexus.** En uno de ranuras, `Processor Board ID` es la de la supervisora; en uno fijo, la de alguna fila de `show inventory`. Por eso dos supervisoras distintas no separan dos equipos.
- **C14-6. Series de un ASA.** La de `show version` y la del chasis en `show inventory` pueden ser distintas: si cada captura trae una clase, es un equipo, con aviso.
- **C14-7. Par de failover.** Las dos unidades comparten configuración, direcciones y sufijo del prompt; solo cambia `failover lan unit`. Con prueba de una sola unidad se leen como un par, con aviso.
- **C14-8. Dell.** El número de serie y la etiqueta de servicio (7 caracteres) no se comparan entre sí.
- **C14-9. Eventos del FMC en Word.** Una celda combinada a lo alto llega vacía en las filas de abajo. Un evento siempre trae origen, destino, acción y equipo: si falta uno, la fila no se lee y se avisa.

## Muestras reales que hay que pedir (1.8.0)

Cada fila es un formato que se leyó con la documentación del fabricante o con una muestra hecha a mano. Al llegar la muestra, se
corre, se compara a mano y se quita la fila.

| Comando | Equipo | Qué se supuso mientras tanto |
|---|---|---|
| `show ntp` | FTD | Dice qué servidor está seleccionado y cuáles solo se alcanzan. Es la única prueba de la hora de un FTD (MG-A5) |
| `show ntp` | ISE 3 | La tabla de `chronyc`: `^*` es el servidor seleccionado; sin ninguno, MG-11 lo reporta |
| `show interface`, `show tech-support` | Nexus | En el primero, los estados y su motivo entre paréntesis, con el recorte de `show interface status` (P13-1). El segundo se separa por sus títulos entre acentos graves, y vale si al menos dos secciones tienen lector |
| `show running-config` con un usuario SNMPv3 | Nexus | Las llaves se tapan por la palabra que las anuncia (`auth`, `priv`); el usuario no cuenta como SNMP v1/v2c |
| Respaldo con filtro | RANCID (IOS) | El filtro quita líneas sin marca o las cambia por `<removed>`: lo tapado cuenta como configurado y nada se da por ausente |
| `show line vty 0` | IOS-XE 17 | No se lee: sin `transport input`, MG-01 sale «inferido» y `medium` (Z-12, MG-A2). Diría el valor real |
| `show ip bgp summary` | VyOS | Columnas de FRR, con `PfxSnt` y `Desc` al final: se leen por el encabezado, no por su posición |
| `ifconfig` del par, con pfsync | pfSense | `syncdev` nombra la interfaz del par; si no trae `syncpeer`, no se afirma con quién sincroniza |
| `/snmp print`, `/ip route print detail` | MikroTik 6 y 7 | El formato documentado. Con `enabled: no` no sale MG-04; una ruta con la bandera `X` no cuenta |

También faltan: el título ancho y el final de `show access-control-config` (FTD), la regla Monitor en el CSV del FMC, la última
línea de `show running-config` en ISE, el orden de los nodos de EdgeOS y la salida de Dell OS9.

**Límites de detalle interno** (los que engañan a quien lee el reporte están en `docs/GUIA_CAMPO.md`, «Limits»):

- **Clave dentro del nombre de un equipo.** El nombre se guarda en minúsculas: si la clave lleva mayúsculas, no coincide con el valor
  conocido y sale a la vista, en minúsculas, en el paquete, con «Secret check: OK». La guía §5 dice qué hacer.
- Una IPv6 no se evalúa contra los mapas, que son IPv4, ni como par de un `crypto map`.
- Las interfaces `gif` y `gre` de pfSense no se leen como túneles.
- Las ACL de IOS se guardan, pero no se evalúan como reglas de un cortafuegos (FW-01 a FW-06).
- **CSV del FMC.** Una comilla abierta en la última columna del encabezado y otra que la cierra más abajo, en la misma columna,
  borran las filas intermedias sin aviso (20 eventos, 12 filas). Igual en la 1.6.1.
- **ASA con `| exclude WAN`.** Si la línea quitada es el `access-group` y ninguna otra lo deja ver (WAN por DHCP o PPPoE, y una ACL sin
  «WAN» en el nombre), la ACL parece sin aplicar: FW-11 la reporta y FW-01 no se evalúa.
- **EdgeOS con `| match zone`.** Sumada a una configuración entera sin zonas, aporta el firewall local y MG-02 no sale, sin aviso.
- **`nameif` de ASA que empieza con una IP** (`10.10.10.0_OT`) o se llama `reject`, `rejected`, `prohibit` o `unreachable`: en
  `show route`, la ruta queda sin interfaz y sin aviso. La de la configuración sí la lleva.
- **`no snmp-server`.** Las comunidades de esa configuración no salen: `mgmt_plane.csv` dice `snmp,(not configured)`.
- **Dos capturas sin configuración** del mismo equipo con otra IP en la misma interfaz: sale una sola, la del primer archivo, sin aviso.
- Un nombre que RouterOS 6 corta en una tabla no se une con el entero.
- `--diff` contra un paquete de la 1.6.0: un equipo que ahora sale como `nombre (2)`, o un ISE, aparece quitado y agregado.
- Un Ctrl+C justo entre el paquete y el cifrado, antes de que empiece a cifrar, deja `export.zip` sin cifrar, con código 1: no se
  lleva nada. Durante el cifrado, el paquete se borra.

## Fuera de alcance o pendiente

- **Tablas de eventos del FMC pegadas en Word.** Se detectan por encabezado y se agregan como el CSV. No hay muestra real.
- **Reportes de reglas de acceso y NAT del FMC pegados en Word** (no CLI). No tienen parser y quedan sin procesar; conviene revisar un ejemplo real.
- **Python 3.8 y 3.12.** La suite no se pudo correr en estas versiones en este equipo (ver criterio 5).
- **Mapas de dominios.** Sin `zones_map.csv` ni `networks_map.csv`, la mayoría de las interfaces queda `UNKNOWN`. Las verificaciones que dependen de dominios lo dicen: `partly evaluated: N rules without a domain: …`.
