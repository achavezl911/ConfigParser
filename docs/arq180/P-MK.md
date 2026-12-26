# P-MK (MikroTik RouterOS): texto para `docs/ARQUITECTURA.md`

## §16.2, filas de la tabla de módulos (reemplazan a las que hay)

| Módulo | Contenido |
|---|---|
| `parsers.routeros` | MikroTik RouterOS: todos sus `print` de identidad, interfaces, VLAN, direcciones, rutas, OSPF y SNMP, y `/export`. `cierra_ros` junta lo que dos comandos dicen de lo mismo |
| `parsers.variantes` | Prioridad 2: FTD rutas estáticas, uptime, HiOS; vecinos y BGP de RouterOS |

## §16.4, número de entradas del registro

Una más: `parse_ros_snmp` (`/snmp print`). `parse_ros_interfaces` y `parse_ros_vlans` pasan de `parsers.variantes` a
`parsers.routeros`, así que se registran antes; ningún otro patrón compite con los suyos.

## §21.7, puntos que se agregan: RouterOS

- **Un nombre es toda la columna (D-77).** Los nombres de interfaz llevan espacios: `ENLACE NORTE` y `ENLACE SUR` son dos. En
  tabla vale la celda entera; en `clave=valor`, lo que va entre comillas o, en `terse`, hasta la clave siguiente. En GATEWAY,
  los espacios separan siguientes saltos solo si cada trozo es una IP o `ip%interfaz`.
- **La columna la dice el encabezado.** Cada valor cae sobre su título, alineado por la izquierda o por la derecha
  (`_ros_celdas`): una cifra más ancha que su título (`12 234 567 890` bajo RX-BYTE) no es parte del nombre. Una fila corrida
  vale si trae un valor por título. Si no se sabe de qué columna es algo, no se da a ninguna; la línea queda en
  `block.ros_fuera` y el lector, ya guardado lo demás, termina en `ros_cuadra` con `RowOutsideColumns`: estado `parser_error`,
  código 2 y las verificaciones que usan esa salida, evaluadas en parte. Todo lector que use `_ros_table` o `_ros_rows` llama a
  `ros_cuadra` al final. También lo provocan dos interfaces cuyo nombre sale cortado o tapado igual.
- **Escapes.** En un nombre, `_ros_valor` cambia `\_`, `\"`, `\\` y `\C3` por lo que representan; `/export` escribe `\_` donde
  parte la línea en un espacio. En los comentarios solo `\_`: una clave repetida ahí tiene que seguir como se registró, para que la
  depuración la tape.
- **Lo apagado se cuenta y no se usa (D-80).** Una dirección con `X` o `disabled=yes` queda en `dev.cfg['ros_addresses']` y crea
  la interfaz, sin IP ni estado. Una ruta apagada no entra en `dev.routes`; una inactiva sí, con `selected` falso. Las dos
  cuentan en lo que devuelve el lector: si no, su salida parecería no reconocida.
- **SNMP apagado (D-104).** El equipo sale de fábrica con la comunidad `public` y SNMP apagado. `cierra_snmp` decide con
  `dev.cfg['ros_snmp']`: con `enabled: no`, MG-04 queda evaluada y sin hallazgo; sin `/snmp print`, o con un valor ilegible, el
  hallazgo se queda y la tabla del plano de gestión pide ese comando. Si dos capturas se contradicen, gana `yes`.
- **Filas sin número (D-90).** RouterOS 7 no numera las filas dinámicas en `detail` ni `terse`: `_ros_records` las reconoce por
  sus banderas a la izquierda de la columna de las claves. Lo que empieza más a la derecha continúa el registro.
- **`cierra_ros`.** Cada lector guarda lo suyo en `dev.cfg` (`ros_states`, `ros_comments`, `ros_identity`, `ros_snmp`) y la
  llama al terminar; `finalize_device` la repite, porque los comandos pueden venir en archivos distintos. Da lo mismo en
  cualquier orden: el estado de `/interface print` gana a `/export` y a las direcciones; los `print` de `/system` ganan al
  encabezado de `/export`; la misma VLAN en dos puertos es una fila con los dos nombres y los dos puertos.
  La IP principal y las secundarias salen de `ros_addresses`: primero las de `/ip address print`, en su orden, y después las que
  solo trae `/export`. Los nombres y puertos de una VLAN van ordenados por nombre.
- **Nombres tapados.** La redacción deja `PW NORTE` entero en un comando, `PW *****` en otro y `PW <REDACTED:password>` en
  `/export`. `_cierra_nombres` los une solo en la llamada final (`cierra_ros(dev, final=True)`, desde `finalize_device`), ya
  vistos todos los comandos, y solo si no pueden ser dos: ninguna salida repite ese nombre tapado y, en la que trae todas las
  interfaces (`/interface print` sin filtro o, si falta, `/export`), una sola casa (`_ros_unico`, con `dev.cfg['ros_nombres']`).
  Si no, quedan aparte y `cierra_ros` devuelve el aviso, que la consolidación pasa a `run.warn` (código 2). Una interfaz activa no
  hereda el `disabled` de otra: un nombre tapado que puede ser de varias solo sale apagado si lo están todas y ninguna
  dirección encendida lo lleva. Una dirección igual, entera en `/ip address print` y tapada en `/export`, es del nombre entero.
- **ARP y comunidades con `X`.** No resuelven ni responden: se cuentan como leídas y no se usan. En `/snmp community print detail`
  y `terse` la redacción tapa las banderas con letra como si fueran la comunidad: esa marca antes de `name=` vale por la `X`.
- **`/export`.** `terse` escribe la sección en cada línea; `_ros_seccion` la separa del verbo. Un `comment=` es la descripción de
  una interfaz que ya se conoce por otra línea o comando; no crea la fila por sí solo.
