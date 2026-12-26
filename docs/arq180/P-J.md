# P-J (COR-J): texto para `docs/ARQUITECTURA.md`

## §16.2, fila de la tabla de módulos

| Módulo | Contenido |
|---|---|
| `verificaciones.tuneles` | Tabla `tunnels` (`filas`) y clase `Tuneles`, base de `CheckEngine`: túneles sin cifrar entre dominios (RT-04). `COLUMNAS`, `ETIQUETAS`, `DESCRIPCION` y `CATALOGO` son lo que registran `esquema`, `salidas` y `constantes` |

## §21.x, túneles (1.8.0, R-07)

- **De dónde sale.** De las líneas ya redactadas de la configuración: `interface Tunnel` (IOS, IOS-XE, NX-OS y ASA), `interfaces
  tunnel` (EdgeOS y VyOS, en líneas `set` o en llaves) y `/interface gre|eoip|ipip` (RouterOS). Una fila por túnel, también sin
  mapas y con el túnel apagado. De cada túnel solo se copian los campos de la tabla: `tunnel key`, `ipsec-secret` y las llaves
  previas no entran, y de `ipsec-secret` solo se dice que está.
- **`protected`.** `yes`: `tunnel protection ipsec`; en EdgeOS y VyOS, un par IPsec activo, visto entero, con un selector que
  lleva el túnel (su protocolo, su origen y su destino); en RouterOS, `ipsec-secret`. `no`: solo en IOS, IOS-XE y EdgeOS, con un
  modo que va en claro y una configuración entera, sin filtro, en uso y con su cierre a la vista (`closed`). En EdgeOS se exige
  además haber visto un nodo posterior a `vpn ipsec`: `closed` solo prueba hasta `system syslog`. Lo demás es `unknown`, y
  `protection` dice siempre por qué. NX-OS no trae marca de final: ahí nunca sale `no`.
- **Líneas ajenas.** Una interfaz solo se cierra con `!`, otra `interface` o el final (en NX-OS, también con otra orden). Cualquier
  otra línea sin sangría (un mensaje de consola, un texto pegado, una configuración sin sangría) la interrumpe: lo que se lea
  después cuenta, pero lo que falte ya no se afirma en ningún túnel del equipo, porque pudo perderse un `crypto map`. En EdgeOS, lo
  mismo con una línea que no es `set`, o con llaves o sangría que no cuadran. Si pudo perderse el encabezado de un túnel, RT-04 lo dice.
- **Por dónde sale (D92).** Si algo en el equipo cifra o podría cifrar (otro túnel que no sea `no`, `Virtual-Template`,
  `Virtual-Access`, `vti`, `wg`, `vtun`, MACsec, un servicio de acceso remoto), `no` exige saber por dónde sale el túnel y que
  vaya en claro. Eso solo lo dice `show ip route` de su VRF, entero y sin filtro, siguiendo el siguiente salto por todas sus
  rutas; las rutas de la configuración no bastan. Un destino IPv6, `ip local policy` o `tunnel route-via` dejan `unknown`.
- **Qué más deja `unknown` a un túnel sin protección a la vista.** Un `crypto map` aplicado en cualquier interfaz, una línea que un
  filtro quitó, una sesión VPN con su mismo destino, un perfil IPsec enlazado al túnel, o un par IPsec que pudo ser el suyo: cortado,
  apagado, dinámico, por nombre, con varias `remote-address`, o con la misma IP y selectores que no lo cubren.
- **Varias capturas.** Cuentan la configuración vigente, sus copias y las que solo perdieron por el orden de los archivos. Un
  campo en el que se contradicen queda `unknown`; protegido en una y sin proteger en otra, también.
- **Dominios.** `overlay_domains`: el de la interfaz del túnel y los de las redes de las rutas que salen por él, sin la ruta por
  defecto. `underlay_domains`: el de la interfaz de origen y el de la IP de destino. `UNKNOWN` solo si ninguno resuelve.
- **RT-04.** Solo con `protected=no` y el túnel encendido. OT en un lado y otro dominio conocido en el otro: `high`; OT en uno y
  el otro sin dominio: `medium` con nota. OT en los dos, o en ninguno: nada. Sin `zones_map.csv` no se evalúa, como RT-03.
- **RT-04, lo que no se pudo evaluar.** Cada túnel que daría el hallazgo si se supiera lo que falta se cuenta y se nombra, con hasta
  ocho nombres: `partly evaluated: 1 tunnel whose protection could not be determined: Tunnel5`, `… without a domain: …` y
  `… without a destination: …`. Sin una configuración que pruebe lo que falta, el motivo va delante y la verificación queda no
  evaluada; los exports de RouterOS y NX-OS siempre están en ese caso, porque no traen marca de final.
- **RT-04 necesita la configuración entera y sin filtro.** Con `| exclude`, `| section`, `| include` o una captura cortada no da
  hallazgo ni se da por evaluada. En la práctica lo da en IOS e IOS-XE, y en los EdgeOS y VyOS que tienen algún nodo después de `vpn`.
