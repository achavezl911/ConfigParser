# ConfigParser

Producto que el cliente ejecuta en **su** equipo, con una sola instrucción y sin banderas, para convertir las salidas
de comandos de sus equipos de red y seguridad y el PDF de la Access Control Policy del FMC en un solo paquete
revisable (`export.zip`), sin secretos y con las IPv4 seudonimizadas.

```
python procesar.py
```

La guía del cliente es [`LEEME.txt`](LEEME.txt). El diseño (contrato) está en [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).

## Motores

| Motor | Archivo | Versión | Qué hace |
|---|---|---|---|
| Netcap | `motor/netcap_parser.py` | 1.3.0 | Capturas de texto, Word, RTF, CSV de eventos del FMC y RANCID → redacción de secretos, tablas, hallazgos, Excel, HTML, `export.zip`, autochequeo de secretos |
| ACP | `motor/fmc_acp.py` | 1.2.0 | PDF "Access Control Policy Report" del FMC → Excel de reglas, objetos, Variable Sets y configuración, con validación |

`motor/orquestador.py` arma la corrida sin banderas y `motor/manejador_acp.py` conecta los PDF con el punto de
extensión de Netcap: el Excel de cada ACP va en `export/acp/`, cubierto por la seudonimización, el autochequeo de
secretos, el manifiesto y `export.zip`.

## Estructura

```
procesar.py            punto de entrada (valida Python >= 3.8 y llama al orquestador)
motor/                 orquestador, manejador ACP y los dos motores
entrada/               el cliente deja aquí sus archivos (vacía en el repositorio)
config/                ajustes opcionales (ver config/LEEME.txt); solo se versionan opciones.ini y los ejemplos
salida/                una carpeta <AAAAMMDD_HHMMSS> por corrida y la llave de seudónimos (ignorada por git)
docs/                  arquitectura y documentación heredada de cada motor (docs/netcap, docs/acp)
tests/                 pruebas (netcap/, acp/, test_orquestador.py)
tools/armar_entrega.py arma dist/ConfigParser_v<versión>.zip y SHA256SUMS.txt
```

## Requisitos

- Producto: Python 3.8 o posterior, **solo biblioteca estándar**. Sin red, sin procesos externos, sin imports
  dinámicos (ver garantías en `docs/ARQUITECTURA.md` §3).
- Pruebas: solo biblioteca estándar. `tests/acp/verificacion/` (verificadores independientes del motor ACP) usa
  pdfplumber y openpyxl; no forma parte de la suite.
- Regenerar el fixture ACP sintético: `htmldoc` (`python tests/acp/fixture/generar_fixture.py`).

## Pruebas

Desde la raíz del repositorio:

```
python -m unittest discover -s tests -t .
python motor/netcap_parser.py --selftest --samples tests/netcap/samples
```

- `tests/netcap/`: pruebas y autochequeo de Netcap (muestras y fixtures sintéticos de laboratorio).
- `tests/acp/`: motor ACP 1.2.0 y manejador, sobre PDF sintéticos generados con htmldoc (`tests/acp/fixture/`).
- `tests/test_orquestador.py`: flujo completo (entrada, config, salida, llave persistente, códigos de salida,
  Ctrl+C, paquete único y autochequeo sobre `export/acp/`).

## Códigos de salida

| Código | Significado |
|---|---|
| 0 | Todo procesado |
| 2 | Terminó con advertencias (archivos omitidos, comandos sin parser, ACP con validación ERROR, etc.) |
| 1 | Error: Python viejo, `entrada/` vacía, configuración inválida, error interno o interrupción |
| 3 | El autochequeo encontró un secreto: no hay paquete |

## Entrega

```
python tools/armar_entrega.py
```

Genera `dist/ConfigParser_v<versión>.zip` (solo `procesar.py`, `motor/*.py`, `entrada/`, `config/` con LEEME,
`opciones.ini` y ejemplos, `LEEME.txt` y `SHA256SUMS.txt`) y `dist/SHA256SUMS.txt`. El zip es reproducible: dos
ejecuciones sobre el mismo árbol dan el mismo archivo.

## Limitaciones conocidas

- **Truncado en el Excel de la ACP:** el aviso de celdas que superan el límite de Excel (32,767 caracteres) se mide
  antes de seudonimizar y redactar; si eso alarga una celda que estaba justo en el límite, se trunca sin figurar en
  la hoja Validación (la celda sí muestra la marca `[... TEXTO TRUNCADO ...]`).
- **PDF sin tope de descompresión:** el lector PDF no limita lo que descomprime (`zlib`); un PDF malicioso (zip
  bomb) podría agotar la memoria. `--max-file-mb` (500 MB) solo limita el tamaño del archivo.
- **Ctrl+C después de escrito el paquete:** si la interrupción llega tras verificar y escribir `export.zip` (al
  copiar la llave o imprimir el resumen), la corrida sale con código 1 aunque el paquete está completo y verificado.
- **Determinismo:** `clock_offset_s` de `tables/devices.csv` depende de la hora de corrida, así que dos corridas
  sobre la misma entrada difieren ahí además de en las fechas.

## Repositorio público

Este repositorio es público: no contiene datos de clientes, nombres de clientes, PDF reales ni capturas reales. Las
muestras de Netcap y el fixture ACP son sintéticos (nombres `lab-*`, `example.com`, IPs de documentación o privadas).
`.gitignore` impide subir `entrada/`, `salida/`, `dist/` y la configuración real de `config/`.

Historial: [`CHANGELOG.md`](CHANGELOG.md).
