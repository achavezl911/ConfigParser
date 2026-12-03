# CHANGELOG de ConfigParser

Historial del producto unificado. El de cada motor está en `docs/netcap/CHANGELOG.md` y `docs/acp/CAMBIOS.md`.

## 1.0.0 (2026-12-03)

Primera versión del producto unificado (diseño: `docs/ARQUITECTURA.md`).

**Para el cliente**
- Un solo punto de entrada sin banderas: `python procesar.py` (o doble clic). Entradas en `entrada/`, resultado en
  `salida/<AAAAMMDD_HHMMSS>/` (una carpeta nueva por corrida).
- Paquete único: los PDF "Access Control Policy Report" del FMC se convierten en la misma corrida y su Excel va en
  `export/acp/`, cubierto por la seudonimización, el autochequeo de secretos, el manifiesto y `export.zip`. Un
  "NAT Policy Report" queda como `skipped_unsupported`; un ACP con validación ERROR termina con código 2.
- Seudonimización de IPv4 activa por defecto, con el mismo seudónimo para la misma IP en todo el paquete (capturas y
  ACP, incluidos rangos y CIDR) y entre corridas gracias a `salida/llave_seudonimos.txt`, que nunca va en el paquete.
- Ajustes opcionales en `config/` (`opciones.ini`, mapas de zonas y redes, ciclo de vida, logo), detectados por
  nombre exacto; un `opciones.ini` inválido detiene la corrida con un mensaje claro.
- Pausa "Presione Enter para cerrar..." solo con consola interactiva.

**Motores**
- Netcap 1.2.5 → 1.3.0: punto de extensión por extensión de archivo (`Options.external_handlers`), salidas
  externas en `export/<kind>/` antes del autochequeo, manifiesto con datos del producto (`manifest_extra`),
  `options_from_args()` y `run_guarded()`: una interrupción (Ctrl+C) también ejecuta la limpieza de emergencia. Sin
  manejadores, el comportamiento y las tablas de las muestras son los de la 1.2.5.
- ACP (`fmc_acp_pdf_a_excel.py` 1.1.0 → `motor/fmc_acp.py` 1.2.0): `transformar` en `XlsxBook`, `to_bytes()` y
  `build_workbook_bytes()`. Sin `transformar`, el libro es idéntico al de la 1.1.0.

**Repositorio y entrega**
- Estructura `motor/`, `tests/`, `docs/`, `config/`, `tools/`; documentación heredada sin datos de clientes ni de
  reportes reales. Las huellas SHA-256 publicadas de las versiones anteriores dejan de ser vigentes: cada entrega
  trae su `SHA256SUMS.txt`.
- Fixture ACP sintético generado con htmldoc (`tests/acp/fixture/`), con validación CORRECTO.
- `tools/armar_entrega.py`: `dist/ConfigParser_v1.0.0.zip` reproducible y `SHA256SUMS.txt`.

**Correcciones de la auditoría (antes de la entrega)**
- Seguridad: con la seudonimización (activa por defecto), un secreto que contenía una IPv4 quedaba visible en parte
  en los Excel (el de Netcap y el de la ACP), porque se seudonimizaba antes de redactar. Ahora se redacta primero en
  todas las salidas y el autochequeo busca además la forma seudonimizada de cada secreto (si aparece: código 3, sin
  paquete). Defecto heredado de Netcap 1.2.x con `--pseudonymize`; ver `docs/netcap/CHANGELOG.md`.
- Un PDF que no es un "Access Control Policy Report" (otro reporte del FMC o cualquier otro PDF) queda
  `skipped_unsupported` (código 2) con un mensaje fijo que no cita nada del PDF, y nada de su contenido entra al
  paquete. Antes, un PDF ajeno se procesaba como ACP con código 0.
- La hoja Resumen y `docProps/app.xml` del Excel de la ACP dicen `ConfigParser 1.0.0 (motor ACP 1.2.0)` en lugar
  del nombre del script anterior.

**Limitaciones conocidas** (detalle en `README.md`): truncado ACP medido antes de seudonimizar y redactar (la celda
muestra la marca de truncado); PDF sin tope de descompresión (zip bomb); Ctrl+C después de escrito el paquete sale
con 1; `clock_offset_s` de `devices.csv` depende de la hora de corrida.
