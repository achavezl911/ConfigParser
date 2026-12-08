# Salida cifrada: llaves, ensayo y descifrado

Desde la 1.6.0 (D45), si existe `config/age_destinatarios.txt`, el producto cifra `export.zip` en formato
[age](https://age-encryption.org/v1) (destinatarios X25519) sin programa externo y deja `export.zip.age` con sus
huellas. Este documento es el procedimiento completo: quién genera las llaves, cómo se prepara el archivo, el
ensayo antes de la visita y cómo se descifra al volver.

## 1. Una o dos llaves

Cada salida se cifra para **una o dos llaves públicas**:

- la del **consultor responsable** del proyecto, **siempre**, y
- la del **cliente**, si la acepta. Se le informa del esquema y se le ofrece generar su propio par; lo que decida
  (entregó su llave pública o declinó) queda por escrito en `CONSTANCIA_CIFRADO.txt` (en la entrega), firmada por
  el cliente y el consultor.

Con dos llaves, cualquiera de los dos puede abrir la salida con su propia llave privada; si uno pierde la suya, el
otro todavía puede. Con una sola, la consola de `procesar` (y de `comprobar`), después de «Cifrado: export.zip.age (1
destinatario)», su SHA-256 y «Lleve solo…», avisa «Aviso [PRE-11]: un solo destinatario: si se pierde su llave privada
nadie podrá abrir la salida.»: es lo esperado si el cliente declinó; la llave privada del consultor necesita respaldo.

## 2. Generar las llaves (cada dueño, en su propio equipo)

Cada dueño genera **su propio par** de llaves en **su** equipo. La llave privada: créela fuera de la carpeta de
ConfigParser y de cualquier carpeta sincronizada; al terminar el proyecto, guárdela en el gestor de secretos. Desde
la carpeta del repositorio, creando antes la carpeta de la llave:

```
Windows (Símbolo del sistema):
mkdir "%USERPROFILE%\llaves_configparser"
python tools\llaves.py generar "%USERPROFILE%\llaves_configparser\<nombre>_configparser.txt"

Linux o macOS:
mkdir -p ~/llaves_configparser
python3 tools/llaves.py generar ~/llaves_configparser/<nombre>_configparser.txt
```

Con age, la misma ruta: `age-keygen -pq=false -o <ruta>`.

- `<nombre>_configparser.txt` es la **llave privada** (`AGE-SECRET-KEY-1…`). `tools/llaves.py` la crea con permisos
  600 donde el sistema lo permite y nunca sobrescribe un archivo existente.
- Si la ruta queda dentro de la carpeta de ConfigParser (también relativa, como `mi_identidad.txt` o
  `config\mi_identidad.txt`), `tools/llaves.py generar` se niega con código 1 y no crea nada.
- En pantalla sale solo la **llave pública** (`age1…`, 62 caracteres). Para volver a verla:
  `python tools/llaves.py publica <ruta>` (o `age-keygen -y <ruta>`).
- Con `age-keygen` hace falta `-pq=false`: esta versión cifra solo para llaves X25519; una llave post-cuántica
  (`age1pq1…`) da código 1 en la verificación previa.

Reglas de custodia:

1. Cada dueño entrega **solo su llave pública**.
2. Cada llave privada la guarda **su dueño** (con su respaldo). **Nunca viaja** con el kit, no se envía por correo
   ni chat y **nunca se copia al equipo donde se procesa**. Si aparece una `AGE-SECRET-KEY-1…` en
   `config/age_destinatarios.txt`, el producto se detiene con código 1: bórrela de ese archivo y de ese equipo.
3. No use las llaves de prueba de la documentación: el producto las rechaza.

`tools/` no va en la entrega ni en el kit de campo: las herramientas de llaves y descifrado se usan en el equipo de cada
dueño, nunca en el equipo donde se procesa.

## 3. Preparar `config/age_destinatarios.txt`

Un archivo de texto UTF-8 con **una o dos llaves públicas**, una por línea; las líneas vacías y las que empiezan con
`#` se ignoran. Cada comentario va en su propia línea: un comentario al final de la línea de una llave
(`age1… # consultor`) hace que se rechace.

```
# consultor responsable (siempre)
age1…
# cliente (solo si entregó su llave pública; si declinó, borre estas dos líneas)
age1…
```

El nombre debe ser exacto: sin él, cualquier otro archivo de `config/` cuyo nombre contenga `destinatarios` (sin
distinguir mayúsculas; p. ej. `age-destinatarios.txt`, `destinatarios.txt` o `.txt.txt`), salvo el ejemplo, da
código 1 antes de procesar. El archivo real no se sube al repositorio ni va en la entrega; el ejemplo
`config/age_destinatarios.ejemplo.txt` solo trae comentarios.

## 4. Ensayo de llaves (antes de la visita)

Con el kit ya preparado y el archivo de destinatarios en `config/`:

1. Correr `comprobar` (`comprobar.cmd` en Windows, `comprobar.sh` o `python comprobar.py` en los demás). Debe
   terminar con «LISTO» y dejar el paquete sintético cifrado en
   `salida/comprobacion_<fecha_hora>/resultado/export.zip.age`, junto a `export.zip.age.sha256` y
   `export.zip.sha256`.
2. Llevar esos tres archivos al equipo de **cada** dueño (no al revés: la llave privada no se mueve).
3. **Cada dueño** lo descifra con su llave privada (sección 6) y comprueba que la huella coincide.

Si alguna llave no lo abre, corrija esa llave pública en `config/age_destinatarios.txt` y repita el ensayo. No se
sale a sitio sin que cada llave del archivo haya abierto el archivo de prueba. El resultado (abre / no abre, por
llave) se anota en `CONSTANCIA_CIFRADO.txt`.

## 5. En sitio

Se procesa como siempre. Con el archivo de destinatarios, la consola dice «Cifrado: export.zip.age (2
destinatarios)» (o «(1 destinatario)») y «SHA-256 (export.zip.age): …»; con una sola llave, el aviso de un solo
destinatario sale después de «Lleve solo…». Ese SHA-256 se anota en `CONSTANCIA_CIFRADO.txt` con la carpeta
`salida/<fecha_hora>` de la última corrida. Se llevan **solo** `export.zip.age`, `export.zip.age.sha256` y
`export.zip.sha256`; `export/` y `export.zip` quedan en claro en el equipo del cliente para que el cliente los
revise. Si el cifrado falla (código 4), `export.zip` queda en claro: no se lleva sin el acuerdo del cliente.

## 6. Al volver: comprobar y descifrar

En el equipo del dueño de la llave, con los tres archivos en una misma carpeta:

1. Comprobar la huella del archivo cifrado contra `export.zip.age.sha256` (`sha256sum -c export.zip.age.sha256` o
   `Get-FileHash export.zip.age` en PowerShell).
2. Descifrar:

   ```
   python tools/descifrar.py <ruta de la llave privada> export.zip.age
   ```

   Deja `export.zip` junto al cifrado (o en el nombre que se dé como tercer argumento; nunca sobrescribe). Como
   `export.zip.sha256` está al lado, comprueba sola que el SHA-256 de lo descifrado coincide y lo dice:
   «Huella: coincide con export.zip.sha256». Escribe primero `export.zip.tmp` y solo lo renombra si todo abrió y la
   huella coincide.

   Mensajes y códigos de `tools/descifrar.py`:

   | Código | Mensaje | Qué hacer |
   |---|---|---|
   | 0 | «Descifrado: …», «SHA-256: …», «Huella: …» | — |
   | 1 | uso, lectura o escritura (por ejemplo, la salida ya existe) | lo que indica el mensaje |
   | 2 | «la identidad no abre este archivo» | usar la llave privada de uno de los destinatarios |
   | 3 | «archivo dañado o alterado» | volver a copiar el archivo cifrado desde el original |
   | 4 | «la huella no coincide con export.zip.sha256» | volver a copiar el cifrado y su `.sha256` |

   Con age instalado también sirve: `age -d -i <ruta de la llave privada> -o export.zip export.zip.age`, y después
   comparar a mano el SHA-256 de `export.zip` con `export.zip.sha256`.

## 7. Qué no cubre

Sin frase de paso, sin llaves SSH, sin complementos de age y sin llaves post-cuánticas. El formato es age v1
estándar: lo que cifra el producto lo abre `age -d`, y `tools/descifrar.py` abre lo que cifra `age` para llaves
X25519.
