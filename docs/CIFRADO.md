# Salida cifrada: llaves, ensayo y descifrado

Desde la 1.6.0 (D45), si existe `config/age_destinatarios.txt`, el producto cifra `export.zip` en formato
[age](https://age-encryption.org/v1) (destinatarios X25519) sin programa externo y deja `export.zip.age` con sus
huellas. Este documento es el procedimiento completo: quién genera las llaves, cómo se prepara el archivo, el
ensayo antes de la visita y cómo se descifra al volver.

## 1. Dos destinatarios

Cada salida se cifra para **dos destinatarios**:

- uno del **cliente**, y
- uno del **consultor responsable** del proyecto.

Cualquiera de los dos puede abrir la salida con su propia llave privada; si uno pierde la suya, el otro todavía
puede. Con un solo destinatario el producto avisa: si se pierde esa llave privada, nadie podrá abrir la salida.

## 2. Generar las llaves (cada dueño, en su propio equipo)

Cada dueño genera **su propio par** de llaves en **su** equipo, con cualquiera de estas dos herramientas:

```
python tools/llaves.py generar mi_identidad.txt
age-keygen -pq=false -o mi_identidad.txt
```

- `mi_identidad.txt` es la **llave privada** (`AGE-SECRET-KEY-1…`). `tools/llaves.py` la crea con permisos 600 donde
  el sistema lo permite y nunca sobrescribe un archivo existente.
- En pantalla sale solo la **llave pública** (`age1…`, 62 caracteres). Para volver a verla:
  `python tools/llaves.py publica mi_identidad.txt` (o `age-keygen -y mi_identidad.txt`).
- Con `age-keygen` hace falta `-pq=false`: esta versión cifra solo para llaves X25519; una llave post-cuántica
  (`age1pq1…`) da código 1 en la verificación previa.

Reglas de custodia:

1. Cada dueño entrega **solo su llave pública**.
2. Cada llave privada la guarda **su dueño** (con su respaldo). **Nunca viaja** con el kit, no se envía por correo
   ni chat y **nunca se copia al equipo donde se procesa**. Si aparece una `AGE-SECRET-KEY-1…` en
   `config/age_destinatarios.txt`, el producto se detiene con código 1: bórrela de ese archivo y de ese equipo.
3. No use las llaves de prueba de la documentación: el producto las rechaza.

`tools/` no va en la entrega ni en el kit de campo: las herramientas de llaves y descifrado se usan en la oficina, en
el equipo de cada dueño.

## 3. Preparar `config/age_destinatarios.txt`

Un archivo de texto UTF-8 con las **dos llaves públicas**, una por línea; las líneas vacías y las que empiezan con
`#` se ignoran:

```
# cliente
age1…
# consultor responsable
age1…
```

El nombre debe ser exacto. El archivo real no se sube al repositorio ni va en la entrega; el ejemplo
`config/age_destinatarios.ejemplo.txt` solo trae comentarios.

## 4. Ensayo de llaves (antes de la visita)

Con el kit ya preparado y el archivo de destinatarios en `config/`:

1. Correr `comprobar` (`comprobar.cmd` en Windows, `comprobar.sh` o `python comprobar.py` en los demás). Debe
   terminar con «LISTO» y dejar el paquete sintético cifrado en
   `salida/comprobacion_<fecha_hora>/resultado/export.zip.age`, junto a `export.zip.age.sha256` y
   `export.zip.sha256`.
2. Llevar esos tres archivos al equipo de **cada** dueño (no al revés: la llave privada no se mueve).
3. **Cada dueño** lo descifra con su llave privada (sección 6) y comprueba que la huella coincide.

Si alguno de los dos no puede abrirlo, corrija su llave pública en `config/age_destinatarios.txt` y repita el
ensayo. No se sale a sitio sin que los dos hayan abierto el archivo de prueba.

## 5. En sitio

Se procesa como siempre. Con el archivo de destinatarios, la consola termina con «Cifrado: export.zip.age (2
destinatarios)» y su SHA-256. Se llevan **solo** `export.zip.age`, `export.zip.age.sha256` y `export.zip.sha256`;
`export/` y `export.zip` quedan en claro en el equipo del cliente para que el cliente los revise. Si el cifrado
falla (código 4), `export.zip` queda en claro: no se lleva sin el acuerdo del cliente.

## 6. Al volver: comprobar y descifrar

En el equipo del dueño de la llave, con los tres archivos en una misma carpeta:

1. Comprobar la huella del archivo cifrado contra `export.zip.age.sha256` (`sha256sum -c export.zip.age.sha256` o
   `Get-FileHash export.zip.age` en PowerShell).
2. Descifrar:

   ```
   python tools/descifrar.py mi_identidad.txt export.zip.age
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
   | 2 | «la identidad no abre este archivo» | usar la llave privada de uno de los dos destinatarios |
   | 3 | «archivo dañado o alterado» | volver a copiar el archivo cifrado desde el original |
   | 4 | «la huella no coincide con export.zip.sha256» | volver a copiar el cifrado y su `.sha256` |

   Con age instalado también sirve: `age -d -i mi_identidad.txt -o export.zip export.zip.age`, y después comparar
   a mano el SHA-256 de `export.zip` con `export.zip.sha256`.

## 7. Qué no cubre

Sin frase de paso, sin llaves SSH, sin complementos de age y sin llaves post-cuánticas. El formato es age v1
estándar: lo que cifra el producto lo abre `age -d`, y `tools/descifrar.py` abre lo que cifra `age` para llaves
X25519.
