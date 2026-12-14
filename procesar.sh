#!/bin/sh
# ConfigParser: lanzador para Linux (D43). Busca Python 3.8 o posterior y corre
# procesar.py de esta misma carpeta. Orden: CONFIGPARSER_PYTHON, python3, python.
# Devuelve el codigo de procesar.py. Uso: sh procesar.sh
# Con el argumento comprobar corre comprobar.py (D44: lo usa comprobar.sh).
# 1.6.1: sin el guion, PRE-01 (W-03); CONFIGPARSER_PYTHON que no sirve, un aviso (W-17).
aqui=$(dirname "$0")
guion=procesar.py
if [ "${1:-}" = comprobar ]; then
    guion=comprobar.py
fi
if [ ! -f "$aqui/$guion" ]; then
    # W-03: sin el guion (copia cortada, antivirus) el texto de PRE-01 de motor/previa.py y codigo 1
    printf 'ERROR [PRE-01]: The ConfigParser copy is incomplete or damaged (%s). Do not copy anything over the folder or delete it: you would lose your configuration. Run diagnostico.cmd and follow the field guide, section "Reinstall without losing data".\n' "$guion" >&2
    exit 1
fi
prueba='import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'
if [ -n "${CONFIGPARSER_PYTHON:-}" ] && ! "$CONFIGPARSER_PYTHON" -c "$prueba" >/dev/null 2>&1; then
    echo "Warning: CONFIGPARSER_PYTHON does not point to Python 3.8 or later; using the kit's Python."
fi
for py in "${CONFIGPARSER_PYTHON:-}" python3 python; do
    [ -n "$py" ] || continue
    if "$py" -c "$prueba" >/dev/null 2>&1; then
        exec "$py" "$aqui/$guion"
    fi
done
echo 'Python 3.8 or later was not found. Use the full kit (python folder) or set CONFIGPARSER_PYTHON.' >&2
if [ -t 0 ] && [ -t 1 ]; then
    printf 'Press Enter to close...'
    read -r respuesta || :
fi
exit 1
