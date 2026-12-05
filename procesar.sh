#!/bin/sh
# ConfigParser: lanzador para Linux (D43). Busca Python 3.8 o posterior y corre
# procesar.py de esta misma carpeta. Orden: CONFIGPARSER_PYTHON, python3, python.
# Devuelve el codigo de procesar.py. Uso: sh procesar.sh
aqui=$(dirname "$0")
for py in "${CONFIGPARSER_PYTHON:-}" python3 python; do
    [ -n "$py" ] || continue
    if "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
        exec "$py" "$aqui/procesar.py"
    fi
done
echo 'No se encontro Python 3.8 o posterior. Use el kit completo (carpeta python) o defina CONFIGPARSER_PYTHON.' >&2
if [ -t 0 ] && [ -t 1 ]; then
    printf 'Presione Enter para cerrar...'
    read -r respuesta || :
fi
exit 1
