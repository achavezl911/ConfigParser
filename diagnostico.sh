#!/bin/sh
# ConfigParser: diagnostico para Linux (1.6.1, D79). Busca Python 3.8 o posterior
# como procesar.sh (CONFIGPARSER_PYTHON, python3, python) y corre diagnostico.py
# de esta misma carpeta. No llama a procesar.sh. Uso: sh diagnostico.sh
aqui=$(dirname "$0")
guion=diagnostico.py
for py in "${CONFIGPARSER_PYTHON:-}" python3 python; do
    [ -n "$py" ] || continue
    if "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
        exec "$py" "$aqui/$guion"
    fi
done
echo 'No se encontro Python 3.8 o posterior. Use el kit completo (carpeta python) o defina CONFIGPARSER_PYTHON.' >&2
if [ -t 0 ] && [ -t 1 ]; then
    printf 'Presione Enter para cerrar...'
    read -r respuesta || :
fi
exit 1
