#!/bin/sh
# ConfigParser: aplicador de parches para Linux (1.6.1, 161-E1; DISENO_PARCHES_161.md D68).
# El mismo archivo es aplicar_parche.sh (en la carpeta del parche, dentro del kit) y, copiado en
# historial_parches/<destino>/, continuar.sh y revertir.sh: la accion y la carpeta del kit salen de su nombre.
# Busca Python como procesar.sh (CONFIGPARSER_PYTHON, python3, python), corre aplicador/aplicar.py y, si
# termina con 0, corre comprobar.py del kit (paso 11). Uso: sh aplicar_parche.sh [--kit <carpeta del kit>]
aqui=$(dirname "$0")
case $(basename "$0") in
    continuar.sh|CONTINUAR.sh) accion=continuar; kit="$aqui/../.." ;;
    revertir.sh|REVERTIR.sh) accion=revertir; kit="$aqui/../.." ;;
    *) accion=aplicar; kit="$aqui/.." ;;
esac
if [ "${1:-}" = --kit ] && [ -n "${2:-}" ]; then
    kit=$2
fi
for py in "${CONFIGPARSER_PYTHON:-}" python3 python; do
    [ -n "$py" ] || continue
    if "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
        "$py" "$aqui/aplicador/aplicar.py" "$accion" --kit "$kit" || exit $?
        exec "$py" "$kit/comprobar.py"
    fi
done
echo 'No se encontro Python 3.8 o posterior. Use el kit completo (carpeta python) o defina CONFIGPARSER_PYTHON.' >&2
if [ -t 0 ] && [ -t 1 ]; then
    printf 'Presione Enter para cerrar...'
    read -r respuesta || :
fi
exit 1
