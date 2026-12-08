#!/bin/sh
# ConfigParser: aplicador de parches para Linux (1.6.1, 161-E1 y 161-E2; DISENO_PARCHES_161.md D68).
# El mismo archivo es aplicar_parche.sh (en la carpeta del parche, dentro del kit) y, copiado en
# historial_parches/<destino>/, continuar.sh y revertir.sh: la accion sale de su nombre. El kit (procesar.py y
# motor/) se busca subiendo hasta 3 niveles ("Extraer aqui", "Extraer todo" e historial_parches/<destino>/); sin
# kit arriba no corre nada. Busca Python como procesar.sh (CONFIGPARSER_PYTHON, python3, python), corre
# aplicador/aplicar.py y, si termina con 0, corre comprobar.py del kit (paso 11). Todas las rutas van entre
# comillas. Uso: sh aplicar_parche.sh [--kit <carpeta del kit>]
pausa() {
    if [ -t 0 ] && [ -t 1 ]; then
        printf 'Presione Enter para cerrar...'
        read -r respuesta || :
    fi
}
aqui=$(dirname "$0")
case $(basename "$0") in
    continuar.sh|CONTINUAR.sh) accion=continuar ;;
    revertir.sh|REVERTIR.sh) accion=revertir ;;
    *) accion=aplicar ;;
esac
kit=
if [ "${1:-}" = --kit ] && [ -n "${2:-}" ]; then
    kit="$2"
else
    for d in "$aqui/.." "$aqui/../.." "$aqui/../../.."; do
        if [ -f "$d/procesar.py" ] && [ -d "$d/motor" ]; then
            kit="$d"
            break
        fi
    done
fi
if [ -z "$kit" ]; then
    echo 'ERROR [PAR-01]: No se encontro la carpeta de ConfigParser: extraiga el zip del parche dentro de la carpeta del kit (o indiquela con --kit). No se cambio nada.' >&2
    pausa
    exit 1
fi
for py in "${CONFIGPARSER_PYTHON:-}" python3 python; do
    [ -n "$py" ] || continue
    if "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
        "$py" "$aqui/aplicador/aplicar.py" "$accion" --kit "$kit" || exit $?
        exec "$py" "$kit/comprobar.py"
    fi
done
echo 'No se encontro Python 3.8 o posterior. Use el kit completo (carpeta python) o defina CONFIGPARSER_PYTHON.' >&2
pausa
exit 1
