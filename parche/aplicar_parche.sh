#!/bin/sh
# ConfigParser: aplicador de parches para Linux (1.6.1, 161-E1 y 161-E2; docs/ARQUITECTURA.md, seccion 19, D68).
# El mismo archivo es aplicar_parche.sh (en la carpeta del parche, dentro del kit) y, copiado en
# historial_parches/<destino>/, continuar.sh y revertir.sh: la accion sale de su nombre. El kit (process.py, o
# procesar.py en la 1.6.0, y motor/) se busca subiendo hasta 3 niveles ("Extraer aqui", "Extraer todo" e
# historial_parches/<destino>/); sin kit arriba no corre nada. Busca Python como process.sh (CONFIGPARSER_PYTHON,
# python3, python), corre aplicador/aplicar.py y, si termina con 0, corre check.py del kit (comprobar.py si quedo
# en la 1.6.0; paso 11). Todas las rutas van entre comillas. Uso: sh aplicar_parche.sh [--kit <carpeta del kit>]
pausa() {
    if [ -t 0 ] && [ -t 1 ]; then
        printf 'Press Enter to close...'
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
        if { [ -f "$d/process.py" ] || [ -f "$d/procesar.py" ]; } && [ -d "$d/motor" ]; then
            kit="$d"
            break
        fi
    done
fi
if [ -z "$kit" ]; then
    echo 'ERROR [PAR-01]: The ConfigParser folder was not found: extract the patch zip inside the kit folder (or give the kit folder with --kit). Nothing was changed.' >&2
    pausa
    exit 1
fi
for py in "${CONFIGPARSER_PYTHON:-}" python3 python; do
    [ -n "$py" ] || continue
    if "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
        "$py" "$aqui/aplicador/aplicar.py" "$accion" --kit "$kit" || exit $?
        guion=check.py
        [ -f "$kit/$guion" ] || guion=comprobar.py   # el kit quedo en la 1.6.0
        exec "$py" "$kit/$guion"
    fi
done
echo 'Python 3.8 or later was not found. Use the full kit (python folder) or set CONFIGPARSER_PYTHON.' >&2
pausa
exit 1
