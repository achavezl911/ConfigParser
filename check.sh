#!/bin/sh
# ConfigParser: comprueba este equipo antes de procesar (D44). Es process.sh
# con otro guion: la misma busqueda de Python, y corre check.py de esta
# misma carpeta. Devuelve el codigo de check.py. Uso: sh check.sh
exec sh "$(dirname "$0")/process.sh" check
