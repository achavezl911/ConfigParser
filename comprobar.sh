#!/bin/sh
# ConfigParser: comprueba este equipo antes de procesar (D44). Es procesar.sh
# con otro guion: la misma busqueda de Python, y corre comprobar.py de esta
# misma carpeta. Devuelve el codigo de comprobar.py. Uso: sh comprobar.sh
exec sh "$(dirname "$0")/procesar.sh" comprobar
