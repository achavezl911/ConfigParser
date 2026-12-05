@echo off
rem ConfigParser: comprueba este equipo antes de procesar (D44). Es procesar.cmd
rem con otro guion: la misma busqueda de Python, y corre comprobar.py de esta
rem misma carpeta. Devuelve el codigo de comprobar.py. Sin call: el control
rem pasa a procesar.cmd y su codigo es el de este lanzador.
setlocal EnableExtensions DisableDelayedExpansion
"%~dp0procesar.cmd" comprobar
