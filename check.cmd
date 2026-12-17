@echo off
rem ConfigParser: comprueba este equipo antes de procesar (D44). Es process.cmd
rem con otro guion: la misma busqueda de Python, y corre check.py de esta
rem misma carpeta. Devuelve el codigo de check.py. Sin call: el control
rem pasa a process.cmd y su codigo es el de este lanzador.
setlocal EnableExtensions DisableDelayedExpansion
"%~dp0process.cmd" check
