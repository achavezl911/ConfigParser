@echo off
rem ConfigParser: lanzador para Windows (D43). Busca Python 3.8 o posterior y
rem corre procesar.py de esta misma carpeta. Orden: CONFIGPARSER_PYTHON; el del
rem kit (en Windows 10 o posterior python\ y, si falta o no pasa la prueba,
rem python38\; en uno anterior solo python38\); py -3 y python del sistema.
rem Devuelve el codigo de procesar.py. Con el argumento comprobar corre
rem comprobar.py (D44: lo usa comprobar.cmd).
rem 1.6.1: sin el guion, PRE-01 (W-03); CONFIGPARSER_PYTHON que no sirve, un aviso (W-17).
setlocal EnableExtensions DisableDelayedExpansion
set "CP_DIR=%~dp0"
set "CP_ARG="
set "CP_GUION=procesar.py"
if /i "%~1"=="comprobar" set "CP_GUION=comprobar.py"
if not exist "%CP_DIR%%CP_GUION%" goto sin_guion

if not defined CONFIGPARSER_PYTHON goto kit
set "CP_EXE=%CONFIGPARSER_PYTHON:"=%"
call :probar
if "%errorlevel%"=="0" goto correr
echo Warning: CONFIGPARSER_PYTHON does not point to Python 3.8 or later; using the kit's Python.

:kit
call :version_windows
if %CP_WIN% GEQ 10 goto kit10
goto kit38

:kit10
set "CP_EXE=%CP_DIR%python\python.exe"
if not exist "%CP_EXE%" goto kit38
call :probar
if "%errorlevel%"=="0" goto correr

:kit38
set "CP_EXE=%CP_DIR%python38\python.exe"
if not exist "%CP_EXE%" goto sistema
call :probar
if "%errorlevel%"=="0" goto correr

:sistema
set "CP_EXE=py"
set "CP_ARG=-3"
call :probar
if "%errorlevel%"=="0" goto correr
set "CP_EXE=python"
set "CP_ARG="
call :probar
if "%errorlevel%"=="0" goto correr
>&2 echo Python 3.8 or later was not found. Use the full kit (python folder) or set CONFIGPARSER_PYTHON.
echo Press any key to close this window.
pause >nul
exit /b 1

:sin_guion
rem W-03: sin el guion (copia cortada, antivirus) el texto de PRE-01 de motor\previa.py y codigo 1
>&2 echo ERROR [PRE-01]: The ConfigParser copy is incomplete or damaged (%CP_GUION%). Do not copy anything over the folder or delete it: you would lose your configuration. Run diagnostico.cmd and follow the field guide, section "Reinstall without losing data".
echo Press any key to close this window.
pause >nul
exit /b 1

:correr
"%CP_EXE%" %CP_ARG% "%CP_DIR%%CP_GUION%"
exit /b %errorlevel%

:probar
rem Un candidato sirve si corre y es Python 3.8 o posterior (codigo 0).
"%CP_EXE%" %CP_ARG% -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
if "%errorlevel%"=="0" exit /b 0
exit /b 1

:version_windows
rem CP_WIN = version mayor de Windows: el primer numero entre corchetes en la
rem salida de ver ("[Version 10.0.19045]" o su traduccion). Sin numero: 0.
set "CP_WIN="
set "CP_VERTXT="
for /f "tokens=2 delims=[]" %%a in ('ver') do set "CP_VERTXT=%%a"
if defined CP_VERTXT for %%t in (%CP_VERTXT%) do if not defined CP_WIN call :numero "%%t"
if not defined CP_WIN set "CP_WIN=0"
exit /b 0

:numero
rem Si %1 empieza con cifras (hasta el primer punto), CP_WIN = esas cifras.
set "CP_TOK="
for /f "tokens=1 delims=." %%m in ("%~1") do set "CP_TOK=%%m"
if not defined CP_TOK exit /b 0
for /f "delims=0123456789" %%z in ("%CP_TOK%") do exit /b 0
set "CP_WIN=%CP_TOK%"
exit /b 0
