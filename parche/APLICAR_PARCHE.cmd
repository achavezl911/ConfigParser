@echo off
rem ConfigParser: aplicador de parches (1.6.1, 161-E1 y 161-E2; docs/ARQUITECTURA.md, seccion 19, D68).
rem El mismo archivo es APLICAR_PARCHE.cmd (en la carpeta del parche, dentro
rem del kit) y, copiado en historial_parches\<destino>\, CONTINUAR.cmd y
rem REVERTIR.cmd: la accion sale de su nombre. El kit (process.py, o procesar.py
rem en la 1.6.0, y motor\)
rem se busca subiendo hasta 3 niveles: "Extraer aqui" (kit\<parche>\),
rem "Extraer todo" (kit\<parche>\<parche>\) e historial_parches\<destino>\.
rem Sin kit arriba (el zip abierto en una carpeta temporal) no corre nada.
rem Busca Python como process.cmd (CONFIGPARSER_PYTHON; el del kit: python\ en
rem Windows 10 o posterior y python38\; py -3 y python del sistema), corre
rem aplicador\aplicar.py y, si termina con 0, corre check.py del kit
rem (comprobar.py si el kit quedo en la 1.6.0)
rem (paso 11). Todas las rutas van entre comillas (espacios, parentesis, &).
rem Uso: APLICAR_PARCHE.cmd [--kit <carpeta del kit>]
setlocal EnableExtensions DisableDelayedExpansion
set "CP_AQUI=%~dp0"
set "CP_ACCION=aplicar"
if /i "%~n0"=="CONTINUAR" set "CP_ACCION=continuar"
if /i "%~n0"=="REVERTIR" set "CP_ACCION=revertir"
set "CP_KIT="
if /i "%~1"=="--kit" set "CP_KIT=%~2"
if defined CP_KIT goto con_kit
for %%k in ("%~dp0.." "%~dp0..\.." "%~dp0..\..\..") do for %%g in (process.py procesar.py) do if not defined CP_KIT if exist "%%~fk\%%g" if exist "%%~fk\motor\" set "CP_KIT=%%~fk"
if defined CP_KIT goto con_kit
>&2 echo ERROR [PAR-01]: The ConfigParser folder was not found: extract the patch zip inside the kit folder (or give the kit folder with --kit). Nothing was changed.
echo Press any key to close this window.
pause >nul
exit /b 1

:con_kit
for %%k in ("%CP_KIT%") do set "CP_DIR=%%~fk\"
set "CP_ARG="

if not defined CONFIGPARSER_PYTHON goto kit
set "CP_EXE=%CONFIGPARSER_PYTHON:"=%"
call :probar
if "%errorlevel%"=="0" goto correr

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

:correr
"%CP_EXE%" %CP_ARG% "%CP_AQUI%aplicador\aplicar.py" %CP_ACCION% --kit "%CP_DIR%."
if not "%errorlevel%"=="0" exit /b %errorlevel%
set "CP_GUION=check.py"
if not exist "%CP_DIR%check.py" set "CP_GUION=comprobar.py"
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
