@echo off
setlocal
cd /d "%~dp0"

echo ============================================================
echo   SA28S - Sistema de Comunicacao Segura - Alice e Bob
echo ============================================================
echo.

if exist ".venv\Scripts\python.exe" goto :start_server

echo [1/3] Criando ambiente virtual Python em .venv ...
python -m venv .venv
if errorlevel 1 goto :venv_error

echo [2/3] Instalando dependencias do requirements.txt ...
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto :pip_error

:start_server
echo [3/3] Iniciando servidor em http://127.0.0.1:8000 ...
echo       Pressione CTRL+C para encerrar.
echo.

if /I not "%~1"=="--no-browser" start "" /b cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:8000"
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
if errorlevel 1 (
    echo.
    echo O servidor foi encerrado com erro.
    pause
)
exit /b 0

:venv_error
echo.
echo Erro ao criar ambiente virtual. Verifique se o Python esta no PATH.
pause
exit /b 1

:pip_error
echo.
echo Erro ao instalar dependencias Python.
pause
exit /b 1
