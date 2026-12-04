@echo off
rem BestAudit (Best-IT) - okno pomiaru obciazenia serwera. Wystarczy dwuklik.
if not exist "%~dp0BestAudit.ps1" goto unzip
echo "%~dp0" | find /i ".zip" >nul && goto unzip
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0BestAudit.ps1" -Action Gui
if errorlevel 1 goto fail
exit /b 0

:unzip
echo.
echo  Najpierw wypakuj pobrany plik ZIP:
echo  kliknij go prawym przyciskiem myszy, wybierz "Wyodrebnij wszystkie...", potem "Wyodrebnij".
echo  W wypakowanym folderze kliknij dwukrotnie Uruchom.bat.
echo.
pause
exit /b 1

:fail
echo.
echo  Nie udalo sie uruchomic pomiaru. Zadzwon do Best-IT: +48 61 679 16 00
echo.
pause
exit /b 1
