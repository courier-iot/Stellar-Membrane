@echo off
rem Stellar Membrane - Windows installer
rem   install_windows.bat                         hub + Start menu shortcut + start at logon
rem   install_windows.bat agent http://HUB:8787 TOKEN   PC agent only (other PCs)
setlocal
set HERE=%~dp0..
set APP=%LOCALAPPDATA%\StellarMembrane

where py >nul 2>nul && (set PY=py -3) || (set PY=python)
%PY% --version >nul 2>nul || (echo Python 3.10+ is needed: https://www.python.org/downloads/ & pause & exit /b 1)

if not exist "%APP%" mkdir "%APP%"
robocopy "%HERE%\hub" "%APP%\hub" /MIR /XD __pycache__ /NFL /NDL /NJH /NJS >nul
robocopy "%HERE%\agent" "%APP%\agent" /MIR /NFL /NDL /NJH /NJS >nul
copy /Y "%HERE%\VERSION" "%APP%\VERSION" >nul
%PY% -m venv "%APP%\.venv"
set VPY="%APP%\.venv\Scripts\python.exe"
set VPYW="%APP%\.venv\Scripts\pythonw.exe"
%VPY% -m pip install -q --upgrade pip

if /I "%1"=="agent" (
  %VPY% -m pip install -q psutil
  %VPY% "%APP%\agent\membrane_agent.py" --hub %2 --token %3 --once
  schtasks /Create /F /TN "Stellar Membrane Agent" /SC ONLOGON /RL HIGHEST /TR "%VPYW% \"%APP%\agent\membrane_agent.py\"" >nul
  schtasks /Run /TN "Stellar Membrane Agent" >nul
  echo Agent installed and reporting to %2
  exit /b 0
)

%VPY% -m pip install -q -r "%APP%\hub\requirements.txt"
%VPY% -m pip install -q pywebview yara-python

rem Hub starts headless at logon; the shortcut opens the window.
schtasks /Create /F /TN "Stellar Membrane Hub" /SC ONLOGON /RL HIGHEST /TR "%VPYW% \"%APP%\hub\run_hub.py\"" >nul
schtasks /Run /TN "Stellar Membrane Hub" >nul
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Programs')+'\Stellar Membrane.lnk');$s.TargetPath='%APP%\.venv\Scripts\pythonw.exe';$s.Arguments='\"%APP%\hub\desktop.py\"';$s.WorkingDirectory='%APP%\hub';$s.Save()"
netsh advfirewall firewall add rule name="Stellar Membrane dashboard" dir=in action=allow protocol=TCP localport=8787 >nul 2>nul
netsh advfirewall firewall add rule name="Stellar Membrane DNS" dir=in action=allow protocol=UDP localport=53 >nul 2>nul

timeout /t 3 >nul
for /f %%t in ('%VPY% "%APP%\hub\run_hub.py" --show-token') do set TOKEN=%%t
call "%~f0" agent http://127.0.0.1:8787 %TOKEN% >nul 2>nul
echo.
echo Stellar Membrane is running. Open "Stellar Membrane" from the Start menu.
echo Pairing token: %TOKEN%
echo Point your router's DNS at this PC's IP to watch every device's lookups.
pause
