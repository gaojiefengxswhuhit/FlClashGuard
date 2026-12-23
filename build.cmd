@echo off
setlocal
cd /d "%~dp0"
for /f "usebackq tokens=*" %%I in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%I"
if not defined VSROOT exit /b 2
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist build mkdir build
if not exist bin mkdir bin
if not exist guard.ico powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0make-icon.ps1"
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /permissive- /W4 /wd4201 /wd4458 /EHsc /utf-8 /O2 /MT /guard:cf /Fo:build\ login_guard.cpp /Fe:build\GuardLogon.exe /link /subsystem:windows /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /CETCOMPAT /GUARD:CF /manifest:embed /manifestinput:app.manifest user32.lib gdi32.lib ole32.lib shell32.lib comctl32.lib ws2_32.lib fwpuclnt.lib iphlpapi.lib advapi32.lib uuid.lib
if errorlevel 1 exit /b 1
call vendor\libyaml\build.cmd
if errorlevel 1 exit /b 1
rc /nologo /fo build\guard.res guard.rc
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /permissive- /W4 /wd4201 /wd4458 /EHsc /utf-8 /O2 /MT /guard:cf /Fo:build\ tray.cpp policy.cpp build\guard.res build\yaml.lib /Fe:bin\FlClashGuard.exe /link /subsystem:windows /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /CETCOMPAT /GUARD:CF /manifest:embed /manifestinput:app.manifest user32.lib gdi32.lib gdiplus.lib ole32.lib shell32.lib comctl32.lib winhttp.lib ws2_32.lib fwpuclnt.lib iphlpapi.lib advapi32.lib dwmapi.lib uuid.lib
exit /b %errorlevel%
