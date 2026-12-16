@echo off
cd /d "%~dp0"
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cl /nologo /std:c++17 /EHsc /W3 /O2 /MT /DUNICODE /D_UNICODE lagswitch.cpp /link /MANIFEST:EMBED /MANIFESTUAC:"level='requireAdministrator'"
if errorlevel 1 exit /b 1
del lagswitch.obj
