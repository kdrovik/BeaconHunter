@echo off
if not defined DevEnvDir (
    call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
)
cl.exe /EHsc /MD main.cpp winhttp.lib
if %ERRORLEVEL% EQU 0 (
    echo [SUCCESS] Beacon compilation complete.
) else (
    echo [ERROR] Beacon compilation failed.
)
