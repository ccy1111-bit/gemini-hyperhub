@echo off
chcp 65001 >nul
set "PATH=%PATH%;%ProgramFiles%\nodejs"
node --experimental-vm-modules --no-warnings "%~dp0bin\hyperhub.mjs"
pause
