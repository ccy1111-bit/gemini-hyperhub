@echo off
set "PATH=%PATH%;%ProgramFiles%\nodejs"
node "%~dp0bin\hyperhub.mjs" --daemon
