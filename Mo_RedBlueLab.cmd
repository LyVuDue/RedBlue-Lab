@echo off
title RedBlue-Lab (127.0.0.1:4104)
cd /d "%~dp0"
start "" "http://127.0.0.1:4104"
node server.js
pause
