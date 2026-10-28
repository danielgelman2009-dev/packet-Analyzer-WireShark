@echo off
title Packet Analyzer Socket Client
cd /d "%~dp0"
rem The server must already be running (StartServer.bat)
dotnet run --no-build --project "packet Analyzer(WireShark).csproj" -- client
pause
