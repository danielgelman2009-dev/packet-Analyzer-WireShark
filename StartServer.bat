@echo off
title Packet Analyzer Server
cd /d "%~dp0"
echo Starting Packet Analyzer server...
echo When you see "Now listening on: http://localhost:5000" open that address in the browser.
echo Close this window to stop the server.
echo.
start "" cmd /c "timeout /t 8 >nul && start http://localhost:5000"
dotnet run --project "packet Analyzer(WireShark).csproj"
pause
