@echo off
title Packet Analyzer Server
cd /d "%~dp0"
echo Starting Packet Analyzer server...
echo When you see "Now listening on: http://localhost:5000" open that address in the browser.
echo Close this window to stop the server.
echo.
rem Open the browser only once the server really answers (building can take 30+ seconds)
start "" /min powershell -NoProfile -WindowStyle Hidden -Command "for ($i = 0; $i -lt 120; $i++) { try { Invoke-WebRequest http://localhost:5000/Main.html -UseBasicParsing -TimeoutSec 2 | Out-Null; Start-Process http://localhost:5000; break } catch { Start-Sleep 1 } }"
dotnet run --project "packet Analyzer(WireShark).csproj"
pause
