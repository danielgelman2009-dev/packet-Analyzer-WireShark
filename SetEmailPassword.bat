@echo off
title Packet Analyzer - Email password
cd /d "%~dp0"
echo.
echo Saves the Gmail App Password of the site's email in user-secrets
echo (outside the project folder - it never goes to GitHub).
echo.
echo Before running this: copy the 16-letter App Password from Google (Ctrl+C).
echo The password is taken from the clipboard and the clipboard is cleared afterwards.
echo.
powershell -NoProfile -STA -Command "$p = (Get-Clipboard -Raw) -replace '\s', ''; if ($p -notmatch '^[a-zA-Z]{16}$') { Write-Host 'The clipboard does not contain a 16-letter App Password.' -ForegroundColor Red; Write-Host 'Copy the password from the Google page again (Ctrl+C) and run this file again.'; exit 1 }; dotnet user-secrets set 'Email:Password' $p --project 'packet Analyzer(WireShark).csproj'; if ($LASTEXITCODE -eq 0) { Set-Clipboard -Value ' '; Write-Host ''; Write-Host 'Done! Restart the server (StartServer.bat).' -ForegroundColor Green }"
echo.
pause
