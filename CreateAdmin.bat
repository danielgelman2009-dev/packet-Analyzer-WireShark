@echo off
title Packet Analyzer - Create admin
cd /d "%~dp0"
rem Creates the first admin, or makes an existing user an admin.
rem It runs only here, on the server computer - registering on the website always makes a regular user.
dotnet run --project "packet Analyzer(WireShark).csproj" -- create-admin
pause
