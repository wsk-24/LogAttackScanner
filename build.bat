@echo off
rem Build LogAttackScanner.exe with the C# compiler that ships with Windows (.NET Framework 4.x)
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
"%CSC%" /nologo /target:winexe /optimize+ /codepage:65001 /platform:anycpu /out:LogAttackScanner.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll LogAttackScanner.cs
if errorlevel 1 (echo BUILD FAILED & exit /b 1)
echo Built LogAttackScanner.exe
