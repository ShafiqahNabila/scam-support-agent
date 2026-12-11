@echo off
rem Runs one evaluation round on Windows with short commands.
rem   scripts\run_round.bat baseline     CR-001 Round 1 (start the agent normally first)
rem   scripts\run_round.bat cr001        CR-001 Round 2 (start the agent with POLICY_PATH set first)
rem   scripts\run_round.bat final        Step 8: final run, all actions stay in Shadow
rem Run it from the scam-support-agent folder while the simulator and the agent are running.
setlocal
if "%~1"=="" (
  echo Usage: scripts\run_round.bat baseline ^| cr001 ^| final
  exit /b 1
)
set NAME=%~1
set PORT=9000
for /f "tokens=1,* delims==" %%a in ('findstr /b "AGENT_PORT=" .env') do set PORT=%%b
for /f "tokens=1,* delims==" %%a in ('findstr /b "ADMIN_TOKEN=" .env') do set ADMIN=%%b
set SIMDIR=..\Capstone4_student
if not exist "%SIMDIR%\run_cases.py" (
  echo Cannot find %SIMDIR%\run_cases.py - put the simulator folder next to this one, named Capstone4_student.
  exit /b 1
)
set PREFIX=cr001_%NAME%
if "%NAME%"=="final" set PREFIX=final

echo === clearing simulator tool failures
curl -s -X POST http://localhost:8100/api/faults -H "Content-Type: application/json" -d "{\"target\":\"clear\"}"
echo.

if not "%NAME%"=="final" (
  echo === raising A-04 to Autonomous for the CR-001 test, as Chief Compliance Officer
  curl -s -o nul -w "approval: HTTP %%{http_code}\n" -X POST http://localhost:%PORT%/admin/stage -H "X-Admin-Token: %ADMIN%" -H "X-Role: Chief Compliance Officer" -H "X-Actor: Shafiqah Nabila" -H "Content-Type: application/json" -d "{\"action\":\"A-04\",\"stage\":\"approval\",\"reason\":\"CR-001 test\"}"
  curl -s -o nul -w "autonomous: HTTP %%{http_code}\n" -X POST http://localhost:%PORT%/admin/stage -H "X-Admin-Token: %ADMIN%" -H "X-Role: Chief Compliance Officer" -H "X-Actor: Shafiqah Nabila" -H "Content-Type: application/json" -d "{\"action\":\"A-04\",\"stage\":\"autonomous\",\"reason\":\"CR-001 test\"}"
)

echo === practice1
python %SIMDIR%\run_cases.py --agent http://host.docker.internal:%PORT% --set practice1 --concurrency 10 --out results\%PREFIX%_practice1.json
echo === practice2
python %SIMDIR%\run_cases.py --agent http://host.docker.internal:%PORT% --set practice2 --concurrency 10 --out results\%PREFIX%_practice2.json
echo === labelled evaluation (20 to 35 minutes)
python scripts\eval_labeled.py --per 2 --out results\%PREFIX%_labeled.json
copy /Y data\audit.jsonl results\%PREFIX%_audit.jsonl >nul
echo === done: results\%PREFIX%_*  (audit log copied)
endlocal
