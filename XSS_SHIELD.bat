@echo off
setlocal
title XSS Shield
cd /d "%~dp0"
rem UTF-8 for every Python window, so payloads with any character never crash a print
set PYTHONUTF8=1
set "URL=http://127.0.0.1:5000"
set "PACKAGES=flask,requests,bs4,sklearn,xgboost,pandas,numpy,joblib"

where python >nul 2>nul || (
    echo Python was not found. Install Python 3.12 and tick "Add Python to PATH", then run this again.
    pause
    exit /b 1
)


:menu
call :status
cls
echo ============================================
echo                 XSS SHIELD
echo ============================================
if defined RUNNING (echo   Status: RUNNING at %URL%) else (echo   Status: stopped)
echo.
echo   1  Start XSS Shield       (opens the dashboard)
echo   2  Open the dashboard
echo   3  Stop XSS Shield
echo   4  Run all tests
echo   5  Retrain all models
echo   6  Run evaluations        (real websites, evidence report, base-paper protocol, timing)
echo   7  Check setup            (Python packages, model files)
echo   8  Open the logs folder   (database, scan history, disclosure outbox)
echo   9  Exit
echo.
choice /c 123456789 /n /m "Press 1 to 9: "
goto :option%errorlevel%


rem ======================= menu options =======================
:option1
call :header "Starting XSS Shield"
call :start_api && call :open_dashboard
goto :back

:option2
if defined RUNNING (call :open_dashboard) else (echo. & echo   XSS Shield is not running - choose 1 to start it.)
goto :back

:option3
call :stop_api
echo.
echo   XSS Shield stopped.
goto :back

:option4
call :header "Running all tests"
set "WAS=%RUNNING%"
if defined WAS (echo Stopping XSS Shield while the tests run, it is restarted afterwards... & call :stop_api)
set fails=0
for %%t in (test_decoder test_security test_architecture test_passive test_end_to_end test_learning test_prototype) do (
    echo.
    echo --- %%t ---
    python tests\%%t.py || set /a fails+=1
)
echo.
echo --- test_learning_duplicates ---
python -m unittest discover -s tests -p "test_learning_duplicates.py" || set /a fails+=1
echo.
if %fails%==0 (echo   ALL TESTS PASSED) else (echo   %fails% test file^(s^) had failures - see above.)
call :restart_if WAS
goto :back

:option5
call :header "Retrain all models"
choice /c YN /m "Also download normal code from the websites in data\sites.txt first (needs internet, about 5 min)"
if errorlevel 2 (set harvest=N) else (set harvest=Y)
set "WAS=%RUNNING%"
echo.
call :train %harvest% || goto :back
echo.
echo   Done. Results are in the models folder: model_comparison.csv, robustness.csv,
echo   lofo_results.csv, feature_importance.csv, behavior_model_metadata.json
call :restart_if WAS
goto :back

:option6
call :header "Evaluations (results saved in the models folder)"
pushd models
echo --- 1. Real websites: one normal visit per site, attack links checked without opening them (needs internet, ~5 min) ---
python real_site_eval.py && echo      Saved: logs\real_site_eval.json and logs\real_site_eval.csv
echo.
echo --- 2. Evidence report: split, leakage, confusion matrices, model choice ---
python evaluation_report.py && echo      Saved: models\evaluation_report.md
echo.
echo --- 3. Base papers' protocol: Kaggle only, random 70/30 split ---
python eval_base_protocol.py
echo.
echo --- 4. Rule-only baseline vs XSS Shield ---
python rule_baseline.py
popd
echo.
echo --- 5. Timing ---
python tests\benchmark.py
goto :back

:option7
call :header "Check setup"
python --version
echo.
echo [1/2] Python packages
call :packages_ok && (echo       OK) || (
    choice /c YN /m "      Some packages are missing. Install them now - needs internet"
    if not errorlevel 2 python -m pip install -r requirements.txt
)
echo [2/2] Trained models
call :models_ok && (echo       OK) || (
    choice /c YN /m "      Model files are missing. Train them now - about 3 minutes"
    if not errorlevel 2 (set "WAS=%RUNNING%" & call :train N & call :restart_if WAS)
)
goto :back

:option8
if not exist logs mkdir logs
start "" "%~dp0logs"
goto :menu

:option0
goto :menu

:option9
exit /b 0


rem ======================= shared routines =======================
:header
cls
echo ============================================
echo   %~1
echo ============================================
echo.
exit /b 0

:status
set "RUNNING="
curl -s --max-time 2 %URL%/health >nul 2>nul && set "RUNNING=1"
exit /b 0

:packages_ok
python -c "import %PACKAGES%" >nul 2>nul
exit /b %errorlevel%

:models_ok
for %%f in (stacking_model.joblib feature_cols.joblib behavior_model.joblib replay_features.csv) do (
    if not exist "models\%%f" exit /b 1
)
exit /b 0

:start_api
call :status
if defined RUNNING (echo XSS Shield is already running. & exit /b 0)
call :packages_ok || (echo Some Python packages are missing - choose 7 to check the setup. & exit /b 1)
call :models_ok || (
    echo No trained model found - training it first, about 3 minutes...
    echo.
    call :train N || exit /b 1
)
echo Starting the API on %URL% ...
start "XSS Shield - API" /min cmd /k "cd backend && python app.py"
for /l %%i in (1,1,60) do (
    ping -n 2 127.0.0.1 >nul
    call :status
    if defined RUNNING (echo Ready. & exit /b 0)
)
echo.
echo The API did not start within 60 seconds. Open the "XSS Shield - API" window on the taskbar to see why.
exit /b 1

:stop_api
taskkill /fi "WINDOWTITLE eq XSS Shield - API*" /t /f >nul 2>nul
rem also stops a server started outside this menu (python backend\app.py)
for /f "tokens=5" %%p in ('netstat -ano ^| findstr /r /c:"127.0.0.1:5000 .*LISTENING"') do taskkill /pid %%p /t /f >nul 2>nul
exit /b 0

:open_dashboard
start "" "%URL%/#scanner"
echo.
echo   Dashboard opened at %URL%
echo   - Scanner: check any website address for XSS.
echo   - Passive monitor: add your websites; they are graded now and then on a schedule.
echo   - Attacker watch: register your site's access log, or upload one, to spot attackers early.
exit /b 0

:restart_if
rem %1 = name of a variable that is set when XSS Shield was running before
if not defined %~1 exit /b 0
echo.
echo Restarting XSS Shield so it uses the current models...
call :start_api
exit /b 0

:train
pushd data
if /i "%~1"=="Y" (
    echo [1/3] Adding normal code from the websites in sites.txt...
    python add_data.py --urls sites.txt || (popd & echo Failed - see above. & exit /b 1)
) else (
    echo [1/3] Dataset:
    python add_data.py || (popd & echo Failed - see above. & exit /b 1)
)
popd
echo.
echo [2/3] Training and testing the XSS classifiers, about 3 minutes...
pushd models
python train.py || (popd & echo Failed - see above. & exit /b 1)
echo.
echo [3/3] Training the Attacker Watch behaviour model...
python train_behavior.py || (popd & echo Failed - see above. & exit /b 1)
popd
call :status
if defined RUNNING (echo. & echo Restarting XSS Shield to load the new models... & call :stop_api)
exit /b 0

:back
echo.
pause
goto :menu
