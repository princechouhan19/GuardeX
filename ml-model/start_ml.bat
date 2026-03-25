@echo off
title GuardeX ML Server
color 0B
echo.
echo  ============================================
echo   GuardeX ML Server - Windows Startup
echo  ============================================
echo.

REM Step 1: Check Python is installed
python --version >nul 2>&1
IF %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Python not found!
    echo Please install Python 3.8+ from https://python.org
    echo Make sure to check "Add Python to PATH" during install.
    pause
    exit /b 1
)
echo [OK] Python found.

REM Step 2: Install dependencies
echo.
echo [STEP 1/3] Installing Python packages...
echo This may take 1-2 minutes on first run.
echo.
pip install scikit-learn pandas numpy nltk flask flask-cors
IF %ERRORLEVEL% NEQ 0 (
    echo.
    echo [RETRY] Trying with pip3...
    pip3 install scikit-learn pandas numpy nltk flask flask-cors
)
echo.
echo [OK] Packages installed.

REM Step 3: Download NLTK data
echo.
echo [STEP 2/3] Downloading NLTK language data...
python -c "import nltk; nltk.download('stopwords', quiet=True); nltk.download('punkt', quiet=True); print('[OK] NLTK data ready.')"

REM Step 4: Train model if not exists
echo.
echo [STEP 3/3] Checking ML model...
IF NOT EXIST model.pkl (
    echo Model not found - training now...
    echo NOTE: For better accuracy, download spam.csv from:
    echo https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset
    echo Place spam.csv in this folder before running.
    echo.
    python train_model.py
    IF %ERRORLEVEL% NEQ 0 (
        echo [ERROR] Training failed. Check Python output above.
        pause
        exit /b 1
    )
) ELSE (
    echo [OK] Trained model found - skipping training.
)

REM Step 5: Start server
echo.
echo  ============================================
echo   Starting GuardeX ML Server on port 5001
echo   Keep this window OPEN while using GuardeX
echo  ============================================
echo.
python ml_server.py
pause
