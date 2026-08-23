@echo off
echo ========================================================
echo   Building C Cryptography Intermediate Project
echo ========================================================

where clang >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    set CC=clang
) else (
    set CC=gcc
)

echo Using C Compiler: %CC%
echo.

if not exist bin mkdir bin

echo [1/2] Compiling main application (bin/c_crypto.exe)...
%CC% -Wall -Wextra -O2 -Iinclude src\main.c src\crypto_common.c src\sha256.c src\hmac_sha256.c src\aes.c src\chacha20.c src\diffie_hellman.c src\rsa_demo.c src\base64.c src\crypto_quiz.c src\crypto_cli.c -o bin\c_crypto.exe
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Build failed!
    exit /b 1
)

echo [2/2] Compiling crypto test runner (bin/test_crypto.exe)...
%CC% -Wall -Wextra -O2 -Iinclude tests\test_crypto_suite.c src\crypto_common.c src\sha256.c src\hmac_sha256.c src\aes.c src\chacha20.c src\diffie_hellman.c src\rsa_demo.c src\base64.c -o bin\test_crypto.exe
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Test compilation failed!
    exit /b 1
)

echo.
echo ========================================================
echo   Build Successful!
echo   Run application:  bin\c_crypto.exe
echo   Run test suite:   bin\test_crypto.exe
echo ========================================================
