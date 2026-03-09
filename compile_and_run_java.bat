@echo off
setlocal enabledelayedexpansion

if not exist "java_impl\target\classes" mkdir "java_impl\target\classes"

echo Compiling Java sources...
javac -d java_impl\target\classes java_impl\src\main\java\com\packetanalyzer\*.java
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Compilation failed!
    pause
    exit /b %ERRORLEVEL%
)

echo Packaging JAR (optional, skipping if jar not found)...
where jar >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    jar cfe java_impl\target\dpi-engine.jar com.packetanalyzer.Main -C java_impl\target\classes .
    if !ERRORLEVEL! NEQ 0 (
        echo [WARNING] Packaging failed, but we can still run using class files.
    ) else (
        echo Packaging successful.
    )
) else (
    echo [INFO] 'jar' command not found, skipping JAR packaging.
)

echo Running Java DPI Engine...
java -cp java_impl\target\classes com.packetanalyzer.Main test_dpi.pcap output_java.pcap
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Execution failed!
    pause
    exit /b %ERRORLEVEL%
)

echo Execution successful! Output written to output_java.pcap
pause
