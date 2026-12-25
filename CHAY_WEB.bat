@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo KHONG TIM THAY .venv - hay dat file vao thu muc DT089_starter.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
pause
