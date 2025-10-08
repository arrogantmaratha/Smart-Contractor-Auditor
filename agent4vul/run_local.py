import os
import subprocess
import sys
import time
import webbrowser
from threading import Thread

def run_backend():
    os.chdir("backend")
    subprocess.run([sys.executable, "-m", "uvicorn", "main:app", "--reload", "--host", "0.0.0.0", "--port", "8000"])

def run_frontend():
    os.chdir("frontend")
    subprocess.run(["npm", "start"])

def open_browser():
    time.sleep(5)  # Wait for servers to start
    webbrowser.open("http://localhost:3000")  # Frontend
    webbrowser.open("http://localhost:8000/docs")  # Backend Swagger docs

if __name__ == "__main__":
    print("Starting Agent4Vul locally...")
    
    # Install backend dependencies
    print("Installing backend dependencies...")
    os.chdir("backend")
    subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
    os.chdir("..")
    
    # Install frontend dependencies
    print("Installing frontend dependencies...")
    os.chdir("frontend")
    subprocess.run(["npm", "install"])
    os.chdir("..")
    
    # Start backend and frontend in separate threads
    backend_thread = Thread(target=run_backend)
    frontend_thread = Thread(target=run_frontend)
    browser_thread = Thread(target=open_browser)
    
    backend_thread.start()
    frontend_thread.start()
    browser_thread.start()
    
    print("Agent4Vul is running!")
    print("Backend: http://localhost:8000")
    print("Frontend: http://localhost:3000")
    print("API Documentation: http://localhost:8000/docs")
    
    try:
        # Keep the main thread alive
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Shutting down Agent4Vul...")
        sys.exit(0)