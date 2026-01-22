#!/usr/bin/env python3
import argparse
import subprocess
import time
import os
import signal
import sys
import shutil

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"

SYSPECT_BIN_PATH = "./syspect/target/release/syspect"
processes = []

def log(msg, color=RESET):
    print(f"{color}[UnifiedMonitor] {msg}{RESET}")

def check_syspect():
    """Check if syspect is available in path or local build"""
    if shutil.which("syspect"):
        return "syspect"
    if os.path.exists(SYSPECT_BIN_PATH):
        return SYSPECT_BIN_PATH
    return None

def start_syspect(bin_path):
    """Start syspect daemon"""
    log("Starting syspect daemon...", GREEN)
    try:
        # Check if already running? Syspect might handle this, but let's just try starting it.
        # Assuming 'start' command runs it in foreground or daemon mode.
        # Based on syspect help: "start Start the daemon"
        # We can run it as a subprocess.
        p = subprocess.Popen([bin_path, "start"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        processes.append(p)
        
        # Give it a moment to start and check for immediate failure
        time.sleep(1)
        if p.poll() is not None:
             out, err = p.communicate()
             log(f"Syspect failed to start: {err.decode()}", RED)
             return False
        
        log(f"Syspect running (PID {p.pid})", GREEN)
        return True
    except Exception as e:
        log(f"Error starting syspect: {e}", RED)
        return False

def start_anomaly_detection(args, unknown_args):
    """Start the python anomaly detection script"""
    cmd = ["sudo", "python3", "./main.py", "--prometheus", "--syspect"] + unknown_args
    
    # Pass --pid if not present in unknown_args (interactive asking or default?)
    # The main.py requires --pid usually for learning/running on a specific process.
    
    if args.pid:
        cmd.extend(["--pid", str(args.pid)])
    
    if args.model:
        cmd.extend(["--model", args.model])
        
    log(f"Starting anomaly detection: {' '.join(cmd)}", GREEN)
    
    try:
        # We run this in foreground generally, or stream output
        # But if we want to manage both, we can Popen it and stream stdout
        p = subprocess.Popen(cmd)
        processes.append(p)
        return p
    except Exception as e:
        log(f"Error starting main.py: {e}", RED)
        return None

def cleanup(signum, frame):
    log("\nStopping all services...", YELLOW)
    for p in processes:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                p.kill()
    log("Shutdown complete.", GREEN)
    sys.exit(0)

def main():
    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    parser = argparse.ArgumentParser(description="Unified eBPF Monitor Wrapper")
    parser.add_argument("--syspect-only", action="store_true", help="Only start syspect")
    parser.add_argument("--start", action="store_true", help="Start all services")
    parser.add_argument("--pid", type=int, help="Target PID for anomaly detection")
    parser.add_argument("--model", type=str, default="model.h5", help="Model file path")
    
    # Capture other args to pass to main.py
    args, unknown = parser.parse_known_args()

    syspect_bin = check_syspect()
    
    if not syspect_bin:
        log("Syspect binary not found! Please build it first.", RED)
        log("Try: cd syspect && cargo build --release", YELLOW)
        # We can offer to build it, but maybe safer to warn first.
        # But if the user just wants to run python part, we can proceed with warning?
        # The request was to "combine" them.
    else:
        start_syspect(syspect_bin)

    if args.syspect_only:
        # Just wait forever until ctrl+c
        signal.pause()
        return

    # Start anomaly detection
    # If no PID is provided and we aren't just starting syspect, main.py might complain or default to 0.
    # main.py defaults PID to 0.
    
    ad_process = start_anomaly_detection(args, unknown)
    
    if ad_process:
        ad_process.wait()
        
    cleanup(None, None)

if __name__ == "__main__":
    main()
