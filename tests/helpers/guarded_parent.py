"""
Test helper: behaves like the server w.r.t. child processes.

Usage: python guarded_parent.py <app_dir> <job|nojob> <register|noregister>
Prints the child PID on stdout, then blocks until killed or signalled.
"""
import subprocess
import sys
import time

app_dir, job_mode, reg_mode = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, app_dir)
import process_guard  # noqa: E402

if job_mode == "job":
    ok = process_guard.enable_kill_children_on_exit()
    if process_guard.IS_WINDOWS and not ok:
        print("JOB_FAILED", flush=True)
        sys.exit(3)
process_guard.install_shutdown_signal_handlers()

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
if reg_mode == "register":
    process_guard.register_child(child)
try:
    # Publish the PID inside the try: the test sends SIGTERM as soon as it reads
    # this line, and the handler raises KeyboardInterrupt, which must be caught.
    print(child.pid, flush=True)
    while True:
        time.sleep(0.2)
except KeyboardInterrupt:
    process_guard.terminate_children()
    sys.exit(0)
