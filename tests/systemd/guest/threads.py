"""Runs loop.sh from a second thread, after the first one has ended."""

import ctypes
import subprocess
import sys
import threading
import time


def loop():
    subprocess.run(["/opt/torju-test/loop.sh", sys.argv[1]])


threading.Thread(target=loop).start()
time.sleep(0.3)
ctypes.CDLL(None).pthread_exit(None)
