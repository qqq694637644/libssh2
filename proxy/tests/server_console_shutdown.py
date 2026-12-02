import ctypes
import pathlib
import socket
import subprocess
import sys
import tempfile
import time


CTRL_C_EVENT = 0
TOKEN = "0123456789abcdefghijklmnopqrstuvwxyzABCD"


def reserve_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: server_console_shutdown.py <server.exe>")

    server = pathlib.Path(sys.argv[1]).resolve()
    if not server.is_file():
        raise SystemExit(f"server executable not found: {server}")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handler_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)
    kernel32.SetConsoleCtrlHandler.restype = ctypes.c_bool
    kernel32.GenerateConsoleCtrlEvent.argtypes = [ctypes.c_uint, ctypes.c_uint]
    kernel32.GenerateConsoleCtrlEvent.restype = ctypes.c_bool

    # Use a dedicated real Win32 console so the test is independent of the
    # shell/runner's own console-control configuration.
    kernel32.FreeConsole()
    if not kernel32.AllocConsole():
        raise OSError(ctypes.get_last_error(), "AllocConsole failed")
    if not kernel32.SetConsoleCtrlHandler(None, False):
        raise OSError(ctypes.get_last_error(), "cannot enable Ctrl+C")

    @handler_type
    def keep_test_process_alive(_event):
        return True

    if not kernel32.SetConsoleCtrlHandler(keep_test_process_alive, True):
        raise OSError(ctypes.get_last_error(),
                      "cannot register test console handler")

    relay_port = reserve_port()
    target_port = reserve_port()

    with tempfile.TemporaryDirectory(prefix="proxy-console-stop-") as temp:
        config = pathlib.Path(temp) / "server.ini"
        config.write_text(
            "[auth]\n"
            f"token={TOKEN}\n\n"
            "[network]\n"
            "address=127.0.0.1\n"
            f"port={relay_port}\n\n"
            "[mappings]\n"
            f"alpha={target_port}\n\n"
            "[heartbeat]\n"
            "interval=5\n"
            "timeout=15\n",
            encoding="ascii",
        )

        process = subprocess.Popen(
            [str(server), str(config)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        stalled = None
        try:
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    out, err = process.communicate()
                    raise RuntimeError(
                        f"server exited before Ctrl+C: rc={process.returncode} "
                        f"stdout={out!r} stderr={err!r}"
                    )
                try:
                    stalled = socket.create_connection(
                        ("127.0.0.1", relay_port), timeout=0.2
                    )
                    break
                except OSError:
                    time.sleep(0.05)
            if stalled is None:
                raise RuntimeError("server did not start listening")

            # Leave one accepted TCP connection stalled before SSH key
            # exchange. This verifies both the listener and worker shutdown
            # paths, not only an idle process.
            time.sleep(0.15)
            started = time.monotonic()
            if not kernel32.GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0):
                raise OSError(ctypes.get_last_error(),
                              "GenerateConsoleCtrlEvent failed")
            try:
                out, err = process.communicate(timeout=4.0)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError("server did not exit after Ctrl+C") from exc

            elapsed = time.monotonic() - started
            if process.returncode != 0:
                raise RuntimeError(
                    f"server Ctrl+C exit code={process.returncode}: {err}"
                )
            if "server stopping..." not in err or "server stopped" not in err:
                raise RuntimeError(
                    f"graceful shutdown markers missing: stderr={err!r}"
                )
            print(f"PASS server Ctrl+C graceful shutdown in {elapsed:.3f}s")
        finally:
            if stalled is not None:
                stalled.close()
            if process.poll() is None:
                process.kill()
                process.wait()


if __name__ == "__main__":
    main()
