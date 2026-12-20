"""Disposable real PostgreSQL for F0 tests. The listener binds to loopback only."""

import os
import secrets
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import psycopg
from psycopg.conninfo import make_conninfo


@contextmanager
def isolated_postgres(bin_directory: str):
    bin_path = Path(bin_directory).resolve()
    suffix = ".exe" if os.name == "nt" else ""
    initdb = bin_path / f"initdb{suffix}"
    postgres = bin_path / f"postgres{suffix}"
    pg_ctl = bin_path / f"pg_ctl{suffix}"
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    # Keep generated credentials, logs and cluster files inside the ignored venv.
    scratch = Path(__file__).resolve().parents[2] / ".venv"
    with TemporaryDirectory(prefix="scard-h02-test-", dir=scratch) as temporary:
        root = Path(temporary)
        data = root / "data"
        pwfile = root / "password"
        password = secrets.token_urlsafe(32)
        pwfile.write_text(password + "\n", encoding="ascii")
        try:
            initialization = subprocess.run(
                [
                    initdb, "-D", data, "--username=scard_fixture", "--auth=scram-sha-256",
                    f"--pwfile={pwfile}", "--encoding=UTF8", "--no-locale",
                ],
                capture_output=True, text=True, timeout=35, creationflags=flags,
            )
            if initialization.returncode:
                raise RuntimeError(initialization.stderr)
        finally:
            pwfile.unlink()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        dsn = make_conninfo(
            host="127.0.0.1", port=port, user="scard_fixture", password=password,
            dbname="postgres", connect_timeout=2,
        )
        log_path = root / "postgres.log"
        with log_path.open("wb") as log:
            server = subprocess.Popen(
                [postgres, "-D", data, "-h", "127.0.0.1", "-p", str(port), "-k", ""],
                stdout=log, stderr=subprocess.STDOUT, creationflags=flags,
            )
            try:
                for _ in range(80):
                    if server.poll() is not None:
                        raise RuntimeError(log_path.read_text(encoding="utf-8", errors="replace"))
                    try:
                        psycopg.connect(dsn).close()
                    except psycopg.OperationalError:
                        time.sleep(0.1)
                    else:
                        break
                else:
                    raise RuntimeError("Isolated PostgreSQL did not become ready")
                yield dsn
            finally:
                if server.poll() is None:
                    result = subprocess.run(
                        [pg_ctl, "-D", data, "-m", "fast", "-t", "10", "stop"],
                        capture_output=True, timeout=15, creationflags=flags,
                    )
                    if result.returncode and server.poll() is None:
                        server.terminate()
                    server.wait(timeout=10)

