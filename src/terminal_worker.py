#!/usr/bin/env python3
"""Unprivileged PTY worker for one addon-owned reseller terminal session.

The privileged broker creates the Unix listener inside its root-only state
directory and passes the listening descriptor before dropping to the customer
UID. Browser input never reaches this worker without a fresh broker check.
"""

from __future__ import annotations

import base64
import errno
import fcntl
import json
import os
import pty
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import time


MAX_OUTPUT = 256 * 1024
MAX_READ = 24 * 1024
MAX_REQUEST = 16 * 1024
IDLE_SECONDS = 180
LIFETIME_SECONDS = 4 * 60 * 60


def _request(conn):
    conn.settimeout(2)
    data = bytearray()
    while len(data) <= MAX_REQUEST:
        chunk = conn.recv(min(4096, MAX_REQUEST + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        if b'\n' in chunk:
            break
    if len(data) > MAX_REQUEST or not data.endswith(b'\n'):
        raise ValueError('Invalid terminal request.')
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError('Invalid terminal request.')
    return value


def _reply(conn, value):
    conn.sendall(json.dumps(value, separators=(',', ':')).encode('ascii') + b'\n')


def _set_controlling_tty(slave_fd):
    os.setsid()
    fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)


def serve(listener_fd, username, shell, home):
    listener = socket.socket(fileno=listener_fd)
    listener.setblocking(False)
    os.umask(0o077)
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
    environment = {
        'HOME': home, 'USER': username, 'LOGNAME': username,
        'SHELL': shell, 'PWD': home, 'TERM': 'xterm-256color',
        'LANG': 'C.UTF-8', 'PATH': '/usr/local/bin:/usr/bin:/bin',
        'HESTIA': '/usr/local/hestia',
    }
    process = None
    output = bytearray()
    base = 0
    now = time.monotonic()
    started = last_contact = now
    ended = None
    closing = False
    try:
        process = subprocess.Popen([shell], stdin=slave, stdout=slave, stderr=slave,
                                   cwd='.', env=environment, close_fds=True,
                                   preexec_fn=lambda: _set_controlling_tty(slave))
        os.close(slave)
        slave = -1
        sys.stdout.write('READY\n')
        sys.stdout.flush()
        while not closing:
            now = time.monotonic()
            if now - last_contact > IDLE_SECONDS or now - started > LIFETIME_SECONDS:
                break
            if process.poll() is not None and ended is None:
                ended = now
            if ended is not None and now - ended > 30:
                break
            watched = [listener]
            if master >= 0:
                watched.append(master)
            ready, _, _ = select.select(watched, [], [], 0.25)
            if master in ready:
                try:
                    chunk = os.read(master, 16384)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b''
                if chunk:
                    output.extend(chunk)
                    if len(output) > MAX_OUTPUT:
                        excess = len(output) - MAX_OUTPUT
                        del output[:excess]
                        base += excess
                else:
                    os.close(master)
                    master = -1
                    ended = ended or time.monotonic()
            if listener in ready:
                conn, _ = listener.accept()
                with conn:
                    try:
                        request = _request(conn)
                        action = request.get('action')
                        last_contact = time.monotonic()
                        if action == 'read':
                            cursor = request.get('cursor')
                            if type(cursor) is not int or cursor < 0:
                                raise ValueError('Invalid terminal cursor.')
                            lost = cursor < base
                            cursor = max(base, min(cursor, base + len(output)))
                            chunk = bytes(output[cursor - base:cursor - base + MAX_READ])
                            _reply(conn, dict(ok=True, output=base64.b64encode(chunk).decode('ascii'),
                                              cursor=cursor + len(chunk), lost=lost,
                                              done=ended is not None))
                        elif action == 'write':
                            data = request.get('data')
                            if not isinstance(data, str) or len(data.encode('utf-8')) > 4096:
                                raise ValueError('Invalid terminal input.')
                            if ended is not None or master < 0:
                                raise ValueError('Terminal has exited.')
                            encoded = data.encode('utf-8')
                            while encoded:
                                encoded = encoded[os.write(master, encoded):]
                            _reply(conn, dict(ok=True))
                        elif action == 'resize':
                            rows, cols = request.get('rows'), request.get('cols')
                            if (type(rows) is not int or type(cols) is not int or
                                not 10 <= rows <= 200 or not 20 <= cols <= 300):
                                raise ValueError('Invalid terminal size.')
                            if master >= 0 and ended is None:
                                fcntl.ioctl(master, termios.TIOCSWINSZ,
                                            struct.pack('HHHH', rows, cols, 0, 0))
                                os.killpg(process.pid, signal.SIGWINCH)
                            _reply(conn, dict(ok=True))
                        elif action == 'close':
                            _reply(conn, dict(ok=True))
                            closing = True
                        else:
                            raise ValueError('Invalid terminal action.')
                    except (ValueError, json.JSONDecodeError, UnicodeError, OSError):
                        _reply(conn, dict(ok=False, error='Terminal request was refused.'))
    finally:
        listener.close()
        if slave >= 0:
            os.close(slave)
        if master >= 0:
            os.close(master)
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGHUP)
                process.wait(timeout=1)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=2)


def main():
    if len(sys.argv) != 6:
        return 2
    session_id = sys.argv[1]
    listener_fd = int(sys.argv[2])
    username, shell, home = sys.argv[3:]
    if (os.geteuid() == 0 or not re.fullmatch(r'[a-f0-9]{32}', session_id) or
        not username or not shell.startswith('/') or not os.path.isabs(home)):
        return 2
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    serve(listener_fd, username, shell, home)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
