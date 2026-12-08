"""The terminal PTY and listener must stay inside the customer's UID boundary."""

import base64
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                     'Root Linux UID boundary required')
class TerminalWorkerTests(unittest.TestCase):
    def test_customer_uid_pty_and_root_only_listener(self):
        import pwd

        account = pwd.getpwnam('nobody')
        worker = Path(__file__).resolve().parents[1] / 'src/terminal_worker.py'
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'terminal_worker.py'
            shutil.copy2(worker, source)
            Path(folder).chmod(0o755)
            private = Path(folder) / 'private'
            private.mkdir(mode=0o700)
            path = private / 'terminal.sock'
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            listener.listen(2)
            path.chmod(0o600)

            def drop():
                os.initgroups('nobody', account.pw_gid)
                os.setgid(account.pw_gid)
                os.setuid(account.pw_uid)

            process = subprocess.Popen(['/usr/bin/python3', '-I', str(source),
                                        'a' * 32, str(listener.fileno()), 'nobody',
                                        '/bin/sh', '/tmp'],
                                       pass_fds=(listener.fileno(),), preexec_fn=drop,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, start_new_session=True,
                                       cwd='/tmp')
            listener.close()
            try:
                ready, _, _ = select.select([process.stdout], [], [], 10)
                self.assertTrue(ready)
                ready_line = process.stdout.readline()
                if ready_line != b'READY\n':
                    process.wait(timeout=5)
                    self.fail('Worker did not start: ' + process.stderr.read().decode(errors='replace'))
                refused = subprocess.run(['/usr/bin/python3', '-c',
                    'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])',
                    str(path)], preexec_fn=drop, capture_output=True, timeout=5)
                self.assertNotEqual(refused.returncode, 0)

                def call(request):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                        peer.settimeout(3)
                        peer.connect(str(path))
                        peer.sendall(json.dumps(request).encode() + b'\n')
                        response = bytearray()
                        while not response.endswith(b'\n'):
                            response.extend(peer.recv(4096))
                        return json.loads(response)

                self.assertTrue(call(dict(action='resize', rows=30, cols=100))['ok'])
                self.assertTrue(call(dict(action='write',
                                          data='printf "WORKER_UID_%s\\n" "$(id -u)"\n'))['ok'])
                cursor = 0
                output = bytearray()
                for _ in range(50):
                    result = call(dict(action='read', cursor=cursor))
                    self.assertTrue(result['ok'])
                    cursor = result['cursor']
                    output.extend(base64.b64decode(result['output']))
                    if ('WORKER_UID_' + str(account.pw_uid)).encode() in output:
                        break
                    time.sleep(.1)
                else:
                    self.fail('PTY did not run under the customer UID')
                self.assertFalse(call(dict(action='write', data='x' * 4097))['ok'])
                self.assertTrue(call(dict(action='close'))['ok'])
                self.assertEqual(process.wait(timeout=5), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                process.stdout.close()
                process.stderr.close()


if __name__ == '__main__':
    unittest.main()
