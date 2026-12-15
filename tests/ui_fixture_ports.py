"""A fixture may announce only its own plugin and proxy, never another listener."""
from contextlib import contextmanager
import http.client
import http.server
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

FIXTURE = Path(__file__).with_name('ui_fixture.py')
READY = 'UI fixture ready:'


@contextmanager
def fixture():
    with tempfile.TemporaryFile() as output:
        proc = subprocess.Popen([sys.executable, str(FIXTURE)], stdout=output,
                                stderr=subprocess.STDOUT, start_new_session=True)
        def log():
            return os.pread(output.fileno(), 65536, 0).decode(errors='replace')
        try:
            yield proc, log
        finally:
            # Include a child leaked by a failed fixture, but never another fixture.
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            proc.wait(timeout=8)


class PretendPlugin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_error(405)

    def log_message(self, format, *args):
        pass


class FixturePorts(unittest.TestCase):
    def assert_rejected(self, port):
        with fixture() as (proc, log):
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.fail(f'second fixture did not reject occupied port {port}: {log()}')
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn(READY, log())
            self.assertRegex(log(), rf'port {port}\b')

    def test_second_fixture_names_occupied_proxy_and_leaves_first_running(self):
        with fixture() as (first, log):
            until = time.monotonic() + 15
            while READY not in log():
                self.assertIsNone(first.poll(), log())
                self.assertLess(time.monotonic(), until, log())
                time.sleep(.05)
            self.assert_rejected(18483)
            conn = http.client.HTTPConnection('127.0.0.1', 18483, timeout=1)
            try:
                conn.request('GET', '/plugin.ui/io.github.berzionline.zoraxy.waf/')
                self.assertEqual(conn.getresponse().status, 200)
            finally:
                conn.close()

    def test_another_listener_returning_405_is_not_our_plugin(self):
        with http.server.ThreadingHTTPServer(('127.0.0.1', 18482), PretendPlugin) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                self.assert_rejected(18482)
            finally:
                server.shutdown()
                worker.join()


if __name__ == '__main__':
    unittest.main()
