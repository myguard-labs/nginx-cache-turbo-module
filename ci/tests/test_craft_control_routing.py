# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Exercise the Craft guide's location selection with ordinary filesystem routes.

Only cache/FastCGI plumbing is replaced: the PHP location reports its selected
URI and args. This checks routing, not PHP execution or Cache Turbo behavior.
"""

import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/craft.md"
FIXTURE = Path(__file__).with_name("fixtures") / "craft_control_routes.json"
NGINX = os.environ.get("CT_CRAFT_CONTROL_NGINX") or shutil.which("nginx")


def routing_locations(document):
    """Keep the guide's location patterns, ordering and try_files verbatim."""
    blocks = re.findall(r"^        location [^\n]+\{\n.*?^        }",
                        document, re.MULTILINE | re.DOTALL)
    if len(blocks) != 3:
        raise ValueError(f"expected three Craft locations, found {len(blocks)}")
    locations = "\n".join(blocks)
    locations = re.sub(
        r"^\s*(?:cache_turbo\w*|include|fastcgi_\w+)\s+[^;]+;[^\n]*\n",
        "", locations, flags=re.MULTILINE)
    php = r"location ~ \.php$ {"
    if locations.count(php) != 1:
        raise ValueError("expected one Craft PHP handler")
    return locations.replace(php, php + '\n            return 200 "$uri|$args";')


@contextmanager
def running_routes(locations, fixture):
    with tempfile.TemporaryDirectory(prefix="ct-craft-control-", dir="/tmp") as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        web = root / "web"
        web.mkdir()
        for name in fixture["directories"]:
            (web / name).mkdir(parents=True, exist_ok=True)
        for name, body in fixture["files"].items():
            target = web / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="ascii")
        listener = root / "http.sock"
        config = root / "nginx.conf"
        config.write_text(
            f"daemon off;\nmaster_process off;\npid {root}/nginx.pid;\n"
            f"error_log {root}/error.log notice;\nevents {{}}\nhttp {{\n"
            f"access_log off;\nclient_body_temp_path {root}/client_body;\n"
            f"fastcgi_temp_path {root}/fastcgi;\nproxy_temp_path {root}/proxy;\n"
            f"uwsgi_temp_path {root}/uwsgi;\nscgi_temp_path {root}/scgi;\n"
            f"server {{ listen unix:{listener}; server_name localhost;\n"
            f"root {web};\n{locations}\n}}\n}}\n", encoding="ascii")
        checked = subprocess.run(
            [NGINX, "-t", "-p", tmp, "-c", str(config)],
            capture_output=True, text=True, check=False)
        if checked.returncode:
            raise AssertionError(checked.stderr)
        with (root / "process.log").open("w+") as log:
            process = subprocess.Popen(
                [NGINX, "-p", tmp, "-c", str(config)], stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 5
                while process.poll() is None and time.monotonic() < deadline:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                        probe.settimeout(0.1)
                        if probe.connect_ex(str(listener)) == 0:
                            break
                    time.sleep(0.01)
                else:
                    log.seek(0)
                    raise AssertionError("nginx did not start: " + log.read())
                yield listener
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def request(listener, path):
    connection = http.client.HTTPConnection("localhost", timeout=3)
    try:
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.settimeout(3)
        connection.sock.connect(str(listener))
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.read().decode("ascii"), response.getheader("Location")
    finally:
        connection.close()


class CraftControlExtraction(unittest.TestCase):
    def test_missing_locations_fail_explicitly(self):
        with self.assertRaisesRegex(ValueError, "expected three Craft locations"):
            routing_locations("")

    def test_missing_php_handler_fails_explicitly(self):
        with self.assertRaisesRegex(ValueError, "expected one Craft PHP handler"):
            routing_locations(DOC.read_text().replace(r"location ~ \.php$", "location /php"))


class CraftControlRouting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not NGINX:
            raise RuntimeError("nginx is required for Craft routing runtime controls")
        cls.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        cls.document = DOC.read_text(encoding="utf-8")

    def check_case(self, listener, case):
        status, body, location = request(listener, case["path"])
        self.assertEqual(status, case["status"], case["path"])
        if "body" in case:
            self.assertEqual(body, case["body"], case["path"])
        if "location" in case:
            self.assertEqual(location, case["location"], case["path"])

    def test_documented_routes(self):
        with running_routes(routing_locations(self.document), self.fixture) as listener:
            for case in self.fixture["cases"]:
                with self.subTest(path=case["path"]):
                    self.check_case(listener, case)

    def test_directory_candidate_control_is_detected(self):
        original = "try_files $uri /index.php?$query_string;"
        self.assertEqual(self.document.count(original), 1)
        changed = self.document.replace(original, "try_files $uri $uri/ /index.php?$query_string;")
        with running_routes(routing_locations(changed), self.fixture) as listener:
            case = next(c for c in self.fixture["cases"] if c["path"] == "/admin")
            with self.assertRaisesRegex(AssertionError, "301 != 200"):
                self.check_case(listener, case)

    def test_query_loss_control_is_detected(self):
        changed = self.document.replace("/index.php?$query_string;", "/index.php;")
        with running_routes(routing_locations(changed), self.fixture) as listener:
            case = next(c for c in self.fixture["cases"] if c["path"] == "/admin?page=2&sort=title")
            status, body, _ = request(listener, case["path"])
            self.assertEqual(status, 200)
            self.assertEqual(body, "/index.php|")
            with self.assertRaisesRegex(AssertionError, "page=2&sort=title"):
                self.check_case(listener, case)

    def test_segment_boundary_control_is_detected(self):
        changed = self.document.replace("(?:/|$) {", " {")
        self.assertNotEqual(changed, self.document)
        with running_routes(routing_locations(changed), self.fixture) as listener:
            case = next(c for c in self.fixture["cases"] if c["path"] == "/administrator")
            with self.assertRaisesRegex(AssertionError, "200 != 301"):
                self.check_case(listener, case)

    def test_php_precedence_control_is_detected(self):
        locations = routing_locations(self.document)
        blocks = re.findall(r"^        location [^\n]+\{\n.*?^        }",
                            locations, re.MULTILINE | re.DOTALL)
        self.assertEqual(len(blocks), 3)
        changed = "\n".join((blocks[0], blocks[2], blocks[1]))
        with running_routes(changed, self.fixture) as listener:
            case = next(c for c in self.fixture["cases"]
                        if c["path"] == "/admin/report.php?view=full")
            with self.assertRaisesRegex(AssertionError, "php-file-marker"):
                self.check_case(listener, case)


class CraftControlDependency(unittest.TestCase):
    def test_missing_nginx_fails_explicitly(self):
        with (patch(f"{__name__}.NGINX", None),
              self.assertRaisesRegex(RuntimeError, "nginx is required")):
            CraftControlRouting.setUpClass()


if __name__ == "__main__":
    unittest.main()
