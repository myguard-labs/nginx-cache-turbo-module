"""The origin fixture's deception body keys on the URL path, not the query.

HG-DECEPT-SUFFIX serves a private body only on `/account/profile/` routes. A
query string that merely contains that text on an unrelated route must keep
the ordinary body, so a static control cannot be turned dynamic by accident.
Loopback only; the Origin runs on a free kernel-chosen port and is stopped.
"""

import http.client
import pathlib
import socket
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO / "ci" / "tools"))

from origin import Origin


class DeceptionRouteTests(unittest.TestCase):
    def setUp(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.origin = Origin(port)
        self.origin.start()
        self.addCleanup(self.origin.stop)

    def _get(self, target: str) -> bytes:
        conn = http.client.HTTPConnection("127.0.0.1", self.origin.port, timeout=5)
        try:
            conn.request("GET", target, headers={"Authorization": "tok"})
            return conn.getresponse().read()
        finally:
            conn.close()

    def test_profile_path_gets_private_body(self) -> None:
        body = self._get("/decept-ctl/account/profile/x.css")
        self.assertIn(b"VICTIM-PRIVATE-PROFILE principal=tok", body)

    def test_query_text_on_other_route_keeps_ordinary_body(self) -> None:
        body = self._get("/static/app.css?next=/account/profile/")
        self.assertNotIn(b"VICTIM-PRIVATE-PROFILE", body)


if __name__ == "__main__":
    unittest.main()
