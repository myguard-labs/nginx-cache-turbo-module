"""Regression controls for the drop-reply fixture's listener teardown."""

import errno
import socket
import sys
import threading
import unittest
from contextlib import suppress
from pathlib import Path
from unittest.mock import Mock, call

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from test_runtime_base import DropReplyMemcached


class AcceptBorrow:
    def __init__(self, listener, borrowed):
        self.shutdown = listener.shutdown
        self.close = listener.close
        self.borrowed = borrowed
        self.entered = threading.Event()

    def accept(self):
        # Model the kernel's reference during a blocking accept. The dup
        # pins the real listener even if stop runs before the syscall starts.
        with self.borrowed:
            self.entered.set()
            return self.borrowed.accept()


class DropReplyMemcachedStopTest(unittest.TestCase):
    def test_stop_releases_port_with_accept_outstanding(self):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            address = listener.getsockname()

            with listener.dup() as borrowed, socket.socket() as replacement:
                replacement.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                with self.assertRaises(OSError) as exc:
                    replacement.bind(address)
                self.assertEqual(exc.exception.errno, errno.EADDRINUSE)

                peer = DropReplyMemcached(address[1])
                peer._sock = accept = AcceptBorrow(listener, borrowed)
                peer._running = True
                peer._thread = thread = threading.Thread(target=peer._accept_loop, daemon=True)
                thread.start()
                try:
                    self.assertTrue(accept.entered.wait(timeout=5), "accept did not borrow the listener")
                    peer.stop()
                    replacement.bind(address)
                    self.assertFalse(thread.is_alive())
                    self.assertEqual(listener.fileno(), -1)
                finally:
                    # Wake and join even when the close-only baseline fails to bind.
                    with suppress(OSError):
                        borrowed.shutdown(socket.SHUT_RDWR)
                    thread.join(timeout=5)

    def test_stop_closes_listener_when_shutdown_raises(self):
        peer = DropReplyMemcached(0)
        listener = Mock(spec=socket.socket)
        listener.shutdown.side_effect = OSError(errno.ENOTCONN, "not connected")
        peer._sock = listener
        peer._running = True

        peer.stop()
        peer.stop()

        self.assertEqual(listener.mock_calls, [call.shutdown(socket.SHUT_RDWR), call.close()])
        self.assertIsNone(peer._sock)
        self.assertFalse(peer._running)
