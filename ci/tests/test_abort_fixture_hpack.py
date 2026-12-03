"""Self-test: the abort fixture's HPACK literal encoder
(ci/tools/abort_fixture.py `_hpack_literal`).  The hook's shard tmp path makes
the :path value longer than 126 bytes, which a single length byte cannot
carry (RFC 7541 5.1)."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import abort_fixture as af


def _decode_int(buf: bytes, pos: int, prefix: int) -> tuple[int, int]:
    """Independent RFC 7541 5.1 decoder (value, next position)."""
    top = (1 << prefix) - 1
    value = buf[pos] & top
    pos += 1
    if value < top:
        return value, pos
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        value += (b & 0x7f) << shift
        shift += 7
        if not b & 0x80:
            return value, pos


def _decode_literal(buf: bytes) -> tuple[int, bytes]:
    assert buf[0] & 0xf0 == 0x00           # literal without indexing
    name, pos = _decode_int(buf, 0, 4)
    assert not buf[pos] & 0x80             # H=0: not Huffman coded
    n, pos = _decode_int(buf, pos, 7)
    assert len(buf) == pos + n
    return name, buf[pos:pos + n]


@pytest.mark.parametrize(("length", "len_bytes"), [
    (0, b"\x00"),
    (1, b"\x01"),
    (126, b"\x7e"),                  # last single-byte length
    (127, b"\x7f\x00"),              # first multi-byte length
    (128, b"\x7f\x01"),
    (139, b"\x7f\x0c"),              # the hook's tmp-path :path
    (254, b"\x7f\x7f"),
    (255, b"\x7f\x80\x01"),
    (300, b"\x7f\xad\x01"),
    (1000, b"\x7f\xe9\x06"),
])
def test_value_length_is_rfc7541_integer(length: int, len_bytes: bytes) -> None:
    value = b"a" * length
    got = af._hpack_literal(4, value)
    assert got == b"\x04" + len_bytes + value
    assert _decode_literal(got) == (4, value)


@pytest.mark.parametrize(("index", "idx_bytes"), [
    (1, b"\x01"),
    (4, b"\x04"),
    (14, b"\x0e"),                   # last single-byte name index
    (15, b"\x0f\x00"),               # first multi-byte name index
    (16, b"\x0f\x01"),
    (61, b"\x0f\x2e"),               # end of the static table
])
def test_name_index_is_rfc7541_integer(index: int, idx_bytes: bytes) -> None:
    got = af._hpack_literal(index, b"xyz")
    assert got == idx_bytes + b"\x03xyz"
    assert _decode_literal(got) == (index, b"xyz")


def test_short_values_keep_the_two_byte_header() -> None:
    assert af._hpack_literal(4, b"/p") == b"\x04\x02/p"
    assert af._hpack_literal(1, b"abort-fixture") == b"\x01\x0dabort-fixture"
