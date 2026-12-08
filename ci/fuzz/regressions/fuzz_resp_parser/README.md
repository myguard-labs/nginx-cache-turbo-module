# Regression units — fuzz_resp_parser

See [../README.md](../README.md) for the regression corpus contract and how to
add a crash unit.

Holds the recorded signed-overflow crash unit and one oracle crash unit,
`preamble_ok_split_before_trailer` (a copy of corpus seed 65): its control
byte cuts `+OK\r\n+OK\r\n` after the first reply, so the split preamble run
succeeds before the trailer arrives while the whole-buffer run refuses it as
unsolicited bytes. Streaming oracle (b) once required the two verdicts to be
equal and trapped on this legitimate difference.

`drain_stream_dribble` is an ordinary pin: its control byte selects one-byte
segments for the fixed successful drain replies and reaches the parity check.
