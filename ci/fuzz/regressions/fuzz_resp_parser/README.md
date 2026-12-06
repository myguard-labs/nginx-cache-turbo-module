# Regression units — fuzz_resp_parser

See [../README.md](../README.md) for the regression corpus contract and how to
add a crash unit.

Holds the recorded signed-overflow crash unit; no other crash has been recorded.

`drain_stream_dribble` is an ordinary pin: its control byte selects one-byte
segments for the fixed successful drain replies and reaches the parity check.
