# Recorded units - fuzz_sitemap

All units are pins (hand-built boundary inputs, no crash artifact exists yet).
Byte 0 is the harness selector (`@` = allowed host `example.com`, handler
continues); the rest is the sitemap document.

- `pin_host_suffix_is_foreign`: `example.com.evil` and `example.comevil` share
  the allowed host as a prefix and must be dropped; only `/ok` is kept. A
  prefix-only host compare keeps them and the harness oracle aborts.
- `pin_userinfo_after_query_or_fragment`: an `@` before the first `/`, even
  after `?` or `#`, drops the URL.
- `pin_doctype_inside_comment_refused`: `<!DocType` inside a comment still
  refuses the whole document (DTD), so the handler is never called.
- `pin_decoded_control_byte_dropped`: `&#9;` and `&#127;` decode to control
  bytes and drop their `<loc>`.
