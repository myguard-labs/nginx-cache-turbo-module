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
- `pin_start_tag_slash_junk_refused`: `<loc/junk>` (an unquoted `/` after the
  element name that is not the `/` of `/>`) refuses the whole document
  (MALFORMED), so the handler is never called, not even for the earlier `/ok`
  (WS-EXTRACTOR-STARTTAG-STRICT). The harness oracle does not distinguish
  this refusal from acceptance; `test_sitemap.c` `test_start_tag` pins the
  result code, this unit guards the new branch under ASan/UBSan.
- `pin_start_tag_slash_at_eof`: a start tag whose last input byte is the
  unquoted `/`; the `/>` look-ahead must not read past the exact-sized buffer.
- `pin_start_tag_attr_no_value_refused`: `<loc a=>` (an attribute with `=`
  but no quoted value) refuses the whole document (MALFORMED), so the
  handler is never called, not even for the earlier `/ok`
  (WS-EXTRACTOR-ATTR-GRAMMAR: after the element name a start tag must be
  `(S Name S? '=' S? AttValue)* S? ('>' | '/>')`). As with the slash pin,
  `test_sitemap.c` `test_start_tag` pins the result code; this unit guards
  the attribute scan under ASan/UBSan.
- `pin_start_tag_attr_eof_after_eq`: a start tag whose last input byte is the
  `=` of an attribute; the scan for whitespace and the opening quote after
  `=` must not read past the exact-sized buffer.
- `pin_start_tag_name_eq_refused`: `<loc="x">` with a matching `</loc="x">`
  (`=` right after the element name, no whitespace before it) refuses the
  whole document (MALFORMED), so the handler is never called, not even for
  the earlier `/ok` (WS-EXTRACTOR-NAME-GRAMMAR: the element name ends at
  `=` and quotes, and the attribute grammar then requires whitespace before
  an attribute). Before, the name swallowed `="x"` and the element was
  skipped as unknown. As with the attribute pins, `test_sitemap.c`
  `test_start_tag` pins the result code; this unit guards the name scan
  under ASan/UBSan.
