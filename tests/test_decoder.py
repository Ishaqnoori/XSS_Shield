"""
Decoder checks: every obfuscation trick must decode, normal text must not be flagged as encoded.

Run:  python tests/test_decoder.py      (no model or server needed, under a second)
"""
from support import case, finish   # also sets the import paths and a UTF-8 safe console
from decoder import decode_info   # noqa: E402

DECODES = [  # (encoded input, text that must appear after decoding)
    ("%3Cscript%3E", "<script>"), ("%253Cimg%2520src%253Dx%253E", "<img src=x>"),
    ("%u003Cscript%u003E", "<script>"), ("%C0%BCscript%C0%BE", "<script>"),
    ("&#60;svg&#62;", "<svg>"), ("&#x3C;img&#x3E;", "<img>"), ("&#0000060script", "<script"),
    ("javascript&colon;alert&lpar;1&rpar;", "javascript:alert(1)"), ("\\u003cscript\\u003e", "<script>"),
    ("\\u{3c}img\\u{3e}", "<img>"), ("\\x3cscript\\x3e", "<script>"), ("\\74script\\76", "<script>"),
    ("\\3c script\\3e ", "<script>"), ("+ADw-script+AD4-", "<script>"),
    ("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", "<script>alert(1)</script>"),
    ("eval(atob('YWxlcnQoMSk='))", "eval('alert(1)')"),
    ("String.fromCharCode(97,108,101,114,116,40,49,41)", "'alert(1)'"),
    ("top['al'+'ert'](1)", "top['alert'](1)"), ("＜script＞", "<script>"),
    ("<scr/**/ipt>", "<script>"), ("java\tscript:alert(1)", "javascript:alert(1)"),
    ("%26%2360%3Bscript%26%2362%3B", "<script>"),
]
NOT_ENCODED = ["hello world", "price is 20 + tax", "C++ and C# &copy; 2024", "q=red%20shoes&page=2",
               "total = a + b;", "<b>bold</b>"]


def main():
    for raw, want in DECODES:
        d = decode_info(raw)["decoded"]
        case(f"decode   {raw[:40]!r:44} -> {d[:40]!r}", want in d)
    for raw in NOT_ENCODED:
        case(f"normal   {raw!r}", not decode_info(raw)["encoded"])
    # decoded text must ALWAYS be valid Unicode (pandas 3 + pyarrow, SQLite and UTF-8 files reject lone surrogates)
    SURROGATES = [("\\ud800x", "\ufffdx"), ("\\ud83d\\ude00", "\U0001F600"), ("\\udc00\\ud800", "\ufffd\ufffd"),
                  ("%ED%A0%80", "\ufffd"), ("&#xD800;", "\ufffd"), ("'\\uD800'+'y'", "\ufffd")]
    for raw, want in SURROGATES:
        d = decode_info(raw)["decoded"]
        try:
            d.encode("utf-8"); valid = True
        except UnicodeEncodeError:
            valid = False
        case(f"unicode  {raw!r:44} -> {d!r}", valid and want in d)
    finish()


if __name__ == "__main__":
    main()
