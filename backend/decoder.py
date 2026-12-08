"""
Decode-aware preprocessing: reveal code that an attacker hid with encoding.

Each round reverses every layer it finds, and rounds repeat until nothing
changes (max 5), so stacked encodings like URL(entity(JS-escape)) unwrap fully.

  url        %3C   double %253C   IIS-style %u003C   overlong UTF-8 %C0%BC
  entity     &lt;  &#60;  &#x3C;  &#0000060  &#60 (no ;)  &colon; &lpar; ...
  js_escape  \\x3c  \\u003c  \\u{3c}  octal \\74
  css_escape \\3c followed by a space
  utf7       +ADw-script+AD4-
  base64     data:...;base64,XXXX   and   atob('XXXX')
  charcode   String.fromCharCode(60,115,99,...)
  concat     'al'+'ert'  ->  'alert'
Then a clean-up pass (not counted as decoding):
  fullwidth ＜ -> < (NFKC), /* comments */ inside code, null bytes,
  tabs/newlines hidden inside "javascript:".

Self-test:  python decoder.py
"""
import base64
import codecs
import html
import re
import unicodedata
import urllib.parse

MAX_ROUNDS = 5
MAX_LEN = 100_000               # longer input: only the first part is decoded (speed guard)

_OVERLONG = re.compile(r"%(?:C0|c0)%(?:BC|bc|BE|be|A2|a2|A7|a7)|%(?:E0|e0)%80%(?:BC|bc|BE|be)")
_OVERLONG_MAP = {"bc": "<", "be": ">", "a2": '"', "a7": "'"}
_PCT_U = re.compile(r"%u([0-9a-fA-F]{4})")
_PCT = re.compile(r"%[0-9a-fA-F]{2}")
_JS_UNI = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})")
_JS_HEX = re.compile(r"\\x([0-9a-fA-F]{2})")
_JS_OCT = re.compile(r"\\([0-3]?[0-7]{1,2})")
_CSS = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t]")
_UTF7 = re.compile(r"\+[A-Za-z0-9/]{2,}-")
_DATA_B64 = re.compile(r"(data:[^,;\s]*;base64,)([A-Za-z0-9+/]{8,}={0,2})", re.I)
_ATOB = re.compile(r"atob\s*\(\s*(['\"`])([A-Za-z0-9+/]{4,}={0,2})\1\s*\)", re.I)
_CHARCODE = re.compile(r"String\.fromCharCode\s*\(\s*([0-9xXa-fA-F,\s]+?)\s*\)", re.I)
_CONCAT = re.compile(r"(['\"])([^'\"\\\n]{0,200})\1\s*\+\s*(['\"])([^'\"\\\n]{0,200})\3")
_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_PROTO_WS = re.compile(r"j[\s\x00]*a[\s\x00]*v[\s\x00]*a[\s\x00]*s[\s\x00]*c[\s\x00]*r[\s\x00]*i[\s\x00]*p[\s\x00]*t[\s\x00]*:", re.I)

# Text counts as deliberately ENCODED only if decoding revealed code characters that were
# hidden before. "red%20shoes" or "&copy; 2024" decode too, but reveal nothing, so they are not.
CODE_CHARS = "<>\"'`()"


def _chr(code):
    return chr(code) if 0 < code <= 0x10FFFF else ""


def _b64(s):
    try:
        out = base64.b64decode(s + "=" * (-len(s) % 4), validate=True).decode("utf-8")
    except Exception:
        return None
    return out if out.isprintable() or "\n" in out else None


def _url(s):
    if "%" not in s:
        return s
    s = _OVERLONG.sub(lambda m: _OVERLONG_MAP[m.group(0)[-2:].lower()], s)
    s = _PCT_U.sub(lambda m: _chr(int(m.group(1), 16)), s)
    return urllib.parse.unquote(s) if _PCT.search(s) else s       # '+' is kept: it is code in JS


def _entity(s):
    return html.unescape(s) if "&" in s else s


def _js_escape(s):
    if "\\" not in s:
        return s
    s = _JS_UNI.sub(lambda m: _chr(int(m.group(1) or m.group(2), 16)), s)
    s = _JS_HEX.sub(lambda m: _chr(int(m.group(1), 16)), s)
    return _JS_OCT.sub(lambda m: _chr(int(m.group(1), 8)), s)


def _css_escape(s):
    return _CSS.sub(lambda m: _chr(int(m.group(1), 16)), s) if "\\" in s else s


def _utf7(s):
    if "+" not in s:
        return s
    def dec(m):
        try:
            out = codecs.decode(m.group(0).encode("ascii"), "utf-7")
        except Exception:
            return m.group(0)
        return out if any(c in out for c in "<>\"'()=") else m.group(0)   # only if it reveals code
    return _UTF7.sub(dec, s)


def _base64(s):
    if "base64" not in s.lower() and "atob" not in s.lower():
        return s
    s = _DATA_B64.sub(lambda m: m.group(1) + (_b64(m.group(2)) or m.group(2)), s)
    return _ATOB.sub(lambda m: (lambda d: f"{m.group(1)}{d}{m.group(1)}" if d is not None else m.group(0))(_b64(m.group(2))), s)


def _charcode(s):
    def dec(m):
        try:
            codes = [int(x, 0) for x in m.group(1).replace(" ", "").split(",") if x]
        except ValueError:
            return m.group(0)
        return "'" + "".join(_chr(c) for c in codes) + "'"
    return _CHARCODE.sub(dec, s) if "charcode" in s.lower() else s


def _concat(s):
    return _CONCAT.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), s) if "+" in s else s


STEPS = [("url", _url), ("entity", _entity), ("css_escape", _css_escape), ("js_escape", _js_escape),
         ("utf7", _utf7), ("base64", _base64), ("charcode", _charcode), ("concat", _concat)]


def _cleanup(s):
    s = unicodedata.normalize("NFKC", s)
    s = _COMMENT.sub("", s)
    s = _PROTO_WS.sub("javascript:", s)
    return s.replace("\x00", "")


_SURROGATE = re.compile("[\ud800-\udfff]")


def valid_text(s):
    """Make text valid Unicode: a UTF-16 surrogate PAIR (e.g. from \\ud83d\\ude00) becomes the real
    character, as in JavaScript; a LONE surrogate becomes U+FFFD. Without this, decoded text could not
    be stored by pyarrow (pandas 3), SQLite or written as UTF-8."""
    return s.encode("utf-16", "surrogatepass").decode("utf-16", "replace") if _SURROGATE.search(s) else s


def decode_info(text):
    """{'decoded': str, 'layers': rounds that changed the text, 'methods': [...], 'encoded': bool}"""
    raw = str(text)
    cur, tail = raw[:MAX_LEN], raw[MAX_LEN:]
    layers, methods = 0, []
    for _ in range(MAX_ROUNDS):
        start = cur
        for name, fn in STEPS:
            nxt = fn(cur)
            if nxt != cur:
                cur = nxt
                if name not in methods:
                    methods.append(name)
        if cur == start:
            break
        layers += 1
    revealed = sum(cur.count(c) for c in CODE_CHARS) > sum(raw[:MAX_LEN].count(c) for c in CODE_CHARS)
    return {"decoded": valid_text(_cleanup(cur) + tail), "layers": layers, "methods": methods,
            "encoded": revealed and methods != ["concat"]}


_PCT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_CHARREF = re.compile(r"&#(\d{1,8});|&#[xX]([0-9A-Fa-f]{1,6});|&([A-Za-z][A-Za-z0-9]{1,31});")


def _url_strict(s):
    """Percent-encoding, strictly: a run of %XX bytes is decoded only if it is VALID UTF-8.
    Invalid bytes are left exactly as they are (never turned into a replacement character)."""
    def dec(m):
        try:
            return bytes.fromhex(m.group(0).replace("%", "")).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return m.group(0)
    return _PCT_RUN.sub(dec, s) if "%" in s else s


def _entity_strict(s):
    """HTML character references, strictly: numeric references only to real characters (not 0, not
    surrogates, not beyond U+10FFFF); named references only in their complete form with ';'."""
    import html.entities
    def dec(m):
        code = int(m.group(1)) if m.group(1) else int(m.group(2), 16) if m.group(2) else None
        if code is not None:
            return chr(code) if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else m.group(0)
        return html.entities.html5.get(m.group(3) + ";", m.group(0))
    return _CHARREF.sub(dec, s) if "&" in s else s


def decode_encodings(text):
    """STRICT, LOSSLESS decoding used only for duplicate fingerprints: reverses URL percent-encoding
    (valid UTF-8 only) and HTML character references (valid characters only), repeated up to MAX_ROUNDS.
    Nothing else is decoded or cleaned: no %u/overlong forms, JS/CSS escapes, UTF-7, Base64/atob,
    String.fromCharCode or string joins, and no comment/null-byte/Unicode cleanup - each of those can
    make two inputs that behave differently look the same. Detection uses decode_info() instead."""
    raw = str(text)
    cur, tail = raw[:MAX_LEN], raw[MAX_LEN:]
    for _ in range(MAX_ROUNDS):
        nxt = _entity_strict(_url_strict(cur))
        if nxt == cur:
            break
        cur = nxt
    return valid_text(cur + tail)


def try_decode(text):
    """Return the fully decoded text."""
    return decode_info(text)["decoded"]


_SKEL_SPACE, _SKEL_DIGITS = re.compile(r"[\s\"'`/]+"), re.compile(r"\d+")


def skeleton(text):
    """AGGRESSIVE normalisation, ONLY for grouping near-identical samples and leakage checks: decoded,
    lower case, digits -> 0, spaces/quotes/slashes removed. Not for duplicate detection (it merges inputs
    that differ). Shared by data/add_data.py, models/evaluation_report.py and database.py."""
    return _SKEL_SPACE.sub("", _SKEL_DIGITS.sub("0", try_decode(str(text)).lower()))


def is_encoded(text):
    """True if the text was deliberately encoded (not just tidied up)."""
    return decode_info(text)["encoded"]


if __name__ == "__main__":
    cases = [
        "%3Cscript%3Ealert(1)%3C%2Fscript%3E", "%253Cimg%2520src%253Dx%253E", "%u003Cscript%u003E",
        "%C0%BCscript%C0%BE", "&#60;svg onload=alert(1)&#62;", "&#x3C;img src=x onerror=alert(1)&#x3E;",
        "&#0000060script&#0000062", "<a href=\"javascript&colon;alert&lpar;1&rpar;\">", "\\u003cscript\\u003e",
        "\\u{3c}img\\u{3e}", "\\74script\\76", "\\3c script\\3e ", "+ADw-script+AD4-alert(1)+ADw-/script+AD4-",
        "<iframe src=data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==>",
        "eval(atob('YWxlcnQoZG9jdW1lbnQuY29va2llKQ=='))", "eval(String.fromCharCode(97,108,101,114,116,40,49,41))",
        "window['al'+'ert'](1)", "＜script＞alert(1)＜/script＞", "<scr/**/ipt>alert(1)</script>",
        "<a href=\"java\tscript:alert(1)\">x</a>", "%26%2360%3Bscript%26%2362%3B",
        "hello world", "price is 20 + tax", "total = a + b; // fine", "C++ and C# &copy; 2024", "q=red%20shoes&page=2",
    ]
    for s in cases:
        r = decode_info(s)
        print(f"[{r['layers']}] {'ENC' if r['encoded'] else '   '} {s[:48]!r:52} -> {r['decoded'][:60]!r}  {','.join(r['methods'])}")
