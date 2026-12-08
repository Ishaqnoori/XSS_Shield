"""
Segment-level features: measured on ONE piece of code (a URL parameter, an inline
<script>, an event-handler tag), exactly the way the scanner sees it.

The same function builds the training data (models/train.py) and scores live scans
(model.py), so training and scanning can never measure things differently.

Input:  the output of decoder.decode_info() for one piece of text.
Self-test:  python features.py
"""
import math
import re
from collections import Counter

from decoder import decode_info


def _c(pattern):
    return re.compile(pattern, re.I)


# name -> regex counted on the decoded, lower-cased text
PATTERNS = {
    # tags that can run or load code
    "tag_script":        _c(r"<\s*script"),
    "tag_iframe_frame":  _c(r"<\s*(i?frame|frameset)\b"),
    "tag_object_embed":  _c(r"<\s*(object|embed|applet|param)\b"),
    "tag_svg_math":      _c(r"<\s*(svg|math|animate|set|use|foreignobject)\b"),
    "tag_img_media":     _c(r"<\s*(img|image|video|audio|source|track|picture)\b"),
    "tag_form_input":    _c(r"<\s*(form|input|button|select|textarea|isindex|keygen)\b"),
    "tag_meta_link_base": _c(r"<\s*(meta|link|base)\b"),
    "tag_style":         _c(r"<\s*style\b"),
    "tag_body_html":     _c(r"<\s*(body|html|frameset)\b"),
    "tag_anchor":        _c(r"<\s*a\b"),
    "tag_any":           _c(r"<\s*[a-z][a-z0-9:-]*"),
    "tag_close":         _c(r"<\s*/\s*[a-z]"),
    # attributes
    "event_handler":     _c(r"\bon[a-z]{3,}\s*="),           # ANY on...= handler, incl. new/rare ones
    "attr_src":          _c(r"\bsrc\s*="),
    "attr_href":         _c(r"\b(xlink:)?href\s*="),
    "attr_action":       _c(r"\b(form)?action\s*="),
    "attr_style":        _c(r"\bstyle\s*="),
    "attr_srcdoc":       _c(r"\bsrcdoc\s*="),
    "attr_autofocus_open": _c(r"\b(autofocus|open|contenteditable|draggable|tabindex)\b"),
    "attr_http_equiv":   _c(r"http-equiv"),
    "proto_javascript":  _c(r"(java|vb|live)script\s*:"),
    "proto_data_html":   _c(r"data\s*:\s*(text/html|image/svg|application/(x-)?javascript)"),
    "css_expression":    _c(r"expression\s*\(|@import|-moz-binding|behavior\s*:"),
    # input that starts by closing the surrounding tag/attribute/comment:  "><svg ...   --><img ...
    "context_breakout":  _c(r"^[\s\x00]*(?:[\"'`]+\s*)?(?:/?>|-->|\]\]>|<\s*/\s*[a-z])"),
    # JavaScript behaviour
    "js_popup":          _c(r"\b(alert|prompt|confirm|print)\s*[(`]"),
    "js_eval":           _c(r"\b(eval|execscript|function)\s*\(|\bset(timeout|interval)\s*\(\s*['\"`]|constructor\s*\("),
    "js_cookie_storage": _c(r"document\s*\.\s*cookie|localstorage|sessionstorage"),
    "js_exfiltrate":     _c(r"\bfetch\s*\(|xmlhttprequest|new\s+image|sendbeacon|websocket|\.src\s*=\s*['\"`]?(https?:)?//"),
    "js_redirect":       _c(r"(window\.|document\.|top\.|self\.)?location(\.href)?\s*=(?!=)|location\.(replace|assign)\s*\("),
    "js_dom_write":      _c(r"document\.write(ln)?\s*\(|\.(inner|outer)html\s*=|insertadjacenthtml"),
    "js_dom_source":     _c(r"location\.(hash|search|href)|document\.(url|documenturi|referrer)|window\.name"),
    "js_obfuscation":    _c(r"fromcharcode|\batob\s*\(|\bunescape\s*\(|string\.raw|\\x[0-9a-f]{2}|\[\s*['\"`]\w+['\"`]\s*\]\s*\("),
    "js_tagged_template": _c(r"\b[a-z_$][\w$]*`"),
    "js_function_def":   _c(r"\bfunction\b|=>"),
    "js_calls":          _c(r"[\w$\]\)]\s*\("),
    "js_statements":     _c(r";"),
    "js_vars":           _c(r"\b(var|let|const)\s+[\w$]"),
    "js_dotted_access":  _c(r"[\w$]\.[a-z_$]"),
    "url_external":      _c(r"(https?:)?//[a-z0-9-]+\.[a-z]"),
}
EVIL_WORDS = ("alert", "prompt", "confirm", "eval", "cookie", "fromcharcode", "atob", "javascript:",
              "onerror", "onload", "document.write", "innerhtml", "xss", "<script", "srcdoc", "location=")
CODE_CHARS = "<>\"'`()="
# one regex pass instead of a Python loop per character (same counts: [^\W_] is str.isalnum, \s is str.isspace)
_PLAIN = re.compile(r"[^\W_]|\s")
_NON_ASCII = re.compile(r"[^\x00-\x7f]")

FEATURE_NAMES = (["length", "raw_length_ratio", "decode_layers", "encoded", "decode_methods",
                  "entropy", "special_char_ratio", "code_char_count", "non_ascii_ratio",
                  "raw_percent", "raw_entity", "raw_backslash", "uppercase_mix", "max_string_length",
                  "evil_words", "source_and_sink"]
                 + list(PATTERNS))


def _entropy(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


def extract(info, raw):
    """info = decoder.decode_info(raw). Returns {feature: number} in FEATURE_NAMES order."""
    d = info["decoded"]
    t = d.lower()
    n = max(len(d), 1)
    f = {
        "length": len(d),
        "raw_length_ratio": round(len(raw) / n, 4),
        "decode_layers": info["layers"],
        "encoded": int(info["encoded"]),
        "decode_methods": len(info["methods"]),
        "entropy": round(_entropy(raw), 4),
        "special_char_ratio": round(len(_PLAIN.sub("", d)) / n, 4),
        "code_char_count": sum(d.count(c) for c in CODE_CHARS),
        "non_ascii_ratio": round(len(_NON_ASCII.findall(raw)) / max(len(raw), 1), 4),
        "raw_percent": raw.count("%"),
        "raw_entity": raw.count("&#") + raw.count("&"),
        "raw_backslash": raw.count("\\"),
        "uppercase_mix": len(re.findall(r"<\s*[a-z]*[A-Z][a-zA-Z]*[a-z][a-zA-Z]*", d)),   # <ScRiPt>
        "max_string_length": max((len(s) for s in re.findall(r"\"[^\"]*\"|'[^']*'", t)), default=0),
        "evil_words": sum(w in t for w in EVIL_WORDS),
    }
    for name, rx in PATTERNS.items():
        f[name] = len(rx.findall(t))
    f["source_and_sink"] = int(f["js_dom_source"] > 0 and (f["js_dom_write"] > 0 or f["js_eval"] > 0))
    return {k: f[k] for k in FEATURE_NAMES}


def extract_features(text):
    """Convenience: raw text -> features (decodes first)."""
    text = str(text)
    return extract(decode_info(text), text)


if __name__ == "__main__":
    print(len(FEATURE_NAMES), "features")
    for s in ["shoes", "%3Cdetails%20open%20ontoggle%3Dalert(1)%3E",
              "<script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments)}</script>"]:
        print(repr(s[:50]), "->", {k: v for k, v in extract_features(s).items() if v})
