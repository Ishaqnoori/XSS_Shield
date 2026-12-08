"""
Evidence report: writes models/evaluation_report.md with everything an examiner asks for.

  1. Dataset split    exact counts per split, source and label; seed; how groups are formed
  2. Leakage checks   no group, decoded text or skeleton appears in both train and test
  3. Confusion matrix TP/TN/FP/FN for each test subset, reported SEPARATELY:
                      payload test, real website code, live websites, re-encoded attacks,
                      changed attack actions
  4. Model choice     Extra Trees vs stacking ensemble on every subset + speed + size
  5. Threshold        precision/recall/false alarms for thresholds 0.3 ... 0.9 (why 0.5)
  6. Features         all 55 features with their meaning
  7. Decoder          the 8 encoding families with real input -> output examples

Run:  cd models && python evaluation_report.py      (about 3-5 minutes)
"""
import os
import pickle
import random
import re
import sys
import time
import warnings

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import confusion_matrix

warnings.filterwarnings("ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend")); sys.path.insert(0, HERE)
from config import DATASET, MODEL_CHOICE, MODELS_DIR    # noqa: E402
from decoder import decode_info, skeleton, try_decode   # noqa: E402
from features import FEATURE_NAMES        # noqa: E402
import train as T                         # noqa: E402

SEED = 42
FEATURE_MEANING = {
 "length": "length of the decoded segment", "raw_length_ratio": "raw length / decoded length (how much encoding shrank)",
 "decode_layers": "number of decoding rounds needed", "encoded": "1 if decoding revealed hidden code characters",
 "decode_methods": "number of different encodings found", "entropy": "Shannon entropy of the raw text",
 "special_char_ratio": "share of non-alphanumeric characters", "code_char_count": "count of < > \" ' ` ( ) =",
 "non_ascii_ratio": "share of non-ASCII characters", "raw_percent": "count of % in the raw text",
 "raw_entity": "count of & and &# in the raw text", "raw_backslash": "count of backslashes in the raw text",
 "uppercase_mix": "tags with mixed case such as <ScRiPt>", "max_string_length": "longest quoted string",
 "evil_words": "number of typical attack keywords present", "source_and_sink": "1 if a DOM source and a sink both appear",
 "tag_script": "<script> tags", "tag_iframe_frame": "<iframe>/<frame>/<frameset> tags", "tag_object_embed": "<object>/<embed>/<applet>/<param>",
 "tag_svg_math": "<svg>/<math>/<animate>/<set>/<use>/<foreignObject>", "tag_img_media": "<img>/<video>/<audio>/<source>/<track>/<picture>",
 "tag_form_input": "<form>/<input>/<button>/<select>/<textarea>", "tag_meta_link_base": "<meta>/<link>/<base>", "tag_style": "<style> tags",
 "tag_body_html": "<body>/<html> tags", "tag_anchor": "<a> tags", "tag_any": "any opening tag", "tag_close": "closing tags",
 "event_handler": "ANY on...= event handler (also unseen ones)", "attr_src": "src= attributes", "attr_href": "href= / xlink:href=",
 "attr_action": "action= / formaction=", "attr_style": "style= attributes", "attr_srcdoc": "srcdoc= attributes",
 "attr_autofocus_open": "autofocus/open/contenteditable/draggable/tabindex", "attr_http_equiv": "http-equiv (meta refresh)",
 "proto_javascript": "javascript:/vbscript:/livescript: URLs", "proto_data_html": "data:text/html, data:image/svg URLs",
 "css_expression": "CSS expression(), @import, -moz-binding, behavior:", "context_breakout": "input that starts by closing a tag or attribute (\">, -->)",
 "js_popup": "alert/prompt/confirm/print calls", "js_eval": "eval, Function(), string setTimeout/setInterval, constructor()",
 "js_cookie_storage": "document.cookie, localStorage, sessionStorage", "js_exfiltrate": "fetch, XMLHttpRequest, new Image, sendBeacon, WebSocket",
 "js_redirect": "location = ..., location.replace/assign", "js_dom_write": "document.write, innerHTML/outerHTML =, insertAdjacentHTML",
 "js_dom_source": "location.hash/search/href, document.URL/referrer, window.name", "js_obfuscation": "fromCharCode, atob, unescape, \\x escapes, obj['name']()",
 "js_tagged_template": "tagged templates such as alert`1`", "js_function_def": "function definitions and arrow functions", "js_calls": "function calls",
 "js_statements": "statements (;)", "js_vars": "var/let/const declarations", "js_dotted_access": "property access (a.b)",
 "url_external": "links to external domains",
}
ENC_EXAMPLES = [("URL (incl. double, %u, overlong UTF-8)", "%253Cimg%2520src%253Dx%253E"), ("HTML entities", "&#x3C;svg onload=alert(1)&#x3E;"),
                ("JavaScript escapes", "\\u003cscript\\u003e"), ("CSS escapes", "\\3c script\\3e "), ("UTF-7", "+ADw-script+AD4-"),
                ("Base64 (data: URI, atob)", "eval(atob('YWxlcnQoMSk='))"), ("Character codes", "String.fromCharCode(97,108,101,114,116,40,49,41)"),
                ("Split strings", "top['al'+'ert'](1)")]


def cm_row(name, y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    n = len(y)
    acc = (tp + tn) / n if n else 0
    rec = tp / (tp + fn) if (tp + fn) else float("nan")
    prec = tp / (tp + fp) if (tp + fp) else float("nan")
    far = fp / (fp + tn) if (fp + tn) else float("nan")
    return {"subset": name, "samples": n, "attacks": int(tp + fn), "safe": int(tn + fp), "TP": int(tp), "TN": int(tn),
            "FP": int(fp), "FN": int(fn), "accuracy": acc, "precision": prec, "recall": rec, "false_alarm_rate": far}


def fmt(x):
    return "–" if isinstance(x, float) and np.isnan(x) else (f"{x:.2%}" if isinstance(x, float) else str(x))


def md_table(rows, cols):
    out = "| " + " | ".join(cols) + " |\n|" + "---|" * len(cols) + "\n"
    for r in rows:
        out += "| " + " | ".join(fmt(r[c]) for c in cols) + " |\n"
    return out


def recommend(rows):
    hard = ("Re-encoded", "Attacks with changed", "Real website code")
    s = [r for r in rows["Stacking ensemble"] if r["subset"].startswith(hard)]
    e = [r for r in rows["Extra Trees"] if r["subset"].startswith(hard)]
    errs = lambda rs: sum(r["FP"] + r["FN"] for r in rs)
    if errs(s) < errs(e):
        return f"keep the stacking ensemble ({errs(s)} vs {errs(e)} errors on the harder subsets)"
    return f"switch to Extra Trees ({errs(e)} vs {errs(s)} errors on the harder subsets, and faster)"


def main():
    t0 = time.time()
    df = pd.read_csv(DATASET)
    tr, te = df[df.split == "train"], df[df.split == "test"].reset_index(drop=True)
    md = ["# XSS Shield - evaluation evidence", "", f"Generated by `models/evaluation_report.py`. Random seed: {SEED} (train.py, augmentation and re-encoding). "
          "Split: whole groups, 80/20 (train/test); 5-fold grouped cross-validation is done inside the training set only, so there is no separate validation split.", ""]
    # ---- 1. split ----
    split = df.groupby(["split", "source", "label"]).size().unstack(fill_value=0).rename(columns={0: "safe", 1: "attack"}).reset_index()
    md += ["## 1. Dataset split", "", md_table(split.to_dict("records"), list(split.columns)), "",
           f"Total {len(df):,} samples: train {len(tr):,}, test {len(te):,}.", "",
           "**How groups are formed.** Every sample is decoded first. Real website code is grouped by its project or website "
           "(the whole site goes to one side). Payloads are grouped by a *skeleton*: the decoded text in lower case with digits replaced "
           "by 0 and spaces, quotes and slashes removed, so variants such as `<img src=x onerror=alert(1)>` and `<IMG SRC=\"y\" onerror=alert(2)>` "
           "share a group. Groups, not samples, are assigned to train or test (scikit-learn GroupShuffleSplit, 20% test).", ""]
    # ---- 2. leakage ----
    g_overlap = set(tr.group) & set(te.group)
    k_tr = {re.sub(r"\s+", " ", try_decode(t).lower()).strip() for t in tr.text.astype(str).tolist()}
    k_overlap = sum(re.sub(r"\s+", " ", try_decode(t).lower()).strip() in k_tr for t in te.text)
    sk_tr = {skeleton(t) for t in tr.text.astype(str).tolist()}; sk_overlap = sum(skeleton(t) in sk_tr for t in te.text)
    md += ["## 2. Leakage checks", "", "| Check | Result |", "|---|---|",
           f"| Groups found in both train and test | {len(g_overlap)} |",
           f"| Test samples whose decoded text also appears in train | {k_overlap} |",
           f"| Test samples whose skeleton also appears in train | {sk_overlap} |", ""]
    # ---- features ----
    aug = T.augment(tr.loc[tr.label == 1, "text"].tolist()); aug_ok = T.augment(tr.loc[tr.label == 0, "text"].tolist(), swap_actions=False)
    trx = pd.concat([tr, pd.DataFrame({"text": aug + aug_ok, "label": [1] * len(aug) + [0] * len(aug_ok)})], ignore_index=True)
    Xtr, gtr = T.featurize(trx.text.tolist()); Xte, gte = T.featurize(te.text.tolist())
    # Load BOTH trained models from train.py; fit Extra Trees here only if an older train.py did not save it.
    stack = joblib.load(os.path.join(MODELS_DIR, "stacking_model.joblib"))
    et_file = os.path.join(MODELS_DIR, "extra_trees_model.joblib")
    et = joblib.load(et_file) if os.path.exists(et_file) else clone(T.candidates()["Extra Trees"]).fit(Xtr[gtr], trx.label.values[gtr])
    deployed = "Extra Trees" if MODEL_CHOICE == "extra_trees" else "Stacking ensemble"
    rng = random.Random(7)
    enc = [T.ENCODERS[rng.choice(list(T.ENCODERS))](t) for t in te.text]
    bad = te[te.label == 1]
    sw = [T.ALERT.sub(rng.choice(T.ACTIONS), t, count=1) for t in bad.text if T.ALERT.search(t)]
    site = te.source == "real_site_code"
    live = site & te.group.astype(str).str.contains(r"\.[a-z]{2,}$")
    subsets = [("All test samples", te.text.tolist(), te.label.values),
               ("Payload test (Kaggle + curated)", te.text[~site].tolist(), te.label[~site].values),
               ("Real website code (all, unseen projects)", te.text[site].tolist(), te.label[site].values),
               ("  of which live websites", te.text[live].tolist(), te.label[live].values),
               ("  of which open-source libraries", te.text[site & ~live].tolist(), te.label[site & ~live].values),
               ("Re-encoded test samples", enc, te.label.values),
               ("Attacks with changed actions", sw, np.ones(len(sw), int))]
    rows = {"Stacking ensemble": [], "Extra Trees": []}
    for name, texts, y in subsets:
        if not len(texts):
            continue
        X, g = T.featurize(texts)
        for mname, m in (("Stacking ensemble", stack), ("Extra Trees", et)):
            rows[mname].append(cm_row(name, y, T.system_predict(m, X, g)[0]))
    cols = ["subset", "samples", "attacks", "safe", "TP", "TN", "FP", "FN", "accuracy", "precision", "recall", "false_alarm_rate"]
    md += [f"## 3. Confusion matrices ({deployed}, the deployed model: MODEL_CHOICE = \"{MODEL_CHOICE}\")", "",
           "Each subset is reported separately. A dash means the metric does not apply (for example recall on a subset with no attacks).", "",
           md_table(rows[deployed], cols),
           "**Note on wording:** zero false positives in a subset means *no false positives were observed on these samples*; "
           "it does not guarantee zero false positives on every website.", ""]
    # ---- 4. model choice ----
    def speed(m):
        X = Xte[gte][:1000]; t = time.perf_counter()
        for _ in range(3): m.predict_proba(X)
        return (time.perf_counter() - t) / 3 / len(X) * 1000
    size = lambda m: len(pickle.dumps(m)) / 1e6
    comp = []
    for i, (s_row, e_row) in enumerate(zip(rows["Stacking ensemble"], rows["Extra Trees"])):
        comp.append({"subset": s_row["subset"], "stacking accuracy": s_row["accuracy"], "Extra Trees accuracy": e_row["accuracy"],
                     "stacking false alarms": s_row["false_alarm_rate"], "Extra Trees false alarms": e_row["false_alarm_rate"]})
    md += ["## 4. Stacking ensemble vs Extra Trees (same grouped test protocol)", "",
           f"Deployed model: **{deployed}**. Both models were trained by train.py on the same grouped training data.", "",
           md_table(comp, list(comp[0].keys())),
           f"| Property | Stacking ensemble | Extra Trees |\n|---|---|---|\n"
           f"| Prediction time per segment | {speed(stack):.3f} ms | {speed(et):.3f} ms |\n"
           f"| Model size | {size(stack):.1f} MB | {size(et):.1f} MB |\n"
           f"| Can be updated online (self-learning) | yes: RF and ET add trees, SGD uses partial_fit | yes: adds trees |\n", "",
           "Decision rule used: keep the ensemble only if it is at least as good as Extra Trees on the harder subsets "
           "(re-encoded, changed actions, real website code). If Extra Trees is better there too, Extra Trees should become the deployed model.", "",
           f"**Result of the rule on this run: {recommend(rows)}** (set MODEL_CHOICE in backend/config.py).", ""]
    # ---- 5. threshold ----
    prob = np.zeros(len(te)); prob[gte] = stack.predict_proba(Xte[gte])[:, 1]
    th = [cm_row(f"threshold {t:.1f}", te.label.values, (prob >= t).astype(int)) | {"threshold": t} for t in (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)]
    md += ["## 5. Decision threshold", "", md_table(th, ["subset", "FP", "FN", "precision", "recall", "false_alarm_rate"]),
           "0.5 is used as the decision threshold; segments between 0.5 and 0.7 confidence are shown as 'uncertain' in the report.", ""]
    # ---- 6. features ----
    md += ["## 6. The 55 features", "", "| # | Feature | Meaning |", "|---|---|---|"]
    md += [f"| {i} | {n} | {FEATURE_MEANING.get(n, '')} |" for i, n in enumerate(FEATURE_NAMES, 1)] + [""]
    # ---- 7. decoder ----
    md += ["## 7. The 8 encoding families (real decoder output)", "",
           "Decoding repeats until nothing changes, at most 5 rounds, on at most 100,000 characters. Malformed sequences are left "
           "unchanged (each decoder only replaces valid patterns). The original text is always kept: features are measured on both the raw "
           "and the decoded text, and 'encoded' is set only if decoding revealed hidden code characters.", "",
           "| Encoding | Input | Decoded | Rounds |", "|---|---|---|---|"]
    for name, raw in ENC_EXAMPLES:
        d = decode_info(raw)
        md.append(f"| {name} | `{raw}` | `{d['decoded']}` | {d['layers']} |")
    md += ["", f"_Report generated in {time.time() - t0:.0f} s._"]
    open(os.path.join(HERE, "evaluation_report.md"), "w", encoding="utf-8").write("\n".join(md))
    pd.DataFrame(rows[deployed]).to_csv(os.path.join(HERE, "confusion_matrices.csv"), index=False)
    print("\n".join(md[:60]))


if __name__ == "__main__":
    main()
