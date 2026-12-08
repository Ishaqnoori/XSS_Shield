# 🛡️ XSS Shield

**Detects Reflected, Stored and DOM-based Cross-Site Scripting (XSS) in a link or a web page, using a
decode-aware machine-learning ensemble.**
It never sends an attack or test input to a website. Every scan is a single normal visit.

![Python](https://img.shields.io/badge/python-3.12-blue)
![Flask](https://img.shields.io/badge/Flask-REST%20API-lightgrey)
![scikit-learn](https://img.shields.io/badge/scikit--learn%20%2B%20XGBoost-stacking%20ensemble-orange)
![Tests](https://img.shields.io/badge/tests-260%20passing-brightgreen)

| | |
|---|---|
| **Test set** (4,247 samples) | **99.88 %** accuracy · **100 %** precision · **99.68 %** recall · **0** false alarms |
| **Independent validation set** (76 hand-written samples, never trained on) | **98.7 %** (attacks caught 100 %, normal code passed 97.5 %) |
| **Re-encoded attacks** (encodings never seen in training) | **99.74 %** accuracy |
| **300 real websites** (normal visits only) | **0** false alarms on 5,522 pieces of real website code |
| **1,000 real-world links** (judged from the address, never opened) | **99.6 %** of attack links caught · **0** ordinary links flagged |

📄 Full project report: [docs/XSS_Shield_Project_Summary.pdf](docs/XSS_Shield_Project_Summary.pdf) · 🎤 Demo script: [DEMO.md](DEMO.md)

---

## What it does

XSS Shield is a local tool for checking your own websites. It has three modules, all on one dashboard:

| Module | Question it answers | How |
|---|---|---|
| **XSS Scanner** | *Is this link or page XSS?* | One normal visit → code segments → 8-layer decoder → 55 features → stacking ensemble (RF, Extra Trees, XGBoost, SGD → Logistic Regression) → risk score, location and fix |
| **Passive Monitor** | *How well is my site protected?* | Security headers, cookies and `security.txt` → grade A–F, rechecked on an adaptive schedule (24 h, 6 h for weak sites, hourly after a weakening change) |
| **Attacker Watch** | *Is someone preparing an attack?* | Reads your Nginx/Apache access log (followed live or uploaded) → rules + Isolation Forest → Normal → Scouting → Testing → Attacking, with incidents |

## Quick start (Windows)

```powershell
git clone https://github.com/Ishaqnoori/XSS_Shield.git
cd XSS_Shield
pip install -r requirements.txt
```

Double-click **`XSS_SHIELD.bat`** and choose **1**. The dashboard opens at <http://127.0.0.1:5000/>.
The trained models ship with the repository, so there is nothing to train first.

| Menu | Action |
|---|---|
| 1 | Start XSS Shield and open the dashboard |
| 3 | Stop XSS Shield |
| 4 | Run all tests |
| 5 | Retrain all models (about 3 minutes) |
| 6 | Run the evaluations (real websites, evidence report, base-paper protocol, timing) |
| 7 | Check the setup (Python packages, model files) |
| 8 | Open the logs folder |

Other systems: run `python backend/app.py` and open <http://127.0.0.1:5000/>.

> Your database, scan history and the Tranco list are created on your computer in `logs/` and `data/`.
> They are private and are never committed (see [.gitignore](.gitignore)).

## How a scan works (no attack is ever sent)

1. **The link is judged first.** If a URL parameter contains HTML or JavaScript code after decoding, it
   counts as possible attack input. The model judges it from the address, and the parameter is **left out
   of the visit**, so the attack never reaches the website. Ordinary parameters such as `?q=shoes` are kept.
2. **One normal visit.** `security.txt` is fetched in parallel for the protection grade.
3. **Detection.** The page is parsed once. The link's parameters, its `#` part, and the page's own code
   (inline scripts, event handlers, `javascript:` links, `srcdoc`) are decoded and scored. The site's own
   code counts only if it also does something attacks do.
4. **Does it run?**
   - *Reflected*: the input is shown unescaped in the page.
   - *DOM-based*: the page's own script reads the address into a sink.
5. **Result.** You get a risk score, a protection grade (A–F, from the same response), the location and
   the reason, and what to do. The result is saved to the scan history.

The decoder unwraps URL encoding (including double encoding, `%u` and overlong UTF-8), HTML entities,
JavaScript, CSS escapes, UTF-7, Base64 (`data:` URIs and `atob`), `String.fromCharCode` and `'a'+'b'`
splitting. It repeats until nothing changes. The **same** decoder and features are used for training and
for scanning.

## Dashboard

- **Scanner**: enter any link or page and see whether it is XSS, where, why, and what to do.
- **Overview**: the deployed model, your scans, your sites' weakest grade, open incidents and self-learning.
- **Passive monitor**: add your sites. The Tranco list can add India's top sites.
- **Attacker watch**: register an access log (`combined` or `common` format) or upload one. Visitors are
  stored as salted hashes, never as IP addresses.
- **Models**: live results of the deployed models (comparison, robustness, validation, real websites,
  behaviour model, training data) and *Teach the model an example*.

## Showing the project

[DEMO.md](DEMO.md) is a step-by-step demo of about 8 minutes, with notes for running it without internet.
[samples/](samples/) contains access logs for Attacker Watch:

| File | Contents |
|---|---|
| `normal_access.log` | 15 normal visitors, all of whom stay *Normal* |
| `attack_access.log` | Normal visitors, a scanner tool, and a visitor who scouts, tests and then attacks |
| `live_traffic.py` | Replays a log line by line into `samples/live_access.log` for a live demo (it only writes a local file) |

All addresses in the samples come from the documentation IP ranges.

## Models on real websites

```powershell
cd models
python real_site_eval.py              # ~150 sites, ~5 minutes (menu option 6)
python real_site_eval.py --skip 150   # the next 150 sites: a fresh set never used to tune anything
```

The models are run on real websites (`data/sites.txt` plus the top Indian sites from the Tranco list), not
only on test cases. Each site gets one normal visit and nothing else is sent. Popular sites are expected to
be clean, so every flagged piece of code is logged for review. The results are in
[logs/real_site_eval.json](logs/real_site_eval.json) and [logs/real_site_eval.csv](logs/real_site_eval.csv),
and the first set is in `logs/real_site_eval_set1.*`.

## Tests

```powershell
python tests/test_decoder.py        # decoder                                                   34
python tests/test_security.py       # SSRF, redirects, proof that no attack is ever sent        24
python tests/test_architecture.py   # validation, database, incidents, behaviour model, schedules 106
python tests/test_passive.py        # protection grade, disclosures, Attacker Watch, sample logs  32
python tests/test_end_to_end.py     # full scans over real HTTP, a site that cannot be opened    11
python tests/test_learning.py       # self-learning safeguards                                   13
python tests/test_prototype.py      # your sites, access logs, monitoring list, dashboard data   34
python -m unittest discover -s tests -p "test_learning_duplicates.py"   # 6 tests
```

Tests that need a website start a small stub site (`tests/support.py`) on a free local port. It records
every request it receives, so the tests can prove that no attack is ever sent.

## Evaluations

```powershell
cd models
python evaluation_report.py   # split, leakage checks, confusion matrices, model choice -> evaluation_report.md
python eval_base_protocol.py  # the base papers' own protocol (Kaggle only, random 70/30)
python rule_baseline.py       # rule-only filter vs XSS Shield
python train_behavior.py      # trains and evaluates the Attacker Watch behaviour model
```

To measure scan times, run `python tests/benchmark.py` from the project folder.

`train.py` writes these result files to `models/`:

| File | Contents |
|---|---|
| `model_comparison.csv` | Cross-validation F1, precision, recall, F1, false alarms and speed for every classifier |
| `robustness.csv` | Results on re-encoded attacks, on attacks with `alert()` swapped for other actions, and on real website code |
| `lofo_results.csv` | Leave-one-family-out results: attacks using event handlers never seen in training |
| `feature_importance.csv` | Feature importance |

## Data

All the data is in one file, [data/xss_shield_dataset.csv](data/xss_shield_dataset.csv).

| Column | Meaning |
|---|---|
| `text` | The code or text, exactly as found |
| `label` | 1 = XSS attack, 0 = safe |
| `source` | `kaggle_text`, `curated`, `real_site_code` or `csv:<file>` |
| `group` | Near-identical samples share a group and always land on the same side of the split |
| `split` | `train` (80 %) or `test` (20 %) |

```powershell
cd data
python add_data.py                    # what is in the dataset
python add_data.py --csv new.csv      # add labelled rows (columns text,label)
python add_data.py --families         # curated samples for families the collected data covers poorly
python add_data.py --urls sites.txt   # add normal code from real sites
```

After adding data, retrain with `cd ../models; python train.py`. Duplicates are skipped, and a text that
already exists with the other label is rejected. Existing rows never move between train and test.

## Self-learning

Teach the model an example it got wrong on the **Models** tab, or with
`POST /api/learn {"text": "...", "label": 1}`. To add many examples at once, run
`cd models` and then `python incremental_update.py new_samples.csv` (columns `text,label`).

A new model is promoted only if it still reaches 90 % on attacks **and** on normal code in the independent
validation set, and does not get worse on past data. Otherwise the old model is kept. Learning samples are
deduplicated, and conflicting labels wait for a decision on the Models tab.

## Safety

- The server listens on **127.0.0.1 only** and serves the dashboard itself. Nothing outside your computer
  can reach it.
- The scanner allows only `http` and `https`. The target and every redirect must resolve to a public IP
  ([backend/url_guard.py](backend/url_guard.py)), so loopback, private, link-local, cloud-metadata
  (`169.254.169.254`) and reserved addresses are blocked.
- The only exceptions are local test apps (Juice Shop on port 3000 and DVWA on 4280). They are set by
  `SCAN_ALLOWLIST` in [backend/config.py](backend/config.py), which also holds all the other settings.
- Disclosure reports are written to `logs/outbox/` only after you click **Approve**. Nothing is sent
  automatically.

## Limitations

- XSS Shield detects; it does not prove that an attack works. Parameters that it withholds from the visit
  are judged from the address alone and reported as a dangerous link.
- Scripts that are loaded from other files or built only after user interaction are not executed.
- Some sites block automated visits. These are reported as "could not open" (about 28 % of the real-site
  sample), but the link itself is still judged.
- The Attacker Watch behaviour model was trained on simulated traffic. Tune its threshold on your own logs.

## Project structure

```
backend/    Flask API, scanner (fetcher, segments, decoder, features, model, risk, detector),
            passive monitor, Attacker Watch, database, migrations
frontend/   Dashboard (HTML, CSS, JavaScript), served by the Flask app
models/     Trained models, training and evaluation scripts, result CSVs
data/       Dataset, independent validation set, site list, add_data.py
samples/    Demo access logs and the live-traffic replayer
tests/      Test suites and the stub website
docs/       Project report (HTML and PDF)
logs/       Real-website evaluation results (runtime data stays local)
```
