# Ready for the demo

- samples/: normal_access.log (15 normal visitors), attack_access.log (normal visitors, a scanner tool and a
  quiet attacker who scouts, tests and attacks) and live_traffic.py (replays a log into a local file line by
  line, with fresh visitor addresses each run). test_passive checks the samples give the expected stages.
- DEMO.md: step-by-step demo with what to say, fallbacks without internet, and likely questions.
- Scanner: when the page cannot be opened (no internet, site down) the link itself is still judged; an
  attack in it is reported with "page not opened". Example buttons use example.com (the attack part is never
  sent) instead of a public test site that was timing out; a DOM-based example was added.
- Passive monitor: up to 5 websites (e.g. one just added) are checked at once, even while the scheduled run
  of the Tranco list is going, without touching its progress counter.

# Bare domains retried on www.

- fetcher: when nothing answers at an address (the name does not exist, or no server accepts the
  connection), www.<domain> is tried once, through the same SSRF guard. Error pages, timeouts and blocked
  addresses are never retried, and the original message is shown when www. fails too. Applies to the
  scanner, the passive monitor and the real-website evaluation.
- real_site_eval.py --skip N evaluates a fresh part of the site list. Sites 151-300 (never used to tune
  anything): 105 of 150 opened (was 102), all 105 judged clean, 0 of 2,519 pieces flagged.

# Scanner: detection only, no attack ever sent; models tested on real websites

- Removed active verification: reflection probe (reflect_probe.py), browser check (dom_scanner.py,
  Playwright), test-target authorisation (auth.py), learning from browser proof and its approval queue,
  the dashboard's offline fallback scanner and browser-side caches. Playwright is no longer required.
- The scanner never sends attack code: URL parameters whose decoded value contains HTML/JavaScript are
  judged from the address and left out of the one normal visit (detector.visit_url). The tests' stub
  website records every request and proves it never receives an attack.
- DOM-based XSS without a browser: a # payload counts as running when the page's own script reads the
  address into a sink. Withheld parameters are reported as "not sent" and the link treated as dangerous.
- Faster (real websites, time beyond downloading the page: 1,868 ms -> 106 ms on average; local page
  scan 243 -> 43 ms): security.txt fetched in parallel with the visit, HTML parsed once for detection
  and grade, models score in one thread (no thread pool per call), the site's own code without attack
  behaviour is not sent to the model (same verdicts, checked page by page), per-character loops
  replaced by regexes giving identical features (checked on all 21,824 dataset texts).
- backend/detector.py: the scanner's decision, shared by the API and the evaluation.
- models/real_site_eval.py: the model on real websites (one normal visit each) and on attack links
  (judged from the address, never opened) -> logs/real_site_eval.json/.csv, shown on the Models tab.
  It found three kinds of false alarm on real sites' own code (javascript: links to the site's own
  functions, pop-ups showing a sentence, commented-out code); the attack-behaviour rule now ignores
  them: 106 -> 111 of 111 sites judged clean, attack links still 99.6% detected.
- Fetcher: a site that drops the connection while sending the page gives a clear error, not a crash.

# Dashboard reworked

- Tabs: Scanner, Overview, Passive monitor, Attacker watch, Models, XSS attacks (old #dashboard, #about
  and #sites links still work; the test targets list moved into the Scanner page).
- Models tab is connected to the real models: GET /api/models/metrics serves the comparison, robustness,
  independent validation (recomputed), behaviour model and dataset numbers, cached until a model or data
  file changes and warmed when the API starts. The old hard-coded numbers are gone.
- New flows: teach the model an example (or add it to the validation set), approve pending samples,
  resolve conflicting labels, change an incident's status, mark disclosures Acknowledged / Fixed.
- Smoother: one refresh timer for the visible tab only (paused when the browser tab is hidden), redraws
  only when data changed (a dropdown in use is never reset), one shared click handler, busy buttons,
  toasts, faster scan animation. Passive monitor: compact rows (?compact=1, 1.4 MB -> 219 KB with
  1,040 sites), 100 rows shown with "Show all", refresh every 3 s only during a run (else 30 s).
  Backend: Tranco list counted once per file version; the last run's results are no longer loaded twice.
- Attacker watch: the Visitors list survives a restart (read back from the database); incidents of
  removed sites (the old demo) are no longer listed.
- Look: dark mode, API status pill, cards, consistent buttons and badges, scrolling nav on phones.
- Tests write scans to a temporary history file, never to logs/scan_log.json.

# Launcher (XSS_SHIELD.bat) reworked

- The menu shows whether XSS Shield is running. New options: open the dashboard again, check setup
  (Python packages, headless browser, model files, each with an offer to fix it), open the logs folder.
- Start does nothing if XSS Shield is already running; it checks packages and model files first.
- Stop also ends a server started outside the menu (found by its port).
- Running the tests or retraining restarts XSS Shield afterwards if it was running.

# Model optimization: every model at 90%+ on every traffic type

- XSS classifier: the collected data had storage access (localStorage/sessionStorage) only in SAFE
  code, few outside-script / <base> injections, few "run code from the URL" handlers and few ordinary
  inline handlers or third-party embeds. add_data.py --families adds curated samples for these
  families (951 new rows; any sample matching a validation sample is left out). Augmentation also swaps
  alert() for storage-stealing actions.
  Stacking: test accuracy 99.80% -> 99.88% (missed 8 -> 5, false alarms 0); independent validation
  set 93.4% -> 98.7% (attacks caught 91.7% -> 100%, normal passed 95.0% -> 97.5%).
- Behaviour model (Attacker Watch): new features suspicious_ratio, max_tests_one_param,
  sensitive_ratio; normal visitors sometimes type apostrophes; the alarm threshold is chosen on a
  separate validation set (max 2% normal flagged) and reported on test traffic only.
  Detection: slow_tester 88.7% -> 100%, browse_then_probe 57.3% -> 98.0%, scanner and stealth_scout
  stay 100%; normal visitors flagged 1.6% -> 2.2%.
- evaluation_report.py no longer needs the optional tabulate package.

# Product prototype: demo removed, real sites and access logs

- Removed the demo: demo/ (vulnerable shop, fake attacker, normal visitor, demo traffic), my_site/,
  their access logs, the startup grading of demo pages and menu option "Attacker demo".
- Active tests (probe, browser check) run only on the built-in test targets: Juice Shop (3000),
  DVWA (4280) and Acunetix's public test sites. Ports 8080 and 8000 are no longer allowed.
- Attacker Watch reads REAL access logs: register a site and its log file in the dashboard
  (POST /api/watch/sources, followed live, position kept across restarts), stop following it
  (DELETE /api/watch/sources/<id>), or upload log lines for any of your sites. "common" log format
  (no referrer / browser fields) is now read as well as "combined".
- Passive monitor: "Your websites" list in the dashboard (POST/DELETE /api/sites); added sites are
  checked at once and then by the adaptive scheduler. Migration 010 adds watch_sources and
  sites.monitored, and disables the old demo sites so they no longer appear in the lists.
- Tests no longer use a demo app: tests/support.py has shared PASS/FAIL helpers and a small stub
  website started only by the tests. test_prototype.py now checks the real product flows.

# Automatic demo for Passive monitor and Attacker Watch

- Menu option 1 opens three tabs (Scanner, Passive monitor, Attacker watch) and a "Demo traffic"
  window (demo/demo_traffic.py): normal visitors, then the fake attacker Scouting -> Testing ->
  Attacking. Press Enter in that window to repeat the attack. Option 4 also stops it.
- At startup the passive monitor grades the demo pages and your website first
  (config.MONITOR_DEMO_ON_START, DEMO_MONITOR_PAGES), then starts the regular scheduler.
- Monitoring runs never overlap (lock in monitor.run_once).
- The Passive monitor tab shows the latest grade of EVERY site (monitor.latest_per_site), sites on
  this laptop first, so the demo grades stay visible after other runs.
- XSS Shield's own readiness checks identify themselves, so Attacker Watch does not list them.

# No ownership claims

- Removed the "I own this website or have permission to test it" tick box and the "permitted
  sites" registration. A claim typed by the user cannot be verified and can be wrong.
- Active checks are now decided by the TARGET only (auth.active_allowed): the built-in test apps on
  this laptop and Acunetix's official public test sites. Every other website gets the model check
  and the protection grade only; no test input is sent to it.
- "Permitted sites" tab replaced by a read-only "Test targets" tab (GET /api/test-targets).
- POST /api/sites now only adds a website to PASSIVE monitoring; it can never allow active tests.
- Attacker Watch log upload: only for the demo shop and your own website.
- tests/test_end_to_end.py checks the model alone (probe off) and, separately, that the probe finds
  the unescaped search parameter of the demo shop: 9/9.

# Real prototype

- my_site/: your own safe website on this laptop, shared on the Wi-Fi (port 8000), with a combined
  access log; started and stopped by menu options 1 and 4.
- Attacker Watch follows several logs at once (demo shop + your website) with a site selector.
- Permitted sites tab: add/remove sites for active checks; one-click Acunetix public test sites.
- Local test apps allowed: OWASP Juice Shop (localhost:3000), DVWA (localhost:4280).
- Passive monitor: "Download the Tranco list" button, live progress (x of y sites checked).
- Posture check: CSP script-src 'none' (no script may run) now passes.
- tests/test_prototype.py: 21 checks.

# No login (authentication removed)

- The admin token, logs/admin_token.txt and the token prompt in the dashboard are removed; every
  endpoint works without a token. The server still listens on 127.0.0.1 only (this computer).
- Kept: active checks run only on the demo site or on sites registered as permitted
  (auth.active_allowed), SSRF protection, input validation, and review of proven learning samples
  from external sites.

# Revision 10 - merge and learning-sample safety fixes (November 3, 2026)

1. Duplicate-group auditing now chooses the canonical record by useful lifecycle history: learned,
   validation, queued, pending-validation, then pending. Older pending copies no longer displace a
   record already used for training or held out for validation.
2. The learning approval list contains only canonical, non-conflicted `pending` samples. Approval is
   an atomic database claim; conflicted samples, duplicate copies, validation-waiting records and
   samples already claimed cannot be approved twice.
3. Conservative fingerprints preserve whitespace exactly. URL/HTML encodings may be decoded, but
   whitespace is not collapsed or trimmed because it can be significant in HTML and JavaScript.
4. Migration 009 recomputes fingerprints and duplicate/conflict annotations for databases that
   already applied migration 008 with the earlier whitespace-collapsing implementation.
5. Added regression tests for canonical selection, approval filtering/claiming, exact whitespace,
   encoded-copy insertion and the v8-to-v9 migration.

# Fix: startup crash with pandas 3 + pyarrow (UnicodeEncodeError: surrogates not allowed)

Cause: escapes such as \ud800 in the dataset decoded into a LONE UTF-16 surrogate, which pyarrow
(pandas 3's text storage), SQLite and UTF-8 files cannot store; 30 texts in the dataset did this.
1. decoder.valid_text(): decoded text is always valid Unicode - a surrogate PAIR becomes the real
   character (\ud83d\ude00 -> emoji, as in JavaScript), a lone surrogate becomes U+FFFD.
2. Text from API requests is cleaned the same way (validation.clean_text), and the database layer
   stores only valid text - JSON can also carry lone surrogates.
3. No pandas column is built from decoded text any more (learner, evaluation_report, add_data use
   plain Python lists/sets), so this cannot happen on any pandas/pyarrow version.
Checked on the full dataset: previous decoder 30 texts unstorable, fixed decoder 0.

# Review fixes (round 8) - bug fixes only

1. Old databases: every matching record is checked, not just the first. At startup (migration 007 +
   database.init), duplicate groups are audited WITHOUT deleting anything: same-label copies get
   duplicate_of (ignored for training/validation, never counted twice); groups with conflicting labels
   are flagged conflict=1 for administrator review and kept out of training and validation.
   GET /api/learning/conflicts lists them; POST /api/learning/conflicts/<fingerprint>/resolve
   {"label": 0|1} marks the wrong-label records 'discarded' (kept for history).
2. The duplicate fingerprint decodes only what can be decoded strictly and without loss: URL
   percent-encoding (valid UTF-8 only) and HTML character references (valid characters only, named
   references with ';'). No character codes, JS/CSS/%u escapes, overlong forms, UTF-7, Base64/atob or
   cleanup - so String.fromCharCode(0) != '', %ff != %fe, %c0%bc != '<'. Detection decoding is unchanged.

# Review fixes (round 7) - bug fixes only

1. Duplicates are stopped in the DATABASE LAYER: add_learning_sample() checks the exact text AND the
   conservative fingerprint in one write-locked transaction (BEGIN IMMEDIATE), returns the existing
   record for a duplicate (also an encoded copy) and raises ContradictoryLabel for a different label.
   Every caller handles both results; repeated browser findings create one pending record.
2. The duplicate fingerprint uses decoder.decode_encodings(): real encodings are reversed, but NO lossy
   cleanup is applied - comments (foo/**/bar), null bytes, Unicode forms and 'a'+'b' joins are kept.
   Detection decoding (try_decode) is unchanged. Migration 006 recomputes the stored fingerprints.

# Review fixes (round 6) - bug fixes only

1. Duplicate detection uses a CONSERVATIVE fingerprint (fully decoded, whitespace runs collapsed; case,
   quotes, slashes and digits kept), so foo/bar and foobar, or "a b" and "ab", are different samples.
   The aggressive skeleton is used only for leakage checks against the dataset (migration 005 clears
   and recomputes the stored fingerprints).
2. Fingerprints are backfilled inside database.init(), before anything else runs - also before
   validation seeding on an upgraded database; the validation API and seeding backfill as well.
3. tests/benchmark.py now sends the permission acknowledgement, and checks that the browser check
   really ran (before, its timing measured a refused check).
4. tests/test_learning.py checks that every promotion decision follows the rules (from the numbers the
   learner reports in "decision"), instead of assuming the update is kept - it passes for any model.

# Review fixes (round 5) - bug fixes only

1. Minimum validation accuracy is enforced: a candidate is promoted only if attacks caught AND normal
   code passed each reach MIN_VALIDATION_ACC (90%) on the independent validation set, in addition to
   not being worse than the current model on either.
2. Already-learned samples are skipped ("already learned"); their status and history are not changed.
3. Site source is tracked: Tranco sites get the monitoring scope (IN/GLOBAL), sites from data/sites.txt
   stay MANUAL, also when the scheduler runs them.
4. Normalised fingerprint (decoded, lower case, digits -> 0, spaces/quotes/slashes removed - the same
   skeleton as the train/test grouping) on every learning sample (migration 004). Encoded or re-written
   copies are recognised as the same sample when cleaning batches, adding validation samples and loading
   the validation file; validation samples are also compared with the dataset by this fingerprint.

# Review fixes (round 4) - bug fixes only, no new architecture

1. Validation independence: a duplicate submission can no longer move an already-trained sample into
   the validation set. Only NEW texts become validation samples; batches are cleaned first (duplicates
   kept once, contradictory labels dropped, texts already in the validation set or stored with a
   different label rejected); /api/learn with "validation": true returns 409 for a known text.
2. The administrator token no longer authorises active checks: only the demo site and sites
   registered as permission-verified can be actively tested.
3. Every redirect hop is recorded (fetch_page()["redirect_chain"]); the reflection probe skips any test
   request that passes through another origin, also when the chain comes back to the authorised one;
   the scan's active-check decision checks every hop too.
4. Monitoring scope (IN / GLOBAL / MANUAL) is stored separately from geography: tld is the domain
   ending, country_code is UNKNOWN unless the administrator supplies it (migration 003).
5. Balanced, independent validation set: data/validation_samples.csv (hand-written attacks and normal
   site code, checked not to overlap the dataset at load time). A model is promoted only with at least
   20 validation samples including 10 of each class, and only if it is not worse than the current
   model on attacks caught AND on normal code passed.

# Review fixes (round 3)

1. Redirects: if the page ends on a DIFFERENT origin, that origin needs its own authorisation before any
   active check; the reflection probe skips test requests redirected to another origin; the headless
   browser may not navigate the main page to another origin.
2. Self-learning: no model is promoted until the independent new-attack validation set has at least
   3 samples. Until then the candidate's samples wait (status pending_validation) and are retried
   automatically when enough validation samples exist.
3. Stacking self-learning: the meta-classifier update is validated - the old meta-classifier and one
   refitted on fresh past rows are compared on held-out data (log-loss), and the better one is kept.
4. Attacker Watch: log ingestion names its site ("site"), which must be the demo site or a registered
   participating site; each site has its own Watch, visitor sessions, fingerprints and incidents;
   /api/watch and /api/watch/incidents can be filtered by site.
5. Monitoring: GLOBAL and IN site selection are tested against a Tranco list; the default stays IN to
   match the documentation (MONITOR_REGION in config.py).
6. Evaluation: the report loads both trained models and names the deployed one (MODEL_CHOICE); the
   stacking meta-classifier is trained on GROUP-AWARE folds (StratifiedGroupKFold), not plain cv=5.

# Review fixes (round 2)

1. Active checks authorised on the server: the browser check and the reflection probe run only when
   "permission": true is sent AND the target is the demo site, a site an administrator registered as
   permitted (POST /api/sites), or the request carries the admin token. Otherwise only passive checks
   run, and the response explains why (active_checks.reason).
2. Self-learning: a held-out NEW-ATTACK VALIDATION set (every 3rd sample of a batch, or admin-added with
   "validation": true) is never trained on. A candidate is promoted only if old-data accuracy stays within
   0.5%, it reaches at least 90% on the validation set and is not worse than the current model there, and
   earlier learned samples are still correct. Correctness on the just-trained samples is reported only.
3. Model choice: train.py saves both the stacking ensemble and Extra Trees; MODEL_CHOICE in config.py
   selects the deployed one; self-learning supports both; evaluation_report.py states which one the
   decision rule recommends.
4. Monitoring: MONITOR_REGION = "IN" or "GLOBAL"; adaptive per-site schedule (24 h normal, 6 h for weak
   sites, hourly for 6 h after a weakening change, 1 h after a failed check); scheduler checks every 15 min.
5. Attacker Watch: every log line has a fingerprint (SHA-256); a line already processed is rejected before
   it is stored or counted (database unique index, also across restarts).
6. Sensitive read endpoints need the admin token: /api/scans, /api/learning, /api/learning/pending,
   /api/models, /api/disclosures, /api/watch, /api/watch/incidents, /api/sites.

# Architecture upgrade

- database.py + migrations/001_initial_schema.sql: one SQLite database for sites, monitoring runs,
  scan jobs, results, findings, disclosures, visitor sessions, access events, incidents, evidence,
  model versions, learning samples and an audit trail (WAL mode, foreign keys, transactions);
  earlier JSON/CSV logs are imported once and kept
- auth.py: admin token (logs/admin_token.txt, constant-time comparison) for every endpoint that
  changes the system; validation.py: URL checks before any network access
- API: listens on 127.0.0.1, serves the dashboard itself, explicit CORS origins only, security headers
- passive_check: PASS / FAIL / NOT_APPLICABLE; score counts only checks that apply; called a
  security posture grade, not an XSS result
- disclosure: possible XSS and configuration advisories kept separate
- monitor: job records, retries for temporary failures (failures are not findings), comparison with
  the previous successful result, grade history
- Attacker Watch: rules + Isolation Forest behaviour model (models/train_behavior.py, simulated
  traffic, 2-consecutive-request rule); incidents with evidence and an evidence score; salted
  visitor hashes instead of IP addresses; no duplicate incidents; read position survives restarts
- learner: proven samples from untrusted scans wait for admin approval; every kept update is a model version
- tests/test_architecture.py: 33 checks

# Review fixes

- Scanner safety: url_guard.py blocks internal/private/metadata addresses and non-web schemes for the
  target, every redirect hop and every browser request (SSRF); isolated browser context per visit
- Self-learning acceptance: an update is kept only if (1) old-data accuracy stays within 0.5% of the
  baseline, (2) the new proven samples are now classified correctly, and (3) earlier learned samples
  are still correct; otherwise the previous model stays active
- evaluation_report.py: exact split counts, seed, grouping method, leakage checks, confusion matrix per
  subset, Extra Trees vs stacking (accuracy, speed, size), threshold analysis, 55-feature table,
  8-encoding table with real decoder output
- tests/test_security.py: 15 safety checks

# Phase 2 additions (after PRC-2)

## Passive mode (panel remark: detect passive attacks)
- passive_check.py: six prevention checks from Stallings (HTTPS, HSTS, cookie flags, CSP nonces/hashes,
  Subresource Integrity, mixed content) + risky source-to-sink script finder + security.txt; grade A-F
- monitor.py: Tranco top-1M -> Indian domains -> up to 1,000 sites, checked every 24 h (10 at a time),
  change tracker against the previous run
- disclosure.py: contact from security.txt (RFC 9116) -> CERT-In for government sites -> security@;
  draft reports reviewed by a person; status Found -> Reported -> Acknowledged -> Fixed (automatic Fixed)
- attacker_watch.py: reads the site's own access log; visitors move Normal -> Scouting -> Testing -> Attacking;
  alert on every escalation, so the warning comes before the attack (demo: demo/fake_attacker.py)

## Active mode improvements
- reflect_probe.py: discovers parameters that reflect input unescaped (harmless marker, permitted sites only)
- permission checkbox: browser check and probe run only with permission
- self-learning safeguard: at most 5 learned samples per scan
- every scan report also shows the passive protection grade

## New evaluations
- eval_base_protocol.py: base papers' own protocol for a fair comparison
- rule_baseline.py: proves ML is needed (rules flag every normal script)
- tests/benchmark.py: measured scan times
- tests/test_passive.py: 26 checks for all new parts

# What changed (October 2026)

## Why
The old model was trained on features of WHOLE web pages (average 80,000 characters) but used
on small code SEGMENTS at scan time, so live inputs were measured differently from training.
Two features (getElementById, getElementsByTagName) could never be non-zero at scan time.
On the same test sets the old model flagged 99.7% of normal website code as attacks and missed
25% of attacks once alert() was replaced by another action (models/old_vs_new.csv).

## Decoder (backend/decoder.py)
Now reverses 8 encodings, repeated until nothing changes: URL (double, %u, overlong UTF-8),
HTML entities, JS escapes (\x \u \u{} octal), CSS escapes, UTF-7, Base64 (data: and atob),
String.fromCharCode, and 'al'+'ert' splitting. Cleans fullwidth characters, /**/ and
java\tscript:. "Encoded" now means decoding revealed hidden code, so &copy; or %20 don't count.

## Model
- 55 segment-level features (backend/features.py), used for BOTH training and scanning
- generic event-handler feature catches handlers never seen in training
- real website code added as normal examples
- all data in ONE file, data/xss_shield_dataset.csv; data/add_data.py views it and adds to it
- de-duplicated on decoded text; train/test split by group so near-copies never cross
- augmentation: attacks with other actions + encoded copies of BOTH classes
- new evaluation: re-encoded data, swapped actions, real site code, unseen event families

## Removed (nothing used them)
models/: run_training.py (replaced by train.py), stacking_ensemble.py, leave_one_family_out.py,
adversarial_harden.py, validate_input.py, risk_engine.py, 10 unused .joblib files, v2_backup/,
training_results.csv, stacking_comparison.csv, hardening_history.csv
data/: extract_features.py, Data_66_featurs.csv, cleaned_dataset3_features.csv, final_dataset.csv
backend/app.py: unused /scan_dom endpoint; backend/threat_feed.py: duplicate CORS header
frontend/app.js: unused fetchJSON()

## Bugs fixed
- self-learning skipped the feature caps used by live scanning
- pages without a declared charset were decoded as ISO-8859-1
- javascript:void(0) links were reported as attacks
- README described a dashboard "Teach a new attack" button that does not exist

## Known gaps
- normal inline handlers (onclick="addToCart(42)") are rare in the data: run
  data/add_data.py --urls sites.txt, then models/train.py
- plain text with brackets, e.g. "search(red shoes)", can score as suspicious
- results were produced with HistGradientBoosting (xgboost not installed where they were made);
  run models/train.py once on your machine and update the About page with the new numbers
