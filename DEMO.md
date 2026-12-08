# XSS Shield — demo guide (about 8 minutes)

## Before the demo (10 minutes earlier)
1. Double-click **XSS_SHIELD.bat** → **7 Check setup**: Python packages and model files must say OK.
2. **1 Start XSS Shield**: wait for "Ready."; the dashboard opens. The top-right pill must say **Model ready**.
3. Check internet: open https://example.com in the browser. No internet? Follow the *Without internet* notes.
4. Keep a terminal open in the project folder (for step 5): `cd C:\XSS-Shield`

## 1. Scanner — "XSS or not" (2 minutes)
- Press the example **Reflected**. Say: *"The link carries attack code. XSS Shield judged it from the address and
  left that part out of the visit, so no attack was sent to the website."* Point at **"Not sent to the site"**,
  the decoded code, *Why it was flagged*, *What you should do* and the protection grade.
- Press **Encoded**: an attack hidden with URL encoding is decoded and found.
- Press **DOM-based**: the attack is in the `#` part, which browsers never send to the server; still found.
- Press **Normal page** (Wikipedia): clean — *"Nothing in the link or on the page looked like an XSS attack."*
- Type any real website you like → clean, in about a second.

*Without internet:* the three attack examples still work — the page cannot be opened, but the attack in the
link is found ("Not known: page not opened"). Only "Normal page" needs internet.

## 2. Models — how good it is (1.5 minutes)
- Cards: **99.88%** test accuracy, **98.7%** on the independent validation set, Attacker Watch model **98%**.
- *All models compared*: the stacking ensemble against six other models.
- *On real websites*: **all opened real websites judged clean, 0 pieces of real code flagged; 99.6% of attack
  links detected without opening them.** Say: *"We tested on real websites, not only on test cases."*

## 3. Attacker watch — normal logs (1 minute)
- **Upload log file**: site `https://www.example-college.ac.in/`, file **samples\normal_access.log**.
- 15 visitors appear, **all Normal** — *"normal visitors are not flagged."*

## 4. Attacker watch — live test traffic (2 minutes)
- **Follow this log**: site `https://www.example-college.ac.in/`, path `C:\XSS-Shield\samples\live_access.log`.
- In the terminal: `python samples\live_traffic.py` and press Enter (about 2 minutes; `--speed 16` for 1 minute).
- Watch (refreshes every 3 seconds): a **scanner tool** turns **Scouting**; then a visitor with a normal browser
  goes **Scouting → Testing → Attacking**. Say: *"It warned us at Testing, before the real attack."*
- Show **Incidents** (change one to *Investigating*) and **Alerts**. Visitors are salted hashes, never IP addresses.

## 5. Passive monitor and Overview (1 minute)
- Passive monitor → **Your websites** → add `https://example.com/` → graded A–F within seconds (needs internet).
  If the status line says a run of the Tranco list is in progress, that is the regular background check of
  India's top sites; your website is still checked at once.
- **Overview**: model in use, scans, weakest grade of your websites, open incidents.

## Questions you may get
| Question | Answer |
|---|---|
| Does it attack websites? | No. One normal visit; code in a link is judged from the address and never sent. |
| How do you know it works on real sites? | 300 real websites: every one that opened was judged clean, confirmed on a fresh set; 99.6% of attack links caught. |
| DOM-based XSS without a browser? | The # part is judged by the model; it counts as running when the page's own script reads the address into a sink. |
| Is 0% false alarms guaranteed? | No — observed on our test set and real websites; stated as a limitation. |

## Repeating the demo
- Run `python samples\live_traffic.py` again: each run uses new visitor addresses, so it starts from Normal.
- Uploading the same file twice is ignored (duplicate lines are rejected); the visitors stay listed.
- Stop: **XSS_SHIELD.bat → 3 Stop XSS Shield**.

## Sample files (samples/)
| File | What it is |
|---|---|
| normal_access.log | 184 requests from 15 normal visitors to a college website (Apache/Nginx "combined" format) |
| attack_access.log | 126 requests: 6 normal visitors, a scanner tool, and a visitor who scouts, tests and attacks |
| live_traffic.py | Replays a sample log into samples/live_access.log line by line (only writes a local file) |

All addresses are from the ranges reserved for documentation (203.0.113.x, 198.51.100.x, 192.0.2.x).
