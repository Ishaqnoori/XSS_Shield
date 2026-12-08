"""
Check self-learning without touching your real model: the model and logs are
backed up first and restored at the end, and the test uses its own temporary
database, so it works the same whatever your real database contains.

Run:  python tests/test_learning.py
"""
import os
import shutil
import tempfile
import time

from support import case, finish

import app as api                     # noqa: E402
import database as db                 # noqa: E402
from config import MIN_VALIDATION_ACC, VALIDATION_FILE    # noqa: E402
import learner                        # noqa: E402
import model                          # noqa: E402
from config import LOGS_DIR, MODEL_FILE   # noqa: E402

PAYLOAD = "<svg><animate onbegin=prompt(1) attributeName=x dur=1s>"


def wait():
    for _ in range(120):
        if not learner.status["running"]:
            return learner.status["last"]
        time.sleep(0.5)


def expected_kept(rep, minimum):
    """What the promotion rules say the decision must be, from the numbers the learner reported."""
    d = rep["decision"]
    if not d["enough_validation"]:
        return False
    per_class_ok = all(v >= minimum for v in d["after_per_class"].values()) and \
        all(d["after_per_class"][k] >= d["before_per_class"][k] for k in d["before_per_class"])
    return bool(d["old_accuracy_ok"] and per_class_ok and d["earlier_learned_ok"])


def main():
    tmp = tempfile.mkdtemp()
    real_db = db.DB_FILE
    db.DB_FILE = os.path.join(tmp, "learning_test.db")       # own, EMPTY database: the test never depends on
    db._ready.discard(db.DB_FILE)                            # (or changes) what is in your real logs/xss_shield.db
    backup_file = MODEL_FILE.replace(".joblib", ".backup.joblib")
    had_backup = os.path.exists(backup_file)
    shutil.copy2(MODEL_FILE, tmp)                      # copy2 keeps the date the model was trained
    if os.path.exists(LOGS_DIR):
        shutil.copytree(LOGS_DIR, os.path.join(tmp, "logs"))
    client = api.app.test_client()
    learner.VALIDATION_FILE = os.path.join(tmp, "no_validation_file.csv")   # start WITHOUT the validation set
    try:
        before = model.score([PAYLOAD])[0]["probability"]
        r = client.post("/api/learn", json={"text": PAYLOAD, "label": 1})
        case("A taught example is queued for learning", r.status_code == 202, r.get_json())
        rep = wait()
        case("Not promoted while there is no independent validation set", rep and not rep["kept"] and rep["in_review"],
                             rep and rep.get("note"))
        H = {}
        for v in ["<details open ontoggle=prompt(71)>", "<svg><animate onbegin=prompt(72) attributeName=x>", "<marquee onstart=prompt(73)>"]:
            client.post("/api/learn", json={"text": v, "label": 1, "validation": True}, headers=H)
        case("Three attack samples alone are still not enough (balanced set needed)",
                             learner.retry_pending() == 0)
        learner.VALIDATION_FILE = VALIDATION_FILE              # now load the hand-written balanced validation set
        learner.MIN_VALIDATION_ACC = 1.01                      # a minimum no model can reach ...
        learner.seed_validation(); learner.retry_pending()
        rep = wait()
        case("Not promoted below the minimum validation accuracy (even without regression)",
                             rep and not rep["kept"] and not rep["validation_passed"], rep and rep["validation"])
        learner.MIN_VALIDATION_ACC = 0.80                      # TEST ONLY: low enough for the current model, to test promotion
        learner.learn(PAYLOAD, 1, "admin")
        rep = wait()
        case("Promotion decision follows the rules exactly", rep is not None and rep["kept"] == expected_kept(rep, 0.80),
                             rep and rep.get("decision"))
        case("Learning ran to a decision (kept, or refused with the reason)", rep is not None and "validation" in rep,
                             rep and rep["validation"])
        case("Stacking meta-classifier update is validated (refit or keep)", bool(rep and (rep.get("meta_classifier")
                             or not hasattr(model._model, "final_estimator_"))), rep and rep.get("meta_classifier"))
        after = model.score([PAYLOAD])[0]["probability"]
        case("Learned attack is still detected with high confidence", after >= 0.9, f"{before:.3f} -> {after:.3f}")

        r = client.post("/api/learn", json={"text": "<body onpageshow=confirm(1)>", "label": 1}, headers=H)
        rep = wait()
        case("Dashboard example is accepted and decided by the same rules",
                             r.status_code == 202 and rep is not None and rep["kept"] == expected_kept(rep, 0.80), rep and rep.get("decision"))
        r = client.post("/api/learn", json={"text": "x", "label": 5}, headers=H)
        case("Bad label is rejected", r.status_code == 400)

        lt = "<u onmouseover=prompt(777)>already</u>"
        if not db.sample_by_text(lt):
            db.add_learning_sample(lt, 1, "test", "learned")      # a sample learned earlier
        before = db.sample_by_text(lt)
        rep = learner.update_model([(lt, 1, "again")])
        case("An already learned sample is skipped, not trained again", "already learned" in rep.get("rejected", [])
                             and db.sample_by_text(lt)["updated_at"] == before["updated_at"], rep.get("rejected"))
        learner.MAX_DROP = -1.0                                # force the safety check to fail
        rep = learner.update_model([("<b>hi</b>", 0, "test")])
        learner.MAX_DROP = 0.005
        case("Update is undone if accuracy would drop", rep["kept"] is False)
        case("History is saved to logs/learning_log.json",
                             os.path.exists(learner.HISTORY_FILE))
    finally:
        db.DB_FILE = real_db
        shutil.copy2(os.path.join(tmp, os.path.basename(MODEL_FILE)), MODEL_FILE)
        shutil.rmtree(LOGS_DIR, ignore_errors=True)
        if os.path.exists(os.path.join(tmp, "logs")):
            shutil.copytree(os.path.join(tmp, "logs"), LOGS_DIR)
        if not had_backup and os.path.exists(backup_file):
            os.remove(backup_file)
        model.reload()
        learner.MIN_VALIDATION_ACC = MIN_VALIDATION_ACC
        print("\nYour model and logs were restored.")
    finish()


if __name__ == "__main__":
    main()
