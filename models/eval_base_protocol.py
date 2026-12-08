"""
Fair comparison with the base papers: evaluate under THEIR protocol.

The base papers use only the Kaggle XSS dataset, a random train/test split (Hamzah et al.: 70/30)
and word counts (CountVectorizer). This script runs:
  A. their method   - CountVectorizer + Random Forest, random 70/30 split of the Kaggle data
  B. our features   - XSS Shield decoder + 55 features + Random Forest, same split
  C. our ensemble   - XSS Shield decoder + 55 features + stacking ensemble, same split
So the numbers can be compared directly with Table 2.1/2.2.

Run:  cd models && python eval_base_protocol.py       (writes base_protocol_results.csv)
"""
import os
import sys
import warnings

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

warnings.filterwarnings("ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend")); sys.path.insert(0, HERE)
from config import DATASET     # noqa: E402
import train as T              # noqa: E402  (same features and ensemble as the real model)


def report(name, y, p):
    r = {"method": name, "accuracy": accuracy_score(y, p), "precision": precision_score(y, p),
         "recall": recall_score(y, p), "f1": f1_score(y, p)}
    print(f"  {name:48} acc {r['accuracy']:.2%}  prec {r['precision']:.2%}  rec {r['recall']:.2%}  F1 {r['f1']:.2%}")
    return r


def main():
    df = pd.read_csv(DATASET)
    k = df[df.source == "kaggle_text"].reset_index(drop=True)
    print(f"Kaggle-only data: {len(k):,} samples; random 70/30 split (as in Hamzah et al.)")
    tr, te = train_test_split(k, test_size=0.3, random_state=42, stratify=k.label)
    rows = []
    vec = CountVectorizer(token_pattern=r"[^\s]+", lowercase=True, max_features=20000)
    rf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42).fit(vec.fit_transform(tr.text), tr.label)
    rows.append(report("A. Base-paper method (CountVectorizer + RF)", te.label, rf.predict(vec.transform(te.text))))
    Xtr, _ = T.featurize(tr.text.tolist()); Xte, gte = T.featurize(te.text.tolist())
    rf2 = RandomForestClassifier(n_estimators=400, n_jobs=-1, random_state=42).fit(Xtr, tr.label)
    rows.append(report("B. XSS Shield features + RF", te.label, T.system_predict(rf2, Xte, gte)[0]))
    from sklearn.ensemble import StackingClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.base import clone
    stack = StackingClassifier([(n, clone(T.candidates()[n])) for n in T.STACK_MEMBERS],
                               final_estimator=LogisticRegression(max_iter=3000), cv=5, n_jobs=-1).fit(Xtr, tr.label)
    rows.append(report("C. XSS Shield stacking ensemble", te.label, T.system_predict(stack, Xte, gte)[0]))
    pd.DataFrame(rows).round(4).to_csv(os.path.join(HERE, "base_protocol_results.csv"), index=False)


if __name__ == "__main__":
    main()
