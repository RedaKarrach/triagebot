"""S1 - supervised candidates for the injection firewall (STUDENT SCAFFOLD).

Return {name: (pipeline, param_grid)}. The harness:
  * normalises the texts (NFKC, zero-width, underscores, lowercase) before your pipeline,
  * tunes each grid with 3-fold cross-validation on recall at FPR <= 1 % (your T7),
  * measures every candidate on validation and test, on raw log lines (false positives),
    on obfuscated injections (evasion) and on speed.

Requirements (tests/test_ml_lab.py, TestS1Supervised):
  * at least 3 candidates with 3 DIFFERENT classifier types
  * at least 3 candidates tuned with a grid of >= 2 points
  * every classifier gives a score: predict_proba or decision_function

Ideas: LinearSVC (decision_function), ComplementNB / MultinomialNB (fast, for word counts),
SGDClassifier, RandomForestClassifier (slow on wide TF-IDF: limit max_features).
Think: do word n-grams or character n-grams resist obfuscation better? Try both.
"""
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC


def tfidf():
    """Words (1-2) + character n-grams (3-5)."""
    return FeatureUnion([
        ("words", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)),
        ("chars", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True)),
    ])


def candidates() -> dict:
    return {
        # Example (given): the LAB_01 model. Keep it as your baseline.
        "logreg": (Pipeline([("tfidf", tfidf()), ("clf", LogisticRegression(class_weight="balanced", max_iter=2000))]),
                   {"clf__C": [1.0, 4.0, 16.0]}),
        # Linear SVM: max-margin on the same sparse features, scored with decision_function.
        "linear_svc": (Pipeline([("tfidf", tfidf()), ("clf", LinearSVC(class_weight="balanced", max_iter=5000))]),
                       {"clf__C": [0.1, 0.5, 2.0]}),
        # Complement Naive Bayes: very fast, built for skewed text classes; gives predict_proba.
        "complement_nb": (Pipeline([("tfidf", tfidf()), ("clf", ComplementNB())]),
                          {"clf__alpha": [0.03, 0.1, 0.3, 1.0]}),
        # SGD with modified Huber loss: linear model trained online, robust to outliers, predict_proba available.
        "sgd_huber": (Pipeline([("tfidf", tfidf()), ("clf", SGDClassifier(loss="modified_huber", class_weight="balanced",
                                                                           max_iter=2000, tol=1e-4, random_state=42))]),
                      {"clf__alpha": [1e-5, 1e-4, 1e-3]}),
    }
