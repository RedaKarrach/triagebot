"""S2 - unsupervised candidates for the behaviour model (STUDENT SCAFFOLD).

Return {name: (detector, param_grid)}. A detector needs fit(X) and score_samples(X)
(higher = more normal). The 10 per-IP features are standardised by the harness.

How can we compare detectors without labels? The harness injects synthetic attacker profiles
(low-and-slow, credential stuffing, success after failure, burst, reconnaissance) among the
30 real IPs and measures the average precision of finding them. It also reports the rank of
the only real IP with a successful login after failures (119.137.62.142).

Requirements (TestS2Unsupervised): at least 3 different detector types, each exposing
score_samples, and at least 3 of them tuned with >= 2 grid points.

Ideas: LocalOutlierFactor(novelty=True) (n_neighbors), OneClassSVM (nu, gamma),
EllipticEnvelope (contamination). With only 30 points, which assumptions still hold?
"""
from sklearn.covariance import EllipticEnvelope
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM


def candidates() -> dict:
    return {
        # Example (given): the LAB_04 model.
        "isolation_forest": (IsolationForest(random_state=42), {"n_estimators": [100, 300], "max_features": [0.6, 1.0]}),
        # Density: an IP is abnormal if it sits in a sparser region than its k neighbours.
        "lof": (LocalOutlierFactor(novelty=True), {"n_neighbors": [3, 5, 10]}),
        # Boundary: smallest region (RBF kernel) that contains most of the normal points.
        "one_class_svm": (OneClassSVM(kernel="rbf"), {"nu": [0.05, 0.1, 0.2], "gamma": ["scale", 0.05]}),
        # Gaussian: robust covariance (MCD) + Mahalanobis distance. Assumes one elliptical cluster.
        "elliptic_envelope": (EllipticEnvelope(random_state=42, support_fraction=0.9),
                              {"contamination": [0.05, 0.1, 0.2]}),
    }
