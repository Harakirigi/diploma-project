"""ML-детектор аномальных потоков (обучение без учителя только на «нормальном» трафике).

Обучение без разметки атак позволяет находить и ранее неизвестные (zero-day) паттерны.
Поддерживаются 4 алгоритма — они сравниваются в `python -m netscope compare`:

* autoencoder — MLP-автоэнкодер, оценка = ошибка реконструкции (по умолчанию);
* ocsvm       — One-Class SVM (RBF), обучение на подвыборке;
* lof         — Local Outlier Factor в режиме novelty;
* iforest     — Isolation Forest (базовый вариант из литературы).
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from ..flows import FEATURES

ALGORITHMS = ("autoencoder", "ocsvm", "lof", "iforest")
CLIP = 50.0  # ограничение z-оценок: признаки с ~нулевой дисперсией в норме не должны «взрываться»


class FlowAnomalyDetector:
    def __init__(self, algorithm: str = "autoencoder", threshold_quantile: float = 0.995,
                 random_state: int = 42, max_train: int = 5000, trim: float = 0.0):
        if algorithm not in ALGORITHMS:
            raise ValueError(f"algorithm must be one of {ALGORITHMS}")
        self.algorithm = algorithm
        self.threshold_quantile = threshold_quantile
        self.random_state = random_state
        self.max_train = max_train
        # доля самых «странных» обучающих примеров, которые отбрасываются перед повторным
        # обучением: защита от атак, случайно попавших в период обучения
        self.trim = trim
        self.trimmed = 0
        self.scaler = StandardScaler()
        self.model = None
        self.threshold: float | None = None
        self.fitted = False

    @property
    def name(self) -> str:
        return {"autoencoder": "Autoencoder", "ocsvm": "OneClassSVM", "lof": "LOF",
                "iforest": "IsolationForest"}[self.algorithm]

    def _x(self, X: np.ndarray) -> np.ndarray:
        return np.clip(self.scaler.transform(X), -CLIP, CLIP)

    def _raw_score(self, Xs: np.ndarray) -> np.ndarray:
        if self.algorithm == "autoencoder":
            return ((self.model.predict(Xs) - Xs) ** 2).mean(axis=1)
        return -self.model.score_samples(Xs)

    def fit(self, X: np.ndarray) -> "FlowAnomalyDetector":
        X = np.asarray(X, dtype=float)
        self._fit_once(X)
        if self.trim > 0 and len(X) >= 100:
            # второй проход: модель учится без самых аномальных примеров, чтобы не подстраиваться
            # под атаку, попавшую в обучение. Порог же считается по ВСЕМ примерам: иначе на чистом
            # трафике он становится строже и растёт доля ложных срабатываний
            s = self._raw_score(self._x(X))
            keep = s <= np.quantile(s, 1 - self.trim)
            self.trimmed = int((~keep).sum())
            self._fit_once(X[keep])
        # порог = квантиль оценок на обучающем трафике (ожидаемая доля ложных ~ 1 - q)
        self.threshold = float(np.quantile(self._raw_score(self._x(X)), self.threshold_quantile))
        self.fitted = True
        return self

    def _fit_once(self, X: np.ndarray) -> None:
        self.scaler.fit(X)
        Xs = self._x(X)
        rs = np.random.RandomState(self.random_state)
        if self.algorithm == "autoencoder":
            self.model = MLPRegressor(hidden_layer_sizes=(12, 6, 12), max_iter=300,
                                      random_state=self.random_state).fit(Xs, Xs)
        elif self.algorithm == "ocsvm":
            sub = Xs[rs.choice(len(Xs), min(self.max_train, len(Xs)), replace=False)]
            self.model = OneClassSVM(gamma="scale", nu=0.01).fit(sub)
        elif self.algorithm == "lof":
            self.model = LocalOutlierFactor(n_neighbors=20, novelty=True).fit(Xs)
        else:
            self.model = IsolationForest(n_estimators=200, random_state=self.random_state, n_jobs=1).fit(Xs)

    def score(self, X: np.ndarray) -> np.ndarray:
        """Оценка аномальности: чем больше, тем аномальнее."""
        return self._raw_score(self._x(np.asarray(X, dtype=float)))

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.score(X) > self.threshold).astype(int)

    def save(self, path: str | Path) -> None:
        joblib.dump({"algorithm": self.algorithm, "scaler": self.scaler, "model": self.model,
                     "threshold": self.threshold, "features": FEATURES}, path)

    @classmethod
    def load(cls, path: str | Path) -> "FlowAnomalyDetector":
        d = joblib.load(path)
        obj = cls(algorithm=d["algorithm"])
        obj.scaler, obj.model, obj.threshold = d["scaler"], d["model"], d["threshold"]
        obj.fitted = True
        return obj
