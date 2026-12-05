"""Small dependency-free SMOTE implementation.

``imbalanced-learn`` is not installed in this environment, so this module
provides the one operation the experiments need: interpolate new minority-class
rows between existing minority rows and their nearest neighbours. The minority
features are standardised first so large-magnitude columns (file counts, sizes)
do not dominate the distance metric.

SMOTE is a training-time resampler. Callers must apply it only to the training
side of a split; feeding synthetic rows into the evaluation side would inflate
the score and is never done here.
"""
from __future__ import annotations

import numpy as np
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler


def smote(
    X: np.ndarray,
    y: np.ndarray,
    seed: int,
    k_neighbors: int = 5,
) -> tuple[np.ndarray, np.ndarray, int]:
    """Balance the minority class; return (X, y, synthetic_count)."""
    X = np.asarray(X, dtype=float)
    y = np.asarray(y)
    classes, counts = np.unique(y, return_counts=True)
    if len(classes) < 2:
        return X, y, 0

    minority = classes[int(np.argmin(counts))]
    majority_count = int(counts.max())
    minority_count = int(counts.min())
    synthetic_count = majority_count - minority_count
    minority_rows = X[y == minority]
    if synthetic_count <= 0 or len(minority_rows) < 2:
        return X, y, 0

    k = max(1, min(k_neighbors, len(minority_rows) - 1))
    scaler = StandardScaler().fit(minority_rows)
    scaled = scaler.transform(minority_rows)
    neighbours = NearestNeighbors(n_neighbors=k + 1).fit(scaled)
    indices = neighbours.kneighbors(scaled, return_distance=False)[:, 1:]

    rng = np.random.default_rng(seed)
    source = rng.integers(0, len(minority_rows), synthetic_count)
    target = indices[source, rng.integers(0, k, synthetic_count)]
    gap = rng.random((synthetic_count, X.shape[1]))
    synthetic = scaled[source] + gap * (scaled[target] - scaled[source])
    synthetic = scaler.inverse_transform(synthetic)

    return (
        np.vstack([X, synthetic]),
        np.concatenate([y, np.full(synthetic_count, minority)]),
        synthetic_count,
    )
