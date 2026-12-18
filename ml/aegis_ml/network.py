"""A small neural network written with NumPy alone: forward pass, softmax with
cross-entropy, backpropagation and Adam. 14 -> 32 -> 16 -> 6 with ReLU, 1,110
parameters for feature set v2 (982 for v1).

Written out by hand so that each step can be checked: `gradient_check` compares
backpropagation with finite differences, and a test compares it with PyTorch.
"""

from dataclasses import dataclass, field
from itertools import pairwise

import numpy as np

LAYERS = (32, 16)


@dataclass
class Network:
    sizes: tuple[int, ...]
    params: dict[str, np.ndarray] = field(default_factory=dict)

    @classmethod
    def create(cls, inputs: int, classes: int, seed: int) -> "Network":
        """He initialisation, suited to ReLU."""
        rng = np.random.default_rng(seed)
        sizes = (inputs, *LAYERS, classes)
        net = cls(sizes)
        for i, (a, b) in enumerate(pairwise(sizes), start=1):
            net.params[f"W{i}"] = rng.normal(0, np.sqrt(2 / a), (a, b))
            net.params[f"b{i}"] = np.zeros(b)
        return net

    @property
    def count(self) -> int:
        return sum(p.size for p in self.params.values())

    def forward(self, x: np.ndarray) -> tuple[np.ndarray, list]:
        """Probabilities for each class, and what backpropagation needs.
        Z = XW + b, A = ReLU(Z); the last layer uses softmax."""
        cache, a = [], x
        last = len(self.sizes) - 1
        for i in range(1, last + 1):
            z = a @ self.params[f"W{i}"] + self.params[f"b{i}"]
            cache.append((a, z))
            a = np.maximum(z, 0) if i < last else softmax(z)
        return a, cache

    def loss(self, x: np.ndarray, y: np.ndarray, weights: np.ndarray | None = None) -> float:
        p, _ = self.forward(x)
        return cross_entropy(p, y, weights)

    def gradients(
        self, x: np.ndarray, y: np.ndarray, weights: np.ndarray | None = None
    ) -> tuple[float, dict]:
        """Backpropagation by the chain rule.

        For softmax with cross-entropy, dL/dZ = (P - Y) / n, scaled by each row's
        class weight. Then for each layer, from the last:
        dW = A_prev^T dZ, db = sum(dZ), dA_prev = dZ W^T, dZ_prev = dA_prev * (Z_prev > 0)."""
        p, cache = self.forward(x)
        n = len(x)
        w = np.ones(n) if weights is None else weights[y]
        loss = cross_entropy(p, y, weights)
        dz = p.copy()
        dz[np.arange(n), y] -= 1
        dz *= (w / w.sum())[:, None]
        grads = {}
        for i in range(len(self.sizes) - 1, 0, -1):
            a_prev, _ = cache[i - 1]
            grads[f"W{i}"] = a_prev.T @ dz
            grads[f"b{i}"] = dz.sum(axis=0)
            if i > 1:
                _, z_prev = cache[i - 2]
                dz = (dz @ self.params[f"W{i}"].T) * (z_prev > 0)
        return loss, grads

    def predict(self, x: np.ndarray) -> np.ndarray:
        return self.forward(x)[0]


def softmax(z: np.ndarray) -> np.ndarray:
    """P(y_i) = e^z_i / sum_j e^z_j, shifted by the maximum to avoid overflow."""
    e = np.exp(z - z.max(axis=1, keepdims=True))
    return e / e.sum(axis=1, keepdims=True)


def cross_entropy(p: np.ndarray, y: np.ndarray, weights: np.ndarray | None = None) -> float:
    """L = -sum y_i log(p_i), averaged over rows, each weighted by its class."""
    w = np.ones(len(y)) if weights is None else weights[y]
    picked = np.clip(p[np.arange(len(y)), y], 1e-12, 1)
    return float(-(w * np.log(picked)).sum() / w.sum())


@dataclass
class Adam:
    """Adam: moving averages of the gradient and its square, corrected for their start at zero."""

    rate: float = 1e-3
    beta1: float = 0.9
    beta2: float = 0.999
    epsilon: float = 1e-8
    step: int = 0
    m: dict = field(default_factory=dict)
    v: dict = field(default_factory=dict)

    def update(self, params: dict, grads: dict) -> None:
        self.step += 1
        for k, g in grads.items():
            self.m[k] = self.beta1 * self.m.get(k, 0) + (1 - self.beta1) * g
            self.v[k] = self.beta2 * self.v.get(k, 0) + (1 - self.beta2) * g * g
            m = self.m[k] / (1 - self.beta1**self.step)
            v = self.v[k] / (1 - self.beta2**self.step)
            params[k] -= self.rate * m / (np.sqrt(v) + self.epsilon)


def train(net: Network, x, y, weights, x_val, y_val, *, epochs=60, batch=256, rate=3e-3, seed=0, patience=8):
    """Mini-batch training. Keeps the weights with the lowest validation loss."""
    rng, adam = np.random.default_rng(seed), Adam(rate)
    best, best_params, waited, history = np.inf, None, 0, []
    for epoch in range(epochs):
        order = rng.permutation(len(x))
        for start in range(0, len(x), batch):
            rows = order[start : start + batch]
            _, grads = net.gradients(x[rows], y[rows], weights)
            adam.update(net.params, grads)
        val = net.loss(x_val, y_val, weights)
        history.append({"epoch": epoch + 1, "train": net.loss(x, y, weights), "validation": val})
        if val < best - 1e-5:
            best, best_params, waited = val, {k: v.copy() for k, v in net.params.items()}, 0
        else:
            waited += 1
            if waited >= patience:
                break
    net.params = best_params
    return history


def gradient_check(net: Network, x, y, weights=None, epsilon=1e-5, samples=40, seed=0) -> float:
    """Largest relative difference between backpropagation and central differences,
    (L(w+e) - L(w-e)) / 2e, over a sample of parameters in every layer."""
    _, grads = net.gradients(x, y, weights)
    rng, worst = np.random.default_rng(seed), 0.0
    for name, param in net.params.items():
        for idx in [tuple(rng.integers(0, s) for s in param.shape) for _ in range(samples)]:
            old = param[idx]
            param[idx] = old + epsilon
            up = net.loss(x, y, weights)
            param[idx] = old - epsilon
            down = net.loss(x, y, weights)
            param[idx] = old
            numeric = (up - down) / (2 * epsilon)
            exact = grads[name][idx]
            worst = max(worst, abs(numeric - exact) / max(1e-8, abs(numeric) + abs(exact)))
    return worst
