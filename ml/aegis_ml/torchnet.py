"""The same network in PyTorch, to check the hand-written one against it."""

import numpy as np
import torch

from aegis_ml.network import Network


def build(net: Network) -> torch.nn.Sequential:
    """A PyTorch network holding exactly the NumPy network's weights, in float64."""
    layers = []
    count = len(net.sizes) - 1
    for i in range(1, count + 1):
        linear = torch.nn.Linear(net.sizes[i - 1], net.sizes[i], dtype=torch.float64)
        with torch.no_grad():
            linear.weight.copy_(torch.from_numpy(net.params[f"W{i}"].T.copy()))
            linear.bias.copy_(torch.from_numpy(net.params[f"b{i}"].copy()))
        layers.append(linear)
        if i < count:
            layers.append(torch.nn.ReLU())
    return torch.nn.Sequential(*layers)


def loss_fn(weights: np.ndarray | None):
    w = None if weights is None else torch.from_numpy(weights)
    return torch.nn.CrossEntropyLoss(weight=w)


def compare(net: Network, x: np.ndarray, y: np.ndarray, weights: np.ndarray | None) -> dict:
    """Largest differences between NumPy and PyTorch in probabilities, loss and gradients."""
    model = build(net)
    xt, yt = torch.from_numpy(x), torch.from_numpy(y)
    logits = model(xt)
    loss = loss_fn(weights)(logits, yt)
    loss.backward()
    p, _ = net.forward(x)
    ours, grads = net.gradients(x, y, weights)
    linears = [m for m in model if isinstance(m, torch.nn.Linear)]
    worst = 0.0
    for i, layer in enumerate(linears, start=1):
        worst = max(worst, float(np.abs(layer.weight.grad.numpy().T - grads[f"W{i}"]).max()))
        worst = max(worst, float(np.abs(layer.bias.grad.numpy() - grads[f"b{i}"]).max()))
    return {
        "probabilities": float(np.abs(torch.softmax(logits, 1).detach().numpy() - p).max()),
        "loss": abs(float(loss.detach()) - ours),
        "gradients": worst,
    }


def train(net: Network, x, y, weights, x_val, y_val, *, epochs=60, batch=256, rate=3e-3, seed=0, patience=8):
    """Trains a PyTorch copy with the same start, batches and optimiser settings."""
    torch.manual_seed(seed)
    model = build(net)
    optimiser = torch.optim.Adam(model.parameters(), lr=rate, betas=(0.9, 0.999), eps=1e-8)
    criterion = loss_fn(weights)
    rng = np.random.default_rng(seed)
    xt, yt, xv, yv = (torch.from_numpy(a) for a in (x, y, x_val, y_val))
    best, best_state, waited = np.inf, None, 0
    for _ in range(epochs):
        order = rng.permutation(len(x))
        for start in range(0, len(x), batch):
            rows = torch.from_numpy(order[start : start + batch])
            optimiser.zero_grad()
            criterion(model(xt[rows]), yt[rows]).backward()
            optimiser.step()
        with torch.no_grad():
            val = float(criterion(model(xv), yv))
        if val < best - 1e-5:
            best, best_state, waited = val, {k: v.clone() for k, v in model.state_dict().items()}, 0
        else:
            waited += 1
            if waited >= patience:
                break
    model.load_state_dict(best_state)
    return model


def predict(model: torch.nn.Sequential, x: np.ndarray) -> np.ndarray:
    with torch.no_grad():
        return torch.softmax(model(torch.from_numpy(x)), 1).numpy()
