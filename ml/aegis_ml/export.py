"""ONNX files, checked against the models they came from, and a registry entry for each.

Pickle files can run code when loaded, so models leave training only as ONNX,
which is data, and each is identified by its SHA-256.
"""

import hashlib
from pathlib import Path

import numpy as np
import onnx
import onnxruntime
from onnx import TensorProto, helper
from onnxmltools.convert import convert_xgboost
from onnxmltools.convert.common.data_types import FloatTensorType as XgbFloat
from skl2onnx import to_onnx
from skl2onnx.common.data_types import FloatTensorType

OPSET = {"": 17, "ai.onnx.ml": 3}


def sklearn_model(model, inputs: int) -> onnx.ModelProto:
    options = {id(model): {"zipmap": False}} if hasattr(model, "predict_proba") else None
    return to_onnx(model, initial_types=[("features", FloatTensorType([None, inputs]))], target_opset=OPSET,
                   options=options)  # fmt: skip


def xgboost_model(model, inputs: int) -> onnx.ModelProto:
    converted = convert_xgboost(
        model, initial_types=[("features", XgbFloat([None, inputs]))], target_opset=15
    )
    converted.graph.name = "xgboost"  # the converter picks a random name, which would change the file's hash
    return converted


def network_model(net, scale) -> onnx.ModelProto:
    """Standardisation, then Z = XW + b with ReLU, then softmax: the NumPy network as a graph."""
    nodes, inits = [], []

    def const(name, value):
        inits.append(
            helper.make_tensor(name, TensorProto.FLOAT, value.shape, value.astype(np.float32).ravel())
        )

    const("mean", scale.mean)
    const("std", scale.std)
    nodes += [
        helper.make_node("Sub", ["features", "mean"], ["c"]),
        helper.make_node("Div", ["c", "std"], ["a0"]),
    ]
    last = len(net.sizes) - 1
    for i in range(1, last + 1):
        const(f"W{i}", net.params[f"W{i}"])
        const(f"b{i}", net.params[f"b{i}"])
        nodes.append(helper.make_node("MatMul", [f"a{i - 1}", f"W{i}"], [f"m{i}"]))
        nodes.append(helper.make_node("Add", [f"m{i}", f"b{i}"], [f"z{i}"]))
        nodes.append(helper.make_node("Relu" if i < last else "Softmax", [f"z{i}"], [f"a{i}" if i < last else "probabilities"],
                                      **({} if i < last else {"axis": 1})))  # fmt: skip
    graph = helper.make_graph(
        nodes, "network",
        [helper.make_tensor_value_info("features", TensorProto.FLOAT, [None, net.sizes[0]])],
        [helper.make_tensor_value_info("probabilities", TensorProto.FLOAT, [None, net.sizes[-1]])], inits,
    )  # fmt: skip
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 17)])
    onnx.checker.check_model(model)
    return model


def run(model: onnx.ModelProto, x: np.ndarray) -> list[np.ndarray]:
    options = onnxruntime.SessionOptions()
    options.intra_op_num_threads = 1
    session = onnxruntime.InferenceSession(
        model.SerializeToString(), options, providers=["CPUExecutionProvider"]
    )
    return session.run(None, {session.get_inputs()[0].name: x.astype(np.float32)})


def probabilities(outputs: list[np.ndarray]) -> np.ndarray:
    """The output that holds class probabilities, whichever converter made the model."""
    return next(o for o in outputs if o.ndim == 2)


def canonical(model: onnx.ModelProto) -> bytes:
    """The same model gives the same bytes: converters list opsets in set order."""
    imports = sorted(model.opset_import, key=lambda o: o.domain)
    del model.opset_import[:]
    model.opset_import.extend(imports)
    return model.SerializeToString()


def save(model: onnx.ModelProto, folder: Path, name: str) -> tuple[str, str]:
    data = canonical(model)
    (folder / f"{name}.onnx").write_bytes(data)
    return f"{name}.onnx", hashlib.sha256(data).hexdigest()


def difference(native: np.ndarray, exported: np.ndarray) -> float:
    return float(np.abs(native.astype(np.float64) - exported.astype(np.float64)).max())
