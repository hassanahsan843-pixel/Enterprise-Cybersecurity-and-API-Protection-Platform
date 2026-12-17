# ADR 0004: Go for per-event work, Python for administration and ML

Status: accepted, 17 December 2026.

Anything handling each request or event is written in Go: the gateway and the stream processor. The control plane, scanner and ML are Python. Windowed features are computed once, in Go, and used for both training and live scoring, so the two cannot drift apart.

The gateway never calls an ML service during a request. It reads cached scores.
