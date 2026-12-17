"""Runs on the edge network only and tries to go around the gateway."""

import socket

TARGETS = {
    "bank-a-customer": 8000,
    "bank-a-admin": 8000,
    "bank-b-customer": 8000,
    "bank-b-admin": 8000,
    "gateway": 9000,
    "control-plane": 8000,
    "postgres": 5432,
    "redis": 6379,
    "envoy": 3128,  # the way out, which is for backends only
}


def main() -> None:
    socket.create_connection(("envoy", 8080), 3).close()  # the edge itself is reachable
    reached = []
    for host, port in TARGETS.items():
        try:
            socket.create_connection((host, port), 2).close()
            reached.append(host)
        except OSError:
            print(f"PASS  cannot reach {host}:{port} from the edge")
    if reached:
        raise SystemExit(f"FAIL  reached {reached} without the gateway")


main()
