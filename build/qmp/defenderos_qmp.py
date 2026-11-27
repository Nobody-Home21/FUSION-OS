#!/usr/bin/env python3
from __future__ import annotations
import argparse
import json
import socket
import sys
import time


def receive_message(stream) -> dict:
    while True:
        line = stream.readline()
        if not line:
            raise RuntimeError("QMP connection closed")
        message = json.loads(line.decode("utf-8"))
        if "event" in message:
            continue
        return message


def execute(host: str, port: int, command: str, arguments: dict | None, timeout: float) -> dict:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0) as sock:
                sock.settimeout(timeout)
                stream = sock.makefile("rwb", buffering=0)
                greeting = receive_message(stream)
                if "QMP" not in greeting:
                    raise RuntimeError("Invalid QMP greeting")
                stream.write(json.dumps({"execute": "qmp_capabilities"}).encode() + b"\r\n")
                capability = receive_message(stream)
                if "error" in capability:
                    raise RuntimeError(str(capability["error"]))
                request: dict[str, object] = {"execute": command}
                if arguments:
                    request["arguments"] = arguments
                stream.write(json.dumps(request).encode() + b"\r\n")
                return receive_message(stream)
        except (OSError, RuntimeError, json.JSONDecodeError) as error:
            last_error = error
            time.sleep(0.2)
    raise RuntimeError(f"Unable to execute QMP command {command}: {last_error}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Fusion OS QEMU Machine Protocol helper")
    parser.add_argument("command", choices=("query-status", "system_reset", "system_powerdown", "quit", "send-key"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=45454)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--key", help="QEMU qcode for send-key, for example ret or esc")
    args = parser.parse_args()
    command = args.command
    arguments = None
    if command == "send-key":
        if not args.key:
            parser.error("--key is required for send-key")
        command = "send-key"
        arguments = {"keys": [{"type": "qcode", "data": args.key}]}
    response = execute(args.host, args.port, command, arguments, args.timeout)
    print(json.dumps(response, indent=2, sort_keys=True))
    return 1 if "error" in response else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"QMP error: {error}", file=sys.stderr)
        raise SystemExit(2)
