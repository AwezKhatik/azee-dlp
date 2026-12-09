"""Dedicated frozen Windows SCM entry. No user configuration or CLI dispatch."""
import sys

from azee_agent.device_service import ServiceError, run_service


if __name__ == "__main__":
    try:
        raise SystemExit(run_service())
    except ServiceError:
        print("Azee-DLP device-control service could not start. Check its protected installation in Windows Services.", file=sys.stderr)
        raise SystemExit(1)
