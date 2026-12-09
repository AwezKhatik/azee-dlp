"""Measure heartbeat and policy-sync capacity against an authorized lab server."""
import argparse
import asyncio
from collections import Counter
import json
import math
import hashlib
import uuid
from datetime import datetime, timezone
import ssl
from pathlib import Path
import time
from urllib.parse import urlsplit

import httpx


async def measure(args, tokens):
    pending = asyncio.Queue(maxsize=args.concurrency * 2)
    counters = Counter()
    latency = []
    versions = dict.fromkeys(tokens, args.policy_version)
    mixed_every = getattr(args, 'mixed_every', 0)
    refresh_stale = getattr(args, 'refresh_stale', False)
    timeout = httpx.Timeout(15)
    limits = httpx.Limits(max_connections=args.concurrency, max_keepalive_connections=args.concurrency)
    verify = ssl.create_default_context(cafile=str(args.ca_file)) if getattr(args, 'ca_file', None) else True
    async with httpx.AsyncClient(base_url=args.origin, timeout=timeout, limits=limits, verify=verify,
                                 trust_env=False, follow_redirects=False) as client:
        async def worker():
            while True:
                work = await pending.get()
                if work is None:
                    return
                index, token, began = work
                headers = {"Authorization": "Bearer " + token}

                async def request(method, path, **kwargs):
                    counters["http_attempted"] += 1
                    response = await client.request(method, path, headers=headers, **kwargs)
                    counters[f"http_{response.status_code}"] += 1
                    response.raise_for_status()
                    return response.json()

                try:
                    version = versions[token]
                    if args.cold:
                        snapshot = await request("GET", "/api/agent/policies")
                        version = snapshot["version"]
                    heartbeat = await request("POST", "/api/agent/heartbeat",
                                              json={"policy_version": version, "capabilities": []})
                    if heartbeat["policy_version"] != version:
                        counters["stale"] += 1
                        if refresh_stale:
                            snapshot = await request('GET', '/api/agent/policies')
                            versions[token] = snapshot['version']
                            acknowledged = await request('POST', '/api/agent/heartbeat',
                                json={'policy_version': snapshot['version'], 'capabilities': []})
                            counters['rollout_converged' if acknowledged['policy_version'] == snapshot['version'] else 'rollout_raced'] += 1
                    else:
                        counters["current"] += 1
                    if mixed_every and index % mixed_every == 0:
                        sample = 'Synthetic load-test card: 4111 1111 1111 1111'
                        payload = {'client_event_id': str(uuid.uuid4()),
                                   'occurred_at': datetime.now(timezone.utc).isoformat(),
                                   'channel': 'managed_transfer', 'operation': 'load_probe',
                                   'filename': 'synthetic-load-probe.txt', 'text': sample,
                                   'file_size': len(sample), 'file_sha256': hashlib.sha256(sample.encode()).hexdigest(),
                                   'application': 'azee-staging-load-probe', 'enforcement': 'observed'}
                        decision = await request('POST', '/api/agent/evaluate', json=payload)
                        if decision.get('inspection_complete') is not True or decision.get('action') not in {'allow', 'audit', 'warn', 'block'}:
                            raise ValueError('Invalid staging decision')
                        if isinstance(decision.get('decision_receipt'), str):
                            payload['decision_receipt'] = decision['decision_receipt']
                        await request('POST', '/api/agent/events', json=payload)
                        counters['mixed_cycles'] += 1
                except (httpx.HTTPError, ValueError, KeyError, TypeError):
                    counters["failed"] += 1
                finally:
                    latency.append((time.perf_counter() - began) * 1000)

        workers = [asyncio.create_task(worker()) for _ in range(args.concurrency)]
        started = time.perf_counter()
        for index in range(len(tokens) * args.rounds):
            await asyncio.sleep(max(0, started + index / args.rate - time.perf_counter()))
            try:
                pending.put_nowait((index, tokens[index % len(tokens)], started + index / args.rate))
            except asyncio.QueueFull:
                counters["generator_queue_full"] += 1
        for _ in workers:
            await pending.put(None)
        await asyncio.gather(*workers)
        elapsed = time.perf_counter() - started

    latency.sort()

    def percentile(q):
        return round(latency[math.ceil(q * len(latency)) - 1], 1) if latency else None

    return {"endpoints": len(tokens), "rounds": args.rounds, "cold": args.cold,
            'mixed_every': mixed_every, 'refresh_stale': refresh_stale,
            "offered_cycles_per_second": args.rate, "elapsed_seconds": round(elapsed, 2),
            "completed_cycles_per_second": round(len(latency) / elapsed, 1),
            "latency_ms": {"p50": percentile(.5), "p95": percentile(.95), "p99": percentile(.99)},
            "counts": dict(counters)}


def acceptance(report, max_p95_ms=1000):
    counts = report['counts']
    failures = [key for key in ('failed', 'generator_queue_full', 'rollout_raced') if counts.get(key, 0)]
    if counts.get('stale', 0) > counts.get('rollout_converged', 0):
        failures.append('unresolved_stale_versions')
    if report['latency_ms']['p95'] is None or report['latency_ms']['p95'] > max_p95_ms:
        failures.append('p95_latency')
    offered = report['endpoints'] * report['rounds']
    if counts.get('current', 0) + counts.get('stale', 0) != offered:
        failures.append('incomplete_offered_work')
    return {'passed': not failures, 'failures': failures, 'max_p95_ms': max_p95_ms,
            'scope': 'HTTP heartbeat/policy and optional synthetic text evaluation/events; not fleet certification'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", help="Trusted HTTPS lab origin, or loopback HTTP")
    parser.add_argument("tokens", type=Path, help="Protected JSON array of unique lab endpoint tokens")
    parser.add_argument("--policy-version", type=int, required=True)
    parser.add_argument("--rate", type=int, required=True, help="Offered endpoint cycles per second")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--concurrency", type=int, default=32)
    parser.add_argument("--ca-file", type=Path, help="Trusted lab CA PEM for HTTPS")
    parser.add_argument("--cold", action="store_true", help="Fetch full policies each cycle")
    parser.add_argument('--mixed-every', type=int, default=0, help='Every N cycles, evaluate and record a synthetic text event (0 disables)')
    parser.add_argument('--refresh-stale', action='store_true', help='Fetch and acknowledge changed policies during rollout')
    parser.add_argument('--max-p95-ms', type=int, default=1000, help='Fail the staging gate above this cycle latency')
    args = parser.parse_args()
    origin = urlsplit(args.origin)
    if (not origin.hostname or origin.username or origin.password or origin.path not in {"", "/"}
            or origin.query or origin.fragment or
            (origin.scheme != "https" and (origin.scheme != "http" or origin.hostname not in {"127.0.0.1", "::1", "localhost"}))):
        parser.error("Use a trusted HTTPS origin or local HTTP test server.")
    if not (1 <= args.rate <= 10000 and 1 <= args.concurrency <= 512
            and 1 <= args.rounds <= 10 and args.policy_version >= 0
            and 0 <= args.mixed_every <= 100000 and 1 <= args.max_p95_ms <= 60000):
        parser.error("Rate, concurrency, rounds or policy version outside supported bounds.")
    try:
        if args.tokens.stat().st_size > 32 * 1024 * 1024:
            raise ValueError
        tokens = json.loads(args.tokens.read_text(encoding="utf-8-sig"))
        if (not isinstance(tokens, list) or not 1 <= len(tokens) <= 50000
                or not all(isinstance(token, str) and 1 <= len(token) <= 512 and
                           token.isascii() and token.isprintable() and not any(c.isspace() for c in token)
                           for token in tokens) or len(set(tokens)) != len(tokens)):
            raise ValueError
    except (OSError, ValueError):
        parser.error("Invalid lab token file.")
    try:
        report = asyncio.run(measure(args, tokens))
    except OSError:
        parser.error("Could not load the trusted lab CA file.")
    report['acceptance'] = acceptance(report, args.max_p95_ms)
    print(json.dumps(report, indent=2))
    return int(not report['acceptance']['passed'])


if __name__ == "__main__":
    raise SystemExit(main())
