from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path
import queue
import random
import time
import sys

from .core import Agent, AgentError, enroll, iter_files


def heartbeat_delay(interval, failures):
    # Full fleets should spread regular polls and retries across each interval.
    interval = min(300, interval * 2 ** min(failures, 4))
    return random.uniform(interval * .8, min(300, interval * 1.2))


def watch(agent):
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    heartbeat_interval = agent.config.get("heartbeat_interval_seconds", 30)
    if type(heartbeat_interval) is not int or not 30 <= heartbeat_interval <= 120:
        raise AgentError("Heartbeat interval must be a whole number from 30 to 120 seconds")

    pending = queue.Queue(maxsize=10000)
    class Handler(FileSystemEventHandler):
        def on_any_event(self, event):
            if not event.is_directory and event.event_type in {"created", "modified", "moved"}:
                try:
                    pending.put_nowait((getattr(event, "dest_path", "") or event.src_path, event.event_type))
                except queue.Full:
                    print("Monitoring queue full: observation dropped; run discovery to reconcile.", flush=True)

    observer = Observer()
    for root in agent.config["roots"]:
        observer.schedule(Handler(), root, recursive=True)
    observer.start()
    print("Azee-DLP monitoring is ACTIVE for explicitly configured folders. Press Ctrl+C to stop.", flush=True)
    next_heartbeat = time.monotonic() + random.uniform(0, 30)
    heartbeat_failures = 0
    recent = {}
    try:
        while True:
            now = time.monotonic()
            if now >= next_heartbeat:
                try:
                    result = agent.heartbeat()
                    if result["policy_sync_status"] == "outdated":
                        print("Policy changed during synchronization. The agent will retry on its next heartbeat.", flush=True)
                    agent.flush(limit=16)
                    heartbeat_failures = 0
                except AgentError as exc:
                    heartbeat_failures += 1
                    print(str(exc), flush=True)
                next_heartbeat = time.monotonic() + heartbeat_delay(heartbeat_interval, heartbeat_failures)
            try:
                path, operation = pending.get(timeout=1)
            except queue.Empty:
                continue
            # Coalesce bursts without retaining path history indefinitely.
            recent = {key: value for key, value in recent.items() if now - value < 2}
            if path in recent:
                continue
            recent[path] = now
            try:
                agent.observe(path, operation=operation)
                print("Observed a file change; evidence submitted or encrypted for retry.", flush=True)
            except (AgentError, OSError) as exc:
                print("Observation unavailable: " + (str(exc) if isinstance(exc, AgentError) else "file unavailable"), flush=True)
    except KeyboardInterrupt:
        print("Monitoring stopped.")
    finally:
        observer.stop()
        observer.join(timeout=10)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Azee-DLP visible endpoint agent: only controlled-copy blocks transfers")
    parser.add_argument("--config", type=Path, default=Path.home() / ".azee-dlp" / "agent.json")
    sub = parser.add_subparsers(dest="command", required=True)
    register = sub.add_parser("enroll")
    register.add_argument("--server", required=True)
    register.add_argument("--root", action="append", required=True, help="Explicitly authorized existing directory; repeat for more roots")
    register.add_argument("--name")
    register.add_argument("--max-file-mib", type=int, default=16)
    register.add_argument("--authorize-monitoring", action="store_true", required=True)
    for name in ("heartbeat", "watch", "discover", "flush"):
        sub.add_parser(name)
    copy = sub.add_parser("controlled-copy")
    copy.add_argument("source", type=Path)
    copy.add_argument("destination", type=Path)
    copy.add_argument("--acknowledge-warning", action="store_true")
    inventory = sub.add_parser("device-inventory", help="Explicitly enable or disable hardware inventory reporting")
    inventory.add_argument("operation", choices=["enable", "disable", "scan"])
    labels = sub.add_parser('labels', help='Opt-in persistent classification labels for authorized files')
    labels.add_argument('operation', choices=['enable', 'disable', 'show', 'set', 'prompt', 'inherit'])
    labels.add_argument('--file', type=Path)
    labels.add_argument('--level', choices=['public', 'internal', 'confidential', 'restricted'])
    labels.add_argument('--label-id', action='append', default=[])
    labels.add_argument('--source', action='append', type=Path, default=[])
    buffer = sub.add_parser('inspect-buffer', help='Evaluate explicitly supplied UTF-8 stdin; caller must enforce the result')
    buffer.add_argument('--authorize-content-upload', action='store_true', required=True)
    buffer.add_argument('--source-name', default='supplied-buffer.txt')
    buffer.add_argument('--destination', default='')
    control = sub.add_parser("device-control", help="Local administrator machine-wide storage restrictions")
    control.add_argument("operation", choices=["status", "apply", "rollback"])
    control.add_argument("--target", choices=["usb", "wpd"])
    control.add_argument("--acknowledge-machine-wide", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "device-control":
            from .devices import control_status, apply_control, rollback_control
            if args.operation != "status" and not args.target:
                parser.error("--target is required for apply and rollback")
            if args.operation == "apply" and not args.acknowledge_machine_wide:
                parser.error("apply requires --acknowledge-machine-wide; this affects all users and matching devices")
            result = control_status() if args.operation == "status" else apply_control(args.target) if args.operation == "apply" else rollback_control(args.target)
            print(json.dumps(result))
            return 0
        if args.command == "enroll":
            token = getpass.getpass("One-time enrollment token (hidden): ")
            endpoint = enroll(args.config, args.server, token, args.root, args.name, args.max_file_mib * 1024 * 1024)
            print("Enrolled endpoint " + str(endpoint) + ". Monitoring starts only with the watch command.")
            return 0
        agent = Agent(args.config)
        if args.command == 'inspect-buffer':
            from .core import MAX_TEXT_BYTES
            result = agent.inspect_buffer(sys.stdin.buffer.read(MAX_TEXT_BYTES+1), args.source_name, args.destination, args.authorize_content_upload)
            print(json.dumps(result))
            return 2 if result['action'] in {'block', 'warn'} else 0
        elif args.command == 'labels':
            from .file_labels import read_label, write_label, inherit_labels
            if args.operation in {'enable', 'disable'}:
                agent.set_file_labels(args.operation == 'enable')
                print(json.dumps({'enabled': args.operation == 'enable'}))
                return 0
            if not args.file:
                parser.error('--file is required')
            if args.operation == 'show':
                result = read_label(agent, args.file)
            elif args.operation == 'inherit':
                result = inherit_labels(agent, args.source, args.file)
            else:
                level = args.level
                if args.operation == 'prompt':
                    level = input('Choose public, internal, confidential or restricted: ').strip().lower()
                if not level:
                    parser.error('--level is required for set')
                result = write_label(agent, args.file, level, args.label_id)
            print(json.dumps(result))
        elif args.command == "device-inventory":
            if args.operation in {"enable", "disable"}:
                agent.set_device_inventory(args.operation == "enable")
            elif not agent.device_inventory_enabled():
                raise AgentError("Enable device inventory before scanning hardware")
            print(json.dumps(agent.report_devices()))
        elif args.command == "watch":
            watch(agent)
        elif args.command == "discover":
            succeeded = skipped = 0
            for path in iter_files(agent.config["roots"]):
                try:
                    agent.observe(path, channel="discovery", operation="scan")
                    succeeded += 1
                except (AgentError, OSError):
                    skipped += 1
            print(json.dumps({"submitted_or_queued": succeeded, "uninspectable_or_skipped": skipped}))
        elif args.command == "controlled-copy":
            result = agent.controlled_copy(args.source, args.destination, args.acknowledge_warning)
            print(json.dumps(result))
            return 0 if result["copied"] else 2
        elif args.command == "heartbeat":
            print(json.dumps(agent.heartbeat()))
        elif args.command == "flush":
            print(json.dumps({"delivered": agent.flush()}))
        return 0
    except (AgentError, OSError, ValueError, KeyError, EOFError) as exc:
        from .devices import DeviceControlError
        from .file_labels import LabelError
        print("Agent stopped: " + (str(exc) if isinstance(exc, (AgentError, DeviceControlError, LabelError)) else "configuration or file access error"))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
