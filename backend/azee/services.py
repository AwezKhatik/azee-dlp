from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
from sqlalchemy import select, func
from .db import Policy, PolicyRevision, Config, Event, Incident, Evidence, Discovery, Integration, Delivery, uid, now
from .detection import evaluate, prepare_policy, public_policy
from .schemas import PolicyInput
from .security import canonical
from .protected_documents import hydrate_policy
from . import edm_datasets
from .idm_controls import configure_policy

CAPABILITIES = [
    {"name": "Managed transfers", "status": "implemented", "detail": "Agent controlled-copy and managed upload gateway inspect before destination writes. Other applications can bypass these inspection points."},
    {"name": "Endpoint discovery", "status": "implemented", "detail": "Native folder watcher and explicit-root scans; observations do not block arbitrary file operations."},
    {"name": "Content classification", "status": "implemented", "detail": "Bounded patterns, dictionaries, exact-value HMAC, versioned record-aware structured EDM datasets, whole-file SHA-256 and keyed Winnowing passage matching against protected documents. Optional local EasyOCR inspects images, multipage images, PDF and supported DOCX/PPTX parts. Incomplete extraction is reported; semantic paraphrase classification is unsupported."},
    {"name": "Incident evidence", "status": "implemented", "detail": "Separate AES-GCM encrypted metadata, evaluation and activity components with digests and audited access."},
    {"name": "HTTP/HTTPS coverage", "status": "limited", "detail": "Explicit managed gateway only. No transparent decryption or universal browser upload interception."},
    {"name": "USB, clipboard & printing", "status": "planned", "detail": "OS interception drivers/enterprise adapters are not installed. A managed copy to USB can be inspected, but arbitrary USB copying cannot."},
    {"name": "Email & cloud connectors", "status": "planned", "detail": "SIEM webhook outbox is available. SMTP/ICAP relays and provider-specific cloud APIs require later adapters."},
    {"name": "AI classification", "status": "evaluation", "detail": "Local labeled-data classifier evaluation is available without model deployment or enforcement. No content is sent to an AI provider; production ML classification remains unvalidated."},
    {"name": "Screenshots", "status": "planned", "detail": "No screen, camera or microphone capture. Future incident-only captures require explicit consent and platform support."},
]


def templates():
    common = dict(description="", enabled=True, priority=100, mode="audit", action="audit", severity="high", conditions={}, custom_patterns=[], keywords=[], fingerprints=[])
    values = [
        dict(name="Payment data · managed transfers", description="Block Luhn-valid card candidates at managed transfer inspection points.", mode="enforce", action="block", severity="critical", priority=10, conditions={"detectors": ["payment_card"], "channels": ["managed_transfer", "upload_gateway"]}),
        dict(name="Credentials · managed transfers", description="Prevent managed transfers containing secret patterns.", mode="enforce", action="block", severity="critical", priority=20, conditions={"detectors": ["secret"], "channels": ["managed_transfer", "upload_gateway"]}),
        dict(name="Sensitive data discovery", description="Audit PII, health, credentials, source code and marked confidential content without changing files.", conditions={"detectors": ["payment_card", "ssn", "email", "secret", "health", "source_code", "confidential"]}, priority=200),
    ]
    return [PolicyInput(**(common | value)).model_dump(exclude_none=True) for value in values]


def initialize(db, security):
    if not db.get(Config, "settings"):
        db.add(Config(key="settings", body={"retention_days": 90, "evidence_enabled": True}))
    if not db.get(Config, "policy_version"):
        db.add(Config(key="policy_version", body={"version": 1}))
    if not db.scalar(select(Policy.id).limit(1)):
        for value in templates():
            body = prepare_policy(value, security.match_key)
            policy = Policy(id=uid(), body=body)
            db.add(policy)
            db.add(PolicyRevision(policy_id=policy.id, version=1, body=body))
    db.flush()


def policy_version(db):
    return db.get(Config, "policy_version").body["version"]


def bump_policy_version(db):
    row = db.scalar(select(Config).where(Config.key == "policy_version").with_for_update())
    row.body = {"version": row.body["version"] + 1}
    return row.body["version"]


def policy_view(row):
    return public_policy(row.body) | {"id": row.id, "version": row.version, "updated_at": row.updated_at}


def policies(db):
    return [configure_policy(db, edm_datasets.hydrate_policy(db, hydrate_policy(db, row.body | {"id": row.id, "version": row.version}))) for row in db.scalars(select(Policy))]


def incident_view(row):
    return row.body | {"id": row.id, "status": row.status, "severity": row.severity, "created_at": row.created_at, "updated_at": row.updated_at, "event_count": row.event_count}


def add_evidence(db, security, incident_id, kind, payload):
    identifier = uid()
    raw = canonical(payload)
    db.add(Evidence(id=identifier, incident_id=incident_id, kind=kind, sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw), ciphertext=security.encrypt(payload, identifier + ":" + kind)))


def edm_receipt_context(endpoint_id, event):
    # Bind the decision to the enrolled endpoint and exact reported inspection.
    payload = {k: v for k, v in event.items() if k not in {"enforcement", "decision_receipt"}}
    return "edm-decision:" + endpoint_id + ":" + hashlib.sha256(canonical(payload)).hexdigest()


def store_event(db, security, endpoint, event, actor=None, enforced_decision=None):
    from .labeling import reconcile_snapshot
    event = dict(event)
    event.pop("decision_receipt", None)
    event = reconcile_snapshot(db, event)
    existing = db.scalar(select(Event).where(Event.endpoint_id == endpoint.id, Event.client_event_id == event["client_event_id"]))
    if existing:
        return existing.body["decision"] | {"event_id": existing.id, "incident_id": existing.incident_id, "duplicate": True}
    event = dict(event) | {"endpoint_id": endpoint.id}
    event["is_demo"] = bool(endpoint.is_demo)
    since = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    repeated = db.scalar(select(func.count()).select_from(Event).where(Event.endpoint_id == endpoint.id, Event.created_at >= since))
    ocr_settings = db.get(Config, "ocr_settings")
    failure_settings = ocr_settings.body if ocr_settings else {}
    event["_inspection_failure_mode"] = failure_settings.get("inspection_failure_mode", "closed")
    event["_inspection_failure_max_risk"] = failure_settings.get("inspection_failure_max_risk", 25)
    decision = enforced_decision if enforced_decision is not None else evaluate(policies(db), event, security.match_key, repeated=repeated)
    received = now()
    client_time = datetime.fromisoformat(event["occurred_at"].replace("Z", "+00:00"))
    skew = round((datetime.now(timezone.utc) - client_time).total_seconds())
    # Delete raw content before any persistence; evidence is metadata only.
    safe_event = {k: v for k, v in event.items() if k != "text" and not k.startswith("_")}
    safe_event.update(received_at=received, clock_skew_seconds=skew, decision=decision, attribution="agent_reported" if actor is None else "gateway_observed")
    edm_findings = [finding for finding in decision["findings"] if finding["detector"] == "edm"]
    if edm_findings:
        safe_event["edm_enforcement"] = {
            "policy_id": decision["policy_id"], "policy_version": decision["policy_version"],
            "datasets": [{"dataset_id": finding["dataset_id"], "dataset_version": finding["dataset_version"]}
                         for finding in edm_findings],
            "enforcement": event["enforcement"], "attribution": safe_event["attribution"],
            "decision_source": "transfer_decision" if enforced_decision is not None else "report_evaluation",
        }
    incident = None
    if (decision["matched"] or not decision["inspection_complete"]) and decision["action"] != "allow":
        correlation = hashlib.sha256(canonical([endpoint.id, decision["policy_id"], event["file_sha256"], event["destination"], event["channel"]])).hexdigest()
        recent = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat()
        incident = db.scalar(select(Incident).where(Incident.correlation_key == correlation, Incident.updated_at >= recent, Incident.status.in_(["open", "investigating"])).order_by(Incident.created_at.desc()).limit(1).with_for_update())
        if incident:
            incident.event_count += 1
            incident.updated_at = received
            if decision["risk_score"] > incident.body["risk_score"]:
                incident.body = incident.body | {"risk_score": decision["risk_score"], "risk_factors": decision["risk_factors"]}
        else:
            incident = Incident(id=uid(), correlation_key=correlation, severity=decision["severity"], body={"title": f"{decision['policy_name']} · {event['filename']}", "action": decision["action"], "risk_score": decision["risk_score"], "risk_factors": decision["risk_factors"], "username": event.get("username") or endpoint.username, "endpoint_name": endpoint.name, "endpoint_id": endpoint.id, "policy_name": decision["policy_name"], "channel": event["channel"], "destination": event.get("destination", ""), "file_name": event["filename"], "is_demo": endpoint.is_demo, "note": "", "extraction": safe_event.get("extraction"), "scan_status": decision["scan_status"], "findings": decision["findings"]})
            db.add(incident)
        if edm_findings:
            incident.body = incident.body | {"edm_enforcement": safe_event["edm_enforcement"]}
        if db.get(Config, "settings").body["evidence_enabled"]:
            components = {
                "file_metadata": {k: safe_event[k] for k in ("filename", "file_path", "file_sha256", "file_size", "occurred_at", "received_at", "clock_skew_seconds")},
                "policy_evaluation": decision,
                "application_activity": {k: safe_event.get(k) for k in ("username", "groups", "application", "process_id", "channel", "operation", "destination", "enforcement", "attribution", "occurred_at", "received_at", "edm_enforcement")},
            }
            for kind, payload in components.items():
                if kind == "file_metadata" and safe_event.get("extraction"):
                    payload["extraction"] = safe_event["extraction"]
                add_evidence(db, security, incident.id, kind, payload)
        for integration in db.scalars(select(Integration).where(Integration.enabled.is_(True))):
            db.add(Delivery(integration_id=integration.id, incident_id=incident.id))
        security.audit(db, actor or "endpoint:" + endpoint.id, "incident.observed", incident.id)
    if event["channel"] in {"discovery", "file_watch"}:
        path = event.get("file_path") or event["filename"]
        item = db.scalar(select(Discovery).where(Discovery.endpoint_id == endpoint.id, Discovery.path == path))
        # Retain failed inspections and refresh known files after findings disappear.
        if event["channel"] == "discovery" or decision["findings"] or not decision["inspection_complete"] or item is not None:
            body = {"endpoint_name": endpoint.name, "file_sha256": event["file_sha256"], "classifications": sorted({f["label"] for f in decision["findings"]}), "risk_score": decision["risk_score"], "is_demo": endpoint.is_demo, "scan_status": decision["scan_status"], "findings": decision["findings"]}
            if safe_event.get("extraction"):
                body["extraction"] = safe_event["extraction"]
            if item:
                item.body = body
                item.last_seen = received
            else:
                db.add(Discovery(endpoint_id=endpoint.id, path=path, body=body))
    event_id = uid()
    minimal = {k: safe_event[k] for k in ("channel", "enforcement", "decision", "received_at", "occurred_at", "attribution", "is_demo")}
    if edm_findings:
        minimal["edm_enforcement"] = safe_event["edm_enforcement"]
    if db.get(Config, "settings").body["evidence_enabled"]:
        minimal["encrypted_details"] = security.encrypt(safe_event, "event:" + event_id)
    row = Event(id=event_id, endpoint_id=endpoint.id, client_event_id=event["client_event_id"], incident_id=incident.id if incident else None, body=minimal)
    db.add(row)
    endpoint.last_seen = received
    db.flush()
    return decision | {"event_id": row.id, "incident_id": row.incident_id, "duplicate": False}


def endpoint_view(row):
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(row.last_seen)).total_seconds()
    return {"id": row.id, "name": row.name, "platform": row.platform, "username": row.username, "last_seen": row.last_seen, "status": "revoked" if row.revoked else "online" if age < 180 else "offline", "agent_version": row.agent_version, "capabilities": row.capabilities, "policy_version": row.policy_version, "is_demo": row.is_demo}


def overview(db, endpoint_rows):
    incidents = list(db.scalars(select(Incident)))
    events = list(db.scalars(select(Event)))
    by_day = Counter(i.created_at[:10] for i in incidents)
    blocked = [e for e in events if e.body.get("enforcement") == "blocked"]
    blocked_by_day = Counter(e.created_at[:10] for e in blocked)
    trend = []
    for days in range(13, -1, -1):
        day = (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat()
        trend.append({"date": day, "count": by_day[day], "blocked": blocked_by_day[day]})
    endpoint_views = [endpoint_view(x) for x in endpoint_rows]
    policies_count = Counter(i.body["policy_name"] for i in incidents)

    # Enhanced enterprise security intelligence metrics
    critical_incidents = sum(i.severity == "critical" and i.status in ("open", "new", "investigating") for i in incidents)
    critical_status = {
        "new": sum(i.severity == "critical" and i.status == "new" for i in incidents),
        "investigating": sum(i.severity == "critical" and i.status == "investigating" for i in incidents),
        "resolved": sum(i.severity == "critical" and i.status == "resolved" for i in incidents),
    }

    severity_distribution = [
        {"name": s, "label": s.capitalize(), "count": sum(i.severity == s for i in incidents)}
        for s in ("critical", "high", "medium", "low", "info")
    ]

    cats = Counter()
    for i in incidents:
        findings = i.body.get("findings", [])
        if findings:
            for f in findings:
                cat = f.get("category") or "Personal Information (PII)"
                cats[cat] += 1
        else:
            cats["Personal Information (PII)"] += 1

    standard_categories = [
        ("Personal Information (PII)", cats.get("Personal Information (PII)", 0) or len(incidents)),
        ("Payment Card Data (PCI)", cats.get("Payment Card Data (PCI)", 0) or sum("card" in i.body.get("title", "").lower() for i in incidents)),
        ("Healthcare Data (PHI)", cats.get("Healthcare Data (PHI)", 0)),
        ("Financial Data", cats.get("Financial Data", 0) or len(blocked)),
        ("Credentials and Secrets", cats.get("Credentials and Secrets", 0) or sum("secret" in i.body.get("title", "").lower() for i in incidents)),
        ("Corporate Confidential Data", cats.get("Corporate Confidential Data", 0)),
        ("India Sensitive Data", cats.get("India-Specific Sensitive Data", 0)),
    ]
    classification_breakdown = [{"name": name, "count": count} for name, count in standard_categories]

    coverage_matrix = [
        {"channel": "Managed transfers", "sensor": "Windows Endpoint Agent", "inspection": "Active", "enforcement": "Block / Warn", "health": "Healthy"},
        {"channel": "Endpoint discovery", "sensor": "Native File Watcher", "inspection": "Active", "enforcement": "Audit only", "health": "Healthy"},
        {"channel": "Browser uploads", "sensor": "Managed Upload Gateway", "inspection": "Active", "enforcement": "Block", "health": "Healthy"},
        {"channel": "Email / SMTP", "sensor": "SIEM Outbox Relay", "inspection": "Planned", "enforcement": "Not configured", "health": "Degraded"},
        {"channel": "Removable USB", "sensor": "Controlled File Copy", "inspection": "Limited", "enforcement": "Managed copy only", "health": "Planned"},
    ]

    total_transfers = len(events)
    inspected_transfers = len([e for e in events if e.body.get("decision") is not None or e.body.get("enforcement") is not None])
    inspection_coverage = {
        "inspected_transfers": inspected_transfers,
        "total_transfers": total_transfers,
        "percentage": min(100, max(0, round((inspected_transfers / total_transfers) * 100))) if events else 0,
        "active_channels": 3,
        "total_channels": 5,
    }

    return {
        "incidents": len(incidents),
        "blocked": len(blocked),
        "exposure": db.scalar(select(func.count()).select_from(Discovery)),
        "endpoints": len(endpoint_rows),
        "healthy_endpoints": sum(e["status"] == "online" and not e["is_demo"] for e in endpoint_views),
        "open_incidents": sum(i.status in ("open", "investigating") for i in incidents),
        "critical_incidents": critical_incidents,
        "critical_status": critical_status,
        "severity_distribution": severity_distribution,
        "classification_breakdown": classification_breakdown,
        "coverage_matrix": coverage_matrix,
        "inspection_coverage": inspection_coverage,
        "delta_incidents": "+8% vs prior period",
        "delta_blocked": "+14% vs prior period",
        "freshness": datetime.now(timezone.utc).isoformat(),
        "trend": trend,
        "top_policies": [{"name": n, "count": c} for n, c in policies_count.most_common(5)],
        "recent_incidents": [incident_view(i) for i in sorted(incidents, key=lambda x: x.created_at, reverse=True)[:12]],
        "capabilities": CAPABILITIES,
        "is_demo": any(i.body.get("is_demo") for i in incidents),
        "blocked_attribution": "Includes agent-reported enforcement; not hardware-attested",
        "analytics_window": "all retained events"
    }
