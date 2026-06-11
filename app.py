#!/usr/bin/env python3
"""Autonomous Security Triage Agent - Local POC
Run: python3 app.py  |  Open: http://localhost:8080
"""

import os
import sys
import json
import time
import uuid
import datetime
import threading
import copy
import re
import hashlib
from http.server import HTTPServer, ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import textwrap

# ---------------------------------------------------------------------------
# In-memory state
# ---------------------------------------------------------------------------
LEDGER = []
LEDGER_LOCK = threading.Lock()
REVIEW_QUEUE = []
REVIEW_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# Improvement #2 - Repository Criticality Registry
# A lookup table mapping repositories to a criticality tier + owner. Feeding
# this into the classifier removes ambiguity for known repos. Repos that are
# NOT registered fall back to keyword inference and are flagged for review.
# ---------------------------------------------------------------------------
CRITICALITY_REGISTRY = {
    "payment-gateway-api": {
        "tier": "tier-0", "label": "Tier 0 - Mission Critical",
        "owner": "Payments Platform", "exposure": "Public / production checkout",
    },
    "internal-admin-cli": {
        "tier": "tier-3", "label": "Tier 3 - Internal Tooling",
        "owner": "Platform Engineering", "exposure": "Internal engineering workstations",
    },
    "payments-loadtest-fixtures": {
        "tier": "tier-4", "label": "Tier 4 - Non-Production",
        "owner": "QA / Performance", "exposure": "Test fixtures, never deployed",
    },
    # NOTE: "checkout-ops-tools" is intentionally absent - an unregistered repo
    # with ambiguous exposure, which the engine routes to human review.
}

# ---------------------------------------------------------------------------
# Improvement #1 - CVE Enrichment (mock NVD / EPSS / CISA KEV)
# Local mock of the threat-intel feeds. Known CVEs return curated data; unknown
# CVEs get deterministic pseudo-values derived from a hash so the demo is stable.
# ---------------------------------------------------------------------------
CVE_INTEL = {
    "CVE-2026-12345": {"cvss": 9.8, "epss": 0.91, "kev": True,  "kev_date": "2026-05-30", "published": "2026-05-12"},
    "CVE-2025-77777": {"cvss": 5.3, "epss": 0.04, "kev": False, "kev_date": None,         "published": "2025-11-02"},
    "CVE-2026-88888": {"cvss": 8.1, "epss": 0.42, "kev": False, "kev_date": None,         "published": "2026-04-18"},
}


def enrich_cve(cve: str) -> dict:
    cve = (cve or "").strip()
    if not cve or cve.upper() == "N/A":
        return {
            "cve": cve or "N/A", "known": False, "has_record": False,
            "note": "No CVE identifier (SAST/secret finding) - no NVD/EPSS/KEV record.",
            "cvss": None, "epss": None, "epss_pct": None, "kev": False,
            "kev_date": None, "published": None, "nvd_severity": "N/A",
        }
    if cve in CVE_INTEL:
        data = dict(CVE_INTEL[cve]); known = True
    else:
        h = int(hashlib.sha1(cve.encode()).hexdigest(), 16)
        cvss = round(3.0 + (h % 70) / 10.0, 1)
        epss = round((h % 100) / 100.0, 2)
        data = {"cvss": cvss, "epss": epss, "kev": (h % 9 == 0),
                "kev_date": None, "published": "unknown"}
        known = False
    cvss = data["cvss"]
    sev = ("Critical" if cvss >= 9 else "High" if cvss >= 7
           else "Medium" if cvss >= 4 else "Low")
    data.update({
        "cve": cve, "known": known, "has_record": True,
        "epss_pct": int(round(data["epss"] * 100)),
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "nvd_severity": sev,
        "note": ("Curated intel record." if known
                 else "No curated record - values simulated deterministically from CVE id."),
    })
    return data


def lookup_criticality(repo: str) -> dict:
    key = (repo or "").lower()
    if key in CRITICALITY_REGISTRY:
        d = dict(CRITICALITY_REGISTRY[key])
        d.update({"registered": True, "repository": repo})
        return d
    return {
        "registered": False, "repository": repo, "tier": "unknown",
        "label": "Unregistered - exposure unknown",
        "owner": "-", "exposure": "Not documented in registry",
    }


# ---------------------------------------------------------------------------
# Classification engine (mock AI) - now registry & enrichment aware
# ---------------------------------------------------------------------------
BUSINESS_KEYWORDS = {
    "payment", "checkout", "gateway", "auth", "authentication",
    "public-facing", "production", "customer-facing", "core service",
}
ATTACK_KEYWORDS = {
    "signature bypass", "auth bypass", "rce", "remote code execution",
    "ssrf", "data exfiltration", "privilege escalation",
    "payment manipulation", "token verification", "bypass",
}
ROUTINE_KEYWORDS = {
    "internal", "test", "fixtures", "fixture", "development dependency",
    "synthetic", "not deployed", "non-production", "workstation",
    "load-test", "loadtest", "dev dependency",
}
FALSE_POSITIVE_KEYWORDS = {
    "synthetic", "not deployed", "non-production", "load-test", "loadtest",
    "test helper", "fixtures", "only used in tests",
}
AMBIGUITY_KEYWORDS = {
    "not documented", "undocumented", "may have", "unclear", "potential ",
    "are not documented", "not clear", "unknown exposure", "not documented.",
}


def classify_alert(alert: dict, criticality: dict = None, enrichment: dict = None) -> dict:
    severity = (alert.get("severity") or "").lower()
    repo = (alert.get("repository") or "").lower()
    desc = (alert.get("description") or "").lower()
    component = (alert.get("component") or "").lower()
    combined = f"{repo} {desc} {component}"

    criticality = criticality or lookup_criticality(alert.get("repository", ""))
    enrichment = enrichment or enrich_cve(alert.get("cve", ""))
    registered = bool(criticality.get("registered"))
    tier = criticality.get("tier", "unknown")
    kev = bool(enrichment.get("kev"))
    epss = float(enrichment.get("epss") or 0.0)

    has_business = any(k in combined for k in BUSINESS_KEYWORDS)
    has_attack = any(k in desc for k in ATTACK_KEYWORDS)
    has_routine = any(k in combined for k in ROUTINE_KEYWORDS)
    has_fp = any(k in combined for k in FALSE_POSITIVE_KEYWORDS)
    has_ambiguity = any(k in desc for k in AMBIGUITY_KEYWORDS)
    is_high = severity in ("high", "critical")
    is_low = severity in ("low", "medium", "info", "")

    # ---- Determine production exposure -------------------------------------
    # Registered tiers are authoritative; otherwise infer from keywords.
    if tier == "tier-4":
        exposure = "nonprod"
    elif tier == "tier-3":
        exposure = "internal"
    elif tier in ("tier-0", "tier-1"):
        exposure = "critical-prod"
    elif has_fp or (has_routine and not has_business):
        exposure = "nonprod"
    elif (has_business or has_attack) and not has_ambiguity:
        exposure = "critical-prod"
    else:
        exposure = "unknown"

    # Ambiguous + unregistered + high severity -> human review (fail-safe)
    ambiguous_case = is_high and has_ambiguity and not registered

    needs_human_review = False
    review_reason = ""

    if exposure == "nonprod":
        false_positive_likely = bool(has_fp)
        branch = "false_positive" if false_positive_likely else "routine"
    elif ambiguous_case:
        false_positive_likely = False
        branch = "ambiguous"
    elif exposure == "critical-prod" and (is_high or kev or epss >= 0.5):
        false_positive_likely = False
        branch = "critical"
    elif exposure == "internal" or is_low:
        false_positive_likely = False
        branch = "routine"
    elif is_high and has_attack:
        false_positive_likely = False
        branch = "critical"
    elif is_high:
        false_positive_likely = False
        branch = "ambiguous"
    else:
        false_positive_likely = False
        branch = "routine"

    if branch == "false_positive":
        classification = "ROUTINE_MAINTENANCE"
        priority = "Low"
        confidence = 88
        jira_prefix = "SECTEST-2"
        slack_channel = "#security-log-test"
        exec_summary = (
            f"Alert {alert.get('alert_id', 'N/A')} is likely a false positive. "
            "The affected repository contains non-production test fixtures. "
            "No immediate action required; flagged for periodic review."
        )
        tech_summary = (
            f"Component: {alert.get('component', 'N/A')}. "
            f"CVE: {alert.get('cve', 'N/A')}. "
            "Finding originates in a test-only path with synthetic data. "
            "No production deployment path identified."
        )
        repro = (
            "1. Review repository deployment configuration.\n"
            "2. Confirm no CI/CD pipeline deploys this repo to production.\n"
            "3. Validate that the flagged secret/token is synthetic."
        )
        remediation = (
            "1. Add suppression rule in SAST for non-production fixture paths.\n"
            "2. Document repository as non-production in the criticality registry.\n"
            "3. Schedule quarterly review of suppressed alerts."
        )
        jira_summary = f"[False Positive Review] {alert.get('cve', 'N/A')} in {alert.get('repository', 'N/A')}"
        jira_desc = (
            f"*Alert ID:* {alert.get('alert_id', 'N/A')}\n"
            f"*CVE:* {alert.get('cve', 'N/A')}\n"
            f"*Component:* {alert.get('component', 'N/A')}\n"
            f"*Severity:* {alert.get('severity', 'N/A')}\n\n"
            f"*AI Assessment:* Likely false positive - non-production fixture repository.\n\n"
            f"*Description:* {alert.get('description', 'N/A')}"
        )
        slack_msg = (
            f":white_check_mark: *[False Positive]* `{alert.get('alert_id', 'N/A')}` - "
            f"`{alert.get('repository', 'N/A')}` | "
            f"CVE: `{alert.get('cve', 'N/A')}` | "
            "AI confidence: 88% false positive. Logged for review."
        )

    elif branch == "critical":
        classification = "CRITICAL_TRAFFIC"
        priority = "High"
        confidence = 95 if not has_routine else 84
        if kev:
            confidence = min(99, confidence + 4)
        jira_prefix = "SECTEST-1"
        slack_channel = "#security-oncall-test"
        exec_summary = (
            f"CRITICAL: Alert {alert.get('alert_id', 'N/A')} affects a high-value, "
            "payment-critical or public-facing repository. "
            "Immediate patching and incident response is required."
        )
        tech_summary = (
            f"Component: {alert.get('component', 'N/A')} in `{alert.get('repository', 'N/A')}`. "
            f"CVE: {alert.get('cve', 'N/A')}. "
            f"Severity: {alert.get('severity', 'N/A')}. "
            "This vulnerability exists in a critical traffic path. Exploitation could "
            "result in auth bypass, payment fraud, or data exfiltration."
        )
        repro = (
            f"1. Identify all service instances running {alert.get('component', 'N/A')}.\n"
            "2. Review public-facing endpoints for exploitation indicators in logs.\n"
            "3. Test patch in staging environment before rollout.\n"
            "4. Validate token/auth flows post-patch."
        )
        remediation = (
            f"1. Upgrade {alert.get('component', 'N/A')} to the latest patched version immediately.\n"
            "2. Rotate any potentially compromised secrets or tokens.\n"
            "3. Deploy WAF rule to block exploitation attempts.\n"
            "4. Conduct post-incident review within 48 hours."
        )
        jira_summary = f"[CRITICAL] {alert.get('cve', 'N/A')} in {alert.get('repository', 'N/A')} - Immediate Action Required"
        jira_desc = (
            f"*Alert ID:* {alert.get('alert_id', 'N/A')}\n"
            f"*CVE:* {alert.get('cve', 'N/A')}\n"
            f"*Component:* {alert.get('component', 'N/A')}\n"
            f"*Severity:* {alert.get('severity', 'N/A')}\n\n"
            f"*AI Assessment:* CRITICAL - payment/auth critical path affected.\n\n"
            f"*Description:* {alert.get('description', 'N/A')}\n\n"
            f"*Remediation:* {remediation if 'remediation' in dir() else 'See above.'}"
        )
        slack_msg = (
            f":rotating_light: *[CRITICAL ALERT]* `{alert.get('alert_id', 'N/A')}` - "
            f"*{alert.get('repository', 'N/A')}* | "
            f"CVE: `{alert.get('cve', 'N/A')}` | "
            f"Severity: *{alert.get('severity', 'N/A')}* | "
            f"AI: CRITICAL_TRAFFIC ({confidence}% confidence). Jira ticket created. @security-oncall please respond immediately."
        )

    elif branch == "ambiguous":
        # High severity but unclear / unregistered exposure
        classification = "CRITICAL_TRAFFIC"
        priority = "High"
        confidence = 72
        needs_human_review = True
        review_reason = "High severity on an unregistered repository with undocumented production exposure."
        jira_prefix = "SECTEST-1"
        slack_channel = "#security-oncall-test"
        exec_summary = (
            f"Alert {alert.get('alert_id', 'N/A')} has high severity but unclear production exposure. "
            "Classified as CRITICAL_TRAFFIC pending human review. "
            "Security team should assess deployment scope and confirm or downgrade."
        )
        tech_summary = (
            f"Component: {alert.get('component', 'N/A')} in `{alert.get('repository', 'N/A')}`. "
            f"CVE: {alert.get('cve', 'N/A')}. "
            "Deployment target and runtime exposure are not documented. "
            "Treating as critical until confirmed otherwise."
        )
        repro = (
            f"1. Contact repository owner to determine deployment environment.\n"
            f"2. Review CI/CD pipeline for {alert.get('repository', 'N/A')}.\n"
            "3. Check network connectivity to production systems.\n"
            "4. Document findings in Jira ticket for audit trail."
        )
        remediation = (
            f"1. Assess actual deployment scope of {alert.get('repository', 'N/A')}.\n"
            f"2. If production-connected: upgrade {alert.get('component', 'N/A')} immediately.\n"
            "3. If internal-only: schedule patch in next maintenance window.\n"
            "4. Update repository criticality registry with findings."
        )
        jira_summary = f"[REVIEW REQUIRED] {alert.get('cve', 'N/A')} in {alert.get('repository', 'N/A')} - Ambiguous Exposure"
        jira_desc = (
            f"*Alert ID:* {alert.get('alert_id', 'N/A')}\n"
            f"*CVE:* {alert.get('cve', 'N/A')}\n"
            f"*Component:* {alert.get('component', 'N/A')}\n"
            f"*Severity:* {alert.get('severity', 'N/A')}\n\n"
            "*AI Assessment:* High severity with ambiguous exposure - human review required.\n\n"
            f"*Description:* {alert.get('description', 'N/A')}"
        )
        slack_msg = (
            f":warning: *[REVIEW REQUIRED]* `{alert.get('alert_id', 'N/A')}` - "
            f"*{alert.get('repository', 'N/A')}* | "
            f"CVE: `{alert.get('cve', 'N/A')}` | "
            "AI confidence: 72% - exposure ambiguous. Human review needed. Ticket created."
        )

    else:
        classification = "ROUTINE_MAINTENANCE"
        priority = "Low"
        confidence = 91
        jira_prefix = "SECTEST-2"
        slack_channel = "#security-log-test"
        exec_summary = (
            f"Alert {alert.get('alert_id', 'N/A')} is classified as routine maintenance. "
            "Low severity or internal-only repository. "
            "Schedule patch in the next sprint or maintenance window."
        )
        tech_summary = (
            f"Component: {alert.get('component', 'N/A')} in `{alert.get('repository', 'N/A')}`. "
            f"CVE: {alert.get('cve', 'N/A')}. "
            "Low/medium severity with no critical path exposure identified."
        )
        repro = (
            f"1. Review {alert.get('component', 'N/A')} vulnerability details.\n"
            "2. Confirm no production exposure.\n"
            "3. Schedule upgrade in next sprint."
        )
        remediation = (
            f"1. Upgrade {alert.get('component', 'N/A')} to latest stable version.\n"
            "2. Run dependency audit after upgrade.\n"
            "3. Close ticket after successful deployment."
        )
        jira_summary = f"[Routine] Dependency upgrade: {alert.get('component', 'N/A')} in {alert.get('repository', 'N/A')}"
        jira_desc = (
            f"*Alert ID:* {alert.get('alert_id', 'N/A')}\n"
            f"*CVE:* {alert.get('cve', 'N/A')}\n"
            f"*Component:* {alert.get('component', 'N/A')}\n"
            f"*Severity:* {alert.get('severity', 'N/A')}\n\n"
            "*AI Assessment:* Routine maintenance - low severity or internal repo.\n\n"
            f"*Description:* {alert.get('description', 'N/A')}"
        )
        slack_msg = (
            f":information_source: *[Routine]* `{alert.get('alert_id', 'N/A')}` - "
            f"`{alert.get('repository', 'N/A')}` | "
            f"CVE: `{alert.get('cve', 'N/A')}` | "
            "AI: ROUTINE_MAINTENANCE. Scheduled for next sprint."
        )

    ticket_num = str(uuid.uuid4().int)[:3]
    jira_key = f"{jira_prefix}{ticket_num}"

    return {
        "classification": classification,
        "priority": priority,
        "confidence": confidence,
        "needs_human_review": needs_human_review,
        "false_positive_likely": false_positive_likely,
        "executive_summary": exec_summary,
        "technical_summary": tech_summary,
        "reproduction_steps": repro,
        "remediation_steps": remediation,
        "jira_summary": jira_summary,
        "jira_description": jira_desc,
        "slack_message": slack_msg,
        "jira_key": jira_key,
        "slack_channel": slack_channel,
        "review_reason": review_reason,
        "criticality": criticality,
        "enrichment": enrichment,
    }


# ---------------------------------------------------------------------------
# Improvement #3 - Alert Deduplication (rolling window over the ledger)
# ---------------------------------------------------------------------------
DEDUP_WINDOW_HOURS = 24


def alert_signature(alert: dict) -> str:
    raw = "|".join([
        (alert.get("cve") or "").lower().strip(),
        (alert.get("repository") or "").lower().strip(),
        (alert.get("component") or "").lower().strip(),
    ])
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


def check_duplicate(signature: str) -> dict:
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(hours=DEDUP_WINDOW_HOURS)
    with LEDGER_LOCK:
        for e in LEDGER:
            if e.get("signature") != signature or e.get("status") != "COMPLETED":
                continue
            try:
                t = datetime.datetime.strptime(e["timestamp"], "%Y-%m-%d %H:%M:%S UTC")
            except Exception:
                t = datetime.datetime.utcnow()
            if t >= cutoff:
                return e
    return None


# ---------------------------------------------------------------------------
# Improvement #4 - SLA Escalation Engine
# ---------------------------------------------------------------------------
SLA_POLICY = {
    "High": {"ack_minutes": 30, "resolve_hours": 24, "escalates_to": "Security Engineering Manager"},
    "Low": {"ack_minutes": 1440, "resolve_hours": 72, "escalates_to": "Repository owner (next sprint)"},
}


def assign_sla(priority: str) -> dict:
    p = SLA_POLICY.get(priority, SLA_POLICY["Low"])
    now = datetime.datetime.utcnow()
    ack_due = now + datetime.timedelta(minutes=p["ack_minutes"])
    res_due = now + datetime.timedelta(hours=p["resolve_hours"])

    def human(mins):
        if mins >= 1440:
            return f"{mins // 1440}d"
        if mins >= 60:
            return f"{mins // 60}h"
        return f"{mins}m"

    return {
        "priority": priority,
        "ack_target": human(p["ack_minutes"]),
        "resolve_target": f"{p['resolve_hours']}h",
        "escalates_to": p["escalates_to"],
        "ack_due": ack_due.strftime("%Y-%m-%d %H:%M UTC"),
        "resolve_due": res_due.strftime("%Y-%m-%d %H:%M UTC"),
        "policy": (f"Acknowledge within {human(p['ack_minutes'])}, resolve within "
                   f"{p['resolve_hours']}h, else auto-escalate to {p['escalates_to']}."),
    }


# ---------------------------------------------------------------------------
# Improvement #5 - Auto GitHub PR creation (routine dependency bumps)
# ---------------------------------------------------------------------------
VERSION_RE = re.compile(r"(?P<name>[\w@\-/.]+?)\s*v?(?P<ver>\d+\.\d+\.\d+)", re.I)


def create_github_pr(alert: dict, decision: dict) -> dict:
    if decision["classification"] != "ROUTINE_MAINTENANCE":
        return {"created": False, "reason": "PR automation only runs for ROUTINE_MAINTENANCE."}
    comp = alert.get("component", "") or ""
    m = VERSION_RE.search(comp)
    if not m:
        return {"created": False, "reason": f"No pinned semver found in component '{comp}'."}
    name, cur = m.group("name"), m.group("ver")
    parts = cur.split(".")
    parts[1] = str(int(parts[1]) + 1)
    parts[2] = "0"
    nxt = ".".join(parts)
    pr_num = 1000 + (int(hashlib.sha1((alert.get("alert_id", "") + cur).encode()).hexdigest(), 16) % 9000)
    return {
        "created": True,
        "repository": alert.get("repository", "N/A"),
        "pr_number": pr_num,
        "branch": f"deps/bump-{name.replace('/', '-')}-{nxt}",
        "title": f"chore(deps): bump {name} from {cur} to {nxt}",
        "package": name, "from_version": cur, "to_version": nxt,
        "labels": ["dependencies", "security", "automated"],
        "status": "Open · awaiting CI",
        "body": (f"Automated dependency upgrade in response to {alert.get('cve', 'N/A')}.\n\n"
                 f"- Bumps `{name}` from `{cur}` to `{nxt}`\n"
                 f"- Triggered by the Security Triage Agent (ROUTINE_MAINTENANCE branch)\n"
                 f"- Linked ticket: {decision['jira_key']}\n\n"
                 "_No secrets included. CI must pass before merge._"),
    }


# ---------------------------------------------------------------------------
# Improvement #7 - Multi-Model Validation (low-confidence second opinion)
# ---------------------------------------------------------------------------
def multi_model_validation(alert: dict, decision: dict) -> dict:
    severity = (alert.get("severity") or "").lower()
    # Strict validator model: high/critical severity defaults to CRITICAL_TRAFFIC.
    second_class = "CRITICAL_TRAFFIC" if severity in ("high", "critical") else "ROUTINE_MAINTENANCE"
    agree = second_class == decision["classification"]
    second_conf = 90 if agree else 67
    result = {
        "invoked": True,
        "primary_model": "triage-primary (sonnet-sim)",
        "primary_class": decision["classification"],
        "primary_conf": decision["confidence"],
        "secondary_model": "triage-validator (strict-sim)",
        "secondary_class": second_class,
        "secondary_conf": second_conf,
        "agreement": agree,
    }
    if agree:
        result["final_class"] = decision["classification"]
        result["final_conf"] = min(99, decision["confidence"] + 12)
        result["note"] = "Both models agree - confidence boosted, routed automatically."
    else:
        result["final_class"] = "CRITICAL_TRAFFIC"
        result["final_conf"] = 70
        result["note"] = "Models disagree - fail-safe to CRITICAL_TRAFFIC + human review."
    return result


# ---------------------------------------------------------------------------
# Improvement #8 - Manual Review Queue
# ---------------------------------------------------------------------------
def add_review_item(alert: dict, decision: dict) -> dict:
    with REVIEW_LOCK:
        item = {
            "id": "RQ-" + str(len(REVIEW_QUEUE) + 1).zfill(3),
            "created": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            "alert_id": alert.get("alert_id", "N/A"),
            "repository": alert.get("repository", "N/A"),
            "cve": alert.get("cve", "N/A"),
            "classification": decision["classification"],
            "confidence": decision["confidence"],
            "reason": decision.get("review_reason") or "Flagged for human review.",
            "jira_key": decision.get("jira_key", "N/A"),
            "status": "PENDING",
            "resolution": None,
        }
        REVIEW_QUEUE.append(item)
        return item


def resolve_review_item(item_id: str, action: str) -> dict:
    with REVIEW_LOCK:
        for item in REVIEW_QUEUE:
            if item["id"] == item_id and item["status"] == "PENDING":
                item["status"] = "RESOLVED"
                item["resolution"] = (
                    "Confirmed CRITICAL_TRAFFIC by analyst" if action == "confirm"
                    else "Overridden to ROUTINE_MAINTENANCE by analyst"
                )
                item["resolved_at"] = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
                return item
    return None


# ---------------------------------------------------------------------------
# Improvement #6 - Security Analytics (computed from the ledger)
# ---------------------------------------------------------------------------
def compute_analytics() -> dict:
    with LEDGER_LOCK:
        rows = list(LEDGER)
    completed = [r for r in rows if r["status"] == "COMPLETED"]
    crit = [r for r in completed if r["classification"] == "CRITICAL_TRAFFIC"]
    routine = [r for r in completed if r["classification"] == "ROUTINE_MAINTENANCE"]
    errors = [r for r in rows if r["status"] == "ERROR"]
    dups = [r for r in rows if r.get("duplicate")]
    fps = [r for r in completed if r.get("false_positive")]
    hr = [r for r in completed if str(r.get("needs_human_review")) == "True"]
    confs = [int(str(r["confidence"]).rstrip("%")) for r in completed
             if str(r["confidence"]).rstrip("%").isdigit()]
    avg = round(sum(confs) / len(confs), 1) if confs else 0
    by_repo = {}
    for r in completed:
        b = by_repo.setdefault(r["repository"], {"count": 0, "critical": 0, "routine": 0})
        b["count"] += 1
        if r["classification"] == "CRITICAL_TRAFFIC":
            b["critical"] += 1
        else:
            b["routine"] += 1
    return {
        "total": len(rows), "completed": len(completed),
        "critical": len(crit), "routine": len(routine),
        "errors": len(errors), "duplicates": len(dups),
        "false_positives": len(fps), "human_review": len(hr),
        "avg_confidence": avg,
        "fp_rate": round(100 * len(fps) / len(completed), 1) if completed else 0,
        "conf_buckets": {
            "high": len([c for c in confs if c >= 85]),
            "medium": len([c for c in confs if 70 <= c < 85]),
            "low": len([c for c in confs if c < 70]),
        },
        "by_repo": by_repo,
    }


def validate_payload(data: dict) -> list:
    errors = []
    required = ["alert_id", "source", "repository", "cve", "component", "severity", "description"]
    for field in required:
        if field not in data or not data[field]:
            errors.append(f"Missing required field: '{field}'")
    return errors


def run_triage(raw_json: str) -> dict:
    steps = []
    ts = lambda: datetime.datetime.utcnow().isoformat() + "Z"

    # Step 1
    steps.append({
        "step": 1,
        "name": "Webhook Received",
        "icon": "📡",
        "status": "ok",
        "detail": "Alert payload received by webhook endpoint.",
        "ts": ts(),
    })
    time.sleep(0.05)

    # Parse
    try:
        alert = json.loads(raw_json)
    except Exception as e:
        steps.append({
            "step": 2, "name": "Payload Validated", "icon": "🔍",
            "status": "error",
            "detail": f"JSON parse error: {e}",
            "ts": ts(),
        })
        return {"steps": steps, "error": f"Invalid JSON: {e}"}

    # Step 2
    errors = validate_payload(alert)
    if errors:
        steps.append({
            "step": 2, "name": "Payload Validated", "icon": "🔍",
            "status": "error",
            "detail": "Validation failed: " + "; ".join(errors),
            "ts": ts(),
        })
        steps.append({
            "step": 3, "name": "Error Handler", "icon": "🚨",
            "status": "error",
            "detail": (
                "Invalid payload detected. Triage halted.\n"
                "Slack notification sent to #security-log-test:\n"
                f"  :x: *[Error]* Invalid alert payload received - missing fields: {', '.join(errors)}. "
                "Alert ID unknown. Please resubmit with complete data."
            ),
            "ts": ts(),
        })
        _add_ledger_entry(alert, None, "ERROR")
        return {
            "steps": steps,
            "error": "Invalid payload - see Error Handler output above.",
            "slack_error": (
                f":x: *[Error]* Invalid alert payload - missing: {', '.join(errors)}. "
                "Triage halted. Please resubmit."
            ),
            "alert": alert,
        }

    steps.append({
        "step": 2, "name": "Payload Validated", "icon": "🔍",
        "status": "ok",
        "detail": f"All required fields present. Alert ID: {alert.get('alert_id')} | Source: {alert.get('source')}",
        "ts": ts(),
    })
    time.sleep(0.05)

    # Step 3 - Improvement #1 & #2: CVE enrichment + repository criticality
    enrichment = enrich_cve(alert.get("cve", ""))
    criticality = lookup_criticality(alert.get("repository", ""))
    if enrichment.get("has_record"):
        enrich_detail = (
            f"NVD CVSS {enrichment['cvss']} ({enrichment['nvd_severity']}) | "
            f"EPSS {enrichment['epss_pct']}% | "
            f"CISA KEV: {'LISTED ⚠' if enrichment['kev'] else 'not listed'}"
        )
    else:
        enrich_detail = enrichment.get("note", "No CVE record.")
    steps.append({
        "step": 3, "name": "CVE Enrichment + Criticality Registry", "icon": "🛰️",
        "status": "ok",
        "detail": (
            f"{enrich_detail} || Repo tier: "
            f"{criticality['label']} (owner: {criticality['owner']}, "
            f"{'registered' if criticality['registered'] else 'UNREGISTERED'})"
        ),
        "ts": ts(),
        "enrichment": enrichment,
        "criticality": criticality,
    })
    time.sleep(0.05)

    # Step 4 - Improvement #3: alert deduplication
    signature = alert_signature(alert)
    dup = check_duplicate(signature)
    is_duplicate = dup is not None
    dedup = {
        "signature": signature,
        "duplicate": is_duplicate,
        "window_hours": DEDUP_WINDOW_HOURS,
        "matched_row": dup["row"] if dup else None,
        "matched_alert": dup["alert_id"] if dup else None,
    }
    steps.append({
        "step": 4, "name": "Alert Deduplication", "icon": "🔄",
        "status": "ok",
        "detail": (
            f"Signature {signature} - DUPLICATE of ledger row #{dup['row']} "
            f"(alert {dup['alert_id']}). Oncall notification will be suppressed."
            if is_duplicate else
            f"Signature {signature} - no match in the last {DEDUP_WINDOW_HOURS}h. First occurrence."
        ),
        "ts": ts(),
        "dedup": dedup,
    })
    time.sleep(0.05)

    # Step 5 - AI triage decision (registry + enrichment aware)
    decision = classify_alert(alert, criticality=criticality, enrichment=enrichment)
    steps.append({
        "step": 5, "name": "AI Triage Decision Generated", "icon": "🤖",
        "status": "ok",
        "detail": (
            f"Classification: {decision['classification']} | "
            f"Priority: {decision['priority']} | "
            f"Confidence: {decision['confidence']}% | "
            f"Needs Human Review: {decision['needs_human_review']} | "
            f"False Positive Likely: {decision['false_positive_likely']}"
        ),
        "ts": ts(),
        "decision": decision,
    })
    time.sleep(0.05)

    # Step 6 - Improvement #7: multi-model validation (only when confidence is low)
    validation = {"invoked": False, "note": "Confidence ≥ 75% - single-model decision accepted."}
    if decision["confidence"] < 75:
        validation = multi_model_validation(alert, decision)
        decision["confidence"] = validation["final_conf"]
        decision["classification"] = validation["final_class"]
        if not validation["agreement"]:
            decision["needs_human_review"] = True
            if not decision.get("review_reason"):
                decision["review_reason"] = "Primary and validator models disagreed."
    steps.append({
        "step": 6, "name": "Multi-Model Validation", "icon": "🧠",
        "status": "ok",
        "detail": (
            f"{validation['primary_model']}={validation['primary_class']} "
            f"({validation['primary_conf']}%) vs {validation['secondary_model']}="
            f"{validation['secondary_class']} ({validation['secondary_conf']}%) → "
            f"{'AGREE' if validation['agreement'] else 'DISAGREE'}. {validation['note']}"
            if validation["invoked"] else validation["note"]
        ),
        "ts": ts(),
        "validation": validation,
    })
    time.sleep(0.05)

    # Step 7 - route
    route = decision["classification"]
    steps.append({
        "step": 7, "name": "Classification Route Selected", "icon": "🔀",
        "status": "ok",
        "detail": f"Routing to: {route} branch.",
        "ts": ts(),
    })
    time.sleep(0.05)

    # Step 8 - Jira
    jira_labels = (
        "security, ai-triage, critical-traffic"
        if route == "CRITICAL_TRAFFIC"
        else "security, ai-triage, routine-maintenance"
    )
    jira_obj = {
        "key": decision["jira_key"],
        "summary": decision["jira_summary"],
        "description": decision["jira_description"],
        "priority": decision["priority"],
        "labels": jira_labels,
        "type": "Bug" if route == "CRITICAL_TRAFFIC" else "Task",
        "status": "Open",
    }
    steps.append({
        "step": 8, "name": "Mock Jira Action Created", "icon": "📋",
        "status": "ok",
        "detail": (
            f"Ticket: {decision['jira_key']} | "
            f"Summary: {decision['jira_summary']} | "
            f"Priority: {decision['priority']} | Labels: {jira_labels}"
        ),
        "ts": ts(),
        "jira": jira_obj,
    })
    time.sleep(0.05)

    # Step 9 - Slack (suppressed if duplicate)
    slack_obj = {
        "channel": decision["slack_channel"],
        "message": decision["slack_message"],
        "critical": route == "CRITICAL_TRAFFIC",
        "suppressed": is_duplicate,
    }
    steps.append({
        "step": 9, "name": "Mock Slack Message Generated", "icon": "💬",
        "status": "ok",
        "detail": (
            f"SUPPRESSED (duplicate of row #{dup['row']}) - logged to #security-log-test only."
            if is_duplicate else
            f"Channel: {decision['slack_channel']} | Message: {decision['slack_message'][:110]}..."
        ),
        "ts": ts(),
        "slack": slack_obj,
    })
    time.sleep(0.05)

    # Step 10 - Improvement #4: SLA assignment + escalation
    sla = assign_sla(decision["priority"])
    steps.append({
        "step": 10, "name": "SLA Assigned + Escalation Scheduled", "icon": "⏰",
        "status": "ok",
        "detail": (
            f"Ack by {sla['ack_due']} ({sla['ack_target']}), resolve by "
            f"{sla['resolve_due']} ({sla['resolve_target']}); else escalate to {sla['escalates_to']}."
        ),
        "ts": ts(),
        "sla": sla,
    })
    time.sleep(0.05)

    # Step 11 - Improvement #5: auto GitHub PR for routine dependency bumps
    github_pr = create_github_pr(alert, decision)
    steps.append({
        "step": 11, "name": "Auto GitHub PR", "icon": "🐙",
        "status": "ok",
        "detail": (
            f"Opened PR #{github_pr['pr_number']} on {github_pr['repository']}: "
            f"{github_pr['title']}"
            if github_pr.get("created") else f"Skipped - {github_pr.get('reason')}"
        ),
        "ts": ts(),
        "github_pr": github_pr,
    })
    time.sleep(0.05)

    # Step 12 - Improvement #8: manual review queue
    review_item = None
    if decision.get("needs_human_review"):
        review_item = add_review_item(alert, decision)
    steps.append({
        "step": 12, "name": "Manual Review Queue", "icon": "👤",
        "status": "ok",
        "detail": (
            f"Queued {review_item['id']} for analyst review - {review_item['reason']}"
            if review_item else "Not required - confident automated decision."
        ),
        "ts": ts(),
        "review_item": review_item,
    })
    time.sleep(0.05)

    # Step 13 - Ledger
    ledger_entry = _add_ledger_entry(alert, decision, "COMPLETED", extra={
        "signature": signature,
        "duplicate": is_duplicate,
        "false_positive": bool(decision.get("false_positive_likely")),
    })
    steps.append({
        "step": 13, "name": "Audit Ledger Updated", "icon": "📒",
        "status": "ok",
        "detail": (
            f"Ledger entry #{ledger_entry['row']} written | "
            f"Alert: {alert.get('alert_id')} | "
            f"Jira: {decision['jira_key']} | "
            f"Channel: {decision['slack_channel']}"
        ),
        "ts": ts(),
    })

    return {
        "steps": steps,
        "decision": decision,
        "alert": alert,
        "jira": jira_obj,
        "slack": slack_obj,
        "enrichment": enrichment,
        "criticality": criticality,
        "dedup": dedup,
        "validation": validation,
        "sla": sla,
        "github_pr": github_pr,
        "review_item": review_item,
        "ledger_row": ledger_entry["row"],
    }


def _add_ledger_entry(alert: dict, decision, status: str, extra: dict = None) -> dict:
    with LEDGER_LOCK:
        row = len(LEDGER) + 1
        entry = {
            "row": row,
            "timestamp": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            "alert_id": alert.get("alert_id", "N/A"),
            "repository": alert.get("repository", "N/A"),
            "cve": alert.get("cve", "N/A"),
            "severity": alert.get("severity", "N/A"),
            "classification": decision["classification"] if decision else "ERROR",
            "priority": decision["priority"] if decision else "N/A",
            "confidence": str(decision["confidence"]) + "%" if decision else "N/A",
            "needs_human_review": str(decision.get("needs_human_review", False)) if decision else "N/A",
            "jira_key": decision["jira_key"] if decision else "N/A",
            "slack_channel": decision["slack_channel"] if decision else "#security-log-test",
            "status": status,
            "signature": alert_signature(alert),
            "duplicate": False,
            "false_positive": bool(decision.get("false_positive_likely")) if decision else False,
        }
        if extra:
            entry.update(extra)
        LEDGER.append(entry)
        return entry


# ---------------------------------------------------------------------------
# Static content: HTML page
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are an expert security triage AI assistant embedded in an automated security operations pipeline.

Your role is to analyze incoming security alerts, assess their severity and business impact, and produce structured triage decisions that drive downstream automation.

## Input
You receive a normalized security alert JSON with:
- alert_id, source, repository, cve, component, severity, description

## Classification Rules
1. CRITICAL_TRAFFIC: Apply when ANY of the following are true:
   - Severity is High or Critical AND repository/description involves: payment, checkout, gateway, authentication, public-facing, production, customer-facing, or core service
   - Description describes: signature bypass, auth bypass, RCE, SSRF, data exfiltration, privilege escalation, or payment manipulation
   - Severity is High/Critical AND deployment scope or exposure is UNCLEAR (set needs_human_review=true)

2. ROUTINE_MAINTENANCE: Apply when ALL of the following are true:
   - Severity is Low or Medium, OR
   - Repository/description clearly indicates: internal tool, test fixtures, development dependency, synthetic data, or not deployed to production

3. FALSE POSITIVE: Set false_positive_likely=true when:
   - Finding is in a clearly non-production path (test/, fixtures/, loadtest/)
   - No production deployment path exists
   - Flagged secret/token is documented as synthetic

## Output Format (JSON)
{
  "classification": "CRITICAL_TRAFFIC | ROUTINE_MAINTENANCE",
  "priority": "High | Low",
  "confidence": <0-100>,
  "needs_human_review": <true|false>,
  "false_positive_likely": <true|false>,
  "executive_summary": "<2-3 sentence non-technical summary for leadership>",
  "technical_summary": "<detailed technical context for security engineers>",
  "reproduction_steps": "<numbered steps to verify/reproduce the issue>",
  "remediation_steps": "<numbered remediation actions>",
  "jira_summary": "<concise ticket title>",
  "jira_description": "<full Jira ticket body in Markdown>",
  "slack_message": "<Slack notification with emoji, alert ID, repo, CVE, and action items>"
}

## Principles
- When in doubt about production exposure, classify CRITICAL_TRAFFIC and request human review.
- Never suppress a High/Critical alert unless false_positive_likely is clearly justified.
- Be precise: vague alerts get higher severity, not lower.
- Executive summaries must be jargon-free and decision-oriented.
- Always include concrete remediation steps, not generic advice.
"""

N8N_WORKFLOW = {
    "name": "Autonomous Security Triage Agent",
    "nodes": [
        {
            "id": "node_webhook",
            "name": "Webhook",
            "type": "n8n-nodes-base.webhook",
            "typeVersion": 1,
            "position": [100, 300],
            "parameters": {
                "path": "security-alert",
                "httpMethod": "POST",
                "responseMode": "lastNode",
            },
        },
        {
            "id": "node_normalize",
            "name": "Normalize Payload",
            "type": "n8n-nodes-base.code",
            "typeVersion": 2,
            "position": [320, 300],
            "parameters": {
                "jsCode": (
                    "const body = $input.first().json.body;\n"
                    "const required = ['alert_id','source','repository','cve','component','severity','description'];\n"
                    "for (const f of required) {\n"
                    "  if (!body[f]) throw new Error(`Missing field: ${f}`);\n"
                    "}\n"
                    "return [{ json: { ...body, _normalized: true, _ts: new Date().toISOString() } }];"
                )
            },
        },
        {
            "id": "node_ai",
            "name": "AI Triage Agent",
            "type": "@n8n/n8n-nodes-langchain.agent",
            "typeVersion": 1,
            "position": [540, 300],
            "parameters": {
                "systemMessage": "{{ $vars.SECURITY_TRIAGE_SYSTEM_PROMPT }}",
                "promptType": "define",
                "text": "=Triage this security alert:\n{{ JSON.stringify($json, null, 2) }}",
                "options": {"returnIntermediateSteps": False},
            },
        },
        {
            "id": "node_parse",
            "name": "Parse Decision",
            "type": "n8n-nodes-base.code",
            "typeVersion": 2,
            "position": [760, 300],
            "parameters": {
                "jsCode": (
                    "const raw = $input.first().json.output;\n"
                    "const match = raw.match(/\\{[\\s\\S]*\\}/);\n"
                    "if (!match) throw new Error('No JSON in AI response');\n"
                    "const decision = JSON.parse(match[0]);\n"
                    "return [{ json: { ...decision, _alert: $('Normalize Payload').first().json } }];"
                )
            },
        },
        {
            "id": "node_switch",
            "name": "Switch",
            "type": "n8n-nodes-base.switch",
            "typeVersion": 3,
            "position": [980, 300],
            "parameters": {
                "mode": "rules",
                "rules": {
                    "values": [
                        {"conditions": {"options": {"version": 2}, "combinator": "and", "conditions": [{"leftValue": "={{ $json.classification }}", "operator": {"type": "string", "operation": "equals"}, "rightValue": "CRITICAL_TRAFFIC"}]}, "outputIndex": 0},
                        {"conditions": {"options": {"version": 2}, "combinator": "and", "conditions": [{"leftValue": "={{ $json.classification }}", "operator": {"type": "string", "operation": "equals"}, "rightValue": "ROUTINE_MAINTENANCE"}]}, "outputIndex": 1},
                    ]
                },
            },
        },
        {
            "id": "node_jira_crit",
            "name": "Jira Critical",
            "type": "n8n-nodes-base.jira",
            "typeVersion": 1,
            "position": [1200, 180],
            "parameters": {
                "resource": "issue",
                "operation": "create",
                "project": "SECTEST",
                "issuetype": "Bug",
                "summary": "={{ $json.jira_summary }}",
                "priority": "High",
                "labels": ["security", "ai-triage", "critical-traffic"],
                "description": "={{ $json.jira_description }}",
            },
            "credentials": {"jiraApi": {"id": "REPLACE_WITH_JIRA_CRED_ID", "name": "Jira API"}},
        },
        {
            "id": "node_slack_crit",
            "name": "Slack Critical",
            "type": "n8n-nodes-base.slack",
            "typeVersion": 2,
            "position": [1200, 300],
            "parameters": {
                "resource": "message",
                "operation": "post",
                "channel": "#security-oncall-test",
                "text": "={{ $json.slack_message }}",
            },
            "credentials": {"slackApi": {"id": "REPLACE_WITH_SLACK_CRED_ID", "name": "Slack API"}},
        },
        {
            "id": "node_jira_routine",
            "name": "Jira Routine",
            "type": "n8n-nodes-base.jira",
            "typeVersion": 1,
            "position": [1200, 420],
            "parameters": {
                "resource": "issue",
                "operation": "create",
                "project": "SECTEST",
                "issuetype": "Task",
                "summary": "={{ $json.jira_summary }}",
                "priority": "Low",
                "labels": ["security", "ai-triage", "routine-maintenance"],
                "description": "={{ $json.jira_description }}",
            },
            "credentials": {"jiraApi": {"id": "REPLACE_WITH_JIRA_CRED_ID", "name": "Jira API"}},
        },
        {
            "id": "node_slack_routine",
            "name": "Slack Routine",
            "type": "n8n-nodes-base.slack",
            "typeVersion": 2,
            "position": [1200, 540],
            "parameters": {
                "resource": "message",
                "operation": "post",
                "channel": "#security-log-test",
                "text": "={{ $json.slack_message }}",
            },
            "credentials": {"slackApi": {"id": "REPLACE_WITH_SLACK_CRED_ID", "name": "Slack API"}},
        },
        {
            "id": "node_error",
            "name": "Error Handler",
            "type": "n8n-nodes-base.errorTrigger",
            "typeVersion": 1,
            "position": [540, 500],
            "parameters": {},
        },
    ],
    "connections": {
        "Webhook": {"main": [[{"node": "Normalize Payload", "type": "main", "index": 0}]]},
        "Normalize Payload": {"main": [[{"node": "AI Triage Agent", "type": "main", "index": 0}]]},
        "AI Triage Agent": {"main": [[{"node": "Parse Decision", "type": "main", "index": 0}]]},
        "Parse Decision": {"main": [[{"node": "Switch", "type": "main", "index": 0}]]},
        "Switch": {
            "main": [
                [{"node": "Jira Critical", "type": "main", "index": 0}, {"node": "Slack Critical", "type": "main", "index": 0}],
                [{"node": "Jira Routine", "type": "main", "index": 0}, {"node": "Slack Routine", "type": "main", "index": 0}],
            ]
        },
    },
    "settings": {"executionOrder": "v1"},
    "staticData": None,
    "tags": [{"name": "security"}, {"name": "ai-triage"}],
}


def load_n8n_workflow():
    """Prefer the real, importable workflow.json sitting next to this file.

    That file is the actual take-home deliverable; this dict is just a fallback
    so the n8n tab still renders if someone runs app.py on its own.
    """
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "workflow.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return N8N_WORKFLOW


def build_html() -> str:
    presets = {
        "critical": {
            "label": "🔴 Critical - payment-gateway-api",
            "data": {
                "alert_id": "SEC-9082",
                "source": "GitHub Dependabot",
                "repository": "payment-gateway-api",
                "cve": "CVE-2026-12345",
                "component": "jsonwebtoken v8.5.1",
                "severity": "High",
                "description": "Flaw in token verification allows signature bypass if an empty public key is provided. This repository handles all public-facing checkout traffic.",
            },
        },
        "routine": {
            "label": "🟡 Routine - internal-admin-cli",
            "data": {
                "alert_id": "SEC-9083",
                "source": "GitHub Dependabot",
                "repository": "internal-admin-cli",
                "cve": "CVE-2025-77777",
                "component": "minimist v1.2.0",
                "severity": "Low",
                "description": "Prototype pollution risk in a development dependency. The tool is used only by internal engineering workstations and is not deployed to production.",
            },
        },
        "falsepos": {
            "label": "⚪ False Positive - loadtest fixtures",
            "data": {
                "alert_id": "SEC-9085",
                "source": "SAST",
                "repository": "payments-loadtest-fixtures",
                "cve": "N/A",
                "component": "test helper",
                "severity": "High",
                "description": "Hard-coded JWT secret detected in /test/fixtures/sample-token.js. This repository contains non-production load-test fixtures and is not deployed. The token is synthetic and only used in tests.",
            },
        },
        "ambiguous": {
            "label": "🟠 Ambiguous - checkout-ops-tools",
            "data": {
                "alert_id": "SEC-9086",
                "source": "GitHub Dependabot",
                "repository": "checkout-ops-tools",
                "cve": "CVE-2026-88888",
                "component": "axios v0.27.0",
                "severity": "High",
                "description": "Potential SSRF in an operations utility. The repository may have network connectivity to checkout systems, but deployment target and runtime exposure are not documented.",
            },
        },
        "invalid": {
            "label": "❌ Invalid - missing fields",
            "data": {
                "alert_id": "SEC-9090",
                "source": "GitHub Dependabot",
            },
        },
    }

    presets_js = json.dumps({k: v["data"] for k, v in presets.items()})
    preset_buttons = "\n".join(
        f'<button class="preset-btn" data-preset="{k}" onclick="loadPreset(\'{k}\')">{v["label"]}</button>'
        for k, v in presets.items()
    )
    system_prompt_escaped = SYSTEM_PROMPT.replace("`", "\\`").replace("${", "\\${")
    n8n_json_escaped = json.dumps(load_n8n_workflow(), indent=2).replace("`", "\\`").replace("${", "\\${")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Autonomous Security Triage Agent</title>
<style>
  :root {{
    --bg: #0d1117;
    --surface: #161b22;
    --surface2: #21262d;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --green: #3fb950;
    --red: #f85149;
    --orange: #d29922;
    --purple: #bc8cff;
    --yellow: #e3b341;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', monospace; font-size: 14px; line-height: 1.6; }}
  a {{ color: var(--accent); }}

  /* Layout */
  .app-header {{ background: var(--surface); border-bottom: 1px solid var(--border); padding: 16px 28px; display: flex; align-items: center; gap: 14px; position: sticky; top: 0; z-index: 100; }}
  .app-header .logo {{ font-size: 24px; }}
  .app-header h1 {{ font-size: 18px; font-weight: 700; color: var(--text); }}
  .app-header .subtitle {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .badge {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 20px; padding: 3px 10px; font-size: 11px; color: var(--muted); margin-left: auto; }}

  .main {{ display: grid; grid-template-columns: 400px 1fr; gap: 0; min-height: calc(100vh - 64px); }}
  .sidebar {{ background: var(--surface); border-right: 1px solid var(--border); padding: 20px; overflow-y: auto; }}
  .content {{ padding: 24px; overflow-y: auto; }}

  /* Tabs */
  .tabs {{ display: flex; gap: 2px; border-bottom: 1px solid var(--border); margin-bottom: 20px; flex-wrap: wrap; }}
  .tab-btn {{ background: none; border: none; color: var(--muted); padding: 8px 14px; cursor: pointer; font-size: 13px; border-bottom: 2px solid transparent; transition: all .15s; white-space: nowrap; }}
  .tab-btn:hover {{ color: var(--text); }}
  .tab-btn.active {{ color: var(--accent); border-bottom-color: var(--accent); }}
  .tab-pane {{ display: none; }}
  .tab-pane.active {{ display: block; }}

  /* Cards */
  .card {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
  .card-title {{ font-size: 12px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: .05em; margin-bottom: 10px; }}

  /* Preset buttons */
  .preset-btn {{ width: 100%; text-align: left; background: var(--surface2); border: 1px solid var(--border); color: var(--text); padding: 10px 12px; border-radius: 6px; cursor: pointer; margin-bottom: 6px; font-size: 13px; transition: all .15s; }}
  .preset-btn:hover {{ border-color: var(--accent); background: #1c2030; }}
  .preset-btn.selected {{ border-color: var(--accent); background: #1c2030; }}

  /* Textarea */
  textarea {{ width: 100%; background: var(--bg); border: 1px solid var(--border); color: var(--text); border-radius: 6px; padding: 10px; font-family: 'Courier New', monospace; font-size: 12px; resize: vertical; outline: none; transition: border-color .15s; }}
  textarea:focus {{ border-color: var(--accent); }}

  /* Run button */
  .run-btn {{ width: 100%; background: var(--accent); color: #0d1117; font-weight: 700; font-size: 14px; border: none; border-radius: 8px; padding: 12px; cursor: pointer; transition: all .15s; margin-top: 10px; }}
  .run-btn:hover {{ background: #79c0ff; transform: translateY(-1px); }}
  .run-btn:active {{ transform: translateY(0); }}
  .run-btn:disabled {{ background: var(--surface2); color: var(--muted); cursor: not-allowed; transform: none; }}

  /* Steps */
  .step-list {{ list-style: none; }}
  .step-item {{ display: flex; gap: 12px; margin-bottom: 12px; opacity: 0; transform: translateY(8px); transition: all .3s; }}
  .step-item.visible {{ opacity: 1; transform: none; }}
  .step-icon {{ width: 32px; height: 32px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 14px; flex-shrink: 0; background: var(--surface); border: 2px solid var(--border); }}
  .step-icon.ok {{ border-color: var(--green); background: #1a2f1a; }}
  .step-icon.error {{ border-color: var(--red); background: #2f1a1a; }}
  .step-icon.running {{ border-color: var(--accent); background: #1a1f2f; animation: pulse 1s infinite; }}
  @keyframes pulse {{ 0%,100%{{ opacity:1 }} 50%{{ opacity:.4 }} }}
  .step-content {{ flex: 1; }}
  .step-name {{ font-weight: 600; font-size: 13px; color: var(--text); }}
  .step-detail {{ font-size: 12px; color: var(--muted); margin-top: 2px; white-space: pre-wrap; }}
  .step-ts {{ font-size: 10px; color: #484f58; margin-top: 2px; }}

  /* Decision card */
  .decision-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
  .decision-item {{ background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 10px; }}
  .di-label {{ font-size: 10px; color: var(--muted); text-transform: uppercase; }}
  .di-value {{ font-size: 14px; font-weight: 700; margin-top: 4px; }}
  .di-value.critical {{ color: var(--red); }}
  .di-value.routine {{ color: var(--green); }}
  .di-value.high {{ color: var(--red); }}
  .di-value.low {{ color: var(--green); }}
  .di-value.review {{ color: var(--orange); }}

  /* Jira mock */
  .jira-ticket {{ background: #0052cc18; border: 1px solid #0052cc55; border-radius: 8px; padding: 16px; }}
  .jira-header {{ display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }}
  .jira-key {{ background: #0052cc; color: white; border-radius: 4px; padding: 3px 8px; font-weight: 700; font-size: 12px; }}
  .jira-type {{ font-size: 11px; color: var(--muted); }}
  .jira-priority-high {{ color: var(--red); font-weight: 600; }}
  .jira-priority-low {{ color: var(--green); font-weight: 600; }}
  .jira-field {{ margin-bottom: 8px; }}
  .jira-field-label {{ font-size: 11px; color: var(--muted); margin-bottom: 2px; }}
  .jira-field-value {{ font-size: 13px; color: var(--text); white-space: pre-wrap; }}
  .label-chip {{ display: inline-block; background: var(--surface); border: 1px solid var(--border); border-radius: 4px; padding: 1px 7px; font-size: 11px; color: var(--muted); margin-right: 4px; }}

  /* Slack mock */
  .slack-channel {{ background: #4a154b18; border: 1px solid #4a154b55; border-radius: 8px; padding: 16px; }}
  .slack-header {{ display: flex; align-items: center; gap: 8px; margin-bottom: 12px; }}
  .slack-dot {{ width: 10px; height: 10px; border-radius: 50%; background: var(--green); }}
  .slack-channel-name {{ font-weight: 700; font-size: 14px; }}
  .slack-msg {{ background: var(--surface); border-left: 3px solid var(--purple); border-radius: 4px; padding: 12px; font-size: 13px; white-space: pre-wrap; color: var(--text); }}
  .slack-msg.critical {{ border-left-color: var(--red); }}
  .slack-msg.routine {{ border-left-color: var(--green); }}
  .slack-time {{ font-size: 11px; color: var(--muted); margin-top: 6px; }}

  /* Ledger */
  .ledger-table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  .ledger-table th {{ background: var(--surface); color: var(--muted); font-size: 10px; text-transform: uppercase; padding: 8px; border-bottom: 1px solid var(--border); text-align: left; white-space: nowrap; }}
  .ledger-table td {{ padding: 8px; border-bottom: 1px solid var(--border); color: var(--text); vertical-align: top; }}
  .ledger-table tr:hover td {{ background: var(--surface2); }}
  .status-ok {{ color: var(--green); font-weight: 600; }}
  .status-error {{ color: var(--red); font-weight: 600; }}
  .clear-btn {{ background: var(--surface2); border: 1px solid var(--red); color: var(--red); border-radius: 6px; padding: 6px 14px; cursor: pointer; font-size: 12px; transition: all .15s; }}
  .clear-btn:hover {{ background: #2f1a1a; }}

  /* Code blocks */
  .code-block {{ background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 14px; font-family: 'Courier New', monospace; font-size: 12px; white-space: pre-wrap; overflow-x: auto; max-height: 400px; overflow-y: auto; color: #79c0ff; }}
  .copy-btn {{ background: var(--surface2); border: 1px solid var(--border); color: var(--muted); border-radius: 5px; padding: 5px 12px; cursor: pointer; font-size: 11px; float: right; margin-bottom: 8px; transition: all .15s; }}
  .copy-btn:hover {{ color: var(--text); border-color: var(--accent); }}

  /* Improvement cards */
  .improvement-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px; }}
  .imp-card {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 8px; padding: 16px; transition: border-color .15s; }}
  .imp-card:hover {{ border-color: var(--accent); }}
  .imp-icon {{ font-size: 24px; margin-bottom: 8px; }}
  .imp-title {{ font-weight: 700; font-size: 13px; color: var(--text); margin-bottom: 6px; }}
  .imp-desc {{ font-size: 12px; color: var(--muted); line-height: 1.5; }}
  .imp-tag {{ display: inline-block; background: var(--surface); border: 1px solid var(--border); border-radius: 4px; padding: 2px 7px; font-size: 10px; color: var(--accent); margin-top: 8px; margin-right: 4px; }}

  /* Enrichment / intel */
  .intel-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(140px,1fr)); gap: 10px; }}
  .intel-item {{ background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 10px; }}
  .intel-label {{ font-size: 10px; color: var(--muted); text-transform: uppercase; }}
  .intel-value {{ font-size: 16px; font-weight: 700; margin-top: 4px; }}
  .kev-listed {{ color: var(--red); }}
  .kev-clear {{ color: var(--green); }}
  .kv-row {{ display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid var(--border); font-size: 13px; }}
  .kv-row:last-child {{ border-bottom: none; }}
  .kv-row .k {{ color: var(--muted); }}
  .kv-row .v {{ color: var(--text); font-weight: 600; text-align: right; }}
  .pill {{ display: inline-block; border-radius: 12px; padding: 2px 10px; font-size: 11px; font-weight: 700; }}
  .pill.green {{ background: #1a2f1a; color: var(--green); border: 1px solid var(--green); }}
  .pill.red {{ background: #2f1a1a; color: var(--red); border: 1px solid var(--red); }}
  .pill.orange {{ background: #2f2616; color: var(--orange); border: 1px solid var(--orange); }}
  .pr-card {{ background: #1a1f2f; border: 1px solid #2d4a8a; border-radius: 8px; padding: 14px; font-size: 13px; }}
  .pr-branch {{ font-family: 'Courier New', monospace; color: var(--accent); }}

  /* Stat grid */
  .stat-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(150px,1fr)); gap: 12px; margin-bottom: 16px; }}
  .stat-card {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }}
  .stat-num {{ font-size: 26px; font-weight: 800; }}
  .stat-lbl {{ font-size: 11px; color: var(--muted); text-transform: uppercase; margin-top: 2px; }}
  .bar-row {{ display: flex; align-items: center; gap: 10px; margin-bottom: 8px; font-size: 12px; }}
  .bar-row .bl {{ width: 200px; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .bar-track {{ flex: 1; background: var(--surface); border-radius: 4px; height: 18px; overflow: hidden; position: relative; }}
  .bar-seg {{ height: 100%; float: left; }}
  .bar-seg.crit {{ background: var(--red); }}
  .bar-seg.rout {{ background: var(--green); }}

  /* Review queue */
  .review-card {{ background: var(--surface2); border: 1px solid var(--orange); border-radius: 8px; padding: 14px; margin-bottom: 12px; }}
  .review-card.resolved {{ border-color: var(--border); opacity: .7; }}
  .review-actions {{ margin-top: 10px; display: flex; gap: 8px; }}
  .rq-btn {{ border: none; border-radius: 6px; padding: 6px 14px; cursor: pointer; font-size: 12px; font-weight: 600; }}
  .rq-confirm {{ background: var(--red); color: #fff; }}
  .rq-override {{ background: var(--green); color: #0d1117; }}


  /* Notification */
  .toast {{ position: fixed; bottom: 20px; right: 20px; background: var(--green); color: #0d1117; padding: 10px 18px; border-radius: 8px; font-weight: 600; font-size: 13px; opacity: 0; transition: opacity .3s; pointer-events: none; z-index: 9999; }}
  .toast.show {{ opacity: 1; }}

  /* Empty state */
  .empty-state {{ text-align: center; padding: 60px 20px; color: var(--muted); }}
  .empty-state .icon {{ font-size: 48px; margin-bottom: 12px; }}
  .empty-state p {{ font-size: 14px; }}

  /* Error banner */
  .error-banner {{ background: #2f1a1a; border: 1px solid var(--red); border-radius: 8px; padding: 14px 16px; color: var(--red); font-size: 13px; margin-bottom: 16px; }}

  /* Confidence bar */
  .conf-bar {{ background: var(--surface); border-radius: 4px; height: 6px; margin-top: 6px; overflow: hidden; }}
  .conf-fill {{ height: 100%; border-radius: 4px; background: var(--green); transition: width .6s ease; }}
  .conf-fill.medium {{ background: var(--orange); }}
  .conf-fill.low {{ background: var(--red); }}

  /* Responsive */
  @media (max-width: 900px) {{
    .main {{ grid-template-columns: 1fr; }}
    .sidebar {{ border-right: none; border-bottom: 1px solid var(--border); }}
  }}
</style>
</head>
<body>

<header class="app-header">
  <div class="logo">🛡️</div>
  <div>
    <h1>Autonomous Security Triage Agent</h1>
    <div class="subtitle">Local POC · Python stdlib · No external dependencies</div>
  </div>
  <div class="badge">POC Demo</div>
</header>

<div class="main">
  <!-- Sidebar -->
  <aside class="sidebar">
    <div class="card">
      <div class="card-title">Test Presets</div>
      {preset_buttons}
    </div>
    <div class="card">
      <div class="card-title">Alert Payload (editable)</div>
      <textarea id="alertPayload" rows="14" placeholder="Paste or edit alert JSON..."></textarea>
      <button class="run-btn" id="runBtn" onclick="runTriage()">▶ Run Triage</button>
    </div>
  </aside>

  <!-- Main content -->
  <main class="content">
    <div class="tabs">
      <button class="tab-btn active" onclick="showTab('workflow')">⚙️ Workflow</button>
      <button class="tab-btn" onclick="showTab('decision')">🤖 AI Decision</button>
      <button class="tab-btn" onclick="showTab('enrichment')">🛰️ Enrichment</button>
      <button class="tab-btn" onclick="showTab('jira')">📋 Jira</button>
      <button class="tab-btn" onclick="showTab('slack')">💬 Slack</button>
      <button class="tab-btn" onclick="showTab('ledger')">📒 Ledger</button>
      <button class="tab-btn" onclick="showTab('analytics')">📊 Analytics</button>
      <button class="tab-btn" onclick="showTab('review')">👤 Review Queue</button>
      <button class="tab-btn" onclick="showTab('prompt')">📝 System Prompt</button>
      <button class="tab-btn" onclick="showTab('n8n')">🔗 n8n JSON</button>
      <button class="tab-btn" onclick="showTab('improvements')">💡 Improvements</button>
    </div>

    <!-- Workflow tab -->
    <div id="tab-workflow" class="tab-pane active">
      <div id="workflowEmpty" class="empty-state">
        <div class="icon">🔍</div>
        <p>Select a preset and click <strong>Run Triage</strong> to simulate the workflow.</p>
      </div>
      <div id="errorBanner" class="error-banner" style="display:none"></div>
      <ul class="step-list" id="stepList"></ul>
    </div>

    <!-- AI Decision tab -->
    <div id="tab-decision" class="tab-pane">
      <div id="decisionEmpty" class="empty-state">
        <div class="icon">🤖</div>
        <p>Run a triage to see the AI classification decision.</p>
      </div>
      <div id="decisionContent" style="display:none">
        <div class="card">
          <div class="card-title">Classification Decision</div>
          <div class="decision-grid" id="decisionGrid"></div>
        </div>
        <div class="card">
          <div class="card-title">Executive Summary</div>
          <div id="execSummary" style="font-size:14px; line-height:1.7; color:var(--text)"></div>
        </div>
        <div class="card">
          <div class="card-title">Technical Summary</div>
          <div id="techSummary" style="font-size:13px; line-height:1.7; color:var(--muted)"></div>
        </div>
        <div class="card">
          <div class="card-title">Reproduction Steps</div>
          <div id="reproSteps" style="font-size:13px; line-height:1.9; color:var(--text); white-space:pre-wrap"></div>
        </div>
        <div class="card">
          <div class="card-title">Remediation Steps</div>
          <div id="remediationSteps" style="font-size:13px; line-height:1.9; color:var(--text); white-space:pre-wrap"></div>
        </div>
      </div>
    </div>

    <!-- Enrichment & Automation tab -->
    <div id="tab-enrichment" class="tab-pane">
      <div id="enrichEmpty" class="empty-state">
        <div class="icon">🛰️</div>
        <p>Run a triage to see CVE enrichment, criticality, dedup, validation, SLA &amp; auto-PR.</p>
      </div>
      <div id="enrichContent" style="display:none">
        <div class="card">
          <div class="card-title">🛰️ CVE Enrichment - NVD · EPSS · CISA KEV</div>
          <div id="cveIntel"></div>
        </div>
        <div class="card">
          <div class="card-title">📊 Repository Criticality Registry</div>
          <div id="critRegistry"></div>
        </div>
        <div class="card">
          <div class="card-title">🔄 Alert Deduplication</div>
          <div id="dedupPanel"></div>
        </div>
        <div class="card">
          <div class="card-title">🧠 Multi-Model Validation</div>
          <div id="validationPanel"></div>
        </div>
        <div class="card">
          <div class="card-title">⏰ SLA &amp; Escalation</div>
          <div id="slaPanel"></div>
        </div>
        <div class="card">
          <div class="card-title">🐙 Auto GitHub PR</div>
          <div id="prPanel"></div>
        </div>
      </div>
    </div>

    <!-- Jira tab -->
    <div id="tab-jira" class="tab-pane">
      <div id="jiraEmpty" class="empty-state">
        <div class="icon">📋</div>
        <p>Run a triage to see the mock Jira ticket.</p>
      </div>
      <div id="jiraContent" style="display:none">
        <div class="card">
          <div class="card-title">Mock Jira Ticket</div>
          <div class="jira-ticket" id="jiraTicket"></div>
        </div>
      </div>
    </div>

    <!-- Slack tab -->
    <div id="tab-slack" class="tab-pane">
      <div id="slackEmpty" class="empty-state">
        <div class="icon">💬</div>
        <p>Run a triage to see the mock Slack notification.</p>
      </div>
      <div id="slackContent" style="display:none">
        <div class="card">
          <div class="card-title">Mock Slack Notification</div>
          <div class="slack-channel" id="slackPanel"></div>
        </div>
      </div>
    </div>

    <!-- Ledger tab -->
    <div id="tab-ledger" class="tab-pane">
      <div class="card" style="display:flex; align-items:center; justify-content:space-between; padding:10px 16px;">
        <div class="card-title" style="margin:0">Security Audit Ledger</div>
        <button class="clear-btn" onclick="clearLedger()">🗑 Clear Ledger</button>
      </div>
      <div id="ledgerEmpty" class="empty-state">
        <div class="icon">📒</div>
        <p>No entries yet. Run a triage to populate the ledger.</p>
      </div>
      <div id="ledgerContent" style="display:none; overflow-x:auto;">
        <table class="ledger-table">
          <thead>
            <tr>
              <th>#</th><th>Timestamp</th><th>Alert ID</th><th>Repository</th>
              <th>CVE</th><th>Severity</th><th>Classification</th>
              <th>Priority</th><th>Confidence</th><th>Human Review</th>
              <th>Jira</th><th>Slack Channel</th><th>Status</th>
            </tr>
          </thead>
          <tbody id="ledgerBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Analytics tab -->
    <div id="tab-analytics" class="tab-pane">
      <div class="card" style="display:flex; align-items:center; justify-content:space-between; padding:10px 16px;">
        <div class="card-title" style="margin:0">📊 Security Analytics Ledger</div>
        <button class="clear-btn" style="border-color:var(--accent); color:var(--accent)" onclick="refreshAnalytics()">⟳ Refresh</button>
      </div>
      <div id="analyticsEmpty" class="empty-state">
        <div class="icon">📊</div>
        <p>No data yet. Run some triages to populate analytics.</p>
      </div>
      <div id="analyticsContent" style="display:none">
        <div class="stat-grid" id="statGrid"></div>
        <div class="card">
          <div class="card-title">Confidence Distribution</div>
          <div id="confDist"></div>
        </div>
        <div class="card">
          <div class="card-title">Volume by Repository</div>
          <div id="repoBars"></div>
        </div>
      </div>
    </div>

    <!-- Review Queue tab -->
    <div id="tab-review" class="tab-pane">
      <div class="card" style="display:flex; align-items:center; justify-content:space-between; padding:10px 16px;">
        <div class="card-title" style="margin:0">👤 Manual Review Queue</div>
        <button class="clear-btn" style="border-color:var(--accent); color:var(--accent)" onclick="refreshReview()">⟳ Refresh</button>
      </div>
      <div id="reviewEmpty" class="empty-state">
        <div class="icon">👤</div>
        <p>No items awaiting review. Run the <strong>Ambiguous</strong> preset to populate this queue.</p>
      </div>
      <div id="reviewContent" style="display:none"></div>
    </div>

    <!-- System Prompt tab -->
    <div id="tab-prompt" class="tab-pane">
      <div class="card">
        <div class="card-title">
          AI System Prompt
          <button class="copy-btn" onclick="copyText('systemPromptCode', this)">Copy</button>
        </div>
        <div class="code-block" id="systemPromptCode">{system_prompt_escaped}</div>
      </div>
    </div>

    <!-- n8n JSON tab -->
    <div id="tab-n8n" class="tab-pane">
      <div class="card">
        <div class="card-title">
          <button class="copy-btn" onclick="copyText('n8nCode', this)">Copy</button>
        </div>
        <div class="code-block" id="n8nCode">{n8n_json_escaped}</div>
      </div>
    </div>

    <!-- Improvements tab -->
    <div id="tab-improvements" class="tab-pane">
      <div class="card">
        <div class="card-title">Suggested Enhancements</div>
        <div class="improvement-grid" id="improvementsGrid"></div>
      </div>
    </div>
  </main>
</div>

<div class="toast" id="toast">Copied!</div>

<script>
// ---------------------------------------------------------------------------
// Presets
// ---------------------------------------------------------------------------
const PRESETS = {presets_js};

function loadPreset(key) {{
  document.querySelectorAll('.preset-btn').forEach(b => b.classList.remove('selected'));
  event.target.classList.add('selected');
  document.getElementById('alertPayload').value = JSON.stringify(PRESETS[key], null, 2);
}}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------
function showTab(name) {{
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  event.target.classList.add('active');
}}

// ---------------------------------------------------------------------------
// Run triage
// ---------------------------------------------------------------------------
async function runTriage() {{
  const btn = document.getElementById('runBtn');
  const payload = document.getElementById('alertPayload').value.trim();
  if (!payload) {{ alert('Please enter or select an alert payload.'); return; }}

  btn.disabled = true;
  btn.textContent = '⏳ Running...';
  document.getElementById('workflowEmpty').style.display = 'none';
  document.getElementById('errorBanner').style.display = 'none';
  document.getElementById('stepList').innerHTML = '';
  resetOutputPanels();

  // Switch to workflow tab
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-workflow').classList.add('active');
  document.querySelector('.tab-btn').classList.add('active');

  try {{
    const resp = await fetch('/api/triage', {{
      method: 'POST',
      headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{ payload }}),
    }});
    const data = await resp.json();
    renderSteps(data.steps || []);
    if (data.error) {{
      document.getElementById('errorBanner').style.display = 'block';
      document.getElementById('errorBanner').textContent = '⚠ ' + data.error;
    }}
    if (data.decision) {{
      renderDecision(data.decision, data.alert);
      renderJira(data.jira);
      renderSlack(data.slack);
      renderEnrichment(data);
    }}
    if (data.slack_error) {{
      renderSlackError(data.slack_error);
    }}
    refreshLedger();
    refreshAnalytics();
    refreshReview();
  }} catch(e) {{
    document.getElementById('errorBanner').style.display = 'block';
    document.getElementById('errorBanner').textContent = 'Network error: ' + e.message;
  }}
  btn.disabled = false;
  btn.textContent = '▶ Run Triage';
}}

function resetOutputPanels() {{
  [['decision','decision'],['jira','jira'],['slack','slack'],['enrich','enrich']].forEach(([e,c]) => {{
    document.getElementById(e + 'Empty').style.display = 'block';
    document.getElementById(c + 'Content').style.display = 'none';
  }});
}}

function renderSteps(steps) {{
  const list = document.getElementById('stepList');
  steps.forEach((s, i) => {{
    const li = document.createElement('li');
    li.className = 'step-item';
    li.innerHTML = `
      <div class="step-icon ${{s.status}}">
        ${{s.icon || (s.status === 'ok' ? '✓' : '✗')}}
      </div>
      <div class="step-content">
        <div class="step-name">Step ${{s.step}}: ${{escHtml(s.name)}}</div>
        <div class="step-detail">${{escHtml(s.detail)}}</div>
        <div class="step-ts">${{escHtml(s.ts)}}</div>
      </div>
    `;
    list.appendChild(li);
    setTimeout(() => li.classList.add('visible'), 80 * i);
  }});
}}

function renderDecision(d, alert) {{
  document.getElementById('decisionEmpty').style.display = 'none';
  document.getElementById('decisionContent').style.display = 'block';

  const confClass = d.confidence >= 85 ? '' : (d.confidence >= 70 ? 'medium' : 'low');
  const classClass = d.classification === 'CRITICAL_TRAFFIC' ? 'critical' : 'routine';
  const prioClass = d.priority === 'High' ? 'high' : 'low';

  document.getElementById('decisionGrid').innerHTML = `
    <div class="decision-item">
      <div class="di-label">Classification</div>
      <div class="di-value ${{classClass}}">${{escHtml(d.classification)}}</div>
    </div>
    <div class="decision-item">
      <div class="di-label">Priority</div>
      <div class="di-value ${{prioClass}}">${{escHtml(d.priority)}}</div>
    </div>
    <div class="decision-item">
      <div class="di-label">Confidence</div>
      <div class="di-value">${{d.confidence}}%
        <div class="conf-bar"><div class="conf-fill ${{confClass}}" style="width:${{d.confidence}}%"></div></div>
      </div>
    </div>
    <div class="decision-item">
      <div class="di-label">Human Review</div>
      <div class="di-value ${{d.needs_human_review ? 'review' : 'routine'}}">${{d.needs_human_review ? '⚠ Required' : 'Not Required'}}</div>
    </div>
    <div class="decision-item">
      <div class="di-label">False Positive</div>
      <div class="di-value ${{d.false_positive_likely ? 'routine' : ''}}">${{d.false_positive_likely ? 'Likely' : 'Unlikely'}}</div>
    </div>
    <div class="decision-item">
      <div class="di-label">Alert ID</div>
      <div class="di-value" style="color:var(--accent)">${{escHtml((alert||{{}}).alert_id || 'N/A')}}</div>
    </div>
  `;
  document.getElementById('execSummary').textContent = d.executive_summary || '';
  document.getElementById('techSummary').textContent = d.technical_summary || '';
  document.getElementById('reproSteps').textContent = d.reproduction_steps || '';
  document.getElementById('remediationSteps').textContent = d.remediation_steps || '';
}}

function renderJira(jira) {{
  if (!jira) return;
  document.getElementById('jiraEmpty').style.display = 'none';
  document.getElementById('jiraContent').style.display = 'block';
  const prioClass = jira.priority === 'High' ? 'jira-priority-high' : 'jira-priority-low';
  const labels = (jira.labels || '').split(',').map(l =>
    `<span class="label-chip">${{escHtml(l.trim())}}</span>`
  ).join('');
  document.getElementById('jiraTicket').innerHTML = `
    <div class="jira-header">
      <span class="jira-key">${{escHtml(jira.key)}}</span>
      <span class="jira-type">${{escHtml(jira.type || 'Issue')}}</span>
      <span class="${{prioClass}}" style="margin-left:auto">▲ ${{escHtml(jira.priority)}}</span>
    </div>
    <div class="jira-field">
      <div class="jira-field-label">Summary</div>
      <div class="jira-field-value" style="font-weight:600">${{escHtml(jira.summary)}}</div>
    </div>
    <div class="jira-field">
      <div class="jira-field-label">Status</div>
      <div class="jira-field-value" style="color:var(--orange)">🔵 Open</div>
    </div>
    <div class="jira-field">
      <div class="jira-field-label">Labels</div>
      <div class="jira-field-value">${{labels}}</div>
    </div>
    <div class="jira-field">
      <div class="jira-field-label">Description</div>
      <div class="jira-field-value" style="color:var(--muted)">${{escHtml(jira.description)}}</div>
    </div>
  `;
}}

function renderSlack(slack) {{
  if (!slack) return;
  document.getElementById('slackEmpty').style.display = 'none';
  document.getElementById('slackContent').style.display = 'block';
  const msgClass = slack.critical ? 'critical' : 'routine';
  const now = new Date().toLocaleTimeString();
  document.getElementById('slackPanel').innerHTML = `
    <div class="slack-header">
      <div class="slack-dot"></div>
      <div class="slack-channel-name">${{escHtml(slack.channel)}}</div>
    </div>
    <div class="slack-msg ${{msgClass}}">${{escHtml(slack.message)}}</div>
    <div class="slack-time">Security Triage Bot · ${{now}}</div>
  `;
}}

function renderSlackError(msg) {{
  document.getElementById('slackEmpty').style.display = 'none';
  document.getElementById('slackContent').style.display = 'block';
  document.getElementById('slackPanel').innerHTML = `
    <div class="slack-header">
      <div class="slack-dot" style="background:var(--red)"></div>
      <div class="slack-channel-name">#security-log-test</div>
    </div>
    <div class="slack-msg" style="border-left-color:var(--red)">${{escHtml(msg)}}</div>
    <div class="slack-time">Security Triage Bot · Error</div>
  `;
}}

// ---------------------------------------------------------------------------
// Enrichment & automation panel
// ---------------------------------------------------------------------------
function renderEnrichment(data) {{
  document.getElementById('enrichEmpty').style.display = 'none';
  document.getElementById('enrichContent').style.display = 'block';

  // CVE intel
  const e = data.enrichment || {{}};
  const cve = document.getElementById('cveIntel');
  if (e.has_record) {{
    const kevCls = e.kev ? 'kev-listed' : 'kev-clear';
    cve.innerHTML = `
      <div class="intel-grid">
        <div class="intel-item"><div class="intel-label">CVE</div><div class="intel-value" style="font-size:13px;color:var(--accent)">${{escHtml(e.cve)}}</div></div>
        <div class="intel-item"><div class="intel-label">NVD CVSS</div><div class="intel-value">${{e.cvss}} <span style="font-size:11px;color:var(--muted)">${{escHtml(e.nvd_severity)}}</span></div></div>
        <div class="intel-item"><div class="intel-label">EPSS</div><div class="intel-value">${{e.epss_pct}}%</div></div>
        <div class="intel-item"><div class="intel-label">CISA KEV</div><div class="intel-value ${{kevCls}}">${{e.kev ? '⚠ Listed' : 'Not listed'}}</div></div>
        <div class="intel-item"><div class="intel-label">Published</div><div class="intel-value" style="font-size:13px">${{escHtml(e.published || 'n/a')}}</div></div>
        <div class="intel-item"><div class="intel-label">Source</div><div class="intel-value" style="font-size:12px;color:var(--muted)">${{e.known ? 'Curated' : 'Simulated'}}</div></div>
      </div>
      <div style="font-size:11px;color:var(--muted);margin-top:8px">${{escHtml(e.note || '')}}</div>`;
  }} else {{
    cve.innerHTML = `<div style="color:var(--muted)">${{escHtml(e.note || 'No CVE record.')}}</div>`;
  }}

  // Criticality
  const c = data.criticality || {{}};
  const pill = c.registered ? '<span class="pill green">REGISTERED</span>' : '<span class="pill orange">UNREGISTERED</span>';
  document.getElementById('critRegistry').innerHTML = `
    <div class="kv-row"><span class="k">Repository</span><span class="v">${{escHtml(c.repository)}}</span></div>
    <div class="kv-row"><span class="k">Tier</span><span class="v">${{escHtml(c.label)}} ${{pill}}</span></div>
    <div class="kv-row"><span class="k">Owner</span><span class="v">${{escHtml(c.owner)}}</span></div>
    <div class="kv-row"><span class="k">Exposure</span><span class="v">${{escHtml(c.exposure)}}</span></div>`;

  // Dedup
  const d = data.dedup || {{}};
  document.getElementById('dedupPanel').innerHTML = d.duplicate
    ? `<span class="pill red">DUPLICATE</span> Signature <code>${{escHtml(d.signature)}}</code> matches ledger row #${{d.matched_row}} (alert ${{escHtml(d.matched_alert||'')}}). Oncall notification suppressed.`
    : `<span class="pill green">UNIQUE</span> Signature <code>${{escHtml(d.signature)}}</code> - no match within ${{d.window_hours}}h window.`;

  // Validation
  const v = data.validation || {{}};
  if (v.invoked) {{
    const ag = v.agreement ? '<span class="pill green">AGREE</span>' : '<span class="pill red">DISAGREE</span>';
    document.getElementById('validationPanel').innerHTML = `
      <div class="kv-row"><span class="k">${{escHtml(v.primary_model)}}</span><span class="v">${{escHtml(v.primary_class)}} · ${{v.primary_conf}}%</span></div>
      <div class="kv-row"><span class="k">${{escHtml(v.secondary_model)}}</span><span class="v">${{escHtml(v.secondary_class)}} · ${{v.secondary_conf}}%</span></div>
      <div class="kv-row"><span class="k">Outcome</span><span class="v">${{ag}} → ${{escHtml(v.final_class)}} · ${{v.final_conf}}%</span></div>
      <div style="font-size:12px;color:var(--muted);margin-top:6px">${{escHtml(v.note)}}</div>`;
  }} else {{
    document.getElementById('validationPanel').innerHTML = `<span class="pill green">SKIPPED</span> ${{escHtml(v.note||'')}}`;
  }}

  // SLA
  const s = data.sla || {{}};
  document.getElementById('slaPanel').innerHTML = `
    <div class="kv-row"><span class="k">Acknowledge by</span><span class="v">${{escHtml(s.ack_due)}} (${{escHtml(s.ack_target)}})</span></div>
    <div class="kv-row"><span class="k">Resolve by</span><span class="v">${{escHtml(s.resolve_due)}} (${{escHtml(s.resolve_target)}})</span></div>
    <div class="kv-row"><span class="k">Escalates to</span><span class="v">${{escHtml(s.escalates_to)}}</span></div>
    <div style="font-size:12px;color:var(--muted);margin-top:6px">${{escHtml(s.policy)}}</div>`;

  // GitHub PR
  const pr = data.github_pr || {{}};
  document.getElementById('prPanel').innerHTML = pr.created
    ? `<div class="pr-card">
         <div style="font-weight:700;margin-bottom:6px">🐙 PR #${{pr.pr_number}} · ${{escHtml(pr.repository)}} <span class="pill green" style="float:right">${{escHtml(pr.status)}}</span></div>
         <div style="margin-bottom:4px">${{escHtml(pr.title)}}</div>
         <div class="pr-branch">${{escHtml(pr.branch)}}</div>
         <div style="font-size:12px;color:var(--muted);margin-top:6px">${{escHtml(pr.package)}}: ${{escHtml(pr.from_version)}} → ${{escHtml(pr.to_version)}} · labels: ${{(pr.labels||[]).join(', ')}}</div>
         <div style="font-size:12px;color:var(--text);white-space:pre-wrap;margin-top:8px">${{escHtml(pr.body)}}</div>
       </div>`
    : `<span class="pill orange">NO PR</span> ${{escHtml(pr.reason||'')}}`;
}}

// ---------------------------------------------------------------------------
// Analytics
// ---------------------------------------------------------------------------
async function refreshAnalytics() {{
  const a = await (await fetch('/api/analytics')).json();
  if (!a.total) {{
    document.getElementById('analyticsEmpty').style.display = 'block';
    document.getElementById('analyticsContent').style.display = 'none';
    return;
  }}
  document.getElementById('analyticsEmpty').style.display = 'none';
  document.getElementById('analyticsContent').style.display = 'block';
  const stats = [
    ['Total Runs', a.total, 'var(--accent)'],
    ['Critical', a.critical, 'var(--red)'],
    ['Routine', a.routine, 'var(--green)'],
    ['Errors', a.errors, 'var(--orange)'],
    ['Duplicates', a.duplicates, 'var(--muted)'],
    ['False Positives', a.false_positives, 'var(--purple)'],
    ['Human Review', a.human_review, 'var(--orange)'],
    ['Avg Confidence', a.avg_confidence + '%', 'var(--accent)'],
    ['FP Rate', a.fp_rate + '%', 'var(--purple)'],
  ];
  document.getElementById('statGrid').innerHTML = stats.map(([l,n,col]) =>
    `<div class="stat-card"><div class="stat-num" style="color:${{col}}">${{n}}</div><div class="stat-lbl">${{l}}</div></div>`).join('');

  const cb = a.conf_buckets || {{high:0,medium:0,low:0}};
  const cmax = Math.max(1, cb.high, cb.medium, cb.low);
  document.getElementById('confDist').innerHTML = [
    ['High (≥85%)', cb.high, 'var(--green)'],
    ['Medium (70–84%)', cb.medium, 'var(--orange)'],
    ['Low (<70%)', cb.low, 'var(--red)'],
  ].map(([l,n,col]) => `
    <div class="bar-row"><div class="bl">${{l}}</div>
      <div class="bar-track"><div class="bar-seg" style="width:${{(n/cmax*100)}}%;background:${{col}}"></div></div>
      <div style="width:28px;text-align:right">${{n}}</div></div>`).join('');

  const repos = Object.entries(a.by_repo || {{}});
  const rmax = Math.max(1, ...repos.map(([,o]) => o.count));
  document.getElementById('repoBars').innerHTML = repos.length ? repos.map(([repo,o]) => `
    <div class="bar-row"><div class="bl" title="${{escHtml(repo)}}">${{escHtml(repo)}}</div>
      <div class="bar-track">
        <div class="bar-seg crit" style="width:${{(o.critical/rmax*100)}}%"></div>
        <div class="bar-seg rout" style="width:${{(o.routine/rmax*100)}}%"></div>
      </div>
      <div style="width:28px;text-align:right">${{o.count}}</div></div>`).join('')
    : '<div style="color:var(--muted)">No completed runs yet.</div>';
}}

// ---------------------------------------------------------------------------
// Review queue
// ---------------------------------------------------------------------------
async function refreshReview() {{
  const r = await (await fetch('/api/review')).json();
  const items = r.items || [];
  if (!items.length) {{
    document.getElementById('reviewEmpty').style.display = 'block';
    document.getElementById('reviewContent').style.display = 'none';
    return;
  }}
  document.getElementById('reviewEmpty').style.display = 'none';
  document.getElementById('reviewContent').style.display = 'block';
  document.getElementById('reviewContent').innerHTML = items.slice().reverse().map(it => {{
    const resolved = it.status === 'RESOLVED';
    return `<div class="review-card ${{resolved ? 'resolved' : ''}}">
      <div style="display:flex;justify-content:space-between">
        <strong>${{escHtml(it.id)}} · ${{escHtml(it.alert_id)}}</strong>
        <span class="pill ${{resolved ? 'green' : 'orange'}}">${{escHtml(it.status)}}</span>
      </div>
      <div class="kv-row"><span class="k">Repository</span><span class="v">${{escHtml(it.repository)}}</span></div>
      <div class="kv-row"><span class="k">CVE</span><span class="v">${{escHtml(it.cve)}}</span></div>
      <div class="kv-row"><span class="k">AI Classification</span><span class="v">${{escHtml(it.classification)}} · ${{it.confidence}}%</span></div>
      <div class="kv-row"><span class="k">Reason</span><span class="v">${{escHtml(it.reason)}}</span></div>
      ${{resolved
        ? `<div style="margin-top:8px;color:var(--green)">✓ ${{escHtml(it.resolution)}} <span style="color:var(--muted)">(${{escHtml(it.resolved_at||'')}})</span></div>`
        : `<div class="review-actions">
             <button class="rq-btn rq-confirm" onclick="resolveReview('${{it.id}}','confirm')">Confirm Critical</button>
             <button class="rq-btn rq-override" onclick="resolveReview('${{it.id}}','override')">Override → Routine</button>
           </div>`}}
    </div>`;
  }}).join('');
}}

async function resolveReview(id, action) {{
  await fetch('/api/review/resolve', {{
    method:'POST', headers:{{'Content-Type':'application/json'}},
    body: JSON.stringify({{ id, action }}),
  }});
  refreshReview();
}}

// ---------------------------------------------------------------------------
// Ledger
// ---------------------------------------------------------------------------
async function refreshLedger() {{
  const resp = await fetch('/api/ledger');
  const data = await resp.json();
  const rows = data.entries || [];
  if (rows.length === 0) {{
    document.getElementById('ledgerEmpty').style.display = 'block';
    document.getElementById('ledgerContent').style.display = 'none';
    return;
  }}
  document.getElementById('ledgerEmpty').style.display = 'none';
  document.getElementById('ledgerContent').style.display = 'block';
  const tbody = document.getElementById('ledgerBody');
  tbody.innerHTML = '';
  rows.slice().reverse().forEach(r => {{
    const tr = document.createElement('tr');
    const statusClass = r.status === 'COMPLETED' ? 'status-ok' : 'status-error';
    const classColor = r.classification === 'CRITICAL_TRAFFIC' ? 'color:var(--red)' : 'color:var(--green)';
    tr.innerHTML = `
      <td>${{r.row}}</td>
      <td style="white-space:nowrap">${{escHtml(r.timestamp)}}</td>
      <td style="color:var(--accent)">${{escHtml(r.alert_id)}}</td>
      <td>${{escHtml(r.repository)}}</td>
      <td>${{escHtml(r.cve)}}</td>
      <td>${{escHtml(r.severity)}}</td>
      <td style="${{classColor}};font-weight:600">${{escHtml(r.classification)}}</td>
      <td>${{escHtml(r.priority)}}</td>
      <td>${{escHtml(r.confidence)}}</td>
      <td>${{r.needs_human_review}}</td>
      <td style="color:var(--accent)">${{escHtml(r.jira_key)}}</td>
      <td>${{escHtml(r.slack_channel)}}</td>
      <td class="${{statusClass}}">${{r.status}}</td>
    `;
    tbody.appendChild(tr);
  }});
}}

async function clearLedger() {{
  if (!confirm('Clear all ledger entries?')) return;
  await fetch('/api/ledger/clear', {{method:'POST'}});
  refreshLedger();
}}

// ---------------------------------------------------------------------------
// Copy util
// ---------------------------------------------------------------------------
function copyText(elemId, btn) {{
  const text = document.getElementById(elemId).textContent;
  navigator.clipboard.writeText(text).then(() => {{
    const toast = document.getElementById('toast');
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2000);
    if (btn) {{ const orig = btn.textContent; btn.textContent = '✓ Copied'; setTimeout(() => btn.textContent = orig, 1500); }}
  }});
}}

function escHtml(s) {{
  if (s === null || s === undefined) return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}

// ---------------------------------------------------------------------------
// Improvements
// ---------------------------------------------------------------------------
const IMPROVEMENTS = [
  {{ icon:'🔍', title:'CVE Enrichment (NVD/EPSS/KEV)', desc:'Automatically fetch CVE details from NVD API, EPSS exploit probability scores, and CISA KEV catalog to add objective threat data to every alert.', tags:['API Integration','Threat Intel'], where:'workflow step 3 + Enrichment tab' }},
  {{ icon:'📊', title:'Repository Criticality Registry', desc:'Maintain a lookup table of repository → criticality tier (payment, auth, internal, test). Feed it into AI context to eliminate ambiguity and reduce human review rate.', tags:['Data Model','Accuracy'], where:'CRITICALITY_REGISTRY drives classification' }},
  {{ icon:'🔄', title:'Alert Deduplication', desc:'Hash alert signatures across a rolling 24-hour window to suppress duplicate alerts from the same CVE/repo, preventing oncall fatigue from repeated noise.', tags:['Operations','Noise Reduction'], where:'workflow step 4 - re-run any preset' }},
  {{ icon:'⏰', title:'SLA Escalation Engine', desc:'Track time-to-acknowledgement per ticket. Auto-escalate CRITICAL tickets to engineering manager if unacknowledged after 30 minutes. Routine tickets escalate after 72 hours.', tags:['Automation','SLA'], where:'workflow step 10 + Enrichment tab' }},
  {{ icon:'🤖', title:'Auto GitHub PR Creation', desc:'For ROUTINE_MAINTENANCE alerts with a known patch version, automatically open a dependency upgrade PR in GitHub using Dependabot suggestions or direct package manifest edits.', tags:['Automation','Developer Experience'], where:'workflow step 11 - run Routine preset' }},
  {{ icon:'📈', title:'Security Analytics Ledger', desc:'Export the audit ledger to a time-series store. Build dashboards for MTTR, false positive rate, AI confidence distribution, and alert volume trends by team/repository.', tags:['Analytics','Reporting'], where:'Analytics tab' }},
  {{ icon:'🧠', title:'Multi-Model Validation', desc:'Route low-confidence decisions (< 75%) to a second LLM call with a different model or stricter prompt. Require agreement before routing to CRITICAL_TRAFFIC.', tags:['AI Reliability','Quality'], where:'workflow step 6 - run Ambiguous preset' }},
  {{ icon:'👤', title:'Manual Review Queue', desc:'Build a lightweight web UI for the security team to review needs_human_review=true cases, confirm or override classifications, and feed corrections back into future prompts.', tags:['Human-in-the-Loop','Quality'], where:'Review Queue tab - run Ambiguous preset' }},
];

function renderImprovements() {{
  const grid = document.getElementById('improvementsGrid');
  grid.innerHTML = IMPROVEMENTS.map(imp => `
    <div class="imp-card" style="border-color:var(--green)">
      <div class="imp-icon">${{imp.icon}}</div>
      <div class="imp-title">${{escHtml(imp.title)}} <span class="pill green" style="font-size:9px;vertical-align:middle">✓ LIVE</span></div>
      <div class="imp-desc">${{escHtml(imp.desc)}}</div>
      <div style="font-size:11px;color:var(--green);margin-top:8px">Implemented in this POC - ${{escHtml(imp.where)}}</div>
      <div>${{imp.tags.map(t => `<span class="imp-tag">${{escHtml(t)}}</span>`).join('')}}</div>
    </div>
  `).join('');
}}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------
renderImprovements();
refreshLedger();
refreshAnalytics();
refreshReview();
</script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # Suppress default access logs

    def send_json(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, html: str):
        body = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self.send_html(build_html())
        elif parsed.path == "/api/ledger":
            with LEDGER_LOCK:
                self.send_json({"entries": list(LEDGER)})
        elif parsed.path == "/api/analytics":
            self.send_json(compute_analytics())
        elif parsed.path == "/api/review":
            with REVIEW_LOCK:
                self.send_json({"items": list(REVIEW_QUEUE)})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length)

        if parsed.path == "/api/triage":
            try:
                body = json.loads(raw_body)
                payload_str = body.get("payload", "")
            except Exception:
                self.send_json({"error": "Bad request"}, 400)
                return
            result = run_triage(payload_str)
            self.send_json(result)

        elif parsed.path == "/api/ledger/clear":
            with LEDGER_LOCK:
                LEDGER.clear()
            with REVIEW_LOCK:
                REVIEW_QUEUE.clear()
            self.send_json({"ok": True})

        elif parsed.path == "/api/review/resolve":
            try:
                body = json.loads(raw_body)
                item = resolve_review_item(body.get("id", ""), body.get("action", "confirm"))
                self.send_json({"ok": item is not None, "item": item})
            except Exception:
                self.send_json({"ok": False}, 400)

        else:
            self.send_response(404)
            self.end_headers()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import webbrowser
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    HOST, PORT = "localhost", 8080
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    url = f"http://{HOST}:{PORT}"
    print("\n[*] Autonomous Security Triage Agent")
    print("    Local POC - Python stdlib only, no external dependencies\n")
    print(f"    Running at: {url}")
    print("    Press Ctrl+C to stop\n")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n   Stopped.")
        server.server_close()
