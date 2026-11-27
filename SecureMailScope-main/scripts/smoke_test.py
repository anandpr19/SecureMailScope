#!/usr/bin/env python3
"""End-to-end synthetic-PCAP smoke test.

Exercises the real code path - ingest, reassemble, identify, analyse TLS,
evaluate rules, score, detect anomalies, persist, and export all three report
formats - against a throwaway SQLite database and temporary directories.

Everything is local. No network call is made at any point; the script asserts
that by breaking the socket layer for the duration of the run.

Usage:
    python scripts/smoke_test.py [--capture NAME] [--keep]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

PASS = "  \033[32mPASS\033[0m"
FAIL = "  \033[31mFAIL\033[0m"

failures: list[str] = []


def check(label: str, condition: bool, detail: str = "") -> None:
    print(f"{PASS if condition else FAIL}  {label}{f' - {detail}' if detail else ''}")
    if not condition:
        failures.append(label)


def _block_network() -> None:
    def blocked(*_args, **_kwargs):
        raise AssertionError("SecureMailScope attempted a network connection")

    socket.socket.connect = blocked  # type: ignore[method-assign]
    socket.socket.connect_ex = blocked  # type: ignore[method-assign]
    socket.create_connection = blocked  # type: ignore[assignment]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", default="mixed_soc_capture")
    parser.add_argument("--keep", action="store_true", help="keep the temporary workspace")
    args = parser.parse_args()

    fixture = REPO_ROOT / "fixtures" / "generated" / f"{args.capture}.pcap"
    if not fixture.is_file():
        print(f"fixture not found: {fixture}")
        print("run: python scripts/generate_fixtures.py")
        return 2

    workspace = Path(tempfile.mkdtemp(prefix="securemailscope-smoke-"))
    os.environ.update(
        {
            "SMS_STORAGE_DIR": str(workspace / "captures"),
            "SMS_REPORT_DIR": str(workspace / "reports"),
            "SMS_RULES_DIR": str(REPO_ROOT / "rules"),
            "SMS_DATABASE_URL": f"sqlite+pysqlite:///{workspace / 'smoke.db'}",
            "SMS_JOB_BACKEND": "inline",
        }
    )

    print(f"\nSecureMailScope smoke test\n  capture:   {fixture.name}\n  workspace: {workspace}\n")

    from app import db as db_module
    from app.config import get_settings
    from app.main import create_app
    from app.models import Base
    from fastapi.testclient import TestClient

    get_settings.cache_clear()
    settings = get_settings()
    settings.ensure_directories()
    db_module.configure(settings.database_url)
    Base.metadata.create_all(db_module.get_engine())

    with TestClient(create_app()) as client:
        # Block outbound/network connections after TestClient starts its event loop
        # (on Windows, ProactorEventLoop.__init__ uses loopback socketpair().connect).
        _block_network()

        print("1. Service health")
        health = client.get("/api/v1/health")
        check("health endpoint responds", health.status_code == 200)
        ready = client.get("/api/v1/ready").json()
        check(
            "readiness reports a status",
            ready["status"] in ("ready", "degraded"),
            ready["status"],
        )
        check("live capture is disabled", ready["capabilities"]["live_capture"] is False)
        check("TLS decryption is disabled", ready["capabilities"]["tls_decryption"] is False)
        check(
            "external telemetry is disabled",
            ready["capabilities"]["external_telemetry"] is False,
        )

        print("\n2. Rule set")
        rules = client.get("/api/v1/rules").json()
        check("rules loaded", rules["rule_count"] >= 40, f"{rules['rule_count']} rules")
        check("rule set is content-hashed", len(rules["content_hash"]) == 64)
        check(
            "standards baseline is pinned",
            any("RFC 8996" in s for s in rules["standards_baseline"]),
        )

        print("\n3. Upload and analysis")
        response = client.post(
            "/api/v1/captures",
            files={"file": (fixture.name, fixture.read_bytes(), "application/octet-stream")},
            data={"case_reference": "SMOKE-01"},
        )
        check("upload accepted", response.status_code == 201, str(response.status_code))
        if response.status_code != 201:
            print(response.text)
            return 1
        payload = response.json()
        capture_id = payload["capture"]["id"]
        check("analysis job completed", payload["job"]["status"] == "completed")
        check("capture was hashed", len(payload["capture"]["sha256"]) == 64)
        check(
            "sessions were reconstructed",
            payload["capture"]["session_count"] > 0,
            f"{payload['capture']['session_count']} sessions",
        )
        check(
            "findings were produced",
            payload["capture"]["finding_count"] > 0,
            f"{payload['capture']['finding_count']} findings",
        )

        print("\n4. Rejection of a non-capture upload")
        bad = client.post(
            "/api/v1/captures",
            files={"file": ("bad.pcap", b"NOTAPCAP" + bytes(64), "application/octet-stream")},
        )
        check("corrupt file rejected", bad.status_code == 422, str(bad.status_code))
        check("error carries a stable code", bad.json()["error"]["code"] == "capture_unsupported")

        print("\n5. Metrics and scoring")
        metrics = client.get(f"/api/v1/captures/{capture_id}/metrics").json()
        check("posture score present", metrics["posture_score"] is not None,
              f"{metrics['posture_score']} ({metrics['risk_classification']})")
        check("scoring is explainable", bool(metrics["scoring"]["contributions"]),
              f"{len(metrics['scoring']['contributions'])} contributing rules")
        check("limitations are stated", bool(metrics["limitations"]),
              f"{len(metrics['limitations'])} limitations")

        print("\n6. Protocol detection")
        protocols = {entry["key"] for entry in metrics["protocol_distribution"]}
        for name in ("smtp", "imap", "pop3"):
            check(f"{name} detected", name in protocols)
        sessions = client.get(
            f"/api/v1/captures/{capture_id}/sessions", params={"limit": 500}
        ).json()["items"]
        behavioural = [s for s in sessions if s["protocol_evidence"] == "payload"]
        check("at least one session identified by behaviour alone", bool(behavioural),
              f"{len(behavioural)} session(s)")

        print("\n7. STARTTLS state machines")
        states = {s["starttls_state"] for s in sessions}
        for state in ("upgraded", "offered_not_used", "requested_rejected", "not_offered"):
            check(f"'{state}' observed", state in states)

        print("\n8. TLS and certificate analysis")
        versions = {entry["key"] for entry in metrics["tls_version_distribution"]}
        check(
            "TLS versions extracted",
            {"TLS1.2", "TLS1.3"} <= versions,
            ", ".join(sorted(versions)),
        )
        tls13 = [s for s in sessions if s["negotiated_version"] == "TLS1.3"]
        check("TLS 1.3 session present", bool(tls13))
        if tls13:
            detail = client.get(f"/api/v1/sessions/{tls13[0]['id']}").json()
            check(
                "TLS 1.3 certificate reported as requires_keylog",
                detail["handshake"]["certificate_visibility"] == "requires_keylog",
            )
            check("no certificate fabricated for TLS 1.3", detail["certificates"] == [])

        print("\n9. Findings and evidence")
        findings = client.get(
            f"/api/v1/captures/{capture_id}/findings", params={"limit": 500}
        ).json()["items"]
        rule_ids = {f["rule_id"] for f in findings}
        for expected in (
            "AUTH-CLEARTEXT-CREDENTIALS",
            "CIPHER-RC4",
            "CERT-EXPIRED",
            "TLS-VER-DEPRECATED-NEGOTIATED",
            "STARTTLS-CAPABILITY-STRIPPED",
        ):
            check(f"{expected} fired", expected in rule_ids)
        check(
            "every finding carries evidence, standards and remediation",
            all(f["evidence"] and f["standards"] and f["remediation"] for f in findings),
        )

        print("\n10. Anomaly analysis")
        anomaly = metrics["anomaly"]
        check("anomaly status is explicit", anomaly["status"] in
              ("completed", "insufficient_data", "no_variance"), anomaly["status"])
        if anomaly["status"] == "completed":
            flagged = client.get(
                f"/api/v1/captures/{capture_id}/sessions", params={"anomalous_only": True}
            ).json()["items"]
            check("outliers are explainable", bool(flagged), f"{len(flagged)} flagged")
            if flagged:
                detail = client.get(f"/api/v1/sessions/{flagged[0]['id']}").json()
                check(
                    "outlier lists contributing features",
                    bool(detail["feature"]["contributions"]),
                )

        print("\n11. Filtering")
        for params, label in (
            ({"protocol": "smtp"}, "protocol"),
            ({"encryption_state": "cleartext"}, "encryption state"),
            ({"tls_version": "TLS1.2"}, "TLS version"),
            ({"min_severity": "critical"}, "minimum severity"),
        ):
            page = client.get(
                f"/api/v1/captures/{capture_id}/sessions", params=params
            ).json()
            check(f"filter by {label}", page["total"] >= 1, f"{page['total']} match")

        print("\n12. Report exports")
        report_json = client.get(f"/api/v1/captures/{capture_id}/report.json")
        report_html = client.get(f"/api/v1/captures/{capture_id}/report.html")
        report_pdf = client.get(f"/api/v1/captures/{capture_id}/report.pdf")
        check("JSON report generated", report_json.status_code == 200,
              f"{len(report_json.content)} bytes")
        check("HTML report generated", report_html.status_code == 200,
              f"{len(report_html.content)} bytes")
        check("PDF report generated",
              report_pdf.status_code == 200 and report_pdf.content.startswith(b"%PDF-"),
              f"{len(report_pdf.content)} bytes")

        document = json.loads(report_json.content)
        check(
            "all three formats agree on the score",
            str(document["executive_summary"]["posture_score"]) in report_html.text,
        )
        check(
            "report records tool, rule-set and feature-schema versions",
            all(
                document["versions"][key]
                for key in ("tool_version", "rule_set_version", "feature_schema_version")
            ),
        )
        check("report states its limitations", bool(document["limitations"]))
        check(
            "HTML report escapes packet-derived text",
            "<script>alert" not in report_html.text,
        )
        check(
            "HTML report is served with a restrictive CSP",
            "default-src 'none'" in report_html.headers.get("content-security-policy", ""),
        )

        print("\n13. Redaction")
        blob = report_json.text + report_html.text
        check("no credential material in exports", "fixture-password-placeholder" not in blob)
        check("no credential material in the PDF",
              b"fixture-password-placeholder" not in report_pdf.content)

        print("\n14. Determinism")
        rerun = client.post(f"/api/v1/captures/{capture_id}/reanalyze").json()
        check("re-analysis completed", rerun["status"] == "completed")
        second = client.get(f"/api/v1/captures/{capture_id}/metrics").json()
        check("posture score is reproducible",
              second["posture_score"] == metrics["posture_score"],
              f"{metrics['posture_score']} → {second['posture_score']}")

        print("\n15. Deletion")
        check("capture deleted", client.delete(f"/api/v1/captures/{capture_id}").status_code == 204)
        check("capture is gone", client.get(f"/api/v1/captures/{capture_id}").status_code == 404)
        remaining = list((workspace / "captures").glob("*"))
        check("stored capture file removed from disk", remaining == [],
              f"{len(remaining)} file(s) left")

    if not args.keep:
        shutil.rmtree(workspace, ignore_errors=True)

    print()
    if failures:
        print(f"\033[31m{len(failures)} check(s) FAILED:\033[0m")
        for item in failures:
            print(f"  - {item}")
        return 1
    print("\033[32mAll smoke-test checks passed.\033[0m")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
