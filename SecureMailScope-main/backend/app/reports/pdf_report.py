"""PDF report rendering with ReportLab.

The PDF carries the same sections and the same data as the JSON and HTML
exports. Packet-derived text is XML-escaped before it reaches a ``Paragraph``,
so markup in a hostile capture cannot alter the document structure.
"""

from __future__ import annotations

import io
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

SEVERITY_COLORS = {
    "critical": colors.HexColor("#8b1a1a"),
    "high": colors.HexColor("#b34700"),
    "medium": colors.HexColor("#8a6d00"),
    "low": colors.HexColor("#1d4e89"),
    "info": colors.HexColor("#4a5160"),
}
LINE = colors.HexColor("#dfe3ea")
PANEL = colors.HexColor("#f6f8fb")
MUTED = colors.HexColor("#5b6270")

_styles = getSampleStyleSheet()
BODY = ParagraphStyle("Body", parent=_styles["BodyText"], fontSize=8.5, leading=11.5,
                      alignment=TA_LEFT, spaceAfter=3)
SMALL = ParagraphStyle("Small", parent=BODY, fontSize=7.5, leading=10, textColor=MUTED)
MONO = ParagraphStyle("Mono", parent=BODY, fontName="Courier", fontSize=7, leading=9)
H1 = ParagraphStyle("H1", parent=_styles["Heading1"], fontSize=17, leading=21, spaceAfter=4)
H2 = ParagraphStyle("H2", parent=_styles["Heading2"], fontSize=12, leading=15,
                    spaceBefore=13, spaceAfter=5)
H3 = ParagraphStyle("H3", parent=_styles["Heading3"], fontSize=9.5, leading=12,
                    spaceBefore=7, spaceAfter=3)


def _severity_color(severity: str) -> str:
    return SEVERITY_COLORS.get(severity, MUTED).hexval()


def _text(value: Any, limit: int = 4000) -> str:
    """Escape any value for safe inclusion in a ReportLab paragraph."""
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(item) for item in value) if value else "-"
    string = str(value)
    if len(string) > limit:
        string = string[: limit - 3] + "..."
    return escape(string)


def _kv_table(rows: list[tuple[str, Any]], widths=(48 * mm, 118 * mm)) -> Table:
    data = [[Paragraph(f"<b>{_text(k)}</b>", BODY), Paragraph(_text(v), BODY)] for k, v in rows]
    table = Table(data, colWidths=list(widths), hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, LINE),
                ("BACKGROUND", (0, 0), (0, -1), PANEL),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
            ]
        )
    )
    return table


def _grid_table(header: list[str], rows: list[list[Any]], widths: list[float]) -> Table:
    data = [[Paragraph(f"<b>{_text(h)}</b>", SMALL) for h in header]]
    data += [[Paragraph(_text(cell, 300), SMALL) for cell in row] for row in rows]
    table = Table(data, colWidths=widths, hAlign="LEFT", repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, LINE),
                ("BACKGROUND", (0, 0), (-1, 0), PANEL),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return table


def _footer(canvas, doc):  # pragma: no cover - drawing callback
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(15 * mm, 10 * mm, "SecureMailScope - passive email cryptography forensics")
    canvas.drawRightString(195 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def render_pdf(report: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=18 * mm,
        title="SecureMailScope forensic report",
        author="SecureMailScope",
        subject=f"Capture {report['capture']['original_filename']}",
    )
    story: list[Any] = []
    capture = report["capture"]
    summary = report["executive_summary"]
    scoring = report.get("scoring") or {}

    story.append(Paragraph("SecureMailScope forensic report", H1))
    story.append(
        Paragraph(
            f"Capture <b>{_text(capture['original_filename'])}</b> · generated "
            f"{_text(report['generated_at'])}"
            + (
                f" · case {_text(report['case']['case_reference'])}"
                if report["case"].get("case_reference")
                else ""
            ),
            SMALL,
        )
    )
    story.append(Spacer(1, 6))

    story.append(Paragraph("1. Case and capture metadata", H2))
    story.append(
        _kv_table(
            [
                ("Capture id", capture["id"]),
                ("Original filename", capture["original_filename"]),
                ("SHA-256", capture["sha256"]),
                ("Size (bytes)", f"{capture['size_bytes']:,}"),
                ("Format / link type", f"{capture['file_format']} / {capture['link_type']}"),
                ("Packets", f"{capture['packet_count']}"
                            + (" (file truncated)" if capture["truncated"] else "")),
                ("Capture window",
                 f"{capture['capture_started_at']} → {capture['capture_ended_at']}"),
                ("Uploaded", capture["uploaded_at"]),
                ("Retention expires", capture["retention_expires_at"]),
                ("Case notes", report["case"].get("notes")),
            ]
        )
    )

    story.append(Paragraph("2. Executive summary", H2))
    story.append(Paragraph(_text(summary["headline"]), BODY))
    story.append(Spacer(1, 4))
    story.append(
        _grid_table(
            ["Posture", "Risk", "Sessions", "Cleartext", "Cred. exposure",
             "Findings", "Confirmed hi/crit", "Rules fired"],
            [[
                f"{summary['posture_score']}/100",
                summary["risk_classification"],
                summary["sessions_analyzed"],
                summary["sessions_cleartext"],
                summary["sessions_with_credential_exposure"],
                summary["findings_total"],
                summary["findings_critical_or_high"],
                summary["distinct_rules_triggered"],
            ]],
            [23 * mm, 21 * mm, 19 * mm, 21 * mm, 24 * mm, 19 * mm, 24 * mm, 19 * mm],
        )
    )

    story.append(Paragraph("3. Posture score and how it was calculated", H2))
    story.append(
        Paragraph(
            f"Model {_text(scoring.get('model_version'))} · base "
            f"{_text(scoring.get('base_score'))} · total deduction "
            f"{_text(scoring.get('total_penalty'))}"
            + (" (capped)" if scoring.get("penalty_capped") else "")
            + ". The score comes entirely from the deterministic rule engine; the "
              "anomaly detector never contributes to it.",
            SMALL,
        )
    )
    contributions = scoring.get("contributions") or []
    if contributions:
        story.append(
            _grid_table(
                ["Rule", "Sev", "Conf", "Status", "Sess", "Base", "Multipliers", "Deduct"],
                [
                    [
                        c["rule_id"],
                        c["severity"],
                        c["confidence"],
                        c["status"],
                        c["sessions_affected"],
                        c["base_weight"],
                        f"×{c['confidence_multiplier']} ×{c['status_multiplier']} "
                        f"×{c['repetition_multiplier']}",
                        c["penalty"],
                    ]
                    for c in contributions
                ],
                [52 * mm, 14 * mm, 13 * mm, 20 * mm, 11 * mm, 12 * mm, 30 * mm, 15 * mm],
            )
        )
    else:
        story.append(Paragraph("No rules fired against this capture.", BODY))

    story.append(Paragraph("4. Protocol and TLS inventory", H2))
    inventory = report["inventory"]
    story.append(
        _kv_table(
            [
                (label, ", ".join(f"{e['key']} × {e['count']}" for e in inventory[key]) or "-")
                for label, key in [
                    ("Protocol", "protocols"),
                    ("Encryption state", "encryption_states"),
                    ("STARTTLS state", "starttls_states"),
                    ("TLS version", "tls_versions"),
                    ("Cipher suite", "cipher_suites"),
                    ("Certificate visibility", "certificate_visibility"),
                    ("Chain status", "certificate_chain_status"),
                    ("Server endpoints", "server_endpoints"),
                ]
            ]
        )
    )

    story.append(Paragraph("5. Certificate inventory", H2))
    if report["certificates"]:
        story.append(
            _grid_table(
                ["Str", "Pos", "Subject CN", "Key", "Sig", "Not after", "Chain", "Host"],
                [
                    [
                        c["stream_index"],
                        c["chain_position"],
                        c["subject_common_name"],
                        f"{c['public_key_algorithm']} {c['public_key_size'] or ''}".strip(),
                        c["signature_hash"],
                        (c["not_after"] or "")[:10]
                        + (" EXPIRED" if c["is_expired"] else ""),
                        c["chain_status"],
                        c["hostname_match"],
                    ]
                    for c in report["certificates"]
                ],
                [11 * mm, 10 * mm, 38 * mm, 22 * mm, 14 * mm, 30 * mm, 26 * mm, 16 * mm],
            )
        )
    else:
        story.append(
            Paragraph(
                "No certificate was passively observable in this capture. TLS 1.3 encrypts "
                "the server Certificate message - see section 11.",
                BODY,
            )
        )

    story.append(PageBreak())
    story.append(Paragraph("6. Prioritised findings", H2))
    if not report["findings"]:
        story.append(Paragraph("No findings were produced for this capture.", BODY))
    for finding in report["findings"]:
        block = [
            Paragraph(
                f'<font color="{_severity_color(finding["severity"])}">'
                f'<b>[{_text(finding["severity"]).upper()}]</b></font> '
                f'<b>{_text(finding["title"])}</b> ({_text(finding["rule_id"])})',
                H3,
            ),
            Paragraph(
                f"confidence {_text(finding['confidence'])} · status "
                f"{_text(finding['status'])} · category {_text(finding['category'])} · rule "
                f"v{_text(finding['rule_version'])}"
                + (
                    f" · packets {finding['packet_range'][0]}-{finding['packet_range'][1]}"
                    if finding.get("packet_range") and finding["packet_range"][0]
                    else ""
                ),
                SMALL,
            ),
            Paragraph(_text(finding["description"]), BODY),
        ]
        evidence = {
            k: v for k, v in (finding.get("evidence") or {}).items()
            if k != "_matched_conditions"
        }
        if evidence:
            block.append(Paragraph("<b>Evidence</b>", SMALL))
            for key, value in list(evidence.items())[:14]:
                block.append(Paragraph(f"{_text(key)} = {_text(value, 400)}", MONO))
        for condition in (finding.get("evidence") or {}).get("_matched_conditions", [])[:6]:
            block.append(Paragraph(f"matched: {_text(condition, 400)}", MONO))
        if finding.get("standards"):
            block.append(Paragraph(f"<b>Standards:</b> {_text(finding['standards'])}", SMALL))
        block.append(Paragraph(f"<b>Remediation.</b> {_text(finding['remediation'])}", BODY))
        block.append(Spacer(1, 4))
        story.append(KeepTogether(block))

    story.append(PageBreak())
    story.append(Paragraph("7. Session-level evidence", H2))
    story.append(
        _grid_table(
            ["#", "Client → Server", "Proto", "Encryption", "STARTTLS", "TLS",
             "Cipher", "Pkts", "Find", "Anom"],
            [
                [
                    s["stream_index"],
                    f"{s['client']} → {s['server']}",
                    f"{s['protocol']} ({s['protocol_evidence']})",
                    s["encryption_state"],
                    s["starttls_state"],
                    (s["handshake"] or {}).get("negotiated_version"),
                    (s["handshake"] or {}).get("negotiated_cipher_suite"),
                    s["packets"],
                    len(s["findings"]),
                    (s.get("anomaly") or {}).get("label"),
                ]
                for s in report["sessions"]
            ],
            [7 * mm, 40 * mm, 21 * mm, 24 * mm, 20 * mm, 13 * mm, 33 * mm,
             10 * mm, 9 * mm, 13 * mm],
        )
    )

    transitions = [s for s in report["sessions"] if s["timeline"] or s["notes"]]
    if transitions:
        story.append(Paragraph("Encryption transitions", H3))
        for session in transitions:
            story.append(
                Paragraph(
                    f"<b>Stream {session['stream_index']}</b> - "
                    f"{_text(session['client'])} → {_text(session['server'])}",
                    SMALL,
                )
            )
            for entry in session["timeline"]:
                story.append(
                    Paragraph(
                        f"· {_text(entry['event'])} ({_text(entry['direction'])}, packet "
                        f"{_text(entry['packet_index'])}, {_text(entry['encryption'])}): "
                        f"{_text(entry['detail'], 300)}",
                        MONO,
                    )
                )
            for note in session["notes"]:
                story.append(Paragraph(f"· note: {_text(note, 400)}", SMALL))
            story.append(Spacer(1, 3))

    story.append(Paragraph("8. Anomaly analysis", H2))
    anomaly = report["anomaly_analysis"]
    story.append(Paragraph(f"<b>Status: {_text(anomaly['status'])}</b>", BODY))
    story.append(Paragraph(_text(anomaly.get("detail")), BODY))
    story.append(Paragraph(_text(anomaly.get("note")), SMALL))
    if anomaly.get("status") == "completed":
        story.append(
            Paragraph(
                f"Model {_text(anomaly.get('model'))} · seed {_text(anomaly.get('random_seed'))} "
                f"· contamination {_text(anomaly.get('contamination'))} · feature schema "
                f"{_text(anomaly.get('feature_schema_version'))} · "
                f"{_text(anomaly.get('sessions_analyzed'))} sessions × "
                f"{_text(anomaly.get('features_used'))} varying features",
                SMALL,
            )
        )
    for session in report["sessions"]:
        detail = session.get("anomaly") or {}
        if detail.get("label") != "anomalous":
            continue
        story.append(
            Paragraph(
                f"<b>Stream {session['stream_index']}</b> ({_text(session['server'])}) - "
                f"score {_text(detail.get('score'))}",
                SMALL,
            )
        )
        for contribution in detail.get("contributions") or []:
            story.append(Paragraph(f"· {_text(contribution['explanation'])}", MONO))

    story.append(Paragraph("9. Recommendations", H2))
    if not report["recommendations"]:
        story.append(Paragraph("No remediation actions are required from this capture.", BODY))
    for recommendation in report["recommendations"]:
        story.append(
            KeepTogether(
                [
                    Paragraph(
                        f'<font color="{_severity_color(recommendation["severity"])}">'
                        f'<b>[{_text(recommendation["severity"]).upper()}]</b></font> '
                        f'<b>{_text(recommendation["title"])}</b> '
                        f'({_text(recommendation["rule_id"])}, '
                        f'{recommendation["affected_sessions"]} session(s))',
                        BODY,
                    ),
                    Paragraph(_text(recommendation["remediation"]), SMALL),
                    Spacer(1, 3),
                ]
            )
        )

    story.append(Paragraph("10. Versions", H2))
    story.append(_kv_table([(k.replace("_", " "), v) for k, v in report["versions"].items()]))

    story.append(Paragraph("11. Analysis limitations", H2))
    for item in report["limitations"] + (anomaly.get("limitations") or []):
        story.append(Paragraph(f"· {_text(item)}", BODY))

    document.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()
