"""PDF reports: one incident (timeline, files, graphs, actions taken) and a
security summary for the last days (trends, severities, signals, ML accuracy,
protection and backup status)."""

from __future__ import annotations

import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from services.api.app.pdf import BRAND, INK, MARGIN, MUTED, PDF, SERIES, SEVERITY, A4

STATE_LABEL = {"quarantined": "Quarantined", "would_quarantine": "Would quarantine (simulation)", "held": "Held for review",
               "monitoring": "Monitoring", "released": "Released (safe)", "logged": "Logged", "deleted": "Removed"}
STATE_COLOR = {"quarantined": SEVERITY["critical"], "held": SEVERITY["high"], "monitoring": SEVERITY["medium"],
               "released": SEVERITY["low"], "deleted": MUTED, "logged": MUTED, "would_quarantine": SERIES[1]}
STEP_LABEL = {"stop_process": "Stop the program writing the files", "quarantine_files": "Move the affected files to quarantine",
              "restore_clean_copies": "Restore clean copies from the backup", "network_block": "Block the attacker's network address"}
STEP_STATUS = {"succeeded": "Done", "recorded": "Recorded", "not_needed": "Not needed", "simulated": "Simulated",
               "refused": "Refused for safety", "failed": "Failed", "partial": "Partly done", "skipped": "Skipped"}


def _severity(risk: int) -> str:
    return "critical" if risk >= 75 else "high" if risk >= 50 else "medium" if risk >= 25 else "low"


def _local(ts: Any) -> str:
    if ts is None or ts == "":
        return "-"
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(float(ts)).strftime("%d %b %Y %H:%M:%S")
    try:
        value = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone().strftime("%d %b %Y %H:%M:%S")
    except ValueError:
        return str(ts)


def _epoch(ts: Any) -> float:
    if isinstance(ts, (int, float)):
        return float(ts)
    try:
        value = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return 0.0


def _banner(pdf: PDF, title: str, subtitle: str, severity: str | None = None) -> None:
    pdf.rect(0, 0, A4[0], 92, fill=(0.06, 0.09, 0.16))
    pdf.rect(0, 92, A4[0], 3, fill=BRAND)
    pdf.text(MARGIN, 24, "RANSOMWARE DEFENSE PLATFORM", 8, bold=True, color=(0.55, 0.75, 0.95))
    pdf.text(MARGIN, 38, title, 19, bold=True, color=(1, 1, 1))
    pdf.text(MARGIN, 64, subtitle, 9, color=(0.78, 0.82, 0.9))
    if severity:
        label = severity.upper()
        pdf.rect(A4[0] - MARGIN - 86, 30, 86, 22, fill=SEVERITY.get(severity, MUTED))
        pdf.text(A4[0] - MARGIN - 80, 36, label, 10, bold=True, color=(1, 1, 1))
    pdf.y = 112


def _stat_tiles(pdf: PDF, tiles: list[tuple[str, str, Any]]) -> None:
    pdf.ensure(60)
    w = (pdf.width - 8 * (len(tiles) - 1)) / len(tiles)
    for k, (label, value, color) in enumerate(tiles):
        x = MARGIN + k * (w + 8)
        pdf.rect(x, pdf.y, w, 48, fill=(0.96, 0.97, 0.985), stroke=(0.88, 0.9, 0.93))
        pdf.rect(x, pdf.y, 3, 48, fill=color or BRAND)
        pdf.text(x + 10, pdf.y + 8, label.upper(), 6.8, bold=True, color=MUTED)
        pdf.text(x + 10, pdf.y + 22, str(value), 16, bold=True, color=INK)
    pdf.y += 60


def _timeline(pdf: PDF, events: list[tuple[float, str, str, Any]]) -> None:
    events = sorted(events, key=lambda e: e[0])
    for at, title, detail, color in events:
        rows = [detail[i:i + 1] for i in range(0)]  # noqa: F841  (layout below)
        from services.api.app.pdf import wrap

        lines = wrap(detail, 8.5, pdf.width - 130) if detail else []
        h = 14 + len(lines) * 11
        pdf.ensure(h + 4)
        pdf.text(MARGIN, pdf.y, datetime.fromtimestamp(at).strftime("%d %b %H:%M:%S") if at else "-", 8, color=MUTED)
        pdf.circle(MARGIN + 92, pdf.y + 4.5, 3.5, color or BRAND)
        pdf.line(MARGIN + 92, pdf.y + 9, MARGIN + 92, pdf.y + h, (0.85, 0.87, 0.91), 0.8)
        pdf.text(MARGIN + 104, pdf.y, title, 9, bold=True)
        for n, line in enumerate(lines):
            pdf.text(MARGIN + 104, pdf.y + 12 + n * 11, line, 8.5, color=MUTED)
        pdf.y += h + 3


# --------------------------------------------------------------------------- incident report

def incident_report(session, case_id: UUID, *, generated_by: str = "") -> tuple[str, bytes]:
    from sqlalchemy import select
    from sqlalchemy.orm import selectinload

    from engine.response.center import case_to_dict
    from services.api.app.db.models import RiskEvent, ThreatResponseCase
    from services.api.app.protection import PROTECTION

    case = session.scalar(select(ThreatResponseCase).options(selectinload(ThreatResponseCase.actions)).where(ThreatResponseCase.id == case_id))
    if case is None:
        raise LookupError("incident not found")
    item = case_to_dict(case)
    risk_row = session.get(RiskEvent, case.risk_event_id)
    payload = dict((risk_row.payload if risk_row is not None else None) or {})
    threats = PROTECTION.for_risk_event(str(case.risk_event_id))
    containment = item.get("containment") or {}
    severity = str(item.get("severity") or _severity(int(item["risk_score"])))
    detected = item.get("detected_at") or (risk_row.created_at.isoformat() if risk_row is not None else None)

    pdf = PDF(title=f"Incident report {str(case.id)[:8]}", footer=f"Ransomware Defense Platform - incident {case.id} - confidential")
    _banner(pdf, "Incident Report", f"Incident {case.id}  -  generated {datetime.now().strftime('%d %b %Y %H:%M')}"
            + (f" by {generated_by}" if generated_by else ""), severity)

    quarantined = sum(1 for t in threats if t["state"] in {"quarantined", "deleted"})
    recovered = sum(1 for t in threats if (t.get("recovery") or {}).get("status") in {"succeeded", "not_needed"})
    _stat_tiles(pdf, [("Risk index", f"{item['risk_score']}/100", SEVERITY.get(severity)),
                      ("Files involved", len(threats) or len((item.get("evidence") or {}).get("files") or []), BRAND),
                      ("Isolated", quarantined, SEVERITY["critical"]),
                      ("Recovered", recovered, SEVERITY["low"]),
                      ("Status", containment.get("status", item.get("incident_status") or "open").replace("_", " "), BRAND)])

    pdf.heading("1. Summary")
    files = ", ".join(t["name"] for t in threats[:6]) or "see evidence"
    status_text = {"contained": "The threat was contained: the writing program was stopped and the files were isolated.",
                   "partially_contained": "The threat was partly contained; see the steps below that need attention.",
                   "simulated": "Containment was simulated; nothing was moved or stopped."}.get(containment.get("status", ""),
                   "Containment has not been requested yet; the automatic protection decisions below apply.")
    pdf.para(f"On {_local(detected)} the platform detected {str(item.get('threat_classification') or 'suspicious activity').lower()} "
             f"on computer {item.get('host_id')} with a risk index of {item['risk_score']}/100 (confidence {float(item.get('confidence') or 0):.2f}). "
             f"Files involved: {files}. {status_text}")
    pdf.space(4)
    proc = next((t.get("process") for t in threats if t.get("process")), None)
    info = payload.get("model_info") or {}
    pdf.key_values([
        ("Incident ID", str(case.id)), ("Detected", _local(detected)),
        ("Computer", str(item.get("host_id"))), ("Classification", str(item.get("threat_classification"))),
        ("Writing program", f"{proc['name']} (PID {proc['pid']}), {proc.get('method', '')}" if proc else
         (f"{info.get('writer_name')} (PID {info.get('writer_pid')})" if info.get("writer_pid") else "not identified")),
        ("Protection mode", str(item.get("mode_label") or "-")),
        ("Entropy peak", f"{item.get('entropy_peak')} bits/byte" if item.get("entropy_peak") is not None else "-"),
        ("Suspected data theft", str(item.get("suspected_exfiltration") or "Unverified")),
    ])

    pdf.heading("2. Evidence: why it was flagged")
    signals = item.get("signals") or payload.get("contributing_signals") or []
    details = payload.get("signal_details") or []
    if details:
        pdf.hbar_chart("Contribution of each signal (points)", [str(d.get("signal")).replace("_", " ") for d in details][:10],
                       [float(d.get("weight") or 0) for d in details][:10], colors=[SERIES[k % len(SERIES)] for k in range(10)])
        pdf.bullets([f"{str(d.get('signal')).replace('_', ' ')}: {d.get('evidence')}" for d in details[:10]], size=8.5)
    elif signals:
        pdf.bullets([str(s).replace("_", " ") for s in signals])
    if payload.get("explanation"):
        pdf.para(str(payload["explanation"]), size=8.5, color=MUTED)

    if threats:
        pdf.heading("3. Files and the system's decisions")
        pdf.hbar_chart("Risk of each file (0-100)", [t["name"] for t in threats][:12], [float(t["risk"]) for t in threats][:12],
                       max_value=100, colors=[SEVERITY[_severity(int(t["risk"]))] for t in threats][:12])
        rows = []
        for t in threats:
            ml = t.get("ml") or {}
            rec = t.get("recovery") or {}
            rows.append([t["name"], f"{t['risk']}", f"{ml.get('probability', 0) * 100:.0f}%" if ml else "-",
                         STATE_LABEL.get(t["state"], t["state"]),
                         "restored" if rec.get("status") == "succeeded" else ("no backup" if rec.get("status") == "not_available" else "-"),
                         t["decision"]["reasons"][-1]])
        pdf.table(["File", "Risk", "ML", "Decision", "Recovery", "Reason"], rows, [3, 0.8, 0.8, 1.6, 1.2, 4.2],
                  row_colors=[STATE_COLOR.get(t["state"]) for t in threats])
        counts = Counter(t["state"] for t in threats)
        pdf.hbar_chart("Decisions", [STATE_LABEL.get(k, k) for k in counts], [float(v) for v in counts.values()],
                       colors=[STATE_COLOR.get(k, BRAND) for k in counts])

    pdf.heading("4. Actions taken")
    if containment:
        pdf.para(f"'Stop Suspicious Activity' requested by {containment.get('requested_by', 'operator')} at "
                 f"{_local(containment.get('requested_at'))}. Result: {containment.get('status', '').replace('_', ' ')}.", bold=True)
        pdf.table(["Step", "Result", "Details"],
                  [[STEP_LABEL.get(a["action"], a["action"].replace("_", " ")), STEP_STATUS.get(a["status"], a["status"]), a.get("detail", "")]
                   for a in containment.get("actions") or []], [2.4, 1.1, 5.5])
    else:
        pdf.para("No manual containment was requested. Automatic decisions are listed in section 3.", color=MUTED)
    actions = [a for a in item.get("actions") or [] if a.get("action_type") != "containment_request"]
    if actions:
        pdf.table(["Response step", "Status", "Result"],
                  [[str(a.get("action_type", "")).replace("_", " "), f"{a.get('status')} ({a.get('mode')})",
                    (a.get("result_summary") if isinstance(a.get("result_summary"), str) else a.get("reason")) or ""] for a in actions],
                  [2.2, 1.6, 5.2])

    pdf.heading("5. Timeline")
    events: list[tuple[float, str, str, Any]] = [(_epoch(detected), "Threat detected", f"Risk {item['risk_score']}/100: "
                                                   + ", ".join(str(s).replace('_', ' ') for s in signals[:5]), SEVERITY.get(severity))]
    for t in threats:
        for h in t.get("history") or []:
            events.append((float(h["at"]), f"{t['name']}: {STATE_LABEL.get(h['action'], h['action'].replace('_', ' ').capitalize())}",
                           f"by {h['by']}. {h['note']}", STATE_COLOR.get(h["action"], BRAND)))
    if containment:
        events.append((_epoch(containment.get("completed_at")), "Containment completed",
                       f"{containment.get('status', '').replace('_', ' ')} - requested by {containment.get('requested_by')}", SEVERITY["low"]))
    _timeline(pdf, events[:40])

    pdf.heading("6. Recommendations")
    pdf.bullets([
        "Keep the affected computer off shared drives until the cause is understood.",
        "Check how the writing program arrived (e-mail attachment, download, USB) and remove it.",
        "Change passwords used on this computer from a clean device.",
        "Verify the restored files open correctly; older versions are kept in the backup for 10 changes.",
        "Do not contact the attacker or pay; use the Negotiation Simulator only for training.",
    ])
    if case.risk_event_id:
        pdf.space(4)
        pdf.para(f"Evidence reference: risk event {case.risk_event_id}. Quarantined files are stored read-only with their SHA-256 hash.",
                 size=8, color=MUTED)
    return f"incident-{str(case.id)[:8]}.pdf", pdf.output()


# --------------------------------------------------------------------------- summary report

def summary_report(session, *, days: int = 7, generated_by: str = "") -> tuple[str, bytes]:
    from sqlalchemy import select

    from engine.ml import file_model
    from services.api.app.backup import BACKUP
    from services.api.app.db.models import FileEntropyEvent, RiskEvent
    from services.api.app.live_monitor import LIVE
    from services.api.app.protection import PROTECTION

    since = datetime.now(timezone.utc) - timedelta(days=days)
    risks = list(session.scalars(select(RiskEvent).where(RiskEvent.created_at >= since).order_by(RiskEvent.created_at.desc())))
    observations = session.query(FileEntropyEvent).filter(FileEntropyEvent.observed_at >= since).count()
    threats = PROTECTION.queue(None, 1000)
    status = LIVE.status()
    backup = BACKUP.status()
    model = file_model.load_model()

    pdf = PDF(title="Security summary", footer=f"Ransomware Defense Platform - security summary - {datetime.now().strftime('%d %b %Y')}")
    _banner(pdf, "Security Summary Report", f"Last {days} days, up to {datetime.now().strftime('%d %b %Y %H:%M')}"
            + (f"  -  generated by {generated_by}" if generated_by else ""))
    sev = Counter(_severity(r.risk) for r in risks)
    _stat_tiles(pdf, [("Detections", len(risks), BRAND), ("Critical", sev.get("critical", 0), SEVERITY["critical"]),
                      ("Files isolated", sum(1 for t in threats if t["state"] in {"quarantined", "deleted"}), SEVERITY["high"]),
                      ("Files observed", observations, SERIES[2]), ("Backed-up files", backup["files_protected"], SEVERITY["low"])])

    pdf.heading("1. Overview")
    worst = max(risks, key=lambda r: r.risk, default=None)
    pdf.para(f"During the last {days} days the platform observed {observations} file changes in the monitored folders and recorded "
             f"{len(risks)} detections ({sev.get('critical', 0)} critical, {sev.get('high', 0)} high, {sev.get('medium', 0)} medium). "
             + (f"The highest risk was {worst.risk}/100 on {_local(worst.created_at.isoformat())}. " if worst else "No threats were detected. ")
             + f"Live protection is {'running' if status['running'] else 'not running'} in {PROTECTION.mode} mode and watches "
             f"{len([f for f in status['folders'] if f['watching']])} folders.")

    pdf.heading("2. Detections per day")
    day_keys = [(datetime.now() - timedelta(days=d)).strftime("%d %b") for d in range(days - 1, -1, -1)]
    series = {name: [0.0] * days for name in ("critical", "high", "medium", "low")}
    for r in risks:
        key = r.created_at.astimezone().strftime("%d %b") if r.created_at.tzinfo else r.created_at.strftime("%d %b")
        if key in day_keys:
            series[_severity(r.risk)][day_keys.index(key)] += 1
    pdf.column_chart("Detections by severity", day_keys, series, {k: SEVERITY[k] for k in series})
    signal_counts = Counter(sig for r in risks for sig in (r.contributing_signals or []))
    if signal_counts:
        top = signal_counts.most_common(8)
        pdf.hbar_chart("Most frequent detection signals", [s.replace("_", " ") for s, _ in top], [float(c) for _, c in top])

    pdf.heading("3. Automatic protection decisions")
    counts = Counter(t["state"] for t in threats)
    if counts:
        pdf.hbar_chart("Threat queue by decision", [STATE_LABEL.get(k, k) for k in counts], [float(v) for v in counts.values()],
                       colors=[STATE_COLOR.get(k, BRAND) for k in counts])
        pdf.table(["When", "File", "Risk", "Decision", "By"],
                  [[_local(t["created_at"]), t["name"], str(t["risk"]), STATE_LABEL.get(t["state"], t["state"]),
                    (t["decision"].get("override") or {}).get("by") or "automatic"] for t in threats[:15]],
                  [2, 3.5, 0.8, 2, 1.3], row_colors=[STATE_COLOR.get(t["state"]) for t in threats[:15]])
    else:
        pdf.para("No files needed a decision in this period.", color=MUTED)

    if model is not None:
        meta = model.meta
        pdf.heading("4. Machine-learning model")
        pdf.para(f"{meta.get('algorithm')}. Trained on {meta.get('train_samples')} files and tested on {meta.get('test_samples')} files it "
                 f"had never seen. The rule engine was measured on the same test files.")
        ml, rules = meta.get("ml", {}), meta.get("rules", {})
        labels, values, colors = [], [], []
        for metric in ("accuracy", "precision", "recall", "f1"):
            labels += [f"{metric.capitalize()} - ML model", f"{metric.capitalize()} - rules"]
            values += [round(ml.get(metric, 0) * 100, 1), round(rules.get(metric, 0) * 100, 1)]
            colors += [SERIES[0], (0.65, 0.68, 0.74)]
        pdf.hbar_chart("ML model versus rule engine (%)", labels, values, max_value=100, colors=colors, suffix="%")

    pdf.heading("5. Backup and recovery")
    last = backup.get("last_snapshot") or {}
    pdf.key_values([("Files protected", str(backup["files_protected"])), ("Stored versions", str(backup["versions"])),
                    ("Storage used", f"{backup['total_bytes'] / 1048576:.1f} MB of {backup['limit_bytes'] / 1073741824:.0f} GB"),
                    ("Last snapshot", _local(last.get("finished_at")) if last else "none yet")])
    pdf.heading("6. Recent detections")
    if risks:
        pdf.table(["Time", "Risk", "Signals"], [[_local(r.created_at.isoformat()), str(r.risk),
                                                 ", ".join(s.replace("_", " ") for s in (r.contributing_signals or [])[:5])] for r in risks[:20]],
                  [2, 0.7, 6.3], row_colors=[SEVERITY[_severity(r.risk)] for r in risks[:20]])
    else:
        pdf.para("No detections in this period.", color=MUTED)
    return f"security-summary-{time.strftime('%Y%m%d')}.pdf", pdf.output()


def _unused(_: Path) -> None:  # keep imports tidy for linters
    return None
