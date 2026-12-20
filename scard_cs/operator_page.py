"""Self-contained HTML for one read-only operator trace (CS-09 Screen 04 visual tokens)."""

from base64 import b64encode
from hashlib import sha256
from html import escape
from urllib.parse import urlencode

from fastapi.responses import HTMLResponse

from .state import utc_text

_STYLE = """
:root{color-scheme:light;--chrome:#0b1622;--chrome-border:#22384f;--chrome-surface:#142538;--chrome-text:#f1f5f9;--chrome-muted:#9fb3c8;--canvas:#f4f6f9;--surface:#fff;--subtle:#f8fafc;--inset:#f1f5f9;--border:#dce3ec;--border-strong:#c2cedc;--ink:#0f1c2e;--ink-2:#33465c;--muted:#5a6d82;--brand:#164e78;--brand-soft:#ebf3fa;--brand-border:#b6d2e9;--rec-bg:#eff6ff;--rec-tx:#1e40af;--rec-bd:#93c5fd;--ver-bg:#ecfdf5;--ver-tx:#065f46;--ver-bd:#34d399;--wait-bg:#fef3c7;--wait-tx:#92400e;--wait-bd:#f59e0b;--bad-bg:#fef2f2;--bad-tx:#991b1b;--bad-bd:#f87171;--unk-bg:#f1f5f9;--unk-tx:#475569;--unk-bd:#94a3b8;--shadow:0 1px 2px rgba(15,28,46,.05),0 4px 12px rgba(15,28,46,.03);--sans:'Segoe UI',system-ui,-apple-system,BlinkMacSystemFont,Roboto,'Helvetica Neue',Arial,sans-serif;--mono:'Cascadia Mono','Cascadia Code',Consolas,'SFMono-Regular',ui-monospace,'Courier New',monospace}
*,*::before,*::after{box-sizing:border-box}
body{margin:0;background:var(--canvas);color:var(--ink);font:14px/1.5 var(--sans);-webkit-font-smoothing:antialiased}
header{background:var(--chrome);color:var(--chrome-text);border-bottom:1px solid var(--chrome-border)}
.topbar,main{max-width:1120px;margin:0 auto;padding-inline:24px}
.topbar{height:58px;display:flex;align-items:center;justify-content:space-between;gap:16px}
.brand{display:flex;align-items:center;gap:10px;font-size:.94rem;font-weight:650;letter-spacing:-.01em}
.brand-mark{width:28px;height:28px;border-radius:7px;background:linear-gradient(145deg,#1b4d78,#0e2e4a);border:1px solid rgba(147,197,253,.28);display:inline-flex;align-items:center;justify-content:center;color:#93c5fd;font:700 .78rem var(--mono)}
.brand-sub{color:var(--chrome-muted);font-weight:500}
.scope-pill{font:.72rem var(--mono);font-weight:600;color:#dbeafe;background:var(--chrome-surface);border:1px solid var(--chrome-border);border-radius:9999px;padding:3px 10px;white-space:nowrap}
main{padding-block:28px 40px}
h1,h2,h3,p,dl{margin:0}
h1{font-size:1.5rem;font-weight:700;letter-spacing:-.02em;line-height:1.25;color:var(--ink)}
h2{font-size:.82rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--ink-2);margin-block:24px 10px}
h3{font-size:.95rem;font-weight:650;color:var(--ink)}
.subtitle{margin-top:4px;font-size:.86rem;color:var(--muted)}
a{color:var(--brand);background:var(--surface);border:1px solid var(--border-strong);border-radius:6px;padding:7px 14px;font-size:.8125rem;font-weight:600;text-decoration:none;white-space:nowrap}
a:hover{background:var(--subtle)}
a:focus-visible{outline:none;box-shadow:0 0 0 2px #fff,0 0 0 4px var(--brand)}
.heading{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;margin-bottom:20px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;box-shadow:var(--shadow);overflow:hidden}
.card-body{padding:18px 20px}
.card-note{padding:10px 20px;background:var(--wait-bg);border-top:1px solid var(--wait-bd);color:var(--wait-tx);font-size:.82rem;font-weight:500}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px 20px}
dt{color:var(--muted);font-size:.72rem;font-weight:650;text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px}
dd{margin:0;overflow-wrap:anywhere}
code{display:inline-block;font:.78rem var(--mono);font-weight:500;color:var(--ink);background:var(--inset);border:1px solid var(--border);border-radius:4px;padding:2px 7px;overflow-wrap:anywhere;max-width:100%}
.timeline{display:grid;gap:12px;list-style:none;margin:0;padding:0;counter-reset:stage}
.timeline>li{counter-increment:stage}
article{display:grid;grid-template-columns:minmax(220px,1fr) minmax(0,2.2fr);background:var(--surface);border:1px solid var(--border);border-radius:10px;box-shadow:var(--shadow);overflow:hidden}
.stage-meta{padding:16px 20px;background:var(--subtle);border-right:1px solid var(--border);display:flex;flex-direction:column;gap:8px;justify-content:flex-start}
.stage-head{display:flex;align-items:center;gap:9px}
.stage-num{width:22px;height:22px;flex-shrink:0;border-radius:9999px;background:var(--brand-soft);border:1px solid var(--brand-border);color:var(--brand);font:700 .72rem var(--mono);display:inline-flex;align-items:center;justify-content:center}
.stage-num::before{content:counter(stage)}
.stage-body{padding:16px 20px;display:flex;flex-direction:column;gap:12px}
.stage-body p{color:var(--ink-2);font-size:.875rem;overflow-wrap:anywhere}
.label{display:inline-flex;align-items:center;width:fit-content;padding:3px 10px;border-radius:9999px;font-size:.75rem;font-weight:600;line-height:1.35;letter-spacing:.015em;border:1px solid transparent;white-space:nowrap}
.neutral{background:var(--unk-bg);color:var(--unk-tx);border-color:var(--unk-bd)}
.recorded{background:var(--rec-bg);color:var(--rec-tx);border-color:var(--rec-bd)}
.verified{background:var(--ver-bg);color:var(--ver-tx);border-color:var(--ver-bd)}
.wait{background:var(--wait-bg);color:var(--wait-tx);border-color:var(--wait-bd)}
.bad{background:var(--bad-bg);color:var(--bad-tx);border-color:var(--bad-bd)}
.notice-card{padding:24px;max-width:640px;margin:20px auto;background:var(--surface);border:1px solid var(--border);border-radius:10px;box-shadow:var(--shadow)}
.notice-card p{margin-top:8px;color:var(--ink-2)}
.legend{margin-top:20px;font-size:.78rem;color:var(--muted);display:flex;gap:14px;flex-wrap:wrap;align-items:center}
@media(max-width:720px){article{grid-template-columns:1fr}.stage-meta{border-right:none;border-bottom:1px solid var(--border)}.topbar,main{padding-inline:16px}}
""".strip()
_CSP = b64encode(sha256(_STYLE.encode("utf-8")).digest()).decode("ascii")


def page(title: str, *, content: str = "", message: str = "", status: int = 200) -> HTMLResponse:
    if not content:
        body = f'<section class="notice-card"><h1>{escape(title)}</h1>'
        if message:
            body += f"<p>{escape(message)}</p>"
        body += "</section>"
    else:
        notice = f'<div class="card"><div class="card-body"><p>{escape(message)}</p></div></div>' if message else ""
        body = f"{notice}{content}"
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · SCARD</title>
<style>{_STYLE}</style>
</head>
<body>
<header><div class="topbar"><div class="brand"><span class="brand-mark" aria-hidden="true">SC</span><span>SCARD <span class="brand-sub">· GP-0067 Operator Console</span></span></div><span class="scope-pill">Read-Only Trace · H06</span></div></header>
<main>{body}</main>
</body></html>""",
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                f"default-src 'none'; style-src 'sha256-{_CSP}'; frame-ancestors 'none'; base-uri 'none'"
            ),
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        },
    )


def trace(record: dict, *, grant_expired: bool, observation: tuple[str, str] | None = None) -> HTMLResponse:
    refresh = escape("?" + urlencode({"run_id": record["run_id"], "action_id": record["action_id"]}), quote=True)
    ids = _facts((
        ("Run ID", record["run_id"]), ("Action ID", record["action_id"]), ("State ID", record["state_id"]),
    ))
    proposal = _facts((
        ("Action type", record["action_type"]), ("Target asset", record["target_id"]),
        ("State revision", record["revision"]), ("Received at (UTC)", _stamp(record["proposed_at"])),
    ))
    decision = _decision(record)
    grant = _grant(record, grant_expired)
    dispatch = _dispatch(record)
    independent = _stage(
        "Independent verification", "Unknown", "wait", "No independent C09 result is recorded for this trace.",
    )
    if observation is not None:
        cycle_id, timestamp = observation
        independent = _stage(
            "Independent verification", "Independently observed", "verified", "A correlated C09 cycle is recorded.",
            (("Verifier cycle ID", cycle_id), ("Probe time (UTC)", timestamp)),
        )
    state_note = (
        '<div class="card-note">The snapshot reports missing context.</div>' if record["missing_count"] else ""
    )
    content = f"""
    <div class="heading"><div><h1>Operator trace</h1><p class="subtitle">Separated lifecycle projection. Gateway receipts are never shown as independent containment verification.</p></div><a href="{refresh}">Refresh trace</a></div>
    <div class="card"><div class="card-body">{ids}</div></div>
    <h2>Stored proposal</h2>
    <div class="card"><div class="card-body">{proposal}</div>{state_note}</div>
    <section aria-labelledby="lifecycle">
    <h2 id="lifecycle">Action lifecycle</h2>
    <ol class="timeline">{decision}{grant}{dispatch}{independent}</ol>
    </section>
    <p class="legend"><span class="label recorded">Recorded / C08 applied</span><span class="label wait">Pending / Unknown</span><span class="label bad">Blocked / Failed</span><span class="label verified">C09 independently observed</span></p>"""
    return page("Operator trace", content=content)


def _decision(record: dict) -> str:
    verdict = record["verdict"]
    if verdict is None:
        return _stage("C07 decision", "Pending", "wait", "The proposal is stored. C07 has no recorded decision.")
    # Green is reserved exclusively for independent C09 verification.
    tone = {"ADMIT": "recorded", "REJECT": "bad", "ESCALATE": "wait"}[verdict]
    detail = record["reason"] or "No reason recorded."
    if record["approval_required"]:
        detail += " Human approval required. Approval handling is unavailable in this view."
    facts = (("Decision ID", record["decision_id"]), ("Evaluated at (UTC)", _stamp(record["evaluated_at"])))
    return _stage("C07 decision", verdict, tone, detail, facts)


def _grant(record: dict, expired: bool) -> str:
    ids = (("Attempt ID", record["attempt_id"]), ("Authorization ID", record["authorization_id"]))
    if record["grant_at"] is None:
        if record["verdict"] == "REJECT":
            return _stage("Execution grant", "Blocked", "bad", "C07 rejected this action.", ids)
        detail = "Only the execution reservation is recorded." if record["attempt_id"] else "No signed grant is recorded."
        return _stage("Execution grant", "Pending", "wait", detail, ids)
    if record["decision_id"] != record["reserved_decision_id"]:
        label, tone, detail = "Superseded", "wait", "The stored grant belongs to an earlier C07 decision."
    elif expired:
        label, tone, detail = "Expired", "wait", "The grant start window has closed."
    else:
        label, tone, detail = "Stored", "recorded", "The signed C07 grant is recorded."
    facts = (*ids, ("Grant start deadline (UTC)", record["grant_expires_at"]))
    return _stage("Execution grant", label, tone, detail, facts)


def _dispatch(record: dict) -> str:
    if record["intent_at"] is None:
        return _stage("Dispatch and C08 receipt", "No dispatch intent", "neutral", "No dispatch attempt is recorded.")
    intent = (("Intent recorded at (UTC)", _stamp(record["intent_at"])),)
    if record["receipt_at"] is None:
        return _stage(
            "Dispatch and C08 receipt", "Outcome unknown", "wait",
            "The dispatch intent is recorded. A matching gateway result has yet to be confirmed.", intent,
        )
    facts = (*intent, ("Execution ID", record["execution_id"]), ("Receipt stored at (UTC)", _stamp(record["receipt_at"])))
    if record["actuator_status"] == "accepted_applied":
        facts = (*facts, ("Gateway readback at (UTC)", record["readback_at"]))
        return _stage("Dispatch and C08 receipt", "Applied", "recorded", "C08 reports application and gateway readback.", facts)
    facts = (*facts, ("Gateway status", record["actuator_status"]), ("Error code", record["execution_error"]))
    return _stage("Dispatch and C08 receipt", "Failed", "bad", "C08 reported an execution failure or rejection.", facts)


def _stamp(value) -> str:
    return utc_text(value) if value is not None else ""


def _facts(entries) -> str:
    return '<dl class="facts">' + "".join(
        f"<div><dt>{escape(label)}</dt><dd><code>{escape(str(value))}</code></dd></div>"
        for label, value in entries if value is not None and value != ""
    ) + "</dl>"


def _stage(title: str, label: str, tone: str, detail: str, facts=()) -> str:
    return (
        f'<li><article><div class="stage-meta"><div class="stage-head"><span class="stage-num" aria-hidden="true"></span>'
        f'<h3>{escape(title)}</h3></div><span class="label {tone}">{escape(label)}</span></div>'
        f'<div class="stage-body"><p>{escape(detail)}</p>{_facts(facts) if facts else ""}</div></article></li>'
    )
