"""Skupper CVE report service.

Serves an HTML report with the same information as the Grafana dashboard
(grafana/dashboards/skupper-cves.json) and a PDF download of it. All data is
read from Prometheus at request time.

Routes:
    GET /report       HTML report (optional repeated ?tag=X filter)
    GET /report.pdf   the same report as a PDF attachment
    GET /healthz      liveness probe
"""

import html
import json
import logging
import os
import re
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import requests

PROMETHEUS_URL = os.environ.get("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
LISTEN_ADDR = os.environ.get("LISTEN_ADDR", "127.0.0.1:8080")
QUERY_TIMEOUT_SECONDS = 30
MAX_TAG_PARAMS = 200

UPSTREAM = "quay.io"
DOWNSTREAM = "catalog.redhat.com"

# Downstream CVEs link to Red Hat Bugzilla, which accepts the CVE id as a bug alias.
BUGZILLA_BUG_URL = "https://bugzilla.redhat.com/show_bug.cgi?id="

SEVERITIES = ["Critical", "High", "Medium", "Low", "Unknown"]

ROUTER_GROUP = "Skupper router tags"
COMPONENTS_GROUP = "Skupper component tags (controller, kube-adaptor, network-observer, cli, system-controller)"

# Same thresholds as the dashboard stat panels: (value at or above, colour).
SEVERITY_THRESHOLDS = {
    "Critical": [(10, "red"), (1, "yellow")],
    "High": [(20, "red"), (1, "orange")],
    "Medium": [(1, "yellow")],
    "Low": [],
    "Unknown": [(1, "blue")],
}

# Same value mapping as the dashboard: skupper_image_health_grade.
GRADES = {0: ("N/A", "grey"), 1: ("A", "green"), 2: ("B", "green"),
          3: ("C", "yellow"), 4: ("D", "orange"), 5: ("E", "red"), 6: ("F", "red")}

# Same PromQL as the "<severity> CVEs" stat panels.
UNIQUE_CVE_QUERY = (
    'count(count by (cve_id)(skupper_cve_info{{registry="quay.io",severity="{sev}"}} '
    'and on(registry,image,tag) skupper_image_latest{{registry="quay.io"}})) or vector(0)'
)
# Same PromQL as the downstream health grade stat panels (all images at once).
GRADE_QUERY = (
    'skupper_image_health_grade{registry="catalog.redhat.com"} '
    'and on(registry,image,tag) skupper_image_latest{registry="catalog.redhat.com"}'
)

# Days left until the Red Hat health index downgrades each downstream tag
# (same PromQL as the "Downgrade in" column of the dashboard tables).
DOWNGRADE_QUERY = (
    'clamp_min((skupper_image_health_downgrade_timestamp_seconds{registry="catalog.redhat.com"} - time()) / 86400, 0)'
)

log = logging.getLogger("report")


class PrometheusError(Exception):
    """Prometheus could not be queried."""


# ---------------------------------------------------------------------------
# Prometheus access
# ---------------------------------------------------------------------------

def prom_query(expr):
    """Run an instant query and return the result vector."""
    try:
        resp = requests.get(
            f"{PROMETHEUS_URL}/api/v1/query",
            params={"query": expr},
            timeout=QUERY_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        body = resp.json()
    except (requests.RequestException, ValueError) as exc:
        raise PrometheusError(type(exc).__name__) from exc
    if body.get("status") != "success":
        raise PrometheusError("query failed")
    return body["data"]["result"]


def short_name(image):
    """Key that pairs an upstream and a downstream image.

    skupper-router                                  -> router
    service-interconnect/skupper-router-rhel9       -> router
    """
    name = image.rsplit("/", 1)[-1]
    name = re.sub(r"-rhel\d+$", "", name)
    return re.sub(r"^skupper-", "", name)


def version_key(tag):
    """Numeric sort key for the leading x.y.z of a tag (2.10.0 > 2.9.0)."""
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", tag)
    return (tuple(int(g) for g in m.groups()) if m else (0, 0, 0), tag)


def sort_rows(rows):
    """Order like the dashboard tables: highest tag first, then severity
    (Critical > High > Unknown > Medium > Low), then CVE id."""
    rows = sorted(rows, key=lambda r: r["cve_id"])
    rows = sorted(rows, key=lambda r: r["severity_rank"])
    return sorted(rows, key=lambda r: r["tag_sort"], reverse=True)


def build_report(tag_filter):
    """Fetch everything the dashboard shows. tag_filter is a set of tags, or
    empty for all tags."""
    counts = {}
    for sev in SEVERITIES:
        result = prom_query(UNIQUE_CVE_QUERY.format(sev=sev))
        counts[sev] = int(float(result[0]["value"][1])) if result else 0

    grades = {}  # downstream image -> (tag, grade value)
    for s in prom_query(GRADE_QUERY):
        m = s["metric"]
        grades[m["image"]] = (m["tag"], int(float(s["value"][1])))

    latest = {}  # (registry, image) -> tag
    for s in prom_query("skupper_image_latest"):
        m = s["metric"]
        latest[(m["registry"], m["image"])] = m["tag"]

    # Router tags (3.x) are versioned separately from every other component
    # (2.x), so the filter lists them in separate groups.
    group_tags = {ROUTER_GROUP: set(), COMPONENTS_GROUP: set()}
    for s in prom_query("count by (image, tag)(skupper_cve_total)"):
        m = s["metric"]
        group = ROUTER_GROUP if short_name(m["image"]) == "router" else COMPONENTS_GROUP
        group_tags[group].add(m["tag"])
    all_tags = {g: sorted(tags, key=version_key, reverse=True)
                for g, tags in group_tags.items() if tags}

    rows = {}  # (registry, image) -> [row dict]
    for s in prom_query("skupper_cve_info"):
        m = s["metric"]
        if tag_filter and m["tag"] not in tag_filter:
            continue
        rows.setdefault((m["registry"], m["image"]), []).append(m)

    downgrade = {}  # (image, tag) -> days left before the health index downgrades
    for x in prom_query(DOWNGRADE_QUERY):
        m = x["metric"]
        downgrade[(m["image"], m["tag"])] = float(x["value"][1])

    scan = prom_query("max(skupper_image_last_scan_timestamp_seconds)")
    last_scan = float(scan[0]["value"][1]) if scan else None

    # Pair upstream/downstream images into one section per component.
    sections = {}
    images = set(latest) | set(rows) | {(DOWNSTREAM, i) for i in grades}
    for registry, image in images:
        side = "upstream" if registry == UPSTREAM else "downstream"
        sec = sections.setdefault(short_name(image), {})
        sec[side] = {"image": image, "rows": sort_rows(rows.get((registry, image), []))}
        if side == "downstream":
            for r in sec[side]["rows"]:
                r["downgrade_days"] = downgrade.get((image, r["tag"]))

    return {
        "counts": counts,
        "grades": grades,
        "sections": dict(sorted(sections.items())),
        "all_tags": all_tags,
        "selected_tags": sorted(tag_filter),
        "last_scan": last_scan,
        "generated": datetime.now(timezone.utc),
    }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

COLORS = {"green": "#198038", "yellow": "#b28600", "orange": "#c45100",
          "red": "#da1e28", "blue": "#0043ce", "grey": "#525252"}

CSS = """
@page { size: A4; margin: 16mm 12mm 18mm 12mm;
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 8pt; color: #525252; }
  @bottom-left { content: "Skupper CVE Report"; font-size: 8pt; color: #525252; } }
body { font-family: "IBM Plex Sans", "DejaVu Sans", Arial, sans-serif; font-size: 10pt; color: #161616; margin: 0 auto; max-width: 1100px; padding: 16px; }
h1 { font-size: 20pt; margin: 0 0 4px; }
h2 { font-size: 14pt; margin: 22px 0 8px; border-bottom: 2px solid #161616; padding-bottom: 3px; break-after: avoid; }
h3 { font-size: 11pt; margin: 14px 0 6px; break-after: avoid; }
.muted { color: #525252; font-size: 9pt; }
.cards { display: flex; flex-wrap: wrap; gap: 8px; }
.card { border: 1px solid #c6c6c6; border-radius: 3px; padding: 6px 12px; min-width: 110px; }
.card .label { font-size: 8pt; color: #525252; }
.card .value { font-size: 20pt; font-weight: bold; }
table { border-collapse: collapse; width: 100%; font-size: 8.5pt; }
th { text-align: left; background: #e0e0e0; padding: 3px 6px; }
td { padding: 2px 6px; border-bottom: 1px solid #e0e0e0; }
tr { break-inside: avoid; }
.sev { font-weight: bold; }
a { color: #0f62fe; }
.actions { display: flex; gap: 12px; align-items: center; margin: 12px 0; }
.btn { background: #0f62fe; color: #fff; padding: 8px 16px; text-decoration: none; border-radius: 2px; font-weight: bold; }
details { margin: 8px 0; }
.tags { border: 1px solid #c6c6c6; margin: 6px 0; }
.tags legend { font-weight: bold; font-size: 9pt; }
.tags label { display: inline-block; margin: 2px 12px 2px 0; }
button { padding: 4px 12px; }
@media print { .noprint { display: none; } }
"""


def esc(value):
    return html.escape(str(value), quote=True)


def severity_color(sev, value):
    for threshold, color in SEVERITY_THRESHOLDS[sev]:
        if value >= threshold:
            return color
    return "green"


def render_card(label, value, color):
    return (f'<div class="card"><div class="label">{esc(label)}</div>'
            f'<div class="value" style="color:{COLORS[color]}">{esc(value)}</div></div>')


def fmt_downgrade(days):
    """Whole days left before the health index downgrades; a dash when the
    grade cannot get worse."""
    return "—" if days is None else f"{days:.0f} days"


def bugzilla_link(cve_id):
    """CVE id as a link to its Red Hat Bugzilla bug (Bugzilla resolves the CVE
    alias to the bug)."""
    return (f'<a href="{esc(BUGZILLA_BUG_URL + quote(cve_id, safe=""))}">'
            f"{esc(cve_id)}</a>")


def render_table(title, rows, downgrade=False):
    out = [f"<h3>{esc(title)}</h3>"]
    if not rows:
        out.append('<p class="muted">No CVEs found.</p>')
        return "".join(out)
    extra = "<th>Downgrade in</th>" if downgrade else ""
    out.append(f"<table><thead><tr><th>Tag</th><th>CVE</th><th>Severity</th><th>Package</th>{extra}</tr></thead><tbody>")
    for r in rows:
        cell = f"<td>{esc(fmt_downgrade(r.get('downgrade_days')))}</td>" if downgrade else ""
        cve = bugzilla_link(r["cve_id"]) if downgrade else esc(r["cve_id"])
        out.append(f"<tr><td>{esc(r['tag'])}</td><td>{cve}</td>"
                   f"<td class=\"sev\">{esc(r['severity'])}</td><td>{esc(r['package'])}</td>{cell}</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def fmt_ts(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def render_html(report, for_pdf=False):
    qs = urlencode([("tag", t) for t in report["selected_tags"]])
    pdf_href = "/report.pdf" + (f"?{qs}" if qs else "")

    p = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width, initial-scale=1">',
         f"<title>Skupper CVE Report</title><style>{CSS}</style></head><body>",
         "<h1>Skupper CVE Report</h1>",
         '<div class="muted">CVE monitoring for Skupper upstream (quay.io) and downstream '
         "(catalog.redhat.com) images. "
         f"Generated {esc(fmt_ts(report['generated'].timestamp()))}"]
    if report["last_scan"]:
        p.append(f"; last scan {esc(fmt_ts(report['last_scan']))}")
    p.append("</div>")
    if report["selected_tags"]:
        p.append(f'<div class="muted">Tags shown: {esc(", ".join(report["selected_tags"]))}</div>')

    if not for_pdf:
        p.append(f'<div class="actions noprint"><a class="btn" href="{esc(pdf_href)}">Download PDF</a>'
                 '<span class="muted">PDF generation can take a while when all tags are selected.</span></div>')
        p.append('<form method="get" action="/report" class="noprint"><details><summary>Filter by tag</summary>')
        for group, tags in report["all_tags"].items():
            p.append(f'<fieldset class="tags"><legend>{esc(group)}</legend>')
            for t in tags:
                checked = " checked" if t in report["selected_tags"] else ""
                p.append(f'<label><input type="checkbox" name="tag" value="{esc(t)}"{checked}> {esc(t)}</label>')
            p.append("</fieldset>")
        p.append('<button type="submit">Apply</button> <a href="/report">Show all tags</a></details></form>')

    p.append("<h2>Upstream overview (latest tags)</h2>")
    p.append('<div class="muted">Unique CVE IDs across the highest upstream tag of every image.</div><div class="cards">')
    for sev in SEVERITIES:
        n = report["counts"][sev]
        p.append(render_card(f"{sev} CVEs", n, severity_color(sev, n)))
    p.append("</div>")

    p.append("<h2>Downstream overview (latest tags)</h2>")
    p.append('<div class="muted">Red Hat Container Health Index grade (A best, F worst) of the highest downstream tag.</div><div class="cards">')
    for sec_name, sec in report["sections"].items():
        down = sec.get("downstream")
        if not down:
            continue
        tag, grade = report["grades"].get(down["image"], (None, 0))
        letter, color = GRADES.get(grade, GRADES[0])
        label = sec_name if tag is None else f"{sec_name} ({tag})"
        p.append(render_card(label, letter, color))
    p.append("</div>")

    for sec_name, sec in report["sections"].items():
        p.append(f"<h2>{esc(sec_name)}</h2>")
        for side, registry in (("upstream", UPSTREAM), ("downstream", DOWNSTREAM)):
            if side in sec:
                p.append(render_table(f"{sec_name} — {side.capitalize()} ({registry})", sec[side]["rows"],
                                      downgrade=side == "downstream"))

    p.append("</body></html>")
    return "".join(p)


def render_pdf(html_doc):
    from weasyprint import HTML  # heavy import; only needed for PDF requests

    return HTML(string=html_doc).write_pdf()


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------

# One PDF render at a time: rendering a large report is CPU/memory heavy.
pdf_lock = threading.Lock()

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
    "Cache-Control": "no-store",
}


def parse_tags(query):
    tags = parse_qs(query).get("tag", [])[:MAX_TAG_PARAMS]
    return {t[:100] for t in tags}


class Handler(BaseHTTPRequestHandler):
    server_version = "skupper-report"
    sys_version = ""

    def log_message(self, fmt, *args):
        log.info("request", extra={"fields": {"client": self.client_address[0], "line": fmt % args}})

    def send(self, status, content_type, body, headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in {**SECURITY_HEADERS, **(headers or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self.send(302, "text/plain", "", {"Location": "/report"})
        elif url.path == "/healthz":
            self.send(200, "text/plain", "ok")
        elif url.path == "/report":
            self.serve_report(url.query, pdf=False)
        elif url.path == "/report.pdf":
            self.serve_report(url.query, pdf=True)
        else:
            self.send(404, "text/plain", "Not found")

    def serve_report(self, query, pdf):
        try:
            report = build_report(parse_tags(query))
        except PrometheusError as exc:
            log.error("prometheus query failed", extra={"fields": {"error": str(exc)}})
            self.send(502, "text/plain", "Unable to retrieve data from Prometheus")
            return
        except Exception:
            log.exception("report generation failed")
            self.send(500, "text/plain", "Internal error")
            return

        if not pdf:
            self.send(200, "text/html; charset=utf-8", render_html(report))
            return

        if not pdf_lock.acquire(blocking=False):
            self.send(503, "text/plain", "A PDF is already being generated, try again shortly",
                      {"Retry-After": "30"})
            return
        try:
            data = render_pdf(render_html(report, for_pdf=True))
        except Exception:
            log.exception("pdf rendering failed")
            self.send(500, "text/plain", "Internal error")
            return
        finally:
            pdf_lock.release()
        name = f"skupper-cve-report-{report['generated'].strftime('%Y%m%d-%H%M')}.pdf"
        self.send(200, "application/pdf", data,
                  {"Content-Disposition": f'attachment; filename="{name}"'})


class JsonFormatter(logging.Formatter):
    def format(self, record):
        entry = {"time": self.formatTime(record), "level": record.levelname, "msg": record.getMessage()}
        entry.update(getattr(record, "fields", {}))
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        return json.dumps(entry)


def main():
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler])

    host, _, port = LISTEN_ADDR.rpartition(":")
    server = ThreadingHTTPServer((host, int(port)), Handler)
    log.info("listening", extra={"fields": {"addr": LISTEN_ADDR, "prometheus": PROMETHEUS_URL}})
    server.serve_forever()


if __name__ == "__main__":
    main()
