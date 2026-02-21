"""
utils/report_builder.py
Generates standalone HTML security reports
"""

import os
import glob
import html
import sqlite3
from datetime import datetime
from utils.logger import get_logger
from utils.config_loader import get_config
from utils.db_handler import FindingsDB

logger = get_logger(__name__)


def generate_html_summary(run_id: str = None) -> str:
    """
    Generates standalone HTML security report from SQLite database

    Args:
        run_id: Test run ID (uses latest if None)

    Returns:
        Path to generated HTML file
    """
    config = get_config()
    db = FindingsDB()

    if run_id is None:
        conn = sqlite3.connect(db.db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT run_id FROM test_runs ORDER BY started_at DESC LIMIT 1").fetchone()
        conn.close()
        if row:
            run_id = row["run_id"]
        else:
            logger.warning("No test runs found in database")
            return None

    vulns = db.get_all_vulnerabilities(run_id)
    summary = db.get_summary(run_id)

    critical = [v for v in vulns if v.get("severity") == "CRITICAL"]
    high = [v for v in vulns if v.get("severity") == "HIGH"]
    medium = [v for v in vulns if v.get("severity") == "MEDIUM"]

    type_counts = {}
    for v in vulns:
        t = v.get("vuln_type", "UNKNOWN")
        type_counts[t] = type_counts.get(t, 0) + 1

    report_html = _build_html(run_id, summary, vulns, critical, high, medium, type_counts)

    report_dir = config["reports"]["html_report_path"]
    os.makedirs(report_dir, exist_ok=True)

    # Clean up old reports
    for old_report in glob.glob(os.path.join(report_dir, "security_findings*.html")):
        os.remove(old_report)

    output_path = os.path.join(report_dir, "security_findings.html")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report_html)

    logger.info(f"HTML report generated: {output_path}")
    return output_path


def _build_html(run_id, summary, vulns, critical, high, medium, type_counts):
    """Builds HTML report content"""

    severity_rows = ""
    for v in vulns:
        sev = v.get("severity", "UNKNOWN")
        color = {"CRITICAL": "#C0392B", "HIGH": "#E67E22", "MEDIUM": "#F39C12"}.get(sev, "#555")

        payload_str = html.escape(str(v.get("payload", ""))[:60])
        severity_rows += f"""
        <tr>
          <td><span style="color:{color};font-weight:bold;">{sev}</span></td>
          <td>{v.get("vuln_type", "")}</td>
          <td><code>{v.get("endpoint", "")}</code></td>
          <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;">
            <code>{payload_str}...</code>
          </td>
          <td>{v.get("status_code", "")}</td>
          <td style="color:#555;font-size:12px;">{str(v.get("timestamp", ""))[:19]}</td>
        </tr>"""

    type_badges = "".join(
        [
            f'<span style="background:#2E6DA4;color:white;padding:4px 10px;'
            f'border-radius:12px;margin:3px;display:inline-block;font-size:13px;">'
            f"{t}: {c}</span>"
            for t, c in type_counts.items()
        ]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Security Findings Report - {run_id}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: Arial, sans-serif; background: #F0F4F8; color: #1A1A1A; }}
    .header {{ background: #1B3A6B; color: white; padding: 30px 40px; }}
    .header h1 {{ font-size: 26px; margin-bottom: 6px; }}
    .header p {{ color: #A8C8F0; font-size: 14px; }}
    .container {{ max-width: 1200px; margin: 30px auto; padding: 0 20px; }}
    .cards {{ display: flex; gap: 16px; margin-bottom: 30px; flex-wrap: wrap; }}
    .card {{ background: white; border-radius: 8px; padding: 20px 28px; flex: 1;
             min-width: 150px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); text-align: center; }}
    .card .num {{ font-size: 40px; font-weight: bold; }}
    .card .lbl {{ font-size: 13px; color: #666; margin-top: 4px; }}
    .critical {{ border-top: 4px solid #C0392B; }}
    .high {{ border-top: 4px solid #E67E22; }}
    .medium {{ border-top: 4px solid #F39C12; }}
    .total {{ border-top: 4px solid #2E6DA4; }}
    .section {{ background: white; border-radius: 8px; padding: 24px;
                 margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
    .section h2 {{ font-size: 18px; color: #1B3A6B; margin-bottom: 16px;
                   padding-bottom: 10px; border-bottom: 2px solid #E8ECF0; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th {{ background: #1B3A6B; color: white; padding: 10px 14px; text-align: left; }}
    td {{ padding: 9px 14px; border-bottom: 1px solid #E8ECF0; vertical-align: top; }}
    tr:hover td {{ background: #F7FAFC; }}
    code {{ background: #1E1E2E; color: #A8D5A2; padding: 2px 6px;
            border-radius: 3px; font-size: 12px; }}
    .run-info {{ display: flex; gap: 20px; flex-wrap: wrap; }}
    .run-info div {{ font-size: 13px; color: #555; }}
    .run-info span {{ font-weight: bold; color: #1B3A6B; }}
    .footer {{ text-align: center; padding: 30px; color: #999; font-size: 13px; }}
  </style>
</head>
<body>
  <div class="header">
    <h1>Fintech AI Security Testing Framework</h1>
    <p>Security Findings Report | Run ID: {run_id}</p>
  </div>

  <div class="container">
    <div class="cards">
      <div class="card total">
        <div class="num" style="color:#2E6DA4;">{len(vulns)}</div>
        <div class="lbl">Total Vulnerabilities</div>
      </div>
      <div class="card critical">
        <div class="num" style="color:#C0392B;">{len(critical)}</div>
        <div class="lbl">Critical</div>
      </div>
      <div class="card high">
        <div class="num" style="color:#E67E22;">{len(high)}</div>
        <div class="lbl">High</div>
      </div>
      <div class="card medium">
        <div class="num" style="color:#F39C12;">{len(medium)}</div>
        <div class="lbl">Medium</div>
      </div>
    </div>

    <div class="section">
      <h2>Run Information</h2>
      <div class="run-info">
        <div>Run ID: <span>{run_id}</span></div>
        <div>Target: <span>{summary.get("target_app", "").upper()}</span></div>
        <div>Started: <span>{str(summary.get("started_at", ""))[:19]}</span></div>
        <div>Ended: <span>{str(summary.get("ended_at", ""))[:19]}</span></div>
      </div>
    </div>

    <div class="section">
      <h2>Vulnerability Categories Found</h2>
      <div>{type_badges if type_badges else "<em>No vulnerabilities found in this run.</em>"}</div>
    </div>

    <div class="section">
      <h2>All Findings ({len(vulns)})</h2>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Type</th>
            <th>Endpoint</th>
            <th>Payload</th>
            <th>Status</th>
            <th>Timestamp</th>
          </tr>
        </thead>
        <tbody>
          {severity_rows if severity_rows else
           '<tr><td colspan="6" style="text-align:center;color:#999;'
           'padding:30px;">No vulnerabilities recorded</td></tr>'}
        </tbody>
      </table>
    </div>
  </div>

  <div class="footer">
    Generated by Fintech AI Security Testing Framework | {datetime.now().strftime("%Y-%m-%d %H:%M")}
  </div>
</body>
</html>"""


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Generate HTML security report")
    parser.add_argument("--run-id", help="Specific run ID to report on")
    parser.add_argument("--latest", action="store_true", help="Report on latest run")
    args = parser.parse_args()

    run_id = args.run_id if args.run_id else None
    path = generate_html_summary(run_id)
    if path:
        print(f"Report generated: {path}")
        print(f"Open: file://{os.path.abspath(path)}")
