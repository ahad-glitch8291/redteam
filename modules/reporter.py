"""
modules/reporter.py - Red team engagement report generator

LESSON: A red team report is the most valuable deliverable
in offensive security. It shows:
  1. What the red team did (mapped to MITRE ATT&CK)
  2. What they found (vulnerabilities, misconfigurations)
  3. What a real attacker could have done with that access
  4. How the blue team can detect and prevent it

Real red team reports cost $50,000-$200,000 to produce.
You're building the reporting engine right now.
"""

import os
import json
from datetime import datetime
from colorama import Fore, Style


TACTIC_COLORS = {
    "Initial Access":        "#e74c3c",
    "Execution":             "#e67e22",
    "Persistence":           "#f39c12",
    "Privilege Escalation":  "#8e44ad",
    "Defense Evasion":       "#27ae60",
    "Credential Access":     "#2980b9",
    "Discovery":             "#16a085",
    "Lateral Movement":      "#d35400",
    "Command and Control":   "#c0392b",
    "Exfiltration":          "#922b21",
}


def generate_report(engagement_id, agents, results, events,
                    techniques, output_dir):
    """Generate a full red team engagement report."""

    timestamp    = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_agents = len(agents)
    total_cmds   = len(results)

    # Build agents table
    agent_rows = ""
    for aid, agent in agents.items():
        priv_color = "#e74c3c" if agent.get("privilege") == "admin" else "#2ecc71"
        agent_rows += f"""
        <tr>
          <td><code style="color:#79c0ff">{aid}</code></td>
          <td>{agent.get('hostname','')}</td>
          <td>{agent.get('os','')}</td>
          <td>{agent.get('username','')}</td>
          <td>{agent.get('ip','')}</td>
          <td style="color:{priv_color};font-weight:bold">
            {agent.get('privilege','').upper()}</td>
        </tr>"""

    # Build results table
    result_rows = ""
    for r in results[-20:]:
        result_rows += f"""
        <tr>
          <td style="color:#8b949e;font-size:12px;white-space:nowrap">
            {r.get('timestamp','')[:19]}</td>
          <td><code style="color:#79c0ff">{r.get('agent_id','')}</code></td>
          <td><code style="color:#f39c12">{r.get('command','')}</code></td>
          <td style="color:#2ecc71;font-size:13px">{r.get('output','')}</td>
        </tr>"""

    # Build MITRE ATT&CK coverage
    mitre_cards = ""
    tactics_seen = set()
    for tactic_name in [
        "Initial Access", "Execution", "Persistence",
        "Privilege Escalation", "Defense Evasion", "Credential Access",
        "Discovery", "Lateral Movement", "Command and Control", "Exfiltration"
    ]:
        color = TACTIC_COLORS.get(tactic_name, "#888")
        tactic_techniques = [
            t for t in techniques.values()
            if t["tactic"] == tactic_name
        ]
        if not tactic_techniques:
            continue

        tactics_seen.add(tactic_name)
        tech_items = ""
        for tech in tactic_techniques:
            tech_items += f"""
            <div style="background:#0d1117;border-radius:6px;
                        padding:12px;margin-bottom:8px">
              <div style="display:flex;justify-content:space-between;
                          align-items:center;margin-bottom:6px">
                <span style="color:{color};font-weight:bold">
                  {tech['id']}</span>
                <span style="color:#c9d1d9;font-size:14px">
                  {tech['name']}</span>
              </div>
              <div style="color:#8b949e;font-size:13px;margin-bottom:4px">
                {tech['description']}</div>
              <div style="color:#2ecc71;font-size:12px">
                🛡 Detection: {tech['detection']}</div>
            </div>"""

        mitre_cards += f"""
        <div style="border:1px solid {color}44;border-left:4px solid {color};
                    border-radius:8px;padding:16px;margin-bottom:16px;
                    background:#161b22">
          <h3 style="color:{color};margin-bottom:12px">
            {tactic_name}</h3>
          {tech_items}
        </div>"""

    # Kill chain visualization
    kill_chain_steps = [
        "Initial Access", "Execution", "Persistence",
        "Privilege Escalation", "Defense Evasion", "Credential Access",
        "Discovery", "Lateral Movement", "Command and Control", "Exfiltration"
    ]
    kill_chain_html = ""
    for step in kill_chain_steps:
        color  = TACTIC_COLORS.get(step, "#888")
        active = step in tactics_seen
        kill_chain_html += f"""
        <div style="text-align:center;flex:1;min-width:80px">
          <div style="background:{''+color+'33' if active else '#21262d'};
                      border:2px solid {''+color if active else '#30363d'};
                      border-radius:8px;padding:8px 4px;
                      color:{''+color if active else '#484f58'};
                      font-size:11px;font-weight:{'bold' if active else 'normal'}">
            {step.replace(' ', chr(10))}
          </div>
          {'<div style="color:'+color+';font-size:16px;margin-top:4px">●</div>'
           if active else
           '<div style="color:#30363d;font-size:16px;margin-top:4px">○</div>'}
        </div>"""

    # Events log
    event_rows = ""
    for event in events[-30:]:
        event_rows += f"""
        <tr>
          <td style="color:#8b949e;font-size:12px">{event['timestamp']}</td>
          <td><span style="background:#21262d;color:#58a6ff;
                           padding:2px 8px;border-radius:4px;
                           font-size:11px">{event['type']}</span></td>
          <td style="font-size:13px">{event['data']}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Red Team Report — {engagement_id}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;
       background:#0d1117;color:#c9d1d9;line-height:1.6}}
  header{{background:linear-gradient(135deg,#1a0505,#1a1a2e);
          padding:40px;border-bottom:3px solid #e74c3c}}
  header h1{{color:#e74c3c;font-size:2em;font-family:monospace}}
  main{{max-width:1100px;margin:0 auto;padding:32px 16px}}
  .stats{{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap}}
  .stat{{flex:1;min-width:120px;background:#161b22;
         border:1px solid #30363d;border-radius:12px;
         padding:20px;text-align:center}}
  .stat-num{{font-size:2.5em;font-weight:bold;display:block}}
  .card{{background:#161b22;border:1px solid #30363d;
         border-radius:12px;padding:24px;margin-bottom:24px}}
  .card h2{{color:#58a6ff;margin-bottom:16px;font-size:1.2em}}
  table{{width:100%;border-collapse:collapse;font-size:14px}}
  th{{background:#21262d;color:#8b949e;padding:10px 12px;text-align:left}}
  td{{padding:8px 12px;border-bottom:1px solid #21262d;vertical-align:top}}
  tr:hover{{background:#1c2128}}
  code{{background:#21262d;padding:2px 6px;border-radius:4px;
        font-family:monospace}}
  .badge{{display:inline-block;background:#21262d;color:#c9d1d9;
          padding:3px 10px;border-radius:20px;font-size:12px;margin:3px}}
  footer{{text-align:center;color:#484f58;padding:32px;font-size:13px}}
</style>
</head>
<body>
<header>
  <h1>🔴 Red Team Engagement Report</h1>
  <p style="color:#8b949e;margin-top:8px">
    Full kill chain simulation mapped to MITRE ATT&CK</p>
  <div style="margin-top:12px">
    <span class="badge">📋 {engagement_id}</span>
    <span class="badge">📅 {timestamp}</span>
    <span class="badge">💻 {total_agents} agents</span>
    <span class="badge">⚡ {total_cmds} commands</span>
  </div>
</header>
<main>

  <div class="stats">
    <div class="stat">
      <span class="stat-num" style="color:#e74c3c">{total_agents}</span>
      <div style="color:#8b949e;font-size:13px">Compromised Hosts</div>
    </div>
    <div class="stat">
      <span class="stat-num" style="color:#f39c12">{total_cmds}</span>
      <div style="color:#8b949e;font-size:13px">Commands Executed</div>
    </div>
    <div class="stat">
      <span class="stat-num" style="color:#9b59b6">
        {len(techniques)}</span>
      <div style="color:#8b949e;font-size:13px">ATT&CK Techniques</div>
    </div>
    <div class="stat">
      <span class="stat-num" style="color:#2ecc71">
        {len(events)}</span>
      <div style="color:#8b949e;font-size:13px">Events Logged</div>
    </div>
  </div>

  <div class="card">
    <h2>⛓️ Kill Chain Coverage</h2>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">
      {kill_chain_html}
    </div>
  </div>

  <div class="card">
    <h2>💻 Compromised Hosts</h2>
    <table>
      <thead>
        <tr><th>Agent ID</th><th>Hostname</th><th>OS</th>
            <th>User</th><th>IP</th><th>Privilege</th></tr>
      </thead>
      <tbody>
        {agent_rows or '<tr><td colspan="6" style="color:#484f58">No agents</td></tr>'}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>⚡ Command History</h2>
    <table>
      <thead>
        <tr><th>Time</th><th>Agent</th><th>Command</th><th>Output</th></tr>
      </thead>
      <tbody>
        {result_rows or '<tr><td colspan="4" style="color:#484f58">No commands executed</td></tr>'}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>🛡️ MITRE ATT&CK Mapping</h2>
    {mitre_cards}
  </div>

  <div class="card">
    <h2>📡 Event Log</h2>
    <table>
      <thead><tr><th>Time</th><th>Event</th><th>Details</th></tr></thead>
      <tbody>
        {event_rows or '<tr><td colspan="3" style="color:#484f58">No events</td></tr>'}
      </tbody>
    </table>
  </div>

</main>
<footer>
  Generated by redteam | For authorized security testing only<br>
  <span style="color:#30363d">Phase 5 — Cybersecurity Learning Project</span>
</footer>
</body>
</html>"""

    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, f"{engagement_id}_report.html")
    with open(path, "w") as f:
        f.write(html)

    print(f"  {Fore.GREEN}[✓]{Style.RESET_ALL} Report saved → {path}")
    return path
