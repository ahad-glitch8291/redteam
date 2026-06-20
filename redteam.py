#!/usr/bin/env python3
import argparse
import sys
import os
import time
import threading
from datetime import datetime
from colorama import Fore, Style, init
init(autoreset=True)

BANNER = """
\033[91m
  ██████╗ ███████╗██████╗     ████████╗███████╗ █████╗ ███╗   ███╗
  ██╔══██╗██╔════╝██╔══██╗       ██╔══╝██╔════╝██╔══██╗████╗ ████║
  ██████╔╝█████╗  ██║  ██║       ██║   █████╗  ███████║██╔████╔██║
  ██╔══██╗██╔══╝  ██║  ██║       ██║   ██╔══╝  ██╔══██║██║╚██╔╝██║
  ██║  ██║███████╗██████╔╝       ██║   ███████╗██║  ██║██║ ╚═╝ ██║
  ╚═╝  ╚═╝╚══════╝╚═════╝        ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝
\033[0m
  \033[33mRed Team C2 Simulation Framework\033[0m  |  \033[91mAuthorized use only\033[0m
"""

def print_section(title):
    print(f"\n\033[91m{'─'*60}")
    print(f"  \033[97m{title}")
    print(f"\033[91m{'─'*60}\033[0m")

def cmd_serve(port=5000):
    print_section("Starting C2 Server")
    print(f"  \033[92m[*]\033[0m Dashboard → http://127.0.0.1:{port}")
    print(f"  \033[93m[*]\033[0m Press Ctrl+C to stop\n")
    def open_browser():
        time.sleep(2)
        os.system(f"open http://127.0.0.1:{port}")
    threading.Thread(target=open_browser, daemon=True).start()
    from modules.server import app
    app.run(host="127.0.0.1", port=port, debug=False)

def cmd_agent(agent_id=None, c2_url="http://127.0.0.1:5000", beacons=20):
    print_section("Starting Simulated Agent")
    from modules.agent import SimulatedAgent
    agent = SimulatedAgent(c2_url=c2_url, agent_id=agent_id)
    print(f"  \033[92m[*]\033[0m Agent ID : {agent.agent_id}")
    print(f"  \033[92m[*]\033[0m C2       : {c2_url}")
    print(f"  \033[92m[*]\033[0m Host     : {agent.hostname}")
    if agent.register():
        agent.run(max_beacons=beacons)
    else:
        print(f"\n  \033[91m[!] Could not connect to C2.\033[0m")
        print(f"      Start server first: python3 redteam.py --serve")

def cmd_report(engagement_id, port=5000):
    print_section(f"Generating Report — {engagement_id}")
    import requests
    from modules.mitre    import TECHNIQUES
    from modules.reporter import generate_report
    try:
        agents  = requests.get(f"http://127.0.0.1:{port}/api/agents",  timeout=3).json()
        results = requests.get(f"http://127.0.0.1:{port}/api/results", timeout=3).json()
        print(f"  \033[92m[+]\033[0m Pulled {len(agents)} agents, {len(results)} results")
        path = generate_report(engagement_id, agents, results, [], TECHNIQUES, "reports")
        os.system(f"open {path}")
    except Exception as e:
        print(f"  \033[93m[*] Server not running — generating demo report...\033[0m")
        from modules.mitre    import TECHNIQUES
        from modules.reporter import generate_report
        demo_agents = {
            "AGENT-1337": {"hostname":"WORKSTATION-01","os":"Windows 10",
                           "username":"jsmith","ip":"192.168.1.105",
                           "privilege":"admin","checkin":datetime.now().isoformat()},
            "AGENT-2048": {"hostname":"SERVER-DC01","os":"Windows Server 2019",
                           "username":"svc_backup","ip":"192.168.1.10",
                           "privilege":"user","checkin":datetime.now().isoformat()},
            "AGENT-4096": {"hostname":"DEV-LAPTOP","os":"macOS 14",
                           "username":"developer","ip":"192.168.1.220",
                           "privilege":"user","checkin":datetime.now().isoformat()},
        }
        demo_results = [
            {"agent_id":"AGENT-1337","command":"whoami","output":"DOMAIN\\jsmith","timestamp":datetime.now().isoformat()},
            {"agent_id":"AGENT-1337","command":"hostname","output":"WORKSTATION-01","timestamp":datetime.now().isoformat()},
            {"agent_id":"AGENT-2048","command":"ps aux","output":"Simulated process list","timestamp":datetime.now().isoformat()},
            {"agent_id":"AGENT-4096","command":"uname -a","output":"Darwin DEV-LAPTOP 23.0.0","timestamp":datetime.now().isoformat()},
        ]
        demo_events = [
            {"type":"AGENT_REGISTERED","data":"AGENT-1337 @ WORKSTATION-01 — admin","timestamp":"10:00:01"},
            {"type":"AGENT_REGISTERED","data":"AGENT-2048 @ SERVER-DC01 — user","timestamp":"10:00:15"},
            {"type":"COMMAND_QUEUED","data":"Operator → AGENT-1337: whoami","timestamp":"10:01:00"},
            {"type":"RESULT_RECEIVED","data":"AGENT-1337 — whoami: DOMAIN\\jsmith","timestamp":"10:01:05"},
            {"type":"LATERAL_MOVEMENT","data":"AGENT-1337 → SERVER-DC01 via SMB","timestamp":"10:05:00"},
        ]
        path = generate_report(engagement_id, demo_agents, demo_results,
                               demo_events, TECHNIQUES, "reports")
        os.system(f"open {path}")

def main():
    print(BANNER)
    parser = argparse.ArgumentParser()
    parser.add_argument("--serve",      action="store_true")
    parser.add_argument("--agent",      action="store_true")
    parser.add_argument("--id",         default=None)
    parser.add_argument("--c2",         default="http://127.0.0.1:5000")
    parser.add_argument("--beacons",    default=20, type=int)
    parser.add_argument("--report",     action="store_true")
    parser.add_argument("--engagement", default="engagement-1")
    parser.add_argument("--port",       default=5000, type=int)
    args = parser.parse_args()

    if args.serve:
        cmd_serve(args.port)
    elif args.agent:
        cmd_agent(args.id, args.c2, args.beacons)
    elif args.report:
        cmd_report(args.engagement, args.port)
    else:
        parser.print_help()
        print(f"\n  Quick start:")
        print(f"  1. python3 redteam.py --serve   # Terminal 1")
        print(f"  2. python3 redteam.py --agent   # Terminal 2")
        print(f"  3. python3 redteam.py --report  # Terminal 3")

if __name__ == "__main__":
    main()
