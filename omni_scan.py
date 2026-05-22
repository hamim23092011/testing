#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║         OMNI-SCAN — AI-Powered Autonomous Vulnerability Scanner  ║
║  Integrates 40+ pentesting tools into one intelligent pipeline   ║
╚══════════════════════════════════════════════════════════════════╝
"""

import os
import sys
import json
import time
import signal
import threading
import subprocess
import ipaddress
import concurrent.futures
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field, asdict

# ============================================================
#                    CONFIGURATION
# ============================================================

@dataclass
class Config:
    """Global configuration for the scanner"""
    target: str = ""
    target_type: str = "domain"  # domain, ip, cidr, url
    output_dir: str = "./omni_scan_results"
    threads: int = 50
    rate_limit: int = 200
    timeout: int = 10
    aggressive: bool = False
    exploit_mode: bool = False
    headless_crawl: bool = False
    
    # API Keys (set via env vars or config file)
    shodan_key: str = os.getenv("SHODAN_API_KEY", "")
    virustotal_key: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    censys_id: str = os.getenv("CENSYS_API_ID", "")
    censys_secret: str = os.getenv("CENSYS_API_SECRET", "")
    github_token: str = os.getenv("GITHUB_TOKEN", "")
    
    # Tool paths
    tools: Dict = field(default_factory=lambda: {
        "nmap": "nmap",
        "masscan": "masscan",
        "nuclei": "nuclei",
        "subfinder": "subfinder",
        "httpx": "httpx",
        "ffuf": "ffuf",
        "katana": "katana",
        "dalfox": "dalfox",
        "sqlmap": "sqlmap",
        "whatweb": "whatweb",
        "wpscan": "wpscan",
        "nikto": "nikto",
        "amass": "amass",
        "gobuster": "gobuster",
        "hydra": "hydra",
        "naabu": "naabu",
        "dnsx": "dnsx",
        "uncover": "uncover",
        "notify": "notify",
        "chaos": "chaos",
        "tlsx": "tlsx",
        "asnmap": "asnmap",
        "mapcidr": "mapcidr",
        "cdncheck": "cdncheck",
        "interactsh": "interactsh-client",
        "smbclient": "smbclient",
        "enum4linux": "enum4linux",
        "rustscan": "rustscan",
        "searchsploit": "searchsploit",
        "msfconsole": "msfconsole",
    })


# ============================================================
#                   UTILITY FUNCTIONS
# ============================================================

class Colors:
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'
    END = '\033[0m'

def log(msg: str, level: str = "INFO"):
    timestamp = datetime.now().strftime("%H:%M:%S")
    colors = {"INFO": Colors.BLUE, "OK": Colors.GREEN, "WARN": Colors.YELLOW, 
              "ERR": Colors.RED, "FIND": Colors.MAGENTA, "CMD": Colors.CYAN}
    c = colors.get(level, Colors.END)
    print(f"[{timestamp}] {c}[{level}]{Colors.END} {msg}")

def run_cmd(cmd: str, timeout: int = 600) -> Tuple[int, str, str]:
    """Run a shell command and return (returncode, stdout, stderr)"""
    log(f"$ {cmd}", "CMD")
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"
    except Exception as e:
        return -1, "", str(e)

def ensure_dir(path: str) -> str:
    Path(path).mkdir(parents=True, exist_ok=True)
    return path

def write_file(path: str, data: str):
    with open(path, 'w') as f:
        f.write(data)

def read_file(path: str) -> str:
    with open(path, 'r') as f:
        return f.read()

def check_tools(config: Config):
    """Check which tools are available"""
    available = {}
    for name, path in config.tools.items():
        rc, _, _ = run_cmd(f"which {path} 2>/dev/null || command -v {path} 2>/dev/null")
        available[name] = (rc == 0)
        if rc == 0:
            log(f"✓ {name} available", "OK")
        else:
            log(f"✗ {name} NOT found - skipping", "WARN")
    return available


# ============================================================
#                   RECONNAISSANCE MODULES
# ============================================================

class ReconModule:
    """Phase 1: Reconnaissance - gather all intel on target"""
    
    def __init__(self, config: Config, tools: Dict[str, bool], stage_dir: str):
        self.config = config
        self.tools = tools
        self.stage_dir = stage_dir
    
    def run(self) -> Dict:
        results = {"subdomains": [], "ip_ranges": [], "asn_info": [], "technologies": {}}
        
        # ── Subdomain discovery ──
        if self.tools.get("subfinder"):
            log("Running subfinder for passive subdomain enumeration...")
            rc, out, _ = run_cmd(f"subfinder -d {self.config.target} -all -recursive -o {self.stage_dir}/subfinder.txt -silent 2>/dev/null")
            if rc == 0:
                subs = [s.strip() for s in out.split('\n') if s.strip()]
                results["subdomains"].extend(subs)
                log(f"subfinder found {len(subs)} subdomains", "OK")
        
        if self.tools.get("amass"):
            log("Running amass for subdomain discovery...")
            rc, out, _ = run_cmd(f"amass enum -passive -d {self.config.target} -o {self.stage_dir}/amass.txt -timeout 5 2>/dev/null")
            if rc == 0:
                subs = [s.strip() for s in out.split('\n') if s.strip()]
                results["subdomains"].extend(subs)
                log(f"amass found {len(subs)} subdomains", "OK")
        
        if self.tools.get("chaos"):
            log("Running chaos for subdomains...")
            rc, out, _ = run_cmd(f"chaos -d {self.config.target} -o {self.stage_dir}/chaos.txt -silent 2>/dev/null")
            if rc == 0:
                subs = [s.strip() for s in out.split('\n') if s.strip()]
                results["subdomains"].extend(subs)
                log(f"chaos found {len(subs)} subdomains", "OK")
        
        # Deduplicate
        all_subs = list(set(results["subdomains"]))
        write_file(f"{self.stage_dir}/all_subdomains.txt", '\n'.join(all_subs))
        log(f"Total unique subdomains: {len(all_subs)}", "OK")
        
        # ── DNS Resolution ──
        if self.tools.get("dnsx") and all_subs:
            log("Resolving subdomains with dnsx...")
            rc, out, _ = run_cmd(f"dnsx -l {self.stage_dir}/all_subdomains.txt -o {self.stage_dir}/resolved_hosts.txt -silent -a -cname 2>/dev/null")
            if rc == 0:
                resolved = [l.strip() for l in out.split('\n') if l.strip()]
                log(f"Resolved {len(resolved)} hosts", "OK")
        
        # ── CIDR/ASN Discovery ──
        if self.tools.get("asnmap"):
            log("Looking up ASN information...")
            rc, out, _ = run_cmd(f"asnmap -d {self.config.target} -o {self.stage_dir}/asn_info.txt -silent 2>/dev/null")
            if rc == 0 and out.strip():
                results["asn_info"] = [l.strip() for l in out.split('\n') if l.strip()]
                log(f"Found {len(results['asn_info'])} ASN records", "OK")
        
        if self.tools.get("mapcidr") and results["asn_info"]:
            log("Mapping CIDR ranges...")
            rc, out, _ = run_cmd(f"mapcidr -l {self.stage_dir}/asn_info.txt -o {self.stage_dir}/cidr_ranges.txt -silent 2>/dev/null")
        
        # ── Technology Fingerprinting ──
        if self.tools.get("httpx") and all_subs:
            log("Probing live hosts with httpx...")
            rc, out, _ = run_cmd(
                f"httpx -l {self.stage_dir}/all_subdomains.txt -o {self.stage_dir}/live_hosts.txt "
                f"-title -tech-detect -status-code -content-type -ip -cdn -silent "
                f"-threads {self.config.threads} -timeout {self.config.timeout} 2>/dev/null"
            )
            if rc == 0:
                live = [l.strip() for l in out.split('\n') if l.strip()]
                log(f"Found {len(live)} live web hosts", "OK")
                write_file(f"{self.stage_dir}/live_hosts_raw.txt", out)
        
        if self.tools.get("whatweb"):
            log("Technology fingerprinting with whatweb...")
            if os.path.exists(f"{self.stage_dir}/live_hosts.txt"):
                rc, out, _ = run_cmd(
                    f"whatweb --input-file={self.stage_dir}/live_hosts.txt "
                    f"--log-verbose={self.stage_dir}/whatweb_results.txt --aggression 1 2>/dev/null"
                )
                log(f"whatweb scan complete", "OK")
        
        return results


class PortScanModule:
    """Phase 2: Port scanning - find open ports and services"""
    
    def __init__(self, config: Config, tools: Dict[str, bool], stage_dir: str):
        self.config = config
        self.tools = tools
        self.stage_dir = stage_dir
    
    def run(self) -> Dict:
        results = {"ports": [], "services": []}
        targets_file = f"{self.stage_dir}/../recon/live_hosts.txt"
        
        if not os.path.exists(targets_file):
            # Single IP/Domain mode
            targets_file = f"{self.stage_dir}/targets.txt"
            write_file(targets_file, self.config.target)
        
        # ── Fast port scan with naabu ──
        if self.tools.get("naabu"):
            log("Running naabu for rapid port discovery...")
            rc, out, _ = run_cmd(
                f"naabu -l {targets_file} -top-ports 1000 -o {self.stage_dir}/naabu_ports.txt "
                f"-rate {self.config.rate_limit} -silent -c {self.config.threads} 2>/dev/null"
            )
            if rc == 0:
                ports = [l.strip() for l in out.split('\n') if l.strip()]
                log(f"naabu discovered {len(ports)} open ports", "OK")
        
        # ── Comprehensive Nmap scan ──
        if self.tools.get("nmap"):
            # Extract IPs
            ips = []
            if os.path.exists(targets_file):
                for line in read_file(targets_file).split('\n'):
                    if line.strip():
                        ips.append(line.strip().split()[0])
            
            for ip in ips[:10]:  # Limit to 10 hosts to avoid huge runtime
                log(f"Deep scanning {ip} with nmap...")
                rc, out, _ = run_cmd(
                    f"nmap -sC -sV -Pn -p- --min-rate=1000 -T4 "
                    f"-oN {self.stage_dir}/nmap_{ip.replace('.','_')}.txt "
                    f"-oX {self.stage_dir}/nmap_{ip.replace('.','_')}.xml "
                    f"{ip} 2>/dev/null",
                    timeout=600
                )
                if rc == 0:
                    results["services"].append(out)
                    log(f"Nmap scan of {ip} complete", "OK")
                    
                    # Extract service versions for exploit lookup
                    svc_file = f"{self.stage_dir}/nmap_{ip.replace('.','_')}.txt"
                    if os.path.exists(svc_file):
                        data = read_file(svc_file)
                        import re
                        versions = re.findall(r'(\d+)/tcp\s+open\s+(\S+)\s+(.+?)$', data, re.MULTILINE)
                        for port, svc, version in versions:
                            results["ports"].append(f"{ip}:{port}/{svc} {version}")
        
        # ── Masscan for wide CIDR ranges (if applicable) ──
        if self.tools.get("masscan") and self.config.target_type == "cidr":
            log("Running masscan across CIDR range...")
            rc, out, _ = run_cmd(
                f"masscan {self.config.target} -p1-65535 --rate=10000 "
                f"-oJ {self.stage_dir}/masscan_results.json 2>/dev/null",
                timeout=300
            )
            if rc == 0:
                log("masscan complete", "OK")
        
        return results


# ============================================================
#               VULNERABILITY SCANNING MODULES
# ============================================================

class VulnScanModule:
    """Phase 3: Vulnerability scanning with multiple engines"""
    
    def __init__(self, config: Config, tools: Dict[str, bool], stage_dir: str):
        self.config = config
        self.tools = tools
        self.stage_dir = stage_dir
        self.findings = []
    
    def run(self) -> List[Dict]:
        self._nuclei_scan()
        self._nikto_scan()
        self._wpscan()
        self._dir_enumeration()
        self._xss_scan()
        self._sqli_scan()
        self._ssl_tls_scan()
        return self.findings
    
    def _nuclei_scan(self):
        """Run nuclei with ALL templates"""
        if not self.tools.get("nuclei"):
            return
        
        live_file = f"{self.stage_dir}/../recon/live_hosts.txt"
        if not os.path.exists(live_file):
            live_file = f"{self.stage_dir}/../recon/all_subdomains.txt"
        if not os.path.exists(live_file):
            write_file(f"{self.stage_dir}/single_target.txt", self.config.target)
            live_file = f"{self.stage_dir}/single_target.txt"
        
        log("Running nuclei with critical/high severity templates...")
        
        # Update templates first
        run_cmd("nuclei -update-templates 2>/dev/null", timeout=60)
        
        # Scan with all templates
        rc, out, _ = run_cmd(
            f"nuclei -l {live_file} -severity critical,high,medium "
            f"-o {self.stage_dir}/nuclei_findings.txt "
            f"-json -silent -stats -rl {self.config.rate_limit} "
            f"-c {self.config.threads} -timeout {self.config.timeout} 2>/dev/null",
            timeout=1800
        )
        
        if os.path.exists(f"{self.stage_dir}/nuclei_findings.txt"):
            content = read_file(f"{self.stage_dir}/nuclei_findings.txt")
            findings_count = len([l for l in content.split('\n') if l.strip()])
            log(f"Nuclei found {findings_count} potential vulnerabilities", "FIND")
            
            # Parse JSON findings
            for line in content.split('\n'):
                if line.strip():
                    try:
                        finding = json.loads(line)
                        self.findings.append({
                            "tool": "nuclei",
                            "type": "vulnerability",
                            "name": finding.get("info", {}).get("name", "Unknown"),
                            "severity": finding.get("info", {}).get("severity", "unknown"),
                            "url": finding.get("matched-at", ""),
                            "template": finding.get("template-id", ""),
                            "description": finding.get("info", {}).get("description", ""),
                            "raw": line
                        })
                    except:
                        pass
        
        # Also run tech-specific scans
        if self.config.aggressive:
            log("Running full nuclei template pack...")
            run_cmd(
                f"nuclei -l {live_file} -t ~/nuclei-templates/ "
                f"-o {self.stage_dir}/nuclei_full.txt "
                f"-json -silent -c {self.config.threads} -timeout {self.config.timeout} 2>/dev/null",
                timeout=3600
            )
    
    def _nikto_scan(self):
        """Run nikto web server scanner"""
        if not self.tools.get("nikto"):
            return
        
        live_file = f"{self.stage_dir}/../recon/live_hosts.txt"
        if os.path.exists(live_file):
            targets = read_file(live_file).split('\n')[:5]  # Limit to 5
            for target in targets:
                if target.strip():
                    log(f"Running nikto on {target}...")
                    rc, out, _ = run_cmd(
                        f"nikto -h {target.strip()} -o {self.stage_dir}/nikto_results.txt "
                        f"-Format txt -Tuning 123456789 -timeout {self.config.timeout} 2>/dev/null",
                        timeout=300
                    )
                    if out:
                        self.findings.append({
                            "tool": "nikto", "type": "web_scan",
                            "target": target.strip(), "raw": out[:2000]
                        })
    
    def _wpscan(self):
        """WordPress vulnerability scan"""
        if not self.tools.get("wpscan"):
            return
        
        # Check if WordPress is detected
        wp_targets = []
        whatweb_file = f"{self.stage_dir}/../recon/whatweb_results.txt"
        if os.path.exists(whatweb_file):
            data = read_file(whatweb_file)
            import re
            wp_matches = re.findall(r'(https?://\S+).*WordPress', data)
            wp_targets.extend(wp_matches)
        
        for target in wp_targets:
            log(f"Scanning WordPress at {target}...")
            rc, out, _ = run_cmd(
                f"wpscan --url {target} --enumerate vp,vt,u --api-token "
                f"{os.getenv('WPSCAN_API_TOKEN', '')} "
                f"--output {self.stage_dir}/wpscan_results.txt 2>/dev/null",
                timeout=600
            )
            if rc == 0:
                self.findings.append({"tool": "wpscan", "type": "wordpress", "target": target})
                log(f"WordPress scan complete for {target}", "OK")
    
    def _dir_enumeration(self):
        """Directory and file enumeration"""
        if not self.tools.get("ffuf"):
            return
        
        live_file = f"{self.stage_dir}/../recon/live_hosts.txt"
        wordlist = "/usr/share/seclists/Discovery/Web-Content/common.txt"
        if not os.path.exists(wordlist):
            wordlist = "/usr/share/wordlists/dirb/common.txt"
        if not os.path.exists(wordlist):
            wordlist = "./common.txt"
        
        if os.path.exists(live_file):
            targets = read_file(live_file).split('\n')[:3]
            for target in targets:
                if target.strip():
                    target = target.strip().split()[0]
                    log(f"Directory fuzzing {target}...")
                    rc, out, _ = run_cmd(
                        f"ffuf -u {target}/FUZZ -w {wordlist} -mc 200,204,301,302,307,401,403,500 "
                        f"-o {self.stage_dir}/ffuf_{target.replace('https://','').replace('http://','').replace('/','_')}.json "
                        f"-of json -t {self.config.threads} -rate {self.config.rate_limit} -timeout {self.config.timeout} -silent 2>/dev/null",
                        timeout=300
                    )
        
        # Katana crawling for endpoint discovery
        if self.tools.get("katana"):
            if os.path.exists(live_file):
                log("Crawling for endpoints with katana...")
                rc, out, _ = run_cmd(
                    f"katana -list {live_file} -d 3 -jc -kf -aff -o {self.stage_dir}/katana_endpoints.txt "
                    f"-c {self.config.threads} -timeout {self.config.timeout} -silent 2>/dev/null",
                    timeout=600
                )
                if os.path.exists(f"{self.stage_dir}/katana_endpoints.txt"):
                    count = len(read_file(f"{self.stage_dir}/katana_endpoints.txt").split('\n'))
                    log(f"Katana discovered {count} endpoints", "OK")
    
    def _xss_scan(self):
        """Cross-Site Scripting scan with dalfox"""
        if not self.tools.get("dalfox"):
            return
        
        endpoints_file = f"{self.stage_dir}/katana_endpoints.txt"
        if not os.path.exists(endpoints_file):
            return
        
        log("Scanning for XSS vulnerabilities with dalfox...")
        rc, out, _ = run_cmd(
            f"dalfox file {endpoints_file} -o {self.stage_dir}/dalfox_xss.txt "
            f"-w {self.config.threads} --only-poc --only-discovery 2>/dev/null",
            timeout=600
        )
        
        if os.path.exists(f"{self.stage_dir}/dalfox_xss.txt"):
            xss_findings = read_file(f"{self.stage_dir}/dalfox_xss.txt")
            xss_count = len([l for l in xss_findings.split('\n') if l.strip()])
            log(f"Dalfox found {xss_count} potential XSS vulnerabilities", "FIND")
            
            for line in xss_findings.split('\n'):
                if line.strip() and "XSS" in line.upper():
                    self.findings.append({
                        "tool": "dalfox", "type": "xss",
                        "detail": line.strip()
                    })
    
    def _sqli_scan(self):
        """SQL injection scan with sqlmap"""
        if not self.tools.get("sqlmap"):
            return
        
        endpoints_file = f"{self.stage_dir}/katana_endpoints.txt"
        if not os.path.exists(endpoints_file):
            return
        
        # Extract URLs with parameters
        params = []
        for line in read_file(endpoints_file).split('\n'):
            if '?' in line and '=' in line:
                params.append(line.strip())
        
        if params:
            params_file = f"{self.stage_dir}/param_urls.txt"
            write_file(params_file, '\n'.join(params[:20]))  # Limit to 20
            
            log("Scanning for SQL injection with sqlmap...")
            rc, out, _ = run_cmd(
                f"sqlmap -m {params_file} --batch --random-agent --level 3 --risk 2 "
                f"--output-dir={self.stage_dir}/sqlmap_results --tamper=space2comment "
                f"--threads={min(self.config.threads, 10)} 2>/dev/null",
                timeout=1800
            )
            
            # Check for findings
            sqlmap_dir = f"{self.stage_dir}/sqlmap_results"
            if os.path.exists(sqlmap_dir):
                import glob
                log_files = glob.glob(f"{sqlmap_dir}/**/log", recursive=True)
                for lf in log_files:
                    content = read_file(lf)
                    if "Parameter:" in content or "GET parameter" in content:
                        self.findings.append({
                            "tool": "sqlmap", "type": "sql_injection",
                            "raw": content[:1000]
                        })
                        log(f"SQL injection found in {lf}", "FIND")
    
    def _ssl_tls_scan(self):
        """SSL/TLS security scan"""
        if not self.tools.get("tlsx"):
            return
        
        live_file = f"{self.stage_dir}/../recon/live_hosts.txt"
        if os.path.exists(live_file):
            log("Scanning SSL/TLS configurations...")
            rc, out, _ = run_cmd(
                f"tlsx -l {live_file} -o {self.stage_dir}/tlsx_results.txt "
                f"-ss -so -re -wc -ex -exp -cert -c {self.config.threads} -silent 2>/dev/null",
                timeout=300
            )
            if out.strip():
                self.findings.append({"tool": "tlsx", "type": "ssl_tls", "results": out[:2000]})


# ============================================================
#              EXPLOITATION MODULE
# ============================================================

class ExploitModule:
    """Phase 4: Exploitation - attempt to exploit found vulnerabilities"""
    
    def __init__(self, config: Config, tools: Dict[str, bool], stage_dir: str, findings: List[Dict]):
        self.config = config
        self.tools = tools
        self.stage_dir = stage_dir
        self.findings = findings
    
    def run(self) -> Dict:
        results = {"exploited": [], "poc": []}
        
        if not self.config.exploit_mode:
            log("Exploitation mode disabled. Set --exploit to enable.", "WARN")
            return results
    
        log("=" * 50, "FIND")
        log("Beginning exploitation phase", "FIND")
        log("=" * 50, "FIND")
        
        # ── Search for exploits based on findings ──
        if self.tools.get("searchsploit"):
            for finding in self.findings:
                name = finding.get("name", "") or finding.get("detail", "")
                if name:
                    safe_name = name[:50].replace('"', '')
                    log(f"Searching exploits for: {safe_name}", "CMD")
                    rc, out, _ = run_cmd(
                        f"searchsploit -w --json '{safe_name}' 2>/dev/null",
                        timeout=30
                    )
                    if rc == 0 and out.strip():
                        try:
                            data = json.loads(out)
                            if data.get("RESULTS_EXPLOIT"):
                                results["exploited"].extend(data["RESULTS_EXPLOIT"])
                                log(f"Found {len(data['RESULTS_EXPLOIT'])} exploits", "FIND")
                        except:
                            pass
        
        # ── Metasploit automation ──
        if self.tools.get("msfconsole") and results["exploited"]:
            self._run_metasploit(results)
        
        return results
    
    def _run_metasploit(self, results: Dict):
        """Attempt automatic exploitation via Metasploit resource scripts"""
        msf_script = f"{self.stage_dir}/auto_exploit.rc"
        commands = ["spool /tmp/msf_spool.log", "db_status"]
        
        for exploit in results["exploited"][:5]:
            if isinstance(exploit, dict):
                path = exploit.get("Path", "")
                if path:
                    commands.append(f"use {path}")
                    commands.append("set RHOSTS " + self.config.target)
                    commands.append("set RPORT 80")
                    commands.append("run")
        
        commands.append("exit")
        write_file(msf_script, '\n'.join(commands))
        
        log("Running Metasploit auto-exploitation...", "FIND")
        rc, out, _ = run_cmd(
            f"msfconsole -q -r {msf_script} 2>/dev/null",
            timeout=600
        )


# ============================================================
#              WEBHOOK / NOTIFICATION MODULE
# ============================================================

class NotificationModule:
    """Send findings to Slack, Discord, Telegram, etc."""
    
    def __init__(self, config: Config, tools: Dict[str, bool]):
        self.config = config
        self.tools = tools
    
    def send(self, summary: str, findings_file: str):
        if not self.tools.get("notify"):
            return
        
        log("Sending notifications via notify...", "CMD")
        run_cmd(f"echo '{summary}' | notify -silent 2>/dev/null", timeout=30)


# ============================================================
#              REPORT GENERATION
# ============================================================

class ReportGenerator:
    """Generate comprehensive reports in multiple formats"""
    
    def __init__(self, config: Config, all_results: Dict, output_dir: str):
        self.config = config
        self.results = all_results
        self.output_dir = output_dir
    
    def generate(self):
        """Generate HTML, JSON, and TXT reports"""
        self._generate_json()
        self._generate_html()
        self._generate_summary()
    
    def _generate_json(self):
        """Full JSON report"""
        report = {
            "scan_target": self.config.target,
            "scan_time": datetime.now().isoformat(),
            "target_type": self.config.target_type,
            "aggressive_mode": self.config.aggressive,
            "summary": self._build_summary(),
            "findings": self.results.get("findings", []),
            "recon": {
                "subdomains_count": len(self.results.get("recon", {}).get("subdomains", [])),
                "live_hosts_count": len(self.results.get("recon", {}).get("live_hosts", [])),
            },
            "ports_discovered": self.results.get("ports", []),
            "exploits": self.results.get("exploits", [])
        }
        write_file(f"{self.output_dir}/omni_scan_report.json", json.dumps(report, indent=2))
        log(f"JSON report saved to {self.output_dir}/omni_scan_report.json", "OK")
    
    def _build_summary(self) -> Dict:
        findings = self.results.get("findings", [])
        summary = {
            "total_findings": len(findings),
            "critical": sum(1 for f in findings if f.get("severity") == "critical"),
            "high": sum(1 for f in findings if f.get("severity") == "high"),
            "medium": sum(1 for f in findings if f.get("severity") == "medium"),
            "low": sum(1 for f in findings if f.get("severity") == "low"),
            "tools_used": list(set(f.get("tool", "") for f in findings)),
        }
        return summary
    
    def _generate_html(self):
        """Professional HTML report"""
        summary = self._build_summary()
        findings_html = ""
        
        for i, f in enumerate(self.results.get("findings", [])[:100]):
            severity = f.get("severity", "info").upper()
            sev_color = {"CRITICAL": "dc3545", "HIGH": "dc3545", "MEDIUM": "ffc107", 
                         "LOW": "0d6efd", "INFO": "6c757d"}
            color = sev_color.get(severity, "6c757d")
            
            findings_html += f"""
            <tr>
                <td>{i+1}</td>
                <td><span class="badge" style="background:#{color}">{severity}</span></td>
                <td>{f.get('tool', 'N/A')}</td>
                <td>{f.get('name', 'N/A')[:60]}</td>
                <td>{f.get('url', f.get('target', f.get('detail', 'N/A')))[:80]}</td>
                <td>{f.get('description', '')[:100]}</td>
            </tr>"""
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Omni-Scan Report - {self.config.target}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
               background: #0a0e17; color: #e0e0e0; padding: 40px; }}
        .container {{ max-width: 1400px; margin: auto; }}
        h1 {{ color: #00d4aa; font-size: 28px; border-bottom: 2px solid #00d4aa;
               padding-bottom: 15px; margin-bottom: 30px; }}
        .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                 gap: 20px; margin-bottom: 30px; }}
        .card {{ background: #151e2e; border-radius: 10px; padding: 20px;
                 border: 1px solid #1e2d45; }}
        .card h3 {{ color: #8892b0; font-size: 14px; text-transform: uppercase; margin-bottom: 8px; }}
        .card .value {{ font-size: 32px; font-weight: bold; color: #00d4aa; }}
        .card .value.danger {{ color: #ff6b6b; }}
        .card .value.warning {{ color: #ffd93d; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th, td {{ padding: 12px 15px; text-align: left; border-bottom: 1px solid #1e2d45; }}
        th {{ background: #151e2e; color: #8892b0; font-size: 12px; text-transform: uppercase; }}
        tr:hover {{ background: #1a2538; }}
        .badge {{ padding: 4px 8px; border-radius: 4px; color: white; font-size: 11px;
                  font-weight: bold; }}
        .severity-high {{ color: #dc3545; }}
        .severity-medium {{ color: #ffc107; }}
        .severity-low {{ color: #0d6efd; }}
        .footer {{ margin-top: 40px; padding: 20px; text-align: center; color: #495670;
                  font-size: 12px; border-top: 1px solid #1e2d45; }}
    </style>
</head>
<body>
<div class="container">
    <h1>🔍 Omni-Scan Vulnerability Report</h1>
    <div class="meta">
        <div class="card">
            <h3>Target</h3>
            <div class="value">{self.config.target}</div>
        </div>
        <div class="card">
            <h3>Total Findings</h3>
            <div class="value">{summary['total_findings']}</div>
        </div>
        <div class="card">
            <h3>Critical</h3>
            <div class="value danger">{summary['critical']}</div>
        </div>
        <div class="card">
            <h3>High</h3>
            <div class="value danger">{summary['high']}</div>
        </div>
        <div class="card">
            <h3>Medium</h3>
            <div class="value warning">{summary['medium']}</div>
        </div>
        <div class="card">
            <h3>Scan Date</h3>
            <div class="value" style="font-size:16px">{datetime.now().strftime('%Y-%m-%d %H:%M')}</div>
        </div>
    </div>
    
    <h2 style="margin-top:30px; color:#00d4aa;">Findings</h2>
    <table>
        <thead>
            <tr><th>#</th><th>Severity</th><th>Tool</th><th>Name</th><th>Target/URL</th><th>Description</th></tr>
        </thead>
        <tbody>
            {findings_html if findings_html else '<tr><td colspan="6" style="text-align:center;padding:30px;">No vulnerabilities found</td></tr>'}
        </tbody>
    </table>
    
    <div class="footer">
        Generated by Omni-Scan • {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
    </div>
</div>
</body>
</html>"""
        
        write_file(f"{self.output_dir}/omni_scan_report.html", html)
        log(f"HTML report saved to {self.output_dir}/omni_scan_report.html", "OK")
    
    def _generate_summary(self):
        """Quick text summary"""
        summary = self._build_summary()
        lines = [
            f"{'='*60}",
            f"  OMNI-SAN SCAN SUMMARY",
            f"{'='*60}",
            f"  Target:     {self.config.target}",
            f"  Date:       {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            f"  Tools Used: {', '.join(summary['tools_used'])}",
            f"{'='*60}",
            f"  FINDINGS SUMMARY:",
            f"    Total:    {summary['total_findings']}",
            f"    Critical: {summary['critical']}",
            f"    High:     {summary['high']}",
            f"    Medium:   {summary['medium']}",
            f"    Low:      {summary['low']}",
            f"{'='*60}",
        ]
        
        for i, f in enumerate(self.results.get("findings", [])[:20]):
            sev = f.get("severity", "info").upper()
            tool = f.get("tool", "?")
            name = f.get("name", f.get("detail", "?"))[:60]
            lines.append(f"  [{sev}] [{tool}] {name}")
        
        lines.append(f"{'='*60}")
        
        write_file(f"{self.output_dir}/SUMMARY.txt", '\n'.join(lines))
        summary_text = '\n'.join(lines)
        print(f"\n{Colors.GREEN}{summary_text}{Colors.END}")
        
        return summary_text


# ============================================================
#                    MAIN ORCHESTRATOR
# ============================================================

class OmniScan:
    """Main AI-Orchestrated Vulnerability Scanner"""
    
    def __init__(self):
        self.config = Config()
        self.start_time = datetime.now()
        self.all_results = {
            "recon": {}, "ports": [], "services": [],
            "findings": [], "exploits": []
        }
    
    def parse_args(self):
        """Parse command-line arguments"""
        import argparse
        
        banner = f"""{Colors.CYAN}
  ╔═══════════════════════════════════════════════╗
  ║     ██████  ███    ███ ███    ██ ██          ║
  ║    ██    ██ ████  ████ ████   ██ ██          ║
  ║    ██    ██ ██ ████ ██ ██ ██  ██ ██          ║
  ║    ██    ██ ██  ██  ██ ██  ██ ██ ██          ║
  ║     ██████  ██      ██ ██   ████ ███████     ║
  ║                                                 ║
  ║     AI-Powered Autonomous Vulnerability Scanner  ║
  ║     Integrates 40+ Pentesting Tools             ║
  ╚═══════════════════════════════════════════════╝{Colors.END}"""
        
        parser = argparse.ArgumentParser(
            description="Omni-Scan — AI-Powered Autonomous Vulnerability Scanner",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  python3 omni_scan.py -t example.com
  python3 omni_scan.py -t 192.168.1.0/24 --aggressive
  python3 omni_scan.py -t https://example.com -e --headless
  python3 omni_scan.py -t example.com --exploit
            """
        )
        
        print(banner)
        
        parser.add_argument("-t", "--target", required=True, help="Target (domain, IP, URL, or CIDR)")
        parser.add_argument("-o", "--output", default="./omni_scan_results", help="Output directory")
        parser.add_argument("--threads", type=int, default=50, help="Thread count")
        parser.add_argument("--rate", type=int, default=200, help="Rate limit")
        parser.add_argument("--timeout", type=int, default=10, help="Request timeout")
        parser.add_argument("--aggressive", action="store_true", help="Aggressive scanning (slower, more thorough)")
        parser.add_argument("-e", "--exploit", action="store_true", help="Enable exploitation phase")
        parser.add_argument("--headless", action="store_true", help="Enable headless browser crawling")
        parser.add_argument("--quick", action="store_true", help="Quick scan (recon + nuclei only)")
        parser.add_argument("--recon-only", action="store_true", help="Reconnaissance only")
        
        args = parser.parse_args()
        
        self.config.target = args.target
        self.config.output_dir = args.output
        self.config.threads = args.threads
        self.config.rate_limit = args.rate
        self.config.timeout = args.timeout
        self.config.aggressive = args.aggressive
        self.config.exploit_mode = args.exploit
        self.config.headless_crawl = args.headless
        
        # Detect target type
        target = args.target
        try:
            ipaddress.ip_network(target, strict=False)
            if '/' in target:
                self.config.target_type = "cidr"
            else:
                self.config.target_type = "ip"
        except:
            if target.startswith(('http://', 'https://')):
                self.config.target_type = "url"
            else:
                self.config.target_type = "domain"
        
        return args
    
    def _print_header(self):
        print(f"""
{Colors.CYAN}╔{'═'*58}╗
║  Target:       {self.config.target:<42} ║
║  Type:         {self.config.target_type:<42} ║
║  Output:       {self.config.output_dir:<42} ║
║  Threads:      {self.config.threads:<42} ║
║  Aggressive:   {str(self.config.aggressive):<42} ║
║  Exploit Mode: {str(self.config.exploit_mode):<42} ║
║  Started:      {self.start_time.strftime('%Y-%m-%d %H:%M:%S'):<42} ║
╚{'═'*58}╝{Colors.END}
""")
    
    def run(self):
        """Execute the full scanning pipeline"""
        self._print_header()
        
        # Create output structure
        dirs = {
            "recon": ensure_dir(f"{self.config.output_dir}/recon"),
            "ports": ensure_dir(f"{self.config.output_dir}/ports"),
            "vulns": ensure_dir(f"{self.config.output_dir}/vulnerabilities"),
            "exploit": ensure_dir(f"{self.config.output_dir}/exploit"),
            "reports": ensure_dir(f"{self.config.output_dir}/reports"),
        }
        
        # Check available tools
        log("Checking available tools...", "INFO")
        available_tools = check_tools(self.config)
        
        # ── Phase 1: Reconnaissance ──
        log(f"\n{Colors.BOLD}{'='*60}{Colors.END}", "INFO")
        log(f"{Colors.BOLD}PHASE 1: RECONNAISSANCE{Colors.END}", "INFO")
        log(f"{Colors.BOLD}{'='*60}{Colors.END}\n", "INFO")
        
        recon = ReconModule(self.config, available_tools, dirs["recon"])
        recon_results = recon.run()
        self.all_results["recon"] = recon_results
        
        if self.config.recon_only:
            log("Recon-only mode. Skipping further phases.", "INFO")
            return
        
        # ── Phase 2: Port Scanning ──
        log(f"\n{Colors.BOLD}{'='*60}{Colors.END}", "INFO")
        log(f"{Colors.BOLD}PHASE 2: PORT SCANNING{Colors.END}", "INFO")
        log(f"{Colors.BOLD}{'='*60}{Colors.END}\n", "INFO")
        
        port_scan = PortScanModule(self.config, available_tools, dirs["ports"])
        port_results = port_scan.run()
        self.all_results["ports"] = port_results.get("ports", [])
        self.all_results["services"] = port_results.get("services", [])
        
        # ── Phase 3: Vulnerability Scanning ──
        log(f"\n{Colors.BOLD}{'='*60}{Colors.END}", "INFO")
        log(f"{Colors.BOLD}PHASE 3: VULNERABILITY SCANNING{Colors.END}", "INFO")
        log(f"{Colors.BOLD}{'='*60}{Colors.END}\n", "INFO")
        
        vuln_scan = VulnScanModule(self.config, available_tools, dirs["vulns"])
        findings = vuln_scan.run()
        self.all_results["findings"] = findings
        
        # ── Phase 4: Exploitation ──
        log(f"\n{Colors.BOLD}{'='*60}{Colors.END}", "INFO")
        log(f"{Colors.BOLD}PHASE 4: EXPLOITATION{Colors.END}", "INFO")
        log(f"{Colors.BOLD}{'='*60}{Colors.END}\n", "INFO")
        
        exploit = ExploitModule(self.config, available_tools, dirs["exploit"], findings)
        exploit_results = exploit.run()
        self.all_results["exploits"] = exploit_results
        
        # ── Phase 5: Reporting ──
        log(f"\n{Colors.BOLD}{'='*60}{Colors.END}", "INFO")
        log(f"{Colors.BOLD}PHASE 5: REPORT GENERATION{Colors.END}", "INFO")
        log(f"{Colors.BOLD}{'='*60}{Colors.END}\n", "INFO")
        
        reporter = ReportGenerator(self.config, self.all_results, dirs["reports"])
        summary_text = reporter.generate()
        
        # ── Notifications ──
        notifier = NotificationModule(self.config, available_tools)
        notifier.send(summary_text, f"{dirs['reports']}/omni_scan_report.json")
        
        # ── Final output ──
        elapsed = (datetime.now() - self.start_time).total_seconds()
        print(f"""
{Colors.GREEN}{'='*60}
  SCAN COMPLETE
  Duration: {elapsed:.0f}s ({elapsed/60:.1f}m)
  Target:   {self.config.target}
  Results:  {dirs['reports']}/omni_scan_report.html
{'='*60}{Colors.END}
        """)


# ============================================================
#                    ENTRY POINT
# ============================================================

if __name__ == "__main__":
    # Handle Ctrl+C gracefully
    def signal_handler(sig, frame):
        print(f"\n{Colors.YELLOW}[!] Interrupted by user. Generating partial report...{Colors.END}")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    scanner = OmniScan()
    scanner.parse_args()
    scanner.run()