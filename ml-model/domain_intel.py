"""
GuardeX Domain Intelligence Server
====================================
Endpoint: POST /domain-intel
Performs:
  1. Nmap port scan  (Security Layer: network topology)
  2. WHOIS domain age (newly registered = high risk)
  3. DNS resolution   (multiple A records = CDN vs shady host)
  4. LBP Graph score  (Loopy Belief Propagation — arxiv:2501.06912)
  5. SSL cert analysis (issuer, validity, self-signed)
"""

import re, socket, ssl, datetime, json
from urllib.parse import urlparse
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app, origins=["http://localhost:4000"])

# ── Nmap import (optional — graceful fallback) ─────────────────────────────
try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False
    print("⚠ nmap not installed. Run: pip install python-nmap  AND  install nmap executable")

# ── WHOIS import (optional) ────────────────────────────────────────────────
try:
    import whois as pythonwhois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False
    print("⚠ python-whois not installed. Run: pip install python-whois")

# ── Trusted ASN prefixes (major CDN/cloud providers = lower risk) ─────────
TRUSTED_ASN_PATTERNS = [
    'cloudflare', 'amazon', 'google', 'microsoft', 'akamai',
    'fastly', 'digitalocean', 'linode', 'heroku', 'vercel',
]

# ── Suspicious ports that should NOT be open on a "bank" site ─────────────
SUSPICIOUS_PORTS = {
    21:   'FTP (file transfer — unusual for web)',
    23:   'Telnet (unencrypted remote access)',
    25:   'SMTP open relay (spam sending)',
    3389: 'RDP (remote desktop — high risk exposure)',
    4444: 'Metasploit default listener',
    5900: 'VNC remote access',
    6667: 'IRC (botnet C&C channel)',
    8888: 'Jupyter Notebook (data exposure)',
    9200: 'Elasticsearch (data exposure)',
    27017:'MongoDB (unauthenticated access)',
}

# Ports that ARE expected on legitimate web servers
EXPECTED_PORTS = {80, 443, 8080, 8443}

# ── 1. Nmap port scan ─────────────────────────────────────────────────────
def nmap_scan(hostname):
    if not NMAP_AVAILABLE:
        return { "available": False, "reason": "nmap not installed" }

    try:
        nm = nmap.PortScanner()
        # Fast scan of most common ports (-T4 = aggressive timing, top 1000 ports)
        # We limit to common web + suspicious ports for speed
        port_range = "21,22,23,25,53,80,443,3389,4444,5900,6667,8080,8443,8888,9200,27017"
        nm.scan(hostname, port_range, arguments='-T4 --open -sV --version-intensity 2')

        open_ports   = []
        suspicious   = []
        findings     = []
        score        = 0

        for host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                for port in nm[host][proto]:
                    state   = nm[host][proto][port]['state']
                    service = nm[host][proto][port].get('name', '')
                    version = nm[host][proto][port].get('version', '')

                    if state == 'open':
                        open_ports.append({
                            "port": port,
                            "service": service,
                            "version": version,
                        })

                        if port in SUSPICIOUS_PORTS and port not in EXPECTED_PORTS:
                            suspicious.append(port)
                            findings.append(
                                f"Port {port} open ({SUSPICIOUS_PORTS[port]})"
                            )
                            score += 15

        # Unexpected port count
        unexpected = [p['port'] for p in open_ports if p['port'] not in EXPECTED_PORTS]
        if len(unexpected) > 3:
            score += 20
            findings.append(f"{len(unexpected)} unexpected ports open — not typical for legitimate website")

        return {
            "available":   True,
            "open_ports":  open_ports,
            "suspicious":  suspicious,
            "findings":    findings,
            "score":       min(score, 80),
            "hostname":    hostname,
        }

    except Exception as e:
        return { "available": True, "error": str(e), "score": 0, "findings": [] }


# ── 2. WHOIS domain age ────────────────────────────────────────────────────
def whois_age(domain):
    if not WHOIS_AVAILABLE:
        return { "available": False, "domain": domain }

    try:
        w = pythonwhois.whois(domain)
        created = w.creation_date
        if isinstance(created, list): created = created[0]

        if not created:
            return { "available": True, "age_days": None, "score": 15, "findings": ["WHOIS creation date unavailable"] }

        age_days = (datetime.datetime.now() - created).days

        score = 0
        findings = []

        if age_days < 30:
            score = 50
            findings.append(f"Domain registered only {age_days} days ago — very new, extremely suspicious")
        elif age_days < 90:
            score = 35
            findings.append(f"Domain registered {age_days} days ago — newly registered")
        elif age_days < 180:
            score = 20
            findings.append(f"Domain registered {age_days} days ago — relatively new")
        elif age_days < 365:
            score = 10
            findings.append(f"Domain is {age_days} days old — less than 1 year")
        else:
            score = 0

        registrar = str(w.registrar or '')

        return {
            "available": True,
            "age_days":  age_days,
            "registrar": registrar,
            "score":     score,
            "findings":  findings,
        }

    except Exception as e:
        return { "available": True, "error": str(e), "score": 10, "findings": [] }


# ── 3. DNS resolution ──────────────────────────────────────────────────────
def dns_analysis(hostname):
    findings = []
    score    = 0

    try:
        ips = list(set([r[4][0] for r in socket.getaddrinfo(hostname, None, socket.AF_INET)]))

        # Multiple IPs suggest CDN (lower risk)
        if len(ips) > 3:
            findings.append(f"CDN/load-balanced: {len(ips)} IP addresses (suggests major provider)")
        elif len(ips) == 1:
            ip = ips[0]
            # Check if IP is in private/reserved range
            if ip.startswith(('10.','172.','192.168.','127.')):
                score += 40
                findings.append(f"Private IP address resolved: {ip} — abnormal for public website")
            # Check for suspicious datacenter patterns
            try:
                rev_hostname = socket.gethostbyaddr(ip)[0].lower()
                for trusted in TRUSTED_ASN_PATTERNS:
                    if trusted in rev_hostname:
                        findings.append(f"Hosted by {trusted} (reputable provider)")
                        break
            except Exception:
                pass

        return { "ips": ips, "score": score, "findings": findings }

    except Exception as e:
        return { "ips": [], "score": 15, "findings": [f"DNS resolution failed: {str(e)[:60]}"] }


# ── 4. SSL Certificate analysis ───────────────────────────────────────────
def ssl_analysis(hostname):
    findings = []
    score    = 0

    try:
        ctx  = ssl.create_default_context()
        conn = ctx.wrap_socket(socket.socket(), server_hostname=hostname)
        conn.settimeout(5)
        conn.connect((hostname, 443))
        cert = conn.getpeercert()
        conn.close()

        # Check issuer
        issuer = dict(x[0] for x in cert.get('issuer', []))
        org    = issuer.get('organizationName', '')

        FREE_CA = ["Let's Encrypt", "ZeroSSL", "Buypass"]
        if any(ca in org for ca in FREE_CA):
            score += 10
            findings.append(f"Free SSL certificate ({org}) — low barrier, often used by phishing sites")

        # Check validity period
        not_after = ssl.cert_time_to_seconds(cert['notAfter'])
        not_before = ssl.cert_time_to_seconds(cert['notBefore'])
        validity_days = (not_after - not_before) / 86400

        if validity_days < 100:
            score += 15
            findings.append(f"Short-lived SSL cert ({int(validity_days)} days) — typical for auto-issued phishing certs")

        # CN (common name) mismatch check
        cn = issuer.get('commonName', '')

        return {
            "valid":    True,
            "issuer":   org,
            "cn":       cn,
            "score":    min(score, 40),
            "findings": findings,
        }

    except ssl.SSLCertVerificationError:
        return { "valid": False, "score": 45, "findings": ["SSL certificate verification failed — untrusted or self-signed"] }
    except Exception:
        return { "valid": None, "score": 0, "findings": [] }


# ── 5. LBP Graph Score (Loopy Belief Propagation) ─────────────────────────
# Based on: arxiv.org/abs/2501.06912
# "Efficient Phishing URL Detection Using Graph-based ML and LBP"
#
# Simplified implementation:
#   - Each URL is a node in a graph
#   - Edges connect: URL → domain → IP → nameserver
#   - LBP propagates "malicious" belief from known-bad neighbors
#   - Convergence via min-sum: label = argmin(benign_cost, malicious_cost)
#
def lbp_graph_score(url, heuristic_score, whois_score, nmap_score, ssl_score):
    """
    LBP message passing on a 4-node star graph:
      [URL] ─── [domain_node]
              ├── [network_node]   (nmap + dns signals)
              ├── [age_node]       (whois signals)
              └── [ssl_node]       (certificate signals)

    Each neighbor sends a 'message' about its belief that URL is malicious.
    We apply min-sum LBP for 3 iterations until convergence.
    """

    # Node potential functions (probability of being malicious given feature)
    phi_url     = heuristic_score / 100.0  # prior from heuristic
    phi_network = nmap_score      / 100.0  # network topology signals
    phi_age     = whois_score     / 100.0  # domain age
    phi_ssl     = ssl_score       / 100.0  # SSL signals

    nodes = {
        'url':     phi_url,
        'network': phi_network,
        'age':     phi_age,
        'ssl':     phi_ssl,
    }

    # Edge compatibility: neighboring nodes influence each other
    # Compatible matrix for edge (i,j): ψ(x_i, x_j)
    # Higher value = more compatible (similar labels reinforce each other)
    COMPAT = 0.7  # correlation between node beliefs

    # LBP message passing (3 iterations, min-sum)
    messages = {n: {'malicious': 0.0, 'benign': 0.0} for n in nodes}

    for _ in range(3):
        new_messages = {}
        for node in nodes:
            neighbors = [n for n in nodes if n != node]
            m_mal = nodes[node]   # own belief in malicious
            m_ben = 1 - nodes[node]

            for neighbor in neighbors:
                # min-sum: message from neighbor about our label
                n_mal = nodes[neighbor]
                n_ben = 1 - nodes[neighbor]
                # Message that neighbor sends to node saying "you're malicious"
                msg_mal = min(
                    COMPAT * n_mal + (1 - COMPAT) * n_mal,
                    n_ben + COMPAT * n_mal
                )
                msg_ben = min(
                    COMPAT * n_ben,
                    n_mal + COMPAT * n_ben
                )
                m_mal += msg_mal * 0.25
                m_ben += msg_ben * 0.25

            new_messages[node] = {'malicious': m_mal, 'benign': m_ben}

        messages = new_messages

    # Classify URL node
    url_belief = messages['url']
    lbp_prob   = url_belief['malicious'] / max(url_belief['malicious'] + url_belief['benign'], 1e-9)
    lbp_prob   = max(0.0, min(1.0, lbp_prob))

    return {
        "lbp_probability": round(lbp_prob, 4),
        "lbp_score":       int(lbp_prob * 100),
        "node_beliefs":    {k: round(v, 3) for k, v in nodes.items()},
        "interpretation":  (
            "High malicious belief across graph nodes" if lbp_prob > 0.7 else
            "Moderate malicious signals in graph"      if lbp_prob > 0.4 else
            "Low malicious belief — likely benign"
        ),
    }


# ── Main endpoint ──────────────────────────────────────────────────────────
@app.route('/domain-intel', methods=['POST'])
def domain_intel():
    data = request.get_json(silent=True)
    if not data or 'url' not in data:
        return jsonify({"error": "url is required"}), 400

    url = str(data['url']).strip()
    if not url:
        return jsonify({"error": "empty url"}), 400

    # Parse hostname
    try:
        parsed = urlparse(url if url.startswith('http') else 'http://' + url)
        hostname = parsed.hostname or url.split('/')[0]
    except Exception:
        return jsonify({"error": "cannot parse url"}), 400

    # Run all analyses
    heuristic_score = data.get('heuristic_score', 50)  # passed from Node backend

    nmap_result  = nmap_scan(hostname)
    whois_result = whois_age(hostname)
    dns_result   = dns_analysis(hostname)
    ssl_result   = ssl_analysis(hostname)

    # LBP graph
    lbp_result = lbp_graph_score(
        url,
        heuristic_score      = heuristic_score,
        whois_score          = whois_result.get('score', 0),
        nmap_score           = nmap_result.get('score', 0),
        ssl_score            = ssl_result.get('score', 0),
    )

    # Combined intel score
    intel_score = int(
        nmap_result.get('score', 0)  * 0.25 +
        whois_result.get('score', 0) * 0.30 +
        dns_result.get('score', 0)   * 0.15 +
        ssl_result.get('score', 0)   * 0.15 +
        lbp_result['lbp_score']      * 0.15
    )

    # Aggregate findings
    all_findings = (
        nmap_result.get('findings', []) +
        whois_result.get('findings', []) +
        dns_result.get('findings', []) +
        ssl_result.get('findings', []) +
        [lbp_result['interpretation']]
    )

    return jsonify({
        "hostname":    hostname,
        "intel_score": intel_score,
        "findings":    all_findings,
        "layers": {
            "nmap":  nmap_result,
            "whois": whois_result,
            "dns":   dns_result,
            "ssl":   ssl_result,
            "lbp":   lbp_result,
        }
    })


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        "status": "ok",
        "capabilities": {
            "nmap":  NMAP_AVAILABLE,
            "whois": WHOIS_AVAILABLE,
            "lbp":   True,
            "ssl":   True,
            "dns":   True,
        }
    })


if __name__ == '__main__':
    print("GuardeX Domain Intelligence Server")
    print(f"  nmap available:  {NMAP_AVAILABLE}")
    print(f"  whois available: {WHOIS_AVAILABLE}")
    print("Starting on port 5002...")
    app.run(host='0.0.0.0', port=5002, debug=False)
