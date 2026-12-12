# Red Team Arsenal for Danny - Inspecto Wand integration map

- Danh sach nay chon loc tu cac repo red team uy tin, da kiem chung qua tim kiem ngay 13/12/2026, khong phai danh sach dump.
- Muc tieu: bien Inspecto Wand thanh tay chan red team tren may local, Inspecto la con mat trong trinh duyet.
- Moi cong cu deu dung trong pham vi duoc phep: bounty, Tier A co dong y cua chu site, lab cua minh, engagement co van ban.
- Uu tien mien phi, ma nguon mo, con duoc bao tri, cai duoc tren Windows va chay duoc trong hang rao pham vi cua Wand.
- Cuoi file la top 10 tich hop truoc, xep theo gia tri thuc te cho lane bounty web/API hien tai cua anh.

## How to read this file

- Wand fit: Yes = fits the scope-fenced profile model (argv template, target allowlist, rate cap, JSON findings).
- Wand fit: Lab = run only inside Wand lab manager against Danny's own lab machines.
- Wand fit: Manual = human-driven tool, Wand only installs/launches it.
- License notes are best-effort from public repos; verify on the repo before redistributing anything.
- Install on Windows assumes Go, Python with pipx, Docker Desktop, and winget are available through Wand setup recipes.

## 1. Tools by phase

### 1.1 Recon

| Tool | Repo | What it does | Windows install | Why it earns a slot | License | Wand fit |
|---|---|---|---|---|---|---|
| subfinder | github.com/projectdiscovery/subfinder | Passive subdomain enumeration from many sources | go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest | First step of every external lane, quiet and fast | MIT | Yes |
| Amass | github.com/owasp-amass/amass | Deep subdomain enumeration and attack surface mapping | GitHub release binary or go install | Heavier than subfinder, finds what passive sources miss | Apache-2.0 | Yes |
| dnsx | github.com/projectdiscovery/dnsx | DNS resolution and record inspection at scale | go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest | Filters dead hosts before any active scan | MIT | Yes |
| httpx | github.com/projectdiscovery/httpx | HTTP probing: status, title, tech fingerprint | go install github.com/projectdiscovery/httpx/cmd/httpx@latest | Turns host lists into live target lists with tech tags | MIT | Yes |
| naabu | github.com/projectdiscovery/naabu | Fast port scanning | go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest | Finds non-standard ports where forgotten services live | MIT | Yes |
| katana | github.com/projectdiscovery/katana | Web crawling with JS parsing and headless mode | go install github.com/projectdiscovery/katana/cmd/katana@latest | Endpoint and parameter discovery feeding every later phase | MIT | Yes |
| gau | github.com/lc/gau | Known URLs from Wayback, Common Crawl, urlscan | go install github.com/lc/gau/v2/cmd/gau@latest | Historical endpoints are where old IDORs hide | MIT | Yes |
| SecLists | github.com/danielmiessler/SecLists | The standard wordlist collection | git clone | Fuel for ffuf, Arjun, kiterunner; no wordlists, no discovery | MIT | Yes |
| interactsh | github.com/projectdiscovery/interactsh | Out-of-band callback server for blind vulns | go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest | Proves blind SSRF/XXE/RCE without Burp Collaborator | MIT | Yes |

### 1.2 Enumeration and content discovery

| Tool | Repo | What it does | Windows install | Why it earns a slot | License | Wand fit |
|---|---|---|---|---|---|---|
| ffuf | github.com/ffuf/ffuf | Fast fuzzing of paths, vhosts, parameters | go install github.com/ffuf/ffuf/v2@latest | The content discovery standard, JSON output parses cleanly | MIT | Yes |
| feroxbuster | github.com/epi052/feroxbuster | Recursive content discovery in Rust | GitHub release binary | Auto-recurses into found directories, complements ffuf | MIT | Yes |
| Arjun | github.com/s0md3v/Arjun | Hidden HTTP parameter discovery | pipx install arjun | Undocumented parameters are undocumented attack surface | GPL-3.0 (verify) | Yes |
| ParamSpider | github.com/devanshbatham/paramspider | Mines parameterized URLs from web archives | pipx install paramspider | Free parameter lists before any active fuzzing | MIT | Yes |
| nmap | github.com/nmap/nmap | Network discovery and service fingerprinting | winget install Insecure.Nmap | Still the reference for service versions and NSE scripts | NPSL (custom) | Yes |
| testssl.sh | github.com/drwetter/testssl.sh | TLS protocol, cipher and vulnerability audit | git clone, runs in Git Bash or WSL | Evidence-grade TLS findings for SecuScan-style reports | GPL-2.0 | Yes |
| WPScan | github.com/wpscanteam/wpscan | WordPress core, plugin and theme vulnerability scan | Docker image wpscanteam/wpscan | SMB lanes are full of WordPress; this is the specialist | GPL-3.0 | Yes |

### 1.3 Vulnerability scanning

| Tool | Repo | What it does | Windows install | Why it earns a slot | License | Wand fit |
|---|---|---|---|---|---|---|
| nuclei | github.com/projectdiscovery/nuclei | Template-based vulnerability scanning | go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest | Thousands of community templates, JSONL output, rate-limit flag built in | MIT | Yes |
| nuclei-templates | github.com/projectdiscovery/nuclei-templates | The template library nuclei runs | nuclei -update-templates | New CVE templates land here first; update is one command | MIT | Yes |
| ZAP | github.com/zaproxy/zaproxy | Intercepting proxy plus active scanner, headless automation | winget or Docker | Free Burp-class scanner with YAML automation framework | Apache-2.0 | Yes |
| dalfox | github.com/hahwul/dalfox | XSS scanning with parameter analysis | go install github.com/hahwul/dalfox/v2@latest | Best automated XSS coverage, pipe-friendly | MIT | Yes |
| sqlmap | github.com/sqlmapproject/sqlmap | SQL injection detection and exploitation testing | pipx install sqlmap or git clone | The SQLi reference; use low risk/level, confirm by hand | GPL-2.0 | Yes |
| gitleaks | github.com/gitleaks/gitleaks | Secret detection in git history and files | winget or release binary | Finds leaked keys in client repos and JS bundles | MIT | Yes |
| trufflehog | github.com/trufflesecurity/trufflehog | Secret detection with live verification of found keys | Release binary or Docker | Verified-live secrets are reportable on sight | AGPL-3.0 | Yes |
| semgrep | github.com/semgrep/semgrep | Rule-based static analysis for many languages | pipx install semgrep | White-box lane: audit client code the way antiRea was audited | LGPL-2.1 | Yes |
| trivy | github.com/aquasecurity/trivy | Dependency, image, IaC and secret scanning in one binary | winget install AquaSecurity.Trivy | One tool for SBOM, CVE and misconfig in client stacks | Apache-2.0 | Yes |

### 1.4 Web exploitation testing (manual core)

| Tool | Repo | What it does | Windows install | Why it earns a slot | License | Wand fit |
|---|---|---|---|---|---|---|
| Burp Suite Community | portswigger.net/burp | Intercepting proxy, Repeater, Intruder | Official installer | Industry manual standard; Inspecto covers agent side, Burp covers hand side | Proprietary, free tier | Manual |
| Caido | caido.io | Modern lightweight intercepting proxy with HTTPQL search | Official installer | Faster history search than Burp, growing plugin ecosystem | Proprietary, free tier | Manual |
| mitmproxy | github.com/mitmproxy/mitmproxy | Programmable intercepting proxy in Python | pipx install mitmproxy | Scriptable traffic rewriting Wand can drive headlessly | MIT | Yes |
| jwt_tool | github.com/ticarpi/jwt_tool | JWT decode, tamper and weak-secret testing | git clone plus pip install pyjwt | Every API lane has JWTs; this tests the classic failures | GPL-3.0 (verify) | Yes |

### 1.5 API testing

| Tool | Repo | What it does | Windows install | Why it earns a slot | License | Wand fit |
|---|---|---|---|---|---|---|
| kiterunner | github.com/assetnote/kiterunner | API route brute-force from real OpenAPI spec wordlists | go install github.com/assetnote/kiterunner/cmd/kr@latest | Finds undocumented API routes ffuf wordlists miss | Apache-2.0 (verify) | Yes |
| graphql-cop | github.com/dolevf/graphql-cop | GraphQL misconfiguration audit: introspection, batching, suggestions | pipx install graphql-cop | One command GraphQL posture check per endpoint | MIT (verify) | Yes |
| graphw00f | github.com/dolevf/graphw00f | GraphQL engine fingerprinting | pipx install graphw00f | Engine identity decides which GraphQL attacks apply | MIT (verify) | Yes |
| clairvoyance | github.com/nikitastupin/clairvoyance | Recovers GraphQL schema when introspection is off | pipx install clairvoyance | Turns a locked GraphQL endpoint back into a map | MIT (verify) | Yes |
| RESTler | github.com/microsoft/restler-fuzzer | Stateful REST API fuzzer driven by OpenAPI spec | Docker image | Finds sequence bugs BOLA hunters miss by hand | MIT | Yes |

### 1.6 Cloud

| Tool | Repo | What it does | Windows install | Why it earns a slot | License | Wand fit |
|---|---|---|---|---|---|---|
| Prowler | github.com/prowler-cloud/prowler | Multi-cloud posture audit against CIS benchmarks | pipx install prowler | Client cloud audits become a product, not a favor | Apache-2.0 | Yes |
| ScoutSuite | github.com/nccgroup/ScoutSuite | Multi-cloud auditing with HTML report | pipx install scoutsuite | NCC Group pedigree, report clients can read | GPL-2.0 | Yes |
| Pacu | github.com/RhinoSecurityLabs/pacu | AWS exploitation framework for authorized cloud tests | pipx install pacu | The cloud equivalent of Metasploit for AWS lanes | BSD-3-Clause | Lab |
| CloudMapper | github.com/duo-labs/cloudmapper | AWS network and attack-surface visualization | Docker | Maps cloud exposure faster than console clicking | Apache-2.0 | Yes |

### 1.7 AD and internal lab

| Tool | Repo | What it does | Windows install | Why it earns a slot | License | Wand fit |
|---|---|---|---|---|---|---|
| BloodHound CE | github.com/SpecterOps/BloodHound | Graph mapping of AD and Azure attack paths | Docker compose from repo | The AD pathfinding standard; also a defensive audit tool | Apache-2.0 | Lab |
| NetExec | github.com/Pennyw0rth/NetExec | SMB/LDAP/WinRM enumeration and execution, CrackMapExec successor | pipx install git+https://github.com/Pennyw0rth/NetExec | One tool for internal Windows network work | BSD-2-Clause (verify) | Lab |
| Impacket | github.com/fortra/impacket | Python library and scripts for SMB, Kerberos, LDAP, MSRPC | pipx install impacket | Backbone of AD testing: GetNPUsers, secretsdump, psexec class tools | Apache-2.0 (verify) | Lab |
| Certipy | github.com/ly4k/Certipy | AD Certificate Services enumeration and ESC abuse testing | pipx install certipy-ad | AD CS misconfigs are the fastest modern path to Domain Admin | GPL-3.0 (verify) | Lab |
| Responder | github.com/lgandx/Responder | LLMNR/NBT-NS/mDNS poisoning for hash capture in lab | WSL or Kali VM | Classic internal foothold, lab only by design | GPL-3.0 | Lab |
| PEASS-ng | github.com/peass-ng/PEASS-ng | LinPEAS and WinPEAS privilege escalation enumeration | Release download | First thing run on any lab foothold, color-coded leads | MIT | Lab |
| hashcat | github.com/hashcat/hashcat | GPU password hash recovery, 300+ modes | Release binary, GPU on host | Kerberoast and AS-REP hashes are worthless until cracked | MIT | Yes |
| Sliver | github.com/BishopFox/sliver | Adversary emulation C2 framework | Release binary | Free Cobalt Strike-class C2 for lab red team practice | GPL-3.0 | Lab |
| CALDERA | github.com/apache/caldera | MITRE ATT&CK automated adversary emulation platform | Docker image ghcr.io/mitre/caldera | Purple-team engine: runs techniques, measures detection | Apache-2.0 | Lab |
| Atomic Red Team | github.com/redcanaryco/atomic-red-team | Library of small ATT&CK-mapped tests | git clone, PowerShell runner | Detection validation Danny can also sell as a service | MIT | Lab |
| Metasploit | github.com/rapid7/metasploit-framework | Exploitation framework and module library | Official installer or WSL | Still the exploit module reference; use modules, read code first | BSD-3-Clause | Lab |

### 1.8 Reporting

| Tool | Repo | What it does | Windows install | Why it earns a slot | License | Wand fit |
|---|---|---|---|---|---|---|
| SysReptor | github.com/Syslifters/sysreptor | Pentest reporting: Markdown in, designed PDF out | Docker | Reports look like a firm wrote them; self-hosted | AGPL-3.0 (verify) | Yes |
| reptor | github.com/Syslifters/reptor | CLI to automate SysReptor finding import | pipx install reptor | Wand pushes findings straight into the report | AGPL-3.0 (verify) | Yes |
| Ghostwriter | github.com/GhostManager/Ghostwriter | SpecterOps reporting and engagement management | Docker | DOCX/XLSX/PPTX output, client and project tracking | BSD-3-Clause | Yes |
| DefectDojo | github.com/DefectDojo/django-DefectDojo | Vulnerability management and finding deduplication | Docker | One inbox for nuclei, ZAP, trivy output across clients | BSD-3-Clause | Yes |


## 2. Knowledge repos and references

| Resource | Link | What it is | When Danny reaches for it |
|---|---|---|---|
| OWASP WSTG | wstg.owasp.org and github.com/OWASP/wstg | Test-by-test web security methodology, the checklist behind Tier A v2 | Structuring any web engagement, proving coverage |
| OWASP API Security Top 10 | owasp.org/API-Security | The 2023 API risk list: BOLA, BFLA, mass assignment and friends | Every API lane, already house standard |
| OWASP ASVS | github.com/OWASP/ASVS | Verification standard with graded requirements | Turning findings into client requirements |
| HackTricks | book.hacktricks.xyz and github.com/HackTricks-wiki/hacktricks | Practical technique encyclopedia by service and scenario | Stuck mid-engagement, need the exact trick |
| HackTricks Cloud | cloud.hacktricks.xyz | Cloud privilege escalation and misconfig tradecraft | AWS/Azure/GCP lanes |
| PayloadsAllTheThings | github.com/swisskyrepo/PayloadsAllTheThings | Payload and bypass library per vulnerability class | Fresh test cases fast, pair with ffuf and dalfox |
| PortSwigger XSS Cheat Sheet | portswigger.net/web-security/cross-site-scripting/cheat-sheet | Context-aware XSS vectors | Manual XSS confirmation after dalfox leads |
| LOLBAS | lolbas-project.github.io | Windows living-off-the-land binaries catalog | Lab post-exploitation and detection writing |
| GTFOBins | gtfobins.github.io | Unix binaries that bypass local restrictions | Linux privesc after LinPEAS leads |
| MITRE ATT&CK | attack.mitre.org | Adversary tactics and techniques knowledge base | Naming techniques in reports, planning emulation |
| ired.team | www.ired.team | Red team technique notes with working detail | AD and Windows tradecraft depth |
| SpecterOps blog | specterops.io/blog | BloodHound and AD research from the source | Staying current on AD attack paths |
| Assetnote blog and wordlists | www.assetnote.io/resources | API discovery research, best-in-class wordlists | kiterunner fuel and methodology |
| disclosed HackerOne reports | hackerone.com/hacktivity | Real paid findings with full write-ups | Learning what actually pays before hunting it |

Ghi chu: ba tab mo thuong truc khi lam viec la HackTricks, PayloadsAllTheThings va WSTG. Con lai tra khi can.

## 3. Practice labs, legal and free or cheap

### Run locally through Wand lab manager (Docker)

| Lab | Repo | Trains | Notes |
|---|---|---|---|
| OWASP Juice Shop | github.com/juice-shop/juice-shop | Full OWASP Top 10 in a modern Node app, gamified scoreboard | docker run -p 3000:3000 bkimminich/juice-shop |
| OWASP crAPI | github.com/OWASP/crAPI | API Top 10: BOLA, broken auth, mass assignment | Closest to Danny's daily bounty work |
| VAmPI | github.com/erev0s/VAmPI | Vulnerable REST API with Postman collection | Small, fast to reset |
| DVGA | github.com/dolevf/Damn-Vulnerable-GraphQL-Application | GraphQL attacks end to end | Pair with graphql-cop and clairvoyance |
| DVWA | github.com/digininja/DVWA | Classic injection and file upload basics | Old but still the fastest demo target |
| WebGoat | github.com/WebGoat/WebGoat | Guided lessons per vulnerability class | Teaching format, good for structured gaps |
| Vulhub | github.com/vulhub/vulhub | Pre-built Docker environments for real CVEs | Reproduce a CVE the week it drops |
| awesome-vulnerable-apps | github.com/vavkamil/awesome-vulnerable-apps | Curated index of vulnerable-by-design apps | Shopping list when a new stack needs a lab |

### AD lab builders

| Lab | Repo | Trains | Notes |
|---|---|---|---|
| GOAD | github.com/Orange-Cyberdefense/GOAD | Full AD attack chains: Kerberoast, ACL abuse, AD CS, DCSync | 5 VMs, 2 forests, 3 domains; GOAD-Light and Mini sizes exist. Isolated network only |
| BadBlood | github.com/davidprowe/BadBlood | Fills a domain with realistic misconfigured objects | BloodHound practice data at scale |
| DetectionLab | github.com/clong/DetectionLab | AD lab with logging and detection tooling pre-wired | Purple team: attack and see the telemetry |

### Platforms

| Platform | Cost | Best for | Honest note |
|---|---|---|---|
| PortSwigger Web Security Academy | Free, everything | Web vuln classes with 270+ interactive labs | Best free web training that exists; finish the access control and API tracks first |
| TryHackMe | Free tier real, Premium about $126/year | Guided paths, AD rooms, beginner to intermediate | Most guided; free tier alone covers months |
| Hack The Box | Free tier limited, paid tiers above | Realistic machines, Academy modules, CPTS path | Reputation signal with hiring managers |
| picoCTF | Free | CTF fundamentals across categories | Light, good warm-up, not engagement training |
| OverTheWire | Free | Linux command line wargames | Bandit first if shell fluency ever feels rusty |
| Root Me | Free | Hundreds of challenges by category | Deep bench for specific techniques |

## 4. Learning path from where Danny stands

Current level, stated plainly: strong web/API bounty instincts (BOLA/IDOR, access control matrices, automation), Inspecto as a force multiplier, thin on internal network, AD, cloud identity, and formal reporting. The path below spends effort where the gap is.

### Phase 1 - Web and API mastery (weeks, mostly free)
- Milestone: finish PortSwigger Academy access control, authentication, SSRF, and API testing tracks; solve crAPI BOLA chain end to end in a Wand lab.
- Milestone: every bounty lane runs the Wand recon chain subfinder, dnsx, httpx, katana, nuclei with rate caps and JSON findings.
- Resources: PortSwigger Academy, WSTG, crAPI, PayloadsAllTheThings.
- Done when: a new program goes from scope sheet to endpoint map without manual clicking.

### Phase 2 - Internal network and AD (the big unlock)
- Milestone: build GOAD-Light in Wand lab manager on an isolated network; complete enumeration, AS-REP roasting, Kerberoasting, ACL abuse, BloodHound path to Domain Admin, DCSync, in the lab only.
- Milestone: hashcat cracking workflow on host GPU for Kerberoast and NetNTLMv2 lab hashes.
- Resources: GOAD, HackTricks AD section, ired.team, SpecterOps blog, TryHackMe AD rooms.
- Done when: given a lab domain and one low-privilege user, Danny reaches Domain Admin and can explain each step and its detection.

### Phase 3 - Cloud identity
- Milestone: Prowler and ScoutSuite audit of Danny's own cloud accounts; read every finding, fix the real ones.
- Milestone: Pacu modules in a throwaway AWS account Danny owns; HackTricks Cloud IAM escalation paths understood.
- Resources: Prowler, ScoutSuite, Pacu, HackTricks Cloud.
- Done when: a client cloud audit is a sellable SecuScan add-on with a report template.

### Phase 4 - Adversary emulation and detection
- Milestone: CALDERA operation against the GOAD lab mapped to ATT&CK; Atomic Red Team tests run and detections written for each.
- Milestone: Sliver C2 lab operation with proper operator notes and timeline.
- Resources: CALDERA, Atomic Red Team, Sliver, MITRE ATT&CK, DetectionLab.
- Done when: Danny can run a purple-team exercise and hand the blue side a detection list, not just a flag.

### Phase 5 - Professional practice
- Milestone: SysReptor report template in Inspecto green/black; one full mock engagement report from a lab, executive summary to remediation.
- Milestone: rules-of-engagement and scope templates reused across bounty, Tier A, and client work.
- Resources: SysReptor, Ghostwriter, WSTG reporting guidance.
- Done when: reporting time per engagement drops under a third of testing time.

## 5. Communities and certifications, honest cost and benefit

### Communities worth Danny's time
- OWASP chapters and OWASP Slack: free, methodology source, credible network.
- HackerOne and Intigriti researcher communities: already home turf; disclosed reports teach more than courses.
- SpecterOps and BloodHound community: AD research frontier, free blog and tooling.
- ProjectDiscovery community: nuclei template authors; contributing a template is reputation that compounds.
- Vietnam security community: WhiteHat and local meetups in Hanoi for client network; verify current activity before investing time.
- DEF CON and local DEF CON Groups: talks free on YouTube after the event; attend only if travel is already happening.

### Certifications, free-first verdict

| Cert | Approx. cost (2026, verify before buying) | Format | Verdict for Danny |
|---|---|---|---|
| PNPT (TCM Security) | about $499 with training | 5-day practical, report, live debrief | Best value first cert; mirrors real consulting, AD heavy |
| CPTS (Hack The Box) | about $490 tier with Academy | 10-day practical plus client report | Most rigorous for the money; growing recognition |
| CRTP (Altered Security) | about $249 to $499 | 24-hour AD lab plus report | Cheap AD proof after GOAD phase |
| CRTO (Zero-Point Security) | about 365 GBP course | Hands-on red team exam | Red team tradecraft and C2; take after Phase 4 |
| OSCP (OffSec) | from about $1,749 with course | 23h45m proctored lab plus report | Strongest HR filter, worst value; buy only when a job or client demands the letters |
| eJPT (INE) | about $249 | Beginner practical | Skip; Danny is past this level |
| Security+ and other MCQ certs | about $400 | Multiple choice | Skip for offensive goals; proves vocabulary, not skill |

Rule: no cert before the matching lab phase is done. A cert bought to force learning usually expires unlearned; a cert bought to prove existing skill pays back.

## 6. Top 10 to integrate into Inspecto Wand first

Ranked by value to Danny's current lanes, all scope-fenced profile friendly:

1. nuclei plus nuclei-templates - instant known-vuln coverage on every lane, JSONL findings, built-in rate limit.
2. subfinder, dnsx, httpx as one recon chain profile - scope sheet to live target map in one job.
3. katana - endpoint and parameter discovery that feeds BOLA matrices.
4. ffuf plus SecLists - content discovery standard, wordlists included in the same install recipe.
5. kiterunner - undocumented API routes, directly on Danny's highest-value surface.
6. dalfox - automated XSS leads with clean output for verification.
7. Arjun - hidden parameters, cheap requests, high surprise rate.
8. graphql-cop plus graphw00f - GraphQL posture in one pass per endpoint.
9. trufflehog plus gitleaks - verified leaked secrets are same-day reportable findings.
10. SysReptor plus reptor - findings land in a designed report without hand formatting; reporting stops being the bottleneck.

Next wave after these: Amass, naabu, interactsh, jwt_tool, testssl.sh, WPScan, Prowler, then the AD lab set (BloodHound, NetExec, Impacket, Certipy, hashcat) when GOAD-Light is standing.

## Self-critique

- Repo existence and purpose were verified through web search on 2026-12-13; star counts and exact last-commit dates were not individually checked, so maintenance notes rely on ecosystem signals such as recent releases mentioned in results.
- License fields marked verify are from memory of the projects and must be confirmed on the repo before any redistribution.
- Prices are 2026 ballparks from comparison sources, not vendor pages; confirm before buying.
- This list optimizes for Danny's web/API bounty plus client audit work. Wireless, mobile, hardware, and social engineering tooling are deliberately out of scope until a lane demands them.
