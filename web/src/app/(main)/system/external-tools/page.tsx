"use client";

import * as React from "react";
import Link from "next/link";
import { toast } from "sonner";

import { CheckIcon, ExternalLinkIcon, FolderOpenIcon, Loader2Icon, Trash2Icon, InfoIcon, ArrowRightIcon, DownloadIcon, TerminalIcon, ShieldIcon, SearchIcon, CodeIcon, GlobeIcon, KeyIcon, WrenchIcon, ZapIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Separator } from "@/components/ui/separator";
import { api } from "@/lib/api";
import type { Agent, Tool } from "@/lib/types";
import { cn } from "@/lib/utils";

// Common external tools - metadata only with documentation
const COMMON_TOOLS = [
  {
    key: "msfconsole",
    displayName: "Metasploit Framework",
    description: "Penetration testing framework with exploit development, payload generation, and post-exploitation modules",
    defaultArgs: "-q",
    category: "Exploitation",
    icon: ShieldIcon,
    documentation: {
      what: "The Metasploit Framework (msfconsole) is the world's most used penetration testing framework. It provides a comprehensive suite of tools for exploit development, vulnerability validation, payload generation, and post-exploitation.",
      howItWorks: "msfconsole is the main command-line interface. It loads exploit modules, payloads, encoders, and auxiliary modules. You search for exploits (search), configure them (set), and run them (exploit/run). Sessions are managed interactively.",
      howToGet: "Download from metasploit.com or install via package manager. On Windows: use the Metasploit Framework installer (typically installs to C:\\metasploit-framework). On Linux: apt install metasploit-framework, snap install metasploit-framework, or use the rapid7 installer script. On macOS: brew install metasploit.",
      rootPathExamples: [
        "Windows: C:\\metasploit-framework",
        "Linux: /opt/metasploit-framework or /usr/share/metasploit-framework",
        "macOS: /opt/homebrew/Cellar/metasploit or /usr/local/Cellar/metasploit"
      ],
      executables: ["msfconsole", "msfvenom", "msfdb", "msfrpc", "msfupdate"],
      typicalUsage: "msfconsole -q (quiet mode), then use search exploit_name, set RHOSTS target, exploit"
    }
  },
  {
    key: "nmap",
    displayName: "Nmap",
    description: "Network exploration and security auditing - port scanning, service detection, OS fingerprinting",
    defaultArgs: "",
    category: "Reconnaissance",
    icon: SearchIcon,
    documentation: {
      what: "Nmap (Network Mapper) is the standard tool for network discovery and security auditing. It performs host discovery, port scanning, service version detection, OS fingerprinting, and scriptable vulnerability scanning.",
      howItWorks: "Nmap sends specially crafted packets to target hosts and analyzes responses. It supports TCP SYN scan (-sS), UDP scan (-sU), service detection (-sV), OS detection (-O), and NSE scripts (--script) for vulnerability detection.",
      howToGet: "Download from nmap.org. Windows: installer (C:\\Program Files\\Nmap). Linux: apt install nmap, yum install nmap, pacman -S nmap. macOS: brew install nmap. Also available via chocolatey (choco install nmap) and scoop (scoop install nmap).",
      rootPathExamples: [
        "Windows: C:\\Program Files\\Nmap",
        "Linux: /usr/bin (nmap binary) or /usr/share/nmap (scripts)",
        "macOS: /opt/homebrew/bin or /usr/local/bin"
      ],
      executables: ["nmap", "ncat", "nping", "ndiff"],
      typicalUsage: "nmap -sS -sV -O target, nmap --script vuln target, nmap -p- -T4 target"
    }
  },
  {
    key: "sqlmap",
    displayName: "sqlmap",
    description: "Automatic SQL injection and database takeover tool",
    defaultArgs: "",
    category: "Exploitation",
    icon: CodeIcon,
    documentation: {
      what: "sqlmap is an open-source penetration testing tool that automates the process of detecting and exploiting SQL injection flaws and taking over database servers.",
      howItWorks: "sqlmap sends SQL injection payloads to vulnerable parameters and uses boolean-based, time-based, error-based, UNION-based, and stacked queries techniques to extract data. It can fingerprint DBMS, enumerate databases/tables/columns, dump data, and execute OS commands.",
      howToGet: "Download from sqlmap.org (GitHub: sqlmapproject/sqlmap). Requires Python 3. Windows: clone repo to C:\\tools\\sqlmap. Linux: apt install sqlmap, or git clone https://github.com/sqlmapproject/sqlmap.git. macOS: brew install sqlmap, or git clone.",
      rootPathExamples: [
        "Windows: C:\\tools\\sqlmap (contains sqlmap.py)",
        "Linux: /opt/sqlmap or /usr/share/sqlmap",
        "macOS: /opt/sqlmap or /usr/local/opt/sqlmap"
      ],
      executables: ["sqlmap.py"],
      typicalUsage: "python3 sqlmap.py -u \"http://target/page?id=1\" --dbs, python3 sqlmap.py -r request.txt --dump"
    }
  },
  {
    key: "ffuf",
    displayName: "ffuf",
    description: "Fast web fuzzer for directory/file discovery, parameter fuzzing, and virtual host enumeration",
    defaultArgs: "",
    category: "Reconnaissance",
    icon: ZapIcon,
    documentation: {
      what: "ffuf (Fuzz Faster U Fool) is a fast web fuzzer written in Go. It's used for directory/file discovery, virtual host enumeration, parameter fuzzing, and finding hidden endpoints.",
      howItWorks: "ffuf sends HTTP requests with wordlist substitutions (FUZZ keyword) and filters responses by status code, size, lines, words, or regex. Supports recursion, rate limiting, custom headers, and multiple output formats.",
      howToGet: "Download from github.com/ffuf/ffuf. Windows: download binary to C:\\tools\\ffuf. Linux: go install github.com/ffuf/v2@latest, or apt install ffuf. macOS: brew install ffuf. Also available via snap and docker.",
      rootPathExamples: [
        "Windows: C:\\tools\\ffuf (contains ffuf.exe)",
        "Linux: /usr/bin/ffuf or ~/go/bin/ffuf",
        "macOS: /opt/homebrew/bin/ffuf or ~/go/bin/ffuf"
      ],
      executables: ["ffuf"],
      typicalUsage: "ffuf -u http://target/FUZZ -w wordlist.txt, ffuf -u http://FUZZ.target -w subdomains.txt -H \"Host: FUZZ.target\""
    }
  },
  {
    key: "nuclei",
    displayName: "Nuclei",
    description: "Vulnerability scanner based on templates - CVE, misconfiguration, exposure, token detection",
    defaultArgs: "",
    category: "Scanning",
    icon: ShieldIcon,
    documentation: {
      what: "Nuclei is a fast, template-based vulnerability scanner. It uses YAML templates to detect CVEs, misconfigurations, exposed panels, technology fingerprints, and security issues across web apps, networks, DNS, and more.",
      howItWorks: "Nuclei loads templates (YAML) that define requests, matchers, and extractors. It executes templates against targets in parallel. Templates are maintained by the community (projectdiscovery/nuclei-templates) and updated frequently.",
      howToGet: "Download from github.com/projectdiscovery/nuclei. Windows: download binary to C:\\tools\\nuclei. Linux: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest. macOS: brew install nuclei. Also: nuclei -update-templates to fetch latest templates.",
      rootPathExamples: [
        "Windows: C:\\tools\\nuclei (contains nuclei.exe)",
        "Linux: /usr/bin/nuclei or ~/go/bin/nuclei",
        "macOS: /opt/homebrew/bin/nuclei or ~/go/bin/nuclei"
      ],
      executables: ["nuclei"],
      typicalUsage: "nuclei -u http://target -t cves/, nuclei -l targets.txt -t vulnerabilities/ -o results.json"
    }
  },
  {
    key: "gobuster",
    displayName: "Gobuster",
    description: "Directory/file & DNS busting tool written in Go",
    defaultArgs: "",
    category: "Reconnaissance",
    icon: SearchIcon,
    documentation: {
      what: "Gobuster is a tool for brute-forcing URIs (directories/files), DNS subdomains, and virtual host names. It's fast, written in Go, and supports various output formats.",
      howItWorks: "Gobuster uses wordlists to brute-force directories/files (dir mode), DNS subdomains (dns mode), or virtual hosts (vhost mode). It filters by status codes, response size, and supports custom headers and extensions.",
      howToGet: "Download from github.com/OJ/gobuster. Windows: download binary to C:\\tools\\gobuster. Linux: go install github.com/OJ/gobuster/v3@latest, or apt install gobuster. macOS: brew install gobuster.",
      rootPathExamples: [
        "Windows: C:\\tools\\gobuster (contains gobuster.exe)",
        "Linux: /usr/bin/gobuster or ~/go/bin/gobuster",
        "macOS: /opt/homebrew/bin/gobuster or ~/go/bin/gobuster"
      ],
      executables: ["gobuster"],
      typicalUsage: "gobuster dir -u http://target -w wordlist.txt, gobuster dns -d target.com -w subdomains.txt, gobuster vhost -u http://target -w vhosts.txt"
    }
  },
  {
    key: "hydra",
    displayName: "Hydra",
    description: "Parallelized login cracker for numerous protocols (SSH, FTP, HTTP, SMB, RDP, databases, etc.)",
    defaultArgs: "",
    category: "Credential Attacks",
    icon: KeyIcon,
    documentation: {
      what: "Hydra (THC-Hydra) is a fast, parallelized network login cracker. It supports 50+ protocols including SSH, FTP, HTTP/HTTPS, SMB, RDP, MySQL, PostgreSQL, MSSQL, Oracle, Redis, and more.",
      howItWorks: "Hydra performs dictionary/brute-force attacks against login services. It uses username/password wordlists, supports username enumeration, and can resume interrupted attacks. Module-based architecture for each protocol.",
      howToGet: "Download from github.com/vanhauser-thc/thc-hydra. Windows: compile from source or use WSL. Linux: apt install hydra, yum install hydra, pacman -S hydra. macOS: brew install hydra. Requires OpenSSL, libssh, libpq, etc. for full protocol support.",
      rootPathExamples: [
        "Windows: C:\\tools\\hydra (contains hydra.exe, compiled)",
        "Linux: /usr/bin/hydra",
        "macOS: /opt/homebrew/bin/hydra or /usr/local/bin/hydra"
      ],
      executables: ["hydra"],
      typicalUsage: "hydra -L users.txt -P pass.txt ssh://target, hydra -l admin -P pass.txt http-post-form \"/login:user=^USER^&pass=^PASS^:F=incorrect\""
    }
  },
  {
    key: "john",
    displayName: "John the Ripper",
    description: "Password cracker for hash cracking (Unix, Windows, web apps, archives, documents, etc.)",
    defaultArgs: "",
    category: "Credential Attacks",
    icon: KeyIcon,
    documentation: {
      what: "John the Ripper (JtR) is a fast password cracker. It supports hundreds of hash types (Unix crypt, MD5, SHA, Windows LM/NTLM, Kerberos, MySQL, PostgreSQL, PDF, ZIP, RAR, 7z, Office documents, etc.) and multiple attack modes.",
      howItWorks: "JtR uses wordlist, incremental, Markov, and hybrid modes. It can auto-detect hash formats, use rules for mangling, and distribute cracking across multiple cores/nodes. Jumbo version adds more formats.",
      howToGet: "Download from openwall.com/john. Windows: download binary to C:\\tools\\john\\run. Linux: apt install john, or compile jumbo from github.com/openwall/john. macOS: brew install john-jumbo. The 'run' directory contains john executable and config.",
      rootPathExamples: [
        "Windows: C:\\tools\\john\\run (contains john.exe)",
        "Linux: /usr/bin/john or /opt/john/run",
        "macOS: /opt/homebrew/bin/john or /usr/local/bin/john"
      ],
      executables: ["john", "unshadow", "unafs", "unique", "mailer"],
      typicalUsage: "john --wordlist=rockyou.txt hashes.txt, john --format=NT hashes.txt, john --incremental hashes.txt"
    }
  },
  {
    key: "hashcat",
    displayName: "Hashcat",
    description: "Advanced password recovery - GPU-accelerated hash cracking for 300+ hash types",
    defaultArgs: "",
    category: "Credential Attacks",
    icon: ZapIcon,
    documentation: {
      what: "Hashcat is the world's fastest password recovery tool. It uses GPU acceleration (OpenCL/CUDA) to crack 300+ hash types including MD5, SHA1/256/512, NTLM, WPA/WPA2, Kerberos, bcrypt, scrypt, Argon2, and many more.",
      howItWorks: "Hashcat uses attack modes: straight (dictionary), combination, brute-force, hybrid, rule-based, and toggle-case. It supports distributed cracking, brain server for session management, and optimized kernels per hash type.",
      howToGet: "Download from hashcat.net/hashcat. Windows: download binary to C:\\tools\\hashcat. Linux: download from website or apt install hashcat (may be old). Requires GPU drivers (NVIDIA CUDA / AMD ROCm) and OpenCL/ICD loaders. macOS: limited support (CPU only via POCL).",
      rootPathExamples: [
        "Windows: C:\\tools\\hashcat (contains hashcat.exe)",
        "Linux: /usr/bin/hashcat or /opt/hashcat",
        "macOS: /opt/hashcat (CPU only)"
      ],
      executables: ["hashcat", "hashcat-cli"],
      typicalUsage: "hashcat -m 1000 -a 0 hashes.txt rockyou.txt, hashcat -m 2500 -a 3 hccapx ?d?d?d?d?d?d?d?d"
    }
  },
  {
    key: "burpsuite",
    displayName: "Burp Suite",
    description: "Web application security testing platform - proxy, scanner, intruder, repeater, sequencer",
    defaultArgs: "",
    category: "Web Testing",
    icon: GlobeIcon,
    documentation: {
      what: "Burp Suite is the leading web application security testing toolkit. It includes an intercepting proxy, automated scanner (Pro), Intruder (fuzzing), Repeater (manual request editing), Sequencer (token analysis), Decoder, Comparer, and Extender (extensions).",
      howItWorks: "Burp acts as a man-in-the-middle proxy between browser and target. All traffic passes through for inspection/modification. Scanner crawls and audits for vulnerabilities. Extensions add custom functionality via Java/Python/Burp APIs.",
      howToGet: "Download from portswigger.net/burp. Community Edition (free) and Professional (paid). Windows: installer (C:\\Program Files\\BurpSuiteCommunity). Linux: .sh installer or flatpak. macOS: .dmg installer. Requires Java 17+.",
      rootPathExamples: [
        "Windows: C:\\Program Files\\BurpSuiteCommunity",
        "Linux: /opt/BurpSuiteCommunity or ~/BurpSuiteCommunity",
        "macOS: /Applications/BurpSuiteCommunity.app"
      ],
      executables: ["BurpSuiteCommunity", "burpsuite"],
      typicalUsage: "Launch GUI, configure browser proxy to 127.0.0.1:8080, use Proxy → Intercept, Scanner (Pro), Intruder for fuzzing"
    }
  },
  {
    key: "zap",
    displayName: "OWASP ZAP",
    description: "Open-source web application security scanner - proxy, active/passive scan, fuzzer, API",
    defaultArgs: "",
    category: "Web Testing",
    icon: GlobeIcon,
    documentation: {
      what: "OWASP ZAP (Zed Attack Proxy) is a free, open-source web app scanner. It includes an intercepting proxy, automated scanner, active/passive scanning, fuzzer, forced browsing, spider/AJAX spider, WebSocket support, and REST API for automation.",
      howItWorks: "ZAP proxies traffic for manual testing and automated scanning. Active scanner injects payloads to find vulnerabilities. Passive scanner analyzes responses for issues. Can run headless via CLI for CI/CD integration.",
      howToGet: "Download from zaproxy.org. Windows: installer (C:\\Program Files\\ZAP). Linux: apt install zaproxy, snap install zaproxy, or .sh installer. macOS: .dmg installer or brew install --cask owasp-zap. Requires Java 17+.",
      rootPathExamples: [
        "Windows: C:\\Program Files\\ZAP",
        "Linux: /opt/zaproxy or /usr/share/zaproxy",
        "macOS: /Applications/OWASP ZAP.app"
      ],
      executables: ["zap.sh", "zap.bat", "zaproxy"],
      typicalUsage: "zap.sh -daemon -port 8080 -host 0.0.0.0 -config api.disablekey=true, then use REST API or GUI"
    }
  },
  {
    key: "python3",
    displayName: "Python 3",
    description: "Python interpreter for running scripts, tools, and exploit code",
    defaultArgs: "",
    category: "Scripting",
    icon: CodeIcon,
    documentation: {
      what: "Python 3 is the standard interpreter for Python scripts. Most security tools (sqlmap, nuclei templates, custom exploits, Impacket, pwntools) are written in Python. Having Python in PATH enables running .py scripts directly.",
      howItWorks: "python3 executes .py files. It includes pip for package management. Security tools often require specific packages (requests, beautifulsoul4, pwntools, impacket, etc.) installed via pip.",
      howToGet: "Download from python.org. Windows: installer (C:\\Python312, C:\\Python311). Check 'Add to PATH'. Linux: apt install python3 python3-pip. macOS: brew install python3. Also available via chocolatey, scoop, pyenv, conda.",
      rootPathExamples: [
        "Windows: C:\\Python312 or C:\\Python311",
        "Linux: /usr/bin (python3 binary)",
        "macOS: /opt/homebrew/bin or /usr/local/bin"
      ],
      executables: ["python3", "python", "pip3", "pip"],
      typicalUsage: "python3 script.py, python3 -m pip install package, python3 -c \"import os; os.system('cmd')\""
    }
  },
  {
    key: "bash",
    displayName: "Bash",
    description: "Bourne Again Shell - Unix shell for command execution and scripting",
    defaultArgs: "",
    category: "Scripting",
    icon: TerminalIcon,
    documentation: {
      what: "Bash (Bourne Again Shell) is the default shell on most Linux/macOS systems. It provides command-line editing, job control, shell functions, aliases, and scripting capabilities. On Windows, it's available via Git for Windows, WSL, or MSYS2.",
      howItWorks: "Bash executes commands interactively or from scripts (.sh). It supports pipelines, redirection, variables, conditionals, loops, and functions. Many security tools are Bash scripts or work best in Bash.",
      howToGet: "Windows: Git for Windows (C:\\Program Files\\Git\\bin\\bash.exe), WSL (Ubuntu/Debian), MSYS2 (C:\\msys64\\usr\\bin\\bash.exe), Cygwin. Linux: /bin/bash (default). macOS: /bin/bash (system) or /opt/homebrew/bin/bash (Homebrew, newer version).",
      rootPathExamples: [
        "Windows: C:\\Program Files\\Git\\bin or C:\\msys64\\usr\\bin",
        "Linux: /bin",
        "macOS: /bin or /opt/homebrew/bin"
      ],
      executables: ["bash", "sh"],
      typicalUsage: "bash script.sh, bash -c 'command', echo 'cmd' | bash"
    }
  },
  {
    key: "powershell",
    displayName: "PowerShell",
    description: "PowerShell Core (cross-platform) - object-oriented shell and scripting language",
    defaultArgs: "",
    category: "Scripting",
    icon: TerminalIcon,
    documentation: {
      what: "PowerShell (Core / 7+) is a cross-platform task automation framework. It uses .NET objects (not text) for pipeline, enabling powerful data manipulation. Includes remoting, DSC, module system, and access to .NET Framework / .NET Core APIs.",
      howItWorks: "PowerShell commands (cmdlets) follow Verb-Noun syntax (Get-Process, Invoke-WebRequest). Objects flow through pipelines. Scripts (.ps1) can use .NET classes directly. PowerShell Remoting enables remote administration.",
      howToGet: "Download from github.com/PowerShell/PowerShell. Windows: MSI installer (C:\\Program Files\\PowerShell\\7). Linux: snap install powershell --classic, or Microsoft repo (apt/yum). macOS: brew install --cask powershell, or .pkg installer. Also available via chocolatey, winget.",
      rootPathExamples: [
        "Windows: C:\\Program Files\\PowerShell\\7",
        "Linux: /opt/microsoft/powershell/7 or /usr/bin/pwsh",
        "macOS: /usr/local/microsoft/powershell/7 or /opt/homebrew/bin/pwsh"
      ],
      executables: ["pwsh", "powershell"],
      typicalUsage: "pwsh -Command 'Get-Process', pwsh -File script.ps1, Invoke-WebRequest -Uri url"
    }
  },
] as const;

type CommonTool = typeof COMMON_TOOLS[number];
type RegisteredTool = {
  id: number;
  key: string;
  description: string;
  rootPath: string;
  agents: string[];
  enabled: boolean;
};

export default function ExternalToolsPage() {
  const [registered, setRegistered] = React.useState<RegisteredTool[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [registering, setRegistering] = React.useState<string | null>(null);
  const [showManual, setShowManual] = React.useState(false);
  const [showToolInfo, setShowToolInfo] = React.useState<CommonTool | null>(null);
  const [manualKey, setManualKey] = React.useState("");
  const [manualRootPath, setManualRootPath] = React.useState("");
  const [manualDesc, setManualDesc] = React.useState("");
  const [manualArgs, setManualArgs] = React.useState("");
  const [manualAgents, setManualAgents] = React.useState<string[]>([]);

  // Load registered tools and agents on mount
  React.useEffect(() => {
    try {
      loadRegistered();
      loadAgents();
    } catch (e) {
      console.error("[external-tools] mount error:", e);
    }
  }, []);

  async function loadRegistered() {
    try {
      const tools = await api.tools();
      // Include kind=shell external tools and built-in exploit tools with a configured root_path
      const shellTools = tools.filter((t) => t.kind === "shell" || Boolean(t.exec?.root_path));
      setRegistered(shellTools.map((t) => ({
        id: parseInt(t.key.replace(/\D/g, "") || "0"),
        key: t.key,
        description: t.description,
        rootPath: String(t.exec?.root_path ?? ""),
        agents: t.agents,
        enabled: t.enabled,
      })));
    } catch (e) {
      const msg = (e as Error).message;
      if (!msg.includes("401") && !msg.includes("Unauthorized")) {
        toast.error("Failed to load registered tools: " + msg);
      }
      console.error("[external-tools] loadRegistered error:", e);
    }
  }

  async function loadAgents() {
    try {
      const list = await api.agents();
      setAgents(list.filter((a) => a.enabled));
    } catch (e) {
      const msg = (e as Error).message;
      if (!msg.includes("401") && !msg.includes("Unauthorized")) {
        toast.error("Failed to load agents: " + msg);
      }
      console.error("[external-tools] loadAgents error:", e);
    }
  }

  function toggleAgent(key: string) {
    setManualAgents((prev) => prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]);
  }

  async function registerManual() {
    if (!manualKey || !manualRootPath) {
      toast.error("Tool key and root path are required");
      return;
    }
    setRegistering("manual");
    try {
      await api.createExternalTool({
        key: manualKey,
        path: manualRootPath, // Now sending root path
        description: manualDesc,
        default_args: manualArgs,
        agents: manualAgents,
      });
      toast.success(`${manualKey} registered`);
      loadRegistered();
      setShowManual(false);
      setManualKey("");
      setManualRootPath("");
      setManualDesc("");
      setManualArgs("");
      setManualAgents([]);
    } catch (e) {
      const msg = (e as Error).message;
      if (!msg.includes("401") && !msg.includes("Unauthorized")) {
        toast.error("Registration failed: " + msg);
      }
      console.error("[external-tools] registerManual error:", e);
    } finally {
      setRegistering(null);
    }
  }

  async function unregisterTool(key: string) {
    if (!confirm(`Unregister ${key}?`)) return;
    try {
      await api.deleteExternalTool(key);
      toast.success(`${key} unregistered`);
      loadRegistered();
    } catch (e) {
      const msg = (e as Error).message;
      if (!msg.includes("401") && !msg.includes("Unauthorized")) {
        toast.error("Unregister failed: " + msg);
      }
      console.error("[external-tools] unregisterTool error:", e);
    }
  }

  function openToolInfo(tool: CommonTool) {
    setShowToolInfo(tool);
  }

  function openConfigureTool(tool: CommonTool) {
    const existing = registered.find((r) => r.key === tool.key);
    setManualKey(tool.key);
    setManualRootPath(existing?.rootPath ?? "");
    setManualDesc(existing?.description ?? tool.description);
    setManualArgs(tool.defaultArgs ?? "");
    setManualAgents(
      existing?.agents?.length
        ? existing.agents
        : agents.filter((a) => ["pentest", "ronin", "worker"].includes(a.key)).map((a) => a.key),
    );
    setShowManual(true);
  }

  const categories = [...new Set(COMMON_TOOLS.map((t) => t.category))].sort();

  return (
    <div className="flex flex-col h-full">
      <header className="sticky top-0 z-10 flex flex-col gap-3 border-b bg-background/95 px-4 py-3 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold">External Tools</h1>
            <p className="text-sm text-muted-foreground">
              Register external CLI tools so agents can discover and use them via Interactive Shell.
              Enter the <strong>root installation directory</strong> (not the executable) — the agent will discover the executable.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Dialog open={showManual} onOpenChange={setShowManual}>
              <DialogTrigger asChild>
                <Button variant="outline" size="sm">
                  <FolderOpenIcon className="mr-1.5 h-3.5 w-3.5" />
                  Add Manually
                </Button>
              </DialogTrigger>
              <DialogContent className="sm:max-w-2xl">
                <DialogHeader>
                  <DialogTitle>Register External Tool Manually</DialogTitle>
                  <DialogDescription>
                    Add a tool that is not in the common list or specify a custom root path.
                    Enter the <strong>root installation directory</strong> (e.g., <code>C:\tools\sqlmap</code> or <code>/opt/nuclei</code>),
                    not the executable file.
                  </DialogDescription>
                </DialogHeader>
                <div className="grid gap-4 py-4">
                  <div className="grid gap-1.5">
                    <Label htmlFor="ext-key">Tool Key (unique, lowercase)</Label>
                    <Input id="ext-key" placeholder="e.g., mytool" value={manualKey} onChange={(e) => setManualKey(e.target.value.toLowerCase().replace(/[^a-z0-9_-]/g, ""))} />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="ext-root-path">Root Installation Directory</Label>
                    <Input id="ext-root-path" placeholder="C:\\tools\\mytool or /opt/mytool" value={manualRootPath} onChange={(e) => setManualRootPath(e.target.value)} />
                    <p className="text-xs text-muted-foreground">Enter the root folder containing the tool (e.g., C:\tools\sqlmap, not C:\tools\sqlmap\sqlmap.py)</p>
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="ext-desc">Description</Label>
                    <Input id="ext-desc" placeholder="What this tool does" value={manualDesc} onChange={(e) => setManualDesc(e.target.value)} />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="ext-args">Default Arguments (optional)</Label>
                    <Input id="ext-args" placeholder="-q (for msfconsole)" value={manualArgs} onChange={(e) => setManualArgs(e.target.value)} />
                  </div>
                  <div className="grid gap-1.5">
                    <Label>Bind to Agents (interactive shell enabled)</Label>
                    <div className="flex flex-wrap gap-2">
                      {agents.map((a) => (
                        <label key={a.key} className="flex items-center gap-1.5 rounded-md border p-2 text-sm">
                          <Checkbox checked={manualAgents.includes(a.key)} onCheckedChange={() => toggleAgent(a.key)} />
                          {a.name}
                        </label>
                      ))}
                    </div>
                  </div>
                </div>
                <DialogFooter>
                  <Button variant="outline" onClick={() => setShowManual(false)}>Cancel</Button>
                  <Button onClick={registerManual} disabled={registering === "manual" || !manualKey || !manualRootPath}>
                    {registering === "manual" ? <Loader2Icon className="mr-1.5 h-3.5 w-3.5 animate-spin" /> : null}
                    Register
                  </Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
          </div>
        </div>
      </header>

      {/* Common Tools List */}
      <div className="flex-1 overflow-auto p-4 lg:p-6">
        <Tabs defaultValue="all" className="w-full">
          <TabsList className="grid w-full grid-cols-[repeat(auto-fit,minmax(120px,1fr))]">
            <TabsTrigger value="all">All ({COMMON_TOOLS.length})</TabsTrigger>
            {categories.map((cat) => (
              <TabsTrigger key={cat} value={cat}>{cat} ({COMMON_TOOLS.filter(t => t.category === cat).length})</TabsTrigger>
            ))}
          </TabsList>
          <TabsContent value="all" className="mt-4">
            <ToolList tools={COMMON_TOOLS} filterCategory={null} onToolInfo={openToolInfo} onConfigure={openConfigureTool} />
          </TabsContent>
          {categories.map((cat) => (
            <TabsContent key={cat} value={cat} className="mt-4">
              <ToolList tools={COMMON_TOOLS} filterCategory={cat} onToolInfo={openToolInfo} onConfigure={openConfigureTool} />
            </TabsContent>
          ))}
        </Tabs>

        {/* Registered Tools */}
        <Card className="mt-4">
          <CardHeader>
            <CardTitle>Registered External Tools</CardTitle>
            <CardDescription>Tools available to agents via Bash hints. Bound agents will see these in their environment.</CardDescription>
          </CardHeader>
          <CardContent>
            {registered.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-4 py-12 text-center text-muted-foreground">
                <ExternalLinkIcon className="h-12 w-12 opacity-30" />
                <p>No external tools registered yet.</p>
                <p className="text-sm">Add tools manually using the buttons above.</p>
              </div>
            ) : (
              <Table className="w-full">
                <TableHeader>
                  <TableRow>
                    <TableHead>Tool</TableHead>
                    <TableHead>Root Path</TableHead>
                    <TableHead>Description</TableHead>
                    <TableHead className="w-[200px]">Bound Agents</TableHead>
                    <TableHead className="w-[100px]">Status</TableHead>
                    <TableHead className="w-[100px]">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {registered.map((tool) => (
                    <TableRow key={tool.key}>
                      <TableCell className="font-medium font-mono text-sm">{tool.key}</TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground max-w-[240px] truncate" title={tool.rootPath}>{tool.rootPath || "—"}</TableCell>
                      <TableCell className="text-sm text-muted-foreground max-w-[300px] truncate">{tool.description}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {tool.agents.map((a) => (
                            <Badge key={a} variant="outline" className="text-xs">{a}</Badge>
                          ))}
                        </div>
                      </TableCell>
                      <TableCell>
                        {tool.enabled ? (
                          <Badge variant="default" className="bg-emerald-500/15 text-emerald-600 border-emerald-500/30">Enabled</Badge>
                        ) : (
                          <Badge variant="secondary">Disabled</Badge>
                        )}
                      </TableCell>
                      <TableCell>
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button variant="ghost" size="icon">
                              <Trash2Icon className="h-4 w-4" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            <DropdownMenuItem onClick={() => unregisterTool(tool.key)} className="text-destructive">
                              <Trash2Icon className="mr-1.5 h-3.5 w-3.5" />
                              Unregister
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        {/* How it works */}
        <Card className="mt-4 border-primary/20">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ExternalLinkIcon className="h-4 w-4 text-primary" />
              How It Works
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm text-muted-foreground">
            <div className="grid gap-2">
              <div className="flex items-start gap-2">
                <span className="shrink-0 text-primary font-mono">1.</span>
                <span>Click <strong>Add Manually</strong> for any tool you want to register.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="shrink-0 text-primary font-mono">2.</span>
                <span>Enter the tool key (e.g., <code>msfconsole</code>), <strong>root installation directory</strong> (e.g., <code>C:\tools\sqlmap</code>), and description.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="shrink-0 text-primary font-mono">3.</span>
                <span>Select which agents (with Interactive Shell enabled) should have access to this tool.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="shrink-0 text-primary font-mono">4.</span>
                <span>Agents with Interactive Shell enabled will see the tool in their Bash hints and can launch it via <code>shell_open</code>. The agent discovers the executable from the root path.</span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function ToolList({ tools, filterCategory, onToolInfo, onConfigure }: {
  tools: readonly typeof COMMON_TOOLS[number][];
  filterCategory: string | null;
  onToolInfo: (tool: typeof COMMON_TOOLS[number]) => void;
  onConfigure: (tool: typeof COMMON_TOOLS[number]) => void;
}) {
  const filtered = tools.filter((t) => filterCategory === null || t.category === filterCategory);
  if (filtered.length === 0) {
    return <div className="text-center text-muted-foreground py-8">No tools in this category</div>;
  }
  return (
    <div className="space-y-3">
      {filtered.map((tool) => (
        <div
          key={tool.key}
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-md border p-3 hover:bg-accent/50 transition-colors"
        >
          <div className="flex flex-col sm:flex-row sm:items-center gap-3 flex-1 min-w-0">
            <div className="flex items-center gap-2">
              <tool.icon className="h-5 w-5 text-primary" />
              <span className="font-medium">{tool.displayName}</span>
              <Badge variant="secondary" className="text-xs">{tool.category}</Badge>
            </div>
            <p className="text-sm text-muted-foreground">{tool.description}</p>
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground font-mono mt-1">
              <span>Executables: </span>
              <code className="bg-muted px-1 rounded">{tool.documentation.executables.join(", ")}</code>
            </div>
          </div>
          <div className="flex items-center gap-2 sm:ml-4">
            <Button
              variant="outline"
              size="sm"
              onClick={() => onConfigure(tool)}
            >
              <FolderOpenIcon className="mr-1.5 h-3.5 w-3.5" />
              Configure
            </Button>
            <Button
              variant="ghost"
              size="icon"
              onClick={() => onToolInfo(tool)}
              className="h-8 w-8"
            >
              <InfoIcon className="h-4 w-4" />
            </Button>
          </div>
        </div>
      ))}
    </div>
  );
}

// Tool Documentation Dialog
function ToolInfoDialog({ tool, open, onOpenChange }: { tool: CommonTool | null; open: boolean; onOpenChange: (open: boolean) => void }) {
  if (!tool) return null;

  const Icon = tool.icon;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl max-h-[80vh] overflow-y-auto">
        <DialogHeader>
          <div className="flex items-center gap-3">
            <Icon className="h-6 w-6 text-primary" />
            <div>
              <DialogTitle>{tool.displayName} (<code className="text-sm font-mono">{tool.key}</code>)</DialogTitle>
              <DialogDescription>{tool.description}</DialogDescription>
            </div>
          </div>
        </DialogHeader>
        <div className="grid gap-4 py-4">
          <div className="grid gap-1.5">
            <h4 className="font-medium flex items-center gap-2"><Icon className="h-4 w-4" /> What is it?</h4>
            <p className="text-sm text-muted-foreground">{tool.documentation.what}</p>
          </div>
          <Separator />
          <div className="grid gap-1.5">
            <h4 className="font-medium flex items-center gap-2"><WrenchIcon className="h-4 w-4" /> How it works</h4>
            <p className="text-sm text-muted-foreground">{tool.documentation.howItWorks}</p>
          </div>
          <Separator />
          <div className="grid gap-1.5">
            <h4 className="font-medium flex items-center gap-2"><DownloadIcon className="h-4 w-4" /> How to get / install</h4>
            <p className="text-sm text-muted-foreground">{tool.documentation.howToGet}</p>
          </div>
          <Separator />
          <div className="grid gap-1.5">
            <h4 className="font-medium flex items-center gap-2"><FolderOpenIcon className="h-4 w-4" /> Root path examples</h4>
            <ul className="text-sm text-muted-foreground space-y-1">
              {tool.documentation.rootPathExamples.map((ex, i) => (
                <li key={i} className="flex items-start gap-2">
                  <ArrowRightIcon className="h-3.5 w-3.5 shrink-0 mt-0.5 text-muted-foreground/50" />
                  <code className="bg-muted px-1.5 py-0.5 rounded">{ex}</code>
                </li>
              ))}
            </ul>
            <p className="text-xs text-muted-foreground/70">Enter the root directory (folder containing the tool), not the executable file.</p>
          </div>
          <Separator />
          <div className="grid gap-1.5">
            <h4 className="font-medium flex items-center gap-2"><TerminalIcon className="h-4 w-4" /> Typical usage</h4>
            <p className="text-sm text-muted-foreground font-mono bg-muted p-2 rounded">{tool.documentation.typicalUsage}</p>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>Close</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}