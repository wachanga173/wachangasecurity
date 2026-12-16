"use client";

import * as React from "react";
import { toast } from "sonner";

import { ChevronDownIcon, ChevronUpIcon, CheckIcon, RefreshCwIcon, SearchIcon, Trash2Icon, XIcon, ExternalLinkIcon, FolderOpenIcon, Loader2Icon } from "lucide-react";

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
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { api } from "@/lib/api";
import type { Agent, Tool } from "@/lib/types";
import { cn } from "@/lib/utils";

interface ToolListProps {
  tools: DiscoveredTool[];
  filterCategory: string | null;
  registering: string | null;
  onRegister: (tool: DiscoveredTool, path: string) => void;
}

function ToolList({ tools, filterCategory, registering, onRegister }: ToolListProps) {
  const filtered = tools.filter((t) => filterCategory === null || t.category === filterCategory);
  if (filtered.length === 0) {
    return <div className="text-center text-muted-foreground py-8">No tools in this category</div>;
  }
  return (
    <div className="space-y-3">
      {filtered.map((tool) => (
        <div
          key={tool.key}
          className={cn(
            "flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-md border p-3",
            tool.isRegistered && "bg-emerald-500/5 border-emerald-500/20"
          )}
        >
          <div className="flex flex-col sm:flex-row sm:items-center gap-3 flex-1 min-w-0">
            <div>
              <div className="flex items-center gap-2">
                <span className="font-medium">{tool.displayName}</span>
                <Badge variant="secondary" className="text-xs">{tool.category}</Badge>
                {tool.isRegistered && (
                  <Badge variant="default" className="text-xs">
                    <CheckIcon className="mr-1 h-2.5 w-2.5" /> Registered
                  </Badge>
                )}
              </div>
              <p className="text-sm text-muted-foreground">{tool.description}</p>
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground font-mono mt-1">
                {tool.foundPath && (
                  <>
                    <span>Found: </span>
                    <code className="bg-muted px-1 rounded">{tool.foundPath}</code>
                  </>
                )}
                {!tool.foundPath && tool.possiblePaths.length > 0 && (
                  <>
                    <span>Possible locations: </span>
                    <code className="bg-muted px-1 rounded">{tool.possiblePaths[0]}</code>
                    {tool.possiblePaths.length > 1 && <span> (+{tool.possiblePaths.length - 1} more)</span>}
                  </>
                )}
              </div>
            </div>
            <div className="flex items-center gap-2 sm:ml-4">
              {tool.isRegistered ? (
                <Button variant="outline" size="sm" asChild>
                  <ExternalLinkIcon className="mr-1.5 h-3.5 w-3.5" />
                  View in Tools
                </Button>
              ) : (
                <Button
                  size="sm"
                  onClick={() => onRegister(tool, tool.foundPath || tool.possiblePaths[0])}
                  disabled={registering === tool.key || !tool.foundPath && tool.possiblePaths.length === 0}
                >
                  {registering === tool.key ? (
                    <Loader2Icon className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <>
                      <CheckIcon className="mr-1.5 h-3.5 w-3.5" />
                      Register
                    </>
                  )}
                </Button>
              )}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

// Known external tools with their common install paths
const KNOWN_TOOLS: Record<string, {
  name: string;
  displayName: string;
  description: string;
  windowsPaths: string[];
  unixPaths: string[];
  defaultArgs?: string;
  category: string;
}> = {
  msfconsole: {
    name: "msfconsole",
    displayName: "Metasploit Framework",
    description: "Penetration testing framework",
    windowsPaths: [
      "C:\\metasploit-framework\\bin\\msfconsole.bat",
      "C:\\Program Files\\Metasploit Framework\\bin\\msfconsole.bat",
      "C:\\tools\\metasploit-framework\\bin\\msfconsole.bat",
    ],
    unixPaths: [
      "/opt/metasploit-framework/bin/msfconsole",
      "/usr/local/bin/msfconsole",
      "/usr/bin/msfconsole",
    ],
    defaultArgs: "-q",
    category: "Exploitation",
  },
  nmap: {
    name: "nmap",
    displayName: "Nmap",
    description: "Network exploration and security auditing",
    windowsPaths: [
      "C:\\Program Files (x86)\\Nmap\\nmap.exe",
      "C:\\Program Files\\Nmap\\nmap.exe",
      "C:\\tools\\nmap\\nmap.exe",
    ],
    unixPaths: [
      "/usr/bin/nmap",
      "/usr/local/bin/nmap",
      "/opt/homebrew/bin/nmap",
    ],
    category: "Reconnaissance",
  },
  sqlmap: {
    name: "sqlmap",
    displayName: "sqlmap",
    description: "Automatic SQL injection and database takeover",
    windowsPaths: [
      "C:\\Python312\\Scripts\\sqlmap.exe",
      "C:\\tools\\sqlmap\\sqlmap.py",
      "C:\\sqlmap\\sqlmap.py",
    ],
    unixPaths: [
      "/usr/bin/sqlmap",
      "/usr/local/bin/sqlmap",
      "/opt/sqlmap/sqlmap.py",
    ],
    category: "Exploitation",
  },
  ffuf: {
    name: "ffuf",
    displayName: "ffuf",
    description: "Fast web fuzzer",
    windowsPaths: [
      "C:\\tools\\ffuf\\ffuf.exe",
      "C:\\go\\bin\\ffuf.exe",
    ],
    unixPaths: [
      "/usr/bin/ffuf",
      "/usr/local/bin/ffuf",
      "/opt/ffuf/ffuf",
      "$(go env GOPATH)/bin/ffuf",
    ],
    category: "Reconnaissance",
  },
  nuclei: {
    name: "nuclei",
    displayName: "Nuclei",
    description: "Vulnerability scanner based on templates",
    windowsPaths: [
      "C:\\tools\\nuclei\\nuclei.exe",
      "C:\\go\\bin\\nuclei.exe",
    ],
    unixPaths: [
      "/usr/bin/nuclei",
      "/usr/local/bin/nuclei",
      "/opt/nuclei/nuclei",
      "$(go env GOPATH)/bin/nuclei",
    ],
    category: "Scanning",
  },
  gobuster: {
    name: "gobuster",
    displayName: "Gobuster",
    description: "Directory/file & DNS busting",
    windowsPaths: [
      "C:\\tools\\gobuster\\gobuster.exe",
      "C:\\go\\bin\\gobuster.exe",
    ],
    unixPaths: [
      "/usr/bin/gobuster",
      "/usr/local/bin/gobuster",
      "/opt/gobuster/gobuster",
      "$(go env GOPATH)/bin/gobuster",
    ],
    category: "Reconnaissance",
  },
  hydra: {
    name: "hydra",
    displayName: "Hydra",
    description: "Parallelized login cracker",
    windowsPaths: [
      "C:\\tools\\hydra\\hydra.exe",
    ],
    unixPaths: [
      "/usr/bin/hydra",
      "/usr/local/bin/hydra",
    ],
    category: "Credential Attacks",
  },
  john: {
    name: "john",
    displayName: "John the Ripper",
    description: "Password cracker",
    windowsPaths: [
      "C:\\tools\\john\\run\\john.exe",
    ],
    unixPaths: [
      "/usr/bin/john",
      "/usr/local/bin/john",
      "/opt/john/run/john",
    ],
    category: "Credential Attacks",
  },
  hashcat: {
    name: "hashcat",
    displayName: "Hashcat",
    description: "Advanced password recovery",
    windowsPaths: [
      "C:\\tools\\hashcat\\hashcat.exe",
    ],
    unixPaths: [
      "/usr/bin/hashcat",
      "/usr/local/bin/hashcat",
    ],
    category: "Credential Attacks",
  },
  burpsuite: {
    name: "burpsuite",
    displayName: "Burp Suite",
    description: "Web application security testing",
    windowsPaths: [
      "C:\\Program Files\\BurpSuiteCommunity\\BurpSuiteCommunity.exe",
      "C:\\Program Files\\BurpSuiteProfessional\\BurpSuitePro.exe",
    ],
    unixPaths: [
      "/usr/bin/burpsuite",
      "/opt/BurpSuiteCommunity/BurpSuiteCommunity",
      "/opt/BurpSuitePro/BurpSuitePro",
    ],
    category: "Web Testing",
  },
  zap: {
    name: "zap",
    displayName: "OWASP ZAP",
    description: "Web application security scanner",
    windowsPaths: [
      "C:\\Program Files\\ZAP\\zap.exe",
      "C:\\ZAP\\zap.exe",
    ],
    unixPaths: [
      "/usr/bin/zaproxy",
      "/opt/zaproxy/zap.sh",
    ],
    category: "Web Testing",
  },
  python3: {
    name: "python3",
    displayName: "Python 3",
    description: "Python interpreter",
    windowsPaths: [
      "C:\\Python312\\python.exe",
      "C:\\Python311\\python.exe",
      "C:\\Python310\\python.exe",
      "C:\\tools\\python\\python.exe",
    ],
    unixPaths: [
      "/usr/bin/python3",
      "/usr/local/bin/python3",
      "/opt/homebrew/bin/python3",
    ],
    category: "Scripting",
  },
  bash: {
    name: "bash",
    displayName: "Bash",
    description: "Bourne Again Shell",
    windowsPaths: [
      "C:\\Program Files\\Git\\bin\\bash.exe",
      "C:\\msys64\\usr\\bin\\bash.exe",
    ],
    unixPaths: [
      "/bin/bash",
      "/usr/bin/bash",
    ],
    category: "Scripting",
  },
  powershell: {
    name: "powershell",
    displayName: "PowerShell",
    description: "PowerShell Core",
    windowsPaths: [
      "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
      "C:\\Program Files\\PowerShell\\6\\pwsh.exe",
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    ],
    unixPaths: [
      "/usr/bin/pwsh",
      "/usr/local/bin/pwsh",
    ],
    category: "Scripting",
  },
};

type DiscoveredTool = {
  key: string;
  displayName: string;
  description: string;
  foundPath: string | null;
  possiblePaths: string[];
  defaultArgs?: string;
  category: string;
  isRegistered: boolean;
};

type RegisteredTool = {
  id: number;
  key: string;
  description: string;
  agents: string[];
  enabled: boolean;
};

export default function ExternalToolsPage() {
  const [discovered, setDiscovered] = React.useState<DiscoveredTool[]>([]);
  const [registered, setRegistered] = React.useState<RegisteredTool[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [scanning, setScanning] = React.useState(false);
  const [registering, setRegistering] = React.useState<string | null>(null);
  const [showManual, setShowManual] = React.useState(false);
  const [manualKey, setManualKey] = React.useState("");
  const [manualPath, setManualPath] = React.useState("");
  const [manualDesc, setManualDesc] = React.useState("");
  const [manualArgs, setManualArgs] = React.useState("");
  const [manualAgents, setManualAgents] = React.useState<string[]>([]);

  // Load registered tools and agents on mount
  React.useEffect(() => {
    loadRegistered();
    loadAgents();
  }, []);

  async function loadRegistered() {
    try {
      const tools = await api.tools();
      // Filter for shell kind tools (external tools)
      const shellTools = tools.filter((t) => t.kind === "shell");
      setRegistered(shellTools.map((t) => ({
        id: parseInt(t.key.replace(/\D/g, "") || "0"),
        key: t.key,
        description: t.description,
        agents: t.agents,
        enabled: t.enabled,
      })));
    } catch (e) {
      toast.error("Failed to load registered tools: " + (e as Error).message);
    }
  }

  async function loadAgents() {
    try {
      const list = await api.agents();
      // Only show agents that can use interactive shell
      const shellAgents = list.filter((a) => a.interactive_shell && a.enabled);
      setAgents(shellAgents);
    } catch (e) {
      toast.error("Failed to load agents: " + (e as Error).message);
    }
  }

  async function scanTools() {
    setScanning(true);
    setDiscovered([]);
    try {
      const results = await api.scanExternalTools();
      // Map snake_case API response to camelCase frontend types
      const mapped = results.map((r: any) => ({
        key: r.key,
        displayName: r.display_name,
        description: r.description,
        foundPath: r.found_path,
        possiblePaths: r.possible_paths,
        defaultArgs: r.default_args,
        category: r.category,
        isRegistered: r.is_registered,
      }));
      setDiscovered(mapped);
      toast.success(`Scan complete: ${mapped.filter(r => r.foundPath).length} tools found`);
    } catch (e) {
      toast.error("Scan failed: " + (e as Error).message);
    } finally {
      setScanning(false);
    }
  }

  function checkPathExists(path: string): boolean {
    // In browser we can't check directly, but we can try to fetch
    // For now, return true for known paths
    return true;
  }

  async function registerTool(tool: DiscoveredTool, path: string) {
    setRegistering(tool.key);
    try {
      await api.createExternalTool({
        key: tool.key,
        path,
        description: tool.description,
        default_args: tool.defaultArgs || "",
        agents: agents.filter((a) => a.interactive_shell).map((a) => a.key),
      });
      toast.success(`${tool.displayName} registered`);
      loadRegistered();
      // Update discovered list
      setDiscovered((prev) => prev.map((t) => (t.key === tool.key ? { ...t, isRegistered: true, foundPath: path } : t)));
    } catch (e) {
      toast.error("Registration failed: " + (e as Error).message);
    } finally {
      setRegistering(null);
    }
  }

  async function registerManual() {
    if (!manualKey || !manualPath) {
      toast.error("Key and path are required");
      return;
    }
    setRegistering("manual");
    try {
      await api.createExternalTool({
        key: manualKey,
        path: manualPath,
        description: manualDesc,
        default_args: manualArgs,
        agents: manualAgents,
      });
      toast.success(`${manualKey} registered`);
      loadRegistered();
      setShowManual(false);
      setManualKey("");
      setManualPath("");
      setManualDesc("");
      setManualArgs("");
      setManualAgents([]);
    } catch (e) {
      toast.error("Registration failed: " + (e as Error).message);
    } finally {
      setRegistering(null);
    }
  }

  async function unregisterTool(key: string) {
    if (!confirm(`Unregister ${key}?`)) return;
    try {
      await api.deleteCustomTool(key);
      toast.success(`${key} unregistered`);
      loadRegistered();
    } catch (e) {
      toast.error("Unregister failed: " + (e as Error).message);
    }
  }

  function toggleAgent(key: string) {
    setManualAgents((prev) => prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]);
  }

  const categories = [...new Set(Object.values(KNOWN_TOOLS).map((t) => t.category))].sort();

  return (
    <div className="flex flex-col h-full">
      <header className="sticky top-0 z-10 flex flex-col gap-3 border-b bg-background/95 px-4 py-3 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold">External Tools</h1>
            <p className="text-sm text-muted-foreground">
              Register external CLI tools so agents can discover and use them via Interactive Shell.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" onClick={scanTools} disabled={scanning}>
              <RefreshCwIcon className={`mr-1.5 h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`} />
              Scan for Tools
            </Button>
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
                  <DialogDescription>Add a tool that the scanner didn't find or specify a custom path.</DialogDescription>
                </DialogHeader>
                <div className="grid gap-4 py-4">
                  <div className="grid gap-1.5">
                    <Label htmlFor="ext-key">Tool Key (unique, lowercase)</Label>
                    <Input id="ext-key" placeholder="e.g., mytool" value={manualKey} onChange={(e) => setManualKey(e.target.value.toLowerCase().replace(/[^a-z0-9_-]/g, ""))} />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="ext-path">Full Path to Executable</Label>
                    <Input id="ext-path" placeholder="C:\\tools\\mytool\\mytool.exe or /usr/local/bin/mytool" value={manualPath} onChange={(e) => setManualPath(e.target.value)} />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="ext-desc">Description</Label>
                    <Input id="ext-desc" placeholder="What this tool does" value={manualDesc} onChange={(e) => setManualDesc(e.target.value)} />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="ext-args">Default Arguments</Label>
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
                  <Button onClick={registerManual} disabled={registering === "manual" || !manualKey || !manualPath}>
                    {registering === "manual" ? <Loader2Icon className="mr-1.5 h-3.5 w-3.5 animate-spin" /> : null}
                    Register
                  </Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
          </div>
        </div>
      </header>

      <div className="flex-1 overflow-auto p-4 lg:p-6">
        {/* Discovered Tools */}
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <CardTitle>Discovered Tools</CardTitle>
                <CardDescription>Scan results — click Register to make them available to agents.</CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            {scanning ? (
              <div className="space-y-3">
                {[...Array(5)].map((_, i) => (
                  <Skeleton key={i} className="h-16 w-full" />
                ))}
              </div>
            ) : discovered.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-4 py-12 text-center text-muted-foreground">
                <SearchIcon className="h-12 w-12 opacity-30" />
                <p>No scan results yet. Click "Scan for Tools" to discover installed tools.</p>
              </div>
            ) : (
              <Tabs defaultValue="all" className="w-full">
                <TabsList className="grid w-full grid-cols-[repeat(auto-fit,minmax(120px,1fr))]">
                  <TabsTrigger value="all">All ({discovered.length})</TabsTrigger>
                  {categories.map((cat) => (
                    <TabsTrigger key={cat} value={cat}>{cat} ({discovered.filter(t => t.category === cat).length})</TabsTrigger>
                  ))}
                </TabsList>
                <TabsContent value="all" className="mt-4">
                  <ToolList tools={discovered} filterCategory={null} registering={registering} onRegister={registerTool} />
                </TabsContent>
                {categories.map((cat) => (
                  <TabsContent key={cat} value={cat} className="mt-4">
                    <ToolList tools={discovered} filterCategory={cat} registering={registering} onRegister={registerTool} />
                  </TabsContent>
                ))}
              </Tabs>
            )}
          </CardContent>
        </Card>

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
                <p className="text-sm">Scan for tools or add manually to get started.</p>
              </div>
            ) : (
              <Table className="w-full">
                <TableHeader>
                  <TableRow>
                    <TableHead>Tool</TableHead>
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
                              <ChevronDownIcon className="h-4 w-4" />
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
                <span>Click <strong>Scan for Tools</strong> — the server checks common install paths for Metasploit, nmap, sqlmap, nuclei, ffuf, gobuster, hydra, john, hashcat, Burp, ZAP, Python, Bash, PowerShell, and more.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="shrink-0 text-primary font-mono">2.</span>
                <span>Review results — green = found, gray = not found. Click <strong>Register</strong> to save the path as a <code>kind=shell</code> custom tool.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="shrink-0 text-primary font-mono">3.</span>
                <span>Agents with <strong>Interactive Shell enabled</strong> (Ronin, Pentest, Worker, Planner, Main, Auto) automatically get these tools as Bash environment hints.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="shrink-0 text-primary font-mono">4.</span>
                <span>In chat, the agent sees: <code>- msfconsole: Metasploit Framework at C:\metasploit-framework\bin\msfconsole.bat</code> and can run <code>shell_open</code> with that command.</span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}