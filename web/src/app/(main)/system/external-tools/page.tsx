"use client";

import * as React from "react";
import Link from "next/link";
import { toast } from "sonner";

import { CheckIcon, ExternalLinkIcon, FolderOpenIcon, Loader2Icon, Trash2Icon } from "lucide-react";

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
import { api } from "@/lib/api";
import type { Agent, Tool } from "@/lib/types";
import { cn } from "@/lib/utils";

// Common external tools - metadata only, no paths (user provides path manually)
const COMMON_TOOLS = [
  { key: "msfconsole", displayName: "Metasploit Framework", description: "Penetration testing framework", defaultArgs: "-q", category: "Exploitation" },
  { key: "nmap", displayName: "Nmap", description: "Network exploration and security auditing", defaultArgs: "", category: "Reconnaissance" },
  { key: "sqlmap", displayName: "sqlmap", description: "Automatic SQL injection and database takeover", defaultArgs: "", category: "Exploitation" },
  { key: "ffuf", displayName: "ffuf", description: "Fast web fuzzer", defaultArgs: "", category: "Reconnaissance" },
  { key: "nuclei", displayName: "Nuclei", description: "Vulnerability scanner based on templates", defaultArgs: "", category: "Scanning" },
  { key: "gobuster", displayName: "Gobuster", description: "Directory/file & DNS busting", defaultArgs: "", category: "Reconnaissance" },
  { key: "hydra", displayName: "Hydra", description: "Parallelized login cracker", defaultArgs: "", category: "Credential Attacks" },
  { key: "john", displayName: "John the Ripper", description: "Password cracker", defaultArgs: "", category: "Credential Attacks" },
  { key: "hashcat", displayName: "Hashcat", description: "Advanced password recovery", defaultArgs: "", category: "Credential Attacks" },
  { key: "burpsuite", displayName: "Burp Suite", description: "Web application security testing", defaultArgs: "", category: "Web Testing" },
  { key: "zap", displayName: "OWASP ZAP", description: "Web application security scanner", defaultArgs: "", category: "Web Testing" },
  { key: "python3", displayName: "Python 3", description: "Python interpreter", defaultArgs: "", category: "Scripting" },
  { key: "bash", displayName: "Bash", description: "Bourne Again Shell", defaultArgs: "", category: "Scripting" },
  { key: "powershell", displayName: "PowerShell", description: "PowerShell Core", defaultArgs: "", category: "Scripting" },
] as const;

type CommonTool = typeof COMMON_TOOLS[number];
type RegisteredTool = {
  id: number;
  key: string;
  description: string;
  agents: string[];
  enabled: boolean;
};

export default function ExternalToolsPage() {
  const [registered, setRegistered] = React.useState<RegisteredTool[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [registering, setRegistering] = React.useState<string | null>(null);
  const [showManual, setShowManual] = React.useState(false);
  const [manualKey, setManualKey] = React.useState("");
  const [manualPath, setManualPath] = React.useState("");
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
      // Only show agents that can use interactive shell
      const shellAgents = list.filter((a) => a.interactive_shell && a.enabled);
      setAgents(shellAgents);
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

  async function registerTool(tool: typeof COMMON_TOOLS[number]) {
    if (!manualPath) {
      toast.error("Please enter the full path to the executable first");
      return;
    }
    setRegistering(tool.key);
    try {
      await api.createExternalTool({
        key: tool.key,
        path: manualPath,
        description: tool.description,
        default_args: tool.defaultArgs || "",
        agents: agents.filter((a) => a.interactive_shell).map((a) => a.key),
      });
      toast.success(`${tool.displayName} registered`);
      loadRegistered();
      setManualPath("");
    } catch (e) {
      const msg = (e as Error).message;
      if (!msg.includes("401") && !msg.includes("Unauthorized")) {
        toast.error("Registration failed: " + msg);
      }
      console.error("[external-tools] registerTool error:", e);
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
      await api.deleteCustomTool(key);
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

  const categories = [...new Set(COMMON_TOOLS.map((t) => t.category))].sort();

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
                  <DialogDescription>Add a tool that is not in the common list or specify a custom path.</DialogDescription>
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
            <ToolList tools={COMMON_TOOLS} filterCategory={null} registering={registering} onRegister={registerTool} manualPath={manualPath} />
          </TabsContent>
          {categories.map((cat) => (
            <TabsContent key={cat} value={cat} className="mt-4">
              <ToolList tools={COMMON_TOOLS} filterCategory={cat} registering={registering} onRegister={registerTool} manualPath={manualPath} />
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
                <span>Enter the tool key (e.g., <code>msfconsole</code>), full path to the executable, and description.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="shrink-0 text-primary font-mono">3.</span>
                <span>Select which agents (with Interactive Shell enabled) should have access to this tool.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="shrink-0 text-primary font-mono">4.</span>
                <span>Agents with Interactive Shell enabled will see the tool in their Bash hints and can launch it via <code>shell_open</code>.</span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function ToolList({ tools, filterCategory, registering, onRegister, manualPath }: {
  tools: readonly typeof COMMON_TOOLS[number][];
  filterCategory: string | null;
  registering: string | null;
  onRegister: (tool: typeof COMMON_TOOLS[number]) => void;
  manualPath: string;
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
          className={cn(
            "flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-md border p-3",
            registering === tool.key && "bg-primary/5 border-primary/20"
          )}
        >
          <div className="flex flex-col sm:flex-row sm:items-center gap-3 flex-1 min-w-0">
            <div>
              <div className="flex items-center gap-2">
                <span className="font-medium">{tool.displayName}</span>
                <Badge variant="secondary" className="text-xs">{tool.category}</Badge>
              </div>
              <p className="text-sm text-muted-foreground">{tool.description}</p>
            </div>
          </div>
          <div className="flex items-center gap-2 sm:ml-4">
            {registering === tool.key ? (
              <Loader2Icon className="mr-1.5 h-3.5 w-3.5 animate-spin" />
            ) : (
              <Button
                size="sm"
                onClick={() => {
                  if (!manualPath) {
                    toast.error("Please enter the full path to the executable first");
                    return;
                  }
                  onRegister(tool);
                }}
                disabled={!manualPath}
              >
                <CheckIcon className="mr-1.5 h-3.5 w-3.5" />
                Register
              </Button>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}