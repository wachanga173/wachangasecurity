"use client";

import * as React from "react";
import { useSearchParams } from "next/navigation";

import { ChevronDownIcon, ChevronLeftIcon, ChevronRightIcon, ChevronUpIcon, FilterIcon, RefreshCwIcon, SearchIcon, Trash2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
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
import { TrafficEvidenceViewer } from "@/components/traffic-evidence-viewer";
import { api } from "@/lib/api";
import type { TrafficExchange, TrafficHost, TrafficResp } from "@/lib/types";
import { cn } from "@/lib/utils";

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE"] as const;
const SORT_FIELDS = [
  { value: "ts", label: "Time" },
  { value: "status", label: "Status" },
  { value: "resp_len", label: "Size" },
  { value: "method", label: "Method" },
  { value: "host", label: "Host" },
] as const;
const SORT_ORDERS = [{ value: "desc", label: "Desc" }, { value: "asc", label: "Asc" }] as const;

function statusBadge(status: number) {
  if (status >= 500) return <Badge variant="destructive">{status}</Badge>;
  if (status >= 400) return <Badge variant="secondary">{status}</Badge>;
  if (status >= 300) return <Badge variant="outline">{status}</Badge>;
  if (status >= 200) return <Badge variant="default">{status}</Badge>;
  return <Badge variant="outline">{status}</Badge>;
}

function methodBadge(method: string) {
  const variant: Record<string, "default" | "secondary" | "destructive" | "outline"> = {
    GET: "default",
    POST: "default",
    PUT: "secondary",
    PATCH: "secondary",
    DELETE: "destructive",
    HEAD: "outline",
    OPTIONS: "outline",
  };
  return <Badge variant={variant[method] ?? "outline"}>{method}</Badge>;
}

function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

type FilterParams = {
  page?: number;
  size?: number;
  host?: string;
  method?: string;
  q?: string;
  body?: string;
  path?: string;
  status?: string;
  resp_min?: string;
  resp_max?: string;
  sort?: string;
  order?: string;
};

export default function TrafficPage() {
  const searchParams = useSearchParams();

  // Filters from URL
  const page = parseInt(searchParams.get("page") ?? "0", 10);
  const size = parseInt(searchParams.get("size") ?? "100", 10);
  const host = searchParams.get("host") ?? "";
  const method = searchParams.get("method") ?? "";
  const query = searchParams.get("q") ?? "";
  const body = searchParams.get("body") ?? "";
  const path = searchParams.get("path") ?? "";
  const status = searchParams.get("status") ?? "";
  const respMin = searchParams.get("resp_min") ?? "";
  const respMax = searchParams.get("resp_max") ?? "";
  const sort = searchParams.get("sort") ?? "ts";
  const order = searchParams.get("order") ?? "desc";

  // State
  const [data, setData] = React.useState<TrafficResp | null>(null);
  const [hosts, setHosts] = React.useState<TrafficHost[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [previewId, setPreviewId] = React.useState<string | null>(null);
  const [deletingHost, setDeletingHost] = React.useState<string | null>(null);
  const [confirmDeleteAll, setConfirmDeleteAll] = React.useState(false);

  // Load data
  React.useEffect(() => {
    let active = true;
    setLoaded(false);
    api
      .traffic(page, size, host, method, query, {
        body: body || undefined,
        path: path || undefined,
        status: status || undefined,
        respMin: respMin || undefined,
        respMax: respMax || undefined,
        sort,
        order,
      })
      .then((d) => {
        if (active) setData(d);
      })
      .catch((e: Error) => toast.error(e.message))
      .finally(() => {
        if (active) setLoaded(true);
      });
    api
      .trafficHosts()
      .then((d) => {
        if (active) setHosts(d.hosts);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [page, size, host, method, query, body, path, status, respMin, respMax, sort, order]);

  function updateFilters(next: FilterParams) {
    const params = new URLSearchParams(searchParams.toString());
    Object.entries(next).forEach(([k, v]) => {
      if (v === "" || v === undefined) params.delete(k);
      else params.set(k, String(v));
    });
    window.history.pushState(null, "", `/function/traffic?${params.toString()}`);
  }

  function clearFilters() {
    window.history.pushState(null, "", "/function/traffic");
  }

  async function deleteHost(h: string) {
    if (!confirm(`Delete all traffic for ${h}?`)) return;
    setDeletingHost(h);
    try {
      await api.trafficDeleteHost(h);
      toast.success(`Deleted traffic for ${h}`);
      updateFilters({ page: 0, host: "" });
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setDeletingHost(null);
    }
  }

  async function deleteAll() {
    if (!confirmDeleteAll) {
      setConfirmDeleteAll(true);
      setTimeout(() => setConfirmDeleteAll(false), 3000);
      toast("Click again to confirm deleting ALL traffic");
      return;
    }
    try {
      await api.trafficDeleteAll();
      toast.success("All traffic deleted");
      updateFilters({ page: 0 });
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const hasFilters = host || method || query || body || path || status || respMin || respMax;

  return (
    <div className="flex flex-col h-full">
      {/* Header + controls */}
      <header className="sticky top-0 z-10 flex flex-col gap-3 border-b bg-background/95 px-4 py-3 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-semibold">Traffic Capture</h1>
            {data?.enabled ? (
              <Badge className="bg-emerald-500/15 text-emerald-600 border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-400 dark:border-emerald-500/20">
                Active
              </Badge>
            ) : (
              <Badge variant="secondary">Disabled</Badge>
            )}
            {data?.proxy && (
              <Badge variant="outline" className="ml-1">
                Proxy: {data.proxy}
              </Badge>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Global actions */}
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm">
                  <FilterIcon className="mr-1.5 h-3.5 w-3.5" />
                  Actions
                  <ChevronDownIcon className="ml-1.5 h-3.5 w-3.5" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem onClick={deleteAll} className="text-destructive" disabled={!data?.enabled || !data?.count}>
                  <Trash2Icon className="mr-1.5 h-3.5 w-3.5" />
                  Delete ALL traffic
                </DropdownMenuItem>
                <DropdownMenuItem onClick={clearFilters} disabled={!hasFilters}>
                  <XIcon className="mr-1.5 h-3.5 w-3.5" />
                  Clear all filters
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>

            <Button variant="outline" size="sm" onClick={() => updateFilters({ page: 0 })} disabled={!loaded}>
              <RefreshCwIcon className="mr-1.5 h-3.5 w-3.5" />
              Refresh
            </Button>
          </div>
        </div>

        {/* Filter bar */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Host filter with host picker */}
          <div className="w-[220px]">
            <Select value={host} onValueChange={(v) => updateFilters({ page: 0, host: v })} >
              <SelectTrigger className="h-8">
                <SelectValue placeholder="All hosts" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="">All hosts</SelectItem>
                  {hosts.map((h) => (
                    <SelectItem key={h.host} value={h.host}>
                      <div className="flex w-full justify-between">
                        <span>{h.host}</span>
                        <span className="text-muted-foreground">{h.count}</span>
                      </div>
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>

          {/* Method filter */}
          <div className="w-[140px]">
            <Select value={method} onValueChange={(v) => updateFilters({ page: 0, method: v })} >
              <SelectTrigger className="h-8">
                <SelectValue placeholder="All methods" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="">All methods</SelectItem>
                  {METHODS.map((m) => (
                    <SelectItem key={m} value={m}>{m}</SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>

          {/* Status filter */}
          <Input
            type="number"
            placeholder="Status"
            value={status}
            onChange={(e) => updateFilters({ page: 0, status: e.target.value })}
            className="h-8 w-[90px]"
            min={100}
            max={599}
          />

          {/* Search query */}
          <div className="relative flex-1 min-w-[200px] max-w-[320px]">
            <SearchIcon className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              placeholder="Search URL, path, query, body..."
              value={query}
              onChange={(e) => updateFilters({ page: 0, q: e.target.value })}
              className="pl-8 h-8"
            />
          </div>

          {/* Body search */}
          <Input
            placeholder="Body contains"
            value={body}
            onChange={(e) => updateFilters({ page: 0, body: e.target.value })}
            className="h-8 w-[160px]"
          />

          {/* Path filter */}
          <Input
            placeholder="Path contains"
            value={path}
            onChange={(e) => updateFilters({ page: 0, path: e.target.value })}
            className="h-8 w-[160px]"
          />

          {/* Response size range */}
          <div className="flex items-center gap-1">
            <Label className="text-xs text-muted-foreground">Size:</Label>
            <Input
              type="number"
              placeholder="Min"
              value={respMin}
              onChange={(e) => updateFilters({ page: 0, resp_min: e.target.value })}
              className="h-8 w-[70px]"
              min={0}
            />
            <span className="text-muted-foreground">–</span>
            <Input
              type="number"
              placeholder="Max"
              value={respMax}
              onChange={(e) => updateFilters({ page: 0, resp_max: e.target.value })}
              className="h-8 w-[70px]"
              min={0}
            />
          </div>

          {/* Sort */}
          <div className="w-[140px]">
            <Select value={sort} onValueChange={(v) => updateFilters({ page: 0, sort: v })} >
              <SelectTrigger className="h-8">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {SORT_FIELDS.map((f) => (
                    <SelectItem key={f.value} value={f.value}>{f.label}</SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
          <div className="w-[80px]">
            <Select value={order} onValueChange={(v) => updateFilters({ page: 0, order: v })} >
              <SelectTrigger className="h-8">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {SORT_ORDERS.map((o) => (
                  <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {/* Page size */}
          <div className="w-[90px]">
            <Select value={String(size)} onValueChange={(v) => updateFilters({ page: 0, size: parseInt(v, 10) })} >
              <SelectTrigger className="h-8">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {[25, 50, 100, 200].map((s) => (
                  <SelectItem key={String(s)} value={String(s)}>{s} / page</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>

        {/* Active filters summary */}
        {hasFilters && (
          <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
            <span>Active filters:</span>
            {host && <Badge variant="outline" className="gap-1" onClick={() => updateFilters({ page: 0, host: "" })}><XIcon className="h-2.5 w-2.5" /> Host: {host}</Badge>}
            {method && <Badge variant="outline" className="gap-1" onClick={() => updateFilters({ page: 0, method: "" })}><XIcon className="h-2.5 w-2.5" /> {method}</Badge>}
            {status && <Badge variant="outline" className="gap-1" onClick={() => updateFilters({ page: 0, status: "" })}><XIcon className="h-2.5 w-2.5" /> Status: {status}</Badge>}
            {query && <Badge variant="outline" className="gap-1" onClick={() => updateFilters({ page: 0, q: "" })}><XIcon className="h-2.5 w-2.5" /> q: {query.slice(0, 20)}</Badge>}
            {path && <Badge variant="outline" className="gap-1" onClick={() => updateFilters({ page: 0, path: "" })}><XIcon className="h-2.5 w-2.5" /> path: {path.slice(0, 20)}</Badge>}
            {body && <Badge variant="outline" className="gap-1" onClick={() => updateFilters({ page: 0, body: "" })}><XIcon className="h-2.5 w-2.5" /> body</Badge>}
            {respMin && <Badge variant="outline" className="gap-1" onClick={() => updateFilters({ page: 0, resp_min: "" })}><XIcon className="h-2.5 w-2.5" /> \u2265{respMin}B</Badge>}
            {respMax && <Badge variant="outline" className="gap-1" onClick={() => updateFilters({ page: 0, resp_max: "" })}><XIcon className="h-2.5 w-2.5" /> \u2264{respMax}B</Badge>}
          </div>
        )}
      </header>

      {/* Table */}
      <div className="flex-1 overflow-auto p-4 lg:p-6">
        {!loaded ? (
          <div className="space-y-3">
            {[...Array(5)].map((_, i) => (
              <Skeleton key={i} className="h-12 w-full" />
            ))}
          </div>
        ) : !data?.exchanges?.length ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-4 text-center text-muted-foreground">
            <FilterIcon className="h-12 w-12 opacity-30" />
            <p>No traffic exchanges found</p>
            {hasFilters && <Button variant="outline" onClick={clearFilters}>Clear filters</Button>}
          </div>
        ) : (
          <>
            <div className="mb-3 flex items-center justify-between text-sm text-muted-foreground">
              <span>
                Showing {data.exchanges.length} of {data.total?.toLocaleString() ?? data.exchanges.length} (total {data.count?.toLocaleString() ?? "?"} recorded)
              </span>
              {data.proxy && <span>Proxy: {data.proxy}</span>}
            </div>
            <Table className="w-full">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[160px]">Time</TableHead>
                  <TableHead className="w-[80px]">Method</TableHead>
                  <TableHead className="w-[160px]">Host</TableHead>
                  <TableHead>URL</TableHead>
                  <TableHead className="w-[80px]">Status</TableHead>
                  <TableHead className="w-[100px]">Content-Type</TableHead>
                  <TableHead className="w-[90px] text-right">Size</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.exchanges.map((ex) => (
                  <TableRow
                    key={ex.id}
                    className="cursor-pointer hover:bg-muted/50 transition-colors"
                    onClick={() => setPreviewId(ex.id)}
                  >
                    <TableCell className="font-mono text-xs whitespace-nowrap">
                      {new Date(ex.ts).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })}
                    </TableCell>
                    <TableCell>{methodBadge(ex.method)}</TableCell>
                    <TableCell className="font-mono text-xs truncate max-w-[160px]">{ex.host}</TableCell>
                    <TableCell className="truncate max-w-[400px] font-mono text-xs">{ex.url}</TableCell>
                    <TableCell>{statusBadge(ex.status)}</TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">{ex.content_type}</TableCell>
                    <TableCell className="font-mono text-xs text-right text-muted-foreground">{formatBytes(ex.resp_len)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>

            {/* Pagination */}
            {data.total && data.total > (data.size ?? 100) && (
              <div className="mt-4 flex items-center justify-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => updateFilters({ page: Math.max(0, page - 1) })}
                  disabled={page === 0}
                >
                  <ChevronLeftIcon className="h-3.5 w-3.5" />
                  Prev
                </Button>
                <span className="text-sm text-muted-foreground">
                  Page {page + 1} / {Math.ceil((data.total ?? 0) / (data.size ?? 100))}
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => updateFilters({ page: page + 1 })}
                  disabled={(page + 1) * (data.size ?? 100) >= (data.total ?? 0)}
                >
                  Next
                  <ChevronRightIcon className="h-3.5 w-3.5" />
                </Button>
              </div>
            )}
          </>
        )}
      </div>

      {/* Traffic detail dialog */}
      <TrafficEvidenceViewer
        findingId="global"
        bindingId={previewId}
        contextTask=""
        onClose={() => setPreviewId(null)}
      />

      {/* Delete host confirm dialog */}
      <Dialog open={!!deletingHost} onOpenChange={(open) => { if (!open) setDeletingHost(null); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Delete host traffic</DialogTitle>
            <DialogDescription>This will remove all {hosts.find((h) => h.host === deletingHost)?.count ?? 0} exchanges for <strong>{deletingHost}</strong>. Cannot be undone.</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeletingHost(null)}>Cancel</Button>
            <Button variant="destructive" onClick={() => deletingHost && deleteHost(deletingHost)} disabled={!deletingHost}>
              Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
