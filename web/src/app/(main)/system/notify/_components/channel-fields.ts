// Channel field table and config-value parsing helpers.
//
// Kept separate from the page because this file is **data**, not view: it describes
// which fields each channel has, which control to render for each, and the two-way
// conversion between form text and config values (JSON). With it in its own file,
// adding a channel only touches this file, not the page.
//
// CHANNEL_TYPES is now loaded from the API (notification_channel_types table) at runtime.
// The hardcoded CHANNEL_FIELDS below serves as a fallback for first-load/offline.
// Field definitions from the API (field_defs JSONB) take precedence when available.
export interface ChannelType {
  kind: string;
  label: string;
  description: string;
  region: string;
  builtin: boolean;
  default_rate_per_min: number;
  secret_keys: string[];
  field_defs: FieldDef[];
}

// Fallback definitions for built-in channels (used if API unavailable)
const BUILTIN_CHANNEL_TYPES: ChannelType[] = [
  {
    kind: "dingtalk",
    label: "DingTalk",
    description: "DingTalk custom bot (enterprise chat)",
    region: "Global",
    builtin: true,
    default_rate_per_min: 20,
    secret_keys: ["webhook", "secret"],
    field_defs: [
      { key: "webhook", label: "Webhook URL", kind: "text", placeholder: "https://oapi.dingtalk.com/robot/send?access_token=..." },
      { key: "secret", label: "Signing secret", kind: "password", help: "Fill in when the bot uses \"Sign\"; leave empty for \"custom keyword\" or no security setting" },
    ],
  },
  {
    kind: "feishu",
    label: "Feishu / Lark",
    description: "Feishu / Lark custom bot (enterprise chat)",
    region: "Global",
    builtin: true,
    default_rate_per_min: 20,
    secret_keys: ["webhook", "secret"],
    field_defs: [
      { key: "webhook", label: "Webhook URL", kind: "text", placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/..." },
      { key: "secret", label: "Signature verification key", kind: "password", help: "Fill in when the bot has \"signature verification\" enabled" },
    ],
  },
  {
    kind: "wecom",
    label: "WeCom / WeChat Work",
    description: "WeCom / WeChat Work webhook (enterprise chat)",
    region: "Global",
    builtin: true,
    default_rate_per_min: 20,
    secret_keys: ["webhook"],
    field_defs: [
      { key: "webhook", label: "Webhook URL", kind: "text", placeholder: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..." },
    ],
  },
  {
    kind: "webhook",
    label: "Generic Webhook",
    description: "Generic HTTP webhook — works with Slack, Discord, Teams, Mattermost, custom endpoints",
    region: "Universal",
    builtin: true,
    default_rate_per_min: 60,
    secret_keys: ["url"],
    field_defs: [
      { key: "url", label: "Target URL", kind: "text", placeholder: "https://your-endpoint.example.com/hook" },
      { key: "method", label: "Request method", kind: "select", options: [{ value: "POST", label: "POST (with body)" }, { value: "PUT", label: "PUT (with body)" }, { value: "PATCH", label: "PATCH (with body)" }, { value: "GET", label: "GET (no body)" }] },
      { key: "headers", label: "Custom headers", kind: "kv", help: "One KEY=VALUE per line, e.g. Authorization=Bearer xxx" },
      { key: "body_template", label: "Body template", kind: "textarea", help: "Leave empty for default. Variables: {{.Title}} {{.Batch}} {{.Count}} {{.HomeURL}} {{.SentAt}}, plus .Name/.VulnClass/.Severity/.Summary/.Assets/.DetailURL/.StatusLabel under range .Items. Use {{json .Xxx}} for strings." },
    ],
  },
  {
    kind: "telegram",
    label: "Telegram",
    description: "Telegram Bot API",
    region: "Global",
    builtin: true,
    default_rate_per_min: 30,
    secret_keys: ["bot_token"],
    field_defs: [
      { key: "bot_token", label: "Bot Token", kind: "password", placeholder: "123456:ABC-DEF..." },
      { key: "chat_id", label: "Chat ID", kind: "text", placeholder: "-1001234567890" },
      { key: "base_url", label: "API URL", kind: "text", placeholder: "https://api.telegram.org", help: "Leave empty for official endpoint; fill for self-hosted Bot API proxy" },
    ],
  },
  {
    kind: "email",
    label: "Email (SMTP)",
    description: "Email via SMTP (any provider)",
    region: "Universal",
    builtin: true,
    default_rate_per_min: 10,
    secret_keys: ["password"],
    field_defs: [
      { key: "host", label: "SMTP server", kind: "text", placeholder: "smtp.example.com" },
      { key: "port", label: "Port", kind: "number", placeholder: "587", help: "587 uses STARTTLS; for 465 turn on Implicit TLS" },
      { key: "username", label: "Username", kind: "text" },
      { key: "password", label: "Password / auth code", kind: "password" },
      { key: "from", label: "From", kind: "text", placeholder: "wachanga@example.com" },
      { key: "to", label: "Recipients", kind: "list", help: "Separate multiple addresses with commas" },
      { key: "tls", label: "Implicit TLS", kind: "switch", help: "Turn on for port 465; keep off for 587 (STARTTLS is automatic)" },
    ],
  },
];

// Per-channel config field definitions.
//
// We deliberately keep a frontend field table instead of having the backend push a
// schema: the backend only does Validate (required/format); the UI needs layout and
// control types — the two don't care about the same thing. The only coupling point is
// secret_keys — which fields render as password inputs is decided by the backend,
// because only the channel implementation knows which values count as credentials
// (WeCom's whole webhook is a credential, while DingTalk's is just one secret). If a
// new channel is missing an entry here the form just renders empty instead of failing
// silently (hasFields below will flag it).
export type FieldKind = "text" | "password" | "number" | "select" | "textarea" | "switch" | "kv" | "list";
export interface FieldDef {
  key: string;
  label: string;
  kind: FieldKind;
  placeholder?: string;
  help?: string;
  options?: { value: string; label: string }[];
}

// CHANNEL_FIELDS is now derived from CHANNEL_TYPES at runtime.
// Kept for backward compatibility with existing code that imports it directly.
export const CHANNEL_FIELDS: Record<string, FieldDef[]> = Object.fromEntries(
  BUILTIN_CHANNEL_TYPES.map(ct => [ct.kind, ct.field_defs])
);

// KIND_LABEL and KIND_META derived from CHANNEL_TYPES at runtime.
export const KIND_LABEL: Record<string, string> = Object.fromEntries(
  BUILTIN_CHANNEL_TYPES.map(ct => [ct.kind, ct.label])
);
export const KIND_META: Record<string, { description: string; region?: string }> = Object.fromEntries(
  BUILTIN_CHANNEL_TYPES.map(ct => [ct.kind, { description: ct.description, region: ct.region }])
);

// Runtime channel types state (loaded from API)
let runtimeChannelTypes: ChannelType[] | null = null;

export function setRuntimeChannelTypes(types: ChannelType[]) {
  runtimeChannelTypes = types;
  // Update derived maps
  Object.keys(KIND_LABEL).forEach(k => delete KIND_LABEL[k]);
  Object.keys(KIND_META).forEach(k => delete KIND_META[k]);
  Object.keys(CHANNEL_FIELDS).forEach(k => delete CHANNEL_FIELDS[k]);
  for (const ct of types) {
    KIND_LABEL[ct.kind] = ct.label;
    KIND_META[ct.kind] = { description: ct.description, region: ct.region };
    CHANNEL_FIELDS[ct.kind] = ct.field_defs;
  }
}

export function getRuntimeChannelTypes(): ChannelType[] {
  return runtimeChannelTypes ?? BUILTIN_CHANNEL_TYPES;
}

export function getChannelType(kind: string): ChannelType | undefined {
  return getRuntimeChannelTypes().find(ct => ct.kind === kind);
}

export const SEVERITY_OPTIONS = [
  { value: "", label: "Any" },
  { value: "low", label: "Low and above" },
  { value: "medium", label: "Medium and above" },
  { value: "high", label: "High and above" },
  { value: "critical", label: "Critical only" },
];

export type ChannelForm = {
  name: string;
  kind: string;
  mode: "realtime" | "digest";
  enabled: boolean;
  ratePerMin: string;
  config: Record<string, unknown>;
  minSeverity: string;
  includeText: string;
  excludeText: string;
  taskIDsText: string;
  assetIDsText: string;
  onStatusChange: boolean;
};

export const emptyForm = (kind: string): ChannelForm => ({
  name: "",
  kind,
  mode: "realtime",
  enabled: true,
  ratePerMin: "",
  config: {},
  minSeverity: "",
  includeText: "",
  excludeText: "",
  taskIDsText: "",
  assetIDsText: "",
  onStatusChange: false,
});

// parseKV parses the "one KEY=VALUE per line" text area.
export function parseKV(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const i = t.indexOf("=");
    if (i > 0) out[t.slice(0, i).trim()] = t.slice(i + 1).trim();
  }
  return out;
}
// parseIDs parses a comma/whitespace-separated id list.
export function parseIDs(text: string): number[] {
  return text
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => Number(s))
    .filter((n) => Number.isFinite(n) && n > 0);
}
// parseKeywords parses a line/comma-separated keyword list (vulnerability class names
// may contain spaces, so split on lines or commas).
export function parseKeywords(text: string): string[] {
  return text
    .split(/[\n,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}
