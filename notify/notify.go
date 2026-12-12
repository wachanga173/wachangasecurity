// Package notify implements IM/email push channel adapters for vulnerability discovery.
//
// Layering: this package is a **leaf package**, only depending on the standard library. It does not know the database or server. Channel configuration is passed as map[string]any (corresponding to the notification_channels.config JSONB column), content to push is passed as Message. The benefit of this split: signature calculation, UTF-8 truncation, filter matching — these truly error-prone places can be unit-tested without PostgreSQL; the host only needs to orchestrate on the server side.
//
// Concurrency convention: Channel implementations must be **stateless**. The same Channel instance is concurrently reused by multiple channel configurations (even multiple robot instances of the same channel), all credentials are passed via cfg parameters, and webhook URLs etc. are not allowed to be cached into the implementation's own fields.
package notify

// Channel type identifiers. Values are also the valid set for notification_channels.kind, whitelist-validated by the server side (same as findings.status, no DB CHECK, for easier future channel addition).
const (
	KindDingTalk = "dingtalk" // DingTalk custom robot
	KindFeishu   = "feishu"   // Feishu / Lark custom robot
	KindWeCom    = "wecom"    // WeCom / WeChat Work group robot
	KindWebhook  = "webhook"  // Generic webhook: custom method/headers/JSON template
	KindTelegram = "telegram" // Telegram Bot API
	KindEmail    = "email"    // SMTP email
)

// Event types, corresponding to notification_events.kind.
const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
)

// InitKind is the fallback value when kind is empty in config.
const InitKind = KindDingTalk

// severityRank maps vulnerability levels to comparable ordinals. Unknown levels return 0, so any
// min_severity setting will exclude unknown levels — when in doubt, don't push, to avoid false positives flooding.
var severityRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// SeverityRank returns the level's ordinal; unknown levels return 0.
func SeverityRank(severity string) int { return severityRank[severity] }

// SeverityLabel returns the Chinese level name with emoji, used for message titles and card coloring.
// Unknown levels are echoed as-is, not fabricated.
func SeverityLabel(severity string) string {
	switch severity {
	case "critical":
		return "🔴 Critical"
	case "high":
		return "🟠 High"
	case "medium":
		return "🟡 Medium"
	case "low":
		return "🔵 Low"
	default:
		return severity
	}
}

// StatusLabel translates disposition status to Chinese, used for status change messages.
func StatusLabel(status string) string {
	switch status {
	case "pending":
		return "待处理"
	case "in_progress":
		return "处理中"
	case "confirmed":
		return "已确认"
	case "resolved":
		return "已处理"
	case "fixed":
		return "已修复"
	case "false_positive":
		return "误报"
	case "ignored":
		return "忽略"
	case "duplicate":
		return "重复"
	case "risk_accepted":
		return "风险接受"
	default:
		return status
	}
}

// AtLeast 判断 severity 是否达到 min 门槛.min 为空表示不设门槛,一律通过.
// 注意未知 severity 的序数为 0,会被任何非空 min 拒掉(见 severityRank 注释).
func AtLeast(severity, min string) bool {
	if min == "" {
		return true
	}
	return SeverityRank(severity) >= SeverityRank(min)
}
