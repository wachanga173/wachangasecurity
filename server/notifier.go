package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/wachanga173/wachangasecurity/db"
	"github.com/wachanga173/wachangasecurity/notify"
)

// Global setting keys (exist in settings key-value table, no need to create table).
const (
	// settingNotifyEnabled is the push master switch. Default on: it's for maintenance one-click kill switch,
	// not the function's enable condition — the real enable condition is "is a channel configured".
	settingNotifyEnabled = "notify_enabled"
	// settingNotifyPublicBaseURL is the external access address for generating vulnerability detail callback links
	// (e.g. https://wachanga.example.com). Empty means no callback button in messages.
	// There's no reusable external address config in the project, so a new one is added here.
	settingNotifyPublicBaseURL = "notify_public_base_url"
	// settingNotifyDigestMinutes is the digest mode cycle (minutes).
	settingNotifyDigestMinutes = "notify_digest_interval_min"
)

const (
	// notifyTick is the delivery engine's polling interval. 3 seconds is the engine's real-time upper limit,
	// also the main latency source from "vulnerability landed in DB" to "message arrives at IM".
	notifyTick = 3 * time.Second
	// notifyLease is the lease duration when claiming a delivery. Must be significantly larger than the worst-case
	// single delivery duration (notify package's HTTP client timeout 15 seconds), otherwise the same row could be
	// delivered by two dispatchers simultaneously.
	notifyLease = 3 * time.Minute
	// notifyFanOutPerTick limits the number of events dispatched per round, to avoid expanding all historical backlog
	// into delivery tasks at once when a channel is first enabled.
	notifyFanOutPerTick = 200
	// notifyDefaultDigestMinutes is the default digest cycle value.
	notifyDefaultDigestMinutes = 30
	// notifyUnlimitedBurstPerTick is the per-round delivery upper limit when a channel has no rate limit set.
	// Its purpose is to prevent "a channel configured as unlimited + one scan produces thousands of vulnerabilities"
	// from dragging a single round loop into a long blocking period.
	notifyUnlimitedBurstPerTick = 50
	// notifyMaxSendsPerChannelPerTick is the maximum number of deliveries per channel per round.
	//
	// This upper limit is derived backwards from **lease duration**: when claiming, the row gets a lease (notifyLease = 3 minutes),
	// if the number of serially delivered items in one round is so many that the worst-case duration exceeds the lease,
	// the last few items haven't finished sending when the lease expires.
	// Within a single process it doesn't matter (Run runs as a single goroutine serially, tick won't re-enter), but **two
	// processes sharing the same database**, the peer will re-claim rows whose lease has expired and re-deliver, doubling
	// attempts and judging as failed while the original process is still delivering.
	//
	// Value: 3 minute lease / 30 second single timeout = 6 is **exactly using up the lease**, zero margin,
	// not usable; take 5 to leave 30 seconds margin with worst-case duration of 150 seconds. This relationship is pinned by
	// TestNotifyTickBudgetFitsWithinLease — changing notifyLease, notifySendTimeout, or this value in any way will break that assertion.
	notifyMaxSendsPerChannelPerTick = 5
	// notifySendTimeout is the timeout for a single delivery. It also determines the previous constant's value,
	// the product of both cannot exceed notifyLease, see TestNotifyTickBudgetFitsWithinLease.
	notifySendTimeout = 30 * time.Second
)

// notifyBackoff is the backoff sequence for failed retries, indexed by the number of
// attempts so far. 3 chances (including the first try) correspond to db.MaxNotifyAttempts;
// the two must be changed together.
var notifyBackoff = []time.Duration{
	time.Second,
	5 * time.Second,
	30 * time.Second,
}

// Notifier is the delivery engine for finding push notifications.
//
// It runs alongside Scheduler as its own goroutine (see server.New). It deliberately does
// not reuse the Scheduler's tick: push latency requirements (3 seconds) differ from the
// trigger business rhythm, and the two failure domains must stay independent — a stuck push
// must not affect agent triggers.
type Notifier struct {
	s  *Server
	pg *db.DB

	// mu guards buckets. Channel count is low and contention rare, so a single mutex is
	// enough — not worth introducing a finer-grained structure.
	mu      sync.Mutex
	buckets map[int64]*notifyBucket
}

// notifyBucket is the per-channel token bucket.
//
// A token bucket is used instead of a "count and reset each minute" sliding window because
// the latter has nasty boundary effects: firing 20 messages at the end of a window and
// another 20 the next instant means 40 within one second from the platform's perspective,
// which gets rate limited; a token bucket refills at a constant rate and naturally avoids
// such bursts.
type notifyBucket struct {
	tokens   float64
	lastFill time.Time
}

func newNotifier(s *Server) *Notifier {
	return &Notifier{s: s, pg: s.m.pg, buckets: map[int64]*notifyBucket{}}
}

// Run loops until ctx is done. Started once from server.New.
func (n *Notifier) Run(ctx context.Context) {
	if n.pg == nil {
		return
	}
	t := time.NewTicker(notifyTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.step(ctx)
		}
	}
}

// step runs one round: first dispatch new events, then deliver due tasks.
//
// A failure in any step is only logged and never breaks the loop — a notification system
// fault must never escalate into a process-level problem. Each tick is independent; the
// next one retries naturally.
func (n *Notifier) step(ctx context.Context) {
	if !n.enabled() {
		return
	}
	if _, _, err := n.pg.FanOutPendingEvents(ctx, notifyFanOutPerTick); err != nil {
		log.Printf("[notify] failed to dispatch events: %v", err)
		return
	}
	channels, err := n.pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[notify] failed to list channels: %v", err)
		return
	}
	baseURL := n.publicBaseURL()
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		// The token bucket measures **messages** (equivalent to HTTP requests), not findings.
		// In realtime mode the two coincide (one finding = one message); in digest mode a
		// whole batch of findings is composed into a single message, so it costs one token.
		//
		// Both modes ask the bucket first and then claim according to the allowance — the order
		// must not be reversed, otherwise deliveries blocked by rate limiting would have
		// already consumed retry attempts.
		now := time.Now()
		if ch.Mode == db.NotifyModeDigest {
			tokens, claimLimit := digestTickPlan()
			if n.takeTokens(ch.ID, ch.RatePerMin, tokens, now) <= 0 {
				continue
			}
			n.stepDigest(ctx, ch, claimLimit, baseURL)
			continue
		}
		allow := n.takeTokens(ch.ID, ch.RatePerMin, notifyMaxSendsPerChannelPerTick, now)
		if allow <= 0 {
			continue
		}
		n.stepRealtime(ctx, ch, allow, baseURL)
	}
}

// digestTickPlan returns this round's token cost and batch size cap for a digest channel.
//
// The two return values are **two different units**, which is exactly why this is its own
// function:
//
//   - tokens is the message count. A batch of findings is composed into one message and sent
//     with one HTTP request, so it is always 1. rate_per_min therefore still applies to
//     digest (at most this many digest messages per minute).
//   - claimLimit is how many findings this batch can hold at most. It is constrained only by
//     the memory cap and is independent of the request budget.
//
// Previously, to make rate_per_min apply to digest, the per-round request budget
// (notifyMaxSendsPerChannelPerTick, derived backwards from the lease) was passed down
// directly as the batch size. The result: a channel with rate_per_min=20 only refilled 1
// token in a 3-second tick, so each digest message carried just 1 finding — digest degraded
// into "realtime push with digest wording", readers got a stream of "1 new finding in the
// last 30 minutes", and db.MaxDigestBatchSize became unreachable.
//
// This symptom is hard to catch in end-to-end tests (existing cases hand stepDigest a large
// enough limit, bypassing the allowance computation in step), so the decision is pinned here
// directly by TestDigestTickPlanDecouplesBatchSizeFromSendBudget.
func digestTickPlan() (tokens, claimLimit int) {
	return 1, db.MaxDigestBatchSize
}

// stepRealtime claims and delivers a channel's realtime tasks, one message per finding.
func (n *Notifier) stepRealtime(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	deliveries, err := n.pg.ClaimRealtimeDeliveries(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] failed to claim realtime deliveries channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf("channel kind %q is not registered", ch.Kind))
		return
	}
	for _, dl := range deliveries {
		msg, err := n.renderSingle(ctx, dl, baseURL)
		if err != nil {
			// A render failure is a local data problem; retrying won't make it better.
			_ = n.pg.FailDeliveries(ctx, []int64{dl.ID}, err.Error())
			continue
		}
		n.send(ctx, channel, cfg, msg, []*db.NotificationDelivery{dl})
	}
}

// stepDigest aggregates a channel's pending deliveries into a single message when the batch is due.
func (n *Notifier) stepDigest(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	window := n.digestInterval()
	due, err := n.pg.DigestBatchDue(ctx, ch.ID, window)
	if err != nil {
		log.Printf("[notify] failed to check digest batch channel=%d: %v", ch.ID, err)
		return
	}
	if !due {
		return
	}
	deliveries, err := n.pg.ClaimDigestBatch(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] failed to claim digest batch channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf("channel kind %q is not registered", ch.Kind))
		return
	}
	msg, included, err := n.renderBatch(ctx, deliveries, baseURL, int(window.Minutes()))
	if err != nil {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), err.Error())
		return
	}
	// Deliveries with broken snapshots that didn't make it into the message must be explicitly
	// marked failed. Otherwise they stay outside `included` — in neither the message nor the
	// failure list — and when the send succeeds their state is missed by the later bulk
	// marking, stuck in `sending` until the lease expires and they get claimed over and over.
	if skipped := excludeDeliveries(deliveries, included); len(skipped) > 0 {
		reason := "event snapshot could not be parsed; this finding cannot be rendered into a message"
		if fErr := n.pg.FailDeliveries(ctx, deliveryIDs(skipped), reason); fErr != nil {
			log.Printf("[notify] failed to mark bad-snapshot deliveries as failed channel=%s ids=%v: %v", ch.Kind, deliveryIDs(skipped), fErr)
		}
		log.Printf("[notify] skipped %d deliveries with unparseable snapshots channel=%d", len(skipped), ch.ID)
	}
	// Only pass the ones that made it into the message to send: included[i] and msg.Items[i]
	// correspond strictly; send relies on this mapping to apply "the channel only fit the
	// first K items" to the correct delivery rows.
	n.send(ctx, channel, cfg, msg, included)
}

// send delivers and transitions state according to the result.
//
// All deliveries in one batch (possibly dozens in digest mode) share a single send result:
// either delivered, or the whole batch is retried. No per-item retry — a digest message is
// one message, and resending part of it would corrupt the batch semantics.
//
// The only exception is **segmentation caused by the channel length limit**: if the channel
// actually only fit the first K items, then items from K+1 on must be left for the next
// batch instead of being marked sent along with the rest. Otherwise the truncated findings
// would be in neither the message nor the failure list — gone entirely.
func (n *Notifier) send(ctx context.Context, channel notify.Channel, cfg map[string]any, msg notify.Message, deliveries []*db.NotificationDelivery) {
	// Cap a single delivery so one stuck channel can't hold up the remaining channels this round.
	sendCtx, cancel := context.WithTimeout(ctx, notifySendTimeout)
	defer cancel()
	delivered, err := channel.Send(sendCtx, cfg, msg)
	if err == nil && delivered > 0 {
		if delivered > len(deliveries) {
			// The channel-reported count can never exceed the number of deliveries; if it does,
			// the render layer miscounted — treat all as sent and log the problem, better than
			// writing wrong records.
			log.Printf("[notify] channel reported %d delivered, more than the %d deliveries channel=%s; treating all as sent",
				delivered, len(deliveries), channel.Kind())
			delivered = len(deliveries)
		}
		sent, rest := deliveries[:delivered], deliveries[delivered:]
		if err := n.pg.MarkDeliveriesSent(ctx, deliveryIDs(sent)); err != nil {
			log.Printf("[notify] failed to mark as sent channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(sent), err)
		}
		if len(rest) > 0 {
			// This message already hit the channel length limit: requeue the rest immediately,
			// the next tick continues them. Use DeferDeliveries rather than
			// RescheduleDeliveries — this is not a failure, it must not consume retry budget
			// (the claim already optimistically +1'd attempts, and it is subtracted back there).
			if err := n.pg.DeferDeliveries(ctx, deliveryIDs(rest),
				fmt.Sprintf("message reached the channel length limit; only the first %d were delivered, the rest are queued for the next batch", delivered)); err != nil {
				log.Printf("[notify] failed to requeue segmented deliveries channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(rest), err)
			}
		}
		return
	}
	if err == nil {
		// The channel neither errored nor reported how many were delivered. Treat as failure
		// (with backoff), so the delivery isn't claimed again and again without ever being marked.
		err = fmt.Errorf("channel did not report a delivered count (delivered=%d)", delivered)
	}

	// Failure handling is decided **per delivery**, not by the batch's max attempts.
	//
	// It used to be `if maxAttempts(deliveries) >= MaxNotifyAttempts` to fail the whole batch,
	// but attempts differ within a batch: an old delivery that already retried twice
	// (attempts=2) would drag brand-new deliveries in the same batch (attempts=1) into failed —
	// new findings permanently lost without a single retry, the exact opposite of the
	// "don't let old rows drag new ones down" intent.
	permanent := notify.IsPermanent(err)
	var failIDs, exhaustedIDs []int64
	byDelay := map[time.Duration][]int64{}
	for _, dl := range deliveries {
		switch {
		case permanent:
			failIDs = append(failIDs, dl.ID)
		case dl.Attempts >= db.MaxNotifyAttempts:
			exhaustedIDs = append(exhaustedIDs, dl.ID)
		default:
			delay := notifyBackoff[min(dl.Attempts, len(notifyBackoff)-1)]
			byDelay[delay] = append(byDelay[delay], dl.ID)
		}
	}

	if len(failIDs) > 0 {
		if fErr := n.pg.FailDeliveries(ctx, failIDs, err.Error()); fErr != nil {
			log.Printf("[notify] failed to mark failure state channel=%s ids=%v: %v", channel.Kind(), failIDs, fErr)
		}
	}
	if len(exhaustedIDs) > 0 {
		reason := fmt.Sprintf("still failing after %d retries: %s", db.MaxNotifyAttempts, err)
		if fErr := n.pg.FailDeliveries(ctx, exhaustedIDs, reason); fErr != nil {
			log.Printf("[notify] failed to mark failure state channel=%s ids=%v: %v", channel.Kind(), exhaustedIDs, fErr)
		}
	}
	// Reschedule grouped by delay: with only 3 backoff tiers the number of groups is naturally
	// small, no need to issue one UPDATE per delivery (that would make a 500-item batch
	// produce 500 round trips).
	for delay, group := range byDelay {
		if rErr := n.pg.RescheduleDeliveries(ctx, group, delay, err.Error()); rErr != nil {
			log.Printf("[notify] failed to reschedule deliveries channel=%s ids=%v: %v", channel.Kind(), group, rErr)
		}
	}
	if len(failIDs)+len(exhaustedIDs) > 0 {
		log.Printf("[notify] delivery failed channel=%d kind=%s permanent=%d exhausted=%d pending-retry=%d: %s",
			deliveries[0].ChannelID, channel.Kind(), len(failIDs), len(exhaustedIDs), len(byDelay), err)
	}
}

// excludeDeliveries returns the elements of all that are not in keep (compared by pointer
// identity). Used to find deliveries that didn't make it into the message — they must be
// explicitly handled, not left in a gray zone.
func excludeDeliveries(all, keep []*db.NotificationDelivery) []*db.NotificationDelivery {
	inKeep := make(map[*db.NotificationDelivery]bool, len(keep))
	for _, dl := range keep {
		inKeep[dl] = true
	}
	var out []*db.NotificationDelivery
	for _, dl := range all {
		if !inKeep[dl] {
			out = append(out, dl)
		}
	}
	return out
}

// adapt fetches the channel implementation and parses its config.
// ok=false means the kind is not registered; the delivery should be marked failed directly
// instead of retrying forever.
func (n *Notifier) adapt(ch *db.NotificationChannel) (notify.Channel, map[string]any, bool) {
	channel, ok := notify.Get(ch.Kind)
	if !ok {
		return nil, nil, false
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		// On config parse failure, hand back an empty map: the channel's own Validate will say
		// "which field is missing", and that error guides the user to a fix better than a JSON
		// parse error.
		_ = json.Unmarshal(ch.Config, &cfg)
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	return channel, cfg, true
}

// renderSingle renders a single-finding message.
func (n *Notifier) renderSingle(ctx context.Context, dl *db.NotificationDelivery, baseURL string) (notify.Message, error) {
	snap, err := parseSnapshot(dl)
	if err != nil {
		return notify.Message{}, err
	}
	item, err := n.itemFor(ctx, snap, baseURL)
	if err != nil {
		return notify.Message{}, err
	}
	return notify.Message{Items: []notify.Item{item}, HomeURL: baseURL}, nil
}

// renderBatch renders a digest message. Snapshots are parsed one by one — a single broken
// one only skips that one, it doesn't sink the whole batch.
//
// The returned included and msg.Items correspond **strictly one-to-one** (i-th delivery ↔
// i-th item). This mapping is a hard requirement: the caller decides which of the first K
// deliveries to mark sent based on "the channel only fit the first K items". If a broken
// snapshot were skipped here without removing that delivery from included, the indices would
// shift — a bad item that should have failed would be marked sent, and good items misjudged
// as undelivered. The broken ones are marked failed explicitly by the caller, see stepDigest.
func (n *Notifier) renderBatch(ctx context.Context, deliveries []*db.NotificationDelivery, baseURL string, windowMinutes int) (notify.Message, []*db.NotificationDelivery, error) {
	items := make([]notify.Item, 0, len(deliveries))
	included := make([]*db.NotificationDelivery, 0, len(deliveries))
	for _, dl := range deliveries {
		snap, err := parseSnapshot(dl)
		if err != nil {
			// Broken snapshots go neither into the message nor into included — their handling is
			// the caller's job (explicitly mark failed, rather than slipping into "sent").
			log.Printf("[notify] digest batch skipped unparseable snapshot delivery=%d: %v", dl.ID, err)
			continue
		}
		item, err := n.itemFor(ctx, snap, baseURL)
		if err != nil {
			return notify.Message{}, nil, err
		}
		items = append(items, item)
		included = append(included, dl)
	}
	if len(items) == 0 {
		return notify.Message{}, nil, fmt.Errorf("all %d deliveries in the digest batch are unparseable", len(deliveries))
	}
	return notify.Message{
		Items:         items,
		Batch:         true,
		WindowMinutes: windowMinutes,
		HomeURL:       baseURL,
	}, included, nil
}

// itemFor renders an event snapshot into a pending push item, also resolving asset names and the detail link.
func (n *Notifier) itemFor(ctx context.Context, snap notify.Snapshot, baseURL string) (notify.Item, error) {
	assets, err := n.pg.NotificationAssetNames(ctx, snap.AssetIDs)
	if err != nil {
		// Failing to resolve asset names must not block the push: missing the names is far
		// milder than missing the notification — the message just lacks an asset line.
		log.Printf("[notify] failed to resolve asset names finding=%d: %v", snap.FindingID, err)
	}
	item := notify.Item{
		FindingID:  snap.FindingID,
		Name:       snap.Name,
		VulnClass:  snap.VulnClass,
		Severity:   snap.Severity,
		Summary:    snap.Summary,
		Assets:     assets,
		FromStatus: snap.FromStatus,
		ToStatus:   snap.ToStatus,
	}
	if baseURL != "" {
		// Detail page route see web/src/app/(main)/function/findings/detail/page.tsx,
		// it reads the finding id from the query parameter id.
		item.DetailURL = fmt.Sprintf("%s/function/findings/detail?id=%d", baseURL, snap.FindingID)
	}
	return item, nil
}

// takeTokens takes **at most want** tokens from the channel's token bucket and returns how
// many were actually taken.
//
// One token = one message (one HTTP request). In realtime mode the caller passes as many as
// it wants; in digest mode a whole batch of findings goes out as one message, so pass 1.
//
// The bucket capacity is the channel's per-minute limit, refilled at a constant rate.
// ratePerMin<=0 means unlimited, returning a finite but large-enough value so a single round
// loop isn't held hostage by an endless backlog.
//
// The want cap is required: without it the whole bucket would just be drained, while the caller
// has its own per-round cap — extra tokens would go unused and vanish before the next refill,
// making the saved-up burst capacity permanently unreachable, and even "no pending deliveries
// this round" would still cost a deduction.
func (n *Notifier) takeTokens(channelID int64, ratePerMin, want int, now time.Time) int {
	if want <= 0 {
		return 0
	}
	if ratePerMin <= 0 {
		return min(want, notifyUnlimitedBurstPerTick)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	b := n.buckets[channelID]
	if b == nil {
		b = &notifyBucket{tokens: float64(ratePerMin), lastFill: now}
		n.buckets[channelID] = b
	}
	// Refill based on real elapsed time, at a rate of ratePerMin/60 per second.
	if elapsed := now.Sub(b.lastFill).Seconds(); elapsed > 0 {
		b.tokens = minF(float64(ratePerMin), b.tokens+elapsed*float64(ratePerMin)/60)
		b.lastFill = now
	}
	// Add a tiny epsilon before truncating: token counts are accumulated in floating point, and
	// filling in two halves can yield 0.5 + 0.5 = 0.9999999999, which int() would cut to 0 —
	// a mathematically full bucket yielding no tokens. 1e-9 is far below one token and won't
	// let a genuine deficit through.
	take := min(int(b.tokens+1e-9), want)
	if take <= 0 {
		return 0
	}
	b.tokens -= float64(take)
	return take
}

// enabled reads the master switch.
func (n *Notifier) enabled() bool {
	return n.pg.GetBool(settingNotifyEnabled, true)
}

// publicBaseURL returns the external address used for links, with trailing slashes trimmed.
func (n *Notifier) publicBaseURL() string {
	v, ok, err := n.pg.GetSetting(settingNotifyPublicBaseURL)
	if err != nil || !ok {
		return ""
	}
	return trimTrailingSlash(v)
}

// digestInterval returns the digest interval, falling back to the default when invalid or unset.
func (n *Notifier) digestInterval() time.Duration {
	v, ok, err := n.pg.GetSetting(settingNotifyDigestMinutes)
	if err != nil || !ok {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	m := 0
	if _, err := fmt.Sscanf(v, "%d", &m); err != nil || m <= 0 {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	return time.Duration(m) * time.Minute
}

// parseSnapshot parses the event snapshot corresponding to a delivery.
func parseSnapshot(dl *db.NotificationDelivery) (notify.Snapshot, error) {
	var snap notify.Snapshot
	if len(dl.Snapshot) == 0 {
		return snap, fmt.Errorf("event snapshot for delivery %d is empty", dl.ID)
	}
	if err := json.Unmarshal(dl.Snapshot, &snap); err != nil {
		return snap, fmt.Errorf("failed to parse event snapshot for delivery %d: %w", dl.ID, err)
	}
	if snap.Kind == "" {
		// The event kind comes from the event row; the copy in the snapshot may have been
		// written by an older version.
		snap.Kind = dl.EventKind
	}
	return snap, nil
}

func deliveryIDs(deliveries []*db.NotificationDelivery) []int64 {
	out := make([]int64, 0, len(deliveries))
	for _, dl := range deliveries {
		out = append(out, dl.ID)
	}
	return out
}

func trimTrailingSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func minF(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
