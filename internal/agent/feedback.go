package agent

import (
	"context"
	"encoding/json"
	"time"

	"github.com/zeptop-dev/bosun/pkg/agentproto"
)

type feedbackSender interface {
	Feedback(context.Context, agentproto.Feedback) error
}

func (a *Agent) queueFeedback() {
	select {
	case a.feedbackNow <- struct{}{}:
	default:
	}
}

// Called only by Run. It neither reads nor resets any core traffic counter.
func (a *Agent) executionFeedback() agentproto.Feedback {
	cores := a.CoreStatus()
	a.statusMu.Lock()
	applied := ""
	if a.appliedCoreRevision != "" && a.appliedCoreRevision == a.appliedForwardRevision {
		applied = a.appliedCoreRevision
	}
	doctor := a.lastDoctor
	var raw json.RawMessage
	if doctor != nil {
		raw, _ = json.Marshal(doctor)
	}
	a.statusMu.Unlock()
	receipt := a.configReceipt(applied, cores)
	return agentproto.Feedback{AppliedRevision: applied, ConfigReceipt: receipt, RenderedConfig: a.renderedConfig(receipt, cores), Doctor: raw}
}

// One in-flight feedback and one coalesced dirty flag. Failures rebuild fresh
// evidence after backoff; a stale success is never replayed to renew freshness.
type feedbackTransport struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan error
	busy    bool
	pending bool
	retryAt time.Time
}

func newFeedbackTransport(ctx context.Context) *feedbackTransport {
	ctx, cancel := context.WithCancel(ctx)
	return &feedbackTransport{ctx: ctx, cancel: cancel, done: make(chan error, 1), pending: true}
}
func (t *feedbackTransport) close() {
	t.cancel()
	if t.busy {
		<-t.done
	}
}
func (t *feedbackTransport) send(sender feedbackSender, in agentproto.Feedback) {
	t.busy = true
	t.pending = false
	go func() {
		ctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		defer cancel()
		t.done <- sender.Feedback(ctx, in)
	}()
}

// InstallationStatus is safe local evidence, not a claim of end-to-end proxy
// health. In particular an attempted initial apply is not an applied receipt.
func (a *Agent) InstallationStatus() any {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	return map[string]bool{"state_received": !a.status.LastPull.IsZero(), "initial_apply_attempted": a.status.Ready, "first_report_confirmed": !a.lastReport.IsZero(), "doctor_completed": a.lastDoctor != nil}
}
