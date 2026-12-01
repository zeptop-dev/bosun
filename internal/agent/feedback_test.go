package agent

import (
	"testing"
	"time"
)

func TestExecutionFeedbackDoesNotCollectOrResetTraffic(t *testing.T) {
	a, c, _ := checkpointRig(t)
	c.bytes = 1234
	before := a.lastReport
	_ = a.executionFeedback()
	if c.bytes != 1234 || a.lastReport != before {
		t.Fatal("execution receipt sampled traffic or acknowledged accounting")
	}
	a.queueFeedback()
	a.queueFeedback()
	select {
	case <-a.feedbackNow:
	case <-time.After(time.Second):
		t.Fatal("feedback not scheduled")
	}
	select {
	case <-a.feedbackNow:
		t.Fatal("feedback burst was not coalesced")
	default:
	}
}
