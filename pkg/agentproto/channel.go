package agentproto

import "encoding/json"

const (
	ChannelVersionHeader  = "X-Bosun-Channel-Version"
	ChannelVersion        = "1"
	ChannelRevisionHeader = "X-Bosun-Channel-Revision"
	ChannelModeHeader     = "X-Bosun-Channel-Mode"
	ChannelActiveHeader   = "X-Bosun-Channel-Active"
	ChannelReasonHeader   = "X-Bosun-Channel-Reason"
	ChannelMaxBytes       = 64 << 20
)

func ValidChannelMode(mode string) bool {
	switch mode {
	case "auto", "websocket", "http", "pull":
		return true
	}
	return false
}

// ChannelFrame transports only the existing authenticated agent operations.
// IDs correlate responses; they do not replace traffic journal identities.
type ChannelFrame struct {
	ID      uint64            `json:"id"`
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
	Status  int               `json:"status,omitempty"`
}

// Feedback contains execution evidence only. No counters are collected/ACKed.
type Feedback struct {
	AppliedRevision string                `json:"applied_revision,omitempty"`
	ConfigReceipt   *ConfigReceipt        `json:"config_receipt,omitempty"`
	RenderedConfig  *RenderedConfigReport `json:"rendered_config,omitempty"`
	Doctor          json.RawMessage       `json:"doctor,omitempty"`
}
