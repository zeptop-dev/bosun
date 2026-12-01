package hostupdate

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallationStatusUsesPrivateRunningProcessSocket(t *testing.T) {
	// Keep the Unix address below macOS's sockaddr_un length limit.
	dir, err := os.MkdirTemp("/tmp", "bosun-ready-")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer os.RemoveAll(dir)
	if err = Readiness(ctx, "bosun", "test-version", dir, nil, func() any {
		return map[string]bool{"state_received": true, "initial_apply_attempted": true, "first_report_confirmed": false, "doctor_completed": false}
	}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, ".bosun-ready.sock"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("socket is not private", st, err)
	}
	status, err := InstallationStatus(dir)
	if err != nil || !status["state_received"] || status["first_report_confirmed"] {
		t.Fatal(status, err)
	}
	if err = Healthcheck("bosun", "test-version", dir); err != nil {
		t.Fatal(err)
	}
	if err = Healthcheck("bosun", "different-version", dir); err == nil {
		t.Fatal("health check accepted a different process version")
	}
}
