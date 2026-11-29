package options

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestLifecycle_ValidateShutdownTimeout(t *testing.T) {
	for _, tc := range []struct {
		timeout time.Duration
		wantErr bool
	}{
		{timeout: time.Second},
		{timeout: 0, wantErr: true},
		{timeout: -time.Second, wantErr: true},
	} {
		o := Lifecycle{DefaultDecision: "allow", ShutdownTimeout: tc.timeout}
		_, err := o.Validate()
		if tc.wantErr {
			assert.Error(t, err, tc.timeout)
		} else {
			assert.NoError(t, err, tc.timeout)
		}
	}
}
