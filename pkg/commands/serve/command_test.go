package serve_test

import (
	"testing"

	"github.com/kyverno/kyverno-authz/pkg/commands/serve"
	"github.com/stretchr/testify/require"
)

func TestLogFields(t *testing.T) {
	for _, protocol := range []string{"http", "envoy"} {
		t.Run(protocol, func(t *testing.T) {
			cmd, _, err := serve.Command().Find([]string{protocol, "authz-server"})
			require.NoError(t, err)
			for _, value := range []string{"", "decision,", "header", "body", "policy,unknown"} {
				require.ErrorContains(t, cmd.ParseFlags([]string{"--log-fields=" + value}), "invalid log field")
			}
			require.NoError(t, cmd.ParseFlags([]string{"--log-fields=method,path,decision,policy"}))
			require.NoError(t, cmd.ValidateFlagGroups())
			require.NoError(t, cmd.ParseFlags([]string{"--log-msg-format=%[3]s"}))
			require.Error(t, cmd.ValidateFlagGroups())
		})
	}
}
