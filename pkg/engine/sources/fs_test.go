package sources_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/kyverno/kyverno-authz/pkg/engine/sources"
	"github.com/stretchr/testify/require"
)

const denyPolicy = `apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: deny-all
spec:
  evaluation:
    mode: Envoy
  validations:
  - expression: envoy.Denied(403).Response()
`

func TestLoadPoliciesRejectsInvalidDocuments(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		data string
	}{
		{"malformed YAML", "bad.yaml", "apiVersion: ["},
		{"malformed JSON", "bad.json", `{"kind":`},
		{"unknown version", "bad.yml", strings.Replace(denyPolicy, "/v1", "/v9", 1)},
		{"unknown group", "bad.yaml", strings.Replace(denyPolicy, "policies.kyverno.io", "example.com", 1)},
		{"unknown kind", "bad.yaml", strings.Replace(denyPolicy, "ValidatingPolicy", "ValidatingPolcy", 1)},
		{"invalid policy", "bad.yaml", strings.Replace(denyPolicy, "validations:", "unknownField:", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policies, exceptions, err := sources.LoadPolicies(fstest.MapFS{
				tc.path: {Data: []byte(tc.data)},
			})
			require.ErrorContains(t, err, tc.path)
			require.Nil(t, policies)
			require.Nil(t, exceptions)
		})
	}
}

func TestLoadPoliciesRejectsPartialBundle(t *testing.T) {
	policies, exceptions, err := sources.LoadPolicies(fstest.MapFS{
		"team/bundle.yaml": {Data: []byte(denyPolicy + "---\nkind: [")},
	})
	require.ErrorContains(t, err, "team/bundle.yaml document 2")
	require.Nil(t, policies)
	require.Nil(t, exceptions)
}

func TestLoadPoliciesReturnsFilesystemErrors(t *testing.T) {
	t.Run("missing source", func(t *testing.T) {
		_, _, err := sources.LoadPolicies(os.DirFS(filepath.Join(t.TempDir(), "missing")))
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
	t.Run("unreadable policy", func(t *testing.T) {
		_, _, err := sources.LoadPolicies(fstest.MapFS{
			"team/policy.yaml": {Mode: fs.ModeSymlink, Data: []byte("missing")},
		})
		require.ErrorIs(t, err, fs.ErrNotExist)
		require.ErrorContains(t, err, "team/policy.yaml")
	})
}

func TestLoadPoliciesReadsNestedFiles(t *testing.T) {
	policies, _, err := sources.LoadPolicies(fstest.MapFS{
		"team/policy.yaml": {Data: []byte(denyPolicy)},
		"other.yaml":       {Data: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: other\n")},
		"README.md":        {Data: []byte("not a policy")},
	})
	require.NoError(t, err)
	require.Len(t, policies, 1)
	require.Equal(t, "deny-all", policies[0].Name)
}

func TestLoadPoliciesAcceptsEmptySource(t *testing.T) {
	policies, exceptions, err := sources.LoadPolicies(fstest.MapFS{})
	require.NoError(t, err)
	require.Empty(t, policies)
	require.Empty(t, exceptions)
}
