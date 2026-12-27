package sources

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/kyverno/pkg/ext/resource/loader"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"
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
		{"unknown exception group", "bad.yaml", "apiVersion: example.com/v1\nkind: PolicyException\n"},
		{"unknown kind", "bad.yaml", strings.Replace(denyPolicy, "ValidatingPolicy", "ValidatingPolcy", 1)},
		{"invalid policy", "bad.yaml", strings.Replace(denyPolicy, "validations:", "unknownField:", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policies, exceptions, err := LoadPolicies(fstest.MapFS{
				tc.path: {Data: []byte(tc.data)},
			})
			require.ErrorContains(t, err, tc.path)
			require.Nil(t, policies)
			require.Nil(t, exceptions)
		})
	}
}

func TestLoadPoliciesRejectsPartialBundle(t *testing.T) {
	policies, exceptions, err := LoadPolicies(fstest.MapFS{
		"team/bundle.yaml": {Data: []byte(denyPolicy + "---\nkind: [")},
	})
	require.ErrorContains(t, err, "team/bundle.yaml document 2")
	require.Nil(t, policies)
	require.Nil(t, exceptions)
}

func TestLoadPoliciesReturnsFilesystemErrors(t *testing.T) {
	t.Run("missing source", func(t *testing.T) {
		_, _, err := LoadPolicies(os.DirFS(filepath.Join(t.TempDir(), "missing")))
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
	t.Run("unreadable policy", func(t *testing.T) {
		_, _, err := LoadPolicies(fstest.MapFS{
			"team/policy.yaml": {Mode: fs.ModeSymlink, Data: []byte("missing")},
		})
		require.ErrorIs(t, err, fs.ErrNotExist)
		require.ErrorContains(t, err, "team/policy.yaml")
	})
}

func TestLoadPoliciesReadsNestedFiles(t *testing.T) {
	for _, version := range []string{"v1", "v1beta1", "v1alpha1"} {
		t.Run(version, func(t *testing.T) {
			policy := strings.Replace(denyPolicy, "/v1", "/"+version, 1)
			policies, _, err := LoadPolicies(fstest.MapFS{
				"team/policy.yaml": {Data: []byte(policy)},
				"other.yaml":       {Data: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: other\n")},
				"README.md":        {Data: []byte("not a policy")},
			})
			require.NoError(t, err)
			require.Len(t, policies, 1)
			require.Equal(t, "deny-all", policies[0].Name)
			require.Equal(t, "policies.kyverno.io/"+version, policies[0].APIVersion)
		})
	}
}

func TestLoadPoliciesAcceptsEmptySource(t *testing.T) {
	policies, exceptions, err := LoadPolicies(fstest.MapFS{})
	require.NoError(t, err)
	require.Empty(t, policies)
	require.Empty(t, exceptions)
}

func useTestLoader(t *testing.T, factory func() (loader.Loader, error)) {
	t.Helper()
	original := DefaultLoader
	t.Cleanup(func() { DefaultLoader = original })
	DefaultLoader = factory
}

func TestLoadPoliciesPropagatesSchemaReadError(t *testing.T) {
	useTestLoader(t, func() (loader.Loader, error) {
		return defaultLoader(func() (fs.FS, error) { return nil, fs.ErrPermission })
	})

	policies, exceptions, err := LoadPolicies(fstest.MapFS{
		"policy.yaml": {Data: []byte(denyPolicy)},
	})
	require.ErrorIs(t, err, fs.ErrPermission)
	require.ErrorContains(t, err, "failed to create policy loader")
	require.Nil(t, policies)
	require.Nil(t, exceptions)
}

// Decode without schema validation to exercise typed conversion when the
// schema accepts a field that the Go type cannot represent.
type decodeOnlyLoader struct{}

func (decodeOnlyLoader) Load(doc []byte) (schema.GroupVersionKind, unstructured.Unstructured, error) {
	var obj unstructured.Unstructured
	err := yaml.Unmarshal(doc, &obj)
	return obj.GroupVersionKind(), obj, err
}

func TestLoadPoliciesDiscardsBundleOnConversionError(t *testing.T) {
	useTestLoader(t, func() (loader.Loader, error) { return decodeOnlyLoader{}, nil })

	const bundle = denyPolicy + `---
apiVersion: policies.kyverno.io/v1
kind: PolicyException
metadata:
  name: deny-exception
spec:
  evaluationMode: Envoy
  policyRefs:
  - kind: ValidatingPolicy
    name: deny-all
`
	// Both lists must be populated before the failing document is added.
	policies, exceptions, err := LoadPolicies(fstest.MapFS{
		"team/bundle.yaml": {Data: []byte(bundle)},
	})
	require.NoError(t, err)
	require.Len(t, policies, 1)
	require.Len(t, exceptions, 1)
	require.Equal(t, "deny-exception", exceptions[0].Name)

	for _, kind := range []string{"ValidatingPolicy", "PolicyException"} {
		t.Run(kind, func(t *testing.T) {
			bad := "apiVersion: policies.kyverno.io/v1\nkind: " + kind + "\nspec:\n  unknownField: true\n"
			policies, exceptions, err := LoadPolicies(fstest.MapFS{
				"team/bundle.yaml": {Data: []byte(bundle + "---\n" + bad)},
			})
			require.ErrorContains(t, err, "team/bundle.yaml document 3 to "+kind)
			require.ErrorContains(t, err, "unknownField")
			require.Nil(t, policies)
			require.Nil(t, exceptions)
		})
	}
}
