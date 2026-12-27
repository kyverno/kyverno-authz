package sources

import (
	"fmt"
	"io/fs"
	"sync"

	vpolv1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	vpolv1alpha1 "github.com/kyverno/api/api/policies.kyverno.io/v1alpha1"
	vpolv1beta1 "github.com/kyverno/api/api/policies.kyverno.io/v1beta1"
	"github.com/kyverno/kyverno-authz/pkg/data"
	"github.com/kyverno/pkg/ext/file"
	"github.com/kyverno/pkg/ext/resource/convert"
	"github.com/kyverno/pkg/ext/resource/loader"
	"github.com/kyverno/pkg/ext/yaml"
	"sigs.k8s.io/kubectl-validate/pkg/openapiclient"
)

var (
	vpolGVKv1alpha1  = vpolv1alpha1.SchemeGroupVersion.WithKind("ValidatingPolicy")
	vpolGVKv1beta1   = vpolv1beta1.SchemeGroupVersion.WithKind("ValidatingPolicy")
	vpolGVKv1        = vpolv1.SchemeGroupVersion.WithKind("ValidatingPolicy")
	polexGVKv1alpha1 = vpolv1alpha1.SchemeGroupVersion.WithKind("PolicyException")
	polexGVKv1beta1  = vpolv1beta1.SchemeGroupVersion.WithKind("PolicyException")
	polexGVKv1       = vpolv1.SchemeGroupVersion.WithKind("PolicyException")
)

type document = []byte

func defaultLoader(_fs func() (fs.FS, error)) (loader.Loader, error) {
	if _fs == nil {
		_fs = data.Crds
	}
	crdsFs, err := _fs()
	if err != nil {
		return nil, err
	}
	return loader.New(openapiclient.NewLocalCRDFiles(crdsFs))
}

var DefaultLoader = sync.OnceValues(func() (loader.Loader, error) { return defaultLoader(nil) })

// LoadPolicies fails the entire source on load errors so the server cannot
// start with a partial set of policies.
func LoadPolicies(f fs.FS) ([]*vpolv1.ValidatingPolicy, []*vpolv1.PolicyException, error) {
	policies := []*vpolv1.ValidatingPolicy{}
	policyExceptions := []*vpolv1.PolicyException{}

	err := fs.WalkDir(f, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("failed to walk policy source at %s: %w", path, walkErr)
		}
		if entry.IsDir() || !file.IsYamlOrJson(path) {
			return nil
		}
		docs, err := getDocuments(f, path)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", path, err)
		}
		ldr, err := DefaultLoader()
		if err != nil {
			return fmt.Errorf("failed to create policy loader: %w", err)
		}
		for i, doc := range docs {
			gvk, untyped, err := ldr.Load(doc)
			if err != nil {
				// The loader only has policy schemas. Skip unrelated resources,
				// but keep parse errors and unsupported policy versions.
				if gvk.Kind != "" && gvk.Group != vpolGVKv1.Group &&
					gvk.Kind != vpolGVKv1.Kind && gvk.Kind != polexGVKv1.Kind {
					continue
				}
				return fmt.Errorf("failed to load %s document %d: %w", path, i+1, err)
			}
			switch gvk {
			case vpolGVKv1alpha1, vpolGVKv1beta1, vpolGVKv1:
				typed, err := convert.To[vpolv1.ValidatingPolicy](untyped)
				if err != nil {
					return fmt.Errorf("failed to convert %s document %d to ValidatingPolicy: %w", path, i+1, err)
				}
				policies = append(policies, typed)
			case polexGVKv1, polexGVKv1alpha1, polexGVKv1beta1:
				typed, err := convert.To[vpolv1.PolicyException](untyped)
				if err != nil {
					return fmt.Errorf("failed to convert %s document %d to PolicyException: %w", path, i+1, err)
				}
				policyExceptions = append(policyExceptions, typed)
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	return policies, policyExceptions, nil
}

func getDocuments(f fs.FS, path string) ([]document, error) {
	data, err := fs.ReadFile(f, path)
	if err != nil {
		return nil, err
	}
	if file.IsYaml(path) {
		return yaml.SplitDocuments(data)
	}
	return []document{data}, nil
}
