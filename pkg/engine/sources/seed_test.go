package sources

import (
	"testing"

	v1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestCompositeStore_Seed(t *testing.T) {
	store := newCompositeStore()
	newer := &v1.ValidatingPolicy{ObjectMeta: metav1.ObjectMeta{Name: "policy", ResourceVersion: "2"}}
	older := &v1.ValidatingPolicy{ObjectMeta: metav1.ObjectMeta{Name: "policy", ResourceVersion: "1"}}
	// a reconcile stored a newer version before the seed ran
	store.handlePolicy("/policy", newer, false)
	store.seedPolicy("/policy", older)
	assert.Equal(t, "2", store.policies["policy"].policy.ResourceVersion)

	// seeding links exceptions to seeded policies
	store.seedPolicy("/other", &v1.ValidatingPolicy{ObjectMeta: metav1.ObjectMeta{Name: "other"}})
	exception := &v1.PolicyException{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "exc"},
		Spec:       v1.PolicyExceptionSpec{PolicyRefs: []v1.PolicyRef{{Name: "other", Kind: "ValidatingPolicy"}}},
	}
	store.seedPolex("ns/exc", exception)
	assert.Contains(t, store.policies["other"].exceptions, "ns/exc")
}

func TestCompositeStore_SeedSkipsDeletedDuringSync(t *testing.T) {
	store := newCompositeStore()
	policy := &v1.ValidatingPolicy{ObjectMeta: metav1.ObjectMeta{Name: "policy", ResourceVersion: "1"}}
	exception := &v1.PolicyException{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "exc"},
		Spec:       v1.PolicyExceptionSpec{PolicyRefs: []v1.PolicyRef{{Name: "policy", Kind: "ValidatingPolicy"}}},
	}
	// Sync starts and lists both objects
	store.beginSeed()
	// the objects are deleted before the seed runs
	store.handlePolicy("/policy", nil, true)
	store.handlePolex("ns/exc", nil, true)
	// the seed uses the stale list
	store.seedPolicy("/policy", policy)
	store.seedPolex("ns/exc", exception)
	store.endSeed()
	assert.NotContains(t, store.policies, "policy")
	assert.NotContains(t, store.exceptions, "ns/exc")

	// deletes outside a sync are not recorded
	store.handlePolicy("/policy", nil, true)
	store.beginSeed()
	store.seedPolicy("/policy", policy)
	store.endSeed()
	assert.Contains(t, store.policies, "policy")
}
