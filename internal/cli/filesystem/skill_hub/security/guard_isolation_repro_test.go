package security

import (
	"sync"
	"testing"
)

func TestGuardIsolationCanonicalizationAndConcurrency(t *testing.T) {
	// 1. Adding a trusted repo on g1 must NOT leak into global TrustedRepos or
	// into an independent Guard instance g2.
	g1 := NewGuard()
	g2 := NewGuard()

	g1.AddTrustedRepo("AcmeOrg/CustomSkill")
	if g2.IsTrustedRepo("AcmeOrg/CustomSkill") || g2.IsTrustedRepo("acmeorg/customskill") {
		t.Fatalf("g1.AddTrustedRepo leaked into independent Guard instance g2 (shared global map)")
	}
	if TrustedRepos["AcmeOrg/CustomSkill"] || TrustedRepos["acmeorg/customskill"] {
		t.Fatalf("g1.AddTrustedRepo mutated package-level TrustedRepos map")
	}

	// 2. AddTrustedRepo must canonicalize case/URL form so ResolveTrustLevel
	// and IsTrustedRepo actually recognize the newly trusted repository.
	if got := g1.ResolveTrustLevel("github", "https://github.com/AcmeOrg/CustomSkill/tree/main"); got != "trusted" {
		t.Fatalf("g1.ResolveTrustLevel after AddTrustedRepo(\"AcmeOrg/CustomSkill\") = %q, want \"trusted\"", got)
	}
	if !g1.IsTrustedRepo("https://github.com/acmeorg/customskill") {
		t.Fatalf("g1.IsTrustedRepo did not recognize canonical form of added repo")
	}

	// 3. Separate Guard instances must be safe to mutate/read concurrently without
	// racing on shared package-level maps.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ga := NewGuard()
		for i := 0; i < 200; i++ {
			ga.AddTrustedRepo("org/repo-a")
		}
	}()
	go func() {
		defer wg.Done()
		gb := NewGuard()
		for i := 0; i < 200; i++ {
			_ = gb.ResolveTrustLevel("github", "org/repo-a")
		}
	}()
	wg.Wait()
}
