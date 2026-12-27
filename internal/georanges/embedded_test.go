package georanges

import "testing"

// TestEmbedded_HasSubstantialData catches the file going missing or
// being accidentally truncated by a bad regeneration -- an empty or
// tiny embedded snapshot would defeat the entire point of having one
// (see embedded.go's own doc comment for why this exists at all).
func TestEmbedded_HasSubstantialData(t *testing.T) {
	table := Embedded()
	if got := table.Len(); got < 5000 {
		t.Fatalf("Embedded().Len() = %d, want at least 5000 -- looks truncated", got)
	}
}

// TestEmbedded_MatchesRealAddresses spot-checks a few addresses this
// project has directly confirmed are Russian-registered and covered by
// this data source this session (Yandex, Ozon, T-Bank ranges).
func TestEmbedded_MatchesRealAddresses(t *testing.T) {
	table := Embedded()
	for _, ip := range []string{
		"213.180.193.76", // Yandex, 213.180.192.0/19
		"158.160.138.33", // Yandex Cloud, 158.160.0.0/16
		"185.73.193.68",  // Ozon, 185.73.192.0/22
		"178.130.128.21", // T-Bank, 178.130.128.0/23
	} {
		if _, ok := table.Lookup(ip); !ok {
			t.Errorf("Lookup(%s): want a match, got none", ip)
		}
	}
}

// TestEmbedded_HasTheASNLayer is the regression that made the ASN layer
// necessary, asserted against the shipped data file rather than a
// fixture -- a unit test on hand-written input cannot notice the real
// list losing such ranges again.
//
// The registry files do not give 72.56.0.0/20 to Russia, so for as long
// as this list came from them alone it contained nothing at all in
// 72.0.0.0/8 and the veto could not fire there. The networks announcing
// it are plainly RU in those same files, which is what
// cmd/georanges-gen's second layer picks up. See that command's doc
// comment and the russia-ip-exclusion-plan memory.
func TestEmbedded_HasTheASNLayer(t *testing.T) {
	table := Embedded()
	const addr = "72.56.1.1"
	cidr, ok := table.Lookup(addr)
	if !ok {
		t.Fatalf("Lookup(%s): no match -- the ASN layer is missing from the shipped list", addr)
	}
	t.Logf("%s matched %s", addr, cidr)

	// And the block-level veto has to see it too: it was a neighbour's /24
	// promotion that dragged a server in Russia into the tunnel.
	if !table.Overlaps("72.56.1.0/24") {
		t.Error("Overlaps(72.56.1.0/24) = false -- a neighbouring promotion would still sweep the address in")
	}
}

// TestEmbedded_CoversRegistryOnlyRanges guards the other direction: the
// ASN layer is additive, and a regeneration that somehow shipped only
// iptoasn's view would quietly drop allocated-but-unannounced space the
// registry layer legitimately claims.
func TestEmbedded_CoversRegistryOnlyRanges(t *testing.T) {
	table := Embedded()
	if got := table.Len(); got < 8000 {
		t.Errorf("Embedded().Len() = %d, want at least 8000 -- the union of both layers should be larger than either", got)
	}
}
