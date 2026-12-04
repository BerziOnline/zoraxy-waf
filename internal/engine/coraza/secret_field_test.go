package coraza

import (
	"math/rand"
	"net/url"
	"strings"
	"testing"

	"zoraxy-waf-plugin/internal/engine"
)

// authentik's generate_key(): 128 characters from letters, digits and punctuation.
const authentikKeyAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"

func authentikKey(rng *rand.Rand) string {
	var b strings.Builder
	for i := 0; i < 128; i++ {
		b.WriteByte(authentikKeyAlphabet[rng.Intn(len(authentikKeyAlphabet))])
	}
	return b.String()
}

func deviceCodeRequest(code, clientID string) *engine.Request {
	v := url.Values{}
	v.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	v.Set("client_id", clientID)
	v.Set("device_code", code)
	r := post("/application/o/token/", "application/x-www-form-urlencoded", v.Encode())
	r.Header["User-Agent"] = []string{"Go-http-client/2.0"}
	return r
}

func TestRequestRuleIDsCoverTheRuleSet(t *testing.T) {
	list, err := requestRuleIDs()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[int]bool{}
	for _, id := range list {
		ids[id] = true
	}
	if len(ids) < 150 {
		t.Fatalf("only %d argument rule ids found", len(ids))
	}
	for _, id := range []int{920270, 921200, 930120, 932125, 933180, 934140, 941100, 942100, 942190, 944150} {
		if !ids[id] {
			t.Fatalf("rule %d missing", id)
		}
	}
	// Rules that never read arguments need no target removal.
	for _, id := range []int{920280, 920350} {
		if ids[id] {
			t.Fatalf("rule %d reads no argument and must not be listed", id)
		}
	}
	t.Logf("%d argument rules", len(ids))
}

// A field exception also covers rules that read only the query arguments
// (CRS 921 reads ARGS_GET for header injection).
func TestFieldExceptionCoversQueryArguments(t *testing.T) {
	r := get("/application/o/authorize/?client_secret=a%0d%0aSet-Cookie:%20x%3D1")
	if d := inspect(t, r, engine.Options{}); !d.Interrupted {
		t.Fatalf("baseline must block: %v", ruleIDs(d))
	}
	ex := engine.Options{Exclusions: []engine.Exclusion{{AllRules: true, Argument: "client_secret"}}}
	if d := inspect(t, r, ex); d.Interrupted || len(d.Matches) > 0 {
		t.Fatalf("query argument still inspected: %v", ruleIDs(d))
	}
	one := engine.Options{Exclusions: []engine.Exclusion{}}
	for _, m := range inspect(t, r, engine.Options{}).Matches {
		if m.RuleID >= 921000 && m.RuleID < 922000 {
			one.Exclusions = append(one.Exclusions, engine.Exclusion{RuleID: m.RuleID, Argument: "client_secret"})
		}
	}
	if len(one.Exclusions) == 0 {
		t.Fatal("no 921 rule fired on the query argument")
	}
	for _, m := range inspect(t, r, one).Matches {
		if m.RuleID >= 921000 && m.RuleID < 922000 {
			t.Fatalf("single-rule field exception missed the query argument: %d", m.RuleID)
		}
	}
}

// Random device codes trip CRS by chance (about every fifth at PL1, all at
// PL2). With the field taken out of all rules none blocks, while attacks in
// the other fields of the same request still do.
func TestSecretFieldIsNotInspected(t *testing.T) {
	rng := rand.New(rand.NewSource(20261104))
	codes := make([]string, 200)
	for i := range codes {
		codes[i] = authentikKey(rng)
	}
	const client = "Zk3pQ8vW2rT6yN1mL4xB7cJ9hF0dS5gA2eR8tU3o"
	secret := []engine.Exclusion{{AllRules: true, Argument: "device_code"}}
	for _, pl := range []int{1, 2} {
		without, with := 0, 0
		for _, c := range codes {
			if inspect(t, deviceCodeRequest(c, client), engine.Options{ParanoiaLevel: pl}).Interrupted {
				without++
			}
			if d := inspect(t, deviceCodeRequest(c, client), engine.Options{ParanoiaLevel: pl, Exclusions: secret}); d.Interrupted {
				with++
				t.Logf("PL%d still blocked: %v", pl, ruleIDs(d))
			}
		}
		if without < len(codes)/10 {
			t.Fatalf("PL%d: only %d of %d codes trip CRS without the exception; the fixture no longer shows the problem", pl, without, len(codes))
		}
		if with != 0 {
			t.Fatalf("PL%d: %d of %d codes still blocked with the field not inspected", pl, with, len(codes))
		}
	}
	for _, field := range []string{"client_id", "grant_type"} {
		v := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "client_id": {client}, "device_code": {"abc"}}
		v.Set(field, "1' UNION SELECT password FROM users--")
		r := post("/application/o/token/", "application/x-www-form-urlencoded", v.Encode())
		if !inspect(t, r, engine.Options{Exclusions: secret}).Interrupted {
			t.Fatalf("an attack in %s must still block", field)
		}
	}
	// AllRules never applies to a whole request.
	r := deviceCodeRequest("abc", "1' UNION SELECT password FROM users--")
	if !inspect(t, r, engine.Options{Exclusions: []engine.Exclusion{{AllRules: true}}}).Interrupted {
		t.Fatal("an AllRules exclusion without a field must not disable inspection")
	}
}
