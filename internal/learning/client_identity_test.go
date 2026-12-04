package learning

import "testing"

func TestClientIdentity(t *testing.T) {
	if hashIP("::ffff:10.0.0.2") != hashIP("10.0.0.2") {
		t.Fatal("mapped and native forms create two learning clients")
	}
}
