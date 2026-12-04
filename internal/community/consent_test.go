package community

import "testing"

func TestConsentCannotMoveToDifferentBroker(t *testing.T) {
	q, s, path := queueTest(t, nil)
	if err := q.SetOptIn(true); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(sample()); err != nil {
		t.Fatal(err)
	}
	q.Close()
	moved, err := OpenQueue(path, "https://other-broker.invalid/v1/proposals")
	if err == nil {
		moved.Close()
		t.Fatal("old opt-in authorized a different broker")
	}
	same, err := OpenQueue(path, s.URL+"/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer same.Close()
	if !same.Enabled() || len(same.Entries()) != 1 {
		t.Fatal("rejected destination change damaged original queue")
	}
}
