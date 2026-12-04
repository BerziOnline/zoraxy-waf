package events

import "encoding/json"

// Remember absent measurements on old records; a measured zero is different.
func (e *Event) UnmarshalJSON(data []byte) error {
	type plain Event
	var row struct {
		*plain
		Wait    *float64 `json:"wait_ms"`
		Inspect *float64 `json:"inspect_ms"`
	}
	*e = Event{}
	row.plain = (*plain)(e)
	if err := json.Unmarshal(data, &row); err != nil {
		return err
	}
	e.timingMissing = row.Wait == nil
	if row.Wait != nil {
		e.WaitMS = *row.Wait
	}
	if row.Inspect != nil {
		e.InspectMS = *row.Inspect
	}
	return nil
}
