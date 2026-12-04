// Package protocolscope defines safe protocol variants shared by runtime gates.
package protocolscope

func Valid(rule int, argument, variant, media string) bool {
	if argument != "" || media != "" {
		return false
	}
	switch variant {
	case "empty-body":
		return rule == 920180
	case "body-form":
		return rule == 920420
	}
	return false
}
