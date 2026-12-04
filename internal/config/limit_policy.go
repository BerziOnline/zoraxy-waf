package config

import "fmt"

const (
	URLFieldOverflowBlock  = "block"
	URLFieldOverflowPrefix = "prefix"
	OversizeReject         = "reject"
	OversizePrefix         = "prefix"
	OversizeLegacy         = "legacy"
)

func legacyURLAction(bodyAction string) string {
	if bodyAction == FieldOverflowPrefix {
		return URLFieldOverflowPrefix
	}
	return URLFieldOverflowBlock
}

func validateLimitActions(url, structured, upload string) error {
	if upload == OversizePrefix {
		return fmt.Errorf("upload_oversize prefix requires an explicit host/method/path budget; use reject or retain legacy compatibility")
	}
	if url != "" && url != URLFieldOverflowBlock && url != URLFieldOverflowPrefix {
		return fmt.Errorf("url_field_overflow must be block or prefix (empty inherits legacy policy)")
	}
	for _, a := range []struct{ key, value string }{{"structured_oversize", structured}, {"upload_oversize", upload}} {
		if a.value != "" && a.value != OversizeReject && a.value != OversizePrefix && a.value != OversizeLegacy {
			return fmt.Errorf("%s must be reject, prefix or legacy (host empty inherits)", a.key)
		}
	}
	return nil
}
