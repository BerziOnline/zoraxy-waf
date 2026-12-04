package config

// QoS is automatic and adds no persisted configuration fields. max_concurrent
// remains the total ceiling, with the expanded field budget valid on every CPU count.
func (c Config) QoSLimits(cores int) (total, heavy int) {
	cores = max(1, cores)
	total = min(c.MaxConcurrent, 2*cores)
	fields := 1
	for _, v := range c.FieldConfigurations() {
		fields = max(fields, v.MaxFields)
	}
	total = max(1, min(total, MaxExpandedFieldSlots/fields))
	heavy = min(total, max(1, cores-1))
	return
}
func (c Config) QoSClassification() (fields, textBytes int) { return 64, 4096 }
