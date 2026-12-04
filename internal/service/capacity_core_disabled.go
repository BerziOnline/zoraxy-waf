//go:build !capacitybench

package service

type capacityCounters struct{}

func (s *Service) capacityRecord(string, bool) {}
func (s *Service) capacitySnapshot() any       { return nil }
