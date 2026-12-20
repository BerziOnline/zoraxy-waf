package service

import "zoraxy-waf-plugin/internal/names"

// Names is the host-name cache for display (nil when none is set).
func (s *Service) Names() *names.Cache { return s.opts.Names }
