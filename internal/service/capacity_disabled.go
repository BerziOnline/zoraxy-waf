//go:build !capacitybench

package service

import "context"

func capacityBegin(context.Context) func(string) { return func(string) {} }
