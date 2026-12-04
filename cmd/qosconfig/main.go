//go:build capacitybench

// qosconfig exercises the real config.Save/Load, including the old loader when
// copied unchanged into the 7f491ee archive. QoS has no persisted settings.
package main

import (
	"flag"
	"fmt"
	"os"
	"zoraxy-waf-plugin/internal/config"
)

func main() {
	path := flag.String("path", "config.json", "config path")
	write := flag.Bool("write", false, "write configuration")
	flag.Parse()
	if *write {
		c := config.Default()
		c.Mode = config.ModeBlock
		if err := config.Save(*path, c); err != nil {
			panic(err)
		}
	}
	c, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("CONFIG_LOAD_OK max_concurrent=%d\n", c.MaxConcurrent)
}
