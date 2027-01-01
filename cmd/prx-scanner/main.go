package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pfsdev-lab/prx-scanner/internal/scanner"
)

func main() {
	inputFile := flag.String("input", "", "read proxy IPs/hostnames from a text file")
	concurrency := flag.Int("concurrency", 16, "maximum concurrent candidates (1-256)")
	timeout := flag.Duration("timeout", 10*time.Second, "timeout per TCP/TLS/HTTP stage")
	flag.Parse()
	if *concurrency < 1 || *concurrency > 256 {
		fatal("-concurrency must be between 1 and 256")
	}

	inputs := flag.Args()
	if *inputFile != "" {
		file, err := os.Open(*inputFile)
		if err != nil {
			fatal(err.Error())
		}
		defer file.Close()
		input := bufio.NewScanner(file)
		input.Buffer(make([]byte, 4096), 1024*1024)
		for input.Scan() {
			line := strings.TrimSpace(input.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				inputs = append(inputs, line)
			}
		}
		if err := input.Err(); err != nil {
			fatal(err.Error())
		}
	}
	if len(inputs) == 0 {
		fatal("provide targets as arguments or use -input FILE")
	}

	ctx := context.Background()
	jobs := make(chan scanner.Target)
	results := make(chan scanner.Result, len(inputs))
	var workers sync.WaitGroup
	cfg := scanner.DefaultConfig()
	cfg.Timeout = *timeout

	for i := 0; i < *concurrency; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for target := range jobs {
				results <- scanner.Check(ctx, target, cfg)
			}
		}()
	}
	go func() {
		defer close(jobs)
		seen := make(map[string]bool)
		for _, raw := range inputs {
			resolveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			targets, err := scanner.Resolve(resolveCtx, raw, scanner.DefaultDOHEndpoint)
			cancel()
			if err != nil {
				fmt.Fprintf(os.Stderr, "resolve %q: %v\n", raw, err)
				continue
			}
			for _, target := range targets {
				key := strings.ToLower(target.Address())
				if !seen[key] {
					seen[key] = true
					jobs <- target
				}
			}
		}
	}()
	go func() {
		workers.Wait()
		close(results)
	}()

	encoder := json.NewEncoder(os.Stdout)
	for result := range results {
		if err := encoder.Encode(result); err != nil {
			fatal(err.Error())
		}
	}
}

func fatal(message string) {
	fmt.Fprintln(os.Stderr, "prx-scanner:", message)
	os.Exit(2)
}
