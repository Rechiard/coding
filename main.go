// mdnsscan - mDNS Network Scanner
// Usage: mdnsscan -target 192.168.1.0/24 -ports 9,5000,445,548 -o result.txt
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mdnsscan/mdnsscan/mdns"
)

var (
	flagTarget  string
	flagPorts   string
	flagTimeout int
	flagWorkers int
	flagVerbose bool
	flagOutput  string
)

func init() {
	flag.StringVar(&flagTarget, "target", "224.0.0.251", "mDNS multicast address or target IP/CIDR")
	flag.StringVar(&flagPorts, "ports", "9,5000,445,548", "comma-separated ports to probe (supports ranges like 80-90)")
	flag.IntVar(&flagTimeout, "timeout", 5, "timeout per host/port in seconds")
	flag.IntVar(&flagWorkers, "workers", 50, "number of concurrent workers")
	flag.BoolVar(&flagVerbose, "v", false, "verbose output")
	flag.StringVar(&flagOutput, "o", "", "output file path (default stdout)")
}

func parsePorts(s string) ([]int, error) {
	var ports []int
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			parts := strings.SplitN(p, "-", 2)
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid port range: %s", p)
			}
			var start, end int
			if _, err := fmt.Sscanf(parts[0], "%d", &start); err != nil {
				return nil, fmt.Errorf("invalid port start: %s", parts[0])
			}
			if _, err := fmt.Sscanf(parts[1], "%d", &end); err != nil {
				return nil, fmt.Errorf("invalid port end: %s", parts[1])
			}
			if start <= 0 || end <= 0 || start > end || end > 65535 {
				return nil, fmt.Errorf("invalid port range: %d-%d", start, end)
			}
			for port := start; port <= end; port++ {
				ports = append(ports, port)
			}
		} else {
			var port int
			if _, err := fmt.Sscanf(p, "%d", &port); err != nil {
				return nil, fmt.Errorf("invalid port: %s", p)
			}
			if port <= 0 || port > 65535 {
				return nil, fmt.Errorf("port out of range: %d", port)
			}
			ports = append(ports, port)
		}
	}
	return ports, nil
}

var cidrRe = regexp.MustCompile(`^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d{1,2})$`)

func parseTargets(target string) ([]string, error) {
	m := cidrRe.FindStringSubmatch(target)
	if m == nil {
		if strings.Contains(target, "/") {
			return nil, fmt.Errorf("invalid target: %s (expected IP or CIDR)", target)
		}
		return []string{target}, nil
	}
	ipStr := m[1]
	bits, _ := strconv.Atoi(m[2])

	// Parse base IP
	var ip [4]byte
	for i, part := range strings.Split(ipStr, ".") {
		var b int
		fmt.Sscanf(part, "%d", &b)
		ip[i] = byte(b)
	}

	base := uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
	mask := ^(uint32(0) >> bits)
	networkBase := base & mask

	hostBits := 32 - bits
	if hostBits > 16 {
		return nil, fmt.Errorf("CIDR prefix /%d too large (%d hosts), use /16 or smaller", bits, 1<<hostBits)
	}
	count := uint32(1) << hostBits

	targets := make([]string, 0, count)
	for i := uint32(0); i < count; i++ {
		addr := networkBase | i
		targets = append(targets, fmt.Sprintf("%d.%d.%d.%d",
			addr>>24, (addr>>16)&0xFF, (addr>>8)&0xFF, addr&0xFF))
	}
	return targets, nil
}

func main() {
	log.SetFlags(0)
	flag.Parse()

	if flagTimeout <= 0 {
		log.Fatal("--timeout must be positive")
	}
	if flagWorkers <= 0 {
		log.Fatal("--workers must be positive")
	}

	ports, err := parsePorts(flagPorts)
	if err != nil {
		log.Fatal(err)
	}
	if len(ports) == 0 {
		log.Fatal("no valid ports specified")
	}

	var outF *os.File
	if flagOutput != "" {
		outF, err = os.Create(flagOutput)
		if err != nil {
			log.Fatal(err)
		}
		defer outF.Close()
	}
	w := os.Stdout
	if outF != nil {
		w = outF
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		fmt.Fprintln(os.Stderr, "\n[Interrupted]")
		cancel()
	}()

	targets, err := parseTargets(flagTarget)
	if err != nil {
		log.Fatal(err)
	}

	if flagVerbose {
		fmt.Fprintf(os.Stderr, "[verbose] target=%s ports=%v workers=%d timeout=%ds hosts=%d\n",
			flagTarget, ports, flagWorkers, flagTimeout, len(targets))
	}

	scanCtx, scanCancel := context.WithTimeout(ctx, time.Duration(flagTimeout*len(targets)+30)*time.Second)
	defer scanCancel()

	jobCh := make(chan string, flagWorkers*2)
	resultCh := make(chan mdns.Device, 100)

	var mu sync.Mutex
	devices := make(map[string]*mdns.Device)

	// Result collector
	go func() {
		for dev := range resultCh {
			mu.Lock()
			existing, ok := devices[dev.Addr]
			if !ok {
				devices[dev.Addr] = &mdns.Device{
					Addr:     dev.Addr,
					Services: make(map[string]mdns.Service),
					PTRs:     dev.PTRs,
				}
				existing = devices[dev.Addr]
			}
			for svcKey, svc := range dev.Services {
				merged := svc
				if existingSvc, exists := existing.Services[svcKey]; exists {
					merged = existingSvc
					(&merged).Merge(svc)
				}
				existing.Services[svcKey] = merged
			}
			for _, ptr := range dev.PTRs {
				found := false
				for _, p := range existing.PTRs {
					if p == ptr {
						found = true
						break
					}
				}
				if !found {
					existing.PTRs = append(existing.PTRs, ptr)
				}
			}
			mu.Unlock()
			atomic.AddInt32(&done, 1)
		}
	}()

	// Enqueue targets
	go func() {
		for _, ip := range targets {
			jobCh <- ip
		}
		close(jobCh)
	}()

	// Workers
	var workerWg sync.WaitGroup
	for i := 0; i < flagWorkers; i++ {
		workerWg.Add(1)
		go func(workerID int) {
			defer workerWg.Done()
			for ip := range jobCh {
				select {
				case <-scanCtx.Done():
					return
				default:
				}
				services, ptrs, err := mdns.ScanDevice(scanCtx, ip, ports, time.Duration(flagTimeout)*time.Second)
				if err != nil && flagVerbose {
					fmt.Fprintf(os.Stderr, "[verbose] %s error: %v\n", ip, err)
				}
				if len(services) > 0 || len(ptrs) > 0 {
					resultCh <- mdns.Device{
						Addr:     ip,
						Services: services,
						PTRs:     ptrs,
					}
				}
			}
		}(i)
	}

	workerWg.Wait()
	close(resultCh)

	// Print results
	fmt.Fprintln(w, "services:")
	sorted := make([]*mdns.Device, 0, len(devices))
	for _, d := range devices {
		sorted = append(sorted, d)
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Addr < sorted[j].Addr
	})

	for _, dev := range sorted {
		svcKeys := make([]string, 0, len(dev.Services))
		for key := range dev.Services {
			svcKeys = append(svcKeys, key)
		}
		sort.Strings(svcKeys)
		for _, svcKey := range svcKeys {
			svc := dev.Services[svcKey]
			fmt.Fprintf(w, "%d/tcp %s:\n", svc.Port, svc.Name)
			if svc.MAC != "" {
				fmt.Fprintf(w, "Name=%s [%s]\n", svc.Name, svc.MAC)
			} else {
				fmt.Fprintf(w, "Name=%s\n", svc.Name)
			}
			if svc.IPv4 != "" {
				fmt.Fprintf(w, "IPv4=%s\n", svc.IPv4)
			}
			if svc.IPv6 != "" {
				fmt.Fprintf(w, "IPv6=%s\n", svc.IPv6)
			}
			fmt.Fprintf(w, "Hostname=%s\n", svc.Hostname)
			fmt.Fprintf(w, "TTL=%d\n", svc.TTL)
			if svc.Extra != "" {
				fmt.Fprintf(w, "%s\n", svc.Extra)
			}
			if svc.Path != "" {
				fmt.Fprintf(w, "path=%s\n", svc.Path)
			}
			fmt.Fprintln(w)
		}
	}

	if len(sorted) > 0 {
		seenPtr := make(map[string]bool)
		var allPtrs []string
		for _, dev := range sorted {
			for _, ptr := range dev.PTRs {
				if !seenPtr[ptr] {
					seenPtr[ptr] = true
					allPtrs = append(allPtrs, ptr)
				}
			}
		}
		if len(allPtrs) > 0 {
			fmt.Fprintln(w, "answers:")
			fmt.Fprintln(w, "PTR:")
			sort.Strings(allPtrs)
			for _, ptr := range allPtrs {
				fmt.Fprintf(w, "%s\n", ptr)
			}
		}
	}

	if flagVerbose {
		fmt.Fprintf(os.Stderr, "[verbose] scanned %d hosts, found %d devices\n", len(targets), len(devices))
	}
}

var done int32 // unused but kept for reference