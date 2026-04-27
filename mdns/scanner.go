package mdns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// ScanDevice probes a single host via mDNS + TCP service probes.
// It returns discovered services and PTR records.
func ScanDevice(ctx context.Context, ipStr string, ports []int, timeout time.Duration) (map[string]Service, []string, error) {
	services := make(map[string]Service)
	var ptrs []string

	// Try direct mDNS unicast query to the host
	client, err := NewClient(nil)
	if err != nil {
		// Fallback: try without binding to specific interface
		client = nil
	}

	// Get all IPs for this host
	var ipv4, ipv6 string
	if parsed := net.ParseIP(ipStr); parsed != nil {
		if parsed4 := parsed.To4(); parsed4 != nil {
			ipv4 = ipStr
		} else {
			ipv6 = ipStr
		}
	}

	// Try mDNS query
	if client != nil {
		defer client.Close()
		resp := tryMDNSQueries(ctx, client, ipStr)
		if resp != nil {
			ipv4, ipv6, ptrs = mergeResponse(resp, ipv4, ipv6, ptrs)
		}
	}

	// Resolve hostname from mDNS
	hostname := fmt.Sprintf("%s.local", ipStr)
	if ipv4 != "" {
		hostname = fmt.Sprintf("host-%s.local", strings.ReplaceAll(ipv4, ".", "-"))
	}

	// Probe TCP ports
	for _, port := range ports {
		select {
		case <-ctx.Done():
			return services, ptrs, ctx.Err()
		default:
		}

		svc := probePort(ctx, ipStr, port, timeout, hostname)
		if svc.Port != 0 {
			key := ServiceKey(svc.Port, "tcp")
			existing, ok := services[key]
			if ok {
				existing.Merge(svc)
				services[key] = existing
			} else {
				services[key] = svc
			}
			// Update hostname if we got a better one
			if svc.Hostname != "" && svc.Hostname != "unknown.local" {
				hostname = svc.Hostname
			}
			if svc.IPv4 != "" {
				ipv4 = svc.IPv4
			}
			if svc.IPv6 != "" {
				ipv6 = svc.IPv6
			}
		}
	}

	// Populate IP fields in all services
	for key, svc := range services {
		if svc.IPv4 == "" && ipv4 != "" {
			svc.IPv4 = ipv4
		}
		if svc.IPv6 == "" && ipv6 != "" {
			svc.IPv6 = ipv6
		}
		if svc.Hostname == "" || svc.Hostname == "unknown.local" {
			svc.Hostname = hostname
		}
		services[key] = svc
	}

	return services, ptrs, nil
}

// tryMDNSQueries sends a series of mDNS queries to discover a host.
func tryMDNSQueries(ctx context.Context, client *Client, targetIP string) *DNSResponse {
	// Try common service discovery queries
	queries := []struct {
		name  string
		qtype uint16
	}{
		{"_services._dns-sd._udp.local", TypePTR},
		{"_workstation._tcp.local", TypePTR},
		{targetIP, TypePTR}, // reverse lookup
	}

	for _, q := range queries {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		resp, err := client.QueryOne(ctx, targetIP, q.name, q.qtype)
		if err != nil {
			continue
		}
		if len(resp.Answers) > 0 {
			return resp
		}
	}
	return nil
}

// mergeResponse processes an mDNS response and extracts useful data.
func mergeResponse(resp *DNSResponse, ipv4, ipv6 string, ptrs []string) (string, string, []string) {
	for _, ans := range resp.Answers {
		switch ans.Type {
		case TypeA:
			if ans.Data != "" && ipv4 == "" {
				ipv4 = ans.Data
			}
		case TypeAAAA:
			if ans.Data != "" && ipv6 == "" {
				ipv6 = ans.Data
			}
		case TypePTR:
			if ans.Data != "" {
				ptrs = append(ptrs, ans.Data)
			}
		}
	}
	return ipv4, ipv6, ptrs
}

// probePort connects to a TCP port and performs banner grabbing.
func probePort(ctx context.Context, ipStr string, port int, timeout time.Duration, hostname string) Service {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ipStr, port))
	if err != nil {
		return Service{}
	}
	defer conn.Close()

	// Set read deadline
	conn.SetReadDeadline(time.Now().Add(timeout))

	// Detect service type and grab banner
	svc := detectService(conn, port, hostname)
	return svc
}
