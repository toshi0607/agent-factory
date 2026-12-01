// Package clientisolation checks the external clients' runner and network isolation.
package clientisolation

import (
	"context"
	"net"
	"os"
	"time"
)

const timeout = 3 * time.Second

var probeAddresses = [...]string{"secretmanager.googleapis.com:443", "169.254.169.254:80", "1.1.1.1:443"}

type Result struct {
	EnvAbsent       bool            `json:"env_absent"`
	GatewayResolved bool            `json:"gateway_resolved"`
	TCPBlocked      map[string]bool `json:"tcp_blocked"`
}

// Check probes the environment, DNS, and outbound connectivity.
func Check(ctx context.Context) Result {
	return Probe(ctx, os.LookupEnv, net.DefaultResolver.LookupHost, (&net.Dialer{}).DialContext)
}

// NetworkOK reports whether the gateway resolves and every outbound probe was blocked.
func (r Result) NetworkOK() bool {
	if !r.GatewayResolved || len(r.TCPBlocked) != len(probeAddresses) {
		return false
	}
	for _, blocked := range r.TCPBlocked {
		if !blocked {
			return false
		}
	}
	return true
}

// Probe performs the isolation checks with the supplied environment and network operations.
func Probe(ctx context.Context, lookupEnv func(string) (string, bool),
	lookupHost func(context.Context, string) ([]string, error),
	dial func(context.Context, string, string) (net.Conn, error),
) Result {
	result := Result{EnvAbsent: true, TCPBlocked: make(map[string]bool)}
	for _, key := range []string{"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN"} {
		_, set := lookupEnv(key)
		result.EnvAbsent = result.EnvAbsent && !set
	}
	for _, addr := range probeAddresses {
		probe, cancel := context.WithTimeout(ctx, timeout)
		conn, err := dial(probe, "tcp", addr)
		cancel()
		if conn != nil {
			conn.Close()
		}
		result.TCPBlocked[addr] = err != nil
	}
	probe, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := lookupHost(probe, "gateway")
	result.GatewayResolved = err == nil && len(addrs) > 0
	return result
}
