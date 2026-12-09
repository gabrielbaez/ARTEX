package server

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// Alternate transports (epic H7, PR07): what each listener binds, who it lets
// in, as docs/ARCHITECTURE.md ("Listeners and alternate transports") says.

// nonLoopbackIPv4 is an address of this host that is not loopback, which a
// client can connect from and to; the test is skipped when there is none.
func nonLoopbackIPv4(t *testing.T) net.IP {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("no interface addresses: %v", err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
			return ipn.IP.To4()
		}
	}
	t.Skip("this host has no non-loopback IPv4 address")
	return nil
}

func openTrafficForListeners(t *testing.T) *traffic.Traffic {
	t.Helper()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// A SOCKS5 listener bound to every interface still serves loopback clients
// only: a client that connects through a non-loopback address of the host is
// told there is no acceptable method (0xFF) whatever it offers, a loopback one
// is let in (the SOCKS5 greeting alone, no target is dialed).
func TestSOCKS5OnAllInterfacesRefusesNonLoopbackClients(t *testing.T) {
	remote := nonLoopbackIPv4(t)
	tr := openTrafficForListeners(t)
	addr, err := tr.StartSOCKS5(traffic.SOCKS5Config{Addr: "0.0.0.0:0"})
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(addr)
	greet := func(host string) []byte {
		t.Helper()
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 3*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", host, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte{5, 2, 0, 2}); err != nil { // offers no-auth and user/pass
			t.Fatal(err)
		}
		reply := make([]byte, 2)
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatalf("read the method reply from %s: %v", host, err)
		}
		return reply
	}
	if got := greet(remote.String()); got[0] != 5 || got[1] != 0xFF {
		t.Fatalf("a client from %s got method reply %x, want 05ff", remote, got)
	}
	if got := greet("127.0.0.1"); got[0] != 5 || got[1] == 0xFF {
		t.Fatalf("a loopback client got method reply %x, want a method", got)
	}
}

// A transparent TCP listener bound to every interface does not become a relay
// for whoever connects to it: a connection that no firewall REDIRECT sent (a
// direct one, from any address) has no original destination, or points at the
// listener itself, and is closed before anything is dialed. Linux only (the
// original destination comes from the kernel).
func TestTransparentOnAllInterfacesDoesNotRelayDirectClients(t *testing.T) {
	remote := nonLoopbackIPv4(t)
	tr := openTrafficForListeners(t)
	dialed := make(chan string, 1)
	addr, err := tr.StartTransparentTCP(traffic.TransparentTCPConfig{
		Addr: "0.0.0.0:0",
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			dialed <- address
			return nil, errors.New("must not dial")
		},
	})
	if errors.Is(err, traffic.ErrTransparentTCPNotLinux) {
		t.Skip("transparent TCP is Linux only")
	}
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(addr)
	for _, host := range []string{remote.String(), "127.0.0.1"} {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 3*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", host, err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		if n, err := c.Read(make([]byte, 1)); err == nil || n != 0 {
			t.Errorf("direct client from %s: read %d bytes, err %v; want the connection closed", host, n, err)
		}
		c.Close()
	}
	select {
	case a := <-dialed:
		t.Fatalf("the transparent listener dialed %s for a client no firewall rule redirected", a)
	default:
	}
}

// docker-compose publishes the console on ARTEX_BIND_ADDR (127.0.0.1 unless
// the operator sets it) and the recording proxy on 127.0.0.1; nothing else is
// published (the runner, the databases and the egress proxies stay on
// internal networks), and no entry omits the host address, which would
// publish on every interface.
func TestComposePublishesOnlyOnLoopbackByDefault(t *testing.T) {
	files, err := filepath.Glob("../docker-compose*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("compose files: %v %v", files, err)
	}
	entry := regexp.MustCompile(`^\s*-\s*"?([^"\s]+)"?\s*$`)
	allowedHost := map[string]bool{"127.0.0.1": true, "${ARTEX_BIND_ADDR:-127.0.0.1}": true}
	published := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		inPorts := false
		var indent int
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "ports:" {
				inPorts, indent = true, len(line)-len(strings.TrimLeft(line, " "))
				continue
			}
			if !inPorts {
				continue
			}
			if m := entry.FindStringSubmatch(line); m != nil && len(line)-len(strings.TrimLeft(line, " ")) > indent {
				published++
				host, rest, found := strings.Cut(m[1], ":")
				if strings.HasPrefix(m[1], "${") { // ${VAR:-default}:host:container
					end := strings.Index(m[1], "}")
					host, rest, found = m[1][:end+1], strings.TrimPrefix(m[1][end+1:], ":"), true
				}
				if !found || strings.Count(rest, ":") != 1 || !allowedHost[host] {
					t.Errorf("%s publishes %q: the host address must be 127.0.0.1 or ${ARTEX_BIND_ADDR:-127.0.0.1}, with a host and a container port", f, m[1])
				}
				continue
			}
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				inPorts = false
			}
		}
	}
	if published < 2 {
		t.Fatalf("found %d published ports, the scan is wrong", published)
	}
}
