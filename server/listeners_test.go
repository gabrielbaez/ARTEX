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
	"syscall"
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
		// A close is EOF, or a reset when the request was still unread; a read
		// that times out is a listener holding the connection open, which is
		// not a close.
		n, err := c.Read(make([]byte, 1))
		if n != 0 || !(errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
			t.Errorf("direct client from %s: read %d bytes, err %v; want the connection closed (EOF or reset), not held open", host, n, err)
		}
		c.Close()
	}
	select {
	case a := <-dialed:
		t.Fatalf("the transparent listener dialed %s for a client no firewall rule redirected", a)
	default:
	}
}

// composePortProblems reads the `ports:` lists of one compose file and returns
// how many published ports it found and what is wrong with them. An entry is
// right when its host address is 127.0.0.1 or ${ARTEX_BIND_ADDR:-127.0.0.1}:
// the short form "host:published:container", or the long form with
// host_ip set. Anything it cannot read (flow style, an inline list, a long
// entry without host_ip) is reported, not skipped, so a form this scan does
// not understand fails the test instead of passing it.
func composePortProblems(text string) (published int, problems []string) {
	allowedHost := map[string]bool{"127.0.0.1": true, "${ARTEX_BIND_ADDR:-127.0.0.1}": true}
	unquote := func(v string) string { return strings.Trim(strings.TrimSpace(v), `"'`) }
	var long map[string]string // fields of the long-syntax entry being read
	endLong := func() {
		if long == nil {
			return
		}
		published++
		if h, ok := long["host_ip"]; !ok || !allowedHost[unquote(h)] {
			problems = append(problems, "long-syntax entry with target "+long["target"]+" has host_ip "+h+" (want 127.0.0.1 or ${ARTEX_BIND_ADDR:-127.0.0.1}; without it the port is published on every interface)")
		}
		long = nil
	}
	longField := regexp.MustCompile(`^([a-z_]+):(\s+(.*))?$`)
	inPorts := false
	var indent int
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		lead := len(line) - len(strings.TrimLeft(line, " "))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if inPorts && lead <= indent {
			endLong()
			inPorts = false
		}
		if !inPorts {
			switch {
			case trimmed == "ports:":
				inPorts, indent = true, lead
			case strings.HasPrefix(trimmed, "ports:"): // ports: [...] or an anchor
				problems = append(problems, "ports written inline, which this scan does not read: "+trimmed)
			}
			continue
		}
		item, isItem := strings.CutPrefix(trimmed, "- ")
		if isItem {
			endLong()
			item = strings.TrimSpace(item)
			if m := longField.FindStringSubmatch(item); m != nil && !strings.Contains(item, `"`) && !strings.HasPrefix(item, "$") {
				long = map[string]string{m[1]: m[3]}
				continue
			}
			if strings.HasPrefix(item, "{") || strings.HasPrefix(item, "[") || strings.Contains(item, ": ") {
				problems = append(problems, "port entry in a form this scan does not read: "+trimmed)
				continue
			}
			published++
			item = unquote(item)
			host, rest, found := strings.Cut(item, ":")
			if strings.HasPrefix(item, "${") { // ${VAR:-default}:host:container
				end := strings.Index(item, "}")
				host, rest, found = item[:end+1], strings.TrimPrefix(item[end+1:], ":"), true
			}
			if !found || strings.Count(rest, ":") != 1 || !allowedHost[host] {
				problems = append(problems, "publishes "+item+": the host address must be 127.0.0.1 or ${ARTEX_BIND_ADDR:-127.0.0.1}, with a host and a container port")
			}
			continue
		}
		if m := longField.FindStringSubmatch(trimmed); m != nil && long != nil {
			long[m[1]] = m[3]
			continue
		}
		problems = append(problems, "line in a ports list this scan does not read: "+trimmed)
	}
	endLong()
	return published, problems
}

// The scan itself, on samples of each form it has to handle.
func TestComposePortScanReadsEveryForm(t *testing.T) {
	bad := map[string]string{
		"short without host":       "    ports:\n      - \"8787:8787\"\n",
		"short on every interface": "    ports:\n      - \"0.0.0.0:8787:8787\"\n",
		"long without host_ip":     "    ports:\n      - target: 8787\n        published: 8787\n",
		"long on every interface":  "    ports:\n      - target: 8787\n        published: \"8787\"\n        host_ip: 0.0.0.0\n",
		"flow style":               "    ports:\n      - {target: 8787, published: 8787}\n",
		"inline list":              "    ports: [\"8787:8787\"]\n",
		"container port only":      "    ports:\n      - \"8787\"\n",
	}
	for name, text := range bad {
		if _, problems := composePortProblems(text); len(problems) == 0 {
			t.Errorf("%s: no problem reported for\n%s", name, text)
		}
	}
	good := "    ports:\n" +
		"      - \"${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787\"\n" +
		"      - 127.0.0.1:8788:8788\n" +
		"      - target: 9000\n        published: \"9000\"\n        host_ip: \"127.0.0.1\"\n        protocol: tcp\n" +
		"      - host_ip: ${ARTEX_BIND_ADDR:-127.0.0.1}\n        target: 9001\n" +
		"    environment:\n      A: b\n"
	if n, problems := composePortProblems(good); n != 4 || len(problems) != 0 {
		t.Errorf("good forms: %d ports, problems %v; want 4 and none", n, problems)
	}
}

// docker-compose publishes the console on ARTEX_BIND_ADDR (127.0.0.1 unless
// the operator sets it) and the recording proxy on 127.0.0.1; nothing else is
// published (the runner, the databases and the egress proxies stay on
// internal networks), and no entry omits the host address, which would
// publish on every interface. Short and long syntax are both read; a form the
// scan cannot read fails the test.
func TestComposePublishesOnlyOnLoopbackByDefault(t *testing.T) {
	files, err := filepath.Glob("../docker-compose*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("compose files: %v %v", files, err)
	}
	published := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		n, problems := composePortProblems(string(raw))
		published += n
		for _, p := range problems {
			t.Errorf("%s: %s", f, p)
		}
	}
	if published < 2 {
		t.Fatalf("found %d published ports, the scan is wrong", published)
	}
}
