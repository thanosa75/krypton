//go:build integration && linux && amd64

// This file traces the network calls of the node probe with ptrace and checks that
// the probe reaches only the destinations that an ordinary network may reach.
//
// The probe is built with the tag ts_omit_cloud. Without it, tailscale.com on a Linux
// machine of Azure or Hyper-V asks the metadata address which cloud it runs on
// (util/cloudenv), and a program that uses peer needs the tag for that to be absent.
//
// Inputs: the probe source in testdata/nodeprobe, a relay from startTestRelay, and the
// routing table in /proc/net/route. Outputs: test results. Calls: go build, the probe
// itself, and package syscall for ptrace. The tunnel network is never allowed.
package peer

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// traceWaitAll is __WALL: it makes wait4 report the threads of the traced process too.
const traceWaitAll = 0x40000000

// sysSendmmsg is the amd64 number of sendmmsg, which package syscall does not export.
const sysSendmmsg = 307

// probeBuildTags leaves the cloud lookup of tailscale.com out of the probe.
const probeBuildTags = "ts_omit_cloud"

// traceMaxOutput bounds the bytes of each output of the probe that a failure shows.
const traceMaxOutput = 4096

// traceMaxAddr bounds the bytes that are read of one socket address.
const traceMaxAddr = 28

// traceMaxMessages bounds the messages of one sendmmsg call that are read.
const traceMaxMessages = 1024

// traceDest is one destination that the probe asked the kernel to reach.
type traceDest struct {
	call string
	addr netip.AddrPort
}

// syscallTracer follows the probe and its threads. Every ptrace call runs on the
// thread that started the probe, which is the only tracer of the process.
type syscallTracer struct {
	child  int
	inCall map[int]bool
	dests  []traceDest
}

// TestOrdinaryNetworkDestinations runs the probe without proxy variables and checks
// every destination of connect, sendto, sendmsg and sendmmsg. The allowed destinations
// are the DERP and STUN endpoints of the test relay and the exact addresses that the
// nodes report (ip and port), and the local router and multicast (ip only). Nothing in
// the tunnel network is allowed. The control server is in memory, so it makes no call
// on the network. If a test fails here, the code that makes the call must go through
// netPolicy.dial (netpolicy.go) or be switched off.
func TestOrdinaryNetworkDestinations(t *testing.T) {
	limitTest(t) // not parallel: it traces a process and has its own waits
	// The ptrace tracer is the thread that starts the probe, so the test stays on it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	relay := startTestRelay(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "nodeprobe")
	build := exec.Command("go", "build", "-tags="+probeBuildTags, "-o", bin, "./testdata/nodeprobe") // #nosec G204 -- fixed arguments
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the probe: %v\n%s", err, out)
	}

	regions, err := json.Marshal([]NetRelayRegion{relay})
	if err != nil {
		t.Fatal(err)
	}
	regionsPath := filepath.Join(dir, "regions.json")
	if err := os.WriteFile(regionsPath, regions, 0o600); err != nil {
		t.Fatal(err)
	}
	resultPath := filepath.Join(dir, "result.json")
	stdout, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdout.Close() }()
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stderr.Close() }()

	cmd := exec.Command(bin, regionsPath, resultPath) // #nosec G204 -- the probe built above
	cmd.Env = noProxyEnv(os.Environ())
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the probe: %v", err)
	}
	pid := cmd.Process.Pid
	// A probe that is still traced when the test ends is killed, and a hang ends at the deadline.
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	deadline := time.AfterFunc(integrationTimeout*3, func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	defer deadline.Stop()

	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, traceWaitAll, nil); err != nil {
		t.Fatalf("wait for the exec stop: %v", err)
	}
	if err := syscall.PtraceSetOptions(pid, syscall.PTRACE_O_TRACECLONE|syscall.PTRACE_O_TRACESYSGOOD); err != nil {
		t.Fatalf("set the ptrace options: %v", err)
	}
	if err := syscall.PtraceSyscall(pid, 0); err != nil {
		t.Fatalf("continue the probe: %v", err)
	}

	tr := &syscallTracer{child: pid, inCall: map[int]bool{}}
	status, err := tr.run()
	if err != nil {
		t.Fatal(err)
	}

	// Every problem is collected and reported in one message at the end of the output,
	// so that the end of a CI log names the cause.
	var problems []string
	if status != 0 {
		problems = append(problems, fmt.Sprintf("the probe exited with status %d", status))
	}
	var res struct {
		OK                bool     `json:"ok"`
		ReportedAddresses []string `json:"reported_addresses"`
		GateAddresses     []string `json:"gate_addresses"`
	}
	raw, err := os.ReadFile(resultPath)
	if err == nil {
		err = json.Unmarshal(raw, &res)
	}
	switch {
	case err != nil:
		problems = append(problems, fmt.Sprintf("read the probe result: %v", err))
	case !res.OK:
		problems = append(problems, "the probe reports failure")
	}

	outputs := map[string]string{}
	for _, f := range []*os.File{stdout, stderr} {
		out, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(f.Name())
		if len(out) != 0 {
			problems = append(problems, fmt.Sprintf("the probe wrote %d bytes to %s; it must write nothing", len(out), name))
		}
		outputs[name] = string(out[max(0, len(out)-traceMaxOutput):])
	}

	// The DERP connections of the nodes dial the relay gates on 127.0.0.1, so the probe must
	// report at least one gate. Without one, the DERP traffic did not go through the gate.
	if len(res.GateAddresses) == 0 {
		problems = append(problems, "the probe reports no relay gate; the DERP connections did not use the gate")
	}
	allow, err := allowedDestinations(relay, res.ReportedAddresses, res.GateAddresses)
	if err != nil {
		problems = append(problems, err.Error())
	}
	derp := endpoint{addr: relay.Relays[0].IPv4, port: relay.Relays[0].derpPort()}
	problems = append(problems, checkDestinations(tr.dests, allow, derp)...)

	if len(problems) != 0 {
		t.Fatalf("stdout of the probe:\n%s\nstderr of the probe:\n%s\nresult of the probe: %s\nproblems:\n%s",
			outputs["stdout"], outputs["stderr"], raw, strings.Join(problems, "\n"))
	}
}

// checkDestinations returns one line for each different call and destination that is
// not allowed, and one line when the DERP endpoint of the relay was not seen.
func checkDestinations(dests []traceDest, allow allowance, derp endpoint) []string {
	var problems []string
	reported := map[traceDest]bool{}
	relayed := false
	for _, d := range dests {
		addr := d.addr.Addr().Unmap()
		ep := endpoint{addr: addr, port: int(d.addr.Port())}
		var reason string
		switch {
		case tunnelNetwork.Contains(addr):
			reason = "the tunnel network must not be reached over the ordinary network"
		case allow.exact[ep]:
			relayed = relayed || ep == derp
		case allow.routers[addr] || addr.IsMulticast():
		default:
			reason = "the destination is not allowed"
		}
		if reason != "" && !reported[d] {
			reported[d] = true
			problems = append(problems, fmt.Sprintf("%s to %s: %s", d.call, d.addr, reason))
		}
	}
	if !relayed {
		problems = append(problems, fmt.Sprintf("the recorder did not see the DERP endpoint %s among %d destinations", derp.String(), len(dests)))
	}
	return problems
}

// endpoint is an address with a port, as the probe reached it.
type endpoint struct {
	addr netip.Addr
	port int
}

// String returns the endpoint as host and port.
func (e endpoint) String() string {
	return net.JoinHostPort(e.addr.String(), strconv.Itoa(e.port))
}

// allowance is what an ordinary destination of the test may be.
type allowance struct {
	exact   map[endpoint]bool   // the DERP and STUN endpoints of the relay, and the reported addresses
	routers map[netip.Addr]bool // the default routers, any port
}

// run follows the probe until it exits and returns its exit status.
func (tr *syscallTracer) run() (int, error) {
	var ws syscall.WaitStatus
	for {
		pid, err := syscall.Wait4(-1, &ws, traceWaitAll, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("wait for the probe: %w", err)
		}
		if ws.Exited() || ws.Signaled() {
			if pid == tr.child {
				return ws.ExitStatus(), nil
			}
			delete(tr.inCall, pid)
			continue
		}
		if !ws.Stopped() {
			continue
		}
		sig := ws.StopSignal()
		deliver := int(sig)
		switch {
		case sig == syscall.SIGTRAP|0x80:
			if err := tr.syscallStop(pid); err != nil {
				return 0, err
			}
			deliver = 0
		case sig == syscall.SIGTRAP, sig == syscall.SIGSTOP:
			// The exec stop, a clone event, or the first stop of a new thread: nothing to deliver.
			deliver = 0
		}
		if err := syscall.PtraceSyscall(pid, deliver); err != nil && !errors.Is(err, syscall.ESRCH) {
			return 0, fmt.Errorf("continue thread %d: %w", pid, err)
		}
	}
}

// syscallStop records the call at its entry; the stop at the exit only toggles the state.
func (tr *syscallTracer) syscallStop(pid int) error {
	if tr.inCall[pid] {
		tr.inCall[pid] = false
		return nil
	}
	tr.inCall[pid] = true
	var regs syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(pid, &regs); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return fmt.Errorf("read the registers of %d: %w", pid, err)
	}
	switch regs.Orig_rax {
	case syscall.SYS_CONNECT:
		return tr.addAddr(pid, "connect", uintptr(regs.Rsi), int(regs.Rdx))
	case syscall.SYS_SENDTO:
		// The fifth argument is the destination; a connected socket passes none.
		if regs.R8 == 0 {
			return nil
		}
		return tr.addAddr(pid, "sendto", uintptr(regs.R8), int(regs.R9))
	case syscall.SYS_SENDMSG:
		return tr.addMessages(pid, "sendmsg", uintptr(regs.Rsi), 1, 56)
	case sysSendmmsg:
		return tr.addMessages(pid, "sendmmsg", uintptr(regs.Rsi), int(regs.Rdx), 64)
	}
	return nil
}

// addMessages records the names of the msghdr structures at addr. Each entry is stride bytes apart.
func (tr *syscallTracer) addMessages(pid int, call string, addr uintptr, count, stride int) error {
	if count > traceMaxMessages {
		return fmt.Errorf("%s with %d messages: more than the %d that are read", call, count, traceMaxMessages)
	}
	for i := range count {
		hdr, err := peekTracee(pid, addr+uintptr(i*stride), 56)
		if err != nil {
			return fmt.Errorf("%s: read the message header: %w", call, err)
		}
		name := binary.LittleEndian.Uint64(hdr[0:8])
		nameLen := binary.LittleEndian.Uint32(hdr[8:12])
		if name == 0 {
			continue
		}
		if err := tr.addAddr(pid, call, uintptr(name), int(nameLen)); err != nil {
			return err
		}
	}
	return nil
}

// addAddr records the socket address of n bytes at addr when it is an IPv4 or IPv6 address.
func (tr *syscallTracer) addAddr(pid int, call string, addr uintptr, n int) error {
	if n < 2 {
		return nil
	}
	head, err := peekTracee(pid, addr, 2)
	if err != nil {
		return fmt.Errorf("%s: read the address family: %w", call, err)
	}
	switch binary.LittleEndian.Uint16(head) {
	case syscall.AF_INET, syscall.AF_INET6:
	default:
		// Unix sockets, netlink and unspecified addresses do not reach the network.
		return nil
	}
	buf, err := peekTracee(pid, addr, min(n, traceMaxAddr))
	if err != nil {
		return fmt.Errorf("%s: read the address: %w", call, err)
	}
	ap, err := parseSockaddr(buf)
	if err != nil {
		return fmt.Errorf("%s: %w", call, err)
	}
	tr.dests = append(tr.dests, traceDest{call: call, addr: ap})
	return nil
}

// peekTracee reads n bytes of the memory of the traced process at addr.
func peekTracee(pid int, addr uintptr, n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := syscall.PtracePeekData(pid, addr, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// parseSockaddr decodes a sockaddr_in or sockaddr_in6 of little-endian (amd64) layout.
func parseSockaddr(b []byte) (netip.AddrPort, error) {
	switch binary.LittleEndian.Uint16(b[:2]) {
	case syscall.AF_INET:
		if len(b) < 8 {
			return netip.AddrPort{}, fmt.Errorf("short IPv4 address of %d bytes", len(b))
		}
		port := binary.BigEndian.Uint16(b[2:4])
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port), nil
	case syscall.AF_INET6:
		if len(b) < 24 {
			return netip.AddrPort{}, fmt.Errorf("short IPv6 address of %d bytes", len(b))
		}
		port := binary.BigEndian.Uint16(b[2:4])
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])), port), nil
	}
	return netip.AddrPort{}, fmt.Errorf("address family %d is not IP", binary.LittleEndian.Uint16(b[:2]))
}

// socketMarkProbe is the UDP port 1 on the loopback address that Tailscale's socketMarkWorks
// connects to once per process (net/netns, tailscale.com v1.106.8) to test SO_MARK. The
// connect sends no packet and never leaves the computer; nothing else may use this endpoint.
var socketMarkProbe = endpoint{addr: netip.AddrFrom4([4]byte{127, 0, 0, 1}), port: 1}

// allowedDestinations returns what an ordinary destination may be: the DERP and STUN
// endpoints of the test relay, the reported addresses and the socket-mark probe as exact
// ip:port pairs, and the default routers as IP only. The relay gates may be the
// listeners on 127.0.0.1 that the probe reports, and no other loopback address.
func allowedDestinations(relay NetRelayRegion, reported, gates []string) (allowance, error) {
	allow := allowance{exact: map[endpoint]bool{socketMarkProbe: true}, routers: map[netip.Addr]bool{}}
	for _, r := range relay.Relays {
		for _, a := range []netip.Addr{r.IPv4, r.IPv6} {
			if !a.IsValid() {
				continue
			}
			allow.exact[endpoint{addr: a.Unmap(), port: r.derpPort()}] = true
			if r.stunPort() >= 0 {
				allow.exact[endpoint{addr: a.Unmap(), port: r.stunPort()}] = true
			}
		}
	}
	for _, s := range reported {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return allowance{}, fmt.Errorf("reported address %q: %w", s, err)
		}
		allow.exact[endpoint{addr: ap.Addr().Unmap(), port: int(ap.Port())}] = true
	}
	for _, s := range gates {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return allowance{}, fmt.Errorf("gate address %q: %w", s, err)
		}
		if ap.Addr() != gateAddr {
			return allowance{}, fmt.Errorf("gate address %q is not on 127.0.0.1", s)
		}
		allow.exact[endpoint{addr: gateAddr, port: int(ap.Port())}] = true
	}
	routers, err := defaultRouters()
	if err != nil {
		return allowance{}, err
	}
	for _, a := range routers {
		allow.routers[a] = true
	}
	return allow, nil
}

// defaultRouters returns the gateways of the default IPv4 routes in /proc/net/route.
func defaultRouters() ([]netip.Addr, error) {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, fmt.Errorf("read the routing table: %w", err)
	}
	var out []netip.Addr
	for _, line := range strings.Split(string(raw), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		gw, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("gateway %q: %w", f[2], err)
		}
		if gw == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(gw))
		out = append(out, netip.AddrFrom4(b))
	}
	return out, nil
}

// noProxyEnv returns the environment without any proxy variable.
func noProxyEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if strings.Contains(strings.ToUpper(name), "PROXY") {
			continue
		}
		out = append(out, kv)
	}
	return out
}
