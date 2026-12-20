package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/ingest"
	"github.com/clbi/proxmoxsoc/internal/syslog"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestFormatRoundTrip(t *testing.T) {
	ts := time.Date(2026, 12, 20, 10, 0, 0, 123456000, time.UTC)
	r := Record{
		Time: ts, App: "Microsoft-Windows-Windows Defender", ProcID: "42", MsgID: "1116",
		Facility: FacilityAuthPriv, Severity: SevWarning,
		Message: "EventID=1116 Path=\"C:\\x y\"\n",
	}
	ev := syslog.Parse(Format(r, "Claes PC"), time.Now())
	if ev.Host != "Claes_PC" || ev.App != "Microsoft-Windows-Windows_Defender" || ev.ProcID != "42" || ev.MsgID != "1116" {
		t.Errorf("header = %q %q %q %q", ev.Host, ev.App, ev.ProcID, ev.MsgID)
	}
	if ev.Facility != FacilityAuthPriv || ev.Severity != SevWarning {
		t.Errorf("pri = %d/%d", ev.Facility, ev.Severity)
	}
	if !ev.Timestamp.Equal(ts) {
		t.Errorf("time = %v", ev.Timestamp)
	}
	if ev.Message != `EventID=1116 Path="C:\x y"` {
		t.Errorf("message = %q", ev.Message)
	}

	// Empty fields become "-", which socd reads back as empty.
	ev = syslog.Parse(Format(Record{Message: "hej", Facility: -1, Severity: 99}, ""), time.Now())
	if ev.Host != "" || ev.App != "" || ev.Facility != FacilityUser || ev.Severity != SevInfo || ev.Message != "hej" {
		t.Errorf("empty record = %+v", ev)
	}
}

func TestParseJournal(t *testing.T) {
	line := `{"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1766224800123456","PRIORITY":"4","SYSLOG_FACILITY":"10","SYSLOG_IDENTIFIER":"sshd","_PID":"811","_COMM":"sshd","MESSAGE":"Failed password for root from 203.0.113.9 port 4711 ssh2"}`
	r, ok := parseJournal([]byte(line))
	if !ok {
		t.Fatal("not parsed")
	}
	if r.Cursor != "s=abc;i=1" || r.App != "sshd" || r.ProcID != "811" || r.Severity != 4 || r.Facility != 10 || r.Source != "journald" {
		t.Errorf("record = %+v", r)
	}
	if r.Time.UnixMicro() != 1766224800123456 {
		t.Errorf("time = %v", r.Time)
	}
	if !strings.HasPrefix(r.Message, "Failed password") {
		t.Errorf("message = %q", r.Message)
	}

	// Binary message as a byte array, no SYSLOG_IDENTIFIER.
	r, ok = parseJournal([]byte(`{"__CURSOR":"c2","_COMM":"kernel","MESSAGE":[104,105,255]}`))
	if !ok || r.App != "kernel" || r.Message != "hi\uFFFD" || r.Severity != SevInfo {
		t.Errorf("binary record = %+v, %v", r, ok)
	}

	if _, ok := parseJournal([]byte("not json")); ok {
		t.Error("garbage parsed")
	}
}

func TestParseMacOSLog(t *testing.T) {
	if _, ok := parseMacOSLog([]byte(`Filtering the log data using "process == \"sudo\""`)); ok {
		t.Error("banner parsed")
	}
	line := `{"traceID":1,"eventMessage":"  claes : TTY=ttys000 ; PWD=/Users/claes ; USER=root ; COMMAND=/bin/ls","eventType":"logEvent","source":null,"formatString":"%s","activityIdentifier":0,"subsystem":"com.apple.sudo","category":"","threadID":1,"senderImageUUID":"x","backtrace":{},"bootUUID":"","processImagePath":"/usr/bin/sudo","senderImagePath":"/usr/bin/sudo","timestamp":"2026-12-20 10:15:30.123456+0100","machTimestamp":1,"messageType":"Default","processImageUUID":"x","processID":4242,"senderProgramCounter":1,"parentActivityIdentifier":0,"timezoneName":""}`
	r, ok := parseMacOSLog([]byte(line))
	if !ok {
		t.Fatal("not parsed")
	}
	if r.App != "sudo" || r.ProcID != "4242" || r.MsgID != "com.apple.sudo" || r.Facility != FacilityAuthPriv || r.Severity != SevNotice {
		t.Errorf("record = %+v", r)
	}
	want := time.Date(2026, 12, 20, 9, 15, 30, 123456000, time.UTC)
	if !r.Time.Equal(want) {
		t.Errorf("time = %v, want %v", r.Time, want)
	}
	if c, err := time.Parse(time.RFC3339Nano, r.Cursor); err != nil || !c.Equal(want) {
		t.Errorf("cursor = %q", r.Cursor)
	}
	if _, ok := parseMacOSLog([]byte(`{"eventType":"activityCreateEvent","timestamp":"2026-12-20 10:15:30.123456+0100"}`)); ok {
		t.Error("activity event parsed")
	}
}

const failedLogonXML = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4625</EventID><Version>0</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime='2026-12-20T09:00:01.5000000Z'/><EventRecordID>98765</EventRecordID><Correlation/><Execution ProcessID='812' ThreadID='4000'/><Channel>Security</Channel><Computer>DESKTOP-1</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>S-1-0-0</Data><Data Name='TargetUserName'>claes</Data><Data Name='TargetDomainName'>-</Data><Data Name='Status'>0xc000006d</Data><Data Name='LogonType'>3</Data><Data Name='WorkstationName'>EVIL PC</Data><Data Name='IpAddress'>203.0.113.9</Data></EventData></Event>`

const clearedXML = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog' Guid='{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}'/><EventID>1102</EventID><Level>4</Level><Keywords>0x4020000000000000</Keywords><TimeCreated SystemTime='2026-12-20T09:05:00.0000000Z'/><EventRecordID>5</EventRecordID><Execution ProcessID='1000' ThreadID='1'/><Channel>Security</Channel><Computer>DESKTOP-1</Computer><Security UserID='S-1-5-21-1'/></System><UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserSid>S-1-5-21-1</SubjectUserSid><SubjectUserName>claes</SubjectUserName></LogFileCleared></UserData></Event>`

func TestParseEventXML(t *testing.T) {
	r, id, ok := parseEventXML([]byte(failedLogonXML), "eventlog:Security")
	if !ok || id != 98765 {
		t.Fatalf("ok=%v id=%d", ok, id)
	}
	if r.App != "Microsoft-Windows-Security-Auditing" || r.MsgID != "4625" || r.ProcID != "812" || r.Facility != FacilityAuthPriv || r.Severity != SevWarning {
		t.Errorf("record = %+v", r)
	}
	want := `EventID=4625 Channel=Security Audit=failure SubjectUserSid=S-1-0-0 TargetUserName=claes Status=0xc000006d LogonType=3 WorkstationName="EVIL PC" IpAddress=203.0.113.9`
	if r.Message != want {
		t.Errorf("message =\n%s\nwant\n%s", r.Message, want)
	}
	if r.Cursor != "98765" || r.Source != "eventlog:Security" {
		t.Errorf("cursor = %q %q", r.Source, r.Cursor)
	}

	r, _, ok = parseEventXML([]byte(clearedXML), "s")
	if !ok {
		t.Fatal("UserData event not parsed")
	}
	want = `EventID=1102 Channel=Security Audit=success UserSID=S-1-5-21-1 SubjectUserSid=S-1-5-21-1 SubjectUserName=claes`
	if r.Message != want {
		t.Errorf("message =\n%s\nwant\n%s", r.Message, want)
	}
}

func TestQuoteValue(t *testing.T) {
	for in, want := range map[string]string{
		"plain":           "plain",
		"two words":       `"two words"`,
		"a\"b\\c":         `"a\"b\\c"`,
		"line1\r\nline2":  `"line1\nline2"`,
		"Get-Process\t-x": `"Get-Process -x"`,
	} {
		if got := quoteValue(in); got != want {
			t.Errorf("quoteValue(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestEventQueries(t *testing.T) {
	q := eventQueries(Channel{Name: "System"}, 10, 20)
	if len(q) != 1 || q[0] != "*[System[EventRecordID>10 and EventRecordID<=20]]" {
		t.Errorf("all = %q", q)
	}
	q = eventQueries(Channel{Name: "Security", EventIDs: []int{4625, 4624, 1102, 4624}}, 0, 5)
	want := "*[System[(EventID=1102 or (EventID>=4624 and EventID<=4625)) and EventRecordID>0 and EventRecordID<=5]]"
	if len(q) != 1 || q[0] != want {
		t.Errorf("ids = %q", q)
	}
	var many []int
	for i := 0; i < 40; i++ {
		many = append(many, i*2)
	}
	q = eventQueries(Channel{Name: "x", EventIDs: many}, 0, 1)
	if len(q) != 3 {
		t.Errorf("got %d queries for 40 terms", len(q))
	}
	for _, s := range q {
		if n := strings.Count(s, " or "); n >= maxQueryTerms {
			t.Errorf("query has %d or-terms: %s", n, s)
		}
	}
	// The default Security list fits in one query.
	if q := eventQueries(DefaultChannels()[0], 0, 1); len(q) != 1 {
		t.Errorf("default Security list needs %d queries", len(q))
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.conf")
	absCert := filepath.Join(t.TempDir(), "client.crt")
	os.WriteFile(path, []byte(`# test
server = socd.lan:6514
server-name = socd
ca = ca.crt
cert = `+absCert+`
key = client.key
hostname = Laptop
heartbeat = 1m
journald-arg = --unit=ssh
windows-channel = Security: 4624, 4625
windows-channel = Microsoft-Windows-Sysmon/Operational
`), 0o600)
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "socd.lan:6514" || c.ServerName != "socd" || c.Heartbeat != time.Minute || c.HostName() != "Laptop" {
		t.Errorf("config = %+v", c)
	}
	if c.CA != filepath.Join(dir, "ca.crt") || c.Cert != absCert || c.Key != filepath.Join(dir, "client.key") {
		t.Errorf("paths = %q %q %q", c.CA, c.Cert, c.Key)
	}
	if len(c.Channels) != 2 || c.Channels[0].String() != "Security: 4624,4625" || c.Channels[1].Name != "Microsoft-Windows-Sysmon/Operational" {
		t.Errorf("channels = %v", c.Channels)
	}
	if len(c.JournaldArgs) != 1 || !c.Journald || c.MacOSPredicate != DefaultMacOSPredicate {
		t.Errorf("sources = %+v", c)
	}

	for _, bad := range []string{
		"server = nohost\nca=a\ncert=b\nkey=c\n",
		"server = h:1\n",
		"server = h:1\nca=a\ncert=b\nkey=c\nbogus = 1\n",
		"server = h:1\nca=a\ncert=b\nkey=c\nwindows-channel = Security: abc\n",
	} {
		os.WriteFile(path, []byte(bad), 0o600)
		if _, err := LoadConfig(path); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	s, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Set("journald", "c1")
	s.Set("journald", "") // ignored
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s2, _ := LoadState(path)
	if s2.Get("journald") != "c1" {
		t.Errorf("reloaded = %q", s2.Get("journald"))
	}
	os.WriteFile(path, []byte("{broken"), 0o600)
	if s3, err := LoadState(path); err != nil || s3.Get("journald") != "" {
		t.Errorf("corrupt state: %v", err)
	}
}

// fakeSource sends fixed records, then waits.
type fakeSource struct {
	name    string
	records []Record
	gotCur  chan string
}

func (f *fakeSource) Name() string { return f.name }

func (f *fakeSource) Run(ctx context.Context, out chan<- Record, cursor string) error {
	f.gotCur <- cursor
	for _, r := range f.records {
		if err := send(ctx, out, r); err != nil {
			return err
		}
	}
	<-ctx.Done()
	return ctx.Err()
}

type memSink struct {
	mu     sync.Mutex
	events []event.Event
}

func (m *memSink) Insert(_ context.Context, evs []event.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, evs...)
	return nil
}

func (m *memSink) wait(t *testing.T, n int) []event.Event {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		m.mu.Lock()
		evs := append([]event.Event(nil), m.events...)
		m.mu.Unlock()
		if len(evs) >= n {
			return evs
		}
	}
	t.Fatalf("timed out waiting for %d events", n)
	return nil
}

// TestAgentToSocd runs the agent against socd's real TLS receiver with
// client certificates, as made by socd-pki.sh.
func TestAgentToSocd(t *testing.T) {
	dir := t.TempDir()
	ca, caKey := newCA(t)
	serverCert := issue(t, ca, caKey, "socd", true)
	clientCert := issue(t, ca, caKey, "laptop", false)
	writePEM(t, filepath.Join(dir, "ca.crt"), "CERTIFICATE", ca.Raw)
	writePEM(t, filepath.Join(dir, "client.crt"), "CERTIFICATE", clientCert.Certificate[0])
	keyDER, _ := x509.MarshalECPrivateKey(clientCert.PrivateKey.(*ecdsa.PrivateKey))
	writePEM(t, filepath.Join(dir, "client.key"), "EC PRIVATE KEY", keyDER)

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSink{}
	srv := ingest.New(ingest.Config{FlushInterval: 10 * time.Millisecond}, sink, quiet)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.RunWriter(ctx)
	go srv.ServeStream(ctx, l, "tls")

	conf := filepath.Join(dir, "agent.conf")
	os.WriteFile(conf, []byte("server = "+l.Addr().String()+"\nserver-name = socd\nca = ca.crt\ncert = client.crt\nkey = client.key\nhostname = laptop\nstate = state.json\n"), 0o600)
	cfg, err := LoadConfig(conf)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(cfg.StateFile, []byte(`{"fake":"c0"}`), 0o600)

	src := &fakeSource{name: "fake", gotCur: make(chan string, 1), records: []Record{
		{App: "sshd", ProcID: "1", Message: "Failed password for root from 203.0.113.9", Facility: FacilityAuthPriv, Severity: SevWarning, Source: "fake", Cursor: "c1"},
		{App: "Microsoft-Windows-Security-Auditing", MsgID: "4625", Message: "EventID=4625 IpAddress=203.0.113.9", Facility: FacilityAuthPriv, Severity: SevWarning, Source: "fake", Cursor: "c2"},
	}}
	a := &Agent{Config: cfg, Version: "test", Log: quiet, Sources: []Source{src}, StopReason: func() string { return "shutdown" }}
	actx, stop := context.WithCancel(ctx)
	done := make(chan error)
	go func() { done <- a.Run(actx) }()

	if cur := <-src.gotCur; cur != "c0" {
		t.Errorf("source resumed from %q, want c0", cur)
	}
	evs := sink.wait(t, 3)
	if !strings.HasPrefix(evs[0].Message, "started version=test") || evs[0].App != "socd-agent" {
		t.Errorf("first event = %+v", evs[0])
	}
	e := evs[1]
	if e.Host != "laptop" || e.App != "sshd" || e.Transport != "tls" || !strings.Contains(e.Source, "cn=laptop") || e.Severity != SevWarning {
		t.Errorf("event = %+v", e)
	}
	if evs[2].MsgID != "4625" || evs[2].Message != "EventID=4625 IpAddress=203.0.113.9" {
		t.Errorf("event = %+v", evs[2])
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The last line tells socd why the agent stopped.
	evs = sink.wait(t, 4)
	if !strings.HasPrefix(evs[3].Message, "stopped reason=shutdown version=test") {
		t.Errorf("last event = %+v", evs[3])
	}
	st, _ := LoadState(cfg.StateFile)
	if st.Get("fake") != "c2" {
		t.Errorf("saved cursor = %q, want c2", st.Get("fake"))
	}
}

// TestSenderReconnects checks that a record is not lost when socd has
// closed the connection, and that the sender waits for socd to return.
func TestSenderReconnects(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	lines := make(chan string, 10)
	var conns int
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns++
			if conns == 1 {
				// Read one message, then hang up like an idle timeout.
				r := syslog.NewReader(c)
				m, _ := r.Next()
				lines <- m
				c.Close()
				continue
			}
			go func() {
				r := syslog.NewReader(c)
				for {
					m, err := r.Next()
					if err != nil {
						return
					}
					lines <- m
				}
			}()
		}
	}()
	st, _ := LoadState(filepath.Join(t.TempDir(), "s.json"))
	s := &Sender{Host: "h", State: st, Log: quiet, Dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", l.Addr().String())
	}}
	in := make(chan Record)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, in)

	in <- Record{Message: "one", Source: "x", Cursor: "1"}
	if m := <-lines; !strings.HasSuffix(m, " one") {
		t.Fatalf("got %q", m)
	}
	time.Sleep(100 * time.Millisecond) // let the sender see the close
	in <- Record{Message: "two", Source: "x", Cursor: "2"}
	select {
	case m := <-lines:
		if !strings.HasSuffix(m, " two") {
			t.Fatalf("got %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second record lost")
	}
	// The cursor moves once Write has returned, which can be just after
	// the server has read the message.
	for deadline := time.Now().Add(5 * time.Second); st.Get("x") != "2"; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("cursor = %q, want 2", st.Get("x"))
		}
	}
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return ca, key
}

func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, server bool) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	usage := x509.ExtKeyUsageClientAuth
	if server {
		usage = x509.ExtKeyUsageServerAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
