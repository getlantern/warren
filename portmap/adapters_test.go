package portmap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeIGD is a UPnP router: a device description with one
// WANIPConnection:1 service, and its SOAP control endpoint.
type fakeIGD struct {
	mu            sync.Mutex
	control       string // the description's controlURL
	permanentOnly bool   // refuse a finite lease with UPnP error 725
	leases        []string
	entries       map[string]string // external port → internal client, as the router holds them
	ports         map[string]string // external port → internal port, if not the same
	descs         map[string]string // external port → description, if not "warren"
	grab          []int             // ports a live run binds once the table's been listed
	listFail      int               // GetGenericPortMappingEntry at this index fails (a 500, not 713), if set
	grabbed       []*net.UDPConn
	deleted       []string // external ports
}

const igdDescription = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion>
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <friendlyName>fake</friendlyName><UDN>uuid:1</UDN>
  <deviceList><device>
   <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><UDN>uuid:2</UDN>
   <deviceList><device>
    <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType><UDN>uuid:3</UDN>
    <serviceList><service>
     <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
     <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
     <controlURL>%s</controlURL><eventSubURL>/evt</eventSubURL><SCPDURL>/scpd.xml</SCPDURL>
    </service></serviceList>
   </device></deviceList>
  </device></deviceList>
 </device>
</root>`

const soapEnvelope = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>%s</s:Body></s:Envelope>`

var leaseRE = regexp.MustCompile(`<NewLeaseDuration>(\d+)</NewLeaseDuration>`)
var externalRE = regexp.MustCompile(`<NewExternalPort>(\d+)</NewExternalPort>`)
var clientRE = regexp.MustCompile(`<NewInternalClient>([^<]+)</NewInternalClient>`)

const noSuchEntry = `<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>714</errorCode><errorDescription>NoSuchEntryInArray</errorDescription></UPnPError></detail></s:Fault>`

func (f *fakeIGD) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/desc.xml":
		f.mu.Lock()
		fmt.Fprintf(w, igdDescription, f.control)
		f.mu.Unlock()
	case "/moved.xml":
		http.Redirect(w, r, "/desc.xml", http.StatusFound)
	case "/ctl":
		body, _ := io.ReadAll(r.Body)
		action := r.Header.Get("SOAPAction")
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case strings.Contains(action, "#AddPortMapping"):
			lease := leaseRE.FindSubmatch(body)
			if f.permanentOnly && lease != nil && string(lease[1]) != "0" {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprintf(w, soapEnvelope, `<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>725</errorCode><errorDescription>OnlyPermanentLeasesSupported</errorDescription></UPnPError></detail></s:Fault>`)
				return
			}
			if lease != nil {
				f.leases = append(f.leases, string(lease[1]))
			}
			if m, c := externalRE.FindSubmatch(body), clientRE.FindSubmatch(body); m != nil && c != nil {
				if f.entries == nil {
					f.entries = map[string]string{}
				}
				f.entries[string(m[1])] = string(c[1])
			}
			fmt.Fprintf(w, soapEnvelope, `<u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/>`)
		case strings.Contains(action, "#GetGenericPortMappingEntry"):
			idx := regexp.MustCompile(`<NewPortMappingIndex>(\d+)</NewPortMappingIndex>`).FindSubmatch(body)
			keys := make([]string, 0, len(f.entries))
			for k := range f.entries {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			i := -1
			if idx != nil {
				fmt.Sscan(string(idx[1]), &i)
			}
			if f.listFail > 0 && i == f.listFail {
				http.Error(w, "busy", http.StatusInternalServerError)
				return
			}
			if i < 0 || i >= len(keys) {
				for _, port := range f.grab { // listed: a live run takes its port now
					if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err == nil {
						f.grabbed = append(f.grabbed, c)
					}
				}
				f.grab = nil
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprintf(w, soapEnvelope, `<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>713</errorCode><errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail></s:Fault>`)
				return
			}
			k := keys[i]
			port, desc := k, "warren"
			if p, ok := f.ports[k]; ok {
				port = p
			}
			if d, ok := f.descs[k]; ok {
				desc = d
			}
			fmt.Fprintf(w, soapEnvelope, `<u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewRemoteHost></NewRemoteHost><NewExternalPort>`+k+`</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>`+port+`</NewInternalPort><NewInternalClient>`+f.entries[k]+`</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>`+desc+`</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:GetGenericPortMappingEntryResponse>`)
		case strings.Contains(action, "#GetSpecificPortMappingEntry"):
			m := externalRE.FindSubmatch(body)
			client, ok := "", false
			if m != nil {
				client, ok = f.entries[string(m[1])]
			}
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprintf(w, soapEnvelope, noSuchEntry)
				return
			}
			internal := string(m[1])
			if p, ok := f.ports[internal]; ok {
				internal = p
			}
			fmt.Fprintf(w, soapEnvelope, `<u:GetSpecificPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewInternalPort>`+internal+`</NewInternalPort><NewInternalClient>`+client+`</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>x</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:GetSpecificPortMappingEntryResponse>`)
		case strings.Contains(action, "#DeletePortMapping"):
			if m := externalRE.FindSubmatch(body); m != nil {
				if _, ok := f.entries[string(m[1])]; !ok {
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprintf(w, soapEnvelope, noSuchEntry)
					return
				}
				delete(f.entries, string(m[1]))
				f.deleted = append(f.deleted, string(m[1]))
			}
			fmt.Fprintf(w, soapEnvelope, `<u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/>`)
		case strings.Contains(action, "#GetExternalIPAddress"):
			fmt.Fprintf(w, soapEnvelope, `<u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>203.0.113.5</NewExternalIPAddress></u:GetExternalIPAddressResponse>`)
		default:
			http.Error(w, "unknown action "+action, http.StatusBadRequest)
		}
	default:
		http.NotFound(w, r)
	}
}

// igdServer serves f on loopback, which stands for the gateway.
func igdServer(t *testing.T, f *fakeIGD) (*httptest.Server, netip.Addr) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return srv, netip.MustParseAddr("127.0.0.1")
}

// A UPnP router that takes only permanent leases is asked again for one,
// and its outside address and deletes go through.
func TestUPnPAdapter(t *testing.T) {
	f := &fakeIGD{control: "/ctl", permanentOnly: true}
	srv, gw := igdServer(t, f)
	loc, _ := url.Parse(srv.URL + "/desc.xml")
	local := netip.MustParseAddr("192.168.1.20")
	gws, err := upnpAt(context.Background(), loc, gw, local)
	if err != nil || len(gws) != 1 {
		t.Fatalf("upnpAt: %v (%d services)", err, len(gws))
	}
	g := gws[0]
	if g.Protocol() != "UPnP" || g.Local() != local {
		t.Fatalf("protocol %q, local %v", g.Protocol(), g.Local())
	}
	// 192.168.1.20 isn't this host's address toward the "gateway" here
	// (loopback), as after a renumber.
	if !g.Moved() {
		t.Fatal("Moved: false, though the host's address toward the gateway isn't 192.168.1.20")
	}
	granted, life, err := g.Map(context.Background(), 6881, 6881, time.Hour)
	if err != nil || granted != 6881 || life != 0 {
		t.Fatalf("Map: port %d, life %v, %v; want 6881 until removed (the router takes only permanent leases)", granted, life, err)
	}
	if f.leases[len(f.leases)-1] != "0" {
		t.Fatalf("leases asked: %v, want the retry to ask 0", f.leases)
	}
	ext, err := g.External(context.Background())
	if err != nil || ext != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("External: %v, %v", ext, err)
	}
	if err := g.Unmap(context.Background(), 6881, 6881); err != nil || len(f.deleted) != 1 || f.deleted[0] != "6881" {
		t.Fatalf("Unmap: %v, deleted %v", err, f.deleted)
	}
	// One that was never made (a lost request) is already gone.
	if err := g.Unmap(context.Background(), 1, 1); err != nil {
		t.Fatalf("Unmap of a mapping that isn't there: %v, want nil (error 714 is gone)", err)
	}
	// One another host holds now (our 718's reply lost, or our lease lapsed
	// and they took it) is left alone.
	f.mu.Lock()
	f.entries["7000"] = "192.168.1.55"
	f.mu.Unlock()
	if err := g.Unmap(context.Background(), 7000, 7000); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.entries["7000"] != "192.168.1.55" || len(f.deleted) != 1 {
		t.Fatalf("another host's forward was deleted: entries %v, deleted %v", f.entries, f.deleted)
	}
}

// A service whose control URL is on another host is dropped: a neighbour's
// description mustn't steer requests elsewhere.
func TestUPnPControlElsewhere(t *testing.T) {
	f := &fakeIGD{control: "http://192.0.2.1/ctl"}
	srv, gw := igdServer(t, f)
	loc, _ := url.Parse(srv.URL + "/desc.xml")
	if gws, err := upnpAt(context.Background(), loc, gw, netip.MustParseAddr("192.168.1.20")); err == nil {
		t.Fatalf("a service controlled at another host was kept: %d", len(gws))
	}
}

// A description that redirects isn't followed.
func TestUPnPNoRedirect(t *testing.T) {
	f := &fakeIGD{control: "/ctl"}
	srv, gw := igdServer(t, f)
	loc, _ := url.Parse(srv.URL + "/moved.xml")
	if _, err := upnpAt(context.Background(), loc, gw, netip.MustParseAddr("192.168.1.20")); err == nil {
		t.Fatal("a redirected description was followed")
	}
}

// Only http URLs on the gateway's address are fetched.
func TestOnGateway(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	for raw, want := range map[string]bool{
		"http://192.168.1.1:5000/desc.xml": true,
		"http://192.168.1.2:5000/desc.xml": false,
		"http://127.0.0.1:8080/admin":      false,
		"https://192.168.1.1/desc.xml":     false,
		"http://router.lan/desc.xml":       false,
	} {
		u, _ := url.Parse(raw)
		if got := onGateway(u, gw); got != want {
			t.Errorf("onGateway(%s) = %v, want %v", raw, got, want)
		}
	}
}

// natPMPServer answers NAT-PMP on 127.0.0.1:5351, returning the map
// requests so far as (internal, external, lifetime). It refuses (result
// code 2, not authorized) a request for external port 1.
func natPMPServer(t *testing.T) func() [][3]uint32 {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5351})
	if err != nil {
		t.Skip("NAT-PMP's port 5351 is taken here:", err)
	}
	t.Cleanup(func() { c.Close() })
	var mu sync.Mutex
	var got [][3]uint32
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if n < 2 {
				continue
			}
			switch buf[1] {
			case 0: // external address
				resp := make([]byte, 12)
				resp[1] = 128
				copy(resp[8:], []byte{203, 0, 113, 6})
				_, _ = c.WriteToUDPAddrPort(resp, from)
			case 1: // map UDP
				internal, external, life := binary.BigEndian.Uint16(buf[4:]), binary.BigEndian.Uint16(buf[6:]), binary.BigEndian.Uint32(buf[8:])
				mu.Lock()
				got = append(got, [3]uint32{uint32(internal), uint32(external), life})
				mu.Unlock()
				resp := make([]byte, 16)
				resp[1] = 129
				binary.BigEndian.PutUint16(resp[8:], internal)
				binary.BigEndian.PutUint16(resp[10:], external)
				binary.BigEndian.PutUint32(resp[12:], life)
				if external == 1 {
					resp[3] = 2
				}
				_, _ = c.WriteToUDPAddrPort(resp, from)
			}
		}
	}()
	return func() [][3]uint32 {
		mu.Lock()
		defer mu.Unlock()
		return append([][3]uint32(nil), got...)
	}
}

// NAT-PMP: a sub-second lease is asked as a second (zero would delete),
// and Unmap asks for a zero lifetime.
func TestNATPMPAdapter(t *testing.T) {
	requests := natPMPServer(t)
	g, err := discoverNATPMP(context.Background(), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	ext, err := g.External(context.Background())
	if err != nil || ext != netip.MustParseAddr("203.0.113.6") {
		t.Fatalf("External: %v, %v", ext, err)
	}
	granted, life, err := g.Map(context.Background(), 6881, 6881, 500*time.Millisecond)
	if err != nil || granted != 6881 || life != time.Second {
		t.Fatalf("Map: %d, %v, %v; want 6881 for a second", granted, life, err)
	}
	if err := g.Unmap(context.Background(), 6881, 6881); err != nil {
		t.Fatal(err)
	}
	// A refusal is ErrRefused (go-nat-pmp says so only in its error's
	// text, which this pins).
	if _, _, err := g.Map(context.Background(), 6882, 1, time.Hour); !errors.Is(err, ErrRefused) {
		t.Fatalf("a refused request: %v, want ErrRefused", err)
	}
	if got := requests(); len(got) < 2 || got[0] != [3]uint32{6881, 6881, 1} || got[1] != [3]uint32{6881, 0, 0} {
		t.Fatalf("requests %v, want a 1s lease for 6881, then 6881 with port and lifetime 0", got)
	}
}

// Requests to the gateway never go through an environment proxy.
func TestNoProxy(t *testing.T) {
	tr, ok := noRedirects.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("the gateway client may use a proxy from the environment")
	}
}

// sweep removes what an earlier run on this host left behind: warren's
// own entries for this host whose port nothing holds any more. Another
// host's, another label's, the port in use now, and one a live socket
// holds (another warren here) stay.
func TestUPnPSweep(t *testing.T) {
	f := &fakeIGD{control: "/ctl"}
	srv, gw := igdServer(t, f)
	loc, _ := url.Parse(srv.URL + "/desc.xml")
	local := netip.MustParseAddr("127.0.0.1") // so the port checks bind for real
	gws, err := upnpAt(context.Background(), loc, gw, local)
	if err != nil {
		t.Fatal(err)
	}
	live, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}) // another warren, running
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	livePort := fmt.Sprint(live.LocalAddr().(*net.UDPAddr).Port)
	free, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}) // a dead run's port
	freePort := fmt.Sprint(free.LocalAddr().(*net.UDPAddr).Port)
	free.Close()
	f.mu.Lock()
	f.entries = map[string]string{
		"40001": "127.0.0.1",    // a dead run's: removed
		"40002": "127.0.0.1",    // a live one's: kept
		"40003": "192.168.1.55", // another host's: kept
		"40004": "127.0.0.1",    // not warren's: kept
		"40005": "127.0.0.1",    // the port kept now: kept
	}
	f.ports = map[string]string{"40001": freePort, "40002": livePort, "40003": freePort, "40004": freePort, "40005": "6881"}
	f.descs = map[string]string{"40004": "someone else"}
	f.mu.Unlock()
	n, err := gws[0].(*upnp).sweep(context.Background(), 6881)
	if err != nil || n != 1 {
		t.Fatalf("sweep removed %d (%v), want 1", n, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.entries["40001"]; ok || len(f.entries) != 4 {
		t.Fatalf("after sweep: %v, want all but 40001", f.entries)
	}
}

// A port a live run takes after the sweep listed the table, before its
// delete, keeps its forward: the port is checked while held, at the delete.
func TestUPnPSweepPortTakenLate(t *testing.T) {
	f := &fakeIGD{control: "/ctl"}
	srv, gw := igdServer(t, f)
	loc, _ := url.Parse(srv.URL + "/desc.xml")
	gws, err := upnpAt(context.Background(), loc, gw, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close() // free while the table is listed
	f.mu.Lock()
	f.entries = map[string]string{"40001": "127.0.0.1"}
	f.ports = map[string]string{"40001": fmt.Sprint(port)}
	f.grab = []int{port}
	f.mu.Unlock()
	defer func() {
		for _, c := range f.grabbed {
			c.Close()
		}
	}()
	n, err := gws[0].(*upnp).sweep(context.Background(), 6881)
	if err != nil || n != 0 {
		t.Fatalf("sweep removed %d (%v): a port taken after listing lost its forward", n, err)
	}
}

// A sweep that couldn't read the whole table isn't done: it reports an
// error, so it's tried again. The end of the table (713) is success.
func TestUPnPSweepIncomplete(t *testing.T) {
	f := &fakeIGD{control: "/ctl"}
	srv, gw := igdServer(t, f)
	loc, _ := url.Parse(srv.URL + "/desc.xml")
	gws, err := upnpAt(context.Background(), loc, gw, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.entries = map[string]string{"40001": "192.168.1.55", "40002": "192.168.1.55"}
	f.listFail = 1
	f.mu.Unlock()
	if _, err := gws[0].(*upnp).sweep(context.Background(), 6881); err == nil {
		t.Fatal("a sweep cut off mid-table reported success")
	}
	f.mu.Lock()
	f.listFail = 0
	f.mu.Unlock()
	if _, err := gws[0].(*upnp).sweep(context.Background(), 6881); err != nil {
		t.Fatalf("a sweep that read to the end: %v", err)
	}
}
