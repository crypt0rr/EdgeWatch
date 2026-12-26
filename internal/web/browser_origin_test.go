package web

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/app"
	"github.com/crypt0rr/edgewatch/internal/auth"
	"github.com/crypt0rr/edgewatch/internal/config"
)

// The routes that change state without a session accept an origin that is
// exactly the received Host. Behind a trusted proxy that reports HTTPS they
// also accept an HTTPS origin with a name in web.allowed_hosts, on any port and
// whatever Host the proxy sends. Every other origin is refused.
func TestUnauthenticatedMutationsCheckTheBrowserOrigin(t *testing.T) {
	t.Parallel()
	const proxy, direct = "10.0.0.5:4711", "198.51.100.10:4711"
	https := map[string]string{"X-Forwarded-Proto": "https"}
	server := &Server{
		App:  &app.App{Config: &config.Config{Web: config.Web{Listen: "127.0.0.1:8080", AllowedHosts: []string{"console.example.test", "2001:db8::10"}}}},
		Auth: auth.NewManager(nil),
	}
	if err := server.Auth.SetTrustedProxies([]string{"10.0.0.5/32"}); err != nil {
		t.Fatal(err)
	}

	type originCase struct {
		name, origin, host, peer string
		headers                  map[string]string
		want                     bool
	}
	var cases []originCase
	for _, host := range []string{"console.example.test", "console.example.test:443", "console.example.test:8443", "127.0.0.1:8080"} {
		for _, origin := range []string{"https://console.example.test", "https://console.example.test:8443", "https://CONSOLE.example.test:9443"} {
			cases = append(cases, originCase{origin + " with Host " + host, origin, host, proxy, https, true})
		}
		for name, origin := range map[string]string{
			"a foreign origin":                "https://attacker.example.test",
			"a foreign origin on a port":      "https://attacker.example.test:8443",
			"a name below the listed name":    "https://sub.console.example.test",
			"a name that ends with it":        "https://notconsole.example.test",
			"a name that starts with it":      "https://console.example.test.attacker.example",
			"the listed name as user info":    "https://console.example.test@attacker.example.test",
			"user info before the name":       "https://admin@console.example.test",
			"a null origin":                   "null",
			"a plain HTTP origin":             "http://console.example.test:9080",
			"another scheme":                  "ftp://console.example.test",
			"no scheme":                       "console.example.test",
			"a loopback origin":               "https://127.0.0.1:9443",
			"a localhost origin":              "https://localhost:9443",
			"the peer's own address":          "https://10.0.0.5",
			"a path":                          "https://console.example.test/login",
			"a query":                         "https://console.example.test?next=login",
			"a fragment":                      "https://console.example.test#login",
			"two origins":                     "https://console.example.test https://attacker.example.test",
			"an origin that cannot be parsed": "https://console.example.test:port",
		} {
			cases = append(cases, originCase{name + " with Host " + host, origin, host, proxy, https, false})
		}
	}
	const listed, rewritten = "https://console.example.test:8443", "127.0.0.1:8080"
	cases = append(cases,
		originCase{"no origin", "", rewritten, direct, nil, true},
		originCase{"the exact origin from any peer", listed, "console.example.test:8443", direct, nil, true},
		originCase{"the exact plain HTTP origin", "http://127.0.0.1:8080", rewritten, "127.0.0.1:4711", nil, true},
		originCase{"the Forwarded protocol of the trusted proxy", listed, rewritten, proxy, map[string]string{"Forwarded": "for=198.51.100.7;proto=https"}, true},
		originCase{"a listed IPv6 address", "https://[2001:db8::10]:8443", rewritten, proxy, https, true},
		originCase{"an unlisted IPv6 address", "https://[2001:db8::11]:8443", rewritten, proxy, https, false},
		originCase{"an untrusted peer", listed, rewritten, direct, https, false},
		originCase{"an untrusted peer without the port in Host", listed, "console.example.test", direct, https, false},
		originCase{"an untrusted peer that names the trusted proxy", listed, rewritten, direct, map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.0.0.5"}, false},
		originCase{"an untrusted loopback peer", listed, rewritten, "127.0.0.1:4711", https, false},
		originCase{"a trusted peer without a protocol", listed, rewritten, proxy, nil, false},
		originCase{"a trusted peer without a protocol or the port in Host", listed, "console.example.test", proxy, nil, false},
		originCase{"a trusted peer that reports HTTP", listed, rewritten, proxy, map[string]string{"X-Forwarded-Proto": "http"}, false},
		originCase{"a trusted peer that reports HTTP in Forwarded", listed, rewritten, proxy, map[string]string{"Forwarded": "for=198.51.100.7;proto=http"}, false},
	)

	routes := 0
	for _, route := range apiRoutes {
		if route.Access != routeUnauthenticated || !route.Mutates {
			continue
		}
		routes++
		served := false
		route.Handle = func(_ *Server, w http.ResponseWriter, _ *http.Request, _ routeCall) {
			served = true
			w.WriteHeader(http.StatusNoContent)
		}
		for _, test := range cases {
			request := httptest.NewRequest(route.Method, consoleAPIBase+route.Example, strings.NewReader(`{}`))
			request.Host = test.host
			request.RemoteAddr = test.peer
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			for name, value := range test.headers {
				request.Header.Set(name, value)
			}
			served = false
			recorder := httptest.NewRecorder()
			server.serveRoute(recorder, request, &route)
			if test.want {
				if !served || recorder.Code != http.StatusNoContent {
					t.Errorf("%s, %s: %d %s, want the handler's answer", route.Template, test.name, recorder.Code, recorder.Body.String())
				}
			} else if served || recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), `"code":"origin"`) {
				t.Errorf("%s, %s: %d %s (served %t), want 403 origin", route.Template, test.name, recorder.Code, recorder.Body.String(), served)
			}
		}
	}
	if routes == 0 {
		t.Fatal("no route changes state without a session")
	}
}

// Without a configuration or a sign-in manager, only the exact origin is
// accepted.
func TestBrowserOriginWithoutConfigurationIsExact(t *testing.T) {
	t.Parallel()
	request := httptest.NewRequest(http.MethodPost, consoleAPIBase+"/auth/login", nil)
	request.Host = "127.0.0.1:8080"
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://console.example.test")
	settings := &app.App{Config: &config.Config{Web: config.Web{AllowedHosts: []string{"console.example.test"}}}}
	for name, server := range map[string]*Server{"no configuration": {Auth: auth.NewManager(nil)}, "no trusted proxies": {App: settings, Auth: auth.NewManager(nil)}, "no sign-in manager": {App: settings}} {
		if server.validateBrowserOrigin(request) {
			t.Errorf("a server with %s accepted another origin than the Host", name)
		}
	}
}

// A browser signs in through a trusted TLS proxy on a port other than 443,
// whichever of the usual Host values the proxy sends to EdgeWatch. A page on
// another host stays refused.
func TestSignInThroughATLSProxyOnAnotherPort(t *testing.T) {
	t.Parallel()
	server, _, _ := newUsersTestServer(t)
	// The certificate of an httptest server is valid for example.com. The
	// client below connects every name to the local proxy.
	const name = "example.com"
	server.App.Config.Web.AllowedHosts = []string{name}
	if err := server.Auth.SetTrustedProxies([]string{"127.0.0.1/32", "::1/128"}); err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(server.Handler())
	defer backend.Close()
	upstream, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, setup := range []struct {
		name string
		// host returns the Host that the proxy sends for the browser's Host.
		host func(string) string
	}{
		{"the Host of the browser", func(host string) string { return host }},
		{"the Host without its port", requestHostName},
		{"the default HTTPS port", func(host string) string { return net.JoinHostPort(requestHostName(host), "443") }},
		{"the address of EdgeWatch", func(string) string { return upstream.Host }},
	} {
		t.Run(setup.name, func(t *testing.T) {
			proxy := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(upstream)
				r.Out.Host = setup.host(r.In.Host)
				r.SetXForwarded()
			}})
			defer proxy.Close()
			address := proxy.Listener.Addr().String()
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				t.Fatal(err)
			}
			client := proxy.Client()
			transport := client.Transport.(*http.Transport).Clone()
			transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			client.Transport = transport
			defer transport.CloseIdleConnections()
			signIn := func(origin string) (int, string, []*http.Cookie) {
				t.Helper()
				request, err := http.NewRequest(http.MethodPost, "https://"+net.JoinHostPort(name, port)+consoleAPIBase+"/auth/login", strings.NewReader(`{"username":"admin","password":"administrator password"}`))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", origin)
				response, err := client.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				if err != nil {
					t.Fatal(err)
				}
				return response.StatusCode, string(body), response.Cookies()
			}
			status, body, cookies := signIn("https://" + net.JoinHostPort(name, port))
			if status != http.StatusOK || len(cookies) != 1 || cookies[0].Name != auth.SecureSessionCookie || !cookies[0].Secure {
				t.Errorf("sign-in = %d %s with cookies %v, want 200 with the Secure session cookie", status, body, cookies)
			}
			for _, origin := range []string{"https://attacker.example", "null", "http://" + net.JoinHostPort(name, "1")} {
				if status, body, cookies := signIn(origin); status != http.StatusForbidden || !strings.Contains(body, `"code":"origin"`) || len(cookies) != 0 {
					t.Errorf("sign-in from %s = %d %s, want 403 origin", origin, status, body)
				}
			}
		})
	}
}
