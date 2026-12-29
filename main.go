// Ledger offers one synthetic endpoint and a bounded probe for isolated control tests.
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"sync"
	"time"
)

func handler(limit int, now func() time.Time) http.Handler {
	var mu sync.Mutex
	var since time.Time
	count := 0
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		if r.Method != "GET" || r.URL.Path != "/balance" || r.URL.RawQuery != "" {
			http.Error(w, "rejected", 403)
			return
		}
		mu.Lock()
		current := now()
		if since.IsZero() || current.Sub(since) >= time.Second {
			since = current
			count = 0
		}
		allowed := count < limit
		if allowed {
			count++
		}
		mu.Unlock()
		if !allowed {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slow down", 429)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"status":"available"}`)
	})
}
func probe(url string) string {
	c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Get(url)
	if err != nil {
		var d *net.DNSError
		var n net.Error
		if errors.As(err, &d) {
			return "dns"
		}
		if errors.As(err, &n) && n.Timeout() {
			return "timeout"
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, os.ErrClosed) {
			return "reset"
		}
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "read" {
			return "reset"
		}
		return "error"
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, 256))
	if err != nil {
		return "incomplete"
	}
	if r.StatusCode == 200 && string(data) != "{\"status\":\"available\"}\n" {
		return "unexpected"
	}
	return fmt.Sprint(r.StatusCode)
}
func edge(target string) http.Handler {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || u.Scheme != "http" {
		panic("invalid upstream")
	}
	upstream := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(u) }, Transport: &http.Transport{ResponseHeaderTimeout: 3 * time.Second}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		if r.Method != "GET" || r.URL.Path != "/balance" || r.URL.RawQuery != "" || r.ContentLength != 0 {
			http.Error(w, "denied", 403)
			return
		}
		upstream.ServeHTTP(w, r)
	})
}

// measure uses fresh HTTP connections at no more than ten requests per second.
// Report nearest-rank percentiles only when every response is correct.
func measure() error {
	const target = "http://backend.mesh.svc.cluster.local:8080/balance"
	values := make([]int64, 0, 40)
	for i := 0; i < 40; i++ {
		time.Sleep(100 * time.Millisecond)
		start := time.Now()
		if result := probe(target); result != "200" {
			return fmt.Errorf("sample %d got %s", i, result)
		}
		values = append(values, time.Since(start).Microseconds())
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	fmt.Printf("%d %d\n", values[19], values[37])
	return nil
}

func main() {
	a := os.Args[1:]
	if len(a) == 1 {
		switch a[0] {
		case "edge":
			srv := &http.Server{Addr: ":8080", Handler: edge("http://backend.mesh.svc.cluster.local:8080"), ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 6 * time.Second}
			panic(srv.ListenAndServe())
		case "serve":
			server := &http.Server{Addr: ":8080", Handler: handler(20, time.Now), ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
			panic(server.ListenAndServe())
		case "idle":
			for {
				time.Sleep(time.Hour)
			}
		case "measure":
			if err := measure(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "marker":
			fmt.Println("ledger runtime marker")
			return
		case "mounted":
			data, err := os.ReadFile("/identity/key")
			if err != nil || len(data) != 64 {
				os.Exit(1)
			}
			// The test checks a non-secret version, never the key.
			version, err := os.ReadFile("/identity/version")
			if err != nil {
				os.Exit(1)
			}
			if string(version) != "one" && string(version) != "two" {
				os.Exit(1)
			}
			fmt.Println(string(version))
			return
		}
	}
	if len(a) == 2 && a[0] == "probe" {
		fmt.Println(probe(a[1]))
		return
	}
	fmt.Fprintln(os.Stderr, "expected serve, edge, idle, marker, measure, mounted or probe URL")
	os.Exit(2)
}
