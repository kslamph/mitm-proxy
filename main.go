package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// CA certificate storage - private key location
	caKeyFile  = "/etc/ssl/private/mitm-proxy-ca.key"
	// System certificate store where CA should be installed
	systemCertDir = "/usr/local/share/ca-certificates"
	caCertName    = "mitm-proxy-ca.crt"
	// Full path to system-installed CA certificate
	systemCertFile = systemCertDir + "/" + caCertName
	// Runtime path where certs are copied by update-ca-certificates
	runtimeCertFile = "/etc/ssl/certs/mitm-proxy-ca.pem"
)

var (
	showHelp     = flag.Bool("h", false, "Show help message")
	showHelpLong = flag.Bool("help", false, "Show help message")
	normal       = flag.Bool("normal", false, "Run in normal proxy mode (applications must be configured to use the proxy)")
	transparent  = flag.Bool("transparent", false, "Run in transparent proxy mode (intercepts all traffic via iptables)")
	outputDir    = flag.String("output", "~/.httplogs", "Output directory (supports ~)")
	port         = flag.Int("port", 8080, "HTTP proxy port")
	httpsPort    = flag.Int("https-port", 8443, "HTTPS proxy port")
	filters      = flag.String("filter", "", "Include only requests matching header pattern (Header:Regex)")
	exclude      = flag.String("exclude", "", "Exclude requests matching header pattern (Header:Regex)")
	debug        = flag.Bool("debug", false, "Enable debug logging (shows SNI, certs, URLs)")
	cleanup      = flag.Bool("cleanup", false, "Clean up iptables rules and exit")
	installCert  = flag.Bool("install-cert", false, "Generate and install CA certificate to system trust store")
	uninstallCert = flag.Bool("uninstall-cert", false, "Remove CA certificate from system trust store")
)

type Config struct {
	OutputDir  string
	HTTPPort   int
	HTTPSPort  int
	Filters    []Filter
	Excludes   []Filter
}

type Filter struct {
	Header  string
	Pattern *regexp.Regexp
}

type RequestLog struct {
	Method      string            `json:"method"`
	Protocol    string            `json:"protocol"`
	Host        string            `json:"host"`
	Path        string            `json:"path"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	RemoteAddr  string            `json:"remote_addr"`
	LocalAddr   string            `json:"local_addr"`
	Timestamp   time.Time         `json:"timestamp"`
	RequestID   string            `json:"request_id"`
}

type ResponseLog struct {
	StatusCode  int               `json:"status_code"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	Timestamp   time.Time         `json:"timestamp"`
	RequestID   string            `json:"request_id"`
	LatencyMs   int64             `json:"latency_ms"`
}

type Proxy struct {
	config    Config
	caCert    *x509.Certificate
	caKey     *rsa.PrivateKey
	certCache sync.Map
	client    *http.Client
}

func main() {
	flag.Parse()

	// Show help if requested or no flags provided
	if *showHelp || *showHelpLong {
		printHelp()
		return
	}

	// Check if running as root - required for all operations
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "Error: This program must be run as root/sudo.")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Reason:")
		fmt.Fprintln(os.Stderr, "  - Reading CA private key from /etc/ssl/private/")
		fmt.Fprintln(os.Stderr, "  - Writing CA certificate to /usr/local/share/ca-certificates/")
		fmt.Fprintln(os.Stderr, "  - Modifying iptables routing table for transparent proxy mode")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Usage: sudo mitm-proxy [OPTIONS]")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Run with -h or --help for more information.")
		os.Exit(1)
	}

	// Handle certificate management operations
	if *installCert {
		if err := doInstallCert(); err != nil {
			log.Fatalf("Failed to install certificate: %v", err)
		}
		log.Println("Certificate installed successfully!")
		return
	}

	if *uninstallCert {
		if err := doUninstallCert(); err != nil {
			log.Fatalf("Failed to uninstall certificate: %v", err)
		}
		log.Println("Certificate uninstalled successfully!")
		return
	}

	// Handle cleanup operation
	if *cleanup {
		if err := cleanupRules(); err != nil {
			log.Fatalf("Cleanup failed: %v", err)
		}
		log.Println("Cleanup complete")
		return
	}

	// Require explicit mode selection
	if !*normal && !*transparent {
		fmt.Fprintln(os.Stderr, "Error: You must specify a proxy mode.")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Usage: sudo mitm-proxy -normal | -transparent")
		fmt.Fprintln(os.Stderr, "       sudo mitm-proxy -normal [OPTIONS]")
		fmt.Fprintln(os.Stderr, "       sudo mitm-proxy -transparent [OPTIONS]")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Run with -h or --help for more information.")
		os.Exit(1)
	}

	// Prevent both modes from being specified
	if *normal && *transparent {
		fmt.Fprintln(os.Stderr, "Error: Cannot specify both -normal and -transparent modes.")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Run with -h or --help for more information.")
		os.Exit(1)
	}

	// Check if CA certificate is installed before running proxy
	if err := checkCAInstalled(); err != nil {
		fmt.Fprintln(os.Stderr, "Error: CA certificate not installed.")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Please install the CA certificate first:")
		fmt.Fprintln(os.Stderr, "  sudo mitm-proxy --install-cert")
		fmt.Fprintln(os.Stderr, "")
		os.Exit(1)
	}

	cfg := Config{
		OutputDir:  expandHome(*outputDir),
		HTTPPort:   *port,
		HTTPSPort:  *httpsPort,
	}

	if *filters != "" {
		f, err := parseFilters(strings.Split(*filters, ","))
		if err != nil {
			log.Fatalf("Invalid filters: %v", err)
		}
		cfg.Filters = f
	}

	if *exclude != "" {
		e, err := parseFilters(strings.Split(*exclude, ","))
		if err != nil {
			log.Fatalf("Invalid excludes: %v", err)
		}
		cfg.Excludes = e
	}

	proxy, err := NewProxy(cfg)
	if err != nil {
		log.Fatalf("Failed to create proxy: %v", err)
	}

	// Setup transparent mode if requested
	if *transparent {
		if err := setupTransparentProxy(cfg.HTTPPort, cfg.HTTPSPort); err != nil {
			log.Fatalf("Failed to setup transparent proxy: %v", err)
		}
		defer cleanupRules()
	}

	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Start HTTPS listener
	go func() {
		if err := proxy.StartHTTPS(); err != nil {
			log.Printf("HTTPS listener error: %v", err)
		}
	}()

	// Start HTTP listener
	go func() {
		if err := proxy.StartHTTP(); err != nil {
			log.Printf("HTTP listener error: %v", err)
		}
	}()

	// Log the running mode
	mode := "normal"
	if *transparent {
		mode = "transparent"
	}
	log.Printf("%s proxy running on ports %d (HTTP) and %d (HTTPS)", strings.Title(mode), cfg.HTTPPort, cfg.HTTPSPort)
	log.Printf("Logging to: %s", cfg.OutputDir)
	if len(cfg.Filters) > 0 {
		log.Printf("Active filters: %s", *filters)
	}
	if len(cfg.Excludes) > 0 {
		log.Printf("Active excludes: %s", *exclude)
	}
	log.Println("Press Ctrl+C to stop")

	<-sigChan
	log.Println("Shutting down...")
}

func printHelp() {
	fmt.Println(`MITM Proxy - HTTP/HTTPS Proxy with Logging

USAGE:
    sudo mitm-proxy -normal | -transparent [OPTIONS]

REQUIREMENTS:
    This program MUST be run as root/sudo because:
      - It reads CA private key from /etc/ssl/private/
      - It writes CA certificate to /usr/local/share/ca-certificates/
      - It modifies iptables routing table for transparent proxy mode

MODES (REQUIRED):
    -normal                    Run in normal proxy mode. Applications must be configured
                               to use http://127.0.0.1:8080 as their proxy.

    -transparent               Run in transparent proxy mode. Intercepts all HTTP/HTTPS
                               traffic via iptables. No application configuration needed.

OPTIONS:
    -h, --help                 Show this help message
    -o, --output DIR           Output directory (default: ~/.httplogs)
    -p, --port PORT            HTTP proxy port (default: 8080)
    -https-port PORT           HTTPS proxy port (default: 8443)
    -f, --filter HEADER:REGEX  Include only requests matching header pattern
    -e, --exclude HEADER:REGEX Exclude requests matching header pattern
    -d, --debug                Enable debug logging (shows SNI, certs, URLs)
    -c, --cleanup              Clean up iptables rules and exit
    --install-cert             Generate and install CA certificate to system trust store
    --uninstall-cert           Remove CA certificate from system trust store

EXAMPLES - NORMAL PROXY MODE:
    # Step 1: Install the CA certificate (one-time setup)
    sudo mitm-proxy --install-cert

    # Step 2: Run as normal proxy
    sudo mitm-proxy -normal

    # Use with curl
    curl -x http://127.0.0.1:8080 http://example.com
    curl -x http://127.0.0.1:8080 -k https://example.com

    # Log only requests with User-Agent containing "curl"
    sudo mitm-proxy -normal -f "User-Agent:curl"

EXAMPLES - TRANSPARENT PROXY MODE:
    # Run as transparent proxy (intercepts all traffic)
    sudo mitm-proxy -transparent

    # Log all except requests to localhost
    sudo mitm-proxy -transparent -e "Host:localhost"

    # Clean up iptables rules
    sudo mitm-proxy -c

    # Uninstall the CA certificate
    sudo mitm-proxy --uninstall-cert

HOW TRANSPARENT MODE WORKS:
    When you run the proxy with -transparent, it sets up iptables rules
    to redirect all HTTP (port 80) and HTTPS (port 443) traffic through the proxy:

    1. iptables NAT table intercepts outgoing connections to port 80/443
    2. Connections are redirected to the proxy's listening ports (8080/8443)
    3. Proxy uses SO_ORIGINAL_DST to get the original destination
    4. Proxy forwards requests to the real destination
    5. All matching requests are logged to ~/.httplogs/

    This means NO application configuration is needed - all system traffic
    automatically goes through the proxy.

OUTPUT FORMAT:
    ~/.httplogs/{protocol}/{host}/{date}/{hhmmss}-{mmm}-{random16char}-{req|resp}.json

    Example:
    ~/.httplogs/https/api.example.com/2026-01-31/143052-123-a3b8c9d2e5f7g8h9-req.json
    ~/.httplogs/https/api.example.com/2026-01-31/143052-123-a3b8c9d2e5f7g8h9-resp.json

    The 16-character random ID is the same for req.json and resp.json pairs.

CERTIFICATE FILES:
    CA Certificate: /usr/local/share/ca-certificates/mitm-proxy-ca.crt
    CA Private Key: /etc/ssl/private/mitm-proxy-ca.key
    Runtime Cert:   /etc/ssl/certs/mitm-proxy-ca.pem
`)

	os.Exit(0)
}

// checkCAInstalled verifies that the CA certificate and key files exist
func checkCAInstalled() error {
	// Check if CA certificate exists
	if _, err := os.Stat(systemCertFile); os.IsNotExist(err) {
		return fmt.Errorf("CA certificate not found at %s", systemCertFile)
	}

	// Check if CA private key exists
	if _, err := os.Stat(caKeyFile); os.IsNotExist(err) {
		return fmt.Errorf("CA private key not found at %s", caKeyFile)
	}

	// Verify the certificate is valid by loading it
	certPEM, err := os.ReadFile(systemCertFile)
	if err != nil {
		return fmt.Errorf("failed to read CA certificate: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return fmt.Errorf("failed to decode CA certificate PEM")
	}

	_, err = x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("invalid CA certificate: %w", err)
	}

	return nil
}

// doInstallCert generates and saves the CA certificate
func doInstallCert() error {
	// Check if running as root
	if os.Geteuid() != 0 {
		return fmt.Errorf("must run as root/sudo to install certificate")
	}

	// Check if certificate already exists
	if _, err := os.Stat(systemCertFile); err == nil {
		log.Println("Certificate already exists at:", systemCertFile)
		return nil
	}

	// Generate new CA
	log.Println("Generating new CA certificate...")
	cert, key, err := generateCA()
	if err != nil {
		return err
	}

	// Save CA files
	if err := saveCA(cert, key); err != nil {
		return fmt.Errorf("failed to save CA files: %w", err)
	}

	// Run update-ca-certificates to install into system trust store
	log.Println("Running update-ca-certificates to install certificate into system trust store...")
	if err := exec.Command("update-ca-certificates").Run(); err != nil {
		log.Printf("Warning: update-ca-certificates failed: %v", err)
		log.Println("Certificate saved but may not be in system trust store yet.")
		log.Println("Run 'sudo update-ca-certificates' manually if needed.")
	}

	log.Printf("CA certificate installed to: %s", systemCertFile)
	log.Printf("CA private key saved to: %s", caKeyFile)
	log.Printf("Runtime certificate symlink: %s", runtimeCertFile)
	log.Println("Certificate ready for use!")
	return nil
}

// doUninstallCert removes the CA certificate files
func doUninstallCert() error {
	// Check if running as root
	if os.Geteuid() != 0 {
		return fmt.Errorf("must run as root/sudo to uninstall certificate")
	}

	// Remove CA files from system cert directory
	if _, err := os.Stat(systemCertFile); err == nil {
		if err := os.Remove(systemCertFile); err != nil {
			log.Printf("Warning: failed to remove %s: %v", systemCertFile, err)
		} else {
			log.Println("Removed:", systemCertFile)
		}
	}
	if _, err := os.Stat(caKeyFile); err == nil {
		if err := os.Remove(caKeyFile); err != nil {
			log.Printf("Warning: failed to remove %s: %v", caKeyFile, err)
		} else {
			log.Println("Removed:", caKeyFile)
		}
	}

	// Run update-ca-certificates to update system trust store
	log.Println("Running update-ca-certificates to update system trust store...")
	if err := exec.Command("update-ca-certificates").Run(); err != nil {
		log.Printf("Warning: update-ca-certificates failed: %v", err)
	}

	log.Println("Certificate files removed and system trust store updated")
	return nil
}

func NewProxy(cfg Config) (*Proxy, error) {
	p := &Proxy{
		config: cfg,
	}

	if err := p.initCA(); err != nil {
		return nil, fmt.Errorf("failed to initialize CA: %w", err)
	}

	// Create HTTP client with system default cert pool for verifying remote servers
	p.client = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				// Use system default cert pool to verify real server certificates
				RootCAs:            nil,
				InsecureSkipVerify: false,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return p, nil
}

func (p *Proxy) initCA() error {
	// Try to load existing CA from runtime cert first, then system cert
	cert, key, err := loadCA(runtimeCertFile, caKeyFile)
	if err != nil {
		cert, key, err = loadCA(systemCertFile, caKeyFile)
	}
	if err == nil {
		p.caCert = cert
		p.caKey = key
		return nil
	}

	// Generate new CA if not found
	log.Println("Generating new CA certificate...")
	cert, key, err = generateCA()
	if err != nil {
		return err
	}

	// Save CA files
	if err := saveCA(cert, key); err != nil {
		return err
	}

	p.caCert = cert
	p.caKey = key
	return nil
}

func generateCA() (*x509.Certificate, *rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, nil, err
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"MITM Proxy"}, CommonName: "MITM Proxy CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            2,
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}

	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, nil, err
	}

	return cert, key, nil
}

func loadCA(certFile, keyFile string) (*x509.Certificate, *rsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, nil, err
	}

	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, nil, err
	}

	certBlock, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}

	keyBlock, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}

	return cert, key, nil
}

func saveCA(cert *x509.Certificate, key *rsa.PrivateKey) error {
	// Create directories
	if err := os.MkdirAll(filepath.Dir(systemCertFile), 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(caKeyFile), 0700); err != nil {
		return err
	}

	// Save certificate to system cert directory
	certOut, err := os.Create(systemCertFile)
	if err != nil {
		return err
	}
	defer certOut.Close()
	pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})

	// Save key
	keyOut, err := os.OpenFile(caKeyFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer keyOut.Close()
	pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	return nil
}

func (p *Proxy) generateCert(hostname string) (*tls.Certificate, error) {
	if cached, ok := p.certCache.Load(hostname); ok {
		return cached.(*tls.Certificate), nil
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"MITM Proxy"}, CommonName: hostname},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{hostname},
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, template, p.caCert, &p.caKey.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}

	cert := &tls.Certificate{
		Certificate: [][]byte{certBytes, p.caCert.Raw},
		PrivateKey:  p.caKey,
	}

	p.certCache.Store(hostname, cert)
	return cert, nil
}

func (p *Proxy) shouldLog(headers http.Header) bool {
	if len(p.config.Filters) == 0 && len(p.config.Excludes) == 0 {
		return true
	}

	// Check excludes first
	for _, f := range p.config.Excludes {
		if val := headers.Get(f.Header); val != "" {
			if f.Pattern.MatchString(val) {
				return false
			}
		}
	}

	// Check includes
	if len(p.config.Filters) == 0 {
		return true
	}
	for _, f := range p.config.Filters {
		if val := headers.Get(f.Header); val != "" {
			if f.Pattern.MatchString(val) {
				return true
			}
		}
	}

	return false
}

func (p *Proxy) getLogPath(protocol, host string) string {
	now := time.Now()
	return filepath.Join(
		p.config.OutputDir,
		protocol,
		sanitizeHost(host),
		now.Format("2006-01-02"),
	)
}

func (p *Proxy) saveLog(protocol, host, requestID string, data interface{}, suffix string) error {
	logDir := p.getLogPath(protocol, host)
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return err
	}

	// Format: hhmmss-mmm-randomstring-req.json
	now := time.Now()
	timestamp := now.Format("150405")
	millis := now.Nanosecond() / 1000000 // Get milliseconds (0-999)
	filename := filepath.Join(logDir, fmt.Sprintf("%s-%03d-%s-%s.json", timestamp, millis, requestID, suffix))
	jsonData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(filename, jsonData, 0644)
}

func (p *Proxy) StartHTTP() error {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.handleHTTP(w, r)
	})
	return http.ListenAndServe(fmt.Sprintf(":%d", p.config.HTTPPort), handler)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := generateRequestID()
	startTime := time.Now()

	if *debug {
		log.Printf("[HTTP] Request from %s: %s %s", r.RemoteAddr, r.Method, r.RequestURI)
	}

	// Handle CONNECT method for HTTPS tunneling
	if r.Method == "CONNECT" {
		if *debug {
			log.Printf("[HTTP] CONNECT request to: %s", r.Host)
		}
		p.handleHTTPSConnect(w, r, requestID, startTime)
		return
	}

	// Handle both transparent and explicit proxy requests
	var targetURL string
	var host string
	var path string

	if r.RequestURI != "" && r.URL.Scheme == "" {
		// Explicit proxy request (e.g., "GET http://example.com/path")
		targetURL = r.RequestURI
		parsedURL, err := url.Parse(targetURL)
		if err != nil {
			http.Error(w, "Invalid request URI", 400)
			return
		}
		host = parsedURL.Host
		path = parsedURL.RequestURI()
	} else {
		// Transparent proxy request
		host = r.Host
		if host == "" {
			host = r.URL.Host
		}
		if host == "" {
			if h := getOriginalDest(r.RemoteAddr); h != "" {
				host = h
			}
		}
		targetURL = "http://" + host + r.URL.RequestURI()
		path = r.URL.RequestURI()
	}

	shouldLog := p.shouldLog(r.Header)

	var reqBody []byte
	if shouldLog && r.Body != nil {
		reqBody, _ = io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(reqBody))
	}

	// Create new request to forward (can't use original request with RequestURI set)
	forwardReq, err := http.NewRequest(r.Method, targetURL, bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, err.Error(), 502)
		if shouldLog {
			p.saveLog("http", host, requestID, RequestLog{
				Method:     r.Method,
				Protocol:   "http",
				Host:       host,
				Path:       path,
				Headers:    headerToMap(r.Header),
				Body:       string(reqBody),
				RemoteAddr: r.RemoteAddr,
				LocalAddr:  r.Host,
				Timestamp:  startTime,
				RequestID:  requestID,
			}, "req")
		}
		return
	}

	// Copy headers (except hop-by-hop headers)
	for k, v := range r.Header {
		if k != "Proxy-Connection" && k != "Proxy-Authenticate" && k != "Te" {
			forwardReq.Header[k] = v
		}
	}

	// Forward request
	resp, err := p.client.Do(forwardReq)
	if err != nil {
		http.Error(w, err.Error(), 502)
		if shouldLog {
			p.saveLog("http", host, requestID, RequestLog{
				Method:     r.Method,
				Protocol:   "http",
				Host:       host,
				Path:       path,
				Headers:    headerToMap(r.Header),
				Body:       string(reqBody),
				RemoteAddr: r.RemoteAddr,
				LocalAddr:  r.Host,
				Timestamp:  startTime,
				RequestID:  requestID,
			}, "req")
		}
		return
	}
	defer resp.Body.Close()

	var respBody []byte
	if shouldLog {
		respBody, _ = io.ReadAll(resp.Body)
		resp.Body = io.NopCloser(bytes.NewReader(respBody))
	}

	// Copy response
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	if resp.Body != nil {
		io.Copy(w, resp.Body)
	}

	if shouldLog {
		p.saveLog("http", host, requestID, RequestLog{
			Method:     r.Method,
			Protocol:   "http",
			Host:       host,
			Path:       path,
			Headers:    headerToMap(r.Header),
			Body:       string(reqBody),
			RemoteAddr: r.RemoteAddr,
			LocalAddr:  r.Host,
			Timestamp:  startTime,
			RequestID:  requestID,
		}, "req")

		p.saveLog("http", host, requestID, ResponseLog{
			StatusCode: resp.StatusCode,
			Headers:    headerToMap(resp.Header),
			Body:       string(respBody),
			Timestamp:  time.Now(),
			RequestID:  requestID,
			LatencyMs:  time.Since(startTime).Milliseconds(),
		}, "resp")
	}
}

func (p *Proxy) handleHTTPSConnect(w http.ResponseWriter, r *http.Request, requestID string, startTime time.Time) {
	// Extract host:port from CONNECT request
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}

	shouldLog := p.shouldLog(r.Header)

	// Log the CONNECT request
	if shouldLog {
		p.saveLog("https", host, requestID, RequestLog{
			Method:     r.Method,
			Protocol:   "https",
			Host:       host,
			Path:       "/",
			Headers:    headerToMap(r.Header),
			Body:       "",
			RemoteAddr: r.RemoteAddr,
			LocalAddr:  host,
			Timestamp:  startTime,
			RequestID:  requestID,
		}, "req")
	}

	// Hijack the connection to take over the TCP connection
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", 500)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	// Send 200 Connection Established to client
	fmt.Fprintf(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")

	// Now handle the HTTPS connection
	p.handleHTTPSConn(clientConn, host, requestID, startTime, shouldLog)
}

func (p *Proxy) StartHTTPS() error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p.config.HTTPSPort))
	if err != nil {
		return err
	}
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go p.handleHTTPS(conn)
	}
}

func (p *Proxy) handleHTTPS(clientConn net.Conn) {
	defer clientConn.Close()

	p.handleHTTPSConn(clientConn, "", "", time.Time{}, false)
}

func (p *Proxy) handleHTTPSConn(clientConn net.Conn, host string, requestID string, startTime time.Time, shouldLog bool) {
	defer clientConn.Close()

	// Determine host from parameters or get from connection
	var actualHost string
	if host != "" {
		// Called from CONNECT handler - use provided host
		actualHost = host
	} else {
		// Called from transparent HTTPS listener - get original destination
		fallbackHost := getOriginalDestFromConn(clientConn)
		if fallbackHost == "" {
			fallbackHost = "unknown"
		}
		actualHost = fallbackHost
		requestID = generateRequestID()
		startTime = time.Now()
	}

	if *debug {
		log.Printf("[HTTPS] New connection from %s, original destination: %s", clientConn.RemoteAddr(), actualHost)
	}

	// TLS handshake with client - use GetConfigForClient to get SNI
	tlsConfig := &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			// Use SNI hostname if available
			if hello.ServerName != "" {
				actualHost = hello.ServerName
			}

			if *debug {
				log.Printf("[HTTPS] SNI hostname: %s", actualHost)
			}

			cert, err := p.generateCert(actualHost)
			if err != nil {
				log.Printf("[HTTPS] Failed to generate cert for %s: %v", actualHost, err)
				return nil, err
			}

			// Log certificate details
			if *debug {
				log.Printf("[HTTPS] Generated cert for %s (CN=%s, SAN=%v)", actualHost, actualHost, []string{actualHost})
			}

			return &tls.Config{
				Certificates: []tls.Certificate{*cert},
				ServerName:   actualHost,
				MinVersion:   tls.VersionTLS12,
			}, nil
		},
		MinVersion: tls.VersionTLS12,
	}

	tlsConn := tls.Server(clientConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("[HTTPS] TLS handshake failed for %s: %v", actualHost, err)
		return
	}

	if *debug {
		log.Printf("[HTTPS] TLS handshake succeeded for %s", actualHost)
	}

	// Parse HTTP request from TLS connection
	reader := bufio.NewReader(tlsConn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		log.Printf("[HTTPS] Failed to read request from %s: %v", actualHost, err)
		return
	}

	if *debug {
		log.Printf("[HTTPS] Request: %s https://%s%s", req.Method, actualHost, req.URL.RequestURI())
	}

	if !shouldLog {
		shouldLog = p.shouldLog(req.Header)
	}

	var reqBody []byte
	if shouldLog && req.Body != nil {
		reqBody, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
	}

	// Create new request to forward (can't use original request with RequestURI set)
	forwardReq, err := http.NewRequest(req.Method, "https://"+actualHost+req.URL.RequestURI(), bytes.NewReader(reqBody))
	if err != nil {
		log.Printf("Failed to create forward request: %v", err)
		if shouldLog {
			p.saveLog("https", actualHost, requestID, RequestLog{
				Method:     req.Method,
				Protocol:   "https",
				Host:       actualHost,
				Path:       req.URL.Path,
				Headers:    headerToMap(req.Header),
				Body:       string(reqBody),
				RemoteAddr: clientConn.RemoteAddr().String(),
				LocalAddr:  actualHost,
				Timestamp:  startTime,
				RequestID:  requestID,
			}, "req")
		}
		return
	}

	// Copy headers
	for k, v := range req.Header {
		forwardReq.Header[k] = v
	}

	// Forward to real server
	forwardURL := "https://" + actualHost + req.URL.RequestURI()
	if *debug {
		log.Printf("[HTTPS] Forwarding request to: %s", forwardURL)
	}

	resp, err := p.client.Do(forwardReq)
	if err != nil {
		log.Printf("[HTTPS] Failed to forward request to %s: %v", actualHost, err)
		if shouldLog {
			p.saveLog("https", actualHost, requestID, RequestLog{
				Method:     req.Method,
				Protocol:   "https",
				Host:       actualHost,
				Path:       req.URL.Path,
				Headers:    headerToMap(req.Header),
				Body:       string(reqBody),
				RemoteAddr: clientConn.RemoteAddr().String(),
				LocalAddr:  actualHost,
				Timestamp:  startTime,
				RequestID:  requestID,
			}, "req")
		}
		return
	}
	defer resp.Body.Close()

	if *debug {
		log.Printf("[HTTPS] Received response: %d %s", resp.StatusCode, resp.Status)
	}

	var respBody []byte
	if shouldLog {
		respBody, _ = io.ReadAll(resp.Body)
		resp.Body = io.NopCloser(bytes.NewReader(respBody))
	}

	// Write response to client
	if *debug {
		log.Printf("[HTTPS] Writing response to client...")
	}
	resp.Write(tlsConn)
	if *debug {
		log.Printf("[HTTPS] Response written successfully")
	}

	if shouldLog {
		p.saveLog("https", actualHost, requestID, RequestLog{
			Method:     req.Method,
			Protocol:   "https",
			Host:       actualHost,
			Path:       req.URL.Path,
			Headers:    headerToMap(req.Header),
			Body:       string(reqBody),
			RemoteAddr: req.RemoteAddr,
			LocalAddr:  actualHost,
			Timestamp:  startTime,
			RequestID:  requestID,
		}, "req")

		p.saveLog("https", actualHost, requestID, ResponseLog{
			StatusCode: resp.StatusCode,
			Headers:    headerToMap(resp.Header),
			Body:       string(respBody),
			Timestamp:  time.Now(),
			RequestID:  requestID,
			LatencyMs:  time.Since(startTime).Milliseconds(),
		}, "resp")
	}
}

// Helper functions

func expandHome(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, path[2:])
	}
	return path
}

func parseFilters(filterStrs []string) ([]Filter, error) {
	var filters []Filter
	for _, f := range filterStrs {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		parts := strings.SplitN(f, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid filter format: %s (use Header:Regex)", f)
		}
		re, err := regexp.Compile(parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid regex in filter %s: %w", f, err)
		}
		filters = append(filters, Filter{
			Header:  parts[0],
			Pattern: re,
		})
	}
	return filters, nil
}

func sanitizeHost(host string) string {
	host = strings.ReplaceAll(host, ":", "-")
	host = strings.ReplaceAll(host, "/", "_")
	host = strings.ReplaceAll(host, "\\", "_")
	return host
}

func generateRequestID() string {
	bytes := make([]byte, 8) // 8 bytes = 16 hex characters
	if _, err := rand.Read(bytes); err != nil {
		// Fallback to time-based if crypto rand fails
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(bytes)
}

func headerToMap(h http.Header) map[string]string {
	m := make(map[string]string)
	for k, v := range h {
		if len(v) > 0 {
			m[k] = v[0]
		}
	}
	return m
}

func getOriginalDest(remoteAddr string) string {
	// This is a placeholder - full implementation requires SO_ORIGINAL_DST
	// which needs access to the raw file descriptor
	return ""
}

func getOriginalDestFromConn(conn net.Conn) string {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return ""
	}

	file, err := tcpConn.File()
	if err != nil {
		return ""
	}
	defer file.Close()

	fd := int(file.Fd())

	// SO_ORIGINAL_DST = 80 on Linux
	addr, err := syscall.GetsockoptIPv6Mreq(fd, syscall.SOL_IP, 80)
	if err != nil {
		return ""
	}

	// Parse the address from the raw sockaddr
	ip := net.IP(addr.Multiaddr[4:8])
	port := uint16(addr.Multiaddr[2])<<8 | uint16(addr.Multiaddr[3])
	return fmt.Sprintf("%s:%d", ip, port)
}

func setupTransparentProxy(httpPort, httpsPort int) error {
	// Check if running as root
	if os.Geteuid() != 0 {
		return fmt.Errorf("must run as root/sudo for transparent proxy setup")
	}

	log.Println("Setting up transparent proxy rules...")

	// Get current user/group to exclude proxy's own traffic
	uid := os.Getuid()
	gid := os.Getgid()

	commands := [][]string{
		{"sysctl", "-w", "net.ipv4.ip_forward=1"},
		// Clear existing rules
		{"iptables", "-t", "nat", "-F", "OUTPUT"},
		{"iptables", "-t", "nat", "-F", "PREROUTING"},
		// Skip redirect for traffic from proxy itself (prevents infinite loop)
		{"iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN"},
		{"iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-m", "owner", "--gid-owner", strconv.Itoa(gid), "-j", "RETURN"},
		// Redirect HTTP
		{"iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", strconv.Itoa(httpPort)},
		// Redirect HTTPS
		{"iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-ports", strconv.Itoa(httpsPort)},
	}

	for _, cmd := range commands {
		if err := exec.Command(cmd[0], cmd[1:]...).Run(); err != nil {
			log.Printf("Command failed: %v: %v", cmd, err)
		}
	}

	log.Printf("Transparent proxy rules set up (excluding UID %d/GID %d)", uid, gid)
	return nil
}

func cleanupRules() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("must run as root/sudo for cleanup")
	}

	log.Println("Cleaning up iptables rules...")

	commands := [][]string{
		{"iptables", "-t", "nat", "-F", "OUTPUT"},
		{"iptables", "-t", "nat", "-F", "PREROUTING"},
	}

	for _, cmd := range commands {
		if err := exec.Command(cmd[0], cmd[1:]...).Run(); err != nil {
			log.Printf("Cleanup command failed: %v: %v", cmd, err)
		}
	}

	return nil
}