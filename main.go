package main

// BlazeDNS Pro - Go edition
// Single-file DNS brute-forcer with permutations, wildcard detection, resolver pool,
// rate limiting, retries, output formats & optional recursive discovery.
//
// Build:
//   go mod init blazednspro
//   go get github.com/miekg/dns
//   go build -o blazedns-pro main.go
//
// Example:
//   ./blazedns-pro -d example.com -w wordlist.txt -r resolvers.txt -o results.json -c 500 -qps 200 -perm -rec

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/miekg/dns"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"math/rand"
)

const banner = `
██████╗ ██╗      █████╗ ███████╗███████╗███████╗██████╗ ███╗   ██╗███████╗
██╔══██╗██║     ██╔══██╗╚══███╔╝██╔════╝██╔════╝██╔══██╗████╗  ██║██╔════╝
██████╔╝██║     ███████║  ███╔╝ █████╗  █████╗  ██║  ██║██╔██╗ ██║███████╗
██╔══██╗██║     ██╔══██║ ███╔╝  ██╔══╝  ██╔══╝  ██║  ██║██║╚██╗██║╚════██║
██████╔╝███████╗██║  ██║███████╗███████╗███████╗██████╔╝██║ ╚████║███████║
╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝╚═════╝ ╚═╝  ╚═══╝╚══════╝
                          B L A Z E D N S   P R O
                    Fast DNS Brute-Forcing Tool v2.0
`

type DNSResult struct {
	Subdomain string   `json:"subdomain"`
	Type      string   `json:"type"`
	Data      []string `json:"data"`
	Resolver  string   `json:"resolver"`
	Timestamp int64    `json:"timestamp"`
}

type ResolverStats struct {
	Address string
	Success int64
	Fail    int64
}

type ResolverPool struct {
	mu        sync.Mutex
	resolvers []string
	stats     map[string]*ResolverStats
	randSrc   *rand.Rand
}

func NewResolverPool(list []string) *ResolverPool {
	stats := make(map[string]*ResolverStats)
	for _, r := range list {
		stats[r] = &ResolverStats{Address: r}
	}
	return &ResolverPool{
		resolvers: append([]string{}, list...),
		stats:     stats,
		randSrc:   rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// get resolver with basic weighting: prefer resolvers with more successes
func (rp *ResolverPool) Get() string {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	// compute weights
	var total float64
	weights := make([]float64, 0, len(rp.resolvers))
	for _, r := range rp.resolvers {
		s := rp.stats[r]
		weight := 1.0 + float64(s.Success)/10.0 - float64(s.Fail)/20.0
		if weight < 0.1 {
			weight = 0.1
		}
		weights = append(weights, weight)
		total += weight
	}
	// pick
	p := rp.randSrc.Float64() * total
	for i, r := range rp.resolvers {
		if p < weights[i] {
			return r
		}
		p -= weights[i]
	}
	return rp.resolvers[rp.randSrc.Intn(len(rp.resolvers))]
}

func (rp *ResolverPool) MarkSuccess(addr string) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if s, ok := rp.stats[addr]; ok {
		s.Success++
	}
}

func (rp *ResolverPool) MarkFail(addr string) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if s, ok := rp.stats[addr]; ok {
		s.Fail++
	}
}

// SnapshotStats returns a copy of resolver stats safe for printing.
func (rp *ResolverPool) SnapshotStats() map[string]ResolverStats {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	snap := make(map[string]ResolverStats, len(rp.resolvers))
	for _, r := range rp.resolvers {
		s := rp.stats[r]
		snap[r] = ResolverStats{Address: s.Address, Success: s.Success, Fail: s.Fail}
	}
	return snap
}

type WildcardDetector struct {
	domain      string
	wildcardIPs map[string]struct{}
	detected    bool
	mu          sync.Mutex
}

func NewWildcardDetector(domain string) *WildcardDetector {
	return &WildcardDetector{
		domain:      domain,
		wildcardIPs: make(map[string]struct{}),
	}
}

func (w *WildcardDetector) AddIPs(ips []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, ip := range ips {
		w.wildcardIPs[ip] = struct{}{}
	}
	w.detected = len(w.wildcardIPs) > 0
}

func (w *WildcardDetector) IsWildcard(ips []string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.detected {
		return false
	}
	for _, ip := range ips {
		if _, ok := w.wildcardIPs[ip]; ok {
			return true
		}
	}
	return false
}

func (w *WildcardDetector) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.wildcardIPs)
}

func shuffleStrings(s []string) []string {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	out := append([]string{}, s...)
	r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func readLines(path string) ([]string, error) {
	if path == "-" {
		// read stdin
		var lines []string
		buf, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, err
		}
		for _, l := range strings.Split(string(buf), "\n") {
			if t := strings.TrimSpace(l); t != "" {
				lines = append(lines, t)
			}
		}
		return lines, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	reader := bufio.NewScanner(f)
	for reader.Scan() {
		t := strings.TrimSpace(reader.Text())
		if t != "" {
			lines = append(lines, t)
		}
	}
	return lines, reader.Err()
}

// Advanced permutations (prefixes, numeric suffixes, alterations)
func generatePermutations(base, domain string) []string {
	set := make(map[string]struct{})
	add := func(s string) { set[s] = struct{}{} }

	add(fmt.Sprintf("%s.%s", base, domain))

	prefixes := []string{"dev", "test", "staging", "prod", "api", "admin", "app", "web", "mail", "ftp", "cpanel", "blog", "shop", "forum", "support", "cdn", "static"}
	for _, p := range prefixes {
		add(fmt.Sprintf("%s.%s.%s", p, base, domain))
		add(fmt.Sprintf("%s-%s.%s", p, base, domain))
		add(fmt.Sprintf("%s-%s.%s", base, p, domain))
	}
	for i := 0; i < 10; i++ {
		add(fmt.Sprintf("%s%d.%s", base, i, domain))
		for j := 0; j < 10; j++ {
			add(fmt.Sprintf("%s%d%d.%s", base, i, j, domain))
		}
	}
	alts := []string{"-dev", "-test", "-staging", "-prod", "-live", "-new", "-old"}
	for _, a := range alts {
		add(fmt.Sprintf("%s%s.%s", base, a, domain))
	}
	add(fmt.Sprintf("www-%s.%s", base, domain))
	add(fmt.Sprintf("api-%s.%s", base, domain))
	add(fmt.Sprintf("mobile-%s.%s", base, domain))

	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

// Resolve using miekg/dns client and a provided resolver.
// returns ips or error. tries UDP then TCP fallback.
func resolveA(resolverAddr, name string, timeout time.Duration) ([]string, error) {
	c := new(dns.Client)
	c.Timeout = timeout
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeA)
	in, _, err := c.Exchange(msg, resolverAddr)
	if err != nil {
		// attempt TCP
		c.Net = "tcp"
		in, _, err = c.Exchange(msg, resolverAddr)
		if err != nil {
			return nil, err
		}
	}
	results := []string{}
	if in.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("rcode %d", in.Rcode)
	}
	for _, ans := range in.Answer {
		if a, ok := ans.(*dns.A); ok {
			results = append(results, a.A.String())
		}
	}
	return results, nil
}

func resolveCNAME(resolverAddr, name string, timeout time.Duration) ([]string, error) {
	c := new(dns.Client)
	c.Timeout = timeout
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeCNAME)
	in, _, err := c.Exchange(msg, resolverAddr)
	if err != nil {
		c.Net = "tcp"
		in, _, err = c.Exchange(msg, resolverAddr)
		if err != nil {
			return nil, err
		}
	}
	results := []string{}
	for _, ans := range in.Answer {
		if cnam, ok := ans.(*dns.CNAME); ok {
			// trim trailing dot
			target := strings.TrimSuffix(cnam.Target, ".")
			results = append(results, target)
		}
	}
	return results, nil
}

type Config struct {
	Domain       string
	Wordlist     []string
	Resolvers    []string
	Concurrency  int
	Timeout      time.Duration
	Permutations bool
	QPS          int
	Retries      int
	Output       string
	Format       string
	Recursive    bool
	MaxRecursion int
}

type Scanner struct {
	cfg            Config
	resPool        *ResolverPool
	wildcard       *WildcardDetector
	resultsMu      sync.Mutex
	results        []DNSResult
	foundSet       map[string]struct{}
	totalQueries   int64
	successQueries int64
	failQueries    int64
	filteredWild   int64
	rateTicker     *time.Ticker
	quitRate       chan struct{}
}

func NewScanner(cfg Config) *Scanner {
	return &Scanner{
		cfg:      cfg,
		resPool:  NewResolverPool(cfg.Resolvers),
		wildcard: NewWildcardDetector(cfg.Domain),
		foundSet: make(map[string]struct{}),
		quitRate: make(chan struct{}),
	}
}

func (s *Scanner) addResult(r DNSResult) {
	s.resultsMu.Lock()
	defer s.resultsMu.Unlock()
	if _, ok := s.foundSet[r.Subdomain]; ok {
		return
	}
	s.foundSet[r.Subdomain] = struct{}{}
	s.results = append(s.results, r)
}

func (s *Scanner) detectWildcard(ctx context.Context) {
	// Query a few random non-existent names and collect IPs
	samples := []string{
		fmt.Sprintf("random-%x.%s", rand.Int63(), s.cfg.Domain),
		fmt.Sprintf("test-%d.%s", rand.Intn(999999), s.cfg.Domain),
		fmt.Sprintf("nonexistent-%d.%s", rand.Intn(9999), s.cfg.Domain),
	}
	for _, t := range samples {
		select {
		case <-ctx.Done():
			return
		default:
		}
		res := s.resPool.Get()
		// Append port if not present (default 53)
		if !strings.Contains(res, ":") {
			res = res + ":53"
		}
		ips, err := resolveA(res, t, s.cfg.Timeout)
		if err == nil && len(ips) > 0 {
			s.wildcard.AddIPs(ips)
		}
	}
}

func (s *Scanner) worker(ctx context.Context, jobs <-chan string, wg *sync.WaitGroup) {
	defer wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case target, ok := <-jobs:
			if !ok {
				return
			}
			atomic.AddInt64(&s.totalQueries, 1)

			// rate limiting (simple token via ticker)
			if s.rateTicker != nil {
				select {
				case <-s.rateTicker.C:
				case <-ctx.Done():
					return
				}
			}

			var ips []string
			var err error
			var usedResolver string
			success := false
			for attempt := 0; attempt <= s.cfg.Retries; attempt++ {
				res := s.resPool.Get()
				// ensure host:port
				if !strings.Contains(res, ":") {
					res = res + ":53"
				}
				usedResolver = res
				ips, err = resolveA(res, target, s.cfg.Timeout)
				if err == nil && len(ips) > 0 {
					s.resPool.MarkSuccess(res)
					success = true
					break
				} else {
					// try CNAME next if A failed
					cnames, cerr := resolveCNAME(res, target, s.cfg.Timeout)
					if cerr == nil && len(cnames) > 0 {
						ips = nil
						// treat as success with CNAME
						s.resPool.MarkSuccess(res)
						s.addResult(DNSResult{
							Subdomain: target,
							Type:      "CNAME",
							Data:      cnames,
							Resolver:  res,
							Timestamp: time.Now().Unix(),
						})
						atomic.AddInt64(&s.successQueries, 1)
						success = true
						break
					}
					s.resPool.MarkFail(res)
					// simple backoff
					time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
				}
			}

			if success && len(ips) > 0 {
				// filter wildcard
				if s.wildcard.IsWildcard(ips) {
					atomic.AddInt64(&s.filteredWild, 1)
				} else {
					s.addResult(DNSResult{
						Subdomain: target,
						Type:      "A",
						Data:      ips,
						Resolver:  usedResolver,
						Timestamp: time.Now().Unix(),
					})
					atomic.AddInt64(&s.successQueries, 1)
				}
			} else {
				atomic.AddInt64(&s.failQueries, 1)
			}
		}
	}
}

func (s *Scanner) runScan(ctx context.Context, targets []string) {
	// create job channel
	jobs := make(chan string, len(targets))
	// start workers
	var wg sync.WaitGroup
	for i := 0; i < s.cfg.Concurrency; i++ {
		wg.Add(1)
		go s.worker(ctx, jobs, &wg)
	}
	// enqueue
	for _, t := range targets {
		select {
		case <-ctx.Done():
			break
		default:
			jobs <- t
		}
	}
	close(jobs)
	wg.Wait()
}

func (s *Scanner) saveResults(outFile string) error {
	if outFile == "" {
		// print to stdout
		for _, r := range s.results {
			fmt.Printf("%s %s %v\n", r.Subdomain, r.Type, r.Data)
		}
		return nil
	}
	switch s.cfg.Format {
	case "json":
		f, err := os.Create(outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		enc := json.NewEncoder(f)
		enc.SetIndent("", "  ")
		return enc.Encode(s.results)
	case "csv":
		f, err := os.Create(outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		w := csv.NewWriter(f)
		defer w.Flush()
		_ = w.Write([]string{"subdomain", "type", "data", "resolver", "timestamp"})
		for _, r := range s.results {
			_ = w.Write([]string{r.Subdomain, r.Type, strings.Join(r.Data, "|"), r.Resolver, strconv.FormatInt(r.Timestamp, 10)})
		}
		return nil
	default: // plain
		f, err := os.Create(outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		for _, r := range s.results {
			_, _ = f.WriteString(r.Subdomain + "\n")
		}
		return nil
	}
}

func (s *Scanner) PrintSummary(start time.Time) {
	duration := time.Since(start).Seconds()
	fmt.Println()
	fmt.Printf("[+] Scan summary for %s\n", s.cfg.Domain)
	fmt.Printf("    Duration: %.2fs\n", duration)
	fmt.Printf("    Total queries: %d\n", atomic.LoadInt64(&s.totalQueries))
	fmt.Printf("    Found: %d\n", len(s.results))
	fmt.Printf("    Success queries: %d\n", atomic.LoadInt64(&s.successQueries))
	fmt.Printf("    Failed queries: %d\n", atomic.LoadInt64(&s.failQueries))
	fmt.Printf("    Wildcard filtered: %d\n", atomic.LoadInt64(&s.filteredWild))
	if duration > 0 {
		fmt.Printf("    QPS (approx): %.2f\n", float64(atomic.LoadInt64(&s.totalQueries))/duration)
	}
	// top resolvers stats
	fmt.Println("    Resolver stats (top):")
	snap := s.resPool.SnapshotStats()
	for _, r := range s.cfg.Resolvers {
		if stat, ok := snap[r]; ok {
			fmt.Printf("      %s success=%d fail=%d\n", r, stat.Success, stat.Fail)
		} else {
			fmt.Printf("      %s (no stats)\n", r)
		}
	}
}

func normalizeResolvers(list []string) []string {
	out := make([]string, 0, len(list))
	for _, r := range list {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		// if contains port, keep as-is, else add :53
		if !strings.Contains(r, ":") {
			r = r + ":53"
		}
		out = append(out, r)
	}
	return out
}

func main() {
	// Print banner
	fmt.Println(banner)

	// flags
	domain := flag.String("d", "", "Target domain (required)")
	wordlist := flag.String("w", "", "Wordlist file path or - for stdin (required)")
	resolvers := flag.String("r", "8.8.8.8", "Resolvers file path or comma-separated list (required)")
	out := flag.String("o", "", "Output file (optional)")
	concurrency := flag.Int("c", 500, "Concurrency (worker count)")
	timeout := flag.Float64("t", 5.0, "Per-query timeout seconds")
	permutations := flag.Bool("perm", false, "Enable permutations")
	qps := flag.Int("qps", 0, "Limit queries per second (0 = unlimited)")
	retries := flag.Int("retries", 2, "Retries per target")
	format := flag.String("format", "json", "Output format: json,csv,plain")
	noProgress := flag.Bool("no-progress", false, "Disable progress printing")
	recursive := flag.Bool("rec", false, "Enable recursive discovery")
	maxRec := flag.Int("max-recursion", 2, "Max recursion depth")
	flag.Parse()

	if *domain == "" || *wordlist == "" || *resolvers == "" {
		fmt.Println("domain, wordlist and resolvers are required")
		flag.Usage()
		os.Exit(1)
	}

	// load wordlist
	words, err := readLines(*wordlist)
	if err != nil {
		fmt.Printf("failed to load wordlist: %v\n", err)
		os.Exit(1)
	}

	// load resolvers into resolversList
	var resolversList []string
	if _, err := os.Stat(*resolvers); err == nil {
		lines, err := readLines(*resolvers)
		if err != nil {
			fmt.Printf("failed to load resolvers: %v\n", err)
			os.Exit(1)
		}
		for _, l := range lines {
			resolversList = append(resolversList, strings.TrimSpace(l))
		}
	} else if strings.Contains(*resolvers, ",") {
		for _, r := range strings.Split(*resolvers, ",") {
			resolversList = append(resolversList, strings.TrimSpace(r))
		}
	} else {
		resolversList = append(resolversList, strings.TrimSpace(*resolvers))
	}

	cleanResolvers := normalizeResolvers(resolversList)
	if len(cleanResolvers) == 0 {
		fmt.Println("no resolvers provided")
		os.Exit(1)
	}

	cfg := Config{
		Domain:       strings.Trim(*domain, ". "),
		Wordlist:     words,
		Resolvers:    cleanResolvers,
		Concurrency:  *concurrency,
		Timeout:      time.Duration(*timeout * float64(time.Second)),
		Permutations: *permutations,
		QPS:          *qps,
		Retries:      *retries,
		Output:       *out,
		Format:       strings.ToLower(*format),
		Recursive:    *recursive,
		MaxRecursion: *maxRec,
	}

	scanner := NewScanner(cfg)

	// handle SIGINT to cancel gracefully
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		fmt.Println("\n[!] Interrupted — shutting down...")
		cancel()
	}()

	start := time.Now()
	fmt.Printf("[+] Starting BlazeDNS Pro (Go) against %s\n", cfg.Domain)
	fmt.Printf("[+] Wordlist size: %d\n", len(cfg.Wordlist))
	fmt.Printf("[+] Concurrency: %d\n", cfg.Concurrency)
	fmt.Printf("[+] Resolvers: %d\n", len(cfg.Resolvers))

	// wildcard detection
	if !*noProgress {
		fmt.Println("[+] Detecting wildcard DNS...")
	}
	scanner.detectWildcard(ctx)
	if scanner.wildcard.Count() > 0 {
		fmt.Printf("[!] Wildcard detected: %d IP(s)\n", scanner.wildcard.Count())
	} else {
		if !*noProgress {
			fmt.Println("[+] No wildcard detected")
		}
	}

	// generate targets
	var targets []string
	if cfg.Permutations {
		// generate permutations for each word
		for _, w := range cfg.Wordlist {
			perms := generatePermutations(w, cfg.Domain)
			targets = append(targets, perms...)
		}
	} else {
		for _, w := range cfg.Wordlist {
			targets = append(targets, fmt.Sprintf("%s.%s", strings.TrimSpace(w), cfg.Domain))
		}
	}

	// dedupe targets
	targetMap := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		targetMap[t] = struct{}{}
	}
	targets = make([]string, 0, len(targetMap))
	for t := range targetMap {
		targets = append(targets, t)
	}

	// optional shuffle to better spread resolver usage
	targets = shuffleStrings(targets)

	// rate limiting ticker
	if cfg.QPS > 0 {
		interval := time.Second / time.Duration(cfg.QPS)
		if interval <= 0 {
			interval = time.Nanosecond
		}
		scanner.rateTicker = time.NewTicker(interval)
		defer scanner.rateTicker.Stop()
	}

	// run scan
	scanner.runScan(ctx, targets)

	// optionally perform simple recursive discovery (one-shot per found host)
	if cfg.Recursive {
		for depth := 1; depth <= cfg.MaxRecursion; depth++ {
			if !cfg.Recursive {
				break
			}
			// collect base words from results (leftmost label)
			newWords := make([]string, 0)
			scanner.resultsMu.Lock()
			for _, r := range scanner.results {
				parts := strings.Split(r.Subdomain, ".")
				if len(parts) > 0 {
					left := parts[0]
					// avoid duplicate or same as domain
					if left != "" && left != cfg.Domain && left != "www" {
						newWords = append(newWords, left)
					}
				}
			}
			scanner.resultsMu.Unlock()
			if len(newWords) == 0 {
				break
			}
			// create new targets from newWords with domain
			nextTargets := []string{}
			for _, nw := range newWords {
				nextTargets = append(nextTargets, fmt.Sprintf("%s.%s", nw, cfg.Domain))
			}
			// dedupe
			tmap := make(map[string]struct{})
			for _, t := range nextTargets {
				tmap[t] = struct{}{}
			}
			nextTargets = []string{}
			// Use the resultsMu to safely check foundSet
			scanner.resultsMu.Lock()
			for t := range tmap {
				if _, ok := scanner.foundSet[t]; !ok {
					nextTargets = append(nextTargets, t)
				}
			}
			scanner.resultsMu.Unlock()
			if len(nextTargets) == 0 {
				break
			}
			fmt.Printf("[+] Recursion depth %d: %d new targets\n", depth, len(nextTargets))
			scanner.runScan(ctx, nextTargets)
		}
	}

	// save results
	if cfg.Output != "" {
		// ensure parent dir
		dir := filepath.Dir(cfg.Output)
		if dir != "." {
			_ = os.MkdirAll(dir, 0755)
		}
		err := scanner.saveResults(cfg.Output)
		if err != nil {
			fmt.Printf("failed to save results: %v\n", err)
		} else {
			fmt.Printf("[+] Results saved to %s\n", cfg.Output)
		}
	} else {
		_ = scanner.saveResults("")
	}

	scanner.PrintSummary(start)
}
