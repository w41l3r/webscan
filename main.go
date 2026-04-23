package main

import (
	"bufio"
	"crypto/tls"
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Result struct {
	IP         string
	Port       string
	Title      string
	Server     string
	Technology string
	StatusCode int
}

type BruteResult struct {
	IP         string
	Port       string
	Path       string
	StatusCode int
	Size       int64
	Title      string
}

var titleRe = regexp.MustCompile(`(?i)<title[^>]*>([^<]{1,256})`)

var techSignatures = []struct {
	name    string
	headers []string
	body    []string
}{
	{"Apache", []string{"server:apache"}, nil},
	{"Nginx", []string{"server:nginx"}, nil},
	{"IIS", []string{"server:microsoft-iis"}, nil},
	{"Tomcat", []string{"server:apache-coyote", "server:apache tomcat"}, []string{"Apache Tomcat"}},
	{"WordPress", nil, []string{"wp-content", "wp-includes", "wordpress"}},
	{"Joomla", nil, []string{"/components/com_", "Joomla!"}},
	{"Drupal", []string{"x-generator:drupal"}, []string{"Drupal.settings", "/sites/default/files"}},
	{"Laravel", []string{"set-cookie:laravel_session"}, nil},
	{"ASP.NET", []string{"x-powered-by:asp.net", "x-aspnet-version"}, nil},
	{"PHP", []string{"x-powered-by:php"}, nil},
	{"Express", []string{"x-powered-by:express"}, nil},
	{"Spring", []string{"x-application-context"}, nil},
	{"Grafana", nil, []string{"<title>Grafana</title>", "grafana"}},
	{"Jenkins", nil, []string{"<title>Dashboard [Jenkins]", "X-Jenkins"}},
	{"GitLab", nil, []string{"content=\"GitLab\"", "gitlab-rails"}},
	{"Kibana", nil, []string{"kbn-name", "\"name\":\"kibana\""}},
	{"Elastic", []string{"x-elastic-product"}, nil},
	{"Prometheus", nil, []string{"<title>Prometheus"}},
	{"pfSense", nil, []string{"pfSense", "pfsense"}},
	{"Fortinet", []string{"server:fortiweb", "server:fortigate"}, nil},
	{"Citrix", nil, []string{"Citrix", "NetScaler"}},
	{"VMware", nil, []string{"VMware", "vSphere", "vcenter"}},
}

// wordlist contains 300 common directories and files for brute force.
// The first 10 entries are Jenkins-specific.
var wordlist = []string{
	// Jenkins-specific (10)
	"/jenkins",
	"/jenkins/login",
	"/jenkins/script",
	"/jenkins/manage",
	"/jenkins/api/json",
	"/jenkins/credentials/store/system/domain/_/",
	"/jenkins/computer",
	"/jenkins/pluginManager",
	"/jenkins/configureSecurity",
	"/jenkins/userContent",

	// Admin & Management (25)
	"/admin",
	"/administrator",
	"/manager",
	"/management",
	"/manage",
	"/panel",
	"/controlpanel",
	"/cp",
	"/dashboard",
	"/console",
	"/web-console",
	"/jmx-console",
	"/phpmyadmin",
	"/adminer",
	"/adminer.php",
	"/webadmin",
	"/sysadmin",
	"/adminpanel",
	"/admin/login",
	"/admin/dashboard",
	"/manager/html",
	"/manager/status",
	"/host-manager/html",
	"/admin/config",
	"/admin/users",

	// Authentication (20)
	"/login",
	"/login.php",
	"/login.html",
	"/signin",
	"/sign-in",
	"/signup",
	"/register",
	"/auth",
	"/auth/login",
	"/oauth",
	"/oauth2",
	"/oauth/token",
	"/sso",
	"/saml",
	"/logout",
	"/forgot-password",
	"/reset-password",
	"/change-password",
	"/2fa",
	"/mfa",

	// API & Documentation (25)
	"/api",
	"/api/v1",
	"/api/v2",
	"/api/v3",
	"/api/docs",
	"/api/health",
	"/api/status",
	"/api/ping",
	"/api/admin",
	"/api/users",
	"/api/token",
	"/api/auth",
	"/swagger",
	"/swagger/index.html",
	"/swagger-ui",
	"/swagger-ui.html",
	"/swagger.json",
	"/openapi.json",
	"/graphql",
	"/graphiql",
	"/v1",
	"/v2",
	"/v3",
	"/wsdl",
	"/soap",

	// Config & Environment (20)
	"/.env",
	"/.env.local",
	"/.env.production",
	"/.env.development",
	"/.env.backup",
	"/config",
	"/config.php",
	"/config.yml",
	"/config.yaml",
	"/config.json",
	"/configuration",
	"/settings",
	"/settings.php",
	"/settings.py",
	"/web.config",
	"/appsettings.json",
	"/application.properties",
	"/application.yml",
	"/.htaccess",
	"/.htpasswd",

	// Version Control & Source (10)
	"/.git",
	"/.git/config",
	"/.git/HEAD",
	"/.svn",
	"/.svn/entries",
	"/.hg",
	"/.bzr",
	"/CVS/Root",
	"/.gitignore",
	"/.gitconfig",

	// Backup & Archives (15)
	"/backup",
	"/backups",
	"/backup.sql",
	"/database.sql",
	"/dump.sql",
	"/db.sql",
	"/backup.zip",
	"/backup.tar.gz",
	"/site.zip",
	"/www.zip",
	"/web.zip",
	"/data.tar.gz",
	"/archive",
	"/archives",
	"/old",

	// Health & Status (15)
	"/health",
	"/healthcheck",
	"/health/ready",
	"/health/live",
	"/ping",
	"/status",
	"/version",
	"/info",
	"/about",
	"/metrics",
	"/prometheus",
	"/actuator",
	"/actuator/health",
	"/actuator/env",
	"/actuator/beans",

	// Spring Actuator (12)
	"/actuator/mappings",
	"/actuator/info",
	"/actuator/loggers",
	"/actuator/heapdump",
	"/actuator/threaddump",
	"/actuator/shutdown",
	"/actuator/metrics",
	"/actuator/trace",
	"/actuator/configprops",
	"/actuator/conditions",
	"/actuator/httptrace",
	"/actuator/auditevents",

	// Java / JEE (8)
	"/WEB-INF/web.xml",
	"/invoker/EJBInvokerServlet",
	"/invoker/JMXInvokerServlet",
	"/struts/webconsole.html",
	"/axis2/axis2-web",
	"/jolokia",
	"/jolokia/list",
	"/hawtio",

	// Server Info & Debug (10)
	"/server-status",
	"/server-info",
	"/info.php",
	"/phpinfo.php",
	"/test.php",
	"/test.html",
	"/debug",
	"/trace",
	"/robots.txt",
	"/sitemap.xml",

	// WordPress (12)
	"/wp-admin",
	"/wp-login.php",
	"/wp-config.php",
	"/wp-content",
	"/wp-includes",
	"/xmlrpc.php",
	"/wp-json",
	"/wp-json/wp/v2/users",
	"/wordpress",
	"/wp-admin/admin-ajax.php",
	"/wp-cron.php",
	"/wp-register.php",

	// Other CMS (10)
	"/joomla",
	"/administrator/index.php",
	"/drupal",
	"/user/login",
	"/user/register",
	"/cms",
	"/blog",
	"/portal",
	"/intranet",
	"/extranet",

	// DevOps & Monitoring (15)
	"/grafana",
	"/kibana",
	"/elasticsearch",
	"/solr/admin",
	"/rabbitmq",
	"/gitlab",
	"/bitbucket",
	"/sonarqube",
	"/nexus",
	"/artifactory",
	"/harbor",
	"/registry",
	"/docker",
	"/kubernetes",
	"/zookeeper",

	// Sensitive Files (15)
	"/id_rsa",
	"/id_rsa.pub",
	"/server.key",
	"/server.crt",
	"/ca.crt",
	"/.ssh/id_rsa",
	"/.ssh/authorized_keys",
	"/certificate.pem",
	"/private.key",
	"/secrets",
	"/keys",
	"/certs",
	"/.DS_Store",
	"/crossdomain.xml",
	"/clientaccesspolicy.xml",

	// Logs & Temp (10)
	"/logs",
	"/log",
	"/error.log",
	"/access.log",
	"/debug.log",
	"/app.log",
	"/errors",
	"/tmp",
	"/temp",
	"/cache",

	// Common Web Files (15)
	"/index.php",
	"/index.html",
	"/index.asp",
	"/index.aspx",
	"/index.jsp",
	"/default.asp",
	"/default.aspx",
	"/default.php",
	"/home",
	"/main",
	"/welcome",
	"/start",
	"/new",
	"/demo",
	"/app",

	// Files & Uploads (10)
	"/files",
	"/uploads",
	"/upload",
	"/download",
	"/downloads",
	"/media",
	"/static",
	"/assets",
	"/public",
	"/private",

	// CGI & Services (8)
	"/cgi-bin",
	"/cgi-bin/test-cgi",
	"/cgi-bin/printenv",
	"/scripts",
	"/bin",
	"/servlet",
	"/services",
	"/examples",

	// Dev Environments (10)
	"/staging",
	"/stage",
	"/dev",
	"/development",
	"/test",
	"/qa",
	"/uat",
	"/local",
	"/prod",
	"/production",

	// Miscellaneous (25)
	"/install",
	"/setup",
	"/update",
	"/upgrade",
	"/security",
	"/secure",
	"/vpn",
	"/remote",
	"/owa",
	"/.well-known",
	"/.well-known/security.txt",
	"/sitemap.xml.gz",
	"/security.txt",
	"/data",
	"/export",
	"/import",
	"/reports",
	"/report",
	"/analytics",
	"/dashboard/login",
	"/session",
	"/token",
	"/tokens",
	"/source.zip",
	"/code.zip",
}

func detectTech(headers http.Header, body string) string {
	bodyLower := strings.ToLower(body)
	var found []string

	for _, sig := range techSignatures {
		matched := false
		for _, hSig := range sig.headers {
			parts := strings.SplitN(hSig, ":", 2)
			if len(parts) == 2 {
				val := strings.ToLower(headers.Get(parts[0]))
				if strings.Contains(val, parts[1]) {
					matched = true
					break
				}
			} else {
				if headers.Get(hSig) != "" {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, bSig := range sig.body {
				if strings.Contains(bodyLower, strings.ToLower(bSig)) {
					matched = true
					break
				}
			}
		}
		if matched {
			found = append(found, sig.name)
		}
	}
	if len(found) == 0 {
		return "unknown"
	}
	return strings.Join(found, "/")
}

func extractTitle(body string) string {
	m := titleRe.FindStringSubmatch(body)
	if m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func probeHost(ip, port string, timeout time.Duration) *Result {
	scheme := "http"
	if port == "443" || port == "8443" {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s:%s/", scheme, ip, port)

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WebScanner/1.0")

	resp, err := client.Do(req)
	if err != nil {
		if scheme == "http" {
			url = fmt.Sprintf("https://%s:%s/", ip, port)
		} else {
			url = fmt.Sprintf("http://%s:%s/", ip, port)
		}
		req, _ = http.NewRequest("GET", url, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WebScanner/1.0")
		resp, err = client.Do(req)
		if err != nil {
			return nil
		}
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	body := string(bodyBytes)

	title := extractTitle(body)
	tech := detectTech(resp.Header, body)
	server := resp.Header.Get("Server")
	if server == "" {
		server = resp.Header.Get("X-Powered-By")
	}

	return &Result{
		IP:         ip,
		Port:       port,
		Title:      title,
		Server:     server,
		Technology: tech,
		StatusCode: resp.StatusCode,
	}
}

func bruteForce(ip, port string, timeout time.Duration, paths []string, workers int) []BruteResult {
	scheme := "http"
	if port == "443" || port == "8443" {
		scheme = "https"
	}
	base := fmt.Sprintf("%s://%s:%s", scheme, ip, port)

	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	type bruteJob struct{ path string }
	jobs := make(chan bruteJob, workers*2)

	var mu sync.Mutex
	var found []BruteResult
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				url := base + j.path
				req, _ := http.NewRequest("GET", url, nil)
				req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WebScanner/1.0")
				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				resp.Body.Close()
				br := BruteResult{
					IP:         ip,
					Port:       port,
					Path:       j.path,
					StatusCode: resp.StatusCode,
					Size:       int64(len(bodyBytes)),
					Title:      extractTitle(string(bodyBytes)),
				}
				mu.Lock()
				found = append(found, br)
				mu.Unlock()
			}
		}()
	}

	for _, p := range paths {
		jobs <- bruteJob{p}
	}
	close(jobs)
	wg.Wait()
	return found
}

func expandTargets(target string) ([]string, error) {
	if !strings.Contains(target, "/") {
		return []string{target}, nil
	}
	_, ipnet, err := net.ParseCIDR(target)
	if err != nil {
		return nil, err
	}
	var ips []string
	for ip := ipnet.IP.Mask(ipnet.Mask); ipnet.Contains(ip); incrementIP(ip) {
		ips = append(ips, ip.String())
	}
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}
	return ips, nil
}

func incrementIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

func loadWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var paths []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "/") {
			line = "/" + line
		}
		paths = append(paths, line)
	}
	return paths, scanner.Err()
}

func loadHostsFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var hosts []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hosts = append(hosts, line)
	}
	return hosts, scanner.Err()
}

func bruteStatusLabel(code int) string {
	switch {
	case code == 200 || code == 204:
		return "[+]"
	case code == 301 || code == 302 || code == 307 || code == 308:
		return "[~]"
	case code == 401 || code == 403:
		return "[!]"
	default:
		return "[-]"
	}
}

func main() {
	target      := flag.String("t", "", "Target: single IP, hostname, or CIDR (e.g. 192.168.1.0/24)")
	hostFile    := flag.String("l", "", "Arquivo com lista de hosts/CIDRs (um por linha)")
	ports       := flag.String("p", "80,443,8080,8443,8000", "Ports to scan (comma-separated)")
	output      := flag.String("o", "webscan.csv", "Output CSV file")
	threads     := flag.Int("w", 50, "Worker threads")
	timeout     := flag.Int("timeout", 5, "HTTP timeout in seconds")
	brute        := flag.Bool("b", false, "Ativar brute force de arquivos/diretórios nos servidores web encontrados")
	bruteOutput  := flag.String("bo", "webscan_brute.csv", "Arquivo CSV de saída do brute force")
	bruteWorkers := flag.Int("bw", 10, "Threads por host no brute force")
	bruteWL      := flag.String("bwl", "", "Wordlist externa para brute force (uma entrada por linha; usa wordlist interna se omitido)")
	flag.Parse()

	if *target == "" && *hostFile == "" {
		fmt.Fprintln(os.Stderr, "Usage: webscan -t <target> | -l <hosts.txt> [-p ports] [-o output.csv] [-w workers] [-timeout seconds] [-b] [-bo brute.csv] [-bw 10]")
		fmt.Fprintln(os.Stderr, "Examples:")
		fmt.Fprintln(os.Stderr, "  webscan -t 192.168.1.0/24")
		fmt.Fprintln(os.Stderr, "  webscan -l hosts.txt -b")
		fmt.Fprintln(os.Stderr, "  webscan -l hosts.txt -p 80,443,8080 -o results.csv -b -bo brute.csv")
		fmt.Fprintln(os.Stderr, "  webscan -t 192.168.0.0/16 -w 100 -o results.csv -b -bw 20")
		os.Exit(1)
	}

	portList := strings.Split(*ports, ",")
	to := time.Duration(*timeout) * time.Second

	var rawTargets []string
	if *hostFile != "" {
		lines, err := loadHostsFile(*hostFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Erro ao ler arquivo de hosts: %v\n", err)
			os.Exit(1)
		}
		rawTargets = append(rawTargets, lines...)
	}
	if *target != "" {
		rawTargets = append(rawTargets, *target)
	}

	var ips []string
	for _, raw := range rawTargets {
		expanded, err := expandTargets(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Alvo inválido ignorado %q: %v\n", raw, err)
			continue
		}
		ips = append(ips, expanded...)
	}

	if len(ips) == 0 {
		fmt.Fprintln(os.Stderr, "Nenhum alvo válido encontrado.")
		os.Exit(1)
	}

	fmt.Printf("[*] %d host(s) × %d porta(s) = %d alvos\n", len(ips), len(portList), len(ips)*len(portList))
	if *brute {
		fmt.Printf("[*] Brute force ativado: %d paths por host → %s\n", len(wordlist), *bruteOutput)
	}

	type job struct {
		ip   string
		port string
	}

	jobs := make(chan job, *threads*2)
	results := make(chan *Result, *threads*2)

	var wg sync.WaitGroup
	for i := 0; i < *threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				r := probeHost(j.ip, j.port, to)
				if r != nil {
					results <- r
				}
			}
		}()
	}

	go func() {
		for _, ip := range ips {
			for _, port := range portList {
				jobs <- job{ip, strings.TrimSpace(port)}
			}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	// Main scan output
	f, err := os.Create(*output)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot create output file: %v\n", err)
		os.Exit(1)
	}
	defer f.Close()
	f.WriteString("\xEF\xBB\xBF")
	w := csv.NewWriter(f)
	w.Write([]string{"ip", "porta", "status", "titulo", "server", "tecnologia"})

	// Brute force output (opened only if -b is set)
	var bw *csv.Writer
	var bruteWg sync.WaitGroup
	var brResults chan BruteResult

	if *brute {
		bf, err := os.Create(*bruteOutput)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Cannot create brute output file: %v\n", err)
			os.Exit(1)
		}
		defer bf.Close()
		bf.WriteString("\xEF\xBB\xBF")
		bw = csv.NewWriter(bf)
		bw.Write([]string{"ip", "porta", "path", "status", "size", "titulo"})
		brResults = make(chan BruteResult, 500)
	}

	count := 0
	for r := range results {
		w.Write([]string{
			r.IP,
			r.Port,
			fmt.Sprintf("%d", r.StatusCode),
			r.Title,
			r.Server,
			r.Technology,
		})
		w.Flush()
		count++
		fmt.Printf("[+] %s:%s  [%d]  %s  |  %s\n", r.IP, r.Port, r.StatusCode, r.Technology, r.Title)

		if *brute {
			bruteWg.Add(1)
			go func(ip, port string) {
				defer bruteWg.Done()
				fmt.Printf("[*] Iniciando brute force em %s:%s...\n", ip, port)
				brs := bruteForce(ip, port, to, wordlist, *bruteWorkers)
				for _, br := range brs {
					brResults <- br
				}
			}(r.IP, r.Port)
		}
	}

	if *brute {
		go func() {
			bruteWg.Wait()
			close(brResults)
		}()

		bruteCount := 0
		fmt.Println()
		for br := range brResults {
			bw.Write([]string{
				br.IP,
				br.Port,
				br.Path,
				fmt.Sprintf("%d", br.StatusCode),
				fmt.Sprintf("%d", br.Size),
				br.Title,
			})
			bw.Flush()
			bruteCount++
			label := bruteStatusLabel(br.StatusCode)
			fmt.Printf("  %s %s:%s%-50s [%d] %d bytes", label, br.IP, br.Port, br.Path, br.StatusCode, br.Size)
			if br.Title != "" {
				fmt.Printf("  | %s", br.Title)
			}
			fmt.Println()
		}
		fmt.Printf("\n[*] Brute force concluído. %d paths encontrados → %s\n", bruteCount, *bruteOutput)
	}

	fmt.Printf("[*] Scan concluído. %d hosts encontrados → %s\n", count, *output)
}
     
