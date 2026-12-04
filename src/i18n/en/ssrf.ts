import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-ssrf-webhook-01': {
    title: 'Checking webhook URL Reachability in Go',
    hints: [
      'Look at how the IP address is checked and what happens later during the actual HTTP request.',
      'Two classic SSRF protection bypasses are at play here: TOCTOU (DNS rebinding) and HTTP redirects.',
      'net.LookupIP checks only the first IP (ips[0]) before the request, while http.Client by default follows redirects and performs a second DNS resolution.',
    ],
    explanation: {
      rootCause:
        'The IP check is performed via net.LookupIP in advance (before connecting); only ips[0] is checked (without LinkLocalUnicast like 169.254.169.254), and http.Client by default allows up to 10 redirects without re-checking the target host.',
      exploitation:
        '1) Redirect: the attacker supplies an external URL that responds 302 Location: http://169.254.169.254/latest/meta-data/. 2) DNS rebinding: the first LookupIP returns a public IP, the second (inside client.Get) \u2014 127.0.0.1. 3) Multi-record DNS (A/AAAA) where ips[0] is public and ips[1] is private.',
      fixNotes:
        'Check the IP directly in net.Dialer.Control (already after resolution, right before the TCP connect) and disable/validate redirects in CheckRedirect. Check IsLoopback, IsPrivate, IsLinkLocalUnicast, IsMulticast, IsUnspecified.',
      interviewChecklist: [
        'Point out the bypass via an HTTP 301/302 redirect to 127.0.0.1 or 169.254.169.254',
        'Point out DNS rebinding (TOCTOU between net.LookupIP and client.Get)',
        'Note the check of only ips[0] and the absence of an IsLinkLocalUnicast check',
        'Propose net.Dialer.Control + CheckRedirect',
      ],
    },
  },
  'go-ssrf-direct-preview-01': {
    title: 'Go (net/http): Direct request to a user-supplied URL when loading a preview',
    hints: [
      'Is anything checked in the url parameter here, other than an empty string?',
      'The standard http.Client without a custom DialContext and CheckRedirect allows requests to any addresses.',
      's.client.Get(imageURL) accepts an unvalidated URL and can reach 127.0.0.1, private networks and 169.254.169.254.',
    ],
    explanation: {
      rootCause:
        'An unvalidated user-supplied URL is passed directly to http.Client.Get without restricting schemes, disabling redirects, or filtering private/reserved IP addresses.',
      exploitation:
        'The attacker supplies ?url=http://169.254.169.254/latest/meta-data/ or an internal service address in the cluster and reads the response (or scans ports of the internal network).',
      fixNotes:
        'Restrict schemes (http/https), forbid redirects via CheckRedirect and check the target IP in net.Dialer.Control before the TCP connection.',
      interviewChecklist: [
        'Note the absence of URL and scheme validation',
        'Point out access to loopback, private networks and cloud metadata (169.254.169.254)',
        'Propose an IP check in Dialer.Control + disabling CheckRedirect',
      ],
    },
  },
  'go-ssrf-toctou-dns-02': {
    title: 'Go (net/http + net.LookupIP): TOCTOU and DNS Rebinding with a preliminary check',
    hints: [
      'isBlockedIP checks all IP addresses from net.LookupIP. So what\u2019s the problem?',
      'Pay attention to the time gap between net.LookupIP and client.Get(rawURL).',
      'This is a classic TOCTOU (DNS Rebinding) + the standard http.Client without CheckRedirect.',
    ],
    explanation: {
      rootCause:
        'Between the check via net.LookupIP and the actual TCP connection inside client.Get there is a race (TOCTOU): the client performs a second DNS resolution. Also, http.Client follows redirects without re-checking.',
      exploitation:
        'A controlled domain with TTL=0 returns a public IP on the first request (LookupIP) and 127.0.0.1 or 169.254.169.254 on the second (inside client.Get). Or an external server responds 302 to an internal IP.',
      fixNotes:
        'IP validation must be performed directly inside a custom net.Dialer.Control (or DialContext) already after resolution before opening the TCP socket, and auto-redirects must be disabled.',
      interviewChecklist: [
        'Explain TOCTOU / DNS Rebinding between net.LookupIP and client.Get',
        'Point out the bypass via an HTTP redirect (CheckRedirect by default)',
        'Move the check into net.Dialer.Control / DialContext',
      ],
    },
  },
  'go-ssrf-dialcontext-redirect-03': {
    title: 'Go (net/http): Bypassing the IP check in DialContext due to a domain name and redirects',
    hints: [
      'What exactly does http.Transport pass in the addr argument of the DialContext function?',
      'addr is passed as "host:port", where host is a domain name (if the URL does not contain a raw IP).',
      'net.ParseIP("internal.service") returns nil, so the condition ip != nil is not triggered, and http.Client also follows redirects.',
    ],
    explanation: {
      rootCause:
        'In http.Transport.DialContext the addr argument contains a domain name ("example.com:80"), not a resolved IP. Therefore net.ParseIP(host) returns nil and lets the connection through without a check. Additionally, HTTP redirects are not disabled.',
      exploitation:
        'The attacker supplies a domain name that resolves to 127.0.0.1 (for example, localtest.me or internal DNS), and DialContext lets the connection through without blocking.',
      fixNotes:
        'In DialContext you need to resolve the host yourself via net.Resolver, check all IPs and connect to the checked IP, or use net.Dialer.Control (to which Go always passes an already resolved IP). Also disable redirects via CheckRedirect.',
      interviewChecklist: [
        'Understand that DialContext receives a hostname, not an IP, so net.ParseIP yields nil',
        'Propose net.Dialer.Control or an explicit LookupIPAddr + DialContext to the checked IP',
        'Point out the need to disable auto-redirects via CheckRedirect',
      ],
    },
  },
  'go-ssrf-partial-shard-04': {
    title: 'Go (net/http): Partial SSRF via substituting a segment into an internal URL',
    hints: [
      'Although the domain and port are hardcoded, where exactly is the shard parameter substituted?',
      'The shard parameter goes into the authority part of the URL (between http:// and .internal...).',
      'Through the characters @, #, ? or / the target host, port or path inside the cluster can be substituted.',
    ],
    explanation: {
      rootCause:
        'Direct interpolation of the user-supplied shard parameter into the authority part of an internal URL allows changing the URL structure with special characters (@, #, ?, /).',
      exploitation:
        'Passing shard = "evil.internal:9000/admin#" turns the URL into http://catalog-evil.internal:9000/admin#.internal.svc.cluster.local:8080/metrics (or via @ it substitutes the userinfo and directs the request to another host).',
      fixNotes:
        'Strictly validate the parameter against a whitelist (a map of allowed shards) or a regex ^[a-z0-9-]+$ without URL special characters.',
      interviewChecklist: [
        'Recognize Partial SSRF via substitution into the authority part of the URL',
        'Show exploitation via @ / # / ?',
        'Propose a shard whitelist or a strict regex ^[a-z0-9-]+$',
      ],
    },
  },
  'php-ssrf-curl-blacklist-05': {
    title: 'PHP (cURL): Checking only the host string with CURLOPT_FOLLOWLOCATION enabled',
    hints: [
      'Is comparing $parts["host"] against the list ["localhost", "127.0.0.1", "0.0.0.0"] enough?',
      'Think about alternative IP forms (127.1, 0x7f000001, [::1]), 169.254.169.254 and 10.0.0.0/8.',
      'In addition, the option CURLOPT_FOLLOWLOCATION => true is enabled.',
    ],
    explanation: {
      rootCause:
        'A blacklist of string host names does not protect against alternative IP forms (127.0.0.2, [::1], 2130706433), private networks, DNS records pointing to an internal IP, and redirects with CURLOPT_FOLLOWLOCATION enabled.',
      exploitation:
        'The attacker passes http://[::1]/, http://169.254.169.254/ or an external URL returning 302 Location: http://127.0.0.1:8080/.',
      fixNotes:
        'Disable redirects (CURLOPT_FOLLOWLOCATION => false), restrict protocols to CURLPROTO_HTTP | CURLPROTO_HTTPS, check the IP via FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE and pin it via CURLOPT_RESOLVE.',
      interviewChecklist: [
        'Show string-blacklist bypasses (IPv6, 127.0.0.2, 169.254.169.254, DNS)',
        'Point out the danger of CURLOPT_FOLLOWLOCATION => true',
        'Propose CURLOPT_RESOLVE + disabling redirects + CURLPROTO_HTTP/HTTPS',
      ],
    },
  },
  'php-ssrf-file-get-contents-06': {
    title: 'PHP (file_get_contents): Fetching a remote document without stream filtering',
    hints: [
      'Which schemes does filter_var($url, FILTER_VALIDATE_URL) allow?',
      'file_get_contents supports PHP stream wrappers (file://, php://filter, ftp://) and follows redirects.',
      'Besides local files, there is no filtering of internal IPs here.',
    ],
    explanation: {
      rootCause:
        'filter_var with FILTER_VALIDATE_URL allows any syntactically valid schemes (including file://, php://filter, gopher://) and internal addresses, and file_get_contents follows HTTP redirects.',
      exploitation:
        'Passing file:///etc/passwd or http://169.254.169.254/ allows checking availability and size (or reading internal resources via other wrappers).',
      fixNotes:
        'Replace file_get_contents with a configured cURL client with a scheme whitelist (http/https), disabled redirects and a public-IP check.',
      interviewChecklist: [
        'Point out that FILTER_VALIDATE_URL does not restrict the scheme to http/https',
        'Note the risks of PHP stream wrappers in file_get_contents',
        'Replace it with cURL with an IP check and redirect disabling',
      ],
    },
  },
  'php-ssrf-laravel-gethostbyname-07': {
    title: 'PHP (Laravel Http / Guzzle): Validating the resolved IP before calling the HTTP client',
    hints: [
      'Which DNS records does gethostbyname() check?',
      'gethostbyname() returns only one IPv4, ignoring IPv6 (AAAA), while Http::get performs an independent resolution and follows redirects.',
      'Bypasses are possible via IPv6, DNS rebinding and an HTTP 302 redirect.',
    ],
    explanation: {
      rootCause:
        'gethostbyname checks only the IPv4 record (ignoring IPv6/AAAA), while Laravel Http::get (Guzzle) performs a second DNS resolution (DNS rebinding) and automatically follows redirects.',
      exploitation:
        'A domain with an AAAA record ::1 (or without an A record but with AAAA), or a domain with TTL=0, or a 302 redirect to 127.0.0.1 bypasses the check.',
      fixNotes:
        'Resolve all A/AAAA records (dns_get_record), check each one, set allow_redirects => false in Guzzle and pin the checked IP via CURLOPT_RESOLVE.',
      interviewChecklist: [
        'Note the limitation of gethostbyname (IPv4 only)',
        'Point out DNS rebinding and allow_redirects by default in Guzzle',
        'Pin the checked IP via CURLOPT_RESOLVE and disable redirects',
      ],
    },
  },
  'ts-ssrf-axios-redirect-08': {
    title: 'TypeScript (Node.js + axios): Testing a webhook with default client settings',
    hints: [
      'Does the callbackUrl.startsWith("https://") check protect against SSRF?',
      'First, an external HTTPS domain can resolve to 127.0.0.1; second, look at axios\u2019s redirect behavior.',
      'axios by default follows redirects (including from HTTPS to internal HTTP) and does not check the IP.',
    ],
    explanation: {
      rootCause:
        'The https:// prefix check does not prevent a domain from resolving to an internal IP, and axios by default follows redirects (maxRedirects > 0), including a downgrade from HTTPS to internal HTTP.',
      exploitation:
        'The attacker specifies https://evil.example/hook, which responds 302 Location: http://169.254.169.254/latest/meta-data/ or resolves to 127.0.0.1.',
      fixNotes:
        'Set maxRedirects: 0 and use a custom httpAgent / httpsAgent with an IP check in the lookup function.',
      interviewChecklist: [
        'Show that startsWith("https://") protects neither against DNS to an internal IP nor against redirects',
        'Disable redirects (maxRedirects: 0)',
        'Add an IP check in a custom Agent lookup',
      ],
    },
  },
  'ts-ssrf-fetch-ipv6-09': {
    title: 'TypeScript (Node.js + native fetch): Independent DNS resolution and redirects',
    hints: [
      'What happens if dns.lookup returns an IPv6 address (for example, ::1 or ::ffff:127.0.0.1)?',
      'Also look at the fetch(rawUrl, ...) call itself: it does not use the result of dns.lookup and follows redirects.',
      'Three problems: IPv6 bypass, TOCTOU (DNS rebinding) on the second resolution in fetch, and redirect: "follow" by default.',
    ],
    explanation: {
      rootCause:
        '1) The net.isIPv4(address) check lets any IPv6 addresses through (::1, fc00::/7, ::ffff:127.0.0.1). 2) fetch performs its own DNS request (DNS rebinding). 3) fetch has redirect: "follow" by default.',
      exploitation:
        'The attacker uses a domain with an AAAA record ::1, or a domain with TTL=0 for DNS rebinding, or a 302 redirect to an internal service.',
      fixNotes:
        'In Node.js native fetch use undici.Agent with a custom connect.lookup to check IPv4/IPv6 directly on connect, and set redirect: "error".',
      interviewChecklist: [
        'Notice the bypass via IPv6 (::1, IPv4-mapped ::ffff:127.0.0.1)',
        'Point out the TOCTOU between dns.lookup and fetch',
        'Point out redirect: "follow" by default and propose redirect: "error" + undici.Agent',
      ],
    },
  },
  'ts-ssrf-puppeteer-pdf-10': {
    title: 'TypeScript (Node.js + Puppeteer): SSRF when rendering HTML to PDF server-side',
    hints: [
      'What does the headless browser do when htmlTemplate contains external resources?',
      'The tags <iframe>, <img>, <link>, <script> and CSS url() initiate HTTP requests on behalf of the server.',
      'Without page.setRequestInterception(true) the attacker can embed the response of internal services or cloud metadata into the PDF.',
    ],
    explanation: {
      rootCause:
        'Rendering untrusted HTML in a headless browser without intercepting and filtering network requests allows embedding <iframe>, <img>, <script> with links to internal addresses.',
      exploitation:
        'The attacker passes <iframe src="http://169.254.169.254/latest/meta-data/"></iframe> in htmlTemplate and obtains the response content directly on the generated PDF page.',
      fixNotes:
        'Enable page.setRequestInterception(true) and block all outgoing requests except local data URIs or strictly allowed domains/IPs.',
      interviewChecklist: [
        'Recognize SSRF via HTML-to-PDF / headless browser',
        'Give an example with <iframe> / <img src="http://169.254.169.254/...">',
        'Propose page.setRequestInterception(true) with a whitelist',
      ],
    },
  },
  'java-ssrf-resttemplate-contains-11': {
    title: 'Java (Spring Boot + RestTemplate): Naive domain check via contains and auto-redirects',
    hints: [
      'Check whether sourceUrl.contains("cdn.partner-media.example") guarantees that the request goes to that domain.',
      'The string "cdn.partner-media.example" can be in the path, a query parameter or userinfo.',
      'In addition, the standard RestTemplate follows HTTP redirects.',
    ],
    explanation: {
      rootCause:
        'A naive substring check via String.contains is easily bypassed by placing the trusted domain in the path, query parameters or userinfo (https://cdn.pa...mple@127.0.0.1/). The standard RestTemplate also follows redirects.',
      exploitation:
        'The attacker passes http://169.254.169.254/latest/meta-data/?cdn.partner-media.example and downloads the cloud metadata.',
      fixNotes:
        'Parse the URI, strictly check the scheme and uri.getHost() for exact match (equalsIgnoreCase) against a whitelist and disable automatic redirects in the HTTP client.',
      interviewChecklist: [
        'Show the bypass of sourceUrl.contains(...) via query/path/userinfo',
        'Point out auto-redirects in RestTemplate by default',
        'Check scheme and uri.getHost() strictly after parsing the URI',
      ],
    },
  },
  'java-ssrf-httpclient-redirect-12': {
    title: 'Java (java.net.http.HttpClient): Allowed redirects when only the original host is checked',
    hints: [
      'Look at the httpClient configuration and the moment of the InetAddress check.',
      'HttpClient.Redirect.NORMAL is enabled \u2014 is the IP checked after a 302 redirect?',
      'Also the gap between InetAddress.getByName and httpClient.send opens a window for DNS rebinding.',
    ],
    explanation: {
      rootCause:
        'HttpClient.Redirect.NORMAL allows automatic redirects without re-checking the target address, and the InetAddress.getByName call before httpClient.send leaves a TOCTOU window for DNS rebinding.',
      exploitation:
        'An external server passes the initial InetAddress check and then responds 302 Location: http://127.0.0.1:8080/internal, to which HttpClient automatically follows.',
      fixNotes:
        'Set HttpClient.Redirect.NEVER and perform the IP check directly at the socket level (a custom SocketFactory) or ProxySelector.',
      interviewChecklist: [
        'Point out the bypass via HttpClient.Redirect.NORMAL',
        'Point out DNS rebinding between getByName and httpClient.send',
        'Set Redirect.NEVER and check the IP at the socket level',
      ],
    },
  },
  'python-ssrf-httpx-webhook-03': {
    title: 'Python (FastAPI / httpx): Checking a webhook URL without filtering private IPs and redirects',
    hints: [
      'Only the http/https scheme is checked, but is it checked where the hostname resolves to?',
      'Also pay attention to follow_redirects=True and returning resp.text[:500] to the client.',
      'The attacker can pass http://169.254.169.254/latest/meta-data/ or an external URL that redirects to 127.0.0.1.',
    ],
    explanation: {
      rootCause:
        'Only the URL scheme is validated, but the destination IP after DNS resolution is not checked, and follow_redirects=True allows bypassing even the initial check via an HTTP 302 redirect.',
      exploitation:
        'Passing http://169.254.169.254/... or a domain with 302 Location: http://127.0.0.1:8080/admin allows reading internal services and cloud metadata (Full Read SSRF).',
      fixNotes:
        'In Python, SSRF protection must include forbidding non-public IPs after resolution (is_global), IP pinning (or a DNS hook) and disabling automatic redirects.',
      interviewChecklist: [
        'Find SSRF with response reading (resp.text[:500])',
        'Note the danger of follow_redirects=True and the absence of an IP/DNS rebinding check',
      ],
    },
  },
  'python-ssrf-requests-blacklist-04': {
    title: 'Python (requests): Bypassing a localhost string blacklist via alternative IPs',
    hints: [
      'Is comparing the hostname string against three addresses {"localhost", "127.0.0.1", "169.254.169.254"} enough?',
      'How can 127.0.0.1 be written differently or bypassed without a direct host name match?',
      'Will work: 127.0.0.2, [::1], [::ffff:127.0.0.1], 0.0.0.0, 2130706433, a domain with an A record of 127.0.0.1 (xip/nip.io) and an HTTP redirect!',
    ],
    explanation: {
      rootCause:
        'A naive string blacklist does not account for alternative IP representations (IPv6 ::1, ::ffff:127.0.0.1, 127.0.0.2, 0.0.0.0, decimal notation), custom domains resolving to internal IPs, and redirects in requests.get().',
      exploitation:
        'A request to http://[::ffff:169.254.169.254]/ or to http://evil.example/ with a 302 redirect to http://127.0.0.1:6379 bypasses the check and reads an internal service.',
      fixNotes:
        'A host name blacklist in SSRF is almost always bypassed. Check only the resolved IP (is_global) + forbid redirects.',
      interviewChecklist: [
        'Give at least 3 string-blacklist bypasses (::1, ::ffff:127.0.0.1, DNS to 127.0.0.1, 302 redirect)',
        'Point out the need for DNS resolution + ipaddress.is_global + allow_redirects=False',
      ],
    },
  },
  'go-safe-ssrf-dialer-08': {
    title: 'Go (net/http): Delivering an outgoing webhook notification',
    hints: [
      'When is the callback Control in net.Dialer called?',
      'Control is called right before connect(2) with an already resolved IP address, which rules out TOCTOU / DNS rebinding!',
      'In addition, addr.Unmap() correctly handles IPv4-mapped IPv6 addresses (::ffff:127.0.0.1), and CheckRedirect disables redirects.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE from SSRF, DNS Rebinding, IPv4-mapped IPv6 bypasses and open redirects.',
      exploitation:
        'An attack via DNS rebinding will not work, because the IP check is performed inside net.Dialer.Control on the actually connected socket; ::ffff:169.254.169.254 is normalized via addr.Unmap(), and redirects are forbidden.',
      fixNotes:
        'net.Dialer.Control + netip.Addr.Unmap() + CheckRedirect = the gold-standard SSRF protection in Go.',
      interviewChecklist: [
        'Explain why Control protects against DNS Rebinding (no TOCTOU)',
        'Note the importance of addr.Unmap() against ::ffff:127.0.0.1',
        'Mention forbidding redirects and checking the URL scheme before the request',
      ],
    },
  },
  'python-safe-ssrf-httpx-22': {
    title: 'Python (httpx): Previewing metadata of an external link',
    hints: [
      'Check whether DNS Rebinding (TOCTOU) or an open redirect can work here.',
      'After getaddrinfo the request is sent directly to the checked resolved_ip (target with ip_literal) with a Host header.',
      'is_global blocks loopback, private, link-local (169.254.169.254) and multicast, and follow_redirects=False disables redirects.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE from SSRF, DNS Rebinding and SSRF via HTTP redirects.',
      exploitation:
        'Since the client connects directly to the already checked ip_literal (and does not re-resolve the domain inside httpx), changing the DNS record between the check and the request is impossible (in production for HTTPS they also account for SNI via transport/sni_hostname).',
      fixNotes:
        'Pinning the connection to the resolved IP + is_global + follow_redirects=False close the classic SSRF bypasses.',
      interviewChecklist: [
        'Confirm the https scheme check and the prohibition of userinfo',
        'Note resolved_ip.is_global and connecting by IP against DNS Rebinding',
        'Check follow_redirects=False',
      ],
    },
  },
}
export default map