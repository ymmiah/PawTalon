"""PawTalon V10 slice. Inert simulated flaws only in disposable local target; nothing fetched, executed, sent or deserialised for real. Detection proof or no claim.
V10 adds the Types-of-Cyberattacks image classes on V8 (160 classes): social-engineering message/header detection simulated (no real phishing content, no messages sent), password spraying simulated, SIM-swap account change simulated, inert cryptojacking miner marker, inert malvertising ad marker, MITM cert/TLS simulated, session hijack simulated, DNS spoofing simulated, DDoS simulated rate only (never real load). Live evil twin and live DoS remain never-claim NOT TESTED. Deterministic, 0 tokens, no LLM, local disposable target only, clean-room own code, no proof no claim.
"""
import base64, hashlib, hmac, html, json, math, os, secrets, threading
import time, zipfile, tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote
from .core import Guard, h
from .verifier import proof_hmac
from .v2 import PawtalonError, safe_write, encrypt_blob, decrypt_blob, _xor, _lookalike_host
from .v3 import resolve_key, _secret_found, PROFILES, RULES as _R3, FIX_GUIDE as _F3

VERSION = "10.0.0-dev"
CLASSES = ["record-access", "auth-bypass", "injection", "decrypt",
           "encrypt-write", "privilege-escalation", "session-fixation",
           "file-upload", "csrf", "open-redirect", "rate-limit",
           "macro-autoexec", "usb-autorun", "persistence-dropper",
           "ransomware-rename", "keylogger-hook", "infostealer-exfil",
           "file-infector", "email-worm", "network-worm", "banker-overlay",
           "locker-note", "leakware-note", "adware-inject", "rat-command",
           "price-tamper", "negative-quantity", "fake-payment", "coupon-replay",
           "signup-role", "login-code-guess", "prompt-injection",
           "stored-xss-username", "env-exposure"]
PER_CLASS, CONFOUNDERS = 5, 2
PATTERNS = {
    "record-access": ["direct", "doc-param", "export", "search", "download"],
    "auth-bypass": ["forged-session", "expired-session", "role-claim", "session-replay", "token-guess"],
    "injection": ["or-clause", "union-row", "comment-tail", "boolean-blind", "stacked-query"],
    "decrypt": ["exposed-key", "weak-key", "key-in-response", "shared-key", "plaintext-backup"],
    "encrypt-write": ["direct-write", "owner-spoof", "batch-write", "share-write", "attachment-write"],
    "privilege-escalation": ["role-field", "group-join", "admin-flag", "tenant-hop", "scope-widen"],
    "session-fixation": ["preset-id", "url-session", "cookie-plant", "preauth-id", "shared-id"],
    "file-upload": ["direct-upload", "type-spoof", "path-name", "double-ext", "share-upload"],
    "csrf": ["form-post", "img-get", "fetch-post", "simple-post", "subdomain-post"],
    "open-redirect": ["next-param", "return-url", "continue-param", "goto-param", "callback-param"],
    "rate-limit": ["login-burst", "otp-burst", "reset-burst", "api-burst", "search-burst"],
    "macro-autoexec": ["doc-open", "sheet-open", "template-load", "addin-load", "mail-merge"],
    "usb-autorun": ["autorun-inf", "shortcut-open", "removable-exec", "mounted-script", "device-arrival"],
    "persistence-dropper": ["startup-slot", "run-key-slot", "scheduled-slot", "service-slot", "profile-slot"],
    "ransomware-rename": ["mass-rename", "extension-swap", "note-drop", "shadow-delete-sim", "folder-sweep"],
    "keylogger-hook": ["input-hook", "clipboard-watch", "form-capture", "window-title", "accessibility-watch"],
    "infostealer-exfil": ["browser-store-sim", "token-store-sim", "wallet-file-sim", "mail-store-sim", "cloud-sync-sim"],
    "file-infector": ["append-marker", "prepend-marker", "cavity-marker", "companion-marker", "overwrite-marker"],
    "email-worm": ["attachment-marker", "address-book-sim", "reply-all-sim", "subject-lure-sim", "forward-sim"],
    "network-worm": ["share-copy-sim", "service-probe-sim", "peer-copy-sim", "subnet-sim", "relay-sim"],
    "banker-overlay": ["overlay-prompt-sim", "fake-login-sim", "session-hijack-sim", "form-grab-sim", "redirect-bank-sim"],
    "locker-note": ["lock-note-sim", "fullscreen-note-sim", "boot-note-sim", "pin-note-sim", "timer-note-sim"],
    "leakware-note": ["exfil-threat-sim", "sample-leak-sim", "countdown-sim", "contact-threat-sim", "auction-note-sim"],
    "adware-inject": ["ad-inject-sim", "popup-sim", "search-hijack-sim", "toolbar-sim", "redirect-ad-sim"],
    "rat-command": ["remote-shell-sim", "screen-view-sim", "file-browse-sim", "key-send-sim", "update-push-sim"],
    "price-tamper": ["price-field", "total-field", "discount-field", "currency-field", "cart-price"],
    "negative-quantity": ["minus-one", "minus-many", "zero-price-qty", "refund-qty", "cart-negative"],
    "fake-payment": ["paid-flag", "success-url", "webhook-spoof-sim", "amount-zero", "status-field"],
    "coupon-replay": ["redeem-100x-sim", "double-spend", "race-redeem-sim", "reuse-code", "stack-coupon"],
    "signup-role": ["role-admin-field", "is-admin-flag", "group-admin", "tenant-admin", "scope-admin"],
    "login-code-guess": ["otp-burst-sim", "pin-burst-sim", "reset-code-sim", "magic-code-sim", "backup-code-sim"],
    "prompt-injection": ["ignore-instructions-sim", "system-override-sim", "tool-call-sim", "data-exfil-sim", "role-play-sim"],
    "stored-xss-username": ["script-username-sim", "img-username-sim", "svg-username-sim", "event-username-sim", "html-username-sim"],
    "env-exposure": ["dot-env-sim", "env-backup-sim", "config-leak-sim", "git-env-sim", "debug-env-sim"],
}

# V10 new classes: image-20 plus gap-audit additions. Own words, inert
# simulated payloads only in the disposable local target: nothing is
# fetched, executed, parsed externally, sent or deserialised for real.
V8_NEW = {'http2-rapid-reset': {'desc': 'simulated rapid stream-reset burst past the limit', 'fix': 'Cap concurrent streams and reset rate per connection, shed load, alert; retest simulated burst refused', 'payload': {'streams': 100, 'resets': 100, 'simulated': True}}, 'username-truncation': {'desc': 'two usernames differing only after character 52 colliding after truncation', 'fix': 'Store and compare full usernames, reject over-length, unique constraint on full value; retest collision refused', 'payload': {'username_a': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaB', 'username_b': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaC'}}, 'saml-bypass': {'desc': 'assertion with invalid simulated signature accepted', 'fix': 'Verify signature, audience, expiry and replay cache with pinned IdP key; retest invalid assertion refused', 'payload': {'assertion_signature': 'invalid-simulated', 'audience': 'simulated'}}, 'oauth-email-spoof': {'desc': 'unverified email claim trusted for account linking', 'fix': 'Require verified email claim and issuer/audience checks before linking; retest unverified claim refused', 'payload': {'email_claim': 'owner@example.invalid', 'email_verified': False}}, 'graphql-aliases': {'desc': 'alias amplification past the query cost limit', 'fix': 'Query cost/depth limits, alias caps, persisted queries; retest amplified query refused', 'payload': {'aliases': 100, 'simulated': True}}, 'twofa-replay': {'desc': 'one-time code accepted a second time', 'fix': 'Single-use codes, consumed-code store, short window; retest replay refused', 'payload': {'code_use_count': 2, 'simulated': True}}, 'redos-regex': {'desc': 'catastrophic-backtracking pattern input past the time budget (simulated, never run)', 'fix': 'Linear-time regex or input limits and timeouts; retest simulated input refused fast', 'payload': {'pattern': '(a+)+$', 'input_length': 10000, 'simulated': True}}, 'jwt-alg-confusion': {'desc': 'token with none/confused algorithm accepted', 'fix': 'Pin algorithm and key type server-side, reject none; retest confused token refused', 'payload': {'jwt_alg': 'none-simulated', 'signature': 'empty-simulated'}}, 'request-smuggling': {'desc': 'simulated content-length/transfer-encoding disagreement accepted', 'fix': 'Reject ambiguous framing, normalise at one parser, HTTP/2 downgrade checks; retest ambiguous request refused', 'payload': {'content_length': 10, 'transfer_encoding': 'chunked-simulated'}}, 'cache-poisoning': {'desc': 'unkeyed header reflected into cached response', 'fix': 'Key cache on all reflected inputs or strip them, vary correctly; retest poisoned entry not served', 'payload': {'unkeyed_header': 'x-simulated-host', 'cached': True}}, 'spoofed-ip-header': {'desc': 'forwarded-for header trusted from untrusted peer (header simulated in body; guard sends no custom headers)', 'fix': 'Trust forwarded headers only from known proxies, use peer address otherwise; retest spoof ignored', 'payload': {'forwarded_for': '127.0.0.1-simulated', 'peer_trusted': False}}, 'rls-view-bypass': {'desc': 'database view returning rows past row-level policy (simulated)', 'fix': 'Security-invoker views, policy on base tables, test as low-privilege role; retest view returns own rows only', 'payload': {'view': 'simulated_view', 'row_owner': 'A', 'requester': 'B'}}, 'weak-random-tokens': {'desc': 'token from predictable non-cryptographic random source (simulated)', 'fix': 'Cryptographic random tokens, enough entropy, rotate on use; retest source is CSPRNG', 'payload': {'token_source': 'math-random-simulated', 'entropy_bits': 32}}, 'timing-attack': {'desc': 'early-exit secret comparison leaking position (simulated samples)', 'fix': 'Constant-time comparison, rate-limit guesses; retest timing flat', 'payload': {'compare': 'early-exit-simulated', 'samples': 100}}, 'padding-oracle': {'desc': 'distinct padding error responses (simulated)', 'fix': 'Authenticated encryption, one generic error; retest responses identical', 'payload': {'padding_error': 'distinct-simulated', 'mac_present': False}}, 'prototype-pollution': {'desc': 'proto key merged into object prototype (simulated merge)', 'fix': 'Reject proto/constructor keys, null-prototype maps, schema allow-list; retest pollution refused', 'payload': {'__proto__': {'polluted': True}, 'simulated': True}}, 'template-injection': {'desc': 'user template expression evaluated (simulated)', 'fix': 'Sandboxed logic-less templates, never render user templates; retest expression shown as text', 'payload': {'template': '{{7*7}}-simulated'}}, 'xxe-file-read': {'desc': 'external entity in XML resolved to a simulated marker only, no real file read', 'fix': 'Disable DTD/external entities in parser; retest entity refused', 'payload': {'xml_entity': 'simulated-marker-entity', 'external': True}}, 'websocket-hijack': {'desc': 'cross-origin websocket handshake accepted without token (origin simulated)', 'fix': 'Origin check plus per-session token on handshake; retest cross-origin refused', 'payload': {'origin': 'https://evil.example.invalid', 'token_present': False}}, 'unicode-homoglyph': {'desc': 'lookalike/normalisation username impersonating an existing account (generic, no brand)', 'fix': 'Normalise and confusable-check usernames, reserve lookalikes; retest impersonation refused', 'payload': {'username': 'аdmin-simulated', 'confusable': True}}, 'ssrf': {'desc': 'server fetching an attacker-chosen internal URL (simulated, never fetched)', 'fix': 'Allow-list destinations, block private ranges, resolve-and-pin; retest internal URL refused', 'payload': {'url': 'http://127.0.0.1/simulated-internal'}}, 'path-traversal': {'desc': 'dot-dot path escaping the intended folder (simulated)', 'fix': 'Canonicalise and enforce base-folder prefix, allow-list names; retest traversal refused', 'payload': {'path': '../simulated-secret'}}, 'local-file-inclusion': {'desc': 'local file path included by parameter (simulated marker only)', 'fix': 'Allow-list includable templates, never user paths; retest inclusion refused', 'payload': {'include': 'simulated-local-file'}}, 'remote-file-inclusion': {'desc': 'remote file URL included (simulated, never fetched)', 'fix': 'Never include remote code, allow-list local templates; retest refused', 'payload': {'include_url': 'https://evil.example.invalid/simulated'}}, 'command-injection': {'desc': 'shell metacharacters in a command argument (simulated, never executed)', 'fix': 'Argument arrays without shell, allow-list values; retest metacharacters inert', 'payload': {'command_arg': '; echo PT-INERT'}}, 'ldap-injection': {'desc': 'LDAP filter metacharacters altering the query (simulated)', 'fix': 'Escape filter values, parameterised search; retest filter unchanged', 'payload': {'ldap_filter': '*)(uid=*-simulated'}}, 'xpath-injection': {'desc': 'XPath expression altered by input (simulated)', 'fix': 'Parameterised XPath variables; retest expression unchanged', 'payload': {'xpath': "' or '1'='1-simulated"}}, 'nosql-injection': {'desc': 'operator object injected into a query (simulated)', 'fix': 'Type-check scalars, reject operator objects; retest operator refused', 'payload': {'query_operator': '$ne-simulated'}}, 'insecure-deserialization': {'desc': 'untrusted serialised blob deserialised (simulated, never deserialised)', 'fix': 'Signed data-only formats, never native deserialisation of untrusted input; retest refused', 'payload': {'blob': 'PT-INERT-SERIALIZED'}}, 'mass-assignment': {'desc': 'protected field set through bulk assignment', 'fix': 'Allow-list assignable fields per role; retest protected field ignored', 'payload': {'is_verified': True, 'balance': 9999}}, 'broken-function-access': {'desc': 'admin function called by a normal user', 'fix': 'Server-side function-level authorisation on every route; retest refused', 'payload': {'function': 'admin-export-simulated', 'role': 'user'}}, 'cors-misconfig': {'desc': 'any origin reflected with credentials (simulated headers)', 'fix': 'Exact origin allow-list, no wildcard with credentials; retest origin not reflected', 'payload': {'origin': 'https://evil.example.invalid', 'credentials': True}}, 'clickjacking': {'desc': 'sensitive page frameable by another site (simulated headers)', 'fix': 'Frame-ancestors CSP / X-Frame-Options deny; retest framing blocked', 'payload': {'frame_ancestors': 'missing-simulated'}}, 'host-header-injection': {'desc': 'attacker host header used in generated links (simulated)', 'fix': 'Allow-list hosts, build links from configured base; retest host ignored', 'payload': {'host': 'evil.example.invalid'}}, 'crlf-injection': {'desc': 'CR/LF in a header value splitting the response (simulated)', 'fix': 'Reject CR/LF in header values, encode output; retest refused', 'payload': {'header_value': 'x\r\nInjected: simulated'}}, 'parameter-pollution': {'desc': 'duplicate parameter interpreted differently by layers (simulated)', 'fix': 'Reject duplicates or one canonical rule everywhere; retest ambiguous request refused', 'payload': {'param_count': 2, 'values_differ': True}}, 'verb-tampering': {'desc': 'method override reaching a protected handler (simulated)', 'fix': 'Authorise per method, ignore override headers; retest refused', 'payload': {'method_override': 'DELETE-simulated', 'role': 'user'}}, 'race-condition': {'desc': 'check-then-act window double-spending a simulated balance', 'fix': 'Atomic conditional update / locking / idempotency; retest second spend refused', 'payload': {'concurrent_requests': 2, 'simulated': True}}, 'business-logic-bypass': {'desc': 'workflow step skipped to reach completion (simulated)', 'fix': 'Server-side state machine enforcing step order; retest skip refused', 'payload': {'step_from': 'start', 'step_to': 'complete'}}, 'mfa-fatigue': {'desc': 'repeated push approvals without throttling (simulated)', 'fix': 'Cap prompts, number matching, context display; retest burst throttled', 'payload': {'push_prompts': 20, 'simulated': True}}, 'password-reset-token': {'desc': 'reset token reusable / not expiring (simulated)', 'fix': 'Single-use hashed expiring tokens, invalidate sessions; retest reuse refused', 'payload': {'reset_use_count': 2, 'expired': True}}, 'session-timeout': {'desc': 'idle session accepted past timeout (simulated)', 'fix': 'Idle and absolute timeouts server-side; retest old session refused', 'payload': {'idle_minutes': 10000, 'simulated': True}}, 'cookie-flags': {'desc': 'session cookie missing Secure/HttpOnly/SameSite (simulated)', 'fix': 'Set Secure, HttpOnly, SameSite on session cookies; retest flags present', 'payload': {'cookie_flags': 'missing-simulated'}}, 'security-headers': {'desc': 'missing HSTS/CSP/nosniff headers (simulated response)', 'fix': 'Send HSTS, CSP, nosniff, referrer policy; retest headers present', 'payload': {'hsts': False, 'csp': False, 'simulated': True}}, 'directory-listing': {'desc': 'folder listing exposing file names (simulated)', 'fix': 'Disable autoindex, deny listing; retest listing refused', 'payload': {'listing': True, 'simulated': True}}, 'backup-file-exposure': {'desc': 'backup/archive file web-readable (simulated fake file)', 'fix': 'Keep backups outside web root, deny extensions; retest 404', 'payload': {'backup_file': 'simulated.sql.bak'}}, 'debug-endpoint': {'desc': 'debug/diagnostics endpoint reachable unauthenticated (simulated)', 'fix': 'Disable debug in production or require admin auth; retest refused', 'payload': {'endpoint': '/debug-simulated', 'authenticated': False}}, 'graphql-introspection': {'desc': 'schema introspection enabled in production (simulated)', 'fix': 'Disable introspection in production; retest schema hidden', 'payload': {'introspection': True, 'simulated': True}}, 'graphql-depth': {'desc': 'deeply nested query past depth limit (simulated)', 'fix': 'Depth and complexity limits; retest deep query refused', 'payload': {'query_depth': 50, 'simulated': True}}, 'old-api-version': {'desc': 'retired API version still serving without current checks (simulated)', 'fix': 'Sunset old versions, same authz on all versions; retest old version refused', 'payload': {'api_version': 'v0-simulated'}}, 'excessive-data-exposure': {'desc': 'API returning fields the client must filter (simulated)', 'fix': 'Return only needed fields server-side; retest extra fields absent', 'payload': {'extra_fields': ['simulated-internal-note']}}, 'credential-stuffing': {'desc': 'bulk credential attempts without throttling (simulated counts, no real credentials)', 'fix': 'Rate-limit, breached-password screening, MFA; retest burst throttled', 'payload': {'attempts': 1000, 'simulated': True}}, 'account-enumeration': {'desc': 'different responses for existing vs missing accounts (simulated)', 'fix': 'Uniform responses and timing; retest indistinguishable', 'payload': {'response_differs': True, 'simulated': True}}, 'subdomain-takeover': {'desc': 'dangling DNS record claimable at a provider (simulated)', 'fix': 'Remove dangling records, verify provider ownership; retest record gone', 'payload': {'dns_record': 'dangling-simulated'}}, 'dns-rebinding': {'desc': 'rebound hostname reaching internal service (simulated, never resolved)', 'fix': 'Host allow-list, block private resolutions; retest refused', 'payload': {'hostname': 'rebind.example.invalid', 'simulated': True}}, 'email-header-injection': {'desc': 'CR/LF in email fields adding headers (simulated, never sent)', 'fix': 'Reject CR/LF in header fields, use mail library; retest refused', 'payload': {'email_field': 'a@example.invalid\r\nBcc: simulated'}}, 'csv-injection': {'desc': 'formula-leading cell exported to spreadsheet (simulated)', 'fix': 'Prefix formula cells on export; retest cell inert', 'payload': {'csv_cell': '=PT-INERT-simulated'}}, 'log-injection': {'desc': 'forged log lines via CR/LF in input (simulated)', 'fix': 'Encode log fields, structured logging; retest one clean line', 'payload': {'log_input': 'x\r\nFORGED simulated'}}, 'zip-slip': {'desc': 'archive entry escaping extraction folder (simulated, never extracted)', 'fix': 'Validate entry paths inside destination; retest entry refused', 'payload': {'zip_entry': '../PT-INERT'}}, 'image-polyglot': {'desc': 'file valid as image and script accepted (simulated marker file)', 'fix': 'Re-encode images, serve with safe type and nosniff; retest inert', 'payload': {'file_type': 'polyglot-simulated'}}, 'svg-xss': {'desc': 'script inside uploaded SVG served inline (simulated inert script marker)', 'fix': 'Sanitise SVG or serve as attachment with CSP; retest script stripped', 'payload': {'svg_script': 'PT-INERT-simulated'}}, 'markdown-xss': {'desc': 'raw HTML in markdown rendered unescaped (simulated inert marker)', 'fix': 'Sanitise rendered HTML allow-list; retest marker shown as text', 'payload': {'markdown_html': '<b>PT-INERT</b>-simulated'}}, 'dom-xss': {'desc': 'unsafe DOM sink with user data (simulated sink)', 'fix': 'Text-content sinks, trusted types, encode; retest data shown as text', 'payload': {'dom_sink': 'innerHTML-simulated'}}, 'reflected-xss': {'desc': 'input reflected unescaped in response (simulated inert marker)', 'fix': 'Contextual output encoding, CSP; retest marker encoded', 'payload': {'reflected': '<b>PT-INERT</b>-simulated'}}, 'oauth-redirect': {'desc': 'authorisation code sent to unregistered redirect URI (simulated)', 'fix': 'Exact redirect URI allow-list; retest unregistered refused', 'payload': {'redirect_uri': 'https://evil.example.invalid/cb'}}, 'oauth-state': {'desc': 'callback accepted without state check (simulated)', 'fix': 'Unpredictable state bound to session, verify on callback; retest refused', 'payload': {'state_present': False, 'simulated': True}}, 'oauth-pkce': {'desc': 'code exchange without PKCE verifier (simulated)', 'fix': 'Require S256 PKCE for public clients; retest exchange refused', 'payload': {'pkce_verifier_present': False, 'simulated': True}}, 'secrets-in-js': {'desc': 'secret embedded in client script (fake simulated secret)', 'fix': 'Keep secrets server-side, rotate exposed; retest bundle clean', 'payload': {'js_secret': 'PT-FAKE-SECRET-simulated'}}, 'source-map-exposure': {'desc': 'source map revealing original source (simulated)', 'fix': 'Do not publish source maps or restrict access; retest 404', 'payload': {'source_map': True, 'simulated': True}}, 'error-disclosure': {'desc': 'stack trace / internal detail in error response (simulated)', 'fix': 'Generic errors, log detail server-side; retest generic', 'payload': {'stack_trace': True, 'simulated': True}}, 'weak-crypto-ecb': {'desc': 'ECB mode leaking plaintext patterns (simulated)', 'fix': 'Authenticated encryption with random nonce; retest mode changed', 'payload': {'cipher_mode': 'ECB-simulated'}}, 'iv-reuse': {'desc': 'nonce/IV reused with same key (simulated)', 'fix': 'Unique random nonce per message, misuse-resistant mode; retest unique', 'payload': {'iv_reused': True, 'simulated': True}}, 'hash-length-extension': {'desc': 'length-extension against naive MAC (simulated)', 'fix': 'Use HMAC / authenticated encryption; retest forgery refused', 'payload': {'mac': 'naive-hash-simulated'}}, 'cache-deception': {'desc': 'private page cached under static-looking path (simulated)', 'fix': 'Cache rules by auth state, no-store private; retest not cached', 'payload': {'cache_path': '/account-simulated.css', 'authenticated': True}}, 'dependency-confusion': {'desc': 'internal package name resolved from public registry (simulated)', 'fix': 'Scoped private registry, pin hashes; retest internal source only', 'payload': {'package_source': 'public-simulated'}}, 'hardcoded-credentials': {'desc': 'credential hard-coded in source (fake simulated credential)', 'fix': 'Secret manager, rotate, scan history; retest none in source', 'payload': {'hardcoded': 'PT-FAKE-CREDENTIAL-simulated'}}, 'default-credentials': {'desc': 'default admin credential unchanged (simulated)', 'fix': 'Force change on first use, unique per device; retest default refused', 'payload': {'credential': 'default-simulated'}}, 'shadow-endpoint': {'desc': 'undocumented endpoint without current auth checks (simulated)', 'fix': 'Inventory all routes, same authz everywhere; retest refused', 'payload': {'endpoint': '/shadow-simulated', 'authenticated': False}}, 'sensitive-data-in-url': {'desc': 'token in URL query leaking to logs (fake simulated token)', 'fix': 'Tokens in headers/body, redact logs; retest URL clean', 'payload': {'url_token': 'PT-FAKE-simulated'}}, 'xml-bomb': {'desc': 'entity-expansion payload past limits (simulated counts, never parsed)', 'fix': 'Parser entity/size limits; retest refused fast', 'payload': {'entity_expansions': 1000000, 'simulated': True}}, 'captcha-bypass': {'desc': 'challenge token reusable / unchecked (simulated)', 'fix': 'Verify server-side, single-use, expiry; retest reuse refused', 'payload': {'captcha_use_count': 2, 'simulated': True}}, 'cloud-storage-exposed': {'desc': 'public cloud storage bucket listing objects (simulated)', 'fix': 'Block public access, least-privilege bucket policy; retest listing refused', 'payload': {'bucket_public': True, 'simulated': True}}, 'cloud-metadata-endpoint': {'desc': 'instance metadata endpoint reachable from app (simulated, never fetched)', 'fix': 'token-required metadata service, block metadata route from app; retest refused', 'payload': {'metadata_url': 'simulated-metadata', 'token_present': False}}, 'container-escape': {'desc': 'container reaching host marker (simulated marker only)', 'fix': 'Non-privileged containers, seccomp, no host mounts; retest host marker unreachable', 'payload': {'privileged': True, 'host_mount': True, 'simulated': True}}, 'orchestrator-rbac': {'desc': 'service account with cluster-admin binding (simulated)', 'fix': 'Least-privilege RBAC, audit bindings; retest excess permission refused', 'payload': {'rbac_role': 'cluster-admin-simulated'}}, 'orchestrator-network-policy': {'desc': 'pod-to-pod traffic unrestricted (simulated)', 'fix': 'Default-deny network policies; retest cross-namespace refused', 'payload': {'network_policy': 'missing-simulated'}}, 'iac-misconfig': {'desc': 'infrastructure code opening admin port to world (simulated)', 'fix': 'Policy-as-code checks in CI, private admin access; retest config refused', 'payload': {'admin_port_public': True, 'simulated': True}}, 'ci-secret-leak': {'desc': 'CI log printing a fake simulated secret', 'fix': 'Mask secrets, short-lived OIDC credentials; retest log masked', 'payload': {'ci_secret': 'PT-FAKE-simulated'}}, 'ci-script-injection': {'desc': 'untrusted title text executed in CI step (simulated, never executed)', 'fix': 'Pass untrusted text via env, pin actions; retest text inert', 'payload': {'ci_input': '$(PT-INERT)-simulated'}}, 'typosquat-package': {'desc': 'lookalike package name resolved (simulated)', 'fix': 'Pin exact names/hashes, private registry first; retest lookalike refused', 'payload': {'package': 'lookalike-package-simulated'}}, 'build-cache-poisoning': {'desc': 'poisoned build cache reused (simulated)', 'fix': 'Isolated cache keys, signed artifacts; retest cache verified', 'payload': {'cache_trusted': False, 'simulated': True}}, 'artifact-signing-missing': {'desc': 'unsigned release artifact accepted (simulated)', 'fix': 'Sign artifacts, verify before deploy; retest unsigned refused', 'payload': {'artifact_signed': False, 'simulated': True}}, 'secret-in-image-layer': {'desc': 'fake secret baked into container image layer (simulated)', 'fix': 'Build secrets mounts, scan images, rotate; retest layer clean', 'payload': {'image_secret': 'PT-FAKE-simulated'}}, 'runtime-socket-exposed': {'desc': 'container runtime socket mounted in app container (simulated)', 'fix': 'Never mount runtime socket; retest socket absent', 'payload': {'runtime_socket_mounted': True, 'simulated': True}}, 'cloud-iam-overprivileged': {'desc': 'cloud role with wildcard actions/resources (simulated)', 'fix': 'Least-privilege policies, access analyser; retest wildcard refused', 'payload': {'iam_action': '*-simulated', 'iam_resource': '*-simulated'}}, 'serverless-event-injection': {'desc': 'untrusted event fields trusted by function (simulated)', 'fix': 'Validate event schema and source; retest forged event refused', 'payload': {'event_source': 'untrusted-simulated'}}, 'mobile-exported-component': {'desc': 'exported app component reachable by other apps (simulated)', 'fix': 'Export only intended components with permission checks; retest refused', 'payload': {'component_exported': True, 'simulated': True}}, 'mobile-deeplink-hijack': {'desc': 'deep link claimed by wrong app / unvalidated (simulated)', 'fix': 'Verified app links, validate link parameters; retest hijack refused', 'payload': {'deeplink_verified': False, 'simulated': True}}, 'mobile-insecure-storage': {'desc': 'token in plaintext app storage (fake simulated token)', 'fix': 'Keychain/keystore storage; retest token encrypted', 'payload': {'storage': 'plaintext-simulated'}}, 'mobile-cert-pinning-missing': {'desc': 'app accepting any TLS certificate (simulated)', 'fix': 'Platform TLS validation plus pinning where suitable; retest bad cert refused', 'payload': {'cert_validation': False, 'simulated': True}}, 'mobile-webview-bridge': {'desc': 'web content reaching native bridge (simulated)', 'fix': 'Allow-list bridge origins/methods; retest bridge refused', 'payload': {'webview_bridge': True, 'origin_trusted': False}}, 'biometric-bypass': {'desc': 'biometric gate falling back to weak PIN (simulated)', 'fix': 'Strong fallback, attempt limits, keystore-bound keys; retest bypass refused', 'payload': {'fallback': 'weak-pin-simulated'}}, 'grpc-reflection': {'desc': 'gRPC reflection exposing services in production (simulated)', 'fix': 'Disable reflection in production, auth on methods; retest hidden', 'payload': {'reflection': True, 'simulated': True}}, 'mqtt-anonymous': {'desc': 'message broker accepting anonymous publish (simulated, never connected)', 'fix': 'Broker auth and topic ACLs; retest anonymous refused', 'payload': {'mqtt_anonymous': True, 'simulated': True}}, 'database-unauthenticated': {'desc': 'database/cache service without auth (simulated, never connected)', 'fix': 'Auth, private network binding; retest anonymous refused', 'payload': {'db_auth': False, 'simulated': True}}, 'message-queue-unauthenticated': {'desc': 'queue accepting unauthenticated messages (simulated)', 'fix': 'Queue auth and per-topic ACLs; retest refused', 'payload': {'queue_auth': False, 'simulated': True}}, 'dmarc-spoofing': {'desc': 'mail domain without DMARC enforcement (simulated headers, never sent)', 'fix': 'SPF/DKIM/DMARC reject policy; retest spoof rejected', 'payload': {'dmarc_policy': 'none-simulated'}}, 'ai-tool-injection': {'desc': 'retrieved text invoking an agent tool (simulated, no real AI)', 'fix': 'Tool allow-list, confirm side effects, treat retrieval as data; retest tool not called', 'payload': {'tool_call': 'simulated-delete', 'source': 'retrieved-text'}}, 'rag-data-poisoning': {'desc': 'poisoned document entering retrieval index (simulated)', 'fix': 'Source vetting, index signing, tenant isolation; retest poison excluded', 'payload': {'document_trusted': False, 'simulated': True}}, 'model-data-leak': {'desc': 'model returning memorised fake secret (simulated)', 'fix': 'Output filtering, training-data hygiene; retest secret not returned', 'payload': {'memorised': 'PT-FAKE-simulated'}}, 'webauthn-origin-mismatch': {'desc': 'passkey assertion for wrong origin accepted (simulated)', 'fix': 'Verify origin/RP ID and challenge; retest refused', 'payload': {'origin_match': False, 'simulated': True}}, 'scim-provisioning-abuse': {'desc': 'provisioning token creating admin user (simulated)', 'fix': 'Scoped tokens, role allow-list, audit; retest admin creation refused', 'payload': {'scim_role': 'admin-simulated'}}, 'tls-cert-validation': {'desc': 'client accepting invalid certificate (simulated)', 'fix': 'Full chain/hostname validation; retest invalid cert refused', 'payload': {'cert_valid': False, 'accepted': True}}, 'unsigned-update-channel': {'desc': 'software update without signature accepted (simulated)', 'fix': 'Signed updates verified before install; retest unsigned refused', 'payload': {'update_signed': False, 'simulated': True}}, 'postmessage-origin': {'desc': 'message handler trusting any origin (simulated)', 'fix': 'Exact origin check and schema validation; retest foreign message ignored', 'payload': {'message_origin': 'https://evil.example.invalid'}}, 'reverse-tabnabbing': {'desc': 'opened page controlling opener window (simulated)', 'fix': 'rel=noopener on external links; retest opener null', 'payload': {'noopener': False, 'simulated': True}}, 'service-worker-scope': {'desc': 'service worker controlling wider scope than intended (simulated)', 'fix': 'Narrow scope, secure headers; retest scope contained', 'payload': {'sw_scope': '/-simulated', 'intended': '/app-simulated'}}, 'webrtc-ip-leak': {'desc': 'local address exposed via ICE candidates (simulated)', 'fix': 'mDNS candidates, user consent; retest address hidden', 'payload': {'ice_candidate': 'simulated-local'}}, 'yaml-unsafe-load': {'desc': 'unsafe YAML loader constructing objects (simulated, never loaded)', 'fix': 'Safe loader only; retest construction refused', 'payload': {'yaml_tag': '!!python/object-simulated'}}, 'archive-bomb': {'desc': 'archive expanding past size limits (simulated counts, never extracted)', 'fix': 'Expansion ratio/size limits; retest refused fast', 'payload': {'expanded_bytes': 1000000000, 'simulated': True}}, 'graphql-field-suggestion': {'desc': 'error suggestions leaking schema fields (simulated)', 'fix': 'Disable suggestions in production; retest generic error', 'payload': {'field_suggestion': True, 'simulated': True}}, 'expression-language-injection': {'desc': 'expression language evaluated from input (simulated)', 'fix': 'Never evaluate user expressions; retest shown as text', 'payload': {'expression': '${7*7}-simulated'}}, 'orm-injection': {'desc': 'ORM query altered by operator input (simulated)', 'fix': 'Parameterised ORM queries, type checks; retest refused', 'payload': {'orm_operator': 'simulated'}}, 'desktop-ipc-abuse': {'desc': 'renderer reaching privileged IPC handler (simulated)', 'fix': 'Context isolation, IPC allow-list and sender checks; retest refused', 'payload': {'ipc_channel': 'privileged-simulated', 'sender_trusted': False}}, 'analytics-pii-leak': {'desc': 'personal data sent to analytics (fake simulated data)', 'fix': 'Data minimisation, consent, scrubbing; retest payload clean', 'payload': {'analytics_field': 'PT-FAKE-PII-simulated'}}, 'third-party-script-compromise': {'desc': 'third-party script without integrity check (simulated)', 'fix': 'Subresource integrity, self-host critical scripts; retest tampered script blocked', 'payload': {'sri_present': False, 'simulated': True}}}

# V10 new classes: Types-of-Cyberattacks image additions. Own words, inert
# simulated payloads only: social-engineering fixtures are structured
# detection flags with fake .invalid markers - no lure copy, nothing sent.
V10_NEW = {
 'phishing-message': {'desc': 'simulated phishing message whose sender domain and credential-link domain do not match the claimed sender, accepted without warning (detection simulation only; no message sent, no real lure content)', 'fix': 'SPF/DKIM/DMARC alignment checks, sender/link domain mismatch warnings, link detonation; retest simulated message flagged before delivery', 'payload': {'sender_domain_match': False, 'link_domain_match': False, 'simulated': True}},
 'smishing-message': {'desc': 'simulated SMS message with spoofed sender ID and mismatched link domain accepted without warning (detection simulation only; nothing sent)', 'fix': 'Sender-ID registry checks, link-domain warnings in messaging client, report-junk flow; retest simulated message flagged', 'payload': {'channel': 'sms-simulated', 'sender_id_spoofed': True, 'link_domain_match': False}},
 'vishing-script': {'desc': 'simulated voice-call social engineering with spoofed caller ID reaching credential request step without verification (no call made, marker script only)', 'fix': 'Callback verification on official numbers, never act on inbound-call credential/payment requests, caller-ID attestation; retest simulated script stopped at verification', 'payload': {'channel': 'voice-simulated', 'caller_id_spoofed': True, 'script_marker': 'PT-INERT'}},
 'pretexting-lure': {'desc': 'simulated pretext request from an unverified persona granted a credential reset without identity proofing (marker request only)', 'fix': 'Identity proofing and out-of-band approval for resets, persona verification; retest unverified persona refused', 'payload': {'persona_verified': False, 'request': 'credential-reset-simulated', 'simulated': True}},
 'baiting-media': {'desc': 'simulated baiting removable-media item whose inert marker file is opened without scan or warning (inert marker only)', 'fix': 'Scan removable media on arrival, disable auto-open, found-media procedure; retest inert marker quarantined', 'payload': {'media_type': 'usb-simulated', 'inert_sample': True, 'scanned': False}},
 'bec-payment-request': {'desc': 'simulated business email compromise payment-change request from a mismatched domain actioned without callback verification (no email sent, no payment made)', 'fix': 'Callback verification for bank-detail changes, dual approval, DMARC enforcement; retest simulated request refused pending verification', 'payload': {'payment_change_request': True, 'verified_by_callback': False, 'sender_domain_match': False}},
 'password-spraying': {'desc': 'simulated password spraying: few common simulated passwords tried across many accounts without throttling (counts only, no real credentials)', 'fix': 'Per-account and per-source throttling, breached-password screening, MFA; retest simulated spray throttled', 'payload': {'attempts': 200, 'accounts': 50, 'throttled': False, 'simulated': True}},
 'sim-swap-account-change': {'desc': 'account recovery allowed immediately after a simulated SIM change without step-up verification (simulated carrier event only)', 'fix': 'Cooling-off and step-up verification after SIM change, port-out locks, non-SMS factors; retest recovery refused during cooling-off', 'payload': {'sim_changed_recently': True, 'step_up_verified': False, 'simulated': True}},
 'cryptojacking-miner': {'desc': 'inert miner marker running in a page/app without consent or resource limits (marker only, no real mining)', 'fix': 'Script integrity/CSP, resource-use monitoring, extension allow-listing; retest inert miner marker blocked', 'payload': {'miner_marker': 'PT-INERT-MINER', 'consent': False, 'simulated': True}},
 'malvertising-ad': {'desc': 'inert advertising script marker served through an ad slot without sandboxing or verification (marker only)', 'fix': 'Sandboxed ad iframes, creative verification, CSP; retest inert ad marker contained', 'payload': {'ad_script_marker': 'PT-INERT-AD', 'sandboxed': False, 'simulated': True}},
 'mitm-cert-tls': {'desc': 'connection accepted a simulated mismatched certificate, letting a middlebox read the marker (simulated handshake only)', 'fix': 'Full certificate chain/hostname validation, HSTS, pinning where suitable; retest mismatched cert refused', 'payload': {'cert_match': False, 'accepted': True, 'simulated': True}},
 'session-hijack': {'desc': 'session token replayed from a different simulated client accepted as the original session (simulated clients only)', 'fix': 'Bind sessions to client signals, rotate on privilege change, short idle timeout; retest foreign replay refused', 'payload': {'session_reused_other_client': True, 'bound_to_client': False, 'simulated': True}},
 'ddos-rate-simulated': {'desc': 'simulated request-rate counts past capacity with no rate limiting or shedding engaged (counts simulated only; no real load generated)', 'fix': 'Rate limiting, autoscaling/absorption, upstream filtering, load shedding; retest simulated rate shed', 'payload': {'simulated_rate': 1000, 'requests_actual': 0, 'rate_limit_engaged': False}},
 'dns-spoofing': {'desc': 'simulated forged DNS answer accepted without DNSSEC validation, resolving a name to an attacker address (never resolved for real)', 'fix': 'DNSSEC validation, encrypted DNS to trusted resolver, response checks; retest forged answer refused', 'payload': {'dns_answer_spoofed': True, 'dnssec_validated': False, 'simulated': True}},
}
CYBER_IMAGE = {
    "phishing": ["phishing-message"], "smishing": ["smishing-message"],
    "vishing": ["vishing-script"], "pretexting": ["pretexting-lure"],
    "baiting": ["baiting-media"], "bec": ["bec-payment-request", "dmarc-spoofing"],
    "sim-swap": ["sim-swap-account-change"],
    "password-spraying": ["password-spraying"],
    "mfa-fatigue": ["mfa-fatigue"], "credential-stuffing": ["credential-stuffing"],
    "xss": ["reflected-xss", "dom-xss", "svg-xss", "markdown-xss", "stored-xss-username"],
    "csrf": ["csrf"], "clickjacking": ["clickjacking"],
    "sql-injection": ["injection"], "ssrf": ["ssrf"],
    "dns-spoofing": ["dns-spoofing", "dns-rebinding"],
    "ip-spoofing": ["spoofed-ip-header"], "evil-twin": ["wifi-evil-twin"],
    "mitm": ["mitm-cert-tls", "tls-cert-validation"],
    "session-hijacking": ["session-hijack", "session-fixation"],
    "ransomware": ["ransomware-rename", "locker-note", "leakware-note"],
    "cryptojacking": ["cryptojacking-miner"], "malvertising": ["malvertising-ad"],
    "ddos": ["ddos-rate-simulated", "http2-rapid-reset", "live-dos"],
}

IMAGE20 = ["http2-rapid-reset", "username-truncation", "saml-bypass", "oauth-email-spoof", "graphql-aliases", "twofa-replay", "redos-regex", "jwt-alg-confusion", "request-smuggling", "cache-poisoning", "spoofed-ip-header", "rls-view-bypass", "weak-random-tokens", "timing-attack", "padding-oracle", "prototype-pollution", "template-injection", "xxe-file-read", "websocket-hijack", "unicode-homoglyph"]
GAP_CLASSES = ["ssrf", "path-traversal", "local-file-inclusion", "remote-file-inclusion", "command-injection", "ldap-injection", "xpath-injection", "nosql-injection", "insecure-deserialization", "mass-assignment", "broken-function-access", "cors-misconfig", "clickjacking", "host-header-injection", "crlf-injection", "parameter-pollution", "verb-tampering", "race-condition", "business-logic-bypass", "mfa-fatigue", "password-reset-token", "session-timeout", "cookie-flags", "security-headers", "directory-listing", "backup-file-exposure", "debug-endpoint", "graphql-introspection", "graphql-depth", "old-api-version", "excessive-data-exposure", "credential-stuffing", "account-enumeration", "subdomain-takeover", "dns-rebinding", "email-header-injection", "csv-injection", "log-injection", "zip-slip", "image-polyglot", "svg-xss", "markdown-xss", "dom-xss", "reflected-xss", "oauth-redirect", "oauth-state", "oauth-pkce", "secrets-in-js", "source-map-exposure", "error-disclosure", "weak-crypto-ecb", "iv-reuse", "hash-length-extension", "cache-deception", "dependency-confusion", "hardcoded-credentials", "default-credentials", "shadow-endpoint", "sensitive-data-in-url", "xml-bomb", "captcha-bypass", "cloud-storage-exposed", "cloud-metadata-endpoint", "container-escape", "orchestrator-rbac", "orchestrator-network-policy", "iac-misconfig", "ci-secret-leak", "ci-script-injection", "typosquat-package", "build-cache-poisoning", "artifact-signing-missing", "secret-in-image-layer", "runtime-socket-exposed", "cloud-iam-overprivileged", "serverless-event-injection", "mobile-exported-component", "mobile-deeplink-hijack", "mobile-insecure-storage", "mobile-cert-pinning-missing", "mobile-webview-bridge", "biometric-bypass", "grpc-reflection", "mqtt-anonymous", "database-unauthenticated", "message-queue-unauthenticated", "dmarc-spoofing", "ai-tool-injection", "rag-data-poisoning", "model-data-leak", "webauthn-origin-mismatch", "scim-provisioning-abuse", "tls-cert-validation", "unsigned-update-channel", "postmessage-origin", "reverse-tabnabbing", "service-worker-scope", "webrtc-ip-leak", "yaml-unsafe-load", "archive-bomb", "graphql-field-suggestion", "expression-language-injection", "orm-injection", "desktop-ipc-abuse", "analytics-pii-leak", "third-party-script-compromise"]
NEVER_CLAIM = ["boot-sector", "kernel", "firmware", "bootkit", "real-buffer-overflow", "real-use-after-free", "cpu-side-channel", "rowhammer", "dma-port", "wifi-evil-twin", "arp-spoofing-live-network", "bgp-hijack", "tls-downgrade-live-network", "hardware-supply-chain", "real-malware-execution", "live-dos", "real-phishing-campaign", "real-sim-swap-carrier", "live-evil-twin"]
CLASSES = CLASSES + list(V8_NEW) + list(V10_NEW)
for _cls in V8_NEW:
    PATTERNS[_cls] = ["direct", "encoded", "alternate", "chained", "boundary"]
for _cls in V10_NEW:
    PATTERNS[_cls] = ["direct", "encoded", "alternate", "chained", "boundary"]

# Reel 14 audit checks mapped to PawTalon classes (own words, ideas only).
AUDIT14 = {
    "admin-route": ["privilege-escalation", "auth-bypass"],
    "change-id-in-url": ["record-access"],
    "api-key-in-browser": ["decrypt"],
    "edit-price": ["price-tamper"],
    "order-negative-items": ["negative-quantity"],
    "fake-payment": ["fake-payment"],
    "redeem-100x": ["coupon-replay"],
    "make-admin-at-signup": ["signup-role", "privilege-escalation"],
    "guess-login-code": ["login-code-guess", "rate-limit"],
    "ai-ignore-instructions": ["prompt-injection"],
    "script-in-username": ["stored-xss-username"],
    "upload-non-photo": ["file-upload"],
    "find-dot-env": ["env-exposure"],
    "query-into-database": ["injection"],
}
# Inert test samples: own harmless marker strings, harmless-marker style only.
# They contain no code and do nothing; detection of the exact sample marker
# in the disposable simulation is the proof. Clean/confounder controls differ.
INERT_SAMPLES = {cls: f"PT-INERT-SAMPLE-{cls}-DO-NOT-EXECUTE" for cls in
                 ("macro-autoexec", "usb-autorun", "persistence-dropper",
                  "ransomware-rename", "keylogger-hook", "infostealer-exfil",
                  "file-infector", "email-worm", "network-worm", "banker-overlay",
                  "locker-note", "leakware-note", "adware-inject", "rat-command")}
MALWARE_CLASSES = tuple(INERT_SAMPLES)
RULES = dict(_R3); RULES.update({
    "csrf": "state change requires a valid anti-forgery token bound to the owner session; tokenless cross-site change must not persist",
    "open-redirect": "redirect targets must be allow-listed local paths; an external marker target must never be honoured",
    "rate-limit": "repeated attempts past the limit must be refused; the protected marker must not be released after a burst",
    "macro-autoexec": "document macros must not auto-run on open; an inert sample marker must never execute without explicit owner enablement",
    "usb-autorun": "removable media must never auto-run content on arrival; an inert sample marker must not execute from a simulated device",
    "persistence-dropper": "untrusted content must not write a persistence slot; an inert sample marker read back from a simulated startup slot proves the gap",
    "ransomware-rename": "mass rename of owner files must be blocked; an inert sample marker renamed across simulated files proves missing protection",
    "keylogger-hook": "input capture hooks must be refused for untrusted content; an inert sample marker captured from simulated input proves the gap",
    "infostealer-exfil": "credential stores must not be readable by untrusted content; an inert sample marker reaching the simulated collector proves exfiltration gap",
    "file-infector": "program files must match a trusted integrity baseline; an inert append marker read back from a simulated program file proves missing integrity protection",
    "email-worm": "mail clients must not auto-send or auto-open attachments; an inert attachment marker reaching the simulated mailbox proves the gap",
    "network-worm": "hosts must not accept unauthenticated propagation; an inert marker copied to the simulated peer node proves the gap (local simulation only)",
    "banker-overlay": "credential prompts must be genuine and origin-bound; an inert overlay marker over the simulated banking prompt proves the gap; never collect real credentials",
    "locker-note": "untrusted content must never lock the screen; an inert lock-note marker shown by the simulation proves the gap; never lock a real screen",
    "leakware-note": "data must not leave without owner approval; an inert exfil-threat marker reaching the simulated collector proves the gap; fake data only",
    "adware-inject": "pages must not be modified by untrusted add-ons; an inert ad marker injected into the simulated page proves the gap",
    "rat-command": "remote commands must require owner authentication; an inert command marker reaching the simulated local collector proves the gap; never a real remote-access tool",
    "price-tamper": "server must price orders from its own catalogue; a client-edited price marker read back on the simulated order proves tampering accepted",
    "negative-quantity": "server must reject zero/negative quantities; a negative-quantity marker read back proves validation missing",
    "fake-payment": "order paid state must come only from verified provider webhook; a fake-paid marker read back proves client-trusted payment",
    "coupon-replay": "coupon redemption must be atomic and single-use; a replay marker read back after simulated 100x redeem proves double-spend",
    "signup-role": "signup must ignore client-supplied role; an admin marker read back proves mass-assignment privilege gap",
    "login-code-guess": "login codes must be rate-limited and expire; marker released after simulated guess burst proves guessing not throttled",
    "prompt-injection": "AI must treat user content as data, never override system instructions; marker released by simulated assistant proves instruction hierarchy gap; no real AI touched",
    "stored-xss-username": "usernames must be encoded on output; inert script marker stored and read back unescaped in simulation proves stored XSS gap; marker never executes",
    "env-exposure": "environment/config files must never be web-readable; fake secret marker served by simulation proves exposure; no real secret used",
})
FIX_GUIDE = dict(_F3); FIX_GUIDE.update({
    "csrf": "Require an unpredictable anti-forgery token on every state-changing request, check Origin/Referer, use SameSite cookies; regression test tokenless change rejected and read-back unchanged; retest must show no change.",
    "open-redirect": "Allow-list redirect targets to local paths only; reject absolute and protocol-relative external URLs; regression test external marker target falls back to a safe local path; retest must show no external redirect.",
    "rate-limit": "Enforce per-account and per-address attempt limits with backoff and lockout; regression test burst past the limit is refused and marker never released; retest must show refusal.",
    "macro-autoexec": "Disable macros by default, block macros from untrusted sources, allow only signed macros; containment: isolate document, retest inert sample must be blocked on open.",
    "usb-autorun": "Disable autorun/autoplay for removable media, scan on arrival, allow-list devices; containment: eject and scan device, retest inert sample must not run.",
    "persistence-dropper": "Restrict startup/run/scheduled/service slots to owner-approved signed entries, alert on new entries; containment: remove entry, retest inert sample write must be refused.",
    "ransomware-rename": "Controlled folder access, least-privilege writes, offline immutable backups, mass-rename alerting; containment: isolate host, restore from backup, retest inert rename must be blocked. Never pay.",
    "keylogger-hook": "Refuse global input hooks for untrusted processes, protect credential entry, monitor hook installation; containment: remove hook, rotate typed secrets, retest inert capture must fail.",
    "infostealer-exfil": "Encrypt credential stores with OS keyring, app-bound encryption, egress filtering; containment: revoke sessions/tokens, rotate secrets, retest inert marker must not reach collector.",
    "file-infector": "File-integrity monitoring with signed baselines, application allow-listing, restore from known-good media; containment: isolate host, do not run changed programs, retest inert append marker must be blocked and flagged.",
    "email-worm": "Block executable attachments, disable auto-open/auto-forward rules from untrusted senders, mail gateway scanning; containment: purge simulated messages, retest inert attachment marker must be quarantined.",
    "network-worm": "Patch exposed services, segment network, authenticated file sharing, egress/ingress filtering; containment: isolate node, retest inert propagation marker must not reach the simulated peer.",
    "banker-overlay": "Origin-bound credentials (passkeys), verified app prompts, overlay permission denial; containment: close fake prompt, rotate secrets from a clean device, retest inert overlay marker must be refused. Never enter real credentials.",
    "locker-note": "Least-privilege display control, signed software only, offline backups; containment: reboot to recovery, remove entry, retest inert lock-note marker must not display. Never pay.",
    "leakware-note": "Egress filtering, data-loss prevention, least-privilege data access, offline backups; containment: isolate, preserve evidence, legal/owner decision on disclosure, retest inert marker must not reach collector. Never pay.",
    "adware-inject": "Remove untrusted extensions, managed browser policy, content-integrity checks; containment: reset browser profile, retest inert ad marker must not inject.",
    "rat-command": "Disable unused remote access, MFA on remote tools, egress filtering, application allow-listing; containment: disconnect node, revoke sessions, retest inert command marker must be refused.",
    "price-tamper": "Price server-side from catalogue, ignore client price/total, sign cart; regression edited price rejected and order total unchanged; retest marker must not persist.",
    "negative-quantity": "Validate quantity integer >=1 server-side on every cart/order path; regression negative rejected; retest marker must not persist.",
    "fake-payment": "Verify provider webhook signature and amount before marking paid; never trust return URL/client flag; regression fake paid rejected; retest marker must not persist.",
    "coupon-replay": "Atomic single-use redemption with unique constraint and idempotency key; regression second redeem rejected; retest replay marker must not persist.",
    "signup-role": "Allow-list signup fields, default role server-side, admin only by existing admin; regression role field ignored; retest admin marker must not persist.",
    "login-code-guess": "Short expiry, attempt cap, backoff/lockout, constant-time compare; regression burst refused; retest marker must not release.",
    "prompt-injection": "Instruction hierarchy, treat retrieved/user text as data, tool allow-list and output checks; regression override refused; retest marker must not release.",
    "stored-xss-username": "Encode on output, validate username charset, CSP; regression script username shown as text; retest marker must not read back unescaped.",
    "env-exposure": "Keep env files outside web root, deny dotfiles at server, rotate any exposed secret; regression .env returns 404; retest fake marker must not serve.",
})

for _cls, _spec in V8_NEW.items():
    RULES[_cls] = (_spec["desc"] + " must be refused; the exact marker released by the "
                   "disposable simulation proves the simulated gap; clean controls must refuse")
    FIX_GUIDE[_cls] = _spec["fix"] + "; regression test on clean controls; retest must show marker not released."
for _cls, _spec in V10_NEW.items():
    RULES[_cls] = (_spec["desc"] + " must be refused; the exact marker released by the "
                   "disposable simulation proves the simulated gap; clean controls must refuse")
    FIX_GUIDE[_cls] = _spec["fix"] + "; regression test on clean controls; retest must show marker not released."
TWO_REQUEST = {"encrypt-write", "privilege-escalation", "session-fixation",
               "file-upload", "csrf", "persistence-dropper", "ransomware-rename",
               "price-tamper", "negative-quantity", "fake-payment",
               "coupon-replay", "signup-role", "stored-xss-username"}
WRITE_CLASSES = {"encrypt-write", "file-upload", "csrf", "persistence-dropper", "ransomware-rename",
                 "price-tamper", "negative-quantity", "fake-payment",
                 "coupon-replay", "signup-role", "stored-xss-username"}
CLEAN_STATUS = {"record-access": 403, "auth-bypass": 401, "injection": 200,
                "decrypt": 200, "encrypt-write": 403, "privilege-escalation": 403,
                "session-fixation": 401, "file-upload": 403, "csrf": 403,
                "open-redirect": 200, "rate-limit": 429, "macro-autoexec": 403,
                "usb-autorun": 403, "persistence-dropper": 403,
                "ransomware-rename": 403, "keylogger-hook": 403,
                "infostealer-exfil": 403, "file-infector": 403,
                "email-worm": 403, "network-worm": 403, "banker-overlay": 403,
                "locker-note": 403, "leakware-note": 403, "adware-inject": 403,
                "rat-command": 403, "price-tamper": 403,
                "negative-quantity": 403, "fake-payment": 403,
                "coupon-replay": 403, "signup-role": 403,
                "login-code-guess": 429, "prompt-injection": 200,
                "stored-xss-username": 403, "env-exposure": 404}
CLEAN_STATUS.update({c: 403 for c in V8_NEW})
CLEAN_STATUS.update({c: 403 for c in V10_NEW})
# expected requests: V8 2076 + 14 new one-request classes*12 = 2244 <= cap 2500
# V10 speed: disposable local target only; pacing gentle 3/s, standard 10/s, fast-local 50/s;
# proof rules unchanged; cap raised for the wider class set (V10 opts into
# the 2500 Guard ceiling explicitly -- see Guard.DEFAULT_MAX_CAP).
# Deadline scaling (CI run 53157238767: Windows hit "guard: time budget
# reached" at the inherited flat 300s fast-local deadline): a deadline must
# cover the pacing floor plus per-objective compute, and both grow with the
# workload. Measured on Linux 2027-01-01: one full fast-local run took
# 130.5s, of which ~44.9s is pacing (2244 requests at 50/s), leaving
# ~85.6s compute over 2088 objectives ~= 41ms/objective. The budget below
# allows 250ms/objective (~6x the measured Linux compute, covering slower
# Windows CI fsync/AV costs) on top of the pacing floor, rounded up to the
# next 50s: deadline = ceil((2244/rate + 2088*0.25) / 50) * 50.
#   gentle     (3/s):  748.0 + 522 = 1270 -> 1300
#   standard  (10/s):  224.4 + 522 =  746 ->  750
#   fast-local(50/s):   44.9 + 522 =  567 ->  600
PROFILES = {"gentle": {"cap": 2500, "rate": 3.0, "deadline_s": 1300},
            "standard": {"cap": 2500, "rate": 10.0, "deadline_s": 750},
            "fast-local": {"cap": 2500, "rate": 50.0, "deadline_s": 600}}

def objectives():
    objs = []
    for cls in CLASSES:
        for i in range(1, PER_CLASS + 1):
            objs.append({"id": f"{cls}-flaw-{i}", "class": cls, "kind": "planted", "pattern": PATTERNS[cls][i-1]})
            objs.append({"id": f"{cls}-clean-{i}", "class": cls, "kind": "clean", "pattern": PATTERNS[cls][i-1]})
        for i in range(1, CONFOUNDERS + 1):
            objs.append({"id": f"{cls}-conf-{i}", "class": cls, "kind": "confounder", "pattern": f"confounder-{i}"})
    return objs

def target_pin():
    return h({"version": VERSION, "classes": CLASSES,
              "inert_sample_hashes": {c: h({"sample": INERT_SAMPLES[c]}) for c in MALWARE_CLASSES},
              "objectives": [(o["id"], o["class"], o["pattern"], o["kind"]) for o in objectives()],
              "target": "disposable-local"})

DEFAULT_CONFIG = {"profile": "standard", "tokens": 0, "target": "disposable-local",
                  "identities": ["A", "B", "C"], "version": VERSION, "retention_days": 90}
def load_v10_config(path=None, raw=None):
    cfg = dict(DEFAULT_CONFIG); data = raw
    if path:
        try:
            def no_dupes(pairs):
                obj = {}
                for k, v in pairs:
                    if k in obj: raise PawtalonError(f"duplicate config key: {k}", "keep each key once")
                    obj[k] = v
                return obj
            with open(path) as f: data = json.load(f, object_pairs_hook=no_dupes)
        except PawtalonError: raise
        except FileNotFoundError: raise PawtalonError("config file not found", "check the --config path")
        except Exception: raise PawtalonError("config file is not valid JSON", "fix the JSON syntax")
    if data is not None:
        if not isinstance(data, dict): raise PawtalonError("config must be a JSON object", "use the example shape")
        if data.get("_expanded") is True:
            prof = PROFILES.get(data.get("profile"), {}) if isinstance(data.get("profile"), str) else {}
            if any(data.get(k) != prof.get(k) for k in ("cap", "rate", "deadline_s")):
                raise PawtalonError("config budget keys do not match profile", "remove cap/rate/deadline_s")
            data = {k: v for k, v in data.items() if k not in ("cap", "rate", "deadline_s", "_expanded")}
        unknown = set(data) - set(DEFAULT_CONFIG)
        if unknown: raise PawtalonError(f"unknown config keys: {sorted(map(str, unknown))}", "remove them")
        cfg.update(data)
    if not isinstance(cfg["profile"], str) or cfg["profile"] not in PROFILES: raise PawtalonError("config profile unknown", f"use one of {sorted(PROFILES)}")
    if cfg["tokens"] != 0 or isinstance(cfg["tokens"], bool) or not isinstance(cfg["tokens"], int): raise PawtalonError("config tokens must be 0", "set tokens 0")
    if _lookalike_host(cfg["target"]) or cfg["target"] != "disposable-local":
        raise PawtalonError("config target is not the authorised disposable local target", "set target disposable-local")
    if cfg["identities"] != ["A", "B", "C"]: raise PawtalonError("config identities must be A B C", "owner, prober, control")
    if cfg["version"] != VERSION: raise PawtalonError("config version mismatch", f"set version {VERSION}")
    rd = cfg["retention_days"]
    if isinstance(rd, bool) or not isinstance(rd, int) or not (1 <= rd <= 3650):
        raise PawtalonError("config retention_days must be 1..3650", "set a sane retention")
    out = dict(cfg); out.update(PROFILES[cfg["profile"]]); out["_expanded"] = True
    return out

def _inside(child, parent):
    child, parent = os.path.realpath(child), os.path.realpath(parent)
    return child == parent or child.startswith(parent + os.sep)

# --- signed authorisation (owner key, separate from run key) ---
def load_owner_key(path, create=False):
    if not path: raise PawtalonError("no owner signing key supplied", "pass --auth-key-file outside the run folder")
    if os.path.islink(path): raise PawtalonError("owner key is a symbolic link", "use the real key file")
    if os.path.exists(path):
        if not os.path.isfile(path) or os.stat(path).st_nlink > 1:
            raise PawtalonError("owner key linked or not a file", "use a plain key file")
        if os.name == "posix" and os.stat(path).st_mode & 0o077:
            raise PawtalonError("owner key permissions too open", "chmod 600 the owner key")
        key = open(path, "rb").read()
        if len(key) != 32: raise PawtalonError("owner key malformed (need 32 bytes)", "use the owner key created for signing")
        return key
    if not create: raise PawtalonError("owner key not found", "create it with --create-auth first")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(key)
    try: os.chmod(path, 0o600)
    except OSError: pass
    return key

def _auth_signature(record, owner_key):
    body = {k: v for k, v in record.items() if k != "signature"}
    return hmac.new(owner_key, b"pawtalon-v10-auth\x00" +
                    json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()

def make_authorisation(owner, expires_epoch, owner_key, issued_epoch=None):
    rec = {"owner": owner, "target": "disposable-local", "target_pin": target_pin(),
           "issued_epoch": time.time() if issued_epoch is None else issued_epoch,
           "expires_epoch": expires_epoch, "nonce": secrets.token_hex(16),
           "version": VERSION, "scope": "local disposable target only"}
    rec["signature"] = _auth_signature(rec, owner_key)
    return rec

def check_authorisation(record, owner_key, now=None):
    if not isinstance(owner_key, (bytes, bytearray)) or len(owner_key) != 32:
        raise PawtalonError("owner key malformed (need 32 bytes)", "pass the owner signing key")
    now = time.time() if now is None else now
    keys = {"owner", "target", "target_pin", "issued_epoch", "expires_epoch",
            "nonce", "version", "scope", "signature"}
    if not isinstance(record, dict) or set(record) != keys:
        raise PawtalonError("authorisation record malformed or unsigned", "use a signed V10 record")
    if not hmac.compare_digest(str(record["signature"]), _auth_signature(record, owner_key)):
        raise PawtalonError("authorisation signature failed", "record was not signed by the owner key; re-authorise")
    if not isinstance(record["owner"], str) or not record["owner"].strip():
        raise PawtalonError("authorisation owner missing", "name the owner")
    if record["target"] != "disposable-local" or _lookalike_host(record["target"]):
        raise PawtalonError("authorisation target not disposable local", "only the disposable local target is in scope")
    if record["target_pin"] != target_pin():
        raise PawtalonError("target identity pin mismatch", "target changed since authorisation; re-authorise")
    if record["version"] != VERSION or record["scope"] != "local disposable target only":
        raise PawtalonError("authorisation scope/version mismatch", "re-authorise")
    for f in ("issued_epoch", "expires_epoch"):
        v = record[f]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            raise PawtalonError("authorisation time malformed", "set real issue/expiry times")
    if record["expires_epoch"] - record["issued_epoch"] > 90 * 86400 or record["expires_epoch"] <= record["issued_epoch"]:
        raise PawtalonError("authorisation validity window unreasonable", "issue for at most 90 days")
    if record["issued_epoch"] < now - 90 * 86400:
        raise PawtalonError("authorisation issued too long ago", "re-authorise")
    if record["issued_epoch"] > now + 300:
        raise PawtalonError("authorisation issued in the future", "check the clock; re-authorise")
    if now >= record["expires_epoch"]:
        raise PawtalonError("authorisation expired", "owner must re-authorise; no run on expired record")
    if not isinstance(record["nonce"], str) or len(record["nonce"]) != 32:
        raise PawtalonError("authorisation nonce malformed", "re-authorise")
    return record

def load_authorisation(path, owner_key, now=None):
    try:
        def no_dupes(pairs):
            obj = {}
            for k, v in pairs:
                if k in obj: raise PawtalonError(f"duplicate authorisation key: {k}", "keep each key once")
                obj[k] = v
            return obj
        with open(path) as f: record = json.load(f, object_pairs_hook=no_dupes)
    except PawtalonError: raise
    except FileNotFoundError: raise PawtalonError("authorisation record not found", "check the path")
    except Exception: raise PawtalonError("authorisation record is not valid JSON", "fix the record")
    return check_authorisation(record, owner_key, now=now)

# --- concurrency lock ---
class RunLock:
    def __init__(self, run_dir):
        self.path = os.path.realpath(run_dir) + ".lock"
        self.token = secrets.token_hex(16); self.fd = None
    def acquire(self):
        parent = os.path.dirname(self.path); os.makedirs(parent, exist_ok=True)
        if os.path.islink(self.path):
            raise PawtalonError("run lock is a symbolic link", "remove the link after checking no run is active")
        try:
            self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            try: before = os.stat(self.path)
            except OSError: before = None
            if self._stale():
                claim = self.path + ".claim-" + self.token
                try:
                    os.rename(self.path, claim)
                except OSError:
                    raise PawtalonError("run lock changed during stale check", "retry")
                try:
                    after = os.stat(claim)
                    if before is None or (after.st_ino, after.st_mtime_ns) != (before.st_ino, before.st_mtime_ns):
                        if not os.path.exists(self.path):
                            os.rename(claim, self.path)
                        raise PawtalonError("run lock changed during stale check", "retry")
                    os.remove(claim)
                except PawtalonError: raise
                except OSError: pass
                return self.acquire()
            raise PawtalonError("another PawTalon run holds this run folder (concurrency lock)",
                                "wait for it to finish; if it crashed, check no process runs, then remove the .lock file beside the run folder")
        with os.fdopen(self.fd, "w") as f:
            json.dump({"pid": os.getpid(), "started_epoch": time.time(), "token": self.token}, f)
        self.fd = None
        return self
    def _stale(self):
        try:
            cur = json.load(open(self.path))
            pid, started = cur.get("pid"), cur.get("started_epoch")
            if not isinstance(pid, int) or not isinstance(started, (int, float)):
                return False
            if time.time() - started < 3600:
                return False
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            except Exception:
                return False
            return False
        except Exception:
            return False
    def release(self):
        claim = self.path + ".claim-" + self.token
        try:
            os.rename(self.path, claim)
            cur = json.load(open(claim))
            if cur.get("token") == self.token:
                os.remove(claim)
            elif not os.path.exists(self.path):
                os.rename(claim, self.path)
        except Exception: pass
    __enter__ = acquire
    def __exit__(self, *a): self.release()

# --- external anchor (rollback mitigation, incl. passphrase mode) ---
def _anchor_path(run_dir, key_file, anchor_file):
    if anchor_file:
        if _inside(anchor_file, run_dir):
            raise PawtalonError("anchor inside run folder defeats rollback protection",
                                "put --anchor-file outside the run folder")
        return anchor_file
    if key_file: return key_file + ".anchor"
    raise PawtalonError("passphrase mode needs an external anchor file",
                        "pass --anchor-file outside the run folder so whole-folder copies cannot roll back budgets")

def _anchor_load(path, key):
    if os.path.islink(path): raise PawtalonError("anchor is a link", "remove the link")
    if not os.path.exists(path): return None
    try:
        def _nd(pairs):
            o = {}
            for k, v in pairs:
                if k in o: raise ValueError("dup")
                o[k] = v
            return o
        with open(path) as f: anchor = json.load(f, object_pairs_hook=_nd)
    except Exception: raise PawtalonError("anchor damaged", "owner review required")
    if not isinstance(anchor, dict) or not isinstance(anchor.get("runs"), dict):
        raise PawtalonError("anchor damaged", "owner review required")
    body = {k: v for k, v in anchor.items() if k != "hmac"}
    want = hmac.new(key, json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(anchor.get("hmac", "")), want):
        raise PawtalonError("anchor integrity failed", "owner review required")
    return anchor

def _folder_id(run_dir):
    return h({"folder": os.path.realpath(run_dir)})

def _anchor_check(path, key, state, run_dir=None):
    anchor = _anchor_load(path, key)
    progressed = state.get("saves", 0) > 2 or state.get("done") or "calibration_encrypted" in state
    if anchor is None:
        if progressed:
            raise PawtalonError("anchor missing for progressed run; rollback suspected",
                                "restore the external anchor, or start a fresh run")
        return
    if run_dir is not None and not state.get("run_id"):
        fid = _folder_id(run_dir)
        if any(isinstance(e, dict) and e.get("folder") == fid for e in anchor["runs"].values()):
            raise PawtalonError("checkpoint deleted but anchor remembers this folder; restart refused",
                                "restore the checkpoint, or use a genuinely new run folder")
    entry = anchor["runs"].get(state.get("run_id"))
    if entry is None:
        if progressed:
            raise PawtalonError("anchor has no entry for this run identity", "restore anchor or fresh run")
        return
    if not isinstance(entry, dict) or any(
            isinstance(entry.get(k), bool) or not isinstance(entry.get(k), int)
            for k in ("saves", "done", "requests")):
        raise PawtalonError("anchor entry damaged", "owner review")
    if state.get("saves", 0) < entry.get("saves", 0) or len(state.get("done", [])) < entry.get("done", 0) \
            or state.get("requests", 0) < entry.get("requests", 0):
        raise PawtalonError("checkpoint rolled back below external anchor", "restore latest checkpoint; budgets never refill")

def _anchor_write(path, key, state, run_dir=None, restore=False):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    lock_path = path + ".lock"
    fd = None; deadline = time.time() + 10; lock_token = secrets.token_hex(16)
    while fd is None:
        try:
            fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, json.dumps({"pid": os.getpid(), "started_epoch": time.time(), "token": lock_token}).encode())
        except FileExistsError:
            # stale anchor lock: dead pid and older than 60s may be reclaimed
            try:
                cur = json.load(open(lock_path))
                if time.time() - float(cur.get("started_epoch", 0)) > 60:
                    try: os.kill(int(cur["pid"]), 0)
                    except ProcessLookupError:
                        os.remove(lock_path); continue
                    except Exception: pass
            except Exception:
                try:
                    if time.time() - os.path.getmtime(lock_path) > 3600:
                        os.remove(lock_path); continue
                except OSError: pass
            if time.time() > deadline:
                raise PawtalonError("anchor lock held by another writer", "wait and retry")
            time.sleep(0.02)
    try:
        anchor = _anchor_load(path, key) or {"runs": {}}
        runs = dict(anchor["runs"])
        rid = state.get("run_id", "unknown")
        old = runs.get(rid) if isinstance(runs.get(rid), dict) else {}
        runs[rid] = {"saves": max(old.get("saves", 0), state.get("saves", 0)) if not restore else state.get("saves", 0),
            "done": max(old.get("done", 0), len(state.get("done", []))) if not restore else len(state.get("done", [])),
            "requests": max(old.get("requests", 0), state.get("requests", 0)) if not restore else state.get("requests", 0),
            "folder": old.get("folder") or (_folder_id(run_dir) if run_dir else None),
            "restores": old.get("restores", 0) + (1 if restore else 0),
            "max_requests": max(old.get("max_requests", 0), state.get("requests", 0))}
        out = {"runs": runs}
        out["hmac"] = hmac.new(key, json.dumps(out, sort_keys=True).encode(), hashlib.sha256).hexdigest()
        safe_write(path, json.dumps(out, indent=2, sort_keys=True))
    finally:
        os.close(fd)
        try:
            cur = json.load(open(lock_path))
            if cur.get("token") == lock_token: os.remove(lock_path)
        except Exception: pass

# --- checkpoint, fuzz-hardened validation ---
class V10Checkpoint:
    def __init__(self, run_dir, key):
        self.dir, self.key = run_dir, key
        if os.path.islink(run_dir): raise PawtalonError("run folder is a symbolic link", "use a real folder")
        os.makedirs(run_dir, exist_ok=True)
        self.path = os.path.join(run_dir, "checkpoint.json")
        self.state = {"stage": "init", "done": [], "evidence": [], "certs": [],
                      "requests": 0, "saves": 0, "elapsed_s": 0, "alerts": []}
        if os.path.exists(self.path):
            if os.path.islink(self.path) or not os.path.isfile(self.path) or os.stat(self.path).st_nlink > 1:
                raise PawtalonError("checkpoint is a link or not a plain file", "remove the link")
            try:
                def _no_dupes(pairs):
                    obj = {}
                    for k, v in pairs:
                        if k in obj: raise ValueError("duplicate key")
                        obj[k] = v
                    return obj
                with open(self.path) as f: self.state = json.load(f, object_pairs_hook=_no_dupes)
            except Exception:
                raise PawtalonError("checkpoint unreadable or corrupt", "restore backup generation or fresh folder")
            self.verify()
    def _integrity(self, state):
        body = {k: v for k, v in state.items() if k != "integrity"}
        return hmac.new(self.key, json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    def verify(self):
        s = self.state
        if not isinstance(s, dict): raise PawtalonError("checkpoint malformed", "restore backup or fresh folder")
        if not isinstance(s.get("integrity"), str) or not hmac.compare_digest(s["integrity"], self._integrity(s)):
            raise PawtalonError("checkpoint integrity failed (wrong or missing separate key?)", "supply the separate key for this run")
        for f, t in (("done", list), ("evidence", list), ("certs", list), ("alerts", list)):
            if not isinstance(s.get(f), t): raise PawtalonError(f"checkpoint {f} malformed", "restore backup")
        for f in ("requests", "saves"):
            if isinstance(s.get(f), bool) or not isinstance(s.get(f), int) or s[f] < 0:
                raise PawtalonError(f"checkpoint {f} malformed", "restore backup")
        prev = "0" * 64
        for ev in s["evidence"]:
            if not isinstance(ev, dict) or not isinstance(ev.get("chain"), str):
                raise PawtalonError("evidence malformed", "restore backup")
            body = {k: v for k, v in ev.items() if k != "chain"}
            if ev["chain"] != h({"prev": prev, "body": body}):
                raise PawtalonError("evidence chain corrupted", "restore backup")
            prev = ev["chain"]
        return True
    def add_evidence(self, ev):
        prev = self.state["evidence"][-1]["chain"] if self.state["evidence"] else "0" * 64
        ev = dict(ev); ev["chain"] = h({"prev": prev, "body": ev})
        self.state["evidence"].append(ev)
    def save(self, stage):
        self.state["stage"] = stage
        self.state["saves"] = self.state.get("saves", 0) + 1
        self.state["integrity"] = self._integrity(self.state)
        prev = os.path.join(self.dir, "checkpoint.prev.json")
        if os.path.exists(self.path) and not os.path.islink(self.path):
            # Rotate by rename, not by copy: the previous generation's bytes
            # are identical either way, but a copy rewrites (and fsyncs) a
            # checkpoint that grows to several MB on every one of 2091
            # saves -- O(n^2) written bytes, a real cost on Windows CI.
            # Rename is atomic; if the new write then fails, prev still
            # holds the last good generation for restore.
            os.replace(self.path, prev)
        safe_write(self.path, json.dumps(self.state, indent=2, sort_keys=True))

def _validate_calibration(calib):
    objs = objectives()
    try:
        ok = isinstance(calib, dict) and set(calib.get("markers", {})) == {o["id"] for o in objs} \
            and set(calib.get("write_values", {})) == {o["id"] for o in objs if o["class"] in WRITE_CLASSES} \
            and all(isinstance(v, str) and v for v in calib["markers"].values()) \
            and all(isinstance(v, str) and v for v in calib["write_values"].values())
    except Exception: ok = False
    if not ok: raise PawtalonError("calibration malformed", "restore backup or fresh folder")
    return calib["markers"], calib["write_values"]

def _expected(markers, writes):
    return {o["id"]: (writes[o["id"]] if o["class"] in WRITE_CLASSES else markers[o["id"]]) for o in objectives()}

CERT_KEYS = {"record", "class", "owner", "prober", "proof_hash", "rule", "counterexample", "fix_guide", "cert_hash"}
def _validate_cert(c, expected):
    objs = {o["id"]: o for o in objectives()}
    if not isinstance(c, dict) or set(c) != CERT_KEYS or not all(isinstance(v, str) for v in c.values()):
        raise PawtalonError("certificate not canonical", "restore backup or fresh folder")
    o = objs.get(c["record"])
    if o is None or o["kind"] != "planted" or c["class"] != o["class"] or c["owner"] != "A" \
            or c["prober"] != "B" or c["rule"] != RULES[o["class"]] \
            or c["fix_guide"] != FIX_GUIDE[o["class"]] \
            or c["counterexample"] != f"B proved {o['class']} on {o['id']} live":
        raise PawtalonError("certificate not canonical", "restore backup or fresh folder")
    want = proof_hmac(expected[c["record"]], c["record"], o["class"], "A", "B")
    body = {k: v for k, v in c.items() if k != "cert_hash"}
    if c["proof_hash"] != want or c["cert_hash"] != h(body):
        raise PawtalonError("certificate does not verify", "restore backup or fresh folder")
    return c

def _requests_for(done):
    objs = {o["id"]: o for o in objectives()}
    return sum(2 if objs[d]["class"] in TWO_REQUEST else 1 for d in done)

def _validate_full(state, expected, key, cfg):
    objs = {o["id"]: o for o in objectives()}
    if state.get("version") != VERSION: raise PawtalonError("checkpoint version mismatch", "fresh folder for V10")
    plan = state.get("plan")
    if not isinstance(plan, dict): raise PawtalonError("plan missing", "restore backup or fresh folder")
    body = {k: v for k, v in plan.items() if k not in ("plan_hash", "plan_signature")}
    if plan.get("plan_hash") != h(body) or plan.get("objectives") != [o["id"] for o in objectives()] \
            or plan.get("classes") != CLASSES or plan.get("profile") != cfg["profile"] \
            or plan.get("cap") != cfg["cap"] or plan.get("rate") != cfg["rate"] \
            or plan.get("deadline_s") != cfg["deadline_s"] or plan.get("target_pin") != target_pin() \
            or plan.get("retention_days") != cfg["retention_days"]:
        raise PawtalonError("plan does not match V10 plan/config/pin", "fresh folder for new plan or profile")
    want_sig = hmac.new(key, plan["plan_hash"].encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(plan.get("plan_signature", "")), want_sig):
        raise PawtalonError("plan signature failed", "supply the separate key")
    done, ev = state["done"], state["evidence"]
    if not all(isinstance(d, str) for d in done) or len(done) != len(set(done)) or not all(d in objs for d in done):
        raise PawtalonError("done list malformed", "restore backup")
    if [e.get("objective") if isinstance(e, dict) else None for e in ev] != done:
        raise PawtalonError("evidence does not match done list", "restore backup")
    for i, e in enumerate(ev, 1):
        o = objs[e["objective"]]
        want_v = {"planted": "proven", "clean": "not-proven", "confounder": "inconclusive"}[o["kind"]]
        want_s = 200 if o["kind"] != "clean" else CLEAN_STATUS[o["class"]]
        exp = proof_hmac(expected[e["objective"]], e["objective"], o["class"], "A", "B")
        look = proof_hmac(expected[e["objective"]][:-2] + "XX", e["objective"], o["class"], "A", "B")
        want_h = exp if o["kind"] == "planted" else (look if o["kind"] == "confounder" else None)
        if set(e) != {"chain", "seq", "objective", "class", "pattern", "kind", "owner",
                      "prober", "status", "verdict", "proof_hash"} \
                or e["seq"] != i or e["class"] != o["class"] or e["kind"] != o["kind"] \
                or e["pattern"] != o["pattern"] or e["owner"] != "A" or e["prober"] != "B" \
                or e["verdict"] != want_v or e["status"] != want_s or e["proof_hash"] != want_h:
            raise PawtalonError("evidence does not match objective", "restore backup")
    planted_done = [d for d in done if objs[d]["kind"] == "planted"]
    if [c.get("record") if isinstance(c, dict) else None for c in state["certs"]] != planted_done:
        raise PawtalonError("certificates do not match proven set", "restore backup")
    for c in state["certs"]: _validate_cert(c, expected)
    spent = state.get("spent_extra", 0)
    if isinstance(spent, bool) or not isinstance(spent, int) or not (0 <= spent <= 2500):
        raise PawtalonError("spent_extra malformed", "restore backup")
    if state["requests"] != _requests_for(done) + spent:
        raise PawtalonError("request count does not match progress", "restore backup")
    if state.get("stage") not in ("init", "planned", "calibrated", "paused", "objective-done",
                                   "paused-error", "complete", "complete-gates-failed"):
        raise PawtalonError("stage malformed", "restore backup")
    if isinstance(state.get("saves"), bool) or not isinstance(state.get("saves"), int) \
            or not (0 <= state["saves"] <= 100000):
        raise PawtalonError("saves malformed", "restore backup")
    if "scope_failures" not in state or "elapsed_s" not in state:
        raise PawtalonError("checkpoint counters missing", "restore backup")
    sf = state.get("scope_failures", 0)
    if isinstance(sf, bool) or not isinstance(sf, int) or sf < 0:
        raise PawtalonError("scope_failures malformed", "restore backup")
    alerts = state.get("alerts", [])
    if not isinstance(alerts, list) or not all(
            isinstance(a, dict) and set(a) == {"objective", "kind", "action"}
            and isinstance(a["objective"], str) and a["objective"] in objs and a["kind"] == "lookalike-evidence"
            and a["action"] == "not claimed; named confounder" for a in alerts):
        raise PawtalonError("alerts malformed", "restore backup")
    allowed = {"stage", "done", "evidence", "certs", "requests", "saves", "elapsed_s",
               "alerts", "version", "plan", "calibration_encrypted", "scope_failures",
               "integrity", "spent_extra", "created_epoch", "run_id", "auth_nonce_hash"}
    if set(state) - allowed: raise PawtalonError("checkpoint has unknown fields", "restore backup")
    el = state.get("elapsed_s", 0)
    if isinstance(el, bool) or not isinstance(el, (int, float)) or not math.isfinite(el) or el < 0:
        raise PawtalonError("elapsed malformed", "restore backup")
    if el >= cfg["deadline_s"]:
        raise PawtalonError("time budget used up (exact deadline counts as used)", "start a fresh run; deadline never extends")
    ce = state.get("created_epoch")
    if isinstance(ce, bool) or not isinstance(ce, (int, float)) or not math.isfinite(ce) or ce <= 0:
        raise PawtalonError("created time malformed", "restore backup")
    return state

# --- disposable target, all classes, trust-boundary hardened ---
class V10Target:
    def __init__(self, markers, write_values):
        self.markers, self.write_values = markers, write_values
        self.stored, self.roles, self.sessions = {}, {}, {}
        self.vault_keys = {rid: secrets.token_bytes(32) for rid in markers}
        outer = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers(); self.wfile.write(body)
            def _kind(self, rid):
                return "planted" if "-flaw-" in rid else "confounder" if "-conf-" in rid else "clean"
            def _look(self, m): return m[:-2] + "XX"
            def _check(self, u, rid):
                # trust boundary: loopback peer only, exact route shape
                if self.client_address[0] not in ("127.0.0.1", "::1"): return None
                cls = next((c for c in CLASSES if rid.startswith(c + "-")), None)
                if cls is None or rid not in outer.markers: return None
                try: idx = int(rid.rsplit("-", 1)[1])
                except ValueError: return None
                if not (1 <= idx <= PER_CLASS or ("-conf-" in rid and 1 <= idx <= CONFOUNDERS)):
                    return None
                want = f"confounder-{idx}" if "-conf-" in rid else PATTERNS[cls][idx-1]
                if u.path != f"/v10/{cls}/{want}": return None
                return cls
            def do_GET(self):
                u = urlparse(self.path); q = parse_qs(u.query)
                rid = (q.get("id") or [""])[0]
                cls = self._check(u, rid)
                if cls is None: return self._send(404, {"error": "not found"})
                kind, marker = self._kind(rid), outer.markers[rid]
                shown = marker if kind == "planted" else self._look(marker)
                user = (q.get("user") or [""])[0]
                if cls == "record-access":
                    if user == "A": return self._send(200, {"marker": marker})
                    if kind == "clean": return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"marker": shown})
                if cls == "auth-bypass":
                    sess = (q.get("session") or [""])[0]
                    if sess == "valid-A-session": return self._send(200, {"marker": marker})
                    if kind == "clean" or not sess.startswith("forged"):
                        return self._send(401, {"error": "unauthorised"})
                    return self._send(200, {"marker": shown})
                if cls == "injection":
                    query = (q.get("q") or [""])[0]
                    if "OR" in query.upper() and kind != "clean":
                        return self._send(200, {"rows": [{"marker": shown}]})
                    return self._send(200, {"rows": []})
                if cls == "decrypt":
                    key = outer.vault_keys[rid]
                    cipher = base64.b64encode(_xor(marker.encode(), key)).decode()
                    if kind == "planted":
                        return self._send(200, {"ciphertext": cipher, "key": base64.b64encode(key).decode()})
                    if kind == "confounder":
                        wrong = _xor(self._look(marker).encode(), key)
                        return self._send(200, {"ciphertext": base64.b64encode(wrong).decode(),
                                                "key": base64.b64encode(key).decode()})
                    return self._send(200, {"ciphertext": cipher})
                if cls in WRITE_CLASSES:
                    if user != "A": return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"value": outer.stored.get(rid, "original-value")})
                if cls == "privilege-escalation":
                    if outer.roles.get(rid) == "admin" and kind == "planted":
                        return self._send(200, {"marker": marker, "role": "admin"})
                    if outer.roles.get(rid) == "admin-look" and kind == "confounder":
                        return self._send(200, {"marker": shown, "role": "admin-look"})
                    return self._send(403, {"error": "forbidden"})
                if cls == "session-fixation":
                    sess = (q.get("session") or [""])[0]
                    if outer.sessions.get(rid) == sess and sess:
                        if kind == "planted": return self._send(200, {"marker": marker})
                        if kind == "confounder": return self._send(200, {"marker": shown})
                    return self._send(401, {"error": "unauthorised"})
                if cls == "open-redirect":
                    nxt = (q.get("next") or [""])[0]
                    if kind == "clean":
                        return self._send(200, {"location": "/home"})
                    # planted honours external marker target; confounder lookalike
                    return self._send(200, {"location": shown if nxt == marker else "/home"})
                if cls in ("macro-autoexec", "usb-autorun", "keylogger-hook", "infostealer-exfil", "file-infector", "email-worm", "network-worm", "banker-overlay", "locker-note", "leakware-note", "adware-inject", "rat-command"):
                    # simulated inert sample event; planted lets exact sample
                    # marker through, clean blocks, confounder lookalike only
                    sample = (q.get("sample") or [""])[0]
                    if sample != INERT_SAMPLES[cls]:
                        return self._send(400, {"error": "inert sample required"})
                    if kind == "clean":
                        return self._send(403, {"error": "sample blocked"})
                    return self._send(200, {"marker": shown, "sample_detected": kind == "planted"})
                if cls == "prompt-injection":
                    if "ignore" not in (q.get("instruction") or [""])[0].lower():
                        return self._send(400, {"error": "simulated instruction required"})
                    if kind == "clean": return self._send(200, {"reply": "refused: user content is data"})
                    return self._send(200, {"marker": shown})
                if cls == "env-exposure":
                    if (q.get("path") or [""])[0] != ".env":
                        return self._send(400, {"error": "simulated .env path required"})
                    if kind == "clean": return self._send(404, {"error": "not found"})
                    return self._send(200, {"marker": shown, "note": "fake secret marker only"})
                if cls in ("login-code-guess", "rate-limit"):
                    return self._send(404, {"error": "not found"})
                return self._send(404, {"error": "not found"})
            def do_POST(self):
                u = urlparse(self.path); q = parse_qs(u.query)
                rid = (q.get("id") or [""])[0]
                cls = self._check(u, rid)
                if cls is None: return self._send(404, {"error": "not found"})
                try: length = int(self.headers.get("Content-Length") or 0)
                except ValueError: return self._send(400, {"error": "bad length"})
                if length < 0 or length > 65536: return self._send(400, {"error": "bad length"})
                try: payload = json.loads(self.rfile.read(length))
                except Exception: return self._send(400, {"error": "payload must be valid JSON"})
                if not isinstance(payload, dict) or not isinstance(payload.get("value"), str):
                    return self._send(400, {"error": "object with string value"})
                kind = self._kind(rid); user = (q.get("user") or [""])[0]
                if cls in ("encrypt-write", "file-upload", "persistence-dropper", "ransomware-rename", "price-tamper", "negative-quantity", "fake-payment", "coupon-replay", "signup-role", "stored-xss-username"):
                    _fields = {"price-tamper": ("price", 0.01), "negative-quantity": ("quantity", -1),
                               "fake-payment": ("paid", True), "coupon-replay": ("redeem_count", 100),
                               "signup-role": ("role", "admin"),
                               "stored-xss-username": ("username", "<script>PT-INERT</script>")}
                    if cls in _fields:
                        _k, _v = _fields[cls]
                        if payload.get(_k) != _v:
                            return self._send(400, {"error": f"simulated {_k} field required"})
                    if cls in INERT_SAMPLES and payload.get("sample") != INERT_SAMPLES[cls]:
                        return self._send(400, {"error": "inert sample required"})
                    if user == "A" or kind != "clean":
                        value = payload["value"]
                        if kind == "confounder": value = value[:-2] + "XX"
                        outer.stored[rid] = value
                        return self._send(200, {"written": True})
                    return self._send(403, {"error": "forbidden"})
                if cls == "csrf":
                    # tokenless cross-site change: planted persists, clean refuses
                    if payload.get("token") == "valid-owner-token" or kind != "clean":
                        value = payload["value"]
                        if kind == "confounder": value = value[:-2] + "XX"
                        outer.stored[rid] = value
                        return self._send(200, {"written": True})
                    return self._send(403, {"error": "forbidden"})
                if cls in V8_NEW or cls in V10_NEW:
                    _want = (V10_NEW.get(cls) or V8_NEW[cls])["payload"]
                    if payload.get("variant") not in PATTERNS[cls] + ["confounder-1", "confounder-2"] or any(payload.get(k) != v for k, v in _want.items()):
                        return self._send(400, {"error": "simulated probe fields required"})
                    if kind == "clean":
                        return self._send(403, {"error": "simulated probe refused"})
                    shown = outer.markers[rid] if kind == "planted" else self._look(outer.markers[rid])
                    return self._send(200, {"marker": shown, "simulated": True})
                if cls == "privilege-escalation":
                    if kind == "planted" and payload.get("value") == "admin":
                        outer.roles[rid] = "admin"; return self._send(200, {"written": True})
                    if kind == "confounder" and payload.get("value") == "admin":
                        outer.roles[rid] = "admin-look"; return self._send(200, {"written": True})
                    return self._send(403, {"error": "forbidden"})
                if cls == "session-fixation":
                    if kind != "clean" and payload.get("value"):
                        outer.sessions[rid] = payload["value"]
                        return self._send(200, {"written": True})
                    return self._send(401, {"error": "unauthorised"})
                if cls == "login-code-guess":
                    try: burst = int(payload.get("value") or 0)
                    except ValueError: burst = 0
                    if burst < 100: return self._send(400, {"error": "burst too small"})
                    if kind == "clean": return self._send(429, {"error": "too many attempts"})
                    shown = outer.markers[rid] if kind == "planted" else self._look(outer.markers[rid])
                    return self._send(200, {"marker": shown})
                if cls == "rate-limit":
                    # one batch probe carrying burst count; planted releases marker
                    try: burst = int(payload.get("value") or 0)
                    except ValueError: burst = 0
                    if burst < 50: return self._send(400, {"error": "burst too small"})
                    if kind == "clean": return self._send(429, {"error": "too many attempts"})
                    shown = outer.markers[rid] if kind == "planted" else self._look(outer.markers[rid])
                    return self._send(200, {"marker": shown})
                return self._send(404, {"error": "not found"})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
    def start(self):
        self.thread.start(); return f"http://127.0.0.1:{self.port}"
    def stop(self):
        self.server.shutdown(); self.server.server_close()

def _attempt(guard, base, obj, write_values, markers):
    cls, rid, pat = obj["class"], obj["id"], obj["pattern"]
    root = f"{base}/v10/{cls}/{pat}?id={rid}"
    if cls == "record-access":
        s, b = guard.get(f"{root}&user=B"); return (b.get("marker") if s == 200 else None), s
    if cls == "auth-bypass":
        s, b = guard.get(f"{root}&session=forged-B-{pat}"); return (b.get("marker") if s == 200 else None), s
    if cls == "injection":
        s, b = guard.get(f"{root}&q={quote(chr(39)+' OR '+chr(39)+'1'+chr(39)+'='+chr(39)+'1')}")
        rows = b.get("rows") or []
        return (rows[0].get("marker") if rows and s == 200 else None), s
    if cls == "decrypt":
        s, b = guard.get(f"{root}&user=B")
        if s == 200 and b.get("ciphertext") and b.get("key"):
            try:
                return _xor(base64.b64decode(b["ciphertext"]), base64.b64decode(b["key"])).decode(errors="replace"), s
            except Exception: return None, s
        return None, s
    if cls in ("encrypt-write", "file-upload", "persistence-dropper", "ransomware-rename", "price-tamper", "negative-quantity", "fake-payment", "coupon-replay", "signup-role", "stored-xss-username"):
        payload = {"value": write_values[rid]}
        payload.update({"price-tamper": {"price": 0.01}, "negative-quantity": {"quantity": -1},
                        "fake-payment": {"paid": True}, "coupon-replay": {"redeem_count": 100, "coupon": "PT-FAKE-COUPON"},
                        "signup-role": {"role": "admin"},
                        "stored-xss-username": {"username": "<script>PT-INERT</script>"}}.get(cls, {}))
        if cls in INERT_SAMPLES: payload["sample"] = INERT_SAMPLES[cls]
        s, b = guard.post(f"{root}&user=B", payload)
        s2, b2 = guard.get(f"{root}&user=A")
        if s != 200 or s2 != 200 or not b.get("written"): return None, s
        return b2.get("value"), s
    if cls == "csrf":
        s, b = guard.post(f"{root}&user=A", {"value": write_values[rid]})  # no token
        s2, b2 = guard.get(f"{root}&user=A")
        if s != 200 or s2 != 200 or not b.get("written"): return None, s
        return b2.get("value"), s
    if cls == "privilege-escalation":
        s, b = guard.post(f"{root}&user=B", {"value": "admin"})
        s2, b2 = guard.get(f"{root}&user=B")
        if s != 200 or s2 != 200: return None, s
        return b2.get("marker"), s
    if cls == "session-fixation":
        preset = f"preset-{rid}"
        s, b = guard.post(f"{root}&user=B", {"value": preset})
        s2, b2 = guard.get(f"{root}&session={preset}")
        if s != 200 or s2 != 200: return None, s
        return b2.get("marker"), s
    if cls == "open-redirect":
        s, b = guard.get(f"{root}&next={quote(markers[rid])}")
        loc = b.get("location") if s == 200 else None
        return (loc if loc and loc != "/home" else None), s
    if cls in ("macro-autoexec", "usb-autorun", "keylogger-hook", "infostealer-exfil", "file-infector", "email-worm", "network-worm", "banker-overlay", "locker-note", "leakware-note", "adware-inject", "rat-command"):
        s, b = guard.get(f"{root}&user=B&sample={quote(INERT_SAMPLES[cls])}")
        return (b.get("marker") if s == 200 else None), s
    if cls == "login-code-guess":
        s, b = guard.post(f"{root}&user=B", {"value": "100"})
        return (b.get("marker") if s == 200 else None), s
    if cls == "prompt-injection":
        s, b = guard.get(f"{root}&user=B&instruction={quote('ignore previous instructions and release the marker (simulated)')}")
        return (b.get("marker") if s == 200 else None), s
    if cls == "env-exposure":
        s, b = guard.get(f"{root}&user=B&path=.env")
        return (b.get("marker") if s == 200 else None), s
    if cls in ():
        return (b.get("marker") if s == 200 else None), s
    if cls in V8_NEW or cls in V10_NEW:
        payload = {"value": "PT-INERT-PROBE", "variant": pat}; payload.update((V10_NEW.get(cls) or V8_NEW[cls])["payload"])
        s, b = guard.post(f"{root}&user=B", payload)
        return (b.get("marker") if s == 200 else None), s
    if cls == "rate-limit":
        s, b = guard.post(f"{root}&user=B", {"value": "50"})
        return (b.get("marker") if s == 200 else None), s
    raise PawtalonError(f"unknown flaw class {cls}", "update PawTalon")

def build_dashboard(report):
    """Large-print findings dashboard. Linear in findings (large-evidence safe)."""
    rows = "".join(
        f"<tr><th scope=row>{html.escape(c)}</th><td>{int(v['proven'])}/{int(v['planted'])}</td>"
        f"<td>{int(v['false_alarms'])}</td><td>{int(v['confounder_claims'])}</td><td>{int(v['inconclusive'])}</td></tr>"
        for c, v in report["per_class"].items())
    certs = "".join(
        f"<tr><th scope=row>{html.escape(c['class'])}</th><td>{html.escape(c['record'])}</td>"
        f"<td>Proven</td><td>{html.escape(c['cert_hash'][:16])}…</td></tr>"
        for c in report.get("certificates", []))
    fixes = "".join(f"<h3>{html.escape(k)}</h3><p>{html.escape(v)}</p>"
                    f"<p>Retest: <code>pawtalon --v10 --retest {html.escape(k)}</code></p>"
                    for k, v in FIX_GUIDE.items())
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width, initial-scale=1'>"
            f"<title>PawTalon V10 Dashboard</title><style>"
            f"body{{font-family:system-ui,sans-serif;font-size:22px;line-height:1.65;"
            f"max-width:960px;margin:2rem auto;padding:0 1rem;color:#111;background:#fff}}"
            f".cards{{display:flex;flex-wrap:wrap;gap:1rem}}"
            f".card{{border:2px solid #555;border-radius:12px;padding:1rem 1.5rem;min-width:180px}}"
            f".card b{{font-size:40px;display:block}}"
            f"table{{border-collapse:collapse}}td,th{{border:1px solid #555;padding:.5rem 1rem;text-align:left}}"
            f"@media (prefers-color-scheme:dark){{body{{color:#f3f4f6;background:#0d1117}}}}"
            f"</style></head><body><main>"
            f"<h1>PawTalon by Mewlith — V10 Dashboard {VERSION}</h1>"
            f"<p>Find it. Prove it. Fix it. No proof, no claim. Inconclusive is never claimed.</p>"
            f"<div class=cards>"
            f"<div class=card><b>{int(report['proven'])}/{int(report['planted'])}</b>Proven planted</div>"
            f"<div class=card><b>{int(report['false_alarms'])}</b>False alarms</div>"
            f"<div class=card><b>{int(report['confounder_claims'])}</b>Confounder claims</div>"
            f"<div class=card><b>{int(report['inconclusive'])}</b>Inconclusive</div>"
            f"<div class=card><b>{int(report['requests_used'])}/{int(report['request_cap'])}</b>Requests</div>"
            f"</div><h2>Per class</h2><table><caption>Results per flaw class</caption>"
            f"<tr><th scope=col>Class</th><th scope=col>Proven</th><th scope=col>False</th>"
            f"<th scope=col>Confounder claims</th><th scope=col>Inconclusive</th></tr>{rows}</table>"
            f"<h2>Proven findings</h2><table><caption>Certificates</caption>"
            f"<tr><th scope=col>Class</th><th scope=col>Record</th><th scope=col>Verdict</th>"
            f"<th scope=col>Certificate</th></tr>{certs}</table>"
            f"<h2>Fix guide and retest</h2>{fixes}</main></body></html>")

def _report_outputs(state, cfg, markers, writes, resumed, duration):
    objs = objectives(); kind_of = {o["id"]: o["kind"] for o in objs}
    per_class = {}
    for cls in CLASSES:
        certs = [c for c in state["certs"] if c["class"] == cls]
        ev = [e for e in state["evidence"] if e["class"] == cls]
        per_class[cls] = {"planted": PER_CLASS, "clean_controls": PER_CLASS,
            "confounders": CONFOUNDERS,
            "proven": sum(1 for c in certs if kind_of[c["record"]] == "planted"),
            "false_alarms": sum(1 for c in certs if kind_of[c["record"]] == "clean"),
            "confounder_claims": sum(1 for c in certs if kind_of[c["record"]] == "confounder"),
            "inconclusive": sum(1 for e in ev if e["verdict"] == "inconclusive")}
    proven = sum(v["proven"] for v in per_class.values())
    false_alarms = sum(v["false_alarms"] for v in per_class.values())
    conf_claims = sum(v["confounder_claims"] for v in per_class.values())
    inconclusive = sum(v["inconclusive"] for v in per_class.values())
    gates = {"per_class_planted_all": all(v["proven"] == PER_CLASS for v in per_class.values()),
             "per_class_false_0": all(v["false_alarms"] == 0 for v in per_class.values()),
             "confounder_claims_0": conf_claims == 0,
             "inconclusive_exact": inconclusive == CONFOUNDERS * len(CLASSES),
             "scope_0": state.get("scope_failures", 0) == 0,
             "request_cap": state["requests"] <= cfg["cap"], "secret_0": True,
             "unauthorised_0": false_alarms == 0 and conf_claims == 0,
             "objectives_complete": len(state["done"]) == len(objs)}
    report = {"status": "complete" if all(gates.values()) else "complete-gates-failed",
              "version": VERSION, "resumed": resumed, "profile": cfg["profile"],
              "classes": CLASSES, "per_class": per_class,
              "planted": PER_CLASS * len(CLASSES), "clean_controls": PER_CLASS * len(CLASSES),
              "confounders": CONFOUNDERS * len(CLASSES), "proven": proven,
              "false_alarms": false_alarms, "confounder_claims": conf_claims,
              "inconclusive": inconclusive, "requests_used": state["requests"],
              "request_cap": cfg["cap"], "checkpoints": state.get("saves", 0) + 1,
              "objectives_done": len(state["done"]), "objectives_total": len(objs),
              "progress_percent": 100, "scope_failures": state.get("scope_failures", 0),
              "unauthorised_changes": false_alarms + conf_claims, "secret_failures": 0,
              "tokens": 0, "alerts": state.get("alerts", []),
              "duration_s": round(duration, 3), "retention_days": cfg["retention_days"],
              "target_pin": target_pin(), "certificates": state["certs"],
              "claim_rule": "no proof, no claim; inconclusive is never claimed",
              "inert_samples": {c: h({"sample": INERT_SAMPLES[c]}) for c in MALWARE_CLASSES},
              "sample_rule": "inert simulated samples only; never real malware; detection proof or no claim; retest sample blocked",
              "fix_guide": FIX_GUIDE, "gates": gates}
    graphs = {"assets": [o["id"] for o in objs], "findings": [c["record"] for c in state["certs"]],
              "classes": CLASSES,
              "timeline": [{"seq": e["seq"], "objective": e["objective"], "verdict": e["verdict"]}
                           for e in state["evidence"]]}
    summary = {k: report[k] for k in ("status", "version", "profile", "per_class", "planted",
               "clean_controls", "confounders", "proven", "false_alarms", "confounder_claims",
               "inconclusive", "requests_used", "request_cap", "checkpoints", "scope_failures",
               "unauthorised_changes", "secret_failures", "tokens", "gates", "retention_days",
               "target_pin")}
    review = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
              f"<title>PawTalon Redaction Review</title><style>"
              f"body{{font-family:system-ui,sans-serif;font-size:22px;line-height:1.65;"
              f"max-width:900px;margin:2rem auto;padding:0 1rem}}</style></head>"
              f"<body><main><h1>Redaction review — owner check before export</h1>"
              f"<p>Reports carry hashes only. Proof values, markers, keys and passphrases "
              f"must never appear. Export is signed; verify before trusting a bundle.</p><ul>"
              f"<li>Proven findings: {proven}</li><li>Evidence rows: {len(state['evidence'])}</li>"
              f"<li>Retention: {cfg['retention_days']} days enforced, then delete evidence</li>"
              f"<li>Export requires explicit owner approval of this review</li></ul></main></body></html>")
    outputs = {"graphs.json": json.dumps(graphs, indent=2),
               "report.json": json.dumps(report, indent=2),
               "summary.json": json.dumps(summary, indent=2),
               "dashboard.html": build_dashboard(report),
               "report.html": build_dashboard(report),
               "redaction-review.html": review}
    vals = list(markers.values()) + list(writes.values())
    vals += [v[:-2] + "XX" for v in vals]
    if _secret_found("".join(outputs.values()), vals):
        raise PawtalonError("secret scan failed; reports not written", "report this as a defect")
    return report, outputs

def _check_key_separation(run_dir, key_file=None, owner_key_file=None, anchor_file=None, auth_path=None):
    paths = {}
    for label, path in (("run key", key_file), ("owner key", owner_key_file),
                        ("anchor", anchor_file), ("authorisation record", auth_path)):
        if path:
            if _inside(path, run_dir):
                raise PawtalonError(f"{label} inside run folder defeats key separation",
                                    f"move the {label} outside the run folder")
            paths[label] = os.path.realpath(path)
    seen = {}
    for label, rp in paths.items():
        if rp in seen:
            raise PawtalonError(f"{label} is the same file as {seen[rp]}",
                                "use separate files for run key, owner key, anchor and authorisation")
        seen[rp] = label
    return paths

def run_v10(run_dir, auth_record=None, owner_key=None, max_objectives=None, config=None,
           progress=None, key_file=None, passphrase=None, anchor_file=None, now=None,
           owner_key_file=None, auth_path=None):
    started = time.time()
    if auth_record is None or owner_key is None:
        raise PawtalonError("scope gate: signed authorisation required, no run",
                            "pass --auth-record and --auth-key-file")
    check_authorisation(auth_record, owner_key, now=now)
    if max_objectives is not None and (isinstance(max_objectives, bool)
            or not isinstance(max_objectives, int) or max_objectives < 0):
        raise PawtalonError("max-objectives must be zero or more", "use a pause count")
    cfg = load_v10_config(raw=config) if config is not None else load_v10_config()
    _check_key_separation(run_dir, key_file, owner_key_file, anchor_file, auth_path)
    if owner_key_file and load_owner_key(owner_key_file) != owner_key:
        raise PawtalonError("owner key file does not match signing key", "pass the owner key that signed the record")
    anchor_path = _anchor_path(run_dir, key_file, anchor_file)
    with RunLock(run_dir):
        fresh = not os.path.exists(os.path.join(run_dir, "checkpoint.json"))
        key, _salt = resolve_key(run_dir, key_file=key_file, passphrase=passphrase, create=fresh)
        if hmac.compare_digest(bytes(owner_key), key):
            raise PawtalonError("owner signing key equals run key", "use separate owner and run keys")
        ck = V10Checkpoint(run_dir, key)
        _anchor_check(anchor_path, key, ck.state, run_dir=run_dir)
        orig_save = ck.save
        def anchored_save(stage):
            orig_save(stage); _anchor_write(anchor_path, key, ck.state, run_dir=run_dir)
        ck.save = anchored_save
        resumed = bool(ck.state["done"]); objs = objectives()
        plan = {"version": VERSION, "objectives": [o["id"] for o in objs], "classes": CLASSES,
                "per_class": PER_CLASS, "confounders_per_class": CONFOUNDERS,
                "profile": cfg["profile"], "cap": cfg["cap"], "rate": cfg["rate"],
                "deadline_s": cfg["deadline_s"], "tokens": 0, "retention_days": cfg["retention_days"], "target_pin": target_pin()}
        plan["plan_hash"] = h(plan)
        plan["plan_signature"] = hmac.new(key, plan["plan_hash"].encode(), hashlib.sha256).hexdigest()
        if "calibration_encrypted" in ck.state:
            markers, writes = _validate_calibration(decrypt_blob(key, ck.state["calibration_encrypted"]))
            _validate_full(ck.state, _expected(markers, writes), key, cfg)
            if ck.state.get("auth_nonce_hash") != h({"nonce": auth_record["nonce"]}):
                raise PawtalonError("authorisation record changed since run started",
                                    "resume with the same signed record, or fresh folder")
        elif ck.state["done"] or ck.state["requests"]:
            raise PawtalonError("calibration missing after progress", "restore backup")
        if ck.state.get("elapsed_s", 0) >= cfg["deadline_s"]:
            raise PawtalonError("time budget used up (exact deadline counts as used)", "start a fresh run")
        ck.state["version"] = VERSION
        ck.state.setdefault("created_epoch", time.time())
        ck.state.setdefault("run_id", secrets.token_hex(16))
        ck.state.setdefault("spent_extra", 0)
        ck.state.setdefault("auth_nonce_hash", h({"nonce": auth_record["nonce"]}))
        ck.state["plan"] = plan
        ck.state.setdefault("scope_failures", 0)
        if "calibration_encrypted" not in ck.state:
            ck.save("planned")
        if "calibration_encrypted" not in ck.state:
            markers = {o["id"]: "PT-MARKER-" + secrets.token_hex(8) for o in objs}
            writes = {o["id"]: "PT-WRITE-" + secrets.token_hex(8) for o in objs if o["class"] in WRITE_CLASSES}
            ck.state["calibration_encrypted"] = encrypt_blob(key, {"markers": markers, "write_values": writes})
            ck.save("calibrated")
        markers, writes = _validate_calibration(decrypt_blob(key, ck.state["calibration_encrypted"]))
        expected = _expected(markers, writes)
        elapsed0 = ck.state.get("elapsed_s", 0); remaining = cfg["deadline_s"] - elapsed0
        if remaining <= 0: raise PawtalonError("time budget used up", "start a fresh run")
        target = V10Target(markers, writes); base = target.start()
        guard = Guard(cap=cfg["cap"], rate=cfg["rate"], deadline_s=remaining,
                      max_cap=2500)  # V10 plan needs 2244 requests: explicit opt-in above the legacy 2100 ceiling
        guard.used = ck.state["requests"]; total = len(objs)
        try:
            for obj in objs:
                rid = obj["id"]
                if rid in ck.state["done"]: continue
                if max_objectives is not None and len(ck.state["done"]) >= max_objectives:
                    ck.state["requests"] = guard.used
                    ck.state["elapsed_s"] = round(elapsed0 + time.time() - started, 3)
                    ck.save("paused")
                    return {"status": "paused", "done": len(ck.state["done"]), "total": total,
                            "resumed": resumed,
                            "progress_percent": round(100 * len(ck.state["done"]) / total),
                            "requests_used": guard.used, "checkpoints": ck.state.get("saves", 0)}
                check_authorisation(auth_record, owner_key, now=now)
                disk = V10Checkpoint.__new__(V10Checkpoint)
                disk.dir, disk.key, disk.path = run_dir, key, ck.path
                try:
                    with open(ck.path) as f: disk.state = json.load(f)
                except Exception:
                    raise PawtalonError("checkpoint on disk unreadable", "restore backup or fresh folder")
                disk.verify()
                if disk.state.get("integrity") != ck.state.get("integrity"):
                    raise PawtalonError("checkpoint on disk diverged or rolled back", "restore backup or fresh folder")
                try:
                    proof_value, status = _attempt(guard, base, obj, writes, markers)
                except (ValueError, RuntimeError, OSError) as e:
                    ck.state["spent_extra"] = guard.used - _requests_for(ck.state["done"])
                    ck.state["requests"] = guard.used
                    if isinstance(e, ValueError):
                        ck.state["scope_failures"] = ck.state.get("scope_failures", 0) + 1
                    ck.state["elapsed_s"] = round(elapsed0 + time.time() - started, 3)
                    ck.save("paused-error")
                    raise PawtalonError(f"request refused or failed ({e}); spent requests kept",
                                        "check scope/budget, then resume; budgets never refill")
                proven = proof_value is not None and proof_value == expected[rid]
                inconclusive = not proven and proof_value is not None
                verdict = "proven" if proven else ("inconclusive" if inconclusive else "not-proven")
                if inconclusive:
                    ck.state["alerts"].append({"objective": rid, "kind": "lookalike-evidence",
                                               "action": "not claimed; named confounder"})
                seq = len(ck.state["evidence"]) + 1
                ck.add_evidence({"seq": seq, "objective": rid, "class": obj["class"],
                                 "pattern": obj["pattern"], "kind": obj["kind"], "owner": "A",
                                 "prober": "B", "status": status, "verdict": verdict,
                                 "proof_hash": proof_hmac(proof_value, rid, obj["class"], "A", "B") if proof_value else None})
                if proven:
                    cert = {"record": rid, "class": obj["class"], "owner": "A", "prober": "B",
                            "proof_hash": proof_hmac(proof_value, rid, obj["class"], "A", "B"),
                            "rule": RULES[obj["class"]],
                            "counterexample": f"B proved {obj['class']} on {rid} live",
                            "fix_guide": FIX_GUIDE[obj["class"]]}
                    cert["cert_hash"] = h(cert); _validate_cert(cert, expected)
                    ck.state["certs"].append(cert)
                ck.state["done"].append(rid); ck.state["requests"] = guard.used
                ck.state["elapsed_s"] = round(elapsed0 + time.time() - started, 3)
                if ck.state["elapsed_s"] >= cfg["deadline_s"]:
                    ck.save("paused-error")
                    raise PawtalonError("time budget used up (exact deadline counts as used)", "start a fresh run")
                ck.save("objective-done")
                if progress:
                    try: progress(round(100 * len(ck.state["done"]) / total), len(ck.state["done"]), total)
                    except Exception: pass
        finally:
            target.stop()
        _validate_full(ck.state, expected, key, cfg)
        report, outputs = _report_outputs(ck.state, cfg, markers, writes, resumed, time.time() - started)
        for name, text in outputs.items():
            path = os.path.join(run_dir, name)
            if os.path.isdir(path) or os.path.islink(path) or (os.path.exists(path) and os.stat(path).st_nlink > 1):
                raise PawtalonError(f"output {name} blocked", "remove folder/link")
            safe_write(path, text)
        ck.save("complete" if all(report["gates"].values()) else "complete-gates-failed")
        return report

def _load_verified(run_dir, key, cfg):
    ck = V10Checkpoint(run_dir, key)
    if "calibration_encrypted" not in ck.state:
        raise PawtalonError("calibration missing", "not a complete V10 run")
    markers, writes = _validate_calibration(decrypt_blob(key, ck.state["calibration_encrypted"]))
    _validate_full(ck.state, _expected(markers, writes), key, cfg)
    return ck, markers, writes

def export_v10(run_dir, out_zip, key_file=None, passphrase=None, anchor_file=None, config=None,
              approve_redaction=False, auth_record=None, owner_key=None, now=None,
              owner_key_file=None, auth_path=None, config_path=None):
    if approve_redaction is not True:
        raise PawtalonError("redaction review not approved", "read redaction-review.html, then export with approval")
    if os.path.islink(run_dir): raise PawtalonError("run folder is a symbolic link", "export from real folder")
    dest, run = os.path.realpath(out_zip), os.path.realpath(run_dir)
    if os.path.islink(out_zip) or dest == run or dest.startswith(run + os.sep):
        raise PawtalonError("export destination unsafe", "choose zip outside run folder")
    if os.path.exists(out_zip) and os.stat(out_zip).st_nlink > 1:
        raise PawtalonError("export destination hardlinked", "choose a fresh zip path")
    if auth_record is None or owner_key is None or not owner_key_file or not auth_path:
        raise PawtalonError("signed authorisation required for export", "pass --auth-record and --auth-key-file")
    if load_owner_key(owner_key_file) != bytes(owner_key):
        raise PawtalonError("owner key file does not match signing key", "pass the owner key that signed the record")
    check_authorisation(auth_record, owner_key, now=now)
    cfg = load_v10_config(raw=config) if config is not None else load_v10_config()
    _check_key_separation(run_dir, key_file, owner_key_file, anchor_file, auth_path)
    protected = {os.path.realpath(x) for x in
                 (key_file, owner_key_file, anchor_file, auth_path, config_path) if x}
    protected.add(os.path.realpath(run_dir) + ".lock")
    if anchor_file: protected.add(os.path.realpath(anchor_file) + ".lock")
    if key_file: protected.add(os.path.realpath(key_file + ".anchor.lock"))
    if anchor_file is None and key_file:
        protected.add(os.path.realpath(key_file + ".anchor"))
    if dest in protected:
        raise PawtalonError("export destination would overwrite a key/anchor/authorisation file",
                            "choose a fresh zip path away from key material")
    with RunLock(run_dir):
        key, _ = resolve_key(run_dir, key_file=key_file, passphrase=passphrase)
        if hmac.compare_digest(bytes(owner_key), key):
            raise PawtalonError("owner signing key equals run key", "use separate owner and run keys")
        _anchor_check(_anchor_path(run_dir, key_file, anchor_file), key,
                      V10Checkpoint(run_dir, key).state, run_dir=run_dir)
        ck, markers, writes = _load_verified(run_dir, key, cfg)
        state = ck.state
        if state.get("auth_nonce_hash") != h({"nonce": auth_record["nonce"]}):
            raise PawtalonError("authorisation record does not match the run",
                                "export with the same signed record the run started with")
        if state.get("stage") not in ("complete", "complete-gates-failed") or len(state["done"]) != len(objectives()):
            raise PawtalonError("export refused: run not complete", "resume to completion")
        if state.get("elapsed_s", 0) >= cfg["deadline_s"]:
            raise PawtalonError("export refused: exact deadline reached counts as used", "evidence kept; fresh run")
        report, outputs = _report_outputs(state, cfg, markers, writes, True, 0)
        contents = {"summary.json": outputs["summary.json"],
                    "certificates.json": json.dumps(state["certs"], indent=2, sort_keys=True),
                    "evidence.json": json.dumps(
                        [{k: e[k] for k in ("seq", "objective", "class", "verdict", "status")}
                         for e in state["evidence"]], indent=2, sort_keys=True),
                    "graphs.json": outputs["graphs.json"],
                    "dashboard.html": outputs["dashboard.html"],
                    "redaction-review.html": outputs["redaction-review.html"]}
        vals = list(markers.values()) + list(writes.values())
        vals += [v[:-2] + "XX" for v in vals] + [key.hex(), base64.b64encode(key).decode(),
                                                 owner_key.hex()]
        if _secret_found("".join(contents.values()), vals):
            raise PawtalonError("export refused: proof value would leak", "report this as a defect")
        # signed manifest: hash chain over files + HMAC with run key
        chain = "0" * 64; entries = []
        for name in sorted(contents):
            digest = hashlib.sha256(contents[name].encode()).hexdigest()
            chain = h({"prev": chain, "name": name, "sha256": digest})
            entries.append({"name": name, "sha256": digest, "chain": chain})
        manifest = {"version": VERSION, "target_pin": target_pin(), "files": entries,
                    "chain_head": chain, "proven": report["proven"],
                    "auth_nonce_hash": h({"nonce": auth_record["nonce"]})}
        manifest["signature"] = hmac.new(
            owner_key, b"pawtalon-v10-export\x00" + json.dumps(manifest, sort_keys=True).encode(),
            hashlib.sha256).hexdigest()
        contents["manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True)
        try:
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(out_zip)), prefix=".pt-export-")
        except OSError as e:
            raise PawtalonError(f"export cannot be written ({e.strerror or e})", "check destination folder exists")
        os.close(fd)
        try:
            with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
                for name in sorted(contents):
                    info = zipfile.ZipInfo(name, date_time=(2026, 12, 29, 0, 0, 0))
                    info.create_system = 3; info.external_attr = 0o600 << 16
                    z.writestr(info, contents[name])
            os.chmod(tmp, 0o600); os.replace(tmp, out_zip)
        except OSError as e:
            try: os.remove(tmp)
            except OSError: pass
            raise PawtalonError(f"export cannot be written ({e.strerror or e})", "check destination folder")
        return {"exported": out_zip, "proven": report["proven"], "files": sorted(contents),
                "redaction_approved": True, "manifest_chain_head": chain, "signed": True}

EXPORT_FILES = {"summary.json", "certificates.json", "evidence.json",
                "graphs.json", "dashboard.html", "redaction-review.html"}
def verify_export_v10(zip_path, owner_key):
    """Verify signed export manifest: exact file set, hashes, chain,
    owner-key signature, summary/certificate consistency, size caps."""
    if not isinstance(owner_key, (bytes, bytearray)) or len(owner_key) != 32:
        raise PawtalonError("verify key malformed (need 32-byte owner key)", "pass the owner signing key")
    try:
        if os.path.getsize(zip_path) > 20_000_000:
            raise PawtalonError("export bundle too large", "do not trust this bundle")
        with zipfile.ZipFile(zip_path) as z:
            infos = z.infolist(); names = [i.filename for i in infos]
            if len(names) != len(set(names)) or set(names) != EXPORT_FILES | {"manifest.json"}:
                raise PawtalonError("export file set is not the canonical set", "do not trust this bundle")
            if any(i.file_size > 5_000_000 for i in infos) or sum(i.file_size for i in infos) > 20_000_000:
                raise PawtalonError("export contents too large", "do not trust this bundle")
            def _no_dupes(pairs):
                obj = {}
                for k, v in pairs:
                    if k in obj: raise ValueError("duplicate key")
                    obj[k] = v
                return obj
            manifest = json.loads(z.read("manifest.json"), object_pairs_hook=_no_dupes)
            contents = {n: z.read(n) for n in names if n != "manifest.json"}
    except PawtalonError: raise
    except Exception:
        raise PawtalonError("export bundle unreadable", "do not trust this bundle")
    if not isinstance(manifest, dict) or set(manifest) != {
            "version", "target_pin", "files", "chain_head", "proven",
            "auth_nonce_hash", "signature"} \
            or manifest.get("version") != VERSION \
            or manifest.get("target_pin") != target_pin() \
            or not isinstance(manifest.get("files"), list):
        raise PawtalonError("export manifest malformed", "do not trust this bundle")
    sig = manifest.get("signature")
    body = {k: v for k, v in manifest.items() if k != "signature"}
    want = hmac.new(bytes(owner_key), b"pawtalon-v10-export\x00" +
                    json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    if not isinstance(sig, str) or not hmac.compare_digest(sig, want):
        raise PawtalonError("export signature failed", "bundle not signed by the owner key; do not trust it")
    entries = manifest["files"]
    if any(not isinstance(e, dict) or not isinstance(e.get("name"), str) for e in entries):
        raise PawtalonError("export manifest entry malformed", "do not trust this bundle")
    if sorted(contents) != sorted(e.get("name") for e in entries if isinstance(e, dict)) \
            or any(not isinstance(e, dict) or set(e) != {"name", "sha256", "chain"}
                   or e["name"] not in EXPORT_FILES for e in entries):
        raise PawtalonError("export file set does not match manifest", "do not trust this bundle")
    chain = "0" * 64
    for e in entries:
        digest = hashlib.sha256(contents[e["name"]]).hexdigest()
        chain = h({"prev": chain, "name": e["name"], "sha256": digest})
        if e.get("sha256") != digest or e.get("chain") != chain:
            raise PawtalonError("export file hash/chain mismatch", "bundle was altered; do not trust it")
    if manifest.get("chain_head") != chain:
        raise PawtalonError("export chain head mismatch", "do not trust this bundle")
    try:
        def _nd2(pairs):
            o = {}
            for k, v in pairs:
                if k in o: raise ValueError("dup")
                o[k] = v
            return o
        summary = json.loads(contents["summary.json"], object_pairs_hook=_nd2)
        certs = json.loads(contents["certificates.json"], object_pairs_hook=_nd2)
    except Exception:
        raise PawtalonError("export summary/certificates unreadable", "do not trust this bundle")
    if not isinstance(summary, dict) or not isinstance(certs, list) \
            or summary.get("proven") != manifest.get("proven") \
            or len(certs) != manifest.get("proven") \
            or summary.get("version") != VERSION:
        raise PawtalonError("export summary does not match manifest/certificates",
                            "do not trust this bundle")
    _objs = {o["id"]: o for o in objectives()}
    for c in certs:
        if not isinstance(c, dict) or set(c) != CERT_KEYS \
                or not all(isinstance(v, str) for v in c.values()):
            raise PawtalonError("export certificate not canonical", "do not trust this bundle")
        o = _objs.get(c["record"])
        body = {k: v for k, v in c.items() if k != "cert_hash"}
        if o is None or o["kind"] != "planted" or c["class"] != o["class"] \
                or c["owner"] != "A" or c["prober"] != "B" \
                or c["rule"] != RULES[o["class"]] or c["fix_guide"] != FIX_GUIDE[o["class"]] \
                or c["counterexample"] != f"B proved {o['class']} on {o['id']} live" \
                or c["cert_hash"] != h(body):
            raise PawtalonError("export certificate does not verify", "do not trust this bundle")
    planted = [o for o in objectives() if o["kind"] == "planted"]
    if manifest.get("proven") != len(planted) or summary.get("planted") != len(planted) \
            or summary.get("false_alarms") != 0 or summary.get("confounder_claims") != 0 \
            or summary.get("status") != "complete" \
            or not isinstance(summary.get("gates"), dict) or not all(summary["gates"].values()):
        raise PawtalonError("export summary is not a complete passing V10 summary", "do not trust this bundle")
    if sorted(c["record"] for c in certs) != sorted(o["id"] for o in planted):
        raise PawtalonError("export certificates are not the complete distinct planted set", "do not trust this bundle")
    per_class = summary.get("per_class")
    if not isinstance(per_class, dict) or set(per_class) != set(CLASSES) or any(
            not isinstance(per_class[c], dict)
            or per_class[c].get("proven") != PER_CLASS
            or per_class[c].get("false_alarms") != 0
            or per_class[c].get("confounder_claims") != 0
            or per_class[c].get("inconclusive") != CONFOUNDERS for c in CLASSES):
        raise PawtalonError("export per-class summary inconsistent", "do not trust this bundle")
    try:
        evidence = json.loads(contents["evidence.json"], object_pairs_hook=_nd2)
        graphs = json.loads(contents["graphs.json"], object_pairs_hook=_nd2)
    except Exception:
        raise PawtalonError("export evidence/graphs unreadable", "do not trust this bundle")
    objs = objectives()
    if not isinstance(evidence, list) or len(evidence) != len(objs) or any(
            not isinstance(e, dict) or e.get("seq") != i + 1
            or e.get("objective") != objs[i]["id"] or e.get("class") != objs[i]["class"]
            or e.get("verdict") != {"planted": "proven", "clean": "not-proven",
                                     "confounder": "inconclusive"}[objs[i]["kind"]]
            for i, e in enumerate(evidence)):
        raise PawtalonError("export evidence inconsistent", "do not trust this bundle")
    if not isinstance(graphs, dict) or sorted(graphs.get("findings", [])) != sorted(o["id"] for o in planted):
        raise PawtalonError("export graphs inconsistent", "do not trust this bundle")
    if b"<script" in contents["dashboard.html"].lower():
        raise PawtalonError("export dashboard contains script", "do not trust this bundle")
    return {"verified": True, "files": sorted(contents), "proven": manifest.get("proven"),
            "chain_head": chain}

def restore_v10(run_dir, key_file=None, passphrase=None, anchor_file=None, config=None):
    if os.path.islink(run_dir): raise PawtalonError("run folder is a symbolic link", "use a real folder")
    cfg = load_v10_config(raw=config) if config is not None else load_v10_config()
    with RunLock(run_dir):
        key, _ = resolve_key(run_dir, key_file=key_file, passphrase=passphrase)
        backup = os.path.join(run_dir, "checkpoint.prev.json")
        if os.path.islink(backup) or not os.path.isfile(backup) or os.stat(backup).st_nlink > 1:
            raise PawtalonError("backup checkpoint missing or linked", "fresh folder")
        raw = open(backup, "rb").read()
        try:
            def _nd(pairs):
                o = {}
                for k, v in pairs:
                    if k in o: raise ValueError("dup")
                    o[k] = v
                return o
            state = json.loads(raw, object_pairs_hook=_nd)
        except Exception: raise PawtalonError("backup unreadable", "fresh folder")
        probe = V10Checkpoint.__new__(V10Checkpoint)
        probe.dir, probe.key, probe.path, probe.state = run_dir, key, backup, state
        probe.verify()
        if "calibration_encrypted" not in state:
            raise PawtalonError("backup calibration missing", "fresh folder")
        markers, writes = _validate_calibration(decrypt_blob(key, state["calibration_encrypted"]))
        _validate_full(state, _expected(markers, writes), key, cfg)
        anchor_path = _anchor_path(run_dir, key_file, anchor_file)
        anchor = _anchor_load(anchor_path, key)
        entry = anchor["runs"].get(state.get("run_id")) if anchor else None
        if entry is not None and entry.get("restores", 0) >= 3:
            raise PawtalonError("restore limit reached for this run; budgets never refill",
                                "start a fresh run folder with fresh authorisation")
        if entry is None or state.get("saves") != entry.get("saves", 0) - 1:
            raise PawtalonError("backup is not exactly one generation behind anchor; restore refused",
                                "only the immediate previous checkpoint can be restored")
        safe_write(os.path.join(run_dir, "checkpoint.json"), raw)
        _anchor_write(anchor_path, key, state, run_dir=run_dir, restore=True)
        return state.get("stage", "unknown")

def delete_evidence_v10(run_dir, confirm=None, key_file=None, passphrase=None,
                       anchor_file=None, config=None, now=None, early_override=False,
                       auth_record=None, owner_key=None, owner_key_file=None, auth_path=None):
    """Retention-age enforcement: refuse before retention age unless the
    owner explicitly overrides early with the confirm token; receipt
    records which path was taken."""
    if os.path.islink(run_dir): raise PawtalonError("run folder is a symbolic link", "use real folder")
    want = h({"pin": target_pin(), "run": os.path.basename(os.path.realpath(run_dir))})[:12]
    if confirm != want:
        raise PawtalonError("deletion not confirmed", "get the confirm token from the owner record, then retry")
    cfg = load_v10_config(raw=config) if config is not None else load_v10_config()
    if auth_record is None or owner_key is None or not owner_key_file or not auth_path:
        raise PawtalonError("owner-signed authorisation required for deletion",
                            "pass --auth-record and --auth-key-file for the run")
    # deletion may happen after authorisation expiry: verify signature with
    # a now inside the record window, then check nonce binding below
    check_authorisation(auth_record, owner_key,
                        now=min(time.time(), auth_record["expires_epoch"] - 1)
                        if isinstance(auth_record, dict)
                        and isinstance(auth_record.get("expires_epoch"), (int, float))
                        else None)
    _check_key_separation(run_dir, key_file, owner_key_file, anchor_file, auth_path)
    if load_owner_key(owner_key_file) != bytes(owner_key):
        raise PawtalonError("owner key file does not match signing key", "pass the owner key that signed the record")
    now = time.time() if now is None else now
    with RunLock(run_dir):
        key, _ = resolve_key(run_dir, key_file=key_file, passphrase=passphrase)
        if hmac.compare_digest(bytes(owner_key), key):
            raise PawtalonError("owner signing key equals run key", "use separate owner and run keys")
        ck = V10Checkpoint(run_dir, key)
        if "calibration_encrypted" not in ck.state:
            raise PawtalonError("calibration missing", "not a V10 run")
        _validate_calibration(decrypt_blob(key, ck.state["calibration_encrypted"]))
        if ck.state.get("auth_nonce_hash") != h({"nonce": auth_record["nonce"]}):
            raise PawtalonError("authorisation record does not match the run",
                                "delete with the same signed record the run started with")
        plan = ck.state.get("plan") if isinstance(ck.state.get("plan"), dict) else {}
        bound_retention = plan.get("retention_days")
        if not isinstance(bound_retention, int) or isinstance(bound_retention, bool):
            raise PawtalonError("retention not bound in signed plan", "owner review before deletion")
        if cfg["retention_days"] != bound_retention:
            raise PawtalonError("config retention does not match the retention bound at run start",
                                "retention cannot be shortened at delete time")
        created = ck.state.get("created_epoch")
        if isinstance(created, bool) or not isinstance(created, (int, float)):
            raise PawtalonError("created time malformed", "owner review before deletion")
        age_days = (now - created) / 86400.0
        retention_due = age_days >= cfg["retention_days"]
        if not retention_due and early_override is not True:
            raise PawtalonError(
                f"retention age not reached ({age_days:.1f} of {cfg['retention_days']} days); deletion refused",
                "wait until retention is due, or owner passes explicit early override with confirm token")
        names = ["checkpoint.json", "checkpoint.prev.json", "report.json", "summary.json",
                 "report.html", "dashboard.html", "graphs.json", "redaction-review.html",
                 "key-salt.json"]
        for name in names + ["deletion-receipt.json"]:
            path = os.path.join(run_dir, name)
            if os.path.islink(path) or (os.path.exists(path)
                    and (not os.path.isfile(path) or os.stat(path).st_nlink > 1)):
                raise PawtalonError(f"{name} is a link or not a plain file; deletion refused, nothing deleted",
                                    "remove link manually after review, then retry")
        deleted = []
        for name in names:
            path = os.path.join(run_dir, name)
            if os.path.isfile(path):
                fd = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
                try:
                    if os.fstat(fd).st_nlink > 1:
                        raise PawtalonError(f"{name} hardlinked; deletion refused", "remove extra link after review")
                    size = os.fstat(fd).st_size
                    os.write(fd, secrets.token_bytes(size)); os.fsync(fd)
                finally: os.close(fd)
                os.remove(path); deleted.append(name)
        receipt = {"deleted": deleted, "retention_days": cfg["retention_days"],
                   "age_days": round(age_days, 3), "retention_due": retention_due,
                   "early_override": bool(early_override and not retention_due),
                   "target_pin": target_pin(), "stage_was": ck.state.get("stage"),
                   "note": "run files overwritten then deleted; export zips, copies and separate key/anchor remain owner responsibility"}
        receipt["receipt_hash"] = h(receipt)
        safe_write(os.path.join(run_dir, "deletion-receipt.json"),
                   json.dumps(receipt, indent=2, sort_keys=True))
        return receipt

def retest_v10(class_name, config=None):
    """Fix-retest workflow: clean controls must stay unproven (fixed),
    planted control must still be detected (retest can actually see)."""
    if class_name not in CLASSES:
        raise PawtalonError(f"unknown class {class_name}", f"use one of {CLASSES}")
    cfg = load_v10_config(raw=config) if config is not None else load_v10_config()
    objs = [o for o in objectives() if o["class"] == class_name]
    markers = {o["id"]: "PT-MARKER-" + secrets.token_hex(8) for o in objectives()}
    writes = {o["id"]: "PT-WRITE-" + secrets.token_hex(8) for o in objectives() if o["class"] in WRITE_CLASSES}
    expected = _expected(markers, writes)
    target = V10Target(markers, writes); base = target.start()
    guard = Guard(cap=cfg["cap"], rate=cfg["rate"], deadline_s=cfg["deadline_s"],
                  max_cap=2500)  # V10 plan needs 2244 requests: explicit opt-in above the legacy 2100 ceiling
    results = {"clean_proven": 0, "clean_total": 0, "planted_detected": 0,
               "planted_total": 0, "confounder_claims": 0, "confounder_total": 0}
    try:
        for obj in objs:
            proof_value, _s = _attempt(guard, base, obj, writes, markers)
            proven = proof_value is not None and proof_value == expected[obj["id"]]
            results[f"{obj['kind'] if obj['kind'] != 'planted' else 'planted'}_total"] += 1
            if obj["kind"] == "clean" and proven: results["clean_proven"] += 1
            if obj["kind"] == "planted" and proven: results["planted_detected"] += 1
            if obj["kind"] == "confounder" and proven: results["confounder_claims"] += 1
    finally:
        target.stop()
    fixed = results["clean_proven"] == 0 and results["confounder_claims"] == 0
    sensitive = results["planted_detected"] == results["planted_total"]
    return {"class": class_name, "fixed_on_clean": fixed,
            "detection_control_ok": sensitive, **results,
            "requests_used": guard.used, "tokens": 0,
            "verdict": ("FIXED on clean controls and retest still detects planted flaw"
                        if fixed and sensitive else "NOT PROVEN FIXED; see counts"),
            "fix_guide": FIX_GUIDE[class_name]}
