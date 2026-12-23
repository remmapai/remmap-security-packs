# RemMap OPA / Conftest policy for MCP and A2A configuration security.
# Input: parsed JSON or YAML configuration (mcp.json, claude_desktop_config.json,
# agent-card.json, docker-compose.yml).
#
# Run: conftest test --policy opa/policy <files>
package main

import rego.v1

runners := {"npx", "uvx", "bunx", "pnpx"}

shells := {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "eval"}

allow_keys := {"allowedorigins", "allowed_origins", "allowedhosts", "allowed_hosts", "allowedtools", "allowed_tools", "allowedpaths", "allowed_paths", "alloweddirectories", "allowed_directories", "alloworigins", "allow_origins", "allowtools", "corsorigins", "cors_origins", "permissions", "permission", "scopes", "origins", "trustedorigins", "trusted_origins"}

url_keys := {"url", "endpoint", "rpcurl", "serviceurl", "tokenurl", "authorizationurl", "jwksuri", "jwks_uri", "issuer"}

secret_key_re := `(?i)(token|secret|api[_-]?key|apikey|password|passwd|credential|private[_-]?key|authorization)`

secret_key_exempt_re := `(?i)(_env|_var|_name|_file|_path|_ref)$`

placeholder_re := `^(\$|env:|<|your[_-]|changeme|\{\{|xxxx|\*+$)`

basename(s) := b if {
	parts := split(s, "/")
	b := parts[count(parts) - 1]
}

basename(s) := s if not contains(s, "/")

# ---------------------------------------------------------------- secrets ----
deny contains msg if {
	walk(input, [path, value])
	is_object(value)
	some k, v in value
	is_string(v)
	regex.match(secret_key_re, k)
	not regex.match(secret_key_exempt_re, k)
	not regex.match(placeholder_re, v)
	count(v) >= 12
	msg := sprintf("hardcoded-secret: %s contains a literal credential; reference an environment variable or secret file instead", [concat_path(path, k)])
}

deny contains msg if {
	walk(input, [path, args])
	count(path) > 0
	path[count(path) - 1] == "args"
	is_array(args)
	some a in args
	is_string(a)
	regex.match(`(?i)^(--?(api[_-]?key|token|secret|password|auth)[= ]|bearer ).*[^\s]{12,}$`, a)
	msg := sprintf("secret-in-args: credential passed inline as a command-line argument (%s...); pass it via the env block", [substring(a, 0, 10)])
}

# ------------------------------------------------------- network exposure ----
deny contains msg if {
	walk(input, [path, value])
	is_string(value)
	regex.match(`(^|[^\w.])0\.0\.0\.0([^\w.]|$)`, value)
	msg := sprintf("bind-all-interfaces: %s binds or publishes on 0.0.0.0; bind to 127.0.0.1 or require authentication and TLS", [format_path(path)])
}

deny contains msg if {
	walk(input, [path, value])
	is_string(value)
	startswith(value, "http://")
	host := split(trim_prefix(value, "http://"), "/")[0]
	h := split(host, ":")[0]
	not h in {"localhost", "127.0.0.1", "[::1]"}
	key := sprintf("%v", [path[count(path) - 1]])
	is_url_key(key, path)
	msg := sprintf("insecure-http-url: %s uses plaintext http:// on a non-loopback host; use https://", [format_path(path)])
}

is_url_key(key, _) if lower(key) in url_keys

is_url_key(key, _) if regex.match(`(?i)(url|endpoint)$`, key)

# array element under a url-like key, e.g. supportedInterfaces[].url handled by key "url"

# --------------------------------------------------------- supply chain ----
unpinned(pkg) if {
	not startswith(pkg, "-")
	not regex.match(`^(@[^/]+/)?[^@\s]+@\d`, pkg)
	not regex.match(`(==|>=|<=|~=)\s*\d`, pkg)
}

first_package(args) := pkg if {
	candidates := [a | some a in args; is_string(a); not startswith(a, "-")]
	count(candidates) > 0
	pkg := candidates[0]
}

deny contains msg if {
	some server in server_objects
	cmd := lower(basename(object.get(server, "command", "")))
	cmd in runners
	args := object.get(server, "args", [])
	pkg := first_package(args)
	unpinned(pkg)
	msg := sprintf("unpinned-package: MCP server runs %s %s without an exact version pin; pin e.g. %s@1.2.3", [cmd, pkg, pkg])
}

deny contains msg if {
	walk(input, [path, value])
	is_string(value)
	regex.match(`\b(npx|uvx|bunx|pnpx)\b[\s\"',]+(-y|--yes)?[\s\"',]*(@[a-z0-9_.-]+/)?[a-z0-9][a-z0-9_.-]*([\s,\"'\]]|$)`, value)
	msg := sprintf("unpinned-package: %s runs a package runner without an exact version pin; pin e.g. pkg@1.2.3", [format_path(path)])
}

# ------------------------------------------------------ dangerous commands ----
deny contains msg if {
	some server in server_objects
	cmd := lower(basename(object.get(server, "command", "")))
	cmd in shells
	msg := sprintf("dangerous-shell-command: MCP server is launched through a shell/interpreter (%s); launch the server binary directly", [cmd])
}

deny contains msg if {
	some server in server_objects
	cmd := lower(basename(object.get(server, "command", "")))
	regex.match(`^(python[0-9.]*|node|ruby|perl)$`, cmd)
	args := object.get(server, "args", [])
	some a in args
	a in {"-c", "-e"}
	msg := sprintf("dangerous-shell-command: MCP server runs inline code via %s %s; use a module or script file", [cmd, a])
}

deny contains msg if {
	walk(input, [path, value])
	is_string(value)
	regex.match(`(?i)(\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z)?sh\b|\beval[\s(]|\b(ba|z|da)?sh\s+-c\b)`, value)
	msg := sprintf("dangerous-shell-command: %s pipes downloaded content into a shell or evaluates inline code", [format_path(path)])
}

deny contains msg if {
	walk(input, [path, value])
	is_array(value)
	count(value) >= 2
	is_string(value[0])
	lower(basename(value[0])) in shells
	value[1] == "-c"
	msg := sprintf("dangerous-shell-command: %s runs a shell with -c inline code", [format_path(path)])
}

# ------------------------------------------------------ wildcard permissions ----
deny contains msg if {
	walk(input, [path, obj])
	is_object(obj)
	some k, v in obj
	is_allow_key(k)
	v == "*"
	msg := sprintf("wildcard-permission: %s is \"*\"; restrict to explicit origins, tools, paths or hosts", [concat_path(path, k)])
}

deny contains msg if {
	walk(input, [path, obj])
	is_object(obj)
	some k, v in obj
	is_allow_key(k)
	is_array(v)
	"*" in v
	msg := sprintf("wildcard-permission: %s contains \"*\"; restrict to explicit origins, tools, paths or hosts", [concat_path(path, k)])
}

# ------------------------------------------------------------- A2A cards ----
is_agent_card if {
	input.skills
	input.name
}

has_security if count(object.get(input, "securitySchemes", {})) > 0

has_security if count(object.get(input, "security", [])) > 0

has_security if count(object.get(object.get(input, "authentication", {}), "schemes", [])) > 0

deny contains msg if {
	is_agent_card
	not has_security
	msg := "agent-card-no-security: A2A Agent Card declares no security scheme (securitySchemes/security); publish the authentication schemes clients must use"
}

# ---------------------------------------------------------------- helpers ----
server_objects contains s if {
	some servers_key in {"mcpServers", "servers", "mcp_servers"}
	some _, s in object.get(input, servers_key, {})
	is_object(s)
}

unused_walk_objects contains [format_path(path), value] if {
	some path, value in walk(input)
	is_object(value)
}

unused_walk_values contains [format_path(path), value] if {
	some path, value in walk(input)
}


format_path(path) := concat(".", [sprintf("%v", [p]) | some p in path])

concat_path(path, k) := trim_prefix(sprintf("%s.%v", [format_path(path), k]), ".")

path_last_key(path) := k if {
	parts := split(path, ".")
	k := parts[count(parts) - 1]
}

deny contains msg if {
	walk(input, [path, value])
	is_array(value)
	some i, a in value
	is_string(a)
	lower(basename(a)) in runners
	rest := array.slice(value, i + 1, count(value))
	pkg := first_package(rest)
	unpinned(pkg)
	msg := sprintf("unpinned-package: %s runs %s %s without an exact version pin; pin e.g. %s@1.2.3", [format_path(path), a, pkg, pkg])
}

is_allow_key(k) if lower(k) in allow_keys

is_allow_key(k) if endswith(lower(k), "allowed_origins")

is_allow_key(k) if endswith(lower(k), "allowed_hosts")

is_allow_key(k) if endswith(lower(k), "allowed_tools")
