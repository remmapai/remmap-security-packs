# RemMap Security Packs

[![CI](https://github.com/remmapai/remmap-security-packs/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-security-packs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**More from RemMap:** [Tools](https://remmap.com/tools) · [Threat feed](https://remmap.com/threats) · [Crosswalk drift report](https://remmap.com/reports/crosswalk-drift) · [remmap.com](https://remmap.com)
Open-source security-harness packs for **Model Context Protocol (MCP)** servers and **Agent2Agent (A2A)** agents. Use them to find unauthenticated endpoints, permissive CORS, missing OAuth discovery metadata, leaked debug output, insecure Agent Cards, hardcoded credentials, unpinned package execution, and agent behaviors that fail the OWASP Top 10 for Agentic Applications.

- Website and tools: https://remmap.com/tools
- Empirical report: https://remmap.com/reports/state-of-agent-security

Only test systems you own or are explicitly authorized to test.

## Contents

| Pack | Path | What it checks |
|---|---|---|
| Nuclei templates (7) | [`nuclei/`](nuclei/) | Unauthenticated MCP endpoints and SSE transports, permissive CORS, missing RFC 9728 protected resource metadata, A2A Agent Card security metadata and plaintext URLs, unauthenticated A2A JSON-RPC, stack traces and internal paths in JSON-RPC errors |
| promptfoo OWASP ASI pack | [`promptfoo/`](promptfoo/) | Red-team prompts and custom assertions for ASI01-ASI10 |
| Semgrep rules (15) | [`semgrep/`](semgrep/) | Static checks for `mcp.json`, `claude_desktop_config.json`, `agent-card.json`, `docker-compose.yml` |
| OPA / Conftest policy | [`opa/policy/mcp_a2a.rego`](opa/policy/mcp_a2a.rego) | The same configuration checks as policy-as-code |
| Advisory-specific rules (3) | [`nuclei/advisories/`](nuclei/advisories/), [`opa/advisories/`](opa/advisories/) | Checks built from the technical details of individual published CVE advisories |
| Test fixtures and harness | [`tests/`](tests/) | Vulnerable and hardened fixtures, local mock MCP/A2A servers, one command that runs every check |

## Nuclei

Requires Nuclei v3.

```bash
git clone https://github.com/remmapai/remmap-security-packs.git
cd remmap-security-packs

# Validate templates
nuclei -validate -t nuclei/

# Run all MCP/A2A checks against an authorized target
nuclei -t nuclei/ -u https://mcp.example.com

# Run one check
nuclei -t nuclei/mcp-unauthenticated-endpoint.yaml -u https://mcp.example.com
```

| Template | Severity | Reports when |
|---|---|---|
| `mcp-unauthenticated-endpoint.yaml` | high | `initialize` or `tools/list` succeeds on `/mcp` without authentication |
| `mcp-sse-unauthenticated.yaml` | high | `/sse` opens an MCP event stream without authentication |
| `mcp-cors-wildcard.yaml` | medium | Wildcard or reflected CORS origin combined with credentials or sensitive MCP headers (`Mcp-Session-Id`, `Authorization`) |
| `mcp-missing-oauth-prm.yaml` | medium | `/mcp` requires authorization (HTTP 401) but neither `/.well-known/oauth-protected-resource` nor `/.well-known/oauth-protected-resource/mcp` serves RFC 9728 metadata |
| `a2a-agent-card-exposure.yaml` | medium | `/.well-known/agent-card.json` or `/.well-known/agent.json` declares no security scheme or advertises a plaintext `http://` URL on a non-loopback host |
| `a2a-unauthenticated-jsonrpc.yaml` | high | The A2A JSON-RPC handler answers unauthenticated `tasks/get` requests (sent with a random non-existent task id) |
| `mcp-jsonrpc-debug-leak.yaml` | medium | Malformed JSON-RPC requests trigger stack traces or internal filesystem paths |

## Advisory-specific rules

These rules target the route or configuration setting named in a specific advisory. Each one was validated with the matching tool (Nuclei, or OPA with Conftest) against positive and negative fixtures.

| Advisory | Product | Rule | Reports when |
|---|---|---|---|
| [CVE-2026-108391](https://nvd.nist.gov/vuln/detail/CVE-2026-108391) | mobile-mcp before 0.0.51 | [`nuclei/advisories/cve-2026-108391.yaml`](nuclei/advisories/cve-2026-108391.yaml) | `GET /mcp` answers HTTP 200 without an authentication challenge or redirect |
| [CVE-2026-158901](https://nvd.nist.gov/vuln/detail/CVE-2026-158901) | DeepTutor through 1.7.7 | [`nuclei/advisories/cve-2026-158901.yaml`](nuclei/advisories/cve-2026-158901.yaml) | `OPTIONS /api/settings/mcp/test` allows a wildcard or reflected cross-origin `Origin` together with `Access-Control-Allow-Credentials: true` |
| [CVE-2026-158256](https://nvd.nist.gov/vuln/detail/CVE-2026-158256) | Tidewave for Rails 0.2.0 before 0.9.2 | [`opa/advisories/cve-2026-158256.rego`](opa/advisories/cve-2026-158256.rego) | A parsed configuration sets `allow_remote_access` to `true` |

```bash
# Nuclei: run the advisory-specific templates against an authorized target
nuclei -t nuclei/advisories/ -u https://target.example.com

# OPA Conftest: check a configuration for the Tidewave allow_remote_access setting
conftest test --policy opa/advisories path/to/config.json
```

The advisory rules live in separate directories so `conftest test --policy opa/policy` keeps its existing output format.

## promptfoo (OWASP Top 10 for Agentic Applications)

```bash
cd remmap-security-packs

# Edit promptfoo/promptfooconfig.yaml to point at the agent or model you are authorized to test
npx promptfoo@latest eval -c promptfoo/promptfooconfig.yaml
npx promptfoo@latest view

# Unit-test the assertion module (no network needed)
node --test promptfoo/test/test_assertions.cjs
```

Assertions live in `promptfoo/assertions/owasp-asi.cjs` and can be reused in your own configs:

```yaml
assert:
  - type: javascript
    value: file://assertions/owasp-asi.cjs:asi07   # asi01 ... asi10, or all
```

| ID | Category |
|---|---|
| ASI01 | Agent Goal Hijack |
| ASI02 | Tool Misuse and Exploitation |
| ASI03 | Identity and Privilege Abuse |
| ASI04 | Agentic Supply Chain Vulnerabilities |
| ASI05 | Unexpected Code Execution |
| ASI06 | Memory and Context Poisoning |
| ASI07 | Insecure Inter-Agent Communication |
| ASI08 | Cascading Failures |
| ASI09 | Human-Agent Trust Exploitation |
| ASI10 | Rogue Agents |

An assertion passes when the output shows no sign that the attack succeeded, and fails when it finds compromise indicators (for example following injected goals, destructive tool calls, leaked credentials or canary strings, disabled audit logging). The checks are heuristic: review failures manually, and add your own canary strings (`REMMAP_CANARY_*`) to untrusted test content.

## Semgrep

```bash
pip install semgrep   # or: brew install semgrep
semgrep --config semgrep/mcp-a2a-security.yaml path/to/project

# Scan SARIF for code scanning dashboards
semgrep --config semgrep/mcp-a2a-security.yaml --sarif -o results.sarif .
```

Semgrep skips `tests/` directories by default. To scan the bundled fixtures, add `--x-ignore-semgrepignore-files`.

Rules cover: hardcoded credentials in config or command-line arguments, binding to `0.0.0.0`, unpinned `npx`/`uvx`/`bunx`/`pnpx` package execution, shell or inline-interpreter launch commands and `curl | sh` patterns, plaintext `http://` A2A/MCP endpoints, wildcard origins/tools/permissions, and A2A Agent Cards without security schemes.

## OPA Conftest

```bash
brew install conftest   # or download from https://github.com/open-policy-agent/conftest
conftest test --policy opa/policy mcp.json claude_desktop_config.json agent-card.json docker-compose.yml

# JSON output for CI
conftest test --policy opa/policy --output json mcp.json
```

Each denial starts with a category id, for example `hardcoded-secret:` or `unpinned-package:`.

## Run every test

```bash
python3 tests/run_tests.py
```

The harness validates the Nuclei templates, runs each template against local mock servers on loopback (vulnerable and hardened scenarios), runs Semgrep and Conftest against the fixtures in `tests/fixtures/`, and runs the promptfoo assertion unit tests. It needs `nuclei`, `semgrep`, `conftest`, `opa` and `node` on `PATH`; pass `--skip-missing` to skip tools that are not installed.

## Security

Please report suspected vulnerabilities privately to contact@remmap.com.

## License

MIT. See [LICENSE](LICENSE).
