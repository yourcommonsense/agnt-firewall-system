# agntwall

firewall for LLM agents. Single file. Stdlib only. Default deny. Sits between the agent and its tools. Validates every call before it runs. Scans every output before the model sees it. Logs everything to a tamper-evident chain.

## Threat model

Agent attack paths this covers-

- **Confused deputy**- injected text makes the agent call tools with attacker-chosen args (path traversal, shell chaining, SSRF)
- **Indirect prompt injection**- poisoned web page, file, email or tool result carries instructions
- **Exfiltration**- agent reads untrusted content, then sends secrets out (lethal trifecta: private data + untrusted content + egress)
- **Secret leakage**- keys and tokens flowing into model context or out through tool args

Maps to OWASP LLM Top 10- LLM01 prompt injection, LLM02 sensitive info disclosure, LLM06 excessive agency

## How the sys works

```
agent -> wrap(tool) -> vet(args) -> run tool -> scan(output) -> agent
                         |                         |
                      policy.json            taint + redact + block
                         |                         |
                         +------ hash-chained audit log ------+
```

**Pre call (`check`)**
- tool not in policy -> deny
- rate limit per tool per 60s, only allowed calls count
- `path`: `realpath` first (symlinks + `..` resolved), then `os.path.commonpath` against allowed roots. Not `startswith`, not `commonprefix`: `/work2` passes `/work` on a string compare. Sensitive paths denied even inside roots (`.env`, `.ssh`, `id_rsa`, `/etc/shadow`, `*.pem`)
- `url`: https only, host allowlist, DNS resolved, every IP must be public. Blocks `169.254.169.254`, localhost, `::1`, v4-mapped v6, decimal-int IPs (`2130706433`), and IPv6 transition addrs that wrap an IPv4: NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`). Explicit private/loopback/link-local/multicast/reserved flags on top of `is_global`
- `cmd`: no shell (`shell=False`), metachar rejected (`; | & $ ( ) < > \` etc), exact-name command allowlist, exec-style flags blocked (`-exec`, `--upload-pack`, `-c`), path args checked against roots
- `egress`: blocked if session tainted, blocked if secrets in args

**Post call (`post`)**
- hidden chars stripped: zero-width, bidi controls, soft hyphen, U+FEFF, Unicode tag chars
- NFKC fold before matching, fullwidth and ligature tricks collapse to ascii
- injection patterns: override, roleswap, system prompt leak, secrecy, chat-template tokens, markdown image exfil, send-to-URL, tool-call coercion
- secrets redacted: AWS, GitHub, OpenAI, Slack, Google, JWT, private keys
- `onrisk: block` drops the output, `onrisk: tag` wraps it in `<untrusted>`
- any `taints` tool output or flagged output taints the session

**Audit logs**
- JSONL, each line hash-chained to the previous
- set `AGNTKEY` for HMAC instead of plain SHA-256
- `verify` returns first tampered line
- args redacted before logging

## Install

```
git clone https://github.com/varundubey16/agntwall
cd agntwall
python3 tstwall.py
```

Python 3.10+. No dependencies as of now...

## Use

```python
import json
from agntwall import mkwall, runcmd, readfle, geturl, cliask

w = mkwall(json.load(open("policy.json")), askfn=cliask)

shell = w.wrap("shell")(runcmd)
readfle = w.wrap("readfle")(readfle)
geturl = w.wrap("geturl")(geturl)
```

Pass the wrapped functions to LangChain, or a raw OpenAI/Anthropic tool loop, or anything. Blocked calls return `[agntwall] blocked: <reason>` as string so agent sees it.

Wrap on your own tools-

```python
@w.wrap("sendmail")
def sendmail(to, body):
    ...
```

### CLI

```
python agntwall.py scan page.html
cat out.txt | python agntwall.py scan -
python agntwall.py check policy.json shell '{"cmd":"ls ~/work"}'
python agntwall.py verify agntwall.log.jsonl
python agntwall.py serve policy.json 8099
```

`scan` exits 1 on injection or hidden chars. `check` exits 1 on deny. CLI holds no state between runs.

### HTTP mode

Binds `127.0.0.1` only.

- `POST /check` `{"tool":"shell","args":{"cmd":"ls"}}` -> `{"ok":true,"why":"ok"}`
- `POST /scan` `{"tool":"geturl","text":"..."}` -> `{"out":"..."}`
- `POST /reset` clears taint

For agents not written in Python. Shared state across callers, one process = one session.

## Policy

```json
{
  "log": "agntwall.log.jsonl",
  "onrisk": "block",
  "deny": ["extra-regex"],
  "tools": {
    "readfle": {"kind": "path", "paths": ["~/work"], "rate": 30, "taints": true},
    "geturl": {"kind": "url", "hosts": ["*.wikipedia.org"], "rate": 10, "taints": true},
    "shell": {"kind": "cmd", "cmds": ["ls", "cat", "grep"], "paths": ["~/work"], "rate": 10},
    "sendmail": {"kind": "free", "egress": true, "rate": 3}
  }
}
```

| key | applies to | meaning |
|---|---|---|
| `kind` | all | `path`, `url`, `cmd`, `free` |
| `arg` | path/url/cmd | arg name to validate, defaults to the kind name |
| `paths` | path/cmd | allowed roots. Empty = nothing allowed |
| `hosts` | url | fnmatch globs |
| `http` | url | allow plain http |
| `cmds` | cmd | allowed binaries, exact name |
| `rate` | all | calls per 60s, default 30 |
| `taints` | all | output is untrusted, taints session |
| `egress` | all | blocked after taint, blocked if secrets in args |
| `onrisk` | global | `block` or `tag` |

## Tests

`python3 tstwall.py`

45 checks, real filesystem/symlinks/DNS/subprocess.
Covers: traversal, symlink escape, dotenv in root, sibling-prefix dir (`work2` vs `work`), SSRF (IMDS, localhost, v6, mapped v4, NAT64, 6to4, decimal IP, malformed URL), shell chaining / substitution / pipe / find -exec, rate limit, taint -> egress block, secret in egress args, injection detection incl. zero-width / FEFF / soft hyphen / fullwidth evasion, redaction, log tamper detection.

Regression tests - why? because these were real bugs in version 1.0 in Nov 2025, BUGS- NAT64 URL was allowed, U+FEFF / soft hyphen / fullwidth text slipped past the injection regexes, malformed URL raised instead of returning verdict. Currently Fixed and pinned.

## Limits

- regex injection detection = tripwire. Paraphrase, other languages, encoding tricks get through. Taint + egress control is the real defense, it does not depend on detection
- DNS rebinding gap between check and fetch. Fix: pin resolved IP at connect, or run behind an egress proxy
- `ipaddress.is_global` answers differ across Python patch releases (see refs). Explicit flags + transition-prefix block cover the known drift, not future drift
- hash chain catches edits and mid-file deletes. Tail truncation not caught unless you anchor the last hash elsewhere
- metachar ban is strict. `grep "a|b"` is rejected. Intentional
- `block` mode false-positives on files that discuss prompt injection. Use `tag`
- taint is per process, not per conversation. One `mkwall` per agent session
- in-memory rate limits, lost on restart
- not a sandbox. Allowed binaries still run with your user's privileges. Run agents in a container as well

## Roadmap

- LLM judge second pass for borderline outputs
- persistent per session taint
- pinned IP fetch
- MCP proxy mode

## Filez

```
agntwall.py   core+CLI+HTTP server(latest addn)+safe tool runners
policy.json   (example) policy
tstwall.py    full test suite - v2.2
```

## Refs

Path checks
- https://security.openstack.org/guidelines/dg_using-file-paths.html
- https://bugs.launchpad.net/ossa/+bug/1815422
- https://docs.python.org/3/library/os.path.html
- https://github.com/python/cpython/issues/74453
- https://dev.to/fewparts/a-symlink-walks-straight-out-of-an-agents-write-allow-list-2pi3

SSRF / ipaddress
- https://joshua.hu/python-ipaddress-is-global-patch-releases.md
- https://mail.python.org/archives/list/security-announce@python.org/thread/NRUHDUS2IV2USIZM2CVMSFL6SCKU3RZA
- https://osv.dev/vulnerability/PYSEC-2026-2995

Shell
- https://stackoverflow.com/questions/3172470/actual-meaning-of-shell-true-in-subprocess
- https://docs.semgrep.dev/cheat-sheets/python-command-injection.md

Redirects
- https://stackoverflow.com/questions/110498/is-there-an-easy-way-to-request-a-url-in-python-and-not-follow-redirects
- https://alexwlchan.net/notes/2026/check-url-redirects/

Hidden chars
- https://github.com/python/cpython/issues/57600
- http://stackoverflow.com/questions/11305797/remove-zero-width-space-characters-from-a-javascript-string

## License

MIT
