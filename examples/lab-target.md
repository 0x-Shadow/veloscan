# Lab target (never scan things you do not own)

Veloscan is built for local labs and your own sites. Two zero-install lab targets:

## Option A — Python built-in server (30 seconds)

```powershell
# Terminal 1: serve this repo folder as a plain HTTP lab site
python -m http.server 8000

# Terminal 2: scan it
cargo run -- scan http://127.0.0.1:8000 --i-am-authorised
cargo run -- scan http://127.0.0.1:8000 --i-am-authorised --json --out report.json
```

Expect: open-port info, missing security headers, maybe version disclosure.
That is a real, honest v0.1 result — every line has evidence.

## Option B — deliberately vulnerable lab apps (later, roadmap L1)

- OWASP Juice Shop (local Docker) — practice target with known issues
- DVWA (local Docker) — classic training app

Rule: if the target is not on your machine or explicitly in a written
scope you hold, do not scan it. CTF platforms and lab apps are fine.
