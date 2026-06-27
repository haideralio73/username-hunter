# Username Hunter

Check username availability across **429+ platforms** concurrently. Generates rich HTML reports, exports to JSON/CSV/Markdown, and caches results for instant re-checks. Built for OSINT engineers.

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Check a username
python username_hunter.py --username "target_user"

# Deep OSINT mode (username + email correlation + analysis)
python username_hunter.py --username "target_user" --deep

# Check with category filter
python username_hunter.py --username "target_user" --category "Social,Development"

# Export all formats
python username_hunter.py --username "target_user" --md --json --csv
```

## Features

- **429+ platforms** across 19 categories (Social, Gaming, Development, Design, Music, Video, Crypto, Security, OSINT, etc.)
- **50 concurrent workers** — checks all platforms in seconds
- **Smart detection** — distinguishes FOUND, NOT_FOUND, SOFT_404 (fake pages), and ERROR
- **Adaptive soft-404 detection** — per-platform response-time thresholds + content-length heuristics + keyword matching
- **User-Agent rotation** — rotates through 10 realistic browser UAs to avoid detection
- **Email correlation** — generates and checks likely email patterns from username (`--emails` or `--deep`)
- **Deep OSINT mode** — comprehensive analysis with username pattern detection, entropy scoring, and email validation (`--deep`)
- **Result caching** — re-checking the same username is instant (zero network requests)
- **Multiple export formats** — HTML report (interactive, dark mode), Markdown table, JSON, CSV
- **Category filters** — only check the platforms you care about (`--category "Gaming,Social"`)
- **Batch mode** — check multiple usernames from a file (`--file usernames.txt`)
- **Availability score** — 0–100% + username entropy rating
- **Username suggestions** — generates alternative names when your pick is taken
- **Proxy support** — route through HTTP/HTTPS proxy
- **Config file** — persistent defaults in `~/.username_hunter/config.json`
- **OSINT platforms** — includes breach checkers, leak databases, social media analytics, security tools

## Installation

### Requirements

- Python 3.10+
- pip

### Steps

```bash
# Clone or download the files, then:
pip install -r requirements.txt
```

That's it. No setup scripts, no config needed.

## Usage

### Basic

```bash
python username_hunter.py --username "johndoe"
```

Checks `johndoe` across all 350+ platforms. Saves `johndoe_report.html` and opens it in your browser.

### All Options

```
python username_hunter.py --username <name>           # Single username
python username_hunter.py --file <path>               # Batch from file
python username_hunter.py --username <name> --workers 100  # More concurrency
python username_hunter.py --username <name> --timeout 10   # Longer timeout
python username_hunter.py --username <name> --proxy http://127.0.0.1:8080
python username_hunter.py --username <name> --category "Social,Gaming"
python username_hunter.py --username <name> --md --json --csv
python username_hunter.py --username <name> --no-cache    # Skip cached results
python username_hunter.py --username <name> --no-report   # Terminal only
python username_hunter.py --username <name> --no-browser  # Don't open report
python username_hunter.py --username <name> --verbose     # Show found profiles
python username_hunter.py --username <name> --no-verify   # Skip SSL checks
python username_hunter.py --username <name> -o ./reports/ # Custom output dir
python username_hunter.py --username <name> --deep        # Deep OSINT mode
python username_hunter.py --username <name> --emails      # Check email patterns
```

### Category Filtering

Only check the platforms you want:

```bash
python username_hunter.py --username "johndoe" --category "Social"
python username_hunter.py --username "johndoe" --category "Gaming,Music,Video"
```

Available categories: Social, Gaming, Development, Design, Music, Video, Photo, Writing, Professional, Freelance, Shopping, Crypto, Security, Tech, Productivity, Creative, Entertainment, Sports, Reference

### Batch Mode

Create a text file with one username per line:

```
alice
bob
charlie
```

Then run:

```bash
python username_hunter.py --file usernames.txt --category "Social"
```

Each username gets its own report. Results are cached independently.

### Export Formats

| Flag | Format | File Name |
|------|--------|-----------|
| _(default)_ | HTML (interactive) | `{username}_report.html` |
| `--md` | Markdown | `{username}_report.md` |
| `--json` | JSON | `{username}_results.json` |
| `--csv` | CSV | `{username}_results.csv` |

Combine them freely:

```bash
python username_hunter.py --username "johndoe" --md --json
```

## Output

### Terminal Summary

After checking all platforms, you get a color-coded summary:

```
┌───────────┬───────┐
│ Status    │ Count │
├───────────┼───────┤
│ FOUND     │    64 │
│ NOT FOUND │    33 │
│ SOFT 404  │     0 │
│ ERROR     │    15 │
│ TOTAL     │   112 │
│ Time      │ 22.4s │
└───────────┴───────┘

Username 'octocat' is taken on 64/112 platforms (57.1%)
Availability: 29.5%  Entropy: 30/100
Available on 33 platforms (including 0 soft matches)
Similar available usernames: octocat8, octocat9, o.ctocat, oc_tocat
```

### HTML Report

The HTML report is a self-contained file with:

- Dark theme with color-coded status badges (green=found, red=not found, yellow=soft 404, gray=error)
- Summary stats cards (total, taken, available, soft 404s, errors, score)
- Availability score percentage and entropy rating
- Search box — type to filter platforms in real time
- Status filter buttons — click to show only Taken / Available / Errors
- Progress bar showing taken vs total ratio
- Clickable platform links (opens profile in new tab)
- Click-to-copy username suggestions
- Timestamp and elapsed time

No internet required — open the file in any browser.

### Markdown Report

Clean markdown suitable for sharing on GitHub, GitLab, or embedding in docs.

### JSON Report

Machine-readable for integration with other tools.

## Caching

Results are cached automatically to `~/.username_hunter/cache/`. The cache key includes both the username and the set of platforms checked, so different category filters don't collide.

- **TTL:** 24 hours
- **Instant re-checks:** Running the same query twice returns cached results in 0.0s
- **Bypass:** Use `--no-cache` to force a fresh check
- **Clear:** Delete `~/.username_hunter/cache/` to clear all caches

## Config File

Persistent defaults can be set in `~/.username_hunter/config.json`:

```json
{
  "workers": 100,
  "timeout": 10,
  "category": "Social,Development",
  "proxy": "http://127.0.0.1:8080"
}
```

CLI flags always take precedence over config file values.

## How It Works

1. Loads all platform URL templates from `platforms.json`
2. For each platform, sends a HEAD request (or GET for content-based checks)
3. Classifies the result:
   - **FOUND** — HTTP 200 + no "not found" keywords in body
   - **NOT_FOUND** — HTTP 404/410, or redirect to login/signup/404 page
   - **SOFT_404** — HTTP 200 but response time < adaptive threshold or "not found" keywords detected (fake profile page)
   - **ERROR** — Timeout, connection refused, DNS failure, SSL error, etc.
4. Retries transient failures (timeouts, connection errors) up to 2 times with exponential backoff + jitter
5. Detects rate limiting (HTTP 429) and backs off using `Retry-After` header
6. All 429+ checks run concurrently via `ThreadPoolExecutor`
7. Results are cached to disk, saved as HTML/MD/JSON/CSV, and printed to terminal
8. (Optional) Deep OSINT mode generates email patterns and checks MX validity

## Project Structure

```
username_hunter.py      # Main tool (single file)
platforms.json          # 429+ platform definitions
requirements.txt        # Python dependencies
README.md               # This file
```

That's it — only 3 files to deploy.

## OSINT Use Cases

- **Username enumeration** — Find all social media accounts for a target username
- **Email correlation** — Generate likely email patterns and verify MX records
- **Account takeover research** — Identify platforms where username is registered
- **Brand monitoring** — Check if a brand name is taken across platforms
- **Investigative research** — Cross-reference usernames across multiple services
- **Breach detection** — Check if username appears in known breach databases (via OSINT platforms)

## Disclaimer

This tool sends HTTP requests to public-facing websites to check if a username/profile page exists. It does not scrape data, bypass authentication, or violate any terms of service. Use responsibly and respect each platform's rate limits.
