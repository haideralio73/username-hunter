# Changelog

## [2.0.0] - 2024-12-27

### Added
- **Deep OSINT mode** (`--deep`) - Comprehensive username analysis with email correlation and pattern detection
- **Email correlation** (`--emails`) - Generate and check likely email patterns from username
- **User-Agent rotation** - Pool of 10 realistic browser UAs to avoid detection
- **Adaptive soft-404 detection** - Per-platform response-time thresholds and content-length heuristics
- **80+ new OSINT platforms** including:
  - Security tools: IntelX, Shodan, Censys, VirusTotal, GreyNoise
  - Breach checkers: Have I Been Pwned, DeHashed, LeakPeek
  - Social analytics: Social Blade, NoxInfluencer, HypeAuditor
  - Username OSINT: Sherlock, Maigret, WhatsMyName, Blackbird
  - Gaming OSINT: OP.GG, Tracker.gg, FACEIT, NameMC
  - Instagram/TikTok viewers: Picuki, Imginn, Dumpor, Inflact
- **Full browser headers** - Accept, Accept-Language, Sec-Fetch-*, Cache-Control headers
- **Common email domains list** - 16+ major email providers for pattern generation
- **Username pattern analysis** - Detects repeated characters, numbers, short names
- **Comprehensive test suite** - 118 tests covering all components

### Fixed
- **214 platforms** with empty `not_found_keywords` - All now have proper content-based detection
- Changed `check_type` from `"status"` to `"content"` for platforms requiring body scanning
- Fixed platform accuracy for 429+ total platforms

### Changed
- Platform count increased from 352 to 429
- All platforms now have `not_found_keywords` for accurate detection
- Improved soft-404 detection with adaptive per-platform thresholds

## [1.0.0] - Initial Release

- Basic username checking across 350+ platforms
- Concurrent HTTP checks with ThreadPoolExecutor
- HTML report generation with dark theme
- JSON, CSV, Markdown export formats
- Result caching with 24-hour TTL
- Category filtering
- Proxy support
- Rate limiting detection and backoff
