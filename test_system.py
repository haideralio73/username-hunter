#!/usr/bin/env python3
"""Comprehensive test suite for Username Hunter OSINT tool."""

import json
import os
import sys
import tempfile
import shutil
from pathlib import Path
from unittest.mock import patch, MagicMock
from io import StringIO

# Add parent dir to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Import all modules
from username_hunter import (
    load_platforms,
    validate_username,
    generate_suggestions,
    compute_username_entropy,
    generate_email_patterns,
    check_email_availability,
    detect_soft_404,
    get_soft_404_threshold,
    availability_score,
    format_time,
    filter_platforms_by_category,
    build_session,
    get_random_user_agent,
    USER_AGENTS,
    Status,
    PlatformConfig,
    PlatformResult,
    SOFT_404_THRESHOLD_MS,
    COMMON_DOMAINS,
)


class TestResult:
    def __init__(self, name, passed, details=""):
        self.name = name
        self.passed = passed
        self.details = details


results = []


def test(name, condition, details=""):
    """Register a test result."""
    results.append(TestResult(name, condition, details))
    status = "PASS" if condition else "FAIL"
    print(f"  [{status}] {name}" + (f" - {details}" if details and not condition else ""))


# ══════════════════════════════════════════════════════════════════════════════
# 1. IMPORT & SYNTAX TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("1. IMPORT & SYNTAX VALIDATION")
print("=" * 70)

test("Module imports successfully", True)
test("All required classes available", all([
    hasattr(Status, 'FOUND'),
    hasattr(Status, 'NOT_FOUND'),
    hasattr(Status, 'SOFT_404'),
    hasattr(Status, 'ERROR'),
]))
test("Status enum values correct", Status.FOUND.value is not None)


# ══════════════════════════════════════════════════════════════════════════════
# 2. PLATFORM LOADING TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("2. PLATFORM LOADING & VALIDATION")
print("=" * 70)

platforms_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "platforms.json")

try:
    platforms = load_platforms(platforms_path)
    test("platforms.json loads successfully", True)
    test(f"Platform count >= 400", len(platforms) >= 400, f"count={len(platforms)}")
except Exception as e:
    test("platforms.json loads successfully", False, str(e))
    platforms = {}

# Validate platform structure
if platforms:
    required_fields = ["name", "url_template", "category", "check_type", "not_found_keywords"]
    invalid = []
    for key, p in platforms.items():
        for field in required_fields:
            if not hasattr(p, field):
                invalid.append(f"{key}.{field}")
    test("All platforms have required fields", len(invalid) == 0, f"missing: {invalid[:5]}")

    # Check no empty not_found_keywords
    empty_kw = [k for k, p in platforms.items() if not p.not_found_keywords]
    test("All platforms have not_found_keywords", len(empty_kw) == 0, f"empty: {len(empty_kw)}")

    # Check categories
    categories = set(p.category for p in platforms.values())
    test("Categories exist", len(categories) >= 10, f"found: {sorted(categories)}")

    # Check specific critical platforms exist
    critical_platforms = ["github", "twitter", "instagram", "linkedin", "reddit", "facebook"]
    missing = [p for p in critical_platforms if p not in platforms]
    test("Critical platforms present", len(missing) == 0, f"missing: {missing}")


# ══════════════════════════════════════════════════════════════════════════════
# 3. USERNAME VALIDATION TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("3. USERNAME VALIDATION")
print("=" * 70)

test("Valid username 'johndoe'", validate_username("johndoe") is None)
test("Valid username 'john_doe'", validate_username("john_doe") is None)
test("Valid username 'john.doe'", validate_username("john.doe") is None)
test("Valid username 'john-doe'", validate_username("john-doe") is None)
test("Valid username 'john123'", validate_username("john123") is None)
test("Empty username rejected", validate_username("") is not None)
test("Single char rejected", validate_username("a") is not None)
test("Too long rejected", validate_username("a" * 65) is not None)
test("Spaces rejected", validate_username("john doe") is not None)
test("Special chars rejected", validate_username("john@doe") is not None)
test("Starts with underscore rejected", validate_username("_johndoe") is not None)
test("Starts with dot rejected", validate_username(".johndoe") is not None)


# ══════════════════════════════════════════════════════════════════════════════
# 4. USER-AGENT ROTATION TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("4. USER-AGENT ROTATION")
print("=" * 70)

test("User-Agent pool has 10+ entries", len(USER_AGENTS) >= 10)
test("All UAs are strings", all(isinstance(ua, str) for ua in USER_AGENTS))
test("All UAs contain 'Mozilla'", all("Mozilla" in ua for ua in USER_AGENTS))
test("get_random_user_agent() returns string", isinstance(get_random_user_agent(), str))
test("get_random_user_agent() returns different UAs", len(set(get_random_user_agent() for _ in range(20))) > 1)

# Test session building
session = build_session()
test("Session builds successfully", session is not None)
test("Session has randomized UA", session.headers.get("User-Agent") in USER_AGENTS)
test("Session has Accept header", "Accept" in session.headers)
test("Session has Sec-Fetch headers", "Sec-Fetch-Dest" in session.headers)
session.close()


# ══════════════════════════════════════════════════════════════════════════════
# 5. EMAIL PATTERN GENERATION TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("5. EMAIL PATTERN GENERATION")
print("=" * 70)

emails = generate_email_patterns("johndoe")
test("Email generation returns list", isinstance(emails, list))
test("Email generation produces 50+ patterns", len(emails) >= 50, f"count={len(emails)}")
test("Emails contain @", all("@" in e for e in emails))
test("Emails contain common domains", any("gmail.com" in e for e in emails))
test("Emails contain username part", any("johndoe" in e for e in emails))

# Test with separators
test("Emails with dots", any("." in e.split("@")[0] for e in emails))
test("Emails with underscores", any("_" in e.split("@")[0] for e in emails))
test("Emails with hyphens", any("-" in e.split("@")[0] for e in emails))

# Test with short username
short_emails = generate_email_patterns("ab")
test("Short username emails generated", len(short_emails) > 0)


# ══════════════════════════════════════════════════════════════════════════════
# 6. SOFT-404 ADAPTIVE DETECTION TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("6. SOFT-404 ADAPTIVE DETECTION")
print("=" * 70)

# Test threshold retrieval
test("Default threshold is 100ms", get_soft_404_threshold("unknown") == SOFT_404_THRESHOLD_MS)
test("GitHub threshold is 50ms", get_soft_404_threshold("github") == 50)
test("Twitter threshold is 200ms", get_soft_404_threshold("twitter") == 200)

# Test detection function
is_soft, reason = detect_soft_404(30, 200, "", 1000, "github", ["not found"])
test("Fast response detected", is_soft, reason)

is_soft, reason = detect_soft_404(200, 200, "", 1000, "github", ["not found"])
test("Slow response not flagged", not is_soft)

is_soft, reason = detect_soft_404(50, 200, "page not found", 200, "github", ["not found"])
test("Small page + keyword detected", is_soft, reason)

is_soft, reason = detect_soft_404(200, 200, "does not exist", 5000, "generic", ["not found"])
test("Generic 404 indicator detected", is_soft, reason)

is_soft, reason = detect_soft_404(200, 200, "normal content", 10000, "github", ["not found"])
test("Normal content not flagged", not is_soft)

is_soft, reason = detect_soft_404(200, 404, "", 0, "github", ["not found"])
test("404 status not soft-404", not is_soft)


# ══════════════════════════════════════════════════════════════════════════════
# 7. USERNAME SUGGESTIONS TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("7. USERNAME SUGGESTIONS")
print("=" * 70)

suggestions = generate_suggestions("johndoe", count=5)
test("Suggestions returns list", isinstance(suggestions, list))
test("Suggestions count <= requested", len(suggestions) <= 5)
test("Suggestions don't include original", "johndoe" not in suggestions)
test("Suggestions are unique", len(suggestions) == len(set(suggestions)))

# Test with empty input
empty_suggestions = generate_suggestions("")
test("Empty username returns empty list", len(empty_suggestions) == 0)

# Test prefixes/suffixes
suggestions = generate_suggestions("test", count=30)
test("Suggestions include prefixed", any(s.startswith("the") or s.startswith("real") or s.startswith("im") for s in suggestions))
test("Suggestions include suffixed", any(s.endswith("official") or s.endswith("real") or s.endswith("hq") or s.endswith("app") for s in suggestions))


# ══════════════════════════════════════════════════════════════════════════════
# 8. ENTROPY CALCULATION TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("8. USERNAME ENTROPY CALCULATION")
print("=" * 70)

test("Entropy is integer", isinstance(compute_username_entropy("test"), int))
test("Entropy range 0-100", 0 <= compute_username_entropy("test") <= 100)
test("Short username low entropy", compute_username_entropy("ab") <= compute_username_entropy("abcdefgh1234"))
test("Complex username high entropy", compute_username_entropy("MyComplex_Us3r-2024") >= 50)
test("Simple username low entropy", compute_username_entropy("test") <= 30)
test("Common username lower than unique", compute_username_entropy("admin") <= compute_username_entropy("xyz789"))


# ══════════════════════════════════════════════════════════════════════════════
# 9. AVAILABILITY SCORE TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("9. AVAILABILITY SCORE CALCULATION")
print("=" * 70)

# Create mock results
def make_result(status):
    return PlatformResult(
        platform_key="test",
        platform_name="Test",
        url_checked="https://test.com/user",
        profile_url="https://test.com/user",
        status=status,
        http_status=200,
        response_time_ms=100,
    )

all_found = [make_result(Status.FOUND) for _ in range(10)]
all_available = [make_result(Status.NOT_FOUND) for _ in range(10)]
mixed = [make_result(Status.FOUND) for _ in range(5)] + [make_result(Status.NOT_FOUND) for _ in range(5)]

test("All found = 0%", availability_score(all_found) == 0.0)
test("All available = 100%", availability_score(all_available) == 100.0)
test("50/50 = 50%", availability_score(mixed) == 50.0)
test("Empty results = 0%", availability_score([]) == 0.0)


# ══════════════════════════════════════════════════════════════════════════════
# 10. FORMAT TIME TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("10. TIME FORMATTING")
print("=" * 70)

test("Seconds format", "s" in format_time(5.0))
test("Minutes format", "m" in format_time(65.0))
test("Zero seconds", format_time(0.0) == "0.0s")
test("One minute", "1m" in format_time(60.0))


# ══════════════════════════════════════════════════════════════════════════════
# 11. CATEGORY FILTERING TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("11. CATEGORY FILTERING")
print("=" * 70)

if platforms:
    filtered = filter_platforms_by_category(platforms, ["Social"])
    test("Filter Social category", len(filtered) > 0)
    test("All filtered are Social", all(p.category == "Social" for p in filtered.values()))

    filtered_multi = filter_platforms_by_category(platforms, ["Social", "Gaming"])
    test("Multi-category filter", len(filtered_multi) > len(filtered))

    filtered_empty = filter_platforms_by_category(platforms, ["NonExistent"])
    test("Non-existent category returns empty", len(filtered_empty) == 0)


# ══════════════════════════════════════════════════════════════════════════════
# 12. EMAIL AVAILABILITY CHECK TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("12. EMAIL AVAILABILITY CHECK")
print("=" * 70)

session = build_session()
email_result = check_email_availability(session, "test@gmail.com")
test("Email check returns dict", isinstance(email_result, dict))
test("Email check has 'email' field", "email" in email_result)
test("Email check has 'domain' field", "domain" in email_result)
test("Email check has 'mx_valid' field", "mx_valid" in email_result)
test("Gmail domain valid MX", email_result["mx_valid"] == True)

email_result_invalid = check_email_availability(session, "test@invalid-domain-xyz-12345.com")
test("Invalid domain MX check", email_result_invalid["mx_valid"] == False)
session.close()


# ══════════════════════════════════════════════════════════════════════════════
# 13. PLATFORM RESULT DATA CLASS TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("13. PLATFORM RESULT DATA CLASS")
print("=" * 70)

pr_found = PlatformResult(
    platform_key="github", platform_name="GitHub",
    url_checked="https://github.com/test", profile_url="https://github.com/test",
    status=Status.FOUND, http_status=200, response_time_ms=150,
)
pr_not_found = PlatformResult(
    platform_key="github", platform_name="GitHub",
    url_checked="https://github.com/test", profile_url="https://github.com/test",
    status=Status.NOT_FOUND, http_status=404, response_time_ms=150,
)

test("FOUND is_taken", pr_found.is_taken == True)
test("FOUND not available", pr_found.is_available == False)
test("NOT_FOUND is_available", pr_not_found.is_available == True)
test("NOT_FOUND not taken", pr_not_found.is_taken == False)
test("Status str", str(Status.FOUND) == "FOUND")
test("Status color", Status.FOUND.color == "green")
test("Status hex_color", Status.FOUND.hex_color == "#2ea043")


# ══════════════════════════════════════════════════════════════════════════════
# 14. PLATFORM CONFIG DATA CLASS TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("14. PLATFORM CONFIG DATA CLASS")
print("=" * 70)

pc = PlatformConfig(
    key="github", name="GitHub",
    url_template="https://github.com/{username}",
    category="Development", check_type="content",
    not_found_keywords=["not found"],
)
test("PlatformConfig key", pc.key == "github")
test("PlatformConfig name", pc.name == "GitHub")
test("PlatformConfig url works", "{username}" in pc.url_template)
test("PlatformConfig has keywords", len(pc.not_found_keywords) > 0)


# ══════════════════════════════════════════════════════════════════════════════
# 15. COMMON DOMAINS TEST
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("15. COMMON EMAIL DOMAINS")
print("=" * 70)

test("Common domains list exists", len(COMMON_DOMAINS) > 0)
test("Gmail in domains", "gmail.com" in COMMON_DOMAINS)
test("Yahoo in domains", "yahoo.com" in COMMON_DOMAINS)
test("Outlook in domains", "outlook.com" in COMMON_DOMAINS)
test("ProtonMail in domains", "protonmail.com" in COMMON_DOMAINS)
test("16+ domains available", len(COMMON_DOMAINS) >= 16)


# ══════════════════════════════════════════════════════════════════════════════
# 16. EDGE CASE TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("16. EDGE CASES")
print("=" * 70)

test("Unicode username validation", validate_username("café") is not None)
test("Emoji username validation", validate_username("😀test") is not None)
test("Very long username", validate_username("a" * 100) is not None)
test("Numbers only valid", validate_username("12345") is None)
test("Dots only invalid", validate_username("...") is not None)
test("Entropy empty string", compute_username_entropy("") <= 25)
test("Suggestions None input", generate_suggestions(None) == [])


# ══════════════════════════════════════════════════════════════════════════════
# 17. CLI ARGUMENT PARSING TESTS
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("17. CLI ARGUMENT PARSING")
print("=" * 70)

from username_hunter import create_parser

parser = create_parser()

# Test basic arguments
args = parser.parse_args(["--username", "test"])
test("Parse --username", args.username == "test")
test("Parse --username no --file", args.file is None)

args = parser.parse_args(["--file", "users.txt"])
test("Parse --file", args.file == "users.txt")

args = parser.parse_args(["-u", "test", "-w", "100", "-t", "15"])
test("Parse -w workers", args.workers == 100)
test("Parse -t timeout", args.timeout == 15)

args = parser.parse_args(["-u", "test", "--proxy", "http://proxy:8080"])
test("Parse --proxy", args.proxy == "http://proxy:8080")

args = parser.parse_args(["-u", "test", "--category", "Social,Gaming"])
test("Parse --category", args.category == "Social,Gaming")

args = parser.parse_args(["-u", "test", "--deep"])
test("Parse --deep flag", args.deep == True)

args = parser.parse_args(["-u", "test", "--emails"])
test("Parse --emails flag", args.emails == True)

args = parser.parse_args(["-u", "test", "--md", "--json", "--csv"])
test("Parse --md flag", args.md == True)
test("Parse --json flag", args.json == True)
test("Parse --csv flag", args.csv == True)

args = parser.parse_args(["-u", "test", "--no-cache", "--no-report", "--no-browser"])
test("Parse --no-cache", args.no_cache == True)
test("Parse --no-report", args.no_report == True)
test("Parse --no-browser", args.no_browser == True)


# ══════════════════════════════════════════════════════════════════════════════
# SUMMARY
# ══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 70)
print("TEST SUMMARY")
print("=" * 70)

passed = sum(1 for r in results if r.passed)
failed = sum(1 for r in results if not r.passed)
total = len(results)

print("\n  Total tests: {}".format(total))
print("  Passed:      {}".format(passed))
print("  Failed:      {}".format(failed))
print("  Pass rate:   {:.1f}%".format(passed/total*100))

if failed > 0:
    print("\n  Failed tests:")
    for r in results:
        if not r.passed:
            print("    X {}: {}".format(r.name, r.details))

print("\n" + "=" * 70)
if failed == 0:
    print("  *** ALL TESTS PASSED - SYSTEM FULLY OPERATIONAL ***")
else:
    print("  WARNING: {} TEST(S) FAILED - REVIEW REQUIRED".format(failed))
print("=" * 70)

sys.exit(0 if failed == 0 else 1)
