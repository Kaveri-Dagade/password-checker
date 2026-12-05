import re
import hashlib
import requests

def check_strength(password):
    score = 0
    feedback = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 12 characters.")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add uppercase letters.")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add lowercase letters.")

    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Include numbers.")

    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        score += 1
    else:
        feedback.append("Include special characters.")

    return score, feedback

def check_breach(password):
    sha1_password = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_password[:5], sha1_password[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    response = requests.get(url, timeout=5)

    if response.status_code != 200:
        raise RuntimeError(f"API error: {response.status_code}")

    hashes = (line.split(":") for line in response.text.splitlines())
    for hash_suffix, count in hashes:
        if hash_suffix == suffix:
            return int(count)
    return 0 

import math

def check_targeted_context(password, context_words):
    """Simulates targeted OSINT attacks using user-provided context (name, year, city)."""
    if not context_words:
        return []
    
    warnings = []
    pw_lower = password.lower()
    # Basic l33tspeak normalization
    normalized = pw_lower.translate(str.maketrans("@$013!", "asoiei"))

    for word in context_words:
        clean_word = word.strip().lower()
        if len(clean_word) < 3:
            continue
        if clean_word in pw_lower or clean_word in normalized:
            warnings.append(f"Targeted Risk: Contains recognizable personal info ('{word.strip()}'), vulnerable to OSINT dictionary attacks.")
        elif clean_word[::-1] in pw_lower:
            warnings.append(f"Targeted Risk: Contains reversed personal info ('{word.strip()}').")
    return warnings

def estimate_hash_survival(password):
    """Calculates entropy bits and compares crack resistance across weak vs. modern hashing."""
    pool = 0
    if any(c.islower() for c in password): pool += 26
    if any(c.isupper() for c in password): pool += 26
    if any(c.isdigit() for c in password): pool += 10
    if any(not c.isalnum() for c in password): pool += 32

    entropy = len(password) * math.log2(pool) if pool > 0 else 0
    combinations = 2 ** entropy

    # Approximate offline GPU cluster speeds (guesses per second)
    md5_seconds = combinations / 100_000_000_000      # ~100 Billion/sec (Unsalted MD5)
    argon2_seconds = combinations / 10_000            # ~10 Thousand/sec (Argon2id)

    def format_time(sec):
        if sec < 1: return "Instant (< 1 second)"
        if sec < 60: return f"{int(sec)} seconds"
        if sec < 3600: return f"{int(sec // 60)} minutes"
        if sec < 86400: return f"{int(sec // 3600)} hours"
        if sec < 31536000: return f"{int(sec // 86400)} days"
        years = sec / 31536000
        return f"{years:,.0f} years" if years < 1_000_000 else "Millions of years+"

    return {
        "entropy": round(entropy, 1),
        "md5_time": format_time(md5_seconds),
        "argon2_time": format_time(argon2_seconds)
    }