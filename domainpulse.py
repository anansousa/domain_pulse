import requests
import pandas as pd
import time
import os
from datetime import datetime
from dotenv import load_dotenv
from colorama import Fore, Style, init

# Initialize colorama
init(autoreset=True)

# Load API key from .env file
load_dotenv()
API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

# -----------------------------------------------
# LIST OF DOMAINS TO CHECK
# Add or remove domains from this list as needed
# -----------------------------------------------
DOMAINS = [
    "google.com",
    "github.com",
    "malware.wicar.org",
    "example.com",
    "phishtank.com",
]

def check_domain(domain):
    """Query VirusTotal API for a single domain."""
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": API_KEY}

    try:
        response = requests.get(url, headers=headers)

        if response.status_code == 200:
            data = response.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            categories = data["data"]["attributes"].get("categories", {})
            category = list(categories.values())[0] if categories else "unknown"

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = sum(stats.values())

            if malicious > 0:
                verdict = "malicious"
            elif suspicious > 0:
                verdict = "suspicious"
            else:
                verdict = "clean"

            return {
                "domain": domain,
                "verdict": verdict,
                "malicious_count": malicious,
                "suspicious_count": suspicious,
                "total_engines": total,
                "category": category,
                "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }

        else:
            return {
                "domain": domain,
                "verdict": "error",
                "malicious_count": None,
                "suspicious_count": None,
                "total_engines": None,
                "category": f"HTTP {response.status_code}",
                "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }

    except Exception as e:
        return {
            "domain": domain,
            "verdict": "error",
            "malicious_count": None,
            "suspicious_count": None,
            "total_engines": None,
            "category": str(e),
            "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }


def print_result(result):
    """Print a single result with color coding."""
    domain = result["domain"]
    verdict = result["verdict"]

    if verdict == "malicious":
        color = Fore.RED
    elif verdict == "suspicious":
        color = Fore.YELLOW
    elif verdict == "clean":
        color = Fore.GREEN
    else:
        color = Fore.WHITE

    print(f"{color}{domain:<35}{Style.RESET_ALL} → {color}{verdict.upper()}{Style.RESET_ALL} "
          f"(malicious: {result['malicious_count']}, suspicious: {result['suspicious_count']})")


def main():
    if not API_KEY:
        print(Fore.RED + "ERROR: No API key found. Make sure your .env file contains VIRUSTOTAL_API_KEY=your_key_here")
        return

    print(Fore.CYAN + "\nDomainPulse - Domain Threat Intelligence")
    print(Fore.CYAN + f"   Checking {len(DOMAINS)} domains...\n")

    results = []

    for i, domain in enumerate(DOMAINS):
        print(f"   [{i+1}/{len(DOMAINS)}] Checking {domain}...", end=" ", flush=True)
        result = check_domain(domain)
        results.append(result)
        print_result(result)

        # Rate limit: wait 15 seconds between requests (free tier = 4/min)
        if i < len(DOMAINS) - 1:
            print(f"   {Fore.WHITE}   Waiting 15s for rate limit...{Style.RESET_ALL}")
            time.sleep(15)

    # Save results to CSV
    os.makedirs("output", exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_file = f"output/domain_report_{timestamp}.csv"

    df = pd.DataFrame(results)
    df.to_csv(output_file, index=False)

    print(Fore.CYAN + f"\nDone! Report saved to: {output_file}\n")

    # Summary
    malicious = sum(1 for r in results if r["verdict"] == "malicious")
    suspicious = sum(1 for r in results if r["verdict"] == "suspicious")
    clean = sum(1 for r in results if r["verdict"] == "clean")

    print(f"   Malicious:  {malicious}")
    print(f"   Suspicious: {suspicious}")
    print(f"   Clean:      {clean}\n")


if __name__ == "__main__":
    main()
