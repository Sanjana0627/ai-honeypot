import os
import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY")
IPINFO_TOKEN = os.getenv("IPINFO_TOKEN")

def lookup_ip(ip: str) -> dict:
    result = {
        "ip": ip,
        "country": "Unknown",
        "isp": "Unknown",
        "is_tor": False,
        "is_vpn": False,
        "abuse_score": 0,
        "total_reports": 0
    }

    # ipinfo.io - geolocation
    try:
        url = f"https://ipinfo.io/{ip}/json"
        params = {"token": IPINFO_TOKEN} if IPINFO_TOKEN else {}
        r = requests.get(url, params=params, timeout=5)
        if r.status_code == 200:
            data = r.json()
            result["country"] = data.get("country", "Unknown")
            result["isp"] = data.get("org", "Unknown")
            result["city"] = data.get("city", "Unknown")
            result["is_tor"] = data.get("privacy", {}).get("tor", False)
            result["is_vpn"] = data.get("privacy", {}).get("vpn", False)
    except Exception as e:
        print(f"ipinfo error: {e}")

    # AbuseIPDB - reputation
    try:
        if ABUSEIPDB_KEY:
            url = "https://api.abuseipdb.com/api/v2/check"
            headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
            params = {"ipAddress": ip, "maxAgeInDays": 90}
            r = requests.get(url, headers=headers, params=params, timeout=5)
            if r.status_code == 200:
                data = r.json().get("data", {})
                result["abuse_score"] = data.get("abuseConfidenceScore", 0)
                result["total_reports"] = data.get("totalReports", 0)
    except Exception as e:
        print(f"AbuseIPDB error: {e}")

    return result


if __name__ == "__main__":
    test = lookup_ip("8.8.8.8")
    print(test)
