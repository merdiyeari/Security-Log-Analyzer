import re
import csv
from collections import defaultdict
from datetime import datetime

LOG_FILE = "sample_auth.log"
OUTPUT_CSV = "suspicious_ips_report.csv"
THRESHOLD = 5  # Brute-force uyarısı için minimum başarısız deneme eşiği

def analyze_logs(file_path, threshold):
    failed_attempts = defaultdict(list)
    ip_pattern = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
    time_pattern = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)")

    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            ip_match = ip_pattern.search(line)
            if ip_match:
                username = ip_match.group(1)
                ip_address = ip_match.group(2)
                time_match = time_pattern.search(line)
                timestamp = time_match.group(1) if time_match else "Unknown"
                
                failed_attempts[ip_address].append({
                    "timestamp": timestamp,
                    "username": username
                })

    return failed_attempts

def generate_report(failed_attempts, threshold, output_file):
    print("\n--- SECURITY LOG ANALYSIS SUMMARY ---")
    print(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Brute-Force Threshold: {threshold} failed attempts\n")

    suspicious_records = []

    for ip, attempts in failed_attempts.items():
        count = len(attempts)
        status = "HIGH RISK (Brute-Force)" if count >= threshold else "LOW RISK (Suspicious)"
        target_users = ", ".join(sorted(set(a["username"] for a in attempts)))
        first_seen = attempts[0]["timestamp"]
        last_seen = attempts[-1]["timestamp"]

        print(f"[!] IP: {ip:<16} | Attempts: {count:<3} | Status: {status} | Targets: {target_users}")

        if count >= threshold:
            suspicious_records.append({
                "IP_Address": ip,
                "Failed_Attempts": count,
                "Threat_Level": "HIGH",
                "Targeted_Users": target_users,
                "First_Seen": first_seen,
                "Last_Seen": last_seen
            })

    with open(output_file, "w", newline="", encoding="utf-8") as csvfile:
        fieldnames = ["IP_Address", "Failed_Attempts", "Threat_Level", "Targeted_Users", "First_Seen", "Last_Seen"]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(suspicious_records)

    print(f"\n[+] Report exported successfully to: {output_file}")

if __name__ == "__main__":
    results = analyze_logs(LOG_FILE, THRESHOLD)
    generate_report(results, THRESHOLD, OUTPUT_CSV)