import json
from pathlib import Path

from validator import validate_finding
from generator import generate_cbom, save_cbom

base_path = Path(__file__).parent

input_path = base_path / "common-findings.json"
output_path = base_path / "cbom-output.json"

with open(input_path, "r", encoding="utf-8") as file:
    data = json.load(file)

findings = data["findings"]

valid_findings = []
invalid_count = 0

print("CryptoBOM-Guard - CBOM Engine")
print("Total Findings:", len(findings))

for finding in findings:
    valid, message = validate_finding(finding)

    if valid:
        valid_findings.append(finding)
        print("Accepted:", finding["algorithm"])
    else:
        invalid_count += 1
        print("Rejected:", message)

print("Valid Findings:", len(valid_findings))
print("Invalid Findings:", invalid_count)

cbom = generate_cbom(valid_findings)

save_cbom(cbom, output_path)

print("CBOM generated successfully!")
print("Output:", output_path)
