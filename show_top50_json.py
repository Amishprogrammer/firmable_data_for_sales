
import json
import ijson
from decimal import Decimal

INPUT_FILE = "/Users/amish/Downloads/b2_download_file_by_id_decompressed.json"
OUTPUT_FILE = "/Users/amish/Downloads/top_50.json"

LIMIT = 500

records = []

with open(INPUT_FILE, "rb") as f:
    parser = ijson.items(
        f,
        "",
        multiple_values=True
    )

    for record in parser:
        records.append(record)

        if len(records) >= LIMIT:
            break

# Convert Decimal values into JSON-compatible numbers
def decimal_converter(obj):
    if isinstance(obj, Decimal):
        return float(obj)
    raise TypeError(f"Type {type(obj)} not serializable")

# Save extracted records
with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    json.dump(
        records,
        f,
        indent=2,
        ensure_ascii=False,
        default=decimal_converter
    )

print(f"\nExtracted {len(records)} records")
print(f"Saved to: {OUTPUT_FILE}")

# Display records
for index, record in enumerate(records, 1):
    print(f"\n--- RECORD {index} ---")
    print(json.dumps(
        record,
        indent=2,
        ensure_ascii=False,
        default=decimal_converter
    ))
