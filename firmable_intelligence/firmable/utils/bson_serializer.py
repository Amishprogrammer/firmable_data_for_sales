MIN_INT64 = -(2**63)
MAX_INT64 = (2**63) - 1


def make_bson_safe(value):
    if isinstance(value, bool):
        return value

    if isinstance(value, int):
        if value < MIN_INT64 or value > MAX_INT64:
            return str(value)
        return value

    if isinstance(value, dict):
        result = {}

        for key, item in value.items():
            # SSL certificate serial numbers are identifiers, not quantities.
            if key == "serial" and isinstance(item, int):
                result[str(key)] = str(item)
            else:
                result[str(key)] = make_bson_safe(item)

        return result

    if isinstance(value, (list, tuple)):
        return [make_bson_safe(item) for item in value]

    return value