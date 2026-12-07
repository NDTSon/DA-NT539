import json


def isolate_untrusted(text: str, source: str) -> str:
    return json.dumps(
        {"source": source, "untrusted_data": text},
        ensure_ascii=False,
    )

