import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NEG_DIR = ROOT / "conformance" / "fixtures" / "negative"
POS_DIR = ROOT / "conformance" / "fixtures" / "positive"
OUT_FILE = ROOT / "docs" / "fixtures" / "vectors.json"


def load_dir(folder: Path, default_decision: str) -> list[dict]:
    items = []
    if not folder.exists():
        return items
    for path in sorted(folder.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        vector_id = data.get("id") or path.stem
        decision = (data.get("decision") or default_decision).upper()
        items.append({
            "id": vector_id,
            "title": data.get("title") or vector_id,
            "decision": decision,
            "status": data.get("status", 403 if decision == "DENY" else 200),
            "category": data.get("category") or ("Negative Conformance" if decision == "DENY" else "Positive Conformance"),
            "summary": data.get("summary") or data.get("description") or "",
            "reason": data.get("reason") or data.get("reason_code") or ("denied" if decision == "DENY" else "ok"),
            "sourceFile": str(path.relative_to(ROOT)),
            "payload": data.get("payload", data),
        })
    return items


def main() -> None:
    vectors = load_dir(NEG_DIR, "DENY") + load_dir(POS_DIR, "ALLOW")
    vectors.sort(key=lambda v: (0 if v["id"].startswith("NEG") else 1, v["id"]))
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(vectors)} vectors to {OUT_FILE}")


if __name__ == "__main__":
    main()
