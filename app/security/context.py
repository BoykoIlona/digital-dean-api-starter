import json
from uuid import UUID


def note_aad(
    student_id: UUID | str,
    note_id: UUID | str,
    algorithm: str,
    key_id: UUID | str,
) -> bytes:
    context = {
        "version": 1,
        "student_id": str(student_id),
        "note_id": str(note_id),
        "algorithm": algorithm,
        "key_id": str(key_id),
    }
    return json.dumps(
        context,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")