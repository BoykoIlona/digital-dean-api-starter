from dataclasses import dataclass
from typing import Optional
from uuid import UUID


@dataclass
class SecureNoteEnvelope:
    version: int
    student_id: UUID
    note_id: UUID
    algorithm: str
    backend: str
    key_id: UUID
    nonce: bytes
    ciphertext: bytes
    tag: bytes


class SecureNoteRepository:
    def __init__(self) -> None:
        self._storage: dict[UUID, SecureNoteEnvelope] = {}

    def save(self, envelope: SecureNoteEnvelope) -> SecureNoteEnvelope:
        self._storage[envelope.note_id] = envelope
        return envelope

    def get_by_id(self, note_id: UUID) -> Optional[SecureNoteEnvelope]:
        return self._storage.get(note_id)

    def list_by_student(self, student_id: UUID) -> list[SecureNoteEnvelope]:
        return [
            envelope
            for envelope in self._storage.values()
            if envelope.student_id == student_id
        ]

    def clear(self) -> None:
        self._storage.clear()