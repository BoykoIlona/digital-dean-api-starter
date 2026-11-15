from uuid import UUID, uuid4
from fastapi import APIRouter, Depends, HTTPException, status
from app.api.students import get_student_repository
from app.repositories.secure_note_repository import (
    SecureNoteEnvelope,
    SecureNoteRepository,
)
from app.repositories.student_repository import StudentRepository
from app.schemas.secure_note import NoteCreate, NoteMetadata, NoteRead
from app.security.adapters import CiphertextError, open_bytes, seal_bytes
from app.security.context import note_aad
from app.security.keys import ProcessKey, create_process_key
from app.security.profiles import BACKENDS, KEY_BYTES

router = APIRouter(prefix="/api/v1/students", tags=["secure-notes"])

_default_note_repository = SecureNoteRepository()
_default_process_key = create_process_key()


def get_note_repository() -> SecureNoteRepository:
    return _default_note_repository


def get_process_key() -> ProcessKey:
    return _default_process_key


@router.post(
    "/{student_id}/secure-notes",
    response_model=NoteMetadata,
    status_code=status.HTTP_201_CREATED,
)
def create_secure_note(
    student_id: UUID,
    payload: NoteCreate,
    student_repo: StudentRepository = Depends(get_student_repository),
    note_repo: SecureNoteRepository = Depends(get_note_repository),
    process_key: ProcessKey = Depends(get_process_key),
) -> NoteMetadata:
    if student_repo.get_student(student_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Student not found",
        )

    try:
        nonce = process_key.nonces.next()
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Protected note unavailable",
        ) from exc

    note_id = uuid4()
    algorithm = "AES-256-GCM"
    backend = "cryptography"
    aad = note_aad(student_id, note_id, algorithm, process_key.key_id)
    ct, tag = seal_bytes(
        backend,
        algorithm,
        process_key.key,
        nonce,
        payload.text.encode("utf-8"),
        aad,
    )

    envelope = SecureNoteEnvelope(
        version=1,
        student_id=student_id,
        note_id=note_id,
        algorithm=algorithm,
        backend=backend,
        key_id=process_key.key_id,
        nonce=nonce,
        ciphertext=ct,
        tag=tag,
    )
    note_repo.save(envelope)

    return NoteMetadata(
        id=note_id,
        student_id=student_id,
        algorithm=algorithm,
    )


@router.get(
    "/{student_id}/secure-notes",
    response_model=list[NoteMetadata],
    status_code=status.HTTP_200_OK,
)
def list_secure_notes(
    student_id: UUID,
    student_repo: StudentRepository = Depends(get_student_repository),
    note_repo: SecureNoteRepository = Depends(get_note_repository),
) -> list[NoteMetadata]:
    if student_repo.get_student(student_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Student not found",
        )

    envelopes = note_repo.list_by_student(student_id)
    return [
        NoteMetadata(
            id=env.note_id,
            student_id=env.student_id,
            algorithm=env.algorithm,
        )
        for env in envelopes
    ]


@router.get(
    "/{student_id}/secure-notes/{note_id}",
    response_model=NoteRead,
    status_code=status.HTTP_200_OK,
)
def get_secure_note(
    student_id: UUID,
    note_id: UUID,
    student_repo: StudentRepository = Depends(get_student_repository),
    note_repo: SecureNoteRepository = Depends(get_note_repository),
    process_key: ProcessKey = Depends(get_process_key),
) -> NoteRead:
    if student_repo.get_student(student_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Student not found",
        )

    envelope = note_repo.get_by_id(note_id)
    if envelope is None or envelope.student_id != student_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Note not found",
        )

    if (
        envelope.version != 1
        or envelope.algorithm not in KEY_BYTES
        or envelope.backend not in BACKENDS
        or envelope.key_id != process_key.key_id
        or not isinstance(envelope.nonce, bytes)
        or len(envelope.nonce) != 12
        or not isinstance(envelope.tag, bytes)
        or len(envelope.tag) != 16
        or not isinstance(envelope.ciphertext, bytes)
    ):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Protected note unavailable",
        )

    expected_aad = note_aad(
        student_id,
        note_id,
        envelope.algorithm,
        process_key.key_id,
    )

    try:
        plaintext_bytes = open_bytes(
            envelope.backend,
            envelope.algorithm,
            process_key.key,
            envelope.nonce,
            envelope.ciphertext,
            envelope.tag,
            expected_aad,
        )
        text = plaintext_bytes.decode("utf-8")
    except (CiphertextError, ValueError, TypeError, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Protected note unavailable",
        ) from exc

    return NoteRead(
        id=envelope.note_id,
        student_id=envelope.student_id,
        algorithm=envelope.algorithm,
        text=text,
    )