from typing import Optional
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from app.repositories.student_repository import DuplicateEmailError, StudentRepository
from app.schemas.student import (
    AcademicStatusType,
    StudentCreate,
    StudentRead,
    StudentUpdate,
)

router = APIRouter(prefix="/api/v1/students", tags=["students"])

_default_repository = StudentRepository()


def get_student_repository() -> StudentRepository:
    return _default_repository


@router.get("", response_model=list[StudentRead], status_code=status.HTTP_200_OK)
def list_students(
    group_code: Optional[str] = Query(default=None),
    academic_status: Optional[AcademicStatusType] = Query(default=None),
    repo: StudentRepository = Depends(get_student_repository),
) -> list[StudentRead]:
    return repo.list_students(
        group_code=group_code,
        academic_status=academic_status,
    )


@router.post("", response_model=StudentRead, status_code=status.HTTP_201_CREATED)
def create_student(
    payload: StudentCreate,
    repo: StudentRepository = Depends(get_student_repository),
) -> StudentRead:
    try:
        return repo.create_student(payload)
    except DuplicateEmailError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc


@router.get("/{student_id}", response_model=StudentRead, status_code=status.HTTP_200_OK)
def get_student(
    student_id: UUID,
    repo: StudentRepository = Depends(get_student_repository),
) -> StudentRead:
    student = repo.get_student(student_id)
    if student is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Student not found",
        )
    return student


@router.patch("/{student_id}", response_model=StudentRead, status_code=status.HTTP_200_OK)
def update_student(
    student_id: UUID,
    payload: StudentUpdate,
    repo: StudentRepository = Depends(get_student_repository),
) -> StudentRead:
    try:
        updated = repo.update_student(student_id, payload)
    except DuplicateEmailError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Student not found",
        )
    return updated


@router.delete("/{student_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_student(
    student_id: UUID,
    repo: StudentRepository = Depends(get_student_repository),
) -> Response:
    deleted = repo.delete_student(student_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Student not found",
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)