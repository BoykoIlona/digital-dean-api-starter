from typing import Optional
from uuid import UUID, uuid4
from app.schemas.student import (
    AcademicStatusType,
    StudentCreate,
    StudentRead,
    StudentUpdate,
)


class DuplicateEmailError(Exception):
    pass


class StudentRepository:
    def __init__(self) -> None:
        self._storage: dict[UUID, StudentRead] = {}

    def _email_exists(self, email: str, exclude_id: Optional[UUID] = None) -> bool:
        normalized = email.casefold()
        for sid, student in self._storage.items():
            if exclude_id is not None and sid == exclude_id:
                continue
            if student.email.casefold() == normalized:
                return True
        return False

    def list_students(
        self,
        group_code: Optional[str] = None,
        academic_status: Optional[AcademicStatusType] = None,
    ) -> list[StudentRead]:
        items = list(self._storage.values())
        if group_code is not None:
            items = [s for s in items if s.group_code == group_code]
        if academic_status is not None:
            items = [s for s in items if s.academic_status == academic_status]
        return items

    def get_student(self, student_id: UUID) -> Optional[StudentRead]:
        return self._storage.get(student_id)

    def create_student(self, payload: StudentCreate) -> StudentRead:
        if self._email_exists(str(payload.email)):
            raise DuplicateEmailError("Student with this email already exists")

        student = StudentRead(
            id=uuid4(),
            full_name=payload.full_name,
            email=str(payload.email),
            group_code=payload.group_code,
            academic_status=payload.academic_status,
        )
        self._storage[student.id] = student
        return student

    def update_student(
        self, student_id: UUID, payload: StudentUpdate
    ) -> Optional[StudentRead]:
        existing = self._storage.get(student_id)
        if existing is None:
            return None

        if payload.email is not None and self._email_exists(
            str(payload.email), exclude_id=student_id
        ):
            raise DuplicateEmailError("Student with this email already exists")

        updated_data = existing.model_dump()
        patch_data = payload.model_dump(exclude_unset=True)
        for key, value in patch_data.items():
            if value is not None:
                updated_data[key] = str(value) if key == "email" else value

        updated_student = StudentRead(**updated_data)
        self._storage[student_id] = updated_student
        return updated_student

    def delete_student(self, student_id: UUID) -> bool:
        if student_id not in self._storage:
            return False
        del self._storage[student_id]
        return True

    list = list_students
    get = get_student
    create = create_student
    update = update_student
    delete = delete_student