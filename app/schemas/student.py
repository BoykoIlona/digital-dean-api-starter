from typing import Literal, Optional
from uuid import UUID
from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator

AcademicStatusType = Literal["active", "suspended", "expelled", "graduated"]


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )


class StudentCreate(StrictModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    group_code: str = Field(..., min_length=2, max_length=32)
    academic_status: AcademicStatusType = "active"


class StudentRead(StudentCreate):
    id: UUID


class StudentUpdate(StrictModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    email: Optional[EmailStr] = None
    group_code: Optional[str] = Field(default=None, min_length=2, max_length=32)
    academic_status: Optional[AcademicStatusType] = None

    @model_validator(mode="after")
    def validate_not_empty(self) -> "StudentUpdate":
        if (
            self.full_name is None
            and self.email is None
            and self.group_code is None
            and self.academic_status is None
        ):
            raise ValueError("At least one field must be provided")
        return self