from typing import Optional
from uuid import UUID
from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )


class StudentCreate(StrictModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    group_code: str = Field(..., min_length=2, max_length=32)


class StudentRead(StudentCreate):
    id: UUID


class StudentUpdate(StrictModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    email: Optional[EmailStr] = None
    group_code: Optional[str] = Field(default=None, min_length=2, max_length=32)

    @model_validator(mode="after")
    def validate_not_empty(self) -> "StudentUpdate":
        if (
            self.full_name is None
            and self.email is None
            and self.group_code is None
        ):
            raise ValueError("At least one field must be provided")
        return self