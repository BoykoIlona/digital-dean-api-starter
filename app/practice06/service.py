"""Transactional business logic with role and object-level access enforcement."""
from pathlib import Path
import sqlite3

from app.db.connection import open_database, write_transaction
from app.schemas.user_account import UserCreate, UserPublic
from app.security.passwords import make_password_record, verify_password
from .models import (
    CourseInput,
    CoursePublic,
    EnrollmentPublic,
    GradeChange,
    GradeCreate,
    GradePublic,
    Me,
    Principal,
    Role,
)
from .policy import (
    Action,
    AuthenticationRequired,
    Conflict,
    Forbidden,
    NotFound,
    role_allows,
)


class DeanService:
    def __init__(self, database_path: Path):
        self.database_path = Path(database_path)

    def _resolve_actor(
        self,
        connection: sqlite3.Connection,
        actor_id: int,
        required_action: Action | None = None,
    ) -> Principal:
        user_row = connection.execute(
            'SELECT status_id FROM "user" WHERE id = ?',
            (actor_id,),
        ).fetchone()
        if user_row is None or int(user_row["status_id"]) != 1:
            raise AuthenticationRequired("authentication required")

        role_rows = connection.execute(
            "SELECT r.name FROM user_role ur JOIN role r ON r.id = ur.role_id WHERE ur.user_id = ?",
            (actor_id,),
        ).fetchall()
        if len(role_rows) != 1:
            raise Forbidden("operation forbidden")

        try:
            role = Role(str(role_rows[0]["name"]))
        except ValueError as exc:
            raise Forbidden("operation forbidden") from exc

        if required_action is not None and not role_allows(role, required_action):
            raise Forbidden("operation forbidden")

        return Principal(id=actor_id, role=role)

    def _target_role(self, connection: sqlite3.Connection, user_id: int) -> Role | None:
        exists = connection.execute(
            'SELECT id FROM "user" WHERE id = ?',
            (user_id,),
        ).fetchone()
        if exists is None:
            raise NotFound("resource not found")

        role_rows = connection.execute(
            "SELECT r.name FROM user_role ur JOIN role r ON r.id = ur.role_id WHERE ur.user_id = ?",
            (user_id,),
        ).fetchall()
        if len(role_rows) != 1:
            return None
        try:
            return Role(str(role_rows[0]["name"]))
        except ValueError:
            return None

    def authenticate(self, login: str, password: str) -> int:
        with open_database(self.database_path) as connection:
            row = connection.execute(
                'SELECT id, password, salt, status_id FROM "user" WHERE login = ?',
                (login,),
            ).fetchone()
            if row is None:
                raise AuthenticationRequired("authentication required")
            if not verify_password(password, row["password"], row["salt"]):
                raise AuthenticationRequired("authentication required")
            if int(row["status_id"]) != 1:
                raise AuthenticationRequired("authentication required")
            return int(row["id"])

    def principal(self, user_id: int) -> Principal:
        with open_database(self.database_path) as connection:
            return self._resolve_actor(connection, user_id)

    def me(self, actor_id: int) -> Me:
        with open_database(self.database_path) as connection:
            actor = self._resolve_actor(connection, actor_id)
            row = connection.execute(
                'SELECT id, login, status_id FROM "user" WHERE id = ?',
                (actor.id,),
            ).fetchone()
            if row is None or int(row["status_id"]) != 1:
                raise AuthenticationRequired("authentication required")
            return Me(
                id=int(row["id"]),
                login=str(row["login"]),
                role=actor.role,
                status_id=1,
            )

    def list_users(self, actor_id: int, limit: int, offset: int) -> list[UserPublic]:
        with open_database(self.database_path) as connection:
            self._resolve_actor(connection, actor_id, Action.USER_READ)
            rows = connection.execute(
                'SELECT id, name, email, login, status_id FROM "user" ORDER BY id ASC LIMIT ? OFFSET ?',
                (limit, offset),
            ).fetchall()
            return [
                UserPublic(
                    id=int(r["id"]),
                    name=str(r["name"]),
                    email=str(r["email"]),
                    login=str(r["login"]),
                    status_id=int(r["status_id"]),
                )
                for r in rows
            ]

    def get_user(self, actor_id: int, user_id: int) -> UserPublic:
        with open_database(self.database_path) as connection:
            self._resolve_actor(connection, actor_id, Action.USER_READ)
            row = connection.execute(
                'SELECT id, name, email, login, status_id FROM "user" WHERE id = ?',
                (user_id,),
            ).fetchone()
            if row is None:
                raise NotFound("resource not found")
            return UserPublic(
                id=int(row["id"]),
                name=str(row["name"]),
                email=str(row["email"]),
                login=str(row["login"]),
                status_id=int(row["status_id"]),
            )

    def create_user(self, actor_id: int, data: UserCreate) -> UserPublic:
        with open_database(self.database_path) as connection:
            self._resolve_actor(connection, actor_id, Action.USER_CREATE)

        password_hash, salt_hex = make_password_record(data.password.get_secret_value())

        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.USER_CREATE)
            try:
                cursor = connection.execute(
                    'INSERT INTO "user"(name, email, login, password, salt, status_id) '
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        data.name,
                        data.email,
                        data.login,
                        password_hash,
                        salt_hex,
                        data.status_id,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise Conflict("operation conflicts with current state") from exc

            return UserPublic(
                id=int(cursor.lastrowid),
                name=data.name,
                email=data.email,
                login=data.login,
                status_id=data.status_id,
            )

    def set_status(self, actor_id: int, user_id: int, status_id: int) -> UserPublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.USER_STATUS)
            row = connection.execute(
                'SELECT id, name, email, login FROM "user" WHERE id = ?',
                (user_id,),
            ).fetchone()
            if row is None:
                raise NotFound("resource not found")

            connection.execute(
                'UPDATE "user" SET status_id = ? WHERE id = ?',
                (status_id, user_id),
            )
            return UserPublic(
                id=int(row["id"]),
                name=str(row["name"]),
                email=str(row["email"]),
                login=str(row["login"]),
                status_id=status_id,
            )

    def list_courses(self, actor_id: int, limit: int, offset: int) -> list[CoursePublic]:
        with open_database(self.database_path) as connection:
            actor = self._resolve_actor(connection, actor_id, Action.COURSE_READ)
            if actor.role == Role.MANAGER:
                rows = connection.execute(
                    "SELECT id, name FROM course ORDER BY id ASC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
            elif actor.role == Role.TEACHER:
                rows = connection.execute(
                    "SELECT c.id, c.name FROM course c "
                    "JOIN course_teacher ct ON ct.course_id = c.id "
                    "WHERE ct.teacher_id = ? ORDER BY c.id ASC LIMIT ? OFFSET ?",
                    (actor.id, limit, offset),
                ).fetchall()
            elif actor.role == Role.STUDENT:
                rows = connection.execute(
                    "SELECT c.id, c.name FROM course c "
                    "JOIN course_student cs ON cs.course_id = c.id "
                    "WHERE cs.student_id = ? ORDER BY c.id ASC LIMIT ? OFFSET ?",
                    (actor.id, limit, offset),
                ).fetchall()
            else:
                raise Forbidden("operation forbidden")

            return [CoursePublic(id=int(r["id"]), name=str(r["name"])) for r in rows]

    def get_course(self, actor_id: int, course_id: int) -> CoursePublic:
        with open_database(self.database_path) as connection:
            actor = self._resolve_actor(connection, actor_id, Action.COURSE_READ)
            if actor.role == Role.MANAGER:
                row = connection.execute(
                    "SELECT id, name FROM course WHERE id = ?",
                    (course_id,),
                ).fetchone()
            elif actor.role == Role.TEACHER:
                row = connection.execute(
                    "SELECT c.id, c.name FROM course c "
                    "JOIN course_teacher ct ON ct.course_id = c.id "
                    "WHERE c.id = ? AND ct.teacher_id = ?",
                    (course_id, actor.id),
                ).fetchone()
            elif actor.role == Role.STUDENT:
                row = connection.execute(
                    "SELECT c.id, c.name FROM course c "
                    "JOIN course_student cs ON cs.course_id = c.id "
                    "WHERE c.id = ? AND cs.student_id = ?",
                    (course_id, actor.id),
                ).fetchone()
            else:
                raise Forbidden("operation forbidden")

            if row is None:
                raise NotFound("resource not found")
            return CoursePublic(id=int(row["id"]), name=str(row["name"]))

    def create_course(self, actor_id: int, data: CourseInput) -> CoursePublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.COURSE_WRITE)
            cursor = connection.execute(
                "INSERT INTO course(name) VALUES (?)",
                (data.name,),
            )
            return CoursePublic(id=int(cursor.lastrowid), name=data.name)

    def update_course(self, actor_id: int, course_id: int, data: CourseInput) -> CoursePublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.COURSE_WRITE)
            cursor = connection.execute(
                "UPDATE course SET name = ? WHERE id = ?",
                (data.name, course_id),
            )
            if cursor.rowcount == 0:
                raise NotFound("resource not found")
            return CoursePublic(id=course_id, name=data.name)

    def delete_course(self, actor_id: int, course_id: int) -> None:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.COURSE_WRITE)
            exists = connection.execute(
                "SELECT id FROM course WHERE id = ?",
                (course_id,),
            ).fetchone()
            if exists is None:
                raise NotFound("resource not found")

            graded = connection.execute(
                "SELECT 1 FROM grade WHERE course_id = ? LIMIT 1",
                (course_id,),
            ).fetchone()
            if graded is not None:
                raise Conflict("operation conflicts with current state")

            try:
                connection.execute("DELETE FROM course WHERE id = ?", (course_id,))
            except sqlite3.IntegrityError as exc:
                raise Conflict("operation conflicts with current state") from exc

    def assign_teacher(self, actor_id: int, course_id: int, user_id: int) -> EnrollmentPublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.TEACHER_ASSIGN)
            if connection.execute("SELECT id FROM course WHERE id = ?", (course_id,)).fetchone() is None:
                raise NotFound("resource not found")
            if self._target_role(connection, user_id) != Role.TEACHER:
                raise Conflict("operation conflicts with current state")

            connection.execute(
                "INSERT INTO course_teacher(course_id, teacher_id) VALUES (?, ?) "
                "ON CONFLICT(course_id, teacher_id) DO NOTHING",
                (course_id, user_id),
            )
            return EnrollmentPublic(course_id=course_id, user_id=user_id, role="teacher")

    def remove_teacher(self, actor_id: int, course_id: int, user_id: int) -> None:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.TEACHER_ASSIGN)
            if connection.execute("SELECT id FROM course WHERE id = ?", (course_id,)).fetchone() is None:
                raise NotFound("resource not found")
            connection.execute(
                "DELETE FROM course_teacher WHERE course_id = ? AND teacher_id = ?",
                (course_id, user_id),
            )

    def enroll_student(self, actor_id: int, course_id: int, user_id: int) -> EnrollmentPublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            actor = self._resolve_actor(connection, actor_id, Action.STUDENT_ENROLL)
            if connection.execute("SELECT id FROM course WHERE id = ?", (course_id,)).fetchone() is None:
                raise NotFound("resource not found")

            if actor.role == Role.TEACHER:
                assigned = connection.execute(
                    "SELECT 1 FROM course_teacher WHERE course_id = ? AND teacher_id = ?",
                    (course_id, actor.id),
                ).fetchone()
                if assigned is None:
                    raise NotFound("resource not found")

            if self._target_role(connection, user_id) != Role.STUDENT:
                raise Conflict("operation conflicts with current state")

            connection.execute(
                "INSERT INTO course_student(course_id, student_id) VALUES (?, ?) "
                "ON CONFLICT(course_id, student_id) DO NOTHING",
                (course_id, user_id),
            )
            return EnrollmentPublic(course_id=course_id, user_id=user_id, role="student")

    def withdraw_student(self, actor_id: int, course_id: int, user_id: int) -> None:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.STUDENT_WITHDRAW)
            if connection.execute("SELECT id FROM course WHERE id = ?", (course_id,)).fetchone() is None:
                raise NotFound("resource not found")
            connection.execute(
                "DELETE FROM course_student WHERE course_id = ? AND student_id = ?",
                (course_id, user_id),
            )

    def list_grades(self, actor_id: int, course_id: int, limit: int, offset: int) -> list[GradePublic]:
        with open_database(self.database_path) as connection:
            actor = self._resolve_actor(connection, actor_id, Action.GRADE_READ)
            if connection.execute("SELECT id FROM course WHERE id = ?", (course_id,)).fetchone() is None:
                raise NotFound("resource not found")

            if actor.role == Role.MANAGER:
                rows = connection.execute(
                    "SELECT student_id, teacher_id, course_id, grade FROM grade "
                    "WHERE course_id = ? ORDER BY student_id ASC LIMIT ? OFFSET ?",
                    (course_id, limit, offset),
                ).fetchall()
            elif actor.role == Role.TEACHER:
                assigned = connection.execute(
                    "SELECT 1 FROM course_teacher WHERE course_id = ? AND teacher_id = ?",
                    (course_id, actor.id),
                ).fetchone()
                if assigned is None:
                    raise NotFound("resource not found")
                rows = connection.execute(
                    "SELECT g.student_id, g.teacher_id, g.course_id, g.grade "
                    "FROM grade g JOIN course_teacher ct "
                    "ON ct.course_id = g.course_id AND ct.teacher_id = g.teacher_id "
                    "WHERE g.course_id = ? AND g.teacher_id = ? "
                    "ORDER BY g.student_id ASC LIMIT ? OFFSET ?",
                    (course_id, actor.id, limit, offset),
                ).fetchall()
            else:
                raise Forbidden("operation forbidden")

            return [
                GradePublic(
                    student_id=int(r["student_id"]),
                    teacher_id=int(r["teacher_id"]),
                    course_id=int(r["course_id"]),
                    grade=int(r["grade"]),
                )
                for r in rows
            ]

    def create_grade(self, actor_id: int, course_id: int, data: GradeCreate) -> GradePublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.GRADE_WRITE)
            if connection.execute("SELECT id FROM course WHERE id = ?", (course_id,)).fetchone() is None:
                raise NotFound("resource not found")

            assigned = connection.execute(
                "SELECT 1 FROM course_teacher WHERE course_id = ? AND teacher_id = ?",
                (course_id, actor_id),
            ).fetchone()
            if assigned is None:
                raise NotFound("resource not found")

            enrolled = connection.execute(
                "SELECT 1 FROM course_student WHERE course_id = ? AND student_id = ?",
                (course_id, data.student_id),
            ).fetchone()
            if enrolled is None:
                raise Conflict("operation conflicts with current state")

            if self._target_role(connection, data.student_id) != Role.STUDENT:
                raise Conflict("operation conflicts with current state")

            duplicate = connection.execute(
                "SELECT 1 FROM grade WHERE student_id = ? AND course_id = ?",
                (data.student_id, course_id),
            ).fetchone()
            if duplicate is not None:
                raise Conflict("operation conflicts with current state")

            try:
                connection.execute(
                    "INSERT INTO grade(student_id, teacher_id, course_id, grade) VALUES (?, ?, ?, ?)",
                    (data.student_id, actor_id, course_id, data.grade),
                )
            except sqlite3.IntegrityError as exc:
                raise Conflict("operation conflicts with current state") from exc

            return GradePublic(
                student_id=data.student_id,
                teacher_id=actor_id,
                course_id=course_id,
                grade=data.grade,
            )

    def update_grade(
        self,
        actor_id: int,
        course_id: int,
        student_id: int,
        data: GradeChange,
    ) -> GradePublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            self._resolve_actor(connection, actor_id, Action.GRADE_WRITE)
            if connection.execute("SELECT id FROM course WHERE id = ?", (course_id,)).fetchone() is None:
                raise NotFound("resource not found")

            assigned = connection.execute(
                "SELECT 1 FROM course_teacher WHERE course_id = ? AND teacher_id = ?",
                (course_id, actor_id),
            ).fetchone()
            if assigned is None:
                raise NotFound("resource not found")

            existing = connection.execute(
                "SELECT teacher_id FROM grade WHERE student_id = ? AND course_id = ?",
                (student_id, course_id),
            ).fetchone()
            if existing is None or int(existing["teacher_id"]) != actor_id:
                raise NotFound("resource not found")

            enrolled = connection.execute(
                "SELECT 1 FROM course_student WHERE course_id = ? AND student_id = ?",
                (course_id, student_id),
            ).fetchone()
            if enrolled is None:
                raise Conflict("operation conflicts with current state")

            connection.execute(
                "UPDATE grade SET grade = ? WHERE student_id = ? AND course_id = ? AND teacher_id = ?",
                (data.grade, student_id, course_id, actor_id),
            )
            return GradePublic(
                student_id=student_id,
                teacher_id=actor_id,
                course_id=course_id,
                grade=data.grade,
            )

    def own_grades(self, actor_id: int, limit: int, offset: int) -> list[GradePublic]:
        with open_database(self.database_path) as connection:
            self._resolve_actor(connection, actor_id, Action.OWN_GRADES)
            rows = connection.execute(
                "SELECT student_id, teacher_id, course_id, grade FROM grade "
                "WHERE student_id = ? ORDER BY course_id ASC LIMIT ? OFFSET ?",
                (actor_id, limit, offset),
            ).fetchall()
            return [
                GradePublic(
                    student_id=int(r["student_id"]),
                    teacher_id=int(r["teacher_id"]),
                    course_id=int(r["course_id"]),
                    grade=int(r["grade"]),
                )
                for r in rows
            ]
