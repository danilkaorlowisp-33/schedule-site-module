from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "storage" / "site.db"

DAY_ORDER = {
    "Понедельник": 1,
    "Вторник": 2,
    "Среда": 3,
    "Четверг": 4,
    "Пятница": 5,
    "Суббота": 6,
    "Воскресенье": 7,
}

DEFAULT_ROOMS = [
    ("101", "Корпус A", 24, "Компьютерный класс"),
    ("102", "Корпус A", 18, "Лекционная аудитория"),
    ("201", "Корпус B", 30, "Мультимедийная аудитория"),
    ("203", "Корпус B", 16, "Кабинет разработки"),
    ("305", "Корпус C", 12, "Кабинет для консультаций"),
]

DEFAULT_TEACHERS = [
    ("Иванов Илья Сергеевич", "Информационные системы", "Программирование", "i.ivanov@example.local", "+7 (900) 111-22-33", 1, "Преподаватель по веб-разработке и интеграции модулей."),
    ("Петрова Мария Андреевна", "Компьютерные сети", "Сетевые технологии", "m.petrova@example.local", "+7 (900) 222-33-44", 2, "Куратор практических занятий."),
    ("Смирнов Артём Олегович", "Базы данных", "SQL и СУБД", "a.smirnov@example.local", "+7 (900) 333-44-55", 3, "Консультирует по проектированию БД."),
    ("Кузнецова Анна Викторовна", "Информационная безопасность", "Защита данных", "a.kuznetsova@example.local", "+7 (900) 444-55-66", 4, "Проверяет корректность оформления проектов."),
]

DEFAULT_SCHEDULE = [
    ("Понедельник", "09:00", "10:30", "Веб-разработка", 1, 1, "ИС-31", "Практика"),
    ("Понедельник", "10:40", "12:10", "SQL и проектирование БД", 3, 3, "ИС-31", "Лекция"),
    ("Вторник", "09:00", "10:30", "Сетевые технологии", 2, 2, "ИС-32", "Лекция"),
    ("Вторник", "10:40", "12:10", "Интеграция программных модулей", 1, 4, "ИС-31", "Практика"),
    ("Среда", "13:00", "14:30", "Защита информации", 4, 5, "ИС-32", "Семинар"),
]


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


class Database:
    def __init__(self, db_path: Path | str = DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def init_db(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS rooms (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    number TEXT NOT NULL UNIQUE,
                    building TEXT NOT NULL,
                    capacity INTEGER NOT NULL DEFAULT 0,
                    notes TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS teachers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    full_name TEXT NOT NULL,
                    department TEXT NOT NULL DEFAULT '',
                    subject TEXT NOT NULL DEFAULT '',
                    email TEXT NOT NULL DEFAULT '',
                    phone TEXT NOT NULL DEFAULT '',
                    room_id INTEGER,
                    bio TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE SET NULL
                );

                CREATE TABLE IF NOT EXISTS schedule_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    day_of_week TEXT NOT NULL,
                    start_time TEXT NOT NULL,
                    end_time TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    teacher_id INTEGER,
                    room_id INTEGER,
                    group_name TEXT NOT NULL DEFAULT '',
                    lesson_type TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (teacher_id) REFERENCES teachers(id) ON DELETE SET NULL,
                    FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE SET NULL
                );

                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    user_name TEXT NOT NULL,
                    rating INTEGER NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    admin_reply TEXT DEFAULT '',
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                """
            )

            user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if user_count == 0:
                conn.execute(
                    """
                    INSERT INTO users (name, email, password_hash, role, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    ("Администратор", "admin@site.local", hash_password("admin123"), "admin", now_iso()),
                )
                conn.execute(
                    """
                    INSERT INTO users (name, email, password_hash, role, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    ("Тестовый пользователь", "user@site.local", hash_password("user123"), "user", now_iso()),
                )

            room_count = conn.execute("SELECT COUNT(*) FROM rooms").fetchone()[0]
            if room_count == 0:
                conn.executemany(
                    "INSERT INTO rooms (number, building, capacity, notes) VALUES (?, ?, ?, ?)",
                    DEFAULT_ROOMS,
                )

            teacher_count = conn.execute("SELECT COUNT(*) FROM teachers").fetchone()[0]
            if teacher_count == 0:
                conn.executemany(
                    """
                    INSERT INTO teachers (full_name, department, subject, email, phone, room_id, bio)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    DEFAULT_TEACHERS,
                )

            schedule_count = conn.execute("SELECT COUNT(*) FROM schedule_entries").fetchone()[0]
            if schedule_count == 0:
                conn.executemany(
                    """
                    INSERT INTO schedule_entries (
                        day_of_week, start_time, end_time, subject, teacher_id, room_id, group_name, lesson_type
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    DEFAULT_SCHEDULE,
                )

    # --- Authentication and sessions ---
    def create_user(self, name: str, email: str, password: str, role: str = "user") -> tuple[bool, str]:
        email = email.strip().lower()
        name = name.strip()
        if not name or not email or not password:
            return False, "fill_required"
        if "@" not in email or len(password) < 6:
            return False, "fill_required"
        with self.connect() as conn:
            exists = conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone()
            if exists:
                return False, "email_exists"
            conn.execute(
                """
                INSERT INTO users (name, email, password_hash, role, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, email, hash_password(password), role, now_iso()),
            )
            return True, "registered"

    def authenticate_user(self, email: str, password: str) -> Optional[sqlite3.Row]:
        with self.connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
            if user and verify_password(password, user["password_hash"]):
                return user
            return None

    def create_session(self, user_id: int, days_valid: int = 7) -> str:
        token = secrets.token_urlsafe(32)
        expires = datetime.now(timezone.utc) + timedelta(days=days_valid)
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (token, user_id, expires.replace(microsecond=0).isoformat(), now_iso()),
            )
        return token

    def delete_session(self, token: str) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))

    def get_user_by_session(self, token: str | None) -> Optional[sqlite3.Row]:
        if not token:
            return None
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT u.*
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token = ? AND s.expires_at > ?
                """,
                (token, now_iso()),
            ).fetchone()
            return row

    def list_users(self) -> list[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute("SELECT id, name, email, role, created_at FROM users ORDER BY id").fetchall()

    # --- Summary ---
    def stats(self) -> dict[str, int]:
        with self.connect() as conn:
            return {
                "users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
                "teachers": conn.execute("SELECT COUNT(*) FROM teachers").fetchone()[0],
                "rooms": conn.execute("SELECT COUNT(*) FROM rooms").fetchone()[0],
                "schedule": conn.execute("SELECT COUNT(*) FROM schedule_entries").fetchone()[0],
                "feedback": conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0],
            }

    # --- Teachers ---
    def list_teachers(self, query: str = "") -> list[sqlite3.Row]:
        query = (query or "").strip().lower()
        with self.connect() as conn:
            sql = """
                SELECT t.*, r.number AS room_number, r.building AS room_building
                FROM teachers t
                LEFT JOIN rooms r ON r.id = t.room_id
            """
            params: list[Any] = []
            if query:
                sql += """
                WHERE lower(t.full_name) LIKE ?
                   OR lower(t.department) LIKE ?
                   OR lower(t.subject) LIKE ?
                   OR lower(t.email) LIKE ?
                   OR lower(t.phone) LIKE ?
                """
                like = f"%{query}%"
                params.extend([like, like, like, like, like])
            sql += " ORDER BY t.full_name COLLATE NOCASE"
            return conn.execute(sql, params).fetchall()

    def get_teacher(self, teacher_id: int) -> Optional[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute("SELECT * FROM teachers WHERE id = ?", (teacher_id,)).fetchone()

    def save_teacher(self, data: dict[str, Any]) -> tuple[bool, str]:
        teacher_id = int(data.get("id") or 0)
        full_name = data.get("full_name", "").strip()
        department = data.get("department", "").strip()
        subject = data.get("subject", "").strip()
        email = data.get("email", "").strip()
        phone = data.get("phone", "").strip()
        bio = data.get("bio", "").strip()
        room_id = data.get("room_id") or None
        room_id = int(room_id) if room_id else None

        if not full_name:
            return False, "fill_required"
        with self.connect() as conn:
            if teacher_id:
                conn.execute(
                    """
                    UPDATE teachers
                    SET full_name = ?, department = ?, subject = ?, email = ?, phone = ?, room_id = ?, bio = ?
                    WHERE id = ?
                    """,
                    (full_name, department, subject, email, phone, room_id, bio, teacher_id),
                )
                return True, "teacher_updated"
            conn.execute(
                """
                INSERT INTO teachers (full_name, department, subject, email, phone, room_id, bio)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (full_name, department, subject, email, phone, room_id, bio),
            )
            return True, "teacher_added"

    def delete_teacher(self, teacher_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM teachers WHERE id = ?", (teacher_id,))

    # --- Rooms ---
    def list_rooms(self, query: str = "") -> list[sqlite3.Row]:
        query = (query or "").strip().lower()
        with self.connect() as conn:
            sql = "SELECT * FROM rooms"
            params: list[Any] = []
            if query:
                sql += """
                WHERE lower(number) LIKE ?
                   OR lower(building) LIKE ?
                   OR lower(notes) LIKE ?
                """
                like = f"%{query}%"
                params.extend([like, like, like])
            sql += " ORDER BY number COLLATE NOCASE"
            return conn.execute(sql, params).fetchall()

    def get_room(self, room_id: int) -> Optional[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute("SELECT * FROM rooms WHERE id = ?", (room_id,)).fetchone()

    def save_room(self, data: dict[str, Any]) -> tuple[bool, str]:
        room_id = int(data.get("id") or 0)
        number = data.get("number", "").strip()
        building = data.get("building", "").strip()
        capacity = int(data.get("capacity") or 0)
        notes = data.get("notes", "").strip()

        if not number or not building:
            return False, "fill_required"
        with self.connect() as conn:
            if room_id:
                conn.execute(
                    """
                    UPDATE rooms SET number = ?, building = ?, capacity = ?, notes = ?
                    WHERE id = ?
                    """,
                    (number, building, capacity, notes, room_id),
                )
                return True, "room_updated"
            conn.execute(
                """
                INSERT INTO rooms (number, building, capacity, notes)
                VALUES (?, ?, ?, ?)
                """,
                (number, building, capacity, notes),
            )
            return True, "room_added"

    def delete_room(self, room_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM rooms WHERE id = ?", (room_id,))

    # --- Schedule ---
    def list_schedule(self, query: str = "", day: str = "") -> list[sqlite3.Row]:
        query = (query or "").strip().lower()
        day = (day or "").strip()
        with self.connect() as conn:
            sql = """
                SELECT s.*,
                       t.full_name AS teacher_name,
                       r.number AS room_number,
                       r.building AS room_building
                FROM schedule_entries s
                LEFT JOIN teachers t ON t.id = s.teacher_id
                LEFT JOIN rooms r ON r.id = s.room_id
            """
            where: list[str] = []
            params: list[Any] = []
            if query:
                like = f"%{query}%"
                where.append(
                    """
                    (
                        lower(s.subject) LIKE ? OR
                        lower(s.group_name) LIKE ? OR
                        lower(s.lesson_type) LIKE ? OR
                        lower(s.day_of_week) LIKE ? OR
                        lower(COALESCE(t.full_name, '')) LIKE ? OR
                        lower(COALESCE(r.number, '')) LIKE ? OR
                        lower(COALESCE(r.building, '')) LIKE ?
                    )
                    """
                )
                params.extend([like, like, like, like, like, like, like])
            if day and day != "all":
                where.append("s.day_of_week = ?")
                params.append(day)
            if where:
                sql += " WHERE " + " AND ".join(where)
            sql += """
                ORDER BY
                    CASE s.day_of_week
                        WHEN 'Понедельник' THEN 1
                        WHEN 'Вторник' THEN 2
                        WHEN 'Среда' THEN 3
                        WHEN 'Четверг' THEN 4
                        WHEN 'Пятница' THEN 5
                        WHEN 'Суббота' THEN 6
                        WHEN 'Воскресенье' THEN 7
                        ELSE 8
                    END,
                    s.start_time
            """
            return conn.execute(sql, params).fetchall()

    def get_schedule(self, schedule_id: int) -> Optional[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute("SELECT * FROM schedule_entries WHERE id = ?", (schedule_id,)).fetchone()

    def save_schedule(self, data: dict[str, Any]) -> tuple[bool, str]:
        schedule_id = int(data.get("id") or 0)
        day_of_week = data.get("day_of_week", "").strip()
        start_time = data.get("start_time", "").strip()
        end_time = data.get("end_time", "").strip()
        subject = data.get("subject", "").strip()
        teacher_id = data.get("teacher_id") or None
        room_id = data.get("room_id") or None
        group_name = data.get("group_name", "").strip()
        lesson_type = data.get("lesson_type", "").strip()
        notes = data.get("notes", "").strip()

        if not day_of_week or not start_time or not end_time or not subject:
            return False, "fill_required"

        teacher_id = int(teacher_id) if teacher_id else None
        room_id = int(room_id) if room_id else None

        with self.connect() as conn:
            if schedule_id:
                conn.execute(
                    """
                    UPDATE schedule_entries
                    SET day_of_week = ?, start_time = ?, end_time = ?, subject = ?, teacher_id = ?,
                        room_id = ?, group_name = ?, lesson_type = ?, notes = ?
                    WHERE id = ?
                    """,
                    (day_of_week, start_time, end_time, subject, teacher_id, room_id, group_name, lesson_type, notes, schedule_id),
                )
                return True, "schedule_updated"
            conn.execute(
                """
                INSERT INTO schedule_entries
                    (day_of_week, start_time, end_time, subject, teacher_id, room_id, group_name, lesson_type, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (day_of_week, start_time, end_time, subject, teacher_id, room_id, group_name, lesson_type, notes),
            )
            return True, "schedule_added"

    def delete_schedule(self, schedule_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM schedule_entries WHERE id = ?", (schedule_id,))

    def overview_schedule(self, limit: int = 5) -> list[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute(
                """
                SELECT s.*,
                       t.full_name AS teacher_name,
                       r.number AS room_number
                FROM schedule_entries s
                LEFT JOIN teachers t ON t.id = s.teacher_id
                LEFT JOIN rooms r ON r.id = s.room_id
                ORDER BY
                    CASE s.day_of_week
                        WHEN 'Понедельник' THEN 1
                        WHEN 'Вторник' THEN 2
                        WHEN 'Среда' THEN 3
                        WHEN 'Четверг' THEN 4
                        WHEN 'Пятница' THEN 5
                        WHEN 'Суббота' THEN 6
                        WHEN 'Воскресенье' THEN 7
                        ELSE 8
                    END,
                    s.start_time
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    # --- Feedback ---
    def create_feedback(self, user_id: int, user_name: str, rating: int, message: str) -> int:
        with self.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO feedback (user_id, user_name, rating, message, created_at, status)
                VALUES (?, ?, ?, ?, ?, 'pending')
                """,
                (user_id, user_name, rating, message, now_iso())
            )
            return cursor.lastrowid

    def list_feedback(self, status: str = None) -> list[sqlite3.Row]:
        with self.connect() as conn:
            if status:
                return conn.execute(
                    "SELECT * FROM feedback WHERE status = ? ORDER BY created_at DESC",
                    (status,)
                ).fetchall()
            return conn.execute("SELECT * FROM feedback ORDER BY created_at DESC").fetchall()

    def get_feedback(self, feedback_id: int) -> Optional[sqlite3.Row]:
        with self.connect() as conn:
            return conn.execute("SELECT * FROM feedback WHERE id = ?", (feedback_id,)).fetchone()

    def reply_to_feedback(self, feedback_id: int, reply: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE feedback SET admin_reply = ?, status = 'replied' WHERE id = ?",
                (reply, feedback_id)
            )

    def delete_feedback(self, feedback_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM feedback WHERE id = ?", (feedback_id,))