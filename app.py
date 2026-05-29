from __future__ import annotations

import html
import json
import os
from http import cookies
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

from jinja2 import Environment, FileSystemLoader, select_autoescape

from db import Database

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

db = Database()
db.init_db()

env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)

MESSAGES = {
    "registered": "Регистрация завершена. Теперь можно войти.",
    "login_success": "Вы успешно вошли в систему.",
    "logout_success": "Вы вышли из аккаунта.",
    "auth_required": "Сначала войдите или зарегистрируйтесь, чтобы попасть на сайт.",
    "teacher_added": "Преподаватель добавлен.",
    "teacher_updated": "Преподаватель обновлён.",
    "room_added": "Кабинет добавлен.",
    "room_updated": "Кабинет обновлён.",
    "schedule_added": "Запись расписания добавлена.",
    "schedule_updated": "Запись расписания обновлена.",
    "deleted": "Запись удалена.",
    "feedback_sent": "Спасибо за ваш отзыв!",
    "reply_saved": "Ответ на отзыв сохранён",
}

ERRORS = {
    "fill_required": "Заполните все обязательные поля.",
    "invalid_login": "Неверный e-mail или пароль.",
    "email_exists": "Пользователь с таким e-mail уже существует.",
    "not_allowed": "Недостаточно прав для выполнения операции.",
    "not_found": "Запрашиваемая запись не найдена.",
    "invalid_rating": "Оценка должна быть от 1 до 5",
    "message_too_short": "Сообщение должно содержать минимум 5 символов",
}

WEEKDAY_OPTIONS = [
    "Понедельник",
    "Вторник",
    "Среда",
    "Четверг",
    "Пятница",
    "Суббота",
    "Воскресенье",
]

PDF_PAGES = [
    {"src": "/static/pdf_schedule/page-1.png", "caption": "18.05.2026 — понедельник"},
    {"src": "/static/pdf_schedule/page-2.png", "caption": "19.05.2026 — вторник"},
    {"src": "/static/pdf_schedule/page-3.png", "caption": "20.05.2026 — среда"},
    {"src": "/static/pdf_schedule/page-4.png", "caption": "21.05.2026 — четверг"},
    {"src": "/static/pdf_schedule/page-5.png", "caption": "22.05.2026 — пятница"},
    {"src": "/static/pdf_schedule/page-6.png", "caption": "23.05.2026 — суббота"},
]


def qget(qs: dict[str, list[str]], key: str, default: str = "") -> str:
    value = qs.get(key, [default])[0]
    return value if value is not None else default


def get_cookie_value(header: str | None, key: str) -> str | None:
    if not header:
        return None
    jar = cookies.SimpleCookie()
    jar.load(header)
    morsel = jar.get(key)
    return morsel.value if morsel else None


class SiteHandler(BaseHTTPRequestHandler):
    server_version = "PracticeSite/1.0"

    def log_message(self, format: str, *args) -> None:
        return

    @property
    def current_user(self):
        token = get_cookie_value(self.headers.get("Cookie"), "session_token")
        return db.get_user_by_session(token)

    def send_html(self, html_text: str, status: int = 200, extra_headers: dict[str, str] | None = None, cookies_out: list[str] | None = None):
        body = html_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if cookies_out:
            for item in cookies_out:
                self.send_header("Set-Cookie", item)
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, location: str, cookies_out: list[str] | None = None):
        self.send_response(303)
        self.send_header("Location", location)
        if cookies_out:
            for item in cookies_out:
                self.send_header("Set-Cookie", item)
        self.end_headers()

    def render(self, template: str, **context):
        context.setdefault("current_user", self.current_user)
        context.setdefault("messages", MESSAGES)
        context.setdefault("errors", ERRORS)
        context.setdefault("weekdays", WEEKDAY_OPTIONS)
        html_text = env.get_template(template).render(**context)
        self.send_html(html_text)

    def parse_post(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        return {k: v[0] if len(v) == 1 else v for k, v in parse_qs(raw).items()}

    def get_qs(self):
        return parse_qs(urlparse(self.path).query)

    def page_error(self, message: str):
        self.send_html(
            env.get_template("simple_message.html").render(
                title="Ошибка",
                heading="Произошла ошибка",
                message=message,
                current_user=self.current_user,
                messages=MESSAGES,
                errors=ERRORS,
                weekdays=WEEKDAY_OPTIONS,
            ),
            status=400,
        )

    def require_auth(self):
        if not self.current_user:
            query = urlencode({"next": self.path, "msg": "auth_required"})
            self.redirect(f"/login?{query}")
            return False
        return True

    def do_GET(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path.startswith("/static/"):
                return self.serve_static(path)

            if path == "/":
                return self.home(qs)
            if path == "/teachers":
                return self.teachers(qs)
            if path == "/rooms":
                return self.rooms(qs)
            if path == "/schedule":
                return self.schedule(qs)
            if path == "/feedback":
                return self.feedback_page(qs)
            if path == "/login":
                if self.current_user:
                    return self.redirect("/admin" if self.current_user["role"] == "admin" else "/")
                return self.login(qs)
            if path == "/register":
                if self.current_user:
                    return self.redirect("/admin" if self.current_user["role"] == "admin" else "/")
                return self.register(qs)
            if path == "/logout":
                return self.logout()
            if path == "/admin":
                return self.admin_dashboard(qs)
            if path == "/admin/database":
                return self.admin_database(qs)
            if path == "/admin/users":
                return self.admin_users(qs)
            if path == "/admin/teachers":
                return self.admin_teachers(qs)
            if path == "/admin/rooms":
                return self.admin_rooms(qs)
            if path == "/admin/schedule":
                return self.admin_schedule(qs)
            if path == "/admin/feedback":
                return self.admin_feedback_page(qs)
            return self.page_error("Страница не найдена.")
        except Exception as exc:
            return self.page_error(f"Серверная ошибка: {html.escape(str(exc))}")

    def do_POST(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            form = self.parse_post()

            if path == "/login":
                return self.post_login(form)
            if path == "/register":
                return self.post_register(form)
            if path == "/feedback":
                return self.post_feedback(form)

            if path.startswith("/admin/"):
                if not self.current_user or self.current_user["role"] != "admin":
                    return self.redirect("/login?next=" + path)
                if path == "/admin/teachers":
                    return self.post_admin_teachers(form)
                if path == "/admin/rooms":
                    return self.post_admin_rooms(form)
                if path == "/admin/schedule":
                    return self.post_admin_schedule(form)
                if path == "/admin/feedback":
                    return self.post_admin_feedback(form)
            return self.page_error("Неверный запрос.")
        except Exception as exc:
            return self.page_error(f"Серверная ошибка: {html.escape(str(exc))}")

    # ---------- helpers ----------
    def flash_redirect(self, location: str, msg: str | None = None, error: str | None = None, cookies_out: list[str] | None = None):
        params = {}
        if msg:
            params["msg"] = msg
        if error:
            params["error"] = error
        if params:
            sep = "&" if "?" in location else "?"
            location = f"{location}{sep}{urlencode(params)}"
        self.redirect(location, cookies_out=cookies_out)

    def require_admin(self):
        if not self.current_user or self.current_user["role"] != "admin":
            self.redirect("/login?next=/admin")
            return False
        return True

    def serve_static(self, path: str):
        file_path = STATIC_DIR / path.replace("/static/", "", 1)
        if not file_path.exists():
            return self.page_error("Файл статики не найден.")
        content = file_path.read_bytes()
        if file_path.suffix == ".css":
            mime = "text/css; charset=utf-8"
        elif file_path.suffix == ".js":
            mime = "text/javascript; charset=utf-8"
        else:
            mime = "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def page_context(self, qs: dict[str, list[str]] | None = None, active: str = ""):
        qs = qs or {}
        msg = qget(qs, "msg")
        error = qget(qs, "error")
        return {
            "current_user": self.current_user,
            "notice": MESSAGES.get(msg, "") if msg else "",
            "error": ERRORS.get(error, "") if error else "",
            "stats": db.stats(),
            "filters": {},
            "active": active,
        }

    # ---------- public pages ----------
    def home(self, qs):
        if not self.require_auth():
            return
        ctx = self.page_context(qs, active="home")
        ctx.update({
            "recent_schedule": db.overview_schedule(6),
            "teacher_count": db.stats()["teachers"],
            "room_count": db.stats()["rooms"],
            "schedule_count": db.stats()["schedule"],
            "pdf_pages": PDF_PAGES,
        })
        return self.render("home.html", **ctx)

    def teachers(self, qs):
        if not self.require_auth():
            return
        filters = {
            "name": qget(qs, "name"),
            "subject": qget(qs, "subject"),
            "department": qget(qs, "department"),
            "email": qget(qs, "email"),
            "phone": qget(qs, "phone"),
        }
        query = " ".join(v for v in filters.values() if v).strip()
        ctx = self.page_context(qs, active="teachers")
        ctx.update({
            "filters": filters,
            "query": query,
            "teachers": db.list_teachers(query),
            "count": len(db.list_teachers(query)),
        })
        return self.render("teachers.html", **ctx)

    def rooms(self, qs):
        if not self.require_auth():
            return
        filters = {
            "number": qget(qs, "number"),
            "address": qget(qs, "address"),
        }
        query = " ".join(v for v in filters.values() if v).strip()
        ctx = self.page_context(qs, active="rooms")
        ctx.update({
            "filters": filters,
            "query": query,
            "rooms": db.list_rooms(query),
            "count": len(db.list_rooms(query)),
        })
        return self.render("rooms.html", **ctx)

    def schedule(self, qs):
        if not self.require_auth():
            return
        filters = {
            "subject": qget(qs, "subject"),
            "teacher": qget(qs, "teacher"),
            "room": qget(qs, "room"),
            "group": qget(qs, "group"),
            "day": qget(qs, "day", "all"),
        }
        query = " ".join(v for k, v in filters.items() if k != "day" and v).strip()
        ctx = self.page_context(qs, active="schedule")
        schedule_rows = db.list_schedule(query, filters["day"])
        selected_days = WEEKDAY_OPTIONS if filters["day"] == "all" else [filters["day"]]
        grouped_rows = []
        for day in selected_days:
            day_rows = [row for row in schedule_rows if row["day_of_week"] == day]
            if day_rows:
                grouped_rows.append({"day": day, "lessons": day_rows})
        ctx.update({
            "filters": filters,
            "query": query,
            "day": filters["day"],
            "schedule_rows": schedule_rows,
            "schedule_groups": grouped_rows,
            "count": len(schedule_rows),
            "days_count": len({row["day_of_week"] for row in schedule_rows}),
            "groups_count": len({row["group_name"] for row in schedule_rows if row["group_name"]}),
        })
        return self.render("schedule.html", **ctx)

    def feedback_page(self, qs):
        if not self.require_auth():
            return
        ctx = self.page_context(qs, active="feedback")
        return self.render("feedback.html", **ctx)

    def login(self, qs):
        ctx = self.page_context(qs, active="login")
        ctx["next_url"] = qget(qs, "next", "/")
        return self.render("login.html", **ctx)

    def register(self, qs):
        ctx = self.page_context(qs, active="register")
        ctx["next_url"] = qget(qs, "next", "/login")
        return self.render("register.html", **ctx)

    def logout(self):
        token = get_cookie_value(self.headers.get("Cookie"), "session_token")
        if token:
            db.delete_session(token)
        expired = "session_token=; Path=/; Max-Age=0; HttpOnly"
        self.flash_redirect("/login?msg=logout_success", cookies_out=[expired])

    # ---------- feedback POST ----------
    def post_feedback(self, form):
        if not self.current_user:
            return self.flash_redirect("/login", error="auth_required")
        
        try:
            rating = int(form.get("rating", 0))
        except ValueError:
            rating = 0
        
        message = form.get("message", "").strip()
        
        if rating < 1 or rating > 5:
            return self.flash_redirect("/feedback", error="invalid_rating")
        
        if len(message) < 5:
            return self.flash_redirect("/feedback", error="message_too_short")
        
        db.create_feedback(
            self.current_user["id"],
            self.current_user["name"],
            rating,
            message
        )
        return self.flash_redirect("/", msg="feedback_sent")

    # ---------- auth POST ----------
    def post_login(self, form):
        email = form.get("email", "").strip()
        password = form.get("password", "")
        next_url = form.get("next_url", "/")
        user = db.authenticate_user(email, password)
        if not user:
            return self.flash_redirect("/login", error="invalid_login")
        token = db.create_session(user["id"])
        cookie = f"session_token={token}; Path=/; HttpOnly; Max-Age={7*24*3600}"
        target = next_url if next_url and next_url.startswith("/") else "/"
        if user["role"] == "admin" and target == "/":
            target = "/admin"
        return self.flash_redirect(target, msg="login_success", cookies_out=[cookie])

    def post_register(self, form):
        name = form.get("name", "")
        email = form.get("email", "")
        password = form.get("password", "")
        next_url = form.get("next_url", "/login")
        ok, code = db.create_user(name, email, password)
        if not ok:
            return self.flash_redirect("/register", error=code)
        target = next_url if next_url.startswith("/") else "/login"
        return self.flash_redirect(target, msg="registered")

    # ---------- admin pages ----------
    def admin_dashboard(self, qs):
        if not self.require_admin():
            return
        ctx = self.page_context(qs, active="admin")
        ctx.update({
            "users": db.list_users(),
            "recent_teachers": db.list_teachers()[:5],
            "recent_rooms": db.list_rooms()[:5],
            "recent_schedule": db.overview_schedule(5),
            "feedback_count": db.stats().get("feedback", 0),
            "pending_feedback": len([f for f in db.list_feedback() if f["status"] == "pending"]),
        })
        return self.render("admin_dashboard.html", **ctx)

    def admin_database(self, qs):
        if not self.require_admin():
            return
        ctx = self.page_context(qs, active="database")
        ctx.update({
            "users": db.list_users(),
            "teachers": db.list_teachers(),
            "rooms": db.list_rooms(),
            "schedule_rows": db.list_schedule(),
        })
        return self.render("admin_database.html", **ctx)

    def admin_users(self, qs):
        if not self.require_admin():
            return
        ctx = self.page_context(qs, active="database")
        ctx.update({"users": db.list_users()})
        return self.render("admin_users.html", **ctx)

    def admin_teachers(self, qs):
        if not self.require_admin():
            return
        edit_id = qget(qs, "edit")
        teacher = db.get_teacher(int(edit_id)) if edit_id.isdigit() else None
        ctx = self.page_context(qs, active="admin")
        ctx.update({
            "teachers": db.list_teachers(),
            "teacher": teacher,
            "rooms": db.list_rooms(),
        })
        return self.render("admin_teachers.html", **ctx)

    def admin_rooms(self, qs):
        if not self.require_admin():
            return
        edit_id = qget(qs, "edit")
        room = db.get_room(int(edit_id)) if edit_id.isdigit() else None
        ctx = self.page_context(qs, active="admin")
        ctx.update({
            "rooms": db.list_rooms(),
            "room": room,
        })
        return self.render("admin_rooms.html", **ctx)

    def admin_schedule(self, qs):
        if not self.require_admin():
            return
        edit_id = qget(qs, "edit")
        entry = db.get_schedule(int(edit_id)) if edit_id.isdigit() else None
        ctx = self.page_context(qs, active="admin")
        ctx.update({
            "schedule_rows": db.list_schedule(),
            "entry": entry,
            "teachers": db.list_teachers(),
            "rooms": db.list_rooms(),
            "day_selected": qget(qs, "day", WEEKDAY_OPTIONS[0]),
        })
        return self.render("admin_schedule.html", **ctx)

    def admin_feedback_page(self, qs):
        if not self.require_admin():
            return
        ctx = self.page_context(qs, active="admin")
        ctx.update({
            "feedbacks": db.list_feedback(),
        })
        return self.render("admin_feedback.html", **ctx)

    # ---------- admin POST ----------
    def post_admin_teachers(self, form):
        action = form.get("action", "")
        if action == "save":
            ok, code = db.save_teacher(form)
            if not ok:
                return self.flash_redirect("/admin/teachers", error=code)
            return self.flash_redirect("/admin/teachers", msg=code)
        if action == "delete":
            teacher_id = int(form.get("id") or 0)
            db.delete_teacher(teacher_id)
            return self.flash_redirect("/admin/teachers", msg="deleted")
        return self.flash_redirect("/admin/teachers", error="not_found")

    def post_admin_rooms(self, form):
        action = form.get("action", "")
        if action == "save":
            ok, code = db.save_room(form)
            if not ok:
                return self.flash_redirect("/admin/rooms", error=code)
            return self.flash_redirect("/admin/rooms", msg=code)
        if action == "delete":
            room_id = int(form.get("id") or 0)
            db.delete_room(room_id)
            return self.flash_redirect("/admin/rooms", msg="deleted")
        return self.flash_redirect("/admin/rooms", error="not_found")

    def post_admin_schedule(self, form):
        action = form.get("action", "")
        if action == "save":
            ok, code = db.save_schedule(form)
            if not ok:
                return self.flash_redirect("/admin/schedule", error=code)
            return self.flash_redirect("/admin/schedule", msg=code)
        if action == "delete":
            schedule_id = int(form.get("id") or 0)
            db.delete_schedule(schedule_id)
            return self.flash_redirect("/admin/schedule", msg="deleted")
        return self.flash_redirect("/admin/schedule", error="not_found")

    def post_admin_feedback(self, form):
        action = form.get("action", "")
        feedback_id = int(form.get("id") or 0)
        
        if action == "reply":
            reply = form.get("reply", "").strip()
            if reply:
                db.reply_to_feedback(feedback_id, reply)
                return self.flash_redirect("/admin/feedback", msg="reply_saved")
            return self.flash_redirect("/admin/feedback", error="fill_required")
        
        if action == "delete":
            db.delete_feedback(feedback_id)
            return self.flash_redirect("/admin/feedback", msg="deleted")
        
        return self.flash_redirect("/admin/feedback", error="not_found")


def run(port: int = 8000):
    server = HTTPServer(("0.0.0.0", port), SiteHandler)
    print(f"Server started: http://localhost:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Server stopped.")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    run(port)