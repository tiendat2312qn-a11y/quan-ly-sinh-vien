import argparse
import csv
import datetime
import hashlib
import html
import hmac
import re
import secrets
import sqlite3
import sys
import tkinter as tk
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from urllib.parse import parse_qs, urlparse
import webbrowser


DATABASE_PATH = Path(__file__).with_name("students.db")
SAMPLE_STUDENTS_PATH = Path(__file__).with_name("sinh_vien_mau.csv")
APP_TITLE = "QUẢN LÝ SINH VIÊN"
BACKGROUND = "#f3f6fb"
NAVY = "#172554"
BLUE = "#2563eb"
TEXT = "#172033"
MUTED = "#64748b"
SUBJECTS = (
    "Giải tích 1",
    "Đại số",
    "Nhập môn tin học lập trình",
)
ADMIN_USERNAME = "admin1"


def calculate_final_score(attendance, exam):
    return round(attendance * 0.2 + exam * 0.8, 2)


def contains_letters_and_digits(value):
    return any(character.isalpha() for character in value) and any(
        character.isdigit() for character in value
    )


def is_valid_birth_date(value):
    if not re.fullmatch(r"\d{2}/\d{2}/\d{4}", value):
        return False
    try:
        datetime.datetime.strptime(value, "%d/%m/%Y")
        return True
    except ValueError:
        return False


class Database:
    def __init__(self, path):
        self.path = path
        self.initialize()

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self):
        with self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS managers (
                    username TEXT PRIMARY KEY,
                    salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS students (
                    student_id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    date_of_birth TEXT NOT NULL DEFAULT '',
                    gender TEXT NOT NULL DEFAULT '',
                    class_name TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS grades (
                    grade_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    student_id TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    coursework REAL NOT NULL CHECK(coursework BETWEEN 0 AND 10),
                    exam REAL NOT NULL CHECK(exam BETWEEN 0 AND 10),
                    final_score REAL NOT NULL CHECK(final_score BETWEEN 0 AND 10),
                    UNIQUE(student_id, subject),
                    FOREIGN KEY(student_id) REFERENCES students(student_id)
                        ON DELETE CASCADE
                );
                """
            )

    @staticmethod
    def hash_password(password, salt=None):
        salt = salt or secrets.token_hex(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), 200000
        ).hex()
        return salt, digest

    def has_manager(self):
        with self.connect() as connection:
            return connection.execute("SELECT 1 FROM managers LIMIT 1").fetchone() is not None

    def create_manager(self, username, password):
        salt, password_hash = self.hash_password(password)
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO managers(username, salt, password_hash) VALUES (?, ?, ?)",
                (username, salt, password_hash),
            )

    def verify_manager(self, username, password):
        with self.connect() as connection:
            manager = connection.execute(
                "SELECT salt, password_hash FROM managers WHERE username = ?",
                (username,),
            ).fetchone()
        if manager is None:
            return False
        _, password_hash = self.hash_password(password, manager["salt"])
        return hmac.compare_digest(password_hash, manager["password_hash"])

    def change_password(self, username, old_password, new_password):
        if not self.verify_manager(username, old_password):
            return False
        salt, password_hash = self.hash_password(new_password)
        with self.connect() as connection:
            connection.execute(
                "UPDATE managers SET salt = ?, password_hash = ? WHERE username = ?",
                (salt, password_hash, username),
            )
        return True

    def students(self, search=""):
        query = """
            SELECT student_id, full_name, date_of_birth, gender, class_name
            FROM students
        """
        values = ()
        if search.strip():
            query += """
                WHERE student_id LIKE ? OR full_name LIKE ? OR class_name LIKE ?
            """
            term = "%" + search.strip() + "%"
            values = (term, term, term)
        query += " ORDER BY student_id COLLATE NOCASE"
        with self.connect() as connection:
            return connection.execute(query, values).fetchall()

    def seed_sample_students(self):
        headers = ("Mã sinh viên", "Họ và tên", "Ngày sinh", "Giới tính", "Lớp")
        with self.connect() as connection:
            existing_count = connection.execute(
                "SELECT COUNT(*) FROM students"
            ).fetchone()[0]
            if existing_count:
                return 0

            with SAMPLE_STUDENTS_PATH.open(
                "r", newline="", encoding="utf-8-sig"
            ) as file:
                reader = csv.DictReader(file)
                if tuple(reader.fieldnames or ()) != headers:
                    raise ValueError(
                        "Tệp sinh viên mẫu không có đúng các cột yêu cầu."
                    )
                students = []
                student_ids = set()
                for line_number, row in enumerate(reader, start=2):
                    student = (
                        row["Mã sinh viên"].strip(),
                        row["Họ và tên"].strip(),
                        row["Ngày sinh"].strip(),
                        row["Giới tính"].strip(),
                        row["Lớp"].strip(),
                    )
                    student_id, full_name, birth_date, _gender, class_name = student
                    if (
                        not student_id
                        or not full_name
                        or not class_name
                        or not contains_letters_and_digits(student_id)
                        or not contains_letters_and_digits(class_name)
                        or not is_valid_birth_date(birth_date)
                    ):
                        raise ValueError(
                            "Dữ liệu sinh viên mẫu không hợp lệ tại dòng {}.".format(
                                line_number
                            )
                        )
                    if student_id in student_ids:
                        raise ValueError(
                            "Mã sinh viên mẫu bị trùng tại dòng {}.".format(
                                line_number
                            )
                        )
                    student_ids.add(student_id)
                    students.append(student)

            if not students:
                raise ValueError("Tệp sinh viên mẫu không có dữ liệu.")
            connection.executemany(
                """
                INSERT INTO students(student_id, full_name, date_of_birth, gender, class_name)
                VALUES (?, ?, ?, ?, ?)
                """,
                students,
            )
        return len(students)

    def save_student(self, student, original_id=None):
        columns = (
            "student_id", "full_name", "date_of_birth", "gender",
            "class_name",
        )
        if not contains_letters_and_digits(student["student_id"]):
            raise ValueError("Mã sinh viên phải có cả chữ và số.")
        if not contains_letters_and_digits(student["class_name"]):
            raise ValueError("Lớp phải có cả chữ và số.")
        if student["date_of_birth"] and not is_valid_birth_date(student["date_of_birth"]):
            raise ValueError("Ngày sinh phải đúng định dạng dd/mm/yyyy.")
        with self.connect() as connection:
            if original_id:
                fields = columns[1:]
                connection.execute(
                    f"UPDATE students SET {', '.join(f'{field} = ?' for field in fields)} "
                    "WHERE student_id = ?",
                    [student[field] for field in fields] + [original_id],
                )
            else:
                connection.execute(
                    f"INSERT INTO students ({', '.join(columns)}) "
                    f"VALUES ({', '.join('?' for _ in columns)})",
                    [student[field] for field in columns],
                )

    def delete_student(self, student_id):
        with self.connect() as connection:
            connection.execute("DELETE FROM students WHERE student_id = ?", (student_id,))

    def grades(self, search=""):
        query = """
            SELECT g.grade_id, g.student_id, s.full_name, g.subject,
                   g.coursework, g.exam, g.final_score
            FROM grades AS g
            JOIN students AS s ON s.student_id = g.student_id
        """
        values = ()
        if search.strip():
            term = "%" + search.strip() + "%"
            query += """
                WHERE g.student_id LIKE ? OR s.full_name LIKE ? OR g.subject LIKE ?
            """
            values = (term, term, term)
        query += " ORDER BY s.student_id COLLATE NOCASE, g.subject COLLATE NOCASE"
        with self.connect() as connection:
            return connection.execute(query, values).fetchall()

    def save_grade(self, grade, grade_id=None):
        fields = ("student_id", "subject", "coursework", "exam", "final_score")
        values = [grade[field] for field in fields]
        with self.connect() as connection:
            if grade_id is None:
                connection.execute(
                    f"INSERT INTO grades ({', '.join(fields)}) "
                    f"VALUES ({', '.join('?' for _ in fields)})",
                    values,
                )
            else:
                connection.execute(
                    f"UPDATE grades SET {', '.join(f'{field} = ?' for field in fields)} "
                    "WHERE grade_id = ?",
                    values + [grade_id],
                )

    def delete_grade(self, grade_id):
        with self.connect() as connection:
            connection.execute("DELETE FROM grades WHERE grade_id = ?", (grade_id,))

    def statistics(self):
        with self.connect() as connection:
            total = connection.execute("SELECT COUNT(*) FROM students").fetchone()[0]
            classes = connection.execute(
                """
                SELECT class_name, COUNT(*) AS count
                FROM students GROUP BY class_name ORDER BY class_name COLLATE NOCASE
                """
            ).fetchall()
            averages = connection.execute(
                """
                SELECT s.student_id, s.full_name, s.class_name,
                       AVG(g.final_score) AS average
                FROM students AS s
                LEFT JOIN grades AS g ON g.student_id = s.student_id
                GROUP BY s.student_id
                ORDER BY average DESC, s.full_name COLLATE NOCASE
                """
            ).fetchall()
        return total, classes, averages


def render_students_page(students, search=""):
    rows = []
    for student in students:
        values = (
            student["student_id"],
            student["full_name"],
            student["class_name"],
            student["date_of_birth"],
            student["gender"],
        )
        cells = "".join("<td>{}</td>".format(html.escape(str(value))) for value in values)
        rows.append("<tr>{}</tr>".format(cells))
    if not rows:
        rows.append('<tr><td colspan="5" class="empty">Không tìm thấy sinh viên.</td></tr>')

    return """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Danh sách sinh viên</title>
  <style>
    body {{ margin: 0; padding: 32px; background: #f3f6fb; color: #172033;
           font: 16px "Segoe UI", Arial, sans-serif; }}
    main {{ max-width: 1050px; margin: auto; }}
    h1 {{ color: #172554; }}
    form {{ display: flex; gap: 8px; margin: 20px 0; }}
    input, button {{ padding: 10px 12px; font: inherit; }}
    input {{ flex: 1; border: 1px solid #cbd5e1; border-radius: 6px; }}
    button {{ border: 0; border-radius: 6px; color: white; background: #2563eb; cursor: pointer; }}
    table {{ width: 100%; border-collapse: collapse; background: white; }}
    th, td {{ padding: 12px; border-bottom: 1px solid #e2e8f0; text-align: left; }}
    th {{ background: #172554; color: white; }}
    .empty {{ text-align: center; color: #64748b; }}
    @media (max-width: 650px) {{
      body {{ padding: 16px; }}
      table {{ font-size: 13px; }}
      th, td {{ padding: 8px 5px; }}
    }}
  </style>
</head>
<body>
  <main>
    <h1>Danh sách sinh viên</h1>
    <p>Tổng số: {count} sinh viên</p>
    <form method="get" action="/">
      <input name="q" value="{search}" placeholder="Tìm theo mã, họ tên hoặc lớp">
      <button type="submit">Tìm kiếm</button>
    </form>
    <table>
      <thead><tr><th>Mã sinh viên</th><th>Họ và tên</th><th>Lớp</th>
      <th>Ngày sinh</th><th>Giới tính</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </main>
</body>
</html>""".format(
        count=len(students),
        search=html.escape(search, quote=True),
        rows="".join(rows),
    )


def create_web_handler(database):
    class StudentListHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            request = urlparse(self.path)
            if request.path != "/":
                self.send_error(404)
                return

            search = parse_qs(request.query).get("q", [""])[0].strip()
            page = render_students_page(database.students(search), search)
            content = page.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(content)

    return StudentListHandler


def run_web():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    database = Database(DATABASE_PATH)
    created_count = database.seed_sample_students()
    address = ("127.0.0.1", 8000)
    with ThreadingHTTPServer(address, create_web_handler(database)) as server:
        url = "http://127.0.0.1:8000/"
        if created_count:
            print("Đã tạo {} sinh viên mẫu trong students.db.".format(created_count))
        print("Trang web đang chạy tại {} (nhấn Ctrl+C để dừng).".format(url))
        webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nĐã dừng máy chủ web.")


class StudentManagementApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1180x760")
        self.minsize(1000, 650)
        self.configure(bg=BACKGROUND)
        self.database = Database(DATABASE_PATH)
        self.database.seed_sample_students()
        self.username = ""
        self.current_page = ""
        self._configure_style()
        self.show_authentication()

    def _configure_style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=BACKGROUND)
        style.configure("TLabel", background=BACKGROUND, foreground=TEXT, font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 19, "bold"), foreground=NAVY)
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("TButton", font=("Segoe UI", 10), padding=(10, 7))
        style.configure("Treeview", rowheight=29, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        style.configure("TEntry", padding=6)

    def _clear_window(self):
        for widget in self.winfo_children():
            widget.destroy()

    def show_authentication(self):
        self._clear_window()
        panel = ttk.Frame(self, padding=36)
        panel.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(panel, text=APP_TITLE, style="Title.TLabel").grid(
            row=0, column=0, columnspan=2, pady=(0, 8)
        )
        ttk.Label(
            panel,
            text="Đăng nhập hệ thống",
            font=("Segoe UI", 13, "bold"),
        ).grid(
            row=1, column=0, columnspan=2, pady=(0, 18)
        )
        ttk.Label(panel, text="Tên đăng nhập").grid(row=2, column=0, sticky="w", pady=6)
        self.auth_username = ttk.Entry(panel, width=30)
        self.auth_username.grid(row=2, column=1, pady=6)
        self.auth_username.insert(0, ADMIN_USERNAME)
        ttk.Button(panel, text="Đăng nhập", command=self._authenticate).grid(
            row=3, column=0, columnspan=2, sticky="ew", pady=(16, 0)
        )
        self.auth_username.focus_set()
        self.auth_username.icursor(tk.END)
        self.bind("<Return>", lambda _event: self._authenticate())

    def _authenticate(self):
        username = self.auth_username.get().strip()
        self.username = username or ADMIN_USERNAME
        self.unbind("<Return>")
        self.show_main()

    def show_main(self):
        self._clear_window()
        header = tk.Frame(self, bg=NAVY, height=68)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(
            header, text="  QUẢN LÝ SINH VIÊN", bg=NAVY, fg="white",
            font=("Segoe UI", 16, "bold")
        ).pack(side="left", padx=12)
        tk.Label(
            header, text="Quản lý: " + self.username, bg=NAVY, fg="#dbeafe",
            font=("Segoe UI", 10)
        ).pack(side="right", padx=20)

        body = ttk.Frame(self)
        body.pack(fill="both", expand=True)
        sidebar = tk.Frame(body, bg="#e8eef8", width=205)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        self.content = ttk.Frame(body, padding=24)
        self.content.pack(side="left", fill="both", expand=True)

        pages = [
            ("Tổng quan", "overview"),
            ("Quản lý sinh viên", "students"),
            ("Quản lý điểm", "grades"),
            ("Tìm kiếm", "search"),
            ("Thống kê", "statistics"),
            ("Cài đặt", "settings"),
        ]
        for label, page in pages:
            tk.Button(
                sidebar,
                text=label,
                anchor="w",
                relief="flat",
                bg="#e8eef8",
                fg=TEXT,
                activebackground="#dbeafe",
                font=("Segoe UI", 10),
                padx=20,
                pady=12,
                command=lambda selected=page: self.show_page(selected),
            ).pack(fill="x")
        self.show_page("overview")

    def show_page(self, page):
        self.current_page = page
        for widget in self.content.winfo_children():
            widget.destroy()
        renderers = {
            "overview": self._show_overview,
            "students": self._show_students,
            "grades": self._show_grades,
            "search": self._show_search,
            "statistics": self._show_statistics,
            "settings": self._show_settings,
        }
        renderers[page]()

    def _page_title(self, title, description=""):
        ttk.Label(self.content, text=title, style="Title.TLabel").pack(anchor="w")
        if description:
            ttk.Label(self.content, text=description, style="Muted.TLabel").pack(
                anchor="w", pady=(4, 18)
            )
        else:
            ttk.Frame(self.content, height=18).pack()

    def _new_tree(self, parent, columns, headings, widths=None):
        wrapper = ttk.Frame(parent)
        wrapper.pack(fill="both", expand=True)
        tree = ttk.Treeview(wrapper, columns=columns, show="headings", selectmode="browse")
        for index, (column, heading) in enumerate(zip(columns, headings)):
            tree.heading(column, text=heading)
            tree.column(column, width=widths[index] if widths else 120, anchor="w")
        scroll = ttk.Scrollbar(wrapper, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        return tree

    def _show_overview(self):
        self._page_title("Tổng quan", "Hệ thống quản lý hồ sơ và kết quả học tập sinh viên.")
        total, classes, averages = self.database.statistics()
        cards = ttk.Frame(self.content)
        cards.pack(fill="x", pady=(0, 20))
        self._stat_card(cards, "Tổng sinh viên", str(total), 0)
        self._stat_card(cards, "Số lớp", str(len(classes)), 1)
        graded = sum(row["average"] is not None for row in averages)
        self._stat_card(cards, "Đã có điểm", str(graded), 2)
        ttk.Label(self.content, text="Sinh viên mới cập nhật", font=("Segoe UI", 12, "bold")).pack(
            anchor="w", pady=(8, 10)
        )
        tree = self._new_tree(
            self.content,
            ("student_id", "full_name", "class_name", "gender"),
            ("Mã sinh viên", "Họ và tên", "Lớp", "Giới tính"),
            (130, 260, 140, 120),
        )
        for row in self.database.students()[-8:][::-1]:
            tree.insert("", "end", values=(row["student_id"], row["full_name"], row["class_name"], row["gender"]))

    def _stat_card(self, parent, label, value, column):
        card = tk.Frame(parent, bg="white", padx=18, pady=16, highlightbackground="#dbe3ef", highlightthickness=1)
        card.grid(row=0, column=column, sticky="ew", padx=(0, 12))
        parent.columnconfigure(column, weight=1)
        tk.Label(card, text=label, bg="white", fg=MUTED, font=("Segoe UI", 10)).pack(anchor="w")
        tk.Label(card, text=value, bg="white", fg=BLUE, font=("Segoe UI", 24, "bold")).pack(anchor="w", pady=(5, 0))

    def _show_students(self, search=""):
        self._page_title("Quản lý sinh viên", "Thêm, cập nhật, xóa và xuất danh sách sinh viên.")
        form = ttk.LabelFrame(self.content, text="Thông tin sinh viên", padding=12)
        form.pack(fill="x", pady=(0, 14))
        self.student_fields = {}
        labels = [
            ("student_id", "Mã sinh viên"),
            ("full_name", "Họ và tên"),
            ("date_of_birth", "Ngày sinh (dd/mm/yyyy)"),
            ("gender", "Giới tính"),
            ("class_name", "Lớp"),
        ]
        for index, (key, label) in enumerate(labels):
            row, col = divmod(index, 4)
            ttk.Label(form, text=label).grid(row=row * 2, column=col, sticky="w", padx=6, pady=(2, 4))
            entry = ttk.Entry(form, width=24)
            entry.grid(row=row * 2 + 1, column=col, sticky="ew", padx=6, pady=(0, 8))
            self.student_fields[key] = entry
            form.columnconfigure(col, weight=1)
        self.student_original_id = None
        buttons = ttk.Frame(form)
        buttons.grid(row=4, column=0, columnspan=4, sticky="w", padx=5)
        ttk.Button(buttons, text="Thêm mới", command=self._add_student).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="Lưu cập nhật", command=self._update_student).pack(side="left", padx=6)
        ttk.Button(buttons, text="Xóa", command=self._delete_student).pack(side="left", padx=6)
        ttk.Button(buttons, text="Làm mới biểu mẫu", command=self._clear_student_form).pack(side="left", padx=6)

        toolbar = ttk.Frame(self.content)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Label(toolbar, text="Lọc danh sách:").pack(side="left")
        self.student_search = ttk.Entry(toolbar, width=32)
        self.student_search.pack(side="left", padx=8)
        self.student_search.insert(0, search)
        self.student_search.bind("<KeyRelease>", lambda _event: self._refresh_students())
        ttk.Button(toolbar, text="Xuất CSV", command=self._export_students).pack(side="right")
        self.student_tree = self._new_tree(
            self.content,
            ("student_id", "full_name", "class_name", "date_of_birth", "gender"),
            ("Mã SV", "Họ và tên", "Lớp", "Ngày sinh", "Giới tính"),
            (120, 240, 150, 140, 130),
        )
        self.student_tree.bind("<<TreeviewSelect>>", self._select_student)
        self._refresh_students()

    def _refresh_students(self):
        if not hasattr(self, "student_tree") or not self.student_tree.winfo_exists():
            return
        for item in self.student_tree.get_children():
            self.student_tree.delete(item)
        search = self.student_search.get() if self.student_search.winfo_exists() else ""
        for row in self.database.students(search):
            self.student_tree.insert(
                "", "end",
                values=(
                    row["student_id"], row["full_name"], row["class_name"],
                    row["date_of_birth"], row["gender"],
                ),
            )

    def _student_form_data(self):
        values = {key: entry.get().strip() for key, entry in self.student_fields.items()}
        if not values["student_id"] or not values["full_name"] or not values["class_name"]:
            raise ValueError("Mã sinh viên, họ tên và lớp là các trường bắt buộc.")
        if not contains_letters_and_digits(values["student_id"]):
            raise ValueError("Mã sinh viên phải có cả chữ và số.")
        if not contains_letters_and_digits(values["class_name"]):
            raise ValueError("Lớp phải có cả chữ và số.")
        if values["date_of_birth"] and not is_valid_birth_date(values["date_of_birth"]):
            raise ValueError("Ngày sinh phải đúng định dạng dd/mm/yyyy.")
        return values

    def _add_student(self):
        try:
            self.database.save_student(self._student_form_data())
        except ValueError as error:
            messagebox.showwarning("Thiếu thông tin", str(error))
            return
        except sqlite3.IntegrityError:
            messagebox.showerror("Mã sinh viên bị trùng", "Mã sinh viên này đã tồn tại.")
            return
        self._clear_student_form()
        self._refresh_students()

    def _update_student(self):
        if not self.student_original_id:
            messagebox.showinfo("Chưa chọn sinh viên", "Chọn một sinh viên trong danh sách để cập nhật.")
            return
        try:
            values = self._student_form_data()
            values["student_id"] = self.student_original_id
            self.database.save_student(values, self.student_original_id)
        except ValueError as error:
            messagebox.showwarning("Thiếu thông tin", str(error))
            return
        except sqlite3.Error as error:
            messagebox.showerror("Không thể cập nhật", str(error))
            return
        self._refresh_students()

    def _delete_student(self):
        if not self.student_original_id:
            messagebox.showinfo("Chưa chọn sinh viên", "Chọn một sinh viên trong danh sách để xóa.")
            return
        if messagebox.askyesno(
            "Xác nhận xóa",
            "Xóa sinh viên này? Tất cả điểm liên quan cũng sẽ bị xóa.",
        ):
            self.database.delete_student(self.student_original_id)
            self._clear_student_form()
            self._refresh_students()

    def _select_student(self, _event=None):
        selected = self.student_tree.selection()
        if not selected:
            return
        student_id = self.student_tree.item(selected[0], "values")[0]
        row = next((student for student in self.database.students() if student["student_id"] == student_id), None)
        if row is None:
            return
        self.student_original_id = student_id
        for key, entry in self.student_fields.items():
            entry.delete(0, tk.END)
            entry.insert(0, row[key])
        self.student_fields["student_id"].configure(state="disabled")

    def _clear_student_form(self):
        self.student_original_id = None
        for entry in self.student_fields.values():
            entry.configure(state="normal")
            entry.delete(0, tk.END)

    def _export_students(self):
        path = filedialog.asksaveasfilename(
            title="Lưu danh sách sinh viên",
            defaultextension=".csv",
            filetypes=[("CSV (mở được bằng Excel)", "*.csv")],
            initialfile="danh_sách_sinh_viên.csv",
        )
        if not path:
            return
        columns = (
            "student_id", "full_name", "date_of_birth", "gender", "class_name",
        )
        headers = (
            "Mã sinh viên", "Họ và tên", "Ngày sinh", "Giới tính", "Lớp",
        )
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as file:
                writer = csv.writer(file)
                writer.writerow(headers)
                for student in self.database.students():
                    writer.writerow([student[column] for column in columns])
        except OSError as error:
            messagebox.showerror("Không thể xuất tệp", str(error))
            return
        messagebox.showinfo("Đã xuất dữ liệu", "Đã lưu danh sách sinh viên ra tệp CSV.")

    def _show_search(self):
        self._page_title("Tìm kiếm sinh viên", "Tìm theo mã sinh viên, họ tên hoặc lớp.")
        toolbar = ttk.Frame(self.content)
        toolbar.pack(fill="x", pady=(0, 12))
        ttk.Label(toolbar, text="Từ khóa:").pack(side="left")
        self.search_entry = ttk.Entry(toolbar, width=42)
        self.search_entry.pack(side="left", padx=8)
        self.search_entry.bind("<KeyRelease>", lambda _event: self._refresh_search())
        ttk.Button(toolbar, text="Tìm", command=self._refresh_search).pack(side="left")
        self.search_tree = self._new_tree(
            self.content,
            ("student_id", "full_name", "class_name", "date_of_birth", "gender"),
            ("Mã SV", "Họ và tên", "Lớp", "Ngày sinh", "Giới tính"),
            (120, 240, 150, 140, 130),
        )
        self._refresh_search()
        self.search_entry.focus_set()

    def _refresh_search(self):
        if not hasattr(self, "search_tree") or not self.search_tree.winfo_exists():
            return
        for item in self.search_tree.get_children():
            self.search_tree.delete(item)
        term = self.search_entry.get() if self.search_entry.winfo_exists() else ""
        for row in self.database.students(term):
            self.search_tree.insert(
                "", "end",
                values=(
                    row["student_id"], row["full_name"], row["class_name"],
                    row["date_of_birth"], row["gender"],
                ),
            )

    def _show_grades(self):
        self._page_title(
            "Quản lý điểm",
            "Điểm chuyên cần chiếm 20%, điểm thi chiếm 80%.",
        )
        form = ttk.LabelFrame(self.content, text="Nhập / cập nhật điểm", padding=12)
        form.pack(fill="x", pady=(0, 14))
        ttk.Label(form, text="Sinh viên").grid(row=0, column=0, sticky="w", padx=6)
        self.grade_student = ttk.Combobox(form, state="readonly", width=30)
        self.grade_student.grid(row=1, column=0, sticky="ew", padx=6, pady=(4, 8))
        self._refresh_grade_students()
        ttk.Label(form, text="Môn học").grid(row=0, column=1, sticky="w", padx=6)
        self.grade_subject = ttk.Combobox(form, state="readonly", values=SUBJECTS, width=38)
        self.grade_subject.grid(row=1, column=1, sticky="ew", padx=6, pady=(4, 8))
        self.grade_subject.current(0)
        self.grade_fields = {}
        for index, (key, label) in enumerate(
            (("coursework", "Điểm chuyên cần"), ("exam", "Điểm thi")), start=2
        ):
            ttk.Label(form, text=label).grid(row=0, column=index, sticky="w", padx=6)
            entry = ttk.Entry(form, width=18)
            entry.grid(row=1, column=index, sticky="ew", padx=6, pady=(4, 8))
            self.grade_fields[key] = entry
        for column in range(4):
            form.columnconfigure(column, weight=1)
        buttons = ttk.Frame(form)
        buttons.grid(row=2, column=0, columnspan=4, sticky="w", padx=5)
        ttk.Button(buttons, text="Lưu điểm", command=self._save_grade).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="Xóa điểm", command=self._delete_grade).pack(side="left", padx=6)
        ttk.Button(buttons, text="Làm mới biểu mẫu", command=self._clear_grade_form).pack(side="left", padx=6)
        self.grade_original_id = None
        self.grade_tree = self._new_tree(
            self.content,
            ("grade_id", "student_id", "full_name", "subject", "coursework", "exam", "final_score"),
            ("Mã điểm", "Mã SV", "Họ và tên", "Môn học", "Chuyên cần", "Điểm thi", "Tổng kết"),
            (45, 100, 170, 150, 100, 100, 100),
        )
        self.grade_tree.bind("<<TreeviewSelect>>", self._select_grade)
        self._refresh_grades()

    def _refresh_grade_students(self):
        students = self.database.students()
        self.grade_student_values = {
            row["student_id"] + " - " + row["full_name"]: row["student_id"] for row in students
        }
        self.grade_student["values"] = list(self.grade_student_values)
        if self.grade_student_values and self.grade_student.get() not in self.grade_student_values:
            self.grade_student.current(0)

    def _refresh_grades(self):
        if not hasattr(self, "grade_tree") or not self.grade_tree.winfo_exists():
            return
        for item in self.grade_tree.get_children():
            self.grade_tree.delete(item)
        for row in self.database.grades():
            self.grade_tree.insert(
                "", "end",
                values=(
                    row["grade_id"], row["student_id"], row["full_name"], row["subject"],
                    f'{row["coursework"]:.2f}', f'{row["exam"]:.2f}', f'{row["final_score"]:.2f}',
                ),
            )

    def _save_grade(self):
        student_id = self.grade_student_values.get(self.grade_student.get())
        subject = self.grade_subject.get().strip()
        if not student_id:
            messagebox.showwarning("Chưa có sinh viên", "Hãy thêm sinh viên trước khi nhập điểm.")
            return
        if not subject:
            messagebox.showwarning("Thiếu môn học", "Vui lòng nhập tên môn học.")
            return
        try:
            coursework = float(self.grade_fields["coursework"].get())
            exam = float(self.grade_fields["exam"].get())
            if not (0 <= coursework <= 10 and 0 <= exam <= 10):
                raise ValueError
        except ValueError:
            messagebox.showwarning("Điểm không hợp lệ", "Điểm chuyên cần và điểm thi phải từ 0 đến 10.")
            return
        grade = {
            "student_id": student_id,
            "subject": subject,
            "coursework": coursework,
            "exam": exam,
            "final_score": calculate_final_score(coursework, exam),
        }
        try:
            self.database.save_grade(grade, self.grade_original_id)
        except sqlite3.IntegrityError:
            messagebox.showerror(
                "Môn học đã có điểm",
                "Sinh viên này đã có điểm môn học trên. Hãy chọn dòng đó để cập nhật.",
            )
            return
        self._clear_grade_form()
        self._refresh_grades()

    def _select_grade(self, _event=None):
        selected = self.grade_tree.selection()
        if not selected:
            return
        values = self.grade_tree.item(selected[0], "values")
        self.grade_original_id = int(values[0])
        matching = next(
            (label for label, student_id in self.grade_student_values.items() if student_id == values[1]),
            "",
        )
        self.grade_student.set(matching)
        self.grade_subject.set(values[3])
        self.grade_fields["coursework"].delete(0, tk.END)
        self.grade_fields["coursework"].insert(0, values[4])
        self.grade_fields["exam"].delete(0, tk.END)
        self.grade_fields["exam"].insert(0, values[5])

    def _delete_grade(self):
        if self.grade_original_id is None:
            messagebox.showinfo("Chưa chọn điểm", "Chọn một dòng điểm trong danh sách để xóa.")
            return
        if messagebox.askyesno("Xác nhận xóa", "Bạn có chắc muốn xóa điểm này?"):
            self.database.delete_grade(self.grade_original_id)
            self._clear_grade_form()
            self._refresh_grades()

    def _clear_grade_form(self):
        self.grade_original_id = None
        self.grade_subject.current(0)
        for entry in self.grade_fields.values():
            entry.delete(0, tk.END)

    def _show_statistics(self):
        self._page_title("Thống kê", "Số lượng sinh viên theo lớp và xếp loại theo điểm trung bình.")
        total, classes, averages = self.database.statistics()
        summary = ttk.Frame(self.content)
        summary.pack(fill="x", pady=(0, 16))
        self._stat_card(summary, "Tổng sinh viên", str(total), 0)
        self._stat_card(summary, "Số lớp", str(len(classes)), 1)
        chart_frame = ttk.LabelFrame(self.content, text="Sinh viên theo lớp", padding=12)
        chart_frame.pack(fill="x", pady=(0, 16))
        canvas = tk.Canvas(chart_frame, height=max(150, min(320, len(classes) * 35 + 35)), bg="white", highlightthickness=0)
        canvas.pack(fill="x")
        if not classes:
            canvas.create_text(20, 25, text="Chưa có dữ liệu", anchor="w", fill=MUTED)
        else:
            max_count = max(row["count"] for row in classes)
            for index, row in enumerate(classes):
                y = 18 + index * 32
                canvas.create_text(8, y + 9, text=row["class_name"], anchor="w", fill=TEXT)
                bar_left = 155
                bar_width = max(10, (row["count"] / max_count) * 440)
                canvas.create_rectangle(bar_left, y, bar_left + bar_width, y + 19, fill=BLUE, outline="")
                canvas.create_text(bar_left + bar_width + 8, y + 9, text=str(row["count"]), anchor="w", fill=TEXT)
        ttk.Label(self.content, text="Xếp loại học lực", font=("Segoe UI", 12, "bold")).pack(anchor="w", pady=(0, 8))
        tree = self._new_tree(
            self.content,
            ("student_id", "full_name", "class_name", "average", "classification"),
            ("Mã SV", "Họ và tên", "Lớp", "Điểm trung bình", "Xếp loại"),
            (110, 220, 110, 140, 150),
        )
        for row in averages:
            average = row["average"]
            if average is None:
                classification, display = "Chưa có điểm", "-"
            elif average >= 8:
                classification, display = "Giỏi", f"{average:.2f}"
            elif average >= 6.5:
                classification, display = "Khá", f"{average:.2f}"
            elif average >= 5:
                classification, display = "Trung bình", f"{average:.2f}"
            else:
                classification, display = "Yếu", f"{average:.2f}"
            tree.insert(
                "", "end",
                values=(row["student_id"], row["full_name"], row["class_name"], display, classification),
            )

    def _show_settings(self):
        self._page_title("Cài đặt", "Thông tin phần mềm và tài khoản quản lý.")
        card = ttk.LabelFrame(self.content, text="Tài khoản", padding=18)
        card.pack(fill="x", anchor="n")
        ttk.Label(card, text="Tên đăng nhập hiện tại: " + self.username).pack(anchor="w", pady=(0, 12))
        ttk.Separator(card).pack(fill="x", pady=16)
        ttk.Label(card, text="Dữ liệu được lưu trong tệp students.db bên cạnh chương trình.").pack(anchor="w")
        ttk.Label(card, text="Danh sách có thể xuất CSV và mở bằng Excel.").pack(anchor="w", pady=(6, 14))
        ttk.Button(card, text="Đăng xuất", command=self.show_authentication).pack(anchor="w")


def main():
    parser = argparse.ArgumentParser(description="Quản lý sinh viên")
    parser.add_argument(
        "--web",
        action="store_true",
        help="Mở danh sách sinh viên trên web tại http://127.0.0.1:8000/",
    )
    arguments = parser.parse_args()
    if arguments.web:
        run_web()
    else:
        StudentManagementApp().mainloop()


if __name__ == "__main__":
    main()
