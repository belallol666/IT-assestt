import os, sqlite3
from datetime import datetime
from functools import wraps
from pathlib import Path
from flask import Flask, render_template, render_template_string, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "school_it.db"
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SCHOOL_IT_SECRET", "CHANGE-THIS-SECRET-BEFORE-DEPLOYMENT")
app.config["WTF_CSRF_TIME_LIMIT"] = None
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
NETWORK_NAME = os.environ.get("SCHOOL_NETWORK_NAME", "Smart School IT")
CSRFProtect(app)

def connect():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con

def init_db():
    with connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, full_name TEXT NOT NULL,
          role TEXT NOT NULL CHECK(role IN ('admin','technician','teacher')),
          active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL,
          is_super_admin INTEGER NOT NULL DEFAULT 0,
          must_change_password INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS devices(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, asset_tag TEXT,
          ip TEXT, mac TEXT, location TEXT NOT NULL, device_type TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'Unknown', notes TEXT, last_seen TEXT,
          building TEXT, floor TEXT, company TEXT,
          approval_status TEXT NOT NULL DEFAULT 'Approved',
          discovery_source TEXT
        );
        CREATE TABLE IF NOT EXISTS tickets(
          id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT NOT NULL,
          location TEXT NOT NULL, priority TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open',
          created_by INTEGER, assigned_to INTEGER, created_at TEXT NOT NULL,
          FOREIGN KEY(created_by) REFERENCES users(id), FOREIGN KEY(assigned_to) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS maintenance(
          id INTEGER PRIMARY KEY AUTOINCREMENT, device_id INTEGER, summary TEXT NOT NULL,
          details TEXT, performed_by INTEGER, performed_at TEXT NOT NULL,
          FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE SET NULL,
          FOREIGN KEY(performed_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS messages(
          id INTEGER PRIMARY KEY AUTOINCREMENT, sender_id INTEGER NOT NULL,
          body TEXT NOT NULL, sent_at TEXT NOT NULL,
          FOREIGN KEY(sender_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS remote_requests(
          id INTEGER PRIMARY KEY AUTOINCREMENT, device_id INTEGER,
          requested_by INTEGER NOT NULL, action TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'Pending', created_at TEXT NOT NULL,
          FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE SET NULL,
          FOREIGN KEY(requested_by) REFERENCES users(id)
        );
        """)
        # Safe migration for existing user databases.
        user_columns = {row["name"] for row in con.execute("PRAGMA table_info(users)").fetchall()}
        if "is_super_admin" not in user_columns:
            con.execute("ALTER TABLE users ADD COLUMN is_super_admin INTEGER NOT NULL DEFAULT 0")
        if "must_change_password" not in user_columns:
            con.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")

        existing = {row["name"] for row in con.execute("PRAGMA table_info(devices)").fetchall()}
        for column, definition in [
            ("building", "TEXT"), ("floor", "TEXT"), ("company", "TEXT"),
            ("approval_status", "TEXT NOT NULL DEFAULT 'Approved'"),
            ("discovery_source", "TEXT"),
        ]:
            if column not in existing:
                con.execute(f"ALTER TABLE devices ADD COLUMN {column} {definition}")

        if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            con.execute("""INSERT INTO users
                (username,password_hash,full_name,role,created_at,is_super_admin,must_change_password)
                VALUES(?,?,?,?,?,?,?)""",
                ("admin", generate_password_hash("ChangeMe123!"),
                 "School IT Super Administrator", "admin",
                 datetime.now().isoformat(timespec="minutes"), 1, 1))

        # Promote the first existing admin once, without changing the existing database contents.
        if con.execute("SELECT COUNT(*) FROM users WHERE is_super_admin=1").fetchone()[0] == 0:
            first_admin = con.execute(
                "SELECT id FROM users WHERE role='admin' AND active=1 ORDER BY id LIMIT 1"
            ).fetchone()
            if first_admin:
                con.execute("UPDATE users SET is_super_admin=1, must_change_password=1 WHERE id=?",
                            (first_admin["id"],))
        if con.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0:
            samples = [
                ("PC-LAB1-01","LAB-001","192.168.1.11","","Lab 1","Computer","Online","Sample record"),
                ("PC-LAB1-02","LAB-002","192.168.1.12","","Lab 1","Computer","Online","Sample record"),
                ("PC-LAB2-01","LAB-003","192.168.1.23","","Lab 2","Computer","Offline","Sample record"),
                ("PRINTER-ADMIN","PRN-001","192.168.1.50","","Admin Office","Printer","Unknown","Sample record")
            ]
            con.executemany("""INSERT INTO devices(name,asset_tag,ip,mac,location,device_type,status,notes)
                               VALUES(?,?,?,?,?,?,?,?)""", samples)

def current_user():
    if "user_id" not in session:
        return None
    with connect() as con:
        return con.execute("""SELECT id,username,full_name,role,is_super_admin,must_change_password
            FROM users WHERE id=? AND active=1""", (session["user_id"],)).fetchone()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def roles_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            user = current_user()
            if user["role"] not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator

def super_admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user or not user["is_super_admin"]:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper

@app.before_request
def enforce_admin_only_access():
    # Only approved administrator accounts may view any system page.
    if request.endpoint in ("login", "static"):
        return None
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if user["role"] != "admin":
        abort(403)
    if user["must_change_password"] and request.endpoint not in ("change_password", "logout"):
        return redirect(url_for("change_password"))
    return None

@app.context_processor
def inject_user():
    return {"me": current_user()}

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        with connect() as con:
            user = con.execute("SELECT * FROM users WHERE username=? AND active=1",(username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            if user["role"] != "admin":
                flash("هذا الحساب ليس لديه صلاحية دخول النظام.")
                return redirect(url_for("login"))
            session.clear()
            session["user_id"] = user["id"]
            flash("تم تسجيل الدخول.")
            if user["must_change_password"]:
                return redirect(url_for("change_password"))
            return redirect(url_for("dashboard"))
        flash("اسم المستخدم أو كلمة المرور غير صحيحة.")
    return render_template_string("""
    <!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1"><title>تسجيل الدخول</title>
    <style>body{margin:0;background:#eef2f7;font-family:Arial;display:grid;place-items:center;min-height:100vh;color:#172033}
    .card{background:white;width:min(420px,90%);padding:28px;border-radius:18px;box-shadow:0 12px 35px #15223818}
    h1{font-size:24px;margin:0 0 8px}.muted{color:#64748b;font-size:14px;margin-bottom:24px}
    label{display:block;margin:14px 0 6px;font-weight:bold}input{box-sizing:border-box;width:100%;padding:12px;border:1px solid #cbd5e1;border-radius:9px;font-size:16px}
    button{width:100%;padding:13px;margin-top:20px;border:0;border-radius:9px;background:#1d4ed8;color:white;font-size:16px;cursor:pointer}
    .msg{padding:10px;background:#fff7ed;border:1px solid #fed7aa;border-radius:8px;margin:8px 0;font-size:14px}</style></head>
    <body><main class="card"><h1>Smart School IT</h1><div class="muted">{{network_name}} · بوابة إدارة أجهزة المدرسة</div>
    {% for message in get_flashed_messages() %}<div class="msg">{{message}}</div>{% endfor %}
    <form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}">
    <label>اسم المستخدم</label><input name="username" autocomplete="username" required>
    <label>كلمة مرور الحساب</label><input type="password" name="password" autocomplete="current-password" required>
    <button type="submit">تسجيل الدخول</button></form>
    <p class="muted">الدخول للحسابات المعتمدة فقط. كلمة مرور الشبكة اللاسلكية لا تُكتب هنا.</p></main></body></html>
    """, network_name=NETWORK_NAME)

@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/change-password", methods=["GET","POST"])
@login_required
def change_password():
    if request.method == "POST":
        old = request.form.get("old_password","")
        new = request.form.get("new_password","")
        if len(new) < 12:
            flash("كلمة المرور الجديدة يجب أن تكون 12 حرفًا على الأقل.")
        else:
            with connect() as con:
                row = con.execute("SELECT password_hash FROM users WHERE id=?",(session["user_id"],)).fetchone()
                if row and check_password_hash(row["password_hash"], old):
                    con.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?",
                                (generate_password_hash(new),session["user_id"]))
                    flash("تم تغيير كلمة المرور.")
                    return redirect(url_for("dashboard"))
                flash("كلمة المرور الحالية غير صحيحة.")
    return render_template("change_password.html")

@app.route("/")
@login_required
def dashboard():
    with connect() as con:
        counts = {
            "devices": con.execute("SELECT COUNT(*) FROM devices").fetchone()[0],
            "online": con.execute("SELECT COUNT(*) FROM devices WHERE status='Online'").fetchone()[0],
            "tickets": con.execute("SELECT COUNT(*) FROM tickets WHERE status!='Resolved'").fetchone()[0],
            "pending": con.execute("SELECT COUNT(*) FROM remote_requests WHERE status='Pending'").fetchone()[0]
        }
        tickets = con.execute("""SELECT t.*,u.full_name AS creator FROM tickets t
                                  LEFT JOIN users u ON u.id=t.created_by ORDER BY t.id DESC LIMIT 8""").fetchall()
        devices = con.execute("SELECT * FROM devices ORDER BY id DESC LIMIT 8").fetchall()
    return render_template("dashboard.html", counts=counts, tickets=tickets, devices=devices)

@app.route("/devices", methods=["GET","POST"])
@roles_required("admin","technician")
def devices():
    if request.method == "POST":
        name=request.form.get("name","").strip()
        location=request.form.get("location","").strip()
        if not name or not location:
            flash("اسم الجهاز والموقع مطلوبان.")
        else:
            with connect() as con:
                con.execute("""INSERT INTO devices(name,asset_tag,ip,mac,location,device_type,status,notes)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (name,request.form.get("asset_tag","").strip(),request.form.get("ip","").strip(),
                     request.form.get("mac","").strip(),location,request.form.get("device_type","Computer"),
                     request.form.get("status","Unknown"),request.form.get("notes","").strip()))
            flash("تمت إضافة الجهاز.")
        return redirect(url_for("devices"))
    with connect() as con:
        rows=con.execute("SELECT * FROM devices ORDER BY id DESC").fetchall()
    return render_template("devices.html", devices=rows)

@app.post("/devices/<int:device_id>/delete")
@roles_required("admin")
def delete_device(device_id):
    with connect() as con:
        con.execute("DELETE FROM devices WHERE id=?",(device_id,))
    flash("تم حذف الجهاز.")
    return redirect(url_for("devices"))

@app.route("/tickets", methods=["GET","POST"])
@login_required
def tickets():
    if request.method == "POST":
        title=request.form.get("title","").strip()
        description=request.form.get("description","").strip()
        location=request.form.get("location","").strip()
        priority=request.form.get("priority","Medium")
        if not title or not description or not location:
            flash("أكمل عنوان البلاغ والوصف والمكان.")
        elif priority not in ("Low","Medium","High"):
            flash("الأولوية غير صحيحة.")
        else:
            with connect() as con:
                con.execute("""INSERT INTO tickets(title,description,location,priority,created_by,created_at)
                    VALUES(?,?,?,?,?,?)""",
                    (title,description,location,priority,session["user_id"],datetime.now().strftime("%Y-%m-%d %H:%M")))
            flash("تم إرسال البلاغ لفريق IT.")
        return redirect(url_for("tickets"))
    with connect() as con:
        rows=con.execute("""SELECT t.*,u.full_name AS creator FROM tickets t
            LEFT JOIN users u ON u.id=t.created_by ORDER BY t.id DESC""").fetchall()
        technicians=con.execute("SELECT id,full_name FROM users WHERE role IN ('admin','technician') AND active=1").fetchall()
    return render_template("tickets.html", tickets=rows, technicians=technicians)

@app.post("/tickets/<int:ticket_id>/update")
@roles_required("admin","technician")
def update_ticket(ticket_id):
    status=request.form.get("status","Open")
    assigned=request.form.get("assigned_to") or None
    if status not in ("Open","In Progress","Resolved"):
        abort(400)
    with connect() as con:
        con.execute("UPDATE tickets SET status=?,assigned_to=? WHERE id=?",(status,assigned,ticket_id))
    flash("تم تحديث البلاغ.")
    return redirect(url_for("tickets"))

@app.route("/maintenance", methods=["GET","POST"])
@roles_required("admin","technician")
def maintenance():
    if request.method == "POST":
        summary=request.form.get("summary","").strip()
        if not summary:
            flash("اكتب ملخص الصيانة.")
        else:
            with connect() as con:
                con.execute("""INSERT INTO maintenance(device_id,summary,details,performed_by,performed_at)
                    VALUES(?,?,?,?,?)""",
                    (request.form.get("device_id") or None,summary,request.form.get("details","").strip(),
                     session["user_id"],datetime.now().strftime("%Y-%m-%d %H:%M")))
            flash("تم تسجيل عملية الصيانة.")
        return redirect(url_for("maintenance"))
    with connect() as con:
        devices=con.execute("SELECT id,name FROM devices ORDER BY name").fetchall()
        logs=con.execute("""SELECT m.*,d.name AS device_name,u.full_name AS tech FROM maintenance m
            LEFT JOIN devices d ON d.id=m.device_id LEFT JOIN users u ON u.id=m.performed_by
            ORDER BY m.id DESC""").fetchall()
    return render_template("maintenance.html", devices=devices, logs=logs)

@app.route("/chat", methods=["GET","POST"])
@login_required
def chat():
    if request.method == "POST":
        body=request.form.get("body","").strip()
        if body and len(body) <= 1000:
            with connect() as con:
                con.execute("INSERT INTO messages(sender_id,body,sent_at) VALUES(?,?,?)",
                    (session["user_id"],body,datetime.now().strftime("%Y-%m-%d %H:%M")))
        return redirect(url_for("chat"))
    with connect() as con:
        messages=con.execute("""SELECT m.*,u.full_name,u.role FROM messages m
            JOIN users u ON u.id=m.sender_id ORDER BY m.id DESC LIMIT 100""").fetchall()
    return render_template("chat.html", messages=list(reversed(messages)))

@app.route("/remote", methods=["GET","POST"])
@login_required
def remote():
    if request.method == "POST":
        device_id=request.form.get("device_id") or None
        action=request.form.get("action","")
        if action not in ("Screen support request","Restart request","Shutdown request"):
            abort(400)
        with connect() as con:
            con.execute("""INSERT INTO remote_requests(device_id,requested_by,action,created_at)
                VALUES(?,?,?,?)""",(device_id,session["user_id"],action,
                datetime.now().strftime("%Y-%m-%d %H:%M")))
        flash("تم تسجيل الطلب فقط. لم يتم الاتصال بالجهاز أو تنفيذ أمر عليه.")
        return redirect(url_for("remote"))
    with connect() as con:
        devices=con.execute("SELECT id,name,location FROM devices ORDER BY name").fetchall()
        requests=con.execute("""SELECT r.*,d.name AS device_name,u.full_name FROM remote_requests r
            LEFT JOIN devices d ON d.id=r.device_id JOIN users u ON u.id=r.requested_by
            ORDER BY r.id DESC""").fetchall()
    return render_template("remote.html", devices=devices, requests=requests)

@app.post("/remote/<int:request_id>/status")
@roles_required("admin","technician")
def remote_status(request_id):
    status=request.form.get("status","Pending")
    if status not in ("Pending","Approved","Rejected","Completed"):
        abort(400)
    with connect() as con:
        con.execute("UPDATE remote_requests SET status=? WHERE id=?",(status,request_id))
    flash("تم تحديث حالة الطلب. الموافقة هنا لا تنفذ اتصالًا عن بُعد.")
    return redirect(url_for("remote"))

@app.route("/reports")
@roles_required("admin","technician")
def reports():
    with connect() as con:
        by_status=con.execute("SELECT status,COUNT(*) AS total FROM tickets GROUP BY status").fetchall()
        by_location=con.execute("SELECT location,COUNT(*) AS total FROM devices GROUP BY location").fetchall()
    return render_template("reports.html", by_status=by_status, by_location=by_location)

@app.route("/users", methods=["GET","POST"])
@super_admin_required
def users():
    if request.method == "POST":
        username=request.form.get("username","").strip()
        full_name=request.form.get("full_name","").strip()
        password=request.form.get("password","")
        role=request.form.get("role","admin")
        if not username or not full_name or len(password)<12 or role != "admin":
            flash("أدخل البيانات كاملة، واختر حساب Admin، واجعل كلمة المرور 12 حرفًا على الأقل.")
        else:
            try:
                with connect() as con:
                    con.execute("""INSERT INTO users
                        (username,password_hash,full_name,role,created_at,is_super_admin,must_change_password)
                        VALUES(?,?,?,?,?,?,?)""",
                        (username,generate_password_hash(password),full_name,role,
                         datetime.now().strftime("%Y-%m-%d %H:%M"),0,1))
                flash("تم إنشاء المستخدم.")
            except sqlite3.IntegrityError:
                flash("اسم المستخدم مستخدم بالفعل.")
        return redirect(url_for("users"))
    with connect() as con:
        rows=con.execute("SELECT id,username,full_name,role,active,is_super_admin FROM users ORDER BY id").fetchall()
    return render_template_string("""
    <!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>إدارة المسؤولين</title><style>body{font-family:Arial;background:#f4f6f9;margin:24px;color:#172033}.card{background:white;padding:18px;border:1px solid #ddd;border-radius:12px;margin:14px 0}input,button{padding:10px;margin:5px;border:1px solid #cbd5e1;border-radius:7px}button{cursor:pointer;background:#1d4ed8;color:white;border:0}table{width:100%;border-collapse:collapse;background:white}td,th{padding:10px;border:1px solid #ddd;text-align:right}.msg{background:#fff7ed;padding:10px;margin:8px 0;border-radius:8px}</style>
    <h2>إدارة حسابات المسؤولين</h2>{% for m in get_flashed_messages() %}<div class="msg">{{m}}</div>{% endfor %}
    <div class="card"><h3>إضافة Admin جديد</h3><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}">
    <input name="username" placeholder="اسم المستخدم" required><input name="full_name" placeholder="الاسم الكامل" required>
    <input type="password" name="password" placeholder="كلمة مرور مؤقتة (12 حرفًا على الأقل)" minlength="12" required>
    <input type="hidden" name="role" value="admin"><button>إنشاء حساب Admin</button></form></div>
    <div class="card"><h3>الحسابات</h3><table><tr><th>اسم المستخدم</th><th>الاسم</th><th>النوع</th><th>الحالة</th><th>إجراء</th></tr>
    {% for u in users %}<tr><td>{{u.username}}</td><td>{{u.full_name}}</td><td>{% if u.is_super_admin %}Super Admin{% else %}Admin{% endif %}</td><td>{{'مفعل' if u.active else 'موقوف'}}</td><td>
    {% if not u.is_super_admin and u.id != me.id %}<form method="post" action="/users/{{u.id}}/toggle"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><button>{{'إيقاف الحساب' if u.active else 'تفعيل الحساب'}}</button></form>{% else %}—{% endif %}</td></tr>{% endfor %}</table></div>
    <p><a href="/">العودة للوحة التحكم</a></p></html>
    """, users=rows)

@app.post("/users/<int:user_id>/toggle")
@super_admin_required
def toggle_admin_user(user_id):
    with connect() as con:
        target = con.execute("SELECT id,is_super_admin,active FROM users WHERE id=? AND role='admin'", (user_id,)).fetchone()
        if not target:
            abort(404)
        if target["is_super_admin"] or target["id"] == session["user_id"]:
            flash("لا يمكن إيقاف حساب Super Admin أو حسابك الحالي.")
        else:
            con.execute("UPDATE users SET active=? WHERE id=?", (0 if target["active"] else 1, user_id))
            flash("تم تحديث حالة الحساب.")
    return redirect(url_for("users"))


@app.route("/school-structure")
@roles_required("admin", "technician")
def school_structure():
    buildings = ["Building A", "Building B", "Building C", "Building D"]
    floors = ["Floor 1", "Floor 2", "Floor 3", "Floor 4"]
    with connect() as con:
        rows = con.execute("""SELECT building,floor,company,COUNT(*) AS total
            FROM devices WHERE building IS NOT NULL AND floor IS NOT NULL
            GROUP BY building,floor,company ORDER BY building,floor,company""").fetchall()
    summary = {(r["building"], r["floor"], r["company"] or "شركة غير محددة"): r["total"] for r in rows}
    return render_template_string("""
    <!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><title>هيكل المدرسة</title>
    <style>body{font-family:Arial;background:#f4f6f9;margin:25px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px}.card{background:white;border:1px solid #ddd;border-radius:12px;padding:15px}</style>
    <h2>هيكل المدرسة</h2><p>4 مباني، بكل مبنى 4 أدوار. الأعداد تظهر بعد تسجيل موقع الأجهزة.</p>
    <div class="grid">{% for b in buildings %}<section class="card"><h3>{{b}}</h3>
    {% for f in floors %}<b>{{f}}</b><ul>{% set found=namespace(any=false) %}
    {% for (bb,ff,cc),n in summary.items() if bb==b and ff==f %}{% set found.any=true %}<li>{{cc}}: {{n}} جهاز</li>{% endfor %}
    {% if not found.any %}<li>لا توجد أجهزة مسجلة لهذا الدور</li>{% endif %}</ul>{% endfor %}
    </section>{% endfor %}</div><p><a href="/">الرئيسية</a> | <a href="/discovery">اكتشاف الأجهزة</a></p></html>
    """, buildings=buildings, floors=floors, summary=summary)


@app.route("/discovery", methods=["GET", "POST"])
@roles_required("admin", "technician")
def discovery():
    import csv, io, ipaddress, re

    if request.method == "POST":
        uploaded = request.files.get("lease_file")
        if not uploaded or not uploaded.filename:
            flash("لم يتم استلام أي ملف. اختَر ملف CSV أولًا.")
            return redirect(url_for("discovery"))
        if not uploaded.filename.lower().endswith(".csv"):
            flash("نوع الملف غير صحيح. اختَر ملفًا بامتداد CSV.")
            return redirect(url_for("discovery"))

        imported, updated, skipped, errors = 0, 0, 0, []
        try:
            raw = uploaded.read()
            if not raw:
                raise ValueError("الملف فارغ.")
            content = raw.decode("utf-8-sig")
            # Support comma-separated CSV and semicolon-separated CSV exports.
            try:
                dialect = csv.Sniffer().sniff(content[:4096], delimiters=",;\\t")
            except csv.Error:
                dialect = csv.excel
            reader = csv.DictReader(io.StringIO(content, newline=""), dialect=dialect)
            if not reader.fieldnames:
                raise ValueError("الملف لا يحتوي على صف عناوين الأعمدة.")

            # Normalize header whitespace and capitalization.
            reader.fieldnames = [(h or "").strip().lower() for h in reader.fieldnames]
            for line_no, row in enumerate(reader, start=2):
                row = {(k or "").strip().lower(): (v or "").strip()
                       for k, v in row.items() if k is not None}
                name = row.get("hostname") or row.get("name") or ""
                ip = row.get("ip") or row.get("ip_address") or ""
                mac = (row.get("mac") or row.get("mac_address") or "").lower()
                if not any((name, ip, mac)):
                    skipped += 1
                    continue
                if ip:
                    try:
                        ipaddress.ip_address(ip)
                    except ValueError:
                        errors.append(f"السطر {line_no}: عنوان IP غير صحيح ({ip}).")
                        skipped += 1
                        continue
                if mac and not re.fullmatch(r"[0-9a-f]{2}([:-][0-9a-f]{2}){5}", mac):
                    errors.append(f"السطر {line_no}: عنوان MAC غير صحيح ({mac}).")
                    skipped += 1
                    continue

                name = name or ip or mac or "Unknown device"
                building = row.get("building") or None
                floor = row.get("floor") or None
                company = row.get("company") or None
                with connect() as con:
                    found = None
                    if mac:
                        found = con.execute(
                            "SELECT id FROM devices WHERE lower(mac)=? LIMIT 1", (mac,)
                        ).fetchone()
                    if not found and ip:
                        found = con.execute(
                            "SELECT id FROM devices WHERE ip=? LIMIT 1", (ip,)
                        ).fetchone()

                    if found:
                        con.execute("""UPDATE devices SET name=?, ip=COALESCE(NULLIF(?,''),ip),
                            mac=COALESCE(NULLIF(?,''),mac), last_seen=?,
                            building=COALESCE(?,building), floor=COALESCE(?,floor),
                            company=COALESCE(?,company), discovery_source='CSV import'
                            WHERE id=?""",
                            (name, ip, mac, datetime.now().isoformat(timespec="minutes"),
                             building, floor, company, found["id"]))
                        updated += 1
                    else:
                        con.execute("""INSERT INTO devices
                            (name,ip,mac,location,device_type,status,last_seen,building,floor,
                             company,approval_status,discovery_source,notes)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            (name, ip or None, mac or None, "Needs location",
                             row.get("device_type") or "Unknown", "Unknown",
                             datetime.now().isoformat(timespec="minutes"), building, floor,
                             company, "Pending", "CSV import",
                             "Imported from CSV; verify before approval."))
                        imported += 1

            flash(f"انتهى الاستيراد: {imported} جهاز جديد، {updated} جهاز تم تحديثه، {skipped} سطر تم تخطيه.")
            for error in errors[:8]:
                flash(error)
            if not imported and not updated and not errors:
                flash("لم يتم العثور على صفوف أجهزة. راجع أسماء الأعمدة والبيانات داخل CSV.")
        except Exception as exc:
            app.logger.exception("CSV import failed")
            flash("فشل استيراد الملف: " + str(exc))

        return redirect(url_for("discovery"))

    with connect() as con:
        pending = con.execute("""SELECT id,name,ip,mac,building,floor,company
            FROM devices WHERE approval_status='Pending' ORDER BY id DESC""").fetchall()

    messages = __import__("flask").get_flashed_messages()
    return render_template_string("""
    <!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>اكتشاف الأجهزة</title>
    <style>
      body{font-family:Arial;background:#f4f6f9;margin:25px;color:#222}
      .box{background:white;padding:18px;border:1px solid #ddd;border-radius:12px;margin:15px 0}
      input,button{padding:9px;margin:5px}button{cursor:pointer}
      table{border-collapse:collapse;width:100%;background:white}
      td,th{border:1px solid #ddd;padding:8px;text-align:right}
      .msg{background:#fff8dc;border:1px solid #e5c96b;padding:10px;margin:8px 0;border-radius:8px}
    </style>
    <h2>اكتشاف الأجهزة عبر استيراد CSV</h2>
    {% for message in messages %}<div class="msg">{{message}}</div>{% endfor %}
    <div class="box">
      <p>ارفع ملف CSV يحتوي على hostname, ip, mac, device_type, building, floor, company.</p>
      <form method="post" enctype="multipart/form-data">
        <input type="hidden" name="csrf_token" value="{{csrf_token()}}">
        <input type="file" name="lease_file" accept=".csv" required>
        <button type="submit">استيراد الأجهزة</button>
      </form>
    </div>
    <h3>أجهزة تنتظر المراجعة ({{pending|length}})</h3>
    <table><tr><th>الاسم</th><th>IP</th><th>MAC</th><th>المبنى</th><th>الدور</th><th>الشركة</th><th>اعتماد</th></tr>
    {% for d in pending %}
      <tr><td>{{d.name}}</td><td>{{d.ip or '-'}}</td><td>{{d.mac or '-'}}</td>
      <td>{{d.building or '-'}}</td><td>{{d.floor or '-'}}</td><td>{{d.company or '-'}}</td>
      <td><form method="post" action="/devices/{{d.id}}/approve">
        <input type="hidden" name="csrf_token" value="{{csrf_token()}}"><button>اعتماد</button>
      </form></td></tr>
    {% else %}<tr><td colspan="7">لا توجد أجهزة معلقة حاليًا.</td></tr>{% endfor %}
    </table>
    <p><a href="/">الرئيسية</a> | <a href="/school-structure">هيكل المدرسة</a></p>
    </html>
    """, pending=pending, messages=messages)


@app.post("/devices/<int:device_id>/approve")
@roles_required("admin", "technician")
def approve_discovered_device(device_id):
    with connect() as con:
        con.execute("UPDATE devices SET approval_status='Approved' WHERE id=?", (device_id,))
    flash("تم اعتماد الجهاز.")
    return redirect(url_for("discovery"))


@app.errorhandler(403)
def forbidden(_):
    return render_template("message.html", title="غير مسموح", message="ليس لديك صلاحية لفتح هذه الصفحة."),403

@app.errorhandler(404)
def not_found(_):
    return render_template("message.html", title="الصفحة غير موجودة", message="الرابط المطلوب غير موجود."),404

if __name__ == "__main__":
    init_db()
    # Waitress is used for LAN hosting; do not use Flask debug server in deployment.
    from waitress import serve
    serve(app, host="0.0.0.0", port=5000, threads=8)
