import os
from datetime import datetime, timedelta, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "CHANGE_ME_BEFORE_DEPLOY")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("COOKIE_SECURE", "true").lower() == "true"

database_url = os.getenv("DATABASE_URL", "").strip()
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql+psycopg2://", 1)
elif database_url.startswith("postgresql://"):
    database_url = database_url.replace("postgresql://", "postgresql+psycopg2://", 1)
elif database_url.startswith("mysql://"):
    database_url = database_url.replace("mysql://", "mysql+pymysql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = database_url or "sqlite:///pifagor_dev.db"

db = SQLAlchemy(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(160), nullable=False)
    login = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="student")
    grade = db.Column(db.String(30))
    teams = db.Column(db.String(160))
    is_blocked = db.Column(db.Boolean, default=False, nullable=False)
    ban_until = db.Column(db.DateTime(timezone=True))
    ban_reason = db.Column(db.String(500))
    ban_permanent = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    participations = db.relationship("Participant", backref="user", cascade="all, delete-orphan")


class Tournament(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(180), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    rules_url = db.Column(db.String(500))
    banner_url = db.Column(db.String(500))
    status = db.Column(db.String(30), default="registration", nullable=False)
    max_participants = db.Column(db.Integer)
    registration_deadline = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Participant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    tournament_id = db.Column(db.Integer, db.ForeignKey("tournament.id"), nullable=False)
    joined_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    status = db.Column(db.String(30), default="registered", nullable=False)
    __table_args__ = (db.UniqueConstraint("user_id", "tournament_id", name="unique_tournament_signup"),)


class Result(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    tournament_id = db.Column(db.Integer, db.ForeignKey("tournament.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    place = db.Column(db.Integer, nullable=False)
    note = db.Column(db.String(500))
    __table_args__ = (db.UniqueConstraint("tournament_id", "user_id", name="unique_tournament_result"),)


class AdminLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    action = db.Column(db.String(180), nullable=False)
    details = db.Column(db.Text)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


def current_user():
    uid = session.get("user_id")
    return db.session.get(User, uid) if uid else None


def log_action(action, details=""):
    actor = current_user()
    db.session.add(AdminLog(actor_id=actor.id if actor else None, action=action, details=details))


def admin_required(main=False):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            user = current_user()
            allowed = ("main_admin",) if main else ("admin", "main_admin")
            if not user or user.role not in allowed:
                flash("У вас нет доступа к этому разделу.", "error")
                return redirect(url_for("home"))
            return fn(*args, **kwargs)
        return wrapped
    return decorator


@app.context_processor
def inject_user():
    return {"me": current_user()}


@app.before_request
def refresh_ban_state():
    user = current_user()
    if user and user.is_blocked and not user.ban_permanent and user.ban_until:
        until = user.ban_until
        if until.tzinfo is None:
            until = until.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) >= until:
            user.is_blocked = False
            user.ban_until = None
            user.ban_reason = None
            db.session.commit()


@app.route("/")
def home():
    tournaments = Tournament.query.order_by(Tournament.created_at.desc()).all()
    return render_template("home.html", tournaments=tournaments)


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("home"))
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        login_name = request.form.get("login", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        grade = request.form.get("grade", "").strip() if role == "student" else None
        teams = request.form.get("teams", "").strip() or None
        confirmed = request.form.get("confirmed")
        if not all([full_name, login_name, password, role]) or role not in ("student", "teacher", "tracker"):
            flash("Заполните обязательные поля.", "error")
        elif len(login_name) < 3 or len(password) < 8:
            flash("Логин должен быть не короче 3 символов, пароль — не короче 8.", "error")
        elif role == "student" and not grade:
            flash("Укажите класс.", "error")
        elif not confirmed:
            flash("Подтвердите правильность данных.", "error")
        elif User.query.filter_by(login=login_name).first():
            flash("Этот логин уже занят.", "error")
        else:
            user = User(
                full_name=full_name,
                login=login_name,
                password_hash=generate_password_hash(password),
                role=role,
                grade=grade,
                teams=teams
            )
            db.session.add(user)
            db.session.commit()
            flash("Аккаунт создан. Теперь войдите.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_name = request.form.get("login", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(login=login_name).first()
        if not user or not check_password_hash(user.password_hash, password):
            flash("Неверный логин или пароль.", "error")
        else:
            session.clear()
            session["user_id"] = user.id
            if user.is_blocked:
                return redirect(url_for("blocked"))
            return redirect(url_for("home"))
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Вы вышли из аккаунта.", "success")
    return redirect(url_for("home"))


@app.route("/blocked")
def blocked():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if not user.is_blocked:
        return redirect(url_for("home"))
    remaining = None
    if user.ban_until and not user.ban_permanent:
        until = user.ban_until
        if until.tzinfo is None:
            until = until.replace(tzinfo=timezone.utc)
        remaining = max(0, int((until - datetime.now(timezone.utc)).total_seconds()))
    return render_template("blocked.html", user=user, remaining=remaining)


@app.route("/profile")
def profile():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    joined = Participant.query.filter_by(user_id=user.id).count()
    wins = Result.query.filter_by(user_id=user.id, place=1).count()
    entries = db.session.query(Participant, Tournament).join(
        Tournament, Participant.tournament_id == Tournament.id
    ).filter(Participant.user_id == user.id).all()
    return render_template("profile.html", user=user, joined=joined, wins=wins, entries=entries)


@app.route("/tournament/<int:tournament_id>")
def tournament_detail(tournament_id):
    tournament = db.get_or_404(Tournament, tournament_id)
    participant_count = Participant.query.filter_by(
        tournament_id=tournament.id, status="registered"
    ).count()
    user = current_user()
    already_joined = bool(user and Participant.query.filter_by(
        user_id=user.id, tournament_id=tournament.id
    ).first())
    return render_template("tournament.html", tournament=tournament,
                           participant_count=participant_count, already_joined=already_joined)


@app.route("/tournament/<int:tournament_id>/join", methods=["POST"])
def join_tournament(tournament_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if user.is_blocked:
        return redirect(url_for("blocked"))
    tournament = db.get_or_404(Tournament, tournament_id)
    if request.form.get("agree") != "yes":
        flash("Сначала подтвердите согласие с регламентом.", "error")
    elif tournament.status != "registration":
        flash("Регистрация на этот турнир закрыта.", "error")
    elif tournament.registration_deadline and datetime.now(timezone.utc) > tournament.registration_deadline:
        flash("Срок регистрации завершён.", "error")
    elif Participant.query.filter_by(user_id=user.id, tournament_id=tournament.id).first():
        flash("Вы уже участвуете в этом турнире.", "error")
    elif tournament.max_participants and Participant.query.filter_by(
        tournament_id=tournament.id, status="registered"
    ).count() >= tournament.max_participants:
        flash("Все места заняты.", "error")
    else:
        db.session.add(Participant(user_id=user.id, tournament_id=tournament.id))
        db.session.commit()
        flash("Вы успешно присоединились к турниру!", "success")
    return redirect(url_for("tournament_detail", tournament_id=tournament.id))


@app.route("/admin")
@admin_required()
def admin_dashboard():
    return render_template(
        "admin.html",
        users=User.query.order_by(User.created_at.desc()).all(),
        tournaments=Tournament.query.order_by(Tournament.created_at.desc()).all(),
        logs=AdminLog.query.order_by(AdminLog.created_at.desc()).limit(50).all(),
        user_count=User.query.count(),
        tournament_count=Tournament.query.count()
    )


@app.route("/admin/tournament/create", methods=["POST"])
@admin_required()
def create_tournament():
    title = request.form.get("title", "").strip()
    if not title:
        flash("Введите название турнира.", "error")
        return redirect(url_for("admin_dashboard"))
    max_value = request.form.get("max_participants", "").strip()
    max_participants = int(max_value) if max_value.isdigit() and int(max_value) > 0 else None
    tournament = Tournament(
        title=title,
        description=request.form.get("description", "").strip(),
        rules_url=request.form.get("rules_url", "").strip() or None,
        banner_url=request.form.get("banner_url", "").strip() or None,
        max_participants=max_participants
    )
    db.session.add(tournament)
    db.session.flush()
    log_action("Создан турнир", f"ID {tournament.id}: {tournament.title}")
    db.session.commit()
    flash("Турнир создан.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/tournament/<int:tournament_id>/status", methods=["POST"])
@admin_required()
def set_tournament_status(tournament_id):
    tournament = db.get_or_404(Tournament, tournament_id)
    status = request.form.get("status")
    if status in ("registration", "closed", "active", "finished"):
        tournament.status = status
        log_action("Изменён статус турнира", f"{tournament.title}: {status}")
        db.session.commit()
        flash("Статус турнира обновлён.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/tournament/<int:tournament_id>/participants")
@admin_required()
def participants(tournament_id):
    tournament = db.get_or_404(Tournament, tournament_id)
    rows = db.session.query(Participant, User).join(
        User, Participant.user_id == User.id
    ).filter(Participant.tournament_id == tournament.id).all()
    return render_template("participants.html", tournament=tournament, rows=rows)


@app.route("/admin/participant/<int:participant_id>/remove", methods=["POST"])
@admin_required()
def remove_participant(participant_id):
    participant = db.get_or_404(Participant, participant_id)
    tournament_id = participant.tournament_id
    log_action("Участник удалён из турнира",
               f"Пользователь ID {participant.user_id}, турнир ID {tournament_id}")
    db.session.delete(participant)
    db.session.commit()
    flash("Участник удалён из турнира.", "success")
    return redirect(url_for("participants", tournament_id=tournament_id))


@app.route("/admin/user/<int:user_id>/ban", methods=["POST"])
@admin_required()
def ban_user(user_id):
    user = db.get_or_404(User, user_id)
    if user.role == "main_admin":
        flash("Главного администратора нельзя заблокировать.", "error")
        return redirect(url_for("admin_dashboard"))
    reason = request.form.get("reason", "").strip()
    mode = request.form.get("mode")
    if not reason:
        flash("Укажите причину блокировки.", "error")
    elif mode == "permanent":
        user.is_blocked, user.ban_permanent, user.ban_until = True, True, None
        user.ban_reason = reason
        log_action("Постоянная блокировка", f"{user.login}: {reason}")
        db.session.commit()
        flash("Аккаунт заблокирован бессрочно.", "success")
    else:
        hours_text = request.form.get("hours", "")
        if not hours_text.isdigit() or not 1 <= int(hours_text) <= 87600:
            flash("Укажите корректное количество часов.", "error")
        else:
            user.is_blocked = True
            user.ban_permanent = False
            user.ban_until = datetime.now(timezone.utc) + timedelta(hours=int(hours_text))
            user.ban_reason = reason
            log_action("Временная блокировка", f"{user.login}, {hours_text} ч.: {reason}")
            db.session.commit()
            flash("Аккаунт заблокирован.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/user/<int:user_id>/unban", methods=["POST"])
@admin_required()
def unban_user(user_id):
    user = db.get_or_404(User, user_id)
    user.is_blocked = user.ban_permanent = False
    user.ban_until = user.ban_reason = None
    log_action("Аккаунт разблокирован", user.login)
    db.session.commit()
    flash("Аккаунт разблокирован.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/user/<int:user_id>/promote", methods=["POST"])
@admin_required(main=True)
def promote_admin(user_id):
    user = db.get_or_404(User, user_id)
    if user.role in ("student", "teacher", "tracker"):
        user.role = "admin"
        log_action("Назначен администратор", user.login)
        db.session.commit()
        flash("Пользователь назначен администратором.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/user/<int:user_id>/demote", methods=["POST"])
@admin_required(main=True)
def demote_admin(user_id):
    user = db.get_or_404(User, user_id)
    if user.role == "admin":
        user.role = "student"
        log_action("Сняты права администратора", user.login)
        db.session.commit()
        flash("Права администратора сняты.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/health")
def health():
    try:
        db.session.execute(text("SELECT 1"))
        return {"status": "ok", "database": "connected"}, 200
    except Exception:
        db.session.rollback()
        return {"status": "error", "database": "unavailable"}, 503


def bootstrap():
    db.create_all()
    login_name = os.getenv("ADMIN_LOGIN", "").strip().lower()
    password = os.getenv("ADMIN_PASSWORD", "")
    if login_name and password and not User.query.filter_by(role="main_admin").first():
        if not User.query.filter_by(login=login_name).first():
            db.session.add(User(
                full_name=os.getenv("ADMIN_FULL_NAME", "Главный администратор"),
                login=login_name,
                password_hash=generate_password_hash(password),
                role="main_admin",
                teams=None
            ))
            db.session.commit()


with app.app_context():
    bootstrap()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False)
