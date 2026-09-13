import os
import uuid
from datetime import datetime
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    send_from_directory,
)
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename


# =========================================================
# KONFIGURASI
# =========================================================

load_dotenv()

app = Flask(__name__)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

os.makedirs(INSTANCE_DIR, exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["SECRET_KEY"] = os.getenv(
    "SECRET_KEY",
    "kunci-rahasia-development-ganti-nanti"
)

# Ambil DATABASE_URL dari environment variable server
db_url = os.getenv("DATABASE_URL", "sqlite:///" + os.path.join(INSTANCE_DIR, "inventory.db"))

# Penyesuaian otomatis format URL PostgreSQL Supabase untuk SQLAlchemy
if db_url and db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)

app.config["SQLALCHEMY_DATABASE_URI"] = db_url

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# Batas ukuran upload foto: 4 MB
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024

# Cookie session lebih aman
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Silakan login terlebih dahulu."
login_manager.login_message_category = "warning"


# =========================================================
# KONFIGURASI FOTO
# =========================================================

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def save_photo(file):
    if not file or file.filename == "":
        return None

    if not allowed_file(file.filename):
        return None

    original_name = secure_filename(file.filename)

    extension = original_name.rsplit(".", 1)[1].lower()

    new_filename = f"{uuid.uuid4().hex}.{extension}"

    file_path = os.path.join(UPLOAD_FOLDER, new_filename)

    file.save(file_path)

    return new_filename


# =========================================================
# MODEL USER
# =========================================================

class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)

    nama = db.Column(
        db.String(100),
        nullable=False
    )

    email = db.Column(
        db.String(120),
        unique=True,
        nullable=False
    )

    password_hash = db.Column(
        db.String(255),
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    barang = db.relationship(
        "Barang",
        backref="pemilik",
        lazy=True,
        cascade="all, delete-orphan"
    )

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(
            self.password_hash,
            password
        )


# =========================================================
# MODEL BARANG
# =========================================================

class Barang(db.Model):
    __tablename__ = "barang"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False
    )

    nama_barang = db.Column(
        db.String(150),
        nullable=False
    )

    kategori = db.Column(
        db.String(100),
        nullable=False
    )

    jumlah = db.Column(
        db.Integer,
        nullable=False,
        default=1
    )

    harga = db.Column(
        db.Float,
        nullable=False,
        default=0
    )

    kondisi = db.Column(
        db.String(50),
        nullable=False,
        default="Baik"
    )

    lokasi = db.Column(
        db.String(150),
        nullable=True
    )

    catatan = db.Column(
        db.Text,
        nullable=True
    )

    foto = db.Column(
        db.String(255),
        nullable=True
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )


# =========================================================
# LOGIN MANAGER
# =========================================================

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# =========================================================
# HOME
# =========================================================

@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# =========================================================
# REGISTER
# =========================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        nama = request.form.get("nama", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        konfirmasi = request.form.get("konfirmasi", "")

        if not nama or not email or not password:
            flash(
                "Semua field wajib diisi.",
                "danger"
            )
            return render_template("register.html")

        if len(password) < 6:
            flash(
                "Password minimal 6 karakter.",
                "danger"
            )
            return render_template("register.html")

        if password != konfirmasi:
            flash(
                "Konfirmasi password tidak cocok.",
                "danger"
            )
            return render_template("register.html")

        user_lama = User.query.filter_by(
            email=email
        ).first()

        if user_lama:
            flash(
                "Email sudah terdaftar.",
                "danger"
            )
            return render_template("register.html")

        user = User(
            nama=nama,
            email=email
        )

        user.set_password(password)

        db.session.add(user)
        db.session.commit()

        flash(
            "Akun berhasil dibuat. Silakan login.",
            "success"
        )

        return redirect(url_for("login"))

    return render_template("register.html")


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get(
            "email",
            ""
        ).strip().lower()

        password = request.form.get(
            "password",
            ""
        )

        user = User.query.filter_by(
            email=email
        ).first()

        if user and user.check_password(password):

            login_user(user)

            flash(
                f"Selamat datang, {user.nama}!",
                "success"
            )

            return redirect(url_for("dashboard"))

        flash(
            "Email atau password salah.",
            "danger"
        )

    return render_template("login.html")


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
@login_required
def logout():

    logout_user()

    flash(
        "Kamu sudah logout.",
        "success"
    )

    return redirect(url_for("login"))


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/dashboard")
@login_required
def dashboard():

    semua_barang = Barang.query.filter_by(
        user_id=current_user.id
    ).all()

    total_barang = sum(
        barang.jumlah for barang in semua_barang
    )

    total_nilai = sum(
        barang.jumlah * barang.harga
        for barang in semua_barang
    )

    kondisi_baik = sum(
        barang.jumlah
        for barang in semua_barang
        if barang.kondisi == "Baik"
    )

    kondisi_perbaikan = sum(
        barang.jumlah
        for barang in semua_barang
        if barang.kondisi == "Perlu Perbaikan"
    )

    kondisi_rusak = sum(
        barang.jumlah
        for barang in semua_barang
        if barang.kondisi == "Rusak"
    )

    barang_terbaru = Barang.query.filter_by(
        user_id=current_user.id
    ).order_by(
        Barang.created_at.desc()
    ).limit(5).all()

    return render_template(
        "dashboard.html",
        total_barang=total_barang,
        total_nilai=total_nilai,
        kondisi_baik=kondisi_baik,
        kondisi_perbaikan=kondisi_perbaikan,
        kondisi_rusak=kondisi_rusak,
        barang_terbaru=barang_terbaru
    )


# =========================================================
# DAFTAR BARANG
# =========================================================

@app.route("/barang")
@login_required
def barang():

    search = request.args.get(
        "search",
        ""
    ).strip()

    kondisi_filter = request.args.get(
        "kondisi",
        ""
    ).strip()

    query = Barang.query.filter_by(
        user_id=current_user.id
    )

    if search:
        query = query.filter(
            db.or_(
                Barang.nama_barang.ilike(f"%{search}%"),
                Barang.kategori.ilike(f"%{search}%"),
                Barang.lokasi.ilike(f"%{search}%")
            )
        )

    if kondisi_filter:
        query = query.filter_by(
            kondisi=kondisi_filter
        )

    daftar_barang = query.order_by(
        Barang.created_at.desc()
    ).all()

    return render_template(
        "barang.html",
        daftar_barang=daftar_barang,
        search=search,
        kondisi_filter=kondisi_filter
    )


# =========================================================
# TAMBAH BARANG
# =========================================================

@app.route("/barang/tambah", methods=["GET", "POST"])
@login_required
def tambah_barang():

    if request.method == "POST":

        nama_barang = request.form.get(
            "nama_barang",
            ""
        ).strip()

        kategori = request.form.get(
            "kategori",
            ""
        ).strip()

        jumlah_text = request.form.get(
            "jumlah",
            "1"
        ).strip()

        harga_text = request.form.get(
            "harga",
            "0"
        ).strip()

        kondisi = request.form.get(
            "kondisi",
            "Baik"
        ).strip()

        lokasi = request.form.get(
            "lokasi",
            ""
        ).strip()

        catatan = request.form.get(
            "catatan",
            ""
        ).strip()

        foto_file = request.files.get("foto")

        if not nama_barang or not kategori:
            flash(
                "Nama barang dan kategori wajib diisi.",
                "danger"
            )

            return render_template(
                "form_barang.html",
                barang=None,
                mode="Tambah"
            )

        try:
            jumlah = int(jumlah_text)

            harga = float(
                harga_text.replace(".", "").replace(",", ".")
            )

        except ValueError:

            flash(
                "Jumlah atau harga tidak valid.",
                "danger"
            )

            return render_template(
                "form_barang.html",
                barang=None,
                mode="Tambah"
            )

        if jumlah < 1:
            flash(
                "Jumlah minimal 1.",
                "danger"
            )

            return render_template(
                "form_barang.html",
                barang=None,
                mode="Tambah"
            )

        if harga < 0:
            flash(
                "Harga tidak boleh negatif.",
                "danger"
            )

            return render_template(
                "form_barang.html",
                barang=None,
                mode="Tambah"
            )

        foto = None

        if foto_file and foto_file.filename:

            foto = save_photo(foto_file)

            if not foto:
                flash(
                    "Format foto tidak didukung. Gunakan JPG, JPEG, PNG, GIF, atau WEBP.",
                    "danger"
                )

                return render_template(
                    "form_barang.html",
                    barang=None,
                    mode="Tambah"
                )

        barang_baru = Barang(
            user_id=current_user.id,
            nama_barang=nama_barang,
            kategori=kategori,
            jumlah=jumlah,
            harga=harga,
            kondisi=kondisi,
            lokasi=lokasi,
            catatan=catatan,
            foto=foto
        )

        db.session.add(barang_baru)
        db.session.commit()

        flash(
            "Barang berhasil ditambahkan.",
            "success"
        )

        return redirect(
            url_for(
                "barang"
            )
        )

    return render_template(
        "form_barang.html",
        barang=None,
        mode="Tambah"
    )


# =========================================================
# DETAIL BARANG
# =========================================================

@app.route("/barang/<int:barang_id>")
@login_required
def detail_barang(barang_id):

    barang = Barang.query.filter_by(
        id=barang_id,
        user_id=current_user.id
    ).first_or_404()

    return render_template(
        "detail_barang.html",
        barang=barang
    )


# =========================================================
# EDIT BARANG
# =========================================================

@app.route("/barang/<int:barang_id>/edit", methods=["GET", "POST"])
@login_required
def edit_barang(barang_id):

    barang = Barang.query.filter_by(
        id=barang_id,
        user_id=current_user.id
    ).first_or_404()

    if request.method == "POST":

        barang.nama_barang = request.form.get(
            "nama_barang",
            ""
        ).strip()

        barang.kategori = request.form.get(
            "kategori",
            ""
        ).strip()

        jumlah_text = request.form.get(
            "jumlah",
            "1"
        ).strip()

        harga_text = request.form.get(
            "harga",
            "0"
        ).strip()

        barang.kondisi = request.form.get(
            "kondisi",
            "Baik"
        ).strip()

        barang.lokasi = request.form.get(
            "lokasi",
            ""
        ).strip()

        barang.catatan = request.form.get(
            "catatan",
            ""
        ).strip()

        if not barang.nama_barang or not barang.kategori:
            flash(
                "Nama barang dan kategori wajib diisi.",
                "danger"
            )

            return render_template(
                "form_barang.html",
                barang=barang,
                mode="Edit"
            )

        try:
            barang.jumlah = int(jumlah_text)

            barang.harga = float(
                harga_text.replace(".", "").replace(",", ".")
            )

        except ValueError:

            flash(
                "Jumlah atau harga tidak valid.",
                "danger"
            )

            return render_template(
                "form_barang.html",
                barang=barang,
                mode="Edit"
            )

        if barang.jumlah < 1 or barang.harga < 0:
            flash(
                "Jumlah atau harga tidak valid.",
                "danger"
            )

            return render_template(
                "form_barang.html",
                barang=barang,
                mode="Edit"
            )

        foto_file = request.files.get("foto")

        if foto_file and foto_file.filename:

            foto_baru = save_photo(foto_file)

            if not foto_baru:

                flash(
                    "Format foto tidak didukung.",
                    "danger"
                )

                return render_template(
                    "form_barang.html",
                    barang=barang,
                    mode="Edit"
                )

            if barang.foto:

                foto_lama = os.path.join(
                    UPLOAD_FOLDER,
                    barang.foto
                )

                if os.path.exists(foto_lama):

                    os.remove(foto_lama)

            barang.foto = foto_baru

        db.session.commit()

        flash(
            "Barang berhasil diperbarui.",
            "success"
        )

        return redirect(
            url_for(
                "detail_barang",
                barang_id=barang.id
            )
        )

    return render_template(
        "form_barang.html",
        barang=barang,
        mode="Edit"
    )


# =========================================================
# HAPUS BARANG
# =========================================================

@app.route("/barang/<int:barang_id>/hapus", methods=["POST"])
@login_required
def hapus_barang(barang_id):

    barang = Barang.query.filter_by(
        id=barang_id,
        user_id=current_user.id
    ).first_or_404()

    if barang.foto:

        foto_path = os.path.join(
            UPLOAD_FOLDER,
            barang.foto
        )

        if os.path.exists(foto_path):
            os.remove(foto_path)

    db.session.delete(barang)
    db.session.commit()

    flash(
        "Barang berhasil dihapus.",
        "success"
    )

    return redirect(
        url_for("barang")
    )


# =========================================================
# FOTO
# =========================================================

@app.route("/uploads/<filename>")
@login_required
def uploaded_file(filename):

    return send_from_directory(
        UPLOAD_FOLDER,
        filename
    )


# =========================================================
# PROFILE
# =========================================================

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():

    if request.method == "POST":

        nama = request.form.get(
            "nama",
            ""
        ).strip()

        if not nama:

            flash(
                "Nama tidak boleh kosong.",
                "danger"
            )

            return render_template(
                "profile.html"
            )

        current_user.nama = nama

        db.session.commit()

        flash(
            "Profil berhasil diperbarui.",
            "success"
        )

        return redirect(
            url_for("profile")
        )

    return render_template(
        "profile.html"
    )


# =========================================================
# ERROR 413
# =========================================================

@app.errorhandler(413)
def file_too_large(error):

    flash(
        "Ukuran foto terlalu besar. Maksimal 4 MB.",
        "danger"
    )

    return redirect(
        request.referrer or url_for("barang")
    )


# =========================================================
# DATABASE
# =========================================================

with app.app_context():
    db.create_all()


# =========================================================
# RUN
# =========================================================

if __name__ == "__main__":
    app.run(
        debug=True
    )