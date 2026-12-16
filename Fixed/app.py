"""
IT375 Final Project - Track B: INTENTIONALLY INSECURE BASELINE
SecureNotes: a tiny notes app with users and an admin.

WARNING: This application contains deliberate security flaws for teaching.
Run it only on your own computer (localhost). Never deploy it or put real data in it.
Your job in Track B: find the problems, fix them, and document what you did.
"""

import sqlite3
import os
from dotenv import load_dotenv
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask import Flask, request, session, redirect, render_template_string, g, flash, render_template

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
DB = "securenotes.db"

ph = PasswordHasher()

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB)
    db.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS notes;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
        CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);
        """
    )
    db.execute("INSERT INTO users (username, password, role) VALUES (?,?,?)",
               ("admin", ph.hash(os.environ.get("DEFAULT_ADMIN_PASSWORD")), "admin"))
    db.execute("INSERT INTO users (username, password, role) VALUES (?,?,?)",
               ("alice", ph.hash(os.environ.get("DEFAULT_USER_PASSWORD")), "user"))
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (2, 'Welcome', 'My first note')")
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (1, 'Admin only', 'Backup code: 7731')")
    db.commit()
    db.close()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        role = "user"

        if not u or not p:
            flash("Username and password are required.")
            return render_template("register.html")
        
        h = ph.hash(p)
        db = get_db()
        try:
            db.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", (u, h, role))
            db.commit()
        except sqlite3.IntegrityError:
            db.rollback()
            flash("Account creation failed. Try again or contact support")
            return render_template("register.html")    
        return redirect("/login")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")

        db = get_db()
        query = ("SELECT id, password, username, role FROM users WHERE username = ?", (u,))
        app.logger.info("LOGIN ATTEMPT: %s", u)
        user = db.execute(*query).fetchone()
        if user is not None:
            try:
                ph.verify(user["password"], p)
                session.clear()
                session["user"] = user["username"]
                session["uid"] = user["id"]
                session["role"] = user["role"]
                return redirect("/notes")
            except VerifyMismatchError:
                pass
        flash("Invalid username or password.")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/notes", methods=["GET", "POST"])
def notes():
    if "uid" not in session:
        return redirect("/login")
    db = get_db()
    if request.method == "POST":
        db.execute("INSERT INTO notes (owner_id, title, body) VALUES (?,?,?)",
                   (session["uid"], request.form["title"], request.form["body"]))
        db.commit()
    rows = db.execute("SELECT * FROM notes WHERE owner_id = ?", (session["uid"],)).fetchall()
    return render_template("notes.html", notes=rows)


@app.route("/note/<int:note_id>")
def note(note_id):
    if "uid" not in session:
        return redirect("/login")
    r = get_db().execute("SELECT * FROM notes WHERE id = ? AND owner_id= ?", (note_id, session["uid"])).fetchone()
    return render_template("note.html", note=r)


@app.route("/search")
def search():
    if "uid" not in session:
        return redirect("/login")
    q = request.args.get("q", "")
    rows = []
    if q:
        rows = get_db().execute("SELECT title, id FROM notes WHERE title LIKE ? AND owner_id= ?", (f"%{q}%", session["uid"])).fetchall()
    return render_template("search.html", q=q, results=rows)


@app.route("/admin")
def admin():
    if "uid" not in session:
        return redirect("/login")
    if session.get("role") != "admin":
        flash("Insufficient permissions")
        return redirect("/")
    users = get_db().execute("SELECT id, username, role FROM users").fetchall()
    return render_template("admin.html", users=users)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
