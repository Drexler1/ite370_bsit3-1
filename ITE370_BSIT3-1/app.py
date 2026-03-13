from flask import Flask, render_template, request, redirect, session, url_for, flash
from flask_mysqldb import MySQL
from flask_bcrypt import Bcrypt
from dotenv import load_dotenv
import MySQLdb.cursors
import os

# LOAD ENVIRONMENT VARIABLES
load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")

app.config["MYSQL_HOST"] = os.getenv("MYSQL_HOST")
app.config["MYSQL_USER"] = os.getenv("MYSQL_USER")
app.config["MYSQL_PASSWORD"] = os.getenv("MYSQL_PASSWORD")
app.config["MYSQL_DB"] = os.getenv("MYSQL_DB")

mysql = MySQL(app)
bcrypt = Bcrypt(app)


# HOME PAGE
@app.route("/")
def index():
    return render_template("index.html")


# SIGNUP
@app.route("/signup", methods=["POST"])
def signup():

    username = request.form.get("username").strip()
    email = request.form.get("email").strip()
    password = request.form.get("password").strip()

    if not username or not email or not password:
        flash("All fields are required")
        return redirect(url_for("index"))

    try:

        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)

        # Check if user exists
        cursor.execute("SELECT * FROM users WHERE username=%s", (username,))
        account = cursor.fetchone()

        if account:
            flash("User already exists")
            return redirect(url_for("index"))

        # Hash password
        hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")

        cursor.execute(
            "INSERT INTO users (username,email,password_hash) VALUES (%s,%s,%s)",
            (username, email, hashed_password)
        )

        mysql.connection.commit()

        flash("Account created successfully")
        return redirect(url_for("login"))

    except Exception as e:
        print("SIGNUP ERROR:", e)
        flash("Signup failed")
        return redirect(url_for("index"))


# =========================
# LOGIN
# =========================
@app.route("/login", methods=["GET","POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username").strip()
        password = request.form.get("password").strip()

        if not username or not password:
            flash("All fields required")
            return redirect(url_for("login"))

        try:

            cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)

            # Direct lookup
            cursor.execute("SELECT * FROM users WHERE username=%s", (username,))
            account = cursor.fetchone()

            if account:

                if bcrypt.check_password_hash(account["password_hash"], password):

                    session["loggedin"] = True
                    session["user_id"] = account["user_id"]
                    session["username"] = account["username"]

                    return redirect(url_for("dashboard"))

            flash("Invalid username or password")

        except Exception as e:
            print("LOGIN ERROR:", e)
            flash("Login failed")

    return render_template("login.html")


# DASHBOARD
@app.route("/dashboard")
def dashboard():

    if "loggedin" not in session:
        return redirect(url_for("login"))

    return render_template("dashboard.html")


# LOGOUT
@app.route("/logout")
def logout():

    session.clear()
    flash("Logged out successfully")

    return redirect(url_for("login"))


# RUN APP
if __name__ == "__main__":
    app.run(debug=True)