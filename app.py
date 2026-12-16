import os
import sqlite3
from datetime import datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
from functools import wraps
from uuid import uuid4

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "bank.db")
app = Flask(__name__)
app.secret_key = os.environ.get("BANK_SECRET_KEY", "development-only-change-this")


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db():
    with get_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                phone TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('customer','staff','admin')),
                join_date TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_no TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
                account_type TEXT NOT NULL,
                balance TEXT NOT NULL,
                min_balance TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id INTEGER NOT NULL,
                transaction_type TEXT NOT NULL,
                amount TEXT NOT NULL,
                balance_after TEXT NOT NULL,
                reference TEXT NOT NULL,
                description TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                FOREIGN KEY(account_id) REFERENCES accounts(id)
            );
            CREATE TABLE IF NOT EXISTS loans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                amount TEXT NOT NULL,
                interest_rate TEXT NOT NULL,
                tenure_months INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                applied_on TEXT NOT NULL,
                reviewed_on TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS fixed_deposits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fd_number TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
                account_id INTEGER NOT NULL,
                principal TEXT NOT NULL,
                interest_rate TEXT NOT NULL,
                tenure_months INTEGER NOT NULL,
                maturity_amount TEXT NOT NULL,
                start_date TEXT NOT NULL,
                maturity_date TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                closed_on TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id),
                FOREIGN KEY(account_id) REFERENCES accounts(id)
            );
            CREATE TABLE IF NOT EXISTS loan_repayments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                loan_id INTEGER NOT NULL,
                account_id INTEGER NOT NULL,
                amount TEXT NOT NULL,
                balance_after TEXT NOT NULL,
                reference TEXT NOT NULL,
                paid_on TEXT NOT NULL,
                FOREIGN KEY(loan_id) REFERENCES loans(id),
                FOREIGN KEY(account_id) REFERENCES accounts(id)
            );
            CREATE TABLE IF NOT EXISTS cards (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                card_number_hash TEXT NOT NULL,
                last_four TEXT NOT NULL,
                cvv_hash TEXT NOT NULL,
                card_type TEXT NOT NULL CHECK(card_type IN ('debit','credit')),
                user_id INTEGER NOT NULL,
                account_id INTEGER,
                card_limit TEXT NOT NULL DEFAULT '0',
                outstanding TEXT NOT NULL DEFAULT '0',
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id),
                FOREIGN KEY(account_id) REFERENCES accounts(id)
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );
            """
        )

        staff = db.execute("SELECT id FROM users WHERE email = ?", ("staff@bank.local",)).fetchone()
        if not staff:
            db.execute(
                "INSERT INTO users(name,email,phone,password_hash,role,join_date) VALUES(?,?,?,?,?,?)",
                ("Bank Administrator", "staff@bank.local", "0000000000",
                 generate_password_hash("admin123"), "admin", datetime.now().isoformat()),
            )


def money(value):
    return Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def generate_card_number(card_type):
    prefix = "4" if card_type == "debit" else "5"
    digits = str(uuid4().int)[-15:].zfill(15)
    return prefix + digits


def loan_summary(db, loan):
    principal = money(loan["amount"])
    rate = Decimal(str(loan["interest_rate"]))
    tenure = int(loan["tenure_months"])
    total_due = money(principal + principal * rate * Decimal(tenure) / Decimal("1200"))
    paid_row = db.execute(
        "SELECT COALESCE(SUM(amount),0) AS paid FROM loan_repayments WHERE loan_id=?",
        (loan["id"],),
    ).fetchone()
    paid = money(paid_row["paid"])
    outstanding = money(max(Decimal("0"), total_due - paid))
    return {
        "id": loan["id"],
        "amount": principal,
        "interest_rate": rate,
        "tenure_months": tenure,
        "status": loan["status"],
        "applied_on": loan["applied_on"],
        "total_due": total_due,
        "paid": paid,
        "outstanding": outstanding,
        "monthly_emi": money(total_due / Decimal(tenure)),
    }


def login_required(roles=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if roles:
                allowed = roles if isinstance(roles, (tuple, list)) else (roles,)
                if session.get("role") not in allowed:
                    flash("You do not have permission to access that page.", "error")
                    return redirect(url_for("dashboard"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


def audit(db, action, details):
    db.execute(
        "INSERT INTO audit_log(user_id,action,details,timestamp) VALUES(?,?,?,?)",
        (session.get("user_id"), action, details, datetime.now().isoformat(timespec="seconds")),
    )


def get_dashboard_data(db, user_id):
    accounts = db.execute(
        "SELECT * FROM accounts WHERE user_id = ? ORDER BY created_at DESC", (user_id,)
    ).fetchall()
    account_ids = [row["id"] for row in accounts]
    transactions = []
    if account_ids:
        placeholders = ",".join("?" for _ in account_ids)
        transactions = db.execute(
            f"""SELECT t.*, a.account_no
                FROM transactions t JOIN accounts a ON a.id = t.account_id
                WHERE t.account_id IN ({placeholders})
                ORDER BY t.timestamp DESC LIMIT 10""",
            account_ids,
        ).fetchall()
    return accounts, transactions


@app.context_processor
def inject_globals():
    now = datetime.now()
    return {"current_year": now.year, "current_date": now.strftime("%Y-%m-%d")}


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]
            flash("Welcome back!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "error")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        try:
            if len(name) < 2:
                raise ValueError("Enter your full name.")
            if "@" not in email or "." not in email:
                raise ValueError("Enter a valid email address.")
            if not phone.isdigit() or len(phone) < 7:
                raise ValueError("Enter a valid phone number.")
            if len(password) < 8:
                raise ValueError("Password must contain at least 8 characters.")
            with get_db() as db:
                if db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
                    raise ValueError("An account already exists for this email.")
                db.execute(
                    "INSERT INTO users(name,email,phone,password_hash,role,join_date) VALUES(?,?,?,?,?,?)",
                    (name, email, phone, generate_password_hash(password), "customer",
                     datetime.now().isoformat(timespec="seconds")),
                )
            flash("Registration successful. Please sign in.", "success")
            return redirect(url_for("login"))
        except ValueError as error:
            flash(str(error), "error")
        except sqlite3.IntegrityError:
            flash("Registration could not be completed.", "error")
    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required()
def dashboard():
    with get_db() as db:
        if session["role"] in ("staff", "admin"):
            stats = {
                "customers": db.execute("SELECT COUNT(*) AS c FROM users WHERE role='customer'").fetchone()["c"],
                "accounts": db.execute("SELECT COUNT(*) AS c FROM accounts").fetchone()["c"],
                "pending_loans": db.execute("SELECT COUNT(*) AS c FROM loans WHERE status='pending'").fetchone()["c"],
                "deposits": db.execute("SELECT COALESCE(SUM(amount),0) AS s FROM transactions WHERE transaction_type='deposit'").fetchone()["s"],
                "fixed_deposits": db.execute("SELECT COUNT(*) AS c FROM fixed_deposits WHERE status='active'").fetchone()["c"],
                "fd_value": db.execute("SELECT COALESCE(SUM(principal),0) AS s FROM fixed_deposits WHERE status='active'").fetchone()["s"],
            }
            recent = db.execute(
                """SELECT t.*, a.account_no, u.name FROM transactions t
                   JOIN accounts a ON a.id=t.account_id JOIN users u ON u.id=a.user_id
                   ORDER BY t.timestamp DESC LIMIT 8"""
            ).fetchall()
            return render_template("admin_dashboard.html", stats=stats, recent=recent)
        accounts, transactions = get_dashboard_data(db, session["user_id"])
        total = sum((Decimal(str(a["balance"])) for a in accounts), Decimal("0"))
        loans = db.execute(
            "SELECT * FROM loans WHERE user_id=? ORDER BY applied_on DESC LIMIT 3",
            (session["user_id"],),
        ).fetchall()
        loan_summaries = [loan_summary(db, loan) for loan in loans]
        fixed_deposits = db.execute(
            "SELECT * FROM fixed_deposits WHERE user_id=? ORDER BY start_date DESC LIMIT 3",
            (session["user_id"],),
        ).fetchall()
        cards = db.execute(
            "SELECT * FROM cards WHERE user_id=? ORDER BY created_at DESC", (session["user_id"],)
        ).fetchall()
    return render_template("dashboard.html", accounts=accounts, transactions=transactions, total=total, loans=loan_summaries, fixed_deposits=fixed_deposits, cards=cards)


@app.route("/accounts/open", methods=["GET", "POST"])
@login_required("customer")
def open_account():
    if request.method == "POST":
        account_type = request.form.get("account_type", "")
        try:
            initial = money(request.form.get("initial_deposit", "0"))
            minimum = Decimal("500") if account_type == "savings" else Decimal("1000")
            if account_type not in ("savings", "current"):
                raise ValueError("Choose a valid account type.")
            if initial < minimum:
                raise ValueError(f"Minimum initial deposit is ₹{minimum:,.2f}.")
            account_no = "AC" + str(uuid4().int)[-8:]
            with get_db() as db:
                cursor = db.execute(
                    """INSERT INTO accounts(account_no,user_id,account_type,balance,min_balance,status,created_at)
                       VALUES(?,?,?,?,?,?,?)""",
                    (account_no, session["user_id"], account_type, str(initial), str(minimum),
                     "active", datetime.now().isoformat(timespec="seconds")),
                )
                account_id = cursor.lastrowid
                db.execute(
                    """INSERT INTO transactions(account_id,transaction_type,amount,balance_after,reference,description,timestamp)
                       VALUES(?,?,?,?,?,?,?)""",
                    (account_id, "deposit", str(initial), str(initial), "OPN-" + account_no,
                     "Account opening deposit", datetime.now().isoformat(timespec="seconds")),
                )
                audit(db, "account_opened", f"Opened {account_type} account {account_no}")
            flash(f"Account {account_no} opened successfully.", "success")
            return redirect(url_for("dashboard"))
        except (ValueError, ArithmeticError):
            flash("Enter a valid opening deposit.", "error")
    return render_template("open_account.html")


@app.route("/transaction", methods=["POST"])
@login_required("customer")
def transaction():
    account_no = request.form.get("account_no", "").strip()
    kind = request.form.get("type", "")
    try:
        amount = money(request.form.get("amount", "0"))
        if amount <= 0:
            raise ValueError("Amount must be positive.")
        with get_db() as db:
            account = db.execute(
                "SELECT * FROM accounts WHERE account_no=? AND user_id=?",
                (account_no, session["user_id"]),
            ).fetchone()
            if not account:
                raise ValueError("Account not found.")
            if account["status"] != "active":
                raise ValueError("This account is inactive.")

            balance = Decimal(account["balance"])
            minimum = Decimal(account["min_balance"])
            if kind == "deposit":
                balance += amount
                description = "Cash deposit"
            elif kind == "withdraw":
                if balance - amount < minimum:
                    raise ValueError("Withdrawal would breach the minimum balance.")
                balance -= amount
                description = "Cash withdrawal"
            else:
                raise ValueError("Invalid transaction type.")

            db.execute("UPDATE accounts SET balance=? WHERE id=?", (str(balance), account["id"]))
            db.execute(
                """INSERT INTO transactions(account_id,transaction_type,amount,balance_after,reference,description,timestamp)
                   VALUES(?,?,?,?,?,?,?)""",
                (account["id"], kind, str(amount), str(balance),
                 ("DEP" if kind == "deposit" else "WDR") + "-" + uuid4().hex[:8].upper(),
                 description, datetime.now().isoformat(timespec="seconds")),
            )
            audit(db, kind, f"{kind.title()} ₹{amount:,.2f} on {account_no}")
        flash(f"{kind.title()} of ₹{amount:,.2f} completed.", "success")
    except ValueError as error:
        flash(str(error), "error")
    return redirect(url_for("dashboard"))


@app.route("/transfer", methods=["GET", "POST"])
@login_required("customer")
def transfer():
    with get_db() as db:
        accounts = db.execute(
            "SELECT * FROM accounts WHERE user_id=? AND status='active'", (session["user_id"],)
        ).fetchall()
    if request.method == "POST":
        sender_no = request.form.get("from_account", "")
        receiver_no = request.form.get("to_account", "").strip()
        try:
            amount = money(request.form.get("amount", "0"))
            if amount <= 0:
                raise ValueError("Transfer amount must be positive.")
            if sender_no == receiver_no:
                raise ValueError("Sender and receiver accounts must be different.")
            with get_db() as db:
                sender = db.execute(
                    "SELECT * FROM accounts WHERE account_no=? AND user_id=?",
                    (sender_no, session["user_id"]),
                ).fetchone()
                receiver = db.execute(
                    "SELECT * FROM accounts WHERE account_no=? AND status='active'", (receiver_no,)
                ).fetchone()
                if not sender or not receiver:
                    raise ValueError("One or both accounts are invalid.")

                sender_balance = Decimal(sender["balance"])
                if sender_balance - amount < Decimal(sender["min_balance"]):
                    raise ValueError("Insufficient balance to complete this transfer.")
                receiver_balance = Decimal(receiver["balance"]) + amount
                sender_balance -= amount
                reference = "XFER-" + uuid4().hex[:8].upper()
                timestamp = datetime.now().isoformat(timespec="seconds")

                db.execute("UPDATE accounts SET balance=? WHERE id=?", (str(sender_balance), sender["id"]))
                db.execute("UPDATE accounts SET balance=? WHERE id=?", (str(receiver_balance), receiver["id"]))
                db.execute(
                    """INSERT INTO transactions(account_id,transaction_type,amount,balance_after,reference,description,timestamp)
                       VALUES(?,?,?,?,?,?,?)""",
                    (sender["id"], "transfer_out", str(amount), str(sender_balance), reference,
                     f"Transfer to {receiver_no}", timestamp),
                )
                db.execute(
                    """INSERT INTO transactions(account_id,transaction_type,amount,balance_after,reference,description,timestamp)
                       VALUES(?,?,?,?,?,?,?)""",
                    (receiver["id"], "transfer_in", str(amount), str(receiver_balance), reference,
                     f"Transfer from {sender_no}", timestamp),
                )
                audit(db, "transfer", f"₹{amount:,.2f} from {sender_no} to {receiver_no}")
            flash(f"₹{amount:,.2f} transferred successfully.", "success")
            return redirect(url_for("dashboard"))
        except ValueError as error:
            flash(str(error), "error")
    return render_template("transfer.html", accounts=accounts)


@app.route("/fixed-deposits", methods=["GET", "POST"])
@login_required("customer")
def fixed_deposits():
    with get_db() as db:
        accounts = db.execute(
            "SELECT * FROM accounts WHERE user_id=? AND status='active'", (session["user_id"],)
        ).fetchall()

        if request.method == "POST":
            try:
                account_no = request.form.get("account_no", "")
                principal = money(request.form.get("amount", "0"))
                tenure = int(request.form.get("tenure", "12"))
                rates = {12: Decimal("6.50"), 24: Decimal("7.00"), 36: Decimal("7.25"), 60: Decimal("7.50")}
                if principal < 1000:
                    raise ValueError("Minimum fixed deposit amount is ₹1,000.")
                if tenure not in rates:
                    raise ValueError("Choose a valid fixed-deposit tenure.")

                account = db.execute(
                    "SELECT * FROM accounts WHERE account_no=? AND user_id=? AND status='active'",
                    (account_no, session["user_id"]),
                ).fetchone()
                if not account:
                    raise ValueError("Choose a valid active account.")

                balance = money(account["balance"])
                if balance - principal < money(account["min_balance"]):
                    raise ValueError("Insufficient balance to create this fixed deposit.")

                rate = rates[tenure]
                start = datetime.now()
                maturity = start + timedelta(days=30 * tenure)
                maturity_amount = money(principal * (Decimal("1") + rate * Decimal(tenure) / Decimal("1200")))
                fd_number = "FD" + str(uuid4().int)[-10:]

                db.execute("UPDATE accounts SET balance=? WHERE id=?", (str(balance - principal), account["id"]))
                db.execute(
                    """INSERT INTO fixed_deposits(fd_number,user_id,account_id,principal,interest_rate,tenure_months,
                       maturity_amount,start_date,maturity_date,status)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (fd_number, session["user_id"], account["id"], str(principal), str(rate), tenure,
                     str(maturity_amount), start.isoformat(timespec="seconds"),
                     maturity.isoformat(timespec="seconds"), "active"),
                )
                db.execute(
                    """INSERT INTO transactions(account_id,transaction_type,amount,balance_after,reference,description,timestamp)
                       VALUES(?,?,?,?,?,?,?)""",
                    (account["id"], "fd_creation", str(principal), str(balance - principal),
                     fd_number, f"Fixed deposit created · {tenure} months",
                     start.isoformat(timespec="seconds")),
                )
                audit(db, "fd_created", f"{fd_number} created for ₹{principal:,.2f}")
                flash(f"{fd_number} created successfully.", "success")
                return redirect(url_for("fixed_deposits"))
            except (ValueError, ArithmeticError):
                flash("Enter a valid fixed-deposit amount and tenure.", "error")

        fixed_deposits_list = db.execute(
            """SELECT f.*, a.account_no FROM fixed_deposits f
               JOIN accounts a ON a.id=f.account_id
               WHERE f.user_id=? ORDER BY f.start_date DESC""",
            (session["user_id"],),
        ).fetchall()
    return render_template("fixed_deposits.html", accounts=accounts, fixed_deposits=fixed_deposits_list)


@app.route("/fixed-deposits/<int:fd_id>/mature", methods=["POST"])
@login_required("customer")
def mature_fixed_deposit(fd_id):
    with get_db() as db:
        fd = db.execute(
            """SELECT f.*, a.account_no FROM fixed_deposits f
               JOIN accounts a ON a.id=f.account_id
               WHERE f.id=? AND f.user_id=?""",
            (fd_id, session["user_id"]),
        ).fetchone()
        if not fd:
            flash("Fixed deposit not found.", "error")
        elif fd["status"] != "active":
            flash("This fixed deposit is already closed.", "error")
        elif datetime.fromisoformat(fd["maturity_date"]) > datetime.now():
            flash("This fixed deposit has not reached maturity.", "error")
        else:
            account = db.execute(
                "SELECT * FROM accounts WHERE id=? AND status='active'", (fd["account_id"],)
            ).fetchone()
            if not account:
                flash("The linked account is not active.", "error")
                return redirect(url_for("fixed_deposits"))
            payout = money(fd["maturity_amount"])
            balance = money(account["balance"]) + payout
            closed_on = datetime.now().isoformat(timespec="seconds")
            db.execute("UPDATE accounts SET balance=? WHERE id=?", (str(balance), account["id"]))
            db.execute(
                "UPDATE fixed_deposits SET status='closed', closed_on=? WHERE id=?",
                (closed_on, fd_id),
            )
            db.execute(
                """INSERT INTO transactions(account_id,transaction_type,amount,balance_after,reference,description,timestamp)
                   VALUES(?,?,?,?,?,?,?)""",
                (account["id"], "fd_maturity", str(payout), str(balance),
                 fd["fd_number"], f"Fixed deposit maturity payout · {fd['fd_number']}",
                 closed_on),
            )
            audit(db, "fd_matured", f"{fd['fd_number']} paid ₹{payout:,.2f}")
            flash(f"{fd['fd_number']} matured. ₹{payout:,.2f} credited.", "success")
    return redirect(url_for("fixed_deposits"))


@app.route("/history")
@login_required("customer")
def history():
    with get_db() as db:
        accounts = db.execute(
            "SELECT * FROM accounts WHERE user_id=?", (session["user_id"],)
        ).fetchall()
        account_filter = request.args.get("account", "all")
        type_filter = request.args.get("type", "all")
        query = """SELECT t.*, a.account_no FROM transactions t
                   JOIN accounts a ON a.id=t.account_id WHERE a.user_id=?"""
        params = [session["user_id"]]
        if account_filter != "all":
            query += " AND a.account_no=?"
            params.append(account_filter)
        if type_filter != "all":
            query += " AND t.transaction_type=?"
            params.append(type_filter)
        query += " ORDER BY t.timestamp DESC"
        transactions = db.execute(query, params).fetchall()
    return render_template("history.html", accounts=accounts, transactions=transactions)


@app.route("/loans", methods=["GET", "POST"])
@login_required("customer")
def loans():
    with get_db() as db:
        if request.method == "POST":
            try:
                amount = money(request.form.get("amount", "0"))
                tenure = int(request.form.get("tenure", "12"))
                if amount < 10000 or amount > 1000000:
                    raise ValueError("Loan amount must be between ₹10,000 and ₹10,00,000.")
                if tenure not in (12, 24, 36, 48, 60):
                    raise ValueError("Choose a valid tenure.")
                db.execute(
                    "INSERT INTO loans(user_id,amount,interest_rate,tenure_months,status,applied_on) VALUES(?,?,?,?,?,?)",
                    (session["user_id"], str(amount), "9.50", tenure, "pending",
                     datetime.now().isoformat(timespec="seconds")),
                )
                audit(db, "loan_applied", f"Applied for ₹{amount:,.2f}")
                flash("Loan application submitted.", "success")
                return redirect(url_for("loans"))
            except (ValueError, ArithmeticError):
                flash("Enter a valid loan request.", "error")
        loans_list = db.execute(
            "SELECT * FROM loans WHERE user_id=? ORDER BY applied_on DESC", (session["user_id"],)
        ).fetchall()
        accounts = db.execute(
            "SELECT * FROM accounts WHERE user_id=? AND status='active'", (session["user_id"],)
        ).fetchall()
        loan_summaries = [loan_summary(db, loan) for loan in loans_list]
    return render_template("loans.html", loans=loan_summaries, accounts=accounts)


@app.route("/loans/<int:loan_id>/repay", methods=["POST"])
@login_required("customer")
def repay_loan(loan_id):
    account_no = request.form.get("account_no", "").strip()
    try:
        amount = money(request.form.get("amount", "0"))
        if amount <= 0:
            raise ValueError("Repayment amount must be positive.")

        with get_db() as db:
            loan = db.execute(
                "SELECT * FROM loans WHERE id=? AND user_id=?", (loan_id, session["user_id"])
            ).fetchone()
            if not loan:
                raise ValueError("Loan not found.")
            if loan["status"] != "approved":
                raise ValueError("Only approved loans can receive repayments.")

            summary = loan_summary(db, loan)
            if amount > summary["outstanding"]:
                raise ValueError("Repayment cannot exceed the outstanding loan balance.")

            account = db.execute(
                "SELECT * FROM accounts WHERE account_no=? AND user_id=? AND status='active'",
                (account_no, session["user_id"]),
            ).fetchone()
            if not account:
                raise ValueError("Choose a valid active account.")

            balance = money(account["balance"])
            if balance - amount < money(account["min_balance"]):
                raise ValueError("Repayment would breach the account minimum balance.")

            paid_on = datetime.now().isoformat(timespec="seconds")
            new_balance = balance - amount
            reference = "LOANPAY-" + uuid4().hex[:8].upper()
            db.execute("UPDATE accounts SET balance=? WHERE id=?", (str(new_balance), account["id"]))
            db.execute(
                """INSERT INTO loan_repayments(loan_id,account_id,amount,balance_after,reference,paid_on)
                   VALUES(?,?,?,?,?,?)""",
                (loan_id, account["id"], str(amount), str(new_balance), reference, paid_on),
            )
            db.execute(
                """INSERT INTO transactions(account_id,transaction_type,amount,balance_after,reference,description,timestamp)
                   VALUES(?,?,?,?,?,?,?)""",
                (account["id"], "loan_repayment", str(amount), str(new_balance), reference,
                 f"Repayment for loan #{loan_id}", paid_on),
            )

            remaining = money(summary["outstanding"] - amount)
            if remaining == 0:
                db.execute(
                    "UPDATE loans SET status='repaid', reviewed_on=? WHERE id=?",
                    (paid_on, loan_id),
                )
            audit(db, "loan_repayment", f"₹{amount:,.2f} paid towards loan #{loan_id}")
        flash(f"₹{amount:,.2f} loan repayment completed.", "success")
    except ValueError as error:
        flash(str(error), "error")
    return redirect(url_for("loans"))


@app.route("/cards", methods=["GET", "POST"])
@login_required("customer")
def cards():
    with get_db() as db:
        accounts = db.execute(
            "SELECT * FROM accounts WHERE user_id=? AND status='active'", (session["user_id"],)
        ).fetchall()

        if request.method == "POST":
            card_type = request.form.get("card_type", "")
            try:
                if card_type not in ("debit", "credit"):
                    raise ValueError("Choose a valid card type.")

                account_id = None
                limit = Decimal("0")
                if card_type == "debit":
                    account_no = request.form.get("account_no", "")
                    account = db.execute(
                        "SELECT * FROM accounts WHERE account_no=? AND user_id=? AND status='active'",
                        (account_no, session["user_id"]),
                    ).fetchone()
                    if not account:
                        raise ValueError("Choose a valid active account.")
                    account_id = account["id"]
                    existing = db.execute(
                        "SELECT id FROM cards WHERE user_id=? AND card_type='debit' AND account_id=?",
                        (session["user_id"], account_id),
                    ).fetchone()
                    if existing:
                        raise ValueError("A debit card already exists for this account.")
                else:
                    limit = money(request.form.get("card_limit", "50000"))
                    if limit < 5000 or limit > 500000:
                        raise ValueError("Credit limit must be between ₹5,000 and ₹5,00,000.")

                card_number = generate_card_number(card_type)
                cvv = str(uuid4().int)[-3:].zfill(3)
                db.execute(
                    """INSERT INTO cards(card_number_hash,last_four,cvv_hash,card_type,user_id,account_id,
                       card_limit,outstanding,status,created_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (
                        generate_password_hash(card_number),
                        card_number[-4:],
                        generate_password_hash(cvv),
                        card_type,
                        session["user_id"],
                        account_id,
                        str(limit),
                        "0",
                        "pending",
                        datetime.now().isoformat(timespec="seconds"),
                    ),
                )
                audit(db, "card_requested", f"{card_type.title()} card requested")
                flash(f"{card_type.title()} card application submitted.", "success")
                return redirect(url_for("cards"))
            except ValueError as error:
                flash(str(error), "error")

        card_list = db.execute(
            "SELECT c.*, a.account_no FROM cards c LEFT JOIN accounts a ON a.id=c.account_id "
            "WHERE c.user_id=? ORDER BY c.created_at DESC",
            (session["user_id"],),
        ).fetchall()
    return render_template("cards.html", accounts=accounts, cards=card_list)


@app.route("/cards/<int:card_id>/status/<status>", methods=["POST"])
@login_required("customer")
def update_card_status(card_id, status):
    if status not in ("active", "blocked"):
        flash("Invalid card status.", "error")
        return redirect(url_for("cards"))
    with get_db() as db:
        card = db.execute(
            "SELECT * FROM cards WHERE id=? AND user_id=?", (card_id, session["user_id"])
        ).fetchone()
        if not card or card["status"] not in ("active", "blocked"):
            flash("This card cannot be changed.", "error")
        else:
            db.execute("UPDATE cards SET status=? WHERE id=?", (status, card_id))
            audit(db, "card_status", f"{card['card_type'].title()} card ending {card['last_four']} {status}")
            flash(f"Card ending {card['last_four']} is now {status}.", "success")
    return redirect(url_for("cards"))


@app.route("/cards/<int:card_id>/pay", methods=["POST"])
@login_required("customer")
def pay_credit_card(card_id):
    try:
        amount = money(request.form.get("amount", "0"))
        if amount <= 0:
            raise ValueError("Payment amount must be positive.")
        account_no = request.form.get("account_no", "")
        with get_db() as db:
            card = db.execute(
                "SELECT * FROM cards WHERE id=? AND user_id=? AND card_type='credit'",
                (card_id, session["user_id"]),
            ).fetchone()
            if not card or card["status"] != "active":
                raise ValueError("This credit card is not active.")
            outstanding = money(card["outstanding"])
            if amount > outstanding:
                raise ValueError("Payment cannot exceed the outstanding credit balance.")
            account = db.execute(
                "SELECT * FROM accounts WHERE account_no=? AND user_id=? AND status='active'",
                (account_no, session["user_id"]),
            ).fetchone()
            if not account:
                raise ValueError("Choose a valid active account.")
            balance = money(account["balance"])
            if balance - amount < money(account["min_balance"]):
                raise ValueError("Payment would breach the account minimum balance.")

            timestamp = datetime.now().isoformat(timespec="seconds")
            db.execute("UPDATE accounts SET balance=? WHERE id=?", (str(balance - amount), account["id"]))
            db.execute(
                "UPDATE cards SET outstanding=? WHERE id=?", (str(outstanding - amount), card_id)
            )
            db.execute(
                """INSERT INTO transactions(account_id,transaction_type,amount,balance_after,reference,description,timestamp)
                   VALUES(?,?,?,?,?,?,?)""",
                (
                    account["id"], "credit_card_payment", str(amount), str(balance - amount),
                    "CCPAY-" + uuid4().hex[:8].upper(),
                    f"Credit card payment · ending {card['last_four']}", timestamp,
                ),
            )
            audit(db, "credit_card_payment", f"₹{amount:,.2f} paid towards card ending {card['last_four']}")
        flash(f"Credit card payment of ₹{amount:,.2f} completed.", "success")
    except ValueError as error:
        flash(str(error), "error")
    return redirect(url_for("cards"))


@app.route("/cards/<int:card_id>/purchase", methods=["POST"])
@login_required("customer")
def credit_card_purchase(card_id):
    try:
        amount = money(request.form.get("amount", "0"))
        merchant = request.form.get("merchant", "").strip()
        if amount <= 0:
            raise ValueError("Purchase amount must be positive.")
        if not merchant:
            raise ValueError("Enter the merchant name.")
        with get_db() as db:
            card = db.execute(
                "SELECT * FROM cards WHERE id=? AND user_id=? AND card_type='credit'",
                (card_id, session["user_id"]),
            ).fetchone()
            if not card or card["status"] != "active":
                raise ValueError("This credit card is not active.")
            limit = money(card["card_limit"])
            outstanding = money(card["outstanding"])
            if outstanding + amount > limit:
                raise ValueError("Purchase exceeds the available credit limit.")
            timestamp = datetime.now().isoformat(timespec="seconds")
            db.execute(
                "UPDATE cards SET outstanding=? WHERE id=?", (str(outstanding + amount), card_id)
            )
            audit(db, "credit_card_purchase", f"₹{amount:,.2f} purchase at {merchant}")
        flash(f"₹{amount:,.2f} purchase at {merchant} completed.", "success")
    except ValueError as error:
        flash(str(error), "error")
    return redirect(url_for("cards"))


@app.route("/admin")
@login_required(("staff", "admin"))
def admin():
    with get_db() as db:
        users = db.execute("SELECT * FROM users ORDER BY join_date DESC").fetchall()
        accounts = db.execute(
            """SELECT a.*, u.name FROM accounts a JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC"""
        ).fetchall()
        loans = db.execute(
            """SELECT l.*, u.name, u.email FROM loans l JOIN users u ON u.id=l.user_id ORDER BY l.applied_on DESC"""
        ).fetchall()
        fixed_deposits = db.execute(
            """SELECT f.*, u.name, u.email, a.account_no
               FROM fixed_deposits f
               JOIN users u ON u.id=f.user_id
               JOIN accounts a ON a.id=f.account_id
               ORDER BY f.start_date DESC"""
        ).fetchall()
        cards = db.execute(
            """SELECT c.*, u.name, u.email, a.account_no
               FROM cards c
               JOIN users u ON u.id=c.user_id
               LEFT JOIN accounts a ON a.id=c.account_id
               ORDER BY c.created_at DESC"""
        ).fetchall()
    return render_template("admin.html", users=users, accounts=accounts, loans=loans, fixed_deposits=fixed_deposits, cards=cards)


@app.route("/admin/loan/<int:loan_id>/<status>", methods=["POST"])
@login_required(("staff", "admin"))
def review_loan(loan_id, status):
    if status not in ("approved", "rejected"):
        flash("Invalid loan status.", "error")
        return redirect(url_for("admin"))
    with get_db() as db:
        loan = db.execute("SELECT * FROM loans WHERE id=?", (loan_id,)).fetchone()
        if not loan:
            flash("Loan application not found.", "error")
            return redirect(url_for("admin"))
        if loan["status"] != "pending":
            flash("This loan application has already been reviewed.", "error")
            return redirect(url_for("admin"))

        reviewed_on = datetime.now().isoformat(timespec="seconds")
        if status == "approved":
            account = db.execute(
                """SELECT * FROM accounts
                   WHERE user_id=? AND status='active'
                   ORDER BY created_at ASC LIMIT 1""",
                (loan["user_id"],),
            ).fetchone()
            if not account:
                flash("Loan cannot be approved because the customer has no active account.", "error")
                return redirect(url_for("admin"))

            loan_amount = money(loan["amount"])
            balance = money(account["balance"]) + loan_amount
            db.execute(
                "UPDATE accounts SET balance=? WHERE id=?",
                (str(balance), account["id"]),
            )
            db.execute(
                """INSERT INTO transactions(account_id,transaction_type,amount,balance_after,reference,description,timestamp)
                   VALUES(?,?,?,?,?,?,?)""",
                (
                    account["id"],
                    "loan_credit",
                    str(loan_amount),
                    str(balance),
                    "LOAN-" + uuid4().hex[:8].upper(),
                    f"Loan #{loan_id} approved",
                    reviewed_on,
                ),
            )

        db.execute(
            "UPDATE loans SET status=?, reviewed_on=? WHERE id=?",
            (status, reviewed_on, loan_id),
        )
        audit(db, "loan_review", f"Loan #{loan_id} marked {status}")
    flash(f"Loan #{loan_id} {status}.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/card/<int:card_id>/<status>", methods=["POST"])
@login_required(("staff", "admin"))
def review_card(card_id, status):
    if status not in ("active", "blocked", "rejected"):
        flash("Invalid card status.", "error")
        return redirect(url_for("admin"))
    with get_db() as db:
        card = db.execute("SELECT * FROM cards WHERE id=?", (card_id,)).fetchone()
        if not card:
            flash("Card not found.", "error")
        elif status == "active" and card["status"] not in ("pending", "blocked"):
            flash("This card cannot be activated.", "error")
        else:
            db.execute("UPDATE cards SET status=? WHERE id=?", (status, card_id))
            audit(db, "card_review", f"{card['card_type'].title()} card ending {card['last_four']} marked {status}")
            flash(f"Card ending {card['last_four']} marked {status}.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/account/<int:account_id>/<status>", methods=["POST"])
@login_required(("staff", "admin"))
def update_account_status(account_id, status):
    if status not in ("active", "inactive", "closed"):
        flash("Invalid account status.", "error")
        return redirect(url_for("admin"))
    with get_db() as db:
        db.execute("UPDATE accounts SET status=? WHERE id=?", (status, account_id))
        audit(db, "account_status", f"Account #{account_id} marked {status}")
    flash("Account status updated.", "success")
    return redirect(url_for("admin"))


init_db()

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000))
    )
