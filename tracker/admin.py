# SPDX-License-Identifier: Apache-2.0
"""Admin blueprint: sessions, guards, and the screens.

Mounted at ``/admin`` on the same app as the receiver. It is built as a
blueprint with its own connection-per-request so the public receiver keeps its
current shape and cost.

Safety rules enforced here, not in templates:

* every data query passes the caller's ``tenant_id`` unless they are a super
  admin, so a screen cannot cross tenants by accident;
* every state-changing POST requires a CSRF token from the session;
* failures to decrypt a destination config degrade to "credential missing".
"""

import functools
import os
import re

import pymysql
from flask import (Blueprint, flash, g, redirect, render_template,
                   request, session, url_for)

from . import auth, crypto, masking, tz
from .admin_store import AdminStore
from .admin_tenants import TenantStore

bp = Blueprint("admin", __name__, url_prefix="/admin",
               template_folder="templates")

#: Session keys.
SK_USER = "uid"
SK_CSRF = "csrf"
#: Super-admin tenant context: a tenant id, or "all" for every tenant.
#: Sticky so brand/nav/CSRF redirects keep the tenant being worked on;
#: an explicit ``?tenant=all`` (the switcher's All tenants option) clears it.
SK_TENANT = "admin_tenant"


# ---------------------------------------------------------------------------
# Connection and guard plumbing
# ---------------------------------------------------------------------------


def connect():
    return pymysql.connect(
        host=os.environ["DB_HOST"],
        database=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        connect_timeout=5,
        charset="utf8mb4",
        init_command=tz.mysql_init_command(),
    )


class _Stores:
    """Both stores over one connection, closed when the request ends."""

    def __init__(self, connection):
        self.connection = connection
        self.admin = AdminStore(connection)
        self.tenants = TenantStore(connection)

    def close(self):
        try:
            self.connection.close()
        except Exception:
            pass


def get_stores():
    """Return this request's stores, opening one connection lazily.

    The teardown hook is registered once, at blueprint registration, via
    ``bp.record_once``. Registering it from here raised AssertionError on the
    second request - Flask forbids adding teardown handlers once the app has
    handled its first request - which surfaced as a 500 on every admin page
    after a restart.
    """
    stores = getattr(g, "admin_stores", None)
    if stores is None:
        stores = _Stores(connect())
        g.admin_stores = stores
    return stores


def _close_stores(_exception=None):
    stores = getattr(g, "admin_stores", None)
    if stores is not None:
        stores.close()
        g.admin_stores = None


@bp.record_once
def _register_teardown(state):
    """Attach the teardown hook when the blueprint is registered."""
    state.app.teardown_appcontext(_close_stores)


def current_user():
    """Return the signed-in user, read from the database once per request.

    The guard, the view, ``audit()`` and the template context processor each
    ask for the user, so an unmemoised lookup cost several identical queries
    per page. The memo lives on ``flask.g`` and is keyed by both the
    request's WSGI environ and the session's user id, so it cannot be served
    to a later request even if an embedding reuses the app context, nor to a
    different sign-in within the same request: either change re-reads the
    row. A deactivated account or changed password therefore still takes
    effect on the next request rather than at session expiry, and the paths
    that change credentials or identity
    mid-request call :func:`_forget_current_user` so nothing stale is served
    even within that request. ``find_user`` keeps selecting
    ``password_hash``; the profile screens verify against it.
    """
    user_id = session.get(SK_USER)
    if not user_id:
        return None
    cached = getattr(g, "admin_current_user", None)
    if (cached is not None and cached[0] is request.environ
            and cached[1] == user_id):
        return cached[2]
    user = get_stores().admin.find_user(user_id)
    if not user or not user["active"]:
        _forget_current_user()
        session.clear()
        return None
    if not is_super(user) and _tenant_disabled(user.get("tenant_id")):
        # A disabled tenant's users lose access immediately, like a
        # deactivated account; super admins keep access so they can fix it.
        _forget_current_user()
        session.clear()
        return None
    # Holding the environ itself, not its id, so a recycled id cannot match.
    g.admin_current_user = (request.environ, user_id, user)
    return user


def _forget_current_user():
    """Drop this request's memoised user after an identity/credential change."""
    g.admin_current_user = None


def is_super(user):
    return bool(user) and user["role"] == "super_admin"


def can_write(user):
    """True for roles allowed to change tenant data (not ``viewer``)."""
    return bool(user) and user["role"] in ("super_admin", "tenant_admin")


def _tenant_disabled(tenant_id):
    """True only when the tenant row exists and its status is disabled.

    A missing row or a store without tenant lookups reads as not disabled:
    the default (active) behaviour is preserved and only an explicit
    ``disabled`` status blocks anyone.
    """
    if tenant_id is None:
        return False
    tenants = getattr(get_stores(), "tenants", None)
    get_tenant = getattr(tenants, "get_tenant", None)
    if get_tenant is None:
        return False
    record = get_tenant(tenant_id)
    return bool(record) and record.get("status") == "disabled"


def scoped_tenant(user, requested=None):
    """Resolve the tenant a request may act on.

    A tenant user is pinned to their own tenant: a ``tenant`` query parameter
    naming someone else is ignored rather than honoured.
    """
    if is_super(user):
        return requested if requested is not None else None
    return user["tenant_id"]


def client_ip_hash():
    return auth.hash_ip(os.environ.get("PYTRACKING_IP_SALT", ""),
                        request.remote_addr)


def csrf_token():
    token = session.get(SK_CSRF)
    if not token:
        token = auth.new_csrf_token()
        session[SK_CSRF] = token
    return token


def require_csrf():
    return auth.csrf_ok(session.get(SK_CSRF), request.form.get("csrf_token"))


def _login_redirect():
    """Redirect to the sign-in page, carrying a safe ``next`` target.

    The continued path is quoted. A raw ``//`` in the query string is rejected
    by the web server in front of this app (LiteSpeed answers 500 before Flask
    is reached), and ``/admin/`` always contains one, so navigating to
    ``/admin/`` while signed out produced a 500 instead of a login form.
    """
    from urllib.parse import quote

    target = request.full_path if request.query_string else request.path
    return redirect("{0}?next={1}".format(
        url_for("admin.login"), quote(target.rstrip("?"), safe="")))


def safe_next(candidate):
    """Return *candidate* only if it is a local path, else the overview URL.

    Without this, ``?next=https://evil.example`` would redirect a user to an
    attacker's site immediately after a successful sign-in - an open redirect.
    """
    if not candidate:
        return None
    # Reject absolute URLs, protocol-relative URLs and anything with a scheme.
    if candidate.startswith("//") or "://" in candidate:
        return None
    if not candidate.startswith("/"):
        return None
    return candidate


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            return _login_redirect()
        return view(*args, **kwargs)
    return wrapped


def super_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            return _login_redirect()
        if not is_super(user):
            flash("That screen needs a super admin.", "warning")
            return redirect(url_for("admin.overview",
                                    tenant=_context_tenant_id(user)))
        return view(*args, **kwargs)
    return wrapped


def write_required(view):
    """Refuse viewers (read-only role) on state-changing routes with 403."""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            return _login_redirect()
        if not can_write(user):
            message = ("Your role is read-only (viewer), so this change "
                       "was not made.")
            flash(message, "warning")
            return (message, 403)
        return view(*args, **kwargs)
    return wrapped


#: Sentinel so audit() can tell "no tenant given" from an explicit None
#: (a genuinely global action, e.g. the landing page).
_AUDIT_TENANT_UNSET = object()


def audit(action, target_type=None, target_id=None, detail=None,
          tenant_id=_AUDIT_TENANT_UNSET):
    user = current_user()
    if tenant_id is _AUDIT_TENANT_UNSET:
        # Attribute to the tenant the request acted on, not the actor's own
        # tenant: a super admin (tenant_id=None) working on a tenant must
        # land in that tenant's audit log.
        requested = request.form.get("tenant", type=int)
        if requested is None:
            requested = request.args.get("tenant", type=int)
        if requested is None and "tenant" not in request.form \
                and "tenant" not in request.args:
            # No tenant named: the sticky context is the tenant acted on.
            tenant_id = _context_tenant_id(user) if user else None
        else:
            tenant_id = scoped_tenant(user, requested) if user else None
    stores = get_stores()
    stores.admin.audit(
        tenant_id=tenant_id,
        actor=user,
        action=action,
        target_type=target_type,
        target_id=target_id,
        detail=detail,
        ip_hash=client_ip_hash(),
    )


# ---------------------------------------------------------------------------
# Auth screens
# ---------------------------------------------------------------------------


@bp.before_app_request
def _ensure_admin_session_secret():
    """Refuse admin requests loudly when the signing key is missing."""
    if not request.path.startswith("/admin"):
        return None
    problem = auth.session_secret_problem()
    if problem:
        return ("Admin is not configured: {0}".format(problem), 503)
    return None


@bp.route("/login", methods=["GET", "POST"])
def login():
    stores = get_stores()
    if session.get(SK_USER):
        return redirect(url_for("admin.overview"))

    error = None
    email = ""
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        ip_hash = client_ip_hash()
        throttle = auth.Throttle(stores.admin)

        blocked = throttle.blocked(email, ip_hash)
        if blocked:
            error = blocked
            stores.admin.audit(None, None, "login.throttled",
                               detail=email[:120], ip_hash=ip_hash)
        elif not csrf_ok_for_login():
            error = "Your session expired. Reload the page and try again."
        else:
            lookup = getattr(stores.admin, "find_user_for_login", None)
            user = lookup(email) if lookup is not None else stores.admin.find_user_by_email(email)
            password_ok = bool(user and user["active"]
                               and auth.verify_password(
                                   user["password_hash"], password))
            disabled = bool(password_ok and user["role"] != "super_admin"
                            and _tenant_disabled(user.get("tenant_id")))
            if password_ok and not disabled:
                throttle.record(email, ip_hash, True)
                stores.admin.clear_failures(email)
                stores.admin.touch_login(user["id"])
                if auth.needs_rehash(user["password_hash"]):
                    stores.admin.set_password(
                        user["id"], auth.hash_password(password))
                session.clear()
                _forget_current_user()
                session[SK_USER] = user["id"]
                session[SK_CSRF] = auth.new_csrf_token()
                stores.admin.audit(user["tenant_id"], user, "login.success",
                                   detail=None, ip_hash=ip_hash)
                return redirect(safe_next(request.args.get("next"))
                                or url_for("admin.overview"))
            if disabled:
                # Correct password, but the tenant is disabled. Say so:
                # the credential already proved itself, so this leaks
                # nothing a wrong-password probe could use.
                stores.admin.audit(user["tenant_id"], user,
                                   "login.disabled_tenant", ip_hash=ip_hash)
                error = "This tenant is disabled. Contact your administrator."
            else:
                throttle.record(email, ip_hash, False)
                stores.admin.audit(None, None, "login.failed",
                                   detail=email[:120], ip_hash=ip_hash)
                # One message for unknown account and wrong password alike.
                error = "Email or password is incorrect."

    return render_template("admin/login.html", error=error, email=email,
                           csrf=csrf_token(), setup_required=_needs_setup())


def csrf_ok_for_login():
    """The login form carries the session token set on GET."""
    return auth.csrf_ok(session.get(SK_CSRF), request.form.get("csrf_token"))


def _needs_setup():
    try:
        return get_stores().admin.count_users() == 0
    except Exception:
        return False


@bp.route("/logout", methods=["POST"])
def logout():
    if require_csrf():
        user = current_user()
        if user:
            audit("logout", tenant_id=user["tenant_id"])
        session.clear()
        _forget_current_user()
    return redirect(url_for("admin.login"))


@bp.route("/reset", methods=["GET", "POST"])
def reset_password():
    """Recover access using ``PYTRACKING_SECRET_KEY`` (or ``PYTRACKING_RECOVERY_KEY``)."""
    if session.get(SK_USER):
        return redirect(url_for("admin.overview"))
    stores = get_stores()
    error = None
    email = ""
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        recovery_key = request.form.get("recovery_key") or ""
        password = request.form.get("password") or ""
        confirm = request.form.get("password_confirm") or ""
        ip_hash = client_ip_hash()
        throttle = auth.Throttle(stores.admin)

        blocked = throttle.blocked(email or "__reset__", ip_hash)
        if blocked:
            error = blocked
            stores.admin.audit(None, None, "password.reset_throttled",
                               detail=email[:120], ip_hash=ip_hash)
        elif not csrf_ok_for_login():
            error = "Your session expired. Reload the page and try again."
        else:
            problem = auth.password_problem(password)
            if problem:
                error = problem
            elif password != confirm:
                error = "The two passwords do not match."
            elif not auth.recovery_key_matches(recovery_key):
                throttle.record(email or "__reset__", ip_hash, False)
                stores.admin.audit(None, None, "password.reset_failed",
                                   detail=email[:120], ip_hash=ip_hash)
                error = "Invalid email or recovery key."
            else:
                user = stores.admin.find_user_by_email(email)
                if not user or not user["active"]:
                    throttle.record(email or "__reset__", ip_hash, False)
                    error = "Invalid email or recovery key."
                else:
                    stores.admin.set_password(user["id"], auth.hash_password(password))
                    _forget_current_user()
                    stores.admin.clear_failures(email)
                    throttle.record(email, ip_hash, True)
                    stores.admin.audit(user["tenant_id"], user, "password.reset",
                                       ip_hash=ip_hash)
                    flash("Password updated and any sign-in lockouts cleared. Sign in now.",
                          "success")
                    return redirect(url_for("admin.login"))

    return render_template("admin/reset.html", error=error, email=email,
                           csrf=csrf_token())


@bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    """Edit the signed-in user's name, username, email, or password."""
    stores = get_stores()
    user = current_user()
    tenant_id = _tenant_arg(user)

    if request.method == "POST":
        if not require_csrf():
            flash("Your session expired. Try again.", "error")
            return redirect(url_for("admin.profile", tenant=tenant_id))

        action = request.form.get("action") or "profile"
        if action == "password":
            current_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("password") or ""
            confirm = request.form.get("password_confirm") or ""
            if not auth.verify_password(user["password_hash"], current_pw):
                flash("Current password is incorrect.", "error")
            else:
                problem = auth.password_problem(new_pw)
                if problem:
                    flash(problem, "error")
                elif new_pw != confirm:
                    flash("The two passwords do not match.", "error")
                else:
                    stores.admin.set_password(user["id"], auth.hash_password(new_pw))
                    _forget_current_user()
                    audit("password.change", "user", user["id"],
                      tenant_id=user["tenant_id"])
                    flash("Password updated.", "success")
            return redirect(url_for("admin.profile", tenant=tenant_id))

        email = (request.form.get("email") or "").strip().lower()
        name = (request.form.get("name") or "").strip()[:120]
        username = (request.form.get("username") or "").strip().lower()

        if not email or "@" not in email:
            flash("Enter a valid email address.", "error")
            return redirect(url_for("admin.profile", tenant=tenant_id))
        problem = _username_problem(username)
        if problem:
            flash(problem, "error")
            return redirect(url_for("admin.profile", tenant=tenant_id))

        try:
            stores.admin.update_profile(
                user["id"], email, name=name or None, username=username or None
            )
            _forget_current_user()
            audit("profile.update", "user", user["id"], email,
                  tenant_id=user["tenant_id"])
            flash("Profile saved.", "success")
        except Exception as exc:
            msg = str(exc)
            if "Duplicate" in msg or "1062" in msg:
                flash("That email or username is already in use.", "error")
            else:
                flash("Could not update profile: {0}".format(exc), "error")
        return redirect(url_for("admin.profile", tenant=tenant_id))

    return render_template("admin/profile.html",
                           tenant=_tenant_record(tenant_id))


@bp.route("/password", methods=["POST"])
@login_required
def change_password():
    user = current_user()
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for("admin.profile",
                                tenant=_context_tenant_id(user)))
    stores = get_stores()
    current_pw = request.form.get("current_password") or ""
    new_pw = request.form.get("password") or ""
    confirm = request.form.get("password_confirm") or ""

    if not auth.verify_password(user["password_hash"], current_pw):
        flash("Current password is incorrect.", "error")
        return redirect(url_for("admin.profile",
                                tenant=_context_tenant_id(user)))
    problem = auth.password_problem(new_pw)
    if problem:
        flash(problem, "error")
        return redirect(url_for("admin.profile",
                                tenant=_context_tenant_id(user)))
    if new_pw != confirm:
        flash("The two passwords do not match.", "error")
        return redirect(url_for("admin.profile",
                                tenant=_context_tenant_id(user)))

    stores.admin.set_password(user["id"], auth.hash_password(new_pw))
    _forget_current_user()
    audit("password.change", "user", user["id"],
          tenant_id=user["tenant_id"])
    flash("Password updated.", "success")
    return redirect(url_for("admin.profile",
                                tenant=_context_tenant_id(user)))


# ---------------------------------------------------------------------------
# Setup wizard
# ---------------------------------------------------------------------------


@bp.route("/setup", methods=["GET", "POST"])
def setup():
    stores = get_stores()
    if stores.admin.count_users() > 0:
        return redirect(url_for("admin.login"))
    if not crypto.available():
        # Credentials cannot be stored safely without a key; say so plainly.
        return render_template("admin/setup.html", blocked=(
            "PYTRACKING_SECRET_KEY is not set, so destination credentials "
            "cannot be encrypted. Set it and reload."), csrf=csrf_token(),
            form={"email": "", "tenant_name": "", "tenant_slug": "",
                  "origin": ""}, error=None, existing=None)

    error = None
    form = {"email": "", "tenant_name": "", "tenant_slug": "", "origin": ""}
    existing = None
    if request.method == "POST":
        if not csrf_ok_for_login():
            error = "Your session expired. Reload the page and try again."
        else:
            form = {key: (request.form.get(key) or "").strip()
                    for key in form}
            password = request.form.get("password") or ""
            confirm = request.form.get("password_confirm") or ""
            problem = auth.password_problem(password)
            if problem:
                error = problem
            elif password != confirm:
                error = "The two passwords do not match."
            elif not form["email"] or "@" not in form["email"]:
                error = "Enter a valid email address."
            elif not form["tenant_slug"]:
                error = "Enter a tenant slug."
            else:
                # A tenant with this slug may already exist, which is the
                # normal case when the receiver was deployed before the admin.
                # Attaching to it is what the operator usually wants, so offer
                # that rather than failing on the unique key.
                existing = stores.tenants.get_tenant_by_slug(form["tenant_slug"])
                try:
                    _create_admin(stores, form, password, existing)
                except Exception as exc:
                    error = "Setup failed: {0}".format(exc)
                else:
                    return redirect(url_for("admin.login"))

    return render_template("admin/setup.html", error=error, form=form,
                           csrf=csrf_token(), blocked=None, existing=existing)


def _create_admin(stores, form, password, existing_tenant):
    """Create the first admin, attaching to an existing tenant when the slug
    is already taken."""
    import secrets

    connection = stores.connection
    with connection.cursor() as cursor:
        if existing_tenant:
            tenant_id = existing_tenant["id"]
            write_key = None
        else:
            cursor.execute(
                "INSERT INTO tenants (name, slug, status) "
                "VALUES (%s, %s, 'active')",
                (form["tenant_name"] or form["tenant_slug"], form["tenant_slug"]),
            )
            tenant_id = cursor.lastrowid
            write_key = "wk_" + secrets.token_hex(16)
            cursor.execute(
                "INSERT INTO tenant_keys (tenant_id, write_key, active) "
                "VALUES (%s, %s, 1)",
                (tenant_id, write_key),
            )
            if form["origin"]:
                cursor.execute(
                    "INSERT IGNORE INTO tenant_origins (tenant_id, origin) "
                    "VALUES (%s, %s)",
                    (tenant_id, form["origin"]),
                )
    connection.commit()

    stores.admin.create_user(
        form["email"].lower(), auth.hash_password(password),
        "super_admin", tenant_id=None)
    stores.admin.audit(
        tenant_id, {"email": form["email"]}, "setup.completed",
        detail=("admin attached to existing tenant {0!r}".format(
            form["tenant_slug"]) if existing_tenant else
            "tenant {0!r} created".format(form["tenant_slug"])))
    if write_key:
        session["new_key"] = write_key
    flash(
        "Setup complete. Super-admin account created"
        + (" and attached to the existing tenant {0!r}.".format(form["tenant_slug"])
           if existing_tenant else ".")
        + " Sign in to continue.",
        "success")


@bp.errorhandler(Exception)
def _admin_error(error):
    """Report an admin failure instead of an opaque 500.

    A blank "Internal Server Error" is undebuggable from the outside, which is
    what made the setup crash take several rounds to identify. The traceback is
    always written to the app's debug log; with PYTRACKING_DEBUG=1 it is also
    shown on the page, so the failure can be read without shell access.
    """
    import traceback

    detail = traceback.format_exc()
    try:
        _log_admin_failure(detail)
    except Exception:
        pass

    if os.environ.get("PYTRACKING_DEBUG") == "1":
        return (
            "<!doctype html><meta charset='utf-8'>"
            "<h1>Admin error</h1><p><code>{0}</code></p>"
            "<p>Set PYTRACKING_DEBUG=0 to hide this.</p>"
            "<pre style='white-space:pre-wrap'>{1}</pre>".format(
                type(error).__name__, _escape(detail)), 500)
    return ("An internal error occurred. Set PYTRACKING_DEBUG=1 to see the "
            "traceback here, or check pytracking-debug.log.", 500)


def _escape(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))


def _log_admin_failure(detail):
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "pytracking-debug.log")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("--- {0} admin ---\n{1}\n".format(
            tz.now_str(), detail))


@bp.app_template_filter("localtime")
def _localtime_filter(value):
    return tz.format_dt(value)


def _list_tenants_cached():
    """Tenant list for the switcher/labels, once per request."""
    cached = getattr(g, "admin_tenant_list", None)
    if cached is not None and cached[0] is request.environ:
        return cached[1]
    tenants = getattr(get_stores(), "tenants", None)
    list_tenants = getattr(tenants, "list_tenants", None)
    try:
        rows = list(list_tenants()) if list_tenants is not None else []
    except Exception:
        rows = []
    g.admin_tenant_list = (request.environ, rows)
    return rows


def _tenant_exists(tenant_id):
    tenants = getattr(get_stores(), "tenants", None)
    get_tenant = getattr(tenants, "get_tenant", None)
    if get_tenant is None:
        return True
    return get_tenant(tenant_id) is not None


def _remember_tenant(tenant_id):
    session[SK_TENANT] = tenant_id if tenant_id is not None else "all"


def _context_tenant_id(user):
    """The tenant context links/redirects should carry.

    Tenant users are pinned to their own tenant. For a super admin this is
    the sticky last pick, or None when they explicitly chose All tenants
    (or have not picked yet).
    """
    if not user:
        return None
    if not is_super(user):
        return user.get("tenant_id")
    sticky = session.get(SK_TENANT)
    if isinstance(sticky, int) and not isinstance(sticky, bool):
        if _tenant_exists(sticky):
            return sticky
        session.pop(SK_TENANT, None)
    return None


def _resolve_tenant(user, present, raw, warn=True, sticky_fallback=True):
    """Resolve an explicit tenant pick, else fall back to the sticky one.

    ``tenant=all``/``tenant=`` is the switcher's All tenants choice and is
    remembered as such, so a bare URL afterwards stays global instead of
    snapping back to the previous tenant. An unknown tenant reads as All
    tenants with a flash, never a phantom scope or a 500.
    """
    if not is_super(user):
        return user.get("tenant_id") if user else None
    if not present:
        # GETs fall back to the sticky context so tenant context carries
        # through bare links/redirects. POSTs do not: a form rendered on
        # the All tenants view omits the tenant field precisely to mean
        # "global" (e.g. a global delivery flush), and silently scoping
        # it to the last picked tenant would change what it acts on.
        return _context_tenant_id(user) if sticky_fallback else None
    raw = (raw or "").strip()
    if raw in ("", "all"):
        _remember_tenant(None)
        return None
    try:
        tenant_id = int(raw)
    except (TypeError, ValueError):
        tenant_id = None
    if tenant_id is None or not _tenant_exists(tenant_id):
        if warn:
            flash("That tenant does not exist.", "warning")
        _remember_tenant(None)
        return None
    _remember_tenant(tenant_id)
    return tenant_id


def _valid_tenant_id(user, requested):
    """Back-compat wrapper: validate an already-parsed tenant id."""
    if requested is None:
        return _context_tenant_id(user)
    return _resolve_tenant(user, True, str(requested))


def _tenant_arg(user):
    """The tenant id this request may touch, honouring ?tenant= for supers."""
    return _resolve_tenant(user, "tenant" in request.args,
                           request.args.get("tenant"))


def _form_tenant(user):
    """The tenant id a POST may touch, honouring the form tenant for supers."""
    return _resolve_tenant(user, "tenant" in request.form,
                           request.form.get("tenant"),
                           sticky_fallback=False)


def _annotate_tenant_labels(rows, user, tenant_id):
    """Label rows with their tenant; True when a Tenant column should show.

    Only a super admin with no tenant picked sees mixed-tenant tables, so
    only then does the extra column earn its width.
    """
    if not is_super(user) or tenant_id is not None:
        return False
    labels = {}
    for tenant in _list_tenants_cached():
        name = tenant.get("name") or tenant.get("slug") or tenant.get("id")
        slug = tenant.get("slug")
        labels[tenant.get("id")] = (
            "{0} ({1})".format(name, slug) if slug and slug != name
            else str(name))
    for row in rows:
        row_tenant = row.get("tenant_id")
        row["tenant_label"] = labels.get(
            row_tenant,
            "Global" if row_tenant is None
            else "Tenant #{0}".format(row_tenant))
    return True


@bp.app_context_processor
def inject_globals():
    """Template helpers: user, CSRF, timezone, and the tenant switcher.

    ``nav_tenant_id``/``switcher_*`` are separate from the ``tenant`` a view
    passes, because global screens (Landing, Tenants) render with
    ``tenant=None`` while the super admin's tenant context must still carry
    through the header, brand link and nav.
    """
    if not request.path.startswith("/admin"):
        return {"user": None, "csrf_token": csrf_token, "super_admin": False,
                "timezone_label": tz.timezone_label(),
                "nav_tenant_id": None, "switcher_tenants": [],
                "switcher_tenant": None}
    user = current_user()
    super_admin = is_super(user)
    nav_tenant_id = None
    switcher_tenants = []
    switcher_tenant = None
    if user:
        if super_admin:
            if request.method == "GET" and "tenant" in request.args:
                # Global screens never resolve ?tenant= themselves; honour
                # the switcher's pick here so context survives them. No
                # flash: the view already warned for scoped screens.
                nav_tenant_id = _resolve_tenant(
                    user, True, request.args.get("tenant"), warn=False)
            else:
                nav_tenant_id = _context_tenant_id(user)
            switcher_tenants = _list_tenants_cached()
            for tenant in switcher_tenants:
                if tenant.get("id") == nav_tenant_id:
                    switcher_tenant = tenant
                    break
        else:
            nav_tenant_id = user.get("tenant_id")
    return {"user": user, "csrf_token": csrf_token,
            "super_admin": super_admin,
            "timezone_label": tz.timezone_label(),
            "nav_tenant_id": nav_tenant_id,
            "switcher_tenants": switcher_tenants,
            "switcher_tenant": switcher_tenant}


def _tenant_record(tenant_id):
    if tenant_id is None:
        return None
    return get_stores().tenants.get_tenant(tenant_id)


def _valid_origin(origin):
    """Exact origin: scheme, host and optional port, nothing else.

    A path, query or trailing slash can never equal a browser ``Origin``
    header, so accepting one would silently reject every browser event.
    """
    if not origin or " " in origin:
        return False
    from urllib.parse import urlparse

    parsed = urlparse(origin)
    return (parsed.scheme in ("http", "https") and bool(parsed.netloc)
            and not parsed.path and not parsed.query and not parsed.fragment
            and not parsed.username and not parsed.password)


_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


def _slug_problem(slug):
    """Return a message when *slug* is not a usable tenant slug."""
    if not slug:
        return "Enter a tenant slug."
    if len(slug) > 128 or not _SLUG_RE.match(slug):
        return ("Slug must be lowercase letters, digits and hyphens, "
                "starting and ending with a letter or digit (max 128).")
    return None


def _username_problem(username):
    if username and (len(username) < 2 or len(username) > 64 or not all(
            ch.isalnum() or ch in "._-" for ch in username)):
        return "Username must be 2–64 characters (letters, digits, ., _, -)."
    return None


# ---------------------------------------------------------------------------
# Overview and events
# ---------------------------------------------------------------------------


@bp.route("/")
@login_required
def overview():
    stores = get_stores()
    user = current_user()
    tenant_id = _tenant_arg(user)
    tenants = stores.tenants.list_tenants() if is_super(user) else [
        t for t in stores.tenants.list_tenants() if t["id"] == tenant_id]
    delivery_counts = stores.tenants.delivery_counts(tenant_id)
    delivered = delivery_counts.get("delivered", 0)
    dead = delivery_counts.get("dead", 0)
    attempted = delivered + dead
    success_rate = round(delivered * 100 / attempted) if attempted else None

    recent = stores.tenants.list_events(tenant_id, limit=8)
    emq_fn = getattr(stores.tenants, "match_quality_stats", None)
    if emq_fn is not None:
        emq = emq_fn(tenant_id, limit=200)
    else:
        emq = _emq_from_events(recent)

    profiles_fn = getattr(stores.tenants, "count_visitor_profiles", None)
    visitor_profiles = profiles_fn(tenant_id) if profiles_fn is not None else 0

    stats = {
        "events": stores.tenants.count_events(tenant_id),
        "deliveries": delivery_counts,
        "success_rate": success_rate,
        "visitor_profiles": visitor_profiles,
    }
    return render_template("admin/overview.html", tenants=tenants,
                           tenant=_tenant_record(tenant_id), stats=stats,
                           emq=emq, recent=recent)


def _emq_from_events(rows):
    total = len(rows)
    counts = {"em": 0, "ph": 0, "ua": 0, "fbp_fbc": 0, "client_id": 0, "geo": 0}
    for row in rows:
        ud = row.get("user_data") if isinstance(row.get("user_data"), dict) else {}
        if ud.get("em"):
            counts["em"] += 1
        if ud.get("ph"):
            counts["ph"] += 1
        if row.get("user_agent") or ud.get("client_user_agent"):
            counts["ua"] += 1
        if ud.get("fbp") or ud.get("fbc") or ud.get("fbclid"):
            counts["fbp_fbc"] += 1
        if ud.get("client_id"):
            counts["client_id"] += 1
        if ud.get("country") or ud.get("ct"):
            counts["geo"] += 1
    pct = {k: (round(v * 100 / total) if total else 0) for k, v in counts.items()}
    return {"total": total, "counts": counts, "pct": pct}


PAGE_SIZE = 25


@bp.route("/events")
@login_required
def events():
    stores = get_stores()
    user = current_user()
    tenant_id = _tenant_arg(user)
    name = request.args.get("name") or None
    query = (request.args.get("q") or "").strip() or None
    page = max(1, request.args.get("page", 1, type=int))
    try:
        total = stores.tenants.count_events(tenant_id, name=name, query=query)
    except TypeError:
        # Older store shape without filter-aware counting.
        total = stores.tenants.count_events(tenant_id)
    search_fn = getattr(stores.tenants, "search_events", None)
    if query and search_fn is not None:
        rows = search_fn(tenant_id, limit=PAGE_SIZE,
                         offset=(page - 1) * PAGE_SIZE, name=name, query=query)
    else:
        rows = stores.tenants.list_events(tenant_id, limit=PAGE_SIZE,
                                          offset=(page - 1) * PAGE_SIZE, name=name)
        if query:
            q_low = query.lower()
            rows = [
                r for r in rows
                if q_low in (r.get("event_id") or "").lower()
                or q_low in (r.get("source_origin") or "").lower()
            ]
    # Mask here rather than in the template, so the rule lives in one module.
    summary_fn = getattr(stores.tenants, "delivery_summary_by_event", None)
    deliv_summary = {}
    if summary_fn is not None and rows:
        deliv_summary = summary_fn([r["id"] for r in rows], tenant_id)
    for row in rows:
        ud = row.get("user_data") or {}
        row["email_hash"] = masking.mask_hash(ud.get("em"))
        row["has_client_id"] = bool(ud.get("client_id"))
        row["consent"] = row.get("consent_state")
        row["delivery_summary"] = deliv_summary.get(row["id"], {})
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    show_tenant_col = _annotate_tenant_labels(rows, user, tenant_id)
    return render_template("admin/events.html", events=rows, total=total,
                           show_tenant_col=show_tenant_col,
                           page=page, pages=pages,
                           names=stores.tenants.event_names(tenant_id),
                           selected_name=name, query=query or "",
                           tenant=_tenant_record(tenant_id))


@bp.route("/events/<int:event_id>")
@login_required
def event_detail(event_id):
    stores = get_stores()
    user = current_user()
    tenant_id = _tenant_arg(user)
    event = stores.tenants.get_event(event_id, tenant_id)
    if event is None:
        flash("That event does not exist for this tenant.", "warning")
        return redirect(url_for("admin.events", tenant=tenant_id))
    raw_payload = event.get("payload") or {}
    ud = raw_payload.get("user_data") if isinstance(raw_payload.get("user_data"), dict) else {}
    from . import geo as geo_mod

    client_ip = event.get("client_ip")
    ip_geo = geo_mod.lookup_ip_geo(client_ip) if client_ip else {}
    enriched_ud = geo_mod.enrich_user_data_geo(ud, client_ip) if client_ip else dict(ud)
    preview_payload = dict(raw_payload)
    if enriched_ud:
        preview_payload["user_data"] = enriched_ud

    geo_parts = []
    city_lbl = ip_geo.get("city") or (ud.get("ct") or "").title()
    region_lbl = ip_geo.get("region") or (ud.get("st") or "").title()
    country_lbl = ip_geo.get("country_name") or (ip_geo.get("country") or ud.get("country") or "").upper()
    for part in (city_lbl, region_lbl, country_lbl):
        if part and part not in geo_parts:
            geo_parts.append(part)
    geo_summary = ", ".join(geo_parts)
    if ip_geo.get("isp"):
        geo_summary = "{0} · {1}".format(geo_summary, ip_geo["isp"]) if geo_summary else ip_geo["isp"]

    match_keys = [
        ("Email", bool(ud.get("em"))),
        ("Phone", bool(ud.get("ph"))),
        ("User Agent", bool(event.get("user_agent") or ud.get("client_user_agent"))),
        ("Client IP", bool(client_ip or ud.get("client_ip_address"))),
        ("fbp / fbc", bool(ud.get("fbp") or ud.get("fbc") or ud.get("fbclid"))),
        ("_pt_id", bool(ud.get("client_id"))),
        ("Geo", bool(enriched_ud.get("country") or enriched_ud.get("ct"))),
    ]
    safe_payload = masking.mask_payload(raw_payload)
    import json as _json

    for_event_fn = getattr(stores.tenants, "list_deliveries_for_event", None)
    if for_event_fn is not None:
        deliveries = for_event_fn(event["id"], tenant_id)
    else:
        deliveries = [
            d for d in stores.tenants.list_deliveries(tenant_id, limit=200)
            if d.get("event_row_id", event["id"]) == event["id"]
            and d.get("tenant_id") == event["tenant_id"]
        ]

    # Show exact data mapped per destination so operators can audit what data
    # went to what platform (credentials masked/redacted).
    from .adapters import get_adapter
    from .forwarder import _event_allowed, _mapped_event_name

    adapter_event = {
        "row_id": event["id"],
        "tenant_id": event["tenant_id"],
        "event_id": event["event_id"],
        "name": event["name"],
        "received_at": event.get("received_at"),
        "received_at_unix": tz.to_unix(event.get("received_at")),
        "payload": preview_payload,
        "user_agent": event.get("user_agent"),
        "source_origin": event.get("source_origin"),
        "consent_state": event.get("consent_state"),
        "client_ip": client_ip,
        "consent_signals": event.get("consent_signals") or {},
    }
    dest_by_id = {
        d["id"]: d for d in stores.tenants.list_destinations(event["tenant_id"])
    }
    destination_previews = []
    for d in deliveries:
        dest = dest_by_id.get(d["destination_id"])
        mapped_str = None
        if dest:
            cfg = dest.get("config") or {}
            if not _event_allowed(event["name"], cfg.get("event_filter")):
                mapped_str = "SUPPRESSED (filtered by destination rule)"
            else:
                try:
                    ev_copy = dict(adapter_event)
                    ev_copy["name"] = _mapped_event_name(event["name"], cfg.get("event_map"))
                    mapped = get_adapter(dest["type"])(cfg).map(ev_copy)
                    if mapped is None:
                        mapped_str = "SUPPRESSED (consent or required identifier missing)"
                    else:
                        mapped_str = _json.dumps(
                            masking.mask_payload(mapped), indent=2, sort_keys=True
                        )
                except Exception as exc:
                    mapped_str = "Mapping error: {0}".format(exc)
        destination_previews.append({
            "delivery": d,
            "destination_name": (dest or {}).get("name") or d.get("destination_name") or "",
            "mapped_payload": mapped_str,
        })

    return render_template(
        "admin/event_detail.html", event=event,
        payload=_json.dumps(safe_payload, indent=2, sort_keys=True),
        user_agent=masking.mask_user_agent(event.get("user_agent")),
        ip_hash=masking.mask_hash(event.get("client_ip_hash")),
        client_ip_full=client_ip,
        geo_summary=geo_summary,
        match_keys=match_keys,
        deliveries=deliveries,
        destination_previews=destination_previews,
        tenant=_tenant_record(tenant_id))


# ---------------------------------------------------------------------------
# Destinations
# ---------------------------------------------------------------------------


#: Editable non-secret fields per adapter type: (name, label, hint).
_RULE_FIELDS = [
    ("event_filter", "Event filter",
     "optional: allowlist e.g. purchase,checkout or blocklist !page_view"),
    ("event_map", "Event name map (JSON)",
     'optional: e.g. {"signup":"CompleteRegistration"}'),
]

DESTINATION_FIELDS = {
    "meta": [
        ("pixel_id", "Pixel / dataset id", None),
        ("api_version", "API version", "default v20.0"),
        ("test_event_code", "Test event code",
         "from Events Manager > Test Events; leave blank for live data"),
    ] + _RULE_FIELDS,
    "ga4": [
        ("measurement_id", "Measurement id", None),
        ("debug_mode", "DebugView mode", "on streams live events to GA4 DebugView"),
    ] + _RULE_FIELDS,
    "tiktok": [("pixel_code", "Pixel code", None)] + _RULE_FIELDS,
    "klaviyo": [("company_id", "Klaviyo company id", None)] + _RULE_FIELDS,
    "pinterest": [("ad_account_id", "Pinterest ad account id", None)] + _RULE_FIELDS,
    "snap": [("pixel_id", "Snapchat pixel id", None)] + _RULE_FIELDS,
    "linkedin": [("conversion_urn", "Conversion URN",
                  "urn:lla:llaPartnerConversion:...")] + _RULE_FIELDS,
    "google_ads": [
        ("customer_id", "Google Ads customer id", None),
        ("conversion_action", "Conversion action",
         "customers/<id>/conversionActions/<id>"),
    ] + _RULE_FIELDS,
    "server_template": [
        ("endpoint_url", "Endpoint URL",
         "https://your-sgtm-or-webhook.example/collect"),
        ("method", "HTTP method", "POST, PUT, or PATCH (default POST)"),
        ("headers_json", "Custom headers (JSON)",
         'optional JSON object, e.g. {"X-API-Key": "{{secret}}"}'),
        ("payload_template", "JSON payload template",
         "leave blank for full canonical JSON, or use {{event_name}}, {{event_id}}, {{value}}, {{currency}}, {{order_id}}, {{items}}, {{user_data}}"),
        ("consent_signal", "Consent signal gate",
         "optional: ad_user_data or analytics_storage"),
    ] + _RULE_FIELDS,
}

#: Human labels for destination types; the stored type stays the code.
DESTINATION_LABELS = {
    "meta": "Meta (Facebook) Conversions API",
    "ga4": "Google Analytics 4",
    "tiktok": "TikTok Events API",
    "klaviyo": "Klaviyo",
    "pinterest": "Pinterest Conversions API",
    "snap": "Snapchat Conversions API",
    "linkedin": "LinkedIn Conversions API",
    "google_ads": "Google Ads",
    "server_template": "Server template / webhook",
}


#: Secret inputs required per destination type on creation.
DESTINATION_SECRETS = {
    "meta": [("access_token", "Access token")],
    "ga4": [("api_secret", "API secret")],
    "tiktok": [("access_token", "Access token")],
    "klaviyo": [("private_key", "Private API key")],
    "pinterest": [("access_token", "Access token")],
    "snap": [("access_token", "Access token")],
    "linkedin": [("access_token", "Access token")],
    "google_ads": [
        ("client_id", "OAuth client id"),
        ("client_secret", "OAuth client secret"),
        ("refresh_token", "OAuth refresh token"),
        ("developer_token", "Developer token"),
    ],
    "server_template": [
        ("access_token", "Secret / Bearer token (optional, usable as {{secret}} in headers)"),
    ],
}

#: Identifier fields a new destination must carry, per type. Creating an
#: empty destination (the old behaviour for a blank Meta form) only produced
#: dead deliveries, so creation refuses instead of saving a shell.
DESTINATION_REQUIRED = {
    "meta": ["pixel_id"],
    "ga4": ["measurement_id"],
    "tiktok": ["pixel_code"],
    "klaviyo": ["company_id"],
    "pinterest": ["ad_account_id"],
    "snap": ["pixel_id"],
    "linkedin": ["conversion_urn"],
    "google_ads": ["customer_id", "conversion_action"],
    "server_template": ["endpoint_url"],
}

#: Secret fields required on creation. server_template's secret is optional
#: by design (usable as {{secret}} in headers), so it is not listed.
DESTINATION_REQUIRED_SECRETS = {
    dest_type: [key for key, _label in secrets]
    for dest_type, secrets in DESTINATION_SECRETS.items()
    if dest_type != "server_template"
}


def _destination_create_problem(dest_type, config):
    """Return a clear message when a new destination is incomplete."""
    if dest_type not in DESTINATION_FIELDS:
        return ("Unknown destination type {0!r}. Pick one of: {1}.".format(
            dest_type, ", ".join(sorted(DESTINATION_FIELDS))))
    labels = {key: label for key, label, _hint
              in DESTINATION_FIELDS.get(dest_type, [])}
    labels.update({key: label for key, label
                   in DESTINATION_SECRETS.get(dest_type, [])})
    missing = [labels.get(key, key)
               for key in DESTINATION_REQUIRED.get(dest_type, [])
               if not str(config.get(key) or "").strip()]
    missing += [labels.get(key, key)
                for key in DESTINATION_REQUIRED_SECRETS.get(dest_type, [])
                if not str(config.get(key) or "").strip()]
    if missing:
        return ("Destination not added: {0} required for {1}.".format(
            ", ".join(missing), dest_type))
    return None


#: Config keys that identify a destination. A saved config with none of these
#: means the stored value could not be read, not that the user meant to clear it.
_IDENTIFIER_KEYS = ("pixel_id", "measurement_id", "pixel_code", "company_id",
                    "ad_account_id", "conversion_urn", "customer_id",
                    "endpoint_url")


def _validate_server_template_config(tenant_id, config):
    """Validate URL, header JSON, and payload template before saving."""
    from .adapters.server_template import (
        ServerTemplateAdapter,
        _render_json_template,
        _validate_endpoint_url,
    )

    _validate_endpoint_url(config.get("endpoint_url"))
    headers_json = (config.get("headers_json") or "").strip()
    if headers_json:
        parsed_headers = _render_json_template(headers_json, {"secret": "test"})
        if not isinstance(parsed_headers, dict):
            raise ValueError("headers_json must decode to a JSON object")
    sample = _build_test_sample(tenant_id)
    ServerTemplateAdapter(config).map(sample)


def _merge_masked_headers(submitted, stored):
    """Keep stored header values where the form sent the masked placeholder.

    The edit form never renders literal header values (see
    ``masking.mask_headers_json``), so an unchanged field comes back masked.
    Substituting the stored value per header name lets other headers be
    edited in the same submit without wiping the masked ones. A submitted
    value that is only the placeholder (unparseable stored JSON) also keeps
    the stored string whole.
    """
    import json

    placeholder = masking.MASKED_HEADER_VALUE
    if not stored:
        return submitted
    if submitted.strip() == placeholder:
        return stored
    try:
        new_headers = json.loads(submitted)
        old_headers = json.loads(stored) if isinstance(stored, str) else stored
    except (TypeError, ValueError):
        return submitted
    if not isinstance(new_headers, dict) or not isinstance(old_headers, dict):
        return submitted
    merged = {}
    for name, value in new_headers.items():
        if (isinstance(value, str) and placeholder in value
                and name in old_headers):
            # The masked rendering of this header round-tripped unchanged,
            # or the placeholder stands in for the stored literal part.
            if masking.mask_headers_json(
                    json.dumps({name: old_headers[name]})) == \
                    masking.mask_headers_json(json.dumps({name: value})):
                merged[name] = old_headers[name]
                continue
            merged[name] = value.replace(
                placeholder, str(old_headers[name]), 1)
        else:
            merged[name] = value
    return json.dumps(merged)


def _destination_fields(form, existing=None):
    """Build a config dict from the form, keeping an existing credential."""
    mapping = {
        "meta": [("pixel_id", "pixel_id"), ("api_version", "api_version"),
                 ("test_event_code", "test_event_code")],
        "ga4": [("measurement_id", "measurement_id"), ("debug_mode", "debug_mode")],
        "tiktok": [("pixel_code", "pixel_code")],
        "klaviyo": [("company_id", "company_id")],
        "pinterest": [("ad_account_id", "ad_account_id")],
        "snap": [("pixel_id", "pixel_id")],
        "linkedin": [("conversion_urn", "conversion_urn")],
        "google_ads": [("customer_id", "customer_id"),
                       ("conversion_action", "conversion_action")],
        "server_template": [
            ("endpoint_url", "endpoint_url"),
            ("method", "method"),
            ("headers_json", "headers_json"),
            ("payload_template", "payload_template"),
            ("consent_signal", "consent_signal"),
        ],
    }
    _clearable = frozenset([
        "test_event_code", "debug_mode", "headers_json", "payload_template",
        "consent_signal", "api_version",
    ])
    dest_type = form.get("type") or (existing or {}).get("type") or "meta"
    config = dict((existing or {}).get("config") or {})
    for field, key in mapping.get(dest_type, []):
        if field not in form:
            continue
        value = (form.get(field) or "").strip()
        if value:
            if field == "headers_json" and existing:
                value = _merge_masked_headers(
                    value, (existing.get("config") or {}).get("headers_json"))
            config[key] = value
        elif field in _clearable:
            # Clearing optional template/test fields removes them cleanly rather
            # than keeping a stale value after editing.
            config.pop(key, None)

    for rule_key in ("event_filter", "event_map"):
        if rule_key in form:
            value = (form.get(rule_key) or "").strip()
            if value:
                config[rule_key] = value
            else:
                config.pop(rule_key, None)

    for key in ("access_token", "api_secret", "private_key",
                "client_id", "client_secret", "refresh_token",
                "developer_token"):
        value = (form.get(key) or "").strip()
        if value:
            config[key] = value
    return dest_type, config


@bp.route("/destinations")
@login_required
def destinations():
    stores = get_stores()
    user = current_user()
    tenant_id = _tenant_arg(user)
    rows = stores.tenants.list_destinations(tenant_id)
    from .adapters import registered_types

    for row in rows:
        row["shown"], row["redacted"] = masking.mask_config(row["config"])
    show_tenant_col = _annotate_tenant_labels(rows, user, tenant_id)
    return render_template("admin/destinations.html", destinations=rows,
                           show_tenant_col=show_tenant_col,
                           dest_labels=DESTINATION_LABELS,
                           tenant=_tenant_record(tenant_id),
                           tenants=stores.tenants.list_tenants() if is_super(user) else [],
                           adapter_types=registered_types(),
                           dest_fields=DESTINATION_FIELDS,
                           dest_secrets=DESTINATION_SECRETS)


@bp.route("/destinations/new", methods=["POST"])
@login_required
@write_required
def destination_new():
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.destinations",
            tenant=_context_tenant_id(current_user())))
    user = current_user()
    tenant_id = _form_tenant(user)
    if tenant_id is None:
        flash("Pick a tenant first.", "warning")
        return redirect(url_for("admin.destinations"))
    dest_type, config = _destination_fields(request.form)
    problem = _destination_create_problem(dest_type, config)
    if problem:
        flash(problem, "error")
        return redirect(url_for("admin.destinations", tenant=tenant_id))
    if dest_type == "server_template":
        try:
            _validate_server_template_config(tenant_id, config)
        except Exception as exc:
            flash("Invalid server template: {0}".format(exc), "error")
            return redirect(url_for("admin.destinations", tenant=tenant_id))
    try:
        get_stores().tenants.save_destination(
            tenant_id, dest_type,
            (request.form.get("name") or "").strip() or "live", config)
    except Exception as exc:
        msg = str(exc)
        if "Duplicate" in msg or "1062" in msg:
            flash("A {0} destination with that name already exists for "
                  "this tenant. Pick another name.".format(dest_type), "error")
        else:
            flash("Could not add destination: {0}".format(exc), "error")
        return redirect(url_for("admin.destinations", tenant=tenant_id))
    audit("destination.create", "destination", None, dest_type, tenant_id=tenant_id)
    flash("Destination added.", "success")
    return redirect(url_for("admin.destinations", tenant=tenant_id))


@bp.route("/destinations/<int:destination_id>", methods=["GET"])
@login_required
def destination_form(destination_id):
    stores = get_stores()
    user = current_user()
    tenant_id = _tenant_arg(user)
    row = stores.tenants.get_destination(destination_id, tenant_id)
    if row is None:
        flash("That destination does not exist for this tenant.", "warning")
        return redirect(url_for("admin.destinations", tenant=tenant_id))
    row["shown"], row["redacted"] = masking.mask_config(row["config"])
    return render_template("admin/destination_form.html", dest=row, error=None,
                           dest_labels=DESTINATION_LABELS,
                           fields=DESTINATION_FIELDS.get(row["type"], []),
                           secret_fields=DESTINATION_SECRETS.get(row["type"], []),
                           tenant=_tenant_record(tenant_id))


@bp.route("/destinations/<int:destination_id>", methods=["POST"])
@login_required
@write_required
def destination_save(destination_id):
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.destinations",
            tenant=_context_tenant_id(current_user())))
    stores = get_stores()
    user = current_user()
    tenant_id = _form_tenant(user)
    existing = stores.tenants.get_destination(destination_id, tenant_id)
    if existing is None:
        flash("That destination does not exist for this tenant.", "warning")
        return redirect(url_for("admin.destinations", tenant=tenant_id))
    # A super acting from the global list picked no tenant; the row knows.
    audit_tenant = tenant_id if tenant_id is not None else existing.get("tenant_id")

    dest_type, config = _destination_fields(request.form, existing)
    if dest_type == "server_template":
        try:
            _validate_server_template_config(tenant_id, config)
        except Exception as exc:
            flash("Invalid server template: {0}".format(exc), "error")
            return redirect(url_for("admin.destination_form",
                                    destination_id=destination_id,
                                    tenant=tenant_id))

    # Guard against a silent wipe: if the form posted no identifiers at all,
    # the config that was read must have been empty. That happens when the row
    # cannot be decrypted - typically a worker holding a different
    # PYTRACKING_SECRET_KEY - and saving would overwrite the real config with
    # nothing.
    if not any(k in config for k in _IDENTIFIER_KEYS):
        flash("Refusing to save: no identifiers were read from the stored "
              "config, so the existing value could not be decrypted. "
              "PYTRACKING_SECRET_KEY is probably not the key that encrypted "
              "this row.", "error")
        audit("destination.update_blocked", "destination", destination_id,
              "config unreadable", tenant_id=audit_tenant)
        return redirect(url_for("admin.destinations", tenant=tenant_id))

    try:
        saved_id = stores.tenants.save_destination(
            tenant_id, dest_type, request.form.get("name") or existing["name"],
            config, destination_id=destination_id)
    except Exception as exc:
        flash("Save failed: {0}: {1}".format(type(exc).__name__, exc), "error")
        audit("destination.update_failed", "destination", destination_id,
              "{0}: {1}".format(type(exc).__name__, exc), tenant_id=audit_tenant)
        return redirect(url_for("admin.destination_form",
                                destination_id=destination_id,
                                tenant=tenant_id))

    if not saved_id:
        flash("Save matched no row — the destination may belong to another "
              "tenant.", "error")
        return redirect(url_for("admin.destinations", tenant=tenant_id))

    # Read it back: if the write silently did nothing (a stale cache, a
    # truncated column), saying "saved" would be a lie and the operator would
    # be left wondering why the list still shows the old value.
    fresh = stores.tenants.get_destination(destination_id, tenant_id)
    expected = config.get("test_event_code")
    actual = (fresh or {}).get("config", {}).get("test_event_code")
    if expected != actual:
        flash("Saved, but reading it back shows test_event_code={0!r} instead "
              "of {1!r}. Check PYTRACKING_SECRET_KEY matches the key that "
              "encrypted this row.".format(actual, expected), "error")
        audit("destination.verify_failed", "destination", destination_id,
              "wanted {0!r} got {1!r}".format(expected, actual),
              tenant_id=audit_tenant)
        return redirect(url_for("admin.destinations", tenant=tenant_id))

    audit("destination.update", "destination", destination_id, dest_type,
          tenant_id=audit_tenant)
    flash("Destination saved.", "success")
    return redirect(url_for("admin.destinations", tenant=tenant_id))


@bp.route("/destinations/<int:destination_id>/toggle", methods=["POST"])
@login_required
@write_required
def destination_toggle(destination_id):
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.destinations",
            tenant=_context_tenant_id(current_user())))
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    existing = stores.tenants.get_destination(destination_id, tenant_id)
    if existing is None:
        flash("That destination does not exist for this tenant.", "warning")
    else:
        now_active = not existing["active"]
        stores.tenants.set_destination_active(
            destination_id, tenant_id, now_active)
        audit("destination.toggle", "destination", destination_id,
              "active={0}".format(now_active),
              tenant_id=tenant_id if tenant_id is not None
              else existing.get("tenant_id"))
        if now_active:
            flash("Destination {0} ({1}) enabled. Events will be sent "
                  "there again.".format(existing["name"], existing["type"]),
                  "success")
        else:
            flash("Destination {0} ({1}) paused. Events will not be sent "
                  "there until you enable it.".format(
                      existing["name"], existing["type"]), "success")
    return redirect(url_for("admin.destinations", tenant=tenant_id))


@bp.route("/destinations/<int:destination_id>/delete", methods=["POST"])
@login_required
@write_required
def destination_delete(destination_id):
    """Delete a destination (and, by FK cascade, its delivery history)."""
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.destinations",
            tenant=_context_tenant_id(current_user())))
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    existing = stores.tenants.get_destination(destination_id, tenant_id)
    if existing is None:
        flash("That destination does not exist for this tenant.", "warning")
        return redirect(url_for("admin.destinations", tenant=tenant_id))
    audit_tenant = tenant_id if tenant_id is not None else existing.get("tenant_id")
    deleted = stores.tenants.delete_destination(destination_id, tenant_id)
    if not deleted:
        flash("That destination does not exist for this tenant.", "warning")
        return redirect(url_for("admin.destinations", tenant=tenant_id))
    audit("destination.delete", "destination", destination_id,
          "{0} {1}".format(existing["type"], existing["name"]),
          tenant_id=audit_tenant)
    flash("Destination {0} ({1}) deleted.".format(
        existing["name"], existing["type"]), "success")
    return redirect(url_for("admin.destinations", tenant=tenant_id))


def _build_test_sample(tenant_id, event_name="page_view",
                       url="https://example.invalid/test",
                       client_ip="203.0.113.9"):
    """Build a valid synthetic event carrying match keys for all adapters."""
    import hashlib
    import time as _time

    placeholder_email = hashlib.sha256(b"admin-test@example.invalid").hexdigest()
    now = int(_time.time())
    return {
        "row_id": 0,
        "tenant_id": tenant_id,
        "event_id": "test-" + auth.new_csrf_token()[:12],
        "name": event_name,
        "received_at": None,
        "received_at_unix": now,
        "payload": {
            "event_time": now,
            "user_data": {
                "em": placeholder_email,
                "fbp": "fb.1.{0}.123456789".format(now),
                "gclid": "test-gclid-123",
                "client_id": "pttest1234567890",
                "client_user_agent": "pytracking-admin-test/1.0",
                "country": "us",
            },
            "custom_data": {"value": 1.0, "currency": "USD", "test": True},
            "source": {"url": url},
        },
        "user_agent": "pytracking-admin-test/1.0",
        "source_origin": "admin-test",
        "consent_state": 1,
        # RFC 5737 documentation IP so IP-forwarding paths are exercised safely.
        "client_ip": client_ip,
        "consent_signals": {},
    }


@bp.route("/destinations/<int:destination_id>/test", methods=["POST"])
@login_required
@write_required
def destination_test(destination_id):
    """Send one synthetic event to a destination, synchronously.

    Deliberately does not touch the delivery queue: the result is reported to
    the admin straight away and nothing is retried.
    """
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.destinations",
            tenant=_context_tenant_id(current_user())))
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    row = stores.tenants.get_destination(destination_id, tenant_id)
    if row is None:
        flash("That destination does not exist for this tenant.", "warning")
        return redirect(url_for("admin.destinations", tenant=tenant_id))
    if not row.get("active"):
        flash("Destination {0} ({1}) is paused. Enable it before sending "
              "a test event.".format(row["name"], row["type"]), "warning")
        return redirect(url_for("admin.destinations", tenant=tenant_id))

    from .adapters import get_adapter
    from .adapters.base import SUCCESS, SUPPRESSED

    sample = _build_test_sample(tenant_id)
    sample["client_ip"] = "203.0.113.9"
    try:
        adapter_class = get_adapter(row["type"])
        adapter = adapter_class(row["config"])
        status_code, body, verdict = adapter.deliver(sample)
    except Exception as exc:
        flash("Test failed: {0}: {1}".format(type(exc).__name__, exc), "error")
        audit("destination.test", "destination", destination_id,
              "transport error", tenant_id=tenant_id if tenant_id is not None else row.get("tenant_id"))
        return redirect(url_for("admin.destinations", tenant=tenant_id))

    if verdict == SUCCESS:
        used = (row["config"] or {}).get("test_event_code")
        flash("Test event accepted by {0} (HTTP {1}){2}.".format(
            row["type"], status_code,
            " — sent with test_event_code {0}; it should appear under Test "
            "Events within a minute".format(used) if used else
            " — no test_event_code set, so it went to live data"), "success")
    elif verdict == SUPPRESSED:
        flash("Test event was suppressed by {0} (missing required click/consent parameter).".format(
            row["type"]), "warning")
    else:
        flash("Test event returned {0} (HTTP {1}): {2}".format(
            verdict, status_code, _provider_message(body)), "error")
    audit("destination.test", "destination", destination_id,
          "{0} http={1}".format(verdict, status_code), tenant_id=tenant_id if tenant_id is not None else row.get("tenant_id"))
    return redirect(url_for("admin.destinations", tenant=tenant_id))


def _provider_message(body, limit=400):
    """Pull the useful sentence out of a provider error body.

    Meta and TikTok both nest the reason under ``error``/``message``; printing
    raw JSON buries it. Falls back to the trimmed body when the shape is
    unexpected.
    """
    import json as _json

    text = body or ""
    try:
        parsed = _json.loads(text)
    except (TypeError, ValueError):
        return text[:limit]
    if not isinstance(parsed, dict):
        return text[:limit]
    error = parsed.get("error")
    if isinstance(error, dict):
        parts = [error.get("message")]
        if error.get("error_user_title"):
            parts.append(error["error_user_title"])
        if error.get("error_user_msg"):
            parts.append(error["error_user_msg"])
        if error.get("code") is not None:
            parts.append("code {0}".format(error["code"]))
        joined = " — ".join(str(p) for p in parts if p)
        if joined:
            return joined[:limit]
    if isinstance(parsed.get("message"), str):
        return parsed["message"][:limit]
    return text[:limit]


# ---------------------------------------------------------------------------
# Deliveries
# ---------------------------------------------------------------------------


@bp.route("/deliveries")
@login_required
def deliveries():
    stores = get_stores()
    tenant_id = _tenant_arg(current_user())
    status = request.args.get("status") or None
    if status not in (None, "pending", "delivered", "dead", "suppressed"):
        status = None
    rows = stores.tenants.list_deliveries(tenant_id, status=status, limit=100)
    counts = stores.tenants.delivery_counts(tenant_id)
    view_total = counts.get(status, 0) if status else sum(counts.values())
    show_tenant_col = _annotate_tenant_labels(
        rows, current_user(), tenant_id)
    return render_template("admin/deliveries.html", deliveries=rows,
                           counts=counts, selected=status or "all",
                           view_total=view_total,
                           truncated=view_total > len(rows),
                           show_tenant_col=show_tenant_col,
                           tenant=_tenant_record(tenant_id))


@bp.route("/deliveries/requeue-all", methods=["POST"])
@login_required
@write_required
def delivery_requeue_all():
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.deliveries",
            tenant=_context_tenant_id(current_user())))
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    requeue_all = getattr(stores.tenants, "requeue_all_dead", None)
    count = requeue_all(tenant_id) if requeue_all is not None else 0
    audit("delivery.requeue_all", "delivery", None,
          "count={0}".format(count), tenant_id=tenant_id)
    flash("Requeued {0} dead delivery(ies).".format(count),
          "success" if count else "warning")
    return redirect(url_for("admin.deliveries", tenant=tenant_id))


@bp.route("/deliveries/flush", methods=["POST"])
@login_required
@write_required
def delivery_flush():
    """Run one synchronous forwarder pass over pending deliveries now."""
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.deliveries",
            tenant=_context_tenant_id(current_user())))
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    from .forwarder import Forwarder
    from .store import MySQLStore

    # Tenant-scoped: a tenant admin (or a super who picked a tenant) only
    # flushes that tenant's queue. Only a super with no tenant picked
    # flushes globally, and the counts then describe the whole queue.
    forwarder = Forwarder(MySQLStore(stores.connection), batch=50)
    if tenant_id is not None:
        summary = forwarder.run_once(tenant_id=tenant_id)
    else:
        summary = forwarder.run_once()
    audit("delivery.flush", "delivery", None,
          "delivered={0} retried={1} dead={2}".format(
              summary.get("delivered", 0),
              summary.get("retried", 0),
              summary.get("dead", 0)),
          tenant_id=tenant_id)
    flash("Flush complete: {0} delivered, {1} retried, {2} dead, {3} suppressed.".format(
        summary.get("delivered", 0),
        summary.get("retried", 0),
        summary.get("dead", 0),
        summary.get("suppressed", 0),
    ), "success" if summary.get("delivered", 0) or not summary.get("dead", 0) else "warning")
    return redirect(url_for("admin.deliveries", tenant=tenant_id))


@bp.route("/deliveries/<int:delivery_id>/requeue", methods=["POST"])
@login_required
@write_required
def delivery_requeue(delivery_id):
    if not require_csrf():
        if request.headers.get("HX-Request"):
            return '<tr><td colspan="8" class="empty">Session expired.</td></tr>', 409
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.deliveries",
            tenant=_context_tenant_id(current_user())))
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    changed = stores.tenants.requeue_delivery(delivery_id, tenant_id)
    audit("delivery.requeue" if changed else "delivery.requeue_denied",
          "delivery", delivery_id, tenant_id=tenant_id)
    if request.headers.get("HX-Request"):
        rows = [r for r in stores.tenants.list_deliveries(tenant_id, limit=100)
                if r["id"] == delivery_id]
        show_tenant_col = _annotate_tenant_labels(
            rows, current_user(), tenant_id)
        return render_template("admin/_delivery_row.html",
                               d=rows[0] if rows else None,
                               show_tenant_col=show_tenant_col), 200
    flash("Delivery requeued." if changed else "That delivery was not found.",
          "success" if changed else "warning")
    return redirect(url_for("admin.deliveries", tenant=tenant_id))


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@bp.route("/settings")
@login_required
def settings():
    stores = get_stores()
    user = current_user()
    tenant_id = _tenant_arg(user)
    if tenant_id is None:
        # Keys/origins are per-tenant; show a picker in place rather than
        # bouncing a super admin who chose All tenants to the overview.
        return render_template(
            "admin/settings_picker.html",
            tenants=_list_tenants_cached(), tenant=None)
    keys = stores.tenants.list_keys(tenant_id)
    for key in keys:
        key["masked"] = masking.mask_key(key["write_key"])
    from . import webhooks

    # Tray entries are tenant-scoped: a key created or revealed for one
    # tenant must never render on another tenant's settings page, and a
    # read-only viewer never sees tray secrets at all. Legacy unscoped
    # entries (no tenant recorded) cannot be proven to belong here, so
    # they are dropped rather than shown.
    session.pop("new_key", None)
    session.pop("new_key_kind", None)
    session.pop("new_key_secret", None)
    session.pop("revealed_existing", None)
    tray = [item for item in (session.get("new_keys") or [])
            if item.get("tenant_id") is not None]
    if tray != list(session.get("new_keys") or []):
        session["new_keys"] = tray
    new_keys = [item for item in tray
                if item.get("tenant_id") == tenant_id] if can_write(user) else []

    return render_template(
        "admin/settings.html", keys=keys,
        origins=stores.tenants.list_origins(tenant_id),
        new_keys=new_keys,
        webhook_providers=webhooks.SUPPORTED_PROVIDERS,
        tenant=_tenant_record(tenant_id))


def _push_key_tray(entry):
    """Append *entry* to the session's visible key tray without dropping prior keys.

    Every entry carries ``tenant_id`` and ``slug`` so the settings screen
    renders it only for that tenant and labels whose key it is.
    """
    tray = [item for item in (session.get("new_keys") or []) if item.get("key") != entry.get("key")]
    tray.append(entry)
    session["new_keys"] = tray[-6:]


def _tray_entry(tenant_id, slug, key, kind, secret=None, revealed=False):
    return {"key": key, "kind": kind, "secret": secret,
            "revealed": revealed, "tenant_id": tenant_id, "slug": slug}


def _tenant_slug(stores, tenant_id):
    record = None
    get_tenant = getattr(stores.tenants, "get_tenant", None)
    if get_tenant is not None and tenant_id is not None:
        record = get_tenant(tenant_id)
    return record.get("slug") if record else None


def _create_key(stores, tenant_id, kind, slug=None):
    """Create one browser/server key and put it in the scoped tray."""
    import secrets

    # A server key authenticates by HMAC instead of an Origin header, so it
    # needs a second secret that the caller signs with.
    kind = "server" if kind == "server" else "browser"
    write_key = ("wk_" if kind == "browser" else "sk_") + secrets.token_hex(16)
    server_secret = secrets.token_hex(32) if kind == "server" else None
    stores.tenants.add_key(tenant_id, write_key, kind=kind,
                           server_secret=server_secret)
    _push_key_tray(_tray_entry(tenant_id, slug, write_key, kind,
                               secret=server_secret))
    return write_key


def _create_key_pair(stores, tenant_id, slug=None):
    """Create the browser+server pair a new store needs, tray-scoped."""
    _create_key(stores, tenant_id, "browser", slug=slug)
    _create_key(stores, tenant_id, "server", slug=slug)


@bp.route("/settings/keys", methods=["POST"])
@login_required
@write_required
def key_new():
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.settings",
            tenant=_context_tenant_id(current_user())) + "#keys")
    tenant_id = _form_tenant(current_user())
    if tenant_id is None:
        flash("Pick a tenant first.", "warning")
        return redirect(url_for("admin.settings"))
    req_kind = (request.form.get("kind") or "browser").strip().lower()
    stores = get_stores()
    slug = _tenant_slug(stores, tenant_id)

    if req_kind == "pair":
        _create_key_pair(stores, tenant_id, slug=slug)
        audit("key.create", "tenant_key", None, "browser+server pair",
              tenant_id=tenant_id)
        return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#keys")

    kind = "server" if req_kind == "server" else "browser"
    _create_key(stores, tenant_id, kind, slug=slug)
    audit("key.create", "tenant_key", None,
          "{0} key".format(kind), tenant_id=tenant_id)
    return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#keys")


@bp.route("/settings/keys/<int:key_id>/toggle", methods=["POST"])
@login_required
@write_required
def key_toggle(key_id):
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.settings",
            tenant=_context_tenant_id(current_user())) + "#keys")
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    rows = [k for k in stores.tenants.list_keys(tenant_id) if k["id"] == key_id] \
        if tenant_id is not None else []
    if not rows:
        flash("That key was not found for this tenant.", "warning")
    else:
        now_active = not rows[0]["active"]
        stores.tenants.set_key_active(key_id, tenant_id, now_active)
        audit("key.toggle", "tenant_key", key_id,
              "active={0}".format(now_active), tenant_id=tenant_id)
        masked = masking.mask_key(rows[0]["write_key"])
        if now_active:
            flash("Key {0} enabled. Sites and webhooks using it can "
                  "authenticate again.".format(masked), "success")
        else:
            flash("Key {0} disabled. Sites and webhooks using it will "
                  "stop authenticating until you enable it.".format(masked),
                  "success")
    return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#keys")


@bp.route("/settings/keys/<int:key_id>/reveal", methods=["POST"])
@login_required
@write_required
def key_reveal(key_id):
    """Reveal a key's ``wk_``/``sk_`` identifier in the banner tray for copying."""
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.settings",
            tenant=_context_tenant_id(current_user())) + "#keys")
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    rows = [k for k in stores.tenants.list_keys(tenant_id) if k["id"] == key_id]
    if not rows:
        flash("Key not found.", "warning")
        return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#keys")
    _push_key_tray(_tray_entry(
        tenant_id, _tenant_slug(stores, tenant_id), rows[0]["write_key"],
        rows[0].get("kind") or "browser", revealed=True))
    audit("key.reveal", "tenant_key", key_id, tenant_id=tenant_id)
    return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#keys")


@bp.route("/settings/keys/dismiss", methods=["POST"])
@login_required
def key_dismiss():
    """Clear this tenant's tray entries; other tenants' keys stay pending."""
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.settings",
            tenant=_context_tenant_id(current_user())) + "#keys")
    tenant_id = _form_tenant(current_user())
    if tenant_id is None:
        session.pop("new_keys", None)
    else:
        session["new_keys"] = [
            item for item in (session.get("new_keys") or [])
            if item.get("tenant_id") not in (None, tenant_id)]
    session.pop("new_key", None)
    session.pop("new_key_kind", None)
    session.pop("new_key_secret", None)
    session.pop("revealed_existing", None)
    return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#keys")


@bp.route("/settings/keys/<int:key_id>/delete", methods=["POST"])
@login_required
@write_required
def key_delete(key_id):
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.settings",
            tenant=_context_tenant_id(current_user())) + "#keys")
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    if tenant_id is None:
        flash("Pick a tenant first.", "warning")
        return redirect(url_for("admin.settings"))
    deleted = stores.tenants.delete_key(key_id, tenant_id)
    audit("key.delete" if deleted else "key.delete_denied", "tenant_key",
          key_id, tenant_id=tenant_id)
    flash("Key deleted." if deleted else "Key not found.",
          "success" if deleted else "warning")
    return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#keys")


@bp.route("/settings/woocommerce-plugin.php")
@login_required
def download_woocommerce_plugin():
    """Serve the ready-to-install WooCommerce plugin file from the admin UI."""
    from flask import Response

    plugin_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "integrations", "woocommerce", "pytracking-woocommerce.php",
    )
    with open(plugin_path, "r", encoding="utf-8") as handle:
        content = handle.read()
    return Response(
        content,
        mimetype="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": "attachment; filename=pytracking-woocommerce.php"
        },
    )


@bp.route("/settings/gtm-container.json")
@login_required
def download_gtm_container():
    """Export a starter Google Tag Manager Web container JSON for pytracking."""
    import json
    from datetime import datetime, timezone
    from flask import Response

    dlv_vars = [
        ("1", "DLV - pt_event_id", "pt_event_id"),
        ("2", "DLV - pt_ga4_event", "pt_ga4_event"),
        ("3", "DLV - ecommerce", "ecommerce"),
        ("4", "DLV - ecommerce.value", "ecommerce.value"),
        ("5", "DLV - ecommerce.currency", "ecommerce.currency"),
        ("6", "DLV - ecommerce.transaction_id", "ecommerce.transaction_id"),
        ("7", "DLV - ecommerce.items", "ecommerce.items"),
        ("8", "DLV - pt_value", "pt_value"),
        ("9", "DLV - pt_currency", "pt_currency"),
        ("16", "DLV - pt_transaction_id", "pt_transaction_id"),
        ("17", "DLV - pt_items", "pt_items"),
    ]
    custom_events = [
        ("10", "CE - pt_page_view", "pt_page_view"),
        ("11", "CE - pt_view_item", "pt_view_item"),
        ("12", "CE - pt_add_to_cart", "pt_add_to_cart"),
        ("13", "CE - pt_begin_checkout", "pt_begin_checkout"),
        ("15", "CE - pt_checkout", "pt_checkout"),
        ("14", "CE - pt_purchase", "pt_purchase"),
    ]

    container = {
        "exportFormatVersion": 2,
        "exportTime": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "containerVersion": {
            "path": "accounts/0/containers/0/versions/0",
            "accountId": "0",
            "containerId": "0",
            "containerVersionId": "0",
            "container": {
                "path": "accounts/0/containers/0",
                "accountId": "0",
                "containerId": "0",
                "name": "pytracking WooCommerce Web Container",
                "usageContext": ["WEB"],
            },
            "builtInVariable": [
                {"accountId": "0", "containerId": "0", "type": "PAGE_URL", "name": "Page URL"},
                {"accountId": "0", "containerId": "0", "type": "PAGE_PATH", "name": "Page Path"},
                {"accountId": "0", "containerId": "0", "type": "REFERRER", "name": "Referrer"},
                {"accountId": "0", "containerId": "0", "type": "EVENT", "name": "Event"},
            ],
            "variable": [
                {
                    "accountId": "0",
                    "containerId": "0",
                    "variableId": vid,
                    "name": vname,
                    "type": "v",
                    "parameter": [
                        {"type": "INTEGER", "key": "dataLayerVersion", "value": "2"},
                        {"type": "BOOLEAN", "key": "setDefaultValue", "value": "false"},
                        {"type": "TEMPLATE", "key": "name", "value": dl_name},
                    ],
                }
                for vid, vname, dl_name in dlv_vars
            ],
            "trigger": [
                {
                    "accountId": "0",
                    "containerId": "0",
                    "triggerId": tid,
                    "name": tname,
                    "type": "CUSTOM_EVENT",
                    "customEventFilter": [
                        {
                            "type": "EQUALS",
                            "parameter": [
                                {"type": "TEMPLATE", "key": "arg0", "value": "{{_event}}"},
                                {"type": "TEMPLATE", "key": "arg1", "value": ev_name},
                            ],
                        }
                    ],
                }
                for tid, tname, ev_name in custom_events
            ],
            "tag": [
                {
                    "accountId": "0", "containerId": "0", "tagId": "100",
                    "name": "GA4 Configuration - replace G-XXXX",
                    "type": "gaawc",
                    "parameter": [
                        {"type": "TEMPLATE", "key": "measurementId", "value": "G-XXXX"},
                        {"type": "BOOLEAN", "key": "sendPageView", "value": "false"},
                    ],
                    "firingTriggerId": ["10"],
                },
            ] + [
                {
                    "accountId": "0", "containerId": "0",
                    "tagId": str(101 + i),
                    "name": "GA4 Event - " + ev_name.replace("pt_", ""),
                    "type": "gaawe",
                    "parameter": [
                        {"type": "TEMPLATE", "key": "measurementIdOverride", "value": "G-XXXX"},
                        {"type": "TEMPLATE", "key": "eventName", "value": ev_name.replace("pt_", "")},
                        {"type": "BOOLEAN", "key": "sendEcommerceData", "value": "true"},
                        {"type": "TEMPLATE", "key": "ecommerceDataSource", "value": "dataLayer"},
                    ],
                    "firingTriggerId": [tid],
                }
                for i, (tid, _tname, ev_name) in enumerate(custom_events)
                if ev_name != "pt_checkout"
            ],
        },
    }
    return Response(
        json.dumps(container, indent=2),
        mimetype="application/json; charset=utf-8",
        headers={
            "Content-Disposition": "attachment; filename=pytracking-gtm-container.json"
        },
    )


@bp.route("/settings/origins", methods=["POST"])
@login_required
@write_required
def origin_new():
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.settings",
            tenant=_context_tenant_id(current_user())) + "#origins")
    tenant_id = _form_tenant(current_user())
    if tenant_id is None:
        flash("Pick a tenant first.", "warning")
        return redirect(url_for("admin.settings"))
    origin = (request.form.get("origin") or "").strip()
    if not _valid_origin(origin):
        flash("Use an exact origin like https://shop.example.com — no trailing slash.",
              "error")
        return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#origins")
    added = get_stores().tenants.add_origin(tenant_id, origin)
    audit("origin.add" if added else "origin.duplicate", "tenant_origin",
          None, origin, tenant_id=tenant_id)
    flash("Origin added." if added else "That origin is already allowed.",
          "success" if added else "warning")
    return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#origins")


@bp.route("/settings/origins/<int:origin_id>/delete", methods=["POST"])
@login_required
@write_required
def origin_delete(origin_id):
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for(
            "admin.settings",
            tenant=_context_tenant_id(current_user())) + "#origins")
    stores = get_stores()
    tenant_id = _form_tenant(current_user())
    existing = None
    if tenant_id is not None:
        for row in stores.tenants.list_origins(tenant_id):
            if row["id"] == origin_id:
                existing = row
                break
    deleted = stores.tenants.delete_origin(origin_id, tenant_id) \
        if tenant_id is not None else False
    audit("origin.delete" if deleted else "origin.delete_denied",
          "tenant_origin", origin_id,
          existing["origin"] if existing else None, tenant_id=tenant_id)
    if deleted:
        flash("Origin {0} removed. Browser events from that origin will "
              "be rejected.".format(
                  existing["origin"] if existing else origin_id), "success")
    else:
        flash("That origin was not found for this tenant.", "warning")
    return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#origins")


# ---------------------------------------------------------------------------
# Tenants (super admin provisioning) and users
# ---------------------------------------------------------------------------


@bp.route("/tenants")
@super_required
def tenants():
    """Super-only tenant list: counts, rename, enable/disable, create."""
    stores = get_stores()
    return render_template(
        "admin/tenants.html", tenants=stores.tenants.list_tenants(),
        tenant=_tenant_record(_context_tenant_id(current_user())))


@bp.route("/tenants", methods=["POST"])
@super_required
def tenant_new():
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for("admin.tenants"))
    stores = get_stores()
    name = (request.form.get("name") or "").strip()[:255]
    slug = (request.form.get("slug") or "").strip().lower()
    origin = (request.form.get("origin") or "").strip()
    if not name:
        flash("Enter a tenant name.", "error")
        return redirect(url_for("admin.tenants"))
    problem = _slug_problem(slug)
    if problem:
        flash(problem, "error")
        return redirect(url_for("admin.tenants"))
    if origin and not _valid_origin(origin):
        flash("Use an exact origin like https://shop.example.com — no trailing slash.",
              "error")
        return redirect(url_for("admin.tenants"))
    get_by_slug = getattr(stores.tenants, "get_tenant_by_slug", None)
    if get_by_slug is not None and get_by_slug(slug) is not None:
        flash("Slug {0!r} is already taken. Pick another.".format(slug), "error")
        return redirect(url_for("admin.tenants"))
    try:
        tenant_id = stores.tenants.create_tenant(name, slug)
    except Exception as exc:
        msg = str(exc)
        if "Duplicate" in msg or "1062" in msg:
            flash("Slug {0!r} is already taken. Pick another.".format(slug),
                  "error")
        else:
            flash("Could not create tenant: {0}".format(exc), "error")
        return redirect(url_for("admin.tenants"))
    audit("tenant.create", "tenant", tenant_id, slug, tenant_id=tenant_id)
    if origin:
        stores.tenants.add_origin(tenant_id, origin)
    try:
        _create_key_pair(stores, tenant_id, slug=slug)
    except Exception as exc:
        flash("Tenant {0} created, but key creation failed: {1}. "
              "Create a key pair below.".format(slug, exc), "error")
        return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#keys")
    audit("key.create", "tenant_key", None, "browser+server pair (provisioning)",
          tenant_id=tenant_id)
    flash("Tenant {0} ({1}) created. Copy its keys below — the signing "
          "secret is shown once.".format(name, slug), "success")
    return redirect(url_for("admin.settings", tenant=tenant_id)
                        + "#keys")


@bp.route("/tenants/<int:tenant_id>/rename", methods=["POST"])
@super_required
def tenant_rename(tenant_id):
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for("admin.tenants"))
    stores = get_stores()
    record = stores.tenants.get_tenant(tenant_id)
    if record is None:
        flash("That tenant does not exist.", "warning")
        return redirect(url_for("admin.tenants"))
    name = (request.form.get("name") or "").strip()[:255]
    if not name:
        flash("Enter a tenant name.", "error")
        return redirect(url_for("admin.tenants"))
    stores.tenants.rename_tenant(tenant_id, name)
    audit("tenant.rename", "tenant", tenant_id,
          "{0!r} -> {1!r}".format(record.get("name"), name),
          tenant_id=tenant_id)
    flash("Tenant renamed to {0}.".format(name), "success")
    return redirect(url_for("admin.tenants"))


@bp.route("/tenants/<int:tenant_id>/status", methods=["POST"])
@super_required
def tenant_status(tenant_id):
    """Disable/enable a tenant. No delete route exists by design."""
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for("admin.tenants"))
    stores = get_stores()
    record = stores.tenants.get_tenant(tenant_id)
    if record is None:
        flash("That tenant does not exist.", "warning")
        return redirect(url_for("admin.tenants"))
    status = (request.form.get("status") or "").strip().lower()
    if status not in ("active", "disabled"):
        # A bare toggle post flips the current status.
        status = "disabled" if record.get("status") == "active" else "active"
    stores.tenants.set_tenant_status(tenant_id, status)
    audit("tenant.status", "tenant", tenant_id, status, tenant_id=tenant_id)
    flash("Tenant {0} {1}.".format(
        record.get("slug"),
        "disabled — its users lose access and its events are rejected"
        if status == "disabled" else "enabled"), "success")
    return redirect(url_for("admin.tenants"))


#: Roles a tenant admin may grant; a super admin may also grant super_admin.
_TENANT_ROLES = ("tenant_admin", "viewer")


def _users_scope(user):
    """Tenant whose users this request manages, or None for super users.

    A tenant admin is pinned to their own tenant. A super admin picks a
    tenant with ?tenant=/form tenant; with none picked they manage the
    super-admin accounts themselves.
    """
    if is_super(user):
        if request.method == "POST":
            return _form_tenant(user)
        return _tenant_arg(user)
    return user["tenant_id"]


def _managed_user(user, user_id):
    """Return the target user when *user* may manage them, else None."""
    target = get_stores().admin.find_user(user_id)
    if target is None:
        return None
    if is_super(user):
        return target
    if target.get("tenant_id") != user["tenant_id"] \
            or target.get("role") == "super_admin":
        return None
    return target


def _users_redirect(tenant_id):
    return redirect(url_for("admin.users", tenant=tenant_id))


@bp.route("/users")
@login_required
@write_required
def users():
    """User management: tenant admins their tenant, supers any tenant
    (or, with no tenant picked, the super-admin accounts)."""
    stores = get_stores()
    user = current_user()
    tenant_id = _users_scope(user)
    if is_super(user) and tenant_id is None:
        rows = [row for row in stores.admin.list_users(None)
                if row.get("role") == "super_admin"]
    else:
        rows = stores.admin.list_users(tenant_id)
    return render_template(
        "admin/users.html", users=rows, tenant=_tenant_record(tenant_id),
        tenants=stores.tenants.list_tenants() if is_super(user) else [])


@bp.route("/users", methods=["POST"])
@login_required
@write_required
def user_new():
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for("admin.users"))
    stores = get_stores()
    user = current_user()
    tenant_id = _users_scope(user)
    email = (request.form.get("email") or "").strip().lower()
    username = (request.form.get("username") or "").strip().lower()
    name = (request.form.get("name") or "").strip()[:120]
    role = (request.form.get("role") or "viewer").strip().lower()
    password = request.form.get("password") or ""
    confirm = request.form.get("password_confirm") or ""

    allowed = _TENANT_ROLES + (("super_admin",) if is_super(user) else ())
    if role not in allowed:
        flash("You cannot create a user with role {0!r}.".format(role), "error")
        return _users_redirect(tenant_id)
    # Super admins are global; tenant roles need a tenant to belong to.
    target_tenant = None if role == "super_admin" else tenant_id
    if role != "super_admin" and target_tenant is None:
        flash("Pick a tenant first, then add its users.", "warning")
        return _users_redirect(tenant_id)
    if not email or "@" not in email:
        flash("Enter a valid email address.", "error")
        return _users_redirect(tenant_id)
    problem = _username_problem(username) or auth.password_problem(password)
    if problem:
        flash(problem, "error")
        return _users_redirect(tenant_id)
    if password != confirm:
        flash("The two passwords do not match.", "error")
        return _users_redirect(tenant_id)
    if stores.admin.find_user_by_email(email) is not None:
        flash("That email is already in use.", "error")
        return _users_redirect(tenant_id)
    if username and any((row.get("username") or "").lower() == username
                        for row in stores.admin.list_users(None)):
        flash("That username is already in use.", "error")
        return _users_redirect(tenant_id)
    try:
        try:
            new_id = stores.admin.create_user(
                email, auth.hash_password(password), role,
                tenant_id=target_tenant, username=username or None,
                name=name or None)
        except TypeError:
            # Older store shape without username/name columns.
            new_id = stores.admin.create_user(
                email, auth.hash_password(password), role,
                tenant_id=target_tenant)
    except Exception as exc:
        msg = str(exc)
        if "Duplicate" in msg or "1062" in msg:
            flash("That email or username is already in use.", "error")
        else:
            flash("Could not create user: {0}".format(exc), "error")
        return _users_redirect(tenant_id)
    audit("user.create", "user", new_id, "{0} ({1})".format(email, role),
          tenant_id=target_tenant)
    flash("User {0} created as {1}.".format(email, role), "success")
    return _users_redirect(tenant_id)


@bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@login_required
@write_required
def user_toggle(user_id):
    """Deactivate/reactivate, with lockout guards."""
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for("admin.users"))
    stores = get_stores()
    user = current_user()
    tenant_id = _users_scope(user)
    target = _managed_user(user, user_id)
    if target is None:
        flash("That user does not exist for this tenant.", "warning")
        return _users_redirect(tenant_id)
    if target["active"]:
        if target["id"] == user["id"]:
            flash("You cannot deactivate your own account.", "error")
            return _users_redirect(tenant_id)
        if target.get("role") == "super_admin":
            active_supers = [row for row in stores.admin.list_users(None)
                             if row.get("role") == "super_admin"
                             and row.get("active")]
            if len(active_supers) <= 1:
                flash("Cannot deactivate the last active super admin.",
                      "error")
                return _users_redirect(tenant_id)
    was_active = bool(target["active"])
    stores.admin.set_active(user_id, not was_active)
    audit("user.deactivate" if was_active else "user.reactivate",
          "user", user_id, target.get("email"),
          tenant_id=target.get("tenant_id"))
    flash("User {0} {1}.".format(
        target.get("email"),
        "deactivated" if was_active else "reactivated"), "success")
    return _users_redirect(tenant_id)


@bp.route("/users/<int:user_id>/reset-password", methods=["POST"])
@login_required
@write_required
def user_reset_password(user_id):
    """Admin-set a new password for a managed user (never audited/logged)."""
    if not require_csrf():
        flash("Your session expired. Try again.", "error")
        return redirect(url_for("admin.users"))
    stores = get_stores()
    user = current_user()
    tenant_id = _users_scope(user)
    target = _managed_user(user, user_id)
    if target is None:
        flash("That user does not exist for this tenant.", "warning")
        return _users_redirect(tenant_id)
    if target["id"] == user["id"]:
        flash("Use Profile to change your own password.", "error")
        return _users_redirect(tenant_id)
    password = request.form.get("password") or ""
    confirm = request.form.get("password_confirm") or ""
    problem = auth.password_problem(password)
    if problem:
        flash(problem, "error")
        return _users_redirect(tenant_id)
    if password != confirm:
        flash("The two passwords do not match.", "error")
        return _users_redirect(tenant_id)
    stores.admin.set_password(user_id, auth.hash_password(password))
    audit("user.password_reset", "user", user_id, target.get("email"),
          tenant_id=target.get("tenant_id"))
    flash("Password reset for {0}. Share it with them securely.".format(
        target.get("email")), "success")
    return _users_redirect(tenant_id)


# ---------------------------------------------------------------------------
# Live Debugger & System Health
# ---------------------------------------------------------------------------


_DEBUG_LOG_TAIL_BLOCK = 16384


def _tail_lines(path, max_lines):
    """Last ``max_lines`` lines of *path*, reading only from the end.

    Same result as ``open(path, encoding="utf-8",
    errors="replace").read().splitlines()[-max_lines:]`` for a positive
    ``max_lines``, without reading the whole file: seek backwards in
    blocks until the chunk holds more than ``max_lines`` newlines (or
    the start of the file), then drop the partial first line of the
    chunk. What remains starts on a line boundary and holds at least
    ``max_lines`` lines, so ``splitlines()`` on it yields the same tail
    -- including a final line with no trailing newline, ``\\r\\n`` and
    other ``splitlines()`` boundaries, and invalid UTF-8 (a newline byte
    never occurs inside a multi-byte UTF-8 sequence, so decoding the
    chunk with ``errors="replace"`` matches decoding the whole file).
    A non-positive ``max_lines`` keeps the old slice semantics
    (``lines[-0:]`` is every line), which inherently needs the file.
    """
    with open(path, "rb") as handle:
        if max_lines <= 0:
            return handle.read().decode(
                "utf-8", "replace").splitlines()[-max_lines:]
        handle.seek(0, os.SEEK_END)
        remaining = handle.tell()
        chunks = []
        newlines = 0
        while remaining > 0 and newlines <= max_lines:
            step = min(_DEBUG_LOG_TAIL_BLOCK, remaining)
            remaining -= step
            handle.seek(remaining)
            chunk = handle.read(step)
            chunks.append(chunk)
            newlines += chunk.count(b"\n")
    data = b"".join(reversed(chunks))
    if remaining > 0:
        # Chunk starts mid-line; the partial line is older than the
        # max_lines complete lines that follow it.
        data = data.split(b"\n", 1)[1]
    return data.decode("utf-8", "replace").splitlines()[-max_lines:]


def _read_debug_log_tail(max_lines=40):
    from .forwarder import redact

    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "pytracking-debug.log",
    )
    if not os.path.isfile(path):
        return []
    try:
        return [redact(line) for line in _tail_lines(path, max_lines)]
    except OSError:
        return []


@bp.route("/debug", methods=["GET", "POST"])
@login_required
def debug():
    stores = get_stores()
    user = current_user()
    tenant_id = _tenant_arg(user)
    sim_result = None
    live_results = None

    if request.method == "POST":
        if not require_csrf():
            flash("Your session expired. Try again.", "error")
            return redirect(url_for(
                "admin.debug", tenant=_context_tenant_id(user)))
        target_tenant = _form_tenant(user)
        event_name = (request.form.get("event_name") or "purchase").strip()[:64]
        mode = request.form.get("mode") or "preview"
        if mode == "send" and not can_write(user):
            message = ("Your role is read-only (viewer), so the test "
                       "event was not sent.")
            flash(message, "warning")
            return (message, 403)
        if target_tenant is None:
            flash("Pick a tenant first.", "warning")
        else:
            tenant_id = target_tenant
            import json as _json
            from .adapters import get_adapter
            from .forwarder import _event_allowed, _mapped_event_name

            sample = _build_test_sample(
                target_tenant,
                event_name=event_name,
                url=request.url_root.rstrip("/") + "/",
            )
            active_dests = [
                d for d in stores.tenants.list_destinations(target_tenant)
                if d.get("active")
            ]

            if mode == "send":
                live_results = []
                for d in active_dests:
                    cfg = d["config"] or {}
                    ev_copy = dict(sample)
                    ev_copy["name"] = _mapped_event_name(event_name, cfg.get("event_map"))
                    if not _event_allowed(event_name, cfg.get("event_filter")):
                        live_results.append({
                            "type": d["type"],
                            "name": d["name"],
                            "verdict": "suppressed",
                            "status_code": None,
                            "response": "Filtered by destination rule",
                            "payload": "—",
                        })
                        continue
                    try:
                        adapter = get_adapter(d["type"])(cfg)
                        mapped = adapter.map(ev_copy)
                        status_code, body, verdict = adapter.deliver(ev_copy)
                        live_results.append({
                            "type": d["type"],
                            "name": d["name"],
                            "verdict": verdict,
                            "status_code": status_code,
                            "response": (body or "")[:500] or "(empty body)",
                            "payload": _json.dumps(
                                masking.mask_payload(mapped) if isinstance(mapped, dict) else mapped,
                                indent=2,
                            ) if mapped is not None else "SUPPRESSED",
                        })
                    except Exception as exc:
                        live_results.append({
                            "type": d["type"],
                            "name": d["name"],
                            "verdict": "error",
                            "status_code": None,
                            "response": "{0}: {1}".format(type(exc).__name__, exc),
                            "payload": "—",
                        })
                audit("debug.send_test", "tenant", target_tenant, event_name,
                      tenant_id=target_tenant)
            else:
                mapped_previews = []
                for d in active_dests:
                    cfg = d["config"] or {}
                    if not _event_allowed(event_name, cfg.get("event_filter")):
                        mapped_previews.append({
                            "type": d["type"],
                            "name": d["name"],
                            "payload": "SUPPRESSED (filtered by destination rule)",
                        })
                        continue
                    try:
                        ev_copy = dict(sample)
                        ev_copy["name"] = _mapped_event_name(event_name, cfg.get("event_map"))
                        cls = get_adapter(d["type"])
                        mapped = cls(cfg).map(ev_copy)
                        mapped_previews.append({
                            "type": d["type"],
                            "name": d["name"],
                            "payload": _json.dumps(
                                masking.mask_payload(mapped) if isinstance(mapped, dict) else mapped,
                                indent=2,
                            ) if mapped is not None else "SUPPRESSED",
                        })
                    except Exception as exc:
                        mapped_previews.append({
                            "type": d["type"],
                            "name": d["name"],
                            "payload": "Error: {0}".format(exc),
                        })
                sim_result = mapped_previews

    recent_events = stores.tenants.list_events(tenant_id, limit=15)
    for ev in recent_events:
        ud = ev.get("user_data") if isinstance(ev.get("user_data"), dict) else {}
        ev["match_badges"] = [
            label for label, present in (
                ("EM", bool(ud.get("em"))),
                ("PH", bool(ud.get("ph"))),
                ("UA", bool(ev.get("user_agent") or ud.get("client_user_agent"))),
                ("FBP/C", bool(ud.get("fbp") or ud.get("fbc") or ud.get("fbclid"))),
                ("PT_ID", bool(ud.get("client_id"))),
                ("GEO", bool(ud.get("country") or ud.get("ct"))),
            ) if present
        ]
    recent_deliveries = stores.tenants.list_deliveries(tenant_id, limit=15)
    destinations_list = stores.tenants.list_destinations(tenant_id)
    return render_template(
        "admin/debug.html",
        recent_events=recent_events,
        recent_deliveries=recent_deliveries,
        destinations=destinations_list,
        tenants=stores.tenants.list_tenants() if is_super(user) else [],
        # The debug log is global (every tenant, plus tracebacks), so
        # only a super admin sees it; tenants keep preview/send/recent.
        log_lines=_read_debug_log_tail() if is_super(user) else [],
        sim_result=sim_result,
        live_results=live_results,
        debug_enabled=is_super(user) and
        (os.environ.get("PYTRACKING_DEBUG") == "1"),
        tenant=_tenant_record(tenant_id),
    )


@bp.route("/system")
@login_required
def system_health():
    stores = get_stores()
    user = current_user()
    tenant_id = _tenant_arg(user)
    from .adapters import BUILTIN_ADAPTERS, registered_types

    all_types = registered_types()
    plugins = [t for t in all_types if t not in BUILTIN_ADAPTERS]

    last_fn = getattr(stores.tenants, "last_delivery_activity", None)
    last_delivery = last_fn(tenant_id) if last_fn is not None else None
    profiles_fn = getattr(stores.tenants, "count_visitor_profiles", None)
    visitor_profiles = profiles_fn(tenant_id) if profiles_fn is not None else 0

    # Environment/security posture is global operator information, not
    # tenant data: only a super admin gets the checks panel. Tenant users
    # keep the tenant-scoped metrics below (least breakage).
    checks = [] if not is_super(user) else [
        ("Encryption key (PYTRACKING_SECRET_KEY)", crypto.available(),
         "Configured" if crypto.available() else "Missing (credentials cannot be encrypted)"),
        ("IP salt (PYTRACKING_IP_SALT)", bool(os.environ.get("PYTRACKING_IP_SALT")),
         "Configured" if os.environ.get("PYTRACKING_IP_SALT") else "Missing"),
        ("Session secret (PYTRACKING_SESSION_SECRET)", auth.session_secret_problem() is None,
         "Configured" if auth.session_secret_problem() is None else auth.session_secret_problem()),
        ("Debug logging (PYTRACKING_DEBUG)", os.environ.get("PYTRACKING_DEBUG") == "1",
         "Enabled" if os.environ.get("PYTRACKING_DEBUG") == "1" else "Off (normal)"),
        ("HTTPS session cookies", os.environ.get("PYTRACKING_INSECURE_COOKIES") != "1",
         "Secure only" if os.environ.get("PYTRACKING_INSECURE_COOKIES") != "1" else "Insecure (dev HTTP mode)"),
        ("Timezone (PYTRACKING_TIMEZONE)", True,
         "{0} · {1}".format(tz.timezone_label(), tz.now_str())),
        ("Instant forwarding (PYTRACKING_INSTANT_FORWARD)",
         os.environ.get("PYTRACKING_INSTANT_FORWARD", "1") != "0",
         "On (inline <1s flush + cron backup)"
         if os.environ.get("PYTRACKING_INSTANT_FORWARD", "1") not in ("0", "async", "thread")
         else ("On (async thread + cron backup)"
               if os.environ.get("PYTRACKING_INSTANT_FORWARD", "1") in ("async", "thread")
               else "Off (cron-only mode)")),
    ]
    return render_template(
        "admin/system.html",
        checks=checks,
        builtin_adapters=sorted(BUILTIN_ADAPTERS.keys()),
        plugin_adapters=plugins,
        last_delivery=last_delivery,
        visitor_profiles=visitor_profiles,
        retention_days=os.environ.get("PYTRACKING_RETENTION_DAYS", "90"),
        tenant=_tenant_record(tenant_id),
    )


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


@bp.route("/audit")
@login_required
def opinions():
    """Audit log: tenant users see only their tenant, super sees all.

    Historical rows with tenant_id NULL (global actions, and super actions
    from before attribution was recorded) stay super-only, because the
    tenant query matches their tenant id exactly.
    """
    user = current_user()
    tenant_id = _tenant_arg(user)
    rows = get_stores().admin.list_audit(tenant_id=tenant_id, limit=201)
    truncated = len(rows) > 200
    rows = rows[:200]
    show_tenant_col = _annotate_tenant_labels(rows, user, tenant_id)
    return render_template("admin/audit.html", rows=rows,
                           truncated=truncated,
                           show_tenant_col=show_tenant_col,
                           tenant=_tenant_record(tenant_id))


@bp.route("/landing", methods=["GET", "POST"])
@super_required
def landing_settings():
    """Edit the customizable public landing page served at ``GET /``."""
    from . import landing

    stores = get_stores()
    if request.method == "POST":
        if not require_csrf():
            flash("Your session expired. Try again.", "error")
            return redirect(url_for("admin.landing_settings",
                                 tenant=_context_tenant_id(current_user())))
        if request.form.get("action") == "reset":
            saved = stores.admin.save_landing(dict(landing.DEFAULT_LANDING))
            audit("landing.reset", "site_settings", None, saved["mode"],
                  tenant_id=None)
            flash("Landing page reset to default.", "success")
            return redirect(url_for("admin.landing_settings",
                                 tenant=_context_tenant_id(current_user())))

        mode = (request.form.get("mode") or "page").strip().lower()
        redirect_url = (request.form.get("redirect_url") or "").strip()
        if mode == "redirect" and not (
            redirect_url.lower().startswith("https://")
            or redirect_url.lower().startswith("http://")
        ):
            flash("Redirect URL must start with https:// or http://.", "error")
            cfg = landing.normalize_landing({
                **request.form.to_dict(),
                "show_admin_link": bool(request.form.get("show_admin_link")),
            })
            return render_template(
                "admin/landing.html", cfg=cfg,
                tenant=_tenant_record(_context_tenant_id(current_user())))

        payload = {
            "mode": mode,
            "title": request.form.get("title", ""),
            "badge": request.form.get("badge", ""),
            "headline": request.form.get("headline", ""),
            "description": request.form.get("description", ""),
            "cta_label": request.form.get("cta_label", ""),
            "cta_url": request.form.get("cta_url", ""),
            "footer": request.form.get("footer", ""),
            "show_admin_link": bool(request.form.get("show_admin_link")),
            "redirect_url": redirect_url,
            "custom_html": request.form.get("custom_html", ""),
        }
        try:
            saved = stores.admin.save_landing(payload)
        except Exception as exc:
            flash(
                "Could not save landing page settings (run db/run_migration.py): {0}".format(
                    type(exc).__name__
                ),
                "error",
            )
            return render_template(
                "admin/landing.html",
                cfg=landing.normalize_landing(payload),
                tenant=_tenant_record(_context_tenant_id(current_user())),
            )
        audit("landing.save", "site_settings", None, "mode=" + saved["mode"],
              tenant_id=None)
        flash("Landing page updated.", "success")
        return redirect(url_for("admin.landing_settings",
                                 tenant=_context_tenant_id(current_user())))

    get_fn = getattr(stores.admin, "get_landing", None)
    cfg = get_fn() if get_fn is not None else dict(landing.DEFAULT_LANDING)
    return render_template(
                "admin/landing.html", cfg=cfg,
                tenant=_tenant_record(_context_tenant_id(current_user())))


if __name__ == "__main__":  # pragma: no cover
    pass

