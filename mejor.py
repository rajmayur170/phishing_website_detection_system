import re
import socket
import sqlite3
import ssl
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd
import requests
import streamlit as st
import whois

from feature_extractor import extract_features

# ==========================================
# 1. PAGE CONFIG & STYLING
# ==========================================
st.set_page_config(page_title="PhishGuard AI", page_icon="🛡️", layout="wide")

st.markdown("""<style>
.hero {background:#0E3B3D; border-radius:18px; padding:30px; margin-bottom:12px;}
.hero h1 {color:#fff; margin:0; padding:0;}
.hero p {color:#BFDCD8; margin:8px 0 0;}
</style>""", unsafe_allow_html=True)

# ==========================================
# 2. DATABASE (SQLite Permanent History)
# ==========================================
DB_NAME = "phishguard_history.db"


def init_db():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            result TEXT,
            probability REAL,
            checked_at TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_scan(url, result, prob, checked_at):
    conn = sqlite3.connect(DB_NAME)
    conn.execute(
        "INSERT INTO history (url, result, probability, checked_at) VALUES (?, ?, ?, ?)",
        (url, result, prob, checked_at),
    )
    conn.commit()
    conn.close()


def load_history():
    conn = sqlite3.connect(DB_NAME)
    df = pd.read_sql_query(
        "SELECT url AS URL, result AS Result, probability AS 'Phishing probability (%)', checked_at AS Time FROM history ORDER BY id DESC",
        conn,
    )
    conn.close()
    return df


def clear_db_history():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("DELETE FROM history")
    conn.commit()
    conn.close()


init_db()


# ==========================================
# 3. ADVANCED SECURITY CHECKS (WHOIS, SSL, REDIRECT)
# ==========================================
def check_redirect(url):
    try:
        resp = requests.head(url, allow_redirects=True, timeout=5)
        if resp.url != url:
            return {"redirected": True, "final_url": resp.url, "status": "Redirected"}
        return {"redirected": False, "final_url": url, "status": "No redirect"}
    except Exception:
        return {"redirected": False, "final_url": url, "status": "Could not check"}


def check_ssl(url):
    parsed = urlparse(url)
    hostname = parsed.hostname
    if parsed.scheme != "https" or not hostname:
        return {"valid": False, "issuer": "None (HTTP)", "expiry": "N/A"}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "Unknown")
                expiry = cert.get("notAfter", "Unknown")
                return {"valid": True, "issuer": issuer, "expiry": expiry}
    except Exception as e:
        return {"valid": False, "issuer": "Invalid / Error", "expiry": str(e)[:40]}


def check_domain_age(url):
    hostname = urlparse(url).hostname
    if not hostname:
        return {"age_days": None, "status": "Invalid domain"}
    try:
        w = whois.whois(hostname)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            age_days = (datetime.now() - creation.replace(tzinfo=None)).days
            if age_days < 30:
                status = f"New domain ({age_days} days) - Risky!"
            else:
                status = f"Established ({age_days} days)"
            return {"age_days": age_days, "status": status}
        return {"age_days": None, "status": "Age hidden / unavailable"}
    except Exception:
        return {"age_days": None, "status": "WHOIS lookup failed"}


def run_advanced_checks(url):
    redir = check_redirect(url)
    target_url = redir["final_url"]
    return {
        "redirect": redir,
        "ssl": check_ssl(target_url),
        "domain_age": check_domain_age(target_url),
    }


# ==========================================
# 4. LOAD MODEL
# ==========================================
@st.cache_resource
def load_model(modified):
    return joblib.load("phishing_model.joblib")


try:
    bundle = load_model(Path("phishing_model.joblib").stat().st_mtime)
    model, columns = bundle["model"], bundle["feature_columns"]
    model_name = bundle["model_name"]
    model.n_jobs = 1
except Exception as e:
    st.error(f"Model could not be loaded. Run `python train_model.py` first. Details: {e}")
    st.stop()

st.session_state.setdefault("history", {})
st.session_state.setdefault("last", None)


# ==========================================
# 5. HELPER FUNCTIONS
# ==========================================
def normalise(raw):
    """Return a full URL, or None if the text is not a web address."""
    url = raw.strip()
    if not url or len(url) > 2048 or any(c.isspace() for c in url):
        return None
    if "://" not in url:
        url = "https://" + url
    try:
        p = urlparse(url)
        _ = p.port
        return url if p.scheme in ("http", "https") and "." in (p.hostname or "") else None
    except ValueError:
        return None


def scan(url):
    X = pd.DataFrame([extract_features(url)]).reindex(columns=columns, fill_value=0)
    prob = float(model.predict_proba(X)[0][1])
    result = "Phishing" if prob >= 0.5 else "Legitimate"
    pct = round(prob * 100, 1)
    now = datetime.now().strftime("%d-%m-%Y %H:%M")

    st.session_state.history[url] = {
        "URL": url,
        "Result": result,
        "Phishing probability (%)": pct,
        "Time": now,
    }
    save_scan(url, result, pct, now)
    st.session_state.last = url


def scan_many(urls):
    """Check all links in one model call, which is fast for big files."""
    X = pd.DataFrame([extract_features(u) for u in urls]).reindex(columns=columns, fill_value=0)
    now = datetime.now().strftime("%d-%m-%Y %H:%M")
    for url, prob in zip(urls, model.predict_proba(X)[:, 1]):
        result = "Phishing" if prob >= 0.5 else "Legitimate"
        pct = round(float(prob) * 100, 1)
        st.session_state.history[url] = {
            "URL": url,
            "Result": result,
            "Phishing probability (%)": pct,
            "Time": now,
        }
        save_scan(url, result, pct, now)


def warning_signs(url):
    p = urlparse(url)
    host = p.hostname or ""
    checks = [
        (p.scheme == "http", "The connection is not encrypted (http)."),
        ("@" in p.netloc, "The @ symbol can hide the real destination."),
        (bool(re.fullmatch(r"[\d.]+", host)), "It uses an IP address instead of a name."),
        (host.count(".") >= 3, "The host has an unusual number of parts."),
        (host.count("-") >= 2, "The host has several hyphens."),
        ("xn--" in host, "The host uses encoded characters that can imitate other letters."),
        (len(url) > 75, "The address is very long."),
    ]
    return [text for found, text in checks if found]


def show_result(url):
    row = st.session_state.history[url]
    bad = row["Result"] == "Phishing"
    pct = row["Phishing probability (%)"]
    (st.error if bad else st.success)(
        f"**{row['Result']}**: " + ("do not open this link or enter personal details." if bad
                                     else "no strong phishing signals. This is not a guarantee."))
    st.code(url, language=None)
    st.progress(pct / 100, text=f"Phishing probability: {pct}%")

    left, right = st.columns(2)
    with left:
        st.subheader("Warning signs")
        for sign in warning_signs(url) or ["Nothing unusual in the address itself."]:
            st.write("- " + sign)
    with right:
        st.subheader("Features used")
        st.dataframe(pd.DataFrame(extract_features(url).items(), columns=["Feature", "Value"]),
                     hide_index=True, width="stretch", height=260)

    # Real-time Advanced Security Checks
    st.subheader("Advanced Security Checks (Real-time)")
    with st.spinner("Checking Redirect, SSL & Domain Age..."):
        adv = run_advanced_checks(url)
    c1, c2, c3 = st.columns(3)
    c1.metric("Redirect Status", adv["redirect"]["status"], border=True)
    c2.metric("SSL Certificate", "Valid" if adv["ssl"]["valid"] else "Invalid",
              help=f"Issuer: {adv['ssl']['issuer']}", border=True)
    c3.metric("Domain Age", adv["domain_age"]["status"], border=True)
    if adv["redirect"]["redirected"]:
        st.warning(f"Redirected to: `{adv['redirect']['final_url']}`")


def history_frame():
    return load_history()


# ==========================================
# 6. PAGES
# ==========================================
def dashboard():
    st.markdown('<div class="hero"><h1>PhishGuard AI</h1><p>Phishing website detection system '
                'using machine learning</p></div>', unsafe_allow_html=True)
    df = history_frame()
    flagged = int((df["Result"] == "Phishing").sum()) if len(df) else 0
    a, b, c = st.columns(3)
    a.metric("Links checked", len(df), border=True)
    b.metric("Flagged as phishing", flagged, border=True)
    c.metric("Legitimate", len(df) - flagged, border=True)
    if len(df):
        for heading, result, empty in [
                ("🚫 Phishing links (do not open)", "Phishing", "No phishing links found."),
                ("✅ Safe links", "Legitimate", "No safe links yet.")]:
            st.subheader(heading)
            part = df[df["Result"] == result]
            if len(part):
                st.dataframe(part[["URL", "Phishing probability (%)", "Time"]].head(1000),
                             hide_index=True, width="stretch")
            else:
                st.caption(empty)
    else:
        st.info("Open Check link or Bulk check to start scanning.")


def check_page():
    st.title("Check a link")
    with st.form("scan"):
        raw = st.text_input("Website address", placeholder="https://www.example.com")
        submitted = st.form_submit_button("Check link", type="primary", width="stretch")
    if submitted:
        url = normalise(raw)
        if url:
            scan(url)
        else:
            st.session_state.last = None
            st.warning("Enter a web address such as https://www.example.com")
    if st.session_state.last:
        show_result(st.session_state.last)


def bulk_page():
    st.title("Bulk check")
    st.write("Check many links at once. Paste one per line, or upload a CSV with a `url` column.")
    text = st.text_area("Links", height=160)
    file = st.file_uploader("CSV file", type="csv", max_upload_size=10000)
    if st.button("Check all links", type="primary"):
        links = text.splitlines()
        if file:
            try:
                data = pd.read_csv(file)
                data.columns = data.columns.str.strip().str.lower()
                links += data["url"].dropna().astype(str).tolist()
            except Exception:
                st.error("The CSV could not be read. It needs a column named url.")
                return
        links = [x for x in links if x.strip()]
        urls = list(dict.fromkeys(u for u in map(normalise, links) if u))
        if not urls:
            st.warning("No valid web addresses found.")
            return
        with st.spinner(f"Checking {len(urls):,} links, please wait..."):
            scan_many(urls)
        out = pd.DataFrame([st.session_state.history[u] for u in urls])
        st.success(f"{len(out)} links checked, {(out['Result'] == 'Phishing').sum()} flagged.")
        skipped = sum(normalise(x) is None for x in links)
        if skipped:
            st.caption(f"{skipped} invalid lines were skipped.")
        st.dataframe(out.head(1000), hide_index=True, width="stretch")
        if len(out) > 1000:
            st.caption("The first 1,000 rows are shown. The download has all of them.")
        st.download_button("Download results", lambda: out.to_csv(index=False), "bulk_results.csv", "text/csv", on_click="ignore")


def performance_page():
    st.title("Model performance")
    if "comparison" not in bundle:
        st.info("Run `python train_model.py` again to create the performance data.")
        return
    st.subheader("Algorithms compared (test data)")
    comp = pd.DataFrame(bundle["comparison"]).set_index("Model")
    st.dataframe(comp.style.format("{:.4f}"), width="stretch")
    st.bar_chart(comp[["F1 score", "Legitimate recall"]], stack=False)
    st.subheader(f"Confusion matrix: {model_name}")
    st.table(pd.DataFrame(bundle["confusion"],
                          index=["Actual legitimate", "Actual phishing"],
                          columns=["Predicted legitimate", "Predicted phishing"]))
    st.subheader("Most important features")
    imp = pd.Series(model.feature_importances_, index=columns).nlargest(10)
    st.bar_chart(imp, horizontal=True)


def history_page():
    st.title("History")
    df = history_frame()
    if not len(df):
        st.info("Links you check will appear here.")
        return
    choice = st.radio("Show", ["All", "Phishing", "Legitimate"], horizontal=True)
    view = df if choice == "All" else df[df["Result"] == choice]
    st.dataframe(view.head(1000), hide_index=True, width="stretch")
    if len(view) > 1000:
        st.caption(f"Showing the latest 1,000 of {len(view):,} rows. The download has all of them.")
    st.download_button("Download CSV", lambda: view.to_csv(index=False), "scan_history.csv", "text/csv", on_click="ignore")
    if st.button("Clear history"):
        clear_db_history()
        st.session_state.history, st.session_state.last = {}, None
        st.rerun()


def about_page():
    st.title("About the project")
    st.subheader("Problem")
    st.write("Phishing websites imitate trusted sites to steal passwords and payment details.")
    st.subheader("How it works")
    st.write("1. The user enters a URL.\n2. Features such as length, symbols and domain "
             f"structure are extracted.\n3. A {model_name} model estimates the phishing risk.\n"
             "4. Real-time Redirect, SSL and Domain Age checks run.\n"
             "5. The result is saved permanently to SQLite history.")
    st.subheader("Technology")
    st.write("Python, Pandas, scikit-learn, SQLite, python-whois, requests and Streamlit. Dataset: PhiUSIIL (UCI, id 967).")
    st.subheader("Limitations")
    st.write("The model reads only the host name, not the path or the page. A phishing page "
             "hosted on a trusted domain can be missed.")


st.sidebar.title("🛡️ PhishGuard AI")
st.navigation([
    st.Page(dashboard, title="Dashboard", default=True),
    st.Page(check_page, title="Check link"),
    st.Page(bulk_page, title="Bulk check"),
    st.Page(performance_page, title="Model performance"),
    st.Page(history_page, title="History"),
    st.Page(about_page, title="About project"),
]).run()