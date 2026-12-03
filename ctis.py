from pathlib import Path

code = r'''#!/usr/bin/env python3
"""
CTIS - Cyber Threat Intelligence System
Terminal-based educational prototype.

Models:
  1. Random Forest: classifies known threat patterns.
  2. Isolation Forest: flags unusual network behaviour.

Default mode uses SYNTHETIC data. It does not monitor a live network.
"""

from __future__ import annotations

import csv
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

try:
    import numpy as np
    import pandas as pd
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.metrics import accuracy_score, classification_report
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import track
    from rich.table import Table
    from rich.text import Text
except ImportError as exc:
    print(f"\nMissing dependency: {exc.name}")
    print("Install dependencies with: python -m pip install -r requirements.txt\n")
    sys.exit(1)


# ------------------------------ CONFIG ----------------------------------

APP_NAME = "CTIS"
VERSION = "2.0"
OUTPUT_DIR = Path("reports")
OUTPUT_DIR.mkdir(exist_ok=True)
console = Console()

THREATS = [
    "normal",
    "brute_force",
    "ddos",
    "sql_injection",
    "malware_c2",
    "port_scan",
    "data_exfiltration",
    "privilege_escalation",
    "zero_day",
]

RISK = {
    "normal": 5,
    "port_scan": 40,
    "sql_injection": 60,
    "brute_force": 65,
    "ddos": 70,
    "malware_c2": 80,
    "privilege_escalation": 85,
    "data_exfiltration": 90,
    "zero_day": 95,
}

SERVICES = ["SSH", "HTTP", "HTTPS", "FTP", "DNS", "SMTP", "RDP", "MYSQL"]
COUNTRIES = ["India", "USA", "China", "Russia", "Germany", "Brazil", "Unknown"]
NUMERIC_FEATURES = [
    "dst_port", "bytes_sent", "bytes_received", "duration",
    "failed_logins", "packet_count", "encrypted",
]
CATEGORICAL_FEATURES = ["service", "protocol", "country"]
FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES


# ------------------------------ UI --------------------------------------

def banner() -> None:
    console.clear()
    title = Text()
    title.append("  ██████╗████████╗██╗███████╗\n", style="bold cyan")
    title.append(" ██╔════╝╚══██╔══╝██║██╔════╝\n", style="bold cyan")
    title.append(" ██║        ██║   ██║███████╗\n", style="bold cyan")
    title.append(" ██║        ██║   ██║╚════██║\n", style="bold cyan")
    title.append(" ╚██████╗   ██║   ██║███████║\n", style="bold cyan")
    title.append("  ╚═════╝   ╚═╝   ╚═╝╚══════╝\n", style="bold cyan")
    title.append("\n  CYBER THREAT INTELLIGENCE SYSTEM", style="bold white")
    title.append(f"\n  AI-powered threat analytics  |  v{VERSION}", style="dim")
    console.print(Panel(title, border_style="bright_cyan", box=box.DOUBLE))
    console.print(
        "[dim]Educational prototype • Synthetic/user-provided data • Not a live IDS[/dim]\n"
    )


def section(title: str) -> None:
    console.print(f"\n[bold bright_cyan]━━━ {title.upper()} ━━━[/bold bright_cyan]")


def pause() -> None:
    console.input("\n[dim]Press Enter to return to the main menu...[/dim]")


def status(message: str, style: str = "green") -> None:
    console.print(f"[{style}]●[/{style}] {message}")


# -------------------------- DATA GENERATION -----------------------------

def ip_address(malicious: bool) -> str:
    if malicious:
        prefix = random.choice(["185.220", "45.155", "192.42", "198.98", "23.129"])
        return f"{prefix}.{random.randint(1, 254)}.{random.randint(1, 254)}"
    return f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def generate_dataset(rows: int = 2500, seed: int = 42) -> pd.DataFrame:
    random.seed(seed)
    np.random.seed(seed)

    # Feature patterns are synthetic and intended only for demonstrating the pipeline.
    profiles = {
        "normal":                 (100, 12000, 100, 12000, 1, 300, 0, 1, [22, 53, 80, 443]),
        "brute_force":            (100, 800, 50, 500, 1, 30, 10, 200, [22, 3389, 21]),
        "ddos":                   (10000, 100000, 0, 200, 0, 3, 0, 1, [80, 443, 53]),
        "sql_injection":          (500, 7000, 100, 2500, 1, 15, 0, 2, [80, 443, 3306]),
        "malware_c2":             (200, 2500, 500, 7000, 30, 600, 0, 2, [443, 8080, 4444]),
        "port_scan":              (40, 300, 0, 200, 0, 2, 0, 1, [21, 22, 23, 80, 443, 445]),
        "data_exfiltration":      (50000, 500000, 100, 900, 30, 300, 0, 2, [443, 80, 21]),
        "privilege_escalation":   (100, 1500, 200, 3000, 5, 80, 1, 8, [22, 445, 3389]),
        "zero_day":               (300, 5000, 300, 5000, 1, 25, 0, 3, [80, 443, 8443]),
    }
    weights = [0.30, 0.10, 0.10, 0.10, 0.10, 0.10, 0.07, 0.07, 0.06]
    start = datetime.now() - timedelta(hours=24)
    records = []

    for _ in range(rows):
        label = random.choices(THREATS, weights=weights, k=1)[0]
        sent_min, sent_max, recv_min, recv_max, dur_min, dur_max, fail_min, fail_max, ports = profiles[label]
        malicious = label != "normal"
        records.append({
            "timestamp": start + timedelta(seconds=random.randint(0, 86400)),
            "src_ip": ip_address(malicious),
            "dst_ip": ip_address(False),
            "dst_port": random.choice(ports),
            "bytes_sent": random.randint(sent_min, sent_max),
            "bytes_received": random.randint(recv_min, recv_max),
            "duration": random.randint(dur_min, dur_max),
            "failed_logins": random.randint(fail_min, fail_max),
            "packet_count": random.randint(1, 600),
            "encrypted": random.randint(0, 1),
            "service": random.choice(SERVICES),
            "protocol": random.choice(["TCP", "UDP", "ICMP"]),
            "country": random.choice(COUNTRIES),
            "label": label,
        })

    return pd.DataFrame(records)


# --------------------------- ML PIPELINE --------------------------------

def prepare_data(df: pd.DataFrame) -> pd.DataFrame:
    required = FEATURES + ["label", "src_ip"]
    missing = [col for col in required if col not in df.columns]
    if missing:
        raise ValueError("CSV is missing required columns: " + ", ".join(missing))

    work = df.copy()
    for col in NUMERIC_FEATURES:
        work[col] = pd.to_numeric(work[col], errors="coerce").fillna(0)
    for col in CATEGORICAL_FEATURES:
        work[col] = work[col].fillna("Unknown").astype(str)
    work["label"] = work["label"].fillna("normal").astype(str)
    work["src_ip"] = work["src_ip"].fillna("Unknown").astype(str)
    return work


def train_and_analyse(df: pd.DataFrame):
    work = prepare_data(df)

    # Unsupervised anomaly detection.
    anomaly_scaler = StandardScaler()
    anomaly_x = anomaly_scaler.fit_transform(work[NUMERIC_FEATURES])
    anomaly_model = IsolationForest(
        n_estimators=150, contamination=0.10, random_state=42
    )
    work["anomaly"] = (anomaly_model.fit_predict(anomaly_x) == -1).astype(int)

    # Supervised threat classification.
    encoded_x = pd.get_dummies(work[FEATURES], columns=CATEGORICAL_FEATURES)
    y = work["label"]

    if y.nunique() < 2:
        raise ValueError("The dataset must contain at least two different label classes.")

    x_train, x_test, y_train, y_test = train_test_split(
        encoded_x, y, test_size=0.20, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=180,
        max_depth=18,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(x_train, y_train)
    predictions = model.predict(x_test)
    accuracy = accuracy_score(y_test, predictions)

    work["predicted_threat"] = model.predict(encoded_x)
    work["risk_score"] = work["predicted_threat"].map(RISK).fillna(10).astype(int)
    work["risk_score"] += np.where(work["failed_logins"] > 10, 5, 0)
    work["risk_score"] += np.where(work["bytes_sent"] > 50000, 5, 0)
    work["risk_score"] = work["risk_score"].clip(0, 100)

    work["risk_level"] = pd.cut(
        work["risk_score"],
        bins=[-1, 19, 39, 59, 79, 100],
        labels=["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
    ).astype(str)

    return work, model, accuracy, y_test, predictions


# ---------------------------- DASHBOARD ---------------------------------

def show_overview(df: pd.DataFrame, accuracy: float) -> None:
    section("Security operations overview")
    total = len(df)
    threats = int((df["predicted_threat"] != "normal").sum())
    anomalies = int(df["anomaly"].sum())
    critical = int((df["risk_score"] >= 80).sum())

    table = Table(box=box.ROUNDED, border_style="bright_cyan", title="CTIS LIVE ANALYTICS")
    table.add_column("METRIC", style="cyan", min_width=25)
    table.add_column("VALUE", style="bold white", justify="right")
    table.add_row("Network events analysed", f"{total:,}")
    table.add_row("Predicted threat events", f"{threats:,}")
    table.add_row("Anomalies detected", f"{anomalies:,}")
    table.add_row("Critical-risk events", f"{critical:,}")
    table.add_row("Unique source IPs", f"{df['src_ip'].nunique():,}")
    table.add_row("Random Forest test accuracy", f"{accuracy * 100:.2f}%")
    console.print(table)

    threat_counts = df["predicted_threat"].value_counts()
    section("Threat distribution")
    dist = Table(box=box.SIMPLE_HEAVY)
    dist.add_column("THREAT TYPE", style="cyan")
    dist.add_column("EVENTS", justify="right")
    dist.add_column("SHARE", justify="right")
    for threat, count in threat_counts.items():
        share = count / total * 100
        style = "green" if threat == "normal" else "bold red"
        dist.add_row(threat.replace("_", " ").upper(), f"{count:,}", f"{share:.1f}%", style=style)
    console.print(dist)


def show_high_risk(df: pd.DataFrame) -> None:
    section("High-risk IP investigation")
    grouped = (
        df.groupby("src_ip")
        .agg(
            max_risk=("risk_score", "max"),
            events=("src_ip", "size"),
            threat=("predicted_threat", lambda s: s.value_counts().index[0]),
            anomalies=("anomaly", "sum"),
        )
        .reset_index()
        .sort_values(["max_risk", "events"], ascending=False)
    )
    grouped = grouped[grouped["max_risk"] >= 60].head(20)

    if grouped.empty:
        status("No IPs crossed the high-risk threshold.", "green")
        return

    table = Table(box=box.ROUNDED, border_style="red", title="TOP SUSPICIOUS SOURCE IPs")
    table.add_column("SOURCE IP", style="cyan")
    table.add_column("RISK", justify="right")
    table.add_column("EVENTS", justify="right")
    table.add_column("TOP PREDICTION")
    table.add_column("ANOMALIES", justify="right")
    for _, row in grouped.iterrows():
        risk_style = "bold red" if row["max_risk"] >= 80 else "yellow"
        table.add_row(
            row["src_ip"],
            f"[{risk_style}]{row['max_risk']}/100[/{risk_style}]",
            str(row["events"]),
            str(row["threat"]).replace("_", " ").upper(),
            str(row["anomalies"]),
        )
    console.print(table)


def show_anomalies(df: pd.DataFrame) -> None:
    section("Anomaly detection")
    flagged = df[df["anomaly"] == 1].sort_values("risk_score", ascending=False).head(30)
    if flagged.empty:
        status("No anomalies flagged.")
        return

    table = Table(box=box.SIMPLE_HEAVY, title="ISOLATION FOREST — FLAGGED EVENTS")
    for col in ["src_ip", "dst_port", "bytes_sent", "failed_logins", "predicted_threat", "risk_score"]:
        table.add_column(col.upper(), overflow="fold")
    for _, row in flagged.iterrows():
        table.add_row(
            str(row["src_ip"]),
            str(row["dst_port"]),
            f"{int(row['bytes_sent']):,}",
            str(row["failed_logins"]),
            str(row["predicted_threat"]).upper(),
            str(row["risk_score"]),
        )
    console.print(table)
    console.print("[dim]Showing up to 30 highest-risk anomalies.[/dim]")


def show_campaigns(df: pd.DataFrame) -> None:
    section("Threat campaign correlation")
    suspicious = df[df["predicted_threat"] != "normal"]
    campaigns = (
        suspicious.groupby("predicted_threat")
        .agg(
            unique_ips=("src_ip", "nunique"),
            events=("src_ip", "size"),
            avg_bytes=("bytes_sent", "mean"),
        )
        .reset_index()
    )
    campaigns = campaigns[campaigns["unique_ips"] >= 3]
    campaigns = campaigns.sort_values(["unique_ips", "events"], ascending=False)

    if campaigns.empty:
        status("No campaign candidates met the minimum of three unique source IPs.")
        return

    table = Table(box=box.ROUNDED, border_style="magenta", title="POTENTIAL CAMPAIGNS")
    table.add_column("THREAT")
    table.add_column("UNIQUE IPs", justify="right")
    table.add_column("EVENTS", justify="right")
    table.add_column("AVG BYTES SENT", justify="right")
    for _, row in campaigns.iterrows():
        table.add_row(
            str(row["predicted_threat"]).replace("_", " ").upper(),
            str(row["unique_ips"]),
            str(row["events"]),
            f"{row['avg_bytes']:,.0f}",
        )
    console.print(table)
    console.print("[dim]Heuristic grouping only; it does not prove common attacker attribution.[/dim]")


# ------------------------------ REPORTS ----------------------------------

def export_report(df: pd.DataFrame, accuracy: float) -> None:
    section("Export intelligence report")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = OUTPUT_DIR / f"ctis_analysed_events_{stamp}.csv"
    txt_path = OUTPUT_DIR / f"ctis_threat_report_{stamp}.txt"

    df.to_csv(csv_path, index=False)

    threats = df["predicted_threat"].value_counts()
    lines = [
        "CYBER THREAT INTELLIGENCE SYSTEM — REPORT",
        "=" * 48,
        f"Generated: {datetime.now().isoformat(timespec='seconds')}",
        "Data source: synthetic demo data or user-supplied CSV",
        "",
        "EXECUTIVE SUMMARY",
        f"Events analysed: {len(df)}",
        f"Predicted threat events: {(df['predicted_threat'] != 'normal').sum()}",
        f"Unique source IPs: {df['src_ip'].nunique()}",
        f"Anomalies flagged: {df['anomaly'].sum()}",
        f"Events with risk score >= 80: {(df['risk_score'] >= 80).sum()}",
        f"Random Forest held-out accuracy: {accuracy * 100:.2f}%",
        "",
        "THREAT BREAKDOWN",
    ]
    lines.extend(f"{name}: {count}" for name, count in threats.items())
    lines += [
        "",
        "TOP HIGH-RISK EVENTS",
        df.sort_values("risk_score", ascending=False)[
            ["src_ip", "predicted_threat", "risk_score", "anomaly"]
        ].head(20).to_string(index=False),
        "",
        "LIMITATION",
        "This is an educational prototype. Validate findings before taking action.",
        "Synthetic-data accuracy does not establish real-world detection performance.",
    ]
    txt_path.write_text("\n".join(lines), encoding="utf-8")

    status(f"CSV exported: {csv_path}")
    status(f"Report exported: {txt_path}")


# ------------------------------ MENU ------------------------------------

def load_data() -> pd.DataFrame:
    section("Select data source")
    console.print(" [1] Generate synthetic network telemetry")
    console.print(" [2] Load labelled network-log CSV")
    choice = console.input("\n[bold cyan]Select option [1/2]: [/bold cyan]").strip()

    if choice == "2":
        path = console.input("[cyan]Enter CSV file path: [/cyan]").strip().strip('"')
        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"File not found: {file_path}")
        data = pd.read_csv(file_path)
        status(f"Loaded {len(data):,} rows from {file_path.name}")
        return data

    count_text = console.input("[cyan]Number of synthetic events [2500]: [/cyan]").strip()
    count = int(count_text) if count_text else 2500
    if not 200 <= count <= 50000:
        raise ValueError("Choose between 200 and 50,000 events.")
    status(f"Generating {count:,} synthetic network events...")
    return generate_dataset(count)


def main() -> None:
    banner()
    console.print(Panel(
        "[bold white]Welcome to CTIS[/bold white]\n"
        "An AI-assisted terminal platform for network threat classification,\n"
        "behavioural anomaly detection, risk scoring and intelligence reporting.",
        border_style="cyan",
    ))

    try:
        data = load_data()
        section("AI detection engine")
        console.print("[dim]Training Random Forest and Isolation Forest models...[/dim]")
        for _ in track(range(1), description="[cyan]Analysing network telemetry..."):
            analysed, model, accuracy, y_test, predictions = train_and_analyse(data)
        status("AI pipeline completed successfully.")
    except Exception as exc:
        console.print(f"\n[bold red]ERROR:[/bold red] {exc}")
        console.print("[yellow]Check the CSV format or install the required dependencies.[/yellow]")
        return

    while True:
        console.print("\n")
        console.print(Panel(
            "[1] Security overview\n"
            "[2] High-risk IP investigation\n"
            "[3] Anomaly detection results\n"
            "[4] Threat campaign correlation\n"
            "[5] Model evaluation report\n"
            "[6] Export TXT report and analysed CSV\n"
            "[7] Exit",
            title="[bold cyan]CTIS CONTROL PANEL[/bold cyan]",
            border_style="bright_cyan",
        ))
        choice = console.input("[bold cyan]CTIS > [/bold cyan]").strip()

        if choice == "1":
            show_overview(analysed, accuracy)
            pause()
        elif choice == "2":
            show_high_risk(analysed)
            pause()
        elif choice == "3":
            show_anomalies(analysed)
            pause()
        elif choice == "4":
            show_campaigns(analysed)
            pause()
        elif choice == "5":
            section("Random Forest model evaluation")
            console.print(f"[bold]Held-out accuracy:[/bold] {accuracy * 100:.2f}%")
            console.print(classification_report(y_test, predictions, zero_division=0))
            pause()
        elif choice == "6":
            export_report(analysed, accuracy)
            pause()
        elif choice == "7":
            console.print(Panel("[bold green]CTIS session terminated. Stay secure![/bold green]", border_style="green"))
            break
        else:
            console.print("[red]Invalid selection. Choose 1–7.[/red]")


if __name__ == "__main__":
    main()
'''

requirements = """numpy>=1.24
pandas>=2.0
scikit-learn>=1.3
rich>=13.7
"""

p = Path("/mnt/data")
(p / "ctis.py").write_text(code, encoding="utf-8")
(p / "requirements.txt").write_text(requirements, encoding="utf-8")
print("Created ctis.py and requirements.txt")
