
import streamlit as st
import pandas as pd
import plotly.express as px
from pathlib import Path
from detection_engine import SentinelDetector

st.set_page_config(
    page_title="Sentinel IDS",
    page_icon="🛡️",
    layout="wide"
)

st.sidebar.title("🛡️ SENTINEL IDS")
st.sidebar.caption("Version 2.0")

mode = st.sidebar.radio(
    "Data Source",
    ["Simulated Traffic", "Real Local Capture"]
)

st.sidebar.divider()
st.sidebar.subheader("Detection Settings")

window = st.sidebar.slider(
    "Observation window (seconds)",
    5, 120, 90, step=5
)

threshold = st.sidebar.slider(
    "Distinct destination ports",
    3, 15, 5
)

st.sidebar.button("Reload data")

st.title("SENTINEL IDS")
st.caption("Network Security & Intrusion Analytics")

filename = (
    "security_events.csv"
    if mode == "Simulated Traffic"
    else "capture_events.csv"
)

path = Path(__file__).parent / filename

if not path.exists():
    script = (
        "behaviour_detector.py"
        if mode == "Simulated Traffic"
        else "pcap_detector.py"
    )
    st.error(f"Missing dataset. Run {script} first.")
    st.stop()

df = pd.read_csv(path)

df["timestamp"] = pd.to_datetime(
    df["timestamp"],
    utc=True,
    errors="coerce"
)

df = df.dropna(subset=["timestamp"])
df = df.sort_values("timestamp").reset_index(drop=True)

if df.empty:
    st.warning("No valid events available.")
    st.stop()

# Reanalyse events using the selected settings
detector = SentinelDetector(
    window=window,
    threshold=threshold
)

results = []

for _, row in df.iterrows():

    result = detector.analyse(
        row["source_ip"],
        row["destination_ip"],
        int(row["port"]),
        row["timestamp"]
    )

    results.append(result)

df[["status", "reason", "unique_ports"]] = pd.DataFrame(
    results,
    index=df.index
)

alerts = df[df["status"] == "REVIEW"]

total = len(df)
review = len(alerts)
normal = total - review

colors = {
    "NO ALERT": "#22C55E",
    "REVIEW": "#F97316"
}

st.info(f"{mode} — Offline analysis")

overview, alert_tab, logs, research = st.tabs([
    "Overview",
    "Security Alerts",
    "Event Logs",
    "Research Performance"
])

with overview:

    a, b, c, d = st.columns(4)

    a.metric("Total Events", total)
    b.metric("Requires Review", review)
    c.metric("No Alert", normal)
    d.metric("Unique Sources", df["source_ip"].nunique())

    st.divider()

    st.subheader("Network Activity Timeline")

    timeline = px.scatter(
        df,
        x="timestamp",
        y="unique_ports",
        color="status",
        color_discrete_map=colors,
        hover_data=["source_ip", "port"],
        template="plotly_dark"
    )

    timeline.add_hline(
        y=threshold,
        line_dash="dash",
        line_color="#F97316",
        annotation_text="Detection threshold"
    )

    timeline.update_layout(
        height=340,
        paper_bgcolor="#0B1220",
        plot_bgcolor="#111D2E",
        xaxis_title="Time (UTC)",
        yaxis_title="Distinct ports"
    )

    st.plotly_chart(timeline)

    left, right = st.columns(2)

    with left:

        st.subheader("Event Classification")

        fig = px.pie(
            df,
            names="status",
            hole=0.72,
            color="status",
            color_discrete_map=colors,
            template="plotly_dark"
        )

        fig.update_layout(
            paper_bgcolor="#0B1220",
            height=350
        )

        st.plotly_chart(fig)

    with right:

        st.subheader("Destination Port Activity")

        ports = df["port"].value_counts().reset_index()
        ports.columns = ["port", "count"]
        ports["port"] = ports["port"].astype(str)

        fig = px.bar(
            ports,
            x="port",
            y="count",
            color_discrete_sequence=["#38BDF8"],
            template="plotly_dark"
        )

        fig.update_layout(
            paper_bgcolor="#0B1220",
            plot_bgcolor="#111D2E",
            height=350
        )

        st.plotly_chart(fig)

    st.subheader("Source IP Activity")

    sources = df["source_ip"].value_counts().reset_index()
    sources.columns = ["Source IP", "Events"]

    st.dataframe(sources, hide_index=True)


with alert_tab:

    st.subheader("Security Alert Centre")

    if alerts.empty:
        st.success("No detection rules triggered.")
    else:
        st.warning(f"{review} events require review.")

        st.dataframe(
            alerts,
            hide_index=True
        )

    st.caption(
        "Alerts indicate suspicious patterns, "
        "not confirmed attacks."
    )


with logs:

    st.subheader("Security Event Logs")

    selected = st.selectbox(
        "Filter status",
        ["ALL", "NO ALERT", "REVIEW"]
    )

    filtered = (
        df if selected == "ALL"
        else df[df["status"] == selected]
    )

    st.dataframe(filtered, hide_index=True)

    st.download_button(
        "Download Security Report",
        filtered.to_csv(index=False),
        file_name="sentinel_report.csv",
        mime="text/csv"
    )


with research:

    st.subheader("Detection Performance")

    st.caption(
        "Recorded experiment results — "
        "120 synthetic holdout scenarios. "
        "Not recalculated by the sidebar controls."
    )

    performance = pd.DataFrame({
        "Metric": [
            "Accuracy",
            "Precision",
            "Recall",
            "F1-score",
            "False-positive rate"
        ],
        "Baseline": [
            61.67, 64.58, 51.67, 57.41, 28.33
        ],
        "Optimized": [
            78.33, 75.0, 85.0, 79.69, 28.33
        ]
    })

    fig = px.bar(
        performance,
        x="Metric",
        y=["Baseline", "Optimized"],
        barmode="group",
        color_discrete_sequence=[
            "#64748B", "#38BDF8"
        ],
        template="plotly_dark"
    )

    fig.update_layout(
        paper_bgcolor="#0B1220",
        plot_bgcolor="#111D2E",
        yaxis_title="Percentage",
        yaxis_range=[0, 100]
    )

    st.plotly_chart(fig)

    st.subheader("Optimized Confusion Matrix")

    matrix = px.imshow(
        [[51, 9], [17, 43]],
        x=["Flagged", "Not flagged"],
        y=["Suspicious", "Benign"],
        labels=dict(
            x="Predicted",
            y="Actual",
            color="Scenarios"
        ),
        text_auto=True,
        color_continuous_scale="Blues"
    )

    st.plotly_chart(matrix)

    st.warning(
        "Research prototype. Synthetic evaluation "
        "does not establish real-world accuracy."
    )
