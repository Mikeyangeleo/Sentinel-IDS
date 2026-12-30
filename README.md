# Sentinel IDS v2.0

## Behavioural Network Intrusion Detection and Security Analytics System

**Developed by Michael Agbator**

Sentinel IDS is an experimental Python-based cybersecurity system designed to identify suspicious network communication patterns through configurable, time-window-based behavioural detection.

### Features

- Network packet analysis using Scapy
- Local PCAP capture processing
- Behavioural intrusion detection
- Configurable detection thresholds
- Interactive security analytics dashboard
- Security event logging and CSV export
- Automated unit testing
- Reproducible synthetic performance evaluation

### Research Results

| Metric | Baseline | Optimized |
|---|---:|---:|
| Accuracy | 61.67% | 78.33% |
| Precision | 64.58% | 75.00% |
| Recall | 51.67% | 85.00% |
| F1-score | 57.41% | 79.69% |
| False-positive rate | 28.33% | 28.33% |

The evaluation compared 12 detection configurations using 120 development scenarios and 120 separately generated synthetic holdout scenarios.

### Technologies

Python, Scapy, Pandas, Streamlit, Plotly, Tcpdump and Git.

### Limitations

Sentinel IDS is an educational research prototype, not a production-ready security solution. Its performance has been evaluated primarily on synthetic datasets, with genuine packet analysis demonstrated in a controlled local environment.

### Author

Michael Agbator — Industrial and Production Engineering graduate pursuing postgraduate studies in Cybersecurity.


## Installation and Usage

Requires Python 3.13.

Clone the repository:

    git clone https://github.com/Mikeyangeleo/Sentinel-IDS.git
    cd Sentinel-IDS

Create a virtual environment:

    python3.13 -m venv .venv
    source .venv/bin/activate

Install dependencies:

    python -m pip install -r requirements.txt

Generate simulated security events:

    python behaviour_detector.py

Launch the dashboard:

    python -m streamlit run dashboard.py --server.address 127.0.0.1

Run automated tests:

    python -m unittest discover -v

Reproduce the research experiment:

    python optimize.py

Real local capture mode requires a separately
generated, authorized PCAP capture.


