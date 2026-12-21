"""logdet - a dependency-free log anomaly detector.

``logdet`` parses web/server logs (Apache/Nginx access logs, JSON lines and
generic application logs), computes traffic statistics and flags anomalies
with deterministic methods: rolling z-scores, IQR outliers and burst
detection.

Typical use is through the command line::

    python -m logdet analyze access.log --out report.md --csv anomalies.csv

The modules can also be used as a library::

    from logdet.parser import parse_file
    from logdet.anomaly import detect_all

    result = parse_file("access.log")
    anomalies = detect_all(result.records, window=30, threshold=3.0)
"""

__version__ = "1.0.0"
__author__ = "Muhammad Arfan Jordan Nalole"

__all__ = ["__version__", "__author__"]
