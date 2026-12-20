"""
CyberShield: Network Packet Sniffer & Defensive Intrusion Detection Dashboard
Metadata-only capture. Use only on systems/networks you own or are authorized to monitor.
"""
import threading, time, sqlite3, os
from collections import defaultdict, deque
from datetime import datetime
from flask import Flask, render_template, jsonify, request, Response
from scapy.all import sniff, IP, TCP, UDP, ICMP, conf

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "cybershield.db")
app = Flask(__name__)

state = {
    "running": False, "packets": 0, "tcp": 0, "udp": 0, "icmp": 0,
    "other": 0, "alerts": 0, "last_error": ""
}
lock = threading.Lock()
stop_event = threading.Event()
worker = None
# Short rolling windows used for defensive anomaly indicators.
source_events = defaultdict(deque)
source_ports = defaultdict(lambda: defaultdict(deque))

# Tunable educational thresholds; adjust for your own lab traffic.
WINDOW_SECONDS = 10
PORT_SCAN_THRESHOLD = 12       # distinct destination ports in the rolling window
TRAFFIC_RATE_THRESHOLD = 120   # packets/source/10-second window

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS packets (
            id INTEGER PRIMARY KEY AUTOINCREMENT, captured_at TEXT,
            src_ip TEXT, dst_ip TEXT, protocol TEXT,
            src_port INTEGER, dst_port INTEGER, packet_size INTEGER
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT,
            severity TEXT, source_ip TEXT, alert_type TEXT, description TEXT
        )""")

def add_alert(severity, src, kind, description):
    with db() as conn:
        conn.execute(
            "INSERT INTO alerts(created_at,severity,source_ip,alert_type,description) VALUES(?,?,?,?,?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), severity, src, kind, description)
        )
    with lock:
        state["alerts"] += 1

def analyze_behavior(src, dst_port, proto, now):
    q = source_events[src]
    q.append(now)
    while q and now - q[0] > WINDOW_SECONDS:
        q.popleft()

    if len(q) == TRAFFIC_RATE_THRESHOLD:
        add_alert("Medium", src, "High traffic rate",
                  f"{len(q)} packets observed from this source within {WINDOW_SECONDS} seconds.")

    if proto == "TCP" and dst_port is not None:
        ports = source_ports[src][dst_port]
        ports.append(now)
        # Expire stale observations for every tracked destination port.
        active = source_ports[src]
        for port in list(active):
            while active[port] and now - active[port][0] > WINDOW_SECONDS:
                active[port].popleft()
            if not active[port]:
                del active[port]
        if len(active) == PORT_SCAN_THRESHOLD:
            add_alert("High", src, "Possible port-scan pattern",
                      f"TCP traffic reached {len(active)} distinct destination ports within {WINDOW_SECONDS} seconds.")
            # Avoid repeating the same alert continuously in this window.
            source_ports[src] = defaultdict(deque)

def process_packet(pkt):
    if IP not in pkt:
        return
    ip = pkt[IP]
    proto, sport, dport = "Other", None, None
    if TCP in pkt:
        proto, sport, dport = "TCP", int(pkt[TCP].sport), int(pkt[TCP].dport)
    elif UDP in pkt:
        proto, sport, dport = "UDP", int(pkt[UDP].sport), int(pkt[UDP].dport)
    elif ICMP in pkt:
        proto = "ICMP"

    now = time.time()
    record = (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
              ip.src, ip.dst, proto, sport, dport, len(pkt))
    with db() as conn:
        conn.execute("""INSERT INTO packets
            (captured_at,src_ip,dst_ip,protocol,src_port,dst_port,packet_size)
            VALUES(?,?,?,?,?,?,?)""", record)
    with lock:
        state["packets"] += 1
        state[proto.lower() if proto.lower() in ("tcp","udp","icmp") else "other"] += 1
    analyze_behavior(ip.src, dport, proto, now)

def capture_loop():
    try:
        while not stop_event.is_set():
            # IP metadata only; packet payload is never read or stored.
            sniff(filter="ip", prn=process_packet, store=False, timeout=1)
    except Exception as exc:
        with lock:
            state["last_error"] = str(exc)
    finally:
        with lock:
            state["running"] = False

@app.get("/")
def index():
    return render_template("index.html")

@app.get("/api/stats")
def stats():
    with lock:
        snapshot = dict(state)
    with db() as conn:
        snapshot["recent_packets"] = conn.execute(
            "SELECT * FROM packets ORDER BY id DESC LIMIT 15").fetchall()
        snapshot["recent_alerts"] = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT 10").fetchall()
        snapshot["protocols"] = {
            row["protocol"]: row["total"] for row in conn.execute(
                "SELECT protocol, COUNT(*) AS total FROM packets GROUP BY protocol")
        }
    snapshot["recent_packets"] = [dict(x) for x in snapshot["recent_packets"]]
    snapshot["recent_alerts"] = [dict(x) for x in snapshot["recent_alerts"]]
    return jsonify(snapshot)

@app.post("/api/start")
def start_capture():
    global worker
    with lock:
        if state["running"]:
            return jsonify({"ok": True, "message": "Capture is already running."})
        state["last_error"] = ""
        state["running"] = True
    stop_event.clear()
    worker = threading.Thread(target=capture_loop, daemon=True)
    worker.start()
    return jsonify({"ok": True, "message": "Capture started."})

@app.post("/api/stop")
def stop_capture():
    stop_event.set()
    return jsonify({"ok": True, "message": "Capture stopping."})

@app.get("/api/export")
def export_csv():
    with db() as conn:
        rows = conn.execute("""SELECT captured_at,src_ip,dst_ip,protocol,src_port,dst_port,packet_size
                               FROM packets ORDER BY id DESC LIMIT 5000""").fetchall()
    import csv, io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["captured_at","src_ip","dst_ip","protocol","src_port","dst_port","packet_size"])
    writer.writerows([tuple(r) for r in rows])
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition":"attachment; filename=cybershield_packets.csv"})

@app.post("/api/clear")
def clear_data():
    with db() as conn:
        conn.execute("DELETE FROM packets")
        conn.execute("DELETE FROM alerts")
    with lock:
        for key in ("packets","tcp","udp","icmp","other","alerts"):
            state[key] = 0
    source_events.clear()
    source_ports.clear()
    return jsonify({"ok": True})

if __name__ == "__main__":
    init_db()
    print("CyberShield dashboard: http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
