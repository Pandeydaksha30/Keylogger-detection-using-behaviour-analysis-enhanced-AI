import psutil
import time
import threading
import re
from collections import defaultdict
from flask import Flask, jsonify, render_template_string

# --- Flask App Initialization ---
app = Flask(__name__)

# --- Configuration & State ---
suspicion_scores = defaultdict(int)
process_io_baseline = defaultdict(lambda: {'read_bytes': 0, 'write_bytes': 0})
process_net_baseline = defaultdict(int)

# Dictionaries to store state
SUSPICIOUS_PROCESSES = {}
ALL_PROCESS_CACHE = {} # Cache for all processes (used for the safe list)

# --- Heuristic Thresholds (Tunable) ---
# Set low to ensure scoring is tested immediately.
ABNORMAL_WRITE_THRESHOLD =2000000
ABNORMAL_NET_CONNS = 5
ALERT_THRESHOLD = 90

# --- Scoring ---
# NOTE: The 'STEALTHY_NO_WINDOW' score has been removed to fix the 'terminal' attribute error.
SCORES = {
    'ABNORMAL_WRITE': 40,
    'SUSPICIOUS_PATH': 30,
    'OUTBOUND_NETWORK': 25,
    'ABNORMAL_NET_GROWTH': 20,
    'SUSPICIOUS_NAME': 30
}

# --- Regex/Patterns ---
SUSPICIOUS_PATH_REGEX = re.compile(
    r'.*(temp|tmp|appdata|localappdata|downloads|public|music|videos).*',
    re.IGNORECASE
)
SUSPICIOUS_NAMES_REGEX = re.compile(
    r'(keylogger|hook|spy|svchost|system_utility|runtime|taskmgr)\.exe',
    re.IGNORECASE
)

# --- Monitoring Core ---
def analyze_process(proc):
    pid = proc.pid
    name = proc.name()
    score = 0
    reasons = []

    try:
        # Fetch data that might cause AccessDenied errors
        exe_path = proc.exe()
        username = proc.username()

        # Update ALL_PROCESS_CACHE for the "Safe" list display
        ALL_PROCESS_CACHE[pid] = {
            'pid': pid,
            'name': name,
            # Interval 0.01 provides a quick snapshot
            'cpu_percent': proc.cpu_percent(interval=0.01), 
            'username': username,
            'score': 0
        }
        
        # --- Heuristic Checks ---
        # 1. Abnormal File Writes (CORE KEYLOGGER DETECTION)
        current_io = proc.io_counters()
        baseline_io = process_io_baseline[pid]
        
        write_diff = 0
        
        # Calculate difference from the last cycle
        if baseline_io.get('write_bytes') is not None and baseline_io['write_bytes'] != 0:
            write_diff = current_io.write_bytes - baseline_io['write_bytes']
            
        # Update the baseline for the next cycle
        process_io_baseline[pid]['write_bytes'] = current_io.write_bytes
        
        if pid==23956:
            print(f"Write diff is {write_diff} for pid {pid}")
        

        # Check if the diff is above the threshold (currently 1 byte)
        if write_diff > ABNORMAL_WRITE_THRESHOLD:
            print(f"[HEURISTIC HIT] PID {pid} exceeded write threshold ({write_diff} B)!")
            
            reasons.append(f"Abnormal file write: {write_diff} B")
            score += SCORES['ABNORMAL_WRITE']


        # 2. Suspicious Path (Regex)
        if SUSPICIOUS_PATH_REGEX.match(exe_path):
            reasons.append(f"Suspicious path: ...{exe_path[-50:]}")
            score += SCORES['SUSPICIOUS_PATH']

        # 3. Suspicious Name (Regex)
        if SUSPICIOUS_NAMES_REGEX.match(name):
            reasons.append(f"Suspicious name: {name}")
            score += SCORES['SUSPICIOUS_NAME']

        # 4. Stealthy (No Window/Terminal) - REMOVED DUE TO CRASH
        # This check was removed because the 'terminal' attribute is not available 
        # on all platforms and caused an AttributeError.
        pass

        # 5. Network Connections
        connections = proc.connections(kind='inet')
        if connections:
            outbound_conns = [c for c in connections if c.status == 'ESTABLISHED' and c.raddr]
            if outbound_conns:
                reasons.append(f"Has {len(outbound_conns)} outbound connection(s)")
                score += SCORES['OUTBOUND_NETWORK']
            
            conn_count = len(connections)
            # Use .get(pid, 0) for safe baseline retrieval
            if conn_count > process_net_baseline.get(pid, 0) + ABNORMAL_NET_CONNS:
                reasons.append("Abnormal connection growth")
                score += SCORES['ABNORMAL_NET_GROWTH']
            process_net_baseline[pid] = conn_count

        # --- Final Score Update and Logging ---
        
        # If score is greater than 0, flag the process as suspicious
        if score > 0:
            is_new_alert = pid not in SUSPICIOUS_PROCESSES or score != SUSPICIOUS_PROCESSES[pid].get('score')
            
            # Update internal state
            suspicion_scores[pid] = score
            SUSPICIOUS_PROCESSES[pid] = {
                'pid': pid,
                'name': name,
                'username': username,
                'score': score,
                'reasons': list(set(reasons))
            }
            ALL_PROCESS_CACHE[pid]['score'] = score

            # Log the final alert details
            if is_new_alert:
                print(f"================================================================")
                print(f"[FINAL ALERT] PID {pid} ({name}) - Total Score: {score}")
                print(f"[FINAL ALERT] Reasons: {reasons}")
                print(f"================================================================")
                
            print(f"Added a new suspicious process {pid} {name} {username} {score}")
        else:
            # If score drops to 0, clear it from the suspicious list
            if pid in SUSPICIOUS_PROCESSES:
                print(f"[CLEAR] PID {pid} ({name}) score dropped to 0. Removing from alert list.")
                del SUSPICIOUS_PROCESSES[pid]
        
    except psutil.NoSuchProcess:
        # Process ended
        if pid in SUSPICIOUS_PROCESSES: del SUSPICIOUS_PROCESSES[pid]
        if pid in ALL_PROCESS_CACHE: del ALL_PROCESS_CACHE[pid] 
    except psutil.AccessDenied:
        # Crucial permission error logging
        if name not in ['System', 'System Idle Process']:
            print(f"[ERROR: ACCESS DENIED] Detector cannot read metrics for PID {pid} ({name}). Rerun Detector as Administrator!")
    except Exception as e:
        # Log generic errors to find hidden crashes
        print(f"[GENERIC ERROR] Failed to analyze PID {pid} ({name}): {e}")


def monitoring_loop():
    print("Monitoring loop started in background thread...")
    while True:
        all_pids = psutil.pids()
        
        for pid in all_pids:
            if not psutil.pid_exists(pid): continue
            try:
                proc = psutil.Process(pid)
                analyze_process(proc)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        # Cleanup old PIDs from trackers
        current_pids = set(all_pids)
        for pid in list(suspicion_scores.keys()):
            if pid not in current_pids: del suspicion_scores[pid]
        
        time.sleep(3)


# --- Flask Web Routes ---

@app.route('/api/data')
def api_data():
    """Returns suspicious processes and top safe processes in real-time."""
    # 1. Suspicious Processes (Score > 0)
    sorted_suspicious = sorted(SUSPICIOUS_PROCESSES.values(), key=lambda x: x['score'], reverse=True)
    
    # 2. Safe Processes (Score = 0). Sort by CPU usage to show active ones.
    safe_processes = [
        p for p in ALL_PROCESS_CACHE.values()
        if p['score'] == 0 and p['name'] not in ['System Idle Process', 'System']
    ]
    sorted_safe = sorted(safe_processes, key=lambda x: x.get('cpu_percent', 0), reverse=True)[:5] # Top 5
    
    return jsonify({
        'suspicious': sorted_suspicious,
        'safe': sorted_safe
    })

@app.route('/')
def home():
    return render_template_string(HTML_TEMPLATE)

# --- Embedded HTML/JS for the UI ---
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Keylogger Detection Dashboard</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        body { background-color: #0F172A; color: #E5E7EB; font-family: sans-serif; }
        .card { background-color: #1F2937; border-radius: 0.75rem; transition: all 0.3s; }
        .alert-high { border-left: 6px solid #F87171; } /* Red */
        .alert-med { border-left: 6px solid #FBBF24; } /* Amber */
        .alert-safe { border-left: 6px solid #34D399; } /* Green */
        .score-bar { height: 8px; border-radius: 4px; }
    </style>
</head>
<body class="p-4 md:p-8">
    <div class="max-w-7xl mx-auto">
        <h1 class="text-3xl font-extrabold text-white mb-2 border-b border-gray-700 pb-3">Keylogger Detection Dashboard</h1>
        <p class="text-lg text-cyan-400 mb-6">Live Behavioral Analysis and Process Comparison</p>

        <!-- SUSPICIOUS PROCESSES SECTION -->
        <h2 class="text-2xl font-bold text-red-400 mt-8 mb-4"> Suspicious Processes (Score > 0)</h2>
        <div id="suspicious-grid" class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            <div id="suspicious-loading" class="text-gray-400 lg:col-span-3 italic">Monitoring... Please run the demo keylogger to see activity.</div>
        </div>

        <!-- SAFE PROCESSES SECTION -->
        <h2 class="text-2xl font-bold text-green-400 mt-12 mb-4"> Top Safe Processes (Score 0)</h2>
        <p class="text-sm text-gray-400 mb-4">Processes below are currently considered safe, sorted by CPU usage.</p>
        <div id="safe-grid" class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            <!-- Safe process cards will be injected here -->
        </div>
    </div>
    
    <script>
        function renderScoreBar(score) {
            let color = 'bg-gray-500';
            if (score >= 90) color = 'bg-red-500';
            else if (score >= 50) color = 'bg-yellow-500';
            else if (score > 0) color = 'bg-blue-500';
            
            return `
                <div class="w-full bg-gray-700 score-bar mb-2">
                    <div class="${color} score-bar" style="width: ${Math.min(score, 100)}%"></div>
                </div>
            `;
        }

        function createProcessCard(proc, isSafe) {
            let scoreClass = 'alert-low';
            if (proc.score >= 90) scoreClass = 'alert-high';
            else if (proc.score >= 50) scoreClass = 'alert-med';
            else if (isSafe) scoreClass = 'alert-safe';

            let scoreDisplay = isSafe
                ? `<span class="text-lg font-bold text-green-400">SAFE</span>`
                : `<span class="text-2xl font-bold ${scoreClass.replace('alert-', 'text-')}">${proc.score}</span>`;

            let reasonsHtml = '';
            if (!isSafe && proc.reasons) {
                 reasonsHtml = proc.reasons.map(reason =>
                     `<li class="text-sm text-gray-300">${reason}</li>`
                 ).join('');
            }
            
            return `
                <div class="card p-5 ${scoreClass} hover:shadow-2xl transition-shadow">
                    <div class="flex justify-between items-start mb-2">
                        <span class="text-xl font-semibold text-white truncate max-w-[80%]">${proc.name}</span>
                        ${scoreDisplay}
                    </div>
                    <div class="mb-3 text-sm text-gray-400 flex justify-between">
                        <span>PID: ${proc.pid}</span>
                        <span>User: ${proc.username}</span>
                    </div>

                    ${renderScoreBar(proc.score || 0)}
                    
                    ${!isSafe ? `
                        <p class="text-sm font-medium text-gray-300 mb-2 mt-4">Triggers:</p>
                        <ul class="list-disc list-inside space-y-1">
                            ${reasonsHtml}
                        </ul>
                    ` : `
                        <p class="text-xs text-gray-500 mt-4">
                            Normal system activity. CPU: ${proc.cpu_percent ? proc.cpu_percent.toFixed(2) : 'N/A'}%
                        </p>
                    `}
                </div>
            `;
        }

        async function fetchProcessData() {
            try {
                const response = await fetch('/api/data');
                const data = await response.json();
                
                const suspiciousGrid = document.getElementById('suspicious-grid');
                const safeGrid = document.getElementById('safe-grid');
                const suspiciousLoading = document.getElementById('suspicious-loading');
                
                // --- 1. Render Suspicious Processes ---
                if (data.suspicious.length === 0) {
                    suspiciousLoading.style.display = "block";
                    suspiciousGrid.innerHTML = `<div id="suspicious-loading" class="text-gray-400 lg:col-span-3 italic">Monitoring... Please run the demo keylogger to see activity.</div>`;
                } else {
                    suspiciousLoading.style.display = "none";
                    suspiciousGrid.innerHTML = "";
                    data.suspicious.forEach(proc => {
                        suspiciousGrid.innerHTML += createProcessCard(proc, false);
                    });
                }
                
                // --- 2. Render Safe Processes ---
                safeGrid.innerHTML = "";
                data.safe.forEach(proc => {
                    safeGrid.innerHTML += createProcessCard(proc, true);
                });
                
            } catch (error) {
                console.error("Error fetching data:", error);
            }
        }
        
        // Fetch data every 3 seconds
        setInterval(fetchProcessData, 3000);
        fetchProcessData();
    </script>
</body>
</html>
"""

if __name__ == "__main__":
    monitor_thread = threading.Thread(target=monitoring_loop, daemon=True)
    monitor_thread.start()
    app.run(host='0.0.0.0', port=5000)
