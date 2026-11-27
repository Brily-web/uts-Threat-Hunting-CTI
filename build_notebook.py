"""Builds threat_hunting_precinct6.ipynb (run: python build_notebook.py)."""
import nbformat as nbf

cells = []
def md(s): cells.append(nbf.v4.new_markdown_cell(s.strip("\n")))
def code(s): cells.append(nbf.v4.new_code_cell(s.strip("\n")))

md(r"""
# UTS TK121 — Threat Hunting & Cyber Threat Intelligence
**Dataset:** [WitFoo Precinct6 Cybersecurity v2.1.0](https://huggingface.co/datasets/witfoo/precinct6-cybersecurity) (Apache-2.0)
**Platform analisis:** DuckDB SQL + Python (pandas) — logika setiap query dipadankan dengan **Splunk SPL** di `queries/hunting_queries.spl`.
**Zona waktu:** semua timestamp dalam **UTC** (WIB = UTC+7).

Notebook ini adalah **demo yang bisa dijalankan ulang** (`Runtime → Run all`). Alurnya:

| Bagian | Isi | Soal |
|---|---|---|
| 0 | Setup & load data | — |
| 1 | Landscape dataset, fakta vs asumsi | 1 |
| 2 | **H1** — Probing/eksploitasi web perimeter ORG-0005 (WAF ⨝ ASA) | 2, 3, 5 |
| 3 | **H2** — Dugaan pra-ransomware / EDR tampering ORG-0004 (Falcon ⨝ asset inventory ⨝ incident report) | 2, 3, 5 |
| 4 | Evidence timeline gabungan (export CSV) | 3 |
| 5 | IOC / IOA / TTP + MITRE ATT&CK | 4 |
| 6 | Detection engineering: uji rule & tuning | 5 |
| 7 | Ringkasan keputusan analisis | 6 |

> **Catatan metodologi:** label `malicious/suspicious` di dataset berasal dari mesin korelasi WitFoo Precinct (otomatis), **bukan** ground truth analis. Label diperlakukan sebagai *lead*, bukan kesimpulan.
""")

md("## 0. Setup & load data")
code(r"""
import importlib, subprocess, sys
for pkg in ["duckdb", "huggingface_hub"]:
    if importlib.util.find_spec(pkg) is None:
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", pkg], check=True)

import os, json, re, datetime as dt
import duckdb, pandas as pd
import matplotlib.pyplot as plt
pd.set_option("display.max_colwidth", 120); pd.set_option("display.width", 220); pd.set_option("display.max_rows", 100)

REPO = "witfoo/precinct6-cybersecurity"
FILES = {  # key: (path di Hugging Face, nama alternatif lokal)
    "signals": ("signals/signals.parquet", ["signals.parquet"]),
    "reports": ("graph/attack_reports.parquet", ["attack_reports.parquet"]),
    "rules":   ("reference/lead_rules_catalog.json", ["lead_rules_catalog.json", "reference_lead_rules_catalog.json"]),
}
DATA_DIR = os.environ.get("DATA_DIR", "data")

def get_file(key):
    hf_path, local_names = FILES[key]
    for n in local_names:
        p = os.path.join(DATA_DIR, n)
        if os.path.exists(p):
            return p
    from huggingface_hub import hf_hub_download   # Colab: download langsung dari Hugging Face (~130 MB)
    return hf_hub_download(REPO, hf_path, repo_type="dataset")

SIG, REP, RULES = get_file("signals"), get_file("reports"), get_file("rules")
con = duckdb.connect()
con.execute("SET TimeZone='UTC'")
con.execute(f"CREATE OR REPLACE VIEW signals AS SELECT *, to_timestamp(timestamp) AS ingest_ts FROM read_parquet('{SIG}')")
con.execute(f"CREATE OR REPLACE VIEW reports AS SELECT * FROM read_parquet('{REP}')")
def q(sql):
    return con.execute(sql).df()
ANALYSIS_TIME = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
print("Waktu analisis:", ANALYSIS_TIME)
q("SELECT count(*) AS rows, min(ingest_ts) AS first_event, max(ingest_ts) AS last_event FROM signals")
""")

md(r"""
## 1. Landscape (Soal 1)
Langkah pertama: memahami **apa yang ada di data** sebelum membuat hipotesis — organisasi, sumber telemetry, coverage waktu, dan distribusi label.
""")
code(r"""
q('''
SELECT org_id, count(*) AS events, min(ingest_ts) AS first_seen, max(ingest_ts) AS last_seen,
       sum((label_binary='malicious')::INT) AS malicious, sum((label_binary='suspicious')::INT) AS suspicious
FROM signals GROUP BY org_id ORDER BY events DESC''')
""")
md("Coverage tidak merata: ORG-0004 ±6 hari, organisasi lain hanya ±19 jam (26 Jul 11:10 – 27 Jul 06:00 UTC). Ini **keterbatasan dataset** yang harus diingat saat menyimpulkan \"tidak ada aktivitas\".")
code(r"""
# Sumber telemetry per organisasi (product) + berapa yang berlabel non-benign
q('''
SELECT org_id, coalesce(nullif(product_name,''),'(tanpa product)') AS product, count(*) AS events,
       sum((label_binary<>'benign')::INT) AS non_benign
FROM signals GROUP BY ALL HAVING count(*) > 100 OR sum((label_binary<>'benign')::INT) > 0
ORDER BY org_id, events DESC''')
""")
code(r"""
# Apa yang dipetakan Precinct? (MO, teknik ATT&CK, stage)
q('''
SELECT label_binary, mo_name, attack_techniques, lifecycle_stage, count(*) AS n
FROM signals WHERE label_binary <> 'benign' GROUP BY ALL ORDER BY n DESC''')
""")
code(r"""
# Lead rule yang paling banyak memicu label
q('''
SELECT matched_rules, product_name, label_binary, count(*) AS n
FROM signals WHERE label_binary <> 'benign' GROUP BY ALL ORDER BY n DESC LIMIT 12''')
""")
md(r"""
**Fakta yang terlihat di data**
- 2.011.674 event dari 4 organisasi; 7.728 `malicious`, 106.793 `suspicious`.
- Semua event `malicious` diberi MO **"Data Theft"** dengan teknik generik `T1190/T1041/T1567` — termasuk event yang hanya berupa *firewall deny* atau deteksi EDR.
- ±99,8% label non-benign berasal dari rule **"Blocked Action"** (`action = "block"`) — jadi mayoritas "serangan" sebenarnya adalah trafik yang **sudah diblok**.
- Sumber yang benar-benar memberi konteks serangan: Barracuda WAF & Cisco ASA (ORG-0005), CrowdStrike Falcon (ORG-0004), Windows AD (ORG-0003).

**Asumsi / hipotesis (perlu validasi)**
- Label "Data Theft / complete-mission" **tidak** bisa diterima apa adanya: deny di firewall bukan bukti eksfiltrasi.
- Aktor yang paling mungkin terlihat adalah **aktor oportunistik** (scanner internet, bot, crawler) terhadap aset internet-facing, bukan APT tertarget — ini hipotesis yang diuji di H1.
- Deteksi EDR "tamper sensor" + "hapus shadow copy" adalah pola klasik **pra-ransomware** — diuji di H2.
""")

# ---------------- H1 ----------------
md(r"""
## 2. H1 — Probing & eksploitasi aplikasi web perimeter ORG-0005
**Hipotesis H1:** *Aktor eksternal melakukan reconnaissance dan percobaan eksploitasi (RFI, path probing, akses SSL-VPN) terhadap aplikasi web ORG-0005 di zona `dmz-1`, dan setidaknya satu permintaan lolos WAF ke aplikasi.*

- **Scope:** org `ORG-0005`; aset `dmz-1` (10.71.234.214, 10.127.41.182, 10.0.139.216, 10.187.253.125); IP sumber eksternal; time window 26 Jul 11:10 – 27 Jul 06:00 UTC.
- **Data:** Barracuda WAF (CEF, `cat=WF` = alert, `cat=TR` = trafik yang diteruskan) + Cisco ASA `%ASA-4-106023` (deny).
- **Kriteria TERBUKTI:** ada IP yang (a) memicu alert WAF, (b) terlihat probing di ASA, **dan** (c) mendapat respon 2xx/3xx ke endpoint sensitif atau ada aktivitas lanjutan dari server target.
- **Kriteria TERBANTAH:** semua alert diblok, request yang lolos hanya 4xx/aset statis, dan perilaku cocok dengan bot/scanner yang dikenal.
""")
md("### H1-Q1 — Normalisasi event WAF (field CEF diekstrak, waktu event pakai `rt` epoch ms)")
code(r"""
con.execute(r'''
CREATE OR REPLACE TABLE waf AS
SELECT artifact_id, ingest_ts, org_id, src_ip, dst_ip, dst_port, label_binary, message_type AS waf_event,
       to_timestamp(try_cast(nullif(regexp_extract(message_sanitized,'rt=([0-9]+)',1),'') AS BIGINT)/1000.0) AS event_ts,
       regexp_extract(message_sanitized,'cat=([A-Z]+)',1)                     AS cat,
       regexp_extract(message_sanitized,'act=([A-Z_]+)',1)                    AS waf_action,
       regexp_extract(message_sanitized,' request=(\S+)',1)                   AS request,
       regexp_extract(message_sanitized,'dvc=(\S+)',1)                        AS backend_vip,
       regexp_extract(message_sanitized,'outcome=([0-9]+)',1)                 AS http_status,
       regexp_extract(message_sanitized,'requestClientApplication="([^"]*)"',1) AS user_agent,
       regexp_extract(message_sanitized,'msg=\[([^\]]*)\]',1)                 AS waf_msg,
       regexp_extract(message_sanitized,'cs4=(.+?) cs4Label=AttackGroup',1)   AS attack_group,
       regexp_extract(message_sanitized,'externalId=(\S+)',1)                 AS external_id
FROM signals WHERE product_name = 'Barracuda WAF' ''')
q('''SELECT cat, label_binary, count(*) AS rows, count(DISTINCT external_id) AS unique_events FROM waf GROUP BY ALL ORDER BY rows DESC''')
""")
md("Catatan: jumlah baris > `external_id` unik → event WAF **terduplikasi** saat ingest. Analisis selanjutnya memakai event unik.")
code(r"""
waf_alerts = q('''
SELECT any_value(event_ts) AS event_ts, src_ip, dst_ip, waf_event, attack_group, request, waf_msg,
       left(user_agent,70) AS user_agent, any_value(label_binary) AS precinct_label, external_id
FROM waf WHERE cat = 'WF' GROUP BY src_ip, dst_ip, waf_event, attack_group, request, waf_msg, user_agent, external_id
ORDER BY event_ts''')
waf_alerts
""")

md("### H1-Q2 — Normalisasi Cisco ASA (zona, protokol, waktu event)")
code(r"""
con.execute(r'''
CREATE OR REPLACE TABLE asa AS
SELECT artifact_id, ingest_ts, org_id, src_ip, dst_ip, dst_port, label_binary,
       regexp_extract(message_sanitized,'Deny ([a-z]+) src',1)               AS proto,
       regexp_extract(message_sanitized,'src ([a-z0-9-]+):',1)               AS src_zone,
       regexp_extract(message_sanitized,'dst ([a-z0-9-]+):',1)               AS dst_zone,
       regexp_extract(message_sanitized,'access-group "([^"]+)"',1)          AS acl,
       try_strptime(regexp_extract(message_sanitized,'^<[0-9]+>([A-Z][a-z]{2} +[0-9]+ [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2})',1),
                    '%b %d %Y %H:%M:%S') AS device_local_ts
FROM signals WHERE product_name = 'ASA Firewall' AND action = 'block' ''')
# Clock check: selisih waktu ingest vs jam lokal ASA (asumsi ASA memakai UTC-5 seperti header WAF)
q('''SELECT quantile_cont(epoch(ingest_ts) - epoch(device_local_ts) - 5*3600, [0.01,0.5,0.99]) AS lag_detik, count(*) AS n FROM asa''')
""")
md(r"""
Selisih ASA **konstan ±647 detik (≈10m47s)**, sedangkan WAF hanya ±8 detik. Karena konstan, ini kemungkinan **clock skew/NTP drift** di ASA (atau buffer forwarding), bukan jeda acak. Untuk timeline, waktu ASA dinormalisasi = `device_local_ts + 5 jam` (**asumsi** zona UTC-5; ditandai di timeline).
""")
code(r"""
con.execute("CREATE OR REPLACE TABLE asa2 AS SELECT *, (device_local_ts + INTERVAL 5 HOUR)::TIMESTAMPTZ AS event_ts FROM asa")
# Komposisi deny di ORG-0005: dari mana noise datang?
comp = q('''
SELECT src_zone || ' → ' || dst_zone || ' ' || proto || CASE WHEN dst_port='53' THEN '/53' ELSE '' END AS flow,
       count(*) AS denies, count(DISTINCT src_ip) AS src_ips
FROM asa2 WHERE org_id='ORG-0005' GROUP BY 1 ORDER BY denies DESC''')
comp
""")
code(r"""
fig, ax = plt.subplots(figsize=(8, 3.2))
d = comp.head(6).iloc[::-1]
ax.barh(d["flow"], d["denies"], color="#257de0", height=0.6)
for y, v in enumerate(d["denies"]):
    ax.text(v, y, f" {v:,}", va="center", fontsize=9, color="#191919")
ax.set_title("ORG-0005 — ASA deny per arah trafik (26–27 Jul 2024)", loc="left", fontsize=11)
ax.set_xlabel("jumlah deny"); ax.spines[["top","right"]].set_visible(False); ax.grid(axis="x", color="#e6e6e6"); ax.set_axisbelow(True)
plt.tight_layout(); plt.show()
""")
md("**Insight:** ±86% deny (81.330 dari 95.062) adalah server `dmz-2` yang mencoba DNS (UDP/53) ke resolver eksternal — kemungkinan **misconfigurasi resolver**, bukan serangan. Trafik ancaman eksternal yang relevan untuk H1 adalah `outside → dmz-1`.")

md("### H1-Q3 — Korelasi multi-sumber: IP yang memicu alert WAF **dan** terlihat di ASA (±30 menit)")
code(r"""
corr = q('''
WITH w AS (SELECT src_ip, min(event_ts) AS waf_first, max(event_ts) AS waf_last,
                  string_agg(DISTINCT waf_event, ', ') AS waf_alerts, count(DISTINCT external_id) AS waf_alert_cnt
           FROM waf WHERE cat='WF' AND org_id='ORG-0005' GROUP BY src_ip)
SELECT w.src_ip, w.waf_alerts, w.waf_alert_cnt, w.waf_first,
       count(a.artifact_id) AS asa_denies,
       string_agg(DISTINCT a.proto || '/' || coalesce(nullif(a.dst_port,''),'-'), ', ') AS asa_probe_ports,
       count(DISTINCT a.dst_ip) AS asa_targets,
       min(a.event_ts) AS asa_first
FROM w JOIN asa2 a ON a.src_ip = w.src_ip AND a.src_zone = 'outside'
     AND a.event_ts BETWEEN w.waf_first - INTERVAL 30 MINUTE AND w.waf_last + INTERVAL 30 MINUTE
GROUP BY ALL ORDER BY w.waf_first''')
corr
""")
md("### H1-Q4 — Apakah ada request dari IP tersebut yang **lolos** WAF? (`cat=TR`, status HTTP)")
code(r"""
passed = q(r'''
WITH alert_ips AS (SELECT DISTINCT src_ip FROM waf WHERE cat='WF' AND org_id='ORG-0005')
SELECT t.src_ip, t.http_status, count(DISTINCT t.external_id) AS requests,
       string_agg(DISTINCT regexp_replace(t.request,'host-[0-9]+\.example\.internal','*'), ' | ') AS sample_paths,
       any_value(left(t.user_agent,60)) AS user_agent
FROM waf t JOIN alert_ips USING (src_ip)
WHERE t.cat='TR' GROUP BY ALL ORDER BY t.src_ip, requests DESC''')
passed
""")
md("### H1-Q6 — Adakah trafik dari aset ORG-0005 **ke** IP penyerang? (tanda koneksi balik / C2)")
code(r"""
q('''
WITH alert_ips AS (SELECT DISTINCT src_ip FROM waf WHERE cat='WF' AND org_id='ORG-0005')
SELECT coalesce(nullif(product_name,''),'(none)') AS product, count(*) AS events
FROM signals WHERE org_id='ORG-0005' AND dst_ip IN (SELECT src_ip FROM alert_ips)
GROUP BY ALL''')
""")
md("Hasil kosong → tidak ada koneksi dari server dmz-1 ke IP-IP tersebut di sumber mana pun (tidak ada indikasi reverse shell/C2 ke IP yang sama).")
md("### H1-Q5 — Klasifikasi tiap IP berdasarkan evidence (keputusan analis)")
code(r"""
profile = q(r'''
WITH ev AS (
  SELECT src_ip,
         string_agg(DISTINCT waf_event, ', ')                         AS waf_alerts,
         string_agg(DISTINCT user_agent, ' | ')                       AS uas,
         string_agg(DISTINCT request, ' | ')                          AS reqs,
         string_agg(DISTINCT waf_msg, ' | ')                          AS msgs,
         bool_or(cat='TR' AND http_status LIKE '2%')                  AS got_2xx
  FROM waf WHERE org_id='ORG-0005' AND src_ip IN (SELECT src_ip FROM waf WHERE cat='WF') GROUP BY src_ip)
SELECT src_ip, waf_alerts, got_2xx,
  CASE WHEN uas ILIKE '%GPTBot%'                       THEN 'AI crawler (GPTBot) mengikuti link tracking AndarTrack.jsp?F=<url> → FP rule RFI'
       WHEN uas ILIKE '%CensysInspect%'                THEN 'Internet research scanner (Censys) — recon pasif'
       WHEN msgs ILIKE '%MGLNDD%'                      THEN 'Probe MGLNDD (Magellan/RIPE Atlas) — pengukuran internet'
       WHEN reqs ILIKE '%/remote/login%'               THEN 'IP blacklist (BBL) probing endpoint SSL-VPN /remote/logincheck — RECON TERTARGET'
       WHEN reqs ILIKE '%eAndar.WebFileLibrary%'       THEN 'Fake crawler / GeoIP block (UA Firefox 72 lama) — scraping/recon'
       WHEN reqs ILIKE '%security.txt%'                THEN 'Scanner generik (security.txt/robots/sitemap + port probe)'
       WHEN reqs ILIKE '%dns-query%'                   THEN 'Klien DoH ke /dns-query — anomali protokol, low risk'
       WHEN waf_alerts ILIKE '%UNKNOWN_CONTENT_TYPE%'  THEN 'Pengguna mobile normal (JSON POST ke form registrasi) → FP'
       WHEN waf_alerts ILIKE '%INVALID_METHOD%'        THEN 'Protocol violation tanpa UA/method — kemungkinan scanner TCP mentah'
       ELSE 'Perlu review' END AS analyst_verdict
FROM ev ORDER BY src_ip''')
profile
""")
md(r"""
**Hasil H1 — sebagian terbukti, sebagian terbantah**
- ✅ **Terbukti:** ada reconnaissance oportunistik ke perimeter (port probe ASA + path probing WAF dari IP yang sama). Contoh paling relevan: `100.64.37.148` (IP blacklist BBL) mengakses `/remote/logincheck` (endpoint login SSL-VPN) lalu probing TCP/6080 di ASA; `100.64.36.226` probing port 4369/666/88 + `security.txt`.
- ❌ **Terbantah:** tidak ada eksploitasi berhasil. Semua alert WAF berstatus `DENY`; request yang lolos dari IP scanner hanya `400/403/404` (robots/sitemap/path rusak). Respon `200` hanya untuk halaman publik/aset statis: pengguna mobile biasa (CSS/JS aplikasi Andar CRM) dan GPTBot yang meng-crawl halaman registrasi publik.
- ⚠️ **False positive penting:** 8 alert unik `REMOTE_FILE_INCLUSION` (10 baris) berasal dari **GPTBot** yang mengikuti link tracking newsletter `/comm/AndarTrack.jsp?...&F=https://...` (nilai F = URL situs sekolah/vimeo). Ini fitur aplikasi, bukan RFI.
""")

# ---------------- H2 ----------------
md(r"""
## 3. H2 — Dugaan aktivitas pra-ransomware / EDR tampering di endpoint ORG-0004
**Hipotesis H2:** *Penyerang yang sudah berada di workstation ORG-0004 mencoba mematikan CrowdStrike Falcon (T1562.001) dan menghapus Volume Shadow Copy (T1490) sebagai persiapan ransomware.*

- **Scope:** `HOST-0029` (USER-0801) & `HOST-0030` (USER-0802), seluruh window ORG-0004 (26 Jul – 1 Agu 2024).
- **Data:** CrowdStrike Falcon detections (JSON lengkap di `message_sanitized`), Falcon asset inventory, Precinct attack reports, dan seluruh sumber lain ORG-0004 (untuk mencari aktivitas lanjutan).
- **Kriteria TERBUKTI:** deteksi baru (bukan re-ingest), proses/parent tidak wajar, ada aktivitas lanjutan (lateral movement, enkripsi, koneksi C2) di sumber lain.
- **Kriteria TERBANTAH:** deteksi bisa dijelaskan oleh aktivitas administratif/instalasi yang sah, operasi sudah diblok, dan tidak ada aktivitas lanjutan.
""")
md("### H2-Q1 — Parse JSON deteksi Falcon")
code(r"""
raw = q('''SELECT artifact_id, ingest_ts, label_binary, incident_ids, message_sanitized FROM signals
           WHERE product_name='Falcon' AND message_type='endpoint_protection_event' ORDER BY ingest_ts''')
dec = json.JSONDecoder(); rows = []
for r in raw.itertuples():
    det, _ = dec.raw_decode(r.message_sanitized[r.message_sanitized.find("message={") + 8:])
    b, dev = det["behaviors"][0], det.get("device", {})
    pdd = b.get("pattern_disposition_details", {})
    rows.append(dict(
        ingest_ts=r.ingest_ts, precinct_label=r.label_binary, incident_ids=r.incident_ids,
        detection_id=det["detection_id"], behavior_ts=pd.Timestamp(b["timestamp"]),
        host=dev.get("hostname"), local_ip=dev.get("local_ip"), user=b.get("user_name"),
        display_name=b["display_name"], technique_id=b["technique_id"], tactic=b["tactic"], scenario=b["scenario"],
        severity=b["severity"], confidence=b["confidence"], filename=b["filename"], cmdline=b["cmdline"][:110],
        parent_cmdline=(b.get("parent_details") or {}).get("parent_cmdline","")[:110], sha256=b["sha256"],
        ioc_description=b.get("ioc_description",""), status=det.get("status"),
        blocked=pdd.get("fs_operation_blocked") or pdd.get("operation_blocked"), quarantined=pdd.get("quarantine_file"),
        artifact_id=r.artifact_id))
fal = pd.DataFrame(rows)
print(f"Baris Falcon: {len(fal)} | detection_id unik: {fal.detection_id.nunique()}")
fal["lag_hari"] = (fal.ingest_ts - fal.behavior_ts).dt.total_seconds() / 86400
fal.groupby(["detection_id","host","display_name","technique_id"]).agg(
    behavior_ts=("behavior_ts","first"), raw_rows=("artifact_id","count"),
    first_ingest=("ingest_ts","min"), last_ingest=("ingest_ts","max"), min_lag_hari=("lag_hari","min"),
    blocked=("blocked","first"), quarantined=("quarantined","first")).reset_index().sort_values("behavior_ts")
""")
md(r"""
**Temuan kunci:** 58 baris hanya mewakili **6 deteksi unik**, dan waktu perilaku aslinya (`behavior_ts`) terjadi **7–77 hari sebelum** masuk ke dataset. Event yang sama di-ingest ulang berkali-kali → Precinct membuat insiden baru setiap kali. Artinya ini **bukan aktivitas baru** di window 26 Jul–1 Agu.
""")
code(r"""
# Detail per deteksi unik: proses, parent, file, status penanganan
fal.drop_duplicates("detection_id")[["behavior_ts","host","user","display_name","technique_id","filename","cmdline","parent_cmdline","ioc_description","blocked","quarantined"]].sort_values("behavior_ts")
""")
md(r"""
**Interpretasi per deteksi (fakta → penjelasan alternatif):**
1. `VolumeShadowSnapshotDeleted` (T1490) — 10 Mei 2024, pelaku `triPOS Setup.exe` dari `C:\ProgramData\Package Cache\{GUID}\`, parent-nya proses yang sama dengan argumen **`/uninstall`** dan `-burn.elevated` (bootstrapper WiX Burn). Pola ini cocok dengan **uninstaller software pembayaran (triPOS)** yang sah; operasi juga **sudah diblok** Falcon.
2. `Detect OnWrite Adware/PUP Hash` — 14 Jun 2024, file `nc.exe` ditulis di `Users\USER-0802\ZAP\fuzzers\fuzzdb\web-backdoors\exe\` oleh `javaw.exe` dengan parent **`ZAP.exe` (OWASP ZAP)**. Ini wordlist bawaan fuzzdb milik tool pentest — file **dikarantina**. USER-0802 kemungkinan developer/pentester (asumsi, perlu konfirmasi).
3. `FileSystemTamperFalconSensorDynamicConfiguration` (T1562.001) — semuanya tanggal **19 Juli 2024** (HOST-0030 09:06 UTC, HOST-0029 12:56 UTC), oleh `explorer.exe` / `dllhost.exe` (COM surrogate operasi file Explorer). Tanggal ini adalah hari **outage global CrowdStrike**: workaround resminya adalah menghapus file `C-00000291*.sys` di `C:\Windows\System32\drivers\CrowdStrike` — persis "memodifikasi file konfigurasi dinamis sensor". Operasi **diblok** (`fs_operation_blocked=true`).
""")
md("### H2-Q2 — Korelasi sumber kedua: asset inventory Falcon + incident report Precinct")
code(r"""
inv = q('''SELECT ingest_ts, message_sanitized FROM signals WHERE product_name='Falcon' AND message_type='asset_inventory'
           AND (message_sanitized LIKE '%HOST-0029%' OR message_sanitized LIKE '%HOST-0030%')''')
out = []
for r in inv.itertuples():
    d, _ = dec.raw_decode(r.message_sanitized[r.message_sanitized.find("message={") + 8:])
    out.append(dict(ingest_ts=r.ingest_ts, hostname=d.get("hostname"), local_ip=d.get("local_ip"), os=d.get("os_version"),
                    model=d.get("system_product_name"), agent_version=d.get("agent_version"), last_seen=d.get("last_seen"),
                    uninstall_protection=(d.get("device_policies",{}).get("sensor_update",{}) or {}).get("uninstall_protection")))
pd.DataFrame(out)
""")
md("Asset inventory mengonfirmasi kedua host adalah **laptop Windows 10 (Dell)** dengan sensor Falcon 7.15 dan *uninstall protection* **ENABLED** setelah kejadian — sensor tidak berhasil dimatikan. IP lokal berubah-ubah (DHCP/roaming), jadi korelasi harus pakai **hostname/device_id**, bukan IP.")
code(r"""
inc_ids = sorted({i for s in fal.incident_ids for i in json.loads(s)})
rep = q(f'''SELECT incident_id, regexp_extract(report_text,'\\(`([^`]+)`\\)',1) AS incident_name, suspicion_score,
          regexp_extract(report_text,'disposition of \\*\\*([^*]+)',1) AS disposition,
          regexp_extract(report_text,'began at `([^`]+)`',1) AS chain_start,
          regexp_extract(report_text,'techniques: ([^.]+)\\.',1) AS precinct_techniques
          FROM reports WHERE incident_id IN ({",".join("'"+i+"'" for i in inc_ids)}) ORDER BY chain_start''')
rep
""")
md("### H2-Q3 — Mencari aktivitas lanjutan di sumber lain (lateral movement / C2 / enkripsi)")
code(r"""
ips = tuple(fal.local_ip.dropna().unique()); users = tuple(fal.user.dropna().unique())
q(f'''
SELECT coalesce(nullif(product_name,''),'(none)') AS product, message_type, count(*) AS events
FROM signals
WHERE org_id='ORG-0004' AND product_name <> 'Falcon'
  AND (src_ip IN {ips} OR dst_ip IN {ips} OR username IN {users}
       OR message_sanitized LIKE '%HOST-0029%' OR message_sanitized LIKE '%HOST-0030%')
GROUP BY ALL''')
""")
md(r"""
Hasil kosong → tidak ada jejak host/user/IP tersebut di Windows log, VPC flow, maupun CloudTrail ORG-0004. **Keterbatasan:** ketiadaan data ≠ ketiadaan aktivitas, karena workstation ini kemungkinan memang tidak mengirim log Windows ke SIEM (hanya Falcon). Ini dicatat sebagai *visibility gap*.

**Hasil H2 — TERBANTAH (confidence: sedang–tinggi).** Semua deteksi punya penjelasan sah yang konsisten dengan evidence, semuanya sudah diblok/dikarantina, dan tidak ada aktivitas lanjutan. Klasifikasi Precinct "Data Theft / complete-mission" untuk insiden ini adalah **over-classification**.
""")

# ---------------- Timeline ----------------
md("## 4. Evidence timeline gabungan (Soal 3)")
code(r"""
tl = []
# WAF alerts unik (ORG-0005)
for r in waf_alerts.itertuples():
    tl.append(dict(ts_utc=r.event_ts, time_basis="WAF rt (event)", org="ORG-0005", host_or_user=f"{r.src_ip} → {r.dst_ip}",
                   activity=f"WAF {r.waf_event}: {r.request[:60]} [{r.waf_msg[:50]}] UA={r.user_agent[:30]}",
                   source="Barracuda WAF", relevance="Percobaan akses/eksploitasi web dari IP eksternal (H1)", ref=r.external_id))
# ASA probe dari IP yang sama (korelasi ±30 menit), diagregasi per IP-port
asa_tl = q('''
WITH ips AS (SELECT src_ip, min(event_ts) f, max(event_ts) l FROM waf WHERE cat='WF' AND org_id='ORG-0005' GROUP BY src_ip)
SELECT min(a.event_ts) AS ts, a.src_ip, a.dst_ip, a.proto, a.dst_port, count(*) AS n, any_value(a.artifact_id) AS ref
FROM asa2 a JOIN ips ON a.src_ip=ips.src_ip AND a.src_zone='outside'
GROUP BY ALL''')   # semua probe ASA dari IP yang sama (tanpa batas jendela) agar urutan recon terlihat utuh
for r in asa_tl.itertuples():
    tl.append(dict(ts_utc=r.ts, time_basis="ASA local+5h (asumsi)", org="ORG-0005", host_or_user=f"{r.src_ip} → {r.dst_ip}",
                   activity=f"ASA deny {r.proto}/{r.dst_port or '-'} ×{r.n}", source="Cisco ASA",
                   relevance="Port/ICMP probe dari IP yang sama dengan alert WAF → korelasi 2 sumber (H1)", ref=r.ref))
# WAF request yang lolos dari IP penyerang (agregat)
p = q('''WITH a AS (SELECT DISTINCT src_ip FROM waf WHERE cat='WF' AND org_id='ORG-0005')
SELECT min(event_ts) ts, src_ip, http_status, count(DISTINCT external_id) n, any_value(request) req, any_value(external_id) ref
FROM waf JOIN a USING(src_ip) WHERE cat='TR' GROUP BY src_ip, http_status''')
for r in p.itertuples():
    tl.append(dict(ts_utc=r.ts, time_basis="WAF rt (event)", org="ORG-0005", host_or_user=r.src_ip,
                   activity=f"Request diteruskan WAF, HTTP {r.http_status} ×{r.n} (mis. {r.req[:50]})", source="Barracuda WAF",
                   relevance="Uji apakah ada request yang berhasil (kriteria validasi H1)", ref=r.ref))
# Falcon: waktu perilaku asli + waktu ingest pertama
for d in fal.sort_values("ingest_ts").drop_duplicates("detection_id").itertuples():
    tl.append(dict(ts_utc=d.behavior_ts, time_basis="Falcon behavior ts", org="ORG-0004", host_or_user=f"{d.host} / {d.user}",
                   activity=f"{d.display_name} ({d.technique_id}) oleh {d.filename}; blocked={d.blocked} quarantined={d.quarantined}",
                   source="CrowdStrike Falcon", relevance="Perilaku asli yang memicu deteksi (H2)", ref=d.detection_id))
    tl.append(dict(ts_utc=d.ingest_ts, time_basis="ingest (timeuuid)", org="ORG-0004", host_or_user=f"{d.host} / {d.user}",
                   activity=f"Deteksi {d.display_name} pertama kali di-ingest (lag {d.lag_hari:.0f} hari)", source="WitFoo ingest",
                   relevance="Membuktikan re-ingest deteksi lama (H2)", ref=d.artifact_id))
for r in rep.itertuples():
    tl.append(dict(ts_utc=pd.Timestamp(r.chain_start), time_basis="Precinct chain start", org="ORG-0004", host_or_user="HOST-0029/HOST-0030",
                   activity=f"Precinct membuat insiden {r.incident_name} (Data Theft, score {r.suspicion_score}, {r.disposition})",
                   source="Precinct attack report", relevance="Klasifikasi otomatis yang diuji (H2)", ref=r.incident_id))
timeline = pd.DataFrame(tl)
timeline["ts_utc"] = pd.to_datetime(timeline.ts_utc, utc=True)
timeline = timeline.sort_values("ts_utc").reset_index(drop=True)
os.makedirs("output", exist_ok=True)
timeline.to_csv("output/evidence_timeline.csv", index=False)
print(len(timeline), "baris timeline → output/evidence_timeline.csv")
timeline
""")

# ---------------- IOC/IOA/TTP ----------------
md("## 5. IOC / IOA / TTP dan pemetaan MITRE ATT&CK (Soal 4)")
code(r"""
ioc = pd.DataFrame([
 ("IOC","IP","100.64.37.148","IP ada di blacklist BBL Barracuda; akses /remote/logincheck + probe TCP/6080","T1595.002 / T1133","Sedang"),
 ("IOC","IP","100.64.36.226","Probe TCP/4369, TCP/666, UDP/88 + GET /.well-known/security.txt, /robots.txt","T1595.001","Sedang"),
 ("IOC","IP","100.64.35.72","Payload MGLNDD_ (RIPE Atlas/Magellan) + probe TCP/80","T1595.001","Rendah (benign research)"),
 ("IOC","IP","100.64.36.151, .152, .167","Fake Crawler / GeoIP block ke /servlet/eAndar.WebFileLibrary, UA Firefox 72","T1595.003","Rendah–Sedang"),
 ("IOC","SHA256","e355a8de…fa851 (nc.exe)","Netcat di folder fuzzdb OWASP ZAP — dikarantina","T1588.002 (tool)","Rendah (tool pentest)"),
 ("IOA","Perilaku","Satu IP: ICMP/port probe di ASA lalu request anomali di WAF ≤30 menit","Pola recon→initial access attempt","TA0043 → TA0001","Sedang"),
 ("IOA","Perilaku","Request ke endpoint SSL-VPN (/remote/login*) dari IP reputasi buruk","Menargetkan external remote service","T1133 / T1190","Sedang"),
 ("IOA","Perilaku","Proses memodifikasi file konfigurasi sensor EDR","Defense evasion — tapi bertepatan outage CF-291","T1562.001","Rendah (dijelaskan aktivitas sah)"),
 ("IOA","Perilaku","Proses menghapus Volume Shadow Copy","Inhibit recovery — dilakukan uninstaller triPOS","T1490","Rendah (dijelaskan aktivitas sah)"),
 ("TTP","Teknik","Active Scanning: IP blocks / vulnerability / wordlist scanning","Port & path probing perimeter","T1595.001 / .002 / .003","Tinggi (terbukti)"),
 ("TTP","Teknik","Exploit Public-Facing Application (attempt)","Hanya percobaan; semua diblok/404","T1190","Rendah untuk keberhasilan"),
], columns=["kelas","tipe","indikator","evidence","attack_mapping","confidence"])
ioc
""")
md(r"""
**Batas atribusi:** IP sudah disanitasi (dipetakan ulang ke ruang 100.64.0.0/10 dan RFC1918), hostname/username diganti token. Maka IOC IP **tidak bisa** dicocokkan dengan threat-intel feed publik atau dipakai memblokir IP asli, dan kedekatan /24 bisa merupakan artefak sanitasi. Atribusi ke grup tertentu **tidak dapat dilakukan**; yang dapat disimpulkan hanya *jenis* aktor (scanner/bot oportunistik).
""")

# ---------------- Detection engineering ----------------
md("## 6. Detection engineering — uji rule & tuning (Soal 5)")
code(r"""
# Rule A (SPL #1): korelasi WAF alert + ASA outside probe dari IP sama dalam 30 menit
ruleA = q('''
WITH w AS (SELECT src_ip, min(event_ts) f, max(event_ts) l, count(DISTINCT external_id) n_waf FROM waf WHERE cat='WF' GROUP BY src_ip),
     a AS (SELECT w.src_ip, count(*) n_asa, count(DISTINCT coalesce(nullif(dst_port,''),proto)) n_ports
           FROM w JOIN asa2 ON asa2.src_ip=w.src_ip AND src_zone='outside'
            AND asa2.event_ts BETWEEN w.f - INTERVAL 30 MINUTE AND w.l + INTERVAL 30 MINUTE GROUP BY w.src_ip)
SELECT count(*) FILTER (WHERE TRUE) AS hits_before_tuning,
       count(*) FILTER (WHERE w.src_ip NOT IN (SELECT DISTINCT src_ip FROM waf WHERE user_agent ILIKE '%GPTBot%')) AS hits_after_excluding_verified_bots
FROM w JOIN a USING (src_ip)''')
# Rule B (SPL #2): RFI — sebelum vs sesudah allowlist parameter tracking AndarTrack.jsp
ruleB = q('''
SELECT count(DISTINCT external_id) AS rfi_alerts_before,
       count(DISTINCT external_id) FILTER (WHERE NOT (request='/comm/AndarTrack.jsp' AND waf_msg LIKE '%Parameter\\="F"%')) AS rfi_alerts_after
FROM waf WHERE waf_event='REMOTE_FILE_INCLUSION' ''')
# Rule C (SPL #3): Falcon — dedup detection_id & abaikan re-ingest (behavior > 24 jam sebelum ingest)
ruleC = pd.DataFrame([dict(falcon_rows=len(fal), unique_detections=fal.detection_id.nunique(),
                           fresh_detections=int(((fal.lag_hari <= 1)).groupby(fal.detection_id).any().sum()))])
# Noise "Blocked Action": DNS dmz-2 → outside
ruleD = q('''SELECT count(*) AS blocked_action_org5,
                    count(*) FILTER (WHERE src_zone='dmz-2' AND dst_port='53') AS dmz2_dns_noise
             FROM asa2 WHERE org_id='ORG-0005' ''')
display(ruleA, ruleB, ruleC, ruleD)
""")
md(r"""
| Rule | Sebelum | Sesudah tuning | Tuning |
|---|---|---|---|
| A — WAF⨝ASA same-IP ≤30m | 6 IP | 2 IP (MGLNDD & IP blacklist SSL-VPN) | exclude bot terverifikasi (GPTBot via reverse-DNS/ASN, bukan UA saja) |
| B — RFI WAF | 8 alert unik | 0 | allowlist parameter `F` di `/comm/AndarTrack.jsp` **hanya** jika nilainya URL http(s) tanpa `.php/.txt` & tanpa `?`—tetap log |
| C — Falcon tamper/VSS | 58 baris | 6 unik, 0 fresh | dedup `detection_id`; suppress jika `behavior_ts` > 24 jam dari ingest; context: maintenance window CF-291 |
| D — Blocked Action (ORG-0005) | 95.062 | 13.732 (−86%) | pisahkan DNS dmz-2 ke rule hygiene (bukan security lead), perbaiki resolver |
""")

md("**Opsional — import ke Splunk:** sel berikut mengekspor subset relevan (WAF, ASA, Falcon) ke CSV agar query di `queries/hunting_queries.spl` bisa dijalankan di Splunk (Add Data → Upload, timestamp = kolom `timestamp`, index `precinct6`).")
code(r"""
con.execute('''COPY (SELECT * EXCLUDE (ingest_ts) FROM signals
             WHERE product_name IN ('Barracuda WAF','ASA Firewall','Falcon')) TO 'output/splunk_subset.csv' (HEADER)''')
print(q("SELECT count(*) AS rows_exported FROM read_csv_auto('output/splunk_subset.csv')"))
""")
md("## 7. Ringkasan keputusan analisis (Soal 6)")
code(r"""
summary = pd.DataFrame([
 ("H1","Recon & percobaan eksploitasi web perimeter ORG-0005","Sebagian terbukti: recon oportunistik TERBUKTI; eksploitasi berhasil TERBANTAH","Sedang","WAF+ASA berkorelasi per IP; semua alert DENY; request lolos hanya 4xx atau halaman publik; 8 alert RFI unik = GPTBot"),
 ("H2","Pra-ransomware / EDR tampering ORG-0004","Terbantah","Sedang–Tinggi","6 deteksi unik di-ingest ulang 7–77 hari kemudian; tamper=19 Jul 2024 (outage CF-291); VSS=uninstaller triPOS; PUP=fuzzdb ZAP; semua diblok"),
], columns=["hipotesis","deskripsi","hasil","confidence","dasar_keputusan"])
summary.to_csv("output/hunt_summary.csv", index=False)
summary
""")
md(r"""
**Prioritas tindak lanjut**
1. **(Tinggi)** Pastikan SSL-VPN di 10.127.41.182 ter-patch & MFA aktif; review log VPN untuk `100.64.37.148` (log VPN tidak ada di dataset).
2. **(Tinggi)** Perbaiki NTP Cisco ASA (skew ±10m47s) — mengganggu korelasi lintas sumber.
3. **(Sedang)** Tuning rule WAF RFI & pemisahan noise DNS dmz-2; perbaiki konfigurasi resolver DMZ-2.
4. **(Sedang)** Validasi H2 di endpoint pakai **Velociraptor** (`Windows.Forensics.Prefetch`, `Windows.EventLogs.EvtxHunter` untuk VSS/4688) dan konfirmasi ke pemilik USER-0802 soal OWASP ZAP.
5. **(Rendah)** Dedup deteksi Falcon di pipeline SIEM agar tidak memicu insiden berulang.
""")

nb = nbf.v4.new_notebook(); nb["cells"] = cells
nb["metadata"] = {"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"},
                  "language_info": {"name": "python"}, "colab": {"provenance": []}}
nbf.write(nb, "threat_hunting_precinct6.ipynb")
print("ok", len(cells), "cells")
