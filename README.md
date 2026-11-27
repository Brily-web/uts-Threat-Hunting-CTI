# UTS TK121: Threat Hunting & Cyber Threat Intelligence

Demo threat hunting pada dataset **[WitFoo Precinct6 Cybersecurity v2.1.0](https://huggingface.co/datasets/witfoo/precinct6-cybersecurity)**. Prosesnya bisa dijalankan ulang dari awal: load data, query, korelasi multi-sumber, evidence timeline, pemetaan MITRE ATT&CK, sampai uji detection rule sebelum dan sesudah tuning.

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Brily-web/uts-Threat-Hunting-CTI/blob/main/threat_hunting_precinct6.ipynb)

> Setelah repo di-push, ganti `GANTI_USERNAME/GANTI_NAMA_REPO` di link badge di atas.

## Isi repository

| File | Isi |
|---|---|
| `threat_hunting_precinct6.ipynb` | Notebook demo, sudah berisi output hasil run |
| `queries/hunting_queries.spl` | 7 hunting query Splunk SPL: logika, field, dan hasilnya |
| `output/evidence_timeline.csv` | Evidence timeline gabungan (UTC) dengan referensi `artifact_id`/`externalId` |
| `output/hunt_summary.csv` | Ringkasan hasil hipotesis H1 & H2 |
| `build_notebook.py` | Script yang membangun notebook (opsional) |

## Hipotesis & hasil

| | Hipotesis | Hasil |
|---|---|---|
| **H1** | Recon & percobaan eksploitasi aplikasi web perimeter ORG-0005 (Barracuda WAF ⨝ Cisco ASA) | Recon **terbukti**, eksploitasi berhasil **terbantah**; 8 alert RFI = false positive GPTBot |
| **H2** | Pra-ransomware / EDR tampering di endpoint ORG-0004 (CrowdStrike Falcon) | **Terbantah**: 6 deteksi lama di-ingest ulang; tamper bertepatan dengan outage CrowdStrike 19 Jul 2024 |

## Cara menjalankan

**Google Colab (disarankan):** klik badge di atas, lalu pilih **Runtime → Run all**. Dataset sekitar 130 MB diunduh otomatis dari Hugging Face, dan semua sel selesai dalam beberapa menit.

**Lokal:**
```bash
pip install duckdb pandas matplotlib huggingface_hub jupyter
jupyter notebook threat_hunting_precinct6.ipynb
```
Kalau file dataset sudah ada di folder `data/` (`signals.parquet`, `attack_reports.parquet`, `lead_rules_catalog.json`), notebook memakai file lokal tersebut dan tidak mengunduh ulang.

**Splunk (opsional):** sel di bagian 6 notebook mengekspor `output/splunk_subset.csv` (WAF, ASA, Falcon; sekitar 80 MB, tidak ikut di-commit). Import lewat *Add Data → Upload* dengan index `precinct6` dan timestamp dari kolom `timestamp` (epoch detik), lalu jalankan query di `queries/hunting_queries.spl`.

## Catatan

- Semua waktu dalam UTC (WIB = UTC+7).
- Label `malicious/suspicious` di dataset berasal dari korelasi otomatis WitFoo Precinct, bukan ground truth analis.
- IP, hostname, dan user di dataset sudah disanitasi, jadi IOC tidak bisa dicocokkan ke threat-intel publik.
